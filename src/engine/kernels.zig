//! Allocation-free CPU reference products. All matrices are row-major.
//! Each cell is reduced left-to-right by one worker. On any failure discard
//! the entire output: even cancelled jobs have drained, but can be partial.
const std = @import("std");
const workers = @import("threadpool.zig");

pub const Error = workers.RunError || error{ InvalidShape, Overflow, AliasedOutput, NonFinite };
pub const Execution = struct {
    pool: ?*workers.Pool = null,
    cancel: ?*const workers.CancelToken = null,
};
pub const Shape = struct { m: usize, k: usize, n: usize };

// Initial scheduling policy in multiply-accumulates, not target measurements.
pub const parallel_min_macs = 32 * 1024;
pub const target_tile_macs = 2048;
pub const q8_block_len = 32;
pub const q8_block_bytes = 2 + q8_block_len;

/// weights[output.len, input.len] x input[input.len]
pub fn matvecF32(exec: Execution, weights: []const f32, input: []const f32, output: []f32) Error!void {
    return matmulF32(exec, weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
}

/// lhs[m,k] x rhs[k,n] -> output[m,n]. Output cannot alias either operand.
pub fn matmulF32(exec: Execution, lhs: []const f32, rhs: []const f32, output: []f32, shape: Shape) Error!void {
    if (shape.m == 0 or shape.k == 0 or shape.n == 0) return error.InvalidShape;
    const left_count = try std.math.mul(usize, shape.m, shape.k);
    const right_count = try std.math.mul(usize, shape.k, shape.n);
    const out_count = try std.math.mul(usize, shape.m, shape.n);
    if (lhs.len != left_count or rhs.len != right_count or output.len != out_count) return error.InvalidShape;
    try disjoint(output, std.mem.sliceAsBytes(lhs));
    try disjoint(output, std.mem.sliceAsBytes(rhs));
    var job = Product{
        .operands = .{ .dense = .{ .lhs = lhs, .rhs = rhs, .k = shape.k, .n = shape.n } },
        .output = output,
    };
    try job.run(exec, shape.k);
}

/// GGUF Q8_0 weights are borrowed bytes, including the little-endian f16
/// scale before each group of 32 signed codes. No aligned cast or row copy.
pub fn matvecQ8_0(exec: Execution, weights: []const u8, input: []const f32, output: []f32) Error!void {
    const stride = try rowBytes(input.len);
    const weight_bytes = try std.math.mul(usize, stride, output.len);
    if (output.len == 0 or weights.len != weight_bytes) return error.InvalidShape;
    try disjoint(output, weights);
    try disjoint(output, std.mem.sliceAsBytes(input));
    var job = Product{
        .operands = .{ .quantized = .{ .weights = weights, .input = input, .stride = stride } },
        .output = output,
    };
    try job.run(exec, input.len);
}

pub fn dotQ8_0(row: []const u8, input: []const f32) Error!f32 {
    if (row.len != try rowBytes(input.len)) return error.InvalidShape;
    const sum = dotUnchecked(row, input);
    if (!std.math.isFinite(sum)) return error.NonFinite;
    return sum;
}

pub fn dequantizeQ8_0(row: []const u8, output: []f32) Error!void {
    if (row.len != try rowBytes(output.len)) return error.InvalidShape;
    try disjoint(output, row);
    var offset: usize = 0;
    for (0..row.len / q8_block_bytes) |i| {
        const block = row[i * q8_block_bytes ..][0..q8_block_bytes];
        const scale = blockScale(block);
        if (!std.math.isFinite(scale)) return error.NonFinite;
        for (block[2..], output[offset..][0..q8_block_len]) |code, *value| value.* = decode(scale, code);
        offset += q8_block_len;
    }
}

fn rowBytes(elements: usize) Error!usize {
    if (elements == 0 or elements % q8_block_len != 0) return error.InvalidShape;
    return std.math.mul(usize, elements / q8_block_len, q8_block_bytes);
}

fn disjoint(output: []f32, input: []const u8) error{AliasedOutput}!void {
    const a = @intFromPtr(output.ptr);
    const b = @intFromPtr(input.ptr);
    const overlap = if (a <= b) b - a < std.mem.sliceAsBytes(output).len else a - b < input.len;
    if (overlap) return error.AliasedOutput;
}

fn blockScale(block: *const [q8_block_bytes]u8) f32 {
    const scale: f16 = @bitCast(std.mem.readInt(u16, block[0..2], .little));
    return @floatCast(scale);
}

fn decode(scale: f32, code: u8) f32 {
    const signed: i8 = @bitCast(code);
    return scale * @as(f32, @floatFromInt(signed));
}

fn dotUnchecked(row: []const u8, input: []const f32) f32 {
    @setFloatMode(.strict);
    var sum: f32 = 0;
    var offset: usize = 0;
    for (0..row.len / q8_block_bytes) |i| {
        const block = row[i * q8_block_bytes ..][0..q8_block_bytes];
        const scale = blockScale(block);
        for (block[2..], input[offset..][0..q8_block_len]) |code, x| sum += decode(scale, code) * x;
        offset += q8_block_len;
    }
    return sum;
}

const Dense = struct {
    lhs: []const f32,
    rhs: []const f32,
    k: usize,
    n: usize,

    fn cell(self: *const Dense, index: usize) f32 {
        @setFloatMode(.strict);
        const start = (index / self.n) * self.k;
        const column = index % self.n;
        var sum: f32 = 0;
        for (self.lhs[start..][0..self.k], 0..) |x, i| sum += x * self.rhs[i * self.n + column];
        return sum;
    }
};

const Quantized = struct {
    weights: []const u8,
    input: []const f32,
    stride: usize,

    fn cell(self: *const Quantized, index: usize) f32 {
        return dotUnchecked(self.weights[index * self.stride ..][0..self.stride], self.input);
    }
};

const Product = struct {
    operands: union(enum) { dense: Dense, quantized: Quantized },
    output: []f32,
    invalid: std.atomic.Value(bool) = .init(false),

    fn run(self: *Product, exec: Execution, k: usize) Error!void {
        const count = self.output.len;
        const macs = try std.math.mul(usize, count, k);
        const grain = if (macs < parallel_min_macs) count else @max(1, target_tile_macs / k);
        if (exec.pool) |pool| {
            try pool.run(count, grain, self, tile, exec.cancel);
        } else {
            try workers.runSerial(count, grain, self, tile, exec.cancel);
        }
        if (self.invalid.load(.monotonic)) return error.NonFinite;
    }

    fn tile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        const self: *Product = @ptrCast(@alignCast(raw));
        if (self.invalid.load(.monotonic)) return;
        switch (self.operands) {
            inline else => |*op| {
                for (begin..end) |i| {
                    const value = op.cell(i);
                    // Strict arithmetic propagates an invalid operand through
                    // the dot, so the final check covers inputs and overflow.
                    if (!std.math.isFinite(value)) {
                        self.invalid.store(true, .monotonic);
                        return;
                    }
                    self.output[i] = value;
                }
            },
        }
    }
};

test "row-major F32 products preserve sign, zero and column order" {
    const weights = [_]f32{ 1, -2, 3, 4, 0, -1 };
    var vector: [2]f32 = undefined;
    try matvecF32(.{}, &weights, &.{ 2, 3, -4 }, &vector);
    try std.testing.expectEqualSlices(f32, &.{ -16, 12 }, &vector);
    try matvecF32(.{}, &weights, &.{ 0, 0, 0 }, &vector);
    try std.testing.expectEqualSlices(f32, &.{ 0, 0 }, &vector);
    var matrix: [4]f32 = undefined;
    try matmulF32(.{}, &weights, &.{ 2, 1, 3, -2, -4, 0.5 }, &matrix, .{ .m = 2, .k = 3, .n = 2 });
    try std.testing.expectEqualSlices(f32, &.{ -16, 6.5, 12, 3.5 }, &matrix);
}

test "GGUF Q8_0 reads unaligned little-endian blocks and all signed codes" {
    var data: [1 + 8 * q8_block_bytes]u8 align(4) = undefined;
    const blocks = data[1..];
    var expected: [256]f32 = undefined;
    for (0..8) |block_index| {
        const block = blocks[block_index * q8_block_bytes ..][0..q8_block_bytes];
        block[0] = 0;
        block[1] = 0x3c; // 1.0 in binary16
        for (block[2..], 0..) |*code, slot| {
            const i = block_index * q8_block_len + slot;
            const signed: i8 = @intCast(@as(i16, @intCast(i)) - 128);
            code.* = @bitCast(signed);
            expected[i] = @floatFromInt(signed);
        }
    }
    var decoded: [256]f32 = undefined;
    try dequantizeQ8_0(blocks, &decoded);
    try std.testing.expectEqualSlices(f32, &expected, &decoded);
    const ones: [256]f32 = @splat(1);
    try std.testing.expectEqual(-128.0, try dotQ8_0(blocks, &ones));
}

test "Q8_0 matvec changes scale at every block including negative and zero" {
    var weights: [4 * q8_block_bytes]u8 = @splat(0);
    weights[1] = 0x38; // 0.5
    weights[2] = 0x80;
    weights[3] = 127;
    weights[q8_block_bytes + 1] = 0xc0; // -2.0
    weights[q8_block_bytes + 2] = 0xfe;
    weights[q8_block_bytes + 3] = 1;
    weights[2 * q8_block_bytes + 2] = 127;
    var input: [64]f32 = @splat(0);
    input[0] = 2;
    input[1] = -4;
    input[32] = 3;
    input[33] = -1;
    var output: [2]f32 = undefined;
    try matvecQ8_0(.{}, &weights, &input, &output);
    try std.testing.expectEqualSlices(f32, &.{ -368, 0 }, &output);
}

test "bad geometry, overflow, truncated blocks and aliases fail before modifying output" {
    var output = [_]f32{ 8, 9 };
    const max = std.math.maxInt(usize);
    try std.testing.expectError(error.Overflow, matmulF32(.{}, &.{}, &.{}, &output, .{ .m = max, .k = 2, .n = 1 }));
    try std.testing.expectError(error.InvalidShape, matvecF32(.{}, &.{}, &.{}, &output));
    try std.testing.expectError(error.InvalidShape, matvecF32(.{}, &.{ 1, 2, 3 }, &.{1}, &output));
    try std.testing.expectError(error.AliasedOutput, matvecF32(.{}, &.{ 1, 2, 3, 4 }, &output, &output));
    const input: [32]f32 = @splat(1);
    const blocks: [2 * q8_block_bytes]u8 = @splat(0);
    try std.testing.expectError(error.InvalidShape, matvecQ8_0(.{}, blocks[1..], &input, &output));
    try std.testing.expectError(error.InvalidShape, dotQ8_0(blocks[0..q8_block_bytes], input[0..31]));
    try std.testing.expectError(error.InvalidShape, dequantizeQ8_0(&blocks, &output));
    try std.testing.expectEqualSlices(f32, &.{ 8, 9 }, &output);
}

test "nonfinite inputs, binary16 scales and overflowing products fail closed" {
    var result: [1]f32 = undefined;
    try std.testing.expectError(error.NonFinite, matvecF32(.{}, &.{std.math.nan(f32)}, &.{1}, &result));
    try std.testing.expectError(error.NonFinite, matvecF32(.{}, &.{0}, &.{std.math.inf(f32)}, &result));
    try std.testing.expectError(error.NonFinite, matvecF32(.{}, &.{std.math.floatMax(f32)}, &.{2}, &result));
    var block: [q8_block_bytes]u8 = @splat(0);
    block[1] = 0x7c;
    var decoded: [q8_block_len]f32 = @splat(1);
    try std.testing.expectError(error.NonFinite, dequantizeQ8_0(&block, &decoded));
    try std.testing.expectError(error.NonFinite, dotQ8_0(&block, &decoded));
    try std.testing.expectError(error.NonFinite, matvecQ8_0(.{}, &block, &decoded, &result));
}

test "tiny serial kernels observe pre-cancellation without writing" {
    var token: workers.CancelToken = .{};
    token.cancel();
    var result = [_]f32{17};
    try std.testing.expectError(error.Cancelled, matvecF32(.{ .cancel = &token }, &.{1}, &.{2}, &result));
    try std.testing.expectEqual(17.0, result[0]);
}

test "1/2/4-thread F32 and Q8_0 agree bit for bit over repeated scratch rewinds" {
    const Arena = @import("arena.zig").Arena;
    const rows = 129;
    const k = 256;
    const m = 9;
    const n = 17;
    var lhs: [rows * k]f32 = undefined;
    var rhs: [k * n]f32 = undefined;
    var weights: [rows * (k / q8_block_len) * q8_block_bytes]u8 = undefined;
    for (&lhs, 0..) |*v, i| v.* = (@as(f32, @floatFromInt(i % 23)) - 11.0) / 7.0;
    for (&rhs, 0..) |*v, i| v.* = (@as(f32, @floatFromInt(i % 37)) - 18.0) / 9.0;
    for (&weights, 0..) |*byte, i| byte.* = switch (i % q8_block_bytes) {
        0 => 0,
        1 => 0x34,
        else => @truncate(i),
    };
    const shape: Shape = .{ .m = m, .k = k, .n = n };
    var expected_vec: [rows]f32 = undefined;
    var expected_q8: [rows]f32 = undefined;
    var expected_mm: [m * n]f32 = undefined;
    try matvecF32(.{}, &lhs, rhs[0..k], &expected_vec);
    try matvecQ8_0(.{}, &weights, rhs[0..k], &expected_q8);
    try matmulF32(.{}, lhs[0 .. m * k], &rhs, &expected_mm, shape);

    var counter = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 1 });
    const allocator = counter.allocator();
    const slab = try allocator.alloc(u8, @sizeOf(@TypeOf(expected_mm)) + @alignOf(f32) - 1);
    defer allocator.free(slab);
    var arena = Arena.init(slab, .{ .wipe_on_reset = true });
    defer arena.deinit();
    for ([_]usize{ 1, 2, 4 }) |threads| {
        var pool: workers.Pool = undefined;
        try pool.init(std.testing.io, threads);
        defer pool.deinit();
        const exec: Execution = .{ .pool = &pool };
        for (0..4) |_| {
            const mark = arena.checkpoint();
            const bytes = try arena.allocBytes(@sizeOf(@TypeOf(expected_mm)), @alignOf(f32));
            const out: []f32 = @alignCast(std.mem.bytesAsSlice(f32, bytes));
            try matvecF32(exec, &lhs, rhs[0..k], out[0..rows]);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected_vec), std.mem.sliceAsBytes(out[0..rows]));
            try matvecQ8_0(exec, &weights, rhs[0..k], out[0..rows]);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected_q8), std.mem.sliceAsBytes(out[0..rows]));
            try matmulF32(exec, lhs[0 .. m * k], &rhs, out, shape);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected_mm), bytes);
            try arena.reset(mark);
        }
        var rejected: [rows]f32 = undefined;
        const saved = lhs[lhs.len - 1];
        lhs[lhs.len - 1] = std.math.nan(f32);
        try std.testing.expectError(error.NonFinite, matvecF32(exec, &lhs, rhs[0..k], &rejected));
        lhs[lhs.len - 1] = saved;
    }
    try std.testing.expectEqual(0, arena.usedBytes());
    try std.testing.expectEqual(1, counter.allocations);
    try std.testing.expectEqual(0, counter.deallocations);
    try std.testing.expect(!counter.has_induced_failure);
}
