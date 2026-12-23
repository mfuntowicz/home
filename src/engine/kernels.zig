//! Allocation-free CPU reference products and opt-in Q8 cDSP dispatch.
//! All matrices are row-major.
//! Products use weights[m,k] (one row per output feature), input[k,n]
//! (one column per example) and output[m,n]. A matvec is the n=1 case.
//! GGUF rows are contiguous whole blocks, with no row padding or alignment
//! requirement. Output must be disjoint from all operands, including bias.
//! Each cell is reduced left-to-right by one worker. On any failure discard
//! the entire output: even cancelled jobs have drained, but can be partial.
const std = @import("std");
const workers = @import("threadpool.zig");
const DataType = @import("tensor.zig").DataType;
const quant = @import("quant.zig");
const Q4 = quant.Layout(.Q4_0);
const Q6 = quant.Layout(.Q6_K);
const Q8 = quant.Layout(.Q8_0);

pub const hexagon = @import("hexagon/fastrpc.zig");
pub const Error = workers.RunError || hexagon.Error;
pub const Shape = hexagon.Shape;

pub const Q8Fallback = union(enum) {
    fail,
    /// Record the reason for using the strict CPU kernel. The caller owns
    /// this slot; each configured Q8 product resets it before dispatch.
    cpu: *?hexagon.Error,
};

pub const Execution = struct {
    pool: ?*workers.Pool = null,
    cancel: ?*const workers.CancelToken = null,
    /// Cached weights must stay immutable until clearWeights() or close().
    q8_backend: ?*hexagon.Backend = null,
    q8_fallback: Q8Fallback = .fail,
};

// Initial scheduling policy in multiply-accumulates, not target measurements.
pub const parallel_min_macs = 32 * 1024;
pub const target_tile_macs = 2048;
pub const q4_block_len = Q4.block_len;
pub const q4_block_bytes = Q4.block_bytes;
pub const q6_block_len = Q6.block_len;
pub const q6_block_bytes = Q6.block_bytes;
pub const q8_block_len = Q8.block_len;
pub const q8_block_bytes = Q8.block_bytes;

/// weights[output.len, input.len] x input[input.len]
pub fn matvecF32(exec: Execution, weights: []const f32, input: []const f32, output: []f32) Error!void {
    return matmulF32(exec, weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
}

/// lhs[m,k] x rhs[k,n] -> output[m,n]. Output cannot alias either operand.
pub fn matmulF32(exec: Execution, lhs: []const f32, rhs: []const f32, output: []f32, shape: Shape) Error!void {
    return matmulF32WithBias(exec, lhs, rhs, output, shape, null);
}

/// Broadcast bias[m] across the n columns, after the strict f32 reduction.
pub fn matmulF32WithBias(exec: Execution, lhs: []const f32, rhs: []const f32, output: []f32, shape: Shape, bias: ?[]const f32) Error!void {
    return Product(.F32).run(exec, lhs, rhs, output, shape, bias);
}

pub fn matvecQ4_0(exec: Execution, weights: []const u8, input: []const f32, output: []f32) Error!void {
    return matmulQ4_0(exec, weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
}

pub fn matvecQ6_K(exec: Execution, weights: []const u8, input: []const f32, output: []f32) Error!void {
    return matmulQ6_K(exec, weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
}

/// GGUF Q8_0 weights are borrowed bytes, including the little-endian f16
/// scale before each group of 32 signed codes. CPU execution needs no copy.
pub fn matvecQ8_0(exec: Execution, weights: []const u8, input: []const f32, output: []f32) Error!void {
    return matmulQ8_0(exec, weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
}

pub fn matmulQ4_0(exec: Execution, weights: []const u8, rhs: []const f32, output: []f32, shape: Shape) Error!void {
    return Product(.Q4_0).run(exec, weights, rhs, output, shape, null);
}

pub fn matmulQ6_K(exec: Execution, weights: []const u8, rhs: []const f32, output: []f32, shape: Shape) Error!void {
    return Product(.Q6_K).run(exec, weights, rhs, output, shape, null);
}

pub fn matmulQ8_0(exec: Execution, weights: []const u8, rhs: []const f32, output: []f32, shape: Shape) Error!void {
    if (exec.q8_backend) |backend| {
        if (exec.q8_fallback == .cpu) exec.q8_fallback.cpu.* = null;
        if (backend.matmulCancelable(weights, rhs, output, shape, exec.cancel)) |_| {
            return;
        } else |err| switch (err) {
            error.Unavailable, error.UnsupportedShape, error.RpcFailure, error.RpcTimeout, error.InvalidReply => switch (exec.q8_fallback) {
                .fail => return err,
                .cpu => |reason| reason.* = err,
            },
            else => return err,
        }
    }
    return Product(.Q8_0).run(exec, weights, rhs, output, shape, null);
}

pub fn dotQ4_0(row: []const u8, input: []const f32) Error!f32 {
    return Q4.dot(row, input);
}

pub fn dotQ6_K(row: []const u8, input: []const f32) Error!f32 {
    return Q6.dot(row, input);
}

pub fn dotQ8_0(row: []const u8, input: []const f32) Error!f32 {
    return Q8.dot(row, input);
}

pub fn dequantizeQ4_0(row: []const u8, output: []f32) Error!void {
    return Q4.dequantize(row, output);
}

pub fn dequantizeQ6_K(row: []const u8, output: []f32) Error!void {
    return Q6.dequantize(row, output);
}

pub fn dequantizeQ8_0(row: []const u8, output: []f32) Error!void {
    return Q8.dequantize(row, output);
}

fn Product(comptime dtype: DataType) type {
    return struct {
        const Self = @This();
        const Weight = if (dtype == .F32) f32 else u8;
        const dot_rows: usize = if (dtype == .F32) 1 else quant.Layout(dtype).dot_rows;

        lhs: []const Weight,
        rhs: []const f32,
        output: []f32,
        bias: ?[]const f32,
        stride: usize,
        n: usize,
        invalid: std.atomic.Value(bool) = .init(false),

        fn run(exec: Execution, lhs: []const Weight, rhs: []const f32, output: []f32, shape: Shape, bias: ?[]const f32) Error!void {
            if (shape.m == 0 or shape.k == 0 or shape.n == 0) return error.InvalidShape;
            const stride = if (dtype == .F32) shape.k else try quant.Layout(dtype).rowBytes(shape.k);
            const left_count = try std.math.mul(usize, shape.m, stride);
            const right_count = try std.math.mul(usize, shape.k, shape.n);
            const count = try std.math.mul(usize, shape.m, shape.n);
            const macs = try std.math.mul(usize, count, shape.k);
            if (lhs.len != left_count or rhs.len != right_count or output.len != count) return error.InvalidShape;
            try quant.disjoint(output, std.mem.sliceAsBytes(lhs));
            try quant.disjoint(output, std.mem.sliceAsBytes(rhs));
            if (bias) |b| {
                if (b.len != shape.m) return error.InvalidShape;
                try quant.disjoint(output, std.mem.sliceAsBytes(b));
            }

            var job = Self{ .lhs = lhs, .rhs = rhs, .output = output, .bias = bias, .stride = stride, .n = shape.n };
            // Tile contiguous matvecs in whole SIMD groups. On heterogeneous
            // ARM cores, forcing wide rows into four-row tiles can leave too
            // few batches to steal. Keep single-row tiles in that case.
            var group = if (shape.n == 1 and shape.m >= dot_rows) dot_rows else 1;
            if (@import("builtin").cpu.arch == .aarch64 and dot_rows > 1 and shape.k > target_tile_macs / dot_rows) {
                if (exec.pool) |pool| {
                    const min_groups_per_thread = 32;
                    if (pool.spawned != 0 and shape.m / dot_rows < min_groups_per_thread * (pool.spawned + 1)) group = 1;
                }
            }
            const grain = if (macs < parallel_min_macs) count else @max(1, target_tile_macs / shape.k / group) * group;
            if (exec.pool) |pool| {
                try pool.run(count, grain, &job, tile, exec.cancel);
            } else {
                try workers.runSerial(count, grain, &job, tile, exec.cancel);
            }
            if (job.invalid.load(.monotonic)) return error.NonFinite;
        }

        fn cell(self: *const Self, index: usize) f32 {
            @setFloatMode(.strict);
            const row = index / self.n;
            const lhs = self.lhs[row * self.stride ..][0..self.stride];
            const column = self.rhs[index % self.n ..];
            var sum: f32 = 0;
            if (dtype == .F32) {
                for (lhs, 0..) |x, i| sum += x * column[i * self.n];
            } else {
                sum = quant.Layout(dtype).dotColumnUnchecked(lhs, column, self.n);
            }
            if (self.bias) |b| sum += b[row];
            return sum;
        }

        fn store(self: *Self, index: usize, value: f32) bool {
            // Strict arithmetic propagates an invalid operand through
            // the dot, so the final check covers inputs and overflow.
            if (!std.math.isFinite(value)) {
                self.invalid.store(true, .monotonic);
                return false;
            }
            self.output[index] = value;
            return true;
        }

        fn tile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
            const self: *Self = @ptrCast(@alignCast(raw));
            if (self.invalid.load(.monotonic)) return;
            var i = begin;
            if (dot_rows > 1 and self.n == 1 and self.bias == null) {
                while (end - i >= dot_rows) : (i += dot_rows) {
                    const rows = self.lhs[i * self.stride ..];
                    const values = quant.Layout(dtype).dotRowsUnchecked(rows, self.rhs, self.stride);
                    for (values, 0..) |value, lane| {
                        if (!self.store(i + lane, value)) return;
                    }
                }
            }
            while (i < end) : (i += 1) {
                if (!self.store(i, self.cell(i))) return;
            }
        }
    };
}

test "Q8 offload requires explicit CPU fallback and reports placement failures" {
    var backend: hexagon.Backend = .{};
    var exec: Execution = .{ .q8_backend = &backend };
    var weights: [q8_block_bytes]u8 = @splat(0);
    weights[1] = 0xbc;
    weights[2] = 0x80;
    const input: [32]f32 = @splat(2);
    var output = [_]f32{17};
    try std.testing.expectError(error.Unavailable, matvecQ8_0(exec, &weights, &input, &output));
    try std.testing.expectEqual(17.0, output[0]);
    var reason: ?hexagon.Error = null;
    exec.q8_fallback = .{ .cpu = &reason };
    try matvecQ8_0(exec, &weights, &input, &output);
    try std.testing.expectEqual(error.Unavailable, reason.?);
    try std.testing.expectEqual(256.0, output[0]);
    var cancel: workers.CancelToken = .{};
    cancel.cancel();
    exec.cancel = &cancel;
    try std.testing.expectError(error.Cancelled, matvecQ8_0(exec, &weights, &input, &output));
    try std.testing.expect(reason == null);
    exec.cancel = null;
    weights[1] = 0x7c;
    try std.testing.expectError(error.NonFinite, matvecQ8_0(exec, &weights, &input, &output));
    try std.testing.expect(reason == null);
    try std.testing.expectEqual(256.0, output[0]);
}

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

test "F32 bias is added per output row after the complete dot" {
    const shape: Shape = .{ .m = 2, .k = 2, .n = 3 };
    const lhs = [_]f32{ 16777216, -16777216, 1, 2 };
    const rhs = [_]f32{ 1, 1, 1, 1, 0, -1 };
    var output: [6]f32 = @splat(7);
    try std.testing.expectError(error.InvalidShape, matmulF32WithBias(.{}, &lhs, &rhs, &output, shape, &.{1}));
    try std.testing.expectError(error.AliasedOutput, matmulF32WithBias(.{}, &lhs, &rhs, &output, shape, output[3..5]));
    try std.testing.expectEqualSlices(f32, &.{ 7, 7, 7, 7, 7, 7 }, &output);
    try matmulF32WithBias(.{}, &lhs, &rhs, &output, shape, &.{ 1, -4 });
    try std.testing.expectEqualSlices(f32, &.{ 1, 16777216, 33554432, -1, -3, -5 }, &output);
    try std.testing.expectError(error.NonFinite, matmulF32WithBias(.{}, &lhs, &rhs, &output, shape, &.{ 1, std.math.nan(f32) }));
    const max = std.math.floatMax(f32);
    try std.testing.expectError(error.NonFinite, matmulF32WithBias(.{}, &.{max}, &.{1}, output[0..1], .{ .m = 1, .k = 1, .n = 1 }, &.{max}));
}

const quantized_cases = .{
    .{ .dtype = DataType.Q4_0, .dot = dotQ4_0, .dequantize = dequantizeQ4_0, .matvec = matvecQ4_0, .matmul = matmulQ4_0 },
    .{ .dtype = DataType.Q6_K, .dot = dotQ6_K, .dequantize = dequantizeQ6_K, .matvec = matvecQ6_K, .matmul = matmulQ6_K },
    .{ .dtype = DataType.Q8_0, .dot = dotQ8_0, .dequantize = dequantizeQ8_0, .matvec = matvecQ8_0, .matmul = matmulQ8_0 },
};

test "unaligned quantized rows preserve block scales and strided RHS columns" {
    inline for (quantized_cases) |case| {
        const layout = quant.Layout(case.dtype);
        const k = 2 * layout.block_len;
        var storage: [1 + 4 * layout.block_bytes]u8 align(4) = @splat(0);
        const weights = storage[1..];
        // Every block stores -4 in the first half, +2 in the second.
        // The two rows have block scales (0.5, -2) and (0, 1).
        for ([_]u8{ 0x38, 0xc0, 0, 0x3c }, 0..) |scale, i| {
            const block = weights[i * layout.block_bytes ..][0..layout.block_bytes];
            switch (case.dtype) {
                .Q4_0 => @memset(block[2..], 0xa4),
                .Q6_K => {
                    @memset(block[0..64], 0xcc);
                    @memset(block[64..128], 0x22);
                    @memset(block[128..160], 0x55);
                    @memset(block[160..192], 0xaa);
                    @memset(block[192..208], 1);
                },
                .Q8_0 => {
                    @memset(block[2..18], 0xfc);
                    @memset(block[18..34], 2);
                },
                else => unreachable,
            }
            block[if (case.dtype == .Q6_K) 209 else 1] = scale;
        }
        var input: [k]f32 = @splat(0);
        var rhs: [k * 2]f32 = @splat(0);
        for ([_]usize{ 0, k / 2 - 1, k / 2, k - 1 }, [_]f32{ 1, 2, 3, 4 }, [_]f32{ -3, 1, 1, -1 }) |i, a, b| {
            input[i] = a;
            rhs[i * 2] = a;
            rhs[i * 2 + 1] = b;
        }
        var output: [4]f32 = undefined;
        try std.testing.expectEqual(8.0, try case.dot(weights[0 .. 2 * layout.block_bytes], &input));
        try case.matvec(.{}, weights, &input, output[0..2]);
        try std.testing.expectEqualSlices(f32, &.{ 8, -4 }, output[0..2]);
        try case.matmul(.{}, weights, &rhs, &output, .{ .m = 2, .k = k, .n = 2 });
        try std.testing.expectEqualSlices(f32, &.{ 8, 19, -4, -6 }, &output);
    }
}

test "contiguous Q4_0 and Q8_0 rows match strict strided dots through the final partial tile" {
    try checkContiguousRows(9, 3);
    // Wide rows cross the parallel threshold with only a few groups.
    try checkContiguousRows(17, 65);
}

test "four-worker Q4_0 and Q8_0 row groups match serial and scalar dots bit for bit" {
    // Enough wide rows for 32 four-row groups per worker plus a tail.
    try checkContiguousRows(513, 64);
}

fn checkContiguousRows(comptime m: usize, comptime blocks: usize) !void {
    const k = blocks * 32;
    var prng = std.Random.DefaultPrng.init(0xad4f);
    const random = prng.random();
    var input: [1 + k]f32 align(32) = undefined;
    var strided: [2 * k]f32 = @splat(std.math.nan(f32));
    for (input[1..], 0..) |*x, i| {
        x.* = @as(f32, @floatFromInt(random.int(i16))) / 997;
        strided[2 * i] = x.*;
    }

    inline for (quantized_cases) |case| {
        if (case.dtype == .Q6_K) continue;
        const layout = quant.Layout(case.dtype);
        const stride = blocks * layout.block_bytes;
        const storage = try std.testing.allocator.alignedAlloc(u8, .@"4", 1 + m * stride);
        defer std.testing.allocator.free(storage);
        const weights = storage[1..];
        random.bytes(weights);
        for (0..m * blocks) |i| {
            const scales = [_]u16{ 0xbc01, 0, 1, 0x3555, 0x7bff };
            std.mem.writeInt(u16, weights[i * layout.block_bytes ..][0..2], scales[i % scales.len], .little);
        }
        var output: [m]f32 = undefined;
        try case.matvec(.{}, weights, input[1..], &output);
        for (output, 0..) |value, i| {
            const row = weights[i * stride ..][0..stride];
            const expected = layout.dotColumnUnchecked(row, &strided, 2);
            const bits: u32 = @bitCast(expected);
            try std.testing.expectEqual(bits, @as(u32, @bitCast(try case.dot(row, input[1..]))));
            try std.testing.expectEqual(bits, @as(u32, @bitCast(value)));
        }
        if (m * k >= parallel_min_macs) {
            var pool: workers.Pool = undefined;
            try pool.init(std.testing.io, 4);
            defer pool.deinit();
            var pooled: [m]f32 = undefined;
            try case.matvec(.{ .pool = &pool }, weights, input[1..], &pooled);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&output), std.mem.asBytes(&pooled));
        }
        weights[2 * stride + 1] = 0x7c;
        output[2] = 42;
        try std.testing.expectError(error.NonFinite, case.matvec(.{}, weights, input[1..], &output));
        try std.testing.expectEqual(42.0, output[2]);
    }
}

test "quantized products reject partial rows, overflow, overlap and cancellation before writing" {
    var token: workers.CancelToken = .{};
    token.cancel();
    inline for (quantized_cases) |case| {
        const layout = quant.Layout(case.dtype);
        const k = layout.block_len;
        const weights: [2 * layout.block_bytes]u8 = @splat(0);
        var input: [k]f32 = @splat(1);
        var output = [_]f32{ 11, 12 };
        try std.testing.expectError(error.InvalidShape, case.matvec(.{}, weights[1..], &input, &output));
        try std.testing.expectError(error.InvalidShape, case.matvec(.{}, &weights, input[0 .. k - 1], &output));
        try std.testing.expectError(error.InvalidShape, case.matmul(.{}, &weights, &input, &output, .{ .m = 2, .k = k / 2, .n = 2 }));
        try std.testing.expectError(error.InvalidShape, case.matmul(.{}, &weights, &input, &output, .{ .m = 2, .k = k, .n = 0 }));
        try std.testing.expectError(error.Overflow, case.matmul(.{}, &weights, &input, &output, .{ .m = std.math.maxInt(usize), .k = k, .n = 1 }));
        try std.testing.expectError(error.AliasedOutput, case.matvec(.{}, &weights, &input, input[k - 2 ..]));
        var shared: [k]f32 = @splat(5);
        const bytes = std.mem.asBytes(&shared);
        try std.testing.expectError(error.AliasedOutput, case.matvec(.{}, bytes[1..][0..weights.len], &input, shared[0..2]));
        try std.testing.expectError(error.AliasedOutput, case.dequantize(bytes[1..][0..layout.block_bytes], &shared));
        try std.testing.expectError(error.Cancelled, case.matvec(.{ .cancel = &token }, &weights, &input, &output));
        try std.testing.expectEqualSlices(f32, &.{ 11, 12 }, &output);
        try std.testing.expectEqual(5.0, shared[0]);
        try std.testing.expectEqual(1.0, input[k - 1]);
    }
}

test "quantized products reject nonfinite scales, inputs and sums without storing them" {
    inline for (quantized_cases) |case| {
        const layout = quant.Layout(case.dtype);
        const d = if (case.dtype == .Q6_K) 208 else 0;
        var block: [layout.block_bytes]u8 = @splat(0x11);
        var input: [layout.block_len]f32 = @splat(1);
        var output = [_]f32{42};
        for ([_]u16{ 0x7e00, 0xfc00 }) |bad| {
            std.mem.writeInt(u16, block[d..][0..2], bad, .little);
            try std.testing.expectError(error.NonFinite, case.dequantize(&block, &input));
            try std.testing.expectError(error.NonFinite, case.dot(&block, &input));
            try std.testing.expectError(error.NonFinite, case.matvec(.{}, &block, &input, &output));
        }
        std.mem.writeInt(u16, block[d..][0..2], 0, .little);
        input[0] = std.math.inf(f32);
        try std.testing.expectError(error.NonFinite, case.dot(&block, &input));
        try std.testing.expectError(error.NonFinite, case.matvec(.{}, &block, &input, &output));
        std.mem.writeInt(u16, block[d..][0..2], 0x3c00, .little);
        input[0] = std.math.floatMax(f32);
        try std.testing.expectError(error.NonFinite, case.dot(&block, &input));
        try std.testing.expectError(error.NonFinite, case.matvec(.{}, &block, &input, &output));
        try std.testing.expectEqual(42.0, output[0]);
    }
}

test "1/2/4-thread quantized products match strict dense reductions bit for bit" {
    const m = 129;
    const k = 256;
    const n = 3;
    const shape: Shape = .{ .m = m, .k = k, .n = n };
    var rhs: [k * n]f32 = undefined;
    for (&rhs, 0..) |*x, i| x.* = (@as(f32, @floatFromInt(i % 29)) - 14) / 11;
    var dense: [m * k]f32 = undefined;
    var vector: [m]f32 = undefined;
    var matrix: [m * n]f32 = undefined;
    var output: [m * n]f32 = undefined;
    inline for (quantized_cases) |case| {
        const layout = quant.Layout(case.dtype);
        const stride = (k / layout.block_len) * layout.block_bytes;
        const d = if (case.dtype == .Q6_K) 208 else 0;
        var weights: [m * stride]u8 = undefined;
        for (&weights, 0..) |*byte, i| byte.* = @truncate(i * 73 + i / 19);
        for (0..weights.len / layout.block_bytes) |i| {
            const start = i * layout.block_bytes + d;
            std.mem.writeInt(u16, weights[start..][0..2], @intCast(0x3001 + i), .little);
        }
        for (0..m) |i| try case.dequantize(weights[i * stride ..][0..stride], dense[i * k ..][0..k]);
        try matvecF32(.{}, &dense, rhs[0..k], &vector);
        try matmulF32(.{}, &dense, &rhs, &matrix, shape);
        for ([_]usize{ 1, 2, 4 }) |threads| {
            var pool: workers.Pool = undefined;
            try pool.init(std.testing.io, threads);
            defer pool.deinit();
            const exec: Execution = .{ .pool = &pool };
            try case.matvec(exec, &weights, rhs[0..k], output[0..m]);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&vector), std.mem.sliceAsBytes(output[0..m]));
            try case.matmul(exec, &weights, &rhs, &output, shape);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&matrix), std.mem.asBytes(&output));
            var token: workers.CancelToken = .{};
            token.cancel();
            @memset(&output, 47);
            try std.testing.expectError(error.Cancelled, case.matmul(.{ .pool = &pool, .cancel = &token }, &weights, &rhs, &output, shape));
            for (output) |value| try std.testing.expectEqual(47.0, value);
        }
    }
}
