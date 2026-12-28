//! Allocation-free NeuTTS projections over borrowed GGUF weights.
const std = @import("std");
const gguf = @import("../gguf.zig");
const ops = @import("../ops.zig");
const quant = @import("../quant.zig");
const tensor = @import("../tensor.zig");
const threadpool = @import("../threadpool.zig");
const testing = std.testing;

fn testFile(bytes: []align(std.heap.page_size_min) const u8) gguf.Model {
    var g: gguf.Model = undefined;
    g.mapping = bytes;
    g.tensors = .empty;
    return g;
}

test "NeuTTS Q8 projections use independent half scales, signed codes and ties to even" {
    var bytes: [136]u8 align(std.heap.page_size_min) = @splat(0);
    const blocks = std.mem.bytesAsSlice([34]u8, &bytes);
    blocks[0][1] = 0x38; // 0.5
    blocks[0][2] = 3;
    blocks[0][2 + 7] = 0xfc;
    blocks[0][2 + 16] = 0xfe;
    blocks[0][2 + 31] = 1;
    blocks[1][1] = 0xb4; // -0.25
    blocks[1][2] = 1;
    blocks[1][3] = 0xfd;
    blocks[1][33] = 2;
    blocks[2][2] = 127; // zero scale
    blocks[3][1] = 0x40; // 2
    blocks[3][3] = 3;
    blocks[3][33] = 0xff;
    var g = testFile(&bytes);
    defer g.tensors.deinit(testing.allocator);
    try g.tensors.put(testing.allocator, "w", .{ .dims = &.{ 64, 2 }, .dtype = .Q8_0, .offset = 0, .byte_len = bytes.len });
    const w = try Matrix.init(&g, "w", 64, 2);
    var x: [64]f32 = @splat(0);
    var out: [2]f32 = @splat(99);
    w.mul(&x, &out);
    try testing.expectEqualSlices(f32, &.{ 0, 0 }, &out);
    x[0] = 1;
    x[7] = -0.25;
    x[16] = 0.17;
    x[31] = -1;
    x[32] = 127;
    x[33] = 2.5;
    x[63] = -3.5;
    w.mul(&x, &out);
    // Integer dots 338 and 113. Binary16 rounds 1/127 to 0.00787353515625.
    try testing.expectEqualSlices(f32, &.{ 169 * 0.00787353515625 - 28.25, 20 }, &out);
    w.row(1, &x);
    try testing.expectEqual(0, x[0]);
    try testing.expectEqual(6, x[33]);
    try testing.expectEqual(-2, x[63]);
}

test "NeuTTS full-width Q8 dot widens before reduction and surfaces unrepresentable scales" {
    var bytes: [64 * 34]u8 align(std.heap.page_size_min) = @splat(0x80);
    for (0..64) |i| bytes[34 * i ..][0..2].* = .{ 0, 0x3c };
    var g = testFile(&bytes);
    defer g.tensors.deinit(testing.allocator);
    try g.tensors.put(testing.allocator, "w", .{ .dims = &.{ 2048, 1 }, .dtype = .Q8_0, .offset = 0, .byte_len = bytes.len });
    const w = try Matrix.init(&g, "w", 2048, 1);
    var x: [2048]f32 = @splat(-127);
    var out: [1]f32 = undefined;
    w.mul(&x, &out);
    try testing.expectEqual(2048 * 128 * 127, out[0]);
    @memset(&x, 1e-12);
    w.mul(&x, &out);
    try testing.expectEqual(0, out[0]);
    for ([_]f32{ -std.math.floatMax(f32), std.math.inf(f32), std.math.nan(f32) }) |bad| {
        x[2047] = bad;
        out[0] = 0;
        w.mul(&x, &out);
        try testing.expect(!std.math.isFinite(out[0]));
    }
}

test "NeuTTS Q8 complete tiles and tails match scalar block sums bit for bit" {
    @setFloatMode(.strict);
    var prng = std.Random.DefaultPrng.init(0x8132);
    const random = prng.random();
    var weights: [11 * (max_input / Q8.block_len)]Block = undefined;
    random.bytes(std.mem.sliceAsBytes(&weights));
    for (&weights) |*w| std.mem.writeInt(u16, w[0..2], (random.int(u16) & 0x83ff) | 0x3400, .little);
    var x: [max_input]f32 = undefined;
    for (&x) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 300;
    @memset(x[0..32], -127);
    @memset(x[32..64], 127);
    @memset(weights[0][2..], 0x80);
    @memset(weights[1][2..], 0x7f);

    for ([_]usize{ 96, max_input }, [_]usize{ 8, 11 }) |width, rows| {
        const stride = width / Q8.block_len;
        var expected: [11]f32 = @splat(0);
        for (0..stride) |j| {
            const a = try quant.Activation.pack(x[j * 32 ..][0..32]);
            const activation: [32]i8 = @bitCast(a.codes);
            for (expected[0..rows], 0..) |*sum, i| {
                const w = &weights[i * stride + j];
                const codes: [32]i8 = @bitCast(w[2..].*);
                var dot: i32 = 0;
                for (codes, activation) |q, v| dot += @as(i32, q) * v;
                sum.* += @as(f32, @floatFromInt(dot)) * (scale(w) * a.d);
            }
        }
        var out: [11]f32 = @splat(std.math.nan(f32));
        mulQ8(weights[0 .. rows * stride], x[0..width], out[0..rows]);
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected[0..rows]), std.mem.sliceAsBytes(out[0..rows]));
    }
}

fn expectBatches(w: Matrix, inputs: []const f32) !void {
    var expected: [batch_rows * 5]f32 = undefined;
    for (0..batch_rows) |r| {
        w.mul(inputs[r * w.input ..][0..w.input], expected[r * w.output ..][0..w.output]);
    }
    for (1..batch_rows + 1) |count| {
        var storage: [expected.len + 2]f32 = @splat(-123);
        const out = storage[1..][0 .. count * w.output];
        w.mulBatch(inputs[0 .. count * w.input], out, count);
        try testing.expectEqual(-123, storage[0]);
        try testing.expectEqual(-123, storage[1 + out.len]);
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected[0..out.len]), std.mem.sliceAsBytes(out));
    }
}

test "NeuTTS Q8 batches match each mul bit for bit across signed extremes and odd block counts" {
    var prng = std.Random.DefaultPrng.init(0xb875);
    const random = prng.random();
    var weights: [5 * (max_input / Q8.block_len)]Block = undefined;
    random.bytes(std.mem.sliceAsBytes(&weights));
    const scales = [_]u16{ 0x3555, 0xc001, 0x0000, 0x8001, 0x3157, 0x7bff, 0xb4a1 };
    for (&weights, 0..) |*w, i| std.mem.writeInt(u16, w[0..2], scales[i % scales.len], .little);
    @memset(weights[0][2..], 0x80);
    @memset(weights[1][2..], 0x7f);
    var inputs: [batch_rows * max_input]f32 = undefined;
    for (&inputs) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 300;
    for ([_]usize{ 32, 96, 160, max_input }) |width| {
        @memset(inputs[0..32], -127);
        @memset(inputs[width..][0..32], 127);
        const w: Matrix = .{ .input = width, .output = 5, .weights = .{ .q8 = weights[0 .. 5 * width / Q8.block_len] } };
        try expectBatches(w, inputs[0 .. batch_rows * width]);
    }
}

test "NeuTTS Q8 batches isolate zero, underflow, overflow and nonfinite activation rows" {
    const width = 96;
    var weights: [5 * (width / Q8.block_len)]Block = @splat(@splat(0x80));
    for (&weights) |*w| w[0..2].* = .{ 0, 0x3c };
    const w: Matrix = .{ .input = width, .output = 5, .weights = .{ .q8 = &weights } };
    var inputs: [batch_rows * width]f32 = @splat(127);
    @memset(inputs[width .. 2 * width], 0);
    @memset(inputs[3 * width .. 4 * width], 1e-12);
    inputs[6 * width + 33] = -std.math.floatMax(f32);
    @memset(inputs[7 * width ..], -127);
    try expectBatches(w, &inputs);
    inputs[4 * width] = std.math.nan(f32);
    inputs[3 * width - 1] = -std.math.inf(f32);
    try expectBatches(w, &inputs);
}

test "NeuTTS dense batches preserve short rows and per-output overflow checks" {
    const weights = [_]f32{ 0.5, 1, 0, -2, 0, 1, 0, -1, 0.25 };
    const w: Matrix = .{ .input = 3, .output = 3, .weights = .{ .dense = &weights } };
    var inputs: [batch_rows * 3]f32 = undefined;
    for (&inputs, 0..) |*v, i| v.* = @as(f32, @floatFromInt(i)) / 11;
    inputs[3] = std.math.floatMax(f32);
    inputs[17] = std.math.nan(f32);
    try expectBatches(w, &inputs);
}

test "NeuTTS pooled Q8 and dense projections match serial dots across row and batch tails" {
    const rows = 257;
    const width = 17 * Q8.block_len;
    var prng = std.Random.DefaultPrng.init(0x489e);
    const random = prng.random();
    var blocks: [rows * (width / Q8.block_len)]Block = undefined;
    random.bytes(std.mem.sliceAsBytes(&blocks));
    for (&blocks) |*w| std.mem.writeInt(u16, w[0..2], (random.int(u16) & 0x83ff) | 0x3400, .little);
    var dense: [rows * (width + 1)]f32 = undefined;
    for (&dense) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 300;

    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    const exec: Execution = .{ .pool = &pool };
    for ([_]Matrix{
        .{ .input = width, .output = rows, .weights = .{ .q8 = &blocks } },
        .{ .input = width + 1, .output = rows, .weights = .{ .dense = &dense } },
    }) |w| {
        var inputs: [batch_rows * (width + 1)]f32 = undefined;
        const x = inputs[0 .. batch_rows * w.input];
        for (x) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 300;
        var expected: [batch_rows * rows]f32 = undefined;
        for (0..batch_rows) |r| w.mul(x[r * w.input ..][0..w.input], expected[r * rows ..][0..rows]);
        for (1..batch_rows + 1) |count| {
            var storage: [expected.len + 2]f32 = @splat(-123);
            const out = storage[1..][0 .. count * rows];
            if (count == 1) {
                try exec.mul(w, x[0..w.input], out);
            } else {
                try exec.mulBatch(w, x[0 .. count * w.input], out, count);
            }
            try testing.expectEqual(-123, storage[0]);
            try testing.expectEqual(-123, storage[1 + out.len]);
            try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected[0..out.len]), std.mem.sliceAsBytes(out));
        }
        x[2 * w.input + 33] = std.math.nan(f32);
        x[x.len - 1] = std.math.floatMax(f32);
        var actual: [expected.len]f32 = undefined;
        w.mulBatch(x, &expected, batch_rows);
        try exec.mulBatch(w, x, &actual, batch_rows);
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(&expected), std.mem.sliceAsBytes(&actual));
    }
}

test "NeuTTS execution honors cancellation and propagates rejected pool submissions" {
    const width = 256;
    const rows = 257;
    const weights: [rows * (width / Q8.block_len)]Block = @splat(@splat(1));
    const large: Matrix = .{ .input = width, .output = rows, .weights = .{ .q8 = &weights } };
    const dense: [33 * width]f32 = @splat(1);
    const small: Matrix = .{ .input = width, .output = 33, .weights = .{ .dense = &dense } };
    const inputs: [batch_rows * width]f32 = @splat(1);
    var outputs: [batch_rows * rows]f32 = @splat(-123);
    var token: threadpool.CancelToken = .{};
    token.cancel();
    const serial: Execution = .{ .token = &token };
    try testing.expectError(error.Cancelled, serial.mul(small, inputs[0..width], outputs[0..small.output]));

    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 2);
    const exec: Execution = .{ .pool = &pool };
    {
        defer pool.deinit();
        const cancelled: Execution = .{ .pool = &pool, .token = &token };
        try testing.expectError(error.Cancelled, cancelled.mulBatch(large, &inputs, &outputs, batch_rows));
        const Nested = struct {
            exec: Execution,
            matrix: Matrix,
            input: []const f32,
            output: []f32,
            result: threadpool.RunError!void = undefined,

            fn attempt(raw: *anyopaque, _: usize, _: usize, _: usize) void {
                const self: *@This() = @ptrCast(@alignCast(raw));
                self.result = self.exec.mulBatch(self.matrix, self.input, self.output, batch_rows);
            }
        };
        var nested = Nested{ .exec = exec, .matrix = large, .input = &inputs, .output = &outputs };
        try pool.run(1, 1, &nested, Nested.attempt, null);
        try testing.expectError(error.Busy, nested.result);
    }
    try testing.expectError(error.Closed, exec.mulBatch(large, &inputs, &outputs, batch_rows));
    for (outputs) |v| try testing.expectEqual(-123, v);
    try exec.mul(small, inputs[0..width], outputs[0..small.output]);
    for (outputs[0..small.output]) |v| try testing.expectEqual(width, v);
}

test "NeuTTS F32 projections preserve unquantized inputs and GGML row order" {
    const values: [11]f32 align(std.heap.page_size_min) = .{ 0.5, -1, 2.25, 3, 0, -0.5, 0, 0, 0.25, -2, 4 };
    var g = testFile(std.mem.asBytes(&values));
    defer g.tensors.deinit(testing.allocator);
    try g.tensors.put(testing.allocator, "w", .{ .dims = &.{ 3, 2 }, .dtype = .F32, .offset = 0, .byte_len = 24 });
    try g.tensors.put(testing.allocator, "x", .{ .dims = &.{3}, .dtype = .F32, .offset = 32, .byte_len = 12 });
    const w = try Matrix.init(&g, "w", 3, 2);
    var out: [2]f32 = undefined;
    w.mul(try vector(&g, "x", 3), &out);
    try testing.expectEqualSlices(f32, &.{ 11.125, -1.25 }, &out);
    var row: [3]f32 = undefined;
    w.row(1, &row);
    try testing.expectEqualSlices(f32, &.{ 3, 0, -0.5 }, &row);
    try testing.expectError(error.TensorMismatch, Matrix.init(&g, "w", 2, 3));
    try testing.expectError(error.TensorMismatch, vector(&g, "w", 6));
    try testing.expectError(error.TensorMismatch, vector(&g, "x", 2));
}

test "NeuTTS F32 projections match f64 dots for offset rows, complete tiles and tails" {
    const rows = 11;
    var prng = std.Random.DefaultPrng.init(0xad4f);
    const random = prng.random();
    var values: [1 + rows * max_input]f32 align(16) = undefined;
    var input: [1 + max_input]f32 align(16) = undefined;
    var output: [rows + 2]f32 align(16) = @splat(99);
    for (input[1..]) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 32768;
    for (values[1..]) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 524288;

    for ([_]usize{ 1, 15, 16, 17, 31, 32, 63, 96, 512, 1280, max_input }) |width| {
        const x = input[1..][0..width];
        const weights = values[1..][0 .. rows * width];
        // Moving the same row into the output tail must not change its dot.
        @memcpy(weights[(rows - 1) * width ..], weights[0..width]);
        const w: Matrix = .{ .input = width, .output = rows, .weights = .{ .dense = weights } };
        const out = output[1..][0..rows];
        @memset(out, std.math.nan(f32));
        w.mul(x, out);
        try testing.expectEqual(99, output[0]);
        try testing.expectEqual(99, output[rows + 1]);
        try testing.expectEqual(out[0], out[rows - 1]);
        for (out, 0..) |actual, row| {
            var reference: f64 = 0;
            for (weights[row * width ..][0..width], x) |a, b| reference += @as(f64, a) * b;
            try testing.expectApproxEqAbs(reference, @as(f64, actual), 1e-5);
        }
    }
}

test "NeuTTS F32 projections mark overflowing rows and propagate nonfinite inputs" {
    const width = 17;
    var weights: [5 * width]f32 = @splat(0);
    weights[0] = 1;
    weights[width + 15] = 2;
    weights[2 * width + 16] = 1;
    weights[4 * width + 16] = -2;
    const w: Matrix = .{ .input = width, .output = 5, .weights = .{ .dense = &weights } };
    var x: [width]f32 = @splat(0);
    var out: [5]f32 = undefined;
    x[0] = 3;
    x[15] = std.math.floatMax(f32);
    x[16] = std.math.floatMax(f32);
    w.mul(&x, &out);
    try testing.expectEqual(3, out[0]);
    try testing.expect(std.math.isNan(out[1]));
    try testing.expectEqual(std.math.floatMax(f32), out[2]);
    try testing.expectEqual(0, out[3]);
    try testing.expect(std.math.isNan(out[4]));
    for ([_]usize{ 15, 16 }, [_]f32{ std.math.inf(f32), std.math.nan(f32) }) |i, bad| {
        @memset(&x, 0);
        x[i] = bad;
        w.mul(&x, &out);
        for (out) |v| try testing.expect(std.math.isNan(v));
    }
}

test "NeuTTS rejects incomplete, oversized, mistyped and nonfinite weights at bind time" {
    var bytes: [65 * 34]u8 align(std.heap.page_size_min) = @splat(0);
    var g = testFile(&bytes);
    defer g.tensors.deinit(testing.allocator);
    try testing.expectError(error.MissingTensor, Matrix.init(&g, "w", 32, 1));
    try g.tensors.put(testing.allocator, "w", .{ .dims = &.{ 2080, 1 }, .dtype = .Q8_0, .offset = 0, .byte_len = bytes.len });
    const entry = g.tensors.getPtr("w").?;
    try testing.expectError(error.TensorMismatch, Matrix.init(&g, "w", 2080, 1));
    entry.dims = &.{ 16, 2 };
    entry.byte_len = 34;
    try testing.expectError(error.TensorMismatch, Matrix.init(&g, "w", 16, 2));
    entry.dims = &.{ 32, 1 };
    entry.byte_len = 32;
    try testing.expectError(error.TensorMismatch, Matrix.init(&g, "w", 32, 1));
    entry.byte_len = 34;
    bytes[1] = 0x7c;
    try testing.expectError(error.NonFinite, Matrix.init(&g, "w", 32, 1));
    entry.dtype = .F16;
    entry.byte_len = 64;
    try testing.expectError(error.TensorMismatch, Matrix.init(&g, "w", 32, 1));
    entry.dtype = .F32;
    entry.dims = &.{1};
    entry.byte_len = 4;
    std.mem.writeInt(u32, bytes[0..4], 0x7fc00000, .little);
    try testing.expectError(error.NonFinite, vector(&g, "w", 1));
}

test "NeuTTS affine population normalization can overwrite its input" {
    var x = [_]f32{ 0, 0.002 };
    layerNorm(&x, &.{ 2, -3 }, &.{ 0.5, 1.5 }, &x);
    try testing.expectApproxEqAbs(0.5 - 2 / @sqrt(@as(f32, 11)), x[0], 1e-6);
    try testing.expectApproxEqAbs(1.5 - 3 / @sqrt(@as(f32, 11)), x[1], 1e-6);
    x = .{ 7, 7 };
    layerNorm(&x, &.{ 2, -3 }, &.{ 0.5, 1.5 }, &x);
    try testing.expectEqualSlices(f32, &.{ 0.5, 1.5 }, &x);
}

const Q8 = quant.Layout(.Q8_0);
const Block = [Q8.block_bytes]u8;
const max_input = 2048;
const max_blocks = max_input / Q8.block_len;
pub const batch_rows = 8;

fn bind(g: *const gguf.Model, name: []const u8, dims: []const u64) !tensor.TensorView {
    const view = g.findTensor(name) orelse return error.MissingTensor;
    if (!std.mem.eql(u64, view.dims, dims)) return error.TensorMismatch;
    const bytes = view.dtype.byteSizeForShape(dims) catch return error.TensorMismatch;
    if (view.byte_len != bytes) return error.TensorMismatch;
    return view;
}

fn floats(view: tensor.TensorView) ![]const f32 {
    if (view.dtype != .F32) return error.TensorMismatch;
    // GGUF offsets are aligned, and the loader admits only little-endian hosts.
    const values: []const f32 = @alignCast(std.mem.bytesAsSlice(f32, view.data));
    try ops.checkFinite(values);
    return values;
}

pub fn vector(g: *const gguf.Model, name: []const u8, n: usize) ![]const f32 {
    return floats(try bind(g, name, &.{n}));
}

pub const Matrix = struct {
    input: usize,
    output: usize,
    weights: union(enum) {
        dense: []const f32,
        q8: []const Block,
    },

    pub fn init(g: *const gguf.Model, name: []const u8, input: usize, output: usize) !Matrix {
        if (input > max_input) return error.TensorMismatch;
        const view = try bind(g, name, &.{ input, output });
        return .{
            .input = input,
            .output = output,
            .weights = switch (view.dtype) {
                .F32 => .{ .dense = try floats(view) },
                .Q8_0 => blk: {
                    const blocks = std.mem.bytesAsSlice(Block, view.data);
                    for (blocks) |*block| {
                        if (!std.math.isFinite(scale(block))) return error.NonFinite;
                    }
                    break :blk .{ .q8 = blocks };
                },
                else => return error.TensorMismatch,
            },
        };
    }

    pub fn row(self: Matrix, index: usize, out: []f32) void {
        std.debug.assert(index < self.output and out.len == self.input);
        switch (self.weights) {
            .dense => |w| @memcpy(out, w[index * self.input ..][0..self.input]),
            .q8 => |w| {
                const stride = self.input / Q8.block_len;
                const blocks = w[index * stride ..][0..stride];
                Q8.dequantize(std.mem.sliceAsBytes(blocks), out) catch unreachable;
            },
        }
    }

    /// Overwrite a disjoint output. The graph checks finiteness at its boundary.
    pub fn mul(self: Matrix, x: []const f32, out: []f32) void {
        std.debug.assert(x.len == self.input and out.len == self.output);
        switch (self.weights) {
            .dense => |w| mulDense(w, x, out),
            .q8 => |w| mulQ8(w, x, out),
        }
    }

    /// Like count independent mul calls, with disjoint row-major buffers.
    pub fn mulBatch(self: Matrix, inputs: []const f32, outputs: []f32, count: usize) void {
        std.debug.assert(count > 0 and count <= batch_rows);
        std.debug.assert(inputs.len == count * self.input and outputs.len == count * self.output);
        var first: usize = 0;
        if (self.weights == .q8) {
            var scratch: [max_blocks]ActivationTile = undefined;
            const tiles = scratch[0 .. self.input / Q8.block_len];
            while (first + 4 <= count) : (first += 4) {
                if (!self.packTile(tiles, inputs[first * self.input ..])) break;
                self.dotTile(tiles, outputs[first * self.output ..], 0, self.output);
            }
        }
        // Dense, short tails and exceptional inputs retain mul's row-local checks.
        for (first..count) |r| {
            self.mul(inputs[r * self.input ..][0..self.input], outputs[r * self.output ..][0..self.output]);
        }
    }

    fn packTile(self: Matrix, tiles: []ActivationTile, inputs: []const f32) bool {
        for (tiles, 0..) |*tile, k| {
            inline for (0..4) |r| {
                const values = inputs[r * self.input + k * Q8.block_len ..][0..Q8.block_len];
                const a = packActivation(values) orelse return false;
                tile.codes[r] = a.codes;
                tile.d[r] = a.d;
            }
        }
        return true;
    }

    fn dotTile(self: Matrix, tiles: []const ActivationTile, outputs: []f32, begin: usize, end: usize) void {
        @setFloatMode(.strict);
        // A single sequential GGUF stream. Each lane follows one input's
        // original block order, including both multiplies before the add.
        for (begin..end) |i| {
            var sums: Float4 = @splat(0);
            const blocks = self.weights.q8[i * tiles.len ..][0..tiles.len];
            for (blocks, tiles) |*w, *tile| {
                const dots: Float4 = @floatFromInt(tile.dots(loadCodes(w)));
                sums += dots * (@as(Float4, @splat(scale(w))) * tile.d);
            }
            inline for (0..4) |r| outputs[r * self.output + i] = sums[r];
        }
    }
};

/// The caller owns the pool and token. Outputs are usable only on success;
/// run joins every worker before returning, including on cancellation.
pub const Execution = struct {
    pool: ?*threadpool.Pool = null,
    token: ?*const threadpool.CancelToken = null,

    pub fn mul(self: Execution, matrix: Matrix, input: []const f32, output: []f32) threadpool.RunError!void {
        return self.mulBatch(matrix, input, output, 1);
    }

    pub fn mulBatch(self: Execution, matrix: Matrix, inputs: []const f32, outputs: []f32, count: usize) threadpool.RunError!void {
        std.debug.assert(count > 0 and count <= batch_rows);
        std.debug.assert(inputs.len == count * matrix.input and outputs.len == count * matrix.output);
        if (self.token) |token| try token.check();
        if (self.pool) |pool| {
            // A single-token projection streams its weights only once.
            // On little ARM cores waking the pool for every such projection
            // took longer than the work. Prompt tiles amortize that handoff.
            const crossover: usize = if (count < 4) 2 * 1024 * 1024 else 512 * 1024;
            if (inputs.len * matrix.output >= crossover) {
                var job: Projection = .{ .matrix = matrix, .inputs = inputs, .outputs = outputs, .count = count };
                if (matrix.weights == .q8) job.pack();
                // Bound the work between the pool's cancellation checks.
                const grain = @min(32, 16 * 1024 / inputs.len);
                return pool.run(matrix.output, grain, &job, Projection.rows, self.token);
            }
        }
        if (count == 1) matrix.mul(inputs, outputs) else matrix.mulBatch(inputs, outputs, count);
        if (self.token) |token| try token.check();
    }
};

// Pack once on the submitting thread. Each worker owns the same interval of
// output channels in every batch row, never part of a dot product.
const Projection = struct {
    matrix: Matrix,
    inputs: []const f32,
    outputs: []f32,
    count: usize,
    groups: [batch_rows / 4]union(enum) {
        tile: [max_blocks]ActivationTile,
        singles: [4]PackedRow,
    } = undefined,

    fn pack(self: *Projection) void {
        const w = self.matrix;
        var first: usize = 0;
        while (first < self.count) : (first += 4) {
            const group = &self.groups[first / 4];
            const x = self.inputs[first * w.input ..];
            const n = @min(4, self.count - first);
            if (n == 4) {
                group.* = .{ .tile = undefined };
                if (w.packTile(group.tile[0 .. w.input / Q8.block_len], x)) continue;
            }
            // A bad activation must poison only its own batch row.
            group.* = .{ .singles = undefined };
            for (group.singles[0..n], 0..) |*row, r| row.pack(x[r * w.input ..][0..w.input]);
        }
    }

    fn rows(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        const self: *const Projection = @ptrCast(@alignCast(raw));
        const w = self.matrix;
        switch (w.weights) {
            .dense => |weights| for (0..self.count) |r| {
                const x = self.inputs[r * w.input ..][0..w.input];
                mulDense(weights[begin * w.input .. end * w.input], x, self.outputs[r * w.output ..][begin..end]);
            },
            .q8 => |weights| {
                const stride = w.input / Q8.block_len;
                const blocks = weights[begin * stride .. end * stride];
                var first: usize = 0;
                while (first < self.count) : (first += 4) {
                    const out = self.outputs[first * w.output ..];
                    switch (self.groups[first / 4]) {
                        .tile => |*tile| w.dotTile(tile[0..stride], out, begin, end),
                        .singles => |*singles| for (singles[0..@min(4, self.count - first)], 0..) |*row, r| {
                            row.mul(blocks, stride, out[r * w.output ..][begin..end]);
                        },
                    }
                }
            },
        }
    }
};

fn mulDense(weights: []const f32, x: []const f32, out: []f32) void {
    for (out, 0..) |*y, i| {
        const row = weights[i * x.len ..][0..x.len];
        y.* = ops.scaledDot(row, x, 1) catch |err| switch (err) {
            error.NonFinite => std.math.nan(f32),
            else => unreachable,
        };
    }
}

inline fn scale(w: *const Block) f32 {
    return @floatCast(@as(f16, @bitCast(std.mem.readInt(u16, w[0..2], .little))));
}

inline fn packActivation(values: *const [Q8.block_len]f32) ?quant.Activation {
    @setFloatMode(.strict);
    var a = quant.Activation.pack(values) catch |err| switch (err) {
        error.NonFinite => return null,
        else => unreachable,
    };
    // The shared packer preserves f32 on half underflow/overflow. Here
    // the GGML scale must be binary16 even at the ends of its range.
    a.d = @floatCast(@as(f16, @floatCast(a.d)));
    if (!std.math.isFinite(a.d)) return null;
    return a;
}

const Codes = [2]@Vector(16, i8);
const Float4 = @Vector(4, f32);
const Int4 = @Vector(4, i32);

// Two unaligned vector loads. Bitcasting the entire 32-byte payload into
// a pair of vectors makes LLVM reconstruct it byte by byte on Cortex-A53.
inline fn loadCodes(w: *const Block) Codes {
    return .{ @bitCast(w[2..18].*), @bitCast(w[18..34].*) };
}

inline fn productPairs(w: Codes, x: Codes) @Vector(16, i16) {
    const Wide = @Vector(16, i16);
    // Two products fit in i16 (2 * 128 * 127); the whole block needs i32.
    return @as(Wide, @intCast(w[0])) * @as(Wide, @intCast(x[0])) +
        @as(Wide, @intCast(w[1])) * @as(Wide, @intCast(x[1]));
}

inline fn dotCodes(w: Codes, x: Codes) i32 {
    return @reduce(.Add, @as(@Vector(16, i32), @intCast(productPairs(w, x))));
}

const ActivationTile = struct {
    codes: [4]Codes,
    d: Float4,

    inline fn pairSum(a: Int4, b: Int4) Int4 {
        return asm ("addp %[pairs].4s, %[a].4s, %[b].4s"
            : [pairs] "=w" (-> Int4),
            : [a] "w" (a),
              [b] "w" (b),
        );
    }

    inline fn dots(self: *const ActivationTile, w: Codes) Int4 {
        const cpu = @import("builtin").cpu;
        if (cpu.arch == .aarch64 and cpu.has(.aarch64, .neon) and @import("builtin").zig_backend != .stage2_c) {
            // Widen adjacent pairs before adding the halves. Keep all four
            // reductions in NEON registers through the conversion to f32.
            var sums: [4]Int4 = undefined;
            inline for (0..4) |r| {
                const halves: [2]@Vector(8, i16) = @bitCast(productPairs(w, self.codes[r]));
                const lo = asm ("saddlp %[sum].4s, %[half].8h"
                    : [sum] "=w" (-> Int4),
                    : [half] "w" (halves[0]),
                );
                sums[r] = asm ("sadalp %[sum].4s, %[half].8h"
                    : [sum] "=w" (-> Int4),
                    : [_] "0" (lo),
                      [half] "w" (halves[1]),
                );
            }
            return pairSum(pairSum(sums[0], sums[1]), pairSum(sums[2], sums[3]));
        }
        var result: Int4 = undefined;
        inline for (0..4) |r| result[r] = dotCodes(w, self.codes[r]);
        return result;
    }
};

const PackedRow = struct {
    data: [max_blocks]quant.Activation,
    valid: bool,

    fn pack(self: *PackedRow, x: []const f32) void {
        self.valid = false;
        for (self.data[0 .. x.len / Q8.block_len], 0..) |*a, i| {
            const values = x[i * Q8.block_len ..][0..Q8.block_len];
            a.* = packActivation(values) orelse return;
        }
        self.valid = true;
    }

    fn mul(self: *const PackedRow, weights: []const Block, stride: usize, out: []f32) void {
        @setFloatMode(.strict);
        if (!self.valid) return @memset(out, std.math.nan(f32));
        const rhs = self.data[0..stride];
        for (out, 0..) |*y, i| {
            var sum: f32 = 0;
            const blocks = weights[i * stride ..][0..stride];
            for (blocks, rhs) |*w, *a| {
                const dot: f32 = @floatFromInt(dotCodes(loadCodes(w), a.codes));
                sum += dot * (scale(w) * a.d);
            }
            y.* = sum;
        }
    }
};

fn mulQ8(weights: []const Block, x: []const f32, out: []f32) void {
    var row: PackedRow = undefined;
    row.pack(x);
    row.mul(weights, x.len / Q8.block_len, out);
}

pub fn layerNorm(x: []const f32, w: []const f32, b: []const f32, out: []f32) void {
    ops.layerNorm(x, out, x.len, w, b, 1e-5) catch |err| switch (err) {
        error.NonFinite => @memset(out, std.math.nan(f32)),
        else => unreachable,
    };
}
