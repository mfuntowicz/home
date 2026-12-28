//! Row-major projections. Workers own whole output channels, never partial dots.
const std = @import("std");
const cpu = @import("../cpu_dot.zig");
const ops = @import("../ops.zig");
const threadpool = @import("../threadpool.zig");
const testing = std.testing;

test "Nano FP32 unaligned projections preserve scalar order across tiles and tails" {
    @setFloatMode(.strict);
    const width = 259;
    const channels = 17;
    const tokens = 13;
    var bytes: [1 + (channels + 2) * width * 4]u8 align(4) = undefined;
    const weights = std.mem.bytesAsSlice(f32, bytes[1..]);
    var x: [tokens * width]f32 = undefined;
    var random = std.Random.DefaultPrng.init(0x4e41_4e4f);
    for (weights) |*w| w.* = @as(f32, @floatFromInt(random.random().int(i16))) / 30001;
    for (&x) |*v| v.* = @as(f32, @floatFromInt(random.random().int(i16))) / 24001;
    @memset(weights[width..][0..width], 0);
    weights[width..][0..4].* = .{ 0x1p24, 1, -0x1p24, 3 };
    @memset(x[0..4], 1);

    const all = try Matrix.init(testing.allocator, weights, width, channels + 2, .f32);
    const projection = all.rows(1, channels);
    var expected: [tokens * channels]f32 = @splat(0);
    for (&expected, 0..) |*sum, i| {
        const w = weights[(1 + i % channels) * width ..][0..width];
        for (w, x[i / channels * width ..][0..width]) |a, b| sum.* += a * b;
    }
    try testing.expectEqual(3, expected[0]);
    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 3);
    defer pool.deinit();
    var actual: [tokens * channels]f32 = undefined;
    try projection.mul(&x, &actual, &pool, null);
    try testing.expectEqualSlices(f32, &expected, &actual);
    try projection.mul(x[0..width], actual[0..channels], null, null);
    try testing.expectEqualSlices(f32, expected[0..channels], actual[0..channels]);
    var row: [width]f32 = undefined;
    projection.row(channels - 1, &row);
    for (weights[channels * width ..][0..width], row) |a, b| try testing.expectEqual(a, b);
}

test "Nano Q8 paired projections and single-token decode agree on signed groups and odd tails" {
    const width = 67;
    const channels = 5;
    const tokens = 5;
    var weights: [channels + 1][width]f32 = @splat(@splat(0));
    var x: [tokens][width]f32 = @splat(@splat(0));
    // Each group lies exactly on a signed 8-bit grid, with a different scale.
    for (weights[1..], 0..) |*w, i| {
        const sign: f32 = if (i % 2 == 0) 1 else -1;
        w[0] = 128 * sign;
        w[1] = -127 * sign;
        w[63] = @floatFromInt(i);
        w[64..].* = .{ -4 * sign, 0.5, 0.125 };
    }
    for (x[1..], 1..) |*v, i| {
        const sign: f32 = if (i % 2 == 0) 1 else -1;
        v[0] = -64 * sign;
        v[1] = 63.5 * sign;
        v[63] = @floatFromInt(i);
        v[64..].* = .{ 2, -0.5 * sign, 0.25 };
    }
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const flat_weights: *const [(channels + 1) * width]f32 = @ptrCast(&weights);
    const all = try Matrix.init(arena.allocator(), flat_weights, width, channels + 1, .q8);
    const projection = all.rows(1, channels);
    var row: [width]f32 = undefined;
    projection.row(1, &row);
    try testing.expectEqualSlices(f32, &weights[2], &row);
    var batched: [tokens * channels]f32 = undefined;
    const flat_input: *const [tokens * width]f32 = @ptrCast(&x);
    try projection.mul(flat_input, &batched, null, null);
    for (&x, 0..) |*v, t| {
        var single: [channels]f32 = undefined;
        try projection.mul(v, &single, null, null);
        for (weights[1..], 0..) |*w, r| {
            var expected: f32 = 0;
            for (w, v) |a, b| expected += a * b;
            try testing.expectEqual(expected, single[r]);
            try testing.expectEqual(expected, batched[t * channels + r]);
        }
    }
}

test "Nano projections reject invalid shapes and nonfinite values and stop before cancelled work" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var cancel: threadpool.CancelToken = .{};
    cancel.cancel();
    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    for ([_]Precision{ .f32, .q8 }) |precision| {
        const a = arena.allocator();
        try testing.expectError(error.InvalidShape, Matrix.init(a, &.{1}, 0, 1, precision));
        try testing.expectError(error.InvalidShape, Matrix.init(a, &.{1}, 2, std.math.maxInt(usize), precision));
        try testing.expectError(error.NonFinite, Matrix.init(a, &.{ 1, -std.math.inf(f32) }, 2, 1, precision));
        const matrix = try Matrix.init(a, &.{ 2, -1 }, 2, 1, precision);
        var out: [1]f32 = .{-7};
        try testing.expectError(error.Cancelled, matrix.mul(&.{ 1, 2 }, &out, &pool, &cancel));
        try testing.expectError(error.Cancelled, matrix.mul(&.{ 1, 2 }, &out, null, &cancel));
        try testing.expectEqual(-7, out[0]);
        try testing.expectError(error.InvalidShape, matrix.mul(&.{1}, &out, null, null));
        try testing.expectError(error.InvalidShape, matrix.mul(&.{ 1, 2, 3, 4 }, &out, null, null));
        try testing.expectError(error.NonFinite, matrix.mul(&.{ 1, std.math.nan(f32) }, &out, null, null));
        try testing.expectError(error.NonFinite, matrix.mul(&.{ std.math.floatMax(f32), 0 }, &out, null, null));
    }
}

test "Nano projections bound the batch and preserve the last token at maximum width" {
    const width = 7168;
    const weights: [width]f32 = @splat(-1);
    var x: [9 * width]f32 = @splat(1);
    @memset(x[8 * width ..], -2);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    for ([_]Precision{ .f32, .q8 }) |precision| {
        const w = try Matrix.init(arena.allocator(), &weights, width, 1, precision);
        var out: [9]f32 = undefined;
        try w.mul(&x, &out, null, null);
        for (out[0..8]) |value| try testing.expectEqual(-width, value);
        try testing.expectEqual(2 * width, out[8]);

        const tiny = try Matrix.init(arena.allocator(), &.{-1}, 1, 1, precision);
        var batch: [97]f32 = undefined;
        try testing.expectError(error.InvalidShape, tiny.mul(x[0..97], &batch, null, null));
        try tiny.mul(x[0..96], batch[0..96], null, null);
        try testing.expectEqual(-1, batch[95]);
    }
}

pub const Precision = enum { f32, q8 };

const max_input = 7168;
const max_tokens = 96;
const group_size = 64;
const Codes = [group_size]i8;
const F4 = @Vector(4, f32);
const I4 = @Vector(4, i32);

fn groups(width: usize) usize {
    return (width + group_size - 1) / group_size;
}

// Keep scales out of the byte stream so each full group occupies one line.
const Packed = struct {
    codes: []const Codes,
    scales: []const f32,

    fn slice(self: Packed, first: usize, count: usize) Packed {
        return .{
            .codes = self.codes[first..][0..count],
            .scales = self.scales[first..][0..count],
        };
    }
};

pub const Matrix = struct {
    input: usize,
    output: usize,
    weights: union(Precision) {
        f32: []align(1) const f32,
        q8: Packed,
    },

    /// FP32 borrows the mapped tensor. Q8 storage belongs to the model arena.
    pub fn init(a: std.mem.Allocator, values: []align(1) const f32, input: usize, output: usize, precision: Precision) !Matrix {
        if (input == 0 or input > max_input or output == 0 or
            values.len % input != 0 or values.len / input != output) return error.InvalidShape;
        switch (precision) {
            .f32 => {
                _ = try extrema(values);
                return .{ .input = input, .output = output, .weights = .{ .f32 = values } };
            },
            .q8 => {
                const stride = groups(input);
                const codes = try a.alignedAlloc(Codes, .fromByteUnits(64), output * stride);
                errdefer a.free(codes);
                const scales = try a.alloc(f32, codes.len);
                errdefer a.free(scales);
                for (0..output) |i| {
                    try pack(values[i * input ..][0..input], codes[i * stride ..][0..stride], scales[i * stride ..][0..stride]);
                }
                return .{ .input = input, .output = output, .weights = .{ .q8 = .{ .codes = codes, .scales = scales } } };
            },
        }
    }

    pub fn rows(self: *const Matrix, start: usize, count: usize) Matrix {
        std.debug.assert(count != 0 and start <= self.output and count <= self.output - start);
        return .{
            .input = self.input,
            .output = count,
            .weights = switch (self.weights) {
                .f32 => |w| .{ .f32 = w[start * self.input ..][0 .. count * self.input] },
                .q8 => |w| .{ .q8 = w.slice(start * groups(self.input), count * groups(self.input)) },
            },
        };
    }

    pub fn row(self: *const Matrix, id: usize, out: []f32) void {
        std.debug.assert(id < self.output and out.len == self.input);
        switch (self.weights) {
            .f32 => |w| @memcpy(out, w[id * self.input ..][0..self.input]),
            .q8 => |w| {
                const stride = groups(self.input);
                const data = w.slice(id * stride, stride);
                for (data.codes, data.scales, 0..) |*codes, scale, i| {
                    const dst = out[i * group_size .. @min((i + 1) * group_size, out.len)];
                    var j: usize = 0;
                    while (dst.len - j >= 4) : (j += 4) {
                        const q: @Vector(4, i8) = codes[j..][0..4].*;
                        dst[j..][0..4].* = @as(F4, @floatFromInt(q)) * @as(F4, @splat(scale));
                    }
                    while (j < dst.len) : (j += 1) dst[j] = @as(f32, @floatFromInt(codes[j])) * scale;
                }
            },
        }
    }

    /// Project disjoint row-major batches. Discard out on any error.
    pub fn mul(self: *const Matrix, x: []const f32, out: []f32, pool: ?*threadpool.Pool, cancel: ?*const threadpool.CancelToken) !void {
        const count = x.len / self.input;
        if (count == 0 or count > max_tokens or x.len % self.input != 0 or
            out.len % self.output != 0 or out.len / self.output != count) return error.InvalidShape;
        if (cancel) |token| try token.check();
        const src = @intFromPtr(x.ptr);
        const dst = @intFromPtr(out.ptr);
        if (if (src <= dst) dst - src < x.len * 4 else src - dst < out.len * 4) return error.AliasedOutput;
        switch (self.weights) {
            .f32 => |w| {
                try ops.checkFinite(x);
                var job: Dense = .{ .w = w, .x = x, .out = out, .input = self.input, .output = self.output, .tokens = count };
                try dispatch(pool, cancel, self.output, x.len, &job, Dense.run);
            },
            .q8 => |w| try self.mulQ8(w, x, out, count, pool, cancel),
        }
        try ops.checkFinite(out);
    }

    fn mulQ8(self: *const Matrix, w: Packed, x: []const f32, out: []f32, count: usize, pool: ?*threadpool.Pool, cancel: ?*const threadpool.CancelToken) !void {
        // Share one immutable activation panel between all row jobs. Cap the
        // submitting thread's scratch at 59.5 KiB even for the widest input.
        const capacity = 8 * (comptime groups(max_input));
        var codes: [capacity]Codes align(64) = undefined;
        var scales: [capacity]f32 = undefined;
        const stride = groups(self.input);
        const limit = capacity / stride / 2 * 2;
        var first: usize = 0;
        while (first < count) {
            const n = @min(limit, count - first);
            for (0..n) |i| {
                if (cancel) |token| try token.check();
                const src = x[(first + i) * self.input ..][0..self.input];
                try pack(src, codes[i * stride ..][0..stride], scales[i * stride ..][0..stride]);
            }
            var job: Quantized = .{
                .w = w,
                .x = .{ .codes = codes[0 .. n * stride], .scales = scales[0 .. n * stride] },
                .stride = stride,
                .out = out[first * self.output ..][0 .. n * self.output],
                .output = self.output,
                .tokens = n,
            };
            try dispatch(pool, cancel, self.output, n * self.input, &job, Quantized.run);
            first += n;
        }
    }
};

fn dispatch(pool: ?*threadpool.Pool, cancel: ?*const threadpool.CancelToken, channels: usize, span: usize, job: *anyopaque, kernel: threadpool.Kernel) !void {
    // Keep complete SIMD rows together even at a worker boundary.
    const grain = @min(32, @max(4, 65536 / span / 4 * 4));
    if (pool) |p| return p.run(channels, grain, job, kernel, cancel);
    return threadpool.runSerial(channels, grain, job, kernel, cancel);
}

const Extrema = struct { positive: f32, negative: f32 };

// Positive IEEE encodings increase with magnitude. Taking the two signed
// maxima also catches both signs of infinity and every NaN before conversion.
fn extrema(values: []align(1) const f32) !Extrema {
    var high: I4 = @splat(0);
    var low: I4 = @splat(0);
    var i: usize = 0;
    while (values.len - i >= 4) : (i += 4) {
        const v: F4 = values[i..][0..4].*;
        high = @max(high, @as(I4, @bitCast(v)));
        low = @max(low, @as(I4, @bitCast(-v)));
    }
    var pos = @reduce(.Max, high);
    var neg = @reduce(.Max, low);
    for (values[i..]) |v| {
        pos = @max(pos, @as(i32, @bitCast(v)));
        neg = @max(neg, @as(i32, @bitCast(-v)));
    }
    if (@max(pos, neg) >= 0x7f800000) return error.NonFinite;
    return .{ .positive = @bitCast(pos), .negative = @bitCast(neg) };
}

fn pack(values: []align(1) const f32, codes: []Codes, scales: []f32) !void {
    @setFloatMode(.strict);
    for (codes, scales, 0..) |*dst, *scale, i| {
        const src = values[i * group_size .. @min((i + 1) * group_size, values.len)];
        const e = try extrema(src);
        const peak = @max(e.positive, e.negative);
        if (peak == 0) {
            scale.* = 0;
            @memset(dst, 0);
            continue;
        }
        // Map the larger side onto -128, reserving room for the other side
        // at +127. Bound both the smallest step and the reconstructed peak.
        const step = @min(std.math.floatMax(f32) / 128, @max(peak / 128, @min(e.positive, e.negative) / 127, 0x1p-149));
        scale.* = if (e.positive > e.negative) -step else step;
        const inverse = 1.0 / scale.*;
        var j: usize = 0;
        if (std.math.isFinite(inverse)) {
            while (src.len - j >= 4) : (j += 4) {
                const v: F4 = src[j..][0..4].*;
                const q = @round(v * @as(F4, @splat(inverse)));
                const clamped = @max(@as(F4, @splat(-128)), @min(@as(F4, @splat(127)), q));
                dst[j..][0..4].* = @as(@Vector(4, i8), @intFromFloat(clamped));
            }
        }
        while (j < src.len) : (j += 1) {
            const q = if (std.math.isFinite(inverse)) src[j] * inverse else src[j] / scale.*;
            dst[j] = @intFromFloat(std.math.clamp(@round(q), -128, 127));
        }
        @memset(dst[j..], 0);
    }
}

const Quantized = struct {
    w: Packed,
    x: Packed,
    stride: usize,
    out: []f32,
    output: usize,
    tokens: usize,

    fn run(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        @setFloatMode(.strict);
        const self: *const Quantized = @ptrCast(@alignCast(raw));
        var r = begin;
        while (r < end) : (r += 2) {
            const a = self.w.slice(r * self.stride, self.stride);
            const b = self.w.slice(@min(r + 1, end - 1) * self.stride, self.stride);
            var t: usize = 0;
            while (t + 1 < self.tokens) : (t += 2) {
                const u = self.x.slice(t * self.stride, self.stride);
                const v = self.x.slice((t + 1) * self.stride, self.stride);
                var sums: F4 = @splat(0);
                for (0..self.stride) |i| {
                    // Fixed, equally sized 64-code groups cannot overflow i32.
                    const dots: I4 = cpu.dot2x2(&a.codes[i], &b.codes[i], &u.codes[i], &v.codes[i]) catch unreachable;
                    const ws: F4 = .{ a.scales[i], a.scales[i], b.scales[i], b.scales[i] };
                    const xs: F4 = .{ u.scales[i], v.scales[i], u.scales[i], v.scales[i] };
                    sums += @as(F4, @floatFromInt(dots)) * (ws * xs);
                }
                const at = t * self.output + r;
                self.out[at] = sums[0];
                self.out[at + self.output] = sums[1];
                if (r + 1 < end) {
                    self.out[at + 1] = sums[2];
                    self.out[at + self.output + 1] = sums[3];
                }
            }
            if (t < self.tokens) {
                const F2 = @Vector(2, f32);
                const u = self.x.slice(t * self.stride, self.stride);
                var sums: F2 = @splat(0);
                for (0..self.stride) |i| {
                    const dots: @Vector(2, i32) = cpu.dot2x1(&a.codes[i], &b.codes[i], &u.codes[i]) catch unreachable;
                    const ws: F2 = .{ a.scales[i], b.scales[i] };
                    sums += @as(F2, @floatFromInt(dots)) * (ws * @as(F2, @splat(u.scales[i])));
                }
                const at = t * self.output + r;
                self.out[at] = sums[0];
                if (r + 1 < end) self.out[at + 1] = sums[1];
            }
        }
    }
};

const Dense = struct {
    w: []align(1) const f32,
    x: []const f32,
    out: []f32,
    input: usize,
    output: usize,
    tokens: usize,

    fn run(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        @setFloatMode(.strict);
        const self: *const Dense = @ptrCast(@alignCast(raw));
        var r = begin;
        while (end - r >= 4) : (r += 4) {
            // Four weight rows and eight activation rows span at most 12 KiB
            // per inner tile. Reuse the same weight lines for the next tokens.
            var k: usize = 0;
            while (k < self.input) : (k += 256) {
                const limit = @min(k + 256, self.input);
                var t: usize = 0;
                inline for (.{ 8, 4, 1 }) |n| {
                    while (self.tokens - t >= n) : (t += n) self.tile(n, r, t, k, limit);
                }
            }
        }
        while (r < end) : (r += 1) {
            const weights = self.w[r * self.input ..][0..self.input];
            for (0..self.tokens) |t| {
                var sum: f32 = 0;
                for (weights, self.x[t * self.input ..][0..self.input]) |a, b| sum += a * b;
                self.out[t * self.output + r] = sum;
            }
        }
    }

    // Lanes are output rows, not partial sums. Every lane accumulates from
    // left to right with a separately rounded product, including block tails.
    fn tile(self: *const Dense, comptime n: usize, r: usize, t: usize, first: usize, limit: usize) void {
        @setFloatMode(.strict);
        const w = self.w[r * self.input ..];
        const x = self.x[t * self.input ..];
        const out = self.out[t * self.output + r ..];
        var sums: [n]F4 = @splat(@splat(0));
        if (first != 0) {
            inline for (0..n) |i| sums[i] = out[i * self.output ..][0..4].*;
        }
        var k = first;
        while (limit - k >= 4) : (k += 4) {
            const columns = transpose(w[k..], self.input);
            var inputs: [n]F4 = undefined;
            inline for (0..n) |i| inputs[i] = x[i * self.input + k ..][0..4].*;
            inline for (columns, 0..) |column, j| {
                inline for (0..n) |i| sums[i] += column * @as(F4, @splat(inputs[i][j]));
            }
        }
        while (k < limit) : (k += 1) {
            const column: F4 = .{ w[k], w[self.input + k], w[2 * self.input + k], w[3 * self.input + k] };
            inline for (0..n) |i| sums[i] += column * @as(F4, @splat(x[i * self.input + k]));
        }
        inline for (0..n) |i| out[i * self.output ..][0..4].* = sums[i];
    }

    inline fn transpose(w: []align(1) const f32, stride: usize) [4]F4 {
        const a: F4 = w[0..4].*;
        const b: F4 = w[stride..][0..4].*;
        const c: F4 = w[2 * stride ..][0..4].*;
        const d: F4 = w[3 * stride ..][0..4].*;
        const lo: I4 = .{ 0, -1, 1, -2 };
        const hi: I4 = .{ 2, -3, 3, -4 };
        const ac0 = @shuffle(f32, a, c, lo);
        const ac1 = @shuffle(f32, a, c, hi);
        const bd0 = @shuffle(f32, b, d, lo);
        const bd1 = @shuffle(f32, b, d, hi);
        return .{
            @shuffle(f32, ac0, bd0, lo), @shuffle(f32, ac0, bd0, hi),
            @shuffle(f32, ac1, bd1, lo), @shuffle(f32, ac1, bd1, hi),
        };
    }
};
