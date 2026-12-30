//! Row-major projections. Workers own whole output channels, never partial dots.
const std = @import("std");
const cpu = @import("../cpu_dot.zig");
const ops = @import("../ops.zig");
const threadpool = @import("../threadpool.zig");
const testing = std.testing;

test "Nano FP32 projections preserve scalar order across aligned panels and unaligned tails" {
    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 3);
    defer pool.deinit();
    try checkDense(&pool, 259, 33, 1, &.{ 1, 11, 13 });
    try checkDense(&pool, 576, 33, 0, &.{ 1, 11, 30 });
    try checkDense(&pool, 1024, 33, 0, &.{81});
    try checkDense(&pool, 1027, 33, 1, &.{81});
    try checkDense(&pool, 1057, 33, 1, &.{16}); // Last panel: two cache lines and one float.
    try checkDense(&pool, 2048, 33, 0, &.{ 60, 63, 64 });
    // Multiple shared input stripes, unaligned weights and a final token tail.
    try checkDense(&pool, 1024, 256, 1, &.{ 16, 17 });
    try checkDense(&pool, 4096, 33, 1, &.{81});
}

fn checkDense(pool: *threadpool.Pool, comptime width: usize, comptime channels: usize, comptime offset: usize, comptime batches: []const usize) !void {
    @setFloatMode(.strict);
    const tokens = batches[batches.len - 1];
    const bytes = try testing.allocator.alignedAlloc(u8, .fromByteUnits(64), offset + (channels + 2) * width * @sizeOf(f32));
    defer testing.allocator.free(bytes);
    const weights = std.mem.bytesAsSlice(f32, bytes[offset..]);
    const x = try testing.allocator.alignedAlloc(f32, .fromByteUnits(64), tokens * width);
    defer testing.allocator.free(x);
    var random = std.Random.DefaultPrng.init(0x4e41_4e4f);
    for (weights) |*w| w.* = @as(f32, @floatFromInt(random.random().int(i16))) / 30001;
    for (x) |*v| v.* = @as(f32, @floatFromInt(random.random().int(i16))) / 24001;
    @memset(weights[width..][0..width], 0);
    weights[width..][0..4].* = .{ 0x1p24, 1, -0x1p24, 3 };
    @memset(x[0..4], 1);

    const all = try Matrix.init(testing.failing_allocator, weights, width, channels + 2, .f32);
    const projection = all.rows(1, channels);
    var expected: [tokens * channels]f32 = @splat(0);
    for (&expected, 0..) |*sum, i| {
        const w = weights[(1 + i % channels) * width ..][0..width];
        for (w, x[i / channels * width ..][0..width]) |a, b| sum.* += a * b;
    }
    try testing.expectEqual(3, expected[0]);
    var actual: [tokens * channels]f32 = undefined;
    for (batches) |n| {
        const out = actual[0 .. n * channels];
        @memset(out, std.math.nan(f32));
        try projection.mul(x[0 .. n * width], out, if (n == 1) null else pool, null);
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected[0..out.len]), std.mem.sliceAsBytes(out));
    }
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
        w[8] = 128 * sign;
        w[63] = @floatFromInt(i);
        w[64..].* = .{ -4 * sign, 0.5, 0.125 };
    }
    for (x[1..], 1..) |*v, i| {
        const sign: f32 = if (i % 2 == 0) 1 else -1;
        v[0] = -64 * sign;
        v[1] = 63.5 * sign;
        v[8] = -63.5 * sign; // The two products in this byte pair reach 32640.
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

test "Nano Q8 batched projections match scalar signed group dots bit for bit" {
    @setFloatMode(.strict);
    const width = 576;
    const channels = 129;
    const tokens = 30;
    const weight_rows = channels + 2;
    const stride = width / group_size;
    var values: [(weight_rows + tokens) * width]f32 align(64) = undefined;
    var codes: [values.len / group_size][group_size]i8 = undefined;
    var scales: [codes.len]f32 = undefined;
    var random = std.Random.DefaultPrng.init(0x5138);
    // Construct both operands from known codes, independent of the packer.
    const steps = [_]f32{ 1, -0.317, 0.017, 3.125, -1.03 };
    for (&codes, &scales, 0..) |*q, *scale, i| {
        scale.* = steps[i % steps.len];
        for (q) |*c| c.* = @divTrunc(random.random().int(i8), 2);
        q[0] = -128;
        // Ten input rows allow paired products; the next row contains
        // two -128 lanes that would overflow an i16 partial sum.
        q[8] = if (i >= weight_rows * stride and i < (weight_rows + 10) * stride) -127 else -128;
        const src = values[i * group_size ..][0..group_size];
        for (src, q) |*v, c| v.* = @as(f32, @floatFromInt(c)) * scale.*;
        if (scale.* == 1) {
            // Equal peaks and half steps of both signs.
            src[0..4].* = .{ -127, 127, 2.5, -2.5 };
            q[0..4].* = .{ -127, 127, 3, -3 };
            src[8] = 0;
            q[8] = 0;
        }
    }
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const all = try Matrix.init(arena.allocator(), values[0 .. weight_rows * width], width, weight_rows, .q8);
    const projection = all.rows(1, channels);
    var expected: [tokens * channels]f32 = @splat(0);
    for (&expected, 0..) |*sum, i| {
        for (0..stride) |g| {
            const w = (1 + i % channels) * stride + g;
            const x = (weight_rows + i / channels) * stride + g;
            var dot: i32 = 0;
            for (codes[w], codes[x]) |a, b| dot += @as(i32, a) * b;
            sum.* += @as(f32, @floatFromInt(dot)) * (scales[w] * scales[x]);
        }
    }
    var actual: [tokens * channels]f32 = undefined;
    // Alternate decode and prefill jobs on the same workers. The last row
    // remains unpaired even when each worker has a full 32-row grain.
    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    // End with a single unsafe token, then a safe token on the same pool.
    for ([_]usize{ 1, 10, 11, tokens, 1, 1 }, [_]usize{ 0, 0, 0, 0, 10, 0 }) |n, start| {
        const out = actual[0 .. n * channels];
        for ([_]?*threadpool.Pool{ null, &pool }) |workers| {
            @memset(out, std.math.nan(f32));
            try projection.mul(values[(weight_rows + start) * width ..][0 .. n * width], out, workers, null);
            try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected[start * channels ..][0..out.len]), std.mem.sliceAsBytes(out));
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

    // Bridge short packing, normalization, and attention gaps. The pool
    // disables this hint unless ARM workers have a CPU each.
    pub const worker_linger_ns = 500 * std.time.ns_per_us;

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
                // Pair four-row banks only when every worker can own a full pair.
                const workers: usize = if (pool) |p| p.spawned + 1 else 1;
                var job: Dense = .{
                    .w = w,
                    .x = x,
                    .out = out,
                    .input = self.input,
                    .weight_stride = self.input,
                    .output = self.output,
                    .tokens = count,
                    .cancel = cancel,
                    .paired = self.input >= 1024 and count >= 16 and self.output >= 8 * workers,
                };
                // Amortize each stripe barrier over at least eight complete
                // eight-row jobs per worker. Clipped jobs use ordinary panels.
                if (cpu.tier != .scalar and job.paired and self.output >= 64 * workers and
                    self.output % 8 == 0 and self.input % Dense.stripe_width == 0)
                {
                    try job.stripes(pool);
                } else {
                    const grain = if (job.paired) 8 else rowGrain(x.len);
                    try dispatchRows(pool, cancel, self.output, grain, &job, Dense.run, 0);
                }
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
            if (cpu.tier == .neon and n >= 2) job.folded = cpu.Folded64.init(job.x.codes);
            const kernel: threadpool.Kernel = if (cpu.tier == .neon and job.folded != null) Quantized.runFolded else Quantized.run;
            try dispatchRows(pool, cancel, self.output, rowGrain(n * self.input), &job, kernel, worker_linger_ns);
            first += n;
        }
    }
};

fn rowGrain(span: usize) usize {
    // Keep complete SIMD rows together even at a worker boundary.
    return @min(32, @max(4, 65536 / span / 4 * 4));
}

fn dispatchRows(pool: ?*threadpool.Pool, cancel: ?*const threadpool.CancelToken, channels: usize, grain: usize, job: *anyopaque, kernel: threadpool.Kernel, linger_ns: u32) !void {
    if (pool) |p| return p.runHot(channels, grain, job, kernel, cancel, linger_ns);
    return threadpool.runSerial(channels, grain, job, kernel, cancel);
}

const Extrema = struct { positive: f32, negative: f32 };

const F16 = @Vector(16, f32);

// Signed max selects positive IEEE encodings, unsigned max selects negative
// ones. Seed with +0 and -0 so only the final negative peak needs a sign flip.
inline fn extrema(values: []align(1) const f32) !Extrema {
    const sign = 0x80000000;
    const Signed = @Vector(16, i32);
    const Unsigned = @Vector(16, u32);
    var high: Signed = @splat(0);
    var low: Unsigned = @splat(sign);
    var i: usize = 0;
    while (values.len - i >= 16) : (i += 16) {
        const v: F16 = values[i..][0..16].*;
        high = @max(high, @as(Signed, @bitCast(v)));
        low = @max(low, @as(Unsigned, @bitCast(v)));
    }
    var pos = @reduce(.Max, high);
    var raw_neg = @reduce(.Max, low);
    for (values[i..]) |v| {
        pos = @max(pos, @as(i32, @bitCast(v)));
        raw_neg = @max(raw_neg, @as(u32, @bitCast(v)));
    }
    const neg: i32 = @bitCast(raw_neg ^ sign);
    if (@max(pos, neg) >= 0x7f800000) return error.NonFinite;
    return .{ .positive = @bitCast(pos), .negative = @bitCast(neg) };
}

fn pack(values: []align(1) const f32, codes: []Codes, scales: []f32) !void {
    const full = values.len / group_size;
    for (0..full) |i| {
        scales[i] = try packGroup(values[i * group_size ..][0..group_size], &codes[i]);
    }
    if (values.len % group_size != 0) {
        scales[full] = try packGroup(values[full * group_size ..], &codes[full]);
    }
}

inline fn packGroup(src: []align(1) const f32, dst: *Codes) !f32 {
    @setFloatMode(.strict);
    const e = try extrema(src);
    const peak = @max(e.positive, e.negative);
    if (peak == 0) {
        @memset(dst, 0);
        return 0;
    }
    // Map the larger side onto -128, reserving room for the other side
    // at +127. Bound both the smallest step and the reconstructed peak.
    const step = @min(std.math.floatMax(f32) / 128, @max(peak / 128, @min(e.positive, e.negative) / 127, 0x1p-149));
    const scale = if (e.positive > e.negative) -step else step;
    const inverse = 1.0 / scale;
    var j: usize = 0;
    if (std.math.isFinite(inverse)) {
        // A finite reciprocal keeps the scaled peak near 128 or below.
        // Round into halfwords and saturate as we narrow a full byte vector.
        const Wide = @Vector(16, i16);
        while (src.len - j >= 16) : (j += 16) {
            const v: F16 = src[j..][0..16].*;
            const q: Wide = @intFromFloat(@round(v * @as(F16, @splat(inverse))));
            const clamped = @max(@as(Wide, @splat(-128)), @min(@as(Wide, @splat(127)), q));
            dst[j..][0..16].* = @as(@Vector(16, i8), @intCast(clamped));
        }
    }
    while (j < src.len) : (j += 1) {
        const q = if (std.math.isFinite(inverse)) src[j] * inverse else src[j] / scale;
        dst[j] = @intFromFloat(std.math.clamp(@round(q), -128, 127));
    }
    @memset(dst[j..], 0);
    return scale;
}

const Quantized = struct {
    w: Packed,
    x: Packed,
    stride: usize,
    out: []f32,
    output: usize,
    tokens: usize,
    folded: ?cpu.Folded64 = null,

    fn run(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        runRows(false, raw, begin, end);
    }

    fn runFolded(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        runRows(true, raw, begin, end);
    }

    inline fn runRows(comptime fold: bool, raw: *anyopaque, begin: usize, end: usize) void {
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
                    const dots: I4 = if (fold)
                        self.folded.?.dot2x2(&a.codes[i], &b.codes[i], t * self.stride + i, (t + 1) * self.stride + i)
                    else
                        cpu.dot2x2(&a.codes[i], &b.codes[i], &u.codes[i], &v.codes[i]) catch unreachable;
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
                    if (cpu.tier == .neon) {
                        // Keep both streams three groups ahead. At a row
                        // boundary skip its partner and stay inside this job.
                        const next = i + 3;
                        const skip = if (next < self.stride) @as(usize, 0) else self.stride;
                        const pos = r * self.stride + skip + next;
                        if (pos + self.stride < end * self.stride) {
                            @prefetch(&self.w.codes[pos], .{ .locality = 1 });
                            @prefetch(&self.w.codes[pos + self.stride], .{ .locality = 1 });
                        }
                    }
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
    weight_stride: usize,
    output: usize,
    tokens: usize,
    cancel: ?*const threadpool.CancelToken,
    paired: bool,
    accumulate: bool = false,

    const stripe_width = 256;

    fn stripes(self: *const Dense, pool: ?*threadpool.Pool) !void {
        // Compact widely spaced input rows once for all output banks. The
        // synchronous join releases this 96 KiB scratch before the next copy.
        var inputs: [max_tokens * stripe_width]f32 align(64) = undefined;
        var job = self.*;
        job.input = stripe_width;
        job.x = inputs[0 .. self.tokens * stripe_width];
        var k: usize = 0;
        while (k < self.input) : (k += stripe_width) {
            for (0..self.tokens) |t| {
                @memcpy(inputs[t * stripe_width ..][0..stripe_width], self.x[t * self.input + k ..][0..stripe_width]);
            }
            job.w = self.w[k..];
            job.accumulate = k != 0;
            try dispatchRows(pool, self.cancel, self.output, 8, &job, run, Matrix.worker_linger_ns);
        }
    }

    // One stripe per pair of ARM weight banks (8 KiB per worker).
    fn Panel(comptime banks: usize) type {
        return [banks][if (cpu.tier == .scalar) 256 / banks else stripe_width]F4;
    }

    fn run(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        @setFloatMode(.strict);
        const self: *const Dense = @ptrCast(@alignCast(raw));
        // A 32 KiB four-way L1D repeats its sets every 8 KiB. Limit
        // concurrent activation streams once rows span a whole way.
        const tile_limit: usize = if (self.input * @sizeOf(f32) >= 8 * 1024) 4 else 8;
        if (self.paired and end - begin == 8) {
            return self.panels(2, begin, @min(6, tile_limit));
        }
        var r = begin;
        // For short batches, stream whole rows in the scalar tail below.
        while (self.tokens >= 4 and end - r >= 4) : (r += 4) {
            // A single tile can consume the borrowed rows directly.
            switch (self.tokens) {
                inline 4, 8 => |n| if (n <= tile_limit) {
                    self.tile(1, n, r, 0, 0, self.input, null);
                    continue;
                },
                else => {},
            }
            self.panels(1, r, tile_limit);
        }
        if (r != begin and r < end) {
            if (self.cancel) |token| token.check() catch return;
        }
        while (r < end) : (r += 1) {
            const weights = self.w[r * self.weight_stride ..][0..self.input];
            for (0..self.tokens) |t| {
                var sum: f32 = 0;
                for (weights, self.x[t * self.input ..][0..self.input]) |a, b| sum += a * b;
                self.out[t * self.output + r] = sum;
            }
        }
    }

    fn panels(self: *const Dense, comptime banks: usize, r: usize, tile_limit: usize) void {
        var panel: Panel(banks) align(64) = undefined;
        const depth = panel[0].len;
        var k: usize = 0;
        while (k < self.input) : (k += depth) {
            // Eight rows per dispatch instead of four: poll between panels.
            // The pool (or serial dispatcher) reports the error at the barrier.
            if (banks == 2 and k != 0) {
                if (self.cancel) |token| token.check() catch return;
            }
            const len = @min(depth, self.input - k);
            // Pack four rows at a time so an 8 KiB stride needn't keep eight
            // lines from the same L1 set resident during the transpose.
            inline for (&panel, 0..) |*bank, h| {
                const w = self.w[(r + 4 * h) * self.weight_stride + k ..];
                var i: usize = 0;
                while (len - i >= 4) : (i += 4) {
                    // Fetch the next cache line of each mapped row while
                    // transposing the current line into a paired panel.
                    const line = 64 / @sizeOf(f32);
                    if (banks == 2 and cpu.tier == .neon and i % line == 0 and i + line < len) {
                        inline for (0..4) |j| @prefetch(&w[j * self.weight_stride + i + line], .{ .locality = 1 });
                    }
                    bank[i..][0..4].* = transpose(w[i..], self.weight_stride);
                }
                while (i < len) : (i += 1) bank[i] = gather(w[i..], self.weight_stride);
            }
            var t: usize = 0;
            const tiles = if (banks == 2) .{ 6, 4, 2, 1 } else .{ 8, 4, 1 };
            inline for (tiles) |n| {
                if (n <= tile_limit) {
                    while (self.tokens - t >= n) : (t += n) self.tile(banks, n, r, t, k, len, &panel);
                }
            }
        }
    }

    // Lanes are output rows, not partial sums. Every lane accumulates from
    // left to right with a separately rounded product, including block tails.
    inline fn tile(self: *const Dense, comptime banks: usize, comptime n: usize, r: usize, t: usize, first: usize, len: usize, panel: ?*const Panel(banks)) void {
        @setFloatMode(.strict);
        const w = self.w[r * self.weight_stride + first ..];
        const x = self.x[t * self.input + first ..];
        const out = self.out[t * self.output + r ..];
        var sums: [banks][n]F4 = @splat(@splat(@splat(0)));
        if (self.accumulate or first != 0) {
            inline for (0..banks) |h| {
                inline for (0..n) |i| sums[h][i] = out[i * self.output + 4 * h ..][0..4].*;
            }
        }
        var k: usize = 0;
        while (len - k >= 4) : (k += 4) {
            const direct = if (panel == null) transpose(w[k..], self.weight_stride) else undefined;
            var inputs: [n]F4 = undefined;
            inline for (0..n) |i| inputs[i] = x[i * self.input + k ..][0..4].*;
            inline for (0..4) |j| {
                inline for (0..banks) |h| {
                    const column = if (panel) |p| p[h][k + j] else direct[j];
                    inline for (0..n) |i| sums[h][i] += column * @as(F4, @splat(inputs[i][j]));
                }
            }
        }
        while (k < len) : (k += 1) {
            inline for (0..banks) |h| {
                const column = if (panel) |p| p[h][k] else gather(w[k..], self.weight_stride);
                inline for (0..n) |i| sums[h][i] += column * @as(F4, @splat(x[i * self.input + k]));
            }
        }
        inline for (0..banks) |h| {
            inline for (0..n) |i| out[i * self.output + 4 * h ..][0..4].* = sums[h][i];
        }
    }

    inline fn gather(w: []align(1) const f32, stride: usize) F4 {
        return .{ w[0], w[stride], w[2 * stride], w[3 * stride] };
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
