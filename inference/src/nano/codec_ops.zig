//! Row-major [time, channel] operations specific to the NeuCodec decoder.
const std = @import("std");
const core = @import("../ops.zig");
const threadpool = @import("../threadpool.zig");
const testing = std.testing;

test "NeuCodec FSQ uses eight low-to-high base-four digits and an asymmetric upper level" {
    var result: [4 * 8]f32 = undefined;
    expandCodes(&.{ 0, 0x1be4, 0xaaaa, 65535 }, &result);
    try testing.expectEqualSlices(f32, &@as([8]f32, @splat(-1)), result[0..8]);
    try testing.expectEqualSlices(f32, &.{ -1, -0.5, 0, 0.5, 0.5, 0, -0.5, -1 }, result[8..16]);
    try testing.expectEqualSlices(f32, &@as([8]f32, @splat(0)), result[16..24]);
    try testing.expectEqualSlices(f32, &@as([8]f32, @splat(0.5)), result[24..32]);
}

test "NeuCodec windows pack chronological taps per channel with centered zero padding" {
    var input: [9 * width]f32 = undefined;
    for (&input, 1..) |*x, i| x.* = @floatFromInt(i);
    const guard: [16]f32 = @splat(-1);
    var storage: [2 * guard.len + input.len * 7]f32 = undefined;
    inline for (.{ 3, 7 }) |taps| {
        for ([_]usize{ 0, 1, 2, 9 }) |frames| {
            const end = guard.len + frames * width * taps;
            @memset(storage[0 .. end + guard.len], -1);
            const columns = storage[guard.len..end];
            windows(taps, input[0 .. frames * width], columns);
            try testing.expectEqualSlices(f32, &guard, storage[0..guard.len]);
            try testing.expectEqualSlices(f32, &guard, storage[end..][0..guard.len]);
            for (columns, 0..) |got, i| {
                const frame = @as(isize, @intCast(i / (width * taps) + i % taps)) - @divTrunc(taps, 2);
                const channel = i / taps % width;
                const want: f32 = if (frame < 0 or frame >= frames) 0 else input[@as(usize, @intCast(frame)) * width + channel];
                try testing.expectEqual(want, got);
            }
        }
    }
}

test "NeuCodec group normalization spans time and 32 adjacent channels, not neighboring groups" {
    var x: [2 * width]f32 = @splat(17);
    @memset(x[0..16], 1);
    @memset(x[16..32], 3);
    @memset(x[width..][0..16], 5);
    @memset(x[width..][16..32], 7);
    var scale: [width]f32 = @splat(2);
    scale[16] = -1;
    const bias: [width]f32 = @splat(-0.25);
    var out: [x.len]f32 = undefined;
    try normalize(.group, &x, &out, &scale, &bias);
    for (out, 0..) |got, i| {
        const c = i % width;
        const want = if (c < 32) (x[i] - 4) * scale[c] / @sqrt(@as(f32, 5.000001)) - 0.25 else -0.25;
        try testing.expectApproxEqAbs(want, got, 1e-6);
    }
}

test "NeuCodec RMS and final centered normalization use per-frame moments and 1e-6 epsilon" {
    var x: [2 * width]f32 = @splat(0.001);
    @memset(x[width..][0 .. width / 2], 0);
    @memset(x[width + width / 2 ..], 0.002);
    const scale: [width]f32 = @splat(2);
    const bias: [width]f32 = @splat(-0.5);
    var out: [x.len]f32 = undefined;
    try normalize(.rms, &x, &out, &scale, null);
    try testing.expectApproxEqAbs(@as(f32, std.math.sqrt2), out[0], 2e-6);
    try testing.expectEqual(0, out[width]);
    try testing.expectApproxEqAbs(4 / @sqrt(@as(f32, 3)), out[out.len - 1], 2e-6);
    try normalize(.layer, &x, &out, &scale, &bias);
    try testing.expectApproxEqAbs(@as(f32, -0.5), out[0], 3e-6);
    try testing.expectApproxEqAbs(@as(f32, -0.5 - std.math.sqrt2), out[width], 3e-6);
    try testing.expectApproxEqAbs(@as(f32, -0.5 + std.math.sqrt2), out[out.len - 1], 3e-6);
    x[width] = std.math.floatMax(f32);
    try testing.expectError(error.NonFinite, normalize(.rms, &x, &out, &scale, null));
}

test "NeuCodec attention includes future frames, rotates by head, and cancels before writing" {
    var q: [2 * width]f32 = @splat(0);
    var k: [q.len]f32 = @splat(0);
    var v: [q.len]f32 = @splat(0);
    var out: [q.len]f32 = @splat(-99);
    var scores: [2 * heads]f32 = undefined;
    const start = 7 * 64;
    q[start] = 8;
    q[width + start] = -8;
    k[width + start] = @log(@as(f32, 3));
    v[start + 63] = 2;
    v[width + start + 63] = 10;
    v[start + 64] = 8;
    const rotation = try Rotation.init();
    var cancel: threadpool.CancelToken = .{};
    cancel.cancel();
    try testing.expectError(error.Cancelled, attention(&rotation, &q, &k, &v, &out, &scores, .{ .pool = null, .cancel = &cancel }));
    for (out) |sample| try testing.expectEqual(-99, sample);
    const active: threadpool.CancelToken = .{};
    try attention(&rotation, &q, &k, &v, &out, &scores, .{ .pool = null, .cancel = &active });
    // Softmax([0, +/-ln 3]) gives weights [1/4,3/4] and [3/4,1/4].
    try testing.expectApproxEqAbs(@as(f32, 8), out[start + 63], 2e-6);
    try testing.expectApproxEqAbs(@as(f32, 4), out[width + start + 63], 2e-6);
    try testing.expectEqual(4, out[start + 64]);
    try testing.expectEqual(4, out[width + start + 64]);
}

test "NeuCodec bidirectional attention matches head-position RoPE and ordered FP32 sums" {
    @setFloatMode(.strict);
    const frames = 5;
    var q: [frames * width]f32 = undefined;
    var k: [q.len]f32 = undefined;
    var v: [q.len]f32 = undefined;
    var prng = std.Random.DefaultPrng.init(0x4e43_4f44);
    for ([_][]f32{ &q, &k, &v }) |values| {
        for (values) |*x| x.* = @as(f32, @floatFromInt(prng.random().int(i16))) / 24001;
    }
    var rq = q;
    var rk = k;
    const rotation = try Rotation.init();
    const cancel: threadpool.CancelToken = .{};
    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 3);
    defer pool.deinit();
    const exec: Execution = .{ .pool = &pool, .cancel = &cancel };
    var out: [q.len]f32 = undefined;
    var scores: [frames * heads]f32 = undefined;
    try attention(&rotation, &q, &k, &v, &out, &scores, exec);

    const reference: core.Rope = .{ .n_rot = head_width, .theta = 10000, .layout = .rotate_half };
    for (0..frames * heads) |i| {
        try reference.apply(rq[i * head_width ..][0..head_width], i % heads, null);
        try reference.apply(rk[i * head_width ..][0..head_width], i % heads, null);
    }
    for (0..frames * heads) |i| {
        const start = i * head_width;
        const first = start % width;
        var weights: [frames]f32 = undefined;
        for (&weights, 0..) |*score, s| {
            var lanes: [16]f32 = @splat(0);
            for (0..head_width) |j| lanes[j % 16] += rq[start + j] * rk[s * width + first + j];
            score.* = @reduce(.Add, @as(@Vector(16, f32), lanes)) / 8;
        }
        try core.softmax(&weights, &weights, null);
        for (0..head_width) |j| {
            var want: f32 = 0;
            for (weights, 0..) |p, s| want += p * v[s * width + first + j];
            try testing.expectEqual(want, out[start + j]);
        }
    }

    // Finite operands overflow only the final head's last query/key dot.
    q[q.len - 1] = 0x1p100;
    k[k.len - 1] = 0x1p100;
    try testing.expectError(error.NonFinite, attention(&rotation, &q, &k, &v, &out, &scores, exec));
}

pub const width = 1024;
pub const heads = 16;
pub const digits = 8;
const head_width = width / heads;
const groups = 32;
const epsilon = 1e-6;
const V = @Vector(16, f32);
pub const Coefficients = []align(1) const f32;
pub const Execution = struct {
    pool: ?*threadpool.Pool,
    cancel: *const threadpool.CancelToken,
};

pub fn expandCodes(codes: []const u16, output: []f32) void {
    for (codes, 0..) |code, t| {
        var index = code;
        inline for (0..digits) |i| {
            output[t * digits + i] = 0.5 * @as(f32, @floatFromInt(index & 3)) - 1;
            index >>= 2;
        }
    }
}

pub fn addBias(output: []f32, bias: Coefficients) !void {
    @setFloatMode(.strict);
    var offset: usize = 0;
    while (offset < output.len) : (offset += bias.len) {
        const row = output[offset..][0..bias.len];
        var j: usize = 0;
        while (bias.len - j >= 4) : (j += 4) {
            const x: @Vector(4, f32) = row[j..][0..4].*;
            const b: @Vector(4, f32) = bias[j..][0..4].*;
            row[j..][0..4].* = x + b;
        }
        for (row[j..], bias[j..]) |*x, b| x.* += b;
    }
    try core.checkFinite(output);
}

/// Keep the large mapped Conv1d filters in native [output, input, tap]
/// order. Only the small input window is expanded for the tiled product.
pub fn windows(comptime taps: usize, input: []const f32, columns: []f32) void {
    const pad = taps / 2;
    const zero: [width]f32 = @splat(0);
    const frames = input.len / width;
    for (0..frames) |t| {
        var source: [taps]*const [width]f32 = undefined;
        inline for (0..taps) |i| {
            const position = t + i;
            source[i] = if (position >= pad and position < frames + pad)
                input[(position - pad) * width ..][0..width]
            else
                &zero;
        }
        const row = columns[t * width * taps ..][0 .. width * taps];
        for (0..width) |c| {
            inline for (0..taps) |i| row[c * taps + i] = source[i][c];
        }
    }
}

/// GroupNorm reduces each bank of 32 channels over the entire window.
/// RMSNorm and LayerNorm reduce one whole frame at a time. Compute the
/// centered second moment directly rather than subtracting two large moments.
pub fn normalize(
    comptime mode: enum { group, rms, layer },
    input: []const f32,
    output: []f32,
    weight: Coefficients,
    bias: ?Coefficients,
) !void {
    @setFloatMode(.strict);
    const frames = input.len / width;
    const channels = if (mode == .group) width / groups else width;
    const rows = if (mode == .group) frames else 1;
    const count = if (mode == .group) groups else frames;
    const n: f32 = @floatFromInt(rows * channels);
    for (0..count) |i| {
        const base = i * channels;
        const affine = if (mode == .group) base else 0;
        var mean: V = @splat(0);
        if (mode != .rms) {
            var sum: V = @splat(0);
            for (0..rows) |t| {
                const row = input[base + t * width ..][0..channels];
                var j: usize = 0;
                while (j < channels) : (j += 16) sum += @as(V, row[j..][0..16].*);
            }
            mean = @splat(@reduce(.Add, sum) / n);
        }
        var squares: V = @splat(0);
        for (0..rows) |t| {
            const row = input[base + t * width ..][0..channels];
            var j: usize = 0;
            while (j < channels) : (j += 16) {
                const delta = @as(V, row[j..][0..16].*) - mean;
                squares += delta * delta;
            }
        }
        const inv: V = @splat(try core.rsqrt(@reduce(.Add, squares) / n + epsilon));
        for (0..rows) |t| {
            const start = base + t * width;
            var j: usize = 0;
            while (j < channels) : (j += 16) {
                const x: V = input[start + j ..][0..16].*;
                const w: V = weight[affine + j ..][0..16].*;
                var y = (x - mean) * inv * w;
                if (mode != .rms) y += @as(V, bias.?[affine + j ..][0..16].*);
                output[start + j ..][0..16].* = y;
            }
        }
    }
}

// NeuCodec passes arange(num_heads), not arange(time), as positions. Every
// query and key in a head receives the same split-half rotation. Keep the
// actual rotation (including FP32 rounding) before the dot product.
const rope: core.Rope = .{ .n_rot = head_width, .theta = 10000, .layout = .rotate_half };
pub const Rotation = struct {
    phases: [width / 2]core.Rope.Phase,

    pub fn init() !Rotation {
        var result: Rotation = undefined;
        _ = try rope.precompute(0, &result.phases);
        return result;
    }

    fn table(self: *const Rotation) core.Rope.Table {
        return .{ .first = 0, .n_rot = head_width, .theta = rope.theta, .entries = &self.phases };
    }
};

/// Each worker owns whole heads in Q, K, output and one row of scores.
/// No sequence-squared buffer, causal mask or retained KV history.
const Attention = struct {
    rotation: core.Rope.Table,
    q: []f32,
    k: []f32,
    v: []const f32,
    output: []f32,
    scores: []f32,
    errors: [heads]?core.Error = @splat(null),

    fn tile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        const job: *Attention = @ptrCast(@alignCast(raw));
        for (begin..end) |h| {
            job.head(h) catch |err| {
                job.errors[h] = err;
            };
        }
    }

    const F4 = @Vector(4, f32);

    // Each of the 16 dot lanes accumulates every sixteenth channel.
    inline fn dotLanes(comptime n: usize, q: []const f32, k: []const f32) @Vector(n, f32) {
        @setFloatMode(.strict);
        const Vec = @Vector(n, f32);
        var dot: Vec = @splat(0);
        inline for (0..head_width / 16) |i| {
            const a: Vec = q[i * 16 ..][0..n].*;
            const b: Vec = k[i * 16 ..][0..n].*;
            dot += a * b;
        }
        return dot;
    }

    // Transpose four lanes at a time so each SIMD lane performs one key's
    // strict @reduce(.Add) in order, without a horizontal reduction.
    inline fn dot4(q: []const f32, keys: []const f32) F4 {
        @setFloatMode(.strict);
        const lo = @Vector(4, i32){ 0, -1, 1, -2 };
        const hi = @Vector(4, i32){ 2, -3, 3, -4 };
        var sum: F4 = @splat(-0.0);
        inline for (0..4) |i| {
            var rows: [4]F4 = undefined;
            inline for (0..4) |s| {
                rows[s] = dotLanes(4, q[i * 4 ..], keys[s * width + i * 4 ..]);
            }
            inline for (.{ lo, hi }) |mask| {
                const ac = @shuffle(f32, rows[0], rows[2], mask);
                const bd = @shuffle(f32, rows[1], rows[3], mask);
                sum += @shuffle(f32, ac, bd, lo);
                sum += @shuffle(f32, ac, bd, hi);
            }
        }
        return sum;
    }

    fn head(self: *Attention, h: usize) core.Error!void {
        @setFloatMode(.strict);
        const frames = self.q.len / width;
        const first = h * head_width;
        const scores = self.scores[h * frames ..][0..frames];
        for (0..frames) |t| {
            const start = t * width + first;
            try rope.apply(self.q[start..][0..head_width], h, self.rotation);
            try rope.apply(self.k[start..][0..head_width], h, self.rotation);
        }
        for (0..frames) |t| {
            const start = t * width + first;
            const q = self.q[start..][0..head_width];
            const scale = 1.0 / @sqrt(@as(f32, head_width));
            var key: usize = 0;
            while (frames - key >= 4) : (key += 4) {
                const dots = dot4(q, self.k[key * width + first ..]);
                scores[key..][0..4].* = dots * @as(F4, @splat(scale));
            }
            for (scores[key..], key..) |*score, s| {
                const k = self.k[s * width + first ..][0..head_width];
                score.* = @reduce(.Add, dotLanes(16, q, k)) * scale;
            }
            try core.softmax(scores, scores, null);
            var acc: [head_width / 16]V = @splat(@splat(0));
            for (scores, 0..) |p, s| {
                const v = self.v[s * width + first ..][0..head_width];
                inline for (0..acc.len) |i| {
                    const values: V = v[i * 16 ..][0..16].*;
                    acc[i] += @as(V, @splat(p)) * values;
                }
            }
            inline for (0..acc.len) |i| self.output[start + i * 16 ..][0..16].* = acc[i];
        }
    }
};

pub fn attention(
    rotation: *const Rotation,
    q: []f32,
    k: []f32,
    v: []const f32,
    output: []f32,
    scores: []f32,
    exec: Execution,
) !void {
    var job: Attention = .{ .rotation = rotation.table(), .q = q, .k = k, .v = v, .output = output, .scores = scores };
    if (exec.pool) |pool|
        try pool.run(heads, 1, &job, Attention.tile, exec.cancel)
    else
        try threadpool.runSerial(heads, 1, &job, Attention.tile, exec.cancel);
    for (job.errors) |failure| if (failure) |err| return err;
}
