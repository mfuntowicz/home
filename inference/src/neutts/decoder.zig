//! Streaming NeuTTS Mini latent-to-PCM decoder. GGUF weights are borrowed;
//! each decoder owns its causal transformer and convolution history.
const std = @import("std");
const gguf = @import("../gguf.zig");
const ops = @import("../ops.zig");
const cpu = @import("cpu.zig");
const seanet = @import("seanet.zig");
const testing = std.testing;

test "decoder upsampling overlaps like phases across frames and adds the bias only once" {
    var taps: [4]Frame = @splat(@splat(0));
    taps[0][7] = 2;
    taps[1][7] = -1;
    taps[2][7] = 3;
    taps[3][7] = 4;
    var bias: Frame = @splat(0);
    bias[7] = 0.5;
    var up: Upsampler = .{ .taps = &taps, .bias = &bias };
    var x: Frame = @splat(0);
    var halves: [2]Frame = undefined;
    x[7] = 2;
    up.expand(&x, &halves);
    try testing.expectEqual(4.5, halves[0][7]);
    try testing.expectEqual(-1.5, halves[1][7]);
    x[7] = -3;
    up.expand(&x, &halves);
    try testing.expectEqual(0.5, halves[0][7]);
    try testing.expectEqual(11.5, halves[1][7]);
    try testing.expectEqual(0.0, halves[1][8]);
    up.reset();
    up.expand(&x, &halves);
    try testing.expectEqual(-5.5, halves[0][7]);
    try testing.expectEqual(3.5, halves[1][7]);
}

test "decoder attention keeps 95 predecessors and the current half-frame across ring wrap" {
    const history = try testing.allocator.create(History);
    defer testing.allocator.destroy(history);
    var cache = try history.bind();
    const schedule = try Schedule.init();
    var phases: [head_dim / 2]ops.Rope.Phase = undefined;
    var qkv: [3 * width]f32 = @splat(0);
    var out: Frame = undefined;
    // Zero dot products make the exact visible range observable as a mean.
    for (0..98) |pos| {
        qkv[2 * width] = switch (pos) {
            0 => 960,
            1 => 96,
            95 => 192,
            96 => 384,
            else => 0,
        };
        const table = try schedule.precompute(pos, &phases);
        try attention(&cache, table, &qkv, if (pos < 95) null else &out);
        if (pos >= 95) {
            const expected = [_]f32{ 13, 7, 6 };
            try testing.expectApproxEqAbs(expected[pos - 95], out[0], 1e-5);
        }
    }
    cache.reset();
    @memset(&qkv, 0);
    qkv[width + head_dim + head_dim / 2] = 8;
    qkv[2 * width + head_dim] = 1;
    try attention(&cache, try schedule.precompute(0, &phases), &qkv, null);
    @memset(&qkv, 0);
    qkv[head_dim] = 1;
    try attention(&cache, try schedule.precompute(1, &phases), &qkv, &out);
    // The second head rotates split halves, with dot-product scale 1/sqrt(64).
    try testing.expectApproxEqAbs(1 / (1 + @exp(-@sin(@as(f32, 1)))), out[head_dim], 1e-6);
    try testing.expectEqual(0.0, out[0]);
}

test "decoder RMS normalization preserves DC, uses its own epsilon and rejects overflow" {
    var x: Frame = @splat(0.001);
    const weights: Frame = @splat(1);
    try rms(&x, &weights, &x);
    try testing.expectApproxEqAbs(1 / @sqrt(@as(f32, 2)), x[0], 1e-6);
    x[12] = std.math.floatMax(f32);
    try testing.expectError(error.NonFinite, rms(&x, &weights, &x));
}

test "decoder warm-up checks discarded latents and retains the last 72 original frames" {
    const voice = try testing.allocator.alloc(Frame, 74);
    defer testing.allocator.free(voice);
    @memset(voice, @splat(0));
    voice[1][width - 1] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, warmSuffix(voice));
    voice[1][width - 1] = 0;
    voice[2][0] = 1;
    voice[73][0] = 2;
    const suffix = try warmSuffix(voice);
    try testing.expectEqual(72, suffix.len);
    try testing.expectEqual(1, suffix[0][0]);
    try testing.expectEqual(2, suffix[71][0]);
}

test "decoder warm columns count down both phases with full causal attention even after wrap" {
    const history = try testing.allocator.create(History);
    defer testing.allocator.destroy(history);
    var cache = try history.bind();
    const schedule = try Schedule.init();
    var phases: [head_dim / 2]ops.Rope.Phase = undefined;
    var qkv: [3 * width]f32 = @splat(0);
    var out: Frame = undefined;
    for ([_]usize{ 1, 4, 5, 72 }) |frames| {
        cache.reset();
        for (0..frames) |i| {
            const target: FrameTarget = .{ .warm = frames - i - 1 };
            for (0..2) |phase| {
                const pos = 2 * i + phase;
                const column = target.column(phase);
                qkv[2 * width] = @floatFromInt(pos);
                const table = try schedule.precompute(pos, &phases);
                try attention(&cache, table, &qkv, if (column == null) null else &out);
                if (pos < 2 * frames -| 8) {
                    try testing.expect(column == null);
                    continue;
                }
                try testing.expectEqual(2 * frames - pos - 1, column.?.warm);
                // Uniform attention includes earlier KV-only columns, not just live pairs.
                const oldest = (pos + 1) -| window;
                const mean = @as(f32, @floatFromInt(oldest + pos)) / 2;
                try testing.expectApproxEqAbs(mean, out[0], 1e-4);
            }
        }
    }
}

test "cancelled decoder warm projection leaves no partial KV column; pooled retry matches serial" {
    const threadpool = @import("../threadpool.zig");
    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    const history = try testing.allocator.create(History);
    defer testing.allocator.destroy(history);
    var cache = try history.bind();
    const schedule = try Schedule.init();
    var phases: [head_dim / 2]ops.Rope.Phase = undefined;
    const table = try schedule.precompute(0, &phases);

    const weights = try testing.allocator.alloc(f32, 3 * width * width);
    defer testing.allocator.free(weights);
    @memset(weights, 0);
    for (0..3 * width) |row| weights[row * width + row % width] = 0.25;
    const ones: Frame = @splat(1);
    const expand: cpu.Matrix = .{ .input = width, .output = ff, .weights = .{ .dense = weights[0 .. ff * width] } };
    const layer: Layer = .{
        .n1 = &ones,
        .qkv = .{ .input = width, .output = 3 * width, .weights = .{ .dense = weights } },
        .o = .{ .input = width, .output = width, .weights = .{ .dense = weights[0 .. width * width] } },
        .ls1 = &ones,
        .n2 = &ones,
        .w1g = expand,
        .w1u = expand,
        .w2 = .{ .input = ff, .output = width, .weights = .{ .dense = weights[0 .. width * ff] } },
        .ls2 = &ones,
    };
    var x: Frame = undefined;
    for (&x, 0..) |*v, i| v.* = @as(f32, @floatFromInt(i)) / width;
    var expected = x;
    try layer.step(&cache, table, &expected, false, .{});
    cache.reset();

    var token: threadpool.CancelToken = .{};
    token.cancel();
    try testing.expectError(error.Cancelled, layer.step(&cache, table, &x, true, .{ .pool = &pool, .token = &token }));
    try testing.expectEqual(0, cache.next_position);
    try layer.step(&cache, table, &x, false, .{ .pool = &pool });
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&x));
}

const width = 512;
const layer_count = 2;
const heads = 8;
const head_dim = width / heads;
const ff = 1280;
const window = 96;
const Frame = [width]f32;
const rope: ops.Rope = .{ .n_rot = head_dim, .theta = 10000, .layout = .rotate_half };
const Schedule = ops.Rope.Schedule(rope, head_dim / 2);

fn validateGeometry(g: *const gguf.Model) !void {
    const architecture = g.architecture() orelse return error.ArchitectureMismatch;
    if (!std.mem.eql(u8, architecture, "minidec")) return error.ArchitectureMismatch;
    inline for (.{
        .{ "minidec.d", width },
        .{ "minidec.dim", width },
        .{ "minidec.layers", layer_count },
        .{ "minidec.heads", heads },
        .{ "minidec.ff", ff },
        .{ "minidec.window", window },
        .{ "minidec.samples_per_frame", 1920 },
        .{ "minidec.sample_rate", 24000 },
    }) |field| {
        const value = g.metadata(field[0]) orelse return error.InvalidDecoder;
        if (value != .uint32 or value.uint32 != field[1]) return error.InvalidDecoder;
    }
}

fn latentMatrix(g: *const gguf.Model, name: []const u8) !cpu.Matrix {
    const tensor = g.findTensor(name) orelse return error.MissingTensor;
    if (tensor.dtype != .F32) return error.TensorMismatch;
    return cpu.Matrix.init(g, name, width, width);
}

// Depthwise stride-two transposed convolution. Each phase has one current
// tap and one delayed tap; only the latter is carried to the next frame.
const Upsampler = struct {
    taps: *const [4]Frame,
    bias: *const Frame,
    tail: [2]Frame = @splat(@splat(0)),

    fn init(g: *const gguf.Model) !Upsampler {
        const w = g.findTensor("up.weight") orelse return error.MissingTensor;
        if (w.dtype != .F32 or !std.mem.eql(u64, w.dims, &.{ width, 4 })) return error.TensorMismatch;
        const bias = try cpu.vector(g, "up.bias", width);
        return .{ .taps = @ptrCast(@alignCast(w.data.ptr)), .bias = bias[0..width] };
    }

    fn reset(self: *Upsampler) void {
        self.tail = @splat(@splat(0));
    }

    fn expand(self: *Upsampler, input: *const Frame, out: *[2]Frame) void {
        for (&self.tail, out, 0..) |*prev, *row, phase| {
            for (input, &self.taps[phase], &self.taps[phase + 2], prev, self.bias, row) |x, now, later, *tail, b, *y| {
                y.* = x * now + tail.* + b;
                tail.* = x * later;
            }
        }
    }
};

const History = struct {
    keys: [window * width]f32,
    values: [window * width]f32,

    fn bind(self: *History) !ops.KVCache {
        return ops.KVCache.init(heads, head_dim, &self.keys, &self.values);
    }
};

// Mini uses 1e-6 rather than the engine's default 1e-5 RMS epsilon.
fn rms(input: *const Frame, weight: []const f32, output: *Frame) !void {
    var squares: f64 = 0;
    for (input) |x| squares += x * x;
    const gain = try ops.rsqrt(@as(f32, @floatCast(squares / width)) + 1e-6);
    for (input, weight, output) |x, w, *y| y.* = x * gain * w;
    try ops.checkFinite(output);
}

fn attention(cache: *ops.KVCache, table: ops.Rope.Table, qkv: *[3 * width]f32, out: ?*Frame) !void {
    const q = qkv[0..width];
    const k = qkv[width .. 2 * width];
    const v = qkv[2 * width ..];
    const pos = cache.next_position;
    for (0..heads) |head| {
        const start = head * head_dim;
        try rope.apply(k[start..][0..head_dim], pos, table);
        if (out != null) try rope.apply(q[start..][0..head_dim], pos, table);
    }
    _ = try cache.append(k, v);
    if (out) |dest| {
        var scores: [window]f32 = undefined;
        try cache.attention(q, pos, 1 / @sqrt(@as(f32, head_dim)), window, &scores, dest);
    }
}

const Layer = struct {
    n1: []const f32,
    qkv: cpu.Matrix,
    o: cpu.Matrix,
    ls1: []const f32,
    n2: []const f32,
    w1g: cpu.Matrix,
    w1u: cpu.Matrix,
    w2: cpu.Matrix,
    ls2: []const f32,

    fn init(g: *const gguf.Model, comptime prefix: []const u8) !Layer {
        return .{
            .n1 = try cpu.vector(g, prefix ++ "n1", width),
            .qkv = try cpu.Matrix.init(g, prefix ++ "qkv", width, 3 * width),
            .o = try cpu.Matrix.init(g, prefix ++ "o", width, width),
            .ls1 = try cpu.vector(g, prefix ++ "ls1", width),
            .n2 = try cpu.vector(g, prefix ++ "n2", width),
            .w1g = try cpu.Matrix.init(g, prefix ++ "w1g", width, ff),
            .w1u = try cpu.Matrix.init(g, prefix ++ "w1u", width, ff),
            .w2 = try cpu.Matrix.init(g, prefix ++ "w2", ff, width),
            .ls2 = try cpu.vector(g, prefix ++ "ls2", width),
        };
    }

    fn step(self: *const Layer, cache: *ops.KVCache, table: ops.Rope.Table, x: *Frame, kv_only: bool, exec: cpu.Execution) !void {
        var h: Frame = undefined;
        var qkv: [3 * width]f32 = undefined;
        try rms(x, self.n1, &h);
        try exec.mul(self.qkv, &h, &qkv);
        try attention(cache, table, &qkv, if (kv_only) null else &h);
        if (kv_only) return;

        var update: Frame = undefined;
        try exec.mul(self.o, &h, &update);
        for (x, &update, self.ls1) |*a, b, scale| a.* += b * scale;
        try rms(x, self.n2, &h);
        var gate: [ff]f32 = undefined;
        var up: [ff]f32 = undefined;
        try exec.mul(self.w1g, &h, &gate);
        try exec.mul(self.w1u, &h, &up);
        try ops.swiGlu(&up, &gate);
        try exec.mul(self.w2, &up, &update);
        for (x, &update, self.ls2) |*a, b, scale| a.* += b * scale;
    }
};

fn warmSuffix(frames: []const Frame) ![]const Frame {
    const start = frames.len -| 72;
    // decode checks each retained frame before updating the transformer.
    for (frames[0..start]) |*y| try ops.checkFinite(y);
    return frames[start..];
}

const FrameTarget = union(enum) {
    warm: usize,
    pcm: *[1920]f32,

    const Column = union(enum) {
        warm: usize,
        pcm: *[960]f32,
    };

    // Warm counts exclude the current frame or column. A null destination
    // still advances both caches but only needs K/V from the final layer.
    fn column(self: FrameTarget, phase: usize) ?Column {
        switch (self) {
            .warm => |frames_after| {
                const remaining = frames_after * 2 + 1 - phase;
                if (remaining >= seanet.warm_columns) return null;
                return .{ .warm = remaining };
            },
            .pcm => |out| return .{ .pcm = out[phase * 960 ..][0..960] },
        }
    }
};

pub const Decoder = struct {
    allocator: std.mem.Allocator,
    exec: cpu.Execution,
    winv: cpu.Matrix,
    rvq: cpu.Matrix,
    mean: []const f32,
    deviation: []const f32,
    input: cpu.Matrix,
    bias: []const f32,
    up: Upsampler,
    schedule: Schedule,
    layers: [layer_count]Layer,
    history: *[layer_count]History,
    caches: [layer_count]ops.KVCache,
    norm: []const f32,
    network: seanet.Network,

    pub fn init(a: std.mem.Allocator, g: *const gguf.Model, exec: cpu.Execution) !Decoder {
        try validateGeometry(g);
        const deviation = try cpu.vector(g, "norm.std", width);
        for (deviation) |s| if (!std.math.isFinite(s) or s <= 0) return error.InvalidDecoder;
        const history = try a.create([layer_count]History);
        errdefer a.destroy(history);
        var caches: [layer_count]ops.KVCache = undefined;
        for (&caches, history) |*cache, *storage| cache.* = try storage.bind();
        var network = try seanet.Network.init(a, g, exec);
        errdefer network.deinit();
        return .{
            .allocator = a,
            .exec = exec,
            .winv = try latentMatrix(g, "latent.winv"),
            .rvq = try latentMatrix(g, "latent.w_rvq"),
            .mean = try cpu.vector(g, "norm.mean", width),
            .deviation = deviation,
            .input = try cpu.Matrix.init(g, "inp.weight", width, width),
            .bias = try cpu.vector(g, "inp.bias", width),
            .up = try Upsampler.init(g),
            .schedule = try Schedule.init(),
            .layers = .{ try Layer.init(g, "tf.0."), try Layer.init(g, "tf.1.") },
            .history = history,
            .caches = caches,
            .norm = try cpu.vector(g, "tf.norm", width),
            .network = network,
        };
    }

    pub fn deinit(self: *Decoder) void {
        self.network.deinit();
        self.allocator.destroy(self.history);
        self.* = undefined;
    }

    pub fn reset(self: *Decoder) void {
        self.up.reset();
        for (&self.caches) |*cache| cache.reset();
        self.network.reset();
    }

    /// Begin an utterance from the raw voice, before any generated pauses.
    /// The transformer sees the last 72 frames; only columns within
    /// SEANet's causal history need to reach the convolution stack.
    pub fn warm(self: *Decoder, frames: []const Frame) !void {
        self.reset();
        const suffix = try warmSuffix(frames);
        for (suffix, 0..) |*y, i| try self.decode(y, .{ .warm = suffix.len - i - 1 });
    }

    /// Emit one 80 ms frame. On failure discard the output; state is reset.
    pub fn push(self: *Decoder, y: *const Frame, out: *[1920]f32) !void {
        try self.decode(y, .{ .pcm = out });
    }

    fn decode(self: *Decoder, y: *const Frame, target: FrameTarget) !void {
        errdefer self.reset();
        try ops.checkFinite(y);
        var z: Frame = undefined;
        var input: Frame = undefined;
        try self.exec.mul(self.winv, y, &z);
        try self.exec.mul(self.rvq, &z, &input);
        for (&input, self.mean, self.deviation) |*v, mean, sd| v.* = (v.* - mean) / sd;
        try ops.checkFinite(&input);
        try self.exec.mul(self.input, &input, &z);
        try ops.add(&z, self.bias);
        var halves: [2]Frame = undefined;
        self.up.expand(&z, &halves);
        for (&halves, 0..) |*x, phase| {
            const column = target.column(phase);
            var phases: [head_dim / 2]ops.Rope.Phase = undefined;
            const table = try self.schedule.precompute(self.caches[0].next_position, &phases);
            for (&self.layers, &self.caches, 0..) |*layer, *cache, i| {
                try layer.step(cache, table, x, column == null and i == layer_count - 1, self.exec);
            }
            if (column) |dest| {
                try rms(x, self.norm, x);
                switch (dest) {
                    .warm => |remaining| try self.network.warmColumn(x, remaining),
                    .pcm => |out| try self.network.push(x, out),
                }
            }
        }
    }
};
