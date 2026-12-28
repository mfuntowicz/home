//! MiniTTS event and flow heads. All mapped weights borrow from the backbone.
const std = @import("std");
const gguf = @import("../gguf.zig");
const ops = @import("../ops.zig");
const cpu = @import("cpu.zig");
const testing = std.testing;

test "flow time uses left endpoints, with cosines before sines" {
    var freq: [128]f32 = @splat(0);
    freq[0] = 2 * std.math.pi;
    freq[127] = std.math.pi;
    var input: [256]f32 = undefined;
    const cosine = [_]f32{ 1, 0, -1, 0 };
    const sine = [_]f32{ 0, 1, 0, -1 };
    for (cosine, sine, 0..) |c, s, step| {
        timeFeatures(&freq, step, &input);
        try testing.expectApproxEqAbs(c, input[0], 1e-6);
        try testing.expectApproxEqAbs(s, input[128], 1e-6);
    }
    try testing.expectApproxEqAbs(@as(f32, -0.70710678), input[127], 1e-6);
    try testing.expectApproxEqAbs(@as(f32, 0.70710678), input[255], 1e-6);
}

test "learned time scaling uses sample variance but preserves the DC component" {
    var time: [512]f32 = @splat(1);
    @memset(time[256..], 3);
    var alpha: [512]f32 = @splat(1);
    alpha[0] = -2;
    try scaleTime(&time, &alpha);
    const deviation: f32 = @sqrt(512.0 / 511.0 + 1e-5);
    try testing.expectApproxEqAbs(-2 / deviation, time[0], 1e-6);
    try testing.expectApproxEqAbs(3 / deviation, time[511], 1e-6);
}

test "flow modulates learned layer norm before the MLP and unweighted norm at the output" {
    var x: [512]f32 = @splat(0.001);
    @memset(x[256..], -0.001);
    const gamma: [512]f32 = @splat(2);
    const beta: [512]f32 = @splat(1);
    var params: [1024]f32 = @splat(-1);
    @memset(params[512..], 0.5);
    var out: [512]f32 = undefined;
    try modulate(&x, &out, &gamma, &beta, &params);
    try testing.expectApproxEqAbs(@as(f32, 2.6213203), out[0], 1e-5);
    try testing.expectApproxEqAbs(@as(f32, -1.6213203), out[511], 1e-5);
    try modulate(&x, &x, null, null, &params);
    try testing.expectApproxEqAbs(@as(f32, 0.06066017), x[0], 1e-5);
    try testing.expectApproxEqAbs(@as(f32, -2.0606602), x[511], 1e-5);
}

test "reference projection preserves cancellation; affH corrects the reconstructed frame, not the reference" {
    const mean: [512]f32 = @splat(4);
    var down: [96][512]f32 = @splat(@splat(0));
    var up: [512][96]f32 = @splat(@splat(0));
    down[0][1] = 1;
    down[0][2] = 1;
    down[0][3] = -1;
    down[95][0] = 0.5;
    down[95][511] = 0.5;
    up[0][95] = 2;
    up[511][95] = 1;
    var head: Head = undefined;
    head.frames = .{ .mean = &mean, .down = &down, .up = &up, .scale = 2, .gain = @splat(1), .bias = @splat(0) };
    head.frames.gain[95] = 1.5;
    head.frames.bias[95] = -2;
    var y = mean;
    y[0] = 10;
    y[1] = 1e9;
    y[2] = 5;
    y[3] = 1e9;
    y[511] = 6;
    var x: [96]f32 = undefined;
    try head.toX(&y, &x);
    try testing.expectEqual(0.5, x[0]);
    try testing.expectEqual(2, x[95]);
    // Reconstruction gives (12, 8), reprojecting gives 6, hence delta = 1.
    try head.toY(&x, &y);
    try testing.expectEqual(14, y[0]);
    try testing.expectEqual(4, y[1]);
    try testing.expectEqual(9, y[511]);
    y[0] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, head.toX(&y, &x));
    x = @splat(0);
    x[95] = std.math.floatMax(f32);
    try testing.expectError(error.NonFinite, head.toY(&x, &y));
}

test "reject invalid frame divisors and incomplete or nonfinite affH coefficients" {
    var file: gguf.Model = undefined;
    file.fields = .empty;
    defer file.fields.deinit(testing.allocator);
    for ([_]f32{ 0, -1, std.math.inf(f32), std.math.nan(f32) }) |bad| {
        try file.fields.put(testing.allocator, "minitts.frames.scale", .{ .float32 = bad });
        try testing.expectError(error.InvalidMetadata, frameScale(&file));
    }
    var gain: [96]f32 = @splat(1);
    const key = "minitts.post.a";
    try file.fields.put(testing.allocator, key, .{ .array = .{ .float32 = gain[0..95] } });
    try testing.expectError(error.InvalidMetadata, postCoefficients(&file, key));
    try file.fields.put(testing.allocator, key, .{ .array = .{ .float32 = &gain } });
    gain[95] = std.math.nan(f32);
    try testing.expectError(error.InvalidMetadata, postCoefficients(&file, key));
}

const width = 512;
const depth = 4;
const steps = 4;
const dt: f32 = 1.0 / @as(f32, steps);
const Hidden = [width]f32;

pub const Head = struct {
    events: Linear,
    condition: Linear,
    input: Linear,
    blocks: [depth]Block,
    final_modulation: Linear,
    velocity: Linear,
    times: [steps]Hidden,
    frames: Frames,

    pub fn init(g: *const gguf.Model) !Head {
        const dimensions = [_]struct { []const u8, u32 }{
            .{ "minitts.head_width", width },
            .{ "minitts.head_depth", depth },
            .{ "minitts.settings.steps", steps },
            .{ "minitts.z_dim", 128 },
            .{ "minitts.xdim", 96 },
            .{ "minitts.frames.k", 96 },
        };
        for (dimensions) |dim| {
            const value = g.metadata(dim[0]) orelse return error.InvalidMetadata;
            if (value != .uint32 or value.uint32 != dim[1]) return error.InvalidMetadata;
        }
        const post = g.metadata("minitts.post.tag") orelse return error.InvalidMetadata;
        if (post != .string or !std.mem.eql(u8, post.string, "affH")) return error.InvalidMetadata;

        var head: Head = .{
            .events = try Linear.init(g, "ev", 128, 111),
            .condition = try Linear.init(g, "head.cond", 128, width),
            .input = try Linear.init(g, "head.inp", 96, width),
            .blocks = undefined,
            .final_modulation = try Linear.init(g, "head.fada.1", width, 2 * width),
            .velocity = try Linear.init(g, "head.out", width, 96),
            .times = undefined,
            .frames = .{
                .scale = try frameScale(g),
                .gain = try postCoefficients(g, "minitts.post.a"),
                .bias = try postCoefficients(g, "minitts.post.b"),
                .mean = try cpu.vector(g, "frames.mean", 512),
                .down = try floatRows(g, "frames.down_t", 512, 96),
                .up = try floatRows(g, "frames.up_t", 96, 512),
            },
        };
        inline for (&head.blocks, 0..) |*block, i| {
            const prefix = std.fmt.comptimePrint("head.blocks.{d}.", .{i});
            block.* = .{
                .gamma = try cpu.vector(g, prefix ++ "ln.weight", width),
                .beta = try cpu.vector(g, prefix ++ "ln.bias", width),
                .adapt = try Linear.init(g, prefix ++ "ada.1", width, 3 * width),
                .first = try Linear.init(g, prefix ++ "mlp.0", width, width),
                .second = try Linear.init(g, prefix ++ "mlp.2", width, width),
            };
        }
        try embedTimes(g, &head.times);
        return head;
    }

    pub fn logits(self: *const Head, z: *const [128]f32, out: *[111]f32) !void {
        try ops.checkFinite(z);
        try self.events.apply(z, out);
    }

    /// Noise has already been scaled by sqrt(temperature). Each step predicts
    /// a velocity from the current point, not from the initial noise.
    pub fn sample(self: *const Head, z: *const [128]f32, noise: *const [96]f32, out: *[96]f32) !void {
        try ops.checkFinite(z);
        try ops.checkFinite(noise);
        var cond: Hidden = undefined;
        try self.condition.apply(z, &cond);
        var current = noise;
        for (&self.times) |*time| {
            var context: Hidden = undefined;
            for (&context, time, &cond) |*c, t, v| c.* = t + v;
            try ops.siluArray(&context);

            var h: Hidden = undefined;
            try self.input.apply(current, &h);
            for (&self.blocks) |*block| try block.update(&h, &context);
            var params: [2 * width]f32 = undefined;
            try self.final_modulation.apply(&context, &params);
            try modulate(&h, &h, null, null, &params);

            var v: [96]f32 = undefined;
            try self.velocity.apply(&h, &v);
            for (out, current, &v) |*next, x, velocity| next.* = x + dt * velocity;
            try ops.checkFinite(out);
            current = out;
        }
    }

    pub fn toX(self: *const Head, y: *const [512]f32, x: *[96]f32) !void {
        try ops.checkFinite(y);
        self.frames.project(y, x);
        for (x) |*value| value.* /= self.frames.scale;
        try ops.checkFinite(x);
    }

    pub fn toY(self: *const Head, x: *const [96]f32, y: *[512]f32) !void {
        const f = &self.frames;
        var scaled: [96]f32 = undefined;
        for (&scaled, x) |*dst, value| dst.* = value * f.scale;
        try ops.checkFinite(&scaled);
        for (y, f.mean, f.up) |*dst, mean, *row| dst.* = mean + @as(f32, @floatCast(dot(row, &scaled)));

        // affH acts on the unscaled coordinates of the reconstructed frame.
        // Project the correction, not the entire frame, back to decoder space.
        var projected: [96]f32 = undefined;
        f.project(y, &projected);
        var delta: [96]f64 = undefined;
        for (&delta, &projected, &f.gain, &f.bias) |*d, p, a, b| d.* = a * p + b - p;
        for (y, f.up) |*dst, *row| dst.* = @floatCast(@as(f64, dst.*) + dot(row, &delta));
        try ops.checkFinite(y);
    }
};

const Linear = struct {
    weight: cpu.Matrix,
    bias: []const f32,

    fn init(g: *const gguf.Model, comptime name: []const u8, input: usize, output: usize) !Linear {
        return .{
            .weight = try cpu.Matrix.init(g, name ++ ".weight", input, output),
            .bias = try cpu.vector(g, name ++ ".bias", output),
        };
    }

    fn apply(self: *const Linear, x: []const f32, out: []f32) !void {
        self.weight.mul(x, out);
        try ops.add(out, self.bias);
    }
};

const Block = struct {
    gamma: []const f32,
    beta: []const f32,
    adapt: Linear,
    first: Linear,
    second: Linear,

    fn update(self: *const Block, h: *Hidden, context: *const Hidden) !void {
        var params: [3 * width]f32 = undefined;
        try self.adapt.apply(context, &params);
        var t: Hidden = undefined;
        try modulate(h, &t, self.gamma, self.beta, params[0 .. 2 * width]);
        var mid: Hidden = undefined;
        try self.first.apply(&t, &mid);
        try ops.siluArray(&mid);
        try self.second.apply(&mid, &t);
        for (h, &t, params[2 * width ..]) |*value, update_value, gate| value.* += gate * update_value;
    }
};

fn modulate(x: *const Hidden, out: *Hidden, gamma: ?[]const f32, beta: ?[]const f32, params: *const [2 * width]f32) !void {
    // Flow normalization uses a smaller epsilon than the transformer.
    try ops.layerNorm(x, out, width, gamma, beta, 1e-6);
    for (out, params[0..width], params[width..]) |*v, shift, scale| v.* = v.* * (1 + scale) + shift;
    try ops.checkFinite(out);
}

fn timeFeatures(freq: []const f32, step: usize, input: *[256]f32) void {
    const time = @as(f32, @floatFromInt(step)) * dt;
    for (freq, input[0..128], input[128..]) |frequency, *c, *s| {
        const phase = time * frequency;
        c.* = @cos(phase);
        s.* = @sin(phase);
    }
}

fn scaleTime(time: *Hidden, alpha: []const f32) !void {
    var mean: f64 = 0;
    for (time) |v| mean += v;
    mean /= width;
    var sum: f64 = 0;
    for (time) |v| {
        const diff = v - mean;
        sum += diff * diff;
    }
    const deviation = @sqrt(@as(f32, @floatCast(sum / (width - 1))) + 1e-5);
    if (!std.math.isFinite(deviation)) return error.NonFinite;
    for (time, alpha) |*v, a| v.* = v.* * a / deviation;
    try ops.checkFinite(time);
}

fn embedTimes(g: *const gguf.Model, times: *[steps]Hidden) !void {
    const freq = try cpu.vector(g, "head.times.0.freq", 128);
    try ops.checkFinite(freq);
    const first = try floatRows(g, "head.times.0.mlp.0.weight", 256, width);
    const first_bias = try cpu.vector(g, "head.times.0.mlp.0.bias", width);
    const second = try floatRows(g, "head.times.0.mlp.2.weight", width, width);
    const second_bias = try cpu.vector(g, "head.times.0.mlp.2.bias", width);
    const alpha = try cpu.vector(g, "head.times.0.mlp.3.alpha", width);
    for (times, 0..) |*time, step| {
        var input: [256]f32 = undefined;
        timeFeatures(freq, step, &input);
        var mid: Hidden = undefined;
        for (&mid, first, first_bias) |*v, *row, b| {
            const t = @as(f32, @floatCast(dot(row, &input))) + b;
            v.* = t / (1 + @exp(-t));
        }
        for (time, second, second_bias) |*v, *row, b| v.* = @as(f32, @floatCast(dot(row, &mid))) + b;
        try scaleTime(time, alpha);
    }
}

const Frames = struct {
    mean: []const f32,
    down: *const [96][512]f32,
    up: *const [512][96]f32,
    scale: f32,
    gain: [96]f64,
    bias: [96]f64,

    fn project(self: *const Frames, y: *const [512]f32, out: *[96]f32) void {
        var centered: [512]f32 = undefined;
        for (&centered, y, self.mean) |*c, v, mean| c.* = v - mean;
        for (out, self.down) |*v, *row| v.* = @floatCast(dot(row, &centered));
    }
};

fn frameScale(g: *const gguf.Model) !f32 {
    const scale = g.metadata("minitts.frames.scale") orelse return error.InvalidMetadata;
    if (scale != .float32 or !std.math.isFinite(scale.float32) or scale.float32 <= 0) return error.InvalidMetadata;
    return scale.float32;
}

fn postCoefficients(g: *const gguf.Model, key: []const u8) ![96]f64 {
    const value = g.metadata(key) orelse return error.InvalidMetadata;
    if (value != .array) return error.InvalidMetadata;
    var coefficients: [96]f64 = undefined;
    switch (value.array) {
        inline .float32, .float64 => |items| {
            if (items.len != coefficients.len) return error.InvalidMetadata;
            for (&coefficients, items) |*dst, v| {
                if (!std.math.isFinite(v)) return error.InvalidMetadata;
                dst.* = v;
            }
        },
        else => return error.InvalidMetadata,
    }
    return coefficients;
}

// Unlike the learned flow projections, time and frame transforms accumulate
// in double precision over strictly F32 weights. GGUF tensor offsets are aligned.
fn floatRows(g: *const gguf.Model, name: []const u8, comptime input: usize, comptime output: usize) !*const [output][input]f32 {
    const tensor = g.findTensor(name) orelse return error.MissingTensor;
    if (tensor.dtype != .F32 or !std.mem.eql(u64, tensor.dims, &.{ input, output })) return error.TensorMismatch;
    return @ptrCast(@alignCast(tensor.data.ptr));
}

fn dot(row: []const f32, x: anytype) f64 {
    var sum: f64 = 0;
    for (row, x) |w, v| sum += @as(f64, w) * v;
    return sum;
}
