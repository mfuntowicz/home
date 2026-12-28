//! Streaming, causal SEANet synthesis. Each transformer column emits 960 samples.
const std = @import("std");
const gguf = @import("../gguf.zig");
const ops = @import("../ops.zig");
const threadpool = @import("../threadpool.zig");
const cpu = @import("cpu.zig");

test "dilated impulse crosses the history wrap; reset discards pending taps" {
    var weights: [3][2][32]f32 = @splat(@splat(@splat(0)));
    weights[0][0][31] = 5;
    weights[1][0][31] = 3;
    weights[2][0][31] = 2;
    weights[0][1][0] = -3;
    weights[1][1][0] = 4;
    weights[2][1][0] = 1;
    const bias = [2]f32{ 0.5, -1 };
    var conv: Causal(32, 2, 3, 3) = undefined;
    conv.weight = &weights;
    conv.bias = &bias;
    conv.reset();

    var x: [32]f32 = @splat(0);
    var y: [2]f32 = undefined;
    for (0..13) |t| {
        x[0] = if (t == 5) -1 else 0;
        x[31] = if (t == 5) 2 else 0;
        conv.push(&x, &y);
        const expected: [2]f32 = switch (t) {
            5 => .{ 4.5, -2 },
            8 => .{ 6.5, -5 },
            11 => .{ 10.5, 2 },
            else => bias,
        };
        try std.testing.expectEqualSlices(f32, &expected, &y);
    }
    x[31] = 1;
    conv.push(&x, &y);
    conv.reset();
    x[31] = 0;
    for (0..7) |_| {
        conv.push(&x, &y);
        try std.testing.expectEqualSlices(f32, &bias, &y);
    }
}

test "transposed convolution overlaps matching phases and applies bias only once" {
    var overlap: Overlap(2, 2) = undefined;
    overlap.reset();
    const bias = [2]f32{ 0.25, -0.5 };
    overlap.projected = .{ .{ 1, 2 }, .{ 3, 4 }, .{ 5, 6 }, .{ 7, 8 } };
    const first = overlap.take(&bias);
    try std.testing.expectEqualSlices(f32, &.{ 1.25, 1.5 }, &first[0]);
    try std.testing.expectEqualSlices(f32, &.{ 3.25, 3.5 }, &first[1]);

    overlap.projected = .{ .{ -1, 3 }, .{ 2, -4 }, .{ 10, 11 }, .{ 12, 13 } };
    const second = overlap.take(&bias);
    try std.testing.expectEqualSlices(f32, &.{ 4.25, 8.5 }, &second[0]);
    try std.testing.expectEqualSlices(f32, &.{ 9.25, 3.5 }, &second[1]);
    overlap.reset();
    overlap.projected = @splat(@splat(0));
    for (overlap.take(&bias)) |*row| try std.testing.expectEqualSlices(f32, &bias, row);
}

test "Snake uses per-channel alpha and inverse coefficients in place" {
    const snake: Snake = .{ .alpha = &.{ std.math.pi, 0, std.math.pi / 4.0 }, .inv = &.{ 2, 4, 3 } };
    var x = [3]f32{ -0.5, 0.75, 1 };
    snake.apply(&x, &x);
    for (x, [3]f32{ 1.5, 0.75, 2.5 }) |actual, expected| {
        try std.testing.expectApproxEqAbs(expected, actual, 1e-6);
    }
}

test "warm suffix keeps the oldest audible phase through overlap and dilation, even after reset" {
    // Exercise the last two real stages (20 samples per input). Channel zero
    // takes both phase-zero paths through each upsampler and the oldest tap
    // through every residual. All other channels and biases are silent.
    const Fixture = struct {
        const zeros: [128]f32 = @splat(0);
        const output = blk: {
            var w: [7][1][32]f32 = @splat(@splat(@splat(0)));
            w[0][0][0] = 1;
            w[6][0][0] = 2;
            break :blk w;
        };

        fn identity(comptime n: usize) Snake {
            return .{ .alpha = zeros[0..n], .inv = zeros[0..n] };
        }

        fn init(layers: *Layers) Network {
            layers.exec = .{};
            inline for (2..4) |i| {
                const inputs = channels[i];
                const width = channels[i + 1];
                const rows = 2 * ratios[i] * width;
                const Weights = struct {
                    const up = blk: {
                        var w: [rows * inputs]f32 = @splat(0);
                        w[0] = 1;
                        w[rows / 2 * inputs] = 1;
                        break :blk w;
                    };
                    const delayed = blk: {
                        var w: [3][width / 2][width]f32 = @splat(@splat(@splat(0)));
                        w[0][0][0] = 1;
                        break :blk w;
                    };
                };
                const stage = &layers.stages[i];
                stage.act = identity(inputs);
                stage.up = .{ .input = inputs, .output = rows, .weights = .{ .dense = &Weights.up } };
                stage.bias = zeros[0..width];
                inline for (0..stage.blocks.len) |j| {
                    const block = &stage.blocks[j];
                    block.a1 = identity(width);
                    block.conv.weight = &Weights.delayed;
                    block.conv.bias = zeros[0 .. width / 2];
                    block.a2 = identity(width / 2);
                    block.projection = .{
                        .input = width / 2,
                        .output = width,
                        .weights = .{ .dense = Weights.up[0 .. width * width / 2] },
                    };
                    block.bias = zeros[0..width];
                }
            }
            layers.out_act = identity(32);
            layers.out_conv.weight = &output;
            layers.out_conv.bias = &.{0};
            return .{ .layers = layers, .allocator = std.testing.allocator };
        }
    };

    var reference: Layers = undefined;
    var suffix: Layers = undefined;
    var full = Fixture.init(&reference);
    var trimmed = Fixture.init(&suffix);
    for ([_]usize{ 9, 1 }) |length| {
        full.reset();
        trimmed.reset();
        var expected: [20]f32 = undefined;
        for (0..length) |t| {
            var x: [128]f32 = @splat(0);
            x[0] = if (t == 0) 0.25 else if (t == 1) -0.5 else 0;
            try reference.render(2, &x, &expected);
            try suffix.warm(2, &x, length - 1 - t);
        }
        // The impulse nine columns back has expired. The one eight back
        // reaches sample zero only via both tails and every delayed tap.
        for (0..8) |t| {
            var x: [128]f32 = @splat(0);
            var actual: [20]f32 = undefined;
            try reference.render(2, &x, &expected);
            try suffix.render(2, &x, &actual);
            if (t == 0 and length == 9) try std.testing.expectEqual(-0.5, expected[0]);
            if (t == 0 and length == 1) try std.testing.expect(expected[0] > 0);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&actual));
        }
        var bad: [512]f32 = @splat(0);
        bad[511] = std.math.nan(f32);
        try std.testing.expectError(error.NonFinite, trimmed.warmColumn(&bad, warm_columns - 1));
        var overflow: [32]f32 = @splat(0);
        overflow[0] = std.math.floatMax(f32);
        try std.testing.expectError(error.NonFinite, suffix.warm(4, &overflow, 0));
    }
}

test "cancelled SEANet up projections reset both warm and audible input history" {
    var pool: threadpool.Pool = undefined;
    try pool.init(std.testing.io, 2);
    defer pool.deinit();
    var token: threadpool.CancelToken = .{};
    var layers: Layers = undefined;
    layers.exec = .{ .pool = &pool, .token = &token };
    var network: Network = .{ .allocator = std.testing.allocator, .layers = &layers };
    network.reset();

    // Both paths update conv0 before reaching the first cancellable projection.
    const expanded = 2 * ratios[0] * channels[1];
    const weights = try std.testing.allocator.alloc(f32, channels[0] * expanded);
    defer std.testing.allocator.free(weights);
    @memset(weights, 0);
    const zeros: [512]f32 = @splat(0);
    layers.conv0.weight = @ptrCast(weights.ptr);
    layers.conv0.bias = &zeros;
    layers.stages[0].act = .{ .alpha = &zeros, .inv = &zeros };
    layers.stages[0].up = .{ .input = channels[0], .output = expanded, .weights = .{ .dense = weights } };

    const x: [512]f32 = @splat(1);
    try network.warmColumn(&x, warm_columns - 1);
    token.cancel();
    try std.testing.expectError(error.Cancelled, network.warmColumn(&x, warm_inputs[0] - 1));
    for (&layers.conv0.history) |*row| try std.testing.expectEqualSlices(f32, &zeros, row);
    var out: [960]f32 = @splat(-1);
    try std.testing.expectError(error.Cancelled, network.push(&x, &out));
    for (&layers.conv0.history) |*row| try std.testing.expectEqualSlices(f32, &zeros, row);
    for (out) |sample| try std.testing.expectEqual(-1, sample);
}

const ratios = [_]u32{ 8, 6, 5, 4 };
const channels = [_]u32{ 512, 256, 128, 64, 32 };

// Work backwards from the input ring of the final convolution. Before
// rounding up to complete strides, include every residual's dilated history.
// One more input supplies the overlap tail for the first required stride.
const warm_inputs = blk: {
    const rings: Layers = undefined;
    var counts: [channels.len]usize = undefined;
    counts[ratios.len] = rings.out_conv.history.len;
    var i: usize = ratios.len;
    while (i > 0) {
        i -= 1;
        var frames = counts[i + 1];
        for (0..rings.stages[i].blocks.len) |j| frames += rings.stages[i].blocks[j].conv.history.len;
        counts[i] = 1 + (frames + ratios[i] - 1) / ratios[i];
    }
    break :blk counts;
};

/// Number of normalized transformer columns that can affect future PCM.
pub const warm_columns = warm_inputs[0] + @as(Layers, undefined).conv0.history.len;

fn requireList(g: *const gguf.Model, key: []const u8, expected: []const u32) !void {
    const value = g.metadata(key) orelse return error.InvalidMetadata;
    if (value != .array) return error.InvalidMetadata;
    const actual: []const u32 = switch (value.array) {
        .uint32 => |v| v,
        .int32 => |v| @ptrCast(v),
        else => return error.InvalidMetadata,
    };
    if (!std.mem.eql(u32, actual, expected)) return error.InvalidMetadata;
}

const Snake = struct {
    alpha: []const f32,
    inv: []const f32,

    fn init(g: *const gguf.Model, comptime name: []const u8, n: usize) !Snake {
        return .{
            .alpha = try cpu.vector(g, name ++ ".alpha", n),
            .inv = try cpu.vector(g, name ++ ".inv", n),
        };
    }

    fn apply(self: Snake, x: []const f32, out: []f32) void {
        for (x, self.alpha, self.inv, out) |v, alpha, inv, *y| {
            const s = @sin(alpha * v);
            y.* = v + inv * (s * s);
        }
    }
};

// Each GGUF tap is a contiguous [output][input] matrix. All SEANet input
// widths are multiples of 16, so no unpacking, transpose or padding is needed.
fn dot(comptime n: usize, x: *const [n]f32, w: *const [n]f32) f32 {
    const V = @Vector(4, f32);
    var sums: [4]V = @splat(@splat(0));
    var i: usize = 0;
    while (i < n) : (i += 16) {
        inline for (0..4) |j| {
            const a: V = x[i + 4 * j ..][0..4].*;
            const b: V = w[i + 4 * j ..][0..4].*;
            sums[j] += a * b;
        }
    }
    return @reduce(.Add, (sums[0] + sums[1]) + (sums[2] + sums[3]));
}

fn Causal(comptime inputs: usize, comptime outputs: usize, comptime taps: usize, comptime dilation: usize) type {
    return struct {
        weight: *const [taps][outputs][inputs]f32,
        bias: []const f32,
        history: [(taps - 1) * dilation][inputs]f32,
        oldest: usize,

        fn bind(self: *@This(), g: *const gguf.Model, comptime name: []const u8) !void {
            const view = g.findTensor(name ++ ".weight") orelse return error.MissingTensor;
            if (view.dtype != .F32 or !std.mem.eql(u64, view.dims, &.{ inputs, outputs, taps }))
                return error.TensorMismatch;
            const values: []const f32 = @alignCast(std.mem.bytesAsSlice(f32, view.data));
            try ops.checkFinite(values);
            self.weight = @ptrCast(values.ptr);
            self.bias = try cpu.vector(g, name ++ ".bias", outputs);
        }

        fn reset(self: *@This()) void {
            @memset(&self.history, @splat(0));
            self.oldest = 0;
        }

        fn push(self: *@This(), x: *const [inputs]f32, out: *[outputs]f32) void {
            // Tap zero reads the oldest retained input. The final tap reads
            // x directly, before it replaces that oldest row in the ring.
            inline for (0..taps) |j| {
                const row = (self.oldest + j * dilation) % self.history.len;
                const source = if (j == taps - 1) x else &self.history[row];
                for (&self.weight[j], out) |*w, *y| {
                    const v = dot(inputs, source, w);
                    y.* = if (j == 0) v else y.* + v;
                }
            }
            for (out, self.bias) |*v, b| v.* += b;
            self.remember(x);
        }

        inline fn remember(self: *@This(), x: *const [inputs]f32) void {
            self.history[self.oldest] = x.*;
            self.oldest = (self.oldest + 1) % self.history.len;
        }
    };
}

fn Overlap(comptime ratio: usize, comptime width: usize) type {
    return struct {
        projected: [2 * ratio][width]f32,
        tail: [ratio][width]f32,

        fn reset(self: *@This()) void {
            @memset(&self.tail, @splat(0));
        }

        // A two-stride kernel emits its first stride now and contributes
        // its second to the next input. The retained tail is always unbiased.
        fn take(self: *@This(), bias: []const f32) *[ratio][width]f32 {
            const head = self.projected[0..ratio];
            for (head, &self.tail) |*frame, *prev| {
                for (frame, prev, bias) |*v, p, b| v.* = (v.* + p) + b;
            }
            @memcpy(&self.tail, self.projected[ratio..]);
            return head;
        }
    };
}

fn Residual(comptime width: usize, comptime dilation: usize) type {
    const hidden = width / 2;
    return struct {
        a1: Snake,
        conv: Causal(width, hidden, 3, dilation),
        a2: Snake,
        projection: cpu.Matrix,
        bias: []const f32,

        fn bind(self: *@This(), g: *const gguf.Model, comptime name: []const u8) !void {
            self.a1 = try Snake.init(g, name ++ ".a1", width);
            try self.conv.bind(g, name ++ ".conv1");
            self.a2 = try Snake.init(g, name ++ ".a2", hidden);
            self.projection = try cpu.Matrix.init(g, name ++ ".conv2.weight", hidden, width);
            self.bias = try cpu.vector(g, name ++ ".conv2.bias", width);
        }

        fn apply(self: *@This(), frame: *[width]f32) void {
            var scratch: [width]f32 = undefined;
            var y: [hidden]f32 = undefined;
            self.a1.apply(frame, &scratch);
            self.conv.push(&scratch, &y);
            self.a2.apply(&y, &y);
            self.projection.mul(&y, &scratch);
            for (frame, &scratch, self.bias) |*v, delta, b| v.* += delta + b;
        }
    };
}

fn Stage(comptime index: usize) type {
    const inputs = channels[index];
    const width = channels[index + 1];
    const ratio = ratios[index];
    const expanded = 2 * ratio * width;
    return struct {
        act: Snake,
        up: cpu.Matrix,
        bias: []const f32,
        overlap: Overlap(ratio, width),
        blocks: struct { Residual(width, 1), Residual(width, 3), Residual(width, 9) },

        fn bind(self: *@This(), g: *const gguf.Model) !void {
            const name = std.fmt.comptimePrint("st{d}", .{index});
            self.act = try Snake.init(g, name ++ ".act", inputs);
            self.up = try cpu.Matrix.init(g, name ++ ".up.weight", inputs, expanded);
            self.bias = try cpu.vector(g, name ++ ".up.bias", width);
            inline for (0..self.blocks.len) |i| {
                try self.blocks[i].bind(g, name ++ std.fmt.comptimePrint(".res{d}", .{i}));
            }
        }

        fn reset(self: *@This()) void {
            self.overlap.reset();
            inline for (0..self.blocks.len) |i| self.blocks[i].conv.reset();
        }

        fn expand(self: *@This(), x: *[inputs]f32, exec: cpu.Execution) !*[ratio][width]f32 {
            self.act.apply(x, x);
            const projection: *[expanded]f32 = @ptrCast(&self.overlap.projected);
            // Only the two wide strides merit dispatch. The last two stages
            // run 48 and 240 times per column, with much smaller projections.
            if (index < 2) {
                try exec.mul(self.up, x, projection);
            } else {
                self.up.mul(x, projection);
            }
            const frames = self.overlap.take(self.bias);
            inline for (0..self.blocks.len) |i| {
                for (frames) |*frame| self.blocks[i].apply(frame);
            }
            return frames;
        }
    };
}

// Process one stride at a time, keeping each stage's live output in its
// projection buffer rather than materializing an entire upsampled sequence.
const Layers = struct {
    exec: cpu.Execution,
    conv0: Causal(512, 512, 3, 1),
    stages: struct { Stage(0), Stage(1), Stage(2), Stage(3) },
    out_act: Snake,
    out_conv: Causal(32, 1, 7, 1),

    fn render(self: *Layers, comptime i: usize, x: *[channels[i]]f32, out: []f32) threadpool.RunError!void {
        if (i == ratios.len) {
            self.out_act.apply(x, x);
            self.out_conv.push(x, out[0..1]);
        } else {
            const frames = try self.stages[i].expand(x, self.exec);
            const count = out.len / frames.len;
            for (frames, 0..) |*frame, t| try self.render(i + 1, frame, out[t * count ..][0..count]);
        }
    }

    fn warm(self: *Layers, comptime i: usize, x: *[channels[i]]f32, remaining: usize) (ops.Error || threadpool.RunError)!void {
        if (remaining >= warm_inputs[i]) return;
        if (i == ratios.len) {
            self.out_act.apply(x, x);
            var sample: [1]f32 = undefined;
            self.out_conv.push(x, &sample);
            try ops.checkFinite(&sample);
        } else {
            const stage = &self.stages[i];
            const frames = try stage.expand(x, self.exec);
            // Some pending taps and the last overlap tail will be consumed
            // only after priming, so a finite final sample cannot check them.
            if (remaining == 0) {
                for (&stage.overlap.tail) |*row| try ops.checkFinite(row);
                inline for (0..stage.blocks.len) |j| {
                    for (&stage.blocks[j].conv.history) |*row| try ops.checkFinite(row);
                }
            }
            const last = remaining * frames.len + frames.len - 1;
            for (frames, 0..) |*frame, t| try self.warm(i + 1, frame, last - t);
        }
    }
};

/// One stream, borrowing immutable weights from the decoder GGUF.
pub const Network = struct {
    allocator: std.mem.Allocator,
    layers: *Layers,

    pub fn init(a: std.mem.Allocator, g: *const gguf.Model, exec: cpu.Execution) !Network {
        const c0 = g.metadata("minidec.c0") orelse return error.InvalidMetadata;
        if (c0 != .uint32 or c0.uint32 != channels[0]) return error.InvalidMetadata;
        try requireList(g, "minidec.ratios", &ratios);
        try requireList(g, "minidec.widths", channels[1..]);
        try requireList(g, "minidec.extra_res", &.{ 2, 2, 2, 2 });

        const layers = try a.create(Layers);
        errdefer a.destroy(layers);
        layers.exec = exec;
        try layers.conv0.bind(g, "conv0");
        inline for (0..ratios.len) |i| try layers.stages[i].bind(g);
        layers.out_act = try Snake.init(g, "out.act", 32);
        try layers.out_conv.bind(g, "out.conv");
        var network: Network = .{ .allocator = a, .layers = layers };
        network.reset();
        return network;
    }

    pub fn deinit(self: *Network) void {
        self.allocator.destroy(self.layers);
        self.* = undefined;
    }

    pub fn reset(self: *Network) void {
        self.layers.conv0.reset();
        inline for (0..ratios.len) |i| self.layers.stages[i].reset();
        self.layers.out_conv.reset();
    }

    /// Prime in chronological order after reset. `remaining` counts only
    /// later reference columns, not this one or the first audible column.
    pub fn warmColumn(self: *Network, x: *const [512]f32, remaining: usize) !void {
        try ops.checkFinite(x);
        if (remaining >= warm_inputs[0]) {
            // Only conv0's input history survives this far from playback.
            self.layers.conv0.remember(x);
            return;
        }
        errdefer self.reset();
        var h: [512]f32 = undefined;
        self.layers.conv0.push(x, &h);
        try self.layers.warm(0, &h, remaining);
    }

    pub fn push(self: *Network, x: *const [512]f32, out: *[960]f32) !void {
        try ops.checkFinite(x);
        errdefer self.reset();
        var h: [512]f32 = undefined;
        self.layers.conv0.push(x, &h);
        try self.layers.render(0, &h, out);
        try ops.checkFinite(out);
        for (out) |*v| v.* = std.math.clamp(std.math.tanh(v.*), -1, 1);
    }
};
