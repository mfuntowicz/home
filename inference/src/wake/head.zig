//! The release heads are two hidden affine/ReLU layers and an output
//! projection. Tensor views borrow the authenticated classifier file.
const std = @import("std");
const onnx = @import("onnx.zig");
const testing = std.testing;

test "Jarvis passes through a low score and invokes the verifier at exactly one half" {
    const inputs: [1536]f32 = @splat(0);
    const first: [16 * 1536]f32 = @splat(0);
    const second: [16 * 16]f32 = @splat(0);
    const zeros: [16]f32 = @splat(0);
    var bias = [_]f32{-1};
    const primary: Network = .{
        .first = .{ .weight = &first, .bias = &zeros },
        .second = .{ .weight = &second, .bias = &zeros },
        .output = .{ .weight = &zeros, .bias = &bias },
    };
    var verifier = primary;
    verifier.output.bias = &.{1};
    const model: Classifier = .{ .head = .hey_jarvis, .primary = primary, .verifier = verifier };
    try testing.expectApproxEqAbs(@as(f32, 0.26894143), model.score(&inputs, 0).values[0], 1e-6);
    bias[0] = 0;
    try testing.expectApproxEqAbs(@as(f32, 0.7310586), model.score(&inputs, 0).values[0], 1e-6);
}

test "timer clips negative logits before softmax and normalizes large ties" {
    var values = [_]f32{ -5, 0, -2, 0, -3, 0, -1 };
    timerProbabilities(&values);
    for (values) |p| try testing.expectApproxEqAbs(@as(f32, 1.0 / 7.0), p, 1e-6);
    values = .{ -1, 120, 0, 0, 120, 0, 0 };
    timerProbabilities(&values);
    try testing.expectEqual(@as(f32, 0.5), values[1]);
    try testing.expectEqual(@as(f32, 0.5), values[4]);
}

/// The first `len` entries are valid. Timer includes background at index 0.
pub const Scores = struct {
    len: usize,
    values: [onnx.timer_classes.len]f32 = @splat(0),
};

const Params = struct {
    weight: onnx.Floats,
    bias: onnx.Floats,

    fn bind(source: *const onnx.Model, comptime name: []const u8, shape: []const usize) !Params {
        return .{
            .weight = try source.floats(name ++ ".weight", shape),
            .bias = try source.floats(name ++ ".bias", shape[0..1]),
        };
    }

    fn project(self: *const Params, x: []const f32, y: []f32) void {
        for (y, self.bias, 0..) |*value, bias, i| {
            value.* = onnx.dot(x, self.weight[i * x.len ..][0..x.len]) + bias;
        }
    }

    fn normalizeRelu(self: *const Params, x: []f32) void {
        const n: f32 = @floatFromInt(x.len);
        var sum: f32 = 0;
        for (x) |v| sum += v;
        const mean = sum / n;
        for (x) |*v| v.* -= mean;
        const inv_std = 1 / @sqrt(onnx.dot(x, x) / n + 1e-5);
        for (x, self.weight, self.bias) |*v, scale, bias| v.* = @max(0, v.* * inv_std * scale + bias);
    }
};

const Network = struct {
    first: Params,
    second: Params,
    output: Params,
    norms: ?[2]Params = null,

    fn init(source: *const onnx.Model, comptime prefix: []const u8, inputs: usize, width: usize, outputs: usize, comptime normalized: bool) !Network {
        return .{
            .first = try Params.bind(source, prefix ++ "1", &.{ width, inputs }),
            .second = try Params.bind(source, prefix ++ (if (normalized) "4" else "3"), &.{ width, width }),
            .output = try Params.bind(source, prefix ++ (if (normalized) "7" else "5"), &.{ outputs, width }),
            .norms = if (normalized) .{
                try Params.bind(source, prefix ++ "2", &.{width}),
                try Params.bind(source, prefix ++ "5", &.{width}),
            } else null,
        };
    }

    fn activate(self: *const Network, comptime layer: usize, values: []f32) void {
        if (self.norms) |*norms| return norms[layer].normalizeRelu(values);
        for (values) |*v| v.* = @max(0, v.*);
    }

    fn run(self: *const Network, x: []const f32, oldest: usize, logits: []f32) void {
        var hidden: [2][128]f32 = undefined;
        const a = hidden[0][0..self.first.bias.len];
        const b = hidden[1][0..self.second.bias.len];
        // Flatten oldest to newest without copying either part of the ring.
        const first = x[oldest..];
        const second = x[0..oldest];
        for (a, self.first.bias, 0..) |*value, bias, i| {
            const w = self.first.weight[i * x.len ..][0..x.len];
            const sum = onnx.dot(first, w[0..first.len]) + onnx.dot(second, w[first.len..]);
            value.* = sum + bias;
        }
        self.activate(0, a);
        self.second.project(a, b);
        self.activate(1, b);
        self.output.project(b, logits);
    }

    fn probability(self: *const Network, x: []const f32, oldest: usize) f32 {
        var logit: [1]f32 = undefined;
        self.run(x, oldest, &logit);
        return 1 / (1 + @exp(-logit[0]));
    }
};

fn timerProbabilities(values: *[onnx.timer_classes.len]f32) void {
    var peak: f32 = 0;
    for (values) |*v| {
        v.* = @max(0, v.*);
        peak = @max(peak, v.*);
    }
    var sum: f32 = 0;
    for (values) |*v| {
        v.* = @exp(v.* - peak);
        sum += v.*;
    }
    for (values) |*v| v.* /= sum;
}

pub const Classifier = struct {
    head: onnx.Head,
    primary: Network,
    verifier: ?Network = null,

    pub fn init(source: *const onnx.Model, head: onnx.Head) !Classifier {
        const inputs = head.frames() * 96;
        return .{
            .head = head,
            .primary = switch (head) {
                .alexa, .weather => try Network.init(source, "", inputs, 128, 1, false),
                .timer => try Network.init(source, "model.", inputs, 128, head.outputs(), false),
                .hey_mycroft => try Network.init(source, "", inputs, 128, 1, true),
                .hey_rhasspy => try Network.init(source, "", inputs, 32, 1, true),
                .hey_jarvis => try Network.init(source, "model.", inputs, 128, 1, true),
            },
            .verifier = if (head == .hey_jarvis) try Network.init(source, "verifier_model.", inputs, 64, 1, true) else null,
        };
    }

    pub fn score(self: *const Classifier, x: []const f32, oldest: usize) Scores {
        std.debug.assert(x.len == self.head.frames() * 96 and oldest < x.len and oldest % 96 == 0);
        var result: Scores = .{ .len = self.head.outputs() };
        if (self.head == .timer) {
            self.primary.run(x, oldest, &result.values);
            timerProbabilities(&result.values);
        } else {
            const p = self.primary.probability(x, oldest);
            result.values[0] = if (p >= 0.5 and self.verifier != null) self.verifier.?.probability(x, oldest) else p;
        }
        return result;
    }
};
