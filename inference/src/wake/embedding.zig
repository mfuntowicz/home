//! The 76×32 embedding CNN is valid in time, padded only in frequency.
//! Keeping two inputs per temporal convolution and one half-pool per stride
//! computes successive overlapping windows without replaying 68 mel rows.
const std = @import("std");
const onnx = @import("onnx.zig");
const mel = @import("mel.zig");
const testing = std.testing;

test "speech embedding transposes OIHW taps and applies symmetric frequency padding, bias, leaky ReLU and floor" {
    const model = try testing.allocator.create(Model);
    defer testing.allocator.destroy(model);
    model.floor = -4;
    const layer: Layer = .{ .input = 2, .output = 8, .width = 2, .kh = 1, .kw = 3 };
    var filters: [8 * 2 * 3]f32 = @splat(0);
    filters[0..6].* = .{ 1, 2, 3, 4, 5, 6 };
    filters[7] = -10;
    model.pack(layer, &filters, &.{ 1, 0, 0, 0, 0, 0, 0, 0 });
    var state: State = .{};
    var y: [16]f32 = undefined;
    try testing.expect(model.step(&state, 0, layer, &.{ 1, 2, 3, 4 }, &y));
    try testing.expectEqual(@as(f32, 46), y[0]);
    try testing.expectEqual(@as(f32, 36), y[8]);
    try testing.expectEqual(@as(f32, -2), y[1]);
    try testing.expectEqual(@as(f32, -4), y[9]);
}

test "embedding convolution matches scalar OIHW bits across frequency edges, temporal rows and odd output groups" {
    @setFloatMode(.strict);
    const model = try testing.allocator.create(Model);
    defer testing.allocator.destroy(model);
    model.floor = -0.375;
    var prng = std.Random.DefaultPrng.init(0x7761_6b65);
    const random = prng.random();
    var samples: [3][7 * 24]f32 = undefined;
    var filters: [24 * 24 * 3]f32 = undefined;
    var bias: [24]f32 = undefined;
    for (&samples) |*row| {
        for (row) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 30001;
    }
    for (&filters) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 32003;
    for (&bias) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 20003;

    var saw_leaky = false;
    var saw_floor = false;
    for ([_]Layer{
        .{ .input = 24, .output = 24, .width = 2, .kh = 1, .kw = 3 },
        .{ .input = 24, .output = 24, .width = 2, .kh = 3, .kw = 1 },
        .{ .input = 24, .output = 24, .width = 1, .kh = 3, .kw = 1, .linear = true },
        .{ .input = 1, .output = 24, .width = 7, .kh = 3, .kw = 3 },
        .{ .input = 8, .output = 24, .width = 7, .kh = 1, .kw = 3 },
        .{ .input = 8, .output = 24, .width = 5, .kh = 3, .kw = 1 },
    }) |layer| {
        const n = layer.width * layer.input;
        const rows: [3][]const f32 = .{ samples[0][0..n], samples[1][0..n], samples[2][0..n] };
        model.pack(layer, filters[0 .. layer.output * layer.input * layer.kh * layer.kw], if (layer.linear) null else &bias);
        var actual: [7 * 24 + 2]f32 = @splat(-123);
        var expected: [actual.len]f32 = @splat(-123);
        model.convolve(layer, rows, actual[1..][0 .. layer.width * layer.output]);

        for (0..layer.width) |bin| {
            const radius = layer.kw / 2;
            const first = bin -| radius;
            const end = @min(layer.width, bin + radius + 1);
            for (0..layer.output) |out| {
                var sum: f32 = 0;
                for (0..layer.kh) |t| {
                    for (first..end) |src| {
                        const tap = src + radius - bin;
                        for (0..layer.input) |c| {
                            const oi = out * layer.input + c;
                            sum += rows[t][src * layer.input + c] * filters[(oi * layer.kh + t) * layer.kw + tap];
                        }
                    }
                }
                if (!layer.linear) {
                    sum += bias[out];
                    if (sum < 0) sum *= 0.2;
                    saw_leaky = saw_leaky or (bias[out] < 0 and sum < 0 and sum > model.floor);
                    saw_floor = saw_floor or sum < model.floor;
                    sum = @max(sum, model.floor);
                }
                expected[1 + bin * layer.output + out] = sum;
            }
        }
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(&expected), std.mem.sliceAsBytes(&actual));
    }
    try testing.expect(saw_leaky and saw_floor);
}

test "valid time convolution reuses both previous rows and pool consumes distinct pairs" {
    const model = try testing.allocator.create(Model);
    defer testing.allocator.destroy(model);
    model.floor = 0;
    const layer: Layer = .{ .input = 1, .output = 8, .width = 2, .kh = 3, .kw = 1, .pool = .both };
    var filters: [8 * 3]f32 = @splat(0);
    filters[0..3].* = .{ 100, 10, 1 };
    model.pack(layer, &filters, &.{ 0, 0, 0, 0, 0, 0, 0, 0 });
    var state: State = .{};
    var y: [16]f32 = undefined;
    const rows = [_][2]f32{ .{ 9, 0 }, .{ 1, 2 }, .{ 3, 4 }, .{ 5, 6 }, .{ 7, 8 }, .{ 1, 2 } };
    for (&rows, 0..) |*row, i| {
        const ready = model.step(&state, 0, layer, row, &y);
        try testing.expectEqual(i == 3 or i == 5, ready);
        if (i == 3) try testing.expectEqual(@as(f32, 913), y[0]);
        if (i == 5) try testing.expectEqual(@as(f32, 682), y[0]);
    }
}

pub const Vector = [96]f32;
pub const receptive_field = 76;
pub const stride = 8;
const lanes = 8;
const V = @Vector(lanes, f32);
const Pool = enum { none, frequency, both };
const Layer = struct {
    input: usize,
    output: usize,
    width: usize,
    kh: usize,
    kw: usize,
    pool: Pool = .none,
    linear: bool = false,
    weights: usize = 0,
    bias: usize = 0,
    history: usize = 0,
};

const Plan = struct {
    layers: [20]Layer = undefined,
    weights: usize = 0,
    bias: usize = 0,
    history: usize = 0,
    scratch: usize = 0,
};

const plan = blk: {
    var p: Plan = .{};
    var width: usize = 32;
    var input: usize = 1;
    for (&p.layers, 0..) |*layer, i| {
        const output: usize = switch (i) {
            0...2 => 24,
            3...6 => 48,
            7...10 => 72,
            else => 96,
        };
        const pool: Pool = switch (i) {
            2, 10, 18 => .both,
            6, 14 => .frequency,
            else => .none,
        };
        layer.* = .{
            .input = input,
            .output = output,
            .width = width,
            .kh = if (i % 2 == 0 or i == 19) 3 else 1,
            .kw = if (i == 0 or (i % 2 == 1 and i != 19)) 3 else 1,
            .pool = pool,
            .linear = i == 19,
            .weights = p.weights,
            .bias = p.bias,
            .history = p.history,
        };
        p.weights += layer.kh * layer.kw * input * output / lanes;
        if (!layer.linear) p.bias += output / lanes;
        p.scratch = @max(p.scratch, width * output);
        p.history += (layer.kh - 1) * width * input;
        if (pool != .none) width /= 2;
        if (pool == .both) p.history += width * output;
        input = output;
    }
    break :blk p;
};

pub const State = struct {
    past: [plan.history]f32 = @splat(0),
    // 0/1: filling the two-row ring; 2/3: full, oldest row 0/1.
    received: [plan.layers.len]u2 = @splat(0),
    pending: [plan.layers.len]bool = @splat(false),
};

pub const Model = struct {
    weights: [plan.weights]V,
    bias: [plan.bias]V,
    floor: f32,

    /// Pack once, so the protobuf and its unaligned data can be released.
    pub fn init(self: *Model, source: *const onnx.Model) !void {
        self.floor = (try source.floats("const_fold_opt__287", &.{ 1, 1, 1, 1 }))[0];
        var buf: [64]u8 = undefined;
        for (plan.layers, 0..) |layer, i| {
            const name = if (i == 0)
                "model/conv2d/Conv2D_weights_fused_bn"
            else if (layer.linear)
                "model/conv2d_19/Conv2D/ReadVariableOp:0"
            else
                try std.fmt.bufPrint(&buf, "model/conv2d_{d}/Conv2D_weights_fused_bn", .{i});
            const w = try source.floats(name, &.{ layer.output, layer.input, layer.kh, layer.kw });
            if (layer.linear) {
                self.pack(layer, w, null);
            } else {
                const b = if (i == 0)
                    "model/conv2d/Conv2D_bias_fused_bn"
                else
                    try std.fmt.bufPrint(&buf, "model/conv2d_{d}/Conv2D_bias_fused_bn", .{i});
                self.pack(layer, w, try source.floats(b, &.{layer.output}));
            }
        }
    }

    // ONNX [output,input,time,bin] → [output group,time,bin,input,lane].
    fn pack(self: *Model, layer: Layer, weights: onnx.Floats, bias: ?onnx.Floats) void {
        const taps = layer.kh * layer.kw;
        var offset = layer.weights;
        for (0..layer.output / lanes) |group| {
            if (bias) |b| self.bias[layer.bias + group] = b[group * lanes ..][0..lanes].*;
            for (0..taps) |tap| {
                for (0..layer.input) |channel| {
                    var stripe: V = undefined;
                    inline for (0..lanes) |lane| {
                        const output = group * lanes + lane;
                        stripe[lane] = weights[(output * layer.input + channel) * taps + tap];
                    }
                    self.weights[offset] = stripe;
                    offset += 1;
                }
            }
        }
    }

    fn convolve(self: *const Model, layer: Layer, rows: [3][]const f32, y: []f32) void {
        const size = layer.input * layer.kh * layer.kw;
        const pad = layer.kw / 2;
        for (0..layer.output / lanes) |group| {
            const kernel = self.weights[layer.weights + group * size ..][0..size];
            var bin: usize = 0;
            while (bin < layer.width) {
                // Only pair bins whose entire frequency kernels are in bounds.
                if (bin >= pad and bin + 1 + pad < layer.width) {
                    self.convolveBins(2, layer, rows, kernel, group, bin, y);
                    bin += 2;
                } else {
                    self.convolveBins(1, layer, rows, kernel, group, bin, y);
                    bin += 1;
                }
            }
        }
    }

    inline fn convolveBins(self: *const Model, comptime bins: usize, layer: Layer, rows: [3][]const f32, kernel: []const V, group: usize, bin: usize, y: []f32) void {
        const pad = layer.kw / 2;
        var sums: [bins]V = @splat(@splat(0));
        for (rows[0..layer.kh], 0..) |row, t| {
            for (0..layer.kw) |tap| {
                if (bins == 1 and (bin + tap < pad or bin + tap >= layer.width + pad)) continue;
                const inputs = row[(bin + tap - pad) * layer.input ..][0 .. bins * layer.input];
                const stripe = kernel[(t * layer.kw + tap) * layer.input ..][0..layer.input];
                for (stripe, 0..) |w, c| {
                    inline for (0..bins) |i| sums[i] += @as(V, @splat(inputs[i * layer.input + c])) * w;
                }
            }
        }
        inline for (0..bins) |i| {
            var sum = sums[i];
            if (!layer.linear) {
                sum += self.bias[layer.bias + group];
                sum = @max(@as(V, @splat(self.floor)), @max(sum, sum * @as(V, @splat(0.2))));
            }
            y[(bin + i) * layer.output + group * lanes ..][0..lanes].* = sum;
        }
    }

    fn step(self: *const Model, state: *State, id: usize, layer: Layer, x: []const f32, y: []f32) bool {
        if (layer.kh == 3) {
            const n = state.received[id];
            const previous = state.past[layer.history..][0 .. 2 * x.len];
            const a = previous[0..x.len];
            const b = previous[x.len..];
            const oldest = if (n % 2 == 0) a else b;
            const latest = if (n % 2 == 0) b else a;
            defer @memcpy(oldest, x);
            state.received[id] = if (n == 3) 2 else n + 1;
            if (n < 2) return false;
            self.convolve(layer, .{ oldest, latest, x }, y);
        } else {
            self.convolve(layer, .{ x, x, x }, y);
        }
        if (layer.pool == .none) return true;

        // Adjacent frequency bins compact in place before the temporal pool.
        for (0..layer.width / 2) |bin| {
            const first = 2 * bin * layer.output;
            for (0..layer.output) |channel| {
                const i = first + channel;
                y[bin * layer.output + channel] = @max(y[i], y[i + layer.output]);
            }
        }
        if (layer.pool == .both) {
            const pooled = y[0 .. y.len / 2];
            const prior = state.past[layer.history + 2 * x.len ..][0..pooled.len];
            state.pending[id] = !state.pending[id];
            if (state.pending[id]) {
                @memcpy(prior, pooled);
                return false;
            }
            for (pooled, prior) |*value, old| value.* = @max(value.*, old);
        }
        return true;
    }

    /// One output at mel row 76, then one every eight rows.
    pub fn push(self: *const Model, state: *State, row: *const mel.Row, out: *Vector) bool {
        var scratch: [2][plan.scratch]f32 = undefined;
        var x: []const f32 = row;
        for (plan.layers, 0..) |layer, i| {
            const y: []f32 = if (layer.linear) out else scratch[i % 2][0 .. layer.width * layer.output];
            if (!self.step(state, i, layer, x, y)) return false;
            x = if (layer.pool == .none) y else y[0 .. y.len / 2];
        }
        return true;
    }
};
