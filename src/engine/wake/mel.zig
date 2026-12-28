//! Streaming 16 kHz PCM and the two 512-point STFT convolutions exported by
//! openWakeWord. The model was trained on raw int16 amplitudes, not [-1, 1].
const std = @import("std");
const onnx = @import("onnx.zig");
const testing = std.testing;

test "first 80 ms produces five windows; subsequent blocks retain a 30 ms tail" {
    var stream: Stream = .{};
    for (0..3) |block| {
        for (0..1280) |i| {
            const chunk = stream.push(@intCast(1280 * block + i));
            if (i != 1279) {
                try testing.expect(chunk == null);
                continue;
            }
            const pcm = chunk orelse return error.LostBlock;
            try testing.expectEqual(@as(usize, if (block == 0) 5 else 8), frameCount(pcm.len));
            const start = if (block == 0) 0 else 1280 * block - 480;
            for (pcm, 0..) |value, j| try testing.expectEqual(@as(f32, @floatFromInt(start + j)), value);
        }
    }
    for (0..1279) |_| try testing.expect(stream.push(-1) == null);
    stream.reset();
    for (0..1279) |_| try testing.expect(stream.push(-32768) == null);
    const after_reset = stream.push(32767).?;
    try testing.expectEqual(@as(usize, 1280), after_reset.len);
    try testing.expectEqual(@as(f32, -32768), after_reset[0]);
    try testing.expectEqual(@as(f32, 32767), after_reset[1279]);
}

test "mel dB floor follows the loudest bin across the entire block, not each row" {
    var rows: [2]Row = @splat(@splat(0));
    rows[0][31] = 1000;
    rows[1][1] = 1e-8;
    rows[1][2] = 1;
    normalize(&rows, 1e-10, std.math.inf(f32), std.math.inf(f32));
    try testing.expectApproxEqAbs(@as(f32, 5), rows[0][31], 1e-5);
    try testing.expectApproxEqAbs(@as(f32, -3), rows[1][0], 1e-5);
    try testing.expectApproxEqAbs(@as(f32, -3), rows[1][1], 1e-5);
    try testing.expectApproxEqAbs(@as(f32, 2), rows[1][2], 1e-5);
    var quiet: [1]Row = @splat(@splat(0));
    normalize(&quiet, 1e-10, std.math.inf(f32), std.math.inf(f32));
    try testing.expectApproxEqAbs(@as(f32, -8), quiet[0][0], 1e-5);
}

pub const Row = [32]f32;
pub const samples_per_block = 1280;
pub const window = 512;
pub const hop = 160;
const overlap = 3 * hop;
const bins = window / 2 + 1;

pub fn frameCount(n: usize) usize {
    return (n - window) / hop + 1;
}

pub const Stream = struct {
    samples: [samples_per_block + overlap]f32 = @splat(0),
    used: usize = overlap,
    first: bool = true,

    pub fn reset(self: *Stream) void {
        self.* = .{};
    }

    /// Valid until the next sample. The first call has no left padding.
    pub fn push(self: *Stream, sample: i16) ?[]const f32 {
        if (self.used == self.samples.len) {
            @memcpy(self.samples[0..overlap], self.samples[samples_per_block..]);
            self.used = overlap;
            self.first = false;
        }
        self.samples[self.used] = @floatFromInt(sample);
        self.used += 1;
        if (self.used != self.samples.len) return null;
        return if (self.first) self.samples[overlap..] else &self.samples;
    }
};

pub const Model = struct {
    real: onnx.Floats,
    imag: onnx.Floats,
    filters: onnx.Floats,
    minimum: f32,
    maximum: f32,
    max_db: f32,

    pub fn init(source: *const onnx.Model) !Model {
        return .{
            .real = try source.floats("0.stft.conv_real.weight", &.{ bins, 1, window }),
            .imag = try source.floats("0.stft.conv_imag.weight", &.{ bins, 1, window }),
            .filters = try source.floats("1.melW", &.{ bins, 32 }),
            .minimum = (try source.floats("onnx::Clip_39", &.{}))[0],
            .maximum = (try source.floats("onnx::Clip_40", &.{}))[0],
            .max_db = (try source.floats("onnx::Clip_41", &.{}))[0],
        };
    }

    pub fn extract(self: *const Model, pcm: []const f32, rows: []Row) void {
        std.debug.assert(rows.len == frameCount(pcm.len));
        const V = @Vector(4, f32);
        for (rows, 0..) |*row, t| {
            const frame = pcm[t * hop ..][0..window];
            var energy: [8]V = @splat(@splat(0));
            for (0..bins) |k| {
                const re = onnx.dot(frame, self.real[k * window ..][0..window]);
                const im = onnx.dot(frame, self.imag[k * window ..][0..window]);
                const power: V = @splat(re * re + im * im);
                const filters = self.filters[k * 32 ..][0..32];
                inline for (0..8) |i| energy[i] += power * @as(V, filters[i * 4 ..][0..4].*);
            }
            inline for (0..8) |i| row[i * 4 ..][0..4].* = energy[i];
        }
        normalize(rows, self.minimum, self.maximum, self.max_db);
    }
};

fn normalize(rows: []Row, minimum: f32, maximum: f32, max_db: f32) void {
    var peak = -std.math.inf(f32);
    for (rows) |*row| {
        for (row) |*value| {
            const power = @min(maximum, @max(minimum, value.*));
            value.* = 10 * @log(power) / 2.302585092994046;
            peak = @max(peak, value.*);
        }
    }
    const floor = peak - 80;
    for (rows) |*row| {
        for (row) |*value| value.* = @min(max_db, @max(floor, value.*)) / 10 + 2;
    }
}
