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

test "mel extraction matches a full scalar filter sweep bitwise across frames, gaps and edge bins" {
    @setFloatMode(.strict);
    const Fixture = struct {
        fn add(source: *onnx.Model, name: []const u8, shape: []const usize, data: []const u8) void {
            const tensor = &source.initializers[source.count];
            tensor.* = .{ .name = name, .rank = shape.len, .dtype = 1, .data = data };
            @memcpy(tensor.dims[0..shape.len], shape);
            source.count += 1;
        }
    };

    var prng = std.Random.DefaultPrng.init(0x6d65_6c57);
    const random = prng.random();
    const kernels = try testing.allocator.alloc([window]f32, 2 * bins);
    defer testing.allocator.free(kernels);
    for (kernels) |*kernel| {
        for (kernel) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) / 32003;
    }
    const real = kernels[0..bins];
    const imag = kernels[bins..];
    for ([_][][window]f32{ real, imag }) |part| {
        @memset(part[0][0..48], 0);
        @memset(&part[1], 0);
        for (part[2..122]) |*kernel| {
            @memset(kernel[0..48], 0);
            @memset(kernel[464..], 0);
        }
        @memset(part[bins - 1][464..], 0);
    }
    // Only one component reaches into each partial 16-tap block. Reverse
    // their roles for the bins padded on just one side.
    real[2][35] = 1;
    imag[121][475] = -1;
    imag[0][37] = 1;
    real[bins - 1][474] = -1;

    var pcm: [samples_per_block + overlap]f32 = undefined;
    for (&pcm) |*sample| sample.* = @floatFromInt(random.int(i16));
    // Always use full windows so trimming cannot change the dot reduction order.
    var powers: [frameCount(pcm.len)][bins]f32 = undefined;
    for (&powers, 0..) |*frame_powers, t| {
        const frame = pcm[t * hop ..][0..window];
        for (frame_powers, real, imag) |*power, *r, *i| {
            const re = onnx.dot(frame, r);
            const im = onnx.dot(frame, i);
            power.* = re * re + im * im;
        }
    }

    var filters: [bins]Row = undefined;
    const minimum: f32 = 1e-10;
    const inf = std.math.inf(f32);
    var source: onnx.Model = .{};
    Fixture.add(&source, "0.stft.conv_real.weight", &.{ bins, 1, window }, std.mem.sliceAsBytes(real));
    Fixture.add(&source, "0.stft.conv_imag.weight", &.{ bins, 1, window }, std.mem.sliceAsBytes(imag));
    Fixture.add(&source, "1.melW", &.{ bins, 32 }, std.mem.asBytes(&filters));
    Fixture.add(&source, "onnx::Clip_39", &.{}, std.mem.asBytes(&minimum));
    Fixture.add(&source, "onnx::Clip_40", &.{}, std.mem.asBytes(&inf));
    Fixture.add(&source, "onnx::Clip_41", &.{}, std.mem.asBytes(&inf));

    const Support = enum { sparse, first, last, full_window, silent, empty };
    for ([_]Support{ .sparse, .first, .last, .full_window, .silent, .empty }) |support| {
        @memset(&filters, @splat(0));
        switch (support) {
            .sparse => {
                // Isolate both ends of the pinned span; accumulate several bins per interior band.
                filters[2][0] = 0.008;
                filters[121][31] = 0.012;
                for (filters[3..121], 3..) |*filter, k| {
                    if (k % 13 == 0) continue;
                    filter[1 + (k - 3) / 4] = @as(f32, @floatFromInt(1 + k % 4)) / 500;
                }
            },
            .first => filters[0][31] = 0.01,
            .last => filters[bins - 1][0] = 0.01,
            .full_window => filters[122][0] = 0.01,
            .silent => filters[1][0] = 0.01,
            .empty => {},
        }
        const model = try Model.init(&source);
        for ([_]usize{ window + 2 * hop, pcm.len }) |len| {
            const count = frameCount(len);
            var expected: [powers.len]Row = @splat(@splat(0));
            for (expected[0..count], powers[0..count]) |*row, *frame_powers| {
                for (frame_powers, &filters) |power, *filter| {
                    for (row, filter) |*value, weight| value.* += power * weight;
                }
            }
            normalize(expected[0..count], minimum, inf, inf);
            var actual: [powers.len]Row = undefined;
            model.extract(pcm[0..len], actual[0..count]);
            try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected[0..count]), std.mem.sliceAsBytes(actual[0..count]));
        }
    }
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
    first_bin: u16,
    end_bin: u16,
    first_tap: u16 = 0,
    end_tap: u16 = window,

    // Keep each tap in the same one of onnx.dot's 16 accumulation lanes.
    const tap_group = 16;

    fn unusedBin(self: *const Model, k: usize) bool {
        for (self.filters[k * 32 ..][0..32]) |weight| if (weight != 0) return false;
        return true;
    }

    fn unusedTapGroup(self: *const Model, tap: usize) bool {
        for (self.first_bin..self.end_bin) |k| {
            if (self.unusedBin(k)) continue;
            const offset = k * window + tap;
            for (self.real[offset..][0..tap_group], self.imag[offset..][0..tap_group]) |re, im| {
                if (re != 0 or im != 0) return false;
            }
        }
        return true;
    }

    pub fn init(source: *const onnx.Model) !Model {
        var model: Model = .{
            .real = try source.floats("0.stft.conv_real.weight", &.{ bins, 1, window }),
            .imag = try source.floats("0.stft.conv_imag.weight", &.{ bins, 1, window }),
            .filters = try source.floats("1.melW", &.{ bins, 32 }),
            .minimum = (try source.floats("onnx::Clip_39", &.{}))[0],
            .maximum = (try source.floats("onnx::Clip_40", &.{}))[0],
            .max_db = (try source.floats("onnx::Clip_41", &.{}))[0],
            .first_bin = 0,
            .end_bin = bins,
        };
        // Trim only the ends so interior bins retain their original accumulation order.
        while (model.first_bin < bins and model.unusedBin(model.first_bin)) model.first_bin += 1;
        while (model.end_bin > model.first_bin and model.unusedBin(model.end_bin - 1)) model.end_bin -= 1;
        while (model.first_tap < window and model.unusedTapGroup(model.first_tap)) model.first_tap += tap_group;
        while (model.end_tap > model.first_tap and model.unusedTapGroup(model.end_tap - tap_group)) model.end_tap -= tap_group;
        return model;
    }

    pub fn extract(self: *const Model, pcm: []const f32, rows: []Row) void {
        std.debug.assert(rows.len == frameCount(pcm.len));
        const V = @Vector(4, f32);
        for (rows, 0..) |*row, t| {
            const frame = pcm[t * hop ..][self.first_tap..self.end_tap];
            var energy: [8]V = @splat(@splat(0));
            for (self.first_bin..self.end_bin) |k| {
                const offset = k * window + self.first_tap;
                const re, const im = onnx.dotPair(frame, self.real[offset..][0..frame.len], self.imag[offset..][0..frame.len]);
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
