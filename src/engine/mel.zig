//! LFM3-Omni front end. Input is mono 16 kHz f32 PCM, not centered.
//! Each result borrows just the written prefix of the caller's output buffer.
//! Discard output on error; the stream can retry the same chunk unchanged.
const std = @import("std");
const ops = @import("ops.zig");
const disjoint = @import("quant.zig").disjoint;

pub const sample_rate_hz = 16_000;
pub const window_size = 400;
pub const hop_size = 160;
pub const mel_bins = 128;
const spectrum_bins = window_size / 2 + 1;
const max_sample_count = std.math.maxInt(usize) / @sizeOf(f32);

pub const Error = error{
    InvalidShape,
    InvalidParameter,
    Overflow,
    SampleLimitExceeded,
    AliasedOutput,
    OutputTooSmall,
    NonFinite,
    Finalized,
};

pub const Options = struct {
    sample_rate: u32 = sample_rate_hz,
    channels: u8 = 1,
    max_samples: usize = 8 * sample_rate_hz,
};

/// Packed [mel][frame] (GGML ne0=frames, ne1=128). Every returned frame is
/// valid, including the final padded one. Join successive batches by rows.
pub const Features = struct {
    frames: usize,
    values: []const f32,
};

/// Final frame count for a nonempty clip. The sample byte bound also bounds
/// the padded length and the smaller 128-float-per-hop feature matrix.
pub fn frameCount(num_samples: usize) Error!usize {
    if (num_samples == 0) return error.InvalidShape;
    if (num_samples > max_sample_count) return error.Overflow;
    return 1 + ((num_samples -| window_size) + hop_size - 1) / hop_size;
}

/// Initialize once, then share read-only across clips and streams.
pub const Tables = struct {
    hann: [window_size]f32,
    cos: [window_size]f64,
    sin: [window_size]f64,
    filters: [mel_bins]Filter,
    // Each interior frequency belongs to at most two adjacent triangles.
    weights: [2 * (spectrum_bins - 2)]f32,

    const Filter = struct { first: usize, offset: usize, len: usize };

    pub fn init() Tables {
        @setFloatMode(.strict);
        var result: Tables = undefined;
        const step = 2.0 * std.math.pi / @as(f64, window_size);
        const hann_step: f32 = @floatCast(step);
        for (0..window_size) |i| {
            // torch.hann_window uses a periodic, single-precision phase grid.
            const phase = hann_step * @as(f32, @floatFromInt(i));
            result.hann[i] = 0.5 - 0.5 * @cos(phase);
            const angle = step * @as(f64, @floatFromInt(i));
            result.cos[i] = @cos(angle);
            result.sin[i] = @sin(angle);
        }

        // Slaney's linear scale reaches 15 mel at 1 kHz, then rises by
        // 27 mel per factor of 6.4 in frequency. Triangles are linear in Hz.
        const log_step = @log(@as(f64, 6.4)) / 27.0;
        const nyquist = @as(f64, sample_rate_hz) / 2.0;
        const mel_step = (15.0 + @log(nyquist / 1000.0) / log_step) / @as(f64, mel_bins + 1);
        const bin_hz: f64 = sample_rate_hz / window_size;
        var edges: [mel_bins + 2]f64 = undefined;
        for (&edges, 0..) |*edge, i| {
            const mel = mel_step * @as(f64, @floatFromInt(i));
            edge.* = if (mel < 15) mel * (200.0 / 3.0) else 1000.0 * @exp((mel - 15) * log_step);
        }
        edges[mel_bins + 1] = nyquist;
        var offset: usize = 0;
        for (&result.filters, 0..) |*filter, m| {
            const left = edges[m];
            const center = edges[m + 1];
            const right = edges[m + 2];
            const norm = 2.0 / (right - left);
            const first = @as(usize, @intFromFloat(left / bin_hz)) + 1;
            const end: usize = @intFromFloat(@ceil(right / bin_hz));
            filter.* = .{ .first = first, .offset = offset, .len = end - first };
            for (first..end) |k| {
                const hz = @as(f64, @floatFromInt(k)) * bin_hz;
                const slope = @min((hz - left) / (center - left), (right - hz) / (right - center));
                result.weights[offset] = @floatCast(norm * slope);
                offset += 1;
            }
        }
        @memset(result.weights[offset..], 0);
        return result;
    }

    // Evaluate the even and odd real transforms together. Consecutive
    // samples share a twiddle; both lanes keep the original f64 sum order.
    const Pair = @Vector(2, f64);
    const Complex = struct { re: Pair, im: Pair };

    inline fn twiddle(self: *const Tables, x: Complex, index: usize) Complex {
        @setFloatMode(.strict);
        const c: Pair = @splat(self.cos[index]);
        const s: Pair = @splat(self.sin[index]);
        return .{ .re = x.re * c + x.im * s, .im = x.im * c - x.re * s };
    }

    // 400 = 2^4 * 5^2. The strided radix-five leaves read directly from the
    // window. The radix-two stages combine disjoint halves in place.
    fn fft(self: *const Tables, comptime n: usize, input: []const f32, out: *[n]Complex) void {
        @setFloatMode(.strict);
        const stride = window_size / n;
        if (n == 5) {
            // All five frequencies share these conversions. Unroll the
            // roots too, so no remainder or table index depends on k.
            var samples: [5]Pair = undefined;
            var dc: Pair = @splat(0);
            inline for (0..5) |i| {
                const x: @Vector(2, f32) = input[i * stride ..][0..2].*;
                samples[i] = @floatCast(x);
                dc += samples[i];
            }
            out[0] = .{ .re = dc, .im = @splat(0) };
            inline for (1..5) |k| {
                // The first sample has unit phase for every frequency.
                var sum: Complex = .{ .re = samples[0], .im = @splat(0) };
                inline for (1..5) |i| {
                    const phase = ((k * i) % 5) * stride;
                    sum.re += samples[i] * @as(Pair, @splat(self.cos[phase]));
                    sum.im -= samples[i] * @as(Pair, @splat(self.sin[phase]));
                }
                out[k] = sum;
            }
            return;
        }
        if (n == 25) {
            var parts: [5][5]Complex = undefined;
            for (&parts, 0..) |*part, i| self.fft(5, input[i * stride ..], part);
            for (out, 0..) |*bin, k| {
                var sum = parts[0][k % 5];
                inline for (1..5) |i| {
                    const x = self.twiddle(parts[i][k % 5], ((k * i) % n) * stride);
                    sum.re += x.re;
                    sum.im += x.im;
                }
                bin.* = sum;
            }
            return;
        }
        const half = n / 2;
        self.fft(half, input, out[0..half]);
        self.fft(half, input[stride..], out[half..]);
        for (0..half) |k| {
            const even = out[k];
            const odd = self.twiddle(out[k + half], k * stride);
            out[k] = .{ .re = even.re + odd.re, .im = even.im + odd.im };
            out[k + half] = .{ .re = even.re - odd.re, .im = even.im - odd.im };
        }
    }

    // Accumulate in f64 to limit cancellation in quiet bins, then store
    // just the non-redundant power spectrum in the model's f32 format.
    fn powerSpectrum(self: *const Tables, signal: *const [window_size]f32, power: *[spectrum_bins]f32) Error!void {
        @setFloatMode(.strict);
        const half = window_size / 2;
        var parts: [half]Complex = undefined;
        self.fft(half, signal, &parts);
        // Only the DC butterfly needs both outputs (DC and Nyquist).
        power[0] = try squaredMagnitude(parts[0].re[0] + parts[0].re[1], 0);
        power[half] = try squaredMagnitude(parts[0].re[0] - parts[0].re[1], 0);
        for (parts[1..], 1..) |x, k| {
            const re = x.re[1] * self.cos[k] + x.im[1] * self.sin[k];
            const im = x.im[1] * self.cos[k] - x.re[1] * self.sin[k];
            power[k] = try squaredMagnitude(x.re[0] + re, x.im[0] + im);
        }
    }

    inline fn squaredMagnitude(re: f64, im: f64) Error!f32 {
        @setFloatMode(.strict);
        const squared = re * re + im * im;
        if (!(squared <= std.math.floatMax(f32))) return error.NonFinite;
        return @floatCast(squared);
    }

    fn writeFrame(self: *const Tables, prefix: []const f32, suffix: []const f32, column: []f32, stride: usize) Error!void {
        @setFloatMode(.strict);
        var signal: [window_size]f32 = undefined;
        if (suffix.len == window_size) {
            // The common case is a complete, contiguous window in this chunk.
            const V = @Vector(4, f32);
            var i: usize = 0;
            while (i < window_size) : (i += 4) {
                signal[i..][0..4].* = @as(V, suffix[i..][0..4].*) * @as(V, self.hann[i..][0..4].*);
            }
        } else {
            var used: usize = 0;
            for ([_][]const f32{ prefix, suffix }) |part| {
                const dest = signal[used..][0..part.len];
                for (dest, part, self.hann[used..][0..part.len]) |*y, sample, w| y.* = sample * w;
                used += part.len;
            }
            @memset(signal[used..], 0);
        }
        var power: [spectrum_bins]f32 = undefined;
        try self.powerSpectrum(&signal, &power);
        for (self.filters, 0..) |filter, m| {
            const weights = self.weights[filter.offset..][0..filter.len];
            const bins = power[filter.first..][0..filter.len];
            // Every Slaney triangle has at least one interior bin.
            var energy = weights[0] * bins[0];
            for (weights[1..], bins[1..]) |w, p| energy += w * p;
            if (!std.math.isFinite(energy)) return error.NonFinite;
            const log_energy: f32 = if (energy <= 1e-12) -12 else @log10(energy);
            column[m * stride] = (log_energy + 4) / 4;
        }
    }
};

/// Write the complete clip into at least mel_bins * frameCount(samples.len) floats.
pub fn extract(tables: *const Tables, options: Options, samples: []const f32, output: []f32) Error!Features {
    var stream = try Stream.init(tables, options);
    return stream.process(samples, output, true);
}

pub const Stream = struct {
    tables: *const Tables,
    max_samples: usize,
    num_samples: usize = 0,
    num_frames: usize = 0,
    finished: bool = false,
    cache: [window_size - 1]f32 = undefined,

    /// Tables must outlive the stream. No input or output buffer is retained.
    pub fn init(tables: *const Tables, options: Options) Error!Stream {
        if (options.sample_rate != sample_rate_hz or options.channels != 1 or options.max_samples == 0)
            return error.InvalidParameter;
        if (options.max_samples > max_sample_count) return error.Overflow;
        return .{ .tables = tables, .max_samples = options.max_samples };
    }

    pub fn reset(self: *Stream) void {
        @memset(&self.cache, 0);
        self.num_samples = 0;
        self.num_frames = 0;
        self.finished = false;
    }

    /// Emit only complete windows. A chunk may produce zero frames.
    pub fn push(self: *Stream, samples: []const f32, output: []f32) Error!Features {
        return self.process(samples, output, false);
    }

    /// Emit zero or one final window. Aligned clips need no extra overlap frame.
    pub fn finish(self: *Stream, output: []f32) Error!Features {
        return self.process(&.{}, output, true);
    }

    fn process(self: *Stream, samples: []const f32, output: []f32, final: bool) Error!Features {
        if (self.finished) return error.Finalized;
        const total = try std.math.add(usize, self.num_samples, samples.len);
        if (total > self.max_samples) return error.SampleLimitExceeded;
        const end = if (final) try frameCount(total) else if (total < window_size) 0 else 1 + (total - window_size) / hop_size;
        const count = end - self.num_frames;
        const size = try std.math.mul(usize, count, mel_bins);
        if (size > output.len) return error.OutputTooSmall;
        const values = output[0..size];
        if (size != 0) {
            try disjoint(values, std.mem.asBytes(self));
            try disjoint(values, std.mem.asBytes(self.tables));
            if (samples.len != 0) try disjoint(values, std.mem.sliceAsBytes(samples));
        }
        if (samples.len != 0) try disjoint(&self.cache, std.mem.sliceAsBytes(samples));
        ops.checkFinite(samples) catch return error.NonFinite;

        // Treat cache and input as one logical slice. The next frame begins
        // exactly num_frames hops into the utterance, not at the last window end.
        const cached = self.num_samples - self.num_frames * hop_size;
        for (0..count) |i| {
            const start = i * hop_size;
            const prefix = self.cache[@min(start, cached)..cached];
            const rest = samples[start -| cached..];
            const suffix = rest[0..@min(window_size - prefix.len, rest.len)];
            try self.tables.writeFrame(prefix, suffix, values[i..], count);
        }

        // Commit only after the last column succeeds. Keep the span from the
        // next hop through the newest sample, including any incomplete hop.
        if (final) {
            if (cached != 0) @memset(&self.cache, 0);
        } else {
            const consumed = count * hop_size;
            const keep = cached -| consumed;
            if (keep != 0 and consumed != 0) std.mem.copyForwards(f32, self.cache[0..keep], self.cache[consumed..cached]);
            const tail = samples[consumed -| cached..];
            @memcpy(self.cache[keep..][0..tail.len], tail);
        }
        self.num_samples = total;
        self.num_frames = end;
        self.finished = final;
        return .{ .frames = count, .values = values };
    }
};

test "uncentered frame count includes only one right-padded tail" {
    const samples = [_]usize{ 1, 399, 400, 401, 560, 1520, 1521, 16_000 };
    const expected = [_]usize{ 1, 1, 1, 2, 2, 8, 9, 99 };
    for (samples, expected) |n, frames| try std.testing.expectEqual(frames, try frameCount(n));
    try std.testing.expectError(error.InvalidShape, frameCount(0));
    try std.testing.expectError(error.Overflow, frameCount(std.math.maxInt(usize)));
}

test "periodic Hann and unscaled real DFT power of an impulse and a 4 kHz tone" {
    const tables = Tables.init();
    const indices = [_]usize{ 0, 1, 100, 200, 300, 399 };
    const expected = [_]f32{ 0, 0.00006168376, 0.5, 1, 0.5, 0.00006168376 };
    for (indices, expected) |i, value| try std.testing.expectApproxEqAbs(value, tables.hann[i], 2e-7);

    var signal: [window_size]f32 = @splat(0);
    var power: [spectrum_bins]f32 = undefined;
    signal[37] = 0.25;
    try tables.powerSpectrum(&signal, &power);
    for (power) |value| try std.testing.expectApproxEqAbs(@as(f32, 0.0625), value, 1e-7);

    const cycle = [_]f32{ 0, 1, 0, -1 };
    for (&signal, 0..) |*value, i| value.* = cycle[i % cycle.len];
    try tables.powerSpectrum(&signal, &power);
    for (power, 0..) |value, k| {
        const want: f32 = if (k == 100) 40_000 else 0;
        try std.testing.expectApproxEqAbs(want, value, 1e-7);
    }
}

test "mixed-radix power matches the direct DFT for unequal, non-periodic samples" {
    const tables = Tables.init();
    var signal: [window_size]f32 = undefined;
    for (&signal, 0..) |*x, i| x.* = @as(f32, @floatFromInt((i * 43 + i / 7) % 101)) / 101.0 - 0.5;
    var power: [spectrum_bins]f32 = undefined;
    try tables.powerSpectrum(&signal, &power);
    for (power, 0..) |value, k| {
        var re: f64 = 0;
        var im: f64 = 0;
        for (signal, 0..) |x, i| {
            const phase = (k * i) % window_size;
            re += x * tables.cos[phase];
            im -= x * tables.sin[phase];
        }
        try std.testing.expectApproxEqRel(@as(f32, @floatCast(re * re + im * im)), value, 2e-6);
    }
}

test "Slaney area-normalized triangles cover every interior frequency but neither endpoint" {
    const tables = Tables.init();
    var coverage: [spectrum_bins]u8 = @splat(0);
    for (tables.filters) |filter| {
        try std.testing.expect(filter.len > 0);
        for (tables.weights[filter.offset..][0..filter.len], 0..) |weight, i| {
            try std.testing.expect(weight > 0);
            coverage[filter.first + i] += 1;
        }
    }
    try std.testing.expectEqual(0, coverage[0]);
    try std.testing.expectEqual(0, coverage[spectrum_bins - 1]);
    for (coverage[1 .. spectrum_bins - 1]) |count| try std.testing.expect(count == 1 or count == 2);

    // Dense triangular weights at 40 Hz, the linear/log crossover and 7,800 Hz.
    try std.testing.expectApproxEqAbs(@as(f32, 0.012373986), tables.weights[0], 1e-8);
    try std.testing.expectApproxEqAbs(@as(f32, 0.010202638), tables.weights[tables.filters[41].offset + 1], 1e-8);
    try std.testing.expectApproxEqAbs(@as(f32, 0.005041602), tables.weights[tables.filters[127].offset + 4], 1e-8);
}

test "silence and sub-floor power normalize to -2; short centered impulse has unit power" {
    const tables = Tables.init();
    var pcm: [201]f32 = @splat(0);
    var buffer: [mel_bins + 1]f32 = @splat(17);
    for ([_]f32{ 0, 1e-6 }) |amplitude| {
        pcm[200] = amplitude;
        const quiet = try extract(&tables, .{}, &pcm, &buffer);
        try std.testing.expectEqual(1, quiet.frames);
        try std.testing.expectEqual(mel_bins, quiet.values.len);
        for (quiet.values) |value| try std.testing.expectEqual(-2.0, value);
    }
    pcm[200] = 1;
    const impulse = try extract(&tables, .{}, &pcm, &buffer);
    try std.testing.expectApproxEqAbs(@as(f32, 0.5231274), impulse.values[0], 1e-6);
    try std.testing.expectApproxEqAbs(@as(f32, 0.52494885), impulse.values[41], 1e-6);
    try std.testing.expectApproxEqAbs(@as(f32, 0.5992069), impulse.values[127], 1e-6);
    try std.testing.expectEqual(17.0, buffer[mel_bins]);
}

fn expectColumns(full: Features, start: usize, batch: Features) !void {
    for (0..mel_bins) |m| {
        const expected = full.values[m * full.frames + start ..][0..batch.frames];
        const actual = batch.values[m * batch.frames ..][0..batch.frames];
        try std.testing.expectEqualSlices(f32, expected, actual);
    }
}

test "irregular chunk boundaries preserve all clipped noise features in mel-major order" {
    const tables = Tables.init();
    var pcm: [1521]f32 = undefined;
    var seed: u32 = 0x5eed1234;
    for (&pcm) |*sample| {
        seed = seed *% 1664525 +% 1013904223;
        const code: i32 = @intCast(seed >> 24);
        sample.* = std.math.clamp(@as(f32, @floatFromInt(code - 128)) / 64, -1, 1);
    }
    var offline: [9 * mel_bins]f32 = undefined;
    const full = try extract(&tables, .{}, &pcm, &offline);
    try std.testing.expectEqual(9, full.frames);
    // Independent dense DFT and Slaney reference, including the padded final hop.
    try std.testing.expectApproxEqAbs(@as(f32, 1.0627870), full.values[0], 1e-5);
    try std.testing.expectApproxEqAbs(@as(f32, 1.1297290), full.values[41 * 9 + 4], 1e-5);
    try std.testing.expectApproxEqAbs(@as(f32, 1.0136613), full.values[64 * 9 + 7], 1e-5);
    try std.testing.expectApproxEqAbs(@as(f32, 0.9979211), full.values[127 * 9 + 8], 1e-5);

    var stream = try Stream.init(&tables, .{});
    var buffer: [5 * mel_bins]f32 = undefined;
    var start: usize = 0;
    var emitted: usize = 0;
    const ends = [_]usize{ 1, 159, 399, 400, 401, 719, 1360, 1521 };
    const counts = [_]usize{ 0, 0, 0, 1, 0, 1, 5, 1 };
    for (ends, counts) |end, count| {
        const batch = try stream.push(pcm[start..end], &buffer);
        try std.testing.expectEqual(count, batch.frames);
        try expectColumns(full, emitted, batch);
        emitted += batch.frames;
        start = end;
    }
    const tail = try stream.finish(&buffer);
    try std.testing.expectEqual(1, tail.frames);
    try expectColumns(full, emitted, tail);
    try std.testing.expectEqual(full.frames, emitted + tail.frames);
}

test "rejected chunks and finalization are retryable, reset starts a fresh utterance" {
    const tables = Tables.init();
    var stream = try Stream.init(&tables, .{ .max_samples = 401 });
    var pcm: [401]f32 = @splat(0);
    pcm[200] = 1;
    pcm[400] = -1;
    var offline: [2 * mel_bins]f32 = undefined;
    const full = try extract(&tables, .{}, &pcm, &offline);
    var output: [mel_bins]f32 = undefined;
    try std.testing.expectError(error.InvalidShape, stream.finish(&output));
    _ = try stream.push(pcm[0..399], &.{});
    try std.testing.expectError(error.SampleLimitExceeded, stream.push(&.{ 0, 0, 0 }, &output));
    try std.testing.expectError(error.NonFinite, stream.push(&.{ 0, std.math.nan(f32) }, &output));
    try std.testing.expectError(error.OutputTooSmall, stream.push(pcm[399..], output[0..127]));
    const first = try stream.push(pcm[399..], &output);
    try std.testing.expectEqual(1, first.frames);
    try expectColumns(full, 0, first);
    try std.testing.expectError(error.OutputTooSmall, stream.finish(output[0..127]));
    const last = try stream.finish(&output);
    try std.testing.expectEqual(1, last.frames);
    try expectColumns(full, 1, last);
    try std.testing.expectError(error.Finalized, stream.push(&.{0}, &output));
    try std.testing.expectError(error.Finalized, stream.finish(&output));
    stream.reset();
    const aligned = try stream.push(pcm[0..400], &output);
    try std.testing.expectEqual(1, aligned.frames);
    try expectColumns(full, 0, aligned);
    try std.testing.expectEqual(0, (try stream.finish(&.{})).frames);
}

test "overflow in a later frame does not consume any part of the chunk" {
    const tables = Tables.init();
    var pcm: [560]f32 = @splat(0);
    pcm[200] = 1;
    pcm[400] = std.math.floatMax(f32);
    var stream = try Stream.init(&tables, .{});
    var output: [2 * mel_bins]f32 = undefined;
    _ = try stream.push(pcm[0..399], &.{});
    try std.testing.expectError(error.NonFinite, stream.push(pcm[399..], &output));
    pcm[400] = 0.25;
    var offline: [2 * mel_bins]f32 = undefined;
    const full = try extract(&tables, .{}, &pcm, &offline);
    const retry = try stream.push(pcm[399..], &output);
    try std.testing.expectEqualSlices(f32, full.values, retry.values);
    try std.testing.expectEqual(0, (try stream.finish(&.{})).frames);
}

test "reject malformed format, empty clip, nonfinite pending samples and overlapping storage" {
    const tables = Tables.init();
    try std.testing.expectError(error.InvalidParameter, Stream.init(&tables, .{ .sample_rate = 44_100 }));
    try std.testing.expectError(error.InvalidParameter, Stream.init(&tables, .{ .channels = 2 }));
    try std.testing.expectError(error.InvalidParameter, Stream.init(&tables, .{ .max_samples = 0 }));
    var pcm: [400]f32 = @splat(0);
    try std.testing.expectError(error.InvalidShape, extract(&tables, .{}, &.{}, &pcm));
    try std.testing.expectError(error.AliasedOutput, extract(&tables, .{}, &pcm, pcm[1..]));
    var stream = try Stream.init(&tables, .{});
    try std.testing.expectError(error.NonFinite, stream.push(&.{std.math.inf(f32)}, &.{}));
    try std.testing.expectError(error.AliasedOutput, stream.push(&pcm, &stream.cache));
    try std.testing.expectError(error.InvalidShape, stream.finish(&pcm));
}

test "frame counts cover one through seven second commands and odd hop boundaries" {
    for (1..8) |seconds| {
        const samples = seconds * sample_rate_hz;
        try std.testing.expectEqual(seconds * 100 - 1, try frameCount(samples));
        try std.testing.expectEqual(seconds * 100 - 1, try frameCount(samples + 80));
        try std.testing.expectEqual(seconds * 100, try frameCount(samples + 81));
    }
    const cases = [_]struct { samples: usize, frames: usize }{
        .{ .samples = 1, .frames = 1 },
        .{ .samples = 399, .frames = 1 },
        .{ .samples = 400, .frames = 1 },
        .{ .samples = 401, .frames = 2 },
        .{ .samples = 559, .frames = 2 },
        .{ .samples = 560, .frames = 2 },
        .{ .samples = 561, .frames = 3 },
        .{ .samples = 719, .frames = 3 },
        .{ .samples = 720, .frames = 3 },
        .{ .samples = 721, .frames = 4 },
    };
    for (cases) |case| try std.testing.expectEqual(case.frames, try frameCount(case.samples));
}

test "one second across empty and boundary-length chunks matches one-shot extraction" {
    const tables = Tables.init();
    var pcm: [sample_rate_hz]f32 = undefined;
    var seed: u32 = 0x1234abcd;
    for (&pcm) |*sample| {
        seed = seed *% 1664525 +% 1013904223;
        const code: i32 = @intCast(seed >> 24);
        sample.* = std.math.clamp(@as(f32, @floatFromInt(code - 128)) / 64, -1, 1);
    }
    var offline: [99 * mel_bins]f32 = undefined;
    const full = try extract(&tables, .{}, &pcm, &offline);
    try std.testing.expectEqual(@as(usize, 99), full.frames);
    var stream = try Stream.init(&tables, .{ .max_samples = sample_rate_hz });
    var buffer: [16 * mel_bins]f32 = undefined;
    const pattern = [_]usize{ 1, 0, 159, 160, 161, 399, 400, 401, 127, 3 };
    var start: usize = 0;
    var emitted: usize = 0;
    var index: usize = 0;
    while (start < pcm.len) {
        const take = @min(pcm.len - start, pattern[index % pattern.len]);
        index += 1;
        const batch = try stream.push(pcm[start .. start + take], &buffer);
        try expectColumns(full, emitted, batch);
        emitted += batch.frames;
        start += take;
    }
    const tail = try stream.finish(&buffer);
    try std.testing.expectEqual(@as(usize, 1), tail.frames);
    try expectColumns(full, emitted, tail);
    try std.testing.expectEqual(full.frames, emitted + tail.frames);
    try std.testing.expectError(error.Finalized, stream.finish(&buffer));
}

test "sample ceiling and exact output sizing fail closed at real limits" {
    const tables = Tables.init();
    try std.testing.expect((try frameCount(max_sample_count)) > 0);
    try std.testing.expectError(error.Overflow, frameCount(max_sample_count + 1));
    try std.testing.expectError(error.Overflow, Stream.init(&tables, .{ .max_samples = max_sample_count + 1 }));
    _ = try Stream.init(&tables, .{ .max_samples = max_sample_count });
    _ = try Stream.init(&tables, .{ .max_samples = 7 * sample_rate_hz });

    var pcm: [401]f32 = @splat(0);
    pcm[200] = 1;
    var output: [2 * mel_bins]f32 = undefined;
    try std.testing.expectError(error.OutputTooSmall, extract(&tables, .{}, &pcm, output[0 .. output.len - 1]));
    const features = try extract(&tables, .{}, &pcm, &output);
    try std.testing.expectEqual(@as(usize, 2), features.frames);
    try std.testing.expectEqual(@as(usize, 2 * mel_bins), features.values.len);

    var limited = try Stream.init(&tables, .{ .max_samples = 1 });
    try std.testing.expectError(error.SampleLimitExceeded, limited.push(pcm[0..2], &.{}));
    _ = try limited.push(pcm[0..1], &.{});
    try std.testing.expectError(error.SampleLimitExceeded, limited.push(pcm[1..2], &.{}));
    var final_output: [mel_bins]f32 = undefined;
    try std.testing.expectEqual(@as(usize, 1), (try limited.finish(&final_output)).frames);
}
