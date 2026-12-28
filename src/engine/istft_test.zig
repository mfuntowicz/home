const std = @import("std");
const testing = std.testing;
const synthesize = @import("nano/istft.zig").synthesize;

const n_fft = 1920;
const bins = 961;
const stride = 2 * bins;
const hop = 480;
const trim = (n_fft - hop) / 2;

fn angle(sample: usize) f64 {
    return 2.0 * std.math.pi * @as(f64, @floatFromInt(sample)) / n_fft;
}

fn hann(theta: f64) f64 {
    const s = @sin(theta / 2.0);
    return s * s;
}

test "Nano ISTFT preserves real DC and Nyquist and clips phased conjugate pairs" {
    var spectrum: [stride]f32 = @splat(0);
    @memset(spectrum[0..bins], -1000); // zero magnitude
    spectrum[0] = @log(@as(f32, 32));
    spectrum[bins] = std.math.pi / 3.0;
    spectrum[bins - 1] = @log(@as(f32, 48));
    spectrum[stride - 1] = 2.0 * std.math.pi / 3.0;
    spectrum[17] = @log(@as(f32, 160));
    spectrum[bins + 17] = -0.625;
    spectrum[959] = 1000; // finite log magnitude, even though exp overflows f32
    spectrum[bins + 959] = 1.25;

    var pcm: [hop]f32 = @splat(std.math.nan(f32));
    try synthesize(&spectrum, &pcm);
    for (pcm, 0..) |value, i| {
        const t = i + trim;
        const theta = angle(t);
        // DC and Nyquist contribute only their real parts. Each interior bin
        // has a conjugate, so its clipped magnitude contributes twice.
        const nyquist: f64 = if (t % 2 == 0) -24 else 24;
        const paired = 200.0 * (@cos(17.0 * theta - 0.625) + @cos(959.0 * theta + 1.25));
        const expected = (16.0 + nyquist + paired) / (n_fft * hann(theta));
        try testing.expectApproxEqAbs(@as(f32, @floatCast(expected)), value, 2e-6);
    }
}

test "Nano ISTFT normalizes four-way overlap and both trimmed edges by the local Hann energy" {
    const tones = [_]struct { bin: usize, magnitude: f32, phase: f32 }{
        .{ .bin = 1, .magnitude = 32, .phase = -0.75 },
        .{ .bin = 211, .magnitude = 0.25, .phase = 2.5 },
        .{ .bin = 783, .magnitude = 94, .phase = -1.125 },
        .{ .bin = 480, .magnitude = 43, .phase = 0.375 },
        .{ .bin = 7, .magnitude = 17, .phase = -2.25 },
    };
    var spectra: [tones.len * stride]f32 = @splat(0);
    for (tones, 0..) |tone, frame| {
        const spectrum = spectra[frame * stride ..][0..stride];
        @memset(spectrum[0..bins], -1000);
        spectrum[tone.bin] = @log(tone.magnitude);
        spectrum[bins + tone.bin] = tone.phase;
    }

    var pcm: [tones.len * hop]f32 = @splat(std.math.nan(f32));
    try synthesize(&spectra, &pcm);
    for (pcm, 0..) |value, i| {
        // Evaluate each contributing inverse DFT at this output time directly.
        const t = i + trim;
        var signal: f64 = 0;
        var energy: f64 = 0;
        for (tones, 0..) |tone, frame| {
            const start = frame * hop;
            if (t < start or t >= start + n_fft) continue;
            const local = t - start;
            const w = hann(angle(local));
            signal += w * 2.0 * tone.magnitude * @cos(angle(tone.bin * local) + tone.phase);
            energy += w * w;
        }
        const expected = signal / (n_fft * energy);
        try testing.expectApproxEqAbs(@as(f32, @floatCast(expected)), value, 2e-6);
    }
}

test "Nano ISTFT resolves odd-sample impulses when both trimmed edges overlap" {
    // A unit-magnitude linear phase ramp places an impulse at any sample.
    // Both frames contribute to the envelope across this entire short clip.
    const peaks = [_]usize{ n_fft / 2 - 1, n_fft / 2 + 1 };
    var spectra: [2 * stride]f32 = @splat(0);
    for (peaks, 0..) |peak, frame| {
        const phases = spectra[frame * stride + bins ..][0..bins];
        for (phases, 0..) |*phase, k| phase.* = @floatCast(-angle(peak * k % n_fft));
    }

    var pcm: [2 * hop]f32 = undefined;
    try synthesize(&spectra, &pcm);
    for (pcm, 0..) |value, i| {
        const t = i + trim;
        const a = hann(angle(t));
        const b = hann(angle(t - hop));
        const impulse = if (t == peaks[0]) a else if (t - hop == peaks[1]) b else 0;
        const expected = impulse / (a * a + b * b);
        try testing.expectApproxEqAbs(@as(f32, @floatCast(expected)), value, 2e-6);
    }
}

test "Nano ISTFT rejects partial spectra and mismatched PCM lengths" {
    const spectra: [2 * stride]f32 = @splat(0);
    var pcm: [hop + 1]f32 = undefined;
    try testing.expectError(error.InvalidShape, synthesize(&.{}, pcm[0..0]));
    try testing.expectError(error.InvalidShape, synthesize(spectra[0 .. stride - 1], pcm[0..hop]));
    try testing.expectError(error.InvalidShape, synthesize(spectra[0 .. stride + 1], pcm[0..hop]));
    try testing.expectError(error.InvalidShape, synthesize(&spectra, pcm[0..hop]));
    try testing.expectError(error.InvalidShape, synthesize(spectra[0..stride], pcm[0 .. hop - 1]));
    try testing.expectError(error.InvalidShape, synthesize(spectra[0..stride], &pcm));
}

test "Nano ISTFT rejects PCM storage overlapping a later input row" {
    var spectra: [2 * stride]f32 = @splat(0);
    try testing.expectError(error.AliasedOutput, synthesize(&spectra, spectra[stride..][0 .. 2 * hop]));
}

test "Nano ISTFT rejects non-finite log magnitudes and phases in later frames" {
    var spectra: [2 * stride]f32 = @splat(0);
    var pcm: [2 * hop]f32 = undefined;
    for ([_]usize{ stride + 17, spectra.len - 1 }) |index| {
        for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad| {
            spectra[index] = bad;
            try testing.expectError(error.NonFinite, synthesize(&spectra, &pcm));
        }
        spectra[index] = 0;
    }
}
