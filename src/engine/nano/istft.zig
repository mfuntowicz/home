//! NeuCodec's 24 kHz real inverse STFT. Pack the even and odd time samples
//! into one complex transform, then overlap-add directly into the caller's PCM.
const std = @import("std");
const ops = @import("../ops.zig");
const disjoint = @import("../quant.zig").disjoint;

const n_fft = 1920;
const half = n_fft / 2;
const bins = half + 1;
const stride = 2 * bins;
const hop = n_fft / 4;
const trim = (n_fft - hop) / 2;
const radices = [_]usize{ 2, 2, 2, 2, 2, 2, 3, 5 };

const Complex = struct { re: f32, im: f32 };

fn root(k: usize, n: usize) Complex {
    const angle = 2.0 * std.math.pi * @as(f64, @floatFromInt(k)) / @as(f64, @floatFromInt(n));
    return .{ .re = @floatCast(@cos(angle)), .im = @floatCast(@sin(angle)) };
}

const pair_roots = blk: {
    @setEvalBranchQuota(10_000);
    var result: [half / 2]Complex = undefined;
    for (&result, 0..) |*w, k| w.* = root(k, n_fft);
    break :blk result;
};

const hann = blk: {
    @setEvalBranchQuota(10_000);
    var result: [n_fft]f32 = undefined;
    for (&result, 0..) |*w, i| {
        const s = @sin(std.math.pi * @as(f64, @floatFromInt(i)) / n_fft);
        w.* = @floatCast(s * s);
    }
    break :blk result;
};

// Scatter once in mixed-radix digit-reversed order. Every subsequent stage
// works in place on adjacent subtransforms, with no second frame buffer.
const order = blk: {
    @setEvalBranchQuota(20_000);
    var result: [half]u16 = undefined;
    for (0..half) |dst| {
        var digits = dst;
        var src: usize = 0;
        for (radices) |radix| {
            src = src * radix + digits % radix;
            digits /= radix;
        }
        result[src] = @intCast(dst);
    }
    break :blk result;
};

fn magnitude(log_mag: f32) f32 {
    return if (log_mag >= @log(@as(f32, 100))) 100 else @exp(log_mag);
}

inline fn polar(row: *const [stride]f32, k: usize) Complex {
    const m = magnitude(row[k]);
    const phase = row[bins + k];
    return .{ .re = m * @cos(phase), .im = m * @sin(phase) };
}

const Frame = struct {
    re: [half]f32,
    im: [half]f32,

    inline fn put(self: *Frame, k: usize, re: f32, im: f32) void {
        self.re[order[k]] = re;
        self.im[order[k]] = im;
    }

    fn inverse(self: *Frame, row: *const [stride]f32) void {
        @setFloatMode(.strict);
        const dc = polar(row, 0).re;
        const nyquist = polar(row, half).re;
        self.put(0, dc + nyquist, dc - nyquist);
        const middle = polar(row, half / 2);
        self.put(half / 2, 2 * middle.re, -2 * middle.im);

        // For b = conj(X[N/2-k]), the even and odd spectra are proportional
        // to X[k]+b and (X[k]-b)*exp(i*2πk/N). Store even + i*odd and its
        // partner together. The omitted 1/2 is included in the final 1/N.
        for (1..half / 2) |k| {
            const a = polar(row, k);
            const b = polar(row, half - k);
            const w = pair_roots[k];
            const er = a.re + b.re;
            const ei = a.im - b.im;
            const dr = a.re - b.re;
            const di = a.im + b.im;
            const odd_re = dr * w.re - di * w.im;
            const odd_im = dr * w.im + di * w.re;
            self.put(k, er - odd_im, ei + odd_re);
            self.put(half - k, er + odd_im, odd_re - ei);
        }
        comptime var width: usize = 1;
        inline for (radices) |radix| {
            Stage(width, radix).run(self);
            width *= radix;
        }
    }

    fn fold(self: *const Frame, pcm: []f32, start: usize) void {
        @setFloatMode(.strict);
        const V = @Vector(4, f32);
        const skip = trim -| start;
        const dest = start -| trim;
        const len = @min(n_fft - skip, pcm.len - dest);
        // Both trim and hop are multiples of eight, even at the last frame.
        var i: usize = 0;
        while (i < len) : (i += 8) {
            const k = (skip + i) / 2;
            const even: V = self.re[k..][0..4].*;
            const odd: V = self.im[k..][0..4].*;
            const lo = @shuffle(f32, even, odd, @Vector(4, i32){ 0, -1, 1, -2 });
            const hi = @shuffle(f32, even, odd, @Vector(4, i32){ 2, -3, 3, -4 });
            inline for ([_]V{ lo, hi }, 0..) |samples, part| {
                const offset = i + part * 4;
                const out = pcm[dest + offset ..][0..4];
                const w: V = hann[skip + offset ..][0..4].*;
                out.* = @as(V, out.*) + samples * w;
            }
        }
    }
};

// Each lane is a separate butterfly. Keep roots in consumption order so the
// larger stages need only contiguous four-float loads on baseline NEON.
fn Stage(comptime width: usize, comptime radix: usize) type {
    const lanes = @min(4, width);
    const V = @Vector(lanes, f32);
    return struct {
        const Block = @This();
        re: V,
        im: V,

        const twiddles = blk: {
            @setEvalBranchQuota(20_000);
            var result: [radix - 1][width / lanes]Block = undefined;
            for (&result, 1..) |*row, q| {
                for (row, 0..) |*block, j| {
                    for (0..lanes) |lane| {
                        const w = root((j * lanes + lane) * q, width * radix);
                        block.re[lane] = w.re;
                        block.im[lane] = w.im;
                    }
                }
            }
            break :blk result;
        };

        inline fn load(x: *const Frame, i: usize) Block {
            return .{ .re = x.re[i..][0..lanes].*, .im = x.im[i..][0..lanes].* };
        }

        inline fn store(self: Block, x: *Frame, i: usize) void {
            x.re[i..][0..lanes].* = self.re;
            x.im[i..][0..lanes].* = self.im;
        }

        inline fn mul(a: Block, b: Block) Block {
            return .{ .re = a.re * b.re - a.im * b.im, .im = a.re * b.im + a.im * b.re };
        }

        inline fn add(a: Block, b: Block) Block {
            return .{ .re = a.re + b.re, .im = a.im + b.im };
        }

        inline fn sub(a: Block, b: Block) Block {
            return .{ .re = a.re - b.re, .im = a.im - b.im };
        }

        fn run(x: *Frame) void {
            @setFloatMode(.strict);
            var base: usize = 0;
            while (base < half) : (base += width * radix) {
                for (0..width / lanes) |j| {
                    const i = base + j * lanes;
                    const a = load(x, i);
                    if (radix == 2) {
                        const b = load(x, i + width).mul(twiddles[0][j]);
                        a.add(b).store(x, i);
                        a.sub(b).store(x, i + width);
                        continue;
                    }

                    // Radix 3 and 5 share one or two symmetric pairs. The
                    // cosine terms are equal and the sine terms opposite.
                    const pairs = radix / 2;
                    var sums: [pairs]Block = undefined;
                    var diffs: [pairs]Block = undefined;
                    var dc = a;
                    inline for (1..pairs + 1) |q| {
                        const b = load(x, i + q * width).mul(twiddles[q - 1][j]);
                        const c = load(x, i + (radix - q) * width).mul(twiddles[radix - q - 1][j]);
                        sums[q - 1] = b.add(c);
                        diffs[q - 1] = b.sub(c);
                        dc = dc.add(sums[q - 1]);
                    }
                    dc.store(x, i);
                    inline for (1..pairs + 1) |p| {
                        var common = a;
                        var delta: Block = .{ .re = @splat(0), .im = @splat(0) };
                        inline for (1..pairs + 1) |q| {
                            const w = comptime root(p * q, radix);
                            const cos: V = @splat(w.re);
                            const sin: V = @splat(w.im);
                            common.re += cos * sums[q - 1].re;
                            common.im += cos * sums[q - 1].im;
                            delta.re -= sin * diffs[q - 1].im;
                            delta.im += sin * diffs[q - 1].re;
                        }
                        common.add(delta).store(x, i + p * width);
                        common.sub(delta).store(x, i + (radix - p) * width);
                    }
                }
            }
        }
    };
}

fn normalizeEdge(pcm: []f32, offset: usize, frames: usize) void {
    @setFloatMode(.strict);
    for (pcm, offset + trim..) |*sample, t| {
        const first = t / hop -| (n_fft / hop - 1);
        const end = @min(frames, t / hop + 1);
        var energy: f32 = 0;
        for (first..end) |frame| {
            const w = hann[t - frame * hop];
            energy += w * w;
        }
        sample.* /= n_fft * energy;
    }
}

/// One row of 961 log magnitudes then 961 phases per 480 output samples.
/// The nonempty input and output buffers must be disjoint.
pub fn synthesize(spectra: []const f32, pcm: []f32) !void {
    @setFloatMode(.strict);
    const frames = spectra.len / stride;
    if (frames == 0 or spectra.len % stride != 0 or pcm.len != frames * hop) return error.InvalidShape;
    try disjoint(pcm, std.mem.sliceAsBytes(spectra));
    try ops.checkFinite(spectra);

    @memset(pcm, 0);
    var frame: Frame = undefined;
    for (0..frames) |i| {
        frame.inverse(spectra[i * stride ..][0..stride]);
        frame.fold(pcm, i * hop);
    }

    // Four periodic Hann squares sum to 3/2. Only the first and last 720
    // samples can lack a window; for one or two frames these regions overlap.
    const head = @min(trim, pcm.len);
    const tail = @max(head, pcm.len -| trim);
    normalizeEdge(pcm[0..head], 0, frames);
    for (pcm[head..tail]) |*sample| sample.* *= 1.0 / (n_fft * 1.5);
    normalizeEdge(pcm[tail..], tail, frames);
}
