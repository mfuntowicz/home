//! Allocation-free vector and scalar operations over borrowed row-major f32 slices.
//! Reductions run left to right. Discard output and scratch on error; recurrent
//! state only changes on success. Use init to bind exclusive cache storage.
const std = @import("std");
const F4 = @Vector(4, f32);

inline fn load4(data: []const f32, i: usize) F4 {
    return data[i..][0..4].*;
}

// Compare magnitudes as unsigned bits: infinities and *all* NaNs sort above
// the largest finite value. Do the horizontal reduction once per output span
// rather than branching and moving a predicate to the CPU every four floats.
const FiniteRange = struct {
    const Bits = @Vector(4, u32);
    peak: Bits = @splat(0),

    inline fn observe(self: *FiniteRange, v: F4) void {
        self.peak = @max(self.peak, @as(Bits, @bitCast(@abs(v))));
    }

    inline fn check(self: FiniteRange) Error!void {
        if (@reduce(.Max, self.peak) >= 0x7f800000) return error.NonFinite;
    }
};

// Four independent rows in the lanes, four successive columns in the result.
// This lets strict reductions use SIMD without changing their addition order.
inline fn columns4(rows: []const f32, stride: usize) [4]F4 {
    const a = load4(rows, 0);
    const b = load4(rows, stride);
    const c = load4(rows, 2 * stride);
    const d = load4(rows, 3 * stride);
    const lo = @Vector(4, i32){ 0, -1, 1, -2 };
    const hi = @Vector(4, i32){ 2, -3, 3, -4 };
    const ac0 = @shuffle(f32, a, c, lo);
    const ac1 = @shuffle(f32, a, c, hi);
    const bd0 = @shuffle(f32, b, d, lo);
    const bd1 = @shuffle(f32, b, d, hi);
    return .{
        @shuffle(f32, ac0, bd0, lo), @shuffle(f32, ac0, bd0, hi),
        @shuffle(f32, ac1, bd1, lo), @shuffle(f32, ac1, bd1, hi),
    };
}

inline fn finite4(x: F4) Error!F4 {
    if (!@reduce(.And, @abs(x) <= @as(F4, @splat(std.math.floatMax(f32))))) return error.NonFinite;
    return x;
}

inline fn sum4(sum: f32, x: F4) f32 {
    @setFloatMode(.strict);
    return sum + x[0] + x[1] + x[2] + x[3];
}

pub const Error = error{
    InvalidShape,
    InvalidParameter,
    Overflow,
    AliasedOutput,
    NonFinite,
    EmptyMask,
    PositionUnavailable,
};

fn finite(x: f32) Error!f32 {
    if (!std.math.isFinite(x)) return error.NonFinite;
    return x;
}

pub fn checkFinite(values: []const f32) Error!void {
    var range: FiniteRange = .{};
    var i: usize = 0;
    while (values.len - i >= 4) : (i += 4) range.observe(load4(values, i));
    try range.check();
    for (values[i..]) |v| _ = try finite(v);
}

fn disjoint(a: anytype, b: anytype) Error!void {
    const left = std.mem.sliceAsBytes(a);
    const right = std.mem.sliceAsBytes(b);
    if (left.len == 0 or right.len == 0) return;
    const x = @intFromPtr(left.ptr);
    const y = @intFromPtr(right.ptr);
    const overlap = if (x <= y) y - x < left.len else x - y < right.len;
    if (overlap) return error.AliasedOutput;
}

fn checkPointwise(input: []const f32, output: []f32) Error!void {
    if (input.len == 0 or input.len != output.len) return error.InvalidShape;
    if (input.ptr != output.ptr) try disjoint(output, input);
}

pub fn add(target: []f32, update: []const f32) Error!void {
    @setFloatMode(.strict);
    try checkPointwise(update, target);
    var range: FiniteRange = .{};
    var i: usize = 0;
    while (target.len - i >= 4) : (i += 4) {
        const sum = load4(target, i) + load4(update, i);
        range.observe(sum);
        target[i..][0..4].* = sum;
    }
    try range.check();
    while (i < target.len) : (i += 1) target[i] = try finite(target[i] + update[i]);
}

pub fn exp(x: f32) Error!f32 {
    @setFloatMode(.strict);
    return finite(@exp(try finite(x)));
}

pub fn rsqrt(x: f32) Error!f32 {
    @setFloatMode(.strict);
    if (try finite(x) <= 0) return error.InvalidParameter;
    return 1.0 / @sqrt(x);
}

pub fn clamp(x: f32, lower: f32, upper: f32) Error!f32 {
    @setFloatMode(.strict);
    if (try finite(lower) > try finite(upper)) return error.InvalidParameter;
    return std.math.clamp(try finite(x), lower, upper);
}

pub fn sigmoid(x: f32) Error!f32 {
    @setFloatMode(.strict);
    const tail = @exp(-@abs(try finite(x)));
    return if (x < 0) tail / (1.0 + tail) else 1.0 / (1.0 + tail);
}

pub fn silu(x: f32) Error!f32 {
    @setFloatMode(.strict);
    return x * try sigmoid(x);
}

pub fn siluArray(values: []f32) Error!void {
    return activate(false, values, values);
}

/// Fuse SiLU(gate) with the up projection, without a temporary vector.
pub fn swiGlu(up: []f32, gate: []const f32) Error!void {
    try checkPointwise(gate, up);
    return activate(true, up, gate);
}

// exp(-a) for a >= 0. Match Zig 0.17 compiler_rt.exp_f32's split ln(2),
// rational approximation and rounding order, but keep four lanes in SIMD.
// Beyond 104 the tail rounds to zero. Bound the reduction before converting
// to integers; activate still multiplies by the original, unchecked input.
inline fn expNeg4(magnitude: F4) F4 {
    @setFloatMode(.strict);
    const limit: F4 = @splat(104);
    const a = @select(f32, magnitude <= limit, magnitude, limit);
    const one: F4 = @splat(1);
    const zero: F4 = @splat(0);
    const k = @select(
        f32,
        a > @as(F4, @splat(1.5 * std.math.ln2)),
        @trunc(a * @as(F4, @splat(std.math.log2e)) + @as(F4, @splat(0.5))),
        @select(f32, a > @as(F4, @splat(0.5 * std.math.ln2)), one, zero),
    );
    const hi = a - k * @as(F4, @splat(6.9314575195e-1));
    const lo = k * @as(F4, @splat(1.4286067653e-6));
    const r = hi - lo;
    const square = r * r;
    const c = r + square * (@as(F4, @splat(1.6666625440e-1)) - square * @as(F4, @splat(2.7667332906e-3)));
    const correction = r * c / (@as(F4, @splat(2)) + c) + lo - hi;
    const reduced = one + @select(f32, a > @as(F4, @splat(0x1p-13)), correction, -a);

    // k is in [0, 150]. Keep 2^(32-k) normal and round only once when
    // the final multiplication produces a subnormal result.
    const exponent: @Vector(4, u32) = @intFromFloat(@as(F4, @splat(127 + 32)) - k);
    const scale: F4 = @bitCast(exponent << @splat(23));
    return reduced * scale * @as(F4, @splat(0x1p-32));
}

fn activate(comptime gated: bool, values: []f32, source: []const f32) Error!void {
    @setFloatMode(.strict);
    var range: FiniteRange = .{};
    const ones: F4 = @splat(1);
    var i: usize = 0;
    while (values.len - i >= 4) : (i += 4) {
        const x = load4(source, i);
        const tail = expNeg4(@abs(x));
        const y = x * (@select(f32, x < @as(F4, @splat(0)), tail, ones) / (ones + tail));
        const result = if (gated) load4(values, i) * y else y;
        range.observe(result);
        values[i..][0..4].* = result;
    }
    try range.check();
    while (i < values.len) : (i += 1) {
        const y = try silu(source[i]);
        values[i] = if (gated) try finite(values[i] * y) else y;
    }
}

/// x * (1 + erf(x / sqrt(2))) / 2, not the tanh approximation. Zig 0.17
/// has no std.math.erf. Evaluate the equivalent normal CDF in f64; compute
/// the small tail directly so large negative inputs don't lose it to rounding.
pub fn geluErf(x: f32) Error!f32 {
    @setFloatMode(.strict);
    const a: f64 = @abs(try finite(x));
    const square = a * a;
    const density = @exp(-0.5 * square) / @sqrt(2.0 * std.math.pi);
    const tail = if (a < 3) central: {
        // Integral from 0 to a divided by density: a + a^3/3 + a^5/15 + ...
        var term = a;
        var sum = a;
        for (1..25) |i| {
            term *= square / @as(f64, @floatFromInt(2 * i + 1));
            if (sum + term == sum) break;
            sum += term;
        }
        break :central 0.5 - density * sum;
    } else tail_fraction: {
        // Laplace continued fraction for the Mills ratio, evaluated backwards.
        var fraction: f64 = 0;
        var i: usize = 24;
        while (i != 0) : (i -= 1) fraction = @as(f64, @floatFromInt(i)) / (a + fraction);
        break :tail_fraction density / (a + fraction);
    };
    return @floatCast(@as(f64, x) * (if (x < 0) tail else 1.0 - tail));
}

/// Integrate the Gaussian directly in the central interval. Use f64 pairs
/// so the negative tail retains f32 precision after subtraction from 1/2.
pub fn geluArray(values: []f32) Error!void {
    @setFloatMode(.strict);
    const V = @Vector(2, f64);
    const Pair = @Vector(2, f32);
    // Power coefficients in z = x² - 8, interpolating (Phi(x) - 1/2)/x
    // = integral_0^1 exp(-x² t²/2) dt / sqrt(2 pi) at the 20 Chebyshev
    // roots on z in [-8, 8]. The interpolation remainder is bounded by
    // 2^21 / (41 * sqrt(2 pi) * 20!) before arithmetic rounding.
    const coeff = [_]f64{
        1.75949780765213649e-1,  -1.05401811262458134e-2,
        8.73971937691220061e-4,  -7.20104030269437809e-5,
        5.49759527040373578e-6,  -3.80625211921094057e-7,
        2.37921176015809067e-8,  -1.34578592907886853e-9,
        6.92218347796943925e-11, -3.25605360108892000e-12,
        1.40858337917350055e-13, -5.63426297743939867e-15,
        2.09394549546523337e-16, -7.26415505101844083e-18,
        2.36489347825354416e-19, -7.22883587716997316e-21,
        2.04201050180858473e-22, -5.59889440958310723e-24,
        1.77563703472656517e-25, -4.30951144476117019e-27,
    };
    var i: usize = 0;
    while (values.len - i >= 2) : (i += 2) {
        const pair: Pair = values[i..][0..2].*;
        const central = @abs(pair) <= @as(Pair, @splat(4));
        const x: V = @floatCast(@select(f32, central, pair, @as(Pair, @splat(0))));
        const z = x * x - @as(V, @splat(8));
        const z2 = z * z;
        // Two independent Horner chains to overlap the FMA latency.
        const last = coeff.len - 2;
        var even: V = @splat(coeff[last]);
        var odd: V = @splat(coeff[last + 1]);
        inline for (0..last / 2) |j| {
            const k = last - 2 * (j + 1);
            even = @mulAdd(V, z2, even, @as(V, @splat(coeff[k])));
            odd = @mulAdd(V, z2, odd, @as(V, @splat(coeff[k + 1])));
        }
        const integral = @mulAdd(V, z, odd, even);
        var y: Pair = @floatCast(x * @mulAdd(V, x, integral, @as(V, @splat(0.5))));
        // Evaluate just the outlying lanes directly, including nonfinites.
        if (!@reduce(.And, central)) {
            inline for (0..2) |lane| {
                if (!central[lane]) y[lane] = try geluErf(pair[lane]);
            }
        }
        values[i..][0..2].* = y;
    }
    if (i < values.len) values[i] = try geluErf(values[i]);
}

/// Normalize each consecutive width independently, e.g. [token, head, width].
/// A weight row broadcasts to all heads; a bank of rows repeats per token.
/// Exact in-place normalization is supported, partial overlap is not.
pub fn rmsNorm(input: []const f32, output: []f32, width: usize, weight: ?[]const f32) Error!void {
    return normalize(false, input, output, width, weight, null, 1e-5);
}

/// Center before computing population variance. Affine layout as in rmsNorm.
pub fn layerNorm(input: []const f32, output: []f32, width: usize, weight: ?[]const f32, bias: ?[]const f32, epsilon: f32) Error!void {
    return normalize(true, input, output, width, weight, bias, epsilon);
}

fn normalize(comptime center: bool, input: []const f32, output: []f32, width: usize, weight: ?[]const f32, bias: ?[]const f32, epsilon: f32) Error!void {
    @setFloatMode(.strict);
    try checkPointwise(input, output);
    if (width == 0 or (input.len != width and input.len % width != 0)) return error.InvalidShape;
    if (try finite(epsilon) <= 0) return error.InvalidParameter;
    for ([_]?[]const f32{ weight, bias }) |param| {
        if (param) |p| {
            if (p.len != width and (p.len == 0 or p.len % width != 0 or input.len % p.len != 0)) return error.InvalidShape;
            try disjoint(output, p);
        }
    }
    const n: f32 = @floatFromInt(width);
    var start: usize = 0;
    if (width % 4 == 0) {
        const lengths: F4 = @splat(n);
        while ((input.len - start) / 4 >= width) : (start += 4 * width) {
            const rows = input[start..];
            var means: F4 = @splat(0);
            if (center) {
                var j: usize = 0;
                while (j < width) : (j += 4) {
                    inline for (columns4(rows[j..], width)) |v| means += v;
                }
                means = try finite4(means / lengths);
            }
            var squares: F4 = @splat(0);
            var j: usize = 0;
            while (j < width) : (j += 4) {
                inline for (columns4(rows[j..], width)) |v| {
                    const delta = if (center) v - means else v;
                    squares += delta * delta;
                }
            }
            // Epsilon is positive; check the combined denominator before
            // taking its reciprocal, including overflow in the moment sum.
            const denominator = try finite4(squares / lengths + @as(F4, @splat(epsilon)));
            const scales = @as(F4, @splat(1)) / @sqrt(denominator);
            inline for (0..4) |r| {
                try writeNormalized(center, input, output, start + r * width, width, means[r], scales[r], weight, bias);
            }
        }
    }
    while (start < input.len) : (start += width) {
        const row = input[start..][0..width];
        var mean: f32 = 0;
        if (center) {
            for (row) |v| mean += v;
            mean = try finite(mean / n);
        }
        var squares: f32 = 0;
        const means: F4 = @splat(mean);
        var j: usize = 0;
        // Issue both vector products ahead of the serial addition chain.
        while (width - j >= 8) : (j += 8) {
            const a = load4(row, j);
            const b = load4(row, j + 4);
            const da = if (center) a - means else a;
            const db = if (center) b - means else b;
            squares = sum4(sum4(squares, da * da), db * db);
        }
        while (width - j >= 4) : (j += 4) {
            const v = load4(row, j);
            const delta = if (center) v - means else v;
            squares = sum4(squares, delta * delta);
        }
        for (row[j..]) |v| {
            const delta = if (center) v - mean else v;
            squares += delta * delta;
        }
        const scale = try rsqrt(squares / n + epsilon);
        try writeNormalized(center, input, output, start, width, mean, scale, weight, bias);
    }
}

fn writeNormalized(comptime center: bool, input: []const f32, output: []f32, start: usize, width: usize, mean: f32, scale: f32, weight: ?[]const f32, bias: ?[]const f32) Error!void {
    @setFloatMode(.strict);
    const row = input[start..][0..width];
    const dest = output[start..][0..width];
    const gamma = if (weight) |w| w[(if (w.len == width) 0 else start % w.len)..] else null;
    const beta = if (bias) |b| b[(if (b.len == width) 0 else start % b.len)..] else null;
    var range: FiniteRange = .{};
    var j: usize = 0;
    while (width - j >= 4) : (j += 4) {
        const v = load4(row, j);
        var y = (if (center) v - @as(F4, @splat(mean)) else v) * @as(F4, @splat(scale));
        if (gamma) |w| y *= load4(w, j);
        if (beta) |b| y += load4(b, j);
        range.observe(y);
        dest[j..][0..4].* = y;
    }
    try range.check();
    for (row[j..], j..) |v, i| {
        var y = (if (center) v - mean else v) * scale;
        if (gamma) |w| y *= w[i];
        if (beta) |b| y += b[i];
        dest[i] = try finite(y);
    }
}

/// Stable FP32 softmax for one row, optionally in place. True means allowed.
/// All logits must be finite; use the mask, not -inf, for excluded entries.
pub fn softmax(input: []const f32, output: []f32, mask: ?[]const bool) Error!void {
    @setFloatMode(.strict);
    try checkPointwise(input, output);
    if (mask) |m| {
        if (m.len != input.len) return error.InvalidShape;
        try disjoint(output, m);
    }
    var maximum = -std.math.inf(f32);
    var j: usize = 0;
    if (mask == null and input.len >= 4) {
        var maxima: F4 = @splat(maximum);
        var range: FiniteRange = .{};
        while (input.len - j >= 4) : (j += 4) {
            const x = load4(input, j);
            range.observe(x);
            maxima = @max(maxima, x);
        }
        try range.check();
        maximum = @reduce(.Max, maxima);
    }
    for (input[j..], j..) |x, i| {
        _ = try finite(x);
        if (mask == null or mask.?[i]) maximum = @max(maximum, x);
    }
    if (maximum == -std.math.inf(f32)) return error.EmptyMask;
    softmaxFromMaximum(input, output, mask, maximum);
}

fn softmaxFromMaximum(input: []const f32, output: []f32, mask: ?[]const bool, maximum: f32) void {
    @setFloatMode(.strict);
    if (input.len == 1) {
        output[0] = 1;
        return;
    }
    var sum: f32 = 0;
    var j: usize = 0;
    if (mask == null) {
        while (input.len - j >= 4) : (j += 4) {
            const values = expNeg4(@as(F4, @splat(maximum)) - load4(input, j));
            output[j..][0..4].* = values;
            sum = sum4(sum, values);
        }
    }
    for (input[j..], output[j..], j..) |x, *y, i| {
        y.* = if (mask == null or mask.?[i]) @exp(x - maximum) else 0;
        sum += y.*;
    }
    // At least the maximum contributes 1; each other term is in [0, 1].
    const inverse = 1.0 / sum;
    const inv: F4 = @splat(inverse);
    var k: usize = 0;
    while (output.len - k >= 4) : (k += 4) {
        output[k..][0..4].* = load4(output, k) * inv;
    }
    for (output[k..]) |*y| y.* *= inverse;
}

/// For i in [0, n_rot/2), the angle is position * theta^(-2*i/n_rot).
/// Rotate (a,b) to (a*cos - b*sin, a*sin + b*cos). Layout names describe
/// actual indices rather than backend enum numbers:
///   pairwise    : (a,b) = (head[2*i], head[2*i+1]) (even/odd pairs)
///   rotate_half : (a,b) = (head[i], head[i+n_rot/2]) (split halves)
/// The suffix head[n_rot..] never participates, even for partial RoPE.
pub const Rope = struct {
    n_rot: usize,
    theta: f32,
    layout: enum { pairwise, rotate_half },

    pub const Phase = struct { cos: f32, sin: f32 };
    pub const Table = struct {
        first: usize,
        n_rot: usize,
        theta: f32,
        entries: []const Phase,
    };

    fn validate(self: Rope) Error!void {
        @setFloatMode(.strict);
        if (self.n_rot == 0 or self.n_rot % 2 != 0) return error.InvalidShape;
        if (try finite(self.theta) <= 0) return error.InvalidParameter;
    }

    fn frequency(self: Rope, pair: usize) f64 {
        @setFloatMode(.strict);
        const exponent = -@as(f64, @floatFromInt(pair)) / @as(f64, @floatFromInt(self.n_rot / 2));
        return std.math.pow(f64, self.theta, exponent);
    }

    fn phase(freq: f64, position: usize) Phase {
        @setFloatMode(.strict);
        const angle = @as(f64, @floatFromInt(position)) * freq;
        return .{ .cos = @floatCast(@cos(angle)), .sin = @floatCast(@sin(angle)) };
    }

    /// Fill a caller-owned [positions, n_rot/2] table starting at an absolute
    /// position. The same frequencies serve either layout and every Q/K head.
    pub fn precompute(self: Rope, first: usize, storage: []Phase) Error!Table {
        try self.validate();
        return self.fill(first, storage, null);
    }

    /// Cache the exact f64 frequencies once for fixed graph geometry. Masked
    /// pairs are identities but still count towards the frequency spacing.
    pub fn Schedule(comptime rope: Rope, comptime active: usize) type {
        if (active > rope.n_rot / 2) @compileError("too many active RoPE pairs");
        return struct {
            frequencies: [active]f64,

            pub fn init() Error!@This() {
                try rope.validate();
                var result: @This() = undefined;
                for (&result.frequencies, 0..) |*freq, i| freq.* = rope.frequency(i);
                return result;
            }

            pub fn precompute(schedule: *const @This(), first: usize, storage: []Phase) Error!Table {
                try disjoint(storage, @as([]const f64, &schedule.frequencies));
                return rope.fill(first, storage, &schedule.frequencies);
            }
        };
    }

    fn fill(self: Rope, first: usize, storage: []Phase, frequencies: ?[]const f64) Error!Table {
        const pairs = self.n_rot / 2;
        if (storage.len == 0 or storage.len % pairs != 0) return error.InvalidShape;
        const rows = storage.len / pairs;
        _ = try std.math.add(usize, first, rows - 1);
        const active = if (frequencies) |freqs| freqs.len else pairs;
        for (0..active) |i| {
            const freq = if (frequencies) |freqs| freqs[i] else self.frequency(i);
            for (0..rows) |row| storage[row * pairs + i] = phase(freq, first + row);
        }
        if (active < pairs) {
            for (0..rows) |row| @memset(storage[row * pairs + active ..][0 .. pairs - active], .{ .cos = 1, .sin = 0 });
        }
        return .{ .first = first, .n_rot = self.n_rot, .theta = self.theta, .entries = storage };
    }

    /// Rotate one head in place. Never reduce position modulo a KV ring size.
    pub fn apply(self: Rope, head: []f32, position: usize, table: ?Table) Error!void {
        @setFloatMode(.strict);
        try self.validate();
        if (head.len < self.n_rot) return error.InvalidShape;
        const pairs = self.n_rot / 2;
        const row: ?[]const Phase = if (table) |t| lookup: {
            if (t.n_rot != self.n_rot or t.theta != self.theta) return error.InvalidParameter;
            if (t.entries.len % pairs != 0) return error.InvalidShape;
            if (position < t.first or position - t.first >= t.entries.len / pairs) return error.PositionUnavailable;
            try disjoint(head, t.entries);
            break :lookup t.entries[(position - t.first) * pairs ..][0..pairs];
        } else null;
        try checkFinite(head[self.n_rot..]);
        var pair: usize = 0;
        if (row != null and self.layout == .rotate_half) {
            const phases = row.?;
            var range: FiniteRange = .{};
            while (pairs - pair >= 4) : (pair += 4) {
                var cos: F4 = undefined;
                var sin: F4 = undefined;
                inline for (0..4) |j| {
                    cos[j] = phases[pair + j].cos;
                    sin[j] = phases[pair + j].sin;
                }
                const a = load4(head, pair);
                const b = load4(head, pair + pairs);
                const left = a * cos - b * sin;
                const right = a * sin + b * cos;
                range.observe(left);
                range.observe(right);
                head[pair..][0..4].* = left;
                head[pair + pairs ..][0..4].* = right;
            }
            try range.check();
        }
        for (pair..pairs) |i| {
            const p = if (row) |r| r[i] else phase(self.frequency(i), position);
            const left = if (self.layout == .pairwise) 2 * i else i;
            const right = if (self.layout == .pairwise) left + 1 else i + pairs;
            const a = head[left];
            const b = head[right];
            head[left] = try finite(a * p.cos - b * p.sin);
            head[right] = try finite(a * p.sin + b * p.cos);
        }
    }
};

/// Depthwise cross-correlation with kernel[channel, tap], tap 0 oldest,
/// final tap current. History contains exactly the preceding K-1 bx rows
/// in chronological order, initially left-padded with zeroes.
pub const ShortConv = struct {
    channels: usize,
    kernel_size: usize,
    kernel: []const f32,
    history: []f32,

    pub fn init(channels: usize, kernel_size: usize, kernel: []const f32, history: []f32) Error!ShortConv {
        if (channels == 0 or (kernel_size != 3 and kernel_size != 7)) return error.InvalidShape;
        const count = try std.math.mul(usize, channels, kernel_size);
        if (kernel.len != count or history.len != count - channels) return error.InvalidShape;
        try disjoint(history, kernel);
        try checkFinite(kernel);
        @memset(history, 0);
        return .{ .channels = channels, .kernel_size = kernel_size, .kernel = kernel, .history = history };
    }

    pub fn reset(self: *ShortConv) void {
        @memset(self.history, 0);
    }

    /// Borrowed until the next mutation. Copy into caller-owned storage for rollback.
    pub fn read(self: *const ShortConv) []const f32 {
        return self.history;
    }

    pub fn rollback(self: *ShortConv, checkpoint: []const f32) Error!void {
        if (checkpoint.len != self.history.len) return error.InvalidShape;
        try disjoint(self.history, checkpoint);
        try checkFinite(checkpoint);
        @memcpy(self.history, checkpoint);
    }

    pub fn step(self: *ShortConv, bx: []const f32, output: []f32) Error!void {
        if (bx.len != self.channels) return error.InvalidShape;
        return self.block(bx, output);
    }

    /// bx and output are [tokens, channels], with disjoint storage.
    pub fn block(self: *ShortConv, bx: []const f32, output: []f32) Error!void {
        return self.convolve(false, bx, output);
    }

    /// bcx[t] = concat(b, c, x); output[t] = c * conv(b * x)[t].
    pub fn glu(self: *ShortConv, bcx: []const f32, output: []f32) Error!void {
        return self.convolve(true, bcx, output);
    }

    fn writeBx(self: *const ShortConv, bcx: []const f32, dest: []f32) void {
        @setFloatMode(.strict);
        const width = self.channels;
        var start: usize = 0;
        while (start < dest.len) : (start += width) {
            const row = bcx[3 * start ..];
            var j: usize = 0;
            while (width - j >= 4) : (j += 4) dest[start + j ..][0..4].* = load4(row, j) * load4(row, 2 * width + j);
            for (j..width) |i| dest[start + i] = row[i] * row[2 * width + i];
        }
    }

    fn convolve(self: *ShortConv, comptime gated: bool, input: []const f32, output: []f32) Error!void {
        @setFloatMode(.strict);
        const width = self.channels;
        if (output.len == 0 or output.len % width != 0) return error.InvalidShape;
        const input_len = if (gated) try std.math.mul(usize, output.len, 3) else output.len;
        if (input.len != input_len) return error.InvalidShape;
        try disjoint(output, input);
        try disjoint(output, self.kernel);
        try disjoint(output, self.history);
        try disjoint(input, self.history);

        // Keep the tap window in registers across the tile. Neither the old
        // history nor any caller-provided samples are overwritten on failure.
        const vec_end = width - width % 4;
        switch (self.kernel_size) {
            inline 3, 7 => |taps| {
                if (gated and output.len == width) {
                    try self.convolveChannels(gated, taps, 4, true, input, output, 0, vec_end);
                } else {
                    try self.convolveChannels(gated, taps, 4, false, input, output, 0, vec_end);
                }
                if (vec_end != width) try self.convolveChannels(gated, taps, 1, false, input, output, vec_end, width);
            },
            else => unreachable,
        }

        // Commit just the suffix needed for the next call, never the gates.
        const count = @min(self.history.len, output.len);
        const keep = self.history.len - count;
        if (keep != 0) std.mem.copyForwards(f32, self.history[0..keep], self.history[count..]);
        if (gated) {
            self.writeBx(input[input.len - 3 * count ..], self.history[keep..]);
        } else {
            @memcpy(self.history[keep..], input[input.len - count ..]);
        }
    }

    fn convolveChannels(self: *const ShortConv, comptime gated: bool, comptime taps: usize, comptime lanes: usize, comptime single: bool, input: []const f32, output: []f32, first: usize, end: usize) Error!void {
        @setFloatMode(.strict);
        const V = @Vector(lanes, f32);
        const width = self.channels;
        const tokens = if (single) 1 else output.len / width;
        var range: FiniteRange = .{};
        var ch = first;
        while (ch < end) : (ch += lanes) {
            var weights: [taps]V = undefined;
            if (lanes == 4 and taps == 7) {
                // Two overlapping transposes, not 28 scalar gathers. The
                // final vector ends exactly at the last channel's last tap.
                const rows = self.kernel[ch * taps ..];
                weights[0..4].* = columns4(rows, taps);
                weights[3..7].* = columns4(rows[3..], taps);
            } else {
                inline for (0..taps) |tap| {
                    inline for (0..lanes) |lane| weights[tap][lane] = self.kernel[(ch + lane) * taps + tap];
                }
            }
            var past: [taps - 1]V = undefined;
            inline for (0..taps - 1) |tap| past[tap] = self.history[tap * width + ch ..][0..lanes].*;
            for (0..tokens) |token| {
                const start = token * width;
                const row = input[(if (gated) 3 * start else start) + ch ..];
                var bx: V = row[0..lanes].*;
                if (gated) bx *= @as(V, row[2 * width ..][0..lanes].*);
                var sum: V = @splat(0);
                inline for (0..taps - 1) |tap| sum += weights[tap] * past[tap];
                sum += weights[taps - 1] * bx;
                if (gated) sum *= @as(V, row[width..][0..lanes].*);
                if (lanes == 4) {
                    range.observe(sum);
                } else {
                    _ = try finite(sum[0]);
                }
                output[start + ch ..][0..lanes].* = sum;
                inline for (0..taps - 2) |tap| past[tap] = past[tap + 1];
                past[taps - 2] = bx;
            }
        }
        if (lanes == 4) try range.check();
    }
};

pub fn kvHead(query_head: usize, query_heads: usize, kv_heads: usize) Error!usize {
    if (query_head >= query_heads or kv_heads == 0 or query_heads % kv_heads != 0) return error.InvalidShape;
    return query_head / (query_heads / kv_heads);
}

pub fn scaledDot(query: []const f32, key: []const f32, scale: f32) Error!f32 {
    @setFloatMode(.strict);
    if (query.len == 0 or query.len != key.len) return error.InvalidShape;
    return dot(query, key, scale);
}

fn dot(query: []const f32, key: []const f32, scale: f32) Error!f32 {
    @setFloatMode(.strict);
    var sum: f32 = 0;
    var i: usize = 0;
    while (query.len - i >= 4) : (i += 4) sum = sum4(sum, load4(query, i) * load4(key, i));
    for (query[i..], key[i..]) |q, k| sum += q * k;
    return finite(sum * scale);
}

fn firstAllowed(query: usize, width: ?usize) Error!usize {
    const w = width orelse return 0;
    if (w == 0) return error.InvalidParameter;
    return query -| (w - 1);
}

/// A sliding window counts the current token. Null denotes full causal attention.
pub fn causalAllowed(query: usize, key: usize, width: ?usize) Error!bool {
    const first = try firstAllowed(query, width);
    return first <= key and key <= query;
}

/// Bounded [slot, kv_head, head_dim] ring. Positions are absolute and start at
/// zero. Full attention must provision the entire prefix; evicted context is
/// an error, never an implicit change from full to sliding attention.
pub const KVCache = struct {
    keys: []f32,
    values: []f32,
    kv_heads: usize,
    head_dim: usize,
    capacity: usize,
    next_position: usize = 0,

    pub const Entry = struct { key: []const f32, value: []const f32 };
    pub const Window = struct { first: usize, end: usize };

    pub fn init(kv_heads: usize, head_dim: usize, keys: []f32, values: []f32) Error!KVCache {
        if (kv_heads == 0 or head_dim == 0) return error.InvalidShape;
        const stride = try std.math.mul(usize, kv_heads, head_dim);
        if (keys.len == 0 or keys.len != values.len or keys.len % stride != 0) return error.InvalidShape;
        try disjoint(keys, values);
        return .{ .keys = keys, .values = values, .kv_heads = kv_heads, .head_dim = head_dim, .capacity = keys.len / stride };
    }

    pub fn reset(self: *KVCache) void {
        @memset(self.keys, 0);
        @memset(self.values, 0);
        self.next_position = 0;
    }

    fn checkExternal(self: *const KVCache, data: []const f32) Error!void {
        try disjoint(self.keys, data);
        try disjoint(self.values, data);
    }

    /// Append all KV heads for one token, returning its absolute position.
    /// A failed append leaves even the oldest slot intact.
    pub fn append(self: *KVCache, key: []const f32, value: []const f32) Error!usize {
        const stride = self.kv_heads * self.head_dim;
        if (key.len != stride or value.len != stride) return error.InvalidShape;
        const position = self.next_position;
        const next = try std.math.add(usize, position, 1);
        try self.checkExternal(key);
        try self.checkExternal(value);
        try checkFinite(key);
        try checkFinite(value);
        const start = (position % self.capacity) * stride;
        @memcpy(self.keys[start..][0..stride], key);
        @memcpy(self.values[start..][0..stride], value);
        self.next_position = next;
        return position;
    }

    fn entry(self: *const KVCache, position: usize, head: usize) Entry {
        const start = ((position % self.capacity) * self.kv_heads + head) * self.head_dim;
        return .{ .key = self.keys[start..][0..self.head_dim], .value = self.values[start..][0..self.head_dim] };
    }

    /// Returned slices are borrowed only until the next append or reset.
    pub fn read(self: *const KVCache, position: usize, head: usize) Error!Entry {
        if (head >= self.kv_heads) return error.InvalidShape;
        if (position < self.next_position -| self.capacity or position >= self.next_position) return error.PositionUnavailable;
        return self.entry(position, head);
    }

    /// Half-open absolute range [first, end), independent of physical wrap.
    pub fn window(self: *const KVCache, position: usize, width: ?usize) Error!Window {
        const first = try firstAllowed(position, width);
        if (first < self.next_position -| self.capacity or position >= self.next_position) return error.PositionUnavailable;
        return .{ .first = first, .end = position + 1 };
    }

    /// Attend one token's [query_head, head_dim] queries to cached keys and
    /// values, including the already appended current token. Scratch needs at
    /// least one score per visible position. Extra scratch lets KV-grouped
    /// query heads share one contiguous KV traversal instead of re-reading
    /// the same KV head for every query head. Output, scratch, query and
    /// cache writes must not overlap.
    pub fn attention(self: *const KVCache, query: []const f32, position: usize, scale: f32, width: ?usize, scratch: []f32, output: []f32) Error!void {
        return self.attentionRange(0, self.kv_heads, query, position, scale, width, scratch, output);
    }

    /// One whole KV group of the same token. Pass the full query and output
    /// so alias checks include the other groups. Concurrent groups must have
    /// distinct indices and disjoint scratch; the cache stays read-only.
    pub fn attentionKv(self: *const KVCache, kv: usize, query: []const f32, position: usize, scale: f32, width: ?usize, scratch: []f32, output: []f32) Error!void {
        if (kv >= self.kv_heads) return error.InvalidShape;
        return self.attentionRange(kv, kv + 1, query, position, scale, width, scratch, output);
    }

    fn attentionRange(self: *const KVCache, begin: usize, end: usize, query: []const f32, position: usize, scale: f32, width: ?usize, scratch: []f32, output: []f32) Error!void {
        @setFloatMode(.strict);
        const dim = self.head_dim;
        if (query.len == 0 or query.len % dim != 0 or output.len != query.len) return error.InvalidShape;
        const heads = query.len / dim;
        const range = try self.window(position, width);
        const count = range.end - range.first;
        if (scratch.len < count) return error.InvalidShape;
        const scores = scratch[0..count];
        try self.checkExternal(scores);
        try self.checkExternal(output);
        try disjoint(output, query);
        try disjoint(scores, query);
        try disjoint(scores, output);
        if (heads % self.kv_heads != 0) return error.InvalidShape;
        const group = heads / self.kv_heads;
        const first_slot = range.first % self.capacity;
        const split = @min(count, self.capacity - first_slot);
        const max_lanes = @min(group, @min(4, scratch.len / count));
        if (max_lanes >= 2 and dim % 4 == 0) {
            const used = scratch[0 .. max_lanes * count];
            try self.checkExternal(used);
            try disjoint(used, query);
            try disjoint(used, output);
            // Only the single-group decode job owns this scratch layout.
            if (end - begin == 1 and self.kv_heads == 4 and group == 4 and max_lanes == 4 and dim == DecodeGroup.dim and count >= 128) {
                const offset = begin * group * dim;
                return DecodeGroup.run(self, begin, query[offset..][0 .. 4 * dim], output[offset..][0 .. 4 * dim], first_slot, split, scale, @ptrCast(used));
            }
            // All KV heads reuse the same score runs, including a partial
            // final query group. Bind their bases once per attention call.
            var runs: [4][]f32 = undefined;
            for (0..max_lanes) |h| runs[h] = used[h * count ..][0..count];
            for (begin..end) |kv| {
                var base: usize = 0;
                while (base < group) : (base += max_lanes) {
                    const lanes = @min(max_lanes, group - base);
                    const head = kv * group + base;
                    const q = query[head * dim ..][0 .. lanes * dim];
                    const out = output[head * dim ..][0 .. lanes * dim];
                    switch (lanes) {
                        1 => try self.attentionHead(q, out, kv, first_slot, split, count, scale, scores),
                        inline 2, 3, 4 => |n| try self.attentionGroup(n, q, out, kv, first_slot, split, scale, runs[0..n]),
                        else => unreachable,
                    }
                }
            }
            return;
        }
        for (begin..end) |kv| {
            for (kv * group..(kv + 1) * group) |h| {
                const q = query[h * dim ..][0..dim];
                const out = output[h * dim ..][0..dim];
                try self.attentionHead(q, out, kv, first_slot, split, count, scale, scores);
            }
        }
    }

    // Keep four query heads in SIMD lanes from the first dot through
    // softmax. Transpose the shared query once, not every tile of keys.
    const DecodeGroup = struct {
        const dim = 128;
        const stride = 4 * dim;
        const tile = 8;

        fn run(cache: *const KVCache, kv: usize, query: []const f32, out: []f32, first_slot: usize, split: usize, scale: f32, scores: [][4]f32) Error!void {
            var q: [dim]F4 = undefined;
            for (0..dim / 4) |i| q[4 * i ..][0..4].* = columns4(query[4 * i ..], dim);
            const base = kv * dim;
            const start = first_slot * stride + base;
            var maximum = try score(cache.keys[start..], &q, scale, scores[0..split]);
            if (split != scores.len) maximum = @max(maximum, try score(cache.keys[base..], &q, scale, scores[split..]));
            normalizeScores(scores, maximum);

            @memset(out, 0);
            mix(cache.values[start..], scores[0..split], out);
            if (split != scores.len) mix(cache.values[base..], scores[split..], out);
            try checkFinite(out);
        }

        // Stagger the next tile's eight cache lines per row over the
        // current tile. Never prefetch beyond this live physical span.
        inline fn prefetchNext(rows: []const f32, remaining: usize, j: usize) void {
            if (remaining >= 2 * tile) {
                inline for (0..tile) |r| @prefetch(&rows[(tile + r) * stride + j], .{ .locality = 3 });
            }
        }

        fn score(keys: []const f32, q: *const [dim]F4, scale: f32, scores: [][4]f32) Error!F4 {
            @setFloatMode(.strict);
            var maximum: F4 = @splat(-std.math.inf(f32));
            var range: FiniteRange = .{};
            var i: usize = 0;
            inline for (.{ tile, 1 }) |slots| {
                while (scores.len - i >= slots) : (i += slots) {
                    const rows = keys[i * stride ..];
                    var sums: [slots]F4 = @splat(@splat(0));
                    for (0..dim / 16) |line| {
                        if (slots == tile) prefetchNext(rows, scores.len - i, line * 16);
                        for (0..4) |part| {
                            const j = line * 16 + part * 4;
                            inline for (0..slots) |r| {
                                const k = load4(rows, r * stride + j);
                                inline for (0..4) |d| sums[r] += q[j + d] * @as(F4, @splat(k[d]));
                            }
                        }
                    }
                    inline for (sums, 0..) |sum, r| {
                        const scaled = sum * @as(F4, @splat(scale));
                        range.observe(scaled);
                        maximum = @max(maximum, scaled);
                        scores[i + r] = scaled;
                    }
                }
            }
            try range.check();
            return maximum;
        }

        fn normalizeScores(scores: [][4]f32, maximum: F4) void {
            @setFloatMode(.strict);
            var sum: F4 = @splat(0);
            // Keep the scalar exp tail at the same positions as softmaxFromMaximum.
            const bulk = scores.len - scores.len % 4;
            for (scores[0..bulk]) |*s| {
                const p = expNeg4(maximum - @as(F4, s.*));
                sum += p;
                s.* = p;
            }
            for (scores[bulk..]) |*s| {
                inline for (0..4) |h| s[h] = @exp(s[h] - maximum[h]);
                sum += @as(F4, s.*);
            }
            const inverse = @as(F4, @splat(1)) / sum;
            for (scores) |*s| s.* = @as(F4, s.*) * inverse;
        }

        // Consume all dimensions of eight slots before advancing, instead
        // of walking the entire strided history once per output cache line.
        fn mix(values: []const f32, scores: []const [4]f32, out: []f32) void {
            @setFloatMode(.strict);
            const V = @Vector(16, f32);
            var i: usize = 0;
            while (i < scores.len) : (i += tile) {
                const rows = values[i * stride ..];
                const weights = scores[i..][0..@min(tile, scores.len - i)];
                for (0..dim / 16) |line| {
                    const j = line * 16;
                    prefetchNext(rows, scores.len - i, j);
                    var sums: [4]V = undefined;
                    inline for (0..4) |h| sums[h] = out[h * dim + j ..][0..16].*;
                    for (weights, 0..) |p, r| {
                        const v: V = rows[r * stride + j ..][0..16].*;
                        inline for (0..4) |h| sums[h] += @as(V, @splat(p[h])) * v;
                    }
                    inline for (0..4) |h| out[h * dim + j ..][0..16].* = sums[h];
                }
            }
        }
    };

    fn attentionHead(self: *const KVCache, q: []const f32, out: []f32, kv: usize, first_slot: usize, split: usize, count: usize, scale: f32, scores: []f32) Error!void {
        const dim = self.head_dim;
        const stride = self.kv_heads * dim;
        const base = kv * dim;
        const start = first_slot * stride + base;
        var maximum = try scoreSpan(q, self.keys[start..], stride, scale, scores[0..split]);
        if (split != count) maximum = @max(maximum, try scoreSpan(q, self.keys[base..], stride, scale, scores[split..count]));
        softmaxFromMaximum(scores[0..count], scores[0..count], null, maximum);
        try mixValues(self.values[start..], self.values[base..], stride, scores[0..count], split, out);
    }

    fn attentionGroup(self: *const KVCache, comptime lanes: usize, q: []const f32, out: []f32, kv: usize, first_slot: usize, split: usize, scale: f32, scores: *const [lanes][]f32) Error!void {
        const dim = self.head_dim;
        const stride = self.kv_heads * dim;
        const base = kv * dim;
        const start = first_slot * stride + base;
        const count = scores[0].len;
        var queries: [lanes][]const f32 = undefined;
        inline for (0..lanes) |h| queries[h] = q[h * dim ..][0..dim];
        var maximum = try scoreSpanGrouped(lanes, &queries, self.keys[start..], stride, scale, scores, 0, split);
        if (split != count) {
            const wrapped = try scoreSpanGrouped(lanes, &queries, self.keys[base..], stride, scale, scores, split, count - split);
            inline for (0..lanes) |h| maximum[h] = @max(maximum[h], wrapped[h]);
        }
        inline for (0..lanes) |h| softmaxFromMaximum(scores[h], scores[h], null, maximum[h]);
        try mixValuesGrouped(lanes, self.values[start..], self.values[base..], stride, scores, split, out);
    }

    fn scoreSpan(q: []const f32, keys: []const f32, stride: usize, scale: f32, scores: []f32) Error!f32 {
        @setFloatMode(.strict);
        var i: usize = 0;
        var maxima: F4 = @splat(-std.math.inf(f32));
        var range: FiniteRange = .{};
        if (q.len % 4 == 0) {
            // Share the query load across two independent four-slot dots.
            // A final group of four still uses the identical addition chain.
            inline for (.{ 2, 1 }) |groups| {
                while (scores.len - i >= 4 * groups) : (i += 4 * groups) {
                    var sums: [groups]F4 = @splat(@splat(0));
                    var j: usize = 0;
                    while (j < q.len) : (j += 4) {
                        const qs = load4(q, j);
                        inline for (0..groups) |g| {
                            const rows = keys[(i + 4 * g) * stride + j ..];
                            inline for (columns4(rows, stride), 0..) |k, lane| sums[g] += @as(F4, @splat(qs[lane])) * k;
                        }
                    }
                    inline for (sums, 0..) |sum, g| {
                        const scaled = sum * @as(F4, @splat(scale));
                        range.observe(scaled);
                        scores[i + 4 * g ..][0..4].* = scaled;
                        maxima = @max(maxima, scaled);
                    }
                }
            }
        }
        try range.check();
        var maximum = @reduce(.Max, maxima);
        for (scores[i..], i..) |*score, slot| {
            score.* = try dot(q, keys[slot * stride ..][0..q.len], scale);
            maximum = @max(maximum, score.*);
        }
        return maximum;
    }

    // Slots, never reduction terms, occupy SIMD lanes. Pair two four-row
    // transposes so each query broadcast feeds eight independent dots.
    fn scoreSpanGrouped(comptime lanes: usize, queries: *const [lanes][]const f32, keys: []const f32, stride: usize, scale: f32, scores: *const [lanes][]f32, offset: usize, span_len: usize) Error![lanes]f32 {
        @setFloatMode(.strict);
        const dim = queries[0].len;
        std.debug.assert(dim % 4 == 0);
        var i: usize = 0;
        var maxima: [lanes]F4 = @splat(@as(F4, @splat(-std.math.inf(f32))));
        var range: FiniteRange = .{};
        inline for (.{ 8, 4 }) |slots| {
            const V = @Vector(slots, f32);
            const factor: V = @splat(scale);
            while (span_len - i >= slots) : (i += slots) {
                const rows = keys[i * stride ..];
                // Start the next tile's row streams only inside this physical
                // span. The cache may contain later, uninitialized slots.
                const next_tile = slots == 8 and span_len - i >= 2 * slots;
                const stagger = lanes == 3 and dim == 64 and @import("builtin").cpu.arch == .aarch64;
                if (!stagger and next_tile) {
                    inline for (0..slots) |r| @prefetch(&rows[(slots + r) * stride], .{ .locality = 1 });
                }
                const upper = if (slots == 8) rows[4 * stride ..] else {};
                var sums: [lanes]V = @splat(@as(V, @splat(0)));
                var j: usize = 0;
                while (j < dim) : (j += 4) {
                    // For 64-wide keys, spread the next eight rows' four
                    // cache lines over 16 iterations instead of one burst.
                    if (stagger and next_tile) {
                        const ahead = (slots + ((j / 4) % 8)) * stride + (j / 32) * 32;
                        @prefetch(&rows[ahead], .{ .locality = 1 });
                        @prefetch(&rows[ahead + 16], .{ .locality = 1 });
                    }
                    const lo = columns4(rows[j..], stride);
                    const hi = if (slots == 8) columns4(upper[j..], stride) else {};
                    var qs: [lanes]F4 = undefined;
                    inline for (0..lanes) |h| qs[h] = load4(queries[h], j);
                    // Interleave heads at each dimension, keeping every
                    // accumulator's left-to-right addition chain intact.
                    inline for (0..4) |d| {
                        const k = if (slots == 8)
                            @shuffle(f32, lo[d], hi[d], @Vector(8, i32){ 0, 1, 2, 3, -1, -2, -3, -4 })
                        else
                            lo[d];
                        inline for (0..lanes) |h| sums[h] += @as(V, @splat(qs[h][d])) * k;
                    }
                }
                inline for (0..lanes) |h| {
                    const scaled: [slots]f32 = sums[h] * factor;
                    scores[h][offset + i ..][0..slots].* = scaled;
                    inline for (0..slots / 4) |g| {
                        const part = load4(&scaled, 4 * g);
                        range.observe(part);
                        maxima[h] = @max(maxima[h], part);
                    }
                }
            }
        }
        try range.check();
        var maximum: [lanes]f32 = undefined;
        inline for (0..lanes) |h| maximum[h] = @reduce(.Max, maxima[h]);
        while (i < span_len) : (i += 1) {
            const key = keys[i * stride ..][0..dim];
            inline for (0..lanes) |h| {
                const score = try dot(queries[h], key, scale);
                scores[h][offset + i] = score;
                maximum[h] = @max(maximum[h], score);
            }
        }
        return maximum;
    }

    // Share each cache line across heads, and each probability across the
    // whole line. Carry the same accumulators through both physical spans.
    fn mixValuesGrouped(comptime lanes: usize, first: []const f32, wrapped: []const f32, stride: usize, scores: *const [lanes][]f32, split: usize, out: []f32) Error!void {
        @setFloatMode(.strict);
        var range: FiniteRange = .{};
        const dim = out.len / lanes;
        const count = scores[0].len;
        std.debug.assert(dim % 4 == 0);
        var j: usize = 0;
        inline for (.{ 16, 8, 4 }) |width| {
            const V = @Vector(width, f32);
            while (dim - j >= width) : (j += width) {
                var sums: [lanes]V = @splat(@as(V, @splat(0)));
                inline for (.{ first, wrapped }, .{ 0, split }, .{ split, count }) |span, begin, end| {
                    var start = j;
                    for (begin..end) |i| {
                        const ahead = 8;
                        if (width == 16 and end - i > ahead) {
                            @prefetch(&span[start + ahead * stride], .{ .locality = 1 });
                        }
                        const values: V = span[start..][0..width].*;
                        inline for (0..lanes) |h| sums[h] += @as(V, @splat(scores[h][i])) * values;
                        start += stride;
                    }
                }
                inline for (0..lanes) |h| {
                    const result: [width]f32 = sums[h];
                    inline for (0..width / 4) |v| range.observe(load4(&result, 4 * v));
                    out[h * dim + j ..][0..width].* = result;
                }
            }
        }
        try range.check();
    }

    // Keep a cache line of outputs in registers throughout the chronological
    // reduction. Each vector is written and checked just once, not per slot.
    fn mixValues(first: []const f32, wrapped: []const f32, stride: usize, scores: []const f32, split: usize, out: []f32) Error!void {
        @setFloatMode(.strict);
        var range: FiniteRange = .{};
        var j: usize = 0;
        while (out.len - j >= 16) : (j += 16) {
            var sums: [4]F4 = @splat(@as(F4, @splat(0)));
            inline for (.{ first, wrapped }, .{ scores[0..split], scores[split..] }) |span, probabilities| {
                for (probabilities, 0..) |p, i| {
                    const values = span[i * stride + j ..];
                    inline for (0..4) |v| sums[v] += @as(F4, @splat(p)) * load4(values, 4 * v);
                }
            }
            inline for (0..4) |v| {
                range.observe(sums[v]);
                out[j + 4 * v ..][0..4].* = sums[v];
            }
        }
        try range.check();
        while (j < out.len) : (j += 1) {
            var sum: f32 = 0;
            for (scores[0..split], 0..) |p, i| sum += p * first[i * stride + j];
            for (scores[split..], 0..) |p, i| sum += p * wrapped[i * stride + j];
            out[j] = try finite(sum);
        }
    }
};

test "batched normalization matches independent rows including affine bank wrap and trailing rows" {
    const width = 128;
    const rows = 6;
    var input: [rows * width]f32 = undefined;
    var weight: [3 * width]f32 = undefined;
    var bias: [width]f32 = undefined;
    for (&input, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 37)) / 13 - 1;
    for (&weight, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 11)) / 7;
    for (&bias, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 17)) / 19;
    inline for (.{ false, true }) |center| {
        var actual = input;
        var expected: [input.len]f32 = undefined;
        for (0..rows) |r| {
            const src = input[r * width ..][0..width];
            const dst = expected[r * width ..][0..width];
            const w = weight[(r % 3) * width ..][0..width];
            if (center) try layerNorm(src, dst, width, w, &bias, 1e-6) else try rmsNorm(src, dst, width, w);
        }
        if (center) try layerNorm(&actual, &actual, width, &weight, &bias, 1e-6) else try rmsNorm(&actual, &actual, width, &weight);
        try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&actual));
    }
    input[2 * width + 15] = std.math.floatMax(f32);
    try std.testing.expectError(error.NonFinite, rmsNorm(&input, &input, width, null));
}

test "GELU covers the central interval, mixed tail lanes and a scalar remainder" {
    var values: [263]f32 = undefined;
    for (values[0..257], 0..) |*x, i| x.* = (@as(f32, @floatFromInt(i)) - 128) / 32;
    values[257..].* = .{ -4.25, 0.5, -12, std.math.floatMax(f32), -std.math.floatMax(f32), -1.75 };
    const input = values;
    try geluArray(&values);
    for (input, values) |x, y| {
        const expected = try geluErf(x);
        try std.testing.expectApproxEqAbs(expected, y, 1e-7);
        if (x < -4) try std.testing.expectEqual(expected, y);
    }
}

test "SiLU preserves tiny tails, reduction boundaries and exact gate aliasing" {
    const xs = [_]f32{
        -std.math.floatMax(f32), std.math.floatMax(f32), -104,                -100,
        -90,                     -87,                    -1.5 * std.math.ln2, -0.5 * std.math.ln2,
        -0x1p-13,                -0.0,                   0.5 * std.math.ln2,  1.5 * std.math.ln2,
        3,
    };
    var values = xs;
    try siluArray(&values);
    for (xs, values) |x, y| try std.testing.expectApproxEqRel(try silu(x), y, 2e-7);
    values = xs;
    const shared = values[4..];
    try swiGlu(shared, shared);
    for (xs[4..], shared) |x, y| try std.testing.expectApproxEqRel(x * try silu(x), y, 2e-7);
    try std.testing.expectError(error.AliasedOutput, swiGlu(values[1..], values[0 .. values.len - 1]));
}

test "vector nonlinearities reject nonfinite lanes and overflowing gate products" {
    var values: [9]f32 = undefined;
    for ([_]f32{ -std.math.inf(f32), std.math.inf(f32), std.math.nan(f32) }) |bad| {
        values = @splat(2);
        values[1] = bad;
        try std.testing.expectError(error.NonFinite, siluArray(&values));
        values[1] = bad;
        try std.testing.expectError(error.NonFinite, geluArray(&values));
        values = @splat(2);
        values[values.len - 1] = bad;
        try std.testing.expectError(error.NonFinite, geluArray(&values));
    }
    values = @splat(2);
    const gate: [9]f32 = @splat(std.math.floatMax(f32));
    try std.testing.expectError(error.NonFinite, swiGlu(&values, &gate));
}

test "seven-tap GLU keeps a chronological vector window across tiles and never commits invalid lanes" {
    @setFloatMode(.strict);
    const width = 5;
    const tokens = 9;
    var kernel: [width * 7]f32 = undefined;
    var history: [width * 6]f32 = undefined;
    var input: [tokens * width * 3]f32 = undefined;
    var bx: [tokens * width]f32 = undefined;
    var output: [bx.len]f32 = undefined;
    for (&kernel, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 13)) / 7 - 1;
    for (&input, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 23)) / 11 - 1;
    var conv = try ShortConv.init(width, 7, &kernel, &history);
    try conv.glu(input[0 .. 3 * width], output[0..width]);
    try conv.glu(input[3 * width ..], output[width..]);
    for (0..tokens) |t| {
        const row = input[t * 3 * width ..];
        for (0..width) |ch| {
            bx[t * width + ch] = row[ch] * row[2 * width + ch];
            var sum: f32 = 0;
            for (0..7) |tap| {
                if (t + tap >= 6) sum += kernel[ch * 7 + tap] * bx[(t + tap - 6) * width + ch];
            }
            try std.testing.expectEqual(sum * row[width + ch], output[t * width + ch]);
        }
    }
    try std.testing.expectEqualSlices(f32, bx[3 * width ..], conv.read());
    input[width + 2] = std.math.nan(f32);
    try std.testing.expectError(error.NonFinite, conv.glu(&input, &output));
    try std.testing.expectEqualSlices(f32, bx[3 * width ..], conv.read());
}

test "wrapped 128-wide GQA matches chronological scalar score and value reductions" {
    @setFloatMode(.strict);
    const dim = 128;
    const slots = 9;
    const stride = 2 * dim;
    var keys: [slots * stride]f32 = undefined;
    var values: [keys.len]f32 = undefined;
    var cache = try KVCache.init(2, dim, &keys, &values);
    var key: [stride]f32 = undefined;
    var value: [stride]f32 = undefined;
    var query: [4 * dim]f32 = undefined;
    var actual: [query.len]f32 = undefined;
    var scores: [slots]f32 = undefined;
    const scale: f32 = 1.0 / @sqrt(@as(f32, dim));
    for (&query, 0..) |*q, i| q.* = @as(f32, @floatFromInt(i % 23)) / 13 - 1;
    for (0..slots + 4) |t| {
        for (&key, &value, 0..) |*k, *v, i| {
            k.* = @as(f32, @floatFromInt((t * stride + i) % 29)) / 17 - 1;
            v.* = @as(f32, @floatFromInt((t * stride + i) % 31)) / 19 - 1;
        }
        _ = try cache.append(&key, &value);
    }
    const position = cache.next_position - 1;
    try cache.attention(&query, position, scale, slots, &scores, &actual);
    for (0..4) |h| {
        const q = query[h * dim ..][0..dim];
        for (&scores, 4..) |*score, t| score.* = try scaledDot(q, (try cache.read(t, h / 2)).key, scale);
        try softmax(&scores, &scores, null);
        var expected: [dim]f32 = @splat(0);
        for (scores, 4..) |p, t| {
            const entry = try cache.read(t, h / 2);
            for (&expected, entry.value) |*y, v| y.* += p * v;
        }
        try std.testing.expectEqualSlices(f32, &expected, actual[h * dim ..][0..dim]);
    }
    query[dim + 17] = std.math.inf(f32);
    try std.testing.expectError(error.NonFinite, cache.attention(&query, position, scale, slots, &scores, &actual));
}

test "growing attention prefixes match scalar reductions across four- and eight-slot boundaries" {
    @setFloatMode(.strict);
    const dim = 16;
    const slots = 9;
    var keys: [slots * dim]f32 = undefined;
    var values: [keys.len]f32 = undefined;
    var cache = try KVCache.init(1, dim, &keys, &values);
    var query: [4 * dim]f32 = undefined;
    var key: [dim]f32 = undefined;
    var value: [dim]f32 = undefined;
    var expected: [query.len]f32 = undefined;
    var actual: [query.len]f32 = undefined;
    var scores: [slots]f32 = undefined;
    for (&query, 0..) |*q, i| q.* = @as(f32, @floatFromInt(i % 23)) / 13 - 1;
    for (0..slots) |t| {
        for (&key, &value, 0..) |*k, *v, i| {
            k.* = @as(f32, @floatFromInt((t * dim + i) % 29)) / 17 - 1;
            v.* = @as(f32, @floatFromInt((t * dim + i) % 31)) / 19 - 1;
        }
        _ = try cache.append(&key, &value);
        for (0..4) |h| {
            const q = query[h * dim ..][0..dim];
            const y = expected[h * dim ..][0..dim];
            const prefix = scores[0 .. t + 1];
            for (prefix, 0..) |*score, i| score.* = try scaledDot(q, (try cache.read(i, 0)).key, 0.25);
            try softmax(prefix, prefix, null);
            @memset(y, 0);
            for (prefix, 0..) |p, i| {
                for (y, (try cache.read(i, 0)).value) |*v, x| v.* += p * x;
            }
        }
        try cache.attention(&query, t, 0.25, null, &scores, &actual);
        try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&actual));
    }
    query[3 * dim] = std.math.inf(f32);
    try std.testing.expectError(error.NonFinite, cache.attention(&query, slots - 1, 0.25, null, &scores, &actual));
}

test "decode groups preserve wrapped slot and softmax tails and reject nonfinite rows" {
    const count = 131;
    const dim = 128;
    const stride = 4 * dim;
    const allocator = std.testing.allocator;
    const keys = try allocator.alloc(f32, count * stride);
    defer allocator.free(keys);
    const values = try allocator.alloc(f32, keys.len);
    defer allocator.free(values);
    for (keys, values, 0..) |*k, *v, i| {
        k.* = @as(f32, @floatFromInt(i % 37)) / 19 - 1;
        v.* = @as(f32, @floatFromInt(i % 29)) / 13 - 1;
    }
    var cache = try KVCache.init(4, dim, keys, values);
    cache.next_position = count + 23;
    const position = cache.next_position - 1;
    var query: [16 * dim]f32 = undefined;
    for (&query, 0..) |*q, i| q.* = @as(f32, @floatFromInt(i % 31)) / 17 - 1;
    var expected: [query.len]f32 = undefined;
    var actual: [query.len]f32 = undefined;
    var scratch: [4 * count]f32 = undefined;
    try cache.attention(&query, position, 0.125, count, &scratch, &expected);
    for (0..4) |kv| try cache.attentionKv(kv, &query, position, 0.125, count, &scratch, &actual);
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&actual));
    values[23 * stride - 1] = std.math.inf(f32);
    try std.testing.expectError(error.NonFinite, cache.attentionKv(3, &query, position, 0.125, count, &scratch, &actual));
    keys[23 * stride] = std.math.nan(f32);
    try std.testing.expectError(error.NonFinite, cache.attentionKv(0, &query, position, 0.125, count, &scratch, &actual));
}

test "grouped GQA preserves wrapped score tails and partial value blocks with limited scratch" {
    try checkGroupedAttention(28, 4); // 16 + 8 + 4 columns
    try checkGroupedAttention(64, 3); // Nano: three queries per KV head
}

fn checkGroupedAttention(comptime dim: usize, comptime heads: usize) !void {
    const slots = 31;
    const stride = heads * dim;
    var keys: [slots * stride]f32 = undefined;
    var values: [keys.len]f32 = undefined;
    var cache = try KVCache.init(heads, dim, &keys, &values);
    var key: [stride]f32 = undefined;
    var value: [stride]f32 = undefined;
    // The full window spans 18 and 13 slots, both with scalar score tails.
    for (0..slots + 13) |t| {
        for (&key, &value, 0..) |*k, *v, i| {
            k.* = @as(f32, @floatFromInt((t * 7 + i) % 29)) / 17 - 1;
            v.* = @as(f32, @floatFromInt((t * 11 + i) % 31)) / 19 - 1;
        }
        _ = try cache.append(&key, &value);
    }
    var query: [heads * stride]f32 = undefined;
    for (&query, 0..) |*q, i| q.* = @as(f32, @floatFromInt(i % 23)) / 13 - 1;
    var scores: [heads * slots]f32 = undefined;
    var expected: [query.len]f32 = undefined;
    var actual: [query.len]f32 = undefined;
    const position = cache.next_position - 1;
    try cache.attention(&query, position, 0.125, slots, scores[0..slots], &expected);
    for (2..heads + 1) |lanes| {
        try cache.attention(&query, position, 0.125, slots, scores[0 .. lanes * slots], &actual);
        try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&actual));
    }
    values[stride - 1] = std.math.nan(f32);
    try std.testing.expectError(error.NonFinite, cache.attention(&query, position, 0.125, slots, &scores, &actual));
}

test "decode GQA with four 128-wide queries per KV head excludes future and expired rows" {
    const dim = 128;
    const slots = 33;
    const count = slots - 2;
    const stride = 4 * dim;
    const scale: f32 = 1.0 / @sqrt(@as(f32, dim));
    var keys: [slots * stride]f32 = undefined;
    var values: [keys.len]f32 = undefined;
    var query: [4 * stride]f32 = undefined;
    for (&query, 0..) |*q, i| q.* = @as(f32, @floatFromInt(i % 23)) / 13 - 1;
    var scores: [4 * count]f32 = undefined;
    var expected: [query.len]f32 = undefined;
    var actual: [query.len]f32 = undefined;
    // Full prefix, then a sliding window split across 18 and 13 slots.
    for ([_]usize{ count - 1, slots + 12 }, [_]?usize{ null, count }) |position, width| {
        var cache = try KVCache.init(4, dim, &keys, &values);
        for (0..@max(slots, position + 2)) |t| {
            var key: [stride]f32 = undefined;
            var value: [stride]f32 = undefined;
            for (&key, &value, 0..) |*k, *v, i| {
                k.* = @as(f32, @floatFromInt((t * 7 + i) % 29)) / 17 - 1;
                v.* = @as(f32, @floatFromInt((t * 11 + i) % 31)) / 19 - 1;
            }
            _ = try cache.append(&key, &value);
        }
        try cache.attention(&query, position, scale, width, scores[0..count], &expected);
        for (cache.next_position - slots..cache.next_position) |t| {
            if (t >= position + 1 - count and t <= position) continue;
            const start = t % slots * stride;
            @memset(keys[start..][0..stride], std.math.nan(f32));
            @memset(values[start..][0..stride], std.math.nan(f32));
        }
        try cache.attention(&query, position, scale, width, &scores, &actual);
        try expectClose(&expected, &actual, 2e-6);
        values[(position % slots + 1) * stride - 1] = std.math.nan(f32);
        try std.testing.expectError(error.NonFinite, cache.attention(&query, position, scale, width, &scores, &actual));
    }
}

fn expectClose(expected: []const f32, actual: []const f32, tolerance: f32) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |e, a| try std.testing.expectApproxEqAbs(e, a, tolerance);
}

test "vector nonlinearities, split RoPE and causal convolution retain scalar lane order" {
    const xs = [_]f32{ -5, -2.999, -2, -1.5, 0, 0.125, 1, 2, 3, 5, 1.5 };
    var values = xs;
    try geluArray(&values);
    for (xs, values) |x, y| try std.testing.expectApproxEqAbs(try geluErf(x), y, 1e-7);
    values = xs;
    try swiGlu(&values, &xs);
    for (xs, values) |x, y| try std.testing.expectEqual(x * try silu(x), y);
    const rope: Rope = .{ .n_rot = 10, .theta = 10000, .layout = .rotate_half };
    var phases: [5]Rope.Phase = undefined;
    var direct = xs;
    values = xs;
    try rope.apply(&direct, 41, null);
    try rope.apply(&values, 41, try rope.precompute(41, &phases));
    try std.testing.expectEqualSlices(f32, &direct, &values);
    var history: [10]f32 = undefined;
    var conv = try ShortConv.init(5, 3, &.{ 1, 2, 3, 1, 3, 5, 2, 3, 4, -1, 2, 1, 1, 1, 1 }, &history);
    var out: [15]f32 = undefined;
    try conv.block(&.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, &out);
    try std.testing.expectEqualSlices(f32, &.{ 46, 83, 82, 28, 30 }, out[10..]);
}

test "RMSNorm separates heads and broadcasts either a shared or per-head affine" {
    const input = [_]f32{ 3, 4, -1, 1, 0.001, 0, 0, 0 };
    var result: [8]f32 = undefined;
    try rmsNorm(&input, &result, 2, null);
    try expectClose(&.{ 0.8485278, 1.1313704, -0.999995, 0.999995, 0.3086067, 0, 0, 0 }, &result, 1e-6);
    try rmsNorm(&input, &result, 2, &.{ 2, -0.5 });
    try expectClose(&.{ 1.6970556, -0.5656852, -1.99999, -0.4999975, 0.6172134, 0, 0, 0 }, &result, 1e-6);
    var inplace = input;
    try rmsNorm(&inplace, &inplace, 2, &.{ 2, -0.5, 0.25, 3 });
    try expectClose(&.{ 1.6970556, -0.5656852, -0.24999875, 2.999985, 0.6172134, 0, 0, 0 }, &inplace, 1e-6);
}

test "LayerNorm uses population variance, projector epsilon and bias after scaling" {
    var input = [_]f32{ 1, 3, 9, 9 };
    try layerNorm(&input, &input, 2, &.{ 2, -3 }, &.{ 0.5, 1 }, 1e-6);
    try expectClose(&.{ -1.499999, -1.9999985, 0.5, 1 }, &input, 5e-7);
    try layerNorm(&.{ 0, 0.002 }, input[0..2], 2, null, null, 1e-6);
    try expectClose(&.{ -0.7071068, 0.7071068 }, input[0..2], 1e-6);
}

test "normalization rejects torn rows, invalid affine, epsilon, overlap and overflow" {
    var data = [_]f32{ 1, 2, 3, 4 };
    try std.testing.expectError(error.InvalidShape, rmsNorm(&data, &data, 0, null));
    try std.testing.expectError(error.InvalidShape, rmsNorm(&data, &data, 3, null));
    try std.testing.expectError(error.InvalidShape, rmsNorm(&data, &data, 2, &.{1}));
    try std.testing.expectError(error.InvalidShape, layerNorm(&data, &data, 2, null, &.{}, 1e-6));
    try std.testing.expectError(error.InvalidParameter, layerNorm(&data, &data, 2, null, null, 0));
    try std.testing.expectError(error.AliasedOutput, rmsNorm(data[0..2], data[1..3], 2, null));
    try std.testing.expectError(error.AliasedOutput, layerNorm(&data, &data, 2, null, data[0..2], 1e-6));
    try std.testing.expectEqualSlices(f32, &.{ 1, 2, 3, 4 }, &data);
    try std.testing.expectError(error.NonFinite, rmsNorm(&.{std.math.floatMax(f32)}, data[0..1], 1, null));
    try std.testing.expectError(error.NonFinite, rmsNorm(&.{1}, data[0..1], 1, &.{std.math.nan(f32)}));
}

test "finite rows with overflowing moments fail before normalization writes zeros" {
    const max = std.math.floatMax(f32);
    var out = [_]f32{ 7, -9 };
    // At max each square overflows. At 1.5e19 the squares are finite
    // individually but their sum overflows. Both rows have mean zero.
    for ([_]f32{ max, 1.5e19 }) |x| {
        const row = [_]f32{ x, -x };
        try std.testing.expectError(error.NonFinite, rmsNorm(&row, &out, 2, null));
        try std.testing.expectError(error.NonFinite, layerNorm(&row, &out, 2, null, null, 1e-6));
    }
    // A constant row would have zero variance, but its FP32 mean sum overflows.
    try std.testing.expectError(error.NonFinite, layerNorm(&.{ max, max }, &out, 2, null, null, 1e-6));
    try std.testing.expectEqualSlices(f32, &.{ 7, -9 }, &out);
}

test "softmax subtracts only an allowed maximum and writes exact zeros for exclusions" {
    var scores = [_]f32{ 1000, 1001, 5000 };
    try softmax(&scores, &scores, &.{ true, true, false });
    try expectClose(&.{ 0.26894142, 0.73105858, 0 }, &scores, 1e-7);
    try std.testing.expectEqual(0.0, scores[2]);
    try softmax(&.{ -1000, -1000, -2000 }, &scores, null);
    try std.testing.expectEqualSlices(f32, &.{ 0.5, 0.5, 0 }, &scores);
    const max = std.math.floatMax(f32);
    var extreme = [_]f32{ -max, max, max, -max };
    try softmax(&extreme, &extreme, null);
    try std.testing.expectEqualSlices(f32, &.{ 0, 0.5, 0.5, 0 }, &extreme);
    try std.testing.expectError(error.EmptyMask, softmax(&scores, &scores, &.{ false, false, false }));
    try std.testing.expectError(error.InvalidShape, softmax(&scores, &scores, &.{false}));
    try std.testing.expectError(error.InvalidShape, softmax(&scores, scores[0..2], null));
    try std.testing.expectError(error.AliasedOutput, softmax(scores[0..2], scores[1..], null));
    try std.testing.expectError(error.NonFinite, softmax(&.{ 1, std.math.inf(f32), 2 }, &scores, &.{ true, false, true }));
}

test "sigmoid, SiLU and Gaussian CDF GELU including the negative tail" {
    try std.testing.expectEqual(0.5, try sigmoid(0));
    try std.testing.expectApproxEqAbs(@as(f32, 0.26894142), try sigmoid(-1), 1e-7);
    try std.testing.expectEqual(0.0, try sigmoid(-1000));
    try std.testing.expectEqual(1.0, try sigmoid(1000));
    try std.testing.expectApproxEqAbs(@as(f32, -0.23840584), try silu(-2), 1e-7);
    try std.testing.expectApproxEqAbs(@as(f32, 1.76159416), try silu(2), 2e-7);
    const x = [_]f32{ -5, -3, -1, 0, 1, 3, 5 };
    const expected = [_]f32{ -1.43325786e-6, -0.0040496941, -0.15865525, 0, 0.84134475, 2.9959503, 4.99999857 };
    for (x, expected) |v, e| try std.testing.expectApproxEqAbs(e, try geluErf(v), 1e-6 * @abs(e));
    try std.testing.expectEqual(0.0, try geluErf(-1000));
    try std.testing.expectEqual(1000.0, try geluErf(1000));
}

test "checked scalar domains and saturating clamp" {
    try std.testing.expectApproxEqAbs(@as(f32, std.math.e), try exp(1), 3e-7);
    try std.testing.expectEqual(0.5, try rsqrt(4));
    try std.testing.expectEqual(-2.0, try clamp(-8, -2, 4));
    try std.testing.expectEqual(4.0, try clamp(9, -2, 4));
    try std.testing.expectEqual(0.25, try clamp(0.25, -2, 4));
    try std.testing.expectError(error.InvalidParameter, clamp(0, 1, -1));
    try std.testing.expectError(error.InvalidParameter, rsqrt(0));
    try std.testing.expectError(error.InvalidParameter, rsqrt(-1));
    try std.testing.expectError(error.NonFinite, exp(1000));
    try std.testing.expectError(error.NonFinite, clamp(std.math.nan(f32), -1, 1));
    inline for (.{ exp, sigmoid, silu, geluErf, rsqrt }) |op| {
        try std.testing.expectError(error.NonFinite, op(-std.math.inf(f32)));
        try std.testing.expectError(error.NonFinite, op(std.math.nan(f32)));
    }
}

test "pairwise RoPE at absolute positions on both sides of the sliding boundary" {
    // Two unit pairs, with angles p and p / 100. No position modulo the window.
    const rope: Rope = .{ .n_rot = 4, .theta = 10_000, .layout = .pairwise };
    const positions = [_]usize{ 0, 1, 255, 256, 1000 };
    const expected = [_][4]f32{
        .{ 1, 0, 1, 0 },
        .{ 0.54030231, 0.84147098, 0.99995000, 0.00999983 },
        .{ -0.86230361, -0.50639163, -0.83005354, 0.55768372 },
        .{ -0.03979076, -0.99920803, -0.83558878, 0.54935544 },
        .{ 0.56237908, 0.82687954, -0.83907153, -0.54402111 },
    };
    for (positions, expected) |pos, reference| {
        var head = [_]f32{ 1, 0, 1, 0 };
        try rope.apply(&head, pos, null);
        try expectClose(&reference, &head, 1e-6);
    }
    var odd = [_]f32{ 0, 1, 0, -2 };
    try rope.apply(&odd, 1, null);
    try expectClose(&.{ -0.84147098, 0.54030231, 0.01999967, -1.9999 }, &odd, 1e-6);
}

test "rotate-half RoPE uses n_rot for pairing and frequencies and preserves the suffix" {
    const rope: Rope = .{ .n_rot = 4, .theta = 1e6, .layout = .rotate_half };
    var storage: [4]Rope.Phase = undefined;
    const table = try rope.precompute(255, &storage);
    const expected = [_][4]f32{
        .{ 0.50639163, 0.96766330, -0.86230361, 0.25224541 },
        .{ 0.99920803, 0.96741057, -0.03979076, 0.25321295 },
    };
    for (expected, 255..) |reference, pos| {
        var head = [_]f32{ 0, 1, 1, 0, 2, -9, 4, 7 };
        var direct = head;
        try rope.apply(&head, pos, table);
        try rope.apply(&direct, pos, null);
        try std.testing.expectEqualSlices(f32, &direct, &head);
        try expectClose(&reference, head[0..4], 1e-6);
        try std.testing.expectEqualSlices(f32, &.{ 2, -9, 4, 7 }, head[4..]);
    }
}

test "RoPE rejects torn or mismatched tables, invalid angles and nonfinite tails" {
    var rope: Rope = .{ .n_rot = 4, .theta = 10_000, .layout = .pairwise };
    var memory: [4]Rope.Phase = undefined;
    var head = [_]f32{ 1, 2, 3, 4, std.math.nan(f32) };
    try std.testing.expectError(error.Overflow, rope.precompute(std.math.maxInt(usize), &memory));
    try std.testing.expectError(error.InvalidShape, rope.precompute(0, memory[0..3]));
    const table = try rope.precompute(1, &memory);
    try std.testing.expectError(error.PositionUnavailable, rope.apply(head[0..4], 0, table));
    try std.testing.expectError(error.PositionUnavailable, rope.apply(head[0..4], 3, table));
    try std.testing.expectError(error.InvalidShape, rope.apply(head[0..3], 1, table));
    try std.testing.expectError(error.NonFinite, rope.apply(&head, 1, table));
    memory[0].cos = std.math.inf(f32);
    try std.testing.expectError(error.NonFinite, rope.apply(head[0..4], 1, table));
    rope.theta = 1e6;
    try std.testing.expectError(error.InvalidParameter, rope.apply(head[0..4], 1, table));
    rope.theta = 0;
    try std.testing.expectError(error.InvalidParameter, rope.apply(head[0..4], 1, null));
    rope.theta = std.math.nan(f32);
    try std.testing.expectError(error.NonFinite, rope.apply(head[0..4], 1, null));
    rope.theta = 10_000;
    rope.n_rot = 3;
    try std.testing.expectError(error.InvalidShape, rope.apply(head[0..4], 1, null));
}

test "causal kernel 3 uses per-channel oldest-to-current weights and a two-token history" {
    var history: [4]f32 = undefined;
    var conv = try ShortConv.init(2, 3, &.{ 1, 2, 3, -1, 0, 2 }, &history);
    const bx = [_]f32{ 2, -1, 3, 6, -4, 1, 8, 4 };
    var out: [8]f32 = undefined;
    try std.testing.expectEqualSlices(f32, &.{ 0, 0, 0, 0 }, conv.read());
    try conv.step(bx[0..2], out[0..2]);
    try std.testing.expectEqualSlices(f32, &.{ 0, 0, 2, -1 }, conv.read());
    try conv.block(bx[2..6], out[2..6]);
    try std.testing.expectEqualSlices(f32, &.{ 3, 6, -4, 1 }, conv.read());
    try conv.step(bx[6..], out[6..]);
    try std.testing.expectEqualSlices(f32, &.{ 6, -2, 13, 12, -4, 3, 19, 2 }, &out);
    try std.testing.expectEqualSlices(f32, &.{ -4, 1, 8, 4 }, conv.read());
}

test "kernel 7 prefill, uneven chunks, rollback and reset preserve the same causal prefix" {
    var history: [6]f32 = undefined;
    var conv = try ShortConv.init(1, 7, &.{ 1, -2, 3, -4, 5, -6, 7 }, &history);
    const input = [_]f32{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    var prefill: [10]f32 = undefined;
    try conv.block(&input, &prefill);
    try std.testing.expectEqualSlices(f32, &.{ 7, 8, 14, 16, 21, 24, 28, 32, 36, 40 }, &prefill);
    try std.testing.expectEqualSlices(f32, &.{ 5, 6, 7, 8, 9, 10 }, conv.read());
    conv.reset();
    var decoded: [10]f32 = undefined;
    try conv.block(input[0..3], decoded[0..3]);
    var checkpoint: [6]f32 = undefined;
    @memcpy(&checkpoint, conv.read());
    try std.testing.expectEqualSlices(f32, &.{ 0, 0, 0, 1, 2, 3 }, &checkpoint);
    try conv.block(&.{ -1, -2, -3, -4, -5, -6, -7 }, decoded[3..]);
    try conv.rollback(&checkpoint);
    try conv.block(input[3..9], decoded[3..9]);
    try conv.step(input[9..], decoded[9..]);
    try std.testing.expectEqualSlices(f32, &prefill, &decoded);
    try std.testing.expectEqualSlices(f32, &.{ 5, 6, 7, 8, 9, 10 }, conv.read());
}

test "shortconv GLU splits each token into b,c,x and caches b*x, not c*conv" {
    var history: [4]f32 = undefined;
    var conv = try ShortConv.init(2, 3, &.{ 1, 2, 3, -1, 0, 2 }, &history);
    const bcx = [_]f32{
        2,  -1, 3,   2,  1, 1,
        1,  3,  1,   -2, 3, 2,
        -2, 1,  -1,  1,  2, 1,
        4,  2,  0.5, 3,  2, 2,
    };
    var out: [8]f32 = undefined;
    try conv.glu(&bcx, &out);
    try std.testing.expectEqualSlices(f32, &.{ 18, -4, 13, -24, 4, 3, 9.5, 6 }, &out);
    conv.reset();
    var chunked: [8]f32 = undefined;
    try conv.glu(bcx[0..18], chunked[0..6]);
    try conv.glu(bcx[18..], chunked[6..]);
    try std.testing.expectEqualSlices(f32, &out, &chunked);
    try std.testing.expectEqualSlices(f32, &.{ -4, 1, 8, 4 }, conv.read());
}

test "shortconv malformed geometry and aliases fail before state mutation" {
    var history = [_]f32{ 9, 8 };
    var out = [_]f32{ 3, 4, 5 };
    try std.testing.expectError(error.Overflow, ShortConv.init(std.math.maxInt(usize), 7, &out, &history));
    try std.testing.expectError(error.InvalidShape, ShortConv.init(1, 2, &out, &history));
    try std.testing.expectError(error.InvalidShape, ShortConv.init(1, 3, &out, history[0..1]));
    try std.testing.expectError(error.AliasedOutput, ShortConv.init(1, 3, &out, out[1..]));
    try std.testing.expectError(error.NonFinite, ShortConv.init(1, 3, &.{ 1, std.math.nan(f32), 0 }, &history));
    try std.testing.expectEqualSlices(f32, &.{ 9, 8 }, &history);
    var conv = try ShortConv.init(1, 3, &.{ 1, 1, 2 }, &history);
    try conv.step(&.{3}, out[0..1]);
    try std.testing.expectError(error.InvalidShape, conv.step(&.{ 1, 2 }, out[0..2]));
    try std.testing.expectError(error.InvalidShape, conv.glu(&.{ 1, 2 }, out[0..1]));
    try std.testing.expectError(error.AliasedOutput, conv.block(&out, &out));
    try std.testing.expectError(error.AliasedOutput, conv.step(history[0..1], out[0..1]));
    try std.testing.expectError(error.AliasedOutput, conv.rollback(conv.read()));
    try std.testing.expectError(error.InvalidShape, conv.rollback(&.{1}));
    try std.testing.expectEqualSlices(f32, &.{ 0, 3 }, conv.read());
}

test "nonfinite samples, products, gates and checkpoints never commit a partial block" {
    var history: [2]f32 = undefined;
    var conv = try ShortConv.init(1, 3, &.{ 1, 1, 2 }, &history);
    var out: [3]f32 = undefined;
    try conv.block(&.{ 1, 2 }, out[0..2]);
    const max = std.math.floatMax(f32);
    try std.testing.expectError(error.NonFinite, conv.block(&.{ 3, 4, std.math.nan(f32) }, &out));
    try std.testing.expectError(error.NonFinite, conv.step(&.{max}, out[0..1]));
    try std.testing.expectError(error.NonFinite, conv.glu(&.{ max, 0, 2 }, out[0..1]));
    try std.testing.expectError(error.NonFinite, conv.glu(&.{ 1, max, 1 }, out[0..1]));
    try std.testing.expectError(error.NonFinite, conv.rollback(&.{ 0, std.math.inf(f32) }));
    try std.testing.expectEqualSlices(f32, &.{ 1, 2 }, conv.read());
    try conv.step(&.{3}, out[0..1]);
    try std.testing.expectEqual(9.0, out[0]);
}

test "GQA repeats each KV head in adjacent groups for text and depth dimensions" {
    inline for (.{ 16, 32 }) |heads| {
        const kv = heads / 4;
        var keys: [kv]f32 = undefined;
        var values: [kv]f32 = undefined;
        var cache = try KVCache.init(kv, 1, &keys, &values);
        const key: [kv]f32 = @splat(1);
        var value: [kv]f32 = undefined;
        for (&value, 0..) |*v, i| v.* = @floatFromInt(i + 1);
        try std.testing.expectEqual(0, try cache.append(&key, &value));
        var scores: [1]f32 = undefined;
        const queries: [heads]f32 = @splat(0);
        var out: [heads]f32 = undefined;
        try cache.attention(&queries, 0, 1, null, &scores, &out);
        for (out, 0..) |v, i| {
            try std.testing.expectEqual(i / 4, try kvHead(i, heads, kv));
            try std.testing.expectEqual(value[i / 4], v);
        }
    }
    try std.testing.expectError(error.InvalidShape, kvHead(16, 16, 4));
    try std.testing.expectError(error.InvalidShape, kvHead(0, 15, 4));
    try std.testing.expectError(error.InvalidShape, kvHead(0, 16, 0));
}

test "causal masks include self and precisely window-1 predecessors at any position" {
    for ([_]usize{ 256, 32, 30 }) |width| {
        try std.testing.expect(try causalAllowed(0, 0, width));
        try std.testing.expect(try causalAllowed(width - 1, 0, width));
        try std.testing.expect(!try causalAllowed(width, 0, width));
        try std.testing.expect(try causalAllowed(width, 1, width));
        try std.testing.expect(!try causalAllowed(width, width + 1, width));
        const max = std.math.maxInt(usize);
        try std.testing.expect(try causalAllowed(max, max - width + 1, width));
        try std.testing.expect(!try causalAllowed(max, max - width, width));
    }
    try std.testing.expect(try causalAllowed(1000, 0, null));
    try std.testing.expect(!try causalAllowed(1, 2, null));
    try std.testing.expectError(error.InvalidParameter, causalAllowed(0, 0, 0));
}

test "scaled dot and causal GQA use chronological values, ignore future rows and repeat exactly" {
    try std.testing.expectEqual(-1.5, try scaledDot(&.{ 1, -2 }, &.{ 3, 3 }, 0.5));
    var keys: [12]f32 = undefined;
    var values: [12]f32 = undefined;
    var cache = try KVCache.init(2, 2, &keys, &values);
    _ = try cache.append(&.{ 0, 0, 0, 0 }, &.{ 1, 10, 9, -1 });
    _ = try cache.append(&.{ 2, 0, 0, 2 }, &.{ 3, 20, 2, 4 });
    _ = try cache.append(&.{ 800, 800, 800, 800 }, &.{ -50, -50, -50, -50 });
    const query = [_]f32{ 1, 0, 0, 1, 0, 1, 1, 0 };
    var scores: [2]f32 = undefined;
    var result: [8]f32 = undefined;
    try cache.attention(&query, 1, 0.5, null, &scores, &result);
    try expectClose(&.{ 2.4621172, 17.310586, 2, 15, 3.88259, 2.655293, 5.5, 1.5 }, &result, 2e-6);
    var again: [8]f32 = undefined;
    try cache.attention(&query, 1, 0.5, null, &scores, &again);
    try std.testing.expectEqualSlices(f32, &result, &again);
    try cache.attention(&query, 1, 0.5, 1, scores[0..1], &again);
    try std.testing.expectEqualSlices(f32, &.{ 3, 20, 3, 20, 2, 4, 2, 4 }, &again);
}

test "wrapped KV windows never substitute a stale slot or silently shorten attention" {
    inline for (.{ 256, 32, 30 }) |width| {
        var keys: [width]f32 = undefined;
        var values: [width]f32 = undefined;
        var scores: [width]f32 = undefined;
        var cache = try KVCache.init(1, 1, &keys, &values);
        for (0..2 * width + 1) |i| {
            const v: f32 = @floatFromInt(i);
            try std.testing.expectEqual(i, try cache.append(&.{-v}, &.{v}));
        }
        const range = try cache.window(2 * width, width);
        try std.testing.expectEqual(width + 1, range.first);
        try std.testing.expectEqual(2 * width + 1, range.end);
        const oldest = try cache.read(width + 1, 0);
        try std.testing.expectEqual(-@as(f32, width + 1), oldest.key[0]);
        try std.testing.expectEqual(@as(f32, width + 1), oldest.value[0]);
        try std.testing.expectError(error.PositionUnavailable, cache.read(width, 0));
        try std.testing.expectError(error.PositionUnavailable, cache.read(2 * width + 1, 0));
        try std.testing.expectError(error.PositionUnavailable, cache.window(2 * width, null));
        try std.testing.expectError(error.PositionUnavailable, cache.window(2 * width, width + 1));
        var out: [1]f32 = undefined;
        try cache.attention(&.{0}, 2 * width, 1, width, &scores, &out);
        const expected_mean = @as(f32, 3 * width + 1) / 2.0;
        try std.testing.expectApproxEqAbs(expected_mean, out[0], 2e-4);
        cache.reset();
        try std.testing.expectError(error.PositionUnavailable, cache.read(0, 0));
        try std.testing.expectEqual(0, try cache.append(&.{0}, &.{7}));
        try cache.attention(&.{1}, 0, 1, null, &scores, &out);
        try std.testing.expectEqual(7.0, out[0]);
    }
}

test "KV and GQA reject missing history, malformed heads, aliases and nonfinite operands" {
    var keys: [4]f32 = undefined;
    var values: [4]f32 = undefined;
    var out: [2]f32 = undefined;
    var scores: [2]f32 = undefined;
    try std.testing.expectError(error.Overflow, KVCache.init(std.math.maxInt(usize), 2, &keys, &values));
    try std.testing.expectError(error.InvalidShape, KVCache.init(1, 3, &keys, &values));
    try std.testing.expectError(error.AliasedOutput, KVCache.init(1, 2, &keys, &keys));
    var cache = try KVCache.init(1, 2, &keys, &values);
    const query = [_]f32{ 1, 2 };
    try std.testing.expectError(error.PositionUnavailable, cache.attention(&query, 0, 1, null, &scores, &out));
    try std.testing.expectError(error.InvalidShape, cache.append(&query, &.{2}));
    try std.testing.expectError(error.AliasedOutput, cache.append(values[0..2], &query));
    try std.testing.expectError(error.NonFinite, cache.append(&query, &.{ 3, std.math.nan(f32) }));
    try std.testing.expectEqual(0, try cache.append(&query, &query));
    _ = try cache.append(&query, &query);
    try std.testing.expectError(error.NonFinite, cache.append(&.{ std.math.inf(f32), 2 }, &query));
    try std.testing.expectEqualSlices(f32, &query, (try cache.read(0, 0)).key);
    try std.testing.expectError(error.InvalidShape, cache.read(0, 1));
    try std.testing.expectError(error.InvalidShape, cache.attention(&query, 1, 1, null, scores[0..1], &out));
    try std.testing.expectError(error.AliasedOutput, cache.attention(&query, 1, 1, null, &out, &out));
    try std.testing.expectError(error.AliasedOutput, cache.attention(&query, 1, 1, null, keys[0..2], &out));
    try std.testing.expectError(error.AliasedOutput, cache.attention(&query, 1, 1, null, &scores, values[2..]));
    try std.testing.expectError(error.NonFinite, cache.attention(&query, 1, std.math.inf(f32), null, &scores, &out));
    try std.testing.expectError(error.InvalidShape, scaledDot(&query, &.{1}, 0.5));
    try std.testing.expectError(error.NonFinite, scaledDot(&.{std.math.floatMax(f32)}, &.{2}, 1));
    cache.next_position = std.math.maxInt(usize);
    try std.testing.expectError(error.Overflow, cache.append(&query, &query));
}

test "32K attention groups match scalar and fallback reductions across full and sliding windows" {
    @setFloatMode(.strict);
    const capacity = 32768;
    const dim = 8;
    const heads = 4;
    const kv_heads = 1;
    const stride = kv_heads * dim;
    const total = heads * dim;
    const allocator = std.testing.allocator;
    const keys = try allocator.alloc(f32, capacity * stride);
    defer allocator.free(keys);
    const values = try allocator.alloc(f32, keys.len);
    defer allocator.free(values);
    for (0..capacity) |t| {
        for (0..stride) |i| {
            keys[t * stride + i] = @as(f32, @floatFromInt((t * 7 + i * 13) % 29)) / 17 - 1;
            values[t * stride + i] = @as(f32, @floatFromInt((t * 11 + i * 5) % 31)) / 19 - 1;
        }
    }
    var cache = try KVCache.init(kv_heads, dim, keys, values);
    cache.next_position = capacity;
    const query = try allocator.alloc(f32, total);
    defer allocator.free(query);
    for (query, 0..) |*q, i| q.* = @as(f32, @floatFromInt((i * 23) % 19)) / 13 - 1;
    const grouped = try allocator.alloc(f32, capacity * heads);
    defer allocator.free(grouped);
    const single = try allocator.alloc(f32, capacity);
    defer allocator.free(single);
    const reference_scores = try allocator.alloc(f32, capacity);
    defer allocator.free(reference_scores);
    const expected = try allocator.alloc(f32, total);
    defer allocator.free(expected);
    const actual = try allocator.alloc(f32, total);
    defer allocator.free(actual);
    const fallback = try allocator.alloc(f32, total);
    defer allocator.free(fallback);
    const scale: f32 = 0.25;
    const position = capacity - 1;
    for ([_]?usize{ null, capacity, 257, 256 }) |width| {
        @memset(grouped, std.math.nan(f32));
        @memset(single, std.math.nan(f32));
        const first = if (width) |w| position -| (w - 1) else 0;
        const count = position - first + 1;
        for (0..heads) |h| {
            const q = query[h * dim ..][0..dim];
            for (first..position + 1) |t| {
                const entry = try cache.read(t, 0);
                reference_scores[t - first] = try scaledDot(q, entry.key, scale);
            }
            try softmax(reference_scores[0..count], reference_scores[0..count], null);
            @memset(expected[h * dim ..][0..dim], 0);
            for (first..position + 1) |t| {
                const p = reference_scores[t - first];
                const entry = try cache.read(t, 0);
                for (0..dim) |d| expected[h * dim + d] += p * entry.value[d];
            }
        }
        try cache.attention(query, position, scale, width, grouped, actual);
        try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(actual));
        try cache.attention(query, position, scale, width, single[0..count], fallback);
        try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(fallback));
    }
    const alias_out = grouped[capacity..][0..total];
    try std.testing.expectError(error.AliasedOutput, cache.attention(query, position, scale, null, grouped, alias_out));
    const alias_query = grouped[capacity..][0..total];
    try std.testing.expectError(error.AliasedOutput, cache.attention(alias_query, position, scale, null, grouped, actual));

    const wrapped_extra: usize = 8;
    var extra_keys: [wrapped_extra][stride]f32 = undefined;
    var extra_values: [wrapped_extra][stride]f32 = undefined;
    for (0..wrapped_extra) |e| {
        for (0..stride) |i| {
            extra_keys[e][i] = @as(f32, @floatFromInt((e * 17 + i * 3) % 23)) / 19 - 1;
            extra_values[e][i] = @as(f32, @floatFromInt((e * 13 + i * 7) % 29)) / 17 - 1;
        }
        try std.testing.expectEqual(capacity + e, try cache.append(&extra_keys[e], &extra_values[e]));
    }
    const wrapped_position = capacity + wrapped_extra - 1;
    const wrapped_width: usize = 256;
    const wrapped_first = wrapped_position - (wrapped_width - 1);
    const wrapped_split = @min(wrapped_width, capacity - wrapped_first);
    const wrapped_positions = wrapped_width - wrapped_split;
    try std.testing.expectEqual(wrapped_extra, wrapped_positions);
    for (0..heads) |h| {
        const q = query[h * dim ..][0..dim];
        for (wrapped_first..wrapped_position + 1) |t| {
            const entry = try cache.read(t, 0);
            reference_scores[t - wrapped_first] = try scaledDot(q, entry.key, scale);
        }
        try softmax(reference_scores[0..wrapped_width], reference_scores[0..wrapped_width], null);
        @memset(expected[h * dim ..][0..dim], 0);
        for (wrapped_first..wrapped_position + 1) |t| {
            const p = reference_scores[t - wrapped_first];
            const entry = try cache.read(t, 0);
            for (0..dim) |d| expected[h * dim + d] += p * entry.value[d];
        }
    }
    try cache.attention(query, wrapped_position, scale, wrapped_width, grouped, actual);
    try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(actual));
    try cache.attention(query, wrapped_position, scale, wrapped_width, single[0..wrapped_width], fallback);
    try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(fallback));

    cache.reset();
    try std.testing.expectEqual(@as(usize, 0), cache.next_position);
    try std.testing.expectError(error.PositionUnavailable, cache.read(0, 0));
    try std.testing.expectEqual(@as(usize, 0), try cache.append(&extra_keys[0], &extra_values[0]));
    try cache.attention(query, 0, scale, null, grouped, actual);
    for (0..heads) |h| {
        try std.testing.expectEqualSlices(f32, &extra_values[0], actual[h * dim ..][0..dim]);
    }
}
