//! Mini uses independent MT19937-64 streams for acoustic noise and event races.
const std = @import("std");
const testing = std.testing;
const Draws = @This();

test "Mini MT19937-64 matches the standard default seed across state wraps" {
    var stream = Mt.init(5489);
    try testing.expectEqual(14514284786278117030, stream.next());
    for (1..9_999) |_| _ = stream.next();
    try testing.expectEqual(9981545732273789042, stream.next());
}

test "Mini acoustic noise uses the two polar coordinates in order, even around skipped steps" {
    var full = Draws.init(42);
    var skipped = Draws.init(42);
    var a: [96]f32 = undefined;
    var b: [96]f32 = undefined;
    full.normal(&a, 1);
    try testing.expectApproxEqAbs(1.2938204, a[0], 2e-6);
    try testing.expectApproxEqAbs(0.7049883, a[1], 2e-6);
    skipped.skipEvents(101);
    skipped.normal(null, 1);
    for (0..6) |_| {
        full.normal(&a, 1);
        skipped.normal(null, 1);
    }
    full.normal(&a, 1);
    skipped.normal(&b, 0.5);
    for (a, b) |x, y| try testing.expectEqual(x * 0.5, y);
}

test "Mini event race consumes masked draws, applies temperature and ignores masked peaks" {
    // The first three event uniforms for this seed are 0.755156, 0.639031,
    // 0.752145. Skipping the first would reverse the last two's ranking.
    const seed = 0x9e3779b97f4a7c15 ^ 42;
    const allowed = [_]bool{ false, true, true };
    var a = Draws.init(seed);
    var b = Draws.init(seed);
    var scores = [_]f32{ 2000, 0, 0.5 };
    var hotter = scores;
    try testing.expectEqual(2, try a.choose(&scores, &allowed, 1));
    try testing.expectEqual(1, try b.choose(&hotter, &allowed, 2));
    try testing.expectApproxEqAbs(0.13627268, b.events.unit(), 1e-6);
    scores[1] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, a.choose(&scores, &allowed, 1));
}

noise: Mt,
events: Mt,

pub fn init(seed: u64) Draws {
    return .{ .noise = Mt.init(seed), .events = Mt.init(seed ^ 0x9e3779b97f4a7c15) };
}

/// Every grammar step consumes 48 accepted polar pairs, including forced
/// events and precomputed pauses. Only actual flow steps need the transform.
pub fn normal(self: *Draws, dest: ?*[96]f32, scale: f32) void {
    var i: usize = 0;
    while (i < 96) {
        const x = 2 * self.noise.unit() - 1;
        const y = 2 * self.noise.unit() - 1;
        const radius = x * x + y * y;
        if (radius == 0 or radius > 1) continue;
        if (dest) |out| {
            const factor = @sqrt(-2 * @log(radius) / radius);
            out[i] = x * factor * scale;
            out[i + 1] = y * factor * scale;
        }
        i += 2;
    }
}

// Rounding to f32 can make 1 - u exactly one. Such draws give zero
// exponential waiting time and must be redrawn even for masked classes.
fn survival(self: *Draws) f32 {
    while (true) {
        const tail = 1 - self.events.unit();
        if (tail < 1) return tail;
    }
}

pub fn skipEvents(self: *Draws, n: usize) void {
    for (0..n) |_| _ = self.survival();
}

/// In-place masked softmax, then an exponential race. Temperature and
/// normalization are both applied in f32, including for the reference gap.
pub fn choose(self: *Draws, logits: []f32, allowed: []const bool, temperature: f32) !usize {
    var peak = -std.math.inf(f32);
    for (logits, allowed) |*score, ok| {
        if (!ok) continue;
        score.* /= temperature;
        if (!std.math.isFinite(score.*)) return error.NonFinite;
        peak = @max(peak, score.*);
    }
    var sum: f32 = 0;
    for (logits, allowed) |*score, ok| {
        if (!ok) continue;
        score.* = @exp(score.* - peak);
        sum += score.*;
    }
    std.debug.assert(sum > 0);
    const inv = 1 / sum;
    var best: f32 = -1;
    var winner: usize = undefined;
    for (logits, allowed, 0..) |weight, ok, i| {
        const tail = self.survival();
        if (!ok) continue;
        const rate = (weight * inv) / -@log(tail);
        if (rate > best) {
            best = rate;
            winner = i;
        }
    }
    return winner;
}

// MT19937-64, advancing one word of the circular recurrence at a time.
// The uniform conversion deliberately rounds the entire integer to f32.
const Mt = struct {
    const n = 312;
    words: [n]u64,
    cursor: usize = 0,

    fn init(seed: u64) Mt {
        var mt: Mt = .{ .words = undefined };
        mt.words[0] = seed;
        for (1..n) |i| {
            const prev = mt.words[i - 1];
            mt.words[i] = (prev ^ (prev >> 62)) *% 6364136223846793005 +% i;
        }
        return mt;
    }

    fn next(self: *Mt) u64 {
        const i = self.cursor;
        const j = (i + 1) % n;
        const low: u64 = 0x7fffffff;
        const pair = (self.words[i] & ~low) | (self.words[j] & low);
        const twist: u64 = if (pair & 1 == 0) 0 else 0xb5026f5aa96619e9;
        var word = self.words[(i + n / 2) % n] ^ (pair >> 1) ^ twist;
        self.words[i] = word;
        self.cursor = j;
        word ^= (word >> 29) & 0x5555555555555555;
        word ^= (word << 17) & 0x71d67fffeda60000;
        word ^= (word << 37) & 0xfff7eee000000000;
        return word ^ (word >> 43);
    }

    fn unit(self: *Mt) f32 {
        return @as(f32, @floatFromInt(self.next())) / 0x1.0p64;
    }
};
