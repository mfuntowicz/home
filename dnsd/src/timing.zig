//! Single-owner latency samples. Only summaries leave the service; no query
//! data, absolute timestamps or per-request allocations are retained.
const std = @import("std");

pub const Summary = struct {
    count: u64 = 0,
    min_ns: u64 = 0,
    p50_ns: u64 = 0,
    p95_ns: u64 = 0,
    p99_ns: u64 = 0,
    max_ns: u64 = 0,
};

/// Exact for 0..63 ns, then 32 equal-width buckets per power of two.
/// Keep the leading one and five more bits; each discarded bit doubles
/// the bucket width. The last bucket ends at maxInt(u64).
pub const Histogram = struct {
    const bits = 5;
    const bucket_count = (65 - bits) << bits;

    buckets: [bucket_count]u64 = @splat(0),
    count: u64 = 0,
    min_ns: u64 = std.math.maxInt(u64),
    max_ns: u64 = 0,

    pub fn record(self: *Histogram, ns: u64) void {
        // Freeze the whole histogram together so count always equals the sum.
        if (self.count == std.math.maxInt(u64)) return;
        const shift: u6 = @intCast((63 - bits) -| @clz(ns));
        const index = (@as(usize, shift) << bits) + @as(usize, @intCast(ns >> shift));
        self.buckets[index] += 1;
        self.count += 1;
        self.min_ns = @min(self.min_ns, ns);
        self.max_ns = @max(self.max_ns, ns);
    }

    /// Nearest rank (ceil(count * percent / 100)), reporting the bucket's
    /// inclusive upper edge capped at the exact maximum. Error is < 1/32.
    fn percentile(self: *const Histogram, comptime percent: u8) u64 {
        var rank: u64 = @intCast((@as(u128, self.count) * percent + 99) / 100);
        for (self.buckets, 0..) |frequency, index| {
            if (rank <= frequency) {
                const shift: u6 = @intCast((index >> bits) -| 1);
                const leading: u64 = @intCast(index - (@as(usize, shift) << bits));
                const mask = (@as(u64, 1) << shift) - 1;
                return @min((leading << shift) | mask, self.max_ns);
            }
            rank -= frequency;
        }
        unreachable;
    }

    pub fn summary(self: *const Histogram) Summary {
        if (self.count == 0) return .{};
        return .{
            .count = self.count,
            .min_ns = self.min_ns,
            .p50_ns = self.percentile(50),
            .p95_ns = self.percentile(95),
            .p99_ns = self.percentile(99),
            .max_ns = self.max_ns,
        };
    }
};

pub const Recorder = struct {
    decode: Histogram = .{},
    policy: Histogram = .{},
    cache_lookup: Histogram = .{},
    render_encode: Histogram = .{},
    sink: Histogram = .{},
    total: Histogram = .{},
    cached_total: Histogram = .{},
    output_drops: u64 = 0,
    pending_udp_replies: usize = 0,
    cached_at_or_above_100us: u64 = 0,

    pub fn recordCached(self: *Recorder, ns: u64) void {
        // A histogram bucket straddles the strict cache-hit target.
        if (self.cached_total.count == std.math.maxInt(u64)) return;
        if (ns >= 100 * std.time.ns_per_us) self.cached_at_or_above_100us += 1;
        self.cached_total.record(ns);
    }

    pub fn writeJson(self: *const Recorder, writer: *std.Io.Writer) !void {
        try std.json.Stringify.value(.{
            .schema_version = 1,
            .clock = "monotonic_ns",
            .stages = .{
                .decode = self.decode.summary(),
                .policy = self.policy.summary(),
                .cache_lookup = self.cache_lookup.summary(),
                .render_encode = self.render_encode.summary(),
                .sink = self.sink.summary(),
                .total = self.total.summary(),
            },
            .cached_total = self.cached_total.summary(),
            .output_drops = self.output_drops,
            .pending_udp_replies = self.pending_udp_replies,
            .cached_at_or_above_100us = self.cached_at_or_above_100us,
        }, .{}, writer);
        try writer.writeByte('\n');
    }
};
