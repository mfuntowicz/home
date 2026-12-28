//! Native text epilogues consume the mapped FP16 reply and prepare the next
//! input directly. Reductions, residuals and recurrent state stay in FP32.
const std = @import("std");
const ops = @import("../ops.zig");
const workers = @import("../threadpool.zig");
const spec = @import("../lfm3_omni_config.zig").Text;
const arm = @import("builtin").cpu.arch == .aarch64;
const width = spec.width;
const dim = spec.head_dim;
const pairs = spec.pairs;
const taps = spec.taps;
const past = taps - 1;
const F4 = @Vector(4, f32);
const F8 = @Vector(8, f32);
const H8 = @Vector(8, f16);
const U4 = @Vector(4, u32);
const Error = workers.RunError || ops.Error;

pub const Context = struct {
    pool: ?*workers.Pool = null,
    cancel: ?*const workers.CancelToken = null,

    // Workers never touch the profiler or publish recurrent state. Join even
    // after a failed tile; the owner discards all partial panel writes.
    fn run(ctx: Context, job: anytype, rows: usize, cold_min: usize, total: usize, grain: usize) Error!void {
        const Task = struct {
            data: @TypeOf(job),
            invalid: std.atomic.Value(bool) = .init(false),
            per_range: usize = undefined,
            extra: usize = undefined,

            fn range(raw: *anyopaque, id: usize, begin: usize, end: usize) void {
                const task: *@This() = @ptrCast(@alignCast(raw));
                const first = begin * task.per_range + @min(begin, task.extra);
                const limit = end * task.per_range + @min(end, task.extra);
                work(raw, id, first, limit);
            }

            fn work(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
                const task: *@This() = @ptrCast(@alignCast(raw));
                if (task.invalid.load(.monotonic)) return;
                task.data.tile(begin, end) catch task.invalid.store(true, .monotonic);
            }
        };
        var task = Task{ .data = job };
        // Keep decode and tiny tails serial. Only pools with a CPU per
        // participant can stay runnable across the intervening DSP request.
        if (ctx.pool != null and rows >= 4 and ctx.pool.?.supportsHotJobs()) {
            // Cover the FFN gap even on a short panel. Bound the estimate
            // at 512 rows regardless of the total prompt length.
            const n: u32 = @intCast(@min(rows, 512));
            const us = @max(1600, 500 + 24 * n);
            const linger = us * std.time.ns_per_us;
            const threads: usize = ctx.pool.?.spawned + 1;
            // A GLU tile must stay one stripe even when rows == stripe count.
            // For short row jobs reserve one contiguous range per participant,
            // spreading leftover rows instead of leaving a whole worker idle.
            const balanced = grain > 1 and total == rows and rows <= 8 * threads;
            if (balanced and rows < 32 and rows % threads != 0) {
                task.per_range = rows / threads;
                task.extra = rows % threads;
                try ctx.pool.?.runHot(@min(rows, threads), 1, &task, Task.range, ctx.cancel, linger);
            } else {
                const hot_grain = if (balanced and rows % threads == 0) rows / threads else grain;
                try ctx.pool.?.runHot(total, hot_grain, &task, Task.work, ctx.cancel, linger);
            }
        } else if (ctx.pool != null and rows >= cold_min) {
            try ctx.pool.?.run(total, grain, &task, Task.work, ctx.cancel);
        } else {
            try workers.runSerial(total, grain, &task, Task.work, ctx.cancel);
        }
        if (task.invalid.load(.monotonic)) return error.NonFinite;
    }
};

// Mixed-width buffers need byte-granularity checks. Each caller has already
// established nonempty shapes before passing its active spans here.
fn disjoint(a: anytype, b: anytype) error{AliasedOutput}!void {
    const left = std.mem.sliceAsBytes(a);
    const right = std.mem.sliceAsBytes(b);
    const x = @intFromPtr(left.ptr);
    const y = @intFromPtr(right.ptr);
    const overlap = if (x <= y) y - x < left.len else x - y < right.len;
    if (overlap) return error.AliasedOutput;
}

inline fn load(row: []const f32, i: usize) F4 {
    return row[i..][0..4].*;
}

inline fn widen(row: []const f16, i: usize) F8 {
    const x: H8 = row[i..][0..8].*;
    return @floatCast(x);
}

// HMX saturation is a finite FP16 value. Observe the original signed-magnitude
// bits on the first load, before any normalization or zero gate can hide it.
const ReplyPeak = struct {
    const Bits = @Vector(8, u16);
    bits: [2]Bits = @splat(@splat(0)),

    inline fn read(self: *ReplyPeak, comptime lane: usize, row: []const f16, i: usize) F8 {
        return self.convert(lane, row[i..][0..8].*);
    }

    inline fn convert(self: *ReplyPeak, comptime lane: usize, x: H8) F8 {
        const raw: Bits = @bitCast(x);
        // Drop the sign in a single non-destructive NEON shift. Keep the
        // extra low zero through the integer maximum, including for sNaNs.
        self.bits[lane] = @max(self.bits[lane], raw << @splat(1));
        return @floatCast(x);
    }

    inline fn scan(self: *ReplyPeak, row: []const f16) void {
        std.debug.assert(row.len % 32 == 0);
        var i: usize = 0;
        while (i < row.len) : (i += 32) {
            inline for (0..4) |j| _ = self.read(j % 2, row, i + 8 * j);
        }
    }

    inline fn check(self: ReplyPeak) error{NonFinite}!void {
        if (@reduce(.Max, @max(self.bits[0], self.bits[1])) >= 0x7bff << 1) return error.NonFinite;
    }
};

// A non-finite intermediate propagates through the strict multiplies and
// adds. Compare unsigned magnitudes so even NaNs survive the maximum.
const Peak = struct {
    // Break the loop-carried maximum into four independent NEON chains.
    bits: [4]U4 = @splat(@splat(0)),

    inline fn observe(self: *Peak, comptime lane: usize, x: F4) void {
        self.bits[lane] = @max(self.bits[lane], @as(U4, @bitCast(@abs(x))));
    }

    inline fn store(self: *Peak, comptime lane: usize, row: []f16, i: usize, x: F8) void {
        observePair(self, lane, x);
        row[i..][0..8].* = @as(H8, @floatCast(x));
    }

    inline fn within(self: Peak, comptime limit: f32) bool {
        const peak = @max(@max(self.bits[0], self.bits[1]), @max(self.bits[2], self.bits[3]));
        return @reduce(.Max, peak) <= @as(u32, @bitCast(limit));
    }

    inline fn check(self: Peak, comptime T: type) error{NonFinite}!void {
        if (!self.within(std.math.floatMax(T))) return error.NonFinite;
    }
};

// Check shared parameters once per panel. This is only a sufficient bound;
// outliers, including NaNs, take the ordinary per-result checks instead.
fn bounded(comptime len: usize, row: *const [len]f32, comptime limit: f32) bool {
    comptime std.debug.assert(len % 16 == 0);
    var peak: Peak = .{};
    var i: usize = 0;
    while (i < len) : (i += 16) {
        inline for (0..4) |j| peak.observe(j, load(row, i + 4 * j));
    }
    return peak.within(limit);
}

inline fn pairSums(a: F4, b: F4) F4 {
    if (arm) {
        return asm ("faddp %[pairs].4s, %[a].4s, %[b].4s"
            : [pairs] "=w" (-> F4),
            : [a] "w" (a),
              [b] "w" (b),
        );
    }
    return @shuffle(f32, a, b, @Vector(4, i32){ 0, 2, -1, -3 }) +
        @shuffle(f32, a, b, @Vector(4, i32){ 1, 3, -2, -4 });
}

const Squares = struct {
    sums: [4]F4 = @splat(@splat(0)),

    inline fn observe(self: *Squares, comptime lane: usize, x: F4) void {
        self.sums[lane] = @mulAdd(F4, x, x, self.sums[lane]);
    }

    inline fn lanes(self: Squares) F4 {
        const s = self.sums;
        return (s[0] + s[1]) + (s[2] + s[3]);
    }

    inline fn scale(self: Squares, comptime len: usize) error{NonFinite}!f32 {
        const v = self.lanes();
        const sum = if (arm) blk: {
            const p = pairSums(v, v);
            break :blk pairSums(p, p)[0];
        } else (v[0] + v[1]) + (v[2] + v[3]);
        if (!std.math.isFinite(sum)) return error.NonFinite;
        return 1.0 / @sqrt(sum / @as(f32, @floatFromInt(len)) + spec.norm_eps);
    }
};

// Load/store a full 128-bit half vector, keeping the original four
// independent FP32 reduction chains and their exact accumulation order.
inline fn observePair(acc: anytype, comptime j: usize, y: F8) void {
    const pair: [2]F4 = @bitCast(y);
    acc.observe(2 * j, pair[0]);
    acc.observe(2 * j + 1, pair[1]);
}

inline fn squares(comptime len: usize, row: *const [len]f32) Squares {
    var acc: Squares = .{};
    var i: usize = 0;
    while (i < len) : (i += 16) {
        inline for (0..4) |j| acc.observe(j, load(row, i + 4 * j));
    }
    return acc;
}

const ReplyRow = struct {
    b: *const [width]f16,
    h: *[width]f32,

    inline fn reduce(row: ReplyRow, raw: *ReplyPeak, acc: *Squares, i: usize) void {
        if (arm) @prefetch(&row.h[i], .{ .rw = .write });
        inline for (0..2) |j| observePair(acc, j, raw.read(j, row.b, i + 8 * j));
    }

    fn scale(row: ReplyRow) error{NonFinite}!f32 {
        var raw: ReplyPeak = .{};
        var acc: Squares = .{};
        var i: usize = 0;
        while (i < width) : (i += 16) row.reduce(&raw, &acc, i);
        try raw.check();
        return acc.scale(width);
    }
};

// Share each gamma load across two rows. Widen replies directly in the
// residual pass; only the candidate FP32 residuals need scratch space.
// A failed pair leaves both destinations untouched so the ordinary row
// path can finish any valid prefix before reporting the error.
const RowPair = struct {
    const size = 2 * width;
    const Scratch = [size]f32;

    inline fn reduce(b: *const [size]f16, h: *[size]f32) error{NonFinite}![2]f32 {
        var sums: [2]Squares = .{ .{}, .{} };
        var raw: ReplyPeak = .{};
        var i: usize = 0;
        while (i < width) : (i += 16) {
            inline for (0..2) |r| {
                const row = ReplyRow{ .b = b[r * width ..][0..width], .h = h[r * width ..][0..width] };
                row.reduce(&raw, &sums[r], i);
            }
        }
        try raw.check();
        return .{ try sums[0].scale(width), try sums[1].scale(width) };
    }

    inline fn update(noalias scratch: *Scratch, h: *const [size]f32, b: *const [size]f16, post: *const [width]f32, factors: [2]f32, ahead: ?*const [size]f16) error{NonFinite}![2]f32 {
        @setFloatMode(.strict);
        var sums: [2]Squares = .{ .{}, .{} };
        var i: usize = 0;
        while (i < width) : (i += 16) {
            // Pull in the following two reply pages, not the output pages
            // that will only receive full lines of contiguous stores.
            if (ahead) |future| @prefetch(&future[2 * i], .{ .locality = 2 });
            inline for (0..2) |j| {
                const q = i + j * 8;
                const w: F8 = post[q..][0..8].*;
                inline for (0..2) |r| {
                    const p = r * width + q;
                    const x: F8 = h[p..][0..8].*;
                    const v = widen(b, p);
                    // Keep the weighted intermediate separately rounded:
                    // fusing the addition could hide a product overflow.
                    const y = x + (v * @as(F8, @splat(factors[r]))) * w;
                    scratch[p..][0..8].* = y;
                    observePair(&sums[r], j, y);
                }
            }
        }
        return .{ try sums[0].scale(width), try sums[1].scale(width) };
    }

    inline fn commit(noalias h: *[size]f32, noalias out: *[size]f16, scratch: *const Scratch, next: *const [width]f32, factors: [2]f32) void {
        @setFloatMode(.strict);
        var i: usize = 0;
        while (i < width) : (i += 32) {
            var halves: [2][4]H8 = undefined;
            inline for (0..4) |j| {
                const q = i + j * 8;
                const w: F8 = next[q..][0..8].*;
                inline for (0..2) |r| {
                    const p = r * width + q;
                    const x: F8 = scratch[p..][0..8].*;
                    h[p..][0..8].* = x;
                    halves[r][j] = @floatCast((x * @as(F8, @splat(factors[r]))) * w);
                }
            }
            inline for (0..2) |r| {
                inline for (0..4) |j| out[r * width + i + 8 * j ..][0..8].* = halves[r][j];
            }
        }
    }

    fn run(noalias h: []f32, b: []const f16, noalias out: []f16, post: *const [width]f32, next: *const [width]f32) usize {
        var scratch: Scratch align(64) = undefined;
        var p: usize = 0;
        while (b.len - p >= size) : (p += size) {
            const hidden = h[p..][0..size];
            const reply = b[p..][0..size];
            const ahead = if (b.len - p >= 2 * size) b[p + size ..][0..size] else null;
            const factors = reduce(reply, hidden) catch break;
            const scales = update(&scratch, hidden, reply, post, factors, ahead) catch break;
            commit(hidden, out[p..][0..size], &scratch, next, scales);
        }
        return p / width;
    }
};

const Norm = struct {
    hidden: []f32,
    reply: ?[]const f16,
    output: ?[]f16,
    post: ?*const [width]f32,
    next: ?*const [width]f32,
    bounded_next: bool,

    fn replyRow(self: *const Norm, t: usize) ReplyRow {
        return .{ .b = self.reply.?[t * width ..][0..width], .h = self.hidden[t * width ..][0..width] };
    }

    inline fn residual(comptime Stats: type, noalias h: *[width]f32, b: *const [width]f16, weight: *const [width]f32, out: ?*[width]f16, scale: f32, upcoming: ?ReplyRow) Stats {
        @setFloatMode(.strict);
        const factor: F8 = @splat(scale);
        var stats: Stats = .{};
        var i: usize = 0;
        while (i < width) : (i += 32) {
            if (arm and Stats == Squares) {
                @prefetch(&out.?[i], .{ .rw = .write });
                if (upcoming) |row| @prefetch(&row.b[i], .{});
            }
            inline for (0..4) |j| {
                const p = i + 8 * j;
                const x: F8 = h[p..][0..8].*;
                const w: F8 = weight[p..][0..8].*;
                // A fused add could hide overflow of the weighted product.
                const y = x + (widen(b, p) * factor) * w;
                h[p..][0..8].* = y;
                observePair(&stats, j % 2, y);
            }
        }
        return stats;
    }

    // Overlap four independent reply sums with the current row's packing.
    // Check this output first; never apply an invalid lookahead to hidden.
    inline fn prepare(comptime checked: bool, noalias out: *[width]f16, h: *const [width]f32, weight: *const [width]f32, scale: f32, upcoming: ?ReplyRow) error{NonFinite}!?f32 {
        @setFloatMode(.strict);
        const factor: F8 = @splat(scale);
        var peak: Peak = .{};
        var raw: ReplyPeak = .{};
        var acc: Squares = .{};
        var i: usize = 0;
        while (i < width) : (i += 16) {
            if (upcoming) |row| row.reduce(&raw, &acc, i);
            inline for (0..2) |j| {
                const p = i + 8 * j;
                const x: F8 = h[p..][0..8].*;
                const w: F8 = weight[p..][0..8].*;
                const y = (x * factor) * w;
                if (checked) observePair(&peak, j, y);
                out[p..][0..8].* = @as(H8, @floatCast(y));
            }
        }
        if (checked) try peak.check(f16);
        if (upcoming == null) return null;
        try raw.check();
        return try acc.scale(width);
    }

    fn tile(self: *const Norm, begin: usize, end: usize) error{NonFinite}!void {
        // A finite sum of squares bounds every normalized lane by <64:
        // below |x|=1/8 epsilon alone suffices; otherwise even the rounded
        // sum is >=0.99*x² (all adds nonnegative), giving <46 at width 2048.
        // With |gamma|<=512 the FP32 product is safely inside FP16 range.
        if (!self.bounded_next) return self.rows(true, begin, end);
        if (arm and self.post != null and end - begin >= 2) {
            const start = begin * width;
            const limit = end * width;
            const count = RowPair.run(self.hidden[start..limit], self.reply.?[start..limit], self.output.?[start..limit], self.post.?, self.next.?);
            if (count == end - begin) return;
            return self.rows(false, begin + count, end);
        }
        return self.rows(false, begin, end);
    }

    fn rows(self: *const Norm, comptime checked: bool, begin: usize, end: usize) error{NonFinite}!void {
        @setFloatMode(.strict);
        var reply_scale: ?f32 = null;
        for (begin..end) |t| {
            const h = self.hidden[t * width ..][0..width];
            const out = if (self.output) |buf| buf[t * width ..][0..width] else null;
            const upcoming = if (self.reply != null and t + 1 < end) self.replyRow(t + 1) else null;
            const acc = if (self.post) |weight| blk: {
                const row = self.replyRow(t);
                const input_scale = reply_scale orelse try row.scale();
                if (self.next == null) {
                    const peak = residual(Peak, h, row.b, weight, null, input_scale, null);
                    try peak.check(f32);
                    continue;
                }
                break :blk residual(Squares, h, row.b, weight, out, input_scale, upcoming);
            } else squares(width, h);
            const scale = try acc.scale(width);
            reply_scale = if (upcoming) |row|
                try prepare(checked, out.?, h, self.next.?, scale, row)
            else
                try prepare(checked, out.?, h, self.next.?, scale, null);
        }
    }
};

/// Omit reply and post for the initial ln1, output and next for the final
/// residual. The reply remains live until every worker has consumed its rows.
pub fn sandwich(ctx: Context, hidden: []f32, reply: ?[]const f16, output: ?[]f16, post: ?[]const f32, next: ?[]const f32) Error!void {
    const n = hidden.len / width;
    if (n == 0 or hidden.len != n * width or (post == null and next == null)) return error.InvalidShape;
    if ((reply == null) != (post == null) or (output == null) != (next == null)) return error.InvalidShape;
    if (reply) |r| {
        if (r.len != hidden.len) return error.InvalidShape;
        try disjoint(hidden, r);
    }
    if (output) |out| {
        if (out.len != hidden.len) return error.InvalidShape;
        try disjoint(out, hidden);
        if (reply) |r| try disjoint(out, r);
    }
    for ([_]?[]const f32{ post, next }) |param| {
        if (param) |w| {
            if (w.len != width) return error.InvalidShape;
            try disjoint(hidden, w);
            if (output) |out| try disjoint(out, w);
        }
    }
    const job = Norm{
        .hidden = hidden,
        .reply = reply,
        .output = output,
        .post = if (post) |w| w[0..width] else null,
        .next = if (next) |w| w[0..width] else null,
        .bounded_next = n >= 16 and next != null and bounded(width, next.?[0..width], 512),
    };
    try ctx.run(&job, n, 192, n, 8);
}

const Heads = struct {
    q: []f32,
    k: []f32,
    gates: []f32,
    qw: *const [dim]f32,
    kw: *const [dim]f32,
    phases: []const ops.Rope.Phase,
    bounded_weights: bool,

    const Reply = [4 * dim]f16;

    // Both the phase transpose and the four-head reduction have eight
    // iterations. Bring in two lines per iteration from the next plane/group.
    inline fn prefetch(reply: *const Reply, i: usize) void {
        @prefetch(&reply[64 * i], .{ .locality = 2 });
        @prefetch(&reply[64 * i + 32], .{ .locality = 2 });
    }

    const Turns = struct {
        cos: [pairs / 8]F8,
        sin: [pairs / 8]F8,
        active: usize,

        inline fn prepare(self: *Turns, row: *const [pairs]ops.Rope.Phase, first: ?*const Reply) bool {
            const U8 = @Vector(8, u32);
            const ones: U8 = @bitCast(@as(F8, @splat(1)));
            var different: U8 = @splat(0);
            var peak: Peak = .{};
            for (0..pairs / 8) |i| {
                if (first) |reply| prefetch(reply, i);
                inline for (0..8) |j| {
                    const phase = row[8 * i + j];
                    self.cos[i][j] = phase.cos;
                    self.sin[i][j] = phase.sin;
                }
                observePair(&peak, 0, self.cos[i]);
                observePair(&peak, 1, self.sin[i]);
                // Inspect the supplied phases, not theta or the token index.
                // Only an exact (1, +0) suffix can take the masked path.
                if (i >= spec.active_pairs / 8) {
                    different |= (@as(U8, @bitCast(self.cos[i])) ^ ones) | @as(U8, @bitCast(self.sin[i]));
                }
            }
            self.active = if (@reduce(.Or, different) == 0) spec.active_pairs / 8 else pairs / 8;
            return peak.within(2);
        }
    };

    // Interleave four heads without changing any head's FP32 reduction
    // order. Keep the 1 KiB reply hot instead of staging 2 KiB of floats.
    inline fn scales(rows: *const [4 * dim]f32, source: ?*const Reply, ahead: ?*const Reply, raw: *ReplyPeak) error{NonFinite}!F4 {
        var partial: [4]F4 = undefined;
        if (source) |halves| {
            var sums: [4]Squares = @splat(.{});
            for (0..dim / 16) |i| {
                if (ahead) |next| prefetch(next, i);
                inline for (0..4) |j| {
                    inline for (0..2) |lane| {
                        const x = raw.read(lane, halves, j * dim + i * 16 + lane * 8);
                        observePair(&sums[j], lane, x);
                    }
                }
            }
            inline for (0..4) |j| partial[j] = sums[j].lanes();
        } else {
            inline for (0..4) |j| partial[j] = squares(dim, rows[j * dim ..][0..dim]).lanes();
        }
        const sums = pairSums(pairSums(partial[0], partial[1]), pairSums(partial[2], partial[3]));
        if (!@reduce(.And, sums <= @as(F4, @splat(std.math.floatMax(f32))))) return error.NonFinite;
        return @as(F4, @splat(1)) / @sqrt(sums / @as(F4, @splat(dim)) + @as(F4, @splat(spec.norm_eps)));
    }

    inline fn rotate(comptime checked: bool, comptime keep: bool, noalias rows: *[4 * dim]f32, source: ?*const Reply, halves: ?*Reply, w: *const [dim]f32, factors: F4, turns: *const Turns, peak: *Peak) void {
        @setFloatMode(.strict);
        const active = if (checked) pairs / 8 else turns.active;
        inline for (.{ false, true }) |masked| {
            const start = if (masked) active else 0;
            const end = if (masked) pairs / 8 else active;
            for (start..end) |i| {
                const l = 8 * i;
                const r = l + pairs;
                const wl: F8 = w[l..][0..8].*;
                const wr: F8 = w[r..][0..8].*;
                inline for (0..4) |j| {
                    const p = j * dim + l;
                    const q = j * dim + r;
                    const x: F8 = if (source) |src| widen(src, p) else rows[p..][0..8].*;
                    const y: F8 = if (source) |src| widen(src, q) else rows[q..][0..8].*;
                    const scale: F8 = @splat(factors[j]);
                    const a = (x * scale) * wl;
                    const b = (y * scale) * wr;
                    // For bounded identity pairs both products by zero are
                    // exact. Keep their signs: simply copying a,b can change -0.
                    const zero: F8 = @splat(0);
                    const left = if (masked) @mulAdd(F8, b, -zero, a) else a * turns.cos[i] - b * turns.sin[i];
                    const right = if (masked) @mulAdd(F8, a, zero, b) else a * turns.sin[i] + b * turns.cos[i];
                    if (keep) {
                        rows[p..][0..8].* = left;
                        rows[q..][0..8].* = right;
                    }
                    if (halves) |dst| {
                        dst[p..][0..8].* = @as(H8, @floatCast(left));
                        dst[q..][0..8].* = @as(H8, @floatCast(right));
                    }
                    if (checked) {
                        observePair(peak, j % 2, left);
                        observePair(peak, j % 2, right);
                    }
                }
            }
        }
    }

    fn tile(self: *const Heads, begin: usize, end: usize) ops.Error!void {
        return self.process(begin, end, .wide, {});
    }

    fn process(self: *const Heads, begin: usize, end: usize, comptime mode: enum { wide, all, tail }, mapped: if (mode == .wide) void else *const Mapped) ops.Error!void {
        const fused = mode != .wide;
        @setFloatMode(.strict);
        var raw: ReplyPeak = .{};
        for (begin..end) |t| {
            var turns: Turns = undefined;
            const first = if (fused and arm) mapped.reply[0][t * width ..][0 .. 4 * dim] else null;
            const bounded_phases = turns.prepare(self.phases[t * pairs ..][0..pairs], first);
            // scales() verifies all squared input sums. As in Norm, the
            // bounded case cannot overflow either product or the rotation.
            const safe = self.bounded_weights and bounded_phases;
            var peak: Peak = .{};
            inline for (.{ self.q, self.k }, .{ self.qw, self.kw }, .{ spec.heads, spec.kv_heads }, 0..) |data, w, count, plane| {
                const skip = if (mode == .tail and plane == 0) data.len - mapped.output[0].len else 0;
                for (0..count / 4) |group| {
                    const p = (t * count + 4 * group) * dim;
                    const keep = !fused or plane == 1;
                    const rows = data[p..][0 .. 4 * dim];
                    const source = if (fused) mapped.reply[plane][p..][0 .. 4 * dim] else null;
                    // Even dead queries must reject a clipped half. Finite half
                    // squares summed over 128 lanes fit FP32; the same bounds
                    // below prove safe rotations. Outliers still run all checks.
                    if (mode == .tail and plane == 0 and p < skip and safe) {
                        raw.scan(source);
                        continue;
                    }
                    const dst = if (fused and p >= skip) mapped.output[plane][p - skip ..][0 .. 4 * dim] else null;
                    const ahead = if (fused and arm) blk: {
                        if (group + 1 < count / 4) break :blk mapped.reply[plane][p + 4 * dim ..][0 .. 4 * dim];
                        // The last Q group precedes K; K precedes V.
                        break :blk mapped.reply[plane + 1][t * spec.kv_width ..][0 .. 4 * dim];
                    } else null;
                    const factors = try scales(rows, source, ahead, &raw);
                    if (safe)
                        rotate(false, keep, rows, source, dst, w, factors, &turns, &peak)
                    else
                        rotate(true, keep, rows, source, dst, w, factors, &turns, &peak);
                }
            }
            // At dim 128 the normalized magnitude is <16. With bounded
            // weights and phases even 2*16*512*2 fits a finite half.
            if (!safe) try peak.check(if (fused) f16 else f32);
            if (fused) mapped.valuesAndGates(t, &raw);
            // Prepare each gate once, not once per Flash output lane.
            for (self.gates[t * spec.heads ..][0..spec.heads]) |*gate| gate.* = try ops.sigmoid(gate.*);
        }
        if (fused) try raw.check();
    }
};

pub fn normalizeRotate(ctx: Context, q: []f32, k: []f32, gates: []f32, qw: []const f32, kw: []const f32, rope: ops.Rope, table: ops.Rope.Table) Error!void {
    const job = try prepareHeads(q, k, gates, qw, kw, rope, table);
    const n = q.len / width;
    try ctx.run(&job, n, 192, n, 4);
}

fn prepareHeads(q: []f32, k: []f32, gates: []f32, qw: []const f32, kw: []const f32, rope: ops.Rope, table: ops.Rope.Table) Error!Heads {
    const n = q.len / width;
    if (n == 0 or q.len != n * width or k.len != n * spec.kv_width or qw.len != dim or kw.len != dim) return error.InvalidShape;
    if (gates.len != n * spec.heads) return error.InvalidShape;
    if (rope.n_rot != dim or rope.layout != .rotate_half) return error.InvalidShape;
    if (!std.math.isFinite(rope.theta)) return error.NonFinite;
    if (rope.theta <= 0 or table.theta != rope.theta or table.n_rot != dim) return error.InvalidParameter;
    if (table.entries.len % pairs != 0) return error.InvalidShape;
    if (table.entries.len / pairs < n) return error.PositionUnavailable;
    try disjoint(q, k);
    try disjoint(gates, q);
    try disjoint(gates, k);
    for ([_][]f32{ q, k, gates }) |out| {
        try disjoint(out, qw);
        try disjoint(out, kw);
        try disjoint(out, table.entries);
    }
    return .{
        .q = q,
        .k = k,
        .gates = gates,
        .qw = qw[0..dim],
        .kw = kw[0..dim],
        .phases = table.entries,
        .bounded_weights = bounded(dim, qw[0..dim], 512) and bounded(dim, kw[0..dim], 512),
    };
}

const Mapped = struct {
    heads: Heads,
    values: []f32,
    reply: [4][]const f16,
    output: [3][]f16,

    fn tile(self: *const Mapped, begin: usize, end: usize) ops.Error!void {
        return self.heads.process(begin, end, .all, self);
    }

    inline fn valuesAndGates(self: *const Mapped, t: usize, raw: *ReplyPeak) void {
        // V is already in wire precision. Keep its exact widening for the
        // eventual cache append, and forward the original bits to Flash.
        const start = t * spec.kv_width;
        var i: usize = 0;
        while (i < spec.kv_width) : (i += 32) {
            inline for (0..4) |j| {
                const p = start + i + 8 * j;
                const x: H8 = self.reply[2][p..][0..8].*;
                self.values[p..][0..8].* = raw.convert(j % 2, x);
                self.output[2][p..][0..8].* = x;
            }
        }
        inline for (0..spec.heads / 8) |j| {
            const p = t * spec.heads + 8 * j;
            self.heads.gates[p..][0..8].* = raw.read(j, self.reply[3], p);
        }
    }
};

/// Disposable text scratch, not a public FP32 publication. The owner
/// checks all four scratch spans and, for paired commands, the reply ticket.
pub const Qkvg = struct {
    reply: []const f16,
    scratch: [4][]f32,
    qw: []const f32,
    kw: []const f32,
    rope: ops.Rope,
    table: ops.Rope.Table,

    pub fn stage(self: Qkvg, ctx: Context, input: []f16, kv_len: usize) Error!void {
        const n = self.scratch[0].len / width;
        const job = try self.map(input, kv_len, self.scratch[0].len, 0);
        try ctx.run(&job, n, 192, n, 4);
    }

    // Both complete replies remain borrowed until the ordinary Flash submit.
    // Pack K and V in place, writing only B's live suffix to the query plane.
    pub fn stageTail(data: *const [2]Qkvg, ctx: Context, input: []f16, kv_len: usize, queries: usize) Error!void {
        const Job = struct {
            panels: [2]Mapped,
            n: usize,

            fn tile(job: *const @This(), begin: usize, end: usize) ops.Error!void {
                if (begin < job.n) try job.panels[0].heads.process(begin, @min(end, job.n), .tail, &job.panels[0]);
                if (end > job.n) try job.panels[1].heads.process(begin -| job.n, end - job.n, .tail, &job.panels[1]);
            }
        };
        const a = &data[0];
        const b = &data[1];
        if (a.scratch[0].len != b.scratch[0].len) return error.InvalidShape;
        const job = Job{
            .panels = .{ try a.map(input, kv_len, queries, b.scratch[1].len), try b.map(input, kv_len, queries, 0) },
            .n = a.scratch[0].len / width,
        };
        // map checks the common Flash input against each bank. Neither
        // bank may write into the other's scratch or borrowed sources.
        for (a.scratch) |left| {
            for (b.scratch) |right| try disjoint(left, right);
        }
        for (data, 0..) |*panel, i| {
            const other = &data[1 - i];
            for (panel.scratch) |out| {
                try disjoint(out, other.reply);
                try disjoint(out, other.qw);
                try disjoint(out, other.kw);
                try disjoint(out, other.table.entries);
            }
        }
        try ctx.run(&job, 2 * job.n, 192, 2 * job.n, 4);
    }

    fn map(self: *const Qkvg, input: []f16, kv_len: usize, queries: usize, following: usize) Error!Mapped {
        const q, const k, const v, const gates = self.scratch;
        const heads = try prepareHeads(q, k, gates, self.qw, self.kw, self.rope, self.table);
        if (v.len != k.len or kv_len < k.len or following > kv_len - k.len) return error.InvalidShape;
        if (queries == 0 or queries > q.len or queries % width != 0 or input.len < queries or
            (input.len - queries) / 2 != kv_len or (input.len - queries) % 2 != 0) return error.InvalidShape;
        if (self.reply.len != q.len + k.len + v.len + gates.len) return error.InvalidShape;
        for (self.scratch, 0..) |out, i| {
            try disjoint(out, self.reply);
            try disjoint(out, input);
            if (i != 2) try disjoint(out, v);
        }
        inline for (.{ v, input }) |out| {
            try disjoint(out, self.qw);
            try disjoint(out, self.kw);
            try disjoint(out, self.table.entries);
        }
        try disjoint(input, self.reply);
        const keys = self.reply[q.len..];
        const values = keys[k.len..];
        const tail = input[queries..];
        const end = kv_len - following;
        return .{
            .heads = heads,
            .values = v,
            .reply = .{ self.reply[0..q.len], keys[0..k.len], values[0..v.len], values[v.len..] },
            .output = .{
                input[0..if (following == 0) queries else 0],
                tail[end - k.len .. end],
                tail[kv_len + end - v.len .. kv_len + end],
            },
        };
    }
};

const Gate = struct {
    reply: []const f16,
    gates: []const f32,
    output: []f16,

    fn tile(self: *const Gate, begin: usize, end: usize) error{NonFinite}!void {
        return self.process(true, begin, end);
    }

    fn process(self: *const Gate, comptime store: bool, begin: usize, end: usize) error{NonFinite}!void {
        // Valid sigmoid gates cannot amplify a finite half. Preserve the
        // full pre-rounding range check for arbitrary gateHeads callers.
        var gates: Peak = .{};
        for (begin..end) |t| {
            inline for (0..spec.heads / 4) |j| gates.observe(j, load(self.gates, t * spec.heads + j * 4));
        }
        if (!gates.within(1)) return self.apply(true, store, begin, end);
        if (store) return self.apply(false, true, begin, end);

        // A dropped row still has to pass the HMX range check, even for
        // a zero gate. With |gate| <= 1 no product can fail independently.
        var raw: ReplyPeak = .{};
        raw.scan(self.reply[begin * width .. end * width]);
        try raw.check();
    }

    fn apply(self: *const Gate, comptime checked: bool, comptime store: bool, begin: usize, end: usize) error{NonFinite}!void {
        @setFloatMode(.strict);
        var raw: ReplyPeak = .{};
        var peak: Peak = .{};
        for (begin * spec.heads..end * spec.heads) |head| {
            const scale: F8 = @splat(self.gates[head]);
            const row = self.reply[head * dim ..][0..dim];
            const out = if (store) self.output[head * dim ..][0..dim] else {};
            var i: usize = 0;
            while (i < dim) : (i += 32) {
                inline for (0..4) |j| {
                    const p = i + 8 * j;
                    const y = raw.read(j % 2, row, p) * scale;
                    if (checked) observePair(&peak, j % 2, y);
                    if (store) out[p..][0..8].* = @as(H8, @floatCast(y));
                }
            }
        }
        try raw.check();
        if (checked) try peak.check(f16);
    }

    fn validate(self: Gate) Error!usize {
        const n = self.reply.len / width;
        if (n == 0 or self.reply.len != n * width or self.gates.len != n * spec.heads) return error.InvalidShape;
        try disjoint(self.output, self.reply);
        try disjoint(self.output, self.gates);
        return n;
    }
};

/// Scale the Flash reply by the per-head sigmoids prepared with Q and K.
pub fn gateHeads(ctx: Context, reply: []const f16, gates: []const f32, output: []f16) Error!void {
    if (output.len != reply.len) return error.InvalidShape;
    const job = Gate{ .reply = reply, .gates = gates, .output = output };
    const n = try job.validate();
    try ctx.run(&job, n, 192, n, 4);
}

/// Check the complete Flash panel but pack just the last output.len lanes.
/// One dispatch covers both ranges, including a tile crossing the boundary.
pub fn gateHeadSuffix(ctx: Context, reply: []const f16, gates: []const f32, output: []f16) Error!void {
    if (output.len == reply.len) return gateHeads(ctx, reply, gates, output);
    if (output.len == 0 or output.len > reply.len or output.len % width != 0) return error.InvalidShape;
    const all = Gate{ .reply = reply, .gates = gates, .output = output };
    const n = try all.validate();
    const skip = n - output.len / width;
    const Job = struct {
        all: Gate,
        suffix: Gate,
        first: usize,

        fn tile(self: *const @This(), begin: usize, end: usize) error{NonFinite}!void {
            if (begin < self.first) try self.all.process(false, begin, @min(end, self.first));
            if (end > self.first) try self.suffix.tile(begin -| self.first, end - self.first);
        }
    };
    const job = Job{
        .all = all,
        .suffix = .{ .reply = reply[skip * width ..], .gates = gates[skip * spec.heads ..], .output = output },
        .first = skip,
    };
    try ctx.run(&job, n, 192, n, 4);
}

const Conv = struct {
    // Each worker streams a cache-resident stripe in chronological order.
    // The ring is compact: six full-width rows would collide in L1 sets.
    const stripe = 256;
    const Row = [stripe / 8]F8;
    state: *const ops.ShortConv,
    input: []const f16,
    output: []f16,
    pending: []f32,
    last_only: bool,

    // One row has no reuse for a transposed kernel or a private ring.
    // Stage only the new B*X; runGlu publishes it after every stripe passes.
    fn decode(state: *const ops.ShortConv, ch: usize, input: []const f16, noalias output: []f16, noalias pending: []f32) error{NonFinite}!void {
        @setFloatMode(.strict);
        var raw: ReplyPeak = .{};
        var peak: Peak = .{};
        for (0..stripe / 8) |i| {
            const p = ch + 8 * i;
            const kernel = state.kernel[p * taps ..][0 .. 8 * taps];
            const bx = raw.read(0, input, p) * raw.read(1, input, p + 2 * width);
            pending[p..][0..8].* = bx;
            var sum: F8 = @splat(0);
            inline for (0..taps) |tap| {
                var w: F8 = undefined;
                inline for (0..8) |j| w[j] = kernel[j * taps + tap];
                const x: F8 = if (tap == past) bx else state.history[tap * width + p ..][0..8].*;
                sum += w * x;
            }
            const c = raw.read(0, input, p + width);
            peak.store(0, output, p, sum * c);
        }
        try raw.check();
        try peak.check(f16);
    }

    // Slide across four times in registers. Each tap vector feeds all four
    // independent sums, still in chronological order. By the time a new B*X
    // enters on the right, its destination has fallen out on the left.
    inline fn block(comptime steps: usize, noalias input: []const f16, noalias output: []f16, weights: *const [taps]Row, slots: *[past]*Row, raw: *ReplyPeak, peak: *Peak) void {
        @setFloatMode(.strict);
        // Four planes per step, all a page apart. Stream the following
        // block into L2 a cache line at a time; don't displace the current
        // rows in L1, whose set indices repeat every four planes.
        const ahead = if (arm and steps == 4 and input.len >= (2 * steps * spec.conv_width - width + stripe)) steps else 0;
        for (0..stripe / 8) |i| {
            const offset = 8 * i;
            var window: [steps]F8 = undefined;
            inline for (0..steps - 1) |j| window[j] = slots[j][i];
            var sums: [steps]F8 = @splat(@splat(0));
            inline for (0..taps) |tap| {
                const right = tap + steps - 1;
                if (right < past) {
                    window[steps - 1] = slots[right][i];
                } else {
                    const j = right - past;
                    const p = j * spec.conv_width + offset;
                    const bx = raw.read(0, input, p) * raw.read(1, input, p + 2 * width);
                    slots[j][i] = bx;
                    window[steps - 1] = bx;
                }
                const w = weights[tap][i];
                inline for (0..steps) |j| sums[j] += w * window[j];
                inline for (0..steps - 1) |j| window[j] = window[j + 1];
            }
            inline for (0..steps) |j| {
                const c = raw.read(j % 2, input, j * spec.conv_width + width + offset);
                peak.store(j % 2, output, j * width + offset, sums[j] * c);
            }
            if (arm and steps == 4) {
                const line = 64 / @sizeOf(f16);
                const t = ahead + i / (stripe / line);
                const p = (i % (stripe / line)) * line;
                inline for (0..3) |plane| {
                    @prefetch(&input[t * spec.conv_width + plane * width + p], .{ .locality = 2 });
                }
                @prefetch(&output[t * width + p], .{ .rw = .write, .locality = 2 });
            }
        }
        const old = slots.*;
        inline for (0..past) |j| slots[j] = old[(j + steps) % past];
    }

    // The panel has already displaced the old history. Check all projected
    // B/C/X lanes, but only seed the six B*X rows preceding the live output.
    // A normal one-step block then computes and rotates in exact tap order.
    fn seedLast(self: *const Conv, ch: usize, slots: *[past]*Row, raw: *ReplyPeak) void {
        @setFloatMode(.strict);
        const last = self.output.len / width - 1;
        const first = last - past;
        for (0..last) |t| {
            const row = self.input[t * spec.conv_width + ch ..];
            @memset(self.output[t * width + ch ..][0..stripe], 0);
            for (0..stripe / 8) |i| {
                const b = raw.read(0, row, 8 * i);
                _ = raw.read(1, row, width + 8 * i);
                const x = raw.read(0, row, 2 * width + 8 * i);
                if (t >= first) slots[t - first][i] = b * x;
            }
        }
    }

    fn tile(self: *const Conv, begin: usize, end: usize) error{NonFinite}!void {
        @setFloatMode(.strict);
        std.debug.assert(end == begin + 1);
        const ch = begin * stripe;
        const n = self.output.len / width;
        if (n == 1) return decode(self.state, ch, self.input, self.output, self.pending);
        var weights: [taps]Row = undefined;
        for (0..stripe / 8) |i| {
            inline for (0..taps) |tap| {
                inline for (0..8) |j| weights[tap][i][j] = self.state.kernel[(ch + i * 8 + j) * taps + tap];
            }
        }
        var ring: [past]Row = undefined;
        var slots: [past]*Row = undefined;
        inline for (0..past) |tap| slots[tap] = &ring[tap];
        var raw: ReplyPeak = .{};
        var peak: Peak = .{};
        var t: usize = 0;
        if (self.last_only) {
            self.seedLast(ch, &slots, &raw);
            t = n - 1;
        } else {
            inline for (0..past) |tap| {
                @memcpy(std.mem.asBytes(slots[tap]), std.mem.sliceAsBytes(self.state.history[tap * width + ch ..][0..stripe]));
            }
        }
        inline for (.{ 4, 1 }) |steps| {
            while (n - t >= steps) : (t += steps) {
                block(steps, self.input[t * spec.conv_width + ch ..], self.output[t * width + ch ..], &weights, &slots, &raw, &peak);
            }
        }
        try raw.check();
        try peak.check(f16);
        const count = self.pending.len / width;
        for (0..count) |i| {
            const dest = self.pending[i * width + ch ..][0..stripe];
            @memcpy(std.mem.sliceAsBytes(dest), std.mem.asBytes(slots[past - count + i]));
        }
    }
};

/// Keep the chronological B*X suffix in FP32. Never shift history before the
/// last stripe has passed cancellation, reply validation and output checks.
pub fn glu(ctx: Context, state: *ops.ShortConv, input: []const f16, output: []f16, pending: []f32) Error!void {
    return runGlu(ctx, state, input, output, pending, false);
}

/// Only the last output and the chronological history are live. Earlier
/// output rows are zero padding for the native matrix that follows.
pub fn gluLast(ctx: Context, state: *ops.ShortConv, input: []const f16, output: []f16, pending: []f32) Error!void {
    return runGlu(ctx, state, input, output, pending, true);
}

fn runGlu(ctx: Context, state: *ops.ShortConv, input: []const f16, output: []f16, pending: []f32, last_only: bool) Error!void {
    const n = output.len / width;
    const count = @min(output.len, state.history.len);
    if (n == 0 or output.len != n * width or input.len != try std.math.mul(usize, output.len, 3) or pending.len < count) return error.InvalidShape;
    if (last_only and n < taps) return error.InvalidShape;
    if (state.channels != width or state.kernel_size != taps or state.kernel.len != taps * width or state.history.len != past * width) return error.InvalidShape;
    const suffix = pending[0..count];
    inline for (.{ output, suffix, state.history }) |dest| {
        try disjoint(dest, input);
        try disjoint(dest, state.kernel);
    }
    try disjoint(suffix, output);
    try disjoint(suffix, state.history);
    try disjoint(output, state.history);
    const job = Conv{ .state = state, .input = input, .output = output, .pending = suffix, .last_only = last_only };
    try ctx.run(&job, n, 128, width / Conv.stripe, 1);
    const keep = state.history.len - count;
    if (keep != 0) std.mem.copyForwards(f32, state.history[0..keep], state.history[count..]);
    @memcpy(state.history[keep..], suffix);
}

fn fill(values: []f32, seed: usize) void {
    for (values, 0..) |*x, i| x.* = (@as(f32, @floatFromInt((i * seed + i / 13) % 103)) - 50) / 37;
}

fn expectClose(expected: []const f32, actual: []const f32) !void {
    for (expected, actual) |x, y| try std.testing.expectApproxEqAbs(x, y, 5e-5);
}

fn roundTrip(values: []f32, halves: []f16) void {
    for (values, halves) |*x, *y| {
        y.* = @floatCast(x.*);
        x.* = y.*;
    }
}

fn expectNarrow(expected: []const f32, actual: []const f16) !void {
    // Apply the original FP32 tolerance before rounding, not after.
    for (expected, actual) |x, y| {
        const lo: f16 = @floatCast(x - 5e-5);
        const hi: f16 = @floatCast(x + 5e-5);
        try std.testing.expect(lo <= y and y <= hi);
    }
}

test "native text sandwich and head gating reject masked saturation, invalid spans and pre-rounding overflow" {
    var h: [width]f32 = @splat(1);
    var reply: [width]f16 = @splat(0);
    var output: [width]f16 = undefined;
    var weight: [width]f32 = @splat(0);
    var gates: [spec.heads]f32 = @splat(0);
    try std.testing.expectError(error.InvalidShape, sandwich(.{}, &h, &reply, &output, null, &weight));
    try std.testing.expectError(error.InvalidShape, sandwich(.{}, &h, &reply, null, &weight, &weight));
    try std.testing.expectError(error.InvalidShape, sandwich(.{}, &h, null, null, null, null));
    try std.testing.expectError(error.AliasedOutput, sandwich(.{}, &h, &reply, &reply, &weight, &weight));
    try std.testing.expectError(error.InvalidShape, gateHeads(.{}, &reply, gates[1..], &output));
    try std.testing.expectError(error.AliasedOutput, gateHeads(.{}, &reply, &gates, &reply));
    for ([_]f16{ -65504, 65504, std.math.inf(f16), std.math.nan(f16) }) |bad| {
        reply[width - 1] = bad;
        try std.testing.expectError(error.NonFinite, sandwich(.{}, &h, &reply, null, &weight, null));
        try std.testing.expectError(error.NonFinite, gateHeads(.{}, &reply, &gates, &output));
    }
    weight[width - 1] = -65506;
    try std.testing.expectError(error.NonFinite, sandwich(.{}, &h, null, &output, null, &weight));
    reply[width - 1] = 0;
    gates[gates.len - 1] = std.math.inf(f32);
    try std.testing.expectError(error.NonFinite, gateHeads(.{}, &reply, &gates, &output));
}

test "terminal gate checks all discarded heads, including clipped zeros and pre-rounding overflow" {
    // The first four-row worker tile straddles the retained suffix.
    var reply: [5 * width]f16 = @splat(1);
    var gates: [5 * spec.heads]f32 = @splat(0);
    var output: [2 * width]f16 = undefined;
    const skip = reply.len - output.len;
    try std.testing.expectError(error.AliasedOutput, gateHeadSuffix(.{}, &reply, &gates, reply[0..output.len]));
    try std.testing.expectError(error.InvalidShape, gateHeadSuffix(.{}, &reply, &gates, output[1..]));
    try std.testing.expectError(error.InvalidShape, gateHeadSuffix(.{}, &reply, &gates, output[0..0]));
    for ([_]usize{ 0, dim - 1, skip - 1, skip, reply.len - 1 }) |i| {
        for ([_]f16{ -65504, 65504, std.math.inf(f16), std.math.nan(f16) }) |bad| {
            reply[i] = bad;
            try std.testing.expectError(error.NonFinite, gateHeadSuffix(.{}, &reply, &gates, &output));
        }
        reply[i] = 1;
    }
    const last_dead = skip / dim - 1;
    for ([_]f32{ 65505, -65505, std.math.inf(f32), std.math.nan(f32) }) |bad| {
        gates[last_dead] = bad;
        try std.testing.expectError(error.NonFinite, gateHeadSuffix(.{}, &reply, &gates, &output));
    }
    gates[last_dead] = -65504; // Legal product, unlike a clipped raw reply.
    gates[last_dead + 1] = -0.5;
    gates[gates.len - 1] = 2;
    try gateHeadSuffix(.{}, &reply, &gates, &output);
    try std.testing.expect(std.mem.allEqual(f16, output[0..dim], -0.5));
    try std.testing.expect(std.mem.allEqual(f16, output[dim .. output.len - dim], 0));
    try std.testing.expect(std.mem.allEqual(f16, output[output.len - dim ..], 2));
}

test "native text sandwich finishes the preceding row but never applies a clipped reply" {
    const weight: [width]f32 = @splat(1);
    var reply: [3 * width]f16 = @splat(1);
    var h: [3 * width]f32 = @splat(0);
    var output: [3 * width]f16 = @splat(-1);
    reply[2 * width - 9] = -65504;
    try std.testing.expectError(error.NonFinite, sandwich(.{}, &h, &reply, &output, &weight, &weight));
    try std.testing.expect(std.mem.allEqual(f16, output[0..width], 1));
    try std.testing.expect(std.mem.allEqual(f32, h[width..], 0));
    try std.testing.expect(std.mem.allEqual(f16, output[width..], -1));

    reply[2 * width - 9] = -65472;
    try sandwich(.{}, &h, &reply, &output, &weight, &weight);
    try std.testing.expect(h[2 * width - 9] < -45);
    try std.testing.expect(std.mem.allEqual(f16, output[2 * width ..], 1));
}

test "paired sandwich stops before a clipped second row, finishes the valid prefix and recovers" {
    const len = 4 * width;
    var post: [width]f32 = undefined;
    var next: [width]f32 = undefined;
    var reply: [len]f16 = undefined;
    var initial: [len]f32 = undefined;
    fill(&post, 7);
    fill(&next, 11);
    post[width - 1] = 0; // Even a masked reply must pass the raw check.
    fill(&initial, 17);
    roundTrip(&initial, &reply);
    fill(&initial, 3);
    const last = reply[len - 1];
    var ref_h = initial;
    var ref_out: [len]f16 = undefined;
    for (0..4) |r| {
        const p = r * width;
        try sandwich(.{}, ref_h[p..][0..width], reply[p..][0..width], ref_out[p..][0..width], &post, &next);
    }

    for ([_]f16{ -65504, 65504, std.math.inf(f16), std.math.nan(f16) }) |bad| {
        var h = initial;
        var out: [len]f16 = @splat(-99);
        reply[len - 1] = bad;
        // Call the pair kernel directly even on hosts without ARM dispatch.
        const count = RowPair.run(&h, &reply, &out, &post, &next);
        try std.testing.expectEqual(2, count);
        const start = count * width;
        try std.testing.expectEqualSlices(f32, initial[start..], h[start..]);
        try std.testing.expect(std.mem.allEqual(f16, out[start..], -99));

        try std.testing.expectError(error.NonFinite, sandwich(.{}, h[start..], reply[start..], out[start..], &post, &next));
        try std.testing.expectEqualSlices(f32, ref_h[0 .. 3 * width], h[0 .. 3 * width]);
        try std.testing.expectEqualSlices(f16, ref_out[0 .. 3 * width], out[0 .. 3 * width]);
        try std.testing.expectEqualSlices(f32, initial[3 * width ..], h[3 * width ..]);
        try std.testing.expect(std.mem.allEqual(f16, out[3 * width ..], -99));

        reply[len - 1] = last;
        h = initial;
        try std.testing.expectEqual(4, RowPair.run(&h, &reply, &out, &post, &next));
        try std.testing.expectEqualSlices(f32, &ref_h, &h);
        try std.testing.expectEqualSlices(f16, &ref_out, &out);
    }
}

test "panel sandwich matches checked rows for outlying weights and masked last-lane failures" {
    const len = 16 * width;
    var post: [width]f32 = @splat(1);
    var next: [width]f32 = @splat(1);
    var reply: [len]f16 = @splat(1);
    reply[width - 1] = 0;
    reply[2 * width - 1] = 2;
    const Case = struct { post: f32, next: f32, fails: bool };
    for ([_]Case{
        .{ .post = 0x1p54, .next = 0, .fails = false },
        .{ .post = 0, .next = 65505, .fails = false },
        .{ .post = std.math.floatMax(f32), .next = 0, .fails = true },
        .{ .post = std.math.inf(f32), .next = 0, .fails = true },
        .{ .post = std.math.nan(f32), .next = 0, .fails = true },
        .{ .post = 0, .next = std.math.inf(f32), .fails = true },
        .{ .post = 0, .next = std.math.nan(f32), .fails = true },
    }) |case| {
        post[width - 1] = case.post;
        next[width - 1] = case.next;
        var h: [len]f32 = @splat(0);
        var out: [len]f16 = @splat(-99);
        var ref_h = h;
        var ref_out = out;
        const expected: Error!void = rows: {
            var p: usize = 0;
            while (p < len) : (p += width) {
                sandwich(.{}, ref_h[p..][0..width], reply[p..][0..width], ref_out[p..][0..width], &post, &next) catch |err| break :rows err;
            }
        };
        const actual = sandwich(.{}, &h, &reply, &out, &post, &next);
        if (case.fails) {
            try std.testing.expectError(error.NonFinite, expected);
            try std.testing.expectError(error.NonFinite, actual);
        } else {
            try expected;
            try actual;
        }
        try std.testing.expectEqualSlices(u8, std.mem.asBytes(&ref_h), std.mem.asBytes(&h));
        try std.testing.expectEqualSlices(u8, std.mem.asBytes(&ref_out), std.mem.asBytes(&out));
    }
}

test "native text final residual rejects an overflowing product even under cancellation" {
    var reply: [width]f16 = @splat(1);
    var h: [width]f32 = @splat(0);
    var post: [width]f32 = @splat(1);
    reply[width - 1] = 1.5;
    post[width - 1] = std.math.floatMax(f32);
    h[width - 1] = -std.math.floatMax(f32);
    try std.testing.expectError(error.NonFinite, sandwich(.{}, &h, &reply, null, &post, null));
}

test "native text short panels preserve both halves of each conversion and reject overflow before rounding" {
    const allocator = std.testing.allocator;
    const h = try allocator.alloc(f32, 32 * width);
    defer allocator.free(h);
    const output = try allocator.alloc(f16, h.len);
    defer allocator.free(output);
    const reply = try allocator.alloc(f16, h.len);
    defer allocator.free(reply);
    var pool: workers.Pool = undefined;
    try pool.init(std.testing.io, 4);
    defer pool.deinit();
    const ctx = Context{ .pool = &pool };
    const post: [width]f32 = @splat(1);
    var next: [width]f32 = undefined;
    for (&next, 0..) |*w, i| w.* = @floatFromInt(1 + i % 31);
    @memset(h, 0);
    for (reply, 0..) |*x, i| x.* = if ((i + i / width) & 4 == 0) 1 else -1;
    try sandwich(ctx, h, reply, output, &post, &next);
    for (reply, h, output, 0..) |x, y, z, i| {
        try std.testing.expectApproxEqAbs(@as(f32, x), y, 1e-5);
        try std.testing.expectEqual(@as(f16, @floatCast(@as(f32, x) * next[i % width])), z);
    }
    next[width - 5] = -65505;
    try std.testing.expectError(error.NonFinite, sandwich(ctx, h, null, output, null, &next));
    next[width - 5] = 0;
    try sandwich(ctx, h, null, output, null, &next);
    try std.testing.expectEqual(0, output[output.len - 5]);
}

test "native text sandwich preserves both residuals and prepares the next branch on a pooled tail" {
    const allocator = std.testing.allocator;
    const n = 193;
    const h = try allocator.alloc(f32, n * width);
    defer allocator.free(h);
    const reply = try allocator.alloc(f16, h.len);
    defer allocator.free(reply);
    const b = try allocator.alloc(f16, h.len);
    defer allocator.free(b);
    const ref_h = try allocator.alloc(f32, h.len);
    defer allocator.free(ref_h);
    const ref_b = try allocator.alloc(f32, h.len);
    defer allocator.free(ref_b);
    var post: [width]f32 = undefined;
    var next: [width]f32 = undefined;
    fill(h, 3);
    fill(&post, 7);
    fill(&next, 11);
    @memcpy(ref_h, h);
    var pool: workers.Pool = undefined;
    try pool.init(std.testing.io, 2);
    defer pool.deinit();
    const ctx = Context{ .pool = &pool };
    try sandwich(ctx, h, null, b, null, &next);
    try ops.rmsNorm(ref_h, ref_b, width, &next);
    try expectNarrow(ref_b, b);
    for ([_]?[]const f32{ &next, null }, 0..) |gamma, step| {
        fill(ref_b, 17 + step);
        roundTrip(ref_b, reply);
        try sandwich(ctx, h, reply, if (gamma != null) b else null, &post, gamma);
        try ops.rmsNorm(ref_b, ref_b, width, &post);
        try ops.add(ref_h, ref_b);
        try expectClose(ref_h, h);
        if (gamma) |w| {
            try ops.rmsNorm(ref_h, ref_b, width, w);
            try expectNarrow(ref_b, b);
        }
    }
    h[h.len - 1] = std.math.floatMax(f32);
    try std.testing.expectError(error.NonFinite, sandwich(ctx, h, null, b, null, &next));
    h[h.len - 1] = 0;
    reply[reply.len - 1] = std.math.nan(f16);
    try std.testing.expectError(error.NonFinite, sandwich(ctx, h, reply, null, &post, null));
}

test "native text QK norm, split-half rotation and gates preserve masked pairs and signed extremes" {
    const n = 3;
    var q: [n * width]f32 = undefined;
    var k: [n * spec.kv_width]f32 = undefined;
    var gates: [n * spec.heads]f32 = undefined;
    var qw: [dim]f32 = undefined;
    var kw: [dim]f32 = undefined;
    var phases: [n * pairs]ops.Rope.Phase = undefined;
    fill(&qw, 3);
    fill(&kw, 5);
    inline for (.{ spec.rope_theta, spec.sliding_theta }, .{ spec.active_pairs, pairs }) |theta, active| {
        const rope = ops.Rope{ .n_rot = dim, .theta = theta, .layout = .rotate_half };
        const schedule = try ops.Rope.Schedule(rope, active).init();
        const table = try schedule.precompute(spec.window - 1, &phases);
        fill(&q, 7);
        fill(&k, 11);
        fill(&gates, 13);
        gates[0] = -65504;
        gates[1] = 65504;
        const ref_gates = gates;
        var ref_q = q;
        var ref_k = k;
        try std.testing.expectError(error.AliasedOutput, normalizeRotate(.{}, &q, &k, k[0..gates.len], &qw, &kw, rope, table));
        try normalizeRotate(.{}, &q, &k, &gates, &qw, &kw, rope, table);
        for (ref_gates, gates) |x, y| try std.testing.expectEqual(try ops.sigmoid(x), y);
        var reply: [n * width]f16 = undefined;
        var output: [n * width]f16 = undefined;
        for (&reply, 0..) |*x, i| x.* = @floatCast(ref_q[i]);
        reply[dim] = -65472;
        try gateHeads(.{}, &reply, &gates, &output);
        for (reply, output, 0..) |x, y, i| {
            try std.testing.expectEqual(@as(f16, @floatCast(@as(f32, x) * gates[i / dim])), y);
        }
        inline for (.{ &ref_q, &ref_k }, .{ &qw, &kw }, .{ spec.heads, spec.kv_heads }) |data, w, heads| {
            try ops.rmsNorm(data, data, dim, w);
            for (0..n * heads) |i| try rope.apply(data[i * dim ..][0..dim], table.first + i / heads, table);
        }
        try expectClose(&ref_q, &q);
        try expectClose(&ref_k, &k);
        gates[gates.len - 1] = std.math.inf(f32);
        try std.testing.expectError(error.NonFinite, normalizeRotate(.{}, &q, &k, &gates, &qw, &kw, rope, table));
        gates[gates.len - 1] = 0;
        phases[phases.len - 1].sin = std.math.nan(f32);
        try std.testing.expectError(error.NonFinite, normalizeRotate(.{}, &q, &k, &gates, &qw, &kw, rope, table));
    }
}

test "native QKVG stages exact current halves across gaps and rejects masked saturation in every plane" {
    try checkQkvgStage(1);
    try checkQkvgStage(2);
}

fn checkQkvgStage(comptime n: usize) !void {
    var q: [n * width]f32 = undefined;
    var k: [n * spec.kv_width]f32 = undefined;
    var v: [k.len]f32 = undefined;
    var gates: [n * spec.heads]f32 = undefined;
    var reply: [q.len + k.len + v.len + gates.len]f16 = undefined;
    for (&reply, 0..) |*x, i| x.* = @floatCast((@as(f32, @floatFromInt(i % 97)) - 48) / 23);
    var qw: [dim]f32 = undefined;
    var kw: [dim]f32 = undefined;
    fill(&qw, 3);
    fill(&kw, 7);
    const rope = ops.Rope{ .n_rot = dim, .theta = spec.rope_theta, .layout = .rotate_half };
    const schedule = try ops.Rope.Schedule(rope, spec.active_pairs).init();
    var phases: [n * pairs]ops.Rope.Phase = undefined;
    const table = try schedule.precompute(19, &phases);
    const source: Qkvg = .{ .reply = &reply, .scratch = .{ &q, &k, &v, &gates }, .qw = &qw, .kw = &kw, .rope = rope, .table = table };
    const bank = k.len + spec.kv_width;
    var input: [q.len + 2 * bank]f16 = @splat(-9);
    var ref_q: [q.len]f32 = undefined;
    var ref_k: [k.len]f32 = undefined;
    var ref_gates: [gates.len]f32 = undefined;
    for (&ref_q, reply[0..q.len]) |*x, y| x.* = y;
    for (&ref_k, reply[q.len..][0..k.len]) |*x, y| x.* = y;
    for (&ref_gates, reply[reply.len - gates.len ..]) |*x, y| x.* = y;
    try normalizeRotate(.{}, &ref_q, &ref_k, &ref_gates, &qw, &kw, rope, table);
    try source.stage(.{}, &input, bank);
    try std.testing.expectEqualSlices(f32, &ref_k, &k);
    try std.testing.expectEqualSlices(f32, &ref_gates, &gates);
    for (ref_q, input[0..q.len]) |x, y| try std.testing.expectEqual(@as(f16, @floatCast(x)), y);
    for (ref_k, input[q.len + spec.kv_width ..][0..k.len]) |x, y| try std.testing.expectEqual(@as(f16, @floatCast(x)), y);
    for (v, input[input.len - v.len ..], reply[q.len + k.len ..][0..v.len]) |x, y, z| {
        try std.testing.expectEqual(y, z);
        try std.testing.expectEqual(@as(f32, z), x);
    }
    for (0..2) |i| try std.testing.expect(std.mem.allEqual(f16, input[q.len + i * bank ..][0..spec.kv_width], -9));
    @memset(&qw, 0);
    @memset(&kw, 0);
    for ([_]usize{ q.len, q.len + k.len, q.len + k.len + v.len, reply.len }) |end| {
        for ([_]f16{ -65504, 65504, std.math.inf(f16), std.math.nan(f16) }) |bad| {
            reply[end - 1] = bad;
            try std.testing.expectError(error.NonFinite, source.stage(.{}, &input, bank));
        }
        reply[end - 1] = 0;
    }
    qw[0] = 1e6;
    try std.testing.expectError(error.NonFinite, source.stage(.{}, &input, bank));
}

test "hot ragged QKVG recovers from a clipped gate and respects signed zeros in supplied phases" {
    const n = 7;
    var pool: workers.Pool = undefined;
    try pool.init(std.testing.io, 4);
    defer pool.deinit();
    pool.hot_enabled = true;
    const ctx = Context{ .pool = &pool };
    var q: [n * width]f32 = undefined;
    var k: [n * spec.kv_width]f32 = undefined;
    var v: [k.len]f32 = undefined;
    var gates: [n * spec.heads]f32 = undefined;
    var input: [q.len + 2 * k.len]f16 = undefined;
    var reply: [input.len + gates.len]f16 = @splat(1);
    var weights: [dim]f32 = @splat(1);
    weights[pairs - 1] = -0.0;
    weights[dim - 1] = -0.0;
    const rope = ops.Rope{ .n_rot = dim, .theta = spec.rope_theta, .layout = .rotate_half };
    const schedule = try ops.Rope.Schedule(rope, spec.active_pairs).init();
    var phases: [n * pairs]ops.Rope.Phase = undefined;
    const table = try schedule.precompute(19, &phases);
    // Same theta and masked suffix, except for one supplied lane per row.
    phases[2 * pairs - 1].sin = -0.0;
    phases[3 * pairs - 2].cos = -1;
    phases[n * pairs - 2] = .{ .cos = 0, .sin = 1 };
    const source: Qkvg = .{ .reply = &reply, .scratch = .{ &q, &k, &v, &gates }, .qw = &weights, .kw = &weights, .rope = rope, .table = table };
    reply[reply.len - 1] = -65504;
    try std.testing.expectError(error.NonFinite, source.stage(ctx, &input, k.len));
    reply[reply.len - 1] = 1;
    @memset(&input, -9);
    var token: workers.CancelToken = .{};
    token.cancel();
    try std.testing.expectError(error.Cancelled, source.stage(.{ .pool = &pool, .cancel = &token }, &input, k.len));
    try std.testing.expect(std.mem.allEqual(f16, &input, -9));
    try source.stage(ctx, &input, k.len);
    for (0..n) |t| {
        var head: [dim]f32 = @splat(1);
        try ops.rmsNorm(&head, &head, dim, &weights);
        try rope.apply(&head, table.first + t, table);
        const key = t * spec.kv_width;
        try std.testing.expectEqualSlices(u8, std.mem.asBytes(&head), std.mem.sliceAsBytes(k[key..][0..dim]));
        for ([_]usize{ t * width, q.len + key }) |start| {
            for (head, input[start..][0..dim]) |x, y|
                try std.testing.expectEqual(@as(u16, @bitCast(@as(f16, @floatCast(x)))), @as(u16, @bitCast(y)));
        }
    }
    try std.testing.expect(std.mem.allEqual(f32, &gates, try ops.sigmoid(1)));
}

test "paired terminal QKVG keeps both KV panels, only the query suffix and all raw checks" {
    const n = 3; // The first four-row tile crosses the panel boundary.
    const q = n * width;
    const k = n * spec.kv_width;
    const len = q + 2 * k + n * spec.heads;
    var scratch: [2][len]f32 = @splat(@splat(-7));
    var expected: [2][len]f32 = undefined;
    var replies: [2][len]f16 = undefined;
    var qw: [dim]f32 = undefined;
    var kw: [dim]f32 = undefined;
    fill(&qw, 3);
    fill(&kw, 7);
    const rope = ops.Rope{ .n_rot = dim, .theta = spec.rope_theta, .layout = .rotate_half };
    const schedule = try ops.Rope.Schedule(rope, spec.active_pairs).init();
    var phases: [2][n * pairs]ops.Rope.Phase = undefined;
    var data: [2]Qkvg = undefined;
    for (&data, 0..) |*panel, i| {
        const out = &scratch[i];
        const ref = &expected[i];
        fill(ref, 11 + i);
        roundTrip(ref, &replies[i]);
        const table = try schedule.precompute(19 + n * i, &phases[i]);
        try normalizeRotate(.{}, ref[0..q], ref[q..][0..k], ref[q + 2 * k ..], &qw, &kw, rope, table);
        panel.* = .{
            .reply = &replies[i],
            .scratch = .{ out[0..q], out[q..][0..k], out[q + k ..][0..k], out[q + 2 * k ..] },
            .qw = &qw,
            .kw = &kw,
            .rope = rope,
            .table = table,
        };
    }

    const history = spec.kv_width;
    const bank = history + 2 * k;
    var input: [q + 2 * bank + 1]f16 = @splat(-9);
    const span = input[0 .. width + 2 * bank];
    var bad = data;
    bad[1].reply = bad[1].reply[1..];
    try std.testing.expectError(error.InvalidShape, Qkvg.stageTail(&bad, .{}, span, bank, width));
    bad = data;
    bad[1].scratch[3] = data[0].scratch[1][1..][0 .. n * spec.heads];
    try std.testing.expectError(error.AliasedOutput, Qkvg.stageTail(&bad, .{}, span, bank, width));
    bad = data;
    bad[0].kw = data[1].scratch[2][0..dim];
    try std.testing.expectError(error.AliasedOutput, Qkvg.stageTail(&bad, .{}, span, bank, width));
    bad = data;
    const aliased: *[len]f16 = @ptrCast(&scratch[0]);
    bad[1].reply = aliased;
    try std.testing.expectError(error.AliasedOutput, Qkvg.stageTail(&bad, .{}, span, bank, width));
    try std.testing.expect(std.mem.allEqual(f16, &input, -9));
    for (&scratch) |*out| try std.testing.expect(std.mem.allEqual(f32, out, -7));

    for ([_]usize{ width, q }) |queries| {
        @memset(&input, -9);
        const active = input[0 .. queries + 2 * bank];
        try Qkvg.stageTail(&data, .{}, active, bank, queries);
        for (expected[1][q - queries .. q], active[0..queries]) |x, y| try std.testing.expectEqual(@as(f16, @floatCast(x)), y);
        for (0..2) |i| {
            try std.testing.expectEqualSlices(f32, expected[i][q..], scratch[i][q..]);
            const start = queries + history + i * k;
            for (expected[i][q..][0..k], active[start..][0..k]) |x, y| try std.testing.expectEqual(@as(f16, @floatCast(x)), y);
            try std.testing.expectEqualSlices(f16, replies[i][q + k ..][0..k], active[bank + start ..][0..k]);
            try std.testing.expect(std.mem.allEqual(f16, active[queries + i * bank ..][0..history], -9));
        }
        try std.testing.expect(std.mem.allEqual(f16, input[active.len..], -9));
    }
    for (&replies, 0..) |*reply, i| {
        for ([_]usize{ q - 1 - i * width, q + k - 1, q + 2 * k - 1, len - 1 }) |p| {
            const saved = reply[p];
            reply[p] = -65504;
            try std.testing.expectError(error.NonFinite, Qkvg.stageTail(&data, .{}, span, bank, width));
            reply[p] = saved;
        }
    }
}

test "native text GLU validates every reply plane and narrows only the projected input, never history" {
    var kernel: [taps * width]f32 = @splat(0);
    var history: [past * width]f32 = undefined;
    var pending: [width]f32 = undefined;
    var state = try ops.ShortConv.init(width, taps, &kernel, &history);
    var input: [spec.conv_width]f16 = @splat(0);
    var output: [width]f16 = undefined;
    const zero: [past * width]f32 = @splat(0);
    try std.testing.expectError(error.AliasedOutput, glu(.{}, &state, &input, input[width..][0..width], &pending));
    try std.testing.expectError(error.AliasedOutput, glu(.{}, &state, &input, &output, &history));
    try std.testing.expectError(error.InvalidShape, glu(.{}, &state, &input, &output, pending[1..]));
    for (1..4) |plane| {
        const i = plane * width - 1;
        input[i] = -65504;
        try std.testing.expectError(error.NonFinite, glu(.{}, &state, &input, &output, &pending));
        try std.testing.expectEqualSlices(f32, &zero, state.read());
        input[i] = 0;
    }
    @memset(&input, 1);
    input[0] = 512;
    input[2 * width] = 512;
    kernel[kernel.len - 1] = 65505;
    try std.testing.expectError(error.NonFinite, glu(.{}, &state, &input, &output, &pending));
    try std.testing.expectEqualSlices(f32, &zero, state.read());
    kernel[kernel.len - 1] = 65504;
    try glu(.{}, &state, &input, &output, &pending);
    try std.testing.expectEqual(@as(f16, 65504), output[width - 1]);
    try std.testing.expectEqual(@as(f32, 512 * 512), history[(past - 1) * width]);
}

test "native text GLU keeps tap order and detects clipped inputs inside a masked time block" {
    var kernel: [taps * width]f32 = undefined;
    for (0..width) |ch| kernel[ch * taps ..][0..taps].* = .{ 1e8, 1, -1e8, 1, 0, 0, 0 };
    var history: [past * width]f32 = undefined;
    var scratch: [past * width]f32 = undefined;
    var state = try ops.ShortConv.init(width, taps, &kernel, &history);
    @memset(&history, 1);
    const n = 7;
    var input: [n * spec.conv_width]f16 = @splat(1);
    var output: [n * width]f16 = undefined;
    // The small contribution between opposite large products rounds away.
    // Moving either add across the cancellation changes the projected row.
    try glu(.{}, &state, &input, &output, &scratch);
    try std.testing.expect(std.mem.allEqual(f16, &output, 1));
    const masked = 2 * spec.conv_width + width - 5;
    input[masked + width] = 0;
    input[masked + 2 * width] = -65504;
    try std.testing.expectError(error.NonFinite, glu(.{}, &state, &input, &output, &scratch));
    try std.testing.expect(std.mem.allEqual(f32, &history, 1));
}

test "native text striped GLU preserves chronological history across short panels and failures" {
    const allocator = std.testing.allocator;
    const n = 129;
    const ref_input = try allocator.alloc(f32, n * spec.conv_width);
    defer allocator.free(ref_input);
    const bcx = try allocator.alloc(f16, n * spec.conv_width);
    defer allocator.free(bcx);
    const actual = try allocator.alloc(f16, n * width);
    defer allocator.free(actual);
    const expected = try allocator.alloc(f32, n * width);
    defer allocator.free(expected);
    var scratch: [past * width]f32 = undefined;
    var history: [past * width]f32 = undefined;
    var reference: [past * width]f32 = undefined;
    var kernel: [taps * width]f32 = undefined;
    fill(&kernel, 23);
    var state = try ops.ShortConv.init(width, taps, &kernel, &history);
    var slow = try ops.ShortConv.init(width, taps, &kernel, &reference);
    var pool: workers.Pool = undefined;
    try pool.init(std.testing.io, 2);
    defer pool.deinit();
    var token: workers.CancelToken = .{};
    const ctx = Context{ .pool = &pool, .cancel = &token };
    // Decode through a full history turnover, then consume only decoded rows.
    const decode: [taps]usize = @splat(1);
    for ([_]usize{ 3, n, 2 } ++ decode, 0..) |rows, step| {
        const input = bcx[0 .. rows * spec.conv_width];
        const widened = ref_input[0..input.len];
        fill(widened, if (rows == 1) step + 2 else rows + 1);
        roundTrip(widened, input);
        try slow.glu(widened, expected[0 .. rows * width]);
        try glu(ctx, &state, input, actual[0 .. rows * width], &scratch);
        for (expected[0 .. rows * width], actual[0 .. rows * width]) |x, y| {
            try std.testing.expectEqual(@as(f16, @floatCast(x)), y);
        }
        try std.testing.expectEqualSlices(f32, slow.read(), state.read());
    }
    const failure_rows = [_]usize{ 1, n };
    for (failure_rows, [_]f16{ -65504, std.math.nan(f16) }) |rows, bad| {
        const input = bcx[0 .. rows * spec.conv_width];
        const last = input.len - 1;
        const saved = input[last];
        input[last] = bad;
        try std.testing.expectError(error.NonFinite, glu(ctx, &state, input, actual[0 .. rows * width], &scratch));
        try std.testing.expectEqualSlices(f32, slow.read(), state.read());
        input[last] = saved;
    }
    token.cancel();
    for (failure_rows) |rows| {
        try std.testing.expectError(error.Cancelled, glu(ctx, &state, bcx[0 .. rows * spec.conv_width], actual[0 .. rows * width], &scratch));
        try std.testing.expectEqualSlices(f32, slow.read(), state.read());
    }
}

test "terminal GLU matches the full panel's seven taps and retains the last six FP32 products" {
    const n = 64;
    const allocator = std.testing.allocator;
    const input = try allocator.alloc(f16, n * spec.conv_width);
    defer allocator.free(input);
    const output = try allocator.alloc(f16, n * width);
    defer allocator.free(output);
    var kernel: [taps * width]f32 = undefined;
    fill(&kernel, 23);
    var history: [past * width]f32 = undefined;
    var reference: [past * width]f32 = undefined;
    var pending: [past * width]f32 = undefined;
    var full = try ops.ShortConv.init(width, taps, &kernel, &reference);
    var last = try ops.ShortConv.init(width, taps, &kernel, &history);
    for (input, 0..) |*x, i| x.* = @floatCast((@as(f32, @floatFromInt(i % 103)) - 50) / 37);
    // One channel per tap makes reversed or off-by-one windows visible.
    for (0..taps) |tap| {
        @memset(kernel[tap * taps ..][0..taps], 0);
        kernel[tap * taps + tap] = 1;
    }
    try glu(.{}, &full, input, output, &pending);
    const expected = output[(n - 1) * width ..][0..width].*;
    var pool: workers.Pool = undefined;
    try pool.init(std.testing.io, 4);
    defer pool.deinit();
    pool.hot_enabled = true;
    // Eight rows match the stripe count, but stripes must remain independent.
    for ([_]usize{ taps, width / Conv.stripe, n }) |rows| {
        const suffix = input[(n - rows) * spec.conv_width ..];
        const out = output[0 .. rows * width];
        @memset(&history, -17);
        @memset(out, std.math.nan(f16));
        try gluLast(.{ .pool = &pool }, &last, suffix, out, &pending);
        try std.testing.expect(std.mem.allEqual(f16, out[0 .. out.len - width], 0));
        try std.testing.expectEqualSlices(f16, &expected, out[out.len - width ..]);
        try std.testing.expectEqualSlices(f32, full.read(), last.read());
    }
}

test "terminal GLU rejects invalid spans, clipped padding, late overflow and cancellation before publication" {
    const n = taps + 1;
    var input: [n * spec.conv_width]f16 = @splat(1);
    var output: [n * width]f16 = undefined;
    var kernel: [taps * width]f32 = @splat(0);
    var history: [past * width]f32 = undefined;
    var pending: [past * width]f32 = undefined;
    var state = try ops.ShortConv.init(width, taps, &kernel, &history);
    @memset(&history, -17);
    try std.testing.expectError(error.InvalidShape, gluLast(.{}, &state, input[0 .. past * spec.conv_width], output[0 .. past * width], &pending));
    try std.testing.expectError(error.InvalidShape, gluLast(.{}, &state, input[1..], &output, &pending));
    try std.testing.expectError(error.InvalidShape, gluLast(.{}, &state, &input, &output, pending[1..]));
    try std.testing.expectError(error.AliasedOutput, gluLast(.{}, &state, &input, input[input.len - output.len ..], &pending));
    try std.testing.expectError(error.AliasedOutput, gluLast(.{}, &state, &input, &output, &history));
    // The first row is dead, as is C on the penultimate row. Even a zero
    // kernel must not mask invalid replies in the very last stripe.
    for ([_]usize{ width - 1, 2 * width - 1, spec.conv_width - 1, input.len - spec.conv_width - width - 1, input.len - 1 }) |i| {
        for ([_]f16{ -65504, std.math.nan(f16), std.math.inf(f16) }) |bad| {
            input[i] = bad;
            try std.testing.expectError(error.NonFinite, gluLast(.{}, &state, &input, &output, &pending));
            try std.testing.expect(std.mem.allEqual(f32, &history, -17));
        }
        input[i] = 1;
    }
    kernel[kernel.len - 1] = 65505;
    try std.testing.expectError(error.NonFinite, gluLast(.{}, &state, &input, &output, &pending));
    try std.testing.expect(std.mem.allEqual(f32, &history, -17));
    kernel[kernel.len - 1] = 0;
    var token: workers.CancelToken = .{};
    token.cancel();
    try std.testing.expectError(error.Cancelled, gluLast(.{ .cancel = &token }, &state, &input, &output, &pending));
    try std.testing.expect(std.mem.allEqual(f32, &history, -17));
}
