//! C3.HVX: zig test tools/ai/c3_hvx_probe.zig -lc -dynamic --test-filter C3.HVX
//! DSP_LIBRARY_PATH opts in to a real cDSP run. Method 11 adds a one-query,
//! two-bank pipeline; method 10 and its wire ABI are unchanged. Both use five
//! inputs [request,Q,K,V,mask] and two outputs [reply,O] in disjoint 128-aligned
//! rpcmem. Post-RoPE FP32 Q/O [1,16,128], K/V [slots,4,128] in ring order,
//! chronological binary mask [slots], window 0/256 including self. Tensor nLen
//! includes 128-byte guards on both sides. No expected values go to the DSP.
const std = @import("std");
const testing = std.testing;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const probe = @import("hmx_probe.zig");
const c1 = @import("attention_reference.zig");

const sync_method = 0x0a050200;
const pipe_method = 0x0b050200;
const sync_id = 0x314e5441; // ATN1
const pipe_id = 0x31504950; // PIP1, published only on success after release
const invalid = 30;
const empty = 31;
const insufficient = 32;
const cancelled = 33;
const release_requested = 34;
const guard = 128;
const q_width = 16 * 128;
const kv_width = 4 * 128;
const max_slots = 384;
const max_tiles = max_slots / 32;
const sync_plan = 150784;
// C2 one-row plan plus another K,V,P bank, second guard pair and an 8 KiB
// private area for descriptors, ownership and diagnostics. All 128-aligned.
const pipe_plan = sync_plan + 2 * 65536 + 2048 + 2 * guard + 8192;
const repeats = 1000;

// Frozen method-10 prefixes (hvx_attention.h). Unused entries are zero.
const Shape = extern struct {
    version: u32 = 1,
    sequence: u32 = 0,
    rows: u32 = 1,
    slots: u32 = 99,
    query_start: u32 = 97,
    key_start: u32 = 0,
    first_slot: u32 = 88,
    window: u32 = 0,
    tile: u32 = 32,
    scratch_cap: u32 = pipe_plan,
    scale: f32 = 0.125,
};
const Span = extern struct { offset: u32, bytes: u32 };
const State = extern struct { maximum: f32, mass: f32, numerator: f32 };
const Tile = extern struct { first: u32, spans: [2]Span, masks: [4]u32, states: [4]State };
const Trace = extern struct {
    k_bytes: u32, v_bytes: u32, k_fences: u32, v_fences: u32, hvx_dots: u32, count: u32,
    tiles: [max_tiles]Tile,
};
const Base = extern struct {
    version: u32, sequence: u32, status: u32, arch: u32, kernel_id: u32,
    grant: u32, alignment: u32, usable: u32, planned: u32,
    lock_rc: i32, unlock_rc: i32, release_rc: i32, guard_mismatches: u32,
    trace: Trace,
};

// Method 11 v1. Reverse changes only loaded tile order, not mask or ring.
// Holds (0..64 us) target tile 0's final KV group with >=3 loaded tiles.
// Stop 1/2 = inject cancel/release request with both holds active. Finish the
// pending PV reader and prefetch, but never consume tile 1 or publish O.
const Request = extern struct {
    shape: Shape = .{},
    reverse: u32 = 0,
    write_us: u32 = 0,
    read_us: u32 = 0,
    stop: u32 = 0,
};
// Actual scaled QK before exponentiation and unnormalized online weights
// for head 0 (masked lanes +0); base.trace supplies prefix max, mass and
// unnormalized PV lane 0. Also tap the first permitted V[3,127] and P[15]
// at their last group's actual PV read, AFTER any injected delay.
const Stage = extern struct { logits: [32]f32, weights: [32]f32, v_read: f32, p_read: f32 };
// Strict device event ordinals, not timestamps. begin is the first bank
// overwrite; issue is dmstart of the final V span. visible follows dmwait,
// descriptor DONE and syncht. Each reader is the four-head group sharing V;
// P stores must be visible before its first PV read. Fenced means all HVX
// loads and numerator stores have retired. Generation starts at 1 per bank.
const Reader = extern struct { p_visible: u32, read: u32, done: u32 };
const Events = extern struct {
    bank: u32, generation: u32, begin: u32, issue: u32, v_control: u32, visible: u32,
    compute: u32, first_four: u32, groups: [4]Reader, completed_heads: u32, fenced: u32,
};
const Timeline = extern struct {
    tiles: [max_tiles]Events,
    // Real failed ownership acquisitions: read before the delayed P store;
    // then re-claim bank 0 for tile 2 while heads 12..15 still need V and P.
    read_blocked: u32, reuse_blocked: u32, stop: u32, drained: u32,
    guarded: u32, stored: u32, unlocked: u32, released: u32,
};
const Semantic = extern struct { stages: [max_tiles]Stage, timeline: Timeline };
// Sample DM0 & 3 via dmpoll immediately before/after the first four completed
// HVX dots of tile i, while V of i+1 owns the engine. RUN/RUN proves work
// across the dots; merely deferring dmwait does not. No polls for the last
// tile. Holds are elapsed HAP microsecond timestamps relative to RPC start.
const Poll = extern struct { before: u32, after: u32, dots: u32 };
const Measured = extern struct {
    polls: [max_tiles]Poll,
    write_begin: u32, write_end: u32, read_begin: u32, read_end: u32, total_us: u32,
};
const Reply = extern struct { base: Base, selected: u32, fallback: u32, semantic: Semantic, measured: Measured };
comptime {
    if (@sizeOf(Shape) != 44 or @offsetOf(Shape, "scale") != 40 or @sizeOf(Tile) != 84 or
        @sizeOf(Trace) != 1032 or @sizeOf(Base) != 1084 or @offsetOf(Base, "trace") != 52 or
        @sizeOf(Request) != 60 or @offsetOf(Request, "reverse") != 44 or @sizeOf(Stage) != 264 or
        @sizeOf(Events) != 88 or @sizeOf(Timeline) != 1088 or @sizeOf(Measured) != 164 or
        @offsetOf(Reply, "semantic") != 1092 or @offsetOf(Reply, "measured") != 5348 or @sizeOf(Reply) != 5512)
        @compileError("C3.HVX ABI mismatch");
}

const Case = struct {
    pattern: enum { full, sliding, one } = .full,
    reverse: u32 = 0,
    write_us: u32 = 0,
    read_us: u32 = 0,
    stop: u32 = 0,
    fault: enum {
        none, version, zero_rows, two_rows, zero_slots, many_slots, origin, window, tile, ring, scale,
        mask_value, no_keys, short_cap, q_short, q_long, k_short, k_long, v_short, v_long, mask_short, out_short,
    } = .none,
    status: u32 = 0,

    fn request(c: Case, seq: usize) Request {
        var r: Shape = switch (c.pattern) {
            .full => .{},
            .sliding => .{ .slots = 323, .query_start = 588, .key_start = 300, .first_slot = 275, .window = 256, .scale = 1.0 / @sqrt(128.0) },
            .one => .{ .slots = 1, .query_start = 0, .first_slot = 0 },
        };
        r.sequence = @intCast(seq);
        switch (c.fault) {
            .version => r.version = 2,
            .zero_rows => r.rows = 0,
            .two_rows => r.rows = 2,
            .zero_slots => r = .{ .sequence = r.sequence, .slots = 0, .query_start = 0, .first_slot = 0 },
            .many_slots => r.slots = max_slots + 1,
            .origin => r.key_start = 1,
            .window => r.window = 255,
            .tile => r.tile = 0x80000020,
            .ring => r.first_slot = r.slots,
            .scale => r.scale = std.math.nan(f32),
            .short_cap => r.scratch_cap -= 1,
            else => {},
        }
        return .{ .shape = r, .reverse = c.reverse, .write_us = c.write_us, .read_us = c.read_us, .stop = c.stop };
    }

    fn lengths(c: Case, r: Shape) [5]usize {
        const q = 2 * guard + r.rows * q_width * 4;
        const kv = 2 * guard + r.slots * kv_width * 4;
        var n = [5]usize{ q, kv, kv, 2 * guard + r.rows * r.slots, q };
        switch (c.fault) {
            .q_short => n[0] -= 1,
            .q_long => n[0] += 1,
            .k_short => n[1] -= 1,
            .k_long => n[1] += 1,
            .v_short => n[2] -= 1,
            .v_long => n[2] += 1,
            .mask_short => n[3] -= 1,
            .out_short => n[4] -= 1,
            else => {},
        }
        return n;
    }
};
const cases = [_]Case{
    .{}, .{ .reverse = 1 }, .{ .pattern = .sliding }, .{ .pattern = .sliding, .reverse = 1 }, .{ .pattern = .one },
    .{ .write_us = 64 }, .{ .read_us = 64 },
    .{ .write_us = 11, .read_us = 53, .stop = 1, .status = cancelled }, .{},
    .{ .write_us = 59, .read_us = 7, .stop = 2, .status = release_requested }, .{},
    .{ .fault = .short_cap, .status = insufficient }, .{ .fault = .no_keys, .status = empty },
    .{ .fault = .version, .status = invalid }, .{ .fault = .zero_rows, .status = invalid },
    .{ .fault = .two_rows, .status = invalid }, .{ .fault = .zero_slots, .status = invalid },
    .{ .fault = .many_slots, .status = invalid }, .{ .fault = .origin, .status = invalid },
    .{ .fault = .window, .status = invalid }, .{ .fault = .tile, .status = invalid },
    .{ .fault = .ring, .status = invalid }, .{ .fault = .scale, .status = invalid },
    .{ .fault = .mask_value, .status = invalid }, .{ .fault = .q_short, .status = invalid },
    .{ .fault = .q_long, .status = invalid }, .{ .fault = .k_short, .status = invalid },
    .{ .fault = .k_long, .status = invalid }, .{ .fault = .v_short, .status = invalid },
    .{ .fault = .v_long, .status = invalid }, .{ .fault = .mask_short, .status = invalid },
    .{ .fault = .out_short, .status = invalid }, .{ .reverse = 2, .status = invalid },
    .{ .write_us = 65, .status = invalid }, .{ .read_us = 65, .status = invalid },
    .{ .stop = 3, .read_us = 1, .write_us = 1, .status = invalid }, .{ .stop = 1, .status = invalid },
    .{ .pattern = .one, .read_us = 1, .status = invalid }, .{}, // fresh sequence after denials, also the stress control
};

fn num(i: usize) f32 {
    return @floatFromInt(i);
}
const tags = [_]f32{ 11, -23, 37, 91 };
// Extra host capacity is for exactly sized illegal shapes, never the oracle.
const Fixture = struct {
    q: [2 * q_width]f32,
    k: [(max_slots + 1) * kv_width]f32,
    v: [(max_slots + 1) * kv_width]f32,
    mask: [2 * (max_slots + 1)]u8,

    fn data(f: *const Fixture, r: Shape) [4][]const u8 {
        return .{ std.mem.sliceAsBytes(f.q[0 .. r.rows * q_width]), std.mem.sliceAsBytes(f.k[0 .. r.slots * kv_width]), std.mem.sliceAsBytes(f.v[0 .. r.slots * kv_width]), f.mask[0 .. r.rows * r.slots] };
    }

    fn seed(f: *Fixture, c: Case, r: Shape) void {
        for (0..r.rows * 16) |h| {
            for (f.q[h * 128 ..][0..128], 0..) |*x, l| {
                // Hand-solvable full prefixes, dense 128-lane sliding QK.
                const impulse = h == 15 or (h == 0 and c.pattern != .sliding);
                x.* = if (impulse) (if (l == 0) 8 else 0) else (num((h * 13 + l * 7 + l * h % 17) % 29) - 14) / 16;
            }
        }
        for (0..r.slots) |i| {
            const slot = (r.first_slot + i) % r.slots;
            for (0..4) |g| {
                const k = f.k[slot * kv_width + g * 128 ..][0..128];
                const v = f.v[slot * kv_width + g * 128 ..][0..128];
                for (0..128) |l| {
                    k[l] = (num((i * 19 + g * 23 + l * 5 + l * i % 13) % 31) - 15) / 16;
                    v[l] = (num((i * 13 + g * 7 + l * 19 + l * i % 17) % 37) - 18) / 16;
                }
                if (g == 0) k[0] = if (r.slots == 99 and i == 98) 80 else num(i / 32) - 2;
                if (g == 3) k[0] = num(i / 32) * (if (i % 32 == 0) @as(f32, 0.5) else 1);
                v[0] = if (g == 0) 1 + num(i / 32) else num(i % 11) / 16 + num(g + 1);
                v[1] = tags[g];
                if (g == 3) v[127] = num(i + 1) / 32;
            }
            for (0..r.rows) |row| {
                const allow = c.pattern != .sliding or ((i < 64 or i >= 96) and i % 11 != 5);
                f.mask[row * r.slots + i] = if (c.fault == .mask_value and i == 0) 2 else @intFromBool(allow and c.fault != .no_keys);
            }
        }
    }
};

// Dense C1 owns the final normalization oracle. Separately recompute every
// visited prefix from the original wire FP32 values in FP64, without online
// rescaling or any device state. Reverse visits the same physical spans.
const Reference = struct {
    q: [q_width]f64,
    k: [max_slots * kv_width]f64,
    v: [max_slots * kv_width]f64,
    mask: [max_slots]bool,
    output: [q_width]f64,
    trace: Trace,
    stages: [max_tiles]Stage,

    fn compute(ref: *Reference, f: *const Fixture, request: Request) !void {
        const r = request.shape;
        const nk = r.slots * kv_width;
        for (&ref.q, f.q[0..q_width]) |*dst, src| dst.* = src;
        for (0..nk) |i| {
            ref.k[i] = f.k[i];
            ref.v[i] = f.v[i];
        }
        for (0..r.slots) |i| ref.mask[i] = f.mask[i] == 1;
        const input = c1.Input{
            .query = &ref.q, .keys = ref.k[0..nk], .values = ref.v[0..nk], .mask = ref.mask[0..r.slots],
            .query_heads = 16, .kv_heads = 4, .head_dim = 128, .scale = r.scale,
            .query_start = r.query_start, .key_start = r.key_start, .first_slot = r.first_slot,
            .window = if (r.window == 0) null else r.window,
        };
        var logits: [max_slots]f64 = undefined;
        try c1.dense(input, &logits, &ref.output);
        @memset(&logits, -std.math.inf(f64));
        var values: [max_slots]f64 = @splat(0);
        var last_max = -std.math.inf(f64);
        ref.trace = std.mem.zeroes(Trace);
        ref.stages = std.mem.zeroes(@TypeOf(ref.stages));
        const t = &ref.trace;
        const tiles = (r.slots + 31) / 32;
        var normalized: f64 = 0;
        for (0..tiles) |index| {
            const begin: u32 = @intCast(32 * (if (request.reverse == 1) tiles - 1 - index else index));
            const end = @min(r.slots, begin + 32);
            var bits: u32 = 0;
            for (begin..end) |i| {
                const key = r.key_start + i;
                if (key > r.query_start or (r.window != 0 and r.query_start - key >= r.window) or f.mask[i] != 1) continue;
                bits |= @as(u32, 1) << @intCast(i - begin);
            }
            if (bits == 0) continue;
            const tile = &t.tiles[t.count];
            const stage = &ref.stages[t.count];
            t.count += 1;
            tile.first = r.key_start + begin;
            tile.masks[0] = bits;
            const start = (r.first_slot + begin) % r.slots;
            const n = @min(end - begin, r.slots - start);
            tile.spans[0] = .{ .offset = guard + start * 2048, .bytes = n * 2048 };
            if (n != end - begin) tile.spans[1] = .{ .offset = guard, .bytes = (end - begin - n) * 2048 };
            for (tile.spans) |span| {
                if (span.bytes == 0) continue;
                t.k_bytes += span.bytes;
                t.v_bytes += span.bytes;
                t.k_fences += 1;
                t.v_fences += 1;
            }
            if (request.stop != 0 and t.count == 2) break; // drained, never read
            t.hvx_dots += @popCount(bits) * @as(u32, 16);
            var first_score: f64 = undefined;
            for (begin..end) |i| {
                if (bits >> @intCast(i - begin) & 1 == 0) continue;
                const slot = if (i < r.slots - r.first_slot) i + r.first_slot else i - (r.slots - r.first_slot);
                const base = slot * kv_width;
                var dot: f64 = 0;
                var last: f64 = 0;
                for (0..128) |l| {
                    dot += @as(f64, f.q[l]) * f.k[base + l];
                    last += @as(f64, f.q[15 * 128 + l]) * f.k[base + 3 * 128 + l];
                }
                logits[i] = dot * r.scale;
                values[i] = f.v[base];
                stage.logits[i - begin] = @floatCast(logits[i]);
                last_max = @max(last_max, last * r.scale);
                if (i - begin == @ctz(bits)) {
                    first_score = last * r.scale;
                    stage.v_read = f.v[base + kv_width - 1];
                }
            }
            stage.p_read = @floatCast(@exp(first_score - last_max));
            const maximum = std.mem.max(f64, &logits);
            var mass: f64 = 0;
            var numerator: f64 = 0;
            for (logits, values, 0..) |x, v, i| {
                if (x == -std.math.inf(f64)) continue;
                const weight = @exp(x - maximum);
                mass += weight;
                numerator += weight * v;
                if (i >= begin and i < end) stage.weights[i - begin] = @floatCast(weight);
            }
            tile.states[0] = .{ .maximum = @floatCast(maximum), .mass = @floatCast(mass), .numerator = @floatCast(numerator) };
            normalized = numerator / mass;
        }
        if (request.stop == 0) try testing.expectApproxEqAbs(ref.output[0], normalized, 2e-11);
    }
};

fn near(want: f64, got: f32) bool {
    return std.math.isFinite(want) and std.math.isFinite(got) and @abs(want - got) <= 1e-5 + 1e-4 * @abs(want);
}
fn zero(ptr: anytype) bool {
    return std.mem.allEqual(u8, std.mem.asBytes(ptr), 0);
}
fn same(a: anytype, b: *const @TypeOf(a.*)) bool {
    return std.mem.eql(u8, std.mem.asBytes(a), std.mem.asBytes(b));
}
fn checkBase(r: Shape, status: u32, pipe: bool, got: *const Base) !void {
    if (got.version != 1 or got.sequence != r.sequence) return error.StaleReply;
    if (got.status != status) return error.DeviceStatus;
    if (status == invalid or status == empty) {
        if (!std.mem.allEqual(u8, std.mem.asBytes(got)[12..], 0)) return error.DirtyRejection;
        return;
    }
    const id: u32 = if (pipe) pipe_id else sync_id;
    if (got.arch != 75 or got.kernel_id != (if (status == 0) id else 0)) return error.WrongPath;
    const plan: u32 = if (pipe) pipe_plan else sync_plan;
    if (got.planned != plan or got.grant < plan or got.grant > 8 << 20 or got.usable != @min(got.grant, r.scratch_cap) or
        (got.usable < plan) != (status == insufficient) or got.alignment < 128 or got.alignment > 4096 or
        !std.math.isPowerOfTwo(got.alignment)) return error.BadGrant;
    if (got.guard_mismatches != 0 or got.lock_rc != 0 or got.unlock_rc != 0 or got.release_rc != 0) return error.DirtyTeardown;
    if (status == insufficient and !zero(&got.trace)) return error.DirtyRejection;
}
fn checkTrace(want: *const Trace, got: *const Trace) !void {
    if (!std.mem.eql(u8, std.mem.asBytes(want)[0..24], std.mem.asBytes(got)[0..24])) return error.WrongWork;
    for (&want.tiles, &got.tiles, 0..) |*a, *b, i| {
        if (i >= want.count) {
            if (!zero(b)) return error.ExtraTrace;
            continue;
        }
        if (a.first != b.first or !same(&a.spans, &b.spans) or !same(&a.masks, &b.masks)) return error.WrongTile;
        for (a.states, b.states) |x, y| {
            if (x.mass == 0) {
                if (!zero(&y)) return error.UnexpectedCompute;
            } else {
                if (!near(x.maximum, y.maximum) or !near(x.mass, y.mass)) return error.OnlineSoftmax;
                if (!near(x.numerator, y.numerator)) return error.PV;
            }
        }
    }
}
fn checkStage(bits: u32, want: *const Stage, got: *const Stage) !void {
    if (bits == 0) {
        if (!zero(got)) return error.UnexpectedCompute;
        return;
    }
    for (0..32) |i| {
        if (bits >> @intCast(i) & 1 == 0) {
            if (!zero(&got.logits[i]) or !zero(&got.weights[i])) return error.MaskedWork;
        } else {
            if (!near(want.logits[i], got.logits[i])) return error.QK;
            if (!near(want.weights[i], got.weights[i])) return error.Probability;
        }
    }
    if (want.v_read != got.v_read) return error.StaleV;
    if (!near(want.p_read, got.p_read)) return error.StaleP;
}
fn checkOutput(ref: *const Reference, trace: *const Trace, out: []const f32) !void {
    for (ref.output, out, 0..) |x, y, i| {
        if (!near(x, y)) {
            print("C3.HVX head={d} lane={d} expected={d} got={d}\n", .{ i / 128, i % 128, x, y });
            return error.OutputMismatch;
        }
    }
    const last = trace.tiles[trace.count - 1].states[0];
    if (!near(@as(f64, last.numerator) / last.mass, out[0])) return error.Normalization;
}

fn checkHold(hold: u32, begin: u32, end: u32, total: u32) !void {
    if (hold == 0) {
        if (begin != 0 or end != 0) return error.UnrequestedDelay;
    } else if (end > total or end < begin or end - begin < hold) return error.MissingDelay;
}
fn checkTimeline(r: Request, t: *const Trace, line: *const Timeline, m: *const Measured) !usize {
    if (m.total_us == 0 or m.total_us > 5_000_000) return error.BadClock;
    try checkHold(r.write_us, m.write_begin, m.write_end, m.total_us);
    try checkHold(r.read_us, m.read_begin, m.read_end, m.total_us);
    if (r.read_us != 0 and m.read_begin < m.write_end) return error.BadClock;
    var overlaps: usize = 0;
    var last: u32 = 0;
    for (&line.tiles, &m.polls, 0..) |*e, *poll, i| {
        if (i >= t.count) {
            if (!zero(e) or !zero(poll)) return error.ExtraTrace;
            continue;
        }
        if (e.bank != i % 2 or e.generation != 1 + i / 2) return error.WrongGeneration;
        if (i >= 2 and e.begin <= line.tiles[i - 2].fenced) return error.ReaderStillLive;
        const spans = t.tiles[i].spans;
        const final = if (spans[1].bytes != 0) spans[1] else spans[0];
        if (e.begin == 0 or e.issue <= e.begin or e.visible <= e.issue or
            e.v_control & 0x80ffffff != (0x80000000 | final.bytes)) return error.UnfencedDMA;
        if (i > 0) {
            const prev = line.tiles[i - 1];
            if (e.begin <= prev.visible or e.issue >= prev.compute or e.visible <= prev.fenced) return error.NotPrefetched;
        }
        last = e.visible;
        if (r.stop != 0 and i == 1) {
            if (!std.mem.allEqual(u8, std.mem.asBytes(e)[@offsetOf(Events, "compute")..], 0) or !zero(poll)) return error.WorkAfterStop;
            continue;
        }
        if (e.compute <= e.visible or e.first_four <= e.compute) return error.ReadBeforeVisible;
        if (i + 1 < t.count) {
            if (poll.dots != 4 or poll.before > 1 or poll.after > poll.before) return error.BadPoll;
            if (poll.after == 1) overlaps += 1;
        } else if (!zero(poll)) return error.ExtraTrace;
        last = e.first_four;
        for (e.groups, 0..) |g, group| {
            if (i == 0 and group == 3) {
                if (r.write_us != 0) {
                    if (line.read_blocked <= last or line.read_blocked >= g.p_visible) return error.LateWriteNotBlocked;
                } else if (line.read_blocked != 0) return error.UnrequestedDelay;
                if (r.read_us != 0) {
                    if (line.reuse_blocked <= g.p_visible or line.reuse_blocked >= g.read) return error.ReuseNotBlocked;
                } else if (line.reuse_blocked != 0) return error.UnrequestedDelay;
                if (r.stop != 0) {
                    if (line.stop <= line.reuse_blocked or line.stop >= g.read or line.stop >= line.tiles[1].visible) return error.StopNotInFlight;
                } else if (line.stop != 0) return error.SpuriousStop;
            }
            if (g.p_visible <= last or g.read <= g.p_visible or g.done <= g.read) return error.ReadBeforeVisible;
            last = g.done;
        }
        if (e.completed_heads != 0xffff or e.fenced <= last) return error.MissingReader;
        last = e.fenced;
    }
    if (line.drained <= last or line.guarded <= line.drained or line.unlocked <= line.guarded or line.released <= line.unlocked) return error.EarlyRelease;
    if (r.stop == 0) {
        if (line.stored <= line.guarded or line.stored >= line.unlocked) return error.BadPublish;
    } else if (line.stored != 0) return error.PartialOutput;
    return overlaps;
}
fn requireOverlap(count: usize) !void {
    if (count == 0) return error.NoMeasuredOverlap;
}

// An implementation that sleeps for the maximum on every request satisfies
// the minima but does not exercise random timing. Bin measured holds in us,
// saturating at 64; require >=16 distinct durations for each hazard.
const HoldSpectrum = struct {
    bins: [2]u64 = .{ 0, 0 },

    fn observe(s: *HoldSpectrum, m: *const Measured) void {
        const durations = [_]u32{ m.write_end - m.write_begin, m.read_end - m.read_begin };
        for (&s.bins, durations) |*bits, us| bits.* |= @as(u64, 1) << @intCast(@min(64, us) - 1);
    }

    fn check(s: HoldSpectrum) !void {
        for (s.bins) |bits| if (@popCount(bits) < 16) return error.ConstantTiming;
    }
};

fn checkFixed(expected: *const [q_width]f32, out: *const [q_width]f32, trace: *const Trace, got: *const Trace) !void {
    if (!same(expected, out) or !same(trace, got)) return error.ScheduleDrift;
}

fn checkPipe(r: Request, status: u32, ref: *const Reference, reply: *const Reply) !usize {
    try checkBase(r.shape, status, true, &reply.base);
    if (status == invalid or status == empty or status == insufficient) {
        if (!std.mem.allEqual(u8, std.mem.asBytes(reply)[@sizeOf(Base)..], 0)) return error.DirtyRejection;
        return 0;
    }
    if (reply.selected != pipe_id or reply.fallback != 0) return error.WrongPath;
    try checkTrace(&ref.trace, &reply.base.trace);
    for (&ref.stages, &reply.semantic.stages, &ref.trace.tiles) |*want, *got, *tile| {
        try checkStage(if (tile.states[0].mass == 0) 0 else tile.masks[0], want, got);
    }
    return checkTimeline(r, &ref.trace, &reply.semantic.timeline, &reply.measured);
}
fn checkGuards(page: []const u8, live: usize) !void {
    if (!std.mem.allEqual(u8, page[0..guard], 0xff) or !std.mem.allEqual(u8, page[guard + live ..], 0xff)) return error.GuardChanged;
}
fn jitter(seed: *u32) [2]u32 {
    seed.* ^= seed.* << 13;
    seed.* ^= seed.* >> 17;
    seed.* ^= seed.* << 5;
    return .{ 1 + (seed.* & 63), 1 + ((seed.* >> 8) & 63) };
}

// Portable event vectors exercise the evidence validator only. Device tests
// below never fabricate a reply, a poll, a timestamp or a successful RPC.
fn eventVector(r: Request, t: *const Trace, line: *Timeline, m: *Measured) void {
    line.* = std.mem.zeroes(Timeline);
    m.* = std.mem.zeroes(Measured);
    m.total_us = 300;
    m.write_begin = 10;
    m.write_end = 10 + r.write_us;
    m.read_begin = 100;
    m.read_end = 100 + r.read_us;
    for (0..t.count) |i| {
        const e = &line.tiles[i];
        const b: u32 = @intCast(100 * i);
        e.bank = @intCast(i % 2);
        e.generation = @intCast(i / 2 + 1);
        e.begin = if (i == 0) 1 else b - 80;
        e.issue = e.begin + 1;
        const spans = t.tiles[i].spans;
        e.v_control = 0xb0000000 | (if (spans[1].bytes == 0) spans[0].bytes else spans[1].bytes);
        e.visible = b + 10;
        if (r.stop != 0 and i == 1) break;
        e.compute = b + 30;
        e.first_four = b + 31;
        if (i + 1 < t.count) m.polls[i] = .{ .before = 1, .after = 1, .dots = 4 };
        for (&e.groups, 0..) |*g, j| {
            const p = b + 40 + @as(u32, @intCast(j)) * 10;
            g.* = .{ .p_visible = p, .read = p + 4, .done = p + 5 };
        }
        e.completed_heads = 0xffff;
        e.fenced = b + 80;
    }
    line.read_blocked = 68;
    line.reuse_blocked = 71;
    line.stop = if (r.stop == 0) 0 else 72;
    line.drained = 500;
    line.guarded = 501;
    line.stored = if (r.stop == 0) 502 else 0;
    line.unlocked = 503;
    line.released = 504;
}

test "C3.HVX sealed fixtures, independent FP64 stages, reverse reduction, wrap and sliding masks" {
    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    const ref = try testing.allocator.create(Reference);
    defer testing.allocator.destroy(ref);
    const hashes = [_][]const u8{
        "12a32a8c875848bba5fa680d005dd1f34b3d4e737613df01c10c1654f31f9db3",
        "f0fbf2e40069a2a01f0cf492793add6adeca484e29efcd59efdf594bbdada3ea",
        "0432757e278e0526c7f9ec3c74477e7b192eb5b246a2d339e34ed48d0cd8a836",
    };
    for ([_]usize{ 0, 2, 4 }, hashes) |index, digest| {
        const c = cases[index];
        var r = c.request(index + 1);
        f.seed(c, r.shape);
        var hash = Sha256.init(.{});
        for (f.data(r.shape)) |bytes| hash.update(bytes);
        try testing.expectEqualStrings(digest, &std.fmt.bytesToHex(hash.finalResult(), .lower));
        try ref.compute(f, r);
        for (0..16) |h| try testing.expectApproxEqAbs(@as(f64, tags[h / 4]), ref.output[h * 128 + 1], 2e-11);
        const t = &ref.trace;
        switch (c.pattern) {
            .full => {
                try testing.expect(t.count == 4 and t.hvx_dots == 98 * 16 and t.k_fences == 5 and t.v_bytes == 99 * 2048);
                try testing.expect(t.tiles[0].spans[0].bytes == 11 * 2048 and t.tiles[3].masks[0] == 3);
                try testing.expectEqual(State{ .maximum = -2, .mass = 32, .numerator = 32 }, t.tiles[0].states[0]);
                const e = @exp(@as(f64, -1));
                const mass = 32 * (e * e * e + e * e + e) + 2;
                const sum = 32 * (e * e * e + 2 * e * e + 3 * e) + 8;
                try testing.expect(near(mass, t.tiles[3].states[0].mass) and near(sum, t.tiles[3].states[0].numerator));
                try testing.expectApproxEqAbs(sum / mass, ref.output[0], 2e-11);
                try testing.expect(near(e, ref.stages[2].p_read));
            },
            .sliding => {
                try testing.expect(t.count == 8 and t.tiles[0].first == 332 and t.tiles[1].first == 396 and t.tiles[7].first == 588);
                try testing.expect(t.tiles[0].masks[0] & 3 == 2 and t.tiles[7].masks[0] == 1 and t.k_fences == 9);
                try testing.expect(ref.stages[0].logits[1] != ref.stages[0].logits[2] and ref.stages[0].weights[1] != ref.stages[0].weights[2]);
            },
            .one => try testing.expect(t.count == 1 and t.hvx_dots == 16 and ref.output[0] == 1),
        }
        const forward = ref.output;
        const tail = t.tiles[t.count - 1].first;
        r.reverse = 1;
        try ref.compute(f, r);
        try testing.expectEqual(tail, t.tiles[0].first);
        const last = t.tiles[t.count - 1].states[0];
        try testing.expect(near(forward[0], last.numerator / last.mass));
        for (forward, ref.output) |x, y| try testing.expectApproxEqAbs(x, y, 2e-11);
    }
}

test "C3.HVX rejects stale V/P, incorrect QK, missing rescale, wrong path, dirty denials and guard writes" {
    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    const ref = try testing.allocator.create(Reference);
    defer testing.allocator.destroy(ref);
    const r = cases[0].request(1);
    f.seed(cases[0], r.shape);
    try ref.compute(f, r);
    const want = &ref.stages[0];
    const bits = ref.trace.tiles[0].masks[0];
    // Issue #26759 shape: completion for a different operation is mistaken
    // for the pending PV reader. Bank 0's V or P comes from tile 2 instead.
    var bad = want.*;
    bad.v_read = ref.stages[2].v_read;
    try testing.expectError(error.StaleV, checkStage(bits, want, &bad));
    bad = want.*;
    bad.p_read = ref.stages[2].p_read;
    try testing.expectError(error.StaleP, checkStage(bits, want, &bad));
    bad = want.*;
    bad.logits[1] += 1;
    try testing.expectError(error.QK, checkStage(bits, want, &bad));
    bad = want.*;
    bad.weights[2] = std.math.nan(f32);
    try testing.expectError(error.Probability, checkStage(bits, want, &bad));
    var t = ref.trace;
    t.tiles[1].states[0].mass = 64;
    try testing.expectError(error.OnlineSoftmax, checkTrace(&ref.trace, &t));
    t = ref.trace;
    t.tiles[1].states[0].numerator = 96;
    try testing.expectError(error.PV, checkTrace(&ref.trace, &t));
    t = ref.trace;
    t.v_fences -= 1;
    try testing.expectError(error.WrongWork, checkTrace(&ref.trace, &t));
    // Both changes are inside the numerical budget but not bitwise repeats.
    const expected: [q_width]f32 = @splat(0);
    var changed = expected;
    changed[127] = -0.0;
    try testing.expectError(error.ScheduleDrift, checkFixed(&expected, &changed, &ref.trace, &ref.trace));
    t = ref.trace;
    t.tiles[0].states[0].mass += 0x1p-18;
    try checkTrace(&ref.trace, &t);
    try testing.expectError(error.ScheduleDrift, checkFixed(&expected, &expected, &ref.trace, &t));
    var reply = std.mem.zeroes(Reply);
    reply.base.version = 1;
    reply.base.sequence = 1;
    reply.base.status = invalid;
    reply.semantic.timeline.stored = 1;
    try testing.expectError(error.DirtyRejection, checkPipe(r, invalid, ref, &reply));
    reply.base.status = 0;
    reply.base.arch = 75;
    reply.base.kernel_id = sync_id;
    try testing.expectError(error.WrongPath, checkPipe(r, 0, ref, &reply));
    reply.base.kernel_id = pipe_id;
    reply.base.planned = pipe_plan;
    reply.base.alignment = 128;
    reply.base.grant = 1 << 20;
    reply.base.usable = pipe_plan;
    reply.selected = pipe_id;
    reply.fallback = 1;
    try testing.expectError(error.WrongPath, checkPipe(r, 0, ref, &reply));
    reply.base.release_rc = -1;
    try testing.expectError(error.DirtyTeardown, checkPipe(r, 0, ref, &reply));
    var page: [257]u8 = @splat(0xff);
    page[129] = 0;
    try testing.expectError(error.GuardChanged, checkGuards(&page, 1));
}

test "C3.HVX rejects alternating-only schedules, early reuse, missing visibility, cancellation and VTCM release races" {
    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    const ref = try testing.allocator.create(Reference);
    defer testing.allocator.destroy(ref);
    var r = cases[0].request(1);
    f.seed(cases[0], r.shape);
    try ref.compute(f, r);
    const t = &ref.trace;
    var seed: u32 = 0x26759;
    var hash = Sha256.init(.{});
    var line: Timeline = undefined;
    var m: Measured = undefined;
    var spectrum = HoldSpectrum{};
    var constant = HoldSpectrum{};
    for (0..repeats) |_| {
        const holds = jitter(&seed);
        hash.update(std.mem.asBytes(&holds));
        r.write_us = holds[0];
        r.read_us = holds[1];
        eventVector(r, t, &line, &m);
        try requireOverlap(try checkTimeline(r, t, &line, &m));
        spectrum.observe(&m);
        var stalled = m;
        stalled.write_end = stalled.write_begin + 64;
        stalled.read_end = stalled.read_begin + 64;
        constant.observe(&stalled);
        m.read_end -= 1;
        try testing.expectError(error.MissingDelay, checkTimeline(r, t, &line, &m));
    }
    try spectrum.check();
    try testing.expectError(error.ConstantTiming, constant.check());
    try testing.expectEqualStrings("bc420f1bf2aaad6bbdb1a8b672cbd1fc1e913c0cadde4d690ebe135f08cf3192", &std.fmt.bytesToHex(hash.finalResult(), .lower));
    eventVector(r, t, &line, &m);
    var bad = line;
    bad.tiles[2].begin = line.tiles[0].groups[3].read;
    try testing.expectError(error.ReaderStillLive, checkTimeline(r, t, &bad, &m));
    bad = line;
    bad.tiles[2].generation = 1;
    try testing.expectError(error.WrongGeneration, checkTimeline(r, t, &bad, &m));
    bad = line;
    bad.tiles[0].completed_heads = 0x0fff;
    try testing.expectError(error.MissingReader, checkTimeline(r, t, &bad, &m));
    bad = line;
    bad.tiles[0].groups[2].read = bad.tiles[0].groups[2].p_visible;
    try testing.expectError(error.ReadBeforeVisible, checkTimeline(r, t, &bad, &m));
    bad = line;
    bad.tiles[1].v_control &= 0x7fffffff;
    try testing.expectError(error.UnfencedDMA, checkTimeline(r, t, &bad, &m));
    bad = line;
    bad.reuse_blocked = 0;
    try testing.expectError(error.ReuseNotBlocked, checkTimeline(r, t, &bad, &m));
    bad = line;
    bad.read_blocked = 0;
    try testing.expectError(error.LateWriteNotBlocked, checkTimeline(r, t, &bad, &m));
    bad = line;
    bad.tiles[1].issue = bad.tiles[0].fenced;
    try testing.expectError(error.NotPrefetched, checkTimeline(r, t, &bad, &m));
    for (&m.polls) |*poll| poll.after = 0;
    try testing.expectError(error.NoMeasuredOverlap, requireOverlap(try checkTimeline(r, t, &line, &m)));
    for ([_]u32{ 1, 2 }) |stop| {
        r.stop = stop;
        try ref.compute(f, r);
        eventVector(r, t, &line, &m);
        _ = try checkTimeline(r, t, &line, &m);
        bad = line;
        bad.stop = line.tiles[0].fenced;
        try testing.expectError(error.StopNotInFlight, checkTimeline(r, t, &bad, &m));
        bad = line;
        bad.drained = line.tiles[1].visible;
        try testing.expectError(error.EarlyRelease, checkTimeline(r, t, &bad, &m));
        bad = line;
        bad.stored = 502;
        try testing.expectError(error.PartialOutput, checkTimeline(r, t, &bad, &m));
    }
}

const Buffers = [7][]align(128) u8;
fn arg(b: []u8, len: usize) probe.RemoteArg {
    return .{ .buf = .{ .pv = b.ptr, .nLen = len } };
}
const Rpc = struct {
    api: probe.Api,
    handle: u64,
    b: Buffers,

    fn invoke(rpc: *const Rpc, c: Case, r: *const Request, f: *const Fixture, pipe: bool) !void {
        const b = rpc.b;
        const data = f.data(r.shape);
        const request: []const u8 = if (pipe) std.mem.asBytes(r) else std.mem.asBytes(&r.shape);
        const reply_len: usize = if (pipe) @sizeOf(Reply) else @sizeOf(Base);
        const method: u32 = if (pipe) pipe_method else sync_method;
        const n = c.lengths(r.shape);
        for (b) |page| @memset(page, 0xff);
        @memcpy(b[0][0..request.len], request);
        for (data, b[1..5]) |src, page| @memcpy(page[guard..][0..src.len], src);
        var args = [_]probe.RemoteArg{
            arg(b[0], request.len), arg(b[1], n[0]), arg(b[2], n[1]), arg(b[3], n[2]),
            arg(b[4], n[3]), arg(b[5], reply_len), arg(b[6], n[4]),
        };
        const rc = rpc.api.remote_handle64_invoke(rpc.handle, method, &args);
        if (rc != 0) print("C3.HVX method=0x{x:0>8} seq={d} rows={d} slots={d} request={d} reply={d} rc={d} expected=0\n", .{
            method, r.shape.sequence, r.shape.rows, r.shape.slots, request.len, reply_len, rc,
        });
        if (!std.mem.eql(u8, b[0][0..request.len], request) or !std.mem.allEqual(u8, b[0][request.len..], 0xff) or
            !std.mem.allEqual(u8, b[5][reply_len..], 0xff)) return error.ControlChanged;
        for (data, b[1..5]) |src, page| {
            try checkGuards(page, src.len);
            if (!std.mem.eql(u8, src, page[guard..][0..src.len])) return error.InputChanged;
        }
        try checkGuards(b[6], data[0].len);
        if ((rc != 0 or c.status != 0) and !std.mem.allEqual(u8, b[6], 0xff)) return error.PartialOutput;
        if (rc == 1 and pipe and r.shape.sequence == 1) return error.C3HvxPipelineMethodUnsupportedOrRejected;
        if (rc != 0) return error.InvokeFailed;
    }

    fn output(rpc: *const Rpc) *const [q_width]f32 {
        return @ptrCast(rpc.b[6][guard..][0 .. q_width * 4]);
    }
};

fn run(rpc: *const Rpc) !void {
    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    const ref = try testing.allocator.create(Reference);
    defer testing.allocator.destroy(ref);
    const reply: *const Reply = @ptrCast(rpc.b[5].ptr);
    const out = rpc.output();
    var control_trace: Trace = undefined;
    var control_out: [q_width]f32 = undefined;
    for (cases, 1..) |c, seq| {
        const r = c.request(seq);
        f.seed(c, r.shape);
        if (c.status == 0) {
            // Same handle, mappings, sequence, complete C2 prefix and data.
            var forward = r;
            forward.reverse = 0;
            try ref.compute(f, forward);
            try rpc.invoke(c, &r, f, false);
            try checkBase(r.shape, 0, false, &reply.base);
            try checkTrace(&ref.trace, &reply.base.trace);
            try checkOutput(ref, &reply.base.trace, out);
            control_trace = reply.base.trace;
            control_out = out.*;
            print("C3.HVX control method=10 rc=0 seq={d} status=0 arch=75 kernel=ATN1 plan={d} grant={d} K/V={d}/{d} fences={d}/{d} dots={d} guard_bad=0 release=0 FP64=ok\n", .{
                seq, reply.base.planned, reply.base.grant, control_trace.k_bytes, control_trace.v_bytes, control_trace.k_fences, control_trace.v_fences, control_trace.hvx_dots,
            });
        }
        if (c.status == cancelled or c.status == release_requested or (c.status == 0 and c.reverse == 1)) try ref.compute(f, r);
        try rpc.invoke(c, &r, f, true);
        const overlaps = try checkPipe(r, c.status, ref, reply);
        const b = &reply.base;
        print("C3.HVX method=11 seq={d} status={d} selected=0x{x} kernel=0x{x} reverse={d} grant={d} plan={d} K/V={d}/{d} dots={d} busy_pairs={d} guard_bad={d} release={d}\n", .{
            seq, b.status, reply.selected, b.kernel_id, r.reverse, b.grant, b.planned, b.trace.k_bytes, b.trace.v_bytes, b.trace.hvx_dots, overlaps, b.guard_mismatches, b.release_rc,
        });
        if (b.trace.count != 0) {
            const line = &reply.semantic.timeline;
            const m = &reply.measured;
            for (0..b.trace.count) |i| {
                const e = line.tiles[i];
                const p = m.polls[i];
                print("  tile={d} first={d} bank={d}:{d} write/issue/visible={d}/{d}/{d} done=0x{x} compute/four={d}/{d} dm0={d}/{d} dots={d} P/read/done[3]={d}/{d}/{d} readers=0x{x} fence={d}\n", .{
                    i, b.trace.tiles[i].first, e.bank, e.generation, e.begin, e.issue, e.visible, e.v_control, e.compute, e.first_four, p.before, p.after, p.dots,
                    e.groups[3].p_visible, e.groups[3].read, e.groups[3].done, e.completed_heads, e.fenced,
                });
            }
            print("  held_us={d}/{d} blocked={d}/{d} stop={d} drain/guard/store/unlock/release={d}/{d}/{d}/{d}/{d}\n", .{
                m.write_end - m.write_begin, m.read_end - m.read_begin, line.read_blocked, line.reuse_blocked, line.stop, line.drained, line.guarded, line.stored, line.unlocked, line.released,
            });
        }
        if (c.status != 0) continue;
        try checkOutput(ref, &b.trace, out);
        if (seq == 1) try requireOverlap(overlaps);
        if (r.reverse == 0) {
            try checkFixed(&control_out, out, &control_trace, &b.trace);
        } else {
            for (control_out, out) |x, y| if (!near(x, y)) return error.ReductionDrift;
        }
    }

    // The final control was full, forward. Reuse those exact wire inputs and
    // FP64 oracle. Exclude only measurements and the RPC/resource envelope
    // from bitwise comparison, never stage values or ownership events.
    var fixed: Semantic = undefined;
    var seed: u32 = 0x26759;
    var busy: usize = 0;
    var spectrum = HoldSpectrum{};
    for (0..repeats) |i| {
        const holds = jitter(&seed);
        const c = Case{ .write_us = holds[0], .read_us = holds[1] };
        const r = c.request(cases.len + i + 1);
        errdefer print("C3.HVX failed run={d} seq={d} holds={d}/{d}\n", .{ i, r.shape.sequence, r.write_us, r.read_us });
        try rpc.invoke(c, &r, f, true);
        const pairs = try checkPipe(r, 0, ref, reply);
        busy += pairs;
        try checkFixed(&control_out, out, &control_trace, &reply.base.trace);
        if (i == 0) fixed = reply.semantic else if (!same(&fixed, &reply.semantic)) return error.TraceDrift;
        const m = &reply.measured;
        spectrum.observe(m);
        print("C3.HVX run={d} seq={d} requested_us={d}/{d} observed_us={d}/{d} busy_pairs={d} elapsed_us={d} bits=ok\n", .{
            i, r.shape.sequence, r.write_us, r.read_us, m.write_end - m.write_begin, m.read_end - m.read_begin, pairs, m.total_us,
        });
    }
    try requireOverlap(busy);
    try spectrum.check();
    var hash = Sha256.init(.{});
    hash.update(std.mem.asBytes(&control_out));
    hash.update(std.mem.asBytes(&control_trace));
    hash.update(std.mem.asBytes(&fixed));
    print("C3.HVX runs={d} seed=0x26759 busy_pairs={d} bitwise_output_trace_sha256={s}\n", .{ repeats, busy, std.fmt.bytesToHex(hash.finalResult(), .lower) });
}

test "C3.HVX forced cDSP pipeline vs method 10, hardware overlap, fenced reuse, stops and 1000 jittered calls" {
    const path = testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    probe.installWatchdog(); // _exit(124): no retry or free of live mappings on a hung RPC
    _ = std.c.alarm(60);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    const api = probe.Api.bind(&lib) orelse return error.MissingFastRpc;
    const alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem;
    const free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem;
    if (!api.enableUnsigned()) return error.UnsignedSession;
    if ((api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
    const q_bytes = 2 * guard + 2 * q_width * 4;
    const kv_bytes = 2 * guard + (max_slots + 1) * kv_width * 4;
    const sizes = [_]usize{ @sizeOf(Request), q_bytes, kv_bytes, kv_bytes, 2 * guard + 2 * (max_slots + 1), @sizeOf(Reply), q_bytes };
    var buffers: Buffers = undefined;
    var allocated: usize = 0;
    defer for (buffers[0..allocated]) |page| free(page.ptr);
    for (&buffers, sizes) |*page, size| {
        const bytes = std.mem.alignForward(usize, size, 4096);
        const p = alloc(25, 1, bytes) orelse return error.DmaAllocationFailed;
        if (@intFromPtr(p) % 128 != 0) {
            free(p);
            return error.DmaAlignment;
        }
        page.* = @as([*]align(128) u8, @ptrCast(@alignCast(p)))[0..bytes];
        allocated += 1;
    }
    var handle: u64 = 0;
    if (api.remote_handle64_open(probe.uri, &handle) != 0) return error.OpenFailed;
    const result = run(&.{ .api = api, .handle = handle, .b = buffers });
    const close_rc = api.remote_handle64_close(handle);
    print("C3.HVX close_rc={d}\n", .{close_rc});
    try testing.expectEqual(@as(c_int, 0), close_rc);
    try result;
}
