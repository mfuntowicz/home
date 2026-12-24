//! C3.FP16 (C2.GREEN ecbd33ee1ddd, A3.FP16.GREEN a4be28587bbf):
//! zig test tools/ai/c3_fp16_probe.zig dsp/hexagon/hmx/hmx_probe.c -lc -dynamic -O Debug --test-filter C3.FP16
//! Also run ReleaseSafe. Link the real portable dispatcher, not a simulator.
//! DSP_LIBRARY_PATH additionally opts into the trusted provider-free cDSP.
//! Method 13 is a synchronous, one-bank comparator; no pipeline, persistent
//! grant, CPU/HVX product fallback, speedup or integration claim. C2 method 10
//! on identical FP32 inputs is a separate control, never the numerical oracle.
const std = @import("std");
const testing = std.testing;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const probe = @import("hmx_probe.zig");
const c1 = @import("attention_reference.zig");

const method = 0x0d050200;
const kernel = 0x31414648; // HFA1: publish only after both products, drain and teardown
const control_method = 0x0a050200;
const control_id = 0x314e5441; // ATN1
const invalid = 30;
const empty = 31;
const insufficient = 32;
const cancelled = 33;
const released = 34;
const numeric = 4;
const unsupported = 17; // HOME_HMX_HAP_UNSUPPORTED on non-Hexagon hosts
const guard = 128;
const poison = 0xff;
const max_rows = 4;
const max_slots = 384;
const max_tiles = max_slots / 32;
const q_width = 16 * 128;
const kv_width = 4 * 128;
const repeats = 1000;
const jitter_seed = 0xf16759;
// One fixed, 2048-aligned VTCM plan in 2 KiB units: leading guard + worker,
// FP32 K/V panel, four groups of four packed Q slabs, FP32 numerator/O,
// FP32 scores, packed K-or-V/P/product/bias, then max/mass/correction + guard.
// Both edge guards are 128 bytes. Bound every address by min(grant, cap).
const plan = 2048 * (1 + 64 + 16 + 16 + 1 + 4 + 1);

// C2 tensor ABI: disjoint 128-aligned [request,Q,K,V,mask] -> [reply,O].
// nLen includes two 128-byte guards only for tensors. Dense FP32 post-RoPE
// Q/O [rows,16,128], K/V [slots,4,128] in ring order. Byte mask [rows,slots]
// is chronological, 1 permits subject to causality and window (0 or 256,
// self inclusive). The whole oldest prefix/window must still be resident.
const Shape = extern struct {
    version: u32 = 1,
    sequence: u32 = 0,
    rows: u32 = 1,
    slots: u32 = 1,
    query_start: u32 = 0,
    key_start: u32 = 0,
    first_slot: u32 = 0,
    window: u32 = 0,
    tile: u32 = 32,
    scratch_cap: u32 = plan,
    scale: f32 = 1, // finite, 0 < scale <= 1
};
// Reverse changes only the traversal of nonempty tiles. Holds (0..64 us)
// require at least two such tiles. Stop 1/2 injects cancellation/VTCM release
// during the delayed final reader of tile 0; both holds must be active.
const Request = extern struct { shape: Shape, reverse: u32, write_us: u32, read_us: u32, stop: u32 };
const Span = extern struct { offset: u32, bytes: u32 };
const State = extern struct { maximum: f32, mass: f32, correction: f32, pv: f32, numerator: f32 };
// For row 0, head 0: first visible key's four widened K32 readouts, all
// scaled logits and actual packed unnormalized P bits. Masked entries +0.
// At the last group's PV issue, tap packed V[3,127] and P[15] for the first
// permitted key of the first active row (after any delay, not at staging).
const Stage = extern struct { partials: [4]f32, logits: [32]f32, p: [32]u16, v_read: u16, p_read: u16 };
const Tile = extern struct {
    first: u32, spans: [2]Span, masks: [4]u32,
    states: [4]State, // head 0, lane 0; no contribution carries max/mass/numerator only
    stage: Stage,
};
const Work = extern struct {
    k_bytes: u32, v_bytes: u32, k_fences: u32, v_fences: u32,
    count: u32, qk_drains: u32, pv_drains: u32, checked: u32,
};
const Result = extern struct { work: Work, tiles: [max_tiles]Tile };
// Actual event ordinals on the locking thread. Each row contributes four
// consumers per group. Visible follows every DMA DONE/wait + syncht. Fence
// each HMX readout before inspecting or reusing its inputs/output. The two
// blocked probes must exercise the actual bank's read/overwrite interlocks.
const Group = extern struct { qk_issue: u32, qk_done: u32, p_visible: u32, pv_issue: u32, pv_done: u32 };
const Events = extern struct { generation: u32, begin: u32, visible: u32, groups: [4]Group, readers: u32, fenced: u32 };
const Timeline = extern struct {
    tiles: [max_tiles]Events,
    read_blocked: u32, reuse_blocked: u32, stop: u32, drained: u32,
    guarded: u32, stored: u32, unlocked: u32, released: u32,
};
// Fresh A3 v2 power/clock vote, CRM with HMX, primary HMX lock only. Report
// a validated nonzero context as 1, never a handle. release_rc covers CRM.
const Resources = extern struct {
    grant: u32, alignment: u32, usable: u32, planned: u32, context_valid: u32,
    power_rc: i32, dcvs_rc: i32, hvx_power_rc: i32, hmx_v2_rc: i32, attr_rc: i32, vtcm_rc: i32,
    hvx_lock: i32, hmx_lock: i32, hmx_unlock: i32, hvx_unlock: i32,
    release_rc: i32, hmx_down: i32, hvx_down: i32, destroy_rc: i32,
    guard_bad: u32, padding_bad: u32,
};
// Diagnostic HAP us, not promotion timing. Total from valid request through
// release. Disjoint accumulated spans: acquire+lock; transfer through fence;
// FP16 conversion/packing; QK through drain; softmax; PV through FP32 add;
// divide + guarded store; unlock + release. Holds are separate elapsed offsets.
const Timing = extern struct {
    setup: u32, dma: u32, pack: u32, qk: u32, softmax: u32, pv: u32, normalize: u32, teardown: u32,
    total: u32, write_begin: u32, write_end: u32, read_begin: u32, read_end: u32,
};
const Reply = extern struct {
    version: u32, sequence: u32, status: u32, arch: u32, selected: u32, executed: u32, fallback: u32,
    resources: Resources, result: Result, timeline: Timeline, us: Timing,
};
const ControlTile = extern struct { first: u32, spans: [2]Span, masks: [4]u32, states: [4][3]f32 };
const Control = extern struct {
    version: u32, sequence: u32, status: u32, arch: u32, kernel_id: u32,
    grant: u32, alignment: u32, usable: u32, planned: u32,
    lock_rc: i32, unlock_rc: i32, release_rc: i32, guard_bad: u32,
    k_bytes: u32, v_bytes: u32, k_fences: u32, v_fences: u32, dots: u32, count: u32,
    tiles: [max_tiles]ControlTile,
};
comptime {
    if (plan != 210944 or @sizeOf(Shape) != 44 or @offsetOf(Shape, "scale") != 40 or
        @sizeOf(Request) != 60 or @offsetOf(Request, "reverse") != 44 or @sizeOf(Control) != 1084 or
        @sizeOf(State) != 20 or @sizeOf(Stage) != 212 or @sizeOf(Tile) != 328 or @sizeOf(Result) != 3968 or
        @sizeOf(Resources) != 84 or @sizeOf(Events) != 100 or @sizeOf(Timeline) != 1232 or @sizeOf(Timing) != 52 or
        @offsetOf(Reply, "result") != 112 or @offsetOf(Reply, "timeline") != 4080 or @sizeOf(Reply) != 5364)
        @compileError("C3.FP16 v1 ABI mismatch");
}

const Case = struct {
    pattern: enum { rise, mixed, full, window, one, pair, zero, dense } = .rise,
    reverse: u32 = 0,
    write_us: u32 = 0,
    read_us: u32 = 0,
    stop: u32 = 0,
    fault: enum {
        none, big_cap, short_cap, no_keys, version, zero_rows, many_rows, zero_slots, many_slots,
        slot, width, tile, scale, zero_scale, origin, history, overflow, past_end, mask_value,
        q_short, q_long, k_short, k_long, v_short, v_long, mask_short, mask_long, out_short, out_long,
        short_req, short_reply, misalign, alias, nan_q, inf_k, overflow_v, range_q, range_k, range_v, late_v,
    } = .none,

    fn request(c: Case, seq: usize) Request {
        const scale: f32 = 1.0 / @sqrt(128.0);
        var r: Shape = switch (c.pattern) {
            .rise => .{ .rows = 3, .slots = 67, .query_start = 64, .first_slot = 62 },
            .mixed => .{ .rows = 4, .slots = 293, .query_start = 588, .key_start = 300, .first_slot = 240, .window = 256, .scale = scale },
            .full, .window => .{ .rows = 4, .slots = 261, .query_start = 256, .first_slot = 259, .window = if (c.pattern == .window) 256 else 0, .scale = scale },
            .one => .{},
            .pair => .{ .rows = 2, .slots = 33, .query_start = 31, .first_slot = 19 },
            .zero => .{ .slots = 31, .query_start = 30, .first_slot = 15 },
            .dense => .{ .rows = 4, .slots = max_slots, .query_start = 380, .scale = scale },
        };
        r.sequence = @intCast(seq);
        switch (c.fault) {
            .version => r.version = 2,
            .zero_rows => r.rows = 0,
            .many_rows => r.rows = max_rows + 1,
            .zero_slots => r.slots = 0,
            .many_slots => r.slots = max_slots + 1,
            .slot => r.first_slot = r.slots,
            .width => r.window = 255,
            .tile => r.tile = 0x80000020,
            .scale => r.scale = @bitCast(@as(u32, 0x7fc00000)),
            .zero_scale => r.scale = 0,
            .origin => r.key_start = 1,
            .history => r.query_start = r.key_start + 254,
            .overflow => { r.key_start = 0xfffffef0; r.query_start = 0xffffffff; },
            .past_end => r.query_start = r.slots,
            .short_cap => r.scratch_cap -= 1,
            .big_cap => r.scratch_cap = 8 << 20,
            else => {},
        }
        return .{ .shape = r, .reverse = c.reverse, .write_us = c.write_us, .read_us = c.read_us, .stop = c.stop };
    }

    // null means dispatcher rc=1, no reply. Valid non-Hexagon requests must
    // be recognized (rc=0) but report unsupported, never simulated execution.
    fn status(c: Case) ?u32 {
        return switch (c.fault) {
            .short_req, .short_reply, .misalign, .alias => null,
            .no_keys => empty,
            .short_cap => insufficient,
            .nan_q, .inf_k, .overflow_v, .range_q, .range_k, .range_v, .late_v => numeric,
            .none, .big_cap => if (c.reverse > 1 or c.write_us > 64 or c.read_us > 64 or c.stop > 2 or
                (c.stop != 0 and (c.write_us == 0 or c.read_us == 0)) or
                (c.pattern == .one and (c.write_us != 0 or c.read_us != 0))) invalid else switch (c.stop) {
                1 => cancelled, 2 => released, else => 0,
            },
            else => invalid,
        };
    }

    fn lengths(c: Case, r: Shape) [7]u32 {
        const q = 2 * guard + r.rows * q_width * 4;
        const kv = 2 * guard + r.slots * kv_width * 4;
        var n = [_]u32{ @sizeOf(Request), q, kv, kv, 2 * guard + r.rows * r.slots, @sizeOf(Reply), q };
        switch (c.fault) {
            .short_req => n[0] -= 1,
            .q_short => n[1] -= 1,
            .q_long => n[1] += 1,
            .k_short => n[2] -= 1,
            .k_long => n[2] += 1,
            .v_short => n[3] -= 1,
            .v_long => n[3] += 1,
            .mask_short => n[4] -= 1,
            .mask_long => n[4] += 1,
            .short_reply => n[5] -= 1,
            .out_short => n[6] -= 1,
            .out_long => n[6] += 1,
            else => {},
        }
        return n;
    }
};
const cases = [_]Case{
    .{}, .{ .reverse = 1 }, .{ .pattern = .mixed }, .{ .pattern = .mixed, .reverse = 1 },
    .{ .pattern = .full }, .{ .pattern = .window }, .{ .pattern = .one }, .{ .pattern = .pair },
    .{ .pattern = .zero }, .{ .pattern = .dense, .fault = .big_cap },
    .{ .write_us = 64 }, .{ .read_us = 64 }, .{ .write_us = 17, .read_us = 51, .stop = 1 }, .{},
    .{ .write_us = 57, .read_us = 9, .stop = 2 }, .{},
    .{ .pattern = .one, .fault = .short_cap }, .{ .pattern = .mixed, .fault = .short_cap },
    .{ .fault = .no_keys }, .{ .pattern = .window, .fault = .no_keys },
    .{ .pattern = .one, .fault = .version }, .{ .pattern = .one, .fault = .zero_rows },
    .{ .pattern = .one, .fault = .many_rows }, .{ .pattern = .one, .fault = .zero_slots },
    .{ .pattern = .one, .fault = .many_slots }, .{ .pattern = .one, .fault = .slot },
    .{ .pattern = .one, .fault = .width }, .{ .pattern = .one, .fault = .tile },
    .{ .pattern = .one, .fault = .scale }, .{ .pattern = .one, .fault = .zero_scale },
    .{ .fault = .origin }, .{ .pattern = .mixed, .fault = .history }, .{ .pattern = .mixed, .fault = .overflow },
    .{ .pattern = .one, .fault = .past_end }, .{ .pattern = .window, .fault = .mask_value },
    .{ .pattern = .one, .fault = .q_short }, .{ .pattern = .one, .fault = .q_long },
    .{ .pattern = .one, .fault = .k_short }, .{ .pattern = .one, .fault = .k_long },
    .{ .pattern = .one, .fault = .v_short }, .{ .pattern = .one, .fault = .v_long },
    .{ .pattern = .one, .fault = .mask_short }, .{ .pattern = .one, .fault = .mask_long },
    .{ .pattern = .one, .fault = .out_short }, .{ .pattern = .one, .fault = .out_long },
    .{ .pattern = .one, .fault = .short_req }, .{ .pattern = .one, .fault = .short_reply },
    .{ .pattern = .one, .fault = .misalign }, .{ .pattern = .one, .fault = .alias },
    .{ .pattern = .one, .fault = .nan_q }, .{ .pattern = .one, .fault = .inf_k },
    .{ .pattern = .one, .fault = .overflow_v }, .{ .pattern = .one, .fault = .range_q },
    .{ .pattern = .one, .fault = .range_k }, .{ .pattern = .one, .fault = .range_v },
    .{ .fault = .late_v }, .{ .reverse = 2 }, .{ .write_us = 65 }, .{ .read_us = 65 },
    .{ .write_us = 1, .read_us = 1, .stop = 3 }, .{ .stop = 1 }, .{ .pattern = .one, .write_us = 1 }, .{},
};

fn num(i: usize) f32 {
    return @floatFromInt(i);
}
fn perturb(x: f32) f32 {
    return if (@abs(x) >= 0.125) x + std.math.copysign(@as(f32, 0x1p-16), x) else x;
}
const tags = [_]f32{ 1.25, -2.5, 3.75, -4.5 };
const Fixture = struct {
    // The extra row/slot is only for exactly sized malformed inputs.
    q: [(max_rows + 1) * q_width]f32,
    k: [(max_slots + 1) * kv_width]f32,
    v: [(max_slots + 1) * kv_width]f32,
    mask: [(max_rows + 1) * (max_slots + 1)]u8,

    fn data(f: *const Fixture, r: Shape) [4][]const u8 {
        return .{ std.mem.sliceAsBytes(f.q[0 .. r.rows * q_width]), std.mem.sliceAsBytes(f.k[0 .. r.slots * kv_width]), std.mem.sliceAsBytes(f.v[0 .. r.slots * kv_width]), f.mask[0 .. r.rows * r.slots] };
    }

    fn seed(f: *Fixture, c: Case, r: Shape) void {
        for (0..r.rows) |row| {
            for (0..16) |h| {
                const q = f.q[row * q_width + h * 128 ..][0..128];
                @memset(q, 0);
                switch (c.pattern) {
                    .rise => {
                        if (h == 0) { @memset(q[0..32], 8); @memset(q[64..96], 8); }
                        @memset(q[32..48], ([_]f32{ 1, -1, 0.5, 2 })[h % 4]);
                    },
                    .mixed, .dense => for (q, 0..) |*x, l| {
                        x.* = perturb((num((row * 17 + h * 13 + l * 7 + l * h % 17) % 29) - 14) / 32);
                    },
                    else => {},
                }
            }
            for (0..r.slots) |i| {
                var allow = switch (c.pattern) {
                    .rise => switch (row) {
                        0 => i == 0 or i == 31 or i == 32 or i >= 63,
                        1 => i == 0 or i == 31 or i == 64 or i == 65,
                        else => i == 66,
                    },
                    .mixed => (i < 64 or i >= 96) and (row != 0 or i >= 96) and (i + 3 * row) % 11 != 5,
                    else => true,
                };
                if (c.fault == .no_keys and row == 1) allow = c.pattern == .window and (i == 0 or i == 260);
                f.mask[row * r.slots + i] = @intFromBool(allow);
            }
        }
        for (0..r.slots) |i| {
            const slot = (r.first_slot + i) % r.slots;
            for (0..4) |g| {
                const k = f.k[slot * kv_width + g * 128 ..][0..128];
                const v = f.v[slot * kv_width + g * 128 ..][0..128];
                @memset(k, 0);
                for (v, 0..) |*x, l| x.* = (num((i * 13 + g * 7 + l * 19 + l * i % 17) % 37) - 18) / 16;
                v[1] = tags[g];
                v[127] = num(i + 1) / 128;
                switch (c.pattern) {
                    .rise => {
                        // QK: (2048 + 1) - 2048 must be 1, not a half-accumulated 0.
                        if (g == 0) { @memset(k[0..32], 8); @memset(k[64..96], -8); }
                        const score: f32 = switch (i) { 0, 31 => 0, 32, 63 => 1, 64 => 2, 65 => 80, 66 => -80, else => 7 };
                        // Split each score across 16 exact dyadic products in
                        // K32 slab 1. Keep the ±80 logits without |K| > 8.
                        @memset(k[32..48], (score + num(i % 5 * g) / 8) / 16);
                        v[0] = switch (i) { 0 => 1, 31 => 3, 32 => 4, 63 => 6, 64 => 9, 65 => -9, 66 => 7, else => 40 };
                    },
                    .mixed, .dense => {
                        for (k, 0..) |*x, l| x.* = perturb((num((i * 19 + g * 23 + l * 5 + i * l % 13) % 31) - 15) / 32);
                        v[0] = num(1 + i % 9 + g) / 16;
                        for (v[2..127]) |*x| x.* = perturb(x.*);
                    },
                    .full, .window, .pair => {
                        v[0] = num(i);
                        for (1..4) |j| v[j + 1] = if (i == j) 64 * num(i) else 0;
                        // PV: 4096 + 1 - 4096 across three panels; also distinguish
                        // FP32 normalization from a final cast through binary16.
                        v[5] = if (i >= 8 and i < 16) 512 else if (i == 32) 1 else if (i >= 64 and i < 72) -512 else 0;
                        v[6] = 0;
                    },
                    .one => { v[0] = 1 + 0x1p-11; v[2] = 1 + 3 * 0x1p-11; v[3] = -v[2]; },
                    .zero => @memset(v, 0),
                }
            }
        }
        switch (c.fault) {
            .mask_value => f.mask[r.rows * r.slots - 1] = 2,
            .nan_q => f.q[q_width - 1] = @bitCast(@as(u32, 0x7fc00000)),
            .inf_k => f.k[kv_width - 1] = -std.math.inf(f32),
            .overflow_v => f.v[kv_width - 1] = 65520,
            .range_q => f.q[q_width - 1] = -8.125,
            .range_k => f.k[kv_width - 1] = 8.125,
            .range_v => f.v[kv_width - 1] = -513,
            .late_v => f.v[62 * kv_width - 1] = std.math.inf(f32), // chronological key 66
            else => {},
        }
    }
};

fn half(x: f64) f64 {
    return @as(f16, @floatCast(x));
}
fn bits16(x: f64) u16 {
    return @bitCast(@as(f16, @floatCast(x)));
}
// Freeze only the numerical boundaries observable with A3's cvt.hf, not an
// assumption about native HMX accumulator bits. Finite |Q,K| <= 8, |V| <= 512
// bound each 32-term readout by 2048 or 16384. Convert operands and readouts
// RNE, pad unused rows/keys with +0. Four K32 products per KV group, widened
// and summed in FP32 before scale. Use FP32 exp/max/mass (unrounded P for
// mass), binary16 P and V for four PV tiles, then FP32 rescale/add/divide.
// No FP16 store of the running numerator or output. The third, stage-specific
// model below projects only those half boundaries in otherwise FP64 math.
const Reference = struct {
    q: [max_rows * q_width]f64,
    k: [max_slots * kv_width]f64,
    v: [max_slots * kv_width]f64,
    mask: [max_rows * max_slots]bool,
    native: [max_rows * q_width]f64,
    projected: [max_rows * q_width]f64,
    result: Result,

    fn compute(ref: *Reference, f: *const Fixture, req: Request, expect_empty: bool) !void {
        const r = req.shape;
        const nq = r.rows * q_width;
        const nk = r.slots * kv_width;
        for (0..nq) |i| ref.q[i] = f.q[i];
        for (0..nk) |i| { ref.k[i] = f.k[i]; ref.v[i] = f.v[i]; }
        for (0..r.rows * r.slots) |i| ref.mask[i] = f.mask[i] == 1;
        const input = c1.Input{
            .query = ref.q[0..nq], .keys = ref.k[0..nk], .values = ref.v[0..nk], .mask = ref.mask[0 .. r.rows * r.slots],
            .query_heads = 16, .kv_heads = 4, .head_dim = 128, .scale = r.scale,
            .query_start = r.query_start, .key_start = r.key_start, .first_slot = r.first_slot,
            .window = if (r.window == 0) null else r.window,
        };
        // Both independently index, mask and normalize original FP32 inputs.
        var scratch: [max_slots]f64 = undefined;
        const dense = ref.native[0..nq];
        const tiled = ref.projected[0..nq];
        if (expect_empty) {
            try testing.expectError(error.EmptyMask, c1.dense(input, &scratch, dense));
            try testing.expectError(error.EmptyMask, c1.tiled(input, 32, tiled));
            return;
        }
        try c1.dense(input, &scratch, dense);
        try c1.tiled(input, 32, tiled);
        for (dense, tiled) |x, y| try testing.expectApproxEqAbs(x, y, 2e-11);
        for (ref.q[0..nq]) |*x| x.* = half(x.*);
        for (0..nk) |i| { ref.k[i] = half(ref.k[i]); ref.v[i] = half(ref.v[i]); }
        @memset(tiled, 0);
        ref.result = std.mem.zeroes(Result);
        var peak: [64]f64 = @splat(-std.math.inf(f64));
        var mass: [64]f64 = @splat(0);
        const w = &ref.result.work;
        const tiles = (r.slots + 31) / 32;
        for (0..tiles) |index| {
            const begin: u32 = @intCast(32 * (if (req.reverse == 1) tiles - 1 - index else index));
            const end = @min(r.slots, begin + 32);
            const t = &ref.result.tiles[w.count];
            for (0..r.rows) |row| {
                const pos = r.query_start + row;
                for (begin..end) |i| {
                    const key = r.key_start + i;
                    if (key > pos or (r.window != 0 and pos - key >= r.window) or f.mask[row * r.slots + i] != 1) continue;
                    t.masks[row] |= @as(u32, 1) << @intCast(i - begin);
                }
            }
            if (std.mem.allEqual(u32, &t.masks, 0)) continue;
            t.first = r.key_start + begin;
            const first = (begin + r.first_slot) % r.slots;
            const n = @min(end - begin, r.slots - first);
            t.spans[0] = .{ .offset = guard + first * 2048, .bytes = n * 2048 };
            if (n < end - begin) t.spans[1] = .{ .offset = guard, .bytes = (end - begin - n) * 2048 };
            for (t.spans) |s| {
                if (s.bytes == 0) continue;
                w.k_bytes += s.bytes;
                w.v_bytes += s.bytes;
                w.k_fences += 1;
                w.v_fences += 1;
            }
            w.count += 1;
            w.qk_drains += 16;
            w.pv_drains += 16;
            var tapped = false;
            for (0..r.rows) |row| {
                const bits = t.masks[row];
                for (0..16) |h| {
                    const index_h = row * 16 + h;
                    const base = index_h * 128;
                    const accum = tiled[base..][0..128];
                    const s = &t.states[row];
                    if (bits != 0) {
                        var logits: [32]f64 = undefined;
                        const prev = peak[index_h];
                        for (0..32) |i| {
                            if (bits >> @intCast(i) & 1 == 0) continue;
                            const slot = (begin + i + r.first_slot) % r.slots;
                            const key = slot * kv_width + h / 4 * 128;
                            var sum: f64 = 0;
                            for (0..4) |p| {
                                var part: f64 = 0;
                                for (p * 32 .. p * 32 + 32) |l| part += ref.q[base + l] * ref.k[key + l];
                                const product = half(part);
                                if (index_h == 0 and i == @ctz(bits)) t.stage.partials[p] = @floatCast(product);
                                sum += product;
                            }
                            logits[i] = sum * r.scale;
                            peak[index_h] = @max(peak[index_h], logits[i]);
                            if (index_h == 0) t.stage.logits[i] = @floatCast(logits[i]);
                        }
                        const alpha = @exp(prev - peak[index_h]);
                        mass[index_h] *= alpha;
                        var pv: [128]f64 = @splat(0);
                        for (0..32) |i| {
                            if (bits >> @intCast(i) & 1 == 0) continue;
                            const slot = (begin + i + r.first_slot) % r.slots;
                            const key = slot * kv_width + h / 4 * 128;
                            const weight = @exp(logits[i] - peak[index_h]);
                            mass[index_h] += weight;
                            if (index_h == 0) t.stage.p[i] = bits16(weight);
                            if (h == 15 and !tapped) {
                                t.stage.p_read = bits16(weight);
                                t.stage.v_read = bits16(ref.v[key + 127]);
                                tapped = true;
                            }
                            const p = half(weight);
                            for (&pv, ref.v[key..][0..128]) |*sum, value| sum.* += p * value;
                        }
                        for (accum, pv) |*sum, value| sum.* = sum.* * alpha + half(value);
                        if (h == 0) { s.correction = @floatCast(alpha); s.pv = @floatCast(half(pv[0])); }
                    }
                    if (h == 0 and mass[index_h] != 0) {
                        s.maximum = @floatCast(peak[index_h]);
                        s.mass = @floatCast(mass[index_h]);
                        s.numerator = @floatCast(accum[0]);
                    }
                }
            }
            if (req.stop != 0) return; // exactly one fully drained panel; never publish O
        }
        for (tiled, 0..) |*x, i| x.* /= mass[i / 128];
        w.checked = nq;
    }
};

fn zero(p: anytype) bool {
    return std.mem.allEqual(u8, std.mem.asBytes(p), 0);
}
fn same(a: anytype, b: *const @TypeOf(a.*)) bool {
    return std.mem.eql(u8, std.mem.asBytes(a), std.mem.asBytes(b));
}
fn near(want: f64, got: f32, abs: f64, rel: f64) bool {
    return std.math.isFinite(want) and std.math.isFinite(got) and @abs(want - got) <= abs + rel * @abs(want);
}
fn probability(want: u16, got: u16) bool {
    // One binary16 step for a possible expf midpoint crossing, never a sign,
    // negative zero, overflow, or a probability larger than one.
    return got <= 0x3c00 and @max(got, want) - @min(got, want) <= 1;
}
fn checkResult(want: *const Result, got: *const Result) !void {
    if (!same(&want.work, &got.work)) return error.WorkMismatch;
    for (&want.tiles, &got.tiles, 0..) |*a, *b, index| {
        if (index >= want.work.count) {
            if (!zero(b)) return error.ExtraTrace;
            continue;
        }
        if (a.first != b.first or !same(&a.spans, &b.spans)) return error.DmaRange;
        if (!same(&a.masks, &b.masks)) return error.Visibility;
        if (!same(&a.stage.partials, &b.stage.partials)) return error.QKPartial;
        for (0..32) |i| {
            if (a.masks[0] >> @intCast(i) & 1 == 0) {
                if (!zero(&b.stage.logits[i]) or b.stage.p[i] != 0) return error.MaskedWork;
                continue;
            }
            if (!near(a.stage.logits[i], b.stage.logits[i], 1e-5, 2e-6)) return error.QK;
            if (!probability(a.stage.p[i], b.stage.p[i])) return error.Probability;
        }
        if (a.stage.v_read != b.stage.v_read) return error.StaleV;
        if (!probability(a.stage.p_read, b.stage.p_read)) return error.StaleP;
        for (a.states, b.states, 0..) |x, y, row| {
            if (x.mass == 0) {
                if (!zero(&y)) return error.EmptyState;
                continue;
            }
            if (a.masks[row] == 0 and (!zero(&y.correction) or !zero(&y.pv))) return error.MaskedWork;
            if (!near(x.maximum, y.maximum, 1e-5, 2e-6) or !near(x.mass, y.mass, 1e-5, 2e-5) or
                !near(x.correction, y.correction, 1e-6, 2e-5)) return error.OnlineSoftmax;
            if (!near(x.pv, y.pv, 3e-4, 1.3e-3) or !near(x.numerator, y.numerator, 3e-4, 1.3e-3)) return error.PV;
        }
    }
}

const Metrics = struct { max_native: f64 = 0, max_projected: f64 = 0, worst_l2: f64 = 0, min_cosine: f64 = 1 };
fn checkOutput(c: Case, ref: *const Reference, actual: *const Result, out: []const f32) !Metrics {
    var metrics = Metrics{};
    const last = &actual.tiles[actual.work.count - 1];
    for (0..out.len / 128) |h| {
        const base = h * 128;
        const row = h / 16;
        var xx: f64 = 0;
        var xy: f64 = 0;
        var yy: f64 = 0;
        var dd: f64 = 0;
        for (out[base..][0..128], base..) |value, i| {
            const x = ref.native[i];
            const p = ref.projected[i];
            if (!std.math.isFinite(value)) return error.NonFiniteOutput;
            if (!near(x, value, 0.002, 0.003) or !near(p, value, 3e-4, 8e-4)) {
                print("C3.FP16 row={d} head={d} lane={d} native={d} projected={d} actual={d}\n", .{ row, h % 16, i % 128, x, p, value });
                return error.OutputMismatch;
            }
            const y: f64 = value;
            xx += x * x;
            xy += x * y;
            yy += y * y;
            dd += (x - y) * (x - y);
            metrics.max_native = @max(metrics.max_native, @abs(x - y));
            metrics.max_projected = @max(metrics.max_projected, @abs(p - y));
        }
        if (xx == 0) {
            if (yy != 0) return error.ZeroTensor;
        } else {
            if (yy == 0) return error.ZeroTensor;
            metrics.worst_l2 = @max(metrics.worst_l2, @sqrt(dd / xx));
            metrics.min_cosine = @min(metrics.min_cosine, xy / @sqrt(xx * yy));
        }
        if (c.pattern == .full or c.pattern == .window or c.pattern == .pair) {
            if (!near(ref.native[base + 5], out[base + 5], 0, 2e-7) or out[base + 6] != 0) return error.NarrowedAccumulator;
        }
        if (c.pattern == .one) for (out[base..][0..128], base..) |v, i| {
            if (v != ref.projected[i]) return error.HalfRounding;
        };
        if (h % 16 == 0) {
            const s = last.states[row];
            if (!(s.mass > 0) or !near(@as(f64, s.numerator) / s.mass, out[base], 1e-6, 2e-6)) return error.Normalization;
        }
    }
    if (metrics.worst_l2 > 0.002 or metrics.min_cosine < 0.99999) return error.HeadAccuracy;
    return metrics;
}

fn checkTimeline(req: Request, count: u32, line: *const Timeline) !void {
    var last: u32 = 0;
    for (&line.tiles, 0..) |*e, i| {
        if (i >= count) {
            if (!zero(e)) return error.ExtraTrace;
            continue;
        }
        if (e.generation != i + 1 or e.begin <= last) return error.PrematureReuse;
        if (e.visible <= e.begin) return error.UnfencedDMA;
        last = e.visible;
        for (e.groups, 0..) |g, j| {
            if (g.qk_issue <= last or g.qk_done <= g.qk_issue or g.p_visible <= g.qk_done or
                g.pv_issue <= g.p_visible or g.pv_done <= g.pv_issue) return error.UnfencedReader;
            if (i == 0 and j == 3) {
                if (req.write_us != 0) {
                    if (line.read_blocked <= g.qk_done or line.read_blocked >= g.p_visible) return error.LateWriteNotBlocked;
                } else if (line.read_blocked != 0) return error.SpuriousHold;
                if (req.read_us != 0) {
                    if (line.reuse_blocked <= g.p_visible or line.reuse_blocked >= g.pv_issue) return error.ReuseNotBlocked;
                } else if (line.reuse_blocked != 0) return error.SpuriousHold;
                if (req.stop != 0) {
                    if (line.stop <= line.reuse_blocked or line.stop >= g.pv_issue) return error.StopNotInFlight;
                } else if (line.stop != 0) return error.SpuriousStop;
            }
            last = g.pv_done;
        }
        if (e.readers != req.shape.rows * 16 or e.fenced <= last) return error.MissingReader;
        last = e.fenced;
    }
    if (line.drained <= last or line.guarded <= line.drained or line.unlocked <= line.guarded or line.released <= line.unlocked) return error.EarlyRelease;
    if (req.stop == 0) {
        if (line.stored <= line.guarded or line.stored >= line.unlocked) return error.UnfencedStore;
    } else if (line.stored != 0) return error.PartialOutput;
}
fn hold(requested: u32, begin: u32, end: u32, total: u32) !u32 {
    if (requested == 0) {
        if (begin != 0 or end != 0) return error.SpuriousHold;
    } else if (end < begin or end > total or end - begin < requested) return error.MissingDelay;
    return end - begin;
}
fn checkTiming(req: Request, t: Timing, rpc_ns: i96, count: u32) !void {
    const write = try hold(req.write_us, t.write_begin, t.write_end, t.total);
    const read = try hold(req.read_us, t.read_begin, t.read_end, t.total);
    if (read != 0 and t.read_begin < t.write_end) return error.OverlappingTimes;
    const sum = @as(u64, t.setup) + t.dma + t.pack + t.qk + t.softmax + t.pv + t.normalize + t.teardown + write + read;
    if (t.total == 0 or t.total > 5_000_000 or @as(i96, t.total) * 1000 > rpc_ns + 100_000 or
        sum > t.total or t.setup == 0 or t.teardown == 0 or (req.stop != 0 and t.normalize != 0)) return error.BadClock;
    // Tiny individual spans can round to zero on a 1 us timer.
    if (count >= 8 and (t.dma == 0 or t.pack == 0 or t.qk == 0 or t.softmax == 0 or t.pv == 0 or t.normalize == 0)) return error.MissingTiming;
}
fn checkEnvelope(r: Shape, status: u32, reply: *const Reply) !void {
    if (reply.version != 1 or reply.sequence != r.sequence) return error.StaleReply;
    if (reply.status != status) return error.DeviceStatus;
    if (status == invalid or status == empty or status == unsupported) {
        if (!std.mem.allEqual(u8, std.mem.asBytes(reply)[12..], 0)) return error.DirtyRejection;
        return;
    }
    if (reply.arch != 75 or reply.fallback != 0 or reply.selected != (if (status == insufficient) @as(u32, 0) else kernel) or
        reply.executed != (if (status == 0) @as(u32, kernel) else 0)) return error.WrongPath;
    const g = reply.resources;
    if (g.context_valid != 1 or g.planned != plan or g.grant < plan or g.grant > 8 << 20 or
        (g.alignment != 2048 and g.alignment != 4096) or g.usable != @min(g.grant, r.scratch_cap) or
        (g.usable < plan) != (status == insufficient)) return error.BadGrant;
    const lock: i32 = if (status == insufficient) -1 else 0;
    if (g.power_rc != 0 or g.dcvs_rc != 0 or g.hvx_power_rc != 0 or g.hmx_v2_rc != 0 or g.attr_rc != 0 or g.vtcm_rc != 0 or
        g.hvx_lock != lock or g.hmx_lock != lock or g.hmx_unlock != lock or g.hvx_unlock != lock or g.release_rc != 0 or
        g.hmx_down != 0 or g.hvx_down != 0 or g.destroy_rc != 0 or g.guard_bad != 0 or g.padding_bad != 0) return error.ResourceLifecycle;
}
fn checkReply(c: Case, req: Request, ref: *const Reference, reply: *const Reply, rpc_ns: i96) !void {
    const status = c.status().?;
    try checkEnvelope(req.shape, status, reply);
    switch (status) {
        invalid, empty => return,
        insufficient, numeric => {
            // Validate Q before DMA, both entire transferred planes before any
            // products on that panel. Preserve fenced counts but no partial data.
            var w = std.mem.zeroes(Work);
            if (status == numeric and c.fault != .nan_q and c.fault != .range_q) {
                w.k_bytes = req.shape.slots * 2048;
                w.v_bytes = w.k_bytes;
                w.k_fences = if (c.fault == .late_v) 4 else 1;
                w.v_fences = w.k_fences;
                if (c.fault == .late_v) { w.count = 2; w.qk_drains = 32; w.pv_drains = 32; }
            }
            if (!same(&w, &reply.result.work) or !zero(&reply.result.tiles) or !zero(&reply.timeline) or !zero(&reply.us)) return error.DirtyRejection;
        },
        else => {
            try checkResult(&ref.result, &reply.result);
            try checkTimeline(req, reply.result.work.count, &reply.timeline);
            try checkTiming(req, reply.us, rpc_ns, reply.result.work.count);
        },
    }
}

fn jitter(seed: *u32) [2]u32 {
    seed.* ^= seed.* << 13;
    seed.* ^= seed.* >> 17;
    seed.* ^= seed.* << 5;
    return .{ 1 + (seed.* & 63), 1 + ((seed.* >> 8) & 63) };
}
const Spectrum = struct {
    bins: [2]u64 = .{ 0, 0 },
    fn observe(s: *Spectrum, t: Timing) void {
        const durations = [_]u32{ t.write_end - t.write_begin, t.read_end - t.read_begin };
        for (&s.bins, durations) |*bits, us| bits.* |= @as(u64, 1) << @intCast(@min(64, us) - 1);
    }
    fn check(s: Spectrum) !void {
        for (s.bins) |bits| if (@popCount(bits) < 16) return error.ConstantTiming;
    }
};

const Buffers = [7][]align(128) u8;
const sizes = [_]usize{ @sizeOf(Request), (max_rows + 1) * q_width * 4, (max_slots + 1) * kv_width * 4,
    (max_slots + 1) * kv_width * 4, (max_rows + 1) * (max_slots + 1), @sizeOf(Reply), (max_rows + 1) * q_width * 4 };
fn pageSize(size: usize) usize {
    return std.mem.alignForward(usize, size + 2 * guard + 1, 4096);
}
fn hostBuffers(allocator: std.mem.Allocator) !Buffers {
    var b: Buffers = undefined;
    for (&b, sizes) |*page, size| page.* = try allocator.alignedAlloc(u8, .fromByteUnits(128), pageSize(size));
    return b;
}
fn arg(b: []u8, len: usize) probe.RemoteArg {
    return .{ .buf = .{ .pv = b.ptr, .nLen = len } };
}
fn guards(page: []const u8, live: usize) !void {
    if (!std.mem.allEqual(u8, page[0..guard], poison) or !std.mem.allEqual(u8, page[guard + live ..], poison)) return error.GuardChanged;
}
fn checkMemory(b: Buffers, request: []const u8, data: [4][]const u8, reply_len: usize, published: bool) !void {
    try guards(b[0], request.len);
    if (!std.mem.eql(u8, request, b[0][guard..][0..request.len])) return error.InputChanged;
    for (data, b[1..5]) |src, page| {
        try guards(page, src.len);
        if (!std.mem.eql(u8, src, page[guard..][0..src.len])) return error.InputChanged;
    }
    try guards(b[5], reply_len);
    try guards(b[6], data[0].len);
    if (!published and !std.mem.allEqual(u8, b[6][guard..][0..data[0].len], poison)) return error.PartialOutput;
}
fn prepare(b: Buffers, request: []const u8, data: [4][]const u8) void {
    for (b) |page| @memset(page, poison);
    @memcpy(b[0][guard..][0..request.len], request);
    for (data, b[1..5]) |src, page| @memcpy(page[guard..][0..src.len], src);
}

// Native host path calls the actual C skeleton linked into this Zig test.
// An unrecognized scalar (rc=1) is NOT the clean unsupported status (rc=0,
// version/sequence/status=17 and all other bytes zero) required of a portable
// build. This is the same distinction made by method 6. No source scanning,
// weak "success" implementation, SDK, library path or board needed for RED.
extern fn home_hmx_probe_handle_invoke(handle: u64, sc: u32, args: [*]probe.RemoteArg) c_int;
const Rpc = struct {
    invoke: *const fn (u64, u32, [*]probe.RemoteArg) callconv(.c) c_int,
    handle: u64,
    b: Buffers,
    native: bool,

    fn reply(rpc: *const Rpc) *const Reply {
        return @ptrCast(rpc.b[5][guard..].ptr);
    }
    fn output(rpc: *const Rpc, r: Shape) []const f32 {
        return std.mem.bytesAsSlice(f32, rpc.b[6][guard..][0 .. r.rows * q_width * 4]);
    }
    fn noProvider(rpc: *const Rpc) !void {
        for ([_]u32{ 0x02010100, 0x03010100 }, 0..) |sc, i| {
            const req = [_]u32{ 1, @intCast(0x4300 + i), 2, 0 };
            const len = 20 + i * 4;
            const a = rpc.b[0];
            const b = rpc.b[5];
            @memset(a, poison);
            @memset(b, poison);
            @memcpy(a[guard..][0..16], std.mem.asBytes(&req));
            var args = [_]probe.RemoteArg{ arg(a[guard..], 16), arg(b[guard..], len) };
            const rc = rpc.invoke(rpc.handle, sc, &args);
            const words = std.mem.bytesAsSlice(u32, b[guard..][0..len]);
            print("C3.FP16 no-provider native={} method=0x{x:0>8} rc={d} words={any}\n", .{ rpc.native, sc, rc, words });
            try guards(a, 16);
            try guards(b, len);
            const expected = [_]u32{ 1, req[1], if (rpc.native) 2 else if (i == 0) 1 else 7, if (rpc.native) 0 else 75, 0, 0 };
            if (rc != 0 or !std.mem.eql(u8, a[guard..][0..16], std.mem.asBytes(&req)) or
                !std.mem.eql(u32, words, expected[0 .. 5 + i])) return error.NoProviderControl;
        }
    }
    fn call(rpc: *const Rpc, c: Case, req: *const Request, f: *const Fixture, control: bool) !i96 {
        const b = rpc.b;
        const r = req.shape;
        const data = f.data(r);
        const request: []const u8 = if (control) std.mem.asBytes(&req.shape) else std.mem.asBytes(req);
        prepare(b, request, data);
        var n = c.lengths(r);
        if (control) { n[0] = @sizeOf(Shape); n[5] = @sizeOf(Control); }
        var args: [7]probe.RemoteArg = undefined;
        for (&args, b, n, 0..) |*a, page, len, i| a.* = arg(if (i == 0 or i == 5) page[guard..] else page, len);
        if (c.fault == .misalign) args[1] = arg(b[1][1..], n[1]);
        if (c.fault == .alias) args[3] = args[2];
        const sc: u32 = if (control) control_method else method;
        // Blocking wall time only: prepared mappings to the return of invoke,
        // including transport, copies, fences and teardown; exclude checks/IO.
        const start = std.Io.Clock.awake.now(testing.io);
        const rc = rpc.invoke(rpc.handle, sc, &args);
        const ns = start.durationTo(std.Io.Clock.awake.now(testing.io)).nanoseconds;
        const envelope = c.status() == null;
        try checkMemory(b, request, data, if (rc == 0) n[5] else 0, rc == 0 and !rpc.native and c.status() == 0);
        if (rc == 1 and !control and !envelope and c.status() == 0) {
            print("C3.FP16 missing/rejected method=0x{x:0>8} native={} seq={d} rows={d} slots={d} lengths={any} rc=1 expected_rc=0 expected_status={d}; inputs, reply, O and guards unchanged\n", .{ sc, rpc.native, r.sequence, r.rows, r.slots, n, if (rpc.native) @as(u32, unsupported) else 0 });
            return error.C3Fp16AttentionMethodUnsupportedOrRejected;
        }
        if (rc != @as(c_int, @intFromBool(envelope))) return error.UnexpectedInvokeResult;
        if (!rpc.native and ns <= 0) return error.BadClock;
        return ns;
    }
};

fn nativeCases(rpc: *const Rpc, f: *Fixture) !void {
    try rpc.noProvider();
    for (cases, 1..) |c, seq| {
        const req = c.request(seq);
        f.seed(c, req.shape);
        _ = try rpc.call(c, &req, f, false);
        const status = c.status() orelse continue;
        try checkEnvelope(req.shape, if (status == invalid or status == empty) status else unsupported, rpc.reply());
    }
}

test "C3.FP16 sealed inputs, independent dense/tiled FP64, half stages, rescaling, masks, GQA and tails" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const f = try arena.allocator().create(Fixture);
    const ref = try arena.allocator().create(Reference);
    var hash = Sha256.init(.{});
    var out: [max_rows * q_width]f32 = undefined;
    for (cases, 1..) |c, seq| {
        const req = c.request(seq);
        const r = req.shape;
        f.seed(c, r);
        // Digest independently generated from LE request, seven u32 nLen
        // words and Q,K,V,mask payload bytes including every malformed case.
        hash.update(std.mem.asBytes(&req));
        const n = c.lengths(r);
        hash.update(std.mem.asBytes(&n));
        for (f.data(r)) |bytes| hash.update(bytes);
        const status = c.status() orelse continue;
        // Check the entire wire payload, including masked and future keys.
        // Only numeric denials may supply a nonfinite or out-of-domain value.
        const planes = [_][]const f32{ f.q[0 .. r.rows * q_width], f.k[0 .. r.slots * kv_width], f.v[0 .. r.slots * kv_width] };
        var violations: [3]usize = @splat(0);
        for (planes, [_]f32{ 8, 8, 512 }, &violations) |plane, limit, *count| {
            for (plane) |x| {
                if (!std.math.isFinite(x) or @abs(x) > limit) count.* += 1;
            }
        }
        const expected: [3]usize = switch (c.fault) {
            .nan_q, .range_q => .{ 1, 0, 0 },
            .inf_k, .range_k => .{ 0, 1, 0 },
            .overflow_v, .range_v, .late_v => .{ 0, 0, 1 },
            else => .{ 0, 0, 0 },
        };
        try testing.expectEqual(expected, violations);
        try testing.expectEqual(status == numeric, !std.mem.allEqual(usize, &violations, 0));
        if (status == empty) try ref.compute(f, req, true);
        if (status != 0) continue;
        try ref.compute(f, req, false);
        const result = &ref.result;
        const w = result.work;
        const t = &result.tiles;
        for (out[0..w.checked], 0..) |*x, i| x.* = @floatCast(ref.projected[i]);
        _ = try checkOutput(c, ref, result, out[0..w.checked]);
        for (0..r.rows * 16) |h| {
            const y = ref.native[h * 128 ..][0..128];
            const row = h / 16;
            if (c.pattern != .zero) try testing.expectApproxEqAbs(@as(f64, tags[h % 16 / 4]), y[1], 2e-11);
            if (c.pattern == .full) try testing.expectEqual(128 + @as(f64, num(row)) / 2, y[0]);
            if (c.pattern == .window) {
                try testing.expectEqual(128.5 + @as(f64, num(row)), y[0]);
                for (1..4) |j| try testing.expectEqual(if (row < j) num(j) / 4 else 0, y[j + 1]);
            }
        }
        if (c.reverse == 1) {
            try testing.expect(t[0].first == r.key_start + (r.query_start + r.rows - 1 - r.key_start) / 32 * 32);
            continue;
        }
        switch (c.pattern) {
            .rise => {
                const e = @exp(@as(f64, -1));
                try testing.expectApproxEqAbs((4 * e * e + 10 * e + 9) / (2 * e * e + 2 * e + 1), ref.native[0], 2e-11);
                try testing.expect(w.count == 3 and w.k_fences == 4 and w.v_bytes == 67 * 2048 and w.pv_drains == 48);
                try testing.expectEqualSlices(u32, &.{ 0x80000001, 0x80000001, 0, 0 }, &t[0].masks);
                try testing.expectEqualSlices(u32, &.{ 1, 3, 4, 0 }, &t[2].masks);
                try testing.expectEqualSlices(f32, &.{ 2048, 1, -2048, 0 }, &t[1].stage.partials);
                try testing.expect(t[1].stage.logits[0] == 1 and t[1].states[1].numerator == 4 and t[2].states[2].maximum == -80);
                try testing.expectEqual(@as(f32, 80), t[2].states[1].maximum);
                try testing.expect(near(e, t[2].states[0].correction, 1e-7, 0));
                try testing.expect(near(2 * e * e + 2 * e + 1, t[2].states[0].mass, 1e-6, 0));
                try testing.expect(near(4 * e * e + 10 * e + 9, t[2].states[0].numerator, 1e-6, 0));
            },
            .mixed => try testing.expect(w.count == 8 and t[0].first == 332 and t[1].first == 396 and t[0].masks[0] == 0 and w.k_fences == 9),
            .window => {
                try testing.expectEqualSlices(u32, &.{ 0xfffffffe, 0xfffffffc, 0xfffffff8, 0xfffffff0 }, &t[0].masks);
                try testing.expectEqualSlices(u32, &.{ 1, 3, 7, 15 }, &t[8].masks);
                try testing.expect(w.count == 9 and w.v_fences == 10 and w.k_bytes == 261 * 2048);
            },
            .full => {
                try testing.expectEqual(@as(f64, 1.0 / 257.0), ref.projected[5]);
                out[5] = @floatCast(half(out[5]));
                try testing.expectError(error.NarrowedAccumulator, checkOutput(c, ref, result, out[0..w.checked]));
            },
            .pair => try testing.expect(t[1].masks[0] == 0 and t[1].masks[1] == 1 and ref.native[q_width] == 16),
            .one => try testing.expect(ref.projected[0] == 1 and ref.projected[2] == 1 + 0x1p-9 and ref.projected[3] == -1 - 0x1p-9),
            .dense => try testing.expect(w.count == 12 and w.k_bytes == 384 * 2048),
            .zero => {
                out[127] = 0x1p-20;
                try testing.expectError(error.ZeroTensor, checkOutput(c, ref, result, out[0..w.checked]));
            },
        }
    }
    try testing.expectEqualStrings("7c639b943252d51567f478fdccb284f39a6ae6338a5497abe6c44f18da32a52d", &std.fmt.bytesToHex(hash.finalResult(), .lower));
}

test "C3.FP16 rejects wrong precision/path, incomplete work, stale V/P, wrong masks, arithmetic and grants" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const f = try arena.allocator().create(Fixture);
    const ref = try arena.allocator().create(Reference);
    const c = cases[0];
    const req = c.request(1);
    f.seed(c, req.shape);
    try ref.compute(f, req, false);
    const result = &ref.result;
    var bad = result.*;
    bad.tiles[0].stage.v_read = result.tiles[2].stage.v_read;
    try testing.expectError(error.StaleV, checkResult(result, &bad));
    bad = result.*;
    bad.tiles[0].stage.p_read = result.tiles[2].stage.p_read;
    try testing.expectError(error.StaleP, checkResult(result, &bad));
    bad = result.*;
    bad.tiles[0].stage.p[1] = 1;
    try testing.expectError(error.MaskedWork, checkResult(result, &bad));
    bad = result.*;
    bad.tiles[1].stage.logits[0] = 0;
    try testing.expectError(error.QK, checkResult(result, &bad));
    bad = result.*;
    bad.tiles[1].stage.partials[1] = 0;
    try testing.expectError(error.QKPartial, checkResult(result, &bad));
    bad = result.*;
    bad.tiles[1].stage.p[0] = 0x7c00;
    try testing.expectError(error.Probability, checkResult(result, &bad));
    bad = result.*;
    bad.tiles[1].states[0].mass = 4;
    try testing.expectError(error.OnlineSoftmax, checkResult(result, &bad));
    bad = result.*;
    bad.tiles[1].states[0].numerator = 14;
    try testing.expectError(error.PV, checkResult(result, &bad));
    bad = result.*;
    bad.tiles[2].masks[0] |= 2;
    try testing.expectError(error.Visibility, checkResult(result, &bad));
    bad = result.*;
    bad.tiles[0].spans[1].bytes += 2048;
    try testing.expectError(error.DmaRange, checkResult(result, &bad));
    bad = result.*;
    bad.work.pv_drains -= 1;
    try testing.expectError(error.WorkMismatch, checkResult(result, &bad));
    var out: [3 * q_width]f32 = undefined;
    for (&out, 0..) |*x, i| x.* = @floatCast(ref.projected[i]);
    out[0] += 0.0001; // inside per-element budget, inconsistent with the prefix
    try testing.expectError(error.Normalization, checkOutput(c, ref, result, &out));
    out[0] = std.math.nan(f32);
    try testing.expectError(error.NonFiniteOutput, checkOutput(c, ref, result, &out));
    var r = std.mem.zeroes(Reply);
    r.version = 1;
    r.sequence = 1;
    r.arch = 75;
    r.selected = kernel;
    r.executed = kernel;
    r.resources.grant = 1 << 20;
    r.resources.planned = plan;
    r.resources.usable = plan;
    r.resources.alignment = 2048;
    r.resources.context_valid = 1;
    try checkEnvelope(req.shape, 0, &r);
    try testing.expectError(error.StaleReply, checkEnvelope(c.request(2).shape, 0, &r));
    for ([_]u32{ 0, control_id, 0x31464d48, 0x31414948, 0x31504950 }) |other| {
        r.executed = other;
        try testing.expectError(error.WrongPath, checkEnvelope(req.shape, 0, &r));
    }
    r.executed = kernel;
    r.fallback = 1;
    try testing.expectError(error.WrongPath, checkEnvelope(req.shape, 0, &r));
    r.fallback = 0;
    inline for (.{ "hmx_v2_rc", "hmx_lock", "hmx_unlock", "hvx_unlock", "release_rc", "destroy_rc", "guard_bad", "padding_bad" }) |field| {
        @field(r.resources, field) = 1;
        try testing.expectError(error.ResourceLifecycle, checkEnvelope(req.shape, 0, &r));
        @field(r.resources, field) = 0;
    }
    r.resources.usable += 1;
    try testing.expectError(error.BadGrant, checkEnvelope(req.shape, 0, &r));
    r.status = unsupported;
    try testing.expectError(error.DirtyRejection, checkEnvelope(req.shape, unsupported, &r));
}

test "C3.FP16 guard and denial controls catch input, slack, reply and partial output writes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const b = try hostBuffers(arena.allocator());
    const f = try arena.allocator().create(Fixture);
    const c = Case{ .pattern = .one, .fault = .overflow_v };
    const req = c.request(1);
    f.seed(c, req.shape);
    const values = f.data(req.shape);
    const bytes = std.mem.asBytes(&req);
    prepare(b, bytes, values);
    try checkMemory(b, bytes, values, 0, false);
    for (b, [_]usize{ bytes.len, values[0].len, values[1].len, values[2].len, values[3].len, 0, values[0].len }) |page, live| {
        for ([_]usize{ 0, guard - 1, guard + live, page.len - 1 }) |i| {
            page[i] ^= 1;
            try testing.expectError(error.GuardChanged, checkMemory(b, bytes, values, 0, false));
            page[i] ^= 1;
        }
    }
    for (b[0..5]) |page| {
        page[guard] ^= 1;
        try testing.expectError(error.InputChanged, checkMemory(b, bytes, values, 0, false));
        page[guard] ^= 1;
    }
    b[6][guard] ^= 1;
    try testing.expectError(error.PartialOutput, checkMemory(b, bytes, values, @sizeOf(Reply), false));
}

// Portable event vectors only. No synthetic observations enter the RPC path.
test "C3.FP16 single-bank interlocks, cancellation, release, clock and 1000-delay schedule controls" {
    var req = (Case{ .write_us = 1, .read_us = 1 }).request(1);
    var line = std.mem.zeroes(Timeline);
    for (line.tiles[0..3], 0..) |*e, i| {
        const b: u32 = @intCast(i * 100);
        e.generation = @intCast(i + 1);
        e.begin = b + 1;
        e.visible = b + 2;
        for (&e.groups, 0..) |*g, j| {
            const n = b + 10 + @as(u32, @intCast(j)) * 10;
            g.* = .{ .qk_issue = n, .qk_done = n + 1, .p_visible = n + 4, .pv_issue = n + 8, .pv_done = n + 9 };
        }
        e.readers = 48;
        e.fenced = b + 50;
    }
    line.read_blocked = 42;
    line.reuse_blocked = 45;
    line.drained = 251;
    line.guarded = 252;
    line.stored = 253;
    line.unlocked = 254;
    line.released = 255;
    try checkTimeline(req, 3, &line);
    var bad = line;
    bad.tiles[1].begin = 48;
    try testing.expectError(error.PrematureReuse, checkTimeline(req, 3, &bad));
    bad = line;
    bad.tiles[0].groups[3].pv_issue = 44;
    try testing.expectError(error.UnfencedReader, checkTimeline(req, 3, &bad));
    bad = line;
    bad.tiles[1].readers = 47;
    try testing.expectError(error.MissingReader, checkTimeline(req, 3, &bad));
    bad = line;
    bad.read_blocked = 0;
    try testing.expectError(error.LateWriteNotBlocked, checkTimeline(req, 3, &bad));
    bad = line;
    bad.reuse_blocked = 0;
    try testing.expectError(error.ReuseNotBlocked, checkTimeline(req, 3, &bad));
    for ([_]u32{ 1, 2 }) |stop| {
        var stopped = req;
        stopped.stop = stop;
        bad = line;
        @memset(bad.tiles[1..], std.mem.zeroes(Events));
        bad.stop = 46;
        bad.stored = 0;
        try checkTimeline(stopped, 1, &bad);
        bad.stored = 253;
        try testing.expectError(error.PartialOutput, checkTimeline(stopped, 1, &bad));
        bad.stored = 0;
        bad.drained = 49;
        try testing.expectError(error.EarlyRelease, checkTimeline(stopped, 1, &bad));
        bad.stop = 50;
        try testing.expectError(error.StopNotInFlight, checkTimeline(stopped, 1, &bad));
    }
    var seed: u32 = jitter_seed;
    var spectrum = Spectrum{};
    var constant = Spectrum{};
    var hash = Sha256.init(.{});
    var t = Timing{ .setup = 3, .dma = 5, .pack = 6, .qk = 7, .softmax = 8, .pv = 9, .normalize = 2, .teardown = 2,
        .total = 200, .write_begin = 20, .write_end = 0, .read_begin = 100, .read_end = 0 };
    for (0..repeats) |_| {
        const times = jitter(&seed);
        hash.update(std.mem.asBytes(&times));
        req.write_us = times[0];
        req.read_us = times[1];
        t.write_end = 20 + times[0];
        t.read_end = 100 + times[1];
        try checkTiming(req, t, 300_000, 8);
        spectrum.observe(t);
        var stuck = t;
        stuck.write_end = 84;
        stuck.read_end = 164;
        constant.observe(stuck);
        t.read_end -= 1;
        try testing.expectError(error.MissingDelay, checkTiming(req, t, 300_000, 8));
    }
    t.read_end += 1;
    t.qk = 0;
    try testing.expectError(error.MissingTiming, checkTiming(req, t, 300_000, 8));
    t.qk = std.math.maxInt(u32);
    try testing.expectError(error.BadClock, checkTiming(req, t, 300_000, 8));
    try spectrum.check();
    try testing.expectError(error.ConstantTiming, constant.check());
    try testing.expectEqualStrings("f707145880e22d349ff2a6eb59e9c911c67d38572259d78302fe845f86b866fa", &std.fmt.bytesToHex(hash.finalResult(), .lower));
}

test "C3.FP16 portable production dispatcher must recognize method 13, reject invalid inputs and fail closed without HMX" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const b = try hostBuffers(arena.allocator());
    const f = try arena.allocator().create(Fixture);
    var len: u32 = probe.uri.len + 1;
    var args = [_]probe.RemoteArg{ arg(std.mem.asBytes(&len), 4), arg(@constCast(probe.uri[0..]), len), .{ .h64 = 0 } };
    if (home_hmx_probe_handle_invoke(0, 0x00020001, &args) != 0 or args[2].h64 == 0) return error.OpenFailed;
    const result = nativeCases(&.{ .invoke = home_hmx_probe_handle_invoke, .handle = args[2].h64, .b = b, .native = true }, f);
    const rc = home_hmx_probe_handle_invoke(0, 0x01000010, args[2..].ptr);
    print("C3.FP16 portable close_rc={d}\n", .{rc});
    try testing.expectEqual(@as(c_int, 0), rc);
    try result;
}

fn controlRun(rpc: *const Rpc, c: Case, req: *const Request, f: *const Fixture, ref: *const Reference) !void {
    const r = req.shape;
    const rpc_ns = try rpc.call(c, req, f, true);
    const a: *const Control = @ptrCast(rpc.b[5][guard..].ptr);
    const w = ref.result.work;
    const expected_plan = ([_]u32{ 150784, 169216, 187904, 206336 })[r.rows - 1];
    if (a.version != 1 or a.sequence != r.sequence or a.status != 0 or a.arch != 75 or a.kernel_id != control_id or
        a.planned != expected_plan or a.grant < expected_plan or a.grant > 8 << 20 or a.usable != @min(a.grant, r.scratch_cap) or
        a.alignment < 128 or a.alignment > 4096 or !std.math.isPowerOfTwo(a.alignment) or a.lock_rc != 0 or a.unlock_rc != 0 or
        a.release_rc != 0 or a.guard_bad != 0 or a.k_bytes != w.k_bytes or a.v_bytes != w.v_bytes or
        a.k_fences != w.k_fences or a.v_fences != w.v_fences or a.count != w.count) return error.MissingC2Control;
    var dots: u32 = 0;
    for (a.tiles[0..w.count], 0..) |*t, i| {
        const want = &ref.result.tiles[if (req.reverse == 0) i else w.count - 1 - i];
        if (t.first != want.first or !same(&t.spans, &want.spans) or !same(&t.masks, &want.masks)) return error.ControlRange;
        for (t.masks) |bits| dots += @as(u32, @popCount(bits)) * 16;
    }
    if (dots != a.dots) return error.ControlRange;
    for (rpc.output(r), 0..) |x, i| if (!near(ref.native[i], x, 1e-5, 1e-4)) return error.ControlOutput;
    print("C3.FP16 diagnostic control seq={d} ATN1 RPC_ns={d} K/V={d}/{d} dots={d} FP64=ok\n", .{ r.sequence, rpc_ns, a.k_bytes, a.v_bytes, dots });
}

fn runBoard(rpc: *const Rpc, f: *Fixture, ref: *Reference, reopen: bool) !void {
    try rpc.noProvider();
    const reply = rpc.reply();
    var fixed: Result = undefined;
    var fixed_out: [3 * q_width]f32 = undefined;
    const count: usize = if (reopen) 1 else cases.len;
    for (cases[0..count], 1..) |c, i| {
        // Pointer alias / byte misalignment are exercised directly in the
        // native dispatcher; FastRPC can remap an invalid pointer envelope.
        if (c.fault == .alias or c.fault == .misalign) continue;
        const seq = if (reopen) cases.len + repeats + 1 else i;
        const req = c.request(seq);
        const r = req.shape;
        f.seed(c, r);
        const status = c.status();
        if (status == 0 or status == cancelled or status == released) try ref.compute(f, req, false);
        if (status == 0) try controlRun(rpc, c, &req, f, ref);
        const ns = try rpc.call(c, &req, f, false);
        if (status == null) {
            print("C3.FP16 seq={d} {s} dispatcher rc=1 clean\n", .{ seq, @tagName(c.fault) });
            continue;
        }
        print("C3.FP16 diagnostic seq={d} fault={s} reverse={d} requested=HFA1 selected=0x{x} executed=0x{x} fallback={d} status={d}/{d} RPC_ns={d} resources={any} work={any} DSP_us={any}\n", .{
            seq, @tagName(c.fault), req.reverse, reply.selected, reply.executed, reply.fallback, reply.status, status.?, ns, reply.resources, reply.result.work, reply.us,
        });
        try checkReply(c, req, ref, reply, ns);
        for (reply.result.tiles[0..reply.result.work.count], 0..) |*t, index| {
            if (status == numeric) break;
            print("  first={d} spans={any} masks={any} h0={any} QK32={any} V/P=0x{x}/0x{x} ownership={any}\n", .{
                t.first, t.spans, t.masks, t.states[0], t.stage.partials, t.stage.v_read, t.stage.p_read, reply.timeline.tiles[index],
            });
        }
        if (status != 0) continue;
        const out = rpc.output(r);
        const metrics = try checkOutput(c, ref, &reply.result, out);
        print("  accuracy={any} checked={d} inputs/guards/teardown=ok\n", .{ metrics, out.len });
        if (i == 1) {
            fixed = reply.result;
            @memcpy(&fixed_out, out);
        } else if (c.pattern == .rise and req.reverse == 0) {
            if (!same(&fixed, &reply.result) or !std.mem.eql(u8, std.mem.asBytes(&fixed_out), std.mem.sliceAsBytes(out))) return error.RecoveryDrift;
        }
    }
    if (reopen) return;
    // The final recovery call used exactly the same rise fixture and order.
    // Exclude only the resource/sequence envelope, timers and hold events.
    var seed: u32 = jitter_seed;
    var spectrum = Spectrum{};
    var line: Timeline = undefined;
    for (0..repeats) |i| {
        const times = jitter(&seed);
        const c = Case{ .write_us = times[0], .read_us = times[1] };
        const req = c.request(cases.len + i + 1);
        const ns = try rpc.call(c, &req, f, false);
        try checkReply(c, req, ref, reply, ns);
        if (!same(&fixed, &reply.result) or !std.mem.eql(u8, std.mem.asBytes(&fixed_out), std.mem.sliceAsBytes(rpc.output(req.shape)))) return error.ScheduleDrift;
        if (i == 0) line = reply.timeline else if (!same(&line, &reply.timeline)) return error.OwnershipDrift;
        const t = reply.us;
        spectrum.observe(t);
        print("C3.FP16 jitter seq={d} requested_us={any} observed_us={d}/{d} RPC_ns={d} bits=ok\n", .{ req.shape.sequence, times, t.write_end - t.write_begin, t.read_end - t.read_begin, ns });
    }
    try spectrum.check();
    var hash = Sha256.init(.{});
    hash.update(std.mem.asBytes(&fixed_out));
    hash.update(std.mem.asBytes(&fixed));
    hash.update(std.mem.asBytes(&line));
    print("C3.FP16 repeats={d} seed=0x{x} bitwise_output_trace_sha256={s}\n", .{ repeats, jitter_seed, std.fmt.bytesToHex(hash.finalResult(), .lower) });
}

test "C3.FP16 forced cDSP HFA1 vs C2, grants, stops, recovery, 1000 jittered calls and reopen" {
    const path = testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    probe.installWatchdog(); // _exit(124) without freeing or resubmitting live mappings
    _ = std.c.alarm(60);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    const api = probe.Api.bind(&lib) orelse return error.MissingFastRpc;
    const alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem;
    const free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem;
    if (!api.enableUnsigned()) return error.UnsignedSession;
    if ((api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
    var b: Buffers = undefined;
    var allocated: usize = 0;
    defer for (b[0..allocated]) |page| free(page.ptr);
    for (&b, sizes) |*page, size| {
        const len = pageSize(size);
        const ptr = alloc(25, 1, len) orelse return error.DmaAllocationFailed;
        if (@intFromPtr(ptr) % 128 != 0) { free(ptr); return error.DmaAlignment; }
        page.* = @as([*]align(128) u8, @ptrCast(@alignCast(ptr)))[0..len];
        allocated += 1;
    }
    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    const ref = try testing.allocator.create(Reference);
    defer testing.allocator.destroy(ref);
    for ([_]bool{ false, true }) |reopen| {
        var handle: u64 = 0;
        if (api.remote_handle64_open(probe.uri, &handle) != 0) return error.OpenFailed;
        const result = runBoard(&.{ .invoke = api.remote_handle64_invoke, .handle = handle, .b = b, .native = false }, f, ref, reopen);
        const rc = api.remote_handle64_close(handle);
        print("C3.FP16 reopen={} close_rc={d}\n", .{ reopen, rc });
        try testing.expectEqual(@as(c_int, 0), rc);
        try result;
    }
}
