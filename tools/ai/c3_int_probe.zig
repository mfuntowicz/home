//! C3.INT (C2.GREEN + A3.INT.GREEN), synchronous single-bank comparator only.
//! From the repo root, in Debug and ReleaseSafe:
//! zig test -lc -dynamic -O Debug --test-filter C3.INT tools/ai/c3_int_probe.zig dsp/hexagon/hmx/hmx_probe.c
//! Without DSP_LIBRARY_PATH call the real native-compiled skeleton dispatcher:
//! method 12 must be recognized but explicitly deny a non-Hexagon target. That
//! is NOT device evidence. A trusted DSP_LIBRARY_PATH opts in to real FastRPC.
//! No B projection groups, pipeline, resident worker, model or fallback.
const std = @import("std");
const t = std.testing;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const probe = @import("hmx_probe.zig");
const c1 = @import("attention_reference.zig");

const method: u32 = 0x0c050300;
const kernel: u32 = 0x31414948; // LE HIA1: hap.sample_bits only AFTER drain, guard checks and teardown
const nonfinite = 4;
const unsupported = 17;
const invalid = 30;
const empty = 31;
const insufficient = 32;
const cancelled = 33;
const release = 34;
const guard = 128;
const q_width = 16 * 128;
const kv_width = 4 * 128;
const max_rows = 2;
const max_slots = 384;
const max_tiles = max_slots / 32;
const repeats = 1000;

// Fixed maximum two-row layout. 2 KiB aligned grant, no rounding up a cap:
// 2 x 2 KiB guard bands, 128 KiB K/V panel, 32 KiB Q and FP32 numerator/O,
// 32 KiB HMX (8 A + 4 W + 8 readout + 2 bias + 10 scratch, KiB), 16 KiB
// scales, sums, P, online state and descriptors, 128 KiB single tile trace.
const plan = (4 + 128 + 32 + 32 + 16 + 128) * 1024;

// LE method 12: [request,Q,K,V,mask] -> [reply,O,diagnostics]. Disjoint
// 128-aligned rpcmem. Tensor nLen includes two 128-byte guards. Q/O are
// f32[rows,16,128], K/V f32[slots,4,128] ring order; Q/K post-RoPE. Binary
// chronological mask [rows,slots] intersects causal and window (0 or 256,
// including self). Same 44-byte shape prefix as C2. Never send an oracle.
const Request = extern struct {
    version: u32 = 1,
    sequence: u32 = 0,
    rows: u32 = 2,
    slots: u32 = 100,
    query_start: u32 = 97,
    key_start: u32 = 0,
    first_slot: u32 = 93,
    window: u32 = 0,
    tile: u32 = 32,
    scratch_cap: u32 = plan,
    scale: f32 = 1,
    requested: u32 = kernel,
    reverse: u32 = 0,
    write_us: u32 = 0,
    read_us: u32 = 0,
    stop: u32 = 0,
};

// Trace actual operands in logical order, NOT host-visible HMX packing.
// A = row of Q or unnormalized P, unsigned with zero point 128. W = column
// of K^T or V, signed with zero point 0. Pad with encoded real zero. The
// activation zero-point correction applies even to masked P and odd tails.
fn Row(comptime n: usize) type {
    return extern struct { scale: f32, code: [n]u8 };
}
fn Column(comptime n: usize) type {
    return extern struct { scale: f32, sum: i32, code: [n]i8 };
}
fn Products(comptime n: usize) type {
    return extern struct { raw: [n]i32, corrected: [n]i32 };
}
const Group = extern struct { keys: [32]Column(128), values: [128]Column(32) };
const Head = extern struct {
    q: Row(128),
    qk: Products(32), // all physical columns, even when masked
    logits: [32]f32, // scaled logits and online weights: masked lanes +0
    weights: [32]f32,
    p: Row(32),
    pv: Products(128),
    contribution: [128]f32, // rescaled PV of THIS tile, before addition
    maximum: f32,
    mass: f32, // prefix denominator from unrounded probabilities, NOT P codes
    numerator: [128]f32, // FP32 prefix sum, rescaled on every maximum change
};
const Span = extern struct { offset: u32, bytes: u32 };
const Tile = extern struct {
    first: u32,
    spans: [2]Span, // K and V share these offsets, split only at ring wrap
    masks: [max_rows]u32,
    groups: [4]Group,
    heads: [max_rows * 16]Head,
};
// One QK (64x32x128) and four PV (64x32x32) per KV group. Only 4*rows
// spatial positions are live. Drain each readout before reading/reusing it.
// Trace capacity ceil(slots/32); append once per *loaded* panel. Unused rows
// within an entry are zero. Unpublished entries retain the host poison.
const Counts = extern struct {
    k_bytes: u32, v_bytes: u32, k_fences: u32, v_fences: u32,
    qk_tiles: u32, pv_tiles: u32, drains: u32, count: u32, checked: u32,
};
const Reader = extern struct { issue: u32, done: u32 };
const GroupEvents = extern struct { qk: u32, qk_done: u32, p_visible: u32, readers: [4]Reader, heads: u32 };
const Events = extern struct { claim: u32, visible: u32, groups: [4]GroupEvents, fenced: u32 };
const Timeline = extern struct {
    tiles: [max_tiles]Events,
    read_blocked: u32, reuse_blocked: u32, stop: u32, drained: u32,
    guarded: u32, stored: u32, unlocked: u32, released: u32,
};
const Measured = extern struct { write_begin: u32, write_end: u32, read_begin: u32, read_end: u32, total_us: u32 };
const Reply = extern struct {
    hap: probe.HapReply,
    selected: u32, fallback: u32, alignment: u32, usable: u32, planned: u32,
    hvx_lock_rc: i32, hvx_unlock_rc: i32, hmx_down_rc: i32, hvx_down_rc: i32, destroy_rc: i32,
    counts: Counts,
    timeline: Timeline,
    measured: Measured,
};
comptime {
    if (@sizeOf(Request) != 64 or @offsetOf(Request, "scale") != 40 or @offsetOf(Request, "requested") != 44 or
        @sizeOf(Group) != 9472 or @sizeOf(Head) != 2736 or @offsetOf(Head, "p") != 644 or
        @offsetOf(Head, "numerator") != 2224 or @sizeOf(Tile) != 125468 or @offsetOf(Tile, "heads") != 37916 or
        @sizeOf(Tile) > 128 * 1024 or @sizeOf(Timeline) != 2480 or @sizeOf(Reply) != 2656 or
        @offsetOf(probe.HapReply, "sample_bits") != 76 or @offsetOf(Reply, "counts") != 120 or
        @offsetOf(Reply, "timeline") != 156 or @offsetOf(Reply, "measured") != 2636)
        @compileError("C3.INT method 12 ABI mismatch");
}

const Pattern = enum { rise, sliding, full, mixed, carry, one, ties, max };
const Fault = enum {
    none, reverse, write, read, cancel, surrender, space, empty_row, expired,
    nan_q, tiny_q, inf_k, nan_v, version, rows0, rows3, zero_slots, slots385, position,
    prefix, overflow, slot, width, tile, scale, requested, mask, order, write65, read65, stop3, stop_alone,
    q_short, q_long, k_short, k_long, v_short, v_long, mask_short, mask_long, out_short, out_long,
    trace_short, trace_long, req_short, reply_short, unaligned, overlap,
};
const Case = struct {
    pattern: Pattern = .rise,
    fault: Fault = .none,

    // null: bad FastRPC envelope, rc=1 and no publication of any kind.
    fn status(c: Case) ?u32 {
        return switch (c.fault) {
            .none, .reverse, .write, .read => 0,
            .cancel => cancelled,
            .surrender => release,
            .space => insufficient,
            .empty_row, .expired => empty,
            .nan_q, .tiny_q, .inf_k, .nan_v => nonfinite,
            .req_short, .reply_short, .unaligned, .overlap => null,
            else => invalid,
        };
    }

    fn request(c: Case, seq: usize) Request {
        var r: Request = switch (c.pattern) {
            .rise => .{},
            .sliding, .full => .{ .slots = 289, .query_start = 256, .first_slot = 287, .window = if (c.pattern == .sliding) 256 else 0, .scale = 1.0 / @sqrt(128.0) },
            .mixed => .{ .slots = 323, .query_start = 588, .key_start = 300, .first_slot = 275, .window = 256, .scale = 1.0 / @sqrt(128.0) },
            .carry => .{ .slots = 33, .query_start = 31, .first_slot = 31, .scale = 0.125 },
            .one => .{ .rows = 1, .slots = 1, .query_start = 0, .first_slot = 0, .scale = 0.125 },
            .ties => .{ .rows = 1, .slots = 31, .query_start = 30, .first_slot = 20, .scale = 0.125 },
            .max => .{ .rows = 1, .slots = max_slots, .query_start = 383, .first_slot = 211, .scale = 1.0 / @sqrt(128.0) },
        };
        r.sequence = @intCast(seq);
        switch (c.fault) {
            .reverse => r.reverse = 1,
            .write => r.write_us = 64,
            .read => r.read_us = 64,
            .cancel, .surrender => {
                r.write_us = if (c.fault == .cancel) 11 else 59;
                r.read_us = if (c.fault == .cancel) 53 else 7;
                r.stop = if (c.fault == .cancel) 1 else 2;
            },
            .space => r.scratch_cap -= 1,
            .version => r.version = 2,
            .rows0 => r.rows = 0,
            .rows3 => r.rows = 3,
            .zero_slots => {
                r.slots = 0;
                r.first_slot = 0;
                r.query_start = 0;
            },
            .slots385 => r.slots = 385,
            .position => r.query_start = r.slots - 1,
            .prefix => {
                r.key_start = 1;
                r.query_start += 1;
            },
            .overflow => {
                r.key_start = 0xffffffff - 320;
                r.query_start = r.key_start + 288;
            },
            .slot => r.first_slot = r.slots,
            .width => r.window = 255,
            .tile => r.tile = 0x80000020,
            .scale => r.scale = std.math.nan(f32),
            .requested => r.requested = 0x31494d48, // A3 HMI1 is not attention
            .order => r.reverse = 2,
            .write65 => r.write_us = 65,
            .read65 => r.read_us = 65,
            .stop3 => {
                r.stop = 3;
                r.read_us = 1;
                r.write_us = 1;
            },
            .stop_alone => r.stop = 1,
            else => {},
        }
        return r;
    }

    fn lengths(c: Case, r: Request) [8]u32 {
        const q = 2 * guard + r.rows * q_width * 4;
        const kv = 2 * guard + r.slots * kv_width * 4;
        const panels: u32 = @min(max_tiles, (r.slots + 31) / 32);
        const trace = 2 * guard + panels * @sizeOf(Tile);
        var n = [_]u32{ @sizeOf(Request), q, kv, kv, 2 * guard + r.rows * r.slots, @sizeOf(Reply), q, trace };
        switch (c.fault) {
            .req_short => n[0] -= 1,
            .q_short => n[1] -= 1,
            .q_long => n[1] += 1,
            .k_short => n[2] -= 1,
            .k_long => n[2] += 1,
            .v_short => n[3] -= 1,
            .v_long => n[3] += 1,
            .mask_short => n[4] -= 1,
            .mask_long => n[4] += 1,
            .reply_short => n[5] -= 1,
            .out_short => n[6] -= 1,
            .out_long => n[6] += 1,
            .trace_short => n[7] -= 1,
            .trace_long => n[7] += 1,
            else => {},
        }
        return n;
    }
};
const cases = [_]Case{
    .{}, .{ .fault = .reverse }, .{ .pattern = .sliding }, .{ .pattern = .full },
    .{ .pattern = .mixed }, .{ .pattern = .mixed, .fault = .reverse }, .{ .pattern = .carry },
    .{ .pattern = .one }, .{ .pattern = .ties }, .{ .pattern = .max },
    .{ .fault = .write }, .{ .fault = .read }, .{ .fault = .cancel }, .{}, .{ .fault = .surrender }, .{},
    .{ .fault = .space }, .{ .pattern = .one, .fault = .space }, .{ .fault = .empty_row }, .{ .pattern = .sliding, .fault = .expired },
    .{ .pattern = .one, .fault = .nan_q }, .{ .pattern = .one, .fault = .tiny_q },
    .{ .pattern = .one, .fault = .inf_k }, .{ .pattern = .one, .fault = .nan_v },
    .{ .fault = .version }, .{ .fault = .rows0 }, .{ .fault = .rows3 }, .{ .fault = .zero_slots },
    .{ .fault = .slots385 }, .{ .fault = .position }, .{ .fault = .prefix }, .{ .pattern = .mixed, .fault = .overflow },
    .{ .fault = .slot }, .{ .fault = .width }, .{ .fault = .tile }, .{ .fault = .scale },
    .{ .fault = .requested }, .{ .fault = .mask }, .{ .fault = .order }, .{ .fault = .write65 },
    .{ .fault = .read65 }, .{ .fault = .stop3 }, .{ .fault = .stop_alone },
    .{ .fault = .q_short }, .{ .fault = .q_long }, .{ .fault = .k_short }, .{ .fault = .k_long },
    .{ .fault = .v_short }, .{ .fault = .v_long }, .{ .fault = .mask_short }, .{ .fault = .mask_long },
    .{ .fault = .out_short }, .{ .fault = .out_long }, .{ .fault = .trace_short }, .{ .fault = .trace_long },
    .{ .fault = .req_short }, .{ .fault = .reply_short }, .{ .fault = .unaligned }, .{ .fault = .overlap },
    .{}, // reacquire and reuse the exact same mappings after every denial
};

fn num(i: usize) f32 {
    return @floatFromInt(i);
}
const tags = [_]f32{ 11, -23, 37, 91 };
const ties = [_]f32{ 127, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5 };
const powers = [_]f32{ 1, 2, 4, 8 };
// Reserve the first illegal dimensions only in host fixtures and mappings.
const Fixture = struct {
    q: [(max_rows + 1) * q_width]f32,
    k: [(max_slots + 1) * kv_width]f32,
    v: [(max_slots + 1) * kv_width]f32,
    mask: [(max_rows + 1) * (max_slots + 1)]u8,

    fn data(f: *const Fixture, r: Request) [4][]const u8 {
        return .{ std.mem.sliceAsBytes(f.q[0 .. r.rows * q_width]), std.mem.sliceAsBytes(f.k[0 .. r.slots * kv_width]), std.mem.sliceAsBytes(f.v[0 .. r.slots * kv_width]), f.mask[0 .. r.rows * r.slots] };
    }

    fn seed(f: *Fixture, c: Case, r: Request) void {
        for (0..r.rows) |row| {
            for (0..16) |h| {
                const q = f.q[row * q_width + h * 128 ..][0..128];
                @memset(q, 0);
                switch (c.pattern) {
                    .rise => {
                        q[0] = ([_]f32{ 1, -1, 0.5, -2 })[(row + h) % 4];
                        q[127] = 127 * @abs(q[0]) / 64;
                    },
                    .one => @memset(q, if (h % 2 == 0) 127.0 / 128.0 else -127.0 / 128.0),
                    .ties => for (ties, 0..) |x, i| { q[i] = x / 128; },
                    .mixed => for (q, 0..) |*x, l| {
                        const code = if (l == 127) 127 else num((h * 37 + row * 53 + l * 17 + (h * l) % 19 + 7 * l * l) % 255) - 127;
                        x.* = code * powers[(row + h) % 3] / 256;
                    },
                    else => {},
                }
            }
            for (0..r.slots) |i| {
                var permit = switch (c.pattern) {
                    .rise => if (row == 0) i == 0 or i == 31 or i == 64 or i >= 95 and i < 100 else i == 32 or i == 63 or i == 64 or i == 96 or i == 98 or i == 99,
                    .mixed => (i < 64 or i >= 96) and (row == 1 or i >= 96) and (i + 3 * row) % 11 != 5,
                    else => true,
                };
                if (row == 1 and c.fault == .empty_row) permit = false;
                if (row == 1 and c.fault == .expired) permit = i == 1 or i == 288;
                f.mask[row * r.slots + i] = @intFromBool(permit);
            }
        }
        for (0..r.slots) |i| {
            const slot = (r.first_slot + i) % r.slots;
            for (0..4) |g| {
                const k = f.k[slot * kv_width + g * 128 ..][0..128];
                const v = f.v[slot * kv_width + g * 128 ..][0..128];
                @memset(k, 0);
                for (v, 0..) |*x, l| x.* = (num((19 * i + 7 * g + 17 * l + i * l % 29) % 127) - 63) * powers[(l + g + i / 32) % 3] / 256;
                v[0] = (1 + num(i % 17 + g)) / 32;
                v[1] = tags[g];
                v[3] = 0;
                switch (c.pattern) {
                    .rise => {
                        if (i != 32) {
                            k[0] = switch (i) { 0, 97 => -2, 31, 96 => -1, 63, 95 => 1, 64 => 2, 98 => 120, 99 => 240, else => 6 };
                            const d: f32 = switch (i) { 98 => 1, 99 => 2, else => powers[(i + g) % 4] / 16 };
                            k[126] = -127 * d;
                        }
                        const value: f32 = switch (i) { 0 => 1, 31 => 3, 32 => 4, 63 => 6, 64 => 9, 95 => -8, 96 => 7, 97 => -2, 98 => 5, 99 => 120, else => 2 };
                        v[0] = value / 16;
                    },
                    .mixed => for (k, 0..) |*x, l| {
                        const code = if (l == 0) -127 else num((i * 11 + g * 43 + l * 31 + (i * l) % 23 + 3 * l * l) % 255) - 127;
                        x.* = code * powers[(i + g) % 3] / 512;
                    },
                    .one => @memset(k, if (g % 2 == 0) 127.0 / 128.0 else -127.0 / 128.0),
                    .ties => {
                        k[0] = 127.0 / 128.0;
                        for (1..7) |l| k[l] = ties[(i + l) % 6 + 1] / 128;
                        v[4] = ties[i % 7] / 128;
                    },
                    .carry => v[0] = if (i < 32) 1 else 1.0 / 128.0,
                    .sliding, .full, .max => {
                        v[0] = num(i);
                        if (c.pattern != .max) v[2] = if (i == 1) 256 else 0;
                    },
                }
            }
        }
        switch (c.fault) {
            .mask => f.mask[r.rows * r.slots - 1] = 2, // future, still malformed
            .nan_q => f.q[q_width - 1] = std.math.nan(f32),
            .tiny_q => {
                @memset(f.q[0..127], 0);
                f.q[127] = 0x1p-120;
            },
            .inf_k => f.k[kv_width - 1] = std.math.inf(f32),
            .nan_v => f.v[kv_width - 1] = std.math.nan(f32),
            else => {},
        }
    }
};

// Independent scalar quantization (no packing, magic-add, vector reduction or
// engine imports). d=f32(maxabs/127); quantize f32(x*f32(1/d)), nearest-even,
// clipped to [-127,127]. A nonzero input peak giving a subnormal scale is a
// denial. A whole P tile below that cutoff contributes zero to quantized PV.
fn step(values: []const f32, probability: bool) !f32 {
    var peak: f32 = 0;
    for (values) |x| {
        if (!std.math.isFinite(x)) return error.NonFinite;
        peak = @max(peak, @abs(x));
    }
    if (peak == 0) return 0;
    const scale = peak / 127;
    if (scale < 0x1p-126) return if (probability) 0 else error.InvalidScale;
    return scale;
}
fn rounded(x: f32) i32 {
    const a = @abs(x);
    const lower = @floor(a);
    var code: i32 = @intFromFloat(lower);
    if (a - lower > 0.5 or (a - lower == 0.5 and code & 1 != 0)) code += 1;
    return std.math.clamp(if (x < 0) -code else code, -127, 127);
}
fn activation(values: []const f32, row: anytype, probability: bool) !void {
    row.scale = try step(values, probability);
    const inv = if (row.scale == 0) 0 else 1 / row.scale;
    for (values, &row.code) |x, *code| code.* = @intCast(128 + rounded(x * inv));
}
fn column(values: []const f32, col: anytype) !void {
    col.scale = try step(values, false);
    const inv = if (col.scale == 0) 0 else 1 / col.scale;
    col.sum = 0;
    for (values, &col.code) |x, *code| {
        code.* = @intCast(rounded(x * inv));
        col.sum += code.*;
    }
}
// Raw bound 128*255*127=4,145,280; corrected <=2,064,512. Require every
// i32 exactly. Obtain corrected independently by signed products, NOT bias
// subtraction; also widen each dequantized operand before a second FP64 dot.
fn dot(a: anytype, w: anytype, products: anytype, index: usize) !f64 {
    var raw: i64 = 0;
    var signed: i64 = 0;
    var real: f64 = 0;
    for (&a.code, &w.code) |u, v| {
        const x = @as(i64, u) - 128;
        raw += @as(i64, u) * v;
        signed += x * v;
        real += (@as(f64, @floatFromInt(x)) * a.scale) * (@as(f64, @floatFromInt(v)) * w.scale);
    }
    if (raw - 128 * w.sum != signed or @abs(raw) > 4145280 or @abs(signed) > 2064512) return error.BadIntegerOracle;
    products.raw[index] = @intCast(raw);
    products.corrected[index] = @intCast(signed);
    try t.expectApproxEqAbs(real, @as(f64, @floatFromInt(signed)) * a.scale * w.scale, 1e-11 + 1e-13 * @abs(real));
    return real;
}
fn bit(i: usize) u32 {
    return @as(u32, 1) << @intCast(i);
}
fn near(want: f64, actual: f64) bool {
    return std.math.isFinite(want) and std.math.isFinite(actual) and @abs(want - actual) <= 1e-5 + 1e-4 * @abs(want);
}
// Separate synthetic-fixture quantization budget vs unrounded C1, not a
// model quality or timing claim. Zero columns must remain exactly zero.
fn bounded(raw: f64, quant: f64) bool {
    return std.math.isFinite(raw) and std.math.isFinite(quant) and @abs(raw - quant) <= 0.02 + 0.01 * @abs(raw);
}
fn same(a: anytype, b: *const @TypeOf(a.*)) bool {
    return std.mem.eql(u8, std.mem.asBytes(a), std.mem.asBytes(b));
}
fn zero(ptr: anytype) bool {
    return std.mem.allEqual(u8, std.mem.asBytes(ptr), 0);
}

const Reference = struct {
    q: [max_rows * q_width]f64,
    k: [max_slots * kv_width]f64,
    v: [max_slots * kv_width]f64,
    mask: [max_rows * max_slots]bool,
    dense: [max_rows * q_width]f64,
    quant: [max_rows * q_width]f64,
    counts: Counts,
    tiles: [max_tiles]Tile,

    // Unmodified C1 oracles each own their masking, GQA, ring indexing,
    // softmax and normalization. Widen wire values, not the integer trace.
    fn originals(ref: *Reference, f: *const Fixture, r: Request, denied: bool) !void {
        const nq = r.rows * q_width;
        const nk = r.slots * kv_width;
        const nm = r.rows * r.slots;
        for (0..nq) |i| ref.q[i] = f.q[i];
        for (0..nk) |i| {
            ref.k[i] = f.k[i];
            ref.v[i] = f.v[i];
        }
        for (0..nm) |i| ref.mask[i] = f.mask[i] == 1;
        const input = c1.Input{
            .query = ref.q[0..nq], .keys = ref.k[0..nk], .values = ref.v[0..nk], .mask = ref.mask[0..nm],
            .query_heads = 16, .kv_heads = 4, .head_dim = 128, .scale = r.scale,
            .query_start = r.query_start, .key_start = r.key_start, .first_slot = r.first_slot,
            .window = if (r.window == 0) null else r.window,
        };
        var scores: [max_slots]f64 = undefined;
        const out = ref.dense[0..nq];
        const tiled = ref.quant[0..nq];
        if (denied) {
            try t.expectError(error.EmptyMask, c1.dense(input, &scores, out));
            try t.expectError(error.EmptyMask, c1.tiled(input, 32, tiled));
            return;
        }
        try c1.dense(input, &scores, out);
        try c1.tiled(input, 32, tiled);
        for (out, tiled) |x, y| try t.expectApproxEqAbs(x, y, 2e-11);
    }

    fn compute(ref: *Reference, f: *const Fixture, r: Request) !void {
        try ref.originals(f, r, false);
        ref.counts = std.mem.zeroes(Counts);
        const panels = (r.slots + 31) / 32;
        for (0..panels) |order| {
            const begin: u32 = @intCast(32 * (if (r.reverse == 1) panels - 1 - order else order));
            const n: u32 = @min(r.slots - begin, 32);
            var masks: [max_rows]u32 = @splat(0);
            for (0..r.rows) |row| {
                const query = r.query_start + row;
                for (0..n) |i| {
                    const key = r.key_start + begin + i;
                    if (key > query or (r.window != 0 and query - key >= r.window)) continue;
                    if (f.mask[row * r.slots + begin + i] == 1) masks[row] |= bit(i);
                }
            }
            if (masks[0] | masks[1] == 0) continue;
            const tile = &ref.tiles[ref.counts.count];
            @memset(std.mem.asBytes(tile), 0);
            tile.masks = masks;
            tile.first = r.key_start + begin;
            const start = (r.first_slot + begin) % r.slots;
            const first = @min(n, r.slots - start);
            tile.spans[0] = .{ .offset = guard + start * 2048, .bytes = first * 2048 };
            if (n > first) tile.spans[1] = .{ .offset = guard, .bytes = (n - first) * 2048 };
            for (tile.spans) |s| {
                if (s.bytes == 0) continue;
                ref.counts.k_bytes += s.bytes;
                ref.counts.v_bytes += s.bytes;
                ref.counts.k_fences += 1;
                ref.counts.v_fences += 1;
            }
            // V is column-scaled across ALL physical live keys of this panel,
            // not over lanes or a query-specific subset. P handles masking.
            for (&tile.groups, 0..) |*group, g| {
                var transposed: [128][32]f32 = @splat(@splat(0));
                for (0..n) |i| {
                    const slot = if (i < first) start + i else i - first;
                    const base = slot * kv_width + g * 128;
                    try column(f.k[base..][0..128], &group.keys[i]);
                    for (&transposed, 0..) |*col, lane| col[i] = f.v[base + lane];
                }
                for (&transposed, &group.values) |*col, *w| try column(col, w);
            }
            ref.counts.count += 1;
            ref.counts.qk_tiles += 4;
            ref.counts.pv_tiles += 16;
            ref.counts.drains += 20;
            for (0..r.rows * 16) |h| try ref.prefix(f, r, tile, h);
            if (r.stop != 0) return; // consume and drain the outstanding reader, no subsequent claim
        }
        ref.counts.checked = r.rows * q_width;
        for (ref.quant[0..ref.counts.checked], ref.dense[0..ref.counts.checked], 0..) |y, raw, i| {
            if (!bounded(raw, y) or (i % 128 == 3 and y != 0)) return error.QuantizationBudget;
        }
    }

    // Recompute each prefix from scratch. No recursive FP32 update: sum
    // exponentials about the global maximum in FP64, and convert each tile's
    // quantized PV directly from its own original exponent frame into that
    // frame. This catches omitted/double rescaling of either previous sum.
    fn prefix(ref: *Reference, f: *const Fixture, r: Request, tile: *Tile, h: usize) !void {
        const row = h / 16;
        const g = h % 16 / 4;
        const stage = &tile.heads[h];
        const group = &tile.groups[g];
        try activation(f.q[h * 128 ..][0..128], &stage.q, false);
        for (&group.keys, 0..) |*key, i| {
            const real = try dot(&stage.q, key, &stage.qk, i);
            if (tile.masks[row] & bit(i) == 0) continue;
            const scaled = @as(f32, @floatFromInt(stage.qk.corrected[i])) * (stage.q.scale * key.scale);
            stage.logits[i] = scaled * r.scale;
            if (!near(real * r.scale, stage.logits[i])) return error.BadLogitOracle;
        }
        const visited = ref.tiles[0..ref.counts.count];
        var maximum = -std.math.inf(f64);
        for (visited) |*prior| {
            for (prior.heads[h].logits, 0..) |x, i| {
                if (prior.masks[row] & bit(i) != 0) maximum = @max(maximum, x);
            }
        }
        for (stage.logits, 0..) |x, i| {
            if (tile.masks[row] & bit(i) != 0) stage.weights[i] = @floatCast(@exp(@as(f64, x) - maximum));
        }
        try activation(&stage.weights, &stage.p, true);
        if (stage.p.scale != 0) for (stage.weights) |weight| {
            // Keep the exact integer oracle away from expf rounding ambiguity.
            const units = weight * (1 / stage.p.scale);
            if (@abs(units - @floor(units) - 0.5) <= 1e-4) return error.AmbiguousProbability;
        };
        for (&group.values, 0..) |*value, l| stage.contribution[l] = @floatCast(try dot(&stage.p, value, &stage.pv, l));
        if (maximum == -std.math.inf(f64)) return; // initially empty, all prefix states +0
        stage.maximum = @floatCast(maximum);
        var mass: f64 = 0;
        const sums = ref.quant[h * 128 ..][0..128];
        @memset(sums, 0);
        for (visited) |*prior| {
            if (prior.masks[row] == 0) continue;
            const old = &prior.heads[h];
            for (old.logits, 0..) |score, i| {
                if (prior.masks[row] & bit(i) != 0) mass += @exp(@as(f64, score) - maximum);
            }
            const factor = @exp(@as(f64, old.maximum) - maximum) * old.p.scale;
            for (sums, old.pv.corrected, &prior.groups[g].values) |*sum, product, *value| {
                sum.* += factor * @as(f64, @floatFromInt(product)) * value.scale;
            }
        }
        stage.mass = @floatCast(mass);
        for (sums, &stage.numerator) |*sum, *out| {
            out.* = @floatCast(sum.*);
            sum.* /= mass;
        }
    }
};

fn checkHead(mask: u32, want: *const Head, got: *const Head) !void {
    if (!same(&want.q, &got.q)) return error.QueryRow;
    if (!same(&want.qk, &got.qk)) return error.IntegerQK;
    for (0..32) |i| {
        if (mask & bit(i) == 0) {
            if (!zero(&got.logits[i]) or !zero(&got.weights[i]) or got.p.code[i] != 128) return error.MaskedProbability;
        } else {
            if (!near(want.logits[i], got.logits[i])) return error.Logit;
            if (!near(want.weights[i], got.weights[i]) or got.weights[i] < 0 or got.weights[i] > 1) return error.Probability;
        }
    }
    if (!near(want.maximum, got.maximum) or !near(want.mass, got.mass) or
        (want.mass == 0 and (!zero(&got.mass) or !zero(&got.maximum) or !zero(&got.numerator)))) return error.OnlineSoftmax;
    var p: Row(32) = undefined;
    try activation(&got.weights, &p, true);
    if (!same(&p, &got.p) or !same(&want.p.code, &got.p.code) or
        @abs(want.p.scale - got.p.scale) > 2e-6 * want.p.scale) return error.ProbabilityRow;
    if (!same(&want.pv, &got.pv)) return error.IntegerPV;
    for (0..128) |l| {
        if (!near(want.contribution[l], got.contribution[l]) or (want.pv.corrected[l] == 0 and got.contribution[l] != 0)) return error.TilePV;
        if (!near(want.numerator[l], got.numerator[l])) return error.Accumulation;
    }
}
fn checkTile(rows: u32, want: *const Tile, got: *const Tile) !void {
    if (want.first != got.first or !same(&want.spans, &got.spans)) return error.DmaRange;
    if (!same(&want.masks, &got.masks)) return error.WrongMask;
    for (&want.groups, &got.groups) |*x, *y| {
        if (!same(&x.keys, &y.keys)) return error.KeyColumns;
        if (!same(&x.values, &y.values)) return error.ValueColumns;
    }
    for (&want.heads, &got.heads, 0..) |*x, *y, h| {
        if (h >= rows * 16) {
            if (!zero(y)) return error.ExtraHead;
        } else try checkHead(want.masks[h / 16], x, y);
    }
}
fn checkOutput(ref: *const Reference, last: *const Tile, out: []const f32) !void {
    if (out.len != ref.counts.checked) return error.OutputLength;
    for (out, 0..) |y, i| {
        const h = &last.heads[i / 128];
        if (!near(ref.quant[i], y) or !bounded(ref.dense[i], y) or (i % 128 == 3 and y != 0)) return error.OutputMismatch;
        if (!(h.mass > 0) or !near(@as(f64, h.numerator[i % 128]) / h.mass, y)) return error.Normalization;
    }
}

// Strict consecutive device ordinals, not timestamps. Visibility follows
// dmwait + DONE + syncht. The final group of the first panel probes a real
// denied P read before the delayed store, then a denied V/P reclaim while
// the reader is held. A cancel/release must finish that reader, but cannot
// claim another panel or store O. A single bank may never overlap its uses.
fn stamp(next: *u32) u32 {
    next.* += 1;
    return next.*;
}
fn expectedTimeline(r: Request, count: u32) Timeline {
    var line = std.mem.zeroes(Timeline);
    var n: u32 = 0;
    for (line.tiles[0..count], 0..) |*tile, i| {
        tile.claim = stamp(&n);
        tile.visible = stamp(&n);
        for (&tile.groups, 0..) |*g, kv| {
            g.qk = stamp(&n);
            g.qk_done = stamp(&n);
            const target = i == 0 and kv == 3;
            if (target and r.write_us != 0) line.read_blocked = stamp(&n);
            g.p_visible = stamp(&n);
            if (target and r.read_us != 0) line.reuse_blocked = stamp(&n);
            if (target and r.stop != 0) line.stop = stamp(&n);
            for (&g.readers) |*reader| {
                reader.issue = stamp(&n);
                reader.done = stamp(&n);
            }
            const heads: u32 = if (r.rows == 1) 0xf else 0xf000f;
            g.heads = heads << @intCast(kv * 4);
        }
        tile.fenced = stamp(&n);
    }
    line.drained = stamp(&n);
    line.guarded = stamp(&n);
    if (r.stop == 0) line.stored = stamp(&n);
    line.unlocked = stamp(&n);
    line.released = stamp(&n);
    return line;
}
fn checkHold(hold: u32, begin: u32, end: u32, total: u32) !void {
    if (hold == 0) {
        if (begin != 0 or end != 0) return error.UnrequestedHold;
    } else if (end > total or end < begin or end - begin < hold) return error.MissingDelay;
}
fn checkReply(c: Case, r: Request, counts: *const Counts, reply: *const Reply) !void {
    const h = &reply.hap;
    const status = c.status() orelse return error.UnexpectedPublication;
    if (h.version != 1 or h.sequence != r.sequence) return error.StaleReply;
    if (h.status != status) return error.DeviceStatus;
    if (status == invalid or status == empty) {
        if (!std.mem.allEqual(u8, std.mem.asBytes(reply)[12..], 0)) return error.DirtyRejection;
        return;
    }
    const computed = status == 0 or status == cancelled or status == release;
    if (h.arch != 75 or reply.fallback != 0 or reply.selected != (if (computed) kernel else 0) or
        h.sample_bits != (if (status == 0) kernel else 0)) return error.WrongPath;
    if (h.power_rc != 0 or h.dcvs_rc != 0 or h.hvx_power_rc != 0 or
        (if (h.hmx_v2_rc == 0) h.hmx_v1_rc != -1 else h.hmx_v1_rc != 0) or h.attr_rc != 0 or
        h.vtcm_rc != 0 or h.rctx == 0 or h.vtcm_size < 1 << 20 or h.vtcm_size > 8 << 20 or
        reply.alignment < 2048 or reply.alignment > 4096 or !std.math.isPowerOfTwo(reply.alignment) or
        reply.planned != plan or reply.usable != @min(h.vtcm_size, r.scratch_cap) or
        (reply.usable < plan) != (status == insufficient)) return error.Grant;
    // Acquire fresh per RPC, no HMX lock retries. A short cap refuses before
    // either lock. A bad Q or loaded K/V snapshot still requires full cleanup.
    const locked: i32 = if (status == insufficient) -1 else 0;
    if (h.lock_rc != locked or h.lock2_rc != -1 or h.lock3_rc != -1 or reply.hvx_lock_rc != locked) return error.Lock;
    if (h.unlock_rc != locked or reply.hvx_unlock_rc != locked or h.release_rc != 0 or reply.hmx_down_rc != 0 or
        reply.hvx_down_rc != 0 or reply.destroy_rc != 0 or h.mismatches != 0) return error.Cleanup;
    if (!computed) {
        var no_work = std.mem.zeroes(Counts);
        if (c.fault == .inf_k or c.fault == .nan_v) {
            // One-key panel fully fenced and validated before the first issue.
            no_work.k_bytes = 2048;
            no_work.v_bytes = 2048;
            no_work.k_fences = 1;
            no_work.v_fences = 1;
        }
        if (!same(&no_work, &reply.counts) or !zero(&reply.timeline) or !zero(&reply.measured)) return error.DirtyRejection;
        return;
    }
    if (!same(counts, &reply.counts)) return error.WrongWork;
    const expected = expectedTimeline(r, counts.count);
    if (!same(&expected, &reply.timeline)) return error.Ownership;
    const m = reply.measured;
    if (m.total_us == 0 or m.total_us > 5_000_000 or (r.read_us != 0 and m.read_begin < m.write_end)) return error.BadClock;
    try checkHold(r.write_us, m.write_begin, m.write_end, m.total_us);
    try checkHold(r.read_us, m.read_begin, m.read_end, m.total_us);
}

fn jitter(seed: *u32) [2]u32 {
    seed.* ^= seed.* << 13;
    seed.* ^= seed.* >> 17;
    seed.* ^= seed.* << 5;
    return .{ 1 + (seed.* & 63), 1 + ((seed.* >> 8) & 63) };
}
const Spectrum = struct {
    bins: [2]u64 = .{ 0, 0 },
    fn observe(s: *Spectrum, m: Measured) void {
        const durations = [_]u32{ m.write_end - m.write_begin, m.read_end - m.read_begin };
        for (&s.bins, durations) |*bits, us| bits.* |= @as(u64, 1) << @intCast(@min(64, us) - 1);
    }
    fn check(s: Spectrum) !void {
        for (s.bins) |bits| if (@popCount(bits) < 16) return error.ConstantTiming;
    }
};
fn checkFixed(expected: []const u8, got: []const u8) !void {
    if (!std.mem.eql(u8, expected, got)) return error.ScheduleDrift;
}
fn checkGuards(page: []const u8, len: usize) !void {
    if (!std.mem.allEqual(u8, page[0..guard], 0xff) or !std.mem.allEqual(u8, page[guard + len ..], 0xff)) return error.GuardChanged;
}
fn checkInput(page: []const u8, src: []const u8) !void {
    try checkGuards(page, src.len);
    if (!std.mem.eql(u8, page[guard..][0..src.len], src)) return error.InputChanged;
}
fn untouched(page: []const u8) !void {
    if (!std.mem.allEqual(u8, page, 0xff)) return error.PartialOutput;
}

test "C3.INT frozen LE corpus, two independent FP64 oracles, masks, GQA, tails and integer stages" {
    const f = try t.allocator.create(Fixture);
    defer t.allocator.destroy(f);
    const ref = try t.allocator.create(Reference);
    defer t.allocator.destroy(ref);
    var forward: [max_rows * q_width]f64 = undefined;
    var hash = Sha256.init(.{});
    for (cases, 1..) |c, seq| {
        const r = c.request(seq);
        f.seed(c, r);
        // LE method, eight nLen words, envelope mutation, full source request
        // and live Q,K,V,mask bytes (before shortening, misaligning or aliasing).
        const mutation: u32 = switch (c.fault) { .unaligned => 1, .overlap => 2, else => 0 };
        const lengths = c.lengths(r);
        hash.update(std.mem.asBytes(&method));
        hash.update(std.mem.asBytes(&lengths));
        hash.update(std.mem.asBytes(&mutation));
        hash.update(std.mem.asBytes(&r));
        for (f.data(r)) |bytes| hash.update(bytes);
        if (c.status() == empty) try ref.originals(f, r, true);
        if (c.fault == .nan_q) try t.expectError(error.NonFinite, step(f.q[0..q_width], false));
        if (c.fault == .tiny_q) try t.expectError(error.InvalidScale, step(f.q[0..128], false));
        if (c.fault == .inf_k) try t.expectError(error.NonFinite, step(f.k[0..kv_width], false));
        if (c.fault == .nan_v) try t.expectError(error.NonFinite, step(f.v[0..kv_width], false));
        if (c.status() != 0 or seq > 10) continue;
        try ref.compute(f, r);
        const work = ref.counts;
        try t.expectEqual(r.rows * q_width, work.checked);
        if (r.reverse == 1) {
            for (ref.quant[0..work.checked], forward[0..work.checked]) |x, y| try t.expect(near(x, y));
            try t.expect(ref.tiles[0].first > ref.tiles[work.count - 1].first);
            continue;
        }
        if (c.pattern == .rise or c.pattern == .mixed) forward = ref.quant;
        for (0..r.rows * 16) |h| {
            const row = h / 16;
            const base = h * 128;
            try t.expectApproxEqAbs(@as(f64, tags[h % 16 / 4]), ref.dense[base + 1], 2e-11);
            if (c.pattern == .sliding) {
                try t.expectEqual(128.5 + num(row), ref.dense[base]);
                try t.expectApproxEqAbs(@as(f64, if (row == 0) 1 else 0), ref.quant[base + 2], 1e-5);
            }
            if (c.pattern == .full) try t.expectEqual(128 + num(row) / 2, ref.dense[base]);
        }
        const tiles = &ref.tiles;
        const first = &tiles[0].heads[0];
        switch (c.pattern) {
            .rise => {
                try t.expect(work.count == 4 and work.k_fences == 5 and work.v_bytes == 100 * 2048);
                try t.expect(work.qk_tiles == 16 and work.pv_tiles == 64 and work.drains == 80);
                try t.expectEqual([2]u32{ 0x80000001, 0 }, tiles[0].masks);
                try t.expectEqual([2]u32{ 0, 0x80000001 }, tiles[1].masks);
                try t.expectEqual([2]u32{ 3, 5 }, tiles[3].masks);
                try t.expectEqual(@as(f32, -1), first.maximum);
                try t.expectEqual(@as(f32, 0), tiles[0].heads[16].mass);
                try t.expectEqual(first.mass, tiles[1].heads[0].mass);
                try t.expectEqual(first.numerator, tiles[1].heads[0].numerator);
                const e = @exp(@as(f64, -1));
                const mass = 1 + e + 2 * e * e * e + 2 * e * e * e * e;
                const sum = 9 - 8 * e + 10 * e * e * e - e * e * e * e;
                try t.expect(near(mass, tiles[3].heads[0].mass));
                try t.expectApproxEqAbs(sum / (16 * mass), ref.dense[0], 2e-11);
                try t.expectEqual(@as(f32, 120), tiles[3].heads[19].maximum);
                try t.expect(first.q.scale != first.p.scale and first.q.scale != tiles[0].heads[2].q.scale);
                try t.expect(tiles[3].heads[0].p.scale < tiles[3].heads[1].p.scale);
                try t.expect(tiles[0].groups[0].keys[0].scale != tiles[0].groups[0].keys[31].scale);
                try t.expect(tiles[0].groups[0].values[0].scale != tiles[0].groups[0].values[1].scale);
            },
            .sliding => {
                try t.expectEqual([2]u32{ 0xfffffffe, 0xfffffffc }, tiles[0].masks);
                try t.expectEqual([2]u32{ 1, 3 }, tiles[8].masks);
                try t.expect(work.count == 9 and work.k_fences == 10 and work.v_bytes == 288 * 2048);
            },
            .mixed => try t.expect(work.count == 8 and work.v_fences == 9 and tiles[0].first == 332 and tiles[1].first == 396 and tiles[0].masks[0] == 0),
            .one => {
                try t.expectEqual(@as(i32, 4145280), first.qk.raw[0]);
                try t.expectEqual(@as(i32, 2064512), first.qk.corrected[0]);
                try t.expectEqual(@as(i32, -2064512), tiles[0].heads[1].qk.corrected[0]);
                try t.expect(std.mem.allEqual(u8, first.p.code[1..], 128));
                try t.expect(zero(&tiles[0].groups[0].keys[1]));
            },
            .ties => {
                try t.expectEqualSlices(u8, &.{ 255, 128, 128, 130, 126, 130, 126 }, first.q.code[0..7]);
                try t.expectEqualSlices(i8, &.{ 127, 0, 0, 2, -2, 2, -2 }, tiles[0].groups[0].values[4].code[0..7]);
            },
            .carry => {
                try t.expectEqual([2]u32{ 0, 1 }, tiles[1].masks);
                const second = &tiles[1].heads[16];
                try t.expect(near(32.0 + 1.0 / 128.0, second.numerator[0]));
                try t.expect(!near(second.numerator[0], @as(f16, @floatCast(second.numerator[0]))));
                try t.expect(!near(ref.quant[q_width], 32.0 / 33.0));
            },
            .max => try t.expect(work.count == max_tiles and work.k_bytes == 384 * 2048),
            .full => try t.expectEqual(@as(u32, 0xffffffff), tiles[0].masks[0]),
        }
    }
    const digest = std.fmt.bytesToHex(hash.finalResult(), .lower);
    print("C3.INT cases={d} corpus_sha256={s}\n", .{ cases.len, digest });
    try t.expectEqualStrings("9663ea5920c60c5d17b756a9614b24915a3b409ed9548033b5c96d1b08bd36ec", &digest);
}

test "C3.INT detects wrong axes, correction, masks, stale V/P, half accumulation and bad normalization" {
    const f = try t.allocator.create(Fixture);
    defer t.allocator.destroy(f);
    const ref = try t.allocator.create(Reference);
    defer t.allocator.destroy(ref);
    const c = cases[0];
    const r = c.request(1);
    f.seed(c, r);
    try ref.compute(f, r);
    const want = &ref.tiles[0];
    const bad = try t.allocator.create(Tile);
    defer t.allocator.destroy(bad);
    bad.* = want.*;
    try checkTile(r.rows, want, bad);
    bad.spans[1].offset += 2048;
    try t.expectError(error.DmaRange, checkTile(r.rows, want, bad));
    bad.spans = want.spans;
    bad.masks[0] |= 2;
    try t.expectError(error.WrongMask, checkTile(r.rows, want, bad));
    bad.masks = want.masks;
    bad.groups[0].keys[31].scale = bad.groups[0].keys[0].scale;
    try t.expectError(error.KeyColumns, checkTile(r.rows, want, bad));
    bad.groups[0] = want.groups[0];
    bad.groups[3].values[127] = ref.tiles[2].groups[3].values[127];
    try t.expectError(error.ValueColumns, checkTile(r.rows, want, bad));
    bad.groups[3] = want.groups[3];
    const h = &bad.heads[0];
    const good = want.heads[0];
    h.q.scale = bad.heads[2].q.scale;
    try t.expectError(error.QueryRow, checkTile(r.rows, want, bad));
    h.* = good;
    h.qk.corrected[0] = h.qk.raw[0];
    try t.expectError(error.IntegerQK, checkTile(r.rows, want, bad));
    h.* = good;
    h.logits[31] += 1;
    try t.expectError(error.Logit, checkTile(r.rows, want, bad));
    h.* = good;
    h.weights[0] = std.math.nan(f32);
    try t.expectError(error.Probability, checkTile(r.rows, want, bad));
    h.* = good;
    h.p = ref.tiles[3].heads[0].p;
    try t.expectError(error.MaskedProbability, checkTile(r.rows, want, bad));
    h.* = good;
    h.p.scale = h.q.scale;
    try t.expectError(error.ProbabilityRow, checkTile(r.rows, want, bad));
    h.* = good;
    h.pv.raw[127] += 1;
    try t.expectError(error.IntegerPV, checkTile(r.rows, want, bad));
    h.* = good;
    h.contribution[0] += 1;
    try t.expectError(error.TilePV, checkTile(r.rows, want, bad));
    const later = &ref.tiles[2].heads[0];
    h.* = later.*;
    h.mass += good.mass;
    try t.expectError(error.OnlineSoftmax, checkHead(ref.tiles[2].masks[0], later, h));
    h.* = later.*;
    h.numerator[0] = good.numerator[0] + later.contribution[0];
    try t.expectError(error.Accumulation, checkHead(ref.tiles[2].masks[0], later, h));
    bad.* = ref.tiles[3];
    var out: [max_rows * q_width]f32 = undefined;
    for (&out, ref.quant) |*actual, x| actual.* = @floatCast(x);
    try checkOutput(ref, bad, &out);
    bad.heads[31].mass *= 2;
    try t.expectError(error.Normalization, checkOutput(ref, bad, &out));
    bad.heads[31].mass *= 0.5;
    out[out.len - 1] = std.math.inf(f32);
    try t.expectError(error.OutputMismatch, checkOutput(ref, bad, &out));
    out[out.len - 1] = @floatCast(ref.quant[out.len - 1]);
    out[3 * 128 + 1] = out[4 * 128 + 1];
    try t.expectError(error.OutputMismatch, checkOutput(ref, bad, &out));
    const carry = Case{ .pattern = .carry };
    const cr = carry.request(2);
    f.seed(carry, cr);
    try ref.compute(f, cr);
    const fp = &ref.tiles[1].heads[16];
    h.* = fp.*;
    h.numerator[0] = @as(f16, @floatCast(h.numerator[0]));
    try t.expectError(error.Accumulation, checkHead(1, fp, h));
}

// Portable validator vectors only. No synthetic reply, stage or timing is
// ever supplied to the RPC path or accepted in lieu of an execution result.
fn vector(r: Request, counts: Counts) Reply {
    var reply = std.mem.zeroes(Reply);
    const h = &reply.hap;
    h.version = 1;
    h.sequence = r.sequence;
    h.arch = 75;
    h.hmx_v1_rc = -1;
    h.lock2_rc = -1;
    h.lock3_rc = -1;
    h.rctx = 42;
    h.vtcm_size = 1 << 20;
    h.sample_bits = if (r.stop == 0) kernel else 0;
    h.status = switch (r.stop) { 1 => cancelled, 2 => release, else => 0 };
    reply.selected = kernel;
    reply.alignment = 4096;
    reply.usable = r.scratch_cap;
    reply.planned = plan;
    reply.counts = counts;
    reply.timeline = expectedTimeline(r, counts.count);
    reply.measured.total_us = 300;
    if (r.write_us != 0) {
        reply.measured.write_begin = 10;
        reply.measured.write_end = 10 + r.write_us;
    }
    if (r.read_us != 0) {
        reply.measured.read_begin = 100;
        reply.measured.read_end = 100 + r.read_us;
    }
    return reply;
}

test "C3.INT fails closed on wrong paths, stale replies, grant/lock/cleanup failures, dirty denials and guards" {
    const c = cases[0];
    const r = c.request(9);
    const work = Counts{ .count = 4, .qk_tiles = 16, .pv_tiles = 64, .drains = 80, .checked = 4096, .k_bytes = 204800, .v_bytes = 204800, .k_fences = 5, .v_fences = 5 };
    const good = vector(r, work);
    try checkReply(c, r, &work, &good);
    try t.expectError(error.StaleReply, checkReply(c, c.request(10), &work, &good));
    var bad = good;
    for ([_]u32{ 0, 0x31555043, 0x314e5441, 0x31504950, 0x31494d48, 0x31414648 }) |id| {
        bad.hap.sample_bits = id;
        try t.expectError(error.WrongPath, checkReply(c, r, &work, &bad));
    }
    bad = good;
    bad.fallback = 1;
    try t.expectError(error.WrongPath, checkReply(c, r, &work, &bad));
    bad = good;
    bad.selected = 0;
    try t.expectError(error.WrongPath, checkReply(c, r, &work, &bad));
    inline for (.{ "power_rc", "dcvs_rc", "hvx_power_rc", "hmx_v2_rc", "attr_rc", "vtcm_rc", "rctx", "vtcm_size" }) |field| {
        bad = good;
        @field(bad.hap, field) = if (@field(good.hap, field) == 0) 1 else 0;
        try t.expectError(error.Grant, checkReply(c, r, &work, &bad));
    }
    inline for (.{ "alignment", "planned", "usable" }) |field| {
        bad = good;
        @field(bad, field) -= 1;
        try t.expectError(error.Grant, checkReply(c, r, &work, &bad));
    }
    inline for (.{ "lock_rc", "lock2_rc", "lock3_rc" }) |field| {
        bad = good;
        @field(bad.hap, field) = 1;
        try t.expectError(error.Lock, checkReply(c, r, &work, &bad));
    }
    inline for (.{ "unlock_rc", "release_rc", "mismatches" }) |field| {
        bad = good;
        @field(bad.hap, field) = 1;
        try t.expectError(error.Cleanup, checkReply(c, r, &work, &bad));
    }
    inline for (.{ "hvx_unlock_rc", "hmx_down_rc", "hvx_down_rc", "destroy_rc" }) |field| {
        bad = good;
        @field(bad, field) = -1;
        try t.expectError(error.Cleanup, checkReply(c, r, &work, &bad));
    }
    inline for (@typeInfo(Counts).@"struct".field_names) |field| {
        bad = good;
        @field(bad.counts, field) -= 1;
        try t.expectError(error.WrongWork, checkReply(c, r, &work, &bad));
    }
    for (cases, 1..) |trial, seq| {
        const rq = trial.request(seq);
        const status = trial.status() orelse {
            try t.expectError(error.UnexpectedPublication, checkReply(trial, rq, &work, &good));
            continue;
        };
        if (status == 0 or status == cancelled or status == release) continue;
        bad = std.mem.zeroes(Reply);
        if (status == nonfinite or status == insufficient) {
            bad = vector(rq, std.mem.zeroes(Counts));
            bad.selected = 0;
            bad.hap.sample_bits = 0;
            bad.timeline = std.mem.zeroes(Timeline);
            bad.measured = std.mem.zeroes(Measured);
            if (status == insufficient) {
                bad.hap.lock_rc = -1;
                bad.hap.unlock_rc = -1;
                bad.hvx_lock_rc = -1;
                bad.hvx_unlock_rc = -1;
            } else if (trial.fault == .nan_v or trial.fault == .inf_k) {
                bad.counts.k_bytes = 2048;
                bad.counts.v_bytes = 2048;
                bad.counts.k_fences = 1;
                bad.counts.v_fences = 1;
            }
        }
        bad.hap.version = 1;
        bad.hap.sequence = rq.sequence;
        bad.hap.status = status;
        try checkReply(trial, rq, &work, &bad);
        bad.counts.qk_tiles = 1;
        try t.expectError(error.DirtyRejection, checkReply(trial, rq, &work, &bad));
    }
    var page: [4096]u8 = @splat(0xff);
    page[128] = 0;
    try t.expectError(error.PartialOutput, untouched(&page));
    try t.expectError(error.InputChanged, checkInput(&page, &.{1}));
    for ([_]usize{ 0, 127, 129, 256, 4095 }) |i| {
        page[i] ^= 1;
        try t.expectError(error.GuardChanged, checkGuards(&page, 1));
        page[i] ^= 1;
    }
}

test "C3.INT rejects unfenced readers, late writes, stop/release races and nonrepeatable schedules" {
    var work = Counts{ .count = 4, .qk_tiles = 16, .pv_tiles = 64, .drains = 80, .checked = 4096, .k_bytes = 204800, .v_bytes = 204800, .k_fences = 5, .v_fences = 5 };
    const c = cases[0];
    var r = c.request(1);
    var hash = Sha256.init(.{});
    var seed: u32 = 0x26759;
    var spectrum = Spectrum{};
    var constant = Spectrum{};
    for (0..repeats) |_| {
        const holds = jitter(&seed);
        hash.update(std.mem.asBytes(&holds));
        r.write_us = holds[0];
        r.read_us = holds[1];
        var sample = vector(r, work);
        try checkReply(c, r, &work, &sample);
        spectrum.observe(sample.measured);
        sample.measured.write_end -= 1;
        try t.expectError(error.MissingDelay, checkReply(c, r, &work, &sample));
        sample.measured.write_end = 74;
        sample.measured.read_end = 164;
        constant.observe(sample.measured);
    }
    try spectrum.check();
    try t.expectError(error.ConstantTiming, constant.check());
    try t.expectEqualStrings("bc420f1bf2aaad6bbdb1a8b672cbd1fc1e913c0cadde4d690ebe135f08cf3192", &std.fmt.bytesToHex(hash.finalResult(), .lower));
    const good = vector(r, work);
    var bad = good;
    bad.timeline.tiles[1].claim = good.timeline.tiles[0].groups[3].readers[3].issue;
    try t.expectError(error.Ownership, checkReply(c, r, &work, &bad));
    bad = good;
    bad.timeline.tiles[0].groups[0].p_visible = good.timeline.tiles[0].groups[0].readers[0].issue;
    try t.expectError(error.Ownership, checkReply(c, r, &work, &bad));
    bad = good;
    bad.timeline.tiles[0].groups[3].readers[3].done = 0;
    try t.expectError(error.Ownership, checkReply(c, r, &work, &bad));
    bad = good;
    bad.timeline.reuse_blocked = 0;
    try t.expectError(error.Ownership, checkReply(c, r, &work, &bad));
    bad = good;
    bad.timeline.read_blocked = 0;
    try t.expectError(error.Ownership, checkReply(c, r, &work, &bad));
    work = .{ .count = 1, .qk_tiles = 4, .pv_tiles = 16, .drains = 20, .checked = 0, .k_bytes = 65536, .v_bytes = 65536, .k_fences = 2, .v_fences = 2 };
    for ([_]Fault{ .cancel, .surrender }) |fault| {
        const stop = Case{ .fault = fault };
        const rq = stop.request(2);
        const valid = vector(rq, work);
        try checkReply(stop, rq, &work, &valid);
        inline for (.{ "stop", "stored", "drained", "released" }) |field| {
            bad = valid;
            @field(bad.timeline, field) = valid.timeline.tiles[0].fenced;
            try t.expectError(error.Ownership, checkReply(stop, rq, &work, &bad));
        }
        bad = valid;
        bad.hap.sample_bits = kernel;
        try t.expectError(error.WrongPath, checkReply(stop, rq, &work, &bad));
    }
    const pos: f32 = 0;
    const neg: f32 = -0.0;
    try t.expectError(error.ScheduleDrift, checkFixed(std.mem.asBytes(&pos), std.mem.asBytes(&neg)));
}

// Direct adapter, not an emulation of FastRPC. Host and cDSP both run the
// real entry point. The native C build must distinguish an unknown method
// (rc=1) from a recognized but unavailable target (rc=0, status=17).
extern fn home_hmx_probe_handle_invoke(handle: u64, sc: u32, args: [*]probe.RemoteArg) c_int;
const Invoke = *const fn (u64, u32, [*]probe.RemoteArg) callconv(.c) c_int;
const Page = []align(128) u8;
const Buffers = [8]Page;
const q_size = 2 * guard + (max_rows + 1) * q_width * 4;
const kv_size = 2 * guard + (max_slots + 1) * kv_width * 4;
const sizes = [_]usize{ 2 * guard + @sizeOf(Request), q_size, kv_size, kv_size, 2 * guard + (max_slots + 1) * (max_rows + 1), 2 * guard + @sizeOf(Reply), q_size, 2 * guard + max_tiles * @sizeOf(Tile) };
fn arg(bytes: []u8, len: usize) probe.RemoteArg {
    return .{ .buf = .{ .pv = bytes.ptr, .nLen = len } };
}
const Rpc = struct {
    invoke: Invoke,
    handle: u64,
    b: Buffers,
    device: bool,

    fn control(rpc: *const Rpc) !void {
        // Before method 12 exercise both no-provider controls on this handle.
        for ([_]u32{ 0x02010100, 0x03010100 }, 0..) |sc, i| {
            const request = [_]u32{ 1, @intCast(0xc300 + i), 1, 0 };
            const status: u32 = if (rpc.device) (if (i == 0) @as(u32, 1) else 7) else 2;
            const expected = [_]u32{ 1, request[1], status, if (rpc.device) 75 else 0, 0, 0 };
            const len = 20 + i * 4;
            var req: [2 * guard + 16]u8 align(128) = @splat(0xff);
            var result: [2 * guard + 24]u8 align(128) = @splat(0xff);
            @memcpy(req[guard..][0..16], std.mem.asBytes(&request));
            var args = [_]probe.RemoteArg{ arg(req[guard..], 16), arg(result[guard..], len) };
            const rc = rpc.invoke(rpc.handle, sc, &args);
            try checkInput(&req, std.mem.asBytes(&request));
            try checkGuards(&result, len);
            if (rc != 0 or !std.mem.eql(u8, result[guard..][0..len], std.mem.asBytes(&expected)[0..len])) return error.NoProviderControl;
            print("C3.INT no-provider sc=0x{x} rc=0 seq={d} status={d} arch={d}\n", .{ sc, request[1], status, expected[3] });
        }
    }

    fn call(rpc: *const Rpc, c: Case, r: *const Request, f: *const Fixture, published_tiles: u32) !void {
        const b = rpc.b;
        const data = f.data(r.*);
        const n = c.lengths(r.*);
        var args: [8]probe.RemoteArg = undefined;
        for (b, n, &args, 0..) |page, len, *a, i| {
            @memset(page, 0xff);
            a.* = arg(if (i == 0 or i == 5) page[guard..] else page, len);
        }
        @memcpy(b[0][guard..][0..@sizeOf(Request)], std.mem.asBytes(r));
        for (data, b[1..5]) |src, page| @memcpy(page[guard..][0..src.len], src);
        if (c.fault == .unaligned) args[2].buf.pv = b[2][1..].ptr;
        if (c.fault == .overlap) args[3].buf.pv = args[2].buf.pv;
        const rc = rpc.invoke(rpc.handle, method, &args);
        // Only inspect or reuse mappings after synchronous return. Guards
        // cover both sides, the unadvertised tails and all allocation slack.
        try checkInput(b[0], std.mem.asBytes(r));
        for (data, b[1..5]) |src, page| try checkInput(page, src);
        try checkGuards(b[5], @sizeOf(Reply));
        if (rc != 0 or c.status() != 0 or !rpc.device) try untouched(b[6]) else try checkGuards(b[6], data[0].len);
        if (rc != 0 or published_tiles == 0) try untouched(b[7]) else try checkGuards(b[7], published_tiles * @sizeOf(Tile));
        if (rc != 0) try untouched(b[5]);
        if (c.status() == null) {
            if (rc != 1) return error.EnvelopeNotRejected;
            return;
        }
        if (rc == 1 and r.sequence == 1) {
            print("C3.INT {s} home_hmx_probe_handle_invoke method=12 sc=0x{x:0>8} seq=1 rc=1 expected=0; valid W8A8 HIA1 request unsupported or rejected, reply/O/trace untouched\n", .{ if (rpc.device) "cDSP" else "native", method });
            return error.C3IntAttentionMethodUnsupportedOrRejected;
        }
        if (rc != 0) return error.InvokeFailed;
    }

    fn run(rpc: *const Rpc) !void {
        try rpc.control();
        const f = try t.allocator.create(Fixture);
        defer t.allocator.destroy(f);
        const reply: *const Reply = @ptrCast(rpc.b[5][guard..].ptr);
        if (!rpc.device) {
            const r = cases[0].request(1);
            f.seed(cases[0], r);
            try rpc.call(cases[0], &r, f, 0);
            if (reply.hap.version != 1 or reply.hap.sequence != 1 or reply.hap.status != unsupported or
                !std.mem.allEqual(u8, std.mem.asBytes(reply)[12..], 0)) return error.NativeTargetDidNotFailClosed;
            print("C3.INT native recognized, status=17, no device execution\n", .{});
            return;
        }
        const ref = try t.allocator.create(Reference);
        defer t.allocator.destroy(ref);
        const trace = std.mem.bytesAsSlice(Tile, rpc.b[7][guard..][0 .. max_tiles * @sizeOf(Tile)]);
        const out = std.mem.bytesAsSlice(f32, rpc.b[6][guard..][0 .. max_rows * q_width * 4]);
        var forward: [max_rows * q_width]f32 = undefined;
        for (cases, 1..) |c, seq| {
            const r = c.request(seq);
            f.seed(c, r);
            ref.counts = std.mem.zeroes(Counts);
            if (c.status() == 0 or c.status() == cancelled or c.status() == release) try ref.compute(f, r);
            try rpc.call(c, &r, f, ref.counts.count);
            if (c.status() == null) {
                print("C3.INT seq={d} {s} envelope rc=1 untouched\n", .{ seq, @tagName(c.fault) });
                continue;
            }
            const h = &reply.hap;
            const work = &reply.counts;
            print("C3.INT seq={d} {s}/{s} rc=0 status={d} requested/selected/executed=0x{x}/0x{x}/0x{x} fallback={d} arch={d} grant/plan={d}/{d} lock/unlock/release={d}/{d}/{d} guard_bad={d} K/V={d}/{d} fences={d}/{d} QK/PV/drains={d}/{d}/{d} checked={d}\n", .{
                seq, @tagName(c.pattern), @tagName(c.fault), h.status, r.requested, reply.selected, h.sample_bits, reply.fallback, h.arch, h.vtcm_size, reply.planned, h.lock_rc, h.unlock_rc, h.release_rc, h.mismatches,
                work.k_bytes, work.v_bytes, work.k_fences, work.v_fences, work.qk_tiles, work.pv_tiles, work.drains, work.checked,
            });
            try checkReply(c, r, &ref.counts, reply);
            for (0..ref.counts.count) |i| {
                const tile = &trace[i];
                errdefer print("C3.INT seq={d} tile={d} first={d} stage mismatch\n", .{ seq, i, tile.first });
                try checkTile(r.rows, &ref.tiles[i], tile);
                const head = &tile.heads[0];
                print("  first={d} masks={x}/{x} dQ/dK0/dP/dV0={e}/{e}/{e}/{e} max/mass/sum0={d}/{d}/{d} claim/fence={d}/{d}\n", .{
                    tile.first, tile.masks[0], tile.masks[1], head.q.scale, tile.groups[0].keys[0].scale, head.p.scale, tile.groups[0].values[0].scale,
                    head.maximum, head.mass, head.numerator[0], reply.timeline.tiles[i].claim, reply.timeline.tiles[i].fenced,
                });
            }
            if (c.status() != 0) continue;
            try checkOutput(ref, &trace[ref.counts.count - 1], out[0..ref.counts.checked]);
            if (r.reverse == 1) {
                for (forward, out) |x, y| if (!near(x, y)) return error.ReductionDrift;
            } else if (c.pattern == .rise or c.pattern == .mixed) @memcpy(&forward, out);
        }
        // Last case is a verified two-row forward control. Keep the actual
        // device result, never the oracle, as the bitwise replay reference.
        const live = std.mem.sliceAsBytes(trace[0..ref.counts.count]);
        const fixed = try t.allocator.dupe(u8, live);
        defer t.allocator.free(fixed);
        var seed: u32 = 0x26759;
        var spectrum = Spectrum{};
        for (0..repeats) |i| {
            const holds = jitter(&seed);
            const c = cases[cases.len - 1];
            var r = c.request(cases.len + i + 1);
            r.write_us = holds[0];
            r.read_us = holds[1];
            errdefer print("C3.INT failed seq={d} holds={d}/{d}\n", .{ r.sequence, r.write_us, r.read_us });
            try rpc.call(c, &r, f, ref.counts.count);
            try checkReply(c, r, &ref.counts, reply);
            try checkFixed(fixed, live);
            try checkFixed(std.mem.asBytes(&forward), std.mem.sliceAsBytes(out));
            const m = reply.measured;
            spectrum.observe(m);
            print("C3.INT seq={d} hold_us={d}/{d} observed={d}/{d} bits=ok\n", .{ r.sequence, r.write_us, r.read_us, m.write_end - m.write_begin, m.read_end - m.read_begin });
        }
        try spectrum.check();
        print("C3.INT runs={d} seed=0x26759 bitwise O + all tile stages matched\n", .{repeats});
    }
};

fn native() !void {
    var b: Buffers = undefined;
    var allocated: usize = 0;
    defer for (b[0..allocated]) |page| t.allocator.free(page);
    for (&b, sizes) |*page, size| {
        page.* = try t.allocator.alignedAlloc(u8, .fromByteUnits(128), std.mem.alignForward(usize, size + 1, 4096));
        allocated += 1;
    }
    var len: u32 = probe.uri.len + 1;
    var name = probe.uri.* ++ [_]u8{0};
    var open = [_]probe.RemoteArg{ arg(std.mem.asBytes(&len), 4), arg(&name, len), .{ .h64 = 0 } };
    if (home_hmx_probe_handle_invoke(0, 0x00020001, &open) != 0 or open[2].h64 == 0) return error.OpenFailed;
    const rpc = Rpc{ .invoke = home_hmx_probe_handle_invoke, .handle = open[2].h64, .b = b, .device = false };
    const result = rpc.run();
    var close = [_]probe.RemoteArg{.{ .h64 = rpc.handle }};
    const rc = home_hmx_probe_handle_invoke(0, 0x01000010, &close);
    print("C3.INT native close_rc={d}\n", .{rc});
    if (rc != 0) return error.CloseFailed;
    try result;
}

test "C3.INT forced synchronous method 12: recognized native denial or real cDSP W8A8 HMX" {
    const path = t.environ.getPosix("DSP_LIBRARY_PATH") orelse return native();
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    probe.installWatchdog(); // _exit(124) without reusing/freeing a hung request
    _ = std.c.alarm(90);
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
        const bytes = std.mem.alignForward(usize, size + 1, 4096);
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
    const rpc = Rpc{ .invoke = api.remote_handle64_invoke, .handle = handle, .b = b, .device = true };
    const result = rpc.run();
    const rc = api.remote_handle64_close(handle);
    print("C3.INT cDSP close_rc={d}\n", .{rc});
    if (rc != 0) return error.CloseFailed;
    try result;
}
