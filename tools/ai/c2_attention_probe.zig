//! C2: zig test tools/ai/c2_attention_probe.zig -lc -dynamic --test-filter C2
//! On Ventuno set DSP_LIBRARY_PATH to the trusted libhome_hmx_probe.so directory.
//! Method 10: [request, Q, K, V, mask] -> [reply, O], disjoint 128-aligned rpcmem.
//! Data nLen = live bytes + two 128-byte guards. FP32 post-RoPE Q/O [rows,16,128],
//! K/V [slots,4,128] in ring order. Byte mask [rows,slots] in chronological order:
//! 1 permits, subject to causality and window (0 full, 256 including the query).
//! One synchronous block of 1..4 rows, 1..384 slots. No fallback or pipelining.
const std = @import("std");
const testing = std.testing;
const print = std.debug.print;
const probe = @import("hmx_probe.zig");
const c1 = @import("attention_reference.zig");

const method: u32 = 0x0a050200;
const kernel: u32 = 0x314e5441; // ATN1, only after HVX128 execution, fences and teardown
const invalid = 30;
const empty_mask = 31;
const insufficient = 32;
const max_grant = 8 << 20;
const max_rows = 4;
const max_slots = 384;
const q_width = 16 * 128;
const kv_width = 4 * 128;
const tile_keys = 32;
const guard = 128;

// One worker, fixed 32-key panel even for the tail. Each region starts on 128:
// edge guards 2*128, state 128, scales 128, HVX scratch 512, K/V 2*32*2048,
// Q and in-place numerator/O 2*rows*8192, logits reused as probabilities
// rows*16*32*4, max and denominator 2*align128(rows*16*4). No prefix scores.
// Independent byte totals for rows 1..4. CRM can round its physical grant up;
// the DSP planner must use min(actual grant, scratch_cap), without rounding up.
const required = [_]u32{ 150784, 169216, 187904, 206336 };
const Request = extern struct {
    version: u32 = 1,
    sequence: u32 = 0,
    rows: u32,
    slots: u32,
    query_start: u32,
    key_start: u32 = 0,
    first_slot: u32 = 0,
    window: u32 = 0,
    tile: u32 = tile_keys,
    scratch_cap: u32 = max_grant,
    scale: f32 = 1.0 / @sqrt(128.0),
};

// One entry per loaded chronological tile, emitted after consumption. Each
// span is one fenced K and one fenced V copy, offset from each argument base.
// Split only at ring wrap. No entry or DMA for an invisible tile. Bit i of
// masks[r] means key first+i actually contributed to row r. For head 0 report
// running state after the tile, including unnormalized lane 0; empty = zeros.
// Unused entries/fields are zero. No expected values are sent to the DSP.
const Span = extern struct { offset: u32, bytes: u32 };
const State = extern struct { maximum: f32, mass: f32, numerator: f32 };
const Tile = extern struct { first: u32, spans: [2]Span, masks: [max_rows]u32, states: [max_rows]State };
const Trace = extern struct {
    k_bytes: u32,
    v_bytes: u32,
    k_fences: u32,
    v_fences: u32,
    hvx_dots: u32, // completed 128-lane QK products, not scheduled work
    count: u32,
    tiles: [max_slots / tile_keys]Tile,
};
const Reply = extern struct {
    version: u32,
    sequence: u32,
    status: u32,
    arch: u32,
    kernel_id: u32,
    grant: u32,
    alignment: u32,
    usable: u32,
    planned: u32,
    lock_rc: i32,
    unlock_rc: i32,
    release_rc: i32,
    guard_mismatches: u32,
    trace: Trace,
};
comptime {
    if (@sizeOf(Request) != 44 or @offsetOf(Request, "scale") != 40 or @sizeOf(Span) != 8 or
        @sizeOf(State) != 12 or @sizeOf(Tile) != 84 or @offsetOf(Tile, "states") != 36 or
        @sizeOf(Trace) != 1032 or @offsetOf(Trace, "tiles") != 24 or
        @sizeOf(Reply) != 1084 or @offsetOf(Reply, "trace") != 52)
        @compileError("C2 attention ABI mismatch");
}

const Case = struct {
    pattern: enum { rise, carry, full, sliding, mixed, one, two },
    cap: ?u32 = null,
    fault: enum {
        none, short, oversize, wrap_tile, slot, width, prefix, overflow, mask_value, empty, mask_length,
        zero_rows, many_rows, zero_slots, many_slots, q_short, q_long, k_short, k_long, v_short, v_long,
    } = .none,
    status: u32 = 0,

    fn request(self: Case, seq: usize) Request {
        var r: Request = switch (self.pattern) {
            .rise => .{ .rows = 3, .slots = 67, .query_start = 64, .scale = 1 },
            .carry => .{ .rows = 2, .slots = 66, .query_start = 64, .scale = 1 },
            .full => .{ .rows = 4, .slots = 321, .query_start = 256 },
            .sliding => .{ .rows = 4, .slots = 321, .query_start = 256, .first_slot = 319, .window = 256, .scratch_cap = 206336 },
            .mixed => .{ .rows = 4, .slots = 353, .query_start = 588, .key_start = 300, .first_slot = 300, .window = 256 },
            .one => .{ .rows = 1, .slots = 1, .query_start = 0, .scratch_cap = 150784 },
            .two => .{ .rows = 2, .slots = 33, .query_start = 31, .scratch_cap = 169216 },
        };
        r.sequence = @intCast(seq);
        if (self.cap) |cap| r.scratch_cap = cap;
        switch (self.fault) {
            .short => r.scratch_cap -= 1,
            .oversize => r.tile = 4096, // K/V alone exceed even the maximum grant
            .wrap_tile => r.tile = 0x80000020, // u32 panel multiplication aliases tile 32
            .slot => r.first_slot = r.slots,
            .width => r.window = 255,
            .prefix => {
                r.key_start = 1;
                r.query_start = 1;
            },
            .overflow => r.query_start = 0xfffffffe,
            .zero_rows => r.rows = 0,
            .many_rows => r.rows = max_rows + 1,
            .zero_slots => r.slots = 0,
            .many_slots => r.slots = max_slots + 1,
            else => {},
        }
        return r;
    }

    // Q, K, V, mask, O nLen. Geometry denials use exactly sized buffers;
    // length denials mutate one input only, leaving output capacity intact.
    fn lengths(self: Case, r: Request) [5]u32 {
        const q = 2 * guard + r.rows * q_width * 4;
        const kv = 2 * guard + r.slots * kv_width * 4;
        var n = [_]u32{ q, kv, kv, 2 * guard + r.rows * r.slots, q };
        switch (self.fault) {
            .q_short => n[0] -= 1,
            .q_long => n[0] += 1,
            .k_short => n[1] -= 1,
            .k_long => n[1] += 1,
            .v_short => n[2] -= 1,
            .v_long => n[2] += 1,
            .mask_length => n[3] -= 1,
            else => {},
        }
        return n;
    }
};
const cases = [_]Case{
    .{ .pattern = .rise },
    .{ .pattern = .full },
    .{ .pattern = .sliding },
    .{ .pattern = .mixed },
    .{ .pattern = .one },
    .{ .pattern = .one, .fault = .short, .status = insufficient },
    .{ .pattern = .sliding, .fault = .short, .status = insufficient },
    .{ .pattern = .one, .fault = .oversize, .status = invalid },
    .{ .pattern = .one, .fault = .wrap_tile, .status = invalid },
    .{ .pattern = .one, .fault = .slot, .status = invalid },
    .{ .pattern = .one, .fault = .width, .status = invalid },
    .{ .pattern = .one, .fault = .prefix, .status = invalid },
    .{ .pattern = .rise, .fault = .overflow, .status = invalid },
    .{ .pattern = .one, .fault = .mask_value, .status = invalid },
    .{ .pattern = .rise, .fault = .empty, .status = empty_mask },
    .{ .pattern = .sliding, .fault = .empty, .status = empty_mask },
    .{ .pattern = .one, .fault = .mask_length, .status = invalid },
    .{ .pattern = .two, .fault = .short, .status = insufficient },
    .{ .pattern = .two },
    .{ .pattern = .rise, .cap = 187904, .fault = .short, .status = insufficient },
    .{ .pattern = .rise, .cap = 187904 },
    .{ .pattern = .carry },
    .{ .pattern = .full, .fault = .zero_rows, .status = invalid },
    .{ .pattern = .full, .fault = .many_rows, .status = invalid },
    .{ .pattern = .one, .fault = .zero_slots, .status = invalid },
    .{ .pattern = .one, .fault = .many_slots, .status = invalid },
    .{ .pattern = .two, .fault = .q_short, .status = invalid },
    .{ .pattern = .two, .fault = .q_long, .status = invalid },
    .{ .pattern = .two, .fault = .k_short, .status = invalid },
    .{ .pattern = .two, .fault = .k_long, .status = invalid },
    .{ .pattern = .two, .fault = .v_short, .status = invalid },
    .{ .pattern = .two, .fault = .v_long, .status = invalid },
    .{ .pattern = .rise }, // same mappings after denials, fresh sequence
};

fn integer(n: usize) f32 {
    return @floatFromInt(n);
}
const tags = [_]f32{ 11, -23, 37, 91 };
// Reserve the first illegal dimensions only in host fixtures and mappings.
// The accepted geometry, reference workspace and wire ABI do not grow.
const fixture_rows = max_rows + 1;
const fixture_slots = max_slots + 1;
const Fixture = struct {
    q: [fixture_rows * q_width]f32,
    k: [fixture_slots * kv_width]f32,
    v: [fixture_slots * kv_width]f32,
    mask: [fixture_rows * fixture_slots]u8,

    fn data(f: *const Fixture, r: Request) [4][]const u8 {
        return .{ std.mem.sliceAsBytes(f.q[0 .. r.rows * q_width]), std.mem.sliceAsBytes(f.k[0 .. r.slots * kv_width]), std.mem.sliceAsBytes(f.v[0 .. r.slots * kv_width]), f.mask[0 .. r.rows * r.slots] };
    }

    fn seed(f: *Fixture, c: Case, r: Request) void {
        for (0..r.rows) |row| {
            for (0..16) |h| {
                const q = f.q[row * q_width + h * 128 ..][0..128];
                @memset(q, 0);
                if (c.pattern == .rise or c.pattern == .carry) q[0] = ([_]f32{ 1, -1, 0.5, 2 })[h % 4];
                if (c.pattern == .mixed) for (q, 0..) |*x, l| {
                    x.* = (integer((row * 17 + h * 13 + l * 7 + (l * h) % 17) % 29) - 14) / 16;
                };
            }
            for (0..r.slots) |i| {
                var permit = switch (c.pattern) {
                    .rise => switch (row) {
                        0 => i == 0 or i == 31 or i == 32 or i >= 63,
                        1 => i == 32 or i == 64 or i == 65,
                        else => i == 66,
                    },
                    .carry => if (row == 0) i == 0 or i == 31 or i == 64 else i == 32 or i == 63 or i == 65,
                    .mixed => (i < 64 or i >= 96) and (row != 0 or i >= 96) and (i + 3 * row) % 11 != 5,
                    else => true,
                };
                if (c.fault == .empty and row == 1) permit = c.pattern == .sliding and (i == 0 or i == 320);
                f.mask[row * r.slots + i] = if (c.fault == .mask_value) 2 else @intFromBool(permit);
            }
        }
        for (0..r.slots) |i| {
            const slot = (r.first_slot + i) % r.slots;
            for (0..4) |h| {
                const k = f.k[slot * kv_width + h * 128 ..][0..128];
                const v = f.v[slot * kv_width + h * 128 ..][0..128];
                @memset(k, 0);
                for (v, 0..) |*x, l| x.* = (integer((i * 7 + h * 11 + l * 19 + (i * l) % 23) % 47) - 23) / 16;
                v[1] = tags[h];
                switch (c.pattern) {
                    .rise, .carry => {
                        k[0] = switch (i) {
                            0 => if (c.pattern == .carry) -2 else 0,
                            31 => if (c.pattern == .carry) -1 else 0,
                            32, 63 => 1,
                            64 => 2,
                            65 => 200,
                            66 => -200,
                            else => 80,
                        };
                        v[0] = switch (i) { 0 => 1, 31 => 3, 32 => 4, 63 => 6, 64 => 9, 65 => -9, 66 => 7, else => 40 };
                    },
                    .mixed => {
                        for (k, 0..) |*x, l| x.* = (integer((i * 19 + h * 23 + l * 5 + (i * l) % 13) % 31) - 15) / 16;
                        v[0] = if (i < 33 or (i >= 64 and i < 96) or i > 291) 4096 else integer(i % 17 + 1) / 16;
                    },
                    else => {
                        v[0] = integer(i);
                        // Older keys 1,2,3 have distinct last consumers in the sliding block.
                        for (1..4) |j| v[j + 1] = if (i == j) 256 * integer(j) else 0;
                    },
                }
            }
        }
    }
};

// Widen the exact wire values. C1 dense and scalar tiled own separate indexing,
// visibility and normalization; neither consumes any device or trace result.
const Reference = struct {
    q: [max_rows * q_width]f64,
    k: [max_slots * kv_width]f64,
    v: [max_slots * kv_width]f64,
    mask: [max_rows * max_slots]bool,
    output: [max_rows * q_width]f64,
    trace: Trace,

    fn compute(ref: *Reference, f: *const Fixture, c: Case, r: Request) !void {
        ref.trace = std.mem.zeroes(Trace);
        if (c.status == invalid or c.status == insufficient) return;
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
        var scalar: [max_rows * q_width]f64 = undefined;
        const out = ref.output[0..nq];
        if (c.status == empty_mask) {
            try testing.expectError(error.EmptyMask, c1.dense(input, &scores, out));
            try testing.expectError(error.EmptyMask, c1.tiled(input, 32, scalar[0..nq]));
            return;
        }
        try c1.dense(input, &scores, out);
        try c1.tiled(input, 32, scalar[0..nq]);
        for (out, scalar[0..nq]) |a, b| try testing.expectApproxEqAbs(a, b, 2e-11);
        ref.trace = traceOracle(f, r);
    }
};

// Recompute each selected prefix from scratch (no online rescaling). Count
// physical transfers once per tile for all rows, four KV groups and 16 heads.
fn traceOracle(f: *const Fixture, r: Request) Trace {
    var t = std.mem.zeroes(Trace);
    var scores: [max_rows][max_slots]f64 = @splat(@splat(-std.math.inf(f64)));
    var values: [max_slots]f64 = undefined;
    var begin: u32 = 0;
    while (begin < r.slots) : (begin += tile_keys) {
        const end = @min(r.slots, begin + tile_keys);
        var tile = std.mem.zeroes(Tile);
        tile.first = r.key_start + begin;
        for (begin..end) |i| {
            const slot = if (i < r.slots - r.first_slot) i + r.first_slot else i - (r.slots - r.first_slot);
            values[i] = f.v[slot * kv_width];
            for (0..r.rows) |row| {
                const pos = r.query_start + row;
                const key = r.key_start + i;
                if (key > pos or (r.window != 0 and pos - key >= r.window) or f.mask[row * r.slots + i] == 0) continue;
                tile.masks[row] |= @as(u32, 1) << @intCast(i - begin);
                t.hvx_dots += 16;
                var dot: f64 = 0;
                for (0..128) |l| dot += @as(f64, f.q[row * q_width + l]) * f.k[slot * kv_width + l];
                scores[row][i] = dot * r.scale;
            }
        }
        if (std.mem.allEqual(u32, &tile.masks, 0)) continue;
        const first = (begin + r.first_slot) % r.slots;
        const n = @min(end - begin, r.slots - first);
        tile.spans[0] = .{ .offset = guard + first * 2048, .bytes = n * 2048 };
        if (n < end - begin) tile.spans[1] = .{ .offset = guard, .bytes = (end - begin - n) * 2048 };
        for (tile.spans) |s| {
            if (s.bytes == 0) continue;
            t.k_bytes += s.bytes;
            t.v_bytes += s.bytes;
            t.k_fences += 1;
            t.v_fences += 1;
        }
        for (0..r.rows) |row| {
            const prefix = scores[row][0..end];
            const maximum = std.mem.max(f64, prefix);
            if (maximum == -std.math.inf(f64)) continue;
            var mass: f64 = 0;
            var numerator: f64 = 0;
            for (prefix, values[0..end]) |score, v| {
                const weight = @exp(score - maximum);
                mass += weight;
                numerator += weight * v;
            }
            tile.states[row] = .{ .maximum = @floatCast(maximum), .mass = @floatCast(mass), .numerator = @floatCast(numerator) };
        }
        t.tiles[t.count] = tile;
        t.count += 1;
    }
    return t;
}

fn closeEnough(want: f64, got: f32) !void {
    if (!std.math.isFinite(want) or !std.math.isFinite(got)) return error.NonFinite;
    if (@abs(want - got) > 1e-5 + 1e-4 * @abs(want)) return error.ValueMismatch;
}

fn checkReply(r: Request, status: u32, want: *const Trace, got: *const Reply) !void {
    if (got.version != 1 or got.sequence != r.sequence) return error.InvalidReply;
    if (got.status != status) return error.DeviceStatus;
    if (status == invalid or status == empty_mask) {
        if (!std.mem.allEqual(u8, std.mem.asBytes(got)[12..], 0)) return error.DirtyRejection;
        return;
    }
    if (got.arch != 75 or got.kernel_id != (if (status == 0) kernel else 0)) return error.WrongPath;
    if (got.planned != required[r.rows - 1] or got.grant < got.planned or got.grant > max_grant or
        got.alignment < 128 or got.alignment > 4096 or !std.math.isPowerOfTwo(got.alignment) or
        got.usable != @min(got.grant, r.scratch_cap) or (got.usable < got.planned) != (status == insufficient) or
        got.lock_rc != 0 or got.unlock_rc != 0 or got.release_rc != 0 or got.guard_mismatches != 0) return error.BadGrant;
    const t = &got.trace;
    if (t.count != want.count or t.hvx_dots != want.hvx_dots or t.k_bytes != want.k_bytes or t.v_bytes != want.v_bytes or
        t.k_fences != want.k_fences or t.v_fences != want.v_fences) return error.WrongWork;
    for (want.tiles[0..want.count], t.tiles[0..t.count]) |a, b| {
        if (a.first != b.first or !std.meta.eql(a.spans, b.spans)) return error.DmaRange;
        if (!std.mem.eql(u32, &a.masks, &b.masks)) return error.Visibility;
        for (a.states, b.states) |expected, actual| {
            if (expected.mass == 0) {
                if (!std.mem.allEqual(u8, std.mem.asBytes(&actual), 0)) return error.NonemptyState;
                continue;
            }
            try closeEnough(expected.maximum, actual.maximum);
            try closeEnough(expected.mass, actual.mass);
            try closeEnough(expected.numerator, actual.numerator);
        }
    }
    if (!std.mem.allEqual(u8, std.mem.sliceAsBytes(t.tiles[t.count..]), 0)) return error.ExtraTrace;
}

fn checkGuards(page: []const u8, live: usize) !void {
    if (!std.mem.allEqual(u8, page[0..guard], 0xff) or !std.mem.allEqual(u8, page[guard + live ..], 0xff)) return error.GuardChanged;
}

test "C2 frozen input SHA-256, independent FP64 oracles, hand-checked masks, rescaling and last consumers" {
    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    const ref = try testing.allocator.create(Reference);
    defer testing.allocator.destroy(ref);
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var exact: [max_rows]bool = @splat(false);
    var below: [max_rows]bool = @splat(false);
    for (cases, 1..) |c, seq| {
        const r = c.request(seq);
        f.seed(c, r);
        // LE request, five LE nLen words, then Q,K,V and mask live bytes.
        hash.update(std.mem.asBytes(&r));
        const lengths = c.lengths(r);
        hash.update(std.mem.asBytes(&lengths));
        for (f.data(r)) |bytes| hash.update(bytes);
        if (r.rows == 0 or r.rows > max_rows or r.slots == 0 or r.slots > max_slots) {
            try testing.expectEqual(@as(u32, invalid), c.status);
            continue;
        }
        try ref.compute(f, c, r);
        const minimum = required[r.rows - 1];
        if (r.scratch_cap == minimum and c.status == 0) exact[r.rows - 1] = true;
        if (r.scratch_cap == minimum - 1 and c.status == insufficient) below[r.rows - 1] = true;
        if (c.status != 0) continue;
        const t = &ref.trace;
        for (0..r.rows) |row| {
            for (0..16) |h| {
                const out = ref.output[row * q_width + h * 128 ..][0..128];
                try testing.expectApproxEqAbs(@as(f64, tags[h / 4]), out[1], 2e-11);
                if (c.pattern == .full) try testing.expectEqual(128 + integer(row) / 2, out[0]);
                if (c.pattern == .two) try testing.expectEqual(15.5 + integer(row) / 2, out[0]);
                if (c.pattern == .sliding) {
                    try testing.expectEqual(128.5 + integer(row), out[0]);
                    for (1..4) |j| try testing.expectEqual(if (row < j) integer(j) else 0, out[j + 1]);
                }
            }
        }
        switch (c.pattern) {
            .two => {
                // Only the second query can consume the one-key tail.
                try testing.expectEqualSlices(u32, &.{ 0xffffffff, 0xffffffff, 0, 0 }, &t.tiles[0].masks);
                try testing.expectEqualSlices(u32, &.{ 0, 1, 0, 0 }, &t.tiles[1].masks);
                try testing.expect(t.count == 2 and t.k_fences == 2 and t.v_bytes == 67584 and t.hvx_dots == 1040);
            },
            .carry => {
                // Row 1 brings tile 1 in; row 0 must keep its negative maximum
                // and both sums untouched, then rescale them from -1 to +2.
                try testing.expect(t.count == 3 and t.tiles[1].first == 32);
                try testing.expectEqualSlices(u32, &.{ 0x80000001, 0, 0, 0 }, &t.tiles[0].masks);
                try testing.expectEqualSlices(u32, &.{ 0, 0x80000001, 0, 0 }, &t.tiles[1].masks);
                try testing.expectEqualSlices(u32, &.{ 1, 2, 0, 0 }, &t.tiles[2].masks);
                const e = @exp(@as(f64, -1));
                const before = t.tiles[0].states[0];
                try closeEnough(-1, before.maximum);
                try closeEnough(1 + e, before.mass);
                try closeEnough(3 + e, before.numerator);
                try testing.expectEqual(before, t.tiles[1].states[0]);
                const mass = 1 + (1 + e) * @exp(@as(f64, -3));
                const numerator = 9 + (3 + e) * @exp(@as(f64, -3));
                const after = t.tiles[2].states[0];
                try closeEnough(2, after.maximum);
                try closeEnough(mass, after.mass);
                try closeEnough(numerator, after.numerator);
                try testing.expectApproxEqAbs(numerator / mass, ref.output[0], 2e-11);
            },
            .rise => {
                const e = @exp(@as(f64, -1));
                try testing.expectApproxEqAbs((4 * e * e + 10 * e + 9) / (2 * e * e + 2 * e + 1), ref.output[0], 2e-11);
                try testing.expectEqual(@as(f64, 7), ref.output[2 * q_width]);
                try testing.expectEqualSlices(u32, &.{ 0x80000001, 0, 0, 0 }, &t.tiles[0].masks);
                try testing.expectEqualSlices(u32, &.{ 1, 3, 4, 0 }, &t.tiles[2].masks);
                try testing.expectEqual(@as(f32, -200), t.tiles[2].states[2].maximum);
            },
            .sliding => {
                // Union [1,259] spans 259 keys. Two future tiles are never transferred.
                try testing.expectEqualSlices(u32, &.{ 0xfffffffe, 0xfffffffc, 0xfffffff8, 0xfffffff0 }, &t.tiles[0].masks);
                try testing.expectEqualSlices(u32, &.{ 1, 3, 7, 15 }, &t.tiles[8].masks);
                try testing.expect(t.count == 9 and t.k_fences == 10 and t.v_bytes == 589824 and t.hvx_dots == 16384);
            },
            .mixed => {
                // Skip expired tile 0, explicitly invisible tile 2 and future tiles 10/11.
                try testing.expect(t.count == 8 and t.tiles[0].first == 332 and t.tiles[1].first == 396);
                try testing.expect(t.k_bytes == 524288 and t.v_fences == 9 and t.tiles[0].masks[0] == 0);
            },
            else => {},
        }
    }
    try testing.expect(std.mem.allEqual(bool, &exact, true) and std.mem.allEqual(bool, &below, true));
    try testing.expectEqualStrings("210bd7f9512815668752d2b609e4a369cb2b688069f002f5b2f5e7e338a210b9", &std.fmt.bytesToHex(hash.finalResult(), .lower));
}

test "C2 catches premature replacement of the oldest live keys and incorrect GQA selection" {
    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    const ref = try testing.allocator.create(Reference);
    defer testing.allocator.destroy(ref);
    const c = Case{ .pattern = .sliding };
    const r = c.request(1);
    f.seed(c, r);
    try ref.compute(f, c, r);
    const last = 2 * q_width + 4; // key 3 still contributes to query 258
    const fourth_head = 3 * 128 + 1;
    const retained = ref.output[last];
    const tag = ref.output[fourth_head];
    // At first_slot=319, key 3 is slot 1 and key 259 is slot 257. A cache
    // truncated to 256 on append would replace the former with the latter.
    f.v[kv_width + 4] = f.v[257 * kv_width + 4];
    for (0..r.slots) |i| f.v[i * kv_width + 1] = f.v[i * kv_width + 128 + 1];
    try ref.compute(f, c, r);
    try testing.expectError(error.ValueMismatch, closeEnough(retained, @floatCast(ref.output[last])));
    try testing.expectError(error.ValueMismatch, closeEnough(tag, @floatCast(ref.output[fourth_head])));
}

test "C2 rejects fallback, duplicate DMA, bad spans, wrong masks, stale state, lost rescaling, guards and scratch overrun" {
    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    const r = cases[0].request(1);
    f.seed(cases[0], r);
    const want = traceOracle(f, r);
    var good = std.mem.zeroes(Reply);
    good.version = 1;
    good.sequence = 1;
    good.arch = 75;
    good.kernel_id = kernel;
    good.grant = 1 << 20;
    good.alignment = 128;
    good.usable = good.grant;
    good.planned = 187904;
    good.trace = want;
    try checkReply(r, 0, &want, &good);
    var bad = good;
    bad.kernel_id = 0;
    try testing.expectError(error.WrongPath, checkReply(r, 0, &want, &bad));
    bad = good;
    bad.trace.k_fences *= 4;
    try testing.expectError(error.WrongWork, checkReply(r, 0, &want, &bad));
    bad = good;
    bad.trace.tiles[1].spans[0].offset += 2048;
    try testing.expectError(error.DmaRange, checkReply(r, 0, &want, &bad));
    bad = good;
    bad.trace.tiles[2].masks[0] |= 2;
    try testing.expectError(error.Visibility, checkReply(r, 0, &want, &bad));
    bad = good;
    bad.trace.tiles[0].states[1].mass = 1;
    try testing.expectError(error.NonemptyState, checkReply(r, 0, &want, &bad));
    bad = good;
    bad.trace.tiles[1].states[0].mass = 2 + 2; // missed exp(-1) correction
    try testing.expectError(error.ValueMismatch, checkReply(r, 0, &want, &bad));
    bad = good;
    bad.trace.tiles[1].states[0].numerator = 4 + 10;
    try testing.expectError(error.ValueMismatch, checkReply(r, 0, &want, &bad));
    bad = good;
    bad.grant = good.planned - 1;
    bad.usable = bad.grant;
    try testing.expectError(error.BadGrant, checkReply(r, 0, &want, &bad));
    const carry = Case{ .pattern = .carry };
    const gap = carry.request(1);
    f.seed(carry, gap);
    const carried = traceOracle(f, gap);
    bad = good;
    bad.planned = 169216;
    bad.trace = carried;
    bad.trace.tiles[1].states[0] = std.mem.zeroes(State);
    try testing.expectError(error.ValueMismatch, checkReply(gap, 0, &carried, &bad));
    const no_work = std.mem.zeroes(Trace);
    for (cases, 1..) |c, seq| {
        if (c.status == invalid) {
            const denied = c.request(seq);
            bad = std.mem.zeroes(Reply);
            bad.version = 1;
            bad.sequence = denied.sequence;
            bad.status = invalid;
            try checkReply(denied, invalid, &no_work, &bad);
            bad.trace.k_bytes = 1;
            try testing.expectError(error.DirtyRejection, checkReply(denied, invalid, &no_work, &bad));
        }
        if (c.status != insufficient) continue;
        const short = c.request(seq);
        bad = good;
        bad.sequence = short.sequence;
        bad.status = insufficient;
        bad.kernel_id = 0;
        bad.planned = short.scratch_cap + 1;
        bad.usable = short.scratch_cap;
        bad.trace = no_work;
        try checkReply(short, insufficient, &no_work, &bad);
        bad.trace.v_fences = 1;
        try testing.expectError(error.WrongWork, checkReply(short, insufficient, &no_work, &bad));
    }
    try testing.expectError(error.NonFinite, closeEnough(1, std.math.nan(f32)));
    var page: [257]u8 = @splat(0xff);
    page[129] = 0;
    try testing.expectError(error.GuardChanged, checkGuards(&page, 1));
}

const Buffers = [7][]align(128) u8;
fn arg(b: []u8, len: usize) probe.RemoteArg {
    return .{ .buf = .{ .pv = b.ptr, .nLen = len } };
}

fn run(api: probe.Api, handle: u64, b: Buffers) !void {
    // Exercise the approved A2.DMA minimum through the same skeleton/handle
    // before attributing rc=1 to the dispatcher default on method 10.
    const control = [_]u32{ 1, 0x81, 1, 1, 128, 128, 128, 128 };
    @memcpy(b[0][0..32], std.mem.asBytes(&control));
    @memset(b[1], 0x42);
    @memset(b[5], 0xff);
    @memset(b[6], 0xff);
    var ping = [_]probe.RemoteArg{ arg(b[0], 32), arg(b[1], 257), arg(b[5], 52), arg(b[6], 257) };
    if (api.remote_handle64_invoke(handle, 0x08020200, &ping) != 0) return error.ControlInvokeFailed;
    const words = std.mem.bytesAsSlice(u32, b[5][0..52]);
    if (!std.mem.eql(u32, words[0..5], &.{ 1, 0x81, 0, 75, 0x31414d44 }) or
        words[5] < 257 or words[5] > max_grant or !std.mem.eql(u32, words[6..10], &.{ 1, 1, 1, 1 }) or
        words[10] != (@as(u32, 2166136261 ^ 0x42) *% 16777619) or words[11] != 0 or words[12] != 0 or b[6][128] != 0x42)
        return error.ControlReplyFailed;
    try checkGuards(b[6], 1);
    print("C2 control method=8 rc=0 seq=129 status=0 arch=75 kernel=DMA1 bytes=1/1 fences=1/1 grant={d} release=0\n", .{words[5]});

    const f = try testing.allocator.create(Fixture);
    defer testing.allocator.destroy(f);
    const ref = try testing.allocator.create(Reference);
    defer testing.allocator.destroy(ref);
    for (cases, 1..) |c, seq| {
        const r = c.request(seq);
        f.seed(c, r);
        try ref.compute(f, c, r);
        const data = f.data(r);
        for (b) |page| @memset(page, 0xff);
        @memcpy(b[0][0..@sizeOf(Request)], std.mem.asBytes(&r));
        for (data, b[1..5]) |src, page| @memcpy(page[guard..][0..src.len], src);
        const live = data[0].len;
        const n = c.lengths(r);
        var args = [_]probe.RemoteArg{
            arg(b[0], @sizeOf(Request)), arg(b[1], n[0]), arg(b[2], n[1]), arg(b[3], n[2]),
            arg(b[4], n[3]), arg(b[5], @sizeOf(Reply)), arg(b[6], n[4]),
        };
        const rc = api.remote_handle64_invoke(handle, method, &args);
        if (rc != 0) {
            print("C2 method=0x{x:0>8} seq={d} rows={d} slots={d} tile={d} window={d} rc={d} expected=0\n", .{ method, seq, r.rows, r.slots, r.tile, r.window, rc });
            if (seq == 1 and rc == 1) return error.C2AttentionMethodUnsupportedOrRejected;
            return error.InvokeFailed;
        }
        const reply: *const Reply = @ptrCast(b[5].ptr);
        if (!std.mem.eql(u8, b[0][0..@sizeOf(Request)], std.mem.asBytes(&r)) or
            !std.mem.allEqual(u8, b[0][@sizeOf(Request)..], 0xff) or !std.mem.allEqual(u8, b[5][@sizeOf(Reply)..], 0xff)) return error.ControlChanged;
        for (data, b[1..5]) |src, page| {
            try checkGuards(page, src.len);
            if (!std.mem.eql(u8, src, page[guard..][0..src.len])) return error.InputChanged;
        }
        try checkGuards(b[6], live);
        print("C2 seq={d} status={d} kernel=0x{x} grant={d} usable={d} plan={d} guard_bad={d} release={d} K/V={d}/{d} fences={d}/{d} dots={d}\n", .{
            seq, reply.status, reply.kernel_id, reply.grant, reply.usable, reply.planned, reply.guard_mismatches, reply.release_rc,
            reply.trace.k_bytes, reply.trace.v_bytes, reply.trace.k_fences, reply.trace.v_fences, reply.trace.hvx_dots,
        });
        try checkReply(r, c.status, &ref.trace, reply);
        if (c.status != 0) {
            if (!std.mem.allEqual(u8, b[6], 0xff)) return error.PartialOutput;
            continue;
        }
        for (reply.trace.tiles[0..reply.trace.count]) |tile| {
            print("  first={d} spans={d}+{d},{d}+{d} masks={x},{x},{x},{x} row0 max={d} mass={d} sum0={d}\n", .{
                tile.first, tile.spans[0].offset, tile.spans[0].bytes, tile.spans[1].offset, tile.spans[1].bytes,
                tile.masks[0], tile.masks[1], tile.masks[2], tile.masks[3], tile.states[0].maximum, tile.states[0].mass, tile.states[0].numerator,
            });
        }
        const result = std.mem.bytesAsSlice(f32, b[6][guard..][0..live]);
        for (result, 0..) |y, i| closeEnough(ref.output[i], y) catch |err| {
            print("C2 seq={d} row={d} head={d} lane={d} expected={d} got={d}\n", .{ seq, i / q_width, i / 128 % 16, i % 128, ref.output[i], y });
            return err;
        };
    }
}

test "C2 forced synchronous HVX128 full/sliding attention on cDSP, DMA evidence and clean denials" {
    const path = testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    probe.installWatchdog(); // _exit(124) without freeing or resubmitting live mappings
    _ = std.c.alarm(15);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    const api = probe.Api.bind(&lib) orelse return error.MissingFastRpc;
    const alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem;
    const free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem;
    if (!api.enableUnsigned()) return error.UnsignedSession;
    if ((api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
    const q_bytes = 2 * guard + fixture_rows * q_width * 4;
    const kv_bytes = 2 * guard + fixture_slots * kv_width * 4;
    const sizes = [_]usize{ @sizeOf(Request), q_bytes, kv_bytes, kv_bytes, 2 * guard + fixture_rows * fixture_slots, @sizeOf(Reply), q_bytes };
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
    const result = run(api, handle, buffers);
    const close_rc = api.remote_handle64_close(handle);
    print("C2 close_rc={d}\n", .{close_rc});
    try testing.expectEqual(@as(c_int, 0), close_rc);
    try result;
}
