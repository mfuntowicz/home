//! Explicit V75 device check. No GGUF, simulator, or CPU fallback.
const std = @import("std");
const model = @import("hexagon/model.zig");
const pack = @import("hexagon/pack.zig");
const wire = @import("hexagon/wire.zig");
const Transport = @import("hexagon/fastrpc.zig").Transport;

const allocator = std.heap.page_allocator;
const print = std.debug.print;
const timeout_ms = 5000;
const gemm_op = 1;
const flash_op = 2;
const ffn_op = 3;
const qkvg_op = 4;
const integer_gemm_op = 9;
const integer_ffn_op = 11;
const integer_qkvg_op = 12;

const cases = [_]model.Shape{
    .{ .m = 16, .k = 2048, .n = 1 }, // partial tile, two HMX packets
    .{ .m = 1282, .k = 512, .n = 33 }, // partial final M and N tiles
    .{ .m = 512, .k = 2304, .n = 33 }, // 32 + 32 + 8 K tiles
    .{ .m = 2816, .k = 1024, .n = 1 },
    .{ .m = 768, .k = 4096, .n = 1 },
};

// Reuse the codec down projection already mapped by the GEMM checks.
const down_index = 2;
const ffn_shape = model.Shape{ .m = cases[down_index].k, .k = cases[down_index].m, .n = 3 };
const up_index = cases.len;
const gate_index = up_index + 1;

fn mix(index: usize) u32 {
    var x: u32 = @truncate(index);
    x = (x ^ (x >> 16)) *% 0x7feb352d;
    x = (x ^ (x >> 15)) *% 0x846ca68b;
    return x ^ (x >> 16);
}

fn fillInput(x: anytype, seed: usize) void {
    for (x, seed..) |*v, i| v.* = @floatCast((@as(f32, @floatFromInt(mix(i) % 17)) - 8) / 8);
}

const Fixture = struct {
    p: model.Projection,
    weights: []f32,
    segment: []align(4096) u8,
    offset: u32,

    const Kind = enum { projection, gate, balanced_gate };
    const gate_seed = 7919;

    fn init(shape: model.Shape, offset: u32, comptime kind: Kind) !Fixture {
        const p = model.find(shape.m, shape.k) orelse return error.MissingProjection;
        const weights = try allocator.alloc(f32, p.m * p.k);
        errdefer allocator.free(weights);
        // Each 16-output x 2-input group has a unique largest magnitude
        // (-8*d), including the tail. Stagger it between up and balanced
        // gate so the same hidden lanes aren't always largest in both.
        const peak_lane = if (kind == .balanced_gate) 8 else 0;
        const seed = if (kind == .projection) 0 else gate_seed;
        for (0..p.m) |m| {
            // Exercise different W8 scales in adjacent 32-output slabs.
            const gain: f32 = if (kind == .balanced_gate) @as(f32, @floatFromInt(2 + m / 32 % 3)) / 4 else 1;
            for (0..p.k / 2) |pair| {
                const tag = mix((m / 16) * (p.k / 2) + pair + 1 + seed);
                // Most gates sample the curved part of SiLU. A few banks
                // have a +/-32 first weight to straddle the LUT cutoff.
                const mag: f32 = if (kind == .gate and pair == 0 and m / 16 % 64 == 0)
                    4
                else
                    @as(f32, @floatFromInt(1 + (tag & 3))) / (if (kind == .gate) 128 else 512);
                const d = if (tag & 4 == 0) mag * gain else -mag * gain;
                const i = m * p.k + pair * 2;
                const codes = mix(i + 73 + seed);
                weights[i] = d * (if (m % 16 == peak_lane) -8 else @as(f32, @floatFromInt(codes % 15)) - 7);
                weights[i + 1] = d * (@as(f32, @floatFromInt((codes >> 16) % 15)) - 7);
            }
        }
        const size = std.mem.alignForward(usize, offset + p.bytes, @max(4096, std.heap.pageSize()));
        const segment = try allocator.alignedAlloc(u8, .fromByteUnits(4096), size);
        errdefer allocator.free(segment);
        @memset(segment[0..offset], 0);
        @memset(segment[offset + p.bytes ..], 0);
        try pack.pack(p, .F32, std.mem.sliceAsBytes(weights), segment[offset..][0..p.bytes]);
        return .{ .p = p, .weights = weights, .segment = segment, .offset = offset };
    }

    fn deinit(self: Fixture) void {
        allocator.free(self.segment);
        allocator.free(self.weights);
    }
};

fn stage(t: *Transport, x: []const f32) !void {
    const input = try t.input(x.len);
    for (input, x) |*dst, src| dst.* = @floatCast(src);
}

// All projected widths and head dimensions are multiples of 32.
fn dot(x: []const f32, w: []const f32) f32 {
    const V = @Vector(8, f32);
    var sum: V = @splat(0);
    var i: usize = 0;
    while (i < x.len) : (i += 8) {
        const a: V = x[i..][0..8].*;
        const b: V = w[i..][0..8].*;
        sum += a * b;
    }
    return @reduce(.Add, sum);
}

fn compare(expected: anytype, actual: []const f16, width: usize, max_limit: f32, rel_limit: f64) !void {
    if (expected.len != actual.len) return error.WrongOutputSize;
    var peak: f32 = 0;
    var worst: usize = 0;
    var err2: f64 = 0;
    var norm2: f64 = 0;
    for (expected, actual, 0..) |value, half, i| {
        const ref: f32 = value;
        const got: f32 = half;
        if (!std.math.isFinite(got) or !std.math.isFinite(ref)) {
            print("nonfinite token={d} lane={d} ref={d} dsp={d}\n", .{ i / width, i % width, ref, got });
            return error.NonfiniteResult;
        }
        const delta = @abs(ref - got);
        if (delta > peak) {
            peak = delta;
            worst = i;
        }
        err2 += @as(f64, delta) * delta;
        norm2 += @as(f64, ref) * ref;
    }
    if (norm2 == 0) return error.EmptyReferenceSignal;
    const rel = @sqrt(err2 / norm2);
    print("max_abs={d:.6} rel_l2={d:.6}\n", .{ peak, rel });
    if (peak > max_limit or rel > rel_limit) {
        print("worst token={d} lane={d} ref={d:.6} dsp={d:.6} limits max_abs={d} rel_l2={d}\n", .{
            worst / width, worst % width, expected[worst], @as(f32, actual[worst]), max_limit, rel_limit,
        });
        return error.DeviceNumericalMismatch;
    }
}

fn project(io: std.Io, t: *Transport, f: Fixture, slot: u32, n: usize) !void {
    const p = f.p;
    print("gemm m={d} k={d} n={d} slot={d} ", .{ p.m, p.k, n, slot });
    const x = try allocator.alloc(f32, n * p.k);
    defer allocator.free(x);
    const ref = try allocator.alloc(f32, n * p.m);
    defer allocator.free(ref);
    fillInput(x, n * 43);
    try stage(t, x);

    const begin = std.Io.Clock.awake.now(io);
    for (0..n) |r| {
        const row = x[r * p.k ..][0..p.k];
        for (ref[r * p.m ..][0..p.m], 0..) |*y, m| y.* = dot(row, f.weights[m * p.k ..][0..p.k]);
    }
    std.mem.doNotOptimizeAway(ref.ptr);
    const ready = std.Io.Clock.awake.now(io);
    const result = try t.submit(gemm_op, p.id, n, 0, slot, f.offset, null);
    const end = std.Io.Clock.awake.now(io);
    try compare(ref, result, p.m, 0.02, 0.006);
    if (n == 33 and p.m == 1282) {
        print("diagnostic only (one sample, not a benchmark): CPU single-thread FP32 dot products={d} ns; V75 INT4/FP16 submit-to-reply={d} ns (already staged)\n", .{
            begin.durationTo(ready).nanoseconds, ready.durationTo(end).nanoseconds,
        });
    }
}

fn ffn(t: *Transport, up: Fixture, gate: Fixture, down: Fixture) !void {
    const m = ffn_shape.m;
    const k = ffn_shape.k;
    const n = ffn_shape.n;
    print("ffn m={d} k={d} n={d} ", .{ m, k, n });
    var x: [n * k]f32 = undefined;
    var ref: [n * k]f32 = undefined;
    var hidden: [m]f32 = undefined;
    fillInput(&x, 193);
    for ([_]f32{ 1, -1, 0.75 }, 0..) |first, r| {
        const row = x[r * k ..][0..k];
        row[0] = first;
        row[1] = 0;
        // Dense FP32 oracle on the original matrices, without half
        // rounding, a correction table, or DSP intermediate layouts.
        for (&hidden, 0..) |*h, i| {
            const u = dot(row, up.weights[i * k ..][0..k]);
            const g = dot(row, gate.weights[i * k ..][0..k]);
            h.* = u * g / (1 + @exp(-g));
        }
        for (ref[r * k ..][0..k], 0..) |*y, i| y.* = dot(&hidden, down.weights[i * m ..][0..m]);
    }
    try stage(t, &x);
    const up_ref = wire.ref(up_index + 1, up.offset);
    const gate_ref = wire.ref(gate_index + 1, gate.offset);
    const down_ref = wire.ref(down_index + 1, down.offset);
    const result = try t.submit(ffn_op, up.p.id, n, up_ref, gate_ref, down_ref, null);
    try compare(&ref, result, k, 0.03, 0.006);
}

const TextWeight = struct {
    p: model.Projection,
    slot: u32,
    offset: u32,

    fn segment(self: TextWeight, comptime kind: Fixture.Kind) ![]align(4096) u8 {
        const f = try Fixture.init(.{ .m = self.p.m, .k = self.p.k, .n = 32 }, self.offset, kind);
        // The independent GEMMs consume packed weights only. Don't retain
        // three 60 MiB FP32 matrices for the duration of this epoch.
        allocator.free(f.weights);
        return f.segment;
    }

    fn ref(self: TextWeight) u32 {
        return wire.ref(self.slot, self.offset);
    }

    fn gemm(self: TextWeight, t: *Transport, x: []const f32) ![]const f16 {
        const n = x.len / self.p.k;
        try stage(t, x);
        const result = try t.submit(gemm_op, self.p.id, n, 0, self.slot, self.offset, null);
        if (result.len != n * self.p.m) return error.WrongOutputSize;
        return result;
    }

    fn reject(self: TextWeight, t: *Transport, x: []const f32) !void {
        if (self.gemm(t, x)) |_| {
            return error.AcceptedNonfiniteInput;
        } else |err| if (err != error.NonFinite) return err;
    }
};

// Nine tiles split unevenly at row 160. Put eight distinct oracle rows
// at each end of both bands, reversing the outer groups so a stale 32-row
// reply cannot pass even at the start of the output arena.
const panel_n = 288;
const edge_starts = [_]usize{ 280, 152, 160, 0 };

fn stageBands(t: *Transport, x: []const f32) ![]f16 {
    const k = 2048;
    const input = try t.input(panel_n * k);
    fillInput(input, 12347);
    for (edge_starts, 0..) |start, i| {
        const rows = x[i * 8 * k ..][0 .. 8 * k];
        for (input[start * k ..][0..rows.len], rows) |*dst, src| dst.* = @floatCast(src);
    }
    return input;
}

fn bandSample(saved: []f16, bank: []const f16, width: usize) ![]const f16 {
    if (bank.len != panel_n * width) return error.WrongOutputSize;
    const count = 8 * width;
    for (edge_starts, 0..) |start, i| {
        @memcpy(saved[i * count ..][0..count], bank[start * width ..][0..count]);
    }
    return saved[0 .. edge_starts.len * count];
}

fn textEpoch(t: *Transport, head_gate: Fixture) !void {
    const n = 32;
    const k = 2048;
    const m = 7680;
    const up = TextWeight{ .p = model.find(m, k).?, .slot = 1, .offset = 128 };
    const gate = TextWeight{ .p = up.p, .slot = 2, .offset = 256 };
    const down = TextWeight{ .p = model.find(k, m).?, .slot = 3, .offset = 384 };
    const u = try up.segment(.projection);
    defer allocator.free(u);
    const g = try gate.segment(.gate);
    defer allocator.free(g);
    const d = try down.segment(.projection);
    defer allocator.free(d);
    const balanced = TextWeight{ .p = up.p, .slot = 5, .offset = 512 };
    const bg = try balanced.segment(.balanced_gate);
    defer allocator.free(bg);
    try t.start(&.{ u, g, d, head_gate.segment, bg });

    const rows = try allocator.alloc(f32, (n + 1) * k);
    defer allocator.free(rows);
    const x = rows[0 .. n * k];
    const scratch = try allocator.alloc(f32, n * m);
    defer allocator.free(scratch);
    fillInput(x, 1019);

    // At fixed K, complete packed output slabs are independent. Q and V
    // occupy successive slabs in up; K uses different data from gate.
    const q = TextWeight{ .p = model.find(k, k).?, .slot = up.slot, .offset = up.offset };
    const key = TextWeight{ .p = model.find(512, k).?, .slot = gate.slot, .offset = gate.offset };
    const v = TextWeight{ .p = key.p, .slot = up.slot, .offset = up.offset + @as(u32, @intCast(q.p.bytes)) };
    const head = TextWeight{ .p = head_gate.p, .slot = 4, .offset = head_gate.offset };
    const projections = [_]TextWeight{ q, key, v, head };
    var cursor: usize = 0;
    for (projections) |p| {
        const y = try p.gemm(t, x);
        for (scratch[cursor..][0..y.len], y) |*dst, src| dst.* = src;
        cursor += y.len;
    }
    try stage(t, x);
    const joined = try t.submit(qkvg_op, q.ref(), n, key.ref(), v.ref(), head.ref(), null);
    if (joined.len != cursor) return error.WrongOutputSize;
    cursor = 0;
    for (projections) |p| {
        print("qkvg m={d} k={d} n={d} slot={d} offset={d} ", .{ p.p.m, k, n, p.slot, p.offset });
        const end = cursor + n * p.p.m;
        try compare(scratch[cursor..end], joined[cursor..end], p.p.m, 0, 0);
        cursor = end;
    }

    const tile = try allocator.alloc(f16, x.len);
    defer allocator.free(tile);
    _ = try stageBands(t, x);
    const banks = try t.submit(qkvg_op, q.ref(), panel_n, key.ref(), v.ref(), head.ref(), null);
    if (banks.len != panel_n * (cursor / n)) return error.WrongOutputSize;
    cursor = 0;
    for (projections) |p| {
        const width = p.p.m;
        const bank = banks[panel_n * cursor ..][0 .. panel_n * width];
        print("qkvg m={d} k={d} n={d} slot={d} offset={d} edges ", .{ width, k, panel_n, p.slot, p.offset });
        try compare(scratch[n * cursor ..][0 .. n * width], try bandSample(tile, bank, width), width, 0, 0);
        cursor += width;
    }

    // Decode must recover from a bad final input lane and return every
    // unpadded bank. Compare against the last row of each independent GEMM.
    const last = x[x.len - k ..];
    const invalid = rows[x.len..];
    fillInput(invalid, 331);
    invalid[k - 1] = std.math.nan(f32);
    try stage(t, invalid);
    if (t.submit(qkvg_op, q.ref(), 1, key.ref(), v.ref(), head.ref(), null)) |_| {
        return error.AcceptedNonfiniteInput;
    } else |err| if (err != error.NonFinite) return err;
    try stage(t, last);
    const decode = try t.submit(qkvg_op, q.ref(), 1, key.ref(), v.ref(), head.ref(), null);
    if (decode.len != cursor) return error.WrongOutputSize;
    cursor = 0;
    for (projections) |p| {
        print("qkvg m={d} k={d} n=1 after NaN ", .{ p.p.m, k });
        const end = cursor + p.p.m;
        try compare(scratch[n * end - p.p.m .. n * end], decode[cursor..end], p.p.m, 0.02, 0.006);
        cursor = end;
    }

    cursor = 0;
    for (projections) |p| {
        cursor += n * p.p.m;
        print("gemm m={d} k={d} n=1 after NaN ", .{ p.p.m, k });
        try p.reject(t, invalid);
        try compare(scratch[cursor - p.p.m .. cursor], try p.gemm(t, last), p.p.m, 0.02, 0.006);
    }

    const native = textCases(up, gate, down, head);
    try cachedFfn(t, native[2], 193);

    // Run fused first so a missing down store cannot reuse the oracle's
    // result. Preserve the borrowed output across the three GEMM commands.
    print("ffn m={d} k={d} n={d} ", .{ m, k, n });
    for (x) |*value| value.* *= 0.5;
    try stage(t, x);
    const fused = try t.submit(ffn_op, up.p.id, n, up.ref(), gate.ref(), down.ref(), null);
    if (fused.len != x.len) return error.WrongOutputSize;
    @memcpy(tile, fused);
    const projected = try up.gemm(t, x);
    for (scratch, projected) |*dst, src| dst.* = src;
    const gates = try gate.gemm(t, x);
    for (scratch, gates) |*h, half| {
        const a: f32 = half;
        h.* = h.* * a / (1 + @exp(-a));
    }
    const expected = try down.gemm(t, scratch);
    for (scratch[0..x.len], expected) |*dst, src| dst.* = src;
    try compare(scratch[0..x.len], tile, k, 0.03, 0.006);

    _ = try stageBands(t, x);
    const panel = try t.submit(ffn_op, up.p.id, panel_n, up.ref(), gate.ref(), down.ref(), null);
    print("ffn m={d} k={d} n={d} edges ", .{ m, k, panel_n });
    try compare(scratch[0..x.len], try bandSample(tile, panel, k), k, 0.03, 0.006);

    // Alternate distant rows so a stale result or a gap at a changing DMA
    // width cannot pass by leaving the preceding single-row output intact.
    for ([_]usize{ 0, n - 1, n / 2, 0 }) |index| {
        const row = x[index * k ..][0..k];
        print("ffn m={d} k={d} n=1 row={d} ", .{ m, k, index });
        try stage(t, row);
        const actual = try native[2].submit(t, ffn_op, 1);
        try compare(scratch[index * k ..][0..k], actual, k, 0.03, 0.006);
        @memcpy(tile[0..k], actual);
        try stage(t, row);
        const repeat = try native[2].submit(t, ffn_op, 1);
        if (!std.mem.eql(u8, std.mem.sliceAsBytes(tile[0..k]), std.mem.sliceAsBytes(repeat)))
            return error.NonDeterministicFfn;
    }

    // Gate lane zero has a +/-32 first weight. A finite input can thus
    // saturate the gate projection before SiLU. Recover with a different
    // oracle row after each rejection on this same stream.
    for ([_]bool{ true, false }, 0..) |saturate, i| {
        @memset(invalid, 0);
        if (saturate) invalid[0] = 4096 else invalid[k - 1] = std.math.inf(f32);
        const start = (n - 1 - i) * k;
        print("ffn m={d} k={d} n=1 after {s} ", .{ m, k, if (saturate) "saturation" else "Inf" });
        try stage(t, invalid);
        try native[2].expectNonFinite(t, ffn_op, 1);
        try stage(t, x[start..][0..k]);
        try compare(scratch[start..][0..k], try native[2].submit(t, ffn_op, 1), k, 0.03, 0.006);
    }

    // Two 6144-wide snapshots fit in the old FP32 hidden panel. Interleave
    // different inputs so a stale reply cannot match its own cached oracle.
    const wide = TextWeight{ .p = model.find(6144, k).?, .slot = up.slot, .offset = up.offset };
    const count = n * wide.p.m;
    const saved = std.mem.bytesAsSlice(f16, std.mem.sliceAsBytes(scratch));
    try raggedText(t, &native, saved);
    const a = saved[0..count];
    const b = saved[count..][0..count];
    fillInput(rows, 3719);
    @memcpy(a, (try wide.gemm(t, rows))[0..count]);
    fillInput(x, 7907);
    @memcpy(b, try wide.gemm(t, x));

    // Reject a bad final lane and recover on the same mailbox ticket stream.
    x[x.len - 1] = std.math.inf(f32);
    try wide.reject(t, x);
    fillInput(x, 3719);
    print("gemm m=6144 k=2048 n=32 after nonfinite ", .{});
    try compare(a, try wide.gemm(t, x), wide.p.m, 0, 0);
    invalid[k - 1] = std.math.inf(f32);
    try wide.reject(t, invalid);
    print("gemm m=6144 k=2048 n=1 after nonfinite ", .{});
    try compare(a[count - wide.p.m ..], try wide.gemm(t, last), wide.p.m, 0.02, 0.006);
    fillInput(rows, 7907);
    print("gemm m=6144 k=2048 n=33 prefix ", .{});
    try compare(b, (try wide.gemm(t, rows))[0..count], wide.p.m, 0, 0);

    // Fail in the last row of the second band, then replace the input in
    // both bands before reusing the same output arena and ticket stream.
    const bad = try stageBands(t, x);
    bad[bad.len - 1] = std.math.inf(f16);
    if (t.submit(gemm_op, wide.p.id, panel_n, 0, wide.slot, wide.offset, null)) |_| {
        return error.AcceptedNonfiniteInput;
    } else |err| if (err != error.NonFinite) return err;
    fillInput(x, 3719);
    _ = try stageBands(t, x);
    const recovered = try t.submit(gemm_op, wide.p.id, panel_n, 0, wide.slot, wide.offset, null);
    print("gemm m=6144 k=2048 n={d} edges after nonfinite ", .{panel_n});
    try compare(a, try bandSample(b, recovered, wide.p.m), wide.p.m, 0, 0);
    try integerPrefill(t, up, balanced, down, head);
    try t.stop();
}

fn tiedHeadEpoch(t: *Transport) !void {
    const k = 2048;
    const m = 128000;
    const head = TextWeight{ .p = model.find(m, k).?, .slot = 1, .offset = 0 };
    var tokens: [2][k]f32 = undefined;
    const expected = try allocator.alloc([m]f32, tokens.len);
    defer allocator.free(expected);
    {
        // Build 4000 distinct M32 slabs from the 64 x 64 combinations of
        // two K halves. Only the small source needs a dense FP32 matrix.
        const segment = try allocator.alloc(u8, head.p.bytes);
        defer allocator.free(segment);
        const source = try Fixture.init(.{ .m = k, .k = k, .n = 1 }, 0, .projection);
        defer source.deinit();
        fillInput(&tokens[0], 6323);
        // Number slabs backwards so only the final logit matches this row
        // in both halves. Its scaled dot can fail after all preceding stores.
        for (&tokens[1], source.weights[31 * k ..][0..k]) |*v, w| v.* = 8 * w;
        var lo: [tokens.len][k]f32 = undefined;
        var hi: [tokens.len][k]f32 = undefined;
        for (&tokens, 0..) |*x, r| {
            for (0..k) |i| {
                const row = source.weights[i * k ..][0..k];
                lo[r][i] = dot(x[0 .. k / 2], row[0 .. k / 2]);
                hi[r][i] = dot(x[k / 2 ..], row[k / 2 ..]);
            }
        }
        const count = source.p.mt;
        const stride = source.p.bytes / count;
        const half = stride / 2;
        for (0..head.p.mt) |slab| {
            const index = head.p.mt - 1 - slab;
            const a = index % count;
            const b = (a + index / count) % count;
            const dst = segment[slab * stride ..][0..stride];
            @memcpy(dst[0..half], source.segment[a * stride ..][0..half]);
            @memcpy(dst[half..], source.segment[b * stride + half ..][0..half]);
            for (expected, 0..) |*ref, r| {
                for (ref[slab * 32 ..][0..32], 0..) |*y, lane| y.* = lo[r][a * 32 + lane] + hi[r][b * 32 + lane];
            }
        }
        try t.start(&.{segment});
    }

    const output = t.worker.?.buffers[0].bytes[wire.output_offset..][0 .. m * @sizeOf(f16)];
    @memset(output, 0xff);
    print("tied head m={d} k={d} n=1 ", .{ m, k });
    const first = try head.gemm(t, &tokens[0]);
    try compare(&expected[0], first, m, 0.02, 0.006);
    const saved = std.mem.asBytes(&expected[0])[0..output.len];
    @memcpy(saved, std.mem.sliceAsBytes(first));

    const gain = 66000 / expected[1][m - 1];
    for (expected[1][0 .. m - 1]) |y| {
        if (@abs(gain * y) >= 64000) return error.AmbiguousHeadSaturation;
    }
    var bad: [k]f32 = undefined;
    for (&bad, &tokens[1]) |*v, x| v.* = gain * x;
    try head.reject(t, &bad);
    @memset(output, 0xff);
    print("tied head n=1 after final logit saturation ", .{});
    try compare(&expected[1], try head.gemm(t, &tokens[1]), m, 0.02, 0.006);

    tokens[1][k - 1] = std.math.nan(f32);
    try head.reject(t, &tokens[1]);
    @memset(output, 0xff);
    const repeat = try head.gemm(t, &tokens[0]);
    if (!std.mem.eql(u8, saved, std.mem.sliceAsBytes(repeat))) return error.NonDeterministicProjection;
    try t.stop();
}

const TextCase = struct {
    integer: u32,
    native: u32,
    id: u32,
    past: u32 = 0,
    slot: u32,
    offset: u32,
    widths: []const usize,

    fn elements(self: TextCase, n: usize) usize {
        var count: usize = 0;
        for (self.widths) |width| count += n * width;
        return count;
    }

    fn submit(self: TextCase, t: *Transport, op: u32, n: usize) ![]const f16 {
        const result = try t.submit(op, self.id, n, self.past, self.slot, self.offset, null);
        if (result.len != self.elements(n)) return error.WrongOutputSize;
        return result;
    }

    fn expectNonFinite(self: TextCase, t: *Transport, op: u32, n: usize) !void {
        if (self.submit(t, op, n)) |_| {
            return error.AcceptedNonfiniteInput;
        } else |err| if (err != error.NonFinite) return err;
    }

    fn comparePrefix(self: TextCase, op: u32, n: usize, actual: []const f16, aligned: usize, oracle: []const f16) !void {
        var start: usize = 0;
        for (self.widths, 0..) |width, bank| {
            const kind = if (op == self.native) "native" else "integer";
            print("{s} op={d} n={d} aligned={d} bank={d} m={d} ", .{ kind, op, n, aligned, bank, width });
            const count = n * width;
            try compare(oracle[aligned * start ..][0..count], actual[n * start ..][0..count], width, 0, 0);
            start += width;
        }
    }
};

fn textCases(up: TextWeight, gate: TextWeight, down: TextWeight, head: TextWeight) [4]TextCase {
    const k = 2048;
    const wide = wire.text_conv;
    const q = wire.text_qkvg.q;
    const kv = wire.text_qkvg.kv;
    const v = wire.ref(up.slot, up.offset + @as(u32, @intCast(kv.bytes)));
    return .{
        .{ .integer = integer_gemm_op, .native = gemm_op, .id = wide.id, .slot = gate.slot, .offset = gate.offset, .widths = &.{wide.m} },
        .{ .integer = integer_gemm_op, .native = gemm_op, .id = q.id, .slot = gate.slot, .offset = gate.offset, .widths = &.{q.m} },
        .{ .integer = integer_ffn_op, .native = ffn_op, .id = up.p.id, .past = up.ref(), .slot = gate.ref(), .offset = down.ref(), .widths = &.{k} },
        .{ .integer = integer_qkvg_op, .native = qkvg_op, .id = gate.ref(), .past = up.ref(), .slot = v, .offset = head.ref(), .widths = &.{ q.m, kv.m, kv.m, wire.text_qkvg.gate.m } },
    };
}

// Unlike a short partial tile, 65 rows still need cached hidden panels.
// The next submission can use DMA on a full grant or cached I/O on 4 MiB.
fn cachedFfn(t: *Transport, cmd: TextCase, seed: usize) !void {
    fillInput(try t.input(65 * 2048), seed);
    _ = try cmd.submit(t, ffn_op, 65);
}

fn raggedText(t: *Transport, commands: *const [4]TextCase, saved: []f16) !void {
    const k = 2048;
    const groups = [_][]const usize{ &.{ 2, 7, 31 }, &.{ 33, 63 } };
    for (commands, 0..) |cmd, index| {
        for (groups) |rows| {
            const aligned = std.mem.alignForward(usize, rows[0], 32);
            const seed = aligned * 997 + index * 3571;
            fillInput(try t.input(aligned * k), seed);
            const oracle = try cmd.submit(t, cmd.native, aligned);
            @memcpy(saved[0..oracle.len], oracle);

            for (rows) |n| {
                if (n == 7 or n == 33) {
                    const bad = try t.input(n * k);
                    fillInput(bad, seed + 313);
                    bad[bad.len - 1] = std.math.inf(f16);
                    try cmd.expectNonFinite(t, cmd.native, n);
                }
                // This reply reaches into both the published prefix and the
                // dirty scratch left by the preceding 65-row FFN.
                if (n == 63 and cmd.widths[0] == 6144) try cachedFfn(t, commands[2], seed + 719);

                // Leave poison beyond the real staged extent instead of the
                // aligned oracle's finite rows. No stale reply may match it.
                const input = try t.input(aligned * k);
                @memset(input[n * k ..], std.math.nan(f16));
                fillInput(try t.input(n * k), seed);
                const output = t.worker.?.buffers[0].bytes[wire.output_offset..][0 .. cmd.elements(n) * @sizeOf(f16)];
                @memset(output, 0xff);
                const actual = try cmd.submit(t, cmd.native, n);
                try cmd.comparePrefix(cmd.native, n, actual, aligned, saved[0..oracle.len]);
            }
        }
    }
}

fn stageInteger(t: *Transport, n: usize, seed: usize) ![]f16 {
    const k = 2048;
    const input = try t.input(n * k);
    fillInput(input, seed);
    const physical = std.mem.alignForward(usize, n, 64);
    // Adjacent tokens need distinct activation scales, including across tiles.
    for (0..n) |r| {
        // Keep both tile edges loud enough that a single missing FFN row fails.
        // Full-height packets also need different scales at the same row index.
        const packet: f32 = if (physical == 512) @as(f32, @floatFromInt(16 - r / 64)) / 16 else 1;
        const scale = @as(f32, @floatFromInt(8 - (r + 1) % 8)) / 8 * packet;
        for (input[r * k ..][0..k]) |*v| v.* = @floatCast(@as(f32, v.*) * scale);
    }
    return input;
}

fn relativeL2(expected: []const f16, actual: []const f16) !f64 {
    var err2: f64 = 0;
    var norm2: f64 = 0;
    for (expected, actual) |a, b| {
        const ref: f64 = a;
        const delta = ref - @as(f64, b);
        err2 += delta * delta;
        norm2 += ref * ref;
    }
    if (!std.math.isFinite(err2) or !std.math.isFinite(norm2)) return error.NonfiniteResult;
    if (norm2 == 0) return error.EmptyReferenceSignal;
    return @sqrt(err2 / norm2);
}

// Bound each 64-token tile independently, including the last band. Check
// Q, K, V and the small 16-lane head gate separately so Q can't mask errors.
fn compareInteger(expected: []const f16, actual: []const f16, width: usize, limit: f64) !void {
    var worst: f64 = 0;
    var worst_row: usize = 0;
    var start: usize = 0;
    while (start < expected.len) : (start += 64 * width) {
        const end = @min(start + 64 * width, expected.len);
        const rel = try relativeL2(expected[start..end], actual[start..end]);
        if (rel > worst) {
            worst = rel;
            worst_row = start / width;
        }
    }
    print("m={d} worst_tile_start={d} rel_l2={d:.6} limit={d}\n", .{ width, worst_row, worst, limit });
    if (worst > limit) return error.DeviceNumericalMismatch;
    // These dense, non-grid-aligned fixtures must incur quantization error.
    if (worst < 0.001) return error.MissingIntegerQuantization;
}

fn stageIntegerEdges(t: *Transport, seed: usize) !void {
    const k = 2048;
    const input = try t.input(64 * k);
    for (0..64) |r| {
        const row = input[r * k ..][0..k];
        // Walk both ends of aligned K32 tiles. Rotate the row types through
        // all four lanes of the packer's peak reduction.
        const pair = r * 32 + @as(usize, if (r < 32) 0 else 30);
        if (r % 5 < 3) {
            @memset(row, 0);
            if (r % 5 == 0) continue;
            row[pair] = if (r % 5 == 1) std.math.floatMax(f16) else 0.125;
            row[pair + 1] = -row[pair];
        } else {
            fillInput(row, seed + r * k);
            const scale: f16 = if (r % 5 == 3) 0x1p-8 else 0x1p8;
            for (row) |*v| v.* *= scale;
            row[pair + 1] = -16 * scale;
        }
    }
}

fn integerEdges(t: *Transport, cmd: TextCase, saved: []f16) !void {
    const n = 64;
    const k = 2048;
    const m = cmd.widths[0];
    for ([_]bool{ false, true }, 0..) |saturate, seed| {
        const bad = try t.input(n * k);
        @memset(bad, 0);
        if (saturate) {
            // Match the signs of balanced_gate's -8*d lane 8. Even the
            // minimum gain and scale give a dot >= 1024 * 16384 / 128.
            const last = bad[bad.len - k ..];
            for (0..k / 2) |pair| {
                last[2 * pair] = if (mix(pair + 1 + Fixture.gate_seed) & 4 == 0) -16384 else 16384;
            }
        } else bad[bad.len - 1] = std.math.nan(f16);
        try cmd.expectNonFinite(t, cmd.integer, n);

        try stageIntegerEdges(t, seed);
        @memcpy(saved[0 .. n * m], try cmd.submit(t, cmd.integer, n));
        try stageIntegerEdges(t, seed);
        const expected = try cmd.submit(t, cmd.native, n);
        var worst: f64 = 0;
        for (0..n) |r| {
            const ref = expected[r * m ..][0..m];
            const got = saved[r * m ..][0..m];
            if (r % 5 == 0) {
                for (ref, got) |a, b| if (a != 0 or b != 0) return error.NonzeroResult;
            } else {
                worst = @max(worst, try relativeL2(ref, got));
            }
        }
        print("integer op={d} after {s} worst_row_rel_l2={d:.6}\n", .{ cmd.integer, if (saturate) "saturation" else "NaN", worst });
        if (worst > 0.025) return error.DeviceNumericalMismatch;
    }
}

fn integerPrefill(t: *Transport, up: TextWeight, gate: TextWeight, down: TextWeight, head: TextWeight) !void {
    const k = 2048;
    const commands = textCases(up, gate, down, head);
    const saved = try allocator.alloc(f16, 512 * commands[0].widths[0]);
    defer allocator.free(saved);
    try integerEdges(t, commands[1], saved);
    // Columns follow textCases: wide projection, Q, FFN, QKVG. Exercise
    // partial first packets and one-row tails, including FFN's 192+65 split.
    for ([_][4]usize{
        .{ 33, 33, 33, 33 },
        .{ 48, 48, 48, 48 },
        .{ 63, 63, 63, 63 },
        .{ 64, 64, 64, 64 },
        .{ 256, 256, 256, 256 },
        .{ 320, 320, 320, 320 },
        .{ 512, 512, 512, 512 },
        .{ 65, 129, 255, 97 },
        .{ 449, 193, 257, 511 },
    }) |lengths| {
        for (commands, lengths, 0..) |cmd, n, index| {
            print("integer op={d} n={d} ", .{ cmd.integer, n });
            const seed = 997 * n + 3571 * index;
            const physical = std.mem.alignForward(usize, n, 64);
            if (n == 320 or n == 512 or n != physical) {
                const bad = try stageInteger(t, n, seed + 313);
                bad[bad.len - 1] = std.math.inf(f16);
                const output = t.worker.?.buffers[0].bytes[wire.output_offset..][0 .. cmd.elements(n) * @sizeOf(f16)];
                if (n == 512) @memset(output, 0xff);
                try cmd.expectNonFinite(t, cmd.integer, n);
                if (n == 512) {
                    // FFN can publish rows 0..255 before packing the bad
                    // second band. GEMM and QKVG publish only at full height.
                    const unpublished = if (cmd.integer == integer_ffn_op) output[output.len / 2 ..] else output;
                    if (!std.mem.allEqual(u8, unpublished, 0xff)) return error.PartialIntegerOutput;
                }
            }

            // Recover on the same stream with fresh rows in every packet.
            // Run integer first: a missing store can't reuse its FP16 oracle.
            if (n != physical) {
                // Only live rows are staged. Poison both the unstaged suffix
                // and any partial reply from the failed command.
                const input = try t.input(physical * k);
                @memset(input[n * k ..], std.math.nan(f16));
                @memset(t.worker.?.buffers[0].bytes[wire.output_offset..][0 .. cmd.elements(n) * @sizeOf(f16)], 0xff);
            }
            _ = try stageInteger(t, n, seed);
            const actual = try cmd.submit(t, cmd.integer, n);
            @memcpy(saved[0..actual.len], actual);
            _ = try stageInteger(t, n, seed);
            const expected = try cmd.submit(t, cmd.native, n);
            var start: usize = 0;
            for (cmd.widths) |width| {
                const end = start + n * width;
                try compareInteger(expected[start..end], saved[start..end], width, if (cmd.integer == integer_ffn_op) 0.06 else 0.025);
                start = end;
            }
            if (n != physical) {
                // Identical live rows, but now with distinct finite rows in
                // the suffix. Each compact bank must match its padded prefix.
                _ = try stageInteger(t, physical, seed);
                const aligned = try cmd.submit(t, cmd.integer, physical);
                try cmd.comparePrefix(cmd.integer, n, saved[0..actual.len], physical, aligned);
            }
            if (n == 64) {
                @memset(try t.input(n * k), 0);
                const zero = try cmd.submit(t, cmd.integer, n);
                for (zero) |value| if (value != 0) return error.NonzeroResult;
            }
        }
    }
}

const FlashFault = union(enum) { last_key, value: usize, saturated_score, saturated_sum };

fn rejectFlash(t: *Transport, kind: model.Attention, n: usize, past: usize, bad: FlashFault) !void {
    const a = model.attention(kind);
    const queries = n * a.heads * a.dim;
    const keys = (past + n) * a.kv_heads * a.dim;
    const input = try t.input(queries + 2 * keys);
    @memset(input, 0.125);
    // Fail in the last KV group, after earlier groups have computed output.
    // The last key is visible only to the last causal query.
    switch (bad) {
        .last_key => input[queries + keys - 1] = std.math.nan(f16),
        .value => |row| input[queries + keys + (row + 1) * a.kv_heads * a.dim - 1] = std.math.nan(f16),
        .saturated_score => {
            input[queries - 1] = 1024;
            input[queries + keys - 1] = 1024;
        },
        .saturated_sum => {
            // Equal logits: both values enter the unnormalized sum at
            // unit weight, even across a 512-key boundary.
            input[input.len - 1 - a.kv_heads * a.dim] = 49152;
            input[input.len - 1] = 49152;
        },
    }
    const output = t.worker.?.buffers[0].bytes[wire.output_offset..][0 .. queries * @sizeOf(f16)];
    // Unstaged decode may already have published earlier head groups.
    if (n != 1) @memset(output, 0x55);
    if (t.submit(flash_op, @backingInt(kind), n, past, 0, 0, null)) |_| {
        return error.AcceptedNonfiniteInput;
    } else |err| if (err != error.NonFinite) return err;
    if (n != 1 and !std.mem.allEqual(u8, output, 0x55)) return error.PartialFlashOutput;
}

fn flash(t: *Transport, kind: model.Attention, n: usize, past: usize) !void {
    try flashRows(t, kind, n, past, null);
}

fn flashDecode(t: *Transport) !void {
    for ([_]usize{ 255, 512, 4096, 16384 }, [_]FlashFault{ .last_key, .saturated_score, .saturated_sum, .{ .value = 16384 } }) |past, fault| {
        try rejectFlash(t, .text, 1, past, fault);
        try flash(t, .text, 1, past);
    }
    const past = model.attention(.sliding).window - 1;
    try rejectFlash(t, .sliding, 1, past, .{ .value = past });
    try flash(t, .sliding, 1, past);
}

fn flashShort(t: *Transport) !void {
    const a = model.attention(.text);
    const past = model.attention(.sliding).window - 1;
    // One and seven live rows in a final eight-query block, then one,
    // sixteen and thirty-two live rows beyond the 256-row boundary.
    for ([_]usize{ 32, 33, 64, 127, 128, 256, 257, 272, 288 }) |n| {
        const x = try flashInput(.text, n, 0, false);
        defer allocator.free(x);
        try rejectFlash(t, .text, n, 0, .last_key);
        _ = try checkFlash(t, .text, n, 0, x, null);
        if (n >= 64) {
            // Drop the first half of Q but keep all K/V. The odd row stays
            // live. Splitting the causal panel can change half rounding;
            // check both against the same FP32 rows.
            const prefix = n / 2;
            const tail = n - prefix;
            try rejectFlash(t, .text, tail, prefix, .{ .value = prefix - 1 });
            _ = try checkFlash(t, .text, tail, prefix, x[prefix * a.heads * a.dim ..], null);
        }
        try rejectFlash(t, .sliding, n, past, .{ .value = past + n - 1 });
        try flash(t, .sliding, n, past);
    }
}

fn flashEdges(t: *Transport) !void {
    // Fail in the last complete prefix panel, then reuse the same stream
    // across the causal tile boundaries with even and odd panel counts.
    for ([_]usize{ 8 * 512, 15 * 512 }) |aligned| {
        try rejectFlash(t, .text, 512, aligned, .{ .value = aligned - 1 });
        try flashRows(t, .text, 512, aligned, &.{ 0, 1, 31, 32, 255, 256, 479, 480, 510, 511 });
    }
    // Seven keys spill into the final masked panel.
    const prefix = 8 * 512;
    try rejectFlash(t, .text, 512, prefix + 7, .{ .value = prefix - 1 });
    try flashRows(t, .text, 512, prefix + 7, &.{ 0, 1, 255, 256, 504, 505, 510, 511 });
    try flashTail(t, 1024);
    try flashTail(t, 1024 + 7);
    const past = model.attention(.sliding).window - 1;
    try flashRows(t, .sliding, 512, past, &.{ 0, 1, 255, 256, 480, 481, 510, 511 });
}

fn flashRows(t: *Transport, kind: model.Attention, n: usize, past: usize, samples: ?[]const usize) !void {
    const x = try flashInput(kind, n, past, samples != null);
    defer allocator.free(x);
    _ = try checkFlash(t, kind, n, past, x, samples);
}

fn flashTail(t: *Transport, total: usize) !void {
    const panel = 512;
    const tail = 64;
    const a = model.attention(.text);
    const skip = (panel - tail) * a.heads * a.dim;
    const x = try flashInput(.text, panel, total - panel, true);
    defer allocator.free(x);
    const full = try checkFlash(t, .text, panel, total - panel, x, &.{ 0, 447, 448, 511 });
    const saved = try allocator.dupe(f16, full[skip..]);
    defer allocator.free(saved);

    // Drop only earlier Q rows, keeping the chronological K/V and absolute
    // query positions. Both V75 schedules reduce the same 512-key groups.
    // With seven extra keys, row 57 first sees the third group.
    try rejectFlash(t, .text, tail, total - tail, .last_key);
    const result = try checkFlash(t, .text, tail, total - tail, x[skip..], &.{ 0, 31, 32, 56, 57, 62, 63 });
    print("flash text terminal rows total={d} ", .{total});
    try compare(saved, result, a.heads * a.dim, 0, 0);
}

fn flashInput(kind: model.Attention, n: usize, past: usize, edges: bool) ![]f32 {
    const a = model.attention(kind);
    const width = a.heads * a.dim;
    const kv_width = a.kv_heads * a.dim;
    const total = past + n;
    const x = try allocator.alloc(f32, n * width + 2 * total * kv_width);
    const q = x[0 .. n * width];
    const k = x[q.len..][0 .. total * kv_width];
    fillInput(x, if (edges) 19793 + past else 109);
    // K and V are chronological, oldest visible prefix first. Force a
    // later score maximum, a strong expired key, and a high future key
    // that must stay masked until the last causal query.
    for (0..n * a.heads) |i| q[i * a.dim] = 8 + @as(f32, @floatFromInt(i % 4));
    for (0..a.kv_heads) |h| {
        const lane = h * a.dim;
        if (edges) {
            // Alternate panel edges and raise the peak across bank reuses.
            for (0..past / 512) |j| {
                const row = j * 512 + (j % 2) * 511;
                k[row * kv_width + lane] = 5 + @as(f32, @floatFromInt(j)) / 4;
            }
            // Exercise the sliding lower bound at the middle query, and
            // the first key in the final tile of each schedule.
            if (a.window != 0) k[past * kv_width + lane] = 7;
            const last_tile = (total - 1) / 32 * 32;
            k[last_tile * kv_width + lane] = 8;
        }
        if (a.window != 0) k[lane] = 7;
        if (past >= 2) k[(past - 2) * kv_width + lane] = 4;
        k[(past + n / 2) * kv_width + lane] = 6;
        k[(total - 1) * kv_width + lane] = if (n == 1) 5 else 9;
    }
    return x;
}

fn checkFlash(t: *Transport, kind: model.Attention, n: usize, past: usize, x: []const f32, samples: ?[]const usize) ![]const f16 {
    const a = model.attention(kind);
    const width = a.heads * a.dim;
    const kv_width = a.kv_heads * a.dim;
    const total = past + n;
    const q = x[0 .. n * width];
    const k = x[q.len..][0 .. total * kv_width];
    const v = x[q.len + k.len ..];
    print("flash {s} n={d} past={d} ", .{ @tagName(kind), n, past });
    try stage(t, x);
    const rows = if (samples) |indices| indices.len else n;
    const ref = try allocator.alloc(f32, rows * width);
    defer allocator.free(ref);
    const scores = try allocator.alloc(f32, total);
    defer allocator.free(scores);
    const scale = 1 / @sqrt(@as(f32, @floatFromInt(a.dim)));
    // Dense FP32 softmax over just the unmasked keys. No online block
    // recurrence, lookup tables, or device layout in this oracle.
    for (0..rows) |i| {
        const r = if (samples) |indices| indices[i] else i;
        const end = if (a.bidirectional) total else past + r + 1;
        const begin = if (a.window == 0) 0 else end -| a.window;
        for (0..a.heads) |h| {
            const base = r * width + h * a.dim;
            const kv = (h / (a.heads / a.kv_heads)) * a.dim;
            var peak = -std.math.inf(f32);
            for (begin..end) |s| {
                scores[s] = dot(q[base..][0..a.dim], k[s * kv_width + kv ..][0..a.dim]) * scale;
                peak = @max(peak, scores[s]);
            }
            const out = ref[i * width + h * a.dim ..][0..a.dim];
            @memset(out, 0);
            var denom: f32 = 0;
            for (begin..end) |s| {
                const prob = @exp(scores[s] - peak);
                denom += prob;
                for (out, v[s * kv_width + kv ..][0..a.dim]) |*y, value| y.* += prob * value;
            }
            for (out) |*y| y.* /= denom;
        }
    }
    // A missing store must not inherit a finite lane from an earlier reply.
    @memset(t.worker.?.buffers[0].bytes[wire.output_offset..][0 .. q.len * @sizeOf(f16)], 0xff);
    const result = try t.submit(flash_op, @backingInt(kind), n, past, 0, 0, null);
    if (samples) |indices| {
        if (result.len != q.len) return error.WrongOutputSize;
        for (result) |value| if (!std.math.isFinite(value)) return error.NonfiniteResult;
        for (indices, 0..) |r, i| {
            print("row={d} ", .{r});
            try compare(ref[i * width ..][0..width], result[r * width ..][0..width], width, 0.02, 0.01);
        }
    } else try compare(ref, result, width, 0.02, 0.01);
    return result;
}

const Check = struct {
    phase: []const u8 = "preparing exact INT4 fixtures",
    transport: Transport = .{},

    fn run(self: *Check, io: std.Io) !void {
        var fixtures: [cases.len]Fixture = undefined;
        var segments: [cases.len + 2][]const u8 = undefined;
        var count: usize = 0;
        defer for (fixtures[0..count]) |f| f.deinit();
        for (cases, 0..) |shape, i| {
            fixtures[i] = try Fixture.init(shape, if (i == 0) 0 else 128, .projection);
            segments[i] = fixtures[i].segment;
            count += 1;
        }
        const up = try Fixture.init(ffn_shape, 256, .projection);
        defer up.deinit();
        const gate = try Fixture.init(ffn_shape, 384, .gate);
        defer gate.deinit();
        segments[up_index] = up.segment;
        segments[gate_index] = gate.segment;

        const t = &self.transport;
        self.phase = "opening V75 FastRPC cDSP session";
        t.* = try Transport.open(timeout_ms);
        {
            errdefer t.close() catch |err| print("cleanup failed: {s}\n", .{@errorName(err)});
            self.phase = "mapping weights and starting DSP workers";
            try t.start(&segments);
            self.phase = "checking HMX projection and INT4 lanes";
            for (fixtures, cases, 1..) |f, shape, slot| try project(io, t, f, @intCast(slot), shape.n);
            self.phase = "checking fused SwiGLU projections";
            try ffn(t, up, gate, fixtures[down_index]);
            self.phase = "checking grouped attention and masking";
            try rejectFlash(t, .text, 33, 63, .last_key);
            try flash(t, .text, 33, 63);
            try flashShort(t);
            // 1 MiB Q + output and 1536 KV rows at 2 KiB each exactly
            // fill 4 MiB. Recover on the same stream on both sides.
            for ([_]usize{ 1408, 1409 }) |past| {
                try rejectFlash(t, .text, 128, past, .last_key);
                try flash(t, .text, 128, past);
            }
            try flash(t, .text, 512, 0);
            try flash(t, .sliding, 512, 255);
            try flashEdges(t);
            try flash(t, .audio, 33, 31);
            try flash(t, .codec, 35, 29);
            try flash(t, .depth, 12, 0);
            self.phase = "stopping first epoch";
            try t.stop();
            self.phase = "restarting same handle with remapped slot 1";
            try t.start(segments[1..2]);
            try project(io, t, fixtures[1], 1, 1);
            try t.stop();
            self.phase = "checking text QKVG, SwiGLU and projection batch transitions";
            try textEpoch(t, fixtures[0]);
            self.phase = "checking single-token tied vocabulary projection";
            try tiedHeadEpoch(t);
        }
        self.phase = "closing first session";
        try t.close();
        self.phase = "reopening V75 FastRPC session";
        t.* = try Transport.open(timeout_ms);
        {
            errdefer t.close() catch |err| print("cleanup failed: {s}\n", .{@errorName(err)});
            self.phase = "checking attention-only session after reopen";
            try t.start(&.{});
            try flash(t, .text, 1, 67);
            try flashDecode(t);
            try t.stop();
        }
        self.phase = "closing reopened session";
        try t.close();
    }
};

pub fn main(init: std.process.Init) u8 {
    var check: Check = .{};
    check.run(init.io) catch |err| {
        print("FAIL V75 {s}: {s}\n", .{ check.phase, @errorName(err) });
        return 1;
    };
    print("PASS V75 numerical and FastRPC lifecycle checks\n", .{});
    return 0;
}
