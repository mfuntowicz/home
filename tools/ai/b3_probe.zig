//! B3.INT.G2048.FWHT0 (H0.BOARD + B2.HVX + B2.INT), repository root:
//! zig test -lc -dynamic -O Debug --test-filter B3.INT --dep w8 --dep ops -Mroot=tools/ai/b3_probe.zig -Mw8=src/engine/hmx_prefill.zig -Mops=src/engine/ops.zig
//! One variable: pack per call vs one bounded host W slot. Both copy into
//! the SAME guarded rpcmem and force fresh method-6 HMX for every call.
//! No resident worker, no automatic fallback, no dispatch or promotion claim.
//! G128/512/1024 are cache misses, NOT executable alternatives: method 6 has
//! no group/transform field. hmx_prefill emits metadata per 64 K32 blocks;
//! home_hmx_prefill_locked issues and rescales those same groups. FWHT off.
//!
//! GREEN: verify sha256sum of HOME_LFM3_BACKBONE before each invocation;
//! the probe itself verifies size and the three B2 spans, not unrelated data.
//! DSP_LIBRARY_PATH must contain the approved B2.INT.GREEN.r1 skeleton.
//! Debug: correctness; ReleaseSafe: 5 warmup pairs then 30 randomized pairs.
//! Primary = host W prepare through fenced Y copy (NOT prefill/TTFT). Cold
//! capture, RPC startup and first use are separate. No p95 acceptance test.
const std = @import("std");
const builtin = @import("builtin");
const probe = @import("hmx_probe.zig");
const b1 = @import("quant_oracle.zig");
const w8 = @import("w8");
const ops = @import("ops");
const testing = std.testing;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Digest = [32]u8;

const k = 2048;
const n = 6144;
const stride = k / 32 * 34;
const slab = 32 * k + 256;
const packed_bytes = n / 32 * slab;
const model_bytes = 1_846_240_768;
const tensor = "blk.0.shortconv.in_proj.weight";
const device = "ventuno-01/cdsp:3/v75/HMX";
const model_hex = "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4";
const backend_hex = "800cd7bb61d91200eb0fa25cfd7553a7e1aeeba4bad11c66f2b6ff14184ab52c";
const backend_bytes = 48_760;
const w_hex = "5f08b1f6979baba7e349da644a28199cdf998d8e675074e6a00a95ee72f4451a";
const y_hex = "fc52062eae193246d35e3609a8a89d33b3fe927d35edc58cc3529b665d10db4d";
const native_hex = "6c41b002c1e463ec9fd04e20632fbe89ec60389d8a74eb043852084335536908";
const method = 0x06030200;
const hmi1 = 0x31494d48;
const layout = 0x80000007; // method-6 v1 PREPACKED | W8A8_Q8, K4/32 channels, LE
const fresh = 0x40000000;
const guard = 128;
const watchdog_s = 8;

fn now() i96 {
    return std.Io.Clock.awake.now(testing.io).nanoseconds;
}
fn pin(comptime hex: *const [64]u8) Digest {
    var result: Digest = undefined;
    _ = std.fmt.hexToBytes(&result, hex) catch @compileError("invalid B3 digest");
    return result;
}
fn digest(bytes: []const u8) Digest {
    var result: Digest = undefined;
    Sha256.hash(bytes, &result, .{});
    return result;
}
fn requireHash(bytes: []const u8, comptime hex: *const [64]u8) !void {
    try testing.expectEqualStrings(hex, &std.fmt.bytesToHex(digest(bytes), .lower));
}

// GREEN interface: one caller-owned exact-size buffer; value keys (no
// borrowed strings), lookup(Key) ?[]const u8, fill(Key, raw_q8) !void.
// The only RED substitute is the field schema, never an implementation.
const Cache = if (@hasDecl(w8, "PackedCache")) w8.PackedCache else void;
const Key = if (Cache != void) Cache.Key else struct {
    model_sha256: Digest,
    tensor_sha256: Digest,
    layout: u32,
    group: u32,
    transform: u32,
    device_sha256: Digest,
    backend_revision: Digest,
    rows: usize,
    columns: usize,
};
fn captureKey() Key {
    return .{
        .model_sha256 = comptime pin(model_hex), .tensor_sha256 = digest(tensor), .layout = layout,
        .group = 2048, .transform = 0, .device_sha256 = digest(device),
        .backend_revision = comptime pin(backend_hex), .rows = n, .columns = k,
    };
}

const Slot = struct {
    value: Cache,

    fn init(storage: []u8) !Slot {
        if (Cache == void) {
            print("B3.INT.G2048.FWHT0 requires hmx_prefill.PackedCache: no keyed W reuse; B2 pack alone is not B3 evidence\n", .{});
            return error.MissingB3PackedCache;
        }
        return .{ .value = Cache.init(storage) };
    }
    fn lookup(self: *const Slot, key: Key) !?[]const u8 {
        if (Cache == void) return error.MissingB3PackedCache;
        return self.value.lookup(key);
    }
    fn fill(self: *Slot, key: Key, src: []const u8) !void {
        if (Cache == void) return error.MissingB3PackedCache;
        try self.value.fill(key, src);
    }
};

fn changed(key: Key, comptime field: []const u8) Key {
    var bad = key;
    const v = &@field(bad, field);
    if (@TypeOf(v.*) == Digest) v[31] ^= 1 else v.* ^= 1;
    return bad;
}

test "B3.INT production one-slot W8 cache hits by value, misses every identity mutation and never publishes a failed replacement" {
    var storage: [guard + slab + guard]u8 align(128) = @splat(0xa5);
    const dst = storage[guard..][0..slab];
    var slot = try Slot.init(dst);
    var src: [2 * stride]u8 = @splat(0);
    std.mem.writeInt(u16, src[0..2], 0x3c00, .little);
    src[2] = 128;
    var key = captureKey();
    key.rows = 2;
    key.model_sha256 = digest(&src);
    key.tensor_sha256 = digest("test.negative.w8");
    try testing.expect(try slot.lookup(key) == null);
    try slot.fill(key, &src);
    var expected: [slab]u8 = undefined;
    try w8.pack(.Q8_0, k, &src, &expected);
    // Discard the source before lookup. A hit must read the packed slot,
    // not silently regenerate it from a retained source pointer.
    src[2] = 0;
    const hit = try slot.lookup(key) orelse return error.MissingHit;
    try testing.expect(hit.ptr == dst.ptr and hit[0] == 129);
    try testing.expectEqualSlices(u8, &expected, hit);
    src[2] = 128;
    inline for (@typeInfo(Key).@"struct".field_names) |field| {
        try testing.expect(try slot.lookup(changed(key, field)) == null);
        try testing.expectEqualSlices(u8, &expected, try slot.lookup(key) orelse return error.LostHit);
        print("B3.INT key_mutation={s} miss=1 original_hit=1\n", .{field});
    }
    for ([_]u32{ 128, 512, 1024, 2048 }) |group| {
        try slot.fill(key, &src);
        try testing.expect(try slot.lookup(key) != null);
        var unsupported = key;
        unsupported.group = group;
        unsupported.transform = if (group == 2048) 32 else 0;
        try testing.expect(try slot.lookup(unsupported) == null);
        try testing.expectError(error.InvalidShape, slot.fill(unsupported, &src));
        try testing.expect(try slot.lookup(unsupported) == null);
    }
    // Same address, new model. A late bad scale may leave a partially
    // overwritten slot: neither identity may hit until a successful refill.
    try slot.fill(key, &src);
    src[2] = 127;
    std.mem.writeInt(u16, src[src.len - 34 ..][0..2], 0x7e00, .little);
    var next = key;
    next.model_sha256 = digest(&src);
    try testing.expectError(error.NonFinite, slot.fill(next, &src));
    try testing.expect(try slot.lookup(next) == null and try slot.lookup(key) == null);
    std.mem.writeInt(u16, src[src.len - 34 ..][0..2], 0, .little);
    next.model_sha256 = digest(&src);
    try slot.fill(next, &src);
    try w8.pack(.Q8_0, k, &src, &expected);
    try testing.expectEqualSlices(u8, &expected, try slot.lookup(next) orelse return error.MissingHit);
    try testing.expect(try slot.lookup(key) == null);
    try testing.expect(std.mem.allEqual(u8, storage[0..guard], 0xa5) and std.mem.allEqual(u8, storage[guard + slab ..], 0xa5));
}

const Loss = struct {
    count: usize,
    max_abs: f64,
    rel_l2: f64,
    cosine: f64,

    fn check(l: Loss, expected: usize) !void {
        // Both tensors in this capture have genuine, nonzero conversion loss.
        if (l.count != expected or !std.math.isFinite(l.max_abs) or l.max_abs <= 0 or
            !std.math.isFinite(l.rel_l2) or l.rel_l2 <= 0 or !std.math.isFinite(l.cosine) or
            l.cosine <= 0 or l.cosine >= 1) return error.InvalidConversionLoss;
    }
};
const Accumulator = struct {
    count: usize = 0,
    max_abs: f64 = 0,
    ref2: f64 = 0,
    got2: f64 = 0,
    err2: f64 = 0,
    dot: f64 = 0,

    fn add(a: *Accumulator, ref: f64, got: f64) !void {
        if (!std.math.isFinite(ref) or !std.math.isFinite(got)) return error.NonFinite;
        const diff = @abs(ref - got);
        a.count += 1;
        a.max_abs = @max(a.max_abs, diff);
        a.ref2 += ref * ref;
        a.got2 += got * got;
        a.err2 += diff * diff;
        a.dot += ref * got;
    }
    fn finish(a: Accumulator, count: usize) !Loss {
        if (a.ref2 == 0 or a.got2 == 0) return error.ZeroTensor;
        const l = Loss{ .count = a.count, .max_abs = a.max_abs, .rel_l2 = @sqrt(a.err2 / a.ref2), .cosine = a.dot / @sqrt(a.ref2 * a.got2) };
        try l.check(count);
        return l;
    }
};

const Capture = struct {
    src: []u8,
    x: []f32,
    load_ns: i96,

    fn load(a: std.mem.Allocator, path: []const u8) !Capture {
        const start = now();
        const file = try std.Io.Dir.cwd().openFile(testing.io, path, .{ .mode = .read_only, .follow_symlinks = false });
        defer file.close(testing.io);
        if ((try file.stat(testing.io)).size != model_bytes) return error.WrongBackbone;
        var embedding: [stride]u8 = undefined;
        var norm: [k]f32 = undefined;
        const src = try a.alloc(u8, n * stride);
        const x = try a.alloc(f32, k);
        var h = Sha256.init(.{});
        for ([_][]u8{ &embedding, std.mem.asBytes(&norm), src }, [_]u64{ 8_258_048 + 124894 * stride, 286_786_048, 337_011_200 }) |span, off| {
            if (try file.readPositionalAll(testing.io, span, off) != span.len) return error.Truncated;
            h.update(span);
        }
        var spans = h;
        try testing.expectEqualStrings("ff3ba0ed71935ea23e9f5072904c8daec3ec55203ef8c0c17abb718d31495dec", &std.fmt.bytesToHex(spans.finalResult(), .lower));
        try b1.dequantize(.{ .format = .q8_0, .bytes = &embedding, .rows = 1, .k = k, .stride_bytes = stride }, x, k);
        try ops.rmsNorm(x, x, k, &norm);
        h.update(std.mem.sliceAsBytes(x));
        try testing.expectEqualStrings("61b944a00e7988bfd9b1d76ba2c80eca59ea11e31a2292090866bce4e0a7affc", &std.fmt.bytesToHex(h.finalResult(), .lower));
        return .{ .src = src, .x = x, .load_ns = now() - start };
    }
};

const Oracle = struct {
    w_loss: Loss,
    y_loss: Loss,
    expected: []f32,

    // Decode the original GGUF row separately, in logical K order; no
    // production quantizer in the reference. Pin all three arrays to B2.
    fn evaluate(a: std.mem.Allocator, c: Capture, weights: []const u8) !Oracle {
        @setFloatMode(.strict);
        try requireHash(weights, w_hex);
        const expected = try a.alloc(f32, n);
        var native: [n]f64 = undefined;
        var x8: [k]u8 = undefined;
        const dx = try b1.quantizeActivations(c.x, null, &x8);
        var w_err = Accumulator{};
        var y_err = Accumulator{};
        for (0..n) |channel| {
            var row: [k]f32 = undefined;
            try b1.dequantize(.{ .format = .q8_0, .bytes = c.src[channel * stride ..][0..stride], .rows = 1, .k = k, .stride_bytes = stride }, &row, k);
            const base = weights[channel / 32 * slab ..][0..slab];
            const lane = 4 * (channel % 32);
            const dw: f32 = @bitCast(std.mem.readInt(u32, base[32 * k + lane ..][0..4], .little));
            var w8_codes: [k]i8 = undefined;
            var sum: f64 = 0;
            for (row, c.x, &w8_codes, 0..) |w, x, *code, j| {
                sum += @as(f64, w) * x;
                code.* = @bitCast(base[(j / 4) * 128 + lane + j % 4]);
                try w_err.add(w, @as(f64, @floatFromInt(code.*)) * dw);
            }
            native[channel] = sum;
            const partial = try b1.correctedDot(&x8, 128, &w8_codes);
            expected[channel] = 0;
            expected[channel] += @as(f32, @floatFromInt(partial)) * (dx * dw);
            try y_err.add(sum, expected[channel]);
        }
        try requireHash(std.mem.asBytes(&native), native_hex);
        try requireHash(std.mem.sliceAsBytes(expected), y_hex);
        return .{ .w_loss = try w_err.finish(n * k), .y_loss = try y_err.finish(n), .expected = expected };
    }

    fn report(o: Oracle) void {
        // Native model drift is diagnostic; same-quantization DSP agreement
        // is mandatory bit-for-bit. No quality/promotion inference from BOS.
        print("B3.INT W8_vs_dequant_Q8_0={any} Y_W8A8_vs_native_f64={any} native_cos_ge_0.999_rel_l2_le_0.02={} W_sha256={s} Y_sha256={s} native_sha256={s}\n", .{
            o.w_loss, o.y_loss, o.y_loss.cosine >= 0.999 and o.y_loss.rel_l2 <= 0.02, w_hex, y_hex, native_hex,
        });
    }
};

test "B3.INT pinned B2 BOS capture, exact W and Y, native FP64 dequantization and conversion loss" {
    const model = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try Capture.load(a, model);
    const w = try a.alloc(u8, packed_bytes);
    const start = now();
    try w8.pack(.Q8_0, k, c.src, w);
    const pack_ns = now() - start;
    if (pack_ns <= 0 or c.load_ns <= 0) return error.InvalidClock;
    print("B3.INT host_control capture_read_hash_rms_ns={d} w_pack_ns={d} model_sha256={s} tensor={s} packed_bytes={d}\n", .{ c.load_ns, pack_ns, model_hex, tensor, w.len });
    const o = try Oracle.evaluate(a, c, w);
    o.report();
}

const Request = extern struct { version: u32 = 1, sequence: u32, mode: u32 = layout | fresh, m: u32 = n, k: u32 = 2048, n: u32 = 1 };
const Reply = extern struct {
    hap: probe.HapReply,
    hmx_down_rc: i32,
    hvx_down_rc: i32,
    destroy_rc: i32,
    checked: u32,
    staged_bytes: u32,
    staging_us: u32,
    locked_us: u32,
    setup_us: u32,
    reused: u32,
};
const lengths = [_]usize{ @sizeOf(Request), packed_bytes, 4 * k, @sizeOf(Reply), 4 * n };
// One X panel, four pending slots. Scratch from a 2 KiB aligned base,
// distinct from the total VTCM grant and the cumulative staged-byte count.
const scratch = 2048 + 4 * k * 4 + std.mem.alignForward(usize, slab, 2048) + 4 * 8192 + (k / 32 + 1) * 2048;
const staged = 512 + k / 32 * 2048 + 256 + packed_bytes;
const mapped_bytes = blk: {
    var total: usize = 0;
    for (lengths[1..]) |len| total += std.mem.alignForward(usize, len + 2 * guard, 4096);
    break :blk total;
};
comptime {
    if (@sizeOf(Request) != 24 or @sizeOf(Reply) != 116 or @offsetOf(probe.HapReply, "sample_bits") != 76 or
        @offsetOf(Reply, "setup_us") != 108 or scratch != 268288 or staged != 12763904)
        @compileError("B3.INT method-6 ABI or scratch mismatch");
}

const Evidence = struct {
    key: Key,
    w_loss: Loss,
    y_loss: Loss,
    capture_ns: i96,
    rpc_startup_ns: i96,
    host_binary_bytes: u64,
    dsp_binary_bytes: u64,
    scratch_bytes: usize,
    rpcmem_bytes: usize,
    cache_bytes: usize,
    estimated_residency_bytes: usize,

    fn check(e: Evidence) !void {
        if (!std.meta.eql(e.key, captureKey())) return error.WrongCacheIdentity;
        try e.w_loss.check(n * k);
        try e.y_loss.check(n);
        if (e.capture_ns <= 0 or e.rpc_startup_ns <= 0) return error.MissingStartup;
        if (e.host_binary_bytes == 0 or e.dsp_binary_bytes != backend_bytes) return error.WrongBinarySize;
        if (e.scratch_bytes != scratch or e.rpcmem_bytes != mapped_bytes or e.cache_bytes != packed_bytes + @sizeOf(Cache) or
            e.estimated_residency_bytes != model_bytes + e.cache_bytes or e.estimated_residency_bytes > model_bytes + (16 << 20)) return error.WrongFootprint;
    }
};

const Arm = enum { repack, keyed };
const Sample = struct {
    hit: bool,
    prepare_ns: i96,
    rpc_ns: i96,
    total_ns: i96,
    temp_mc: u32,
    reply: Reply,

    fn check(s: Sample, seq: u32, want_hit: bool) !void {
        const r = s.reply;
        const h = r.hap;
        if (s.hit != want_hit) return error.WrongCachePath;
        if (s.temp_mc < 15_000 or s.temp_mc > 80_000) return error.ThermalRange;
        if (h.version != 1 or h.sequence != seq) return error.StaleReply;
        if (h.status != 0 or h.arch != 75 or h.sample_bits != hmi1 or r.reused != 0 or
            h.mismatches != 0 or r.checked != n or r.staged_bytes != staged) return error.WrongDevicePath;
        if (h.power_rc != 0 or h.dcvs_rc != 0 or h.hvx_power_rc != 0 or h.hmx_v2_rc != 0 or h.hmx_v1_rc != -1 or
            h.attr_rc != 0 or h.vtcm_rc != 0 or h.rctx == 0 or h.vtcm_size != 8 << 20 or h.vtcm_size < scratch + 2047 or
            h.lock_rc != 0 or h.lock2_rc != -1 or h.lock3_rc != -1 or h.unlock_rc != 0 or h.release_rc != 0 or
            r.hmx_down_rc != 0 or r.hvx_down_rc != 0 or r.destroy_rc != 0) return error.InvalidLifecycle;
        // DSP staging is INSIDE locked, not another additive interval.
        if (s.prepare_ns <= 0 or s.rpc_ns <= 0 or s.total_ns > watchdog_s * 1_000_000_000 or s.total_ns < s.rpc_ns or
            s.prepare_ns > s.total_ns - s.rpc_ns or r.setup_us == 0 or r.staging_us == 0 or r.staging_us >= r.locked_us or
            (@as(i96, r.setup_us) + r.locked_us) * 1000 > s.rpc_ns + 2000) return error.InvalidTiming;
    }
};

test "B3.INT evidence rejects wrong identities, missing loss, startup, binary size, scratch or second model" {
    var a = Accumulator{};
    try testing.expectError(error.ZeroTensor, a.finish(0));
    try a.add(3, 3);
    try a.add(4, 3);
    const l = try a.finish(2);
    try testing.expectEqual(@as(f64, 1), l.max_abs);
    try testing.expectApproxEqAbs(@as(f64, 0.2), l.rel_l2, 1e-14);
    try testing.expectApproxEqAbs(@as(f64, 21) / @sqrt(@as(f64, 450)), l.cosine, 1e-14);
    try testing.expectError(error.NonFinite, a.add(0, std.math.nan(f64)));
    try testing.expectError(error.NonFinite, a.add(std.math.inf(f64), 1));
    const bytes = packed_bytes + @sizeOf(Cache);
    var e = Evidence{
        .key = captureKey(), .w_loss = l, .y_loss = l, .capture_ns = 101, .rpc_startup_ns = 93,
        .host_binary_bytes = 100_000, .dsp_binary_bytes = backend_bytes, .scratch_bytes = scratch,
        .rpcmem_bytes = mapped_bytes, .cache_bytes = bytes, .estimated_residency_bytes = model_bytes + bytes,
    };
    e.w_loss.count = n * k;
    e.y_loss.count = n;
    try e.check();
    inline for (@typeInfo(Key).@"struct".field_names) |field| {
        var bad = e;
        bad.key = changed(e.key, field);
        try testing.expectError(error.WrongCacheIdentity, bad.check());
    }
    inline for (.{ "w_loss", "y_loss" }) |name| {
        inline for (.{ "count", "max_abs", "rel_l2", "cosine" }) |field| {
            var bad = e;
            @field(@field(bad, name), field) = 0;
            try testing.expectError(error.InvalidConversionLoss, bad.check());
        }
    }
    inline for (.{ "capture_ns", "rpc_startup_ns", "host_binary_bytes", "dsp_binary_bytes", "scratch_bytes", "rpcmem_bytes", "cache_bytes", "estimated_residency_bytes" }, 0..) |field, i| {
        var bad = e;
        @field(bad, field) = 0;
        try testing.expectError(if (i < 2) error.MissingStartup else if (i < 4) error.WrongBinarySize else error.WrongFootprint, bad.check());
    }
    e.estimated_residency_bytes = model_bytes * 2;
    try testing.expectError(error.WrongFootprint, e.check());
}

test "B3.INT rejects missing HMI1, stale sequence, unfenced timing, VTCM, grant reuse, release and pack failures" {
    var r = std.mem.zeroes(Reply);
    r.hap.version = 1;
    r.hap.sequence = 9;
    r.hap.arch = 75;
    r.hap.hmx_v1_rc = -1;
    r.hap.lock2_rc = -1;
    r.hap.lock3_rc = -1;
    r.hap.rctx = 42;
    r.hap.vtcm_size = 8 << 20;
    r.hap.sample_bits = hmi1;
    r.checked = n;
    r.staged_bytes = staged;
    r.setup_us = 1000;
    r.staging_us = 500;
    r.locked_us = 700;
    const s = Sample{ .hit = false, .prepare_ns = 1_000_000, .rpc_ns = 2_000_000, .total_ns = 3_500_000, .temp_mc = 40000, .reply = r };
    try s.check(9, false);
    try testing.expectError(error.StaleReply, s.check(10, false));
    try testing.expectError(error.WrongCachePath, s.check(9, true));
    inline for (.{ "prepare_ns", "rpc_ns", "total_ns" }) |field| {
        var bad = s;
        @field(bad, field) = 0;
        try testing.expectError(error.InvalidTiming, bad.check(9, false));
    }
    inline for (.{ "setup_us", "staging_us", "locked_us" }) |field| {
        for ([_]u32{ 0, std.math.maxInt(u32) }) |us| {
            var bad = s;
            @field(bad.reply, field) = us;
            try testing.expectError(error.InvalidTiming, bad.check(9, false));
        }
    }
    for ([_]u32{ 0, 0x31555043, 0x31585648, 0x31464d48 }) |id| {
        var bad = s;
        bad.reply.hap.sample_bits = id;
        try testing.expectError(error.WrongDevicePath, bad.check(9, false));
    }
    inline for (.{ "checked", "staged_bytes", "reused" }) |field| {
        var bad = s;
        @field(bad.reply, field) += 1;
        try testing.expectError(error.WrongDevicePath, bad.check(9, false));
    }
    inline for (.{ "vtcm_size", "lock_rc", "unlock_rc", "release_rc" }) |field| {
        var bad = s;
        @field(bad.reply.hap, field) = 1;
        try testing.expectError(error.InvalidLifecycle, bad.check(9, false));
    }
    var late = s;
    late.reply.destroy_rc = -1;
    try testing.expectError(error.InvalidLifecycle, late.check(9, false));
    var hot = s;
    hot.temp_mc = 80_001;
    try testing.expectError(error.ThermalRange, hot.check(9, false));
}

fn temperature() !u32 {
    const zone = "/sys/class/thermal/thermal_zone9/";
    var buf: [64]u8 = undefined;
    const name = try std.Io.Dir.cwd().readFile(testing.io, zone ++ "type", &buf);
    if (!std.mem.eql(u8, std.mem.trim(u8, name, "\n"), "cpuss-1-0-thermal")) return error.WrongSensor;
    const raw = try std.Io.Dir.cwd().readFile(testing.io, zone ++ "temp", &buf);
    return std.fmt.parseInt(u32, std.mem.trim(u8, raw, "\n"), 10);
}

const Page = struct {
    bytes: []u8,
    len: usize,

    fn live(p: Page) []u8 {
        return p.bytes[guard..][0..p.len];
    }
    fn prepare(p: Page, src: ?[]const u8) probe.RemoteArg {
        @memset(p.bytes[0..guard], 0x3c);
        if (src) |input| @memcpy(p.live(), input) else @memset(p.live(), 0xff);
        @memset(p.bytes[guard + p.len ..], 0xc3);
        return .{ .buf = .{ .pv = p.live().ptr, .nLen = p.len } };
    }
    fn check(p: Page, src: ?[]const u8) !void {
        if (!std.mem.allEqual(u8, p.bytes[0..guard], 0x3c) or !std.mem.allEqual(u8, p.bytes[guard + p.len ..], 0xc3)) return error.GuardChanged;
        if (src) |input| if (!std.mem.eql(u8, p.live(), input)) return error.InputChanged;
    }
};

test "B3.INT catches altered RPC guards, input and page slack" {
    var bytes: [4096]u8 align(128) = undefined;
    const data = [_]u8{ 4, 9 };
    const page = Page{ .bytes = &bytes, .len = data.len };
    _ = page.prepare(&data);
    try page.check(&data);
    for ([_]usize{ 0, guard - 1, guard + data.len, bytes.len - 1 }) |i| {
        bytes[i] ^= 1;
        try testing.expectError(error.GuardChanged, page.check(&data));
        bytes[i] ^= 1;
    }
    bytes[guard] ^= 1;
    try testing.expectError(error.InputChanged, page.check(&data));
}

// Only ReleaseSafe rows after the five warmups enter these arrays. Keep
// pairing through resampling, never form a ratio of unpaired medians.
const panel_size = 30;
const Panel = struct {
    ns: [2][panel_size]u64 = @splat(@splat(0)),

    fn record(p: *Panel, pair: usize, arm: Arm, elapsed: i96) !void {
        if (pair >= panel_size or elapsed <= 0 or elapsed > watchdog_s * 1_000_000_000) return error.InvalidTiming;
        const cell = &p.ns[@intFromEnum(arm)][pair];
        if (cell.* != 0) return error.DuplicateSample;
        cell.* = @intCast(elapsed);
    }
    fn gains(p: *const Panel) ![panel_size]f64 {
        var gain: [panel_size]f64 = undefined;
        for (&gain, p.ns[0], p.ns[1]) |*g, baseline, candidate| {
            if (baseline == 0 or candidate == 0) return error.MissingPair;
            g.* = 100 * (1 - @as(f64, @floatFromInt(candidate)) / @as(f64, @floatFromInt(baseline)));
        }
        return gain;
    }
    fn median(x: *[panel_size]f64) f64 {
        std.mem.sort(f64, x, {}, std.sort.asc(f64));
        return (x[14] + x[15]) / 2;
    }
    fn report(p: *Panel) !void {
        var gain = try p.gains();
        const seed = 0xb3204802;
        var rng = std.Random.DefaultPrng.init(seed);
        var bootstrap: [10_000]f64 = undefined;
        for (&bootstrap) |*value| {
            var sample: [panel_size]f64 = undefined;
            for (&sample) |*g| g.* = gain[rng.random().uintLessThan(usize, panel_size)];
            value.* = median(&sample);
        }
        std.mem.sort(f64, &bootstrap, {}, std.sort.asc(f64));
        // Nearest ranks for p95 and the 2.5/97.5 bootstrap percentiles.
        print("B3.INT median_paired_gain_pct={d} ci95_pct=[{d},{d}] resamples=10000 seed=0x{x}\n", .{ median(&gain), bootstrap[249], bootstrap[9749], seed });
        for (&p.ns, [_]Arm{ .repack, .keyed }) |*row, arm| {
            std.mem.sort(u64, row, {}, std.sort.asc(u64));
            print("B3.INT arm={s} p50_ms={d} diagnostic_p95_ms={d}\n", .{ @tagName(arm), @as(f64, @floatFromInt(row[14] + row[15])) / 2e6, @as(f64, @floatFromInt(row[28])) / 1e6 });
        }
    }
};

test "B3.INT rejects lost pairs and duplicate arms and computes gains before medians" {
    var p = Panel{};
    for (0..panel_size) |i| {
        const base: i96 = if (i < 15) 100 else 1000;
        try p.record(i, .repack, base);
        if (i != 0) try p.record(i, .keyed, if (i < 15) 120 else 500);
    }
    try testing.expectError(error.DuplicateSample, p.record(0, .repack, 1));
    try testing.expectError(error.MissingPair, p.gains());
    try p.record(0, .keyed, 120);
    var gains = try p.gains();
    try testing.expectApproxEqAbs(@as(f64, 15), Panel.median(&gains), 1e-12);
}

const Session = struct {
    api: probe.Api,
    handle: u64,
    mapped: [4]Page,
    slot: Slot,
    storage: []const u8,
    key: Key,
    repack: []u8,
    c: Capture,
    oracle: Oracle,

    fn run(s: *Session, seq: u32, arm: Arm, cold: bool) !Sample {
        const temp = try temperature();
        const req = Request{ .sequence = seq };
        var control: [2 * guard + @sizeOf(Request)]u8 align(128) = undefined;
        const input = Page{ .bytes = &control, .len = @sizeOf(Request) };
        const w, const x, const reply, const y = s.mapped;
        var out: [n]f32 = undefined;
        var hit = false;
        const start = now();
        const weights = switch (arm) {
            .repack => blk: {
                try w8.pack(.Q8_0, k, s.c.src, s.repack);
                break :blk s.repack;
            },
            .keyed => blk: {
                if (try s.slot.lookup(s.key)) |entry| {
                    hit = true;
                    break :blk entry;
                }
                try s.slot.fill(s.key, s.c.src);
                break :blk try s.slot.lookup(s.key) orelse return error.MissingHit;
            },
        };
        const prepared = now();
        if (weights.len != packed_bytes) return error.WrongPackSize;
        var args = [_]probe.RemoteArg{ input.prepare(std.mem.asBytes(&req)), w.prepare(weights), x.prepare(std.mem.sliceAsBytes(s.c.x)), reply.prepare(null), y.prepare(null) };
        _ = std.c.alarm(watchdog_s);
        const begin = now();
        const rc = s.api.remote_handle64_invoke(s.handle, method, &args);
        const end = now(); // synchronous return fences every mapping
        if (rc == 0) @memcpy(std.mem.asBytes(&out), y.live());
        const done = now();
        _ = std.c.alarm(0);
        try input.check(std.mem.asBytes(&req));
        try w.check(weights);
        try x.check(std.mem.sliceAsBytes(s.c.x));
        try reply.check(null);
        try y.check(null);
        if (rc != 0) {
            print("B3.INT seq={d} rc={d}\n", .{ seq, rc });
            return error.InvokeFailed;
        }
        const r: *const Reply = @ptrCast(@alignCast(reply.live().ptr));
        const row = Sample{ .hit = hit, .prepare_ns = prepared - start, .rpc_ns = end - begin, .total_ns = done - start, .temp_mc = temp, .reply = r.* };
        print("B3.INT seq={d} hit={} prepare_ns={d} rpc_ns={d} total_ns={d} temp_mc={d} reply={any}\n", .{ seq, hit, row.prepare_ns, row.rpc_ns, row.total_ns, temp, r.* });
        try row.check(seq, arm == .keyed and !cold);
        // Check the two distinct host buffers even when the repack arm
        // runs last in a pair. The first call precedes slot population.
        if (cold) try requireHash(weights, w_hex);
        if (arm == .keyed and weights.ptr != s.storage.ptr) return error.UnexpectedCacheStorage;
        if ((!cold or arm == .keyed) and !std.mem.eql(u8, s.storage, s.repack)) return error.WeightMismatch;
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(s.oracle.expected), std.mem.asBytes(&out));
        print("B3.INT seq={d} selected=W8A8_Q8 executed=HMI1 fallback=none guards=ok exact={d} Y_sha256={s}\n", .{ seq, n, y_hex });
        return row;
    }

    fn pairs(s: *Session) !void {
        const seed = 0xb3204801;
        const timed = builtin.mode == .safe;
        const warmups = if (timed) 5 else 1;
        const pairs_count = if (timed) panel_size else 0;
        var panel = Panel{};
        var order = [_]Arm{ .repack, .keyed };
        var rng = std.Random.DefaultPrng.init(seed);
        var seq: u32 = 0;
        print("B3.INT order_seed=0x{x} warmup_pairs={d} timed_pairs={d} temperature=cpuss-1-0-thermal range_mc=15000..80000\n", .{ seed, warmups, pairs_count });
        for (0..1 + warmups + pairs_count) |pair| {
            const phase: []const u8 = if (pair == 0) "cold" else if (pair <= warmups) "warmup" else "timed";
            if (pair != 0) rng.random().shuffleWithIndex(Arm, &order, usize);
            for (order, 0..) |arm, position| {
                seq += 1;
                print("B3.INT pair={d} phase={s} position={d} arm={s} seq={d} requested=HMX fresh=1\n", .{ pair, phase, position, @tagName(arm), seq });
                const sample = try s.run(seq, arm, pair == 0);
                if (pair > warmups) try panel.record(pair - warmups - 1, arm, sample.total_ns);
            }
        }
        try requireHash(s.repack, w_hex);
        try requireHash(try s.slot.lookup(s.key) orelse return error.LostHit, w_hex);
        if (timed) try panel.report();
        print("B3.INT complete calls={d} timed_pairs={d} diagnostic_only=1 NO_PROMOTION\n", .{ seq, pairs_count });
    }
};

fn measure(lib: *std.DynLib, api: probe.Api, handle: u64, start: i96, c: Capture, oracle: Oracle, repack: []u8, storage: []u8, dsp_size: u64) !void {
    const alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem;
    const free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem;
    var s = Session{ .api = api, .handle = handle, .mapped = undefined, .slot = try Slot.init(storage), .storage = storage, .key = captureKey(), .c = c, .oracle = oracle, .repack = repack };
    var mapped: usize = 0;
    var bytes: usize = 0;
    defer {
        _ = std.c.alarm(watchdog_s);
        for (s.mapped[0..mapped]) |page| free(page.bytes.ptr);
    }
    for (&s.mapped, lengths[1..]) |*p, len| {
        const size = std.mem.alignForward(usize, len + 2 * guard, 4096);
        const ptr = alloc(25, 1, size) orelse return error.DmaAllocationFailed;
        p.* = .{ .bytes = @as([*]u8, @ptrCast(ptr))[0..size], .len = len };
        mapped += 1;
        bytes += size;
        if (@intFromPtr(ptr) % guard != 0) return error.DmaAlignment;
    }
    const startup_ns = now() - start;
    _ = std.c.alarm(0);
    const exe = try std.Io.Dir.cwd().openFile(testing.io, "/proc/self/exe", .{ .mode = .read_only });
    defer exe.close(testing.io);
    // Upper-bound model plus ONE packed slot, not process RSS. The original
    // capture copy, paired baseline buffer and guarded rpcmem are transient.
    const cache_bytes = storage.len + @sizeOf(Cache);
    const e = Evidence{
        .key = s.key, .w_loss = oracle.w_loss, .y_loss = oracle.y_loss, .capture_ns = c.load_ns,
        .rpc_startup_ns = startup_ns, .host_binary_bytes = (try exe.stat(testing.io)).size, .dsp_binary_bytes = dsp_size,
        .scratch_bytes = scratch, .rpcmem_bytes = bytes, .cache_bytes = cache_bytes, .estimated_residency_bytes = model_bytes + cache_bytes,
    };
    try e.check();
    print("B3.INT.G2048.FWHT0 method=0x{x} mode=0x{x} M=1 K=2048 N=6144 G=2048 transform=none device={s} model_sha256={s} tensor={s} backend_revision={s} wire_in={d} wire_out={d} DMA=none\n", .{
        method, layout | fresh, device, model_hex, tensor, backend_hex, lengths[0] + lengths[1] + lengths[2], lengths[3] + lengths[4],
    });
    print("B3.INT capture_read_hash_rms_ns={d} dlopen_to_mapped_ns={d} host_binary_bytes={d} dsp_binary_bytes={d} planned_scratch_bytes={d} alignment_slop_max=2047 rpcmem_bytes={d} model_bytes={d} one_slot_bytes={d} estimated_residency_bytes={d} transient_raw_w_bytes={d} baseline_buffer_bytes={d}\n", .{
        e.capture_ns, e.rpc_startup_ns, e.host_binary_bytes, e.dsp_binary_bytes, e.scratch_bytes, e.rpcmem_bytes, model_bytes, e.cache_bytes, e.estimated_residency_bytes, c.src.len, repack.len,
    });
    oracle.report();
    try s.pairs();
}

test "B3.INT required Ventuno V75 paired fresh HMI1 evidence (DSP_LIBRARY_PATH)" {
    const path = testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    const model = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.MissingCapture;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const skel = try std.fmt.allocPrint(a, "{s}/libhome_hmx_probe.so", .{path});
    const file = try std.Io.Dir.cwd().openFile(testing.io, skel, .{ .mode = .read_only, .follow_symlinks = false });
    defer file.close(testing.io);
    const size = (try file.stat(testing.io)).size;
    var bytes: [backend_bytes]u8 = undefined;
    if (size != bytes.len or try file.readPositionalAll(testing.io, &bytes, 0) != bytes.len) return error.WrongBinarySize;
    try requireHash(&bytes, backend_hex);
    const c = try Capture.load(a, model);
    const repack = try a.alignedAlloc(u8, .fromByteUnits(128), packed_bytes);
    const storage = try a.alignedAlloc(u8, .fromByteUnits(128), packed_bytes);
    try w8.pack(.Q8_0, k, c.src, repack);
    const oracle = try Oracle.evaluate(a, c, repack);
    probe.installWatchdog(); // _exit(124) without reusing in-flight buffers
    _ = std.c.alarm(watchdog_s);
    defer _ = std.c.alarm(0);
    const start = now();
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    const api = probe.Api.bind(&lib) orelse return error.MissingFastRpc;
    if (!api.enableUnsigned()) return error.UnsignedSession;
    if ((api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
    var handle: u64 = 0;
    if (api.remote_handle64_open(probe.uri, &handle) != 0) return error.OpenFailed;
    const result = measure(&lib, api, handle, start, c, oracle, repack, storage, size);
    _ = std.c.alarm(watchdog_s);
    const close_rc = api.remote_handle64_close(handle);
    print("B3.INT close_rc={d}\n", .{close_rc});
    if (close_rc != 0) return error.CloseFailed;
    try result;
}
