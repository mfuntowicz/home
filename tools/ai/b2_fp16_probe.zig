//! B2.FP16 (B2.HVX + A3.FP16), from the repository root:
//! zig test -lc -dynamic -O Debug --test-filter B2.FP16 --dep ops -Mroot=tools/ai/b2_fp16_probe.zig -Mops=src/engine/ops.zig
//! HOME_LFM3_BACKBONE selects the pinned B2.HVX capture (mandatory on device).
//! DSP_LIBRARY_PATH opts in to one trusted Ventuno skeleton. Only method 6:
//! [request, packed half W, f32 X] -> [reply, half Y]. No oracle on the wire,
//! no FWHT, no integer groups or correction terms, no CPU/HVX product fallback.
const std = @import("std");
const probe = @import("hmx_probe.zig");
const b1 = @import("quant_oracle.zig");
const ops = @import("ops");
const testing = std.testing;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Allocator = std.mem.Allocator;

const method = 0x06030200;
const hmf1 = 0x31464d48;
const guard = 128;
const absent = std.math.maxInt(u32);
const watchdog_s = 8;
const Request = extern struct { version: u32 = 1, sequence: u32, mode: u32 = 0x80000005, m: u32, k: u32, n: u32 };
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
comptime {
    if (@sizeOf(Request) != 24 or @offsetOf(Request, "mode") != 8 or @offsetOf(Request, "n") != 20 or
        @sizeOf(Reply) != 116 or @offsetOf(Reply, "hap") + @offsetOf(probe.HapReply, "sample_bits") != 76 or
        @offsetOf(Reply, "checked") != 92 or @offsetOf(Reply, "reused") != 112)
        @compileError("B2.FP16 method 6 wire ABI mismatch");
}

// Contract order: M tokens, N output channels. Only method 6 reverses them.
const Shape = struct {
    m: usize = 1,
    k: usize = 2048,
    n: usize = 16,

    fn slab(s: Shape) usize {
        return (s.k + 31) / 32 * 2048;
    }

    fn lengths(s: Shape) [5]u32 {
        return .{ @sizeOf(Request), @intCast((s.n + 31) / 32 * s.slab()), @intCast(4 * s.m * s.k), @sizeOf(Reply), @intCast(2 * s.m * s.n) };
    }

    // V75 8 MiB grant, one 2 KiB descriptor slot, one W slab, four
    // pending result tiles. Only the 513-token FFN-K stress needs two panels.
    fn staged(s: Shape) usize {
        const x_tiles = (s.m + 31) / 32;
        const per_panel = ((8 << 20) - 5 * 2048 - s.slab()) / s.slab();
        const panels = (x_tiles + per_panel - 1) / per_panel;
        return 256 + x_tiles * s.slab() + panels * s.lengths()[1];
    }
};
const capture_shape = Shape{ .n = 6144 };
const edge = Shape{ .m = 5, .k = 2051, .n = 17 };
const Trial = enum {
    fresh, cached, pad_k, pad_n, nan_w, inf_w, nan_x, inf_x, overflow_x, overflow_y,
    version, mode, zero_m, zero_k, zero_n, overflow, over_m, over_k, over_n,
    short_req, short_w, short_x, short_reply, short_y, skew_w, alias_wx,

    // null: dispatcher rc=1, no publication. 3/4: completed rejection
    // under the lock, no tag, no checked output, full resource teardown.
    fn status(t: Trial) ?u32 {
        return switch (t) {
            .fresh, .cached => 0,
            .pad_k, .pad_n => 3,
            .nan_w, .inf_w, .nan_x, .inf_x, .overflow_x, .overflow_y => 4,
            else => null,
        };
    }
};
const Step = struct {
    s: Shape = edge,
    trial: Trial = .cached,

    fn request(c: Step, seq: u32) Request {
        var r = Request{ .sequence = seq, .m = @intCast(c.s.n), .k = @intCast(c.s.k), .n = @intCast(c.s.m) };
        switch (c.trial) {
            .fresh => r.mode |= 0x40000000,
            .version => r.version = 2,
            .mode => r.mode = 0x80000004, // method 5 only
            .zero_m => r.n = 0,
            .zero_k => r.k = 0,
            .zero_n => r.m = 0,
            .overflow => r.k = 0xffffffff,
            else => {},
        }
        return r;
    }

    fn advertised(c: Step) [5]u32 {
        var lens = c.s.lengths();
        switch (c.trial) {
            .short_req => lens[0] -= 1,
            .short_w => lens[1] -= 1,
            .short_x => lens[2] -= 1,
            .short_reply => lens[3] -= 1,
            .short_y => lens[4] -= 1,
            else => {},
        }
        return lens;
    }
};

// First three calls use identical captured operands, fresh/acquire/reuse.
// This continues with B2.HVX's other widths, FFN down and complete M sweep.
const synthetic = [_]Step{
    .{ .s = .{ .m = 4, .n = 2048 }, .trial = .fresh },
    .{ .s = .{ .m = 5, .n = 512 } },
    .{ .s = .{ .n = 7680 } },
    .{ .s = .{ .k = 7680, .n = 2048 } },
    .{ .s = .{} }, .{ .s = .{ .m = 4 } }, .{ .s = .{ .m = 5 } },
    .{ .s = .{ .m = 32 } }, .{ .s = .{ .m = 128 } }, .{ .s = .{ .m = 512 } },
    .{ .s = .{ .m = 33, .k = 2051, .n = 35 } }, // tails on all axes
    .{ .s = .{ .m = 513, .k = 7680, .n = 3 } },
    .{ .trial = .pad_k }, .{}, .{ .trial = .pad_n },
    .{ .trial = .nan_w }, .{ .trial = .inf_w }, .{ .trial = .nan_x }, .{ .trial = .inf_x }, .{ .trial = .overflow_x },
    .{ .trial = .overflow_y, .s = .{ .k = 32, .n = 1 } },
    .{}, .{ .trial = .short_w }, .{}, // malformed envelope drops a retained grant
    .{ .trial = .version }, .{ .trial = .mode }, .{ .trial = .zero_m }, .{ .trial = .zero_k }, .{ .trial = .zero_n }, .{ .trial = .overflow },
    // Coherent buffers one past each method-6 dimension limit.
    .{ .trial = .over_m, .s = .{ .m = 4097, .k = 1, .n = 1 } },
    .{ .trial = .over_k, .s = .{ .k = 8193, .n = 1 } },
    .{ .trial = .over_n, .s = .{ .k = 1, .n = 8193 } },
    .{ .trial = .short_req }, .{ .trial = .short_x }, .{ .trial = .short_reply }, .{ .trial = .short_y },
    .{ .trial = .skew_w }, .{ .trial = .alias_wx, .s = .{ .m = 16, .k = 32, .n = 1 } },
    .{}, .{}, .{ .trial = .fresh }, .{}, // flush a retained grant and reacquire
};
const reopen = [_]Step{ .{}, .{} };

fn hex(hash: Sha256) [64]u8 {
    var h = hash;
    return std.fmt.bytesToHex(h.finalResult(), .lower);
}
fn digest(values: anytype) [64]u8 {
    var h = Sha256.init(.{});
    h.update(std.mem.sliceAsBytes(values));
    return hex(h);
}

// B2.HVX's three immutable spans of LFM3-Omni-2B-Q8_0.gguf, revision
// d508b88f08a5b4286f2d2805a6a8d69a0ff44c72. No model bytes in test data.
fn capture(a: Allocator, path: []const u8, x: []f32) ![]u8 {
    const file = try std.Io.Dir.cwd().openFile(testing.io, path, .{ .mode = .read_only, .follow_symlinks = false });
    defer file.close(testing.io);
    if ((try file.stat(testing.io)).size != 1_846_240_768) return error.WrongBackbone;
    var embedding: [64 * 34]u8 = undefined;
    var norm: [2048]f32 = undefined;
    const src = try a.alloc(u8, capture_shape.n * embedding.len);
    var h = Sha256.init(.{});
    for ([_][]u8{ &embedding, std.mem.asBytes(&norm), src }, [_]u64{ 8_258_048 + 124894 * 2176, 286_786_048, 337_011_200 }) |span, off| {
        if (try file.readPositionalAll(testing.io, span, off) != span.len) return error.Truncated;
        h.update(span);
    }
    try testing.expectEqualStrings("ff3ba0ed71935ea23e9f5072904c8daec3ec55203ef8c0c17abb718d31495dec", &hex(h));
    try b1.dequantize(.{ .format = .q8_0, .bytes = &embedding, .rows = 1, .k = 2048, .stride_bytes = embedding.len }, x, 2048);
    try ops.rmsNorm(x, x, 2048, &norm);
    h.update(std.mem.sliceAsBytes(x));
    try testing.expectEqualStrings("61b944a00e7988bfd9b1d76ba2c80eca59ea11e31a2292090866bce4e0a7affc", &hex(h));
    return src;
}

fn seed(s: Shape, seq: u32, w: []f16, x: []f32) void {
    var state = seq ^ 0xfe1249a7;
    for (w, 0..) |*v, i| {
        state = state *% 1664525 +% 1013904223;
        const q = @as(i32, @intCast((state >> 24) % 7)) - 3;
        v.* = if (i / s.k == 2) 0 else @floatCast(@as(f32, @floatFromInt(q)) / 8);
    }
    state = seq ^ 0xa537cd1f;
    for (x, 0..) |*v, i| {
        state = state *% 1664525 +% 1013904223;
        const q = @as(i32, @intCast((state >> 24) % 5)) - 2;
        const value = @as(f32, @floatFromInt(q)) / 4;
        // Force actual f32 -> half conversion, with one exact zero token.
        v.* = if (i / s.k == 1 or q == 0) 0 else value + std.math.copysign(@as(f32, 0x1p-15), value);
    }
}

// 32 output channels per slab; interleave adjacent K pairs into 128-byte
// vectors. All missing channels and tail positions are positive zero.
fn pack(s: Shape, dense: []const f16, w: []f16) void {
    @memset(w, 0);
    for (0..s.n) |n| {
        const base = n / 32 * (s.slab() / 2) + 2 * (n % 32);
        for (dense[n * s.k ..][0..s.k], 0..) |v, k| w[base + 64 * (k / 2) + k % 2] = v;
    }
}

// Strict full-K scalar reference on the original dense matrix. Round X to
// binary16, widen both arguments, and round once after the f64 dot. The
// synthetic results are exactly representable multiples of 1/32. The second
// capture reference keeps both the original f32 X and Q8_0 dequantized W.
fn reference(s: Shape, dense: []const f16, x: []const f32, exact: bool, y: []f16) !void {
    @setFloatMode(.strict);
    var row: [8192]f64 = undefined;
    for (0..s.m) |m| {
        for (x[m * s.k ..][0..s.k], row[0..s.k]) |v, *d| d.* = @as(f16, @floatCast(v));
        for (0..s.n) |n| {
            var sum: f64 = 0;
            for (dense[n * s.k ..][0..s.k], row[0..s.k]) |w, v| sum += @as(f64, w) * v;
            const half: f16 = @floatCast(sum);
            if (!std.math.isFinite(half) or (exact and @as(f64, half) != sum)) return error.InvalidReference;
            y[m * s.n + n] = half;
        }
    }
}

const Fixture = struct {
    w: []f16,
    x: []f32,
    expected: []f16,
    native: ?[]f64 = null,
    convert_ns: i96 = 0,
    pack_ns: i96 = 0,

    fn init(a: Allocator, c: Step, seq: u32, model: ?[]const u8) !Fixture {
        @setFloatMode(.strict);
        const s = c.s;
        const dense = try a.alloc(f16, s.n * s.k);
        var f = Fixture{
            .w = try a.alloc(f16, s.lengths()[1] / 2),
            .x = try a.alloc(f32, s.m * s.k),
            .expected = try a.alloc(f16, if (c.trial.status() == 0) s.m * s.n else 0),
        };
        if (model) |path| {
            const src = try capture(a, path, f.x);
            const raw = try a.alloc(f32, dense.len);
            const start = std.Io.Clock.awake.now(testing.io);
            try b1.dequantize(.{ .format = .q8_0, .bytes = src, .rows = s.n, .k = s.k, .stride_bytes = s.k / 32 * 34 }, raw, s.k);
            for (dense, raw) |*w, v| w.* = @floatCast(v);
            f.convert_ns = start.durationTo(std.Io.Clock.awake.now(testing.io)).nanoseconds;
            if (f.convert_ns <= 0) return error.InvalidClock;
            const native = try a.alloc(f64, s.n);
            for (native, 0..) |*y, n| {
                var sum: f64 = 0;
                for (raw[n * s.k ..][0..s.k], f.x) |w, v| sum += @as(f64, w) * @as(f64, v);
                y.* = sum;
            }
            f.native = native;
        } else seed(s, seq, dense, f.x);
        if (f.expected.len != 0) try reference(s, dense, f.x, model == null, f.expected);
        const start = std.Io.Clock.awake.now(testing.io);
        pack(s, dense, f.w);
        f.pack_ns = start.durationTo(std.Io.Clock.awake.now(testing.io)).nanoseconds;
        if (f.pack_ns <= 0) return error.InvalidClock;
        if (f.native) |native| {
            // Independently calculated from GGUF with binary16 serialization.
            try testing.expectEqualStrings("aa116f6b9434d322c6337975334b7ecb6640f3f2f6ba03f6146832d66d2325cb", &digest(dense));
            try testing.expectEqualStrings("d6f2133504d88bfb0165ea2226c26e849fa74869d28cb49421329d25401d768a", &digest(f.w));
            try testing.expectEqualStrings("6dd49f2f3d4f7c5613938deeb75ee73dae9ff42a5246cef00994f9e70a09d6bf", &digest(f.expected));
            try testing.expectEqualStrings("6c41b002c1e463ec9fd04e20632fbe89ec60389d8a74eb043852084335536908", &digest(native));
        }
        switch (c.trial) {
            .pad_k => f.w[64 * (edge.k / 2) + 1] = 1,
            .pad_n => f.w[2 * edge.n] = 1,
            .nan_w => f.w[0] = @bitCast(@as(u16, 0x7e00)),
            .inf_w => f.w[64 * (edge.k / 2) + 2 * (edge.n - 1)] = -std.math.inf(f16),
            .nan_x => f.x[f.x.len - 1] = @bitCast(@as(u32, 0x7fc00000)),
            .inf_x => f.x[0] = -std.math.inf(f32),
            .overflow_x => f.x[0] = 65520,
            .overflow_y => {
                f.w[0] = 65504;
                f.x[0] = 2;
            },
            else => {},
        }
        return f;
    }

    // Include the complete original input buffers even for truncated or
    // aliased requests, plus the advertised lengths and mapping mutations.
    fn hash(f: Fixture, c: Step, req: Request, h: *Sha256) void {
        const lens = c.advertised();
        h.update(std.mem.asBytes(&req));
        h.update(std.mem.asBytes(&lens));
        h.update(&.{ @intFromBool(c.trial == .skew_w), @intFromBool(c.trial == .alias_wx) });
        h.update(std.mem.sliceAsBytes(f.w));
        h.update(std.mem.sliceAsBytes(f.x));
    }
};

const Metrics = struct { unequal: usize = 0, max_abs: f64 = 0, max_rel: f64 = 0, rel_l2: f64 = 0, cosine: f64 = 1 };
const Comparison = enum { exact, half, native };

fn compare(expected: anytype, got: []const f16, kind: Comparison, seq: ?u32) !Metrics {
    @setFloatMode(.strict);
    if (expected.len != got.len) return error.WrongOutputSize;
    var stats = Metrics{};
    var dot: f64 = 0;
    var norm: f64 = 0;
    var actual_norm: f64 = 0;
    var error_sq: f64 = 0;
    for (expected, got, 0..) |ref, value, i| {
        const y: f64 = value;
        const target: f64 = ref;
        if (!std.math.isFinite(y) or !std.math.isFinite(target)) return error.NonFiniteOutput;
        const diff = @abs(y - target);
        const different = @as(u64, @bitCast(y)) != @as(u64, @bitCast(target));
        // hmx_gemm's FP16_FAST bound on the captured, rounded half dot only.
        if ((kind == .exact and different) or (kind == .half and diff > 0x1p-8 + 0x1p-9 * @abs(target))) {
            if (seq) |id| print("B2.FP16 seq={d} first_mismatch={d} expected={d} got={d} diff={d}\n", .{ id, i, target, y, diff });
            return error.ProjectionMismatch;
        }
        stats.unequal += @intFromBool(different);
        stats.max_abs = @max(stats.max_abs, diff);
        stats.max_rel = @max(stats.max_rel, diff / @max(1e-6, @abs(target)));
        dot += y * target;
        norm += target * target;
        actual_norm += y * y;
        error_sq += diff * diff;
    }
    // Zero tensors must match exactly. For nonzero captured tensors enforce
    // the contract against both same-precision and native Q8_0 references.
    if (norm == 0) {
        if (stats.unequal != 0) return error.TensorMismatch;
    } else {
        if (actual_norm == 0) return error.TensorMismatch;
        stats.rel_l2 = @sqrt(error_sq / norm);
        stats.cosine = dot / @sqrt(norm * actual_norm);
        if (stats.rel_l2 > 0.02 or stats.cosine < 0.999) return error.TensorMismatch;
    }
    return stats;
}

fn checkReply(c: Step, seq: u32, retained: u32, r: Reply) !void {
    const status = c.trial.status() orelse return error.UnexpectedPublication;
    const h = r.hap;
    if (h.version != 1 or h.sequence != seq) return error.StaleReply;
    if (h.status != status) return error.DeviceStatus;
    if (h.arch != 75 or h.power_rc != 0 or h.dcvs_rc != 0 or h.hvx_power_rc != 0 or h.hmx_v2_rc != 0 or h.hmx_v1_rc != -1 or
        h.attr_rc != 0 or h.vtcm_rc != 0 or h.rctx == 0 or h.vtcm_size != 8 << 20 or
        h.lock_rc != 0 or h.lock2_rc != -1 or h.lock3_rc != -1 or h.unlock_rc != 0) return error.InvalidLifecycle;
    const reused = retained != 0 and c.trial != .fresh;
    if (r.reused != @intFromBool(reused) or (reused and h.rctx != retained)) return error.InvalidReuse;
    const down: i32 = if (c.trial == .cached) -1 else 0;
    if (h.release_rc != down or r.hmx_down_rc != down or r.hvx_down_rc != down or r.destroy_rc != down) return error.InvalidTeardown;
    if (h.mismatches != 0 or r.setup_us > watchdog_s * 1_000_000) return error.InvalidReport;
    if (status != 0) {
        if (h.sample_bits != 0 or r.checked != 0 or r.staged_bytes != 0 or r.staging_us != absent or r.locked_us != absent) return error.DirtyRejection;
        return;
    }
    if (r.checked != c.s.m * c.s.n or r.staged_bytes != c.s.staged() or r.staging_us > r.locked_us or
        @as(u64, r.setup_us) + r.locked_us > watchdog_s * 1_000_000 or
        (seq == 1 and (r.setup_us == 0 or r.staging_us == 0 or r.staging_us == r.locked_us))) return error.InvalidReport;
    if (h.sample_bits == 0) return error.MissingDeviceKernelId;
    if (h.sample_bits != hmf1) return error.WrongDeviceKernelId;
}

// Poison the complete mapping, including 128 bytes on each side and any
// page-rounding slack. An unwritten live half starts as NaN, not a valid zero.
const Page = struct {
    bytes: []u8,
    offset: usize = guard,
    len: usize,
    source: ?[]const u8 = null,

    fn live(p: Page) []u8 {
        return p.bytes[p.offset..][0..p.len];
    }
    fn prepare(p: Page, advertised: usize) probe.RemoteArg {
        @memset(p.bytes[0..p.offset], 0x3c);
        if (p.source) |src| @memcpy(p.live(), src) else @memset(p.live(), 0xff);
        @memset(p.bytes[p.offset + p.len ..], 0xc3);
        return .{ .buf = .{ .pv = p.live().ptr, .nLen = advertised } };
    }
    fn check(p: Page) !void {
        if (!std.mem.allEqual(u8, p.bytes[0..p.offset], 0x3c) or !std.mem.allEqual(u8, p.bytes[p.offset + p.len ..], 0xc3)) return error.GuardChanged;
        if (p.source) |src| if (!std.mem.eql(u8, p.live(), src)) return error.InputChanged;
    }
    fn untouched(p: Page) !void {
        if (!std.mem.allEqual(u8, p.live(), 0xff)) return error.OutputOnRejection;
    }
};

test "B2.FP16 independent packed byte and exact half goldens across K, token and channel tails" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const step = synthetic[10];
    const f = try Fixture.init(arena.allocator(), step, 14, null);
    var hash = Sha256.init(.{});
    f.hash(step, step.request(14), &hash);
    try testing.expectEqualStrings("5f794fa83dd45cba6bef9c8e47f09055233f970a57ff350ddc037e5743f71035", &hex(hash));
    try testing.expectEqualStrings("14e8d1fe3a0dbdec7f3faa4ca25336d4438f8f53fbfbdb54579727999f1b5fa3", &digest(f.expected));
    try testing.expectEqual(@as(f16, 2.28125), f.expected[0]);
    try testing.expectEqual(@as(f16, -1.25), f.expected[f.expected.len - 1]);
    try testing.expect(std.mem.allEqual(f16, f.expected[35..70], 0));
}

test "B2.FP16 pinned B2.HVX BOS layer 0 shortconv.in_proj, native f64 and rounded half goldens" {
    const model = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const f = try Fixture.init(arena.allocator(), .{ .s = capture_shape, .trial = .fresh }, 1, model);
    const loss = try compare(f.native.?, f.expected, .native, null);
    print("B2.FP16 capture Q8_0 BOS layer=0 shortconv.in_proj M=1 K=2048 N=6144 fwht=0 X_sha256={s} native_to_half_reference={any}\n", .{ &digest(f.x), loss });
}

test "B2.FP16 rejects altered guards, slack, inputs, rejected output, nonfinite and inaccurate results" {
    var bytes: [4096]u8 align(128) = undefined;
    const source = [_]u8{ 1, 3, 5, 7 };
    var p = Page{ .bytes = &bytes, .source = &source, .len = source.len };
    _ = p.prepare(source.len);
    try p.check();
    for ([_]usize{ 0, guard - 1, guard + source.len, 2 * guard + source.len - 1, bytes.len - 1 }) |i| {
        bytes[i] ^= 1;
        try testing.expectError(error.GuardChanged, p.check());
        bytes[i] ^= 1;
    }
    bytes[guard] ^= 1;
    try testing.expectError(error.InputChanged, p.check());
    p.source = null;
    _ = p.prepare(source.len - 1);
    try p.untouched();
    p.live()[source.len - 1] = 0;
    try testing.expectError(error.OutputOnRejection, p.untouched());
    const y = [_]f16{ 1, 0, -2 };
    _ = try compare(&y, &y, .exact, null);
    try testing.expectError(error.WrongOutputSize, compare(&y, y[0..2], .exact, null));
    try testing.expectError(error.ProjectionMismatch, compare(&y, &.{ 1, 0, -2.001953125 }, .exact, null));
    try testing.expectError(error.ProjectionMismatch, compare(&y, &.{ 1, 0, -2.015625 }, .half, null));
    try testing.expectError(error.TensorMismatch, compare(&[_]f64{ 1, 0 }, &.{ 0, 1 }, .native, null));
    try testing.expectError(error.TensorMismatch, compare(&[_]f64{ 0, 0 }, &.{ 0, 0.001 }, .native, null));
    for ([_]f16{ std.math.nan(f16), std.math.inf(f16), -std.math.inf(f16) }) |bad| {
        try testing.expectError(error.NonFiniteOutput, compare(&y, &.{ 1, bad, -2 }, .half, null));
    }
}

test "B2.FP16 rejects missing and foreign tags, stale, partial, mistimed or dirty replies, failed reuse and cleanup" {
    const c = Step{ .trial = .fresh };
    var r = std.mem.zeroes(Reply);
    r.hap.version = 1;
    r.hap.sequence = 9;
    r.hap.arch = 75;
    r.hap.rctx = 42;
    r.hap.vtcm_size = 8 << 20;
    r.hap.hmx_v1_rc = -1;
    r.hap.lock2_rc = -1;
    r.hap.lock3_rc = -1;
    r.hap.sample_bits = hmf1;
    r.checked = 85;
    r.staged_bytes = 256 + 2 * 65 * 2048;
    try checkReply(c, 9, 0, r);
    try testing.expectError(error.StaleReply, checkReply(c, 10, 0, r));
    try testing.expectError(error.DeviceStatus, checkReply(.{ .trial = .inf_x }, 9, 0, r));
    try testing.expectError(error.UnexpectedPublication, checkReply(.{ .trial = .short_y }, 9, 0, r));
    for ([_]u32{ 0, 0x31555043, 0x31585648, 0x31494d48, 0x4400 }) |tag| {
        var bad = r;
        bad.hap.sample_bits = tag;
        try testing.expectError(if (tag == 0) error.MissingDeviceKernelId else error.WrongDeviceKernelId, checkReply(c, 9, 0, bad));
    }
    inline for (.{ "arch", "rctx", "vtcm_size", "power_rc", "dcvs_rc", "hvx_power_rc", "hmx_v2_rc", "hmx_v1_rc", "attr_rc", "vtcm_rc", "lock_rc", "lock2_rc", "lock3_rc", "unlock_rc" }) |key| {
        var bad = r;
        @field(bad.hap, key) = if (@field(r.hap, key) == 0) 1 else 0;
        try testing.expectError(error.InvalidLifecycle, checkReply(c, 9, 0, bad));
    }
    inline for (.{ "checked", "staged_bytes", "staging_us", "locked_us", "setup_us" }) |key| {
        var bad = r;
        @field(bad, key) = absent;
        try testing.expectError(error.InvalidReport, checkReply(c, 9, 0, bad));
    }
    inline for (.{ "hmx_down_rc", "hvx_down_rc", "destroy_rc" }) |key| {
        var bad = r;
        @field(bad, key) = -1;
        try testing.expectError(error.InvalidTeardown, checkReply(c, 9, 0, bad));
    }
    var denied = r;
    denied.hap.status = 4;
    denied.checked = 0;
    denied.staged_bytes = 0;
    denied.staging_us = absent;
    denied.locked_us = absent;
    try testing.expectError(error.DirtyRejection, checkReply(.{ .trial = .inf_x }, 9, 0, denied));
    denied.hap.sample_bits = 0;
    try checkReply(.{ .trial = .inf_x }, 9, 0, denied);
    r.hap.release_rc = -1;
    try testing.expectError(error.InvalidTeardown, checkReply(c, 9, 0, r));
    r.hmx_down_rc = -1;
    r.hvx_down_rc = -1;
    r.destroy_rc = -1;
    r.reused = 1;
    try checkReply(.{}, 9, 42, r);
    try testing.expectError(error.InvalidReuse, checkReply(.{}, 9, 43, r));
    try testing.expectError(error.InvalidReuse, checkReply(.{}, 9, 0, r));
    try testing.expectError(error.InvalidReuse, checkReply(c, 9, 42, r));
}

const Session = struct {
    api: probe.Api,
    alloc: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    free: *const fn (*anyopaque) callconv(.c) void,
    handle: u64 = 0,
    retained: u32 = 0,
    sequence: u32 = 0,
    inputs: Sha256 = Sha256.init(.{}),
    products: Sha256 = Sha256.init(.{}),
    captured_y: [64]u8 = undefined,

    fn invoke(self: *Session, c: Step, f: Fixture) !void {
        self.sequence += 1;
        const seq = self.sequence;
        const req = c.request(seq);
        const lens = c.advertised();
        const sizes = c.s.lengths();
        const sources = [_]?[]const u8{ std.mem.sliceAsBytes(f.w), std.mem.sliceAsBytes(f.x), null, null };
        // Follow hmx_gemm's copied control argument. Map both outputs: copied
        // output arguments could overwrite poison even on dispatcher rc=1.
        var control: [2 * guard + @sizeOf(Request)]u8 align(128) = undefined;
        var pages: [5]Page = undefined;
        var args: [5]probe.RemoteArg = undefined;
        pages[0] = .{ .bytes = &control, .len = sizes[0], .source = std.mem.asBytes(&req) };
        args[0] = pages[0].prepare(lens[0]);
        var mapped: usize = 0;
        _ = std.c.alarm(watchdog_s);
        defer {
            _ = std.c.alarm(watchdog_s);
            for (pages[1..][0..mapped]) |p| self.free(p.bytes.ptr);
            _ = std.c.alarm(0);
        }
        for (pages[1..], args[1..], sizes[1..], lens[1..], sources, 1..) |*p, *arg, len, advertised, src, i| {
            const start: usize = if (c.trial == .skew_w and i == 1) guard + 4 else guard;
            const bytes = std.mem.alignForward(usize, start + len + guard, 4096);
            const ptr = self.alloc(25, 1, bytes) orelse return error.DmaAllocationFailed;
            p.* = .{ .bytes = @as([*]u8, @ptrCast(ptr))[0..bytes], .offset = start, .len = len, .source = src };
            mapped += 1;
            if (@intFromPtr(ptr) % guard != 0) return error.DmaAlignment;
            arg.* = p.prepare(advertised);
        }
        if (c.trial == .alias_wx) args[2].buf.pv = args[1].buf.pv;
        const begin = std.Io.Clock.awake.now(testing.io);
        const rc = self.api.remote_handle64_invoke(self.handle, method, &args);
        const ns = begin.durationTo(std.Io.Clock.awake.now(testing.io)).nanoseconds;
        _ = std.c.alarm(0);
        const reused_pack = f.native != null and seq != 1;
        print("B2.FP16 seq={d} requested=HMX_FP16 method=0x{x:0>8} mode=0x{x:0>8} M={d} K={d} N={d} fwht=0 case={s} rc={d} rpc_ns={d} w_convert_ns={d} w_pack_ns={d} pack_reused={} lengths={any} wire_in={d} wire_out={d}\n", .{
            seq, method, req.mode, req.n, req.k, req.m, @tagName(c.trial), rc, ns, if (reused_pack) 0 else f.convert_ns, if (reused_pack) 0 else f.pack_ns,
            reused_pack, lens, lens[0] + lens[1] + lens[2], lens[3] + lens[4],
        });
        // Synchronous return is the fence. Check all host mappings on every
        // path, before consuming Y, freeing memory or issuing another request.
        for (pages) |p| try p.check();
        if (ns <= 0) return error.InvalidClock;
        if (f.native == null) f.hash(c, req, &self.inputs);
        const status = c.trial.status() orelse {
            if (rc != 1) return error.ExpectedRequestRejection;
            try pages[3].untouched();
            try pages[4].untouched();
            self.retained = 0;
            print("B2.FP16 seq={d} dispatcher=denied reply=untouched Y=untouched guards=ok inputs=unchanged\n", .{seq});
            return;
        };
        if (rc != 0) return error.InvokeFailed;
        const r: *const Reply = @ptrCast(@alignCast(pages[3].live().ptr));
        print("B2.FP16 seq={d} expected_status={d} execution_tag=0x{x:0>8} reply={any}\n", .{ seq, status, r.hap.sample_bits, r.* });
        try checkReply(c, seq, self.retained, r.*);
        self.retained = if (c.trial == .cached) r.hap.rctx else 0;
        if (status != 0) {
            // Overflow is detected after finish_fp16 has stored the live
            // result. Discard that failed output. Pre-issue denials must not write.
            if (c.trial != .overflow_y) try pages[4].untouched();
            print("B2.FP16 seq={d} computation=denied Y={s} guards=ok inputs=unchanged\n", .{ seq, if (c.trial == .overflow_y) "discarded" else "untouched" });
            return;
        }
        const y: []const f16 = @alignCast(std.mem.bytesAsSlice(f16, pages[4].live()));
        const stats = try compare(f.expected, y, if (f.native != null) .half else .exact, seq);
        const hash = digest(y);
        if (f.native) |native| {
            const drift = try compare(native, y, .native, seq);
            if (seq == 1) self.captured_y = hash else try testing.expectEqualStrings(&self.captured_y, &hash);
            print("B2.FP16 seq={d} capture=shortconv.in_proj native_f64={any}\n", .{ seq, drift });
        } else self.products.update(std.mem.sliceAsBytes(y));
        print("B2.FP16 seq={d} selected=FP16_FAST executed=HMF1 fallback=none finite={d} guards=ok inputs=unchanged Y_sha256={s} half={any} setup_us={d} staging_us={d} locked_us={d} nonstaging_locked_us={d}\n", .{
            seq, y.len, &hash, stats, r.setup_us, r.staging_us, r.locked_us, r.locked_us - r.staging_us,
        });
    }

    fn run(self: *Session, model: ?[]const u8, steps: []const Step) !void {
        _ = std.c.alarm(0);
        if (model) |path| {
            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            const first = Step{ .s = capture_shape, .trial = .fresh };
            const f = try Fixture.init(arena.allocator(), first, 1, path);
            try self.invoke(first, f);
            try self.invoke(.{ .s = capture_shape }, f);
            try self.invoke(.{ .s = capture_shape }, f);
        }
        for (steps) |c| {
            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            const f = try Fixture.init(arena.allocator(), c, self.sequence + 1, null);
            try self.invoke(c, f);
        }
    }

    fn exercise(self: *Session, model: ?[]const u8, steps: []const Step) !void {
        _ = std.c.alarm(watchdog_s);
        const rc = self.api.remote_handle64_open(probe.uri, &self.handle);
        print("B2.FP16 cDSP open_rc={d} first_seq={d}\n", .{ rc, self.sequence + 1 });
        if (rc != 0) return error.OpenFailed;
        self.retained = 0;
        const result = self.run(model, steps);
        _ = std.c.alarm(watchdog_s);
        const close_rc = self.api.remote_handle64_close(self.handle);
        print("B2.FP16 close_rc={d}\n", .{close_rc});
        if (close_rc != 0) return error.CloseFailed;
        try result;
    }
};

test "B2.FP16 forced cDSP captured projection, M sweep, widths, FFN down, denials, recovery and reopen" {
    const path = testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    const model = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.MissingCapture;
    probe.installWatchdog(); // _exit(124), no retry or reuse of outstanding RPC memory
    _ = std.c.alarm(watchdog_s);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    var session = Session{
        .api = probe.Api.bind(&lib) orelse return error.MissingFastRpc,
        .alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem,
        .free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem,
    };
    if (!session.api.enableUnsigned()) return error.UnsignedSession;
    if ((session.api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
    print("B2.FP16 diagnostic only: RPC=blocking staging=HVX_X_pack+W_copy+validation DMA=none rescale=not_applicable nonstaging_locked=HMX+drain+epilogue (no separate compute timer)\n", .{});
    try session.exercise(model, &synthetic);
    try session.exercise(null, &reopen);
    print("B2.FP16 calls={d} synthetic_fixture_sha256={s} synthetic_Y_sha256={s}\n", .{ session.sequence, &hex(session.inputs), &hex(session.products) });
    // Independent integer numerators and binary16 encoding, in sequence order.
    try testing.expectEqualStrings("7aeff926eba0cc2f33feb684df4f3e734bf40abe8fe9089241f88ff369ce4223", &hex(session.inputs));
    try testing.expectEqualStrings("25ed6389f1eceb914aea9a18ae6c1d2572891c416b2bab8ed9becf41fba85cfa", &hex(session.products));
}
