//! A3.INT: zig test tools/ai/a3_int_probe.zig -lc -dynamic -O Debug (or ReleaseSafe).
//! Set DSP_LIBRARY_PATH to the trusted skeleton directory only on Ventuno.
//! Method 6, PREPACKED | W8A8_Q8: one complete 64-position x 32-channel
//! integer HMX tile, K=32. No oracle on the wire, no automatic fallback.
//! A3 requires the executing integer kernel to publish HMI1 after the drain
//! and finite readback. Only method 6 uses the previously unused sample_bits
//! word at byte 76 for this ID. Zero is missing evidence, not a path match.
const std = @import("std");
const probe = @import("hmx_probe.zig");
const testing = std.testing;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;

const method = 0x06030200;
const kernel_hmi1: u32 = 0x31494d48; // LE "HMI1"
const guard = 128;
const absent = std.math.maxInt(u32);
const watchdog_s = 8;
const Request = extern struct {
    version: u32 = 1,
    sequence: u32,
    mode: u32 = 0x80000007,
    m: u32 = 32,
    k: u32 = 32,
    n: u32 = 64,
};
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
const Packed = extern struct { codes: [8][32][4]i8, scale: [32]f32, sum: [32]i32 };
const Tile = [64][32]f32;
const lengths = [_]u32{ @sizeOf(Request), @sizeOf(Packed), @sizeOf(Tile), @sizeOf(Reply), @sizeOf(Tile) };

comptime {
    if (@sizeOf(Request) != 24 or @offsetOf(Request, "mode") != 8 or @sizeOf(Packed) != 1280 or
        @offsetOf(Packed, "scale") != 1024 or @offsetOf(Packed, "sum") != 1152 or
        @sizeOf(Reply) != 116 or @offsetOf(Reply, "hap") + @offsetOf(probe.HapReply, "sample_bits") != 76 or
        @offsetOf(Reply, "checked") != 92 or @offsetOf(Reply, "reused") != 112)
        @compileError("A3.INT method 6 ABI mismatch");
}

// The first two calls are the explicit-provider denials: neither an integer
// clear request nor a QuRT HVX lock can supply a missing HMX context.
const Control = struct { scalar: u32, req: [4]u32, reply: [6]u32, len: u32 };
const controls = [_]Control{
    .{ .scalar = 0x02010100, .req = .{ 1, 0xa300, 1, 0 }, .reply = .{ 1, 0xa300, 1, 75, 0, 0 }, .len = 20 },
    .{ .scalar = 0x03010100, .req = .{ 1, 0xa301, 1, 0 }, .reply = .{ 1, 0xa301, 7, 75, 0, 0 }, .len = 24 },
};

const Trial = enum {
    fresh, cached, bad_sum, nan_x, inf_scale, bad_version, no_pack, zero_k, short_w, short_y,

    // null: reject the envelope with rc=1 before publishing any output.
    fn status(t: Trial) ?u32 {
        return switch (t) {
            .fresh, .cached => 0,
            .bad_sum => 3,
            .nan_x, .inf_scale => 4,
            .bad_version, .no_pack, .zero_k, .short_w, .short_y => null,
        };
    }
};

// Alternate both operands in place. Force teardown after reused grants on
// bad metadata, bad X, FRESH and finally close. Reacquire after denials.
const trials = [_]Trial{
    .fresh, .fresh, .cached, .cached, .bad_sum, .cached, .nan_x, .inf_scale,
    .bad_version, .no_pack, .zero_k, .short_w, .short_y,
    .cached, .cached, .fresh, .cached, .cached,
};

fn weight(m: usize, k: usize, seed: usize) i32 {
    const r = (m + 3 * seed) % 32;
    if (r == 0) return @as(i32, @intCast(k)) - 127;
    if (r == 1) return 126 - @as(i32, @intCast(k));
    return @as(i32, @intCast((37 * k + 29 * r + 11 * r * k + 17 * k * k + 73 * seed) % 253)) - 126;
}

fn activation(n: usize, k: usize, seed: usize) i32 {
    const r = (n + 5 * seed) % 64;
    if (r == 0) return 127 - @as(i32, @intCast(k));
    if (r == 1) return @as(i32, @intCast(k)) - 127;
    if (k == r % 32) return 127;
    return @as(i32, @intCast((19 * k + 47 * r + 13 * k * r + 5 * r * r + 59 * seed) % 255)) - 127;
}

const Fixture = struct {
    req: Request,
    lens: [5]u32,
    w: Packed,
    x: Tile,
    want: Tile,

    fn init(f: *Fixture, trial: Trial, sequence: usize) void {
        f.req = .{ .sequence = @intCast(sequence) };
        f.lens = lengths;
        const seed = (sequence - 1) % 2;
        var dense: [32][32]i32 = undefined;
        for (&dense, 0..) |*row, m| {
            const dw: i32 = @intCast(1 + (m + seed) % 2);
            f.w.scale[m] = @floatFromInt(dw);
            f.w.sum[m] = 0;
            for (row, 0..) |*entry, k| {
                const code = weight(m, k, seed);
                entry.* = code * dw;
                f.w.codes[k / 4][m][k % 4] = @intCast(code);
                f.w.sum[m] += code;
            }
        }
        // Peak = 127*dx in every row. Dyadic dx/dw make quantization
        // lossless and |Y| <= 32*127*127*8 < 2^24. The signed i64 oracle
        // uses neither packed indexing nor the DSP's unsigned correction.
        for (&f.x, 0..) |*row, n| {
            const dx = ([_]i32{ 1, 2, 4 })[(n + seed) % 3];
            var x: [32]i32 = undefined;
            for (&x, 0..) |*entry, k| {
                entry.* = activation(n, k, seed) * dx;
                row[k] = @floatFromInt(entry.*);
            }
            for (&dense, 0..) |*col, m| {
                var sum: i64 = 0;
                for (&x, col) |a, b| sum += @as(i64, a) * b;
                f.want[n][m] = @floatFromInt(sum);
            }
        }
        switch (trial) {
            .fresh => f.req.mode |= 0x40000000,
            .cached => {},
            .bad_sum => f.w.sum[31] ^= 1,
            .nan_x => f.x[63][31] = @bitCast(@as(u32, 0x7fc00000)),
            .inf_scale => f.w.scale[31] = std.math.inf(f32),
            .bad_version => f.req.version = 2,
            .no_pack => f.req.mode = 7,
            .zero_k => f.req.k = 0,
            .short_w => f.lens[1] -= 1,
            .short_y => f.lens[4] -= 1,
        }
    }
};

fn digest(bytes: []const u8) [64]u8 {
    var result: [32]u8 = undefined;
    Sha256.hash(bytes, &result, .{});
    return std.fmt.bytesToHex(result, .lower);
}

test "A3.INT frozen LE requests, signed products and exact full-tile goldens" {
    // Per RPC: LE u32 scalar, all LE u32 nLen values, then advertised inputs.
    var hash = Sha256.init(.{});
    for (controls) |c| {
        const header = [_]u32{ c.scalar, 16, c.len };
        hash.update(std.mem.asBytes(&header));
        hash.update(std.mem.asBytes(&c.req));
    }
    const known = [_][4]f32{ .{ -400560, -1587968, 56408, -62048 }, .{ 83512, -36292, -30118, -45168 } };
    const goldens = [_][]const u8{
        "24739db9edf884fbd70e66f84e2c50017071498051fbd8993c0267ceffd5ce67",
        "d988830c8e7b070377a94f0ff8c47cc4b96df09c8fcc2d96295f7a87d9e45f14",
    };
    var f: Fixture = undefined;
    for (trials, 1..) |trial, seq| {
        f.init(trial, seq);
        const scalar: u32 = method;
        hash.update(std.mem.asBytes(&scalar));
        hash.update(std.mem.asBytes(&f.lens));
        hash.update(std.mem.asBytes(&f.req));
        hash.update(std.mem.asBytes(&f.w)[0..f.lens[1]]);
        hash.update(std.mem.asBytes(&f.x));
        if (trial.status() == 0) {
            const seed = (seq - 1) % 2;
            try testing.expectEqual(known[seed], [4]f32{ f.want[0][0], f.want[1][1], f.want[29][8], f.want[63][31] });
            try testing.expectEqualStrings(goldens[seed], &digest(std.mem.asBytes(&f.want)));
        }
    }
    try testing.expectEqualStrings("bd5794efc8eb0556ff44aa35be9c857c91c25ef4fc986b8ae2e468f56b37d76b", &std.fmt.bytesToHex(hash.finalResult(), .lower));
}

const Grant = struct { id: u32, bytes: u32 };

fn checkReply(trial: Trial, seq: u32, previous: ?Grant, r: *const Reply) !void {
    const h = r.hap;
    const status = trial.status() orelse return error.UnexpectedPublication;
    if (h.version != 1 or h.sequence != seq) return error.StaleReply;
    if (h.status != status) return error.DeviceStatus;
    if (h.arch != 75 or h.power_rc != 0 or h.dcvs_rc != 0 or h.hvx_power_rc != 0 or
        (if (h.hmx_v2_rc == 0) h.hmx_v1_rc != -1 else h.hmx_v1_rc != 0) or
        h.attr_rc != 0 or h.vtcm_rc != 0 or h.rctx == 0 or h.vtcm_size < 1 << 20 or h.vtcm_size > 8 << 20 or
        h.lock_rc != 0 or h.lock2_rc != -1 or h.lock3_rc != -1 or h.unlock_rc != 0)
        return error.InvalidLifecycle;
    const reuse = trial != .fresh and previous != null;
    if (r.reused != @intFromBool(reuse) or (reuse and (h.rctx != previous.?.id or h.vtcm_size != previous.?.bytes)))
        return error.InvalidReuse;
    const down: i32 = if (trial == .cached) -1 else 0;
    if (h.release_rc != down or r.hmx_down_rc != down or r.hvx_down_rc != down or r.destroy_rc != down)
        return error.InvalidTeardown;
    if (h.mismatches != 0 or (r.setup_us != absent and r.setup_us > watchdog_s * 1_000_000)) return error.InvalidReport;
    if (status != 0) {
        if (h.sample_bits != 0 or r.checked != 0 or r.staged_bytes != 0 or r.staging_us != absent or r.locked_us != absent)
            return error.DirtyRejection;
        return;
    }
    // 512 B of conversion descriptors + 2048 B CM + 256 B dx + 1280 B W.
    if (r.checked != 2048 or r.staged_bytes != 4096 or r.staging_us > r.locked_us or
        (r.setup_us == absent) != (r.locked_us == absent) or (r.staging_us == absent) != (r.locked_us == absent) or
        (r.locked_us != absent and @as(u64, r.setup_us) + r.locked_us > watchdog_s * 1_000_000))
        return error.InvalidReport;
    if (h.sample_bits == 0) return error.MissingDeviceKernelId;
    if (h.sample_bits != kernel_hmi1) return error.WrongDeviceKernelId;
}

fn checkValues(want: *const Tile, got: *const Tile, sequence: ?u32) !void {
    for (want, got, 0..) |*expected, *actual, n| {
        for (expected, actual, 0..) |a, b, m| {
            if (!std.math.isFinite(a) or !std.math.isFinite(b)) return error.NonFiniteOutput;
            if (@as(u32, @bitCast(a)) != @as(u32, @bitCast(b))) {
                if (sequence) |seq| print("A3.INT seq={d} Y[{d},{d}] expected={d} got={d}\n", .{ seq, n, m, a, b });
                return error.IntegerTileMismatch;
            }
        }
    }
}

test "A3.INT malformed, stale, CPU, HVX, missing ID and incomplete lifecycle replies fail closed" {
    var r = std.mem.zeroes(Reply);
    r.hap.version = 1;
    r.hap.sequence = 9;
    r.hap.arch = 75;
    r.hap.hmx_v1_rc = -1;
    r.hap.lock2_rc = -1;
    r.hap.lock3_rc = -1;
    r.hap.rctx = 42;
    r.hap.vtcm_size = 1 << 20;
    r.hap.sample_bits = kernel_hmi1;
    r.checked = 2048;
    r.staged_bytes = 4096;
    try checkReply(.fresh, 9, null, &r);
    try testing.expectError(error.StaleReply, checkReply(.fresh, 10, null, &r));
    try testing.expectError(error.UnexpectedPublication, checkReply(.short_w, 9, null, &r));
    try testing.expectError(error.DeviceStatus, checkReply(.bad_sum, 9, null, &r));
    var denied = r;
    denied.hap.status = 3;
    try testing.expectError(error.DirtyRejection, checkReply(.bad_sum, 9, null, &denied));
    denied.hap.sample_bits = 0;
    denied.checked = 0;
    denied.staged_bytes = 0;
    denied.locked_us = absent;
    denied.staging_us = absent;
    try checkReply(.bad_sum, 9, null, &denied);
    denied.hap.sample_bits = kernel_hmi1;
    try testing.expectError(error.DirtyRejection, checkReply(.bad_sum, 9, null, &denied));
    for ([_]u32{ 0, 0x31555043, 0x31585648, 0x31464d48 }) |id| {
        var bad = r;
        bad.hap.sample_bits = id;
        try testing.expectError(if (id == 0) error.MissingDeviceKernelId else error.WrongDeviceKernelId, checkReply(.fresh, 9, null, &bad));
    }
    inline for (.{ "power_rc", "dcvs_rc", "hvx_power_rc", "hmx_v2_rc", "attr_rc", "vtcm_rc", "lock_rc", "unlock_rc" }) |field| {
        var bad = r;
        @field(bad.hap, field) = 1;
        try testing.expectError(error.InvalidLifecycle, checkReply(.fresh, 9, null, &bad));
    }
    inline for (.{ "arch", "rctx", "vtcm_size", "lock2_rc", "lock3_rc" }) |field| {
        var bad = r;
        @field(bad.hap, field) = 0;
        try testing.expectError(error.InvalidLifecycle, checkReply(.fresh, 9, null, &bad));
    }
    inline for (.{ "hmx_down_rc", "hvx_down_rc", "destroy_rc" }) |field| {
        var bad = r;
        @field(bad, field) = -1;
        try testing.expectError(error.InvalidTeardown, checkReply(.fresh, 9, null, &bad));
    }
    inline for (.{ "checked", "staged_bytes", "locked_us", "staging_us", "setup_us" }) |field| {
        var bad = r;
        @field(bad, field) = absent;
        try testing.expectError(error.InvalidReport, checkReply(.fresh, 9, null, &bad));
    }
    r.hap.release_rc = -1;
    try testing.expectError(error.InvalidTeardown, checkReply(.fresh, 9, null, &r));
    r.hmx_down_rc = -1;
    r.hvx_down_rc = -1;
    r.destroy_rc = -1;
    r.reused = 1;
    const grant: Grant = .{ .id = 42, .bytes = 1 << 20 };
    try checkReply(.cached, 9, grant, &r);
    try testing.expectError(error.InvalidReuse, checkReply(.cached, 9, null, &r));
    r.hap.rctx += 1;
    try testing.expectError(error.InvalidReuse, checkReply(.cached, 9, grant, &r));
}

// rpcmem holds both guards, but nLen advertises only the live payload. Check
// the complete trailing page slack too, including on rejected requests.
const Page = []align(128) u8;
fn prepare(page: Page, len: usize, initial: ?[]const u8) probe.RemoteArg {
    @memset(page[0..guard], 0x3c);
    const bytes = page[guard..][0..len];
    if (initial) |data| @memcpy(bytes, data) else @memset(bytes, 0xff);
    @memset(page[guard + len ..], 0xc3);
    return .{ .buf = .{ .pv = bytes.ptr, .nLen = len } };
}

fn checkPage(page: Page, len: usize, initial: ?[]const u8) !void {
    if (!std.mem.allEqual(u8, page[0..guard], 0x3c) or !std.mem.allEqual(u8, page[guard + len ..], 0xc3))
        return error.GuardChanged;
    if (initial) |data| if (!std.mem.eql(u8, page[guard..][0..len], data)) return error.InputChanged;
}

fn untouched(page: Page, len: usize) !void {
    if (!std.mem.allEqual(u8, page[guard..][0..len], 0xff)) return error.OutputOnRejection;
}

test "A3.INT catches stale or corrupted live values, nonfinite output, input, guards and slack" {
    var a: Fixture = undefined;
    var b: Fixture = undefined;
    a.init(.fresh, 1);
    b.init(.fresh, 2);
    try testing.expectError(error.IntegerTileMismatch, checkValues(&a.want, &b.want, null));
    b.want = a.want;
    b.want[63][31] += 1;
    try testing.expectError(error.IntegerTileMismatch, checkValues(&a.want, &b.want, null));
    b.want[63][31] = std.math.nan(f32);
    try testing.expectError(error.NonFiniteOutput, checkValues(&a.want, &b.want, null));
    var page: [4096]u8 align(128) = undefined;
    const data = std.mem.asBytes(&a.w);
    _ = prepare(&page, data.len, data);
    for ([_]usize{ 0, 127, 128 + data.len, 255 + data.len, 4095 }) |i| {
        page[i] ^= 1;
        try testing.expectError(error.GuardChanged, checkPage(&page, data.len, data));
        page[i] ^= 1;
    }
    page[128] ^= 1;
    try testing.expectError(error.InputChanged, checkPage(&page, data.len, data));
    _ = prepare(&page, data.len, null);
    page[128 + data.len - 1] = 0;
    try testing.expectError(error.OutputOnRejection, untouched(&page, data.len));
}

// Match hmx_probe's copied control RPCs. These change reply size between
// methods; keep them separate from the fixed method-6 rpcmem mappings.
fn noProvider(api: probe.Api, handle: u64) !void {
    var req: [16 + 2 * guard]u8 align(128) = undefined;
    var reply: [24 + 2 * guard]u8 align(128) = undefined;
    for (controls) |c| {
        const input = std.mem.asBytes(&c.req);
        var args = [_]probe.RemoteArg{ prepare(&req, 16, input), prepare(&reply, c.len, null) };
        const rc = api.remote_handle64_invoke(handle, c.scalar, &args);
        const words: *const [6]u32 = @ptrCast(reply[guard..].ptr);
        print("A3.INT no-provider sc=0x{x} rc={d} reply={any}\n", .{ c.scalar, rc, words[0 .. c.len / 4] });
        try checkPage(&req, 16, input);
        try checkPage(&reply, c.len, null);
        if (rc != 0 or !std.mem.eql(u8, reply[guard..][0..c.len], std.mem.asBytes(&c.reply)[0..c.len]))
            return error.NoProviderControlFailed;
    }
}

fn exercise(api: probe.Api, handle: u64, mapped: [4]Page) !void {
    try noProvider(api, handle);
    // Use a copied request as in hmx_gemm, but map *both* outputs:
    // a copied-out FastRPC reply can overwrite poison even on rc=1.
    var request_buf: [lengths[0] + 2 * guard]u8 align(128) = undefined;
    const w, const x, const reply, const y = mapped;
    const pages = [_]Page{ &request_buf, w, x, reply, y };

    var retained: ?Grant = null;
    var missing: usize = 0;
    var f: Fixture = undefined;
    for (trials, 1..) |trial, seq| {
        f.init(trial, seq);
        const inputs = [_]?[]const u8{ std.mem.asBytes(&f.req), std.mem.asBytes(&f.w), std.mem.asBytes(&f.x), null, null };
        var args: [5]probe.RemoteArg = undefined;
        for (&args, pages, lengths, f.lens, inputs) |*arg, page, len, advertised, data| {
            arg.* = prepare(page, len, data);
            arg.buf.nLen = advertised;
        }
        const rc = api.remote_handle64_invoke(handle, method, &args);
        print("A3.INT seq={d} case={s} mode=0x{x} rc={d}", .{ seq, @tagName(trial), f.req.mode, rc });
        // No access or reuse until synchronous return. The oracle is private.
        for (pages, lengths, inputs) |page, len, data| try checkPage(page, len, data);
        const status = trial.status() orelse {
            print(" expected=1\n", .{});
            if (rc != 1) return error.ExpectedRequestRejection;
            try untouched(reply, lengths[3]);
            try untouched(y, lengths[4]);
            retained = null;
            continue;
        };
        if (rc != 0) {
            print(" expected=0\n", .{});
            return error.InvokeFailed;
        }
        const r: *const Reply = @ptrCast(reply[guard..].ptr);
        const h = r.hap;
        print(" status={d} arch={d} sample_bits=0x{x:0>8} power/dcvs/hvx/v2/v1={d}/{d}/{d}/{d}/{d} attr/vtcm={d}/{d} rctx={d} bytes={d} reused={d} lock/2/3/unlock={d}/{d}/{d}/{d} release/down_hmx/down_hvx/destroy={d}/{d}/{d}/{d} checked={d} mismatches={d} staged={d} setup/stage/locked_us={d}/{d}/{d}\n", .{
            h.status, h.arch, h.sample_bits, h.power_rc, h.dcvs_rc, h.hvx_power_rc, h.hmx_v2_rc, h.hmx_v1_rc,
            h.attr_rc, h.vtcm_rc, h.rctx, h.vtcm_size, r.reused, h.lock_rc, h.lock2_rc, h.lock3_rc, h.unlock_rc,
            h.release_rc, r.hmx_down_rc, r.hvx_down_rc, r.destroy_rc, r.checked, h.mismatches, r.staged_bytes, r.setup_us, r.staging_us, r.locked_us,
        });
        // Keep collecting lifecycle and numerical evidence from the legacy
        // skeleton, but never let even one absent device ID pass the gate.
        checkReply(trial, f.req.sequence, retained, r) catch |err| switch (err) {
            error.MissingDeviceKernelId => missing += 1,
            else => return err,
        };
        if (status == 0) {
            const got: *const Tile = @ptrCast(y[guard..].ptr);
            try checkValues(&f.want, got, f.req.sequence);
            print("A3.INT seq={d} exact=2048 first={d} last={d} Y_sha256={s}\n", .{ seq, got[0][0], got[63][31], &digest(std.mem.asBytes(got)) });
        } else try untouched(y, lengths[4]);
        retained = if (trial == .cached) .{ .id = h.rctx, .bytes = h.vtcm_size } else null;
    }
    if (missing != 0) {
        print("A3.INT method=6 missing_device_kernel_ids={d} required=HMI1/0x{x} offset=76; execution path unverified\n", .{ missing, kernel_hmi1 });
        return error.MissingDeviceKernelId;
    }
}

test "A3.INT no-provider denials then forced cDSP integer tile, guarded fresh/reused lifecycle and rejection recovery" {
    const path = testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    probe.installWatchdog(); // _exit(124) without reusing in-flight mappings
    _ = std.c.alarm(watchdog_s);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    const api = probe.Api.bind(&lib) orelse return error.MissingFastRpc;
    const alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem;
    const free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem;
    if (!api.enableUnsigned()) return error.UnsignedSession;
    if ((api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
    var pages: [4]Page = undefined;
    var allocated: usize = 0;
    defer for (pages[0..allocated]) |page| free(page.ptr);
    for (&pages, lengths[1..]) |*page, len| {
        const size = std.mem.alignForward(usize, len + 2 * guard, 4096);
        const ptr = alloc(25, 1, size) orelse return error.DmaAllocationFailed;
        if (@intFromPtr(ptr) % guard != 0) {
            free(ptr);
            return error.DmaAlignment;
        }
        page.* = @as([*]align(128) u8, @ptrCast(@alignCast(ptr)))[0..size];
        allocated += 1;
    }
    var handle: u64 = 0;
    const open_rc = api.remote_handle64_open(probe.uri, &handle);
    print("A3.INT cDSP method=0x{x} open_rc={d}\n", .{ method, open_rc });
    if (open_rc != 0) return error.OpenFailed;
    const result = exercise(api, handle, pages);
    const close_rc = api.remote_handle64_close(handle);
    print("A3.INT close_rc={d}\n", .{close_rc});
    if (close_rc != 0) return error.CloseFailed;
    try result;
}
