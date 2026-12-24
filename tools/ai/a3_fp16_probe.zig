//! A3.FP16 (A2.VTCM): zig test tools/ai/a3_fp16_probe.zig -lc -dynamic --test-filter A3.FP16
//! DSP_LIBRARY_PATH opts in to a trusted no-provider libhome_hmx_probe.so.
//! Method 6 only: [request, packed half W[M,K], f32 X[N,K]] -> [reply,
//! half Y[N,M]]. The scalar oracle never crosses the wire. HVX may pack and
//! unpack, never substitute for the HMX product. Require the device's HMF1
//! only after actual FP16 issue, drain and finite readback. No other method's
//! sample_bits (notably method 4's numeric sample) has this interpretation.
const std = @import("std");
const testing = std.testing;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const probe = @import("hmx_probe.zig");

const method = 0x06030200;
const hmf1 = 0x31464d48; // little endian "HMF1"
const guard = 128;
const poison = 0xa5;
const absent = std.math.maxInt(u32);
const Request = extern struct { version: u32, sequence: u32, mode: u32, m: u32, k: u32, n: u32 };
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
    if (@sizeOf(Request) != 24 or @offsetOf(Request, "mode") != 8 or @sizeOf(Reply) != 116 or
        @offsetOf(Reply, "hap") + @offsetOf(probe.HapReply, "sample_bits") != 76 or
        @offsetOf(Reply, "checked") != 92 or @offsetOf(Reply, "reused") != 112)
        @compileError("A3.FP16 method 6 wire ABI mismatch");
}

const Case = struct {
    fresh: bool = false,
    tail: bool = false,
    deny: enum { none, version, mode, zero, oversize, short_w, short_x, short_y, short_reply, pad_m, pad_k, inf_w, nan_x, overflow_x } = .none,

    const Shape = struct { m: u32, k: u32, n: u32 };
    fn shape(c: Case) Shape {
        return if (c.tail) .{ .m = 29, .k = 31, .n = 27 } else .{ .m = 32, .k = 32, .n = 32 };
    }

    fn request(c: Case, seq: u32) Request {
        const s = c.shape();
        return .{
            .version = if (c.deny == .version) 2 else 1,
            .sequence = seq,
            // PREPACKED | FP16_FAST, optionally FRESH. Mode 4 is method 5 only.
            .mode = if (c.deny == .mode) 0x80000004 else if (c.fresh) 0xc0000005 else 0x80000005,
            .m = s.m,
            .k = if (c.deny == .zero) 0 else s.k,
            .n = if (c.deny == .oversize) 0xffffffff else s.n,
        };
    }

    fn lengths(c: Case) [5]u32 {
        const s = c.shape();
        var lens = [5]u32{ @sizeOf(Request), 2048, 4 * s.n * s.k, @sizeOf(Reply), 2 * s.n * s.m };
        if (c.deny == .short_w) lens[1] -= 1;
        if (c.deny == .short_x) lens[2] -= 1;
        if (c.deny == .short_reply) lens[3] -= 1;
        if (c.deny == .short_y) lens[4] -= 1;
        return lens;
    }

    // null: rejected by the dispatcher (invoke rc=1, no reply or Y writes).
    fn status(c: Case) ?u32 {
        return switch (c.deny) {
            .none => 0,
            .pad_m, .pad_k => 3,
            .inf_w, .nan_x, .overflow_x => 4,
            else => null,
        };
    }
};

const cases = [_]Case{
    .{ .fresh = true }, .{ .fresh = true, .tail = true },
    .{}, .{ .tail = true }, .{}, .{ .deny = .nan_x }, // reused grant, then error teardown
    .{ .tail = true }, .{ .deny = .inf_w }, .{ .deny = .overflow_x },
    .{ .tail = true, .deny = .pad_m }, .{ .tail = true, .deny = .pad_k },
    .{}, .{ .deny = .short_w }, .{}, // malformed request must end the session
    .{ .deny = .version }, .{ .deny = .mode }, .{ .deny = .zero }, .{ .deny = .oversize },
    .{ .deny = .short_x }, .{ .deny = .short_y }, .{ .deny = .short_reply },
    .{ .tail = true }, .{ .fresh = true }, .{}, .{ .tail = true }, // FRESH flushes a retained vote
};
const reopen = [_]Case{ .{ .fresh = true, .tail = true }, .{}, .{ .tail = true } };

const Fixture = struct {
    req: Request,
    w: [1024]f16,
    x: [1024]f32,
    expected: [1024]f16,

    fn init(f: *Fixture, c: Case, seq: u32) void {
        const s = c.shape();
        f.req = c.request(seq);
        var dense: [32][32]f16 = @splat(@splat(0));
        for (0..s.m) |m| {
            for (0..s.k) |k| {
                const code = (13 * m + 7 * k + 3 * m * k + 11 * seq) % 103 % 17;
                dense[m][k] = (@as(f16, @floatFromInt(code)) - 8) / 4;
            }
        }
        for (0..s.n) |n| {
            for (0..s.k) |k| {
                const code = (17 * n + 19 * k + 2 * n * k + 5 * seq) % 97 % 15;
                const x = (@as(f32, @floatFromInt(code)) - 7) / 8;
                // Nonzero wire values require conversion; perturb by < half an ulp.
                f.x[n * s.k + k] = if (x == 0) 0 else x + std.math.copysign(@as(f32, 0x1p-16), x);
            }
        }
        // Independent dense scalar product before packing. In units of 1/32,
        // even the sum of magnitudes is <= 32*7*8=1792: no output rounding.
        if (c.deny == .none) {
            for (0..s.n) |n| {
                for (dense[0..s.m], 0..) |*row, m| {
                    var sum: f64 = 0;
                    for (row[0..s.k], 0..) |w, k| {
                        const x: f16 = @floatCast(f.x[n * s.k + k]);
                        sum += @as(f64, x) * @as(f64, w);
                    }
                    f.expected[n * s.m + m] = @floatCast(sum);
                }
            }
        }
        // One 128-byte vector per K pair, including positive-zero padding.
        for (0..16) |p| {
            for (&dense, 0..) |*row, m| f.w[p * 64 + 2 * m ..][0..2].* = row[2 * p ..][0..2].*;
        }
        switch (c.deny) {
            .pad_m => f.w[2 * s.m] = 1,
            .pad_k => f.w[15 * 64 + 1] = -1,
            .inf_w => f.w[0] = -std.math.inf(f16),
            .nan_x => f.x[s.n * s.k - 1] = @bitCast(@as(u32, 0x7fc00000)),
            .overflow_x => f.x[0] = 65520, // finite f32, first half overflow midpoint
            else => {},
        }
    }

    fn inputs(f: *const Fixture, c: Case) [3][]const u8 {
        const s = c.shape();
        return .{ std.mem.asBytes(&f.req), std.mem.asBytes(&f.w), std.mem.sliceAsBytes(f.x[0 .. s.n * s.k]) };
    }

    fn checkOutput(f: *const Fixture, got: []const f16) !void {
        for (got, 0..) |actual, i| {
            const want = f.expected[i];
            if (!std.math.isFinite(actual)) return error.NonfiniteOutput;
            if (@as(u16, @bitCast(actual)) != @as(u16, @bitCast(want))) return error.ProductMismatch;
        }
    }
};

fn checkReply(c: Case, seq: u32, retained: u32, r: Reply) !void {
    const h = r.hap;
    if (h.version != 1 or h.sequence != seq or h.arch != 75 or h.status != c.status()) return error.UnexpectedReply;
    const reuse = retained != 0 and !c.fresh;
    const down: i32 = if (c.fresh or h.status != 0) 0 else -1;
    // Pin Ventuno's successful v2 power + clock vote, one primary lock on
    // the invoking thread, and the 8 MiB CRM grant (no lock2/3 retries).
    if (h.power_rc != 0 or h.dcvs_rc != 0 or h.hvx_power_rc != 0 or h.hmx_v2_rc != 0 or h.hmx_v1_rc != -1 or
        h.attr_rc != 0 or h.vtcm_rc != 0 or h.rctx == 0 or h.vtcm_size != 8 << 20 or
        h.lock_rc != 0 or h.lock2_rc != -1 or h.lock3_rc != -1 or h.unlock_rc != 0 or
        h.release_rc != down or r.hmx_down_rc != down or r.hvx_down_rc != down or r.destroy_rc != down or
        r.reused != @intFromBool(reuse) or (reuse and h.rctx != retained)) return error.ResourceLifecycle;
    if (h.mismatches != 0 or r.setup_us == absent) return error.InvalidReport;
    if (h.status != 0) {
        if (h.sample_bits != 0 or r.checked != 0 or r.staged_bytes != 0 or
            r.staging_us != absent or r.locked_us != absent) return error.DirtyRejection;
        return;
    }
    const s = c.shape();
    if (r.checked != s.n * s.m or r.staged_bytes != 256 + 2 * 2048 or
        r.locked_us == absent or r.staging_us > r.locked_us) return error.IncompleteTile;
    if (h.sample_bits == 0) return error.MissingDeviceKernelId;
    if (h.sample_bits != hmf1) return error.WrongDeviceKernelId;
}

// Ordinary FastRPC request as in the method-6 client. Use separate rpcmem
// mappings for W/X/Y and the reply: copied output arguments can be overwritten
// by the transport even on rc=1. Verify all host-visible guards and slack.
const Pages = [5][]u8;
const page_sizes = [_]usize{ 2 * guard + @sizeOf(Request), 4096, 8192, 4096, 4096 };

fn arg(page: []u8, len: usize) probe.RemoteArg {
    return .{ .buf = .{ .pv = page[guard..].ptr, .nLen = len } };
}

fn prepare(pages: Pages, f: *const Fixture, c: Case) [5]probe.RemoteArg {
    var args: [5]probe.RemoteArg = undefined;
    for (pages, c.lengths(), &args) |page, len, *a| {
        @memset(page, poison);
        a.* = arg(page, len);
    }
    for (pages[0..3], f.inputs(c)) |page, src| @memcpy(page[guard..][0..src.len], src);
    return args;
}

fn checkGuard(page: []const u8, live: usize) !void {
    if (!std.mem.allEqual(u8, page[0..guard], poison) or
        !std.mem.allEqual(u8, page[guard + live ..], poison)) return error.GuardMismatch;
}

fn checkMemory(pages: Pages, f: *const Fixture, c: Case) !void {
    for (pages[0..3], f.inputs(c)) |page, src| {
        try checkGuard(page, src.len);
        if (!std.mem.eql(u8, page[guard..][0..src.len], src)) return error.InputChanged;
    }
    try checkGuard(pages[3], if (c.status() == null) 0 else @sizeOf(Reply));
    const bytes = if (c.deny == .none) c.lengths()[4] else 0;
    try checkGuard(pages[4], bytes);
    if (bytes != 0) try f.checkOutput(@alignCast(std.mem.bytesAsSlice(f16, pages[4][guard..][0..bytes])));
}

test "A3.FP16 frozen requests, advertised lengths, packed inputs and independent exact half products" {
    var input = Sha256.init(.{});
    var output = Sha256.init(.{});
    var f: Fixture = undefined;
    for (cases ++ reopen, 1..) |c, seq| {
        f.init(c, @intCast(seq));
        const lens = c.lengths();
        const request, const w, const x = f.inputs(c);
        input.update(request);
        input.update(std.mem.asBytes(&lens));
        input.update(w);
        input.update(x);
        if (c.deny != .none) continue;
        const s = c.shape();
        if (seq == 1) {
            try testing.expectEqualSlices(f16, &.{ -10.25, 2.15625 }, f.expected[0..2]);
            try testing.expectEqual(@as(f16, -2.90625), f.expected[1023]);
        }
        if (seq == 2) try testing.expectEqual(@as(f16, -1.75), f.expected[27 * 29 - 1]);
        output.update(std.mem.sliceAsBytes(f.expected[0 .. s.n * s.m]));
    }
    // Goldens computed separately with integer numerators and IEEE binary16 serialization.
    try testing.expectEqualStrings("0b833cc747ede64a8cb32ac3a0f1bb33f40759271903e577878bf74a3c1c3cf0", &std.fmt.bytesToHex(input.finalResult(), .lower));
    try testing.expectEqualStrings("5c6951a7a14fe993aad7932bb251f86affad977472b8a046dc5c01c1374d1ed5", &std.fmt.bytesToHex(output.finalResult(), .lower));
}

test "A3.FP16 detects one-bit products, nonfinite results, input changes, both guards and writes on rejection" {
    var pages: Pages = undefined;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    for (&pages, page_sizes) |*page, len| page.* = try arena.allocator().alignedAlloc(u8, .fromByteUnits(128), len);
    var f: Fixture = undefined;
    const c = Case{ .tail = true };
    f.init(c, 2);
    _ = prepare(pages, &f, c);
    const lens = c.lengths();
    const y = pages[4][guard..][0..lens[4]];
    @memcpy(y, std.mem.asBytes(&f.expected)[0..y.len]);
    try checkMemory(pages, &f, c);
    for (pages, lens) |page, len| {
        for ([_]usize{ 0, guard - 1, guard + len, guard + len + guard - 1, page.len - 1 }) |i| {
            page[i] ^= 1;
            try testing.expectError(error.GuardMismatch, checkMemory(pages, &f, c));
            page[i] ^= 1;
        }
    }
    for (pages[0..3]) |page| {
        page[guard] ^= 1;
        try testing.expectError(error.InputChanged, checkMemory(pages, &f, c));
        page[guard] ^= 1;
    }
    y[y.len - 2] ^= 1;
    try testing.expectError(error.ProductMismatch, checkMemory(pages, &f, c));
    std.mem.writeInt(u16, y[0..2], 0x7e00, .little);
    try testing.expectError(error.NonfiniteOutput, checkMemory(pages, &f, c));
    for ([_]Case{ .{ .deny = .nan_x }, .{ .deny = .short_y } }) |deny| {
        f.init(deny, 8);
        _ = prepare(pages, &f, deny);
        try checkMemory(pages, &f, deny);
        pages[4][guard] ^= 1;
        try testing.expectError(error.GuardMismatch, checkMemory(pages, &f, deny));
    }
}

test "A3.FP16 fails closed on missing, foreign, stale or partial evidence and invalid teardown" {
    const c = Case{ .fresh = true };
    var r = std.mem.zeroes(Reply);
    r.hap.version = 1;
    r.hap.sequence = 9;
    r.hap.arch = 75;
    r.hap.hmx_v1_rc = -1;
    r.hap.lock2_rc = -1;
    r.hap.lock3_rc = -1;
    r.hap.rctx = 42;
    r.hap.vtcm_size = 8 << 20;
    r.checked = 1024;
    r.staged_bytes = 4352;
    try testing.expectError(error.MissingDeviceKernelId, checkReply(c, 9, 0, r));
    for ([_]u32{ 0x31585648, 0x31494d48, 0x4400 }) |other| { // HVX1, HMI1, numeric sample
        r.hap.sample_bits = other;
        try testing.expectError(error.WrongDeviceKernelId, checkReply(c, 9, 0, r));
    }
    r.hap.sample_bits = hmf1;
    try checkReply(c, 9, 0, r);
    try testing.expectError(error.UnexpectedReply, checkReply(c, 10, 0, r));
    try testing.expectError(error.UnexpectedReply, checkReply(.{ .deny = .inf_w }, 9, 0, r));
    inline for (.{ "rctx", "vtcm_size", "power_rc", "hmx_v2_rc", "attr_rc", "lock_rc", "unlock_rc", "release_rc" }) |name| {
        var bad = r;
        @field(bad.hap, name) = if (@field(r.hap, name) == 0) 1 else 0;
        try testing.expectError(error.ResourceLifecycle, checkReply(c, 9, 0, bad));
    }
    var denied = r;
    denied.hap.status = 4;
    denied.checked = 0;
    denied.staged_bytes = 0;
    denied.staging_us = absent;
    denied.locked_us = absent;
    try testing.expectError(error.DirtyRejection, checkReply(.{ .deny = .inf_w }, 9, 0, denied));
    denied.hap.sample_bits = 0;
    try checkReply(.{ .deny = .inf_w }, 9, 0, denied);
    r.checked -= 1;
    try testing.expectError(error.IncompleteTile, checkReply(c, 9, 0, r));
    r.checked += 1;
    r.hap.release_rc = -1;
    r.hmx_down_rc = -1;
    r.hvx_down_rc = -1;
    r.destroy_rc = -1;
    r.reused = 1;
    try checkReply(.{}, 9, 42, r);
    try testing.expectError(error.ResourceLifecycle, checkReply(.{}, 9, 43, r));
    try testing.expectError(error.ResourceLifecycle, checkReply(c, 9, 42, r));
    r.destroy_rc = 0;
    try testing.expectError(error.ResourceLifecycle, checkReply(.{}, 9, 42, r));
}

const Session = struct {
    api: probe.Api,
    handle: u64 = 0,
    missing: usize = 0,

    // Exercise the no-provider path before ever requesting CRM. HVX alone
    // must not authorize HMX. Neither legacy clear may return ISSUED.
    fn noProvider(self: Session, pages: Pages) !void {
        for ([_]u32{ 0x02010100, 0x03010100 }, 0..) |sc, i| {
            const req = [_]u32{ 1, @intCast(0x100 + i), 2, 0 };
            const len = 20 + i * 4;
            @memset(pages[0], poison);
            @memset(pages[3], poison);
            @memcpy(pages[0][guard..][0..16], std.mem.asBytes(&req));
            var args = [_]probe.RemoteArg{ arg(pages[0], 16), arg(pages[3], len) };
            const rc = self.api.remote_handle64_invoke(self.handle, sc, &args);
            const words: []const u32 = @alignCast(std.mem.bytesAsSlice(u32, pages[3][guard..][0..len]));
            print("A3.FP16 no-provider method=0x{x:0>8} rc={d} words={any}\n", .{ sc, rc, words });
            try checkGuard(pages[0], 16);
            try checkGuard(pages[3], len);
            const expected = [_]u32{ 1, req[1], if (i == 0) 1 else 7, 75, 0, 0 };
            if (rc != 0 or !std.mem.eql(u8, pages[0][guard..][0..16], std.mem.asBytes(&req)) or
                !std.mem.eql(u32, words, expected[0 .. 5 + i])) return error.NoProviderControl;
        }
    }

    fn run(self: *Session, pages: Pages, steps: []const Case, first: u32) !void {
        try self.noProvider(pages);
        var retained: u32 = 0;
        var f: Fixture = undefined;
        for (steps, first..) |c, index| {
            const seq: u32 = @intCast(index);
            f.init(c, seq);
            var args = prepare(pages, &f, c);
            const lens = c.lengths();
            const rc = self.api.remote_handle64_invoke(self.handle, method, &args);
            const want_rc: c_int = @intFromBool(c.status() == null);
            print("A3.FP16 seq={d} requested=HMX_FP16 method=0x{x:0>8} mode=0x{x:0>8} MKN={d}x{d}x{d} lengths={any} deny={s} rc={d} expected_rc={d}\n", .{
                seq, method, f.req.mode, f.req.m, f.req.k, f.req.n, lens, @tagName(c.deny), rc, want_rc,
            });
            if (rc != want_rc) return error.UnexpectedInvokeResult;
            if (rc != 0) {
                try checkMemory(pages, &f, c);
                retained = 0;
                print("A3.FP16 dispatcher rejected; inputs, guards, reply and Y unchanged\n", .{});
                continue;
            }
            const reply: *const Reply = @ptrCast(@alignCast(pages[3][guard..].ptr));
            print("A3.FP16 expected_status={d} sample_bits=0x{x:0>8} expected_tag=0x{x:0>8} reply={any}\n", .{
                c.status().?, reply.hap.sample_bits, if (c.deny == .none) @as(u32, hmf1) else 0, reply.*,
            });
            try checkMemory(pages, &f, c);
            checkReply(c, seq, retained, reply.*) catch |err| switch (err) {
                // Sticky failure: finish the lifecycle/denial sweep and check
                // close, but never infer execution from a correct product.
                error.MissingDeviceKernelId => self.missing += 1,
                else => return err,
            };
            if (c.deny == .none) {
                const y = pages[4][guard..][0..lens[4]];
                var digest: [32]u8 = undefined;
                Sha256.hash(y, &digest, .{});
                print("A3.FP16 exact_finite={d} Y_sha256={s} guards=ok inputs=unchanged\n", .{ reply.checked, std.fmt.bytesToHex(digest, .lower) });
            } else print("A3.FP16 clean denial; inputs, guards and Y unchanged\n", .{});
            retained = if (c.fresh or c.deny != .none) 0 else reply.hap.rctx;
        }
    }

    fn exercise(self: *Session, pages: Pages, steps: []const Case, first: u32) !void {
        const open_rc = self.api.remote_handle64_open(probe.uri, &self.handle);
        print("A3.FP16 open_rc={d} first_seq={d}\n", .{ open_rc, first });
        if (open_rc != 0) return error.OpenFailed;
        const result = self.run(pages, steps, first);
        const close_rc = self.api.remote_handle64_close(self.handle);
        print("A3.FP16 close_rc={d}\n", .{close_rc});
        if (close_rc != 0) return error.CloseFailed;
        try result;
    }
};

test "A3.FP16 forced cDSP method 6: no provider, fresh, reuse, denial, release and reopen" {
    const path = testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    probe.installWatchdog(); // _exit(124) without reuse or retry of live RPC memory
    _ = std.c.alarm(8);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    var session = Session{ .api = probe.Api.bind(&lib) orelse return error.MissingFastRpc };
    const alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem;
    const free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem;
    if (!session.api.enableUnsigned()) return error.UnsignedSession;
    if ((session.api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
    var request: [page_sizes[0]]u8 align(128) = undefined;
    var pages: Pages = undefined;
    pages[0] = &request;
    var count: usize = 0;
    defer for (pages[1..][0..count]) |page| free(page.ptr);
    for (pages[1..], page_sizes[1..]) |*page, len| {
        const ptr = alloc(25, 1, len) orelse return error.DmaAllocationFailed;
        page.* = @as([*]u8, @ptrCast(ptr))[0..len];
        count += 1;
        if (@intFromPtr(ptr) % 128 != 0) return error.DmaAlignment;
    }
    try session.exercise(pages, &cases, 1);
    try session.exercise(pages, &reopen, cases.len + 1);
    print("A3.FP16 missing_device_kernel_ids={d}\n", .{session.missing});
    if (session.missing != 0) return error.MissingDeviceKernelId;
}
