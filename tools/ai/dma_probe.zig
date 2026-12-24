//! A2.DMA: DSP_LIBRARY_PATH=/absolute/trusted/dir zig test tools/ai/dma_probe.zig -lc -dynamic
//! Method 8: [request, source] -> [reply, destination], disjoint rpcmem buffers.
//! Byte offsets and strides are 128-aligned; stride > width; rows and width > 0.
//! Each data nLen <= 4096 must contain the entire rectangle plus >=128 bytes
//! before and after it (checked without wrapping). Minimum: 128 + 1 + 128.
//! Reject invalid geometry before acquisition: rc=0, status=24, no data change.
const std = @import("std");
const probe = @import("hmx_probe.zig");
const testing = std.testing;
const print = std.debug.print;

const method: u32 = 0x08020200;
const abi_version: u32 = 1;
const status_ok: u32 = 0;
const status_invalid: u32 = 24;
const kernel_dma: u32 = 0x31414d44; // DMA1, set only by the executing cDSP DMA path
const Page = [4096]u8;

const Request = extern struct {
    version: u32 = abi_version,
    sequence: u32 = 0,
    width: u32 = 193,
    rows: u32 = 5,
    src_offset: u32 = 128,
    dst_offset: u32 = 256,
    src_stride: u32 = 384,
    dst_stride: u32 = 512,
};

// One DMA to guarded VTCM and one back per row. Count only completed
// transfers after their device fences. Echo = FNV-1a32 over live VTCM bytes
// in row order after the inbound fences. Publish only after checking VTCM
// guards and releasing the grant. Invalid replies zero everything after status.
const Reply = extern struct {
    version: u32,
    sequence: u32,
    status: u32,
    arch: u32,
    kernel: u32,
    vtcm_bytes: u32,
    bytes_in: u32,
    bytes_out: u32,
    fences_in: u32,
    fences_out: u32,
    echo: u32,
    guard_mismatches: u32,
    release_rc: i32,
};

comptime {
    if (@sizeOf(Request) != 32 or @offsetOf(Request, "dst_stride") != 28 or
        @sizeOf(Reply) != 52 or @offsetOf(Reply, "release_rc") != 48)
        @compileError("DMA probe ABI mismatch");
}

const minimum = Request{ .width = 1, .rows = 1, .dst_offset = 128, .src_stride = 128, .dst_stride = 128 };
const Case = struct {
    req: Request = .{},
    src_len: u32 = 1985,
    dst_len: u32 = 2625,
    echo: ?u32 = null, // independent golden echo, null means rejection

    fn request(self: Case, sequence: usize) Request {
        var req = self.req;
        req.sequence = @intCast(sequence);
        return req;
    }
};

// Same mappings, different data on calls 1 and 2. Repeat a legal request
// after the denials to catch a poisoned session or a late write.
const cases = [_]Case{
    .{ .echo = 0x939f60a6 },
    .{ .echo = 0x64b57a6b },
    .{ .req = minimum, .src_len = 257, .dst_len = 257, .echo = 0x610b5af3 },
    .{ .req = .{ .width = 0 } },
    .{ .req = .{ .rows = 0 } },
    .{ .req = .{ .src_stride = 383 } },
    .{ .req = .{ .dst_stride = 128 } },
    .{ .req = .{ .dst_offset = 255 } },
    .{ .req = .{ .src_offset = 0 } },
    .{ .req = .{ .src_stride = 0x80000000 } }, // (rows - 1) * stride wraps u32
    .{ .req = minimum, .src_len = 256, .dst_len = 257 },
    .{ .req = minimum, .src_len = 257, .dst_len = 256 },
    .{ .req = minimum, .src_len = 257, .dst_len = 257, .echo = 0x210c8933 },
};

const Oracle = struct {
    src: Page,
    dst: Page,

    fn seed(self: *Oracle, sequence: usize) void {
        for (0..4096) |i| {
            self.src[i] = @intCast((73 * i + 47 * (i / 17) + 31 * sequence) % 251);
            self.dst[i] = @intCast(252 + (i + sequence) % 4);
        }
    }

    fn apply(self: *Oracle, case: Case) void {
        if (case.echo == null) return;
        if (case.req.width == 1) {
            self.dst[128] = self.src[128];
            return;
        }
        // Hand-placed spans, independent of the wire stride calculation.
        const from = [_]usize{ 128, 512, 896, 1280, 1664 };
        const to = [_]usize{ 256, 768, 1280, 1792, 2304 };
        for (from, to) |s, d| @memcpy(self.dst[d..][0..193], self.src[s..][0..193]);
    }

    fn check(self: *const Oracle, src: *const Page, dst: *const Page) !void {
        // Include inter-row gaps, both edge guards and unadvertised page slack.
        if (!std.mem.eql(u8, &self.src, src)) return error.SourceChanged;
        if (!std.mem.eql(u8, &self.dst, dst)) return error.ReadbackMismatch;
    }
};

fn checkReply(req: Request, echo: ?u32, reply: Reply) !void {
    if (reply.version != abi_version or reply.sequence != req.sequence) return error.InvalidReply;
    const expected = echo orelse {
        if (reply.status != status_invalid or !std.mem.allEqual(u8, std.mem.asBytes(&reply)[12..], 0))
            return error.ExpectedCleanRejection;
        return;
    };
    if (reply.status != status_ok) return error.DeviceStatus;
    if (reply.arch != 75 or reply.kernel != kernel_dma) return error.WrongPath;
    if (reply.vtcm_bytes < req.width + 256 or reply.vtcm_bytes > 8 << 20 or
        reply.guard_mismatches != 0 or reply.release_rc != 0) return error.BadGrant;
    const live = req.width * req.rows;
    if (reply.bytes_in != live or reply.bytes_out != live or
        reply.fences_in != req.rows or reply.fences_out != req.rows) return error.IncompleteDma;
    if (reply.echo != expected) return error.StaleEcho;
}

test "DMA ABI and seeded input SHA-256" {
    // Per call: LE request, two LE u32 lengths, both full initial data pages.
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var oracle: Oracle = undefined;
    for (cases, 1..) |case, sequence| {
        const req = case.request(sequence);
        const lengths = [_]u32{ case.src_len, case.dst_len };
        oracle.seed(sequence);
        hash.update(std.mem.asBytes(&req));
        hash.update(std.mem.asBytes(&lengths));
        hash.update(&oracle.src);
        hash.update(&oracle.dst);
    }
    try testing.expectEqualStrings("31bc4d64fd4021a55dd3f301cb0bb729aae4c0ef5168799d4bbcfb5e0cbd2085", &std.fmt.bytesToHex(hash.finalResult(), .lower));
}

test "DMA oracle rejects wrong live bytes, overwritten guards, fallback and premature completion" {
    var want: Oracle = undefined;
    want.seed(1);
    want.apply(cases[0]);
    var got = want;
    for ([_]usize{ 255, 256, 449, 768 + 92, 2497 }) |i| {
        got.dst[i] ^= 1;
        try testing.expectError(error.ReadbackMismatch, want.check(&got.src, &got.dst));
        got.dst[i] ^= 1;
    }
    got.src[128] ^= 1;
    try testing.expectError(error.SourceChanged, want.check(&got.src, &got.dst));

    const req = cases[0].request(1);
    var reply = Reply{
        .version = 1, .sequence = 1, .status = 0, .arch = 75, .kernel = kernel_dma,
        .vtcm_bytes = 1 << 20, .bytes_in = 965, .bytes_out = 965,
        .fences_in = 5, .fences_out = 5, .echo = 0x939f60a6, .guard_mismatches = 0, .release_rc = 0,
    };
    try checkReply(req, cases[0].echo, reply);
    try testing.expectError(error.StaleEcho, checkReply(req, cases[1].echo, reply));
    reply.fences_out -= 1;
    try testing.expectError(error.IncompleteDma, checkReply(req, cases[0].echo, reply));
    reply.kernel = 0;
    try testing.expectError(error.WrongPath, checkReply(req, cases[0].echo, reply));
}

fn arg(page: *Page, len: usize) probe.RemoteArg {
    return .{ .buf = .{ .pv = page, .nLen = len } };
}

fn roundTrips(api: probe.Api, handle: u64, pages: [4]*Page) !void {
    const input, const src, const output, const dst = pages;
    // Known method 7, zero-byte denial. Prove the trusted service and handle
    // work before interpreting its unknown-method default rc=1 on method 8.
    const control = [_]u32{ 1, 0x71, 0, 0 };
    @memcpy(input[0..16], std.mem.asBytes(&control));
    @memset(output, 0xa5);
    var ping = [_]probe.RemoteArg{ arg(input, 16), arg(output, 144) };
    const ping_rc = api.remote_handle64_invoke(handle, 0x07010100, &ping);
    if (ping_rc != 0) return error.ControlInvokeFailed;
    const words: *const [36]u32 = @ptrCast(@alignCast(output));
    if (words[0] != 1 or words[1] != 0x71 or words[35] != 20) return error.ControlReplyFailed;
    print("A2.DMA control method=7 rc=0 sequence=113 status=20\n", .{});

    var oracle: Oracle = undefined;
    for (cases, 1..) |case, sequence| {
        const req = case.request(sequence);
        oracle.seed(sequence);
        @memcpy(src, &oracle.src);
        @memcpy(dst, &oracle.dst);
        oracle.apply(case);
        @memcpy(input[0..@sizeOf(Request)], std.mem.asBytes(&req));
        @memset(output, 0xa5);
        var args = [_]probe.RemoteArg{
            arg(input, @sizeOf(Request)), arg(src, case.src_len),
            arg(output, @sizeOf(Reply)),  arg(dst, case.dst_len),
        };
        // No host access or reuse until synchronous return. Check before any
        // subsequent call can hide a missing fence or replace stale output.
        const rc = api.remote_handle64_invoke(handle, method, &args);
        if (rc != 0) {
            print("A2.DMA method=0x{x:0>8} seq={d} width={d} rows={d} rc={d} expected=0\n", .{ method, sequence, req.width, req.rows, rc });
            if (sequence == 1 and rc == 1) return error.DmaMethodUnsupportedOrRejected;
            return error.InvokeFailed;
        }
        const reply: *const Reply = @ptrCast(@alignCast(output));
        try oracle.check(src, dst);
        if (!std.mem.eql(u8, input[0..@sizeOf(Request)], std.mem.asBytes(&req)) or
            !std.mem.allEqual(u8, output[@sizeOf(Reply)..], 0xa5)) return error.ControlBufferChanged;
        print("A2.DMA seq={d} status={d} kernel=0x{x} vtcm={d} bytes={d}/{d} fences={d}/{d} echo=0x{x} guard_bad={d} release_rc={d}\n", .{
            sequence, reply.status, reply.kernel, reply.vtcm_bytes, reply.bytes_in, reply.bytes_out,
            reply.fences_in, reply.fences_out, reply.echo, reply.guard_mismatches, reply.release_rc,
        });
        try checkReply(req, case.echo, reply.*);
    }
}

test "A2.DMA guarded synchronous cDSP round trips, cache mutation, minimum and denials" {
    const path = std.testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    probe.installWatchdog(); // _exit(124) on timeout; never recycle outstanding mappings
    _ = std.c.alarm(5);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    const api = probe.Api.bind(&lib) orelse return error.MissingFastRpc;
    const alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem;
    const free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem;
    if (!api.enableUnsigned()) return error.UnsignedSession;
    if ((api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;

    var pages: [4]*Page = undefined;
    var allocated: usize = 0;
    defer for (pages[0..allocated]) |page| free(page);
    for (&pages) |*page| {
        page.* = @ptrCast(alloc(25, 1, 4096) orelse return error.DmaAllocationFailed);
        allocated += 1;
        if (@intFromPtr(page.*) % 128 != 0) return error.DmaAlignment;
    }
    var handle: u64 = 0;
    if (api.remote_handle64_open(probe.uri, &handle) != 0) return error.OpenFailed;
    const result = roundTrips(api, handle, pages);
    const close_rc = api.remote_handle64_close(handle);
    try result;
    try testing.expectEqual(@as(c_int, 0), close_rc);
}
