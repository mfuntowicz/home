//! B2.HVX (B1 + A2.DMA), from the repository root:
//! zig test -lc -dynamic --test-filter B2.HVX --dep w8 --dep ops -Mroot=tools/ai/b2_hvx_probe.zig -Mw8=src/engine/hmx_prefill.zig -Mops=src/engine/ops.zig
//! HOME_LFM3_BACKBONE selects the pinned Q8_0 capture; required on hardware.
//! DSP_LIBRARY_PATH selects the trusted libhome_hmx_probe.so directory.
//!
//! Method 9: [request, W, X] -> [reply, trace]. M tokens, N output channels,
//! K inner; unlike method 6 the names follow B1. Force synchronous HVX128,
//! no HMX/CPU fallback. K=2048: N=16/512/2048/6144/7680; K=7680: N=2048.
//! Bound this diagnostic to 1..512 tokens and <=2^24 live MACs per call.
//! All mappings disjoint, 128-aligned, LE. W and X include 128-byte guards
//! on both ends. W payload = method-6 Q8 prepack. X = dense f32[M,K].
//! No oracle crosses the wire. Trace planes below must come from the actual
//! kernel; compare every byte, including f32 bits, padding and all guards.
const std = @import("std");
const testing = std.testing;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const b1 = @import("quant_oracle.zig");
const probe = @import("hmx_probe.zig");
const w8 = @import("w8");
const ops = @import("ops");

const method = 0x09030200;
const kernel_hvx = 0x31585648; // HVX1, set only after execution and cleanup
const invalid = 26; // rc=0, no acquisition, zero fields after status, untouched trace
const guard = 128;
const poison = 0xa5;
const Block = extern struct { d: f16, codes: [32]i8 };
const Request = extern struct {
    version: u32 = 1,
    sequence: u32,
    mode: u32 = 0x80000007, // PREPACKED | W8A8_Q8
    m: u32,
    k: u32,
    n: u32,
    group: u32 = 2048,
    fwht: u32 = 0,
};

// One DMA + completion fence per full W slab (including group metadata),
// into guarded VTCM. Count 32-channel K4 vectors actually multiplied. Stage
// times are disjoint DSP intervals; sub-microsecond intervals may round down.
const Reply = extern struct {
    version: u32,
    sequence: u32,
    status: u32,
    arch: u32,
    selected: u32, // 1 = forced HVX
    kernel: u32,
    vtcm_bytes: u32,
    dma_bytes: u32,
    dma_fences: u32,
    hvx_vectors: u32,
    partials: u32,
    checked: u32,
    guard_bad: u32,
    lock_rc: i32,
    unlock_rc: i32,
    release_rc: i32,
    x_pack_us: u32,
    dma_us: u32,
    compute_us: u32,
    rescale_us: u32,
};

comptime {
    if (@sizeOf(Block) != 34 or @offsetOf(Block, "codes") != 2 or
        @sizeOf(Request) != 32 or @offsetOf(Request, "fwht") != 28 or
        @sizeOf(Reply) != 80 or @offsetOf(Reply, "kernel") != 20 or
        @offsetOf(Reply, "lock_rc") != 52 or @offsetOf(Reply, "rescale_us") != 76)
        @compileError("B2.HVX wire ABI mismatch");
}

const Shape = struct {
    m: usize = 1,
    k: usize = 2048,
    n: usize = 16,

    fn groups(s: Shape) usize {
        return (s.k + 2047) / 2048;
    }

    fn slabs(s: Shape) usize {
        return (s.n + 31) / 32;
    }

    fn slabBytes(s: Shape) usize {
        return 32 * s.k + 256 * s.groups();
    }

    // Dense planes, each followed by alignment padding and a 128-byte guard;
    // one additional leading guard. No stores into unused lanes of N=16.
    fn planes(s: Shape) [6]usize {
        const g = s.groups();
        return .{ s.m * s.k, 4 * s.m * g, 4 * g * s.n, 4 * s.m * g * s.n, 4 * s.m * g * s.n, 4 * s.m * s.n };
    }

    fn lengths(s: Shape) [3]usize {
        var trace: usize = guard;
        for (s.planes()) |len| trace += std.mem.alignForward(usize, len, 128) + guard;
        return .{ 2 * guard + s.slabs() * s.slabBytes(), 2 * guard + 4 * s.m * s.k, trace };
    }
};

const Case = struct {
    shape: Shape = .{},
    deny: enum { none, shape, zero, overflow, fwht, group, short_w, short_x, short_trace } = .none,

    fn request(c: Case, seq: u32) Request {
        return .{
            .sequence = seq,
            .m = switch (c.deny) {
                .zero => 0,
                .overflow => 0x80000001,
                else => @intCast(c.shape.m),
            },
            .k = @intCast(c.shape.k),
            .n = @intCast(c.shape.n),
            .group = if (c.deny == .group) 128 else 2048,
            .fwht = @intFromBool(c.deny == .fwht),
        };
    }

    fn advertised(c: Case) [3]u32 {
        var lengths = c.shape.lengths();
        if (c.deny == .short_w) lengths[0] -= 1;
        if (c.deny == .short_x) lengths[1] -= 1;
        if (c.deny == .short_trace) lengths[2] -= 1;
        return .{ @intCast(lengths[0]), @intCast(lengths[1]), @intCast(lengths[2]) };
    }
};

const cases = [_]Case{
    .{ .shape = .{ .n = 6144 } }, // captured first projection, BOS, layer 0
    .{ .shape = .{ .m = 4, .n = 2048 } },
    .{ .shape = .{ .m = 5, .n = 512 } },
    .{ .shape = .{ .n = 7680 } },
    .{ .shape = .{ .n = 2048, .k = 7680 } }, // FFN down, 2048+2048+2048+1536
    .{}, // attention gate: full M sweep, including a partial 32-channel slab
    .{ .shape = .{ .m = 4 } },
    .{ .shape = .{ .m = 5 } },
    .{ .shape = .{ .m = 32 } },
    .{ .shape = .{ .m = 128 } },
    .{ .shape = .{ .m = 512 } },
    // Coherent buffers for unsupported shapes: length checks alone cannot pass.
    .{ .shape = .{ .n = 17 }, .deny = .shape },
    .{ .shape = .{ .k = 1024 }, .deny = .shape },
    .{ .shape = .{ .m = 513 }, .deny = .shape },
    .{ .shape = .{ .m = 5, .n = 2048 }, .deny = .shape },
    .{ .deny = .zero },
    .{ .deny = .overflow },
    .{ .deny = .fwht },
    .{ .deny = .group },
    .{ .deny = .short_w },
    .{ .deny = .short_x },
    .{ .deny = .short_trace },
    .{}, // fresh X after all denials on the same handle
};

fn expectDigest(hash: Sha256, expected: []const u8) !void {
    var h = hash;
    try testing.expectEqualStrings(expected, &std.fmt.bytesToHex(h.finalResult(), .lower));
}

const Input = struct {
    blocks: []Block,
    x: []f32,

    fn init(a: std.mem.Allocator, s: Shape) !Input {
        return .{ .blocks = try a.alloc(Block, s.n * s.k / 32), .x = try a.alloc(f32, s.m * s.k) };
    }

    // LFM3-Omni-2B-Q8_0.gguf, d508b88f08a5b4286f2d2805a6a8d69a0ff44c72,
    // SHA-256 59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4.
    // Reproduce the input to CausalBatch.runLayer's first batch.project from
    // the three pinned spans only. No weights or user prompts in the fixture.
    fn capture(self: Input, path: []const u8) !void {
        const file = try std.Io.Dir.cwd().openFile(testing.io, path, .{ .mode = .read_only, .follow_symlinks = false });
        defer file.close(testing.io);
        if ((try file.stat(testing.io)).size != 1_846_240_768) return error.WrongBackbone;
        var embedding: [64 * 34]u8 = undefined;
        var norm: [2048]f32 = undefined;
        var h = Sha256.init(.{});
        const spans = [_][]u8{ &embedding, std.mem.asBytes(&norm), std.mem.sliceAsBytes(self.blocks) };
        // token_embd.weight[BOS=124894], blk.0.attn_norm.weight, blk.0.shortconv.in_proj.weight
        for (spans, [_]u64{ 8_258_048 + 124894 * 2176, 286_786_048, 337_011_200 }) |span, offset| {
            if (try file.readPositionalAll(testing.io, span, offset) != span.len) return error.Truncated;
            h.update(span);
        }
        try expectDigest(h, "ff3ba0ed71935ea23e9f5072904c8daec3ec55203ef8c0c17abb718d31495dec");
        try b1.dequantize(.{ .format = .q8_0, .bytes = &embedding, .rows = 1, .k = 2048, .stride_bytes = embedding.len }, self.x, 2048);
        try ops.rmsNorm(self.x, self.x, 2048, &norm);
        h.update(std.mem.sliceAsBytes(self.x));
        try expectDigest(h, "61b944a00e7988bfd9b1d76ba2c80eca59ea11e31a2292090866bce4e0a7affc");
    }

    fn seed(self: Input, s: Shape, seq: usize) void {
        const scales = [_]f16{ 0x1p-10, 0x1p-8, 0x1p-7, 0x1p-11 };
        const ratios = [_]f16{ 1, -0.5, 0.5, -1, 0.25, -0.75, 0 };
        for (0..s.n) |c| {
            for (0..s.k / 32) |b| {
                const g = b / 64;
                const block = &self.blocks[c * (s.k / 32) + b];
                const scale = scales[(c + 3 * g) % 4];
                block.d = if (c == 0) scale else if (c == 1) -scale else if (c == 2 or (c == 3 and g == 1)) 0 else scale * ratios[b % ratios.len];
                const base = 53 * c + 67 * b + 5 * (c / 17) + g * 19;
                for (&block.codes, 0..) |*code, j| code.* = if (c < 2) -128 else @bitCast(@as(u8, @truncate(base + (13 + 3 * b) * j)));
            }
        }
        const units = [_]f32{ 0x1p-4, 0x1p-5, 0x1p-6, 0x1p-2 };
        for (self.x, 0..) |*v, i| {
            const r = i / s.k;
            const g = i % s.k / 2048;
            const j = i % s.k % 2048;
            const q: i32 = if (r == 1) (if (j == 2047) 252 else 254) else if (r == 2) 0 else switch (j) {
                0 => 254,
                1 => -254,
                2 => 3,
                3 => -5,
                else => @as(i32, @intCast((37 * j + 19 * (j / 29) + 53 * r + 91 * g) % 507)) - 253,
            };
            v.* = @as(f32, @floatFromInt(q)) * units[(r + g + seq) % 4];
        }
    }
};

const Trace = struct {
    bytes: []u8,
    codes: []u8, // [M,K] unsigned A8, encoded zero = 128
    dx: []f32, // [M,G]
    bias: []i32, // [G,N] 128 * sum(w)
    raw: []i32, // [M,G,N] sum(u*w)
    corrected: []i32, // [M,G,N] raw - bias
    y: []f32, // [M,N] sum in group order

    fn init(a: std.mem.Allocator, s: Shape) !Trace {
        const bytes = try a.alignedAlloc(u8, .fromByteUnits(128), s.lengths()[2]);
        @memset(bytes, poison);
        var planes: [6][]u8 = undefined;
        var start: usize = guard;
        for (&planes, s.planes()) |*plane, n| {
            plane.* = bytes[start..][0..n];
            start += std.mem.alignForward(usize, n, 128) + guard;
        }
        return .{
            .bytes = bytes,
            .codes = planes[0],
            .dx = @alignCast(std.mem.bytesAsSlice(f32, planes[1])),
            .bias = @alignCast(std.mem.bytesAsSlice(i32, planes[2])),
            .raw = @alignCast(std.mem.bytesAsSlice(i32, planes[3])),
            .corrected = @alignCast(std.mem.bytesAsSlice(i32, planes[4])),
            .y = @alignCast(std.mem.bytesAsSlice(f32, planes[5])),
        };
    }

    // Independent scalar Q8 conversion from original GGUF, never from packed
    // bytes. Compare the real engine packer, including every absent lane. The
    // B1 peak/127 activation oracle and method 6 reciprocal give identical
    // codes for these dyadic inputs and the independently hashed BOS capture.
    fn oracle(t: Trace, s: Shape, in: Input, weights: []const u8) !void {
        @setFloatMode(.strict);
        const ng = s.groups();
        for (0..s.m) |r| {
            for (0..ng) |g| {
                const start = r * s.k + g * 2048;
                const end = @min(start + 2048, (r + 1) * s.k);
                t.dx[r * ng + g] = try b1.quantizeActivations(in.x[start..end], null, t.codes[start..end]);
            }
        }
        @memset(t.y, 0);
        for (0..s.slabs() * 32) |c| {
            const slab = weights[c / 32 * s.slabBytes() ..][0..s.slabBytes()];
            const lane = 4 * (c % 32);
            for (0..ng) |g| {
                const first = 2048 * g;
                const live = @min(s.k - first, 2048);
                var codes: [2048]i8 = @splat(0);
                var peak: f32 = 0;
                var sum: i32 = 0;
                if (c < s.n) {
                    const blocks = in.blocks[(c * s.k + first) / 32 ..][0 .. live / 32];
                    for (blocks) |*b| peak = @max(peak, @abs(@as(f32, b.d)));
                    if (peak != 0) for (blocks, 0..) |*b, i| {
                        const mul: i32 = @intFromFloat(@floor(127 * @as(f32, b.d) / peak + 0.5));
                        for (b.codes, 0..) |q, j| {
                            // Half ties up/down in alternating K4 words.
                            const product = mul * q;
                            const up = @mod(product, 128) >= (if (j & 4 == 0) @as(i32, 64) else 65);
                            const code = @divFloor(product, 128) + @as(i32, @intFromBool(up));
                            codes[32 * i + j] = @intCast(code);
                            sum += code;
                        }
                    };
                }
                const dw = peak * 128 / 127;
                const meta = slab[32 * s.k + 256 * g + lane ..];
                if (std.mem.readInt(u32, meta[0..4], .little) != @as(u32, @bitCast(dw)) or
                    std.mem.readInt(i32, meta[128..132], .little) != sum) return error.WeightMetadataMismatch;
                for (0..live / 4) |word| {
                    const off = (first / 4 + word) * 128 + lane;
                    if (!std.mem.eql(u8, slab[off..][0..4], std.mem.sliceAsBytes(codes[4 * word ..][0..4]))) return error.WeightPackMismatch;
                }
                if (c >= s.n) continue;
                t.bias[g * s.n + c] = 128 * sum;
                for (0..s.m) |r| {
                    const rg = r * ng + g;
                    const i = rg * s.n + c;
                    const u = t.codes[r * s.k + first ..][0..live];
                    const partial = try b1.correctedDot(u, 128, codes[0..live]);
                    t.corrected[i] = @intCast(partial);
                    t.raw[i] = @intCast(partial + 128 * sum);
                    t.y[r * s.n + c] += @as(f32, @floatFromInt(partial)) * (t.dx[rg] * dw);
                }
            }
        }
        for (t.y) |value| if (!std.math.isFinite(value)) return error.NonFinite;
    }

    fn check(t: Trace, got: []const u8) !void {
        if (!std.mem.eql(u8, t.bytes, got)) return error.TraceOrGuardMismatch;
    }
};

const Fixture = struct {
    weights: []u8,
    x: []u8,
    trace: Trace,
    w_pack_ns: i96,

    fn init(a: std.mem.Allocator, c: Case, seq: u32, in: Input) !Fixture {
        const s = c.shape;
        const weights = try a.alloc(u8, s.slabs() * s.slabBytes());
        const begin = std.Io.Clock.awake.now(testing.io);
        try w8.pack(.Q8_0, s.k, std.mem.sliceAsBytes(in.blocks), weights);
        const elapsed = begin.durationTo(std.Io.Clock.awake.now(testing.io)).nanoseconds;
        const trace = try Trace.init(a, s);
        if (c.deny == .none) try trace.oracle(s, in, weights);
        if (seq == 1) {
            // Scalar signed-dot goldens, calculated independently of B1 and the packer.
            var h = Sha256.init(.{});
            h.update(weights);
            try expectDigest(h, "5f08b1f6979baba7e349da644a28199cdf998d8e675074e6a00a95ee72f4451a");
            h = Sha256.init(.{});
            inline for (.{ "codes", "dx", "bias", "raw", "corrected", "y" }) |field| h.update(std.mem.sliceAsBytes(@field(trace, field)));
            try expectDigest(h, "cafb751fd8e7e8dadfb18f6fb408944302275b71eae3f990b8469bc1588d4559");
            print("B2.HVX capture Q8_0 BOS layer=0 shortconv.in_proj FWHT=0 M=1 K=2048 N=6144 bias0={d} raw0={d} corrected0={d} y0={d}\n", .{ trace.bias[0], trace.raw[0], trace.corrected[0], trace.y[0] });
        }
        return .{ .weights = weights, .x = std.mem.sliceAsBytes(in.x), .trace = trace, .w_pack_ns = elapsed };
    }
};

fn checkReply(c: Case, seq: u32, r: Reply) !void {
    if (r.version != 1 or r.sequence != seq) return error.InvalidReply;
    if (c.deny != .none) {
        if (r.status != invalid or !std.mem.allEqual(u8, std.mem.asBytes(&r)[12..], 0)) return error.ExpectedCleanRejection;
        return;
    }
    const s = c.shape;
    if (r.status != 0) return error.DeviceStatus;
    if (r.arch != 75 or r.selected != 1 or r.kernel != kernel_hvx or
        r.hvx_vectors != s.m * s.slabs() * (s.k / 4)) return error.WrongPath;
    if (r.lock_rc != 0 or r.unlock_rc != 0 or r.release_rc != 0 or r.guard_bad != 0 or
        r.vtcm_bytes < s.slabBytes() + 2 * guard or r.vtcm_bytes > 8 << 20) return error.ResourceFailure;
    if (r.dma_fences != s.slabs() or r.dma_bytes != s.slabs() * s.slabBytes() or
        r.partials != s.m * s.groups() * s.n or r.checked != s.m * s.n) return error.IncompleteProjection;
    for ([_]u32{ r.x_pack_us, r.dma_us, r.compute_us, r.rescale_us }) |us| {
        if (us == std.math.maxInt(u32) or (seq == 1 and us == 0)) return error.MissingTiming;
    }
}

test "B2.HVX frozen request, lengths and synthetic Q8_0 X/W corpus" {
    var hash = Sha256.init(.{});
    for (cases, 1..) |c, seq| {
        const req = c.request(@intCast(seq));
        const lengths = c.advertised();
        hash.update(std.mem.asBytes(&req));
        hash.update(std.mem.asBytes(&lengths));
        if (seq == 1) continue; // captured operands pinned separately
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const in = try Input.init(arena.allocator(), c.shape);
        in.seed(c.shape, seq);
        hash.update(std.mem.sliceAsBytes(in.blocks));
        hash.update(std.mem.sliceAsBytes(in.x));
    }
    try expectDigest(hash, "13a49dda143d3508c8723b9b594dd6664638a87bbfdaf55aea1a21a3843f94e3");
}

test "B2.HVX captured first projection against independent signed-dot goldens" {
    const path = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const in = try Input.init(arena.allocator(), cases[0].shape);
    try in.capture(path);
    _ = try Fixture.init(arena.allocator(), cases[0], 1, in);
}

test "B2.HVX oracle detects bad pack, wrong group correction, damaged trace planes and guards" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const s = Shape{ .m = 4, .k = 7680 }; // small host-only panel
    const in = try Input.init(a, s);
    in.seed(s, 7);
    const f = try Fixture.init(a, .{ .shape = s }, 7, in);
    const t = f.trace;
    try testing.expectEqualSlices(u8, &.{ 255, 1, 130, 126 }, t.codes[0..4]);
    try testing.expectEqual(@as(i32, -33_292_288), t.bias[0]);
    try testing.expectEqual(@as(i32, -24_969_216), t.bias[3 * s.n]);
    try testing.expectEqual(@as(i32, 33_032_065), t.corrected[4 * s.n + 1]);
    try testing.expectEqual(@as(i32, 66_324_353), t.raw[4 * s.n + 1]);
    try testing.expect(std.mem.allEqual(f32, t.y[2 * s.n .. 3 * s.n], 0));
    const got = try a.dupe(u8, t.bytes);
    try t.check(got);
    inline for (.{ "codes", "dx", "bias", "raw", "corrected", "y" }) |name| {
        const plane = std.mem.sliceAsBytes(@field(t, name));
        const i = @intFromPtr(plane.ptr) - @intFromPtr(t.bytes.ptr);
        for ([_]usize{ i - 1, i, i + plane.len - 1, i + plane.len }) |j| {
            got[j] ^= 1;
            try testing.expectError(error.TraceOrGuardMismatch, t.check(got));
            got[j] ^= 1;
        }
    }
    f.weights[0] ^= 1;
    try testing.expectError(error.WeightPackMismatch, t.oracle(s, in, f.weights));
    f.weights[0] ^= 1;
    f.weights[32 * s.k + 3 * 256 + 128] ^= 1;
    try testing.expectError(error.WeightMetadataMismatch, t.oracle(s, in, f.weights));
}

test "B2.HVX fails closed on fallback, stale completion, missing DMA, cleanup failure or false rejection" {
    const c = Case{};
    var r = std.mem.zeroes(Reply);
    r.version = 1;
    r.sequence = 7;
    r.arch = 75;
    r.selected = 1;
    r.kernel = kernel_hvx;
    r.vtcm_bytes = 1 << 20;
    r.dma_bytes = 65792;
    r.dma_fences = 1;
    r.hvx_vectors = 512;
    r.partials = 16;
    r.checked = 16;
    try checkReply(c, 7, r);
    try testing.expectError(error.InvalidReply, checkReply(c, 8, r));
    try testing.expectError(error.ExpectedCleanRejection, checkReply(.{ .deny = .fwht }, 7, r));
    r.release_rc = -1;
    try testing.expectError(error.ResourceFailure, checkReply(c, 7, r));
    r.release_rc = 0;
    r.dma_fences = 0;
    try testing.expectError(error.IncompleteProjection, checkReply(c, 7, r));
    r.dma_fences = 1;
    r.kernel = 0;
    try testing.expectError(error.WrongPath, checkReply(c, 7, r));
}

fn arg(buf: []u8, len: usize) probe.RemoteArg {
    return .{ .buf = .{ .pv = buf.ptr, .nLen = len } };
}

const Session = struct {
    api: probe.Api,
    handle: u64,
    alloc: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    free: *const fn (*anyopaque) callconv(.c) void,

    // Existing method 8, zero-width denial. Require a live trusted service on
    // this same handle before identifying method 9's unknown-method rc=1.
    fn control(self: Session, pages: [5][]u8) !void {
        const req = [_]u32{ 1, 0x81, 0, 1, 128, 128, 128, 128 };
        @memcpy(pages[0][0..32], std.mem.asBytes(&req));
        var args = [_]probe.RemoteArg{ arg(pages[0], 32), arg(pages[1], 257), arg(pages[3], 52), arg(pages[4], 257) };
        const rc = self.api.remote_handle64_invoke(self.handle, 0x08020200, &args);
        if (rc != 0) return error.ControlInvokeFailed;
        const words: []const u32 = @alignCast(std.mem.bytesAsSlice(u32, pages[3][0..52]));
        if (words[0] != 1 or words[1] != 0x81 or words[2] != 24 or !std.mem.allEqual(u32, words[3..], 0)) return error.ControlReplyFailed;
        print("B2.HVX control method=8 rc=0 sequence=129 status=24\n", .{});
    }

    fn invoke(self: Session, c: Case, seq: u32, f: Fixture) !void {
        const req = c.request(seq);
        const lengths = c.shape.lengths();
        const w_len, const x_len, const trace_len = c.advertised();
        var pages: [5][]u8 = undefined;
        var count: usize = 0;
        defer for (pages[0..count]) |page| self.free(page.ptr);
        for (&pages, [_]usize{ @sizeOf(Request), lengths[0], lengths[1], @sizeOf(Reply), lengths[2] }) |*page, len| {
            const bytes = std.mem.alignForward(usize, len, 4096);
            const ptr = self.alloc(25, 1, bytes) orelse return error.DmaAllocationFailed;
            page.* = @as([*]u8, @ptrCast(ptr))[0..bytes];
            count += 1;
            if (@intFromPtr(ptr) % 128 != 0) return error.DmaAlignment;
            @memset(page.*, poison);
        }
        if (seq == 1) try self.control(pages);
        const input, const w, const x, const output, const trace = pages;
        @memcpy(input[0..@sizeOf(Request)], std.mem.asBytes(&req));
        @memcpy(w[guard..][0..f.weights.len], f.weights);
        @memcpy(x[guard..][0..f.x.len], f.x);
        @memset(output, poison);
        var args = [_]probe.RemoteArg{ arg(input, @sizeOf(Request)), arg(w, w_len), arg(x, x_len), arg(output, @sizeOf(Reply)), arg(trace, trace_len) };
        const start = std.Io.Clock.awake.now(testing.io);
        const rc = self.api.remote_handle64_invoke(self.handle, method, &args);
        const ns = start.durationTo(std.Io.Clock.awake.now(testing.io)).nanoseconds;
        print("B2.HVX requested=HVX method=0x{x:0>8} seq={d} M={d} K={d} N={d} group={d} fwht={d} deny={s} rc={d} expected=0 rpc_ns={d} w_pack_ns={d} wire_in={d} wire_out={d}\n", .{
            method, seq, req.m, req.k, req.n, req.group, req.fwht, @tagName(c.deny), rc, ns, f.w_pack_ns, @sizeOf(Request) + w_len + x_len, @sizeOf(Reply) + trace_len,
        });
        if (seq == 1 and rc == 1) return error.HvxProjectionMethodUnsupportedOrRejected;
        if (rc != 0) return error.InvokeFailed;
        if (ns <= 0 or f.w_pack_ns <= 0) return error.InvalidClock;
        const reply: *const Reply = @ptrCast(@alignCast(output));
        print("B2.HVX reply={any}\n", .{reply.*});
        try checkReply(c, seq, reply.*);
        // Check before reusing or freeing any mapping, including unadvertised slack.
        if (!std.mem.eql(u8, input[0..@sizeOf(Request)], std.mem.asBytes(&req)) or
            !std.mem.allEqual(u8, input[@sizeOf(Request)..], poison) or
            !std.mem.allEqual(u8, output[@sizeOf(Reply)..], poison) or
            !std.mem.allEqual(u8, trace[f.trace.bytes.len..], poison)) return error.GuardMismatch;
        for ([_][]u8{ w, x }, [_][]u8{ f.weights, f.x }) |page, src| {
            if (!std.mem.allEqual(u8, page[0..guard], poison) or !std.mem.eql(u8, page[guard..][0..src.len], src) or
                !std.mem.allEqual(u8, page[guard + src.len ..], poison)) return error.InputChanged;
        }
        try f.trace.check(trace[0..f.trace.bytes.len]);
    }

    fn run(self: Session, model: []const u8) !void {
        for (cases, 1..) |c, seq| {
            _ = std.c.alarm(0); // CPU fixture preparation is not part of RPC
            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            const in = try Input.init(arena.allocator(), c.shape);
            if (seq == 1) try in.capture(model) else in.seed(c.shape, seq);
            const f = try Fixture.init(arena.allocator(), c, @intCast(seq), in);
            _ = std.c.alarm(8);
            try self.invoke(c, @intCast(seq), f);
        }
    }
};

test "B2.HVX forced cDSP captured projection, M sweep, widths, FFN down and clean denials" {
    const path = testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    const model = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.MissingCapture;
    probe.installWatchdog(); // _exit(124), never retry or reuse outstanding mappings
    _ = std.c.alarm(8);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    var session = Session{
        .api = probe.Api.bind(&lib) orelse return error.MissingFastRpc,
        .handle = 0,
        .alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem,
        .free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem,
    };
    if (!session.api.enableUnsigned()) return error.UnsignedSession;
    if ((session.api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
    if (session.api.remote_handle64_open(probe.uri, &session.handle) != 0) return error.OpenFailed;
    const result = session.run(model);
    _ = std.c.alarm(8);
    const close_rc = session.api.remote_handle64_close(session.handle);
    print("B2.HVX close_rc={d}\n", .{close_rc});
    try testing.expectEqual(@as(c_int, 0), close_rc);
    try result;
}
