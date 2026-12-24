//! Build/deploy: tools/ai/build_hexagon_hmx_gemm.sh zig-out/hmx
//! On Ventuno: export DSP_LIBRARY_PATH=/absolute/trusted/dir
//!   ./hmx_gemm fp16 32x32x32
//!   ./hmx_gemm affine 35x67x33
//!   ./hmx_gemm reject
//!   ./hmx_gemm dequant suite --json
//!   ./hmx_gemm q8 suite --warmup 1 --iterations 5 --json
//!   ./hmx_gemm q8 2048x7680x16 --prepacked --json
//!   ./hmx_gemm fp16 35x67x33 --both --json
//!   ./hmx_gemm fp16-fast 2048x2048x512 --prepacked --json
//!   ./hmx_gemm w8a8-q4 7680x2048x1024 --json
//!   ./hmx_gemm w8a8-q8 35x7680x65 --extreme --json
//! Shapes use engine order M x K x N. Times cover one synchronous invoke,
//! including RPC, lock, staging, HMX and epilogue. Method 5 also includes
//! HAP/CRM setup and teardown and DSP oracle verification. Method 6 keeps
//! HAP/CRM votes until close unless --fresh. CPU references are off-clock.
const std = @import("std");
const probe = @import("hmx_probe.zig");
const print = std.debug.print;
const allocator = std.heap.page_allocator;
const Mode = enum(u32) {
    fp16 = 1,
    dequant = 2,
    q8 = 3,
    affine = 4,
    @"fp16-fast" = 5,
    @"w8a8-q4" = 6,
    @"w8a8-q8" = 7,

    fn grouped(m: Mode) bool {
        return m == .@"w8a8-q4" or m == .@"w8a8-q8";
    }

    fn fast(m: Mode) bool {
        return m == .@"fp16-fast" or m.grouped();
    }
};
const group_size = 2048;
const fresh_flag: u32 = 0x40000000;
const Layout = enum { dense, prepacked, both };
const prepacked_flag: u32 = 0x80000000;
const half_tile_bytes = 2048;
const q8_tile_bytes = 1024 + 128 + 128;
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
};
const Block = extern struct { d: f16, codes: [32]i8 };
const Q4Block = extern struct { d: f16, nibbles: [16]u8 };
const PrefillReply = extern struct { gemm: Reply, setup_us: u32, reused: u32 };
const max_iterations = 101;

comptime {
    if (@sizeOf(Request) != 24 or @sizeOf(Reply) != 108 or @sizeOf(Block) != 34 or
        @sizeOf(Q4Block) != 18 or @sizeOf(PrefillReply) != 116)
        @compileError("HMX GEMM wire ABI mismatch");
}

const Shape = struct {
    m: usize,
    k: usize,
    n: usize,

    fn parse(text: []const u8, fast: bool) !Shape {
        var fields = std.mem.splitScalar(u8, text, 'x');
        var s: Shape = undefined;
        inline for (.{ "m", "k", "n" }) |key| {
            const v = try std.fmt.parseInt(usize, fields.next() orelse return error.InvalidShape, 10);
            if (v == 0 or v > 8192) return error.InvalidShape;
            @field(s, key) = v;
        }
        if (fields.next() != null or (fast and s.n > 4096) or
            s.tiles() > @as(usize, if (fast) 256 * 256 * 128 else 16384)) return error.InvalidShape;
        return s;
    }

    fn tiles(s: Shape) usize {
        return ((s.m + 31) / 32) * ((s.k + 31) / 32) * ((s.n + 31) / 32);
    }
};

const suite = [_][]const u8{
    "32x32x32",    "35x67x33",     "64x64x128",    "64x64x256",   "256x512x512",
    "256x2048x1",  "256x2048x8",   "256x2048x16",  "256x2048x32", "2048x2048x1",
    "2048x2048x8", "2048x2048x16", "2048x2048x32",
};
const fast_suite = suite ++ [_][]const u8{ "35x7680x65", "1x2048x4096" };

const Options = struct {
    mode: Mode = .fp16,
    layout: Layout = .dense,
    shape: ?Shape = null,
    reject: bool = false,
    json: bool = false,
    fresh: bool = false,
    extreme: bool = false,
    reject_fast: bool = false,
    warmup: usize = 1,
    iterations: usize = 3,
    cpu_ns: ?u64 = null,
    hvx_ns: ?u64 = null,

    fn parse(args: anytype, command: []const u8) !Options {
        var o: Options = .{};
        if (std.mem.eql(u8, command, "reject")) {
            o.reject = true;
        } else {
            o.mode = std.meta.stringToEnum(Mode, command) orelse return error.InvalidMode;
            if (o.mode.fast()) o.layout = .prepacked;
        }
        var shape: ?[]const u8 = null;
        while (args.next()) |arg| {
            if (std.mem.eql(u8, arg, "--json")) {
                o.json = true;
            } else if (std.mem.eql(u8, arg, "--dense")) {
                o.layout = .dense;
            } else if (std.mem.eql(u8, arg, "--prepacked")) {
                o.layout = .prepacked;
            } else if (std.mem.eql(u8, arg, "--both")) {
                o.layout = .both;
            } else if (o.reject and std.mem.eql(u8, arg, "--fast")) {
                o.reject_fast = true;
            } else if (o.mode.fast() and std.mem.eql(u8, arg, "--fresh")) {
                o.fresh = true;
            } else if (o.mode.fast() and std.mem.eql(u8, arg, "--extreme")) {
                o.extreme = true;
            } else if (o.reject) {
                return error.InvalidArgument;
            } else if (std.mem.eql(u8, arg, "--warmup")) {
                o.warmup = try std.fmt.parseInt(usize, args.next() orelse return error.MissingValue, 10);
            } else if (std.mem.eql(u8, arg, "--iterations")) {
                o.iterations = try std.fmt.parseInt(usize, args.next() orelse return error.MissingValue, 10);
            } else if (std.mem.eql(u8, arg, "--cpu-ns") or std.mem.eql(u8, arg, "--hvx-ns")) {
                const ns = try std.fmt.parseInt(u64, args.next() orelse return error.MissingValue, 10);
                if (ns == 0) return error.InvalidBaseline;
                if (std.mem.eql(u8, arg, "--cpu-ns")) o.cpu_ns = ns else o.hvx_ns = ns;
            } else if (shape == null) {
                shape = arg;
            } else return error.InvalidArgument;
        }
        if (o.iterations == 0 or o.iterations > max_iterations or o.warmup > max_iterations)
            return error.InvalidIterations;
        if (o.mode.grouped() and o.layout != .prepacked) return error.RequiresPrepacked;
        const name = shape orelse "32x32x32";
        if (!std.mem.eql(u8, name, "suite")) {
            o.shape = try Shape.parse(name, o.mode.fast());
        } else if (o.cpu_ns != null or o.hvx_ns != null) return error.SingleShapeRequired;
        return o;
    }
};

fn usage(code: u8) u8 {
    print(
        \\usage: hmx_gemm fp16|affine|dequant|q8 [MxKxN|suite] [--json] [--warmup W] [--iterations I]
        \\               [--dense|--prepacked|--both]
        \\               [--cpu-ns NS] [--hvx-ns NS]   (same-shape baseline medians, single shape only)
        \\       hmx_gemm fp16-fast|w8a8-q4|w8a8-q8 [MxKxN|suite] [--json] [--warmup W] [--iterations I]
        \\               [--prepacked] [--extreme] [--fresh]  (fp16-fast also supports --dense or --both)
        \\       hmx_gemm reject [--dense|--prepacked|--both] [--fast] [--json]
        \\DSP_LIBRARY_PATH must be one absolute trusted directory containing libhome_hmx_probe.so.
        \\M output rows, K inner, N tokens; default 32x32x32. Method 5: 1..8192, <=16384 padded 32^3 tiles.
        \\Method 6: M,K <=8192, N<=4096. Default prepacked; f32 X. --fresh reacquires CRM/power per RPC.
        \\fp16-fast: f16 W/Y, full-K dot; w8a8-q4/q8: approximate grouped G=2048 dots, f32 Y, exact CPU emulator.
        \\--extreme stresses accumulator signs, zero/negative scales, zero rows, rounding ties and group edges.
        \\fp16: exact integers; affine: per-channel scale+bias and FP16 rounding; q8: native block dots.
        \\dequant: same Q8_0 fixture converted to half on host, fp32 oracle, atol=1/256 rtol=1/512.
        \\Method 5 defaults to --dense. --prepacked caches W outside timing. --both requires bit-identical Y.
        \\reject checks NaN, Inf, overflow, Q8 scales, padding and metadata. --fast adds method 6 cases.
        \\Errors and DSP timings are for the median RPC. Relative error divides by max(1e-6, abs(ref)).
        \\Fast max_abs/max_rel compare against the emulator; native_* use original f32 X and GGUF-dequantized W.
        \\fp16-fast uses Q8_0-derived half weights and the dequant tolerance against rounded half outputs.
        \\staged_bytes counts padded inputs, scales and corrections, not temporary workspace or transport.
        \\useful_bytes counts logical W/X/Y including scales; wire_bytes includes padding and method 5 oracle.
        \\Median blocking RPC (method 5 includes DSP validation). Default W=1 I=3 (max 101). 8 s per RPC.
        \\--json writes one object per shape/layout (mode suffix -prepacked for cached W).
        \\Stop on failure; watchdog exits 124 without retrying.
        \\
    , .{});
    return code;
}

fn remote(bytes: []u8) probe.RemoteArg {
    return .{ .buf = .{ .pv = bytes.ptr, .nLen = bytes.len } };
}

const Sample = struct {
    ns: u64,
    reply: Reply,
    errors: Errors = .{},
    setup_us: ?u32 = null,
    reused: bool = false,
    first_setup_us: ?u32 = null,
    first_rpc_ns: u64 = 0,
    useful_bytes: usize = 0,
    wire_bytes: usize = 0,

    fn earlier(_: void, a: Sample, b: Sample) bool {
        return a.ns < b.ns;
    }
};

const Session = struct {
    io: std.Io,
    api: probe.Api,
    handle: u64,
    sequence: u32 = 0,
    fresh: bool = false,
    rpcmem_alloc2: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    rpcmem_free: *const fn (*anyopaque) callconv(.c) void,

    fn open(io: std.Io, lib: *std.DynLib) !Session {
        const api = probe.Api.bind(lib) orelse return error.MissingFastRpc;
        var session = Session{ .io = io, .api = api, .handle = 0, .rpcmem_alloc2 = undefined, .rpcmem_free = undefined };
        inline for (.{ "rpcmem_alloc2", "rpcmem_free" }) |name| {
            @field(session, name) = lib.lookup(@TypeOf(@field(session, name)), name) orelse return error.MissingRpcmem;
        }
        if (!api.enableUnsigned()) return error.UnsignedSession;
        if ((api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
        const rc = api.remote_handle64_open(probe.uri, &session.handle);
        if (rc != 0) {
            print("open {s} rc={d}\n", .{ probe.uri, rc });
            return error.OpenFailed;
        }
        return session;
    }

    fn alloc(self: *Session, comptime T: type, count: usize) ![]T {
        const bytes = std.mem.alignForward(usize, count * @sizeOf(T), 4096);
        const ptr = self.rpcmem_alloc2(25, 1, bytes) orelse return error.DmaAllocationFailed;
        errdefer self.rpcmem_free(ptr);
        if (@intFromPtr(ptr) % @alignOf(T) != 0) return error.DmaAlignment;
        return @as([*]T, @ptrCast(@alignCast(ptr)))[0..count];
    }

    fn invoke(self: *Session, mode: Mode, prepacked: bool, s: Shape, w: []u8, x: []u8, expected: []f32, out: []u8) !Sample {
        self.sequence += 1;
        var req: Request = .{
            .version = probe.version,
            .sequence = self.sequence,
            .mode = @backingInt(mode) | (if (prepacked) prepacked_flag else 0) | (if (self.fresh) fresh_flag else 0),
            .m = @intCast(s.m),
            .k = @intCast(s.k),
            .n = @intCast(s.n),
        };
        var result = std.mem.zeroes(PrefillReply);
        const fast = mode.fast();
        var args = [_]probe.RemoteArg{
            remote(std.mem.asBytes(&req)), remote(w), remote(x), undefined, undefined, undefined,
        };
        const reply_arg: usize = if (fast) 3 else 4;
        if (!fast) args[3] = remote(std.mem.sliceAsBytes(expected));
        args[reply_arg] = remote(if (fast) std.mem.asBytes(&result) else std.mem.asBytes(&result.gemm));
        args[reply_arg + 1] = remote(out);
        _ = std.c.alarm(8);
        const start = std.Io.Clock.awake.now(self.io);
        const rc = self.api.remote_handle64_invoke(self.handle, if (fast) 0x06030200 else 0x05040200, &args);
        const elapsed = start.durationTo(std.Io.Clock.awake.now(self.io)).nanoseconds;
        _ = std.c.alarm(0);
        if (fast and rc == 1) return error.InvalidRequest;
        if (rc != 0) {
            print("invoke_rc={d} elapsed_ns={d}\n", .{ rc, elapsed });
            return error.InvokeFailed;
        }
        if (elapsed <= 0) return error.InvalidClock;
        const reply = result.gemm;
        const h = reply.hap;
        const down: i32 = if (fast and !self.fresh and h.status == 0) -1 else 0;
        if (h.version != probe.version or h.sequence != self.sequence or h.arch < 73 or
            h.power_rc != 0 or h.dcvs_rc != 0 or h.hvx_power_rc != 0 or
            (h.hmx_v1_rc != 0 and h.hmx_v2_rc != 0) or h.attr_rc != 0 or h.rctx == 0 or
            h.vtcm_rc != 0 or h.vtcm_size == 0 or h.vtcm_size > 8 << 20 or h.lock_rc != 0 or
            h.unlock_rc != 0 or h.release_rc != down or reply.hmx_down_rc != down or
            reply.hvx_down_rc != down or reply.destroy_rc != down or result.reused > 1 or
            (self.fresh and result.reused != 0))
        {
            print("GEMM lifecycle/protocol failure elapsed_ns={d} reply={any}\n", .{ elapsed, reply });
            return error.InvalidReply;
        }
        return .{
            .ns = @intCast(elapsed),
            .reply = reply,
            .setup_us = if (fast and result.setup_us != std.math.maxInt(u32)) result.setup_us else null,
            .reused = result.reused != 0,
            .useful_bytes = x.len + out.len + if (mode.grouped())
                s.m * (s.k + 8 * ((s.k + group_size - 1) / group_size))
            else if (mode == .q8)
                s.m * ((s.k + 31) / 32) * @sizeOf(Block)
            else
                s.m * s.k * 2,
            .wire_bytes = w.len + x.len + out.len + (if (fast) 0 else expected.len * 4),
        };
    }
};

// A deterministic fixture independent of lane, tiling and execution sequence.
fn nextByte(state: *u32) u8 {
    state.* = state.* *% 1664525 +% 1013904223;
    return @truncate(state.* >> 24);
}

fn fillHalf(dst: []f16, seed: u32, affine: bool) void {
    var state = seed;
    for (dst) |*v| {
        const byte = nextByte(&state);
        const code = if (affine) @as(i32, byte % 33) - 16 else @as(i32, byte % 5) - 2;
        v.* = @as(f16, @floatFromInt(code)) * (if (affine) @as(f16, 0.0625) else 1);
    }
}

fn fillBlocks(dst: []Block, weights: bool) void {
    var state: u32 = if (weights) 0xf0731234 else 0x347ae119;
    for (dst, 0..) |*b, i| {
        const mantissa = @as(u16, nextByte(&state)) << 2;
        const sign: u16 = if (weights and i % 3 == 1) 0x8000 else 0;
        b.d = if (i % 37 == 36) 0 else @bitCast(sign | 0x1800 | mantissa);
        for (&b.codes) |*q| {
            const v: i8 = @bitCast(nextByte(&state));
            q.* = if (weights) v else @max(v, -127);
        }
        // Force large positive and negative raw accumulators and nonzero
        // correction terms. Unused codes on the last block remain nonzero.
        if (i == 0) @memset(&b.codes, if (weights) -128 else 127);
        if (i == 1) @memset(&b.codes, 127);
    }
}

fn dequantize(blocks: []const Block, dst: []f16, k: usize) void {
    for (blocks, 0..) |b, i| {
        const kt = (k + 31) / 32;
        const start = i % kt * 32;
        const row = i / kt;
        for (0..@min(32, k - start)) |p| {
            dst[row * k + start + p] = @floatCast(@as(f32, b.d) * @as(f32, @floatFromInt(b.codes[p])));
        }
    }
}

// Match hmx_gemm.h. The oracle always consumes the original dense matrix.
fn packWeights(comptime q8: bool, s: Shape, src: []const (if (q8) Block else f16), dst: []u8) void {
    const kt = (s.k + 31) / 32;
    const stride = kt * (if (q8) q8_tile_bytes else half_tile_bytes);
    for (0..(s.m + 31) / 32) |tile| {
        const slab = dst[tile * stride ..][0..stride];
        const rows = @min(32, s.m - tile * 32);
        for (0..kt) |b| {
            const width = @min(32, s.k - b * 32);
            for (0..32) |r| {
                const m = tile * 32 + r;
                const live = if (r < rows) width else 0;
                if (q8) {
                    const codes = std.mem.bytesAsSlice(i8, slab[b * 1024 ..][0..1024]);
                    const scales = std.mem.bytesAsSlice(f32, slab[kt * 1024 ..][0 .. kt * 128]);
                    const corrections = std.mem.bytesAsSlice(i32, slab[kt * 1152 ..]);
                    scales[b * 32 + r] = if (r < rows) src[m * kt + b].d else 0;
                    var sum: i32 = 0;
                    for (0..32) |p| {
                        const code: i8 = if (p < live) src[m * kt + b].codes[p] else 0;
                        codes[(p >> 2) * 128 + r * 4 + (p & 3)] = code;
                        sum += code;
                    }
                    corrections[b * 32 + r] = 128 * sum;
                } else {
                    const values = std.mem.bytesAsSlice(f16, slab);
                    for (0..32) |p| {
                        const i = ((p & 30) << 5) | (r << 1) | (p & 1);
                        values[b * 1024 + i] = if (p < live) src[m * s.k + b * 32 + p] else 0;
                    }
                }
            }
        }
    }
}

fn allocPrepacked(session: *Session, size: usize) ![]u8 {
    const data = try session.alloc(u8, size);
    errdefer session.rpcmem_free(data.ptr);
    if (@intFromPtr(data.ptr) % 128 != 0) return error.DmaAlignment;
    return data;
}

// The suite groups equal M,K. Fixture weights depend only on mode,M,K,
// never N; keep just the current matrix across warmups, samples and shapes.
const WeightCache = struct {
    mode: Mode = .fp16,
    m: usize = 0,
    k: usize = 0,
    data: []u8 = &.{},

    fn clear(self: *WeightCache, session: *Session) void {
        if (self.data.len != 0) session.rpcmem_free(self.data.ptr);
        self.* = .{};
    }

    fn get(self: *WeightCache, comptime q8: bool, session: *Session, mode: Mode, s: Shape, w: []const (if (q8) Block else f16)) ![]u8 {
        if (self.mode == mode and self.m == s.m and self.k == s.k) return self.data;
        _ = std.c.alarm(8);
        self.clear(session);
        const tiles = ((s.m + 31) / 32) * ((s.k + 31) / 32);
        const data = try allocPrepacked(session, tiles * (if (q8) q8_tile_bytes else half_tile_bytes));
        _ = std.c.alarm(0);
        packWeights(q8, s, w, data);
        self.* = .{ .mode = mode, .m = s.m, .k = s.k, .data = data };
        return data;
    }
};

fn halfOracle(s: Shape, mode: Mode, w: []const f16, x: []const f16, dst: []f32) void {
    @setFloatMode(.strict);
    for (0..s.n) |n| {
        for (0..s.m) |m| {
            var sum: f32 = 0;
            for (0..s.k) |p| sum += @as(f32, w[m * s.k + p]) * @as(f32, x[n * s.k + p]);
            if (mode == .affine) {
                const scale: f32 = if (m & 1 != 0) 1.5 else 0.5;
                const bias: f32 = if (m & 2 != 0) -0.25 else 0.25;
                sum = sum * scale + bias;
            }
            dst[n * s.m + m] = if (mode == .dequant) sum else @as(f16, @floatCast(sum));
        }
    }
}

// Model-native Q8_0 reference. Do not fold scales across blocks, convert the
// raw dot to half, or contract the multiply into the ordered f32 add.
fn nativeOracle(s: Shape, w: []const Block, x: []const Block, dst: []f32) void {
    @setFloatMode(.strict);
    const kt = (s.k + 31) / 32;
    for (0..s.n) |n| {
        for (0..s.m) |m| {
            var sum: f32 = 0;
            for (0..kt) |b| {
                const wb = &w[m * kt + b];
                const xb = &x[n * kt + b];
                var dot: i32 = 0;
                for (0..@min(32, s.k - 32 * b)) |p| dot += @as(i32, wb.codes[p]) * xb.codes[p];
                const scale = @as(f32, wb.d) * @as(f32, xb.d);
                sum += @as(f32, @floatFromInt(dot)) * scale;
            }
            dst[n * s.m + m] = sum;
        }
    }
}

const Errors = struct {
    mismatches: usize = 0,
    exact_mismatches: usize = 0,
    max_abs: f32 = 0,
    max_rel: f32 = 0,
    q8_exact_mismatches: usize = 0,
    q8_max_abs: f32 = 0,
    q8_max_rel: f32 = 0,
    native_max_abs: f32 = 0,
    native_max_rel: f32 = 0,
    native_rel_l2: f64 = 0,
};

fn validate(mode: Mode, output: anytype, expected: []const f32, native: ?[]const f32, reply: Reply) !Errors {
    const h = reply.hap;
    if ((h.status != 0 and h.status != 18) or reply.checked != output.len or reply.staged_bytes == 0) {
        print("incomplete DSP GEMM reply={any}\n", .{reply});
        return error.InvalidResult;
    }
    var stats: Errors = .{};
    var error_sq: f64 = 0;
    var ref_sq: f64 = 0;
    for (output, expected, 0..) |value, ref, i| {
        const got: f32 = value;
        if (!std.math.isFinite(got) or !std.math.isFinite(ref)) return error.NonFinite;
        const diff = @abs(got - ref);
        const tol: f32 = if (mode == .dequant or mode == .@"fp16-fast") 0x1p-8 + 0x1p-9 * @abs(ref) else 0;
        const unequal = if (mode.grouped()) @as(u32, @bitCast(got)) != @as(u32, @bitCast(ref)) else got != ref;
        if (diff > tol or (mode.grouped() and unequal)) {
            if (stats.mismatches == 0) print("first mismatch index={d} got={d} expected={d} tolerance={d}\n", .{ i, got, ref, tol });
            stats.mismatches += 1;
        }
        stats.exact_mismatches += @intFromBool(unequal);
        stats.max_abs = @max(stats.max_abs, diff);
        stats.max_rel = @max(stats.max_rel, diff / @max(1e-6, @abs(ref)));
        if (native) |model| {
            if (!std.math.isFinite(model[i])) return error.NonFinite;
            const qdiff = @abs(got - model[i]);
            stats.native_max_abs = @max(stats.native_max_abs, qdiff);
            stats.native_max_rel = @max(stats.native_max_rel, qdiff / @max(1e-6, @abs(model[i])));
            error_sq += @as(f64, qdiff) * qdiff;
            ref_sq += @as(f64, model[i]) * model[i];
            if (mode == .dequant) stats.q8_exact_mismatches += @intFromBool(got != model[i]);
        }
    }
    stats.native_rel_l2 = @sqrt(error_sq / @max(1e-30, ref_sq));
    if (mode == .dequant) {
        stats.q8_max_abs = stats.native_max_abs;
        stats.q8_max_rel = stats.native_max_rel;
    }
    if (mode == .q8) {
        stats.q8_exact_mismatches = stats.exact_mismatches;
        stats.q8_max_abs = stats.max_abs;
        stats.q8_max_rel = stats.max_rel;
    }
    if (h.status != 0 or h.mismatches != 0 or stats.mismatches != 0) {
        print("numeric failure reply={any} host_errors={any}\n", .{ reply, stats });
        return error.NumericMismatch;
    }
    return stats;
}

fn report(io: std.Io, o: Options, prepacked: bool, s: Shape, sample: Sample, stats: Errors) !void {
    const mode: []const u8 = if (!prepacked) @tagName(o.mode) else switch (o.mode) {
        inline else => |tag| comptime @tagName(tag) ++ "-prepacked",
    };
    const r = sample.reply;
    const ns: f64 = @floatFromInt(sample.ns);
    const gmac_s = @as(f64, @floatFromInt(s.m * s.k * s.n)) / ns;
    const cpu_speedup: ?f64 = if (o.cpu_ns) |t| @as(f64, @floatFromInt(t)) / ns else null;
    const hvx_speedup: ?f64 = if (o.hvx_ns) |t| @as(f64, @floatFromInt(t)) / ns else null;
    const stage_us: ?u32 = if (r.staging_us == std.math.maxInt(u32)) null else r.staging_us;
    const locked_us: ?u32 = if (r.locked_us == std.math.maxInt(u32)) null else r.locked_us;
    const compare_q8 = o.mode == .q8 or o.mode == .dequant;
    var buffer: [4096]u8 = undefined;
    var out = std.Io.Writer.fixed(&buffer);
    if (o.json) {
        var json: std.json.Stringify = .{ .writer = &out };
        try json.write(.{
            .mode = mode,
            .m = s.m,
            .k = s.k,
            .n = s.n,
            .tiles = s.tiles(),
            .warmup = o.warmup,
            .iterations = o.iterations,
            .median_rpc_ns = sample.ns,
            .gmac_s = gmac_s,
            .body_equivalent_tok_s = gmac_s / 1.466269696,
            .fresh = o.fresh,
            .extreme = o.extreme,
            .reused = sample.reused,
            .setup_us = sample.setup_us,
            .first_setup_us = sample.first_setup_us,
            .first_rpc_ns = sample.first_rpc_ns,
            .useful_bytes = sample.useful_bytes,
            .wire_bytes = sample.wire_bytes,
            .vtcm_bytes = r.hap.vtcm_size,
            .staged_bytes = r.staged_bytes,
            .staging_us = stage_us,
            .locked_us = locked_us,
            .checked = r.checked,
            .mismatches = stats.mismatches,
            .exact_mismatches = stats.exact_mismatches,
            .max_abs = stats.max_abs,
            .max_rel = stats.max_rel,
            .native_max_abs = if (o.mode.fast()) stats.native_max_abs else null,
            .native_max_rel = if (o.mode.fast()) stats.native_max_rel else null,
            .native_rel_l2 = if (o.mode.fast()) stats.native_rel_l2 else null,
            .q8_exact_mismatches = if (compare_q8) stats.q8_exact_mismatches else null,
            .q8_max_abs = if (compare_q8) stats.q8_max_abs else null,
            .q8_max_rel = if (compare_q8) stats.q8_max_rel else null,
            .cpu_speedup = cpu_speedup,
            .hvx_speedup = hvx_speedup,
            .dsp = r.hap,
        });
    } else {
        try out.print("{s} {d}x{d}x{d} tiles={d} warmup={d} iterations={d} median_rpc_ns={d} GMAC/s={d:.4} vtcm_bytes={d} staged_bytes={d} staging_us={?d} locked_us={?d} checked={d} mismatches={d} exact_mismatches={d} max_abs={d} max_rel={d}", .{
            mode,            s.m,            s.k,      s.n,       s.tiles(), o.warmup,         o.iterations,           sample.ns,     gmac_s,
            r.hap.vtcm_size, r.staged_bytes, stage_us, locked_us, r.checked, stats.mismatches, stats.exact_mismatches, stats.max_abs, stats.max_rel,
        });
        if (o.mode.fast()) try out.print(" setup_us={?d} first_setup_us={?d} first_rpc_ns={d} reused={} useful_bytes={d} body_equivalent_tok_s={d:.3} native_max_abs={d} native_max_rel={d} native_rel_l2={d}", .{
            sample.setup_us,      sample.first_setup_us, sample.first_rpc_ns,  sample.reused,       sample.useful_bytes,
            gmac_s / 1.466269696, stats.native_max_abs,  stats.native_max_rel, stats.native_rel_l2,
        });
        if (compare_q8) try out.print(" q8_exact_mismatches={d} q8_max_abs={d} q8_max_rel={d}", .{ stats.q8_exact_mismatches, stats.q8_max_abs, stats.q8_max_rel });
        if (cpu_speedup) |speedup| try out.print(" cpu_speedup={d:.4}", .{speedup});
        if (hvx_speedup) |speedup| try out.print(" hvx_speedup={d:.4}", .{speedup});
    }
    try out.writeByte('\n');
    try std.Io.File.stdout().writeStreamingAll(io, out.buffered());
}

fn measure(comptime q8: bool, session: *Session, cache: *WeightCache, o: Options, s: Shape) !void {
    const T = if (q8) Block else f16;
    const kt = (s.k + 31) / 32;
    const stride = if (q8) kt else s.k;
    _ = std.c.alarm(8);
    const w = if (o.layout == .prepacked)
        try allocator.alloc(T, s.m * stride)
    else
        try session.alloc(T, s.m * stride);
    defer if (o.layout == .prepacked) allocator.free(w) else session.rpcmem_free(w.ptr);
    const x = try session.alloc(T, s.n * stride);
    defer session.rpcmem_free(x.ptr);
    const expected = try session.alloc(f32, s.n * s.m);
    defer session.rpcmem_free(expected.ptr);
    const Y = if (q8) f32 else f16;
    const y = try session.alloc(Y, s.n * s.m);
    defer session.rpcmem_free(y.ptr);
    const second = if (o.layout == .both) try session.alloc(Y, y.len) else null;
    defer if (second) |values| session.rpcmem_free(values.ptr);
    // CPU oracle generation is outside the watchdog and both timing regions.
    _ = std.c.alarm(0);
    const native: ?[]f32 = if (o.mode == .dequant) try allocator.alloc(f32, expected.len) else null;
    defer if (native) |values| allocator.free(values);
    if (q8) {
        fillBlocks(w, true);
        fillBlocks(x, false);
        nativeOracle(s, w, x, expected);
    } else {
        if (native) |model| {
            const qw = try allocator.alloc(Block, s.m * kt);
            defer allocator.free(qw);
            const qx = try allocator.alloc(Block, s.n * kt);
            defer allocator.free(qx);
            fillBlocks(qw, true);
            fillBlocks(qx, false);
            nativeOracle(s, qw, qx, model);
            dequantize(qw, w, s.k);
            dequantize(qx, x, s.k);
        } else {
            fillHalf(w, 0x87f36ae1, o.mode == .affine);
            fillHalf(x, 0xc063c4a0, o.mode == .affine);
        }
        halfOracle(s, o.mode, w, x, expected);
    }
    const input = std.mem.sliceAsBytes(x);
    if (o.layout != .prepacked)
        try measureLayout(session, o, s, false, std.mem.sliceAsBytes(w), input, expected, native, y, null);
    if (o.layout != .dense) {
        const data = try cache.get(q8, session, o.mode, s, w);
        const baseline = if (second != null) std.mem.sliceAsBytes(y) else null;
        try measureLayout(session, o, s, true, data, input, expected, native, second orelse y, baseline);
    }
}

fn measureLayout(session: *Session, o: Options, s: Shape, prepacked: bool, w: []u8, x: []u8, expected: []f32, native: ?[]const f32, y: anytype, baseline: ?[]const u8) !void {
    var samples: [max_iterations]Sample = undefined;
    var first: Sample = undefined;
    for (0..o.warmup + o.iterations) |i| {
        var sample = try session.invoke(o.mode, prepacked, s, w, x, expected, std.mem.sliceAsBytes(y));
        if (i == 0) first = sample;
        if (o.mode.fast() and i != 0 and sample.reused == o.fresh) return error.UnexpectedLifecycle;
        sample.errors = try validate(o.mode, y, expected, native, sample.reply);
        if (baseline) |dense| {
            if (!std.mem.eql(u8, dense, std.mem.sliceAsBytes(y))) return error.LayoutMismatch;
        }
        if (i >= o.warmup) samples[i - o.warmup] = sample;
    }
    std.mem.sort(Sample, samples[0..o.iterations], {}, Sample.earlier);
    var median = samples[o.iterations / 2];
    median.first_setup_us = first.setup_us;
    median.first_rpc_ns = first.ns;
    try report(session.io, o, prepacked, s, median, median.errors);
}

// Negative cases use the real RPC and require completed CRM/power cleanup,
// not a transport failure or an unavailable device. Ignore failed-call data.
fn rejectCases(session: *Session, json: bool, prepacked: bool) !void {
    const data: []u8 = if (prepacked) try allocPrepacked(session, half_tile_bytes) else &.{};
    defer if (prepacked) session.rpcmem_free(data.ptr);
    const s: Shape = .{ .m = 1, .k = 32, .n = 1 };
    var w: [32]f16 = @splat(0);
    var x: [32]f16 = @splat(1);
    var y: [1]f16 = undefined;
    var expected = [_]f32{0};
    for ([_]f16{ std.math.nan(f16), std.math.inf(f16), 65504 }) |v| {
        w[0] = v;
        x[0] = 2;
        expected[0] = if (std.math.isFinite(v)) 131008 else 0;
        if (prepacked) packWeights(false, s, &w, data);
        const weights: []u8 = if (prepacked) data else std.mem.asBytes(&w);
        const result = try session.invoke(.fp16, prepacked, s, weights, std.mem.asBytes(&x), &expected, std.mem.asBytes(&y));
        if (result.reply.hap.status != 4) {
            print("expected nonfinite/overflow rejection, reply={any}\n", .{result.reply});
            return error.RejectionFailed;
        }
    }
    var qw = [_]Block{.{ .d = std.math.nan(f16), .codes = @splat(1) }};
    var qx = Block{ .d = 1, .codes = @splat(1) };
    var qy: [1]f32 = undefined;
    expected[0] = 0;
    const weights: []u8 = if (prepacked) data[0..q8_tile_bytes] else std.mem.asBytes(&qw);
    if (prepacked) packWeights(true, s, &qw, weights);
    const result = try session.invoke(.q8, prepacked, s, weights, std.mem.asBytes(&qx), &expected, std.mem.asBytes(&qy));
    if (result.reply.hap.status != 4) return error.RejectionFailed;
    if (prepacked) {
        const tail: Shape = .{ .m = 1, .k = 31, .n = 1 };
        qw[0].d = 1;
        expected[0] = 31;
        // Padded row, padded K, non-half scale, incorrect correction.
        for ([_]usize{ 4, 7 * 128 + 3, 1024, 1152 }) |offset| {
            packWeights(true, tail, &qw, weights);
            weights[offset] ^= 1;
            const malformed = try session.invoke(.q8, true, tail, weights, std.mem.asBytes(&qx), &expected, std.mem.asBytes(&qy));
            if (malformed.reply.hap.status != 3) return error.RejectionFailed;
        }
        return std.Io.File.stdout().writeStreamingAll(session.io, if (json) "{\"mode\":\"reject-prepacked\",\"rejected\":8}\n" else "reject-prepacked: 8/8 nonfinite, overflow and layout cases rejected\n");
    }
    try std.Io.File.stdout().writeStreamingAll(session.io, if (json) "{\"mode\":\"reject\",\"rejected\":4}\n" else "reject: 4/4 nonfinite and overflow cases rejected\n");
}

// Host-side GGUF fixture. Keep the off-clock CPU operands in ordinary
// row order, independent of the wire layout and the device's unsigned dot.
fn sourceCode(b: anytype, p: usize) i32 {
    if (@TypeOf(b.*) == Q4Block) {
        const byte = b.nibbles[p & 15];
        return @as(i32, if (p < 16) byte & 15 else byte >> 4) - 8;
    }
    return b.codes[p];
}

fn fillSource(comptime B: type, blocks: []B, kt: usize, extreme: bool) void {
    var state: u32 = 0xf0731234;
    for (blocks, 0..) |*b, i| {
        const sign: u16 = if (i % 3 == 1) 0x8000 else 0;
        const exponent: u16 = if (B == Q4Block) 0x2800 else 0x1800;
        const bits: u16 = sign | exponent | (@as(u16, nextByte(&state)) << 2);
        b.d = if (i % 37 == 36) 0 else @bitCast(bits);
        if (B == Q4Block) {
            for (&b.nibbles) |*byte| byte.* = nextByte(&state);
        } else {
            for (&b.codes) |*q| q.* = @bitCast(nextByte(&state));
        }
        if (!extreme) continue;
        const row = i / kt;
        // Full-scale signed sums in both directions, canceled sums, a
        // zero group, tiny scales, and all four group boundaries.
        b.d = switch (row % 8) {
            0, 3 => 0x1p-10,
            1 => -0x1p-10,
            2 => 0,
            4 => 0x1p-24,
            5 => if ((i % kt) & 1 == 0) 0x1p-10 else -0x1p-10,
            else => b.d,
        };
        if (row % 8 < 6) {
            if (B == Q4Block) {
                @memset(&b.nibbles, if (row % 8 == 3) 0xff else 0);
            } else {
                @memset(&b.codes, if (row % 8 == 3) 127 else -128);
            }
        }
    }
}

fn fillActivations(x: []f32, k: usize, extreme: bool) void {
    var state: u32 = 0x347ae119;
    for (x, 0..) |*v, i| {
        const a = @as(i32, nextByte(&state)) * 256 + nextByte(&state) - 32768;
        v.* = @as(f32, @floatFromInt(a)) * 0x1p-15;
        if (extreme) v.* = switch ((i / k) % 8) {
            0 => 1,
            1 => -1,
            2 => 0,
            3 => if (i & 1 == 0) 1 else -1,
            4 => if (i % k % group_size == 0) 127.0 / 128.0 else if (i & 1 == 0) 1.5 / 128.0 else -2.5 / 128.0,
            5 => if (i % k % group_size == 0) 1.00048828125 else 0x1p-24,
            else => v.*,
        };
    }
}

fn dequantSource(s: Shape, blocks: anytype, dst: []f32) !void {
    const stride = std.mem.alignForward(usize, s.k, 32);
    for (blocks, 0..) |*b, i| {
        if (!std.math.isFinite(b.d)) return error.NonFinite;
        const live = @min(32, s.k - i * 32 % stride);
        for (0..32) |p| dst[i * 32 + p] = if (p < live)
            @as(f32, b.d) * @as(f32, @floatFromInt(sourceCode(b, p)))
        else
            0;
    }
}

fn quantizeWeights(s: Shape, blocks: anytype, codes: []i8, dw: []f32) !void {
    @setFloatMode(.strict);
    const q4 = @TypeOf(blocks[0]) == Q4Block;
    const kt = (s.k + 31) / 32;
    const ng = (kt + 63) / 64;
    for (0..s.m) |m| {
        for (0..ng) |g| {
            const start = m * kt + g * 64;
            const group = blocks[start..][0..@min(64, kt - g * 64)];
            var peak: f32 = 0;
            for (group) |*b| {
                if (!std.math.isFinite(b.d)) return error.NonFinite;
                peak = @max(peak, @abs(@as(f32, b.d)));
            }
            dw[m * ng + g] = peak * (if (q4) @as(f32, 8) else 128) / 127;
            for (group, 0..) |*b, j| {
                const mul: i32 = if (peak == 0) 0 else @intFromFloat(@floor(127 * @as(f32, b.d) / peak + 0.5));
                const live = @min(32, s.k - g * group_size - j * 32);
                for (0..32) |p| {
                    const u = sourceCode(b, p) * (if (q4) @as(i32, 16) else 1);
                    // Opposite tie directions for successive K4 vectors,
                    // avoiding a systematic offset on constant activations.
                    const w = (u * mul + 64 - @as(i32, @intCast(p >> 2 & 1))) >> 7;
                    codes[(start + j) * 32 + p] = if (p < live) @intCast(std.math.clamp(w, -128, 127)) else 0;
                }
            }
        }
    }
}

fn packGrouped(s: Shape, codes: []const i8, dw: []const f32, dst: []u8) void {
    const kt = (s.k + 31) / 32;
    const ng = (kt + 63) / 64;
    const stride = kt * 1024 + ng * 256;
    for (0..(s.m + 31) / 32) |t| {
        const slab = dst[t * stride ..][0..stride];
        for (0..ng) |g| {
            const meta = slab[kt * 1024 + g * 256 ..][0..256];
            const scales = std.mem.bytesAsSlice(f32, meta[0..128]);
            const sums = std.mem.bytesAsSlice(i32, meta[128..]);
            for (0..32) |lane| {
                const m = t * 32 + lane;
                scales[lane] = if (m < s.m) dw[m * ng + g] else 0;
                var sum: i32 = 0;
                for (g * 64..@min(kt, (g + 1) * 64)) |b| {
                    for (0..32) |p| {
                        const q: i8 = if (m < s.m) codes[(m * kt + b) * 32 + p] else 0;
                        slab[b * 1024 + (p >> 2) * 128 + lane * 4 + (p & 3)] = @bitCast(q);
                        sum += q;
                    }
                }
                sums[lane] = sum;
            }
        }
    }
}

fn quantizeX(s: Shape, x: []const f32, codes: []i8, scales: []f32) error{NonFinite}!void {
    @setFloatMode(.strict);
    const stride = std.mem.alignForward(usize, s.k, 32);
    const ng = (s.k + group_size - 1) / group_size;
    for (0..s.n) |n| {
        for (0..ng) |g| {
            const start = n * stride + g * group_size;
            const values = x[start..][0..@min(group_size, stride - g * group_size)];
            var peak: f32 = 0;
            for (values) |v| {
                if (!std.math.isFinite(v)) return error.NonFinite;
                peak = @max(peak, @abs(v));
            }
            const dx = peak / 127;
            if (peak != 0 and dx < std.math.floatMin(f32)) return error.NonFinite;
            scales[n * ng + g] = dx;
            const inv = if (peak == 0) 0 else 1 / dx;
            for (values, 0..) |v, i| {
                const scaled = v * inv;
                // Independent scalar nearest-even, including negative ties.
                const floor = @floor(scaled);
                const low: i32 = @intFromFloat(floor);
                const up = scaled - floor > 0.5 or (scaled - floor == 0.5 and low & 1 != 0);
                codes[start + i] = @intCast(std.math.clamp(low + @as(i32, @intFromBool(up)), -127, 127));
            }
        }
    }
}

// Off-clock AArch64 references. Block four positions by four channels
// to check every output even on the large panels. Native uses dequantized
// f32 operands; the grouped emulator uses signed dots, not HMX planes.
fn Reference(comptime grouped: bool) type {
    const T = if (grouped) i8 else f32;
    const lanes = 16 / @sizeOf(T);
    const V = @Vector(lanes, T);
    const Acc = @Vector(4, if (grouped) i32 else f32);
    return struct {
        s: Shape,
        w: []const T,
        x: []const T,
        dw: []const f32 = &.{},
        dx: []const f32 = &.{},
        dst: []f32,
        half_output: bool = false,

        fn run(self: @This()) !void {
            const workers: usize = if (self.s.n >= 16 and self.s.tiles() >= 512) 4 else 1;
            var threads: [3]std.Thread = undefined;
            var launched: usize = 0;
            defer for (threads[0..launched]) |t| t.join();
            for (1..workers) |id| {
                threads[launched] = try std.Thread.spawn(.{}, work, .{ self, id, workers });
                launched += 1;
            }
            self.work(0, workers);
        }

        fn work(self: @This(), id: usize, workers: usize) void {
            @setFloatMode(.strict);
            const s = self.s;
            const stride = std.mem.alignForward(usize, s.k, 32);
            const ng = if (grouped) (stride + group_size - 1) / group_size else 1;
            var n = id * 4;
            while (n < s.n) : (n += workers * 4) {
                var m: usize = 0;
                while (m < s.m) : (m += 4) {
                    var sums: [4][4]f32 = @splat(@splat(0));
                    for (0..ng) |g| {
                        var acc: [4][4]Acc = @splat(@splat(@splat(0)));
                        const end = if (grouped) @min(stride, (g + 1) * group_size) else stride;
                        var p = g * group_size;
                        while (p < end) : (p += lanes) {
                            var weights: [4]V = undefined;
                            inline for (0..4) |j| weights[j] = self.w[@min(s.m - 1, m + j) * stride + p ..][0..lanes].*;
                            inline for (0..4) |i| {
                                const xv: V = self.x[@min(s.n - 1, n + i) * stride + p ..][0..lanes].*;
                                inline for (0..4) |j| {
                                    acc[i][j] = if (grouped) asm ("sdot %[sum].4s, %[x].16b, %[w].16b"
                                        : [sum] "=w" (-> Acc),
                                        : [_] "0" (acc[i][j]),
                                          [x] "w" (xv),
                                          [w] "w" (weights[j]),
                                    ) else @mulAdd(Acc, xv, weights[j], acc[i][j]);
                                }
                            }
                        }
                        for (0..@min(4, s.n - n)) |i| {
                            for (0..@min(4, s.m - m)) |j| {
                                const dot = @reduce(.Add, acc[i][j]);
                                sums[i][j] += if (grouped)
                                    @as(f32, @floatFromInt(dot)) * (self.dx[(n + i) * ng + g] * self.dw[(m + j) * ng + g])
                                else
                                    dot;
                            }
                        }
                    }
                    for (0..@min(4, s.n - n)) |i| {
                        for (0..@min(4, s.m - m)) |j| {
                            const sum = sums[i][j];
                            self.dst[(n + i) * s.m + m + j] = if (self.half_output) @as(f16, @floatCast(sum)) else sum;
                        }
                    }
                }
            }
        }
    };
}

fn measureFast(session: *Session, cache: *WeightCache, o: Options, s: Shape) !void {
    _ = std.c.alarm(8);
    const x = try session.alloc(f32, s.n * s.k);
    defer session.rpcmem_free(x.ptr);
    _ = std.c.alarm(0);
    fillActivations(x, s.k, o.extreme);
    const kt = (s.k + 31) / 32;
    const ng = (kt + 63) / 64;
    const stride = kt * 32;
    const native = try allocator.alloc(f32, s.n * s.m);
    defer allocator.free(native);
    const expected = try allocator.alloc(f32, native.len);
    defer allocator.free(expected);
    const wf = try allocator.alloc(f32, s.m * stride);
    defer allocator.free(wf);
    const copy_x = stride != s.k or !o.mode.grouped();
    const xf = if (copy_x) try allocator.alloc(f32, s.n * stride) else x;
    defer if (copy_x) allocator.free(xf);
    if (copy_x) for (0..s.n) |n| {
        @memcpy(xf[n * stride ..][0..s.k], x[n * s.k ..][0..s.k]);
        @memset(xf[n * stride + s.k ..][0 .. stride - s.k], 0);
    };
    inline for (.{ Q4Block, Block }) |B| if ((o.mode == .@"w8a8-q4") == (B == Q4Block)) {
        const src = try allocator.alloc(B, s.m * kt);
        defer allocator.free(src);
        fillSource(B, src, kt, o.extreme);
        try dequantSource(s, src, wf);
        try (Reference(false){ .s = s, .w = wf, .x = xf, .dst = native }).run();
        if (o.mode.grouped()) {
            const qw = try allocator.alloc(i8, wf.len);
            defer allocator.free(qw);
            const qx = try allocator.alloc(i8, xf.len);
            defer allocator.free(qx);
            const dw = try allocator.alloc(f32, s.m * ng);
            defer allocator.free(dw);
            const dx = try allocator.alloc(f32, s.n * ng);
            defer allocator.free(dx);
            try quantizeWeights(s, src, qw, dw);
            try quantizeX(s, xf, qx, dx);
            try (Reference(true){ .s = s, .w = qw, .x = qx, .dw = dw, .dx = dx, .dst = expected }).run();
            _ = std.c.alarm(8);
            const y = try session.alloc(f32, native.len);
            defer session.rpcmem_free(y.ptr);
            if (cache.mode != o.mode or cache.m != s.m or cache.k != s.k) {
                cache.clear(session);
                const data = try allocPrepacked(session, ((s.m + 31) / 32) * (kt * 1024 + ng * 256));
                _ = std.c.alarm(0);
                packGrouped(s, qw, dw, data);
                cache.* = .{ .mode = o.mode, .m = s.m, .k = s.k, .data = data };
            }
            return measureLayout(session, o, s, true, cache.data, std.mem.sliceAsBytes(x), expected, native, y, null);
        }
    };
    _ = std.c.alarm(8);
    const w = if (o.layout == .prepacked) try allocator.alloc(f16, s.m * s.k) else try session.alloc(f16, s.m * s.k);
    defer if (o.layout == .prepacked) allocator.free(w) else session.rpcmem_free(w.ptr);
    const y = try session.alloc(f16, native.len);
    defer session.rpcmem_free(y.ptr);
    const second = if (o.layout == .both) try session.alloc(f16, y.len) else null;
    defer if (second) |values| session.rpcmem_free(values.ptr);
    _ = std.c.alarm(0);
    for (0..s.m) |m| {
        for (0..s.k) |p| {
            const h: f16 = @floatCast(wf[m * stride + p]);
            wf[m * stride + p] = h;
            w[m * s.k + p] = h;
        }
    }
    for (xf) |*v| v.* = @as(f16, @floatCast(v.*));
    try (Reference(false){ .s = s, .w = wf, .x = xf, .dst = expected, .half_output = true }).run();
    const input = std.mem.sliceAsBytes(x);
    if (o.layout != .prepacked)
        try measureLayout(session, o, s, false, std.mem.sliceAsBytes(w), input, expected, native, y, null);
    if (o.layout != .dense) {
        const data = try cache.get(false, session, o.mode, s, w);
        const baseline = if (second != null) std.mem.sliceAsBytes(y) else null;
        try measureLayout(session, o, s, true, data, input, expected, native, second orelse y, baseline);
    }
}

// Invalid wire arguments fail before a DSP reply is published. Only accept
// the skeleton's explicit rc=1, not a transport failure or a compute error.
fn rejectRequest(session: *Session, mode: Mode, prepacked: bool, s: Shape, w: []u8, x: []u8, y: []u8) !void {
    _ = session.invoke(mode, prepacked, s, w, x, &.{}, y) catch |err| switch (err) {
        error.InvalidRequest => return,
        else => return err,
    };
    return error.RejectionFailed;
}

fn rejectFast(session: *Session, json: bool) !void {
    _ = std.c.alarm(8);
    const first = session.sequence;
    var conversions: u32 = 0;
    const s: Shape = .{ .m = 1, .k = 31, .n = 1 };
    const buf = try allocPrepacked(session, half_tile_bytes + 2);
    defer session.rpcmem_free(buf.ptr);
    const too_many: Shape = .{ .m = 1, .k = 1, .n = 4097 };
    const x = try session.alloc(f32, too_many.n);
    defer session.rpcmem_free(x.ptr);
    const y = try session.alloc(f32, (too_many.n + 1) / 2);
    defer session.rpcmem_free(y.ptr);
    @memset(buf, 0);
    @memset(x, 0);
    const inp = std.mem.sliceAsBytes(x[0..s.k]);
    const out = std.mem.sliceAsBytes(y[0..1]);
    const half = buf[0..half_tile_bytes];
    // Each request violates just one constraint: N, alias, size or alignment.
    try rejectRequest(session, .@"fp16-fast", true, too_many, half, std.mem.sliceAsBytes(x), std.mem.sliceAsBytes(y)[0 .. too_many.n * 2]);
    try rejectRequest(session, .@"fp16-fast", true, s, half, inp, inp[0..2]);
    try rejectRequest(session, .@"fp16-fast", true, s, half, inp, out);
    try rejectRequest(session, .@"fp16-fast", true, s, buf[2..], inp, out[0..2]);
    for ([_]Mode{ .@"fp16-fast", .@"w8a8-q4", .@"w8a8-q8" }) |mode| {
        const w = if (mode.grouped()) buf[0..1280] else half;
        const dst = if (mode.grouped()) out else out[0..2];
        @memset(w, 0);
        @memset(x[0..s.k], 1);
        for ([_]f32{ std.math.nan(f32), std.math.inf(f32) }) |v| {
            x[0] = v;
            const bad = try session.invoke(mode, true, s, w, inp, &.{}, dst);
            if (bad.reply.hap.status != 4) return error.RejectionFailed;
        }
        x[0] = 2;
        if (mode.grouped()) {
            try rejectRequest(session, mode, false, s, w[0 .. s.k * 2], inp, dst);
            // Nonzero peaks whose dx is respectively subnormal or zero.
            @memset(x[0..32], 0);
            for ([_]f32{ 0x1p-126, 0x1p-149 }) |tiny| {
                x[0] = tiny;
                var codes: [32]i8 = undefined;
                var scales: [1]f32 = undefined;
                if (quantizeX(s, x[0..32], &codes, &scales)) return error.RejectionFailed else |err| switch (err) {
                    error.NonFinite => {},
                }
                const underflow = try session.invoke(mode, true, s, w, inp, &.{}, dst);
                if (underflow.reply.hap.status != 4) return error.RejectionFailed;
            }
            @memset(x[0..s.k], 1);
            const d = std.mem.bytesAsSlice(f32, w[1024..1152]);
            for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -1, 100000 }) |v| {
                d[0] = v;
                const bad = try session.invoke(mode, true, s, w, inp, &.{}, dst);
                if (bad.reply.hap.status != @as(u32, if (std.math.isFinite(v)) 3 else 4)) return error.RejectionFailed;
            }
            d[0] = 1;
            for ([_]usize{ 4, 7 * 128 + 3, 1152 }) |offset| {
                w[offset] = 1;
                const bad = try session.invoke(mode, true, s, w, inp, &.{}, dst);
                if (bad.reply.hap.status != 3) return error.RejectionFailed;
                w[offset] = 0;
            }
            d[0] = 0;
            w[0] = 1;
            w[1152] = 1;
            const bad = try session.invoke(mode, true, s, w, inp, &.{}, dst);
            if (bad.reply.hap.status != 3) return error.RejectionFailed;
        } else {
            // Half padding in the second M lane and the final K lane.
            for ([_]usize{ 4, 15 * 128 + 2 }) |offset| {
                w[offset] = 1;
                const malformed = try session.invoke(mode, true, s, w, inp, &.{}, dst);
                if (malformed.reply.hap.status != 3) return error.RejectionFailed;
                w[offset] = 0;
            }
            for ([_]f16{ std.math.nan(f16), std.math.inf(f16), 65504 }) |v| {
                std.mem.bytesAsSlice(f16, w)[0] = v;
                const bad = try session.invoke(mode, true, s, w, inp, &.{}, dst);
                if (bad.reply.hap.status != 4) return error.RejectionFailed;
            }
            std.mem.bytesAsSlice(f16, w)[0] = 1;
            x[0] = 65520;
            const overflow = try session.invoke(mode, true, s, w, inp, &.{}, dst);
            if (overflow.reply.hap.status != 4) return error.RejectionFailed;
            // Exercise the same device conversion on isolated ties,
            // the minimum subnormal and the last finite half.
            for ([_]f32{ 1.00048828125, -1.00146484375, 0x1p-24, 65504 }) |v| {
                x[0] = v;
                const ok = try session.invoke(mode, true, s, w, inp, &.{}, dst);
                if (ok.reply.hap.status != 0 or std.mem.bytesAsSlice(f16, dst)[0] != @as(f16, @floatCast(v)))
                    return error.ConversionMismatch;
                conversions += 1;
            }
            // Finite operands: single-product and accumulated overflow,
            // plus the valid max-normal and just below the rounding midpoint.
            const one: Shape = .{ .m = 1, .k = 1, .n = 1 };
            const hw = std.mem.bytesAsSlice(f16, w);
            for ([_]f16{ 1, -1 }) |sign| {
                hw[0] = sign * 65504;
                hw[1] = 0;
                x[0] = 2;
                const product = try session.invoke(mode, true, one, w, inp[0..4], &.{}, dst);
                if (product.reply.hap.status != 4) return error.RejectionFailed;
                x[0] = 1;
                const max = try session.invoke(mode, true, one, w, inp[0..4], &.{}, dst);
                if (max.reply.hap.status != 0 or max.reused or std.mem.bytesAsSlice(f16, dst)[0] != hw[0])
                    return error.ConversionMismatch;
                conversions += 1;
                hw[1] = sign * 16;
                const sum = try session.invoke(mode, true, s, w, inp, &.{}, dst);
                if (sum.reply.hap.status != 4) return error.RejectionFailed;
                hw[1] = sign * 15;
                const near = try session.invoke(mode, true, s, w, inp, &.{}, dst);
                if (near.reply.hap.status != 0 or near.reused or std.mem.bytesAsSlice(f16, dst)[0] != hw[0])
                    return error.ConversionMismatch;
                conversions += 1;
            }
        }
    }
    const rejected = session.sequence - first - conversions;
    var message: [128]u8 = undefined;
    const line = if (json)
        try std.fmt.bufPrint(&message, "{{\"mode\":\"reject-fast\",\"rejected\":{d},\"conversion_cases\":{d}}}\n", .{ rejected, conversions })
    else
        try std.fmt.bufPrint(&message, "reject-fast: {d} invalid cases rejected, {d} half conversions matched\n", .{ rejected, conversions });
    try std.Io.File.stdout().writeStreamingAll(session.io, line);
}

fn run(session: *Session, o: Options) !void {
    session.fresh = o.fresh;
    if (o.reject) {
        if (o.layout != .prepacked) try rejectCases(session, o.json, false);
        if (o.layout != .dense) try rejectCases(session, o.json, true);
        if (o.reject_fast) try rejectFast(session, o.json);
        return;
    }
    var cache: WeightCache = .{};
    defer cache.clear(session);
    if (o.shape) |s| {
        if (o.mode.fast()) return measureFast(session, &cache, o, s);
        return if (o.mode == .q8) measure(true, session, &cache, o, s) else measure(false, session, &cache, o, s);
    }
    const shapes: []const []const u8 = if (o.mode.fast()) &fast_suite else &suite;
    for (shapes) |name| {
        const s = try Shape.parse(name, o.mode.fast());
        if (o.mode.fast()) {
            try measureFast(session, &cache, o, s);
            continue;
        }
        if (o.mode == .q8) try measure(true, session, &cache, o, s) else try measure(false, session, &cache, o, s);
    }
}

pub fn main(init: std.process.Init) u8 {
    var args = init.minimal.args.iterate();
    _ = args.skip();
    const command = args.next() orelse return usage(2);
    if (std.mem.eql(u8, command, "--help")) return usage(0);
    const o = Options.parse(&args, command) catch |err| {
        print("{s}\n", .{@errorName(err)});
        return usage(2);
    };
    const path = init.environ_map.get("DSP_LIBRARY_PATH") orelse "";
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return usage(2);
    probe.installWatchdog();
    _ = std.c.alarm(8);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch |err| {
        print("dlopen libcdsprpc.so.1: {s}\n", .{@errorName(err)});
        return 1;
    };
    defer lib.close();
    var session = Session.open(init.io, &lib) catch |err| {
        print("FastRPC setup: {s}\n", .{@errorName(err)});
        return 1;
    };
    var code: u8 = 0;
    run(&session, o) catch |err| {
        print("hmx_gemm sequence={d} failed: {s}\n", .{ session.sequence, @errorName(err) });
        code = 1;
    };
    _ = std.c.alarm(8);
    const rc = session.api.remote_handle64_close(session.handle);
    if (rc != 0) {
        print("close_rc={d}\n", .{rc});
        return 1;
    }
    return code;
}
