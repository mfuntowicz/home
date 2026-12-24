//! Build/deploy: tools/ai/build_hexagon_hmx_gemm.sh zig-out/hmx
//! On Ventuno: export DSP_LIBRARY_PATH=/absolute/trusted/dir
//!   ./hmx_gemm fp16 32x32x32
//!   ./hmx_gemm affine 35x67x33
//!   ./hmx_gemm reject
//!   ./hmx_gemm dequant suite --json
//!   ./hmx_gemm q8 suite --warmup 1 --iterations 5 --json
//! Shapes use engine order M x K x N. Times cover one synchronous invoke,
//! including RPC, HAP/CRM setup and teardown, staging, HMX, epilogue and DSP
//! validation. They exclude fixture/oracle generation and host verification.
const std = @import("std");
const probe = @import("hmx_probe.zig");
const print = std.debug.print;
const allocator = std.heap.page_allocator;
const Mode = enum(u32) { fp16 = 1, dequant = 2, q8 = 3, affine = 4 };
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
const max_iterations = 101;

comptime {
    if (@sizeOf(Request) != 24 or @sizeOf(Reply) != 108 or @sizeOf(Block) != 34)
        @compileError("HMX GEMM wire ABI mismatch");
}

const Shape = struct {
    m: usize,
    k: usize,
    n: usize,

    fn parse(text: []const u8) !Shape {
        var fields = std.mem.splitScalar(u8, text, 'x');
        var s: Shape = undefined;
        inline for (.{ "m", "k", "n" }) |key| {
            const v = try std.fmt.parseInt(usize, fields.next() orelse return error.InvalidShape, 10);
            if (v == 0 or v > 8192) return error.InvalidShape;
            @field(s, key) = v;
        }
        if (fields.next() != null or s.tiles() > 8192) return error.InvalidShape;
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

const Options = struct {
    mode: Mode = .fp16,
    shape: ?Shape = null,
    reject: bool = false,
    json: bool = false,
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
        }
        var shape: ?[]const u8 = null;
        while (args.next()) |arg| {
            if (std.mem.eql(u8, arg, "--json")) {
                o.json = true;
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
        const name = shape orelse "32x32x32";
        if (!std.mem.eql(u8, name, "suite")) {
            o.shape = try Shape.parse(name);
        } else if (o.cpu_ns != null or o.hvx_ns != null) return error.SingleShapeRequired;
        return o;
    }
};

fn usage(code: u8) u8 {
    print(
        \\usage: hmx_gemm fp16|affine|dequant|q8 [MxKxN|suite] [--json] [--warmup W] [--iterations I]
        \\               [--cpu-ns NS] [--hvx-ns NS]   (same-shape baseline medians, single shape only)
        \\       hmx_gemm reject [--json]              (NaN, Inf, output overflow and Q8 scale checks)
        \\DSP_LIBRARY_PATH must be one absolute trusted directory containing libhome_hmx_probe.so.
        \\M output rows, K inner, N tokens; 1..8192, at most 8192 padded 32^3 tiles. Default 32x32x32.
        \\fp16: exact integers; affine: per-channel scale+bias and FP16 rounding; q8: native block dots.
        \\dequant: same Q8_0 fixture converted to half on host, fp32 oracle, atol=1/256 rtol=1/512.
        \\Errors and DSP timings are for the median RPC. Relative error divides by max(1e-6, abs(ref)).
        \\staged_bytes counts padded input, scale and correction writes; locked_us includes validation.
        \\Median blocking RPC (includes HAP, staging, epilogue, DSP validation). Default W=1 I=3 (max 101).
        \\--json writes one object per shape. Stop on failure; watchdog exits 124 without retrying.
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

    fn earlier(_: void, a: Sample, b: Sample) bool {
        return a.ns < b.ns;
    }
};

const Session = struct {
    io: std.Io,
    api: probe.Api,
    handle: u64,
    sequence: u32 = 0,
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

    fn invoke(self: *Session, mode: Mode, s: Shape, w: []u8, x: []u8, expected: []f32, out: []u8) !Sample {
        self.sequence += 1;
        var req: Request = .{
            .version = probe.version,
            .sequence = self.sequence,
            .mode = @backingInt(mode),
            .m = @intCast(s.m),
            .k = @intCast(s.k),
            .n = @intCast(s.n),
        };
        var reply = std.mem.zeroes(Reply);
        var args = [_]probe.RemoteArg{
            remote(std.mem.asBytes(&req)),   remote(w),   remote(x), remote(std.mem.sliceAsBytes(expected)),
            remote(std.mem.asBytes(&reply)), remote(out),
        };
        _ = std.c.alarm(8);
        const start = std.Io.Clock.awake.now(self.io);
        const rc = self.api.remote_handle64_invoke(self.handle, 0x05040200, &args);
        const elapsed = start.durationTo(std.Io.Clock.awake.now(self.io)).nanoseconds;
        if (rc != 0) {
            print("invoke_rc={d} elapsed_ns={d}\n", .{ rc, elapsed });
            return error.InvokeFailed;
        }
        if (elapsed <= 0) return error.InvalidClock;
        const h = reply.hap;
        if (h.version != probe.version or h.sequence != self.sequence or h.arch < 73 or
            h.power_rc != 0 or h.dcvs_rc != 0 or h.hvx_power_rc != 0 or
            (h.hmx_v1_rc != 0 and h.hmx_v2_rc != 0) or h.attr_rc != 0 or h.rctx == 0 or
            h.vtcm_rc != 0 or h.vtcm_size == 0 or h.vtcm_size > 8 << 20 or h.lock_rc != 0 or
            h.unlock_rc != 0 or h.release_rc != 0 or reply.hmx_down_rc != 0 or
            reply.hvx_down_rc != 0 or reply.destroy_rc != 0)
        {
            print("GEMM lifecycle/protocol failure elapsed_ns={d} reply={any}\n", .{ elapsed, reply });
            return error.InvalidReply;
        }
        return .{ .ns = @intCast(elapsed), .reply = reply };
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
};

fn validate(mode: Mode, output: anytype, expected: []const f32, native: ?[]const f32, reply: Reply) !Errors {
    const h = reply.hap;
    if ((h.status != 0 and h.status != 18) or reply.checked != output.len or reply.staged_bytes == 0) {
        print("incomplete DSP GEMM reply={any}\n", .{reply});
        return error.InvalidResult;
    }
    var stats: Errors = .{};
    for (output, expected, 0..) |value, ref, i| {
        const got: f32 = value;
        if (!std.math.isFinite(got) or !std.math.isFinite(ref)) return error.NonFinite;
        const diff = @abs(got - ref);
        const tol: f32 = if (mode == .dequant) 0x1p-8 + 0x1p-9 * @abs(ref) else 0;
        if (diff > tol) {
            if (stats.mismatches == 0) print("first mismatch index={d} got={d} expected={d} tolerance={d}\n", .{ i, got, ref, tol });
            stats.mismatches += 1;
        }
        stats.exact_mismatches += @intFromBool(got != ref);
        stats.max_abs = @max(stats.max_abs, diff);
        stats.max_rel = @max(stats.max_rel, diff / @max(1e-6, @abs(ref)));
        if (native) |q8| {
            const qdiff = @abs(got - q8[i]);
            stats.q8_exact_mismatches += @intFromBool(got != q8[i]);
            stats.q8_max_abs = @max(stats.q8_max_abs, qdiff);
            stats.q8_max_rel = @max(stats.q8_max_rel, qdiff / @max(1e-6, @abs(q8[i])));
        }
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

fn report(io: std.Io, o: Options, s: Shape, sample: Sample, stats: Errors) !void {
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
            .mode = @tagName(o.mode),
            .m = s.m,
            .k = s.k,
            .n = s.n,
            .tiles = s.tiles(),
            .warmup = o.warmup,
            .iterations = o.iterations,
            .median_rpc_ns = sample.ns,
            .gmac_s = gmac_s,
            .vtcm_bytes = r.hap.vtcm_size,
            .staged_bytes = r.staged_bytes,
            .staging_us = stage_us,
            .locked_us = locked_us,
            .checked = r.checked,
            .mismatches = stats.mismatches,
            .exact_mismatches = stats.exact_mismatches,
            .max_abs = stats.max_abs,
            .max_rel = stats.max_rel,
            .q8_exact_mismatches = if (compare_q8) stats.q8_exact_mismatches else null,
            .q8_max_abs = if (compare_q8) stats.q8_max_abs else null,
            .q8_max_rel = if (compare_q8) stats.q8_max_rel else null,
            .cpu_speedup = cpu_speedup,
            .hvx_speedup = hvx_speedup,
            .dsp = r.hap,
        });
    } else {
        try out.print("{s} {d}x{d}x{d} tiles={d} warmup={d} iterations={d} median_rpc_ns={d} GMAC/s={d:.4} vtcm_bytes={d} staged_bytes={d} staging_us={?d} locked_us={?d} checked={d} mismatches={d} exact_mismatches={d} max_abs={d} max_rel={d}", .{
            @tagName(o.mode), s.m,            s.k,      s.n,       s.tiles(), o.warmup,         o.iterations,           sample.ns,     gmac_s,
            r.hap.vtcm_size,  r.staged_bytes, stage_us, locked_us, r.checked, stats.mismatches, stats.exact_mismatches, stats.max_abs, stats.max_rel,
        });
        if (compare_q8) try out.print(" q8_exact_mismatches={d} q8_max_abs={d} q8_max_rel={d}", .{ stats.q8_exact_mismatches, stats.q8_max_abs, stats.q8_max_rel });
        if (cpu_speedup) |speedup| try out.print(" cpu_speedup={d:.4}", .{speedup});
        if (hvx_speedup) |speedup| try out.print(" hvx_speedup={d:.4}", .{speedup});
    }
    try out.writeByte('\n');
    try std.Io.File.stdout().writeStreamingAll(io, out.buffered());
}

fn measure(comptime q8: bool, session: *Session, o: Options, s: Shape) !void {
    const T = if (q8) Block else f16;
    const kt = (s.k + 31) / 32;
    const stride = if (q8) kt else s.k;
    _ = std.c.alarm(8);
    const w = try session.alloc(T, s.m * stride);
    defer session.rpcmem_free(w.ptr);
    const x = try session.alloc(T, s.n * stride);
    defer session.rpcmem_free(x.ptr);
    const expected = try session.alloc(f32, s.n * s.m);
    defer session.rpcmem_free(expected.ptr);
    const y = try session.alloc(if (q8) f32 else f16, s.n * s.m);
    defer session.rpcmem_free(y.ptr);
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
    var samples: [max_iterations]Sample = undefined;
    for (0..o.warmup + o.iterations) |i| {
        var sample = try session.invoke(o.mode, s, std.mem.sliceAsBytes(w), std.mem.sliceAsBytes(x), expected, std.mem.sliceAsBytes(y));
        sample.errors = try validate(o.mode, y, expected, native, sample.reply);
        if (i >= o.warmup) samples[i - o.warmup] = sample;
    }
    std.mem.sort(Sample, samples[0..o.iterations], {}, Sample.earlier);
    const median = samples[o.iterations / 2];
    try report(session.io, o, s, median, median.errors);
}

// Negative cases use the real RPC and require completed CRM/power cleanup,
// not a transport failure or an unavailable device. Ignore failed-call data.
fn rejectCases(session: *Session, json: bool) !void {
    const s: Shape = .{ .m = 1, .k = 32, .n = 1 };
    var w: [32]f16 = @splat(0);
    var x: [32]f16 = @splat(1);
    var y: [1]f16 = undefined;
    var expected = [_]f32{0};
    for ([_]f16{ std.math.nan(f16), std.math.inf(f16), 65504 }) |v| {
        w[0] = v;
        x[0] = 2;
        expected[0] = if (std.math.isFinite(v)) 131008 else 0;
        const result = try session.invoke(.fp16, s, std.mem.asBytes(&w), std.mem.asBytes(&x), &expected, std.mem.asBytes(&y));
        if (result.reply.hap.status != 4) {
            print("expected nonfinite/overflow rejection, reply={any}\n", .{result.reply});
            return error.RejectionFailed;
        }
    }
    var qw = Block{ .d = std.math.nan(f16), .codes = @splat(1) };
    var qx = Block{ .d = 1, .codes = @splat(1) };
    var qy: [1]f32 = undefined;
    expected[0] = 0;
    const result = try session.invoke(.q8, s, std.mem.asBytes(&qw), std.mem.asBytes(&qx), &expected, std.mem.asBytes(&qy));
    if (result.reply.hap.status != 4) return error.RejectionFailed;
    try std.Io.File.stdout().writeStreamingAll(session.io, if (json) "{\"mode\":\"reject\",\"rejected\":4}\n" else "reject: 4/4 nonfinite and overflow cases rejected\n");
}

fn run(session: *Session, o: Options) !void {
    if (o.reject) return rejectCases(session, o.json);
    if (o.shape) |s| {
        return if (o.mode == .q8) measure(true, session, o, s) else measure(false, session, o, s);
    }
    for (suite) |name| {
        const s = try Shape.parse(name);
        if (o.mode == .q8) try measure(true, session, o, s) else try measure(false, session, o, s);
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
