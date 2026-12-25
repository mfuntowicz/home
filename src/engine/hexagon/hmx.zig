//! Opt-in W8A8 long prefill on the unsigned cDSP. Set DSP_LIBRARY_PATH to
//! the trusted directory containing libhome_hmx_probe.so before opening.
const std = @import("std");
const builtin = @import("builtin");
const quant = @import("../quant.zig");
const prefill = @import("../hmx_prefill.zig");
const ops = @import("../ops.zig");
const profile = @import("../profile.zig");
const DataType = @import("../tensor.zig").DataType;
const Atomic = std.atomic.Value;
const Io = std.Io;

pub const Shape = @import("fastrpc.zig").Shape;
pub const Error = quant.Error || error{
    Unavailable,
    Busy,
    UnsupportedShape,
    RpcFailure,
    RpcTimeout,
    InvalidReply,
    Cancelled,
};
pub const Config = struct {
    timeout_ms: u32 = 5000,
    /// Select method 14 for the lifetime of the handle. Only the calling
    /// thread borrows the collector; a quarantined worker can outlive it.
    profiler: ?*profile.Profiler = null,
};

const supported = builtin.os.tag == .linux and !builtin.single_threaded and
    builtin.link_libc and builtin.link_mode == .dynamic and @sizeOf(usize) == 8 and
    builtin.cpu.arch.endian() == .little;
const uri = "file:///libhome_hmx_probe.so?home_hmx_probe_handle_invoke&_modver=1.0&_dom=cdsp";
const method = 0x06030200;
const profile_method = 0x0e030200;
const profile_version = 1;
const version = 1;
const prepacked: u32 = 0x80000000;
const max_dim = 8192;
const max_tokens = 4096;

// Native host remote_arg and the wire structs in dsp/hexagon/hmx/hmx_gemm.h.
const Arg = extern union {
    buf: extern struct { pv: *anyopaque, nLen: usize },
    h64: u64,

    fn buffer(bytes: []u8) Arg {
        return .{ .buf = .{ .pv = bytes.ptr, .nLen = bytes.len } };
    }
};
const Request = extern struct { version: u32, sequence: u32, mode: u32, m: u32, k: u32, n: u32 };
const Reply = extern struct {
    version: u32,
    sequence: u32,
    status: u32,
    arch: u32,
    power_rc: i32,
    dcvs_rc: i32,
    hvx_power_rc: i32,
    hmx_v2_rc: i32,
    hmx_v1_rc: i32,
    attr_rc: i32,
    vtcm_rc: i32,
    lock_rc: i32,
    lock2_rc: i32,
    lock3_rc: i32,
    unlock_rc: i32,
    release_rc: i32,
    rctx: u32,
    vtcm_size: u32,
    mismatches: u32,
    sample_bits: u32,
    hmx_down_rc: i32,
    hvx_down_rc: i32,
    destroy_rc: i32,
    checked: u32,
    staged_bytes: u32,
    staging_us: u32,
    locked_us: u32,
    setup_us: u32,
    reused: u32,

    fn validate(r: *const Reply, request: Request, retained: bool) Error!void {
        if (r.version != version or r.sequence != request.sequence or r.reused != @intFromBool(retained)) return error.InvalidReply;
        switch (r.status) {
            0 => {},
            4 => return error.NonFinite,
            1, 2, 5, 7, 8, 10...15, 17 => return error.Unavailable,
            3 => return error.InvalidShape,
            6, 9, 16, 18 => return error.RpcFailure,
            else => return error.InvalidReply,
        }
        // A persistent grant has pending teardown codes. The HAP timer is
        // optional; all three timestamps must use the same availability flag.
        const down = -1;
        const absent = std.math.maxInt(u32);
        if (r.arch < 73 or r.power_rc != 0 or r.dcvs_rc != 0 or r.hvx_power_rc != 0 or
            (r.hmx_v1_rc != 0 and r.hmx_v2_rc != 0) or r.attr_rc != 0 or r.rctx == 0 or
            r.vtcm_rc != 0 or r.vtcm_size == 0 or r.vtcm_size > 8 << 20 or r.lock_rc != 0 or
            r.unlock_rc != 0 or r.release_rc != down or r.hmx_down_rc != down or
            r.hvx_down_rc != down or r.destroy_rc != down or r.mismatches != 0 or r.checked != request.m * request.n or
            r.staged_bytes == 0 or r.staging_us > r.locked_us or
            (r.setup_us == absent) != (r.locked_us == absent) or (r.staging_us == absent) != (r.locked_us == absent))
            return error.InvalidReply;
    }
};
const ProfileReply = extern struct {
    base: Reply,
    stats: profile.HmxStats,

    fn validate(self: *const ProfileReply, request: Request, retained: bool, profiled: bool) Error!void {
        try self.base.validate(request, retained);
        if (profiled and self.stats.profile_version != profile_version) return error.InvalidReply;
    }
};
comptime {
    if (@sizeOf(Request) != 24 or @sizeOf(Reply) != 116 or (supported and @sizeOf(Arg) != 16))
        @compileError("invalid HMX prefill ABI");
    if (@sizeOf(ProfileReply) != 272) @compileError("invalid HMX profile reply ABI");
}

const Control = *const fn (u32, *anyopaque, u32) callconv(.c) c_int;
const Api = struct {
    remote_session_control: Control,
    remote_handle_control: Control,
    remote_handle64_open: *const fn ([*:0]const u8, *u64) callconv(.c) c_int,
    remote_handle64_invoke: *const fn (u64, u32, [*]Arg) callconv(.c) c_int,
    remote_handle64_close: *const fn (u64) callconv(.c) c_int,
    rpcmem_alloc2: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    rpcmem_free: *const fn (*anyopaque) callconv(.c) void,
};

const Buffer = struct {
    bytes: []align(128) u8 = &.{},

    fn grow(self: *Buffer, api: *const Api, size: usize) Error!void {
        if (size <= self.bytes.len) return;
        self.free(api);
        const len = std.mem.alignForward(usize, size, 4096);
        const ptr = api.rpcmem_alloc2(25, 1, len) orelse return error.RpcFailure;
        errdefer api.rpcmem_free(ptr);
        if (@intFromPtr(ptr) % 128 != 0) return error.RpcFailure;
        self.bytes = @as([*]align(128) u8, @ptrCast(@alignCast(ptr)))[0..len];
    }

    fn free(self: *Buffer, api: *const Api) void {
        if (self.bytes.len != 0) api.rpcmem_free(self.bytes.ptr);
        self.* = .{};
    }
};

const Command = enum {
    prepare,
    invoke,

    fn quarantines(command: Command, err: Error) bool {
        return switch (err) {
            // The DSP tore down its grant, not the FastRPC handle.
            error.InvalidShape, error.NonFinite, error.Unavailable => false,
            // Local rpcmem growth can fail before the handle is touched.
            error.RpcFailure => command == .invoke,
            else => true, // A failed wait or malformed reply leaves ownership uncertain.
        };
    }
};

// Like the Q8 backend, isolate blocking driver calls from the caller's
// deadline. Only this worker owns the handle and DMA buffers. It never holds
// caller slices; after a timeout it drains and closes before another open.
var claimed: Atomic(bool) = .init(false);
const Worker = struct {
    timeout_ms: u32,
    profiled: bool,
    last_stats: profile.HmxStats = undefined,
    refs: Atomic(u32) = .init(2),
    stopping: Atomic(bool) = .init(false),
    sync: Io.Threaded = .init_single_threaded,
    ready: Io.Event = .unset,
    done: Io.Event = .unset,
    finished: Io.Event = .unset,
    response: Error!void = {},
    close_result: Error!void = {},
    lib: if (supported) std.DynLib else void = undefined,
    api: Api = undefined,
    handle: u64 = 0,
    weights: Buffer = .{},
    input: Buffer = .{},
    output: Buffer = .{},
    weight_len: usize = 0,
    request: Request = std.mem.zeroes(Request),
    retained: bool = false,
    command: Command = undefined,

    fn start(config: Config) Error!*Worker {
        if (claimed.swap(true, .acq_rel)) return error.Busy;
        errdefer claimed.store(false, .release);
        const w = std.heap.page_allocator.create(Worker) catch return error.Unavailable;
        errdefer std.heap.page_allocator.destroy(w);
        w.* = .{ .timeout_ms = config.timeout_ms, .profiled = config.profiler != null };
        const thread = std.Thread.spawn(.{ .stack_size = 2 << 20 }, run, .{w}) catch return error.Unavailable;
        thread.detach();
        return w;
    }

    fn release(self: *Worker) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) std.heap.page_allocator.destroy(self);
    }

    fn stop(self: *Worker) void {
        self.stopping.store(true, .release);
        self.ready.set(self.sync.io());
    }

    fn load(self: *Worker) Error!void {
        self.lib = std.DynLib.open("libcdsprpc.so.1") catch return error.Unavailable;
        errdefer self.lib.close();
        inline for (@typeInfo(Api).@"struct".field_names) |name| {
            @field(self.api, name) = self.lib.lookup(@TypeOf(@field(self.api, name)), name) orelse return error.Unavailable;
        }
        // Unsigned PD selection precedes even the capability query.
        var unsigned: extern struct { domain: i32, enable: i32 } = .{ .domain = 3, .enable = 1 };
        if (self.api.remote_session_control(2, &unsigned, @sizeOf(@TypeOf(unsigned))) != 0) return error.Unavailable;
        var cap: extern struct { domain: u32, attribute_id: u32, value: u32 } = .{ .domain = 3, .attribute_id = 1, .value = 0 };
        if (self.api.remote_handle_control(2, &cap, @sizeOf(@TypeOf(cap))) != 0 or cap.value != 1) return error.Unavailable;
        if (self.api.remote_handle64_open(uri, &self.handle) != 0) return error.Unavailable;
    }

    fn prepare(self: *Worker) Error!void {
        try self.weights.grow(&self.api, self.weight_len);
        try self.input.grow(&self.api, self.request.n * self.request.k * 4);
        try self.output.grow(&self.api, self.request.n * self.request.m * 4);
    }

    fn invoke(self: *Worker) Error!void {
        var reply: ProfileReply = undefined;
        const reply_bytes: []u8 = if (self.profiled) std.mem.asBytes(&reply) else std.mem.asBytes(&reply.base);
        @memset(reply_bytes, 0);
        var args = [_]Arg{
            .buffer(std.mem.asBytes(&self.request)),
            .buffer(self.weights.bytes[0..self.weight_len]),
            .buffer(self.input.bytes[0 .. self.request.n * self.request.k * 4]),
            .buffer(reply_bytes),
            .buffer(self.output.bytes[0 .. self.request.n * self.request.m * 4]),
        };
        const rpc_method: u32 = if (self.profiled) profile_method else method;
        if (self.api.remote_handle64_invoke(self.handle, rpc_method, &args) != 0) return error.RpcFailure;
        reply.validate(self.request, self.retained, self.profiled) catch |err| {
            self.retained = false;
            return err;
        };
        if (self.profiled) self.last_stats = reply.stats;
        self.retained = true;
    }

    fn run(self: *Worker) void {
        const io = self.sync.io();
        defer self.release();
        defer {
            claimed.store(false, .release);
            self.finished.set(io);
        }
        self.load() catch |err| {
            self.response = err;
            self.done.set(io);
            return;
        };
        self.done.set(io);
        while (true) {
            self.ready.waitUncancelable(io);
            self.ready.reset();
            if (self.stopping.load(.acquire)) break;
            self.response = switch (self.command) {
                .prepare => self.prepare(),
                .invoke => self.invoke(),
            };
            self.done.set(io);
        }
        if (self.api.remote_handle64_close(self.handle) != 0) self.close_result = error.RpcFailure;
        self.weights.free(&self.api);
        self.input.free(&self.api);
        self.output.free(&self.api);
        self.lib.close();
    }

    fn wait(self: *Worker, event: *Io.Event) Error!void {
        const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(self.timeout_ms) } };
        event.waitTimeout(self.sync.io(), timeout) catch |err| return switch (err) {
            error.Timeout => error.RpcTimeout,
            error.Canceled => error.Cancelled,
        };
    }

    fn waitDone(self: *Worker) Error!void {
        try self.wait(&self.done);
        self.done.reset();
        return self.response;
    }
};

/// One owning instance per process. Do not copy an open backend. Calls are
/// synchronous. Failed waits, broken transports and malformed replies
/// quarantine the handle; ordinary device rejections permit a fresh grant.
pub const Backend = struct {
    worker: ?*Worker = null,
    busy: Atomic(bool) = .init(false),
    profiler: ?*profile.Profiler = null,
    last_detail: ?profile.HmxDetail = null,

    pub fn open(config: Config) Error!Backend {
        if (config.timeout_ms == 0 or config.timeout_ms > 120_000) return error.InvalidShape;
        if (!supported) return error.Unavailable;
        var self: Backend = .{ .worker = try Worker.start(config), .profiler = config.profiler };
        // A failed load never enters the command loop, even for Unavailable.
        errdefer self.abandon();
        try self.worker.?.waitDone();
        return self;
    }

    pub fn available(self: *const Backend) bool {
        return self.worker != null;
    }

    pub fn close(self: *Backend) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        const w = self.worker orelse return;
        self.worker = null;
        defer w.release();
        w.stop();
        try w.wait(&w.finished);
        return w.close_result;
    }

    fn abandon(self: *Backend) void {
        const w = self.worker.?;
        self.worker = null;
        w.stop();
        w.release();
    }

    fn submit(self: *Backend, command: Command) Error!void {
        const w = self.worker.?;
        w.command = command;
        w.ready.set(w.sync.io());
        w.waitDone() catch |err| {
            if (command.quarantines(err)) self.abandon();
            return err;
        };
    }

    /// Consume on the profiling caller immediately after a successful product.
    pub fn takeLastDetail(self: *Backend) ?profile.HmxDetail {
        defer self.last_detail = null;
        return self.last_detail;
    }

    /// W[M,K] is method-6 packed. X[N,K] and Y[N,M] are token-major f32.
    /// Only validated chunks reach Y. An error leaves Y untouched if no
    /// chunk completed, or zeros all of Y if a later chunk failed.
    pub fn matmulW8(self: *Backend, dtype: DataType, weights: []const u8, input: []const f32, output: []f32, shape: Shape) Error!void {
        const m = shape.m;
        const k = shape.k;
        const n = shape.n;
        if (m == 0 or k == 0 or n == 0) return error.InvalidShape;
        if (m > max_dim or k > max_dim) return error.UnsupportedShape;
        const mode: u32 = switch (dtype) {
            .Q4_0 => 6,
            .Q8_0 => 7,
            else => return error.UnsupportedShape,
        };
        if (weights.len != try prefill.packedLen(m, k) or input.len != try std.math.mul(usize, n, k) or
            output.len != try std.math.mul(usize, n, m)) return error.InvalidShape;
        try quant.disjoint(output, weights);
        try quant.disjoint(output, std.mem.sliceAsBytes(input));
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        const w = self.worker orelse return error.Unavailable;
        const count = @min(n, max_tokens);
        w.weight_len = weights.len;
        w.request = .{
            .version = version,
            .sequence = w.request.sequence,
            .mode = prepacked | mode,
            .m = @intCast(m),
            .k = @intCast(k),
            .n = @intCast(count),
        };
        var timer = profile.Scope.begin(self.profiler);
        self.last_detail = if (timer.profiler != null) .{} else null;
        errdefer self.last_detail = null;
        if (w.weights.bytes.len < weights.len or w.input.bytes.len < count * k * 4 or w.output.bytes.len < count * m * 4) {
            try self.submit(.prepare);
            if (self.last_detail) |*d| {
                d.prepare_ns = timer.lap();
                d.prepare_calls = 1;
            }
        }
        @memcpy(w.weights.bytes[0..weights.len], weights);
        if (self.last_detail) |*d| {
            d.weight_copy_ns = timer.lap();
            d.host_copy_ops = 1;
            d.host_copy_bytes = weights.len;
        }
        var pos: usize = 0;
        errdefer if (pos != 0) @memset(output, 0);
        while (pos < n) {
            const chunk = @min(n - pos, max_tokens);
            w.request.n = @intCast(chunk);
            w.request.sequence +%= 1;
            @memcpy(w.input.bytes[0 .. chunk * k * 4], std.mem.sliceAsBytes(input[pos * k ..][0 .. chunk * k]));
            if (self.last_detail) |*d| d.input_copy_ns += timer.lap();
            try self.submit(.invoke);
            if (self.last_detail) |*d| d.rpc_wait_ns += timer.lap();
            const result = std.mem.bytesAsSlice(f32, w.output.bytes[0 .. chunk * m * 4]);
            // Validate on the copying thread, while the result is hot.
            // A nonfinite value contradicts status 0's checked count.
            ops.checkFinite(result) catch {
                self.abandon();
                return error.InvalidReply;
            };
            if (self.last_detail) |*d| d.finite_check_ns += timer.lap();
            @memcpy(output[pos * m ..][0 .. chunk * m], result);
            if (self.last_detail) |*d| {
                d.output_copy_ns += timer.lap();
                d.rpc_calls += 1;
                d.host_copy_ops += 2;
                d.host_copy_bytes += chunk * (k + m) * @sizeOf(f32);
            }
            pos += chunk;
        }
        if (self.last_detail) |*d| {
            // The worker's method is fixed at open, independently of host timing.
            if (w.profiled) d.dsp = w.last_stats;
        }
    }
};

test "HMX rejects stale, partial or inconsistent persistent replies" {
    const request = Request{ .version = version, .sequence = 2, .mode = prepacked | 6, .m = 32, .k = 32, .n = 128 };
    var r = std.mem.zeroes(Reply);
    r.version = version;
    r.sequence = 2;
    r.arch = 75;
    r.rctx = 1;
    r.vtcm_size = 8 << 20;
    r.staged_bytes = 6400;
    r.release_rc = -1;
    r.hmx_down_rc = -1;
    r.hvx_down_rc = -1;
    r.destroy_rc = -1;
    r.reused = 1;
    r.checked = 4096;
    try r.validate(request, true);
    var extended: ProfileReply = .{ .base = r, .stats = std.mem.zeroes(profile.HmxStats) };
    try std.testing.expectError(error.InvalidReply, extended.validate(request, true, true));
    extended.stats.profile_version = profile_version;
    try extended.validate(request, true, true);
    extended.base.sequence -= 1;
    try std.testing.expectError(error.InvalidReply, extended.validate(request, true, true));
    try std.testing.expectError(error.InvalidReply, r.validate(request, false));
    r.sequence = 1;
    try std.testing.expectError(error.InvalidReply, r.validate(request, true));
    r.sequence = 2;
    r.checked -= 1;
    try std.testing.expectError(error.InvalidReply, r.validate(request, true));
    r.checked += 1;
    r.status = 18;
    try std.testing.expectError(error.RpcFailure, r.validate(request, true));
    r.status = 0;
    r.mismatches = 1;
    try std.testing.expectError(error.InvalidReply, r.validate(request, true));
    r.mismatches = 0;
    r.setup_us = std.math.maxInt(u32);
    try std.testing.expectError(error.InvalidReply, r.validate(request, true));
    r.status = 4;
    try std.testing.expectError(error.NonFinite, r.validate(request, true));
    r.status = 10;
    try std.testing.expectError(error.Unavailable, r.validate(request, true));
    r.status = 3;
    try std.testing.expectError(error.InvalidShape, r.validate(request, true));
}

test "HMX distinguishes recoverable device rejections from transport and protocol failures" {
    for ([_]Error{ error.NonFinite, error.InvalidShape, error.Unavailable }) |err|
        try std.testing.expect(!Command.invoke.quarantines(err));
    for ([_]Error{ error.RpcFailure, error.InvalidReply, error.RpcTimeout, error.Cancelled }) |err|
        try std.testing.expect(Command.invoke.quarantines(err));
    try std.testing.expect(!Command.prepare.quarantines(error.RpcFailure));
    try std.testing.expect(Command.prepare.quarantines(error.RpcTimeout));
}

test "HMX device rejects a late chunk and malformed weights then reuses the handle" {
    if (std.testing.environ.getPosix("HOME_TEST_HMX") == null) return error.SkipZigTest;
    var backend = try Backend.open(.{});
    errdefer backend.close() catch {};
    const shape: Shape = .{ .m = 1, .k = 32, .n = max_tokens + 1 };
    var row: [34]u8 = @splat(1);
    std.mem.writeInt(u16, row[0..2], 0x3c00, .little);
    var weights: [1280]u8 = undefined;
    try prefill.pack(.Q8_0, shape.k, &row, &weights);
    const input = try std.testing.allocator.alloc(f32, shape.n * shape.k);
    defer std.testing.allocator.free(input);
    @memset(input, 1);
    var output: [shape.n]f32 = @splat(-1);
    input[input.len - 1] = std.math.inf(f32);
    try std.testing.expectError(error.NonFinite, backend.matmulW8(.Q8_0, &weights, input, &output, shape));
    try std.testing.expect(std.mem.allEqual(f32, &output, 0));
    input[input.len - 1] = 1;
    weights[0] ^= 1; // no longer matches the packed group sum
    @memset(&output, -1);
    try std.testing.expectError(error.InvalidShape, backend.matmulW8(.Q8_0, &weights, input, &output, shape));
    try std.testing.expect(std.mem.allEqual(f32, &output, -1));
    weights[0] ^= 1;
    try backend.matmulW8(.Q8_0, &weights, input, &output, shape);
    for (output) |value| try std.testing.expectApproxEqAbs(@as(f32, 32 * 128.0 / 127.0), value, 1e-4);

    // Enabling host timing after open cannot switch the worker to method 14.
    var profiler: profile.Profiler = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    defer profiler.deinit();
    backend.profiler = &profiler;
    profiler.beginCapture();
    defer profiler.endCapture();
    try backend.matmulW8(.Q8_0, &weights, input[0..shape.k], output[0..1], .{ .m = 1, .k = shape.k, .n = 1 });
    const detail = backend.takeLastDetail().?;
    try std.testing.expectEqual(1, detail.rpc_calls);
    try std.testing.expect(detail.dsp == null);
    try backend.close();
}
