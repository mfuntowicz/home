//! Q8_0 products on the unsigned cDSP. Set DSP_LIBRARY_PATH to the absolute,
//! trusted directory containing libhome_q8_skel.so before starting the process.
//! The system FastRPC library owns registration and cache maintenance. No
//! transient DSP virtual address crosses a call boundary.
const std = @import("std");
const builtin = @import("builtin");
const quant = @import("../quant.zig");
const workers = @import("../threadpool.zig");
const Q8 = quant.Layout(.Q8_0);
const Atomic = std.atomic.Value;
const Io = std.Io;

pub const Error = quant.Error || workers.CancelError || error{
    Unavailable,
    UnsupportedShape,
    Busy,
    RpcFailure,
    RpcTimeout,
    InvalidReply,
};
pub const Shape = struct { m: usize, k: usize, n: usize };
pub const Mode = enum(u32) { scalar = 0, hvx128 = 1 };
pub const max_cache_bytes = 3 << 30;
pub const Config = struct {
    mode: Mode = .hvx128,
    /// FIFO budget for up to 256 packed DMA buffers, charged in 4 KiB pages.
    /// Default covers the pinned Q8_0 text working set (~1.75 GiB) and the
    /// 265.625 MiB 128000x2048 output projection. Each matrix is limited to
    /// 512 MiB. This is not a reservation: the DMA heap or cDSP session may
    /// run out sooner, especially with static maps. Input/output scratch is
    /// separate from this budget.
    cache_bytes: usize = 2048 << 20,
    timeout_ms: u32 = 5000,
    /// Require explicit STATIC mappings rather than FastRPC's per-call maps.
    pre_map: bool = false,
    /// Use native callback jobs only on drivers advertising async support.
    async_invoke: bool = false,
};
pub const Capabilities = struct {
    unsigned_pd: bool,
    hvx128_units: u32,
    async_invoke: bool,
    static_mapping: bool,
};

const supported = builtin.os.tag == .linux and !builtin.single_threaded and
    builtin.link_libc and builtin.link_mode == .dynamic and @sizeOf(usize) == 8 and
    builtin.cpu.arch.endian() == .little;
const domain = 3;
const uri = "file:///libhome_q8_skel.so?home_q8_skel_handle_invoke&_modver=1.0&_dom=cdsp";
const product_sc = 0x02030100;
const version = 1;
const max_weights = 512 << 20;
const max_floats = 16 << 20;
const max_macs = 1 << 32;
const page = 4096;

// Keep in sync with dsp/hexagon/home_q8.h. These are native remote_arg
// buffers, not remote_arg64: size_t and the pointer are both 32 bits on DSP.
const BufferArg = extern struct { pv: *anyopaque, nLen: usize };
const RemoteArg = extern union { buf: BufferArg, h64: u64 };
const Request = extern struct {
    version: u32,
    flags: u32,
    sequence: u32,
    m: u32,
    k: u32,
    n: u32,
};
const Reply = extern struct { version: u32, flags: u32, sequence: u32, status: u32 };
const Unsigned = extern struct { domain: i32, enable: i32 };
const Capability = extern struct { domain: u32, attribute_id: u32, capability: u32 };
const Descriptor = extern struct {
    notification: c_int,
    job_id: u64,
    cb: extern struct {
        function: *const fn (u64, *anyopaque, c_int) callconv(.c) void,
        context: *anyopaque,
    },
};

comptime {
    if (@sizeOf(Request) != 24 or @sizeOf(Reply) != 16 or
        (supported and (@sizeOf(RemoteArg) != 16 or @sizeOf(Descriptor) != 32)))
        @compileError("invalid Q8 FastRPC ABI");
}

const Control = *const fn (u32, *anyopaque, u32) callconv(.c) c_int;
const Api = struct {
    remote_session_control: Control,
    remote_handle_control: Control,
    remote_handle64_open: *const fn ([*:0]const u8, *u64) callconv(.c) c_int,
    remote_handle64_invoke: *const fn (u64, u32, [*]RemoteArg) callconv(.c) c_int,
    remote_handle64_close: *const fn (u64) callconv(.c) c_int,
    rpcmem_alloc2: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    rpcmem_free: *const fn (*anyopaque) callconv(.c) void,

    fn query(self: *const Api, id: u32) u32 {
        var q: Capability = .{ .domain = domain, .attribute_id = id, .capability = 0 };
        if (self.remote_handle_control(2, &q, @sizeOf(Capability)) != 0) return 0;
        return q.capability;
    }
};
const Mapping = struct {
    rpcmem_to_fd: *const fn (*anyopaque) callconv(.c) c_int,
    fastrpc_mmap: *const fn (c_int, c_int, *anyopaque, c_int, usize, c_int) callconv(.c) c_int,
    fastrpc_munmap: *const fn (c_int, c_int, *anyopaque, usize) callconv(.c) c_int,
};
const Async = struct {
    remote_handle64_invoke_async: *const fn (u64, *Descriptor, u32, [*]RemoteArg) callconv(.c) c_int,
    fastrpc_release_async_job: *const fn (u64) callconv(.c) c_int,
};

fn bind(comptime T: type, lib: *std.DynLib) ?T {
    var api: T = undefined;
    inline for (@typeInfo(T).@"struct".field_names) |name| {
        @field(api, name) = lib.lookup(@TypeOf(@field(api, name)), name) orelse return null;
    }
    return api;
}

const WeightKey = struct {
    address: usize,
    m: usize,
    k: usize,

    fn init(src: []const u8, s: Shape) WeightKey {
        return .{ .address = @intFromPtr(src.ptr), .m = s.m, .k = s.k };
    }

    fn eql(a: WeightKey, b: WeightKey) bool {
        return a.address == b.address and a.m == b.m and a.k == b.k;
    }
};

const Sizes = struct {
    weights: usize,
    input: usize,
    output: usize,

    fn checked(weights: []const u8, input: []const f32, output: []f32, s: Shape, mode: Mode) Error!Sizes {
        if (s.m == 0 or s.n == 0) return error.InvalidShape;
        const w = try std.math.mul(usize, s.m, try Q8.rowBytes(s.k));
        const x = try std.math.mul(usize, s.k, s.n);
        const y = try std.math.mul(usize, s.m, s.n);
        const macs = try std.math.mul(usize, y, s.k);
        if (weights.len != w or input.len != x or output.len != y) return error.InvalidShape;
        if (w > max_weights or x > max_floats or y > max_floats or @as(u64, macs) > max_macs)
            return error.UnsupportedShape;
        try quant.disjoint(output, weights);
        try quant.disjoint(output, std.mem.sliceAsBytes(input));
        const blocks = w / Q8.block_bytes;
        const bytes = if (mode == .scalar) w else std.mem.alignForward(usize, blocks * 32, 128) + 2 * blocks;
        if (bytes > max_weights) return error.UnsupportedShape;
        return .{ .weights = bytes, .input = x * 4, .output = @sizeOf(Reply) + y * 4 };
    }
};

fn validateScales(src: []const u8) Error!void {
    var i: usize = 1;
    while (i < src.len) : (i += Q8.block_bytes) {
        if (src[i] & 0x7c == 0x7c) return error.NonFinite;
    }
}

fn packWeights(dst: []u8, src: []const u8, mode: Mode) void {
    if (mode == .scalar) {
        @memcpy(dst, src);
        return;
    }
    const blocks = src.len / Q8.block_bytes;
    const scales = dst[dst.len - 2 * blocks ..];
    var b: usize = 0;
    while (b < blocks) : (b += 4) {
        const group = dst[b * 32 ..][0..128];
        const count = @min(4, blocks - b);
        if (count < 4) @memset(group, 0);
        for (0..count) |j| {
            const block = src[(b + j) * Q8.block_bytes ..][0..Q8.block_bytes];
            scales[(b + j) * 2 ..][0..2].* = block[0..2].*;
            for (block[2..], 0..) |code, i| group[4 * i + j] = code;
        }
    }
}

const Buffer = struct {
    bytes: []u8 = &.{},
    fd: c_int = -1,

    fn allocate(self: *Buffer, w: *Worker, size: usize, pre_map: bool) Error!void {
        const len = std.mem.alignForward(usize, size, page);
        const base = w.api.rpcmem_alloc2(25, 1, len) orelse return error.Unavailable;
        errdefer w.api.rpcmem_free(base);
        if (@intFromPtr(base) % 128 != 0) return error.Unavailable;
        if (pre_map) {
            const map = w.mapping.?;
            const fd = map.rpcmem_to_fd(base);
            if (fd < 0 or map.fastrpc_mmap(domain, fd, base, 0, len, 0) != 0) return error.RpcFailure;
            self.fd = fd;
        }
        self.bytes = @as([*]u8, @ptrCast(base))[0..len];
    }

    fn unmap(self: *Buffer, w: *Worker) Error!void {
        if (self.fd == -1) return;
        if (w.mapping.?.fastrpc_munmap(domain, self.fd, self.bytes.ptr, self.bytes.len) != 0)
            return error.RpcFailure;
        self.fd = -1;
    }

    fn free(self: *Buffer, w: *Worker) void {
        if (self.bytes.len != 0) w.api.rpcmem_free(self.bytes.ptr);
        self.* = .{};
    }

    fn grow(self: *Buffer, w: *Worker, size: usize) Error!void {
        if (self.bytes.len >= size) return;
        self.free(w);
        try self.allocate(w, size, false);
    }

    fn arg(self: Buffer, size: usize) RemoteArg {
        return .{ .buf = .{ .pv = self.bytes.ptr, .nLen = size } };
    }
};

const Cache = struct {
    const Entry = struct { key: WeightKey, buffer: Buffer };
    entries: [256]Entry = undefined,
    count: usize = 0,
    first: usize = 0,
    bytes: usize = 0,

    fn index(self: *const Cache, offset: usize) usize {
        return (self.first + offset) % self.entries.len;
    }

    fn find(self: *const Cache, key: WeightKey) ?usize {
        for (0..self.count) |offset| {
            const i = self.index(offset);
            if (self.entries[i].key.eql(key)) return i;
        }
        return null;
    }

    fn evict(self: *Cache, w: *Worker) Error!void {
        const buf = &self.entries[self.first].buffer;
        try buf.unmap(w);
        self.bytes -= buf.bytes.len;
        buf.free(w);
        self.first = self.index(1);
        self.count -= 1;
    }

    fn insert(self: *Cache, w: *Worker, key: WeightKey, size: usize) Error!usize {
        const len = std.mem.alignForward(usize, size, page);
        // matmulCancelable checks the page-rounded matrix fits before DMA.
        // Subtract first so the admission check cannot overflow.
        const remaining = w.config.cache_bytes - len;
        while (self.count == self.entries.len or self.bytes > remaining) try self.evict(w);
        const slot = self.index(self.count);
        var buffer: Buffer = .{};
        try buffer.allocate(w, len, w.config.pre_map);
        self.entries[slot] = .{ .key = key, .buffer = buffer };
        self.bytes += len;
        self.count += 1;
        return slot;
    }
};

// A single worker owns the entire lifetime of the driver's blocking calls,
// including setup and teardown. No caller slice or Io survives a timeout.
// The process-wide lease also bounds a stuck driver to one worker and one
// cache: a late completion must drain and close before another open succeeds.
var claimed: Atomic(bool) = .init(false);
const Worker = struct {
    const Command = enum { prepare, invoke, clear };
    config: Config,
    refs: Atomic(u32) = .init(2),
    stopping: Atomic(bool) = .init(false),
    // Only monotonic time and futex operations; no tasks or signal handlers.
    sync: Io.Threaded = .init_single_threaded,
    ready: Io.Event = .unset,
    done: Io.Event = .unset,
    finished: Io.Event = .unset,
    command: Command = undefined,
    response: Error!void = {},
    close_result: Error!void = {},
    lib: if (supported) std.DynLib else void = undefined,
    api: Api = undefined,
    mapping: ?Mapping = null,
    callbacks: ?Async = null,
    caps: Capabilities = undefined,
    handle: u64 = 0,
    cache: Cache = .{},
    input: Buffer = .{},
    output: Buffer = .{},
    sizes: Sizes = undefined,
    key: WeightKey = undefined,
    slot: ?usize = null,
    request: Request = undefined,
    sequence: u32 = 0,
    callback_done: Io.Event = .unset,
    callback_result: c_int = undefined,

    fn start(config: Config) Error!*Worker {
        if (claimed.swap(true, .acq_rel)) return error.Busy;
        errdefer claimed.store(false, .release);
        const w = std.heap.page_allocator.create(Worker) catch return error.Unavailable;
        errdefer std.heap.page_allocator.destroy(w);
        w.* = .{ .config = config };
        const thread = std.Thread.spawn(.{ .stack_size = 512 << 10 }, run, .{w}) catch return error.Unavailable;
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
        self.api = bind(Api, &self.lib) orelse return error.Unavailable;
        // This must precede every other FastRPC call, even capability queries.
        var unsigned: Unsigned = .{ .domain = domain, .enable = 1 };
        if (self.api.remote_session_control(2, &unsigned, @sizeOf(Unsigned)) != 0) return error.Unavailable;
        self.mapping = bind(Mapping, &self.lib);
        self.callbacks = bind(Async, &self.lib);
        self.caps = .{
            .unsigned_pd = self.api.query(1) != 0,
            .hvx128_units = self.api.query(3),
            .async_invoke = self.callbacks != null and self.api.query(9) != 0,
            .static_mapping = self.mapping != null,
        };
        if (!self.caps.unsigned_pd or (self.config.mode == .hvx128 and self.caps.hvx128_units == 0) or
            (self.config.async_invoke and !self.caps.async_invoke) or (self.config.pre_map and !self.caps.static_mapping))
            return error.Unavailable;
        if (self.api.remote_handle64_open(uri, &self.handle) != 0) return error.Unavailable;
    }

    fn unload(self: *Worker) Error!void {
        var failed = false;
        for (0..self.cache.count) |offset| {
            self.cache.entries[self.cache.index(offset)].buffer.unmap(self) catch {
                failed = true;
            };
        }
        // Session teardown also removes any mapping the driver did not unmap.
        if (self.api.remote_handle64_close(self.handle) != 0) failed = true;
        for (0..self.cache.count) |offset| self.cache.entries[self.cache.index(offset)].buffer.free(self);
        self.input.free(self);
        self.output.free(self);
        self.lib.close();
        if (failed) return error.RpcFailure;
    }

    fn prepare(self: *Worker) Error!void {
        try self.input.grow(self, self.sizes.input);
        try self.output.grow(self, self.sizes.output);
        if (self.slot == null) self.slot = try self.cache.insert(self, self.key, self.sizes.weights);
    }

    fn clear(self: *Worker) Error!void {
        while (self.cache.count != 0) try self.cache.evict(self);
    }

    fn completed(_: u64, ctx: *anyopaque, result: c_int) callconv(.c) void {
        const w: *Worker = @ptrCast(@alignCast(ctx));
        w.callback_result = result;
        w.callback_done.set(w.sync.io());
    }

    fn invoke(self: *Worker) Error!void {
        var args = [_]RemoteArg{
            .{ .buf = .{ .pv = &self.request, .nLen = @sizeOf(Request) } },
            self.cache.entries[self.slot.?].buffer.arg(self.sizes.weights),
            self.input.arg(self.sizes.input),
            self.output.arg(self.sizes.output),
        };
        if (self.config.async_invoke) {
            const api = self.callbacks.?;
            var desc: Descriptor = .{ .notification = 1, .job_id = 0, .cb = .{ .function = completed, .context = self } };
            self.callback_done.reset();
            if (api.remote_handle64_invoke_async(self.handle, &desc, product_sc, &args) != 0) return error.RpcFailure;
            // Only the owner waits with a deadline. The worker must not free
            // the job, unload the driver or touch DMA until actual completion.
            self.callback_done.waitUncancelable(self.sync.io());
            if (api.fastrpc_release_async_job(desc.job_id) != 0 or self.callback_result != 0) return error.RpcFailure;
        } else if (self.api.remote_handle64_invoke(self.handle, product_sc, &args) != 0) return error.RpcFailure;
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
                .clear => self.clear(),
            };
            self.done.set(io);
        }
        self.close_result = self.unload();
    }

    fn deadline(self: *Worker, cancel: ?*const workers.CancelToken) Io.Timeout {
        var duration = Io.Duration.fromMilliseconds(self.config.timeout_ms);
        if (cancel) |token| {
            if (token.deadline) |d| {
                const remaining = Io.Clock.awake.now(d.io).durationTo(d.at);
                duration.nanoseconds = @min(duration.nanoseconds, remaining.nanoseconds);
            }
        }
        return .{ .deadline = .fromNow(self.sync.io(), .{ .clock = .awake, .raw = duration }) };
    }
};

/// One owning instance per process. Do not copy an open backend. Calls are
/// synchronous; a timed-out session is quarantined, never reused or retried.
/// Weights are borrowed immutable identities: clear before mutating, unmapping
/// or recycling model storage. Scratch and caller output may be reused at once.
pub const Backend = struct {
    worker: ?*Worker = null,
    busy: Atomic(bool) = .init(false),

    pub fn open(config: Config) Error!Backend {
        if (!supported) return error.Unavailable;
        if (config.cache_bytes < page or config.cache_bytes > max_cache_bytes or
            config.timeout_ms == 0 or config.timeout_ms > 120_000) return error.InvalidShape;
        const w = try Worker.start(config);
        var self: Backend = .{ .worker = w };
        try self.waitDone(w.deadline(null), null);
        return self;
    }

    pub fn available(self: *const Backend) bool {
        return self.worker != null;
    }

    pub fn capabilities(self: *const Backend) ?Capabilities {
        return if (self.worker) |w| w.caps else null;
    }

    pub fn close(self: *Backend) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        const w = self.worker orelse return;
        self.worker = null;
        defer w.release();
        w.stop();
        w.finished.waitTimeout(w.sync.io(), w.deadline(null)) catch |err| return switch (err) {
            error.Timeout => error.RpcTimeout,
            error.Canceled => error.Cancelled,
        };
        return w.close_result;
    }

    fn abandon(self: *Backend) void {
        const w = self.worker.?;
        self.worker = null;
        w.stop();
        w.release();
    }

    fn waitDone(self: *Backend, timeout: Io.Timeout, cancel: ?*const workers.CancelToken) Error!void {
        const w = self.worker.?;
        errdefer self.abandon();
        w.done.waitTimeout(w.sync.io(), timeout) catch |err| {
            if (cancel) |token| try token.check();
            return switch (err) {
                error.Timeout => error.RpcTimeout,
                error.Canceled => error.Cancelled,
            };
        };
        w.done.reset();
        return w.response;
    }

    fn submit(self: *Backend, cmd: Worker.Command, timeout: Io.Timeout, cancel: ?*const workers.CancelToken) Error!void {
        const w = self.worker.?;
        if (cancel) |token| try token.check();
        if (timeout.toDurationFromNow(w.sync.io()).?.raw.nanoseconds <= 0) return error.RpcTimeout;
        w.command = cmd;
        w.ready.set(w.sync.io());
        try self.waitDone(timeout, cancel);
    }

    /// Keys include the source address, not the contents. Call clearWeights()
    /// before mutating, unmapping or recycling model storage between stages.
    pub fn clearWeights(self: *Backend) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        const w = self.worker orelse return error.Unavailable;
        try self.submit(.clear, w.deadline(null), null);
    }

    pub fn matvec(self: *Backend, weights: []const u8, input: []const f32, output: []f32) Error!void {
        return self.matmul(weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
    }

    pub fn matmul(self: *Backend, weights: []const u8, input: []const f32, output: []f32, shape: Shape) Error!void {
        return self.matmulCancelable(weights, input, output, shape, null);
    }

    pub fn matmulCancelable(self: *Backend, weights: []const u8, input: []const f32, output: []f32, shape: Shape, cancel: ?*const workers.CancelToken) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        if (cancel) |token| try token.check();
        const mode = if (self.worker) |w| w.config.mode else Mode.hvx128;
        const sizes = try Sizes.checked(weights, input, output, shape, mode);
        for (input) |x| if (!std.math.isFinite(x)) return error.NonFinite;
        const key = WeightKey.init(weights, shape);
        const cached = if (self.worker) |w| w.cache.find(key) else null;
        if (cached == null) try validateScales(weights);
        const w = self.worker orelse return error.Unavailable;
        if (std.mem.alignForward(usize, sizes.weights, page) > w.config.cache_bytes) return error.UnsupportedShape;
        const timeout = w.deadline(cancel);
        w.key = key;
        w.sizes = sizes;
        w.slot = cached;
        if (cached == null or w.input.bytes.len < sizes.input or w.output.bytes.len < sizes.output)
            try self.submit(.prepare, timeout, cancel);
        if (cached == null) packWeights(w.cache.entries[w.slot.?].buffer.bytes[0..sizes.weights], weights, mode);
        @memcpy(w.input.bytes[0..sizes.input], std.mem.sliceAsBytes(input));
        w.sequence +%= 1;
        w.request = .{
            .version = version,
            .flags = @backingInt(mode),
            .sequence = w.sequence,
            .m = @intCast(shape.m),
            .k = @intCast(shape.k),
            .n = @intCast(shape.n),
        };
        try self.submit(.invoke, timeout, cancel);
        if (cancel) |token| try token.check();
        const reply: *const Reply = @ptrCast(@alignCast(w.output.bytes.ptr));
        if (reply.version != version or reply.sequence != w.sequence or reply.flags != @backingInt(mode) or reply.status > 2) {
            self.abandon();
            return error.InvalidReply;
        }
        if (reply.status == 1) return error.NonFinite;
        if (reply.status == 2) return error.Unavailable;
        const results = std.mem.bytesAsSlice(f32, @as([]align(4) u8, @alignCast(w.output.bytes[@sizeOf(Reply)..sizes.output])));
        for (results) |value| if (!std.math.isFinite(value)) return error.NonFinite;
        @memcpy(output, results);
        if (cancel) |token| try token.check();
    }
};

test "invalid shapes, overlap and nonfinite source data fail before any DMA" {
    var backend: Backend = .{};
    var block: [34]u8 = @splat(0);
    var input: [32]f32 = @splat(1);
    var output = [_]f32{23};
    try std.testing.expectError(error.InvalidShape, backend.matvec(block[1..], &input, &output));
    try std.testing.expectError(error.InvalidShape, backend.matvec(&block, input[0..31], &output));
    try std.testing.expectError(error.Overflow, backend.matmul(&block, &input, &output, .{ .m = std.math.maxInt(usize), .k = 32, .n = 2 }));
    try std.testing.expectError(error.AliasedOutput, backend.matvec(&block, &input, input[31..]));
    try std.testing.expectError(error.AliasedOutput, backend.matvec(std.mem.asBytes(&input)[0..34], &input, input[0..1]));
    input[1] = std.math.nan(f32);
    try std.testing.expectError(error.NonFinite, backend.matvec(&block, &input, &output));
    input[1] = 1;
    block[1] = 0xfc;
    try std.testing.expectError(error.NonFinite, backend.matvec(&block, &input, &output));
    try std.testing.expectEqual(23.0, output[0]);
}

test "HVX block packing preserves little endian scales, signed codes and partial groups" {
    var storage: [1 + 5 * 34]u8 align(4) = undefined;
    const src = storage[1..];
    for ([_]u16{ 0x8000, 0xbc00, 1, 0x7bff, 0x3555 }, 0..) |scale, b| {
        std.mem.writeInt(u16, src[b * 34 ..][0..2], scale, .little);
        for (0..32) |i| src[b * 34 + 2 + i] = @truncate(128 + b * 32 + i);
    }
    var dst: [266]u8 align(128) = undefined;
    packWeights(&dst, src, .hvx128);
    for (0..5) |b| {
        try std.testing.expectEqualSlices(u8, src[b * 34 ..][0..2], dst[256 + b * 2 ..][0..2]);
        for (0..32) |i| try std.testing.expectEqual(src[b * 34 + 2 + i], dst[b / 4 * 128 + i * 4 + b % 4]);
    }
    for (0..32) |i| try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0 }, dst[129 + i * 4 ..][0..3]);
}

test "weight identity includes both matrix axes but not batch width" {
    const data: [68]u8 = @splat(0);
    var other: [68]u8 = @splat(0);
    other[0] = 1;
    const s: Shape = .{ .m = 2, .k = 32, .n = 1 };
    const key = WeightKey.init(&data, s);
    try std.testing.expect(key.eql(WeightKey.init(&data, .{ .m = 2, .k = 32, .n = 7 })));
    try std.testing.expect(!key.eql(WeightKey.init(&data, .{ .m = 1, .k = 64, .n = 1 })));
    try std.testing.expect(!key.eql(WeightKey.init(&other, s)));
}
