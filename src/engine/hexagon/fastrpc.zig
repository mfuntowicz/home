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
pub const native_block_bytes = 36;
pub const native_max_tokens = 16;
pub const max_native_input = 4 << 20;
pub const Config = struct {
    mode: Mode = .hvx128,
    /// LRU budget for up to 256 packed DMA buffers, charged in 4 KiB pages.
    /// Default covers the pinned Q8_0 text working set, including the
    /// 281.25 MiB HVX-packed 128000x2048 output projection. Each matrix is limited to
    /// 512 MiB. This is not a reservation: the DMA heap or cDSP session may
    /// run out sooner, especially with static maps. Input/output scratch is
    /// separate from this budget.
    cache_bytes: usize = 2048 << 20,
    timeout_ms: u32 = 5000,
    /// Require persistent STATIC mappings for both weights and I/O scratch.
    pre_map: bool = false,
    /// Use native callback jobs only on drivers advertising async support.
    async_invoke: bool = false,
    /// cDSP threads including the RPC thread. Auto (0) uses the advertised
    /// HVX128 unit count clamped to 1..4. Explicit counts over the device
    /// limit return UnsupportedShape; counts above 4 return InvalidShape
    /// before opening. Scalar mode always uses one thread.
    threads: u8 = 0,
};

const max_threads = 4;

fn resolveThreads(requested: u8, mode: Mode, hvx_units: u32) Error!u8 {
    if (requested > max_threads) return error.InvalidShape;
    if (mode == .scalar) return 1;
    if (requested == 0) return @intCast(std.math.clamp(hvx_units, 1, max_threads));
    if (requested > hvx_units) return error.UnsupportedShape;
    return requested;
}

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
const resident_sc = 0x03030200;
const drain_sc = 0x04010100;
const resident_id = 0x34534552;
const guard_bytes = 128;
const version = 4;
const max_weights = 512 << 20;
const max_floats = 16 << 20;
const max_macs = 1 << 32;
const page = 4096;
const hvx_tile_bytes = 9 * 128;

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
    threads: u32,
};
const Reply = extern struct { version: u32, flags: u32, sequence: u32, status: u32 };
const ResidentRequest = extern struct {
    epoch: u64,
    generation: u64,
    product: Request,
    peek_rc: u32,
    peek_count: u32,
    faults: u32,
};
const sleeping = 1;
const reader_failed = 3;
const lost = 4;
const stopped = 6;
const Report = extern struct {
    epoch: u64,
    submitted: u64,
    executions: u64,
    completed: u64,
    wakes: u64,
    peek_attempts: u64,
    peek_errors: u64,
    stale_rejected: u64,
    kernel_id: u32,
    tid: u32,
    starts: u32,
    last_peek_rc: u32,
    held_resources: u32,
    guard_bad: u32,
    phase: u32,
    sequence: u32,
};

pub const ReaderFault = struct {
    peek_rc: u32 = 0,
    count: u32 = 0,
    stale: bool = false,
    lose: bool = false,
};

pub const ResidentStats = struct {
    epoch: u64 = 0,
    submitted: u64 = 0,
    executions: u64 = 0,
    completed: u64 = 0,
    failed: u64 = 0,
    wakes: u64 = 0,
    peek_attempts: u64 = 0,
    peek_errors: u64 = 0,
    stale_rejected: u64 = 0,
    kernel_id: u32 = 0,
    tid: u32 = 0,
    starts: u32 = 0,
    last_peek_rc: u32 = 0,
    held_resources: u32 = 0,
    guard_bad: u32 = 0,
    slots: u32 = 0,
    quarantined: u32 = 0,
    sleeping: bool = false,
    reader_lost: bool = false,
    teardown_confirmed: bool = false,
};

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
    if (@sizeOf(Request) != 28 or @sizeOf(Reply) != 16 or
        @sizeOf(ResidentRequest) != 56 or @offsetOf(ResidentRequest, "peek_rc") != 44 or
        @sizeOf(Report) != 96 or @offsetOf(Report, "phase") != 88 or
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

    fn tiledBytes(s: Shape) usize {
        return (std.mem.alignForward(usize, s.m, 32) / 32) * (s.k / 32) * hvx_tile_bytes;
    }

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
        const bytes = if (mode == .scalar) w else tiledBytes(s);
        if (bytes > max_weights) return error.UnsupportedShape;
        return .{ .weights = bytes, .input = x * 4, .output = @sizeOf(Reply) + y * 4 };
    }

    fn checkedNative(weights: []const u8, input: []const u8, output: []f32, s: Shape) Error!Sizes {
        if (s.m == 0 or s.k == 0 or s.k % 32 != 0) return error.InvalidShape;
        const w = try std.math.mul(usize, s.m, try Q8.rowBytes(s.k));
        const input_bytes = try nativeInputBytes(s.k, s.n);
        // The native byte limit also bounds K*N, since 32 elements take
        // 36 bytes. nativeInputBytes has already enforced it.
        comptime std.debug.assert(max_native_input <= max_floats);
        const y = try std.math.mul(usize, s.m, s.n);
        const macs = try std.math.mul(usize, y, s.k);

        if (weights.len != w or input.len != input_bytes or output.len != y) return error.InvalidShape;
        if (w > max_weights or y > max_floats or @as(u64, macs) > max_macs)
            return error.UnsupportedShape;
        try quant.disjoint(output, weights);
        try quant.disjoint(output, input);
        const bytes = tiledBytes(s);
        if (bytes > max_weights) return error.UnsupportedShape;
        return .{ .weights = bytes, .input = input_bytes, .output = @sizeOf(Reply) + y * 4 };
    }
};

fn validateScales(src: []const u8) Error!void {
    var i: usize = 1;
    while (i < src.len) : (i += Q8.block_bytes) {
        if (src[i] & 0x7c == 0x7c) return error.NonFinite;
    }
}

// Keep validation separate from the final copy: never publish partial
// caller output on a bad reply. NaNs and infinities have larger absolute
// IEEE bit patterns than every finite value, including subnormals.
fn validateFloats(values: []const f32) Error!void {
    const U = @Vector(4, u32);
    var peak: U = @splat(0);
    var i: usize = 0;
    while (i + 4 <= values.len) : (i += 4) {
        const v: @Vector(4, f32) = values[i..][0..4].*;
        peak = @max(peak, @as(U, @bitCast(v)) & @as(U, @splat(0x7fff_ffff)));
    }
    if (@reduce(.Max, peak) >= 0x7f80_0000) return error.NonFinite;
    for (values[i..]) |x| if (!std.math.isFinite(x)) return error.NonFinite;
}

fn validateNativeScales(input: []const u8) Error!void {
    var peak: u32 = 0;
    var offset: usize = native_block_bytes - @sizeOf(f32);
    while (offset < input.len) : (offset += native_block_bytes) {
        const bits = std.mem.readInt(u32, input[offset..][0..@sizeOf(f32)], .little);
        peak = @max(peak, bits & 0x7fff_ffff);
    }
    if (peak >= 0x7f80_0000) return error.NonFinite;
}

// Transpose four source rows at a time into contiguous 16-byte writes.
// Each word is four opaque signed codes; no arithmetic or alignment
// assumption on the possibly unaligned GGUF source. Decode and prefill
// share these exact tiles, even across a strict/native mode change.
fn packWeightQuad(tile: *[hvx_tile_bytes]u8, lane: usize, src: []const u8, stride: usize) void {
    const Words = @Vector(4, u32);
    const lo = @Vector(4, i32){ 0, -1, 1, -2 };
    const hi = @Vector(4, i32){ 2, -3, 3, -4 };
    var codes: [4][2]Words = undefined;
    inline for (0..4) |j| {
        const block = src[j * stride ..][0..Q8.block_bytes];
        const d: f32 = @floatCast(@as(f16, @bitCast(std.mem.readInt(u16, block[0..2], .little))));
        std.mem.writeInt(u32, tile[(lane + j) * 4 ..][0..4], @bitCast(d), .little);
        codes[j][0] = @bitCast(block[2..18].*);
        codes[j][1] = @bitCast(block[18..34].*);
    }
    inline for (0..2) |part| {
        const ac0 = @shuffle(u32, codes[0][part], codes[2][part], lo);
        const ac1 = @shuffle(u32, codes[0][part], codes[2][part], hi);
        const bd0 = @shuffle(u32, codes[1][part], codes[3][part], lo);
        const bd1 = @shuffle(u32, codes[1][part], codes[3][part], hi);
        const columns = [4]Words{
            @shuffle(u32, ac0, bd0, lo), @shuffle(u32, ac0, bd0, hi),
            @shuffle(u32, ac1, bd1, lo), @shuffle(u32, ac1, bd1, hi),
        };
        inline for (columns, 0..) |words, i| {
            const offset = (1 + 4 * part + i) * 128 + lane * 4;
            tile[offset..][0..16].* = @bitCast(words);
        }
    }
}

fn packWeights(dst: []u8, src: []const u8, s: Shape, mode: Mode) void {
    if (mode == .scalar) {
        @memcpy(dst, src);
        return;
    }
    const blocks = s.k / 32;
    const stride = blocks * Q8.block_bytes;
    var row: usize = 0;
    while (row < s.m) : (row += 32) {
        const count: usize = @min(32, s.m - row);
        for (0..blocks) |b| {
            const tile = dst[(row / 32 * blocks + b) * hvx_tile_bytes ..][0..hvx_tile_bytes];
            const start = row * stride + b * Q8.block_bytes;
            var lane: usize = 0;
            while (lane + 4 <= count) : (lane += 4)
                packWeightQuad(tile, lane, src[start + lane * stride ..], stride);
            for (lane..count) |j| {
                const block = src[start + j * stride ..][0..Q8.block_bytes];
                const d: f32 = @floatCast(@as(f16, @bitCast(std.mem.readInt(u16, block[0..2], .little))));
                std.mem.writeInt(u32, tile[j * 4 ..][0..4], @bitCast(d), .little);
                inline for (0..8) |i| {
                    tile[(i + 1) * 128 + j * 4 ..][0..4].* = block[2 + 4 * i ..][0..4].*;
                }
            }
            if (count < 32) {
                inline for (0..9) |v| @memset(tile[v * 128 + count * 4 ..][0 .. (32 - count) * 4], 0);
            }
        }
    }
}

pub fn nativeInputBytes(k: usize, n: usize) Error!usize {
    if (k == 0 or k % 32 != 0 or n == 0 or n > native_max_tokens) return error.InvalidShape;
    const bytes = try std.math.mul(usize, try std.math.mul(usize, k / 32, n), native_block_bytes);
    if (bytes > max_native_input) return error.UnsupportedShape;
    return bytes;
}

/// Pack a token-major `input[n, k]` activation matrix into DSP-native Q8
/// blocks. The destination is block-major and token-minor: each 36-byte
/// block holds 32 signed codes in K order followed by a little-endian f32
/// activation scale.
pub fn packNativeInput(input: []const f32, n: usize, dst: []u8) Error!void {
    if (n == 0 or n > native_max_tokens) return error.InvalidShape;
    if (input.len % n != 0) return error.InvalidShape;
    const k = input.len / n;
    if (dst.len != try nativeInputBytes(k, n)) return error.InvalidShape;
    const blocks = k / 32;
    for (0..blocks) |b| {
        for (0..n) |t| {
            const activation = try quant.Activation.pack(input[t * k + b * 32 ..][0..32]);
            const out = dst[(b * n + t) * native_block_bytes ..][0..native_block_bytes];
            @memcpy(out[0..32], std.mem.asBytes(&activation.codes));
            std.mem.writeInt(u32, out[32..][0..4], @bitCast(activation.d), .little);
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
            // STATIC (0) retains FastRPC's normal buffer translation and
            // cache maintenance. Do not use delayed/no-map modes with
            // pointer arguments, or force persistent maps on small PDs.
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
        try self.unmap(w);
        self.free(w);
        try self.allocate(w, size, w.config.pre_map);
    }

    fn arg(self: Buffer, size: usize) RemoteArg {
        return .{ .buf = .{ .pv = self.bytes.ptr, .nLen = size } };
    }
};

const Cache = struct {
    const Entry = struct { key: WeightKey, buffer: Buffer, stamp: u64 };
    entries: [256]Entry = undefined,
    count: usize = 0,
    next: usize = 0,
    clock: u64 = 0,
    bytes: usize = 0,

    fn touch(self: *Cache, slot: usize) void {
        self.clock +%= 1;
        self.entries[slot].stamp = self.clock;
        self.next = if (slot + 1 < self.count) slot + 1 else 0;
    }

    fn find(self: *Cache, key: WeightKey) ?usize {
        // Decode revisits the same projections in insertion order. Predict
        // the next slot, without assuming that order after an eviction.
        var i = self.next;
        for (0..self.count) |_| {
            if (self.entries[i].key.eql(key)) {
                self.touch(i);
                return i;
            }
            i = if (i + 1 < self.count) i + 1 else 0;
        }
        return null;
    }

    fn oldest(self: *const Cache) usize {
        var index: usize = 0;
        for (self.entries[0..self.count], 0..) |entry, i| {
            if (self.clock -% entry.stamp > self.clock -% self.entries[index].stamp) index = i;
        }
        return index;
    }

    fn evict(self: *Cache, w: *Worker, index: usize) Error!void {
        const buf = &self.entries[index].buffer;
        try buf.unmap(w);
        self.bytes -= buf.bytes.len;
        buf.free(w);
        self.count -= 1;
        if (index != self.count) self.entries[index] = self.entries[self.count];
        self.next = 0;
    }

    fn insert(self: *Cache, w: *Worker, key: WeightKey, size: usize) Error!usize {
        const len = std.mem.alignForward(usize, size, page);
        // matmulCancelable checks the page-rounded matrix fits before DMA.
        // Subtract first so the admission check cannot overflow.
        const remaining = w.config.cache_bytes - len;
        while (self.count == self.entries.len or self.bytes > remaining) {
            const victim = self.oldest();
            if (self.entries[victim].buffer.bytes.len == len) {
                // Keep the evicted page span and its STATIC mapping. The
                // previous invocation has drained, and the owner repacks
                // every wire byte (including padding) before submission.
                self.entries[victim].key = key;
                self.touch(victim);
                return victim;
            }
            try self.evict(w, victim);
        }
        const slot = self.count;
        var buffer: Buffer = .{};
        try buffer.allocate(w, len, w.config.pre_map);
        self.entries[slot] = .{ .key = key, .buffer = buffer, .stamp = undefined };
        self.bytes += len;
        self.count += 1;
        self.touch(slot);
        return slot;
    }
};

// A single worker owns the entire lifetime of the driver's blocking calls,
// including setup and teardown. No caller slice or Io survives a timeout.
// The process-wide lease also bounds a stuck driver to one worker and one
// cache: a late completion must drain and close before another open succeeds.
var claimed: Atomic(bool) = .init(false);
var last_epoch: u64 = 0; // protected by the process lease
const Worker = struct {
    const Command = enum { prepare, invoke, resident, clear };
    epoch: u64,
    resident_request: ResidentRequest = undefined,
    report: Report = undefined,
    reader_lost: Atomic(bool) = .init(false),
    resident_state: enum { none, unacknowledged, active } = .none,
    pinned: bool = false,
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
    effective_threads: u8 = undefined,
    handle: u64 = 0,
    cache: Cache = .{},
    input: Buffer = .{},
    initialized_input: usize = 0,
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
        last_epoch = try std.math.add(u64, last_epoch, 1);
        w.* = .{ .config = config, .epoch = last_epoch };
        // Match threadpool: the benchmark binary's static TLS exceeds 512 KiB.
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
        if (!self.caps.unsigned_pd or (self.config.async_invoke and !self.caps.async_invoke) or
            (self.config.pre_map and !self.caps.static_mapping)) return error.Unavailable;
        self.effective_threads = try resolveThreads(self.config.threads, self.config.mode, self.caps.hvx128_units);
        // An explicit over-cap request fails above, even for zero units.
        // Auto cannot enable HVX on a device with no advertised support.
        if (self.config.mode == .hvx128 and self.caps.hvx128_units == 0) return error.Unavailable;
        if (self.api.remote_handle64_open(uri, &self.handle) != 0) return error.Unavailable;
    }

    fn drain(self: *Worker) Error!void {
        var args = [_]RemoteArg{
            .{ .buf = .{ .pv = &self.epoch, .nLen = @sizeOf(u64) } },
            .{ .buf = .{ .pv = &self.report, .nLen = @sizeOf(Report) } },
        };
        if (self.api.remote_handle64_invoke(self.handle, drain_sc, &args) != 0) return error.RpcFailure;
        const ack = &self.report;
        if (ack.epoch != self.epoch or ack.phase != stopped or ack.held_resources != 0)
            return error.InvalidReply;
    }

    fn freeBuffers(self: *Worker) void {
        for (self.cache.entries[0..self.cache.count]) |*entry| entry.buffer.free(self);
        self.input.free(self);
        self.output.free(self);
        self.lib.close();
    }

    fn unload(self: *Worker) Error!void {
        // Never unload executable code, unmap DMA or grant a new lease on
        // an ambiguous resident teardown. At most this one owner is pinned.
        if (self.resident_state == .unacknowledged) {
            // First invoke failed: even support for the drain method is
            // unknown. Require actual session close before touching mappings.
            if (self.api.remote_handle64_close(self.handle) != 0) {
                self.pinned = true;
                return error.RpcFailure;
            }
            return self.freeBuffers();
        }
        if (self.resident_state == .active) self.drain() catch |err| {
            self.pinned = true;
            return err;
        };
        var failed = false;
        self.input.unmap(self) catch {
            failed = true;
        };
        self.output.unmap(self) catch {
            failed = true;
        };
        for (self.cache.entries[0..self.cache.count]) |*entry| {
            entry.buffer.unmap(self) catch {
                failed = true;
            };
        }
        // Session teardown also removes any mapping the driver did not unmap.
        if (self.api.remote_handle64_close(self.handle) != 0) failed = true;
        self.freeBuffers();
        if (failed) return error.RpcFailure;
    }

    fn prepare(self: *Worker) Error!void {
        if (self.input.bytes.len < self.sizes.input) self.initialized_input = 0;
        try self.input.grow(self, self.sizes.input);
        try self.output.grow(self, self.sizes.output);
        if (self.slot == null) self.slot = try self.cache.insert(self, self.key, self.sizes.weights);
    }

    fn clear(self: *Worker) Error!void {
        while (self.cache.count != 0) try self.cache.evict(self, self.cache.count - 1);
    }

    fn completed(_: u64, ctx: *anyopaque, result: c_int) callconv(.c) void {
        const w: *Worker = @ptrCast(@alignCast(ctx));
        w.callback_result = result;
        w.callback_done.set(w.sync.io());
    }

    fn invoke(self: *Worker, resident: bool) Error!void {
        var args = [_]RemoteArg{
            .{ .buf = .{ .pv = &self.request, .nLen = @sizeOf(Request) } },
            self.cache.entries[self.slot.?].buffer.arg(self.sizes.weights),
            self.input.arg(self.sizes.input),
            self.output.arg(self.sizes.output),
            undefined,
        };
        const method: u32 = if (resident) resident_sc else product_sc;
        if (resident) {
            if (self.resident_state == .none) self.resident_state = .unacknowledged;
            self.report.phase = 0;
            args[0] = .{ .buf = .{ .pv = &self.resident_request, .nLen = @sizeOf(ResidentRequest) } };
            args[4] = .{ .buf = .{ .pv = &self.report, .nLen = @sizeOf(Report) } };
        }
        if (self.config.async_invoke) {
            const api = self.callbacks.?;
            var desc: Descriptor = .{ .notification = 1, .job_id = 0, .cb = .{ .function = completed, .context = self } };
            self.callback_done.reset();
            if (api.remote_handle64_invoke_async(self.handle, &desc, method, &args) != 0) return error.RpcFailure;
            // Only the owner waits with a deadline. The worker must not free
            // the job, unload the driver or touch DMA until actual completion.
            self.callback_done.waitUncancelable(self.sync.io());
            if (api.fastrpc_release_async_job(desc.job_id) != 0 or self.callback_result != 0) return error.RpcFailure;
        } else if (self.api.remote_handle64_invoke(self.handle, method, &args) != 0) return error.RpcFailure;
        if (resident) {
            self.resident_state = .active;
            if (self.report.phase == lost) self.reader_lost.store(true, .release);
        }
    }

    fn run(self: *Worker) void {
        const io = self.sync.io();
        defer if (!self.pinned) self.release();
        defer {
            if (!self.pinned) claimed.store(false, .release);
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
                .invoke, .resident => self.invoke(self.command == .resident),
                .clear => self.clear(),
            };
            // A reader-exit notification publishes telemetry only. There
            // is no completion to signal and no safe way to replay the job.
            // Sleep until close; the owner's own deadline/cancel still runs.
            if (self.reader_lost.load(.acquire)) continue;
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
    retired: ?*Worker = null,
    stats: ResidentStats = .{},
    fault: ReaderFault = .{},

    pub fn open(config: Config) Error!Backend {
        if (config.threads > max_threads) return error.InvalidShape;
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

    pub fn supportsNative(self: *const Backend) bool {
        return if (self.worker) |w| w.config.mode != .scalar else true;
    }

    /// Effective cDSP HVX worker count resolved from Config.threads once
    /// capabilities loaded: 1..4 for an open backend (scalar resolves to 1),
    /// or 0 when no backend is open. The DSP may use fewer workers for
    /// small products or underfilled 32-row tile grids.
    pub fn effectiveThreads(self: *const Backend) u8 {
        return if (self.worker) |w| w.effective_threads else 0;
    }

    pub fn close(self: *Backend) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        const w = self.worker orelse self.retired orelse return;
        self.retired = null;
        self.worker = null;
        defer w.release();
        w.stop();
        w.finished.waitTimeout(w.sync.io(), w.deadline(null)) catch |err| return switch (err) {
            error.Timeout => error.RpcTimeout,
            error.Canceled => error.Cancelled,
        };
        try w.close_result;
        self.stats.teardown_confirmed = true;
        self.stats.slots = 0;
        self.stats.quarantined = 0;
        self.stats.sleeping = false;
        if (w.resident_state == .active) {
            self.stats.held_resources = w.report.held_resources;
            self.stats.guard_bad = @max(self.stats.guard_bad, w.report.guard_bad);
        }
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
        return waitResponse(w, timeout, cancel);
    }

    fn waitResponse(w: *Worker, timeout: Io.Timeout, cancel: ?*const workers.CancelToken) Error!void {
        const io = w.sync.io();
        while (true) {
            // A cancellation flag cannot wake a blocking FastRPC call. Only
            // cancellable callers need a bounded poll; leave DMA with the
            // quarantined worker until the real invocation has drained.
            const poll = cancel != null and timeout.toDurationFromNow(io).?.raw.nanoseconds > 2_000_000;
            const interval: Io.Timeout = if (poll)
                .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(2) } }
            else
                timeout;
            w.done.waitTimeout(io, interval) catch |err| {
                if (cancel) |token| try token.check();
                if (err == error.Canceled) return error.Cancelled;
                if (poll) {
                    if (timeout.toDurationFromNow(io).?.raw.nanoseconds <= 0) return error.RpcTimeout;
                    continue;
                }
                return error.RpcTimeout;
            };
            break;
        }
        w.done.reset();
        return w.response;
    }

    /// Local owner snapshot; reading it never wakes the device.
    pub fn residentStats(self: *const Backend) ResidentStats {
        return self.stats;
    }

    /// One diagnostic injection, consumed only by the next accepted
    /// resident submission. It cannot change a production inference call.
    pub fn injectReaderFault(self: *Backend, fault: ReaderFault) Error!void {
        if (!builtin.is_test) return error.Unavailable;
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        const w = self.worker orelse return error.Unavailable;
        if (w.config.mode != .hvx128) return error.Unavailable;
        if (self.fault.lose or self.fault.count != 0 or self.fault.stale) return error.Busy;
        if ((fault.lose and (fault.count != 0 or fault.stale)) or
            (fault.stale and self.stats.completed == 0) or
            (if (fault.count == 0) fault.peek_rc != 0 else fault.peek_rc != 0x2f and fault.peek_rc != 0x8000042f))
            return error.InvalidShape;
        self.fault = fault;
    }

    fn quarantine(self: *Backend) void {
        self.retired = self.worker;
        self.worker = null;
        self.stats.failed += 1;
        self.stats.slots = 1;
        self.stats.quarantined = 1;
        self.stats.sleeping = false;
    }

    fn snapshot(self: *Backend, w: *const Worker) Error!void {
        const r = &w.report;
        if (r.epoch != w.epoch or r.submitted != self.stats.submitted or r.sequence != w.sequence or
            r.starts != 1 or r.tid == 0 or (self.stats.tid != 0 and self.stats.tid != r.tid) or
            r.wakes != r.submitted) return error.InvalidReply;
        self.stats = .{
            .epoch = r.epoch,
            .submitted = r.submitted,
            .executions = r.executions,
            .completed = r.completed,
            .wakes = r.wakes,
            .peek_attempts = r.peek_attempts,
            .peek_errors = r.peek_errors,
            .stale_rejected = r.stale_rejected,
            .kernel_id = r.kernel_id,
            .tid = r.tid,
            .starts = r.starts,
            .last_peek_rc = r.last_peek_rc,
            .held_resources = r.held_resources,
            .guard_bad = r.guard_bad,
            .sleeping = r.phase == sleeping,
            .reader_lost = r.phase == lost,
        };
    }

    fn waitResident(self: *Backend, w: *Worker, timeout: Io.Timeout, cancel: ?*const workers.CancelToken) Error!void {
        self.stats.submitted = w.resident_request.generation;
        self.fault = .{};
        errdefer self.quarantine();
        waitResponse(w, timeout, cancel) catch |err| {
            // No reads of a potentially live DMA reply on a timeout. The
            // worker publishes a lost-reader snapshot only after RPC return.
            if (w.reader_lost.load(.acquire)) try self.snapshot(w);
            return err;
        };
        try self.snapshot(w);
        const r = &w.report;
        if (r.phase == reader_failed) return error.RpcFailure;
        if (r.phase != sleeping or r.kernel_id != resident_id or r.held_resources != 0 or
            r.guard_bad != 0 or r.executions != r.submitted or r.completed != r.submitted)
            return error.InvalidReply;
        const bytes = w.output.bytes[0..w.sizes.output];
        if (!std.mem.allEqual(u8, bytes[@sizeOf(Reply)..][0..guard_bytes], 0xa5) or
            !std.mem.allEqual(u8, bytes[bytes.len - guard_bytes ..], 0xa5))
        {
            self.stats.guard_bad += 1;
            return error.InvalidReply;
        }
    }

    fn submit(self: *Backend, cmd: Worker.Command, timeout: Io.Timeout, cancel: ?*const workers.CancelToken) Error!void {
        const w = self.worker.?;
        if (cancel) |token| try token.check();
        if (timeout.toDurationFromNow(w.sync.io()).?.raw.nanoseconds <= 0) return error.RpcTimeout;
        w.command = cmd;
        w.ready.set(w.sync.io());
        if (cmd == .resident) return self.waitResident(w, timeout, cancel);
        try self.waitDone(timeout, cancel);
    }

    /// Keys include the source address, not the contents. Call clearWeights()
    /// before mutating, unmapping or recycling model storage between stages.
    pub fn clearWeights(self: *Backend) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        const w = self.worker orelse return error.Unavailable;
        if (w.cache.count == 0) return;
        try self.submit(.clear, w.deadline(null), null);
    }

    pub fn matvec(self: *Backend, weights: []const u8, input: []const f32, output: []f32) Error!void {
        return self.matmul(weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
    }

    pub fn matmul(self: *Backend, weights: []const u8, input: []const f32, output: []f32, shape: Shape) Error!void {
        return self.matmulCancelable(weights, input, output, shape, null);
    }

    pub fn matmulCancelable(self: *Backend, weights: []const u8, input: []const f32, output: []f32, shape: Shape, cancel: ?*const workers.CancelToken) Error!void {
        return self.strictProduct(weights, input, output, shape, cancel, false);
    }

    /// Explicit single-reader strict HVX route. The configured thread count
    /// is a ceiling; no per-product helper or scalar fallback is used.
    pub fn matmulResidentCancelable(self: *Backend, weights: []const u8, input: []const f32, output: []f32, shape: Shape, cancel: ?*const workers.CancelToken) Error!void {
        return self.strictProduct(weights, input, output, shape, cancel, true);
    }

    fn strictProduct(self: *Backend, weights: []const u8, input: []const f32, output: []f32, shape: Shape, cancel: ?*const workers.CancelToken, resident: bool) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        if (cancel) |token| try token.check();
        const mode = if (self.worker) |w| w.config.mode else Mode.hvx128;
        if (resident and mode != .hvx128) return error.Unavailable;
        var sizes = try Sizes.checked(weights, input, output, shape, mode);
        if (resident) sizes.output += 2 * guard_bytes;
        try validateFloats(input);
        try self.product(weights, std.mem.sliceAsBytes(input), output, shape, sizes, @backingInt(mode), cancel, resident);
    }

    pub fn matmulNativeCancelable(self: *Backend, weights: []const u8, input: []const u8, output: []f32, shape: Shape, cancel: ?*const workers.CancelToken) Error!void {
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
        defer self.busy.store(false, .release);
        if (cancel) |token| try token.check();
        const mode = if (self.worker) |w| w.config.mode else Mode.hvx128;
        if (mode == .scalar or shape.n < 1 or shape.n > native_max_tokens) return error.UnsupportedShape;
        const sizes = try Sizes.checkedNative(weights, input, output, shape);
        try validateNativeScales(input);
        try self.product(weights, input, output, shape, sizes, 2, cancel, false);
    }

    fn product(self: *Backend, weights: []const u8, input: []const u8, output: []f32, shape: Shape, sizes: Sizes, flags: u32, cancel: ?*const workers.CancelToken, resident: bool) Error!void {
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
        if (cached == null) packWeights(w.cache.entries[w.slot.?].buffer.bytes[0..sizes.weights], weights, shape, w.config.mode);
        // Q/K/V and paired FFN projections can share activations, but
        // callers may recycle the same address for new values. Compare
        // the actual validated bytes, never borrow a caller pointer or
        // read uninitialized pages after a scratch allocation.
        const dma_input = w.input.bytes[0..sizes.input];
        if (w.initialized_input != sizes.input or !std.mem.eql(u8, dma_input, input)) {
            @memcpy(dma_input, input);
            w.initialized_input = sizes.input;
        }
        w.sequence +%= 1;
        w.request = .{
            .version = version,
            .flags = flags,
            .sequence = w.sequence,
            .m = @intCast(shape.m),
            .k = @intCast(shape.k),
            .n = @intCast(shape.n),
            .threads = if (resident) 1 else w.effective_threads,
        };
        if (resident) {
            w.resident_request = .{
                .epoch = w.epoch,
                .generation = try std.math.add(u64, self.stats.submitted, 1),
                .product = w.request,
                .peek_rc = self.fault.peek_rc,
                .peek_count = self.fault.count,
                .faults = @as(u32, @intFromBool(self.fault.stale)) | (@as(u32, @intFromBool(self.fault.lose)) << 1),
            };
        }
        try self.submit(if (resident) .resident else .invoke, timeout, cancel);
        if (cancel) |token| try token.check();
        const reply: *const Reply = @ptrCast(@alignCast(w.output.bytes.ptr));
        if (reply.version != version or reply.sequence != w.sequence or reply.flags != flags or reply.status > 2) {
            if (resident) self.quarantine() else self.abandon();
            return error.InvalidReply;
        }
        if (reply.status == 1) return error.NonFinite;
        if (reply.status == 2) return error.Unavailable;
        const guard: usize = if (resident) guard_bytes else 0;
        const results = std.mem.bytesAsSlice(f32, @as([]align(4) u8, @alignCast(w.output.bytes[@sizeOf(Reply) + guard .. sizes.output - guard])));
        try validateFloats(results);
        if (resident) if (cancel) |token| try token.check();
        @memcpy(output, results);
        if (!resident) if (cancel) |token| try token.check();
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

test "HVX tiles preserve scale bits, signed codes, K order and partial rows" {
    const shape = Shape{ .m = 35, .k = 64, .n = 1 };
    var storage: [1 + 70 * 34]u8 align(4) = undefined;
    const src = storage[1..];
    const scales = [_]u16{ 0x8000, 0xbc00, 1, 0x7bff, 0x3555 };
    for (0..70) |b| {
        std.mem.writeInt(u16, src[b * 34 ..][0..2], scales[b % scales.len], .little);
        for (0..32) |i| src[b * 34 + 2 + i] = @truncate(128 + b * 31 + i);
    }
    var dst: [4 * 1152]u8 align(128) = @splat(0xa5);
    packWeights(&dst, src, shape, .hvx128);
    for (0..64) |r| {
        for (0..2) |k| {
            const offset = (r / 32 * 2 + k) * 1152 + r % 32 * 4;
            const b = r * 2 + k;
            const d: f32 = if (r < shape.m) @floatCast(@as(f16, @bitCast(scales[b % scales.len]))) else 0;
            try std.testing.expectEqual(@as(u32, @bitCast(d)), std.mem.readInt(u32, dst[offset..][0..4], .little));
            for (0..32) |i| {
                const code = if (r < shape.m) src[b * 34 + 2 + i] else 0;
                try std.testing.expectEqual(code, dst[offset + 128 * (1 + i / 4) + i % 4]);
            }
        }
    }
}

test "optional cDSP HVX exact matvec and batched products across tiles" {
    if (!supported) return error.SkipZigTest;
    const mapping = std.testing.environ.getPosix("HOME_TEST_HVX") orelse return error.SkipZigTest;
    var backend = try Backend.open(.{ .pre_map = std.mem.eql(u8, mapping, "static") });
    errdefer backend.close() catch {};
    var w: [35 * 68]u8 = undefined;
    for (0..70) |b| {
        const scales = [_]u16{ 0x8000, 0xbc00, 1, 0x7bff, 0x3555 };
        std.mem.writeInt(u16, w[b * 34 ..][0..2], scales[b % scales.len], .little);
        for (0..32) |i| w[b * 34 + 2 + i] = @truncate(128 + b * 31 + i);
    }
    errdefer backend.clearWeights() catch {};
    inline for (.{ 1, 5 }) |n| {
        var x: [64 * n]f32 = undefined;
        for (&x, 0..) |*v, i| v.* = (@as(f32, @floatFromInt(i % 23)) - 11) / 17;
        var y: [35 * n]f32 = undefined;
        try backend.matmul(&w, &x, &y, .{ .m = 35, .k = 64, .n = n });
        for (y, 0..) |v, i| {
            const row = w[i / n * 68 ..][0..68];
            try std.testing.expectEqual(try strictDot(row, &x, i % n, n), v);
        }
    }
    try backend.clearWeights();
    try backend.close();
}

test "packNativeInput packs block-major token-minor Q8 activation blocks" {
    const k = 64;
    inline for (.{ 1, 5, 9, 16 }) |n| {
        var input: [k * n]f32 = undefined;
        for (0..n) |t| {
            for (0..k) |i| {
                const raw: f32 = @floatFromInt(@as(i32, @intCast((i * 17 + t * 29) % 53)) - 26);
                input[t * k + i] = if (t == 0 and i < 32) 0 else if ((i + t) % 3 == 0) -raw / 7.0 else raw / 5.0;
            }
        }
        const bytes = try nativeInputBytes(k, n);
        try std.testing.expectEqual((k / 32) * n * native_block_bytes, bytes);
        var dst: [k / 32 * n * native_block_bytes]u8 align(4) = undefined;
        try packNativeInput(&input, n, dst[0..]);
        for (0..k / 32) |b| {
            for (0..n) |t| {
                var block: [32]f32 = undefined;
                for (0..32) |i| block[i] = input[t * k + b * 32 + i];
                const expected = try quant.Activation.pack(&block);
                const offset = (b * n + t) * native_block_bytes;
                inline for (0..16) |i| {
                    try std.testing.expectEqual(expected.codes[0][i], @as(i8, @bitCast(dst[offset + i])));
                    try std.testing.expectEqual(expected.codes[1][i], @as(i8, @bitCast(dst[offset + 16 + i])));
                }
                try std.testing.expectEqual(@as(u32, @bitCast(expected.d)), std.mem.readInt(u32, dst[offset + 32 ..][0..4], .little));
            }
        }
        input[0] = std.math.nan(f32);
        try std.testing.expectError(error.NonFinite, packNativeInput(&input, n, dst[0..]));
        input[0] = -std.math.inf(f32);
        try std.testing.expectError(error.NonFinite, packNativeInput(&input, n, dst[0..]));
    }
}

test "optional cDSP one-page LRU recycles mappings across different partial decode tiles" {
    if (!supported) return error.SkipZigTest;
    const mapping = std.testing.environ.getPosix("HOME_TEST_HVX") orelse return error.SkipZigTest;
    var backend = try Backend.open(.{ .pre_map = std.mem.eql(u8, mapping, "static"), .cache_bytes = page });
    errdefer backend.close() catch {};
    var w: [95 * Q8.block_bytes]u8 = undefined;
    for (0..95) |row| {
        const block = w[row * Q8.block_bytes ..][0..Q8.block_bytes];
        std.mem.writeInt(u16, block[0..2], 0x3c00, .little);
        @memset(block[2..], @intCast(row + 1));
    }
    var input: [native_block_bytes]u8 = @splat(1);
    std.mem.writeInt(u32, input[32..36], @bitCast(@as(f32, 1)), .little);
    var output: [95]f32 = undefined;
    errdefer backend.clearWeights() catch {};
    for ([_]usize{ 95, 33, 65, 95 }) |m| {
        const start = 95 - m;
        try backend.matmulNativeCancelable(w[start * Q8.block_bytes ..], &input, output[0..m], .{ .m = m, .k = 32, .n = 1 }, null);
        for (output[0..m], 0..) |actual, i| {
            try std.testing.expectEqual(@as(f32, @floatFromInt(32 * (start + i + 1))), actual);
        }
    }
    try backend.clearWeights();
    try backend.close();
}

test "optional cDSP native HVX matches CPU integer dot for n=1..16" {
    if (!supported) return error.SkipZigTest;
    const mapping = std.testing.environ.getPosix("HOME_TEST_HVX") orelse return error.SkipZigTest;
    var backend = try Backend.open(.{ .pre_map = std.mem.eql(u8, mapping, "static") });
    errdefer backend.close() catch {};
    var w: [35 * 68]u8 = undefined;
    for (0..70) |b| {
        const scales = [_]u16{ 0x8000, 0xbc00, 1, 0x7bff, 0x3555 };
        std.mem.writeInt(u16, w[b * 34 ..][0..2], scales[b % scales.len], .little);
        for (0..32) |i| w[b * 34 + 2 + i] = @truncate(128 + b * 31 + i);
    }
    errdefer backend.clearWeights() catch {};
    // Strict and native calls share the HVX-packed weight entry; the second
    // call must hit the cache instead of repacking the same source bytes.
    var x1: [64]f32 = undefined;
    for (&x1, 0..) |*v, i| v.* = (@as(f32, @floatFromInt(i % 23)) - 11) / 17;
    var y1: [35]f32 = undefined;
    try backend.matmul(&w, &x1, &y1, .{ .m = 35, .k = 64, .n = 1 });
    inline for (1..17) |n| {
        var x: [64 * n]f32 = undefined;
        for (&x, 0..) |*v, i| v.* = (@as(f32, @floatFromInt(i % 23)) - 11) / 17;
        var native_input: [2 * 16 * native_block_bytes]u8 align(4) = undefined;
        try packNativeInput(&x, n, native_input[0 .. 2 * n * native_block_bytes]);
        var y: [35 * n]f32 = undefined;
        try backend.matmulNativeCancelable(&w, native_input[0 .. 2 * n * native_block_bytes], &y, .{ .m = 35, .k = 64, .n = n }, null);
        for (y, 0..) |v, i| {
            const row = w[i / n * 68 ..][0..68];
            try std.testing.expectEqual(@as(u32, @bitCast(try nativeDot(row, &x, i % n, n))), @as(u32, @bitCast(v)));
        }
    }
    try backend.clearWeights();
    try backend.close();
}

fn nativeDot(row: []const u8, input: []const f32, col: usize, n: usize) !f32 {
    _ = n;
    @setFloatMode(.strict);
    var sum: f32 = 0;
    for (0..2) |b| {
        const block = row[b * Q8.block_bytes ..][0..Q8.block_bytes];
        var column: [32]f32 = undefined;
        for (0..32) |i| column[i] = input[col * 64 + b * 32 + i];
        const activation = try quant.Activation.pack(&column);
        const d: f32 = @floatCast(@as(f16, @bitCast(std.mem.readInt(u16, block[0..2], .little))));
        var dot: i32 = 0;
        inline for (0..2) |half| {
            inline for (0..16) |lane| {
                dot += @as(i32, @as(i8, @bitCast(block[2 + half * 16 + lane]))) * @as(i32, activation.codes[half][lane]);
            }
        }
        sum += @as(f32, @floatFromInt(dot)) * (d * activation.d);
    }
    return sum;
}

fn strictDot(row: []const u8, input: []const f32, col: usize, n: usize) !f32 {
    @setFloatMode(.strict);
    var weights: [64]f32 = undefined;
    try Q8.dequantize(row, &weights);
    var sum: f32 = 0;
    for (weights, 0..) |d, i| sum += d * input[i * n + col];
    return sum;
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

test "Q8 thread resolution clamps auto, rejects over-cap and invalid counts" {
    try std.testing.expectError(error.InvalidShape, Backend.open(.{ .threads = 5 }));
    try std.testing.expectEqual(@as(u8, 1), try resolveThreads(0, .scalar, 0));
    try std.testing.expectEqual(@as(u8, 1), try resolveThreads(4, .scalar, 1));
    try std.testing.expectEqual(@as(u8, 1), try resolveThreads(0, .hvx128, 1));
    try std.testing.expectEqual(@as(u8, 2), try resolveThreads(0, .hvx128, 2));
    try std.testing.expectEqual(@as(u8, 4), try resolveThreads(0, .hvx128, 8));
    try std.testing.expectEqual(@as(u8, 2), try resolveThreads(2, .hvx128, 4));
    try std.testing.expectEqual(@as(u8, 4), try resolveThreads(4, .hvx128, 4));
    try std.testing.expectEqual(@as(u8, 1), try resolveThreads(0, .hvx128, 0));
    try std.testing.expectEqual(@as(u8, 1), try resolveThreads(1, .hvx128, 4));
    try std.testing.expectEqual(@as(u8, 3), try resolveThreads(3, .hvx128, 4));
    try std.testing.expectError(error.UnsupportedShape, resolveThreads(1, .hvx128, 0));
    try std.testing.expectError(error.UnsupportedShape, resolveThreads(3, .hvx128, 2));
    try std.testing.expectError(error.UnsupportedShape, resolveThreads(4, .hvx128, 1));
    try std.testing.expectError(error.InvalidShape, resolveThreads(5, .hvx128, 4));
    try std.testing.expectError(error.InvalidShape, resolveThreads(255, .scalar, 4));
}

const threaded_rows = 229;
const threaded_max_k = 8224;
const ThreadedInput = struct {
    tokens: [native_max_tokens * threaded_max_k]f32,
    blocks: [threaded_max_k / 32 * native_max_tokens * native_block_bytes]u8 align(4),
};

fn runThreadedShape(backend: *Backend, w: []const u8, shape: Shape, scratch: *ThreadedInput, strict_out: []f32, native_out: []f32) !void {
    const input = scratch.tokens[0 .. shape.n * shape.k];
    // Each mode compares only against its single-thread counterpart. Use
    // the same fixture as [K,N] for strict and as [N,K] for native.
    try backend.matmul(w, input, strict_out, shape);
    const native_input = scratch.blocks[0..try nativeInputBytes(shape.k, shape.n)];
    try packNativeInput(input, shape.n, native_input);
    try backend.matmulNativeCancelable(w, native_input, native_out, shape, null);
}

fn checkThreadedParity(w: []const u8, k: usize, scratch: *ThreadedInput, pre_map: bool, comptime m: usize, comptime max_n: usize) !void {
    var single_strict: [max_n][m * max_n]f32 = undefined;
    var single_native: [max_n][m * max_n]f32 = undefined;
    var backend = try Backend.open(.{ .pre_map = pre_map, .threads = 1 });
    errdefer backend.close() catch {};
    errdefer backend.clearWeights() catch {};
    try std.testing.expectEqual(@as(u8, 1), backend.effectiveThreads());
    const units = backend.capabilities().?.hvx128_units;
    for (1..max_n + 1) |n| {
        const shape: Shape = .{ .m = m, .k = k, .n = n };
        try runThreadedShape(&backend, w, shape, scratch, single_strict[n - 1][0 .. m * n], single_native[n - 1][0 .. m * n]);
    }
    try backend.clearWeights();
    try backend.close();

    // Also cover the non-power-of-two split when the device supports it.
    for ([_]u8{ 3, 4 }) |threads| {
        if (threads == 3 and units < 3) continue;
        const config: Config = .{ .pre_map = pre_map, .threads = threads };
        if (threads > units) {
            backend = Backend.open(config) catch |err| {
                try std.testing.expectEqual(error.UnsupportedShape, err);
                return error.SkipZigTest;
            };
            return error.TestExpectedError;
        }
        backend = try Backend.open(config);
        try std.testing.expectEqual(threads, backend.effectiveThreads());
        var multi_strict: [m * max_n]f32 = undefined;
        var multi_native: [m * max_n]f32 = undefined;
        for (1..max_n + 1) |n| {
            const shape: Shape = .{ .m = m, .k = k, .n = n };
            const strict = multi_strict[0 .. m * n];
            const native = multi_native[0 .. m * n];
            try runThreadedShape(&backend, w, shape, scratch, strict, native);
            try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(single_strict[n - 1][0 .. m * n]), std.mem.sliceAsBytes(strict));
            try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(single_native[n - 1][0 .. m * n]), std.mem.sliceAsBytes(native));
        }
        try backend.clearWeights();
        try backend.close();
    }
}

test "optional cDSP HVX threads=1 and threads=4 match bitwise on partial tiles" {
    if (!supported) return error.SkipZigTest;
    const mapping = std.testing.environ.getPosix("HOME_TEST_HVX") orelse return error.SkipZigTest;
    const pre_map = std.mem.eql(u8, mapping, "static");
    const allocator = std.testing.allocator;
    const scratch = try allocator.create(ThreadedInput);
    defer allocator.destroy(scratch);
    for (&scratch.tokens, 0..) |*x, i| x.* = (@as(f32, @floatFromInt(i % 23)) - 11) / 17;
    const decode_rows = 485;
    const count = decode_rows * (threaded_max_k / 32);
    const w = try allocator.alloc(u8, count * Q8.block_bytes);
    defer allocator.free(w);
    for (0..count) |b| {
        const scales = [_]u16{ 0x8000, 0xbc00, 1, 0x7bff, 0x3555 };
        std.mem.writeInt(u16, w[b * 34 ..][0..2], scales[b % scales.len], .little);
        for (0..32) |i| w[b * 34 + 2 + i] = @truncate(128 + b * 31 + i);
    }
    // Keep eight tiles (3/3/2 for three prefill workers), including the
    // N=16 correction boundary. Also exercise three/four decode workers
    // with sixteen tiles and five live rows in the last one.
    for ([_]usize{ 8192, threaded_max_k }) |k| {
        try checkThreadedParity(w[0 .. threaded_rows * (k / 32) * Q8.block_bytes], k, scratch, pre_map, threaded_rows, native_max_tokens);
        try checkThreadedParity(w[0 .. decode_rows * (k / 32) * Q8.block_bytes], k, scratch, pre_map, decode_rows, 1);
    }
}

fn checkNativeEdges(backend: *Backend, m: usize, blocks: usize, widths: []const usize) !void {
    @setFloatMode(.strict);
    const allocator = std.testing.allocator;
    const weights = try allocator.alloc(u8, m * blocks * Q8.block_bytes);
    defer allocator.free(weights);
    const input = try allocator.alloc(u8, blocks * native_max_tokens * native_block_bytes);
    defer allocator.free(input);
    const output = try allocator.alloc(f32, m * native_max_tokens);
    defer allocator.free(output);
    for (0..m) |row| {
        for (0..blocks) |b| {
            const block = weights[(row * blocks + b) * Q8.block_bytes ..][0..Q8.block_bytes];
            const scales = [_]u16{ 0x3555, 0xbc01, 0x2cab, 0x423e, 0xb8cd };
            std.mem.writeInt(u16, block[0..2], scales[(row + b) % scales.len], .little);
            for (0..32) |j| block[2 + j] = @truncate(128 + row * 17 + b * 29 + j * (13 + 2 * b) + j * j * 3);
        }
    }

    errdefer backend.clearWeights() catch {};
    for (widths, 0..) |n, pass| {
        const x = input[0 .. blocks * n * native_block_bytes];
        const y = output[0 .. m * n];
        for (0..blocks) |b| {
            for (0..n) |t| {
                const block = x[(b * n + t) * native_block_bytes ..][0..native_block_bytes];
                // Include -128 in both operands. On a repeated width change
                // only the final block, reusing the same input address.
                const delta = if (b + 1 == blocks) pass else 0;
                for (0..32) |j| block[j] = @truncate(128 + b * 37 + t * 11 + j * (7 + 2 * t) + j * j * 5 + delta);
                const scale = @as(f32, @floatFromInt(1 + (b * 17 + t * 11) % 29)) / 127.0;
                std.mem.writeInt(u32, block[32..36], @bitCast(scale), .little);
            }
        }
        try backend.matmulNativeCancelable(weights, x, y, .{ .m = m, .k = blocks * 32, .n = n }, null);
        for (y, 0..) |value, i| {
            var expected: f32 = 0;
            for (0..blocks) |b| {
                const w = weights[(i / n * blocks + b) * Q8.block_bytes ..][0..Q8.block_bytes];
                const a = x[(b * n + i % n) * native_block_bytes ..][0..native_block_bytes];
                var dot: i32 = 0;
                for (0..32) |j| {
                    const code: i8 = @bitCast(w[2 + j]);
                    const activation: i8 = @bitCast(a[j]);
                    dot += @as(i32, code) * activation;
                }
                const weight_scale: f32 = @floatCast(@as(f16, @bitCast(std.mem.readInt(u16, w[0..2], .little))));
                const activation_scale: f32 = @bitCast(std.mem.readInt(u32, a[32..36], .little));
                expected += @as(f32, @floatFromInt(dot)) * (weight_scale * activation_scale);
            }
            try std.testing.expectEqual(@as(u32, @bitCast(expected)), @as(u32, @bitCast(value)));
        }
    }
    try backend.clearWeights();
}

test "optional cDSP native uneven worker ranges, reused RHS and oversized correction table" {
    if (!supported) return error.SkipZigTest;
    const mapping = std.testing.environ.getPosix("HOME_TEST_HVX") orelse return error.SkipZigTest;
    var backend = try Backend.open(.{ .pre_map = std.mem.eql(u8, mapping, "static") });
    errdefer backend.close() catch {};
    // Four decode workers on 67 tiles, including a partial four-tile group;
    // two decode and four prefill workers on 34 tiles.
    try checkNativeEdges(&backend, 2113, 65, &.{1});
    try checkNativeEdges(&backend, 1057, 65, &.{ 1, 8, 13, 16, 16 });
    // One block over the K=8192 limit for the shared 16-token corrections.
    try checkNativeEdges(&backend, 33, 257, &.{16});
    try backend.close();
}
