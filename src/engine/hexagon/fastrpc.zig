//! One unsigned cDSP session. Only registration and teardown use FastRPC;
//! inference uses a single coherent rpcmem mailbox and borrowed FP16 spans.
//! DSP_LIBRARY_PATH must name the trusted directory containing libhome_omni_skel.so.
const std = @import("std");
const builtin = @import("builtin");
const quant = @import("../quant.zig");
const workers = @import("../threadpool.zig");
const Image = @import("image.zig").Image;
const model = @import("model.zig");
const wire = @import("wire.zig");
const Atomic = std.atomic.Value;
const Io = std.Io;
const RingTimer = @import("ring_wait").RingTimer;

pub const Error = quant.Error || workers.CancelError || error{
    Unavailable,
    UnsupportedShape,
    Busy,
    RpcFailure,
    RpcTimeout,
    InvalidReply,
};
pub const Shape = model.Shape;
pub const Capabilities = struct {
    unsigned_pd: bool,
    hvx128_units: u32,
    async_invoke: bool = false,
    delayed_mapping: bool = true,
};

const supported = builtin.os.tag == .linux and !builtin.single_threaded and
    builtin.link_libc and builtin.link_mode == .dynamic and @sizeOf(usize) == 8 and
    builtin.cpu.arch.endian() == .little;
const domain = 3;
const uri = "file:///libhome_omni_skel.so?home_omni_skel_handle_invoke&_modver=1.0&_dom=cdsp";
const control_sc = 0x02010100;
const fd_delayed = 3; // FASTRPC_MAP_FD_DELAYED, paired with HAP_mmap on cDSP.
const max_segments = 8;
const max_segment_bytes = 256 << 20;
const max_weight_bytes = 1536 << 20;

// Native host remote_arg, not remote_arg64: FastRPC translates pointer and
// size_t to the DSP ABI. Neither contains a tensor address on the wire.
const BufferArg = extern struct { pv: *anyopaque, nLen: usize };
const RemoteArg = extern union { buf: BufferArg, h64: u64 };
const Unsigned = extern struct { domain: i32, enable: i32 };
const Capability = extern struct { domain: u32, attribute_id: u32, capability: u32 };
const Control = *const fn (u32, *anyopaque, u32) callconv(.c) c_int;
const Api = struct {
    remote_session_control: Control,
    remote_handle_control: Control,
    remote_handle64_open: *const fn ([*:0]const u8, *u64) callconv(.c) c_int,
    remote_handle64_invoke: *const fn (u64, u32, [*]RemoteArg) callconv(.c) c_int,
    remote_handle64_close: *const fn (u64) callconv(.c) c_int,
    rpcmem_alloc2: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    rpcmem_free: *const fn (*anyopaque) callconv(.c) void,
    rpcmem_to_fd: *const fn (*anyopaque) callconv(.c) c_int,
    fastrpc_mmap: *const fn (c_int, c_int, *anyopaque, c_int, usize, c_int) callconv(.c) c_int,
    fastrpc_munmap: *const fn (c_int, c_int, *anyopaque, usize) callconv(.c) c_int,

    fn bind(lib: *std.DynLib) Error!Api {
        var api: Api = undefined;
        inline for (@typeInfo(Api).@"struct".field_names) |name| {
            @field(api, name) = lib.lookup(@TypeOf(@field(api, name)), name) orelse return error.Unavailable;
        }
        return api;
    }

    fn query(self: *const Api, id: u32) u32 {
        var q: Capability = .{ .domain = domain, .attribute_id = id, .capability = 0 };
        if (self.remote_handle_control(2, &q, @sizeOf(Capability)) != 0) return 0;
        return q.capability;
    }

    fn invoke(self: *const Api, handle: u64, command: wire.Control) Error!void {
        var request = command;
        var reply: wire.Control = undefined;
        @memset(std.mem.asBytes(&reply), 0xff);
        var args = [_]RemoteArg{
            .{ .buf = .{ .pv = &request, .nLen = @sizeOf(wire.Control) } },
            .{ .buf = .{ .pv = &reply, .nLen = @sizeOf(wire.Control) } },
        };
        if (self.remote_handle64_invoke(handle, control_sc, &args) != 0) return error.RpcFailure;
        if (!std.meta.eql(request, command)) return error.InvalidReply;
        try checkControl(command, reply);
    }
};

fn checkControl(command: wire.Control, reply: wire.Control) Error!void {
    var expected = command;
    expected.status = reply.status;
    if (!std.meta.eql(reply, expected)) return error.InvalidReply;
    switch (reply.status) {
        0 => {},
        1 => return error.InvalidShape,
        2 => return error.Unavailable,
        3 => return error.NonFinite,
        4 => return error.RpcFailure,
        else => return error.InvalidReply,
    }
}

const Buffer = struct {
    bytes: []align(128) u8 = &.{},
    fd: c_int = -1,
    mapped: bool = false,

    fn allocate(self: *Buffer, api: *const Api, len: usize) Error!void {
        // System heap, default rpcmem flags. The mailbox requires a coherent
        // host mapping; DSP-side cache maintenance is explicit in the skel.
        const base = api.rpcmem_alloc2(25, 1, len) orelse return error.Unavailable;
        errdefer api.rpcmem_free(base);
        if (@intFromPtr(base) % @max(4096, std.heap.pageSize()) != 0) return error.Unavailable;
        const fd = api.rpcmem_to_fd(base);
        if (fd < 0) return error.RpcFailure;
        self.* = .{ .bytes = @as([*]align(128) u8, @ptrCast(@alignCast(base)))[0..len], .fd = fd };
    }

    fn map(self: *Buffer, api: *const Api) Error!void {
        if (api.fastrpc_mmap(domain, self.fd, self.bytes.ptr, 0, self.bytes.len, fd_delayed) != 0)
            return error.RpcFailure;
        self.mapped = true;
    }

    fn unmap(self: *Buffer, api: *const Api) Error!void {
        if (!self.mapped) return;
        if (api.fastrpc_munmap(domain, self.fd, self.bytes.ptr, self.bytes.len) != 0)
            return error.RpcFailure;
        self.mapped = false;
    }

    fn free(self: *Buffer, api: *const Api) void {
        if (self.bytes.len != 0) api.rpcmem_free(self.bytes.ptr);
        self.* = .{};
    }
};

const Mailbox = extern struct {
    request: wire.Request,
    padding: [128 - @sizeOf(wire.Request)]u8,
    reply: wire.Reply,

    fn publish(self: *Mailbox, q: wire.Request, previous: u32) Error!void {
        // Neither endpoint clears sequence. A pre-existing 'completion' for
        // this ticket is corruption, not permission to read the old output.
        if (@atomicLoad(u32, &self.request.sequence, .acquire) != previous or
            @atomicLoad(u32, &self.reply.sequence, .acquire) != previous) return error.InvalidReply;
        const dst: *volatile wire.Request = &self.request;
        dst.epoch = q.epoch;
        dst.op = q.op;
        dst.id = q.id;
        dst.n = q.n;
        dst.past = q.past;
        dst.slot = q.slot;
        dst.offset = q.offset;
        // Publish the input and all seven metadata words in one handoff.
        @atomicStore(u32, &self.request.sequence, q.sequence, .release);
    }

    fn receive(self: *const Mailbox, previous: u32) ?wire.Reply {
        const sequence = @atomicLoad(u32, &self.reply.sequence, .acquire);
        if (sequence == previous) return null;
        const src: *const volatile wire.Reply = &self.reply;
        return .{
            .sequence = sequence,
            .epoch = src.epoch,
            .status = src.status,
            .op = src.op,
            .id = src.id,
            .n = src.n,
            .produced = src.produced,
            .elapsed_us = src.elapsed_us,
        };
    }
};

comptime {
    if (@sizeOf(wire.Control) != 32 or @sizeOf(wire.Request) != 32 or @sizeOf(wire.Reply) != 32 or
        @offsetOf(Mailbox, "reply") != 128 or @offsetOf(wire.Request, "sequence") != 0 or
        @offsetOf(wire.Reply, "sequence") != 0 or (supported and @sizeOf(RemoteArg) != 16))
        @compileError("invalid Hexagon FastRPC ABI");
}

// One detached worker owns every possibly blocking driver call, including
// load, allocation and shutdown. Its own reference and the process lease
// outlive the caller on timeout. A failed teardown pins both permanently.
var claimed: Atomic(bool) = .init(false);
var last_epoch: u32 = 0; // Protected by the process lease and owner exclusion.
const Worker = struct {
    const Command = enum(u32) { idle, allocate, activate, stop, shutdown };

    timeout_ms: u32,
    refs: Atomic(u32) = .init(2),
    sync: Io.Threaded = .init_single_threaded,
    ready: Io.Event = .unset,
    done: Io.Event = .unset,
    finished: Io.Event = .unset,
    command: Atomic(Command) = .init(.idle),
    response: Error!void = {},
    close_result: Error!void = {},
    pinned: bool = false,
    lib: if (supported) std.DynLib else void = undefined,
    api: Api = undefined,
    caps: Capabilities = undefined,
    handle: u64 = 0,
    epoch: u32 = 0,
    needs_stop: bool = false,
    count: usize = 0,
    sizes: [max_segments]usize = undefined,
    buffers: [1 + max_segments]Buffer = @splat(.{}),

    fn spawn(timeout_ms: u32) Error!*Worker {
        if (claimed.swap(true, .acq_rel)) return error.Busy;
        errdefer claimed.store(false, .release);
        const w = std.heap.page_allocator.create(Worker) catch return error.Unavailable;
        errdefer std.heap.page_allocator.destroy(w);
        w.* = .{ .timeout_ms = timeout_ms };
        // Match threadpool: the benchmark binary's static TLS exceeds 512 KiB.
        const thread = std.Thread.spawn(.{ .stack_size = 2 << 20 }, run, .{w}) catch return error.Unavailable;
        thread.detach();
        return w;
    }

    fn release(self: *Worker) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) std.heap.page_allocator.destroy(self);
    }

    fn deadline(self: *Worker) Io.Clock.Timestamp {
        return .fromNow(self.sync.io(), .{ .clock = .awake, .raw = .fromMilliseconds(self.timeout_ms) });
    }

    fn wait(self: *Worker, event: *Io.Event, until: Io.Clock.Timestamp) Error!void {
        event.waitTimeout(self.sync.io(), .{ .deadline = until }) catch |err| return switch (err) {
            error.Timeout => error.RpcTimeout,
            error.Canceled => error.Cancelled,
        };
    }

    fn schedule(self: *Worker, cmd: Command) void {
        // Shutdown can supersede an unconsumed command after a timeout.
        self.command.store(cmd, .release);
        self.ready.set(self.sync.io());
    }

    fn load(self: *Worker) Error!void {
        self.lib = std.DynLib.open("libcdsprpc.so.1") catch return error.Unavailable;
        errdefer self.lib.close();
        self.api = try Api.bind(&self.lib);
        // This must precede every other FastRPC call, even capability queries.
        var unsigned: Unsigned = .{ .domain = domain, .enable = 1 };
        if (self.api.remote_session_control(2, &unsigned, @sizeOf(Unsigned)) != 0) return error.Unavailable;
        self.caps = .{ .unsigned_pd = self.api.query(1) != 0, .hvx128_units = self.api.query(3) };
        // The poller and three persistent helpers each need an HVX context.
        // HMX access is granted by HAP at START, not by the legacy query bits.
        if (!self.caps.unsigned_pd or self.caps.hvx128_units < 4) return error.Unavailable;
        if (self.api.remote_handle64_open(uri, &self.handle) != 0) return error.Unavailable;
    }

    fn allocate(self: *Worker) Error!void {
        for (self.buffers[0 .. self.count + 1], 0..) |*buf, slot| {
            if (self.command.load(.acquire) == .shutdown) return error.RpcTimeout;
            const len = if (slot == 0) wire.io_bytes else self.sizes[slot - 1];
            try buf.allocate(&self.api, len);
            for (self.buffers[0..slot]) |previous| {
                const a = @intFromPtr(buf.bytes.ptr);
                const b = @intFromPtr(previous.bytes.ptr);
                if (buf.fd == previous.fd or (if (a < b) b - a < len else a - b < previous.bytes.len)) {
                    // Even freeing one of two aliased grants is unsafe.
                    self.pinned = true;
                    return error.RpcFailure;
                }
            }
        }
    }

    fn activate(self: *Worker) Error!void {
        for (self.buffers[0 .. self.count + 1], 0..) |*buf, slot| {
            if (self.command.load(.acquire) == .shutdown) return error.RpcTimeout;
            try buf.map(&self.api);
            // Even an ambiguous first MAP may have installed a DSP mapping.
            self.needs_stop = true;
            try self.api.invoke(self.handle, .{
                .op = 1,
                .epoch = self.epoch,
                .slot = @intCast(slot),
                .fd = @intCast(buf.fd),
                .bytes = @intCast(buf.bytes.len),
            });
        }
        if (self.command.load(.acquire) == .shutdown) return error.RpcTimeout;
        try self.api.invoke(self.handle, .{ .op = 2, .epoch = self.epoch });
    }

    fn teardown(self: *Worker, closing: bool) Error!void {
        // No unmap before an exact STOP ack, no free until *all* host unmaps
        // and, when closing, the driver close are confirmed. Never retry a
        // failed teardown: even successful earlier unmaps may be partial.
        errdefer self.pinned = true;
        if (self.needs_stop) {
            try self.api.invoke(self.handle, .{ .op = 3, .epoch = self.epoch });
            self.needs_stop = false;
        }
        var i = self.count + 1;
        while (i != 0) {
            i -= 1;
            try self.buffers[i].unmap(&self.api);
        }
        if (closing and self.api.remote_handle64_close(self.handle) != 0) return error.RpcFailure;
        for (self.buffers[0 .. self.count + 1]) |*buf| buf.free(&self.api);
        self.count = 0;
        if (closing) self.lib.close();
    }

    fn execute(self: *Worker, cmd: Command) Error!void {
        const result = switch (cmd) {
            .allocate => self.allocate(),
            .activate => self.activate(),
            .stop => return self.teardown(false),
            .idle, .shutdown => unreachable,
        };
        result catch |err| {
            if (!self.pinned) try self.teardown(false);
            return err;
        };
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
            const cmd = self.command.swap(.idle, .acq_rel);
            if (cmd == .shutdown) break;
            self.response = self.execute(cmd);
            if (self.pinned) self.close_result = self.response;
            self.done.set(io);
            if (self.pinned) return;
        }
        self.close_result = self.teardown(true);
    }

    fn mailbox(self: *Worker) *Mailbox {
        return @ptrCast(self.buffers[0].bytes.ptr);
    }
};

// Lives only on the registering thread. The worker sees lengths during
// allocation, then fully initialized, transport-owned buffers at activation.
const Weights = union(enum) {
    raw: []const []const u8,
    images: []const Image,

    fn measure(self: Weights, sizes: *[max_segments]usize) Error!usize {
        var count: usize = 0;
        switch (self) {
            .raw => |segments| {
                if (segments.len > max_segments) return error.InvalidShape;
                for (segments, 0..) |segment, i| sizes[i] = segment.len;
                count = segments.len;
            },
            .images => |images| {
                if (images.len == 0) return error.InvalidShape;
                for (images) |*image| {
                    const lengths = image.sizes();
                    if (lengths.len > max_segments - count) return error.InvalidShape;
                    for (lengths) |len| {
                        sizes[count] = len;
                        count += 1;
                    }
                }
            },
        }
        const page = @max(4096, std.heap.pageSize());
        var total: usize = 0;
        for (sizes[0..count]) |len| {
            if (len == 0 or len % page != 0 or len > max_segment_bytes or len > max_weight_bytes - total)
                return error.InvalidShape;
            total += len;
        }
        return count;
    }

    fn stage(self: Weights, w: *Worker, until: Io.Clock.Timestamp) Error!void {
        @memset(w.buffers[0].bytes[0..wire.input_offset], 0);
        switch (self) {
            .raw => |segments| for (segments, 1..) |segment, slot| {
                var pos: usize = 0;
                while (pos < segment.len) {
                    if (until.durationFromNow(w.sync.io()).raw.nanoseconds <= 0) return error.RpcTimeout;
                    const end = @min(pos + (8 << 20), segment.len);
                    @memcpy(w.buffers[slot].bytes[pos..end], segment[pos..end]);
                    pos = end;
                }
            },
            .images => |images| {
                var slot: usize = 1;
                for (images) |*image| {
                    for (0..image.sizes().len) |index| {
                        if (until.durationFromNow(w.sync.io()).raw.nanoseconds <= 0) return error.RpcTimeout;
                        try image.stage(index, w.buffers[slot].bytes);
                        slot += 1;
                    }
                }
            },
        }
    }
};

pub const WaitMode = enum { io_uring_timer, sleep };

// Only successful, matching completions in this epoch can train the next
// wait. DSP time can trim scheduler oversleep, never extend the host deadline.
const WaitSample = struct {
    n: u32 = 0,
    us: u32 = 0,

    fn record(self: *WaitSample, n: u32, host_us: u32, dsp_us: u32) void {
        self.* = .{ .n = n, .us = if (dsp_us == 0) host_us else @min(host_us, dsp_us) };
    }

    fn sleepNs(self: WaitSample, n: u32, elapsed: u64, remaining: u64, mode: WaitMode) u64 {
        const expected = if (self.n == n) @as(u64, self.us) * std.time.ns_per_us else 0;
        // Aim slightly early for timer slack and variation in longer kernels.
        // A cold or missed prediction still blocks on every retry. Back off
        // on late replies, but request at most 0.5 ms between token checks.
        const lead = switch (mode) {
            .io_uring_timer => @min(32_000, 6_000 + expected / 128),
            .sleep => @min(250_000, 50_000 + expected / 32),
        };
        const predicted = expected -| lead -| elapsed;
        const retry = 1_000 + (elapsed -| expected) / 4;
        return @min(remaining, 500_000, @max(predicted, retry));
    }
};

/// One owning instance per process; do not copy it while open. The caller
/// serializes the whole input/stage/submit/consume transaction. The per-call
/// guard also excludes stop and close while the owner is polling.
pub const Transport = struct {
    const Ticket = struct {
        request: wire.Request,
        bank: u1,
        output: usize,
        until: Io.Clock.Timestamp,
        cancel: ?*const workers.CancelToken,
        sample: *WaitSample,
    };

    worker: ?*Worker = null,
    /// Select before registration. A failed probe or wait switches to sleep.
    wait_mode: WaitMode = .io_uring_timer,
    timer: RingTimer = .{},
    gate: Io.Mutex = .init,
    phase: enum { idle, active, quarantined, retired } = .idle,
    sequence: u32 = 0,
    staged: usize = 0,
    staged_bank: ?u1 = null,
    pending: ?Ticket = null,
    projection_wait: [model.projections.len]WaitSample = @splat(.{}),
    ffn_wait: [model.projections.len]WaitSample = @splat(.{}),
    attention_wait: [@typeInfo(model.Attention).@"enum".field_names.len]WaitSample = @splat(.{}),
    qkvg_wait: WaitSample = .{},
    int8_wait: struct {
        projection: WaitSample = .{},
        conv: WaitSample = .{},
        ffn: WaitSample = .{},
        qkvg: WaitSample = .{},
    } = .{},
    // Like the output span, only consume this after a successful completion.
    last_elapsed_us: u32 = 0,

    pub fn open(timeout_ms: u32) Error!Transport {
        if (timeout_ms == 0 or timeout_ms > 120_000) return error.InvalidShape;
        if (!supported) return error.Unavailable;
        const w = try Worker.spawn(timeout_ms);
        errdefer {
            w.schedule(.shutdown);
            w.release();
        }
        try w.wait(&w.done, w.deadline());
        w.done.reset();
        try w.response;
        return .{ .worker = w };
    }

    pub fn capabilities(self: *const Transport) ?Capabilities {
        const w = self.worker orelse return null;
        return if (self.phase == .retired) null else w.caps;
    }

    // The gate must be usable both before open and after worker retirement.
    // Only lease cleanup blocks on it; ordinary conflicting calls return Busy.
    var gate_io: Io.Threaded = .init_single_threaded;

    fn enter(self: *Transport) Error!void {
        if (!self.gate.tryLock()) return error.Busy;
    }

    fn leave(self: *Transport) void {
        self.gate.unlock(gate_io.io());
    }

    fn initTimer(self: *Transport) void {
        if (self.wait_mode == .sleep or self.timer.available()) return;
        self.timer = RingTimer.init();
        if (!self.timer.available()) self.wait_mode = .sleep;
    }

    fn retire(self: *Transport, w: *Worker) void {
        self.phase = .retired;
        w.schedule(.shutdown);
    }

    fn dispatch(self: *Transport, w: *Worker, cmd: Worker.Command, until: Io.Clock.Timestamp) Error!void {
        if (until.durationFromNow(w.sync.io()).raw.nanoseconds <= 0) {
            self.retire(w);
            return error.RpcTimeout;
        }
        w.schedule(cmd);
        w.wait(&w.done, until) catch |err| {
            // No subsequent command may consume this command's late event.
            self.retire(w);
            return err;
        };
        w.done.reset();
        if (w.pinned) self.phase = .retired;
        return w.response;
    }

    /// Raw segments for the device probe, or none for an IO-only epoch.
    pub fn start(self: *Transport, segments: []const []const u8) Error!void {
        return self.register(.{ .raw = segments });
    }

    pub fn startModels(self: *Transport, images: []const Image) Error!void {
        return self.register(.{ .images = images });
    }

    fn register(self: *Transport, weights: Weights) Error!void {
        try self.enter();
        defer self.leave();
        const w = self.worker orelse return error.Unavailable;
        if (self.phase == .retired) return error.Unavailable;
        if (self.phase != .idle) return error.Busy;
        const count = try weights.measure(&w.sizes);
        self.initTimer();
        last_epoch = try std.math.add(u32, last_epoch, 1);
        w.epoch = last_epoch;
        w.count = count;
        const until = w.deadline();
        try self.dispatch(w, .allocate, until);
        try self.activate(w, weights, until);
    }

    fn activate(self: *Transport, w: *Worker, weights: Weights, until: Io.Clock.Timestamp) Error!void {
        weights.stage(w, until) catch |err| {
            // No MAP was sent. Release every allocation on the worker, or
            // retire it for asynchronous shutdown if the deadline expired.
            try self.dispatch(w, .stop, until);
            return err;
        };
        try self.dispatch(w, .activate, until);
        if (until.durationFromNow(w.sync.io()).raw.nanoseconds <= 0) {
            self.retire(w);
            return error.RpcTimeout;
        }
        self.sequence = 0;
        self.staged = 0;
        self.projection_wait = @splat(.{});
        self.ffn_wait = @splat(.{});
        self.attention_wait = @splat(.{});
        self.qkvg_wait = .{};
        self.int8_wait = .{};
        self.last_elapsed_us = 0;
        self.phase = .active;
    }

    /// Borrow until submit, replacement input, stop or close. A staging error
    /// can be abandoned by asking for another span; no command is issued here.
    pub fn input(self: *Transport, count: usize) Error![]f16 {
        try self.enter();
        defer self.leave();
        if (self.phase != .active) return error.Unavailable;
        if (self.pending != null or self.staged_bank != null) return error.Busy;
        self.staged = 0;
        return self.stage(null, count, wire.input_offset, wire.output_offset);
    }

    /// Only the opposite bank may be filled while a paired command is live.
    pub fn pairInput(self: *Transport, bank: u1, count: usize) Error![]f16 {
        try self.enter();
        defer self.leave();
        if (self.phase != .active) return error.Unavailable;
        if (self.staged != 0) return error.Busy;
        if (self.pending) |*ticket| {
            if (ticket.bank == bank) return error.Busy;
            if (ticket.request.sequence == std.math.maxInt(u32)) return error.Overflow;
        }
        return if (bank == 0)
            self.stage(bank, count, wire.input_offset, wire.alt_input_offset)
        else
            self.stage(bank, count, wire.alt_input_offset, wire.output_offset);
    }

    /// Borrow just A's future Flash KV area. The staged count still describes
    /// the normalized QKVG input; neither it nor B's ticket is consumed here.
    pub fn pairHistory(self: *Transport, n: usize, past: usize) Error![]f16 {
        try self.enter();
        defer self.leave();
        if (self.phase != .active) return error.Unavailable;
        const ticket = if (self.pending) |*p| p else return error.InvalidShape;
        const q = ticket.request;
        if (!wire.pairRows(n) or q.n != n or ticket.bank != 1 or
            q.op != (wire.int8_ffn | wire.bank_flag) or q.id != wire.text_ffn.up.id or
            self.staged_bank != 0 or self.staged != n * wire.text_qkvg.q.k or
            ticket.output != self.staged or past == 0) return error.InvalidShape;
        if (q.epoch != self.worker.?.epoch or q.sequence == 0 or q.sequence - 1 != self.sequence)
            return error.InvalidReply;
        if (q.sequence > std.math.maxInt(u32) - 2) return error.Overflow;
        if (ticket.cancel) |token| try token.check();
        const tail_offset = wire.input_offset + self.staged * @sizeOf(f16);
        const row = 2 * wire.text_qkvg.kv.m;
        if (past > (wire.alt_input_offset - tail_offset) / (@sizeOf(f16) * row) - n) return error.InvalidShape;
        return self.inputSpan((past + n) * row, tail_offset, wire.alt_input_offset);
    }

    fn inputSpan(self: *Transport, count: usize, start_offset: usize, limit: usize) Error![]f16 {
        const io = self.worker.?.buffers[0].bytes;
        const end = @min(limit, io.len);
        if (count == 0 or start_offset >= end or count > (end - start_offset) / @sizeOf(f16)) return error.InvalidShape;
        return @alignCast(std.mem.bytesAsSlice(f16, io[start_offset..][0 .. count * @sizeOf(f16)]));
    }

    fn stage(self: *Transport, bank: ?u1, count: usize, start_offset: usize, end_offset: usize) Error![]f16 {
        if (self.sequence == std.math.maxInt(u32)) return error.Overflow;
        const span = try self.inputSpan(count, start_offset, end_offset);
        self.staged = count;
        self.staged_bank = bank;
        return span;
    }

    fn waitReply(self: *Transport, w: *Worker, ticket: *const Ticket) Error!wire.Reply {
        // Only a coherent store publishes the reply. A timer wake is not an
        // acknowledgement; no FastRPC or rpcmem descriptor is polled here.
        const box = w.mailbox();
        const io = w.sync.io();
        const timeout_ns = @as(u64, w.timeout_ms) * std.time.ns_per_ms;
        while (true) {
            if (box.receive(self.sequence)) |r| return r;
            if (ticket.cancel) |token| try token.check();
            const remaining = ticket.until.durationFromNow(io).raw.nanoseconds;
            if (remaining <= 0) return error.RpcTimeout;
            const budget: u64 = @intCast(remaining);
            const delay = ticket.sample.sleepNs(ticket.request.n, timeout_ns - budget, budget, self.wait_mode);
            if (self.wait_mode == .io_uring_timer) {
                if (!self.timer.wait(delay)) self.wait_mode = .sleep;
            } else {
                io.sleep(.fromNanoseconds(delay), .awake) catch return error.Cancelled;
            }
        }
    }

    /// No driver calls. Only an acquired, matching completion permits reuse;
    /// the returned output is borrowed until the next command, stop or close.
    pub fn submit(self: *Transport, op: u32, id: u32, n: usize, past: usize, slot: u32, offset: u32, cancel: ?*const workers.CancelToken) Error![]const f16 {
        try self.enter();
        defer self.leave();
        try self.publish(null, op, id, n, past, slot, offset, cancel);
        return self.finishRequest();
    }

    /// Borrow cancel through completePair or discardPair. Only one ticket
    /// owns the mailbox; the gate is released for opposite-bank staging.
    pub fn issuePair(self: *Transport, bank: u1, op: u32, id: u32, n: usize, past: u32, slot: u32, offset: u32, cancel: ?*const workers.CancelToken) Error!void {
        try self.enter();
        defer self.leave();
        try self.publish(bank, op, id, n, past, slot, offset, cancel);
    }

    /// Borrow until another issue on this bank, ordinary submit or teardown.
    pub fn completePair(self: *Transport) Error![]const f16 {
        try self.enter();
        defer self.leave();
        return self.finishRequest();
    }

    pub fn discardPair(self: *Transport) void {
        // Lease cleanup cannot drop a ticket if another call holds the gate.
        self.gate.lockUncancelable(gate_io.io());
        defer self.leave();
        if (self.staged_bank != null) {
            self.staged = 0;
            self.staged_bank = null;
        }
        if (self.pending != null) _ = self.finishRequest() catch return;
    }

    fn publish(self: *Transport, bank: ?u1, op: u32, id: u32, n: usize, past: usize, slot: u32, offset: u32, cancel: ?*const workers.CancelToken) Error!void {
        if (self.phase != .active) return error.Unavailable;
        if (self.pending != null or (self.staged != 0 and self.staged_bank != bank)) return error.Busy;
        const staged = self.staged;
        self.staged = 0;
        self.staged_bank = null;
        if (cancel) |token| try token.check();
        if (bank != null) {
            // Bank zero has no wire tag to distinguish it from an ordinary submit.
            if (!wire.pairRows(n)) return error.InvalidShape;
            switch (op) {
                wire.int8_projection, wire.int8_ffn, wire.int8_qkvg => {},
                2 => if (id != @backingInt(model.Attention.text) and id != @backingInt(model.Attention.sliding))
                    return error.UnsupportedShape,
                else => return error.UnsupportedShape,
            }
        } else if (op & wire.bank_flag != 0) return error.UnsupportedShape;
        const w = self.worker.?;
        if (n > std.math.maxInt(u32) or past > std.math.maxInt(u32)) return error.InvalidShape;
        const next = try std.math.add(u32, self.sequence, 1);
        const q: wire.Request = .{
            .sequence = next,
            .epoch = w.epoch,
            .op = if (bank == 1) op | wire.bank_flag else op,
            .id = id,
            .n = @intCast(n),
            .past = @intCast(past),
            .slot = slot,
            .offset = offset,
        };
        const sizes = try wire.validate(q, w.epoch, next, w.sizes[0..w.count]);
        if (staged != sizes.input) return error.InvalidShape;
        if (bank) |b| {
            const capacity = if (b == 0) wire.alt_output_offset - wire.output_offset else wire.io_bytes - wire.alt_output_offset;
            if (sizes.output > capacity / @sizeOf(f16)) return error.InvalidShape;
        }
        // Only ops 1..3 index by validated one-based IDs. Both QKVG IDs
        // are packed refs. Train integer timings separately from FP16.
        const sample = switch (op) {
            1 => &self.projection_wait[id - 1],
            2 => &self.attention_wait[id - 1],
            3 => &self.ffn_wait[id - 1],
            4 => &self.qkvg_wait,
            wire.int8_projection => if (id == wire.text_conv.id) &self.int8_wait.conv else &self.int8_wait.projection,
            wire.int8_ffn => &self.int8_wait.ffn,
            wire.int8_qkvg => &self.int8_wait.qkvg,
            else => unreachable,
        };
        // Start the timeout at publication, not when the host resumes polling.
        const until = w.deadline();
        if (cancel) |token| try token.check();
        errdefer self.phase = .quarantined;
        try w.mailbox().publish(q, self.sequence);
        self.pending = .{
            .request = q,
            .bank = bank orelse 0,
            .output = sizes.output,
            .until = until,
            .cancel = cancel,
            .sample = sample,
        };
    }

    fn finishRequest(self: *Transport) Error![]const f16 {
        const ticket = if (self.pending) |*p| p else return error.Unavailable;
        defer self.pending = null;
        const w = self.worker.?;
        const q = ticket.request;
        self.phase = .quarantined;
        const r = try self.waitReply(w, ticket);
        const result = wire.check(q, r, ticket.output);
        result catch |err| {
            if (err == error.InvalidReply or err == error.RpcFailure) return err;
        };
        // Even a well-formed late status is not permission to issue the next
        // ticket. Expiry takes precedence over numerical failure/cancellation.
        const remaining = ticket.until.durationFromNow(w.sync.io()).raw.nanoseconds;
        if (remaining <= 0) return error.RpcTimeout;
        self.sequence = q.sequence;
        self.phase = .active;
        try result;
        if (ticket.cancel) |token| try token.check();
        const elapsed = @as(u64, w.timeout_ms) * std.time.ns_per_ms - @as(u64, @intCast(remaining));
        ticket.sample.record(q.n, @intCast(elapsed / std.time.ns_per_us), r.elapsed_us);
        self.last_elapsed_us = r.elapsed_us;
        const start_offset = if (ticket.bank == 0) wire.output_offset else wire.alt_output_offset;
        const bytes = w.buffers[0].bytes[start_offset..][0 .. ticket.output * @sizeOf(f16)];
        return @alignCast(std.mem.bytesAsSlice(f16, bytes));
    }

    pub fn stop(self: *Transport) Error!void {
        try self.enter();
        defer self.leave();
        if (self.pending != null) return error.Busy;
        const w = self.worker orelse return;
        if (self.phase == .idle) return;
        if (self.phase == .retired) return error.Unavailable;
        self.staged = 0;
        self.staged_bank = null;
        try self.dispatch(w, .stop, w.deadline());
        self.phase = .idle;
    }

    pub fn close(self: *Transport) Error!void {
        try self.enter();
        defer self.leave();
        if (self.pending != null) return error.Busy;
        self.timer.deinit();
        const w = self.worker orelse return;
        self.worker = null;
        defer w.release();
        if (self.phase != .retired) w.schedule(.shutdown);
        self.phase = .idle;
        self.staged = 0;
        self.staged_bank = null;
        try w.wait(&w.finished, w.deadline());
        try w.close_result;
    }
};

test "Hexagon expired registration retires allocated buffers before activation" {
    var arena: [wire.input_offset]u8 align(128) = undefined;
    var grant: [4096]u8 align(128) = @splat(1);
    const raw: [4096]u8 = @splat(2);
    var w: Worker = .{ .timeout_ms = 0, .count = 1 };
    w.buffers[0].bytes = &arena;
    w.buffers[1].bytes = &grant;
    var t: Transport = .{ .worker = &w };
    try std.testing.expectError(error.RpcTimeout, t.activate(&w, .{ .raw = &.{&raw} }, w.deadline()));
    try std.testing.expectEqual(Worker.Command.shutdown, w.command.load(.acquire));
    try std.testing.expect(std.mem.allEqual(u8, &grant, 1));
    try std.testing.expectError(error.Unavailable, t.start(&.{}));
    try std.testing.expectError(error.Unavailable, t.input(1));
}

test "Hexagon default transport is closed and timeout bounds precede driver access" {
    var t: Transport = .{};
    try std.testing.expectError(error.InvalidShape, Transport.open(0));
    try std.testing.expectError(error.InvalidShape, Transport.open(120_001));
    try std.testing.expectError(error.Unavailable, t.start(&.{}));
    try std.testing.expectError(error.Unavailable, t.input(1));
    try t.stop();
    try t.close();
}

test "Hexagon stale or unsuccessful STOP does not acknowledge release" {
    const stop: wire.Control = .{ .op = 3, .epoch = 17 };
    inline for (.{ "version", "op", "epoch", "slot", "fd", "bytes", "reserved" }) |name| {
        var bad = stop;
        @field(bad, name) += 1;
        try std.testing.expectError(error.InvalidReply, checkControl(stop, bad));
    }
    var failed = stop;
    failed.status = 4;
    try std.testing.expectError(error.RpcFailure, checkControl(stop, failed));
    failed.status = 5;
    try std.testing.expectError(error.InvalidReply, checkControl(stop, failed));
}

test "Hexagon staging replacement, cancellation and exhausted tickets never publish stale input" {
    var arena: [wire.input_offset + 3072 * 2]u8 align(128) = @splat(0);
    var w: Worker = .{ .timeout_ms = 1, .epoch = 41 };
    w.buffers[0].bytes = &arena;
    var t: Transport = .{ .worker = &w, .phase = .active };
    const text = @backingInt(model.Attention.text);
    _ = try t.input(3072);
    _ = try t.input(2048);
    try std.testing.expectError(error.InvalidShape, t.submit(2, text, 1, 0, 0, 0, null));
    _ = try t.input(3072);
    var cancel: workers.CancelToken = .{};
    cancel.cancel();
    try std.testing.expectError(error.Cancelled, t.submit(2, text, 1, 0, 0, 0, &cancel));
    try std.testing.expectError(error.InvalidShape, t.submit(2, text, 1, 0, 0, 0, null));
    t.sequence = std.math.maxInt(u32);
    try std.testing.expectError(error.Overflow, t.input(3072));
    try std.testing.expectError(error.Overflow, t.submit(2, text, 1, 0, 0, 0, null));
    try std.testing.expectEqual(0, w.mailbox().request.sequence);
}

test "Hexagon unexpected completion before publication blocks the slot" {
    var arena: [wire.input_offset + 3072 * 2]u8 align(128) = @splat(0);
    var w: Worker = .{ .timeout_ms = 1, .epoch = 42 };
    w.buffers[0].bytes = &arena;
    var t: Transport = .{ .worker = &w, .phase = .active };
    _ = try t.input(3072);
    w.mailbox().reply.sequence = 1;
    try std.testing.expectError(error.InvalidReply, t.submit(2, @backingInt(model.Attention.text), 1, 0, 0, 0, null));
    try std.testing.expectEqual(0, w.mailbox().request.sequence);
    try std.testing.expectError(error.Unavailable, t.input(3072));
}

test "Hexagon late reply after a polling timeout cannot resurrect the mailbox" {
    var arena: [wire.input_offset + 3072 * 2]u8 align(128) = @splat(0);
    var w: Worker = .{ .timeout_ms = 1, .epoch = 43 };
    w.buffers[0].bytes = &arena;
    var t: Transport = .{ .worker = &w, .phase = .active };
    const text = @backingInt(model.Attention.text);
    _ = try t.input(3072);
    try std.testing.expectError(error.RpcTimeout, t.submit(2, text, 1, 0, 0, 0, null));
    const box = w.mailbox();
    try std.testing.expectEqual(1, box.request.sequence);
    box.reply = .{ .sequence = 1, .epoch = 43, .status = 0, .op = 2, .id = text, .n = 1, .produced = 2048, .elapsed_us = 0 };
    try std.testing.expectError(error.Unavailable, t.input(3072));
    try std.testing.expectError(error.Unavailable, t.submit(2, text, 1, 0, 0, 0, null));
    try std.testing.expectEqual(1, box.request.sequence);
}

test "Hexagon QKVG packed Q reference cannot turn a stale completion into a new ticket" {
    const count = 3 * 2048;
    var arena: [wire.input_offset + count * 2]u8 align(128) = @splat(0);
    var w: Worker = .{ .timeout_ms = 1, .epoch = 44, .count = 1 };
    w.sizes[0] = 8 << 20;
    w.buffers[0].bytes = &arena;
    var t: Transport = .{ .worker = &w, .phase = .active };
    _ = try t.input(count);
    const box = w.mailbox();
    box.reply.sequence = 1;
    try std.testing.expectError(error.InvalidReply, t.submit(4, wire.ref(1, 4 << 20), 3, wire.ref(1, 0), wire.ref(1, 1 << 20), wire.ref(1, 2 << 20), null));
    try std.testing.expectEqual(0, box.request.sequence);
    try std.testing.expectError(error.Unavailable, t.input(count));
}

test "Hexagon timer prediction discounts host descheduling and ignores mismatched row counts" {
    const testing = std.testing;
    var sample: WaitSample = .{};
    sample.record(512, 40_000, 3_000);
    const budget = std.time.ns_per_s;
    const delay = sample.sleepNs(512, 2_800_000, budget, .io_uring_timer);
    try testing.expect(delay > 150_000 and delay <= 200_000);
    try testing.expect(sample.sleepNs(32, 0, budget, .io_uring_timer) < delay);
    sample.record(512, 3_000, std.math.maxInt(u32));
    try testing.expectEqual(delay, sample.sleepNs(512, 2_800_000, budget, .io_uring_timer));
}

test "Hexagon sleep prediction accounts for paired staging and bounds cold, early and late wakes" {
    for ([_]WaitMode{ .io_uring_timer, .sleep }) |mode| try checkPrediction(mode);
}

fn checkPrediction(mode: WaitMode) !void {
    const testing = std.testing;
    var sample: WaitSample = .{};
    const budget = std.time.ns_per_s;
    const cold = sample.sleepNs(1, 0, budget, mode);
    try testing.expect(cold > 0);
    sample.record(512, 40_000, 3_000);
    try testing.expectEqual(cold, sample.sleepNs(1, 0, budget, mode));
    // Already spent 2.8 ms staging the other bank. Neither a descheduled
    // host nor an early wake should restart the entire predicted wait.
    const left = sample.sleepNs(512, 2_800_000, budget, mode);
    try testing.expect(left > cold and left <= 200_000);
    try testing.expect(sample.sleepNs(512, 2_810_000, budget, mode) < left);
    try testing.expect(sample.sleepNs(512, 3_000_000, budget, mode) > 0);
    const late = sample.sleepNs(512, 8_000_000, budget, mode);
    try testing.expect(late > cold and late <= 500_000);
    sample.record(1, 200, std.math.maxInt(u32));
    try testing.expect(sample.sleepNs(1, 0, budget, mode) <= 200_000);
    try testing.expectEqual(17, sample.sleepNs(1, 0, 17, mode));
    try testing.expectEqual(0, sample.sleepNs(1, 0, 0, mode));
}

test "Hexagon one-row waits stay bounded across a long stall and block on every missed prediction" {
    const testing = std.testing;
    const us = std.time.ns_per_us;
    const budget = 120 * std.time.ns_per_s;
    // The first whole microsecond that would wrap a 32-bit conversion to ns.
    const stalled_us = std.math.maxInt(u32) / us + 1;
    for ([_]WaitMode{ .io_uring_timer, .sleep }) |mode| {
        var sample: WaitSample = .{};
        const cold = sample.sleepNs(1, 0, budget, mode);
        sample.record(1, stalled_us, 0);
        const stalled = sample.sleepNs(1, 0, budget, mode);
        try testing.expect(stalled > cold and stalled <= 500 * us);

        // After prefill, a short DSP measurement must override host descheduling.
        sample.record(512, 40_000, 3_000);
        sample.record(1, stalled_us, 100);
        const first = sample.sleepNs(1, 0, budget, mode);
        try testing.expect(first > cold and first <= 100 * us);
        for ([_]u64{ first, 100 * us, 108 * us, 113 * us, budget - 1 }) |elapsed| {
            const left = budget - elapsed;
            const retry = sample.sleepNs(1, elapsed, left, mode);
            try testing.expect(retry > 0 and retry <= @min(left, 500 * us));
        }
    }
}

const PairMailbox = struct {
    const text = @backingInt(model.Attention.text);
    const hidden = 512 * 2048;
    const flash = 512 * 3072;

    fn init() !Worker {
        // Raw pages avoid allocator poisoning of the entire IO reservation.
        // Only the mailbox and individual input/output sentinels are touched.
        const base = std.heap.page_allocator.rawAlloc(wire.io_bytes, .fromByteUnits(128), @returnAddress()) orelse return error.OutOfMemory;
        var w: Worker = .{ .timeout_ms = 1000, .epoch = 45, .count = 1 };
        w.sizes[0] = 32 << 20;
        w.buffers[0].bytes = @alignCast(base[0..wire.io_bytes]);
        @memset(std.mem.asBytes(w.mailbox()), 0);
        return w;
    }

    fn deinit(w: *Worker) void {
        std.heap.page_allocator.rawFree(w.buffers[0].bytes, .fromByteUnits(128), @returnAddress());
    }

    fn reply(box: *Mailbox, status: u32, produced: u32, elapsed_us: u32) void {
        const q = box.request;
        box.reply = .{
            .sequence = q.sequence,
            .epoch = q.epoch,
            .status = status,
            .op = q.op,
            .id = q.id,
            .n = q.n,
            .produced = produced,
            .elapsed_us = elapsed_us,
        };
    }

    fn reject(result: anytype) !void {
        _ = result catch return;
        return error.TestUnexpectedResult;
    }
};

test "Hexagon rejected one-row replies preserve a warm estimate and only timely matches release the slot" {
    const testing = std.testing;
    const P = PairMailbox;
    var arena: [wire.input_offset + 3072 * 2]u8 align(128) = @splat(0);
    var w: Worker = .{ .timeout_ms = 120_000, .epoch = 46 };
    w.buffers[0].bytes = &arena;
    var t: Transport = .{ .worker = &w, .phase = .active, .last_elapsed_us = 89 };
    const sample = &t.attention_wait[P.text - 1];
    sample.record(1, 100, 89);
    const delay = sample.sleepNs(1, 0, std.time.ns_per_s, t.wait_mode);

    for ([_]enum { numerical, cancelled, late }{ .numerical, .cancelled, .late }) |fault| {
        var cancel: workers.CancelToken = .{};
        _ = try t.input(3072);
        try t.publish(null, 2, P.text, 1, 0, 0, 0, &cancel);
        if (fault == .numerical) P.reply(w.mailbox(), 3, 0, 1) else P.reply(w.mailbox(), 0, 2048, 1);
        switch (fault) {
            .numerical => try testing.expectError(error.NonFinite, t.finishRequest()),
            .cancelled => {
                cancel.cancel();
                try testing.expectError(error.Cancelled, t.finishRequest());
            },
            .late => {
                t.pending.?.until = .fromNow(w.sync.io(), .{ .clock = .awake, .raw = .fromMilliseconds(0) });
                try testing.expectError(error.RpcTimeout, t.finishRequest());
            },
        }
        try testing.expectEqual(delay, sample.sleepNs(1, 0, std.time.ns_per_s, t.wait_mode));
        try testing.expectEqual(89, t.last_elapsed_us);
    }
    try testing.expectEqual(3, w.mailbox().request.sequence);
    try testing.expectError(error.Unavailable, t.input(3072));
}

test "Hexagon sleeping pair accepts an early reply but quarantines one visible after expiry" {
    const testing = std.testing;
    const P = PairMailbox;
    var w = try P.init();
    defer P.deinit(&w);
    var t: Transport = .{ .worker = &w, .phase = .active, .wait_mode = .sleep };
    const box = w.mailbox();
    _ = try t.pairInput(1, P.flash);
    try t.issuePair(1, 2, P.text, 512, 0, 0, 0, null);
    _ = try t.pairInput(0, P.flash);
    P.reply(box, 0, P.hidden, 37);
    try testing.expectEqual(P.hidden, (try t.completePair()).len);
    try testing.expect(t.attention_wait[P.text - 1].us <= 37);

    try t.issuePair(0, 2, P.text, 512, 0, 0, 0, null);
    t.pending.?.until = .fromNow(w.sync.io(), .{ .clock = .awake, .raw = .fromMilliseconds(0) });
    P.reply(box, 0, P.hidden, 900);
    try testing.expectError(error.RpcTimeout, t.completePair());
    try testing.expectError(error.Unavailable, t.pairInput(1, P.flash));
    try testing.expectEqual(2, box.request.sequence);
    try testing.expectEqual(37, t.last_elapsed_us);
}

test "Hexagon expired matching replies never release the mailbox or train waits" {
    const P = PairMailbox;
    for ([_]enum { success, numerical, cancelled }{ .success, .numerical, .cancelled }) |result| {
        var w = try P.init();
        defer P.deinit(&w);
        var t: Transport = .{ .worker = &w, .phase = .active };
        var cancel: workers.CancelToken = .{};
        _ = try t.pairInput(1, P.flash);
        try t.issuePair(1, 2, P.text, 512, 0, 0, 0, &cancel);
        _ = try t.pairInput(0, P.flash);
        t.pending.?.until = .fromNow(w.sync.io(), .{ .clock = .awake, .raw = .fromMilliseconds(0) });
        if (result == .cancelled) cancel.cancel();
        if (result == .numerical) P.reply(w.mailbox(), 3, 0, 11) else P.reply(w.mailbox(), 0, P.hidden, 11);
        try std.testing.expectError(error.RpcTimeout, t.completePair());
        try std.testing.expectError(error.Unavailable, t.issuePair(0, 2, P.text, 512, 0, 0, 0, null));
        try std.testing.expectError(error.Unavailable, t.pairInput(1, P.flash));
        try std.testing.expectEqual(0, t.attention_wait[P.text - 1].us);
        try std.testing.expectEqual(1, w.mailbox().request.sequence);
    }
}

test "Hexagon one live ticket allows opposite input staging and preserves the previous bank result" {
    const testing = std.testing;
    const P = PairMailbox;
    var w = try P.init();
    defer P.deinit(&w);
    var t: Transport = .{ .worker = &w, .phase = .active };
    const box = w.mailbox();
    const io = std.mem.bytesAsSlice(f16, w.buffers[0].bytes);
    const out0 = io[(80 << 19)..][0 .. 512 * 6144];
    const out1 = io[(88 << 19)..][0..P.hidden];
    const conv = model.find(6144, 2048).?.id;
    const max_flash = 512 * 2048 + 2 * 19456 * 512;

    try testing.expectError(error.Unavailable, t.completePair());
    const a = try t.pairInput(0, P.hidden);
    try testing.expectEqual(P.hidden, a.len);
    a[0] = 11;
    try t.issuePair(0, 9, conv, 512, 0, 1, 128, null);
    const first: wire.Request = .{ .sequence = 1, .epoch = 45, .op = 9, .id = conv, .n = 512, .past = 0, .slot = 1, .offset = 128 };
    try testing.expectEqual(first, box.request);
    try testing.expectError(error.Busy, t.pairInput(0, P.hidden));
    try testing.expectError(error.Busy, t.stop());
    try testing.expectError(error.Busy, t.close());
    try P.reject(t.input(P.flash));
    try P.reject(t.submit(2, P.text, 512, 0, 0, 0, null));
    const b = try t.pairInput(1, max_flash);
    try testing.expectEqual(max_flash, b.len);
    b[0] = 22;
    b[b.len - 1] = 23;
    try testing.expectEqual(11, io[4096 / 2]);
    try testing.expectEqual(22, io[40 << 19]);
    try testing.expectEqual(23, io[(80 << 19) - 1]);
    try testing.expectError(error.Busy, t.issuePair(1, 2, P.text, 512, 18944, 0, 0, null));
    try testing.expectEqual(first, box.request);

    out0[0] = 31;
    out0[out0.len - 1] = 32;
    P.reply(box, 0, out0.len, 37);
    const result0 = try t.completePair();
    try testing.expectEqual(out0.len, result0.len);
    try testing.expectEqual(37, t.last_elapsed_us);
    try testing.expectError(error.Unavailable, t.completePair());
    try t.issuePair(1, 2, P.text, 512, 18944, 0, 0, null);
    const second: wire.Request = .{ .sequence = 2, .epoch = 45, .op = 18, .id = P.text, .n = 512, .past = 18944, .slot = 0, .offset = 0 };
    try testing.expectEqual(second, box.request);
    try testing.expectError(error.Busy, t.pairInput(1, P.flash));
    const next = try t.pairInput(0, P.hidden);
    next[0] = 44;
    out1[0] = 51;
    out1[out1.len - 1] = 52;
    try testing.expectEqual(31, result0[0]);
    try testing.expectEqual(32, result0[result0.len - 1]);
    P.reply(box, 0, out1.len, 73);
    const result1 = try t.completePair();
    try testing.expectEqual(out1.len, result1.len);
    try testing.expectEqual(73, t.last_elapsed_us);
    try testing.expectEqual(31, result0[0]);

    try t.issuePair(0, 11, model.find(7680, 2048).?.id, 512, 1, (10 << 20) | 1, (20 << 20) | 1, null);
    try testing.expectEqual(3, box.request.sequence);
    try testing.expectEqual(11, box.request.op);
    try testing.expectEqual(44, io[4096 / 2]);
    out0[0] = 61;
    try testing.expectEqual(51, result1[0]);
    try testing.expectEqual(52, result1[result1.len - 1]);
    _ = try t.pairInput(1, P.hidden);
    P.reply(box, 0, P.hidden, 83);
    t.discardPair();
    t.discardPair();
    try testing.expectError(error.Unavailable, t.completePair());
    try P.reject(t.issuePair(1, 9, conv, 512, 0, 1, 128, null));
    _ = try t.input(P.flash);
    try testing.expectEqual(3, box.request.sequence);
}

test "Hexagon paired history borrows only A's bounded tail during the matching B FFN" {
    const testing = std.testing;
    const P = PairMailbox;
    var w = try P.init();
    defer P.deinit(&w);
    var t: Transport = .{ .worker = &w, .phase = .active };
    const box = w.mailbox();
    const io = std.mem.bytesAsSlice(f16, w.buffers[0].bytes);
    for ([_]usize{ 256, 512 }) |n| {
        const hidden = n * 2048;
        const max_past = (wire.alt_input_offset - wire.input_offset - hidden * 2) / (2 * 512 * 2) - n;
        var cancel: workers.CancelToken = .{};
        try testing.expectError(error.InvalidShape, t.pairHistory(n, 1024));
        const b = try t.pairInput(1, hidden);
        b[0] = 9;
        try t.issuePair(1, wire.int8_ffn, wire.text_ffn.up.id, n, 1, (10 << 20) | 1, (20 << 20) | 1, &cancel);
        _ = try t.pairInput(0, hidden - 1);
        try testing.expectError(error.InvalidShape, t.pairHistory(n, 1024));
        P.reply(box, 0, @intCast(hidden), 1);
        t.discardPair();

        _ = try t.pairInput(1, hidden);
        try t.issuePair(1, wire.int8_ffn, wire.text_ffn.up.id, n, 1, (10 << 20) | 1, (20 << 20) | 1, &cancel);
        const a = try t.pairInput(0, hidden);
        a[hidden - 1] = 7;
        try testing.expectError(error.InvalidShape, t.pairHistory(768 - n, 1024));
        try testing.expectError(error.InvalidShape, t.pairHistory(n, max_past + 1));
        try testing.expectError(error.InvalidShape, t.pairHistory(n, std.math.maxInt(usize)));
        const tail = try t.pairHistory(n, max_past);
        tail[0] = 3;
        tail[tail.len - 1] = 4;
        try testing.expectEqual(7, a[hidden - 1]);
        try testing.expectEqual(3, io[wire.input_offset / 2 + hidden]);
        try testing.expectEqual(4, io[wire.alt_input_offset / 2 - 1]);
        try testing.expectEqual(9, io[wire.alt_input_offset / 2]);
        try testing.expectEqual(hidden, t.staged);
        P.reply(box, 0, @intCast(hidden), 1);
        cancel.cancel();
        try testing.expectError(error.Cancelled, t.pairHistory(n, 1024));
        t.discardPair();
    }
}

test "Hexagon narrow paired Flash requires exact spans through the last bank-one element" {
    const testing = std.testing;
    const P = PairMailbox;
    var w = try P.init();
    defer P.deinit(&w);
    var t: Transport = .{ .worker = &w, .phase = .active };
    const box = w.mailbox();
    const n = 256;
    const hidden = n * 2048;
    for ([_]u1{ 0, 1 }) |bank| {
        const past: u32 = if (bank == 0) 19456 else 19712;
        const count = hidden + 2 * (past + n) * 512;
        _ = try t.pairInput(bank, count - 1);
        try testing.expectError(error.InvalidShape, t.issuePair(bank, 2, P.text, n, past, 0, 0, null));
        _ = try t.pairInput(bank, count);
        try t.issuePair(bank, 2, P.text, n, past, 0, 0, null);
        try testing.expectEqual(n, box.request.n);
        try testing.expectEqual(past, box.request.past);
        try testing.expectEqual(@as(u32, if (bank == 0) 2 else 18), box.request.op);
        P.reply(box, 0, hidden, 37);
        try testing.expectEqual(hidden, (try t.completePair()).len);
    }
    try testing.expectError(error.InvalidShape, t.pairInput(1, hidden + 2 * 19969 * 512));
    try testing.expectEqual(2, box.request.sequence);
}

test "Hexagon paired publication requires the exact bank, span and untagged text operation" {
    const testing = std.testing;
    const P = PairMailbox;
    var w = try P.init();
    defer P.deinit(&w);
    var t: Transport = .{ .worker = &w, .phase = .active };
    const box = w.mailbox();
    const conv = model.find(6144, 2048).?.id;
    for ([_]u1{ 0, 1 }) |bank| {
        const capacity = ((40 << 20) - @as(usize, if (bank == 0) 4096 else 0)) / 2;
        try testing.expectError(error.InvalidShape, t.pairInput(bank, 0));
        try testing.expectError(error.InvalidShape, t.pairInput(bank, capacity + 1));
        // These are legal ordinary integer spans, including on untagged bank zero.
        // A paired denial must consume the stage without publishing it.
        for ([_]usize{ 64, 128, 192, 320, 384, 448 }) |n| {
            _ = try t.pairInput(bank, n * 2048);
            try testing.expectError(error.InvalidShape, t.issuePair(bank, 9, conv, n, 0, 1, 0, null));
        }
        _ = try t.pairInput(bank, P.hidden - 1);
        try testing.expectError(error.InvalidShape, t.issuePair(bank, 9, conv, 512, 0, 1, 0, null));
        _ = try t.pairInput(bank, P.hidden);
        try P.reject(t.issuePair(bank ^ 1, 9, conv, 512, 0, 1, 0, null));
        t.discardPair();
        for ([_]u32{ 1, 25, 0x80000009 }) |op| {
            _ = try t.pairInput(bank, P.hidden);
            try P.reject(t.issuePair(bank, op, conv, 512, 0, 1, 0, null));
            t.discardPair();
        }
        _ = try t.pairInput(bank, 512 * (768 + 2 * 384));
        try P.reject(t.issuePair(bank, 2, @backingInt(model.Attention.audio), 512, 0, 0, 0, null));
        t.discardPair();
    }
    _ = try t.input(P.hidden);
    try P.reject(t.issuePair(0, 9, conv, 512, 0, 1, 0, null));
    t.discardPair();
    _ = try t.input(1);
    try testing.expectError(error.InvalidShape, t.submit(9, conv, 512, 0, 1, 0, null));
    _ = try t.pairInput(0, P.hidden);
    try P.reject(t.submit(9, conv, 512, 0, 1, 0, null));
    t.discardPair();
    var cancel: workers.CancelToken = .{};
    cancel.cancel();
    _ = try t.pairInput(1, P.flash);
    try testing.expectError(error.Cancelled, t.issuePair(1, 2, P.text, 512, 0, 0, 0, &cancel));
    try P.reject(t.issuePair(1, 2, P.text, 512, 0, 0, 0, null));
    try testing.expectEqual(0, box.request.sequence);
    try testing.expectError(error.Unavailable, t.completePair());
}

test "Hexagon paired matching numerical failure retires the ticket without exposing a result" {
    const testing = std.testing;
    const P = PairMailbox;
    var w = try P.init();
    defer P.deinit(&w);
    var t: Transport = .{ .worker = &w, .phase = .active };
    const box = w.mailbox();
    _ = try t.pairInput(1, P.hidden);
    try t.issuePair(1, 12, (4 << 20) | 1, 512, 1, (1 << 20) | 1, (2 << 20) | 1, null);
    try testing.expectEqual(28, box.request.op);
    P.reply(box, 3, 0, 999);
    try testing.expectError(error.NonFinite, t.completePair());
    try testing.expectError(error.Unavailable, t.completePair());
    _ = try t.pairInput(1, P.flash);
    try t.issuePair(1, 2, P.text, 512, 0, 0, 0, null);
    try testing.expectEqual(2, box.request.sequence);
    P.reply(box, 0, P.hidden, 77);
    _ = try t.completePair();
    try testing.expectEqual(77, t.last_elapsed_us);
    try P.reject(t.issuePair(1, 2, P.text, 512, 0, 0, 0, null));
}

test "Hexagon ambiguous paired completions quarantine both banks even after discard and late success" {
    for ([_]WaitMode{ .io_uring_timer, .sleep }) |mode| try checkAmbiguousPair(mode);
}

fn checkAmbiguousPair(mode: WaitMode) !void {
    const testing = std.testing;
    const P = PairMailbox;
    const Fault = enum { stale, tag, epoch, sequence, rows, count, rpc, cancel, timeout, discard };
    for ([_]Fault{ .stale, .tag, .epoch, .sequence, .rows, .count, .rpc, .cancel, .timeout, .discard }) |fault| {
        var w = try P.init();
        defer P.deinit(&w);
        if (fault == .timeout) w.timeout_ms = 1;
        var t: Transport = .{ .worker = &w, .phase = .active, .wait_mode = mode };
        t.initTimer();
        defer t.timer.deinit();
        var cancel: workers.CancelToken = .{};
        const box = w.mailbox();
        _ = try t.pairInput(1, P.flash);
        if (fault == .stale) {
            box.reply.sequence = 1;
            try testing.expectError(error.InvalidReply, t.issuePair(1, 2, P.text, 512, 0, 0, 0, null));
            try testing.expectEqual(0, box.request.sequence);
        } else {
            try t.issuePair(1, 2, P.text, 512, 0, 0, 0, &cancel);
            _ = try t.pairInput(0, P.flash);
            if (fault != .cancel and fault != .timeout) P.reply(box, 0, P.hidden, 37);
            switch (fault) {
                .stale => unreachable,
                .tag, .discard => box.reply.op = 2,
                .epoch => box.reply.epoch += 1,
                .sequence => box.reply.sequence += 1,
                .rows => box.reply.n = 256,
                .count => box.reply.produced -= 1,
                .rpc => box.reply.status = 4,
                .cancel => cancel.cancel(),
                .timeout => {},
            }
            switch (fault) {
                .discard => t.discardPair(),
                .cancel => try testing.expectError(error.Cancelled, t.completePair()),
                .timeout => try testing.expectError(error.RpcTimeout, t.completePair()),
                .rpc => try testing.expectError(error.RpcFailure, t.completePair()),
                else => try testing.expectError(error.InvalidReply, t.completePair()),
            }
            P.reply(box, 0, P.hidden, 37);
        }
        t.discardPair();
        try testing.expectError(error.Unavailable, t.completePair());
        try testing.expectError(error.Unavailable, t.pairInput(0, P.flash));
        try testing.expectError(error.Unavailable, t.pairInput(1, P.flash));
        try testing.expectError(error.Unavailable, t.input(P.flash));
        try testing.expectError(error.Unavailable, t.submit(2, P.text, 512, 0, 0, 0, null));
    }
}
