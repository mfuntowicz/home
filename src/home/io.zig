// Bounded Zig I/O service (io_uring + fallback + test backend).
//
// Callers own descriptor policy: never submit descriptors owned by a library
// (SQLite WAL/fsync, BlueZ D-Bus, TLS internals). Those libraries keep their
// own I/O; only readiness integration is allowed. CPU-only and in-memory work
// require no backend. Ambiguous physical effects (writes/connect) are never
// reissued through the fallback path after submission.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const posix = std.posix;
const IoUring = linux.IoUring;

pub const OpKind = enum { read, write, accept, connect, recvfrom, sendto };
pub const op_count = @typeInfo(OpKind).@"enum".field_names.len;

pub const Priority = enum { normal, control };

pub const BackendKind = enum { linux_io_uring, fallback, test_backend };

pub const FallbackReason = enum {
    none,
    not_linux,
    forced_fallback,
    ring_unavailable,
    ring_denied,
    kernel_unsupported,
    probe_failed,
    opcode_unsupported,
    operation_unsupported,
    test_backend,
};

pub const OpSupport = struct {
    opcode_supported: bool = false,
    actual_supported: bool = false,
    backend: BackendKind = .fallback,
    fallback_reason: FallbackReason = .none,
    submitted: u64 = 0,
    completed: u64 = 0,
    errors: u64 = 0,
    fallback_runs: u64 = 0,
};

pub const Probe = struct {
    kernel: [65]u8 = @splat(0),
    kernel_len: u8 = 0,
    is_linux: bool = false,
    backend: BackendKind = .fallback,
    fallback_reason: FallbackReason = .not_linux,
    ring_attempted: bool = false,
    ring_created: bool = false,
    entries_requested: u16 = 0,
    entries_granted: u16 = 0,
    features: u32 = 0,
    setup_flags: u32 = 0,
    supported_opcodes: u16 = 0,
    cancel_actual_supported: bool = false,
    ops: [op_count]OpSupport = @splat(.{}),
    stale_completions: u64 = 0,
    interrupts: u64 = 0,
    timeouts: u64 = 0,
    cancellations: u64 = 0,
    late_cancel_successes: u64 = 0,
    queue_full: u64 = 0,
    submissions_failed: u64 = 0,

    pub fn kernelRelease(self: *const Probe) []const u8 {
        return self.kernel[0..self.kernel_len];
    }
};

pub const ClockFn = *const fn (*anyopaque) u64;

fn monoMs() u64 {
    if (builtin.os.tag != .linux) return 0;
    var ts: linux.timespec = std.mem.zeroes(linux.timespec);
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    const sec: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
    const nsec: u64 = if (ts.nsec < 0) 0 else @intCast(@min(ts.nsec, 999_999_999));
    return (std.math.mul(u64, sec, 1000) catch std.math.maxInt(u64)) +|
        nsec / 1_000_000;
}

pub const Clock = struct {
    context: ?*anyopaque = null,
    now_ms_fn: ?ClockFn = null,

    pub fn nowMs(self: Clock) u64 {
        if (self.now_ms_fn) |now_fn| {
            if (self.context) |context| return now_fn(context);
        }
        return monoMs();
    }
};

pub const BackendPreference = enum { auto, fallback };

pub const Config = struct {
    backend: BackendPreference = .auto,
    max_inflight: u32 = 256,
    reserved_control: u32 = 8,
    max_buffer_bytes: usize = 64 * 1024,
    max_completions: u32 = 0,
    clock: Clock = .{},
    run_probe_selftest: bool = true,
};

pub const Slot = struct {
    index: u32,
    generation: u32,

    pub fn eql(self: Slot, other: Slot) bool {
        return self.index == other.index and self.generation == other.generation;
    }
};

pub const Request = struct {
    op: OpKind,
    fd: posix.fd_t,
    buffer: []u8 = &.{},
    /// Keep the buffer stable until final completion, including after cancel.
    /// recvfrom always borrows; read, write and sendto otherwise stage a copy.
    borrow_buffer: bool = false,
    /// Listener recvfrom only: borrow now, but allow submission to share
    /// the next ring enter, at latest on poll (even with a zero timeout).
    defer_recvfrom: bool = false,
    /// Caller identifier returned unchanged even when a slot is reused.
    tag: usize = 0,
    offset: ?u64 = null,
    deadline_mono_ms: ?u64 = null,
    /// Destination sockaddr for connect/sendto, copied on submission.
    addr: []const u8 = &.{},
    priority: Priority = .normal,
};

pub const IoError = enum {
    not_found,
    permission,
    connection_refused,
    connection_reset,
    broken_pipe,
    would_block,
    invalid_argument,
    not_supported,
    already_exists,
    no_space,
    no_device,
    busy,
    io,
    other,
};

pub const Result = union(enum) {
    ok: usize,
    fd: posix.fd_t,
    cancelled,
    timeout,
    err: IoError,
};

pub const Completion = struct {
    slot: Slot,
    op: OpKind,
    result: Result,
    tag: usize = 0,
    /// For recvfrom, result.ok is the full datagram length (MSG_TRUNC).
    /// Only peer[0..peer_len] and the bytes that fit in the buffer are valid.
    peer: [128]u8 align(8) = undefined,
    peer_len: linux.socklen_t = 0,
};

pub const SubmitError = error{
    QueueFull,
    ShuttingDown,
    Unsupported,
    InvalidBuffer,
    BufferTooLarge,
    InvalidAddress,
    InvalidOffset,
    OutOfMemory,
};

pub const PollError = error{Unexpected};

pub const TestCompletion = union(enum) {
    ok: usize,
    data: []const u8,
    datagram: struct { data: []const u8, peer: []const u8 },
    fd: posix.fd_t,
    cancelled,
    err: IoError,
};

pub const TestConfig = struct {
    config: Config = .{},
    unsupported_ops: [op_count]bool = @splat(false),
    initial_mono_ms: u64 = 0,
};

pub const CancelError = error{ NotFound, ShuttingDown };
pub const TestCompleteError = error{ NotTestBackend, NotFound, QueueFull, InvalidResult, ShuttingDown };
pub const TestStaleError = error{ NotTestBackend, NotReused };
pub const TestHookError = error{NotTestBackend};

const SlotState = enum { free, pending_submit, active };
const CancelReason = enum { user, timeout, shutdown };
const ConnectState = enum { not_attempted, in_progress };

const SlotEntry = struct {
    state: SlotState = .free,
    generation: u32 = 0,
    op: OpKind = .read,
    fd: posix.fd_t = -1,
    priority: Priority = .normal,
    backend: BackendKind = .fallback,
    buffer: []u8 = &.{},
    owns_buffer: bool = false,
    tag: usize = 0,
    user_buffer: []u8 = &.{},
    offset: ?u64 = null,
    deadline_ms: ?u64 = null,
    addr: [128]u8 align(8) = undefined,
    addr_len: linux.socklen_t = 0,
    iov: posix.iovec = undefined,
    msg: linux.msghdr = undefined,
    cancel_reason: ?CancelReason = null,
    cancel_sqe_sent: bool = false,
    connect_state: ConnectState = .not_attempted,
    orig_flags: ?u32 = null,

    // Both the header and its pointees must survive submission and cancellation.
    fn datagramMsg(self: *SlotEntry, addr_len: linux.socklen_t) *linux.msghdr {
        self.iov = .{ .base = self.buffer.ptr, .len = self.buffer.len };
        self.msg = .{
            .name = @ptrCast(&self.addr),
            .namelen = addr_len,
            .iov = @ptrCast(&self.iov),
            .iovlen = 1,
            .control = null,
            .controllen = 0,
            .flags = 0,
        };
        return &self.msg;
    }
};

const TestState = struct {
    clock_ms: u64 = 0,
    unsupported_ops: [op_count]bool = @splat(false),

    fn nowFn(context: *anyopaque) u64 {
        const self: *TestState = @ptrCast(@alignCast(context));
        return self.clock_ms;
    }
};

const CANCEL_TAG: u64 = 0x8000_0000_0000_0000;

var probe_socket_counter: std.atomic.Value(u32) = std.atomic.Value(u32).init(1);
var probe_buf: [4]u8 = undefined;
var probe_addr: linux.sockaddr.un = undefined;
var probe_recv: SlotEntry = .{};
var probe_send: SlotEntry = .{};

fn nextGeneration(generation: u32) u32 {
    const next = (generation +% 1) & 0x7fff_ffff;
    return if (next == 0) 1 else next;
}

fn encodeOp(slot: Slot) u64 {
    return (@as(u64, slot.generation) << 32) | @as(u64, slot.index);
}

fn encodeCancel(slot: Slot) u64 {
    return CANCEL_TAG | @as(u64, slot.index);
}

fn errnoFromRes(res: i32) linux.E {
    const code: u16 = @intCast(-res);
    return @fromBackingInt(code);
}

fn mapErrno(err: linux.E) IoError {
    return switch (err) {
        .NOENT => .not_found,
        .ACCES, .PERM => .permission,
        .CONNREFUSED => .connection_refused,
        .CONNRESET => .connection_reset,
        .PIPE => .broken_pipe,
        .AGAIN => .would_block,
        .INVAL, .BADF, .FAULT, .ISCONN => .invalid_argument,
        .OPNOTSUPP, .NOSYS => .not_supported,
        .EXIST => .already_exists,
        .NOSPC, .DQUOT => .no_space,
        .NXIO, .NODEV => .no_device,
        .BUSY => .busy,
        .IO => .io,
        else => .other,
    };
}

fn copyKernelRelease(probe: *Probe) void {
    if (builtin.os.tag != .linux) return;
    var uts: linux.utsname = std.mem.zeroes(linux.utsname);
    if (linux.errno(linux.uname(&uts)) != .SUCCESS) return;
    const release = std.mem.sliceTo(&uts.release, 0);
    const copy_len = @min(release.len, probe.kernel.len - 1);
    @memcpy(probe.kernel[0..copy_len], release[0..copy_len]);
    probe.kernel[copy_len] = 0;
    probe.kernel_len = @intCast(copy_len);
}

fn nextPowerOfTwo(entries_in: u32) u16 {
    var value: u32 = @max(entries_in, 8);
    value -= 1;
    value |= value >> 1;
    value |= value >> 2;
    value |= value >> 4;
    value |= value >> 8;
    value |= value >> 16;
    value += 1;
    if (value > 32768) return 32768;
    return @intCast(value);
}

fn opcodeFor(op: OpKind) linux.IORING_OP {
    return switch (op) {
        .read => .READ,
        .write => .WRITE,
        .accept => .ACCEPT,
        .connect => .CONNECT,
        .recvfrom => .RECVMSG,
        .sendto => .SENDMSG,
    };
}

fn rawPoll(fds: []linux.pollfd, timeout_ms: i32) RingWait {
    const rc = linux.poll(fds.ptr, fds.len, timeout_ms);
    return switch (linux.errno(rc)) {
        .SUCCESS => if (rc == 0) .timeout else .ready,
        .INTR => .interrupted,
        else => .failed,
    };
}

const RingWait = enum { ready, timeout, interrupted, failed };

/// Only deferred rings must enter the kernel to run task work. Legacy
/// rings signal their fd and may predate IORING_ENTER_EXT_ARG.
fn ringWaitEvent(ring: *IoUring, timeout_ms: i32) RingWait {
    if (timeout_ms < 0) {
        _ = ring.enter(0, 1, linux.IORING_ENTER_GETEVENTS) catch |err| switch (err) {
            error.SignalInterrupt => return .interrupted,
            else => return .failed,
        };
        return .ready;
    }
    if (timeout_ms == 0) {
        _ = ring.enter(0, 0, linux.IORING_ENTER_GETEVENTS) catch |err| switch (err) {
            error.SignalInterrupt => return .interrupted,
            else => return .failed,
        };
        return .ready;
    }
    if (ring.flags & linux.IORING_SETUP_DEFER_TASKRUN == 0) {
        var fds = [_]linux.pollfd{.{ .fd = ring.fd, .events = linux.POLL.IN, .revents = 0 }};
        const status = rawPoll(&fds, timeout_ms);
        if (status == .ready and fds[0].revents & linux.POLL.IN == 0) return .failed;
        return status;
    }
    return timedEnter(ring.fd, .{
        .sec = @divTrunc(timeout_ms, 1000),
        .nsec = @as(i64, @rem(timeout_ms, 1000)) * 1_000_000,
    });
}

fn timedEnter(fd: linux.fd_t, timeout: linux.kernel_timespec) RingWait {
    const arg = linux.io_uring_getevents_arg{
        .sigmask = 0,
        .sigmask_sz = 0,
        .pad = 0,
        .ts = @intFromPtr(&timeout),
    };
    const res = linux.syscall6(
        .io_uring_enter,
        @as(u32, @bitCast(fd)),
        0,
        1,
        linux.IORING_ENTER_GETEVENTS | linux.IORING_ENTER_EXT_ARG,
        @intFromPtr(&arg),
        @sizeOf(linux.io_uring_getevents_arg),
    );
    return switch (linux.errno(res)) {
        .SUCCESS => .ready,
        .TIME => .timeout,
        .INTR => .interrupted,
        else => .failed,
    };
}

/// Private, submission-free timer for short, bounded rechecks of shared
/// memory. EXT_ARG waits synchronously: no mapped queues, outstanding SQEs
/// or timeout buffers left for teardown, and no change to thread timer slack.
pub const RingTimer = struct {
    fd: linux.fd_t = -1,

    pub fn init() RingTimer {
        if (builtin.os.tag != .linux) return .{};
        var params = std.mem.zeroes(linux.io_uring_params);
        const rc = linux.io_uring_setup(1, &params);
        if (linux.errno(rc) != .SUCCESS) return .{};
        const fd: linux.fd_t = @intCast(rc);
        if (params.features & linux.IORING_FEAT_EXT_ARG == 0 or
            timedEnter(fd, .{ .sec = 0, .nsec = 1 }) != .timeout)
        {
            _ = linux.close(fd);
            return .{};
        }
        return .{ .fd = fd };
    }

    pub fn available(self: RingTimer) bool {
        return self.fd >= 0;
    }

    pub fn deinit(self: *RingTimer) void {
        if (self.available()) _ = linux.close(self.fd);
        self.* = .{};
    }

    /// True means recheck the caller's condition (including on a signal),
    /// never that an operation completed. False requests the fallback timer.
    pub fn wait(self: *RingTimer, ns: u64) bool {
        if (!self.available()) return false;
        const result = timedEnter(self.fd, .{
            .sec = @intCast(ns / std.time.ns_per_s),
            .nsec = @intCast(ns % std.time.ns_per_s),
        });
        switch (result) {
            .interrupted, .timeout => return true,
            .ready, .failed => {
                self.deinit();
                return false;
            },
        }
    }
};

fn setNonblocking(fd: posix.fd_t) ?u32 {
    const flags_rc = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(flags_rc) != .SUCCESS) return null;
    const flags: u32 = @truncate(flags_rc);
    const nonblock_bits: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    if (flags & nonblock_bits != 0) return null;
    const set_rc = linux.fcntl(fd, linux.F.SETFL, flags | nonblock_bits);
    if (linux.errno(set_rc) != .SUCCESS) return null;
    return flags;
}

fn restoreFdFlags(fd: posix.fd_t, flags: ?u32) void {
    if (flags) |value| _ = linux.fcntl(fd, linux.F.SETFL, value);
}

pub const IoService = struct {
    allocator: std.mem.Allocator = undefined,
    config: Config = .{},
    reserved_control: u32 = 8,
    probe_info: Probe = .{},
    slots: []SlotEntry = &.{},
    pending_submits: []Slot = &.{},
    pending_submit_len: usize = 0,
    pending_cancels: []Slot = &.{},
    pending_cancel_len: usize = 0,
    completions: []Completion = &.{},
    completion_head: usize = 0,
    completion_len: usize = 0,
    uring: ?IoUring = null,
    ring_dirty: bool = false,
    test_state: ?*TestState = null,
    clock: Clock = .{},
    active: u32 = 0,
    active_fallbacks: u32 = 0,
    active_deadlines: u32 = 0,
    shutting_down: bool = false,
    shutting_down_done: bool = false,
    poll_fds: []linux.pollfd = &.{},
    poll_slots: []u32 = &.{},

    pub fn init(allocator: std.mem.Allocator, config: Config) !IoService {
        if (config.max_inflight == 0 or config.max_inflight > 32768) return error.InvalidConfig;
        if (config.max_buffer_bytes == 0) return error.InvalidConfig;
        const max_inflight: usize = config.max_inflight;
        const reserved: u32 = if (config.max_inflight == 1) 0 else @min(config.reserved_control, config.max_inflight - 1);
        const completion_cap: usize = if (config.max_completions == 0)
            max_inflight * 2
        else
            @max(1, config.max_completions);

        var self = IoService{
            .allocator = allocator,
            .config = config,
            .reserved_control = reserved,
            .clock = config.clock,
        };
        errdefer self.deinit();

        self.slots = try allocator.alloc(SlotEntry, max_inflight);
        for (self.slots) |*slot| slot.* = .{};
        self.pending_submits = try allocator.alloc(Slot, max_inflight);
        self.pending_cancels = try allocator.alloc(Slot, max_inflight);
        self.completions = try allocator.alloc(Completion, completion_cap);
        self.poll_fds = try allocator.alloc(linux.pollfd, max_inflight);
        self.poll_slots = try allocator.alloc(u32, max_inflight);

        self.probe_info.is_linux = builtin.os.tag == .linux;
        copyKernelRelease(&self.probe_info);

        if (config.backend == .fallback) {
            self.useFallbackAll(.forced_fallback);
            return self;
        }
        if (builtin.os.tag != .linux) {
            self.useFallbackAll(.not_linux);
            return self;
        }

        self.probe_info.ring_attempted = true;
        const entries = nextPowerOfTwo(config.max_inflight);
        self.probe_info.entries_requested = entries;
        const preferred_setup = linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN;
        var ring = IoUring.init(entries, preferred_setup) catch |preferred_err| blk: {
            if (preferred_err == error.ArgumentsInvalid or preferred_err == error.SystemOutdated) {
                break :blk IoUring.init(entries, 0) catch |err| {
                    const reason: FallbackReason = switch (err) {
                        error.PermissionDenied => .ring_denied,
                        error.SystemOutdated => .kernel_unsupported,
                        error.SystemResources, error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded => .ring_unavailable,
                        else => .ring_unavailable,
                    };
                    self.useFallbackAll(reason);
                    return self;
                };
            }
            const reason: FallbackReason = switch (preferred_err) {
                error.PermissionDenied => .ring_denied,
                error.SystemOutdated => .kernel_unsupported,
                error.SystemResources, error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded => .ring_unavailable,
                else => .ring_unavailable,
            };
            self.useFallbackAll(reason);
            return self;
        };
        errdefer ring.deinit();
        self.probe_info.setup_flags = ring.flags;

        var probe_struct: linux.io_uring_probe = std.mem.zeroes(linux.io_uring_probe);
        const register_rc = linux.io_uring_register(ring.fd, .REGISTER_PROBE, &probe_struct, probe_struct.ops.len);
        const register_errno = linux.errno(register_rc);
        if (register_errno != .SUCCESS) {
            const reason: FallbackReason = if (register_errno == .PERM or register_errno == .ACCES) .ring_denied else .probe_failed;
            ring.deinit();
            self.useFallbackAll(reason);
            return self;
        }

        self.probe_info.ring_created = true;
        self.probe_info.entries_granted = @intCast(ring.sq.sqes.len);
        self.probe_info.features = ring.features;

        var supported_opcodes: u16 = 0;
        for (0..self.probe_info.ops.len) |index| {
            const op: OpKind = @fromBackingInt(@intCast(index));
            const opcode = opcodeFor(op);
            const opcode_supported = probe_struct.is_supported(opcode);
            self.probe_info.ops[index].opcode_supported = opcode_supported;
            if (opcode_supported) supported_opcodes += 1;
        }
        self.probe_info.supported_opcodes = supported_opcodes;

        const nop_supported = probe_struct.is_supported(.NOP);
        const cancel_supported = probe_struct.is_supported(.ASYNC_CANCEL);

        if (config.run_probe_selftest) {
            if (!nop_supported or !probeNop(&ring)) {
                ring.deinit();
                self.useFallbackAll(.ring_unavailable);
                return self;
            }
        }
        if (!cancel_supported) {
            ring.deinit();
            self.useFallbackAll(.opcode_unsupported);
            return self;
        }

        const read_opcode = self.probe_info.ops[@backingInt(OpKind.read)].opcode_supported;
        const write_opcode = self.probe_info.ops[@backingInt(OpKind.write)].opcode_supported;
        if (!read_opcode or !write_opcode) {
            ring.deinit();
            self.useFallbackAll(.opcode_unsupported);
            return self;
        }

        var read_actual = true;
        var write_actual = true;
        var accept_actual = self.probe_info.ops[@backingInt(OpKind.accept)].opcode_supported;
        var connect_actual = self.probe_info.ops[@backingInt(OpKind.connect)].opcode_supported;
        var recvfrom_actual = self.probe_info.ops[@backingInt(OpKind.recvfrom)].opcode_supported;
        var sendto_actual = self.probe_info.ops[@backingInt(OpKind.sendto)].opcode_supported;
        if (config.run_probe_selftest) {
            read_actual = probeRead(&ring);
            write_actual = probeWrite(&ring);
            if (!read_actual or !write_actual) {
                ring.deinit();
                self.useFallbackAll(.operation_unsupported);
                return self;
            }
            const cancel_actual = probeCancel(&ring);
            self.probe_info.cancel_actual_supported = cancel_actual;
            if (!cancel_actual) {
                ring.deinit();
                self.useFallbackAll(.operation_unsupported);
                return self;
            }
            if (recvfrom_actual) recvfrom_actual = probeRecvfrom(&ring);
            if (sendto_actual) sendto_actual = probeSendto(&ring);
            if (accept_actual and connect_actual) {
                const outcome = probeAcceptConnect(&ring);
                accept_actual = outcome.accept_ok;
                connect_actual = outcome.connect_ok;
            }
        }
        if (!read_actual or !write_actual) {
            ring.deinit();
            self.useFallbackAll(.operation_unsupported);
            return self;
        }

        self.probe_info.ops[@backingInt(OpKind.read)].actual_supported = read_actual;
        self.probe_info.ops[@backingInt(OpKind.write)].actual_supported = write_actual;
        self.probe_info.ops[@backingInt(OpKind.accept)].actual_supported = accept_actual;
        self.probe_info.ops[@backingInt(OpKind.connect)].actual_supported = connect_actual;
        self.probe_info.ops[@backingInt(OpKind.recvfrom)].actual_supported = recvfrom_actual;
        self.probe_info.ops[@backingInt(OpKind.sendto)].actual_supported = sendto_actual;
        for (0..self.probe_info.ops.len) |index| {
            const support = &self.probe_info.ops[index];
            if (support.actual_supported) {
                support.backend = .linux_io_uring;
                support.fallback_reason = .none;
            } else {
                support.backend = .fallback;
                support.fallback_reason = if (support.opcode_supported) .operation_unsupported else .opcode_unsupported;
            }
        }
        self.probe_info.backend = .linux_io_uring;
        self.probe_info.fallback_reason = .none;
        self.uring = ring;
        return self;
    }

    pub fn initTest(allocator: std.mem.Allocator, test_config: TestConfig) !IoService {
        const config = test_config.config;
        if (config.max_inflight == 0 or config.max_inflight > 32768) return error.InvalidConfig;
        if (config.max_buffer_bytes == 0) return error.InvalidConfig;
        const max_inflight: usize = config.max_inflight;
        const reserved: u32 = if (config.max_inflight == 1) 0 else @min(config.reserved_control, config.max_inflight - 1);
        const completion_cap: usize = if (config.max_completions == 0)
            max_inflight * 2
        else
            @max(1, config.max_completions);

        const state = try allocator.create(TestState);
        state.* = .{
            .clock_ms = test_config.initial_mono_ms,
            .unsupported_ops = test_config.unsupported_ops,
        };

        var self = IoService{
            .allocator = allocator,
            .config = config,
            .reserved_control = reserved,
            .clock = .{ .context = state, .now_ms_fn = TestState.nowFn },
            .test_state = state,
        };
        errdefer self.deinit();

        self.slots = try allocator.alloc(SlotEntry, max_inflight);
        for (self.slots) |*slot| slot.* = .{};
        self.pending_submits = try allocator.alloc(Slot, max_inflight);
        self.pending_cancels = try allocator.alloc(Slot, max_inflight);
        self.completions = try allocator.alloc(Completion, completion_cap);
        self.poll_fds = try allocator.alloc(linux.pollfd, max_inflight);
        self.poll_slots = try allocator.alloc(u32, max_inflight);

        self.probe_info.is_linux = builtin.os.tag == .linux;
        self.probe_info.backend = .test_backend;
        self.probe_info.fallback_reason = .test_backend;
        for (0..self.probe_info.ops.len) |index| {
            const supported = !test_config.unsupported_ops[index];
            self.probe_info.ops[index].actual_supported = supported;
            self.probe_info.ops[index].backend = .test_backend;
            self.probe_info.ops[index].fallback_reason = .test_backend;
        }
        return self;
    }

    fn useFallbackAll(self: *IoService, reason: FallbackReason) void {
        self.probe_info.backend = .fallback;
        self.probe_info.fallback_reason = reason;
        for (&self.probe_info.ops) |*support| {
            support.actual_supported = true;
            support.backend = .fallback;
            support.fallback_reason = reason;
        }
    }

    pub fn deinit(self: *IoService) void {
        if (!self.shutting_down) self.shutdown();
        // An accept may already have completed but not yet been delivered.
        if (self.test_state == null) {
            for (0..self.completion_len) |i| {
                const result = self.completions[(self.completion_head + i) % self.completions.len].result;
                if (result == .fd) _ = linux.close(result.fd);
            }
        }
        self.completion_len = 0;
        if (self.uring) |*ring| {
            ring.deinit();
            self.uring = null;
        }
        if (self.test_state) |state| {
            self.allocator.destroy(state);
            self.test_state = null;
        }
        if (self.slots.len > 0) {
            self.allocator.free(self.slots);
            self.slots = &.{};
        }
        if (self.pending_submits.len > 0) {
            self.allocator.free(self.pending_submits);
            self.pending_submits = &.{};
        }
        if (self.pending_cancels.len > 0) {
            self.allocator.free(self.pending_cancels);
            self.pending_cancels = &.{};
        }
        if (self.completions.len > 0) {
            self.allocator.free(self.completions);
            self.completions = &.{};
        }
        if (self.poll_fds.len > 0) {
            self.allocator.free(self.poll_fds);
            self.poll_fds = &.{};
        }
        if (self.poll_slots.len > 0) {
            self.allocator.free(self.poll_slots);
            self.poll_slots = &.{};
        }
    }

    pub fn shutdown(self: *IoService) void {
        if (self.shutting_down) return;
        self.shutting_down = true;

        // Mark cancellations for all active kernel requests and drain completions
        // before any slot buffer or descriptor state is released.
        for (self.slots, 0..) |*slot, index| {
            if (slot.state == .free) continue;
            // A ring can coexist with per-op fallback (e.g. no RECVMSG).
            if (slot.backend != .linux_io_uring) {
                self.completeSlot(index, .cancelled, true);
                continue;
            }
            if (slot.cancel_reason == null) slot.cancel_reason = .shutdown;
            if (slot.state == .active) self.queueCancelFor(.{ .index = @intCast(index), .generation = slot.generation });
        }

        // Closing the ring is not a synchronous fence for borrowed memory.
        // If even nonblocking CQ draining stops working, we cannot safely
        // return ownership to the caller or let it reuse descriptors.
        self.drainShutdown(2_000) catch @panic("io_uring shutdown timed out with outstanding kernel requests");
        self.pending_submit_len = 0;
        self.pending_cancel_len = 0;
        self.shutting_down_done = true;
    }

    fn drainShutdown(self: *IoService, timeout_ms: u64) error{DrainTimeout}!void {
        if (self.active == 0) return;
        const deadline = monoMs() +| timeout_ms;
        var wait_failed = false;
        while (true) {
            self.flushPending();
            self.drainRingCqes();
            if (self.active == 0) return;
            const remaining = deadline -| monoMs();
            if (remaining == 0) return error.DrainTimeout;
            if (wait_failed) {
                // Continue pumping GETEVENTS without EXT_ARG in drainRingCqes.
                // Do not spin on a rejected wait or poll a deferred ring fd.
                _ = rawPoll(self.poll_fds[0..0], 1);
                continue;
            }
            switch (ringWaitEvent(&self.uring.?, @intCast(@min(remaining, 50)))) {
                .failed => wait_failed = true,
                .interrupted => self.probe_info.interrupts += 1,
                .ready, .timeout => {},
            }
        }
    }

    fn completionSpace(self: *const IoService) bool {
        return self.completion_len < self.completions.len;
    }

    fn pushCompletion(self: *IoService, completion: Completion) bool {
        if (!self.completionSpace()) {
            self.probe_info.queue_full += 1;
            return false;
        }
        const tail = (self.completion_head + self.completion_len) % self.completions.len;
        self.completions[tail] = completion;
        self.completion_len += 1;
        return true;
    }

    fn deliverCompletions(self: *IoService, out: []Completion) usize {
        var count: usize = 0;
        while (count < out.len and self.completion_len > 0) {
            out[count] = self.completions[self.completion_head];
            self.completion_head = (self.completion_head + 1) % self.completions.len;
            self.completion_len -= 1;
            count += 1;
        }
        return count;
    }

    fn selectedBackend(self: *const IoService, op: OpKind) BackendKind {
        if (self.test_state != null) return .test_backend;
        if (self.probe_info.backend == .fallback) return .fallback;
        if (self.probe_info.ops[@backingInt(op)].backend == .fallback) return .fallback;
        return .linux_io_uring;
    }

    fn allocateSlot(self: *IoService, priority: Priority) ?u32 {
        const free_count = self.slots.len - self.active;
        if (free_count == 0) return null;
        if (priority == .normal and free_count <= self.reserved_control) return null;
        for (self.slots, 0..) |*slot, index| {
            if (slot.state == .free) return @intCast(index);
        }
        unreachable;
    }

    fn appendPendingSubmit(self: *IoService, slot: Slot) bool {
        if (self.pending_submit_len >= self.pending_submits.len) return false;
        self.pending_submits[self.pending_submit_len] = slot;
        self.pending_submit_len += 1;
        return true;
    }

    fn removePendingSubmit(self: *IoService, slot: Slot) bool {
        for (self.pending_submits[0..self.pending_submit_len], 0..) |candidate, index| {
            if (candidate.eql(slot)) {
                self.removePendingSubmitAt(index);
                return true;
            }
        }
        return false;
    }

    fn removePendingSubmitAt(self: *IoService, index: usize) void {
        self.pending_submit_len -= 1;
        if (index != self.pending_submit_len) {
            self.pending_submits[index] = self.pending_submits[self.pending_submit_len];
        }
    }

    fn appendPendingCancel(self: *IoService, slot: Slot) bool {
        for (self.pending_cancels[0..self.pending_cancel_len]) |candidate| {
            if (candidate.eql(slot)) return true;
        }
        if (self.pending_cancel_len >= self.pending_cancels.len) return false;
        self.pending_cancels[self.pending_cancel_len] = slot;
        self.pending_cancel_len += 1;
        return true;
    }

    fn removePendingCancelAt(self: *IoService, index: usize) void {
        self.pending_cancel_len -= 1;
        if (index != self.pending_cancel_len) {
            self.pending_cancels[index] = self.pending_cancels[self.pending_cancel_len];
        }
    }

    pub fn submit(self: *IoService, request: Request) SubmitError!Slot {
        if (self.shutting_down) return error.ShuttingDown;
        if (request.buffer.len > self.config.max_buffer_bytes) {
            self.probe_info.submissions_failed += 1;
            return error.BufferTooLarge;
        }
        switch (request.op) {
            .read, .write, .recvfrom, .sendto => if (request.buffer.len == 0) {
                self.probe_info.submissions_failed += 1;
                return error.InvalidBuffer;
            },
            else => {},
        }
        const addressed = request.op == .connect or request.op == .sendto;
        if (addressed and (request.addr.len < @sizeOf(linux.sa_family_t) or request.addr.len > 128)) {
            self.probe_info.submissions_failed += 1;
            return error.InvalidAddress;
        }
        if (request.offset) |offset| {
            if (request.op == .sendto or offset > std.math.maxInt(i64)) {
                self.probe_info.submissions_failed += 1;
                return error.InvalidOffset;
            }
        }
        if (self.test_state) |state| {
            if (state.unsupported_ops[@backingInt(request.op)]) {
                self.probe_info.submissions_failed += 1;
                return error.Unsupported;
            }
        }

        const index = self.allocateSlot(request.priority) orelse {
            self.ringFlush(0);
            self.probe_info.queue_full += 1;
            self.probe_info.submissions_failed += 1;
            return error.QueueFull;
        };
        const slot = &self.slots[index];

        const owns_buffer = !request.borrow_buffer and (request.op == .read or request.op == .write or request.op == .sendto);
        var buffer = request.buffer;
        if (owns_buffer) {
            buffer = self.allocator.alloc(u8, request.buffer.len) catch {
                self.probe_info.submissions_failed += 1;
                return error.OutOfMemory;
            };
            if (request.op != .read) {
                @memcpy(buffer, request.buffer);
            } else {
                @memset(buffer, 0);
            }
        }

        const generation = nextGeneration(slot.generation);
        slot.* = .{
            .state = .active,
            .generation = generation,
            .op = request.op,
            .fd = request.fd,
            .priority = request.priority,
            .backend = self.selectedBackend(request.op),
            .buffer = buffer,
            .owns_buffer = owns_buffer,
            .user_buffer = if (owns_buffer and request.op == .read) request.buffer else &.{},
            .tag = request.tag,
            .offset = request.offset,
            .deadline_ms = request.deadline_mono_ms,
            .addr_len = if (addressed) @intCast(request.addr.len) else 0,
        };
        if (addressed) {
            @memcpy(slot.addr[0..request.addr.len], request.addr);
        }

        self.active += 1;
        const slot_id = Slot{ .index = index, .generation = generation };
        const support = &self.probe_info.ops[@backingInt(request.op)];
        support.submitted += 1;

        switch (slot.backend) {
            .test_backend => {},
            .fallback => {
                support.fallback_runs += 1;
                self.active_fallbacks += 1;
            },
            .linux_io_uring => {
                if (self.queueUringOp(index)) {
                    if (request.op != .recvfrom or !request.defer_recvfrom) self.ringFlush(0);
                } else {
                    slot.state = .pending_submit;
                    if (!self.appendPendingSubmit(slot_id)) {
                        // Every slot holds at most one pending entry, so this is defensive only.
                        if (slot.owns_buffer) self.allocator.free(slot.buffer);
                        self.active -= 1;
                        support.submitted -= 1;
                        slot.* = .{ .state = .free, .generation = generation };
                        self.probe_info.queue_full += 1;
                        return error.QueueFull;
                    }
                }
            },
        }
        if (slot.deadline_ms != null) self.active_deadlines += 1;
        return slot_id;
    }

    fn queueUringOp(self: *IoService, index: usize) bool {
        if (!self.tryQueueUringOp(index)) {
            // A batch must not push an immediate submission behind a full SQ.
            self.ringFlush(0);
            if (!self.tryQueueUringOp(index)) return false;
        }
        self.ring_dirty = true;
        return true;
    }

    fn tryQueueUringOp(self: *IoService, index: usize) bool {
        const ring = if (self.uring) |*r| r else return false;
        const slot = &self.slots[index];
        const slot_id = Slot{ .index = @intCast(index), .generation = slot.generation };
        const user_data = encodeOp(slot_id);
        const offset: u64 = if (slot.offset) |value| value else std.math.maxInt(u64);
        switch (slot.op) {
            .read => {
                _ = ring.read(user_data, slot.fd, .{ .buffer = slot.buffer }, offset) catch return false;
            },
            .recvfrom => {
                _ = ring.recvmsg(user_data, slot.fd, slot.datagramMsg(slot.addr.len), linux.MSG.TRUNC) catch return false;
            },
            .sendto => {
                _ = ring.sendmsg(user_data, slot.fd, @ptrCast(slot.datagramMsg(slot.addr_len)), linux.MSG.NOSIGNAL) catch return false;
            },
            .write => {
                _ = ring.write(user_data, slot.fd, slot.buffer, offset) catch return false;
            },
            .accept => {
                _ = ring.accept(user_data, slot.fd, null, null, linux.SOCK.CLOEXEC) catch return false;
            },
            .connect => {
                _ = ring.connect(user_data, slot.fd, @ptrCast(@alignCast(&slot.addr)), slot.addr_len) catch return false;
            },
        }
        return true;
    }

    fn trySendCancelSqe(self: *IoService, slot: Slot) bool {
        const ring = if (self.uring) |*r| r else return false;
        if (slot.index >= self.slots.len) return false;
        const entry = &self.slots[slot.index];
        if (entry.generation != slot.generation or entry.state != .active or entry.backend != .linux_io_uring) return false;
        _ = ring.cancel(encodeCancel(slot), encodeOp(slot), 0) catch return false;
        return true;
    }

    fn queueCancelFor(self: *IoService, slot: Slot) void {
        if (slot.index >= self.slots.len) return;
        const entry = &self.slots[slot.index];
        if (entry.generation != slot.generation or entry.state != .active or entry.backend != .linux_io_uring) return;
        if (entry.cancel_sqe_sent) return;
        if (self.trySendCancelSqe(slot)) {
            entry.cancel_sqe_sent = true;
            self.ring_dirty = true;
            self.ringFlush(0);
            return;
        }
        self.ringFlush(0);
        if (self.trySendCancelSqe(slot)) {
            entry.cancel_sqe_sent = true;
            self.ring_dirty = true;
            self.ringFlush(0);
            return;
        }
        _ = self.appendPendingCancel(slot);
    }

    fn ringFlush(self: *IoService, flags: u32) void {
        if (!self.ring_dirty and flags == 0) return;
        const ring = if (self.uring) |*r| r else return;
        while (true) {
            // No SQPOLL: flush_sq includes the unconsumed suffix after a
            // short or interrupted enter. Never rebuild those SQEs.
            const queued = if (self.ring_dirty) ring.flush_sq() else 0;
            const submitted = ring.enter(queued, 0, flags) catch |err| switch (err) {
                error.SignalInterrupt => {
                    self.probe_info.interrupts += 1;
                    if (self.shutting_down) return;
                    continue;
                },
                else => return,
            };
            self.ring_dirty = submitted < queued;
            if (!self.ring_dirty or submitted == 0) return;
        }
    }

    fn flushPending(self: *IoService) void {
        if (self.uring == null) return;
        // With no backlog, let drainRingCqes combine rearms with GETEVENTS.
        if (self.pending_cancel_len == 0 and self.pending_submit_len == 0) return;
        var index: usize = 0;
        while (index < self.pending_cancel_len) {
            const slot_id = self.pending_cancels[index];
            if (slot_id.index >= self.slots.len) {
                self.removePendingCancelAt(index);
                continue;
            }
            const entry = &self.slots[slot_id.index];
            if (entry.generation != slot_id.generation or entry.state != .active or
                entry.backend != .linux_io_uring or entry.cancel_reason == null or entry.cancel_sqe_sent)
            {
                self.removePendingCancelAt(index);
                continue;
            }
            if (!self.trySendCancelSqe(slot_id)) break;
            entry.cancel_sqe_sent = true;
            self.ring_dirty = true;
            self.removePendingCancelAt(index);
        }

        index = 0;
        while (index < self.pending_submit_len) {
            const slot_id = self.pending_submits[index];
            if (slot_id.index >= self.slots.len) {
                self.removePendingSubmitAt(index);
                continue;
            }
            const entry = &self.slots[slot_id.index];
            if (entry.generation != slot_id.generation or entry.state != .pending_submit) {
                self.removePendingSubmitAt(index);
                continue;
            }
            if (entry.cancel_reason) |reason| {
                if (!self.completionSpace() and !self.shutting_down) break;
                self.removePendingSubmitAt(index);
                const result: Result = if (reason == .timeout) .timeout else .cancelled;
                self.completeSlot(slot_id.index, result, self.shutting_down);
                continue;
            }
            if (!self.queueUringOp(slot_id.index)) break;
            entry.state = .active;
            self.removePendingSubmitAt(index);
        }
        self.ringFlush(0);
    }

    fn expireDeadlines(self: *IoService, now_ms: u64) ?u64 {
        var nearest: ?u64 = null;
        var remaining = self.active_deadlines;
        for (self.slots, 0..) |*slot, index| {
            if (remaining == 0) break;
            if (slot.state == .free) continue;
            const deadline = slot.deadline_ms orelse continue;
            remaining -= 1;
            if (slot.cancel_reason != null) continue;
            if (now_ms < deadline) {
                if (nearest == null or deadline < nearest.?) nearest = deadline;
                continue;
            }
            self.probe_info.timeouts += 1;
            switch (slot.backend) {
                .test_backend => {
                    // The test backend resolves the final CQE explicitly so timeout
                    // races can be exercised deterministically.
                    slot.cancel_reason = .timeout;
                },
                .fallback => {
                    slot.cancel_reason = .timeout;
                    if (slot.op == .connect and slot.connect_state == .in_progress) {
                        // The connect syscall may already have had a physical effect;
                        // wait for its resolution instead of fabricating a result.
                    } else if (self.completionSpace()) {
                        self.completeSlot(@intCast(index), .timeout, false);
                    }
                },
                .linux_io_uring => {
                    slot.cancel_reason = .timeout;
                    if (slot.state == .pending_submit) {
                        // flushPending finalizes locally when a completion slot is free.
                    } else {
                        self.queueCancelFor(.{ .index = @intCast(index), .generation = slot.generation });
                    }
                },
            }
        }
        return nearest;
    }

    fn completeSlot(self: *IoService, index: usize, result: Result, drop: bool) void {
        const slot = &self.slots[index];
        if (slot.state == .free) return;
        const generation = slot.generation;
        const slot_id = Slot{ .index = @intCast(index), .generation = generation };
        const op = slot.op;
        var final_result = result;

        if (slot.user_buffer.len != 0) {
            switch (result) {
                .ok => |bytes| {
                    const copy_len = @min(@min(bytes, slot.buffer.len), slot.user_buffer.len);
                    if (copy_len > 0) @memcpy(slot.user_buffer[0..copy_len], slot.buffer[0..copy_len]);
                    final_result = .{ .ok = copy_len };
                },
                else => {},
            }
        }

        if (slot.orig_flags) |flags| {
            _ = linux.fcntl(slot.fd, linux.F.SETFL, flags);
            slot.orig_flags = null;
        }
        if (slot.owns_buffer) self.allocator.free(slot.buffer);
        self.active -= 1;
        if (slot.backend == .fallback) self.active_fallbacks -= 1;
        if (slot.deadline_ms != null) self.active_deadlines -= 1;
        const stats = &self.probe_info.ops[@backingInt(op)];
        stats.completed += 1;
        switch (final_result) {
            .err, .timeout, .cancelled => stats.errors += 1,
            else => {},
        }
        if (drop) {
            if (final_result == .fd) _ = linux.close(final_result.fd);
        } else {
            var completion = Completion{ .slot = slot_id, .op = op, .result = final_result, .tag = slot.tag };
            if (op == .recvfrom and final_result == .ok and slot.addr_len <= slot.addr.len) {
                completion.peer_len = slot.addr_len;
                @memcpy(completion.peer[0..slot.addr_len], slot.addr[0..slot.addr_len]);
            }
            _ = self.pushCompletion(completion);
        }
        slot.* = .{ .state = .free, .generation = generation };
    }

    fn handleUringCqe(self: *IoService, user_data: u64, res: i32) void {
        const index: u64 = user_data & 0xffff_ffff;
        const generation: u64 = (user_data >> 32) & 0x7fff_ffff;
        if (index >= self.slots.len) {
            self.probe_info.stale_completions += 1;
            return;
        }
        const slot = &self.slots[@intCast(index)];
        if (slot.state != .active or slot.backend != .linux_io_uring or slot.generation != generation) {
            self.probe_info.stale_completions += 1;
            return;
        }
        const slot_id = Slot{ .index = @intCast(index), .generation = @intCast(generation) };
        const drop = self.shutting_down;
        if (res < 0) {
            const err = errnoFromRes(res);
            switch (err) {
                .INTR => {
                    self.probe_info.interrupts += 1;
                    if (slot.cancel_reason) |reason| {
                        self.completeSlot(slot_id.index, if (reason == .timeout) .timeout else .cancelled, drop);
                    } else {
                        self.requeueUringSlot(slot_id);
                    }
                    return;
                },
                .CANCELED => {
                    const result: Result = if (slot.cancel_reason == .timeout) .timeout else .cancelled;
                    self.completeSlot(slot_id.index, result, drop);
                    return;
                },
                else => {
                    self.completeSlot(slot_id.index, .{ .err = mapErrno(err) }, drop);
                    return;
                },
            }
        }
        const value: usize = @intCast(res);
        var result: Result = undefined;
        switch (slot.op) {
            .read => {
                const bytes = @min(value, slot.buffer.len);
                result = .{ .ok = bytes };
            },
            .recvfrom => {
                slot.addr_len = slot.msg.namelen;
                result = .{ .ok = value };
            },
            .write, .sendto => result = .{ .ok = value },
            .accept => result = .{ .fd = @intCast(res) },
            .connect => result = .{ .ok = value },
        }
        if (slot.cancel_reason != null) self.probe_info.late_cancel_successes += 1;
        self.completeSlot(slot_id.index, result, drop);
    }

    fn requeueUringSlot(self: *IoService, slot_id: Slot) void {
        if (slot_id.index >= self.slots.len) return;
        const slot = &self.slots[slot_id.index];
        if (slot.generation != slot_id.generation or slot.state != .active) return;
        slot.cancel_sqe_sent = false;
        if (self.queueUringOp(slot_id.index)) {
            self.ringFlush(0);
        } else {
            slot.state = .pending_submit;
            _ = self.appendPendingSubmit(slot_id);
        }
    }

    fn drainRingCqes(self: *IoService) void {
        const ring = if (self.uring) |*r| r else return;
        const get_events = ring.cq_ready() == 0 and
            ((ring.flags & linux.IORING_SETUP_DEFER_TASKRUN) != 0 or ring.cq_ring_needs_flush());
        self.ringFlush(if (get_events) linux.IORING_ENTER_GETEVENTS else 0);
        while (ring.cq_ready() > 0) {
            const head = ring.cq.head.* & ring.cq.mask;
            const cqe = ring.cq.cqes[head];
            const is_cancel = (cqe.user_data & CANCEL_TAG) != 0;
            if (!is_cancel and !self.completionSpace() and !self.shutting_down) break;
            ring.cq_advance(1);
            if (is_cancel) continue;
            self.handleUringCqe(cqe.user_data, cqe.res);
        }
    }

    fn executeFallbackSlot(self: *IoService, index: usize) void {
        const slot = &self.slots[index];
        if (slot.state != .active or slot.backend != .fallback) return;
        if (!self.completionSpace()) return;
        switch (slot.op) {
            .read, .recvfrom => {
                const fd = slot.fd;
                const restore_flags = if (slot.op == .read) setNonblocking(fd) else null;
                defer restoreFdFlags(fd, restore_flags);
                while (true) {
                    const rc = if (slot.op == .recvfrom) blk: {
                        slot.addr_len = slot.addr.len;
                        break :blk linux.recvfrom(fd, slot.buffer.ptr, slot.buffer.len, linux.MSG.TRUNC | linux.MSG.DONTWAIT, @ptrCast(&slot.addr), &slot.addr_len);
                    } else if (slot.offset) |offset|
                        linux.pread(slot.fd, slot.buffer.ptr, slot.buffer.len, @intCast(offset))
                    else
                        linux.read(slot.fd, slot.buffer.ptr, slot.buffer.len);
                    switch (linux.errno(rc)) {
                        .SUCCESS => {
                            self.completeSlot(index, .{ .ok = rc }, false);
                            return;
                        },
                        .INTR => {
                            self.probe_info.interrupts += 1;
                            continue;
                        },
                        .AGAIN => return,
                        else => |err| {
                            self.completeSlot(index, .{ .err = mapErrno(err) }, false);
                            return;
                        },
                    }
                }
            },
            .write, .sendto => {
                const fd = slot.fd;
                const restore_flags = if (slot.op == .write) setNonblocking(fd) else null;
                defer restoreFdFlags(fd, restore_flags);
                while (true) {
                    const rc = if (slot.op == .sendto)
                        linux.sendto(fd, slot.buffer.ptr, slot.buffer.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, @ptrCast(&slot.addr), slot.addr_len)
                    else if (slot.offset) |offset|
                        linux.pwrite(slot.fd, slot.buffer.ptr, slot.buffer.len, @intCast(offset))
                    else
                        linux.write(slot.fd, slot.buffer.ptr, slot.buffer.len);
                    switch (linux.errno(rc)) {
                        .SUCCESS => {
                            self.completeSlot(index, .{ .ok = rc }, false);
                            return;
                        },
                        .INTR => {
                            self.probe_info.interrupts += 1;
                            continue;
                        },
                        .AGAIN => return,
                        else => |err| {
                            self.completeSlot(index, .{ .err = mapErrno(err) }, false);
                            return;
                        },
                    }
                }
            },
            .accept => {
                const fd = slot.fd;
                const restore_flags = setNonblocking(fd);
                defer restoreFdFlags(fd, restore_flags);
                while (true) {
                    const rc = linux.accept4(slot.fd, null, null, linux.SOCK.CLOEXEC);
                    switch (linux.errno(rc)) {
                        .SUCCESS => {
                            self.completeSlot(index, .{ .fd = @intCast(rc) }, false);
                            return;
                        },
                        .INTR => {
                            self.probe_info.interrupts += 1;
                            continue;
                        },
                        .AGAIN => return,
                        else => |err| {
                            self.completeSlot(index, .{ .err = mapErrno(err) }, false);
                            return;
                        },
                    }
                }
            },
            .connect => {
                if (slot.connect_state == .not_attempted) {
                    const flags_rc = linux.fcntl(slot.fd, linux.F.GETFL, 0);
                    if (linux.errno(flags_rc) != .SUCCESS) {
                        self.completeSlot(index, .{ .err = .invalid_argument }, false);
                        return;
                    }
                    const flags: u32 = @truncate(flags_rc);
                    const nonblock_bits: u32 = @bitCast(linux.O{ .NONBLOCK = true });
                    if ((flags & nonblock_bits) == 0) {
                        const set_rc = linux.fcntl(slot.fd, linux.F.SETFL, flags | nonblock_bits);
                        if (linux.errno(set_rc) != .SUCCESS) {
                            self.completeSlot(index, .{ .err = .invalid_argument }, false);
                            return;
                        }
                        slot.orig_flags = flags;
                    }
                    const rc = linux.connect(slot.fd, @ptrCast(&slot.addr), slot.addr_len);
                    switch (linux.errno(rc)) {
                        .SUCCESS => {
                            self.completeSlot(index, .{ .ok = 0 }, false);
                            return;
                        },
                        .INPROGRESS, .AGAIN, .INTR => {
                            slot.connect_state = .in_progress;
                            return;
                        },
                        else => |err| {
                            self.completeSlot(index, .{ .err = mapErrno(err) }, false);
                            return;
                        },
                    }
                } else {
                    var socket_error: i32 = 0;
                    var opt_len: linux.socklen_t = @sizeOf(i32);
                    const opt_rc = linux.getsockopt(
                        slot.fd,
                        linux.SOL.SOCKET,
                        linux.SO.ERROR,
                        @ptrCast(&socket_error),
                        &opt_len,
                    );
                    if (linux.errno(opt_rc) != .SUCCESS) {
                        self.completeSlot(index, .{ .err = .other }, false);
                        return;
                    }
                    if (socket_error == 0) {
                        if (slot.cancel_reason != null) self.probe_info.late_cancel_successes += 1;
                        self.completeSlot(index, .{ .ok = 0 }, false);
                        return;
                    }
                    const err: linux.E = @fromBackingInt(@as(u16, @intCast(socket_error)));
                    if (err == .INPROGRESS or err == .AGAIN or err == .INTR) return;
                    if (slot.cancel_reason) |reason| {
                        const result: Result = if (reason == .timeout) .timeout else .cancelled;
                        self.completeSlot(index, result, false);
                        return;
                    }
                    self.completeSlot(index, .{ .err = mapErrno(err) }, false);
                    return;
                }
            },
        }
    }

    fn prepareFallbackPoll(self: *IoService) usize {
        var count: usize = 0;
        for (self.slots, 0..) |*slot, index| {
            if (count == self.active_fallbacks or !self.completionSpace()) break;
            if (slot.state != .active or slot.backend != .fallback) continue;
            if (slot.cancel_reason) |reason| {
                if (!(slot.op == .connect and slot.connect_state == .in_progress)) {
                    self.completeSlot(index, if (reason == .timeout) .timeout else .cancelled, false);
                    continue;
                }
            }
            var events: i16 = linux.POLL.ERR | linux.POLL.HUP;
            switch (slot.op) {
                .read, .accept, .recvfrom => events |= linux.POLL.IN,
                .write, .connect, .sendto => events |= linux.POLL.OUT,
            }
            self.poll_fds[count] = .{ .fd = slot.fd, .events = events, .revents = 0 };
            self.poll_slots[count] = @intCast(index);
            count += 1;
        }
        return count;
    }

    fn handlePollEvents(self: *IoService, count: usize) void {
        for (self.poll_fds[0..count], self.poll_slots[0..count]) |*pfd, slot_index| {
            if (pfd.revents == 0) continue;
            if (slot_index >= self.slots.len) continue;
            const slot = &self.slots[slot_index];
            if (slot.state != .active or slot.backend != .fallback) continue;
            if (slot.cancel_reason != null and !(slot.op == .connect and slot.connect_state == .in_progress)) continue;
            self.executeFallbackSlot(slot_index);
        }
    }

    fn stepFallbackNonblocking(self: *IoService, count: usize) void {
        switch (rawPoll(self.poll_fds[0..count], 0)) {
            .ready => self.handlePollEvents(count),
            else => {},
        }
    }

    pub fn cancel(self: *IoService, slot_id: Slot) CancelError!void {
        if (self.shutting_down) return error.ShuttingDown;
        if (slot_id.index >= self.slots.len) return error.NotFound;
        const slot = &self.slots[slot_id.index];
        if (slot.state == .free or slot.generation != slot_id.generation) return error.NotFound;
        if (slot.cancel_reason != null) return;
        self.probe_info.cancellations += 1;
        switch (slot.backend) {
            .test_backend => {
                slot.cancel_reason = .user;
            },
            .fallback => {
                slot.cancel_reason = .user;
                if (!(slot.op == .connect and slot.connect_state == .in_progress)) {
                    if (self.completionSpace()) {
                        self.completeSlot(slot_id.index, .cancelled, false);
                    }
                }
            },
            .linux_io_uring => {
                slot.cancel_reason = .user;
                if (slot.state == .pending_submit) {
                    if (self.completionSpace()) {
                        _ = self.removePendingSubmit(slot_id);
                        self.completeSlot(slot_id.index, .cancelled, false);
                    }
                } else {
                    self.queueCancelFor(slot_id);
                }
            },
        }
    }

    pub fn poll(self: *IoService, out: []Completion, timeout_ms: i32) PollError!usize {
        const wall_start = if (timeout_ms > 0) monoMs() else 0;
        while (true) {
            self.flushPending();
            const nearest_deadline = if (self.active_deadlines == 0) null else self.expireDeadlines(self.clock.nowMs());
            const fallback_count = if (self.active_fallbacks == 0) 0 else self.prepareFallbackPoll();
            self.drainRingCqes();
            if (fallback_count != 0) self.stepFallbackNonblocking(fallback_count);
            if (self.completion_len > 0) return self.deliverCompletions(out);
            if (timeout_ms == 0) return 0;

            var remaining_ms: i32 = -1;
            if (timeout_ms > 0) {
                const elapsed_wall = monoMs() -% wall_start;
                if (elapsed_wall >= @as(u64, @intCast(timeout_ms))) return 0;
                remaining_ms = @intCast(@as(u64, @intCast(timeout_ms)) - elapsed_wall);
            }

            var wait_ms = remaining_ms;
            // A completion would have returned above. The same deadlines and
            // fallback interests still apply, including connects now in progress.
            if (nearest_deadline) |deadline| {
                const current = self.clock.nowMs();
                const delta: u64 = if (deadline <= current) 0 else deadline - current;
                const cap: i32 = if (delta > @as(u64, @intCast(std.math.maxInt(i32))))
                    std.math.maxInt(i32)
                else
                    @intCast(delta);
                if (wait_ms < 0 or cap < wait_ms) wait_ms = cap;
            }

            if (self.uring) |*ring| {
                const defer_taskrun = (ring.flags & linux.IORING_SETUP_DEFER_TASKRUN) != 0;
                const ring_active = self.active > fallback_count;
                if (fallback_count == 0) {
                    if (!ring_active) {
                        if (timeout_ms < 0) return 0;
                        if (wait_ms > 0) {
                            var dummy: [1]linux.pollfd = undefined;
                            _ = rawPoll(dummy[0..0], wait_ms);
                        }
                        continue;
                    }
                    switch (ringWaitEvent(ring, wait_ms)) {
                        .interrupted => {
                            self.probe_info.interrupts += 1;
                            continue;
                        },
                        .failed => return error.Unexpected,
                        .ready, .timeout => continue,
                    }
                }
                if (!ring_active) {
                    switch (rawPoll(self.poll_fds[0..fallback_count], wait_ms)) {
                        .interrupted => {
                            self.probe_info.interrupts += 1;
                            continue;
                        },
                        .failed => return error.Unexpected,
                        .timeout => continue,
                        .ready => {
                            self.handlePollEvents(fallback_count);
                            continue;
                        },
                    }
                }
                // Mixed ring + per-op fallback: enter to run deferred task work,
                // then wait on fallback fds in short slices so ring completions
                // are noticed even though DEFER_TASKRUN does not notify the fd.
                if (defer_taskrun) _ = ring.enter(0, 0, linux.IORING_ENTER_GETEVENTS) catch {};
                const mixed_wait: i32 = if (wait_ms < 0) 1 else @min(wait_ms, 1);
                if (mixed_wait > 0) {
                    switch (rawPoll(self.poll_fds[0..fallback_count], mixed_wait)) {
                        .interrupted => self.probe_info.interrupts += 1,
                        .failed => return error.Unexpected,
                        .timeout => {},
                        .ready => self.handlePollEvents(fallback_count),
                    }
                }
                continue;
            }
            const fd_count = fallback_count;
            if (fd_count == 0) {
                if (timeout_ms < 0) return 0;
                if (wait_ms > 0) {
                    var dummy: [1]linux.pollfd = undefined;
                    _ = rawPoll(dummy[0..0], wait_ms);
                }
                continue;
            }
            switch (rawPoll(self.poll_fds[0..fd_count], wait_ms)) {
                .interrupted => {
                    self.probe_info.interrupts += 1;
                    continue;
                },
                .failed => return error.Unexpected,
                .timeout => continue,
                .ready => {
                    self.handlePollEvents(fd_count);
                    continue;
                },
            }
        }
    }

    pub fn probe(self: *const IoService) *const Probe {
        return &self.probe_info;
    }

    pub fn activeCount(self: *const IoService) u32 {
        return self.active;
    }

    pub fn testComplete(self: *IoService, slot_id: Slot, result: TestCompletion) TestCompleteError!void {
        if (self.test_state == null) return error.NotTestBackend;
        if (self.shutting_down) return error.ShuttingDown;
        if (slot_id.index >= self.slots.len) return error.NotFound;
        const slot = &self.slots[slot_id.index];
        if (slot.state != .active or slot.generation != slot_id.generation or slot.backend != .test_backend) return error.NotFound;
        if (!self.completionSpace()) return error.QueueFull;

        var normalized: Result = undefined;
        switch (result) {
            .cancelled => {
                normalized = if (slot.cancel_reason == .timeout) .timeout else .cancelled;
            },
            .err => |err| normalized = .{ .err = err },
            .fd => |fd| {
                if (slot.op != .accept) return error.InvalidResult;
                if (slot.cancel_reason != null) self.probe_info.late_cancel_successes += 1;
                normalized = .{ .fd = fd };
            },
            .ok => |bytes| {
                switch (slot.op) {
                    .read, .write, .sendto => if (bytes > slot.buffer.len) return error.InvalidResult,
                    .connect => if (bytes != 0) return error.InvalidResult,
                    .accept, .recvfrom => return error.InvalidResult,
                }
                if (slot.cancel_reason != null) self.probe_info.late_cancel_successes += 1;
                normalized = .{ .ok = bytes };
            },
            .datagram => |packet| {
                if (slot.op != .recvfrom or packet.peer.len > slot.addr.len) return error.InvalidResult;
                slot.addr_len = @intCast(packet.peer.len);
                @memcpy(slot.addr[0..packet.peer.len], packet.peer);
                const copied = @min(packet.data.len, slot.buffer.len);
                @memcpy(slot.buffer[0..copied], packet.data[0..copied]);
                if (slot.cancel_reason != null) self.probe_info.late_cancel_successes += 1;
                normalized = .{ .ok = packet.data.len };
            },
            .data => |data| {
                if (slot.op != .read) return error.InvalidResult;
                if (data.len > slot.buffer.len) return error.InvalidResult;
                if (data.len > 0) @memcpy(slot.buffer[0..data.len], data);
                if (slot.cancel_reason != null) self.probe_info.late_cancel_successes += 1;
                normalized = .{ .ok = data.len };
            },
        }
        self.completeSlot(slot_id.index, normalized, false);
    }

    pub fn testCompleteStale(self: *IoService, old_slot: Slot, result: TestCompletion) TestStaleError!void {
        _ = result;
        if (self.test_state == null) return error.NotTestBackend;
        if (old_slot.index >= self.slots.len) return error.NotReused;
        if (self.slots[old_slot.index].generation == old_slot.generation) return error.NotReused;
        self.probe_info.stale_completions += 1;
    }

    pub fn testInterrupt(self: *IoService, slot_id: Slot) error{ NotTestBackend, NotFound }!void {
        if (self.test_state == null) return error.NotTestBackend;
        if (slot_id.index >= self.slots.len) return error.NotFound;
        const slot = &self.slots[slot_id.index];
        if (slot.state != .active or slot.generation != slot_id.generation) return error.NotFound;
        self.probe_info.interrupts += 1;
    }

    pub fn testAdvanceClock(self: *IoService, delta_ms: u64) TestHookError!void {
        const state = self.test_state orelse return error.NotTestBackend;
        state.clock_ms +|= delta_ms;
    }
};

// ---------------------------------------------------------------------------
// Probe self-tests (executed during init; buffers are static so a failed probe
// can safely tear down the ring without dangling kernel references).

fn waitProbeCqe(ring: *IoUring, user_data: u64, timeout_ms: i32) ?i32 {
    var waited: i32 = 0;
    while (waited < timeout_ms) {
        var cqes: [8]linux.io_uring_cqe = undefined;
        const count = ring.copy_cqes(&cqes, 0) catch return null;
        for (cqes[0..count]) |cqe| {
            if (cqe.user_data == user_data) return cqe.res;
        }
        const step: i32 = @min(10, timeout_ms - waited);
        switch (ringWaitEvent(ring, step)) {
            .interrupted => waited += 1,
            .failed => return null,
            .ready, .timeout => waited += step,
        }
    }
    return null;
}

fn probeSubmit(ring: *IoUring) bool {
    _ = ring.submit() catch return false;
    return true;
}

fn probeNop(ring: *IoUring) bool {
    const marker: u64 = 0x70726f6265_0001;
    _ = ring.nop(marker) catch return false;
    if (!probeSubmit(ring)) return false;
    const res = waitProbeCqe(ring, marker, 500) orelse return false;
    return res == 0;
}

fn probeRead(ring: *IoUring) bool {
    var fds: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return false;
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    const wrote = linux.write(fds[1], "x", 1);
    if (linux.errno(wrote) != .SUCCESS or wrote != 1) return false;
    probe_buf[0] = 0;
    const marker: u64 = 0x70726f6265_0002;
    _ = ring.read(marker, fds[0], .{ .buffer = probe_buf[0..1] }, std.math.maxInt(u64)) catch return false;
    if (!probeSubmit(ring)) return false;
    const res = waitProbeCqe(ring, marker, 500) orelse return false;
    return res == 1 and probe_buf[0] == 'x';
}

fn probeWrite(ring: *IoUring) bool {
    var fds: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return false;
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    const marker: u64 = 0x70726f6265_0003;
    probe_buf[0] = 'y';
    _ = ring.write(marker, fds[1], probe_buf[0..1], std.math.maxInt(u64)) catch return false;
    if (!probeSubmit(ring)) return false;
    const res = waitProbeCqe(ring, marker, 500) orelse return false;
    if (res != 1) return false;
    var read_buf: [1]u8 = undefined;
    const got = linux.read(fds[0], &read_buf, 1);
    return linux.errno(got) == .SUCCESS and got == 1 and read_buf[0] == 'y';
}

fn probeRecvfrom(ring: *IoUring) bool {
    var fds: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0, &fds)) != .SUCCESS) return false;
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    if (linux.write(fds[1], "xy", 2) != 2) return false;
    const marker: u64 = 0x70726f6265_0009;
    probe_recv.buffer = probe_buf[0..1];
    _ = ring.recvmsg(marker, fds[0], probe_recv.datagramMsg(probe_recv.addr.len), linux.MSG.TRUNC) catch return false;
    if (!probeSubmit(ring)) return false;
    const res = waitProbeCqe(ring, marker, 500) orelse return false;
    return res == 2 and probe_buf[0] == 'x';
}

fn bindLoopbackDatagram(local: *linux.sockaddr.in) !linux.fd_t {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: linux.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    local.* = .{ .addr = @bitCast([4]u8{ 127, 0, 0, 1 }), .port = 0 };
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    if (linux.errno(linux.bind(fd, @ptrCast(local), len)) != .SUCCESS) return error.BindFailed;
    if (linux.errno(linux.getsockname(fd, @ptrCast(local), &len)) != .SUCCESS) return error.GetSockNameFailed;
    return fd;
}

fn probeSendto(ring: *IoUring) bool {
    var local: linux.sockaddr.in = undefined;
    const fd = bindLoopbackDatagram(&local) catch return false;
    defer _ = linux.close(fd);
    const marker: u64 = 0x70726f6265_000a;
    const addr = std.mem.asBytes(&local);
    @memcpy(probe_send.addr[0..addr.len], addr);
    probe_send.buffer = probe_buf[0..1];
    _ = ring.sendmsg(marker, fd, @ptrCast(probe_send.datagramMsg(addr.len)), linux.MSG.NOSIGNAL) catch return false;
    if (!probeSubmit(ring)) return false;
    return (waitProbeCqe(ring, marker, 500) orelse return false) == 1;
}

fn probeCancel(ring: *IoUring) bool {
    var fds: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return false;
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    const read_marker: u64 = 0x70726f6265_0007;
    const cancel_marker: u64 = 0x70726f6265_0008;
    _ = ring.read(read_marker, fds[0], .{ .buffer = probe_buf[0..1] }, std.math.maxInt(u64)) catch return false;
    if (!probeSubmit(ring)) return false;
    _ = ring.cancel(cancel_marker, read_marker, 0) catch return false;
    if (!probeSubmit(ring)) return false;
    var read_res: ?i32 = null;
    var cancel_res: ?i32 = null;
    var waited: i32 = 0;
    while ((read_res == null or cancel_res == null) and waited < 500) {
        var cqes: [8]linux.io_uring_cqe = undefined;
        const count = ring.copy_cqes(&cqes, 0) catch break;
        for (cqes[0..count]) |cqe| {
            if (cqe.user_data == read_marker) read_res = cqe.res;
            if (cqe.user_data == cancel_marker) cancel_res = cqe.res;
        }
        if (read_res != null and cancel_res != null) break;
        switch (ringWaitEvent(ring, 10)) {
            .interrupted => waited += 1,
            .failed => break,
            .ready, .timeout => waited += 10,
        }
    }
    if (cancel_res == null) return false;
    const res = read_res orelse return false;
    if (res >= 0) return false;
    return errnoFromRes(res) == .CANCELED;
}

const ProbeAcceptConnect = struct { accept_ok: bool = false, connect_ok: bool = false };

fn probeAcceptConnect(ring: *IoUring) ProbeAcceptConnect {
    var outcome = ProbeAcceptConnect{};
    const sock_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(sock_rc) != .SUCCESS) return outcome;
    const listener: linux.fd_t = @intCast(sock_rc);
    defer _ = linux.close(listener);
    var name_buf: [64]u8 = undefined;
    const counter = probe_socket_counter.fetchAdd(1, .monotonic);
    const name = std.fmt.bufPrint(&name_buf, "homed-probe-{d}-{d}", .{ linux.getpid(), counter }) catch return outcome;
    probe_addr.family = linux.AF.UNIX;
    @memset(&probe_addr.path, 0);
    probe_addr.path[0] = 0;
    @memcpy(probe_addr.path[1..][0..name.len], name);
    const addr_len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + 1 + name.len);
    if (linux.errno(linux.bind(listener, @ptrCast(&probe_addr), addr_len)) != .SUCCESS) return outcome;
    if (linux.errno(linux.listen(listener, 4)) != .SUCCESS) return outcome;
    const client_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(client_rc) != .SUCCESS) return outcome;
    const client: linux.fd_t = @intCast(client_rc);
    defer _ = linux.close(client);

    const accept_marker: u64 = 0x70726f6265_0004;
    const connect_marker: u64 = 0x70726f6265_0005;
    _ = ring.accept(accept_marker, listener, null, null, linux.SOCK.CLOEXEC) catch return outcome;
    _ = ring.connect(connect_marker, client, @ptrCast(&probe_addr), addr_len) catch return outcome;
    if (!probeSubmit(ring)) return outcome;

    var accept_res: ?i32 = null;
    var connect_res: ?i32 = null;
    var waited: i32 = 0;
    while ((accept_res == null or connect_res == null) and waited < 500) {
        var cqes: [8]linux.io_uring_cqe = undefined;
        const count = ring.copy_cqes(&cqes, 0) catch break;
        for (cqes[0..count]) |cqe| {
            if (cqe.user_data == accept_marker) accept_res = cqe.res;
            if (cqe.user_data == connect_marker) connect_res = cqe.res;
        }
        if (accept_res != null and connect_res != null) break;
        switch (ringWaitEvent(ring, 10)) {
            .interrupted => waited += 1,
            .failed => break,
            .ready, .timeout => waited += 10,
        }
    }
    outcome.connect_ok = (connect_res orelse -1) == 0;
    if (accept_res) |res| {
        if (res >= 0) {
            outcome.accept_ok = true;
            _ = linux.close(@intCast(res));
        }
    }
    if (accept_res == null and connect_res != null) {
        // Attempt to retire the outstanding accept request if the connect resolved.
        const cancel_marker: u64 = 0x70726f6265_0006;
        _ = ring.cancel(cancel_marker, accept_marker, 0) catch {};
        _ = ring.submit() catch {};
    }
    return outcome;
}

// ---------------------------------------------------------------------------
// Tests

const testing = std.testing;

const FakeClock = struct {
    now: u64 = 1_000,

    fn nowFn(context: *anyopaque) u64 {
        const self: *FakeClock = @ptrCast(@alignCast(context));
        return self.now;
    }

    fn clock(self: *FakeClock) Clock {
        return .{ .context = self, .now_ms_fn = FakeClock.nowFn };
    }
};

fn collectCompletions(svc: *IoService, out: []Completion, want: usize, timeout_ms: u32) !usize {
    var got: usize = 0;
    var waited: u32 = 0;
    while (got < want and waited <= timeout_ms) {
        const step: i32 = if (timeout_ms == 0) 0 else 10;
        got += try svc.poll(out[got..], step);
        waited += @intCast(@max(step, 1));
    }
    if (got != want) return error.TimedOut;
    return got;
}

fn createPipe(fds: *[2]std.posix.fd_t) !void {
    const rc = std.os.linux.pipe2(fds, .{ .CLOEXEC = true });
    if (std.os.linux.errno(rc) != .SUCCESS) return error.PipeFailed;
}

fn closeFd(fd: std.posix.fd_t) void {
    _ = std.os.linux.close(fd);
}

fn writeRaw(fd: std.posix.fd_t, bytes: []const u8) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = std.os.linux.write(fd, bytes[offset..].ptr, bytes.len - offset);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => offset += rc,
            .INTR => continue,
            else => return error.WriteFailed,
        }
    }
}

fn readRaw(fd: std.posix.fd_t, buf: []u8) !usize {
    while (true) {
        const rc = std.os.linux.read(fd, buf.ptr, buf.len);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => return rc,
            .INTR => continue,
            else => return error.ReadFailed,
        }
    }
}

fn makeAbstractAddr(name: []const u8, out: *std.os.linux.sockaddr.un) usize {
    out.family = std.os.linux.AF.UNIX;
    @memset(&out.path, 0);
    out.path[0] = 0;
    @memcpy(out.path[1..][0..name.len], name);
    return @offsetOf(std.os.linux.sockaddr.un, "path") + 1 + name.len;
}

fn createAbstractListener(bind_addr: *const std.os.linux.sockaddr.un, addr_len: usize) !std.posix.fd_t {
    const sock_rc = std.os.linux.socket(std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM | std.os.linux.SOCK.CLOEXEC, 0);
    if (std.os.linux.errno(sock_rc) != .SUCCESS) return error.SocketFailed;
    const fd: std.posix.fd_t = @intCast(sock_rc);
    errdefer closeFd(fd);
    const bind_rc = std.os.linux.bind(fd, @ptrCast(bind_addr), @intCast(addr_len));
    if (std.os.linux.errno(bind_rc) != .SUCCESS) return error.BindFailed;
    const listen_rc = std.os.linux.listen(fd, 4);
    if (std.os.linux.errno(listen_rc) != .SUCCESS) return error.ListenFailed;
    return fd;
}

const WorkloadLog = struct {
    bytes: [64]u8 = @splat(0),
    bytes_len: usize = 0,
    events: [16]u8 = @splat(0),
    events_len: usize = 0,

    fn appendBytes(self: *WorkloadLog, data: []const u8) void {
        @memcpy(self.bytes[self.bytes_len..][0..data.len], data);
        self.bytes_len += data.len;
    }

    fn appendEvent(self: *WorkloadLog, event: u8) void {
        self.events[self.events_len] = event;
        self.events_len += 1;
    }
};

const event_partial5: u8 = 1;
const event_partial6: u8 = 2;
const event_eof: u8 = 3;
const event_timeout: u8 = 4;
const event_cancelled: u8 = 5;
const event_cancel_late_byte: u8 = 6;
const event_write3: u8 = 7;

fn runWorkload(alloc: std.mem.Allocator, preference: BackendPreference) !WorkloadLog {
    var clock = FakeClock{};
    var svc = try IoService.init(alloc, .{
        .backend = preference,
        .clock = clock.clock(),
        .max_inflight = 8,
        .reserved_control = 2,
        .max_buffer_bytes = 64,
    });
    defer svc.deinit();
    var log = WorkloadLog{};

    var pipe_a: [2]std.posix.fd_t = undefined;
    try createPipe(&pipe_a);
    defer closeFd(pipe_a[0]);
    defer closeFd(pipe_a[1]);
    try writeRaw(pipe_a[1], "helloworld");

    var buf5: [8]u8 = undefined;
    const slot1 = try svc.submit(.{ .op = .read, .fd = pipe_a[0], .buffer = buf5[0..5] });
    var completions: [1]Completion = undefined;
    _ = try collectCompletions(&svc, &completions, 1, 500);
    try testing.expect(completions[0].slot.eql(slot1));
    try testing.expectEqual(OpKind.read, completions[0].op);
    try testing.expectEqual(@as(usize, 5), completions[0].result.ok);
    try testing.expectEqualStrings("hello", buf5[0..5]);
    log.appendBytes(buf5[0..5]);
    log.appendEvent(event_partial5);

    var buf6: [8]u8 = undefined;
    const slot2 = try svc.submit(.{ .op = .read, .fd = pipe_a[0], .buffer = buf6[0..5] });
    _ = try collectCompletions(&svc, &completions, 1, 500);
    try testing.expect(completions[0].slot.eql(slot2));
    try testing.expectEqual(@as(usize, 5), completions[0].result.ok);
    try testing.expectEqualStrings("world", buf6[0..5]);
    log.appendBytes(buf6[0..5]);
    log.appendEvent(event_partial6);

    // EOF completion (write end closed).
    closeFd(pipe_a[1]);
    pipe_a[1] = -1;
    var eof_buf: [1]u8 = undefined;
    _ = try svc.submit(.{ .op = .read, .fd = pipe_a[0], .buffer = &eof_buf });
    _ = try collectCompletions(&svc, &completions, 1, 500);
    try testing.expectEqual(@as(usize, 0), completions[0].result.ok);
    log.appendEvent(event_eof);

    // Timeout before any data arrives.
    var pipe_b: [2]std.posix.fd_t = undefined;
    try createPipe(&pipe_b);
    defer closeFd(pipe_b[0]);
    defer closeFd(pipe_b[1]);
    clock.now += 30;
    var timeout_buf: [4]u8 = undefined;
    _ = try svc.submit(.{
        .op = .read,
        .fd = pipe_b[0],
        .buffer = &timeout_buf,
        .deadline_mono_ms = clock.now,
    });
    _ = try collectCompletions(&svc, &completions, 1, 500);
    try testing.expect(completions[0].result == .timeout);
    log.appendEvent(event_timeout);

    // Explicit cancellation of a pending read; later data must not be consumed by the cancelled op.
    var pipe_c: [2]std.posix.fd_t = undefined;
    try createPipe(&pipe_c);
    defer closeFd(pipe_c[0]);
    defer closeFd(pipe_c[1]);
    var cancel_buf: [4]u8 = undefined;
    const cancel_slot = try svc.submit(.{ .op = .read, .fd = pipe_c[0], .buffer = &cancel_buf });
    var empty: [1]Completion = undefined;
    try testing.expectEqual(@as(usize, 0), try svc.poll(&empty, 0));
    try svc.cancel(cancel_slot);
    _ = try collectCompletions(&svc, &completions, 1, 500);
    try testing.expect(completions[0].result == .cancelled);
    log.appendEvent(event_cancelled);

    try writeRaw(pipe_c[1], "z");
    var late_buf: [1]u8 = undefined;
    _ = try svc.submit(.{ .op = .read, .fd = pipe_c[0], .buffer = &late_buf });
    _ = try collectCompletions(&svc, &completions, 1, 500);
    try testing.expectEqual(@as(usize, 1), completions[0].result.ok);
    try testing.expectEqual(@as(u8, 'z'), late_buf[0]);
    log.appendBytes(late_buf[0..1]);
    log.appendEvent(event_cancel_late_byte);

    // Ordinary write.
    var pipe_d: [2]std.posix.fd_t = undefined;
    try createPipe(&pipe_d);
    defer closeFd(pipe_d[0]);
    defer closeFd(pipe_d[1]);
    var write_payload = [_]u8{ 'a', 'b', 'c' };
    const write_slot = try svc.submit(.{ .op = .write, .fd = pipe_d[1], .buffer = &write_payload });
    _ = try collectCompletions(&svc, &completions, 1, 500);
    try testing.expect(completions[0].slot.eql(write_slot));
    try testing.expectEqual(@as(usize, 3), completions[0].result.ok);
    var read_back: [3]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), try readRaw(pipe_d[0], &read_back));
    try testing.expectEqualStrings("abc", &read_back);
    log.appendBytes(&read_back);
    log.appendEvent(event_write3);

    try testing.expectEqual(@as(u32, 0), svc.activeCount());
    return log;
}

test "fallback backend completes partial reads, timeout, cancellation and writes" {
    const log = try runWorkload(testing.allocator, .fallback);
    try testing.expect(log.bytes_len > 0);
    try testing.expectEqual(@as(usize, 7), log.events_len);
}

test "legacy timed waits need no EXT_ARG and deferred waits never poll the fd" {
    var pipe: [2]linux.fd_t = undefined;
    try createPipe(&pipe);
    defer closeFd(pipe[0]);
    defer closeFd(pipe[1]);
    // A pipe is pollable but rejects io_uring_enter, even on modern hosts.
    var ring = IoUring{ .fd = pipe[0], .flags = 0, .features = 0, .sq = undefined, .cq = undefined };
    try testing.expectEqual(RingWait.timeout, ringWaitEvent(&ring, 1));
    try writeRaw(pipe[1], "x");
    try testing.expectEqual(RingWait.ready, ringWaitEvent(&ring, 10));
    ring.flags = linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN;
    try testing.expectEqual(RingWait.failed, ringWaitEvent(&ring, 10));
}

test "a rejected timed enter disables the timer without consuming unrelated IO" {
    var pipe: [2]linux.fd_t = undefined;
    try createPipe(&pipe);
    defer closeFd(pipe[1]);
    var timer: RingTimer = .{ .fd = pipe[0] };
    defer timer.deinit();
    try writeRaw(pipe[1], "x");
    try testing.expect(!timer.wait(1_000));
    try testing.expect(!timer.available());
    try testing.expect(!timer.wait(1_000));
}

test "successive ring timer waits require no outstanding submissions" {
    var timer = RingTimer.init();
    defer timer.deinit();
    if (!timer.available()) return error.SkipZigTest;
    try testing.expect(timer.wait(1_000));
    try testing.expect(timer.wait(15_000));
    timer.deinit();
    try testing.expect(!timer.wait(1_000));
}

test "failed shutdown wait is bounded and a cancel acknowledgement cannot retire a borrow" {
    var pipe: [2]linux.fd_t = undefined;
    try createPipe(&pipe);
    defer closeFd(pipe[0]);
    closeFd(pipe[1]); // POLLHUP, not a readable completion.
    var svc = try IoService.init(testing.allocator, .{ .backend = .fallback, .max_inflight = 1 });
    defer svc.deinit();
    var bytes: [4]u8 = undefined;
    const slot = try svc.submit(.{ .op = .read, .fd = pipe[0], .buffer = &bytes, .borrow_buffer = true });
    svc.slots[slot.index].backend = .linux_io_uring;
    svc.active_fallbacks -= 1;
    svc.slots[slot.index].cancel_reason = .shutdown;
    svc.shutting_down = true;
    var head: u32 = 0;
    var tail: u32 = 1;
    var flags: u32 = 0;
    var cqes = [_]linux.io_uring_cqe{
        .{ .user_data = encodeCancel(slot), .res = 0, .flags = 0 },
        .{ .user_data = encodeOp(slot), .res = -@as(i32, @backingInt(linux.E.CANCELED)), .flags = 0 },
    };
    svc.uring = .{
        .fd = pipe[0],
        .flags = 0,
        .features = 0,
        .sq = undefined,
        .cq = .{ .head = &head, .tail = &tail, .mask = 1, .overflow = &flags, .cqes = &cqes },
    };
    defer svc.uring = null;
    svc.uring.?.sq.flags = &flags;
    try testing.expectEqual(RingWait.failed, ringWaitEvent(&svc.uring.?, 1));
    try testing.expectError(error.DrainTimeout, svc.drainShutdown(3));
    try testing.expectEqual(1, svc.activeCount());
    tail = 2;
    try svc.drainShutdown(0);
    try testing.expectEqual(0, svc.activeCount());
}

test "io_uring uses single issuer and deferred taskrun when available" {
    var svc = try IoService.init(testing.allocator, .{ .max_inflight = 4, .reserved_control = 1 });
    defer svc.deinit();
    if (svc.probe().backend != .linux_io_uring or svc.probe().setup_flags == 0) return error.SkipZigTest;
    const requested = linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN;
    try testing.expectEqual(requested, svc.probe().setup_flags & requested);
    try testing.expectEqual(RingWait.timeout, ringWaitEvent(&svc.uring.?, 1));
}

test "io_uring and fallback produce identical state and effects" {
    const fallback_log = try runWorkload(testing.allocator, .fallback);

    var probe_svc = try IoService.init(testing.allocator, .{ .max_inflight = 8 });
    defer probe_svc.deinit();
    if (probe_svc.probe().backend != .linux_io_uring) {
        // Ring denied or unavailable on this host: report honestly and skip only the ring path.
        return error.SkipZigTest;
    }
    const ring_log = try runWorkload(testing.allocator, .auto);
    try testing.expectEqualSlices(u8, fallback_log.bytes[0..fallback_log.bytes_len], ring_log.bytes[0..ring_log.bytes_len]);
    try testing.expectEqualSlices(u8, fallback_log.events[0..fallback_log.events_len], ring_log.events[0..ring_log.events_len]);
}

fn runAcceptConnect(alloc: std.mem.Allocator, preference: BackendPreference) !void {
    var clock = FakeClock{};
    var svc = try IoService.init(alloc, .{
        .backend = preference,
        .clock = clock.clock(),
        .max_inflight = 4,
        .reserved_control = 1,
    });
    defer svc.deinit();

    var name_buf: [64]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "homed-io-{d}-{d}", .{ std.os.linux.getpid(), @backingInt(preference) });
    var addr: std.os.linux.sockaddr.un = undefined;
    const addr_len = makeAbstractAddr(name, &addr);
    const listener = try createAbstractListener(&addr, addr_len);
    defer closeFd(listener);

    const client_rc = std.os.linux.socket(std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM | std.os.linux.SOCK.CLOEXEC, 0);
    if (std.os.linux.errno(client_rc) != .SUCCESS) return error.SocketFailed;
    const client: std.posix.fd_t = @intCast(client_rc);
    defer closeFd(client);

    const accept_slot = try svc.submit(.{ .op = .accept, .fd = listener });
    const connect_slot = try svc.submit(.{
        .op = .connect,
        .fd = client,
        .addr = std.mem.asBytes(&addr)[0..addr_len],
    });
    var completions: [2]Completion = undefined;
    _ = try collectCompletions(&svc, &completions, 2, 500);
    var accepted_fd: ?std.posix.fd_t = null;
    var saw_connect = false;
    for (completions[0..2]) |completion| {
        if (completion.slot.eql(accept_slot)) {
            try testing.expectEqual(OpKind.accept, completion.op);
            switch (completion.result) {
                .fd => |fd| accepted_fd = fd,
                else => return error.AcceptFailed,
            }
        } else if (completion.slot.eql(connect_slot)) {
            try testing.expectEqual(OpKind.connect, completion.op);
            try testing.expectEqual(@as(usize, 0), completion.result.ok);
            saw_connect = true;
        } else {
            return error.UnexpectedCompletion;
        }
    }
    try testing.expect(saw_connect);
    const accepted = accepted_fd orelse return error.MissingAcceptedFd;
    defer closeFd(accepted);
    try writeRaw(accepted, "ping");
    var ping: [4]u8 = undefined;
    try testing.expectEqual(@as(usize, 4), try readRaw(client, &ping));
    try testing.expectEqualStrings("ping", &ping);
}

test "recvfrom mixed fallback and ring operations can shut down with requests outstanding" {
    var fds: [2]linux.fd_t = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0, &fds)));
    defer closeFd(fds[0]);
    defer closeFd(fds[1]);
    var packets: [2][4]u8 = undefined;
    var svc = try IoService.init(testing.allocator, .{ .max_inflight = 2, .reserved_control = 0 });
    defer svc.deinit();
    svc.probe_info.ops[@backingInt(OpKind.recvfrom)].backend = .fallback;
    _ = try svc.submit(.{ .op = .recvfrom, .fd = fds[0], .buffer = &packets[0] });
    _ = try svc.submit(.{ .op = .read, .fd = fds[1], .buffer = &packets[1], .borrow_buffer = true });
    svc.shutdown();
    try testing.expectEqual(0, svc.activeCount());
}

test "mixed polling retires a backpressured timeout and resumes fallback after slot reuse" {
    var fds: [2]linux.fd_t = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0, &fds)));
    defer closeFd(fds[0]);
    defer closeFd(fds[1]);
    var packets: [3][4]u8 = undefined;
    var clock = FakeClock{};
    var svc = try IoService.init(testing.allocator, .{
        .max_inflight = 3,
        .reserved_control = 0,
        .max_completions = 1,
        .clock = clock.clock(),
    });
    defer svc.deinit();
    svc.probe_info.ops[@backingInt(OpKind.recvfrom)].backend = .fallback;
    const read_slot = try svc.submit(.{ .op = .read, .fd = fds[1], .buffer = &packets[0] });
    const first = try svc.submit(.{ .op = .recvfrom, .fd = fds[0], .buffer = &packets[1], .deadline_mono_ms = clock.now + 1 });
    const second = try svc.submit(.{ .op = .recvfrom, .fd = fds[0], .buffer = &packets[2], .deadline_mono_ms = clock.now + 2 });
    try svc.cancel(first);
    clock.now += 2;
    var out: [1]Completion = undefined;
    try testing.expectEqual(1, try svc.poll(&out, 0));
    try testing.expect(out[0].slot.eql(first) and out[0].result == .cancelled);
    try testing.expectEqual(1, try svc.poll(&out, 0));
    try testing.expect(out[0].slot.eql(second) and out[0].result == .timeout);
    try testing.expectEqual(1, svc.probe().timeouts);

    const next = try svc.submit(.{ .op = .recvfrom, .fd = fds[0], .buffer = &packets[1] });
    try writeRaw(fds[1], "dns");
    try testing.expectEqual(1, try svc.poll(&out, 0));
    try testing.expect(out[0].slot.eql(next));
    try testing.expectEqualStrings("dns", packets[1][0..out[0].result.ok]);
    try writeRaw(fds[0], "ok");
    _ = try collectCompletions(&svc, &out, 1, 500);
    try testing.expect(out[0].slot.eql(read_slot));
    try testing.expectEqualStrings("ok", packets[0][0..out[0].result.ok]);
}

test "nonblocking stream read waits for data rather than completing with would_block" {
    var fds: [2]linux.fd_t = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &fds)));
    defer closeFd(fds[0]);
    defer closeFd(fds[1]);
    var buffer: [4]u8 = undefined;
    for ([_]BackendPreference{ .auto, .fallback }) |backend| {
        var svc = try IoService.init(testing.allocator, .{ .backend = backend, .max_inflight = 1 });
        defer svc.deinit();
        _ = try svc.submit(.{ .op = .read, .fd = fds[0], .buffer = &buffer });
        var out: [1]Completion = undefined;
        try testing.expectEqual(0, try svc.poll(&out, 10));
        try writeRaw(fds[1], "data");
        _ = try collectCompletions(&svc, &out, 1, 500);
        try testing.expectEqual(4, out[0].result.ok);
        try testing.expectEqualStrings("data", &buffer);
    }
}

test "recvfrom preserves the UDP peer and reports full datagram length on truncation" {
    var local: linux.sockaddr.in = undefined;
    const fd = try bindLoopbackDatagram(&local);
    defer closeFd(fd);
    const addr_len = @sizeOf(linux.sockaddr.in);

    for ([_]BackendPreference{ .fallback, .auto }) |backend| {
        var buffer: [4]u8 = undefined;
        var svc = try IoService.init(testing.allocator, .{ .backend = backend, .max_inflight = 1 });
        defer svc.deinit();
        try testing.expectError(error.InvalidBuffer, svc.submit(.{ .op = .recvfrom, .fd = fd }));
        for ([_][]const u8{ "abc", "truncated" }) |payload| {
            const slot = try svc.submit(.{ .op = .recvfrom, .fd = fd, .buffer = &buffer });
            var out: [1]Completion = undefined;
            try testing.expectEqual(0, try svc.poll(&out, 0));
            try testing.expectEqual(payload.len, linux.sendto(fd, payload.ptr, payload.len, 0, @ptrCast(&local), addr_len));
            _ = try collectCompletions(&svc, &out, 1, 500);
            try testing.expect(out[0].slot.eql(slot));
            try testing.expectEqual(payload.len, out[0].result.ok);
            const copied = @min(payload.len, buffer.len);
            try testing.expectEqualSlices(u8, payload[0..copied], buffer[0..copied]);
            try testing.expectEqual(addr_len, out[0].peer_len);
            try testing.expectEqualSlices(u8, std.mem.asBytes(&local), out[0].peer[0..addr_len]);
        }
        _ = try svc.submit(.{ .op = .recvfrom, .fd = fd, .buffer = &buffer });
        svc.shutdown();
        try testing.expectEqual(0, svc.activeCount());
    }
}

test "recvfrom cancellation and expiry at first poll leave the next datagram for the rearmed slot" {
    var local: linux.sockaddr.in = undefined;
    const fd = try bindLoopbackDatagram(&local);
    defer closeFd(fd);

    for ([_]BackendPreference{ .fallback, .auto }) |backend| for ([_]bool{ false, true }) |deferred| {
        var clock = FakeClock{};
        var retired = "ab".*;
        var buffer: [3]u8 = undefined;
        var svc = try IoService.init(testing.allocator, .{
            .backend = backend,
            .clock = clock.clock(),
            .max_inflight = 2,
            .reserved_control = 0,
        });
        defer svc.deinit();
        var request = Request{ .op = .recvfrom, .fd = fd, .buffer = retired[0..1], .defer_recvfrom = deferred };
        const cancelled = try svc.submit(request);
        request.buffer = retired[1..];
        request.deadline_mono_ms = clock.now + 1;
        const expired = try svc.submit(request);
        try svc.cancel(cancelled);
        clock.now += 1;

        var out: [2]Completion = undefined;
        const n = try svc.poll(&out, 0);
        try testing.expectEqual(1, svc.probe().timeouts);
        _ = try collectCompletions(&svc, out[n..], out.len - n, 500);
        const i: usize = if (out[0].slot.eql(cancelled)) 0 else 1;
        try testing.expect(out[i].slot.eql(cancelled) and out[i].result == .cancelled);
        try testing.expect(out[1 - i].slot.eql(expired) and out[1 - i].result == .timeout);

        request.buffer = &buffer;
        request.deadline_mono_ms = null;
        const next = try svc.submit(request);
        const old = if (next.index == cancelled.index) cancelled else expired;
        try testing.expect(next.index == old.index and next.generation != old.generation);
        try testing.expectError(error.NotFound, svc.cancel(old));
        try testing.expectEqual(3, linux.sendto(fd, "dns", 3, 0, @ptrCast(&local), @sizeOf(linux.sockaddr.in)));
        if (try svc.poll(out[0..1], 0) == 0) _ = try collectCompletions(&svc, &out, 1, 500);
        try testing.expect(out[0].slot.eql(next) and out[0].result.ok == 3);
        try testing.expectEqualStrings("dns", &buffer);
        try testing.expectEqualStrings("ab", &retired);
        try testing.expectEqual(0, try svc.poll(&out, 0));
        try testing.expectEqual(0, svc.activeCount());

        _ = try svc.submit(request);
        svc.shutdown();
        try testing.expectEqual(0, svc.activeCount());
        try testing.expectEqualStrings("dns", &buffer);
    };
}

test "sendto stages the UDP payload and destination on fallback and io_uring" {
    for ([_]BackendPreference{ .fallback, .auto }) |backend| {
        var local: linux.sockaddr.in = undefined;
        const fd = try bindLoopbackDatagram(&local);
        defer closeFd(fd);
        var svc = try IoService.init(testing.allocator, .{ .backend = backend, .max_inflight = 1 });
        defer svc.deinit();
        const support = &svc.probe().ops[@backingInt(OpKind.sendto)];
        if (backend == .auto and support.backend != .linux_io_uring) return error.SkipZigTest;
        var payload = "answer".*;
        const request = Request{ .op = .sendto, .fd = fd, .buffer = &payload, .addr = std.mem.asBytes(&local), .tag = 11 };
        var out: [1]Completion = undefined;
        var received: [16]u8 = undefined;
        if (backend == .fallback) {
            const cancelled = try svc.submit(request);
            try svc.cancel(cancelled);
            try testing.expectEqual(1, try svc.poll(&out, 0));
            try testing.expect(out[0].result == .cancelled);
            try testing.expectEqual(linux.E.AGAIN, linux.errno(linux.recvfrom(fd, &received, received.len, linux.MSG.DONTWAIT, null, null)));
        }
        const slot = try svc.submit(request);
        @memset(&payload, 0);
        local.port = 0;
        _ = try collectCompletions(&svc, &out, 1, 500);
        try testing.expect(out[0].slot.eql(slot));
        try testing.expectEqual(OpKind.sendto, out[0].op);
        try testing.expectEqual(11, out[0].tag);
        try testing.expectEqual(payload.len, out[0].result.ok);
        const n = linux.recvfrom(fd, &received, received.len, linux.MSG.DONTWAIT, null, null);
        try testing.expectEqual(payload.len, n);
        try testing.expectEqualStrings("answer", received[0..n]);
        try testing.expectEqual(support.submitted, support.completed);
    }
}

test "sendto validation and cancellation retain the borrow until final completion" {
    var svc = try IoService.initTest(testing.allocator, .{ .config = .{ .max_inflight = 1, .max_buffer_bytes = 4 } });
    defer svc.deinit();
    var payload = "data".*;
    var addr: [129]u8 = @splat(1);
    var request = Request{ .op = .sendto, .fd = 9, .buffer = &payload, .borrow_buffer = true };
    try testing.expectError(error.InvalidAddress, svc.submit(request));
    request.addr = &addr;
    try testing.expectError(error.InvalidAddress, svc.submit(request));
    request.addr = addr[0..16];
    request.offset = 0;
    try testing.expectError(error.InvalidOffset, svc.submit(request));
    request.offset = null;
    request.buffer = &.{};
    try testing.expectError(error.InvalidBuffer, svc.submit(request));
    request.buffer = &addr;
    try testing.expectError(error.BufferTooLarge, svc.submit(request));
    request.buffer = &payload;
    const first = try svc.submit(request);
    try svc.cancel(first);
    try testing.expectError(error.QueueFull, svc.submit(request));
    try testing.expect(svc.slots[first.index].buffer.ptr == payload[0..].ptr);
    try testing.expectError(error.InvalidResult, svc.testComplete(first, .{ .ok = payload.len + 1 }));
    try testing.expectError(error.InvalidResult, svc.testComplete(first, .{ .data = "bad" }));
    try svc.testComplete(first, .{ .ok = payload.len });
    request.deadline_mono_ms = 10;
    const second = try svc.submit(request);
    try svc.testAdvanceClock(10);
    var out: [1]Completion = undefined;
    try testing.expectEqual(1, try svc.poll(&out, 0));
    try testing.expect(out[0].slot.eql(first));
    try testing.expectEqual(payload.len, out[0].result.ok);
    try testing.expectEqual(1, svc.probe().late_cancel_successes);
    try testing.expectEqual(1, svc.activeCount());
    try svc.testComplete(second, .cancelled);
    try testing.expectEqual(1, try svc.poll(&out, 0));
    try testing.expect(out[0].slot.eql(second));
    try testing.expect(out[0].result == .timeout);
}

test "recvfrom keeps a late datagram and peer until delivery across slot reuse" {
    var svc = try IoService.initTest(testing.allocator, .{ .config = .{ .max_inflight = 1 } });
    defer svc.deinit();
    var first: [2]u8 = undefined;
    var second: [2]u8 = undefined;
    const old = try svc.submit(.{ .op = .recvfrom, .fd = 9, .buffer = &first, .tag = 11 });
    try svc.cancel(old);
    try testing.expectError(error.QueueFull, svc.submit(.{ .op = .recvfrom, .fd = 9, .buffer = &second }));
    try svc.testComplete(old, .{ .datagram = .{ .data = "abc", .peer = "peer1" } });
    const next = try svc.submit(.{ .op = .recvfrom, .fd = 9, .buffer = &second, .tag = 12 });
    try svc.testComplete(next, .{ .datagram = .{ .data = "xy", .peer = "peer2" } });
    var out: [2]Completion = undefined;
    try testing.expectEqual(2, try svc.poll(&out, 0));
    try testing.expectEqual(11, out[0].tag);
    try testing.expectEqual(12, out[1].tag);
    try testing.expectEqual(3, out[0].result.ok);
    try testing.expectEqualStrings("ab", &first);
    try testing.expectEqualStrings("xy", &second);
    try testing.expectEqualStrings("peer1", out[0].peer[0..out[0].peer_len]);
    try testing.expectEqualStrings("peer2", out[1].peer[0..out[1].peer_len]);
}

test "fallback accept and connect work over Unix sockets" {
    try runAcceptConnect(testing.allocator, .fallback);
}

test "io_uring accept and connect match fallback when ring available" {
    var probe_svc = try IoService.init(testing.allocator, .{ .max_inflight = 4 });
    defer probe_svc.deinit();
    const ring_ops_ready = probe_svc.probe().backend == .linux_io_uring and
        probe_svc.probe().ops[@backingInt(OpKind.accept)].backend == .linux_io_uring and
        probe_svc.probe().ops[@backingInt(OpKind.connect)].backend == .linux_io_uring;
    if (!ring_ops_ready) return error.SkipZigTest;
    try runAcceptConnect(testing.allocator, .auto);
}

test "test backend unsupported opcodes, partial completions and interrupt handling" {
    const alloc = testing.allocator;
    var unsupported: [op_count]bool = @splat(false);
    unsupported[@backingInt(OpKind.accept)] = true;
    var svc = try IoService.initTest(alloc, .{
        .config = .{ .max_inflight = 8, .reserved_control = 2, .max_buffer_bytes = 64 },
        .unsupported_ops = unsupported,
    });
    defer svc.deinit();
    try testing.expectEqual(BackendKind.test_backend, svc.probe().backend);
    try testing.expectEqual(FallbackReason.test_backend, svc.probe().fallback_reason);
    try testing.expect(!svc.probe().ops[@backingInt(OpKind.accept)].actual_supported);
    try testing.expect(svc.probe().ops[@backingInt(OpKind.read)].actual_supported);

    try testing.expectError(error.Unsupported, svc.submit(.{ .op = .accept, .fd = 99 }));
    try testing.expectEqual(@as(u32, 0), svc.activeCount());

    var user: [8]u8 = undefined;
    const slot = try svc.submit(.{ .op = .read, .fd = 3, .buffer = &user });
    try testing.expectEqual(@as(u32, 1), svc.activeCount());
    try svc.testInterrupt(slot);
    try testing.expectEqual(@as(u64, 1), svc.probe().interrupts);
    try testing.expectEqual(@as(u32, 1), svc.activeCount());
    try svc.testComplete(slot, .{ .data = "abc" });
    var out: [2]Completion = undefined;
    try testing.expectEqual(@as(usize, 1), try svc.poll(&out, 0));
    try testing.expectEqual(@as(usize, 3), out[0].result.ok);
    try testing.expectEqualStrings("abc", user[0..3]);
    try testing.expectEqual(@as(u32, 0), svc.activeCount());
    try testing.expectEqual(@as(u64, 1), svc.probe().ops[@backingInt(OpKind.read)].completed);
}

test "test backend submission saturation reserves capacity for control and cancellation" {
    const alloc = testing.allocator;
    var svc = try IoService.initTest(alloc, .{
        .config = .{ .max_inflight = 4, .reserved_control = 1, .max_buffer_bytes = 16 },
    });
    defer svc.deinit();
    var bufs: [4][1]u8 = undefined;
    var slots: [4]Slot = undefined;
    for (0..3) |index| {
        slots[index] = try svc.submit(.{ .op = .read, .fd = 5, .buffer = bufs[index][0..] });
    }
    try testing.expectError(error.QueueFull, svc.submit(.{ .op = .read, .fd = 5, .buffer = bufs[3][0..] }));
    slots[3] = try svc.submit(.{ .op = .read, .fd = 5, .buffer = bufs[3][0..], .priority = .control });
    try testing.expectError(error.QueueFull, svc.submit(.{ .op = .read, .fd = 5, .buffer = bufs[3][0..], .priority = .control }));
    try svc.cancel(slots[3]);
    try testing.expectEqual(@as(u32, 4), svc.activeCount());
    try svc.testComplete(slots[3], .{ .cancelled = {} });
    var out: [4]Completion = undefined;
    try testing.expectEqual(@as(usize, 1), try svc.poll(&out, 0));
    try testing.expect(out[0].result == .cancelled);
    try testing.expectEqual(@as(u32, 3), svc.activeCount());
    for (slots[0..3]) |slot| try svc.testComplete(slot, .{ .data = "x" });
    try testing.expectEqual(@as(usize, 3), try svc.poll(&out, 0));
}

test "test backend cancellation races, slot reuse and stale late completion" {
    const alloc = testing.allocator;
    var svc = try IoService.initTest(alloc, .{ .config = .{ .max_inflight = 4, .reserved_control = 1, .max_buffer_bytes = 16 } });
    defer svc.deinit();
    var buffer: [8]u8 = undefined;
    var out: [2]Completion = undefined;

    // Cancellation arrives before completion, but the operation completes successfully in the race.
    const old_slot = try svc.submit(.{ .op = .read, .fd = 6, .buffer = &buffer });
    try svc.cancel(old_slot);
    try svc.cancel(old_slot); // idempotent
    try testing.expectEqual(@as(u32, 1), svc.activeCount());
    try svc.testComplete(old_slot, .{ .data = "late" });
    try testing.expectEqual(@as(u64, 1), svc.probe().late_cancel_successes);
    try testing.expectEqual(@as(usize, 1), try svc.poll(&out, 0));
    try testing.expectEqual(@as(usize, 4), out[0].result.ok);
    try testing.expectEqualStrings("late", buffer[0..4]);

    // Reuse the same slot with a new generation, then inject a stale completion for the old generation.
    var new_buffer: [8]u8 = undefined;
    const new_slot = try svc.submit(.{ .op = .read, .fd = 6, .buffer = &new_buffer });
    try testing.expectEqual(old_slot.index, new_slot.index);
    try testing.expect(new_slot.generation != old_slot.generation);
    try testing.expectError(error.NotReused, svc.testCompleteStale(new_slot, .{ .data = "bad" }));
    try svc.testCompleteStale(old_slot, .{ .data = "bad" });
    try testing.expectEqual(@as(u64, 1), svc.probe().stale_completions);
    try testing.expectEqual(@as(usize, 0), try svc.poll(&out, 0)); // stale CQE did not complete new slot
    try testing.expectEqual(@as(u32, 1), svc.activeCount());
    try svc.testComplete(new_slot, .{ .data = "ok" });
    try testing.expectEqual(@as(usize, 1), try svc.poll(&out, 0));
    try testing.expectEqual(@as(usize, 2), out[0].result.ok);
    try testing.expectEqualStrings("ok", new_buffer[0..2]);

    // Cancel and complete as cancelled.
    const canceled_slot = try svc.submit(.{ .op = .read, .fd = 6, .buffer = &new_buffer });
    try svc.cancel(canceled_slot);
    try svc.testComplete(canceled_slot, .{ .cancelled = {} });
    try testing.expectEqual(@as(usize, 1), try svc.poll(&out, 0));
    try testing.expect(out[0].result == .cancelled);
    try testing.expectError(error.NotFound, svc.cancel(canceled_slot));
}

test "test backend timeouts wait for final completion and can race with success" {
    const alloc = testing.allocator;
    var svc = try IoService.initTest(alloc, .{ .config = .{ .max_inflight = 4, .reserved_control = 1, .max_buffer_bytes = 16 } });
    defer svc.deinit();
    var buffer: [4]u8 = undefined;
    var out: [2]Completion = undefined;

    const timeout_slot = try svc.submit(.{ .op = .read, .fd = 7, .buffer = &buffer, .deadline_mono_ms = 50 });
    try svc.testAdvanceClock(50);
    try testing.expectEqual(@as(usize, 0), try svc.poll(&out, 0));
    try testing.expectEqual(@as(u64, 1), svc.probe().timeouts);
    try testing.expectEqual(@as(u32, 1), svc.activeCount());
    try svc.testComplete(timeout_slot, .{ .cancelled = {} });
    try testing.expectEqual(@as(usize, 1), try svc.poll(&out, 0));
    try testing.expect(out[0].result == .timeout);

    const race_slot = try svc.submit(.{ .op = .read, .fd = 7, .buffer = &buffer, .deadline_mono_ms = 100 });
    try svc.testAdvanceClock(50);
    try testing.expectEqual(@as(usize, 0), try svc.poll(&out, 0));
    try svc.testComplete(race_slot, .{ .data = "x" });
    try testing.expectEqual(@as(usize, 1), try svc.poll(&out, 0));
    try testing.expectEqual(@as(usize, 1), out[0].result.ok);
    try testing.expectEqual(@as(u64, 1), svc.probe().late_cancel_successes);
}

test "test backend completion queue backpressure and shutdown drains active slots" {
    const alloc = testing.allocator;
    var svc = try IoService.initTest(alloc, .{ .config = .{ .max_inflight = 4, .reserved_control = 1, .max_completions = 1, .max_buffer_bytes = 8 } });
    var buffer: [2]u8 = undefined;
    const first = try svc.submit(.{ .op = .read, .fd = 8, .buffer = &buffer });
    const second = try svc.submit(.{ .op = .read, .fd = 8, .buffer = &buffer });
    try svc.testComplete(first, .{ .data = "a" });
    try testing.expectError(error.QueueFull, svc.testComplete(second, .{ .data = "b" }));
    try testing.expectEqual(@as(u32, 1), svc.activeCount());
    var out: [2]Completion = undefined;
    try testing.expectEqual(@as(usize, 1), try svc.poll(&out, 0));
    try svc.testComplete(second, .{ .data = "b" });
    try testing.expectEqual(@as(usize, 1), try svc.poll(&out, 0));

    // Invalid result shape for the operation is rejected without dropping the slot.
    const write_slot = try svc.submit(.{ .op = .write, .fd = 8, .buffer = &buffer });
    try testing.expectError(error.InvalidResult, svc.testComplete(write_slot, .{ .data = "no" }));
    try testing.expectEqual(@as(u32, 1), svc.activeCount());
    try svc.cancel(write_slot);

    svc.shutdown();
    try testing.expectEqual(@as(u32, 0), svc.activeCount());
    try testing.expectError(error.ShuttingDown, svc.submit(.{ .op = .read, .fd = 8, .buffer = &buffer }));
    svc.deinit();

    var other = try IoService.initTest(alloc, .{ .config = .{ .max_inflight = 2, .reserved_control = 1 } });
    defer other.deinit();
    _ = try other.submit(.{ .op = .read, .fd = 9, .buffer = &buffer });
    other.shutdown();
    try testing.expectEqual(@as(u32, 0), other.activeCount());
}

test "shutdown with an active operation drains without use-after-free on both backends" {
    const alloc = testing.allocator;
    inline for (.{ BackendPreference.fallback, BackendPreference.auto }) |preference| {
        var clock = FakeClock{};
        var svc = try IoService.init(alloc, .{ .backend = preference, .clock = clock.clock(), .max_inflight = 4, .reserved_control = 1 });
        defer svc.deinit();
        var pipe_fds: [2]std.posix.fd_t = undefined;
        try createPipe(&pipe_fds);
        defer closeFd(pipe_fds[0]);
        defer closeFd(pipe_fds[1]);
        var buffer: [4]u8 = undefined;
        _ = try svc.submit(.{ .op = .read, .fd = pipe_fds[0], .buffer = &buffer });
        svc.shutdown();
        try testing.expectEqual(@as(u32, 0), svc.activeCount());
    }
}

test "fallback write backpressure never blocks and reports partial progress" {
    const alloc = testing.allocator;
    var clock = FakeClock{};
    var svc = try IoService.init(alloc, .{
        .backend = .fallback,
        .clock = clock.clock(),
        .max_inflight = 4,
        .reserved_control = 1,
        .max_buffer_bytes = 16 * 1024,
    });
    defer svc.deinit();

    var fds: [2]std.posix.fd_t = undefined;
    try createPipe(&fds);
    defer closeFd(fds[0]);
    defer closeFd(fds[1]);

    // Fill the pipe completely using nonblocking raw writes, then restore blocking mode.
    const flags_rc = std.os.linux.fcntl(fds[1], std.os.linux.F.GETFL, 0);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(flags_rc));
    const original_flags: u32 = @truncate(flags_rc);
    const nonblock_bits: u32 = @bitCast(std.os.linux.O{ .NONBLOCK = true });
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.fcntl(fds[1], std.os.linux.F.SETFL, original_flags | nonblock_bits)));
    const fill_chunk = try alloc.alloc(u8, 4096);
    defer alloc.free(fill_chunk);
    @memset(fill_chunk, 'f');
    var filled: usize = 0;
    while (filled < 1024 * 1024) {
        const rc = std.os.linux.write(fds[1], fill_chunk.ptr, fill_chunk.len);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => filled += rc,
            .AGAIN => break,
            .INTR => continue,
            else => return error.FillFailed,
        }
    }
    try testing.expect(filled >= 8192);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.fcntl(fds[1], std.os.linux.F.SETFL, original_flags)));

    // Drain some space (less than the write size) so poll reports writable but a
    // blocking write would block waiting for more room.
    var drain_buf: [5000]u8 = undefined;
    try testing.expectEqual(@as(usize, 5000), try readRaw(fds[0], &drain_buf));

    var payload = @as([8192]u8, @splat('p'));
    const slot = try svc.submit(.{ .op = .write, .fd = fds[1], .buffer = &payload });
    var completions: [1]Completion = undefined;
    _ = try collectCompletions(&svc, &completions, 1, 1000);
    try testing.expect(completions[0].slot.eql(slot));
    switch (completions[0].result) {
        .ok => |bytes| {
            try testing.expect(bytes > 0);
            try testing.expect(bytes < payload.len);
        },
        else => return error.ExpectedPartialWrite,
    }
    // Flags restored after completion.
    const after_rc = std.os.linux.fcntl(fds[1], std.os.linux.F.GETFL, 0);
    try testing.expectEqual(original_flags, @as(u32, @truncate(after_rc)));
}
