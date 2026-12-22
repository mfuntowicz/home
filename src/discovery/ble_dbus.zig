//! Minimal strict D-Bus system-bus client for BlueZ.
//!
//! The system bus connection owns its file descriptor. Blocking socket I/O and
//! the EXTERNAL authentication handshake run on one bounded worker thread; the
//! serialized runtime context sees only bounded frame queues and synchronous
//! call results. A deterministic in-memory `Bus` implementation is supplied by
//! the test fixtures module.
const std = @import("std");
const linux = std.os.linux;
const codec = @import("ble_codec.zig");
const h = @import("home");

pub const default_socket_path = "/run/dbus/system_bus_socket";
pub const max_frame_bytes_default: usize = codec.max_message_bytes_default;
pub const max_auth_line_bytes: usize = 512;
pub const max_event_frames: usize = 64;
pub const max_event_bytes: usize = 256 * 1024;

pub const BusEventKind = enum {
    none,
    frame,
    overflow,
    disconnected,
};

/// Message-oriented transport used by the host. `call` is synchronous from the
/// caller's point of view but the system implementation performs the actual
/// socket I/O on its worker thread. `poll` never blocks.
pub const Bus = struct {
    ptr: ?*anyopaque = null,
    connect_fn: ?*const fn (*anyopaque, timeout_ms: u32) h.DriverError!void = null,
    call_fn: ?*const fn (*anyopaque, call: []const u8, reply_buf: []u8, reply_len: *usize, timeout_ms: u32) h.DriverError!void = null,
    poll_fn: ?*const fn (*anyopaque, out: []u8, out_len: *usize) h.DriverError!BusEventKind = null,
    close_fn: ?*const fn (*anyopaque) void = null,
    reset_fn: ?*const fn (*anyopaque) void = null,

    pub fn connect(self: Bus, timeout_ms: u32) h.DriverError!void {
        const function = self.connect_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return function(ptr, timeout_ms);
    }

    pub fn call(self: Bus, call_bytes: []const u8, reply_buf: []u8, reply_len: *usize, timeout_ms: u32) h.DriverError!void {
        const function = self.call_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return function(ptr, call_bytes, reply_buf, reply_len, timeout_ms);
    }

    pub fn pollEvent(self: Bus, out: []u8, out_len: *usize) h.DriverError!BusEventKind {
        const function = self.poll_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return function(ptr, out, out_len);
    }

    /// Drop just this D-Bus session; the next connect starts a fresh handshake.
    pub fn reset(self: Bus) void {
        const function = self.reset_fn orelse return self.close();
        function(self.ptr orelse return);
    }

    pub fn close(self: Bus) void {
        if (self.close_fn) |function| {
            if (self.ptr) |ptr| function(ptr);
        }
    }
};

// ---------------------------------------------------------------------------
// EXTERNAL authentication
// ---------------------------------------------------------------------------

pub const ByteIo = struct {
    ptr: ?*anyopaque = null,
    read_fn: ?*const fn (*anyopaque, buf: []u8, deadline_mono_ms: u64) h.DriverError!usize = null,
    write_fn: ?*const fn (*anyopaque, buf: []const u8, deadline_mono_ms: u64) h.DriverError!void = null,
    now_fn: ?*const fn (*anyopaque) u64 = null,

    pub fn writeAll(self: ByteIo, bytes: []const u8, deadline_mono_ms: u64) h.DriverError!void {
        const function = self.write_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return function(ptr, bytes, deadline_mono_ms);
    }

    pub fn read(self: ByteIo, buf: []u8, deadline_mono_ms: u64) h.DriverError!usize {
        const function = self.read_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return function(ptr, buf, deadline_mono_ms);
    }
};

const hex_digits = "0123456789abcdef";

fn encodeAuthIdentity(uid: u32, out: *[64]u8) []const u8 {
    var decimal_buf: [16]u8 = undefined;
    const decimal = std.fmt.bufPrint(&decimal_buf, "{d}", .{uid}) catch return out[0..0];
    var out_len: usize = 0;
    for (decimal) |byte| {
        out[out_len] = hex_digits[byte >> 4];
        out[out_len + 1] = hex_digits[byte & 0x0f];
        out_len += 2;
    }
    return out[0..out_len];
}

pub fn authCommand(uid: u32, out: *[80]u8) []const u8 {
    var identity_buf: [64]u8 = undefined;
    const identity = encodeAuthIdentity(uid, &identity_buf);
    const prefix = "\x00AUTH EXTERNAL ";
    const suffix = "\r\n";
    @memcpy(out[0..prefix.len], prefix);
    @memcpy(out[prefix.len .. prefix.len + identity.len], identity);
    @memcpy(out[prefix.len + identity.len .. prefix.len + identity.len + suffix.len], suffix);
    return out[0 .. prefix.len + identity.len + suffix.len];
}

fn validServerGuid(line: []const u8) bool {
    if (line.len != 35) return false;
    if (!std.mem.eql(u8, line[0..3], "OK ")) return false;
    for (line[3..]) |character| {
        const valid = (character >= '0' and character <= '9') or
            (character >= 'a' and character <= 'f') or
            (character >= 'A' and character <= 'F');
        if (!valid) return false;
    }
    return true;
}

/// Perform the D-Bus EXTERNAL uid handshake (no file descriptors or cookies).
pub fn authenticate(io: ByteIo, uid: u32, deadline_mono_ms: u64) h.DriverError!void {
    var command_buf: [80]u8 = undefined;
    const command = authCommand(uid, &command_buf);
    try io.writeAll(command, deadline_mono_ms);

    var line_buf: [max_auth_line_bytes]u8 = undefined;
    var line_len: usize = 0;
    var attempts: usize = 0;
    while (attempts < 3) : (attempts += 1) {
        line_len = 0;
        while (true) {
            if (line_len >= line_buf.len) return error.InvalidResponse;
            var byte_buf: [1]u8 = undefined;
            const read_count = try io.read(&byte_buf, deadline_mono_ms);
            if (read_count == 0) return error.Offline;
            if (read_count != 1) return error.InvalidResponse;
            const byte = byte_buf[0];
            if (byte == '\n') {
                if (line_len != 0 and line_buf[line_len - 1] == '\r') line_len -= 1;
                break;
            }
            if (byte == '\r') continue;
            line_buf[line_len] = byte;
            line_len += 1;
        }
        const line = line_buf[0..line_len];
        if (validServerGuid(line)) {
            try io.writeAll("BEGIN\r\n", deadline_mono_ms);
            return;
        }
        if (std.mem.startsWith(u8, line, "REJECTED")) return error.Unauthorized;
        if (std.mem.startsWith(u8, line, "DATA")) {
            var identity_buf: [64]u8 = undefined;
            const identity = encodeAuthIdentity(uid, &identity_buf);
            var data_buf: [80]u8 = undefined;
            const response_prefix = "DATA ";
            @memcpy(data_buf[0..response_prefix.len], response_prefix);
            @memcpy(data_buf[response_prefix.len .. response_prefix.len + identity.len], identity);
            @memcpy(data_buf[response_prefix.len + identity.len .. response_prefix.len + identity.len + 2], "\r\n");
            try io.writeAll(data_buf[0 .. response_prefix.len + identity.len + 2], deadline_mono_ms);
            continue;
        }
        return error.Unauthorized;
    }
    return error.Unauthorized;
}

// ---------------------------------------------------------------------------
// System bus with isolated worker thread
// ---------------------------------------------------------------------------

const QueuedFrame = struct {
    bytes: []u8,
};

fn monoMs() u64 {
    var ts: linux.timespec = std.mem.zeroes(linux.timespec);
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    const sec: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
    const nsec: u64 = if (ts.nsec < 0) 0 else @intCast(@min(ts.nsec, 999_999_999));
    return (std.math.mul(u64, sec, 1000) catch std.math.maxInt(u64)) +| nsec / 1_000_000;
}

fn syncIo() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

fn mapErrno(err: linux.E) h.DriverError {
    return switch (err) {
        .SUCCESS => error.InvalidResponse,
        .INTR => error.Transport,
        .AGAIN => error.Timeout,
        .CONNREFUSED, .NOENT, .CONNRESET, .PIPE, .NOTCONN, .SHUTDOWN => error.Offline,
        .ACCES, .PERM => error.Unauthorized,
        .NOMEM, .MFILE, .NFILE => error.OutOfMemory,
        else => error.Transport,
    };
}

fn waitFd(fd: i32, events: i16, deadline_mono_ms: u64, wake_fd: i32) h.DriverError!void {
    while (true) {
        const now = monoMs();
        if (deadline_mono_ms <= now) return error.Timeout;
        const remaining_ms = @min(deadline_mono_ms - now, std.math.maxInt(i32));
        var fds = [_]linux.pollfd{
            .{ .fd = fd, .events = events, .revents = 0 },
            .{ .fd = wake_fd, .events = linux.POLL.IN, .revents = 0 },
        };
        const rc = linux.poll(&fds, fds.len, @intCast(remaining_ms));
        const err = linux.errno(rc);
        if (err == .INTR) continue;
        if (err != .SUCCESS) return mapErrno(err);
        if (fds[1].revents != 0) return error.Cancelled;
        if (rc == 0) {
            if (monoMs() >= deadline_mono_ms) return error.Timeout;
            continue;
        }
        if ((fds[0].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0) {
            if ((fds[0].revents & linux.POLL.IN) == 0 and (fds[0].revents & events) == 0) return error.Offline;
        }
        if ((fds[0].revents & events) != 0) return;
        if ((fds[0].revents & linux.POLL.HUP) != 0) return error.Offline;
    }
}

fn waitRetryWake(wake_fd: i32, deadline_mono_ms: u64, delay_ms: u64) h.DriverError!void {
    const now = monoMs();
    if (deadline_mono_ms <= now) return error.Timeout;
    const delay = @min(deadline_mono_ms - now, delay_ms);
    var fds = [_]linux.pollfd{.{ .fd = wake_fd, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&fds, fds.len, @intCast(@min(delay, std.math.maxInt(i32))));
    const err = linux.errno(rc);
    if (err == .INTR) return;
    if (err != .SUCCESS) return mapErrno(err);
    if (fds[0].revents != 0) return error.Cancelled;
}

fn connectUnix(fd: i32, addr: *const linux.sockaddr.un, addr_len: linux.socklen_t, deadline_mono_ms: u64, wake_fd: i32) h.DriverError!void {
    while (true) {
        const connect_rc = linux.connect(fd, @ptrCast(addr), addr_len);
        const connect_err = linux.errno(connect_rc);
        switch (connect_err) {
            .SUCCESS => return,
            .INTR => continue,
            .INPROGRESS => {
                try waitFd(fd, linux.POLL.OUT, deadline_mono_ms, wake_fd);
                var socket_error: i32 = 0;
                var opt_len: linux.socklen_t = @sizeOf(i32);
                const opt_rc = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&socket_error), &opt_len);
                const opt_err = linux.errno(opt_rc);
                if (opt_err != .SUCCESS) return mapErrno(opt_err);
                if (socket_error == 0) return;
                const pending_err: linux.E = @fromBackingInt(@as(u16, @intCast(socket_error)));
                return mapErrno(pending_err);
            },
            .AGAIN => {
                if (monoMs() >= deadline_mono_ms) return error.Timeout;
                try waitRetryWake(wake_fd, deadline_mono_ms, 5);
            },
            else => return mapErrno(connect_err),
        }
    }
}

fn socketWriteAll(fd: i32, bytes: []const u8, deadline_mono_ms: u64, wake_fd: i32) h.DriverError!void {
    var sent: usize = 0;
    while (sent < bytes.len) {
        if (monoMs() >= deadline_mono_ms) return error.Timeout;
        const rc = linux.sendto(fd, bytes[sent..].ptr, bytes.len - sent, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
        const err = linux.errno(rc);
        if (err == .SUCCESS) {
            if (rc == 0) return error.Offline;
            sent += rc;
            continue;
        }
        if (err == .INTR) continue;
        if (err == .AGAIN) {
            try waitFd(fd, linux.POLL.OUT, deadline_mono_ms, wake_fd);
            continue;
        }
        return mapErrno(err);
    }
}

fn socketReadSome(fd: i32, buf: []u8, deadline_mono_ms: u64, wake_fd: i32) h.DriverError!usize {
    while (true) {
        const rc = linux.recvfrom(fd, buf.ptr, buf.len, linux.MSG.DONTWAIT, null, null);
        const err = linux.errno(rc);
        if (err == .SUCCESS) return if (rc == 0) error.Offline else rc;
        if (err == .INTR) continue;
        if (err == .AGAIN) {
            if (deadline_mono_ms == 0) return error.Timeout;
            try waitFd(fd, linux.POLL.IN, deadline_mono_ms, wake_fd);
            continue;
        }
        if (err == .CONNRESET or err == .PIPE) return error.Offline;
        return mapErrno(err);
    }
}

const SocketByteIo = struct {
    fd: i32,
    wake_fd: i32,

    fn read(ptr: *anyopaque, buf: []u8, deadline_mono_ms: u64) h.DriverError!usize {
        const self: *SocketByteIo = @ptrCast(@alignCast(ptr));
        return socketReadSome(self.fd, buf, deadline_mono_ms, self.wake_fd);
    }

    fn write(ptr: *anyopaque, bytes: []const u8, deadline_mono_ms: u64) h.DriverError!void {
        const self: *SocketByteIo = @ptrCast(@alignCast(ptr));
        try socketWriteAll(self.fd, bytes, deadline_mono_ms, self.wake_fd);
    }
};

fn descriptorLength(header: []const u8) h.DriverError!usize {
    if (header.len < 16) return error.InvalidResponse;
    if (header[0] != 'l') return error.InvalidResponse;
    const type_value = header[1];
    if (type_value < 1 or type_value > 4) return error.InvalidResponse;
    if (header[3] != 1) return error.InvalidResponse;
    const body_len = @as(u32, header[4]) |
        (@as(u32, header[5]) << 8) |
        (@as(u32, header[6]) << 16) |
        (@as(u32, header[7]) << 24);
    const fields_len = @as(u32, header[12]) |
        (@as(u32, header[13]) << 8) |
        (@as(u32, header[14]) << 16) |
        (@as(u32, header[15]) << 24);
    const fields_end = 16 + @as(usize, fields_len);
    if (fields_end > max_frame_bytes_default or body_len > max_frame_bytes_default) return error.InvalidResponse;
    const body_start = (fields_end + 7) & ~@as(usize, 7);
    const total = body_start + @as(usize, body_len);
    if (total > max_frame_bytes_default) return error.InvalidResponse;
    return total;
}

pub const SystemBus = struct {
    allocator: std.mem.Allocator,
    socket_path: []u8,
    mutex: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    thread: ?std.Thread = null,
    closing: bool = false,
    reset_requested: bool = false,
    connected: bool = false,
    fd: i32 = -1,
    wake_fd: i32,
    busy: bool = false,

    connect_requested_seq: u64 = 0,
    connect_done_seq: u64 = 0,
    connect_error: ?h.DriverError = null,

    call_requested_seq: u64 = 0,
    call_done_seq: u64 = 0,
    call_error: ?h.DriverError = null,
    call_in: []const u8 = &.{},
    call_out: []u8 = &.{},
    call_out_len: usize = 0,
    call_timeout_ms: u32 = 3000,
    connect_timeout_ms: u32 = 3000,

    events: std.ArrayListUnmanaged(QueuedFrame) = .empty,
    event_head: usize = 0,
    event_bytes: usize = 0,
    overflow: bool = false,
    disconnected_event: bool = false,
    worker_rx: std.ArrayListUnmanaged(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, socket_path: []const u8) !*SystemBus {
        const self = allocator.create(SystemBus) catch return error.OutOfMemory;
        errdefer allocator.destroy(self);
        const path = allocator.dupe(u8, socket_path) catch return error.OutOfMemory;
        errdefer allocator.free(path);
        const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(rc) != .SUCCESS) return mapErrno(linux.errno(rc));
        const wake_fd: i32 = @intCast(rc);
        errdefer _ = linux.close(wake_fd);
        self.* = .{
            .allocator = allocator,
            .socket_path = path,
            .wake_fd = wake_fd,
        };
        self.thread = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerMain, .{self}) catch return error.Transport;
        return self;
    }

    pub fn close(self: *SystemBus) void {
        if (self.thread == null) return;
        const io = syncIo();
        self.mutex.lockUncancelable(io);
        self.closing = true;
        self.wake();
        while (self.busy) self.cond.waitUncancelable(io, &self.mutex);
        self.mutex.unlock(io);
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
        _ = linux.close(self.wake_fd);
        self.freeEvents();
        self.worker_rx.deinit(std.heap.smp_allocator);
        self.worker_rx = .empty;
        if (self.fd >= 0) {
            _ = linux.close(self.fd);
            self.fd = -1;
        }
        self.allocator.free(self.socket_path);
    }

    pub fn deinit(self: *SystemBus) void {
        const allocator = self.allocator;
        self.close();
        allocator.destroy(self);
    }

    pub fn bus(self: *SystemBus) Bus {
        return .{
            .ptr = self,
            .connect_fn = connectHook,
            .call_fn = callHook,
            .poll_fn = pollHook,
            .close_fn = closeHook,
            .reset_fn = resetHook,
        };
    }

    fn closeHook(ptr: *anyopaque) void {
        const self: *SystemBus = @ptrCast(@alignCast(ptr));
        self.close();
    }

    fn resetHook(ptr: *anyopaque) void {
        const self: *SystemBus = @ptrCast(@alignCast(ptr));
        const io = syncIo();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        // Only the worker may close the socket: it polls outside this lock.
        if (self.closing) return;
        self.reset_requested = true;
        self.wake();
        while (self.reset_requested and !self.closing) self.cond.waitUncancelable(io, &self.mutex);
    }

    fn connectHook(ptr: *anyopaque, timeout_ms: u32) h.DriverError!void {
        const self: *SystemBus = @ptrCast(@alignCast(ptr));
        const io = syncIo();
        self.mutex.lockUncancelable(io);
        if (self.closing) {
            self.mutex.unlock(io);
            return error.Offline;
        }
        if (self.busy or self.reset_requested) {
            self.mutex.unlock(io);
            return error.Busy;
        }
        if (self.connected) {
            self.mutex.unlock(io);
            return;
        }
        self.busy = true;
        self.connect_requested_seq += 1;
        const seq = self.connect_requested_seq;
        self.connect_timeout_ms = timeout_ms;
        self.wake();
        while (self.connect_done_seq < seq) {
            self.cond.waitUncancelable(io, &self.mutex);
        }
        self.busy = false;
        self.cond.broadcast(io);
        const result_error = self.connect_error;
        self.mutex.unlock(io);
        if (result_error) |err| return err;
    }

    fn callHook(ptr: *anyopaque, call_bytes: []const u8, reply_buf: []u8, reply_len: *usize, timeout_ms: u32) h.DriverError!void {
        const self: *SystemBus = @ptrCast(@alignCast(ptr));
        const io = syncIo();
        reply_len.* = 0;
        self.mutex.lockUncancelable(io);
        if (self.closing or !self.connected) {
            self.mutex.unlock(io);
            return error.Offline;
        }
        if (self.busy or self.reset_requested) {
            self.mutex.unlock(io);
            return error.Busy;
        }
        self.busy = true;
        self.call_requested_seq += 1;
        const seq = self.call_requested_seq;
        self.call_in = call_bytes;
        self.call_out = reply_buf;
        self.call_out_len = 0;
        self.call_timeout_ms = timeout_ms;
        self.wake();
        // Request and reply buffers remain borrowed until the worker has
        // acknowledged completion, including cancellation during shutdown.
        while (self.call_done_seq < seq) {
            self.cond.waitUncancelable(io, &self.mutex);
        }
        self.busy = false;
        self.call_in = &.{};
        self.call_out = &.{};
        self.cond.broadcast(io);
        const result_error = self.call_error;
        const out_len = self.call_out_len;
        self.mutex.unlock(io);
        if (result_error) |err| return err;
        reply_len.* = out_len;
    }

    fn pollHook(ptr: *anyopaque, out: []u8, out_len: *usize) h.DriverError!BusEventKind {
        const self: *SystemBus = @ptrCast(@alignCast(ptr));
        const io = syncIo();
        out_len.* = 0;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.event_head < self.events.items.len) {
            const frame = self.events.items[self.event_head];
            if (frame.bytes.len > out.len) {
                self.event_head += 1;
                self.event_bytes -= frame.bytes.len;
                std.heap.smp_allocator.free(frame.bytes);
                if (self.event_head >= self.events.items.len) {
                    self.events.clearRetainingCapacity();
                    self.event_head = 0;
                }
                self.overflow = true;
                return .overflow;
            }
            @memcpy(out[0..frame.bytes.len], frame.bytes);
            out_len.* = frame.bytes.len;
            self.event_head += 1;
            self.event_bytes -= frame.bytes.len;
            std.heap.smp_allocator.free(frame.bytes);
            if (self.event_head >= self.events.items.len) {
                self.events.clearRetainingCapacity();
                self.event_head = 0;
            }
            return .frame;
        }
        if (self.overflow) {
            self.overflow = false;
            return .overflow;
        }
        if (self.disconnected_event) {
            self.disconnected_event = false;
            return .disconnected;
        }
        return .none;
    }

    fn freeEvents(self: *SystemBus) void {
        for (self.events.items[self.event_head..]) |frame| {
            std.heap.smp_allocator.free(frame.bytes);
        }
        self.events.deinit(std.heap.smp_allocator);
        self.events = .empty;
        self.event_head = 0;
        self.event_bytes = 0;
    }

    fn pushEventLocked(self: *SystemBus, bytes: []const u8) void {
        if (bytes.len > codec.max_message_bytes_default) {
            self.overflow = true;
            return;
        }
        if (self.events.items.len - self.event_head >= max_event_frames or self.event_bytes + bytes.len > max_event_bytes) {
            self.overflow = true;
            return;
        }
        const copy = std.heap.smp_allocator.dupe(u8, bytes) catch {
            self.overflow = true;
            return;
        };
        self.events.append(std.heap.smp_allocator, .{ .bytes = copy }) catch {
            std.heap.smp_allocator.free(copy);
            self.overflow = true;
            return;
        };
        self.event_bytes += bytes.len;
    }

    // The mutex protects publishing work and consuming its wake. While a call
    // is in flight, only reset/close can signal: their wake cancels waitFd.
    fn wake(self: *SystemBus) void {
        const one: u64 = 1;
        while (linux.errno(linux.write(self.wake_fd, std.mem.asBytes(&one), @sizeOf(u64))) == .INTR) {}
    }

    fn consumeWake(self: *SystemBus) void {
        var value: u64 = undefined;
        while (linux.errno(linux.read(self.wake_fd, std.mem.asBytes(&value), @sizeOf(u64))) == .INTR) {}
    }

    fn waitIdle(self: *SystemBus, fd: i32) void {
        // A read can contain several frames, including a partial final one.
        // Drain complete frames already buffered before blocking for more.
        const bytes = self.worker_rx.items;
        if (fd >= 0 and bytes.len >= 16 and (descriptorLength(bytes[0..16]) catch 0) <= bytes.len) {
            self.workerPumpSocket(&self.worker_rx, fd);
            return;
        }
        var fds = [_]linux.pollfd{
            .{ .fd = self.wake_fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 },
        };
        const rc = linux.poll(&fds, fds.len, -1);
        if (linux.errno(rc) == .INTR) return;
        if (linux.errno(rc) != .SUCCESS) {
            const io = syncIo();
            self.mutex.lockUncancelable(io);
            self.closing = true;
            self.mutex.unlock(io);
            return;
        }
        if (fds[0].revents == 0 and fds[1].revents != 0) self.workerPumpSocket(&self.worker_rx, fd);
    }

    fn workerMain(self: *SystemBus) void {
        var last_connect_seq: u64 = 0;
        var last_call_seq: u64 = 0;
        while (true) {
            const io = syncIo();
            self.mutex.lockUncancelable(io);
            if (self.closing) {
                self.connect_done_seq = self.connect_requested_seq;
                self.connect_error = error.Cancelled;
                self.call_done_seq = self.call_requested_seq;
                self.call_error = error.Cancelled;
                self.cond.broadcast(io);
                self.mutex.unlock(io);
                break;
            }
            if (self.reset_requested) {
                self.consumeWake();
                if (self.connect_requested_seq != last_connect_seq) {
                    last_connect_seq = self.connect_requested_seq;
                    self.connect_done_seq = last_connect_seq;
                    self.connect_error = error.Cancelled;
                }
                self.markDisconnectedLocked();
                self.freeEvents();
                self.worker_rx.clearRetainingCapacity();
                self.overflow = false;
                self.disconnected_event = false;
                self.reset_requested = false;
                self.cond.broadcast(io);
            }
            const connect_seq = self.connect_requested_seq;
            const call_seq = self.call_requested_seq;
            const connected_now = self.connected;
            const need_connect = connect_seq > last_connect_seq;
            const pending_call = call_seq > last_call_seq;
            const need_call = pending_call and connected_now;
            const failed_call = pending_call and !connected_now;
            if (!need_connect and !pending_call) {
                const fd = self.fd;
                self.mutex.unlock(io);
                self.waitIdle(fd);
                continue;
            }
            self.consumeWake();
            if (need_connect) {
                last_connect_seq = connect_seq;
                const timeout = self.connect_timeout_ms;
                self.mutex.unlock(io);
                const result = self.doConnect(timeout);
                self.mutex.lockUncancelable(io);
                if (result) |_| {
                    self.connected = true;
                    self.disconnected_event = false;
                    self.connect_error = null;
                } else |err| {
                    self.connect_error = err;
                }
                self.connect_done_seq = connect_seq;
                self.cond.broadcast(io);
                self.mutex.unlock(io);
                continue;
            }
            if (need_call) {
                last_call_seq = call_seq;
                const call_bytes = self.call_in;
                const out_buf = self.call_out;
                const timeout = self.call_timeout_ms;
                self.mutex.unlock(io);
                var out_len: usize = 0;
                const result = self.doCall(call_bytes, out_buf, &out_len, timeout);
                self.mutex.lockUncancelable(io);
                if (result) |_| {
                    self.call_out_len = out_len;
                    self.call_error = null;
                } else |err| {
                    self.call_error = err;
                    if (err == error.Offline or err == error.Transport) {
                        self.markDisconnectedLocked();
                    }
                }
                self.call_done_seq = call_seq;
                self.cond.broadcast(io);
                self.mutex.unlock(io);
                continue;
            }
            if (failed_call) {
                last_call_seq = call_seq;
                self.call_error = error.Offline;
                self.call_done_seq = call_seq;
                self.cond.broadcast(io);
                self.mutex.unlock(io);
                continue;
            }
            self.mutex.unlock(io);
        }
    }

    fn markDisconnectedLocked(self: *SystemBus) void {
        if (self.fd >= 0) {
            _ = linux.close(self.fd);
            self.fd = -1;
        }
        self.connected = false;
        self.disconnected_event = true;
    }

    fn doConnect(self: *SystemBus, timeout_ms: u32) h.DriverError!void {
        const path = self.socket_path;
        if (path.len == 0 or path.len >= 108) return error.InvalidConfig;
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
        const err = linux.errno(rc);
        if (err != .SUCCESS) return mapErrno(err);
        const fd: i32 = @intCast(rc);
        errdefer _ = linux.close(fd);

        var addr = std.mem.zeroes(linux.sockaddr.un);
        addr.family = linux.AF.UNIX;
        @memcpy(addr.path[0..path.len], path);
        addr.path[path.len] = 0;
        const addr_len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
        const deadline = monoMs() + @as(u64, timeout_ms);
        try connectUnix(fd, &addr, addr_len, deadline, self.wake_fd);

        var socket_io = SocketByteIo{ .fd = fd, .wake_fd = self.wake_fd };
        const byte_io = ByteIo{
            .ptr = &socket_io,
            .read_fn = SocketByteIo.read,
            .write_fn = SocketByteIo.write,
        };
        try authenticate(byte_io, @intCast(linux.getuid()), deadline);
        self.worker_rx.clearRetainingCapacity();

        const io = syncIo();
        self.mutex.lockUncancelable(io);
        if (self.closing) {
            self.mutex.unlock(io);
            return error.Offline;
        }
        self.freeEvents();
        self.overflow = false;
        self.fd = fd;
        self.mutex.unlock(io);
        return;
    }

    fn doCall(self: *SystemBus, call_bytes: []const u8, out_buf: []u8, out_len: *usize, timeout_ms: u32) h.DriverError!void {
        const io = syncIo();
        self.mutex.lockUncancelable(io);
        const fd = self.fd;
        const connected = self.connected;
        self.mutex.unlock(io);
        if (!connected or fd < 0) return error.Offline;
        const call_msg = codec.parseMessage(call_bytes, codec.max_message_bytes_default) catch return error.InvalidResponse;
        const deadline = monoMs() + @as(u64, timeout_ms);
        try socketWriteAll(fd, call_bytes, deadline, self.wake_fd);

        const rx = &self.worker_rx;
        while (true) {
            if (monoMs() >= deadline) return error.Timeout;
            const frame = try self.readFrame(rx, fd, deadline);
            const message = codec.parseMessage(frame, codec.max_message_bytes_default) catch return error.Transport;
            const is_reply = (message.msg_type == .method_return or message.msg_type == .@"error") and
                message.header.reply_serial != null and message.header.reply_serial.? == call_msg.serial;
            if (is_reply) {
                const consumed = frame.len;
                const too_large = frame.len > out_buf.len;
                if (!too_large) {
                    @memcpy(out_buf[0..frame.len], frame);
                    out_len.* = frame.len;
                }
                const remaining = rx.items.len - consumed;
                if (remaining != 0) std.mem.copyForwards(u8, rx.items[0..remaining], rx.items[consumed..]);
                rx.shrinkRetainingCapacity(remaining);
                if (too_large) return error.InvalidResponse;
                return;
            }
            const consumed = frame.len;
            self.mutex.lockUncancelable(io);
            self.pushEventLocked(frame);
            self.mutex.unlock(io);
            if (frame.len <= rx.items.len) {
                const remaining = rx.items.len - consumed;
                if (remaining != 0) std.mem.copyForwards(u8, rx.items[0..remaining], rx.items[consumed..]);
                rx.shrinkRetainingCapacity(remaining);
            }
        }
    }

    fn readFrame(self: *SystemBus, rx: *std.ArrayListUnmanaged(u8), fd: i32, deadline: u64) h.DriverError![]const u8 {
        while (true) {
            if (rx.items.len >= 16) {
                const total = try descriptorLength(rx.items[0..16]);
                if (rx.items.len >= total) {
                    return rx.items[0..total];
                }
            }
            const chunk_capacity = @min(@as(usize, 16384), codec.max_message_bytes_default -| rx.items.len);
            if (chunk_capacity == 0) return error.InvalidResponse;
            var temp: [16384]u8 = undefined;
            const want = @min(chunk_capacity, temp.len);
            const count = try socketReadSome(fd, temp[0..want], deadline, self.wake_fd);
            try rx.appendSlice(std.heap.smp_allocator, temp[0..count]);
            if (rx.items.len >= 16) {
                const total = try descriptorLength(rx.items[0..16]);
                if (total > codec.max_message_bytes_default) return error.InvalidResponse;
                if (rx.items.len >= total) return rx.items[0..total];
            }
        }
    }

    fn workerPumpSocket(self: *SystemBus, rx: *std.ArrayListUnmanaged(u8), fd: i32) void {
        const io = syncIo();
        var frames_read: usize = 0;
        while (frames_read < 8) : (frames_read += 1) {
            const frame = self.readFrame(rx, fd, 0) catch |err| {
                if (err == error.Timeout) return;
                self.mutex.lockUncancelable(io);
                if (!self.closing) self.markDisconnectedLocked();
                self.mutex.unlock(io);
                return;
            };
            self.mutex.lockUncancelable(io);
            self.pushEventLocked(frame);
            self.mutex.unlock(io);
            const consumed = frame.len;
            const remaining = rx.items.len - consumed;
            if (remaining != 0) {
                std.mem.copyForwards(u8, rx.items[0..remaining], rx.items[consumed..]);
            }
            rx.shrinkRetainingCapacity(remaining);
        }
    }
};

test "system bus worker connects and reports Offline for an absent socket" {
    const allocator = std.testing.allocator;
    const bus = try SystemBus.init(allocator, "/tmp/home-ble-host-no-such-bus.sock");
    defer bus.deinit();
    const handle = bus.bus();
    try std.testing.expectError(error.Offline, handle.connect(50));
    handle.reset();
    try std.testing.expectError(error.Offline, handle.connect(50));
    handle.close();
    try std.testing.expectError(error.Offline, handle.connect(50));
}

test "system bus connect waits for a full UNIX listen backlog" {
    var path_buf: [128]u8 = undefined;
    const path_slice = std.fmt.bufPrint(path_buf[0..127], "/tmp/home-ble-dbus-backlog-{d}.sock", .{linux.getpid()}) catch return error.TestUnexpectedResult;
    path_buf[path_slice.len] = 0;
    const path_z: [:0]const u8 = path_buf[0..path_slice.len :0];
    const listener_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(listener_rc));
    const listener: i32 = @intCast(listener_rc);
    defer _ = linux.close(listener);
    _ = linux.unlink(path_z.ptr);
    defer _ = linux.unlink(path_z.ptr);

    var addr = std.mem.zeroes(linux.sockaddr.un);
    addr.family = linux.AF.UNIX;
    @memcpy(addr.path[0..path_z.len], path_z[0..path_z.len]);
    addr.path[path_z.len] = 0;
    const addr_len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path_z.len + 1);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(listener, @ptrCast(&addr), addr_len)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.listen(listener, 0)));

    const filler_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(filler_rc));
    const filler: i32 = @intCast(filler_rc);
    defer _ = linux.close(filler);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(filler, @ptrCast(&addr), addr_len)));

    const Acceptor = struct {
        listener: i32,
        fn run(self: *@This()) void {
            const delay = linux.timespec{ .sec = 0, .nsec = 20 * std.time.ns_per_ms };
            _ = linux.nanosleep(&delay, null);
            const accepted = linux.accept4(self.listener, null, null, linux.SOCK.CLOEXEC);
            if (linux.errno(accepted) == .SUCCESS) _ = linux.close(@intCast(accepted));
        }
    };
    var acceptor = Acceptor{ .listener = listener };
    const acceptor_thread = try std.Thread.spawn(.{ .stack_size = 128 * 1024 }, Acceptor.run, .{&acceptor});
    errdefer acceptor_thread.join();

    const client_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(client_rc));
    const client: i32 = @intCast(client_rc);
    defer _ = linux.close(client);

    const wake_rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(wake_rc));
    const wake_fd: i32 = @intCast(wake_rc);
    defer _ = linux.close(wake_fd);

    try connectUnix(client, &addr, addr_len, monoMs() + 1_000, wake_fd);
    acceptor_thread.join();
}

test "a pending wake cancels blocked socket I/O while EOF and a partial idle frame remain distinguishable" {
    var pair: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair)));
    defer _ = linux.close(pair[0]);
    defer _ = linux.close(pair[1]);
    const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const wake_fd: i32 = @intCast(rc);
    defer _ = linux.close(wake_fd);
    var buf: [16]u8 = undefined;
    try std.testing.expectError(error.Timeout, socketReadSome(pair[0], &buf, 0, wake_fd));
    const one: u64 = 1;
    try std.testing.expectEqual(@as(usize, 8), linux.write(wake_fd, std.mem.asBytes(&one), 8));
    try std.testing.expectError(error.Cancelled, socketReadSome(pair[0], &buf, monoMs() + 1000, wake_fd));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.shutdown(pair[1], linux.SHUT.WR)));
    try std.testing.expectError(error.Offline, socketReadSome(pair[0], &buf, 0, wake_fd));
}

const LocalBusServer = struct {
    listener: i32,
    failed: bool = false,
    buffer: [4096]u8 = undefined,

    fn sendAll(fd: i32, bytes: []const u8) bool {
        var sent: usize = 0;
        while (sent < bytes.len) {
            const rc = linux.sendto(fd, bytes[sent..].ptr, bytes.len - sent, linux.MSG.NOSIGNAL, null, 0);
            const err = linux.errno(rc);
            if (err == .INTR) continue;
            if (err != .SUCCESS or rc == 0) return false;
            sent += rc;
        }
        return true;
    }

    fn recvExact(fd: i32, out: []u8) bool {
        var got: usize = 0;
        while (got < out.len) {
            const rc = linux.recvfrom(fd, out[got..].ptr, out.len - got, 0, null, null);
            const err = linux.errno(rc);
            if (err == .INTR) continue;
            if (err != .SUCCESS or rc == 0) return false;
            got += rc;
        }
        return true;
    }

    fn readLine(fd: i32, out: []u8) ?[]const u8 {
        var len: usize = 0;
        while (len < out.len) {
            var byte: [1]u8 = undefined;
            if (!recvExact(fd, &byte)) return null;
            if (byte[0] == '\n') {
                if (len > 0 and out[len - 1] == '\r') len -= 1;
                return out[0..len];
            }
            out[len] = byte[0];
            len += 1;
        }
        return null;
    }

    fn readFrame(self: *LocalBusServer, fd: i32) ?[]const u8 {
        if (!recvExact(fd, self.buffer[0..16])) return null;
        const total = descriptorLength(self.buffer[0..16]) catch return null;
        if (total > self.buffer.len or total < 16) return null;
        if (!recvExact(fd, self.buffer[16..total])) return null;
        return self.buffer[0..total];
    }

    fn writeReply(fd: i32, serial: u32, reply_serial: u32, signature: []const u8, body: []const u8) bool {
        const frame = codec.buildMethodReturn(std.heap.smp_allocator, serial, reply_serial, null, signature, body) catch return false;
        defer std.heap.smp_allocator.free(frame);
        return sendAll(fd, frame);
    }

    fn run(self: *LocalBusServer) void {
        defer {
            if (self.listener >= 0) _ = linux.close(self.listener);
        }
        self.serve(true);
        if (!self.failed) self.serve(false);
    }

    fn serve(self: *LocalBusServer, reset_after_hello: bool) void {
        var fds = [_]linux.pollfd{.{ .fd = self.listener, .events = linux.POLL.IN, .revents = 0 }};
        const poll_rc = linux.poll(&fds, 1, 2000);
        if (linux.errno(poll_rc) != .SUCCESS or poll_rc == 0) {
            self.failed = true;
            return;
        }
        const accept_rc = linux.accept4(self.listener, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(accept_rc) != .SUCCESS) {
            self.failed = true;
            return;
        }
        const client: i32 = @intCast(accept_rc);
        defer _ = linux.close(client);

        var line_buf: [256]u8 = undefined;
        const auth_line = readLine(client, &line_buf) orelse {
            self.failed = true;
            return;
        };
        if (!std.mem.startsWith(u8, auth_line, "\x00AUTH EXTERNAL ")) {
            self.failed = true;
            return;
        }
        if (!sendAll(client, "OK 0123456789abcdef0123456789abcdef\r\n")) {
            self.failed = true;
            return;
        }
        const begin_line = readLine(client, &line_buf) orelse {
            self.failed = true;
            return;
        };
        if (!std.mem.eql(u8, begin_line, "BEGIN")) {
            self.failed = true;
            return;
        }

        var handled: usize = 0;
        while (handled < 2) : (handled += 1) {
            const frame = self.readFrame(client) orelse {
                self.failed = true;
                return;
            };
            const message = codec.parseMessage(frame, codec.max_message_bytes_default) catch {
                self.failed = true;
                return;
            };
            const member = message.header.member orelse {
                self.failed = true;
                return;
            };
            if (std.mem.eql(u8, member, "Hello")) {
                var body = codec.BufWriter.init(std.heap.smp_allocator, 256);
                defer body.deinit();
                body.writeString(":1.7") catch {
                    self.failed = true;
                    return;
                };
                if (!writeReply(client, 100, message.serial, "s", body.items())) {
                    self.failed = true;
                    return;
                }
                if (reset_after_hello) {
                    // A reset must close the first session, not send it another Hello.
                    var byte: [1]u8 = undefined;
                    if (linux.recvfrom(client, &byte, byte.len, 0, null, null) != 0) self.failed = true;
                    return;
                }
            } else if (std.mem.eql(u8, member, "AddMatch")) {
                // Interleave a signal before the method reply.
                const signal = codec.buildSignal(std.heap.smp_allocator, 101, "/org/bluez/hci0", "org.bluez.Test", "Ping", "", &.{}) catch {
                    self.failed = true;
                    return;
                };
                defer std.heap.smp_allocator.free(signal);
                if (!sendAll(client, signal)) {
                    self.failed = true;
                    return;
                }
                if (!writeReply(client, 102, message.serial, "", &.{})) {
                    self.failed = true;
                    return;
                }
            } else {
                self.failed = true;
                return;
            }
        }
    }
};

test "system bus worker authenticates, calls methods and queues interleaved signals" {
    const allocator = std.testing.allocator;
    var path_buf: [128]u8 = undefined;
    const path_slice = std.fmt.bufPrint(path_buf[0..127], "/tmp/home-ble-dbus-test-{d}.sock", .{linux.getpid()}) catch return error.TestUnexpectedResult;
    path_buf[path_slice.len] = 0;
    const path_z: [:0]const u8 = path_buf[0..path_slice.len :0];
    const socket_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(socket_rc));
    const listener: i32 = @intCast(socket_rc);
    errdefer _ = linux.close(listener);
    _ = linux.unlink(path_z.ptr);
    defer _ = linux.unlink(path_z.ptr);
    var addr = std.mem.zeroes(linux.sockaddr.un);
    addr.family = linux.AF.UNIX;
    @memcpy(addr.path[0..path_z.len], path_z[0..path_z.len]);
    addr.path[path_z.len] = 0;
    const addr_len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path_z.len + 1);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(listener, @ptrCast(&addr), addr_len)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.listen(listener, 4)));

    var server = LocalBusServer{ .listener = listener };
    const server_thread = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, LocalBusServer.run, .{&server});
    defer server_thread.join();

    const system = try SystemBus.init(allocator, path_z[0..path_z.len]);
    defer system.deinit();
    const handle = system.bus();
    try handle.connect(1000);

    const hello_call = try codec.buildMethodCall(allocator, 1, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", &.{});
    defer allocator.free(hello_call);
    var reply_buf: [4096]u8 = undefined;
    var reply_len: usize = 0;
    try handle.call(hello_call, &reply_buf, &reply_len, 1000);
    const hello_reply = try codec.parseMessage(reply_buf[0..reply_len], codec.max_message_bytes_default);
    try std.testing.expectEqualStrings(":1.7", try codec.parseMethodReturnString(hello_reply.body, 64));

    handle.reset();
    try handle.connect(1000);
    reply_len = 0;
    try handle.call(hello_call, &reply_buf, &reply_len, 1000);
    const fresh_hello = try codec.parseMessage(reply_buf[0..reply_len], codec.max_message_bytes_default);
    try std.testing.expectEqualStrings(":1.7", try codec.parseMethodReturnString(fresh_hello.body, 64));

    var match_body = codec.BufWriter.init(allocator, 128);
    defer match_body.deinit();
    try match_body.writeString("type='signal'");
    const add_match_call = try codec.buildMethodCall(allocator, 2, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", match_body.items());
    defer allocator.free(add_match_call);
    reply_len = 0;
    try handle.call(add_match_call, &reply_buf, &reply_len, 1000);
    const add_reply = try codec.parseMessage(reply_buf[0..reply_len], codec.max_message_bytes_default);
    try std.testing.expectEqual(codec.MessageType.method_return, add_reply.msg_type);

    var event_buf: [4096]u8 = undefined;
    var event_len: usize = 0;
    const kind = try handle.pollEvent(&event_buf, &event_len);
    try std.testing.expectEqual(BusEventKind.frame, kind);
    const signal = try codec.parseMessage(event_buf[0..event_len], codec.max_message_bytes_default);
    try std.testing.expectEqual(codec.MessageType.signal, signal.msg_type);
    try std.testing.expectEqualStrings("Ping", signal.header.member.?);
    try std.testing.expectEqualStrings("/org/bluez/hci0", signal.header.path.?);

    handle.close();
    try std.testing.expect(!server.failed);
}

test "EXTERNAL auth command encodes uid as hex" {
    var buf: [80]u8 = undefined;
    try std.testing.expectEqualStrings("\x00AUTH EXTERNAL 31303030\r\n", authCommand(1000, &buf));
}

test "EXTERNAL auth accepts OK and rejects REJECTED" {
    const Script = struct {
        allocator: std.mem.Allocator,
        script: []const u8,
        pos: usize = 0,
        written: [2]std.ArrayListUnmanaged(u8) = .{ .empty, .empty },
        write_count: usize = 0,

        fn write(ptr: *anyopaque, bytes: []const u8, deadline: u64) h.DriverError!void {
            _ = deadline;
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (self.write_count >= self.written.len) return error.InvalidResponse;
            self.written[self.write_count].appendSlice(self.allocator, bytes) catch return error.OutOfMemory;
            self.write_count += 1;
        }

        fn read(ptr: *anyopaque, buf: []u8, deadline: u64) h.DriverError!usize {
            _ = deadline;
            const self: *@This() = @ptrCast(@alignCast(ptr));
            if (self.pos >= self.script.len) return error.Offline;
            if (buf.len < 1) return error.InvalidResponse;
            buf[0] = self.script[self.pos];
            self.pos += 1;
            return 1;
        }

        fn deinit(self: *@This()) void {
            for (&self.written) |*list| list.deinit(self.allocator);
        }
    };

    var ok_script = Script{ .allocator = std.testing.allocator, .script = "OK 0123456789abcdef0123456789abcdef\r\n" };
    defer ok_script.deinit();
    const ok_io = ByteIo{ .ptr = &ok_script, .read_fn = Script.read, .write_fn = Script.write };
    try authenticate(ok_io, 1000, 1000);
    try std.testing.expectEqual(@as(usize, 2), ok_script.write_count);
    try std.testing.expectEqualStrings("\x00AUTH EXTERNAL 31303030\r\n", ok_script.written[0].items);
    try std.testing.expectEqualStrings("BEGIN\r\n", ok_script.written[1].items);

    var rejected_script = Script{ .allocator = std.testing.allocator, .script = "REJECTED EXTERNAL\r\n" };
    defer rejected_script.deinit();
    const rejected_io = ByteIo{ .ptr = &rejected_script, .read_fn = Script.read, .write_fn = Script.write };
    try std.testing.expectError(error.Unauthorized, authenticate(rejected_io, 1000, 1000));

    var bad_script = Script{ .allocator = std.testing.allocator, .script = "OK short\r\n" };
    defer bad_script.deinit();
    const bad_io = ByteIo{ .ptr = &bad_script, .read_fn = Script.read, .write_fn = Script.write };
    try std.testing.expectError(error.Unauthorized, authenticate(bad_io, 1000, 1000));
}
