//! Submission-free io_uring waits shared by ring consumers and timer users.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

pub const RingWait = enum { ready, timeout, interrupted, failed };

pub fn timedEnter(fd: linux.fd_t, timeout: linux.kernel_timespec) RingWait {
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
