//! Injectable monotonic clock. Production uses the monotonic clock; tests and
//! the deterministic fake-clock harness advance time explicitly.

const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");

pub const NowFn = *const fn (*anyopaque) u64;
pub const SleepFn = *const fn (*anyopaque, u64) void;

pub const ClockPort = struct {
    ctx: ?*anyopaque = null,
    now_fn: ?NowFn = null,
    sleep_fn: ?SleepFn = null,

    pub fn system() ClockPort {
        return .{ .ctx = null, .now_fn = systemNow, .sleep_fn = systemSleepCtx };
    }

    pub fn nowNs(self: ClockPort) u64 {
        if (self.now_fn) |now_fn| {
            if (self.ctx) |ctx| return now_fn(ctx);
        }
        return systemNow(null);
    }

    pub fn sleepMs(self: ClockPort, duration_ms: u64) void {
        if (self.sleep_fn) |sleep_fn| {
            if (self.ctx) |ctx| {
                sleep_fn(ctx, duration_ms);
                return;
            }
        }
        systemSleepCtx(null, duration_ms);
    }

    fn systemNow(ctx: ?*anyopaque) u64 {
        _ = ctx;
        if (builtin.os.tag == .linux) {
            var ts: std.os.linux.timespec = std.mem.zeroes(std.os.linux.timespec);
            _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
            const sec: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
            const nsec: u64 = if (ts.nsec < 0) 0 else @intCast(ts.nsec);
            const sec_ns = std.math.mul(u64, sec, std.time.ns_per_s) catch return std.math.maxInt(u64);
            return std.math.add(u64, sec_ns, @min(nsec, std.time.ns_per_s - 1)) catch std.math.maxInt(u64);
        }
        return 0;
    }

    fn systemSleepCtx(ctx: ?*anyopaque, duration_ms: u64) void {
        _ = ctx;
        if (builtin.os.tag == .linux) {
            const sec = duration_ms / 1_000;
            const nsec = (duration_ms % 1_000) * std.time.ns_per_ms;
            const ts = std.os.linux.timespec{ .sec = @intCast(sec), .nsec = @intCast(nsec) };
            _ = std.os.linux.nanosleep(&ts, null);
        }
    }
};

/// Deterministic monotonic clock for tests and offline measurement harnesses.
/// `sleepMs` advances the clock; worker restarts use scheduled deadlines and
/// never block a control path.
pub const FakeClock = struct {
    now_ns: u64 = 1_000_000_000,
    sleep_calls: u64 = 0,
    slept_ns: u64 = 0,

    pub fn advanceMs(self: *FakeClock, duration_ms: u64) void {
        self.now_ns += std.math.mul(u64, duration_ms, std.time.ns_per_ms) catch std.math.maxInt(u64);
    }

    pub fn advanceNs(self: *FakeClock, duration_ns: u64) void {
        self.now_ns = std.math.add(u64, self.now_ns, duration_ns) catch std.math.maxInt(u64);
    }

    pub fn now(ctx: ?*anyopaque) u64 {
        const self: *FakeClock = @ptrCast(@alignCast(ctx.?));
        return self.now_ns;
    }

    pub fn sleep(ctx: ?*anyopaque, duration_ms: u64) void {
        const self: *FakeClock = @ptrCast(@alignCast(ctx.?));
        const nanos = std.math.mul(u64, duration_ms, std.time.ns_per_ms) catch std.math.maxInt(u64);
        self.sleep_calls += 1;
        self.slept_ns = std.math.add(u64, self.slept_ns, nanos) catch self.slept_ns;
        self.now_ns = std.math.add(u64, self.now_ns, nanos) catch std.math.maxInt(u64);
    }

    pub fn port(self: *FakeClock) ClockPort {
        return .{ .ctx = self, .now_fn = FakeClock.now, .sleep_fn = FakeClock.sleep };
    }
};

test "fake clock is deterministic and sleep advances time without wall delay" {
    const testing = std.testing;
    var clock = FakeClock{};
    const port = clock.port();
    const start = port.nowNs();
    port.sleepMs(25);
    try testing.expectEqual(@as(u64, 1_000_000_000 + 25 * std.time.ns_per_ms), port.nowNs());
    try testing.expectEqual(@as(u64, 1), clock.sleep_calls);
    try testing.expect(start < port.nowNs());
}
