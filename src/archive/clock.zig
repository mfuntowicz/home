const std = @import("std");

/// Injectable clock and sleeper used by archive sealing and publication retry.
/// Production supplies real implementations; tests use a deterministic fake.
pub const Clock = struct {
    ptr: ?*anyopaque = null,
    now_fn: ?*const fn (*anyopaque) u64 = null,
    sleep_fn: ?*const fn (*anyopaque, u64) void = null,

    pub fn nowMs(self: Clock) u64 {
        if (self.now_fn) |f| {
            if (self.ptr) |ptr| return f(ptr);
        }
        return 0;
    }

    pub fn sleepMs(self: Clock, delay_ms: u64) void {
        if (self.sleep_fn) |f| {
            if (self.ptr) |ptr| f(ptr, delay_ms);
        }
    }
};

pub const max_recorded_sleeps = 32;

/// Fake clock that records every sleep and optionally advances time on sleep.
pub const ManualClock = struct {
    now_ms: u64 = 0,
    advance_on_sleep: bool = true,
    sleeps: [max_recorded_sleeps]u64 = @splat(0),
    sleep_count: usize = 0,
    total_sleep_ms: u64 = 0,

    pub fn now(self: *const ManualClock) u64 {
        return self.now_ms;
    }

    pub fn advance(self: *ManualClock, delta_ms: u64) void {
        self.now_ms += delta_ms;
    }

    pub fn sleep(self: *ManualClock, delay_ms: u64) void {
        self.total_sleep_ms += delay_ms;
        if (self.sleep_count < max_recorded_sleeps) {
            self.sleeps[self.sleep_count] = delay_ms;
        }
        self.sleep_count += 1;
        if (self.advance_on_sleep) self.now_ms += delay_ms;
    }

    pub fn iface(self: *ManualClock) Clock {
        return .{
            .ptr = self,
            .now_fn = struct {
                fn now(ptr: *anyopaque) u64 {
                    return @as(*ManualClock, @ptrCast(@alignCast(ptr))).now();
                }
            }.now,
            .sleep_fn = struct {
                fn sleep(ptr: *anyopaque, delay_ms: u64) void {
                    @as(*ManualClock, @ptrCast(@alignCast(ptr))).sleep(delay_ms);
                }
            }.sleep,
        };
    }
};
