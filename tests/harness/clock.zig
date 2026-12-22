const std = @import("std");
const h = @import("home");

/// Deterministic fake clock. Drivers read monotonic and UTC time through
/// `home.Clock`; tests advance it explicitly instead of sleeping.
pub const FakeClock = struct {
    mono_ms: u64 = 1_700_000_000_000,
    utc_ms: u64 = 1_700_000_000_000,

    pub fn init(mono_ms: u64, utc_ms: u64) FakeClock {
        return .{ .mono_ms = mono_ms, .utc_ms = utc_ms };
    }

    pub fn snapshot(self: *const FakeClock) h.Clock {
        return .{ .mono_ms = self.mono_ms, .utc_ms = self.utc_ms };
    }

    pub fn advance(self: *FakeClock, delta_ms: u64) void {
        self.mono_ms += delta_ms;
        self.utc_ms += delta_ms;
    }

    pub fn advanceMono(self: *FakeClock, delta_ms: u64) void {
        self.mono_ms += delta_ms;
    }

    pub fn advanceUtc(self: *FakeClock, delta_ms: u64) void {
        self.utc_ms += delta_ms;
    }

    pub fn setUtc(self: *FakeClock, utc_ms: u64) void {
        self.utc_ms = utc_ms;
    }
};

test "fake clock advances monotonic and UTC independently" {
    var clock = FakeClock.init(100, 200);
    try std.testing.expectEqual(@as(u64, 100), clock.snapshot().mono_ms);
    try std.testing.expectEqual(@as(u64, 200), clock.snapshot().utc_ms);
    clock.advance(50);
    try std.testing.expectEqual(@as(u64, 150), clock.mono_ms);
    try std.testing.expectEqual(@as(u64, 250), clock.utc_ms);
    clock.advanceMono(10);
    clock.advanceUtc(5);
    try std.testing.expectEqual(@as(u64, 160), clock.mono_ms);
    try std.testing.expectEqual(@as(u64, 255), clock.utc_ms);
}
