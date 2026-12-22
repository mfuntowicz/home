const std = @import("std");
const h = @import("home");

pub const FaultOp = enum {
    transport_send,
    ble_read,
    ble_subscribe,
    ble_unsubscribe,
    ble_write,
    secret_get,
};

pub const Fault = struct {
    op: FaultOp,
    /// `"*"` matches any key; otherwise the exact operation key.
    key: []const u8,
    err: h.DriverError,
};

/// One-shot fault injection at transport/service boundaries. Each matching
/// fault is consumed when triggered so repeated calls behave deterministically.
pub const FaultInjector = struct {
    faults: [32]Fault = undefined,
    len: usize = 0,

    pub fn add(self: *FaultInjector, op: FaultOp, key: []const u8, err: h.DriverError) void {
        std.debug.assert(self.len < self.faults.len);
        self.faults[self.len] = .{ .op = op, .key = key, .err = err };
        self.len += 1;
    }

    pub fn check(self: *FaultInjector, op: FaultOp, key: []const u8) h.DriverError!void {
        for (self.faults[0..self.len], 0..) |*fault, index| {
            if (fault.op == op and (std.mem.eql(u8, fault.key, "*") or std.mem.eql(u8, fault.key, key))) {
                const err = fault.err;
                var shift = index;
                while (shift + 1 < self.len) : (shift += 1) self.faults[shift] = self.faults[shift + 1];
                self.len -= 1;
                return err;
            }
        }
    }

    pub fn count(self: *const FaultInjector) usize {
        return self.len;
    }
};

test "fault injector consumes matching one-shot faults" {
    var injector = FaultInjector{};
    injector.add(.transport_send, "GET state", error.Timeout);
    injector.add(.secret_get, "*", error.Unauthorized);
    injector.add(.secret_get, "*", error.Unauthorized);

    try std.testing.expectError(error.Timeout, injector.check(.transport_send, "GET state"));
    // Consumed: a second identical call no longer faults.
    try injector.check(.transport_send, "GET state");
    // Wildcard matches any secret key.
    try std.testing.expectError(error.Unauthorized, injector.check(.secret_get, "token"));
    try std.testing.expectError(error.Unauthorized, injector.check(.secret_get, "other"));
    try std.testing.expectEqual(@as(usize, 0), injector.count());
}
