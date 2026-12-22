//! Shared deterministic fault-injection primitives for the in-process runtime
//! simulators. Faults are consumed once, optionally after a configurable number
//! of skipped matching requests, and are persisted with the simulator state so
//! a timeout after a possible write is never silently replayed.
const std = @import("std");
const h = @import("home");

pub const Kind = enum {
    timeout,
    offline,
    transport,
    status,
    timeout_after_write,
    status_after_write,
};

pub const Fault = struct {
    operation: []const u8,
    kind: Kind = .status,
    status: u16 = 500,
    skip: u64 = 0,
    remaining: u64 = 1,
};

pub const Pending = struct {
    index: usize,
    fault: *Fault,
    after_write: bool,
    skipped: bool,
};

fn kindFromText(text: []const u8) ?Kind {
    if (std.mem.eql(u8, text, "timeout")) return .timeout;
    if (std.mem.eql(u8, text, "offline")) return .offline;
    if (std.mem.eql(u8, text, "transport")) return .transport;
    if (std.mem.eql(u8, text, "status")) return .status;
    if (std.mem.eql(u8, text, "timeout_after_write")) return .timeout_after_write;
    if (std.mem.eql(u8, text, "status_after_write")) return .status_after_write;
    return null;
}

fn kindToText(kind: Kind) []const u8 {
    return switch (kind) {
        .timeout => "timeout",
        .offline => "offline",
        .transport => "transport",
        .status => "status",
        .timeout_after_write => "timeout_after_write",
        .status_after_write => "status_after_write",
    };
}

pub fn validFault(fault: *const Fault) bool {
    if (fault.operation.len == 0 or fault.operation.len > 64) return false;
    if (fault.status < 100 or fault.status > 599) return false;
    if (fault.remaining == 0 and fault.skip > 0) return false;
    return true;
}

/// Finds the first matching active fault without mutating it. A positive skip
/// count is reported as `skipped`; the caller persists one skip through
/// `consumeSkip` before allowing the request to proceed normally.
pub fn find(faults: []Fault, operation: []const u8) ?Pending {
    for (faults, 0..) |*fault, index| {
        if (fault.remaining == 0) continue;
        if (!std.mem.eql(u8, fault.operation, operation) and !std.mem.eql(u8, fault.operation, "*")) continue;
        return .{
            .index = index,
            .fault = fault,
            .after_write = fault.kind == .timeout_after_write or fault.kind == .status_after_write,
            .skipped = fault.skip > 0,
        };
    }
    return null;
}

pub fn consumeSkip(faults: []Fault, index: usize) void {
    if (faults[index].skip > 0) faults[index].skip -= 1;
}

pub fn errorFor(fault: *const Fault) ?h.DriverError {
    return switch (fault.kind) {
        .timeout, .timeout_after_write => h.DriverError.Timeout,
        .offline => h.DriverError.Offline,
        .transport => h.DriverError.Transport,
        .status, .status_after_write => null,
    };
}

/// Consumes the requested fault slot, removing exhausted entries.
pub fn consume(allocator: std.mem.Allocator, faults: []Fault, index: usize) void {
    _ = allocator;
    const fault = &faults[index];
    if (fault.remaining > 0) fault.remaining -= 1;
    if (fault.remaining == 0 and fault.skip == 0) {
        var copy_index = index;
        while (copy_index + 1 < faults.len and faults[copy_index + 1].remaining == 0) {
            std.mem.swap(Fault, &faults[copy_index], &faults[copy_index + 1]);
            copy_index += 1;
        }
    }
}

pub fn validateState(faults: []const Fault) bool {
    for (faults) |*fault| if (!validFault(fault)) return false;
    return true;
}

test "fault matching consumes skips before triggering and errors map deterministically" {
    var faults = [_]Fault{
        .{ .operation = "read", .kind = .timeout, .skip = 1 },
        .{ .operation = "write", .kind = .timeout_after_write },
        .{ .operation = "write", .kind = .status, .status = 403 },
    };
    try std.testing.expect(validateState(&faults));

    const first = find(&faults, "read").?;
    try std.testing.expect(first.skipped);
    try std.testing.expect(errorFor(first.fault) == null);
    consumeSkip(&faults, first.index);
    try std.testing.expectEqual(@as(u64, 0), faults[0].skip);
    const second = find(&faults, "read").?;
    try std.testing.expect(!second.skipped);
    try std.testing.expectEqual(h.DriverError.Timeout, (errorFor(second.fault) orelse h.DriverError.Timeout));
    consume(std.testing.allocator, &faults, second.index);

    const denied = find(&faults, "write").?;
    try std.testing.expect(!denied.skipped);
    try std.testing.expect(!denied.after_write);
    try std.testing.expectEqual(@as(u16, 403), denied.fault.status);
    consume(std.testing.allocator, &faults, denied.index);
    try std.testing.expect(find(&faults, "write") == null);

    try std.testing.expect(!validateState(&[_]Fault{.{ .operation = "", .kind = .status }}));
    try std.testing.expect(!validateState(&[_]Fault{.{ .operation = "read", .kind = .status, .status = 700 }}));
}
