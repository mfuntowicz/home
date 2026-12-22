const std = @import("std");
const h = @import("home");

test "quality covers every required state" {
    const names = @typeInfo(h.Quality).@"enum".field_names;
    const expected = [_][]const u8{
        "unknown", "restored", "confirmed", "estimated", "assumed", "stale", "unavailable",
    };
    try std.testing.expectEqual(expected.len, names.len);
    for (names, expected) |actual, wanted| try std.testing.expectEqualStrings(wanted, actual);
}

test "public ids are durable values distinct from dense handles" {
    var id_a = h.PublicId.nil();
    id_a.bytes[0] = 1;
    var id_b = h.PublicId.nil();
    id_b.bytes[0] = 2;
    const nil = h.PublicId.nil();
    try std.testing.expect(!id_a.isNil());
    try std.testing.expect(nil.isNil());
    try std.testing.expect(id_a.eql(id_a));
    try std.testing.expect(!id_a.eql(id_b));
    try std.testing.expect(!id_a.eql(nil));

    // Handles are dense indices with an independent reuse generation.
    const handle = h.Handle{ .index = 0 };
    try std.testing.expect(handle.eql(.{ .index = 0, .generation = 0 }));
    try std.testing.expect(!handle.eql(.{ .index = 0, .generation = 1 }));
    try std.testing.expect(!handle.eql(.{ .index = 1, .generation = 0 }));
    try std.testing.expectEqual(@as(u32, 0), handle.index);
}

test "capability state keeps reported desired pending and missing distinct" {
    var state = h.CapabilityState{};
    try std.testing.expect(state.reported == null);
    try std.testing.expect(state.desired == null);
    try std.testing.expect(state.pending_command_id == null);
    try std.testing.expectEqual(h.Quality.unknown, state.quality);
    try std.testing.expectEqual(h.Source.unknown, state.source);
    try std.testing.expectEqual(@as(u64, 0), state.observed_utc_ms);
    try std.testing.expectEqual(@as(u64, 0), state.receipt_mono_ms);
    try std.testing.expectEqual(@as(u64, 0), state.revision);

    state.reported = .{ .boolean = false };
    state.desired = .{ .boolean = true };
    var command_id: [16]u8 = std.mem.zeroes([16]u8);
    command_id[0] = 7;
    state.pending_command_id = command_id;
    state.quality = .confirmed;
    state.source = .driver;
    state.observed_utc_ms = 1_700_000_111_000;
    state.receipt_mono_ms = 42;
    state.revision = 3;

    try std.testing.expect(state.reported != null);
    try std.testing.expect(state.desired != null);
    try std.testing.expectEqual(true, state.desired.?.boolean);
    try std.testing.expectEqual(false, state.reported.?.boolean);
    try std.testing.expect(state.pending_command_id != null);

    // A later reported value leaves desired untouched.
    state.reported = .{ .boolean = true };
    state.revision += 1;
    try std.testing.expectEqual(true, state.reported.?.boolean);
    try std.testing.expectEqual(true, state.desired.?.boolean);
    try std.testing.expectEqual(@as(u64, 4), state.revision);

    // Missing (null) differs from false, zero and explicit off.
    state.reported = null;
    try std.testing.expect(state.reported == null);
    state.reported = .{ .integer = 0 };
    try std.testing.expectEqual(@as(i64, 0), state.reported.?.integer);
    state.reported = .{ .symbol = "off" };
    try std.testing.expectEqualStrings("off", state.reported.?.symbol);

    // Device reachability is a separate axis from per-value quality.
    const reachable = h.Reachability.reachable;
    try std.testing.expectEqual(h.Reachability.reachable, reachable);
    try std.testing.expectEqual(h.Quality.confirmed, state.quality);
}

test "clock and discovery deadlines use monotonic milliseconds" {
    const clock = h.Clock{ .mono_ms = 1000, .utc_ms = 1_700_000_000_000 };
    try std.testing.expectEqual(@as(u32, 500), clock.remainingMs(1500));
    try std.testing.expectEqual(@as(u32, 0), clock.remainingMs(1000));
    try std.testing.expectEqual(@as(u32, 0), clock.remainingMs(900));
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), clock.remainingMs(std.math.maxInt(u64)));

    const interfaces = [_]h.Interface{};
    var cancellation = h.Cancellation{};
    var discovery = h.DiscoveryContext{
        .allocator = std.testing.allocator,
        .clock = .{ .mono_ms = 2000, .utc_ms = 0 },
        .cancellation = &cancellation,
        .deadline_mono_ms = 2250,
        .interfaces = &interfaces,
        .limits = .{},
        .transport = .{},
        .sink = .{},
    };
    try std.testing.expectEqual(@as(u32, 250), discovery.remainingMs());
    discovery.deadline_mono_ms = 2000;
    try std.testing.expectEqual(@as(u32, 0), discovery.remainingMs());

    try cancellation.check();
    cancellation.cancel();
    try std.testing.expectError(error.Cancelled, cancellation.check());
    try std.testing.expectError(error.Cancelled, discovery.cancellation.check());
    cancellation.reset();
    try cancellation.check();
}

test "scratch arena is bounded and reusable per call" {
    var buffer: [32]u8 = undefined;
    var scratch = h.Scratch.init(&buffer);
    const allocator = scratch.allocator();
    const first = try allocator.alloc(u8, 32);
    try std.testing.expectEqual(@as(usize, 32), first.len);
    try std.testing.expectError(error.OutOfMemory, allocator.alloc(u8, 1));
    scratch.reset();
    const reused = try allocator.alloc(u8, 32);
    try std.testing.expectEqual(@as(usize, 32), reused.len);
}
