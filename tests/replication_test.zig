const std = @import("std");
const home = @import("home");
const replication = @import("replication");
const policy = replication.policy;

const testing = std.testing;
const test_challenge_id = "00000000000000000000000000000003";
const test_grant_id = "00000000000000000000000000000001";
const test_freshness_token = "00000000000000000000000000000002";

fn loadFixture(allocator: std.mem.Allocator, rel_path: []const u8) ![]u8 {
    const cwd = std.Io.Dir.cwd();
    const prefixes = [_][]const u8{ "", "../", "../../", "../../../", "../../../../", "../../../../../" };
    for (prefixes) |prefix| {
        const joined = try std.fmt.allocPrint(allocator, "{s}{s}", .{ prefix, rel_path });
        defer allocator.free(joined);
        const result = cwd.readFileAlloc(testing.io, joined, allocator, .limited(1024 * 1024));
        if (result) |data| {
            return data;
        } else |_| {}
    }
    return error.FixtureNotFound;
}

const FixtureCase = struct {
    name: []const u8,
    kind: replication.FrameKind,
    direction: replication.Direction,
};

const valid_fixtures = [_]FixtureCase{
    .{ .name = "hello.json", .kind = .hello, .direction = .board_to_space },
    .{ .name = "snapshot_part.json", .kind = .snapshot_part, .direction = .board_to_space },
    .{ .name = "snapshot_end.json", .kind = .snapshot_end, .direction = .board_to_space },
    .{ .name = "delta.json", .kind = .delta, .direction = .board_to_space },
    .{ .name = "ack.json", .kind = .ack, .direction = .space_to_board },
    .{ .name = "resync.json", .kind = .resync, .direction = .space_to_board },
    .{ .name = "resync-reconnect.json", .kind = .resync, .direction = .space_to_board },
    .{ .name = "authorize.json", .kind = .authorize, .direction = .space_to_board },
    .{ .name = "authorize-grant.json", .kind = .authorize, .direction = .board_to_space },
    .{ .name = "authorize-revoked.json", .kind = .authorize, .direction = .board_to_space },
    .{ .name = "command.json", .kind = .command, .direction = .space_to_board },
    .{ .name = "result.json", .kind = .result, .direction = .board_to_space },
    .{ .name = "heartbeat.json", .kind = .heartbeat, .direction = .board_to_space },
};

const invalid_fixtures = [_][]const u8{
    "authorize-unknown-phase.json",
    "authorize-missing-scope.json",
    "authorize-empty-scope.json",
    "authorize-duplicate-scope.json",
    "authorize-bad-challenge-id-hex.json",
    "authorize-bad-grant-id-hex.json",
    "authorize-bad-freshness-token-hex.json",
    "command-bad-grant-id.json",
    "command-bad-freshness-token.json",
    "authorize-bad-grant-id.json",
    "authorize-bad-grant-expiry.json",
    "authorize-bad-freshness-token.json",
    "authorize-bad-freshness-expiry.json",
    "authorize-bad-revoke-reason.json",
    "resync-missing-epoch.json",
    "resync-missing-revision.json",
    "resync-null-epoch.json",
    "resync-null-revision.json",
    "bad-envelope-kind.json",
    "duplicate-json-keys.json",
    "empty-request-id.json",
    "i64-overflow.json",
    "missing-required-field.json",
    "revision-as-number.json",
    "temperature-not-in-tenths.json",
    "unknown-frame-field.json",
    "v-not-1.json",
    "wrong-type.json",
};

test "valid replication fixtures decode and enforce frame directions" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    for (valid_fixtures) |case| {
        const path = try std.fmt.allocPrint(arena, "protocol/v1/replication/valid/{s}", .{case.name});
        const bytes = try loadFixture(arena, path);
        const frame = replication.decodeFrame(arena, bytes) catch |err| {
            std.debug.print("fixture {s} failed: {t}\n", .{ case.name, err });
            return err;
        };
        try testing.expectEqual(case.kind, frame.kind());
        try replication.validateDirection(frame, case.direction);
        // Outbound fixtures should be rejected as inbound and vice versa except heartbeat.
        if (case.kind != .heartbeat) {
            const opposite: replication.Direction = if (case.direction == .board_to_space)
                .space_to_board
            else
                .board_to_space;
            try testing.expectError(error.UnsupportedDirection, replication.validateDirection(frame, opposite));
        }
    }
}

test "invalid replication fixtures are rejected" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    for (invalid_fixtures) |name| {
        const path = try std.fmt.allocPrint(arena, "protocol/v1/replication/invalid/{s}", .{name});
        const bytes = try loadFixture(arena, path);
        const result = replication.decodeFrame(arena, bytes);
        if (result) |_| {
            std.debug.print("invalid fixture accepted: {s}\n", .{name});
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

fn expectDecodeError(allocator: std.mem.Allocator, bytes: []const u8) !void {
    const result = replication.decodeFrame(allocator, bytes);
    if (result) |_| return error.TestUnexpectedResult else |_| {}
}

fn commandWithPadding(allocator: std.mem.Allocator, id_len: usize) ![]u8 {
    const prefix = "{\"v\":1,\"kind\":\"command\",\"request_id\":\"repl-1\",\"body\":{\"grant_id\":\"" ++ test_grant_id ++ "\",\"freshness_token\":\"" ++ test_freshness_token ++ "\",\"command_id\":\"";
    const suffix = "\",\"target\":\"t\",\"value\":1,\"expected_epoch\":\"boot-6dd9\",\"expected_revision\":\"0\"}}";
    const id = try allocator.alloc(u8, id_len);
    defer allocator.free(id);
    @memset(id, 'a');
    return std.mem.concat(allocator, u8, &.{ prefix, id, suffix });
}

fn snapshotWithSymbolLength(allocator: std.mem.Allocator, symbol_len: usize) ![]u8 {
    const prefix = "{\"v\":1,\"kind\":\"snapshot_part\",\"request_id\":\"repl-2\",\"body\":{\"snapshot_id\":\"snap-1\",\"part\":1,\"epoch\":\"boot-6dd9\",\"revision\":\"0\",\"areas\":[],\"devices\":[],\"descriptors\":[],\"observations\":[{\"target\":\"t\",\"device_id\":\"d\",\"value\":\"";
    const suffix = "\",\"quality\":\"confirmed\",\"observed_utc_ms\":0,\"revision\":\"0\"}]}}";
    const symbol = try allocator.alloc(u8, symbol_len);
    defer allocator.free(symbol);
    @memset(symbol, 'x');
    return std.mem.concat(allocator, u8, &.{ prefix, symbol, suffix });
}

test "replication command frames enforce the 8 KiB cap independently of the 256 KiB frame cap" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const probe = try commandWithPadding(arena, 1);
    defer arena.free(probe);
    const overhead = probe.len - 1;
    const exact = try commandWithPadding(arena, replication.max_command_frame_bytes - overhead);
    defer arena.free(exact);
    try testing.expectEqual(replication.max_command_frame_bytes, exact.len);
    _ = try replication.decodeFrame(arena, exact);

    const oversized = try commandWithPadding(arena, replication.max_command_frame_bytes - overhead + 1);
    defer arena.free(oversized);
    try testing.expectError(error.OversizedCommand, replication.decodeFrame(arena, oversized));

    // A valid non-command snapshot frame may exceed 8 KiB; only commands are capped at 8 KiB.
    const wide_snapshot = try snapshotWithSymbolLength(arena, 16 * 1024);
    defer arena.free(wide_snapshot);
    try testing.expect(wide_snapshot.len > replication.max_command_frame_bytes);
    _ = try replication.decodeFrame(arena, wide_snapshot);
}

test "replication general and snapshot frames enforce the 256 KiB cap" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const probe = try snapshotWithSymbolLength(arena, 1);
    defer arena.free(probe);
    const overhead = probe.len - 1;
    const exact = try snapshotWithSymbolLength(arena, replication.max_frame_bytes - overhead);
    defer arena.free(exact);
    try testing.expectEqual(replication.max_frame_bytes, exact.len);
    _ = try replication.decodeFrame(arena, exact);

    const oversized = try snapshotWithSymbolLength(arena, replication.max_frame_bytes - overhead + 1);
    defer arena.free(oversized);
    try testing.expectError(error.TooLarge, replication.decodeFrame(arena, oversized));
}

test "replication codec rejects escaped duplicate keys, unknown fields, bad values and trailing data" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"ack\",\"request_id\":\"r\",\"body\":{\"epoch\":\"boot-1\",\"revision\":\"1\",\"\\u0065poch\":\"boot-2\"}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"ack\",\"request_id\":\"r\",\"body\":{\"epoch\":\"boot-1\",\"revision\":\"1\",\"raw\":\"unexpected\"}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"ack\",\"request_id\":\"r\",\"body\":{\"epoch\":\"boot-1\",\"revision\":\"1\"},\"extra\":1}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"unknown\",\"request_id\":\"r\",\"body\":{}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"ack\",\"request_id\":\"r\",\"body\":{\"epoch\":\"boot-1\",\"revision\":\"01\"}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"ack\",\"request_id\":\"r\",\"body\":{\"epoch\":\"boot-1\",\"revision\":\"9223372036854775808\"}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"heartbeat\",\"request_id\":\"r\",\"body\":{\"sent_utc_ms\":-1,\"epoch\":\"boot-1\",\"revision\":\"1\"}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"heartbeat\",\"request_id\":\"r\",\"body\":{\"sent_utc_ms\":1,\"epoch\":\"boot-1\",\"revision\":\"1\"}} trailing");
    try expectDecodeError(arena, &[_]u8{ 0x7b, 0x22, 0x76, 0x22, 0x3a, 0x31, 0xff, 0x7d });

    // Nested depth is bounded before schema traversal.
    var deep = try std.ArrayList(u8).initCapacity(arena, 256);
    defer deep.deinit(arena);
    try deep.appendSlice(arena, "{\"v\":1,\"kind\":\"hello\",\"request_id\":\"r\",\"body\":");
    var i: usize = 0;
    while (i < 40) : (i += 1) try deep.append(arena, '{');
    try deep.appendSlice(arena, "\"a\":1");
    i = 0;
    while (i < 40) : (i += 1) try deep.append(arena, '}');
    try deep.append(arena, '}');
    const deep_result = replication.decodeFrame(arena, deep.items);
    try testing.expect(std.meta.isError(deep_result));

    // Delta changes are non-empty and typed; authorization scopes are unique.
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"delta\",\"request_id\":\"r\",\"body\":{\"epoch\":\"boot-1\",\"revision\":\"1\",\"changes\":[]}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"snapshot_part\",\"request_id\":\"r\",\"body\":{\"snapshot_id\":\"s\",\"part\":1,\"epoch\":\"e\",\"revision\":\"0\",\"areas\":[],\"devices\":[],\"descriptors\":[{\"target\":\"t\",\"kind\":\"power\",\"unit\":\"none\",\"access\":\"read\"}],\"observations\":[]}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"delta\",\"request_id\":\"r\",\"body\":{\"epoch\":\"e\",\"revision\":\"1\",\"changes\":[{\"type\":\"observation\",\"target\":\"t\",\"device_id\":\"\",\"value\":true,\"quality\":\"confirmed\",\"observed_utc_ms\":1,\"revision\":\"1\"}]}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"authorize\",\"request_id\":\"r\",\"body\":{\"phase\":\"grant\",\"grant_id\":\"" ++ test_grant_id ++ "\",\"principal_id\":\"p\",\"policy_version\":\"1\",\"scope\":[],\"expires_utc_ms\":0,\"freshness_token\":\"" ++ test_freshness_token ++ "\",\"freshness_expires_utc_ms\":0}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"authorize\",\"request_id\":\"r\",\"body\":{\"phase\":\"grant\",\"grant_id\":\"" ++ test_grant_id ++ "\",\"principal_id\":\"p\",\"policy_version\":\"1\",\"scope\":[\"t\",\"t\"],\"expires_utc_ms\":0,\"freshness_token\":\"" ++ test_freshness_token ++ "\",\"freshness_expires_utc_ms\":0}}");
    try expectDecodeError(arena, "{\"v\":1,\"kind\":\"result\",\"request_id\":\"r\",\"body\":{\"command_id\":\"c\",\"status\":\"pending\"}}");
}

fn frameWithAuthorize(
    request_id: []const u8,
    phase: enum { assertion, grant, revoked },
) replication.Frame {
    return .{
        .request_id = request_id,
        .body = .{ .authorize = switch (phase) {
            .assertion => .{ .assertion = .{
                .principal_id = "p",
                .credential_id = "c",
                .challenge_id = test_challenge_id,
                .origin = "https://example.invalid",
                .rp_id = "example.invalid",
                .assertion = "assertion",
            } },
            .grant => .{ .grant = .{
                .grant_id = test_grant_id,
                .principal_id = "p",
                .policy_version = "1",
                .scope = &.{"t"},
                .expires_utc_ms = 0,
                .freshness_token = test_freshness_token,
                .freshness_expires_utc_ms = 0,
            } },
            .revoked => .{ .revoked = .{ .grant_id = test_grant_id, .reason = .revoked } },
        } },
    };
}

test "replication authorize phases enforce board and Space directions" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const assertion = frameWithAuthorize("r", .assertion);
    try replication.validateDirection(assertion, .space_to_board);
    try testing.expectError(error.UnsupportedDirection, replication.validateDirection(assertion, .board_to_space));

    const grant = frameWithAuthorize("r", .grant);
    try replication.validateDirection(grant, .board_to_space);
    try testing.expectError(error.UnsupportedDirection, replication.validateDirection(grant, .space_to_board));

    const revoked = frameWithAuthorize("r", .revoked);
    try replication.validateDirection(revoked, .board_to_space);
    try testing.expectError(error.UnsupportedDirection, replication.validateDirection(revoked, .space_to_board));

    // Encode/decode round trips preserve strict envelopes for every kind.
    for (valid_fixtures) |case| {
        const path = try std.fmt.allocPrint(arena, "protocol/v1/replication/valid/{s}", .{case.name});
        const bytes = try loadFixture(arena, path);
        const decoded = try replication.decodeFrame(arena, bytes);
        const encoded = try replication.encodeFrame(arena, decoded);
        if (case.direction == .board_to_space) {
            _ = try replication.decodeOutboundFrame(arena, encoded);
        } else {
            _ = try replication.decodeInboundFrame(arena, encoded);
        }
        try testing.expectEqual(case.kind, (try replication.decodeFrame(arena, encoded)).kind());
    }

    // Encoding a frame with an empty request ID fails closed.

    const empty_id = replication.Frame{
        .request_id = "",
        .body = .{ .heartbeat = .{ .sent_utc_ms = 0, .epoch = "boot-1", .revision = 0 } },
    };
    try testing.expectError(error.InvalidValue, replication.encodeFrame(arena, empty_id));

    const bad_challenge = replication.Frame{
        .request_id = "r",
        .body = .{ .authorize = .{ .assertion = .{
            .principal_id = "p",
            .credential_id = "c",
            .challenge_id = "ch",
            .origin = "https://example.invalid",
            .rp_id = "example.invalid",
            .assertion = "assertion",
        } } },
    };
    try testing.expectError(error.InvalidValue, replication.encodeFrame(arena, bad_challenge));
    const bad_grant = replication.Frame{
        .request_id = "r",
        .body = .{ .authorize = .{ .grant = .{
            .grant_id = "g",
            .principal_id = "p",
            .policy_version = "1",
            .scope = &.{"t"},
            .expires_utc_ms = 0,
            .freshness_token = test_freshness_token,
            .freshness_expires_utc_ms = 0,
        } } },
    };
    try testing.expectError(error.InvalidValue, replication.encodeFrame(arena, bad_grant));
    const bad_command = replication.Frame{
        .request_id = "r",
        .body = .{ .command = .{
            .grant_id = test_grant_id,
            .freshness_token = "f",
            .command_id = "c",
            .target = "t",
            .value = .{ .boolean = true },
            .expected_epoch = "e",
            .expected_revision = 1,
        } },
    };
    try testing.expectError(error.InvalidValue, replication.encodeFrame(arena, bad_command));
}

fn containsMarker(snapshot: replication.ProjectedSnapshot, marker: []const u8) bool {
    for (snapshot.areas) |area| {
        if (std.mem.indexOf(u8, area.id, marker) != null) return true;
        if (std.mem.indexOf(u8, area.name, marker) != null) return true;
        if (area.parent_id) |parent| if (std.mem.indexOf(u8, parent, marker) != null) return true;
    }
    for (snapshot.devices) |device| {
        if (std.mem.indexOf(u8, device.id, marker) != null) return true;
        if (std.mem.indexOf(u8, device.instance_id, marker) != null) return true;
        if (std.mem.indexOf(u8, device.name, marker) != null) return true;
        if (device.area_id) |area| if (std.mem.indexOf(u8, area, marker) != null) return true;
    }
    for (snapshot.descriptors) |descriptor| {
        if (std.mem.indexOf(u8, descriptor.target, marker) != null) return true;
        if (std.mem.indexOf(u8, descriptor.unit, marker) != null) return true;
        if (descriptor.enum_values) |values| {
            for (values) |value| if (std.mem.indexOf(u8, value, marker) != null) return true;
        }
    }
    for (snapshot.observations) |observation| {
        if (std.mem.indexOf(u8, observation.target, marker) != null) return true;
        if (observation.pending_command_id) |pending| if (std.mem.indexOf(u8, pending, marker) != null) return true;
        switch (observation.value) {
            .symbol => |symbol| if (std.mem.indexOf(u8, symbol, marker) != null) return true,
            else => {},
        }
        if (observation.desired) |desired| switch (desired) {
            .symbol => |symbol| if (std.mem.indexOf(u8, symbol, marker) != null) return true,
            else => {},
        };
    }
    return false;
}

fn sampleRawSnapshot(allocator: std.mem.Allocator) !replication.RawSnapshot {
    const areas = try allocator.alloc(replication.Area, 1);
    areas[0] = .{ .id = "living-room", .name = "Living room" };

    const devices = try allocator.alloc(replication.RawDevice, 5);
    devices[0] = .{ .device = .{ .id = "light-1", .instance_id = "hue-1", .name = "Living room lamp", .available = true }, .channel = .lighting };
    devices[1] = .{ .device = .{ .id = "climate-1", .instance_id = "daikin-1", .name = "Heating", .available = true }, .channel = .climate };
    devices[2] = .{ .device = .{ .id = "motion-1", .instance_id = "ble-1", .name = "Motion sensor", .available = true }, .channel = .sensors };
    devices[3] = .{ .device = .{ .id = "occupancy-1", .instance_id = "home-1", .name = "Occupancy", .available = true }, .channel = .occupancy };
    devices[4] = .{
        .device = .{ .id = "secret-1", .instance_id = "admin-1", .name = "Admin bridge", .available = true },
        .channel = .network_identifiers,
        .network_identifier = "network-identifier-marker",
        .credential = "credential-marker",
        .image = "image-marker",
        .audio = "audio-marker",
        .ai_transcript = "ai-transcript-marker",
        .occupancy_schedule = "presence-schedule-marker",
        .raw_inventory = "raw-inventory-marker",
        .sql = "sql-marker",
    };

    const descriptors = try allocator.alloc(replication.RawDescriptor, 4);
    descriptors[0] = .{ .descriptor = .{ .target = "light-1/power", .device_id = "light-1", .kind = .power, .unit = "none", .access = .read_write } };
    descriptors[1] = .{ .descriptor = .{ .target = "climate-1/mode", .device_id = "climate-1", .kind = .climate_mode, .unit = "symbol", .access = .read_write, .enum_values = &.{ "off", "heat" } } };
    descriptors[2] = .{ .descriptor = .{ .target = "motion-1/motion", .device_id = "motion-1", .kind = .motion, .unit = "none", .access = .read } };
    descriptors[3] = .{ .descriptor = .{ .target = "secret-1/admin", .device_id = "secret-1", .kind = .button, .unit = "none", .access = .action }, .channel = .network_identifiers };

    const observations = try allocator.alloc(replication.RawObservation, 4);
    observations[0] = .{ .observation = .{ .target = "light-1/power", .device_id = "light-1", .value = .{ .boolean = true }, .quality = .confirmed, .observed_utc_ms = 100, .revision = 1 }, .channel = .lighting };
    observations[1] = .{ .observation = .{ .target = "climate-1/mode", .device_id = "climate-1", .value = .{ .symbol = "off" }, .quality = .confirmed, .observed_utc_ms = 100, .revision = 1 }, .channel = .climate };
    observations[2] = .{ .observation = .{ .target = "motion-1/motion", .device_id = "motion-1", .value = .{ .boolean = false }, .quality = .confirmed, .observed_utc_ms = 100, .revision = 1 }, .channel = .sensors };
    observations[3] = .{ .observation = .{ .target = "occupancy-1/presence", .device_id = "occupancy-1", .value = .{ .boolean = true }, .quality = .confirmed, .observed_utc_ms = 100, .revision = 1 }, .channel = .occupancy };

    const records = try allocator.alloc(replication.RawRecord, 4);
    records[0] = .{ .channel = .credentials, .key = "secret", .data = "credential-marker" };
    records[1] = .{ .channel = .raw_inventory, .key = "inventory", .data = "raw-inventory-marker" };
    records[2] = .{ .channel = .sql, .key = "query", .data = "sql-marker" };
    records[3] = .{ .channel = .audio, .key = "clip", .data = "audio-marker" };

    return .{
        .areas = areas,
        .devices = devices,
        .descriptors = descriptors,
        .observations = observations,
        .records = records,
    };
}

test "replication projection defaults exclude sensitive channels and hard-denied classes" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const raw = try sampleRawSnapshot(arena);
    const filter = replication.ProjectionFilter{};

    try testing.expect(filter.policy.allows(.lighting));
    try testing.expect(filter.policy.allows(.climate));
    try testing.expect(filter.policy.allows(.sensors));
    try testing.expect(!filter.policy.allows(.occupancy));
    try testing.expect(!filter.policy.allows(.presence_schedules));
    try testing.expect(!filter.policy.allows(.network_identifiers));
    try testing.expect(!filter.policy.allows(.images));
    try testing.expect(!filter.policy.allows(.audio));
    try testing.expect(!filter.policy.allows(.ai_transcripts));
    try testing.expect(!filter.policy.allows(.credentials));
    try testing.expect(!filter.policy.allows(.raw_inventory));
    try testing.expect(!filter.policy.allows(.sql));

    const projected = try filter.projectSnapshot(arena, raw);
    try testing.expectEqual(@as(usize, 3), projected.devices.len);
    try testing.expectEqualStrings("light-1", projected.devices[0].id);
    try testing.expectEqual(@as(usize, 3), projected.descriptors.len);
    try testing.expectEqual(@as(usize, 3), projected.observations.len);
    try testing.expect(!containsMarker(projected, "network-identifier-marker"));
    try testing.expect(!containsMarker(projected, "credential-marker"));
    try testing.expect(!containsMarker(projected, "image-marker"));
    try testing.expect(!containsMarker(projected, "audio-marker"));
    try testing.expect(!containsMarker(projected, "ai-transcript-marker"));
    try testing.expect(!containsMarker(projected, "presence-schedule-marker"));
    try testing.expect(!containsMarker(projected, "raw-inventory-marker"));
    try testing.expect(!containsMarker(projected, "sql-marker"));

    // Occupancy is configurable but starts disabled; enabling changes scope generation.
    var enabled = replication.ProjectionFilter{};
    const generation_before = enabled.policy.generation;
    try enabled.setChannel(.occupancy, true);
    try testing.expect(enabled.policy.allows(.occupancy));
    try testing.expect(enabled.policy.generation > generation_before);
    const occupancy_projected = try enabled.projectSnapshot(arena, raw);
    try testing.expectEqual(@as(usize, 4), occupancy_projected.devices.len);
    try testing.expectEqual(@as(usize, 4), occupancy_projected.observations.len);

    // Hard-denied classes can never be allowed, even through the channel API.
    try testing.expectError(error.ForbiddenChannel, enabled.setChannel(.credentials, true));
    try testing.expectError(error.ForbiddenChannel, enabled.setChannel(.raw_inventory, true));
    try testing.expectError(error.ForbiddenChannel, enabled.setChannel(.sql, true));
    try testing.expect(!enabled.policy.allows(.credentials));

    // Disabling a live-display channel suppresses it without changing hidden classes.
    var restricted = replication.ProjectionFilter{};
    try restricted.setChannel(.lighting, false);
    const restricted_projected = try restricted.projectSnapshot(arena, raw);
    try testing.expectEqual(@as(usize, 2), restricted_projected.devices.len);
    try testing.expectEqual(@as(usize, 2), restricted_projected.observations.len);
}

test "replication delta projection reports visibility without inventing hidden changes" {
    const filter = replication.ProjectionFilter{};
    const hidden = replication.DeltaChange{ .availability = .{ .device_id = "occupancy-1", .available = true } };
    try testing.expect(filter.projectDeltaChange(hidden, .occupancy) == null);

    const visible = replication.DeltaChange{ .observation = .{
        .target = "light-1/power",
        .device_id = "light-1",
        .value = .{ .boolean = true },
        .quality = .confirmed,
        .observed_utc_ms = 100,
        .revision = 1,
    } };
    const projected = filter.projectDeltaChange(visible, .lighting) orelse return error.TestUnexpectedResult;
    try testing.expect(projected == .observation);
    try testing.expectEqualStrings("light-1/power", projected.observation.target);
}

const FakeEntropy = struct {
    state: u64 = 0x1234_5678_9abc_def0,

    fn fill(ctx: ?*anyopaque, buffer: []u8) void {
        const context = ctx orelse return;
        const self: *FakeEntropy = @ptrCast(@alignCast(context));
        for (buffer) |*byte| {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            byte.* = @truncate(self.state);
        }
    }

    fn entry(self: *FakeEntropy) replication.Entropy {
        return .{ .ptr = self, .fill_fn = fill };
    }
};

fn streamBoard(
    allocator: std.mem.Allocator,
    board_policy: *policy.Policy,
    entropy: *FakeEntropy,
    config: replication.Config,
) replication.BoardReplication {
    return replication.BoardReplication.init(allocator, board_policy, config, .{
        .entropy = entropy.entry(),
    });
}

fn popFrame(
    board: *replication.BoardReplication,
    allocator: std.mem.Allocator,
    arena_allocator: std.mem.Allocator,
) !replication.Frame {
    const bytes = board.takeOutbound() orelse return error.NoOutboundFrame;
    const copied = try arena_allocator.dupe(u8, bytes);
    allocator.free(bytes);
    return replication.decodeOutboundFrame(arena_allocator, copied);
}

fn sendInboundFrame(
    board: *replication.BoardReplication,
    frame: replication.Frame,
    arena_allocator: std.mem.Allocator,
) !void {
    const bytes = try replication.encodeFrame(arena_allocator, frame);
    defer arena_allocator.free(bytes);
    _ = try board.handleInboundFrame(bytes);
}

fn heartbeatFrame(
    allocator: std.mem.Allocator,
    epoch: []const u8,
    revision: u64,
    request_id: []const u8,
) ![]u8 {
    const epoch_copy = try allocator.dupe(u8, epoch);
    const id_copy = try allocator.dupe(u8, request_id);
    const frame = replication.Frame{
        .request_id = id_copy,
        .body = .{ .heartbeat = .{
            .sent_utc_ms = 1_766_352_000_000,
            .epoch = epoch_copy,
            .revision = revision,
        } },
    };
    return replication.encodeFrame(allocator, frame);
}

test "replication stream starts with snapshot at R and contiguous visible deltas from R+1" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var board_policy = policy.Policy.init(testing.allocator);
    defer board_policy.deinit();
    var entropy = FakeEntropy{};
    const config = replication.Config{
        .snapshot_part_target_bytes = 180,
        .replay_ring_entries = 4,
    };
    var board = streamBoard(testing.allocator, &board_policy, &entropy, config);
    defer board.deinit();
    const raw = try sampleRawSnapshot(arena);
    const now = home.Clock{ .mono_ms = 1_000, .utc_ms = 1_766_352_000_000 };
    _ = try board.tick(now);
    _ = try board.connect("owner-1");
    try board.startStream(raw);

    const hello = try popFrame(&board, testing.allocator, arena);
    try testing.expectEqual(replication.FrameKind.hello, hello.kind());
    try testing.expectEqualStrings(board.epoch(), hello.body.hello.epoch);
    try testing.expectEqual(@as(u64, 0), hello.body.hello.revision);

    var snapshot_id: []const u8 = "";
    var parts: u64 = 0;
    var expected_part: u64 = 1;
    while (true) {
        const decoded = try popFrame(&board, testing.allocator, arena);
        if (decoded.kind() == .snapshot_end) {
            snapshot_id = decoded.body.snapshot_end.snapshot_id;
            parts = decoded.body.snapshot_end.parts;
            break;
        }
        try testing.expectEqual(replication.FrameKind.snapshot_part, decoded.kind());
        if (snapshot_id.len == 0) snapshot_id = decoded.body.snapshot_part.snapshot_id;
        try testing.expectEqualStrings(snapshot_id, decoded.body.snapshot_part.snapshot_id);
        try testing.expectEqualStrings(board.epoch(), decoded.body.snapshot_part.epoch);
        try testing.expectEqual(@as(u64, 0), decoded.body.snapshot_part.revision);
        try testing.expectEqual(expected_part, decoded.body.snapshot_part.part);
        expected_part += 1;
    }
    try testing.expect(parts > 1);
    try testing.expectEqual(parts, expected_part - 1);
    try testing.expectEqual(@as(?[]u8, null), board.takeOutbound());

    const visible = replication.DeltaChange{ .observation = .{
        .target = "light-1/power",
        .device_id = "light-1",
        .value = .{ .boolean = false },
        .quality = .confirmed,
        .observed_utc_ms = 200,
        .revision = 0,
    } };
    const first = try board.applyStateChange(visible, .lighting);
    try testing.expect(first.visible);
    try testing.expectEqual(@as(u64, 1), first.revision);
    const delta1 = try popFrame(&board, testing.allocator, arena);
    try testing.expectEqual(@as(u64, 1), delta1.body.delta.revision);
    try testing.expectEqual(@as(u64, 2), delta1.body.delta.changes[0].observation.revision);
    try testing.expectEqualStrings("light-1", delta1.body.delta.changes[0].observation.device_id);

    const hidden = replication.DeltaChange{ .availability = .{ .device_id = "occupancy-1", .available = true } };
    const hidden_result = try board.applyStateChange(hidden, .occupancy);
    try testing.expect(!hidden_result.visible);
    try testing.expectEqual(@as(u64, 1), hidden_result.revision);
    try testing.expectEqual(@as(?[]u8, null), board.takeOutbound());

    const climate = replication.DeltaChange{ .observation = .{
        .target = "climate-1/mode",
        .device_id = "climate-1",
        .value = .{ .symbol = "heat" },
        .quality = .confirmed,
        .observed_utc_ms = 300,
        .revision = 0,
    } };
    const second = try board.applyStateChange(climate, .climate);
    try testing.expect(second.visible);
    try testing.expectEqual(@as(u64, 2), second.revision);
    const delta2 = try popFrame(&board, testing.allocator, arena);
    try testing.expectEqual(@as(u64, 2), delta2.body.delta.revision);
    try testing.expectEqual(@as(?[]u8, null), board.takeOutbound());
}

test "replication resync replays bounded ring or atomically replaces with full snapshot" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var board_policy = policy.Policy.init(testing.allocator);
    defer board_policy.deinit();
    var entropy = FakeEntropy{};
    var board = streamBoard(testing.allocator, &board_policy, &entropy, .{
        .snapshot_part_target_bytes = 180,
        .replay_ring_entries = 2,
    });
    defer board.deinit();
    const raw = try sampleRawSnapshot(arena);
    const now = home.Clock{ .mono_ms = 1_000, .utc_ms = 1_766_352_000_000 };
    _ = try board.tick(now);
    _ = try board.connect("owner-1");
    try board.startStream(raw);
    while (board.takeOutbound()) |bytes| testing.allocator.free(bytes);

    // Three visible deltas with a two-entry ring retain only revisions 3 and 4.
    for (0..4) |index| {
        const change = replication.DeltaChange{ .availability = .{
            .device_id = "motion-1",
            .available = index % 2 == 0,
        } };
        _ = try board.applyStateChange(change, .sensors);
    }
    try testing.expectEqual(@as(u64, 4), board.currentRevision());
    while (board.takeOutbound()) |bytes| testing.allocator.free(bytes);

    const ring_epoch = try arena.dupe(u8, board.epoch());
    _ = try sendInboundFrame(&board, .{
        .request_id = "repl-resync-ring",
        .body = .{ .resync = .{
            .reason = .gap,
            .last_epoch = ring_epoch,
            .last_revision = 2,
        } },
    }, arena);
    try testing.expect(board.writesStopped());
    const replay1 = try popFrame(&board, testing.allocator, arena);
    try testing.expectEqual(@as(u64, 3), replay1.body.delta.revision);
    const replay2 = try popFrame(&board, testing.allocator, arena);
    try testing.expectEqual(@as(u64, 4), replay2.body.delta.revision);
    try testing.expectEqual(@as(?[]u8, null), board.takeOutbound());

    // Ack at the repaired revision resumes remote writes.
    _ = try sendInboundFrame(&board, .{
        .request_id = "repl-ack",
        .body = .{ .ack = .{ .epoch = ring_epoch, .revision = 4 } },
    }, arena);
    try testing.expect(!board.writesStopped());

    // A later revision is evicted from the ring; resync falls back to a full snapshot.
    _ = try board.applyStateChange(.{ .availability = .{ .device_id = "motion-1", .available = true } }, .sensors);
    _ = try board.applyStateChange(.{ .availability = .{ .device_id = "motion-1", .available = false } }, .sensors);
    try testing.expectEqual(@as(u64, 6), board.currentRevision());
    while (board.takeOutbound()) |bytes| testing.allocator.free(bytes);
    _ = try sendInboundFrame(&board, .{
        .request_id = "repl-resync-snapshot",
        .body = .{ .resync = .{
            .reason = .stale_epoch,
            .last_epoch = ring_epoch,
            .last_revision = 1,
        } },
    }, arena);
    try testing.expect(board.writesStopped());
    var saw_snapshot = false;
    var snapshot_revision: ?u64 = null;
    while (true) {
        const frame = board.takeOutbound() orelse break;
        const copied = try arena.dupe(u8, frame);
        testing.allocator.free(frame);
        const decoded = try replication.decodeOutboundFrame(arena, copied);
        switch (decoded.kind()) {
            .snapshot_part => saw_snapshot = true,
            .snapshot_end => {
                snapshot_revision = decoded.body.snapshot_end.revision;
                saw_snapshot = true;
            },
            else => {},
        }
    }
    try testing.expect(saw_snapshot);
    try testing.expectEqual(@as(u64, 6), snapshot_revision.?);

    // Deltas captured while the full snapshot was being queued remain contiguous after R.
    const after = try board.applyStateChange(.{ .availability = .{ .device_id = "motion-1", .available = true } }, .sensors);
    try testing.expectEqual(@as(u64, 7), after.revision);
    const delta = try popFrame(&board, testing.allocator, arena);
    try testing.expectEqual(@as(u64, 7), delta.body.delta.revision);
}

test "replication heartbeat expiry, malformed frames, reconnect jitter and offline cleanup" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var board_policy = policy.Policy.init(testing.allocator);
    defer board_policy.deinit();
    var entropy = FakeEntropy{};
    var board = streamBoard(testing.allocator, &board_policy, &entropy, .{});
    defer board.deinit();
    var now = home.Clock{ .mono_ms = 0, .utc_ms = 1_766_352_000_000 };
    _ = try board.connect("owner-1");
    while (board.takeOutbound()) |bytes| testing.allocator.free(bytes);

    now.mono_ms += 14_999;
    var outcome = try board.tick(now);
    try testing.expect(!outcome.heartbeat_sent);
    try testing.expectEqual(@as(usize, 0), board.outboxLen());

    now.mono_ms += 1;
    outcome = try board.tick(now);
    try testing.expect(outcome.heartbeat_sent);
    const heartbeat = try popFrame(&board, testing.allocator, arena);
    try testing.expectEqual(replication.FrameKind.heartbeat, heartbeat.kind());

    // A valid inbound heartbeat refreshes liveness; malformed frames do not.
    const valid = try heartbeatFrame(arena, board.epoch(), 0, "repl-heartbeat");
    defer arena.free(valid);
    _ = try board.handleInboundFrame(valid);

    now.mono_ms += 14_999;
    outcome = try board.tick(now);
    try testing.expect(!outcome.heartbeat_sent);

    now.mono_ms += 1;
    outcome = try board.tick(now);
    try testing.expect(outcome.heartbeat_sent);
    while (board.takeOutbound()) |bytes| testing.allocator.free(bytes);

    _ = board.handleInboundFrame("{invalid") catch {};

    // Cross the 45-second no-valid-frame boundary and verify offline cleanup.
    now.mono_ms += 45_000;
    outcome = try board.tick(now);
    try testing.expect(outcome.went_offline);
    try testing.expect(!board.isConnected());
    try testing.expectEqual(@as(usize, 0), board.outboxLen());
    try testing.expect(board.statsSnapshot().offline_transitions > 0);

    // Reconnect is delayed by a jittered backoff bounded to 1..60 seconds.
    const first_delay = outcome.reconnect_delay_ms;
    try testing.expect(first_delay >= 1_000 and first_delay <= 60_000);
    now.mono_ms += first_delay - 1;
    outcome = try board.tick(now);
    try testing.expect(!outcome.reconnect_due);
    now.mono_ms += 1;
    outcome = try board.tick(now);
    try testing.expect(outcome.reconnect_due);
    try testing.expect(outcome.reconnect_delay_ms >= 1_000 and outcome.reconnect_delay_ms <= 60_000);

    // Replacing the connection resets backoff and restores the stream.
    _ = try board.connect("owner-1");
    try testing.expect(board.isConnected());
    try testing.expectEqual(@as(u64, 0), board.reconnectAttempts());
}

test "replication scope changes create a new random epoch and restart clears in-memory authority" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var board_policy = policy.Policy.init(testing.allocator);
    defer board_policy.deinit();
    var entropy = FakeEntropy{};
    var board = streamBoard(testing.allocator, &board_policy, &entropy, .{});
    defer board.deinit();
    const raw = try sampleRawSnapshot(arena);
    _ = try board.connect("owner-1");
    try board.startStream(raw);
    while (board.takeOutbound()) |bytes| testing.allocator.free(bytes);

    const old_epoch = try arena.dupe(u8, board.epoch());
    try board.setChannel(.occupancy, true);
    try testing.expect(!std.mem.eql(u8, old_epoch, board.epoch()));
    try testing.expectEqual(@as(u64, 0), board.currentRevision());
    try testing.expect(board.statsSnapshot().scope_changes > 0);
    const hello = try popFrame(&board, testing.allocator, arena);
    try testing.expectEqualStrings(board.epoch(), hello.body.hello.epoch);

    // A restarted board has a fresh epoch and no persisted grants or challenges.
    var restarted_entropy = FakeEntropy{ .state = 0xfeed_face_cafe_1234 };
    var restarted_policy = policy.Policy.init(testing.allocator);
    defer restarted_policy.deinit();
    var restarted = streamBoard(testing.allocator, &restarted_policy, &restarted_entropy, .{});
    defer restarted.deinit();
    try testing.expect(!std.mem.eql(u8, old_epoch, restarted.epoch()));
    try testing.expectEqual(@as(usize, 0), restarted.grantCount());
    try testing.expectEqual(@as(usize, 0), restarted.challengeCount());
}

const FakeVerifier = struct {
    calls: usize = 0,
    signature_valid: bool = true,
    user_verified: bool = true,

    fn verify(ctx: ?*anyopaque, request: replication.VerifyRequest) replication.VerifierError!replication.VerificationResult {
        const self: *FakeVerifier = @ptrCast(@alignCast(ctx orelse return error.Unavailable));
        self.calls += 1;
        return .{
            .challenge = request.challenge,
            .origin = request.origin,
            .rp_id = request.rp_id,
            .credential_id = request.credential_id,
            .principal_id = request.principal_id,
            .signature_valid = self.signature_valid,
            .user_verified = self.user_verified,
        };
    }

    fn entry(self: *FakeVerifier) replication.Verifier {
        return .{ .ptr = self, .verify_fn = verify };
    }
};

const FakeJournalEntry = struct {
    principal_id: [16]u8,
    command_id: []u8,
    fingerprint: [32]u8,
    status: replication.ResultStatus = .accepted,
    reason: replication.DenialReason = .none,
    has_outcome: bool = false,
};

const FakeJournal = struct {
    allocator: std.mem.Allocator,
    entries: std.array_list.Managed(FakeJournalEntry),
    lookup_calls: usize = 0,
    intent_calls: usize = 0,
    outcome_calls: usize = 0,
    fail_outcome: bool = false,

    fn init(allocator: std.mem.Allocator) FakeJournal {
        return .{ .allocator = allocator, .entries = std.array_list.Managed(FakeJournalEntry).init(allocator) };
    }

    fn deinit(self: *FakeJournal) void {
        for (self.entries.items) |entry| self.allocator.free(entry.command_id);
        self.entries.deinit();
    }

    fn find(self: *FakeJournal, principal_id: [16]u8, command_id: []const u8) ?usize {
        for (self.entries.items, 0..) |entry, index| {
            if (std.mem.eql(u8, &entry.principal_id, &principal_id) and
                std.mem.eql(u8, entry.command_id, command_id)) return index;
        }
        return null;
    }

    fn lookup(ctx: ?*anyopaque, principal_id: [16]u8, command_id: []const u8, out: *replication.StoredOutcome) replication.JournalError!bool {
        const self: *FakeJournal = @ptrCast(@alignCast(ctx orelse return error.Unavailable));
        self.lookup_calls += 1;
        const index = self.find(principal_id, command_id) orelse return false;
        const entry = self.entries.items[index];
        out.* = .{ .fingerprint = entry.fingerprint, .status = entry.status, .reason = entry.reason };
        return true;
    }

    fn recordIntent(ctx: ?*anyopaque, intent: replication.JournalIntent) replication.JournalError!void {
        const self: *FakeJournal = @ptrCast(@alignCast(ctx orelse return error.Unavailable));
        self.intent_calls += 1;
        const command_id = try self.allocator.dupe(u8, intent.command_id);
        errdefer self.allocator.free(command_id);
        try self.entries.append(.{
            .principal_id = intent.principal_id,
            .command_id = command_id,
            .fingerprint = intent.fingerprint,
            .status = .accepted,
            .reason = .none,
            .has_outcome = false,
        });
    }

    fn recordOutcome(
        ctx: ?*anyopaque,
        principal_id: [16]u8,
        command_id: []const u8,
        status: replication.ResultStatus,
        reason: replication.DenialReason,
    ) replication.JournalError!void {
        const self: *FakeJournal = @ptrCast(@alignCast(ctx orelse return error.Unavailable));
        self.outcome_calls += 1;
        if (self.fail_outcome) return error.StorageFailed;
        const index = self.find(principal_id, command_id) orelse return;
        self.entries.items[index].status = status;
        self.entries.items[index].reason = reason;
        self.entries.items[index].has_outcome = true;
    }

    fn port(self: *FakeJournal) replication.CommandJournal {
        return .{
            .ptr = self,
            .lookup_fn = lookup,
            .record_intent_fn = recordIntent,
            .record_outcome_fn = recordOutcome,
        };
    }
};

const FakeExecutor = struct {
    writes: usize = 0,
    principal_id: [16]u8 = @splat(0),
    evidence_for: ?[]const u8 = null,
    status: replication.ResultStatus = .submitted,
    immediate: replication.ExecutionOutcome = .{},
    fail_execute: bool = false,

    fn execute(ctx: ?*anyopaque, execution: replication.Execution) replication.ExecutorError!replication.ExecutionOutcome {
        const self: *FakeExecutor = @ptrCast(@alignCast(ctx orelse return error.Unavailable));
        self.principal_id = execution.principal_id;
        self.writes += 1;
        if (self.fail_execute) return error.Failed;
        return self.immediate;
    }

    fn outcome(ctx: *anyopaque, principal_id: [16]u8, command_id: []const u8) ?replication.ResultStatus {
        const self: *FakeExecutor = @ptrCast(@alignCast(ctx));
        if (!std.mem.eql(u8, &self.principal_id, &principal_id)) return null;
        const id = self.evidence_for orelse return .submitted;
        return if (std.mem.eql(u8, id, command_id)) self.status else .submitted;
    }

    fn port(self: *FakeExecutor) replication.Executor {
        return .{ .ptr = self, .execute_fn = execute, .outcome_fn = outcome };
    }
};

const FakeAudit = struct {
    events: std.array_list.Managed(replication.AuditEvent),

    fn init(allocator: std.mem.Allocator) FakeAudit {
        return .{ .events = std.array_list.Managed(replication.AuditEvent).init(allocator) };
    }

    fn deinit(self: *FakeAudit) void {
        self.events.deinit();
    }

    fn record(ctx: ?*anyopaque, event: replication.AuditEvent) void {
        const self: *FakeAudit = @ptrCast(@alignCast(ctx orelse return));
        self.events.append(event) catch {};
    }

    fn sink(self: *FakeAudit) replication.AuditSink {
        return .{ .ptr = self, .record_fn = record };
    }
};

fn commandBytes(
    allocator: std.mem.Allocator,
    grant_id: []const u8,
    token: []const u8,
    command_id: []const u8,
    target: []const u8,
    value: home.Value,
    epoch: []const u8,
    revision: u64,
) ![]u8 {
    const grant_copy = try allocator.dupe(u8, grant_id);
    const token_copy = try allocator.dupe(u8, token);
    const command_copy = try allocator.dupe(u8, command_id);
    const target_copy = try allocator.dupe(u8, target);
    const epoch_copy = try allocator.dupe(u8, epoch);
    const frame = replication.Frame{
        .request_id = "repl-command",
        .body = .{ .command = .{
            .grant_id = grant_copy,
            .freshness_token = token_copy,
            .command_id = command_copy,
            .target = target_copy,
            .value = value,
            .expected_epoch = epoch_copy,
            .expected_revision = revision,
        } },
    };
    return replication.encodeFrame(allocator, frame);
}

const RemoteFixture = struct {
    arena: std.mem.Allocator,
    board_policy: policy.Policy,
    entropy: FakeEntropy = .{},
    verifier: FakeVerifier = .{},
    journal: FakeJournal,
    executor: FakeExecutor = .{},
    audit: FakeAudit,
    board: replication.BoardReplication = undefined,
    connection: replication.ConnectionInfo = undefined,

    fn init(self: *RemoteFixture, arena: std.mem.Allocator) !void {
        self.* = .{
            .arena = arena,
            .board_policy = policy.Policy.init(testing.allocator),
            .journal = FakeJournal.init(testing.allocator),
            .audit = FakeAudit.init(testing.allocator),
        };
        self.board = replication.BoardReplication.init(testing.allocator, &self.board_policy, .{
            .expected_origin = "https://home-space.hf.space",
            .expected_rp_id = "home-space.hf.space",
        }, .{
            .entropy = self.entropy.entry(),
            .journal = self.journal.port(),
            .executor = self.executor.port(),
            .audit = self.audit.sink(),
        });
        errdefer self.deinit();
        const descriptor = home.descriptor(.power);
        try self.board.registerTarget("light-1/power", .{ .bytes = @splat(0x42) }, descriptor);
        try self.board.enableRemoteTarget("light-1/power", descriptor, .{ .boolean = true });
        try self.board.setRemoteEnabled(true);
        _ = try self.board.tick(.{ .mono_ms = 1_000, .utc_ms = 1_766_352_000_000 });
        self.connection = try self.board.connect("remote-uid-733");
        try self.board.startStream(try sampleRawSnapshot(arena));
        while (self.board.takeOutbound()) |bytes| testing.allocator.free(bytes);
    }

    fn deinit(self: *RemoteFixture) void {
        self.board.deinit();
        self.journal.deinit();
        self.audit.deinit();
        self.board_policy.deinit();
    }

    fn pop(self: *RemoteFixture) !replication.Frame {
        return popFrame(&self.board, testing.allocator, self.arena);
    }

    fn authorize(self: *RemoteFixture, credential: []const u8, target: []const u8) !replication.AuthorizeGrantBody {
        const challenge = try self.board.issueChallenge("local-owner", credential, &.{target});
        const assertion_bytes = try replication.encodeFrame(self.arena, .{
            .request_id = "repl-assertion",
            .body = .{ .authorize = .{ .assertion = .{
                .principal_id = "local-owner",
                .credential_id = credential,
                .challenge_id = challenge.id,
                .origin = "https://home-space.hf.space",
                .rp_id = "home-space.hf.space",
                .assertion = "opaque-webauthn-assertion",
            } } },
        });
        const assertion_result = try self.board.handleInboundFrame(assertion_bytes);
        try testing.expect(assertion_result == .assertion);
        try testing.expect(assertion_result.assertion);
        const issue = try self.board.completeAuthorization(self.connection.connection_id, challenge.id, self.verifier.entry());
        try testing.expect(issue.granted);
        const grant = (try self.pop()).body.authorize.grant;
        try testing.expectEqualStrings("local-owner", grant.principal_id);
        try testing.expectEqualStrings(&issue.wire_grant_id, grant.grant_id);
        try testing.expectEqualStrings(&issue.wire_freshness_token, grant.freshness_token);
        try testing.expectEqualStrings(target, grant.scope[0]);
        return grant;
    }

    fn command(self: *RemoteFixture, grant: replication.AuthorizeGrantBody, id: []const u8, target: []const u8) !replication.CommandHandling {
        const bytes = try commandBytes(self.arena, grant.grant_id, grant.freshness_token, id, target, .{ .boolean = true }, self.board.epoch(), 1);
        return (try self.board.handleInboundFrame(bytes)).command;
    }

    fn expectResult(self: *RemoteFixture, id: []const u8, status: replication.ResultStatus) !void {
        const result = (try self.pop()).body.result;
        try testing.expectEqualStrings(id, result.command_id);
        try testing.expectEqual(status, result.status);
    }
};

test "remote authorization requires live grant, freshness, allowlist and revision with zero denied writes" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena);
    defer fixture.deinit();
    const board = &fixture.board;
    const executor = &fixture.executor;
    const audit = &fixture.audit;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    const grant_wire = grant.grant_id;
    const token_wire = grant.freshness_token;

    const command_bytes = try commandBytes(arena, grant_wire, token_wire, "cmd-1", "light-1/power", .{ .boolean = true }, board.epoch(), 1);
    const command_result = try board.handleInboundFrame(command_bytes);
    try testing.expect(command_result == .command);
    try testing.expectEqual(replication.ResultStatus.submitted, command_result.command.status);
    try testing.expectEqual(@as(usize, 1), executor.writes);

    // Repeated ID with identical content returns the stored outcome without another write.
    const duplicate_result = try board.handleInboundFrame(command_bytes);
    try testing.expect(duplicate_result == .command);
    try testing.expect(duplicate_result.command.duplicate);
    try testing.expectEqual(replication.ResultStatus.submitted, duplicate_result.command.status);
    try testing.expectEqual(@as(usize, 1), executor.writes);

    // Reused ID with different content is a conflict and never writes.
    const conflict_bytes = try commandBytes(arena, grant_wire, token_wire, "cmd-1", "light-1/power", .{ .boolean = false }, board.epoch(), 1);
    const conflict_result = try board.handleInboundFrame(conflict_bytes);
    try testing.expect(conflict_result == .command);
    try testing.expectEqual(replication.ResultStatus.conflict, conflict_result.command.status);
    try testing.expectEqual(@as(usize, 1), executor.writes);

    // Stale revision, stolen/rotated token and revoked grant all fail closed.
    const stale_bytes = try commandBytes(arena, grant_wire, token_wire, "cmd-2", "light-1/power", .{ .boolean = true }, board.epoch(), 99);
    const stale_result = try board.handleInboundFrame(stale_bytes);
    try testing.expect(stale_result == .command);
    try testing.expectEqual(replication.ResultStatus.conflict, stale_result.command.status);

    const wrong_token = "00000000000000000000000000000000";
    const wrong_token_bytes = try commandBytes(arena, grant_wire, wrong_token, "cmd-3", "light-1/power", .{ .boolean = true }, board.epoch(), 1);
    const wrong_token_result = try board.handleInboundFrame(wrong_token_bytes);
    try testing.expect(wrong_token_result == .command);
    try testing.expectEqual(replication.ResultStatus.rejected, wrong_token_result.command.status);

    try testing.expect(try board.revokeGrant(grant_wire));
    const revoked_bytes = try commandBytes(arena, grant_wire, token_wire, "cmd-4", "light-1/power", .{ .boolean = true }, board.epoch(), 1);
    const revoked_result = try board.handleInboundFrame(revoked_bytes);
    try testing.expect(revoked_result == .command);
    try testing.expectEqual(replication.ResultStatus.rejected, revoked_result.command.status);
    try testing.expectEqual(@as(usize, 1), executor.writes);

    // Audit events record decisions without tokens, credentials or assertions.
    try testing.expect(audit.events.items.len > 0);
    for (audit.events.items) |event| {
        try testing.expect(std.mem.indexOf(u8, event.outcome, token_wire) == null);
        try testing.expect(std.mem.indexOf(u8, event.action, "cred-1") == null);
        try testing.expect(std.mem.indexOf(u8, event.outcome, "opaque-webauthn-assertion") == null);
    }
}

test "resync at or beyond the current revision replaces the snapshot and accepts an equal zero ack" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");

    for ([_]u64{ 0, 7 }) |cursor| {
        try sendInboundFrame(board, .{
            .request_id = "resync",
            .body = .{ .resync = .{ .reason = .gap, .last_epoch = board.epoch(), .last_revision = cursor } },
        }, fixture.arena);
        try testing.expect(board.writesStopped());
        try testing.expectEqualStrings(board.epoch(), (try fixture.pop()).body.hello.epoch);
        const snapshot = (try fixture.pop()).body.snapshot_part;
        try testing.expectEqualStrings(snapshot.devices[0].id, snapshot.descriptors[0].device_id);
        try testing.expectEqualStrings(snapshot.devices[0].id, snapshot.observations[0].device_id);
        try testing.expectEqual(@as(u64, 0), (try fixture.pop()).body.snapshot_end.revision);
        const denied = try fixture.command(grant, "repair-command", "light-1/power");
        try testing.expectEqual(replication.DenialReason.resync_in_progress, denied.reason);
        try fixture.expectResult("repair-command", .conflict);
        try testing.expectEqual(@as(usize, 0), fixture.journal.lookup_calls);
        try testing.expectEqual(@as(usize, 0), fixture.executor.writes);
        try sendInboundFrame(board, .{
            .request_id = "zero-ack",
            .body = .{ .ack = .{ .epoch = board.epoch(), .revision = 0 } },
        }, fixture.arena);
        try testing.expect(!board.writesStopped());
    }
    try testing.expect((try fixture.command(grant, "repair-command", "light-1/power")).executed);
    try testing.expectEqual(@as(usize, 1), fixture.executor.writes);
}

test "gap replay freezes both new commands and journal retries until the repaired revision is acknowledged" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    for ([_]bool{ false, true }) |available| {
        _ = try board.applyStateChange(.{ .availability = .{ .device_id = "motion-1", .available = available } }, .sensors);
        _ = try fixture.pop();
    }
    const repaired = replication.Frame{ .request_id = "ack", .body = .{ .ack = .{ .epoch = board.epoch(), .revision = 2 } } };
    try sendInboundFrame(board, repaired, fixture.arena);
    for (0..2) |attempt| {
        try sendInboundFrame(board, .{
            .request_id = "resync",
            .body = .{ .resync = .{ .reason = .gap, .last_epoch = board.epoch(), .last_revision = 0 } },
        }, fixture.arena);
        try testing.expectEqual(@as(u64, 1), (try fixture.pop()).body.delta.revision);
        try testing.expectEqual(@as(u64, 2), (try fixture.pop()).body.delta.revision);
        try sendInboundFrame(board, .{
            .request_id = "early-ack",
            .body = .{ .ack = .{ .epoch = board.epoch(), .revision = 1 } },
        }, fixture.arena);
        const denied = try fixture.command(grant, "gap-command", "light-1/power");
        try testing.expectEqual(replication.DenialReason.resync_in_progress, denied.reason);
        try fixture.expectResult("gap-command", .conflict);
        try testing.expectEqual(attempt, fixture.journal.lookup_calls);
        try testing.expectEqual(attempt, fixture.journal.intent_calls);
        try testing.expectEqual(attempt, fixture.executor.writes);
        try sendInboundFrame(board, repaired, fixture.arena);
        const resumed = try fixture.command(grant, "gap-command", "light-1/power");
        try testing.expectEqual(attempt == 1, resumed.duplicate);
        try fixture.expectResult("gap-command", .submitted);
        try testing.expectEqual(@as(usize, 1), fixture.executor.writes);
    }
}

test "live grants share the rotating monotonic freshness token without sharing scopes or extending grants" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const descriptor = home.descriptor(.power);
    try board.registerTarget("light-2/power", .{ .bytes = @splat(0x43) }, descriptor);
    try board.enableRemoteTarget("light-2/power", descriptor, .{ .boolean = true });
    _ = try board.applyStateChange(.{ .observation = .{
        .target = "light-2/power",
        .device_id = "light-2",
        .value = .{ .boolean = false },
        .quality = .confirmed,
        .observed_utc_ms = board.clock.utc_ms,
        .revision = 1,
    } }, .lighting);
    _ = try fixture.pop();

    const first = try fixture.authorize("cred-1", "light-1/power");
    try testing.expectEqual(board.clock.utc_ms + 900_000, first.expires_utc_ms);
    try testing.expect(first.freshness_expires_utc_ms <= board.clock.utc_ms + 10_000);
    var now = board.clockRef();
    now.mono_ms += 1_000;
    now.utc_ms += 1_000;
    _ = try board.tick(now);
    const second = try fixture.authorize("cred-2", "light-2/power");
    try testing.expectEqualStrings(first.freshness_token, second.freshness_token);
    try testing.expectEqual(first.freshness_expires_utc_ms, second.freshness_expires_utc_ms);

    // The connector may deliver an expired frame before the next timer tick.
    // Wall time has barely moved; only monotonic time proves it is too old.
    now.mono_ms += 9_001;
    board.clock = now;
    const expired = try fixture.command(first, "old", "light-1/power");
    try testing.expectEqual(replication.DenialReason.freshness_expired, expired.reason);
    try fixture.expectResult("old", .expired);
    _ = try board.tick(now);
    const a = (try fixture.pop()).body.authorize.grant;
    const b = (try fixture.pop()).body.authorize.grant;
    try testing.expectEqualStrings(first.grant_id, a.grant_id);
    try testing.expectEqualStrings(second.grant_id, b.grant_id);
    try testing.expectEqualStrings("local-owner", a.principal_id);
    try testing.expectEqualStrings("local-owner", b.principal_id);
    try testing.expectEqualStrings("light-1/power", a.scope[0]);
    try testing.expectEqualStrings("light-2/power", b.scope[0]);
    try testing.expectEqual(first.expires_utc_ms, a.expires_utc_ms);
    try testing.expectEqual(second.expires_utc_ms, b.expires_utc_ms);
    try testing.expect(!std.mem.eql(u8, first.freshness_token, a.freshness_token));
    try testing.expectEqualStrings(a.freshness_token, b.freshness_token);
    try testing.expect(a.freshness_expires_utc_ms > now.utc_ms and a.freshness_expires_utc_ms <= now.utc_ms + 10_000);
    try testing.expectEqual(a.freshness_expires_utc_ms, b.freshness_expires_utc_ms);
    _ = try board.tick(now);
    try testing.expectEqual(@as(usize, 0), board.outboxLen());
    try testing.expect(!(try fixture.command(second, "stale", "light-2/power")).executed);
    try testing.expect(!(try fixture.command(a, "wrong-scope", "light-2/power")).executed);
    try testing.expectEqual(@as(usize, 0), fixture.journal.intent_calls);
    try testing.expectEqual(@as(usize, 0), fixture.executor.writes);
    try testing.expect((try fixture.command(a, "one", "light-1/power")).executed);
    try testing.expect((try fixture.command(b, "two", "light-2/power")).executed);
    try testing.expectEqual(@as(usize, 2), fixture.executor.writes);
}

test "asynchronous remote outcomes release a single outstanding target and update journal retries" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    const statuses = [_]replication.ResultStatus{ .confirmed, .assumed, .unknown, .failed };
    for (statuses, 0..) |status, index| {
        const id = @tagName(status);
        try testing.expect((try fixture.command(grant, id, "light-1/power")).executed);
        try fixture.expectResult(id, .submitted);
        _ = try board.tick(board.clockRef());
        try testing.expectEqual(@as(usize, 0), board.outboxLen());
        try testing.expect(!(try fixture.command(grant, "blocked", "light-1/power")).executed);
        try fixture.expectResult("blocked", .conflict);
        fixture.executor.evidence_for = id;
        fixture.executor.status = status;
        _ = try board.tick(board.clockRef());
        try fixture.expectResult(id, status);
        _ = try board.tick(board.clockRef());
        try testing.expectEqual(@as(usize, 0), board.outboxLen());
        const retry = try fixture.command(grant, id, "light-1/power");
        try testing.expect(retry.duplicate);
        try fixture.expectResult(id, status);
        try testing.expectEqual(index + 1, fixture.executor.writes);
    }
}

test "terminal evidence after connection replacement is journaled without sending it to the new peer" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    try testing.expect((try fixture.command(grant, "pending", "light-1/power")).executed);
    try fixture.expectResult("pending", .submitted);
    _ = try board.connect("remote-uid-734");
    while (board.takeOutbound()) |bytes| testing.allocator.free(bytes);
    fixture.executor.evidence_for = "pending";
    fixture.executor.status = .confirmed;
    _ = try board.tick(board.clockRef());
    try testing.expectEqual(replication.ResultStatus.confirmed, fixture.journal.entries.items[0].status);
    try testing.expectEqual(@as(usize, 0), board.outboxLen());
    try testing.expectEqual(@as(usize, 1), fixture.executor.writes);
}

test "revoking one remote grant leaves its sibling usable on the same connection" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const first = try fixture.authorize("cred-1", "light-1/power");
    const second = try fixture.authorize("cred-1", "light-1/power");
    try testing.expect(try fixture.board.revokeGrant(first.grant_id));
    try testing.expectEqualStrings(first.grant_id, (try fixture.pop()).body.authorize.revoked.grant_id);
    try testing.expect(!(try fixture.command(first, "revoked", "light-1/power")).executed);
    try fixture.expectResult("revoked", .rejected);
    try testing.expect((try fixture.command(second, "live", "light-1/power")).executed);
    try fixture.expectResult("live", .submitted);
    try testing.expectEqual(@as(usize, 1), fixture.executor.writes);
}

test "a full outbox delays but does not lose a terminal result or freshness renewal" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    board.config.max_outbox_frames = 1;
    try testing.expect((try fixture.command(grant, "slow-peer", "light-1/power")).executed);
    fixture.executor.evidence_for = "slow-peer";
    fixture.executor.status = .confirmed;
    var now = board.clockRef();
    now.mono_ms += 15_000;
    now.utc_ms += 15_000;
    _ = try board.tick(now);
    try fixture.expectResult("slow-peer", .submitted);
    _ = try board.tick(now);
    try fixture.expectResult("slow-peer", .confirmed);
    _ = try board.tick(now);
    try testing.expectEqual(replication.FrameKind.heartbeat, (try fixture.pop()).kind());
    _ = try board.tick(now);
    const refreshed = (try fixture.pop()).body.authorize.grant;
    try testing.expectEqualStrings(grant.grant_id, refreshed.grant_id);
    try testing.expect(!std.mem.eql(u8, grant.freshness_token, refreshed.freshness_token));
    try testing.expectEqual(@as(usize, 2), fixture.journal.outcome_calls);
    try testing.expectEqual(@as(usize, 1), fixture.executor.writes);
}

test "replacement snapshots retain outstanding command results ahead of the new stream" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    try testing.expect((try fixture.command(grant, "snapshot-race", "light-1/power")).executed);
    try fixture.expectResult("snapshot-race", .submitted);
    _ = try board.applyStateChange(.{ .availability = .{ .device_id = "motion-1", .available = false } }, .sensors);
    fixture.executor.evidence_for = "snapshot-race";
    fixture.executor.status = .confirmed;
    _ = try board.tick(board.clockRef());
    try sendInboundFrame(board, .{
        .request_id = "reconnect",
        .body = .{ .resync = .{ .reason = .reconnect } },
    }, fixture.arena);
    try fixture.expectResult("snapshot-race", .confirmed);
    try testing.expectEqual(replication.FrameKind.hello, (try fixture.pop()).kind());
    try testing.expectEqual(@as(u64, 1), (try fixture.pop()).body.snapshot_part.revision);
    try testing.expectEqual(@as(u64, 1), (try fixture.pop()).body.snapshot_end.revision);
}

test "channel replacement and reconnect filter the latest deep-owned inventory" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    _ = try fixture.authorize("cred-1", "light-1/power");
    const previous_epoch = try fixture.arena.dupe(u8, board.epoch());
    _ = try board.applyStateChange(.{ .observation = .{
        .target = "light-1/power",
        .device_id = "light-1",
        .value = .{ .boolean = false },
        .quality = .confirmed,
        .observed_utc_ms = 200,
        .revision = 2,
    } }, .lighting);
    try board.setChannel(.lighting, false);
    try testing.expect(!std.mem.eql(u8, previous_epoch, board.epoch()));
    try testing.expectEqual(@as(usize, 0), board.grantCount());
    // Neither the already queued lighting delta nor a reconnect may leak it.
    for (0..2) |attempt| {
        if (attempt != 0) _ = try board.connect("remote-uid-733");
        try testing.expectEqualStrings(board.epoch(), (try fixture.pop()).body.hello.epoch);
        const part = (try fixture.pop()).body.snapshot_part;
        try testing.expectEqual(@as(usize, 2), part.devices.len);
        try testing.expectEqual(@as(usize, 2), part.descriptors.len);
        try testing.expectEqual(@as(usize, 2), part.observations.len);
        try testing.expect(!containsMarker(.{
            .devices = part.devices,
            .descriptors = part.descriptors,
            .observations = part.observations,
        }, "light-1"));
        try testing.expectEqualStrings("motion-1/motion", part.observations[1].target);
        try testing.expectEqual(@as(u64, 0), (try fixture.pop()).body.snapshot_end.revision);
        try testing.expectEqual(@as(usize, 0), board.outboxLen());
    }
    try board.setChannel(.lighting, true);
    _ = try fixture.pop();
    const restored = (try fixture.pop()).body.snapshot_part;
    try testing.expectEqualStrings("light-1/power", restored.observations[0].target);
    try testing.expect(!restored.observations[0].value.boolean);
    try testing.expectEqual(@as(u64, 2), restored.observations[0].revision);
}

test "mixed devices retain sensor visibility and availability with lighting disabled" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const raw = replication.RawSnapshot{
        .devices = &.{
            .{ .device = .{ .id = "mixed", .instance_id = "hub", .name = "Mixed" }, .channel = .lighting },
            .{ .device = .{ .id = "report-only", .instance_id = "hub", .name = "Report" }, .channel = .lighting },
            .{ .device = .{ .id = "lamp", .instance_id = "hub", .name = "Lamp" }, .channel = .lighting },
        },
        .descriptors = &.{
            .{ .descriptor = .{ .target = "power", .device_id = "mixed", .kind = .power, .unit = "none", .access = .read_write } },
            .{ .descriptor = .{ .target = "sensor", .device_id = "mixed", .kind = .battery, .unit = "percent", .access = .read } },
        },
        .observations = &.{
            .{ .observation = .{ .target = "power", .device_id = "mixed", .value = .{ .boolean = true }, .quality = .confirmed, .observed_utc_ms = 10, .revision = 1 } },
            .{ .observation = .{ .target = "reading", .device_id = "report-only", .value = .{ .integer = 60 }, .quality = .confirmed, .observed_utc_ms = 10, .revision = 1 }, .channel = .sensors },
        },
    };
    var board_policy = policy.Policy.init(testing.allocator);
    defer board_policy.deinit();
    var entropy = FakeEntropy{};
    var board = streamBoard(testing.allocator, &board_policy, &entropy, .{});
    defer board.deinit();
    try board.setChannel(.lighting, false);
    const projected = try board.projectionFilter().projectSnapshot(alloc, raw);
    try testing.expectEqual(@as(usize, 2), projected.devices.len);
    try testing.expectEqualStrings("mixed", projected.devices[0].id);
    try testing.expectEqualStrings("report-only", projected.devices[1].id);
    try testing.expectEqual(@as(usize, 1), projected.descriptors.len);
    try testing.expectEqualStrings("sensor", projected.descriptors[0].target);
    try testing.expectEqual(@as(usize, 1), projected.observations.len);
    try testing.expectEqualStrings("reading", projected.observations[0].target);
    try board.startStream(raw);
    _ = try board.connect("owner");
    while (board.takeOutbound()) |bytes| testing.allocator.free(bytes);
    for ([_][]const u8{ "mixed", "report-only" }) |device_id| {
        const applied = try board.applyStateChange(.{ .availability = .{ .device_id = device_id, .available = true } }, .lighting);
        try testing.expect(applied.visible);
        const next = (try popFrame(&board, testing.allocator, alloc)).body.delta;
        try testing.expectEqualStrings(device_id, next.changes[0].availability.device_id);
    }
    const hidden = try board.applyStateChange(.{ .availability = .{ .device_id = "lamp", .available = true } }, .lighting);
    try testing.expect(!hidden.visible);
    try testing.expectEqual(@as(u64, 2), board.currentRevision());
    try testing.expectEqual(@as(usize, 0), board.outboxLen());
    try board.setChannel(.climate, false);
    _ = try popFrame(&board, testing.allocator, alloc);
    const replacement = (try popFrame(&board, testing.allocator, alloc)).body.snapshot_part;
    try testing.expect(replacement.devices[0].available);
    try testing.expect(replacement.devices[1].available);
}

test "inventory replacement owns borrowed data, refreshes target revisions and closes the replay gap" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    const epoch = try fixture.arena.dupe(u8, board.epoch());
    _ = try board.applyStateChange(.{ .availability = .{ .device_id = "motion-1", .available = false } }, .sensors);
    var name = "New light".*;
    var symbol = "heat".*;
    try board.replaceProjectedState(.{
        .devices = &.{
            .{ .device = .{ .id = "light-1", .instance_id = "hub", .name = &name } },
            .{ .device = .{ .id = "new", .instance_id = "hvac", .name = "New unit" }, .channel = .climate },
        },
        .descriptors = &.{
            .{ .descriptor = .{ .target = "light-1/power", .device_id = "light-1", .kind = .power, .unit = "none", .access = .read_write } },
            .{ .descriptor = .{ .target = "new/mode", .device_id = "new", .kind = .climate_mode, .unit = "symbol", .access = .read_write, .enum_values = &.{ "off", &symbol } } },
        },
        .observations = &.{
            .{ .observation = .{ .target = "light-1/power", .device_id = "light-1", .value = .{ .boolean = true }, .quality = .confirmed, .observed_utc_ms = 10, .revision = 17 } },
            .{ .observation = .{ .target = "new/mode", .device_id = "new", .value = .{ .symbol = &symbol }, .desired = .{ .symbol = &symbol }, .quality = .confirmed, .observed_utc_ms = 10, .revision = 3 } },
        },
    });
    @memset(&name, 'X');
    @memset(&symbol, 'X');
    try testing.expectEqualStrings(epoch, board.epoch());
    try testing.expectEqual(@as(u64, 2), board.currentRevision());
    for (0..2) |attempt| {
        if (attempt != 0) try sendInboundFrame(board, .{
            .request_id = "stale-cursor",
            .body = .{ .resync = .{ .reason = .gap, .last_epoch = epoch, .last_revision = 0 } },
        }, fixture.arena);
        try testing.expectEqual(@as(u64, 2), (try fixture.pop()).body.hello.revision);
        const part = (try fixture.pop()).body.snapshot_part;
        try testing.expectEqual(@as(u64, 2), part.revision);
        try testing.expectEqual(@as(usize, 2), part.devices.len);
        try testing.expectEqualStrings("New light", part.devices[0].name);
        try testing.expectEqualStrings("new", part.devices[1].id);
        try testing.expectEqualStrings("heat", part.descriptors[1].enum_values.?[1]);
        try testing.expectEqualStrings("heat", part.observations[1].value.symbol);
        try testing.expectEqualStrings("heat", part.observations[1].desired.?.symbol);
        try testing.expectEqual(@as(u64, 2), (try fixture.pop()).body.snapshot_end.revision);
    }
    try sendInboundFrame(board, .{ .request_id = "replacement-ack", .body = .{ .ack = .{ .epoch = epoch, .revision = 2 } } }, fixture.arena);
    const stale = try fixture.command(grant, "old-revision", "light-1/power");
    try testing.expectEqual(replication.DenialReason.stale_revision, stale.reason);
    try fixture.expectResult("old-revision", .conflict);
    const current = try commandBytes(fixture.arena, grant.grant_id, grant.freshness_token, "new-revision", "light-1/power", .{ .boolean = true }, epoch, 17);
    try testing.expect((try board.handleInboundFrame(current)).command.executed);
    try fixture.expectResult("new-revision", .submitted);
    const next = try board.applyStateChange(.{ .availability = .{ .device_id = "new", .available = true } }, .climate);
    try testing.expectEqual(@as(u64, 3), next.revision);
    try testing.expectEqual(next.revision, (try fixture.pop()).body.delta.revision);
}

test "terminal journal failure retains status and reason without replay, even without an outcome callback" {
    for ([_]bool{ false, true }) |fail_execute| {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var fixture: RemoteFixture = undefined;
        try fixture.init(arena.allocator());
        defer fixture.deinit();
        const board = &fixture.board;
        const grant = try fixture.authorize("cred-1", "light-1/power");
        board.executor.outcome_fn = null;
        fixture.executor.immediate = .{ .status = .confirmed };
        fixture.executor.fail_execute = fail_execute;
        fixture.journal.fail_outcome = true;
        const status: replication.ResultStatus = if (fail_execute) .unknown else .confirmed;
        const reason: replication.DenialReason = if (fail_execute) .driver_error else .none;
        const first = try fixture.command(grant, "retry", "light-1/power");
        try testing.expect(first.executed);
        try fixture.expectResult("retry", status);
        try testing.expectEqual(replication.ResultStatus.accepted, fixture.journal.entries.items[0].status);
        _ = try board.tick(board.clockRef());
        const duplicate = try fixture.command(grant, "retry", "light-1/power");
        try testing.expect(duplicate.duplicate);
        try testing.expectEqual(status, duplicate.status);
        try testing.expectEqual(reason, duplicate.reason);
        try fixture.expectResult("retry", status);
        const blocked = try fixture.command(grant, "new", "light-1/power");
        try testing.expectEqual(replication.DenialReason.outstanding_command, blocked.reason);
        try fixture.expectResult("new", .conflict);
        fixture.journal.fail_outcome = false;
        _ = try board.tick(board.clockRef());
        try testing.expectEqual(status, fixture.journal.entries.items[0].status);
        try testing.expectEqual(reason, fixture.journal.entries.items[0].reason);
        try testing.expectEqual(@as(usize, 0), board.outboxLen());
        try testing.expectEqual(@as(usize, 1), fixture.executor.writes);
        try testing.expect((try fixture.command(grant, "new", "light-1/power")).executed);
    }
}

test "duplicate fetch reconciles authoritative evidence ahead of ticks and retries failed journal updates" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    try testing.expect((try fixture.command(grant, "async", "light-1/power")).executed);
    try fixture.expectResult("async", .submitted);
    fixture.executor.evidence_for = "async";
    fixture.executor.status = .confirmed;
    fixture.journal.fail_outcome = true;
    const duplicate = try fixture.command(grant, "async", "light-1/power");
    try testing.expect(duplicate.duplicate);
    try testing.expectEqual(replication.ResultStatus.confirmed, duplicate.status);
    try fixture.expectResult("async", .confirmed);
    try testing.expectEqual(replication.ResultStatus.submitted, fixture.journal.entries.items[0].status);
    fixture.executor.evidence_for = null;
    fixture.journal.fail_outcome = false;
    _ = try board.tick(board.clockRef());
    try testing.expectEqual(replication.ResultStatus.confirmed, fixture.journal.entries.items[0].status);
    try testing.expectEqual(@as(usize, 0), board.outboxLen());
    try testing.expectEqual(@as(usize, 1), fixture.executor.writes);
}

test "disconnected inventory and hidden deltas are reprojected only when their channel is enabled" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var board_policy = policy.Policy.init(testing.allocator);
    defer board_policy.deinit();
    var entropy = FakeEntropy{};
    var board = streamBoard(testing.allocator, &board_policy, &entropy, .{});
    defer board.deinit();
    try board.startStream(.{});
    var name = "Borrowed lamp".*;
    try board.replaceProjectedState(.{
        .devices = &.{.{ .device = .{ .id = "lamp", .instance_id = "hub", .name = &name }, .channel = .lighting }},
        .observations = &.{.{ .observation = .{
            .target = "lamp/power",
            .device_id = "lamp",
            .value = .{ .boolean = false },
            .quality = .confirmed,
            .observed_utc_ms = 10,
            .revision = 7,
        } }},
    });
    @memset(&name, 'X');
    // The filter may also be configured directly before a connection.
    try board.projectionFilter().setChannel(.lighting, false);
    _ = try board.connect("owner");
    _ = try popFrame(&board, testing.allocator, alloc);
    const hidden = (try popFrame(&board, testing.allocator, alloc)).body.snapshot_part;
    try testing.expectEqual(@as(usize, 0), hidden.devices.len);
    try testing.expectEqual(@as(usize, 0), hidden.observations.len);
    _ = try popFrame(&board, testing.allocator, alloc);
    const update = replication.DeltaChange{ .observation = .{
        .target = "lamp/power",
        .device_id = "lamp",
        .value = .{ .boolean = true },
        .quality = .confirmed,
        .observed_utc_ms = 20,
        .revision = 8,
    } };
    try testing.expect(!(try board.applyStateChange(update, .sensors)).visible);
    try testing.expect(!(try board.applyStateChange(update, .lighting)).visible);
    try testing.expectEqual(hidden.revision, board.currentRevision());
    try testing.expectEqual(@as(usize, 0), board.outboxLen());
    try board.setChannel(.lighting, true);
    _ = try popFrame(&board, testing.allocator, alloc);
    const restored = (try popFrame(&board, testing.allocator, alloc)).body.snapshot_part;
    try testing.expectEqualStrings("Borrowed lamp", restored.devices[0].name);
    try testing.expect(restored.observations[0].value.boolean);
    try testing.expectEqual(@as(u64, 8), restored.observations[0].revision);
}

test "inventory backpressure preserves results and retries a coherent snapshot before more deltas" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    board.config.max_outbox_frames = 3;
    _ = try fixture.command(grant, "pressure", "light-1/power");
    try testing.expectError(error.QueueFull, board.replaceProjectedState(try sampleRawSnapshot(fixture.arena)));
    try fixture.expectResult("pressure", .submitted);
    _ = try board.applyStateChange(.{ .availability = .{ .device_id = "motion-1", .available = false } }, .sensors);
    try testing.expectEqual(@as(usize, 0), board.outboxLen());
    _ = try board.tick(board.clockRef());
    try testing.expectEqual(@as(u64, 2), (try fixture.pop()).body.hello.revision);
    const part = (try fixture.pop()).body.snapshot_part;
    try testing.expectEqual(@as(u64, 2), part.revision);
    try testing.expect(!part.devices[2].available);
    try testing.expectEqual(part.revision, (try fixture.pop()).body.snapshot_end.revision);
}

test "a stale journal without live tracking fetches the core outcome and retries its repair" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    const grant = try fixture.authorize("cred-1", "light-1/power");
    board.executor.outcome_fn = null;
    _ = try fixture.command(grant, "untracked", "light-1/power");
    try fixture.expectResult("untracked", .submitted);
    board.executor = fixture.executor.port();
    fixture.executor.evidence_for = "untracked";
    fixture.executor.status = .failed;
    fixture.journal.fail_outcome = true;
    const fetched = try fixture.command(grant, "untracked", "light-1/power");
    try testing.expect(fetched.duplicate);
    try fixture.expectResult("untracked", .failed);
    fixture.journal.fail_outcome = false;
    _ = try board.tick(board.clockRef());
    try testing.expectEqual(replication.ResultStatus.failed, fixture.journal.entries.items[0].status);
    try testing.expectEqual(@as(usize, 1), fixture.executor.writes);
}

test "journal retry capacity blocks other targets before intent or dispatch" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var fixture: RemoteFixture = undefined;
    try fixture.init(arena.allocator());
    defer fixture.deinit();
    const board = &fixture.board;
    board.config.max_pending_commands = 1;
    const descriptor = home.descriptor(.power);
    try board.registerTarget("light-2/power", .{ .bytes = @splat(0x43) }, descriptor);
    try board.enableRemoteTarget("light-2/power", descriptor, .{ .boolean = true });
    _ = try board.applyStateChange(.{ .observation = .{
        .target = "light-2/power",
        .device_id = "light-2",
        .value = .{ .boolean = false },
        .quality = .confirmed,
        .observed_utc_ms = 1,
        .revision = 1,
    } }, .lighting);
    _ = try fixture.pop();
    const first = try fixture.authorize("cred-1", "light-1/power");
    const second = try fixture.authorize("cred-2", "light-2/power");
    fixture.executor.immediate = .{ .status = .confirmed };
    fixture.journal.fail_outcome = true;
    _ = try fixture.command(first, "one", "light-1/power");
    try fixture.expectResult("one", .confirmed);
    const blocked = try fixture.command(second, "two", "light-2/power");
    try testing.expectEqual(replication.DenialReason.outstanding_command, blocked.reason);
    try fixture.expectResult("two", .conflict);
    try testing.expectEqual(@as(usize, 1), fixture.journal.intent_calls);
    try testing.expectEqual(@as(usize, 1), fixture.executor.writes);
    fixture.journal.fail_outcome = false;
    _ = try board.tick(board.clockRef());
    try testing.expect((try fixture.command(second, "two", "light-2/power")).executed);
}

test "a first visible report publishes a newly visible parent before its availability delta" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    var board_policy = policy.Policy.init(testing.allocator);
    defer board_policy.deinit();
    var entropy = FakeEntropy{};
    var board = streamBoard(testing.allocator, &board_policy, &entropy, .{});
    defer board.deinit();
    try board.setChannel(.lighting, false);
    try board.startStream(.{ .devices = &.{.{
        .device = .{ .id = "lamp", .instance_id = "hub", .name = "Lamp" },
        .channel = .lighting,
    }} });
    _ = try board.connect("owner");
    while (board.takeOutbound()) |bytes| testing.allocator.free(bytes);
    const added = try board.applyStateChange(.{ .observation = .{
        .target = "lamp/battery",
        .device_id = "lamp",
        .value = .{ .integer = 70 },
        .quality = .confirmed,
        .observed_utc_ms = 10,
        .revision = 1,
    } }, .sensors);
    try testing.expect(added.visible);
    try testing.expectEqual(added.revision, (try popFrame(&board, testing.allocator, alloc)).body.hello.revision);
    const baseline = (try popFrame(&board, testing.allocator, alloc)).body.snapshot_part;
    try testing.expectEqualStrings("lamp", baseline.devices[0].id);
    try testing.expectEqualStrings("lamp/battery", baseline.observations[0].target);
    try testing.expectEqual(added.revision, (try popFrame(&board, testing.allocator, alloc)).body.snapshot_end.revision);
    _ = try board.applyStateChange(.{ .availability = .{ .device_id = "lamp", .available = true } }, .lighting);
    const delta = (try popFrame(&board, testing.allocator, alloc)).body.delta;
    try testing.expectEqual(added.revision + 1, delta.revision);
    try testing.expect(delta.changes[0].availability.available);
}
