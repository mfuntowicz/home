const std = @import("std");
const h = @import("home");
const client_mod = @import("client.zig");
const setup_mod = @import("setup.zig");

const Client = client_mod.Client;

/// Manual-only LAN onboarding. A reviewed vendor discovery routine may be
/// added later without changing this manifest's simulated reversible unit.
pub const manifest: h.Manifest = .{
    .id = "daikin",
    .name = "Daikin Reversible Unit",
    .config_version = 1,
    .link = .local_poll,
    .matches = &.{},
    .capabilities = &client_mod.supported_kinds,
};

pub const Driver = struct {
    client: Client,

    pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
        return setup_mod.setup(flow, input);
    }

    pub fn init(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Driver {
        return .{ .client = try Client.open(ctx, config) };
    }

    pub fn enumerate(self: *Driver, sink: *h.Inventory) h.DriverError!void {
        try self.client.enumerate(sink);
    }

    pub fn refresh(self: *Driver, out: *h.Sink) h.DriverError!void {
        try self.client.refresh(out);
    }

    pub fn poll(self: *Driver, out: *h.Sink, budget_ms: u32) h.DriverError!void {
        if (budget_ms == 0) return;
        try self.client.refresh(out);
    }

    pub fn execute(self: *Driver, cmd: h.Write) h.DriverError!h.Delivery {
        return self.client.execute(cmd);
    }

    pub fn deinit(self: *Driver) void {
        self.client.close();
    }

    pub fn groupMappingVerified(self: *const Driver) bool {
        return self.client.groupMappingVerified();
    }

    pub fn unverified(self: *const Driver) bool {
        return self.client.unverified();
    }

    pub fn remoteHvacEnabled(self: *const Driver) bool {
        return self.client.remoteHvacEnabled();
    }

    pub fn internetDependent(self: *const Driver) bool {
        return self.client.internetDependent();
    }

    pub fn lastActiveHeating(self: *const Driver) ?bool {
        return self.client.lastActiveHeating();
    }

    pub fn lastReadbackQuality(self: *const Driver) h.Quality {
        return self.client.lastReadbackQuality();
    }

    pub fn lastConflictRoom(self: *const Driver) []const u8 {
        return self.client.lastConflictRoom();
    }

    pub fn lastPartialFailure(self: *const Driver) bool {
        return self.client.lastPartialFailure();
    }
};

const fx = @import("fixtures.zig");

fn localDriver(harness: *fx.Harness) !Driver {
    return Driver.init(&harness.context, fx.localConfig(fx.settings_local));
}

fn modeCmd(symbol: []const u8, deadline_mono_ms: u64) h.Write {
    return .{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = fx.external_id, .endpoint = "main", .kind = .climate_mode },
        .value = .{ .symbol = symbol },
        .deadline_mono_ms = deadline_mono_ms,
    };
}

fn targetCmd(tenths: i64, deadline_mono_ms: u64) h.Write {
    return .{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = fx.external_id, .endpoint = "main", .kind = .target_temperature },
        .value = .{ .integer = tenths },
        .deadline_mono_ms = deadline_mono_ms,
    };
}

fn cloudModeCmd(symbol: []const u8, deadline_mono_ms: u64) h.Write {
    return .{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = fx.external_id_cloud, .endpoint = "main", .kind = .climate_mode },
        .value = .{ .symbol = symbol },
        .deadline_mono_ms = deadline_mono_ms,
    };
}

fn cloudTargetCmd(tenths: i64, deadline_mono_ms: u64) h.Write {
    return .{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = fx.external_id_cloud, .endpoint = "main", .kind = .target_temperature },
        .value = .{ .integer = tenths },
        .deadline_mono_ms = deadline_mono_ms,
    };
}

fn fanCmd(symbol: []const u8, deadline_mono_ms: u64) h.Write {
    return .{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = fx.external_id, .endpoint = "main", .kind = .fan_mode },
        .value = .{ .symbol = symbol },
        .deadline_mono_ms = deadline_mono_ms,
    };
}

test "manifest declares manual local poll and shared climate capabilities" {
    try std.testing.expectEqualStrings("daikin", manifest.id);
    try std.testing.expectEqual(h.Link.local_poll, manifest.link);
    try std.testing.expectEqual(@as(usize, 0), manifest.matches.len);
    try std.testing.expectEqual(client_mod.supported_kinds.len, manifest.capabilities.len);
    for (manifest.capabilities) |kind| try h.ensureCanonical(h.descriptor(kind));
}

test "init deinit and query flags are idempotent and exact once" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();

    var driver = try localDriver(&harness);
    var second = try localDriver(&harness);
    try std.testing.expect(driver.groupMappingVerified());
    try std.testing.expect(!driver.unverified());
    try std.testing.expect(driver.remoteHvacEnabled());
    try std.testing.expect(!driver.internetDependent());

    driver.deinit();
    driver.deinit();
    var sink = h.Sink{ .observe_fn = noopObserve };
    try std.testing.expectError(error.Cancelled, driver.refresh(&sink));
    second.deinit();
    second.deinit();

    var missing = try Driver.init(&harness.context, fx.localConfig(fx.settings_local_no_mapping));
    defer missing.deinit();
    try std.testing.expect(missing.unverified());
    try std.testing.expect(!missing.remoteHvacEnabled());
}

test "refresh emits measured temperature mode target and fan with quality" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();

    try harness.transport.script(fx.local_get_model, 200, fx.model_info_local);
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_get_sensor, 200, fx.sensor_21_5);

    var sink = fx.RecordingSink.init(std.testing.allocator, manifest.capabilities);
    defer sink.deinit();
    var handle = sink.asSink();
    try driver.refresh(&handle);

    const temperature = sink.find(.temperature).?;
    try std.testing.expectEqual(@as(i64, 215), temperature.value.integer);
    try std.testing.expectEqual(h.Quality.confirmed, temperature.quality);
    try std.testing.expectEqual(harness.clock.utc_ms, temperature.observed_utc_ms);
    try std.testing.expectEqualStrings("heat", sink.find(.climate_mode).?.value.symbol);
    try std.testing.expectEqual(@as(i64, 220), sink.find(.target_temperature).?.value.integer);
    try std.testing.expectEqualStrings("auto", sink.find(.fan_mode).?.value.symbol);
    try std.testing.expectEqual(@as(usize, 4), sink.observations.items.len);

    // Heat mode alone does not prove the compressor is running. An absent
    // active field stays unknown; an explicit zero stays false.
    try std.testing.expect(driver.lastActiveHeating() == null or driver.lastActiveHeating() == false);
    harness.transport.clearReplies();
    try harness.transport.script(fx.local_get_model, 200, fx.model_info_local);
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat_active);
    try harness.transport.script(fx.local_get_sensor, 200, fx.sensor_21_5);
    try driver.refresh(&handle);
    try std.testing.expectEqual(@as(?bool, true), driver.lastActiveHeating());
}

test "missing measured temperature remains absent instead of zero" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();

    try harness.transport.script(fx.local_get_model, 200, fx.model_info_local);
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_get_sensor, 200, fx.sensor_unavailable);
    var sink = fx.RecordingSink.init(std.testing.allocator, manifest.capabilities);
    defer sink.deinit();
    var handle = sink.asSink();
    try driver.refresh(&handle);
    try std.testing.expectEqual(@as(usize, 0), sink.count(.temperature));
    try std.testing.expectEqual(@as(usize, 3), sink.observations.items.len);
}

test "enumerate stages device and capabilities only after identity verification" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();

    try harness.transport.script(fx.local_get_model, 200, fx.model_info_local);
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, manifest.capabilities);
    defer inventory.deinit();
    inventory.begin();
    var handle = inventory.asInventory();
    try driver.enumerate(&handle);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 1), inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings(fx.external_id, inventory.committed_devices.items[0].external_id);
    try std.testing.expectEqual(manifest.capabilities.len, inventory.committed_caps.items.len);
    for (manifest.capabilities) |kind| {
        try std.testing.expect(inventory.hasCapability(fx.external_id, "main", kind));
    }

    // A changed device identity fails closed and keeps the committed inventory.
    inventory.begin();
    var bad_handle = inventory.asInventory();
    harness.transport.clearReplies();
    try harness.transport.script(fx.local_get_model, 200, fx.model_info_wrong_firmware);
    try std.testing.expectError(error.InvalidResponse, driver.enumerate(&bad_handle));
    inventory.rollback();
    try std.testing.expectEqual(@as(usize, 1), inventory.committed_devices.items.len);
}

test "one click heat uses approved setpoint and combined write preserves fields" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();
    const mono = harness.clock.mono_ms;

    // Populate the last valid approved setpoint with a separate target write.
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_set_control, 200, fx.write_ok);
    try harness.transport.script(fx.local_get_control, 200, fx.control_after_target_23);
    try std.testing.expectEqual(h.Delivery.submitted, try driver.execute(targetCmd(230, mono + 5_000)));
    try std.testing.expectEqual(@as(?i64, 230), driver.client.lastValidSetpoint());
    try std.testing.expectEqual(h.Quality.confirmed, driver.client.lastReadbackQuality());
    try std.testing.expectEqualStrings(fx.expected_combined_heat_23_body, harness.transport.lastRequestFor(fx.local_set_control).?.body);

    // One-click Heat uses that approved setpoint and confirms mode + target.
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_get_group, 200, fx.group_heat_off);
    try harness.transport.script(fx.local_set_control, 200, fx.write_ok);
    try harness.transport.script(fx.local_get_control, 200, fx.control_after_heat_23);
    try std.testing.expectEqual(h.Delivery.submitted, try driver.execute(modeCmd("heat", mono + 5_000)));
    try std.testing.expectEqualStrings(fx.expected_combined_heat_23_body, harness.transport.lastRequestFor(fx.local_set_control).?.body);
    try std.testing.expectEqual(h.Quality.confirmed, driver.client.lastReadbackQuality());

    // Off is the unit's own standby command and preserves the target.
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_get_group, 200, fx.group_heat_off);
    try harness.transport.script(fx.local_set_control, 200, fx.write_ok);
    try harness.transport.script(fx.local_get_control, 200, fx.control_after_off);
    try std.testing.expectEqual(h.Delivery.submitted, try driver.execute(modeCmd("off", mono + 5_000)));
    try std.testing.expectEqualStrings(fx.expected_combined_off_body, harness.transport.lastRequestFor(fx.local_set_control).?.body);
}

test "heat without an approved setpoint is rejected before any write" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();

    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_get_group, 200, fx.group_heat_off);
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(modeCmd("heat", harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCountFor(fx.local_set_control));
    try std.testing.expect(harness.logger.contains("valid approved setpoint"));
}


test "fan mode absolute write preserves unrelated fields" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();

    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_set_control, 200, fx.write_ok);
    try harness.transport.script(fx.local_get_control, 200, fx.control_after_fan_low);
    try std.testing.expectEqual(h.Delivery.submitted, try driver.execute(fanCmd("low", harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqualStrings(fx.expected_combined_fan_low_body, harness.transport.lastRequestFor(fx.local_set_control).?.body);
    try std.testing.expectEqual(h.Quality.confirmed, driver.client.lastReadbackQuality());

    try std.testing.expectError(error.InvalidConfig, driver.execute(fanCmd("turbo", harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCountFor(fx.local_set_control));
}
test "target temperature bounds and unsupported climate values fail closed" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();
    const mono = harness.clock.mono_ms;

    const outside_local = targetCmd(150, mono + 5_000);
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(outside_local));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());

    const outside_catalog = targetCmd(40, mono + 5_000);
    try std.testing.expectError(error.InvalidConfig, driver.execute(outside_catalog));
    const oversized = targetCmd(400, mono + 5_000);
    try std.testing.expectError(error.InvalidConfig, driver.execute(oversized));
    const bad_step = targetCmd(223, mono + 5_000);
    try std.testing.expectError(error.InvalidConfig, driver.execute(bad_step));

    try std.testing.expectError(error.Unsupported, driver.execute(modeCmd("cool", mono + 5_000)));
    try std.testing.expectError(error.Unsupported, driver.execute(modeCmd("auto", mono + 5_000)));
    try std.testing.expectError(error.InvalidConfig, driver.execute(.{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = fx.external_id, .endpoint = "main", .kind = .climate_mode },
        .value = .{ .boolean = true },
        .deadline_mono_ms = mono + 5_000,
    }));
    try std.testing.expectError(error.Unsupported, driver.execute(.{
        .command_id = std.mem.zeroes([16]u8),
        .key = .{ .external_device = fx.external_id, .endpoint = "main", .kind = .power },
        .value = .{ .boolean = false },
        .deadline_mono_ms = mono + 5_000,
    }));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
}

test "conflicting multi split modes identify the room without switching it" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();

    // Populate an approved setpoint first.
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_set_control, 200, fx.write_ok);
    try harness.transport.script(fx.local_get_control, 200, fx.control_after_target_23);
    _ = try driver.execute(targetCmd(230, harness.clock.mono_ms + 5_000));
    const writes_before = harness.transport.requestCountFor(fx.local_set_control);

    try harness.transport.script(fx.local_get_control, 200, fx.control_off);
    try harness.transport.script(fx.local_get_group, 200, fx.group_heat_cool);
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(modeCmd("heat", harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqualStrings(fx.other_room, driver.lastConflictRoom());
    try std.testing.expectEqualStrings(fx.outdoor_group, driver.client.lastConflictGroup());
    try std.testing.expect(harness.logger.contains("multi-split mode conflict"));
    try std.testing.expect(!harness.logger.contains(fx.other_room));
    try std.testing.expectEqual(writes_before, harness.transport.requestCountFor(fx.local_set_control));

    // The same check applies when the requested mode is off and another room
    // is actively heating; no other unit is switched implicitly.
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_get_group, 200, fx.group_living_off_heat);
    const before = harness.transport.requestCountFor(fx.local_set_control);
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(modeCmd("off", harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(before, harness.transport.requestCountFor(fx.local_set_control));
}

test "missing group mapping leaves remote HVAC unverified" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try Driver.init(&harness.context, fx.localConfig(fx.settings_local_no_mapping));
    defer driver.deinit();

    try std.testing.expect(driver.unverified());
    try std.testing.expect(!driver.remoteHvacEnabled());
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(modeCmd("heat", harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
    try std.testing.expect(harness.logger.contains("group mapping unverified"));
}

test "protection and controller lockouts are respected and explained separately" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();

    try harness.transport.script(fx.local_get_control, 200, fx.control_protection_defrost);
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(targetCmd(220, harness.clock.mono_ms + 5_000)));
    try std.testing.expect(harness.logger.contains("defrost"));
    try std.testing.expect(!harness.logger.contains("lockout"));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCountFor(fx.local_set_control));

    harness.logger.clear();
    harness.transport.clearReplies();
    try harness.transport.script(fx.local_get_control, 200, fx.control_lockout);
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(modeCmd("off", harness.clock.mono_ms + 5_000)));
    try std.testing.expect(harness.logger.contains("controller lockout"));
    try std.testing.expect(!harness.logger.contains("defrost"));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCountFor(fx.local_set_control));
}

test "readback confirms or stays unknown and timeout never replays" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();
    const mono = harness.clock.mono_ms;

    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_get_group, 200, fx.group_heat_off);
    try harness.transport.script(fx.local_set_control, 200, fx.write_ok);
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try std.testing.expectEqual(h.Delivery.uncertain, try driver.execute(modeCmd("off", mono + 5_000)));
    try std.testing.expectEqual(h.Quality.unknown, driver.client.lastReadbackQuality());
    try std.testing.expect(harness.logger.contains("readback mismatch"));

    // A timeout after a possible write is uncertain and is never replayed.
    harness.transport.clearReplies();
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_get_group, 200, fx.group_heat_off);
    try harness.transport.scriptError(fx.local_set_control, error.Timeout);
    const writes_before = harness.transport.requestCountFor(fx.local_set_control);
    try std.testing.expectEqual(h.Delivery.uncertain, try driver.execute(modeCmd("off", harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(writes_before + 1, harness.transport.requestCountFor(fx.local_set_control));
    try std.testing.expect(harness.logger.contains("not replayed"));

    // A read failure before any write is an ordinary read error.
    harness.transport.clearReplies();
    try harness.transport.scriptError(fx.local_get_control, error.Timeout);
    try std.testing.expectError(error.Timeout, driver.execute(modeCmd("off", harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(writes_before + 1, harness.transport.requestCountFor(fx.local_set_control));
}

test "ONECTA requires the configured bearer on reads and writes and never sends it over LAN" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var config = fx.cloudConfig(fx.settings_cloud);
    try std.testing.expectError(error.Unauthorized, Driver.init(&harness.context, config));
    try harness.secrets.put(fx.secret_scope, fx.cloud_secret_key, "bad\r\nX-Injected: value");
    try std.testing.expectError(error.Unauthorized, Driver.init(&harness.context, config));

    const token = "second-account-credential";
    const key = fx.cloud_secret_key ++ "-1234abcd";
    config.secret = .{ .scope = fx.secret_scope, .key = key };
    try harness.secrets.put(fx.secret_scope, key, token);
    harness.transport.expected_authorization = "Bearer " ++ token;
    var response: h.TransportResponse = undefined;
    try std.testing.expectError(error.Unauthorized, harness.context.transport.send(.{ .key = fx.cloud_get_model }, &response));
    try std.testing.expectError(error.Unauthorized, harness.context.transport.send(.{
        .key = fx.cloud_put_temperature,
        .headers = &.{.{ .name = "Authorization", .value = "Bearer wrong-token" }},
    }, &response));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());

    var cloud = try Driver.init(&harness.context, config);
    defer cloud.deinit();
    try harness.transport.script(fx.cloud_get_model, 200, fx.model_info_cloud);
    try harness.transport.script(fx.cloud_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.cloud_get_sensor, 200, fx.sensor_21_5);
    var sink = fx.RecordingSink.init(std.testing.allocator, manifest.capabilities);
    defer sink.deinit();
    var handle = sink.asSink();
    try cloud.refresh(&handle);
    try std.testing.expectEqual(@as(i64, 215), sink.find(.temperature).?.value.integer);
    try harness.transport.script(fx.cloud_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.cloud_put_temperature, 200, fx.write_ok);
    try harness.transport.script(fx.cloud_get_control, 200, fx.control_after_target_23);
    try std.testing.expectEqual(h.Delivery.submitted, try cloud.execute(cloudTargetCmd(230, harness.clock.mono_ms + 5_000)));

    const secret_reads = harness.secrets.get_calls;
    var local = try localDriver(&harness);
    defer local.deinit();
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_set_control, 200, fx.write_ok);
    try harness.transport.script(fx.local_get_control, 200, fx.control_after_target_23);
    try std.testing.expectEqual(h.Delivery.submitted, try local.execute(targetCmd(230, harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(secret_reads, harness.secrets.get_calls);
    try std.testing.expect(!harness.logger.contains(token));
}

test "cloud only model is Internet dependent and separate writes surface partial failure" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try harness.secrets.put(fx.secret_scope, fx.cloud_secret_key, fx.cloud_token);

    var driver = try Driver.init(&harness.context, fx.cloudConfig(fx.settings_cloud));
    defer driver.deinit();
    try std.testing.expect(driver.internetDependent());
    try std.testing.expect(driver.groupMappingVerified());

    // Populate the approved setpoint with a separate cloud target write.
    try harness.transport.script(fx.cloud_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.cloud_put_temperature, 200, fx.write_ok);
    try harness.transport.script(fx.cloud_get_control, 200, fx.control_after_target_23);
    try std.testing.expectEqual(h.Delivery.submitted, try driver.execute(cloudTargetCmd(230, harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(@as(?i64, 230), driver.client.lastValidSetpoint());
    const temp_writes_before = harness.transport.requestCountFor(fx.cloud_put_temperature);

    // One-click Heat performs two serialized writes. A failure after the
    // first accepted step is surfaced as partial uncertainty, not replayed.
    try harness.transport.script(fx.cloud_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.cloud_get_group, 200, fx.cloud_group_heat_off);
    try harness.transport.script(fx.cloud_put_mode, 200, fx.write_ok);
    try harness.transport.script(fx.cloud_put_temperature, 400, fx.write_ng);
    try std.testing.expectEqual(h.Delivery.uncertain, try driver.execute(cloudModeCmd("heat", harness.clock.mono_ms + 5_000)));
    try std.testing.expect(driver.lastPartialFailure());
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCountFor(fx.cloud_put_mode));
    try std.testing.expectEqual(temp_writes_before + 1, harness.transport.requestCountFor(fx.cloud_put_temperature));
    try std.testing.expect(harness.logger.contains("partial failure"));

    for ([_]h.DriverError{ error.Cancelled, error.OutOfMemory, error.Unauthorized }) |failure| {
        const prior_mode = harness.transport.requestCountFor(fx.cloud_put_mode);
        const prior_temp = harness.transport.requestCountFor(fx.cloud_put_temperature);
        try harness.transport.script(fx.cloud_get_control, 200, fx.control_heat);
        try harness.transport.script(fx.cloud_get_group, 200, fx.cloud_group_heat_off);
        try harness.transport.script(fx.cloud_put_mode, 200, fx.write_ok);
        try harness.transport.scriptError(fx.cloud_put_temperature, failure);
        try std.testing.expectEqual(h.Delivery.uncertain, try driver.execute(cloudModeCmd("heat", harness.clock.mono_ms + 5_000)));
        try std.testing.expect(driver.lastPartialFailure());
        try std.testing.expectEqual(prior_mode + 1, harness.transport.requestCountFor(fx.cloud_put_mode));
        try std.testing.expectEqual(prior_temp + 1, harness.transport.requestCountFor(fx.cloud_put_temperature));
    }
    const prior_auth = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, driver.execute(cloudModeCmd("heat", harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(prior_auth, harness.transport.requestCount());

    // Without explicit consent the cloud-only model cannot be instantiated.
    var denied = fx.Harness{};
    denied.init(std.testing.allocator);
    defer denied.deinit();
    try std.testing.expectError(error.InvalidConfig, Driver.init(&denied.context, fx.cloudConfig(fx.settings_cloud_no_consent)));
}

test "denied write and malformed status fail without retry" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var driver = try localDriver(&harness);
    defer driver.deinit();

    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_set_control, 400, fx.write_ng);
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(targetCmd(220, harness.clock.mono_ms + 5_000)));
    const writes_before = harness.transport.requestCountFor(fx.local_set_control);
    try std.testing.expectEqual(@as(usize, 1), writes_before);

    harness.transport.clearReplies();
    try harness.transport.script(fx.local_get_control, 200, fx.control_heat);
    try harness.transport.script(fx.local_set_control, 200, fx.write_malformed);
    try std.testing.expectEqual(h.Delivery.uncertain, try driver.execute(targetCmd(220, harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(writes_before + 1, harness.transport.requestCountFor(fx.local_set_control));
}

fn noopObserve(_: *anyopaque, _: h.Key, _: h.Value, _: h.Quality, _: u64) h.DriverError!void {}
