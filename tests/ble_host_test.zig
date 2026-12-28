const std = @import("std");
const h = @import("home");
const ble = @import("ble_host");
const fx = @import("ble_fixtures");
const codec = ble.codec_public;

const battery_uuid = codec.battery_service_uuid;
const battery_char_uuid = codec.battery_level_uuid;
const custom_service_uuid = codec.parseUuid("0000fff0-0000-1000-8000-00805f9b34fb").?;
const custom_char_uuid = codec.parseUuid("0000fff1-0000-1000-8000-00805f9b34fb").?;

const TestContext = struct {
    allocator: std.mem.Allocator,
    reports: std.ArrayListUnmanaged(RecordedReport) = .empty,
    gatt: std.ArrayListUnmanaged(RecordedGatt) = .empty,
    adapter_statuses: std.ArrayListUnmanaged(ble.AdapterStatus) = .empty,
    endpoint_statuses: std.ArrayListUnmanaged(ble.EndpointStatus) = .empty,
    freshness_count: usize = 0,

    const RecordedReport = struct {
        driver_index: usize,
        address: [17]u8,
        address_type: h.BleAddressType,
        first_uuid: [16]u8,
        uuid_count: usize,
        service_data_count: usize,
        company_id: u16,
        company_data: [32]u8,
        company_len: usize,
        rssi: ?i8,
        last_seen: u64,
        verified: bool,
        raw_address_sensitive: bool,
        endpoint_set: bool,
        selection_required: bool,
        selected_driver_index: ?usize,
        match_count: usize,
    };

    const RecordedGatt = struct {
        driver_index: usize,
        service_uuid: [16]u8,
        characteristic_uuid: [16]u8,
        value: [32]u8,
        value_len: usize,
        receipt: u64,
        fresh: bool,
    };

    fn init(allocator: std.mem.Allocator) TestContext {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *TestContext) void {
        self.reports.deinit(self.allocator);
        self.gatt.deinit(self.allocator);
        for (self.adapter_statuses.items) |status| {
            self.allocator.free(@constCast(status.adapter_id));
        }
        self.adapter_statuses.deinit(self.allocator);
        for (self.endpoint_statuses.items) |status| {
            self.allocator.free(@constCast(status.endpoint));
            self.allocator.free(@constCast(status.integration_id));
            self.allocator.free(@constCast(status.external_device));
        }
        self.endpoint_statuses.deinit(self.allocator);
    }

    fn hooks(self: *TestContext) ble.Hooks {
        return .{
            .context = self,
            .on_report = onReport,
            .on_gatt_value = onGattValue,
            .on_freshness = onFreshness,
            .on_adapter_status = onAdapterStatus,
            .on_endpoint_status = onEndpointStatus,
        };
    }

    fn onReport(ctx: ?*anyopaque, delivery: ble.ReportDelivery) h.DriverError!void {
        const self: *TestContext = @ptrCast(@alignCast(ctx.?));
        var recorded = RecordedReport{
            .driver_index = if (delivery.selected) |selected| selected.driver_index else if (delivery.matches.len > 0) delivery.matches[0].driver_index else 0,
            .address = std.mem.zeroes([17]u8),
            .address_type = delivery.report.address_type,
            .first_uuid = std.mem.zeroes([16]u8),
            .uuid_count = delivery.report.service_uuids.len,
            .service_data_count = delivery.report.service_data.len,
            .company_id = 0,
            .company_data = std.mem.zeroes([32]u8),
            .company_len = 0,
            .rssi = delivery.report.rssi,
            .last_seen = delivery.report.last_seen_mono_ms,
            .verified = delivery.meta.verified,
            .raw_address_sensitive = delivery.meta.raw_address_sensitive,
            .endpoint_set = delivery.endpoint != null,
            .selection_required = delivery.selection_required,
            .selected_driver_index = if (delivery.selected) |selected| selected.driver_index else null,
            .match_count = delivery.matches.len,
        };
        if (delivery.report.address.len == 17) {
            @memcpy(recorded.address[0..17], delivery.report.address);
        }
        if (delivery.report.service_uuids.len > 0) recorded.first_uuid = delivery.report.service_uuids[0];
        if (delivery.report.manufacturer_records.len > 0) {
            const record = delivery.report.manufacturer_records[0];
            recorded.company_id = record.company_id;
            recorded.company_len = @min(record.data.len, recorded.company_data.len);
            @memcpy(recorded.company_data[0..recorded.company_len], record.data[0..recorded.company_len]);
        }
        self.reports.append(self.allocator, recorded) catch return error.OutOfMemory;
    }

    fn onGattValue(ctx: ?*anyopaque, delivery: ble.GattDelivery) h.DriverError!void {
        const self: *TestContext = @ptrCast(@alignCast(ctx.?));
        var recorded = RecordedGatt{
            .driver_index = delivery.driver_index,
            .service_uuid = delivery.value.service_uuid,
            .characteristic_uuid = delivery.value.characteristic_uuid,
            .value = std.mem.zeroes([32]u8),
            .value_len = @min(delivery.value.value.len, 32),
            .receipt = delivery.value.receipt_mono_ms,
            .fresh = delivery.fresh,
        };
        @memcpy(recorded.value[0..recorded.value_len], delivery.value.value[0..recorded.value_len]);
        self.gatt.append(self.allocator, recorded) catch return error.OutOfMemory;
    }

    fn onFreshness(ctx: ?*anyopaque, event: ble.FreshnessEvent) void {
        _ = event;
        const self: *TestContext = @ptrCast(@alignCast(ctx.?));
        self.freshness_count += 1;
    }

    fn onAdapterStatus(ctx: ?*anyopaque, status: ble.AdapterStatus) void {
        const self: *TestContext = @ptrCast(@alignCast(ctx.?));
        var copy = status;
        copy.adapter_id = self.allocator.dupe(u8, status.adapter_id) catch return;
        self.adapter_statuses.append(self.allocator, copy) catch {
            self.allocator.free(@constCast(copy.adapter_id));
        };
    }

    fn onEndpointStatus(ctx: ?*anyopaque, status: ble.EndpointStatus) void {
        const self: *TestContext = @ptrCast(@alignCast(ctx.?));
        var copy = status;
        copy.endpoint = self.allocator.dupe(u8, status.endpoint) catch return;
        copy.integration_id = self.allocator.dupe(u8, status.integration_id) catch {
            self.allocator.free(@constCast(copy.endpoint));
            return;
        };
        copy.external_device = self.allocator.dupe(u8, status.external_device) catch {
            self.allocator.free(@constCast(copy.endpoint));
            self.allocator.free(@constCast(copy.integration_id));
            return;
        };
        self.endpoint_statuses.append(self.allocator, copy) catch {
            self.allocator.free(@constCast(copy.endpoint));
            self.allocator.free(@constCast(copy.integration_id));
            self.allocator.free(@constCast(copy.external_device));
        };
    }

    fn lastEndpointState(self: *const TestContext, endpoint: []const u8) ?ble.EndpointState {
        var index = self.endpoint_statuses.items.len;
        while (index > 0) {
            index -= 1;
            if (std.mem.eql(u8, self.endpoint_statuses.items[index].endpoint, endpoint)) return self.endpoint_statuses.items[index].state;
        }
        return null;
    }
};

const battery_matcher = [_]ble.BleIndexEntry{
    .{
        .service_uuid = battery_uuid,
        .company_id = null,
        .manufacturer_prefix = &.{},
        .driver_id = "battery_driver",
        .driver_index = 0,
    },
};

const mixed_matchers = [_]ble.BleIndexEntry{
    .{
        .service_uuid = battery_uuid,
        .company_id = null,
        .manufacturer_prefix = &.{},
        .driver_id = "battery_driver",
        .driver_index = 0,
    },
    .{
        .service_uuid = null,
        .company_id = 0x1234,
        .manufacturer_prefix = &.{},
        .driver_id = "manufacturer_driver",
        .driver_index = 1,
    },
};

const test_manufacturer_records = [_]fx.ManufacturerFixture{
    .{ .company_id = 0x5678, .data = &[_]u8{0x01} },
};

const vendor_records = [_]fx.ManufacturerFixture{.{ .company_id = 0x1234, .data = "acme-01" }};
const other_vendor_records = [_]fx.ManufacturerFixture{.{ .company_id = 0x5678, .data = "acme-01" }};

fn startHost(fake: *fx.FakeBlueZ, host: *ble.Host, clock: *h.Clock) void {
    _ = fake;
    host.start(clock.mono_ms);
    host.tick(clock.mono_ms);
    host.tick(clock.mono_ms);
}

const test_value_bytes = blk: {
    var table: [256][1]u8 = undefined;
    for (0..256) |index| table[index][0] = @intCast(index);
    break :blk table;
};

fn addBatteryDeviceWithValue(fake: *fx.FakeBlueZ, device_path: []const u8, address: []const u8, service_path: []const u8, char_path: []const u8, paired: bool, connected: bool, resolved: bool, value: u8) !void {
    try fake.addBatteryPeripheral(device_path, address, service_path, char_path, paired, connected, resolved);
    _ = try fake.putProperty(char_path, "org.bluez.GattCharacteristic1", "Value", .{ .byte_array = &test_value_bytes[value] });
}

test "host connects to fake BlueZ, starts owned LE discovery and reports adapter status" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);

    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 1000, .utc_ms = 2_000 };
    var host = try ble.Host.init(allocator, .{
        .selected_adapters = &.{"hci0"},
        .clock = &clock,
    }, &battery_matcher, fake.asBus(), ctx.hooks());
    host.start(clock.mono_ms);
    host.tick(clock.mono_ms);
    host.tick(clock.mono_ms);

    const status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.scanning, status.state);
    try std.testing.expect(status.active_scan_used);
    try std.testing.expect(status.scan_started_by_us);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartDiscovery"));
    try std.testing.expect(fake.filter_body != null);
    var decoded = try fx.decodeFilterBody(allocator, fake.filter_body.?);
    defer decoded.deinit();
    try std.testing.expectEqualStrings("le", decoded.transport.?);
    try std.testing.expectEqual(@as(?bool, true), decoded.duplicate_data);
    try std.testing.expectEqual(@as(?bool, false), decoded.discoverable);

    host.tick(clock.mono_ms + 50);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartDiscovery"));
    host.deinit();
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StopDiscovery"));
}

test "failed Hello or AddMatch closes the bus session and retries the complete handshake" {
    const allocator = std.testing.allocator;
    for ([_]bool{ true, false }) |fail_hello| {
        var fake = fx.FakeBlueZ.init(allocator);
        defer fake.deinit();
        try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
        const denied = "org.freedesktop.DBus.Error.AccessDenied";
        if (fail_hello) fake.hello_error = denied else fake.add_match_error = denied;
        var ctx = TestContext.init(allocator);
        defer ctx.deinit();
        var clock = h.Clock{ .mono_ms = 100 };
        var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
        defer host.deinit();
        startHost(&fake, &host, &clock);
        try std.testing.expect(!fake.bus_connected);
        try std.testing.expectEqual(ble.DisabledReason.unauthorized, host.bleStatus().reason);
        try std.testing.expectEqual(@as(usize, 1), fake.countCalls("Hello"));
        try std.testing.expectEqual(@as(usize, if (fail_hello) 0 else 1), fake.countCalls("AddMatch"));
        try std.testing.expectEqual(@as(usize, 0), fake.countCalls("GetManagedObjects"));
        try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StartDiscovery"));

        fake.hello_error = null;
        fake.add_match_error = null;
        clock.mono_ms += 1_000;
        host.tick(clock.mono_ms);
        try std.testing.expect(host.isBluezAvailable());
        try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Hello"));
        try std.testing.expectEqual(@as(usize, if (fail_hello) 4 else 5), fake.countCalls("AddMatch"));
        try std.testing.expectEqual(@as(usize, 1), fake.countCalls("GetManagedObjects"));
        try std.testing.expectEqual(ble.AdapterState.scanning, host.adapterStatus("hci0").?.state);
    }
}

test "adapter absent reports reason and recovers when adapter appears" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);

    var status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.absent, status.state);
    try std.testing.expectEqual(ble.DisabledReason.adapter_absent, status.reason);
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StartDiscovery"));

    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try fake.emitInterfacesAdded(fx.Fixtures.adapter_path, "org.bluez.Adapter1", &fx.Fixtures.adapter_ready_props);
    host.tick(clock.mono_ms);
    status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.scanning, status.state);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartDiscovery"));
}

test "adapter blocked disables only BLE and recovers on property change" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, true);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    var status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.blocked, status.state);
    try std.testing.expectEqual(ble.DisabledReason.adapter_blocked, status.reason);
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StartDiscovery"));

    try fake.emitAdapterProperties(fx.Fixtures.adapter_path, &fx.Fixtures.adapter_blocked_cleared);
    host.tick(clock.mono_ms);
    status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.scanning, status.state);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartDiscovery"));
}

test "adapter unauthorized disables BLE and retries on recovery" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    fake.revoke_permissions = true;
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    var status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.unauthorized, status.state);
    try std.testing.expectEqual(ble.DisabledReason.unauthorized, status.reason);
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StartDiscovery"));
    try std.testing.expect(host.statsSnapshot().adapter_start_denied >= 1);

    fake.revoke_permissions = false;
    clock.mono_ms += 1001;
    host.tick(clock.mono_ms);
    status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.scanning, status.state);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartDiscovery"));
}

test "external discovery session is observed but never stopped by this host" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    fake.scanning = true;
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    startHost(&fake, &host, &clock);
    const status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.ready, status.state);
    try std.testing.expect(!status.scan_started_by_us);
    try std.testing.expect(!status.active_scan_used);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartDiscovery"));

    host.stopScan(clock.mono_ms);
    host.tick(clock.mono_ms);
    host.deinit();
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StopDiscovery"));
    try std.testing.expect(fake.scanning);
}

test "local matcher rechecks every report despite merged BlueZ filters" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    const fixture_a = fx.makeDeviceFixture(fx.Fixtures.address_a, "public", false, false, false, &fx.Fixtures.battery_uuid_list, &[_]fx.ManufacturerFixture{}, &[_]fx.ServiceDataFixture{}, -55, "Battery");
    try fake.putObject(fx.Fixtures.device_path_a, "org.bluez.Device1", fixture_a.slice());
    const fixture_b = fx.makeDeviceFixture(fx.Fixtures.address_b, "random", false, false, false, &[_][]const u8{}, &fx.Fixtures.button_a, &[_]fx.ServiceDataFixture{}, -70, "Other");
    try fake.putObject(fx.Fixtures.device_path_b, "org.bluez.Device1", fixture_b.slice());

    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items[0].uuid_count);
    try std.testing.expect(host.statsSnapshot().reports_unmatched >= 1);

    // BlueZ may deliver an unmatched report because another client widened its filter.
    const changed = [_]fx.PropertyEntry{.{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &fx.Fixtures.button_b } }};
    try fake.emitDeviceProperties(fx.Fixtures.device_path_b, &changed, &.{});
    host.tick(clock.mono_ms + 10);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);
    try std.testing.expect(host.statsSnapshot().reports_unmatched >= 1);
}

test "partial advertisements preserve identity payload, dedup unchanged reports and keep button edges" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    const fixture = fx.makeDeviceFixture(fx.Fixtures.address_a, "random", false, false, false, &fx.Fixtures.battery_uuid_list, &fx.Fixtures.button_a, &fx.Fixtures.service_data_fixture, -60, "Button");
    try fake.putObject(fx.Fixtures.device_path_a, "org.bluez.Device1", fixture.slice());

    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 1000, .utc_ms = 2000 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &mixed_matchers, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);
    try std.testing.expectEqual(@as(u8, 0x01), ctx.reports.items[0].company_data[0]);
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items[0].uuid_count);
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items[0].service_data_count);
    try std.testing.expect(ctx.reports.items[0].match_count >= 1);

    clock.mono_ms = 2000;
    const button_b = [_]fx.PropertyEntry{.{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &fx.Fixtures.button_b } }};
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &button_b, &.{});
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 2), ctx.reports.items.len);
    try std.testing.expectEqual(@as(u8, 0x02), ctx.reports.items[1].company_data[0]);
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items[1].uuid_count);
    try std.testing.expectEqual(@as(u64, 2000), ctx.reports.items[1].last_seen);

    // RSSI-only change updates freshness without emitting duplicate state.
    clock.mono_ms = 2100;
    const rssi_change = [_]fx.PropertyEntry{.{ .key = "RSSI", .value = .{ .int16 = -70 } }};
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &rssi_change, &.{});
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 2), ctx.reports.items.len);
    try std.testing.expectEqual(@as(usize, 1), ctx.freshness_count);
    try std.testing.expectEqual(@as(?u64, 2100), host.deviceLastSeen(fx.Fixtures.device_path_a));

    // Identical manufacturer data is deduplicated for state.
    clock.mono_ms = 2200;
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &button_b, &.{});
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 2), ctx.reports.items.len);
    try std.testing.expectEqual(@as(usize, 2), ctx.freshness_count);
    try std.testing.expect(host.statsSnapshot().duplicate_reports >= 2);

    // B -> A is a genuine edge and must not be coalesced.
    clock.mono_ms = 2300;
    const button_a = [_]fx.PropertyEntry{.{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &fx.Fixtures.button_a } }};
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &button_a, &.{});
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 3), ctx.reports.items.len);
    try std.testing.expectEqual(@as(u8, 0x01), ctx.reports.items[2].company_data[0]);
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items[2].uuid_count);

    // Invalidated properties remove only that field from the same identity while
    // preserving the service UUID list.
    clock.mono_ms = 2400;
    try fake.emitPropertiesChanged(fx.Fixtures.device_path_a, "org.bluez.Device1", &.{}, &.{"ManufacturerData"});
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 4), ctx.reports.items.len);
    try std.testing.expectEqual(@as(usize, 0), ctx.reports.items[3].company_len);
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items[3].uuid_count);
}

test "address change on a reused object path drops stale payload" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    const fixture = fx.makeDeviceFixture(fx.Fixtures.address_a, "public", false, false, false, &fx.Fixtures.battery_uuid_list, &fx.Fixtures.button_a, &fx.Fixtures.service_data_fixture, -60, "Device");
    try fake.putObject(fx.Fixtures.device_path_a, "org.bluez.Device1", fixture.slice());
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);

    const address_change = [_]fx.PropertyEntry{
        .{ .key = "Address", .value = .{ .string = fx.Fixtures.address_b } },
        .{ .key = "AddressType", .value = .{ .string = "random" } },
    };
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &address_change, &.{});
    host.tick(clock.mono_ms + 10);
    _ = host.drainCallbacks();
    // The payload from the previous address is dropped; until the new identity
    // advertises a matching service UUID it is not presented as a battery candidate.
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);

    const fresh_identity = [_]fx.PropertyEntry{
        .{ .key = "UUIDs", .value = .{ .string_array = &fx.Fixtures.battery_uuid_list } },
        .{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &fx.Fixtures.button_b } },
    };
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &fresh_identity, &.{});
    host.tick(clock.mono_ms + 20);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 2), ctx.reports.items.len);
    const last = ctx.reports.items[1];
    try std.testing.expectEqualStrings(fx.Fixtures.address_b, last.address[0..]);
    try std.testing.expectEqual(h.BleAddressType.random, last.address_type);
    try std.testing.expectEqual(@as(usize, 1), last.uuid_count);
    try std.testing.expectEqual(@as(u8, 0x02), last.company_data[0]);
    try std.testing.expectEqual(@as(usize, 0), last.service_data_count);
}

test "malformed and oversized advertisement fields are rejected without corrupting state" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    const fixture = fx.makeDeviceFixture(fx.Fixtures.address_a, "public", false, false, false, &fx.Fixtures.battery_uuid_list, &fx.Fixtures.button_a, &[_]fx.ServiceDataFixture{}, -60, "Sensor");
    try fake.putObject(fx.Fixtures.device_path_a, "org.bluez.Device1", fixture.slice());
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);

    const malformed = [_]fx.PropertyEntry{.{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &fx.Fixtures.invalid_zero_data } }};
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &malformed, &.{});
    host.tick(clock.mono_ms + 1);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);
    try std.testing.expect(host.statsSnapshot().malformed_reports >= 1);

    const oversized = [_]fx.PropertyEntry{.{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &fx.Fixtures.oversized_data } }};
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &oversized, &.{});
    host.tick(clock.mono_ms + 2);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);
    try std.testing.expect(host.statsSnapshot().oversized_fields >= 1);

    var oversized_name_buf: [80]u8 = undefined;
    @memset(&oversized_name_buf, 'x');
    const oversized_name = [_]fx.PropertyEntry{.{ .key = "Name", .value = .{ .string = &oversized_name_buf } }};
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &oversized_name, &.{});
    host.tick(clock.mono_ms + 3);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);
    try std.testing.expect(host.statsSnapshot().oversized_fields >= 2);

    // Malformed raw D-Bus frame does not crash or wedge the host.
    try fake.pushFrame("not-a-dbus-message");
    host.tick(clock.mono_ms + 4);
    try std.testing.expect(host.statsSnapshot().malformed_messages >= 1);

    // Valid update still works after rejected frames.
    const valid = [_]fx.PropertyEntry{.{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &fx.Fixtures.button_b } }};
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &valid, &.{});
    host.tick(clock.mono_ms + 5);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 2), ctx.reports.items.len);
    try std.testing.expectEqual(@as(u8, 0x02), ctx.reports.items[1].company_data[0]);
}

test "matcher index implements AND within an entry and OR across entries; multi match needs local selection" {
    const allocator = std.testing.allocator;
    const entries = [_]ble.BleIndexEntry{
        .{ .service_uuid = battery_uuid, .company_id = 0x1234, .manufacturer_prefix = &[_]u8{0x42}, .driver_id = "sensor", .driver_index = 0 },
        .{ .service_uuid = null, .company_id = 0x5678, .manufacturer_prefix = &[_]u8{0x01}, .driver_id = "button", .driver_index = 1 },
    };
    var index = try ble.Index.init(allocator, &entries);
    defer index.deinit();
    var out: [4]ble.BleIndexEntry = undefined;

    const service_only = h.BleReport{
        .address = fx.Fixtures.address_a,
        .service_uuids = &[_][16]u8{battery_uuid},
        .manufacturer_records = &[_]h.BleManufacturerRecord{},
        .last_seen_mono_ms = 1,
    };
    try std.testing.expectEqual(@as(usize, 0), index.matchReport(service_only, &out).len);

    const wrong_prefix = h.BleReport{
        .address = fx.Fixtures.address_a,
        .service_uuids = &[_][16]u8{battery_uuid},
        .manufacturer_records = &[_]h.BleManufacturerRecord{.{ .company_id = 0x1234, .data = &[_]u8{0x01} }},
        .last_seen_mono_ms = 2,
    };
    try std.testing.expectEqual(@as(usize, 0), index.matchReport(wrong_prefix, &out).len);

    const both_records = [_]h.BleManufacturerRecord{
        .{ .company_id = 0x1234, .data = &[_]u8{ 0x42, 0x01 } },
        .{ .company_id = 0x5678, .data = &[_]u8{0x01} },
    };
    const combined = h.BleReport{
        .address = fx.Fixtures.address_a,
        .service_uuids = &[_][16]u8{battery_uuid},
        .manufacturer_records = &both_records,
        .last_seen_mono_ms = 3,
    };
    const found = index.matchReport(combined, &out);
    try std.testing.expectEqual(@as(usize, 2), found.len);
    try std.testing.expectEqualStrings("sensor", found[0].driver_id);
    try std.testing.expectEqualStrings("button", found[1].driver_id);

    // End-to-end: multiple drivers produce one candidate with explicit local selection and no I/O.
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    const fixture = fx.makeDeviceFixture(fx.Fixtures.address_a, "public", false, false, false, &fx.Fixtures.battery_uuid_list, &fx.Fixtures.button_a, &[_]fx.ServiceDataFixture{}, -50, "Mixed");
    try fake.putObject(fx.Fixtures.device_path_a, "org.bluez.Device1", fixture.slice());
    const host_entries = [_]ble.BleIndexEntry{
        .{ .service_uuid = battery_uuid, .company_id = null, .manufacturer_prefix = &.{}, .driver_id = "battery_driver", .driver_index = 0 },
        .{ .service_uuid = null, .company_id = 0x1234, .manufacturer_prefix = &.{}, .driver_id = "button_driver", .driver_index = 1 },
    };
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &host_entries, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);
    try std.testing.expectEqual(@as(usize, 2), ctx.reports.items[0].match_count);
    try std.testing.expect(ctx.reports.items[0].selection_required);
    try std.testing.expect(ctx.reports.items[0].selected_driver_index == null);
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Connect"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Pair"));
}

test "rotating addresses are never merged automatically and require local reconciliation" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, false, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);
    try std.testing.expect(!ctx.reports.items[0].verified);
    try std.testing.expect(!ctx.reports.items[0].endpoint_set);

    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .local_reconciliation,
        .auto_reconnect = true,
    }, clock.mono_ms);
    const view = host.enrollmentView("battery-a") orelse return error.TestUnexpectedResult;
    try std.testing.expect(!view.verified);
    try std.testing.expect(!host.canTriggerSecurityAction("battery-a"));

    // Device A disappears, device B appears with the same service but a new address.
    try fake.emitInterfacesRemoved(fx.Fixtures.device_path_a, &.{"org.bluez.Device1"});
    fake.removePath(fx.Fixtures.device_path_a);
    fake.removePath(fx.Fixtures.service_path_a);
    fake.removePath(fx.Fixtures.characteristic_path_a);
    host.tick(clock.mono_ms + 1);

    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_b, fx.Fixtures.address_b, fx.Fixtures.service_path_b, fx.Fixtures.characteristic_path_b, false, false, false, 0x55);
    const fixture_b = fx.makeDeviceFixture(fx.Fixtures.address_b, "random", false, false, false, &fx.Fixtures.battery_uuid_list, &[_]fx.ManufacturerFixture{}, &[_]fx.ServiceDataFixture{}, -55, "Rotated");
    try fake.emitInterfacesAdded(fx.Fixtures.device_path_b, "org.bluez.Device1", fixture_b.slice());
    host.tick(clock.mono_ms + 2);
    _ = host.drainCallbacks();
    const rotated = host.enrollmentView("battery-a") orelse return error.TestUnexpectedResult;
    try std.testing.expect(rotated.rotation_pending);
    try std.testing.expectEqual(@as(usize, 1), host.trackedEnrollmentCount());
    try std.testing.expectError(error.Unauthorized, host.connectEndpoint("battery-a", clock.mono_ms + 2));
    try std.testing.expectError(error.Unauthorized, host.reconcileRotation("battery-a", fx.Fixtures.device_path_b, .{ .vendor_id = "missing" }, clock.mono_ms + 2));
    const before_count = fake.countCalls("Connect");
    try host.reconcileRotation("battery-a", fx.Fixtures.device_path_b, .owner_confirmed, clock.mono_ms + 2);
    const after = host.enrollmentView("battery-a") orelse return error.TestUnexpectedResult;
    try std.testing.expect(!after.rotation_pending);
    try std.testing.expectEqual(@as(usize, 1), host.trackedEnrollmentCount());
    try std.testing.expectEqual(before_count, fake.countCalls("Connect"));
    try std.testing.expectError(error.Unauthorized, host.reconcileRotation("battery-a", fx.Fixtures.device_path_b, .owner_confirmed, clock.mono_ms + 3));
    try std.testing.expectEqual(@as(u64, 1), host.statsSnapshot().rotation_reconciliations);
}

test "owner enrollment rejects implicit pairing and failed bonding, and never auto-trusts" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, false, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Connect"));

    try std.testing.expectError(error.Unauthorized, host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
    }, clock.mono_ms));
    try std.testing.expectEqual(@as(usize, 0), host.trackedEnrollmentCount());

    try std.testing.expectError(error.Unsupported, host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .verified_device,
        .verification_token = "owner-ok",
        .trust = true,
    }, clock.mono_ms));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Properties.Set"));

    fake.pair_error = "org.bluez.Error.AuthenticationFailed";
    try std.testing.expectError(error.Unauthorized, host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
        .pair = true,
    }, clock.mono_ms));
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 1), host.statsSnapshot().pair_failures);
    try std.testing.expectEqual(@as(usize, 0), host.trackedEnrollmentCount());
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Properties.Set"));

    fake.pair_error = null;
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
        .pair = true,
        .security = .{ .require_paired = true, .require_encryption = true },
    }, clock.mono_ms);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 1), host.trackedEnrollmentCount());
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Properties.Set"));
    try host.connectEndpoint("battery-a", clock.mono_ms);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Properties.Set"));
}

test "owner bonding still pairs a random device with Paired but no Bonded evidence" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    const path = fx.Fixtures.device_path_a;
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try fake.addBatteryPeripheral(path, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false);
    try std.testing.expect(try fake.putProperty(path, "org.bluez.Device1", "AddressType", .{ .string = "random" }));
    try std.testing.expect(try fake.putProperty(path, "org.bluez.Device1", "Bonded", .{ .boolean = false }));
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    const initial = host.deviceIdentity(path).?;
    try std.testing.expect(initial.paired and !initial.stable());
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Pair"));
    fake.pair_error = "org.bluez.Error.AuthenticationFailed";
    try std.testing.expectError(error.Unauthorized, host.bondForIdentity(path, initial.generation, clock.mono_ms));
    try std.testing.expect(!host.deviceIdentity(path).?.stable());
    fake.pair_error = null;
    const bonded = try host.bondForIdentity(path, initial.generation, clock.mono_ms + 1);
    try std.testing.expect(bonded.stable() and bonded.bonded);
    _ = try host.bondForIdentity(path, initial.generation, clock.mono_ms + 2);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Pair"));
}

test "owner permission pairs only protected GATT services, pins security and drops stale notifications on revocation" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, false, false, false, 75);
    try std.testing.expect(try fake.putProperty(fx.Fixtures.characteristic_path_a, "org.bluez.GattCharacteristic1", "Flags", .{
        .string_array = &.{ "encrypt-authenticated-read", "secure-notify" },
    }));
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    const request = ble.EnrollmentRequest{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .verified_device,
        .verification_token = "owner-ok",
        .pair_if_required = true,
    };
    try host.enroll(request, clock.mono_ms);
    fake.pair_error = "org.bluez.Error.AuthenticationFailed";
    try std.testing.expectError(error.Unauthorized, host.connectEndpoint("battery-a", clock.mono_ms));
    try std.testing.expectEqual(ble.EndpointState.failed, host.enrollmentView("battery-a").?.state);
    host.tick(clock.mono_ms + 100);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("ReadValue"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StartNotify"));
    host.revokeEnrollment("battery-a", clock.mono_ms + 101);
    fake.pair_error = null;
    try host.enroll(request, clock.mono_ms + 102);
    try host.connectEndpoint("battery-a", clock.mono_ms + 102);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Properties.Set"));
    const service = host.bleService();
    var value: h.GattValue = undefined;
    try service.read(.{ .locator = "battery-a" }, battery_uuid, battery_char_uuid, &value);
    try std.testing.expectEqualSlices(u8, &.{75}, value.value);
    try service.subscribe(.{ .locator = "battery-a" }, battery_uuid, battery_char_uuid);
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &test_value_bytes[81]);
    try fake.emitPropertiesChanged(fx.Fixtures.characteristic_path_a, "org.bluez.GattCharacteristic1", &.{}, &.{"Flags"});
    host.tick(clock.mono_ms + 103);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 0), ctx.gatt.items.len);
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &.{.{ .key = "Paired", .value = .{ .boolean = false } }}, &.{});
    host.tick(clock.mono_ms + 104);
    try std.testing.expect(!host.canTriggerSecurityAction("battery-a"));
    try std.testing.expectError(error.Unauthorized, host.connectEndpoint("battery-a", clock.mono_ms + 105));
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("ReadValue"));
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartNotify"));
    try std.testing.expect(host.enrollmentView("battery-a").?.rotation_pending);
    // Neither a reconnect nor a new Flags signal grants permission to pair.
    try fake.emitPropertiesChanged(fx.Fixtures.characteristic_path_a, "org.bluez.GattCharacteristic1", &.{
        .{ .key = "Flags", .value = .{ .string_array = &.{ "secure-read", "secure-notify" } } },
    }, &.{});
    host.tick(clock.mono_ms + 106);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Pair"));
    try host.reconcileRotation("battery-a", fx.Fixtures.device_path_a, .owner_confirmed, clock.mono_ms + 107);
    try host.connectEndpoint("battery-a", clock.mono_ms + 107);
    try std.testing.expectEqual(@as(usize, 3), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("StartNotify"));
    try std.testing.expect(!host.enrollmentView("battery-a").?.rotation_pending);
}

test "a suspended bonded rotation cannot retry against an unpaired public locator without pairing" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    const devices = fx.Fixtures;
    try fake.addAdapter(devices.adapter_path, true, false);
    try fake.addBatteryPeripheral(devices.device_path_a, devices.address_a, devices.service_path_a, devices.characteristic_path_a, true, false, false);
    try fake.addBatteryPeripheral(devices.device_path_b, devices.address_b, devices.service_path_b, devices.characteristic_path_b, false, false, false);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-a",
        .device_path = devices.device_path_a,
        .identity = .bluez_bonded,
    }, clock.mono_ms);
    host.suspendForReconciliation("battery-a", clock.mono_ms + 1);
    fake.pair_error = "org.bluez.Error.AuthenticationFailed";
    try std.testing.expectError(error.Unauthorized, host.reconcileRotation("battery-a", devices.device_path_b, .owner_confirmed, clock.mono_ms + 2));
    try std.testing.expect(host.enrollmentView("battery-a").?.rotation_pending);
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Connect"));
    fake.pair_error = null;
    try host.reconcileRotation("battery-a", devices.device_path_b, .owner_confirmed, clock.mono_ms + 3);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Pair"));
    try std.testing.expect(host.deviceIdentity(devices.device_path_b).?.paired);
    try std.testing.expect(!host.enrollmentView("battery-a").?.rotation_pending);
}

test "a bonded rotation proof cannot substitute an unrelated paired device" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 75);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_b, fx.Fixtures.address_b, fx.Fixtures.service_path_b, fx.Fixtures.characteristic_path_b, true, false, false, 85);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
    }, clock.mono_ms);
    try fake.emitInterfacesRemoved(fx.Fixtures.device_path_a, &.{"org.bluez.Device1"});
    host.tick(clock.mono_ms + 1);
    try std.testing.expectError(error.Unauthorized, host.reconcileRotation("battery-a", fx.Fixtures.device_path_b, .bluez_bonded, clock.mono_ms + 2));
    try std.testing.expect(host.enrollmentView("battery-a").?.rotation_pending);
}

test "encryption downgrade is rejected before connect or GATT access" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, false, false, false, 0x4b);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_b, fx.Fixtures.address_b, fx.Fixtures.service_path_b, fx.Fixtures.characteristic_path_b, false, false, false, 0x4b);
    // Replace device B's battery characteristic with an encryption-required read flag.
    try fake.addCustomCharacteristic(fx.Fixtures.service_path_b, fx.Fixtures.characteristic_path_b, fx.Fixtures.service_uuid_text, fx.Fixtures.characteristic_uuid_text, fx.Fixtures.device_path_b, &fx.Fixtures.encrypted_read_flags, &[_]u8{0x4b});
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();

    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .verified_device,
        .verification_token = "owner-ok",
        .security = .{ .require_paired = true, .require_encryption = true },
    }, clock.mono_ms);
    try std.testing.expectError(error.Unauthorized, host.connectEndpoint("battery-a", clock.mono_ms));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Connect"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("ReadValue"));
    try std.testing.expectEqual(ble.EndpointState.failed, host.enrollmentView("battery-a").?.state);

    // Encrypted characteristic with unpaired device is rejected on read even without global requirement.
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-b",
        .endpoint = "battery-b",
        .device_path = fx.Fixtures.device_path_b,
        .identity = .verified_device,
        .verification_token = "owner-ok",
    }, clock.mono_ms + 1);
    try host.connectEndpoint("battery-b", clock.mono_ms + 1);
    const service = host.bleService();
    var value: h.GattValue = undefined;
    try std.testing.expectError(error.Unauthorized, service.read(.{ .locator = "battery-b" }, battery_uuid, battery_char_uuid, &value));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("ReadValue"));
    try std.testing.expect(host.statsSnapshot().security_rejections >= 1);
}

test "battery reference flow reads, subscribes, handles notifications and projection redaction" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 1000, .utc_ms = 2000 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Connect"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Pair"));
    try std.testing.expect(ctx.reports.items[0].raw_address_sensitive);
    try std.testing.expect(!ctx.reports.items[0].verified);

    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-sensor",
        .endpoint = "battery-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
        .security = .{ .require_paired = true, .require_encryption = true },
    }, clock.mono_ms);
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Connect"));
    try host.connectEndpoint("battery-1", clock.mono_ms);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("Connect"));
    try std.testing.expectEqual(ble.EndpointState.connected, host.enrollmentView("battery-1").?.state);
    try std.testing.expect(host.canTriggerSecurityAction("battery-1"));

    const enrolled_name_change = [_]fx.PropertyEntry{.{ .key = "Name", .value = .{ .string = "Battery Enrolled" } }};
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &enrolled_name_change, &.{});
    host.tick(clock.mono_ms + 5);
    _ = host.drainCallbacks();
    try std.testing.expect(ctx.reports.items.len >= 2);
    try std.testing.expect(ctx.reports.items[ctx.reports.items.len - 1].verified);
    try std.testing.expect(ctx.reports.items[ctx.reports.items.len - 1].endpoint_set);

    const service = host.bleService();
    var value: h.GattValue = undefined;
    clock.mono_ms = 1100;
    try service.read(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid, &value);
    try std.testing.expectEqualStrings("battery-1", value.locator);
    try std.testing.expectEqual(@as(usize, 1), value.value.len);
    try std.testing.expectEqual(@as(u8, 0x4b), value.value[0]);
    try std.testing.expectEqual(@as(u64, 1100), value.receipt_mono_ms);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("ReadValue"));

    try service.subscribe(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid);
    try service.subscribe(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartNotify"));

    const value_50 = [_]u8{0x50};
    clock.mono_ms = 1200;
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &value_50);
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.gatt.items.len);
    try std.testing.expectEqual(@as(u8, 0x50), ctx.gatt.items[0].value[0]);
    try std.testing.expectEqual(@as(u64, 1200), ctx.gatt.items[0].receipt);
    try std.testing.expect(!ctx.gatt.items[0].fresh);
    try std.testing.expectEqual(battery_uuid, ctx.gatt.items[0].service_uuid);
    try std.testing.expectEqual(battery_char_uuid, ctx.gatt.items[0].characteristic_uuid);

    // Duplicate notifications are delivered as genuine device events but never duplicate subscriptions.
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &value_50);
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &value_50);
    host.tick(clock.mono_ms + 1);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 3), ctx.gatt.items.len);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartNotify"));

    try service.unsubscribe(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StopNotify"));
    const before_unsub = ctx.gatt.items.len;
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &value_50);
    host.tick(clock.mono_ms + 2);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(before_unsub, ctx.gatt.items.len);
    try std.testing.expect(host.statsSnapshot().stale_notifications_dropped >= 1);

    const sample = h.BleReport{
        .address = fx.Fixtures.address_a,
        .address_type = .random,
        .name = "Leaky",
        .service_uuids = &[_][16]u8{battery_uuid},
        .manufacturer_records = &[_]h.BleManufacturerRecord{.{ .company_id = 0x1234, .data = &[_]u8{0x42} }},
        .service_data = &.{},
        .rssi = -42,
        .last_seen_mono_ms = 77,
    };
    const sanitized = ble.ProjectionPolicy.sanitizeReport(sample);
    try std.testing.expectEqualStrings("[redacted]", sanitized.address);
    try std.testing.expect(sanitized.name == null);
    try std.testing.expect(std.mem.indexOf(u8, sanitized.address, "AA:BB") == null);
    const meta = ble.ReportMeta{ .device_key = fx.Fixtures.device_path_a, .verified = true, .raw_address_sensitive = true };
    const clean_meta = ble.ProjectionPolicy.sanitizeMeta(meta);
    try std.testing.expectEqualStrings("[redacted]", clean_meta.device_key);
    try std.testing.expect(clean_meta.raw_address_sensitive);
}

test "guarded writes enforce enrollment, deadline, idempotency and uncertain timeouts" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    // Device A for unauthorized write (writes disabled).
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 0x4b);
    // Device B with a writable custom characteristic.
    const fixture_b = fx.makeDeviceFixture(fx.Fixtures.address_b, "public", true, false, false, &fx.Fixtures.battery_uuid_list, &[_]fx.ManufacturerFixture{}, &[_]fx.ServiceDataFixture{}, -50, "Writer");
    try fake.putObject(fx.Fixtures.device_path_b, "org.bluez.Device1", fixture_b.slice());
    try fake.addCustomCharacteristic(fx.Fixtures.service_path_b, fx.Fixtures.characteristic_path_b, "0000fff0-0000-1000-8000-00805f9b34fb", "0000fff1-0000-1000-8000-00805f9b34fb", fx.Fixtures.device_path_b, &fx.Fixtures.write_flags, &[_]u8{0});

    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 1000, .utc_ms = 2000 };
    var config = ble.Config{ .selected_adapters = &.{"hci0"}, .clock = &clock };
    config.max_write_bytes = 8;
    var host = try ble.Host.init(allocator, config, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();

    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "readonly",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
        .writes_enabled = false,
    }, clock.mono_ms);
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-b",
        .endpoint = "writer",
        .device_path = fx.Fixtures.device_path_b,
        .identity = .verified_device,
        .verification_token = "owner-ok",
        .writes_enabled = true,
    }, clock.mono_ms);
    try host.connectEndpoint("readonly", clock.mono_ms);
    try host.connectEndpoint("writer", clock.mono_ms);
    const service = host.bleService();

    var cmd: [16]u8 = std.mem.zeroes([16]u8);
    cmd[0] = 1;
    try std.testing.expectError(error.Unauthorized, service.write(.{
        .endpoint = .{ .locator = "readonly" },
        .service_uuid = custom_service_uuid,
        .characteristic_uuid = custom_char_uuid,
        .value = &[_]u8{0x01},
        .command_id = cmd,
        .deadline_mono_ms = clock.mono_ms + 1000,
    }));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("WriteValue"));
    try std.testing.expect(host.statsSnapshot().gatt_unauthorized_writes >= 1);

    try std.testing.expectError(error.Timeout, service.write(.{
        .endpoint = .{ .locator = "writer" },
        .service_uuid = custom_service_uuid,
        .characteristic_uuid = custom_char_uuid,
        .value = &[_]u8{0x02},
        .command_id = cmd,
        .deadline_mono_ms = clock.mono_ms,
    }));
    try std.testing.expectError(error.InvalidConfig, service.write(.{
        .endpoint = .{ .locator = "writer" },
        .service_uuid = custom_service_uuid,
        .characteristic_uuid = custom_char_uuid,
        .value = &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9 },
        .command_id = cmd,
        .deadline_mono_ms = clock.mono_ms + 1000,
    }));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("WriteValue"));

    clock.mono_ms = 1100;
    try std.testing.expectEqual(h.Delivery.submitted, try service.write(.{
        .endpoint = .{ .locator = "writer" },
        .service_uuid = custom_service_uuid,
        .characteristic_uuid = custom_char_uuid,
        .value = &[_]u8{0x07},
        .command_id = cmd,
        .deadline_mono_ms = clock.mono_ms + 1000,
    }));
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("WriteValue"));
    const write_call = fake.lastCall("WriteValue").?;
    try std.testing.expectEqualStrings(fx.Fixtures.characteristic_path_b, write_call.path);
    var call_reader = codec.Reader.init(write_call.body);
    var value_array = try call_reader.readArray(1);
    try std.testing.expectEqualSlices(u8, &[_]u8{0x07}, value_array.reader.data[value_array.reader.pos..value_array.reader.end]);
    value_array.reader.pos = value_array.reader.end;
    try value_array.finish();
    _ = try call_reader.readArray(8);

    // Same command id + same content replays the stored delivery without another write.
    try std.testing.expectEqual(h.Delivery.submitted, try service.write(.{
        .endpoint = .{ .locator = "writer" },
        .service_uuid = custom_service_uuid,
        .characteristic_uuid = custom_char_uuid,
        .value = &[_]u8{0x07},
        .command_id = cmd,
        .deadline_mono_ms = clock.mono_ms + 1000,
    }));
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("WriteValue"));
    try std.testing.expectEqual(@as(u64, 1), host.statsSnapshot().gatt_write_replays);
    try std.testing.expectError(error.InvalidConfig, service.write(.{
        .endpoint = .{ .locator = "writer" },
        .service_uuid = custom_service_uuid,
        .characteristic_uuid = custom_char_uuid,
        .value = &[_]u8{0x08},
        .command_id = cmd,
        .deadline_mono_ms = clock.mono_ms + 1000,
    }));
    try std.testing.expectEqual(@as(u64, 1), host.statsSnapshot().gatt_write_conflicts);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("WriteValue"));

    var cmd_timeout: [16]u8 = std.mem.zeroes([16]u8);
    cmd_timeout[0] = 2;
    fake.write_transport_timeout = true;
    try std.testing.expectEqual(h.Delivery.uncertain, try service.write(.{
        .endpoint = .{ .locator = "writer" },
        .service_uuid = custom_service_uuid,
        .characteristic_uuid = custom_char_uuid,
        .value = &[_]u8{0x09},
        .command_id = cmd_timeout,
        .deadline_mono_ms = clock.mono_ms + 1000,
    }));
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("WriteValue"));
    try std.testing.expectEqual(h.Delivery.uncertain, try service.write(.{
        .endpoint = .{ .locator = "writer" },
        .service_uuid = custom_service_uuid,
        .characteristic_uuid = custom_char_uuid,
        .value = &[_]u8{0x09},
        .command_id = cmd_timeout,
        .deadline_mono_ms = clock.mono_ms + 1000,
    }));
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("WriteValue"));
}

test "BlueZ restart reconnects, resolves new paths before resubscribing and delivers fresh data without duplicates" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 1000, .utc_ms = 2000 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();

    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-sensor",
        .endpoint = "battery-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
        .security = .{ .require_paired = true, .require_encryption = true },
    }, clock.mono_ms);
    try host.connectEndpoint("battery-1", clock.mono_ms);
    const service = host.bleService();
    var value: h.GattValue = undefined;
    try service.read(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid, &value);
    try std.testing.expectEqual(@as(u8, 0x4b), value.value[0]);
    try service.subscribe(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartNotify"));
    const value_50 = [_]u8{0x50};
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &value_50);
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.gatt.items.len);

    try fake.beginRestart();
    host.tick(clock.mono_ms + 10);
    try std.testing.expect(!host.isBluezAvailable());
    try std.testing.expectEqual(@as(usize, 0), host.trackedDeviceCount());
    try std.testing.expectEqual(ble.EndpointState.backoff, host.enrollmentView("battery-1").?.state);

    // BlueZ comes back with different GATT object paths and a fresh battery value.
    fake.clearObjects();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a_new, fx.Fixtures.characteristic_path_a_new, true, false, false, 0x5a);
    const connects_before = fake.countCalls("Connect");
    const value_5a = [_]u8{0x5a};
    _ = try fake.putProperty(fx.Fixtures.characteristic_path_a_new, "org.bluez.GattCharacteristic1", "Value", .{ .byte_array = &value_5a });
    try fake.endRestart();
    clock.mono_ms += 10;
    host.tick(clock.mono_ms);
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();

    try std.testing.expect(host.isBluezAvailable());
    try std.testing.expectEqual(@as(usize, 1), host.trackedDeviceCount());
    try std.testing.expectEqual(@as(usize, 1), host.trackedEnrollmentCount());
    try std.testing.expectEqual(ble.EndpointState.connected, host.enrollmentView("battery-1").?.state);
    try std.testing.expectEqual(connects_before + 1, fake.countCalls("Connect"));
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("StartNotify"));
    const notify_call = fake.lastCall("StartNotify").?;
    try std.testing.expectEqualStrings(fx.Fixtures.characteristic_path_a_new, notify_call.path);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("StartDiscovery"));
    try std.testing.expect(host.isScanActive());

    // Fresh data after restart is delivered even without waiting for a new notification.
    var fresh_seen = false;
    for (ctx.gatt.items) |entry| {
        if (entry.fresh and entry.value_len == 1 and entry.value[0] == 0x5a) fresh_seen = true;
    }
    try std.testing.expect(fresh_seen);
    try service.read(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid, &value);
    try std.testing.expectEqual(@as(u8, 0x5a), value.value[0]);

    // A stale notification on the old characteristic path is ignored after restart.
    const callbacks_before = ctx.gatt.items.len;
    const stale_bytes = [_]u8{0x11};
    const stale_value = [_]fx.PropertyEntry{.{ .key = "Value", .value = .{ .byte_array = &stale_bytes } }};
    try fake.emitPropertiesChanged(fx.Fixtures.characteristic_path_a, "org.bluez.GattCharacteristic1", &stale_value, &.{});
    host.tick(clock.mono_ms + 10);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(callbacks_before, ctx.gatt.items.len);
    try std.testing.expect(host.statsSnapshot().stale_notifications_dropped >= 1);

    // New characteristic path still delivers notifications once.
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a_new, &value_5a);
    host.tick(clock.mono_ms + 20);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(callbacks_before + 1, ctx.gatt.items.len);
}

test "disconnect tears down subscriptions and revoked permissions fail closed without stale delivery" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 1000, .utc_ms = 2000 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-sensor",
        .endpoint = "battery-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
    }, clock.mono_ms);
    try host.connectEndpoint("battery-1", clock.mono_ms);
    const service = host.bleService();
    try service.subscribe(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartNotify"));

    host.disconnectEndpoint("battery-1", clock.mono_ms);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StopNotify"));
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("Disconnect"));
    const disconnected_view = host.enrollmentView("battery-1").?;
    try std.testing.expectEqual(ble.EndpointState.stale, disconnected_view.state);
    try std.testing.expect(disconnected_view.stale);
    try std.testing.expect(!host.canTriggerSecurityAction("battery-1"));
    host.tick(clock.mono_ms + 1);
    const value_50 = [_]u8{0x50};
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &value_50);
    host.tick(clock.mono_ms + 2);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 0), ctx.gatt.items.len);

    // Reconnect, subscribe, then revoke permissions server-side.
    try host.connectEndpoint("battery-1", clock.mono_ms + 3);
    try service.subscribe(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid);
    fake.revoke_permissions = true;
    var value: h.GattValue = undefined;
    try std.testing.expectError(error.Unauthorized, service.read(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid, &value));
    try std.testing.expectEqual(ble.EndpointState.failed, host.enrollmentView("battery-1").?.state);
    const before = ctx.gatt.items.len;
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &value_50);
    host.tick(clock.mono_ms + 4);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(before, ctx.gatt.items.len);
    try std.testing.expect(host.statsSnapshot().stale_notifications_dropped >= 1);
}

test "concurrent connections are limited and released on disconnect" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 0x4b);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_b, fx.Fixtures.address_b, fx.Fixtures.service_path_b, fx.Fixtures.characteristic_path_b, true, false, false, 0x4c);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var config = ble.Config{ .selected_adapters = &.{"hci0"}, .clock = &clock };
    config.max_connections = 1;
    var host = try ble.Host.init(allocator, config, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
    }, clock.mono_ms);
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-b",
        .endpoint = "b",
        .device_path = fx.Fixtures.device_path_b,
        .identity = .bluez_bonded,
    }, clock.mono_ms);
    try host.connectEndpoint("a", clock.mono_ms);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("Connect"));
    try std.testing.expectError(error.Busy, host.connectEndpoint("b", clock.mono_ms));
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("Connect"));
    try std.testing.expectEqual(@as(u64, 1), host.statsSnapshot().connection_limit_rejections);
    try std.testing.expectEqual(ble.EndpointState.disconnected, host.enrollmentView("b").?.state);

    host.disconnectEndpoint("a", clock.mono_ms);
    host.tick(clock.mono_ms + 1);
    try host.connectEndpoint("b", clock.mono_ms + 2);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Connect"));
    try std.testing.expectEqual(ble.EndpointState.connected, host.enrollmentView("b").?.state);
}

test "owner-selected adapters gate discovery and switching releases only our sessions" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try fake.addAdapter("/org/bluez/hci1", true, false);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    startHost(&fake, &host, &clock);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartDiscovery"));
    try std.testing.expectEqualStrings(fx.Fixtures.adapter_path, fake.lastCall("StartDiscovery").?.path);
    try std.testing.expect(host.adapterStatus("hci1") == null);

    // Device on unselected adapter is ignored.
    const fixture_hci1 = fx.makeDeviceFixture(fx.Fixtures.address_c, "public", false, false, false, &fx.Fixtures.battery_uuid_list, &[_]fx.ManufacturerFixture{}, &[_]fx.ServiceDataFixture{}, -50, "Ignored");
    try fake.putObject("/org/bluez/hci1/dev_C0_00_00_00_00_03", "org.bluez.Device1", fixture_hci1.slice());
    try fake.emitInterfacesAdded("/org/bluez/hci1/dev_C0_00_00_00_00_03", "org.bluez.Device1", fixture_hci1.slice());
    host.tick(clock.mono_ms + 1);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 0), ctx.reports.items.len);

    try host.setSelectedAdapters(&.{"hci1"}, clock.mono_ms + 2);
    host.tick(clock.mono_ms + 2);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StopDiscovery"));
    try std.testing.expectEqualStrings(fx.Fixtures.adapter_path, fake.lastCall("StopDiscovery").?.path);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("StartDiscovery"));
    try std.testing.expectEqualStrings("/org/bluez/hci1", fake.lastCall("StartDiscovery").?.path);
    const status = host.adapterStatus("hci1") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.scanning, status.state);
    try std.testing.expect(host.adapterStatus("hci0") == null);

    host.deinit();
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("StopDiscovery"));
    try std.testing.expectEqualStrings("/org/bluez/hci1", fake.lastCall("StopDiscovery").?.path);
}

test "failed adapter resync invalidates active paths, subscriptions and queued notifications until recovery" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 75);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "stable-battery",
        .endpoint = "battery-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
        .connect_on_enroll = true,
    }, clock.mono_ms);
    const service = host.bleService();
    try service.subscribe(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid);
    try std.testing.expect(host.canTriggerSecurityAction("battery-1"));
    _ = host.drainCallbacks();
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &test_value_bytes[80]);
    host.tick(clock.mono_ms + 1);
    fake.bluez_present = false;
    try host.setSelectedAdapters(&.{"hci1"}, clock.mono_ms + 2);
    try std.testing.expect(!host.isBluezAvailable());
    try std.testing.expect(!host.canTriggerSecurityAction("battery-1"));
    const last = ctx.endpoint_statuses.items[ctx.endpoint_statuses.items.len - 1];
    try std.testing.expectEqual(ble.EndpointState.backoff, last.state);
    try std.testing.expect(!last.connected);
    try std.testing.expectEqual(@as(usize, 0), last.subscriptions);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StopNotify"));
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("Disconnect"));
    var value: h.GattValue = undefined;
    try std.testing.expectError(error.Offline, service.read(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid, &value));
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 0), ctx.gatt.items.len);

    fake.bluez_present = true;
    fake.clearObjects();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a_new, fx.Fixtures.characteristic_path_a_new, true, false, false, 91);
    try host.setSelectedAdapters(&.{"hci0"}, clock.mono_ms + 3);
    try std.testing.expect(host.canTriggerSecurityAction("battery-1"));
    try std.testing.expectEqualStrings(fx.Fixtures.characteristic_path_a_new, fake.lastCall("StartNotify").?.path);
    try service.read(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid, &value);
    try std.testing.expectEqual(@as(u8, 91), value.value[0]);
}

test "passive-only scan mode reports unsupported instead of silently using active scan" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var config = ble.Config{ .selected_adapters = &.{"hci0"}, .clock = &clock };
    config.scan.passive_only = true;
    var host = try ble.Host.init(allocator, config, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    const status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.disabled, status.state);
    try std.testing.expectEqual(ble.DisabledReason.passive_scan_unsupported, status.reason);
    try std.testing.expect(!status.active_scan_used);
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StartDiscovery"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StopDiscovery"));
}

test "bus disconnect marks BLE unavailable and reconnects with a fresh session" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartDiscovery"));

    fake.simulateBusDisconnect();
    host.tick(clock.mono_ms + 1);
    try std.testing.expect(!host.isBluezAvailable());
    var status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.DisabledReason.bus_disconnected, status.reason);
    try std.testing.expectEqual(@as(u64, 1), host.statsSnapshot().bus_disconnects);

    clock.mono_ms += 1001;
    host.tick(clock.mono_ms);
    try std.testing.expect(host.isBluezAvailable());
    status = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.scanning, status.state);
    try std.testing.expectEqual(@as(u64, 2), host.statsSnapshot().bus_connects);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("StartDiscovery"));
}

test "bounded callback queue drops explicitly and injectReport validates fields" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    const entries = [_]ble.BleIndexEntry{
        .{ .service_uuid = null, .company_id = 0x1234, .manufacturer_prefix = &.{}, .driver_id = "button_driver", .driver_index = 1 },
    };
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var config = ble.Config{ .selected_adapters = &.{"hci0"}, .clock = &clock };
    config.max_callback_queue = 2;
    config.max_callback_bytes = 4096;
    var host = try ble.Host.init(allocator, config, &entries, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);

    var idx: u8 = 1;
    while (idx <= 5) : (idx += 1) {
        const bytes = [_]u8{idx};
        try host.injectReport(.{
            .address = fx.Fixtures.address_a,
            .address_type = .random,
            .service_uuids = &.{},
            .manufacturer_records = &[_]h.BleManufacturerRecord{.{ .company_id = 0x1234, .data = &bytes }},
            .service_data = &.{},
            .rssi = -40,
            .last_seen_mono_ms = clock.mono_ms + idx,
        }, clock.mono_ms + idx);
    }
    try std.testing.expectEqual(@as(u64, 3), host.statsSnapshot().callback_drops);
    try std.testing.expectEqual(@as(usize, 2), host.drainCallbacks());
    try std.testing.expectEqual(@as(usize, 2), ctx.reports.items.len);
    try std.testing.expectEqual(@as(u8, 1), ctx.reports.items[0].company_data[0]);
    try std.testing.expectEqual(@as(u8, 2), ctx.reports.items[1].company_data[0]);

    // Queue capacity is released after draining.
    const after = [_]u8{9};
    try host.injectReport(.{
        .address = fx.Fixtures.address_a,
        .address_type = .random,
        .service_uuids = &.{},
        .manufacturer_records = &[_]h.BleManufacturerRecord{.{ .company_id = 0x1234, .data = &after }},
        .service_data = &.{},
        .rssi = -40,
        .last_seen_mono_ms = clock.mono_ms + 20,
    }, clock.mono_ms + 20);
    try std.testing.expectEqual(@as(usize, 1), host.drainCallbacks());
    try std.testing.expectEqual(@as(usize, 3), ctx.reports.items.len);
    try std.testing.expectEqual(@as(u8, 9), ctx.reports.items[2].company_data[0]);

    try std.testing.expectError(error.InvalidResponse, host.injectReport(.{
        .address = "not-an-address",
        .service_uuids = &.{},
        .manufacturer_records = &.{},
        .service_data = &.{},
        .last_seen_mono_ms = 1,
    }, clock.mono_ms));
    try std.testing.expectError(error.InvalidResponse, host.injectReport(.{
        .address = fx.Fixtures.address_b,
        .service_uuids = &.{},
        .manufacturer_records = &[_]h.BleManufacturerRecord{.{ .company_id = 0x1234, .data = &.{} }},
        .service_data = &.{},
        .last_seen_mono_ms = 1,
    }, clock.mono_ms));
    try std.testing.expectError(error.InvalidResponse, host.injectReport(.{
        .address = fx.Fixtures.address_b,
        .service_uuids = &.{},
        .manufacturer_records = &[_]h.BleManufacturerRecord{.{ .company_id = 0x1234, .data = "0123456789012345678901234567" }},
        .service_data = &.{},
        .last_seen_mono_ms = 1,
    }, clock.mono_ms));
}

test "connect waits for ServicesResolved before GATT access and times out with backoff" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 0x4b);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_b, fx.Fixtures.address_b, fx.Fixtures.service_path_b, fx.Fixtures.characteristic_path_b, true, false, false, 0x4c);
    fake.connect_services_resolved = false;
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "a",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
        .security = .{ .require_paired = true, .require_encryption = true },
    }, clock.mono_ms);
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-b",
        .endpoint = "b",
        .device_path = fx.Fixtures.device_path_b,
        .identity = .bluez_bonded,
        .security = .{ .require_paired = true, .require_encryption = true },
    }, clock.mono_ms);

    try host.connectEndpoint("a", clock.mono_ms);
    try std.testing.expectEqual(ble.EndpointState.connecting, host.enrollmentView("a").?.state);
    const service = host.bleService();
    var value: h.GattValue = undefined;
    try std.testing.expectError(error.Offline, service.read(.{ .locator = "a" }, battery_uuid, battery_char_uuid, &value));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("ReadValue"));

    try fake.emitServicesResolved(fx.Fixtures.device_path_a, true);
    host.tick(clock.mono_ms + 10);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(ble.EndpointState.connected, host.enrollmentView("a").?.state);
    try service.read(.{ .locator = "a" }, battery_uuid, battery_char_uuid, &value);
    try std.testing.expectEqual(@as(u8, 0x4b), value.value[0]);
    try service.subscribe(.{ .locator = "a" }, battery_uuid, battery_char_uuid);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartNotify"));

    try host.connectEndpoint("b", clock.mono_ms + 10);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Connect"));
    try std.testing.expectEqual(ble.EndpointState.connecting, host.enrollmentView("b").?.state);
    clock.mono_ms += 3011;
    host.tick(clock.mono_ms);
    try std.testing.expectEqual(ble.EndpointState.backoff, host.enrollmentView("b").?.state);
    try std.testing.expect(host.statsSnapshot().connect_failures >= 1);
    try std.testing.expectError(error.Offline, service.read(.{ .locator = "b" }, battery_uuid, battery_char_uuid, &value));
}

test "unexpected disconnect tears down subscriptions, marks stale and backs off before resubscribing" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
    }, clock.mono_ms);
    try host.connectEndpoint("battery-1", clock.mono_ms);
    const service = host.bleService();
    var value: h.GattValue = undefined;
    try service.read(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid, &value);
    try service.subscribe(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid);
    const value_50 = [_]u8{0x50};
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &value_50);
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.gatt.items.len);

    const disconnected = [_]fx.PropertyEntry{
        .{ .key = "Connected", .value = .{ .boolean = false } },
        .{ .key = "ServicesResolved", .value = .{ .boolean = false } },
    };
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &disconnected, &.{});
    host.tick(clock.mono_ms + 1);
    const view = host.enrollmentView("battery-1").?;
    try std.testing.expectEqual(ble.EndpointState.backoff, view.state);
    try std.testing.expect(view.stale);
    try std.testing.expectEqual(ble.EndpointState.backoff, ctx.lastEndpointState("battery-1").?);

    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &value_50);
    host.tick(clock.mono_ms + 2);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 1), ctx.gatt.items.len);
    try std.testing.expect(host.statsSnapshot().stale_notifications_dropped >= 1);

    clock.mono_ms += 501;
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(ble.EndpointState.connected, host.enrollmentView("battery-1").?.state);
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("Connect"));
    try std.testing.expectEqual(@as(usize, 2), fake.countCalls("StartNotify"));
    const notify_call = fake.lastCall("StartNotify").?;
    try std.testing.expectEqualStrings(fx.Fixtures.characteristic_path_a, notify_call.path);
    var fresh_seen = false;
    for (ctx.gatt.items) |entry| {
        if (entry.fresh and entry.value_len == 1 and entry.value[0] == 0x50) fresh_seen = true;
    }
    try std.testing.expect(fresh_seen);
}

test "vendor id rotation requires matching vendor proof and preserves enrollment" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, false, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    var request = ble.EnrollmentRequest{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-vendor",
        .endpoint = "vendor-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .{ .vendor_id = "acme-01" },
        .pair = true,
    };
    try std.testing.expectError(error.Unauthorized, host.enroll(request, clock.mono_ms));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("Pair"));
    try std.testing.expectEqual(@as(usize, 0), host.trackedEnrollmentCount());
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &.{
        .{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &vendor_records } },
    }, &.{});
    host.tick(clock.mono_ms);
    request.pair = false;
    try host.enroll(request, clock.mono_ms);
    const before = host.enrollmentView("vendor-1").?;
    try std.testing.expect(before.verified);
    try std.testing.expectEqual(ble.IdentityKind.vendor_id, before.identity_kind);

    try fake.emitInterfacesRemoved(fx.Fixtures.device_path_a, &.{"org.bluez.Device1"});
    fake.removePath(fx.Fixtures.device_path_a);
    fake.removePath(fx.Fixtures.service_path_a);
    fake.removePath(fx.Fixtures.characteristic_path_a);
    host.tick(clock.mono_ms + 1);

    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_b, fx.Fixtures.address_b, fx.Fixtures.service_path_b, fx.Fixtures.characteristic_path_b, false, false, false, 0x55);
    const fixture_b = fx.makeDeviceFixture(fx.Fixtures.address_b, "random", false, false, false, &fx.Fixtures.battery_uuid_list, &[_]fx.ManufacturerFixture{}, &[_]fx.ServiceDataFixture{}, -55, "Vendor Rotated");
    try fake.emitInterfacesAdded(fx.Fixtures.device_path_b, "org.bluez.Device1", fixture_b.slice());
    host.tick(clock.mono_ms + 2);
    _ = host.drainCallbacks();
    try std.testing.expect(host.enrollmentView("vendor-1").?.rotation_pending);
    try std.testing.expectError(error.Unauthorized, host.reconcileRotation("vendor-1", fx.Fixtures.device_path_b, .{ .vendor_id = "other" }, clock.mono_ms + 2));
    try std.testing.expectError(error.Unauthorized, host.reconcileRotation("vendor-1", fx.Fixtures.device_path_b, .{ .vendor_id = "acme-01" }, clock.mono_ms + 2));
    try fake.emitDeviceProperties(fx.Fixtures.device_path_b, &.{
        .{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &other_vendor_records } },
    }, &.{});
    host.tick(clock.mono_ms + 2);
    try std.testing.expectError(error.Unauthorized, host.reconcileRotation("vendor-1", fx.Fixtures.device_path_b, .{ .vendor_id = "acme-01" }, clock.mono_ms + 2));
    try std.testing.expect(host.enrollmentView("vendor-1").?.rotation_pending);
    try fake.emitDeviceProperties(fx.Fixtures.device_path_b, &.{
        .{ .key = "ManufacturerData", .value = .{ .manufacturer_data = &vendor_records } },
    }, &.{});
    host.tick(clock.mono_ms + 2);
    try host.reconcileRotation("vendor-1", fx.Fixtures.device_path_b, .{ .vendor_id = "acme-01" }, clock.mono_ms + 2);
    const after = host.enrollmentView("vendor-1").?;
    try std.testing.expect(!after.rotation_pending);
    try std.testing.expect(after.verified);
    try std.testing.expectEqual(@as(usize, 1), host.trackedEnrollmentCount());
}

test "loss of advertised vendor evidence revokes a live binding and the same address cannot restore it" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, false, false, false, 75);
    _ = try fake.putProperty(fx.Fixtures.device_path_a, "org.bluez.Device1", "ManufacturerData", .{ .manufacturer_data = &vendor_records });
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "vendor-battery",
        .endpoint = "vendor-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .{ .vendor_id = "acme-01" },
        .connect_on_enroll = true,
    }, clock.mono_ms);
    try std.testing.expect(host.canTriggerSecurityAction("vendor-1"));
    const service = host.bleService();
    try service.subscribe(.{ .locator = "vendor-1" }, battery_uuid, battery_char_uuid);
    _ = host.drainCallbacks();
    const connects = fake.countCalls("Connect");
    try fake.emitDeviceProperties(fx.Fixtures.device_path_a, &.{}, &.{"ManufacturerData"});
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &test_value_bytes[81]);
    host.tick(clock.mono_ms + 1);
    _ = host.drainCallbacks();
    try std.testing.expect(!host.canTriggerSecurityAction("vendor-1"));
    try std.testing.expect(host.enrollmentView("vendor-1").?.rotation_pending);
    try std.testing.expect(!ctx.reports.items[ctx.reports.items.len - 1].endpoint_set);
    try std.testing.expectEqual(@as(usize, 0), ctx.gatt.items.len);
    try std.testing.expect(host.deviceLastSeen("vendor-1") == null);
    try std.testing.expectError(error.Unauthorized, host.connectEndpoint("vendor-1", clock.mono_ms + 1));

    try fake.beginRestart();
    host.tick(clock.mono_ms + 2);
    fake.clearObjects();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, false, false, false, 82);
    try fake.endRestart();
    host.tick(clock.mono_ms + 3);
    _ = host.drainCallbacks();
    const view = host.enrollmentView("vendor-1").?;
    try std.testing.expect(view.rotation_pending and !view.verified);
    try std.testing.expect(!ctx.reports.items[ctx.reports.items.len - 1].verified);
    try std.testing.expectError(error.Unauthorized, host.connectEndpoint("vendor-1", clock.mono_ms + 3));
    try std.testing.expectEqual(connects, fake.countCalls("Connect"));
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartNotify"));
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("WriteValue"));
}

test "scan control reports no-adapter-selected and starts on owner request" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, false, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{}, .clock = &clock, .scan_on_start = false }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    const status = host.bleStatus();
    try std.testing.expect(!status.enabled);
    try std.testing.expectEqual(ble.DisabledReason.no_adapter_selected, status.reason);
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StartDiscovery"));
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 0), ctx.reports.items.len);

    try host.setSelectedAdapters(&.{"hci0"}, clock.mono_ms + 1);
    host.tick(clock.mono_ms + 1);
    _ = host.drainCallbacks();
    // Passive observation of the BlueZ device cache works without an active scan.
    try std.testing.expectEqual(@as(usize, 1), ctx.reports.items.len);
    const adapter = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.ready, adapter.state);
    try std.testing.expectEqual(@as(usize, 0), fake.countCalls("StartDiscovery"));

    host.startScan(clock.mono_ms + 2);
    host.tick(clock.mono_ms + 2);
    const scanning = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.scanning, scanning.state);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StartDiscovery"));
    host.stopScan(clock.mono_ms + 3);
    host.tick(clock.mono_ms + 3);
    const stopped = host.adapterStatus("hci0") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(ble.AdapterState.ready, stopped.state);
    try std.testing.expectEqual(@as(usize, 1), fake.countCalls("StopDiscovery"));
}

test "oversized GATT notifications and read replies are rejected within bounds" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var config = ble.Config{ .selected_adapters = &.{"hci0"}, .clock = &clock };
    config.max_gatt_value_bytes = 4;
    var host = try ble.Host.init(allocator, config, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "battery-a",
        .endpoint = "battery-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
    }, clock.mono_ms);
    try host.connectEndpoint("battery-1", clock.mono_ms);
    const service = host.bleService();
    try service.subscribe(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid);

    const big_value = [_]u8{ 1, 2, 3, 4, 5 };
    try fake.emitGattNotification(fx.Fixtures.characteristic_path_a, &big_value);
    host.tick(clock.mono_ms + 1);
    _ = host.drainCallbacks();
    try std.testing.expectEqual(@as(usize, 0), ctx.gatt.items.len);
    try std.testing.expect(host.statsSnapshot().oversized_fields >= 1);

    _ = try fake.putProperty(fx.Fixtures.characteristic_path_a, "org.bluez.GattCharacteristic1", "Value", .{ .byte_array = &big_value });
    var value: h.GattValue = undefined;
    try std.testing.expectError(error.InvalidResponse, service.read(.{ .locator = "battery-1" }, battery_uuid, battery_char_uuid, &value));
    try std.testing.expect(host.statsSnapshot().oversized_fields >= 2);
    try std.testing.expect(host.statsSnapshot().gatt_read_failures >= 1);
}

test "raw address external identities are rejected" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, false, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    var host = try ble.Host.init(allocator, .{ .selected_adapters = &.{"hci0"}, .clock = &clock }, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    try std.testing.expectError(error.InvalidConfig, host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = fx.Fixtures.address_a,
        .endpoint = "battery-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .{ .verified_device = {} },
        .verification_token = "owner-ok",
    }, clock.mono_ms));
    try std.testing.expectError(error.InvalidConfig, host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "stable-battery",
        .endpoint = "battery-1",
        .device_path = fx.Fixtures.device_path_a,
        .identity = .{ .vendor_id = "dev_AA_BB_CC_DD_EE_01" },
    }, clock.mono_ms));
    try std.testing.expectEqual(@as(usize, 0), host.trackedEnrollmentCount());
    try std.testing.expect(host.statsSnapshot().enroll_rejections >= 2);
}

test "BlueZ restart can move the same addressed device to another selected adapter" {
    const allocator = std.testing.allocator;
    var fake = fx.FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try fake.addAdapter("/org/bluez/hci1", true, false);
    try addBatteryDeviceWithValue(&fake, fx.Fixtures.device_path_a, fx.Fixtures.address_a, fx.Fixtures.service_path_a, fx.Fixtures.characteristic_path_a, true, false, false, 0x4b);
    var ctx = TestContext.init(allocator);
    defer ctx.deinit();
    var clock = h.Clock{ .mono_ms = 100, .utc_ms = 200 };
    const config = ble.Config{ .selected_adapters = &.{ "hci0", "hci1" }, .clock = &clock };
    var host = try ble.Host.init(allocator, config, &battery_matcher, fake.asBus(), ctx.hooks());
    defer host.deinit();
    startHost(&fake, &host, &clock);
    _ = host.drainCallbacks();
    const stable_locator = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01";
    try host.enroll(.{
        .integration_id = "battery_driver",
        .driver_index = 0,
        .external_device = "bonded-battery-001",
        .endpoint = stable_locator,
        .device_path = fx.Fixtures.device_path_a,
        .identity = .bluez_bonded,
        .security = .{ .require_paired = true, .require_encryption = true },
    }, clock.mono_ms);
    try host.connectEndpoint(stable_locator, clock.mono_ms);
    const service = host.bleService();
    var value: h.GattValue = undefined;
    try service.read(.{ .locator = stable_locator }, battery_uuid, battery_char_uuid, &value);
    try std.testing.expectEqual(@as(u8, 0x4b), value.value[0]);

    try fake.beginRestart();
    host.tick(clock.mono_ms + 1);
    fake.clearObjects();
    try fake.addAdapter(fx.Fixtures.adapter_path, true, false);
    try fake.addAdapter("/org/bluez/hci1", true, false);
    const moved_device = "/org/bluez/hci1/dev_AA_BB_CC_DD_EE_01";
    const moved_service = moved_device ++ "/service0010";
    const moved_char = moved_service ++ "/char0001";
    try addBatteryDeviceWithValue(&fake, moved_device, fx.Fixtures.address_a, moved_service, moved_char, true, false, false, 0x61);
    try fake.endRestart();
    clock.mono_ms += 10;
    host.tick(clock.mono_ms);
    host.tick(clock.mono_ms);
    _ = host.drainCallbacks();

    try std.testing.expectEqual(@as(usize, 1), host.trackedDeviceCount());
    try std.testing.expectEqual(@as(usize, 1), host.trackedEnrollmentCount());
    try std.testing.expectEqual(ble.EndpointState.connected, host.enrollmentView(stable_locator).?.state);
    try service.read(.{ .locator = stable_locator }, battery_uuid, battery_char_uuid, &value);
    try std.testing.expectEqualStrings(stable_locator, value.locator);
    try std.testing.expectEqual(@as(u8, 0x61), value.value[0]);
}
