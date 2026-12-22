const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const gatt = @import("gatt.zig");
const fixtures = @import("fixtures.zig");

pub const capability_endpoint = "battery";
pub const device_display_name = "BLE battery sensor";
pub const service_uuid = gatt.battery_service_uuid;
pub const characteristic_uuid = gatt.battery_level_characteristic_uuid;

pub const manifest: h.Manifest = .{
    .id = "battery",
    .name = "BLE Battery Sensor",
    .config_version = 1,
    .link = .local_push,
    .matches = &.{.{ .ble = .{ .service_uuid = gatt.battery_service_uuid } }},
    .capabilities = &.{.battery},
};

const cancelled_setup_message = "Battery sensor setup cancelled.";
const invalid_candidate_message = "Select a discovered BLE battery sensor before enrolling.";
const confirmation_title = "Enroll BLE battery sensor";
const confirmation_body = "Confirm local owner enrollment. Pairing, GATT reads and notifications start only after you confirm.";
const rejected_fields_message = "BLE battery setup does not accept typed fields.";

fn setupFailure(flow: *h.Flow, message: []const u8, recoverable: bool) h.Step {
    return .{ .failure = .{
        .token = flow.nextToken(),
        .message = message,
        .recoverable = recoverable,
    } };
}

fn confirmationStep(flow: *h.Flow) h.Step {
    return .{ .information = .{
        .token = flow.nextToken(),
        .title = confirmation_title,
        .body = confirmation_body,
    } };
}

pub const Driver = struct {
    allocator: std.mem.Allocator,
    ble: h.BleService,
    clock: *const h.Clock,
    cancellation: *h.Cancellation,
    logger: h.Logger,
    external_id: []const u8,
    endpoint: []const u8,
    subscribed: bool = false,
    host_subscription: bool = false,
    notifications_supported: bool = true,
    closed: bool = false,
    revoked: bool = false,
    notifications: gatt.NotificationDeduper = .{},

    fn key(self: *const Driver, kind: h.Kind) h.Key {
        return .{
            .external_device = self.external_id,
            .endpoint = capability_endpoint,
            .kind = kind,
        };
    }

    fn precheck(self: *const Driver) h.DriverError!void {
        if (self.closed) return error.Cancelled;
        try self.cancellation.check();
        if (self.revoked) return error.Unauthorized;
    }

    fn failRevoked(self: *Driver) h.DriverError {
        self.revoked = true;
        self.logger.warn("BLE battery permission revoked; local reauthentication required", .{});
        return error.Unauthorized;
    }

    pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
        if (!std.mem.eql(u8, flow.integration_id, manifest.id)) return error.InvalidConfig;
        const candidate_valid = codec.validBleCandidate(flow.candidate);
        return switch (input) {
            .cancel => setupFailure(flow, cancelled_setup_message, false),
            .start => if (candidate_valid)
                confirmationStep(flow)
            else
                setupFailure(flow, invalid_candidate_message, true),
            .retry => if (candidate_valid)
                confirmationStep(flow)
            else
                setupFailure(flow, invalid_candidate_message, true),
            .confirmation => if (candidate_valid)
                .{ .completion = .{ .token = flow.nextToken() } }
            else
                setupFailure(flow, invalid_candidate_message, true),
            .fields => setupFailure(flow, rejected_fields_message, true),
        };
    }

    pub fn init(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Driver {
        try ctx.checkCancelled();
        if (!std.mem.eql(u8, config.integration_id, manifest.id)) return error.InvalidConfig;
        if (config.config_version != manifest.config_version) return error.InvalidConfig;
        if (!codec.validExternalId(config.external_id)) return error.InvalidConfig;
        if (!codec.validLocator(config.endpoint)) return error.InvalidConfig;
        if (!codec.validSettings(config.settings)) return error.InvalidConfig;

        const secret_ref = config.secret orelse return error.InvalidConfig;
        if (!std.mem.eql(u8, secret_ref.scope, manifest.id) or secret_ref.key.len == 0) {
            return error.Unauthorized;
        }
        const credential = try ctx.secret(secret_ref);
        if (!codec.validCredential(credential)) return error.Unauthorized;
        try ctx.checkCancelled();

        const external_id = try ctx.allocator.dupe(u8, config.external_id);
        errdefer ctx.allocator.free(external_id);
        const endpoint = try ctx.allocator.dupe(u8, config.endpoint);
        errdefer ctx.allocator.free(endpoint);

        // Subscribe only after owner enrollment and credential verification.
        // Unsupported means the characteristic does not advertise
        // notifications; reads still work. Unauthorized fails closed.
        // Transient transport failures keep the enrolled instance configured
        // and are retried lazily from refresh.
        var subscribed = true;
        var notifications_supported = true;
        ctx.ble.subscribe(
            .{ .locator = endpoint },
            gatt.battery_service_uuid,
            gatt.battery_level_characteristic_uuid,
        ) catch |err| switch (err) {
            error.Unsupported => {
                subscribed = false;
                notifications_supported = false;
            },
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return error.Unauthorized,
            error.OutOfMemory, error.InvalidConfig, error.InvalidResponse => return err,
            error.Timeout, error.Offline, error.Transport, error.Busy => {
                subscribed = false;
                ctx.logger.warn("BLE battery notification subscription deferred", .{});
            },
        };

        return .{
            .allocator = ctx.allocator,
            .ble = ctx.ble,
            .clock = ctx.clock,
            .cancellation = ctx.cancellation,
            .logger = ctx.logger,
            .external_id = external_id,
            .endpoint = endpoint,
            .subscribed = subscribed,
            .host_subscription = subscribed,
            .notifications_supported = notifications_supported,
        };
    }

    fn retrySubscribe(self: *Driver) h.DriverError!void {
        if (self.subscribed or !self.notifications_supported) return;
        self.ble.subscribe(
            .{ .locator = self.endpoint },
            gatt.battery_service_uuid,
            gatt.battery_level_characteristic_uuid,
        ) catch |err| switch (err) {
            error.Unsupported => {
                self.notifications_supported = false;
                self.subscribed = false;
                return;
            },
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failRevoked(),
            error.OutOfMemory, error.InvalidConfig, error.InvalidResponse => return err,
            error.Timeout, error.Offline, error.Transport, error.Busy => {
                self.subscribed = false;
                self.logger.warn("BLE battery notification subscription unavailable", .{});
                return;
            },
        };
        self.subscribed = true;
        self.host_subscription = true;
    }

    pub fn enumerate(self: *Driver, sink: *h.Inventory) h.DriverError!void {
        try self.precheck();
        try sink.device(self.external_id, device_display_name);
        const descriptor = h.descriptor(.battery);
        h.ensureCanonical(descriptor) catch return error.InvalidResponse;
        try sink.capability(self.key(.battery), descriptor);
    }

    pub fn refresh(self: *Driver, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        if (!self.subscribed and self.notifications_supported) try self.retrySubscribe();
        var value: h.GattValue = undefined;
        self.ble.read(
            .{ .locator = self.endpoint },
            gatt.battery_service_uuid,
            gatt.battery_level_characteristic_uuid,
            &value,
        ) catch |err| switch (err) {
            error.Unauthorized => return self.failRevoked(),
            error.Timeout, error.Offline, error.Transport => {
                // A disconnect or BlueZ restart tears down host subscriptions;
                // reject stale notifications until the next resubscribe.
                self.subscribed = false;
                return err;
            },
            else => return err,
        };
        const level = try gatt.validateValue(value, self.endpoint);
        const observed_utc_ms = gatt.receiptUtcMs(self.clock, value.receipt_mono_ms);
        try out.observe(self.key(.battery), .{ .integer = @intCast(level) }, .confirmed, observed_utc_ms);
    }

    /// Pure advertisement decoding. Values are untrusted and emitted only as
    /// estimated observations; advertisements never change identity, pair,
    /// connect, subscribe, read or write. Malformed records and unknown
    /// companies are ignored.
    pub fn onAdvertisement(self: *Driver, ad: h.BleReport, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        const level = codec.decodeManufacturerBattery(ad) orelse return;
        const observed_utc_ms = gatt.receiptUtcMs(self.clock, ad.last_seen_mono_ms);
        try out.observe(self.key(.battery), .{ .integer = @intCast(level) }, .estimated, observed_utc_ms);
    }

    pub fn onGattValue(self: *Driver, value: h.GattValue, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        if (!self.subscribed) return error.InvalidResponse;
        const level = try gatt.validateValue(value, self.endpoint);
        if (self.notifications.isDuplicate(level, value.receipt_mono_ms)) return;
        const observed_utc_ms = gatt.receiptUtcMs(self.clock, value.receipt_mono_ms);
        try out.observe(self.key(.battery), .{ .integer = @intCast(level) }, .confirmed, observed_utc_ms);
        self.notifications.record(level, value.receipt_mono_ms);
    }

    pub fn deinit(self: *Driver) void {
        if (self.closed) return;
        self.closed = true;
        if (self.host_subscription) {
            self.ble.unsubscribe(
                .{ .locator = self.endpoint },
                gatt.battery_service_uuid,
                gatt.battery_level_characteristic_uuid,
            ) catch {};
            self.subscribed = false;
            self.host_subscription = false;
        }
        self.allocator.free(self.external_id);
        self.allocator.free(self.endpoint);
        self.external_id = "";
        self.endpoint = "";
    }
};

fn initDriver(harness: *fixtures.Harness) !Driver {
    try harness.putSecret(fixtures.secret_scope, fixtures.secret_key, fixtures.secret_value);
    return Driver.init(&harness.context, fixtures.validConfig());
}

fn key(kind: h.Kind) h.Key {
    return .{
        .external_device = fixtures.device_external_id,
        .endpoint = capability_endpoint,
        .kind = kind,
    };
}

fn expectObservation(
    sink: *const fixtures.RecordingSink,
    index: usize,
    expected: i64,
    quality: h.Quality,
) !void {
    try std.testing.expect(index < sink.observations.items.len);
    const observation = sink.observations.items[index];
    try std.testing.expectEqualStrings(fixtures.device_external_id, observation.external_device);
    try std.testing.expectEqualStrings(capability_endpoint, observation.endpoint);
    try std.testing.expectEqual(h.Kind.battery, observation.kind);
    try std.testing.expectEqual(expected, observation.value.integer);
    try std.testing.expectEqual(quality, observation.quality);
}

test "manifest declares BLE Battery Service local_push read-only capability" {
    _ = codec;
    try std.testing.expectEqualStrings("battery", manifest.id);
    try std.testing.expectEqual(h.Link.local_push, manifest.link);
    try std.testing.expectEqual(@as(usize, 1), manifest.matches.len);
    try std.testing.expect(manifest.matches[0] == .ble);
    const ble_match = manifest.matches[0].ble;
    try std.testing.expect(ble_match.service_uuid != null);
    try std.testing.expectEqualSlices(u8, &gatt.battery_service_uuid, &ble_match.service_uuid.?);
    try std.testing.expect(ble_match.company_id == null);
    try std.testing.expectEqual(@as(usize, 0), ble_match.manufacturer_prefix.len);

    try std.testing.expectEqual(@as(usize, 1), manifest.capabilities.len);
    try std.testing.expectEqual(h.Kind.battery, manifest.capabilities[0]);
    const descriptor = h.descriptor(.battery);
    try h.ensureCanonical(descriptor);
    try std.testing.expectEqual(h.Access.read, descriptor.access);
    try std.testing.expectEqual(@as(?i64, 0), descriptor.min);
    try std.testing.expectEqual(@as(?i64, 100), descriptor.max);

    try std.testing.expect(@hasDecl(Driver, "setup"));
    try std.testing.expect(@hasDecl(Driver, "init"));
    try std.testing.expect(@hasDecl(Driver, "enumerate"));
    try std.testing.expect(@hasDecl(Driver, "refresh"));
    try std.testing.expect(@hasDecl(Driver, "onAdvertisement"));
    try std.testing.expect(@hasDecl(Driver, "onGattValue"));
    try std.testing.expect(@hasDecl(Driver, "deinit"));
    try std.testing.expect(!@hasDecl(Driver, "execute"));
    try std.testing.expect(!@hasDecl(Driver, "poll"));
}

test "setup requires local owner confirmation and validates the BLE candidate" {
    const candidate = fixtures.candidate();
    var flow = fixtures.FakeFlow{};
    flow.init(fixtures.integration_id, candidate);
    const start_step = try flow.dispatchSetup(@This(), .start);
    try std.testing.expect(start_step == .information);
    try std.testing.expect(start_step.information.title.len != 0);
    try std.testing.expect(start_step.information.body.len != 0);
    try std.testing.expect(start_step.information.token.len == 16);

    const retry_step = try flow.dispatchSetup(@This(), .{ .retry = .{ .token = flow.current_token.? } });
    try std.testing.expect(retry_step == .information);

    const fields = [_]h.FieldValue{
        .{ .id = "identity", .value = .{ .text = fixtures.raw_ble_address_colon } },
    };
    const rejected_fields = try flow.dispatchSetup(@This(), .{ .fields = .{ .token = flow.current_token.?, .values = &fields } });
    try std.testing.expect(rejected_fields == .failure);
    try std.testing.expect(rejected_fields.failure.recoverable);

    // A stale token is rejected by the flow host before the driver sees it.
    const stale_input = h.Input{ .confirmation = .{ .token = std.mem.zeroes(h.StepToken) } };
    try std.testing.expectError(error.InvalidConfig, flow.dispatchSetup(@This(), stale_input));
    try std.testing.expect(flow.stale_rejections > 0);

    const confirmed = try flow.dispatchSetup(@This(), .{ .confirmation = .{ .token = flow.current_token.? } });
    try std.testing.expect(confirmed == .completion);

    var cancel_flow = fixtures.FakeFlow{};
    cancel_flow.init(fixtures.integration_id, candidate);
    const cancelled = try cancel_flow.dispatchSetup(@This(), .cancel);
    try std.testing.expect(cancelled == .failure);
    try std.testing.expect(!cancelled.failure.recoverable);

    // Wrong integration and malformed candidates fail without completing.
    var wrong_id_flow = fixtures.FakeFlow{};
    wrong_id_flow.init("other", candidate);
    try std.testing.expectError(error.InvalidConfig, wrong_id_flow.dispatchSetup(@This(), .start));

    var mdns_candidate = candidate;
    mdns_candidate.advertisement.transport = .mdns;
    var mdns_flow = fixtures.FakeFlow{};
    mdns_flow.init(fixtures.integration_id, mdns_candidate);
    const mdns_step = try mdns_flow.dispatchSetup(@This(), .start);
    try std.testing.expect(mdns_step == .failure);
    try std.testing.expect(mdns_step.failure.recoverable);

    const empty_candidate = h.Candidate{ .advertisement = .{ .transport = .ble } };
    var empty_flow = fixtures.FakeFlow{};
    empty_flow.init(fixtures.integration_id, empty_candidate);
    const empty_step = try empty_flow.dispatchSetup(@This(), .start);
    try std.testing.expect(empty_step == .failure);

    // Confirmation against an invalid candidate must not complete.
    const mdns_confirm = try mdns_flow.dispatchSetup(@This(), .{ .confirmation = .{ .token = mdns_flow.current_token.? } });
    try std.testing.expect(mdns_confirm == .failure);

    // Setup has no BLE service access and never initiates pairing or writes.
    var harness: fixtures.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try std.testing.expectEqual(@as(usize, 0), harness.ble.subscribe_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.read_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

test "init requires verified identity scoped secret and valid config" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();

    // Missing credential fails closed before touching BLE.
    try std.testing.expectError(error.Unauthorized, Driver.init(&harness.context, fixtures.validConfig()));
    try std.testing.expectEqual(@as(usize, 1), harness.secrets.get_calls);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.subscribe_count);

    var cfg = fixtures.validConfig();
    cfg.integration_id = "other";
    try std.testing.expectError(error.InvalidConfig, Driver.init(&harness.context, cfg));

    cfg = fixtures.validConfig();
    cfg.config_version = 2;
    try std.testing.expectError(error.InvalidConfig, Driver.init(&harness.context, cfg));

    cfg = fixtures.validConfig();
    cfg.external_id = "";
    try std.testing.expectError(error.InvalidConfig, Driver.init(&harness.context, cfg));

    const raw_addresses = [_][]const u8{
        fixtures.raw_ble_address_colon,
        fixtures.raw_ble_address_hyphen,
        fixtures.raw_ble_address_plain,
        fixtures.raw_ble_address_bluez,
    };
    for (raw_addresses) |raw_address| {
        cfg = fixtures.validConfig();
        cfg.external_id = raw_address;
        try std.testing.expectError(error.InvalidConfig, Driver.init(&harness.context, cfg));
    }

    cfg = fixtures.validConfig();
    cfg.endpoint = "";
    try std.testing.expectError(error.InvalidConfig, Driver.init(&harness.context, cfg));

    cfg = fixtures.validConfig();
    cfg.endpoint = "/org/bluez/hci0 with space";
    try std.testing.expectError(error.InvalidConfig, Driver.init(&harness.context, cfg));

    cfg = fixtures.validConfig();
    cfg.secret = null;
    try std.testing.expectError(error.InvalidConfig, Driver.init(&harness.context, cfg));

    cfg = fixtures.validConfig();
    cfg.secret = .{ .scope = "other", .key = fixtures.secret_key };
    try std.testing.expectError(error.Unauthorized, Driver.init(&harness.context, cfg));

    cfg = fixtures.validConfig();
    cfg.secret = .{ .scope = fixtures.secret_scope, .key = "" };
    try std.testing.expectError(error.Unauthorized, Driver.init(&harness.context, cfg));

    cfg = fixtures.validConfig();
    cfg.settings = "";
    try std.testing.expectError(error.InvalidConfig, Driver.init(&harness.context, cfg));

    try harness.putSecret(fixtures.secret_scope, fixtures.secret_key, "");
    try std.testing.expectError(error.Unauthorized, Driver.init(&harness.context, fixtures.validConfig()));

    var empty_harness: fixtures.Harness = .{};
    empty_harness.init(allocator);
    defer empty_harness.deinit();
    try empty_harness.putSecret(fixtures.secret_scope, fixtures.secret_key, fixtures.secret_value);
    empty_harness.secrets.get_error = error.Timeout;
    try std.testing.expectError(error.Timeout, Driver.init(&empty_harness.context, fixtures.validConfig()));

    // A denied subscription permission fails closed and releases partial state.
    var denied_harness: fixtures.Harness = .{};
    denied_harness.init(allocator);
    defer denied_harness.deinit();
    try denied_harness.putSecret(fixtures.secret_scope, fixtures.secret_key, fixtures.secret_value);
    denied_harness.ble.subscribe_error = error.Unauthorized;
    try std.testing.expectError(error.Unauthorized, Driver.init(&denied_harness.context, fixtures.validConfig()));
    try std.testing.expectEqual(@as(usize, 1), denied_harness.ble.subscribe_count);
    try std.testing.expectEqual(@as(usize, 0), denied_harness.ble.unsubscribe_count);
    try std.testing.expectEqual(@as(usize, 0), denied_harness.ble.write_count);
}

test "init and deinit are idempotent and release the subscription exactly once" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    try harness.putSecret(fixtures.secret_scope, fixtures.secret_key, fixtures.secret_value);

    var driver = try Driver.init(&harness.context, fixtures.validConfig());
    try std.testing.expectEqual(@as(usize, 1), harness.ble.subscribe_count);
    try std.testing.expectEqualStrings(fixtures.device_endpoint, harness.ble.last_subscribe_locator);
    try std.testing.expectEqualSlices(u8, &gatt.battery_service_uuid, &harness.ble.last_subscribe_service);
    try std.testing.expectEqualSlices(u8, &gatt.battery_level_characteristic_uuid, &harness.ble.last_subscribe_characteristic);

    driver.deinit();
    driver.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.ble.unsubscribe_count);
    try std.testing.expectEqualStrings(fixtures.device_endpoint, harness.ble.last_unsubscribe_locator);

    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try std.testing.expectError(error.Cancelled, driver.refresh(&sink_handle));
    var inventory = fixtures.RecordingInventory.init(allocator, manifest.capabilities);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();
    try std.testing.expectError(error.Cancelled, driver.enumerate(&inventory_handle));
    try std.testing.expectError(error.Cancelled, driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint, 1), &sink_handle));
    try std.testing.expectError(error.Cancelled, driver.onAdvertisement(fixtures.ble_report_service_only, &sink_handle));
    try std.testing.expectEqual(@as(usize, 0), harness.ble.read_count);
    try std.testing.expectEqual(@as(usize, 1), harness.ble.unsubscribe_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);

    // A fresh instance after deinit subscribes and unsubscribes once more.
    var second = try Driver.init(&harness.context, fixtures.validConfig());
    try std.testing.expectEqual(@as(usize, 2), harness.ble.subscribe_count);
    second.deinit();
    second.deinit();
    try std.testing.expectEqual(@as(usize, 2), harness.ble.unsubscribe_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

test "enumerate stages a stable device and read-only battery capability" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    var driver = try initDriver(&harness);
    defer driver.deinit();

    var inventory = fixtures.RecordingInventory.init(allocator, manifest.capabilities);
    defer inventory.deinit();
    var handle = inventory.asInventory();
    inventory.begin();
    try driver.enumerate(&handle);
    try inventory.commit();

    try std.testing.expectEqual(@as(usize, 1), inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings(fixtures.device_external_id, inventory.committed_devices.items[0].external_id);
    try std.testing.expect(inventory.committed_devices.items[0].name.len != 0);
    try std.testing.expectEqual(@as(usize, 1), inventory.committed_capabilities.items.len);
    const capability = inventory.committed_capabilities.items[0];
    try std.testing.expectEqualStrings(fixtures.device_external_id, capability.external_device);
    try std.testing.expectEqualStrings(capability_endpoint, capability.endpoint);
    try std.testing.expectEqual(h.Kind.battery, capability.kind);
    try h.ensureCanonical(capability.descriptor);
    try std.testing.expectEqual(h.Access.read, capability.descriptor.access);
    try std.testing.expect(!codec.isRawBleAddress(capability.external_device));
    try std.testing.expect(!std.mem.eql(u8, fixtures.raw_ble_address_colon, capability.endpoint));

    // Repeated enumeration yields identical stable keys; a rolled-back staging
    // attempt leaves the committed inventory untouched.
    inventory.begin();
    var handle2 = inventory.asInventory();
    try driver.enumerate(&handle2);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 1), inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings(fixtures.device_external_id, inventory.committed_devices.items[0].external_id);
    try std.testing.expectEqual(@as(usize, 1), inventory.committed_capabilities.items.len);

    inventory.begin();
    var handle3 = inventory.asInventory();
    try handle3.device("partial-device", "Partial");
    inventory.rollback();
    try std.testing.expectEqual(@as(usize, 1), inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings(fixtures.device_external_id, inventory.committed_devices.items[0].external_id);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

test "refresh reads GATT battery level and validates every malformed response" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    harness.clock = .{ .mono_ms = 100_000, .utc_ms = 1_700_000_000_600 };
    var driver = try initDriver(&harness);
    defer driver.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.ble.subscribe_count);

    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_77,
        99_750,
    );
    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try expectObservation(&sink, 0, 77, .confirmed);
    try std.testing.expectEqual(@as(u64, 1_700_000_000_350), sink.observations.items[0].observed_utc_ms);
    try std.testing.expectEqual(@as(usize, 1), harness.ble.read_count);

    // Boundary percentages are accepted.
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_0,
        99_800,
    );
    try driver.refresh(&sink_handle);
    try expectObservation(&sink, 1, 0, .confirmed);
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_100,
        99_900,
    );
    try driver.refresh(&sink_handle);
    try expectObservation(&sink, 2, 100, .confirmed);

    // Malformed payloads are rejected without emitting.
    const malformed_payloads = [_][]const u8{
        fixtures.gatt_invalid_empty[0..],
        fixtures.gatt_invalid_two[0..],
        fixtures.gatt_invalid_101[0..],
        fixtures.gatt_invalid_255[0..],
    };
    for (malformed_payloads) |payload| {
        try harness.ble.setRead(
            gatt.battery_service_uuid,
            gatt.battery_level_characteristic_uuid,
            fixtures.device_endpoint,
            payload,
            99_950,
        );
        var bad_sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
        defer bad_sink.deinit();
        var bad_handle = bad_sink.asSink();
        try std.testing.expectError(error.InvalidResponse, driver.refresh(&bad_handle));
        try std.testing.expectEqual(@as(usize, 0), bad_sink.observations.items.len);
    }

    // Wrong UUIDs or a stale locator in the read response are rejected.
    try harness.ble.setRead(
        fixtures.other_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_77,
        99_950,
    );
    var wrong_uuid_sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer wrong_uuid_sink.deinit();
    var wrong_uuid_handle = wrong_uuid_sink.asSink();
    try std.testing.expectError(error.InvalidResponse, driver.refresh(&wrong_uuid_handle));
    try std.testing.expectEqual(@as(usize, 0), wrong_uuid_sink.observations.items.len);

    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF",
        &fixtures.gatt_level_77,
        99_950,
    );
    var stale_sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer stale_sink.deinit();
    var stale_handle = stale_sink.asSink();
    try std.testing.expectError(error.Offline, driver.refresh(&stale_handle));
    try std.testing.expectEqual(@as(usize, 0), stale_sink.observations.items.len);

    // Transport errors propagate; the next read can recover.
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_76,
        99_990,
    );
    harness.ble.read_error = error.Timeout;
    var error_sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer error_sink.deinit();
    var error_handle = error_sink.asSink();
    try std.testing.expectError(error.Timeout, driver.refresh(&error_handle));
    try std.testing.expectEqual(@as(usize, 0), error_sink.observations.items.len);

    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_76,
        99_990,
    );
    try driver.refresh(&sink_handle);
    try expectObservation(&sink, 3, 76, .confirmed);

    // A sink failure is propagated and not reported as an observation.
    sink.fail_next = true;
    try std.testing.expectError(error.Busy, driver.refresh(&sink_handle));
    try std.testing.expectEqual(@as(usize, 4), sink.observations.items.len);
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 5), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

test "refresh honours cancellation before touching BLE" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    var driver = try initDriver(&harness);
    defer driver.deinit();
    const before_reads = harness.ble.read_count;
    harness.cancellation.cancel();
    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try std.testing.expectError(error.Cancelled, driver.refresh(&sink_handle));
    try std.testing.expectEqual(before_reads, harness.ble.read_count);
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    harness.cancellation.reset();
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_77,
        1_700_000_000_000,
    );
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
}

test "onGattValue validates UUIDs locator payload and emits with receipt time" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    harness.clock = .{ .mono_ms = 200_000, .utc_ms = 1_700_000_100_000 };
    var driver = try initDriver(&harness);
    defer driver.deinit();
    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint, 199_500), &sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try expectObservation(&sink, 0, 77, .confirmed);
    try std.testing.expectEqual(@as(u64, 1_700_000_099_500), sink.observations.items[0].observed_utc_ms);

    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_0, fixtures.device_endpoint, 199_600), &sink_handle);
    try expectObservation(&sink, 1, 0, .confirmed);
    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_100, fixtures.device_endpoint, 199_700), &sink_handle);
    try expectObservation(&sink, 2, 100, .confirmed);

    const malformed = [_][]const u8{
        fixtures.gatt_invalid_empty[0..],
        fixtures.gatt_invalid_two[0..],
        fixtures.gatt_invalid_101[0..],
        fixtures.gatt_invalid_255[0..],
    };
    for (malformed) |payload| {
        try std.testing.expectError(
            error.InvalidResponse,
            driver.onGattValue(fixtures.gattValue(payload, fixtures.device_endpoint, 199_800), &sink_handle),
        );
    }
    try std.testing.expectEqual(@as(usize, 3), sink.observations.items.len);

    var wrong_service = fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint, 199_900);
    wrong_service.service_uuid = fixtures.other_service_uuid;
    try std.testing.expectError(error.InvalidResponse, driver.onGattValue(wrong_service, &sink_handle));

    var wrong_characteristic = fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint, 199_900);
    wrong_characteristic.characteristic_uuid = fixtures.other_characteristic_uuid;
    try std.testing.expectError(error.InvalidResponse, driver.onGattValue(wrong_characteristic, &sink_handle));

    try std.testing.expectError(
        error.InvalidResponse,
        driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint_restarted, 199_900), &sink_handle),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_77, "", 199_900), &sink_handle),
    );
    try std.testing.expectEqual(@as(usize, 3), sink.observations.items.len);

    // A sink failure does not mark the notification as seen.
    sink.fail_next = true;
    try std.testing.expectError(
        error.Busy,
        driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_76, fixtures.device_endpoint, 199_950), &sink_handle),
    );
    try std.testing.expectEqual(@as(usize, 3), sink.observations.items.len);
    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_76, fixtures.device_endpoint, 199_950), &sink_handle);
    try std.testing.expectEqual(@as(usize, 4), sink.observations.items.len);
    try expectObservation(&sink, 3, 76, .confirmed);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

test "duplicate notifications are deduplicated while fresh samples emit" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    var driver = try initDriver(&harness);
    defer driver.deinit();
    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint, 2_000), &sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);

    // Exact duplicate notification: accepted silently, not emitted again.
    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint, 2_000), &sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);

    // Same value with a newer receipt time is fresh evidence.
    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint, 2_001), &sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);

    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_76, fixtures.device_endpoint, 2_002), &sink_handle);
    try std.testing.expectEqual(@as(usize, 3), sink.observations.items.len);
    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_76, fixtures.device_endpoint, 2_002), &sink_handle);
    try std.testing.expectEqual(@as(usize, 3), sink.observations.items.len);
    try expectObservation(&sink, 2, 76, .confirmed);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

test "read then notification emits fresh values in order" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    harness.clock = .{ .mono_ms = 50_000, .utc_ms = 1_700_000_200_000 };
    var driver = try initDriver(&harness);
    defer driver.deinit();
    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_77,
        49_900,
    );
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try expectObservation(&sink, 0, 77, .confirmed);
    try std.testing.expectEqual(@as(u64, 1_700_000_199_900), sink.observations.items[0].observed_utc_ms);

    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_76, fixtures.device_endpoint, 49_990), &sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try expectObservation(&sink, 1, 76, .confirmed);
    try std.testing.expectEqual(@as(u64, 1_700_000_199_990), sink.observations.items[1].observed_utc_ms);

    // Exact duplicate of the notification is dropped.
    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_76, fixtures.device_endpoint, 49_990), &sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);

    // A later read with fresh data emits too.
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_75,
        49_999,
    );
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 3), sink.observations.items.len);
    try expectObservation(&sink, 2, 75, .confirmed);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

test "reconnect after BlueZ restart resubscribes fresh data and rejects stale subscriptions" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    try harness.putSecret(fixtures.secret_scope, fixtures.secret_key, fixtures.secret_value);

    var first = try Driver.init(&harness.context, fixtures.validConfig());
    try std.testing.expectEqual(@as(usize, 1), harness.ble.subscribe_count);
    try std.testing.expectEqualStrings(fixtures.device_endpoint, harness.ble.last_subscribe_locator);

    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_77,
        1_700_000_000_000,
    );
    try first.refresh(&sink_handle);
    try driverOnGatt(&first, &fixtures.gatt_level_76, fixtures.device_endpoint, 1_700_000_000_100, &sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try expectObservation(&sink, 0, 77, .confirmed);
    try expectObservation(&sink, 1, 76, .confirmed);

    first.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.ble.unsubscribe_count);
    try std.testing.expectEqualStrings(fixtures.device_endpoint, harness.ble.last_unsubscribe_locator);

    var restarted_config = fixtures.validConfig();
    restarted_config.endpoint = fixtures.device_endpoint_restarted;
    var second = try Driver.init(&harness.context, restarted_config);
    defer second.deinit();
    try std.testing.expectEqual(@as(usize, 2), harness.ble.subscribe_count);
    try std.testing.expectEqualStrings(fixtures.device_endpoint_restarted, harness.ble.last_subscribe_locator);

    // Stable identity is preserved across the restart; no duplicate device.
    var inventory = fixtures.RecordingInventory.init(allocator, manifest.capabilities);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();
    inventory.begin();
    try second.enumerate(&inventory_handle);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 1), inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings(fixtures.device_external_id, inventory.committed_devices.items[0].external_id);
    try std.testing.expectEqual(@as(usize, 1), inventory.committed_capabilities.items.len);
    try std.testing.expectEqualStrings(capability_endpoint, inventory.committed_capabilities.items[0].endpoint);

    // A stale notification from the pre-restart subscription is rejected.
    const before = sink.observations.items.len;
    try std.testing.expectError(
        error.InvalidResponse,
        second.onGattValue(fixtures.gattValue(&fixtures.gatt_level_70, fixtures.device_endpoint, 1_700_000_000_200), &sink_handle),
    );
    try std.testing.expectEqual(before, sink.observations.items.len);

    // Fresh read and notification use the new verified locator.
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint_restarted,
        &fixtures.gatt_level_74,
        1_700_000_000_300,
    );
    try second.refresh(&sink_handle);
    try std.testing.expectEqual(before + 1, sink.observations.items.len);
    try expectObservation(&sink, before, 74, .confirmed);
    try driverOnGatt(&second, &fixtures.gatt_level_73, fixtures.device_endpoint_restarted, 1_700_000_000_400, &sink_handle);
    try std.testing.expectEqual(before + 2, sink.observations.items.len);
    try expectObservation(&sink, before + 1, 73, .confirmed);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

test "same driver resubscribes after disconnect and rejects stale notifications" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    var driver = try initDriver(&harness);
    defer driver.deinit();
    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    // BlueZ restart/disconnect: read fails offline and the old subscription is
    // treated as stale until a new subscribe succeeds.
    harness.ble.read_error = error.Offline;
    try std.testing.expectError(error.Offline, driver.refresh(&sink_handle));
    try std.testing.expectError(
        error.InvalidResponse,
        driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint, 10), &sink_handle),
    );
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);

    // Clearing the fault lets refresh resubscribe before reading fresh data.
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_70,
        1_700_000_000_500,
    );
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 2), harness.ble.subscribe_count);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try expectObservation(&sink, 0, 70, .confirmed);

    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_69, fixtures.device_endpoint, 1_700_000_000_600), &sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try expectObservation(&sink, 1, 69, .confirmed);

    driver.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.ble.unsubscribe_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

test "transient subscription failure during init recovers lazily on refresh" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    try harness.putSecret(fixtures.secret_scope, fixtures.secret_key, fixtures.secret_value);
    harness.ble.subscribe_error = error.Offline;
    var driver = try Driver.init(&harness.context, fixtures.validConfig());
    defer driver.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.ble.subscribe_count);

    harness.ble.subscribe_error = null;
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_77,
        1_700_000_000_700,
    );
    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 2), harness.ble.subscribe_count);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try expectObservation(&sink, 0, 77, .confirmed);

    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_78, fixtures.device_endpoint, 1_700_000_000_800), &sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try expectObservation(&sink, 1, 78, .confirmed);
    driver.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.ble.unsubscribe_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}

fn driverOnGatt(
    driver: *Driver,
    value: []const u8,
    locator: []const u8,
    receipt_mono_ms: u64,
    sink: *h.Sink,
) !void {
    try driver.onGattValue(fixtures.gattValue(value, locator, receipt_mono_ms), sink);
}

test "revoked permission fails closed and suppresses stale notifications" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    var driver = try initDriver(&harness);
    defer driver.deinit();
    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    // Permission is revoked at the transport boundary.
    harness.ble.read_error = error.Unauthorized;
    try std.testing.expectError(error.Unauthorized, driver.refresh(&sink_handle));
    try std.testing.expectEqual(@as(usize, 1), harness.ble.read_count);
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);

    // Subsequent reads and callbacks fail fast without further transport I/O.
    try std.testing.expectError(error.Unauthorized, driver.refresh(&sink_handle));
    try std.testing.expectEqual(@as(usize, 1), harness.ble.read_count);
    try std.testing.expectError(
        error.Unauthorized,
        driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_77, fixtures.device_endpoint, 100), &sink_handle),
    );
    try std.testing.expectError(error.Unauthorized, driver.onAdvertisement(fixtures.ble_report_manufacturer_only, &sink_handle));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);

    // Reconnect init is denied while permission is revoked.
    harness.ble.subscribe_error = error.Unauthorized;
    try std.testing.expectError(error.Unauthorized, Driver.init(&harness.context, fixtures.validConfig()));
    try std.testing.expectEqual(@as(usize, 2), harness.ble.subscribe_count);
}

test "onAdvertisement decodes the manufacturer fixture without trusting advertisements" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    harness.clock = .{ .mono_ms = 40_000, .utc_ms = 1_700_000_300_000 };
    var driver = try initDriver(&harness);
    defer driver.deinit();
    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    try std.testing.expectEqual(@as(usize, 1), harness.ble.subscribe_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.read_count);

    // Partial, unknown-company, malformed, invalid-level and conflicting
    // advertisements are ignored without error or observations.
    try driver.onAdvertisement(fixtures.ble_report_service_only, &sink_handle);
    try driver.onAdvertisement(fixtures.ble_report_unknown_company, &sink_handle);
    try driver.onAdvertisement(fixtures.ble_report_malformed, &sink_handle);
    try driver.onAdvertisement(fixtures.ble_report_invalid_level, &sink_handle);
    try driver.onAdvertisement(fixtures.ble_report_conflicting, &sink_handle);
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);

    // The separate manufacturer advertisement decoder emits an estimated
    // (unverified) observation, never a confirmed one.
    try driver.onAdvertisement(fixtures.ble_report_manufacturer_only, &sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try expectObservation(&sink, 0, 77, .estimated);
    try std.testing.expect(sink.observations.items[0].quality != .confirmed);
    try std.testing.expectEqual(@as(u64, 1_700_000_263_000), sink.observations.items[0].observed_utc_ms);

    // A mixed advertisement containing a valid record decodes once.
    try driver.onAdvertisement(fixtures.ble_report_mixed, &sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try expectObservation(&sink, 1, 77, .estimated);

    // Advertisements never trigger connection, read, subscription or writes,
    // and the untrusted address never becomes device identity.
    try std.testing.expectEqual(@as(usize, 1), harness.ble.subscribe_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.read_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
    var inventory = fixtures.RecordingInventory.init(allocator, manifest.capabilities);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();
    inventory.begin();
    try driver.enumerate(&inventory_handle);
    try inventory.commit();
    try std.testing.expectEqualStrings(fixtures.device_external_id, inventory.committed_devices.items[0].external_id);
    try std.testing.expect(!std.mem.eql(u8, fixtures.raw_ble_address_colon, inventory.committed_devices.items[0].external_id));
    try std.testing.expect(!std.mem.eql(u8, "untrusted-rotating-address", inventory.committed_devices.items[0].external_id));
}

test "read-only driver exposes zero unauthorized writes across its lifecycle" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    var driver = try initDriver(&harness);
    defer driver.deinit();

    var inventory = fixtures.RecordingInventory.init(allocator, manifest.capabilities);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();
    inventory.begin();
    try driver.enumerate(&inventory_handle);
    try inventory.commit();

    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_77,
        1_700_000_000_000,
    );
    try driver.refresh(&sink_handle);
    try driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_76, fixtures.device_endpoint, 1_700_000_000_100), &sink_handle);
    try driver.onAdvertisement(fixtures.ble_report_mixed, &sink_handle);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
    try std.testing.expect(!@hasDecl(Driver, "execute"));

    // Read-only capability descriptors never advertise writable access.
    try std.testing.expectEqual(h.Access.read, h.descriptor(.battery).access);
}

test "init with unsupported notifications remains read-only and rejects callbacks" {
    const allocator = std.testing.allocator;
    var harness: fixtures.Harness = .{};
    harness.init(allocator);
    defer harness.deinit();
    try harness.putSecret(fixtures.secret_scope, fixtures.secret_key, fixtures.secret_value);
    harness.ble.subscribe_error = error.Unsupported;
    var driver = try Driver.init(&harness.context, fixtures.validConfig());
    defer driver.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.ble.subscribe_count);

    var sink = fixtures.RecordingSink.init(allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    // Reads still work when notifications are not advertised.
    try harness.ble.setRead(
        gatt.battery_service_uuid,
        gatt.battery_level_characteristic_uuid,
        fixtures.device_endpoint,
        &fixtures.gatt_level_77,
        1_700_000_000_000,
    );
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try expectObservation(&sink, 0, 77, .confirmed);

    // No subscription was established, so stale/unnegotiated notifications
    // are rejected and deinit does not unsubscribe.
    try std.testing.expectError(
        error.InvalidResponse,
        driver.onGattValue(fixtures.gattValue(&fixtures.gatt_level_76, fixtures.device_endpoint, 1_700_000_000_100), &sink_handle),
    );
    driver.deinit();
    try std.testing.expectEqual(@as(usize, 0), harness.ble.unsubscribe_count);
    try std.testing.expectEqual(@as(usize, 0), harness.ble.write_count);
}
