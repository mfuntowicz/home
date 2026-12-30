const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const client_mod = @import("client.zig");
const setup_mod = @import("setup.zig");

const Client = client_mod.Client;

pub const manifest: h.Manifest = .{
    .id = "smartthings",
    .name = "Samsung SmartThings",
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

    pub fn execute(self: *Driver, cmd: h.Write) h.DriverError!h.Delivery {
        return self.client.execute(cmd);
    }

    pub fn deinit(self: *Driver) void {
        self.client.close();
    }
};

test "manifest declares the exact SmartThings local polling contract" {
    try std.testing.expectEqualStrings("smartthings", manifest.id);
    try std.testing.expectEqualStrings("Samsung SmartThings", manifest.name);
    try std.testing.expectEqual(@as(u16, 1), manifest.config_version);
    try std.testing.expectEqual(h.Link.local_poll, manifest.link);
    try std.testing.expectEqual(@as(usize, 0), manifest.matches.len);
    const expected = [_]h.Kind{
        .power,
        .energy,
        .power_draw,
        .machine_state,
        .remaining_time,
        .machine_action,
        .wrinkle_prevention,
        .sanitize,
        .machine_remote_control,
    };
    try std.testing.expectEqual(expected.len, manifest.capabilities.len);
    for (expected, manifest.capabilities) |want, got| {
        try std.testing.expectEqual(want, got);
        try h.ensureCanonical(h.descriptor(got));
    }
    try std.testing.expect(@hasDecl(Driver, "execute"));
    try std.testing.expect(!@hasDecl(Driver, "poll"));
}

test "SmartThings lifecycle uses DTLS identity, resource inventory and guarded writes" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try harness.putDefaultSecret();
    try fx.scriptCapture(&harness.dtls, std.testing.allocator, fx.air_dresser_di, fx.air_dresser_capture_json);

    var flow: fx.FakeSetupFlow = .{};
    flow.init(std.testing.allocator, codec.integration_id, fx.manualCandidate(), harness.dtls.asTransport());
    defer flow.deinit();
    const start = try flow.dispatchSetup(@This(), .start);
    try std.testing.expect(start == .form);
    const values = [_]h.FieldValue{
        .{ .id = setup_mod.field_host, .value = .{ .host = fx.host } },
        .{ .id = setup_mod.field_port, .value = .{ .text = "49154" } },
    };
    const completed = try flow.dispatchSetup(@This(), .{ .fields = .{
        .token = start.form.token,
        .values = &values,
    } });
    try std.testing.expect(completed == .completion);
    try std.testing.expectEqualStrings(fx.air_dresser_di, completed.completion.external_id.?);
    try std.testing.expectEqualStrings(fx.host, completed.completion.endpoint.?);
    try std.testing.expectEqual(@as(?u16, fx.port), completed.completion.port);
    try std.testing.expectEqualStrings(codec.secret_key, completed.completion.secret_key.?);
    try std.testing.expectEqualStrings(fx.combined_pem, completed.completion.secret_value.?);
    try std.testing.expectEqualStrings(codec.settings_json, completed.completion.settings_json.?);
    try std.testing.expectEqual(@as(usize, 1), harness.dtls.mint_count);
    try std.testing.expectEqual(@as(usize, 1), harness.dtls.close_count);
    try std.testing.expectEqual(@as(u32, codec.dtls_open_timeout_ms), harness.dtls.last_open.?.timeout_ms);
    try std.testing.expectEqual(@as(u16, codec.mtu), harness.dtls.last_open.?.mtu);

    var driver = try Driver.init(&harness.context, harness.instanceConfig(fx.air_dresser_di));
    defer driver.deinit();
    try std.testing.expectEqual(@as(usize, 2), harness.dtls.open_count);

    var inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();
    try driver.enumerate(&inventory_handle);
    try std.testing.expectEqual(@as(usize, 1), inventory.devices.items.len);
    try std.testing.expectEqualStrings(fx.air_dresser_di, inventory.devices.items[0].external_id);
    for ([_]h.Kind{ .power, .energy, .machine_state, .remaining_time, .machine_action, .wrinkle_prevention, .sanitize, .machine_remote_control }) |kind| {
        try std.testing.expect(inventory.hasCapability(kind));
    }
    try std.testing.expect(!inventory.hasCapability(.power_draw));

    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(i64, 63600), sink.find(.energy).?.value.integer);
    try std.testing.expectEqual(@as(i64, 2340), sink.find(.remaining_time).?.value.integer);
    try std.testing.expectEqualStrings("ready", sink.find(.machine_state).?.value.symbol);
    try std.testing.expect(!sink.find(.power).?.value.boolean);
    try std.testing.expect(!sink.find(.machine_remote_control).?.value.boolean);
    try std.testing.expect(sink.find(.power_draw) == null);

    const before_denied_posts = harness.dtls.postCount();
    const denied = fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "start" }, harness.clock.mono_ms + 5_000);
    try std.testing.expectEqual(h.Delivery.rejected, try driver.execute(denied));
    try std.testing.expectEqual(before_denied_posts, harness.dtls.postCount());

    const remote_true = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.remoteControlEnabled\":\"true\"}");
    defer std.testing.allocator.free(remote_true);
    try harness.dtls.putScript(codec.path_remote, .{ .payload = remote_true });
    const accepted = fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "start" }, harness.clock.mono_ms + 5_000);
    try std.testing.expectEqual(h.Delivery.submitted, try driver.execute(accepted));
    try std.testing.expectEqual(@as(usize, 1), harness.dtls.countMethodPath(.post, codec.path_operational));

    try harness.dtls.putScript(codec.path_operational, .{ .method = .post, .poll_error = error.Timeout });
    const before_timeout_posts = harness.dtls.postCount();
    try std.testing.expectEqual(h.Delivery.uncertain, try driver.execute(accepted));
    try std.testing.expectEqual(before_timeout_posts + 1, harness.dtls.postCount());

    driver.deinit();
    driver.deinit();
    try std.testing.expectEqual(@as(usize, 2), harness.dtls.close_count);
    try std.testing.expectError(error.Cancelled, driver.refresh(&sink_handle));
}

test "washer indefinite identity verifies setup, read-only inventory and reopen mismatch close" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try fx.scriptCapture(&harness.dtls, std.testing.allocator, fx.washer_di, fx.washer_capture_json);
    try harness.dtls.putScript(codec.path_oic_d, .{ .payload = fx.washer_identity_cbor });

    var flow: fx.FakeSetupFlow = .{};
    flow.init(std.testing.allocator, codec.integration_id, fx.manualCandidate(), harness.dtls.asTransport());
    defer flow.deinit();
    const start = try flow.dispatchSetup(@This(), .start);
    try std.testing.expect(start == .form);
    const values = [_]h.FieldValue{
        .{ .id = setup_mod.field_host, .value = .{ .host = fx.host } },
        .{ .id = setup_mod.field_port, .value = .{ .text = "49154" } },
    };
    const completed = try flow.dispatchSetup(@This(), .{ .fields = .{
        .token = start.form.token,
        .values = &values,
    } });
    try std.testing.expect(completed == .completion);
    const completion = completed.completion;
    try std.testing.expectEqualStrings(fx.washer_di, completion.external_id.?);
    try std.testing.expectEqualStrings(fx.host, completion.endpoint.?);

    try harness.putSecret(codec.integration_id, completion.secret_key.?, completion.secret_value.?);
    const config: h.InstanceConfig = .{
        .integration_id = codec.integration_id,
        .config_version = 1,
        .external_id = completion.external_id.?,
        .endpoint = completion.endpoint.?,
        .port = completion.port,
        .secret = .{ .scope = codec.integration_id, .key = completion.secret_key.? },
        .settings = completion.settings_json.?,
    };
    var driver = try Driver.init(&harness.context, config);
    defer driver.deinit();

    var inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();
    try driver.enumerate(&inventory_handle);
    try std.testing.expectEqual(@as(usize, 1), inventory.devices.items.len);
    try std.testing.expectEqualStrings(fx.washer_di, inventory.devices.items[0].external_id);
    try std.testing.expect(inventory.hasCapability(.machine_state));
    try std.testing.expect(inventory.hasCapability(.remaining_time));

    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try driver.refresh(&sink_handle);
    try std.testing.expectEqualStrings("ready", sink.find(.machine_state).?.value.symbol);
    try std.testing.expectEqual(@as(i64, 9780), sink.find(.remaining_time).?.value.integer);
    try std.testing.expectEqual(@as(usize, 0), harness.dtls.postCount());

    driver.deinit();
    const closes_before_mismatch = harness.dtls.close_count;
    const other_identity = try fx.oicdPayload(std.testing.allocator, fx.other_di);
    defer std.testing.allocator.free(other_identity);
    try harness.dtls.putScript(codec.path_oic_d, .{ .payload = other_identity });
    try std.testing.expectError(error.InvalidResponse, Driver.init(&harness.context, config));
    try std.testing.expectEqual(closes_before_mismatch + 1, harness.dtls.close_count);
    try std.testing.expectEqual(@as(usize, 0), harness.dtls.postCount());
}
