const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const client_mod = @import("client.zig");
const setup_mod = @import("setup.zig");

const Client = client_mod.Client;

pub const manifest: h.Manifest = .{
    .id = "unifi_protect",
    .name = "Ubiquiti UniFi Protect",
    .config_version = 1,
    .link = .local_poll,
    .matches = &.{},
    .capabilities = &codec.supported_kinds,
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

    pub fn deinit(self: *Driver) void {
        self.client.close();
    }
};

test "manifest declares the exact read-only UniFi Protect polling contract" {
    try std.testing.expectEqualStrings("unifi_protect", manifest.id);
    try std.testing.expectEqualStrings("Ubiquiti UniFi Protect", manifest.name);
    try std.testing.expectEqual(@as(u16, 1), manifest.config_version);
    try std.testing.expectEqual(h.Link.local_poll, manifest.link);
    try std.testing.expectEqual(@as(usize, 0), manifest.matches.len);

    const expected = [_]h.Kind{ .device_status, .recording_state, .motion, .event };
    try std.testing.expectEqual(expected.len, manifest.capabilities.len);
    for (expected, manifest.capabilities) |want, got| {
        try std.testing.expectEqual(want, got);
        try h.ensureCanonical(h.descriptor(got));
        try std.testing.expectEqual(h.Access.read, h.descriptor(got).access);
    }
    try std.testing.expect(!@hasDecl(Driver, "execute"));
    try std.testing.expect(!@hasDecl(Driver, "poll"));
    try std.testing.expect(@hasDecl(Driver, "setup"));
    try std.testing.expect(@hasDecl(Driver, "init"));
    try std.testing.expect(@hasDecl(Driver, "enumerate"));
    try std.testing.expect(@hasDecl(Driver, "refresh"));
    try std.testing.expect(@hasDecl(Driver, "deinit"));
}

test "driver lifecycle enumerates cameras and processes baseline and motion events" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try harness.putSecret();

    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    var driver = try Driver.init(&harness.context, fx.localConfig(fx.settings));
    defer driver.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCountFor(codec.path_bootstrap));

    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, &codec.supported_kinds);
    defer inventory.deinit();
    inventory.begin();
    var inventory_handle = inventory.asInventory();
    try driver.enumerate(&inventory_handle);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 2), inventory.committed_devices.items.len);
    try std.testing.expect(inventory.hasCapability("camera:" ++ fx.camera_1_id, codec.capability_endpoint, .device_status));
    try std.testing.expect(inventory.hasCapability("camera:" ++ fx.camera_1_id, codec.capability_endpoint, .recording_state));
    try std.testing.expect(inventory.hasCapability("camera:" ++ fx.camera_1_id, codec.capability_endpoint, .motion));
    try std.testing.expect(inventory.hasCapability("camera:" ++ fx.camera_1_id, codec.doorbell_event_endpoint, .event));
    try std.testing.expect(inventory.hasCapability("camera:" ++ fx.camera_1_id, codec.motion_event_endpoint, .event));

    var sink = fx.RecordingSink.init(std.testing.allocator, &codec.supported_kinds);
    defer sink.deinit();
    var out = sink.asSink();
    harness.transport.clearReplies();
    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    try harness.transport.script(codec.path_events, 200, fx.events_baseline);
    try driver.refresh(&out);
    try std.testing.expectEqual(@as(usize, 6), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    try std.testing.expect(sink.find("camera:" ++ fx.camera_1_id, .motion).?.value.boolean);

    harness.transport.clearReplies();
    try harness.transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    try harness.transport.script(codec.path_events, 200, fx.events_new_motion_start);
    try driver.refresh(&out);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    try std.testing.expectEqualStrings(codec.motion_event_endpoint, sink.events.items[0].endpoint);
    try std.testing.expectEqualStrings("evt-motion-start-0001", sink.events.items[0].vendor_event_id);

    for (harness.transport.requests.items) |request| {
        try std.testing.expect(std.mem.startsWith(u8, request.key, "GET "));
        try std.testing.expectEqual(@as(usize, 0), request.body.len);
        try std.testing.expectEqual(@as(usize, 2), request.headers.len);
        try std.testing.expect(!request.has_http_peer);
        try std.testing.expect(request.tls_peer != null);
        try std.testing.expectEqualStrings(fx.tls_id, request.tls_peer.?.external_id);
        try std.testing.expectEqualStrings(fx.certificate_sha256, request.tls_peer.?.certificate_sha256.?);
    }

    const before_close = harness.transport.requestCount();
    driver.deinit();
    driver.deinit();
    try std.testing.expectError(error.Cancelled, driver.refresh(&out));
    try std.testing.expectEqual(before_close, harness.transport.requestCount());
}

test {
    _ = @import("fixtures.zig");
    _ = @import("codec.zig");
    _ = @import("client.zig");
    _ = @import("setup.zig");
    _ = codec;
}
