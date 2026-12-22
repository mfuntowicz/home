const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const client_mod = @import("client.zig");
const setup_mod = @import("setup.zig");

const Client = client_mod.Client;

pub const manifest: h.Manifest = .{
    .id = "unifi_network",
    .name = "Ubiquiti UniFi Network",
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

    pub fn deinit(self: *Driver) void {
        self.client.close();
    }
};

test "manifest declares exact read-only UniFi Network polling contract" {
    try std.testing.expectEqualStrings("unifi_network", manifest.id);
    try std.testing.expectEqualStrings("Ubiquiti UniFi Network", manifest.name);
    try std.testing.expectEqual(@as(u16, 1), manifest.config_version);
    try std.testing.expectEqual(h.Link.local_poll, manifest.link);
    try std.testing.expectEqual(@as(usize, 0), manifest.matches.len);
    const expected = [_]h.Kind{
        .device_status,
        .wan_status,
        .client_count,
        .port_state,
        .link_speed,
        .event,
    };
    try std.testing.expectEqual(expected.len, manifest.capabilities.len);
    for (expected, manifest.capabilities) |want, got| {
        try std.testing.expectEqual(want, got);
        try h.ensureCanonical(h.descriptor(got));
        try std.testing.expectEqual(h.Access.read, h.descriptor(got).access);
    }
    try std.testing.expectEqual(h.Unit.count, h.descriptor(.client_count).unit);
    try std.testing.expectEqual(h.Unit.mbps, h.descriptor(.link_speed).unit);
    try std.testing.expect(!@hasDecl(Driver, "execute"));
    try std.testing.expect(!@hasDecl(Driver, "poll"));
    try std.testing.expect(@hasDecl(Driver, "setup"));
    try std.testing.expect(@hasDecl(Driver, "init"));
    try std.testing.expect(@hasDecl(Driver, "enumerate"));
    try std.testing.expect(@hasDecl(Driver, "refresh"));
    try std.testing.expect(@hasDecl(Driver, "deinit"));
}

test "driver wiring initializes enumerates refreshes and deinitializes idempotently" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try harness.putDefaultSecret();

    try fx.scriptEnumeration(&harness.transport);
    var driver = try Driver.init(&harness.context, harness.instanceConfig());
    defer driver.deinit();
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCountFor(codec.request_devices));

    try fx.scriptEnumeration(&harness.transport);
    var inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();
    try driver.enumerate(&inventory_handle);
    try std.testing.expect(inventory.findDevice(fx.gateway_id) != null);
    try std.testing.expect(inventory.findDevice(fx.port1_id) != null);
    try std.testing.expect(inventory.hasCapability(fx.gateway_id, .wan_status));
    try std.testing.expect(inventory.hasCapability(fx.port1_id, .link_speed));

    try fx.scriptDefaultRefresh(&harness.transport);
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try driver.refresh(&sink_handle);
    try std.testing.expectEqualStrings("up", sink.find(fx.gateway_id, .wan_status).?.value.symbol);
    try std.testing.expectEqual(@as(i64, 4), sink.find(fx.gateway_id, .client_count).?.value.integer);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    for (harness.transport.requests.items) |request| {
        try std.testing.expect(std.mem.startsWith(u8, request.key, "GET "));
        try std.testing.expectEqual(@as(usize, 0), request.body.len);
        try std.testing.expectEqual(@as(usize, 2), request.header_count);
        try std.testing.expect(request.api_key_ok and request.accept_ok);
        try std.testing.expect(request.has_certificate_pin);
        try std.testing.expectEqualStrings(fx.certificate_sha256, request.peer_certificate_sha256);
        try std.testing.expectEqualStrings(fx.tls_id, request.peer_external_id);
    }

    driver.deinit();
    driver.deinit();
    const after_close = harness.transport.requestCount();
    try std.testing.expectError(error.Cancelled, driver.refresh(&sink_handle));
    try std.testing.expectEqual(after_close, harness.transport.requestCount());
}

test {
    _ = @import("fixtures.zig");
    _ = @import("codec.zig");
    _ = @import("client.zig");
    _ = @import("setup.zig");
    _ = codec;
}
