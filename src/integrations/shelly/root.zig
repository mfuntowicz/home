const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const client_mod = @import("client.zig");
const setup_mod = @import("setup.zig");

const Client = client_mod.Client;

pub const manifest: h.Manifest = .{
    .id = "shelly",
    .name = "Shelly Energy Meter",
    .config_version = 1,
    .link = .local_poll,
    .matches = &.{.{ .mdns = codec.service_type }},
    .capabilities = &client_mod.supported_kinds,
};

/// Pure discovery metadata filter for `_shelly._tcp.local.` advertisements.
/// The service instance name is the device-id hint and is verified against
/// `Shelly.GetDeviceInfo` during setup; no I/O or trust decision occurs here.
pub fn identify(ad: h.Advertisement) ?h.Hint {
    if (!codec.isShellyServiceType(ad.service_type)) return null;
    const external_id = codec.instanceIdentity(ad.instance_name) orelse return null;
    const gen = codec.txtGen(ad.attributes) orelse return null;
    if (gen < 2) return null;
    const app = codec.txtEnergyMeterApp(ad.attributes) orelse return null;
    return .{
        .external_id = external_id,
        .model = app,
    };
}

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

test "manifest declares read-only local polling for Shelly energy meters" {
    try std.testing.expectEqualStrings("shelly", manifest.id);
    try std.testing.expectEqualStrings("Shelly Energy Meter", manifest.name);
    try std.testing.expectEqual(@as(u16, 1), manifest.config_version);
    try std.testing.expectEqual(h.Link.local_poll, manifest.link);
    try std.testing.expectEqual(@as(usize, 1), manifest.matches.len);
    try std.testing.expectEqualStrings("_shelly._tcp.local.", manifest.matches[0].mdns);
    const expected = [_]h.Kind{ .power_flow, .energy, .energy_returned };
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

test "identify accepts validated energy-meter advertisements with or without trailing dot" {
    const fx = @import("fixtures.zig");
    const with_dot = h.Advertisement{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_shelly._tcp.local.",
        .instance_name = fx.device_id ++ ".",
        .addresses = &.{fx.endpoint},
        .port = 80,
        .attributes = fx.discovery_txt,
    };
    const hint_dot = identify(with_dot) orelse return error.MissingHint;
    try std.testing.expectEqualStrings(fx.device_id, hint_dot.external_id.?);
    try std.testing.expectEqualStrings("ProEM", hint_dot.model.?);

    const without_dot = h.Advertisement{
        .transport = .mdns,
        .service_type = "_SHELLY._tcp.local.",
        .instance_name = fx.device_id,
        .attributes = fx.discovery_txt_semicolon,
    };
    const hint_plain = identify(without_dot) orelse return error.MissingHint;
    try std.testing.expectEqualStrings(fx.device_id, hint_plain.external_id.?);
    try std.testing.expectEqualStrings("ProEM", hint_plain.model.?);

    const variants = [_]h.Advertisement{
        .{ .service_type = "_hue._tcp.local.", .instance_name = fx.device_id, .attributes = fx.discovery_txt },
        .{ .service_type = "_shelly._tcp.local.", .instance_name = "ShellyProEM50-001122334455", .attributes = fx.discovery_txt },
        .{ .service_type = "_shelly._tcp.local.", .instance_name = fx.device_id, .attributes = fx.discovery_txt_gen1 },
        .{ .service_type = "_shelly._tcp.local.", .instance_name = fx.device_id, .attributes = fx.discovery_txt_missing_gen },
        .{ .service_type = "_shelly._tcp.local.", .instance_name = fx.device_id, .attributes = fx.discovery_txt_missing_app },
        .{ .service_type = "_shelly._tcp.local.", .instance_name = fx.device_id, .attributes = fx.discovery_txt_app_unsupported },
        .{ .service_type = "_shelly._tcp.local.", .instance_name = fx.device_id, .attributes = fx.discovery_txt_duplicate_gen },
        .{ .service_type = "_shelly._tcp.local.", .instance_name = "", .attributes = fx.discovery_txt },
        .{ .service_type = "_shelly._tcp.local.", .instance_name = fx.device_id, .attributes = "" },
    };
    for (variants) |ad| {
        try std.testing.expect(identify(ad) == null);
    }

    const contains_em = h.Advertisement{
        .service_type = "_shelly._tcp.local.",
        .instance_name = "shellyem3-001122334455",
        .attributes = "gen=2\napp=ShellyProEM50",
    };
    const em_hint = identify(contains_em) orelse return error.MissingHint;
    try std.testing.expectEqualStrings("ShellyProEM50", em_hint.model.?);
}

test "driver lifecycle enumerates and refreshes channels through fixtures" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();

    try harness.transport.script(codec.rpc_get_device_info, 200, fx.device_info);
    var driver = try Driver.init(&harness.context, fx.localConfig(fx.settings));
    defer driver.deinit();

    try harness.transport.script(codec.rpc_get_status, 200, fx.status_two_channels);
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, manifest.capabilities);
    defer inventory.deinit();
    inventory.begin();
    var inventory_handle = inventory.asInventory();
    try driver.enumerate(&inventory_handle);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 2), inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings("em1:0", inventory.committed_devices.items[0].external_id);
    try std.testing.expectEqualStrings("Utility panel channel 0", inventory.committed_devices.items[0].name);
    try std.testing.expect(inventory.hasCapability("em1:0", "em1:0", .power_flow));
    try std.testing.expect(inventory.hasCapability("em1:0", "em1:0", .energy));
    try std.testing.expect(inventory.hasCapability("em1:0", "em1:0", .energy_returned));

    var sink = fx.RecordingSink.init(std.testing.allocator, manifest.capabilities);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try harness.transport.script(codec.rpc_get_status, 200, fx.status_two_channels);
    try driver.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 6), sink.observations.items.len);
    const solar_power = sink.find("em1:0", .power_flow).?;
    try std.testing.expectEqual(@as(i64, -457), solar_power.value.integer);
    try std.testing.expectEqual(h.Quality.confirmed, solar_power.quality);
    try std.testing.expectEqual(harness.clock.utc_ms, solar_power.observed_utc_ms);

    // All recorded requests remain unauthenticated GETs to port 80.
    for (harness.transport.requests.items) |request| {
        try std.testing.expect(std.mem.startsWith(u8, request.key, "GET "));
        try std.testing.expectEqual(@as(u16, 80), request.port);
        try std.testing.expectEqual(@as(usize, 0), request.headers);
        try std.testing.expect(!request.has_tls);
        try std.testing.expectEqual(@as(usize, 0), request.body.len);
    }

    driver.deinit();
    driver.deinit();
    try std.testing.expectError(error.Cancelled, driver.refresh(&sink_handle));
}
