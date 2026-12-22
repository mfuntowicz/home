const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const client_mod = @import("client.zig");
const setup_mod = @import("setup.zig");

const Client = client_mod.Client;

pub const manifest: h.Manifest = .{
    .id = "hue",
    .name = "Philips Hue",
    .config_version = 1,
    .link = .local_push,
    .matches = &.{.{ .mdns = "_hue._tcp.local." }},
    .capabilities = &.{
        .power,
        .brightness,
        .color_temperature,
        .rgb,
        .motion,
        .illuminance,
        .temperature,
        .battery,
        .button,
    },
};

/// Pure metadata filter for shared mDNS matching. The bridge ID advertised in
/// the TXT record is only a hint; init verifies it before using credentials.
pub fn identify(ad: h.Advertisement) ?h.Hint {
    if (!codec.isHueServiceType(ad.service_type)) return null;
    const bridge_id = codec.extractBridgeId(ad.attributes);
    if (ad.instance_name.len == 0 and bridge_id == null) return null;
    return .{
        .external_id = bridge_id,
        .model = codec.extractModel(ad.attributes),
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

    pub fn poll(self: *Driver, out: *h.Sink, budget_ms: u32) h.DriverError!void {
        try self.client.drainEvents(out, budget_ms);
    }

    pub fn execute(self: *Driver, cmd: h.Write) h.DriverError!h.Delivery {
        return self.client.write(cmd);
    }

    pub fn deinit(self: *Driver) void {
        self.client.close();
    }

    /// Signals that new or removed Hue resources require re-enumeration. The
    /// host calls enumerate when this returns true (or on its reconcile timer).
    pub fn takeInventoryChange(self: *Driver) bool {
        return self.client.takeInventoryDirty();
    }

    /// Signals that the event stream reconnected or skipped an event, so the
    /// host must run refresh for a full state resync.
    pub fn takeResyncRequest(self: *Driver) bool {
        return self.client.takeResync();
    }
};

test "manifest declares Hue discovery, push link and demo capabilities" {
    _ = codec;
    _ = client_mod;
    _ = setup_mod;
    _ = @import("fixtures.zig");
    try std.testing.expectEqualStrings("hue", manifest.id);
    try std.testing.expectEqual(h.Link.local_push, manifest.link);
    try std.testing.expectEqualStrings("_hue._tcp.local.", manifest.matches[0].mdns);
    const expected = [_]h.Kind{
        .power,
        .brightness,
        .color_temperature,
        .rgb,
        .motion,
        .illuminance,
        .temperature,
        .battery,
        .button,
    };
    try std.testing.expectEqual(expected.len, manifest.capabilities.len);
    for (expected) |kind| {
        var found = false;
        for (manifest.capabilities) |declared| {
            if (declared == kind) found = true;
        }
        try std.testing.expect(found);
        try h.ensureCanonical(h.descriptor(kind));
    }
}

test "identify is pure and deduplicates announcements by advertised bridge ID" {
    const fx = @import("fixtures.zig");
    const ad_a = h.Advertisement{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = "_hue._tcp.local.",
        .instance_name = "Philips Hue bridge",
        .addresses = &.{"192.0.2.10"},
        .port = 443,
        .attributes = fx.discovery_txt,
    };
    const ad_b = h.Advertisement{
        .transport = .mdns,
        .interface = "wlan0",
        .service_type = "_hue._tcp.local.",
        .instance_name = "Philips Hue bridge (duplicate)",
        .addresses = &.{"192.0.2.11"},
        .port = 443,
        .attributes = fx.discovery_txt,
    };
    const hint_a = identify(ad_a) orelse return error.MissingHint;
    const hint_b = identify(ad_b) orelse return error.MissingHint;
    try std.testing.expectEqualStrings(fx.primary_bridge_id, hint_a.external_id.?);
    try std.testing.expectEqualStrings(fx.primary_bridge_id, hint_b.external_id.?);
    try std.testing.expectEqualStrings("BSB002", hint_a.model.?);
    try std.testing.expectEqualStrings("BSB002", hint_b.model.?);

    const other = identify(.{
        .service_type = "_other._tcp.local.",
        .instance_name = "Other device",
        .attributes = fx.discovery_txt,
    });
    try std.testing.expect(other == null);

    // No I/O: identify only reads the normalized advertisement metadata.
    const missing_identity = identify(.{
        .service_type = "_hue._tcp.local.",
        .instance_name = "",
        .attributes = fx.discovery_txt_missing_id,
    });
    try std.testing.expect(missing_identity == null);
}

test "driver init and deinit are idempotent and release resources exactly once" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try harness.secrets.put(setup_mod.secret_scope, setup_mod.credential_key, "fixture-application-key");

    const config = h.InstanceConfig{
        .integration_id = "hue",
        .config_version = 1,
        .external_id = fx.primary_bridge_id,
        .endpoint = "192.0.2.10",
        .port = 443,
        .secret = .{ .scope = setup_mod.secret_scope, .key = setup_mod.credential_key },
        .settings = fx.discovery_txt,
    };
    var driver = try Driver.init(&harness.context, config);
    var second = try Driver.init(&harness.context, config);
    driver.deinit();
    driver.deinit();
    var sink = h.Sink{ .observe_fn = noopObserve };
    try std.testing.expectError(error.Cancelled, driver.refresh(&sink));
    second.deinit();
    second.deinit();

    const denied = h.InstanceConfig{
        .integration_id = "hue",
        .config_version = 1,
        .external_id = fx.primary_bridge_id,
        .endpoint = "192.0.2.10",
        .secret = .{ .scope = setup_mod.secret_scope, .key = "missing" },
        .settings = fx.discovery_txt,
    };
    try std.testing.expectError(error.Unauthorized, Driver.init(&harness.context, denied));
    const mismatch = h.InstanceConfig{
        .integration_id = "hue",
        .config_version = 1,
        .external_id = fx.primary_bridge_id,
        .endpoint = "192.0.2.10",
        .secret = .{ .scope = setup_mod.secret_scope, .key = setup_mod.credential_key },
        .settings = fx.discovery_txt_other_bridge,
    };
    try std.testing.expectError(error.InvalidConfig, Driver.init(&harness.context, mismatch));
}

fn noopObserve(_: *anyopaque, _: h.Key, _: h.Value, _: h.Quality, _: u64) h.DriverError!void {}
