const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const client_mod = @import("client.zig");
const setup_mod = @import("setup.zig");
const Client = client_mod.Client;
pub const manifest: h.Manifest = .{
    .id = "somfy",
    .name = "Somfy TaHoma",
    .config_version = 1,
    .link = .local_push,
    .matches = &.{.{ .mdns = "_kizboxdev._tcp.local." }},
    .capabilities = &.{ .cover_position, .cover_action },
};

pub fn identify(ad: h.Advertisement) ?h.Hint {
    if (!codec.isSomfyServiceType(ad.service_type)) return null;
    const gateway_id = codec.extractGatewayId(ad.attributes) orelse return null;
    return .{
        .external_id = gateway_id,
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

    /// Signals that new or removed Somfy devices require re-enumeration.
    pub fn takeInventoryChange(self: *Driver) bool {
        return self.client.takeInventoryDirty();
    }

    /// Signals that the event stream needs a full state resync.
    pub fn takeResyncRequest(self: *Driver) bool {
        return self.client.takeResync();
    }
};

test "manifest declares Somfy discovery, push link and cover capabilities" {
    _ = @import("fixtures.zig");
    _ = @import("codec.zig");
    _ = @import("setup.zig");
    _ = @import("client.zig");
    try std.testing.expectEqualStrings("somfy", manifest.id);

    try std.testing.expectEqual(h.Link.local_push, manifest.link);
    try std.testing.expectEqualStrings("_kizboxdev._tcp.local.", manifest.matches[0].mdns);
    const expected = [_]h.Kind{ .cover_position, .cover_action };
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

test "identify is pure and deduplicates duplicate announcements by gateway identity" {
    const fx = @import("fixtures.zig");
    const ad_a = h.Advertisement{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = fx.service_type,
        .instance_name = "TaHoma Switch",
        .addresses = &[_][]const u8{"192.0.2.20"},
        .port = fx.port,
        .attributes = fx.discovery_txt,
    };
    const ad_b = h.Advertisement{
        .transport = .mdns,
        .interface = "wlan0",
        .service_type = fx.service_type,
        .instance_name = "TaHoma Switch (duplicate)",
        .addresses = &[_][]const u8{"192.0.2.21"},
        .port = fx.port,
        .attributes = fx.discovery_txt_duplicate,
    };
    const hint_a = identify(ad_a) orelse return error.MissingHint;
    const hint_b = identify(ad_b) orelse return error.MissingHint;
    try std.testing.expectEqualStrings(fx.gateway_id, hint_a.external_id.?);
    try std.testing.expectEqualStrings(fx.gateway_id, hint_b.external_id.?);
    try std.testing.expectEqualStrings(fx.gateway_model_txt, hint_a.model.?);
    try std.testing.expectEqualStrings(fx.gateway_model_txt, hint_b.model.?);

    try std.testing.expect(identify(.{
        .service_type = "_other._tcp.local.",
        .instance_name = "Other gateway",
        .attributes = fx.discovery_txt,
    }) == null);
    try std.testing.expect(identify(.{
        .service_type = fx.service_type,
        .instance_name = "TaHoma Switch",
        .attributes = fx.discovery_txt_missing_id,
    }) == null);
}
