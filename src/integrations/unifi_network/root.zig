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
    .matches = &.{.{ .vendor = setup_mod.gateway_service }},
    .capabilities = &client_mod.supported_kinds,
};

/// Publish only provisional endpoints supplied by the host for this scan.
/// The sink consumes the borrowed address before this call returns.
pub fn discover(ctx: *h.DiscoveryContext) h.DriverError!void {
    var remaining = ctx.limits.max_candidates;
    for (ctx.default_gateways) |gateway| {
        try ctx.cancellation.check();
        if (ctx.remainingMs() == 0) return error.Timeout;
        if (remaining == 0) break;
        if (gateway.interface.len == 0 or !h.lan_address.privateIpv4(gateway.address)) continue;
        for (ctx.interfaces) |allowed| {
            if (std.mem.eql(u8, allowed.name, gateway.interface)) break;
        } else continue;

        var buffer: [15]u8 = undefined;
        const ip = gateway.address;
        const address = std.fmt.bufPrint(&buffer, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] }) catch unreachable;
        const metadata = manifest.id.len + setup_mod.gateway_service.len + setup_mod.gateway_name.len +
            gateway.interface.len + address.len;
        if (metadata > ctx.limits.max_metadata_bytes) continue;
        try ctx.sink.candidate(.{
            .transport = .vendor,
            .interface = gateway.interface,
            .service_type = setup_mod.gateway_service,
            .instance_name = setup_mod.gateway_name,
            .addresses = &.{address},
            .port = codec.default_port,
            .expires_mono_ms = ctx.clock.mono_ms +| 5 * std.time.ms_per_min,
        });
        remaining -= 1;
    }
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

test "manifest declares exact read-only UniFi Network polling contract" {
    try std.testing.expectEqualStrings("unifi_network", manifest.id);
    try std.testing.expectEqualStrings("Ubiquiti UniFi Network", manifest.name);
    try std.testing.expectEqual(@as(u16, 1), manifest.config_version);
    try std.testing.expectEqual(h.Link.local_poll, manifest.link);
    try std.testing.expectEqual(@as(usize, 1), manifest.matches.len);
    try std.testing.expectEqualStrings("unifi_default_gateway", manifest.matches[0].vendor);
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

test "gateway discovery publishes only bounded scoped endpoints without transport or identity" {
    const fx = @import("fixtures.zig");
    const Recorder = struct {
        count: usize = 0,

        fn record(ptr: *anyopaque, ad: h.Advertisement) h.DriverError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const expected = [_][]const u8{ "192.168.10.1", "172.31.0.254" };
            const interfaces = [_][]const u8{ "lan0", "lan1" };
            if (self.count >= expected.len or ad.transport != .vendor or
                !std.mem.eql(u8, ad.service_type, "unifi_default_gateway") or
                !std.mem.eql(u8, ad.instance_name, "Default gateway") or
                !std.mem.eql(u8, ad.interface, interfaces[self.count]) or
                ad.addresses.len != 1 or !std.mem.eql(u8, ad.addresses[0], expected[self.count]) or
                ad.port != 443 or ad.attributes.len != 0 or ad.expires_mono_ms != 300_123)
                return error.InvalidResponse;
            self.count += 1;
        }
    };
    var recorder: Recorder = .{};
    var cancellation: h.Cancellation = .{};
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    const interfaces = [_]h.Interface{ .{ .name = "lan0" }, .{ .name = "lan1" }, .{ .name = "wan" }, .{ .name = "" } };
    var ctx: h.DiscoveryContext = .{
        .allocator = .failing,
        .clock = .{ .mono_ms = 123 },
        .deadline_mono_ms = 1_000,
        .cancellation = &cancellation,
        .interfaces = &interfaces,
        .limits = .{},
        .transport = transport.asTransport(),
        .sink = .{ .ptr = &recorder, .candidate_fn = Recorder.record },
    };
    try discover(&ctx);
    ctx.default_gateways = &.{
        .{ .interface = "", .address = .{ 10, 0, 0, 1 } },
        .{ .interface = "unselected", .address = .{ 10, 0, 0, 1 } },
        .{ .interface = "wan", .address = .{ 8, 8, 8, 8 } },
        .{ .interface = "lan0", .address = .{ 192, 168, 10, 1 } },
        .{ .interface = "lan1", .address = .{ 172, 31, 0, 254 } },
    };
    cancellation.cancel();
    try std.testing.expectError(error.Cancelled, discover(&ctx));
    cancellation.reset();
    ctx.deadline_mono_ms = ctx.clock.mono_ms;
    try std.testing.expectError(error.Timeout, discover(&ctx));
    ctx.deadline_mono_ms = 1_000;
    ctx.interfaces = &.{};
    try discover(&ctx);
    ctx.interfaces = &interfaces;
    ctx.limits = .{ .max_metadata_bytes = 1 };
    try discover(&ctx);
    ctx.limits = .{ .max_candidates = 0 };
    try discover(&ctx);
    try std.testing.expectEqual(@as(usize, 0), recorder.count);
    ctx.limits = .{ .max_candidates = 1 };
    try discover(&ctx);
    try std.testing.expectEqual(@as(usize, 1), recorder.count);
    recorder.count = 0;
    ctx.limits = .{};
    try discover(&ctx);
    try std.testing.expectEqual(@as(usize, 2), recorder.count);
    try std.testing.expectEqual(@as(usize, 0), transport.send_attempts);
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
