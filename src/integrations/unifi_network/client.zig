//! Read-only UniFi Network client bound to a pinned UDM-Pro TLS peer.
//!
//! Only the reviewed snapshot and bounded event-page GETs are allowed.
//! The transport verifies the certificate and the API verifies the gateway.
//! A refresh prepares the whole batch before the first host callback.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const setup_mod = @import("setup.zig");

pub const supported_kinds = [_]h.Kind{
    .device_status,
    .wan_status,
    .client_count,
    .port_state,
    .link_speed,
    .event,
};
pub const capability_endpoint = codec.capability_endpoint;
pub const max_seen_events: usize = 2 * codec.max_events;

const gateway_kinds = [_]h.Kind{ .device_status, .wan_status, .client_count, .event };
const ap_switch_kinds = [_]h.Kind{ .device_status, .client_count, .event };
const other_kinds = [_]h.Kind{ .device_status, .event };
const port_kinds = [_]h.Kind{ .port_state, .link_speed };

/// Transport adapter owned by one client. The caller cannot supply a method,
/// body, headers or peer; only the reviewed GET keys are accepted.
pub const PinnedTransport = struct {
    base: h.Transport,
    endpoint: []const u8,
    port: u16,
    certificate_sha256: []const u8,
    api_key: []u8,

    pub fn send(self: *const PinnedTransport, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        if (request.body.len != 0 or request.headers.len != 0 or request.tls_peer != null or request.http_peer != null) {
            return error.InvalidConfig;
        }
        if (self.api_key.len == 0) return error.InvalidConfig;

        response.* = try setup_mod.sendPinned(self.base, self.endpoint, self.port, self.certificate_sha256, self.api_key, request.key, request.timeout_ms);
    }

    pub fn deinit(self: *PinnedTransport, allocator: std.mem.Allocator) void {
        if (self.api_key.len == 0) return;
        @memset(@as([]volatile u8, self.api_key), 0);
        allocator.free(self.api_key);
        self.api_key = &.{};
    }
};

const SeenEvents = struct {
    const Entry = struct {
        id: [codec.max_event_id_len]u8,
        key: [codec.max_event_id_len]u8,
        id_len: u8,
        key_len: u8,
        time: ?i64,
        ap_mac: ?[12]u8,
        sw_mac: ?[12]u8,
        mac: ?[12]u8,
    };

    entries: [max_seen_events]Entry = undefined,
    count: usize = 0,
    next: usize = 0,

    fn indexOf(self: *const SeenEvents, event: codec.Event) h.DriverError!?usize {
        for (self.entries[0..self.count], 0..) |*entry, index| {
            if (!std.mem.eql(u8, entry.id[0..entry.id_len], event.id)) continue;
            if (!event.sameOccurrence(.{
                .id = event.id,
                .key = entry.key[0..entry.key_len],
                .time = entry.time,
                .ap_mac = entry.ap_mac,
                .sw_mac = entry.sw_mac,
                .mac = entry.mac,
            })) return error.InvalidResponse;
            return index;
        }
        return null;
    }

    fn overlaps(self: *const SeenEvents, events: []const codec.Event) h.DriverError!bool {
        for (events) |event| {
            if (try self.indexOf(event) != null) return true;
        }
        return false;
    }

    fn add(self: *SeenEvents, event: codec.Event, retained: *const [max_seen_events]bool) void {
        // The entire two-page window fits. Skip slots whose IDs are still
        // present, even when an old occurrence keeps resurfacing at the tail.
        while (retained[self.next]) self.next = (self.next + 1) % max_seen_events;
        const entry = &self.entries[self.next];
        @memcpy(entry.id[0..event.id.len], event.id);
        @memcpy(entry.key[0..event.key.len], event.key);
        entry.id_len = @intCast(event.id.len);
        entry.key_len = @intCast(event.key.len);
        entry.time = event.time;
        entry.ap_mac = event.ap_mac;
        entry.sw_mac = event.sw_mac;
        entry.mac = event.mac;
        self.next = (self.next + 1) % max_seen_events;
        if (self.count < max_seen_events) self.count += 1;
    }
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    transport: PinnedTransport,
    clock: *const h.Clock,
    live_clock: ?h.io.Clock,
    cancellation: *h.Cancellation,
    logger: h.Logger,
    config: setup_mod.Config,
    auth_failed: bool = false,
    closed: bool = false,
    events_baseline: bool = false,
    seen_events: SeenEvents = .{},

    pub fn open(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Client {
        try ctx.checkCancelled();
        var parsed = try setup_mod.parseConfig(ctx.allocator, config);
        errdefer parsed.deinit();

        const secret_ref = config.secret orelse return error.InvalidConfig;
        const credential = ctx.secret(secret_ref) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Cancelled => return error.Cancelled,
            else => return error.Unauthorized,
        };
        if (!codec.validApiKey(credential)) return error.Unauthorized;
        try ctx.checkCancelled();

        const api_key = try ctx.allocator.dupe(u8, credential);
        errdefer {
            @memset(@as([]volatile u8, api_key), 0);
            ctx.allocator.free(api_key);
        }
        try ctx.checkCancelled();
        var client = Client{
            .allocator = ctx.allocator,
            .transport = .{
                .base = ctx.transport,
                .api_key = api_key,
                .endpoint = parsed.endpoint,
                .port = parsed.port,
                .certificate_sha256 = parsed.certificate_sha256,
            },
            .clock = ctx.clock,
            .live_clock = if (ctx.io) |io| io.clock else null,
            .cancellation = ctx.cancellation,
            .logger = ctx.logger,
            .config = parsed,
        };
        var scratch = std.heap.ArenaAllocator.init(ctx.allocator);
        defer scratch.deinit();
        const body = try client.readBody(codec.request_devices, client.deadline());
        const gateway_id = try codec.parseIdentity(scratch.allocator(), body);
        if (!std.mem.eql(u8, gateway_id, parsed.external_id)) return error.Unauthorized;
        try ctx.checkCancelled();
        return client;
    }

    pub fn close(self: *Client) void {
        if (self.closed) return;
        self.closed = true;
        self.auth_failed = false;
        self.events_baseline = false;
        self.seen_events = .{};
        self.transport.deinit(self.allocator);
        self.config.deinit();
    }

    fn precheck(self: *const Client) h.DriverError!void {
        if (self.closed) return error.Cancelled;
        try self.cancellation.check();
        if (self.auth_failed) return error.Unauthorized;
    }

    fn failAuth(self: *Client) h.DriverError {
        if (!self.auth_failed) {
            self.auth_failed = true;
            self.logger.warn("UniFi Network API key rejected; local reauthentication required", .{});
        }
        return error.Unauthorized;
    }

    // The host's UTC view is sampled at tick boundaries. Use its live I/O
    // clock during synchronous sends; deterministic contexts supply mono_ms.
    fn now(self: *const Client) u64 {
        return if (self.live_clock) |clock| clock.nowMs() else self.clock.mono_ms;
    }

    fn deadline(self: *const Client) u64 {
        return self.now() +| codec.default_http_timeout_ms;
    }

    fn remaining(self: *const Client, until: u64) h.DriverError!u32 {
        const ms = until -| self.now();
        if (ms == 0) return error.Timeout;
        return @intCast(@min(ms, codec.default_http_timeout_ms));
    }

    fn mapStatus(self: *Client, status: u16) h.DriverError!void {
        if (status >= 200 and status < 300) return;
        if (status == 401 or status == 403) return self.failAuth();
        if (status == 408) return error.Timeout;
        if (status >= 500) return error.Offline;
        return error.InvalidResponse;
    }

    fn send(self: *Client, key: []const u8, until: u64) h.DriverError!h.TransportResponse {
        try self.precheck();
        var response: h.TransportResponse = undefined;
        // A transport Unauthorized means peer validation failed. Only an
        // authenticated HTTP 401/403 invalidates the scoped credential.
        try self.transport.send(.{ .key = key, .timeout_ms = try self.remaining(until) }, &response);
        try self.cancellation.check();
        _ = try self.remaining(until);
        return response;
    }

    fn readBody(self: *Client, key: []const u8, until: u64) h.DriverError![]const u8 {
        const response = try self.send(key, until);
        try self.mapStatus(response.status);
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;
        return response.body;
    }

    fn readDevices(self: *Client, arena: std.mem.Allocator, until: u64) h.DriverError!codec.DeviceList {
        const body = try self.readBody(codec.request_devices, until);
        // Names and normalized MACs are owned by the parsed snapshot. Only
        // the gateway ID borrows the response, and is verified immediately.
        const devices = try codec.parseDevices(arena, body);
        const id = devices.gateway_id orelse return error.InvalidResponse;
        if (!std.mem.eql(u8, self.config.external_id, id)) return error.Unauthorized;
        return .{ .items = devices.items, .gateway_id = self.config.external_id };
    }

    const EventWindow = struct {
        items: []const codec.Event,
        gap: bool = false,
    };

    fn readEvents(self: *Client, arena: std.mem.Allocator, until: u64) h.DriverError!?EventWindow {
        const response = try self.send(codec.request_events, until);
        if (response.status == 404 or response.status == 405) return null;
        try self.mapStatus(response.status);
        const recent = try codec.parseEvents(arena, response.body);
        if (!self.events_baseline or !recent.full or try self.seen_events.overlaps(recent.items)) {
            return .{ .items = recent.items };
        }
        // Only a second GET invalidates the first response. Preserve just
        // the fields needed for merging, not the whole JSON response.
        for (recent.items) |*event| {
            event.id = try arena.dupe(u8, event.id);
            event.key = try arena.dupe(u8, event.key);
        }
        const next = try self.send(codec.request_older_events, until);
        if (next.status == 404 or next.status == 405) return .{ .items = recent.items, .gap = true };
        try self.mapStatus(next.status);
        const older = try codec.parseEvents(arena, next.body);
        return .{
            .items = try codec.mergePages(arena, recent, older),
            .gap = (older.full or self.seen_events.count != 0) and !(try self.seen_events.overlaps(older.items)),
        };
    }

    fn enumerateCapabilities(inventory: *h.Inventory, device_id: []const u8, kind: codec.DeviceKind) h.DriverError!void {
        const kinds: []const h.Kind = switch (kind) {
            .gateway => &gateway_kinds,
            .access_point, .switch_device => &ap_switch_kinds,
            .other => &other_kinds,
        };
        for (kinds) |capability_kind| {
            try inventory.capability(.{
                .external_device = device_id,
                .endpoint = capability_endpoint,
                .kind = capability_kind,
            }, h.descriptor(capability_kind));
        }
    }

    pub fn enumerate(self: *Client, inventory: *h.Inventory) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const devices = try self.readDevices(arena, self.deadline());
        try self.precheck();
        for (supported_kinds) |kind| {
            h.ensureCanonical(h.descriptor(kind)) catch return error.InvalidResponse;
        }

        // Parsing and descriptor validation finish before staging any device.
        for (devices.items) |device| {
            try self.cancellation.check();
            var device_buffer: [codec.max_device_id_buffer]u8 = undefined;
            const device_id = codec.formatDeviceId(&device_buffer, device.mac) catch return error.InvalidResponse;
            try inventory.device(device_id, device.name);
            try enumerateCapabilities(inventory, device_id, device.kind);
            for (device.ports) |port| {
                try self.cancellation.check();
                var port_buffer: [codec.max_port_id_buffer]u8 = undefined;
                const port_id = codec.formatPortId(&port_buffer, device.mac, port.index) catch return error.InvalidResponse;
                try inventory.device(port_id, port.name);
                for (port_kinds) |kind| {
                    try inventory.capability(.{
                        .external_device = port_id,
                        .endpoint = capability_endpoint,
                        .kind = kind,
                    }, h.descriptor(kind));
                }
            }
        }
    }

    fn findDeviceByMac(devices: []const codec.Device, mac: [12]u8) ?usize {
        for (devices, 0..) |*device, index| {
            if (std.mem.eql(u8, &device.mac, &mac)) return index;
        }
        return null;
    }

    fn eventTarget(devices: []const codec.Device, event: codec.Event) ?usize {
        if (event.ap_mac) |mac| return findDeviceByMac(devices, mac);
        if (event.sw_mac) |mac| return findDeviceByMac(devices, mac);
        if (event.mac) |mac| return findDeviceByMac(devices, mac);
        // No explicit target: only gateway/WAN categories belong to the
        // controller. Never turn a disconnected or unknown AP into a GW event.
        if (!std.mem.startsWith(u8, event.key, "EVT_GW_") and
            !std.mem.startsWith(u8, event.key, "EVT_WAN_")) return null;
        for (devices, 0..) |device, index| {
            if (device.kind == .gateway) return index;
        }
        return null;
    }

    fn countApClients(clients: []const codec.ClientEntry, mac: [12]u8) i64 {
        var count: i64 = 0;
        for (clients) |client| {
            if (client.ap_mac) |ap_mac| {
                if (std.mem.eql(u8, &ap_mac, &mac)) count += 1;
            }
        }
        return count;
    }

    fn countSwitchClients(clients: []const codec.ClientEntry, mac: [12]u8) i64 {
        var count: i64 = 0;
        for (clients) |client| {
            if (client.sw_mac) |sw_mac| {
                if (std.mem.eql(u8, &sw_mac, &mac)) count += 1;
            }
        }
        return count;
    }

    const DeviceReading = struct {
        id: []const u8,
        status: []const u8,
        count: ?i64,
        port_ids: []const []const u8,
    };

    fn prepareDevices(arena: std.mem.Allocator, devices: []const codec.Device, clients: []const codec.ClientEntry) h.DriverError![]DeviceReading {
        const readings = try arena.alloc(DeviceReading, devices.len);
        for (devices, readings) |device, *reading| {
            var device_buffer: [codec.max_device_id_buffer]u8 = undefined;
            const id = codec.formatDeviceId(&device_buffer, device.mac) catch return error.InvalidResponse;
            const port_ids = try arena.alloc([]const u8, device.ports.len);
            for (device.ports, port_ids) |port, *port_id| {
                var buffer: [codec.max_port_id_buffer]u8 = undefined;
                const formatted = codec.formatPortId(&buffer, device.mac, port.index) catch return error.InvalidResponse;
                port_id.* = try arena.dupe(u8, formatted);
            }
            reading.* = .{
                .id = try arena.dupe(u8, id),
                .status = codec.deviceStatus(device.adopted, device.upgrading, device.state),
                .count = switch (device.kind) {
                    .gateway => @intCast(clients.len),
                    .access_point => countApClients(clients, device.mac),
                    .switch_device => countSwitchClients(clients, device.mac),
                    .other => null,
                },
                .port_ids = port_ids,
            };
        }
        return readings;
    }

    fn observe(self: *Client, out: *h.Sink, id: []const u8, kind: h.Kind, value: h.Value, quality: h.Quality, utc_ms: u64) h.DriverError!void {
        try self.cancellation.check();
        try out.observe(.{ .external_device = id, .endpoint = capability_endpoint, .kind = kind }, value, quality, utc_ms);
    }

    pub fn refresh(self: *Client, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        const until = self.deadline();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const health = try codec.parseHealth(arena, try self.readBody(codec.request_health, until));
        const devices = try self.readDevices(arena, until);
        const clients = try codec.parseClients(arena, try self.readBody(codec.request_clients, until));
        const events = try self.readEvents(arena, until);
        try self.precheck();
        const readings = try prepareDevices(arena, devices.items, clients.items);
        const Pending = struct { target: usize, event: *const codec.Event };
        var pending: std.ArrayList(Pending) = .empty;
        var retained: [max_seen_events]bool = @splat(false);
        var unresolved = false;
        if (events) |window| {
            // Check every ID against the previous committed window. Inserting
            // while scanning a newest-first page could evict its own overlap.
            if (self.events_baseline) {
                for (window.items) |*event| {
                    if (try self.seen_events.indexOf(event.*)) |index| {
                        retained[index] = true;
                        continue;
                    }
                    const target = eventTarget(devices.items, event.*) orelse {
                        unresolved = true;
                        continue;
                    };
                    try pending.append(arena, .{ .target = target, .event = event });
                }
            }
        }
        if (pending.items.len != 0 and out.event_fn == null) return error.Unsupported;
        _ = try self.remaining(until);
        try self.precheck();
        const utc_ms = self.clock.utc_ms;
        for (devices.items, readings) |device, reading| {
            try self.observe(out, reading.id, .device_status, .{ .symbol = reading.status }, .confirmed, utc_ms);
            if (device.kind == .gateway) {
                try self.observe(out, reading.id, .wan_status, .{ .symbol = health.wan_status }, .confirmed, utc_ms);
            }
            if (reading.count) |count| {
                try self.observe(out, reading.id, .client_count, .{ .integer = count }, .confirmed, utc_ms);
            }
            const quality: h.Quality = if (device.adopted and !device.upgrading and device.state == 1) .confirmed else .unavailable;
            for (device.ports, reading.port_ids) |port, port_id| {
                try self.observe(out, port_id, .port_state, .{ .symbol = codec.portState(port.enabled, port.up) }, quality, utc_ms);
                try self.observe(out, port_id, .link_speed, .{ .integer = port.speed_mbps }, quality, utc_ms);
            }
        }
        for (pending.items) |item| {
            try self.cancellation.check();
            try out.event(.{
                .external_device = readings[item.target].id,
                .endpoint = capability_endpoint,
                .kind = .event,
            }, .{ .trigger = {} }, item.event.id);
        }
        try self.cancellation.check();
        // Nothing below can fail. The first accepted snapshot seeds history
        // without replay; later IDs commit only after every callback succeeds.
        if (events) |window| {
            if (!self.events_baseline) {
                for (window.items) |event| self.seen_events.add(event, &retained);
                self.events_baseline = true;
            } else {
                for (pending.items) |item| self.seen_events.add(item.event.*, &retained);
            }
            if (window.gap) self.logger.warn("UniFi Network event gap: bounded pages lost overlap", .{});
            if (unresolved) self.logger.warn("UniFi Network event gap: unresolved device target", .{});
        }
    }
};

// ---------------------------------------------------------------------------
// Embedded transport, lifecycle, enumeration, refresh and event tests.

fn openTestClient(harness: *@import("fixtures.zig").Harness) !Client {
    try harness.putDefaultSecret();
    try @import("fixtures.zig").scriptEnumeration(&harness.transport);
    return Client.open(&harness.context, harness.instanceConfig());
}

fn scriptRefreshWith(
    transport: *@import("fixtures.zig").FakeTransport,
    health: []const u8,
    devices: []const u8,
    clients: []const u8,
    events: []const u8,
) !void {
    const codec_local = @import("codec.zig");
    try transport.script(codec_local.request_health, 200, health);
    try transport.script(codec_local.request_devices, 200, devices);
    try transport.script(codec_local.request_clients, 200, clients);
    try transport.script(codec_local.request_events, 200, events);
}

fn scriptRefreshWithoutEvents(
    transport: *@import("fixtures.zig").FakeTransport,
    health: []const u8,
    devices: []const u8,
    clients: []const u8,
) !void {
    const codec_local = @import("codec.zig");
    try transport.script(codec_local.request_health, 200, health);
    try transport.script(codec_local.request_devices, 200, devices);
    try transport.script(codec_local.request_clients, 200, clients);
}

fn expectPinnedRequest(request: @import("fixtures.zig").FakeTransport.RequestRecord) !void {
    const fx = @import("fixtures.zig");
    try std.testing.expect(std.mem.startsWith(u8, request.key, "GET "));
    try std.testing.expectEqual(@as(usize, 0), request.body.len);
    try std.testing.expectEqualStrings(fx.host, request.peer_endpoint);
    try std.testing.expectEqual(fx.port, request.peer_port);
    try std.testing.expectEqualStrings(fx.tls_id, request.peer_external_id);
    try std.testing.expect(request.has_certificate_pin);
    try std.testing.expectEqualStrings(fx.certificate_sha256, request.peer_certificate_sha256);
    try std.testing.expectEqual(@as(usize, 2), request.header_count);
    try std.testing.expect(request.api_key_ok);
    try std.testing.expect(request.accept_ok);
}

test "open rejects invalid configuration and credentials before sending a request" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();

    const invalid_configs = [_]h.InstanceConfig{
        blk: {
            var config = fx.localConfig(fx.settings);
            config.integration_id = "other";
            break :blk config;
        },
        blk: {
            var config = fx.localConfig(fx.settings);
            config.config_version = 2;
            break :blk config;
        },
        blk: {
            var config = fx.localConfig(fx.settings);
            config.external_id = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
            break :blk config;
        },
        blk: {
            var config = fx.localConfig(fx.settings);
            config.endpoint = "127.0.0.1";
            break :blk config;
        },
        blk: {
            var config = fx.localConfig(fx.settings);
            config.port = 80;
            break :blk config;
        },
        blk: {
            var config = fx.localConfig(fx.settings);
            config.settings = "{\"unexpected\":true}";
            break :blk config;
        },
        blk: {
            var config = fx.localConfig(fx.settings);
            config.secret = null;
            break :blk config;
        },
    };
    for (invalid_configs) |config| {
        try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));
    }
    var wrong_scope = fx.localConfig(fx.settings);
    wrong_scope.secret = .{ .scope = "other", .key = codec.secret_key };
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, wrong_scope));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());

    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, harness.instanceConfig()));
    try std.testing.expectEqual(@as(usize, 1), harness.secrets.get_calls);
    harness.secrets.get_error = error.Timeout;
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, harness.instanceConfig()));
    harness.secrets.get_error = null;
    try harness.putSecret(codec.integration_id, codec.secret_key, "bad key");
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, harness.instanceConfig()));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());

    harness.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, Client.open(&harness.context, harness.instanceConfig()));
    harness.cancellation.reset();
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
}

test "pinned transport binds peer headers and rejects writes or caller overrides" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCount());
    try expectPinnedRequest(harness.transport.lastRequest().?);
    try fx.scriptEnumeration(&harness.transport);
    var response: h.TransportResponse = .{ .status = 0, .body = "" };
    try client.transport.send(.{ .key = codec.request_devices, .timeout_ms = codec.default_http_timeout_ms }, &response);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqual(@as(usize, 2), harness.transport.requestCount());
    try expectPinnedRequest(harness.transport.lastRequest().?);

    const before = harness.transport.requestCount();
    const extra_header = [_]h.TransportRequest.Header{.{ .name = "X-Test", .value = "no" }};
    const invalid_requests = [_]h.TransportRequest{
        .{ .key = "POST /proxy/network/api/s/default/stat/device" },
        .{ .key = "GET /proxy/network/api/s/default/other" },
        .{ .key = codec.request_devices, .body = "{}" },
        .{ .key = codec.request_devices, .headers = &extra_header },
        .{ .key = codec.request_devices, .tls_peer = .{ .endpoint = fx.host, .port = fx.port, .external_id = fx.tls_id } },
        .{ .key = codec.request_devices, .http_peer = .{ .endpoint = fx.host, .port = fx.port } },
    };
    for (invalid_requests) |request| {
        try std.testing.expectError(error.InvalidConfig, client.transport.send(request, &response));
    }
    try std.testing.expectEqual(before, harness.transport.requestCount());
    client.transport.deinit(harness.allocator);
    client.transport.deinit(harness.allocator);
    try std.testing.expectEqual(@as(usize, 0), client.transport.api_key.len);
}

test "enumeration emits stable gateway AP switch port and other identities" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    try fx.scriptEnumeration(&harness.transport);
    var inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer inventory.deinit();
    var handle = inventory.asInventory();
    try client.enumerate(&handle);

    try std.testing.expectEqual(@as(usize, 7), inventory.devices.items.len);
    try std.testing.expectEqual(@as(usize, 18), inventory.capabilities.items.len);
    try std.testing.expectEqualStrings("Synthetic Gateway", inventory.findDevice(fx.gateway_id).?.name);
    try std.testing.expectEqualStrings("Synthetic AP", inventory.findDevice(fx.ap_id).?.name);
    try std.testing.expectEqualStrings("Synthetic Switch", inventory.findDevice(fx.switch_id).?.name);
    try std.testing.expectEqualStrings("Synthetic Camera", inventory.findDevice(fx.other_id).?.name);
    try std.testing.expect(inventory.findDevice(fx.port1_id) != null);
    try std.testing.expect(inventory.findDevice(fx.port2_id) != null);
    try std.testing.expect(inventory.findDevice(fx.port3_id) != null);

    for ([_]h.Kind{ .device_status, .wan_status, .client_count, .event }) |kind| {
        try std.testing.expect(inventory.hasCapability(fx.gateway_id, kind));
    }
    for ([_][]const u8{ fx.ap_id, fx.switch_id }) |device_id| {
        for ([_]h.Kind{ .device_status, .client_count, .event }) |kind| {
            try std.testing.expect(inventory.hasCapability(device_id, kind));
        }
    }
    for ([_]h.Kind{ .device_status, .event }) |kind| {
        try std.testing.expect(inventory.hasCapability(fx.other_id, kind));
    }
    for ([_][]const u8{ fx.port1_id, fx.port2_id, fx.port3_id }) |port_id| {
        for ([_]h.Kind{ .port_state, .link_speed }) |kind| {
            try std.testing.expect(inventory.hasCapability(port_id, kind));
        }
    }
    try std.testing.expect(!inventory.hasCapability(fx.gateway_id, .recording_state));
    try std.testing.expect(!inventory.hasCapability(fx.port1_id, .device_status));
    for (inventory.capabilities.items) |capability| {
        try std.testing.expectEqualStrings(capability_endpoint, capability.endpoint);
        try std.testing.expectEqual(h.Access.read, capability.descriptor.access);
        try h.ensureCanonical(capability.descriptor);
    }
    try std.testing.expectEqual(@as(usize, 2), harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 2), harness.transport.requestCountFor(codec.request_devices));
    try expectPinnedRequest(harness.transport.lastRequest().?);
}

test "malformed enumeration payload stages no devices" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    try harness.transport.script(codec.request_devices, 200, fx.devices_duplicate_key_json);
    var inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer inventory.deinit();
    var handle = inventory.asInventory();
    try std.testing.expectError(error.InvalidResponse, client.enumerate(&handle));
    try std.testing.expectEqual(@as(usize, 0), inventory.devices.items.len);
    try std.testing.expectEqual(@as(usize, 0), inventory.capabilities.items.len);
}

test "refresh maps WAN device client and port observations atomically" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    try fx.scriptDefaultRefresh(&harness.transport);
    harness.advance(1234);
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var handle = sink.asSink();
    try client.refresh(&handle);

    try std.testing.expectEqual(@as(usize, 14), sink.observations.items.len);
    try std.testing.expectEqualStrings("online", sink.find(fx.gateway_id, .device_status).?.value.symbol);
    try std.testing.expectEqualStrings("up", sink.find(fx.gateway_id, .wan_status).?.value.symbol);
    try std.testing.expectEqual(@as(i64, 4), sink.find(fx.gateway_id, .client_count).?.value.integer);
    try std.testing.expectEqualStrings("online", sink.find(fx.ap_id, .device_status).?.value.symbol);
    try std.testing.expectEqual(@as(i64, 2), sink.find(fx.ap_id, .client_count).?.value.integer);
    try std.testing.expectEqual(@as(i64, 1), sink.find(fx.switch_id, .client_count).?.value.integer);
    try std.testing.expectEqualStrings("offline", sink.find(fx.other_id, .device_status).?.value.symbol);
    try std.testing.expectEqualStrings("up", sink.find(fx.port1_id, .port_state).?.value.symbol);
    try std.testing.expectEqual(@as(i64, 1000), sink.find(fx.port1_id, .link_speed).?.value.integer);
    try std.testing.expectEqualStrings("disabled", sink.find(fx.port2_id, .port_state).?.value.symbol);
    try std.testing.expectEqual(@as(i64, 0), sink.find(fx.port2_id, .link_speed).?.value.integer);
    try std.testing.expectEqualStrings("down", sink.find(fx.port3_id, .port_state).?.value.symbol);
    try std.testing.expectEqual(@as(i64, 100), sink.find(fx.port3_id, .link_speed).?.value.integer);
    for (sink.observations.items) |observation| {
        try std.testing.expectEqual(h.Quality.confirmed, observation.quality);
        try std.testing.expectEqual(harness.clock.utc_ms, observation.observed_utc_ms);
    }
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    try std.testing.expectEqual(@as(usize, 5), harness.transport.requestCount());
    const expected_keys = [_][]const u8{ codec.request_health, codec.request_devices, codec.request_clients, codec.request_events };
    for (harness.transport.requests.items[1..], expected_keys) |request, key| {
        try std.testing.expectEqualStrings(key, request.key);
        try expectPinnedRequest(request);
    }

    // A valid subsequent refresh maps a different WAN state and a switch with
    // no sw_mac associations to zero without confusing it with an invalid list.
    harness.transport.clearReplies();
    try scriptRefreshWith(&harness.transport, fx.health_wan_error_json, fx.devices_json, fx.clients_no_switch_json, fx.events_initial_json);
    var second_sink = fx.RecordingSink.init(std.testing.allocator);
    defer second_sink.deinit();
    var second_handle = second_sink.asSink();
    try client.refresh(&second_handle);
    try std.testing.expectEqualStrings("down", second_sink.find(fx.gateway_id, .wan_status).?.value.symbol);
    try std.testing.expectEqual(@as(i64, 2), second_sink.find(fx.gateway_id, .client_count).?.value.integer);
    try std.testing.expectEqual(@as(i64, 2), second_sink.find(fx.ap_id, .client_count).?.value.integer);
    try std.testing.expectEqual(@as(i64, 0), second_sink.find(fx.switch_id, .client_count).?.value.integer);

    harness.transport.clearReplies();
    try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_status_variants_json, fx.clients_json, fx.events_initial_json);
    var status_sink = fx.RecordingSink.init(std.testing.allocator);
    defer status_sink.deinit();
    var status_handle = status_sink.asSink();
    try client.refresh(&status_handle);
    try std.testing.expectEqualStrings("pending", status_sink.find(fx.gateway_id, .device_status).?.value.symbol);
    try std.testing.expectEqualStrings("upgrading", status_sink.find(fx.ap_id, .device_status).?.value.symbol);
    try std.testing.expectEqualStrings("offline", status_sink.find(fx.switch_id, .device_status).?.value.symbol);
    try std.testing.expectEqualStrings("online", status_sink.find(fx.other_id, .device_status).?.value.symbol);
}

test "refresh status errors recover but authentication is sticky" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var handle = sink.asSink();

    const StatusCase = struct { status: u16, expected: h.DriverError };
    const cases = [_]StatusCase{
        .{ .status = 408, .expected = error.Timeout },
        .{ .status = 500, .expected = error.Offline },
        .{ .status = 503, .expected = error.Offline },
        .{ .status = 302, .expected = error.InvalidResponse },
        .{ .status = 404, .expected = error.InvalidResponse },
    };
    for (cases) |case| {
        harness.transport.clearReplies();
        try harness.transport.script(codec.request_health, case.status, "");
        try std.testing.expectError(case.expected, client.refresh(&handle));
    }
    harness.transport.clearReplies();
    try harness.transport.scriptError(codec.request_health, error.Timeout);
    try std.testing.expectError(error.Timeout, client.refresh(&handle));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);

    // Non-authentication failures do not poison the client.
    harness.transport.clearReplies();
    try fx.scriptDefaultRefresh(&harness.transport);
    try client.refresh(&handle);

    harness.logger.clear();
    harness.transport.clearReplies();
    try harness.transport.script(codec.request_health, 403, "");
    try std.testing.expectError(error.Unauthorized, client.refresh(&handle));
    const after_auth = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.refresh(&handle));
    try std.testing.expectEqual(after_auth, harness.transport.requestCount());
    try std.testing.expect(harness.logger.contains("authentication"));
    try std.testing.expect(!harness.logger.contains(fx.api_key));
}

test "event baseline dedupes IDs and maps AP switch device and gateway targets" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var handle = sink.asSink();

    try fx.scriptDefaultRefresh(&harness.transport);
    try client.refresh(&handle);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    harness.transport.clearReplies();
    try fx.scriptDefaultRefresh(&harness.transport);
    try client.refresh(&handle);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);

    harness.transport.clearReplies();
    try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, fx.events_with_new_json);
    try client.refresh(&handle);
    // The duplicated new AP event is emitted only once; old baseline IDs do not emit.
    try std.testing.expectEqual(@as(usize, 4), sink.events.items.len);
    try std.testing.expectEqualStrings(fx.ap_id, sink.findEvent(fx.event_new_ap_id).?.external_device);
    try std.testing.expectEqualStrings(fx.switch_id, sink.findEvent(fx.event_new_switch_id).?.external_device);
    try std.testing.expectEqualStrings(fx.other_id, sink.findEvent(fx.event_new_other_id).?.external_device);
    try std.testing.expectEqualStrings(fx.gateway_id, sink.findEvent(fx.event_new_gateway_id).?.external_device);
    for (sink.events.items) |event| {
        try std.testing.expectEqual(h.Kind.event, event.kind);
        try std.testing.expectEqualStrings(capability_endpoint, event.endpoint);
        try std.testing.expect(event.value == .trigger);
    }
    harness.transport.clearReplies();
    try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, fx.events_with_new_json);
    try client.refresh(&handle);
    try std.testing.expectEqual(@as(usize, 4), sink.events.items.len);
}

test "event 404 and 405 are unsupported and event auth emits nothing then sticks" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var handle = sink.asSink();

    for ([_]u16{ 404, 405 }) |status| {
        harness.transport.clearReplies();
        try scriptRefreshWithoutEvents(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json);
        try harness.transport.script(codec.request_events, status, "");
        try client.refresh(&handle);
        try std.testing.expect(sink.observations.items.len > 0);
        try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    }
    // A later successful response still establishes the baseline.
    harness.transport.clearReplies();
    try fx.scriptDefaultRefresh(&harness.transport);
    try client.refresh(&handle);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    harness.transport.clearReplies();
    try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, fx.events_with_new_json);
    try client.refresh(&handle);
    try std.testing.expectEqual(@as(usize, 4), sink.events.items.len);

    var auth_sink = fx.RecordingSink.init(std.testing.allocator);
    defer auth_sink.deinit();
    var auth_handle = auth_sink.asSink();
    harness.transport.clearReplies();
    try scriptRefreshWithoutEvents(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json);
    try harness.transport.script(codec.request_events, 403, "");
    try std.testing.expectError(error.Unauthorized, client.refresh(&auth_handle));
    try std.testing.expectEqual(@as(usize, 0), auth_sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), auth_sink.events.items.len);
    const after_auth = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.refresh(&auth_handle));
    try std.testing.expectEqual(after_auth, harness.transport.requestCount());
}

test "malformed health devices clients or events emits zero observations" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();

    const Case = struct { health: []const u8, devices: []const u8, clients: []const u8, events: []const u8 };
    const cases = [_]Case{
        .{ .health = fx.health_malformed_json, .devices = fx.devices_json, .clients = fx.clients_json, .events = fx.events_initial_json },
        .{ .health = fx.health_json, .devices = fx.devices_duplicate_key_json, .clients = fx.clients_json, .events = fx.events_initial_json },
        .{ .health = fx.health_json, .devices = fx.devices_json, .clients = fx.clients_missing_mac_json, .events = fx.events_initial_json },
        .{ .health = fx.health_json, .devices = fx.devices_json, .clients = fx.clients_json, .events = fx.events_duplicate_key_json },
    };
    for (cases) |case| {
        harness.transport.clearReplies();
        try scriptRefreshWith(&harness.transport, case.health, case.devices, case.clients, case.events);
        var sink = fx.RecordingSink.init(std.testing.allocator);
        defer sink.deinit();
        var handle = sink.asSink();
        try std.testing.expectError(error.InvalidResponse, client.refresh(&handle));
        try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
        try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    }
}

test "cancellation before during and after refresh emits no partial observations and deinit is idempotent" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var handle = sink.asSink();

    harness.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, client.refresh(&handle));
    try std.testing.expectEqual(@as(usize, 1), harness.transport.requestCount());
    harness.cancellation.reset();

    // Cancellation after the fourth response is checked before parsing/emitting.
    harness.transport.cancel_on_send = &harness.cancellation;
    harness.transport.cancel_after_request = harness.transport.requestCount() + 4;
    try fx.scriptDefaultRefresh(&harness.transport);
    try std.testing.expectError(error.Cancelled, client.refresh(&handle));
    try std.testing.expectEqual(@as(usize, 5), harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);
    harness.transport.cancel_on_send = null;
    harness.transport.cancel_after_request = 0;
    harness.cancellation.reset();

    harness.transport.clearReplies();
    try fx.scriptDefaultRefresh(&harness.transport);
    try client.refresh(&handle);
    try std.testing.expect(sink.observations.items.len > 0);

    client.close();
    client.close();
    try std.testing.expectEqual(@as(usize, 0), client.transport.api_key.len);
    const after_close = harness.transport.requestCount();
    try std.testing.expectError(error.Cancelled, client.refresh(&handle));
    try std.testing.expectEqual(after_close, harness.transport.requestCount());
}

test "gateway identity survives certificate rotation but wrong gateway or peer is rejected" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try harness.putDefaultSecret();
    var wrong = harness.instanceConfig();
    wrong.external_id = "another-gateway";
    try fx.scriptEnumeration(&harness.transport);
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, wrong));
    try harness.transport.script(codec.request_devices, 200, fx.devices_ports_out_of_order_json);
    try std.testing.expectError(error.InvalidResponse, Client.open(&harness.context, harness.instanceConfig()));
    harness.transport.expected_pin = fx.other_pin;
    harness.transport.expected_external_id = "sha256:" ++ fx.other_pin;
    harness.transport.verified_peer_id = harness.transport.expected_external_id;
    const before = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, harness.instanceConfig()));
    try std.testing.expectEqual(before, harness.transport.requestCount());
    try fx.scriptEnumeration(&harness.transport);
    var client = try Client.open(&harness.context, fx.localConfig(fx.rotated_settings));
    defer client.close();
    try std.testing.expectEqualStrings(fx.external_id, client.config.external_id);
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var out = sink.asSink();
    try harness.transport.scriptError(codec.request_health, error.Unauthorized);
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    harness.transport.verified_peer_id = fx.tls_id;
    try harness.transport.script(codec.request_health, 401, "");
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    try std.testing.expect(!client.auth_failed and !harness.logger.contains("API key"));
    harness.transport.verified_peer_id = harness.transport.expected_external_id;
    try harness.transport.script(codec.request_health, 200, fx.health_json);
    try harness.transport.script(codec.request_devices, 200,
        \\{"data":[{"_id":"changed","model":"UDM","mac":"021122334401","state":1,"adopted":true}]}
    );
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try fx.scriptDefaultRefresh(&harness.transport);
    try client.refresh(&out);
    try std.testing.expectEqualStrings("up", sink.find(fx.gateway_id, .wan_status).?.value.symbol);
    try harness.transport.script(codec.request_health, 401, "");
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    try std.testing.expect(client.auth_failed);
}

test "ports on gateways APs and offline switches have stable inventory and truthful quality" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    try harness.transport.script(codec.request_devices, 200, fx.devices_all_ports_json);
    var inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer inventory.deinit();
    var handle = inventory.asInventory();
    try client.enumerate(&handle);
    try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_all_ports_json, fx.clients_json, fx.events_initial_json);
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var out = sink.asSink();
    try client.refresh(&out);
    for ([_][]const u8{ fx.gateway_id ++ ":port:1", fx.ap_id ++ ":port:1", fx.port1_id }, 0..) |id, index| {
        try std.testing.expect(inventory.findDevice(id) != null);
        for (port_kinds) |kind| {
            try std.testing.expect(inventory.hasCapability(id, kind));
            const quality: h.Quality = if (index == 0) .confirmed else .unavailable;
            try std.testing.expectEqual(quality, sink.find(id, kind).?.quality);
        }
    }
    try std.testing.expectEqual(@as(i64, 2500), sink.find(fx.gateway_id ++ ":port:1", .link_speed).?.value.integer);
}

test "refresh shares one deadline across all requests and rejects a late final response" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var out = sink.asSink();
    for ([_]u64{ 1000, 750 }, [_]usize{ 3, 4 }) |elapsed, expected| {
        const before = harness.transport.requestCount();
        harness.transport.clearReplies();
        harness.transport.elapsed_per_request_ms = elapsed;
        try fx.scriptDefaultRefresh(&harness.transport);
        try std.testing.expectError(error.Timeout, client.refresh(&out));
        const requests = harness.transport.requests.items[before..];
        try std.testing.expectEqual(expected, requests.len);
        for (requests, 0..) |request, index| {
            try std.testing.expectEqual(@as(u32, @intCast(3000 - elapsed * index)), request.timeout_ms);
        }
        try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
        try std.testing.expect(!client.events_baseline);
    }
}

test "unmatched events produce a gap instead of false gateway triggers and collisions are atomic" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var out = sink.asSink();
    try fx.scriptDefaultRefresh(&harness.transport);
    try client.refresh(&out);
    const page =
        \\{"data":[
        \\{"_id":"gone","key":"EVT_AP_Roam","ap_mac":"021122334499"},
        \\{"_id":"unknown","key":"EVT_Something"},
        \\{"_id":"unresolved","key":"EVT_GW_WAN","mac":"021122334499"},
        \\{"_id":"new-wan","key":"EVT_GW_WAN","time":1700000009999}]}
    ;
    try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, page);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    try std.testing.expectEqualStrings(fx.gateway_id, sink.findEvent("new-wan").?.external_device);
    try std.testing.expect(harness.logger.contains("unresolved device"));
    const before = sink.observations.items.len;
    try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json,
        \\{"data":[{"_id":"new-wan","key":"EVT_GW_WAN","time":1700000010000}]}
    );
    try std.testing.expectError(error.InvalidResponse, client.refresh(&out));
    try std.testing.expectEqual(before, sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
}

test "newest-first overlap, paginated burst and lost overlap preserve every reachable event once" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var out = sink.asSink();
    const Page = struct { newest: usize, older: ?usize = null, total: usize };
    const pages = [_]Page{
        .{ .newest = 100, .total = 0 },
        .{ .newest = 199, .total = 99 },
        .{ .newest = 298, .total = 198 },
        .{ .newest = 418, .older = 318, .total = 318 },
        .{ .newest = 418, .total = 318 },
        .{ .newest = 700, .older = 600, .total = 518 },
        .{ .newest = 700, .total = 518 },
    };
    for (pages) |page| {
        const body = try fx.eventPage(std.testing.allocator, page.newest, codec.max_events);
        defer std.testing.allocator.free(body);
        try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, body);
        if (page.older) |newest| {
            const older = try fx.eventPage(std.testing.allocator, newest, codec.max_events);
            defer std.testing.allocator.free(older);
            try harness.transport.script(codec.request_older_events, 200, older);
        }
        try client.refresh(&out);
        try std.testing.expectEqual(page.total, sink.events.items.len);
        try std.testing.expectEqual(page.newest == 700, harness.logger.contains("lost overlap"));
    }
    try std.testing.expectEqual(@as(usize, 2), harness.transport.requestCountFor(codec.request_older_events));
    for (sink.events.items, 0..) |event, index| {
        var buffer: [32]u8 = undefined;
        const number = if (index < 318) index + 101 else index - 318 + 501;
        try std.testing.expectEqualStrings(try std.fmt.bufPrint(&buffer, "gw-{d}", .{number}), event.vendor_event_id);
    }
}

test "sink rejection and cancellation during callbacks leave the entire event window retryable" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var out = sink.asSink();
    sink.cancel_on_observe = &harness.cancellation;
    try fx.scriptDefaultRefresh(&harness.transport);
    try std.testing.expectError(error.Cancelled, client.refresh(&out));
    try std.testing.expect(!client.events_baseline);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    harness.cancellation.reset();
    sink.cancel_on_observe = null;
    try fx.scriptDefaultRefresh(&harness.transport);
    try client.refresh(&out);
    var missing = fx.RecordingSink.init(std.testing.allocator);
    defer missing.deinit();
    var missing_out = missing.asSink();
    missing_out.event_fn = null;
    try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, fx.events_with_new_json);
    try std.testing.expectError(error.Unsupported, client.refresh(&missing_out));
    try std.testing.expectEqual(@as(usize, 0), missing.observations.items.len);
    for ([_]h.DriverError{ error.Busy, error.Cancelled }) |failure| {
        var failed = fx.RecordingSink.init(std.testing.allocator);
        defer failed.deinit();
        if (failure == error.Busy) failed.reject_event_at = 1 else failed.cancel_on_event = &harness.cancellation;
        var failed_out = failed.asSink();
        try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, fx.events_with_new_json);
        try std.testing.expectError(failure, client.refresh(&failed_out));
        try std.testing.expectEqual(@as(usize, 1), failed.events.items.len);
        harness.cancellation.reset();
    }
    try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, fx.events_with_new_json);
    try client.refresh(&out);
    try std.testing.expectEqual(@as(usize, 4), sink.events.items.len);
    try std.testing.expectEqualStrings(fx.event_new_ap_id, sink.events.items[0].vendor_event_id);
    try std.testing.expectEqualStrings(fx.event_new_gateway_id, sink.events.items[3].vendor_event_id);
}

test "a repeated tail ID survives replacement of the oldest ring slot" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness);
    defer client.close();
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var out = sink.asSink();
    for ([_]usize{ 100, 101, 200 }) |newest| {
        const page = try fx.eventPage(std.testing.allocator, newest, codec.max_events);
        defer std.testing.allocator.free(page);
        try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, page);
        try client.refresh(&out);
    }
    const tail =
        \\{"data":[{"_id":"gw-201","key":"EVT_GW_WAN","time":201},{"_id":"gw-1","key":"EVT_GW_WAN","time":1}]}
    ;
    for (0..2) |_| {
        try scriptRefreshWith(&harness.transport, fx.health_json, fx.devices_json, fx.clients_json, tail);
        try client.refresh(&out);
        try std.testing.expectEqual(@as(usize, 101), sink.events.items.len);
        try std.testing.expect(sink.findEvent("gw-1") == null);
    }
}
