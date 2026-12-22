//! Read-only Shelly Gen2 energy-meter HTTP client.
//!
//! Every request is bound to the configured local HTTP peer on port 80 with
//! `http_peer`, no headers, no TLS and no request body. Only the two
//! `Shelly.GetDeviceInfo` and `Shelly.GetStatus` GET endpoints are used.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const setup_mod = @import("setup.zig");

/// Capabilities emitted for every `em1:<n>` channel. The manifest and
/// enumeration path share this single source and exact order.
pub const supported_kinds = [_]h.Kind{ .power_flow, .energy, .energy_returned };

const HttpTransport = struct {
    base: h.Transport,
    peer: h.TransportRequest.HttpPeer,

    fn send(self: *const HttpTransport, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        if (request.headers.len != 0 or request.tls_peer != null or request.body.len != 0) return error.InvalidConfig;
        if (!std.mem.startsWith(u8, request.key, "GET ")) return error.InvalidConfig;
        var bound = request;
        bound.headers = &.{};
        bound.tls_peer = null;
        bound.http_peer = self.peer;
        return self.base.send(bound, response);
    }
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    transport: HttpTransport,
    clock: *const h.Clock,
    cancellation: *h.Cancellation,
    logger: h.Logger,
    config: setup_mod.Config,
    display_base: []u8 = &.{},
    auth_failed: bool = false,
    closed: bool = false,

    pub fn open(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Client {
        try ctx.checkCancelled();
        var parsed = try setup_mod.parseConfig(ctx.allocator, config);
        var parsed_owned = true;
        errdefer if (parsed_owned) parsed.deinit();

        var client = Client{
            .allocator = ctx.allocator,
            .transport = .{
                .base = ctx.transport,
                .peer = .{ .endpoint = parsed.endpoint, .port = codec.http_port },
            },
            .clock = ctx.clock,
            .cancellation = ctx.cancellation,
            .logger = ctx.logger,
            .config = parsed,
        };
        parsed_owned = false;
        errdefer client.close();

        var arena_state = std.heap.ArenaAllocator.init(ctx.allocator);
        defer arena_state.deinit();
        const info = try client.readDeviceInfo(arena_state.allocator());
        try ctx.checkCancelled();
        const display = try ctx.allocator.dupe(u8, codec.displayBase(info));
        client.display_base = display;
        try ctx.checkCancelled();
        return client;
    }

    pub fn close(self: *Client) void {
        if (self.closed) return;
        self.closed = true;
        self.auth_failed = false;
        if (self.display_base.len != 0) self.allocator.free(self.display_base);
        self.display_base = &.{};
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
            self.logger.warn("Shelly energy meter rejected the unauthenticated request; authentication is not supported", .{});
        }
        return error.Unauthorized;
    }

    fn mapStatus(self: *Client, status: u16) h.DriverError!void {
        if (status >= 200 and status < 300) return;
        if (status == 401 or status == 403) return self.failAuth();
        if (status == 408) return error.Timeout;
        if (status >= 500) return error.Offline;
        return error.InvalidResponse;
    }

    fn readBody(self: *Client, key: []const u8) h.DriverError![]const u8 {
        try self.precheck();
        var response: h.TransportResponse = .{ .status = 0, .body = "" };
        self.transport.send(.{
            .key = key,
            .body = &.{},
            .timeout_ms = codec.default_http_timeout_ms,
            .headers = &.{},
            .tls_peer = null,
        }, &response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
        try self.mapStatus(response.status);
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;
        return response.body;
    }

    fn readDeviceInfo(self: *Client, arena: std.mem.Allocator) h.DriverError!codec.DeviceInfo {
        const body = try self.readBody(codec.rpc_get_device_info);
        const info = codec.parseDeviceInfo(arena, body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => {
                self.logger.warn("Shelly device info rejected; unsupported device or authentication enabled", .{});
                return error.InvalidResponse;
            },
        };
        if (!std.mem.eql(u8, info.id, self.config.external_id)) {
            self.logger.warn("Shelly device identity mismatch", .{});
            return error.InvalidResponse;
        }
        return info;
    }

    fn readStatus(self: *Client, arena: std.mem.Allocator) h.DriverError!codec.Status {
        const body = try self.readBody(codec.rpc_get_status);
        return codec.parseStatus(arena, body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
    }

    pub fn enumerate(self: *Client, inventory: *h.Inventory) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const status = try self.readStatus(arena_state.allocator());

        for (status.channels) |channel| {
            try self.precheck();
            var endpoint_buffer: [16]u8 = undefined;
            const endpoint = codec.formatEndpoint(&endpoint_buffer, channel.index) catch return error.InvalidResponse;
            var name_buffer: [160]u8 = undefined;
            const name = std.fmt.bufPrint(
                &name_buffer,
                "{s} channel {d}",
                .{ self.display_base, channel.index },
            ) catch return error.InvalidResponse;

            try inventory.device(endpoint, name);
            for (supported_kinds) |kind| {
                const descriptor = h.descriptor(kind);
                h.ensureCanonical(descriptor) catch return error.InvalidResponse;
                try inventory.capability(.{
                    .external_device = endpoint,
                    .endpoint = endpoint,
                    .kind = kind,
                }, descriptor);
            }
        }
    }

    pub fn refresh(self: *Client, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        // Parse and validate every channel before emitting any observation.
        const status = try self.readStatus(arena_state.allocator());
        try self.precheck();
        const observed_utc_ms = self.clock.utc_ms;

        for (status.channels) |channel| {
            try self.precheck();
            var endpoint_buffer: [16]u8 = undefined;
            const endpoint = codec.formatEndpoint(&endpoint_buffer, channel.index) catch return error.InvalidResponse;
            try out.observe(.{
                .external_device = endpoint,
                .endpoint = endpoint,
                .kind = .power_flow,
            }, .{ .integer = channel.act_power }, .confirmed, observed_utc_ms);
            try out.observe(.{
                .external_device = endpoint,
                .endpoint = endpoint,
                .kind = .energy,
            }, .{ .integer = channel.total_act_energy }, .confirmed, observed_utc_ms);
            try out.observe(.{
                .external_device = endpoint,
                .endpoint = endpoint,
                .kind = .energy_returned,
            }, .{ .integer = channel.total_act_ret_energy }, .confirmed, observed_utc_ms);
        }
    }
};

const fx = @import("fixtures.zig");

fn openClient(harness: *fx.Harness, device_info: []const u8) !Client {
    try harness.transport.script(codec.rpc_get_device_info, 200, device_info);
    return Client.open(&harness.context, fx.localConfig(fx.settings));
}

test "open verifies settings identity auth support and releases resources idempotently" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();

    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, fx.localConfig(fx.settings_missing_opt_in)));
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, fx.localConfig(fx.settings_no_opt_in)));
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, fx.localConfig(fx.settings_duplicate_key)));
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, fx.localConfig(fx.settings_unknown_field)));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());

    const rejected_infos = [_][]const u8{
        fx.device_info_other_id,
        fx.device_info_auth_enabled,
        fx.device_info_gen1,
        fx.device_info_gen10,
        fx.device_info_unsupported_app,
        fx.device_info_malformed,
        fx.device_info_duplicate_field,
    };
    var expected_requests: usize = 0;
    for (rejected_infos) |body| {
        harness.transport.clearReplies();
        harness.logger.clear();
        try harness.transport.script(codec.rpc_get_device_info, 200, body);
        try std.testing.expectError(error.InvalidResponse, Client.open(&harness.context, fx.localConfig(fx.settings)));
        expected_requests += 1;
        try std.testing.expectEqual(expected_requests, harness.transport.requestCount());
    }

    harness.transport.clearReplies();
    harness.logger.clear();
    try harness.transport.script(codec.rpc_get_device_info, 200, fx.device_info_other_id);
    try std.testing.expectError(error.InvalidResponse, Client.open(&harness.context, fx.localConfig(fx.settings)));
    try std.testing.expect(harness.logger.contains("identity"));

    harness.transport.clearReplies();
    harness.logger.clear();
    try harness.transport.script(codec.rpc_get_device_info, 200, fx.device_info_auth_enabled);
    try std.testing.expectError(error.InvalidResponse, Client.open(&harness.context, fx.localConfig(fx.settings)));
    try std.testing.expect(harness.logger.contains("authentication"));

    harness.transport.clearReplies();
    var first = try openClient(&harness, fx.device_info);
    var second = try openClient(&harness, fx.device_info);
    first.close();
    first.close();
    second.close();
    second.close();

    var sink = fx.RecordingSink.init(std.testing.allocator, &supported_kinds);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try std.testing.expectError(error.Cancelled, first.refresh(&sink_handle));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);

    harness.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, Client.open(&harness.context, fx.localConfig(fx.settings)));
    harness.cancellation.reset();
}

test "HTTP status and transport failures map to stable driver errors" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();

    const StatusCase = struct { status: u16, expected: h.DriverError, warn: bool = false };
    const status_cases = [_]StatusCase{
        .{ .status = 401, .expected = error.Unauthorized, .warn = true },
        .{ .status = 403, .expected = error.Unauthorized, .warn = true },
        .{ .status = 408, .expected = error.Timeout },
        .{ .status = 500, .expected = error.Offline },
        .{ .status = 503, .expected = error.Offline },
        .{ .status = 404, .expected = error.InvalidResponse },
        .{ .status = 302, .expected = error.InvalidResponse },
    };
    for (status_cases) |case| {
        harness.transport.clearReplies();
        harness.logger.clear();
        try harness.transport.script(codec.rpc_get_device_info, case.status, "");
        try std.testing.expectError(case.expected, Client.open(&harness.context, fx.localConfig(fx.settings)));
        if (case.warn) try std.testing.expect(harness.logger.contains("authentication"));
    }

    const error_cases = [_]h.DriverError{
        error.Timeout,
        error.Transport,
        error.Offline,
        error.Cancelled,
        error.Unsupported,
    };
    for (error_cases) |driver_error| {
        harness.transport.clearReplies();
        try harness.transport.scriptError(codec.rpc_get_device_info, driver_error);
        try std.testing.expectError(driver_error, Client.open(&harness.context, fx.localConfig(fx.settings)));
    }
}

test "refresh maps errors and stops on unauthorized without replay" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openClient(&harness, fx.device_info);
    defer client.close();

    var sink = fx.RecordingSink.init(std.testing.allocator, &supported_kinds);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    try harness.transport.script(codec.rpc_get_status, 408, "");
    try std.testing.expectError(error.Timeout, client.refresh(&sink_handle));

    try harness.transport.script(codec.rpc_get_status, 500, "");
    try std.testing.expectError(error.Offline, client.refresh(&sink_handle));

    try harness.transport.scriptError(codec.rpc_get_status, error.Timeout);
    try std.testing.expectError(error.Timeout, client.refresh(&sink_handle));

    try harness.transport.scriptError(codec.rpc_get_status, error.Transport);
    try std.testing.expectError(error.Transport, client.refresh(&sink_handle));

    harness.logger.clear();
    try harness.transport.script(codec.rpc_get_status, 403, "");
    try std.testing.expectError(error.Unauthorized, client.refresh(&sink_handle));
    try std.testing.expect(harness.logger.contains("authentication"));
    const requests_after_auth = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.refresh(&sink_handle));
    try std.testing.expectEqual(requests_after_auth, harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
}

test "cancellation before and during a request emits no partial observations" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openClient(&harness, fx.device_info);
    defer client.close();

    var sink = fx.RecordingSink.init(std.testing.allocator, &supported_kinds);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    harness.cancellation.cancel();
    const before = harness.transport.requestCount();
    try std.testing.expectError(error.Cancelled, client.refresh(&sink_handle));
    try std.testing.expectEqual(before, harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    harness.cancellation.reset();

    try harness.transport.script(codec.rpc_get_status, 200, fx.status_two_channels);
    harness.transport.cancel_on_send = &harness.cancellation;
    try std.testing.expectError(error.Cancelled, client.refresh(&sink_handle));
    harness.transport.cancel_on_send = null;
    harness.cancellation.reset();
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
}

test "enumerate emits one device per sorted channel with three read-only capabilities" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openClient(&harness, fx.device_info);
    defer client.close();

    try harness.transport.script(codec.rpc_get_status, 200, fx.status_two_channels);
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, &supported_kinds);
    defer inventory.deinit();
    inventory.begin();
    var handle = inventory.asInventory();
    try client.enumerate(&handle);
    try inventory.commit();

    try std.testing.expectEqual(@as(usize, 2), inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings("em1:0", inventory.committed_devices.items[0].external_id);
    try std.testing.expectEqualStrings("Utility panel channel 0", inventory.committed_devices.items[0].name);
    try std.testing.expectEqualStrings("em1:1", inventory.committed_devices.items[1].external_id);
    try std.testing.expectEqualStrings("Utility panel channel 1", inventory.committed_devices.items[1].name);
    try std.testing.expectEqual(@as(usize, 6), inventory.committed_caps.items.len);
    for ([_][]const u8{ "em1:0", "em1:1" }) |endpoint| {
        for (supported_kinds) |kind| {
            try std.testing.expect(inventory.hasCapability(endpoint, endpoint, kind));
            try h.ensureCanonical(h.descriptor(kind));
        }
    }
    for (inventory.committed_caps.items) |capability| {
        try std.testing.expectEqualStrings(capability.external_device, capability.endpoint);
        try std.testing.expectEqual(h.Access.read, capability.descriptor.access);
    }

    // Display fallback uses the live DeviceInfo app or branded ProEM name.
    var unnamed_harness: fx.Harness = .{};
    unnamed_harness.init(std.testing.allocator);
    defer unnamed_harness.deinit();
    var unnamed_client = try openClient(&unnamed_harness, fx.device_info_unnamed);
    defer unnamed_client.close();
    try unnamed_harness.transport.script(codec.rpc_get_status, 200, fx.status_integer);
    var unnamed_inventory = fx.TransactionalInventory.init(std.testing.allocator, &supported_kinds);
    defer unnamed_inventory.deinit();
    unnamed_inventory.begin();
    var unnamed_handle = unnamed_inventory.asInventory();
    try unnamed_client.enumerate(&unnamed_handle);
    try unnamed_inventory.commit();
    try std.testing.expectEqual(@as(usize, 1), unnamed_inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings("Shelly Pro EM channel 0", unnamed_inventory.committed_devices.items[0].name);

    var other_harness: fx.Harness = .{};
    other_harness.init(std.testing.allocator);
    defer other_harness.deinit();
    const other_config = h.InstanceConfig{
        .integration_id = "shelly",
        .config_version = 1,
        .external_id = fx.other_device_id,
        .endpoint = fx.endpoint,
        .port = codec.http_port,
        .settings = fx.settings_other_app,
    };
    try other_harness.transport.script(codec.rpc_get_device_info, 200, fx.device_info_non_proem);
    var other_client = try Client.open(&other_harness.context, other_config);
    defer other_client.close();
    try other_harness.transport.script(codec.rpc_get_status, 200, fx.status_integer);
    var other_inventory = fx.TransactionalInventory.init(std.testing.allocator, &supported_kinds);
    defer other_inventory.deinit();
    other_inventory.begin();
    var other_handle = other_inventory.asInventory();
    try other_client.enumerate(&other_handle);
    try other_inventory.commit();
    try std.testing.expectEqual(@as(usize, 1), other_inventory.committed_devices.items.len);
    try std.testing.expectEqualStrings("ShellyEM channel 0", other_inventory.committed_devices.items[0].name);
}

test "refresh emits rounded signed power and both cumulative energies at clock time" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openClient(&harness, fx.device_info);
    defer client.close();

    harness.advance(1234);
    try harness.transport.script(codec.rpc_get_status, 200, fx.status_two_channels);
    var sink = fx.RecordingSink.init(std.testing.allocator, &supported_kinds);
    defer sink.deinit();
    var handle = sink.asSink();
    try client.refresh(&handle);

    try std.testing.expectEqual(@as(usize, 6), sink.observations.items.len);
    for (sink.observations.items) |observation| {
        try std.testing.expectEqual(h.Quality.confirmed, observation.quality);
        try std.testing.expectEqual(harness.clock.utc_ms, observation.observed_utc_ms);
    }

    const channel0_power = sink.find("em1:0", .power_flow).?;
    try std.testing.expectEqual(@as(i64, -457), channel0_power.value.integer);
    try std.testing.expectEqual(@as(i64, 100), sink.find("em1:0", .energy).?.value.integer);
    try std.testing.expectEqual(@as(i64, 251), sink.find("em1:0", .energy_returned).?.value.integer);
    try std.testing.expectEqual(@as(i64, 790), sink.find("em1:1", .power_flow).?.value.integer);
    try std.testing.expectEqual(@as(i64, 1500), sink.find("em1:1", .energy).?.value.integer);
    try std.testing.expectEqual(@as(i64, 0), sink.find("em1:1", .energy_returned).?.value.integer);

    // Integer payload values are accepted and preserve exact integers.
    try harness.transport.script(codec.rpc_get_status, 200, fx.status_integer);
    var int_sink = fx.RecordingSink.init(std.testing.allocator, &supported_kinds);
    defer int_sink.deinit();
    var int_handle = int_sink.asSink();
    try client.refresh(&int_handle);
    try std.testing.expectEqual(@as(i64, 42), int_sink.find("em1:0", .power_flow).?.value.integer);
    try std.testing.expectEqual(@as(i64, 7), int_sink.find("em1:0", .energy).?.value.integer);
    try std.testing.expectEqual(@as(i64, 3), int_sink.find("em1:0", .energy_returned).?.value.integer);

    for (harness.transport.requests.items) |request| {
        try std.testing.expect(std.mem.startsWith(u8, request.key, "GET "));
        try std.testing.expectEqual(@as(u16, 80), request.port);
        try std.testing.expectEqual(@as(usize, 0), request.headers);
        try std.testing.expect(!request.has_tls);
        try std.testing.expectEqual(@as(usize, 0), request.body.len);
    }
}

test "malformed overflow negative and missing channel status emits zero observations" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openClient(&harness, fx.device_info);
    defer client.close();

    const bad_statuses = [_][]const u8{
        fx.status_malformed,
        fx.status_empty,
        fx.status_missing_em1data,
        fx.status_missing_act_power,
        fx.status_missing_total_act_energy,
        fx.status_missing_total_act_ret_energy,
        fx.status_negative_energy,
        fx.status_negative_returned,
        fx.status_power_overflow,
        fx.status_power_too_high,
        fx.status_power_too_low,
        fx.status_energy_overflow,
        fx.status_returned_overflow,
        fx.status_wrong_type,
        fx.status_duplicate_field,
        fx.status_bad_index,
        fx.status_orphan_data,
        fx.status_no_channels,
        fx.status_second_channel_negative,
        fx.status_too_many_channels,
    };
    for (bad_statuses) |body| {
        harness.transport.clearReplies();
        try harness.transport.script(codec.rpc_get_status, 200, body);
        var sink = fx.RecordingSink.init(std.testing.allocator, &supported_kinds);
        defer sink.deinit();
        var handle = sink.asSink();
        try std.testing.expectError(error.InvalidResponse, client.refresh(&handle));
        try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    }
}
