const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const setup = @import("setup.zig");
const fx = @import("fixtures.zig");

pub const gateway_request_key = "GET /api/gateway";
pub const devices_request_key = "GET /setup/devices";
pub const register_request_key = "POST /api/events/register";
pub const states_path_prefix = "GET /setup/devices/";
pub const states_path_suffix = "/states";
pub const commands_path_prefix = "POST /setup/devices/";
pub const commands_path_suffix = "/commands";
pub const fetch_path_prefix = "GET /api/events/";
pub const fetch_path_suffix = "/fetch";
pub const unregister_path_prefix = "POST /api/events/";
pub const unregister_path_suffix = "/unregister";

pub const default_lan_timeout_ms: u32 = 3_000;
pub const min_fetch_interval_ms: u64 = 1_000;
pub const default_listener_ttl_ms: u64 = 600_000;
pub const max_known_devices: usize = 256;
pub const max_seen_events: usize = 128;
pub const max_request_key_bytes: usize = 768;

pub fn statesRequestKey(buffer: []u8, device_url: []const u8) error{InvalidConfig}![]const u8 {
    return buildDeviceKey(buffer, states_path_prefix, states_path_suffix, device_url);
}

pub fn commandsRequestKey(buffer: []u8, device_url: []const u8) error{InvalidConfig}![]const u8 {
    return buildDeviceKey(buffer, commands_path_prefix, commands_path_suffix, device_url);
}

pub fn fetchRequestKey(buffer: []u8, listener_id: []const u8) error{InvalidConfig}![]const u8 {
    if (!codec.validListenerId(listener_id)) return error.InvalidConfig;
    return std.fmt.bufPrint(buffer, "{s}{s}{s}", .{ fetch_path_prefix, listener_id, fetch_path_suffix }) catch error.InvalidConfig;
}

pub fn unregisterRequestKey(buffer: []u8, listener_id: []const u8) error{InvalidConfig}![]const u8 {
    if (!codec.validListenerId(listener_id)) return error.InvalidConfig;
    return std.fmt.bufPrint(buffer, "{s}{s}{s}", .{ unregister_path_prefix, listener_id, unregister_path_suffix }) catch error.InvalidConfig;
}

fn buildDeviceKey(buffer: []u8, prefix: []const u8, suffix: []const u8, device_url: []const u8) error{InvalidConfig}![]const u8 {
    var encoded_buffer: [codec.max_device_url_len * 3]u8 = undefined;
    const encoded = codec.encodeDeviceUrl(&encoded_buffer, device_url) catch return error.InvalidConfig;
    return std.fmt.bufPrint(buffer, "{s}{s}{s}", .{ prefix, encoded, suffix }) catch error.InvalidConfig;
}

const KnownDevice = struct {
    device_url: []u8,
    label: []u8,
    is_cover: bool,
    has_feedback: bool,
    in_inventory: bool = false,
};

const SeenRing = struct {
    values: [max_seen_events]u64 = @splat(0),
    count: usize = 0,
    next: usize = 0,

    fn contains(self: *const SeenRing, hash: u64) bool {
        for (self.values[0..self.count]) |value| {
            if (value == hash and hash != 0) return true;
        }
        return false;
    }

    fn add(self: *SeenRing, hash: u64) void {
        if (hash == 0) return;
        self.values[self.next] = hash;
        self.next = (self.next + 1) % max_seen_events;
        if (self.count < max_seen_events) self.count += 1;
    }
};

const Settings = struct {
    gateway_id: []const u8,
    model: []const u8,
    developer_mode: bool,
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    transport: h.Transport.Authenticated,
    clock: *const h.Clock,
    cancellation: *h.Cancellation,
    logger: h.Logger,
    gateway_id: []u8,
    endpoint: []u8,
    port: u16,
    known: std.ArrayList(KnownDevice) = .empty,
    listener_id: ?[]u8 = null,
    listener_expires_mono_ms: u64 = 0,
    ever_listened: bool = false,
    connected: bool = false,
    ever_connected: bool = false,
    reconnect_pending: bool = false,
    last_fetch_mono_ms: ?u64 = null,
    inventory_dirty: bool = false,
    resync_required: bool = false,
    auth_failed: bool = false,
    closed: bool = false,
    seen_events: SeenRing = .{},

    pub fn open(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Client {
        try ctx.checkCancelled();
        if (!std.mem.eql(u8, config.integration_id, setup.integration_id)) return error.InvalidConfig;
        if (config.config_version != 1) return error.InvalidConfig;
        if (!codec.validGatewayId(config.external_id)) return error.InvalidConfig;
        if (!codec.validEndpoint(config.endpoint)) return error.InvalidConfig;
        if (!codec.portAllowed(config.port)) return error.InvalidConfig;

        var settings_arena = std.heap.ArenaAllocator.init(ctx.allocator);
        defer settings_arena.deinit();
        const settings = try parseSettings(settings_arena.allocator(), config.settings, config.external_id);

        const secret_ref = config.secret orelse return error.InvalidConfig;
        if (!std.mem.eql(u8, secret_ref.scope, setup.secret_scope) or secret_ref.key.len == 0) {
            return error.Unauthorized;
        }
        const credential = try ctx.secret(secret_ref);
        if (!codec.validCredential(credential)) return error.Unauthorized;
        try ctx.checkCancelled();

        const gateway_id = try ctx.allocator.dupe(u8, config.external_id);
        errdefer ctx.allocator.free(gateway_id);
        const endpoint = try ctx.allocator.dupe(u8, config.endpoint);
        errdefer ctx.allocator.free(endpoint);
        var transport = h.Transport.Authenticated{
            .base = ctx.transport,
            .name = "Authorization",
            .value = try std.fmt.allocPrint(ctx.allocator, "Bearer {s}", .{credential}),
            .tls_peer = .{ .endpoint = endpoint, .port = config.port orelse 8443, .external_id = gateway_id },
        };
        errdefer transport.deinit(ctx.allocator);
        var response: h.TransportResponse = .{ .status = 0, .body = "" };
        transport.send(.{
            .key = gateway_request_key,
            .body = &.{},
            .timeout_ms = default_lan_timeout_ms,
        }, &response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return error.Unauthorized,
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
        const peer = response.verified_peer_id orelse return error.Unauthorized;
        if (!std.mem.eql(u8, peer, gateway_id)) return error.Unauthorized;
        if (response.status == 401 or response.status == 403) {
            ctx.logger.warn("Somfy gateway authentication failed; local reauthentication required", .{});
            return error.Unauthorized;
        }
        if (response.status == 408 or response.status >= 500) return error.Offline;
        if (response.status < 200 or response.status >= 300) return error.InvalidResponse;
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;

        const gateway = codec.parseGatewayInfo(settings_arena.allocator(), response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
        try ctx.checkCancelled();
        if (!std.mem.eql(u8, gateway.gateway_id, config.external_id)) {
            ctx.logger.warn("Somfy gateway identity mismatch; instance not initialized", .{});
            return error.InvalidConfig;
        }
        if (!codec.modelSupports(gateway.model)) {
            ctx.logger.warn("Somfy gateway model is not supported", .{});
            return error.Unsupported;
        }
        if (!codec.modelEquivalent(settings.model, gateway.model)) {
            ctx.logger.warn("Somfy gateway model does not match the configured instance", .{});
            return error.InvalidConfig;
        }
        if (!gateway.developer_mode) {
            ctx.logger.warn("Somfy gateway developer mode is disabled", .{});
            return error.Unsupported;
        }

        return .{
            .allocator = ctx.allocator,
            .transport = transport,
            .clock = ctx.clock,
            .cancellation = ctx.cancellation,
            .logger = ctx.logger,
            .gateway_id = gateway_id,
            .endpoint = endpoint,
            .port = config.port orelse 8443,
        };
    }

    pub fn close(self: *Client) void {
        if (self.closed) return;
        self.closed = true;
        if (self.listener_id) |listener_id| {
            if (!self.auth_failed) {
                var key_buffer: [max_request_key_bytes]u8 = undefined;
                if (unregisterRequestKey(&key_buffer, listener_id)) |key| {
                    var response: h.TransportResponse = undefined;
                    self.transport.send(.{ .key = key, .body = &.{}, .timeout_ms = 1_000 }, &response) catch {};
                } else |_| {}
            }
            self.allocator.free(listener_id);
            self.listener_id = null;
        }
        self.listener_expires_mono_ms = 0;
        self.transport.deinit(self.allocator);
        self.freeKnown(&self.known);
        self.allocator.free(self.gateway_id);
        self.gateway_id = &.{};
        self.allocator.free(self.endpoint);
        self.endpoint = &.{};
    }

    fn freeKnown(self: *Client, list: *std.ArrayList(KnownDevice)) void {
        for (list.items) |device| {
            self.allocator.free(device.device_url);
            self.allocator.free(device.label);
        }
        list.deinit(self.allocator);
        list.* = .empty;
    }

    pub fn inventoryDirty(self: *const Client) bool {
        return self.inventory_dirty;
    }

    pub fn takeInventoryDirty(self: *Client) bool {
        const flag = self.inventory_dirty;
        self.inventory_dirty = false;
        return flag;
    }

    pub fn needsResync(self: *const Client) bool {
        return self.resync_required;
    }

    pub fn takeResync(self: *Client) bool {
        const flag = self.resync_required;
        self.resync_required = false;
        return flag;
    }

    fn failAuth(self: *Client) h.DriverError {
        if (!self.auth_failed) {
            self.auth_failed = true;
            self.logger.warn("Somfy gateway authentication failed; local reauthentication required", .{});
        }
        return error.Unauthorized;
    }

    fn precheck(self: *Client) h.DriverError!void {
        if (self.closed) return error.Cancelled;
        try self.cancellation.check();
        if (self.auth_failed) return error.Unauthorized;
    }

    fn mapReadStatus(self: *Client, status: u16) h.DriverError!void {
        if (status >= 200 and status < 300) return;
        if (status == 401 or status == 403) return self.failAuth();
        if (status >= 500 or status == 408) return error.Offline;
        return error.InvalidResponse;
    }

    fn sendRead(self: *Client, key: []const u8, timeout_ms: u32, response: *h.TransportResponse) h.DriverError!void {
        self.transport.send(.{ .key = key, .body = &.{}, .timeout_ms = timeout_ms }, response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
        try self.mapReadStatus(response.status);
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;
    }

    fn findKnown(self: *Client, device_url: []const u8) ?*KnownDevice {
        for (self.known.items) |*device| {
            if (std.mem.eql(u8, device.device_url, device_url)) return device;
        }
        return null;
    }

    fn isInInventory(self: *const Client, device_url: []const u8) bool {
        for (self.known.items) |device| {
            if (std.mem.eql(u8, device.device_url, device_url)) return device.in_inventory;
        }
        return false;
    }

    fn replaceKnownFromDevices(
        self: *Client,
        devices: []const codec.Device,
        from_enumerate: bool,
    ) h.DriverError!void {
        if (devices.len > max_known_devices) return error.InvalidResponse;
        var next = std.ArrayList(KnownDevice).empty;
        errdefer self.freeKnown(&next);
        for (devices) |device| {
            const device_copy = try self.allocator.dupe(u8, device.device_url);
            errdefer self.allocator.free(device_copy);
            const label_copy = try self.allocator.dupe(u8, device.label);
            errdefer self.allocator.free(label_copy);
            var in_inventory = device.is_cover and from_enumerate;
            if (!from_enumerate) {
                if (self.findKnown(device.device_url)) |old| {
                    in_inventory = old.in_inventory;
                }
            }
            try next.append(self.allocator, .{
                .device_url = device_copy,
                .label = label_copy,
                .is_cover = device.is_cover,
                .has_feedback = device.has_feedback,
                .in_inventory = in_inventory,
            });
        }
        self.freeKnown(&self.known);
        self.known = next;
    }

    fn coverTopologyDiffers(
        old_known: []const KnownDevice,
        devices: []const codec.Device,
    ) bool {
        var old_covers: usize = 0;
        var new_covers: usize = 0;
        for (old_known) |device| {
            if (device.is_cover) old_covers += 1;
        }
        for (devices) |device| {
            if (device.is_cover) new_covers += 1;
        }
        if (old_covers != new_covers) return true;
        for (devices) |device| {
            if (!device.is_cover) continue;
            var found = false;
            for (old_known) |old| {
                if (old.is_cover and std.mem.eql(u8, old.device_url, device.device_url)) {
                    if (old.has_feedback != device.has_feedback) return true;
                    found = true;
                    break;
                }
            }
            if (!found) return true;
        }
        return false;
    }

    pub fn enumerate(self: *Client, inventory: *h.Inventory) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var response: h.TransportResponse = undefined;
        try self.sendRead(devices_request_key, default_lan_timeout_ms, &response);
        const devices = codec.parseDevices(arena, response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
        if (devices.len > max_known_devices) return error.InvalidResponse;

        for (devices) |device| {
            if (!device.is_cover) continue;
            try self.cancellation.check();
            const display_name = if (device.label.len != 0) device.label else "Somfy cover";
            try inventory.device(device.device_url, display_name);
            const key = h.Key{ .external_device = device.device_url, .endpoint = "main", .kind = .cover_position };
            try inventory.capability(key, h.descriptor(.cover_position));
            try inventory.capability(.{ .external_device = device.device_url, .endpoint = "main", .kind = .cover_action }, h.descriptor(.cover_action));
        }

        try self.replaceKnownFromDevices(devices, true);
        self.inventory_dirty = false;
    }

    pub fn refresh(self: *Client, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var response: h.TransportResponse = undefined;
        try self.sendRead(devices_request_key, default_lan_timeout_ms, &response);
        const devices = codec.parseDevices(arena, response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
        if (devices.len > max_known_devices) return error.InvalidResponse;

        const Position = struct { device_url: []const u8, position: i64 };
        var positions = std.ArrayList(Position).empty;
        defer positions.deinit(arena);

        var key_buffer: [max_request_key_bytes]u8 = undefined;
        for (devices) |device| {
            if (!device.is_cover or !device.has_feedback) continue;
            if (!self.isInInventory(device.device_url)) continue;
            try self.cancellation.check();
            const key = try statesRequestKey(&key_buffer, device.device_url);
            var state_response: h.TransportResponse = undefined;
            self.transport.send(.{ .key = key, .body = &.{}, .timeout_ms = default_lan_timeout_ms }, &state_response) catch |err| switch (err) {
                error.Cancelled => return error.Cancelled,
                error.Unauthorized => return self.failAuth(),
                error.OutOfMemory => return error.OutOfMemory,
                else => return err,
            };
            if (state_response.status == 404) {
                self.inventory_dirty = true;
                continue;
            }
            try self.mapReadStatus(state_response.status);
            if (state_response.body.len > codec.max_body_bytes) return error.InvalidResponse;
            const states = codec.parseStates(arena, state_response.body) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidResponse => return error.InvalidResponse,
            };
            const position = try codec.positionFromStates(states);
            if (position) |value| {
                try positions.append(arena, .{ .device_url = device.device_url, .position = value });
            }
        }

        for (positions.items) |position| {
            try self.cancellation.check();
            try out.observe(.{
                .external_device = position.device_url,
                .endpoint = "main",
                .kind = .cover_position,
            }, .{ .integer = position.position }, .confirmed, self.clock.utc_ms);
        }

        if (coverTopologyDiffers(self.known.items, devices)) self.inventory_dirty = true;
        for (devices) |device| {
            if (device.is_cover and self.findKnown(device.device_url) == null) {
                self.inventory_dirty = true;
                break;
            }
        }
        try self.replaceKnownFromDevices(devices, false);
        self.resync_required = false;
    }

    fn remainingBudget(self: *const Client, start_mono_ms: u64, budget_ms: u32) u32 {
        if (self.clock.mono_ms <= start_mono_ms) return budget_ms;
        const elapsed = self.clock.mono_ms - start_mono_ms;
        if (elapsed >= budget_ms) return 0;
        return budget_ms - @as(u32, @intCast(elapsed));
    }

    fn expireListener(self: *Client) void {
        if (self.listener_id) |listener_id| {
            self.allocator.free(listener_id);
            self.listener_id = null;
        }
        self.listener_expires_mono_ms = 0;
        self.resync_required = true;
        self.inventory_dirty = true;
        self.connected = false;
        self.logger.warn("Somfy event listener expired; renewing", .{});
    }

    fn markStreamConnected(self: *Client) void {
        if (self.connected) return;
        if (self.ever_connected) {
            self.resync_required = true;
            self.inventory_dirty = true;
            self.logger.warn("Somfy event stream reconnected; resync required", .{});
        }
        self.connected = true;
        self.ever_connected = true;
        self.reconnect_pending = false;
    }

    fn markStreamFailure(self: *Client) void {
        if (self.connected) {
            self.logger.warn("Somfy event stream disconnected; reconnecting", .{});
        }
        self.connected = false;
        if (self.ever_connected) self.reconnect_pending = true;
    }

    fn registerListener(self: *Client, budget_ms: u32) h.DriverError!bool {
        const timeout_ms: u32 = @min(budget_ms, default_lan_timeout_ms);
        var response: h.TransportResponse = undefined;
        self.transport.send(.{ .key = register_request_key, .body = &.{}, .timeout_ms = timeout_ms }, &response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.logger.warn("Somfy event listener registration failed; will retry", .{});
                return false;
            },
        };
        if (response.status == 401 or response.status == 403) return self.failAuth();
        if (response.status == 408 or response.status >= 500) {
            self.logger.warn("Somfy event listener registration unavailable; will retry", .{});
            return false;
        }
        if (response.status < 200 or response.status >= 300) return error.InvalidResponse;
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;

        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const registration = codec.parseListenerRegistration(arena_state.allocator(), response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
        const listener_copy = try self.allocator.dupe(u8, registration.id);
        errdefer self.allocator.free(listener_copy);
        if (self.listener_id) |old| self.allocator.free(old);
        self.listener_id = listener_copy;
        const ttl = registration.ttl_ms orelse default_listener_ttl_ms;
        self.listener_expires_mono_ms = self.clock.mono_ms +| ttl;
        self.ever_listened = true;
        return true;
    }

    fn hashEvent(self: *Client, event: codec.Event) u64 {
        _ = self;
        var hasher = std.hash.Wyhash.init(0x534f4d46);
        if (event.id.len != 0) {
            hasher.update("i");
            hasher.update(event.id);
        } else {
            hasher.update("c");
            hasher.update(@tagName(event.kind));
            hasher.update(event.device_url);
            for (event.states) |state| {
                hasher.update(state.name);
                switch (state.value) {
                    .integer => |number| {
                        var buffer: [32]u8 = undefined;
                        const text = std.fmt.bufPrint(&buffer, "{d}", .{number}) catch "number";
                        hasher.update(text);
                    },
                    .float => |number| {
                        var buffer: [32]u8 = undefined;
                        const text = std.fmt.bufPrint(&buffer, "{d}", .{number}) catch "number";
                        hasher.update(text);
                    },
                    .string => |text| hasher.update(text),
                    .bool => |flag| hasher.update(if (flag) "1" else "0"),
                    .null => hasher.update("null"),
                    else => hasher.update("other"),
                }
            }
        }
        const hash = hasher.final();
        return if (hash == 0) 1 else hash;
    }

    fn processEvents(self: *Client, arena: std.mem.Allocator, body: []const u8, out: *h.Sink) h.DriverError!void {
        const parsed = codec.parseEvents(arena, body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => {
                self.logger.warn("malformed Somfy event payload ignored", .{});
                return;
            },
        };
        if (parsed.skipped != 0) {
            self.logger.warn("malformed Somfy event items ignored", .{});
        }
        for (parsed.events) |event| {
            try self.cancellation.check();
            const hash = self.hashEvent(event);
            if (self.seen_events.contains(hash)) continue;
            self.seen_events.add(hash);

            switch (event.kind) {
                .device_added, .device_removed => {
                    self.inventory_dirty = true;
                    self.resync_required = true;
                },
                .state_update => {
                    const known = self.findKnown(event.device_url) orelse {
                        self.inventory_dirty = true;
                        continue;
                    };
                    if (!known.is_cover) continue;
                    if (!known.in_inventory) {
                        self.inventory_dirty = true;
                        continue;
                    }
                    if (!known.has_feedback) continue;
                    const position = codec.positionFromStates(event.states) catch continue;
                    if (position) |value| {
                        try out.observe(.{
                            .external_device = known.device_url,
                            .endpoint = "main",
                            .kind = .cover_position,
                        }, .{ .integer = value }, .confirmed, self.clock.utc_ms);
                    }
                },
                .other => continue,
            }
        }
    }

    fn fetchEvents(self: *Client, out: *h.Sink, budget_ms: u32) h.DriverError!void {
        const listener_id = self.listener_id orelse return;
        var key_buffer: [max_request_key_bytes]u8 = undefined;
        const key = try fetchRequestKey(&key_buffer, listener_id);
        const timeout_ms: u32 = @min(budget_ms, default_lan_timeout_ms);
        self.last_fetch_mono_ms = self.clock.mono_ms;

        var response: h.TransportResponse = undefined;
        self.transport.send(.{ .key = key, .body = &.{}, .timeout_ms = timeout_ms }, &response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.markStreamFailure();
                self.logger.warn("Somfy event fetch failed; will retry", .{});
                return;
            },
        };

        if (response.status == 401 or response.status == 403) return self.failAuth();
        if (response.status == 404 or response.status == 410) {
            self.expireListener();
            return;
        }
        if (response.status == 408 or response.status >= 500) {
            self.markStreamFailure();
            return;
        }
        if (response.status < 200 or response.status >= 300) {
            self.logger.warn("Somfy event fetch returned an unexpected status", .{});
            return error.InvalidResponse;
        }
        self.markStreamConnected();
        if (response.body.len == 0) return;
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;

        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        try self.processEvents(arena_state.allocator(), response.body, out);
    }

    pub fn drainEvents(self: *Client, out: *h.Sink, budget_ms: u32) h.DriverError!void {
        try self.precheck();
        if (budget_ms == 0) return;
        const start_mono_ms = self.clock.mono_ms;
        var remaining = budget_ms;

        if (self.listener_id == null or self.clock.mono_ms >= self.listener_expires_mono_ms) {
            const renewing = self.listener_id != null;
            if (renewing) self.expireListener();
            const registered = try self.registerListener(remaining);
            if (!registered) return;
            remaining = self.remainingBudget(start_mono_ms, budget_ms);
            if (remaining == 0) return;
        }

        if (self.last_fetch_mono_ms) |last| {
            if (self.clock.mono_ms < last) return;
            if (self.clock.mono_ms - last < min_fetch_interval_ms) return;
        }
        remaining = self.remainingBudget(start_mono_ms, budget_ms);
        if (remaining == 0) return;
        try self.fetchEvents(out, remaining);
    }

    pub fn write(self: *Client, cmd: h.Write) h.DriverError!h.Delivery {
        try self.precheck();
        const kind = switch (cmd.key.kind) {
            .cover_position, .cover_action => cmd.key.kind,
            else => return error.Unsupported,
        };
        const known = self.findKnown(cmd.key.external_device) orelse return error.Unsupported;
        if (!known.is_cover or !known.in_inventory) return error.Unsupported;
        if (!std.mem.eql(u8, cmd.key.endpoint, "main")) return error.Unsupported;

        const remaining_ms = self.clock.remainingMs(cmd.deadline_mono_ms);
        if (remaining_ms == 0) return error.Timeout;
        h.validateValue(kind, cmd.value) catch return error.InvalidConfig;

        var body_buffer: [256]u8 = undefined;
        const body = codec.encodeCommand(&body_buffer, kind, cmd.value) catch |err| switch (err) {
            error.InvalidConfig => return error.InvalidConfig,
            error.Unsupported => return error.Unsupported,
        };
        var key_buffer: [max_request_key_bytes]u8 = undefined;
        const request_key = try commandsRequestKey(&key_buffer, known.device_url);
        const timeout_ms: u32 = @min(remaining_ms, default_lan_timeout_ms);

        var response: h.TransportResponse = undefined;
        self.transport.send(.{ .key = request_key, .body = body, .timeout_ms = timeout_ms }, &response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            else => return .uncertain,
        };

        if (response.status >= 200 and response.status < 300) {
            var arena_state = std.heap.ArenaAllocator.init(self.allocator);
            defer arena_state.deinit();
            if (!codec.writeAccepted(response.body, arena_state.allocator())) return .rejected;
            return .submitted;
        }
        if (response.status == 401) return self.failAuth();
        // A command may be forbidden even though the listener token is valid.
        if (response.status == 403 and response.body.len != 0) {
            var arena_state = std.heap.ArenaAllocator.init(self.allocator);
            defer arena_state.deinit();
            if (codec.writeAuthFailure(response.body, arena_state.allocator())) return self.failAuth();
        }
        if (response.status >= 400 and response.status < 500 and response.status != 408) return .rejected;
        if (response.status == 408 or response.status >= 500) return .uncertain;
        return error.InvalidResponse;
    }
};

fn parseBoolValue(value: std.json.Value) error{InvalidConfig}!?bool {
    return switch (value) {
        .bool => |flag| flag,
        .string => |text| blk: {
            if (std.ascii.eqlIgnoreCase(text, "1") or
                std.ascii.eqlIgnoreCase(text, "true") or
                std.ascii.eqlIgnoreCase(text, "yes") or
                std.ascii.eqlIgnoreCase(text, "on")) break :blk true;
            if (std.ascii.eqlIgnoreCase(text, "0") or
                std.ascii.eqlIgnoreCase(text, "false") or
                std.ascii.eqlIgnoreCase(text, "no") or
                std.ascii.eqlIgnoreCase(text, "off")) break :blk false;
            return error.InvalidConfig;
        },
        .null => null,
        else => error.InvalidConfig,
    };
}

fn requireSettingsString(
    object: std.json.ObjectMap,
    names: []const []const u8,
) error{InvalidConfig}!?[]const u8 {
    var result: ?[]const u8 = null;
    for (names) |name| {
        const value = object.get(name) orelse continue;
        const text = switch (value) {
            .string => |text| text,
            else => return error.InvalidConfig,
        };
        if (result) |previous| {
            if (!std.mem.eql(u8, previous, text)) return error.InvalidConfig;
        } else result = text;
    }
    return result;
}

fn parseSettings(
    arena: std.mem.Allocator,
    settings: []const u8,
    external_id: []const u8,
) h.DriverError!Settings {
    const trimmed = std.mem.trim(u8, settings, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidConfig;

    if (trimmed[0] == '{') {
        const value = std.json.parseFromSliceLeaky(std.json.Value, arena, trimmed, .{
            .duplicate_field_behavior = .@"error",
            .max_value_len = 8 * 1024,
            .parse_numbers = true,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        const object = switch (value) {
            .object => |inner| inner,
            else => return error.InvalidConfig,
        };
        if (object.get("tls")) |tls_value| {
            switch (tls_value) {
                .bool => |enabled| if (!enabled) return error.InvalidConfig,
                .null => {},
                else => return error.InvalidConfig,
            }
        }
        if (object.get("insecure")) |insecure_value| {
            switch (insecure_value) {
                .bool => |bad| if (bad) return error.InvalidConfig,
                .null => {},
                else => return error.InvalidConfig,
            }
        }

        const id_keys = [_][]const u8{ "gatewayid", "gateway_id", "gatewayId", "bridgeid" };
        const gateway_id = try requireSettingsString(object, &id_keys) orelse return error.InvalidConfig;
        if (!codec.validGatewayId(gateway_id)) return error.InvalidConfig;
        if (!std.mem.eql(u8, gateway_id, external_id)) return error.InvalidConfig;

        const model_keys = [_][]const u8{ "model", "gatewaymodel", "gatewayModel", "modelid" };
        const model = try requireSettingsString(object, &model_keys) orelse return error.InvalidConfig;
        if (!codec.modelSupports(model)) return error.InvalidConfig;

        const dm_keys = [_][]const u8{ "dm", "developer_mode", "developerMode", "developermode" };
        var developer_mode: ?bool = null;
        for (dm_keys) |name| {
            const raw = object.get(name) orelse continue;
            const enabled = try parseBoolValue(raw);
            if (developer_mode) |previous| {
                if (previous != (enabled orelse return error.InvalidConfig)) return error.InvalidConfig;
            } else developer_mode = enabled;
        }
        const developer = developer_mode orelse return error.InvalidConfig;
        if (!developer) return error.InvalidConfig;
        return .{ .gateway_id = gateway_id, .model = model, .developer_mode = developer };
    }

    const gateway_id = codec.extractGatewayId(trimmed) orelse return error.InvalidConfig;
    if (!std.mem.eql(u8, gateway_id, external_id)) return error.InvalidConfig;
    const model = codec.extractModel(trimmed) orelse return error.InvalidConfig;
    if (!codec.modelSupports(model)) return error.InvalidConfig;
    const developer = codec.extractDeveloperMode(trimmed) orelse return error.InvalidConfig;
    if (!developer) return error.InvalidConfig;
    return .{ .gateway_id = gateway_id, .model = model, .developer_mode = developer };
}

const TestHelper = struct {
    fn baseConfig(endpoint: []const u8, settings: []const u8) h.InstanceConfig {
        return .{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = endpoint,
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = settings,
        };
    }

    fn putSecret(harness: *fx.Harness) !void {
        try harness.secrets.put(setup.secret_scope, setup.credential_key, fx.developer_token);
    }

    fn scriptGateway(harness: *fx.Harness) !void {
        try harness.transport.script(gateway_request_key, 200, fx.gateway_info);
    }

    fn open(harness: *fx.Harness, endpoint: []const u8, settings: []const u8) !Client {
        try scriptGateway(harness);
        return Client.open(&harness.context, baseConfig(endpoint, settings));
    }

    fn coverCmd(device: []const u8, kind: h.Kind, value: h.Value, deadline_mono_ms: u64) h.Write {
        return .{
            .command_id = std.mem.zeroes([16]u8),
            .key = .{ .external_device = device, .endpoint = "main", .kind = kind },
            .value = value,
            .deadline_mono_ms = deadline_mono_ms,
        };
    }

    fn findDevice(inventory: *const fx.TransactionalInventory, device_id: []const u8) ?usize {
        for (inventory.committed_devices.items, 0..) |device, index| {
            if (std.mem.eql(u8, device.external_id, device_id)) return index;
        }
        return null;
    }

    fn countCapabilities(inventory: *const fx.TransactionalInventory, device_id: []const u8) usize {
        var count: usize = 0;
        for (inventory.committed_caps.items) |capability| {
            if (std.mem.eql(u8, capability.external_device, device_id)) count += 1;
        }
        return count;
    }

    fn hasCapability(inventory: *const fx.TransactionalInventory, device_id: []const u8, endpoint: []const u8, kind: h.Kind) bool {
        for (inventory.committed_caps.items) |capability| {
            if (std.mem.eql(u8, capability.external_device, device_id) and
                std.mem.eql(u8, capability.endpoint, endpoint) and
                capability.kind == kind) return true;
        }
        return false;
    }

    fn findObservation(sink: *const fx.RecordingSink, device: []const u8, kind: h.Kind) ?usize {
        for (sink.observations.items, 0..) |observation, index| {
            if (std.mem.eql(u8, observation.external_device, device) and observation.kind == kind) return index;
        }
        return null;
    }
};

test "init verifies gateway identity, model, developer mode and endpoint policy" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);

    var driver = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    var second = try TestHelper.open(&harness, fx.endpoint_moved, fx.settings_json);
    driver.close();
    driver.close();
    second.close();
    second.close();
    try std.testing.expectEqual(@as(usize, 2), harness.transport.requestCount());

    const denied_configs = [_]h.InstanceConfig{
        .{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = fx.gateway_endpoint,
            .port = fx.port,
            .settings = fx.settings_json,
        },
        h.InstanceConfig{
            .integration_id = "hue",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = fx.gateway_endpoint,
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json,
        },
        h.InstanceConfig{
            .integration_id = "somfy",
            .config_version = 2,
            .external_id = fx.gateway_id,
            .endpoint = fx.gateway_endpoint,
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json,
        },
        h.InstanceConfig{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = "",
            .endpoint = fx.gateway_endpoint,
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json,
        },
        h.InstanceConfig{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = "127.0.0.1",
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json,
        },
        h.InstanceConfig{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = fx.gateway_endpoint,
            .port = 80,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json,
        },
        h.InstanceConfig{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = fx.gateway_endpoint,
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json_other_gateway,
        },
        h.InstanceConfig{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = fx.gateway_endpoint,
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json_missing_model,
        },
        h.InstanceConfig{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = fx.gateway_endpoint,
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json_developer_mode_off,
        },
        h.InstanceConfig{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = fx.gateway_endpoint,
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json_insecure,
        },
        h.InstanceConfig{
            .integration_id = "somfy",
            .config_version = 1,
            .external_id = fx.gateway_id,
            .endpoint = fx.gateway_endpoint,
            .port = fx.port,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = fx.settings_json_malformed,
        },
    };
    const secret_calls_before = harness.secrets.get_calls;
    const request_count_before = harness.transport.requestCount();
    const expected_errors = [_]h.DriverError{
        error.InvalidConfig,
        error.InvalidConfig,
        error.InvalidConfig,
        error.InvalidConfig,
        error.InvalidConfig,
        error.InvalidConfig,
        error.InvalidConfig,
        error.InvalidConfig,
        error.InvalidConfig,
        error.InvalidConfig,
        error.InvalidConfig,
    };
    for (denied_configs, expected_errors) |config, expected| {
        try std.testing.expectError(expected, Client.open(&harness.context, config));
    }
    try std.testing.expectEqual(secret_calls_before, harness.secrets.get_calls);
    try std.testing.expectEqual(request_count_before, harness.transport.requestCount());

    const missing_secret = h.InstanceConfig{
        .integration_id = "somfy",
        .config_version = 1,
        .external_id = fx.gateway_id,
        .endpoint = fx.gateway_endpoint,
        .port = fx.port,
        .settings = fx.settings_json,
    };
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, missing_secret));

    const wrong_scope = TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json);
    var wrong_scope_config = wrong_scope;
    wrong_scope_config.secret = .{ .scope = "other", .key = setup.credential_key };
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, wrong_scope_config));


    const invalid_token_config = TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json);
    var invalid_token_harness: fx.Harness = .{};
    invalid_token_harness.init(std.testing.allocator);
    defer invalid_token_harness.deinit();
    try invalid_token_harness.secrets.put(setup.secret_scope, setup.credential_key, "short");
    try TestHelper.scriptGateway(&invalid_token_harness);
    try std.testing.expectError(error.Unauthorized, Client.open(&invalid_token_harness.context, invalid_token_config));
}

test "TaHoma distinguishes permission denials from rejected bearer credentials" {
    try checkWriteAuthFailure(null);
    try checkWriteAuthFailure("{\"errorCode\":\"TOKEN_EXPIRED\"}");
}

fn checkWriteAuthFailure(auth_body: ?[]const u8) !void {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var response: h.TransportResponse = undefined;
    try std.testing.expectError(error.Unauthorized, harness.context.transport.send(.{ .key = gateway_request_key }, &response));
    const config = TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json);
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, config));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());
    const token = "other-tahoma-developer-token";
    harness.transport.expected_authorization = "Bearer " ++ token;
    try harness.secrets.put(setup.secret_scope, setup.credential_key, token);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv = inventory.asInventory();
    try client.enumerate(&inv);
    try inventory.commit();
    const cmd = TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 50 }, harness.clock.mono_ms + 5_000);
    try harness.transport.script(commandsRequestKeyBuffer(fx.io_cover_url), 403, "");
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(cmd));
    if (auth_body) |body| {
        try harness.transport.script(commandsRequestKeyBuffer(fx.io_cover_url), 403, body);
    } else {
        try harness.transport.scriptError(commandsRequestKeyBuffer(fx.io_cover_url), error.Unauthorized);
    }
    try std.testing.expectError(error.Unauthorized, client.write(cmd));
    const after_auth = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.write(cmd));
    try std.testing.expectError(error.Unauthorized, client.enumerate(&inv));
    try std.testing.expectEqual(after_auth, harness.transport.requestCount());
    try std.testing.expect(!harness.logger.contains(token));
}

test "authenticated Somfy initialization requires TLS attestation independent of the gateway JSON" {
    const Impostor = struct {
        attested: ?[]const u8,
        bound: bool = false,

        fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const peer = request.tls_peer orelse return error.Unauthorized;
            self.bound = peer.port == fx.port and std.mem.eql(u8, peer.external_id, fx.gateway_id) and
                std.mem.eql(u8, peer.endpoint, fx.endpoint_moved);
            response.* = .{ .status = 200, .body = fx.gateway_info, .verified_peer_id = self.attested };
        }
    };
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    for ([_]?[]const u8{ null, fx.other_gateway_id }) |wrong_peer| {
        var impostor = Impostor{ .attested = wrong_peer };
        harness.context.transport = .{ .ptr = &impostor, .send_fn = Impostor.send };
        try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, TestHelper.baseConfig(fx.endpoint_moved, fx.settings_json)));
        try std.testing.expect(impostor.bound);
    }
}

test "init rejects changed gateway identity, unsupported model and disabled developer mode" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);

    try harness.transport.script(gateway_request_key, 200, fx.gateway_info_other_id);
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json)));

    try harness.transport.script(gateway_request_key, 200, fx.gateway_info_developer_mode_off);
    try std.testing.expectError(error.Unsupported, Client.open(&harness.context, TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json)));

    try harness.transport.script(gateway_request_key, 200, fx.gateway_info_other_model);
    try std.testing.expectError(error.Unsupported, Client.open(&harness.context, TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json)));

    try harness.transport.script(gateway_request_key, 200, fx.gateway_info_malformed);
    try std.testing.expectError(error.InvalidResponse, Client.open(&harness.context, TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json)));

    try harness.transport.script(gateway_request_key, 401, "");
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json)));
    try std.testing.expect(harness.logger.contains("reauthentication required"));

    try harness.transport.script(gateway_request_key, 500, "");
    try std.testing.expectError(error.Offline, Client.open(&harness.context, TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json)));

    try harness.transport.scriptError(gateway_request_key, error.Timeout);
    try std.testing.expectError(error.Timeout, Client.open(&harness.context, TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json)));

    harness.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, Client.open(&harness.context, TestHelper.baseConfig(fx.gateway_endpoint, fx.settings_json)));
}

test "enumerate maps covers, skips non-covers and stages stable IDs" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();

    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();
    const counts = inventory.committedCounts();
    try std.testing.expectEqual(@as(usize, 2), counts.devices);
    try std.testing.expectEqual(@as(usize, 4), counts.capabilities);
    try std.testing.expect(TestHelper.findDevice(&inventory, fx.io_cover_url) != null);
    try std.testing.expect(TestHelper.findDevice(&inventory, fx.rts_cover_url) != null);
    try std.testing.expect(TestHelper.findDevice(&inventory, fx.light_url) == null);
    try std.testing.expectEqual(@as(usize, 2), TestHelper.countCapabilities(&inventory, fx.io_cover_url));
    try std.testing.expectEqual(@as(usize, 2), TestHelper.countCapabilities(&inventory, fx.rts_cover_url));
    try std.testing.expect(TestHelper.hasCapability(&inventory, fx.io_cover_url, "main", .cover_position));
    try std.testing.expect(TestHelper.hasCapability(&inventory, fx.io_cover_url, "main", .cover_action));
    try std.testing.expect(TestHelper.hasCapability(&inventory, fx.rts_cover_url, "main", .cover_position));
    try std.testing.expect(TestHelper.hasCapability(&inventory, fx.rts_cover_url, "main", .cover_action));
    try std.testing.expectEqualStrings("Living room shutter", inventory.committed_devices.items[0].name);
    try std.testing.expect(!client.inventoryDirty());

    // Re-enumeration keeps stable vendor IDs and preserves labels.
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle2 = inventory.asInventory();
    try client.enumerate(&inv_handle2);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 2), inventory.committedCounts().devices);
    try std.testing.expect(TestHelper.findDevice(&inventory, fx.io_cover_url) != null);

    // A second cover added at runtime appears after re-enumeration.
    try harness.transport.script(devices_request_key, 200, fx.devices_with_second_cover);
    inventory.begin();
    var inv_handle3 = inventory.asInventory();
    try client.enumerate(&inv_handle3);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 3), inventory.committedCounts().devices);
    try std.testing.expectEqual(@as(usize, 6), inventory.committedCounts().capabilities);
    try std.testing.expect(TestHelper.findDevice(&inventory, fx.second_io_cover_url) != null);
    try std.testing.expect(client.takeInventoryDirty() == false);

    // Removal keeps existing IDs stable.
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle4 = inventory.asInventory();
    try client.enumerate(&inv_handle4);
    try inventory.commit();
    try std.testing.expect(TestHelper.findDevice(&inventory, fx.second_io_cover_url) == null);

    const malformed = [_][]const u8{
        fx.devices_malformed_not_json,
        fx.devices_malformed_root_object,
        fx.devices_malformed_duplicate,
        fx.devices_malformed_bad_url,
        fx.devices_malformed_state_range,
        fx.devices_malformed_state_type,
        fx.devices_missing_url,
    };
    for (malformed) |body| {
        try harness.transport.script(devices_request_key, 200, body);
        inventory.begin();
        var bad_handle = inventory.asInventory();
        try std.testing.expectError(error.InvalidResponse, client.enumerate(&bad_handle));
        inventory.rollback();
        try std.testing.expectEqual(@as(usize, 2), inventory.committedCounts().devices);
    }
}

test "enumerate preserves committed inventory when staging fails" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var handle = inventory.asInventory();
    try client.enumerate(&handle);
    try inventory.commit();

    inventory.fail_after = 1;
    try harness.transport.script(devices_request_key, 200, fx.devices_with_second_cover);
    inventory.begin();
    var failing_handle = inventory.asInventory();
    try std.testing.expectError(error.Busy, client.enumerate(&failing_handle));
    inventory.rollback();
    inventory.fail_after = null;
    try std.testing.expectEqual(@as(usize, 2), inventory.committedCounts().devices);
    try std.testing.expect(TestHelper.findDevice(&inventory, fx.io_cover_url) != null);
}

test "changed endpoint retains stable device and capability IDs" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);

    var inventory_a = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory_a.deinit();
    {
        var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
        defer client.close();
        try harness.transport.script(devices_request_key, 200, fx.devices_initial);
        inventory_a.begin();
        var handle = inventory_a.asInventory();
        try client.enumerate(&handle);
        try inventory_a.commit();
    }

    var inventory_b = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory_b.deinit();
    {
        var client = try TestHelper.open(&harness, fx.endpoint_moved, fx.settings_json);
        defer client.close();
        try harness.transport.script(devices_request_key, 200, fx.devices_initial);
        inventory_b.begin();
        var handle = inventory_b.asInventory();
        try client.enumerate(&handle);
        try inventory_b.commit();
    }

    try std.testing.expectEqual(inventory_a.committed_devices.items.len, inventory_b.committed_devices.items.len);
    for (inventory_a.committed_devices.items, inventory_b.committed_devices.items) |left, right| {
        try std.testing.expectEqualStrings(left.external_id, right.external_id);
        try std.testing.expectEqualStrings(left.name, right.name);
    }
    try std.testing.expectEqual(inventory_a.committed_caps.items.len, inventory_b.committed_caps.items.len);
    for (inventory_a.committed_caps.items, inventory_b.committed_caps.items) |left, right| {
        try std.testing.expectEqualStrings(left.external_device, right.external_device);
        try std.testing.expectEqualStrings(left.endpoint, right.endpoint);
        try std.testing.expectEqual(left.kind, right.kind);
    }
}

test "refresh emits confirmed positions only for feedback covers" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    var key_buffer: [max_request_key_bytes]u8 = undefined;
    const io_states_key = try statesRequestKey(&key_buffer, fx.io_cover_url);
    try harness.transport.script(io_states_key, 200, fx.states_io_initial);
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    const observation = sink.observations.items[0];
    try std.testing.expectEqualStrings(fx.io_cover_url, observation.external_device);
    try std.testing.expectEqualStrings("main", observation.endpoint);
    try std.testing.expectEqual(h.Kind.cover_position, observation.kind);
    try std.testing.expectEqual(@as(i64, 70), observation.value.integer);
    try std.testing.expectEqual(h.Quality.confirmed, observation.quality);
    try std.testing.expectEqual(harness.clock.utc_ms, observation.observed_utc_ms);
    try std.testing.expect(TestHelper.findObservation(&sink, fx.rts_cover_url, .cover_position) == null);
    try std.testing.expect(!client.needsResync());

    // A later gateway-reported position is confirmed.
    harness.advance(1_000);
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    try harness.transport.script(io_states_key, 200, fx.states_io_updated);
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try std.testing.expectEqual(@as(i64, 20), sink.observations.items[1].value.integer);

    // Target-only states are never a confirmed position.
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    try harness.transport.script(io_states_key, 200, fx.states_io_target_only);
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);

    // Malformed state payloads fail before any new observation is emitted.
    const before_malformed = sink.observations.items.len;
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    try harness.transport.script(io_states_key, 200, fx.states_malformed_not_json);
    try std.testing.expectError(error.InvalidResponse, client.refresh(&sink_handle));
    try std.testing.expectEqual(before_malformed, sink.observations.items.len);

    // A missing device signals inventory change but emits no position.
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    try harness.transport.script(io_states_key, 404, "");
    try client.refresh(&sink_handle);
    try std.testing.expect(client.inventoryDirty());
    _ = client.takeInventoryDirty();
    try std.testing.expectEqual(before_malformed, sink.observations.items.len);
}

test "refresh detects added and removed covers without emitting unknown positions" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    var io_key_buffer: [max_request_key_bytes]u8 = undefined;
    var second_key_buffer: [max_request_key_bytes]u8 = undefined;
    const io_states_key = try statesRequestKey(&io_key_buffer, fx.io_cover_url);
    const second_states_key = try statesRequestKey(&second_key_buffer, fx.second_io_cover_url);

    try harness.transport.script(devices_request_key, 200, fx.devices_with_second_cover);
    try harness.transport.script(io_states_key, 200, fx.states_io_initial);
    try client.refresh(&sink_handle);
    try std.testing.expect(client.inventoryDirty());
    _ = client.takeInventoryDirty();
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try std.testing.expect(TestHelper.findObservation(&sink, fx.second_io_cover_url, .cover_position) == null);

    // After re-enumeration the new cover is observed and confirmed.
    try harness.transport.script(devices_request_key, 200, fx.devices_with_second_cover);
    inventory.begin();
    var inv_handle2 = inventory.asInventory();
    try client.enumerate(&inv_handle2);
    try inventory.commit();
    try harness.transport.script(devices_request_key, 200, fx.devices_with_second_cover);
    try harness.transport.script(io_states_key, 200, fx.states_io_initial);
    try harness.transport.script(second_states_key, 200, fx.states_io_position_25);
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 3), sink.observations.items.len);
    try std.testing.expectEqualStrings(fx.second_io_cover_url, sink.observations.items[2].external_device);
    try std.testing.expectEqual(@as(i64, 25), sink.observations.items[2].value.integer);
}

test "refresh authentication failure is sticky and requests reauthentication" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try harness.transport.script(devices_request_key, 401, "");
    try std.testing.expectError(error.Unauthorized, client.refresh(&sink_handle));
    try std.testing.expect(harness.logger.contains("reauthentication required"));
    try std.testing.expect(!harness.logger.contains(fx.developer_token));

    const count = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.refresh(&sink_handle));
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try std.testing.expectError(error.Unauthorized, client.enumerate(&inv_handle));
    inventory.rollback();
    try std.testing.expectError(error.Unauthorized, client.drainEvents(&sink_handle, 50));
    try std.testing.expectError(error.Unauthorized, client.write(TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 50 }, harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(count, harness.transport.requestCount());
}

test "poll registers listeners, rate limits fetches and emits confirmed feedback events" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    const before = harness.transport.requestCount();
    try client.drainEvents(&sink_handle, 0);
    try std.testing.expectEqual(before, harness.transport.requestCount());

    try harness.transport.script(register_request_key, 200, fx.listener_register);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_state_update_io);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(before + 2, harness.transport.requestCount());
    try std.testing.expectEqualStrings(register_request_key, harness.transport.requests.items[before].key);
    try std.testing.expectEqualStrings(fetch_request_key("listener-1"), harness.transport.requests.items[before + 1].key);
    try std.testing.expect(harness.transport.lastRequest().?.timeout_ms <= 50);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try std.testing.expectEqual(@as(i64, 20), sink.observations.items[0].value.integer);
    try std.testing.expectEqual(h.Quality.confirmed, sink.observations.items[0].quality);
    try std.testing.expect(TestHelper.findObservation(&sink, fx.rts_cover_url, .cover_position) == null);

    // Fetches are rate limited to at most once per second.
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(before + 2, harness.transport.requestCount());
    harness.advance(999);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(before + 2, harness.transport.requestCount());
    harness.advance(1);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_state_update_io);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(before + 3, harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);

    // Permission to send one command is independent of permission to listen.
    const denied = TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 50 }, harness.clock.mono_ms + 5_000);
    try harness.transport.script(commandsRequestKeyBuffer(fx.io_cover_url), 403, "");
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(denied));

    // Listener expiry renews and signals reconciliation.
    harness.advance(default_listener_ttl_ms);
    try harness.transport.script(register_request_key, 200, fx.listener_register);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_state_update_io_second);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(client.needsResync());
    try std.testing.expect(client.inventoryDirty());
    _ = client.takeResync();
    _ = client.takeInventoryDirty();
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try std.testing.expectEqual(@as(i64, 50), sink.observations.items[1].value.integer);
}

test "poll tolerates malformed, duplicate, unknown-device and topology events" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try harness.transport.script(register_request_key, 200, fx.listener_register);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_malformed_not_json);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(harness.logger.contains("malformed Somfy event payload ignored"));
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);

    harness.advance(min_fetch_interval_ms);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_mixed_malformed);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);

    harness.advance(min_fetch_interval_ms);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_duplicate_id_batch);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);

    harness.advance(min_fetch_interval_ms);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_state_update_unknown_device);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(client.inventoryDirty());
    _ = client.takeInventoryDirty();
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);

    harness.advance(min_fetch_interval_ms);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_device_added);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(client.inventoryDirty());
    try std.testing.expect(client.needsResync());
    _ = client.takeInventoryDirty();
    _ = client.takeResync();

    harness.advance(min_fetch_interval_ms);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_state_update_rts);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(TestHelper.findObservation(&sink, fx.rts_cover_url, .cover_position) == null);

    harness.advance(min_fetch_interval_ms);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_device_removed);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(client.inventoryDirty());
}

test "poll renews expired listeners and reconciles after fetch failures" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try harness.transport.script(register_request_key, 200, fx.listener_register);
    try harness.transport.script(fetch_request_key("listener-1"), 200, "");
    try client.drainEvents(&sink_handle, 50);

    // Server-side listener expiry.
    harness.advance(min_fetch_interval_ms);
    try harness.transport.script(fetch_request_key("listener-1"), 404, "");
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(client.needsResync());
    try std.testing.expect(client.inventoryDirty());

    // The next poll registers a replacement listener.
    harness.advance(min_fetch_interval_ms);
    try harness.transport.script(register_request_key, 200, fx.listener_register);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_state_update_io);
    try client.drainEvents(&sink_handle, 50);
    _ = client.takeResync();
    _ = client.takeInventoryDirty();
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);

    // A transport failure is tolerated and reconnecting requests a resync.
    harness.advance(min_fetch_interval_ms);
    try harness.transport.scriptError(fetch_request_key("listener-1"), error.Offline);
    try client.drainEvents(&sink_handle, 50);
    harness.advance(min_fetch_interval_ms);
    try harness.transport.script(fetch_request_key("listener-1"), 200, fx.events_state_update_io_second);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(client.needsResync());
    try std.testing.expect(client.inventoryDirty());
    _ = client.takeResync();
    _ = client.takeInventoryDirty();
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
}

test "poll and refresh cancellation abort before transport I/O" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    var inv_handle = inventory.asInventory();
    const before = harness.transport.requestCount();

    harness.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, client.refresh(&sink_handle));
    try std.testing.expectError(error.Cancelled, client.drainEvents(&sink_handle, 50));
    try std.testing.expectError(error.Cancelled, client.enumerate(&inv_handle));
    try std.testing.expectError(error.Cancelled, client.write(TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 50 }, harness.clock.mono_ms + 5_000)));
    try std.testing.expectEqual(before, harness.transport.requestCount());

    harness.cancellation.reset();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
}

test "execute submits absolute RTS commands without confirmed position" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    const mono = harness.clock.mono_ms;
    var io_command_buffer: [max_request_key_bytes]u8 = undefined;
    var io_state_buffer: [max_request_key_bytes]u8 = undefined;
    const io_commands_key = try commandsRequestKey(&io_command_buffer, fx.io_cover_url);
    const io_states_key = try statesRequestKey(&io_state_buffer, fx.io_cover_url);

    const rts_commands_key = commandsRequestKeyBuffer(fx.rts_cover_url);
    try harness.transport.script(rts_commands_key, 200, fx.command_success);
    const position_cmd = TestHelper.coverCmd(fx.rts_cover_url, .cover_position, .{ .integer = 60 }, mono + 5_000);
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(position_cmd));
    try std.testing.expectEqualStrings(rts_commands_key, harness.transport.lastRequest().?.key);
    try std.testing.expectEqualStrings("{\"actions\":[{\"commands\":[{\"name\":\"setClosure\",\"parameters\":[40]}]}]}", harness.transport.lastRequest().?.body);

    // RTS refresh has no feedback source, so no confirmed RTS position is emitted.
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    try harness.transport.script(io_states_key, 200, fx.states_io_initial);
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 1), sink.observations.items.len);
    try std.testing.expect(TestHelper.findObservation(&sink, fx.rts_cover_url, .cover_position) == null);
    try std.testing.expect(TestHelper.findObservation(&sink, fx.io_cover_url, .cover_position) != null);

    const open_cmd = TestHelper.coverCmd(fx.rts_cover_url, .cover_action, .{ .symbol = "open" }, mono + 5_000);
    try harness.transport.script(rts_commands_key, 200, "");
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(open_cmd));
    try std.testing.expectEqualStrings("{\"actions\":[{\"commands\":[{\"name\":\"open\",\"parameters\":[]}]}]}", harness.transport.lastRequest().?.body);

    const stop_cmd = TestHelper.coverCmd(fx.rts_cover_url, .cover_action, .{ .symbol = "stop" }, mono + 5_000);
    try harness.transport.script(rts_commands_key, 200, fx.command_in_progress);
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(stop_cmd));

    // Feedback devices confirm only through a later gateway observation.
    try harness.transport.script(io_commands_key, 200, fx.command_success);
    const io_cmd = TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 20 }, mono + 5_000);
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(io_cmd));
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    try harness.transport.script(io_states_key, 200, fx.states_io_updated);
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try std.testing.expectEqualStrings(fx.io_cover_url, sink.observations.items[1].external_device);
    try std.testing.expectEqual(@as(i64, 20), sink.observations.items[1].value.integer);
    try std.testing.expectEqual(h.Quality.confirmed, sink.observations.items[1].quality);
}

test "execute denies invalid writes and never reissues uncertain commands" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();
    const mono = harness.clock.mono_ms;
    const io_commands_key = commandsRequestKeyBuffer(fx.io_cover_url);
    const good_cmd = TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 50 }, mono + 5_000);

    try harness.transport.script(io_commands_key, 400, "");
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(good_cmd));
    try harness.transport.script(io_commands_key, 409, "");
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(good_cmd));
    try harness.transport.script(io_commands_key, 200, fx.command_failed);
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(good_cmd));
    try harness.transport.script(io_commands_key, 200, fx.command_error);
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(good_cmd));

    try harness.transport.scriptError(io_commands_key, error.Timeout);
    const before_timeout = harness.transport.requestCount();
    try std.testing.expectEqual(h.Delivery.uncertain, try client.write(good_cmd));
    try std.testing.expectEqual(before_timeout + 1, harness.transport.requestCount());
    try harness.transport.scriptError(io_commands_key, error.Offline);
    try std.testing.expectEqual(h.Delivery.uncertain, try client.write(good_cmd));
    try harness.transport.script(io_commands_key, 500, "");
    try std.testing.expectEqual(h.Delivery.uncertain, try client.write(good_cmd));
    try harness.transport.script(io_commands_key, 408, "");
    try std.testing.expectEqual(h.Delivery.uncertain, try client.write(good_cmd));

    // Validation errors stop before transport I/O.
    const before_validation = harness.transport.requestCount();
    try std.testing.expectError(error.Unsupported, client.write(TestHelper.coverCmd(fx.io_cover_url, .power, .{ .boolean = true }, mono + 5_000)));
    try std.testing.expectError(error.Unsupported, client.write(TestHelper.coverCmd("other-device", .cover_position, .{ .integer = 50 }, mono + 5_000)));
    try std.testing.expectError(error.Unsupported, client.write(TestHelper.coverCmd(fx.light_url, .cover_position, .{ .integer = 50 }, mono + 5_000)));
    var wrong_endpoint = good_cmd;
    wrong_endpoint.key.endpoint = "other";
    try std.testing.expectError(error.Unsupported, client.write(wrong_endpoint));
    try std.testing.expectError(error.InvalidConfig, client.write(TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 101 }, mono + 5_000)));
    try std.testing.expectError(error.InvalidConfig, client.write(TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .boolean = true }, mono + 5_000)));
    try std.testing.expectError(error.InvalidConfig, client.write(TestHelper.coverCmd(fx.io_cover_url, .cover_action, .{ .symbol = "sideways" }, mono + 5_000)));
    try std.testing.expectError(error.Timeout, client.write(TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 50 }, mono)));
    try std.testing.expectError(error.Timeout, client.write(TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 50 }, mono - 1)));
    try std.testing.expectEqual(before_validation, harness.transport.requestCount());

    try harness.transport.script(io_commands_key, 200, "");
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 50 }, mono + 123)));
    try std.testing.expectEqual(@as(u32, 123), harness.transport.lastRequest().?.timeout_ms);
    try harness.transport.script(io_commands_key, 200, "");
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(good_cmd));
    try std.testing.expectEqual(@as(u32, 3_000), harness.transport.lastRequest().?.timeout_ms);

    try harness.transport.script(io_commands_key, 401, "");
    try std.testing.expectError(error.Unauthorized, client.write(good_cmd));
    try std.testing.expect(harness.logger.contains("reauthentication required"));
    const after_auth = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.write(good_cmd));
    try std.testing.expectEqual(after_auth, harness.transport.requestCount());
}

test "deinit unregisters listeners exactly once and repeated lifecycle is safe" {
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);

    var client = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(devices_request_key, 200, fx.devices_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();
    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try harness.transport.script(register_request_key, 200, fx.listener_register);
    try harness.transport.script(fetch_request_key("listener-1"), 204, "");
    try client.drainEvents(&sink_handle, 50);

    const before_close = harness.transport.requestCount();
    client.close();
    client.close();
    try std.testing.expectEqual(before_close + 1, harness.transport.requestCount());
    try std.testing.expectEqualStrings("POST /api/events/listener-1/unregister", harness.transport.lastRequest().?.key);
    try std.testing.expectError(error.Cancelled, client.refresh(&sink_handle));
    try std.testing.expectError(error.Cancelled, client.drainEvents(&sink_handle, 50));
    try std.testing.expectError(error.Cancelled, client.enumerate(&inv_handle));
    try std.testing.expectError(error.Cancelled, client.write(TestHelper.coverCmd(fx.io_cover_url, .cover_position, .{ .integer = 50 }, harness.clock.mono_ms + 5_000)));

    var no_listener = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    const before_no_listener = harness.transport.requestCount();
    no_listener.close();
    no_listener.close();
    try std.testing.expectEqual(before_no_listener, harness.transport.requestCount());

    var auth_failed = try TestHelper.open(&harness, fx.gateway_endpoint, fx.settings_json);
    try harness.transport.script(devices_request_key, 401, "");
    var failed_sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer failed_sink.deinit();
    var failed_handle = failed_sink.asSink();
    try std.testing.expectError(error.Unauthorized, auth_failed.refresh(&failed_handle));
    const after_auth = harness.transport.requestCount();
    auth_failed.close();
    auth_failed.close();
    try std.testing.expectEqual(after_auth, harness.transport.requestCount());
}

var test_key_buffer: [max_request_key_bytes]u8 = undefined;

fn fetch_request_key(listener_id: []const u8) []const u8 {
    return fetchRequestKey(&test_key_buffer, listener_id) catch @panic("fixture listener key");
}

fn commandsRequestKeyBuffer(device_url: []const u8) []const u8 {
    return commandsRequestKey(&test_key_buffer, device_url) catch @panic("fixture device key");
}
