const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const setup = @import("setup.zig");

pub const get_resources_key = "GET /clip/v2/resource";
pub const stream_key = "GET /eventstream/clip/v2";
pub const default_lan_timeout_ms: u32 = 3_000;
pub const default_drain_ms: u32 = 50;
pub const max_known_resources: usize = 1024;
pub const max_seen_events: usize = 64;

const put_path_prefix = "PUT /clip/v2/resource/light/";

pub const KnownResource = struct {
    id: []u8,
    kind: codec.ResourceKind,
    device_id: []u8,
    supported: codec.Supported,
    in_inventory: bool = false,
    last_button_marker: ?u64 = null,
};

const ResolvedResource = struct {
    id: []const u8,
    kind: codec.ResourceKind,
    device_id: []const u8,
    device_name: []const u8,
    supported: codec.Supported,
    state: codec.StateValues,
};

const ResolvedList = struct {
    items: []ResolvedResource,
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

pub const Client = struct {
    allocator: std.mem.Allocator,
    transport: h.Transport.Authenticated,
    clock: *const h.Clock,
    cancellation: *h.Cancellation,
    logger: h.Logger,
    bridge_id: []u8,
    endpoint: []u8,
    port: u16 = 443,
    known: std.ArrayList(KnownResource) = .empty,
    inventory_dirty: bool = false,
    resync_required: bool = false,
    auth_failed: bool = false,
    closed: bool = false,
    stream_connected: bool = false,
    ever_connected: bool = false,
    stream_failures: u32 = 0,
    stream_buffer: std.ArrayList(u8) = .empty,
    seen_frames: SeenRing = .{},
    seen_events: SeenRing = .{},
    emitted_buttons: u64 = 0,
    last_stream_id_prefix: u64 = 0,
    last_stream_id_sequence: u64 = 0,
    has_stream_id: bool = false,

    pub fn open(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Client {
        try ctx.checkCancelled();
        if (!std.mem.eql(u8, config.integration_id, setup.integration_id)) return error.InvalidConfig;
        if (config.config_version != 1) return error.InvalidConfig;
        if (config.external_id.len == 0 or config.external_id.len != 16 or !codec.isHex16(config.external_id)) {
            return error.InvalidConfig;
        }
        if (config.endpoint.len == 0 or !codec.validEndpoint(config.endpoint)) return error.InvalidConfig;
        if (!codec.portAllowed(config.port)) return error.InvalidConfig;
        if (config.settings.len == 0) return error.InvalidConfig;

        var settings_arena = std.heap.ArenaAllocator.init(ctx.allocator);
        defer settings_arena.deinit();
        const settings_bridge_id = parseSettingsBridgeId(settings_arena.allocator(), config.settings) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        } orelse return error.InvalidConfig;
        if (!codec.isHex16(settings_bridge_id)) return error.InvalidConfig;
        if (!std.ascii.eqlIgnoreCase(settings_bridge_id, config.external_id)) return error.InvalidConfig;

        // TLS identity policy: the candidate TXT bridge ID must match the
        // persisted instance identity before any credential is read. The host
        // transport must bind TLS verification to this identity on port 443.
        const secret_ref = config.secret orelse return error.InvalidConfig;
        if (!std.mem.eql(u8, secret_ref.scope, setup.secret_scope) or secret_ref.key.len == 0) {
            return error.Unauthorized;
        }
        const credential = try ctx.secret(secret_ref);
        if (!setup.validCredential(credential)) return error.Unauthorized;
        try ctx.checkCancelled();

        const bridge_id = codec.canonicalBridgeId(ctx.allocator, config.external_id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidConfig => return error.InvalidConfig,
        };
        errdefer ctx.allocator.free(bridge_id);
        const endpoint = ctx.allocator.dupe(u8, config.endpoint) catch return error.OutOfMemory;
        errdefer ctx.allocator.free(endpoint);

        return .{
            .allocator = ctx.allocator,
            .transport = .{
                .base = ctx.transport,
                .name = "hue-application-key",
                .value = try ctx.allocator.dupe(u8, credential),
                .tls_peer = .{ .endpoint = endpoint, .port = config.port orelse 443, .external_id = bridge_id },
            },
            .clock = ctx.clock,
            .cancellation = ctx.cancellation,
            .logger = ctx.logger,
            .bridge_id = bridge_id,
            .endpoint = endpoint,
            .port = config.port orelse 443,
        };
    }

    fn parseSettingsBridgeId(arena: std.mem.Allocator, settings: []const u8) (h.DriverError!?[]const u8) {
        const trimmed = std.mem.trim(u8, settings, " \t\r\n");
        if (trimmed.len == 0) return null;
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
            if (object.get("bridgeid")) |bridge_value| {
                return switch (bridge_value) {
                    .string => |id| id,
                    else => return error.InvalidConfig,
                };
            }
            if (object.get("bridge_id")) |bridge_value| {
                return switch (bridge_value) {
                    .string => |id| id,
                    else => return error.InvalidConfig,
                };
            }
            if (object.get("txt")) |txt_value| {
                switch (txt_value) {
                    .string => |text| {
                        if (codec.isHex16(std.mem.trim(u8, text, " \t\r\n"))) return std.mem.trim(u8, text, " \t\r\n");
                        return codec.extractBridgeId(text) orelse return error.InvalidConfig;
                    },
                    else => return error.InvalidConfig,
                }
            }
            if (object.get("attributes")) |attributes_value| {
                switch (attributes_value) {
                    .string => |text| {
                        if (codec.isHex16(std.mem.trim(u8, text, " \t\r\n"))) return std.mem.trim(u8, text, " \t\r\n");
                        return codec.extractBridgeId(text) orelse return error.InvalidConfig;
                    },
                    .object => |inner| {
                        if (inner.get("bridgeid")) |bridge_value| {
                            return switch (bridge_value) {
                                .string => |id| id,
                                else => return error.InvalidConfig,
                            };
                        }
                        return error.InvalidConfig;
                    },
                    else => return error.InvalidConfig,
                }
            }
            // Fall back to scanning the JSON text for a key/value pair.
            return codec.extractBridgeId(trimmed) orelse return error.InvalidConfig;
        }
        if (trimmed[0] == '"') {
            const value = std.json.parseFromSliceLeaky(std.json.Value, arena, trimmed, .{
                .duplicate_field_behavior = .@"error",
                .max_value_len = 8 * 1024,
            }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
            return switch (value) {
                .string => |text| codec.extractBridgeId(text) orelse return error.InvalidConfig,
                else => return error.InvalidConfig,
            };
        }
        if (codec.isHex16(trimmed)) return trimmed;
        return codec.extractBridgeId(trimmed) orelse return error.InvalidConfig;
    }

    pub fn close(self: *Client) void {
        if (self.closed) return;
        self.closed = true;
        self.transport.deinit(self.allocator);
        self.freeKnown(&self.known);
        self.known = .empty;
        self.stream_buffer.deinit(self.allocator);
        self.stream_buffer = .empty;
        self.allocator.free(self.bridge_id);
        self.bridge_id = &.{};
        self.allocator.free(self.endpoint);
        self.endpoint = &.{};
    }

    fn freeKnown(self: *Client, list: *std.ArrayList(KnownResource)) void {
        for (list.items) |resource| {
            self.allocator.free(resource.id);
            self.allocator.free(resource.device_id);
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
            self.logger.warn("Hue bridge authentication failed; local reauthentication required", .{});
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

    fn sendRead(self: *Client, timeout_ms: u32, response: *h.TransportResponse) h.DriverError!void {
        const request = h.TransportRequest{ .key = get_resources_key, .body = &.{}, .timeout_ms = timeout_ms };
        self.transport.send(request, response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
        try self.mapReadStatus(response.status);
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;
    }

    fn findKnown(self: *Client, id: []const u8) ?*KnownResource {
        for (self.known.items) |*resource| {
            if (std.mem.eql(u8, resource.id, id)) return resource;
        }
        return null;
    }

    fn findDevice(parsed: codec.ParsedResources, id: []const u8) ?codec.ParsedDevice {
        for (parsed.devices) |device| {
            if (std.mem.eql(u8, device.id, id)) return device;
        }
        return null;
    }

    fn deviceForService(parsed: codec.ParsedResources, service: codec.ParsedService) ?[]const u8 {
        if (service.owner_id) |owner| return owner;
        for (parsed.devices) |device| {
            for (device.service_ids) |service_id| {
                if (std.mem.eql(u8, service_id, service.id)) return device.id;
            }
        }
        return service.id;
    }

    fn resolveResources(self: *Client, arena: std.mem.Allocator, parsed: codec.ParsedResources) (h.DriverError!ResolvedList) {
        _ = self;
        if (parsed.services.len > max_known_resources) return error.InvalidResponse;
        const resolved = try arena.alloc(ResolvedResource, parsed.services.len);
        for (parsed.services, 0..) |service, index| {
            const device_id = deviceForService(parsed, service) orelse return error.InvalidResponse;
            if (!codec.validResourceId(device_id)) return error.InvalidResponse;
            var device_name: []const u8 = "";
            if (findDevice(parsed, device_id)) |device| {
                device_name = device.name;
            }
            if (device_name.len == 0) device_name = service.name;
            if (device_name.len == 0) return error.InvalidResponse;
            resolved[index] = .{
                .id = service.id,
                .kind = service.kind,
                .device_id = device_id,
                .device_name = device_name,
                .supported = service.supported,
                .state = service.state,
            };
        }
        return .{ .items = resolved };
    }

    fn readResolved(self: *Client, arena: std.mem.Allocator) h.DriverError!ResolvedList {
        var response: h.TransportResponse = undefined;
        try self.sendRead(default_lan_timeout_ms, &response);
        const parsed = codec.parseResources(arena, response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
        return try self.resolveResources(arena, parsed);
    }

    fn permissionForKind(kind: codec.ResourceKind, h_kind: h.Kind) bool {
        return switch (kind) {
            .light => switch (h_kind) {
                .power, .brightness, .color_temperature, .rgb => true,
                else => false,
            },
            .motion => h_kind == .motion,
            .light_level => h_kind == .illuminance,
            .temperature => h_kind == .temperature,
            .device_power => h_kind == .battery,
            .button => h_kind == .button,
        };
    }

    fn supportedFor(kind: codec.ResourceKind, supported: codec.Supported, h_kind: h.Kind) bool {
        if (!permissionForKind(kind, h_kind)) return false;
        return switch (h_kind) {
            .power => supported.power,
            .brightness => supported.brightness,
            .color_temperature => supported.color_temperature,
            .rgb => supported.rgb,
            .motion => supported.motion,
            .illuminance => supported.illuminance,
            .temperature => supported.temperature,
            .battery => supported.battery,
            .button => supported.button,
            else => false,
        };
    }

    fn emitCapabilities(kind: codec.ResourceKind, resource_id: []const u8, device_id: []const u8, supported: codec.Supported, inventory: *h.Inventory) h.DriverError!void {
        switch (kind) {
            .light => {
                if (supported.power) try inventory.capability(.{ .external_device = device_id, .endpoint = resource_id, .kind = .power }, h.descriptor(.power));
                if (supported.brightness) try inventory.capability(.{ .external_device = device_id, .endpoint = resource_id, .kind = .brightness }, h.descriptor(.brightness));
                if (supported.color_temperature) try inventory.capability(.{ .external_device = device_id, .endpoint = resource_id, .kind = .color_temperature }, h.descriptor(.color_temperature));
                if (supported.rgb) try inventory.capability(.{ .external_device = device_id, .endpoint = resource_id, .kind = .rgb }, h.descriptor(.rgb));
            },
            .motion => if (supported.motion) try inventory.capability(.{ .external_device = device_id, .endpoint = resource_id, .kind = .motion }, h.descriptor(.motion)),
            .light_level => if (supported.illuminance) try inventory.capability(.{ .external_device = device_id, .endpoint = resource_id, .kind = .illuminance }, h.descriptor(.illuminance)),
            .temperature => if (supported.temperature) try inventory.capability(.{ .external_device = device_id, .endpoint = resource_id, .kind = .temperature }, h.descriptor(.temperature)),
            .device_power => if (supported.battery) try inventory.capability(.{ .external_device = device_id, .endpoint = resource_id, .kind = .battery }, h.descriptor(.battery)),
            .button => if (supported.button) try inventory.capability(.{ .external_device = device_id, .endpoint = resource_id, .kind = .button }, h.descriptor(.button)),
        }
    }

    fn hasAnySupported(supported: codec.Supported) bool {
        return supported.power or supported.brightness or supported.color_temperature or supported.rgb or
            supported.motion or supported.illuminance or supported.temperature or supported.battery or supported.button;
    }

    pub fn enumerate(self: *Client, inventory: *h.Inventory) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const resolved = try self.readResolved(arena);

        // Group supported services by physical device while preserving first
        // appearance order. Each device is staged before its capabilities.
        const Group = struct {
            device_id: []const u8,
            device_name: []const u8,
            service_indices: std.ArrayList(usize),
        };
        var groups: std.ArrayList(Group) = .empty;
        defer {
            for (groups.items) |*group| group.service_indices.deinit(arena);
            groups.deinit(arena);
        }
        for (resolved.items, 0..) |resource, index| {
            if (!hasAnySupported(resource.supported)) continue;
            var found: ?*Group = null;
            for (groups.items) |*group| {
                if (std.mem.eql(u8, group.device_id, resource.device_id)) {
                    found = group;
                    break;
                }
            }
            if (found) |group| {
                try group.service_indices.append(arena, index);
            } else {
                var service_indices: std.ArrayList(usize) = .empty;
                try service_indices.append(arena, index);
                try groups.append(arena, .{
                    .device_id = resource.device_id,
                    .device_name = resource.device_name,
                    .service_indices = service_indices,
                });
            }
        }

        for (groups.items) |group| {
            try self.cancellation.check();
            try inventory.device(group.device_id, group.device_name);
            for (group.service_indices.items) |index| {
                const resource = resolved.items[index];
                try emitCapabilities(resource.kind, resource.id, resource.device_id, resource.supported, inventory);
            }
        }

        try self.replaceKnownFromResolved(resolved.items, true);
        self.inventory_dirty = false;
    }

    fn replaceKnownFromResolved(self: *Client, resolved: []const ResolvedResource, from_enumerate: bool) h.DriverError!void {
        var next: std.ArrayList(KnownResource) = .empty;
        errdefer self.freeKnown(&next);
        try next.ensureTotalCapacity(self.allocator, resolved.len);
        for (resolved) |resource| {
            const id_copy = try self.allocator.dupe(u8, resource.id);
            errdefer self.allocator.free(id_copy);
            const device_copy = try self.allocator.dupe(u8, resource.device_id);
            errdefer self.allocator.free(device_copy);
            var in_inventory = from_enumerate;
            var marker: ?u64 = null;
            for (self.known.items) |old| {
                if (std.mem.eql(u8, old.id, resource.id) and old.kind == resource.kind and std.mem.eql(u8, old.device_id, resource.device_id)) {
                    marker = old.last_button_marker;
                    if (!from_enumerate) in_inventory = old.in_inventory;
                    break;
                }
            }
            try next.append(self.allocator, .{
                .id = id_copy,
                .kind = resource.kind,
                .device_id = device_copy,
                .supported = resource.supported,
                .in_inventory = in_inventory,
                .last_button_marker = marker,
            });
        }
        self.freeKnown(&self.known);
        self.known = next;
    }

    fn topologyDiffers(a: []const KnownResource, b: []const KnownResource) bool {
        if (a.len != b.len) return true;
        for (a, b) |left, right| {
            if (!std.mem.eql(u8, left.id, right.id)) return true;
            if (left.kind != right.kind) return true;
            if (!std.mem.eql(u8, left.device_id, right.device_id)) return true;
            if (!codec.Supported.eql(left.supported, right.supported)) return true;
        }
        return false;
    }

    fn emitObservations(self: *Client, resource_id: []const u8, device_id: []const u8, state: codec.StateValues, out: *h.Sink) h.DriverError!void {
        const observed_utc_ms = self.clock.utc_ms;
        if (state.power) |value| try out.observe(.{ .external_device = device_id, .endpoint = resource_id, .kind = .power }, .{ .boolean = value }, .confirmed, observed_utc_ms);
        if (state.brightness) |value| try out.observe(.{ .external_device = device_id, .endpoint = resource_id, .kind = .brightness }, .{ .integer = value }, .confirmed, observed_utc_ms);
        if (state.color_temperature) |value| try out.observe(.{ .external_device = device_id, .endpoint = resource_id, .kind = .color_temperature }, .{ .integer = value }, .confirmed, observed_utc_ms);
        if (state.rgb) |value| try out.observe(.{ .external_device = device_id, .endpoint = resource_id, .kind = .rgb }, .{ .rgb = value }, .confirmed, observed_utc_ms);
        if (state.motion) |value| try out.observe(.{ .external_device = device_id, .endpoint = resource_id, .kind = .motion }, .{ .boolean = value }, .confirmed, observed_utc_ms);
        if (state.illuminance) |value| try out.observe(.{ .external_device = device_id, .endpoint = resource_id, .kind = .illuminance }, .{ .integer = value }, .confirmed, observed_utc_ms);
        if (state.temperature) |value| try out.observe(.{ .external_device = device_id, .endpoint = resource_id, .kind = .temperature }, .{ .integer = value }, .confirmed, observed_utc_ms);
        if (state.battery) |value| try out.observe(.{ .external_device = device_id, .endpoint = resource_id, .kind = .battery }, .{ .integer = value }, .confirmed, observed_utc_ms);
    }

    pub fn refresh(self: *Client, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const resolved = try self.readResolved(arena);

        for (resolved.items) |resource| {
            try self.cancellation.check();
            try self.emitObservations(resource.id, resource.device_id, resource.state, out);
        }

        var next: std.ArrayList(KnownResource) = .empty;
        errdefer self.freeKnown(&next);
        try next.ensureTotalCapacity(self.allocator, resolved.items.len);
        for (resolved.items) |resource| {
            const id_copy = try self.allocator.dupe(u8, resource.id);
            errdefer self.allocator.free(id_copy);
            const device_copy = try self.allocator.dupe(u8, resource.device_id);
            errdefer self.allocator.free(device_copy);
            var in_inventory = false;
            var marker: ?u64 = null;
            for (self.known.items) |old| {
                if (std.mem.eql(u8, old.id, resource.id) and old.kind == resource.kind and std.mem.eql(u8, old.device_id, resource.device_id)) {
                    in_inventory = old.in_inventory;
                    marker = old.last_button_marker;
                    break;
                }
            }
            try next.append(self.allocator, .{
                .id = id_copy,
                .kind = resource.kind,
                .device_id = device_copy,
                .supported = resource.supported,
                .in_inventory = in_inventory,
                .last_button_marker = marker,
            });
        }
        if (topologyDiffers(self.known.items, next.items)) self.inventory_dirty = true;
        self.freeKnown(&self.known);
        self.known = next;
        self.resync_required = false;
    }

    fn hashTagged(seed: u64, prefix: u8, bytes: []const u8) u64 {
        var hasher = std.hash.Wyhash.init(seed);
        hasher.update(&[_]u8{prefix});
        hasher.update(bytes);
        return hasher.final();
    }

    fn markStreamConnected(self: *Client) void {
        if (!self.stream_connected) {
            if (self.ever_connected) {
                self.resync_required = true;
                self.inventory_dirty = true;
                self.logger.warn("Hue event stream reconnected; resync required", .{});
            }
            self.stream_connected = true;
            self.ever_connected = true;
            self.stream_failures = 0;
        }
    }

    fn dropStream(self: *Client) void {
        if (self.stream_connected) {
            self.logger.warn("Hue event stream disconnected; reconnecting", .{});
        }
        self.stream_connected = false;
        self.stream_failures +|= 1;
        self.stream_buffer.clearRetainingCapacity();
        self.has_stream_id = false;
    }

    fn parseStreamId(id: []const u8) ?struct { prefix: u64, sequence: u64 } {
        const colon = std.mem.findScalar(u8, id, ':') orelse return null;
        const prefix = std.fmt.parseInt(u64, id[0..colon], 10) catch return null;
        const sequence = std.fmt.parseInt(u64, id[colon + 1 ..], 10) catch return null;
        return .{ .prefix = prefix, .sequence = sequence };
    }

    fn noteStreamId(self: *Client, id: []const u8) void {
        const parsed = parseStreamId(id) orelse return;
        if (self.has_stream_id and parsed.prefix == self.last_stream_id_prefix and parsed.sequence > self.last_stream_id_sequence + 1) {
            self.resync_required = true;
            self.inventory_dirty = true;
            self.logger.warn("Hue event stream gap detected; resync required", .{});
        }
        self.has_stream_id = true;
        self.last_stream_id_prefix = parsed.prefix;
        self.last_stream_id_sequence = parsed.sequence;
    }

    fn emitButtonEvent(self: *Client, resource: *KnownResource, report: codec.ButtonReport, out: *h.Sink) h.DriverError!void {
        if (report.updated.len != 0) {
            const marker = blk: {
                var hasher = std.hash.Wyhash.init(0xfeed);
                hasher.update(report.event);
                hasher.update(&[_]u8{0});
                hasher.update(report.updated);
                break :blk hasher.final();
            };
            if (resource.last_button_marker) |old| {
                if (old == marker) return;
            }
            resource.last_button_marker = marker;
        }
        self.emitted_buttons +%= 1;
        var id_buffer: [256]u8 = undefined;
        const vendor_id = if (report.updated.len != 0)
            std.fmt.bufPrint(&id_buffer, "{s}:{s}:{s}:{d}", .{ resource.id, report.updated, report.event, self.emitted_buttons }) catch return error.InvalidResponse
        else
            std.fmt.bufPrint(&id_buffer, "{s}:{s}:{d}", .{ resource.id, report.event, self.emitted_buttons }) catch return error.InvalidResponse;
        try out.event(.{
            .external_device = resource.device_id,
            .endpoint = resource.id,
            .kind = .button,
        }, .{ .trigger = {} }, vendor_id);
    }

    fn processSseBlock(self: *Client, arena: std.mem.Allocator, block: []const u8, out: *h.Sink) h.DriverError!void {
        const event = (codec.parseSseBlock(arena, block) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => {
                self.logger.warn("malformed Hue event frame ignored", .{});
                return;
            },
        }) orelse return;

        const frame_hash = hashTagged(0x1, 'f', event.data);
        if (self.seen_frames.contains(frame_hash)) {
            self.logger.logf(.debug, "duplicate Hue event frame ignored", .{});
            return;
        }
        self.seen_frames.add(frame_hash);

        const sse_id_is_sequence = event.id.len != 0 and parseStreamId(event.id) != null;
        if (sse_id_is_sequence) self.noteStreamId(event.id);

        const envelopes = codec.parseEventFrame(arena, event.data) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => {
                self.logger.warn("malformed Hue event payload ignored", .{});
                return;
            },
        };

        for (envelopes) |envelope| {
            if (envelope.id.len != 0) {
                const env_hash = hashTagged(0x2, 'e', envelope.id);
                if (self.seen_events.contains(env_hash)) continue;
                self.seen_events.add(env_hash);
            }
            if (!sse_id_is_sequence and envelope.id.len != 0) self.noteStreamId(envelope.id);

            switch (envelope.kind) {
                .add => {
                    self.inventory_dirty = true;
                },
                .delete => {
                    // Removal is only staged after re-enumeration; mark dirty
                    // so the host refreshes the authoritative topology.
                    self.inventory_dirty = true;
                },
                .update => {
                    for (envelope.resources) |resource| {
                        try self.cancellation.check();
                        const known = self.findKnown(resource.id) orelse {
                            self.inventory_dirty = true;
                            continue;
                        };
                        if (known.kind != resource.kind or !known.in_inventory) {
                            self.inventory_dirty = true;
                            continue;
                        }
                        try self.emitObservations(known.id, known.device_id, resource.state, out);
                        if (resource.state.button) |report| {
                            try self.emitButtonEvent(known, report, out);
                        }
                    }
                },
            }
        }
    }

    pub fn drainEvents(self: *Client, out: *h.Sink, budget_ms: u32) h.DriverError!void {
        if (self.closed) return error.Cancelled;
        try self.cancellation.check();
        if (self.auth_failed) return error.Unauthorized;
        if (budget_ms == 0) return;
        const timeout_ms: u32 = @min(budget_ms, default_drain_ms);

        var response: h.TransportResponse = undefined;
        self.transport.send(.{ .key = stream_key, .body = &.{}, .timeout_ms = timeout_ms }, &response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            error.Timeout => return,
            else => {
                self.dropStream();
                return;
            },
        };

        if (response.status == 204) {
            self.markStreamConnected();
            return;
        }
        if (response.status == 401 or response.status == 403) return self.failAuth();
        if (response.status < 200 or response.status >= 300) {
            self.dropStream();
            return;
        }
        self.markStreamConnected();
        if (response.body.len == 0) return;
        if (self.stream_buffer.items.len + response.body.len > codec.max_frame_bytes) {
            self.stream_buffer.clearRetainingCapacity();
            self.stream_connected = false;
            self.resync_required = true;
            self.inventory_dirty = true;
            self.logger.warn("Hue event stream buffer limit exceeded; resync required", .{});
            return;
        }
        try self.stream_buffer.appendSlice(self.allocator, response.body);

        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var consumed: usize = 0;
        while (consumed < self.stream_buffer.items.len) {
            const block = codec.nextSseBlock(self.stream_buffer.items[consumed..]) orelse break;
            const next_consumed = consumed + block.consumed;
            if (block.block.len != 0) {
                try self.processSseBlock(arena, block.block, out);
            }
            consumed = next_consumed;
        }
        if (consumed > 0) {
            const remaining = self.stream_buffer.items.len - consumed;
            std.mem.copyForwards(u8, self.stream_buffer.items[0..remaining], self.stream_buffer.items[consumed..]);
            self.stream_buffer.shrinkRetainingCapacity(remaining);
        }
    }

    pub fn write(self: *Client, cmd: h.Write) h.DriverError!h.Delivery {
        try self.precheck();
        const kind = switch (cmd.key.kind) {
            .power, .brightness, .color_temperature, .rgb => cmd.key.kind,
            else => return error.Unsupported,
        };

        const known = self.findKnown(cmd.key.endpoint) orelse return error.Unsupported;
        if (known.kind != .light) return error.Unsupported;
        if (!std.mem.eql(u8, known.device_id, cmd.key.external_device)) return error.Unsupported;
        if (!supportedFor(known.kind, known.supported, kind)) return error.Unsupported;
        if (!known.in_inventory) return error.Unsupported;

        const remaining_ms = self.clock.remainingMs(cmd.deadline_mono_ms);
        if (remaining_ms == 0) return error.Timeout;
        h.validateValue(kind, cmd.value) catch return error.InvalidConfig;

        var body_buffer: [160]u8 = undefined;
        const body = codec.encodeLightWrite(&body_buffer, kind, cmd.value) catch |err| switch (err) {
            error.InvalidConfig => return error.InvalidConfig,
            error.Unsupported => return error.Unsupported,
        };

        var key_buffer: [256]u8 = undefined;
        if (put_path_prefix.len + known.id.len > key_buffer.len) return error.InvalidConfig;
        const request_key = std.fmt.bufPrint(&key_buffer, "{s}{s}", .{ put_path_prefix, known.id }) catch return error.InvalidConfig;
        const timeout_ms: u32 = @min(remaining_ms, default_lan_timeout_ms);

        var response: h.TransportResponse = undefined;
        self.transport.send(.{ .key = request_key, .body = body, .timeout_ms = timeout_ms }, &response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            error.Timeout, error.Transport, error.Offline, error.Busy, error.InvalidResponse, error.Unsupported, error.InvalidConfig => return .uncertain,
        };

        if (response.status >= 200 and response.status < 300) {
            var arena_state = std.heap.ArenaAllocator.init(self.allocator);
            defer arena_state.deinit();
            if (!codec.writeAccepted(response.body, arena_state.allocator())) return .rejected;
            return .submitted;
        }
        if (response.status == 401) return self.failAuth();
        // A 403 can deny just this resource. Only explicit bridge authentication
        // errors invalidate the key for all other resources and the event stream.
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

const TestHelper = struct {
    const fx = @import("fixtures.zig");

    fn baseConfig(endpoint: []const u8, settings: []const u8) h.InstanceConfig {
        return .{
            .integration_id = "hue",
            .config_version = 1,
            .external_id = fx.primary_bridge_id,
            .endpoint = endpoint,
            .port = 443,
            .secret = .{ .scope = setup.secret_scope, .key = setup.credential_key },
            .settings = settings,
        };
    }

    fn putSecret(harness: *fx.Harness) !void {
        try harness.secrets.put(setup.secret_scope, setup.credential_key, "fixture-application-key");
    }

    fn open(harness: *fx.Harness, endpoint: []const u8, settings: []const u8) !Client {
        return Client.open(&harness.context, baseConfig(endpoint, settings));
    }

    fn lightCmd(device: []const u8, endpoint: []const u8, kind: h.Kind, value: h.Value, deadline_mono_ms: u64) h.Write {
        return .{
            .command_id = std.mem.zeroes([16]u8),
            .key = .{ .external_device = device, .endpoint = endpoint, .kind = kind },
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
                capability.kind == kind)
            {
                return true;
            }
        }
        return false;
    }
};

test "init verifies bridge identity, endpoint policy and scoped credential" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();

    // Configuration validation happens before any secret read.
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, .{
        .integration_id = "sample",
        .external_id = fx.primary_bridge_id,
        .endpoint = "192.0.2.10",
        .secret = .{ .scope = "hue", .key = "clip_v2" },
        .settings = fx.discovery_txt,
    }));
    var config = TestHelper.baseConfig("192.0.2.10", fx.discovery_txt);
    config.config_version = 2;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));

    config = TestHelper.baseConfig("192.0.2.10", fx.discovery_txt);
    config.external_id = "not-a-bridge-id";
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));

    config = TestHelper.baseConfig("127.0.0.1", fx.discovery_txt);
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));

    config = TestHelper.baseConfig("192.0.2.10", fx.discovery_txt);
    config.port = 8443;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));

    config = TestHelper.baseConfig("192.0.2.10", "");
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));

    config = TestHelper.baseConfig("192.0.2.10", fx.discovery_txt_missing_id);
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));

    // A changed bridge identity at a replacement host is rejected before the
    // existing credential is touched.
    config = TestHelper.baseConfig("192.0.2.11", fx.discovery_txt_other_bridge);
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));

    config = TestHelper.baseConfig("192.0.2.10", "{\"bridgeid\":\"001788fffe123456\",\"tls\":false}");
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));

    // Missing or mis-scoped credential references fail closed without I/O.
    config = TestHelper.baseConfig("192.0.2.10", fx.discovery_txt);
    config.secret = null;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, config));

    config = TestHelper.baseConfig("192.0.2.10", fx.discovery_txt);
    config.secret = .{ .scope = "sample", .key = "clip_v2" };
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, config));

    config = TestHelper.baseConfig("192.0.2.10", fx.discovery_txt);
    config.secret = .{ .scope = "hue", .key = "" };
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, config));
    try std.testing.expectEqual(@as(usize, 0), harness.secrets.get_calls);

    config = TestHelper.baseConfig("192.0.2.10", fx.discovery_txt);
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, config));
    try std.testing.expectEqual(@as(usize, 1), harness.secrets.get_calls);

    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    client.close();
    client.close();

    // Alternate settings encodings carry the same bridge identity, and a new
    // IP with the verified bridge ID is accepted without reusing credentials
    // for an unverified host.
    var client_json = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_attributes_json);
    client_json.close();
    var client_nested = try TestHelper.open(&harness, "192.0.2.11", fx.discovery_attributes_nested_json);
    client_nested.close();
    var client_upper = try TestHelper.open(&harness, "192.0.2.12", fx.discovery_txt_uppercase);
    client_upper.close();

    var cancelled: fx.Harness = .{};
    cancelled.init(std.testing.allocator);
    defer cancelled.deinit();
    try TestHelper.putSecret(&cancelled);
    cancelled.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, TestHelper.open(&cancelled, "192.0.2.10", fx.discovery_txt));
    try std.testing.expectEqual(@as(usize, 0), cancelled.secrets.get_calls);
}

test "Hue requires the scoped key on every request and distinguishes forbidden writes from invalid keys" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var response: h.TransportResponse = undefined;
    try std.testing.expectError(error.Unauthorized, harness.context.transport.send(.{ .key = get_resources_key }, &response));
    try harness.secrets.put(setup.secret_scope, "invalid", "key\r\nother: value");
    var config = TestHelper.baseConfig("192.0.2.10", fx.discovery_txt);
    config.secret = .{ .scope = setup.secret_scope, .key = "invalid" };
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, config));
    try std.testing.expectEqual(@as(usize, 0), harness.transport.requestCount());

    harness.transport.expected_application_key = "second-bridge-key";
    try harness.secrets.put(setup.secret_scope, setup.credential_key, harness.transport.expected_application_key);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    defer client.close();
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    inventory.begin();
    var inv = inventory.asInventory();
    try client.enumerate(&inv);
    try inventory.commit();
    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var out = sink.asSink();
    try harness.transport.script(stream_key, 200, fx.sse_two_frames);
    try client.drainEvents(&out, 50);
    try std.testing.expect(sink.observations.items.len != 0);
    const cmd = TestHelper.lightCmd("dev-hue-color-1", "light-1", .power, .{ .boolean = true }, harness.clock.mono_ms + 5_000);
    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 403, "");
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(cmd));
    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 403, fx.write_error_response);
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(cmd));
    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 200, fx.write_success_response);
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(cmd));
    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 403,
        \\{"errors":[{"type":"unauthorized"}]}
    );
    try std.testing.expectError(error.Unauthorized, client.write(cmd));
    const after_auth = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.refresh(&out));
    try std.testing.expectError(error.Unauthorized, client.write(cmd));
    try std.testing.expectEqual(after_auth, harness.transport.requestCount());
    try std.testing.expect(!harness.logger.contains(harness.transport.expected_application_key));
}

test "enumerate maps services to physical devices and stages atomically" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();

    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 3), inventory.committed_devices.items.len);
    try std.testing.expectEqual(@as(usize, 9), inventory.committed_caps.items.len);
    try std.testing.expectEqualStrings("dev-hue-color-1", inventory.committed_devices.items[0].external_id);
    try std.testing.expectEqualStrings("Living room lamp", inventory.committed_devices.items[0].name);
    try std.testing.expectEqualStrings("dev-hue-motion-1", inventory.committed_devices.items[1].external_id);
    try std.testing.expectEqualStrings("Hall sensor", inventory.committed_devices.items[1].name);
    try std.testing.expectEqualStrings("dev-hue-button-1", inventory.committed_devices.items[2].external_id);
    try std.testing.expectEqual(@as(usize, 4), TestHelper.countCapabilities(&inventory, "dev-hue-color-1"));
    try std.testing.expectEqual(@as(usize, 4), TestHelper.countCapabilities(&inventory, "dev-hue-motion-1"));
    try std.testing.expectEqual(@as(usize, 1), TestHelper.countCapabilities(&inventory, "dev-hue-button-1"));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-color-1", "light-1", .power));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-color-1", "light-1", .brightness));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-color-1", "light-1", .color_temperature));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-color-1", "light-1", .rgb));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-motion-1", "motion-1", .motion));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-motion-1", "light-level-1", .illuminance));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-motion-1", "temperature-1", .temperature));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-motion-1", "power-1", .battery));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-button-1", "button-1", .button));
    for (inventory.committed_caps.items) |capability| try h.ensureCanonical(capability.descriptor);
    try std.testing.expect(!client.inventoryDirty());

    // Malformed data fails before staging anything and rollback preserves the
    // previously committed inventory.
    inventory.begin();
    var inv_bad = inventory.asInventory();
    try harness.transport.script(get_resources_key, 200, fx.malformed_second_resource_after_good);
    try std.testing.expectError(error.InvalidResponse, client.enumerate(&inv_bad));
    try std.testing.expectEqual(@as(usize, 0), inventory.stage_calls);
    try std.testing.expectEqual(@as(usize, 0), inventory.staged_devices.items.len);
    inventory.rollback();
    try std.testing.expectEqual(@as(usize, 3), inventory.committed_devices.items.len);
    try std.testing.expectEqual(@as(usize, 9), inventory.committed_caps.items.len);

    // A staging failure mid-enumeration also leaves existing resources intact.
    inventory.begin();
    inventory.fail_after = 2;
    var inv_fail = inventory.asInventory();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    try std.testing.expectError(error.Busy, client.enumerate(&inv_fail));
    inventory.rollback();
    try std.testing.expectEqual(@as(usize, 3), inventory.committed_devices.items.len);
    try std.testing.expectEqual(@as(usize, 9), inventory.committed_caps.items.len);

    inventory.fail_after = null;
    inventory.begin();
    var inv_ok = inventory.asInventory();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    try client.enumerate(&inv_ok);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 3), inventory.committed_devices.items.len);
    try std.testing.expectEqual(@as(usize, 9), inventory.committed_caps.items.len);
}

test "refresh emits current observations and rejects malformed reports" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    harness.advance(500);
    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 8), sink.observations.items.len);
    var saw_power = false;
    var saw_brightness = false;
    var saw_color_temperature = false;
    var saw_rgb = false;
    var saw_motion = false;
    var saw_illuminance = false;
    var saw_temperature = false;
    var saw_battery = false;
    for (sink.observations.items) |obs| {
        try std.testing.expectEqual(h.Quality.confirmed, obs.quality);
        try std.testing.expectEqual(harness.clock.utc_ms, obs.observed_utc_ms);
        switch (obs.kind) {
            .power => {
                saw_power = true;
                try std.testing.expectEqualStrings("dev-hue-color-1", obs.external_device);
                try std.testing.expectEqualStrings("light-1", obs.endpoint);
                try std.testing.expectEqual(true, obs.value.boolean);
            },
            .brightness => {
                saw_brightness = true;
                try std.testing.expectEqual(@as(i64, 72), obs.value.integer);
            },
            .color_temperature => {
                saw_color_temperature = true;
                try std.testing.expectEqual(@as(i64, 350), obs.value.integer);
            },
            .rgb => {
                saw_rgb = true;
                try std.testing.expectEqualStrings("dev-hue-color-1", obs.external_device);
            },
            .motion => {
                saw_motion = true;
                try std.testing.expectEqualStrings("dev-hue-motion-1", obs.external_device);
                try std.testing.expectEqual(true, obs.value.boolean);
            },
            .illuminance => {
                saw_illuminance = true;
                try std.testing.expectEqual(@as(i64, 420), obs.value.integer);
            },
            .temperature => {
                saw_temperature = true;
                try std.testing.expectEqual(@as(i64, 215), obs.value.integer);
            },
            .battery => {
                saw_battery = true;
                try std.testing.expectEqual(@as(i64, 87), obs.value.integer);
            },
            else => return error.UnexpectedObservation,
        }
    }
    try std.testing.expect(saw_power and saw_brightness and saw_color_temperature and saw_rgb and saw_motion and saw_illuminance and saw_temperature and saw_battery);

    var sink_bad = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink_bad.deinit();
    var sink_bad_handle = sink_bad.asSink();
    try harness.transport.script(get_resources_key, 200, fx.malformed_brightness_out_of_range);
    try std.testing.expectError(error.InvalidResponse, client.refresh(&sink_bad_handle));
    try std.testing.expectEqual(@as(usize, 0), sink_bad.observations.items.len);

    try harness.transport.script(get_resources_key, 200, fx.malformed_temperature_type);
    try std.testing.expectError(error.InvalidResponse, client.refresh(&sink_bad_handle));
    try std.testing.expectEqual(@as(usize, 0), sink_bad.observations.items.len);
}

test "authentication failure is sticky and requests local reauthentication" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    defer client.close();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try harness.transport.script(get_resources_key, 401, "");
    try std.testing.expectError(error.Unauthorized, client.refresh(&sink_handle));
    try std.testing.expect(harness.logger.contains("reauthentication required"));

    const request_count = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.refresh(&sink_handle));
    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try std.testing.expectError(error.Unauthorized, client.enumerate(&inv_handle));
    inventory.rollback();
    try std.testing.expectError(error.Unauthorized, client.drainEvents(&sink_handle, 50));
    const cmd = TestHelper.lightCmd("dev-hue-color-1", "light-1", .power, .{ .boolean = true }, harness.clock.mono_ms + 1_000);
    try std.testing.expectError(error.Unauthorized, client.write(cmd));
    try std.testing.expectEqual(request_count, harness.transport.requestCount());
}

test "poll drains events, deduplicates frames, emits button edges and tolerates malformed frames" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    const before_poll = harness.transport.requestCount();
    try client.drainEvents(&sink_handle, 0);
    try std.testing.expectEqual(before_poll, harness.transport.requestCount());

    // Drain timeout is capped at the 50 ms default budget.
    try harness.transport.script(stream_key, 204, "");
    try client.drainEvents(&sink_handle, 200);
    try std.testing.expectEqual(@as(u32, 50), harness.transport.lastRequest().?.timeout_ms);
    try harness.transport.script(stream_key, 204, "");
    try client.drainEvents(&sink_handle, 20);
    try std.testing.expectEqual(@as(u32, 20), harness.transport.lastRequest().?.timeout_ms);

    harness.advance(1_000);
    try harness.transport.script(stream_key, 200, fx.sse_light_update);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try std.testing.expectEqual(h.Kind.power, sink.observations.items[0].kind);
    try std.testing.expectEqual(false, sink.observations.items[0].value.boolean);
    try std.testing.expectEqual(@as(i64, 35), sink.observations.items[1].value.integer);
    try std.testing.expectEqual(harness.clock.utc_ms, sink.observations.items[0].observed_utc_ms);

    try harness.transport.script(stream_key, 200, fx.sse_sensor_update);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 5), sink.observations.items.len);
    try std.testing.expectEqual(h.Kind.motion, sink.observations.items[2].kind);
    try std.testing.expectEqual(false, sink.observations.items[2].value.boolean);
    try std.testing.expectEqual(@as(i64, 220), sink.observations.items[3].value.integer);
    try std.testing.expectEqual(@as(i64, 86), sink.observations.items[4].value.integer);

    try harness.transport.script(stream_key, 200, fx.sse_button_press);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    try std.testing.expectEqualStrings("dev-hue-button-1", sink.events.items[0].external_device);
    try std.testing.expectEqualStrings("button-1", sink.events.items[0].endpoint);
    try std.testing.expectEqual(h.Kind.button, sink.events.items[0].kind);
    try std.testing.expect(sink.events.items[0].value == .trigger);
    try std.testing.expect(std.mem.startsWith(u8, sink.events.items[0].vendor_event_id, "button-1:"));

    // Exact duplicate frame is ignored, a new press edge is delivered.
    try harness.transport.script(stream_key, 200, fx.sse_button_press);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);
    try harness.transport.script(stream_key, 200, fx.sse_button_press_repeat);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 2), sink.events.items.len);

    // Add/delete topology changes signal inventory re-enumeration.
    try harness.transport.script(stream_key, 200, fx.sse_add_second_bulb);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(client.takeInventoryDirty());
    try std.testing.expect(!client.takeInventoryDirty());
    try harness.transport.script(stream_key, 200, fx.sse_delete_button);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(client.inventoryDirty());
    _ = client.takeInventoryDirty();

    // Malformed frame is dropped without aborting; a mixed batch still
    // delivers its valid event after the bad one.
    try harness.transport.script(stream_key, 200, fx.sse_malformed_json);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(harness.logger.contains("malformed Hue event payload ignored"));
    try harness.transport.script(stream_key, 200, fx.sse_mixed_malformed);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 6), sink.observations.items.len);
    try std.testing.expectEqual(h.Kind.power, sink.observations.items[5].kind);
    try std.testing.expectEqual(true, sink.observations.items[5].value.boolean);

    // Malformed individual state fields are skipped while valid fields in
    // the same resource update still produce an observation.
    try harness.transport.script(stream_key, 200, fx.sse_bad_fields);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 7), sink.observations.items.len);
    try std.testing.expectEqual(h.Kind.rgb, sink.observations.items[6].kind);
    try std.testing.expectEqualStrings("dev-hue-color-1", sink.observations.items[6].external_device);
}

test "poll reconnects after stream failure, preserves partial frames and requests resync" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();

    try harness.transport.script(stream_key, 204, "");
    try client.drainEvents(&sink_handle, 50);
    try harness.transport.scriptError(stream_key, error.Offline);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(harness.logger.contains("event stream disconnected"));
    try std.testing.expect(!client.needsResync());

    try harness.transport.script(stream_key, 200, fx.sse_button_press);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(harness.logger.contains("event stream reconnected"));
    try std.testing.expect(client.needsResync());
    try std.testing.expect(client.takeResync());
    try std.testing.expect(!client.takeResync());
    try std.testing.expect(client.takeInventoryDirty());
    try std.testing.expectEqual(@as(usize, 1), sink.events.items.len);

    // A frame split across two polls is buffered until its blank-line
    // terminator arrives.
    const split_at = fx.sse_light_update.len / 2;
    try harness.transport.script(stream_key, 200, fx.sse_light_update[0..split_at]);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try harness.transport.script(stream_key, 200, fx.sse_light_update[split_at..]);
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expectEqual(@as(usize, 2), sink.observations.items.len);
    try std.testing.expectEqual(h.Kind.power, sink.observations.items[0].kind);

    // An event stream authentication failure stops further retries.
    try harness.transport.script(stream_key, 401, "");
    try std.testing.expectError(error.Unauthorized, client.drainEvents(&sink_handle, 50));
    const count = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.drainEvents(&sink_handle, 50));
    try std.testing.expectEqual(count, harness.transport.requestCount());
}

test "second bulb added at runtime appears after re-enumeration and IDs stay stable" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();

    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 3), inventory.committed_devices.items.len);
    try std.testing.expectEqual(@as(usize, 9), inventory.committed_caps.items.len);

    try harness.transport.script(stream_key, 200, fx.sse_add_second_bulb);
    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try client.drainEvents(&sink_handle, 50);
    try std.testing.expect(client.takeInventoryDirty());

    try harness.transport.script(get_resources_key, 200, fx.resources_with_second_bulb);
    inventory.begin();
    var inv_handle2 = inventory.asInventory();
    try client.enumerate(&inv_handle2);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 4), inventory.committed_devices.items.len);
    try std.testing.expectEqual(@as(usize, 13), inventory.committed_caps.items.len);
    try std.testing.expect(TestHelper.findDevice(&inventory, "dev-hue-color-1") != null);
    try std.testing.expect(TestHelper.findDevice(&inventory, "dev-hue-color-2") != null);
    try std.testing.expect(TestHelper.findDevice(&inventory, "dev-hue-motion-1") != null);
    try std.testing.expect(TestHelper.findDevice(&inventory, "dev-hue-button-1") != null);
    try std.testing.expectEqual(@as(usize, 4), TestHelper.countCapabilities(&inventory, "dev-hue-color-2"));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-color-2", "light-2", .power));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-color-2", "light-2", .brightness));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-color-2", "light-2", .color_temperature));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-color-2", "light-2", .rgb));
    try std.testing.expect(TestHelper.hasCapability(&inventory, "dev-hue-color-1", "light-1", .power));
    try std.testing.expectEqualStrings("Desk lamp", inventory.committed_devices.items[1].name);

    try harness.transport.script("PUT /clip/v2/resource/light/light-2", 200, fx.write_success_response);
    const cmd = TestHelper.lightCmd("dev-hue-color-2", "light-2", .power, .{ .boolean = false }, harness.clock.mono_ms + 5_000);
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(cmd));
    try std.testing.expectEqualStrings("PUT /clip/v2/resource/light/light-2", harness.transport.lastRequest().?.key);
    try std.testing.expectEqualStrings("{\"on\":{\"on\":false}}", harness.transport.lastRequest().?.body);

    // Re-enumerating after a removal keeps existing device IDs stable.
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    inventory.begin();
    var inv_handle3 = inventory.asInventory();
    try client.enumerate(&inv_handle3);
    try inventory.commit();
    try std.testing.expectEqual(@as(usize, 3), inventory.committed_devices.items.len);
    try std.testing.expect(TestHelper.findDevice(&inventory, "dev-hue-color-1") != null);
    try std.testing.expect(TestHelper.findDevice(&inventory, "dev-hue-color-2") == null);
}

test "changed endpoint retains stable device and capability IDs" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);

    const inventory_a = blk: {
        var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
        defer client.close();
        var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
        errdefer inventory.deinit();
        try harness.transport.script(get_resources_key, 200, fx.resources_initial);
        inventory.begin();
        var handle = inventory.asInventory();
        try client.enumerate(&handle);
        try inventory.commit();
        break :blk inventory;
    };
    var a = inventory_a;
    defer a.deinit();

    var b = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer b.deinit();
    {
        var client = try TestHelper.open(&harness, "192.0.2.11", fx.discovery_txt);
        defer client.close();
        try harness.transport.script(get_resources_key, 200, fx.resources_initial);
        b.begin();
        var handle = b.asInventory();
        try client.enumerate(&handle);
        try b.commit();
    }

    try std.testing.expectEqual(a.committed_devices.items.len, b.committed_devices.items.len);
    for (a.committed_devices.items, b.committed_devices.items) |left, right| {
        try std.testing.expectEqualStrings(left.external_id, right.external_id);
        try std.testing.expectEqualStrings(left.name, right.name);
    }
    try std.testing.expectEqual(a.committed_caps.items.len, b.committed_caps.items.len);
    for (a.committed_caps.items, b.committed_caps.items) |left, right| {
        try std.testing.expectEqualStrings(left.external_device, right.external_device);
        try std.testing.expectEqualStrings(left.endpoint, right.endpoint);
        try std.testing.expectEqual(left.kind, right.kind);
    }

    // The same credential reference is refused for an unverified replacement
    // host advertising a different bridge ID.
    const before = harness.secrets.get_calls;
    const bad = TestHelper.baseConfig("192.0.2.12", fx.discovery_txt_other_bridge);
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    try std.testing.expectEqual(before, harness.secrets.get_calls);
}

test "execute writes absolute values, validates at boundary and never reissues uncertainty" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    const mono = harness.clock.mono_ms;
    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 200, fx.write_success_response);
    const power_cmd = TestHelper.lightCmd("dev-hue-color-1", "light-1", .power, .{ .boolean = false }, mono + 5_000);
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(power_cmd));
    try std.testing.expectEqualStrings("PUT /clip/v2/resource/light/light-1", harness.transport.lastRequest().?.key);
    try std.testing.expectEqualStrings("{\"on\":{\"on\":false}}", harness.transport.lastRequest().?.body);
    try std.testing.expectEqual(@as(u32, 3_000), harness.transport.lastRequest().?.timeout_ms);

    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 200, "");
    const brightness_cmd = TestHelper.lightCmd("dev-hue-color-1", "light-1", .brightness, .{ .integer = 73 }, mono + 5_000);
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(brightness_cmd));
    try std.testing.expectEqualStrings("{\"dimming\":{\"brightness\":73}}", harness.transport.lastRequest().?.body);

    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 200, fx.write_success_response);
    const ct_cmd = TestHelper.lightCmd("dev-hue-color-1", "light-1", .color_temperature, .{ .integer = 300 }, mono + 5_000);
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(ct_cmd));
    try std.testing.expectEqualStrings("{\"color_temperature\":{\"mirek\":300}}", harness.transport.lastRequest().?.body);

    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 200, "");
    const rgb_cmd = TestHelper.lightCmd("dev-hue-color-1", "light-1", .rgb, .{ .rgb = .{ 255, 0, 0 } }, mono + 5_000);
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(rgb_cmd));
    try std.testing.expect(std.mem.startsWith(u8, harness.transport.lastRequest().?.body, "{\"color\":{\"xy\":{\"x\":"));

    // Denied writes are rejected, not retried.
    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 400, "");
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(power_cmd));
    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 200, fx.write_error_response);
    try std.testing.expectEqual(h.Delivery.rejected, try client.write(power_cmd));

    // A timeout after a possible write is uncertain and is never reissued.
    try harness.transport.scriptError("PUT /clip/v2/resource/light/light-1", error.Timeout);
    const before_timeout = harness.transport.requestCount();
    try std.testing.expectEqual(h.Delivery.uncertain, try client.write(power_cmd));
    try std.testing.expectEqual(before_timeout + 1, harness.transport.requestCount());
    try harness.transport.scriptError("PUT /clip/v2/resource/light/light-1", error.Offline);
    try std.testing.expectEqual(h.Delivery.uncertain, try client.write(power_cmd));

    // Boundary validation rejects unsupported kinds, mismatched targets,
    // invalid values and expired deadlines before transport I/O.
    const before_validation = harness.transport.requestCount();
    try std.testing.expectError(error.Unsupported, client.write(TestHelper.lightCmd("dev-hue-color-1", "light-1", .motion, .{ .boolean = true }, mono + 5_000)));
    try std.testing.expectError(error.Unsupported, client.write(TestHelper.lightCmd("other-device", "light-1", .power, .{ .boolean = true }, mono + 5_000)));
    try std.testing.expectError(error.Unsupported, client.write(TestHelper.lightCmd("dev-hue-color-1", "missing-light", .power, .{ .boolean = true }, mono + 5_000)));
    try std.testing.expectError(error.InvalidConfig, client.write(TestHelper.lightCmd("dev-hue-color-1", "light-1", .power, .{ .integer = 1 }, mono + 5_000)));
    try std.testing.expectError(error.InvalidConfig, client.write(TestHelper.lightCmd("dev-hue-color-1", "light-1", .brightness, .{ .integer = 101 }, mono + 5_000)));
    try std.testing.expectError(error.InvalidConfig, client.write(TestHelper.lightCmd("dev-hue-color-1", "light-1", .color_temperature, .{ .integer = 100 }, mono + 5_000)));
    try std.testing.expectError(error.Timeout, client.write(TestHelper.lightCmd("dev-hue-color-1", "light-1", .power, .{ .boolean = true }, mono)));
    try std.testing.expectError(error.Timeout, client.write(TestHelper.lightCmd("dev-hue-color-1", "light-1", .power, .{ .boolean = true }, mono - 1)));
    try std.testing.expectEqual(before_validation, harness.transport.requestCount());

    // The request timeout is capped by the remaining command lifetime.
    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 200, "");
    try std.testing.expectEqual(h.Delivery.submitted, try client.write(TestHelper.lightCmd("dev-hue-color-1", "light-1", .power, .{ .boolean = true }, mono + 123)));
    try std.testing.expectEqual(@as(u32, 123), harness.transport.lastRequest().?.timeout_ms);

    try harness.transport.script("PUT /clip/v2/resource/light/light-1", 401, "");
    try std.testing.expectError(error.Unauthorized, client.write(power_cmd));
    try std.testing.expect(harness.logger.contains("reauthentication required"));
    const after_auth = harness.transport.requestCount();
    try std.testing.expectError(error.Unauthorized, client.write(power_cmd));
    try std.testing.expectEqual(after_auth, harness.transport.requestCount());
}

test "cancellation aborts active calls without transport I/O" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try TestHelper.putSecret(&harness);
    var client = try TestHelper.open(&harness, "192.0.2.10", fx.discovery_txt);
    defer client.close();

    var inventory = fx.TransactionalInventory.init(std.testing.allocator, null);
    defer inventory.deinit();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    inventory.begin();
    var inv_handle = inventory.asInventory();
    try client.enumerate(&inv_handle);
    try inventory.commit();

    var sink = fx.RecordingSink.init(std.testing.allocator, null);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    const requests_before = harness.transport.requestCount();

    harness.cancellation.cancel();
    try std.testing.expectError(error.Cancelled, client.refresh(&sink_handle));
    inventory.begin();
    var inv_handle2 = inventory.asInventory();
    try std.testing.expectError(error.Cancelled, client.enumerate(&inv_handle2));
    inventory.rollback();
    try std.testing.expectError(error.Cancelled, client.drainEvents(&sink_handle, 50));
    const cmd = TestHelper.lightCmd("dev-hue-color-1", "light-1", .power, .{ .boolean = true }, harness.clock.mono_ms + 5_000);
    try std.testing.expectError(error.Cancelled, client.write(cmd));
    try std.testing.expectEqual(requests_before, harness.transport.requestCount());
    try std.testing.expectEqual(@as(usize, 0), sink.observations.items.len);
    try std.testing.expectEqual(@as(usize, 0), sink.events.items.len);

    harness.cancellation.reset();
    try harness.transport.script(get_resources_key, 200, fx.resources_initial);
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(@as(usize, 8), sink.observations.items.len);
}
