//! Bounded UniFi Network JSON codec and capability mapping.
//!
//! All parsing is strict about duplicates, required fields, types, counts and
//! numeric ranges while tolerating unknown vendor fields. Strings retained in
//! parsed results belong to the caller's arena (and, where applicable, to the
//! body copied into that arena by the client).

const std = @import("std");
const h = @import("home");

pub const integration_id = "unifi_network";
pub const secret_key = "api_key";
pub const default_port: u16 = 443;
pub const default_http_timeout_ms: u32 = 3_000;
pub const capability_endpoint = "main";

pub const path_prefix = "/proxy/network/api/s/default";
pub const path_devices = path_prefix ++ "/stat/device";
pub const path_health = path_prefix ++ "/stat/health";
pub const path_clients = path_prefix ++ "/stat/sta";
pub const path_events = path_prefix ++ "/stat/event?_limit=100&_sort=-time";

pub const request_devices = "GET " ++ path_devices;
pub const request_health = "GET " ++ path_health;
pub const request_clients = "GET " ++ path_clients;
pub const request_events = "GET " ++ path_events;
pub const request_older_events = request_events ++ "&_start=100";

pub const header_api_key = "X-API-KEY";
pub const header_accept = "Accept";
pub const header_accept_value = "application/json";

pub const max_body_bytes: usize = 512 * 1024;
pub const max_settings_bytes: usize = 1024;
pub const max_pin_input_bytes: usize = 1024;
pub const max_json_depth: usize = 32;
pub const max_string_bytes: usize = 16 * 1024;
pub const max_devices: usize = 256;
pub const max_ports_per_device: usize = 128;
pub const max_clients: usize = 4096;
/// The controller returns at most one hundred records per requested page.
pub const max_events: usize = 100;
pub const max_health_entries: usize = 32;
pub const max_name_len: usize = 128;
pub const max_event_id_len: usize = 128;
pub const max_device_id_buffer: usize = 32;
pub const max_port_id_buffer: usize = 64;

pub const ParseError = error{ InvalidResponse, OutOfMemory };
pub const SettingsError = error{ InvalidConfig, OutOfMemory };

pub fn portAllowed(port: u16) bool {
    return port == 443 or port == 8443;
}

pub fn isAllowedGetKey(key: []const u8) bool {
    return std.mem.eql(u8, key, request_devices) or
        std.mem.eql(u8, key, request_health) or
        std.mem.eql(u8, key, request_clients) or
        std.mem.eql(u8, key, request_events) or
        std.mem.eql(u8, key, request_older_events);
}

pub fn validApiKey(value: []const u8) bool {
    if (value.len == 0 or value.len > 512) return false;
    for (value) |character| {
        if (character < 0x21 or character > 0x7e) return false;
    }
    return true;
}

fn isHex(character: u8) bool {
    return (character >= '0' and character <= '9') or
        (character >= 'a' and character <= 'f') or
        (character >= 'A' and character <= 'F');
}

fn lowerHex(character: u8) u8 {
    return if (character >= 'A' and character <= 'F') character + ('a' - 'A') else character;
}

fn isLowerHex(character: u8) bool {
    return (character >= '0' and character <= '9') or (character >= 'a' and character <= 'f');
}

/// Normalize a MAC to exactly twelve lowercase hexadecimal bytes. Accepted
/// vendor spellings are plain hexadecimal or consistently colon/dash grouped.
pub fn normalizeMac(raw: []const u8) ?[12]u8 {
    var result: [12]u8 = undefined;
    if (raw.len == 12) {
        for (raw, 0..) |character, index| {
            if (!isHex(character)) return null;
            result[index] = lowerHex(character);
        }
        return result;
    }
    if (raw.len != 17) return null;
    const separator = raw[2];
    if (separator != ':' and separator != '-') return null;
    var out_index: usize = 0;
    for (raw, 0..) |character, index| {
        if ((index % 3) == 2) {
            if (character != separator) return null;
        } else {
            if (!isHex(character) or out_index >= result.len) return null;
            result[out_index] = lowerHex(character);
            out_index += 1;
        }
    }
    if (out_index != result.len) return null;
    return result;
}

pub fn formatDeviceId(buffer: []u8, mac: [12]u8) error{InvalidConfig}![]const u8 {
    return std.fmt.bufPrint(buffer, "device:{s}", .{mac[0..]}) catch error.InvalidConfig;
}

pub fn formatPortId(buffer: []u8, mac: [12]u8, index: u32) error{InvalidConfig}![]const u8 {
    return std.fmt.bufPrint(buffer, "device:{s}:port:{d}", .{ mac[0..], index }) catch error.InvalidConfig;
}

fn isPinWhitespace(character: u8) bool {
    return character == ' ' or (character >= '\t' and character <= '\r');
}

/// Accept exactly 64 hexadecimal digits with optional colons or whitespace and
/// return a normalized lowercase pin. No other bytes are accepted.
pub fn normalizePin(input: []const u8) ?[64]u8 {
    if (input.len == 0 or input.len > max_pin_input_bytes) return null;
    var result: [64]u8 = undefined;
    var count: usize = 0;
    for (input) |character| {
        if (isHex(character)) {
            if (count >= result.len) return null;
            result[count] = lowerHex(character);
            count += 1;
        } else if (character == ':' or isPinWhitespace(character)) {
            continue;
        } else {
            return null;
        }
    }
    if (count != result.len) return null;
    return result;
}

pub fn validPin(pin: []const u8) bool {
    if (pin.len != 64) return false;
    for (pin) |character| {
        if (!isLowerHex(character)) return false;
    }
    return true;
}

pub fn validExternalId(id: []const u8) bool {
    if (id.len == 0 or id.len > 128 or std.mem.startsWith(u8, id, "sha256:")) return false;
    for (id) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_' and byte != '.' and byte != ':') return false;
    }
    return true;
}

pub fn encodeSettingsJson(allocator: std.mem.Allocator, pin: []const u8) (error{ OutOfMemory, InvalidConfig })![]u8 {
    if (!validPin(pin)) return error.InvalidConfig;
    return std.fmt.allocPrint(allocator, "{{\"certificate_sha256\":\"{s}\"}}", .{pin});
}

pub fn parsePinFromSettings(arena: std.mem.Allocator, settings: []const u8) SettingsError![]const u8 {
    if (settings.len == 0 or settings.len > max_settings_bytes) return error.InvalidConfig;
    if (!std.unicode.utf8ValidateSlice(settings)) return error.InvalidConfig;
    if (!jsonDepthWithin(settings)) return error.InvalidConfig;
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, settings, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_settings_bytes,
        .parse_numbers = true,
        .allocate = .alloc_if_needed,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidConfig,
    };
    const object = switch (value) {
        .object => |object| object,
        else => return error.InvalidConfig,
    };
    if (object.count() != 1) return error.InvalidConfig;
    const pin_value = object.get("certificate_sha256") orelse return error.InvalidConfig;
    const pin = switch (pin_value) {
        .string => |text| text,
        else => return error.InvalidConfig,
    };
    if (!validPin(pin)) return error.InvalidConfig;
    return pin;
}

fn jsonDepthWithin(body: []const u8) bool {
    var depth: usize = 0;
    var in_string = false;
    var escaped = false;
    for (body) |character| {
        if (in_string) {
            if (escaped) {
                escaped = false;
                continue;
            }
            if (character == '\\') {
                escaped = true;
            } else if (character == '"') {
                in_string = false;
            }
            continue;
        }
        switch (character) {
            '"' => in_string = true,
            '{', '[' => {
                depth += 1;
                if (depth > max_json_depth) return false;
            },
            '}', ']' => {
                if (depth > 0) depth -= 1;
            },
            else => {},
        }
    }
    return true;
}

fn parseJson(arena: std.mem.Allocator, body: []const u8) ParseError!std.json.Value {
    if (body.len == 0 or body.len > max_body_bytes) return error.InvalidResponse;
    if (!std.unicode.utf8ValidateSlice(body)) return error.InvalidResponse;
    if (!jsonDepthWithin(body)) return error.InvalidResponse;
    return std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_string_bytes,
        .parse_numbers = true,
        .allocate = .alloc_if_needed,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidResponse,
    };
}

fn requireObject(value: std.json.Value) ParseError!std.json.ObjectMap {
    return switch (value) {
        .object => |object| object,
        else => error.InvalidResponse,
    };
}

fn requireString(object: std.json.ObjectMap, name: []const u8) ParseError![]const u8 {
    const value = object.get(name) orelse return error.InvalidResponse;
    return switch (value) {
        .string => |text| text,
        else => error.InvalidResponse,
    };
}

fn optionalString(object: std.json.ObjectMap, name: []const u8) ParseError!?[]const u8 {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .string => |text| text,
        .null => null,
        else => error.InvalidResponse,
    };
}

fn requireBool(object: std.json.ObjectMap, name: []const u8) ParseError!bool {
    const value = object.get(name) orelse return error.InvalidResponse;
    return switch (value) {
        .bool => |flag| flag,
        else => error.InvalidResponse,
    };
}

fn requireInteger(object: std.json.ObjectMap, name: []const u8) ParseError!i64 {
    const value = object.get(name) orelse return error.InvalidResponse;
    return switch (value) {
        .integer => |integer| integer,
        else => error.InvalidResponse,
    };
}

fn dataItems(value: std.json.Value) ParseError![]const std.json.Value {
    const object = try requireObject(value);
    if (object.get("meta")) |meta_value| {
        const meta = try requireObject(meta_value);
        if (meta.get("rc")) |rc_value| {
            const rc = switch (rc_value) {
                .string => |text| text,
                else => return error.InvalidResponse,
            };
            if (!std.mem.eql(u8, rc, "ok")) return error.InvalidResponse;
        }
    }
    const data = object.get("data") orelse return error.InvalidResponse;
    return switch (data) {
        .array => |array| array.items,
        else => error.InvalidResponse,
    };
}

fn validToken(text: []const u8, maximum: usize) bool {
    if (text.len == 0 or text.len > maximum) return false;
    for (text) |character| {
        if (character < 0x21 or character > 0x7e) return false;
    }
    return true;
}

/// Sanitize a vendor label to a bounded valid UTF-8 display string. Control
/// bytes become spaces, outer spaces are trimmed, and truncation never splits
/// a UTF-8 continuation sequence.
fn sanitizeLabel(arena: std.mem.Allocator, raw: []const u8, fallback: []const u8) ParseError![]const u8 {
    if (!std.unicode.utf8ValidateSlice(raw)) return error.InvalidResponse;
    var end = @min(raw.len, max_name_len);
    while (end > 0 and end < raw.len and (raw[end] & 0xc0) == 0x80) : (end -= 1) {}
    const copy = try arena.alloc(u8, end);
    for (raw[0..end], 0..) |character, index| {
        copy[index] = if (character < 0x20 or character == 0x7f) ' ' else character;
    }
    const trimmed = std.mem.trim(u8, copy, " ");
    if (trimmed.len == 0) return fallback;
    return trimmed;
}

fn optionalMac(object: std.json.ObjectMap, name: []const u8) ParseError!?[12]u8 {
    const text = (try optionalString(object, name)) orelse return null;
    return normalizeMac(text) orelse error.InvalidResponse;
}

fn startsWithIgnoreCase(text: []const u8, prefix: []const u8) bool {
    if (text.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(text[0..prefix.len], prefix);
}

pub const DeviceKind = enum {
    gateway,
    access_point,
    switch_device,
    other,
};

pub const Port = struct {
    index: u32,
    name: []const u8,
    enabled: bool,
    up: bool,
    speed_mbps: i64,
};

pub const Device = struct {
    mac: [12]u8,
    name: []const u8,
    model: []const u8,
    kind: DeviceKind,
    state: i64,
    adopted: bool,
    upgrading: bool,
    ports: []const Port,
};

pub const DeviceList = struct {
    items: []const Device,
    gateway_id: ?[]const u8 = null,
};

pub const Health = struct {
    wan_status: []const u8,
};

pub const ClientEntry = struct {
    mac: [12]u8,
    ap_mac: ?[12]u8 = null,
    sw_mac: ?[12]u8 = null,
};

pub const ClientList = struct {
    items: []const ClientEntry,
};

pub const Event = struct {
    id: []const u8,
    key: []const u8 = "",
    time: ?i64 = null,
    ap_mac: ?[12]u8 = null,
    sw_mac: ?[12]u8 = null,
    mac: ?[12]u8 = null,

    pub fn sameOccurrence(self: Event, other: Event) bool {
        return self.time == other.time and std.mem.eql(u8, self.key, other.key) and
            std.meta.eql(self.ap_mac, other.ap_mac) and std.meta.eql(self.sw_mac, other.sw_mac) and
            std.meta.eql(self.mac, other.mac);
    }

    fn earlier(_: void, a: Event, b: Event) bool {
        if (a.time != b.time) {
            if (a.time == null) return false;
            if (b.time == null) return true;
            return a.time.? < b.time.?;
        }
        return std.mem.lessThan(u8, a.id, b.id);
    }
};

pub const EventList = struct {
    items: []Event,
    full: bool,
};

fn classifyDevice(device_type: []const u8, model: []const u8, has_ports: bool) DeviceKind {
    if (std.ascii.eqlIgnoreCase(device_type, "gateway") or
        std.ascii.eqlIgnoreCase(device_type, "udm") or
        std.ascii.eqlIgnoreCase(device_type, "ugw") or
        std.ascii.eqlIgnoreCase(device_type, "usg") or
        startsWithIgnoreCase(model, "UDM") or
        startsWithIgnoreCase(model, "UGW") or
        startsWithIgnoreCase(model, "USG"))
    {
        return .gateway;
    }
    if (std.ascii.eqlIgnoreCase(device_type, "uap") or
        startsWithIgnoreCase(model, "UAP") or
        startsWithIgnoreCase(model, "U6") or
        startsWithIgnoreCase(model, "U7"))
    {
        return .access_point;
    }
    if (std.ascii.eqlIgnoreCase(device_type, "usw") or
        startsWithIgnoreCase(model, "USW") or has_ports)
    {
        return .switch_device;
    }
    return .other;
}

fn setGatewayId(target: *?[]const u8, id: []const u8) ParseError!void {
    if (target.* != null or !validExternalId(id)) return error.InvalidResponse;
    target.* = id;
}

/// The manual flow has a small scratch allocator. Skip port tables and
/// telemetry rather than building a JSON tree for the whole site on setup.
pub fn parseIdentity(arena: std.mem.Allocator, body: []const u8) ParseError![]const u8 {
    if (body.len == 0 or body.len > max_body_bytes or !jsonDepthWithin(body)) return error.InvalidResponse;
    // The built-in byte-slice decoder also accepts arrays of byte values.
    // Do not let a non-string identity pass setup and fail full enumeration.
    const Text = struct {
        value: []const u8,

        pub fn jsonParse(allocator: std.mem.Allocator, scanner: *std.json.Scanner, options: std.json.ParseOptions) !@This() {
            if (try scanner.peekNextTokenType() != .string) return error.UnexpectedToken;
            return .{ .value = try std.json.innerParse([]const u8, allocator, scanner, options) };
        }
    };
    const Identity = struct {
        _id: ?Text = null,
        @"type": ?Text = null,
        model: ?Text = null,
    };
    const Envelope = struct {
        meta: ?struct { rc: ?Text = null } = null,
        data: []const Identity,
    };
    const envelope = std.json.parseFromSliceLeaky(Envelope, arena, body, .{
        .ignore_unknown_fields = true,
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_string_bytes,
        .allocate = .alloc_if_needed,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidResponse,
    };
    if (envelope.meta) |meta| {
        if (meta.rc) |rc| {
            if (!std.mem.eql(u8, rc.value, "ok")) return error.InvalidResponse;
        }
    }
    if (envelope.data.len > max_devices) return error.InvalidResponse;
    var gateway_id: ?[]const u8 = null;
    for (envelope.data) |device| {
        const device_type = if (device.@"type") |text| text.value else "";
        const model = if (device.model) |text| text.value else "";
        if (classifyDevice(device_type, model, false) == .gateway) {
            try setGatewayId(&gateway_id, (device._id orelse return error.InvalidResponse).value);
        }
    }
    return gateway_id orelse error.InvalidResponse;
}

pub fn deviceStatus(adopted: bool, upgrading: bool, state: i64) []const u8 {
    if (!adopted) return "pending";
    if (upgrading) return "upgrading";
    return switch (state) {
        1 => "online",
        0 => "offline",
        // Pending adoption, provisioning, adopting, deleting.
        2, 5, 7, 8 => "pending",
        4 => "upgrading",
        // Firmware mismatch, missed heartbeat, inform/adoption failure, isolated.
        3, 6, 9, 10, 11 => "degraded",
        else => "unknown",
    };
}

pub fn portState(enabled: bool, up: bool) []const u8 {
    if (!enabled) return "disabled";
    return if (up) "up" else "down";
}

pub fn wanStatus(raw: []const u8) []const u8 {
    if (std.mem.eql(u8, raw, "ok")) return "up";
    if (std.mem.eql(u8, raw, "error")) return "down";
    if (std.mem.eql(u8, raw, "unknown")) return "unknown";
    return "degraded";
}

fn parsePort(arena: std.mem.Allocator, value: std.json.Value) ParseError!Port {
    const object = try requireObject(value);
    const index_value = try requireInteger(object, "port_idx");
    if (index_value < 1 or index_value > 1024) return error.InvalidResponse;
    const index: u32 = @intCast(index_value);
    const fallback = try std.fmt.allocPrint(arena, "Port {d}", .{index});
    const name = if (try optionalString(object, "name")) |raw|
        try sanitizeLabel(arena, raw, fallback)
    else
        fallback;
    const speed = try requireInteger(object, "speed");
    if (speed < 0 or speed > 1_000_000) return error.InvalidResponse;
    return .{
        .index = index,
        .name = name,
        .enabled = try requireBool(object, "enable"),
        .up = try requireBool(object, "up"),
        .speed_mbps = speed,
    };
}

fn sortPorts(ports: []Port) void {
    var index: usize = 1;
    while (index < ports.len) : (index += 1) {
        var cursor = index;
        while (cursor > 0 and ports[cursor - 1].index > ports[cursor].index) : (cursor -= 1) {
            const temporary = ports[cursor - 1];
            ports[cursor - 1] = ports[cursor];
            ports[cursor] = temporary;
        }
    }
}

fn parsePorts(arena: std.mem.Allocator, value: std.json.Value) ParseError![]Port {
    const array = switch (value) {
        .array => |array| array,
        else => return error.InvalidResponse,
    };
    if (array.items.len > max_ports_per_device) return error.InvalidResponse;
    const ports = try arena.alloc(Port, array.items.len);
    for (array.items, 0..) |item, index| {
        const port = try parsePort(arena, item);
        for (ports[0..index]) |previous| {
            if (previous.index == port.index) return error.InvalidResponse;
        }
        ports[index] = port;
    }
    sortPorts(ports);
    return ports;
}

pub fn parseDevices(arena: std.mem.Allocator, body: []const u8) ParseError!DeviceList {
    const root = try parseJson(arena, body);
    const items = try dataItems(root);
    if (items.len > max_devices) return error.InvalidResponse;
    const devices = try arena.alloc(Device, items.len);
    var gateway_id: ?[]const u8 = null;
    for (items, 0..) |item, index| {
        const object = try requireObject(item);
        const mac = normalizeMac(try requireString(object, "mac")) orelse return error.InvalidResponse;
        for (devices[0..index]) |previous| {
            if (std.mem.eql(u8, &previous.mac, &mac)) return error.InvalidResponse;
        }
        const model = try sanitizeLabel(arena, try requireString(object, "model"), "");
        if (model.len == 0) return error.InvalidResponse;
        const name = if (try optionalString(object, "name")) |raw|
            try sanitizeLabel(arena, raw, model)
        else
            model;
        const device_type = (try optionalString(object, "type")) orelse "";
        if (device_type.len != 0 and !validToken(device_type, 64)) return error.InvalidResponse;
        const state = try requireInteger(object, "state");
        if (state < 0 or state > 11) return error.InvalidResponse;
        const adopted = try requireBool(object, "adopted");
        const upgrading = if (object.contains("upgrading")) try requireBool(object, "upgrading") else false;
        var ports: []Port = &.{};
        if (object.get("port_table")) |port_table| {
            ports = try parsePorts(arena, port_table);
        }
        const kind = classifyDevice(device_type, model, ports.len != 0);
        if (kind == .gateway) try setGatewayId(&gateway_id, try requireString(object, "_id"));
        devices[index] = .{
            .mac = mac,
            .name = name,
            .model = model,
            .kind = kind,
            .state = state,
            .adopted = adopted,
            .upgrading = upgrading,
            .ports = ports,
        };
    }
    return .{ .items = devices, .gateway_id = gateway_id };
}

pub fn parseHealth(arena: std.mem.Allocator, body: []const u8) ParseError!Health {
    const root = try parseJson(arena, body);
    const items = try dataItems(root);
    if (items.len > max_health_entries) return error.InvalidResponse;
    var wan_status: ?[]const u8 = null;
    for (items) |item| {
        const object = try requireObject(item);
        const subsystem = try requireString(object, "subsystem");
        if (!validToken(subsystem, 64)) return error.InvalidResponse;
        if (object.get("status")) |status_value| {
            const status = switch (status_value) {
                .string => |text| text,
                else => return error.InvalidResponse,
            };
            if (!validToken(status, 64)) return error.InvalidResponse;
            if (std.mem.eql(u8, subsystem, "wan")) {
                if (wan_status != null) return error.InvalidResponse;
                wan_status = wanStatus(status);
            }
        } else if (std.mem.eql(u8, subsystem, "wan")) {
            return error.InvalidResponse;
        }
    }
    return .{ .wan_status = wan_status orelse return error.InvalidResponse };
}

pub fn parseClients(arena: std.mem.Allocator, body: []const u8) ParseError!ClientList {
    const root = try parseJson(arena, body);
    const items = try dataItems(root);
    if (items.len > max_clients) return error.InvalidResponse;
    const clients = try arena.alloc(ClientEntry, items.len);
    for (items, 0..) |item, index| {
        const object = try requireObject(item);
        const mac = normalizeMac(try requireString(object, "mac")) orelse return error.InvalidResponse;
        for (clients[0..index]) |previous| {
            if (std.mem.eql(u8, &previous.mac, &mac)) return error.InvalidResponse;
        }
        clients[index] = .{
            .mac = mac,
            .ap_mac = try optionalMac(object, "ap_mac"),
            .sw_mac = try optionalMac(object, "sw_mac"),
        };
    }
    return .{ .items = clients };
}

fn appendUnique(events: []Event, count: *usize, event: Event) ParseError!void {
    for (events[0..count.*]) |prior| {
        if (!std.mem.eql(u8, prior.id, event.id)) continue;
        if (!prior.sameOccurrence(event)) return error.InvalidResponse;
        return;
    }
    events[count.*] = event;
    count.* += 1;
}

pub fn mergePages(arena: std.mem.Allocator, recent: EventList, older: EventList) ParseError![]const Event {
    const events = try arena.alloc(Event, recent.items.len + older.items.len);
    @memcpy(events[0..recent.items.len], recent.items);
    var count = recent.items.len;
    for (older.items) |event| try appendUnique(events, &count, event);
    std.mem.sort(Event, events[0..count], {}, Event.earlier);
    return events[0..count];
}

pub fn parseEvents(arena: std.mem.Allocator, body: []const u8) ParseError!EventList {
    const root = try parseJson(arena, body);
    const items = try dataItems(root);
    if (items.len > max_events) return error.InvalidResponse;
    const events = try arena.alloc(Event, items.len);
    var count: usize = 0;
    for (items) |item| {
        const object = try requireObject(item);
        // `key` names a category, not an occurrence. Only a vendor _id
        // identifies an event uniquely across overlapping pages.
        const id = try requireString(object, "_id");
        if (!validToken(id, max_event_id_len)) return error.InvalidResponse;
        const key = try optionalString(object, "key");
        if (key) |text| {
            if (!validToken(text, max_event_id_len)) return error.InvalidResponse;
        }
        const time = if (object.contains("time")) try requireInteger(object, "time") else null;
        if (time) |ms| {
            if (ms < 0) return error.InvalidResponse;
        }
        try appendUnique(events, &count, .{
            .id = id,
            .key = key orelse "",
            .time = time,
            .ap_mac = try optionalMac(object, "ap_mac"),
            .sw_mac = try optionalMac(object, "sw_mac"),
            .mac = try optionalMac(object, "mac"),
        });
    }
    std.mem.sort(Event, events[0..count], {}, Event.earlier);
    return .{ .items = events[0..count], .full = items.len == max_events };
}

// ---------------------------------------------------------------------------
// Embedded strict parsing and mapping tests.

fn makeArrayBody(allocator: std.mem.Allocator, element: []const u8, count: usize) ![]u8 {
    var result: std.ArrayList(u8) = .empty;
    errdefer result.deinit(allocator);
    try result.appendSlice(allocator, "{\"meta\":{\"rc\":\"ok\"},\"data\":[");
    for (0..count) |index| {
        if (index != 0) try result.appendSlice(allocator, ",");
        try result.appendSlice(allocator, element);
    }
    try result.appendSlice(allocator, "]}");
    return result.toOwnedSlice(allocator);
}

fn makeManyPortsBody(allocator: std.mem.Allocator, count: usize) ![]u8 {
    var result: std.ArrayList(u8) = .empty;
    errdefer result.deinit(allocator);
    try result.appendSlice(allocator, "{\"meta\":{\"rc\":\"ok\"},\"data\":[{\"mac\":\"02:11:22:33:44:03\",\"name\":\"Synthetic Switch\",\"model\":\"USW-Synthetic\",\"type\":\"usw\",\"state\":1,\"adopted\":true,\"upgrading\":false,\"port_table\":[");
    const element = "{\"port_idx\":1,\"enable\":true,\"up\":true,\"speed\":1000}";
    for (0..count) |index| {
        if (index != 0) try result.appendSlice(allocator, ",");
        try result.appendSlice(allocator, element);
    }
    try result.appendSlice(allocator, "]}]}");
    return result.toOwnedSlice(allocator);
}

fn expectParseFailure(comptime parser: anytype, arena: std.mem.Allocator, body: []const u8) !void {
    try std.testing.expectError(error.InvalidResponse, parser(arena, body));
}

test "request paths are fixed UDM-Pro read-only GET keys" {
    try std.testing.expectEqualStrings("GET /proxy/network/api/s/default/stat/device", request_devices);
    try std.testing.expectEqualStrings("GET /proxy/network/api/s/default/stat/health", request_health);
    try std.testing.expectEqualStrings("GET /proxy/network/api/s/default/stat/sta", request_clients);
    try std.testing.expectEqualStrings("GET /proxy/network/api/s/default/stat/event?_limit=100&_sort=-time", request_events);
    try std.testing.expectEqualStrings(request_events ++ "&_start=100", request_older_events);
    for ([_][]const u8{ request_devices, request_health, request_clients, request_events, request_older_events }) |key| {
        try std.testing.expect(isAllowedGetKey(key));
    }
    for ([_][]const u8{
        "POST /proxy/network/api/s/default/stat/device",
        "PUT /proxy/network/api/s/default/stat/device",
        "DELETE /proxy/network/api/s/default/stat/sta",
        "GET /proxy/network/api/s/default/stat/event",
        "GET /proxy/network/api/s/default/stat/event?_limit=101&_sort=-time",
        request_events ++ "&_start=200",
        "GET /proxy/network/api/s/default/stat/device?x=1",
        "GET /proxy/network/api/s/default/cmd/devmgr",
    }) |key| {
        try std.testing.expect(!isAllowedGetKey(key));
    }
    try std.testing.expect(portAllowed(443));
    try std.testing.expect(portAllowed(8443));
    try std.testing.expect(!portAllowed(80));
    try std.testing.expect(!portAllowed(8444));
}

test "MAC and pin normalization are strict and stable" {
    const colon = normalizeMac("02:11:22:AA:BB:FF").?;
    const dash = normalizeMac("02-11-22-aa-bb-ff").?;
    const plain = normalizeMac("021122aabbff").?;
    try std.testing.expectEqualStrings("021122aabbff", &colon);
    try std.testing.expectEqualStrings("021122aabbff", &dash);
    try std.testing.expectEqualStrings("021122aabbff", &plain);
    for ([_][]const u8{ "", "021122aabb", "021122aabbff00", "02:11-22:aa:bb:ff", "02:11:22:aa:bb:fg", "021122aabbf_" }) |raw| {
        try std.testing.expect(normalizeMac(raw) == null);
    }
    const fx = @import("fixtures.zig");
    const pin = normalizePin(fx.certificate_sha256).?;
    try std.testing.expectEqualStrings(fx.certificate_sha256, &pin);
    var uppercase: [64]u8 = undefined;
    for (fx.certificate_sha256, 0..) |character, index| {
        uppercase[index] = if (character >= 'a' and character <= 'f') character - ('a' - 'A') else character;
    }
    const upper_pin = normalizePin(&uppercase).?;
    try std.testing.expectEqualStrings(fx.certificate_sha256, &upper_pin);
    var colonized: [96]u8 = undefined;
    var length: usize = 0;
    for (fx.certificate_sha256, 0..) |character, index| {
        if (index != 0 and (index % 2) == 0) {
            colonized[length] = ':';
            length += 1;
        }
        colonized[length] = if (character >= 'a' and character <= 'f') character - ('a' - 'A') else character;
        length += 1;
    }
    const colon_pin = normalizePin(colonized[0..length]).?;
    try std.testing.expectEqualStrings(fx.certificate_sha256, &colon_pin);
    try std.testing.expect(normalizePin("  \t\r\n" ++ fx.certificate_sha256 ++ " ") != null);
    for ([_][]const u8{ "", fx.certificate_sha256[0..63], fx.certificate_sha256 ++ "0", "not-a-pin" }) |raw| {
        try std.testing.expect(normalizePin(raw) == null);
    }
    try std.testing.expect(validPin(fx.certificate_sha256));
    try std.testing.expect(!validPin(&uppercase));
    const separator_overflow: [max_pin_input_bytes + 1]u8 = @splat(':');
    try std.testing.expect(normalizePin(&separator_overflow) == null);
    try std.testing.expect(validExternalId(fx.external_id));
    try std.testing.expect(!validExternalId("sha256:" ++ fx.certificate_sha256));
    try std.testing.expect(!validExternalId("invalid/id"));
}

test "API key and strict persisted pin settings validate closed schemas" {
    const fx = @import("fixtures.zig");
    try std.testing.expect(validApiKey(fx.api_key));
    try std.testing.expect(validApiKey("!"));
    try std.testing.expect(!validApiKey(""));
    try std.testing.expect(!validApiKey("has space"));
    try std.testing.expect(!validApiKey("line\nfeed"));
    try std.testing.expect(!validApiKey("tab\tkey"));
    const long_key: [513]u8 = @splat('A');
    try std.testing.expect(!validApiKey(&long_key));
    try std.testing.expect(validApiKey(long_key[0..512]));

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const parsed = try parsePinFromSettings(arena, fx.settings);
    try std.testing.expectEqualStrings(fx.certificate_sha256, parsed);
    const encoded = try encodeSettingsJson(arena, parsed);
    try std.testing.expectEqualStrings(fx.settings, encoded);
    const invalid = [_][]const u8{
        "",
        "{}",
        "[]",
        "{\"certificate_sha256\":\"" ++ fx.certificate_sha256 ++ "\",\"extra\":true}",
        "{\"certificate_sha256\":\"" ++ fx.certificate_sha256 ++ "\",\"certificate_sha256\":\"" ++ fx.certificate_sha256 ++ "\"}",
        "{\"certificate_sha256\":64}",
        "{\"certificate_sha256\":\"ABC\"}",
        "{\"certificate_sha256\":\"" ++ fx.certificate_sha256[0..63] ++ "\"}",
        "{",
    };
    for (invalid) |settings| {
        try std.testing.expectError(error.InvalidConfig, parsePinFromSettings(arena, settings));
    }
}

test "device parser classifies gateway AP switch other and sanitizes bounded names" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const devices = try parseDevices(arena_state.allocator(), fx.devices_json);
    try std.testing.expectEqual(@as(usize, 4), devices.items.len);
    try std.testing.expectEqual(DeviceKind.gateway, devices.items[0].kind);
    try std.testing.expectEqual(DeviceKind.access_point, devices.items[1].kind);
    try std.testing.expectEqual(DeviceKind.switch_device, devices.items[2].kind);
    try std.testing.expectEqual(DeviceKind.other, devices.items[3].kind);
    try std.testing.expectEqualStrings("021122334401", &devices.items[0].mac);
    try std.testing.expectEqualStrings("Synthetic Gateway", devices.items[0].name);
    try std.testing.expectEqualStrings("UDM-Pro", devices.items[0].model);
    try std.testing.expectEqual(@as(usize, 3), devices.items[2].ports.len);
    try std.testing.expectEqual(@as(u32, 1), devices.items[2].ports[0].index);
    try std.testing.expectEqual(@as(i64, 1000), devices.items[2].ports[0].speed_mbps);
    try std.testing.expectEqualStrings("Port 2", devices.items[2].ports[1].name);
    try std.testing.expectEqualStrings("online", deviceStatus(devices.items[0].adopted, devices.items[0].upgrading, devices.items[0].state));
    try std.testing.expectEqualStrings("offline", deviceStatus(devices.items[3].adopted, devices.items[3].upgrading, devices.items[3].state));
    try std.testing.expectEqualStrings("up", portState(true, true));
    try std.testing.expectEqualStrings("disabled", portState(false, true));
    try std.testing.expectEqualStrings("down", portState(true, false));

    const variants = try parseDevices(arena_state.allocator(), fx.devices_status_variants_json);
    try std.testing.expectEqualStrings("pending", deviceStatus(variants.items[0].adopted, variants.items[0].upgrading, variants.items[0].state));
    try std.testing.expectEqualStrings("upgrading", deviceStatus(variants.items[1].adopted, variants.items[1].upgrading, variants.items[1].state));
    try std.testing.expectEqualStrings("offline", deviceStatus(variants.items[2].adopted, variants.items[2].upgrading, variants.items[2].state));
    try std.testing.expectEqualStrings("online", deviceStatus(variants.items[3].adopted, variants.items[3].upgrading, variants.items[3].state));

    const out_of_order = try parseDevices(arena_state.allocator(), fx.devices_ports_out_of_order_json);
    try std.testing.expectEqual(@as(u32, 1), out_of_order.items[0].ports[0].index);
    try std.testing.expectEqual(@as(u32, 2), out_of_order.items[0].ports[1].index);
    try std.testing.expectEqualStrings("Port 2", out_of_order.items[0].ports[1].name);
    try std.testing.expectEqual(@as(u32, 3), out_of_order.items[0].ports[2].index);
    const control = try parseDevices(arena_state.allocator(), fx.devices_control_name_json);
    try std.testing.expectEqualStrings("Synthetic Camera", control.items[0].name);
}

test "gateway probe rejects missing ambiguous and malformed controller identities" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try std.testing.expectEqualStrings(fx.external_id, try parseIdentity(arena, fx.devices_json));
    try std.testing.expectEqualStrings(fx.external_id, (try parseDevices(arena, fx.devices_json)).gateway_id.?);
    for ([_][]const u8{
        fx.devices_ports_out_of_order_json,
        "{\"data\":[{\"type\":\"udm\"}]}",
        "{\"data\":[{\"type\":\"udm\",\"_id\":\"bad id\"}]}",
        "{\"data\":[{\"type\":\"udm\",\"_id\":[97]}]}",
        "{\"data\":[{\"type\":\"udm\",\"_id\":\"a\",\"_id\":\"b\"}]}",
        "{\"data\":[{\"type\":\"udm\",\"_id\":\"a\"},{\"type\":\"ugw\",\"_id\":\"b\"}]}",
        "{\"meta\":{\"rc\":\"error\"},\"data\":[{\"type\":\"udm\",\"_id\":\"a\"}]}",
    }) |body| try expectParseFailure(parseIdentity, arena, body);
}

test "documented lifecycle states do not invalidate the rest of the snapshot" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const devices = try parseDevices(arena_state.allocator(), fx.devices_lifecycle_json);
    const statuses = [_][]const u8{
        "offline", "online", "pending", "degraded", "upgrading", "pending",
        "degraded", "pending", "pending", "degraded", "degraded", "degraded",
    };
    for (devices.items, statuses, 0..) |device, expected, state| {
        try std.testing.expectEqual(@as(i64, @intCast(state)), device.state);
        try std.testing.expectEqualStrings(expected, deviceStatus(device.adopted, device.upgrading, device.state));
    }
}

test "device parser rejects malformed duplicate missing and range-invalid data" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const invalid = [_][]const u8{
        fx.devices_malformed_json,
        fx.devices_missing_data_json,
        fx.devices_duplicate_key_json,
        fx.devices_bad_mac_json,
        fx.devices_bad_state_json,
        fx.devices_missing_adopted_json,
        fx.devices_missing_model_json,
        fx.devices_duplicate_mac_json,
        fx.devices_duplicate_port_json,
        fx.devices_bad_port_speed_json,
        fx.devices_bad_port_index_json,
        "null",
        "{\"meta\":{\"rc\":\"error\"},\"data\":[]}",
        "{\"data\":{}}",
        "{\"data\":[{\"mac\":\"02:11:22:33:44:01\",\"model\":\"UDM-Pro\",\"state\":1,\"adopted\":true,\"upgrading\":false,\"type\":1}]}",
        "{\"data\":[{\"mac\":\"02:11:22:33:44:01\",\"model\":\"UDM-Pro\",\"state\":1,\"adopted\":true,\"upgrading\":false,\"port_table\":{}}]}",
    };
    for (invalid) |body| try expectParseFailure(parseDevices, arena, body);

    const too_many_devices = try makeArrayBody(std.testing.allocator,
        "{\"mac\":\"02:11:22:33:44:01\",\"model\":\"UDM-Pro\",\"state\":1,\"adopted\":true,\"upgrading\":false}", max_devices + 1);
    defer std.testing.allocator.free(too_many_devices);
    try expectParseFailure(parseDevices, arena, too_many_devices);
    const too_many_ports = try makeManyPortsBody(std.testing.allocator, max_ports_per_device + 1);
    defer std.testing.allocator.free(too_many_ports);
    try expectParseFailure(parseDevices, arena, too_many_ports);

    const oversized = try std.testing.allocator.alloc(u8, max_body_bytes + 1);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, ' ');
    try expectParseFailure(parseDevices, arena, oversized);
    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(std.testing.allocator);
    for (0..max_json_depth + 1) |_| try deep.append(std.testing.allocator, '[');
    for (0..max_json_depth + 1) |_| try deep.append(std.testing.allocator, ']');
    try expectParseFailure(parseDevices, arena, deep.items);
}

test "health parser maps WAN states and rejects invalid or ambiguous subsystems" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try std.testing.expectEqualStrings("up", (try parseHealth(arena, fx.health_json)).wan_status);
    try std.testing.expectEqualStrings("down", (try parseHealth(arena, fx.health_wan_error_json)).wan_status);
    try std.testing.expectEqualStrings("unknown", (try parseHealth(arena, fx.health_wan_unknown_json)).wan_status);
    try std.testing.expectEqualStrings("degraded", (try parseHealth(arena, fx.health_wan_degraded_json)).wan_status);
    for ([_][]const u8{ fx.health_missing_wan_json, fx.health_duplicate_wan_json, fx.health_duplicate_key_json, fx.health_malformed_json }) |body| {
        try expectParseFailure(parseHealth, arena, body);
    }
    const too_many = try makeArrayBody(std.testing.allocator, "{\"subsystem\":\"wan\",\"status\":\"ok\"}", max_health_entries + 1);
    defer std.testing.allocator.free(too_many);
    try expectParseFailure(parseHealth, arena, too_many);
}

test "client parser validates station identities and optional AP or switch MACs" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const clients = try parseClients(arena, fx.clients_json);
    try std.testing.expectEqual(@as(usize, 4), clients.items.len);
    const first_ap_mac = clients.items[0].ap_mac.?;
    const third_sw_mac = clients.items[2].sw_mac.?;
    try std.testing.expectEqualStrings("021122334402", &first_ap_mac);
    try std.testing.expectEqualStrings("021122334403", &third_sw_mac);
    try std.testing.expect(clients.items[3].ap_mac == null);
    try std.testing.expectEqual(@as(usize, 0), (try parseClients(arena, fx.clients_empty_json)).items.len);
    const nullable = "{\"data\":[{\"mac\":\"02:aa:bb:cc:dd:01\",\"ap_mac\":null,\"sw_mac\":null}]}";
    const nullable_client = (try parseClients(arena, nullable)).items[0];
    try std.testing.expect(nullable_client.ap_mac == null and nullable_client.sw_mac == null);
    for ([_][]const u8{ fx.clients_duplicate_key_json, fx.clients_missing_mac_json, fx.clients_bad_ap_mac_json, fx.clients_malformed_json }) |body| {
        try expectParseFailure(parseClients, arena, body);
    }
    const duplicate_mac = "{\"meta\":{\"rc\":\"ok\"},\"data\":[{\"mac\":\"02:aa:bb:cc:dd:01\"},{\"mac\":\"02:aa:bb:cc:dd:01\"}]}";
    try expectParseFailure(parseClients, arena, duplicate_mac);
    const too_many = try makeArrayBody(std.testing.allocator, "{\"mac\":\"02:aa:bb:cc:dd:01\"}", max_clients + 1);
    defer std.testing.allocator.free(too_many);
    try expectParseFailure(parseClients, arena, too_many);
}

test "events require unique occurrence IDs and sort by time then ID" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const events = try parseEvents(arena, fx.events_initial_json);
    try std.testing.expectEqual(@as(usize, 3), events.items.len);
    try std.testing.expectEqualStrings(fx.event_ap_id, events.items[0].id);
    try std.testing.expectEqualStrings(fx.event_switch_id, events.items[1].id);
    try std.testing.expectEqualStrings(fx.event_wan_id, events.items[2].id);
    const event_ap_mac = events.items[0].ap_mac.?;
    const event_sw_mac = events.items[1].sw_mac.?;
    try std.testing.expectEqualStrings("021122334402", &event_ap_mac);
    try std.testing.expectEqualStrings("021122334403", &event_sw_mac);
    const with_new = try parseEvents(arena, fx.events_with_new_json);
    try std.testing.expectEqual(@as(usize, 7), with_new.items.len);
    const sorted = try parseEvents(arena,
        \\{"data":[{"_id":"b","key":"EVT_GW_WAN","time":2},{"_id":"a","key":"EVT_GW_WAN","time":2},{"_id":"z","key":"EVT_GW_WAN","time":1}]}
    );
    try std.testing.expectEqualStrings("z", sorted.items[0].id);
    try std.testing.expectEqualStrings("a", sorted.items[1].id);
    try std.testing.expectEqualStrings("b", sorted.items[2].id);
    try expectParseFailure(parseEvents, arena, "{\"data\":[{\"key\":\"EVT_GW_WAN\",\"time\":1}]}");
    try expectParseFailure(parseEvents, arena, "{\"data\":[{\"_id\":\"a\",\"time\":1},{\"_id\":\"a\",\"time\":2}]}");
    try expectParseFailure(parseEvents, arena, "{\"data\":[{\"_id\":\"a\",\"key\":\"one\"},{\"_id\":\"a\",\"key\":\"two\"}]}");
    for ([_][]const u8{ fx.events_missing_id_json, fx.events_bad_mac_json, fx.events_duplicate_key_json, fx.events_malformed_json }) |body| {
        try expectParseFailure(parseEvents, arena, body);
    }
    const bad_time = "{\"data\":[{\"_id\":\"synthetic-event-0001\",\"time\":-1}]}";
    try expectParseFailure(parseEvents, arena, bad_time);
    const long_id: [129]u8 = @splat('x');
    const long_id_body = try std.fmt.allocPrint(std.testing.allocator, "{{\"data\":[{{\"_id\":\"{s}\"}}]}}", .{long_id[0..]});
    defer std.testing.allocator.free(long_id_body);
    try expectParseFailure(parseEvents, arena, long_id_body);
    const too_many = try makeArrayBody(std.testing.allocator, "{\"_id\":\"synthetic-event-0001\"}", max_events + 1);
    defer std.testing.allocator.free(too_many);
    try expectParseFailure(parseEvents, arena, too_many);
}
