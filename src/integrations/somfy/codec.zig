const std = @import("std");
const h = @import("home");
const fx = @import("fixtures.zig");

fn tokenOfLength(length: usize) []const u8 {
    var buffer: [1024]u8 = undefined;
    @memset(buffer[0..length], 'a');
    return buffer[0..length];
}

fn deviceByUrl(devices: []const Device, url: []const u8) ?Device {
    for (devices) |device| {
        if (std.mem.eql(u8, device.device_url, url)) return device;
    }
    return null;
}

test "somfy service type and developer-mode TXT metadata" {
    try std.testing.expect(isSomfyServiceType("_kizboxdev._tcp.local."));
    try std.testing.expect(isSomfyServiceType("_KIZBOXDEV._TCP.LOCAL."));
    try std.testing.expect(!isSomfyServiceType("_kizboxdev._tcp.local"));
    try std.testing.expect(!isSomfyServiceType("_hue._tcp.local."));

    try std.testing.expectEqualStrings(fx.gateway_id, extractGatewayId(fx.discovery_txt).?);
    try std.testing.expectEqualStrings(fx.gateway_id, extractGatewayId(fx.discovery_txt_duplicate).?);
    try std.testing.expectEqualStrings(fx.other_gateway_id, extractGatewayId(fx.discovery_txt_other_id).?);
    try std.testing.expect(extractGatewayId(fx.discovery_txt_missing_id) == null);
    try std.testing.expect(extractGatewayId(fx.discovery_txt_malformed) == null);
    try std.testing.expect(validGatewayId(fx.gateway_id));
    try std.testing.expect(validGatewayId("Tahoma-ABC_123.99"));
    try std.testing.expect(!validGatewayId(""));
    try std.testing.expect(!validGatewayId("gateway id"));
    try std.testing.expect(!validGatewayId("gateway/id"));
    try std.testing.expect(!validGatewayId("gateway?x"));
    try std.testing.expect(!validGatewayId("gateway\nid"));

    try std.testing.expectEqualStrings(fx.gateway_model_txt, extractModel(fx.discovery_txt).?);
    try std.testing.expect(extractModel(fx.discovery_txt_missing_model) == null);
    try std.testing.expect(extractDeveloperMode(fx.discovery_txt).?);
    try std.testing.expect(!extractDeveloperMode(fx.discovery_txt_developer_mode_off).?);
    try std.testing.expect(extractDeveloperMode(fx.discovery_txt_missing_dm) == null);
    try std.testing.expect(extractDeveloperMode(fx.discovery_txt_malformed) == null);

    try std.testing.expect(modelSupports("TaHoma"));
    try std.testing.expect(modelSupports("TaHomaSwitch"));
    try std.testing.expect(modelSupports("TaHoma Switch"));
    try std.testing.expect(modelSupports("Connexoon"));
    try std.testing.expect(modelSupports("Connexoon RTS"));
    try std.testing.expect(modelSupports("Kizbox"));
    try std.testing.expect(!modelSupports("OtherGateway"));
    try std.testing.expect(!modelSupports(""));
    try std.testing.expect(modelEquivalent("TaHomaSwitch", "TaHoma Switch"));
    try std.testing.expect(!modelEquivalent("TaHoma", "TaHoma Switch"));
}

test "developer token and endpoint policy validation" {
    try std.testing.expect(validCredential(fx.developer_token));
    try std.testing.expect(validCredential("0123456789ABCDEF"));
    try std.testing.expect(!validCredential(""));
    try std.testing.expect(!validCredential("short"));
    try std.testing.expect(!validCredential("tahoma dev token"));
    try std.testing.expect(!validCredential("token\nwith control"));
    try std.testing.expect(validCredential(tokenOfLength(512)));
    try std.testing.expect(!validCredential(tokenOfLength(513)));

    try std.testing.expect(validEndpoint("192.0.2.20"));
    try std.testing.expect(validEndpoint("10.0.0.5"));
    try std.testing.expect(validEndpoint("172.16.4.2"));
    try std.testing.expect(validEndpoint("2001:db8::10"));
    try std.testing.expect(validEndpoint("fe80::1%eth0"));
    try std.testing.expect(validEndpoint("tahoma-gateway.local"));
    try std.testing.expect(validEndpoint("kizbox"));
    try std.testing.expect(!validEndpoint("127.0.0.1"));
    try std.testing.expect(!validEndpoint("localhost"));
    try std.testing.expect(!validEndpoint("169.254.169.254"));
    try std.testing.expect(!validEndpoint("8.8.8.8"));
    try std.testing.expect(!validEndpoint("224.0.0.1"));
    try std.testing.expect(!validEndpoint("0.0.0.0"));
    try std.testing.expect(!validEndpoint("::1"));
    try std.testing.expect(!validEndpoint("ff02::1"));
    try std.testing.expect(!validEndpoint("192.0.2.20:8443"));
    try std.testing.expect(!validEndpoint("http" ++ ":" ++ "//192.0.2.20"));
    try std.testing.expect(!validEndpoint("file" ++ ":" ++ "///etc/passwd"));
    try std.testing.expect(!validEndpoint("/tmp/socket"));
    try std.testing.expect(!validEndpoint("example.com"));
    try std.testing.expect(!validEndpoint("user@192.0.2.20"));

    try std.testing.expect(portAllowed(null));
    try std.testing.expect(portAllowed(443));
    try std.testing.expect(portAllowed(8443));
    try std.testing.expect(!portAllowed(80));
    try std.testing.expect(!portAllowed(8080));
    try std.testing.expect(!portAllowed(1));
    try std.testing.expect(!portAllowed(0));
}

test "gateway info parsing requires identity and developer mode" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var info = try parseGatewayInfo(arena, fx.gateway_info);
    try std.testing.expectEqualStrings(fx.gateway_id, info.gateway_id);
    try std.testing.expectEqualStrings(fx.gateway_model, info.model);
    try std.testing.expectEqualStrings(fx.firmware, info.firmware);
    try std.testing.expect(info.developer_mode);

    info = try parseGatewayInfo(arena, fx.gateway_info_developer_mode_off);
    try std.testing.expect(!info.developer_mode);
    info = try parseGatewayInfo(arena, "{\"gateway_id\":\"tahoma-fixture-001\",\"model\":\"TaHoma\",\"developerMode\":false}");
    try std.testing.expect(!info.developer_mode);

    try std.testing.expectError(error.InvalidResponse, parseGatewayInfo(arena, fx.gateway_info_missing_developer_mode));
    try std.testing.expectError(error.InvalidResponse, parseGatewayInfo(arena, fx.gateway_info_duplicate_id));
    try std.testing.expectError(error.InvalidResponse, parseGatewayInfo(arena, fx.gateway_info_malformed));
    try std.testing.expectError(error.InvalidResponse, parseGatewayInfo(arena, "{}"));
    try std.testing.expectError(error.InvalidResponse, parseGatewayInfo(arena, "{\"gatewayId\":\"\",\"model\":\"TaHoma\",\"developerMode\":true}"));
}

test "parseDevices maps covers and rejects malformed payloads" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const devices = try parseDevices(arena, fx.devices_initial);
    try std.testing.expectEqual(@as(usize, 3), devices.len);

    const io_cover = deviceByUrl(devices, fx.io_cover_url).?;
    try std.testing.expect(io_cover.is_cover);
    try std.testing.expect(!io_cover.is_rts);
    try std.testing.expect(io_cover.has_feedback);
    try std.testing.expectEqual(@as(?i64, 70), io_cover.position);
    try std.testing.expectEqualStrings("Living room shutter", io_cover.label);

    const rts_cover = deviceByUrl(devices, fx.rts_cover_url).?;
    try std.testing.expect(rts_cover.is_cover);
    try std.testing.expect(rts_cover.is_rts);
    try std.testing.expect(!rts_cover.has_feedback);
    try std.testing.expect(rts_cover.position == null);

    const light = deviceByUrl(devices, fx.light_url).?;
    try std.testing.expect(!light.is_cover);

    const only_lights = try parseDevices(arena, fx.devices_only_light);
    try std.testing.expectEqual(@as(usize, 1), only_lights.len);
    try std.testing.expect(!only_lights[0].is_cover);

    const with_second = try parseDevices(arena, fx.devices_with_second_cover);
    try std.testing.expectEqual(@as(usize, 4), with_second.len);
    const second = deviceByUrl(with_second, fx.second_io_cover_url).?;
    try std.testing.expect(second.is_cover);
    try std.testing.expect(second.has_feedback);
    try std.testing.expectEqual(@as(?i64, 25), second.position);

    try std.testing.expectError(error.InvalidResponse, parseDevices(arena, fx.devices_malformed_not_json));
    try std.testing.expectError(error.InvalidResponse, parseDevices(arena, fx.devices_malformed_root_object));
    try std.testing.expectError(error.InvalidResponse, parseDevices(arena, fx.devices_malformed_duplicate));
    try std.testing.expectError(error.InvalidResponse, parseDevices(arena, fx.devices_malformed_bad_url));
    try std.testing.expectError(error.InvalidResponse, parseDevices(arena, fx.devices_malformed_state_range));
    try std.testing.expectError(error.InvalidResponse, parseDevices(arena, fx.devices_malformed_state_type));
    try std.testing.expectError(error.InvalidResponse, parseDevices(arena, fx.devices_missing_url));
}

test "parseStates validates position feedback values" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var states = try parseStates(arena, fx.states_io_initial);
    try std.testing.expectEqual(@as(usize, 2), states.len);
    try std.testing.expectEqual(@as(?i64, 70), try positionFromStates(states));

    states = try parseStates(arena, fx.states_io_position_25);
    try std.testing.expectEqual(@as(?i64, 25), try positionFromStates(states));

    states = try parseStates(arena, fx.states_io_target_only);
    try std.testing.expect(try positionFromStates(states) == null);

    states = try parseStates(arena, fx.states_io_unknown_then_position);
    try std.testing.expectEqual(@as(usize, 2), states.len);
    try std.testing.expectEqual(@as(?i64, 70), try positionFromStates(states));

    states = try parseStates(arena, fx.states_empty);
    try std.testing.expectEqual(@as(usize, 0), states.len);
    try std.testing.expect(try positionFromStates(states) == null);

    try std.testing.expectError(error.InvalidResponse, parseStates(arena, fx.states_malformed_not_json));
    try std.testing.expectError(error.InvalidResponse, parseStates(arena, fx.states_malformed_value));
    try std.testing.expectError(error.InvalidResponse, parseStates(arena, fx.states_out_of_range));
    try std.testing.expectError(error.InvalidResponse, parseStates(arena, fx.states_duplicate));
}

test "device URLs encode safely for request keys" {
    var buffer: [768]u8 = undefined;
    try std.testing.expectEqualStrings(fx.io_cover_encoded, try encodeDeviceUrl(&buffer, fx.io_cover_url));
    try std.testing.expectEqualStrings(fx.rts_cover_encoded, try encodeDeviceUrl(&buffer, fx.rts_cover_url));
    try std.testing.expectEqualStrings(fx.second_io_cover_encoded, try encodeDeviceUrl(&buffer, fx.second_io_cover_url));

    try std.testing.expect(validDeviceUrl(fx.io_cover_url));
    try std.testing.expect(validDeviceUrl(fx.rts_cover_url));
    try std.testing.expect(!validDeviceUrl(""));
    try std.testing.expect(!validDeviceUrl("io:1000001"));
    try std.testing.expect(!validDeviceUrl("io://"));
    try std.testing.expect(!validDeviceUrl("io://1234/one two"));
    try std.testing.expect(!validDeviceUrl("io://1234/one?two"));
    try std.testing.expect(!validDeviceUrl("io://1234/one#two"));
    try std.testing.expect(!validDeviceUrl("io://1234/one\n"));

    var small: [8]u8 = undefined;
    try std.testing.expectError(error.InvalidConfig, encodeDeviceUrl(&small, fx.io_cover_url));
}

test "listener registration parsing accepts IDs and bounded TTLs" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var listener = try parseListenerRegistration(arena, fx.listener_register);
    try std.testing.expectEqualStrings("listener-1", listener.id);
    try std.testing.expect(listener.ttl_ms == null);

    listener = try parseListenerRegistration(arena, fx.listener_register_short_ttl);
    try std.testing.expectEqualStrings("listener-short", listener.id);
    try std.testing.expectEqual(@as(?u64, 5000), listener.ttl_ms);

    try std.testing.expectError(error.InvalidResponse, parseListenerRegistration(arena, fx.listener_register_malformed));
    try std.testing.expectError(error.InvalidResponse, parseListenerRegistration(arena, fx.listener_register_missing_id));
    try std.testing.expectError(error.InvalidResponse, parseListenerRegistration(arena, "{\"id\":\"bad id\"}"));
    try std.testing.expectError(error.InvalidResponse, parseListenerRegistration(arena, "{\"id\":\"listener-1\",\"expiresInMs\":90000000}"));
}

test "event parsing tolerates malformed items and supports state shapes" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var parsed = try parseEvents(arena, fx.events_state_update_io);
    try std.testing.expectEqual(@as(usize, 0), parsed.skipped);
    try std.testing.expectEqual(@as(usize, 1), parsed.events.len);
    try std.testing.expectEqual(EventKind.state_update, parsed.events[0].kind);
    try std.testing.expectEqualStrings("evt-io-1", parsed.events[0].id);
    try std.testing.expectEqualStrings(fx.io_cover_url, parsed.events[0].device_url);
    try std.testing.expectEqual(@as(usize, 1), parsed.events[0].states.len);

    parsed = try parseEvents(arena, fx.events_state_update_rts);
    try std.testing.expectEqual(EventKind.state_update, parsed.events[0].kind);

    parsed = try parseEvents(arena, fx.events_state_update_unknown_device);
    try std.testing.expectEqualStrings(fx.unknown_device_url, parsed.events[0].device_url);

    parsed = try parseEvents(arena, fx.events_state_update_data_shape);
    try std.testing.expectEqual(@as(usize, 1), parsed.events[0].states.len);

    parsed = try parseEvents(arena, fx.events_device_added);
    try std.testing.expectEqual(EventKind.device_added, parsed.events[0].kind);

    parsed = try parseEvents(arena, fx.events_device_removed);
    try std.testing.expectEqual(EventKind.device_removed, parsed.events[0].kind);

    parsed = try parseEvents(arena, fx.events_mixed_malformed);
    try std.testing.expectEqual(@as(usize, 1), parsed.skipped);
    try std.testing.expectEqual(@as(usize, 1), parsed.events.len);
    try std.testing.expectEqualStrings("evt-io-mixed", parsed.events[0].id);

    parsed = try parseEvents(arena, fx.events_invalid_position);
    try std.testing.expectEqual(@as(usize, 1), parsed.skipped);
    try std.testing.expectEqual(@as(usize, 0), parsed.events.len);

    parsed = try parseEvents(arena, fx.events_duplicate_id_batch);
    try std.testing.expectEqual(@as(usize, 2), parsed.events.len);

    try std.testing.expectError(error.InvalidResponse, parseEvents(arena, fx.events_malformed_not_json));
    try std.testing.expectError(error.InvalidResponse, parseEvents(arena, fx.events_malformed_outer));
}

test "commands encode absolute cover requests only" {
    var buffer: [256]u8 = undefined;
    try std.testing.expectEqualStrings(
        "{\"actions\":[{\"commands\":[{\"name\":\"setClosure\",\"parameters\":[30]}]}]}",
        try encodeCommand(&buffer, .cover_position, .{ .integer = 70 }),
    );
    try std.testing.expectEqualStrings(
        "{\"actions\":[{\"commands\":[{\"name\":\"setClosure\",\"parameters\":[100]}]}]}",
        try encodeCommand(&buffer, .cover_position, .{ .integer = 0 }),
    );
    try std.testing.expectEqualStrings(
        "{\"actions\":[{\"commands\":[{\"name\":\"open\",\"parameters\":[]}]}]}",
        try encodeCommand(&buffer, .cover_action, .{ .symbol = "open" }),
    );
    try std.testing.expectEqualStrings(
        "{\"actions\":[{\"commands\":[{\"name\":\"close\",\"parameters\":[]}]}]}",
        try encodeCommand(&buffer, .cover_action, .{ .symbol = "close" }),
    );
    try std.testing.expectEqualStrings(
        "{\"actions\":[{\"commands\":[{\"name\":\"stop\",\"parameters\":[]}]}]}",
        try encodeCommand(&buffer, .cover_action, .{ .symbol = "stop" }),
    );

    try std.testing.expectError(error.InvalidConfig, encodeCommand(&buffer, .cover_position, .{ .integer = 101 }));
    try std.testing.expectError(error.InvalidConfig, encodeCommand(&buffer, .cover_position, .{ .integer = -1 }));
    try std.testing.expectError(error.InvalidConfig, encodeCommand(&buffer, .cover_position, .{ .boolean = true }));
    try std.testing.expectError(error.InvalidConfig, encodeCommand(&buffer, .cover_action, .{ .symbol = "sideways" }));
    try std.testing.expectError(error.InvalidConfig, encodeCommand(&buffer, .cover_action, .{ .integer = 1 }));
    try std.testing.expectError(error.Unsupported, encodeCommand(&buffer, .power, .{ .boolean = true }));
}

test "command responses classify acceptance and rejection" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try std.testing.expect(writeAccepted("", arena));
    try std.testing.expect(writeAccepted(fx.command_success, arena));
    try std.testing.expect(writeAccepted(fx.command_in_progress, arena));
    try std.testing.expect(writeAccepted(fx.command_malformed, arena));
    try std.testing.expect(!writeAccepted(fx.command_failed, arena));
    try std.testing.expect(!writeAccepted(fx.command_error, arena));
    try std.testing.expect(!writeAccepted("{\"errors\":[{\"code\":\"denied\"}]}", arena));
    try std.testing.expect(!writeAccepted("{\"state\":\"FAILED\"}", arena));
    try std.testing.expect(!writeAccepted("{\"success\":false}", arena));
    try std.testing.expect(writeAuthFailure("{\"error\":\"invalid_token\"}", arena));
    try std.testing.expect(writeAuthFailure("{\"message\":\"Token has expired\"}", arena));
    try std.testing.expect(writeAuthFailure("{\"errorCode\":\"UNAUTHORIZED\"}", arena));
    try std.testing.expect(!writeAuthFailure("{\"message\":\"Unauthorized to close this cover\"}", arena));
    try std.testing.expect(!writeAuthFailure("{\"error\":\"FORBIDDEN\",\"device\":\"invalid_token\"}", arena));
    try std.testing.expect(!writeAuthFailure("{\"error\":\"invalid_token\"", arena));
}

pub const max_body_bytes: usize = 256 * 1024;
pub const max_gateway_id_len: usize = 128;
pub const max_name_len: usize = 128;
pub const max_controllable_name_len: usize = 160;
pub const max_device_url_len: usize = 192;
pub const max_listener_id_len: usize = 128;
pub const max_listener_ttl_ms: u64 = 86_400_000;
pub const max_devices: usize = 512;
pub const max_states: usize = 256;
pub const max_events: usize = 1024;

pub const ParseError = error{ InvalidResponse, OutOfMemory };

pub const State = struct {
    name: []const u8,
    value: std.json.Value,
};

pub const GatewayInfo = struct {
    gateway_id: []const u8,
    model: []const u8,
    firmware: []const u8 = "",
    developer_mode: bool,
};

pub const ListenerRegistration = struct {
    id: []const u8,
    ttl_ms: ?u64 = null,
};

pub const Device = struct {
    device_url: []const u8,
    label: []const u8 = "",
    ui_class: []const u8 = "",
    controllable_name: []const u8 = "",
    oid: []const u8 = "",
    available: bool = true,
    is_rts: bool = false,
    is_cover: bool = false,
    has_feedback: bool = false,
    position: ?i64 = null,
};

pub const EventKind = enum {
    state_update,
    device_added,
    device_removed,
    other,
};

pub const Event = struct {
    id: []const u8 = "",
    kind: EventKind = .other,
    device_url: []const u8 = "",
    states: []const State = &.{},
};

pub const ParsedEvents = struct {
    events: []const Event = &.{},
    skipped: usize = 0,
};

pub fn isSomfyServiceType(value: []const u8) bool {
    return std.ascii.eqlIgnoreCase(value, "_kizboxdev._tcp.local.");
}

fn isAttributeDelimiter(char: u8) bool {
    return switch (char) {
        0, ' ', '\t', '\r', '\n', ';', ',', '&', '"', '\'', '{', '}', '[', ']', ')', '(' => true,
        else => false,
    };
}

/// Extracts one TXT/JSON attribute from `key=value` pairs or a JSON object.
/// Pure and allocation-free so discovery matching can call it.
pub fn findAttribute(attributes: []const u8, key: []const u8) ?[]const u8 {
    if (attributes.len == 0 or key.len == 0) return null;

    var search_index: usize = 0;
    while (std.mem.findScalarPos(u8, attributes, search_index, '"')) |key_quote| {
        const key_start = key_quote + 1;
        if (key_start + key.len >= attributes.len) break;
        if (!std.mem.eql(u8, attributes[key_start .. key_start + key.len], key)) {
            search_index = key_quote + 1;
            continue;
        }
        var cursor = key_start + key.len;
        if (cursor >= attributes.len or attributes[cursor] != '"') {
            search_index = key_quote + 1;
            continue;
        }
        cursor += 1;
        while (cursor < attributes.len and (attributes[cursor] == ' ' or attributes[cursor] == '\t')) cursor += 1;
        if (cursor >= attributes.len or (attributes[cursor] != ':' and attributes[cursor] != '=')) {
            search_index = key_quote + 1;
            continue;
        }
        cursor += 1;
        while (cursor < attributes.len and (attributes[cursor] == ' ' or attributes[cursor] == '\t')) cursor += 1;
        if (cursor >= attributes.len) return null;
        if (attributes[cursor] == '"') {
            cursor += 1;
            const value_start = cursor;
            while (cursor < attributes.len and attributes[cursor] != '"') {
                if (attributes[cursor] == '\\' or attributes[cursor] == '\n' or attributes[cursor] == '\r') return null;
                cursor += 1;
            }
            if (cursor < attributes.len and attributes[cursor] == '"') return attributes[value_start..cursor];
            return null;
        }
        const value_start = cursor;
        while (cursor < attributes.len and !isAttributeDelimiter(attributes[cursor])) cursor += 1;
        return attributes[value_start..cursor];
    }

    var index: usize = 0;
    while (index < attributes.len) {
        while (index < attributes.len and isAttributeDelimiter(attributes[index])) index += 1;
        if (index >= attributes.len) break;
        const start = index;
        while (index < attributes.len and !isAttributeDelimiter(attributes[index])) index += 1;
        const token = attributes[start..index];
        if (token.len > key.len and std.mem.startsWith(u8, token, key) and token[key.len] == '=') {
            const value = token[key.len + 1 ..];
            if (value.len != 0) return value;
            return null;
        }
    }
    return null;
}

fn firstValidAttribute(attributes: []const u8, keys: []const []const u8, valid: *const fn ([]const u8) bool) ?[]const u8 {
    for (keys) |key| {
        if (findAttribute(attributes, key)) |value| {
            if (valid(value)) return value;
        }
    }
    return null;
}

pub fn validGatewayId(value: []const u8) bool {
    if (value.len == 0 or value.len > max_gateway_id_len) return false;
    for (value) |char| {
        const ok = (char >= 'a' and char <= 'z') or
            (char >= 'A' and char <= 'Z') or
            (char >= '0' and char <= '9') or
            char == '-' or char == '_' or char == '.' or char == ':';
        if (!ok) return false;
    }
    return true;
}

pub fn extractGatewayId(attributes: []const u8) ?[]const u8 {
    const keys = [_][]const u8{ "gatewayid", "gateway_id", "gatewayId", "gateway" };
    return firstValidAttribute(attributes, &keys, validGatewayId);
}

fn validModelText(value: []const u8) bool {
    if (value.len == 0 or value.len > 64) return false;
    for (value) |char| {
        if (char < 0x21 or char >= 0x7f) return false;
    }
    return true;
}

pub fn extractModel(attributes: []const u8) ?[]const u8 {
    const keys = [_][]const u8{ "model", "gatewaymodel", "gatewayModel", "modelid" };
    return firstValidAttribute(attributes, &keys, validModelText);
}

fn parseBoolText(text: []const u8) ?bool {
    if (std.ascii.eqlIgnoreCase(text, "1") or
        std.ascii.eqlIgnoreCase(text, "true") or
        std.ascii.eqlIgnoreCase(text, "yes") or
        std.ascii.eqlIgnoreCase(text, "on")) return true;
    if (std.ascii.eqlIgnoreCase(text, "0") or
        std.ascii.eqlIgnoreCase(text, "false") or
        std.ascii.eqlIgnoreCase(text, "no") or
        std.ascii.eqlIgnoreCase(text, "off")) return false;
    return null;
}

pub fn extractDeveloperMode(attributes: []const u8) ?bool {
    const keys = [_][]const u8{ "dm", "developer_mode", "developerMode", "developermode" };
    for (keys) |key| {
        if (findAttribute(attributes, key)) |value| {
            if (parseBoolText(value)) |enabled| return enabled;
            return null;
        }
    }
    return null;
}

fn modelKey(value: []const u8, out: []u8) ?[]const u8 {
    var length: usize = 0;
    for (value) |char| {
        if (char == ' ' or char == '-' or char == '_') continue;
        if (length >= out.len) return null;
        out[length] = std.ascii.toLower(char);
        length += 1;
    }
    return out[0..length];
}

pub fn modelSupports(value: []const u8) bool {
    var buffer: [64]u8 = undefined;
    const normalized = modelKey(value, &buffer) orelse return false;
    const supported = [_][]const u8{
        "tahoma",
        "tahomaswitch",
        "tahomaclassic",
        "tahomaplus",
        "connexoon",
        "connexoonrts",
        "kizbox",
    };
    for (supported) |candidate| {
        if (std.mem.eql(u8, normalized, candidate)) return true;
    }
    return false;
}

pub fn modelEquivalent(a: []const u8, b: []const u8) bool {
    var left_buf: [64]u8 = undefined;
    var right_buf: [64]u8 = undefined;
    const left = modelKey(a, &left_buf) orelse return false;
    const right = modelKey(b, &right_buf) orelse return false;
    return std.mem.eql(u8, left, right);
}

pub fn validCredential(value: []const u8) bool {
    if (value.len < 8 or value.len > 512) return false;
    for (value) |char| {
        if (char <= 0x20 or char >= 0x7f) return false;
    }
    return true;
}

/// Validates a host (no URL scheme, path, userinfo or port) for a LAN driver.
/// Loopback, unspecified, multicast and link-local metadata endpoints are
/// rejected. Private LAN ranges and documentation ranges are allowed.
pub fn validEndpoint(raw: []const u8) bool {
    if (raw.len == 0 or raw.len > 253) return false;
    if (std.mem.find(u8, raw, "://") != null) return false;
    if (std.ascii.startsWithIgnoreCase(raw, "file:")) return false;
    for (raw) |char| {
        if (char <= 0x20 or char >= 0x7f) return false;
        const forbidden = char == '/' or char == '\\' or char == '?' or char == '#' or char == '@' or
            char == '[' or char == ']';
        if (forbidden) return false;
    }
    if (std.ascii.eqlIgnoreCase(raw, "localhost")) return false;

    if (std.mem.findScalar(u8, raw, ':')) |_| {
        var address_text = raw;
        if (std.mem.findScalar(u8, raw, '%')) |zone| {
            if (zone == 0 or zone + 1 >= raw.len) return false;
            const zone_part = raw[zone + 1 ..];
            for (zone_part) |char| {
                if (!((char >= 'a' and char <= 'z') or (char >= 'A' and char <= 'Z') or
                    (char >= '0' and char <= '9') or char == '_' or char == '-'))
                {
                    return false;
                }
            }
            address_text = raw[0..zone];
        }
        const ip6 = std.Io.net.Ip6Address.parse(address_text, 0) catch return false;
        if (ip6.isLoopBack() or ip6.isMultiCast()) return false;
        var all_zero = true;
        for (ip6.bytes) |byte| {
            if (byte != 0) all_zero = false;
        }
        if (all_zero) return false;
        if (isIp4MappedMetadata(ip6.bytes)) return false;
        if (isIp4MappedAllowed(ip6.bytes)) return true;
        if (isIp6Metadata(ip6.bytes)) return false;
        const bytes = ip6.bytes;
        if (ip6.isLinkLocal()) return true;
        if ((bytes[0] & 0xfe) == 0xfc) return true;
        const docs_prefix = [_]u8{ 0x20, 0x01, 0x0d, 0xb8 };
        if (std.mem.eql(u8, bytes[0..4], &docs_prefix)) return true;
        return false;
    }

    if (std.Io.net.Ip4Address.parse(raw, 0)) |ip4| {
        const b = ip4.bytes;
        if (b[0] == 0 or b[0] == 127) return false;
        if (b[0] >= 224 and b[0] <= 239) return false;
        if (b[0] == 255 and b[1] == 255 and b[2] == 255 and b[3] == 255) return false;
        if (b[0] == 169 and b[1] == 254 and b[2] == 169 and b[3] == 254) return false;
        if (isPublicIp4(b)) return false;
        return true;
    } else |_| {}

    if (!validHostname(raw)) return false;
    if (std.mem.findScalarLast(u8, raw, '.')) |dot| {
        const suffix = raw[dot..];
        if (!(std.ascii.eqlIgnoreCase(suffix, ".local") or
            std.ascii.eqlIgnoreCase(suffix, ".lan") or
            std.ascii.eqlIgnoreCase(suffix, ".home")))
        {
            return false;
        }
    }
    return true;
}

fn isIp4MappedMetadata(bytes: [16]u8) bool {
    const mapped_prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (!std.mem.eql(u8, bytes[0..12], &mapped_prefix)) return false;
    return isPublicIp4(bytes[12..16].*);
}

fn isIp4MappedAllowed(bytes: [16]u8) bool {
    const mapped_prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (!std.mem.eql(u8, bytes[0..12], &mapped_prefix)) return false;
    const ip4_bytes = bytes[12..16].*;
    if (ip4_bytes[0] == 127 or ip4_bytes[0] == 0 or ip4_bytes[0] >= 224) return false;
    if (ip4_bytes[0] == 169 and ip4_bytes[1] == 254 and ip4_bytes[2] == 169 and ip4_bytes[3] == 254) return false;
    return !isPublicIp4(ip4_bytes);
}

fn isIp6Metadata(bytes: [16]u8) bool {
    const metadata = [_]u8{ 0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 };
    return std.mem.eql(u8, &bytes, &metadata);
}

fn isPublicIp4(bytes: [4]u8) bool {
    if (bytes[0] == 10) return false;
    if (bytes[0] == 172 and bytes[1] >= 16 and bytes[1] <= 31) return false;
    if (bytes[0] == 192 and bytes[1] == 168) return false;
    if (bytes[0] == 100 and bytes[1] >= 64 and bytes[1] <= 127) return false;
    if (bytes[0] == 192 and bytes[1] == 0 and bytes[2] == 2) return false;
    if (bytes[0] == 198 and bytes[1] == 51 and bytes[2] == 100) return false;
    if (bytes[0] == 203 and bytes[1] == 0 and bytes[2] == 113) return false;
    if (bytes[0] == 169 and bytes[1] == 254) return false;
    return bytes[0] != 0 and bytes[0] < 240;
}

fn validHostname(raw: []const u8) bool {
    if (raw.len == 0 or raw.len > 253) return false;
    for (raw) |char| {
        const ok = (char >= 'a' and char <= 'z') or (char >= 'A' and char <= 'Z') or
            (char >= '0' and char <= '9') or char == '-' or char == '.';
        if (!ok) return false;
    }
    if (raw[0] == '-' or raw[0] == '.' or raw[raw.len - 1] == '-' or raw[raw.len - 1] == '.') return false;
    if (std.mem.find(u8, raw, "..") != null) return false;
    return true;
}

pub fn portAllowed(port: ?u16) bool {
    return port == null or port.? == 443 or port.? == 8443;
}

pub fn validDeviceUrl(value: []const u8) bool {
    if (value.len == 0 or value.len > max_device_url_len) return false;
    const separator = std.mem.find(u8, value, "://") orelse return false;
    if (separator == 0) return false;
    if (!validUrlScheme(value[0..separator])) return false;
    const path = value[separator + 3 ..];
    if (path.len == 0) return false;
    for (path) |char| {
        if (char <= 0x20 or char >= 0x7f) return false;
        const forbidden = char == '"' or char == '\'' or char == '\\' or char == '?' or char == '#';
        if (forbidden) return false;
    }
    return true;
}

fn validUrlScheme(value: []const u8) bool {
    if (value.len == 0 or value.len > 16) return false;
    if (!((value[0] >= 'a' and value[0] <= 'z') or (value[0] >= 'A' and value[0] <= 'Z'))) return false;
    for (value[1..]) |char| {
        const ok = (char >= 'a' and char <= 'z') or
            (char >= 'A' and char <= 'Z') or
            (char >= '0' and char <= '9') or
            char == '+' or char == '.' or char == '-';
        if (!ok) return false;
    }
    return true;
}

pub fn validListenerId(value: []const u8) bool {
    if (value.len == 0 or value.len > max_listener_id_len) return false;
    for (value) |char| {
        const ok = (char >= 'a' and char <= 'z') or
            (char >= 'A' and char <= 'Z') or
            (char >= '0' and char <= '9') or
            char == '-' or char == '_' or char == '.' or char == ':';
        if (!ok) return false;
    }
    return true;
}

fn isUnreserved(char: u8) bool {
    return (char >= 'a' and char <= 'z') or
        (char >= 'A' and char <= 'Z') or
        (char >= '0' and char <= '9') or
        char == '-' or char == '.' or char == '_' or char == '~';
}

pub fn encodeDeviceUrl(scratch: []u8, raw: []const u8) error{InvalidConfig}![]const u8 {
    if (!validDeviceUrl(raw)) return error.InvalidConfig;
    var out_len: usize = 0;
    for (raw) |char| {
        if (isUnreserved(char)) {
            if (out_len + 1 > scratch.len) return error.InvalidConfig;
            scratch[out_len] = char;
            out_len += 1;
        } else {
            if (out_len + 3 > scratch.len) return error.InvalidConfig;
            scratch[out_len] = '%';
            scratch[out_len + 1] = upperHex(char >> 4);
            scratch[out_len + 2] = upperHex(char & 0x0f);
            out_len += 3;
        }
    }
    return scratch[0..out_len];
}

fn upperHex(nibble: u8) u8 {
    return switch (nibble) {
        0...9 => '0' + nibble,
        else => 'A' + (nibble - 10),
    };
}

fn parseJson(arena: std.mem.Allocator, body: []const u8) ParseError!std.json.Value {
    if (body.len == 0 or body.len > max_body_bytes) return error.InvalidResponse;
    return std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 64 * 1024,
        .parse_numbers = true,
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidResponse,
    };
}

fn asObject(value: std.json.Value) ParseError!std.json.ObjectMap {
    return switch (value) {
        .object => |object| object,
        else => error.InvalidResponse,
    };
}

fn asArray(value: std.json.Value) ParseError![]std.json.Value {
    return switch (value) {
        .array => |array| array.items,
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

fn requiredString(object: std.json.ObjectMap, name: []const u8) ParseError![]const u8 {
    const value = object.get(name) orelse return error.InvalidResponse;
    return switch (value) {
        .string => |text| text,
        else => error.InvalidResponse,
    };
}

fn optionalBool(object: std.json.ObjectMap, name: []const u8) ParseError!?bool {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .bool => |flag| flag,
        .null => null,
        else => error.InvalidResponse,
    };
}

fn checkBoundedString(text: []const u8, max_len: usize, allow_space: bool) bool {
    if (text.len == 0 or text.len > max_len) return false;
    for (text) |char| {
        if (char < 0x20 or char >= 0x7f) return false;
        if (!allow_space and char == ' ') return false;
    }
    return true;
}

fn validOptionalText(text: []const u8, max_len: usize, allow_space: bool) bool {
    if (text.len > max_len) return false;
    for (text) |char| {
        if (char < 0x20 or char >= 0x7f) return false;
        if (!allow_space and char == ' ') return false;
    }
    return true;
}

fn numberToRoundedInt(value: std.json.Value, min: i64, max: i64) ParseError!i64 {
    var number: f64 = undefined;
    switch (value) {
        .integer => |int| {
            if (int < min or int > max) return error.InvalidResponse;
            return int;
        },
        .float => |float| number = float,
        .number_string => return error.InvalidResponse,
        else => return error.InvalidResponse,
    }
    if (!std.math.isFinite(number)) return error.InvalidResponse;
    const min_float: f64 = @floatFromInt(min);
    const max_float: f64 = @floatFromInt(max);
    if (number < min_float or number > max_float) return error.InvalidResponse;
    return @intFromFloat(@round(number));
}

fn numberToRoundedU64(value: std.json.Value, max: u64) ParseError!u64 {
    var number: f64 = undefined;
    switch (value) {
        .integer => |int| {
            const max_i64: i64 = @intCast(max);
            if (int <= 0 or int > max_i64) return error.InvalidResponse;
            return @intCast(int);
        },
        .float => |float| number = float,
        .number_string => return error.InvalidResponse,
        else => return error.InvalidResponse,
    }
    if (!std.math.isFinite(number)) return error.InvalidResponse;
    const max_float: f64 = @floatFromInt(max);
    if (number <= 0.0 or number > max_float) return error.InvalidResponse;
    const rounded = @round(number);
    if (rounded <= 0.0 or rounded > max_float) return error.InvalidResponse;
    return @intFromFloat(rounded);
}

fn isPositionStateName(name: []const u8) bool {
    return std.mem.eql(u8, name, "core:PositionState") or
        std.mem.eql(u8, name, "core:ClosureState") or
        std.mem.eql(u8, name, "core:TargetClosureState");
}

fn validateStateValue(name: []const u8, value: std.json.Value) ParseError!void {
    if (isPositionStateName(name)) {
        _ = try numberToRoundedInt(value, 0, 100);
        return;
    }
    switch (value) {
        .null, .bool, .integer, .float => {},
        .string => |text| if (text.len > 256) return error.InvalidResponse,
        .number_string => return error.InvalidResponse,
        .array, .object => return error.InvalidResponse,
    }
}

fn parseStateObject(value: std.json.Value) ParseError!State {
    const object = try asObject(value);
    const name = try requiredString(object, "name");
    if (!checkBoundedString(name, 128, true)) return error.InvalidResponse;
    const state_value = object.get("value") orelse return error.InvalidResponse;
    try validateStateValue(name, state_value);
    return .{ .name = name, .value = state_value };
}

fn parseStateArrayStrict(arena: std.mem.Allocator, array_value: std.json.Value) ParseError![]State {
    const items = try asArray(array_value);
    if (items.len > max_states) return error.InvalidResponse;
    var list = std.ArrayList(State).empty;
    errdefer list.deinit(arena);
    var names = std.ArrayList([]const u8).empty;
    defer names.deinit(arena);
    for (items) |item| {
        const state = try parseStateObject(item);
        for (names.items) |existing| {
            if (std.mem.eql(u8, existing, state.name)) return error.InvalidResponse;
        }
        try names.append(arena, state.name);
        try list.append(arena, state);
    }
    return list.toOwnedSlice(arena);
}

pub fn parseStates(arena: std.mem.Allocator, body: []const u8) ParseError![]State {
    const value = try parseJson(arena, body);
    return parseStateArrayStrict(arena, value);
}

pub fn positionFromStates(states: []const State) ParseError!?i64 {
    var closure: ?i64 = null;
    for (states) |state| {
        if (std.mem.eql(u8, state.name, "core:PositionState")) {
            return try numberToRoundedInt(state.value, 0, 100);
        }
        if (std.mem.eql(u8, state.name, "core:ClosureState")) {
            closure = try numberToRoundedInt(state.value, 0, 100);
        }
    }
    if (closure) |value| return 100 - value;
    return null;
}

pub fn parseGatewayInfo(arena: std.mem.Allocator, body: []const u8) ParseError!GatewayInfo {
    const value = try parseJson(arena, body);
    const object = try asObject(value);

    const id_keys = [_][]const u8{ "gatewayId", "gateway_id", "gatewayid", "gateway" };
    var gateway_id: ?[]const u8 = null;
    for (id_keys) |key| {
        if (object.get(key) == null) continue;
        const text = try requiredString(object, key);
        if (!validGatewayId(text)) return error.InvalidResponse;
        if (gateway_id) |previous| {
            if (!std.mem.eql(u8, previous, text)) return error.InvalidResponse;
        } else gateway_id = text;
    }
    const id = gateway_id orelse return error.InvalidResponse;

    const model = try requiredString(object, "model");
    if (!checkBoundedString(model, 64, true)) return error.InvalidResponse;

    const developer_keys = [_][]const u8{ "developerMode", "developer_mode", "dm" };
    var developer_mode: ?bool = null;
    for (developer_keys) |key| {
        const raw = object.get(key) orelse continue;
        const enabled = switch (raw) {
            .bool => |flag| flag,
            .string => |text| parseBoolText(text) orelse return error.InvalidResponse,
            else => return error.InvalidResponse,
        };
        if (developer_mode) |previous| {
            if (previous != enabled) return error.InvalidResponse;
        } else developer_mode = enabled;
    }
    const developer = developer_mode orelse return error.InvalidResponse;

    var firmware: []const u8 = "";
    if (object.get("firmware") != null) {
        firmware = (try optionalString(object, "firmware")) orelse "";
        if (!validOptionalText(firmware, 64, true)) return error.InvalidResponse;
    }

    return .{
        .gateway_id = id,
        .model = model,
        .firmware = firmware,
        .developer_mode = developer,
    };
}

fn hasPrefixIgnoreCase(haystack: []const u8, prefix: []const u8) bool {
    if (haystack.len < prefix.len) return false;
    for (prefix, 0..) |expected, index| {
        if (std.ascii.toLower(haystack[index]) != expected) return false;
    }
    return true;
}

fn containsNeedleIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or haystack.len < needle.len) return false;
    var start: usize = 0;
    while (start + needle.len <= haystack.len) : (start += 1) {
        var matched = true;
        for (needle, 0..) |expected, index| {
            if (std.ascii.toLower(haystack[start + index]) != expected) {
                matched = false;
                break;
            }
        }
        if (matched) return true;
    }
    return false;
}

fn isCoverDevice(ui_class: []const u8, controllable_name: []const u8) bool {
    const cover_classes = [_][]const u8{
        "rollershutter",
        "exteriorscreen",
        "exterior screen",
        "screen",
        "awning",
        "window",
        "shutter",
        "pergola",
        "garagedoor",
        "garage door",
        "gate",
        "blind",
        "curtain",
        "swingingshutter",
        "tiltwindows hutter",
    };
    for (cover_classes) |needle| {
        if (containsNeedleIgnoreCase(ui_class, needle)) return true;
    }
    for (cover_classes) |needle| {
        if (containsNeedleIgnoreCase(controllable_name, needle)) return true;
    }
    return false;
}

fn hasStateName(states: []const State, name: []const u8) bool {
    for (states) |state| {
        if (std.mem.eql(u8, state.name, name)) return true;
    }
    return false;
}

pub fn parseDevices(arena: std.mem.Allocator, body: []const u8) ParseError![]Device {
    const value = try parseJson(arena, body);
    const items = try asArray(value);
    if (items.len > max_devices) return error.InvalidResponse;

    var devices = std.ArrayList(Device).empty;
    errdefer devices.deinit(arena);
    var seen_urls = std.ArrayList([]const u8).empty;
    defer seen_urls.deinit(arena);

    for (items) |item| {
        const object = try asObject(item);
        const device_url = try requiredString(object, "deviceURL");
        if (!validDeviceUrl(device_url)) return error.InvalidResponse;
        for (seen_urls.items) |existing| {
            if (std.mem.eql(u8, existing, device_url)) return error.InvalidResponse;
        }
        try seen_urls.append(arena, device_url);

        var label: []const u8 = "";
        if (object.get("label") != null) {
            label = (try optionalString(object, "label")) orelse "";
            if (!validOptionalText(label, max_name_len, true)) return error.InvalidResponse;
        }
        var ui_class: []const u8 = "";
        if (object.get("uiClass") != null) {
            ui_class = (try optionalString(object, "uiClass")) orelse "";
            if (!validOptionalText(ui_class, max_name_len, true)) return error.InvalidResponse;
        }
        var controllable_name: []const u8 = "";
        if (object.get("controllableName") != null) {
            controllable_name = (try optionalString(object, "controllableName")) orelse "";
            if (!validOptionalText(controllable_name, max_controllable_name_len, true)) return error.InvalidResponse;
        }
        var oid: []const u8 = "";
        if (object.get("oid") != null) {
            oid = (try optionalString(object, "oid")) orelse "";
            if (!validOptionalText(oid, max_name_len, true)) return error.InvalidResponse;
        }
        const available = (try optionalBool(object, "available")) orelse true;

        var states: []const State = &.{};
        if (object.get("states")) |states_value| {
            states = try parseStateArrayStrict(arena, states_value);
        }

        const is_rts = hasPrefixIgnoreCase(controllable_name, "rts:") or
            hasPrefixIgnoreCase(device_url, "rts://");
        const is_cover = isCoverDevice(ui_class, controllable_name);
        const has_feedback = is_cover and !is_rts and (
            hasPrefixIgnoreCase(controllable_name, "io:") or
            hasPrefixIgnoreCase(controllable_name, "rtd:") or
            hasStateName(states, "core:ClosureState") or
            hasStateName(states, "core:PositionState")
        );
        const position = if (has_feedback) try positionFromStates(states) else null;

        try devices.append(arena, .{
            .device_url = device_url,
            .label = label,
            .ui_class = ui_class,
            .controllable_name = controllable_name,
            .oid = oid,
            .available = available,
            .is_rts = is_rts,
            .is_cover = is_cover,
            .has_feedback = has_feedback,
            .position = position,
        });
    }
    return devices.toOwnedSlice(arena);
}

pub fn parseListenerRegistration(arena: std.mem.Allocator, body: []const u8) ParseError!ListenerRegistration {
    const value = try parseJson(arena, body);
    const object = try asObject(value);
    const id = try requiredString(object, "id");
    if (!validListenerId(id)) return error.InvalidResponse;

    var ttl: ?u64 = null;
    const ttl_keys = [_][]const u8{ "expiresInMs", "ttlMs" };
    for (ttl_keys) |key| {
        const raw = object.get(key) orelse continue;
        const parsed = try numberToRoundedU64(raw, max_listener_ttl_ms);
        if (ttl) |previous| {
            if (previous != parsed) return error.InvalidResponse;
        } else ttl = parsed;
    }
    return .{ .id = id, .ttl_ms = ttl };
}

fn parseStateTolerant(arena: std.mem.Allocator, array_value: std.json.Value) ParseError![]State {
    const items = try asArray(array_value);
    if (items.len > max_states) return error.InvalidResponse;
    var list = std.ArrayList(State).empty;
    errdefer list.deinit(arena);
    var names = std.ArrayList([]const u8).empty;
    defer names.deinit(arena);
    for (items) |item| {
        const state = parseStateObject(item) catch continue;
        var duplicate = false;
        for (names.items) |existing| {
            if (std.mem.eql(u8, existing, state.name)) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        try names.append(arena, state.name);
        try list.append(arena, state);
    }
    return list.toOwnedSlice(arena);
}

fn eventKindFromName(name: []const u8) EventKind {
    if (std.ascii.eqlIgnoreCase(name, "DeviceStateUpdate") or
        std.ascii.eqlIgnoreCase(name, "DeviceStateChanged") or
        std.ascii.eqlIgnoreCase(name, "StateUpdate")) return .state_update;
    if (std.ascii.eqlIgnoreCase(name, "DeviceAdded") or
        std.ascii.eqlIgnoreCase(name, "DeviceCreated")) return .device_added;
    if (std.ascii.eqlIgnoreCase(name, "DeviceRemoved") or
        std.ascii.eqlIgnoreCase(name, "DeviceDeleted")) return .device_removed;
    return .other;
}

fn parseEventItem(arena: std.mem.Allocator, value: std.json.Value) ParseError!Event {
    const object = try asObject(value);
    const name = try requiredString(object, "name");
    if (!checkBoundedString(name, 64, false)) return error.InvalidResponse;
    const kind = eventKindFromName(name);

    var event_id: []const u8 = "";
    if (object.get("id") != null) {
        event_id = (try optionalString(object, "id")) orelse "";
        if (!checkBoundedString(event_id, max_listener_id_len, false)) return error.InvalidResponse;
    }

    var device_url: []const u8 = "";
    if (object.get("deviceURL") != null) {
        device_url = (try optionalString(object, "deviceURL")) orelse "";
        if (!validDeviceUrl(device_url)) return error.InvalidResponse;
    }
    if (kind == .state_update or kind == .device_added or kind == .device_removed) {
        if (!validDeviceUrl(device_url)) return error.InvalidResponse;
    }
    if (kind != .state_update) return .{
        .id = event_id,
        .kind = kind,
        .device_url = device_url,
        .states = &.{},
    };

    var states: []const State = &.{};
    if (object.get("states")) |states_value| {
        states = try parseStateTolerant(arena, states_value);
    } else if (object.get("data")) |data| {
        switch (data) {
            .object => {
                const state = try parseStateObject(data);
                states = &.{state};
            },
            .array => states = try parseStateTolerant(arena, data),
            else => return error.InvalidResponse,
        }
    }
    if (states.len == 0) return error.InvalidResponse;
    return .{
        .id = event_id,
        .kind = kind,
        .device_url = device_url,
        .states = states,
    };
}

pub fn parseEvents(arena: std.mem.Allocator, body: []const u8) ParseError!ParsedEvents {
    const value = try parseJson(arena, body);
    var array_value: std.json.Value = undefined;
    switch (value) {
        .array => |array| {
            _ = array;
            array_value = value;
        },
        .object => |object| {
            array_value = object.get("events") orelse return error.InvalidResponse;
        },
        else => return error.InvalidResponse,
    }
    const items = try asArray(array_value);
    if (items.len > max_events) return error.InvalidResponse;

    var events = std.ArrayList(Event).empty;
    errdefer events.deinit(arena);
    var skipped: usize = 0;
    for (items) |item| {
        const event = parseEventItem(arena, item) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => {
                skipped += 1;
                continue;
            },
        };
        try events.append(arena, event);
    }
    return .{
        .events = try events.toOwnedSlice(arena),
        .skipped = skipped,
    };
}

pub fn encodeCommand(scratch: []u8, kind: h.Kind, value: h.Value) error{InvalidConfig, Unsupported}![]const u8 {
    return switch (kind) {
        .cover_position => blk: {
            const integer = switch (value) {
                .integer => |n| n,
                else => return error.InvalidConfig,
            };
            h.validateValue(.cover_position, value) catch return error.InvalidConfig;
            const closure = 100 - integer;
            break :blk std.fmt.bufPrint(
                scratch,
                "{{\"actions\":[{{\"commands\":[{{\"name\":\"setClosure\",\"parameters\":[{d}]}}]}}]}}",
                .{closure},
            ) catch return error.InvalidConfig;
        },
        .cover_action => blk: {
            const symbol = switch (value) {
                .symbol => |s| s,
                else => return error.InvalidConfig,
            };
            h.validateValue(.cover_action, value) catch return error.InvalidConfig;
            const command_name = if (std.mem.eql(u8, symbol, "open"))
                "open"
            else if (std.mem.eql(u8, symbol, "close"))
                "close"
            else if (std.mem.eql(u8, symbol, "stop"))
                "stop"
            else
                return error.InvalidConfig;
            break :blk std.fmt.bufPrint(
                scratch,
                "{{\"actions\":[{{\"commands\":[{{\"name\":\"{s}\",\"parameters\":[]}}]}}]}}",
                .{command_name},
            ) catch return error.InvalidConfig;
        },
        else => error.Unsupported,
    };
}

/// Only an explicit, whole top-level error code or message revokes the token.
/// A denied action, malformed body or incidental mention is not an auth failure.
pub fn writeAuthFailure(body: []const u8, arena: std.mem.Allocator) bool {
    const value = parseJson(arena, body) catch return false;
    const object = asObject(value) catch return false;
    for ([_][]const u8{ "error", "errorCode", "message" }) |field| {
        const text = requiredString(object, field) catch continue;
        for ([_][]const u8{
            "unauthorized", "invalid_token", "expired_token", "token_invalid", "token_expired",
            "invalid token", "expired token", "token invalid", "token expired",
            "token is invalid", "token is expired", "token has expired",
        }) |marker| {
            if (std.ascii.eqlIgnoreCase(text, marker)) return true;
        }
    }
    return false;
}

/// A 2xx command response accepts the request unless it explicitly reports a
/// failure. Malformed bodies do not undo the HTTP acceptance decision.
pub fn writeAccepted(body: []const u8, arena: std.mem.Allocator) bool {
    if (body.len == 0) return true;
    if (body.len > max_body_bytes) return false;
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 64 * 1024,
        .parse_numbers = true,
    }) catch return true;
    const object = asObject(value) catch return true;

    if (object.get("state")) |state_value| {
        if (state_value == .string) {
            const state = state_value.string;
            if (std.ascii.eqlIgnoreCase(state, "FAILED") or
                std.ascii.eqlIgnoreCase(state, "FAILURE") or
                std.ascii.eqlIgnoreCase(state, "ERROR")) return false;
        }
    }
    if (object.get("failure")) |failure_value| {
        switch (failure_value) {
            .bool => |failed| if (failed) return false,
            .string => |text| if (text.len != 0) return false,
            else => return false,
        }
    }
    if (object.get("success")) |success_value| {
        if (success_value == .bool and !success_value.bool) return false;
    }
    if (object.get("error")) |error_value| {
        switch (error_value) {
            .null => {},
            .string => |text| if (text.len != 0) return false,
            .array => |array| if (array.items.len != 0) return false,
            else => return false,
        }
    }
    if (object.get("errors")) |errors_value| {
        switch (errors_value) {
            .array => |array| if (array.items.len != 0) return false,
            .string => |text| if (text.len != 0) return false,
            else => return false,
        }
    }
    return true;
}
