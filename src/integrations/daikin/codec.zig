const std = @import("std");
const h = @import("home");
const group_mod = @import("group.zig");

pub const max_body_bytes: usize = 64 * 1024;
pub const max_settings_bytes: usize = 8 * 1024;
pub const max_fields: usize = 128;
pub const max_group_members: usize = 32;
pub const max_label_len: usize = 64;
pub const max_room_len: usize = 64;
pub const max_cloud_endpoint_len: usize = 128;
pub const max_credential_len: usize = 512;
pub const default_lan_timeout_ms: u32 = 3_000;

// The host routes these request keys. Only ONECTA requests carry a bearer.
pub const local_get_model = "GET /aircon/get_model_info";
pub const local_get_control = "GET /aircon/get_control_info";
pub const local_get_sensor = "GET /aircon/get_sensor_info";
pub const local_get_group = "GET /aircon/get_group_info";
pub const local_set_control = "PUT /aircon/set_control_info";
pub const cloud_get_model = "GET /onecta/v1/model_info";
pub const cloud_get_control = "GET /onecta/v1/control_info";
pub const cloud_get_sensor = "GET /onecta/v1/sensor_info";
pub const cloud_get_group = "GET /onecta/v1/group_info";
pub const cloud_put_mode = "PUT /onecta/v1/mode";
pub const cloud_put_temperature = "PUT /onecta/v1/temperature";
pub const cloud_put_fan = "PUT /onecta/v1/fan";

pub fn getModelKey(protocol: Protocol) []const u8 {
    return switch (protocol) {
        .local_lan => local_get_model,
        .onecta_cloud => cloud_get_model,
    };
}

pub fn getControlKey(protocol: Protocol) []const u8 {
    return switch (protocol) {
        .local_lan => local_get_control,
        .onecta_cloud => cloud_get_control,
    };
}

pub fn getSensorKey(protocol: Protocol) []const u8 {
    return switch (protocol) {
        .local_lan => local_get_sensor,
        .onecta_cloud => cloud_get_sensor,
    };
}

pub fn getGroupKey(protocol: Protocol) []const u8 {
    return switch (protocol) {
        .local_lan => local_get_group,
        .onecta_cloud => cloud_get_group,
    };
}

pub const ParseError = error{ InvalidResponse, OutOfMemory };

pub const Protocol = enum {
    local_lan,
    onecta_cloud,

    pub fn text(self: Protocol) []const u8 {
        return switch (self) {
            .local_lan => "local_lan",
            .onecta_cloud => "onecta_cloud",
        };
    }
};

pub fn parseProtocol(text: []const u8) ?Protocol {
    if (std.mem.eql(u8, text, "local_lan")) return .local_lan;
    if (std.mem.eql(u8, text, "onecta_cloud")) return .onecta_cloud;
    return null;
}

pub const ModelInfo = struct {
    name: []const u8,
    supports_local: bool,
    supports_cloud: bool,
    cloud_only: bool,
    manufacturer_min: i64,
    manufacturer_max: i64,
    supports_fan: bool,
};

/// Known reversible-unit adapter models. Bounds are manufacturer tenths of a
/// degree and intersect the shared target-temperature descriptor at runtime.
pub fn lookupModel(name: []const u8) ?ModelInfo {
    const models = [_]ModelInfo{
        .{ .name = "FTXM25R", .supports_local = true, .supports_cloud = true, .cloud_only = false, .manufacturer_min = 100, .manufacturer_max = 300, .supports_fan = true },
        .{ .name = "FTXM35R", .supports_local = true, .supports_cloud = true, .cloud_only = false, .manufacturer_min = 100, .manufacturer_max = 300, .supports_fan = true },
        .{ .name = "FTXM50R", .supports_local = true, .supports_cloud = true, .cloud_only = false, .manufacturer_min = 100, .manufacturer_max = 300, .supports_fan = true },
        .{ .name = "ONECTA-FTXM25R", .supports_local = false, .supports_cloud = true, .cloud_only = true, .manufacturer_min = 100, .manufacturer_max = 300, .supports_fan = true },
        .{ .name = "ONECTA-FTXM35R", .supports_local = false, .supports_cloud = true, .cloud_only = true, .manufacturer_min = 100, .manufacturer_max = 300, .supports_fan = true },
    };
    for (models) |model| {
        if (std.mem.eql(u8, model.name, name)) return model;
    }
    return null;
}

fn isTokenChar(character: u8) bool {
    return (character >= 'a' and character <= 'z') or
        (character >= 'A' and character <= 'Z') or
        (character >= '0' and character <= '9') or
        character == '-' or character == '_' or character == '.';
}

fn validToken(value: []const u8, max_len: usize) bool {
    if (value.len == 0 or value.len > max_len) return false;
    if (!std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |character| {
        if (character < 0x21 or character > 0x7e) return false;
    }
    return true;
}

/// Stable opaque unit identity. Raw addresses, URLs and arbitrary text are
/// never accepted as a persistent identifier.
pub fn validExternalId(value: []const u8) bool {
    if (value.len == 0 or value.len > max_label_len) return false;
    for (value) |character| {
        if (!((character >= 'a' and character <= 'z') or
            (character >= 'A' and character <= 'Z') or
            (character >= '0' and character <= '9') or
            character == '-' or character == '_'))
        {
            return false;
        }
    }
    return true;
}

pub fn validLabel(value: []const u8) bool {
    if (value.len == 0 or value.len > max_label_len) return false;
    if (!isTokenChar(value[0]) or !isTokenChar(value[value.len - 1])) return false;
    for (value) |character| {
        if (!isTokenChar(character)) return false;
    }
    return true;
}

/// Room identifiers may contain spaces but never protocol delimiters or
/// control characters.
pub fn validDisplayName(value: []const u8) bool {
    if (value.len == 0 or value.len > max_room_len) return false;
    if (!std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |character| {
        if (character < 0x20 or character > 0x7e) return false;
        if (character == ':' or character == ';' or character == '"' or character == '\\') return false;
    }
    return true;
}

pub fn validCloudEndpoint(value: []const u8) bool {
    if (!validToken(value, max_cloud_endpoint_len)) return false;
    if (std.mem.find(u8, value, "://") != null) return false;
    if (std.mem.indexOfAny(u8, value, "/\\?#@") != null) return false;
    return validToken(value, max_cloud_endpoint_len);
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

/// Validates a manual LAN host: no scheme, path, userinfo, query, fragment,
/// loopback, link-local metadata, multicast or public destination. Private LAN
/// blocks and documentation ranges used by sanitized fixtures remain valid.
pub fn validEndpoint(raw: []const u8) bool {
    if (raw.len == 0 or raw.len > 253) return false;
    if (std.mem.find(u8, raw, "://") != null) return false;
    if (std.ascii.startsWithIgnoreCase(raw, "file:")) return false;
    for (raw) |char| {
        if (char <= 0x20 or char >= 0x7f) return false;
        const forbidden = char == '/' or char == '\\' or char == '?' or char == '#' or
            char == '@' or char == '[' or char == ']';
        if (forbidden) return false;
    }
    if (std.ascii.eqlIgnoreCase(raw, "localhost")) return false;

    if (std.mem.findScalar(u8, raw, ':')) |_| {
        var address_text = raw;
        if (std.mem.findScalar(u8, raw, '%')) |zone| {
            if (zone == 0 or zone + 1 >= raw.len) return false;
            for (raw[zone + 1 ..]) |char| {
                const ok = (char >= 'a' and char <= 'z') or (char >= 'A' and char <= 'Z') or
                    (char >= '0' and char <= '9') or char == '_' or char == '-';
                if (!ok) return false;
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
        if (ip6.isLinkLocal()) return true;
        if ((ip6.bytes[0] & 0xfe) == 0xfc) return true;
        const docs_prefix = [_]u8{ 0x20, 0x01, 0x0d, 0xb8 };
        if (std.mem.eql(u8, ip6.bytes[0..4], &docs_prefix)) return true;
        return false;
    }

    if (std.Io.net.Ip4Address.parse(raw, 0)) |ip4| {
        const b = ip4.bytes;
        if (b[0] == 0 or b[0] == 127) return false;
        if (b[0] >= 224 and b[0] <= 239) return false;
        if (b[0] == 255 and b[1] == 255 and b[2] == 255 and b[3] == 255) return false;
        if (b[0] == 169 and b[1] == 254 and b[2] == 169 and b[3] == 254) return false;
        return !isPublicIp4(b);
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

pub fn portAllowed(protocol: Protocol, port: ?u16) bool {
    return switch (protocol) {
        .local_lan => port == null or port.? == 80,
        // The cloud path uses the host-managed outbound transport; a manual
        // port would turn it into an arbitrary LAN address.
        .onecta_cloud => port == null,
    };
}

pub fn validCredential(value: []const u8) bool {
    return validToken(value, max_credential_len);
}

fn validFieldKey(key: []const u8) bool {
    if (key.len == 0 or key.len > 32) return false;
    for (key) |character| {
        if (!((character >= 'a' and character <= 'z') or
            (character >= 'A' and character <= 'Z') or
            (character >= '0' and character <= '9') or
            character == '_' or character == '-' or character == '.'))
        {
            return false;
        }
    }
    return true;
}

fn validFieldValue(value: []const u8) bool {
    // Values may contain spaces and group delimiters, but never query or
    // response separators, controls or a newline.
    if (value.len > 256) return false;
    for (value) |character| {
        if (character < 0x20 or character > 0x7e) return false;
        if (character == '&' or character == '=' or character == ',') return false;
    }
    return true;
}

pub const Field = struct { key: []const u8, value: []const u8 };

pub const Fields = struct {
    items: []const Field,

    pub fn get(self: *const Fields, name: []const u8) ?[]const u8 {
        for (self.items) |field| {
            if (std.mem.eql(u8, field.key, name)) return field.value;
        }
        return null;
    }

    pub fn require(self: *const Fields, name: []const u8) ParseError![]const u8 {
        return self.get(name) orelse error.InvalidResponse;
    }
};

pub fn parseFields(arena: std.mem.Allocator, body: []const u8) ParseError!Fields {
    if (body.len == 0 or body.len > max_body_bytes) return error.InvalidResponse;
    for (body) |character| {
        if (character < 0x20 or character > 0x7e) return error.InvalidResponse;
    }
    var list: std.ArrayList(Field) = .empty;
    errdefer list.deinit(arena);
    var it = std.mem.splitScalar(u8, body, ',');
    var count: usize = 0;
    while (it.next()) |token| {
        count += 1;
        if (count > max_fields) return error.InvalidResponse;
        if (token.len == 0) return error.InvalidResponse;
        const eq = std.mem.indexOfScalar(u8, token, '=') orelse return error.InvalidResponse;
        const key = token[0..eq];
        const value = token[eq + 1 ..];
        if (!validFieldKey(key) or !validFieldValue(value)) return error.InvalidResponse;
        var found = false;
        for (list.items) |field| {
            if (std.mem.eql(u8, field.key, key)) {
                found = true;
                break;
            }
        }
        if (found) return error.InvalidResponse;
        // The response body may be reused or freed by the transport on the next
        // request, so retained fields own their keys and values.
        const key_copy = try arena.dupe(u8, key);
        errdefer arena.free(key_copy);
        const value_copy = try arena.dupe(u8, value);
        errdefer arena.free(value_copy);
        try list.append(arena, .{ .key = key_copy, .value = value_copy });
    }
    _ = (Fields{ .items = list.items }).get("ret") orelse return error.InvalidResponse;
    return .{ .items = list.items };
}

pub fn parsePayloadFields(arena: std.mem.Allocator, body: []const u8) ParseError!Fields {
    const fields = try parseFields(arena, body);
    if (!std.mem.eql(u8, fields.get("ret").?, "OK")) return error.InvalidResponse;
    return fields;
}

fn parse01(text: []const u8) ParseError!bool {
    if (std.mem.eql(u8, text, "0")) return false;
    if (std.mem.eql(u8, text, "1")) return true;
    return error.InvalidResponse;
}

pub fn parseTenths(text: []const u8) ?i64 {
    var index: usize = 0;
    var negative = false;
    if (text.len == 0) return null;
    if (text[0] == '-') {
        negative = true;
        index = 1;
    }
    if (index >= text.len) return null;
    var whole: i64 = 0;
    var digits: usize = 0;
    while (index < text.len and text[index] >= '0' and text[index] <= '9') {
        whole = whole * 10 + @as(i64, text[index] - '0');
        if (whole > 4_000) return null;
        digits += 1;
        index += 1;
    }
    if (digits == 0) return null;
    var fraction: i64 = 0;
    if (index < text.len) {
        if (text[index] != '.' or index + 1 != text.len - 1) return null;
        if (text[index + 1] < '0' or text[index + 1] > '9') return null;
        fraction = text[index + 1] - '0';
        index += 2;
    }
    if (index != text.len) return null;
    const tenths = whole * 10 + fraction;
    if (tenths > 40_000) return null;
    return if (negative) -tenths else tenths;
}

pub fn formatTenths(buffer: []u8, tenths: i64) error{InvalidResponse}![]const u8 {
    if (tenths < -400 or tenths > 1250) return error.InvalidResponse;
    const negative = tenths < 0;
    const absolute: i64 = if (negative) -tenths else tenths;
    const whole = @divTrunc(absolute, 10);
    const fraction = @rem(absolute, 10);
    return std.fmt.bufPrint(buffer, "{s}{d}.{d}", .{ if (negative) "-" else "", whole, fraction }) catch return error.InvalidResponse;
}

pub const ProtectiveMode = enum {
    none,
    defrost,
    freeze_guard,
    hot_start,

    pub fn label(self: ProtectiveMode) []const u8 {
        return switch (self) {
            .none => "none",
            .defrost => "defrost",
            .freeze_guard => "freeze-guard",
            .hot_start => "hot-start",
        };
    }
};

fn parseProtectiveMode(text: []const u8) ParseError!ProtectiveMode {
    if (std.mem.eql(u8, text, "none")) return .none;
    if (std.mem.eql(u8, text, "defrost")) return .defrost;
    if (std.mem.eql(u8, text, "freeze_guard")) return .freeze_guard;
    if (std.mem.eql(u8, text, "hot_start")) return .hot_start;
    return error.InvalidResponse;
}

pub const ModelIdentity = struct {
    model: []const u8,
    firmware: []const u8,
    controller: []const u8,
    outdoor_group: []const u8,
};

pub fn parseModelInfo(arena: std.mem.Allocator, body: []const u8) ParseError!ModelIdentity {
    const fields = try parsePayloadFields(arena, body);
    return .{
        .model = try fields.require("model"),
        .firmware = try fields.require("sw"),
        .controller = try fields.require("controller"),
        .outdoor_group = try fields.require("outdoor_group"),
    };
}

pub const ControlState = struct {
    fields: Fields,
    power: bool,
    operating_mode: []const u8,
    target_tenths: i64,
    fan_mode: []const u8,
    active_heating: ?bool,
    lockout: bool,
    protective_mode: ProtectiveMode,

    pub fn effectiveMode(self: *const ControlState) group_mod.ClimateMode {
        return if (self.power) .heat else .off;
    }

    pub fn effectiveModeSymbol(self: *const ControlState) []const u8 {
        return self.effectiveMode().symbol();
    }
};

pub fn parseControl(arena: std.mem.Allocator, body: []const u8) ParseError!ControlState {
    const fields = try parsePayloadFields(arena, body);
    const power = try parse01(try fields.require("pow"));
    const operating_mode = try fields.require("mode");
    if (!std.mem.eql(u8, operating_mode, "heat") and !std.mem.eql(u8, operating_mode, "off")) {
        return error.InvalidResponse;
    }
    if (power and !std.mem.eql(u8, operating_mode, "heat")) return error.InvalidResponse;

    const stemp = try fields.require("stemp");
    const target_tenths = parseTenths(stemp) orelse return error.InvalidResponse;
    h.validateValue(.target_temperature, .{ .integer = target_tenths }) catch return error.InvalidResponse;

    const fan_mode = try fields.require("fan");
    h.validateValue(.fan_mode, .{ .symbol = fan_mode }) catch return error.InvalidResponse;

    var active_heating: ?bool = null;
    if (fields.get("active")) |active| {
        active_heating = try parse01(active);
        if (!power and active_heating.?) return error.InvalidResponse;
    }
    var lockout = false;
    if (fields.get("lockout")) |text| lockout = try parse01(text);
    var protective_mode = ProtectiveMode.none;
    if (fields.get("protect")) |text| protective_mode = try parseProtectiveMode(text);

    return .{
        .fields = fields,
        .power = power,
        .operating_mode = operating_mode,
        .target_tenths = target_tenths,
        .fan_mode = fan_mode,
        .active_heating = active_heating,
        .lockout = lockout,
        .protective_mode = protective_mode,
    };
}

pub fn parseSensor(arena: std.mem.Allocator, body: []const u8) ParseError!?i64 {
    const fields = try parsePayloadFields(arena, body);
    const raw = fields.get("htemp") orelse return null;
    if (std.mem.eql(u8, raw, "--") or std.mem.eql(u8, raw, "")) return null;
    const tenths = parseTenths(raw) orelse return error.InvalidResponse;
    h.validateValue(.temperature, .{ .integer = tenths }) catch return error.InvalidResponse;
    return tenths;
}

pub const GroupMember = group_mod.StatusMember;

pub const GroupStatus = struct {
    outdoor_group: []const u8,
    mode: ?group_mod.ClimateMode,
    members: []const GroupMember,
};

pub fn parseGroupStatus(arena: std.mem.Allocator, body: []const u8) ParseError!GroupStatus {
    const fields = try parsePayloadFields(arena, body);
    const outdoor_group = try fields.require("outdoor_group");
    if (!validLabel(outdoor_group)) return error.InvalidResponse;
    var group_mode: ?group_mod.ClimateMode = null;
    if (fields.get("mode")) |text| group_mode = group_mod.parseClimateMode(text) orelse return error.InvalidResponse;

    const members_raw = try fields.require("members");
    var members: std.ArrayList(GroupMember) = .empty;
    var it = std.mem.splitScalar(u8, members_raw, ';');
    var count: usize = 0;
    while (it.next()) |entry| {
        count += 1;
        if (count > max_group_members) return error.InvalidResponse;
        if (entry.len == 0) return error.InvalidResponse;
        var parts = std.mem.splitScalar(u8, entry, ':');
        const unit_id = parts.next() orelse return error.InvalidResponse;
        const room = parts.next() orelse return error.InvalidResponse;
        const mode_text = parts.next() orelse return error.InvalidResponse;
        if (parts.next() != null) return error.InvalidResponse;
        if (!validLabel(unit_id) or !validDisplayName(room)) return error.InvalidResponse;
        const mode = group_mod.parseClimateMode(mode_text) orelse return error.InvalidResponse;
        h.validateValue(.climate_mode, .{ .symbol = mode_text }) catch return error.InvalidResponse;
        var duplicate = false;
        for (members.items) |member| {
            if (std.mem.eql(u8, member.unit_id, unit_id)) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) return error.InvalidResponse;
        members.append(arena, .{
            .unit_id = unit_id,
            .room = room,
            .mode = mode,
        }) catch return error.OutOfMemory;
    }
    if (members.items.len == 0) return error.InvalidResponse;
    return .{
        .outdoor_group = outdoor_group,
        .mode = group_mode,
        .members = members.items,
    };
}

pub const Override = struct { key: []const u8, value: []const u8 };

fn validOverride(value: []const u8) bool {
    return validFieldValue(value);
}

/// Builds the combined `set_control_info` query from a fresh state read.
/// Existing fields keep their order and every unrelated field is preserved;
/// overrides replace an existing key or append a missing one.
pub fn encodeControlWrite(allocator: std.mem.Allocator, fields: Fields, overrides: []const Override) ![]u8 {
    for (overrides) |override| {
        if (!validFieldKey(override.key) or !validOverride(override.value)) return error.InvalidResponse;
    }
    var added: usize = 0;
    for (overrides) |override| {
        if (fields.get(override.key) == null) added += 1;
    }
    var preserved: usize = 0;
    for (fields.items) |field| {
        if (!std.mem.eql(u8, field.key, "ret")) preserved += 1;
    }
    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(allocator);
    try body.ensureTotalCapacity(allocator, preserved + added + (preserved + added) * 3);

    for (fields.items) |field| {
        if (std.mem.eql(u8, field.key, "ret")) continue;
        var value = field.value;
        var replaced = false;
        for (overrides) |override| {
            if (std.mem.eql(u8, override.key, field.key)) {
                value = override.value;
                replaced = true;
                break;
            }
        }
        if (body.items.len != 0) try body.append(allocator, '&');
        try body.appendSlice(allocator, field.key);
        try body.append(allocator, '=');
        try body.appendSlice(allocator, value);
        if (replaced) continue;
    }
    for (overrides) |override| {
        if (fields.get(override.key) != null) continue;
        if (body.items.len != 0) try body.append(allocator, '&');
        try body.appendSlice(allocator, override.key);
        try body.append(allocator, '=');
        try body.appendSlice(allocator, override.value);
    }
    if (body.items.len == 0) return error.InvalidResponse;
    return body.toOwnedSlice(allocator);
}

pub fn encodePair(allocator: std.mem.Allocator, key: []const u8, value: []const u8) ![]u8 {
    if (!validFieldKey(key) or !validFieldValue(value)) return error.InvalidResponse;
    const body = try std.fmt.allocPrint(allocator, "{s}={s}", .{ key, value });
    return body;
}

pub fn parseWriteResponse(arena: std.mem.Allocator, body: []const u8) ParseError!bool {
    const fields = try parseFields(arena, body);
    return std.mem.eql(u8, fields.get("ret").?, "OK");
}

test "query parsing rejects malformed and duplicate response payloads" {
    const arena = std.testing.allocator;
    var good_arena = std.heap.ArenaAllocator.init(arena);
    defer good_arena.deinit();
    const fields = try parseFields(good_arena.allocator(), "ret=OK,pow=1,mode=heat,stemp=22.0");
    try std.testing.expectEqualStrings("heat", fields.get("mode").?);
    // Structural parsing preserves a non-OK result for write responses.
    const rejected = try parseFields(good_arena.allocator(), "ret=NG,pow=1");
    try std.testing.expectEqualStrings("NG", rejected.get("ret").?);

    const malformed = [_][]const u8{
        "",
        "ret=OK,pow",
        "ret=OK,pow=1,pow=0",
        "pow=1",
        "ret=OK,pow=1\nmode=heat",
        "ret=OK,pow=1&mode=heat",
        "ret=OK,",
    };
    for (malformed) |body| {
        var local = std.heap.ArenaAllocator.init(arena);
        defer local.deinit();
        try std.testing.expectError(error.InvalidResponse, parseFields(local.allocator(), body));
    }
    var local = std.heap.ArenaAllocator.init(arena);
    defer local.deinit();
    try std.testing.expectError(error.InvalidResponse, parsePayloadFields(local.allocator(), "ret=PARAM,pow=1"));
}

test "tenths conversion preserves exact decimal boundaries" {
    try std.testing.expectEqual(@as(?i64, 220), parseTenths("22.0"));
    try std.testing.expectEqual(@as(?i64, 225), parseTenths("22.5"));
    try std.testing.expectEqual(@as(?i64, -25), parseTenths("-2.5"));
    try std.testing.expectEqual(@as(?i64, 1250), parseTenths("125.0"));
    try std.testing.expect(parseTenths("22.05") == null);
    try std.testing.expect(parseTenths("hot") == null);
    try std.testing.expect(parseTenths("") == null);
    try std.testing.expect(parseTenths("22.0,") == null);
    var buffer: [16]u8 = undefined;
    try std.testing.expectEqualStrings("-2.5", try formatTenths(&buffer, -25));
    try std.testing.expectEqualStrings("0.0", try formatTenths(&buffer, 0));
    try std.testing.expectEqualStrings("125.0", try formatTenths(&buffer, 1250));
    try std.testing.expectError(error.InvalidResponse, formatTenths(&buffer, 1251));
}

test "control parser maps reversible state and rejects unsupported modes" {
    const arena = std.testing.allocator;
    var good_arena = std.heap.ArenaAllocator.init(arena);
    defer good_arena.deinit();
    const control = try parseControl(good_arena.allocator(), "ret=OK,pow=1,mode=heat,stemp=22.0,fan=auto,active=1,lockout=0,protect=defrost");
    try std.testing.expect(control.power);
    try std.testing.expectEqualStrings("heat", control.effectiveModeSymbol());
    try std.testing.expectEqual(@as(i64, 220), control.target_tenths);
    try std.testing.expectEqualStrings("auto", control.fan_mode);
    try std.testing.expectEqual(@as(?bool, true), control.active_heating);
    try std.testing.expectEqual(ProtectiveMode.defrost, control.protective_mode);

    const off = try parseControl(good_arena.allocator(), "ret=OK,pow=0,mode=heat,stemp=22.0,fan=low,active=0");
    try std.testing.expect(!off.power);
    try std.testing.expectEqualStrings("off", off.effectiveModeSymbol());

    const unsupported = [_][]const u8{
        "ret=OK,pow=1,mode=cool,stemp=22.0,fan=auto",
        "ret=OK,pow=1,mode=heat,stemp=22.3,fan=auto",
        "ret=OK,pow=1,mode=heat,stemp=40.0,fan=auto",
        "ret=OK,pow=1,mode=heat,stemp=22.0,fan=turbo",
        "ret=OK,mode=heat,stemp=22.0,fan=auto",
        "ret=OK,pow=0,mode=heat,stemp=22.0,fan=auto,active=1",
        "ret=OK,pow=1,mode=heat,stemp=22.0,fan=auto,lockout=2",
        "ret=OK,pow=1,mode=heat,stemp=22.0,fan=auto,protect=unknown",
    };
    for (unsupported) |body| {
        var local = std.heap.ArenaAllocator.init(arena);
        defer local.deinit();
        try std.testing.expectError(error.InvalidResponse, parseControl(local.allocator(), body));
    }
}

test "sensor parser keeps missing measurements distinct from malformed values" {
    const arena = std.testing.allocator;
    var good_arena = std.heap.ArenaAllocator.init(arena);
    defer good_arena.deinit();
    try std.testing.expectEqual(@as(?i64, 215), (try parseSensor(good_arena.allocator(), "ret=OK,htemp=21.5,otemp=12.0")).?);
    try std.testing.expectEqual(@as(?i64, -25), (try parseSensor(good_arena.allocator(), "ret=OK,htemp=-2.5")).?);
    try std.testing.expect((try parseSensor(good_arena.allocator(), "ret=OK,otemp=12.0")) == null);
    try std.testing.expect((try parseSensor(good_arena.allocator(), "ret=OK,htemp=--")) == null);

    const malformed = [_][]const u8{
        "ret=OK,htemp=hot",
        "ret=OK,htemp=130.0",
        "ret=OK,htemp=21.5,htemp=22.0",
        "ret=PARAM,htemp=21.5",
        "ret=OK,htemp=21.5,",
    };
    for (malformed) |body| {
        var local = std.heap.ArenaAllocator.init(arena);
        defer local.deinit();
        try std.testing.expectError(error.InvalidResponse, parseSensor(local.allocator(), body));
    }
}

test "group status parsing rejects malformed members and duplicate units" {
    const arena = std.testing.allocator;
    var good_arena = std.heap.ArenaAllocator.init(arena);
    defer good_arena.deinit();
    const status = try parseGroupStatus(good_arena.allocator(), "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-a:Living room:heat;unit-b:Bedroom:cool");
    try std.testing.expectEqualStrings("OUT-1", status.outdoor_group);
    try std.testing.expectEqual(group_mod.ClimateMode.cool, status.members[1].mode);

    const malformed = [_][]const u8{
        "ret=OK,outdoor_group=OUT-1,members=unit-a:Living room",
        "ret=OK,outdoor_group=OUT-1,members=unit-a:Living room:boil",
        "ret=OK,outdoor_group=OUT-1,members=unit-a:Living room:heat;unit-a:Bedroom:off",
        "ret=NG,outdoor_group=OUT-1,members=unit-a:Living room:heat",
        "ret=OK,outdoor_group=,members=unit-a:Living room:heat",
    };
    for (malformed) |body| {
        var local = std.heap.ArenaAllocator.init(arena);
        defer local.deinit();
        try std.testing.expectError(error.InvalidResponse, parseGroupStatus(local.allocator(), body));
    }
}

test "combined writes preserve order and append only missing fields" {
    const arena = std.testing.allocator;
    var parse_arena = std.heap.ArenaAllocator.init(arena);
    defer parse_arena.deinit();
    const fields = try parseFields(parse_arena.allocator(), "ret=OK,pow=0,mode=heat,stemp=22.0,fan=low");
    var overrides = [_]Override{
        .{ .key = "pow", .value = "1" },
        .{ .key = "mode", .value = "heat" },
        .{ .key = "stemp", .value = "23.0" },
        .{ .key = "newfield", .value = "x" },
    };
    const body = try encodeControlWrite(arena, fields, &overrides);
    defer arena.free(body);
    try std.testing.expectEqualStrings("pow=1&mode=heat&stemp=23.0&fan=low&newfield=x", body);

    const pair = try encodePair(arena, "stemp", "23.0");
    defer arena.free(pair);
    try std.testing.expectEqualStrings("stemp=23.0", pair);
    try std.testing.expectError(error.InvalidResponse, encodePair(arena, "stemp", "23&pow=0"));
}

test "manual endpoint and port policy rejects URLs and public destinations" {
    try std.testing.expect(validEndpoint("192.0.2.20"));
    try std.testing.expect(validEndpoint("daikin.local"));
    try std.testing.expect(!validEndpoint("http://192.0.2.20"));
    try std.testing.expect(!validEndpoint("192.0.2.20/path"));
    try std.testing.expect(!validEndpoint("127.0.0.1"));
    try std.testing.expect(!validEndpoint("224.0.0.1"));
    try std.testing.expect(!validEndpoint("169.254.169.254"));
    try std.testing.expect(!validEndpoint("8.8.8.8"));
    try std.testing.expect(!validEndpoint("localhost"));
    try std.testing.expect(portAllowed(.local_lan, 80));
    try std.testing.expect(portAllowed(.local_lan, null));
    try std.testing.expect(!portAllowed(.local_lan, 8080));
    try std.testing.expect(!portAllowed(.onecta_cloud, 80));
    try std.testing.expect(validCloudEndpoint("onecta-account-1"));
    try std.testing.expect(!validCloudEndpoint("https://bad"));
    try std.testing.expect(!validExternalId("192.0.2.20"));
    try std.testing.expect(validExternalId("unit-living"));
    try std.testing.expect(validLabel("OUT-1"));
    try std.testing.expect(!validLabel("OUT_1 "));
    try std.testing.expect(!validDisplayName("bad:room"));
}
