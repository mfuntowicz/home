const std = @import("std");
const h = @import("home");

pub const service_type = "_hue._tcp.local.";
pub const max_body_bytes: usize = 512 * 1024;
pub const max_frame_bytes: usize = 64 * 1024;
pub const max_resource_id_len: usize = 64;
pub const max_name_len: usize = 128;
pub const max_button_event_len: usize = 64;

pub const ParseError = error{ InvalidResponse, OutOfMemory };

pub fn isHueServiceType(value: []const u8) bool {
    if (value.len != service_type.len) return false;
    return std.ascii.eqlIgnoreCase(value, service_type);
}

pub fn isHex16(value: []const u8) bool {
    if (value.len != 16) return false;
    for (value) |char| {
        const ok = (char >= '0' and char <= '9') or (char >= 'a' and char <= 'f') or (char >= 'A' and char <= 'F');
        if (!ok) return false;
    }
    return true;
}

pub fn canonicalBridgeId(allocator: std.mem.Allocator, raw: []const u8) (std.mem.Allocator.Error || error{InvalidConfig})![]u8 {
    if (!isHex16(raw)) return error.InvalidConfig;
    const out = try allocator.alloc(u8, 16);
    for (raw, 0..) |char, index| out[index] = std.ascii.toLower(char);
    return out;
}

pub fn validResourceId(value: []const u8) bool {
    if (value.len == 0 or value.len > max_resource_id_len) return false;
    for (value) |char| {
        const ok = (char >= 'a' and char <= 'z') or
            (char >= 'A' and char <= 'Z') or
            (char >= '0' and char <= '9') or
            char == '-' or char == '_';
        if (!ok) return false;
    }
    return true;
}

fn isAttributeDelimiter(char: u8) bool {
    return switch (char) {
        0, ' ', '\t', '\r', '\n', ';', ',', '&', '"', '\'', '{', '}', '[', ']', ')', '(' => true,
        else => false,
    };
}

/// Extracts a single TXT attribute from either a `key=value;key=value` string
/// or a JSON object/string representation of the same attributes. Pure and
/// allocation-free so discovery matching can call it.
pub fn findAttribute(attributes: []const u8, key: []const u8) ?[]const u8 {
    if (attributes.len == 0 or key.len == 0) return null;

    // Quoted JSON-style key lookup: `"key":"value"` or `"key":123`.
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

    // Plain TXT token scan: key=value, also tolerating optional quotes.
    var index: usize = 0;
    while (index < attributes.len) {
        while (index < attributes.len and isAttributeDelimiter(attributes[index])) index += 1;
        if (index >= attributes.len) break;
        if (std.mem.startsWith(u8, attributes[index..], key)) {
            var cursor = index + key.len;
            if (cursor < attributes.len and (attributes[cursor] == '"' or attributes[cursor] == '\'')) cursor += 1;
            while (cursor < attributes.len and (attributes[cursor] == ' ' or attributes[cursor] == '\t')) cursor += 1;
            if (cursor < attributes.len and (attributes[cursor] == '=' or attributes[cursor] == ':')) {
                cursor += 1;
                while (cursor < attributes.len and (attributes[cursor] == ' ' or attributes[cursor] == '\t')) cursor += 1;
                if (cursor < attributes.len and (attributes[cursor] == '"' or attributes[cursor] == '\'')) cursor += 1;
                const value_start = cursor;
                while (cursor < attributes.len and !isAttributeDelimiter(attributes[cursor])) cursor += 1;
                if (cursor > value_start) return attributes[value_start..cursor];
                return null;
            }
        }
        while (index < attributes.len and !isAttributeDelimiter(attributes[index])) index += 1;
        index += 1;
    }
    return null;
}

/// Returns a validated 16-hex bridge ID slice (case preserved) or null.
pub fn extractBridgeId(attributes: []const u8) ?[]const u8 {
    const value = findAttribute(attributes, "bridgeid") orelse return null;
    if (!isHex16(value)) return null;
    return value;
}

pub fn extractModel(attributes: []const u8) ?[]const u8 {
    const value = findAttribute(attributes, "modelid") orelse return null;
    if (value.len == 0 or value.len > 64) return null;
    for (value) |char| {
        if (char < 0x21 or char > 0x7e) return null;
    }
    return value;
}

/// Validates a host (no URL scheme, path, userinfo or port) for a LAN driver.
/// Loopback, unspecified, multicast and link-local metadata endpoints are
/// rejected. Documentation/private LAN ranges and local hostnames are allowed.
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

    // IPv6 literal, optionally with a zone identifier.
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
        // Only local/private/documentation IPv6 peers are valid LAN targets.
        const bytes = ip6.bytes;
        if (ip6.isLinkLocal()) return true;
        if ((bytes[0] & 0xfe) == 0xfc) return true; // ULA fc00::/7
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
        // Block public unicast destinations for a LAN driver while retaining
        // private LAN blocks and documentation ranges used by fixtures.
        if (isPublicIp4(b)) return false;
        return true;
    } else |_| {}

    // Hostname: allow a single LAN label or a .local/.lan/.home name.
    if (!validHostname(raw)) return false;
    const lower = raw;
    if (std.mem.findScalarLast(u8, lower, '.')) |dot| {
        const suffix = lower[dot..];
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
    // AWS EC2 IPv6 instance metadata endpoint fd00:ec2::254.
    const metadata = [_]u8{ 0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 };
    return std.mem.eql(u8, &bytes, &metadata);
}

fn isPublicIp4(bytes: [4]u8) bool {
    // Private and special-use ranges allowed for local device control.
    if (bytes[0] == 10) return false;
    if (bytes[0] == 172 and bytes[1] >= 16 and bytes[1] <= 31) return false;
    if (bytes[0] == 192 and bytes[1] == 168) return false;
    if (bytes[0] == 100 and bytes[1] >= 64 and bytes[1] <= 127) return false;
    // Test-net documentation ranges are used by sanitized fixtures.
    if (bytes[0] == 192 and bytes[1] == 0 and bytes[2] == 2) return false;
    if (bytes[0] == 198 and bytes[1] == 51 and bytes[2] == 100) return false;
    if (bytes[0] == 203 and bytes[1] == 0 and bytes[2] == 113) return false;
    // IPv4 link-local is retained (metadata address is blocked earlier) and
    // the remaining ranges are public unicast.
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
    return port == null or port.? == 443;
}

fn mapParseError(err: anyerror) ParseError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
}

fn parseJson(arena: std.mem.Allocator, body: []const u8) ParseError!std.json.Value {
    if (body.len == 0 or body.len > max_body_bytes) return error.InvalidResponse;
    return std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 64 * 1024,
        .parse_numbers = true,
        .allocate = .alloc_always,
    }) catch |err| mapParseError(err);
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

fn optionalObject(object: std.json.ObjectMap, name: []const u8) ParseError!?std.json.ObjectMap {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .object => |inner| inner,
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

fn numberToRoundedI64(value: std.json.Value) ParseError!i64 {
    return switch (value) {
        .integer => |int| int,
        .float => |float| blk: {
            if (!std.math.isFinite(float)) return error.InvalidResponse;
            if (float < -9.0e15 or float > 9.0e15) return error.InvalidResponse;
            break :blk @intFromFloat(@round(float));
        },
        else => error.InvalidResponse,
    };
}

fn parseBrightness(value: std.json.Value) ParseError!i64 {
    const rounded = try numberToRoundedInt(value, 0, 100);
    h.validateValue(.brightness, .{ .integer = rounded }) catch return error.InvalidResponse;
    return rounded;
}

fn parseBattery(value: std.json.Value) ParseError!i64 {
    const rounded = try numberToRoundedInt(value, 0, 100);
    h.validateValue(.battery, .{ .integer = rounded }) catch return error.InvalidResponse;
    return rounded;
}

fn parseMirek(value: std.json.Value) ParseError!i64 {
    const rounded = try numberToRoundedInt(value, 153, 500);
    h.validateValue(.color_temperature, .{ .integer = rounded }) catch return error.InvalidResponse;
    return rounded;
}

fn parseIlluminance(value: std.json.Value) ParseError!i64 {
    const rounded = try numberToRoundedInt(value, 0, 100_000);
    h.validateValue(.illuminance, .{ .integer = rounded }) catch return error.InvalidResponse;
    return rounded;
}

fn roundDivNearest(value: i64, divisor: i64) i64 {
    if (value >= 0) return @divFloor(value + @divFloor(divisor, 2), divisor);
    return -@divFloor((-value) + @divFloor(divisor, 2), divisor);
}

fn parseTemperatureTenths(value: std.json.Value) ParseError!i64 {
    const hundredths = try numberToRoundedI64(value);
    const tenths = roundDivNearest(hundredths, 10);
    h.validateValue(.temperature, .{ .integer = tenths }) catch return error.InvalidResponse;
    return tenths;
}

fn xyToRgb(x: f64, y: f64) ParseError![3]u8 {
    if (!std.math.isFinite(x) or !std.math.isFinite(y)) return error.InvalidResponse;
    if (x < 0.0 or x > 1.0 or y <= 0.0 or y > 1.0) return error.InvalidResponse;
    if (x + y > 1.0001) return error.InvalidResponse;
    const big_x = x / y;
    const big_y: f64 = 1.0;
    const big_z = (1.0 - x - y) / y;
    const r_linear = 3.2404542 * big_x - 1.5371385 * big_y - 0.4985314 * big_z;
    const g_linear = -0.9692660 * big_x + 1.8760108 * big_y + 0.0415560 * big_z;
    const b_linear = 0.0556434 * big_x - 0.2040259 * big_y + 1.0572252 * big_z;
    return .{
        srgbEncode(r_linear),
        srgbEncode(g_linear),
        srgbEncode(b_linear),
    };
}

fn srgbEncode(linear: f64) u8 {
    const clamped = if (linear <= 0.0) 0.0 else if (linear >= 1.0) 1.0 else linear;
    const gamma = if (clamped <= 0.0031308)
        12.92 * clamped
    else
        1.055 * std.math.pow(f64, clamped, 1.0 / 2.4) - 0.055;
    const scaled = @round(gamma * 255.0);
    if (scaled <= 0.0) return 0;
    if (scaled >= 255.0) return 255;
    return @intFromFloat(scaled);
}

/// Converts an sRGB color to CIE 1931 xy chromaticity for CLIP v2 writes.
pub fn rgbToXy(rgb: [3]u8) [2]f64 {
    const r = srgbDecode(rgb[0]);
    const g = srgbDecode(rgb[1]);
    const b = srgbDecode(rgb[2]);
    const big_x = 0.4124564 * r + 0.3575761 * g + 0.1804375 * b;
    const big_y = 0.2126729 * r + 0.7151522 * g + 0.0721750 * b;
    const big_z = 0.0193339 * r + 0.1191920 * g + 0.9503041 * b;
    const sum = big_x + big_y + big_z;
    if (!std.math.isFinite(sum) or sum <= 1.0e-9) return .{ 0.3127, 0.3290 };
    var x = big_x / sum;
    var y = big_y / sum;
    if (!std.math.isFinite(x)) x = 0.3127;
    if (!std.math.isFinite(y)) y = 0.3290;
    x = std.math.clamp(x, 0.0, 1.0);
    y = std.math.clamp(y, 0.0, 1.0);
    if (y <= 0.0) y = 0.3290;
    return .{ x, y };
}

fn srgbDecode(channel: u8) f64 {
    const normalized = @as(f64, @floatFromInt(channel)) / 255.0;
    if (normalized <= 0.04045) return normalized / 12.92;
    return std.math.pow(f64, (normalized + 0.055) / 1.055, 2.4);
}

pub const ResourceKind = enum {
    light,
    motion,
    light_level,
    temperature,
    device_power,
    button,

    pub fn fromTypeName(name: []const u8) ?ResourceKind {
        if (std.mem.eql(u8, name, "light")) return .light;
        if (std.mem.eql(u8, name, "motion")) return .motion;
        if (std.mem.eql(u8, name, "light_level")) return .light_level;
        if (std.mem.eql(u8, name, "temperature")) return .temperature;
        if (std.mem.eql(u8, name, "device_power")) return .device_power;
        if (std.mem.eql(u8, name, "button")) return .button;
        return null;
    }

    pub fn cliTypeName(self: ResourceKind) []const u8 {
        return switch (self) {
            .light => "light",
            .motion => "motion",
            .light_level => "light_level",
            .temperature => "temperature",
            .device_power => "device_power",
            .button => "button",
        };
    }
};

pub const Supported = struct {
    power: bool = false,
    brightness: bool = false,
    color_temperature: bool = false,
    rgb: bool = false,
    motion: bool = false,
    illuminance: bool = false,
    temperature: bool = false,
    battery: bool = false,
    button: bool = false,

    pub fn eql(a: Supported, b: Supported) bool {
        return std.meta.eql(a, b);
    }
};

pub const ButtonReport = struct {
    event: []const u8,
    updated: []const u8 = "",
};

pub const StateValues = struct {
    power: ?bool = null,
    brightness: ?i64 = null,
    color_temperature: ?i64 = null,
    rgb: ?[3]u8 = null,
    motion: ?bool = null,
    illuminance: ?i64 = null,
    temperature: ?i64 = null,
    battery: ?i64 = null,
    button: ?ButtonReport = null,
};

pub const ParsedService = struct {
    id: []const u8,
    kind: ResourceKind,
    owner_id: ?[]const u8 = null,
    name: []const u8 = "",
    supported: Supported = .{},
    state: StateValues = .{},
};

pub const ParsedDevice = struct {
    id: []const u8,
    name: []const u8 = "",
    service_ids: []const []const u8 = &.{},
};

pub const ParsedResources = struct {
    devices: []ParsedDevice = &.{},
    services: []ParsedService = &.{},
};

fn parseDeviceObject(arena: std.mem.Allocator, object: std.json.ObjectMap) ParseError!ParsedDevice {
    const id = try requiredString(object, "id");
    if (!validResourceId(id)) return error.InvalidResponse;
    var name: []const u8 = "";
    if (try optionalObject(object, "metadata")) |metadata| {
        name = (try optionalString(metadata, "name")) orelse "";
    }
    if (name.len > max_name_len) return error.InvalidResponse;
    for (name) |char| {
        if (char < 0x20 or char == 0x7f) return error.InvalidResponse;
    }
    var service_ids: []const []const u8 = &.{};
    if (object.get("services")) |services_value| {
        const items = try asArray(services_value);
        const list = try arena.alloc([]const u8, items.len);
        for (items, 0..) |item, index| {
            const service_obj = try asObject(item);
            const rid = try requiredString(service_obj, "rid");
            if (!validResourceId(rid)) return error.InvalidResponse;
            list[index] = rid;
        }
        service_ids = list;
    }
    return .{ .id = id, .name = name, .service_ids = service_ids };
}

const ParsedFields = struct { supported: Supported, state: StateValues };

fn parseLight(
    arena: std.mem.Allocator,
    object: std.json.ObjectMap,
    strict: bool,
) ParseError!ParsedFields {
    _ = arena;
    var supported = Supported{ .power = false };
    var state = StateValues{};

    if (object.get("on")) |on_value| {
        const result = parseOnValue(on_value);
        if (result) |parsed| {
            supported.power = true;
            state.power = parsed;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => if (strict) return error.InvalidResponse,
        }
    }
    if (object.get("dimming")) |dimming_value| {
        const result = parseDimmingValue(dimming_value);
        if (result) |parsed| {
            supported.brightness = true;
            state.brightness = parsed;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => if (strict) return error.InvalidResponse,
        }
    }
    if (object.get("color_temperature")) |ct_value| {
        const result = parseColorTemperatureValue(ct_value);
        if (result) |parsed| {
            supported.color_temperature = true;
            state.color_temperature = parsed;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => if (strict) return error.InvalidResponse,
        }
    }
    if (object.get("color")) |color_value| {
        const result = parseColorValue(color_value);
        if (result) |parsed| {
            supported.rgb = true;
            state.rgb = parsed;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => if (strict) return error.InvalidResponse,
        }
    }
    if (optionalObject(object, "capabilities") catch null) |capabilities| {
        if (optionalObject(capabilities, "control") catch null) |control| {
            if (control.get("dimming")) |value| {
                if (value == .object) supported.brightness = true;
            }
            if (control.get("colortemperature")) |value| {
                if (value == .object) supported.color_temperature = true;
            }
            if (control.get("color")) |value| {
                if (value == .object) supported.rgb = true;
            }
        }
    }
    return .{ .supported = supported, .state = state };
}

fn parseOnValue(value: std.json.Value) ParseError!?bool {
    const object = try asObject(value);
    if (object.get("on")) |on_value| {
        return switch (on_value) {
            .bool => |flag| flag,
            else => error.InvalidResponse,
        };
    }
    return error.InvalidResponse;
}

fn parseDimmingValue(value: std.json.Value) ParseError!?i64 {
    const object = try asObject(value);
    const brightness = object.get("brightness") orelse return error.InvalidResponse;
    return try parseBrightness(brightness);
}

fn parseColorTemperatureValue(value: std.json.Value) ParseError!?i64 {
    const object = try asObject(value);
    const valid = try optionalBool(object, "mirek_valid");
    if (object.get("mirek")) |mirek_value| {
        if (mirek_value == .null) return null;
        if (valid != null and !valid.?) return null;
        return try parseMirek(mirek_value);
    }
    return null;
}

fn parseColorValue(value: std.json.Value) ParseError!?[3]u8 {
    const object = try asObject(value);
    const xy_value = object.get("xy") orelse return null;
    if (xy_value == .null) return null;
    const xy = try asObject(xy_value);
    const x_value = xy.get("x") orelse return error.InvalidResponse;
    const y_value = xy.get("y") orelse return error.InvalidResponse;
    const x = try numberToFloat(x_value);
    const y = try numberToFloat(y_value);
    return try xyToRgb(x, y);
}

fn numberToFloat(value: std.json.Value) ParseError!f64 {
    return switch (value) {
        .integer => |int| @floatFromInt(int),
        .float => |float| float,
        else => error.InvalidResponse,
    };
}

fn parseMotion(object: std.json.ObjectMap, strict: bool) ParseError!ParsedFields {
    if (object.get("motion")) |motion_value| {
        const result = parseMotionValue(motion_value);
        if (result) |parsed| {
            return .{
                .supported = .{ .motion = true },
                .state = .{ .motion = parsed },
            };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => if (strict) return error.InvalidResponse,
        }
    } else if (strict) {
        return error.InvalidResponse;
    }
    return .{ .supported = .{ .motion = true }, .state = .{} };
}

fn parseMotionValue(value: std.json.Value) ParseError!?bool {
    const object = try asObject(value);
    if (try optionalBool(object, "motion_valid")) |valid| {
        if (!valid) return null;
    }
    if (object.get("motion")) |motion| {
        return switch (motion) {
            .bool => |flag| flag,
            .null => null,
            else => error.InvalidResponse,
        };
    }
    if (try optionalObject(object, "motion_report")) |report| {
        if (report.get("motion")) |motion| {
            return switch (motion) {
                .bool => |flag| flag,
                else => error.InvalidResponse,
            };
        }
    }
    return error.InvalidResponse;
}

fn parseLightLevel(object: std.json.ObjectMap, strict: bool) ParseError!ParsedFields {
    if (object.get("light")) |light_value| {
        const result = parseLightLevelValue(light_value);
        if (result) |parsed| {
            return .{
                .supported = .{ .illuminance = true },
                .state = .{ .illuminance = parsed },
            };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => if (strict) return error.InvalidResponse,
        }
    } else if (strict) {
        return error.InvalidResponse;
    }
    return .{ .supported = .{ .illuminance = true }, .state = .{} };
}

fn parseLightLevelValue(value: std.json.Value) ParseError!?i64 {
    const object = try asObject(value);
    if (try optionalBool(object, "light_level_valid")) |valid| {
        if (!valid) return null;
    }
    if (object.get("light_level")) |level| {
        if (level == .null) return null;
        return try parseIlluminance(level);
    }
    if (try optionalObject(object, "light_level_report")) |report| {
        if (report.get("light_level")) |level| return try parseIlluminance(level);
    }
    return error.InvalidResponse;
}

fn parseTemperature(object: std.json.ObjectMap, strict: bool) ParseError!ParsedFields {
    if (object.get("temperature")) |temperature_value| {
        const result = parseTemperatureValue(temperature_value);
        if (result) |parsed| {
            return .{
                .supported = .{ .temperature = true },
                .state = .{ .temperature = parsed },
            };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => if (strict) return error.InvalidResponse,
        }
    } else if (strict) {
        return error.InvalidResponse;
    }
    return .{ .supported = .{ .temperature = true }, .state = .{} };
}

fn parseTemperatureValue(value: std.json.Value) ParseError!?i64 {
    const object = try asObject(value);
    if (try optionalBool(object, "temperature_valid")) |valid| {
        if (!valid) return null;
    }
    if (object.get("temperature")) |temperature| {
        if (temperature == .null) return null;
        return try parseTemperatureTenths(temperature);
    }
    if (try optionalObject(object, "temperature_report")) |report| {
        if (report.get("temperature")) |temperature| return try parseTemperatureTenths(temperature);
    }
    return error.InvalidResponse;
}

fn parseDevicePower(object: std.json.ObjectMap, strict: bool) ParseError!ParsedFields {
    if (object.get("power_state")) |power_value| {
        const result = parseBatteryStateValue(power_value);
        if (result) |parsed| {
            return .{
                .supported = .{ .battery = true },
                .state = .{ .battery = parsed },
            };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => if (strict) return error.InvalidResponse,
        }
    } else if (strict) {
        return error.InvalidResponse;
    }
    return .{ .supported = .{ .battery = true }, .state = .{} };
}

fn parseBatteryStateValue(value: std.json.Value) ParseError!?i64 {
    const object = try asObject(value);
    const level = object.get("battery_level") orelse return error.InvalidResponse;
    if (level == .null) return null;
    return try parseBattery(level);
}

fn parseButton(object: std.json.ObjectMap, strict: bool) ParseError!ParsedFields {
    var state = StateValues{};
    if (object.get("button")) |button_value| {
        const result = parseButtonValue(button_value);
        if (result) |parsed| {
            state.button = parsed;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => if (strict) return error.InvalidResponse,
        }
    } else if (strict) {
        return error.InvalidResponse;
    }
    return .{ .supported = .{ .button = true }, .state = state };
}

fn parseButtonValue(value: std.json.Value) ParseError!?ButtonReport {
    const object = try asObject(value);
    const report_value = object.get("button_report") orelse return null;
    if (report_value == .null) return null;
    const report = try asObject(report_value);
    const event_name = (try optionalString(report, "event")) orelse return null;
    if (!checkBoundedString(event_name, max_button_event_len, false)) return error.InvalidResponse;
    const updated = (try optionalString(report, "updated")) orelse "";
    if (updated.len > 64) return error.InvalidResponse;
    for (updated) |char| {
        if (char < 0x20 or char == 0x7f) return error.InvalidResponse;
    }
    return .{ .event = event_name, .updated = updated };
}

fn parseServiceObject(
    arena: std.mem.Allocator,
    object: std.json.ObjectMap,
    kind: ResourceKind,
    strict: bool,
) ParseError!ParsedService {
    const id = try requiredString(object, "id");
    if (!validResourceId(id)) return error.InvalidResponse;
    var owner_id: ?[]const u8 = null;
    if (try optionalObject(object, "owner")) |owner| {
        const rid = try requiredString(owner, "rid");
        if (!validResourceId(rid)) return error.InvalidResponse;
        owner_id = rid;
    }
    var name: []const u8 = "";
    if (try optionalObject(object, "metadata")) |metadata| {
        name = (try optionalString(metadata, "name")) orelse "";
    }
    if (name.len > max_name_len) return error.InvalidResponse;
    for (name) |char| {
        if (char < 0x20 or char == 0x7f) return error.InvalidResponse;
    }

    const parsed = switch (kind) {
        .light => try parseLight(arena, object, strict),
        .motion => try parseMotion(object, strict),
        .light_level => try parseLightLevel(object, strict),
        .temperature => try parseTemperature(object, strict),
        .device_power => try parseDevicePower(object, strict),
        .button => try parseButton(object, strict),
    };
    return .{
        .id = id,
        .kind = kind,
        .owner_id = owner_id,
        .name = name,
        .supported = parsed.supported,
        .state = parsed.state,
    };
}

fn containsId(ids: []const []const u8, id: []const u8) bool {
    for (ids) |known| {
        if (std.mem.eql(u8, known, id)) return true;
    }
    return false;
}

/// Parses `/clip/v2/resource` payloads strictly. Any malformed supported
/// resource fails the whole response so callers never stage partial state.
pub fn parseResources(arena: std.mem.Allocator, body: []const u8) ParseError!ParsedResources {
    const root_value = try parseJson(arena, body);
    const root = try asObject(root_value);
    const data_value = root.get("data") orelse return error.InvalidResponse;
    const data = try asArray(data_value);

    var devices: std.ArrayList(ParsedDevice) = .empty;
    defer devices.deinit(arena);
    var services: std.ArrayList(ParsedService) = .empty;
    defer services.deinit(arena);
    var seen_service_ids: std.ArrayList([]const u8) = .empty;
    defer seen_service_ids.deinit(arena);
    var seen_device_ids: std.ArrayList([]const u8) = .empty;
    defer seen_device_ids.deinit(arena);

    for (data) |item| {
        const object = try asObject(item);
        const type_name = try requiredString(object, "type");
        if (std.mem.eql(u8, type_name, "device")) {
            const device = try parseDeviceObject(arena, object);
            if (containsId(seen_device_ids.items, device.id)) return error.InvalidResponse;
            try seen_device_ids.append(arena, device.id);
            try devices.append(arena, device);
            continue;
        }
        const kind = ResourceKind.fromTypeName(type_name) orelse continue;
        const service = try parseServiceObject(arena, object, kind, true);
        if (containsId(seen_service_ids.items, service.id)) return error.InvalidResponse;
        try seen_service_ids.append(arena, service.id);
        try services.append(arena, service);
    }

    return .{
        .devices = try devices.toOwnedSlice(arena),
        .services = try services.toOwnedSlice(arena),
    };
}

pub const Fragment = struct {
    id: []const u8,
    kind: ResourceKind,
    owner_id: ?[]const u8 = null,
    supported: Supported = .{},
    state: StateValues = .{},
};

/// Parses one resource from an event stream tolerantly: malformed individual
/// state fields are skipped while the remaining valid fields survive.
pub fn parseFragment(arena: std.mem.Allocator, value: std.json.Value) ParseError!Fragment {
    const object = try asObject(value);
    const id = try requiredString(object, "id");
    if (!validResourceId(id)) return error.InvalidResponse;
    const type_name = try requiredString(object, "type");
    const kind = ResourceKind.fromTypeName(type_name) orelse return error.InvalidResponse;
    var owner_id: ?[]const u8 = null;
    if (optionalObject(object, "owner") catch null) |owner| {
        owner_id = optionalString(owner, "rid") catch null;
        if (owner_id) |rid| {
            if (!validResourceId(rid)) return error.InvalidResponse;
        }
    }
    const service = try parseServiceObject(arena, object, kind, false);
    return .{
        .id = id,
        .kind = kind,
        .owner_id = owner_id,
        .supported = service.supported,
        .state = service.state,
    };
}

pub const EventKind = enum { update, add, delete };

pub const EventResource = struct {
    id: []const u8,
    kind: ResourceKind,
    owner_id: ?[]const u8 = null,
    supported: Supported = .{},
    state: StateValues = .{},
};

pub const EventEnvelope = struct {
    id: []const u8 = "",
    creation_time: []const u8 = "",
    kind: EventKind,
    resources: []EventResource,
};

/// Parses one SSE `data:` payload (JSON array of event envelopes). Unknown or
/// structurally malformed envelopes/resources are skipped; the caller drops a
/// frame only when the root itself is not a JSON array.
pub fn parseEventFrame(arena: std.mem.Allocator, data: []const u8) ParseError![]EventEnvelope {
    if (data.len == 0 or data.len > max_frame_bytes) return error.InvalidResponse;
    const root_value = try parseJson(arena, data);
    const envelopes = try asArray(root_value);

    var result: std.ArrayList(EventEnvelope) = .empty;
    defer result.deinit(arena);
    for (envelopes) |envelope_value| {
        const envelope = asObject(envelope_value) catch continue;
        const type_name = (optionalString(envelope, "type") catch continue) orelse continue;
        const kind: EventKind = if (std.mem.eql(u8, type_name, "update"))
            .update
        else if (std.mem.eql(u8, type_name, "add"))
            .add
        else if (std.mem.eql(u8, type_name, "delete"))
            .delete
        else
            continue;
        const id = (optionalString(envelope, "id") catch "") orelse "";
        const creation_time = (optionalString(envelope, "creationtime") catch "") orelse "";
        const data_value = envelope.get("data") orelse continue;
        const resources_value = asArray(data_value) catch continue;

        var resources: std.ArrayList(EventResource) = .empty;
        defer resources.deinit(arena);
        for (resources_value) |resource_value| {
            if (kind == .delete) {
                const resource_obj = asObject(resource_value) catch continue;
                const resource_id = (optionalString(resource_obj, "id") catch continue) orelse continue;
                if (!validResourceId(resource_id)) continue;
                const resource_type = (optionalString(resource_obj, "type") catch continue) orelse continue;
                const resource_kind = ResourceKind.fromTypeName(resource_type) orelse continue;
                try resources.append(arena, .{ .id = resource_id, .kind = resource_kind });
                continue;
            }
            const fragment = parseFragment(arena, resource_value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidResponse => continue,
            };
            try resources.append(arena, .{
                .id = fragment.id,
                .kind = fragment.kind,
                .owner_id = fragment.owner_id,
                .supported = fragment.supported,
                .state = fragment.state,
            });
        }
        if (resources.items.len == 0 and kind == .update) continue;
        try result.append(arena, .{
            .id = id,
            .creation_time = creation_time,
            .kind = kind,
            .resources = try resources.toOwnedSlice(arena),
        });
    }
    return try result.toOwnedSlice(arena);
}

pub const SseBlock = struct {
    block: []const u8,
    consumed: usize,
};

/// Finds the next complete SSE event block (terminated by an empty line).
/// Returns null when more bytes are needed.
pub fn nextSseBlock(input: []const u8) ?SseBlock {
    if (input.len == 0) return null;
    var cursor: usize = 0;
    while (cursor < input.len) {
        const newline = std.mem.findScalarPos(u8, input, cursor, '\n') orelse return null;
        var line = input[cursor..newline];
        if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
        if (line.len == 0) {
            return .{ .block = input[0..cursor], .consumed = newline + 1 };
        }
        cursor = newline + 1;
    }
    return null;
}

pub const SseEvent = struct {
    id: []const u8 = "",
    event: []const u8 = "",
    data: []const u8,
};

/// Parses one SSE block into its fields. Returns null for comment/keepalive
/// or blocks without data. The returned data is allocated from `arena`.
pub fn parseSseBlock(arena: std.mem.Allocator, block: []const u8) ParseError!?SseEvent {
    var id: []const u8 = "";
    var event: []const u8 = "";
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(arena);
    var saw_data = false;

    var cursor: usize = 0;
    while (cursor < block.len) {
        const newline = std.mem.findScalarPos(u8, block, cursor, '\n') orelse block.len;
        var line = block[cursor..newline];
        if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
        cursor = if (newline < block.len) newline + 1 else block.len;
        if (line.len == 0) continue;
        if (line[0] == ':') continue;
        const colon = std.mem.findScalar(u8, line, ':') orelse line.len;
        const field = line[0..colon];
        var value = if (colon < line.len) line[colon + 1 ..] else "";
        if (value.len > 0 and value[0] == ' ') value = value[1..];
        if (std.mem.eql(u8, field, "data")) {
            if (saw_data) try data.append(arena, '\n');
            try data.appendSlice(arena, value);
            saw_data = true;
        } else if (std.mem.eql(u8, field, "id")) {
            if (value.len <= 128) id = value;
        } else if (std.mem.eql(u8, field, "event")) {
            if (value.len <= 64) event = value;
        }
    }
    if (!saw_data) return null;
    return .{ .id = id, .event = event, .data = try data.toOwnedSlice(arena) };
}

/// Renders the absolute CLIP v2 light body for one supported write kind.
pub fn encodeLightWrite(scratch: []u8, kind: h.Kind, value: h.Value) error{InvalidConfig, Unsupported}![]const u8 {
    return switch (kind) {
        .power => blk: {
            const flag = switch (value) {
                .boolean => |b| b,
                else => return error.InvalidConfig,
            };
            break :blk std.fmt.bufPrint(scratch, "{{\"on\":{{\"on\":{s}}}}}", .{if (flag) "true" else "false"}) catch return error.InvalidConfig;
        },
        .brightness => blk: {
            const integer = switch (value) {
                .integer => |n| n,
                else => return error.InvalidConfig,
            };
            h.validateValue(.brightness, value) catch return error.InvalidConfig;
            break :blk std.fmt.bufPrint(scratch, "{{\"dimming\":{{\"brightness\":{d}}}}}", .{integer}) catch return error.InvalidConfig;
        },
        .color_temperature => blk: {
            const integer = switch (value) {
                .integer => |n| n,
                else => return error.InvalidConfig,
            };
            h.validateValue(.color_temperature, value) catch return error.InvalidConfig;
            break :blk std.fmt.bufPrint(scratch, "{{\"color_temperature\":{{\"mirek\":{d}}}}}", .{integer}) catch return error.InvalidConfig;
        },
        .rgb => blk: {
            const rgb = switch (value) {
                .rgb => |c| c,
                else => return error.InvalidConfig,
            };
            h.validateValue(.rgb, value) catch return error.InvalidConfig;
            const xy = rgbToXy(rgb);
            break :blk std.fmt.bufPrint(scratch, "{{\"color\":{{\"xy\":{{\"x\":{d:.4},\"y\":{d:.4}}}}}}}", .{ xy[0], xy[1] }) catch return error.InvalidConfig;
        },
        else => error.Unsupported,
    };
}

fn writeErrors(body: []const u8, arena: std.mem.Allocator) []const std.json.Value {
    if (body.len == 0 or body.len > max_body_bytes) return &.{};
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 64 * 1024,
        .parse_numbers = true,
    }) catch return &.{};
    const root = asObject(value) catch return &.{};
    return asArray(root.get("errors") orelse return &.{}) catch return &.{};
}

pub fn writeAuthFailure(body: []const u8, arena: std.mem.Allocator) bool {
    for (writeErrors(body, arena)) |entry| {
        const err = asObject(entry) catch continue;
        if (err.get("type")) |kind| {
            // Numeric CLIP errors: unauthorized user and link button not pressed.
            if (kind == .integer and (kind.integer == 1 or kind.integer == 101)) return true;
        }
        for ([_][]const u8{ "type", "description" }) |field| {
            const text = requiredString(err, field) catch continue;
            if (std.ascii.eqlIgnoreCase(text, "unauthorized") or
                std.ascii.eqlIgnoreCase(text, "unauthorized user") or
                std.ascii.eqlIgnoreCase(text, "link button not pressed")) return true;
        }
    }
    return false;
}

/// Validates a write response body when present. Empty bodies are accepted;
/// malformed bodies do not undo a 2xx acceptance decision.
pub fn writeAccepted(body: []const u8, arena: std.mem.Allocator) bool {
    return body.len <= max_body_bytes and writeErrors(body, arena).len == 0;
}


test "TXT attributes and bridge identity parsing" {
    const fx = @import("fixtures.zig");
    try std.testing.expect(isHueServiceType("_hue._tcp.local."));
    try std.testing.expect(isHueServiceType("_HUE._TCP.LOCAL."));
    try std.testing.expect(!isHueServiceType("_hue._tcp.local"));
    try std.testing.expect(!isHueServiceType("_sample._tcp.local."));

    const id = extractBridgeId(fx.discovery_txt).?;
    try std.testing.expectEqualStrings(fx.primary_bridge_id, id);
    try std.testing.expectEqualStrings("001788FFFE123456", extractBridgeId(fx.discovery_txt_uppercase).?);
    try std.testing.expectEqualStrings(fx.primary_bridge_id, extractBridgeId(fx.discovery_attributes_json).?);
    try std.testing.expectEqualStrings(fx.primary_bridge_id, extractBridgeId(fx.discovery_attributes_nested_json).?);
    try std.testing.expectEqualStrings(fx.other_bridge_id, extractBridgeId(fx.discovery_txt_other_bridge).?);
    try std.testing.expect(extractBridgeId(fx.discovery_txt_missing_id) == null);
    try std.testing.expect(extractBridgeId("bridgeid=nothex") == null);
    try std.testing.expect(extractBridgeId("bridgeid=001788fffe1234567") == null);
    try std.testing.expectEqualStrings("BSB002", extractModel(fx.discovery_txt).?);

    const canonical = try canonicalBridgeId(std.testing.allocator, "001788FFFE123456");
    defer std.testing.allocator.free(canonical);
    try std.testing.expectEqualStrings(fx.primary_bridge_id, canonical);
    try std.testing.expectError(error.InvalidConfig, canonicalBridgeId(std.testing.allocator, "short"));
}

test "resource ID and endpoint policy validation" {
    try std.testing.expect(validResourceId("light-1"));
    try std.testing.expect(validResourceId("001788fffe123456"));
    try std.testing.expect(!validResourceId(""));
    try std.testing.expect(!validResourceId("../light-1"));
    try std.testing.expect(!validResourceId("light/1"));
    try std.testing.expect(!validResourceId("light 1"));
    try std.testing.expect(!validResourceId("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));

    try std.testing.expect(validEndpoint("192.0.2.10"));
    try std.testing.expect(validEndpoint("10.0.0.5"));
    try std.testing.expect(validEndpoint("192.168.1.20"));
    try std.testing.expect(validEndpoint("172.16.4.2"));
    try std.testing.expect(validEndpoint("2001:db8::10"));
    try std.testing.expect(validEndpoint("fe80::1%eth0"));
    try std.testing.expect(validEndpoint("hue-bridge.local"));
    try std.testing.expect(validEndpoint("huebridge"));
    try std.testing.expect(!validEndpoint("127.0.0.1"));
    try std.testing.expect(!validEndpoint("localhost"));
    try std.testing.expect(!validEndpoint("169.254.169.254"));
    try std.testing.expect(!validEndpoint("224.0.0.1"));
    try std.testing.expect(!validEndpoint("0.0.0.0"));
    try std.testing.expect(!validEndpoint("8.8.8.8"));
    try std.testing.expect(!validEndpoint("192.168.1.5:443"));
    try std.testing.expect(!validEndpoint("/tmp/socket"));
    try std.testing.expect(!validEndpoint("http" ++ ":" ++ "//" ++ "192.168.1.5"));
    try std.testing.expect(!validEndpoint("file" ++ ":" ++ "///etc/passwd"));
    try std.testing.expect(!validEndpoint("example.com"));
    try std.testing.expect(!validEndpoint("fe80::1:2:3:4:5:6:7:8:9"));
    try std.testing.expect(!validEndpoint("::1"));
    try std.testing.expect(!validEndpoint("ff02::1"));
    try std.testing.expect(portAllowed(null));
    try std.testing.expect(portAllowed(443));
    try std.testing.expect(!portAllowed(8443));
}

test "parseResources extracts lights, sensors, battery and buttons" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const parsed = try parseResources(arena, fx.resources_initial);
    try std.testing.expectEqual(@as(usize, 3), parsed.devices.len);
    try std.testing.expectEqual(@as(usize, 6), parsed.services.len);

    var saw_light = false;
    var saw_motion = false;
    var saw_level = false;
    var saw_temp = false;
    var saw_battery = false;
    var saw_button = false;
    for (parsed.services) |service| {
        if (service.kind == .light) {
            saw_light = true;
            try std.testing.expectEqualStrings("light-1", service.id);
            try std.testing.expectEqualStrings("dev-hue-color-1", service.owner_id.?);
            try std.testing.expect(service.supported.power);
            try std.testing.expect(service.supported.brightness);
            try std.testing.expect(service.supported.color_temperature);
            try std.testing.expect(service.supported.rgb);
            try std.testing.expectEqual(true, service.state.power.?);
            try std.testing.expectEqual(@as(i64, 72), service.state.brightness.?);
            try std.testing.expectEqual(@as(i64, 350), service.state.color_temperature.?);
            try std.testing.expect(service.state.rgb != null);
        } else if (service.kind == .motion) {
            saw_motion = true;
            try std.testing.expectEqual(true, service.state.motion.?);
        } else if (service.kind == .light_level) {
            saw_level = true;
            try std.testing.expectEqual(@as(i64, 420), service.state.illuminance.?);
        } else if (service.kind == .temperature) {
            saw_temp = true;
            try std.testing.expectEqual(@as(i64, 215), service.state.temperature.?);
        } else if (service.kind == .device_power) {
            saw_battery = true;
            try std.testing.expectEqual(@as(i64, 87), service.state.battery.?);
        } else if (service.kind == .button) {
            saw_button = true;
            try std.testing.expect(service.supported.button);
            try std.testing.expectEqualStrings("initial_press", service.state.button.?.event);
        }
    }
    try std.testing.expect(saw_light and saw_motion and saw_level and saw_temp and saw_battery and saw_button);

    const with_second = try parseResources(arena, fx.resources_with_second_bulb);
    try std.testing.expectEqual(@as(usize, 4), with_second.devices.len);
    try std.testing.expectEqual(@as(usize, 7), with_second.services.len);
}

test "parseResources rejects malformed payloads before any caller can emit" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const malformed = [_][]const u8{
        fx.malformed_not_json,
        fx.malformed_duplicate_key,
        fx.malformed_missing_data,
        fx.malformed_brightness_out_of_range,
        fx.malformed_bad_resource_id,
        fx.malformed_xy_out_of_range,
        fx.malformed_temperature_type,
        fx.malformed_missing_on_value,
        fx.malformed_second_resource_after_good,
    };
    for (malformed) |body| {
        try std.testing.expectError(error.InvalidResponse, parseResources(arena, body));
    }
    _ = try parseResources(arena, "{\"data\": []}");
}

test "rgb and xy conversion round trips primary colors" {
    const red = rgbToXy(.{ 255, 0, 0 });
    try std.testing.expectApproxEqAbs(@as(f64, 0.64), red[0], 0.03);
    try std.testing.expectApproxEqAbs(@as(f64, 0.33), red[1], 0.03);
    const white_xy = rgbToXy(.{ 255, 255, 255 });
    try std.testing.expectApproxEqAbs(@as(f64, 0.3127), white_xy[0], 0.01);
    try std.testing.expectApproxEqAbs(@as(f64, 0.3290), white_xy[1], 0.01);
    const white_rgb = try xyToRgb(0.3127, 0.3290);
    try std.testing.expect(white_rgb[0] >= 253 and white_rgb[1] >= 253 and white_rgb[2] >= 253);
    const black_xy = rgbToXy(.{ 0, 0, 0 });
    try std.testing.expectApproxEqAbs(@as(f64, 0.3127), black_xy[0], 0.001);
    try std.testing.expectError(error.InvalidResponse, xyToRgb(0.0, 0.0));
    try std.testing.expectError(error.InvalidResponse, xyToRgb(1.2, 0.1));
    try std.testing.expectError(error.InvalidResponse, xyToRgb(0.8, 0.8));
}

test "encodeLightWrite renders absolute CLIP v2 bodies and rejects bad input" {
    var buffer: [160]u8 = undefined;
    try std.testing.expectEqualStrings(
        "{\"on\":{\"on\":false}}",
        try encodeLightWrite(&buffer, .power, .{ .boolean = false }),
    );
    try std.testing.expectEqualStrings(
        "{\"dimming\":{\"brightness\":73}}",
        try encodeLightWrite(&buffer, .brightness, .{ .integer = 73 }),
    );
    try std.testing.expectEqualStrings(
        "{\"color_temperature\":{\"mirek\":300}}",
        try encodeLightWrite(&buffer, .color_temperature, .{ .integer = 300 }),
    );
    const rgb_body = try encodeLightWrite(&buffer, .rgb, .{ .rgb = .{ 255, 0, 0 } });
    try std.testing.expect(std.mem.startsWith(u8, rgb_body, "{\"color\":{\"xy\":{\"x\":"));
    try std.testing.expectError(error.InvalidConfig, encodeLightWrite(&buffer, .power, .{ .integer = 1 }));
    try std.testing.expectError(error.InvalidConfig, encodeLightWrite(&buffer, .brightness, .{ .integer = 101 }));
    try std.testing.expectError(error.InvalidConfig, encodeLightWrite(&buffer, .color_temperature, .{ .integer = 100 }));
    try std.testing.expectError(error.Unsupported, encodeLightWrite(&buffer, .motion, .{ .boolean = true }));
}

test "SSE frame splitting, parsing and tolerant event payloads" {
    const fx = @import("fixtures.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try std.testing.expect(nextSseBlock("id: 1\ndata: []\n") == null);
    const split = nextSseBlock(fx.sse_two_frames).?;
    try std.testing.expect(split.consumed < fx.sse_two_frames.len);
    const event1 = (try parseSseBlock(arena, split.block)).?;
    try std.testing.expectEqualStrings("1700000000:9", event1.id);
    const envelopes1 = try parseEventFrame(arena, event1.data);
    try std.testing.expectEqual(@as(usize, 1), envelopes1.len);
    try std.testing.expectEqual(@as(?bool, true), envelopes1[0].resources[0].state.power);
    const second = nextSseBlock(fx.sse_two_frames[split.consumed..]).?;
    const event2 = (try parseSseBlock(arena, second.block)).?;
    const envelopes2 = try parseEventFrame(arena, event2.data);
    try std.testing.expectEqual(@as(?i64, 55), envelopes2[0].resources[0].state.brightness);

    const crlf = "id: 5\r\ndata: []\r\n\r\n";
    const crlf_split = nextSseBlock(crlf).?;
    try std.testing.expectEqual(@as(usize, crlf.len), crlf_split.consumed);
    const crlf_event = (try parseSseBlock(arena, crlf_split.block)).?;
    try std.testing.expectEqualStrings("5", crlf_event.id);
    try std.testing.expectEqualStrings("[]", crlf_event.data);

    const button_event = (try parseSseBlock(arena, nextSseBlock(fx.sse_button_press).?.block)).?;
    const button_envelopes = try parseEventFrame(arena, button_event.data);
    try std.testing.expectEqual(EventKind.update, button_envelopes[0].kind);
    try std.testing.expectEqualStrings("short_press", button_envelopes[0].resources[0].state.button.?.event);
    try std.testing.expectEqualStrings("2026-01-01T00:00:03Z", button_envelopes[0].resources[0].state.button.?.updated);

    const add_event = (try parseSseBlock(arena, nextSseBlock(fx.sse_add_second_bulb).?.block)).?;
    const add_envelopes = try parseEventFrame(arena, add_event.data);
    try std.testing.expectEqual(EventKind.add, add_envelopes[0].kind);
    try std.testing.expectEqual(@as(usize, 1), add_envelopes[0].resources.len);
    try std.testing.expectEqualStrings("light-2", add_envelopes[0].resources[0].id);

    const delete_event = (try parseSseBlock(arena, nextSseBlock(fx.sse_delete_button).?.block)).?;
    const delete_envelopes = try parseEventFrame(arena, delete_event.data);
    try std.testing.expectEqual(EventKind.delete, delete_envelopes[0].kind);
    try std.testing.expectEqual(ResourceKind.button, delete_envelopes[0].resources[0].kind);

    // Malformed JSON frame is rejected as a whole, but a structurally valid
    // frame with one bad state field survives with only its valid field.
    const malformed_event = (try parseSseBlock(arena, nextSseBlock(fx.sse_malformed_json).?.block)).?;
    try std.testing.expectError(error.InvalidResponse, parseEventFrame(arena, malformed_event.data));
    const bad_event = (try parseSseBlock(arena, nextSseBlock(fx.sse_bad_fields).?.block)).?;
    const bad_envelopes = try parseEventFrame(arena, bad_event.data);
    try std.testing.expectEqual(@as(usize, 1), bad_envelopes.len);
    try std.testing.expect(bad_envelopes[0].resources[0].state.brightness == null);
    try std.testing.expect(bad_envelopes[0].resources[0].state.rgb != null);

    // Comment-only blocks are ignored without producing an event.
    try std.testing.expect((try parseSseBlock(arena, ": keepalive")) == null);
}

test "write response semantics accept empty and reject errors" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const fx = @import("fixtures.zig");
    try std.testing.expect(writeAccepted("", arena));
    try std.testing.expect(writeAccepted(fx.write_success_response, arena));
    try std.testing.expect(!writeAccepted(fx.write_error_response, arena));
    try std.testing.expect(writeAccepted("{not json", arena));
    try std.testing.expect(!writeAuthFailure(fx.write_error_response, arena));
    try std.testing.expect(!writeAuthFailure("{not json", arena));
    try std.testing.expect(!writeAuthFailure(
        \\{"errors":[{"description":"unauthorized to modify this resource"}]}
    , arena));
    try std.testing.expect(writeAuthFailure(
        \\{"errors":[{"type":8},{"description":"link button not pressed"}]}
    , arena));
    try std.testing.expect(writeAuthFailure(
        \\{"errors":[{"type":1}]}
    , arena));
}
