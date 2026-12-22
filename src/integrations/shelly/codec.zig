//! Shelly Gen2 energy-meter protocol codec.
//!
//! The driver is read-only over unauthenticated local HTTP. This module owns
//! strict bounded JSON decoding, device identity validation, mDNS TXT
//! attribute extraction and numeric channel conversion. Parsers never write
//! to a device and retain no pointers to transport response buffers.

const std = @import("std");
const h = @import("home");

pub const integration_id = "shelly";
pub const service_type = "_shelly._tcp.local.";
pub const rpc_get_device_info = "GET /rpc/Shelly.GetDeviceInfo";
pub const rpc_get_status = "GET /rpc/Shelly.GetStatus";
pub const http_port: u16 = 80;
pub const default_http_timeout_ms: u32 = 3_000;

pub const max_body_bytes: usize = 64 * 1024;
pub const max_value_len: usize = 4 * 1024;
pub const max_settings_bytes: usize = 4 * 1024;
pub const max_json_depth: usize = 32;
pub const max_txt_bytes: usize = 8 * 1024;
pub const max_channels: usize = 8;
pub const max_device_id_len: usize = 64;
pub const max_app_len: usize = 32;
pub const max_model_len: usize = 64;
pub const max_name_len: usize = 128;

pub const ParseError = error{ InvalidResponse, OutOfMemory };

const em1_prefix = "em1:";
const em1data_prefix = "em1data:";

/// Energy-meter apps accepted by the Shelly Gen2 contract. The vendor uses
/// product-specific names such as ProEM; the contains-EM rule admits reviewed
/// variants while rejecting unrelated relay, plug and sensor apps.
pub const energy_meter_apps = [_][]const u8{
    "ProEM",
    "ProEM50",
    "ProEM-50",
    "EM",
    "EM1",
    "EM2",
    "ShellyEM",
    "ShellyEM3",
    "ShellyProEM",
    "ShellyProEM50",
};

pub fn isShellyServiceType(value: []const u8) bool {
    if (value.len != service_type.len) return false;
    return std.ascii.eqlIgnoreCase(value, service_type);
}

/// Intersection of discovery normalization with the stable device identifier.
/// Normalized DNS instance names may carry one trailing dot; the identity hint
/// itself never does.
pub fn instanceIdentity(raw: []const u8) ?[]const u8 {
    var value = raw;
    if (value.len != 0 and value[value.len - 1] == '.') value = value[0 .. value.len - 1];
    if (!validDeviceId(value)) return null;
    return value;
}

fn validDeviceIdChar(character: u8) bool {
    return (character >= 'a' and character <= 'z') or
        (character >= '0' and character <= '9') or
        character == '-' or character == '_';
}

/// Stable lowercase Shelly device identifier, for example
/// `shellyproem50-001122334455`.
pub fn validDeviceId(value: []const u8) bool {
    if (value.len == 0 or value.len > max_device_id_len) return false;
    for (value, 0..) |character, index| {
        if (!validDeviceIdChar(character)) return false;
        const alnum = (character >= 'a' and character <= 'z') or (character >= '0' and character <= '9');
        if ((index == 0 or index == value.len - 1) and !alnum) return false;
    }
    return true;
}

fn validAppToken(value: []const u8) bool {
    if (value.len == 0 or value.len > max_app_len) return false;
    for (value, 0..) |character, index| {
        const alnum = (character >= 'a' and character <= 'z') or
            (character >= 'A' and character <= 'Z') or
            (character >= '0' and character <= '9');
        if (!alnum and character != '-' and character != '_') return false;
        if (index == 0 and !alnum) return false;
    }
    return true;
}

pub fn isEnergyMeterApp(value: []const u8) bool {
    if (!validAppToken(value)) return false;
    for (energy_meter_apps) |known| {
        if (std.mem.eql(u8, value, known)) return true;
    }
    return std.mem.find(u8, value, "EM") != null;
}

pub fn validModel(value: []const u8) bool {
    if (value.len == 0 or value.len > max_model_len) return false;
    for (value) |character| {
        if (character < 0x20 or character > 0x7e) return false;
        if (character == '"' or character == '\\') return false;
    }
    return true;
}

fn validDisplayName(value: []const u8) bool {
    if (value.len == 0 or value.len > max_name_len) return false;
    if (!std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |character| {
        if (character < 0x20 or character == 0x7f) return false;
    }
    return true;
}

fn isTxtSeparator(character: u8) bool {
    return character == '\n' or character == ';';
}

/// Extracts one unambiguous attribute from normalized mDNS TXT metadata
/// encoded as newline-separated or semicolon-separated `key=value` pairs.
pub fn txtAttribute(attributes: []const u8, key: []const u8) ?[]const u8 {
    if (attributes.len == 0 or attributes.len > max_txt_bytes or key.len == 0) return null;
    var result: ?[]const u8 = null;
    var index: usize = 0;
    while (index < attributes.len) {
        var end = index;
        while (end < attributes.len and !isTxtSeparator(attributes[end])) : (end += 1) {}
        const raw = attributes[index..end];
        index = if (end < attributes.len) end + 1 else end;
        const entry = std.mem.trim(u8, raw, " \t\r");
        if (entry.len == 0) continue;
        const equals = std.mem.indexOfScalar(u8, entry, '=') orelse continue;
        const raw_key = std.mem.trim(u8, entry[0..equals], " \t");
        if (raw_key.len == 0 or !std.mem.eql(u8, raw_key, key)) continue;
        if (result != null) return null;
        var value = std.mem.trim(u8, entry[equals + 1 ..], " \t");
        if (value.len >= 2 and
            ((value[0] == '"' and value[value.len - 1] == '"') or
                (value[0] == '\'' and value[value.len - 1] == '\'')))
        {
            value = value[1 .. value.len - 1];
        }
        if (!std.unicode.utf8ValidateSlice(value)) return null;
        for (value) |character| {
            if (character < 0x20 or character == 0x7f) return null;
        }
        result = value;
    }
    return result;
}

pub fn txtGen(attributes: []const u8) ?u16 {
    const text = txtAttribute(attributes, "gen") orelse return null;
    if (text.len == 0 or text.len > 2) return null;
    var value: u16 = 0;
    for (text) |character| {
        if (character < '0' or character > '9') return null;
        value = value * 10 + @as(u16, character - '0');
    }
    return value;
}

pub fn txtEnergyMeterApp(attributes: []const u8) ?[]const u8 {
    const app = txtAttribute(attributes, "app") orelse return null;
    if (!isEnergyMeterApp(app)) return null;
    return app;
}

pub fn validEndpoint(value: []const u8) bool {
    return h.lan_address.validEndpoint(value);
}

pub fn portAllowed(port: ?u16) bool {
    return port == null or port.? == http_port;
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
        .max_value_len = max_value_len,
        .parse_numbers = true,
        .allocate = .alloc_if_needed,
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

fn requireString(object: std.json.ObjectMap, name: []const u8) ParseError![]const u8 {
    const value = object.get(name) orelse return error.InvalidResponse;
    return switch (value) {
        .string => |text| text,
        else => error.InvalidResponse,
    };
}

pub const DeviceInfo = struct {
    id: []const u8,
    app: []const u8,
    model: []const u8,
    gen: u8,
    name: ?[]const u8 = null,
};

/// Parses and validates `Shelly.GetDeviceInfo`. The returned strings are
/// owned by `arena`, so they remain valid after the transport reuses its
/// response body. Authentication must be disabled and the app must be an
/// energy meter; unsupported devices fail closed.
pub fn parseDeviceInfo(arena: std.mem.Allocator, body: []const u8) ParseError!DeviceInfo {
    const value = try parseJson(arena, body);
    const object = try asObject(value);

    const raw_id = try requireString(object, "id");
    if (!validDeviceId(raw_id)) return error.InvalidResponse;
    const raw_app = try requireString(object, "app");
    if (!isEnergyMeterApp(raw_app)) return error.InvalidResponse;
    const raw_model = try requireString(object, "model");
    if (!validModel(raw_model)) return error.InvalidResponse;

    const gen_value = object.get("gen") orelse return error.InvalidResponse;
    const gen_number = switch (gen_value) {
        .integer => |integer| integer,
        else => return error.InvalidResponse,
    };
    if (gen_number < 2 or gen_number > 9) return error.InvalidResponse;

    const auth_value = object.get("auth_en") orelse return error.InvalidResponse;
    const auth_enabled = switch (auth_value) {
        .bool => |flag| flag,
        else => return error.InvalidResponse,
    };
    if (auth_enabled) return error.InvalidResponse;

    var raw_name: ?[]const u8 = null;
    if (object.get("name")) |name_value| {
        switch (name_value) {
            .null => {},
            .string => |text| {
                if (text.len != 0) {
                    if (!validDisplayName(text)) return error.InvalidResponse;
                    raw_name = text;
                }
            },
            else => return error.InvalidResponse,
        }
    }

    const id = try arena.dupe(u8, raw_id);
    const app = try arena.dupe(u8, raw_app);
    const model = try arena.dupe(u8, raw_model);
    var name: ?[]const u8 = null;
    if (raw_name) |text| name = try arena.dupe(u8, text);

    return .{
        .id = id,
        .app = app,
        .model = model,
        .gen = @intCast(gen_number),
        .name = name,
    };
}

/// Human-readable base label for a meter channel. A user-configured device
/// name wins; otherwise ProEM uses a friendly product name and other accepted
/// apps fall back to their app identifier.
pub fn displayBase(info: DeviceInfo) []const u8 {
    if (info.name) |name| {
        if (name.len != 0) return name;
    }
    if (std.mem.eql(u8, info.app, "ProEM")) return "Shelly Pro EM";
    if (info.app.len != 0) return info.app;
    return info.id;
}

pub const Channel = struct {
    index: u8,
    act_power: i64,
    total_act_energy: i64,
    total_act_ret_energy: i64,
};

pub const Status = struct {
    channels: []Channel,
};

const RawEm1 = struct {
    index: u8,
    act_power: i64,
};

const RawEm1Data = struct {
    index: u8,
    total_act_energy: i64,
    total_act_ret_energy: i64,
};

fn parseChannelIndex(text: []const u8) ?u8 {
    if (text.len == 0 or text.len > 3) return null;
    if (text.len > 1 and text[0] == '0') return null;
    var value: u16 = 0;
    for (text) |character| {
        if (character < '0' or character > '9') return null;
        value = value * 10 + @as(u16, character - '0');
        if (value > 255) return null;
    }
    return @intCast(value);
}

fn convertMeasurement(value: std.json.Value, kind: h.Kind) ParseError!i64 {
    const descriptor = h.descriptor(kind);
    const min = descriptor.min orelse return error.InvalidResponse;
    const max = descriptor.max orelse return error.InvalidResponse;
    switch (value) {
        .integer => |integer| {
            h.validateValue(kind, .{ .integer = integer }) catch return error.InvalidResponse;
            return integer;
        },
        .float => |number| {
            if (!std.math.isFinite(number)) return error.InvalidResponse;
            const min_float: f64 = @floatFromInt(min);
            const max_float: f64 = @floatFromInt(max);
            if (number < min_float or number > max_float) return error.InvalidResponse;
            const rounded = @round(number);
            if (rounded < min_float or rounded > max_float) return error.InvalidResponse;
            const result: i64 = @intFromFloat(rounded);
            h.validateValue(kind, .{ .integer = result }) catch return error.InvalidResponse;
            return result;
        },
        else => return error.InvalidResponse,
    }
}

fn channelLessThan(_: void, left: Channel, right: Channel) bool {
    return left.index < right.index;
}

/// Parses `Shelly.GetStatus`, extracting matching `em1:<n>` and
/// `em1data:<n>` channels sorted by ascending channel index. All channels are
/// validated before a result is returned; malformed, missing, negative energy,
/// non-finite, overflowing or out-of-range values fail closed.
pub fn parseStatus(arena: std.mem.Allocator, body: []const u8) ParseError!Status {
    const value = try parseJson(arena, body);
    const object = try asObject(value);

    var em1_items: std.ArrayList(RawEm1) = .empty;
    var data_items: std.ArrayList(RawEm1Data) = .empty;

    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        const key = entry.key_ptr.*;
        const raw_value = entry.value_ptr.*;
        if (std.mem.startsWith(u8, key, em1data_prefix)) {
            if (data_items.items.len >= max_channels) return error.InvalidResponse;
            const index = parseChannelIndex(key[em1data_prefix.len..]) orelse return error.InvalidResponse;
            const object_value = try asObject(raw_value);
            const energy_raw = object_value.get("total_act_energy") orelse return error.InvalidResponse;
            const returned_raw = object_value.get("total_act_ret_energy") orelse return error.InvalidResponse;
            const total_act_energy = try convertMeasurement(energy_raw, .energy);
            const total_act_ret_energy = try convertMeasurement(returned_raw, .energy_returned);
            for (data_items.items) |existing| {
                if (existing.index == index) return error.InvalidResponse;
            }
            try data_items.append(arena, .{
                .index = index,
                .total_act_energy = total_act_energy,
                .total_act_ret_energy = total_act_ret_energy,
            });
        } else if (std.mem.startsWith(u8, key, em1_prefix)) {
            if (em1_items.items.len >= max_channels) return error.InvalidResponse;
            const index = parseChannelIndex(key[em1_prefix.len..]) orelse return error.InvalidResponse;
            const object_value = try asObject(raw_value);
            const power_raw = object_value.get("act_power") orelse return error.InvalidResponse;
            const act_power = try convertMeasurement(power_raw, .power_flow);
            for (em1_items.items) |existing| {
                if (existing.index == index) return error.InvalidResponse;
            }
            try em1_items.append(arena, .{
                .index = index,
                .act_power = act_power,
            });
        }
    }

    if (em1_items.items.len == 0) return error.InvalidResponse;
    if (em1_items.items.len != data_items.items.len) return error.InvalidResponse;

    const channels = try arena.alloc(Channel, em1_items.items.len);
    for (em1_items.items, 0..) |em1, position| {
        var matched: ?RawEm1Data = null;
        for (data_items.items) |candidate| {
            if (candidate.index == em1.index) {
                matched = candidate;
                break;
            }
        }
        const data = matched orelse return error.InvalidResponse;
        channels[position] = .{
            .index = em1.index,
            .act_power = em1.act_power,
            .total_act_energy = data.total_act_energy,
            .total_act_ret_energy = data.total_act_ret_energy,
        };
    }
    for (data_items.items) |data| {
        var matched = false;
        for (em1_items.items) |em1| {
            if (em1.index == data.index) {
                matched = true;
                break;
            }
        }
        if (!matched) return error.InvalidResponse;
    }

    std.mem.sort(Channel, channels, {}, channelLessThan);
    return .{ .channels = channels };
}

pub fn formatEndpoint(buffer: []u8, index: u8) ![]const u8 {
    return std.fmt.bufPrint(buffer, "em1:{d}", .{index});
}

test "TXT attribute parsing accepts newline and semicolon records and rejects ambiguity" {
    try std.testing.expectEqualStrings(
        "2",
        txtAttribute("gen=2\napp=ProEM\nver=1.2.0", "gen").?,
    );
    try std.testing.expectEqualStrings(
        "ProEM",
        txtAttribute("gen=2;app=ProEM;ver=1.2.0", "app").?,
    );
    try std.testing.expectEqualStrings("ProEM", txtAttribute("gen=2\r\napp=\"ProEM\"", "app").?);
    try std.testing.expect(txtAttribute("gen=2\napp=ProEM", "missing") == null);
    try std.testing.expect(txtAttribute("gen=2\ngen=3", "gen") == null);
    try std.testing.expectEqual(@as(?u16, 2), txtGen("gen=2;app=ProEM"));
    try std.testing.expect(txtGen("gen=1;app=ProEM") == 1);
    try std.testing.expect(txtGen("gen=+2") == null);
    try std.testing.expect(txtGen("gen=abc") == null);
    try std.testing.expect(txtGen("app=ProEM") == null);
}

test "device id, app and model validation is strict" {
    try std.testing.expect(validDeviceId("shellyproem50-001122334455"));
    try std.testing.expect(validDeviceId("shellyem3-abc123"));
    try std.testing.expect(!validDeviceId("ShellyProEM50-001122334455"));
    try std.testing.expect(!validDeviceId("shelly proem50"));
    try std.testing.expect(!validDeviceId("-shellyproem50"));
    try std.testing.expect(!validDeviceId("shellyproem50-"));
    try std.testing.expect(!validDeviceId(""));

    try std.testing.expect(isEnergyMeterApp("ProEM"));
    try std.testing.expect(isEnergyMeterApp("EM"));
    try std.testing.expect(isEnergyMeterApp("ShellyEM"));
    try std.testing.expect(isEnergyMeterApp("ShellyProEM50"));
    try std.testing.expect(!isEnergyMeterApp("Plus1PM"));
    try std.testing.expect(!isEnergyMeterApp("Proem"));
    try std.testing.expect(!isEnergyMeterApp(""));
    try std.testing.expect(!isEnergyMeterApp("REMOTE EMITTER"));
    try std.testing.expect(validModel("SPEM-002CEBEU50"));
    try std.testing.expect(!validModel(""));
    try std.testing.expect(!validModel("bad\"model"));
    try std.testing.expect(!validModel("bad\\model"));
    try std.testing.expect(isShellyServiceType("_shelly._tcp.local."));
    try std.testing.expect(isShellyServiceType("_SHELLY._tcp.local."));
    try std.testing.expect(!isShellyServiceType("_hue._tcp.local."));
}

test "device info parser validates gen app auth id model and optional name" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const good = "{\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":2,\"auth_en\":false,\"name\":\"Utility panel\",\"mac\":\"001122334455\",\"fw_id\":\"20240101\"}";
    const info = try parseDeviceInfo(arena, good);
    try std.testing.expectEqualStrings("shellyproem50-001122334455", info.id);
    try std.testing.expectEqualStrings("ProEM", info.app);
    try std.testing.expectEqualStrings("SPEM-002CEBEU50", info.model);
    try std.testing.expectEqual(@as(u8, 2), info.gen);
    try std.testing.expectEqualStrings("Utility panel", info.name.?);
    try std.testing.expectEqualStrings("Utility panel", displayBase(info));

    const unnamed = try parseDeviceInfo(arena, "{\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":9,\"auth_en\":false}");
    try std.testing.expect(unnamed.name == null);
    try std.testing.expectEqualStrings("Shelly Pro EM", displayBase(unnamed));

    const other_app = try parseDeviceInfo(arena, "{\"id\":\"shellyem3-001122334455\",\"app\":\"ShellyEM\",\"model\":\"SHEM-3\",\"gen\":2,\"auth_en\":false,\"name\":null}");
    try std.testing.expectEqualStrings("ShellyEM", displayBase(other_app));

    const malformed = [_][]const u8{
        "",
        "{",
        "[]",
        "{\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":2,\"auth_en\":false}",
        "{\"id\":\"ShellyProEM50-001122334455\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":2,\"auth_en\":false}",
        "{\"id\":\"shellyproem50-001122334455\",\"app\":\"Plus1PM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":2,\"auth_en\":false}",
        "{\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"gen\":2,\"auth_en\":false}",
        "{\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":1,\"auth_en\":false}",
        "{\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":10,\"auth_en\":false}",
        "{\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":2,\"auth_en\":true}",
        "{\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":2}",
        "{\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"model\":\"\",\"gen\":2,\"auth_en\":false}",
        "{\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":2,\"auth_en\":false,\"name\":7}",
        "{\"id\":\"shellyproem50-001122334455\",\"id\":\"shellyproem50-001122334455\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"gen\":2,\"auth_en\":false}",
    };
    for (malformed) |body| {
        try std.testing.expectError(error.InvalidResponse, parseDeviceInfo(arena, body));
    }

    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(std.testing.allocator);
    try deep.appendSlice(std.testing.allocator, "{\"x\":");
    var depth: usize = 0;
    while (depth < max_json_depth + 1) : (depth += 1) try deep.append(std.testing.allocator, '[');
    try std.testing.expectError(error.InvalidResponse, parseDeviceInfo(arena, deep.items));
}

test "status parser sorts channels and rounds signed power and cumulative energies" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const body =
        \\{
        \\  "sys": {"device": {"name": "Utility panel"}},
        \\  "em1:1": {"id": 1, "act_power": 789.6, "voltage": 230.2},
        \\  "em1data:1": {"id": 1, "total_act_energy": 1500.4, "total_act_ret_energy": 0.0},
        \\  "em1:0": {"id": 0, "act_power": -456.6, "voltage": 230.1},
        \\  "em1data:0": {"id": 0, "total_act_energy": 100.4, "total_act_ret_energy": 250.5}
        \\}
    ;
    const status = try parseStatus(arena, body);
    try std.testing.expectEqual(@as(usize, 2), status.channels.len);
    try std.testing.expectEqual(@as(u8, 0), status.channels[0].index);
    try std.testing.expectEqual(@as(i64, -457), status.channels[0].act_power);
    try std.testing.expectEqual(@as(i64, 100), status.channels[0].total_act_energy);
    try std.testing.expectEqual(@as(i64, 251), status.channels[0].total_act_ret_energy);
    try std.testing.expectEqual(@as(u8, 1), status.channels[1].index);
    try std.testing.expectEqual(@as(i64, 790), status.channels[1].act_power);
    try std.testing.expectEqual(@as(i64, 1500), status.channels[1].total_act_energy);
    try std.testing.expectEqual(@as(i64, 0), status.channels[1].total_act_ret_energy);

    const integer = try parseStatus(arena, "{\"em1:0\":{\"act_power\":42},\"em1data:0\":{\"total_act_energy\":7,\"total_act_ret_energy\":3}}");
    try std.testing.expectEqual(@as(i64, 42), integer.channels[0].act_power);
    try std.testing.expectEqual(@as(i64, 7), integer.channels[0].total_act_energy);
    try std.testing.expectEqual(@as(i64, 3), integer.channels[0].total_act_ret_energy);

    var endpoint_buffer: [16]u8 = undefined;
    try std.testing.expectEqualStrings("em1:0", try formatEndpoint(&endpoint_buffer, 0));
    try std.testing.expectEqualStrings("em1:255", try formatEndpoint(&endpoint_buffer, 255));
}

test "status parser rejects malformed missing negative overflowing and duplicate data" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const malformed = [_][]const u8{
        "",
        "{",
        "{}",
        "[]",
        "{\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":1},\"em1data:1\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":1},\"em1data:0\":{\"total_act_energy\":1}}",
        "{\"em1:0\":{\"act_power\":1},\"em1data:0\":{\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"id\":0},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":\"1\"},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:00\":{\"act_power\":1},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":1},\"em1data:00\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:256\":{\"act_power\":1},\"em1data:256\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":1,\"act_power\":2},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":100001},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":-100001},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":1e30},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":1},\"em1data:0\":{\"total_act_energy\":-0.1,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":1},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":-1}}",
        "{\"em1:0\":{\"act_power\":1},\"em1data:0\":{\"total_act_energy\":1000000000001,\"total_act_ret_energy\":1}}",
        "{\"em1:0\":{\"act_power\":1},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1000000000001}}",
        "{\"em1:0\":{\"act_power\":1},\"em1data:0\":{\"total_act_energy\":1,\"total_act_ret_energy\":1},\"em1:1\":{\"act_power\":2},\"em1data:1\":{\"total_act_energy\":1,\"total_act_ret_energy\":-1}}",
    };
    for (malformed) |body| {
        try std.testing.expectError(error.InvalidResponse, parseStatus(arena, body));
    }

    var too_many: std.ArrayList(u8) = .empty;
    defer too_many.deinit(std.testing.allocator);
    try too_many.append(std.testing.allocator, '{');
    var index: usize = 0;
    while (index <= max_channels) : (index += 1) {
        if (index != 0) try too_many.append(std.testing.allocator, ',');
        var buffer: [128]u8 = undefined;
        const em1 = try std.fmt.bufPrint(&buffer, "\"em1:{d}\":{{\"act_power\":1}}", .{index});
        try too_many.appendSlice(std.testing.allocator, em1);
        try too_many.append(std.testing.allocator, ',');
        const data = try std.fmt.bufPrint(&buffer, "\"em1data:{d}\":{{\"total_act_energy\":1,\"total_act_ret_energy\":1}}", .{index});
        try too_many.appendSlice(std.testing.allocator, data);
    }
    try too_many.append(std.testing.allocator, '}');
    try std.testing.expectError(error.InvalidResponse, parseStatus(arena, too_many.items));
}
