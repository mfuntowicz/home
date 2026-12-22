//! Sanitized Hue CLIP v2 simulator state and rendering used by the
//! deterministic in-process simulator transport. No network I/O happens here.
const std = @import("std");
const h = @import("home");

pub const HueLight = struct {
    id: []const u8,
    device_id: []const u8,
    name: []const u8,
    device_name: ?[]const u8 = null,
    on: bool = false,
    brightness: f64 = 100.0,
    mirek: ?i64 = 350,
    xy: ?[2]f64 = null,
};

pub const SensorKind = enum {
    motion,
    light_level,
    temperature,
    device_power,
    button,
};

pub const HueSensor = struct {
    kind: SensorKind,
    id: []const u8,
    device_id: []const u8,
    name: []const u8,
    device_name: ?[]const u8 = null,
    motion: ?bool = null,
    motion_valid: ?bool = null,
    light_level: ?i64 = null,
    light_level_valid: ?bool = null,
    temperature: ?i64 = null,
    temperature_valid: ?bool = null,
    battery: ?f64 = null,
    button_event: ?[]const u8 = null,
    updated: ?[]const u8 = null,
};

pub const HueState = struct {
    bridge_name: []const u8 = "Philips Hue Bridge",
    lights: []HueLight = &.{},
    sensors: []HueSensor = &.{},
};

pub const WriteStatus = enum { ok, not_found, invalid };

pub fn validate(hue: HueState) bool {
    for (hue.lights) |light| {
        if (light.id.len == 0 or light.device_id.len == 0 or light.name.len == 0) return false;
        if (!std.math.isFinite(light.brightness) or light.brightness < 0.0 or light.brightness > 100.0) return false;
        if (light.mirek) |mirek| {
            if (mirek < 153 or mirek > 500) return false;
        }
        if (light.xy) |xy| {
            if (!validXy(xy[0], xy[1])) return false;
        }
    }
    for (hue.sensors) |sensor| {
        if (sensor.id.len == 0 or sensor.device_id.len == 0 or sensor.name.len == 0) return false;
        switch (sensor.kind) {
            .motion => if (sensor.motion == null) return false,
            .light_level => if (sensor.light_level == null or sensor.light_level.? < 0 or sensor.light_level.? > 100_000) return false,
            .temperature => if (sensor.temperature == null) return false,
            .device_power => {
                const battery = sensor.battery orelse return false;
                if (!std.math.isFinite(battery) or battery < 0.0 or battery > 100.0) return false;
            },
            .button => if (sensor.button_event == null) return false,
        }
    }
    return true;
}

fn validXy(x: f64, y: f64) bool {
    if (!std.math.isFinite(x) or !std.math.isFinite(y)) return false;
    if (x < 0.0 or x > 1.0 or y <= 0.0 or y > 1.0) return false;
    if (x + y > 1.0001) return false;
    return true;
}

pub fn collectIds(allocator: std.mem.Allocator, hue: HueState, out: *std.ArrayList([]u8)) !void {
    try appendId(allocator, out, "dev-hue-bridge");
    for (hue.lights) |light| {
        try appendId(allocator, out, light.device_id);
        try appendId(allocator, out, light.id);
    }
    for (hue.sensors) |sensor| {
        try appendId(allocator, out, sensor.device_id);
        try appendId(allocator, out, sensor.id);
    }
}

fn appendId(allocator: std.mem.Allocator, out: *std.ArrayList([]u8), id: []const u8) !void {
    for (out.items) |existing| {
        if (std.mem.eql(u8, existing, id)) return;
    }
    const copy = try allocator.dupe(u8, id);
    errdefer allocator.free(copy);
    try out.append(allocator, copy);
}

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) !void {
    std.json.Stringify.encodeJsonString(text, .{}, writer) catch return error.OutOfMemory;
}

fn sensorTypeName(kind: SensorKind) []const u8 {
    return switch (kind) {
        .motion => "motion",
        .light_level => "light_level",
        .temperature => "temperature",
        .device_power => "device_power",
        .button => "button",
    };
}

const DeviceGroup = struct {
    id: []const u8,
    name: []const u8,
    services: std.ArrayList(ServiceRef),
};

const ServiceRef = struct {
    id: []const u8,
    kind: []const u8,
};

fn groupIndex(groups: []const DeviceGroup, id: []const u8) ?usize {
    for (groups, 0..) |group, index| {
        if (std.mem.eql(u8, group.id, id)) return index;
    }
    return null;
}

fn collectGroups(allocator: std.mem.Allocator, hue: HueState) !std.ArrayList(DeviceGroup) {
    var groups: std.ArrayList(DeviceGroup) = .empty;
    errdefer {
        for (groups.items) |*group| group.services.deinit(allocator);
        groups.deinit(allocator);
    }
    for (hue.lights) |light| {
        const name = light.device_name orelse light.name;
        const index = groupIndex(groups.items, light.device_id) orelse blk: {
            const new_index = groups.items.len;
            try groups.append(allocator, .{
                .id = light.device_id,
                .name = name,
                .services = .empty,
            });
            break :blk new_index;
        };
        try groups.items[index].services.append(allocator, .{ .id = light.id, .kind = "light" });
    }
    for (hue.sensors) |sensor| {
        const name = sensor.device_name orelse sensor.name;
        const index = groupIndex(groups.items, sensor.device_id) orelse blk: {
            const new_index = groups.items.len;
            try groups.append(allocator, .{
                .id = sensor.device_id,
                .name = name,
                .services = .empty,
            });
            break :blk new_index;
        };
        try groups.items[index].services.append(allocator, .{
            .id = sensor.id,
            .kind = sensorTypeName(sensor.kind),
        });
    }
    return groups;
}

fn freeGroups(allocator: std.mem.Allocator, groups: *std.ArrayList(DeviceGroup)) void {
    for (groups.items) |*group| group.services.deinit(allocator);
    groups.deinit(allocator);
}

fn writeDeviceObject(writer: *std.Io.Writer, id: []const u8, name: []const u8, services: []const ServiceRef) !void {
    writer.writeAll("{\"id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, id);
    writer.writeAll(",\"type\":\"device\",\"metadata\":{\"name\":") catch return error.OutOfMemory;
    try writeJsonString(writer, name);
    writer.writeAll("},\"services\":[") catch return error.OutOfMemory;
    for (services, 0..) |service, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        writer.writeAll("{\"rid\":") catch return error.OutOfMemory;
        try writeJsonString(writer, service.id);
        writer.writeAll(",\"rtype\":") catch return error.OutOfMemory;
        try writeJsonString(writer, service.kind);
        writer.writeByte('}') catch return error.OutOfMemory;
    }
    writer.writeAll("]}") catch return error.OutOfMemory;
}

fn writeLightService(writer: *std.Io.Writer, light: HueLight) !void {
    writer.writeAll("{\"id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, light.id);
    writer.writeAll(",\"type\":\"light\",\"owner\":{\"rid\":") catch return error.OutOfMemory;
    try writeJsonString(writer, light.device_id);
    writer.writeAll(",\"rtype\":\"device\"},\"metadata\":{\"name\":") catch return error.OutOfMemory;
    try writeJsonString(writer, light.name);
    writer.writeAll("},\"on\":{\"on\":") catch return error.OutOfMemory;
    writer.writeAll(if (light.on) "true" else "false") catch return error.OutOfMemory;
    writer.writeAll("},\"dimming\":{\"brightness\":") catch return error.OutOfMemory;
    writer.print("{d}", .{light.brightness}) catch return error.OutOfMemory;
    writer.writeByte('}') catch return error.OutOfMemory;
    if (light.mirek) |mirek| {
        writer.writeAll(",\"color_temperature\":{\"mirek\":") catch return error.OutOfMemory;
        writer.print("{d}", .{mirek}) catch return error.OutOfMemory;
        writer.writeAll(",\"mirek_valid\":true}") catch return error.OutOfMemory;
    }
    if (light.xy) |xy| {
        writer.writeAll(",\"color\":{\"xy\":{\"x\":") catch return error.OutOfMemory;
        writer.print("{d}", .{xy[0]}) catch return error.OutOfMemory;
        writer.writeAll(",\"y\":") catch return error.OutOfMemory;
        writer.print("{d}", .{xy[1]}) catch return error.OutOfMemory;
        writer.writeAll("},\"gamut_type\":\"C\"}") catch return error.OutOfMemory;
    }
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeSensorService(writer: *std.Io.Writer, sensor: HueSensor) !void {
    writer.writeAll("{\"id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, sensor.id);
    writer.writeAll(",\"type\":") catch return error.OutOfMemory;
    try writeJsonString(writer, sensorTypeName(sensor.kind));
    writer.writeAll(",\"owner\":{\"rid\":") catch return error.OutOfMemory;
    try writeJsonString(writer, sensor.device_id);
    writer.writeAll(",\"rtype\":\"device\"},\"metadata\":{\"name\":") catch return error.OutOfMemory;
    try writeJsonString(writer, sensor.name);
    writer.writeAll("}") catch return error.OutOfMemory;
    switch (sensor.kind) {
        .motion => {
            const valid = sensor.motion_valid orelse true;
            writer.writeAll(",\"enabled\":true,\"motion\":{\"motion\":") catch return error.OutOfMemory;
            writer.writeAll(if (sensor.motion.?) "true" else "false") catch return error.OutOfMemory;
            writer.writeAll(",\"motion_valid\":") catch return error.OutOfMemory;
            writer.writeAll(if (valid) "true" else "false") catch return error.OutOfMemory;
            writer.writeByte('}') catch return error.OutOfMemory;
        },
        .light_level => {
            const valid = sensor.light_level_valid orelse true;
            writer.writeAll(",\"enabled\":true,\"light\":{\"light_level\":") catch return error.OutOfMemory;
            writer.print("{d}", .{sensor.light_level.?}) catch return error.OutOfMemory;
            writer.writeAll(",\"light_level_valid\":") catch return error.OutOfMemory;
            writer.writeAll(if (valid) "true" else "false") catch return error.OutOfMemory;
            writer.writeByte('}') catch return error.OutOfMemory;
        },
        .temperature => {
            const valid = sensor.temperature_valid orelse true;
            writer.writeAll(",\"enabled\":true,\"temperature\":{\"temperature\":") catch return error.OutOfMemory;
            writer.print("{d}", .{sensor.temperature.?}) catch return error.OutOfMemory;
            writer.writeAll(",\"temperature_valid\":") catch return error.OutOfMemory;
            writer.writeAll(if (valid) "true" else "false") catch return error.OutOfMemory;
            writer.writeByte('}') catch return error.OutOfMemory;
        },
        .device_power => {
            writer.writeAll(",\"power_state\":{\"battery_level\":") catch return error.OutOfMemory;
            writer.print("{d}", .{sensor.battery.?}) catch return error.OutOfMemory;
            writer.writeAll(",\"battery_state\":\"normal\"}") catch return error.OutOfMemory;
        },
        .button => {
            const event = sensor.button_event.?;
            const updated = sensor.updated orelse "2026-01-01T00:00:00Z";
            writer.writeAll(",\"button\":{\"button_report\":{\"event\":") catch return error.OutOfMemory;
            try writeJsonString(writer, event);
            writer.writeAll(",\"updated\":") catch return error.OutOfMemory;
            try writeJsonString(writer, updated);
            writer.writeAll("}}") catch return error.OutOfMemory;
        },
    }
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeResourcesData(writer: *std.Io.Writer, allocator: std.mem.Allocator, hue: HueState, include_devices: bool) !void {
    var groups = try collectGroups(allocator, hue);
    defer freeGroups(allocator, &groups);

    writer.writeByte('[') catch return error.OutOfMemory;
    var first = true;
    // Always expose the bridge as a device resource (it has no writeable
    // capabilities, so the host does not emit it as a controllable device).
    if (include_devices) {
        const bridge_id = [_]ServiceRef{};
        try writeDeviceObject(writer, "dev-hue-bridge", hue.bridge_name, &bridge_id);
        first = false;
    }
    if (include_devices) {
        for (groups.items) |group| {
            if (!first) writer.writeByte(',') catch return error.OutOfMemory;
            first = false;
            try writeDeviceObject(writer, group.id, group.name, group.services.items);
        }
    }
    for (hue.lights) |light| {
        if (!first) writer.writeByte(',') catch return error.OutOfMemory;
        first = false;
        try writeLightService(writer, light);
    }
    for (hue.sensors) |sensor| {
        if (!first) writer.writeByte(',') catch return error.OutOfMemory;
        first = false;
        try writeSensorService(writer, sensor);
    }
    writer.writeByte(']') catch return error.OutOfMemory;
}

pub fn renderResources(allocator: std.mem.Allocator, hue: HueState) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    writer.writeAll("{\"errors\":[],\"data\":") catch return error.OutOfMemory;
    try writeResourcesData(writer, allocator, hue, true);
    writer.writeByte('}') catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

pub fn renderAddEvent(allocator: std.mem.Allocator, hue: HueState, sequence: u64) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    writer.print("id: 1700000000:{d}\n", .{sequence}) catch return error.OutOfMemory;
    writer.writeAll("data: [{\"id\":\"evt-add-") catch return error.OutOfMemory;
    writer.print("{d}", .{sequence}) catch return error.OutOfMemory;
    writer.writeAll("\",\"creationtime\":\"2026-01-01T00:00:00Z\",\"type\":\"add\",\"data\":") catch return error.OutOfMemory;
    try writeResourcesData(writer, allocator, hue, false);
    writer.writeAll("}]\n\n") catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

pub fn idKey(id: []const u8) u128 {
    const high: u64 = std.hash.Wyhash.hash(0x51, id);
    const low: u64 = std.hash.Wyhash.hash(0x52, id);
    return (@as(u128, high) << 64) | low;
}

fn hashBool(hasher: *std.hash.Wyhash, value: bool) void {
    hasher.update(&[_]u8{@intFromBool(value)});
}

fn hashInt(hasher: *std.hash.Wyhash, value: i64) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(i64, &buf, value, .little);
    hasher.update(&buf);
}

fn hashFloat(hasher: *std.hash.Wyhash, value: f64) void {
    hashInt(hasher, @bitCast(value));
}

fn hashOptionalString(hasher: *std.hash.Wyhash, value: ?[]const u8) void {
    if (value) |text| {
        hasher.update(&[_]u8{1});
        hasher.update(text);
    } else {
        hasher.update(&[_]u8{0});
    }
}

fn lightSignature(light: HueLight) u64 {
    var hasher = std.hash.Wyhash.init(0x51);
    hasher.update(light.id);
    hasher.update(light.device_id);
    hashBool(&hasher, light.on);
    hashFloat(&hasher, light.brightness);
    if (light.mirek) |mirek| {
        hasher.update(&[_]u8{1});
        hashInt(&hasher, mirek);
    } else hasher.update(&[_]u8{0});
    if (light.xy) |xy| {
        hasher.update(&[_]u8{1});
        hashFloat(&hasher, xy[0]);
        hashFloat(&hasher, xy[1]);
    } else hasher.update(&[_]u8{0});
    return hasher.final();
}

fn sensorSignature(sensor: HueSensor) u64 {
    var hasher = std.hash.Wyhash.init(0x52);
    hasher.update(sensor.id);
    hasher.update(sensor.device_id);
    hasher.update(&[_]u8{@intFromEnum(sensor.kind)});
    if (sensor.motion) |value| {
        hasher.update(&[_]u8{1});
        hashBool(&hasher, value);
    } else hasher.update(&[_]u8{0});
    hashBool(&hasher, sensor.motion_valid orelse true);
    if (sensor.light_level) |value| {
        hasher.update(&[_]u8{1});
        hashInt(&hasher, value);
    } else hasher.update(&[_]u8{0});
    hashBool(&hasher, sensor.light_level_valid orelse true);
    if (sensor.temperature) |value| {
        hasher.update(&[_]u8{1});
        hashInt(&hasher, value);
    } else hasher.update(&[_]u8{0});
    hashBool(&hasher, sensor.temperature_valid orelse true);
    if (sensor.battery) |value| {
        hasher.update(&[_]u8{1});
        hashFloat(&hasher, value);
    } else hasher.update(&[_]u8{0});
    hashOptionalString(&hasher, sensor.button_event);
    hashOptionalString(&hasher, sensor.updated);
    return hasher.final();
}

pub fn collectSignatures(
    allocator: std.mem.Allocator,
    hue: HueState,
    out: *std.AutoHashMapUnmanaged(u128, u64),
) !void {
    for (hue.lights) |light| {
        try out.put(allocator, idKey(light.id), lightSignature(light));
    }
    for (hue.sensors) |sensor| {
        try out.put(allocator, idKey(sensor.id), sensorSignature(sensor));
    }
}

pub fn signatureForId(hue: HueState, key: u128) ?u64 {
    for (hue.lights) |light| {
        if (idKey(light.id) == key) return lightSignature(light);
    }
    for (hue.sensors) |sensor| {
        if (idKey(sensor.id) == key) return sensorSignature(sensor);
    }
    return null;
}

pub fn renderUpdateEvent(
    allocator: std.mem.Allocator,
    hue: HueState,
    sequence: u64,
    changed_keys: []const u128,
) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    writer.print("id: 1700000000:{d}\n", .{sequence}) catch return error.OutOfMemory;
    writer.writeAll("data: [{\"id\":\"evt-update-") catch return error.OutOfMemory;
    writer.print("{d}", .{sequence}) catch return error.OutOfMemory;
    writer.writeAll("\",\"creationtime\":\"2026-01-01T00:00:00Z\",\"type\":\"update\",\"data\":[") catch return error.OutOfMemory;
    var first = true;
    for (hue.lights) |light| {
        if (!containsKey(changed_keys, idKey(light.id))) continue;
        if (!first) writer.writeByte(',') catch return error.OutOfMemory;
        first = false;
        try writeLightService(writer, light);
    }
    for (hue.sensors) |sensor| {
        if (!containsKey(changed_keys, idKey(sensor.id))) continue;
        if (!first) writer.writeByte(',') catch return error.OutOfMemory;
        first = false;
        try writeSensorService(writer, sensor);
    }
    writer.writeAll("]}]\n\n") catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn containsKey(keys: []const u128, key: u128) bool {
    for (keys) |candidate| if (candidate == key) return true;
    return false;
}

pub fn applyLightWrite(allocator: std.mem.Allocator, hue: *HueState, light_id: []const u8, body: []const u8) WriteStatus {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 16 * 1024,
    }) catch return .invalid;
    defer parsed.deinit();
    const object = switch (parsed.value) {
        .object => |map| map,
        else => return .invalid,
    };

    var found: ?*HueLight = null;
    for (hue.lights) |*light| {
        if (std.mem.eql(u8, light.id, light_id)) {
            found = light;
            break;
        }
    }
    const light = found orelse return .not_found;

    var recognized = false;
    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        const key = entry.key_ptr.*;
        if (std.mem.eql(u8, key, "on")) {
            const on_object = switch (entry.value_ptr.*) {
                .object => |map| map,
                else => return .invalid,
            };
            const value = on_object.get("on") orelse return .invalid;
            light.on = switch (value) {
                .bool => |flag| flag,
                else => return .invalid,
            };
            recognized = true;
        } else if (std.mem.eql(u8, key, "dimming")) {
            const dimming = switch (entry.value_ptr.*) {
                .object => |map| map,
                else => return .invalid,
            };
            const value = dimming.get("brightness") orelse return .invalid;
            const brightness = jsonFloat(value) orelse return .invalid;
            if (!std.math.isFinite(brightness) or brightness < 0.0 or brightness > 100.0) return .invalid;
            light.brightness = brightness;
            recognized = true;
        } else if (std.mem.eql(u8, key, "color_temperature")) {
            const ct = switch (entry.value_ptr.*) {
                .object => |map| map,
                else => return .invalid,
            };
            const value = ct.get("mirek") orelse return .invalid;
            const mirek = switch (value) {
                .integer => |number| number,
                else => return .invalid,
            };
            if (mirek < 153 or mirek > 500) return .invalid;
            light.mirek = mirek;
            recognized = true;
        } else if (std.mem.eql(u8, key, "color")) {
            const color = switch (entry.value_ptr.*) {
                .object => |map| map,
                else => return .invalid,
            };
            const xy_value = color.get("xy") orelse return .invalid;
            const xy_object = switch (xy_value) {
                .object => |map| map,
                else => return .invalid,
            };
            const x = jsonFloat(xy_object.get("x") orelse return .invalid) orelse return .invalid;
            const y = jsonFloat(xy_object.get("y") orelse return .invalid) orelse return .invalid;
            if (!validXy(x, y)) return .invalid;
            light.xy = .{ x, y };
            recognized = true;
        } else {
            return .invalid;
        }
    }
    if (!recognized) return .invalid;
    return .ok;
}

fn jsonFloat(value: std.json.Value) ?f64 {
    return switch (value) {
        .integer => |number| @floatFromInt(number),
        .float => |number| number,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch null,
        else => null,
    };
}
