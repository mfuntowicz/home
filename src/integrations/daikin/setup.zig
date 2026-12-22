const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const group_mod = @import("group.zig");

pub const integration_id = "daikin";
pub const secret_scope = "daikin";
pub const cloud_secret_key = "onecta_token";

pub const field_device_id = "device_id";
pub const field_host = "host";
pub const field_port = "port";
pub const field_cloud_account = "cloud_account";
pub const field_protocol = "protocol";
pub const field_model = "model";
pub const field_firmware = "firmware";
pub const field_controller = "controller";
pub const field_outdoor_group = "outdoor_group";
pub const field_room = "room";
pub const field_enabled = "enabled";
pub const field_min_temperature = "min_temperature";
pub const field_max_temperature = "max_temperature";
pub const field_local_opt_in = "local_opt_in";
pub const field_cloud_consent = "cloud_consent";
pub const field_cloud_token = cloud_secret_key;
pub const field_group_members = "group_members";

const protocol_options = [_]h.EnumOption{
    .{ .value = "local_lan", .label = "Local LAN (legacy unauthenticated adapter)" },
    .{ .value = "onecta_cloud", .label = "ONECTA cloud (Internet-dependent)" },
};

pub const form_fields = [_]h.FormField{
    .{ .id = field_device_id, .label = "Unit identifier", .kind = .text },
    .{ .id = field_host, .label = "Local host", .kind = .host, .required = false },
    .{ .id = field_port, .label = "Local port", .kind = .text, .required = false },
    .{ .id = field_cloud_account, .label = "ONECTA account", .kind = .text, .required = false },
    .{ .id = field_protocol, .label = "Protocol", .kind = .@"enum", .options = &protocol_options },
    .{ .id = field_model, .label = "Model", .kind = .text },
    .{ .id = field_firmware, .label = "Firmware", .kind = .text },
    .{ .id = field_controller, .label = "Controller", .kind = .text },
    .{ .id = field_outdoor_group, .label = "Outdoor unit group", .kind = .text },
    .{ .id = field_room, .label = "Room", .kind = .text },
    .{ .id = field_enabled, .label = "Enable unit", .kind = .boolean },
    .{ .id = field_min_temperature, .label = "Minimum heating temperature (tenths of a degree)", .kind = .text },
    .{ .id = field_max_temperature, .label = "Maximum heating temperature (tenths of a degree)", .kind = .text },
    .{ .id = field_local_opt_in, .label = "Explicit local LAN opt-in", .kind = .boolean, .required = false },
    .{ .id = field_cloud_consent, .label = "Explicit cloud consent", .kind = .boolean, .required = false },
    .{ .id = field_cloud_token, .label = "ONECTA token", .kind = .secret, .required = false },
    .{ .id = field_group_members, .label = "Group members (unit_id:room;unit_id:room)", .kind = .text, .required = false },
};

pub const form_description = "Manual setup only. Local Daikin LAN control uses a legacy unauthenticated adapter: enter the host and allowed port, keep control on a restricted IoT network and opt in explicitly. A cloud-only model requires ONECTA consent and remains Internet-dependent.";

pub const cancelled_message = "Daikin setup cancelled.";
pub const invalid_candidate_message = "Select a manually entered Daikin reversible unit; unsupported discovery transports are not advertised.";
pub const rejected_confirmation_message = "Complete the local unit form before confirming.";
pub const invalid_fields_message = "Enter a stable unit identifier, protocol, model, firmware, controller, outdoor group, room, enabled state and an allowed heating interval within manufacturer bounds. Local LAN requires an explicit opt-in; ONECTA requires consent and a token.";
pub const unsupported_field_message = "The Daikin setup form does not accept unknown fields or cloud tokens for local LAN.";

pub const Config = struct {
    allocator: std.mem.Allocator,
    protocol: codec.Protocol,
    external_id: []u8,
    endpoint: []u8,
    port: ?u16,
    model: []u8,
    firmware: []u8,
    controller: []u8,
    outdoor_group: []u8,
    room: []u8,
    enabled: bool,
    min_temperature: i64,
    max_temperature: i64,
    internet_dependent: bool,
    cloud_only: bool,
    supports_fan: bool,
    manufacturer_min: i64,
    manufacturer_max: i64,
    mapping: group_mod.Mapping,

    pub fn deinit(self: *Config) void {
        self.mapping.deinit();
        self.allocator.free(self.external_id);
        self.allocator.free(self.endpoint);
        self.allocator.free(self.model);
        self.allocator.free(self.firmware);
        self.allocator.free(self.controller);
        self.allocator.free(self.outdoor_group);
        self.allocator.free(self.room);
        self.* = .{
            .allocator = self.allocator,
            .protocol = .local_lan,
            .external_id = &.{},
            .endpoint = &.{},
            .port = null,
            .model = &.{},
            .firmware = &.{},
            .controller = &.{},
            .outdoor_group = &.{},
            .room = &.{},
            .enabled = false,
            .min_temperature = 0,
            .max_temperature = 0,
            .internet_dependent = false,
            .cloud_only = false,
            .supports_fan = false,
            .manufacturer_min = 0,
            .manufacturer_max = 0,
            .mapping = .{ .allocator = self.allocator, .outdoor_group = &.{}, .members = &.{} },
        };
    }

    pub fn intervalAllows(self: *const Config, tenths: i64) bool {
        return tenths >= self.manufacturer_min and
            tenths <= self.manufacturer_max and
            tenths >= self.min_temperature and
            tenths <= self.max_temperature;
    }

    pub fn manufacturerAllows(self: *const Config, tenths: i64) bool {
        return tenths >= self.manufacturer_min and tenths <= self.manufacturer_max;
    }

    pub fn metadataMatches(
        self: *const Config,
        identity: codec.ModelIdentity,
    ) bool {
        return std.mem.eql(u8, self.model, identity.model) and
            std.mem.eql(u8, self.firmware, identity.firmware) and
            std.mem.eql(u8, self.controller, identity.controller) and
            std.mem.eql(u8, self.outdoor_group, identity.outdoor_group);
    }
};

fn asObject(value: std.json.Value) (h.DriverError!std.json.ObjectMap) {
    return switch (value) {
        .object => |object| object,
        else => error.InvalidConfig,
    };
}

fn requireString(object: std.json.ObjectMap, name: []const u8) (h.DriverError![]const u8) {
    const value = object.get(name) orelse return error.InvalidConfig;
    return switch (value) {
        .string => |text| text,
        else => error.InvalidConfig,
    };
}

fn optionalBool(object: std.json.ObjectMap, name: []const u8) (h.DriverError!bool) {
    const value = object.get(name) orelse return false;
    return switch (value) {
        .bool => |flag| flag,
        else => error.InvalidConfig,
    };
}

fn requireBool(object: std.json.ObjectMap, name: []const u8) (h.DriverError!bool) {
    const value = object.get(name) orelse return error.InvalidConfig;
    return switch (value) {
        .bool => |flag| flag,
        else => error.InvalidConfig,
    };
}

fn requireInteger(object: std.json.ObjectMap, name: []const u8) (h.DriverError!i64) {
    const value = object.get(name) orelse return error.InvalidConfig;
    return switch (value) {
        .integer => |integer| integer,
        else => error.InvalidConfig,
    };
}

fn parseTemperatureInterval(
    model: codec.ModelInfo,
    min_temperature: i64,
    max_temperature: i64,
) (h.DriverError!void) {
    // The allowed interval is intersected with manufacturer bounds and the
    // shared target-temperature descriptor. Endpoints must stay on 0.5 °C
    // catalog steps so every later write remains canonical.
    h.validateValue(.target_temperature, .{ .integer = min_temperature }) catch return error.InvalidConfig;
    h.validateValue(.target_temperature, .{ .integer = max_temperature }) catch return error.InvalidConfig;
    if (min_temperature > max_temperature) return error.InvalidConfig;
    if (min_temperature < model.manufacturer_min) return error.InvalidConfig;
    if (max_temperature > model.manufacturer_max) return error.InvalidConfig;
}

fn parseGroupMembers(
    storage: *[codec.max_group_members]group_mod.Member,
    value: std.json.Value,
    outdoor_group: []const u8,
    external_id: []const u8,
    room: []const u8,
) h.DriverError![]const group_mod.Member {
    const array = switch (value) {
        .array => |items| items.items,
        else => return error.InvalidConfig,
    };
    if (array.len == 0) return &.{};
    if (array.len > storage.len) return error.InvalidConfig;

    // Borrow from the JSON arena until Mapping.init makes the sole owned copy.
    const members = storage[0..array.len];
    var self_found = false;
    for (array, members, 0..) |item, *slot, index| {
        const object = try asObject(item);
        // Unknown keys are rejected so a persisted config cannot smuggle
        // arbitrary markup, scripts or URLs into the instance.
        if (object.count() != 3) return error.InvalidConfig;
        const unit_id = try requireString(object, "unit_id");
        const member_room = try requireString(object, "room");
        const member_group = try requireString(object, "outdoor_group");
        if (!codec.validLabel(unit_id) or !codec.validDisplayName(member_room) or !codec.validLabel(member_group)) return error.InvalidConfig;
        if (!std.mem.eql(u8, member_group, outdoor_group)) return error.InvalidConfig;
        for (members[0..index]) |existing| {
            if (std.mem.eql(u8, existing.unit_id, unit_id)) return error.InvalidConfig;
        }
        slot.* = .{ .unit_id = unit_id, .room = member_room };
        if (std.mem.eql(u8, unit_id, external_id)) {
            if (!std.mem.eql(u8, member_room, room)) return error.InvalidConfig;
            self_found = true;
        }
    }
    if (!self_found) return error.InvalidConfig;
    return members;
}

/// Parses and validates the persisted instance configuration. Settings are a
/// closed schema: unknown fields, arbitrary URLs/scripts, unsupported models,
/// widened intervals, disabled units, wrong protocols and missing local
/// consent or ONECTA consent all fail closed.
pub fn parseConfig(allocator: std.mem.Allocator, config: h.InstanceConfig) h.DriverError!Config {
    if (!std.mem.eql(u8, config.integration_id, integration_id)) return error.InvalidConfig;
    if (config.config_version != 1) return error.InvalidConfig;
    if (!codec.validExternalId(config.external_id)) return error.InvalidConfig;
    if (config.settings.len == 0 or config.settings.len > codec.max_settings_bytes) return error.InvalidConfig;
    if (!std.unicode.utf8ValidateSlice(config.settings)) return error.InvalidConfig;
    for (config.settings) |character| {
        if (character == 0) return error.InvalidConfig;
    }

    var json_arena = std.heap.ArenaAllocator.init(allocator);
    defer json_arena.deinit();
    const value = std.json.parseFromSliceLeaky(std.json.Value, json_arena.allocator(), config.settings, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = codec.max_settings_bytes,
        .parse_numbers = true,
    }) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidConfig;
    const object = try asObject(value);

    const allowed = [_][]const u8{
        "protocol",
        "model",
        "firmware",
        "controller",
        "outdoor_group",
        "room",
        "enabled",
        "min_temperature",
        "max_temperature",
        "local_opt_in",
        "cloud_consent",
        "group_members",
    };
    // Closed schema: only the documented configuration keys are accepted.
    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        var known = false;
        for (allowed) |key| {
            if (std.mem.eql(u8, entry.key_ptr.*, key)) {
                known = true;
                break;
            }
        }
        if (!known) return error.InvalidConfig;
    }

    const protocol_text = try requireString(object, "protocol");
    const protocol = codec.parseProtocol(protocol_text) orelse return error.InvalidConfig;
    const model_text = try requireString(object, "model");
    const model = codec.lookupModel(model_text) orelse return error.InvalidConfig;
    if (!std.mem.eql(u8, model_text, model.name)) return error.InvalidConfig;

    if (protocol == .local_lan) {
        if (!model.supports_local) return error.InvalidConfig;
        if (!codec.validEndpoint(config.endpoint)) return error.InvalidConfig;
        if (!codec.portAllowed(protocol, config.port)) return error.InvalidConfig;
        if (!try optionalBool(object, field_local_opt_in)) return error.InvalidConfig;
        if (try optionalBool(object, field_cloud_consent)) return error.InvalidConfig;
        if (config.secret != null) return error.InvalidConfig;
    } else {
        if (!model.supports_cloud) return error.InvalidConfig;
        if (!codec.validCloudEndpoint(config.endpoint)) return error.InvalidConfig;
        if (!codec.portAllowed(protocol, config.port)) return error.InvalidConfig;
        if (!try optionalBool(object, field_cloud_consent)) return error.InvalidConfig;
        const secret_ref = config.secret orelse return error.InvalidConfig;
        if (!std.mem.eql(u8, secret_ref.scope, secret_scope) or !validCloudSecretKey(secret_ref.key)) return error.Unauthorized;
    }
    if (model.cloud_only and protocol != .onecta_cloud) return error.InvalidConfig;

    const firmware = try requireString(object, "firmware");
    const controller = try requireString(object, "controller");
    const outdoor_group = try requireString(object, "outdoor_group");
    const room = try requireString(object, "room");
    if (!codec.validLabel(firmware) or
        !codec.validLabel(controller) or
        !codec.validLabel(outdoor_group) or
        !codec.validDisplayName(room)) return error.InvalidConfig;

    if (!try requireBool(object, field_enabled)) return error.InvalidConfig;
    const min_temperature = try requireInteger(object, field_min_temperature);
    const max_temperature = try requireInteger(object, field_max_temperature);
    try parseTemperatureInterval(model, min_temperature, max_temperature);

    var storage: [codec.max_group_members]group_mod.Member = undefined;
    const members: []const group_mod.Member = if (object.get("group_members")) |members_value|
        try parseGroupMembers(&storage, members_value, outdoor_group, config.external_id, room)
    else
        &.{};
    var mapping = if (members.len != 0)
        try group_mod.Mapping.init(allocator, outdoor_group, members)
    else
        try group_mod.Mapping.initUnverified(allocator, outdoor_group);
    errdefer mapping.deinit();

    const external_id = try allocator.dupe(u8, config.external_id);
    errdefer allocator.free(external_id);
    const endpoint = try allocator.dupe(u8, config.endpoint);
    errdefer allocator.free(endpoint);
    const model_copy = try allocator.dupe(u8, model_text);
    errdefer allocator.free(model_copy);
    const firmware_copy = try allocator.dupe(u8, firmware);
    errdefer allocator.free(firmware_copy);
    const controller_copy = try allocator.dupe(u8, controller);
    errdefer allocator.free(controller_copy);
    const group_copy = try allocator.dupe(u8, outdoor_group);
    errdefer allocator.free(group_copy);
    const room_copy = try allocator.dupe(u8, room);
    errdefer allocator.free(room_copy);

    return .{
        .allocator = allocator,
        .protocol = protocol,
        .external_id = external_id,
        .endpoint = endpoint,
        .port = config.port,
        .model = model_copy,
        .firmware = firmware_copy,
        .controller = controller_copy,
        .outdoor_group = group_copy,
        .room = room_copy,
        .enabled = true,
        .min_temperature = min_temperature,
        .max_temperature = max_temperature,
        .internet_dependent = protocol == .onecta_cloud,
        .cloud_only = model.cloud_only,
        .supports_fan = model.supports_fan,
        .manufacturer_min = model.manufacturer_min,
        .manufacturer_max = model.manufacturer_max,
        .mapping = mapping,
    };
}

fn validCloudSecretKey(key: []const u8) bool {
    if (std.mem.eql(u8, key, cloud_secret_key)) return true;
    // Setup scopes the field ID with the first eight hex digits of the instance ID.
    const prefix = cloud_secret_key ++ "-";
    if (key.len != prefix.len + 8 or !std.mem.startsWith(u8, key, prefix)) return false;
    for (key[prefix.len..]) |c| {
        if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return false;
    }
    return true;
}

fn findValue(values: []const h.FieldValue, id: []const u8) ?h.FieldInputValue {
    for (values) |field| {
        if (std.mem.eql(u8, field.id, id)) return field.value;
    }
    return null;
}

fn textValue(values: []const h.FieldValue, id: []const u8) ?[]const u8 {
    const value = findValue(values, id) orelse return null;
    return switch (value) {
        .text => |text| text,
        .host => |text| text,
        else => null,
    };
}

fn parsePortText(text: []const u8) ?u16 {
    if (text.len == 0 or text.len > 5) return null;
    var result: u32 = 0;
    for (text) |character| {
        if (character < '0' or character > '9') return null;
        result = result * 10 + @as(u32, character - '0');
        if (result > 65_535) return null;
    }
    return @intCast(result);
}

fn parseGroupMemberList(text: []const u8, members: []group_mod.Member) ?[]const group_mod.Member {
    var index: usize = 0;
    var entries = std.mem.splitScalar(u8, text, ';');
    while (entries.next()) |entry| {
        if (index == members.len) return null;
        var parts = std.mem.splitScalar(u8, entry, ':');
        const unit_id = parts.next() orelse return null;
        const room = parts.next() orelse return null;
        if (parts.next() != null) return null;
        if (!codec.validLabel(unit_id) or !codec.validDisplayName(room)) return null;
        members[index] = .{ .unit_id = unit_id, .room = room };
        index += 1;
    }
    return members[0..index];
}

/// Validates one manual setup form. No arbitrary URL or script is accepted,
/// and protocol-specific consent is explicit.
pub fn validateFields(values: []const h.FieldValue) bool {
    if (values.len > form_fields.len) return false;
    for (values, 0..) |field, outer| {
        for (form_fields) |expected| {
            if (!std.mem.eql(u8, expected.id, field.id)) continue;
            if (!std.mem.eql(u8, @tagName(expected.kind), @tagName(field.value))) return false;
            break;
        } else return false;
        for (values[outer + 1 ..]) |other| {
            if (std.mem.eql(u8, field.id, other.id)) return false;
        }
    }

    const protocol_text = switch (findValue(values, field_protocol) orelse return false) {
        .@"enum" => |text| text,
        else => return false,
    };
    const protocol = codec.parseProtocol(protocol_text) orelse return false;
    const device_id = textValue(values, field_device_id) orelse return false;
    if (!codec.validExternalId(device_id)) return false;
    const model_text = textValue(values, field_model) orelse return false;
    const model = codec.lookupModel(model_text) orelse return false;
    if (!std.mem.eql(u8, model_text, model.name)) return false;
    const firmware = textValue(values, field_firmware) orelse return false;
    const controller = textValue(values, field_controller) orelse return false;
    const outdoor_group = textValue(values, field_outdoor_group) orelse return false;
    const room = textValue(values, field_room) orelse return false;
    if (!codec.validLabel(firmware) or
        !codec.validLabel(controller) or
        !codec.validLabel(outdoor_group) or
        !codec.validDisplayName(room)) return false;

    const enabled = switch (findValue(values, field_enabled) orelse return false) {
        .boolean => |flag| flag,
        else => return false,
    };
    if (!enabled) return false;
    const min_text = textValue(values, field_min_temperature) orelse return false;
    const max_text = textValue(values, field_max_temperature) orelse return false;
    const min_temperature = std.fmt.parseInt(i64, min_text, 10) catch return false;
    const max_temperature = std.fmt.parseInt(i64, max_text, 10) catch return false;
    parseTemperatureInterval(model, min_temperature, max_temperature) catch return false;

    const local_opt_in = if (findValue(values, field_local_opt_in)) |raw| switch (raw) {
        .boolean => |flag| flag,
        else => return false,
    } else false;
    const cloud_consent = if (findValue(values, field_cloud_consent)) |raw| switch (raw) {
        .boolean => |flag| flag,
        else => return false,
    } else false;

    if (protocol == .local_lan) {
        if (!model.supports_local) return false;
        const host = textValue(values, field_host) orelse return false;
        if (!codec.validEndpoint(host)) return false;
        if (findValue(values, field_port)) |raw| {
            const text = switch (raw) {
                .text => |value| value,
                else => return false,
            };
            const port = parsePortText(text) orelse return false;
            if (!codec.portAllowed(protocol, port)) return false;
        }
        if (findValue(values, field_cloud_account) != null) return false;
        if (findValue(values, field_cloud_token) != null) return false;
        if (cloud_consent) return false;
        if (!local_opt_in) return false;
    } else {
        if (!model.supports_cloud) return false;
        if (textValue(values, field_host) != null) return false;
        if (findValue(values, field_port) != null) return false;
        const account = textValue(values, field_cloud_account) orelse return false;
        if (!codec.validCloudEndpoint(account)) return false;
        const token = switch (findValue(values, field_cloud_token) orelse return false) {
            .secret => |text| text,
            else => return false,
        };
        if (!codec.validCredential(token)) return false;
        if (!cloud_consent) return false;
        if (local_opt_in) return false;
    }

    const members_text = if (findValue(values, field_group_members)) |raw| switch (raw) {
        .text => |text| text,
        else => return false,
    } else "";
    if (members_text.len != 0) {
        var storage: [codec.max_group_members]group_mod.Member = undefined;
        const members = parseGroupMemberList(members_text, &storage) orelse return false;
        var self_found = false;
        for (members, 0..) |member, outer| {
            for (members[outer + 1 ..]) |other| {
                if (std.mem.eql(u8, member.unit_id, other.unit_id)) return false;
            }
            if (std.mem.eql(u8, member.unit_id, device_id)) {
                if (!std.mem.eql(u8, member.room, room)) return false;
                self_found = true;
            }
        }
        if (!self_found) return false;
    }
    return true;
}

/// Builds the canonical persisted settings JSON for one validated setup form.
/// The host stores this with the versioned instance config and a scoped cloud
/// token only when the cloud protocol was explicitly consented.
pub fn settingsJsonFromFields(allocator: std.mem.Allocator, values: []const h.FieldValue) ![]u8 {
    if (!validateFields(values)) return error.InvalidConfig;
    const protocol_text = switch (findValue(values, field_protocol).?) {
        .@"enum" => |text| text,
        else => unreachable,
    };
    const model_text = textValue(values, field_model).?;
    const firmware = textValue(values, field_firmware).?;
    const controller = textValue(values, field_controller).?;
    const outdoor_group = textValue(values, field_outdoor_group).?;
    const room = textValue(values, field_room).?;
    const enabled = switch (findValue(values, field_enabled).?) {
        .boolean => |flag| flag,
        else => unreachable,
    };
    const min_temperature = std.fmt.parseInt(i64, textValue(values, field_min_temperature).?, 10) catch return error.InvalidConfig;
    const max_temperature = std.fmt.parseInt(i64, textValue(values, field_max_temperature).?, 10) catch return error.InvalidConfig;
    const local_opt_in = if (findValue(values, field_local_opt_in)) |raw| switch (raw) {
        .boolean => |flag| flag,
        else => unreachable,
    } else false;
    const cloud_consent = if (findValue(values, field_cloud_consent)) |raw| switch (raw) {
        .boolean => |flag| flag,
        else => unreachable,
    } else false;

    var members_json: std.ArrayList(u8) = .empty;
    errdefer members_json.deinit(allocator);
    const members_text = if (findValue(values, field_group_members)) |raw| switch (raw) {
        .text => |text| text,
        else => "",
    } else "";
    var first = true;
    if (members_text.len != 0) {
        var entries = std.mem.splitScalar(u8, members_text, ';');
        while (entries.next()) |entry| {
            var parts = std.mem.splitScalar(u8, entry, ':');
            const unit_id = parts.next().?;
            const entry_room = parts.next().?;
            if (!first) try members_json.appendSlice(allocator, ",");
            first = false;
            try members_json.appendSlice(allocator, "{\"unit_id\":\"");
            try members_json.appendSlice(allocator, unit_id);
            try members_json.appendSlice(allocator, "\",\"room\":\"");
            try members_json.appendSlice(allocator, entry_room);
            try members_json.appendSlice(allocator, "\",\"outdoor_group\":\"");
            try members_json.appendSlice(allocator, outdoor_group);
            try members_json.appendSlice(allocator, "\"}");
        }
    }

    const body = try std.fmt.allocPrint(
        allocator,
        "{{\"protocol\":\"{s}\",\"model\":\"{s}\",\"firmware\":\"{s}\",\"controller\":\"{s}\",\"outdoor_group\":\"{s}\",\"room\":\"{s}\",\"enabled\":{},\"min_temperature\":{d},\"max_temperature\":{d},\"local_opt_in\":{},\"cloud_consent\":{},\"group_members\":[{s}]}}",
        .{
            protocol_text,
            model_text,
            firmware,
            controller,
            outdoor_group,
            room,
            enabled,
            min_temperature,
            max_temperature,
            local_opt_in,
            cloud_consent,
            members_json.items,
        },
    );
    members_json.deinit(allocator);
    return body;
}

fn failure(flow: *h.Flow, message: []const u8, recoverable: bool) h.Step {
    return .{ .failure = .{
        .token = flow.nextToken(),
        .message = message,
        .recoverable = recoverable,
    } };
}

fn formStep(flow: *h.Flow) h.Step {
    return .{ .form = .{
        .token = flow.nextToken(),
        .title = "Daikin reversible unit",
        .description = form_description,
        .fields = &form_fields,
    } };
}

fn validManualCandidate(candidate: h.Candidate) bool {
    const advertisement = candidate.advertisement;
    if (advertisement.transport != .manual) return false;
    if (advertisement.service_type.len != 0) return false;
    if (advertisement.addresses.len != 0) return false;
    if (advertisement.port != null) return false;
    return true;
}

fn completeForm(flow: *h.Flow, values: []const h.FieldValue) h.DriverError!h.Step {
    const settings = settingsJsonFromFields(flow.allocator, values) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return failure(flow, invalid_fields_message, true),
    };
    if (settings.len > codec.max_settings_bytes) return failure(flow, invalid_fields_message, true);
    const cloud = std.mem.eql(u8, findValue(values, field_protocol).?.@"enum", "onecta_cloud");
    if (cloud and !flow.transport.simulated) return failure(flow, "ONECTA cloud transport is unavailable.", true);
    const port: ?u16 = if (cloud) null else if (textValue(values, field_port)) |text| parsePortText(text).? else 80;
    return .{ .completion = .{
        .token = flow.nextToken(),
        .external_id = textValue(values, field_device_id).?,
        .endpoint = textValue(values, if (cloud) field_cloud_account else field_host).?,
        .port = port,
        .endpoint_is_account = cloud,
        .settings_json = settings,
        .secret_key = if (cloud) cloud_secret_key else null,
        .secret_value = if (cloud) findValue(values, field_cloud_token).?.secret else null,
        .no_secret = !cloud,
    } };
}

pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
    if (!std.mem.eql(u8, flow.integration_id, integration_id)) return error.InvalidConfig;
    const candidate_valid = validManualCandidate(flow.candidate);
    return switch (input) {
        .cancel => failure(flow, cancelled_message, false),
        .start, .retry => if (candidate_valid) formStep(flow) else failure(flow, invalid_candidate_message, true),
        .confirmation => if (candidate_valid)
            failure(flow, rejected_confirmation_message, true)
        else
            failure(flow, invalid_candidate_message, true),
        .fields => |fields| if (candidate_valid)
            try completeForm(flow, fields.values)
        else
            failure(flow, invalid_candidate_message, true),
    };
}

const fx = @import("fixtures.zig");

fn localFieldValues() []const h.FieldValue {
    const values = [_]h.FieldValue{
        .{ .id = field_device_id, .value = .{ .text = fx.external_id } },
        .{ .id = field_host, .value = .{ .host = fx.local_endpoint } },
        .{ .id = field_port, .value = .{ .text = "80" } },
        .{ .id = field_protocol, .value = .{ .@"enum" = "local_lan" } },
        .{ .id = field_model, .value = .{ .text = fx.model_local } },
        .{ .id = field_firmware, .value = .{ .text = fx.firmware_local } },
        .{ .id = field_controller, .value = .{ .text = fx.controller_local } },
        .{ .id = field_outdoor_group, .value = .{ .text = fx.outdoor_group } },
        .{ .id = field_room, .value = .{ .text = fx.room } },
        .{ .id = field_enabled, .value = .{ .boolean = true } },
        .{ .id = field_min_temperature, .value = .{ .text = "160" } },
        .{ .id = field_max_temperature, .value = .{ .text = "240" } },
        .{ .id = field_local_opt_in, .value = .{ .boolean = true } },
        .{ .id = field_cloud_consent, .value = .{ .boolean = false } },
        .{ .id = field_group_members, .value = .{ .text = "unit-living:Living room;unit-bed:Bedroom" } },
    };
    return &values;
}

fn cloudFieldValues() []const h.FieldValue {
    const values = [_]h.FieldValue{
        .{ .id = field_device_id, .value = .{ .text = fx.external_id_cloud } },
        .{ .id = field_cloud_account, .value = .{ .text = fx.cloud_endpoint } },
        .{ .id = field_protocol, .value = .{ .@"enum" = "onecta_cloud" } },
        .{ .id = field_model, .value = .{ .text = fx.model_cloud_only } },
        .{ .id = field_firmware, .value = .{ .text = fx.firmware_cloud } },
        .{ .id = field_controller, .value = .{ .text = fx.controller_cloud } },
        .{ .id = field_outdoor_group, .value = .{ .text = fx.outdoor_group } },
        .{ .id = field_room, .value = .{ .text = fx.room } },
        .{ .id = field_enabled, .value = .{ .boolean = true } },
        .{ .id = field_min_temperature, .value = .{ .text = "160" } },
        .{ .id = field_max_temperature, .value = .{ .text = "240" } },
        .{ .id = field_cloud_consent, .value = .{ .boolean = true } },
        .{ .id = field_cloud_token, .value = .{ .secret = fx.cloud_token } },
        .{ .id = field_group_members, .value = .{ .text = "unit-cloud:Living room;unit-bed:Bedroom" } },
    };
    return &values;
}

test "local config records metadata bounds and verified mapping" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkMappedConfig, .{});
}

fn checkMappedConfig(allocator: std.mem.Allocator) !void {
    var config = try parseConfig(allocator, fx.localConfig(fx.settings_local));
    defer config.deinit();
    try std.testing.expectEqual(codec.Protocol.local_lan, config.protocol);
    try std.testing.expect(!config.internet_dependent);
    try std.testing.expect(!config.cloud_only);
    try std.testing.expect(config.mapping.verified);
    try std.testing.expectEqualStrings(fx.outdoor_group, config.mapping.outdoor_group);
    try std.testing.expectEqualStrings(fx.room, config.mapping.findMember(fx.external_id).?.room);
    try std.testing.expectEqualStrings("Bedroom", config.mapping.findMember("unit-bed").?.room);
    try std.testing.expectEqual(@as(i64, 100), config.manufacturer_min);
    try std.testing.expectEqual(@as(i64, 300), config.manufacturer_max);
    try std.testing.expect(config.intervalAllows(220));
    try std.testing.expect(!config.intervalAllows(90));
    try std.testing.expect(!config.intervalAllows(310));
    try std.testing.expect(!config.manufacturerAllows(40));
}

test "missing group mapping is valid but unverified" {
    var config = try parseConfig(std.testing.allocator, fx.localConfig(fx.settings_local_no_mapping));
    defer config.deinit();
    try std.testing.expect(!config.mapping.verified);
    try std.testing.expectEqualStrings(fx.outdoor_group, config.mapping.outdoor_group);
    try std.testing.expect(config.mapping.findMember(fx.external_id) == null);
}

test "cloud-only model is Internet-dependent and requires explicit consent" {
    var cloud = try parseConfig(std.testing.allocator, fx.cloudConfig(fx.settings_cloud));
    defer cloud.deinit();
    try std.testing.expectEqual(codec.Protocol.onecta_cloud, cloud.protocol);
    try std.testing.expect(cloud.internet_dependent);
    try std.testing.expect(cloud.cloud_only);

    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, fx.cloudConfig(fx.settings_cloud_no_consent)));
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, fx.localConfig(fx.settings_cloud_model_local_protocol)));

    var denied = fx.cloudConfig(fx.settings_cloud);
    denied.secret = .{ .scope = "wrong", .key = cloud_secret_key };
    try std.testing.expectError(error.Unauthorized, parseConfig(std.testing.allocator, denied));
    denied = fx.cloudConfig(fx.settings_cloud);
    denied.secret = null;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, denied));
}

test "malformed and denied configuration fails closed" {
    const invalid = [_][]const u8{
        fx.malformed_json,
        fx.malformed_duplicate_key,
        fx.malformed_unknown_field,
        fx.malformed_unknown_model,
        fx.malformed_bounds_below_manufacturer,
        fx.malformed_bounds_above_manufacturer,
        fx.malformed_bounds_inverted,
        fx.malformed_bounds_not_step,
        fx.malformed_disabled,
        fx.malformed_missing_metadata,
        fx.malformed_missing_local_opt_in,
        fx.malformed_group_wrong_outdoor,
        fx.malformed_group_missing_self,
        fx.malformed_group_duplicate_unit,
        fx.malformed_group_unknown_field,
    };
    for (invalid) |settings| {
        try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, fx.localConfig(settings)));
    }

    var config = fx.localConfig(fx.settings_local);
    config.integration_id = "other";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, config));
    config = fx.localConfig(fx.settings_local);
    config.config_version = 2;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, config));
    config = fx.localConfig(fx.settings_local);
    config.external_id = "http://bad";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, config));
    config = fx.localConfig(fx.settings_local);
    config.endpoint = "http://192.0.2.20";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, config));
    config = fx.localConfig(fx.settings_local);
    config.endpoint = "8.8.8.8";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, config));
    config = fx.localConfig(fx.settings_local);
    config.port = 8080;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, config));
    config = fx.localConfig(fx.settings_local);
    config.secret = .{ .scope = secret_scope, .key = cloud_secret_key };
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, config));
}

test "setup form validates manual candidate tokens fields and cancellation" {
    const root = @import("root.zig");
    var flow = fx.FakeFlow{};
    flow.init(integration_id, .{ .advertisement = .{ .transport = .manual } });
    const start = try flow.dispatchSetup(root, .start);
    try std.testing.expect(start == .form);
    try std.testing.expect(start.form.fields.len != 0);

    const stale = h.Input{ .fields = .{ .token = std.mem.zeroes(h.StepToken), .values = localFieldValues() } };
    try std.testing.expectError(error.InvalidConfig, flow.dispatchSetup(root, stale));

    const cancelled = try flow.dispatchSetup(root, .cancel);
    try std.testing.expect(cancelled == .failure);
    try std.testing.expect(!cancelled.failure.recoverable);

    var confirmed_flow = fx.FakeFlow{};
    confirmed_flow.init(integration_id, .{ .advertisement = .{ .transport = .manual } });
    _ = try confirmed_flow.dispatchSetup(root, .start);
    const confirm = try confirmed_flow.dispatchSetup(root, .{ .confirmation = .{ .token = confirmed_flow.current_token.? } });
    try std.testing.expect(confirm == .failure);

    var unsupported_flow = fx.FakeFlow{};
    unsupported_flow.init(integration_id, .{ .advertisement = .{ .transport = .mdns, .service_type = "_sample._tcp.local." } });
    const unsupported = try unsupported_flow.dispatchSetup(root, .start);
    try std.testing.expect(unsupported == .failure);
}

test "manual completions separate LAN settings and the ONECTA credential" {
    const root = @import("root.zig");
    var flow = fx.FakeFlow{};
    flow.init(integration_id, .{ .advertisement = .{} });
    const start = try flow.dispatchSetup(root, .start);
    const local = (try flow.dispatchSetup(root, .{ .fields = .{
        .token = start.form.token,
        .values = localFieldValues(),
    } })).completion;
    try std.testing.expectEqualStrings(fx.external_id, local.external_id.?);
    try std.testing.expectEqualStrings(fx.local_endpoint, local.endpoint.?);
    try std.testing.expectEqual(@as(?u16, fx.local_port), local.port);
    try std.testing.expect(local.no_secret and local.secret_key == null and local.secret_value == null);
    var config = try parseConfig(std.testing.allocator, fx.localConfig(local.settings_json.?));
    defer config.deinit();
    try std.testing.expect(config.mapping.verified);

    flow.init(integration_id, .{ .advertisement = .{} });
    const cloud_start = try flow.dispatchSetup(root, .start);
    const cloud = (try flow.dispatchSetup(root, .{ .fields = .{
        .token = cloud_start.form.token,
        .values = cloudFieldValues(),
    } })).completion;
    try std.testing.expectEqualStrings(fx.external_id_cloud, cloud.external_id.?);
    try std.testing.expectEqualStrings(fx.cloud_endpoint, cloud.endpoint.?);
    try std.testing.expect(cloud.port == null and !cloud.no_secret);
    try std.testing.expectEqualStrings(cloud_secret_key, cloud.secret_key.?);
    try std.testing.expectEqualStrings(fx.cloud_token, cloud.secret_value.?);
    try std.testing.expect(std.mem.find(u8, cloud.settings_json.?, fx.cloud_token) == null);
    var cloud_config = try parseConfig(std.testing.allocator, fx.cloudConfig(cloud.settings_json.?));
    defer cloud_config.deinit();
    try std.testing.expect(cloud_config.internet_dependent);
}

test "setup fields reject missing consent unsafe URLs and bad intervals" {
    const root = @import("root.zig");
    var flow = fx.FakeFlow{};
    flow.init(integration_id, .{ .advertisement = .{ .transport = .manual } });
    _ = try flow.dispatchSetup(root, .start);
    const base_values = localFieldValues();
    var bad_values = try std.testing.allocator.alloc(h.FieldValue, base_values.len);
    defer std.testing.allocator.free(bad_values);
    @memcpy(bad_values, base_values);
    bad_values[12].value = .{ .boolean = false };
    const rejected = try flow.dispatchSetup(root, .{ .fields = .{ .token = flow.current_token.?, .values = bad_values } });
    try std.testing.expect(rejected == .failure);
    try std.testing.expect(rejected.failure.recoverable);
    @memcpy(bad_values, base_values);
    bad_values[2].value = .{ .text = "99999" };
    try std.testing.expect(!validateFields(bad_values));
    @memcpy(bad_values, base_values);
    bad_values[4].value = .{ .text = fx.model_cloud_only };
    try std.testing.expect(!validateFields(bad_values));

    var url_values = try std.testing.allocator.alloc(h.FieldValue, base_values.len);
    defer std.testing.allocator.free(url_values);
    @memcpy(url_values, base_values);
    url_values[1].value = .{ .host = "http://192.0.2.20" };
    const retry = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });
    try std.testing.expect(retry == .form);
    const rejected_url = try flow.dispatchSetup(root, .{ .fields = .{ .token = flow.current_token.?, .values = url_values } });
    try std.testing.expect(rejected_url == .failure);
}

test "malformed group members are rejected without retaining partial lists" {
    const values = try std.testing.allocator.dupe(h.FieldValue, localFieldValues());
    defer std.testing.allocator.free(values);
    for ([_][]const u8{
        "unit-living:Living room;bad",
        "unit-living:Living room;unit-bed:Bedroom:extra",
        "unit-living:Living room;:Bedroom",
        "a:A;b:B;c:C;d:D;e:E;f:F;g:G;h:H;i:I;j:J;k:K;l:L;m:M;n:N;o:O;p:P;q:Q;r:R;s:S;t:T;u:U;v:V;w:W;x:X;y:Y;z:Z;1:a;2:b;3:c;4:d;5:e;6:f;7:g",
    }) |text| {
        values[values.len - 1].value = .{ .text = text };
        try std.testing.expectError(error.InvalidConfig, settingsJsonFromFields(std.testing.allocator, values));
    }
    values[values.len - 1].value = .{ .text = "unit-living:Living room" };
    try std.testing.expect(validateFields(values));
}

test "settings built from setup fields round-trips into persisted config" {
    const settings = try settingsJsonFromFields(std.testing.allocator, localFieldValues());
    defer std.testing.allocator.free(settings);
    var config = try parseConfig(std.testing.allocator, fx.localConfig(settings));
    defer config.deinit();
    try std.testing.expect(config.mapping.verified);
    try std.testing.expectEqualStrings(fx.model_local, config.model);

    const cloud_settings = try settingsJsonFromFields(std.testing.allocator, cloudFieldValues());
    defer std.testing.allocator.free(cloud_settings);
    var scoped = fx.cloudConfig(cloud_settings);
    scoped.secret = .{ .scope = secret_scope, .key = field_cloud_token ++ "-1234abcd" };
    var cloud = try parseConfig(std.testing.allocator, scoped);
    defer cloud.deinit();
    try std.testing.expect(cloud.internet_dependent);
    try std.testing.expect(cloud.mapping.verified);
    for ([_][]const u8{ "cloud_token-1234abcd", "onecta_token-", "onecta_token-1234xyz0", "onecta_token-123456789" }) |key| {
        scoped.secret = .{ .scope = secret_scope, .key = key };
        try std.testing.expectError(error.Unauthorized, parseConfig(std.testing.allocator, scoped));
    }
}
