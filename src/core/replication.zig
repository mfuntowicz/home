const std = @import("std");
const home = @import("home");
const core = @import("core");
pub const policy = core.policy;

pub const protocol_version: u32 = 1;
pub const max_frame_bytes: usize = 262_144;
pub const max_command_frame_bytes: usize = 8_192;
pub const max_json_depth: usize = 32;

pub const FrameKind = enum {
    hello,
    snapshot_part,
    snapshot_end,
    delta,
    ack,
    resync,
    authorize,
    command,
    result,
    heartbeat,
};

pub const Direction = enum {
    board_to_space,
    space_to_board,
};

pub const FrameError = error{
    InvalidUtf8,
    InvalidJson,
    DuplicateField,
    NestingTooDeep,
    UnknownField,
    MissingField,
    InvalidType,
    InvalidValue,
    InvalidRevision,
    TooLarge,
    OversizedCommand,
    UnsupportedDirection,
    OutOfMemory,
    NotImplemented,
};

pub const Area = struct {
    id: []const u8,
    name: []const u8,
    parent_id: ?[]const u8 = null,
};

pub const Device = struct {
    id: []const u8,
    instance_id: []const u8,
    name: []const u8,
    area_id: ?[]const u8 = null,
    available: bool = false,
};

pub const Descriptor = struct {
    target: []const u8,
    device_id: []const u8,
    kind: home.Kind,
    unit: []const u8,
    access: home.Access,
    min: ?i64 = null,
    max: ?i64 = null,
    step: ?i64 = null,
    precision: ?u8 = null,
    enum_values: ?[]const []const u8 = null,
};

pub const Observation = struct {
    target: []const u8,
    device_id: []const u8,
    value: home.Value,
    quality: home.Quality,
    observed_utc_ms: u64,
    revision: u64,
    desired: ?home.Value = null,
    pending_command_id: ?[]const u8 = null,
};

pub const AvailabilityChange = struct {
    device_id: []const u8,
    available: bool,
};

pub const DeltaChange = union(enum) {
    observation: Observation,
    availability: AvailabilityChange,
};

pub const HelloBody = struct {
    instance_id: []const u8,
    epoch: []const u8,
    revision: u64,
};

pub const SnapshotPartBody = struct {
    snapshot_id: []const u8,
    part: u64,
    epoch: []const u8,
    revision: u64,
    areas: []const Area = &.{},
    devices: []const Device = &.{},
    descriptors: []const Descriptor = &.{},
    observations: []const Observation = &.{},
};

pub const SnapshotEndBody = struct {
    snapshot_id: []const u8,
    epoch: []const u8,
    revision: u64,
    parts: u64,
};

pub const DeltaBody = struct {
    epoch: []const u8,
    revision: u64,
    changes: []const DeltaChange,
};

pub const AckBody = struct {
    epoch: []const u8,
    revision: u64,
};

pub const ResyncReason = enum { gap, stale_epoch, reconnect };

pub const ResyncBody = struct {
    reason: ResyncReason,
    last_epoch: ?[]const u8 = null,
    last_revision: ?u64 = null,
};

pub const AuthorizeAssertionBody = struct {
    principal_id: []const u8,
    credential_id: []const u8,
    challenge_id: []const u8,
    origin: []const u8,
    rp_id: []const u8,
    assertion: []const u8,
};

pub const AuthorizeGrantBody = struct {
    grant_id: []const u8,
    principal_id: []const u8,
    policy_version: []const u8,
    scope: []const []const u8,
    expires_utc_ms: u64,
    freshness_token: []const u8,
    freshness_expires_utc_ms: u64,
};

pub const RevokeReason = enum { expired, disconnected, policy_changed, revoked, restart };

pub const AuthorizeRevokedBody = struct {
    grant_id: []const u8,
    reason: RevokeReason,
};

pub const AuthorizeBody = union(enum) {
    assertion: AuthorizeAssertionBody,
    grant: AuthorizeGrantBody,
    revoked: AuthorizeRevokedBody,
};

pub const CommandBody = struct {
    grant_id: []const u8,
    freshness_token: []const u8,
    command_id: []const u8,
    target: []const u8,
    value: home.Value,
    expected_epoch: []const u8,
    expected_revision: u64,
};

pub const ResultStatus = enum {
    accepted,
    submitted,
    confirmed,
    assumed,
    unknown,
    failed,
    rejected,
    expired,
    conflict,
};

pub const ResultBody = struct {
    command_id: []const u8,
    status: ResultStatus,
};

pub const HeartbeatBody = struct {
    sent_utc_ms: u64,
    epoch: []const u8,
    revision: u64,
};

pub const Body = union(FrameKind) {
    hello: HelloBody,
    snapshot_part: SnapshotPartBody,
    snapshot_end: SnapshotEndBody,
    delta: DeltaBody,
    ack: AckBody,
    resync: ResyncBody,
    authorize: AuthorizeBody,
    command: CommandBody,
    result: ResultBody,
    heartbeat: HeartbeatBody,
};

pub const Frame = struct {
    request_id: []const u8,
    body: Body,

    pub fn kind(self: *const Frame) FrameKind {
        return std.meta.activeTag(self.body);
    }
};

const JsonField = struct {
    key: []const u8,
    value: JsonValue,
};

const JsonValue = union(enum) {
    null,
    boolean: bool,
    number: []const u8,
    string: []const u8,
    array: []JsonValue,
    object: []JsonField,
};

const JsonError = error{
    InvalidJson,
    DuplicateField,
    NestingTooDeep,
    OutOfMemory,
};

const ValidateError = error{
    UnknownField,
    MissingField,
    InvalidType,
    InvalidValue,
    InvalidRevision,
    OutOfMemory,
};

fn nextJsonToken(scanner: *std.json.Scanner, allocator: std.mem.Allocator) JsonError!std.json.Token {
    return scanner.nextAlloc(allocator, .alloc_always) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
}

fn parseJsonValue(scanner: *std.json.Scanner, allocator: std.mem.Allocator, depth: usize) JsonError!JsonValue {
    if (depth > max_json_depth) return error.NestingTooDeep;
    const token = try nextJsonToken(scanner, allocator);
    return parseJsonToken(scanner, allocator, depth, token);
}

fn parseJsonToken(
    scanner: *std.json.Scanner,
    allocator: std.mem.Allocator,
    depth: usize,
    token: std.json.Token,
) JsonError!JsonValue {
    return switch (token) {
        .null => .null,
        .true => .{ .boolean = true },
        .false => .{ .boolean = false },
        .number => |raw| .{ .number = raw },
        .allocated_number => |raw| .{ .number = raw },
        .string => |text| .{ .string = text },
        .allocated_string => |text| .{ .string = text },
        .array_begin => blk: {
            if (depth + 1 > max_json_depth) return error.NestingTooDeep;
            var items = std.array_list.Managed(JsonValue).init(allocator);
            while (true) {
                const next = try nextJsonToken(scanner, allocator);
                if (next == .array_end) break;
                try items.append(try parseJsonToken(scanner, allocator, depth + 1, next));
            }
            break :blk .{ .array = try items.toOwnedSlice() };
        },
        .object_begin => blk: {
            if (depth + 1 > max_json_depth) return error.NestingTooDeep;
            var seen = std.StringHashMap(void).init(allocator);
            defer seen.deinit();
            var fields = std.array_list.Managed(JsonField).init(allocator);
            while (true) {
                const key_token = try nextJsonToken(scanner, allocator);
                if (key_token == .object_end) break;
                const key: []const u8 = switch (key_token) {
                    .string => |text| text,
                    .allocated_string => |text| text,
                    else => return error.InvalidJson,
                };
                const gop = seen.getOrPut(key) catch return error.OutOfMemory;
                if (gop.found_existing) return error.DuplicateField;
                const value = try parseJsonValue(scanner, allocator, depth + 1);
                try fields.append(.{ .key = key, .value = value });
            }
            break :blk .{ .object = try fields.toOwnedSlice() };
        },
        else => error.InvalidJson,
    };
}

fn parseJson(allocator: std.mem.Allocator, input: []const u8) JsonError!JsonValue {
    var scanner = std.json.Scanner.initCompleteInput(allocator, input);
    defer scanner.deinit();
    const value = try parseJsonValue(&scanner, allocator, 0);
    const tail = try nextJsonToken(&scanner, allocator);
    switch (tail) {
        .end_of_document => {},
        else => return error.InvalidJson,
    }
    return value;
}

fn expectObject(value: JsonValue) ValidateError![]const JsonField {
    return switch (value) {
        .object => |fields| fields,
        else => error.InvalidType,
    };
}

fn expectArray(value: JsonValue) ValidateError![]const JsonValue {
    return switch (value) {
        .array => |items| items,
        else => error.InvalidType,
    };
}

fn expectString(value: JsonValue) ValidateError![]const u8 {
    return switch (value) {
        .string => |text| text,
        else => error.InvalidType,
    };
}

fn expectNonEmptyString(value: JsonValue) ValidateError![]const u8 {
    const text = try expectString(value);
    if (text.len == 0) return error.InvalidValue;
    return text;
}

fn isLowerHex32(text: []const u8) bool {
    if (text.len != 32) return false;
    for (text) |ch| {
        if ((ch < '0' or ch > '9') and (ch < 'a' or ch > 'f')) return false;
    }
    return true;
}

fn expectHex32(value: JsonValue) ValidateError![]const u8 {
    const text = try expectString(value);
    if (!isLowerHex32(text)) return error.InvalidValue;
    return text;
}

fn expectBool(value: JsonValue) ValidateError!bool {
    return switch (value) {
        .boolean => |flag| flag,
        else => error.InvalidType,
    };
}

fn expectIntegerRange(value: JsonValue, min: i64, max: i64) ValidateError!i64 {
    const raw = switch (value) {
        .number => |text| text,
        else => return error.InvalidType,
    };
    if (std.mem.indexOfAny(u8, raw, ".eE") != null) return error.InvalidValue;
    const parsed = std.fmt.parseInt(i64, raw, 10) catch return error.InvalidValue;
    if (parsed < min or parsed > max) return error.InvalidValue;
    return parsed;
}

fn expectTimestamp(value: JsonValue) ValidateError!u64 {
    const parsed = try expectIntegerRange(value, 0, std.math.maxInt(i64));
    return @intCast(parsed);
}

fn parseRevision(value: JsonValue) ValidateError!u64 {
    const raw = try expectString(value);
    if (raw.len == 0 or raw.len > 19) return error.InvalidRevision;
    if (raw.len > 1 and raw[0] == '0') return error.InvalidRevision;
    for (raw) |byte| {
        if (byte < '0' or byte > '9') return error.InvalidRevision;
    }
    const parsed = std.fmt.parseInt(u64, raw, 10) catch return error.InvalidRevision;
    if (parsed > @as(u64, @intCast(std.math.maxInt(i64)))) return error.InvalidRevision;
    return parsed;
}

fn allowFields(fields: []const JsonField, allowed: []const []const u8) ValidateError!void {
    for (fields) |field| {
        var known = false;
        for (allowed) |name| {
            if (std.mem.eql(u8, field.key, name)) {
                known = true;
                break;
            }
        }
        if (!known) return error.UnknownField;
    }
}

fn findField(fields: []const JsonField, name: []const u8) ?JsonValue {
    for (fields) |field| {
        if (std.mem.eql(u8, field.key, name)) return field.value;
    }
    return null;
}

fn requireField(fields: []const JsonField, name: []const u8) ValidateError!JsonValue {
    return findField(fields, name) orelse error.MissingField;
}

fn optionalField(fields: []const JsonField, name: []const u8) ?JsonValue {
    return findField(fields, name);
}

fn ensureUniqueStrings(allocator: std.mem.Allocator, items: []const []const u8) ValidateError!void {
    var seen = std.StringHashMap(void).init(allocator);
    defer seen.deinit();
    for (items) |item| {
        const gop = seen.getOrPut(item) catch return error.OutOfMemory;
        if (gop.found_existing) return error.InvalidValue;
    }
}

fn parseValue(value: JsonValue) ValidateError!home.Value {
    return switch (value) {
        .boolean => |flag| .{ .boolean = flag },
        .number => .{ .integer = try expectIntegerRange(value, std.math.minInt(i64), std.math.maxInt(i64)) },
        .string => |text| blk: {
            if (text.len == 0) return error.InvalidValue;
            break :blk .{ .symbol = text };
        },
        .null => .{ .trigger = {} },
        .array => |items| blk: {
            if (items.len != 3) return error.InvalidValue;
            var rgb: [3]u8 = undefined;
            for (items, 0..) |item, index| {
                const component = try expectIntegerRange(item, 0, 255);
                rgb[index] = @intCast(component);
            }
            break :blk .{ .rgb = rgb };
        },
        .object => error.InvalidType,
    };
}

fn parseOptionalValue(value: JsonValue) ValidateError!home.Value {
    if (value == .null) return .{ .trigger = {} };
    return parseValue(value);
}

fn parseArea(value: JsonValue) ValidateError!Area {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "id", "name", "parent_id" });
    const id = try expectNonEmptyString(try requireField(fields, "id"));
    const name = try expectNonEmptyString(try requireField(fields, "name"));
    var parent_id: ?[]const u8 = null;
    if (optionalField(fields, "parent_id")) |raw| parent_id = try expectNonEmptyString(raw);
    return .{ .id = id, .name = name, .parent_id = parent_id };
}

fn parseDevice(value: JsonValue) ValidateError!Device {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "id", "instance_id", "name", "area_id", "available" });
    const id = try expectNonEmptyString(try requireField(fields, "id"));
    const instance_id = try expectNonEmptyString(try requireField(fields, "instance_id"));
    const name = try expectNonEmptyString(try requireField(fields, "name"));
    var area_id: ?[]const u8 = null;
    if (optionalField(fields, "area_id")) |raw| area_id = try expectNonEmptyString(raw);
    const available = try expectBool(try requireField(fields, "available"));
    return .{ .id = id, .instance_id = instance_id, .name = name, .area_id = area_id, .available = available };
}

fn parseDescriptor(allocator: std.mem.Allocator, value: JsonValue) ValidateError!Descriptor {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "target", "device_id", "kind", "unit", "access", "min", "max", "step", "precision", "enum_values" });
    const target = try expectNonEmptyString(try requireField(fields, "target"));
    const kind_name = try expectString(try requireField(fields, "kind"));
    const kind = std.meta.stringToEnum(home.Kind, kind_name) orelse return error.InvalidValue;
    const unit = try expectNonEmptyString(try requireField(fields, "unit"));
    const access_name = try expectString(try requireField(fields, "access"));
    const access = std.meta.stringToEnum(home.Access, access_name) orelse return error.InvalidValue;
    var min: ?i64 = null;
    if (optionalField(fields, "min")) |raw| min = try expectIntegerRange(raw, std.math.minInt(i64), std.math.maxInt(i64));
    var max: ?i64 = null;
    if (optionalField(fields, "max")) |raw| max = try expectIntegerRange(raw, std.math.minInt(i64), std.math.maxInt(i64));
    var step: ?i64 = null;
    if (optionalField(fields, "step")) |raw| step = try expectIntegerRange(raw, 1, std.math.maxInt(i64));
    var precision: ?u8 = null;
    if (optionalField(fields, "precision")) |raw| precision = @intCast(try expectIntegerRange(raw, 0, 9));
    var enum_values: ?[]const []const u8 = null;
    if (optionalField(fields, "enum_values")) |raw| {
        const items = try expectArray(raw);
        if (items.len == 0) return error.InvalidValue;
        const list = try allocator.alloc([]const u8, items.len);
        for (items, 0..) |item, index| list[index] = try expectNonEmptyString(item);
        try ensureUniqueStrings(allocator, list);
        enum_values = list;
    }
    return .{
        .target = target,
        .device_id = try expectNonEmptyString(try requireField(fields, "device_id")),
        .kind = kind,
        .unit = unit,
        .access = access,
        .min = min,
        .max = max,
        .step = step,
        .precision = precision,
        .enum_values = enum_values,
    };
}

fn parseObservationFields(
    allocator: std.mem.Allocator,
    fields: []const JsonField,
    include_type: bool,
) ValidateError!Observation {
    _ = allocator;
    if (include_type) {
        try allowFields(fields, &.{ "type", "target", "device_id", "value", "quality", "observed_utc_ms", "revision", "desired", "pending_command_id" });
    } else {
        try allowFields(fields, &.{ "target", "device_id", "value", "quality", "observed_utc_ms", "revision", "desired", "pending_command_id" });
    }
    const target = try expectNonEmptyString(try requireField(fields, "target"));
    const parsed_value = try parseValue(try requireField(fields, "value"));
    const quality_name = try expectString(try requireField(fields, "quality"));
    const quality = std.meta.stringToEnum(home.Quality, quality_name) orelse return error.InvalidValue;
    const observed = try expectTimestamp(try requireField(fields, "observed_utc_ms"));
    const revision = try parseRevision(try requireField(fields, "revision"));
    var desired: ?home.Value = null;
    if (optionalField(fields, "desired")) |raw| desired = try parseOptionalValue(raw);
    var pending_command_id: ?[]const u8 = null;
    if (optionalField(fields, "pending_command_id")) |raw| pending_command_id = try expectNonEmptyString(raw);
    return .{
        .target = target,
        .device_id = try expectNonEmptyString(try requireField(fields, "device_id")),
        .value = parsed_value,
        .quality = quality,
        .observed_utc_ms = observed,
        .revision = revision,
        .desired = desired,
        .pending_command_id = pending_command_id,
    };
}

fn parseObservation(allocator: std.mem.Allocator, value: JsonValue) ValidateError!Observation {
    return parseObservationFields(allocator, try expectObject(value), false);
}

fn parseDeltaChange(allocator: std.mem.Allocator, value: JsonValue) ValidateError!DeltaChange {
    const fields = try expectObject(value);
    const type_name = try expectString(try requireField(fields, "type"));
    if (std.mem.eql(u8, type_name, "observation")) {
        return .{ .observation = try parseObservationFields(allocator, fields, true) };
    }
    if (std.mem.eql(u8, type_name, "availability")) {
        try allowFields(fields, &.{ "type", "device_id", "available" });
        const device_id = try expectNonEmptyString(try requireField(fields, "device_id"));
        const available = try expectBool(try requireField(fields, "available"));
        return .{ .availability = .{ .device_id = device_id, .available = available } };
    }
    return error.InvalidValue;
}

fn parseSnapshotPartBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!SnapshotPartBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "snapshot_id", "part", "epoch", "revision", "areas", "devices", "descriptors", "observations" });
    const snapshot_id = try expectNonEmptyString(try requireField(fields, "snapshot_id"));
    const part = @as(u64, @intCast(try expectIntegerRange(try requireField(fields, "part"), 1, std.math.maxInt(i64))));
    const epoch = try expectNonEmptyString(try requireField(fields, "epoch"));
    const revision = try parseRevision(try requireField(fields, "revision"));

    const area_items = try expectArray(try requireField(fields, "areas"));
    const areas = try allocator.alloc(Area, area_items.len);
    for (area_items, 0..) |item, index| areas[index] = try parseArea(item);

    const device_items = try expectArray(try requireField(fields, "devices"));
    const devices = try allocator.alloc(Device, device_items.len);
    for (device_items, 0..) |item, index| devices[index] = try parseDevice(item);

    const descriptor_items = try expectArray(try requireField(fields, "descriptors"));
    const descriptors = try allocator.alloc(Descriptor, descriptor_items.len);
    for (descriptor_items, 0..) |item, index| descriptors[index] = try parseDescriptor(allocator, item);

    const observation_items = try expectArray(try requireField(fields, "observations"));
    const observations = try allocator.alloc(Observation, observation_items.len);
    for (observation_items, 0..) |item, index| observations[index] = try parseObservation(allocator, item);

    return .{
        .snapshot_id = snapshot_id,
        .part = part,
        .epoch = epoch,
        .revision = revision,
        .areas = areas,
        .devices = devices,
        .descriptors = descriptors,
        .observations = observations,
    };
}

fn parseHelloBody(value: JsonValue) ValidateError!HelloBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "instance_id", "epoch", "revision" });
    return .{
        .instance_id = try expectNonEmptyString(try requireField(fields, "instance_id")),
        .epoch = try expectNonEmptyString(try requireField(fields, "epoch")),
        .revision = try parseRevision(try requireField(fields, "revision")),
    };
}

fn parseSnapshotEndBody(value: JsonValue) ValidateError!SnapshotEndBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "snapshot_id", "epoch", "revision", "parts" });
    const parts = @as(u64, @intCast(try expectIntegerRange(try requireField(fields, "parts"), 1, std.math.maxInt(i64))));
    return .{
        .snapshot_id = try expectNonEmptyString(try requireField(fields, "snapshot_id")),
        .epoch = try expectNonEmptyString(try requireField(fields, "epoch")),
        .revision = try parseRevision(try requireField(fields, "revision")),
        .parts = parts,
    };
}

fn parseDeltaBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!DeltaBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "epoch", "revision", "changes" });
    const epoch = try expectNonEmptyString(try requireField(fields, "epoch"));
    const revision = try parseRevision(try requireField(fields, "revision"));
    const items = try expectArray(try requireField(fields, "changes"));
    if (items.len == 0) return error.InvalidValue;
    const changes = try allocator.alloc(DeltaChange, items.len);
    for (items, 0..) |item, index| changes[index] = try parseDeltaChange(allocator, item);
    return .{ .epoch = epoch, .revision = revision, .changes = changes };
}

fn parseAckBody(value: JsonValue) ValidateError!AckBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "epoch", "revision" });
    return .{
        .epoch = try expectNonEmptyString(try requireField(fields, "epoch")),
        .revision = try parseRevision(try requireField(fields, "revision")),
    };
}

fn parseResyncBody(value: JsonValue) ValidateError!ResyncBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "reason", "last_epoch", "last_revision" });
    const reason_name = try expectString(try requireField(fields, "reason"));
    const reason = std.meta.stringToEnum(ResyncReason, reason_name) orelse return error.InvalidValue;
    const epoch = try requireField(fields, "last_epoch");
    const revision = try requireField(fields, "last_revision");
    if (epoch == .null and revision == .null) return .{ .reason = reason };
    return .{
        .reason = reason,
        .last_epoch = try expectNonEmptyString(epoch),
        .last_revision = try parseRevision(revision),
    };
}

fn parseAuthorizeBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!AuthorizeBody {
    const fields = try expectObject(value);
    const phase_name = try expectString(try requireField(fields, "phase"));
    if (std.mem.eql(u8, phase_name, "assertion")) {
        try allowFields(fields, &.{ "phase", "principal_id", "credential_id", "challenge_id", "origin", "rp_id", "assertion" });
        return .{ .assertion = .{
            .principal_id = try expectNonEmptyString(try requireField(fields, "principal_id")),
            .credential_id = try expectNonEmptyString(try requireField(fields, "credential_id")),
            .challenge_id = try expectHex32(try requireField(fields, "challenge_id")),
            .origin = try expectNonEmptyString(try requireField(fields, "origin")),
            .rp_id = try expectNonEmptyString(try requireField(fields, "rp_id")),
            .assertion = try expectNonEmptyString(try requireField(fields, "assertion")),
        } };
    }
    if (std.mem.eql(u8, phase_name, "grant")) {
        try allowFields(fields, &.{ "phase", "grant_id", "principal_id", "policy_version", "scope", "expires_utc_ms", "freshness_token", "freshness_expires_utc_ms" });
        const scope_items = try expectArray(try requireField(fields, "scope"));
        if (scope_items.len == 0) return error.InvalidValue;
        const scope = try allocator.alloc([]const u8, scope_items.len);
        for (scope_items, 0..) |item, index| scope[index] = try expectNonEmptyString(item);
        try ensureUniqueStrings(allocator, scope);
        return .{ .grant = .{
            .grant_id = try expectHex32(try requireField(fields, "grant_id")),
            .principal_id = try expectNonEmptyString(try requireField(fields, "principal_id")),
            .policy_version = try expectNonEmptyString(try requireField(fields, "policy_version")),
            .scope = scope,
            .expires_utc_ms = try expectTimestamp(try requireField(fields, "expires_utc_ms")),
            .freshness_token = try expectHex32(try requireField(fields, "freshness_token")),
            .freshness_expires_utc_ms = try expectTimestamp(try requireField(fields, "freshness_expires_utc_ms")),
        } };
    }
    if (std.mem.eql(u8, phase_name, "revoked")) {
        try allowFields(fields, &.{ "phase", "grant_id", "reason" });
        const reason_name = try expectString(try requireField(fields, "reason"));
        const reason = std.meta.stringToEnum(RevokeReason, reason_name) orelse return error.InvalidValue;
        return .{ .revoked = .{
            .grant_id = try expectHex32(try requireField(fields, "grant_id")),
            .reason = reason,
        } };
    }
    return error.InvalidValue;
}

fn parseCommandBody(value: JsonValue) ValidateError!CommandBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "grant_id", "freshness_token", "command_id", "target", "value", "expected_epoch", "expected_revision" });
    return .{
        .grant_id = try expectHex32(try requireField(fields, "grant_id")),
        .freshness_token = try expectHex32(try requireField(fields, "freshness_token")),
        .command_id = try expectNonEmptyString(try requireField(fields, "command_id")),
        .target = try expectNonEmptyString(try requireField(fields, "target")),
        .value = try parseValue(try requireField(fields, "value")),
        .expected_epoch = try expectNonEmptyString(try requireField(fields, "expected_epoch")),
        .expected_revision = try parseRevision(try requireField(fields, "expected_revision")),
    };
}

fn parseResultBody(value: JsonValue) ValidateError!ResultBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "command_id", "status" });
    const status_name = try expectString(try requireField(fields, "status"));
    const status = std.meta.stringToEnum(ResultStatus, status_name) orelse return error.InvalidValue;
    return .{ .command_id = try expectNonEmptyString(try requireField(fields, "command_id")), .status = status };
}

fn parseHeartbeatBody(value: JsonValue) ValidateError!HeartbeatBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "sent_utc_ms", "epoch", "revision" });
    return .{
        .sent_utc_ms = try expectTimestamp(try requireField(fields, "sent_utc_ms")),
        .epoch = try expectNonEmptyString(try requireField(fields, "epoch")),
        .revision = try parseRevision(try requireField(fields, "revision")),
    };
}

fn validateBody(allocator: std.mem.Allocator, kind: FrameKind, value: JsonValue) ValidateError!Body {
    return switch (kind) {
        .hello => .{ .hello = try parseHelloBody(value) },
        .snapshot_part => .{ .snapshot_part = try parseSnapshotPartBody(allocator, value) },
        .snapshot_end => .{ .snapshot_end = try parseSnapshotEndBody(value) },
        .delta => .{ .delta = try parseDeltaBody(allocator, value) },
        .ack => .{ .ack = try parseAckBody(value) },
        .resync => .{ .resync = try parseResyncBody(value) },
        .authorize => .{ .authorize = try parseAuthorizeBody(allocator, value) },
        .command => .{ .command = try parseCommandBody(value) },
        .result => .{ .result = try parseResultBody(value) },
        .heartbeat => .{ .heartbeat = try parseHeartbeatBody(value) },
    };
}

fn copyFrameKind(text: []const u8, out: *FrameKind) bool {
    var buffer: [32]u8 = undefined;
    if (text.len > buffer.len) return false;
    @memcpy(buffer[0..text.len], text);
    const kind = std.meta.stringToEnum(FrameKind, buffer[0..text.len]) orelse return false;
    out.* = kind;
    return true;
}

/// Bounded top-level scan used to reject an oversized `command` frame before
/// the complete JSON tree is allocated. Unknown or malformed envelopes fall
/// through to the strict parser, which rejects them there.
fn peekCommandOversize(allocator: std.mem.Allocator, input: []const u8) error{OversizedCommand}!void {
    if (input.len <= max_command_frame_bytes) return;
    var scanner = std.json.Scanner.initCompleteInput(allocator, input);
    defer scanner.deinit();
    const first = scanner.next() catch return;
    if (first != .object_begin) return;
    while (true) {
        const token = scanner.next() catch return;
        switch (token) {
            .object_end => return,
            .string => |key| {
                if (key.len != 4 or !std.mem.eql(u8, key, "kind")) {
                    scanner.skipValue() catch return;
                    continue;
                }
                const value_token = scanner.next() catch return;
                const value: []const u8 = switch (value_token) {
                    .string => |text| text,
                    else => return,
                };
                var kind: FrameKind = undefined;
                if (!copyFrameKind(value, &kind)) return;
                if (kind == .command) return error.OversizedCommand;
                return;
            },
            else => return,
        }
    }
}

fn parseFrameUnchecked(allocator: std.mem.Allocator, input: []const u8) (JsonError || ValidateError || error{ InvalidUtf8, OversizedCommand, TooLarge })!Frame {
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidUtf8;
    if (input.len > max_frame_bytes) return error.TooLarge;
    try peekCommandOversize(allocator, input);
    const root = try parseJson(allocator, input);
    const fields = try expectObject(root);
    try allowFields(fields, &.{ "v", "kind", "request_id", "body" });
    const version = try expectIntegerRange(try requireField(fields, "v"), 1, 1);
    if (version != 1) return error.InvalidValue;
    const kind_name = try expectString(try requireField(fields, "kind"));
    const kind = std.meta.stringToEnum(FrameKind, kind_name) orelse return error.InvalidValue;
    const request_id = try expectNonEmptyString(try requireField(fields, "request_id"));
    const body = try validateBody(allocator, kind, try requireField(fields, "body"));
    return .{ .request_id = request_id, .body = body };
}

pub fn decodeFrame(allocator: std.mem.Allocator, input: []const u8) FrameError!Frame {
    return parseFrameUnchecked(allocator, input);
}

fn decodeFrameDirectionUnchecked(
    allocator: std.mem.Allocator,
    input: []const u8,
    direction: Direction,
) (JsonError || ValidateError || error{ InvalidUtf8, OversizedCommand, UnsupportedDirection, TooLarge })!Frame {
    const frame = try parseFrameUnchecked(allocator, input);
    try validateDirection(frame, direction);
    return frame;
}

pub fn decodeInboundFrame(allocator: std.mem.Allocator, input: []const u8) FrameError!Frame {
    return decodeFrameDirectionUnchecked(allocator, input, .space_to_board);
}

pub fn decodeOutboundFrame(allocator: std.mem.Allocator, input: []const u8) FrameError!Frame {
    return decodeFrameDirectionUnchecked(allocator, input, .board_to_space);
}

const AuthorizePhase = enum { assertion, grant, revoked };

fn authorizePhase(body: AuthorizeBody) AuthorizePhase {
    return switch (body) {
        .assertion => .assertion,
        .grant => .grant,
        .revoked => .revoked,
    };
}

fn allowedInbound(kind: FrameKind, authorize_phase: ?AuthorizePhase) bool {
    return switch (kind) {
        .ack, .resync, .command, .heartbeat => true,
        .authorize => switch (authorize_phase orelse return false) {
            .assertion => true,
            .grant, .revoked => false,
        },
        else => false,
    };
}

fn allowedOutbound(kind: FrameKind, authorize_phase: ?AuthorizePhase) bool {
    return switch (kind) {
        .hello, .snapshot_part, .snapshot_end, .delta, .result, .heartbeat => true,
        .authorize => switch (authorize_phase orelse return false) {
            .grant, .revoked => true,
            .assertion => false,
        },
        else => false,
    };
}

pub fn validateDirection(frame: Frame, direction: Direction) error{UnsupportedDirection}!void {
    const kind = frame.kind();
    const phase = if (frame.body == .authorize) authorizePhase(frame.body.authorize) else null;
    const allowed = switch (direction) {
        .space_to_board => allowedInbound(kind, phase),
        .board_to_space => allowedOutbound(kind, phase),
    };
    if (!allowed) return error.UnsupportedDirection;
}

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) FrameError!void {
    std.json.Stringify.encodeJsonString(text, .{}, writer) catch return error.OutOfMemory;
}

fn writeValueJson(writer: *std.Io.Writer, value: home.Value) FrameError!void {
    switch (value) {
        .boolean => |flag| writer.print("{s}", .{if (flag) "true" else "false"}) catch return error.OutOfMemory,
        .integer => |number| writer.print("{d}", .{number}) catch return error.OutOfMemory,
        .symbol => |symbol| try writeJsonString(writer, symbol),
        .rgb => |rgb| writer.print("[{d},{d},{d}]", .{ rgb[0], rgb[1], rgb[2] }) catch return error.OutOfMemory,
        .trigger => writer.writeAll("null") catch return error.OutOfMemory,
    }
}

fn writeAreaBody(writer: *std.Io.Writer, area: Area) FrameError!void {
    writer.writeAll("{\"id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, area.id);
    writer.writeAll(",\"name\":") catch return error.OutOfMemory;
    try writeJsonString(writer, area.name);
    if (area.parent_id) |parent| {
        writer.writeAll(",\"parent_id\":") catch return error.OutOfMemory;
        try writeJsonString(writer, parent);
    }
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeDeviceBody(writer: *std.Io.Writer, device: Device) FrameError!void {
    writer.writeAll("{\"id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, device.id);
    writer.writeAll(",\"instance_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, device.instance_id);
    writer.writeAll(",\"name\":") catch return error.OutOfMemory;
    try writeJsonString(writer, device.name);
    if (device.area_id) |area_id| {
        writer.writeAll(",\"area_id\":") catch return error.OutOfMemory;
        try writeJsonString(writer, area_id);
    }
    writer.print(",\"available\":{s}", .{if (device.available) "true" else "false"}) catch return error.OutOfMemory;
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeDescriptorBody(writer: *std.Io.Writer, descriptor: Descriptor) FrameError!void {
    writer.writeAll("{\"target\":") catch return error.OutOfMemory;
    try writeJsonString(writer, descriptor.target);
    writer.writeAll(",\"device_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, descriptor.device_id);
    writer.print(",\"kind\":\"{s}\",\"unit\":", .{@tagName(descriptor.kind)}) catch return error.OutOfMemory;
    try writeJsonString(writer, descriptor.unit);
    writer.print(",\"access\":\"{s}\"", .{@tagName(descriptor.access)}) catch return error.OutOfMemory;
    if (descriptor.min) |min| writer.print(",\"min\":{d}", .{min}) catch return error.OutOfMemory;
    if (descriptor.max) |max| writer.print(",\"max\":{d}", .{max}) catch return error.OutOfMemory;
    if (descriptor.step) |step| writer.print(",\"step\":{d}", .{step}) catch return error.OutOfMemory;
    if (descriptor.precision) |precision| writer.print(",\"precision\":{d}", .{precision}) catch return error.OutOfMemory;
    if (descriptor.enum_values) |values| {
        writer.writeAll(",\"enum_values\":[") catch return error.OutOfMemory;
        for (values, 0..) |value, index| {
            if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
            try writeJsonString(writer, value);
        }
        writer.writeByte(']') catch return error.OutOfMemory;
    }
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeObservationFields(writer: *std.Io.Writer, observation: Observation) FrameError!void {
    writer.writeAll("\"target\":") catch return error.OutOfMemory;
    try writeJsonString(writer, observation.target);
    writer.writeAll(",\"device_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, observation.device_id);
    writer.writeAll(",\"value\":") catch return error.OutOfMemory;
    try writeValueJson(writer, observation.value);
    writer.print(",\"quality\":\"{s}\",\"observed_utc_ms\":{d},\"revision\":\"{d}\"", .{
        @tagName(observation.quality),
        observation.observed_utc_ms,
        observation.revision,
    }) catch return error.OutOfMemory;
    if (observation.desired) |desired| {
        writer.writeAll(",\"desired\":") catch return error.OutOfMemory;
        try writeValueJson(writer, desired);
    }
    if (observation.pending_command_id) |pending| {
        writer.writeAll(",\"pending_command_id\":") catch return error.OutOfMemory;
        try writeJsonString(writer, pending);
    }
}

fn writeObservationBody(writer: *std.Io.Writer, observation: Observation) FrameError!void {
    writer.writeByte('{') catch return error.OutOfMemory;
    try writeObservationFields(writer, observation);
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeDeltaChange(writer: *std.Io.Writer, change: DeltaChange) FrameError!void {
    switch (change) {
        .observation => |observation| {
            writer.writeAll("{\"type\":\"observation\",") catch return error.OutOfMemory;
            try writeObservationFields(writer, observation);
            writer.writeByte('}') catch return error.OutOfMemory;
        },
        .availability => |availability| {
            writer.writeAll("{\"type\":\"availability\",\"device_id\":") catch return error.OutOfMemory;
            try writeJsonString(writer, availability.device_id);
            writer.print(",\"available\":{s}}}", .{if (availability.available) "true" else "false"}) catch return error.OutOfMemory;
        },
    }
}

fn writeHelloBody(writer: *std.Io.Writer, body: HelloBody) FrameError!void {
    writer.writeAll("{\"instance_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.instance_id);
    writer.writeAll(",\"epoch\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.epoch);
    writer.print(",\"revision\":\"{d}\"}}", .{body.revision}) catch return error.OutOfMemory;
}

fn writeSnapshotPartBody(writer: *std.Io.Writer, body: SnapshotPartBody) FrameError!void {
    writer.writeAll("{\"snapshot_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.snapshot_id);
    writer.print(",\"part\":{d},\"epoch\":", .{body.part}) catch return error.OutOfMemory;
    try writeJsonString(writer, body.epoch);
    writer.print(",\"revision\":\"{d}\",\"areas\":[", .{body.revision}) catch return error.OutOfMemory;
    for (body.areas, 0..) |area, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeAreaBody(writer, area);
    }
    writer.writeAll("],\"devices\":[") catch return error.OutOfMemory;
    for (body.devices, 0..) |device, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeDeviceBody(writer, device);
    }
    writer.writeAll("],\"descriptors\":[") catch return error.OutOfMemory;
    for (body.descriptors, 0..) |descriptor, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeDescriptorBody(writer, descriptor);
    }
    writer.writeAll("],\"observations\":[") catch return error.OutOfMemory;
    for (body.observations, 0..) |observation, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeObservationBody(writer, observation);
    }
    writer.writeAll("]}") catch return error.OutOfMemory;
}

fn writeSnapshotEndBody(writer: *std.Io.Writer, body: SnapshotEndBody) FrameError!void {
    writer.writeAll("{\"snapshot_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.snapshot_id);
    writer.writeAll(",\"epoch\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.epoch);
    writer.print(",\"revision\":\"{d}\",\"parts\":{d}}}", .{ body.revision, body.parts }) catch return error.OutOfMemory;
}

fn writeDeltaBody(writer: *std.Io.Writer, body: DeltaBody) FrameError!void {
    writer.writeAll("{\"epoch\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.epoch);
    writer.print(",\"revision\":\"{d}\",\"changes\":[", .{body.revision}) catch return error.OutOfMemory;
    for (body.changes, 0..) |change, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeDeltaChange(writer, change);
    }
    writer.writeAll("]}") catch return error.OutOfMemory;
}

fn writeAckBody(writer: *std.Io.Writer, body: AckBody) FrameError!void {
    writer.writeAll("{\"epoch\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.epoch);
    writer.print(",\"revision\":\"{d}\"}}", .{body.revision}) catch return error.OutOfMemory;
}

fn writeResyncBody(writer: *std.Io.Writer, body: ResyncBody) FrameError!void {
    writer.writeAll("{\"reason\":\"") catch return error.OutOfMemory;
    writer.writeAll(@tagName(body.reason)) catch return error.OutOfMemory;
    writer.writeAll("\",\"last_epoch\":") catch return error.OutOfMemory;
    if (body.last_epoch) |epoch| {
        try writeJsonString(writer, epoch);
    } else {
        writer.writeAll("null") catch return error.OutOfMemory;
    }
    writer.writeAll(",\"last_revision\":") catch return error.OutOfMemory;
    if (body.last_revision) |revision| {
        writer.print("\"{d}\"", .{revision}) catch return error.OutOfMemory;
    } else {
        writer.writeAll("null") catch return error.OutOfMemory;
    }
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeAuthorizeBody(writer: *std.Io.Writer, body: AuthorizeBody) FrameError!void {
    switch (body) {
        .assertion => |value| {
            writer.writeAll("{\"phase\":\"assertion\",\"principal_id\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.principal_id);
            writer.writeAll(",\"credential_id\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.credential_id);
            writer.writeAll(",\"challenge_id\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.challenge_id);
            writer.writeAll(",\"origin\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.origin);
            writer.writeAll(",\"rp_id\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.rp_id);
            writer.writeAll(",\"assertion\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.assertion);
            writer.writeByte('}') catch return error.OutOfMemory;
        },
        .grant => |value| {
            writer.writeAll("{\"phase\":\"grant\",\"grant_id\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.grant_id);
            writer.writeAll(",\"principal_id\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.principal_id);
            writer.writeAll(",\"policy_version\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.policy_version);
            writer.writeAll(",\"scope\":[") catch return error.OutOfMemory;
            for (value.scope, 0..) |scope, index| {
                if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
                try writeJsonString(writer, scope);
            }
            writer.print("],\"expires_utc_ms\":{d},\"freshness_token\":", .{value.expires_utc_ms}) catch return error.OutOfMemory;
            try writeJsonString(writer, value.freshness_token);
            writer.print(",\"freshness_expires_utc_ms\":{d}}}", .{value.freshness_expires_utc_ms}) catch return error.OutOfMemory;
        },
        .revoked => |value| {
            writer.writeAll("{\"phase\":\"revoked\",\"grant_id\":") catch return error.OutOfMemory;
            try writeJsonString(writer, value.grant_id);
            writer.print(",\"reason\":\"{s}\"}}", .{@tagName(value.reason)}) catch return error.OutOfMemory;
        },
    }
}

fn writeCommandBody(writer: *std.Io.Writer, body: CommandBody) FrameError!void {
    writer.writeAll("{\"grant_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.grant_id);
    writer.writeAll(",\"freshness_token\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.freshness_token);
    writer.writeAll(",\"command_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.command_id);
    writer.writeAll(",\"target\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.target);
    writer.writeAll(",\"value\":") catch return error.OutOfMemory;
    try writeValueJson(writer, body.value);
    writer.writeAll(",\"expected_epoch\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.expected_epoch);
    writer.print(",\"expected_revision\":\"{d}\"}}", .{body.expected_revision}) catch return error.OutOfMemory;
}

fn writeResultBody(writer: *std.Io.Writer, body: ResultBody) FrameError!void {
    writer.writeAll("{\"command_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, body.command_id);
    writer.print(",\"status\":\"{s}\"}}", .{@tagName(body.status)}) catch return error.OutOfMemory;
}

fn writeHeartbeatBody(writer: *std.Io.Writer, body: HeartbeatBody) FrameError!void {
    writer.print("{{\"sent_utc_ms\":{d},\"epoch\":", .{body.sent_utc_ms}) catch return error.OutOfMemory;
    try writeJsonString(writer, body.epoch);
    writer.print(",\"revision\":\"{d}\"}}", .{body.revision}) catch return error.OutOfMemory;
}

fn writeEnvelopeBody(writer: *std.Io.Writer, body: Body) FrameError!void {
    switch (body) {
        .hello => |value| try writeHelloBody(writer, value),
        .snapshot_part => |value| try writeSnapshotPartBody(writer, value),
        .snapshot_end => |value| try writeSnapshotEndBody(writer, value),
        .delta => |value| try writeDeltaBody(writer, value),
        .ack => |value| try writeAckBody(writer, value),
        .resync => |value| try writeResyncBody(writer, value),
        .authorize => |value| try writeAuthorizeBody(writer, value),
        .command => |value| try writeCommandBody(writer, value),
        .result => |value| try writeResultBody(writer, value),
        .heartbeat => |value| try writeHeartbeatBody(writer, value),
    }
}

fn ensureNonEmpty(text: []const u8) FrameError!void {
    if (text.len == 0) return error.InvalidValue;
}

fn ensureHex32(text: []const u8) FrameError!void {
    if (!isLowerHex32(text)) return error.InvalidValue;
}

fn validateFrameForEncode(frame: Frame) FrameError!void {
    try ensureNonEmpty(frame.request_id);
    switch (frame.body) {
        .hello => |value| {
            try ensureNonEmpty(value.instance_id);
            try ensureNonEmpty(value.epoch);
        },
        .snapshot_part => |value| {
            try ensureNonEmpty(value.snapshot_id);
            try ensureNonEmpty(value.epoch);
            if (value.part == 0) return error.InvalidValue;
            for (value.descriptors) |descriptor| try ensureNonEmpty(descriptor.device_id);
            for (value.observations) |observation| try ensureNonEmpty(observation.device_id);
        },
        .snapshot_end => |value| {
            try ensureNonEmpty(value.snapshot_id);
            try ensureNonEmpty(value.epoch);
            if (value.parts == 0) return error.InvalidValue;
        },
        .delta => |value| {
            try ensureNonEmpty(value.epoch);
            if (value.changes.len == 0) return error.InvalidValue;
            for (value.changes) |change| {
                switch (change) {
                    .observation => |observation| {
                        try ensureNonEmpty(observation.target);
                        try ensureNonEmpty(observation.device_id);
                    },
                    .availability => |availability| try ensureNonEmpty(availability.device_id),
                }
            }
        },
        .ack => |value| try ensureNonEmpty(value.epoch),
        .resync => |value| {
            if ((value.last_epoch == null) != (value.last_revision == null)) return error.InvalidValue;
            if (value.last_epoch) |epoch| try ensureNonEmpty(epoch);
        },
        .authorize => |value| switch (value) {
            .assertion => |assertion| {
                try ensureNonEmpty(assertion.principal_id);
                try ensureNonEmpty(assertion.credential_id);
                try ensureHex32(assertion.challenge_id);
                try ensureNonEmpty(assertion.origin);
                try ensureNonEmpty(assertion.rp_id);
                try ensureNonEmpty(assertion.assertion);
            },
            .grant => |grant| {
                try ensureHex32(grant.grant_id);
                try ensureNonEmpty(grant.principal_id);
                try ensureNonEmpty(grant.policy_version);
                try ensureHex32(grant.freshness_token);
                if (grant.scope.len == 0) return error.InvalidValue;
                for (grant.scope) |scope| try ensureNonEmpty(scope);
            },
            .revoked => |revoked| try ensureHex32(revoked.grant_id),
        },
        .command => |value| {
            try ensureHex32(value.grant_id);
            try ensureHex32(value.freshness_token);
            try ensureNonEmpty(value.command_id);
            try ensureNonEmpty(value.target);
            try ensureNonEmpty(value.expected_epoch);
        },
        .result => |value| try ensureNonEmpty(value.command_id),
        .heartbeat => |value| try ensureNonEmpty(value.epoch),
    }
}

pub fn encodeFrame(allocator: std.mem.Allocator, frame: Frame) FrameError![]u8 {
    try validateFrameForEncode(frame);
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    writer.print("{{\"v\":{d},\"kind\":\"{s}\",\"request_id\":", .{ protocol_version, @tagName(frame.kind()) }) catch return error.OutOfMemory;
    try writeJsonString(writer, frame.request_id);
    writer.writeAll(",\"body\":") catch return error.OutOfMemory;
    try writeEnvelopeBody(writer, frame.body);
    writer.writeByte('}') catch return error.OutOfMemory;
    const bytes = try out.toOwnedSlice();
    if (bytes.len > max_frame_bytes) {
        allocator.free(bytes);
        return error.TooLarge;
    }
    if (frame.kind() == .command and bytes.len > max_command_frame_bytes) {
        allocator.free(bytes);
        return error.OversizedCommand;
    }
    return bytes;
}

pub const Channel = enum {
    lighting,
    climate,
    sensors,
    occupancy,
    presence_schedules,
    network_identifiers,
    images,
    audio,
    ai_transcripts,
    raw_inventory,
    credentials,
    sql,
};

pub const ProjectionError = error{
    ForbiddenChannel,
    OutOfMemory,
};

const channel_count = @typeInfo(Channel).@"enum".field_names.len;

fn defaultAllowedChannels() [channel_count]bool {
    var allowed = std.mem.zeroes([channel_count]bool);
    allowed[@backingInt(Channel.lighting)] = true;
    allowed[@backingInt(Channel.climate)] = true;
    allowed[@backingInt(Channel.sensors)] = true;
    return allowed;
}

pub fn isHardDeniedChannel(channel: Channel) bool {
    return switch (channel) {
        .raw_inventory, .credentials, .sql => true,
        else => false,
    };
}

pub fn defaultChannelForKind(kind: home.Kind) Channel {
    return switch (kind) {
        .power, .brightness, .color_temperature, .rgb => .lighting,
        .climate_mode, .target_temperature, .fan_mode => .climate,
        .device_status, .wan_status, .client_count, .port_state, .link_speed => .network_identifiers,
        .recording_state, .event => .occupancy,
        // Ordinary motion sensors remain sensors. The runtime labels the
        // entire Protect inventory, including motion, as occupancy.
        else => .sensors,
    };
}

pub const ProjectionPolicy = struct {
    allowed: [channel_count]bool = defaultAllowedChannels(),
    generation: u32 = 1,

    pub fn allows(self: *const ProjectionPolicy, channel: Channel) bool {
        if (isHardDeniedChannel(channel)) return false;
        return self.allowed[@backingInt(channel)];
    }

    pub fn setChannel(self: *ProjectionPolicy, channel: Channel, enabled: bool) ProjectionError!void {
        if (isHardDeniedChannel(channel)) {
            if (enabled) return error.ForbiddenChannel;
            return;
        }
        const index = @backingInt(channel);
        if (self.allowed[index] == enabled) return;
        self.allowed[index] = enabled;
        self.generation +%= 1;
    }
};

pub const RawDevice = struct {
    device: Device,
    channel: Channel = .lighting,
    network_identifier: ?[]const u8 = null,
    credential: ?[]const u8 = null,
    image: ?[]const u8 = null,
    audio: ?[]const u8 = null,
    ai_transcript: ?[]const u8 = null,
    occupancy_schedule: ?[]const u8 = null,
    raw_inventory: ?[]const u8 = null,
    sql: ?[]const u8 = null,
};

pub const RawDescriptor = struct {
    descriptor: Descriptor,
    channel: ?Channel = null,
};

pub const RawObservation = struct {
    observation: Observation,
    channel: ?Channel = null,
};

pub const RawRecord = struct {
    channel: Channel,
    key: []const u8 = "",
    data: []const u8 = "",
};

pub const RawSnapshot = struct {
    areas: []const Area = &.{},
    devices: []const RawDevice = &.{},
    descriptors: []const RawDescriptor = &.{},
    observations: []const RawObservation = &.{},
    records: []const RawRecord = &.{},

    fn descriptorChannel(self: RawSnapshot, target: []const u8) ?Channel {
        for (self.descriptors) |item| {
            if (std.mem.eql(u8, item.descriptor.target, target))
                return item.channel orelse defaultChannelForKind(item.descriptor.kind);
        }
        return null;
    }

    fn observationChannel(self: RawSnapshot, item: RawObservation) Channel {
        if (item.channel) |channel| return channel;
        if (self.descriptorChannel(item.observation.target)) |channel| return channel;
        for (self.devices) |device| {
            if (std.mem.eql(u8, device.device.id, item.observation.device_id)) return device.channel;
        }
        return .sensors;
    }
};

pub const ProjectedSnapshot = struct {
    areas: []const Area = &.{},
    devices: []const Device = &.{},
    descriptors: []const Descriptor = &.{},
    observations: []const Observation = &.{},
};

pub const ProjectionFilter = struct {
    policy: ProjectionPolicy = .{},

    pub fn allowsChannel(self: *const ProjectionFilter, channel: Channel) bool {
        return self.policy.allows(channel);
    }

    pub fn setChannel(self: *ProjectionFilter, channel: Channel, enabled: bool) ProjectionError!void {
        return self.policy.setChannel(channel, enabled);
    }

    pub fn projectDeltaChange(self: *const ProjectionFilter, change: DeltaChange, channel: Channel) ?DeltaChange {
        if (!self.policy.allows(channel)) return null;
        return change;
    }

    /// Produces only protocol-safe fields. Raw records and every extra raw
    /// device field are intentionally never copied into the projection.
    pub fn projectSnapshot(
        self: *const ProjectionFilter,
        allocator: std.mem.Allocator,
        raw: RawSnapshot,
    ) ProjectionError!ProjectedSnapshot {
        var state: ProjectedState = .{};
        defer state.deinit(allocator);
        try self.projectInto(allocator, raw, &state);
        const areas = try state.areas.toOwnedSlice(allocator);
        errdefer allocator.free(areas);
        const devices = try state.devices.toOwnedSlice(allocator);
        errdefer allocator.free(devices);
        const descriptors = try state.descriptors.toOwnedSlice(allocator);
        errdefer allocator.free(descriptors);
        return .{
            .areas = areas,
            .devices = devices,
            .descriptors = descriptors,
            .observations = try state.observations.toOwnedSlice(allocator),
        };
    }

    fn projectInto(
        self: *const ProjectionFilter,
        allocator: std.mem.Allocator,
        raw: RawSnapshot,
        state: *ProjectedState,
    ) ProjectionError!void {
        // A primary channel is only a hint. One visible capability is enough
        // to retain its parent device and its reachability.
        var indirect = std.StringHashMap(bool).init(allocator);
        defer indirect.deinit();
        for (raw.devices) |item| {
            if (!self.allowsChannel(item.channel)) try indirect.put(item.device.id, false);
        }

        // Stage every fallible allocation before replacing the current view.
        try state.areas.ensureTotalCapacity(allocator, raw.areas.len);
        try state.devices.ensureTotalCapacity(allocator, raw.devices.len);
        try state.descriptors.ensureTotalCapacity(allocator, raw.descriptors.len);
        try state.observations.ensureTotalCapacity(allocator, raw.observations.len);
        state.areas.clearRetainingCapacity();
        state.devices.clearRetainingCapacity();
        state.descriptors.clearRetainingCapacity();
        state.observations.clearRetainingCapacity();
        state.areas.appendSliceAssumeCapacity(raw.areas);
        for (raw.descriptors) |item| {
            const channel = item.channel orelse defaultChannelForKind(item.descriptor.kind);
            if (!self.allowsChannel(channel)) continue;
            state.descriptors.appendAssumeCapacity(item.descriptor);
            if (indirect.getPtr(item.descriptor.device_id)) |visible| visible.* = true;
        }
        for (raw.observations) |item| {
            if (!self.allowsChannel(raw.observationChannel(item))) continue;
            state.observations.appendAssumeCapacity(item.observation);
            if (indirect.getPtr(item.observation.device_id)) |visible| visible.* = true;
        }
        for (raw.devices) |item| {
            if (!isHardDeniedChannel(item.channel) and (indirect.get(item.device.id) orelse true))
                state.devices.appendAssumeCapacity(item.device);
        }
    }
};

test "unlabelled network and camera descriptors cannot expose observations through the sensor channel" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const filter = ProjectionFilter{};
    for ([_]home.Kind{ .device_status, .wan_status, .client_count, .port_state, .link_speed, .recording_state, .event }) |kind| {
        const channel = defaultChannelForKind(kind);
        const descriptor = home.descriptor(kind);
        const observation = Observation{
            .target = "opaque-capability",
            .device_id = "opaque-device",
            .value = if (kind == .event) .{ .trigger = {} } else if (descriptor.enum_symbols.len > 0)
                .{ .symbol = descriptor.enum_symbols[0] }
            else
                .{ .integer = 42 },
            .quality = .confirmed,
            .observed_utc_ms = 100,
            .revision = 1,
        };
        const raw = RawSnapshot{
            .devices = &.{.{
                .device = .{ .id = observation.device_id, .instance_id = "opaque-instance", .name = "Device" },
                .channel = channel,
                .network_identifier = "aa:bb:cc:dd:ee:ff",
            }},
            .descriptors = &.{.{ .descriptor = .{
                .target = observation.target,
                .device_id = observation.device_id,
                .kind = kind,
                .unit = if (descriptor.enum_symbols.len > 0) "symbol" else if (kind == .event) "boolean" else @tagName(descriptor.unit),
                .access = .read,
            } }},
            .observations = &.{.{ .observation = observation }},
        };
        const hidden = try filter.projectSnapshot(allocator, raw);
        try std.testing.expect(hidden.devices.len == 0 and hidden.descriptors.len == 0 and hidden.observations.len == 0);
        try std.testing.expect(filter.projectDeltaChange(.{ .observation = observation }, channel) == null);

        var opted_in = filter;
        try opted_in.setChannel(if (kind == .recording_state or kind == .event) .occupancy else .network_identifiers, true);
        const visible = try opted_in.projectSnapshot(allocator, raw);
        try std.testing.expectEqual(kind, visible.descriptors[0].kind);
        try std.testing.expectEqualStrings(observation.target, visible.observations[0].target);
        const wire = try encodeFrame(allocator, .{ .request_id = "snapshot", .body = .{ .snapshot_part = .{
            .snapshot_id = "snapshot",
            .part = 1,
            .epoch = "epoch",
            .revision = 1,
            .devices = visible.devices,
            .descriptors = visible.descriptors,
            .observations = visible.observations,
        } } });
        try std.testing.expect(std.mem.find(u8, wire, "aa:bb:cc:dd:ee:ff") == null);
    }
}

pub const default_heartbeat_ms: u64 = 15_000;
pub const default_offline_ms: u64 = 45_000;
pub const challenge_ttl_ms: u64 = 60_000;
pub const min_reconnect_backoff_ms: u64 = 1_000;
pub const max_reconnect_backoff_ms: u64 = 60_000;

var entropy_fallback_counter = std.atomic.Value(u64).init(1);

fn cryptoEntropyFill(ctx: ?*anyopaque, buffer: []u8) void {
    _ = ctx;
    var filled: usize = 0;
    while (filled < buffer.len) {
        const rc = std.os.linux.getrandom(buffer[filled..].ptr, buffer.len - filled, 0);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) break;
                filled += @intCast(rc);
            },
            .INTR => continue,
            else => break,
        }
    }
    if (filled == buffer.len) return;
    var state = entropy_fallback_counter.fetchAdd(0x9e3779b97f4a7c15, .monotonic);
    state ^= @intFromPtr(buffer.ptr);
    while (filled < buffer.len) : (filled += 1) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        buffer[filled] = @truncate(state *% 0x2545f4914f6cdd1d);
    }
}

pub const Entropy = struct {
    ptr: ?*anyopaque = null,
    fill_fn: ?*const fn (?*anyopaque, []u8) void = cryptoEntropyFill,

    pub fn fill(self: *const Entropy, buffer: []u8) void {
        if (self.fill_fn) |filler| {
            filler(self.ptr, buffer);
            return;
        }
        cryptoEntropyFill(null, buffer);
    }
};

pub const Config = struct {
    instance_id: []const u8 = "home-board-1",
    expected_origin: []const u8 = "",
    expected_rp_id: []const u8 = "",
    heartbeat_interval_ms: u64 = default_heartbeat_ms,
    offline_timeout_ms: u64 = default_offline_ms,
    replay_ring_entries: usize = 256,
    replay_ring_bytes: usize = 512 * 1024,
    max_outbox_frames: usize = 256,
    max_outbox_bytes: usize = 8 * 1024 * 1024,
    max_targets: usize = 256,
    max_pending_commands: usize = 64,
    max_challenges: usize = 16,
    max_pending_assertions: usize = 16,
    max_tracked_grants: usize = 32,
    snapshot_part_target_bytes: usize = max_frame_bytes,
};

pub const BoardError = error{
    OutOfMemory,
    ConnectorStopped,
    StreamAlreadyStarted,
    InvalidPrincipal,
    InvalidScope,
    ForbiddenTarget,
    TooManyTargets,
    TooManyChallenges,
    TooManyGrants,
    InvalidConfig,
    RevisionOverflow,
    QueueFull,
    SnapshotTooLarge,
    RemoteDisabled,
    ForbiddenChannel,
    ProjectionUnavailable,
};

pub const DenialReason = enum {
    none,
    malformed_frame,
    unsupported_direction,
    remote_disabled,
    remote_kill_switch,
    connector_stopped,
    not_connected,
    connection_replaced,
    challenge_missing,
    challenge_expired,
    challenge_reused,
    challenge_mismatch,
    policy_changed,
    verification_failed,
    wrong_origin,
    wrong_rp_id,
    signature_invalid,
    user_not_verified,
    credential_mismatch,
    principal_mismatch,
    invalid_config,
    grant_missing,
    grant_expired,
    grant_revoked,
    grant_connection_mismatch,
    grant_policy_changed,
    freshness_expired,
    freshness_stale,
    freshness_mismatch,
    target_not_bound,
    target_not_allowed,
    value_not_allowed,
    forbidden_operation,
    stale_epoch,
    stale_revision,
    gap,
    resync_in_progress,
    outstanding_command,
    command_id_conflict,
    duplicate_command,
    journal_unavailable,
    persistence_failed,
    driver_error,
    offline,
    invalid_request,
    climate_denied,
};

pub fn resultStatusForDenial(reason: DenialReason) ResultStatus {
    return switch (reason) {
        .challenge_expired, .grant_expired, .freshness_expired => .expired,
        .command_id_conflict, .outstanding_command, .stale_revision, .stale_epoch, .gap, .resync_in_progress => .conflict,
        else => .rejected,
    };
}

pub const AuditKind = enum {
    command_denied,
    authorization_denied,
    connection_lost,
    grant_revoked,
    kill_switch,
    scope_changed,
};

/// Deliberately excludes tokens, assertions, credentials and raw payloads.
pub const AuditEvent = struct {
    kind: AuditKind,
    reason: DenialReason,
    principal_id: []const u8 = "",
    target: []const u8 = "",
    action: []const u8 = "",
    command_id: []const u8 = "",
    outcome: []const u8 = "",
    mono_ms: u64 = 0,
    utc_ms: u64 = 0,
};

pub const AuditSink = struct {
    ptr: ?*anyopaque = null,
    record_fn: ?*const fn (?*anyopaque, AuditEvent) void = null,

    pub fn record(self: *const AuditSink, event: AuditEvent) void {
        if (self.record_fn) |recorder| recorder(self.ptr, event);
    }
};

const projection_prefix = "home-projection-v1-";
const ProjectionId = [projection_prefix.len + 32]u8;

pub const ProjectionStore = struct {
    ptr: *anyopaque,
    resolve_fn: *const fn (*anyopaque, [32]u8, bool) error{ProjectionUnavailable}![16]u8,

    fn resolve(self: ProjectionStore, config: *const Config, filter: *const ProjectionFilter, rotate: bool) BoardError!ProjectionId {
        // Length-prefix the two configured strings. Channel names are fixed
        // enum tags in declaration order, independent of policy generation.
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("home.projection.v1\x00");
        for ([_][]const u8{ config.expected_origin, config.expected_rp_id }) |field| {
            var length: [8]u8 = undefined;
            std.mem.writeInt(u64, &length, field.len, .little);
            hash.update(&length);
            hash.update(field);
        }
        for (std.enums.values(Channel)) |channel| {
            if (!filter.allowsChannel(channel)) continue;
            hash.update(@tagName(channel));
            hash.update("\x00");
        }
        var fingerprint: [32]u8 = undefined;
        hash.final(&fingerprint);
        const id = try self.resolve_fn(self.ptr, fingerprint, rotate);
        return projection_prefix.* ++ std.fmt.bytesToHex(id, .lower);
    }
};

pub const VerifyRequest = struct {
    challenge: []const u8,
    challenge_id: []const u8,
    origin: []const u8,
    rp_id: []const u8,
    credential_id: []const u8,
    principal_id: []const u8,
    assertion: []const u8,
};

pub const VerificationResult = struct {
    challenge: []const u8 = "",
    origin: []const u8 = "",
    rp_id: []const u8 = "",
    credential_id: []const u8 = "",
    principal_id: []const u8 = "",
    signature_valid: bool = false,
    user_verified: bool = false,
};

pub const VerifierError = error{ Failed, Unavailable };

pub const Verifier = struct {
    ptr: ?*anyopaque = null,
    verify_fn: ?*const fn (*anyopaque, VerifyRequest) VerifierError!VerificationResult = null,

    pub fn verify(self: *const Verifier, request: VerifyRequest) VerifierError!VerificationResult {
        const verify_fn = self.verify_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return verify_fn(ptr, request);
    }
};

pub const StoredOutcome = struct {
    fingerprint: [32]u8 = @splat(0),
    status: ResultStatus = .accepted,
    reason: DenialReason = .none,
};

pub const JournalIntent = struct {
    principal_id: [16]u8,
    command_id: []const u8,
    fingerprint: [32]u8,
    target: []const u8,
};

pub const JournalError = error{ Unavailable, StorageFailed, OutOfMemory };

pub const CommandJournal = struct {
    ptr: ?*anyopaque = null,
    lookup_fn: ?*const fn (*anyopaque, principal_id: [16]u8, command_id: []const u8, out: *StoredOutcome) JournalError!bool = null,
    record_intent_fn: ?*const fn (*anyopaque, JournalIntent) JournalError!void = null,
    record_outcome_fn: ?*const fn (*anyopaque, principal_id: [16]u8, command_id: []const u8, status: ResultStatus, reason: DenialReason) JournalError!void = null,

    pub fn lookup(self: *const CommandJournal, principal_id: [16]u8, command_id: []const u8, out: *StoredOutcome) JournalError!bool {
        const lookup_fn = self.lookup_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return lookup_fn(ptr, principal_id, command_id, out);
    }

    pub fn recordIntent(self: *const CommandJournal, intent: JournalIntent) JournalError!void {
        const record_fn = self.record_intent_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return record_fn(ptr, intent);
    }

    pub fn recordOutcome(
        self: *const CommandJournal,
        principal_id: [16]u8,
        command_id: []const u8,
        status: ResultStatus,
        reason: DenialReason,
    ) JournalError!void {
        const record_fn = self.record_outcome_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return record_fn(ptr, principal_id, command_id, status, reason);
    }
};

pub const Execution = struct {
    command_id: []const u8,
    principal_id: [16]u8,
    connection_id: [16]u8,
    grant_id: [16]u8,
    target: []const u8,
    target_id: home.PublicId,
    descriptor: home.Descriptor,
    value: home.Value,
    expected_epoch: []const u8,
    expected_revision: u64,
    issued_mono_ms: u64,
    credential: [32]u8 = @splat(0),
    freshness_token_id: [16]u8 = @splat(0),
};

pub const ExecutionOutcome = struct {
    status: ResultStatus = .submitted,
    reason: DenialReason = .none,
};

pub const ExecutorError = error{ Failed, Unavailable };

pub const Executor = struct {
    ptr: ?*anyopaque = null,
    execute_fn: ?*const fn (*anyopaque, Execution) ExecutorError!ExecutionOutcome = null,
    /// Reads the authoritative in-memory outcome without executing the command again.
    outcome_fn: ?*const fn (*anyopaque, principal_id: [16]u8, command_id: []const u8) ?ResultStatus = null,

    pub fn execute(self: *const Executor, execution: Execution) ExecutorError!ExecutionOutcome {
        const execute_fn = self.execute_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return execute_fn(ptr, execution);
    }
};

pub const Stats = struct {
    frames_in: u64 = 0,
    frames_out: u64 = 0,
    malformed: u64 = 0,
    rejected_direction: u64 = 0,
    duplicates_dropped: u64 = 0,
    resyncs: u64 = 0,
    snapshots_sent: u64 = 0,
    snapshot_parts: u64 = 0,
    deltas_sent: u64 = 0,
    ring_evictions: u64 = 0,
    heartbeats_sent: u64 = 0,
    offline_transitions: u64 = 0,
    reconnect_attempts: u64 = 0,
    connections: u64 = 0,
    connection_replacements: u64 = 0,
    disconnects: u64 = 0,
    challenges_issued: u64 = 0,
    challenges_consumed: u64 = 0,
    challenges_expired: u64 = 0,
    authorizations_ok: u64 = 0,
    authorizations_denied: u64 = 0,
    grants_issued: u64 = 0,
    grants_revoked: u64 = 0,
    grants_expired: u64 = 0,
    commands_received: u64 = 0,
    commands_denied: u64 = 0,
    commands_submitted: u64 = 0,
    commands_deduplicated: u64 = 0,
    commands_conflicts: u64 = 0,
    discarded_outbox: u64 = 0,
    scope_changes: u64 = 0,
    kills: u64 = 0,
    queue_full: u64 = 0,
    journal_unavailable: u64 = 0,
    persistence_failed: u64 = 0,
    audit_records: u64 = 0,
};

pub const TickOutcome = struct {
    heartbeat_sent: bool = false,
    went_offline: bool = false,
    reconnect_due: bool = false,
    reconnect_delay_ms: u64 = 0,
};

pub const ConnectionInfo = struct {
    connection_id: [16]u8,
};

pub const ApplyResult = struct {
    visible: bool = false,
    revision: u64 = 0,
    target_revision: ?u64 = null,
};

pub const CommandHandling = struct {
    status: ResultStatus = .rejected,
    reason: DenialReason = .none,
    executed: bool = false,
    duplicate: bool = false,
};

pub const InboundResult = union(enum) {
    ignored,
    heartbeat,
    ack,
    resync,
    assertion: bool,
    command: CommandHandling,
};

pub const GrantIssue = struct {
    granted: bool = false,
    reason: DenialReason = .none,
    grant_id: [16]u8 = @splat(0),
    freshness_token: [16]u8 = @splat(0),
    wire_grant_id: [32]u8 = @splat(0),
    wire_freshness_token: [32]u8 = @splat(0),
    policy_version: u64 = 0,
    expires_utc_ms: u64 = 0,
    freshness_expires_utc_ms: u64 = 0,
};

pub const ChallengeInfo = struct {
    id: []const u8 = "",
    value: []const u8 = "",
    expires_mono_ms: u64 = 0,
};

fn hexNibble(byte: u8) ?u8 {
    if (byte >= '0' and byte <= '9') return byte - '0';
    if (byte >= 'a' and byte <= 'f') return byte - 'a' + 10;
    if (byte >= 'A' and byte <= 'F') return byte - 'A' + 10;
    return null;
}

fn decodeHex16(text: []const u8, out: *[16]u8) bool {
    if (text.len != 32) return false;
    var index: usize = 0;
    while (index < out.len) : (index += 1) {
        const high = hexNibble(text[index * 2]) orelse return false;
        const low = hexNibble(text[index * 2 + 1]) orelse return false;
        out[index] = (high << 4) | low;
    }
    return true;
}

fn encodeHex16(id: [16]u8, out: *[32]u8) []const u8 {
    const hex = std.fmt.bytesToHex(id, .lower);
    @memcpy(out, hex[0..]);
    return out;
}

fn hashBytes(domain: []const u8, text: []const u8, out: []u8) void {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(domain);
    hasher.update(&[_]u8{0});
    var len_buf: [20]u8 = undefined;
    const len_text = std.fmt.bufPrint(&len_buf, "{d}", .{text.len}) catch unreachable;
    hasher.update(len_text);
    hasher.update(&[_]u8{0});
    hasher.update(text);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    @memcpy(out[0..out.len], digest[0..out.len]);
}

pub fn remotePrincipal(principal_id: []const u8) policy.Principal {
    var id: [16]u8 = undefined;
    hashBytes("home.remote-principal.v1", principal_id, &id);
    return .{ .id = id, .kind = .remote };
}

pub fn remoteCredential(credential_id: []const u8) [32]u8 {
    var credential: [32]u8 = undefined;
    hashBytes("home.remote-credential.v1", credential_id, &credential);
    return credential;
}

fn dupeString(allocator: std.mem.Allocator, text: []const u8) BoardError![]u8 {
    return allocator.dupe(u8, text) catch return error.OutOfMemory;
}

fn dupeValue(allocator: std.mem.Allocator, value: home.Value) BoardError!home.Value {
    return switch (value) {
        .symbol => |symbol| .{ .symbol = try dupeString(allocator, symbol) },
        else => value,
    };
}

fn dupeArea(allocator: std.mem.Allocator, area: Area) BoardError!Area {
    const id = try dupeString(allocator, area.id);
    errdefer allocator.free(id);
    const name = try dupeString(allocator, area.name);
    errdefer allocator.free(name);
    return .{
        .id = id,
        .name = name,
        .parent_id = if (area.parent_id) |parent| try dupeString(allocator, parent) else null,
    };
}

fn dupeDevice(allocator: std.mem.Allocator, device: Device) BoardError!Device {
    const id = try dupeString(allocator, device.id);
    errdefer allocator.free(id);
    const instance_id = try dupeString(allocator, device.instance_id);
    errdefer allocator.free(instance_id);
    const name = try dupeString(allocator, device.name);
    errdefer allocator.free(name);
    return .{
        .id = id,
        .instance_id = instance_id,
        .name = name,
        .area_id = if (device.area_id) |area| try dupeString(allocator, area) else null,
        .available = device.available,
    };
}

fn dupeDescriptor(allocator: std.mem.Allocator, descriptor: Descriptor) BoardError!Descriptor {
    var owned = descriptor;
    owned.target = try dupeString(allocator, descriptor.target);
    errdefer allocator.free(owned.target);
    owned.device_id = try dupeString(allocator, descriptor.device_id);
    errdefer allocator.free(owned.device_id);
    owned.unit = try dupeString(allocator, descriptor.unit);
    errdefer allocator.free(owned.unit);
    if (descriptor.enum_values) |values| {
        const list = try allocator.alloc([]const u8, values.len);
        errdefer allocator.free(list);
        var copied: usize = 0;
        errdefer for (list[0..copied]) |item| allocator.free(item);
        for (values) |value| {
            list[copied] = try dupeString(allocator, value);
            copied += 1;
        }
        owned.enum_values = list;
    }
    return owned;
}

fn dupeObservation(allocator: std.mem.Allocator, observation: Observation) BoardError!Observation {
    var owned = observation;
    owned.target = try dupeString(allocator, observation.target);
    errdefer allocator.free(owned.target);
    owned.device_id = try dupeString(allocator, observation.device_id);
    errdefer allocator.free(owned.device_id);
    owned.value = try dupeValue(allocator, observation.value);
    errdefer if (owned.value == .symbol) allocator.free(owned.value.symbol);
    if (observation.desired) |desired| owned.desired = try dupeValue(allocator, desired);
    errdefer if (owned.desired) |desired| {
        if (desired == .symbol) allocator.free(desired.symbol);
    };
    if (observation.pending_command_id) |pending| owned.pending_command_id = try dupeString(allocator, pending);
    return owned;
}

fn freeArea(allocator: std.mem.Allocator, area: Area) void {
    allocator.free(area.id);
    allocator.free(area.name);
    if (area.parent_id) |parent| allocator.free(parent);
}

fn freeDevice(allocator: std.mem.Allocator, device: Device) void {
    allocator.free(device.id);
    allocator.free(device.instance_id);
    allocator.free(device.name);
    if (device.area_id) |area| allocator.free(area);
}

fn freeDescriptor(allocator: std.mem.Allocator, descriptor: Descriptor) void {
    allocator.free(descriptor.target);
    allocator.free(descriptor.device_id);
    allocator.free(descriptor.unit);
    if (descriptor.enum_values) |values| {
        for (values) |value| allocator.free(value);
        allocator.free(values);
    }
}

fn dupeHomeDescriptor(allocator: std.mem.Allocator, descriptor: home.Descriptor) BoardError!home.Descriptor {
    var owned = descriptor;
    if (descriptor.enum_symbols.len != 0) {
        const list = try allocator.alloc([]const u8, descriptor.enum_symbols.len);
        for (descriptor.enum_symbols, 0..) |symbol, index| list[index] = try dupeString(allocator, symbol);
        owned.enum_symbols = list;
    }
    return owned;
}

fn freeHomeDescriptor(allocator: std.mem.Allocator, descriptor: home.Descriptor) void {
    for (descriptor.enum_symbols) |symbol| allocator.free(symbol);
    if (descriptor.enum_symbols.len != 0) allocator.free(descriptor.enum_symbols);
}

fn freeObservation(allocator: std.mem.Allocator, observation: Observation) void {
    allocator.free(observation.target);
    allocator.free(observation.device_id);
    switch (observation.value) {
        .symbol => |symbol| allocator.free(symbol),
        else => {},
    }
    if (observation.desired) |desired| switch (desired) {
        .symbol => |symbol| allocator.free(symbol),
        else => {},
    };
    if (observation.pending_command_id) |pending| allocator.free(pending);
}

/// Own only projection inputs, including currently disabled channels. Raw
/// records and extra device fields (notably credentials) are never retained.
const OwnedRawSnapshot = struct {
    areas: std.ArrayListUnmanaged(Area) = .empty,
    devices: std.ArrayListUnmanaged(RawDevice) = .empty,
    descriptors: std.ArrayListUnmanaged(RawDescriptor) = .empty,
    observations: std.ArrayListUnmanaged(RawObservation) = .empty,

    fn init(allocator: std.mem.Allocator, raw: RawSnapshot) BoardError!OwnedRawSnapshot {
        var owned: OwnedRawSnapshot = .{};
        errdefer owned.deinit(allocator);
        try owned.areas.ensureTotalCapacity(allocator, raw.areas.len);
        try owned.devices.ensureTotalCapacity(allocator, raw.devices.len);
        try owned.descriptors.ensureTotalCapacity(allocator, raw.descriptors.len);
        try owned.observations.ensureTotalCapacity(allocator, raw.observations.len);
        for (raw.areas) |area| owned.areas.appendAssumeCapacity(try dupeArea(allocator, area));
        for (raw.devices) |item| owned.devices.appendAssumeCapacity(.{
            .device = try dupeDevice(allocator, item.device),
            .channel = item.channel,
        });
        for (raw.descriptors) |item| owned.descriptors.appendAssumeCapacity(.{
            .descriptor = try dupeDescriptor(allocator, item.descriptor),
            .channel = item.channel,
        });
        for (raw.observations) |item| owned.observations.appendAssumeCapacity(.{
            .observation = try dupeObservation(allocator, item.observation),
            .channel = raw.observationChannel(item),
        });
        return owned;
    }

    fn view(self: *const OwnedRawSnapshot) RawSnapshot {
        return .{
            .areas = self.areas.items,
            .devices = self.devices.items,
            .descriptors = self.descriptors.items,
            .observations = self.observations.items,
        };
    }

    fn deinit(self: *OwnedRawSnapshot, allocator: std.mem.Allocator) void {
        for (self.areas.items) |area| freeArea(allocator, area);
        for (self.devices.items) |item| freeDevice(allocator, item.device);
        for (self.descriptors.items) |item| freeDescriptor(allocator, item.descriptor);
        for (self.observations.items) |item| freeObservation(allocator, item.observation);
        self.areas.deinit(allocator);
        self.devices.deinit(allocator);
        self.descriptors.deinit(allocator);
        self.observations.deinit(allocator);
    }
};

/// The arrays own their storage but borrow all text from the raw snapshot.
const ProjectedState = struct {
    areas: std.ArrayListUnmanaged(Area) = .empty,
    devices: std.ArrayListUnmanaged(Device) = .empty,
    descriptors: std.ArrayListUnmanaged(Descriptor) = .empty,
    observations: std.ArrayListUnmanaged(Observation) = .empty,

    fn deinit(self: *ProjectedState, allocator: std.mem.Allocator) void {
        self.areas.deinit(allocator);
        self.devices.deinit(allocator);
        self.descriptors.deinit(allocator);
        self.observations.deinit(allocator);
    }
};

const TargetEntry = struct {
    name: []u8,
    id: home.PublicId,
    descriptor: home.Descriptor,
};

const RingDelta = struct {
    revision: u64,
    body: []u8,
};

const PendingCommand = struct {
    command_id: []u8,
    principal_id: [16]u8,
    connection_id: [16]u8,
    target_id: ?home.PublicId,
    status: ResultStatus,
    reason: DenialReason,
    needs_commit: bool = true,
    needs_result: bool,
};

const OutboundFrame = struct {
    bytes: []u8,
    control: bool = false,
};

const GrantEntry = struct {
    grant_id: [16]u8,
    connection_id: [16]u8,
    policy_version: u64,
    issued_mono_ms: u64,
    expires_mono_ms: u64,
    expires_utc_ms: u64,
    principal_wire_id: []u8,
    credential: [32]u8,
    scope_names: [][]const u8,
    // The policy token is bound to this credential. Only the random
    // connection-wide token goes on the wire, never the policy's internal ID.
    policy_token_id: ?[16]u8 = null,
    needs_refresh: bool = true,

    fn deinit(self: GrantEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.principal_wire_id);
        for (self.scope_names) |name| allocator.free(name);
        allocator.free(self.scope_names);
    }
};

const ChallengeEntry = struct {
    wire_id: [32]u8,
    challenge: [32]u8,
    connection_id: [16]u8,
    principal_wire_id: []u8,
    credential_wire_id: []u8,
    credential: [32]u8,
    policy_version: u64,
    scope_names: [][]const u8,
    scope_ids: []home.PublicId,
    issued_mono_ms: u64,
    expires_mono_ms: u64,
    pending_assertion: bool = false,
    used: bool = false,
};

const PendingAssertion = struct {
    wire_challenge_id: [32]u8,
    connection_id: [16]u8,
    principal_wire_id: []u8,
    credential_wire_id: []u8,
    origin: []u8,
    rp_id: []u8,
    assertion: []u8,
    received_mono_ms: u64,
};

const Connection = struct {
    id: [16]u8,
    principal: policy.Principal,
    principal_wire_id: []u8,
    current_freshness_token: ?[16]u8 = null,
    freshness_expires_mono_ms: u64 = 0,
    last_valid_frame_mono_ms: u64 = 0,
};

pub const BoardReplication = struct {
    allocator: std.mem.Allocator,
    policy: *policy.Policy,
    config: Config,
    entropy: Entropy,
    audit: AuditSink,
    projection_store: ?ProjectionStore,
    projection_id: ?ProjectionId = null,
    journal: CommandJournal,
    executor: Executor,
    clock: home.Clock = .{},
    filter: ProjectionFilter = .{},
    epoch_buf: [32]u8 = @splat(0),
    epoch_len: usize = 0,
    revision: u64 = 0,
    stream_started: bool = false,
    raw: OwnedRawSnapshot = .{},
    state: ProjectedState = .{},
    projected_generation: u32 = 0,
    replacement_pending: bool = false,
    target_revisions: std.StringHashMapUnmanaged(u64) = .empty,
    targets: std.ArrayListUnmanaged(TargetEntry) = .empty,
    ring: std.ArrayListUnmanaged(RingDelta) = .empty,
    ring_bytes: usize = 0,
    acked_revision: u64 = 0,
    writes_stopped: bool = false,
    resync_target_revision: ?u64 = null,
    snapshot_counter: u64 = 0,
    request_counter: u64 = 0,
    connected: bool = false,
    connector_stopped: bool = false,
    kill_switch_active: bool = false,
    connection: ?Connection = null,
    last_heartbeat_mono_ms: u64 = 0,
    reconnect_attempt: u32 = 0,
    next_reconnect_mono_ms: u64 = 0,
    last_reconnect_delay_ms: u64 = 0,
    grants: std.ArrayListUnmanaged(GrantEntry) = .empty,
    challenges: std.ArrayListUnmanaged(ChallengeEntry) = .empty,
    pending_assertions: std.ArrayListUnmanaged(PendingAssertion) = .empty,
    pending_commands: std.ArrayListUnmanaged(PendingCommand) = .empty,
    outbox: std.ArrayListUnmanaged(OutboundFrame) = .empty,
    outbox_bytes: usize = 0,
    last_policy_version: u64 = 1,
    stats: Stats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        policy_instance: *policy.Policy,
        config: Config,
        options: struct {
            entropy: Entropy = .{},
            audit: AuditSink = .{},
            projection_store: ?ProjectionStore = null,
            journal: CommandJournal = .{},
            executor: Executor = .{},
        },
    ) BoardReplication {
        var self = BoardReplication{
            .allocator = allocator,
            .policy = policy_instance,
            .config = config,
            .entropy = options.entropy,
            .audit = options.audit,
            .projection_store = options.projection_store,
            .journal = options.journal,
            .executor = options.executor,
            .last_policy_version = policy_instance.version,
        };
        self.rotateEpoch();
        return self;
    }

    pub fn deinit(self: *BoardReplication) void {
        self.clearOutbox(false);
        self.state.deinit(self.allocator);
        self.raw.deinit(self.allocator);
        self.target_revisions.deinit(self.allocator);
        for (self.targets.items) |target| {
            self.allocator.free(target.name);
            freeHomeDescriptor(self.allocator, target.descriptor);
        }
        self.targets.deinit(self.allocator);
        for (self.ring.items) |delta| self.allocator.free(delta.body);
        self.ring.deinit(self.allocator);
        self.clearGrantEntries();
        self.grants.deinit(self.allocator);
        self.clearChallenges();
        self.challenges.deinit(self.allocator);
        self.clearPendingAssertions();
        self.pending_assertions.deinit(self.allocator);
        for (self.pending_commands.items) |pending| self.allocator.free(pending.command_id);
        self.pending_commands.deinit(self.allocator);
        if (self.connection) |connection| self.allocator.free(connection.principal_wire_id);
        self.outbox.deinit(self.allocator);
    }

    pub fn epoch(self: *const BoardReplication) []const u8 {
        return self.epoch_buf[0..self.epoch_len];
    }

    pub fn currentRevision(self: *const BoardReplication) u64 {
        return self.revision;
    }

    pub fn isConnected(self: *const BoardReplication) bool {
        return self.connected;
    }

    pub fn writesStopped(self: *const BoardReplication) bool {
        return self.writes_stopped;
    }

    pub fn reconnectAttempts(self: *const BoardReplication) u32 {
        return self.reconnect_attempt;
    }

    pub fn grantCount(self: *const BoardReplication) usize {
        return self.grants.items.len;
    }

    pub fn challengeCount(self: *const BoardReplication) usize {
        return self.challenges.items.len;
    }

    pub fn outboxLen(self: *const BoardReplication) usize {
        return self.outbox.items.len;
    }

    pub fn statsSnapshot(self: *const BoardReplication) Stats {
        return self.stats;
    }

    pub fn projectionFilter(self: *const BoardReplication) *const ProjectionFilter {
        return &self.filter;
    }

    pub fn clockRef(self: *const BoardReplication) home.Clock {
        return self.clock;
    }

    pub fn takeOutbound(self: *BoardReplication) ?[]u8 {
        if (self.outbox.items.len == 0) return null;
        const bytes = self.outbox.orderedRemove(0).bytes;
        self.outbox_bytes -= bytes.len;
        return bytes;
    }
    const SnapshotAccumulator = struct {
        allocator: std.mem.Allocator,
        snapshot_id: []const u8,
        epoch_text: []const u8,
        revision: u64,
        base_len: usize,
        target: usize,
        areas: std.array_list.Managed(Area),
        devices: std.array_list.Managed(Device),
        descriptors: std.array_list.Managed(Descriptor),
        observations: std.array_list.Managed(Observation),
        parts: std.array_list.Managed(SnapshotPartBody),
        current_bytes: usize = 0,
        current_count: usize = 0,

        fn init(
            allocator: std.mem.Allocator,
            snapshot_id: []const u8,
            epoch_text: []const u8,
            revision: u64,
            base_len: usize,
            target: usize,
        ) SnapshotAccumulator {
            return .{
                .allocator = allocator,
                .snapshot_id = snapshot_id,
                .epoch_text = epoch_text,
                .revision = revision,
                .base_len = base_len,
                .target = target,
                .areas = std.array_list.Managed(Area).init(allocator),
                .devices = std.array_list.Managed(Device).init(allocator),
                .descriptors = std.array_list.Managed(Descriptor).init(allocator),
                .observations = std.array_list.Managed(Observation).init(allocator),
                .parts = std.array_list.Managed(SnapshotPartBody).init(allocator),
            };
        }

        fn areaLen(item: Area) FrameError!usize {
            var buffer: [1]u8 = undefined;
            var counter = std.Io.Writer.Discarding.init(&buffer);
            try writeAreaBody(&counter.writer, item);
            return counter.fullCount();
        }

        fn deviceLen(item: Device) FrameError!usize {
            var buffer: [1]u8 = undefined;
            var counter = std.Io.Writer.Discarding.init(&buffer);
            try writeDeviceBody(&counter.writer, item);
            return counter.fullCount();
        }

        fn descriptorLen(item: Descriptor) FrameError!usize {
            var buffer: [1]u8 = undefined;
            var counter = std.Io.Writer.Discarding.init(&buffer);
            try writeDescriptorBody(&counter.writer, item);
            return counter.fullCount();
        }

        fn observationLen(item: Observation) FrameError!usize {
            var buffer: [1]u8 = undefined;
            var counter = std.Io.Writer.Discarding.init(&buffer);
            try writeObservationBody(&counter.writer, item);
            return counter.fullCount();
        }

        fn flush(self: *SnapshotAccumulator) BoardError!void {
            const body = SnapshotPartBody{
                .snapshot_id = self.snapshot_id,
                .part = self.parts.items.len + 1,
                .epoch = self.epoch_text,
                .revision = self.revision,
                .areas = try self.areas.toOwnedSlice(),
                .devices = try self.devices.toOwnedSlice(),
                .descriptors = try self.descriptors.toOwnedSlice(),
                .observations = try self.observations.toOwnedSlice(),
            };
            self.parts.append(body) catch return error.OutOfMemory;
            self.current_bytes = 0;
            self.current_count = 0;
        }

        fn ensure(self: *SnapshotAccumulator, item_len: usize) BoardError!void {
            const comma: usize = if (self.current_count > 0) 1 else 0;
            const total = self.base_len + self.current_bytes + comma + item_len;
            if (total > max_frame_bytes) {
                if (self.current_count > 0) try self.flush();
                if (self.base_len + item_len > max_frame_bytes) return error.SnapshotTooLarge;
                return;
            }
            if (self.current_count > 0 and total > self.target) try self.flush();
        }

        fn addArea(self: *SnapshotAccumulator, item: Area) BoardError!void {
            const len = areaLen(item) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
            try self.ensure(len);
            try self.areas.append(item);
            const comma: usize = if (self.current_count > 0) 1 else 0;
            self.current_bytes += comma + len;
            self.current_count += 1;
        }

        fn addDevice(self: *SnapshotAccumulator, item: Device) BoardError!void {
            const len = deviceLen(item) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
            try self.ensure(len);
            try self.devices.append(item);
            const comma: usize = if (self.current_count > 0) 1 else 0;
            self.current_bytes += comma + len;
            self.current_count += 1;
        }

        fn addDescriptor(self: *SnapshotAccumulator, item: Descriptor) BoardError!void {
            const len = descriptorLen(item) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
            try self.ensure(len);
            try self.descriptors.append(item);
            const comma: usize = if (self.current_count > 0) 1 else 0;
            self.current_bytes += comma + len;
            self.current_count += 1;
        }

        fn addObservation(self: *SnapshotAccumulator, item: Observation) BoardError!void {
            const len = observationLen(item) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
            try self.ensure(len);
            try self.observations.append(item);
            const comma: usize = if (self.current_count > 0) 1 else 0;
            self.current_bytes += comma + len;
            self.current_count += 1;
        }

        fn finish(self: *SnapshotAccumulator) BoardError!void {
            if (self.current_count > 0) try self.flush();
            if (self.parts.items.len == 0) try self.flush();
        }

        fn deinit(self: *SnapshotAccumulator) void {
            for (self.parts.items) |part| {
                if (part.areas.len != 0) self.allocator.free(part.areas);
                if (part.devices.len != 0) self.allocator.free(part.devices);
                if (part.descriptors.len != 0) self.allocator.free(part.descriptors);
                if (part.observations.len != 0) self.allocator.free(part.observations);
            }
            self.areas.deinit();
            self.devices.deinit();
            self.descriptors.deinit();
            self.observations.deinit();
            self.parts.deinit();
        }
    };

    fn rotateEpoch(self: *BoardReplication) void {
        var random: [8]u8 = undefined;
        self.entropy.fill(&random);
        @memcpy(self.epoch_buf[0..5], "boot-");
        const hex = std.fmt.bytesToHex(random, .lower);
        @memcpy(self.epoch_buf[5..21], hex[0..16]);
        self.epoch_len = 21;
    }

    fn nextRequestId(self: *BoardReplication, buf: *[25]u8) []const u8 {
        self.request_counter += 1;
        return std.fmt.bufPrint(buf, "repl-{d:0>20}", .{self.request_counter}) catch unreachable;
    }

    fn appendOutbox(self: *BoardReplication, kind: FrameKind, bytes: []u8) BoardError!void {
        if (self.outbox.items.len >= self.config.max_outbox_frames or
            self.outbox_bytes + bytes.len > self.config.max_outbox_bytes)
        {
            self.allocator.free(bytes);
            self.stats.queue_full += 1;
            return error.QueueFull;
        }
        self.outbox.append(self.allocator, .{ .bytes = bytes, .control = kind == .authorize or kind == .result }) catch {
            self.allocator.free(bytes);
            return error.OutOfMemory;
        };
        self.outbox_bytes += bytes.len;
        self.stats.frames_out += 1;
    }

    fn clearOutbox(self: *BoardReplication, preserve_control: bool) void {
        var retained: usize = 0;
        for (self.outbox.items) |item| {
            if (preserve_control and item.control) {
                self.outbox.items[retained] = item;
                retained += 1;
                continue;
            }
            self.outbox_bytes -= item.bytes.len;
            self.allocator.free(item.bytes);
        }
        self.stats.discarded_outbox += self.outbox.items.len - retained;
        self.outbox.items.len = retained;
    }

    fn encodeBodyJson(self: *BoardReplication, body: Body) BoardError![]u8 {
        var out = std.Io.Writer.Allocating.init(self.allocator);
        errdefer out.deinit();
        writeEnvelopeBody(&out.writer, body) catch return error.OutOfMemory;
        return out.toOwnedSlice() catch return error.OutOfMemory;
    }

    fn queueFrame(self: *BoardReplication, frame: Frame) BoardError!void {
        if (!self.connected or self.connector_stopped) return;
        var owned_frame = frame;
        var id_buf: [25]u8 = undefined;
        if (frame.request_id.len == 0) owned_frame.request_id = self.nextRequestId(&id_buf);
        const bytes = encodeFrame(self.allocator, owned_frame) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        try self.appendOutbox(frame.kind(), bytes);
    }

    fn queueBodyFrame(
        self: *BoardReplication,
        kind: FrameKind,
        request_id: []const u8,
        body_json: []const u8,
    ) BoardError!void {
        if (!self.connected or self.connector_stopped) return;
        var id_buf: [25]u8 = undefined;
        const effective_request_id = if (request_id.len == 0) self.nextRequestId(&id_buf) else request_id;
        var out = std.Io.Writer.Allocating.init(self.allocator);
        errdefer out.deinit();
        out.writer.print("{{\"v\":{d},\"kind\":\"{s}\",\"request_id\":", .{ protocol_version, @tagName(kind) }) catch return error.OutOfMemory;
        writeJsonString(&out.writer, effective_request_id) catch return error.OutOfMemory;
        out.writer.writeAll(",\"body\":") catch return error.OutOfMemory;
        out.writer.writeAll(body_json) catch return error.OutOfMemory;
        out.writer.writeByte('}') catch return error.OutOfMemory;
        const bytes = out.toOwnedSlice() catch return error.OutOfMemory;
        if (bytes.len > max_frame_bytes) {
            self.allocator.free(bytes);
            self.stats.queue_full += 1;
            return error.QueueFull;
        }
        if (kind == .command and bytes.len > max_command_frame_bytes) {
            self.allocator.free(bytes);
            self.stats.queue_full += 1;
            return error.QueueFull;
        }
        try self.appendOutbox(kind, bytes);
    }

    fn projectionInstance(self: *BoardReplication) BoardError![]const u8 {
        const store = self.projection_store orelse return self.config.instance_id;
        if (self.projection_id == null) {
            // A failed emergency rotation must succeed before a restart can
            // advertise this scope, even when its filter stayed unchanged.
            self.projection_id = try store.resolve(&self.config, &self.filter, self.kill_switch_active);
        }
        return &self.projection_id.?;
    }

    fn queueHello(self: *BoardReplication) BoardError!void {
        try self.queueFrame(.{
            .request_id = "",
            .body = .{ .hello = .{
                .instance_id = try self.projectionInstance(),
                .epoch = self.epoch(),
                .revision = self.revision,
            } },
        });
    }

    fn queueHeartbeat(self: *BoardReplication) BoardError!void {
        try self.queueFrame(.{
            .request_id = "",
            .body = .{ .heartbeat = .{
                .sent_utc_ms = self.clock.utc_ms,
                .epoch = self.epoch(),
                .revision = self.revision,
            } },
        });
        self.stats.heartbeats_sent += 1;
    }

    fn queueResult(self: *BoardReplication, command_id: []const u8, status: ResultStatus) BoardError!void {
        try self.queueFrame(.{
            .request_id = "",
            .body = .{ .result = .{ .command_id = command_id, .status = status } },
        });
    }

    fn queueRevoked(self: *BoardReplication, grant_wire_id: []const u8, reason: RevokeReason) BoardError!void {
        try self.queueFrame(.{
            .request_id = "",
            .body = .{ .authorize = .{ .revoked = .{
                .grant_id = grant_wire_id,
                .reason = reason,
            } } },
        });
    }

    fn queueGrant(self: *BoardReplication, grant: *const GrantEntry) BoardError!void {
        const connection = &self.connection.?;
        var version_buf: [20]u8 = undefined;
        const version = std.fmt.bufPrint(&version_buf, "{d}", .{grant.policy_version}) catch unreachable;
        const wire_id = std.fmt.bytesToHex(grant.grant_id, .lower);
        const token = std.fmt.bytesToHex(connection.current_freshness_token.?, .lower);
        try self.queueFrame(.{
            .request_id = "",
            .body = .{ .authorize = .{ .grant = .{
                .grant_id = &wire_id,
                .principal_id = grant.principal_wire_id,
                .policy_version = version,
                .scope = grant.scope_names,
                .expires_utc_ms = grant.expires_utc_ms,
                .freshness_token = &token,
                .freshness_expires_utc_ms = self.utcForMono(connection.freshness_expires_mono_ms),
            } } },
        });
    }

    fn issuePolicyToken(self: *BoardReplication, credential: [32]u8) BoardError![16]u8 {
        const connection = &self.connection.?;
        const token = self.policy.issueFreshnessToken(
            self.clock,
            connection.id,
            connection.principal,
            credential,
            connection.freshness_expires_mono_ms - self.clock.mono_ms,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        return token.id;
    }

    fn refreshFreshness(self: *BoardReplication) BoardError!void {
        const connection = &self.connection.?;
        const ttl = policy.max_freshness_token_ttl_ms;
        // Renew halfway through the lifetime, independently of heartbeats.
        // A newly authorized grant joins the current generation.
        if (connection.current_freshness_token == null or
            self.clock.mono_ms >= connection.freshness_expires_mono_ms - ttl / 2)
        {
            const expires = std.math.add(u64, self.clock.mono_ms, ttl) catch return error.InvalidConfig;
            var token: [16]u8 = undefined;
            self.entropy.fill(&token);
            connection.current_freshness_token = token;
            connection.freshness_expires_mono_ms = expires;
            for (self.grants.items) |*grant| {
                grant.policy_token_id = null;
                grant.needs_refresh = true;
            }
        }
        var can_publish = true;
        for (self.grants.items) |*grant| {
            if (!grant.needs_refresh) continue;
            if (grant.policy_token_id == null) grant.policy_token_id = try self.issuePolicyToken(grant.credential);
            if (!can_publish) continue;
            self.queueGrant(grant) catch |err| switch (err) {
                // Let the runtime drain the outbox, then resume on the next tick.
                error.QueueFull => {
                    can_publish = false;
                    continue;
                },
                else => return err,
            };
            grant.needs_refresh = false;
        }
    }

    fn snapshotPartLen(self: *BoardReplication, request_id: []const u8, body: SnapshotPartBody) FrameError!usize {
        _ = self;
        var buffer: [1]u8 = undefined;
        var counter = std.Io.Writer.Discarding.init(&buffer);
        counter.writer.print("{{\"v\":{d},\"kind\":\"snapshot_part\",\"request_id\":", .{protocol_version}) catch return error.OutOfMemory;
        try writeJsonString(&counter.writer, request_id);
        counter.writer.writeAll(",\"body\":") catch return error.OutOfMemory;
        try writeSnapshotPartBody(&counter.writer, body);
        counter.writer.writeByte('}') catch return error.OutOfMemory;
        return counter.fullCount();
    }

    fn queueSnapshot(self: *BoardReplication) BoardError!void {
        if (!self.connected or self.connector_stopped or !self.stream_started) return;
        try self.ensureProjection();
        self.snapshot_counter += 1;
        const snapshot_id = std.fmt.allocPrint(self.allocator, "snap-{d}", .{self.snapshot_counter}) catch return error.OutOfMemory;
        defer self.allocator.free(snapshot_id);

        var id_buf: [25]u8 = undefined;
        const sample_id = self.nextRequestId(&id_buf);
        const empty_body = SnapshotPartBody{
            .snapshot_id = snapshot_id,
            .part = 1,
            .epoch = self.epoch(),
            .revision = self.revision,
        };
        const base_len = self.snapshotPartLen(sample_id, empty_body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        const target = @min(self.config.snapshot_part_target_bytes, max_frame_bytes);
        var accumulator = SnapshotAccumulator.init(
            self.allocator,
            snapshot_id,
            self.epoch(),
            self.revision,
            base_len,
            target,
        );
        defer accumulator.deinit();
        for (self.state.areas.items) |area| try accumulator.addArea(area);
        for (self.state.devices.items) |device| try accumulator.addDevice(device);
        for (self.state.descriptors.items) |descriptor| try accumulator.addDescriptor(descriptor);
        for (self.state.observations.items) |observation| try accumulator.addObservation(observation);
        try accumulator.finish();

        var pending = std.array_list.Managed([]u8).init(self.allocator);
        errdefer {
            for (pending.items) |bytes| self.allocator.free(bytes);
            pending.deinit();
        }
        try pending.ensureTotalCapacity(accumulator.parts.items.len + 1);
        for (accumulator.parts.items) |part| {
            const request_id = self.nextRequestId(&id_buf);
            const bytes = encodeFrame(self.allocator, .{ .request_id = request_id, .body = .{ .snapshot_part = part } }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
            pending.appendAssumeCapacity(bytes);
        }
        const end_request_id = self.nextRequestId(&id_buf);
        const end_bytes = encodeFrame(self.allocator, .{
            .request_id = end_request_id,
            .body = .{ .snapshot_end = .{
                .snapshot_id = snapshot_id,
                .epoch = self.epoch(),
                .revision = self.revision,
                .parts = accumulator.parts.items.len,
            } },
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        pending.appendAssumeCapacity(end_bytes);

        var pending_bytes: usize = 0;
        for (pending.items) |bytes| pending_bytes += bytes.len;
        const remaining_frames = self.config.max_outbox_frames - self.outbox.items.len;
        const remaining_bytes = self.config.max_outbox_bytes - self.outbox_bytes;
        if (pending.items.len > remaining_frames or pending_bytes > remaining_bytes) {
            self.stats.queue_full += 1;
            return error.QueueFull;
        }
        try self.outbox.ensureUnusedCapacity(self.allocator, pending.items.len);
        for (pending.items) |bytes| {
            self.outbox.appendAssumeCapacity(.{ .bytes = bytes });
            self.outbox_bytes += bytes.len;
            self.stats.frames_out += 1;
        }
        pending.deinit();
        self.stats.snapshots_sent += 1;
        self.stats.snapshot_parts += accumulator.parts.items.len;
    }

    fn queueStreamGreeting(self: *BoardReplication) BoardError!void {
        if (!self.connected or self.connector_stopped) return;
        try self.queueHello();
        try self.queueSnapshot();
    }

    fn queueReplacement(self: *BoardReplication) BoardError!void {
        self.queueStreamGreeting() catch |err| {
            // Never strand a lone hello or a partial replacement ahead of
            // subsequent deltas. Retry after the control frames drain.
            self.clearOutbox(true);
            self.replacement_pending = true;
            self.writes_stopped = true;
            self.resync_target_revision = null;
            return err;
        };
        self.replacement_pending = false;
    }

    fn beginFullResync(self: *BoardReplication) BoardError!void {
        self.writes_stopped = true;
        self.resync_target_revision = self.revision;
        self.clearOutbox(true);
        try self.queueReplacement();
    }

    fn clearRing(self: *BoardReplication) void {
        for (self.ring.items) |delta| self.allocator.free(delta.body);
        self.ring.clearRetainingCapacity();
        self.ring_bytes = 0;
    }

    fn appendRingDelta(self: *BoardReplication, revision: u64, body_json: []const u8) BoardError!void {
        const body = try dupeString(self.allocator, body_json);
        self.ring.append(self.allocator, .{ .revision = revision, .body = body }) catch {
            self.allocator.free(body);
            return error.OutOfMemory;
        };
        self.ring_bytes += body.len;
        while (self.ring.items.len > self.config.replay_ring_entries or self.ring_bytes > self.config.replay_ring_bytes) {
            const oldest = self.ring.orderedRemove(0);
            self.ring_bytes -= oldest.body.len;
            self.allocator.free(oldest.body);
            self.stats.ring_evictions += 1;
        }
    }

    fn queueDeltaBody(self: *BoardReplication, revision: u64, body_json: []const u8) BoardError!void {
        _ = revision;
        if (!self.connected or self.connector_stopped or self.replacement_pending) return;
        try self.queueBodyFrame(.delta, "", body_json);
        self.stats.deltas_sent += 1;
    }

    fn reproject(self: *BoardReplication, raw: RawSnapshot) BoardError!void {
        try self.target_revisions.ensureTotalCapacity(self.allocator, @intCast(raw.observations.len));
        try self.filter.projectInto(self.allocator, raw, &self.state);
        self.target_revisions.clearRetainingCapacity();
        for (self.state.observations.items) |observation| {
            self.target_revisions.putAssumeCapacity(observation.target, observation.revision);
        }
        self.projected_generation = self.filter.policy.generation;
    }

    fn ensureProjection(self: *BoardReplication) BoardError!void {
        if (self.projected_generation == self.filter.policy.generation) return;
        try self.reproject(self.raw.view());
        self.clearRing();
    }

    fn installSnapshot(self: *BoardReplication, raw: RawSnapshot) BoardError!void {
        var next = try OwnedRawSnapshot.init(self.allocator, raw);
        errdefer next.deinit(self.allocator);
        try self.reproject(next.view());
        self.raw.deinit(self.allocator);
        self.raw = next;
    }

    fn targetRevision(self: *BoardReplication, target: []const u8) u64 {
        return self.target_revisions.get(target) orelse 0;
    }

    fn findObservation(self: *BoardReplication, target: []const u8) ?usize {
        for (self.state.observations.items, 0..) |observation, index| {
            if (std.mem.eql(u8, observation.target, target)) return index;
        }
        return null;
    }

    fn findDevice(self: *BoardReplication, device_id: []const u8) ?usize {
        for (self.state.devices.items, 0..) |device, index| {
            if (std.mem.eql(u8, device.id, device_id)) return index;
        }
        return null;
    }

    pub fn startStream(self: *BoardReplication, raw: RawSnapshot) BoardError!void {
        if (self.stream_started) return error.StreamAlreadyStarted;
        _ = try self.projectionInstance();
        try self.installSnapshot(raw);
        self.revision = 0;
        self.stream_started = true;
        try self.queueSnapshot();
    }

    /// Inventory changes cannot be represented by observation deltas. Install
    /// a complete owned baseline and cut replay at its new stream revision.
    pub fn replaceProjectedState(self: *BoardReplication, raw: RawSnapshot) BoardError!void {
        if (!self.stream_started) return self.startStream(raw);
        if (self.revision == std.math.maxInt(i64)) return error.RevisionOverflow;
        try self.installSnapshot(raw);
        try self.publishReplacement();
    }

    fn publishReplacement(self: *BoardReplication) BoardError!void {
        self.revision += 1;
        self.clearRing();
        if (self.connected) try self.beginFullResync();
    }

    fn resetStreamEpoch(self: *BoardReplication) void {
        self.rotateEpoch();
        self.revision = 0;
        self.acked_revision = 0;
        self.writes_stopped = false;
        self.resync_target_revision = null;
        self.clearRing();
        self.replacement_pending = false;
        self.clearOutbox(false);
    }

    pub fn setChannel(self: *BoardReplication, channel: Channel, enabled: bool) BoardError!void {
        var next = self.filter;
        try next.setChannel(channel, enabled);
        if (next.policy.generation == self.filter.policy.generation) return;

        // Commit the new scope before it can affect a snapshot or delta.
        // This must happen even if no connector sees the intermediate policy.
        if (self.projection_store) |store| {
            self.projection_id = try store.resolve(&self.config, &next, true);
        }
        self.filter = next;
        self.invalidateAllAuthority(.policy_changed);
        self.resetStreamEpoch();
        self.stats.scope_changes += 1;
        if (self.connected) {
            try self.queueReplacement();
        } else {
            try self.ensureProjection();
        }
        self.recordAudit(.{
            .kind = .scope_changed,
            .reason = .policy_changed,
            .action = "replication_scope",
            .outcome = "rotated",
            .mono_ms = self.clock.mono_ms,
            .utc_ms = self.clock.utc_ms,
        });
    }

    fn updateObservation(self: *BoardReplication, observation: Observation, channel: Channel) BoardError!?struct {
        observation: Observation,
        added_device: bool,
    } {
        const raw_index: ?usize = for (self.raw.observations.items, 0..) |item, index| {
            if (std.mem.eql(u8, item.observation.target, observation.target)) break index;
        } else null;
        const known_channel = if (raw_index) |index|
            self.raw.observations.items[index].channel
        else
            self.raw.view().descriptorChannel(observation.target);
        // A delta cannot relabel a hidden capability into an allowed channel.
        if (known_channel != null and known_channel.? != channel) return null;
        const visible = self.filter.allowsChannel(channel);
        if (!visible and known_channel == null) return null;
        if (observation.device_id.len == 0) return error.InvalidConfig;
        if (visible and self.revision == std.math.maxInt(i64)) return error.RevisionOverflow;

        var next = observation;
        if (next.revision == 0) {
            const current = if (raw_index) |index| self.raw.observations.items[index].observation.revision else 0;
            if (current >= std.math.maxInt(i64)) return error.RevisionOverflow;
            next.revision = current + 1;
        }
        if (raw_index == null) try self.raw.observations.ensureUnusedCapacity(self.allocator, 1);
        const owned = try dupeObservation(self.allocator, next);
        errdefer freeObservation(self.allocator, owned);
        var added_device = false;
        if (visible) {
            const projected_index = self.findObservation(owned.target);
            if (projected_index == null) try self.state.observations.ensureUnusedCapacity(self.allocator, 1);
            const entry = try self.target_revisions.getOrPut(self.allocator, owned.target);
            // Keys borrow the current raw observation, including on replacement.
            entry.key_ptr.* = owned.target;
            entry.value_ptr.* = owned.revision;
            if (projected_index) |index| {
                self.state.observations.items[index] = owned;
            } else {
                self.state.observations.appendAssumeCapacity(owned);
                // The first allowed report can expose a previously hidden
                // parent even when its sensor has no descriptor yet.
                if (self.findDevice(owned.device_id) == null) {
                    for (self.raw.devices.items) |parent| {
                        if (isHardDeniedChannel(parent.channel) or !std.mem.eql(u8, parent.device.id, owned.device_id)) continue;
                        // projectInto reserved room for all raw devices.
                        self.state.devices.appendAssumeCapacity(parent.device);
                        added_device = true;
                        break;
                    }
                }
            }
        }
        const item = RawObservation{ .observation = owned, .channel = channel };
        if (raw_index) |index| {
            freeObservation(self.allocator, self.raw.observations.items[index].observation);
            self.raw.observations.items[index] = item;
        } else {
            self.raw.observations.appendAssumeCapacity(item);
        }
        return if (visible) .{ .observation = owned, .added_device = added_device } else null;
    }

    pub fn applyStateChange(self: *BoardReplication, change: DeltaChange, channel: Channel) BoardError!ApplyResult {
        const hidden = ApplyResult{ .revision = self.revision };
        if (!self.stream_started or isHardDeniedChannel(channel)) return hidden;
        try self.ensureProjection();
        var projected = change;
        var target_revision: ?u64 = null;
        switch (change) {
            .observation => |observation| {
                const update = try self.updateObservation(observation, channel) orelse return hidden;
                projected = .{ .observation = update.observation };
                target_revision = update.observation.revision;
                if (update.added_device) {
                    try self.publishReplacement();
                    return .{ .visible = true, .revision = self.revision, .target_revision = target_revision };
                }
            },
            .availability => |availability| {
                // Device visibility is a union of its channels, not necessarily
                // the one the producer selected for this availability event.
                const projected_index = self.findDevice(availability.device_id);
                if (projected_index != null and self.revision == std.math.maxInt(i64)) return error.RevisionOverflow;
                for (self.raw.devices.items) |*item| {
                    if (std.mem.eql(u8, item.device.id, availability.device_id)) {
                        item.device.available = availability.available;
                        break;
                    }
                }
                const index = projected_index orelse return hidden;
                self.state.devices.items[index].available = availability.available;
            },
        }
        self.revision += 1;

        const body_json = try self.encodeBodyJson(.{ .delta = .{
            .epoch = self.epoch(),
            .revision = self.revision,
            .changes = &.{projected},
        } });
        defer self.allocator.free(body_json);
        try self.appendRingDelta(self.revision, body_json);
        try self.queueDeltaBody(self.revision, body_json);
        return .{ .visible = true, .revision = self.revision, .target_revision = target_revision };
    }
    fn recordAudit(self: *BoardReplication, event: AuditEvent) void {
        self.stats.audit_records += 1;
        self.audit.record(event);
    }

    fn clearGrantEntries(self: *BoardReplication) void {
        for (self.grants.items) |grant| grant.deinit(self.allocator);
        self.grants.clearRetainingCapacity();
        if (self.connection) |*connection| connection.current_freshness_token = null;
    }

    fn removeGrantAt(self: *BoardReplication, index: usize) void {
        self.grants.orderedRemove(index).deinit(self.allocator);
        if (self.grants.items.len == 0) {
            if (self.connection) |*connection| connection.current_freshness_token = null;
        }
    }

    fn clearChallenges(self: *BoardReplication) void {
        while (self.challenges.items.len > 0) self.removeChallengeAt(self.challenges.items.len - 1);
    }

    fn clearPendingAssertions(self: *BoardReplication) void {
        while (self.pending_assertions.items.len > 0) {
            const pending = self.pending_assertions.orderedRemove(self.pending_assertions.items.len - 1);
            self.allocator.free(pending.principal_wire_id);
            self.allocator.free(pending.credential_wire_id);
            self.allocator.free(pending.origin);
            self.allocator.free(pending.rp_id);
            self.allocator.free(pending.assertion);
        }
    }

    fn invalidateAllAuthority(self: *BoardReplication, audit_reason: DenialReason) void {
        if (self.connected) {
            for (self.grants.items) |grant| {
                var wire: [32]u8 = undefined;
                const grant_wire = encodeHex16(grant.grant_id, &wire);
                self.queueRevoked(grant_wire, .policy_changed) catch {};
                self.stats.grants_revoked += 1;
            }
        }
        if (self.connection) |connection| self.policy.disconnect(connection.id);
        self.clearGrantEntries();
        self.clearChallenges();
        self.clearPendingAssertions();
        self.recordAudit(.{
            .kind = .grant_revoked,
            .reason = audit_reason,
            .action = "invalidate_authority",
            .outcome = "revoked",
            .mono_ms = self.clock.mono_ms,
            .utc_ms = self.clock.utc_ms,
        });
    }

    fn syncPolicyVersion(self: *BoardReplication) BoardError!void {
        if (self.policy.version == self.last_policy_version) return;
        var index: usize = 0;
        while (index < self.grants.items.len) {
            const grant = self.grants.items[index];
            if (grant.policy_version != self.policy.version) {
                if (self.connected) {
                    var wire: [32]u8 = undefined;
                    const grant_wire = encodeHex16(grant.grant_id, &wire);
                    self.queueRevoked(grant_wire, .policy_changed) catch {};
                }
                self.stats.grants_revoked += 1;
                self.removeGrantAt(index);
            } else {
                index += 1;
            }
        }
        self.clearChallenges();
        self.clearPendingAssertions();
        if (self.connection) |*connection| connection.current_freshness_token = null;
        self.last_policy_version = self.policy.version;
    }

    fn pruneGrants(self: *BoardReplication, now: home.Clock) void {
        var index: usize = 0;
        while (index < self.grants.items.len) {
            const grant = self.grants.items[index];
            if (now.mono_ms >= grant.expires_mono_ms) {
                if (self.connected) {
                    var wire: [32]u8 = undefined;
                    const grant_wire = encodeHex16(grant.grant_id, &wire);
                    self.queueRevoked(grant_wire, .expired) catch {};
                }
                self.stats.grants_expired += 1;
                self.removeGrantAt(index);
            } else {
                index += 1;
            }
        }
        _ = self.policy.pruneExpiredRemoteGrants(now);
    }

    fn pruneAuthority(self: *BoardReplication, now: home.Clock) void {
        self.pruneGrants(now);

        var challenge_index: usize = 0;
        while (challenge_index < self.challenges.items.len) {
            const challenge = self.challenges.items[challenge_index];
            if (now.mono_ms >= challenge.expires_mono_ms or challenge.used) {
                self.removeChallengeAt(challenge_index);
                self.stats.challenges_expired += 1;
            } else {
                challenge_index += 1;
            }
        }
    }

    fn removePendingForChallenge(self: *BoardReplication, wire_challenge_id: [32]u8, connection_id: [16]u8) void {
        var index: usize = 0;
        while (index < self.pending_assertions.items.len) {
            const pending = self.pending_assertions.items[index];
            if (std.mem.eql(u8, &pending.wire_challenge_id, &wire_challenge_id) and
                std.mem.eql(u8, &pending.connection_id, &connection_id))
            {
                self.allocator.free(pending.principal_wire_id);
                self.allocator.free(pending.credential_wire_id);
                self.allocator.free(pending.origin);
                self.allocator.free(pending.rp_id);
                self.allocator.free(pending.assertion);
                _ = self.pending_assertions.orderedRemove(index);
            } else {
                index += 1;
            }
        }
    }

    fn backoffDelay(self: *BoardReplication, attempt: u32) u64 {
        var random_bytes: [8]u8 = undefined;
        self.entropy.fill(&random_bytes);
        const random = std.mem.bytesToValue(u64, &random_bytes);
        const shift: u6 = @intCast(@min(attempt + 1, 6));
        const upper = @min(max_reconnect_backoff_ms, @as(u64, min_reconnect_backoff_ms) << shift);
        const span = upper - min_reconnect_backoff_ms + 1;
        return min_reconnect_backoff_ms + (random % span);
    }

    fn scheduleReconnect(self: *BoardReplication) void {
        self.reconnect_attempt = 0;
        const delay = self.backoffDelay(0);
        self.last_reconnect_delay_ms = delay;
        self.next_reconnect_mono_ms = self.clock.mono_ms +% delay;
    }

    fn utcForMono(self: *const BoardReplication, mono_ms: u64) u64 {
        if (mono_ms <= self.clock.mono_ms) return self.clock.utc_ms;
        return std.math.add(u64, self.clock.utc_ms, mono_ms - self.clock.mono_ms) catch std.math.maxInt(u64);
    }

    fn teardownConnection(self: *BoardReplication, audit_reason: ?DenialReason) void {
        if (self.connection) |*connection| {
            self.policy.disconnect(connection.id);
            self.stats.grants_revoked += self.grants.items.len;
            self.clearGrantEntries();
            self.clearChallenges();
            self.clearPendingAssertions();
            self.allocator.free(connection.principal_wire_id);
            self.connection = null;
        }
        self.connected = false;
        self.writes_stopped = false;
        self.resync_target_revision = null;
        self.replacement_pending = false;
        self.acked_revision = 0;
        self.clearOutbox(false);
        if (audit_reason) |reason| {
            self.recordAudit(.{
                .kind = .connection_lost,
                .reason = reason,
                .action = "replication_connection",
                .outcome = "closed",
                .mono_ms = self.clock.mono_ms,
                .utc_ms = self.clock.utc_ms,
            });
        }
    }

    pub fn connect(self: *BoardReplication, principal_wire_id: []const u8) BoardError!ConnectionInfo {
        if (self.connector_stopped) return error.ConnectorStopped;
        if (principal_wire_id.len == 0) return error.InvalidPrincipal;
        if (self.connected) {
            self.teardownConnection(.connection_replaced);
            self.stats.connection_replacements += 1;
        }
        var connection_id: [16]u8 = undefined;
        self.entropy.fill(&connection_id);
        const principal = remotePrincipal(principal_wire_id);
        const wire_copy = try dupeString(self.allocator, principal_wire_id);
        self.connection = .{
            .id = connection_id,
            .principal = principal,
            .principal_wire_id = wire_copy,
            .last_valid_frame_mono_ms = self.clock.mono_ms,
        };
        self.connected = true;
        self.last_heartbeat_mono_ms = self.clock.mono_ms;
        self.reconnect_attempt = 0;
        self.next_reconnect_mono_ms = self.clock.mono_ms;
        self.stats.connections += 1;

        if (self.stream_started) {
            self.queueStreamGreeting() catch |err| {
                self.teardownConnection(.offline);
                return err;
            };
        } else {
            self.queueHello() catch |err| {
                self.teardownConnection(.offline);
                return err;
            };
        }
        return .{ .connection_id = connection_id };
    }

    pub fn disconnect(self: *BoardReplication) BoardError!void {
        if (!self.connected) return;
        self.teardownConnection(.offline);
        self.stats.disconnects += 1;
        self.scheduleReconnect();
    }

    pub fn tick(self: *BoardReplication, now: home.Clock) BoardError!TickOutcome {
        self.clock = now;
        var outcome = TickOutcome{};
        try self.syncPolicyVersion();
        self.pruneAuthority(now);
        try self.syncCommandResults();

        if (self.connected) {
            if (self.connection) |*connection| {
                const offline_deadline = std.math.add(
                    u64,
                    connection.last_valid_frame_mono_ms,
                    self.config.offline_timeout_ms,
                ) catch std.math.maxInt(u64);
                if (now.mono_ms >= offline_deadline) {
                    self.teardownConnection(.offline);
                    self.stats.offline_transitions += 1;
                    self.scheduleReconnect();
                    outcome.went_offline = true;
                    outcome.reconnect_delay_ms = self.last_reconnect_delay_ms;
                    return outcome;
                }
                if (self.replacement_pending) {
                    self.beginFullResync() catch |err| switch (err) {
                        error.QueueFull => return outcome,
                        else => return err,
                    };
                }
                const heartbeat_due = std.math.add(
                    u64,
                    self.last_heartbeat_mono_ms,
                    self.config.heartbeat_interval_ms,
                ) catch std.math.maxInt(u64);
                if (now.mono_ms >= heartbeat_due) {
                    self.queueHeartbeat() catch |err| switch (err) {
                        error.QueueFull => return outcome,
                        else => return err,
                    };
                    self.last_heartbeat_mono_ms = now.mono_ms;
                    outcome.heartbeat_sent = true;
                }
                if (self.grants.items.len != 0) try self.refreshFreshness();
            }
        } else if (!self.connector_stopped) {
            if (now.mono_ms >= self.next_reconnect_mono_ms) {
                self.reconnect_attempt += 1;
                const delay = self.backoffDelay(self.reconnect_attempt);
                self.last_reconnect_delay_ms = delay;
                self.next_reconnect_mono_ms = now.mono_ms +% delay;
                self.stats.reconnect_attempts += 1;
                outcome.reconnect_due = true;
                outcome.reconnect_delay_ms = delay;
            }
        }
        return outcome;
    }

    pub fn registerTarget(
        self: *BoardReplication,
        name: []const u8,
        id: home.PublicId,
        descriptor: home.Descriptor,
    ) BoardError!void {
        for (self.targets.items) |*target| {
            if (!std.mem.eql(u8, target.name, name)) continue;
            freeHomeDescriptor(self.allocator, target.descriptor);
            target.descriptor = try dupeHomeDescriptor(self.allocator, descriptor);
            target.id = id;
            return;
        }
        if (self.targets.items.len >= self.config.max_targets) return error.TooManyTargets;
        const owned_name = try dupeString(self.allocator, name);
        errdefer self.allocator.free(owned_name);
        const owned_descriptor = try dupeHomeDescriptor(self.allocator, descriptor);
        errdefer freeHomeDescriptor(self.allocator, owned_descriptor);
        try self.targets.append(self.allocator, .{ .name = owned_name, .id = id, .descriptor = owned_descriptor });
    }

    fn findTarget(self: *BoardReplication, name: []const u8) ?TargetEntry {
        for (self.targets.items) |target| {
            if (std.mem.eql(u8, target.name, name)) return target;
        }
        return null;
    }

    fn containsAsciiIgnoreCase(haystack: []const u8, needle: []const u8) bool {
        if (needle.len > haystack.len) return false;
        var start: usize = 0;
        while (start + needle.len <= haystack.len) : (start += 1) {
            var matched = true;
            for (needle, 0..) |needle_byte, offset| {
                const haystack_byte = haystack[start + offset];
                const normalized_haystack = std.ascii.toLower(haystack_byte);
                const normalized_needle = std.ascii.toLower(needle_byte);
                if (normalized_haystack != normalized_needle) {
                    matched = false;
                    break;
                }
            }
            if (matched) return true;
        }
        return false;
    }

    pub fn classifyRemoteOperation(target: []const u8, kind: home.Kind) ?DenialReason {
        const forbidden_tokens = [_][]const u8{
            "admin",         "safety_override", "safety-override",
            "lock",          "alarm",           "pairing",
            "shell",         "firmware",        "raw_packet",
            "raw-packet",    "raw_packets",     "raw-packets",
            "secret_export", "secret-export",   "model_install",
            "model-install", "credential",      "credentials",
        };
        for (forbidden_tokens) |token| {
            if (containsAsciiIgnoreCase(target, token)) return .forbidden_operation;
        }
        return switch (kind) {
            .power, .brightness, .color_temperature, .rgb, .climate_mode, .target_temperature => null,
            else => .forbidden_operation,
        };
    }

    pub fn enableRemoteTarget(
        self: *BoardReplication,
        name: []const u8,
        descriptor: home.Descriptor,
        constraint: policy.ValueConstraint,
    ) BoardError!void {
        const binding = self.findTarget(name) orelse return error.InvalidScope;
        if (classifyRemoteOperation(name, descriptor.kind) != null) return error.ForbiddenTarget;
        self.policy.configureTarget(binding.id, descriptor, constraint, .{ .remote = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        try self.syncPolicyVersion();
    }

    pub fn issueChallenge(
        self: *BoardReplication,
        principal_wire_id: []const u8,
        credential_wire_id: []const u8,
        scope: []const []const u8,
    ) BoardError!ChallengeInfo {
        try self.syncPolicyVersion();
        if (!self.connected or self.connector_stopped) return error.InvalidConfig;
        if (!self.policy.remote_enabled or self.policy.remote_kill_switch) return error.RemoteDisabled;
        if (principal_wire_id.len == 0 or credential_wire_id.len == 0) return error.InvalidPrincipal;
        if (scope.len == 0) return error.InvalidScope;
        self.pruneAuthority(self.clock);
        if (self.challenges.items.len >= self.config.max_challenges) return error.TooManyChallenges;

        const scope_names = try self.allocator.alloc([]const u8, scope.len);
        errdefer self.allocator.free(scope_names);
        var copied: usize = 0;
        errdefer for (scope_names[0..copied]) |name| self.allocator.free(name);
        const scope_ids = try self.allocator.alloc(home.PublicId, scope.len);
        errdefer self.allocator.free(scope_ids);
        for (scope, 0..) |name, index| {
            for (scope_names[0..index]) |previous| {
                if (std.mem.eql(u8, previous, name)) return error.InvalidScope;
            }
            const binding = self.findTarget(name) orelse return error.InvalidScope;
            const grant = self.policy.targetGrant(binding.id) orelse return error.InvalidScope;
            if (!grant.remote) return error.InvalidScope;
            if (classifyRemoteOperation(name, binding.descriptor.kind) != null) return error.ForbiddenTarget;
            scope_names[index] = try dupeString(self.allocator, name);
            copied += 1;
            scope_ids[index] = binding.id;
        }

        var challenge: [32]u8 = undefined;
        var challenge_id: [16]u8 = undefined;
        self.entropy.fill(&challenge);
        self.entropy.fill(&challenge_id);
        var wire_id: [32]u8 = undefined;
        const wire_id_slice = encodeHex16(challenge_id, &wire_id);
        const expires_mono = std.math.add(u64, self.clock.mono_ms, challenge_ttl_ms) catch return error.InvalidConfig;
        const principal_copy = try dupeString(self.allocator, principal_wire_id);
        errdefer self.allocator.free(principal_copy);
        const credential_copy = try dupeString(self.allocator, credential_wire_id);
        errdefer self.allocator.free(credential_copy);
        try self.challenges.append(self.allocator, .{
            .wire_id = wire_id_slice[0..32].*,
            .challenge = challenge,
            .connection_id = self.connection.?.id,
            .principal_wire_id = principal_copy,
            .credential_wire_id = credential_copy,
            .credential = remoteCredential(credential_wire_id),
            .policy_version = self.policy.version,
            .scope_names = scope_names,
            .scope_ids = scope_ids,
            .issued_mono_ms = self.clock.mono_ms,
            .expires_mono_ms = expires_mono,
        });
        self.stats.challenges_issued += 1;
        const entry = &self.challenges.items[self.challenges.items.len - 1];
        return .{
            .id = entry.wire_id[0..32],
            .value = entry.challenge[0..32],
            .expires_mono_ms = expires_mono,
        };
    }

    fn handleAuthorizationAssertion(self: *BoardReplication, assertion: AuthorizeAssertionBody) bool {
        self.syncPolicyVersion() catch return false;
        if (!self.connected or self.connector_stopped) return false;
        if (self.pending_assertions.items.len >= self.config.max_pending_assertions) return false;
        var challenge_index: ?usize = null;
        for (self.challenges.items, 0..) |challenge, index| {
            if (std.mem.eql(u8, &challenge.wire_id, assertion.challenge_id)) {
                challenge_index = index;
                break;
            }
        }
        const index = challenge_index orelse return false;
        const challenge = self.challenges.items[index];
        if (challenge.used or challenge.pending_assertion) return false;
        if (!std.mem.eql(u8, &challenge.connection_id, &self.connection.?.id)) return false;
        if (self.clock.mono_ms >= challenge.expires_mono_ms) return false;
        if (!std.mem.eql(u8, challenge.principal_wire_id, assertion.principal_id)) return false;
        if (!std.mem.eql(u8, challenge.credential_wire_id, assertion.credential_id)) return false;
        if (challenge.policy_version != self.policy.version) return false;

        const principal_wire_id = dupeString(self.allocator, assertion.principal_id) catch return false;
        errdefer self.allocator.free(principal_wire_id);
        const credential_wire_id = dupeString(self.allocator, assertion.credential_id) catch return false;
        errdefer self.allocator.free(credential_wire_id);
        const origin = dupeString(self.allocator, assertion.origin) catch return false;
        errdefer self.allocator.free(origin);
        const rp_id = dupeString(self.allocator, assertion.rp_id) catch return false;
        errdefer self.allocator.free(rp_id);
        const assertion_copy = dupeString(self.allocator, assertion.assertion) catch return false;
        errdefer self.allocator.free(assertion_copy);

        self.pending_assertions.append(self.allocator, .{
            .wire_challenge_id = challenge.wire_id,
            .connection_id = challenge.connection_id,
            .principal_wire_id = principal_wire_id,
            .credential_wire_id = credential_wire_id,
            .origin = origin,
            .rp_id = rp_id,
            .assertion = assertion_copy,
            .received_mono_ms = self.clock.mono_ms,
        }) catch return false;
        self.challenges.items[index].pending_assertion = true;
        return true;
    }

    fn denyAuthorization(self: *BoardReplication, reason: DenialReason, principal_wire_id: []const u8) GrantIssue {
        self.stats.authorizations_denied += 1;
        self.recordAudit(.{
            .kind = .authorization_denied,
            .reason = reason,
            .principal_id = principal_wire_id,
            .action = "authorize_assertion",
            .outcome = @tagName(reason),
            .mono_ms = self.clock.mono_ms,
            .utc_ms = self.clock.utc_ms,
        });
        return .{ .granted = false, .reason = reason };
    }

    pub fn completeAuthorization(
        self: *BoardReplication,
        connection_id: [16]u8,
        challenge_wire_id: []const u8,
        verifier: Verifier,
    ) BoardError!GrantIssue {
        try self.syncPolicyVersion();
        if (!self.connected or self.connector_stopped) return self.denyAuthorization(.not_connected, "");
        const connection = self.connection.?;
        if (!std.mem.eql(u8, &connection.id, &connection_id)) {
            return self.denyAuthorization(.connection_replaced, connection.principal_wire_id);
        }

        var pending_index: ?usize = null;
        for (self.pending_assertions.items, 0..) |pending, index| {
            if (std.mem.eql(u8, &pending.wire_challenge_id, challenge_wire_id) and
                std.mem.eql(u8, &pending.connection_id, &connection_id))
            {
                pending_index = index;
                break;
            }
        }
        const pending_idx = pending_index orelse return self.denyAuthorization(.challenge_missing, connection.principal_wire_id);
        var challenge_index: ?usize = null;
        for (self.challenges.items, 0..) |challenge, index| {
            if (std.mem.eql(u8, &challenge.wire_id, challenge_wire_id) and
                std.mem.eql(u8, &challenge.connection_id, &connection_id))
            {
                challenge_index = index;
                break;
            }
        }
        const challenge_idx = challenge_index orelse return self.denyAuthorization(.challenge_missing, connection.principal_wire_id);

        const challenge = self.challenges.items[challenge_idx];
        const pending = self.pending_assertions.items[pending_idx];
        if (challenge.used) return self.denyAuthorization(.challenge_reused, connection.principal_wire_id);
        if (self.clock.mono_ms >= challenge.expires_mono_ms) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.challenge_expired, connection.principal_wire_id);
        }
        if (challenge.policy_version != self.policy.version) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.policy_changed, connection.principal_wire_id);
        }
        if (!std.mem.eql(u8, challenge.principal_wire_id, pending.principal_wire_id) or
            !std.mem.eql(u8, challenge.credential_wire_id, pending.credential_wire_id))
        {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.challenge_mismatch, connection.principal_wire_id);
        }
        if (self.config.expected_origin.len == 0 or self.config.expected_rp_id.len == 0) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.invalid_config, connection.principal_wire_id);
        }
        if (!std.mem.eql(u8, pending.origin, self.config.expected_origin)) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.wrong_origin, connection.principal_wire_id);
        }
        if (!std.mem.eql(u8, pending.rp_id, self.config.expected_rp_id)) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.wrong_rp_id, connection.principal_wire_id);
        }

        const result = verifier.verify(.{
            .challenge = challenge.challenge[0..32],
            .challenge_id = challenge.wire_id[0..32],
            .origin = pending.origin,
            .rp_id = pending.rp_id,
            .credential_id = pending.credential_wire_id,
            .principal_id = pending.principal_wire_id,
            .assertion = pending.assertion,
        }) catch {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.verification_failed, connection.principal_wire_id);
        };

        if (!std.mem.eql(u8, result.challenge, challenge.challenge[0..32])) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.challenge_mismatch, connection.principal_wire_id);
        }
        if (!std.mem.eql(u8, result.origin, self.config.expected_origin)) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.wrong_origin, connection.principal_wire_id);
        }
        if (!std.mem.eql(u8, result.rp_id, self.config.expected_rp_id)) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.wrong_rp_id, connection.principal_wire_id);
        }
        if (!std.mem.eql(u8, result.credential_id, pending.credential_wire_id)) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.credential_mismatch, connection.principal_wire_id);
        }
        if (!std.mem.eql(u8, result.principal_id, pending.principal_wire_id)) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.principal_mismatch, connection.principal_wire_id);
        }
        if (!result.signature_valid) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.signature_invalid, connection.principal_wire_id);
        }
        if (!result.user_verified) {
            self.removeChallengeAt(challenge_idx);
            return self.denyAuthorization(.user_not_verified, connection.principal_wire_id);
        }

        // The assertion is single use, including if grant publication fails.
        errdefer self.removeChallengeAt(challenge_idx);
        self.pruneGrants(self.clock);
        if (self.grants.items.len >= self.config.max_tracked_grants) return error.TooManyGrants;
        try self.grants.ensureUnusedCapacity(self.allocator, 1);
        try self.refreshFreshness();
        const grant = self.policy.issueRemoteGrant(
            self.clock,
            connection.principal,
            connection.id,
            challenge.credential,
            challenge.scope_ids,
            policy.default_control_grant_ttl_ms,
        ) catch |err| switch (err) {
            error.RemoteDisabled => return self.denyAuthorization(.remote_disabled, connection.principal_wire_id),
            error.InvalidGrantTtl => return self.denyAuthorization(.invalid_config, connection.principal_wire_id),
            error.OutOfMemory => return error.OutOfMemory,
            else => return self.denyAuthorization(.invalid_config, connection.principal_wire_id),
        };
        errdefer {
            _ = self.policy.revokeRemoteGrant(grant.id);
        }
        const entry = GrantEntry{
            .grant_id = grant.id,
            .connection_id = connection.id,
            .policy_version = grant.policy_version,
            .issued_mono_ms = grant.issued_mono_ms,
            .expires_mono_ms = grant.expires_mono_ms,
            .expires_utc_ms = self.utcForMono(grant.expires_mono_ms),
            .principal_wire_id = challenge.principal_wire_id,
            .credential = challenge.credential,
            .scope_names = challenge.scope_names,
            .policy_token_id = try self.issuePolicyToken(challenge.credential),
            .needs_refresh = false,
        };
        try self.queueGrant(&entry);
        self.grants.appendAssumeCapacity(entry);
        // The grant retains the verified owner and scope for later refreshes.
        self.consumeChallengeAt(challenge_idx);
        const token = self.connection.?.current_freshness_token.?;
        self.stats.authorizations_ok += 1;
        self.stats.grants_issued += 1;
        return .{
            .granted = true,
            .reason = .none,
            .grant_id = grant.id,
            .freshness_token = token,
            .wire_grant_id = std.fmt.bytesToHex(grant.id, .lower),
            .wire_freshness_token = std.fmt.bytesToHex(token, .lower),
            .policy_version = self.policy.version,
            .expires_utc_ms = entry.expires_utc_ms,
            .freshness_expires_utc_ms = self.utcForMono(self.connection.?.freshness_expires_mono_ms),
        };
    }

    fn removeChallengeAt(self: *BoardReplication, index: usize) void {
        const challenge = self.challenges.items[index];
        self.allocator.free(challenge.principal_wire_id);
        for (challenge.scope_names) |name| self.allocator.free(name);
        self.allocator.free(challenge.scope_names);
        self.consumeChallengeAt(index);
    }

    fn consumeChallengeAt(self: *BoardReplication, index: usize) void {
        const challenge = self.challenges.orderedRemove(index);
        self.removePendingForChallenge(challenge.wire_id, challenge.connection_id);
        self.allocator.free(challenge.credential_wire_id);
        self.allocator.free(challenge.scope_ids);
    }

    fn updateHashString(hasher: *std.crypto.hash.sha2.Sha256, text: []const u8) void {
        var length: [20]u8 = undefined;
        const length_text = std.fmt.bufPrint(&length, "{d}", .{text.len}) catch unreachable;
        hasher.update(length_text);
        hasher.update(&[_]u8{0});
        hasher.update(text);
    }

    fn updateHashValue(hasher: *std.crypto.hash.sha2.Sha256, value: home.Value) void {
        switch (value) {
            .boolean => |flag| hasher.update(if (flag) "b1" else "b0"),
            .integer => |number| {
                var buffer: [24]u8 = undefined;
                const text = std.fmt.bufPrint(&buffer, "i{d}", .{number}) catch unreachable;
                hasher.update(text);
            },
            .symbol => |symbol| {
                hasher.update("s");
                updateHashString(hasher, symbol);
            },
            .rgb => |rgb| {
                hasher.update("r");
                hasher.update(&rgb);
            },
            .trigger => hasher.update("t"),
        }
    }

    fn commandFingerprint(body: CommandBody) [32]u8 {
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update("home.remote-command.v1");
        hasher.update(&[_]u8{0});
        updateHashString(&hasher, body.target);
        updateHashValue(&hasher, body.value);
        updateHashString(&hasher, body.expected_epoch);
        var revision: [24]u8 = undefined;
        const revision_text = std.fmt.bufPrint(&revision, "{d}", .{body.expected_revision}) catch unreachable;
        hasher.update(revision_text);
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        return digest;
    }

    fn mapPolicyReason(reason: policy.Reason) DenialReason {
        return switch (reason) {
            .remote_disabled => .remote_disabled,
            .remote_target_not_allowed => .target_not_allowed,
            .target_not_allowed => .target_not_allowed,
            .writes_disabled => .target_not_allowed,
            .read_only => .value_not_allowed,
            .value_not_allowed => .value_not_allowed,
            .grant_missing => .grant_missing,
            .grant_expired => .grant_expired,
            .grant_revoked => .grant_revoked,
            .freshness_expired => .freshness_expired,
            .stale_revision => .stale_revision,
            .denied, .invalid_request, .unknown_target => .invalid_request,
            else => .invalid_request,
        };
    }

    fn denyCommand(
        self: *BoardReplication,
        reason: DenialReason,
        command_id: []const u8,
        target: []const u8,
    ) CommandHandling {
        self.stats.commands_denied += 1;
        const status = resultStatusForDenial(reason);
        if (self.connected and !self.connector_stopped) {
            self.queueResult(command_id, status) catch {};
        }
        const principal_wire_id = if (self.connection) |connection| connection.principal_wire_id else "";
        self.recordAudit(.{
            .kind = .command_denied,
            .reason = reason,
            .principal_id = principal_wire_id,
            .target = target,
            .action = "remote_command",
            .command_id = command_id,
            .outcome = @tagName(status),
            .mono_ms = self.clock.mono_ms,
            .utc_ms = self.clock.utc_ms,
        });
        return .{ .status = status, .reason = reason };
    }

    fn pendingStatus(status: ResultStatus) bool {
        return status == .accepted or status == .submitted;
    }

    fn authoritativeStatus(self: *const BoardReplication, principal_id: [16]u8, command_id: []const u8) ?ResultStatus {
        const outcome = self.executor.outcome_fn orelse return null;
        const ptr = self.executor.ptr orelse return null;
        return outcome(ptr, principal_id, command_id);
    }

    fn refreshPending(self: *BoardReplication, pending: *PendingCommand) void {
        if (!pendingStatus(pending.status) or self.executor.outcome_fn == null) return;
        const status = self.authoritativeStatus(pending.principal_id, pending.command_id) orelse .unknown;
        if (status == pending.status) return;
        pending.status = status;
        pending.reason = .none;
        pending.needs_commit = true;
        pending.needs_result = true;
    }

    /// Journal durability and delivery are independent obligations. A failed
    /// commit must retain even a terminal result already sent to the Space.
    fn flushPending(self: *BoardReplication, index: usize) BoardError!bool {
        const pending = &self.pending_commands.items[index];
        if (pending.needs_commit) {
            if (self.journal.recordOutcome(pending.principal_id, pending.command_id, pending.status, pending.reason)) |_| {
                pending.needs_commit = false;
            } else |_| {
                self.stats.persistence_failed += 1;
            }
        }
        // An effect can outlive its transport. Never push the old result to
        // a replacement peer unless it explicitly fetches the same request.
        if (pending.needs_result and self.connection != null and
            std.mem.eql(u8, &pending.connection_id, &self.connection.?.id))
        {
            self.queueResult(pending.command_id, pending.status) catch |err| switch (err) {
                error.QueueFull => return false,
                else => return err,
            };
            pending.needs_result = false;
        }
        if (pending.needs_commit or (pendingStatus(pending.status) and self.executor.outcome_fn != null)) return false;
        self.allocator.free(pending.command_id);
        _ = self.pending_commands.swapRemove(index);
        return true;
    }

    fn syncCommandResults(self: *BoardReplication) BoardError!void {
        var index: usize = 0;
        while (index < self.pending_commands.items.len) {
            self.refreshPending(&self.pending_commands.items[index]);
            if (!try self.flushPending(index)) index += 1;
        }
    }

    fn fetchDuplicate(self: *BoardReplication, body: CommandBody, stored: StoredOutcome) BoardError!CommandHandling {
        const connection = self.connection.?;
        for (self.pending_commands.items, 0..) |*pending, index| {
            if (!std.mem.eql(u8, &pending.principal_id, &connection.principal.id) or
                !std.mem.eql(u8, pending.command_id, body.command_id)) continue;
            self.refreshPending(pending);
            pending.connection_id = connection.id;
            pending.needs_result = true;
            const result = CommandHandling{ .status = pending.status, .reason = pending.reason, .duplicate = true };
            _ = try self.flushPending(index);
            return result;
        }

        // The journal can outlive the stream's tracking list. Repair stale
        // nonterminal rows from the core without ever executing a second time.
        if (pendingStatus(stored.status)) {
            if (self.authoritativeStatus(connection.principal.id, body.command_id)) |latest| {
                if (latest != stored.status) {
                    if (self.pending_commands.items.len >= self.config.max_pending_commands)
                        return self.denyCommand(.journal_unavailable, body.command_id, body.target);
                    try self.pending_commands.ensureUnusedCapacity(self.allocator, 1);
                    const binding = self.findTarget(body.target);
                    const index = self.pending_commands.items.len;
                    self.pending_commands.appendAssumeCapacity(.{
                        .command_id = try dupeString(self.allocator, body.command_id),
                        .principal_id = connection.principal.id,
                        .connection_id = connection.id,
                        .target_id = if (binding) |target| target.id else null,
                        .status = latest,
                        .reason = .none,
                        .needs_result = true,
                    });
                    _ = try self.flushPending(index);
                    return .{ .status = latest, .duplicate = true };
                }
            }
        }
        try self.queueResult(body.command_id, stored.status);
        return .{ .status = stored.status, .reason = stored.reason, .duplicate = true };
    }

    fn processCommand(self: *BoardReplication, body: CommandBody) BoardError!CommandHandling {
        self.stats.commands_received += 1;
        const connection = self.connection orelse return self.denyCommand(.not_connected, body.command_id, body.target);
        if (self.writes_stopped) return self.denyCommand(.resync_in_progress, body.command_id, body.target);
        const fingerprint = commandFingerprint(body);

        var stored: StoredOutcome = .{};
        const duplicate_found = self.journal.lookup(connection.principal.id, body.command_id, &stored) catch {
            self.stats.journal_unavailable += 1;
            return self.denyCommand(.journal_unavailable, body.command_id, body.target);
        };
        if (duplicate_found) {
            if (!std.mem.eql(u8, &stored.fingerprint, &fingerprint)) {
                self.stats.commands_conflicts += 1;
                return self.denyCommand(.command_id_conflict, body.command_id, body.target);
            }
            self.stats.commands_deduplicated += 1;
            return self.fetchDuplicate(body, stored);
        }

        var grant_id: [16]u8 = undefined;
        var token_id: [16]u8 = undefined;
        if (!decodeHex16(body.grant_id, &grant_id) or !decodeHex16(body.freshness_token, &token_id)) {
            return self.denyCommand(.invalid_request, body.command_id, body.target);
        }
        if (!self.policy.remote_enabled or self.policy.remote_kill_switch) {
            return self.denyCommand(.remote_disabled, body.command_id, body.target);
        }

        var grant_index: ?usize = null;
        for (self.grants.items, 0..) |grant, index| {
            if (std.mem.eql(u8, &grant.grant_id, &grant_id)) {
                grant_index = index;
                break;
            }
        }
        const grant_idx = grant_index orelse return self.denyCommand(.grant_missing, body.command_id, body.target);
        const grant = self.grants.items[grant_idx];
        if (!std.mem.eql(u8, &grant.connection_id, &connection.id)) {
            return self.denyCommand(.grant_connection_mismatch, body.command_id, body.target);
        }
        if (grant.policy_version != self.policy.version) {
            return self.denyCommand(.grant_policy_changed, body.command_id, body.target);
        }
        if (self.clock.mono_ms < grant.issued_mono_ms or self.clock.mono_ms >= grant.expires_mono_ms) {
            return self.denyCommand(.grant_expired, body.command_id, body.target);
        }
        if (connection.current_freshness_token == null or
            !std.mem.eql(u8, &connection.current_freshness_token.?, &token_id))
        {
            return self.denyCommand(.freshness_stale, body.command_id, body.target);
        }
        if (self.clock.mono_ms >= connection.freshness_expires_mono_ms) {
            return self.denyCommand(.freshness_expired, body.command_id, body.target);
        }

        var actor = policy.Actor.remote(connection.principal, connection.id, grant.credential);
        actor.grant_id = grant.grant_id;
        const policy_token_id = grant.policy_token_id orelse return self.denyCommand(.freshness_stale, body.command_id, body.target);
        if (!self.policy.validateFreshnessToken(policy_token_id, actor, self.clock)) {
            return self.denyCommand(.freshness_expired, body.command_id, body.target);
        }

        const binding = self.findTarget(body.target) orelse return self.denyCommand(.target_not_bound, body.command_id, body.target);
        if (classifyRemoteOperation(binding.name, binding.descriptor.kind) != null) {
            return self.denyCommand(.forbidden_operation, body.command_id, body.target);
        }

        const decision = self.policy.authorize(.{
            .actor = actor,
            .target = binding.id,
            .descriptor = binding.descriptor,
            .value = body.value,
            .now = self.clock,
            .freshness_token_id = policy_token_id,
        });
        if (!decision.allowed) return self.denyCommand(mapPolicyReason(decision.reason), body.command_id, body.target);

        if (binding.descriptor.kind == .climate_mode or binding.descriptor.kind == .target_temperature) {
            _ = self.policy.climateUnitForCapability(binding.id) orelse
                return self.denyCommand(.climate_denied, body.command_id, body.target);
            const climate_decision = self.policy.validateClimateCommand(binding.id, actor, body.value, self.clock, &.{});
            if (!climate_decision.allowed) return self.denyCommand(.climate_denied, body.command_id, body.target);
        }

        if (!std.mem.eql(u8, body.expected_epoch, self.epoch())) {
            return self.denyCommand(.stale_epoch, body.command_id, body.target);
        }
        if (body.expected_revision != self.targetRevision(body.target)) {
            return self.denyCommand(.stale_revision, body.command_id, body.target);
        }

        // Reserve storage before any effect, even for synchronous executors:
        // journal failure can turn an immediate result into pending work.
        for (self.pending_commands.items) |pending| {
            if (pending.target_id) |target| {
                if (target.eql(binding.id)) return self.denyCommand(.outstanding_command, body.command_id, body.target);
            }
        }
        if (self.pending_commands.items.len >= self.config.max_pending_commands)
            return self.denyCommand(.outstanding_command, body.command_id, body.target);
        try self.pending_commands.ensureUnusedCapacity(self.allocator, 1);
        const pending_id = try dupeString(self.allocator, body.command_id);

        self.journal.recordIntent(.{
            .principal_id = connection.principal.id,
            .command_id = body.command_id,
            .fingerprint = fingerprint,
            .target = body.target,
        }) catch {
            self.allocator.free(pending_id);
            self.stats.persistence_failed += 1;
            return self.denyCommand(.persistence_failed, body.command_id, body.target);
        };

        const outcome = if (self.executor.execute(.{
            .command_id = body.command_id,
            .principal_id = connection.principal.id,
            .connection_id = connection.id,
            .grant_id = grant.grant_id,
            .target = body.target,
            .target_id = binding.id,
            .descriptor = binding.descriptor,
            .value = body.value,
            .expected_epoch = body.expected_epoch,
            .expected_revision = body.expected_revision,
            .issued_mono_ms = self.clock.mono_ms,
            .credential = grant.credential,
            .freshness_token_id = policy_token_id,
        })) |executed| blk: {
            self.stats.commands_submitted += 1;
            break :blk executed;
        } else |_| ExecutionOutcome{ .status = .unknown, .reason = .driver_error };

        const index = self.pending_commands.items.len;
        self.pending_commands.appendAssumeCapacity(.{
            .command_id = pending_id,
            .principal_id = connection.principal.id,
            .connection_id = connection.id,
            .target_id = binding.id,
            .status = outcome.status,
            .reason = outcome.reason,
            .needs_result = true,
        });
        _ = try self.flushPending(index);
        return .{ .status = outcome.status, .reason = outcome.reason, .executed = true };
    }

    fn handleAck(self: *BoardReplication, body: AckBody) BoardError!void {
        if (!self.stream_started) return;
        if (!std.mem.eql(u8, body.epoch, self.epoch())) return self.beginFullResync();
        if (body.revision > self.revision) return self.beginFullResync();
        // A replacement snapshot or replay can finish at an already acked
        // revision, including the initial revision zero.
        if (self.resync_target_revision) |target| {
            if (body.revision >= target) {
                self.writes_stopped = false;
                self.resync_target_revision = null;
            }
        }
        if (body.revision <= self.acked_revision) {
            self.stats.duplicates_dropped += 1;
            return;
        }
        self.acked_revision = body.revision;
    }

    fn ringCanReplay(self: *const BoardReplication, last_revision: u64) bool {
        if (last_revision >= self.revision) return false;
        for (self.ring.items) |delta| {
            if (delta.revision > last_revision) {
                return delta.revision == last_revision + 1;
            }
        }
        return false;
    }

    fn replayDeltas(self: *BoardReplication, last_revision: u64) BoardError!void {
        for (self.ring.items) |delta| {
            if (delta.revision > last_revision) try self.queueDeltaBody(delta.revision, delta.body);
        }
    }

    fn handleResync(self: *BoardReplication, body: ResyncBody) BoardError!void {
        self.stats.resyncs += 1;
        if (self.replacement_pending or self.projected_generation != self.filter.policy.generation)
            return self.beginFullResync();
        if (body.last_epoch == null or !std.mem.eql(u8, body.last_epoch.?, self.epoch())) {
            return self.beginFullResync();
        }
        const last_revision = body.last_revision orelse return self.beginFullResync();
        if (self.ringCanReplay(last_revision)) {
            self.writes_stopped = true;
            self.resync_target_revision = self.revision;
            try self.replayDeltas(last_revision);
            return;
        }
        return self.beginFullResync();
    }

    pub fn handleInboundFrame(self: *BoardReplication, input: []const u8) (FrameError || BoardError)!InboundResult {
        if (self.connector_stopped) return .ignored;
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const frame = decodeInboundFrame(arena_state.allocator(), input) catch |err| {
            if (err == error.UnsupportedDirection) self.stats.rejected_direction += 1 else self.stats.malformed += 1;
            return err;
        };
        self.stats.frames_in += 1;
        if (!self.connected) return .ignored;
        self.connection.?.last_valid_frame_mono_ms = self.clock.mono_ms;
        switch (frame.body) {
            .heartbeat => return .heartbeat,
            .ack => |ack| {
                try self.handleAck(ack);
                return .ack;
            },
            .resync => |resync| {
                try self.handleResync(resync);
                return .resync;
            },
            .authorize => |authorize| switch (authorize) {
                .assertion => |assertion| return .{ .assertion = self.handleAuthorizationAssertion(assertion) },
                .grant, .revoked => return .ignored,
            },
            .command => |command| return .{ .command = try self.processCommand(command) },
            else => return .ignored,
        }
    }

    pub fn setRemoteEnabled(self: *BoardReplication, enabled: bool) BoardError!void {
        if (self.connected) {
            for (self.grants.items) |grant| {
                var wire: [32]u8 = undefined;
                const grant_wire = encodeHex16(grant.grant_id, &wire);
                self.queueRevoked(grant_wire, .policy_changed) catch {};
                self.stats.grants_revoked += 1;
            }
        }
        self.policy.setRemoteEnabled(enabled);
        self.last_policy_version = self.policy.version;
        self.clearGrantEntries();
        self.clearChallenges();
        self.clearPendingAssertions();
    }

    pub fn remoteKillSwitch(self: *BoardReplication) BoardError!void {
        if (self.connected) {
            for (self.grants.items) |grant| {
                var wire: [32]u8 = undefined;
                const grant_wire = encodeHex16(grant.grant_id, &wire);
                self.queueRevoked(grant_wire, .revoked) catch {};
                self.stats.grants_revoked += 1;
            }
        }
        self.policy.remoteKillSwitch();
        self.last_policy_version = self.policy.version;
        self.clearGrantEntries();
        self.clearChallenges();
        self.clearPendingAssertions();
        if (self.connection) |*connection| {
            self.allocator.free(connection.principal_wire_id);
            self.connection = null;
        }
        self.connected = false;
        self.connector_stopped = true;
        self.kill_switch_active = true;
        self.resetStreamEpoch();
        self.projection_id = null;
        self.stats.kills += 1;
        self.recordAudit(.{
            .kind = .kill_switch,
            .reason = .remote_kill_switch,
            .action = "remote_kill_switch",
            .outcome = "connector_stopped",
            .mono_ms = self.clock.mono_ms,
            .utc_ms = self.clock.utc_ms,
        });
        _ = try self.projectionInstance();
    }

    pub fn restartConnector(self: *BoardReplication) BoardError!void {
        if (self.kill_switch_active) _ = try self.projectionInstance();
        self.connector_stopped = false;
        self.kill_switch_active = false;
        self.next_reconnect_mono_ms = self.clock.mono_ms;
    }

    pub fn revokeGrant(self: *BoardReplication, grant_wire_id: []const u8) BoardError!bool {
        try self.syncPolicyVersion();
        var grant_id: [16]u8 = undefined;
        if (!decodeHex16(grant_wire_id, &grant_id)) return false;
        for (self.grants.items, 0..) |grant, index| {
            if (!std.mem.eql(u8, &grant.grant_id, &grant_id)) continue;
            _ = self.policy.revokeRemoteGrant(grant.grant_id);
            self.removeGrantAt(index);
            self.stats.grants_revoked += 1;
            self.clearChallenges();
            self.clearPendingAssertions();
            self.last_policy_version = self.policy.version;
            if (self.connected) self.queueRevoked(grant_wire_id, .revoked) catch {};
            self.recordAudit(.{
                .kind = .grant_revoked,
                .reason = .grant_revoked,
                .action = "revoke_grant",
                .outcome = "revoked",
                .mono_ms = self.clock.mono_ms,
                .utc_ms = self.clock.utc_ms,
            });
            return true;
        }
        return false;
    }

    pub fn revokeAllGrants(self: *BoardReplication, reason: RevokeReason) BoardError!void {
        try self.syncPolicyVersion();
        for (self.grants.items) |grant| {
            var wire: [32]u8 = undefined;
            const grant_wire = encodeHex16(grant.grant_id, &wire);
            if (self.connected) self.queueRevoked(grant_wire, reason) catch {};
            _ = self.policy.revokeRemoteGrant(grant.grant_id);
            self.stats.grants_revoked += 1;
        }
        self.clearGrantEntries();
        self.clearChallenges();
        self.clearPendingAssertions();
        self.last_policy_version = self.policy.version;
    }
};
