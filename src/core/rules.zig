// Minimal local automation rule engine (tasks/v1.md §6).
//
// Strict bounded JSON grammar, reference validation on save, observation edge
// and elapsed triggers, Europe/Paris schedules and windows, bounded actions
// (set, scene, named cancellable timer), release semantics with ownership,
// cause-chain loop prevention, protection/override precedence, UTC timer
// persistence hooks and stored decision/cause explanations.
const std = @import("std");
const home = @import("home");
const core = @import("core");

pub const time = @import("rules_time.zig");

pub const max_rule_bytes: usize = 64 * 1024;
pub const max_json_depth: usize = 16;
pub const max_id_len: usize = 64;
pub const max_conditions: usize = 64;
pub const max_actions: usize = 64;
pub const max_scene_steps: usize = 16;
pub const max_for_s: u64 = 604_800; // seven days
pub const default_timezone = "Europe/Paris";

pub const ValidationError = error{
    InvalidJson,
    DuplicateField,
    NestingTooDeep,
    OversizedRule,
    InvalidVersion,
    MissingField,
    UnknownField,
    WrongType,
    InvalidValue,
    InvalidId,
    InvalidTime,
    InvalidDays,
    UnsupportedTimezone,
    InvalidForSeconds,
    TooManyConditions,
    TooManyActions,
    UnknownCapability,
    UnknownScene,
    IncompatibleValue,
    ReadOnlyCapability,
    OutOfMemory,
};

pub const Diagnostic = struct {
    code: ValidationError = error.InvalidJson,
    message: [192]u8 = @splat(0),
    message_len: u8 = 0,

    pub fn reset(self: *Diagnostic) void {
        self.code = error.InvalidJson;
        self.message_len = 0;
    }

    fn fail(self: *Diagnostic, code: ValidationError, comptime format: []const u8, args: anytype) ValidationError {
        self.code = code;
        const text = std.fmt.bufPrint(&self.message, format, args) catch blk: {
            const fallback = "invalid rule";
            @memcpy(self.message[0..fallback.len], fallback);
            break :blk self.message[0..fallback.len];
        };
        self.message_len = @intCast(text.len);
        return code;
    }

    fn setMessage(self: *Diagnostic, comptime format: []const u8, args: anytype) void {
        const text = std.fmt.bufPrint(&self.message, format, args) catch blk: {
            const fallback = "rule rejected";
            @memcpy(self.message[0..fallback.len], fallback);
            break :blk self.message[0..fallback.len];
        };
        self.message_len = @intCast(text.len);
    }

    pub fn messageText(self: *const Diagnostic) []const u8 {
        return self.message[0..self.message_len];
    }
};

// ---------------------------------------------------------------------------
// Validated rule grammar.

pub const Timezone = enum { europe_paris };

pub const Schedule = struct {
    minute_of_day: u16,
    days_mask: u7 = time.all_days,
    timezone: Timezone = .europe_paris,
};

pub const TimeWindow = struct {
    start_minute: u16,
    end_minute: u16,
    days_mask: u7 = time.all_days,
    timezone: Timezone = .europe_paris,
};

pub const CompareOp = enum { equals, lt, lte, gt, gte };

pub const EdgeOp = enum { becomes, equals };

pub const Trigger = union(enum) {
    edge: struct {
        cap: []const u8,
        op: EdgeOp,
        value: home.Value,
    },
    elapsed: struct {
        cap: []const u8,
        op: EdgeOp,
        value: home.Value,
        for_s: u64,
    },
    schedule: Schedule,
};

pub const Condition = union(enum) {
    compare: struct {
        cap: []const u8,
        op: CompareOp,
        value: home.Value,
    },
    window: TimeWindow,
};

pub const SetStep = struct {
    cap: []const u8,
    value: home.Value,
};

pub const TimerActionDef = struct {
    name: []const u8,
    after_s: u64,
    then: []const Action,
};

pub const Action = union(enum) {
    set: SetStep,
    scene: []const u8,
    timer: TimerActionDef,
};

pub const Release = struct {
    when: Trigger,
    then: []const Action,
};

pub const RuleDefinition = struct {
    id: []const u8,
    when: Trigger,
    conditions: []const Condition,
    actions: []const Action,
    release: ?Release,
};

pub const CapabilityRef = struct {
    id: []const u8,
    capability: home.PublicId,
    descriptor: home.Descriptor,
};

pub const SceneStep = struct {
    cap: []const u8,
    value: home.Value,
};

pub const Scene = struct {
    id: []const u8,
    steps: []const SceneStep,
};

pub const References = struct {
    capabilities: []const CapabilityRef = &.{},
    scenes: []const Scene = &.{},
    /// Rule IDs known before this save; used by registry-level validation.
    rule_ids: []const []const u8 = &.{},

    pub fn capability(self: References, id: []const u8) ?*const CapabilityRef {
        for (self.capabilities) |*item| {
            if (std.mem.eql(u8, item.id, id)) return item;
        }
        return null;
    }

    pub fn scene(self: References, id: []const u8) ?*const Scene {
        for (self.scenes) |*item| {
            if (std.mem.eql(u8, item.id, id)) return item;
        }
        return null;
    }

    pub fn hasRule(self: References, id: []const u8) bool {
        for (self.rule_ids) |item| {
            if (std.mem.eql(u8, item, id)) return true;
        }
        return false;
    }
};

// ---------------------------------------------------------------------------
// Strict JSON parser (UTF-8, duplicate-key, depth and trailing-data rejection).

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

const JsonError = error{ InvalidJson, DuplicateField, NestingTooDeep, OutOfMemory };

fn nextJsonToken(scanner: *std.json.Scanner, allocator: std.mem.Allocator) JsonError!std.json.Token {
    return scanner.nextAlloc(allocator, .alloc_always) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
}

fn parseJsonToken(
    scanner: *std.json.Scanner,
    allocator: std.mem.Allocator,
    depth: usize,
    token: std.json.Token,
    diagnostic: *Diagnostic,
) ValidationError!JsonValue {
    if (depth > max_json_depth) return diagnostic.fail(error.NestingTooDeep, "JSON nesting exceeds {d}", .{max_json_depth});
    return switch (token) {
        .null => .null,
        .true => .{ .boolean = true },
        .false => .{ .boolean = false },
        .number => |raw| .{ .number = raw },
        .allocated_number => |raw| .{ .number = raw },
        .string => |text| .{ .string = text },
        .allocated_string => |text| .{ .string = text },
        .array_begin => blk: {
            if (depth + 1 > max_json_depth) return diagnostic.fail(error.NestingTooDeep, "JSON nesting exceeds {d}", .{max_json_depth});
            var items: std.ArrayListUnmanaged(JsonValue) = .empty;
            while (true) {
                const next = nextJsonToken(scanner, allocator) catch |err| return mapJsonError(err, diagnostic);
                if (next == .array_end) break;
                try items.append(allocator, try parseJsonToken(scanner, allocator, depth + 1, next, diagnostic));
            }
            break :blk .{ .array = try items.toOwnedSlice(allocator) };
        },
        .object_begin => blk: {
            if (depth + 1 > max_json_depth) return diagnostic.fail(error.NestingTooDeep, "JSON nesting exceeds {d}", .{max_json_depth});
            var seen = std.StringHashMap(void).init(allocator);
            var fields: std.ArrayListUnmanaged(JsonField) = .empty;
            while (true) {
                const key_token = nextJsonToken(scanner, allocator) catch |err| return mapJsonError(err, diagnostic);
                if (key_token == .object_end) break;
                const key: []const u8 = switch (key_token) {
                    .string => |text| text,
                    .allocated_string => |text| text,
                    else => return diagnostic.fail(error.InvalidJson, "object key is not a string", .{}),
                };
                const gop = seen.getOrPut(key) catch return error.OutOfMemory;
                if (gop.found_existing) return diagnostic.fail(error.DuplicateField, "duplicate JSON key '{s}'", .{key});
                const value_token = nextJsonToken(scanner, allocator) catch |err| return mapJsonError(err, diagnostic);
                const value = try parseJsonToken(scanner, allocator, depth + 1, value_token, diagnostic);
                try fields.append(allocator, .{ .key = key, .value = value });
            }
            break :blk .{ .object = try fields.toOwnedSlice(allocator) };
        },
        else => diagnostic.fail(error.InvalidJson, "unexpected JSON token", .{}),
    };
}

fn mapJsonError(err: JsonError, diagnostic: *Diagnostic) ValidationError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.DuplicateField => diagnostic.fail(error.DuplicateField, "duplicate JSON key", .{}),
        error.NestingTooDeep => diagnostic.fail(error.NestingTooDeep, "JSON nesting exceeds {d}", .{max_json_depth}),
        error.InvalidJson => diagnostic.fail(error.InvalidJson, "malformed JSON", .{}),
    };
}

fn parseJson(allocator: std.mem.Allocator, input: []const u8, diagnostic: *Diagnostic) ValidationError!JsonValue {
    if (input.len > max_rule_bytes) {
        return diagnostic.fail(error.OversizedRule, "rule document exceeds {d} bytes", .{max_rule_bytes});
    }
    if (!std.unicode.utf8ValidateSlice(input)) {
        return diagnostic.fail(error.InvalidJson, "rule document is not valid UTF-8", .{});
    }
    var scanner = std.json.Scanner.initCompleteInput(allocator, input);
    defer scanner.deinit();
    const first = nextJsonToken(&scanner, allocator) catch |err| return mapJsonError(err, diagnostic);
    const value = try parseJsonToken(&scanner, allocator, 0, first, diagnostic);
    const tail = nextJsonToken(&scanner, allocator) catch |err| return mapJsonError(err, diagnostic);
    if (tail != .end_of_document) return diagnostic.fail(error.InvalidJson, "trailing data after JSON document", .{});
    return value;
}

fn expectObject(value: JsonValue, diagnostic: *Diagnostic, what: []const u8) ValidationError![]const JsonField {
    return switch (value) {
        .object => |fields| fields,
        else => diagnostic.fail(error.WrongType, "{s} must be an object", .{what}),
    };
}

fn expectArray(value: JsonValue, diagnostic: *Diagnostic, what: []const u8) ValidationError![]const JsonValue {
    return switch (value) {
        .array => |items| items,
        else => diagnostic.fail(error.WrongType, "{s} must be an array", .{what}),
    };
}

fn expectString(value: JsonValue, diagnostic: *Diagnostic, what: []const u8) ValidationError![]const u8 {
    return switch (value) {
        .string => |text| text,
        else => diagnostic.fail(error.WrongType, "{s} must be a string", .{what}),
    };
}

fn findField(fields: []const JsonField, key: []const u8) ?JsonValue {
    for (fields) |field| {
        if (std.mem.eql(u8, field.key, key)) return field.value;
    }
    return null;
}

fn rejectUnknownFields(fields: []const JsonField, allowed: []const []const u8, diagnostic: *Diagnostic, what: []const u8) ValidationError!void {
    for (fields) |field| {
        var known = false;
        for (allowed) |name| {
            if (std.mem.eql(u8, name, field.key)) {
                known = true;
                break;
            }
        }
        if (!known) return diagnostic.fail(error.UnknownField, "unknown field '{s}' in {s}", .{ field.key, what });
    }
}

fn requireField(fields: []const JsonField, key: []const u8, diagnostic: *Diagnostic, what: []const u8) ValidationError!JsonValue {
    return findField(fields, key) orelse diagnostic.fail(error.MissingField, "missing required field '{s}' in {s}", .{ key, what });
}

fn parseStrictInteger(raw: []const u8) ?i64 {
    if (raw.len == 0) return null;
    var start: usize = 0;
    if (raw[0] == '-') {
        start = 1;
        if (raw.len == 1) return null;
    }
    for (raw[start..]) |ch| {
        if (ch < '0' or ch > '9') return null;
    }
    if (raw[start] == '0' and raw.len - start > 1) return null;
    return std.fmt.parseInt(i64, raw, 10) catch null;
}

fn expectInteger(value: JsonValue, diagnostic: *Diagnostic, what: []const u8) ValidationError!i64 {
    return switch (value) {
        .number => |raw| parseStrictInteger(raw) orelse return diagnostic.fail(error.InvalidValue, "{s} must be an integer", .{what}),
        else => return diagnostic.fail(error.WrongType, "{s} must be an integer", .{what}),
    };
}

pub fn validId(text: []const u8) bool {
    if (text.len == 0 or text.len > max_id_len) return false;
    const first = text[0];
    if (!((first >= 'a' and first <= 'z') or (first >= 'A' and first <= 'Z') or (first >= '0' and first <= '9'))) return false;
    for (text[1..]) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or (ch >= '0' and ch <= '9') or ch == '.' or ch == '_' or ch == ':' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

fn parseValue(arena: std.mem.Allocator, value: JsonValue, diagnostic: *Diagnostic, what: []const u8) ValidationError!home.Value {
    return switch (value) {
        .boolean => |boolean| .{ .boolean = boolean },
        .number => |raw| .{ .integer = parseStrictInteger(raw) orelse return diagnostic.fail(error.InvalidValue, "{s} must be an integer capability value (fractional numbers are rejected)", .{what}) },
        .string => |text| blk: {
            if (text.len == 0) return diagnostic.fail(error.InvalidValue, "{s} symbol must be non-empty", .{what});
            if (text.len > max_id_len) return diagnostic.fail(error.InvalidValue, "{s} symbol exceeds {d} bytes", .{ what, max_id_len });
            break :blk .{ .symbol = try arena.dupe(u8, text) };
        },
        .array => |items| blk: {
            if (items.len != 3) return diagnostic.fail(error.InvalidValue, "{s} rgb value must have exactly 3 components", .{what});
            var channels: [3]u8 = .{ 0, 0, 0 };
            for (items, 0..) |item, index| {
                const raw = switch (item) {
                    .number => |number| parseStrictInteger(number) orelse return diagnostic.fail(error.InvalidValue, "{s} rgb component must be an integer", .{what}),
                    else => return diagnostic.fail(error.InvalidValue, "{s} rgb component must be an integer", .{what}),
                };
                if (raw < 0 or raw > 255) return diagnostic.fail(error.InvalidValue, "{s} rgb component is outside 0..255", .{what});
                channels[index] = @intCast(raw);
            }
            break :blk .{ .rgb = channels };
        },
        .null => .{ .trigger = {} },
        .object => return diagnostic.fail(error.WrongType, "{s} must be a scalar capability value", .{what}),
    };
}

fn validateCapabilityValue(
    references: References,
    cap_name: []const u8,
    value: home.Value,
    require_writable: bool,
    diagnostic: *Diagnostic,
    what: []const u8,
) ValidationError!*const CapabilityRef {
    const cap = references.capability(cap_name) orelse
        return diagnostic.fail(error.UnknownCapability, "unknown capability '{s}' in {s}", .{ cap_name, what });
    if (require_writable and cap.descriptor.access == .read) {
        return diagnostic.fail(error.ReadOnlyCapability, "capability '{s}' is read-only and cannot be an action target", .{cap_name});
    }
    home.validateValue(cap.descriptor.kind, value) catch |err| {
        return diagnostic.fail(error.IncompatibleValue, "value is incompatible with capability '{s}' ({s}): {t}", .{ cap_name, @tagName(cap.descriptor.kind), err });
    };
    return cap;
}

fn isOrderable(kind: home.Kind) bool {
    return switch (kind) {
        .brightness, .color_temperature, .illuminance, .temperature, .humidity, .battery, .target_temperature, .cover_position, .energy, .power_draw, .power_flow, .energy_returned, .remaining_time, .client_count, .link_speed => true,
        else => false,
    };
}

fn parseDays(fields: []const JsonField, diagnostic: *Diagnostic, what: []const u8) ValidationError!u7 {
    const value = findField(fields, "days") orelse return time.all_days;
    const items = try expectArray(value, diagnostic, "days");
    if (items.len == 0 or items.len > 7) return diagnostic.fail(error.InvalidDays, "{s} days must contain 1..7 unique weekdays", .{what});
    var names: [7][]const u8 = undefined;
    if (items.len > names.len) return diagnostic.fail(error.InvalidDays, "{s} days must contain 1..7 unique weekdays", .{what});
    for (items, 0..) |item, index| {
        names[index] = try expectString(item, diagnostic, "weekday");
    }
    return time.parseDaysMask(names[0..items.len]) orelse
        return diagnostic.fail(error.InvalidDays, "{s} days contain an unknown or duplicate weekday (use mon..sun)", .{what});
}

fn parseTimezone(fields: []const JsonField, diagnostic: *Diagnostic) ValidationError!Timezone {
    const value = findField(fields, "timezone") orelse return .europe_paris;
    const text = try expectString(value, diagnostic, "timezone");
    if (std.mem.eql(u8, text, "Europe/Paris")) return .europe_paris;
    return diagnostic.fail(error.UnsupportedTimezone, "unsupported timezone '{s}' (v1 supports Europe/Paris)", .{text});
}

fn parseSchedule(fields: []const JsonField, diagnostic: *Diagnostic) ValidationError!Schedule {
    try rejectUnknownFields(fields, &.{ "time", "days", "timezone" }, diagnostic, "schedule trigger");
    const time_value = try requireField(fields, "time", diagnostic, "schedule trigger");
    const time_text = try expectString(time_value, diagnostic, "schedule.time");
    const minute = time.parseTimeOfDay(time_text) orelse
        return diagnostic.fail(error.InvalidTime, "schedule time '{s}' must be strict HH:MM (00:00..23:59)", .{time_text});
    const days_mask = try parseDays(fields, diagnostic, "schedule");
    const tz = try parseTimezone(fields, diagnostic);
    return .{ .minute_of_day = minute, .days_mask = days_mask, .timezone = tz };
}

fn parseTrigger(arena: std.mem.Allocator, value: JsonValue, references: ?References, allow_schedule: bool, diagnostic: *Diagnostic, what: []const u8) ValidationError!Trigger {
    const fields = try expectObject(value, diagnostic, what);
    if (findField(fields, "schedule")) |schedule_value| {
        if (!allow_schedule) return diagnostic.fail(error.InvalidValue, "schedule trigger is not allowed in {s}", .{what});
        try rejectUnknownFields(fields, &.{"schedule"}, diagnostic, what);
        const schedule_fields = try expectObject(schedule_value, diagnostic, "schedule");
        return .{ .schedule = try parseSchedule(schedule_fields, diagnostic) };
    }
    try rejectUnknownFields(fields, &.{ "cap", "becomes", "equals", "for_s" }, diagnostic, what);
    const cap_value = try requireField(fields, "cap", diagnostic, what);
    const cap_name = try expectString(cap_value, diagnostic, "trigger cap");
    if (!validId(cap_name)) return diagnostic.fail(error.InvalidId, "trigger capability id '{s}' is invalid", .{cap_name});
    const becomes = findField(fields, "becomes");
    const equals = findField(fields, "equals");
    if (becomes != null and equals != null) return diagnostic.fail(error.InvalidValue, "{s} cannot have both becomes and equals", .{what});
    if (becomes == null and equals == null) return diagnostic.fail(error.MissingField, "{s} requires becomes or equals", .{what});
    const raw_value = becomes orelse equals.?;
    const parsed_value = try parseValue(arena, raw_value, diagnostic, "trigger value");
    if (references) |refs| _ = try validateCapabilityValue(refs, cap_name, parsed_value, false, diagnostic, what);
    const for_s_value = findField(fields, "for_s");
    if (for_s_value) |raw_for| {
        const seconds = try expectInteger(raw_for, diagnostic, "for_s");
        if (seconds < 1 or seconds > @as(i64, @intCast(max_for_s))) {
            return diagnostic.fail(error.InvalidForSeconds, "for_s must be between 1 and {d} seconds", .{max_for_s});
        }
        return .{ .elapsed = .{
            .cap = cap_name,
            .op = if (becomes != null) .becomes else .equals,
            .value = parsed_value,
            .for_s = @intCast(seconds),
        } };
    }
    return .{ .edge = .{ .cap = cap_name, .op = if (becomes != null) .becomes else .equals, .value = parsed_value } };
}

fn parseTimeWindow(fields: []const JsonField, diagnostic: *Diagnostic) ValidationError!TimeWindow {
    try rejectUnknownFields(fields, &.{ "start", "end", "days", "timezone" }, diagnostic, "time window");
    const start_value = try requireField(fields, "start", diagnostic, "time window");
    const end_value = try requireField(fields, "end", diagnostic, "time window");
    const start_text = try expectString(start_value, diagnostic, "window.start");
    const end_text = try expectString(end_value, diagnostic, "window.end");
    const start_minute = time.parseTimeOfDay(start_text) orelse
        return diagnostic.fail(error.InvalidTime, "window start '{s}' must be strict HH:MM", .{start_text});
    const end_minute = time.parseTimeOfDay(end_text) orelse
        return diagnostic.fail(error.InvalidTime, "window end '{s}' must be strict HH:MM", .{end_text});
    if (start_minute == end_minute) return diagnostic.fail(error.InvalidTime, "time window start and end must differ", .{});
    const days_mask = try parseDays(fields, diagnostic, "window");
    const tz = try parseTimezone(fields, diagnostic);
    return .{ .start_minute = start_minute, .end_minute = end_minute, .days_mask = days_mask, .timezone = tz };
}

fn parseCondition(arena: std.mem.Allocator, value: JsonValue, references: ?References, diagnostic: *Diagnostic, index: usize) ValidationError!Condition {
    const fields = try expectObject(value, diagnostic, "condition");
    if (findField(fields, "window")) |window_value| {
        try rejectUnknownFields(fields, &.{"window"}, diagnostic, "condition");
        const window_fields = try expectObject(window_value, diagnostic, "window");
        return .{ .window = try parseTimeWindow(window_fields, diagnostic) };
    }
    try rejectUnknownFields(fields, &.{ "cap", "equals", "lt", "lte", "gt", "gte" }, diagnostic, "condition");
    const cap_value = try requireField(fields, "cap", diagnostic, "condition");
    const cap_name = try expectString(cap_value, diagnostic, "condition cap");
    if (!validId(cap_name)) return diagnostic.fail(error.InvalidId, "condition capability id '{s}' is invalid", .{cap_name});
    const ops = [_]struct { name: []const u8, op: CompareOp }{
        .{ .name = "equals", .op = .equals },
        .{ .name = "lt", .op = .lt },
        .{ .name = "lte", .op = .lte },
        .{ .name = "gt", .op = .gt },
        .{ .name = "gte", .op = .gte },
    };
    var found_op: ?CompareOp = null;
    var found_value: ?JsonValue = null;
    for (ops) |candidate| {
        if (findField(fields, candidate.name)) |op_value| {
            if (found_op != null) return diagnostic.fail(error.InvalidValue, "condition if[{d}] must contain exactly one comparison operator", .{index});
            found_op = candidate.op;
            found_value = op_value;
        }
    }
    const op = found_op orelse return diagnostic.fail(error.MissingField, "condition if[{d}] requires one of equals/lt/lte/gt/gte", .{index});
    const parsed = try parseValue(arena, found_value.?, diagnostic, "condition value");
    if (references) |refs| {
        const cap = try validateCapabilityValue(refs, cap_name, parsed, false, diagnostic, "condition");
        if (op != .equals and (!isOrderable(cap.descriptor.kind) or parsed != .integer)) {
            return diagnostic.fail(error.IncompatibleValue, "ordering comparison in if[{d}] requires an integer capability and integer threshold", .{index});
        }
    }
    return .{ .compare = .{ .cap = cap_name, .op = op, .value = parsed } };
}

fn parseActions(
    arena: std.mem.Allocator,
    value: JsonValue,
    references: ?References,
    allow_timer: bool,
    diagnostic: *Diagnostic,
    what: []const u8,
) ValidationError![]const Action {
    const items = try expectArray(value, diagnostic, what);
    if (items.len == 0 or items.len > max_actions) {
        return diagnostic.fail(error.TooManyActions, "{s} must contain 1..{d} actions", .{ what, max_actions });
    }
    var actions: std.ArrayListUnmanaged(Action) = .empty;
    for (items, 0..) |item, index| {
        try actions.append(arena, try parseAction(arena, item, references, allow_timer, diagnostic, index, what));
    }
    return try actions.toOwnedSlice(arena);
}

fn parseAction(
    arena: std.mem.Allocator,
    value: JsonValue,
    references: ?References,
    allow_timer: bool,
    diagnostic: *Diagnostic,
    index: usize,
    what: []const u8,
) ValidationError!Action {
    const fields = try expectObject(value, diagnostic, "action");
    if (findField(fields, "cap")) |cap_value| {
        try rejectUnknownFields(fields, &.{ "cap", "set" }, diagnostic, "action");
        const set_value = try requireField(fields, "set", diagnostic, "action");
        const cap_name = try expectString(cap_value, diagnostic, "action cap");
        if (!validId(cap_name)) return diagnostic.fail(error.InvalidId, "action capability id '{s}' is invalid", .{cap_name});
        const parsed = try parseValue(arena, set_value, diagnostic, "action set value");
        if (references) |refs| _ = try validateCapabilityValue(refs, cap_name, parsed, true, diagnostic, what);
        _ = index;
        return .{ .set = .{ .cap = cap_name, .value = parsed } };
    }
    if (findField(fields, "scene")) |scene_value| {
        try rejectUnknownFields(fields, &.{"scene"}, diagnostic, "scene action");
        const scene_id = try expectString(scene_value, diagnostic, "scene id");
        if (!validId(scene_id)) return diagnostic.fail(error.InvalidId, "scene id '{s}' is invalid", .{scene_id});
        const refs = references orelse return .{ .scene = scene_id };
        const scene = refs.scene(scene_id) orelse
            return diagnostic.fail(error.UnknownScene, "unknown scene '{s}' in {s}", .{ scene_id, what });
        if (scene.steps.len == 0 or scene.steps.len > max_scene_steps) {
            return diagnostic.fail(error.InvalidValue, "scene '{s}' must contain 1..{d} steps", .{ scene_id, max_scene_steps });
        }
        for (scene.steps) |step| {
            const cap = refs.capability(step.cap) orelse
                return diagnostic.fail(error.UnknownCapability, "unknown capability '{s}' in scene '{s}'", .{ step.cap, scene_id });
            if (cap.descriptor.access == .read) {
                return diagnostic.fail(error.ReadOnlyCapability, "scene '{s}' targets read-only capability '{s}'", .{ scene_id, step.cap });
            }
            home.validateValue(cap.descriptor.kind, step.value) catch |err| {
                return diagnostic.fail(error.IncompatibleValue, "scene '{s}' value incompatible with '{s}': {t}", .{ scene_id, step.cap, err });
            };
        }
        return .{ .scene = try arena.dupe(u8, scene.id) };
    }
    if (findField(fields, "timer")) |timer_value| {
        try rejectUnknownFields(fields, &.{"timer"}, diagnostic, "timer action");
        if (!allow_timer) return diagnostic.fail(error.InvalidValue, "nested timer actions are not allowed in {s}", .{what});
        const timer_fields = try expectObject(timer_value, diagnostic, "timer action");
        try rejectUnknownFields(timer_fields, &.{ "name", "after_s", "then" }, diagnostic, "timer action");
        const name_value = try requireField(timer_fields, "name", diagnostic, "timer action");
        const name = try expectString(name_value, diagnostic, "timer name");
        if (!validId(name)) return diagnostic.fail(error.InvalidId, "timer name '{s}' is invalid", .{name});
        const after_value = try requireField(timer_fields, "after_s", diagnostic, "timer action");
        const after = try expectInteger(after_value, diagnostic, "timer after_s");
        if (after < 1 or after > @as(i64, @intCast(max_for_s))) {
            return diagnostic.fail(error.InvalidForSeconds, "timer after_s must be between 1 and {d} seconds", .{max_for_s});
        }
        const then_value = try requireField(timer_fields, "then", diagnostic, "timer action");
        const then_actions = try parseActions(arena, then_value, references, false, diagnostic, "timer then");
        return .{ .timer = .{ .name = try arena.dupe(u8, name), .after_s = @intCast(after), .then = then_actions } };
    }
    return diagnostic.fail(error.MissingField, "action requires cap, scene or timer", .{});
}

/// Validate the wire grammar without guessing the board's live inventory.
/// Only parseRule with concrete references can produce a bindable definition.
pub fn validateRuleSchema(arena: std.mem.Allocator, input: []const u8) ValidationError!void {
    var diagnostic = Diagnostic{};
    _ = try parseRuleDocument(arena, input, null, &diagnostic);
}

/// Parse and validate a strict v1 rule document. All returned slices are
/// allocated from `arena`.
pub fn parseRule(
    arena: std.mem.Allocator,
    input: []const u8,
    references: References,
    diagnostic: *Diagnostic,
) ValidationError!RuleDefinition {
    return parseRuleDocument(arena, input, references, diagnostic);
}

fn parseRuleDocument(
    arena: std.mem.Allocator,
    input: []const u8,
    references: ?References,
    diagnostic: *Diagnostic,
) ValidationError!RuleDefinition {
    diagnostic.reset();
    const root = try parseJson(arena, input, diagnostic);
    const fields = try expectObject(root, diagnostic, "rule");
    try rejectUnknownFields(fields, &.{ "v", "id", "when", "if", "then", "release" }, diagnostic, "rule");
    const version_value = try requireField(fields, "v", diagnostic, "rule");
    const version = try expectInteger(version_value, diagnostic, "v");
    if (version != 1) return diagnostic.fail(error.InvalidVersion, "unsupported rule version {d}; v must be 1", .{version});

    const id_value = try requireField(fields, "id", diagnostic, "rule");
    const id_text = try expectString(id_value, diagnostic, "id");
    if (!validId(id_text)) return diagnostic.fail(error.InvalidId, "rule id '{s}' is invalid", .{id_text});
    const id = try arena.dupe(u8, id_text);

    const when_value = try requireField(fields, "when", diagnostic, "rule");
    const when = try parseTrigger(arena, when_value, references, true, diagnostic, "when");

    var conditions: []const Condition = &.{};
    if (findField(fields, "if")) |if_value| {
        const items = try expectArray(if_value, diagnostic, "if");
        if (items.len == 0 or items.len > max_conditions) {
            return diagnostic.fail(error.TooManyConditions, "if must contain 1..{d} conditions", .{max_conditions});
        }
        var list: std.ArrayListUnmanaged(Condition) = .empty;
        for (items, 0..) |item, index| {
            try list.append(arena, try parseCondition(arena, item, references, diagnostic, index));
        }
        conditions = try list.toOwnedSlice(arena);
    }

    const then_value = try requireField(fields, "then", diagnostic, "rule");
    const actions = try parseActions(arena, then_value, references, true, diagnostic, "then");

    var release: ?Release = null;
    if (findField(fields, "release")) |release_value| {
        const release_fields = try expectObject(release_value, diagnostic, "release");
        try rejectUnknownFields(release_fields, &.{ "when", "then" }, diagnostic, "release");
        const release_when_value = try requireField(release_fields, "when", diagnostic, "release");
        const release_when = try parseTrigger(arena, release_when_value, references, false, diagnostic, "release.when");
        const release_then_value = try requireField(release_fields, "then", diagnostic, "release");
        const release_then = try parseActions(arena, release_then_value, references, false, diagnostic, "release.then");
        release = .{ .when = release_when, .then = release_then };
    }

    return .{
        .id = id,
        .when = when,
        .conditions = conditions,
        .actions = actions,
        .release = release,
    };
}

/// Validate a full rule registry snapshot: every rule parses against the
/// references and rule IDs are unique.
pub fn validateRuleSet(
    arena: std.mem.Allocator,
    inputs: []const []const u8,
    references: References,
    diagnostic: *Diagnostic,
) ValidationError!void {
    var seen = std.StringHashMap(void).init(arena);
    for (inputs) |input| {
        var local = Diagnostic{};
        _ = parseRule(arena, input, references, &local) catch |err| {
            diagnostic.* = local;
            return err;
        };
        const id = blk: {
            const root = try parseJson(arena, input, diagnostic);
            const fields = try expectObject(root, diagnostic, "rule");
            const id_value = try requireField(fields, "id", diagnostic, "rule");
            break :blk try expectString(id_value, diagnostic, "id");
        };
        const gop = seen.getOrPut(id) catch return error.OutOfMemory;
        if (gop.found_existing) {
            return diagnostic.fail(error.InvalidValue, "duplicate rule id '{s}' in rule set", .{id});
        }
    }
}

// ---------------------------------------------------------------------------
// Persistence port types matching storage.RuleRecord / TimerRecord / OverrideRecord.

pub const RestartBehavior = enum { skip_missed, fire_once, reschedule };

pub const RuleRecord = struct {
    id: []const u8,
    version: u64,
    definition_json: []const u8,
    owner: []const u8,
    enabled: bool = true,
    tombstoned: bool = false,
    updated_utc_ms: u64 = 0,
};

pub const TimerRecord = struct {
    id: []const u8,
    owner: []const u8,
    rule_id: ?[]const u8 = null,
    due_utc_ms: u64,
    restart_behavior: RestartBehavior = .skip_missed,
    target_revision: u64 = 0,
    definition_json: []const u8 = "{}",
    updated_utc_ms: u64 = 0,
};

pub const OverrideRecord = struct {
    id: []const u8,
    capability_id: home.PublicId,
    owner: []const u8,
    version: u64 = 0,
    target_revision: u64 = 0,
    definition_json: []const u8 = "{}",
    expires_utc_ms: ?u64 = null,
    updated_utc_ms: u64 = 0,
};

pub const PersistenceError = error{ StorageFailed, Unavailable, OutOfMemory };

pub const Persistence = struct {
    ptr: ?*anyopaque = null,
    put_rule_fn: ?*const fn (*anyopaque, *const RuleRecord) PersistenceError!void = null,
    put_timer_fn: ?*const fn (*anyopaque, *const TimerRecord) PersistenceError!void = null,
    remove_timer_fn: ?*const fn (*anyopaque, id: []const u8) PersistenceError!void = null,
    put_override_fn: ?*const fn (*anyopaque, *const OverrideRecord) PersistenceError!void = null,
    remove_override_fn: ?*const fn (*anyopaque, id: []const u8) PersistenceError!void = null,

    pub fn putRule(self: Persistence, record: *const RuleRecord) PersistenceError!void {
        const function = self.put_rule_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return function(ptr, record);
    }

    pub fn putTimer(self: Persistence, record: *const TimerRecord) PersistenceError!void {
        const function = self.put_timer_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return function(ptr, record);
    }

    pub fn removeTimer(self: Persistence, id: []const u8) PersistenceError!void {
        const function = self.remove_timer_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return function(ptr, id);
    }

    pub fn putOverride(self: Persistence, record: *const OverrideRecord) PersistenceError!void {
        const function = self.put_override_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return function(ptr, record);
    }

    pub fn removeOverride(self: Persistence, id: []const u8) PersistenceError!void {
        const function = self.remove_override_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return function(ptr, id);
    }
};

// ---------------------------------------------------------------------------
// Decision records, action results and explanation.

pub const ActionKind = enum { set, scene, scene_step, timer };

pub const ActionStatus = enum {
    accepted,
    rejected,
    skipped_override,
    skipped_condition,
    skipped_not_owned,
    skipped_stale,
    skipped_loop,
    scheduled,
    cancelled,
    not_fired,
};

pub const ActionResult = struct {
    action_index: u16 = 0,
    kind: ActionKind = .set,
    scene_step_index: ?u8 = null,
    cap: [max_id_len]u8 = @splat(0),
    cap_len: u8 = 0,
    scene: [max_id_len]u8 = @splat(0),
    scene_len: u8 = 0,
    timer_name: [max_id_len]u8 = @splat(0),
    timer_name_len: u8 = 0,
    command_id: ?[16]u8 = null,
    command_status: ?core.CommandStatus = null,
    policy_reason: core.Reason = .none,
    status: ActionStatus = .accepted,
    value: ?core.OwnedValue = null,

    pub fn capText(self: *const ActionResult) []const u8 {
        return self.cap[0..self.cap_len];
    }

    pub fn sceneText(self: *const ActionResult) []const u8 {
        return self.scene[0..self.scene_len];
    }

    pub fn timerNameText(self: *const ActionResult) []const u8 {
        return self.timer_name[0..self.timer_name_len];
    }

    fn setCap(self: *ActionResult, text: []const u8) void {
        const len = @min(text.len, self.cap.len);
        @memcpy(self.cap[0..len], text[0..len]);
        self.cap_len = @intCast(len);
    }

    fn setScene(self: *ActionResult, text: []const u8) void {
        const len = @min(text.len, self.scene.len);
        @memcpy(self.scene[0..len], text[0..len]);
        self.scene_len = @intCast(len);
    }

    fn setTimerName(self: *ActionResult, text: []const u8) void {
        const len = @min(text.len, self.timer_name.len);
        @memcpy(self.timer_name[0..len], text[0..len]);
        self.timer_name_len = @intCast(len);
    }
};

pub const DecisionKind = enum { edge, elapsed, schedule, release, timer_action };

pub const DecisionOutcome = enum {
    fired,
    condition_false,
    stale_input,
    loop_rejected,
    skipped_not_owned,
    skipped_missed,
    persistence_failed,
};

pub const DecisionRecord = struct {
    decision_id: u64 = 0,
    event_id: u64 = 0,
    rule_id: [max_id_len]u8 = @splat(0),
    rule_id_len: u8 = 0,
    rule_numeric_id: u64 = 0,
    kind: DecisionKind = .edge,
    trigger_capability: home.PublicId = home.PublicId.nil(),
    trigger_capability_name: [max_id_len]u8 = @splat(0),
    trigger_capability_name_len: u8 = 0,
    trigger_value: ?core.OwnedValue = null,
    trigger_quality: home.Quality = .unknown,
    trigger_source: home.Source = .unknown,
    trigger_revision: u64 = 0,
    observed_utc_ms: u64 = 0,
    evaluated_utc_ms: u64 = 0,
    evaluated_mono_ms: u64 = 0,
    cause_id: u64 = 0,
    cause_chain: core.timers.CauseChain = .{},
    correlation_id: [16]u8 = @splat(0),
    conditions_met: bool = false,
    outcome: DecisionOutcome = .condition_false,
    action_results: []ActionResult = &.{},

    pub fn ruleIdText(self: *const DecisionRecord) []const u8 {
        return self.rule_id[0..self.rule_id_len];
    }

    pub fn triggerNameText(self: *const DecisionRecord) []const u8 {
        return self.trigger_capability_name[0..self.trigger_capability_name_len];
    }

    fn setRuleId(self: *DecisionRecord, text: []const u8) void {
        const len = @min(text.len, self.rule_id.len);
        @memcpy(self.rule_id[0..len], text[0..len]);
        self.rule_id_len = @intCast(len);
    }

    fn setTriggerName(self: *DecisionRecord, text: []const u8) void {
        const len = @min(text.len, self.trigger_capability_name.len);
        @memcpy(self.trigger_capability_name[0..len], text[0..len]);
        self.trigger_capability_name_len = @intCast(len);
    }
};

pub const DecisionSink = struct {
    ptr: ?*anyopaque = null,
    record_fn: ?*const fn (?*anyopaque, *const DecisionRecord) void = null,

    pub fn record(self: DecisionSink, decision: *const DecisionRecord) void {
        const function = self.record_fn orelse return;
        function(self.ptr, decision);
    }
};

fn randomCommandNonce() error{EntropyUnavailable}!u128 {
    const linux = std.os.linux;
    var bytes: [16]u8 = undefined;
    var filled: usize = 0;
    while (filled < bytes.len) {
        const rc = linux.getrandom(bytes[filled..].ptr, bytes.len - filled, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.EntropyUnavailable;
                filled += rc;
            },
            .INTR => continue,
            else => return error.EntropyUnavailable,
        }
    }
    return std.mem.readInt(u128, &bytes, .big);
}

pub const Ports = struct {
    persistence: Persistence = .{},
    decisions: DecisionSink = .{},
    command_nonce_fn: *const fn () error{EntropyUnavailable}!u128 = randomCommandNonce,
};

pub const Config = struct {
    max_rules: usize = 256,
    max_decisions: usize = 128,
    max_cause_depth: usize = core.timers.CauseChain.max_depth,
    max_scene_steps: usize = max_scene_steps,
    max_results_per_decision: usize = 256,
    action_deadline_ms: u64 = 5_000,
    cause_link_window_ms: u64 = 10_000,
    max_action_causes: usize = 256,
};

pub const SaveError = ValidationError || error{
    Conflict,
    NotAttached,
    TooManyRules,
    PersistenceFailed,
};

pub const RemoveError = error{
    UnknownRule,
    Conflict,
    NotAttached,
    PersistenceFailed,
    OutOfMemory,
};

pub const OverrideError = error{ PersistenceFailed, OutOfMemory };

pub const RuleId = [16]u8;

/// Command principal identifier used by rule-initiated commands.
pub fn rulePrincipalId(rule_id: []const u8) RuleId {
    return deriveRuleIds(rule_id).bytes;
}

// ---------------------------------------------------------------------------
// Compiled rule bindings.

const BoundCap = struct {
    name: []const u8,
    id: home.PublicId,
    kind: home.Kind,
    access: home.Access,
};

const BoundWhen = union(enum) {
    edge: struct {
        cap: BoundCap,
        op: EdgeOp,
        value: home.Value,
    },
    elapsed: struct {
        cap: BoundCap,
        op: EdgeOp,
        value: home.Value,
        for_s: u64,
    },
    schedule: Schedule,
};

const BoundCondition = union(enum) {
    compare: struct {
        cap: BoundCap,
        op: CompareOp,
        value: home.Value,
    },
    window: TimeWindow,
};

const BoundSet = struct {
    cap: BoundCap,
    value: home.Value,
};

const BoundTimer = struct {
    name: []const u8,
    after_s: u64,
    then: []const BoundAction,
};

const BoundAction = union(enum) {
    set: BoundSet,
    scene: struct {
        id: []const u8,
        steps: []const BoundSet,
    },
    timer: BoundTimer,
};

const BoundRelease = struct {
    when: BoundWhen,
    then: []const BoundAction,
};

const BoundRule = struct {
    id: []const u8,
    when: BoundWhen,
    conditions: []const BoundCondition,
    actions: []const BoundAction,
    release: ?BoundRelease,
};

fn bindCap(arena: std.mem.Allocator, references: References, name: []const u8) !BoundCap {
    const cap = references.capability(name).?;
    return .{
        .name = try arena.dupe(u8, cap.id),
        .id = cap.capability,
        .kind = cap.descriptor.kind,
        .access = cap.descriptor.access,
    };
}

fn copyValueArena(arena: std.mem.Allocator, value: home.Value) !home.Value {
    return switch (value) {
        .symbol => |symbol| .{ .symbol = try arena.dupe(u8, symbol) },
        else => value,
    };
}

fn bindWhen(arena: std.mem.Allocator, trigger: Trigger, references: References) !BoundWhen {
    return switch (trigger) {
        .edge => |edge| .{ .edge = .{
            .cap = try bindCap(arena, references, edge.cap),
            .op = edge.op,
            .value = edge.value,
        } },
        .elapsed => |elapsed| .{ .elapsed = .{
            .cap = try bindCap(arena, references, elapsed.cap),
            .op = elapsed.op,
            .value = elapsed.value,
            .for_s = elapsed.for_s,
        } },
        .schedule => |schedule| .{ .schedule = schedule },
    };
}

fn bindConditions(arena: std.mem.Allocator, conditions: []const Condition, references: References) ![]const BoundCondition {
    if (conditions.len == 0) return &.{};
    const bound = try arena.alloc(BoundCondition, conditions.len);
    for (conditions, 0..) |condition, index| {
        bound[index] = switch (condition) {
            .compare => |compare| .{ .compare = .{
                .cap = try bindCap(arena, references, compare.cap),
                .op = compare.op,
                .value = compare.value,
            } },
            .window => |window| .{ .window = window },
        };
    }
    return bound;
}

fn bindActions(arena: std.mem.Allocator, actions: []const Action, references: References) ![]const BoundAction {
    const bound = try arena.alloc(BoundAction, actions.len);
    for (actions, 0..) |action, index| {
        bound[index] = switch (action) {
            .set => |set| .{ .set = .{ .cap = try bindCap(arena, references, set.cap), .value = set.value } },
            .scene => |scene_id| blk: {
                const scene = references.scene(scene_id).?;
                const steps = try arena.alloc(BoundSet, scene.steps.len);
                for (scene.steps, 0..) |step, step_index| {
                    steps[step_index] = .{
                        .cap = try bindCap(arena, references, step.cap),
                        .value = try copyValueArena(arena, step.value),
                    };
                }
                break :blk .{ .scene = .{
                    .id = try arena.dupe(u8, scene_id),
                    .steps = steps,
                } };
            },
            .timer => |timer_def| .{ .timer = .{
                .name = timer_def.name,
                .after_s = timer_def.after_s,
                .then = try bindActions(arena, timer_def.then, references),
            } },
        };
    }
    return bound;
}

fn bindRule(arena: std.mem.Allocator, def: RuleDefinition, references: References) !BoundRule {
    var release: ?BoundRelease = null;
    if (def.release) |rel| {
        release = .{
            .when = try bindWhen(arena, rel.when, references),
            .then = try bindActions(arena, rel.then, references),
        };
    }
    return .{
        .id = def.id,
        .when = try bindWhen(arena, def.when, references),
        .conditions = try bindConditions(arena, def.conditions, references),
        .actions = try bindActions(arena, def.actions, references),
        .release = release,
    };
}

const RuleSlot = struct {
    arena: std.heap.ArenaAllocator,
    bound: BoundRule,
    definition_json: []const u8,
    version: u64,
    owner: [max_id_len]u8 = @splat(0),
    owner_len: u8 = 0,
    enabled: bool = true,
    tombstoned: bool = false,
    numeric_id: u64 = 0,
    id_bytes: RuleId = @splat(0),
    baseline: std.AutoHashMapUnmanaged(u128, home.Value) = .empty,
    last_schedule_key: u64 = 0,
    schedule_primed: bool = false,
    main_elapsed_fired: bool = false,
    release_elapsed_fired: bool = false,

    fn ownerText(self: *const RuleSlot) []const u8 {
        return self.owner[0..self.owner_len];
    }
};

const Path = struct {
    ids: [8]u64 = @splat(0),
    len: u8 = 0,

    fn contains(self: Path, id: u64) bool {
        var index: usize = 0;
        while (index < self.len) : (index += 1) {
            if (self.ids[index] == id) return true;
        }
        return false;
    }

    fn append(self: Path, id: u64, limit: usize) ?Path {
        if (self.contains(id)) return null;
        if (self.len >= limit or self.len >= self.ids.len) return null;
        var out = self;
        out.ids[out.len] = id;
        out.len += 1;
        return out;
    }
};

const ActionCause = struct {
    capability: home.PublicId,
    value: core.OwnedValue,
    path: Path,
    cause_chain: core.timers.CauseChain,
    cause_id: u64,
    correlation_id: [16]u8,
    mono_ms: u64,
};

const ActiveOverride = struct {
    capability_id: home.PublicId,
    expires_utc_ms: ?u64 = null,
    id: [max_id_len]u8 = @splat(0),
    id_len: u8 = 0,

    fn idText(self: *const ActiveOverride) []const u8 {
        return self.id[0..self.id_len];
    }
};

const TimerKind = enum { elapsed, release, action_timer };

const TimerSlot = struct {
    rules: *RuleEngine,
    engine: *core.Engine,
    rule: *RuleSlot,
    kind: TimerKind,
    service_id: core.timers.TimerId = 0,
    target: home.PublicId = home.PublicId.nil(),
    name: [max_id_len]u8 = @splat(0),
    name_len: u8 = 0,
    then_actions: []const BoundAction = &.{},
    trigger_capability: home.PublicId = home.PublicId.nil(),
    trigger_capability_name: [max_id_len]u8 = @splat(0),
    trigger_capability_name_len: u8 = 0,
    expected_value: home.Value = .{ .trigger = {} },
    display_value: ?core.OwnedValue = null,
    trigger_quality: home.Quality = .unknown,
    trigger_source: home.Source = .unknown,
    trigger_revision: u64 = 0,
    observed_utc_ms: u64 = 0,
    path: Path = .{},
    cause_id: u64 = 0,
    cause_chain: core.timers.CauseChain = .{},
    correlation_id: [16]u8 = @splat(0),

    fn nameText(self: *const TimerSlot) []const u8 {
        return self.name[0..self.name_len];
    }

    fn triggerNameText(self: *const TimerSlot) []const u8 {
        return self.trigger_capability_name[0..self.trigger_capability_name_len];
    }
};

const CheckResult = enum { ok, condition_false, stale_input, not_owned, persistence_failed };

fn isFreshQuality(quality: home.Quality) bool {
    return quality == .confirmed or quality == .estimated;
}

fn valueEqual(a: home.Value, b: home.Value) bool {
    if (std.meta.activeTag(a) != std.meta.activeTag(b)) return false;
    return switch (a) {
        .boolean => |value| value == b.boolean,
        .integer => |value| value == b.integer,
        .symbol => |value| std.mem.eql(u8, value, b.symbol),
        .rgb => |value| std.mem.eql(u8, &value, &b.rgb),
        .trigger => true,
    };
}

fn compareValues(op: CompareOp, actual: home.Value, expected: home.Value) bool {
    switch (op) {
        .equals => return valueEqual(actual, expected),
        .lt, .lte, .gt, .gte => {
            if (actual != .integer or expected != .integer) return false;
            const left = actual.integer;
            const right = expected.integer;
            return switch (op) {
                .lt => left < right,
                .lte => left <= right,
                .gt => left > right,
                .gte => left >= right,
                .equals => unreachable,
            };
        },
    }
}

fn idKey(id: home.PublicId) u128 {
    return @bitCast(id.bytes);
}

fn fnv1a64(data: []const u8) u64 {
    var hash: u64 = 0xcbf29ce484222325;
    for (data) |byte| {
        hash ^= byte;
        hash = hash *% 0x100000001b3;
    }
    return if (hash == 0) 1 else hash;
}

fn deriveRuleIds(id: []const u8) struct { numeric: u64, bytes: RuleId } {
    const first = fnv1a64(id);
    var second_input: [max_id_len + 4]u8 = undefined;
    const copy_len = @min(id.len, max_id_len);
    @memcpy(second_input[0..copy_len], id[0..copy_len]);
    @memcpy(second_input[copy_len .. copy_len + 4], "hook");
    const second = fnv1a64(second_input[0 .. copy_len + 4]);
    var bytes: RuleId = undefined;
    std.mem.writeInt(u64, bytes[0..8], first, .big);
    std.mem.writeInt(u64, bytes[8..16], second, .big);
    return .{ .numeric = first, .bytes = bytes };
}

const hook_rule_id: RuleId = @bitCast([2]u64{
    0x686f6d65_72756c65, // "home" + "rule"
    0x656e6769_6e6500, // "engine\0"
});

var empty_results_storage: [0]ActionResult = .{};

fn emptyResultsSlice() []ActionResult {
    return empty_results_storage[0..];
}

pub const RuleEngine = struct {
    allocator: std.mem.Allocator,
    config: Config,
    ports: Ports,
    attached: ?*core.Engine = null,
    rules: std.ArrayListUnmanaged(*RuleSlot) = .empty,
    trigger_index: std.AutoHashMapUnmanaged(u128, std.ArrayListUnmanaged(*RuleSlot)) = .empty,
    hook_capabilities: std.AutoHashMapUnmanaged(u128, void) = .empty,
    timer_slots: std.ArrayListUnmanaged(*TimerSlot) = .empty,
    ownership: core.timers.ReleaseOwnership,
    manual_seen: std.AutoHashMapUnmanaged([32]u8, void) = .empty,
    overrides: std.AutoHashMapUnmanaged(u128, ActiveOverride) = .empty,
    decisions: std.ArrayListUnmanaged(DecisionRecord) = .empty,
    action_causes: std.ArrayListUnmanaged(ActionCause) = .empty,
    next_decision_id: u64 = 1,
    next_cause_id: u64 = 1,
    command_sequence: u128 = undefined,

    pub fn init(allocator: std.mem.Allocator, config: Config, ports: Ports) RuleEngine {
        return .{
            .allocator = allocator,
            .config = config,
            .ports = ports,
            .ownership = core.timers.ReleaseOwnership.init(allocator),
        };
    }

    pub fn deinit(self: *RuleEngine) void {
        if (self.attached) |engine| {
            engine.policy.override_check = null;
            for (self.rules.items) |rule| {
                _ = engine.timers.cancelByRule(rule.numeric_id);
            }
        }
        for (self.timer_slots.items) |slot| {
            self.allocator.destroy(slot);
        }
        self.timer_slots.deinit(self.allocator);
        for (self.rules.items) |rule| {
            self.destroySlot(rule);
        }
        self.rules.deinit(self.allocator);
        var index_it = self.trigger_index.iterator();
        while (index_it.next()) |entry| entry.value_ptr.deinit(self.allocator);
        self.trigger_index.deinit(self.allocator);
        self.hook_capabilities.deinit(self.allocator);
        self.ownership.deinit();
        self.manual_seen.deinit(self.allocator);
        self.overrides.deinit(self.allocator);
        for (self.decisions.items) |*decision| {
            if (decision.action_results.len != 0) self.allocator.free(decision.action_results);
        }
        self.decisions.deinit(self.allocator);
        self.action_causes.deinit(self.allocator);
    }

    fn destroySlot(self: *RuleEngine, slot: *RuleSlot) void {
        slot.baseline.deinit(self.allocator);
        slot.arena.deinit();
        self.allocator.destroy(slot);
    }

    fn nextCauseId(self: *RuleEngine) u64 {
        const id = self.next_cause_id;
        self.next_cause_id +%= 1;
        if (self.next_cause_id == 0) self.next_cause_id = 1;
        return id;
    }

    fn nextEventId(self: *RuleEngine) u64 {
        const id = self.next_decision_id;
        self.next_decision_id +%= 1;
        if (self.next_decision_id == 0) self.next_decision_id = 1;
        return id;
    }

    fn nextCommandId(self: *RuleEngine) [16]u8 {
        self.command_sequence +%= 1;
        if (self.command_sequence == 0) self.command_sequence = 1;
        var out: [16]u8 = undefined;
        std.mem.writeInt(u128, &out, self.command_sequence, .big);
        return out;
    }

    fn makeCorrelation(self: *RuleEngine, cause_id: u64, rule_numeric_id: u64) [16]u8 {
        var out: [16]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], cause_id, .big);
        std.mem.writeInt(u64, out[8..16], rule_numeric_id ^ 0x9e3779b97f4a7c15, .big);
        _ = self;
        return out;
    }

    fn appendCoreCause(chain: core.timers.CauseChain, cause_id: u64, limit: usize) ?core.timers.CauseChain {
        if (chain.contains(cause_id)) return null;
        if (chain.len >= limit or chain.len >= core.timers.CauseChain.max_depth) return null;
        var out = chain;
        out.ids[out.len] = cause_id;
        out.len += 1;
        return out;
    }

    fn appendFmt(list: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, comptime format: []const u8, args: anytype) !void {
        var buffer: [512]u8 = undefined;
        const text = std.fmt.bufPrint(&buffer, format, args) catch return error.OutOfMemory;
        try list.appendSlice(allocator, text);
    }

    // -----------------------------------------------------------------------
    // Attach and hooks.

    fn overrideActive(ptr: *anyopaque, capability_id: home.PublicId, now: home.Clock) bool {
        const self: *RuleEngine = @ptrCast(@alignCast(ptr));
        return self.isOverridden(capability_id, now);
    }

    pub fn attach(self: *RuleEngine, engine: *core.Engine) !void {
        // The rule principal survives restart, as do the previous boot's dedup
        // records. Start the engine-wide counter at a fresh random offset.
        if (self.attached == null) self.command_sequence = try self.ports.command_nonce_fn();
        self.attached = engine;
        engine.policy.override_check = .{ .ptr = self, .active = overrideActive };
        for (self.rules.items) |rule| {
            try self.registerRuleHooks(engine, rule);
            self.primeBaselines(engine, rule);
            self.primeSchedule(engine, rule);
        }
    }

    fn triggerCapabilities(rule: *const RuleSlot) [3]?home.PublicId {
        var out: [3]?home.PublicId = .{ null, null, null };
        switch (rule.bound.when) {
            .edge => |edge| out[0] = edge.cap.id,
            .elapsed => |elapsed| out[0] = elapsed.cap.id,
            .schedule => {},
        }
        if (rule.bound.release) |release| {
            switch (release.when) {
                .edge => |edge| out[1] = edge.cap.id,
                .elapsed => |elapsed| out[1] = elapsed.cap.id,
                .schedule => {},
            }
        }
        return out;
    }

    fn registerRuleHooks(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot) !void {
        const caps = triggerCapabilities(rule);
        for (caps) |maybe_cap| {
            const cap = maybe_cap orelse continue;
            const key = idKey(cap);
            if (self.hook_capabilities.contains(key)) continue;
            try engine.registerRule(hook_rule_id, &.{cap}, coreRuleHook, self);
            try self.hook_capabilities.put(self.allocator, key, {});
        }
    }

    fn coreRuleHook(ctx: ?*anyopaque, invocation: *const core.RuleInvocation) void {
        const self: *RuleEngine = @ptrCast(@alignCast(ctx orelse return));
        const engine = self.attached orelse return;
        self.processObservation(
            engine,
            invocation.trigger,
            invocation.value,
            invocation.quality,
            invocation.source,
            invocation.revision,
            invocation.observed_utc_ms,
        );
    }

    fn primeBaselines(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot) void {
        const caps = triggerCapabilities(rule);
        for (caps) |maybe_cap| {
            const cap_id = maybe_cap orelse continue;
            const capability = engine.state.capabilityById(cap_id) orelse continue;
            if (capability.state.reported) |reported| {
                rule.baseline.put(self.allocator, idKey(cap_id), reported) catch {};
            }
        }
    }

    fn primeSchedule(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot) void {
        self.primeScheduleAt(engine.clock, rule);
    }

    fn primeScheduleAt(self: *RuleEngine, clock: home.Clock, rule: *RuleSlot) void {
        _ = self;
        switch (rule.bound.when) {
            .schedule => |schedule| {
                if (time.latestOccurrence(schedule.minute_of_day, schedule.days_mask, clock.utc_ms)) |occurrence| {
                    rule.last_schedule_key = occurrence.key;
                } else {
                    rule.last_schedule_key = 0;
                }
                rule.schedule_primed = true;
            },
            else => {
                rule.schedule_primed = true;
            },
        }
    }

    /// Prime schedules and trigger baselines without firing missed actions.
    pub fn start(self: *RuleEngine, engine: *core.Engine, now: ?home.Clock) void {
        const clock_value = now orelse engine.clock;
        for (self.rules.items) |rule| {
            self.primeScheduleAt(clock_value, rule);
            self.primeBaselines(engine, rule);
        }
    }

    // -----------------------------------------------------------------------
    // Save, remove, overrides.

    pub fn isTriggerCapability(self: *const RuleEngine, capability_id: home.PublicId) bool {
        return self.trigger_index.contains(idKey(capability_id));
    }

    /// Borrow the active definition and its revision until the next mutation.
    pub fn ruleAt(self: *const RuleEngine, index: usize) ?RuleRecord {
        if (index >= self.rules.items.len) return null;
        const rule = self.rules.items[index];
        return .{
            .id = rule.bound.id,
            .version = rule.version,
            .definition_json = rule.definition_json,
            .owner = rule.ownerText(),
            .enabled = rule.enabled,
            .tombstoned = rule.tombstoned,
        };
    }

    pub fn hasRule(self: *const RuleEngine, id: []const u8) bool {
        for (self.rules.items) |rule| {
            if (std.mem.eql(u8, rule.bound.id, id)) return true;
        }
        return false;
    }

    fn findRule(self: *RuleEngine, id: []const u8) ?*RuleSlot {
        for (self.rules.items) |rule| {
            if (std.mem.eql(u8, rule.bound.id, id)) return rule;
        }
        return null;
    }

    fn validateBoundCap(self: *RuleEngine, engine: *core.Engine, cap: BoundCap, diagnostic: *Diagnostic) ValidationError!void {
        _ = self;
        const capability = engine.state.capabilityById(cap.id) orelse
            return diagnostic.fail(error.UnknownCapability, "capability '{s}' is not registered in the state store", .{cap.name});
        if (capability.descriptor.kind != cap.kind) {
            return diagnostic.fail(error.IncompatibleValue, "capability '{s}' kind changed since reference resolution", .{cap.name});
        }
    }

    fn validateBoundActions(self: *RuleEngine, engine: *core.Engine, actions: []const BoundAction, diagnostic: *Diagnostic) ValidationError!void {
        for (actions) |action| {
            switch (action) {
                .set => |set| try self.validateBoundCap(engine, set.cap, diagnostic),
                .scene => |scene| {
                    for (scene.steps) |step| try self.validateBoundCap(engine, step.cap, diagnostic);
                },
                .timer => |timer_def| try self.validateBoundActions(engine, timer_def.then, diagnostic),
            }
        }
    }

    fn validateBoundAgainstState(self: *RuleEngine, engine: *core.Engine, bound: *const BoundRule, diagnostic: *Diagnostic) ValidationError!void {
        switch (bound.when) {
            .edge => |edge| try self.validateBoundCap(engine, edge.cap, diagnostic),
            .elapsed => |elapsed| try self.validateBoundCap(engine, elapsed.cap, diagnostic),
            .schedule => {},
        }
        for (bound.conditions) |condition| {
            switch (condition) {
                .compare => |compare| try self.validateBoundCap(engine, compare.cap, diagnostic),
                .window => {},
            }
        }
        try self.validateBoundActions(engine, bound.actions, diagnostic);
        if (bound.release) |release| {
            switch (release.when) {
                .edge => |edge| try self.validateBoundCap(engine, edge.cap, diagnostic),
                .elapsed => |elapsed| try self.validateBoundCap(engine, elapsed.cap, diagnostic),
                .schedule => {},
            }
            try self.validateBoundActions(engine, release.then, diagnostic);
        }
    }

    fn rebuildIndex(self: *RuleEngine) !void {
        var iterator = self.trigger_index.iterator();
        while (iterator.next()) |entry| entry.value_ptr.deinit(self.allocator);
        self.trigger_index.clearRetainingCapacity();
        for (self.rules.items) |rule| {
            const caps = triggerCapabilities(rule);
            for (caps) |maybe_cap| {
                const cap = maybe_cap orelse continue;
                const key = idKey(cap);
                const gop = try self.trigger_index.getOrPut(self.allocator, key);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                var duplicate = false;
                for (gop.value_ptr.items) |existing| {
                    if (existing == rule) {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate) try gop.value_ptr.append(self.allocator, rule);
            }
        }
    }

    fn cancelRuleTimers(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot) PersistenceError!void {
        var index: usize = 0;
        while (index < self.timer_slots.items.len) {
            const slot = self.timer_slots.items[index];
            if (slot.rule == rule) {
                try self.cancelTimerSlot(engine, slot);
                continue;
            }
            index += 1;
        }
    }

    fn clearRuleOwnership(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot) void {
        var targets: std.ArrayListUnmanaged(home.PublicId) = .empty;
        defer targets.deinit(self.allocator);
        self.collectActionTargets(rule.bound.actions, &targets) catch {};
        for (targets.items) |target| {
            _ = self.ownership.onManualIntervention(&engine.timers, target);
        }
    }

    fn collectActionTargets(self: *RuleEngine, actions: []const BoundAction, out: *std.ArrayListUnmanaged(home.PublicId)) !void {
        for (actions) |action| {
            switch (action) {
                .set => |set| try self.appendUniqueTarget(out, set.cap.id),
                .scene => |scene| {
                    for (scene.steps) |step| try self.appendUniqueTarget(out, step.cap.id);
                },
                .timer => |timer_def| try self.collectActionTargets(timer_def.then, out),
            }
        }
    }

    fn appendUniqueTarget(self: *RuleEngine, out: *std.ArrayListUnmanaged(home.PublicId), target: home.PublicId) !void {
        for (out.items) |existing| {
            if (existing.eql(target)) return;
        }
        try out.append(self.allocator, target);
    }

    pub fn saveRule(
        self: *RuleEngine,
        json: []const u8,
        references: References,
        owner: []const u8,
        expected_version: ?u64,
        now: home.Clock,
        diagnostic: *Diagnostic,
    ) SaveError!u64 {
        const engine = self.attached orelse {
            diagnostic.setMessage("rule engine is not attached to the core engine", .{});
            return error.NotAttached;
        };
        diagnostic.reset();
        if (owner.len == 0 or owner.len > max_id_len) {
            diagnostic.setMessage("rule owner must be a non-empty bounded identifier (1..{d} bytes)", .{max_id_len});
            return error.InvalidValue;
        }

        const slot = try self.allocator.create(RuleSlot);
        slot.* = .{
            .arena = std.heap.ArenaAllocator.init(self.allocator),
            .bound = undefined,
            .definition_json = &.{},
            .version = 1,
        };
        var keep_slot = false;
        defer if (!keep_slot) self.destroySlot(slot);

        const arena = slot.arena.allocator();
        const def = parseRule(arena, json, references, diagnostic) catch |err| return err;
        slot.bound = try bindRule(arena, def, references);
        try self.validateBoundAgainstState(engine, &slot.bound, diagnostic);
        slot.definition_json = try arena.dupe(u8, json);
        const ids = deriveRuleIds(slot.bound.id);
        slot.numeric_id = ids.numeric;
        slot.id_bytes = ids.bytes;
        @memcpy(slot.owner[0..owner.len], owner);
        slot.owner_len = @intCast(owner.len);

        const existing = self.findRule(slot.bound.id);
        if (existing) |old| {
            if (expected_version == null or expected_version.? != old.version) {
                diagnostic.setMessage(
                    "rule '{s}' version conflict: expected {d}, stored {d}",
                    .{ slot.bound.id, expected_version orelse 0, old.version },
                );
                return error.Conflict;
            }
            slot.version = old.version + 1;
        } else {
            if (expected_version != null and expected_version.? != 0) {
                diagnostic.setMessage("rule '{s}' does not exist at version {d}", .{ slot.bound.id, expected_version.? });
                return error.Conflict;
            }
            if (self.rules.items.len >= self.config.max_rules) {
                diagnostic.setMessage("rule registry is full ({d} rules)", .{self.config.max_rules});
                return error.TooManyRules;
            }
        }

        const record = RuleRecord{
            .id = slot.bound.id,
            .version = slot.version,
            .definition_json = slot.definition_json,
            .owner = slot.ownerText(),
            .enabled = slot.enabled,
            .tombstoned = false,
            .updated_utc_ms = now.utc_ms,
        };
        if (existing) |old| self.cancelRuleTimers(engine, old) catch {
            diagnostic.setMessage("timers for rule '{s}' could not be retired", .{slot.bound.id});
            return error.PersistenceFailed;
        };
        self.ports.persistence.putRule(&record) catch {
            diagnostic.setMessage("rule '{s}' could not be persisted", .{slot.bound.id});
            return error.PersistenceFailed;
        };

        if (existing) |old| {
            self.clearRuleOwnership(engine, old);
            var replaced = false;
            for (self.rules.items) |*item| {
                if (item.* == old) {
                    item.* = slot;
                    replaced = true;
                    break;
                }
            }
            if (!replaced) try self.rules.append(self.allocator, slot);
            self.destroySlot(old);
        } else {
            try self.rules.append(self.allocator, slot);
        }
        keep_slot = true;
        try self.rebuildIndex();
        try self.registerRuleHooks(engine, slot);
        self.primeBaselines(engine, slot);
        self.primeSchedule(engine, slot);
        return slot.version;
    }

    /// Restore a persisted rule without rewriting its stored version or row.
    /// Used at boot after the rule table snapshot has been loaded.
    pub fn restoreRule(
        self: *RuleEngine,
        json: []const u8,
        references: References,
        owner: []const u8,
        version: u64,
        now: home.Clock,
        diagnostic: *Diagnostic,
    ) SaveError!void {
        _ = now;
        const engine = self.attached orelse {
            diagnostic.setMessage("rule engine is not attached to the core engine", .{});
            return error.NotAttached;
        };
        if (owner.len == 0 or owner.len > max_id_len) {
            diagnostic.setMessage("rule owner must be a non-empty bounded identifier (1..{d} bytes)", .{max_id_len});
            return error.InvalidValue;
        }
        diagnostic.reset();
        const slot = try self.allocator.create(RuleSlot);
        slot.* = .{
            .arena = std.heap.ArenaAllocator.init(self.allocator),
            .bound = undefined,
            .definition_json = &.{},
            .version = version,
        };
        var keep_slot = false;
        defer if (!keep_slot) self.destroySlot(slot);

        const arena = slot.arena.allocator();
        const def = parseRule(arena, json, references, diagnostic) catch |err| return err;
        slot.bound = try bindRule(arena, def, references);
        try self.validateBoundAgainstState(engine, &slot.bound, diagnostic);
        slot.definition_json = try arena.dupe(u8, json);
        const ids = deriveRuleIds(slot.bound.id);
        slot.numeric_id = ids.numeric;
        slot.id_bytes = ids.bytes;
        @memcpy(slot.owner[0..owner.len], owner);
        slot.owner_len = @intCast(owner.len);
        if (self.findRule(slot.bound.id) != null) {
            diagnostic.setMessage("duplicate rule id '{s}' during restore", .{slot.bound.id});
            return error.Conflict;
        }
        if (self.rules.items.len >= self.config.max_rules) {
            diagnostic.setMessage("rule registry is full ({d} rules)", .{self.config.max_rules});
            return error.TooManyRules;
        }
        try self.rules.append(self.allocator, slot);
        keep_slot = true;
        try self.rebuildIndex();
        try self.registerRuleHooks(engine, slot);
        self.primeBaselines(engine, slot);
        self.primeSchedule(engine, slot);
    }

    pub fn removeRule(
        self: *RuleEngine,
        rule_id: []const u8,
        expected_version: ?u64,
        now: home.Clock,
        diagnostic: *Diagnostic,
    ) RemoveError!void {
        const engine = self.attached orelse {
            diagnostic.setMessage("rule engine is not attached to the core engine", .{});
            return error.NotAttached;
        };
        const rule = self.findRule(rule_id) orelse {
            diagnostic.setMessage("unknown rule '{s}'", .{rule_id});
            return error.UnknownRule;
        };
        if (expected_version == null or expected_version.? != rule.version) {
            diagnostic.setMessage(
                "rule '{s}' version conflict: expected {d}, stored {d}",
                .{ rule_id, expected_version orelse 0, rule.version },
            );
            return error.Conflict;
        }
        const new_version = rule.version + 1;
        const record = RuleRecord{
            .id = rule.bound.id,
            .version = new_version,
            .definition_json = rule.definition_json,
            .owner = rule.ownerText(),
            .enabled = false,
            .tombstoned = true,
            .updated_utc_ms = now.utc_ms,
        };
        self.cancelRuleTimers(engine, rule) catch {
            diagnostic.setMessage("timers for rule '{s}' could not be retired", .{rule_id});
            return error.PersistenceFailed;
        };
        self.ports.persistence.putRule(&record) catch {
            diagnostic.setMessage("rule '{s}' tombstone could not be persisted", .{rule_id});
            return error.PersistenceFailed;
        };
        self.clearRuleOwnership(engine, rule);
        for (self.rules.items, 0..) |item, index| {
            if (item == rule) {
                _ = self.rules.orderedRemove(index);
                break;
            }
        }
        self.destroySlot(rule);
        try self.rebuildIndex();
    }

    fn installOverride(self: *RuleEngine, record: OverrideRecord) OverrideError!void {
        const id_len = @min(record.id.len, max_id_len);
        var entry = ActiveOverride{
            .capability_id = record.capability_id,
            .expires_utc_ms = record.expires_utc_ms,
        };
        @memcpy(entry.id[0..id_len], record.id[0..id_len]);
        entry.id_len = @intCast(id_len);
        if (record.id.len == 0 or id_len == 0) {
            entry.id[0] = 'o';
            entry.id_len = 1;
        }
        self.overrides.put(self.allocator, idKey(record.capability_id), entry) catch return error.OutOfMemory;
    }

    pub fn setOverride(self: *RuleEngine, record: OverrideRecord, now: home.Clock) OverrideError!void {
        _ = now;
        try self.overrides.ensureUnusedCapacity(self.allocator, 1);
        self.ports.persistence.putOverride(&record) catch return error.PersistenceFailed;
        try self.installOverride(record);
    }

    /// Restore a persisted override into RAM without rewriting its row.
    pub fn restoreOverride(self: *RuleEngine, record: OverrideRecord) OverrideError!void {
        try self.installOverride(record);
    }

    pub fn clearOverride(self: *RuleEngine, capability_id: home.PublicId) PersistenceError!bool {
        const key = idKey(capability_id);
        const entry = self.overrides.getPtr(key) orelse return false;
        try self.ports.persistence.removeOverride(entry.idText());
        return self.overrides.remove(key);
    }

    pub fn isOverridden(self: *RuleEngine, capability_id: home.PublicId, now: home.Clock) bool {
        const entry = self.overrides.getPtr(idKey(capability_id)) orelse return false;
        if (entry.expires_utc_ms) |expires| {
            if (now.utc_ms >= expires) {
                // Failed expiration must not briefly authorize a write that
                // would be blocked again after a restart.
                _ = self.clearOverride(capability_id) catch return true;
                return false;
            }
        }
        return true;
    }

    pub fn onManualIntervention(self: *RuleEngine, engine: *core.Engine, capability_id: home.PublicId) bool {
        const had_ownership = self.ownership.onManualIntervention(&engine.timers, capability_id);
        const cancelled = self.cancelReleaseTimersForTargetExcept(engine, capability_id, null);
        return had_ownership or cancelled;
    }

    /// Observe accepted human commands in the shared command pipeline and
    /// cancel rule ownership plus pending release timers. Runtime may also
    /// call `onManualIntervention` explicitly; this scan closes the gap when
    /// no further observation arrives before a release deadline.
    fn syncManualCommands(self: *RuleEngine, engine: *core.Engine, skip_slot: ?*TimerSlot) void {
        var iterator = engine.commands.records.iterator();
        while (iterator.next()) |entry| {
            const record = entry.value_ptr.*;
            if (record.actor.channel != .local and record.actor.channel != .remote) continue;
            if (record.cause != .user) continue;
            switch (record.status) {
                .rejected, .expired, .conflict => continue,
                else => {},
            }
            const key = entry.key_ptr.*;
            if (self.manual_seen.contains(key)) continue;
            if (self.manual_seen.count() >= 1024) self.manual_seen.clearRetainingCapacity();
            self.manual_seen.put(self.allocator, key, {}) catch {};
            _ = self.ownership.onManualIntervention(&engine.timers, record.target);
            _ = self.cancelReleaseTimersForTargetExcept(engine, record.target, skip_slot);
        }
    }

    pub fn cancelTimer(self: *RuleEngine, rule_id: []const u8, name: []const u8) PersistenceError!bool {
        const engine = self.attached orelse return false;
        const rule = self.findRule(rule_id) orelse return false;
        var cancelled = false;
        var index: usize = 0;
        while (index < self.timer_slots.items.len) {
            const slot = self.timer_slots.items[index];
            if (slot.rule == rule and slot.kind == .action_timer and std.mem.eql(u8, slot.nameText(), name)) {
                try self.cancelTimerSlot(engine, slot);
                cancelled = true;
                continue;
            }
            index += 1;
        }
        return cancelled;
    }

    // -----------------------------------------------------------------------
    // Observation processing.

    pub fn processObservation(
        self: *RuleEngine,
        engine: *core.Engine,
        capability_id: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        source: home.Source,
        revision: u64,
        observed_utc_ms: u64,
    ) void {
        self.syncTimerSlots(engine);
        self.syncManualCommands(engine, null);
        const list = self.trigger_index.get(idKey(capability_id)) orelse return;
        const count = list.items.len;
        var index: usize = 0;
        while (index < count) : (index += 1) {
            const rule = list.items[index];
            if (rule.tombstoned or !rule.enabled) continue;
            self.processRuleObservation(engine, rule, capability_id, value, quality, source, revision, observed_utc_ms);
        }
    }

    fn processRuleObservation(
        self: *RuleEngine,
        engine: *core.Engine,
        rule: *RuleSlot,
        capability_id: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        source: home.Source,
        revision: u64,
        observed_utc_ms: u64,
    ) void {
        const fresh = isFreshQuality(quality) and source != .restored;
        const key = idKey(capability_id);
        const previous = rule.baseline.get(key);
        var entered_value = false;
        if (fresh) {
            if (previous) |prev| entered_value = !valueEqual(prev, value);
            rule.baseline.put(self.allocator, key, value) catch {};
        } else if (quality == .restored or source == .restored) {
            if (previous == null) rule.baseline.put(self.allocator, key, value) catch {};
        }

        var main_edge_fired = false;
        switch (rule.bound.when) {
            .edge => |edge| {
                if (edge.cap.id.eql(capability_id) and fresh and previous != null and entered_value and valueEqual(value, edge.value)) {
                    main_edge_fired = true;
                }
            },
            .elapsed => |elapsed| {
                if (elapsed.cap.id.eql(capability_id)) {
                    if (!fresh) {
                        if (quality == .stale or quality == .unknown or quality == .unavailable) {
                            self.cancelElapsedTimers(engine, rule, capability_id);
                            rule.main_elapsed_fired = false;
                        }
                    } else if (valueEqual(value, elapsed.value)) {
                        const entered_ok = elapsed.op == .equals or
                            (previous != null and entered_value);
                        if (entered_ok and !rule.main_elapsed_fired and !self.hasTimer(rule, .elapsed, capability_id)) {
                            self.armElapsedOrReleaseTimer(engine, rule, .elapsed, capability_id, value, quality, source, revision, observed_utc_ms);
                        }
                    } else {
                        rule.main_elapsed_fired = false;
                        self.cancelElapsedTimers(engine, rule, capability_id);
                    }
                }
            },
            .schedule => {},
        }

        if (main_edge_fired) {
            self.fireMainEdge(engine, rule, capability_id, value, quality, source, revision, observed_utc_ms);
        }

        if (rule.bound.release) |release| {
            switch (release.when) {
                .edge => |edge| {
                    if (edge.cap.id.eql(capability_id) and fresh and previous != null and entered_value and valueEqual(value, edge.value)) {
                        if (self.releaseTargetsOwned(rule)) {
                            self.fireReleaseNow(engine, rule, capability_id, value, quality, source, revision, observed_utc_ms);
                        }
                    }
                },
                .elapsed => |elapsed| {
                    if (elapsed.cap.id.eql(capability_id)) {
                        if (!fresh) {
                            self.cancelReleaseTimers(engine, rule, false);
                            rule.release_elapsed_fired = false;
                        } else if (valueEqual(value, elapsed.value)) {
                            const entered_ok = elapsed.op == .equals or
                                (previous != null and entered_value);
                            if (entered_ok and !rule.release_elapsed_fired and self.releaseTargetsOwned(rule) and !self.hasTimer(rule, .release, capability_id)) {
                                self.armElapsedOrReleaseTimer(engine, rule, .release, capability_id, value, quality, source, revision, observed_utc_ms);
                            }
                        } else {
                            rule.release_elapsed_fired = false;
                            self.cancelReleaseTimers(engine, rule, false);
                        }
                    }
                },
                .schedule => {},
            }
        }
    }

    fn fireMainEdge(
        self: *RuleEngine,
        engine: *core.Engine,
        rule: *RuleSlot,
        capability_id: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        source: home.Source,
        revision: u64,
        observed_utc_ms: u64,
    ) void {
        // Fresh motion always cancels a pending release before conditions are
        // checked, even when the light has raised illuminance above threshold.
        self.cancelReleaseTimers(engine, rule, true);

        const prepared = self.prepareCause(engine, rule, capability_id, value, source) orelse {
            self.recordLoopDecision(engine, rule, .edge, capability_id, value, quality, source, revision, observed_utc_ms);
            return;
        };
        const now = engine.clock;
        const outcome = self.evaluateConditions(engine, rule, now);
        if (outcome != .ok) {
            const results = self.emptyResults();
            const decision_outcome: DecisionOutcome = if (outcome == .stale_input) .stale_input else .condition_false;
            self.recordDecision(engine, .{
                .rule_id = rule,
                .kind = .edge,
                .trigger_capability = capability_id,
                .trigger_capability_name = self.capNameFor(rule, capability_id),
                .trigger_value = core.OwnedValue.fromValue(value) catch null,
                .trigger_quality = quality,
                .trigger_source = source,
                .trigger_revision = revision,
                .observed_utc_ms = observed_utc_ms,
                .cause_id = prepared.cause_id,
                .cause_chain = prepared.cause_chain,
                .correlation_id = prepared.correlation_id,
                .conditions_met = false,
                .outcome = decision_outcome,
                .action_results = results,
            });
            return;
        }
        var results: std.ArrayListUnmanaged(ActionResult) = .empty;
        self.executeActions(engine, rule, rule.bound.actions, .{
            .path = prepared.path,
            .cause_chain = prepared.cause_chain,
            .cause_id = prepared.cause_id,
            .correlation_id = prepared.correlation_id,
            .mark_ownership = true,
            .parent_index = 0,
        }, &results) catch {};
        self.recordDecision(engine, .{
            .rule_id = rule,
            .kind = .edge,
            .trigger_capability = capability_id,
            .trigger_capability_name = self.capNameFor(rule, capability_id),
            .trigger_value = core.OwnedValue.fromValue(value) catch null,
            .trigger_quality = quality,
            .trigger_source = source,
            .trigger_revision = revision,
            .observed_utc_ms = observed_utc_ms,
            .cause_id = prepared.cause_id,
            .cause_chain = prepared.cause_chain,
            .correlation_id = prepared.correlation_id,
            .conditions_met = true,
            .outcome = .fired,
            .action_results = self.finishResultsOrEmpty(&results),
        });
    }

    fn fireReleaseNow(
        self: *RuleEngine,
        engine: *core.Engine,
        rule: *RuleSlot,
        capability_id: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        source: home.Source,
        revision: u64,
        observed_utc_ms: u64,
    ) void {
        const prepared = self.prepareCause(engine, rule, capability_id, value, source) orelse {
            self.recordLoopDecision(engine, rule, .release, capability_id, value, quality, source, revision, observed_utc_ms);
            return;
        };
        const release = rule.bound.release.?;
        var results: std.ArrayListUnmanaged(ActionResult) = .empty;
        self.executeActions(engine, rule, release.then, .{
            .path = prepared.path,
            .cause_chain = prepared.cause_chain,
            .cause_id = prepared.cause_id,
            .correlation_id = prepared.correlation_id,
            .mark_ownership = false,
            .parent_index = 0,
        }, &results) catch {};
        self.clearReleaseOwnership(engine, rule, release.then);
        self.recordDecision(engine, .{
            .rule_id = rule,
            .kind = .release,
            .trigger_capability = capability_id,
            .trigger_capability_name = self.capNameFor(rule, capability_id),
            .trigger_value = core.OwnedValue.fromValue(value) catch null,
            .trigger_quality = quality,
            .trigger_source = source,
            .trigger_revision = revision,
            .observed_utc_ms = observed_utc_ms,
            .cause_id = prepared.cause_id,
            .cause_chain = prepared.cause_chain,
            .correlation_id = prepared.correlation_id,
            .conditions_met = true,
            .outcome = .fired,
            .action_results = self.finishResultsOrEmpty(&results),
        });
    }

    fn clearReleaseOwnership(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot, actions: []const BoundAction) void {
        _ = engine;
        var targets: std.ArrayListUnmanaged(home.PublicId) = .empty;
        defer targets.deinit(self.allocator);
        self.collectActionTargets(actions, &targets) catch {};
        self.collectActionTargets(rule.bound.actions, &targets) catch {};
        for (targets.items) |target| {
            self.ownership.onReleaseFired(target);
        }
    }

    fn findActionCause(
        self: *RuleEngine,
        engine: *core.Engine,
        capability_id: home.PublicId,
        source: home.Source,
        value: home.Value,
    ) ?ActionCause {
        if (source == .restored) return null;
        const now_mono = engine.clock.mono_ms;
        var index = self.action_causes.items.len;
        while (index > 0) {
            index -= 1;
            const candidate = self.action_causes.items[index];
            if (!candidate.capability.eql(capability_id)) continue;
            if (candidate.mono_ms > now_mono) continue;
            if (now_mono - candidate.mono_ms > self.config.cause_link_window_ms) continue;
            if (source == .command or candidate.value.eqlValue(value)) return candidate;
        }
        return null;
    }

    const PreparedCause = struct {
        path: Path,
        cause_id: u64,
        cause_chain: core.timers.CauseChain,
        correlation_id: [16]u8,
    };

    fn prepareCause(
        self: *RuleEngine,
        engine: *core.Engine,
        rule: *RuleSlot,
        capability_id: home.PublicId,
        value: home.Value,
        source: home.Source,
    ) ?PreparedCause {
        var base_path = Path{};
        var base_chain = core.timers.CauseChain{};
        if (self.findActionCause(engine, capability_id, source, value)) |candidate| {
            base_path = candidate.path;
            base_chain = candidate.cause_chain;
        }
        const path = base_path.append(rule.numeric_id, self.config.max_cause_depth) orelse return null;
        const cause_id = self.nextCauseId();
        const chain = appendCoreCause(base_chain, cause_id, self.config.max_cause_depth) orelse return null;
        return .{
            .path = path,
            .cause_id = cause_id,
            .cause_chain = chain,
            .correlation_id = self.makeCorrelation(cause_id, rule.numeric_id),
        };
    }

    fn recordLoopDecision(
        self: *RuleEngine,
        engine: *core.Engine,
        rule: *RuleSlot,
        kind: DecisionKind,
        capability_id: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        source: home.Source,
        revision: u64,
        observed_utc_ms: u64,
    ) void {
        const cause_id = self.nextCauseId();
        self.recordDecision(engine, .{
            .rule_id = rule,
            .kind = kind,
            .trigger_capability = capability_id,
            .trigger_capability_name = self.capNameFor(rule, capability_id),
            .trigger_value = core.OwnedValue.fromValue(value) catch null,
            .trigger_quality = quality,
            .trigger_source = source,
            .trigger_revision = revision,
            .observed_utc_ms = observed_utc_ms,
            .cause_id = cause_id,
            .cause_chain = .{ .ids = .{ cause_id, 0, 0, 0, 0, 0, 0, 0 }, .len = 1 },
            .correlation_id = self.makeCorrelation(cause_id, rule.numeric_id),
            .conditions_met = false,
            .outcome = .loop_rejected,
            .action_results = self.emptyResults(),
        });
    }

    fn capNameFor(self: *RuleEngine, rule: *RuleSlot, capability_id: home.PublicId) []const u8 {
        _ = self;
        return capNameInRule(rule, capability_id);
    }

    fn capNameInRule(rule: *RuleSlot, capability_id: home.PublicId) []const u8 {
        switch (rule.bound.when) {
            .edge => |edge| if (edge.cap.id.eql(capability_id)) return edge.cap.name,
            .elapsed => |elapsed| if (elapsed.cap.id.eql(capability_id)) return elapsed.cap.name,
            .schedule => {},
        }
        if (rule.bound.release) |release| {
            switch (release.when) {
                .edge => |edge| if (edge.cap.id.eql(capability_id)) return edge.cap.name,
                .elapsed => |elapsed| if (elapsed.cap.id.eql(capability_id)) return elapsed.cap.name,
                .schedule => {},
            }
        }
        return "";
    }

    // -----------------------------------------------------------------------
    // Conditions and state freshness.

    fn capabilityFresh(self: *RuleEngine, engine: *core.Engine, capability_id: home.PublicId, now: home.Clock) bool {
        _ = self;
        const capability = engine.state.capabilityById(capability_id) orelse return false;
        if (capability.tombstoned) return false;
        if (capability.state.reported == null) return false;
        if (!isFreshQuality(capability.state.quality)) return false;
        if (capability.descriptor.freshness_policy.max_age_ms) |max_age| {
            if (now.mono_ms > capability.state.receipt_mono_ms and
                now.mono_ms - capability.state.receipt_mono_ms > max_age)
            {
                return false;
            }
        }
        return true;
    }

    fn evaluateConditions(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot, now: home.Clock) CheckResult {
        for (rule.bound.conditions) |condition| {
            switch (condition) {
                .window => |window| {
                    if (!time.windowContains(window.start_minute, window.end_minute, window.days_mask, now.utc_ms)) {
                        return .condition_false;
                    }
                },
                .compare => |compare| {
                    const capability = engine.state.capabilityById(compare.cap.id) orelse return .condition_false;
                    if (!self.capabilityFresh(engine, compare.cap.id, now)) return .stale_input;
                    const reported = capability.state.reported orelse return .stale_input;
                    if (!compareValues(compare.op, reported, compare.value)) return .condition_false;
                },
            }
        }
        return .ok;
    }

    fn checkTriggerState(
        self: *RuleEngine,
        engine: *core.Engine,
        capability_id: home.PublicId,
        expected: home.Value,
        now: home.Clock,
    ) CheckResult {
        if (!self.capabilityFresh(engine, capability_id, now)) return .stale_input;
        const capability = engine.state.capabilityById(capability_id) orelse return .stale_input;
        const reported = capability.state.reported orelse return .stale_input;
        if (!valueEqual(reported, expected)) return .condition_false;
        return .ok;
    }

    // -----------------------------------------------------------------------
    // Actions.

    const ExecuteContext = struct {
        path: Path,
        cause_chain: core.timers.CauseChain,
        cause_id: u64,
        correlation_id: [16]u8,
        mark_ownership: bool,
        parent_index: u16 = 0,
    };

    fn emptyResults(self: *RuleEngine) []ActionResult {
        _ = self;
        return emptyResultsSlice();
    }

    fn finishResults(self: *RuleEngine, results: *std.ArrayListUnmanaged(ActionResult)) ![]ActionResult {
        if (results.items.len == 0) return emptyResultsSlice();
        return try results.toOwnedSlice(self.allocator);
    }

    fn finishResultsOrEmpty(self: *RuleEngine, results: *std.ArrayListUnmanaged(ActionResult)) []ActionResult {
        return self.finishResults(results) catch blk: {
            results.deinit(self.allocator);
            break :blk emptyResultsSlice();
        };
    }

    fn pushResult(self: *RuleEngine, results: *std.ArrayListUnmanaged(ActionResult), limit: usize, result: ActionResult) void {
        if (results.items.len >= limit) return;
        results.append(self.allocator, result) catch {};
    }

    fn executeActions(
        self: *RuleEngine,
        engine: *core.Engine,
        rule: *RuleSlot,
        actions: []const BoundAction,
        context: ExecuteContext,
        results: *std.ArrayListUnmanaged(ActionResult),
    ) !void {
        for (actions, 0..) |action, index| {
            const action_index: u16 = @intCast(index);
            switch (action) {
                .set => |set| {
                    _ = try self.executeSet(engine, rule, set, context, action_index, null, results);
                },
                .scene => |scene| {
                    var summary = ActionResult{
                        .action_index = action_index,
                        .kind = .scene,
                        .status = .accepted,
                    };
                    summary.setScene(scene.id);
                    var all_ok = true;
                    var first_reason: core.Reason = .none;
                    for (scene.steps, 0..) |step, step_index| {
                        const step_result = try self.executeSet(engine, rule, step, context, action_index, @intCast(step_index), results);
                        if (step_result.status != .accepted) {
                            all_ok = false;
                            if (first_reason == .none) first_reason = step_result.policy_reason;
                        }
                    }
                    if (!all_ok) {
                        summary.status = .rejected;
                        summary.policy_reason = first_reason;
                    }
                    self.pushResult(results, self.config.max_results_per_decision, summary);
                },
                .timer => |timer_def| {
                    var result = ActionResult{
                        .action_index = action_index,
                        .kind = .timer,
                    };
                    result.setTimerName(timer_def.name);
                    const scheduled = self.scheduleActionTimer(engine, rule, timer_def, context) catch |err| {
                        result.status = if (err == error.LoopDetected) .skipped_loop else .rejected;
                        if (err == error.LoopDetected) result.policy_reason = .none;
                        self.pushResult(results, self.config.max_results_per_decision, result);
                        continue;
                    };
                    _ = scheduled;
                    result.status = .scheduled;
                    self.pushResult(results, self.config.max_results_per_decision, result);
                },
            }
        }
    }

    fn executeSet(
        self: *RuleEngine,
        engine: *core.Engine,
        rule: *RuleSlot,
        set: BoundSet,
        context: ExecuteContext,
        action_index: u16,
        scene_step: ?u8,
        results: *std.ArrayListUnmanaged(ActionResult),
    ) !ActionResult {
        var result = ActionResult{
            .action_index = action_index,
            .kind = if (scene_step != null) .scene_step else .set,
            .scene_step_index = scene_step,
        };
        result.setCap(set.cap.name);
        result.value = core.OwnedValue.fromValue(set.value) catch null;
        const now = engine.clock;
        if (self.isOverridden(set.cap.id, now)) {
            result.status = .skipped_override;
            result.policy_reason = .manual_override;
            self.pushResult(results, self.config.max_results_per_decision, result);
            return result;
        }
        const command_id = self.nextCommandId();
        var request = core.CommandRequest.absolute(
            .{
                .principal = .{ .id = rule.id_bytes, .kind = .rule },
                .channel = .rule,
            },
            command_id,
            set.cap.id,
            set.value,
            null,
            now.mono_ms + self.config.action_deadline_ms,
        );
        request.rule_id = rule.id_bytes;
        request.correlation_id = context.correlation_id;
        request.cause = .rule;
        request.source = .command;
        const outcome = engine.submitCommand(request) catch |err| {
            result.status = .rejected;
            result.command_status = .failed;
            result.policy_reason = if (err == error.OutOfMemory) .busy else .driver_error;
            self.pushResult(results, self.config.max_results_per_decision, result);
            return result;
        };
        result.command_status = outcome.status;
        result.policy_reason = outcome.reason;
        if (outcome.status == .accepted) {
            result.status = .accepted;
            result.command_id = command_id;
            if (context.mark_ownership) {
                _ = self.cancelReleaseTimersForTarget(engine, set.cap.id);
                self.ownership.markRuleChanged(set.cap.id, rule.numeric_id) catch {};
            }
            self.recordActionCause(engine, set.cap.id, set.value, context, command_id);
        } else {
            result.status = .rejected;
        }
        self.pushResult(results, self.config.max_results_per_decision, result);
        return result;
    }

    fn recordActionCause(self: *RuleEngine, engine: *core.Engine, capability: home.PublicId, value: home.Value, context: ExecuteContext, command_id: [16]u8) void {
        _ = command_id;
        const entry = ActionCause{
            .capability = capability,
            .value = core.OwnedValue.fromValue(value) catch .{},
            .path = context.path,
            .cause_chain = context.cause_chain,
            .cause_id = context.cause_id,
            .correlation_id = context.correlation_id,
            .mono_ms = engine.clock.mono_ms,
        };
        if (self.action_causes.items.len >= self.config.max_action_causes) {
            _ = self.action_causes.orderedRemove(0);
        }
        self.action_causes.append(self.allocator, entry) catch {};
    }

    fn actionTargetsOwned(self: *RuleEngine, rule: *RuleSlot, engine: *core.Engine, actions: []const BoundAction) bool {
        var targets: std.ArrayListUnmanaged(home.PublicId) = .empty;
        defer targets.deinit(self.allocator);
        self.collectActionTargets(actions, &targets) catch return false;
        if (targets.items.len == 0) return false;
        for (targets.items) |target| {
            if (!self.ownership.owns(target, rule.numeric_id)) return false;
            _ = engine;
        }
        return true;
    }

    fn releaseTargetsOwned(self: *RuleEngine, rule: *RuleSlot) bool {
        const release = rule.bound.release orelse return false;
        var targets: std.ArrayListUnmanaged(home.PublicId) = .empty;
        defer targets.deinit(self.allocator);
        self.collectActionTargets(release.then, &targets) catch return false;
        if (targets.items.len == 0) return false;
        for (targets.items) |target| {
            if (!self.ownership.owns(target, rule.numeric_id)) return false;
        }
        return true;
    }

    // -----------------------------------------------------------------------
    // Named timer actions and rule timers.

    const ScheduleTimerError = error{ LoopDetected, TooManyTimers, InvalidDeadline, PersistenceFailed, OutOfMemory };

    fn scheduleActionTimer(
        self: *RuleEngine,
        engine: *core.Engine,
        rule: *RuleSlot,
        timer_def: anytype,
        context: ExecuteContext,
    ) ScheduleTimerError!core.timers.TimerId {
        // A timer name is scoped to its rule; scheduling again replaces it.
        var index: usize = 0;
        while (index < self.timer_slots.items.len) {
            const existing = self.timer_slots.items[index];
            if (existing.rule == rule and existing.kind == .action_timer and std.mem.eql(u8, existing.nameText(), timer_def.name)) {
                self.cancelTimerSlot(engine, existing) catch return error.PersistenceFailed;
                continue;
            }
            index += 1;
        }
        const cause_id = self.nextCauseId();
        const cause_chain = appendCoreCause(context.cause_chain, cause_id, self.config.max_cause_depth) orelse return error.LoopDetected;
        try self.timer_slots.ensureUnusedCapacity(self.allocator, 1);
        const slot = try self.allocator.create(TimerSlot);
        slot.* = .{
            .rules = self,
            .engine = engine,
            .rule = rule,
            .kind = .action_timer,
            .then_actions = timer_def.then,
            .path = context.path,
            .cause_id = cause_id,
            .cause_chain = cause_chain,
            .correlation_id = self.makeCorrelation(cause_id, rule.numeric_id),
        };
        @memcpy(slot.name[0..timer_def.name.len], timer_def.name);
        slot.name_len = @intCast(timer_def.name.len);
        self.copyTriggerInfo(slot, rule, engine, context.cause_id);
        const deadline_utc_ms = std.math.add(u64, engine.clock.utc_ms, timer_def.after_s * 1000) catch {
            self.allocator.destroy(slot);
            return error.InvalidDeadline;
        };
        const timer_id = self.scheduleServiceTimer(engine, slot, deadline_utc_ms, context.cause_chain, cause_id) catch |err| {
            self.allocator.destroy(slot);
            return mapTimerError(err);
        };
        slot.service_id = timer_id;
        self.timer_slots.appendAssumeCapacity(slot);
        const persist_ok = self.persistTimer(engine, slot, rule, deadline_utc_ms, .action_timer, timer_def.name);
        if (!persist_ok) {
            _ = engine.timers.cancel(timer_id);
            self.removeTimerSlot(slot);
            return error.PersistenceFailed;
        }
        return timer_id;
    }

    fn copyTriggerInfo(self: *RuleEngine, slot: *TimerSlot, rule: *RuleSlot, engine: *core.Engine, cause_id: u64) void {
        _ = self;
        _ = cause_id;
        const caps = triggerCapabilities(rule);
        const main_cap = caps[0];
        _ = main_cap;
        const cap_id: home.PublicId = switch (rule.bound.when) {
            .edge => |edge| edge.cap.id,
            .elapsed => |elapsed| elapsed.cap.id,
            .schedule => home.PublicId.nil(),
        };
        slot.trigger_capability = cap_id;
        const name = capNameInRule(rule, cap_id);
        const name_len = @min(name.len, slot.trigger_capability_name.len);
        @memcpy(slot.trigger_capability_name[0..name_len], name[0..name_len]);
        slot.trigger_capability_name_len = @intCast(name_len);
        if (engine.state.capabilityById(cap_id)) |capability| {
            slot.display_value = core.OwnedValue.fromValue(capability.state.reported orelse .{ .trigger = {} }) catch null;
            slot.trigger_quality = capability.state.quality;
            slot.trigger_source = capability.state.source;
            slot.trigger_revision = capability.state.revision;
            slot.observed_utc_ms = capability.state.observed_utc_ms;
        }
    }

    fn scheduleServiceTimer(
        self: *RuleEngine,
        engine: *core.Engine,
        slot: *TimerSlot,
        deadline_utc_ms: u64,
        base_chain: core.timers.CauseChain,
        cause_id: u64,
    ) core.timers.TimerError!core.timers.TimerId {
        _ = self;
        return engine.timers.schedule(engine.clock, .{
            .deadline_utc_ms = deadline_utc_ms,
            .condition = .{ .ptr = slot, .check_fn = timerConditionHook },
            .action = .{ .ptr = slot, .fire_fn = timerFireHook },
            .cause = base_chain,
            .cause_id = cause_id,
            .rule_id = slot.rule.numeric_id,
            .skip_missed_after_restart = true,
        });
    }

    fn mapTimerError(err: core.timers.TimerError) ScheduleTimerError {
        return switch (err) {
            error.LoopDetected => error.LoopDetected,
            error.TooManyTimers => error.TooManyTimers,
            error.InvalidDeadline => error.InvalidDeadline,
            error.OutOfMemory => error.OutOfMemory,
            error.NotOwned => error.InvalidDeadline,
        };
    }

    fn armElapsedOrReleaseTimer(
        self: *RuleEngine,
        engine: *core.Engine,
        rule: *RuleSlot,
        kind: TimerKind,
        capability_id: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        source: home.Source,
        revision: u64,
        observed_utc_ms: u64,
    ) void {
        const trigger_cap_name = capNameInRule(rule, capability_id);
        const expected: home.Value = switch (kind) {
            .elapsed => switch (rule.bound.when) {
                .elapsed => |elapsed| elapsed.value,
                else => value,
            },
            .release => blk: {
                const release = rule.bound.release orelse break :blk value;
                break :blk switch (release.when) {
                    .elapsed => |elapsed| elapsed.value,
                    else => value,
                };
            },
            .action_timer => value,
        };
        const for_s: u64 = switch (kind) {
            .elapsed => switch (rule.bound.when) {
                .elapsed => |elapsed| elapsed.for_s,
                else => 1,
            },
            .release => blk: {
                const release = rule.bound.release orelse break :blk 1;
                break :blk switch (release.when) {
                    .elapsed => |elapsed| elapsed.for_s,
                    else => 1,
                };
            },
            .action_timer => 1,
        };
        // Derive the cause path from a possible command-induced observation.
        var base_path = Path{};
        var base_chain = core.timers.CauseChain{};
        if (self.findActionCause(engine, capability_id, source, value)) |candidate| {
            base_path = candidate.path;
            base_chain = candidate.cause_chain;
        }
        const path = base_path.append(rule.numeric_id, self.config.max_cause_depth) orelse {
            const decision_kind: DecisionKind = if (kind == .release) .release else .elapsed;
            self.recordLoopDecision(engine, rule, decision_kind, capability_id, value, quality, source, revision, observed_utc_ms);
            return;
        };
        const cause_id = self.nextCauseId();
        const cause_chain = appendCoreCause(base_chain, cause_id, self.config.max_cause_depth) orelse {
            const decision_kind: DecisionKind = if (kind == .release) .release else .elapsed;
            self.recordLoopDecision(engine, rule, decision_kind, capability_id, value, quality, source, revision, observed_utc_ms);
            return;
        };
        const slot = self.allocator.create(TimerSlot) catch return;
        slot.* = .{
            .rules = self,
            .engine = engine,
            .rule = rule,
            .kind = kind,
            .target = capability_id,
            .expected_value = expected,
            .display_value = core.OwnedValue.fromValue(value) catch null,
            .trigger_capability = capability_id,
            .trigger_quality = quality,
            .trigger_source = source,
            .trigger_revision = revision,
            .observed_utc_ms = observed_utc_ms,
            .path = path,
            .cause_id = cause_id,
            .cause_chain = cause_chain,
            .correlation_id = self.makeCorrelation(cause_id, rule.numeric_id),
        };
        const name_len = @min(trigger_cap_name.len, slot.trigger_capability_name.len);
        @memcpy(slot.trigger_capability_name[0..name_len], trigger_cap_name[0..name_len]);
        slot.trigger_capability_name_len = @intCast(name_len);
        const delta_ms = for_s * 1000;
        const deadline_utc_ms = std.math.add(u64, engine.clock.utc_ms, delta_ms) catch {
            self.allocator.destroy(slot);
            return;
        };
        const timer_id = self.scheduleServiceTimer(engine, slot, deadline_utc_ms, base_chain, cause_id) catch |err| {
            if (err == error.LoopDetected) {
                const decision_kind: DecisionKind = if (kind == .release) .release else .elapsed;
                self.recordLoopDecision(engine, rule, decision_kind, capability_id, value, quality, source, revision, observed_utc_ms);
            }
            self.allocator.destroy(slot);
            return;
        };
        slot.service_id = timer_id;
        self.timer_slots.append(self.allocator, slot) catch {
            _ = engine.timers.cancel(timer_id);
            self.allocator.destroy(slot);
            return;
        };
        const persist_ok = self.persistTimer(engine, slot, rule, deadline_utc_ms, kind, "");
        if (!persist_ok) {
            _ = engine.timers.cancel(timer_id);
            self.removeTimerSlot(slot);
        }
    }

    fn hasTimer(self: *RuleEngine, rule: *RuleSlot, kind: TimerKind, capability_id: home.PublicId) bool {
        for (self.timer_slots.items) |slot| {
            if (slot.rule == rule and slot.kind == kind and slot.target.eql(capability_id)) return true;
        }
        return false;
    }

    fn cancelElapsedTimers(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot, capability_id: home.PublicId) void {
        var index: usize = 0;
        while (index < self.timer_slots.items.len) {
            const slot = self.timer_slots.items[index];
            if (slot.rule == rule and slot.kind == .elapsed and slot.target.eql(capability_id)) {
                self.cancelTimerSlot(engine, slot) catch {
                    index += 1;
                    continue;
                };
                continue;
            }
            index += 1;
        }
    }

    fn cancelReleaseTimers(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot, clear_ownership: bool) void {
        if (clear_ownership) {
            var targets: std.ArrayListUnmanaged(home.PublicId) = .empty;
            defer targets.deinit(self.allocator);
            self.collectActionTargets(rule.bound.actions, &targets) catch {};
            for (targets.items) |target| {
                _ = self.ownership.onFreshMotion(&engine.timers, target);
            }
        }
        var index: usize = 0;
        while (index < self.timer_slots.items.len) {
            const slot = self.timer_slots.items[index];
            if (slot.rule == rule and slot.kind == .release) {
                self.cancelTimerSlot(engine, slot) catch {
                    index += 1;
                    continue;
                };
                continue;
            }
            index += 1;
        }
    }

    fn cancelReleaseTimersForTarget(self: *RuleEngine, engine: *core.Engine, capability_id: home.PublicId) bool {
        return self.cancelReleaseTimersForTargetExcept(engine, capability_id, null);
    }

    fn cancelReleaseTimersForTargetExcept(self: *RuleEngine, engine: *core.Engine, capability_id: home.PublicId, skip_slot: ?*TimerSlot) bool {
        var cancelled = false;
        var index: usize = 0;
        while (index < self.timer_slots.items.len) {
            const slot = self.timer_slots.items[index];
            if (slot == skip_slot) {
                index += 1;
                continue;
            }
            if (slot.kind == .release and (slot.target.eql(capability_id) or self.releaseActionTargetsCapability(slot.rule, capability_id))) {
                self.cancelTimerSlot(engine, slot) catch {
                    index += 1;
                    continue;
                };
                cancelled = true;
                continue;
            }
            index += 1;
        }
        return cancelled;
    }

    fn releaseActionTargetsCapability(self: *RuleEngine, rule: *RuleSlot, capability_id: home.PublicId) bool {
        const release = rule.bound.release orelse return false;
        var targets: std.ArrayListUnmanaged(home.PublicId) = .empty;
        defer targets.deinit(self.allocator);
        self.collectActionTargets(release.then, &targets) catch return false;
        for (targets.items) |target| {
            if (target.eql(capability_id)) return true;
        }
        return false;
    }

    fn timerConditionHook(ctx: ?*anyopaque) bool {
        const slot: *TimerSlot = @ptrCast(@alignCast(ctx orelse return false));
        return slot.rules.timerConditionCheck(slot);
    }

    fn timerFireHook(ctx: ?*anyopaque, id: core.timers.TimerId, chain: core.timers.CauseChain) void {
        _ = id;
        _ = chain;
        const slot: *TimerSlot = @ptrCast(@alignCast(ctx orelse return));
        slot.rules.timerFired(slot);
    }

    fn timerConditionCheck(self: *RuleEngine, slot: *TimerSlot) bool {
        const engine = slot.engine;
        const now = engine.clock;
        self.syncManualCommands(engine, slot);
        // Consume the durable timer before permitting a physical effect.
        // A failed DELETE leaves a non-firing slot for syncTimerSlots to retry.
        self.persistTimerRemoval(slot) catch {
            slot.service_id = 0;
            self.recordTimerFailure(slot, .persistence_failed);
            return false;
        };
        var result: CheckResult = .ok;
        switch (slot.kind) {
            .elapsed => {
                const trigger_check = self.checkTriggerState(engine, slot.trigger_capability, slot.expected_value, now);
                if (trigger_check != .ok) {
                    result = trigger_check;
                } else {
                    result = self.evaluateConditions(engine, slot.rule, now);
                    if (result != .ok) {
                        slot.rule.main_elapsed_fired = true;
                    }
                }
            },
            .release => {
                result = self.checkTriggerState(engine, slot.trigger_capability, slot.expected_value, now);
                if (result == .ok and !self.releaseTargetsOwned(slot.rule)) result = .not_owned;
            },
            .action_timer => {
                result = self.evaluateConditions(engine, slot.rule, now);
            },
        }
        if (result == .ok) return true;
        if (slot.kind == .elapsed) {
            slot.rule.main_elapsed_fired = result != .stale_input;
        }
        if (slot.kind == .release) {
            slot.rule.release_elapsed_fired = false;
        }
        self.recordTimerFailure(slot, result);
        self.finishTimerSlot(slot);
        return false;
    }

    fn recordTimerFailure(self: *RuleEngine, slot: *TimerSlot, result: CheckResult) void {
        const kind: DecisionKind = switch (slot.kind) {
            .elapsed => .elapsed,
            .release => .release,
            .action_timer => .timer_action,
        };
        const outcome: DecisionOutcome = switch (result) {
            .ok => .fired,
            .condition_false => .condition_false,
            .stale_input => .stale_input,
            .not_owned => .skipped_not_owned,
            .persistence_failed => .persistence_failed,
        };
        self.recordDecision(slot.engine, .{
            .rule_id = slot.rule,
            .kind = kind,
            .trigger_capability = slot.trigger_capability,
            .trigger_capability_name = slot.triggerNameText(),
            .trigger_value = slot.display_value,
            .trigger_quality = slot.trigger_quality,
            .trigger_source = slot.trigger_source,
            .trigger_revision = slot.trigger_revision,
            .observed_utc_ms = slot.observed_utc_ms,
            .cause_id = slot.cause_id,
            .cause_chain = slot.cause_chain,
            .correlation_id = slot.correlation_id,
            .conditions_met = false,
            .outcome = outcome,
            .action_results = self.emptyResults(),
        });
    }

    fn timerFired(self: *RuleEngine, slot: *TimerSlot) void {
        const engine = slot.engine;
        defer self.finishTimerSlot(slot);
        const rule = slot.rule;
        const kind: DecisionKind = switch (slot.kind) {
            .elapsed => .elapsed,
            .release => .release,
            .action_timer => .timer_action,
        };
        const context = ExecuteContext{
            .path = slot.path,
            .cause_chain = slot.cause_chain,
            .cause_id = slot.cause_id,
            .correlation_id = slot.correlation_id,
            .mark_ownership = slot.kind != .release,
            .parent_index = 0,
        };
        var results: std.ArrayListUnmanaged(ActionResult) = .empty;
        switch (slot.kind) {
            .elapsed => {
                rule.main_elapsed_fired = true;
                self.executeActions(engine, rule, rule.bound.actions, context, &results) catch {};
            },
            .release => {
                rule.release_elapsed_fired = true;
                if (rule.bound.release) |release| {
                    self.executeActions(engine, rule, release.then, context, &results) catch {};
                    self.clearReleaseOwnership(engine, rule, release.then);
                }
            },
            .action_timer => {
                self.executeActions(engine, rule, slot.then_actions, context, &results) catch {};
            },
        }
        self.recordDecision(engine, .{
            .rule_id = rule,
            .kind = kind,
            .trigger_capability = slot.trigger_capability,
            .trigger_capability_name = slot.triggerNameText(),
            .trigger_value = slot.display_value,
            .trigger_quality = slot.trigger_quality,
            .trigger_source = slot.trigger_source,
            .trigger_revision = slot.trigger_revision,
            .observed_utc_ms = slot.observed_utc_ms,
            .cause_id = slot.cause_id,
            .cause_chain = slot.cause_chain,
            .correlation_id = slot.correlation_id,
            .conditions_met = true,
            .outcome = .fired,
            .action_results = self.finishResultsOrEmpty(&results),
        });
    }

    fn finishTimerSlot(self: *RuleEngine, slot: *TimerSlot) void {
        self.removeTimerSlot(slot);
    }

    fn removeTimerSlot(self: *RuleEngine, slot: *TimerSlot) void {
        for (self.timer_slots.items, 0..) |item, index| {
            if (item == slot) {
                _ = self.timer_slots.orderedRemove(index);
                break;
            }
        }
        self.allocator.destroy(slot);
    }

    fn syncTimerSlots(self: *RuleEngine, engine: *core.Engine) void {
        var index: usize = 0;
        while (index < self.timer_slots.items.len) {
            const slot = self.timer_slots.items[index];
            var found = false;
            for (engine.timers.timers.items) |timer| {
                if (timer.id == slot.service_id) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                self.persistTimerRemoval(slot) catch {
                    index += 1;
                    continue;
                };
                self.removeTimerSlot(slot);
                continue;
            }
            index += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Schedules.

    pub fn tick(self: *RuleEngine, engine: *core.Engine, now: home.Clock) void {
        self.syncTimerSlots(engine);
        self.syncManualCommands(engine, null);
        for (self.rules.items) |rule| {
            if (rule.tombstoned or !rule.enabled) continue;
            const schedule = switch (rule.bound.when) {
                .schedule => |schedule| schedule,
                else => continue,
            };
            const occurrence = time.latestOccurrence(schedule.minute_of_day, schedule.days_mask, now.utc_ms) orelse continue;
            if (!rule.schedule_primed) {
                rule.last_schedule_key = occurrence.key;
                rule.schedule_primed = true;
                continue;
            }
            if (occurrence.key <= rule.last_schedule_key) continue;
            rule.last_schedule_key = occurrence.key;
            self.fireSchedule(engine, rule, now);
        }
    }

    fn fireSchedule(self: *RuleEngine, engine: *core.Engine, rule: *RuleSlot, now: home.Clock) void {
        const path = (Path{}).append(rule.numeric_id, self.config.max_cause_depth) orelse return;
        const cause_id = self.nextCauseId();
        const chain = appendCoreCause(.{}, cause_id, self.config.max_cause_depth) orelse return;
        const correlation = self.makeCorrelation(cause_id, rule.numeric_id);
        const outcome = self.evaluateConditions(engine, rule, now);
        if (outcome != .ok) {
            const decided: DecisionOutcome = if (outcome == .stale_input) .stale_input else .condition_false;
            self.recordDecision(engine, .{
                .rule_id = rule,
                .kind = .schedule,
                .cause_id = cause_id,
                .cause_chain = chain,
                .correlation_id = correlation,
                .conditions_met = false,
                .outcome = decided,
                .action_results = self.emptyResults(),
            });
            return;
        }
        var results: std.ArrayListUnmanaged(ActionResult) = .empty;
        self.executeActions(engine, rule, rule.bound.actions, .{
            .path = path,
            .cause_chain = chain,
            .cause_id = cause_id,
            .correlation_id = correlation,
            .mark_ownership = true,
            .parent_index = 0,
        }, &results) catch {};
        self.recordDecision(engine, .{
            .rule_id = rule,
            .kind = .schedule,
            .cause_id = cause_id,
            .cause_chain = chain,
            .correlation_id = correlation,
            .conditions_met = true,
            .outcome = .fired,
            .action_results = self.finishResultsOrEmpty(&results),
        });
    }

    // -----------------------------------------------------------------------
    // Persistence helpers.

    fn timerDefinitionJson(self: *RuleEngine, buffer: []u8, rule: *RuleSlot, kind: TimerKind, name: []const u8) []const u8 {
        _ = self;
        const kind_text = switch (kind) {
            .elapsed => "elapsed",
            .release => "release",
            .action_timer => "action",
        };
        return std.fmt.bufPrint(buffer, "{{\"rule\":\"{s}\",\"kind\":\"{s}\",\"name\":\"{s}\"}}", .{ rule.bound.id, kind_text, name }) catch "{}";
    }

    fn timerRecordId(self: *RuleEngine, buffer: []u8, rule: *RuleSlot, slot: *const TimerSlot) []const u8 {
        _ = self;
        const kind_text = switch (slot.kind) {
            .elapsed => "elapsed",
            .release => "release",
            .action_timer => "action",
        };
        if (slot.kind == .action_timer) {
            return std.fmt.bufPrint(buffer, "{s}:timer:{s}", .{ rule.bound.id, slot.nameText() }) catch rule.bound.id;
        }
        const target_name = if (slot.target.isNil()) "none" else slot.triggerNameText();
        return std.fmt.bufPrint(buffer, "{s}:{s}:{s}", .{ rule.bound.id, kind_text, target_name }) catch rule.bound.id;
    }

    fn persistTimer(self: *RuleEngine, engine: *core.Engine, slot: *TimerSlot, rule: *RuleSlot, due_utc_ms: u64, kind: TimerKind, name: []const u8) bool {
        var id_buf: [192]u8 = undefined;
        var def_buf: [256]u8 = undefined;
        const record = TimerRecord{
            .id = self.timerRecordId(&id_buf, rule, slot),
            .owner = rule.ownerText(),
            .rule_id = rule.bound.id,
            .due_utc_ms = due_utc_ms,
            .restart_behavior = .skip_missed,
            .target_revision = andThenCapRevision(engine, slot.target),
            .definition_json = self.timerDefinitionJson(&def_buf, rule, kind, name),
            .updated_utc_ms = engine.clock.utc_ms,
        };
        self.ports.persistence.putTimer(&record) catch return false;
        return true;
    }

    fn andThenCapRevision(engine: *core.Engine, capability_id: home.PublicId) u64 {
        const capability = engine.state.capabilityById(capability_id) orelse return 0;
        return capability.state.revision;
    }

    fn persistTimerRemoval(self: *RuleEngine, slot: *TimerSlot) PersistenceError!void {
        var id_buf: [192]u8 = undefined;
        const id = self.timerRecordId(&id_buf, slot.rule, slot);
        try self.ports.persistence.removeTimer(id);
    }

    fn cancelTimerSlot(self: *RuleEngine, engine: *core.Engine, slot: *TimerSlot) PersistenceError!void {
        if (slot.service_id != 0) _ = engine.timers.cancel(slot.service_id);
        // Keep the slot (including its rule and durable key) as a tombstone
        // until DELETE succeeds. Never re-arm or fire a cancelled timer.
        slot.service_id = 0;
        try self.persistTimerRemoval(slot);
        self.removeTimerSlot(slot);
    }

    // -----------------------------------------------------------------------
    // Restore persisted timers (restart path; missed physical actions skip).

    pub fn restoreTimers(self: *RuleEngine, engine: *core.Engine, now: home.Clock, records: []const TimerRecord) PersistenceError!void {
        for (records) |record| {
            const parsed = parseTimerDefinition(self.allocator, record.definition_json) orelse continue;
            defer self.allocator.free(parsed.rule);
            defer self.allocator.free(parsed.kind);
            defer self.allocator.free(parsed.name);
            const rule = self.findRule(parsed.rule) orelse continue;
            if (rule.tombstoned or !rule.enabled) continue;
            var kind: TimerKind = undefined;
            var then_actions: []const BoundAction = &.{};
            var expected_value: home.Value = .{ .trigger = {} };
            var target: home.PublicId = home.PublicId.nil();
            var trigger_name: []const u8 = "";
            var slot_name: []const u8 = "";
            if (std.mem.eql(u8, parsed.kind, "elapsed")) {
                kind = .elapsed;
                switch (rule.bound.when) {
                    .elapsed => |elapsed| {
                        expected_value = elapsed.value;
                        target = elapsed.cap.id;
                        trigger_name = elapsed.cap.name;
                    },
                    else => continue,
                }
                then_actions = rule.bound.actions;
            } else if (std.mem.eql(u8, parsed.kind, "release")) {
                kind = .release;
                const release = rule.bound.release orelse continue;
                switch (release.when) {
                    .elapsed => |elapsed| {
                        expected_value = elapsed.value;
                        target = elapsed.cap.id;
                        trigger_name = elapsed.cap.name;
                    },
                    else => continue,
                }
                then_actions = release.then;
            } else if (std.mem.eql(u8, parsed.kind, "action")) {
                kind = .action_timer;
                const found = findBoundTimer(rule.bound.actions, parsed.name) orelse continue;
                then_actions = found.then;
                slot_name = found.name;
                switch (rule.bound.when) {
                    .edge => |edge| {
                        target = edge.cap.id;
                        trigger_name = edge.cap.name;
                    },
                    .elapsed => |elapsed| {
                        target = elapsed.cap.id;
                        trigger_name = elapsed.cap.name;
                    },
                    .schedule => {},
                }
            } else continue;

            const slot = self.allocator.create(TimerSlot) catch continue;
            slot.* = .{
                .rules = self,
                .engine = engine,
                .rule = rule,
                .kind = kind,
                .target = target,
                .then_actions = then_actions,
                .trigger_capability = target,
                .expected_value = expected_value,
                .path = (Path{}).append(rule.numeric_id, self.config.max_cause_depth) orelse Path{},
                .cause_id = self.nextCauseId(),
            };
            const name_len = @min(trigger_name.len, slot.trigger_capability_name.len);
            @memcpy(slot.trigger_capability_name[0..name_len], trigger_name[0..name_len]);
            slot.trigger_capability_name_len = @intCast(name_len);
            const slot_name_len = @min(slot_name.len, slot.name.len);
            @memcpy(slot.name[0..slot_name_len], slot_name[0..slot_name_len]);
            slot.name_len = @intCast(slot_name_len);
            if (engine.state.capabilityById(target)) |capability| {
                slot.display_value = core.OwnedValue.fromValue(capability.state.reported orelse .{ .trigger = {} }) catch null;
                slot.trigger_quality = capability.state.quality;
                slot.trigger_source = capability.state.source;
                slot.trigger_revision = capability.state.revision;
                slot.observed_utc_ms = capability.state.observed_utc_ms;
            }
            slot.cause_chain = .{ .ids = .{ slot.cause_id, 0, 0, 0, 0, 0, 0, 0 }, .len = 1 };
            slot.correlation_id = self.makeCorrelation(slot.cause_id, rule.numeric_id);
            const restore_spec = core.timers.RestoreSpec{
                .deadline_utc_ms = record.due_utc_ms,
                .condition = .{ .ptr = slot, .check_fn = timerConditionHook },
                .action = .{ .ptr = slot, .fire_fn = timerFireHook },
                .cause = .{},
                .rule_id = rule.numeric_id,
                .skip_missed_after_restart = record.restart_behavior == .skip_missed,
            };
            const outcome = engine.timers.restore(now, restore_spec) catch {
                self.allocator.destroy(slot);
                continue;
            };
            switch (outcome) {
                .skipped => {
                    self.ports.persistence.removeTimer(record.id) catch |err| {
                        self.allocator.destroy(slot);
                        return err;
                    };
                    self.recordRestoreSkip(engine, slot);
                    self.allocator.destroy(slot);
                },
                .scheduled => |timer_id| {
                    slot.service_id = timer_id;
                    if (kind == .release) {
                        if (rule.bound.release) |release| {
                            var targets: std.ArrayListUnmanaged(home.PublicId) = .empty;
                            defer targets.deinit(self.allocator);
                            self.collectActionTargets(release.then, &targets) catch {};
                            for (targets.items) |release_target| {
                                self.ownership.markRuleChanged(release_target, rule.numeric_id) catch {};
                            }
                        }
                    }
                    self.timer_slots.append(self.allocator, slot) catch {
                        _ = engine.timers.cancel(timer_id);
                        self.allocator.destroy(slot);
                    };
                },
            }
        }
    }

    fn recordRestoreSkip(self: *RuleEngine, engine: *core.Engine, slot: *TimerSlot) void {
        const kind: DecisionKind = switch (slot.kind) {
            .elapsed => .elapsed,
            .release => .release,
            .action_timer => .timer_action,
        };
        self.recordDecision(engine, .{
            .rule_id = slot.rule,
            .kind = kind,
            .trigger_capability = slot.trigger_capability,
            .trigger_capability_name = slot.triggerNameText(),
            .trigger_value = slot.display_value,
            .trigger_quality = slot.trigger_quality,
            .trigger_source = slot.trigger_source,
            .trigger_revision = slot.trigger_revision,
            .observed_utc_ms = slot.observed_utc_ms,
            .cause_id = slot.cause_id,
            .cause_chain = slot.cause_chain,
            .correlation_id = slot.correlation_id,
            .conditions_met = false,
            .outcome = .skipped_missed,
            .action_results = self.emptyResults(),
        });
    }

    fn findBoundTimer(actions: []const BoundAction, name: []const u8) ?BoundTimer {
        for (actions) |action| {
            switch (action) {
                .timer => |timer_def| if (std.mem.eql(u8, timer_def.name, name)) return timer_def,
                else => {},
            }
        }
        return null;
    }

    const ParsedTimerDefinition = struct {
        rule: []u8,
        kind: []u8,
        name: []u8,
    };

    fn parseTimerDefinition(allocator: std.mem.Allocator, json: []const u8) ?ParsedTimerDefinition {
        const parsed = std.json.parseFromSlice(std.json.Value, allocator, json, .{}) catch return null;
        defer parsed.deinit();
        if (parsed.value != .object) return null;
        const rule_value = parsed.value.object.get("rule") orelse return null;
        const kind_value = parsed.value.object.get("kind") orelse return null;
        if (rule_value != .string or kind_value != .string) return null;
        const name_value = parsed.value.object.get("name") orelse std.json.Value{ .string = "" };
        if (name_value != .string) return null;
        const rule_copy = allocator.dupe(u8, rule_value.string) catch return null;
        errdefer allocator.free(rule_copy);
        const kind_copy = allocator.dupe(u8, kind_value.string) catch return null;
        errdefer allocator.free(kind_copy);
        const name_copy = allocator.dupe(u8, name_value.string) catch return null;
        return .{ .rule = rule_copy, .kind = kind_copy, .name = name_copy };
    }

    // -----------------------------------------------------------------------
    // Decision storage and explanation helpers.

    const DecisionInput = struct {
        rule_id: *RuleSlot,
        kind: DecisionKind,
        trigger_capability: ?home.PublicId = null,
        trigger_capability_name: ?[]const u8 = null,
        trigger_value: ?core.OwnedValue = null,
        trigger_quality: ?home.Quality = null,
        trigger_source: ?home.Source = null,
        trigger_revision: ?u64 = null,
        observed_utc_ms: ?u64 = null,
        cause_id: u64,
        cause_chain: core.timers.CauseChain,
        correlation_id: [16]u8,
        conditions_met: bool,
        outcome: DecisionOutcome,
        action_results: []ActionResult = &.{},
    };

    fn recordDecision(self: *RuleEngine, engine: *core.Engine, input: DecisionInput) void {
        const event_id = self.nextEventId();
        const trigger_name: []const u8 = input.trigger_capability_name orelse "";
        const record = DecisionRecord{
            .decision_id = event_id,
            .event_id = event_id,
            .rule_id = blk: {
                var text: [max_id_len]u8 = @splat(0);
                const id = input.rule_id.bound.id;
                const len = @min(id.len, text.len);
                @memcpy(text[0..len], id[0..len]);
                break :blk text;
            },
            .rule_id_len = @intCast(@min(input.rule_id.bound.id.len, max_id_len)),
            .rule_numeric_id = input.rule_id.numeric_id,
            .kind = input.kind,
            .trigger_capability = input.trigger_capability orelse home.PublicId.nil(),
            .trigger_capability_name = blk: {
                var text: [max_id_len]u8 = @splat(0);
                const len = @min(trigger_name.len, text.len);
                @memcpy(text[0..len], trigger_name[0..len]);
                break :blk text;
            },
            .trigger_capability_name_len = @intCast(@min(trigger_name.len, max_id_len)),
            .trigger_value = input.trigger_value,
            .trigger_quality = input.trigger_quality orelse .unknown,
            .trigger_source = input.trigger_source orelse .unknown,
            .trigger_revision = input.trigger_revision orelse 0,
            .observed_utc_ms = input.observed_utc_ms orelse 0,
            .evaluated_utc_ms = engine.clock.utc_ms,
            .evaluated_mono_ms = engine.clock.mono_ms,
            .cause_id = input.cause_id,
            .cause_chain = input.cause_chain,
            .correlation_id = input.correlation_id,
            .conditions_met = input.conditions_met,
            .outcome = input.outcome,
            .action_results = input.action_results,
        };
        self.storeDecision(&record);
    }

    fn storeDecision(self: *RuleEngine, record: *const DecisionRecord) void {
        if (self.config.max_decisions == 0) {
            self.ports.decisions.record(record);
            if (record.action_results.len != 0) self.allocator.free(record.action_results);
            return;
        }
        while (self.decisions.items.len >= self.config.max_decisions) {
            const removed = self.decisions.orderedRemove(0);
            if (removed.action_results.len != 0) self.allocator.free(removed.action_results);
        }
        self.decisions.append(self.allocator, record.*) catch {
            if (record.action_results.len != 0) self.allocator.free(record.action_results);
            return;
        };
        self.ports.decisions.record(&self.decisions.items[self.decisions.items.len - 1]);
    }

    pub fn lastDecision(self: *const RuleEngine) ?*const DecisionRecord {
        if (self.decisions.items.len == 0) return null;
        return &self.decisions.items[self.decisions.items.len - 1];
    }

    pub fn findDecision(self: *const RuleEngine, decision_id: u64) ?*const DecisionRecord {
        for (self.decisions.items) |*decision| {
            if (decision.decision_id == decision_id) return decision;
        }
        return null;
    }

    pub fn findDecisionByCause(self: *const RuleEngine, cause_id: u64) ?*const DecisionRecord {
        for (self.decisions.items) |*decision| {
            if (decision.cause_id == cause_id) return decision;
        }
        return null;
    }

    pub fn findDecisionByEvent(self: *const RuleEngine, event_id: u64) ?*const DecisionRecord {
        for (self.decisions.items) |*decision| {
            if (decision.event_id == event_id) return decision;
        }
        return null;
    }

    pub fn findDecisionByCommand(self: *const RuleEngine, command_id: [16]u8) ?*const DecisionRecord {
        for (self.decisions.items) |*decision| {
            for (decision.action_results) |result| {
                if (result.command_id) |existing| {
                    if (std.mem.eql(u8, &existing, &command_id)) return decision;
                }
            }
        }
        return null;
    }

    pub fn decisionsForRule(self: *const RuleEngine, rule_id: []const u8, out: []*const DecisionRecord) usize {
        var count: usize = 0;
        for (self.decisions.items) |*decision| {
            if (!std.mem.eql(u8, decision.ruleIdText(), rule_id)) continue;
            if (count >= out.len) break;
            out[count] = decision;
            count += 1;
        }
        return count;
    }

    pub fn decisionsByCorrelation(self: *const RuleEngine, correlation_id: [16]u8, out: []*const DecisionRecord) usize {
        var count: usize = 0;
        for (self.decisions.items) |*decision| {
            if (!std.mem.eql(u8, &decision.correlation_id, &correlation_id)) continue;
            if (count >= out.len) break;
            out[count] = decision;
            count += 1;
        }
        return count;
    }

    /// Update stored action command outcomes from the core command pipeline so
    /// explanations reflect the final accepted/confirmed/rejected status.
    pub fn refreshCommandOutcomes(self: *RuleEngine, engine: *core.Engine) void {
        for (self.decisions.items) |*decision| {
            const ids = deriveRuleIds(decision.ruleIdText());
            const principal = core.Principal{ .id = ids.bytes, .kind = .rule };
            for (decision.action_results) |*result| {
                const command_id = result.command_id orelse continue;
                const outcome = engine.getCommandOutcome(principal, command_id) orelse continue;
                result.command_status = outcome.status;
                if (outcome.status == .rejected or outcome.status == .failed or outcome.status == .expired or outcome.status == .conflict) {
                    result.policy_reason = outcome.reason;
                }
            }
        }
    }

    /// Format a stored decision for explanation using its recorded cause,
    /// trigger, timestamps and action outcomes.
    pub fn explain(self: *RuleEngine, allocator: std.mem.Allocator, decision_id: u64) ![]u8 {
        const decision = self.findDecision(decision_id) orelse return error.DecisionNotFound;
        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(allocator);
        const correlation = std.fmt.bytesToHex(decision.correlation_id, .lower);
        try appendFmt(&out, allocator, "rule={s} decision={d} event={d} cause={d} correlation={s} kind={s} trigger={s}", .{
            decision.ruleIdText(),
            decision.decision_id,
            decision.event_id,
            decision.cause_id,
            correlation[0..],
            @tagName(decision.kind),
            decision.triggerNameText(),
        });
        if (decision.trigger_value) |trigger_value| {
            const formatted = try formatOwnedValue(&trigger_value, allocator);
            defer allocator.free(formatted);
            try appendFmt(&out, allocator, " trigger_value={s}", .{formatted});
        }
        try appendFmt(&out, allocator, " revision={d} quality={s} source={s} observed_utc_ms={d} evaluated_utc_ms={d} evaluated_mono_ms={d} conditions_met={} outcome={s}", .{
            decision.trigger_revision,
            @tagName(decision.trigger_quality),
            @tagName(decision.trigger_source),
            decision.observed_utc_ms,
            decision.evaluated_utc_ms,
            decision.evaluated_mono_ms,
            decision.conditions_met,
            @tagName(decision.outcome),
        });
        if (decision.action_results.len == 0) {
            try appendFmt(&out, allocator, " actions=none", .{});
        } else {
            for (decision.action_results) |result| {
                var command_hex_buf: [32]u8 = undefined;
                const command_hex: []const u8 = if (result.command_id) |id| blk: {
                    const hex = std.fmt.bytesToHex(id, .lower);
                    @memcpy(&command_hex_buf, &hex);
                    break :blk command_hex_buf[0..];
                } else "";
                try appendFmt(&out, allocator, " action[{d}]:{s} cap={s} status={s}", .{
                    result.action_index,
                    @tagName(result.kind),
                    if (result.cap_len != 0) result.capText() else if (result.scene_len != 0) result.sceneText() else result.timerNameText(),
                    @tagName(result.status),
                });
                if (result.value) |action_value| {
                    const formatted_value = try formatOwnedValue(&action_value, allocator);
                    defer allocator.free(formatted_value);
                    try appendFmt(&out, allocator, " value={s}", .{formatted_value});
                }
                if (result.scene_step_index) |step| {
                    try appendFmt(&out, allocator, " step={d}", .{step});
                }
                if (result.command_id != null) {
                    try appendFmt(&out, allocator, " command={s}", .{command_hex});
                }
                if (result.command_status) |status| {
                    try appendFmt(&out, allocator, " command_status={s}", .{@tagName(status)});
                }
                if (result.policy_reason != .none) {
                    try appendFmt(&out, allocator, " reason={s}", .{@tagName(result.policy_reason)});
                }
            }
        }
        return out.toOwnedSlice(allocator);
    }

    fn formatOwnedValue(value: *const core.OwnedValue, allocator: std.mem.Allocator) ![]u8 {
        return switch (value.tag) {
            .boolean => std.fmt.allocPrint(allocator, "{any}", .{value.boolean}),
            .integer => std.fmt.allocPrint(allocator, "{d}", .{value.integer}),
            .symbol => allocator.dupe(u8, value.symbol[0..value.symbol_len]),
            .rgb => std.fmt.allocPrint(allocator, "[{d},{d},{d}]", .{ value.rgb[0], value.rgb[1], value.rgb[2] }),
            .trigger => allocator.dupe(u8, "null"),
        };
    }
};

// ---------------------------------------------------------------------------
// Module tests: compile-time sanity for the module root.

test "rule ids and value comparison helpers are stable" {
    const ids = deriveRuleIds("hall-evening");
    try std.testing.expect(ids.numeric != 0);
    try std.testing.expect(!std.mem.eql(u8, &ids.bytes, &@as(RuleId, @splat(0))));
    try std.testing.expect(valueEqual(.{ .boolean = true }, .{ .boolean = true }));
    try std.testing.expect(!valueEqual(.{ .boolean = true }, .{ .boolean = false }));
    try std.testing.expect(valueEqual(.{ .symbol = "heat" }, .{ .symbol = "heat" }));
    try std.testing.expect(compareValues(.lt, .{ .integer = 21 }, .{ .integer = 40 }));
    try std.testing.expect(compareValues(.equals, .{ .rgb = .{ 1, 2, 3 } }, .{ .rgb = .{ 1, 2, 3 } }));
    try std.testing.expect(validId("hall-evening"));
    try std.testing.expect(!validId("bad id"));
    try std.testing.expect(isOrderable(.remaining_time));
    try std.testing.expect(!isOrderable(.machine_state));
    try std.testing.expect(!isOrderable(.machine_action));
    try std.testing.expect(!isOrderable(.wrinkle_prevention));
    try std.testing.expect(!isOrderable(.sanitize));
    try std.testing.expect(!isOrderable(.machine_remote_control));
    try std.testing.expect(isOrderable(.client_count));
    try std.testing.expect(isOrderable(.link_speed));
    try std.testing.expect(!isOrderable(.device_status));
    try std.testing.expect(!isOrderable(.wan_status));
    try std.testing.expect(!isOrderable(.port_state));
    try std.testing.expect(!isOrderable(.recording_state));
    try std.testing.expect(!isOrderable(.event));
}
