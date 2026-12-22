//! Runtime integration helpers for the local rule engine: rules config file
//! parsing, capability/scene reference construction, durable decision event
//! payloads and the `homed explain` stored-cause reader.
const std = @import("std");
const h = @import("home");
const core = @import("core");
const st = @import("storage");
const rules = @import("rules");

pub const max_rules_file_bytes: usize = 1024 * 1024;

pub const OverrideDef = struct {
    id: []const u8,
    capability: []const u8,
    owner: []const u8,
    expires_utc_ms: ?u64 = null,
};

pub const RuleFile = struct {
    arena: std.heap.ArenaAllocator,
    rules_json: []const []const u8 = &.{},
    scenes: []const rules.Scene = &.{},
    overrides: []const OverrideDef = &.{},

    pub fn deinit(self: *RuleFile) void {
        self.arena.deinit();
    }
};

fn jsonInvalid(err: anyerror) rules.ValidationError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidJson,
    };
}

fn expectObject(value: std.json.Value) rules.ValidationError!std.json.ObjectMap {
    return switch (value) {
        .object => |map| map,
        else => error.WrongType,
    };
}

fn jsonString(value: std.json.Value) rules.ValidationError![]const u8 {
    return switch (value) {
        .string => |text| text,
        else => error.WrongType,
    };
}

fn rejectUnknown(object: std.json.ObjectMap, allowed: []const []const u8, what: []const u8) rules.ValidationError!void {
    _ = what;
    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        var found = false;
        for (allowed) |name| {
            if (std.mem.eql(u8, entry.key_ptr.*, name)) {
                found = true;
                break;
            }
        }
        if (!found) return error.UnknownField;
    }
}

fn valueToHome(allocator: std.mem.Allocator, value: std.json.Value) rules.ValidationError!h.Value {
    return switch (value) {
        .bool => |boolean| .{ .boolean = boolean },
        .integer => |integer| .{ .integer = integer },
        .string => |text| blk: {
            if (text.len == 0 or text.len > rules.max_id_len) return error.InvalidValue;
            break :blk .{ .symbol = allocator.dupe(u8, text) catch return error.OutOfMemory };
        },
        .array => |items| blk: {
            if (items.items.len != 3) return error.InvalidValue;
            var rgb: [3]u8 = undefined;
            for (items.items, 0..) |item, index| {
                switch (item) {
                    .integer => |number| {
                        if (number < 0 or number > 255) return error.InvalidValue;
                        rgb[index] = @intCast(number);
                    },
                    else => return error.WrongType,
                }
            }
            break :blk .{ .rgb = rgb };
        },
        .null => .{ .trigger = {} },
        else => error.WrongType,
    };
}

fn parseScenes(arena: std.mem.Allocator, value: std.json.Value) rules.ValidationError![]const rules.Scene {
    const items = switch (value) {
        .array => |list| list.items,
        else => return error.WrongType,
    };
    const scenes = arena.alloc(rules.Scene, items.len) catch return error.OutOfMemory;
    var seen = std.StringHashMapUnmanaged(void).empty;
    for (items, 0..) |item, index| {
        const object = try expectObject(item);
        try rejectUnknown(object, &.{ "id", "steps" }, "scene");
        const id_value = object.get("id") orelse return error.MissingField;
        const id_text = try jsonString(id_value);
        if (!rules.validId(id_text)) return error.InvalidId;
        if (seen.contains(id_text)) return error.InvalidValue;
        const id = arena.dupe(u8, id_text) catch return error.OutOfMemory;
        seen.put(arena, id, {}) catch return error.OutOfMemory;
        const steps_value = object.get("steps") orelse return error.MissingField;
        const step_items = switch (steps_value) {
            .array => |list| list.items,
            else => return error.WrongType,
        };
        if (step_items.len == 0 or step_items.len > rules.max_scene_steps) return error.InvalidValue;
        const steps = arena.alloc(rules.SceneStep, step_items.len) catch return error.OutOfMemory;
        for (step_items, 0..) |step_item, step_index| {
            const step_object = try expectObject(step_item);
            try rejectUnknown(step_object, &.{ "cap", "set" }, "scene step");
            const cap_value = step_object.get("cap") orelse return error.MissingField;
            const cap_text = try jsonString(cap_value);
            if (!rules.validId(cap_text)) return error.InvalidId;
            const set_value = step_object.get("set") orelse return error.MissingField;
            steps[step_index] = .{
                .cap = arena.dupe(u8, cap_text) catch return error.OutOfMemory,
                .value = try valueToHome(arena, set_value),
            };
        }
        scenes[index] = .{ .id = id, .steps = steps };
    }
    return scenes;
}

fn parseOverrides(arena: std.mem.Allocator, value: std.json.Value) rules.ValidationError![]const OverrideDef {
    const items = switch (value) {
        .array => |list| list.items,
        else => return error.WrongType,
    };
    const overrides = arena.alloc(OverrideDef, items.len) catch return error.OutOfMemory;
    var seen = std.StringHashMapUnmanaged(void).empty;
    for (items, 0..) |item, index| {
        const object = try expectObject(item);
        try rejectUnknown(object, &.{ "id", "capability", "owner", "expires_utc_ms" }, "override");
        const id_value = object.get("id") orelse return error.MissingField;
        const id_text = try jsonString(id_value);
        if (!rules.validId(id_text)) return error.InvalidId;
        if (seen.contains(id_text)) return error.InvalidValue;
        const id = arena.dupe(u8, id_text) catch return error.OutOfMemory;
        seen.put(arena, id, {}) catch return error.OutOfMemory;
        const cap_value = object.get("capability") orelse return error.MissingField;
        const cap_text = try jsonString(cap_value);
        if (!rules.validId(cap_text)) return error.InvalidId;
        const owner_value = object.get("owner") orelse return error.MissingField;
        const owner_text = try jsonString(owner_value);
        if (owner_text.len == 0 or owner_text.len > rules.max_id_len) return error.InvalidValue;
        var expires: ?u64 = null;
        if (object.get("expires_utc_ms")) |expires_value| {
            switch (expires_value) {
                .null => {},
                .integer => |number| {
                    if (number < 0) return error.InvalidValue;
                    expires = @intCast(number);
                },
                else => return error.WrongType,
            }
        }
        overrides[index] = .{
            .id = id,
            .capability = arena.dupe(u8, cap_text) catch return error.OutOfMemory,
            .owner = arena.dupe(u8, owner_text) catch return error.OutOfMemory,
            .expires_utc_ms = expires,
        };
    }
    return overrides;
}

fn stringifyInto(allocator: std.mem.Allocator, value: std.json.Value) rules.ValidationError![]const u8 {
    const text = std.json.Stringify.valueAlloc(allocator, value, .{}) catch return error.OutOfMemory;
    if (text.len > rules.max_rule_bytes) return error.OversizedRule;
    return text;
}

/// Parse a rules file. Accepted shapes are a single rule object, a JSON array
/// of rule objects, or a wrapper object with `rules`, optional `scenes` and
/// optional `overrides`. Each rule document is still parsed by the strict
/// RuleEngine grammar before saving.
pub fn parseRuleFile(allocator: std.mem.Allocator, source: []const u8) rules.ValidationError!RuleFile {
    if (source.len > max_rules_file_bytes) return error.InvalidJson;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    errdefer arena_state.deinit();
    if (std.mem.trim(u8, source, " \t\r\n").len == 0) return .{ .arena = arena_state };
    const arena = arena_state.allocator();

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, source, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_rules_file_bytes,
    }) catch |err| return jsonInvalid(err);
    defer parsed.deinit();

    var file = RuleFile{ .arena = undefined };
    switch (parsed.value) {
        .array => |items| {
            const docs = arena.alloc([]const u8, items.items.len) catch return error.OutOfMemory;
            for (items.items, 0..) |item, index| docs[index] = try stringifyInto(arena, item);
            file.rules_json = docs;
        },
        .object => |object| {
            if (object.get("rules")) |rules_value| {
                try rejectUnknown(object, &.{ "rules", "scenes", "overrides" }, "rules file");
                const items = switch (rules_value) {
                    .array => |list| list.items,
                    else => return error.WrongType,
                };
                const docs = arena.alloc([]const u8, items.len) catch return error.OutOfMemory;
                for (items, 0..) |item, index| docs[index] = try stringifyInto(arena, item);
                file.rules_json = docs;
                if (object.get("scenes")) |scenes_value| {
                    file.scenes = try parseScenes(arena, scenes_value);
                }
                if (object.get("overrides")) |overrides_value| {
                    file.overrides = try parseOverrides(arena, overrides_value);
                }
            } else {
                const docs = arena.alloc([]const u8, 1) catch return error.OutOfMemory;
                const trimmed = std.mem.trim(u8, source, " \t\r\n");
                if (trimmed.len > rules.max_rule_bytes) return error.OversizedRule;
                docs[0] = arena.dupe(u8, trimmed) catch return error.OutOfMemory;
                file.rules_json = docs;
            }
        },
        else => return error.WrongType,
    }
    file.arena = arena_state;
    return file;
}

// ---------------------------------------------------------------------------
// References resolved from live state capabilities and config scenes.

pub const BuiltReferences = struct {
    arena: std.heap.ArenaAllocator,
    references: rules.References,

    pub fn deinit(self: *BuiltReferences) void {
        self.arena.deinit();
    }
};

fn addReference(
    allocator: std.mem.Allocator,
    list: *std.ArrayListUnmanaged(rules.CapabilityRef),
    seen: *std.StringHashMapUnmanaged(u128),
    name: []const u8,
    capability: h.PublicId,
    descriptor: h.Descriptor,
) !void {
    const key = core.state.idKey(capability);
    if (seen.get(name)) |existing| {
        if (existing != key) return;
        return;
    }
    const owned = try allocator.dupe(u8, name);
    try seen.put(allocator, owned, key);
    try list.append(allocator, .{
        .id = owned,
        .capability = capability,
        .descriptor = descriptor,
    });
}

/// Resolve rule capability names against the live state. A unique endpoint is
/// addressable by endpoint id (for example `motion-1`); endpoints shared by
/// several capabilities (lights expose power, brightness, color and rgb) map
/// `endpoint` to power when present and always accept `endpoint:kind` plus the
/// fully qualified `external_device:endpoint:kind`.
pub fn buildReferences(
    allocator: std.mem.Allocator,
    state: *core.state.StateStore,
    scenes: []const rules.Scene,
) !BuiltReferences {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();

    var list: std.ArrayListUnmanaged(rules.CapabilityRef) = .empty;
    var seen: std.StringHashMapUnmanaged(u128) = .empty;
    var endpoint_counts: std.StringHashMapUnmanaged(usize) = .empty;
    defer endpoint_counts.deinit(allocator);
    for (state.capabilities.items) |*capability| {
        if (capability.tombstoned) continue;
        const gop = try endpoint_counts.getOrPut(allocator, capability.endpoint);
        if (gop.found_existing) gop.value_ptr.* += 1 else gop.value_ptr.* = 1;
        const target = std.fmt.bytesToHex(capability.id.bytes, .lower);
        try addReference(arena, &list, &seen, &target, capability.id, capability.descriptor);
    }

    for (state.capabilities.items) |*capability| {
        if (capability.tombstoned) continue;
        const device = state.deviceById(capability.device_id);
        if (device) |dev| {
            const qualified = try std.fmt.allocPrint(arena, "{s}:{s}:{s}", .{
                dev.external_id,
                capability.endpoint,
                @tagName(capability.kind),
            });
            try addReference(arena, &list, &seen, qualified, capability.id, capability.descriptor);
        }
        const count = endpoint_counts.get(capability.endpoint) orelse 0;
        if (count == 1 or capability.kind == .power) {
            try addReference(arena, &list, &seen, capability.endpoint, capability.id, capability.descriptor);
        }
        if (count > 1) {
            const qualified_kind = try std.fmt.allocPrint(arena, "{s}:{s}", .{
                capability.endpoint,
                @tagName(capability.kind),
            });
            try addReference(arena, &list, &seen, qualified_kind, capability.id, capability.descriptor);
        }
    }

    const references = rules.References{
        .capabilities = try list.toOwnedSlice(arena),
        .scenes = scenes,
        .rule_ids = &.{},
    };

    for (scenes) |scene| {
        for (scene.steps) |step| {
            const cap = references.capability(step.cap) orelse return error.UnknownCapability;
            if (cap.descriptor.access == .read) return error.ReadOnlyCapability;
            h.validateValue(cap.descriptor.kind, step.value) catch return error.IncompatibleValue;
        }
    }

    return .{ .arena = arena_state, .references = references };
}

// ---------------------------------------------------------------------------
// Stored decision payloads.

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) !void {
    std.json.Stringify.encodeJsonString(text, .{}, writer) catch return error.OutOfMemory;
}

fn writeOwnedValue(writer: *std.Io.Writer, value: *const core.OwnedValue) !void {
    switch (value.tag) {
        .boolean => writer.writeAll(if (value.boolean) "true" else "false") catch return error.OutOfMemory,
        .integer => writer.print("{d}", .{value.integer}) catch return error.OutOfMemory,
        .symbol => try writeJsonString(writer, value.symbol[0..value.symbol_len]),
        .rgb => writer.print("[{d},{d},{d}]", .{ value.rgb[0], value.rgb[1], value.rgb[2] }) catch return error.OutOfMemory,
        .trigger => writer.writeAll("null") catch return error.OutOfMemory,
    }
}

fn writeOptionalOwnedValue(writer: *std.Io.Writer, value: ?core.OwnedValue) !void {
    if (value) |owned| {
        try writeOwnedValue(writer, &owned);
    } else {
        writer.writeAll("null") catch return error.OutOfMemory;
    }
}

pub fn serializeDecision(
    allocator: std.mem.Allocator,
    decision: *const rules.DecisionRecord,
    cause_event_id: ?i64,
) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;

    writer.writeAll("{\"decision_id\":") catch return error.OutOfMemory;
    writer.print("{d}", .{decision.decision_id}) catch return error.OutOfMemory;
    writer.writeAll(",\"event_id\":") catch return error.OutOfMemory;
    writer.print("{d}", .{decision.event_id}) catch return error.OutOfMemory;
    writer.writeAll(",\"rule\":") catch return error.OutOfMemory;
    try writeJsonString(writer, decision.ruleIdText());
    writer.writeAll(",\"rule_numeric_id\":") catch return error.OutOfMemory;
    writer.print("{d}", .{decision.rule_numeric_id}) catch return error.OutOfMemory;
    writer.writeAll(",\"kind\":\"") catch return error.OutOfMemory;
    writer.writeAll(@tagName(decision.kind)) catch return error.OutOfMemory;
    writer.writeAll("\",\"trigger\":{\"cap\":") catch return error.OutOfMemory;
    try writeJsonString(writer, decision.triggerNameText());
    if (!decision.trigger_capability.isNil()) {
        var cap_hex_buf: [32]u8 = undefined;
        const cap_hex = std.fmt.bytesToHex(decision.trigger_capability.bytes, .lower);
        @memcpy(&cap_hex_buf, &cap_hex);
        writer.writeAll(",\"capability\":\"") catch return error.OutOfMemory;
        writer.writeAll(cap_hex_buf[0..]) catch return error.OutOfMemory;
        writer.writeByte('"') catch return error.OutOfMemory;
    }
    writer.writeAll(",\"value\":") catch return error.OutOfMemory;
    if (decision.trigger_value) |trigger_value| {
        try writeOwnedValue(writer, &trigger_value);
    } else {
        writer.writeAll("null") catch return error.OutOfMemory;
    }
    writer.writeAll(",\"quality\":\"") catch return error.OutOfMemory;
    writer.writeAll(@tagName(decision.trigger_quality)) catch return error.OutOfMemory;
    writer.writeAll("\",\"source\":\"") catch return error.OutOfMemory;
    writer.writeAll(@tagName(decision.trigger_source)) catch return error.OutOfMemory;
    writer.writeAll("\",\"revision\":") catch return error.OutOfMemory;
    writer.print("{d}", .{decision.trigger_revision}) catch return error.OutOfMemory;
    writer.writeAll(",\"observed_utc_ms\":") catch return error.OutOfMemory;
    writer.print("{d}", .{decision.observed_utc_ms}) catch return error.OutOfMemory;
    writer.writeByte('}') catch return error.OutOfMemory;

    writer.writeAll(",\"cause_id\":") catch return error.OutOfMemory;
    writer.print("{d}", .{decision.cause_id}) catch return error.OutOfMemory;
    writer.writeAll(",\"cause_event_id\":") catch return error.OutOfMemory;
    if (cause_event_id) |event_id| {
        writer.print("{d}", .{event_id}) catch return error.OutOfMemory;
    } else {
        writer.writeAll("null") catch return error.OutOfMemory;
    }
    writer.writeAll(",\"cause_chain\":[") catch return error.OutOfMemory;
    for (decision.cause_chain.ids[0..decision.cause_chain.len], 0..) |cause, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        writer.print("{d}", .{cause}) catch return error.OutOfMemory;
    }
    writer.writeAll("],\"correlation\":\"") catch return error.OutOfMemory;
    const correlation_hex = std.fmt.bytesToHex(decision.correlation_id, .lower);
    writer.writeAll(&correlation_hex) catch return error.OutOfMemory;
    writer.writeAll("\",\"conditions_met\":") catch return error.OutOfMemory;
    writer.writeAll(if (decision.conditions_met) "true" else "false") catch return error.OutOfMemory;
    writer.writeAll(",\"outcome\":\"") catch return error.OutOfMemory;
    writer.writeAll(@tagName(decision.outcome)) catch return error.OutOfMemory;
    writer.writeAll("\",\"evaluated_utc_ms\":") catch return error.OutOfMemory;
    writer.print("{d}", .{decision.evaluated_utc_ms}) catch return error.OutOfMemory;
    writer.writeAll(",\"evaluated_mono_ms\":") catch return error.OutOfMemory;
    writer.print("{d}", .{decision.evaluated_mono_ms}) catch return error.OutOfMemory;
    writer.writeAll(",\"principal\":\"") catch return error.OutOfMemory;
    const principal = rules.rulePrincipalId(decision.ruleIdText());
    const principal_hex = std.fmt.bytesToHex(principal, .lower);
    writer.writeAll(&principal_hex) catch return error.OutOfMemory;
    writer.writeAll("\",\"actions\":[") catch return error.OutOfMemory;

    for (decision.action_results, 0..) |result, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        writer.writeAll("{\"index\":") catch return error.OutOfMemory;
        writer.print("{d}", .{result.action_index}) catch return error.OutOfMemory;
        writer.writeAll(",\"kind\":\"") catch return error.OutOfMemory;
        writer.writeAll(@tagName(result.kind)) catch return error.OutOfMemory;
        writer.writeAll("\",\"cap\":") catch return error.OutOfMemory;
        try writeJsonString(writer, result.capText());
        writer.writeAll(",\"scene\":") catch return error.OutOfMemory;
        try writeJsonString(writer, result.sceneText());
        writer.writeAll(",\"scene_step\":") catch return error.OutOfMemory;
        if (result.scene_step_index) |step| {
            writer.print("{d}", .{step}) catch return error.OutOfMemory;
        } else {
            writer.writeAll("null") catch return error.OutOfMemory;
        }
        writer.writeAll(",\"timer\":") catch return error.OutOfMemory;
        try writeJsonString(writer, result.timerNameText());
        writer.writeAll(",\"value\":") catch return error.OutOfMemory;
        try writeOptionalOwnedValue(writer, result.value);
        writer.writeAll(",\"status\":\"") catch return error.OutOfMemory;
        writer.writeAll(@tagName(result.status)) catch return error.OutOfMemory;
        writer.writeAll("\",\"command\":") catch return error.OutOfMemory;
        if (result.command_id) |command_id| {
            const command_hex = std.fmt.bytesToHex(command_id, .lower);
            writer.writeByte('"') catch return error.OutOfMemory;
            writer.writeAll(&command_hex) catch return error.OutOfMemory;
            writer.writeByte('"') catch return error.OutOfMemory;
        } else {
            writer.writeAll("null") catch return error.OutOfMemory;
        }
        writer.writeAll(",\"command_status\":") catch return error.OutOfMemory;
        if (result.command_status) |status| {
            writer.writeByte('"') catch return error.OutOfMemory;
            writer.writeAll(@tagName(status)) catch return error.OutOfMemory;
            writer.writeByte('"') catch return error.OutOfMemory;
        } else {
            writer.writeAll("null") catch return error.OutOfMemory;
        }
        writer.writeAll(",\"policy_reason\":\"") catch return error.OutOfMemory;
        writer.writeAll(@tagName(result.policy_reason)) catch return error.OutOfMemory;
        writer.writeAll("\"}") catch return error.OutOfMemory;
    }
    writer.writeAll("]}") catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

// ---------------------------------------------------------------------------
// Stored-cause explanation (`homed explain`).

pub const ExplainFilter = struct {
    rule_id: ?[]const u8 = null,
    correlation_id: ?[]const u8 = null,
    event_id: ?i64 = null,
};

fn writeValue(writer: *std.Io.Writer, value: std.json.Value) !void {
    switch (value) {
        .null => writer.writeAll("null") catch return error.OutOfMemory,
        .bool => |flag| writer.writeAll(if (flag) "true" else "false") catch return error.OutOfMemory,
        .integer => |number| writer.print("{d}", .{number}) catch return error.OutOfMemory,
        .float => |number| writer.print("{d}", .{number}) catch return error.OutOfMemory,
        .number_string => |text| writer.writeAll(text) catch return error.OutOfMemory,
        .string => |text| try writeJsonString(writer, text),
        .array => |items| {
            writer.writeByte('[') catch return error.OutOfMemory;
            for (items.items, 0..) |item, index| {
                if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
                try writeValue(writer, item);
            }
            writer.writeByte(']') catch return error.OutOfMemory;
        },
        .object => |object| {
            writer.writeByte('{') catch return error.OutOfMemory;
            var first = true;
            var iterator = object.iterator();
            while (iterator.next()) |entry| {
                if (!first) writer.writeByte(',') catch return error.OutOfMemory;
                first = false;
                try writeJsonString(writer, entry.key_ptr.*);
                writer.writeByte(':') catch return error.OutOfMemory;
                try writeValue(writer, entry.value_ptr.*);
            }
            writer.writeByte('}') catch return error.OutOfMemory;
        },
    }
}

fn jsonField(object: std.json.ObjectMap, name: []const u8) ?std.json.Value {
    return object.get(name);
}

fn jsonText(object: std.json.ObjectMap, name: []const u8) []const u8 {
    const value = object.get(name) orelse return "";
    return switch (value) {
        .string => |text| text,
        else => "",
    };
}

fn jsonInt(object: std.json.ObjectMap, name: []const u8) ?i64 {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .integer => |number| number,
        else => null,
    };
}

fn jsonBool(object: std.json.ObjectMap, name: []const u8) ?bool {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .bool => |flag| flag,
        else => null,
    };
}

fn parseHexCommand(text: []const u8, out: *[16]u8) bool {
    if (text.len != 32) return false;
    var index: usize = 0;
    while (index < 16) : (index += 1) {
        const hi = hexNibble(text[index * 2]) orelse return false;
        const lo = hexNibble(text[index * 2 + 1]) orelse return false;
        out[index] = (hi << 4) | lo;
    }
    return true;
}

fn hexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}


const CommandRow = struct {
    status: []const u8,
    created_utc_ms: i64,
    updated_utc_ms: i64,
    completed_utc_ms: ?i64,
    outcome_json: []const u8,
};

fn writeExplainEvent(
    allocator: std.mem.Allocator,
    db: *st.sqlite.Db,
    writer: *std.Io.Writer,
    row_id: i64,
    utc_ms: u64,
    actor: []const u8,
    cause_event_id: ?i64,
    correlation_id: []const u8,
    payload_text: []const u8,
) !void {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, payload_text, .{}) catch {
        writer.print("event={d} utc_ms={d} actor={s} cause_event={d} correlation={s} outcome=unreadable actions=none\\n", .{
            row_id,
            utc_ms,
            actor,
            cause_event_id orelse 0,
            correlation_id,
        }) catch return error.OutOfMemory;
        return;
    };
    defer parsed.deinit();
    if (parsed.value != .object) return;
    const payload = parsed.value.object;
    const trigger_value = jsonField(payload, "trigger");
    var trigger_object: ?std.json.ObjectMap = null;
    if (trigger_value) |tv| {
        if (tv == .object) trigger_object = tv.object;
    }

    const rule = jsonText(payload, "rule");
    const kind = jsonText(payload, "kind");
    const outcome = jsonText(payload, "outcome");
    const correlation = jsonText(payload, "correlation");
    const principal = jsonText(payload, "principal");
    const conditions_met = jsonBool(payload, "conditions_met") orelse false;
    const cause_id = jsonInt(payload, "cause_id") orelse 0;
    const decision_id = jsonInt(payload, "decision_id") orelse 0;
    const evaluated_utc_ms = jsonInt(payload, "evaluated_utc_ms") orelse 0;
    const evaluated_mono_ms = jsonInt(payload, "evaluated_mono_ms") orelse 0;
    var cause_chain_buf = std.Io.Writer.Allocating.init(allocator);
    defer cause_chain_buf.deinit();
    var chain_text: []const u8 = "-";
    if (jsonField(payload, "cause_chain")) |chain_value| {
        if (chain_value == .array) {
            var first = true;
            const chain_writer = &cause_chain_buf.writer;
            for (chain_value.array.items) |item| {
                if (item != .integer) continue;
                if (!first) chain_writer.writeByte(',') catch {};
                first = false;
                chain_writer.print("{d}", .{item.integer}) catch {};
            }
            if (cause_chain_buf.written().len != 0) chain_text = cause_chain_buf.written();
        }
    }

    const actions_value = jsonField(payload, "actions");
    var actions: []const std.json.Value = &.{};
    if (actions_value) |av| {
        if (av == .array) actions = av.array.items;
    }

    var common = std.Io.Writer.Allocating.init(allocator);
    defer common.deinit();
    const cw = &common.writer;
    cw.print("event={d} utc_ms={d} rule={s} decision={d} kind={s} cause={d} cause_event={d} cause_chain={s} correlation={s} principal={s} conditions_met={} outcome={s} evaluated_utc_ms={d} evaluated_mono_ms={d}", .{
        row_id,
        utc_ms,
        rule,
        decision_id,
        kind,
        cause_id,
        cause_event_id orelse (jsonInt(payload, "cause_event_id") orelse 0),
        chain_text,
        if (correlation.len != 0) correlation else correlation_id,
        principal,
        conditions_met,
        outcome,
        evaluated_utc_ms,
        evaluated_mono_ms,
    }) catch return error.OutOfMemory;

    if (trigger_object) |trigger| {
        const trigger_cap = jsonText(trigger, "cap");
        cw.print(" trigger={s}", .{trigger_cap}) catch return error.OutOfMemory;
        if (trigger.get("value")) |value| {
            cw.writeAll(" trigger_value=") catch return error.OutOfMemory;
            writeValue(cw, value) catch return error.OutOfMemory;
        }
        cw.print(" trigger_quality={s} trigger_source={s} trigger_revision={d} observed_utc_ms={d}", .{
            jsonText(trigger, "quality"),
            jsonText(trigger, "source"),
            jsonInt(trigger, "revision") orelse 0,
            jsonInt(trigger, "observed_utc_ms") orelse 0,
        }) catch return error.OutOfMemory;
    }

    if (actions.len == 0) {
        try writer.writeAll(common.written());
        writer.writeAll(" actions=none\\n") catch return error.OutOfMemory;
        return;
    }

    for (actions) |action_value| {
        if (action_value != .object) continue;
        const action = action_value.object;
        var line = std.Io.Writer.Allocating.init(allocator);
        defer line.deinit();
        const lw = &line.writer;
        lw.writeAll(common.written()) catch return error.OutOfMemory;
        const action_index = jsonInt(action, "index") orelse 0;
        const action_kind = jsonText(action, "kind");
        const target_cap = jsonText(action, "cap");
        const scene = jsonText(action, "scene");
        const timer = jsonText(action, "timer");
        const status = jsonText(action, "status");
        const stored_status = jsonText(action, "command_status");
        const policy_reason = jsonText(action, "policy_reason");
        const target_text = if (target_cap.len != 0) target_cap else if (scene.len != 0) scene else timer;
        lw.print(" action[{d}] action_kind={s} cap={s} target={s}", .{
            action_index,
            action_kind,
            target_cap,
            target_text,
        }) catch return error.OutOfMemory;
        if (action.get("value")) |action_value_field| {
            lw.writeAll(" value=") catch return error.OutOfMemory;
            writeValue(lw, action_value_field) catch return error.OutOfMemory;
        }
        if (jsonInt(action, "scene_step")) |step| {
            lw.print(" step={d}", .{step}) catch return error.OutOfMemory;
        }
        lw.print(" action_status={s} policy_reason={s}", .{ status, policy_reason }) catch return error.OutOfMemory;

        const command_text = jsonText(action, "command");
        var command_id: [16]u8 = undefined;
        if (command_text.len != 0 and parseHexCommand(command_text, &command_id)) {
            lw.print(" command={s}", .{command_text}) catch return error.OutOfMemory;
            if (principal.len != 0) {
                var cmd_stmt = db.prepare(
                    "SELECT status, created_utc_ms, updated_utc_ms, completed_utc_ms, outcome_redacted_json FROM commands WHERE principal = ? AND command_id = ?;",
                ) catch null;
                if (cmd_stmt) |*stmt| {
                    defer stmt.finalize();
                    stmt.bindText(1, principal) catch {};
                    stmt.bindBlob(2, &command_id) catch {};
                    const has_row = stmt.step() catch false;
                    if (has_row) {
                        const cmd: CommandRow = .{
                            .status = stmt.columnText(0) orelse stored_status,
                            .created_utc_ms = stmt.columnInt(1),
                            .updated_utc_ms = stmt.columnInt(2),
                            .completed_utc_ms = if (stmt.columnIsNull(3)) null else stmt.columnInt(3),
                            .outcome_json = stmt.columnText(4) orelse "{}",
                        };
                        lw.print(" command_status={s} command_created_utc_ms={d} command_updated_utc_ms={d}", .{
                            cmd.status,
                            cmd.created_utc_ms,
                            cmd.updated_utc_ms,
                        }) catch return error.OutOfMemory;
                        if (cmd.completed_utc_ms) |completed| {
                            lw.print(" command_completed_utc_ms={d}", .{completed}) catch return error.OutOfMemory;
                        }
                        lw.print(" command_outcome={s}", .{cmd.outcome_json}) catch return error.OutOfMemory;
                    } else if (stored_status.len != 0) {
                        lw.print(" command_status={s}", .{stored_status}) catch return error.OutOfMemory;
                    }
                } else if (stored_status.len != 0) {
                    lw.print(" command_status={s}", .{stored_status}) catch return error.OutOfMemory;
                }
            }
        } else if (stored_status.len != 0) {
            lw.print(" command_status={s}", .{stored_status}) catch return error.OutOfMemory;
        }
        lw.writeByte('\n') catch return error.OutOfMemory;
        try writer.writeAll(line.written());
    }
}

/// Explain stored rule decisions and their resulting actions from SQLite.
pub fn explainDatabase(
    allocator: std.mem.Allocator,
    db_path: []const u8,
    filter: ExplainFilter,
) ![]u8 {
    if (db_path.len == 0) return error.InvalidArgument;
    if (!st.sqlite.pathExists(db_path)) return error.FileNotFound;
    const storage = try st.Storage.open(allocator, .{
        .path = db_path,
        .transition_batch_ms = 1,
        .telemetry_batch_ms = 1,
        .checkpoint_interval_ms = 0,
    });
    defer storage.deinit();
    var tx = try storage.beginRead();
    defer tx.deinit();
    const db = tx.database() catch return error.StorageFailed;

    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;

    var correlation_buf: [32]u8 = undefined;
    const normalized_correlation: ?[]const u8 = if (filter.correlation_id) |text| blk: {
        if (text.len == 32) {
            for (text, 0..) |ch, index| correlation_buf[index] = std.ascii.toLower(ch);
            break :blk correlation_buf[0..];
        }
        break :blk text;
    } else null;

    var event_stmt = try db.prepare(
        \\SELECT id, utc_ms, capability_id, actor, cause_event_id, correlation_id, payload_redacted_json
        \\FROM events
        \\WHERE kind = 'rule_decision'
        \\  AND (? IS NULL OR actor = ?)
        \\  AND (? IS NULL OR lower(correlation_id) = lower(?))
        \\  AND (? IS NULL OR id = ?)
        \\ORDER BY id ASC;
    );
    defer event_stmt.finalize();
    if (filter.rule_id) |rule_id| {
        try event_stmt.bindText(1, rule_id);
        try event_stmt.bindText(2, rule_id);
    } else {
        try event_stmt.bindNull(1);
        try event_stmt.bindNull(2);
    }
    if (normalized_correlation) |correlation| {
        try event_stmt.bindText(3, correlation);
        try event_stmt.bindText(4, correlation);
    } else {
        try event_stmt.bindNull(3);
        try event_stmt.bindNull(4);
    }
    if (filter.event_id) |event_id| {
        if (event_id < 0) return error.InvalidArgument;
        try event_stmt.bindU64(5, @intCast(event_id));
        try event_stmt.bindU64(6, @intCast(event_id));
    } else {
        try event_stmt.bindNull(5);
        try event_stmt.bindNull(6);
    }

    var emitted = false;
    while (try event_stmt.step()) {
        const row_id = event_stmt.columnInt(0);
        const utc_raw = event_stmt.columnInt(1);
        if (utc_raw < 0) continue;
        const actor = event_stmt.columnText(3) orelse "";
        const cause_event_id: ?i64 = if (event_stmt.columnIsNull(4)) null else event_stmt.columnInt(4);
        const correlation_row = event_stmt.columnText(5) orelse "";
        const payload_text = event_stmt.columnText(6) orelse "{}";
        try writeExplainEvent(
            allocator,
            db,
            writer,
            row_id,
            @intCast(utc_raw),
            actor,
            cause_event_id,
            correlation_row,
            payload_text,
        );
        emitted = true;
    }

    if (filter.event_id) |event_id| {
        if (!emitted) {
            const target = if (event_id >= 0) @as(u64, @intCast(event_id)) else 0;
            var any_event = try db.prepare(
                "SELECT id, utc_ms, kind, actor, cause_event_id, correlation_id, payload_redacted_json FROM events WHERE id = ?;",
            );
            defer any_event.finalize();
            try any_event.bindU64(1, target);
            if (!(try any_event.step())) {
                if (emitted) return out.toOwnedSlice();
                return error.EventNotFound;
            }
            const kind = any_event.columnText(2) orelse "";
            const payload_text = any_event.columnText(6) orelse "{}";
            const actor = any_event.columnText(3) orelse "";
            const correlation = any_event.columnText(5) orelse "";
            const cause: ?i64 = if (any_event.columnIsNull(4)) null else any_event.columnInt(4);
            const utc_raw = any_event.columnInt(1);
            if (std.mem.eql(u8, kind, "rule_decision")) {
                // Should have been selected above; keep as safety.
                try writeExplainEvent(allocator, db, writer, event_id, if (utc_raw < 0) 0 else @intCast(utc_raw), actor, cause, correlation, payload_text);
                emitted = true;
            } else {
                if (correlation.len != 0) {
                    var linked = try db.prepare(
                        \\SELECT id, utc_ms, actor, cause_event_id, correlation_id, payload_redacted_json
                        \\FROM events WHERE kind = 'rule_decision' AND lower(correlation_id) = lower(?) ORDER BY id ASC;
                    );
                    defer linked.finalize();
                    try linked.bindText(1, correlation);
                    while (try linked.step()) {
                        const linked_utc = linked.columnInt(1);
                        const linked_cause: ?i64 = if (linked.columnIsNull(3)) null else linked.columnInt(3);
                        try writeExplainEvent(
                            allocator,
                            db,
                            writer,
                            linked.columnInt(0),
                            if (linked_utc < 0) 0 else @intCast(linked_utc),
                            linked.columnText(2) orelse "",
                            linked_cause,
                            linked.columnText(4) orelse "",
                            linked.columnText(5) orelse "{}",
                        );
                        emitted = true;
                    }
                }
                if (!emitted) {
                    writer.print("event={d} utc_ms={d} kind={s} actor={s} cause_event={d} correlation={s} payload={s} actions=none\\n", .{
                        event_id,
                        if (utc_raw < 0) @as(u64, 0) else @as(u64, @intCast(utc_raw)),
                        kind,
                        actor,
                        cause orelse 0,
                        correlation,
                        payload_text,
                    }) catch return error.OutOfMemory;
                    emitted = true;
                }
            }
        }
    }

    if (!emitted) {
        if (filter.event_id != null) return error.EventNotFound;
        return allocator.dupe(u8, "no stored rule decisions\n") catch return error.OutOfMemory;
    }
    return out.toOwnedSlice();
}
