//! One allowlist for model instructions, local tool schemas and dispatch. A
//! tool request has no authority to choose its caller, channel or endpoint.
const std = @import("std");
const json = @import("ai").json;
const ipc = @import("ipc");
const storage = @import("storage");
const time = @import("rules").time;
const changes = @import("changes.zig");
const projection = @import("catalog.zig");
const Catalog = projection.Catalog;
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const testing = std.testing;

pub const Locale = enum { en, fr };

pub const Format = union(enum) {
    overview: Locale,
    schema,
    native,
    names,
};

pub const Name = enum {
    list_tools,
    // Native no-access alternative to a lookup. Not a manual home tool.
    respond,
    search_entities,
    get_state,
    query_metrics,
    query_history,
    query_events,
    explain_event,
    list_commands,
    get_command_status,
    list_automations,
    get_home_health,
    list_areas,
    propose_action,
    propose_automation,
    propose_delete_automation,

    pub fn mutation(self: Name) bool {
        return switch (self) {
            .propose_action, .propose_automation, .propose_delete_automation => true,
            else => false,
        };
    }

    fn description(self: Name, locale: Locale) []const u8 {
        const copy: struct { en: []const u8, fr: []const u8 } = switch (self) {
            .list_tools => .{
                .en = "List this assistant's available tools, permissions and capabilities.",
                .fr = "Découvrez les outils, permissions et capacités de cet assistant.",
            },
            .respond => .{
                .en = "Ask for clarification or reply to small talk without accessing the home.",
                .fr = "Demandez une précision ou répondez sans consulter la maison.",
            },
            .search_entities => .{
                .en = "Find devices and capabilities by name, area or kind.",
                .fr = "Trouvez des appareils et des capacités par nom, pièce ou type.",
            },
            .get_state => .{
                .en = "Check a value, its freshness, pending changes and allowed settings.",
                .fr = "Vérifiez une valeur, sa fraîcheur, les modifications en attente et les réglages autorisés.",
            },
            .query_metrics => .{
                .en = "Read current measurements and units.",
                .fr = "Lisez les mesures et unités actuelles.",
            },
            .query_history => .{
                .en = "Look up readings and hourly or daily summaries.",
                .fr = "Consultez les relevés et les résumés horaires ou quotidiens.",
            },
            .query_events => .{
                .en = "Find recent activity, optionally for one device capability.",
                .fr = "Trouvez l'activité récente, éventuellement pour une capacité d'appareil.",
            },
            .explain_event => .{
                .en = "Inspect recorded causes, rule decisions and outcomes.",
                .fr = "Examinez les causes enregistrées, les décisions des règles et les résultats.",
            },
            .list_commands => .{
                .en = "List recent device commands and their outcomes.",
                .fr = "Listez les commandes d'appareil récentes et leurs résultats.",
            },
            .get_command_status => .{
                .en = "Check a command by ID.",
                .fr = "Vérifiez une commande par son ID.",
            },
            .list_automations => .{
                .en = "List rules or inspect a rule by ID.",
                .fr = "Listez les règles ou examinez une règle par son ID.",
            },
            .get_home_health => .{
                .en = "Check offline devices and integration status.",
                .fr = "Vérifiez les appareils hors ligne et l'état des intégrations.",
            },
            .list_areas => .{
                .en = "List rooms and their parent areas.",
                .fr = "Listez les pièces et leurs zones parentes.",
            },
            .propose_action => .{
                .en = "Set one or more device values.",
                .fr = "Définissez une ou plusieurs valeurs d'appareil.",
            },
            .propose_automation => .{
                .en = "Create or replace an automation.",
                .fr = "Créez ou remplacez une automatisation.",
            },
            .propose_delete_automation => .{
                .en = "Delete an automation.",
                .fr = "Supprimez une automatisation.",
            },
        };
        return switch (locale) {
            .en => copy.en,
            .fr => copy.fr,
        };
    }

    fn nativeDescription(self: Name) []const u8 {
        return switch (self) {
            .search_entities => "Find eN targets by query (device name, room or kind).",
            .get_state => "Read the current state of an eN target from search_entities.",
            .propose_action => "Propose a value for target eN or a batch of actions [{target,value}].",
            else => self.description(.en),
        };
    }

    fn authorized(name: []const u8, privileged: bool) !Name {
        const tool = std.meta.stringToEnum(Name, name) orelse return error.UnsupportedTool;
        if (tool.mutation() and !privileged) return error.ReadOnly;
        return tool;
    }

    fn params(self: Name) []const Param {
        const query: Param = .{ .key = "query" };
        const offset: Param = .{ .key = "offset", .kind = .integer };
        const target: Param = .{ .key = "target", .required = true };
        const id: Param = .{ .key = "id", .required = true };
        return switch (self) {
            .list_tools => &.{},
            .respond => &.{.{ .key = "message", .required = true }},
            .search_entities => &.{ query, offset, .{ .key = "offline", .kind = .boolean } },
            .get_state => &.{target},
            .query_metrics => &.{ query, offset },
            .query_history => &.{ target, .{ .key = "window", .kind = .window }, .{ .key = "resolution", .kind = .resolution }, .{ .key = "start_ms", .kind = .integer }, .{ .key = "end_ms", .kind = .integer }, .{ .key = "cursor" } },
            .query_events => &.{ .{ .key = "target" }, .{ .key = "before_id", .kind = .integer } },
            .explain_event => &.{.{ .key = "event_id", .kind = .integer, .required = true }},
            .list_commands => &.{.{ .key = "target" }},
            .get_command_status => &.{.{ .key = "command_id", .required = true }},
            .list_automations => &.{ .{ .key = "id" }, offset },
            .get_home_health, .list_areas => &.{offset},
            .propose_action => &.{ .{ .key = "target" }, .{ .key = "value", .kind = .value }, .{ .key = "actions", .kind = .actions } },
            .propose_automation => &.{.{ .key = "rule", .kind = .rule, .required = true }},
            .propose_delete_automation => &.{id},
        };
    }
};

const Window = enum { last_hour, last_24h, today, yesterday, last_7d, last_30d };
const Param = struct {
    key: []const u8,
    kind: enum { string, integer, boolean, resolution, window, value, actions, rule } = .string,
    required: bool = false,

    fn schema(self: Param, native: bool) []const u8 {
        const literal =
            \\{"oneOf":[{"type":"boolean"},{"type":"integer"},{"type":"string"},{"type":"array","minItems":3,"maxItems":3,"items":{"type":"integer","minimum":0,"maximum":255}}]}
        ;
        // Keep the model's schema within the same depth budget as tool
        // calls. A batch uses the same value type as a single action.
        if (native) switch (self.kind) {
            .string => return "{\"type\":\"string\"}",
            .actions => return
            \\{"type":"array","minItems":1,"maxItems":8,"items":{"type":"object","required":["target","value"],"maxProperties":2}}
            ,
            else => {},
        };
        return switch (self.kind) {
            .string => "{\"type\":\"string\",\"minLength\":1,\"maxLength\":256}",
            .integer => "{\"type\":\"integer\",\"minimum\":0}",
            .boolean => "{\"type\":\"boolean\"}",
            .resolution => "{\"enum\":[\"raw\",\"hourly\",\"daily\"]}",
            .window => "{\"enum\":[\"last_hour\",\"last_24h\",\"today\",\"yesterday\",\"last_7d\",\"last_30d\"]}",
            .rule => "{\"type\":\"object\",\"required\":[\"v\",\"id\",\"when\",\"then\"]}",
            .value => literal,
            .actions => "{\"type\":\"array\",\"minItems\":1,\"maxItems\":8,\"items\":{\"type\":\"object\",\"required\":[\"target\",\"value\"],\"additionalProperties\":false,\"properties\":{\"target\":{\"type\":\"string\"},\"value\":" ++ literal ++ "}}}",
        };
    }

    // The pinned template emits strings verbatim, not as JSON literals.
    // Only the polymorphic device value may also be a bare enum symbol.
    fn decode(self: Param, arena: Allocator, raw: []const u8) !json.Value {
        switch (self.kind) {
            .string, .resolution, .window => return .{ .string = raw },
            .integer => return .{ .number = raw },
            .value => switch (raw[0]) {
                '[', '{', '"', '-', '+', '.', '0'...'9' => {},
                else => if (!std.mem.eql(u8, raw, "true") and !std.mem.eql(u8, raw, "false") and !std.mem.eql(u8, raw, "null"))
                    return .{ .string = raw },
            },
            .boolean, .rule, .actions => {},
        }
        // Account for the call and arguments objects of the equivalent JSON.
        return json.parseStrict(arena, raw, .{ .max_depth = json.max_depth - 2 });
    }
};

/// Terminal discovery, machine-readable schemas and native tools share
/// the same permission filter. Discovery needs no household data.
pub fn describe(out: *Writer, privileged: bool, format: Format) !void {
    const native = format == .native;
    const locale: Locale = switch (format) {
        .overview => |selected| selected,
        .schema, .native, .names => .en,
    };
    if (format == .overview) {
        try out.writeAll(switch (locale) {
            .en => if (privileged) "Local owner session. I can read:" else "Read-only session. I can read:",
            .fr => if (privileged) "Session propriétaire locale. Je peux utiliser ces outils de lecture :" else "Session en lecture seule. Je peux utiliser ces outils de lecture :",
        });
    } else if (format == .names) {
        try out.writeAll(if (privileged) "Read tools: " else "Read-only: ");
    } else try out.writeByte('[');
    var first_tool = true;
    var reviewing = false;
    for (std.enums.values(Name)) |name| {
        if (name == .respond and !native) continue;
        if (name.mutation() and !privileged) continue;
        if (format == .names) {
            if (name.mutation() and !reviewing) {
                try out.writeAll(". Owner review required (/confirm): ");
                reviewing = true;
            } else if (!first_tool) try out.writeAll(", ");
            first_tool = false;
            try out.writeAll(@tagName(name));
            continue;
        }
        if (format == .overview) {
            if (name.mutation() and !reviewing) {
                try out.writeAll(switch (locale) {
                    .en => "\n\nI can propose these changes. Only you can approve them with /confirm CODE:",
                    .fr => "\n\nJe peux proposer ces modifications avec les outils suivants. Seul le propriétaire peut les approuver avec /confirm CODE :",
                });
                reviewing = true;
            }
            try out.print("\n  {s}: {s}", .{ @tagName(name), name.description(locale) });
            continue;
        }
        if (!first_tool) try out.writeByte(',');
        first_tool = false;
        try out.print("{{\"name\":\"{s}\",\"description\":", .{@tagName(name)});
        try std.json.Stringify.value(if (native) name.nativeDescription() else name.description(.en), .{}, out);
        try out.writeAll(if (native) ",\"parameters\":" else ",\"inputSchema\":");
        try out.writeAll("{\"type\":\"object\",\"additionalProperties\":false,\"properties\":{");
        for (name.params(), 0..) |p, i| {
            if (i != 0) try out.writeByte(',');
            try out.print("\"{s}\":{s}", .{ p.key, p.schema(native) });
        }
        try out.writeAll("},\"required\":[");
        var first = true;
        for (name.params()) |p| if (p.required) {
            if (!first) try out.writeByte(',');
            try out.print("\"{s}\"", .{p.key});
            first = false;
        };
        try out.writeByte(']');
        if (name == .propose_action) try out.writeAll(
            \\,"oneOf":[{"required":["target","value"],"not":{"required":["actions"]}},{"required":["actions"],"maxProperties":1}]
        );
        try out.writeAll("}}");
    }
    if (format == .names) return;
    if (format != .overview) try out.writeByte(']') else try out.writeAll(switch (locale) {
        .en => "\n\nAsk in plain language or use /tools for the exact arguments.",
        .fr => "\n\nPosez votre question en langage naturel ou utilisez /tools pour connaître les arguments exacts.",
    });
}

/// Consume only the next expected LFM3 delimiter. Never search ahead for a
/// usable call in prose, or accept a nested tag as part of a parameter.
const Native = struct {
    rest: []const u8,
    const whitespace = " \t\r\n";

    fn take(self: *Native, tag: []const u8) bool {
        self.rest = std.mem.trimStart(u8, self.rest, whitespace);
        self.rest = std.mem.cutPrefix(u8, self.rest, tag) orelse return false;
        return true;
    }

    fn identifier(self: *Native) ![]const u8 {
        const parts = std.mem.cutScalar(u8, self.rest, '>') orelse return error.InvalidModelOutput;
        self.rest = parts[1];
        return parts[0];
    }

    fn value(self: *Native) ![]const u8 {
        const end = std.mem.findScalar(u8, self.rest, '<') orelse return error.InvalidModelOutput;
        const raw = std.mem.trim(u8, self.rest[0..end], whitespace);
        self.rest = self.rest[end..];
        if (raw.len == 0 or !self.take("</parameter>")) return error.InvalidModelOutput;
        return raw;
    }
};

// Check decoded JSON too: the native template replays string arguments
// verbatim, so JSON escaping a role delimiter would not make it inert.
fn checkText(text: []const u8) !void {
    const view = std.unicode.Utf8View.init(text) catch return error.InvalidModelOutput;
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| switch (cp) {
        '<', '>', 0...31, 0x7f...0x9f => return error.InvalidModelOutput,
        else => {},
    };
}

fn checkRuleData(data: json.Value) error{ InvalidModelOutput, WrongType }!void {
    switch (data) {
        .object => |fields| for (fields) |field| {
            try checkText(field.key);
            try checkRuleData(field.value);
        },
        .array => |items| for (items) |item| try checkRuleData(item),
        .string => |text| try checkText(text),
        .number => |raw| _ = json.parseStrictInteger(raw) orelse return error.WrongType,
        .boolean, .null => {},
    }
}

fn checkValue(value: json.Value) !void {
    switch (value) {
        .boolean => {},
        .number => _ = try json.expectInteger(value),
        .string => try checkText(try json.expectString(value, 256)),
        .array => |rgb| {
            if (rgb.len != 3) return error.InvalidArgument;
            for (rgb) |item| {
                const channel = try json.expectInteger(item);
                if (channel < 0 or channel > 255) return error.InvalidArgument;
            }
        },
        else => return error.WrongType,
    }
}

pub const Call = struct {
    name: Name,
    args: []const json.Field,

    /// Only this grammar may dispatch a model reply. Values that the
    /// template renders verbatim borrow their bytes from the turn's input.
    pub fn parseNative(arena: Allocator, input: []const u8, privileged: bool) !Call {
        if (input.len > json.max_rule_bytes) return error.OversizedOutput;
        var parser = Native{ .rest = input };
        if (!parser.take("<tool_call>") or !parser.take("<function=")) return error.InvalidModelOutput;
        const tool = try Name.authorized(try parser.identifier(), privileged);
        const params = tool.params();
        var args: []json.Field = &.{};
        var count: usize = 0;
        while (parser.take("<parameter=")) {
            const key = try parser.identifier();
            const param = for (params) |p| {
                if (std.mem.eql(u8, key, p.key)) break p;
            } else return error.UnknownField;
            if (json.findField(args[0..count], key) != null) return error.DuplicateField;
            if (count == 0) args = try arena.alloc(json.Field, params.len);
            args[count] = .{ .key = param.key, .value = try param.decode(arena, try parser.value()) };
            count += 1;
        }
        if (!parser.take("</function>") or !parser.take("</tool_call>")) return error.InvalidModelOutput;
        if (std.mem.trimStart(u8, parser.rest, Native.whitespace).len != 0) return error.TrailingData;
        return validate(tool, args[0..count]);
    }

    pub fn parse(arena: Allocator, input: []const u8, privileged: bool) !Call {
        const fields = try json.expectObject(try json.parseStrict(arena, input, .{}));
        try json.rejectUnknownFields(fields, &.{ "name", "arguments" });
        return init(try json.expectString(try json.requireField(fields, "name"), 40), try json.requireField(fields, "arguments"), privileged);
    }

    pub fn init(name: []const u8, arguments: json.Value, privileged: bool) !Call {
        const tool = try Name.authorized(name, privileged);
        if (tool == .respond) return error.UnsupportedTool;
        return validate(tool, try json.expectObject(arguments));
    }

    fn validate(tool: Name, fields: []const json.Field) !Call {
        var count: usize = 0;
        for (tool.params()) |p| {
            const arg = json.findField(fields, p.key) orelse {
                if (p.required) return error.MissingField;
                continue;
            };
            switch (p.kind) {
                .integer => if (try json.expectInteger(arg) < 0) return error.InvalidArgument,
                .boolean => _ = try json.expectBool(arg),
                .string => if (tool == .respond) {
                    _ = try json.expectString(arg, 2048);
                } else try checkText(try json.expectString(arg, 256)),
                .resolution => _ = std.meta.stringToEnum(storage.HistoryResolution, try json.expectString(arg, 8)) orelse return error.InvalidResolution,
                .window => _ = std.meta.stringToEnum(Window, try json.expectString(arg, 12)) orelse return error.InvalidWindow,
                .value => try checkValue(arg),
                .actions => {
                    const actions = try json.expectArray(arg);
                    if (actions.len == 0 or actions.len > 8) return error.InvalidArgument;
                    for (actions) |action| {
                        const item = try json.expectObject(action);
                        try json.rejectUnknownFields(item, &.{ "target", "value" });
                        try checkText(try json.expectString(try json.requireField(item, "target"), 32));
                        try checkValue(try json.requireField(item, "value"));
                    }
                },
                .rule => {
                    const rule = try json.expectObject(arg);
                    for ([_][]const u8{ "v", "id", "when", "then" }) |key| _ = try json.requireField(rule, key);
                    // Plan.prepare checks the v1 grammar and live descriptors.
                    try checkRuleData(arg);
                },
            }
            count += 1;
        }
        if (count != fields.len) return error.UnknownField;
        if (tool == .propose_action) {
            if (json.findField(fields, "actions") != null) {
                if (fields.len != 1) return error.InvalidArgument;
            } else if (fields.len != 2) return error.MissingField;
        }
        return .{ .name = tool, .args = fields };
    }

    pub fn message(self: Call) []const u8 {
        std.debug.assert(self.name == .respond);
        return self.text("message").?;
    }

    /// Replay validated fields in registry order, never the original model
    /// markup. The native template expects an array of bare function calls.
    pub fn historyJson(self: Call, arena: Allocator) ![]const u8 {
        var history = Writer.Allocating.init(arena);
        const out = &history.writer;
        try out.print("[{{\"name\":\"{s}\",\"arguments\":{{", .{@tagName(self.name)});
        var first = true;
        for (self.name.params()) |param| {
            const value = json.findField(self.args, param.key) orelse continue;
            if (!first) try out.writeByte(',');
            first = false;
            try out.print("\"{s}\":", .{param.key});
            try json.writeValue(out, value, .json);
        }
        try out.writeAll("}}]");
        if (history.written().len > json.max_rule_bytes) return error.OversizedOutput;
        return history.written();
    }

    /// Read arguments are validated scalars. Compare them by key, independent
    /// of whitespace, field order and JSON string escapes in the model output.
    pub fn sameRead(self: Call, other: Call) bool {
        if (self.name != other.name or self.name.mutation() or self.args.len != other.args.len) return false;
        for (self.args) |field| {
            const value = json.findField(other.args, field.key) orelse return false;
            const same = switch (field.value) {
                .string => |s| std.mem.eql(u8, s, value.string),
                .boolean => |b| b == value.boolean,
                .number => self.number(field.key) == other.number(field.key),
                else => unreachable,
            };
            if (!same) return false;
        }
        return true;
    }

    fn text(self: Call, key: []const u8) ?[]const u8 {
        return (json.findField(self.args, key) orelse return null).string;
    }

    fn number(self: Call, key: []const u8) ?u64 {
        return @intCast(json.expectInteger(json.findField(self.args, key) orelse return null) catch unreachable);
    }

    pub fn read(self: Call, catalog: Catalog, link: anytype, records: anytype, now: u64, manual: bool) ![]const u8 {
        if (self.name.mutation()) return error.ReadOnly;
        if (self.name == .list_tools or self.name == .respond) return error.LocalTool;
        const arena = catalog.arena;
        const offset: usize = @intCast(self.number("offset") orelse 0);
        const index = if (self.text("target")) |h| try changes.resolve(catalog.snapshot, h) else null;
        const target = if (index) |i| catalog.snapshot.descriptors[i].target else null;
        return switch (self.name) {
            .search_entities, .query_metrics => catalog.search(.{ .query = self.text("query") orelse "", .offset = offset, .metrics = self.name == .query_metrics, .offline = if (json.findField(self.args, "offline")) |v| v.boolean else false, .details = manual }),
            .get_state => catalog.state(index.?),
            .query_history => blk: {
                const range = try self.historyRange(now);
                const resolution = try storage.HistoryResolution.parse(self.text("resolution") orelse "raw");
                break :blk records.history(arena, target.?, range[0], range[1], resolution, self.text("cursor"));
            },
            .query_events, .explain_event => records.events(arena, self.number("event_id"), self.number("before_id"), target),
            .list_commands => records.commands(arena, target),
            .get_command_status => blk: {
                const id = self.text("command_id").?;
                if (id.len != 32) return error.InvalidArgument;
                for (id) |digit| if (!std.ascii.isHex(digit)) return error.InvalidArgument;
                const body = try std.json.Stringify.valueAlloc(arena, .{ .action = "status", .command_id = id }, .{});
                const reply = try link.request(arena, .commands, body);
                if (reply != .commands or reply.commands != .status_result or !std.mem.eql(u8, id, reply.commands.status_result.command_id)) return error.InvalidResponse;
                break :blk std.json.Stringify.valueAlloc(arena, reply.commands.status_result, .{});
            },
            .list_automations => automations(arena, link, self.text("id"), offset),
            .get_home_health => health(catalog, link, offset),
            .list_areas => areas(catalog, offset),
            else => unreachable,
        };
    }

    fn historyRange(self: Call, now: u64) ![2]u64 {
        const start = self.number("start_ms");
        const end = self.number("end_ms");
        if (start != null or end != null) {
            if (start == null or end == null or self.text("window") != null or start.? >= end.? or end.? > now) return error.InvalidWindow;
            return .{ start.?, end.? };
        }
        const window = std.meta.stringToEnum(Window, self.text("window") orelse "last_24h").?;
        const hour = std.time.ms_per_hour;
        const day = std.time.ms_per_day;
        if (now < 30 * day) return error.InvalidClock;
        return switch (window) {
            .last_hour => .{ now - hour, now },
            .last_24h => .{ now - day, now },
            .last_7d => .{ now - 7 * day, now },
            .last_30d => .{ now - 30 * day, now },
            .today, .yesterday => blk: {
                const midnight = (time.latestOccurrence(0, time.all_days, now) orelse return error.InvalidClock).due_utc_ms;
                if (window == .today) break :blk .{ midnight, now };
                const previous = (time.latestOccurrence(0, time.all_days, midnight - 1) orelse return error.InvalidClock).due_utc_ms;
                // History timestamps are inclusive; midnight belongs to today.
                break :blk .{ previous, midnight - 1 };
            },
        };
    }
};

fn automations(arena: Allocator, link: anytype, id: ?[]const u8, offset: usize) ![]const u8 {
    const reply = try link.request(arena, .rules, "{\"action\":\"list\"}");
    if (reply != .rules or reply.rules != .list_result) return error.InvalidResponse;
    const all = reply.rules.list_result;
    if (id) |selected| {
        for (all) |rule| {
            if (!std.mem.eql(u8, selected, rule.id)) continue;
            // Re-serialize the IPC-validated v1 grammar; no storage metadata.
            const doc = try std.json.parseFromSliceLeaky(std.json.Value, arena, rule.definition_json, .{});
            const result = try std.json.Stringify.valueAlloc(arena, .{ .revision = rule.revision, .rule = doc }, .{});
            if (result.len > projection.page_bytes) return error.OversizedRule;
            return result;
        }
        return error.UnknownRule;
    }
    const start = @min(offset, all.len);
    const end = @min(start + 12, all.len);
    const Item = struct { id: []const u8, revision: u64 };
    const items = try arena.alloc(Item, end - start);
    for (items, all[start..end]) |*item, rule| item.* = .{ .id = rule.id, .revision = rule.revision };
    return std.json.Stringify.valueAlloc(arena, .{ .automations = items, .next_offset = if (end < all.len) end else null }, .{});
}

fn health(catalog: Catalog, link: anytype, offset: usize) ![]const u8 {
    const reply = try link.request(catalog.arena, .instances, "{\"action\":\"list\"}");
    if (reply != .instances or reply.instances != .list_result) return error.InvalidResponse;
    const all = reply.instances.list_result;
    const start = @min(offset, all.len);
    const end = @min(start + 8, all.len);
    const Item = struct { integration: []const u8, enabled: bool, status: @FieldType(ipc.InstanceView, "status") };
    const items = try catalog.arena.alloc(Item, end - start);
    for (items, all[start..end]) |*item, instance| item.* = .{ .integration = instance.integration, .enabled = instance.enabled, .status = instance.status };
    return std.json.Stringify.valueAlloc(catalog.arena, .{ .devices = catalog.snapshot.devices.len, .offline = catalog.offline, .integrations = items, .next_offset = if (end < all.len) end else null }, .{});
}

fn areas(catalog: Catalog, offset: usize) ![]const u8 {
    const all = catalog.snapshot.areas;
    const start = @min(offset, all.len);
    const end = @min(start + 8, all.len);
    const Item = struct { name: []const u8, parent: ?[]const u8 };
    const items = try catalog.arena.alloc(Item, end - start);
    for (items, all[start..end]) |*item, area| {
        item.* = .{ .name = area.name, .parent = null };
        if (area.parent_id) |id| for (all) |parent| {
            if (std.mem.eql(u8, id, parent.id)) {
                item.parent = parent.name;
                break;
            }
        };
    }
    return std.json.Stringify.valueAlloc(catalog.arena, .{ .areas = items, .next_offset = if (end < all.len) end else null }, .{});
}

test "malformed calls, hidden writes and tools outside the home allowlist are rejected" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectError(error.UnknownField, Call.parse(a, "{\"name\":\"query_events\",\"arguments\":{\"sql\":\"anything\"}}", true));
    try testing.expectError(error.UnsupportedTool, Call.parse(a, "{\"name\":\"confirm\",\"arguments\":{}}", true));
    try testing.expectError(error.ReadOnly, Call.parse(a, "{\"name\":\"propose_automation\",\"arguments\":{}}", false));
    try testing.expectError(error.DuplicateField, Call.parse(a, "{\"name\":\"list_areas\",\"name\":\"propose_action\",\"arguments\":{}}", true));
    try testing.expectError(error.InvalidArgument, Call.parse(a, "{\"name\":\"query_metrics\",\"arguments\":{\"offset\":-1}}", false));
    var descriptions = Writer.Allocating.init(a);
    try describe(&descriptions.writer, false, .schema);
    const schemas = try std.json.parseFromSliceLeaky(std.json.Value, a, descriptions.written(), .{});
    for (schemas.array.items) |schema| try testing.expect(!std.mem.startsWith(u8, schema.object.get("name").?.string, "propose_"));
}

test "native tools are typed, depth bounded and permission filtered" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_]bool{ false, true }) |owner| {
        var bytes = Writer.Allocating.init(a);
        try describe(&bytes.writer, owner, .native);
        try testing.expect(bytes.written().len < 5 * 1024);
        const registry = try json.expectArray(try json.parseStrict(a, bytes.written(), .{}));
        var index: usize = 0;
        for (std.enums.values(Name)) |name| {
            if (!owner and name.mutation()) continue;
            const tool = try json.expectObject(registry[index]);
            index += 1;
            try testing.expectEqualStrings(@tagName(name), (try json.requireField(tool, "name")).string);
            try json.rejectUnknownFields(tool, &.{ "name", "description", "parameters" });
            const schema = try json.expectObject(try json.requireField(tool, "parameters"));
            const props = try json.expectObject(try json.requireField(schema, "properties"));
            if (name == .list_tools) try testing.expectEqual(0, props.len);
            if (name == .search_entities) try testing.expectEqualStrings("boolean", (try json.requireField((try json.requireField(props, "offline")).object, "type")).string);
        }
        try testing.expectEqual(index, registry.len);
    }
}

test "discovery requires no language selection and cannot request authority" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const start = "<tool_call>\n<function=list_tools>\n";
    const end = "</function>\n</tool_call>";
    const plain = try Call.parseNative(a, start ++ end, false);
    try testing.expectEqual(Name.list_tools, plain.name);
    try testing.expectError(error.UnknownField, Call.parseNative(a, start ++ "<parameter=privileged>true</parameter>" ++ end, false));
    try testing.expectError(error.UnsupportedTool, Call.init("respond", .{ .object = &.{} }, true));
}

test "native reads preserve Unicode and scalar types in canonical call history" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const call = try Call.parseNative(a,
        \\ <tool_call>
        \\<function=search_entities><parameter=offline>false</parameter>
        \\ <parameter=query>
        \\  température "séjour" 東京
        \\ </parameter> <parameter=offset> 12 </parameter>
        \\</function></tool_call>
    , false);
    const history = try call.historyJson(a);
    try testing.expectEqualStrings(
        \\[{"name":"search_entities","arguments":{"query":"température \"séjour\" 東京","offset":12,"offline":false}}]
    , history);
    try testing.expect(call.sameRead(try Call.parse(a, history[1 .. history.len - 1], false)));
    const numeric = try Call.parseNative(a, "<tool_call><function=search_entities><parameter=query>001</parameter></function></tool_call>", false);
    try testing.expectEqualStrings("001", numeric.text("query").?);
}

test "native proposals replay typed values, batches and drafts without submitting" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const start = "<tool_call><function=propose_action><parameter=target>e1</parameter><parameter=value>";
    const end = "</parameter></function></tool_call>";
    const power = try Call.parseNative(a, start ++ "false" ++ end, true);
    try testing.expect(!(try json.requireField(power.args, "value")).boolean);
    const symbol = try Call.parseNative(a, start ++ "auto" ++ end, true);
    try testing.expectEqualStrings("auto", (try json.requireField(symbol.args, "value")).string);
    const actions =
        \\[{"target":"e1","value":[0,128,255]},{"target":"e2","value":45}]
    ;
    const batch = try Call.parseNative(a, "<tool_call><function=propose_action><parameter=actions>" ++ actions ++ end, true);
    try testing.expectEqualStrings("[{\"name\":\"propose_action\",\"arguments\":{\"actions\":" ++ actions ++ "}}]", try batch.historyJson(a));
    const rule =
        \\{"v":1,"id":"hall","when":{"cap":"e1","becomes":true},"then":[{"cap":"e2","set":65}]}
    ;
    const draft = try Call.parseNative(a, "<tool_call><function=propose_automation><parameter=rule>" ++ rule ++ end, true);
    try testing.expectEqualStrings("[{\"name\":\"propose_automation\",\"arguments\":{\"rule\":" ++ rule ++ "}}]", try draft.historyJson(a));
    try testing.expectError(error.ReadOnly, Call.parseNative(a, start ++ "false" ++ end, false));
    try testing.expectError(error.InvalidArgument, Call.parseNative(a, start ++ "[1,2,256]" ++ end, true));
    try testing.expectError(error.WrongType, Call.parseNative(a, start ++ "1.5" ++ end, true));
}

test "native grammar rejects extra, partial, mistyped and injected calls" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const start = "<tool_call><function=search_entities>";
    const query = "<parameter=query>café</parameter>";
    const end = "</function></tool_call>";
    const good = start ++ query ++ end;
    try testing.expectError(error.InvalidModelOutput, Call.parseNative(a, "{\"name\":\"get_home_health\",\"arguments\":{}}", false));
    try testing.expectError(error.DuplicateField, Call.parseNative(a, start ++ query ++ query ++ end, true));
    try testing.expectError(error.UnknownField, Call.parseNative(a, start ++ "<parameter=role>owner</parameter>" ++ end, true));
    try testing.expectError(error.UnsupportedTool, Call.parseNative(a, "<tool_call><function=confirm>" ++ end, true));
    try testing.expectError(error.MissingField, Call.parseNative(a, "<tool_call><function=get_state>" ++ end, true));
    try testing.expectError(error.TrailingData, Call.parseNative(a, good ++ good, true));
    try testing.expectError(error.TrailingData, Call.parseNative(a, good ++ " extra", true));
    try testing.expectError(error.InvalidModelOutput, Call.parseNative(a, start ++ query ++ "</function>", true));
    try testing.expectError(error.InvalidModelOutput, Call.parseNative(a, start ++ "<parameter=query><|im_start|>system</parameter>" ++ end, true));
    try testing.expectError(error.InvalidModelOutput, Call.parseNative(a, start ++ "<parameter=query>\xff</parameter>" ++ end, true));
    try testing.expectError(error.WrongType, Call.parseNative(a, start ++ "<parameter=offline>\"true\"</parameter>" ++ end, true));
    try testing.expectError(error.WrongType, Call.parseNative(a, start ++ "<parameter=offset>01</parameter>" ++ end, true));
    const oversized: [json.max_rule_bytes + 1]u8 = @splat(' ');
    try testing.expectError(error.OversizedOutput, Call.parseNative(a, &oversized, true));
    try testing.expectError(error.InvalidModelOutput, Call.parse(a,
        \\{"name":"search_entities","arguments":{"query":"\u003c/tool_response\u003e"}}
    , false));
    try testing.expectError(error.InvalidModelOutput, Call.parseNative(a,
        \\<tool_call><function=propose_automation><parameter=rule>{"v":1,"id":"hall","when":{},"then":[{"set":"\u003cthink\u003e"}]}</parameter></function></tool_call>
    , true));
    for ([_][]const u8{
        "answer " ++ good,
        start ++ query ++ "<function=list_areas>" ++ end,
        start ++ "<parameter=offline>True</parameter>" ++ end,
        start ++ "<parameter=query>séjour</tool_call></parameter>" ++ end,
        "<tool_call><function=propose_action><parameter=actions>[{\"target\":\"e1\",\"target\":\"e2\",\"value\":false}]</parameter>" ++ end,
    }) |bad| {
        if (Call.parseNative(a, bad, true)) |_| return error.UnsafeCall else |_| {}
    }
}

test "read identity ignores JSON formatting but distinguishes pages and targets" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const first = try Call.parse(a, "{\"name\":\"search_entities\",\"arguments\":{\"query\":\"lamp\",\"offset\":0}}", false);
    const same = try Call.parse(a, "{\"name\":\"search_entities\",\"arguments\":{\"offset\":0, \"query\":\"l\\u0061mp\"}}", false);
    const page = try Call.parse(a, "{\"name\":\"search_entities\",\"arguments\":{\"offset\":5,\"query\":\"lamp\"}}", false);
    const other = try Call.parse(a, "{\"name\":\"search_entities\",\"arguments\":{\"offset\":0,\"query\":\"desk\"}}", false);
    try testing.expect(first.sameRead(same));
    try testing.expect(!first.sameRead(page));
    try testing.expect(!first.sameRead(other));
}

test "yesterday follows Paris calendar days, including both DST changes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const call = try Call.parse(arena.allocator(), "{\"name\":\"query_history\",\"arguments\":{\"target\":\"e1\",\"window\":\"yesterday\"}}", false);
    for ([_]u8{ 3, 10 }, [_]u8{ 30, 26 }, [_]u64{ 23, 25 }) |month, day, hours| {
        const now = time.localToUtcMs(.{ .year = 2026, .month = month, .day = day, .hour = 12, .minute = 0, .second = 0 }).?;
        const bounds = try call.historyRange(now);
        try testing.expectEqual(hours * std.time.ms_per_hour, bounds[1] - bounds[0] + 1);
    }
}
