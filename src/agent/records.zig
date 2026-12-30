const std = @import("std");
const storage = @import("storage");
const home = @import("home");
const rules = @import("rules");
const json = @import("ai").json;

const Allocator = std.mem.Allocator;
const Stmt = storage.sqlite.Stmt;
const max_bytes = 2304;
const page_size = 10;

pub const Records = struct {
    path: []const u8 = "/var/lib/home/homed.db",

    fn open(self: Records, arena: Allocator) !*storage.Storage {
        return storage.Storage.openReadOnly(arena, .{
            .path = self.path,
            .max_readers = 1,
            .busy_timeout_ms = 50,
            .read_timeout_ms = 250,
        });
    }

    pub fn events(self: Records, arena: Allocator, event_id: ?u64, before_id: ?u64, target: ?[]const u8) ![]const u8 {
        if (event_id != null and before_id != null) return error.InvalidArgument;
        const key = event_id orelse before_id orelse std.math.maxInt(i64);
        if (key == 0 or key > std.math.maxInt(i64)) return error.InvalidArgument;
        const filter = if (target) |text| try decodeId(text) else null;
        const db = try self.open(arena);
        defer db.deinit();
        var tx = try db.beginRead();
        defer tx.deinit();
        const conn = try tx.database();
        // The list never loads event payloads. Only a selected event can
        // contribute its typed cause and decision fields.
        const columns = "SELECT id, utc_ms, kind, capability_id, cause_event_id";
        var stmt = try conn.prepare(if (event_id != null)
            columns ++ ", payload_redacted_json FROM events WHERE id=?1 AND (?2 IS NULL OR capability_id=?2)"
        else
            columns ++ " FROM events WHERE id<=?1 AND (?2 IS NULL OR capability_id=?2) ORDER BY id DESC LIMIT ?3");
        defer stmt.finalize();
        try stmt.bindU64(1, if (before_id != null) key - 1 else key);
        try stmt.bindOptionalPublicId(2, filter);
        if (event_id == null) try stmt.bindU64(3, page_size + 1);
        var items: [page_size]Event = undefined;
        var n: usize = 0;
        var next: ?u64 = null;
        while (try stmt.step()) {
            if (n == items.len) {
                next = items[n - 1].event_id;
                break;
            }
            const event = &items[n];
            event.* = .{
                .event_id = try unsigned(&stmt, 0),
                .utc_ms = try unsigned(&stmt, 1),
                .kind = try tag(Event.Kind, stmt.columnText(2)),
                .target = if (stmt.columnIsNull(3)) null else try publicId(arena, &stmt, 3),
                .cause_event_id = if (stmt.columnIsNull(4)) null else try unsigned(&stmt, 4),
            };
            if (event.event_id == 0) return error.InvalidRecord;
            if (event_id != null) {
                const payload = stmt.columnText(5) orelse return error.InvalidRecord;
                event.explain(arena, payload) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidRecord,
                };
            }
            n += 1;
        }
        if (event_id != null and n == 0) return error.NotFound;
        return render(arena, .{ .events = items[0..n], .truncated = next != null, .next_before_id = next });
    }

    pub fn commands(self: Records, arena: Allocator, target: ?[]const u8) ![]const u8 {
        const filter = if (target) |text| try decodeId(text) else null;
        const db = try self.open(arena);
        defer db.deinit();
        var tx = try db.beginRead();
        defer tx.deinit();
        const conn = try tx.database();
        var stmt = try conn.prepare(
            \\SELECT command_id, capability_id, status, created_utc_ms, updated_utc_ms
            \\FROM commands WHERE (?1 IS NULL OR capability_id=?1)
            \\ORDER BY created_utc_ms DESC, rowid DESC LIMIT ?2
        );
        defer stmt.finalize();
        try stmt.bindOptionalPublicId(1, filter);
        try stmt.bindU64(2, page_size + 1);
        var items: [page_size]struct {
            command_id: []const u8,
            target: []const u8,
            status: storage.CommandStatus,
            created_utc_ms: u64,
            updated_utc_ms: u64,
        } = undefined;
        var n: usize = 0;
        while (n < items.len and try stmt.step()) : (n += 1) {
            items[n] = .{
                .command_id = try publicId(arena, &stmt, 0),
                .target = try publicId(arena, &stmt, 1),
                .status = try tag(storage.CommandStatus, stmt.columnText(2)),
                .created_utc_ms = try unsigned(&stmt, 3),
                .updated_utc_ms = try unsigned(&stmt, 4),
            };
        }
        return render(arena, .{ .commands = items[0..n], .truncated = n == items.len and try stmt.step() });
    }

    pub fn history(self: Records, arena: Allocator, target: []const u8, start_ms: u64, end_ms: u64, resolution: storage.HistoryResolution, cursor: ?[]const u8) ![]const u8 {
        const id = try decodeId(target);
        if (cursor) |text| if (text.len > 44) return error.InvalidCursor;
        const db = try self.open(arena);
        defer db.deinit();
        // Limit before querying: only storage knows the sequence tie-breaker
        // for the last raw row. Never clip a page behind its cursor.
        var scratch: [16 * 1024]u8 = undefined;
        var buffer = std.heap.FixedBufferAllocator.init(&scratch);
        const result = try db.queryHistory(buffer.allocator(), .{
            .capability_id = .{ .bytes = id },
            .start_utc_ms = start_ms,
            .end_utc_ms = end_ms,
            .resolution = resolution,
            .cursor = cursor,
            .limit = if (resolution == .raw) page_size else 5,
        });
        var rows: [page_size]Sample = undefined;
        for (result.rows, 0..) |row, i| {
            if (row.value == .symbol) try checkSymbol(row.value.symbol);
            rows[i] = .{
                .ts_utc_ms = row.observed_utc_ms,
                .value = .{ .value = row.value },
                .unit = row.unit,
                .quality = row.quality,
                .source = row.source,
                .sample_count = row.sample_count,
                .coverage_ms = row.coverage_ms,
                .average = row.average,
                .duration_true_ms = row.duration_true_ms,
                .duration_false_ms = row.duration_false_ms,
                .delta = row.delta,
                .reset_count = row.reset_count,
            };
        }
        return render(arena, .{
            .target = target,
            .start_ms = start_ms,
            .end_ms = end_ms,
            .resolution = resolution,
            .rows = rows[0..result.rows.len],
            .truncated = result.next_cursor != null,
            .next_cursor = result.next_cursor,
        });
    }
};

fn render(arena: Allocator, value: anytype) ![]const u8 {
    var out = std.Io.Writer.fixed(try arena.alloc(u8, max_bytes));
    try std.json.Stringify.value(value, .{ .emit_null_optional_fields = false }, &out);
    return out.buffered();
}

pub fn decodeId(text: []const u8) ![16]u8 {
    if (text.len != 32) return error.InvalidTarget;
    for (text) |ch| if (std.ascii.isUpper(ch)) return error.InvalidTarget;
    var id: home.PublicId = undefined;
    _ = std.fmt.hexToBytes(&id.bytes, text) catch return error.InvalidTarget;
    if (id.isNil()) return error.InvalidTarget;
    return id.bytes;
}

fn publicId(arena: Allocator, stmt: *Stmt, column: c_int) ![]const u8 {
    if (stmt.columnType(column) != 4) return error.InvalidRecord; // SQLITE_BLOB
    const id = home.PublicId{ .bytes = try stmt.columnPublicId(column) };
    if (id.isNil()) return error.InvalidRecord;
    const hex = try arena.create([32]u8);
    hex.* = std.fmt.bytesToHex(id.bytes, .lower);
    return hex;
}

fn unsigned(stmt: *Stmt, column: c_int) !u64 {
    if (stmt.columnType(column) != 1) return error.InvalidRecord; // SQLITE_INTEGER
    return std.math.cast(u64, stmt.columnInt(column)) orelse error.InvalidRecord;
}

fn tag(comptime T: type, text: ?[]const u8) !T {
    return std.meta.stringToEnum(T, text orelse return error.InvalidRecord) orelse error.InvalidRecord;
}

const Sample = struct {
    ts_utc_ms: u64,
    value: Scalar,
    unit: home.Unit,
    quality: home.Quality,
    source: home.Source,
    sample_count: ?u64,
    coverage_ms: ?u64,
    average: ?f64,
    duration_true_ms: ?u64,
    duration_false_ms: ?u64,
    delta: ?i64,
    reset_count: ?u64,
};

// Symbols are catalog entries, never free-form database text.
fn checkSymbol(text: []const u8) !void {
    inline for (@typeInfo(home.Kind).@"enum".field_names) |name| {
        const desc = comptime home.descriptor(@field(home.Kind, name));
        for (desc.enum_symbols) |allowed| if (std.mem.eql(u8, text, allowed)) return;
    }
    return error.InvalidRecord;
}

const Scalar = struct {
    value: home.Value,

    fn parse(value: json.Value) !Scalar {
        return .{ .value = switch (value) {
            .null => .{ .trigger = {} },
            .number => |raw| .{ .integer = try std.fmt.parseInt(i64, raw, 10) },
            .boolean => |b| .{ .boolean = b },
            .string => |text| blk: {
                try checkSymbol(text);
                break :blk .{ .symbol = text };
            },
            .array => |items| blk: {
                if (items.len != 3) return error.InvalidRecord;
                var rgb: [3]u8 = undefined;
                for (items, 0..) |item, i| rgb[i] = std.math.cast(u8, try json.expectInteger(item)) orelse return error.InvalidRecord;
                break :blk .{ .rgb = rgb };
            },
            .object => return error.InvalidRecord,
        } };
    }

    pub fn jsonStringify(self: Scalar, writer: *std.json.Stringify) !void {
        switch (self.value) {
            .trigger => try writer.write(null),
            .rgb => |rgb| try writer.write(.{ rgb[0], rgb[1], rgb[2] }),
            inline else => |v| try writer.write(v),
        }
    }
};

const Event = struct {
    const Kind = enum { rule_decision, command_intent };

    event_id: u64,
    utc_ms: u64,
    kind: Kind,
    target: ?[]const u8,
    cause_event_id: ?u64,
    decision: ?Decision = null,
    rule_id: ?[]const u8 = null,

    fn explain(self: *Event, arena: Allocator, payload: []const u8) !void {
        const fields = try json.expectObject(try json.parseStrict(arena, payload, .{ .max_bytes = 128 * 1024, .max_depth = 5 }));
        switch (self.kind) {
            .command_intent => {
                if (json.findField(fields, "cause")) |cause| {
                    if (!std.mem.eql(u8, try json.expectString(cause, 4), "rule")) return error.InvalidRecord;
                    const rule = try json.expectString(try json.requireField(fields, "rule_id"), 32);
                    _ = try decodeId(rule);
                    self.rule_id = rule;
                }
            },
            .rule_decision => {
                // Retention may have deleted the parent and nulled its FK.
                if (json.findField(fields, "cause_event_id")) |parent| {
                    if (parent != .null) {
                        const id = try number(parent);
                        if (id == 0 or id >= self.event_id or (self.cause_event_id != null and self.cause_event_id.? != id)) return error.InvalidRecord;
                        self.cause_event_id = id;
                    }
                }
                self.decision = try Decision.parse(arena, fields, self.target);
            },
        }
    }
};

fn number(value: json.Value) !u64 {
    if (value != .number) return error.InvalidRecord;
    return std.fmt.parseInt(u64, value.number, 10);
}

fn enumField(comptime T: type, fields: []const json.Field, key: []const u8) !T {
    return tag(T, try json.expectString(try json.requireField(fields, key), 64));
}

const Decision = struct {
    decision_id: u64,
    rule: []const u8,
    kind: rules.DecisionKind,
    trigger: struct {
        value: Scalar,
        quality: home.Quality,
        source: home.Source,
        observed_utc_ms: u64,
    },
    cause_id: u64,
    cause_chain: []const u64,
    conditions_met: bool,
    outcome: rules.DecisionOutcome,
    actions: []const Action,
    action_count: usize,
    truncated: bool,

    fn parse(arena: Allocator, fields: []const json.Field, target: ?[]const u8) !Decision {
        const rule = try json.expectString(try json.requireField(fields, "rule"), rules.max_id_len);
        if (!rules.validId(rule) or std.mem.findAny(u8, rule, ".:") != null) return error.InvalidRecord;
        const trigger = try json.expectObject(try json.requireField(fields, "trigger"));
        if (json.findField(trigger, "capability")) |id| {
            if (!std.mem.eql(u8, try json.expectString(id, 32), target orelse return error.InvalidRecord)) return error.InvalidRecord;
        }
        const chain = try json.expectArray(try json.requireField(fields, "cause_chain"));
        if (chain.len > (rules.Config{}).max_cause_depth) return error.InvalidRecord;
        const causes = try arena.alloc(u64, chain.len);
        for (chain, causes) |item, *cause| cause.* = try number(item);
        const items = try json.expectArray(try json.requireField(fields, "actions"));
        if (items.len > (rules.Config{}).max_results_per_decision) return error.InvalidRecord;
        const actions = try arena.alloc(Action, @min(4, items.len));
        for (items, 0..) |item, i| {
            const action = try Action.parse(try json.expectObject(item));
            if (i < actions.len) actions[i] = action;
        }
        return .{
            .decision_id = try number(try json.requireField(fields, "decision_id")),
            .rule = rule,
            .kind = try enumField(rules.DecisionKind, fields, "kind"),
            .trigger = .{
                .value = try Scalar.parse(try json.requireField(trigger, "value")),
                .quality = try enumField(home.Quality, trigger, "quality"),
                .source = try enumField(home.Source, trigger, "source"),
                .observed_utc_ms = try number(try json.requireField(trigger, "observed_utc_ms")),
            },
            .cause_id = try number(try json.requireField(fields, "cause_id")),
            .cause_chain = causes,
            .conditions_met = try json.expectBool(try json.requireField(fields, "conditions_met")),
            .outcome = try enumField(rules.DecisionOutcome, fields, "outcome"),
            .actions = actions,
            .action_count = items.len,
            .truncated = items.len > actions.len,
        };
    }
};

const Action = struct {
    index: u16,
    kind: rules.ActionKind,
    target: ?[]const u8,
    value: Scalar,
    status: rules.ActionStatus,
    command_status: ?storage.CommandStatus,
    policy_reason: @FieldType(rules.ActionResult, "policy_reason"),

    fn parse(fields: []const json.Field) !Action {
        const cap = try json.requireField(fields, "cap");
        if (cap != .string) return error.InvalidRecord;
        // Older rules may use qualified driver names, not public IDs.
        const id = decodeId(cap.string) catch null;
        const status = try json.requireField(fields, "command_status");
        return .{
            .index = std.math.cast(u16, try number(try json.requireField(fields, "index"))) orelse return error.InvalidRecord,
            .kind = try enumField(rules.ActionKind, fields, "kind"),
            .target = if (id != null) cap.string else null,
            .value = try Scalar.parse(try json.requireField(fields, "value")),
            .status = try enumField(rules.ActionStatus, fields, "status"),
            .command_status = if (status == .null) null else try tag(storage.CommandStatus, try json.expectString(status, 32)),
            .policy_reason = try enumField(@FieldType(rules.ActionResult, "policy_reason"), fields, "policy_reason"),
        };
    }
};

const fixture = struct {
    const first = home.PublicId{ .bytes = @splat(0xab) };
    const second = home.PublicId{ .bytes = @splat(0xcd) };
    const target = "abababababababababababababababab";
    const other = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    fn path(arena: std.mem.Allocator, tmp: *std.testing.TmpDir) ![]const u8 {
        var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const n = try tmp.dir.realPath(std.testing.io, &buf);
        return std.fs.path.join(arena, &.{ buf[0..n], "records.db" });
    }

    fn open(db_path: []const u8) !*storage.Storage {
        const db = try storage.Storage.open(std.testing.allocator, .{ .path = db_path, .transition_batch_ms = 0, .checkpoint_interval_ms = 0 });
        errdefer db.deinit();
        const instance = home.PublicId{ .bytes = @splat(1) };
        const device = home.PublicId{ .bytes = @splat(2) };
        try db.putInstance(.{ .id = instance, .integration = "fixture", .external_id = "private", .config_version = 1, .config_json = "{}", .secret_ref = "secret:private" });
        try db.putDevice(.{ .id = device, .instance_id = instance, .external_device_id = "private" });
        try db.putCapability(.{ .id = first, .device_id = device, .endpoint = "a", .kind = .temperature, .descriptor_json = "{}" });
        try db.putCapability(.{ .id = second, .device_id = device, .endpoint = "b", .kind = .power, .descriptor_json = "{}" });
        return db;
    }

    fn json(arena: std.mem.Allocator, text: []const u8) !std.json.ObjectMap {
        try std.testing.expect(text.len <= 2304);
        for (text) |ch| try std.testing.expect(ch >= 0x20 and ch != 0x7f);
        try std.testing.expect(std.mem.find(u8, text, "private") == null);
        return (try std.json.parseFromSliceLeaky(std.json.Value, arena, text, .{})).object;
    }
};

test "records: scoped audit and event pages, stored rule causes and effects without sensitive fields or writes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    const records = Records{ .path = try fixture.path(arena, &tmp) };
    try std.testing.expectError(error.DurabilityFailure, records.commands(arena, null));
    try std.testing.expect(!storage.sqlite.pathExists(records.path));
    const db = try fixture.open(records.path);
    defer db.deinit();
    for (0..24) |i| {
        const id = if (i == 23) fixture.second else fixture.first;
        _ = try db.commitCommandIntent(.{
            .principal = "private",
            .command_id = @splat(@intCast(i + 1)),
            .fingerprint = @splat(3),
            .capability_id = id,
            .created_utc_ms = 100 + i,
            .request_redacted_json = "{\"private\":true}",
            .audit_event = .{ .utc_ms = 100 + i, .kind = "command_intent", .actor = "private", .capability_id = id },
        });
    }
    const decision_id = try db.appendEvent(.{
        .utc_ms = 200,
        .kind = "rule_decision",
        .capability_id = fixture.first,
        .actor = "private",
        .cause_event_id = 1,
        .payload_redacted_json =
        \\{"decision_id":42,"rule":"cool-evening","kind":"edge","principal":"private",
        \\"trigger":{"cap":"private:alias","capability":"abababababababababababababababab","value":201,"quality":"confirmed","source":"driver","observed_utc_ms":190},
        \\"cause_id":7,"cause_chain":[2,7],"cause_event_id":1,"conditions_met":true,"outcome":"fired",
        \\"actions":[{"index":0,"kind":"set","cap":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","value":false,"status":"accepted","policy_reason":"none","command_status":"submitted","config":"private"}]}
        ,
    });
    const wal = try std.fmt.allocPrint(arena, "{s}-wal", .{records.path});
    const wal_size = storage.sqlite.fileSize(wal).?;
    const commands = try fixture.json(arena, try records.commands(arena, fixture.target));
    try std.testing.expect(commands.get("truncated").?.bool);
    const recent = commands.get("commands").?.array.items;
    try std.testing.expectEqual(122, recent[0].object.get("created_utc_ms").?.integer);
    for (recent) |item| {
        try std.testing.expectEqualStrings(fixture.target, item.object.get("target").?.string);
        try std.testing.expectEqualStrings("accepted", item.object.get("status").?.string);
    }
    const events = try fixture.json(arena, try records.events(arena, null, null, fixture.target));
    const before: u64 = @intCast(events.get("next_before_id").?.integer);
    const page = try fixture.json(arena, try records.events(arena, null, before, fixture.target));
    try std.testing.expectEqual(@as(i64, @intCast(before - 1)), page.get("events").?.array.items[0].object.get("event_id").?.integer);
    try std.testing.expectError(error.NotFound, records.events(arena, @intCast(decision_id), null, fixture.other));
    const exact = try fixture.json(arena, try records.events(arena, @intCast(decision_id), null, fixture.target));
    const event = exact.get("events").?.array.items[0].object;
    try std.testing.expectEqual(1, event.get("cause_event_id").?.integer);
    const decision = event.get("decision").?.object;
    try std.testing.expectEqualStrings("cool-evening", decision.get("rule").?.string);
    try std.testing.expectEqual(201, decision.get("trigger").?.object.get("value").?.integer);
    try std.testing.expectEqual(2, decision.get("cause_chain").?.array.items[0].integer);
    try std.testing.expectEqualStrings("fired", decision.get("outcome").?.string);
    const effect = decision.get("actions").?.array.items[0].object;
    try std.testing.expect(!effect.get("value").?.bool);
    try std.testing.expectEqualStrings("submitted", effect.get("command_status").?.string);
    try std.testing.expectEqual(wal_size, storage.sqlite.fileSize(wal).?);
}

test "records: raw values and sequence cursors stay scoped; summaries preserve units, count, coverage and durations" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    const records = Records{ .path = try fixture.path(arena, &tmp) };
    const db = try fixture.open(records.path);
    defer db.deinit();
    for (0..24) |i| {
        _ = try db.observe(.{ .capability_id = fixture.first, .observed_utc_ms = 100, .observation_seq = i + 1, .value = .{ .integer = @intCast(200 + i) } });
    }
    _ = try db.observe(.{ .capability_id = fixture.second, .observed_utc_ms = 100, .observation_seq = 1, .value = .{ .boolean = false } });
    _ = try db.buildHistorySummaries(.{ .now_ms = storage.history.hour_ms * 2, .resolution = .hourly });
    const raw = try fixture.json(arena, try records.history(arena, fixture.target, 0, 100, .raw, null));
    const rows = raw.get("rows").?.array.items;
    try std.testing.expectEqual(200, rows[0].object.get("value").?.integer);
    try std.testing.expectEqualStrings("confirmed", rows[0].object.get("quality").?.string);
    try std.testing.expectEqualStrings("celsius_tenths", rows[0].object.get("unit").?.string);
    const more = try fixture.json(arena, try records.history(arena, fixture.target, 0, 100, .raw, raw.get("next_cursor").?.string));
    try std.testing.expectEqual(rows[rows.len - 1].object.get("value").?.integer + 1, more.get("rows").?.array.items[0].object.get("value").?.integer);
    const hourly = try fixture.json(arena, try records.history(arena, fixture.target, 0, 100, .hourly, null));
    const gauge = hourly.get("rows").?.array.items[0].object;
    try std.testing.expectEqual(24, gauge.get("sample_count").?.integer);
    try std.testing.expectEqual(223, gauge.get("value").?.integer);
    try std.testing.expect(gauge.contains("average"));
    const power = try fixture.json(arena, try records.history(arena, fixture.other, 0, 100, .hourly, null));
    const binary = power.get("rows").?.array.items[0].object;
    try std.testing.expectEqual(@as(i64, storage.history.hour_ms - 100), binary.get("duration_false_ms").?.integer);
    try std.testing.expectEqual(0, binary.get("duration_true_ms").?.integer);
    try std.testing.expectError(error.InvalidCursor, records.history(arena, fixture.target, 0, 100, .raw, "hourly:0"));
}

test "records: invalid filters and malformed decisions fail closed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    const records = Records{ .path = try fixture.path(arena, &tmp) };
    const db = try fixture.open(records.path);
    defer db.deinit();
    for ([_][]const u8{ "", "00000000000000000000000000000000", "ABABABABABABABABABABABABABABABAB", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "' OR 1=1 --" }) |target| {
        try std.testing.expectError(error.InvalidTarget, records.commands(arena, target));
        try std.testing.expectError(error.InvalidTarget, records.events(arena, null, null, target));
        try std.testing.expectError(error.InvalidTarget, records.history(arena, target, 0, 100, .raw, null));
    }
    try std.testing.expectError(error.InvalidArgument, records.events(arena, 1, 2, null));
    for ([_][]const u8{ "{", "{\"rule\":\"private\"}", "{\"decision_id\":1,\"decision_id\":2}" }) |payload| {
        const id = try db.appendEvent(.{ .utc_ms = 1, .kind = "rule_decision", .payload_redacted_json = payload });
        try std.testing.expectError(error.InvalidRecord, records.events(arena, @intCast(id), null, null));
    }
}
