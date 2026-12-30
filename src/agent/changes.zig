//! Inert, turn-scoped changes. Only apply (after local confirmation) may submit them.
const std = @import("std");
const ai = @import("ai");
const json = ai.json;
const h = @import("home");
const ipc = @import("ipc");
const rules = @import("rules");
const decodeId = @import("records.zig").decodeId;

const Fixture = struct {
    const lamp = "e1234567890123456789012345678901";
    const level = "22222222222222222222222222222222";
    const snapshot: ipc.SnapshotState = .{
        .snapshot_id = "s",
        .epoch = "boot",
        .revision = 14,
        .areas = &.{.{ .id = "room", .name = "Hall\x1b[2J" }},
        .devices = &.{.{ .id = "light", .instance_id = "bridge", .area_id = "room", .name = "Lamp\n\u{202e}", .available = true }},
        .descriptors = &.{
            .{ .target = lamp, .device_id = "light", .kind = .power, .unit = "boolean", .access = .read_write },
            .{ .target = level, .device_id = "light", .kind = .brightness, .unit = "percent", .access = .read_write, .min = 0, .max = 80, .step = 5 },
        },
        .observations = &.{
            .{ .target = lamp, .device_id = "light", .value = .{ .boolean = true }, .quality = .confirmed, .revision = 7, .observed_utc_ms = 10 },
            .{ .target = level, .device_id = "light", .value = .{ .integer = 50 }, .quality = .confirmed, .revision = 14, .observed_utc_ms = 10 },
        },
    };
    const batch =
        \\{"actions":[{"target":"e1","value":false},{"target":"e2","value":60}]}
    ;
    const draft =
        \\{"rule":{"v":1,"id":"hall","when":{"cap":"e1","becomes":true},"then":[{"cap":"e2","set":65}]}}
    ;
    const old = "{\"v\":1,\"id\":\"hall\",\"when\":{\"cap\":\"" ++ lamp ++ "\",\"becomes\":true},\"then\":[{\"cap\":\"" ++ level ++ "\",\"set\":25}]}";

    views: []const ipc.RuleView = &.{},
    commands: [8]ipc.CommandBody = undefined,
    count: usize = 0,
    status: ipc.CommandStatus = .confirmed,
    disconnect: bool = false,
    now: u64 = 10,
    elapsed: u64 = 0,
    mutation: ?ipc.RulesBody = null,
    conflict: bool = false,

    fn nowMs(self: *Fixture) u64 {
        return self.now;
    }

    fn commandId(self: *Fixture) ![32]u8 {
        return commandHex(self.count + 1);
    }

    fn apply(self: *Fixture, plan: Plan, arena: std.mem.Allocator, current: *const ipc.SnapshotState, out: *std.Io.Writer) !void {
        try plan.submit(arena, current, self, out, 100, self);
    }

    fn request(self: *Fixture, arena: std.mem.Allocator, kind: ipc.EnvelopeKind, body: []const u8) !ipc.Body {
        self.now += self.elapsed;
        const wire = try std.fmt.allocPrint(arena, "{{\"v\":1,\"kind\":\"{s}\",\"request_id\":\"test\",\"body\":{s}}}", .{ @tagName(kind), body });
        const parsed = (try ipc.parseEnvelope(arena, wire)).body;
        if (parsed == .command) {
            self.commands[self.count] = parsed.command;
            self.count += 1;
            if (self.disconnect) return error.Disconnected;
            return .{ .result = .{ .command_id = parsed.command.command_id, .status = self.status } };
        }
        if (parsed.rules == .list) return .{ .rules = .{ .list_result = self.views } };
        self.mutation = parsed.rules;
        if (self.conflict) return .{ .@"error" = .{ .code = "conflict", .message = "", .retryable = false } };
        return .{ .rules = switch (parsed.rules) {
            .put => |p| .{ .put_result = .{ .rule = p.rule, .revision = p.expected_revision + 1 } },
            .delete => |d| .{ .delete_result = .{ .rule_id = d.rule_id } },
            else => return error.InvalidRequest,
        } };
    }

    fn prepare(self: *Fixture, arena: std.mem.Allocator, tool: []const u8, input: []const u8) !Plan {
        const args = try json.expectObject(try json.parseStrict(arena, input, .{}));
        return Plan.prepare(arena, &snapshot, self, tool, args);
    }
};

test "review is inert, escapes labels and binds exact identities and per-target revisions" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    var link = Fixture{};
    var out = std.Io.Writer.Allocating.init(arena);
    const plan = try link.prepare(arena, "propose_action", Fixture.batch);
    try plan.review(&out.writer);
    try std.testing.expectEqual(0, link.count);
    for ([_][]const u8{ "Lamp", "Hall", Fixture.lamp, Fixture.level, "power", "percent", "true", "false", "50", "60" }) |part|
        try std.testing.expect(std.mem.find(u8, out.written(), part) != null);
    for (out.written()) |c| try std.testing.expect(c == '\n' or (c >= 32 and c < 127));
    // Unrelated sensor updates must not make review impossible in busy homes.
    var changed = Fixture.snapshot;
    changed.revision += 1;
    try link.apply(plan, arena, &changed, &out.writer);
    try std.testing.expectEqual(2, link.count);
    const first = link.commands[0];
    try std.testing.expectEqualStrings(Fixture.lamp, first.target);
    try std.testing.expectEqualStrings("boot", first.expected_epoch);
    try std.testing.expectEqual(7, first.expected_revision);
    try std.testing.expect(!first.value.boolean);
    try std.testing.expectEqual(60, link.commands[1].value.integer);
    try std.testing.expect(!std.mem.eql(u8, first.command_id, link.commands[1].command_id));
    try std.testing.expect(std.mem.find(u8, out.written(), "confirmed") != null);
}

test "reject malformed actions, alias duplicates, and changes to any reviewed target before the first send" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    var link = Fixture{};
    var out = std.Io.Writer.Allocating.init(arena);
    try std.testing.expectEqual(0, try resolve(&Fixture.snapshot, Fixture.lamp));
    for ([_][]const u8{ "e0", "e01", "e+1", "e1_0", "e3", "light" }) |bad|
        try std.testing.expectError(error.UnknownTarget, resolve(&Fixture.snapshot, bad));
    for ([_][]const u8{
        "{\"target\":\"e1\",\"value\":1}",
        "{\"target\":\"e2\",\"value\":85}",
        "{\"target\":\"e2\",\"value\":51}",
        "{\"target\":\"e1\",\"value\":true,\"role\":\"owner\"}",
        "{\"actions\":[]}",
        "{\"actions\":[{\"target\":\"e1\",\"value\":true},{\"target\":\"" ++ Fixture.lamp ++ "\",\"value\":false}]}",
    }) |input| {
        if (link.prepare(arena, "propose_action", input)) |_| return error.UnsafePlan else |_| {}
    }
    const plan = try link.prepare(arena, "propose_action", Fixture.batch);
    var fresh = Fixture.snapshot;
    fresh.epoch = "different-controller";
    try std.testing.expectError(error.StalePlan, link.apply(plan, arena, &fresh, &out.writer));
    fresh = Fixture.snapshot;
    var descriptors = Fixture.snapshot.descriptors[0..2].*;
    descriptors[0].access = .read;
    fresh.descriptors = &descriptors;
    try std.testing.expectError(error.StalePlan, link.apply(plan, arena, &fresh, &out.writer));
    fresh = Fixture.snapshot;
    var obs = Fixture.snapshot.observations[0..2].*;
    fresh.observations = &obs;
    obs[1].revision += 1;
    try std.testing.expectError(error.StalePlan, link.apply(plan, arena, &fresh, &out.writer));
    obs[1] = Fixture.snapshot.observations[1];
    obs[1].pending_command_id = "pending";
    try std.testing.expectError(error.StalePlan, link.apply(plan, arena, &fresh, &out.writer));
    obs[1].pending_command_id = null;
    obs[1].quality = .stale;
    try std.testing.expectError(error.StalePlan, link.apply(plan, arena, &fresh, &out.writer));
    fresh = Fixture.snapshot;
    fresh.areas = &.{.{ .id = "room", .name = "New" }};
    try std.testing.expectError(error.StalePlan, link.apply(plan, arena, &fresh, &out.writer));
    try std.testing.expectEqual(0, link.count);
}

test "ambiguous command stops the batch and leaves its ID for reconciliation" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    var link = Fixture{ .disconnect = true };
    var out = std.Io.Writer.Allocating.init(arena);
    const plan = try link.prepare(arena, "propose_action", Fixture.batch);
    try std.testing.expectError(error.OutcomeUnknown, link.apply(plan, arena, &Fixture.snapshot, &out.writer));
    try std.testing.expectEqual(1, link.count);
    try std.testing.expect(std.mem.find(u8, out.written(), link.commands[0].command_id) != null);
}

test "rule drafts resolve references before review, use versioned IPC, and surface conflicts" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    var link = Fixture{};
    var out = std.Io.Writer.Allocating.init(arena);
    const create = try link.prepare(arena, "propose_automation", Fixture.draft);
    try create.review(&out.writer);
    try std.testing.expect(link.mutation == null);
    try link.apply(create, arena, &Fixture.snapshot, &out.writer);
    const put = link.mutation.?.put;
    try std.testing.expectEqual(0, put.expected_revision);
    try std.testing.expect(std.mem.find(u8, put.rule, Fixture.level) != null);
    try std.testing.expect(std.mem.find(u8, put.rule, Fixture.lamp) != null);
    try std.testing.expect(std.mem.find(u8, out.written(), put.rule) != null);
    link.views = &.{.{ .id = "hall", .definition_json = Fixture.old, .revision = 4 }};
    link.mutation = null;
    const replace = try link.prepare(arena, "propose_automation", Fixture.draft);
    try replace.review(&out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), Fixture.old) != null);
    link.conflict = true;
    try std.testing.expectError(error.Conflict, link.apply(replace, arena, &Fixture.snapshot, &out.writer));
    try std.testing.expectEqual(4, link.mutation.?.put.expected_revision);
    link.conflict = false;
    const remove = try link.prepare(arena, "propose_delete_automation", "{\"id\":\"hall\"}");
    try link.apply(remove, arena, &Fixture.snapshot, &out.writer);
    try std.testing.expectEqual(4, link.mutation.?.delete.expected_revision);
    link.mutation = null;
    const stale = try link.prepare(arena, "propose_delete_automation", "{\"id\":\"hall\"}");
    link.views = &.{.{ .id = "hall", .definition_json = put.rule, .revision = 4 }};
    try std.testing.expectError(error.Conflict, link.apply(stale, arena, &Fixture.snapshot, &out.writer));
    try std.testing.expect(link.mutation == null);
}

test "rule validation denies hidden scenes and nested writes outside descriptor limits" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    var link = Fixture{};
    for ([_][]const u8{
        "{\"scene\":\"hidden\"}",
        "{\"cap\":\"e3\",\"set\":false}",
        "{\"timer\":{\"name\":\"late\",\"after_s\":60,\"then\":[{\"cap\":\"e2\",\"set\":85}]}}",
    }) |step| {
        const input = try std.mem.concat(arena, u8, &.{ "{\"rule\":{\"v\":1,\"id\":\"hall\",\"when\":{\"cap\":\"e1\",\"becomes\":true},\"then\":[", step, "]}}" });
        if (link.prepare(arena, "propose_automation", input)) |_| return error.UnsafePlan else |_| {}
    }
    try std.testing.expect(link.mutation == null);
}

test "a saved rule's original targets are reviewed and revalidated even on deletion" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    var out = std.Io.Writer.Allocating.init(arena);
    var link = Fixture{ .views = &.{.{ .id = "hall", .definition_json = Fixture.old, .revision = 4 }} };
    const remove = try link.prepare(arena, "propose_delete_automation", "{\"id\":\"hall\"}");
    try remove.review(&out.writer);
    try std.testing.expect(std.mem.find(u8, out.written(), "Lamp") != null);
    var fresh = Fixture.snapshot;
    var device = fresh.devices[0];
    device.available = false;
    fresh.devices = &.{device};
    try std.testing.expectError(error.StalePlan, link.apply(remove, arena, &fresh, &out.writer));
    try std.testing.expect(link.mutation == null);
}

test "command rejection is reported without sending the rest of the batch" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    var out = std.Io.Writer.Allocating.init(arena);
    var link = Fixture{ .status = .rejected };
    const batch = try link.prepare(arena, "propose_action", Fixture.batch);
    try link.apply(batch, arena, &Fixture.snapshot, &out.writer);
    try std.testing.expectEqual(1, link.count);
    try std.testing.expect(std.mem.find(u8, out.written(), "rejected") != null);
}

test "expiry during command dispatch or rule recheck prevents further writes" {
    var pool = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer pool.deinit();
    const arena = pool.allocator();
    var out = std.Io.Writer.Allocating.init(arena);
    var link = Fixture{ .elapsed = 90 };
    const batch = try link.prepare(arena, "propose_action", Fixture.batch);
    try std.testing.expectError(error.Expired, link.apply(batch, arena, &Fixture.snapshot, &out.writer));
    try std.testing.expectEqual(1, link.count);
    link = .{};
    const create = try link.prepare(arena, "propose_automation", Fixture.draft);
    link.elapsed = 90;
    try std.testing.expectError(error.Expired, link.apply(create, arena, &Fixture.snapshot, &out.writer));
    try std.testing.expect(link.mutation == null);
}

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

pub fn publicId(id: []const u8) bool {
    if (id.len != 32) return false;
    for (id) |c| if (!std.ascii.isDigit(c) and (c < 'a' or c > 'f')) return false;
    return true;
}

/// Handles exist only in the current inventory. A full ID can itself begin with 'e'.
pub fn resolve(snapshot: *const ipc.SnapshotState, handle: []const u8) !usize {
    if (publicId(handle)) {
        for (snapshot.descriptors, 0..) |d, i| if (eq(d.target, handle)) return i;
        return error.UnknownTarget;
    }
    if (handle.len < 2 or handle[0] != 'e' or handle[1] == '0') return error.UnknownTarget;
    for (handle[1..]) |c| if (!std.ascii.isDigit(c)) return error.UnknownTarget;
    const n = std.fmt.parseInt(usize, handle[1..], 10) catch return error.UnknownTarget;
    if (n > snapshot.descriptors.len or !publicId(snapshot.descriptors[n - 1].target)) return error.UnknownTarget;
    return n - 1;
}

fn lookup(comptime T: type, rows: []const T, comptime field: []const u8, id: []const u8) !*const T {
    var match: ?*const T = null;
    for (rows) |*row| {
        if (!eq(@field(row, field), id)) continue;
        if (match != null) return error.AmbiguousTarget;
        match = row;
    }
    return match orelse error.UnknownTarget;
}

fn sameValue(a: ?h.Value, b: ?h.Value) bool {
    if (a == null or b == null) return a == null and b == null;
    if (a.? == .symbol) return b.? == .symbol and eq(a.?.symbol, b.?.symbol);
    return std.meta.eql(a.?, b.?);
}

fn wireUnit(d: h.Descriptor) []const u8 {
    if (d.enum_symbols.len > 0) return "symbol";
    return switch (d.unit) {
        .none => "boolean",
        .celsius_tenths => "tenths_c",
        .watt_hour => "Wh",
        .watt => "W",
        .mbps => "Mbps",
        else => @tagName(d.unit),
    };
}

const Target = struct {
    desc: *const ipc.Descriptor,
    device: *const ipc.Device,
    area: ?*const ipc.Area,
    obs: *const ipc.Observation,
    set: ?h.Value = null,

    fn load(snapshot: *const ipc.SnapshotState, handle: []const u8) !Target {
        const d = &snapshot.descriptors[try resolve(snapshot, handle)];
        const device = try lookup(ipc.Device, snapshot.devices, "id", d.device_id);
        const obs = try lookup(ipc.Observation, snapshot.observations, "target", d.target);
        if (!device.available or !eq(device.id, obs.device_id) or obs.quality != .confirmed or obs.pending_command_id != null)
            return error.Unavailable;
        const canonical = h.descriptor(d.kind);
        if (!eq(d.unit, wireUnit(canonical)) or (d.access != .read and d.access != canonical.access) or
            (d.enum_values != null) != (canonical.enum_symbols.len != 0)) return error.InvalidDescriptor;
        try h.validateValue(d.kind, obs.value);
        if (obs.desired) |desired| try h.validateValue(d.kind, desired);
        return .{
            .desc = d,
            .device = device,
            .area = if (device.area_id) |id| try lookup(ipc.Area, snapshot.areas, "id", id) else null,
            .obs = obs,
        };
    }

    fn unchanged(self: Target, snapshot: *const ipc.SnapshotState) bool {
        const fresh = load(snapshot, self.desc.target) catch return false;
        const a = self.desc;
        const b = fresh.desc;
        if (!eq(a.device_id, b.device_id) or a.kind != b.kind or a.access != b.access or !eq(a.unit, b.unit) or
            a.min != b.min or a.max != b.max or a.step != b.step or a.precision != b.precision) return false;
        const old_symbols = a.enum_values orelse &.{};
        const new_symbols = b.enum_values orelse &.{};
        if (old_symbols.len != new_symbols.len) return false;
        for (old_symbols, new_symbols) |old, new| if (!eq(old, new)) return false;
        if (!eq(self.device.name, fresh.device.name) or !eq(self.device.instance_id, fresh.device.instance_id)) return false;
        if (self.area) |area| {
            const other = fresh.area orelse return false;
            if (!eq(area.id, other.id) or !eq(area.name, other.name) or !eq(area.parent_id orelse "", other.parent_id orelse "")) return false;
        } else if (fresh.area != null) return false;
        return self.obs.revision == fresh.obs.revision and sameValue(self.obs.value, fresh.obs.value) and
            sameValue(self.obs.desired, fresh.obs.desired);
    }

    // The catalog validators check types and canonical bounds. IPC can narrow them.
    fn limits(self: Target, value: json.Value) !void {
        const d = self.desc;
        switch (value) {
            .number => {
                const n = try json.expectInteger(value);
                const min = d.min orelse h.descriptor(d.kind).min orelse return error.InvalidValue;
                if (n < min or n > (d.max orelse std.math.maxInt(i64))) return error.OutOfRange;
                const step = d.step orelse 1;
                if (step <= 0 or @rem(@as(i128, n) - min, step) != 0) return error.InvalidStep;
            },
            .string => |symbol| {
                for (d.enum_values orelse return error.InvalidValue) |allowed| {
                    if (eq(symbol, allowed)) return;
                }
                return error.UnknownSymbol;
            },
            else => {},
        }
    }

    fn resolveDevice(ctx: ?*anyopaque, id: []const u8, out: *ai.ResolvedDevice) ai.ports.ResolveError!void {
        const device: *const ai.ResolvedDevice = @ptrCast(@alignCast(ctx.?));
        if (!eq(device.device_id, id)) return error.NotFound;
        out.* = device.*;
    }

    fn action(arena: std.mem.Allocator, snapshot: *const ipc.SnapshotState, args: []const json.Field) !Target {
        try json.rejectUnknownFields(args, &.{ "target", "value" });
        var target = try load(snapshot, try json.expectString(try json.requireField(args, "target"), 32));
        const d = target.desc;
        if (d.access == .read) return error.ReadOnlyCapability;
        const value = try json.requireField(args, "value");
        try target.limits(value);

        // Only a locally resolved target enters the inert AI proposal validator.
        var device = ai.ResolvedDevice{
            .device_id = d.device_id,
            .capabilities = &.{.{ .capability_id = d.target, .kind = d.kind }},
        };
        var doc = std.Io.Writer.Allocating.init(arena);
        try doc.writer.writeAll("{\"proposals\":[{\"device_id\":");
        try json.writeQuoted(&doc.writer, device.device_id, .json);
        try doc.writer.print(",\"capability_id\":\"{s}\",\"action\":\"set\",\"value\":", .{d.target});
        try json.writeValue(&doc.writer, value, .json);
        try doc.writer.writeAll("}]}");
        const validated = try ai.validateProposal(arena, .{ .ctx = &device, .resolve_fn = resolveDevice }, doc.written());
        target.set = switch (validated.proposals[0].value) {
            inline else => |v, tag| @unionInit(h.Value, @tagName(tag), v),
        };
        return target;
    }

    fn review(self: Target, out: *std.Io.Writer) !void {
        try out.writeAll("  device=");
        try escaped(out, self.device.name, true);
        try out.writeAll(" area=");
        if (self.area) |area| try escaped(out, area.name, true) else try out.writeAll("(none)");
        try out.print(" target={s} kind={s} unit={s} revision={d} current=", .{
            self.desc.target, @tagName(self.desc.kind), self.desc.unit, self.obs.revision,
        });
        try writeValue(out, self.obs.value);
        if (self.obs.desired) |desired| {
            try out.writeAll(" desired=");
            try writeValue(out, desired);
        }
        if (self.set) |value| {
            try out.writeAll(" -> set=");
            try writeValue(out, value);
        }
        try out.writeByte('\n');
    }
};

fn escaped(out: *std.Io.Writer, text: []const u8, quote: bool) !void {
    if (quote) try out.writeByte('"');
    for (text) |c| {
        if (c < 32 or c >= 127) {
            try out.print("\\x{x:0>2}", .{c});
        } else {
            if (quote and (c == '"' or c == '\\')) try out.writeByte('\\');
            try out.writeByte(c);
        }
    }
    if (quote) try out.writeByte('"');
}

fn writeValue(out: *std.Io.Writer, value: h.Value) !void {
    switch (value) {
        .boolean => |b| try out.writeAll(if (b) "true" else "false"),
        .integer => |n| try out.print("{d}", .{n}),
        .symbol => |s| try escaped(out, s, true),
        .rgb => |rgb| try out.print("[{d},{d},{d}]", .{ rgb[0], rgb[1], rgb[2] }),
        .trigger => try out.writeAll("null"),
    }
}

const Draft = struct {
    arena: std.mem.Allocator,
    snapshot: *const ipc.SnapshotState,
    targets: std.ArrayListUnmanaged(Target) = .empty,
    refs: std.ArrayListUnmanaged(rules.CapabilityRef) = .empty,

    // Never reinterpret a stored endpoint alias as a turn-local handle. The
    // old JSON is reviewed verbatim; public targets also get freshness guards.
    fn trackStored(self: *Draft, value: json.Value) anyerror!void {
        switch (value) {
            .object => |fields| for (fields) |field| {
                if (eq(field.key, "cap")) {
                    const id = try json.expectString(field.value, rules.max_id_len);
                    if (publicId(id)) _ = try self.bind(id, &.{});
                } else try self.trackStored(field.value);
            },
            .array => |items| for (items) |item| try self.trackStored(item),
            else => {},
        }
    }

    fn bind(self: *Draft, handle: []const u8, fields: []const json.Field) ![]const u8 {
        const target = try Target.load(self.snapshot, handle);
        const d = target.desc;
        for (fields) |field| {
            if (!eq(field.key, "cap") and !eq(field.key, "for_s")) try target.limits(field.value);
        }
        for (self.refs.items) |ref| if (eq(ref.id, d.target)) return d.target;
        var descriptor = h.descriptor(d.kind);
        descriptor.access = d.access;
        try self.refs.append(self.arena, .{
            .id = d.target,
            .capability = .{ .bytes = try decodeId(d.target) },
            .descriptor = descriptor,
        });
        try self.targets.append(self.arena, target);
        return d.target;
    }

    // Rewrite only capability fields. The real v1 grammar then checks every
    // trigger, condition, timer and release against precisely these references.
    fn write(self: *Draft, out: *std.Io.Writer, value: json.Value) anyerror!void {
        switch (value) {
            .object => |fields| {
                try out.writeByte('{');
                for (fields, 0..) |field, i| {
                    if (i != 0) try out.writeByte(',');
                    try json.writeQuoted(out, field.key, .json);
                    try out.writeByte(':');
                    if (eq(field.key, "cap")) {
                        const id = try self.bind(try json.expectString(field.value, 32), fields);
                        try json.writeQuoted(out, id, .json);
                    } else try self.write(out, field.value);
                }
                try out.writeByte('}');
            },
            .array => |items| {
                try out.writeByte('[');
                for (items, 0..) |item, i| {
                    if (i != 0) try out.writeByte(',');
                    try self.write(out, item);
                }
                try out.writeByte(']');
            },
            else => try json.writeValue(out, value, .json),
        }
    }
};

const Change = struct {
    id: []const u8,
    before: ?ipc.RuleView,
    after: ?[]const u8,

    fn current(arena: std.mem.Allocator, link: anytype, id: []const u8) !?ipc.RuleView {
        const response = try link.request(arena, .rules, "{\"action\":\"list\"}");
        if (response != .rules or response.rules != .list_result) return error.Unavailable;
        var found: ?ipc.RuleView = null;
        for (response.rules.list_result) |view| {
            if (!eq(id, view.id)) continue;
            if (found != null or view.revision == 0) return error.Conflict;
            found = view;
        }
        return found;
    }

    fn revision(self: Change) u64 {
        return if (self.before) |view| view.revision else 0;
    }

    fn submit(self: Change, arena: std.mem.Allocator, link: anytype, out: *std.Io.Writer, deadline_ms: u64, system: anytype) !void {
        const latest = try current(arena, link, self.id);
        if (self.before) |old| {
            const view = latest orelse return error.Conflict;
            if (view.revision != old.revision or !eq(view.definition_json, old.definition_json)) return error.Conflict;
        } else if (latest != null) return error.Conflict;

        const body = if (self.after) |rule|
            try std.fmt.allocPrint(arena, "{{\"action\":\"put\",\"rule\":{s},\"expected_revision\":\"{d}\"}}", .{ rule, self.revision() })
        else
            try std.fmt.allocPrint(arena, "{{\"action\":\"delete\",\"rule_id\":\"{s}\",\"expected_revision\":\"{d}\"}}", .{ self.id, self.revision() });
        try checkDeadline(system, deadline_ms);
        const response = link.request(arena, .rules, body) catch return unknown(out);
        if (response == .@"error") return reportError(out, response.@"error");
        if (response != .rules) return unknown(out);
        if (self.after) |rule| {
            if (response.rules != .put_result) return unknown(out);
            const result = response.rules.put_result;
            if (!eq(result.rule, rule) or result.revision <= self.revision()) return unknown(out);
            try out.print("Saved rule {s}, revision {d}.\n", .{ self.id, result.revision });
        } else {
            if (response.rules != .delete_result or !eq(response.rules.delete_result.rule_id, self.id)) return unknown(out);
            try out.print("Deleted rule {s}.\n", .{self.id});
        }
    }
};

// A display name belongs to the device, not to an observation or actuator.
const Rename = struct {
    desc: *const ipc.Descriptor,
    device: *const ipc.Device,
    name: []const u8,

    fn load(snapshot: *const ipc.SnapshotState, target: []const u8, name: []const u8) !Rename {
        const desc = try lookup(ipc.Descriptor, snapshot.descriptors, "target", target);
        const device = try lookup(ipc.Device, snapshot.devices, "id", desc.device_id);
        if (!publicId(device.id) or device.name.len == 0) return error.InvalidSnapshot;
        return .{ .desc = desc, .device = device, .name = name };
    }

    fn review(self: Rename, out: *std.Io.Writer) !void {
        try out.writeAll("RENAME device=");
        try escaped(out, self.device.name, true);
        try out.print(" target={s} kind={s} -> name=", .{ self.desc.target, @tagName(self.desc.kind) });
        try escaped(out, self.name, true);
        try out.writeByte('\n');
    }

    fn submit(self: Rename, arena: std.mem.Allocator, snapshot: *const ipc.SnapshotState, link: anytype, out: *std.Io.Writer, deadline_ms: u64, system: anytype) !void {
        const fresh = load(snapshot, self.desc.target, self.name) catch return error.StalePlan;
        if (self.desc.kind != fresh.desc.kind or !eq(self.device.id, fresh.device.id) or
            !eq(self.device.instance_id, fresh.device.instance_id) or !eq(self.device.name, fresh.device.name)) return error.StalePlan;
        const body = try std.json.Stringify.valueAlloc(arena, .{
            .action = "rename_device",
            .device_id = self.device.id,
            .expected_epoch = snapshot.epoch,
            .expected_name = self.device.name,
            .name = self.name,
        }, .{});
        try checkDeadline(system, deadline_ms);
        const response = link.request(arena, .instances, body) catch return unknown(out);
        if (response == .@"error") return reportError(out, response.@"error");
        if (response != .instances or response.instances != .renamed_device) return unknown(out);
        const receipt = response.instances.renamed_device;
        if (!eq(receipt.device_id, self.device.id) or !eq(receipt.name, self.name)) return unknown(out);
        try out.writeAll("Renamed device to ");
        try escaped(out, receipt.name, true);
        try out.writeAll(".\n");
    }
};

const System = struct {
    fn nowMs(_: System) u64 {
        return (h.io.Clock{}).nowMs();
    }

    fn commandId(_: System) ![32]u8 {
        const nonce = try (rules.Ports{}).command_nonce_fn();
        if (nonce == 0) return error.EntropyUnavailable;
        return commandHex(nonce);
    }
};

fn checkDeadline(system: anytype, deadline_ms: u64) !void {
    // Check here, not just at consent: re-reading rules and prior sends can block.
    const now = system.nowMs();
    if (now == 0 or now >= deadline_ms) return error.Expired;
}

fn commandHex(nonce: u128) [32]u8 {
    var bytes: [16]u8 = undefined;
    std.mem.writeInt(u128, &bytes, nonce, .big);
    return std.fmt.bytesToHex(bytes, .lower);
}

fn reportError(out: *std.Io.Writer, response: ipc.ErrorBody) !void {
    const code = std.meta.stringToEnum(ipc.ErrorCode, response.code) orelse return unknown(out);
    switch (code) {
        .internal, .unavailable => return unknown(out),
        .conflict => return error.Conflict,
        else => {
            try out.print("Request rejected: {s}.\n", .{@tagName(code)});
            return error.Rejected;
        },
    }
}

fn unknown(out: *std.Io.Writer) !void {
    try out.writeAll("Outcome unknown. Check current status before any further changes. No retry.\n");
    return error.OutcomeUnknown;
}

pub const Plan = struct {
    epoch: []const u8,
    targets: []const Target,
    operation: union(enum) { actions, rule: Change, rename: Rename } = .actions,

    pub fn renameDevice(arena: std.mem.Allocator, snapshot: *const ipc.SnapshotState, target: []const u8, name: []const u8) !Plan {
        if (snapshot.epoch.len == 0) return error.StalePlan;
        // The snapshot survives review; the terminal input buffer does not.
        const rename = try Rename.load(snapshot, target, try arena.dupe(u8, name));
        return .{ .epoch = snapshot.epoch, .targets = &.{}, .operation = .{ .rename = rename } };
    }

    pub fn prepare(arena: std.mem.Allocator, snapshot: *const ipc.SnapshotState, link: anytype, tool: []const u8, args: []const json.Field) !Plan {
        if (snapshot.epoch.len == 0) return error.StalePlan;
        var plan = Plan{ .epoch = snapshot.epoch, .targets = &.{} };
        if (eq(tool, "propose_action")) {
            const list = if (json.findField(args, "actions")) |raw| blk: {
                try json.rejectUnknownFields(args, &.{"actions"});
                break :blk try json.expectArray(raw);
            } else null;
            const count = if (list) |items| items.len else 1;
            if (count == 0 or count > 8) return error.UnboundedList;
            const targets = try arena.alloc(Target, count);
            for (targets, 0..) |*target, i| {
                target.* = try Target.action(arena, snapshot, if (list) |items| try json.expectObject(items[i]) else args);
                for (targets[0..i]) |earlier| if (eq(earlier.desc.target, target.desc.target)) return error.DuplicateTarget;
            }
            plan.targets = targets;
            return plan;
        }

        var draft = Draft{ .arena = arena, .snapshot = snapshot };
        var after: ?[]const u8 = null;
        const id = if (eq(tool, "propose_automation")) blk: {
            try json.rejectUnknownFields(args, &.{"rule"});
            var doc = std.Io.Writer.Allocating.init(arena);
            try draft.write(&doc.writer, try json.requireField(args, "rule"));
            var diagnostic = rules.Diagnostic{};
            const def = try rules.parseRule(arena, doc.written(), .{ .capabilities = draft.refs.items }, &diagnostic);
            after = doc.written();
            break :blk def.id;
        } else if (eq(tool, "propose_delete_automation")) blk: {
            try json.rejectUnknownFields(args, &.{"id"});
            const id = try json.expectString(try json.requireField(args, "id"), rules.max_id_len);
            if (!rules.validId(id)) return error.InvalidId;
            break :blk id;
        } else return error.InvalidTool;
        const before = try Change.current(arena, link, id);
        if (before) |old| {
            const stored = try json.parseStrict(arena, old.definition_json, .{ .max_bytes = rules.max_rule_bytes, .max_depth = rules.max_json_depth });
            try draft.trackStored(stored);
        }
        plan.targets = draft.targets.items;
        if (before == null and after == null) return error.UnknownRule;
        plan.operation = .{ .rule = .{ .id = id, .before = before, .after = after } };
        return plan;
    }

    pub fn review(self: Plan, out: *std.Io.Writer) !void {
        if (self.operation == .rename) return self.operation.rename.review(out);
        if (self.operation == .rule) {
            const change = self.operation.rule;
            const op = if (change.after == null) "DELETE" else if (change.before != null) "REPLACE" else "CREATE";
            try out.print("{s} automation {s}, expected revision {d}\n", .{ op, change.id, change.revision() });
            if (change.before) |view| {
                try out.writeAll("Current: ");
                try escaped(out, view.definition_json, false);
                try out.writeByte('\n');
            }
            if (change.after) |doc| {
                try out.writeAll("Proposed: ");
                try escaped(out, doc, false);
                try out.writeByte('\n');
            }
        } else if (self.targets.len > 1) {
            try out.writeAll("Independent commands in order; the batch may complete only partially.\n");
        }
        for (self.targets) |target| try target.review(out);
    }

    pub fn apply(self: Plan, arena: std.mem.Allocator, snapshot: *const ipc.SnapshotState, link: anytype, out: *std.Io.Writer, deadline_ms: u64) !void {
        try self.submit(arena, snapshot, link, out, deadline_ms, System{});
    }

    fn submit(self: Plan, arena: std.mem.Allocator, snapshot: *const ipc.SnapshotState, link: anytype, out: *std.Io.Writer, deadline_ms: u64, system: anytype) !void {
        if (!eq(self.epoch, snapshot.epoch)) return error.StalePlan;
        for (self.targets) |target| if (!target.unchanged(snapshot)) return error.StalePlan;
        switch (self.operation) {
            .rename => |rename| return rename.submit(arena, snapshot, link, out, deadline_ms, system),
            .rule => |change| return change.submit(arena, link, out, deadline_ms, system),
            .actions => {},
        }

        for (self.targets, 0..) |target, i| {
            try checkDeadline(system, deadline_ms);
            const id = try system.commandId();
            var body = std.Io.Writer.Allocating.init(arena);
            try body.writer.print("{{\"command_id\":\"{s}\",\"target\":\"{s}\",\"value\":", .{ id, target.desc.target });
            try writeValue(&body.writer, target.set.?);
            try body.writer.print(",\"expected_revision\":\"{d}\",\"expected_epoch\":", .{target.obs.revision});
            try json.writeQuoted(&body.writer, self.epoch, .json);
            try body.writer.writeByte('}');
            try out.print("Command {d}/{d} target={s} command_id={s}\n", .{ i + 1, self.targets.len, target.desc.target, id });
            try out.flush();
            try checkDeadline(system, deadline_ms);
            const response = link.request(arena, .command, body.written()) catch return unknown(out);
            if (response == .@"error") return reportError(out, response.@"error");
            if (response != .result or !eq(response.result.command_id, &id)) return unknown(out);
            const status = response.result.status;
            try out.print("Status: {s}\n", .{@tagName(status)});
            switch (status) {
                .accepted, .submitted, .confirmed, .assumed => {},
                .unknown => return unknown(out),
                .failed, .rejected, .expired, .conflict => {
                    if (i + 1 < self.targets.len) try out.writeAll("Stopped; remaining commands not sent.\n");
                    return;
                },
            }
        }
    }
};
