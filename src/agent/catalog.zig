//! A projection of one complete controller snapshot, never a storage restore.
const std = @import("std");
const ipc = @import("ipc");
const home = @import("home");
const storage = @import("storage");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const testing = std.testing;

// A compact page fits alongside the question, tool descriptions and results.
pub const page_bytes = 2304;
const Rank = struct {
    index: usize,
    score: usize,

    fn better(_: void, a: Rank, b: Rank) bool {
        return a.score > b.score or (a.score == b.score and a.index < b.index);
    }
};

const Entity = struct {
    descriptor: *const ipc.Descriptor,
    device: *const ipc.Device,
    area: ?[]const u8,
    observation: ?*const ipc.Observation = null,
    shown: bool = false,

    fn score(self: Entity, query: []const u8) usize {
        var tokens = std.mem.tokenizeAny(u8, query, " \t,.;:?!/()\"'");
        var total: usize = 0;
        while (tokens.next()) |word| {
            if (word.len < 2 and query.len != word.len) continue;
            const kind = @tagName(self.descriptor.kind);
            if (std.ascii.eqlIgnoreCase(word, kind)) total += 4 else if (std.ascii.findIgnoreCase(kind, word) != null) total += 1;
            if (std.ascii.findIgnoreCase(self.device.name, word) != null) total += 3;
            if (self.area) |area| {
                if (std.ascii.findIgnoreCase(area, word) != null) total += 2;
            }
            if (std.mem.eql(u8, self.descriptor.target, word)) total += 100;
        }
        return total;
    }

    fn write(self: Entity, out: *Writer, index: usize, details: bool) !void {
        const d = self.descriptor;
        try out.print("{{\"target\":\"e{d}\",\"name\":", .{index + 1});
        try std.json.Stringify.value(self.device.name, .{}, out);
        if (self.area) |area| {
            try out.writeAll(",\"area\":");
            try std.json.Stringify.value(area, .{}, out);
        }
        try out.print(",\"kind\":\"{s}\",\"access\":\"{s}\",\"available\":{},\"unit\":", .{ @tagName(d.kind), @tagName(d.access), self.device.available });
        try std.json.Stringify.value(d.unit, .{}, out);
        if (self.observation) |o| {
            try out.writeAll(",\"reported\":");
            try value(out, o.value);
            try out.print(",\"quality\":\"{s}\",\"observed_utc_ms\":{d}", .{ @tagName(o.quality), o.observed_utc_ms });
            if (o.desired) |desired| {
                try out.writeAll(",\"desired\":");
                try value(out, desired);
            }
            if (o.pending_command_id != null) try out.writeAll(",\"pending\":true");
            if (details) try out.print(",\"revision\":\"{d}\"", .{o.revision});
        } else try out.writeAll(",\"reported\":null,\"quality\":\"unknown\"");
        if (details) {
            try out.writeAll(",\"id\":");
            try std.json.Stringify.value(d.target, .{}, out);
            try out.writeAll(",\"limits\":");
            try std.json.Stringify.value(.{ .min = d.min, .max = d.max, .step = d.step, .symbols = d.enum_values }, .{ .emit_null_optional_fields = false }, out);
        }
        try out.writeByte('}');
    }

    fn value(out: *Writer, v: home.Value) !void {
        switch (v) {
            .trigger => try out.writeAll("null"),
            .rgb => |rgb| try out.print("[{d},{d},{d}]", .{ rgb[0], rgb[1], rgb[2] }),
            inline else => |item| try std.json.Stringify.value(item, .{}, out),
        }
    }
};

pub const Catalog = struct {
    arena: Allocator,
    snapshot: *const ipc.SnapshotState,
    entities: []Entity,
    offline: usize,

    pub fn init(arena: Allocator, snapshot: *const ipc.SnapshotState) !Catalog {
        var areas: std.StringHashMapUnmanaged([]const u8) = .empty;
        var devices: std.StringHashMapUnmanaged(*const ipc.Device) = .empty;
        var targets: std.StringHashMapUnmanaged(usize) = .empty;
        var offline: usize = 0;
        for (snapshot.areas) |area| {
            if (try areas.fetchPut(arena, area.id, area.name) != null) return error.InvalidSnapshot;
        }
        for (snapshot.devices) |*device| {
            if (try devices.fetchPut(arena, device.id, device) != null) return error.InvalidSnapshot;
            if (!device.available) offline += 1;
        }
        const entities = try arena.alloc(Entity, snapshot.descriptors.len);
        for (snapshot.descriptors, entities, 0..) |*d, *entity, index| {
            if (try targets.fetchPut(arena, d.target, index) != null) return error.InvalidSnapshot;
            const device = devices.get(d.device_id) orelse return error.InvalidSnapshot;
            entity.* = .{ .descriptor = d, .device = device, .area = if (device.area_id) |id| areas.get(id) else null };
        }
        for (snapshot.observations) |*o| {
            const index = targets.get(o.target) orelse return error.InvalidSnapshot;
            const entity = &entities[index];
            if (entity.observation != null or !std.mem.eql(u8, o.device_id, entity.device.id)) return error.InvalidSnapshot;
            entity.observation = o;
        }
        return .{ .arena = arena, .snapshot = snapshot, .entities = entities, .offline = offline };
    }

    pub fn state(self: Catalog, index: usize) ![]const u8 {
        var buf = Writer.fixed(try self.arena.alloc(u8, page_bytes));
        try self.entities[index].write(&buf, index, true);
        self.entities[index].shown = true;
        return buf.buffered();
    }

    pub const Search = struct {
        query: []const u8 = "",
        offset: usize = 0,
        metrics: bool = false,
        offline: bool = false,
        details: bool = false,
    };

    pub fn search(self: Catalog, options: Search) ![]const u8 {
        const ranked = try self.arena.alloc(Rank, self.entities.len);
        var count: usize = 0;
        for (self.entities, 0..) |entity, index| {
            if (options.offline and entity.device.available) continue;
            if (options.metrics) switch (storage.history.classifyKind(entity.descriptor.kind)) {
                .gauge, .cumulative => {},
                else => continue,
            };
            const score = entity.score(options.query);
            if (options.query.len != 0 and score == 0) continue;
            ranked[count] = .{ .index = index, .score = score };
            count += 1;
        }
        if (options.query.len != 0) std.mem.sortUnstable(Rank, ranked[0..count], {}, Rank.better);
        var buf = Writer.fixed(try self.arena.alloc(u8, page_bytes));
        try buf.print("{{\"total\":{d},\"entities\":[", .{count});
        var cursor = @min(count, options.offset);
        while (cursor < count) : (cursor += 1) {
            const index = ranked[cursor].index;
            const before = buf.end;
            if (cursor != options.offset) try buf.writeByte(',');
            self.entities[index].write(&buf, index, options.details) catch |err| switch (err) {
                error.WriteFailed => {
                    buf.end = before;
                    break;
                },
            };
            if (buf.buffer.len - buf.end < 48) {
                buf.end = before;
                break;
            }
            self.entities[index].shown = true;
        }
        try buf.writeByte(']');
        if (cursor < count) {
            if (cursor == options.offset) return error.OversizedEntity;
            try buf.print(",\"next_offset\":{d}", .{cursor});
        }
        try buf.writeByte('}');
        return buf.buffered();
    }
};

test "rank across the entire catalog, retain pending and unavailable facts, reject ambiguous observations" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var descriptors: [50]ipc.Descriptor = undefined;
    for (&descriptors, 0..) |*d, i| d.* = .{ .device_id = "room", .target = try std.fmt.allocPrint(a, "{d}", .{i}), .kind = .temperature, .unit = "tenths_c", .access = .read };
    descriptors[49] = .{ .device_id = "room", .target = "lamp", .kind = .power, .unit = "boolean", .access = .read_write };
    const observation: ipc.Observation = .{ .target = "lamp", .device_id = "room", .value = .{ .boolean = true }, .desired = .{ .boolean = false }, .pending_command_id = "private", .quality = .restored, .observed_utc_ms = 123, .revision = 7 };
    var state: ipc.SnapshotState = .{ .epoch = "a", .revision = 1, .snapshot_id = "s", .areas = &.{}, .devices = &.{.{ .id = "room", .instance_id = "internal", .available = false, .name = "Desk" }}, .descriptors = &descriptors, .observations = &.{observation} };
    const catalog = try Catalog.init(a, &state);
    const result = try catalog.search(.{ .query = "power" });
    for ([_][]const u8{ "\"target\":\"e50\"", "\"available\":false", "\"desired\":false", "\"pending\":true", "\"quality\":\"restored\"" }) |fact| try testing.expect(std.mem.find(u8, result, fact) != null);
    try testing.expect(std.mem.find(u8, result, "private") == null);
    const page = try catalog.search(.{ .metrics = true });
    const first = try std.json.parseFromSliceLeaky(std.json.Value, a, page, .{});
    try testing.expectEqual(49, first.object.get("total").?.integer);
    const offset: usize = @intCast(first.object.get("next_offset").?.integer);
    const next = try catalog.search(.{ .metrics = true, .offset = offset });
    try testing.expect(std.mem.find(u8, next, "\"target\":\"e1\"") == null);
    try testing.expect(std.mem.find(u8, next, "\"quality\":\"unknown\"") != null);
    state.observations = &.{ observation, observation };
    try testing.expectError(error.InvalidSnapshot, Catalog.init(a, &state));
}
