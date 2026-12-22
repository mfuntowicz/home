const std = @import("std");
const h = @import("home");

/// Canonical catalog climate-mode symbols. Reversible units only act on
/// `heat` and `off`; the remaining symbols are valid observations used to
/// identify multi-split conflicts.
pub const ClimateMode = enum {
    off,
    heat,
    cool,
    auto,
    dry,
    fan,

    pub fn symbol(self: ClimateMode) []const u8 {
        return switch (self) {
            .off => "off",
            .heat => "heat",
            .cool => "cool",
            .auto => "auto",
            .dry => "dry",
            .fan => "fan",
        };
    }
};

pub fn parseClimateMode(text: []const u8) ?ClimateMode {
    if (std.mem.eql(u8, text, "off")) return .off;
    if (std.mem.eql(u8, text, "heat")) return .heat;
    if (std.mem.eql(u8, text, "cool")) return .cool;
    if (std.mem.eql(u8, text, "auto")) return .auto;
    if (std.mem.eql(u8, text, "dry")) return .dry;
    if (std.mem.eql(u8, text, "fan")) return .fan;
    return null;
}

pub fn validateClimateMode(text: []const u8) bool {
    return parseClimateMode(text) != null;
}

/// One persisted room-unit mapping. The outdoor group identifier is owned by
/// the whole mapping, while every member keeps its own room identifier.
pub const Member = struct {
    unit_id: []const u8,
    room: []const u8,

    pub fn eql(self: *const Member, other: *const Member) bool {
        return std.mem.eql(u8, self.unit_id, other.unit_id) and
            std.mem.eql(u8, self.room, other.room);
    }
};

/// Outdoor-unit grouping persisted in the instance configuration. An absent
/// or empty member list stays unverified rather than failing the instance;
/// mode changes are rejected until a complete mapping is present.
pub const Mapping = struct {
    allocator: std.mem.Allocator,
    outdoor_group: []u8,
    members: []Member = &.{},
    verified: bool = false,

    pub fn initUnverified(allocator: std.mem.Allocator, outdoor_group: []const u8) !Mapping {
        const group = try allocator.dupe(u8, outdoor_group);
        errdefer allocator.free(group);
        return .{ .allocator = allocator, .outdoor_group = group };
    }

    pub fn init(allocator: std.mem.Allocator, outdoor_group: []const u8, members: []const Member) !Mapping {
        const group = try allocator.dupe(u8, outdoor_group);
        errdefer allocator.free(group);
        const owned = try allocator.alloc(Member, members.len);
        var initialized: usize = 0;
        errdefer {
            for (owned[0..initialized]) |member| {
                allocator.free(@constCast(member.unit_id));
                allocator.free(@constCast(member.room));
            }
            allocator.free(owned);
        }
        for (members, owned) |member, *slot| {
            const unit_id = try allocator.dupe(u8, member.unit_id);
            errdefer allocator.free(unit_id);
            const room = try allocator.dupe(u8, member.room);
            slot.* = .{ .unit_id = unit_id, .room = room };
            initialized += 1;
        }
        return .{ .allocator = allocator, .outdoor_group = group, .members = owned, .verified = true };
    }

    pub fn deinit(self: *Mapping) void {
        self.allocator.free(self.outdoor_group);
        for (self.members) |member| {
            self.allocator.free(@constCast(member.unit_id));
            self.allocator.free(@constCast(member.room));
        }
        self.allocator.free(self.members);
        self.* = .{
            .allocator = self.allocator,
            .outdoor_group = &.{},
            .members = &.{},
            .verified = false,
        };
    }

    pub fn findMember(self: *const Mapping, unit_id: []const u8) ?Member {
        for (self.members) |member| {
            if (std.mem.eql(u8, member.unit_id, unit_id)) return member;
        }
        return null;
    }
};

/// A fresh device group observation. Member slices borrow the response arena;
/// only the receipt time is retained.
pub const StatusMember = struct {
    unit_id: []const u8,
    room: []const u8,
    mode: ClimateMode,
};

pub const Conflict = struct {
    room: []const u8,
    group: []const u8,
};

pub const Decision = union(enum) {
    allowed,
    unverified,
    stale,
    conflict: Conflict,
};

pub const max_status_age_ms: u64 = 10_000;

pub fn statusFresh(receipt_mono_ms: u64, now_mono_ms: u64, max_age: u64) bool {
    if (now_mono_ms < receipt_mono_ms) return false;
    return now_mono_ms - receipt_mono_ms <= max_age;
}

/// Mirrors the local climate policy: a fresh status is required, conflicting
/// active room modes are rejected by default, and no other unit is switched.
/// The room identifier is returned to the caller instead of being logged.
pub fn checkModeConflict(
    mapping: *const Mapping,
    self_unit_id: []const u8,
    requested: ClimateMode,
    group_mode: ?ClimateMode,
    observed: []const StatusMember,
    status_receipt_mono_ms: u64,
    now_mono_ms: u64,
    max_age: u64,
) Decision {
    if (!mapping.verified) return .unverified;
    if (!statusFresh(status_receipt_mono_ms, now_mono_ms, max_age)) return .stale;

    for (observed) |member| {
        if (std.mem.eql(u8, member.unit_id, self_unit_id)) continue;
        if (member.mode == .off or member.mode == requested) continue;
        const room = if (member.room.len != 0) member.room else member.unit_id;
        return .{ .conflict = .{ .room = room, .group = mapping.outdoor_group } };
    }
    if (requested != .off) {
        if (group_mode) |mode| {
            if (mode != .off and mode != requested) {
                return .{ .conflict = .{ .room = mapping.outdoor_group, .group = mapping.outdoor_group } };
            }
        }
    }
    return .allowed;
}

test "climate mode symbols match the shared catalog" {
    try std.testing.expectEqual(ClimateMode.off, parseClimateMode("off").?);
    try std.testing.expectEqual(ClimateMode.heat, parseClimateMode("heat").?);
    try std.testing.expect(parseClimateMode("Cool") == null);
    try std.testing.expect(parseClimateMode("boil") == null);
    try std.testing.expect(validateClimateMode("cool"));
    try std.testing.expectEqualStrings("heat", ClimateMode.heat.symbol());
}

test "mapping ownership and lookup preserve room identity" {
    const members = [_]Member{
        .{ .unit_id = "unit-living", .room = "Living room" },
        .{ .unit_id = "unit-bed", .room = "Bedroom" },
    };
    var mapping = try Mapping.init(std.testing.allocator, "OUT-1", &members);
    defer mapping.deinit();
    try std.testing.expect(mapping.verified);
    try std.testing.expectEqualStrings("OUT-1", mapping.outdoor_group);
    try std.testing.expectEqualStrings("Bedroom", mapping.findMember("unit-bed").?.room);
    try std.testing.expect(mapping.findMember("unit-missing") == null);
}

test "group conflict uses fresh status and identifies the room" {
    const members = [_]Member{
        .{ .unit_id = "unit-living", .room = "Living room" },
        .{ .unit_id = "unit-bed", .room = "Bedroom" },
    };
    var mapping = try Mapping.init(std.testing.allocator, "OUT-1", &members);
    defer mapping.deinit();
    const observed = [_]StatusMember{
        .{ .unit_id = "unit-living", .room = "Living room", .mode = .heat },
        .{ .unit_id = "unit-bed", .room = "Bedroom", .mode = .cool },
    };

    try std.testing.expect(checkModeConflict(&mapping, "unit-living", .heat, .heat, &observed, 1_000, 1_000, 10_000) == .conflict);
    const decision = checkModeConflict(&mapping, "unit-living", .heat, .heat, &observed, 1_000, 1_000, 10_000);
    try std.testing.expectEqualStrings("Bedroom", decision.conflict.room);
    try std.testing.expectEqualStrings("OUT-1", decision.conflict.group);

    // An idle or matching room does not conflict; group-level mode is checked
    // only for an active requested mode.
    const matching = [_]StatusMember{
        .{ .unit_id = "unit-living", .room = "Living room", .mode = .heat },
        .{ .unit_id = "unit-bed", .room = "Bedroom", .mode = .off },
    };
    try std.testing.expectEqual(Decision.allowed, checkModeConflict(&mapping, "unit-living", .heat, .heat, &matching, 1_000, 1_000, 10_000));

    // Switching one room to off while another is heating is rejected by the
    // shared no-mixed-modes policy, without touching the other room.
    const other_heating = [_]StatusMember{
        .{ .unit_id = "unit-living", .room = "Living room", .mode = .heat },
        .{ .unit_id = "unit-bed", .room = "Bedroom", .mode = .heat },
    };
    const off_decision = checkModeConflict(&mapping, "unit-bed", .off, .heat, &other_heating, 1_000, 1_000, 10_000);
    try std.testing.expect(off_decision == .conflict);
    try std.testing.expectEqualStrings("Living room", off_decision.conflict.room);

    // Stale and unverified status never permits a mode change.
    try std.testing.expectEqual(Decision.stale, checkModeConflict(&mapping, "unit-living", .heat, .heat, &matching, 1_000, 11_001, 10_000));
    try std.testing.expectEqual(Decision.stale, checkModeConflict(&mapping, "unit-living", .heat, .heat, &matching, 2_000, 1_000, 10_000));
    var unverified = try Mapping.initUnverified(std.testing.allocator, "OUT-1");
    defer unverified.deinit();
    try std.testing.expectEqual(Decision.unverified, checkModeConflict(&unverified, "unit-living", .heat, .heat, &matching, 1_000, 1_000, 10_000));

    // A conflicting group-level mode is identified by the outdoor group.
    const cool_group = [_]StatusMember{.{ .unit_id = "unit-living", .room = "Living room", .mode = .heat }};
    const group_decision = checkModeConflict(&mapping, "unit-living", .heat, .cool, &cool_group, 1_000, 1_000, 10_000);
    try std.testing.expectEqualStrings("OUT-1", group_decision.conflict.room);
}
