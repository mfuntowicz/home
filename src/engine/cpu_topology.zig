//! Optional Linux placement for the fixed CPU pool. Probe only at startup.
const std = @import("std");
const builtin = @import("builtin");

pub const Mask = std.bit_set.Static(128);

/// Zero or absent scores are unknown. Scanning allowed IDs in ascending order
/// and replacing only on a strict improvement also handles homogeneous CPUs.
pub fn selectHighest(capacities: []const u32, allowed: Mask, limit: usize) ?Mask {
    var candidates = allowed;
    var selected: Mask = .empty;
    for (0..@min(limit, capacities.len, Mask.bit_length)) |_| {
        var best: ?usize = null;
        var ids = candidates.iterator(.{});
        while (ids.next()) |cpu| {
            if (cpu >= capacities.len) break;
            if (capacities[cpu] == 0) continue;
            if (best == null or capacities[cpu] > capacities[best.?]) best = cpu;
        }
        const cpu = best orelse break;
        selected.set(cpu);
        candidates.unset(cpu);
    }
    return if (selected.count() == 0) null else selected;
}

pub fn currentAffinity() ?Mask {
    if (builtin.os.tag != .linux) return null;
    // The POSIX wrapper treats EINVAL (kernel mask too large) as unreachable.
    var native: std.os.linux.cpu_set_t = undefined;
    const rc = std.os.linux.sched_getaffinity(0, @sizeOf(std.os.linux.cpu_set_t), &native);
    if (@as(isize, @bitCast(rc)) < 0) return null;
    // Zig's Linux cpu_set_t is 128 bytes, not 128 CPUs. Never truncate a
    // caller's original mask: without a complete snapshot we cannot restore it.
    const words = @sizeOf(Mask) / @sizeOf(usize);
    for (native[words..]) |word| if (word != 0) return null;
    return .{ .masks = native[0..words].* };
}

/// Apply a selection or restore a snapshot on the same thread.
pub fn setAffinity(mask: Mask) bool {
    if (builtin.os.tag != .linux) return false;
    var native: std.os.linux.cpu_set_t = @splat(0);
    native[0..mask.masks.len].* = mask.masks;
    // Denied affinity changes and CPU hotplug are normal fallback cases;
    // the standard wrapper reports them as unexpected errno diagnostics.
    return std.os.linux.syscall3(.sched_setaffinity, 0, @sizeOf(std.os.linux.cpu_set_t), @intFromPtr(&native)) == 0;
}

fn readScores(io: std.Io, allowed: Mask, scores: *[Mask.bit_length]u32, comptime attribute: []const u8) !void {
    var ids = allowed.iterator(.{});
    while (ids.next()) |cpu| {
        var path_buf: [96]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buf, "/sys/devices/system/cpu/cpu{d}/" ++ attribute, .{cpu});
        var value_buf: [32]u8 = undefined;
        const value = try std.Io.Dir.cwd().readFile(io, path, &value_buf);
        if (value.len == value_buf.len) return error.InvalidScore;
        scores[cpu] = try std.fmt.parseInt(u32, std.mem.trim(u8, value, " \t\r\n"), 10);
        if (scores[cpu] == 0) return error.InvalidScore;
    }
}

pub fn highestCapacity(io: std.Io, allowed: Mask, limit: usize) ?Mask {
    if (builtin.os.tag != .linux) return null;
    var scores: [Mask.bit_length]u32 = undefined;
    // Rank the whole set in one unit: never compare a frequency in kHz
    // against a scheduler capacity when only some CPUs expose cpu_capacity.
    readScores(io, allowed, &scores, "cpu_capacity") catch |err| switch (err) {
        error.FileNotFound => readScores(io, allowed, &scores, "cpufreq/cpuinfo_max_freq") catch return null,
        else => return null,
    };
    return selectForPlacement(&scores, allowed, limit);
}

fn selectForPlacement(scores: *const [Mask.bit_length]u32, allowed: Mask, limit: usize) ?Mask {
    // With no faster tier, consecutive CPU IDs may just pack SMT siblings
    // onto fewer physical cores. Let the scheduler spread the workers instead.
    var ids = allowed.iterator(.{});
    const first = ids.next() orelse return null;
    while (ids.next()) |cpu| {
        if (scores[cpu] != scores[first]) return selectHighest(scores, allowed, limit);
    }
    return null;
}

/// Returns the snapshot needed for restoration only after successful placement.
pub fn pinHighest(io: std.Io, limit: usize) ?Mask {
    const original = currentAffinity() orelse return null;
    const selected = highestCapacity(io, original, limit) orelse return null;
    if (!setAffinity(selected)) return null;
    // Linux may silently intersect the requested CPUs with a changing
    // cpuset. Never spawn the pool assuming the full selection in that case.
    if (currentAffinity()) |applied| {
        if (applied.eql(selected)) return original;
    }
    _ = setAffinity(original);
    return null;
}

fn testMask(ids: []const usize) Mask {
    var result: Mask = .empty;
    for (ids) |id| result.set(id);
    return result;
}

test "rank allowed CPUs by capacity then ascending ID, including across tiers" {
    const capacities = [_]u32{ 446, 915, 915, 446, 915, 446, 1024, 800 };
    const allowed = testMask(&.{ 0, 2, 3, 4, 5, 7 });
    try std.testing.expectEqual(testMask(&.{2}), selectHighest(&capacities, allowed, 1).?);
    try std.testing.expectEqual(testMask(&.{ 2, 4, 7 }), selectHighest(&capacities, allowed, 3).?);
    try std.testing.expectEqual(testMask(&.{ 0, 2, 4, 7 }), selectHighest(&capacities, allowed, 4).?);
    try std.testing.expectEqual(allowed, selectHighest(&capacities, allowed, 8).?);
}

test "equal scores use CPU order; missing scores and empty selections never produce a pin" {
    const allowed = testMask(&.{ 1, 2, 3 });
    try std.testing.expectEqual(testMask(&.{ 1, 2 }), selectHighest(&.{ 900, 900, 900, 900 }, allowed, 2).?);
    try std.testing.expectEqual(null, selectHighest(&.{ 900, 0, 0 }, allowed, 2));
    try std.testing.expectEqual(null, selectHighest(&.{}, allowed, 2));
    try std.testing.expectEqual(null, selectHighest(&.{ 1, 2 }, .empty, 2));
    try std.testing.expectEqual(null, selectHighest(&.{ 1, 2 }, allowed, 0));
}

test "placement needs distinct capacity tiers within the allowed CPUs" {
    var scores: [Mask.bit_length]u32 = @splat(1024);
    const allowed = testMask(&.{ 0, 1, 2, 3, 4, 5, 6, 7 });
    try std.testing.expectEqual(null, selectForPlacement(&scores, allowed, 4));

    @memset(scores[0..4], 915);
    @memset(scores[4..8], 446);
    const fast = testMask(&.{ 0, 1, 2, 3 });
    try std.testing.expectEqual(null, selectForPlacement(&scores, fast, 2));
    try std.testing.expectEqual(fast, selectForPlacement(&scores, allowed, 4).?);
    const restricted = testMask(&.{ 1, 3, 4, 6, 7 });
    try std.testing.expectEqual(testMask(&.{ 1, 3, 4 }), selectForPlacement(&scores, restricted, 3).?);
}

test "a long capacity list and oversized budget cannot exceed the CPU mask" {
    var capacities: [129]u32 = @splat(0);
    capacities[0] = 100;
    capacities[64] = 200;
    capacities[127] = 300;
    capacities[128] = 400;
    try std.testing.expectEqual(testMask(&.{127}), selectHighest(&capacities, .full, 1).?);
    try std.testing.expectEqual(testMask(&.{ 0, 64, 127 }), selectHighest(&capacities, .full, std.math.maxInt(usize)).?);
}
