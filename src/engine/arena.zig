//! Single-owner scratch over a borrowed slab. Give each worker a separate,
//! cache-line-aligned slab; the cursors of adjacent arenas are isolated too.
const std = @import("std");

pub const Arena = struct {
    slab: []u8 align(std.atomic.cache_line),
    cursor: usize = 0,
    high_water: usize = 0,
    wipe_on_reset: bool,

    pub const Options = struct {
        wipe_on_reset: bool = false,
    };

    pub const AllocError = error{ InvalidAlignment, Overflow, OutOfMemory };

    pub fn init(slab: []u8, options: Options) Arena {
        return .{ .slab = slab, .wipe_on_reset = options.wipe_on_reset };
    }

    /// Does not free the caller's slab.
    pub fn deinit(self: *Arena) void {
        self.reset(0) catch unreachable;
        self.* = undefined;
    }

    /// Alignment is in bytes and applies to the actual address, not the offset.
    /// A zero-length allocation consumes neither payload nor padding.
    pub fn allocBytes(self: *Arena, len: usize, alignment: usize) AllocError![]u8 {
        if (alignment == 0 or !std.math.isPowerOfTwo(alignment)) return error.InvalidAlignment;
        const base = @intFromPtr(self.slab.ptr);
        const current = try std.math.add(usize, base, self.cursor);
        const mask = alignment - 1;
        const aligned = (try std.math.add(usize, current, mask)) & ~mask;
        const end = (try std.math.add(usize, aligned, len)) - base;
        if (end > self.slab.len) return error.OutOfMemory;
        if (len != 0) {
            self.cursor = end;
            self.high_water = @max(self.high_water, end);
        }
        return self.slab[aligned - base .. end];
    }

    pub fn checkpoint(self: *const Arena) usize {
        return self.cursor;
    }

    /// Pass a live checkpoint from this arena. All users of the retired
    /// region must have joined before rewind, including on cancellation.
    pub fn reset(self: *Arena, mark: usize) error{InvalidCheckpoint}!void {
        if (mark > self.cursor) return error.InvalidCheckpoint;
        if (self.wipe_on_reset) std.crypto.secureZero(u8, self.slab[mark..self.cursor]);
        self.cursor = mark;
    }

    pub fn usedBytes(self: *const Arena) usize {
        return self.cursor;
    }

    pub fn highWaterBytes(self: *const Arena) usize {
        return self.high_water;
    }

    pub fn capacity(self: *const Arena) usize {
        return self.slab.len;
    }
};

test "unaligned slab, padding and nested checkpoints reuse the same storage" {
    var slab: [256]u8 align(128) = undefined;
    var arena = Arena.init(slab[1..], .{});
    defer arena.deinit();
    try std.testing.expectEqual(255, arena.capacity());
    const base = arena.checkpoint();
    const first = try arena.allocBytes(3, 64);
    try std.testing.expectEqual(@intFromPtr(&slab[64]), @intFromPtr(first.ptr));
    try std.testing.expectEqual(66, arena.usedBytes());
    const mark = arena.checkpoint();
    const second = try arena.allocBytes(128, 128);
    try std.testing.expectEqual(@intFromPtr(&slab[128]), @intFromPtr(second.ptr));
    try std.testing.expectEqual(arena.capacity(), arena.usedBytes());
    try std.testing.expectError(error.OutOfMemory, arena.allocBytes(1, 1));
    try arena.reset(mark);
    try std.testing.expectEqual(mark, arena.usedBytes());
    const reused = try arena.allocBytes(128, 128);
    try std.testing.expectEqual(@intFromPtr(second.ptr), @intFromPtr(reused.ptr));
    try arena.reset(base);
    try std.testing.expectEqual(0, arena.usedBytes());
    try std.testing.expectEqual(255, arena.highWaterBytes());
}

test "failed allocation and invalid rewind preserve live bytes and cursor" {
    var slab: [16]u8 align(16) = @splat(0);
    var arena = Arena.init(&slab, .{});
    defer arena.deinit();
    const live = try arena.allocBytes(1, 1);
    live[0] = 23;
    try std.testing.expectError(error.InvalidAlignment, arena.allocBytes(1, 0));
    try std.testing.expectError(error.InvalidAlignment, arena.allocBytes(1, 3));
    try std.testing.expectError(error.Overflow, arena.allocBytes(std.math.maxInt(usize), 1));
    try std.testing.expectError(error.OutOfMemory, arena.allocBytes(1, 16));
    try std.testing.expectError(error.InvalidCheckpoint, arena.reset(2));
    try std.testing.expectEqual(0, (try arena.allocBytes(0, 8)).len);
    try std.testing.expectEqual(1, arena.usedBytes());
    try std.testing.expectEqual(23, live[0]);
    _ = try arena.allocBytes(15, 1);
}

test "sensitive rewind wipes alignment gaps but not retained or unused bytes" {
    var slab: [32]u8 align(16) = @splat(0xaa);
    var arena = Arena.init(&slab, .{ .wipe_on_reset = true });
    _ = try arena.allocBytes(3, 1);
    const mark = arena.checkpoint();
    @memset(try arena.allocBytes(4, 16), 0x42);
    try arena.reset(mark);
    try std.testing.expectEqualSlices(u8, &@as([3]u8, @splat(0xaa)), slab[0..3]);
    try std.testing.expectEqualSlices(u8, &@as([17]u8, @splat(0)), slab[3..20]);
    arena.deinit();
    try std.testing.expectEqualSlices(u8, &@as([20]u8, @splat(0)), slab[0..20]);
    try std.testing.expectEqualSlices(u8, &@as([12]u8, @splat(0xaa)), slab[20..]);
}
