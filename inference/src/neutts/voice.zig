//! Read-only MiniTTS voice. Keep the MTV1 bytes and the arena live while
//! using the voice; a naturally aligned little-endian buffer is borrowed.
const std = @import("std");
const testing = std.testing;

// One 80 ms frame, containing a word from substep 1 to 3, then a short pause.
const example = "MTV1\x01\x00\x00\x00\x00\x02\x00\x00\x05\x00\x00\x00" ++
    "\x00\x00\xc0\xbf" ++ &@as([510 * 4]u8, @splat(0)) ++ "\x00\x00\x80\x3e" ++
    "\x03\x00\x00\x00\x0c\x00\x00\x00\x09\x00\x00\x00\x0b\x00\x00\x00\xff\xff\xff\xff";

test "MTV1 reads unaligned little-endian latents followed by signed timing events" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var data: [example.len + 1]u8 align(4) = undefined;
    @memcpy(data[1..], example);
    const voice = try parse(arena.allocator(), data[1..]);
    try testing.expectEqual(1, voice.frames.len);
    try testing.expectEqual(-1.5, voice.frames[0][0]);
    try testing.expectEqual(0.25, voice.frames[0][511]);
    try testing.expectEqualSlices(i32, &.{ 3, 12, 9, 11, -1 }, voice.stream);
}

test "MTV1 rejects short, inconsistent and oversized records before allocating" {
    const a = testing.allocator;
    try testing.expectError(error.InvalidVoice, parse(a, example[0..15]));
    try testing.expectError(error.InvalidVoice, parse(a, example[0 .. example.len - 1]));
    try testing.expectError(error.InvalidVoice, parse(a, example ++ "\x00"));
    try testing.expectError(error.InvalidVoice, parse(a, "MTV1" ++ &@as([12]u8, @splat(0))));
    for ([_]usize{ 0, 4, 8, 12 }) |off| {
        var data = example.*;
        @memset(data[off..][0..4], 0xff);
        try testing.expectError(error.InvalidVoice, parse(a, &data));
    }
}

test "MTV1 rejects non-finite or excessive latents and illegal or miscounted events" {
    for ([_]u32{ 0xff80_0000, 0x7fc0_0000, @bitCast(@as(f32, 10001)), @bitCast(@as(f32, -10001)) }) |bits| {
        var data = example.*;
        std.mem.writeInt(u32, data[2060..2064], bits, .little);
        try testing.expectError(error.InvalidVoice, parse(testing.allocator, &data));
    }
    for ([_]i32{ -2, -1, 0, 1, 111 }) |event| {
        var data = example.*;
        std.mem.writeInt(i32, data[2064..2068], event, .little);
        try testing.expectError(error.InvalidVoice, parse(testing.allocator, &data));
    }
    var no_frame = example.*;
    std.mem.writeInt(i32, no_frame[2080..2084], 110, .little);
    try testing.expectError(error.InvalidVoice, parse(testing.allocator, &no_frame));
}

pub const Voice = struct {
    frames: []const [512]f32,
    stream: []const i32,
};

// More than the encoder's minute of speech at 12.5 Hz, including padding.
// Four timing substeps can each hold at most one word's four events.
const max_frames = 1024;
const max_events_per_frame = 1 + 4 * 4;
pub const max_bytes = 16 + max_frames * (512 + max_events_per_frame) * 4;

pub fn parse(arena: std.mem.Allocator, bytes: []const u8) !Voice {
    if (bytes.len < 16 or !std.mem.eql(u8, bytes[0..4], "MTV1")) return error.InvalidVoice;
    const n: usize = std.mem.readInt(u32, bytes[4..8], .little);
    const dim = std.mem.readInt(u32, bytes[8..12], .little);
    const count: usize = std.mem.readInt(u32, bytes[12..16], .little);
    if (dim != 512 or n == 0 or n > max_frames or count < n or
        count > n * max_events_per_frame or bytes.len != 16 + 4 * (n * 512 + count))
        return error.InvalidVoice;

    const payload = bytes[16..];
    var copy: ?[]u32 = null;
    errdefer if (copy) |words| arena.free(words);
    const words: []const u32 = if (@import("builtin").cpu.arch.endian() == .little and
        @intFromPtr(payload.ptr) % @alignOf(u32) == 0)
        @alignCast(std.mem.bytesAsSlice(u32, payload))
    else blk: {
        const aligned = try arena.alloc(u32, payload.len / 4);
        copy = aligned;
        for (aligned, 0..) |*word, i| word.* = std.mem.readInt(u32, payload[4 * i ..][0..4], .little);
        break :blk aligned;
    };

    const latents: []const f32 = @ptrCast(words[0 .. n * 512]);
    for (latents) |x| if (!std.math.isFinite(x) or @abs(x) > 10000) return error.InvalidVoice;
    const stream: []const i32 = @ptrCast(words[n * 512 ..]);
    var frames: usize = 0;
    for (stream) |event| switch (event) {
        -1 => frames += 1,
        2...110 => {},
        else => return error.InvalidVoice,
    };
    if (frames != n) return error.InvalidVoice;
    return .{ .frames = @ptrCast(latents), .stream = stream };
}
