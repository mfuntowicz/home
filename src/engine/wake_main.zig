const std = @import("std");
const Io = std.Io;
const Detector = @import("speech").openwakeword.Detector;

// A one-byte JUNK chunk and its RIFF pad precede the format, not the PCM.
const example = "RIFF\x32\x00\x00\x00WAVEJUNK\x01\x00\x00\x00!\x00" ++
    "fmt \x10\x00\x00\x00\x01\x00\x01\x00\x80\x3e\x00\x00\x00\x7d\x00\x00\x02\x00\x10\x00" ++
    "data\x04\x00\x00\x00\x00\x80\xff\x7f";

fn parseFixture(dir: Io.Dir, bytes: []const u8) !Pcm {
    const io = std.testing.io;
    try dir.writeFile(io, .{ .sub_path = "sample.wav", .data = bytes });
    const file = try dir.openFile(io, "sample.wav", .{});
    defer file.close(io);
    return parseWave(io, file);
}

test "RIFF padding is not a sample and only data bytes reach the detector" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const pcm = try parseFixture(tmp.dir, example);
    try std.testing.expectEqual(54, pcm.offset);
    try std.testing.expectEqual(4, pcm.size);
}

test "wake input rejects truncated chunks, odd PCM, floats, stereo, wrong clocks and sample widths" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try std.testing.expectError(error.InvalidWave, parseFixture(tmp.dir, example[0 .. example.len - 1]));
    for ([_]struct { index: usize, value: u8 }{
        .{ .index = 16, .value = 255 },
        .{ .index = 50, .value = 3 },
        .{ .index = 50, .value = 8 },
        .{ .index = 30, .value = 3 },
        .{ .index = 32, .value = 2 },
        .{ .index = 34, .value = 0 },
        .{ .index = 39, .value = 0 },
        .{ .index = 42, .value = 4 },
        .{ .index = 44, .value = 24 },
    }) |change| {
        var malformed = example.*;
        malformed[change.index] = change.value;
        try std.testing.expectError(error.InvalidWave, parseFixture(tmp.dir, &malformed));
    }
}

const Pcm = struct {
    offset: u64,
    size: u64,
};

fn readAt(io: Io, file: Io.File, offset: u64, buf: []u8) !void {
    if (try file.readPositionalAll(io, buf, offset) != buf.len) return error.InvalidWave;
}

fn parseWave(io: Io, file: Io.File) !Pcm {
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.size < 12) return error.InvalidWave;
    var header: [12]u8 = undefined;
    try readAt(io, file, 0, &header);
    if (!std.mem.eql(u8, header[0..4], "RIFF") or
        !std.mem.eql(u8, header[8..12], "WAVE") or
        std.mem.readInt(u32, header[4..8], .little) != stat.size - 8)
        return error.InvalidWave;

    // RIFF chunk lengths exclude their optional pad byte. Inspect all chunk
    // boundaries before starting inference, without loading the audio into RAM.
    var pos: u64 = 12;
    var have_format = false;
    var data: ?Pcm = null;
    var chunks: usize = 0;
    while (pos < stat.size) : (chunks += 1) {
        if (chunks == 1024 or stat.size - pos < 8) return error.InvalidWave;
        var chunk: [8]u8 = undefined;
        try readAt(io, file, pos, &chunk);
        pos += chunk.len;
        const len: u64 = std.mem.readInt(u32, chunk[4..8], .little);
        const padded = len + (len & 1);
        if (padded > stat.size - pos) return error.InvalidWave;
        if (std.mem.eql(u8, chunk[0..4], "fmt ")) {
            if (have_format or len < 16) return error.InvalidWave;
            var fmt: [16]u8 = undefined;
            try readAt(io, file, pos, &fmt);
            if (std.mem.readInt(u16, fmt[0..2], .little) != 1 or
                std.mem.readInt(u16, fmt[2..4], .little) != 1 or
                std.mem.readInt(u32, fmt[4..8], .little) != 16_000 or
                std.mem.readInt(u32, fmt[8..12], .little) != 32_000 or
                std.mem.readInt(u16, fmt[12..14], .little) != 2 or
                std.mem.readInt(u16, fmt[14..16], .little) != 16)
                return error.InvalidWave;
            have_format = true;
        } else if (std.mem.eql(u8, chunk[0..4], "data")) {
            if (data != null or len == 0 or len % 2 != 0) return error.InvalidWave;
            data = .{ .offset = pos, .size = len };
        }
        pos += padded;
    }
    if (!have_format) return error.InvalidWave;
    return data orelse error.InvalidWave;
}

fn peakScore(io: Io, file: Io.File, pcm: Pcm, detector: *Detector) !f32 {
    var buf: [4096]u8 = undefined;
    var consumed: u64 = 0;
    var peak: ?f32 = null;
    while (consumed < pcm.size) {
        const n: usize = @intCast(@min(buf.len, pcm.size - consumed));
        try readAt(io, file, pcm.offset + consumed, buf[0..n]);
        var i: usize = 0;
        while (i < n) : (i += 2) {
            const sample = std.mem.readInt(i16, buf[i..][0..2], .little);
            if (try detector.push(sample)) |score| {
                if (!std.math.isFinite(score)) return error.InvalidScore;
                peak = @max(peak orelse score, score);
            }
        }
        consumed += n;
    }
    return peak orelse error.NoScores;
}

pub fn main(init: std.process.Init) !void {
    const a = std.heap.smp_allocator;
    const io = init.io;
    var args = try init.minimal.args.iterateAllocator(a);
    defer args.deinit();
    _ = args.next();
    const model_dir = args.next() orelse return usage();
    const path = args.next() orelse return usage();
    if (args.next() != null) return usage();
    const file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    const pcm = try parseWave(io, file);
    const detector = try Detector.init(a, io, model_dir);
    defer detector.deinit();
    const peak = try peakScore(io, file, pcm, detector);
    var line: [64]u8 = undefined;
    try Io.File.stdout().writeStreamingAll(io, try std.fmt.bufPrint(&line, "{d:.9}\n", .{peak}));
}

fn usage() error{InvalidArguments} {
    std.debug.print("usage: openwakeword MODEL_DIR FILE.wav\n", .{});
    return error.InvalidArguments;
}
