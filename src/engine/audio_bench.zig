//! audio-bench OWW_DIR SILERO_GGUF — one JSON record for two 16 kHz streams.
const std = @import("std");
const Detector = @import("openwakeword.zig").Detector;
const silero = @import("silero_vad.zig");
const Io = std.Io;
const allocator = std.heap.smp_allocator;

const wake_samples = 1280;
// Replace both the initial mel context and the classifier's seeded history.
const warmup_samples = 32 * wake_samples;
const measured_samples = 8 * silero.sample_rate;

const Result = struct {
    samples_per_step: usize,
    warmup_steps: usize,
    iterations: usize,
    samples: usize,
    median_ns: u64,
    p95_ns: u64,
    checksum: u32,
    reset_replay: bool,
};

fn triangle(i: usize, comptime period: usize) i32 {
    const phase = i % period;
    const quarter: i32 = @intCast(period / 4);
    return @as(i32, @intCast(@min(phase, period - phase))) - quarter;
}

// Two amplitude-modulated tones plus seeded noise. Integer synthesis makes
// both the signed PCM and its power-of-two normalization host independent.
fn fillPcm(pcm: []i16) void {
    var seed: u32 = 0x7ad10;
    for (pcm, 0..) |*sample, i| {
        seed = seed *% 1_664_525 +% 1_013_904_223;
        const noise = @as(i32, @intCast(seed >> 21)) - 1024;
        const tones = 384 * triangle(i, 100) + 512 * triangle(i, 36);
        const envelope = 1200 + triangle(i, 4800);
        sample.* = @intCast(@divTrunc(tones * envelope, 1200) + noise);
    }
}

fn wakeStep(detector: *Detector, block: *const [wake_samples]i16) !f32 {
    for (block[0 .. block.len - 1]) |sample| {
        if ((try detector.push(sample)) != null) return error.EarlyWakeScore;
    }
    return (try detector.push(block[block.len - 1])) orelse return error.MissingWakeScore;
}

fn measure(io: Io, stream: anytype, pcm: anytype) !Result {
    const wake = @TypeOf(stream) == *Detector;
    const span = if (wake) wake_samples else silero.chunk_samples;
    const step = if (wake) wakeStep else silero.Session.step;
    const warmup = @divExact(warmup_samples, span);
    const count = @divExact(measured_samples, span);
    var times: [count]u64 = undefined;
    var scores: [warmup + count]u32 = undefined;
    for (&scores, 0..) |*bits, i| {
        const block = pcm[i * span ..][0..span];
        const start = Io.Clock.awake.now(io);
        const score = try step(stream, block);
        const ns = start.durationTo(Io.Clock.awake.now(io)).nanoseconds;
        if (!std.math.isFinite(score) or score < 0 or score > 1) return error.InvalidScore;
        if (wake and i < 5 and score != 0) return error.UnsuppressedWakeWarmup;
        bits.* = @bitCast(score);
        if (i >= warmup) times[i - warmup] = std.math.cast(u64, ns) orelse return error.InvalidClock;
    }

    // Interrupt a partial wake block too, then replay from the first sample.
    if (wake) {
        for (pcm[0 .. span - 1]) |sample| {
            if ((try stream.push(sample)) != null) return error.EarlyWakeScore;
        }
    }
    stream.reset();
    for (&scores, 0..) |expected, i| {
        const score = try step(stream, pcm[i * span ..][0..span]);
        if (@as(u32, @bitCast(score)) != expected) return error.ResetReplayMismatch;
    }

    // Hash the measured f32 words in stream order, independent of byte order.
    const measured = scores[warmup..];
    if (std.mem.allEqual(u32, measured, measured[0])) return error.ConstantScores;
    var checksum: u32 = 0x811c9dc5;
    for (measured) |bits| checksum = (checksum ^ bits) *% 0x01000193;

    std.mem.sort(u64, &times, {}, std.sort.asc(u64));
    const lo = times[(count - 1) / 2];
    const median = lo + (times[count / 2] - lo) / 2;
    if (median == 0) return error.InsufficientClockResolution;
    return .{
        .samples_per_step = span,
        .warmup_steps = warmup,
        .iterations = count,
        .samples = measured_samples,
        .median_ns = median,
        .p95_ns = times[(count * 95 - 1) / 100], // nearest rank
        .checksum = checksum,
        .reset_replay = true,
    };
}

fn usage() error{InvalidArguments} {
    std.debug.print("usage: audio-bench OWW_DIR SILERO_GGUF\n", .{});
    return error.InvalidArguments;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    const wake_dir = args.next() orelse return usage();
    const vad_path = args.next() orelse return usage();
    if (args.next() != null) return usage();

    const pcm = try allocator.alloc(i16, warmup_samples + measured_samples);
    defer allocator.free(pcm);
    fillPcm(pcm);
    const wake = blk: {
        const detector = try Detector.init(allocator, io, wake_dir);
        defer detector.deinit();
        break :blk try measure(io, detector, pcm);
    };
    const vad = blk: {
        var model = try silero.Model.init(allocator, io, vad_path, .{});
        defer model.deinit();
        var session = try silero.Session.init(allocator, &model);
        defer session.deinit();
        const normalized = try allocator.alloc(f32, pcm.len);
        defer allocator.free(normalized);
        for (pcm, normalized) |sample, *value| value.* = @as(f32, @floatFromInt(sample)) / 32768;
        break :blk try measure(io, &session, normalized);
    };

    var buffer: [512]u8 = undefined;
    var out = Io.Writer.fixed(&buffer);
    var json: std.json.Stringify = .{ .writer = &out };
    try json.write(.{ .sample_rate_hz = silero.sample_rate, .openwakeword = wake, .silero_vad = vad });
    try out.writeByte('\n');
    try Io.File.stdout().writeStreamingAll(io, out.buffered());
}
