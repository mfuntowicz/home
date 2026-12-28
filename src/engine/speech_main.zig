const std = @import("std");
const tts = @import("speech").neutts;

test "PCM bytes are signed little endian and saturate instead of wrapping at positive full scale" {
    const input = [_]f32{ -1.25, -0.5, 0, 0.5, 1, 1.25 };
    var buf: [16]u8 = undefined;
    const encoded = try encode(&input, &buf);
    try std.testing.expectEqualSlices(u8, &.{ 0, 128, 0, 192, 0, 0, 0, 64, 255, 127, 255, 127 }, encoded);
}

test "nonfinite PCM is not published as clipped audio" {
    var buf: [4]u8 = undefined;
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad| {
        try std.testing.expectError(error.NonFiniteAudio, encode(&.{ 0.5, bad }, &buf));
    }
}

test "NeuTTS defaults to serial and accepts one to four threads" {
    const base = "--model-dir weights --voice sample.mtv --transcript reference --text hello";
    var defaults = std.mem.tokenizeScalar(u8, base, ' ');
    try std.testing.expectEqual(1, (try Options.parse(&defaults)).threads);
    inline for (.{ "1", "2", "3", "4" }, 1..) |value, count| {
        var args = std.mem.tokenizeScalar(u8, base ++ " --threads " ++ value, ' ');
        try std.testing.expectEqual(count, (try Options.parse(&args)).threads);
    }
}

test "NeuTTS rejects missing, malformed, out-of-range and repeated thread counts" {
    const base = "--model-dir weights --voice sample.mtv --transcript reference --text hello --threads";
    inline for (.{ "", " --bench", " -1", " 0", " 5", " 2.5", " auto", " 18446744073709551616", " 2 --threads 3" }) |suffix| {
        var args = std.mem.tokenizeScalar(u8, base ++ suffix, ' ');
        try std.testing.expectError(error.InvalidArguments, Options.parse(&args));
    }
}

const Io = std.Io;

fn encode(samples: []const f32, buf: []u8) ![]const u8 {
    for (samples, 0..) |x, i| {
        if (!std.math.isFinite(x)) return error.NonFiniteAudio;
        const s: i16 = @intFromFloat(@round(std.math.clamp(x * 32768, -32768, 32767)));
        std.mem.writeInt(i16, buf[2 * i ..][0..2], s, .little);
    }
    return buf[0 .. 2 * samples.len];
}

const Options = struct {
    model_dir: []const u8 = "",
    voice_path: []const u8 = "",
    transcript: []const u8 = "",
    text: []const u8 = "",
    lang: []const u8 = "en",
    seed: u64 = 42,
    max_frames: ?usize = null,
    threads: usize = 1,
    bench: bool = false,

    fn parse(args: anytype) !Options {
        const Flag = enum { @"model-dir", voice, transcript, text, lang, seed, @"max-frames", threads, bench };
        var seen: std.enums.EnumSet(Flag) = .empty;
        var opts: Options = .{};
        while (args.next()) |arg| {
            if (!std.mem.startsWith(u8, arg, "--")) return error.InvalidArguments;
            const flag = std.meta.stringToEnum(Flag, arg[2..]) orelse return error.InvalidArguments;
            if (seen.contains(flag)) return error.InvalidArguments;
            seen.insert(flag);
            if (flag == .bench) {
                opts.bench = true;
                continue;
            }
            const value = args.next() orelse return error.InvalidArguments;
            if (value.len == 0 or std.mem.startsWith(u8, value, "--")) return error.InvalidArguments;
            switch (flag) {
                .@"model-dir" => opts.model_dir = value,
                .voice => opts.voice_path = value,
                .transcript => opts.transcript = value,
                .text => opts.text = value,
                .lang => opts.lang = value,
                .seed => opts.seed = try std.fmt.parseUnsigned(u64, value, 10),
                .@"max-frames" => {
                    const n = try std.fmt.parseUnsigned(usize, value, 10);
                    if (n == 0 or n > tts.frame_cap) return error.InvalidArguments;
                    opts.max_frames = n;
                },
                .threads => {
                    const n = std.fmt.parseUnsigned(usize, value, 10) catch return error.InvalidArguments;
                    if (n == 0 or n > 4) return error.InvalidArguments;
                    opts.threads = n;
                },
                .bench => unreachable,
            }
        }
        if (opts.model_dir.len == 0 or opts.voice_path.len == 0 or
            opts.transcript.len == 0 or opts.text.len == 0) return error.InvalidArguments;
        return opts;
    }
};

fn ms(ns: i96) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_ms;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const a = std.heap.smp_allocator;
    var args = try init.minimal.args.iterateAllocator(a);
    defer args.deinit();
    _ = args.next();
    const opts = Options.parse(&args) catch {
        std.debug.print("usage: neutts --model-dir DIR --voice FILE.mtv --transcript TEXT --text TEXT [--lang en] [--seed 42] [--max-frames N] [--threads 1..4] [--bench]\n", .{});
        return error.InvalidArguments;
    };

    const start = Io.Clock.awake.now(io);
    var model = blk: {
        const dir = try Io.Dir.cwd().openDir(io, opts.model_dir, .{});
        defer dir.close(io);
        break :blk try tts.Model.init(a, io, dir);
    };
    defer model.deinit();
    const loaded = Io.Clock.awake.now(io);
    const voice = try Io.Dir.cwd().readFileAlloc(io, opts.voice_path, a, .limited(tts.max_voice_bytes));
    defer a.free(voice);
    var pool_storage: tts.Pool = undefined;
    const pool: ?*tts.Pool = if (opts.threads > 1) &pool_storage else null;
    if (pool) |p| try p.init(io, opts.threads);
    defer if (pool) |p| p.deinit();
    const stream = try tts.Stream.init(a, &model, .{
        .voice_bytes = voice,
        .transcript = opts.transcript,
        .text = opts.text,
        .lang = opts.lang,
        .seed = opts.seed,
        .max_frames = opts.max_frames,
        .pool = pool,
        .bench_io = if (opts.bench) io else null,
    });
    defer stream.deinit();
    const ready = Io.Clock.awake.now(io);
    var first: ?Io.Timestamp = null;
    var buf: [2 * tts.frame_samples]u8 = undefined;
    while (try stream.next()) |pcm| {
        try Io.File.stdout().writeStreamingAll(io, try encode(pcm, &buf));
        if (opts.bench and first == null) first = Io.Clock.awake.now(io);
    }
    if (!opts.bench) return;
    const end = Io.Clock.awake.now(io);
    const samples = stream.output.samples;
    const frames = (samples + tts.frame_samples - 1) / tts.frame_samples;
    const audio_ms = @as(f64, @floatFromInt(samples)) * 1000 / tts.sample_rate;
    // TTFA and RTF start at request time (resident weights). The cold wall
    // time includes integrity verification. Wall times include sink backpressure.
    const synthesis_ms = ms(loaded.durationTo(end).nanoseconds);
    var line: [512]u8 = undefined;
    const report = try std.fmt.bufPrint(&line, "load_ms={d:.3} conditioning_ms={d:.3} generation_ms={d:.3} decoder_ms={d:.3} " ++
        "ttfa_ms={d:.3} synthesis_ms={d:.3} total_ms={d:.3} frames={d} generated_frames={d} " ++
        "samples={d} audio_ms={d:.3} rtf={d:.4}\n", .{
        ms(start.durationTo(loaded).nanoseconds),
        ms(loaded.durationTo(ready).nanoseconds),
        ms(stream.generation_ns),
        ms(stream.decoder_ns),
        ms(loaded.durationTo(first.?).nanoseconds),
        synthesis_ms,
        ms(start.durationTo(end).nanoseconds),
        frames,
        stream.output.frames,
        samples,
        audio_ms,
        synthesis_ms / audio_ms,
    });
    try Io.File.stderr().writeStreamingAll(io, report);
}
