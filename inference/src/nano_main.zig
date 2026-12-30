//! Local NeuTTS Nano French. Stdout carries only the selected binary stream.
const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const speech = @import("speech");
const nano = speech.nano;
const Pool = speech.threadpool.Pool;

const test_args = "--model-dir model --voice voice.i32 --transcript bonjour --text salut";
const test_digest = "000102030405060708090a0B0c0d0e0F101112131415161718191a1B1c1d1e1F";

test "Nano requires exactly one output mode and an entire SHA-256 pin for PCM" {
    var pcm = std.mem.tokenizeScalar(u8, test_args ++ " --codec-dir decoder --codec-sha256 " ++ test_digest, ' ');
    const codec = (try Options.parse(&pcm)).codec.?;
    for (codec.sha256, 0..) |byte, index| try testing.expectEqual(index, byte);
    inline for (.{
        "",
        " --codec-dir decoder",
        " --codec-sha256 " ++ test_digest,
        " --codec-dir decoder --codec-sha256 00",
        " --codec-dir decoder --codec-sha256 " ++ test_digest ++ "00",
        " --codec-dir decoder --codec-sha256 x" ++ test_digest[1..],
        " --codes --codec-dir decoder",
        " --codes --codec-sha256 " ++ test_digest,
        " --codes --codec-dir decoder --codec-sha256 " ++ test_digest,
    }) |suffix| {
        var args = std.mem.tokenizeScalar(u8, test_args ++ suffix, ' ');
        try testing.expectError(error.InvalidArguments, Options.parse(&args));
    }
}

test "Nano --first-chunk-ms accepts only PCM durations from 20 to 500 ms in 20 ms steps" {
    const pcm = test_args ++ " --codec-dir decoder --codec-sha256 " ++ test_digest;
    inline for (.{
        test_args ++ " --codes --first-chunk-ms 500",
        test_args ++ " --first-chunk-ms 200 --codes",
        pcm ++ " --first-chunk-ms 20 --first-chunk-ms 200",
        pcm ++ " --first-chunk-ms 0",
        pcm ++ " --first-chunk-ms -20",
        pcm ++ " --first-chunk-ms 21",
        pcm ++ " --first-chunk-ms 20.0",
        pcm ++ " --first-chunk-ms 499",
        pcm ++ " --first-chunk-ms 520",
        pcm ++ " --first-chunk-ms 18446744073709551616",
        pcm ++ " --first-chunk-ms",
        pcm ++ " --first-chunk-ms --bench",
    }) |command| {
        var args = std.mem.tokenizeScalar(u8, command, ' ');
        try testing.expectError(error.InvalidArguments, Options.parse(&args));
    }
    inline for (.{ 20, 200, 500 }) |ms| {
        var args = std.mem.tokenizeScalar(u8, pcm ++ std.fmt.comptimePrint(" --first-chunk-ms {d}", .{ms}), ' ');
        const options = try Options.parse(&args);
        try testing.expectEqual(ms, options.first_chunk_ms);
    }
}

test "Nano accepts explicit IPA and greedy speech codes, rejects ambiguous or invalid controls" {
    var valid = std.mem.tokenizeScalar(u8, "--model-dir model --voice voice.i32 --transcript bɔ̃ʒˈuʁ --text salˈy" ++
        " --codes --ipa --seed 0 --max-tokens 1 --precision f32 --temperature 0 --threads 2 --bench", ' ');
    const opts = try Options.parse(&valid);
    try testing.expect(opts.codec == null and opts.bench);
    const request = try opts.request(&.{}, &.{}, &.{0}, null);
    try testing.expectEqualStrings("bɔ̃ʒˈuʁ", request.reference_ipa);
    try testing.expectEqualStrings("salˈy", request.text_ipa);
    try testing.expect(request.precision == .f32 and request.temperature == 0 and request.max_tokens == 1);
    inline for (.{
        " --codes",
        " --ipa --ipa",
        " --text again",
        " --unknown",
        " --precision q4",
        " --temperature nan",
        " --temperature inf",
        " --temperature -1",
        " --max-tokens 0",
        " --max-tokens 2049",
        " --threads 0",
        " --threads 9",
        " --threads 1.5",
        " --threads --bench",
        " --seed -1",
        " --seed 18446744073709551616",
    }) |suffix| {
        var args = std.mem.tokenizeScalar(u8, test_args ++ " --codes" ++ suffix, ' ');
        try testing.expectError(error.InvalidArguments, Options.parse(&args));
    }
}

test "Nano voice is a nonempty bounded file of little-endian i32 speech codes" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [context]u16 = undefined;
    const name = "voice.i32";
    try tmp.dir.writeFile(testing.io, .{ .sub_path = name, .data = "\x00\x00\x00\x00\x34\x12\x00\x00\xff\xff\x00\x00" });
    try testing.expectEqualSlices(u16, &.{ 0, 0x1234, 65535 }, try readVoice(testing.io, tmp.dir, name, &buffer));
    const oversized: [4 * (context + 1)]u8 = @splat(0);
    for ([_][]const u8{ "", "\x01\x00\x00\x00\x00", "\xff\xff\xff\xff", "\x00\x00\x01\x00", &oversized }) |bad| {
        try tmp.dir.writeFile(testing.io, .{ .sub_path = name, .data = bad });
        try testing.expectError(error.InvalidVoice, readVoice(testing.io, tmp.dir, name, &buffer));
    }
}

test "Nano writes individual unsigned codes in order and stops accounting on a failed write" {
    var bytes: [6]u8 = undefined;
    var writer = Io.Writer.fixed(&bytes);
    var out: Output = .{ .writer = &writer, .bench_io = testing.io };
    try out.code(0x8123);
    try testing.expectEqualSlices(u8, "\x23\x81", writer.buffered());
    try out.code(0);
    try out.code(65535);
    try testing.expectError(error.WriteFailed, out.code(7));
    try testing.expectEqual(3, out.count);
    try testing.expectEqualSlices(u8, "\x23\x81\x00\x00\xff\xff", writer.buffered());
}

test "Nano PCM clips signed full scale and never publishes a nonfinite chunk" {
    var bytes: [24]u8 = undefined;
    var writer = Io.Writer.fixed(&bytes);
    var out: Output = .{ .writer = &writer, .bench_io = testing.io };
    try out.pcm(&.{ -1.5, -0.5, 0, 0.5, 1, 1.5 });
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad|
        try testing.expectError(error.NonFiniteAudio, out.pcm(&.{ 0.25, bad }));
    try testing.expectEqual(6, out.count);
    try testing.expectEqualSlices(u8, &.{ 0, 128, 0, 192, 0, 0, 0, 64, 255, 127, 255, 127 }, writer.buffered());
}

test "Nano JSON separates cold startup from latency and throughput at the sink" {
    var bytes: [512]u8 = undefined;
    var writer = Io.Writer.fixed(&bytes);
    var out: Output = .{ .writer = &writer };
    out.recordPcm(480, testTime(300));
    try out.report(&writer, .pcm, testTime(0), testTime(200), testTime(700));
    const stats = try std.json.parseFromSlice(struct {
        startup_ms: f64,
        time_to_first_pcm_ms: f64,
        samples: usize,
        samples_per_second: f64,
    }, testing.allocator, writer.buffered(), .{ .ignore_unknown_fields = true });
    defer stats.deinit();
    try testing.expectEqual(200, stats.value.startup_ms);
    try testing.expectEqual(100, stats.value.time_to_first_pcm_ms);
    try testing.expectEqual(480, stats.value.samples);
    try testing.expectEqual(960, stats.value.samples_per_second);
}

fn testTime(ms: i64) Io.Timestamp {
    return .{ .nanoseconds = ms * std.time.ns_per_ms };
}

test "Nano --bench PCM reports nearest-rank delivery gaps and excludes startup and teardown from sustained rate" {
    var bytes: [1024]u8 = undefined;
    var writer = Io.Writer.fixed(&bytes);
    var out: Output = .{ .writer = &writer, .bench_io = testing.io };
    var now: i64 = 400;
    out.recordPcm(960, testTime(now));
    // Twenty gaps total 240 ms; p95 differs from the maximum. Only the tail is short.
    const gaps = [_]i64{ 7, 11, 50, 1, 5, 14, 6, 9, 2, 17, 3, 10, 4, 12, 8, 15, 19, 13, 16, 18 };
    for (gaps, 0..) |gap, i| {
        now += gap;
        out.recordPcm(if (i + 1 == gaps.len) 480 else 960, testTime(now));
    }
    try out.report(&writer, .pcm, testTime(100), testTime(300), testTime(1940));
    const stats = try std.json.parseFromSlice(struct {
        pcm_chunks: usize,
        samples: usize,
        audio_ms: f64,
        rtf: f64,
        cold_to_first_pcm_ms: f64,
        gap_p50_ms: f64,
        gap_p95_ms: f64,
        gap_max_ms: f64,
        sustained_samples_per_second: f64,
    }, testing.allocator, writer.buffered(), .{ .ignore_unknown_fields = true });
    defer stats.deinit();
    try testing.expectEqual(21, stats.value.pcm_chunks);
    try testing.expectEqual(19680, stats.value.samples);
    try testing.expectEqual(820, stats.value.audio_ms);
    try testing.expectEqual(2, stats.value.rtf);
    try testing.expectEqual(300, stats.value.cold_to_first_pcm_ms);
    try testing.expectEqual(10, stats.value.gap_p50_ms);
    try testing.expectEqual(19, stats.value.gap_p95_ms);
    try testing.expectEqual(50, stats.value.gap_max_ms);
    try testing.expectEqual(78000, stats.value.sustained_samples_per_second);
}

const test_gap_fields = [_][]const u8{ "gap_p50_ms", "gap_p95_ms", "gap_max_ms", "sustained_samples_per_second" };

test "Nano --bench counts only successful PCM writes and omits gaps and sustained rate for one chunk" {
    var bytes: [1024]u8 = undefined;
    var writer = Io.Writer.fixed(&bytes);
    var out: Output = .{ .writer = &writer, .bench_io = testing.io };
    const samples: [480]f32 = @splat(0);
    try out.pcm(&samples);
    try testing.expectError(error.WriteFailed, out.pcm(&samples));
    const first = out.first.?;
    writer = Io.Writer.fixed(&bytes);
    try out.report(&writer, .pcm, first, first, .{ .nanoseconds = first.nanoseconds + std.time.ns_per_ms });
    const stats = try std.json.parseFromSlice(std.json.Value, testing.allocator, writer.buffered(), .{});
    defer stats.deinit();
    const fields = stats.value.object;
    try testing.expectEqual(480, fields.get("samples").?.integer);
    try testing.expectEqual(1, fields.get("pcm_chunks").?.integer);
    for (test_gap_fields) |key| try testing.expect(!fields.contains(key));
}

test "Nano --bench reports a zero gap but no sustained rate for coincident PCM deliveries" {
    var bytes: [1024]u8 = undefined;
    var writer = Io.Writer.fixed(&bytes);
    var out: Output = .{ .writer = &writer, .bench_io = testing.io };
    out.recordPcm(960, testTime(400));
    out.recordPcm(480, testTime(400));
    try out.report(&writer, .pcm, testTime(100), testTime(300), testTime(500));
    const stats = try std.json.parseFromSlice(std.json.Value, testing.allocator, writer.buffered(), .{});
    defer stats.deinit();
    const fields = stats.value.object;
    try testing.expect(!fields.contains("sustained_samples_per_second"));
    for ([_][]const u8{ "gap_p50_ms", "gap_p95_ms", "gap_max_ms" }) |key| {
        const gap = fields.get(key).?;
        try testing.expectEqual(0, try std.json.parseFromValueLeaky(f64, testing.allocator, gap, .{}));
    }
}

test "Nano --bench codes retain token accounting without PCM metrics" {
    var bytes: [512]u8 = undefined;
    var writer = Io.Writer.fixed(&bytes);
    var out: Output = .{ .writer = &writer, .first = testTime(400), .count = 7 };
    try out.report(&writer, .codes, testTime(100), testTime(300), testTime(500));
    const stats = try std.json.parseFromSlice(std.json.Value, testing.allocator, writer.buffered(), .{});
    defer stats.deinit();
    const fields = stats.value.object;
    try testing.expectEqual(7, fields.get("codes").?.integer);
    try testing.expect(fields.contains("codes_per_second") and fields.contains("time_to_first_code_ms"));
    for (test_gap_fields ++ [_][]const u8{ "pcm_chunks", "audio_ms", "rtf", "cold_to_first_pcm_ms" }) |key|
        try testing.expect(!fields.contains(key));
}

const allocator = std.heap.smp_allocator;
const context = 2048;
const usage =
    \\usage: neutts-nano --model-dir DIR --voice FILE.i32 --transcript TEXT --text TEXT
    \\       (--codec-dir DIR --codec-sha256 HEX [--first-chunk-ms N] | --codes) [--ipa] [--seed 42]
    \\       [--max-tokens 512] [--precision q8|f32] [--temperature 1] [--threads N] [--bench]
    \\Voice: little-endian i32 speech codes (0..65535). Both texts are French, or both IPA with --ipa.
    \\Stdout: mono 24000 Hz s16le with the verified codec, or raw u16le speech codes with --codes.
    \\PCM first chunk: 20 to 500 ms in 20 ms steps (default 500). Later strides are 500 ms.
    \\Use --temperature 0 for greedy decoding. --bench emits one JSON record to stderr.
    \\
;

const Options = struct {
    model_dir: []const u8 = "",
    voice_path: []const u8 = "",
    transcript: []const u8 = "",
    text: []const u8 = "",
    codec: ?Codec = null,
    first_chunk_ms: usize = (nano.PcmStream.Options{}).first_chunk_ms,
    ipa: bool = false,
    seed: u64 = 42,
    max_tokens: usize = 512,
    precision: @FieldType(nano.Request, "precision") = .q8,
    temperature: f32 = 1,
    threads: usize = 1,
    bench: bool = false,

    const Codec = struct { dir: []const u8, sha256: [32]u8 };
    const Flag = enum {
        @"model-dir",
        voice,
        transcript,
        text,
        @"codec-dir",
        @"codec-sha256",
        @"first-chunk-ms",
        codes,
        ipa,
        seed,
        @"max-tokens",
        precision,
        temperature,
        threads,
        bench,
        help,
    };

    fn parse(args: anytype) !Options {
        var opts: Options = .{};
        var codec: Codec = undefined;
        var seen: std.enums.EnumSet(Flag) = .empty;
        while (args.next()) |arg| {
            if (!std.mem.startsWith(u8, arg, "--")) return error.InvalidArguments;
            const flag = std.meta.stringToEnum(Flag, arg[2..]) orelse return error.InvalidArguments;
            if (seen.contains(flag)) return error.InvalidArguments;
            seen.insert(flag);
            switch (flag) {
                .codes, .ipa, .bench => continue,
                .help => return error.HelpRequested,
                else => {},
            }
            const value = args.next() orelse return error.InvalidArguments;
            if (value.len == 0 or std.mem.startsWith(u8, value, "--")) return error.InvalidArguments;
            switch (flag) {
                .@"model-dir" => opts.model_dir = value,
                .voice => opts.voice_path = value,
                .transcript => opts.transcript = value,
                .text => opts.text = value,
                .@"codec-dir" => codec.dir = value,
                .@"codec-sha256" => {
                    if (value.len != 2 * codec.sha256.len) return error.InvalidArguments;
                    _ = std.fmt.hexToBytes(&codec.sha256, value) catch return error.InvalidArguments;
                },
                .@"first-chunk-ms" => {
                    opts.first_chunk_ms = std.fmt.parseUnsigned(usize, value, 10) catch return error.InvalidArguments;
                    if (!nano.PcmStream.validFirstChunk(opts.first_chunk_ms)) return error.InvalidArguments;
                },
                .seed => opts.seed = std.fmt.parseUnsigned(u64, value, 10) catch return error.InvalidArguments,
                .@"max-tokens" => {
                    opts.max_tokens = std.fmt.parseUnsigned(usize, value, 10) catch return error.InvalidArguments;
                    if (opts.max_tokens == 0 or opts.max_tokens >= context) return error.InvalidArguments;
                },
                .precision => opts.precision = std.meta.stringToEnum(@TypeOf(opts.precision), value) orelse return error.InvalidArguments,
                .temperature => {
                    opts.temperature = std.fmt.parseFloat(f32, value) catch return error.InvalidArguments;
                    if (!std.math.isFinite(opts.temperature) or opts.temperature < 0) return error.InvalidArguments;
                },
                .threads => {
                    opts.threads = std.fmt.parseUnsigned(usize, value, 10) catch return error.InvalidArguments;
                    if (opts.threads == 0 or opts.threads > Pool.max_threads) return error.InvalidArguments;
                },
                .codes, .ipa, .bench, .help => unreachable,
            }
        }
        if (opts.model_dir.len == 0 or opts.voice_path.len == 0 or
            opts.transcript.len == 0 or opts.text.len == 0) return error.InvalidArguments;
        const pcm = !seen.contains(.codes);
        if (seen.contains(.@"codec-dir") != pcm or seen.contains(.@"codec-sha256") != pcm)
            return error.InvalidArguments;
        if (!pcm and seen.contains(.@"first-chunk-ms")) return error.InvalidArguments;
        if (pcm) opts.codec = codec;
        opts.ipa = seen.contains(.ipa);
        opts.bench = seen.contains(.bench);
        return opts;
    }

    fn request(self: *const Options, reference: []u8, text: []u8, codes: []const u16, pool: ?*Pool) !nano.Request {
        return .{
            .reference_ipa = if (self.ipa) self.transcript else try nano.french.phonemize(self.transcript, reference),
            .text_ipa = if (self.ipa) self.text else try nano.french.phonemize(self.text, text),
            .codes = codes,
            .max_tokens = self.max_tokens,
            .seed = self.seed,
            .precision = self.precision,
            .temperature = self.temperature,
            .pool = pool,
        };
    }
};

fn readVoice(io: Io, dir: Io.Dir, path: []const u8, buffer: *[context]u16) ![]const u16 {
    const file = try dir.openFile(io, path, .{ .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.size == 0 or stat.size % 4 != 0 or stat.size > 4 * buffer.len)
        return error.InvalidVoice;
    // One byte of lookahead rejects a growing file rather than using a prefix.
    const size: usize = @intCast(stat.size);
    var bytes: [4 * context + 1]u8 = undefined;
    if (try file.readPositionalAll(io, bytes[0 .. size + 1], 0) != size) return error.InvalidVoice;
    const codes = buffer[0 .. size / 4];
    for (codes, 0..) |*code, i| {
        const id = std.mem.readInt(i32, bytes[4 * i ..][0..4], .little);
        code.* = std.math.cast(u16, id) orelse return error.InvalidVoice;
    }
    return codes;
}

const Output = struct {
    writer: *Io.Writer,
    bench_io: ?Io = null,
    first: ?Io.Timestamp = null,
    count: usize = 0,
    pcm_chunks: usize = 0,
    first_samples: usize = 0,
    last: Io.Timestamp = undefined,
    gaps_ms: [nano.PcmStream.max_chunks - 1]f64 = undefined,

    fn code(self: *Output, id: u16) !void {
        var bytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &bytes, id, .little);
        try self.writer.writeAll(&bytes);
        if (self.bench_io) |io| {
            if (self.first == null) self.first = Io.Clock.awake.now(io);
            self.count += 1;
        }
    }

    fn pcm(self: *Output, samples: []const f32) !void {
        // A decoder window contains at most 96 codes of 480 samples each.
        var bytes: [2 * 96 * 480]u8 = undefined;
        for (samples, 0..) |x, i| {
            if (!std.math.isFinite(x)) return error.NonFiniteAudio;
            const sample: i16 = @intFromFloat(@round(std.math.clamp(x * 32768, -32768, 32767)));
            std.mem.writeInt(i16, bytes[2 * i ..][0..2], sample, .little);
        }
        try self.writer.writeAll(bytes[0 .. 2 * samples.len]);
        if (self.bench_io) |io| self.recordPcm(samples.len, Io.Clock.awake.now(io));
    }

    fn recordPcm(self: *Output, samples: usize, now: Io.Timestamp) void {
        if (self.pcm_chunks == 0) {
            self.first = now;
            self.first_samples = samples;
        } else {
            self.gaps_ms[self.pcm_chunks - 1] = ms(self.last, now);
        }
        self.last = now;
        self.pcm_chunks += 1;
        self.count += samples;
    }

    fn ms(start: Io.Timestamp, end: Io.Timestamp) f64 {
        return @as(f64, @floatFromInt(start.durationTo(end).nanoseconds)) / std.time.ns_per_ms;
    }

    fn nearestRank(sorted: []const f64, percent: usize) ?f64 {
        if (sorted.len == 0) return null;
        return sorted[(percent * sorted.len - 1) / 100];
    }

    // Resident latency and throughput include prefill, decoding and sink backpressure.
    fn report(self: *Output, writer: *Io.Writer, mode: enum { codes, pcm }, start: Io.Timestamp, loaded: Io.Timestamp, end: Io.Timestamp) !void {
        const synthesis_ms = ms(loaded, end);
        if (synthesis_ms <= 0) return error.InsufficientClockResolution;
        const first = self.first orelse return error.NoSpeech;
        const first_ms = ms(loaded, first);
        const count: f64 = @floatFromInt(self.count);
        const rate = count * 1000 / synthesis_ms;
        const audio_ms: ?f64 = if (mode == .pcm) count / 24 else null;
        const gaps = self.gaps_ms[0..self.pcm_chunks -| 1];
        if (gaps.len > 1) std.mem.sort(f64, gaps, {}, std.sort.asc(f64));
        const sustained_ms = if (gaps.len != 0) ms(first, self.last) else 0;
        try std.json.Stringify.value(.{
            .startup_ms = ms(start, loaded),
            .synthesis_ms = synthesis_ms,
            .total_ms = ms(start, end),
            .time_to_first_code_ms = if (mode == .codes) first_ms else null,
            .time_to_first_pcm_ms = if (mode == .pcm) first_ms else null,
            .codes = if (mode == .codes) self.count else null,
            .samples = if (mode == .pcm) self.count else null,
            .codes_per_second = if (mode == .codes) rate else null,
            .samples_per_second = if (mode == .pcm) rate else null,
            .pcm_chunks = if (mode == .pcm) self.pcm_chunks else null,
            .cold_to_first_pcm_ms = if (mode == .pcm) ms(start, first) else null,
            .audio_ms = audio_ms,
            .rtf = if (audio_ms) |duration| synthesis_ms / duration else null,
            .gap_p50_ms = nearestRank(gaps, 50),
            .gap_p95_ms = nearestRank(gaps, 95),
            .gap_max_ms = nearestRank(gaps, 100),
            .sustained_samples_per_second = if (sustained_ms > 0)
                @as(f64, @floatFromInt(self.count - self.first_samples)) * 1000 / sustained_ms
            else
                null,
        }, .{ .emit_null_optional_fields = false }, writer);
        try writer.writeByte('\n');
    }
};

fn loadModel(io: Io, path: []const u8, model: *nano.Model) !void {
    const dir = try Io.Dir.cwd().openDir(io, path, .{});
    defer dir.close(io);
    model.* = try nano.Model.init(allocator, io, dir);
}

fn loadCodec(io: Io, pin: Options.Codec, codec: *?nano.codec.Model) !void {
    const dir = try Io.Dir.cwd().openDir(io, pin.dir, .{});
    defer dir.close(io);
    codec.* = try nano.codec.Model.init(allocator, io, dir, pin.sha256);
}

fn run(init: std.process.Init) !void {
    const io = init.io;
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    const opts = try Options.parse(&args);
    const start = if (opts.bench) Io.Clock.awake.now(io) else undefined;
    var voice: [context]u16 = undefined;
    const codes = try readVoice(io, Io.Dir.cwd(), opts.voice_path, &voice);
    var pool_storage: Pool = undefined;
    const pool: ?*Pool = if (opts.threads > 1) &pool_storage else null;
    var reference_ipa: [4 * context]u8 = undefined;
    var text_ipa: [4 * context]u8 = undefined;
    const request = try opts.request(&reference_ipa, &text_ipa, codes, pool);

    // Use two loading lanes only before starting the inference workers.
    var codec: ?nano.codec.Model = null;
    defer if (codec) |*m| m.deinit();
    var pending = if (pool != null and opts.codec != null)
        io.async(loadCodec, .{ io, opts.codec.?, &codec })
    else
        null;
    var model: nano.Model = undefined;
    const model_result = loadModel(io, opts.model_dir, &model);
    // Join before propagating either error, preserving model-first precedence.
    const codec_result = if (pending) |*future| future.await(io) else {};
    try model_result;
    defer model.deinit();
    try codec_result;
    if (pending == null) {
        if (opts.codec) |pin| try loadCodec(io, pin, &codec);
    }
    if (pool) |p| try p.init(io, opts.threads);
    defer if (pool) |p| p.deinit();
    const loaded = if (opts.bench) Io.Clock.awake.now(io) else undefined;
    const tokens = try nano.Stream.init(allocator, &model, request);
    defer tokens.deinit();
    const decoder = if (codec) |*m| try nano.codec.Decoder.init(allocator, m, pool) else null;
    defer if (decoder) |d| d.deinit();
    const audio = if (decoder) |d| try nano.PcmStream.initWithOptions(allocator, tokens, d, codes, .{
        .first_chunk_ms = opts.first_chunk_ms,
    }) else null;
    defer if (audio) |stream| stream.deinit();

    // Unbuffered: each token or PCM chunk is visible before requesting the next.
    var stdout = Io.File.stdout().writerStreaming(io, &.{});
    var out: Output = .{ .writer = &stdout.interface, .bench_io = if (opts.bench) io else null };
    if (audio) |stream| {
        while (try stream.next()) |samples| try out.pcm(samples);
    } else {
        while (try tokens.next()) |id| try out.code(id);
    }
    if (opts.bench) {
        const end = Io.Clock.awake.now(io);
        var bytes: [1024]u8 = undefined;
        var writer = Io.Writer.fixed(&bytes);
        try out.report(&writer, if (audio != null) .pcm else .codes, start, loaded, end);
        try Io.File.stderr().writeStreamingAll(io, writer.buffered());
    }
}

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| switch (err) {
        error.HelpRequested, error.InvalidArguments => {
            std.debug.print("{s}", .{usage});
            return if (err == error.HelpRequested) 0 else 2;
        },
        else => {
            std.debug.print("neutts-nano: {s}\n", .{@errorName(err)});
            return 1;
        },
    };
    return 0;
}
