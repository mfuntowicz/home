//! Opt-in acceptance against local, pinned release artifacts. No model or audio is embedded.
const std = @import("std");
const speech = @import("speech");
const tts = speech.neutts;
const Detector = speech.openwakeword.Detector;
const Io = std.Io;
const allocator = std.heap.smp_allocator;

// Keep the GGUF inventory and file length but replace the tensor payload with
// a sparse hole. For ONNX, flip one bit of the real graph. Neither test writes
// through the user's directories or accepts a missing-file error as a denial.
fn checkDenials(io: Io, scratch: []const u8, model: *const tts.Model, detector: *const Detector) !void {
    try Io.Dir.cwd().createDirPath(io, scratch);
    const dir = try Io.Dir.cwd().openDir(io, scratch, .{});
    defer dir.close(io);
    {
        const name = "neutts-backbone-q8_0.gguf";
        const file = try dir.createFile(io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer dir.deleteFile(io, name) catch |err| std.log.err("removing {s}: {t}", .{ name, err });
        defer file.close(io);
        const src = &model.backbone;
        try file.writePositionalAll(io, src.mapping[0..@intCast(src.data_offset)], 0);
        try file.writePositionalAll(io, &.{0}, src.mapping.len - 1);
        if (tts.Model.init(allocator, io, dir)) |loaded| {
            var unexpected = loaded;
            unexpected.deinit();
            return error.UnverifiedBackbone;
        } else |err| if (err != error.FileMismatch) return err;
    }
    {
        const name = "melspectrogram.onnx";
        const file = try dir.createFile(io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer dir.deleteFile(io, name) catch |err| std.log.err("removing {s}: {t}", .{ name, err });
        defer file.close(io);
        const bytes = detector.mel_bytes;
        const last = bytes.len - 1;
        try file.writeStreamingAll(io, bytes[0..last]);
        try file.writeStreamingAll(io, &.{bytes[last] ^ 1});
        if (Detector.init(allocator, io, scratch)) |unexpected| {
            unexpected.deinit();
            return error.UnverifiedWakeModel;
        } else |err| if (err != error.FileMismatch) return err;
    }
}

const Phrase = [18_240]f32;

fn rms(pcm: []const f32) f64 {
    var energy: f64 = 0;
    for (pcm) |x| energy += @as(f64, x) * x;
    return @sqrt(energy / @as(f64, @floatFromInt(pcm.len)));
}

fn checkEnvelope(pcm: *const Phrase) !void {
    // Upstream 508ae30ef672c0c523365d1671fbbd29851ada4d, CPU --stream,
    // --lang en --threads 4 --seed 42, float WAV. Measure from sample zero,
    // not at pull boundaries: trim shortens the first pull, not the last.
    const reference = [_]f64{ 0.24399, 0.30884, 0.30425, 0.26402, 0.12221, 0.17841, 0.09999, 0.05061, 0.00411, 0.00002 };
    for (reference, 0..) |expected, i| {
        const start = i * 1920;
        const actual = rms(pcm[start..@min(start + 1920, pcm.len)]);
        if (!std.math.isFinite(actual) or @abs(actual - expected) > 0.03) {
            std.debug.print("NeuTTS block {d}: expected RMS {d:.5}, got {d:.5}\n", .{ i, expected, actual });
            return error.WrongSpeechEnvelope;
        }
    }
    if (@abs(rms(pcm) - 0.20) > 0.02) return error.WrongSpeechLevel;
}

fn render(model: *const tts.Model, voice: []const u8, pcm: *Phrase, pass: enum { record, cancel, replay }, pool: ?*tts.Pool) !void {
    const stream = try tts.Stream.init(allocator, model, .{
        .voice_bytes = voice,
        .transcript = "It is part of the National Underground Railroad Network",
        .text = "Hello there.",
        .lang = "en",
        .seed = 42,
        .pool = pool,
    });
    defer stream.deinit();
    var offset: usize = 0;
    while (try stream.next()) |chunk| {
        const expected: usize = if (offset == 0) 960 else 1920;
        if (chunk.len != expected or chunk.len > pcm.len - offset) return error.WrongSpeechChunk;
        const saved = pcm[offset..][0..chunk.len];
        if (pass == .record) {
            if (offset == 0 and rms(chunk) == 0) return error.SilentFirstChunk;
            @memcpy(saved, chunk);
        } else if (!std.mem.eql(u8, std.mem.sliceAsBytes(saved), std.mem.sliceAsBytes(chunk))) {
            return error.NonDeterministicSpeech;
        }
        offset += chunk.len;
        if (pass == .cancel) {
            stream.cancel();
            _ = stream.next() catch |err| {
                if (err == error.Cancelled) return;
                return err;
            };
            return error.CancellationIgnored;
        }
    }
    if (offset != pcm.len) return error.TruncatedSpeech;
    if (try stream.next() != null) return error.SpeechAfterEnd;
}

const wake_samples = 10_000;
const cadence = 1280; // 80 ms at 16 kHz
const Scores = struct {
    values: [wake_samples / cadence]f32 = undefined,
    peak: f32 = 0,
};

fn feed(detector: *Detector, pcm: ?[]const u8) !Scores {
    var scores: Scores = .{};
    for (0..wake_samples) |i| {
        const sample = if (pcm) |bytes| std.mem.readInt(i16, bytes[2 * i ..][0..2], .little) else 0;
        const result = try detector.push(sample);
        if ((i + 1) % cadence != 0) {
            if (result != null) return error.EarlyWakeScore;
            continue;
        }
        const p = result orelse return error.MissingWakeScore;
        if (!std.math.isFinite(p) or p < 0 or p > 1) return error.InvalidWakeScore;
        const index = i / cadence;
        if (index < 5 and p != 0) return error.UnsuppressedWakeWarmup;
        scores.values[index] = p;
        scores.peak = @max(scores.peak, p);
    }
    return scores;
}

fn checkAlexa(io: Io, detector: *Detector, path: []const u8) !void {
    // Only the official openWakeWord alexa_test.wav fixture has this digest
    // and known 44-byte header. Do not treat arbitrary WAVs as raw PCM.
    const size = 44 + 2 * wake_samples;
    const wav = try Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(size + 1));
    defer allocator.free(wav);
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(wav, &hash, .{});
    if (wav.len != size or !std.mem.eql(u8, &std.fmt.bytesToHex(hash, .lower), "915dba88a2b936f3ba3ee91affcdbe9041ffbe532613d3aca58d8a15447fbd81"))
        return error.WrongAlexaFixture;

    const positive = try feed(detector, wav[44..]);
    if (positive.peak <= 0.9) return error.MissedAlexa;
    // Both resets interrupt a partial block as well as a live score history.
    detector.reset();
    const silence = try feed(detector, null);
    if (silence.peak >= 0.1) return error.FalseWake;
    detector.reset();
    const replay = try feed(detector, wav[44..]);
    if (!std.mem.eql(f32, &positive.values, &replay.values)) return error.StaleWakeHistory;
    std.debug.print("Alexa peak={d:.9} silence={d:.9}\n", .{ positive.peak, silence.peak });
}

fn usage() error{InvalidArguments} {
    std.debug.print("usage: zig build test-speech-models -Doptimize=ReleaseFast -- <weights-dir> <amelia.mtv> <oww-dir> <alexa_test.wav>\n", .{});
    return error.InvalidArguments;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    const scratch = args.next() orelse return usage(); // isolated build output directory
    const weights = args.next() orelse return usage();
    const voice_path = args.next() orelse return usage();
    const wake_dir = args.next() orelse return usage();
    const wav_path = args.next() orelse return usage();
    if (args.next() != null) return usage();

    const dir = try Io.Dir.cwd().openDir(io, weights, .{});
    defer dir.close(io);
    var model = try tts.Model.init(allocator, io, dir);
    defer model.deinit();
    const detector = try Detector.init(allocator, io, wake_dir);
    defer detector.deinit();
    try checkDenials(io, scratch, &model, detector);
    try checkAlexa(io, detector, wav_path);

    const voice = try Io.Dir.cwd().readFileAlloc(io, voice_path, allocator, .limited(tts.max_voice_bytes));
    defer allocator.free(voice);
    var pcm: Phrase = undefined;
    try render(&model, voice, &pcm, .record, null);
    try checkEnvelope(&pcm);
    try render(&model, voice, &pcm, .cancel, null);
    try render(&model, voice, &pcm, .replay, null);
    {
        var pool: tts.Pool = undefined;
        try pool.init(io, 4);
        defer pool.deinit();
        try render(&model, voice, &pcm, .cancel, &pool);
        try render(&model, voice, &pcm, .replay, &pool);
    }
    std.debug.print("NeuTTS samples={d} RMS={d:.5}, serial and four-thread cancellation and replay passed\n", .{ pcm.len, rms(&pcm) });
}
