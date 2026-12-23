//! CPU stage benchmark: --warmup 1 --iterations 3 --threads 4.
//! Set HOME_LFM3_BACKBONE, HOME_LFM3_MMPROJ and/or HOME_LFM3_TOKENIZER
//! to local model files. Unset paths skip only the dependent stages.
const std = @import("std");
const engine = @import("engine");
const tokenizer = engine.tokenizer;
const text = engine.lfm3_text;
const mel = engine.mel;
const audio = engine.lfm3_audio;
const depth = engine.lfm3_depth;
const codec = engine.liquid_codec;
const allocator = std.heap.smp_allocator;

// Pinned no-BOS tokenizer fixture. The backbone can run without a tokenizer.
const prompt = "Éteins la lumière de la cuisine.";
const prompt_ids = [_]u32{ 5148, 91636, 443, 46924, 324, 443, 26883, 22 };
const frames = mel.frameCount(mel.sample_rate_hz) catch unreachable;
const positions = audio.positionCount(frames);
const frame = .{ 0, 2015, 99, 1, 47, 1500, 81, 3, 2, 101, 982, 800 };

pub fn main(init: std.process.Init) u8 {
    var bench: Bench = .{ .io = init.io };
    bench.run(init) catch |err| {
        std.debug.print("ERROR {s} ({s})\n", .{ bench.current, @errorName(err) });
        return 1;
    };
    return 0;
}

const Bench = struct {
    io: std.Io,
    pool: engine.threadpool.Pool = undefined,
    warmup: usize = 1,
    iterations: usize = 3,
    threads: usize = 4,
    times: []u64 = undefined,
    current: []const u8 = "options",
    measured: usize = 0,
    skipped: usize = 0,

    fn run(self: *Bench, init: std.process.Init) !void {
        var args = try init.minimal.args.iterateAllocator(allocator);
        defer args.deinit();
        _ = args.next();
        var placement: engine.threadpool.Pool.Placement = .highest_capacity;
        while (args.next()) |arg| {
            if (std.mem.eql(u8, arg, "--help")) return self.line(
                \\Options: --warmup N (1) --iterations N (3) --threads N (4) --no-placement
                \\Optional files: HOME_LFM3_BACKBONE HOME_LFM3_MMPROJ HOME_LFM3_TOKENIZER
            , .{});
            if (std.mem.eql(u8, arg, "--no-placement")) {
                placement = .default;
                continue;
            }
            const option = if (std.mem.eql(u8, arg, "--warmup"))
                &self.warmup
            else if (std.mem.eql(u8, arg, "--iterations"))
                &self.iterations
            else if (std.mem.eql(u8, arg, "--threads"))
                &self.threads
            else
                return error.UnknownOption;
            const value = args.next() orelse return error.MissingValue;
            option.* = try std.fmt.parseInt(u16, value, 10);
        }
        if (self.iterations == 0) return error.InvalidIterations;
        try self.pool.initConfig(self.io, .{ .threads = self.threads, .placement = placement });
        defer self.pool.deinit();
        self.times = try allocator.alloc(u64, self.warmup + self.iterations);
        defer allocator.free(self.times);
        try self.line("LFM3-Omni backend=cpu threads={d} warmup={d} iterations={d} placement={s}", .{
            self.threads,                                                                                                   self.warmup, self.iterations,
            if (self.pool.placementApplied()) "highest_capacity" else if (placement == .default) "default" else "fallback",
        });

        // Each stage releases its own mapping before opening the next one.
        if (modelPath(init, "HOME_LFM3_TOKENIZER")) |path| {
            try benchTokenizer(self, path);
        } else try self.skip("HOME_LFM3_TOKENIZER", &.{"tokenizer"});
        if (modelPath(init, "HOME_LFM3_BACKBONE")) |path| {
            try benchText(self, path);
        } else try self.skip("HOME_LFM3_BACKBONE", &.{ "lfm3_text_prefill", "lfm3_text_decode" });

        var features_buffer: [frames * mel.mel_bins]f32 = undefined;
        const features = try benchMel(self, &features_buffer);
        if (modelPath(init, "HOME_LFM3_MMPROJ")) |path| {
            try benchAudio(self, path, features);
            try benchDepth(self, path);
            try benchCodec(self, path);
        } else try self.skip("HOME_LFM3_MMPROJ", &.{ "lfm3_audio", "lfm3_depth_pass", "lfm3_depth_feedback", "liquid_codec" });
        try benchMatvec(self, .Q8_0);
        try benchMatvec(self, .Q4_0);
        try self.line("SUMMARY measured={d} skipped={d} statistic=median iterations={d}", .{ self.measured, self.skipped, self.iterations });
    }

    fn line(self: *const Bench, comptime fmt: []const u8, args: anytype) !void {
        var buffer: [256]u8 = undefined;
        const message = try std.fmt.bufPrint(&buffer, fmt ++ "\n", args);
        try std.Io.File.stdout().writeStreamingAll(self.io, message);
    }

    fn skip(self: *Bench, key: []const u8, stages: []const []const u8) !void {
        for (stages) |stage| try self.line("SKIP {s} ({s} not set)", .{ stage, key });
        self.skipped += stages.len;
    }

    fn start(self: *Bench, stage: []const u8) std.Io.Timestamp {
        self.current = stage;
        return std.Io.Clock.awake.now(self.io);
    }

    fn elapsed(self: *const Bench, begin: std.Io.Timestamp) !u64 {
        const ns = begin.durationTo(std.Io.Clock.awake.now(self.io)).nanoseconds;
        return std.math.cast(u64, ns) orelse error.InvalidClock;
    }

    fn load(self: *Bench, comptime T: type, comptime name: []const u8, path: []const u8) !T {
        const begin = self.start(name ++ "_load");
        var model = if (T == tokenizer.Tokenizer) blk: {
            const source = try std.Io.Dir.cwd().readFileAlloc(self.io, path, allocator, .limited(tokenizer.max_model_bytes));
            defer allocator.free(source);
            break :blk try T.init(allocator, source);
        } else try T.init(allocator, self.io, path, .{});
        errdefer model.deinit();
        try self.line("load={s} ns={d}", .{ name, try self.elapsed(begin) });
        self.current = name;
        return model;
    }

    fn report(self: *Bench, name: []const u8, times: []u64, comptime fmt: []const u8, args: anytype) !void {
        const samples = times[self.warmup..];
        std.mem.sort(u64, samples, {}, std.sort.asc(u64));
        const lo = samples[(samples.len - 1) / 2];
        const hi = samples[samples.len / 2];
        const median = lo + (hi - lo) / 2;
        if (median == 0) return error.InsufficientClockResolution;
        var buffer: [256]u8 = undefined;
        var out = std.Io.Writer.fixed(&buffer);
        try out.print("bench={s} ns={d} statistic=median ", .{ name, median });
        try out.print(fmt, args);
        if (rssBytes(self.io)) |rss| try out.print(" rss_bytes={d}", .{rss});
        try out.writeByte('\n');
        try std.Io.File.stdout().writeStreamingAll(self.io, out.buffered());
        self.measured += 1;
    }
};

fn modelPath(init: std.process.Init, key: []const u8) ?[]const u8 {
    const path = init.environ_map.get(key) orelse return null;
    return if (path.len == 0) null else path;
}

fn rssBytes(io: std.Io) ?usize {
    if (@import("builtin").os.tag != .linux) return null;
    var buffer: [256]u8 = undefined;
    const statm = std.Io.Dir.cwd().readFile(io, "/proc/self/statm", &buffer) catch return null;
    var fields = std.mem.tokenizeAny(u8, statm, " \t\n");
    _ = fields.next(); // virtual pages
    const resident = std.fmt.parseInt(usize, fields.next() orelse return null, 10) catch return null;
    return std.math.mul(usize, resident, std.heap.pageSize()) catch return null;
}

fn checkFinite(values: []const f32) !void {
    for (values) |value| if (!std.math.isFinite(value)) return error.NonFinite;
}

fn benchTokenizer(b: *Bench, path: []const u8) !void {
    var tok = try b.load(tokenizer.Tokenizer, "tokenizer", path);
    defer tok.deinit();
    var buffer: [prompt.len]u8 = undefined;
    for (b.times) |*ns| {
        const begin = b.start("tokenizer");
        const ids = try tok.encode(prompt);
        const decoded = try tok.decode(ids, &buffer);
        ns.* = try b.elapsed(begin);
        if (!std.mem.eql(u32, ids, &prompt_ids) or !std.mem.eql(u8, decoded, prompt)) return error.TokenizerMismatch;
    }
    try b.report("tokenizer", b.times, "operation=encode_decode tokens={d}", .{prompt_ids.len});
}

fn benchText(b: *Bench, path: []const u8) !void {
    const tokens = [_]u32{124894} ++ prompt_ids;
    var model = try b.load(text.Model, "lfm3_text", path);
    defer model.deinit();
    var session = try text.Session.init(allocator, &model, tokens.len + 1);
    defer session.deinit();
    session.exec.pool = &b.pool;
    const logits = try allocator.alloc(f32, model.config.vocab_size);
    defer allocator.free(logits);
    const decode_times = try allocator.alloc(u64, b.times.len);
    defer allocator.free(decode_times);
    for (b.times, decode_times) |*prefill_ns, *decode_ns| {
        session.reset();
        const prefill_start = b.start("lfm3_text_prefill");
        try session.prefill(&tokens, logits);
        prefill_ns.* = try b.elapsed(prefill_start);
        // Validate and select the greedy continuation outside both timings.
        var best: usize = 0;
        for (logits, 0..) |value, i| {
            if (!std.math.isFinite(value)) return error.NonFinite;
            if (value > logits[best]) best = i;
        }
        const decode_start = b.start("lfm3_text_decode");
        try session.forwardToken(@intCast(best), tokens.len, logits);
        decode_ns.* = try b.elapsed(decode_start);
        try checkFinite(logits);
    }
    const dtype = @tagName(model.layers[0].ffn_up.dtype);
    try b.report("lfm3_text_prefill", b.times, "tokens={d} ffn_dtype={s}", .{ tokens.len, dtype });
    try b.report("lfm3_text_decode", decode_times, "tokens=1 ffn_dtype={s}", .{dtype});
}

fn benchMel(b: *Bench, output: []f32) !mel.Features {
    const tables = mel.Tables.init();
    var pcm: [mel.sample_rate_hz]f32 = undefined;
    const step: f32 = 2.0 * std.math.pi * 440.0 / @as(f32, mel.sample_rate_hz);
    for (&pcm, 0..) |*x, i| x.* = 0.25 * @sin(step * @as(f32, @floatFromInt(i)));
    var features: mel.Features = undefined;
    for (b.times) |*ns| {
        const begin = b.start("mel");
        features = try mel.extract(&tables, .{}, &pcm, output);
        ns.* = try b.elapsed(begin);
        if (features.frames != frames) return error.UnexpectedFrameCount;
        try checkFinite(features.values);
    }
    try b.report("mel", b.times, "samples={d} frames={d}", .{ pcm.len, frames });
    return features;
}

fn benchAudio(b: *Bench, path: []const u8, features: mel.Features) !void {
    var model = try b.load(audio.Model, "lfm3_audio", path);
    defer model.deinit();
    var session = try audio.Session.init(allocator, &model, features.frames);
    defer session.deinit();
    session.exec.pool = &b.pool;
    var output: [positions * audio.embedding_length]f32 = undefined;
    for (b.times) |*ns| {
        const begin = b.start("lfm3_audio");
        const encoded = try session.encode(features, &output);
        ns.* = try b.elapsed(begin);
        if (encoded.positions != positions) return error.UnexpectedPositionCount;
        try checkFinite(encoded.values);
    }
    try b.report("lfm3_audio", b.times, "frames={d} positions={d}", .{ features.frames, positions });
}

fn benchDepth(b: *Bench, path: []const u8) !void {
    var model = try b.load(depth.Model, "lfm3_depth", path);
    defer model.deinit();
    var session = try depth.Session.init(allocator, &model);
    defer session.deinit();
    session.exec.pool = &b.pool;
    var hidden: [depth.embedding_length]f32 = undefined;
    fillInput(&hidden);
    const codes: depth.Codes = @splat(0);
    const mask: depth.Mask = @splat(0);
    var logits: depth.Logits = undefined;
    for (b.times) |*ns| {
        const begin = b.start("lfm3_depth_pass");
        try session.pass(&hidden, &codes, &mask, &logits);
        ns.* = try b.elapsed(begin);
        for (&logits) |*row| try checkFinite(row);
    }
    try b.report("lfm3_depth_pass", b.times, "codebooks={d} revealed=0", .{depth.codebooks});

    const revealed: depth.Codes = frame;
    for (b.times) |*ns| {
        const begin = b.start("lfm3_depth_feedback");
        try session.feedback(&revealed, &hidden);
        ns.* = try b.elapsed(begin);
        try checkFinite(&hidden);
    }
    try b.report("lfm3_depth_feedback", b.times, "codebooks={d}", .{depth.codebooks});
}

fn benchCodec(b: *Bench, path: []const u8) !void {
    var model = try b.load(codec.Model, "liquid_codec", path);
    defer model.deinit();
    var session = try codec.Session.init(allocator, &model);
    defer session.deinit();
    session.exec.pool = &b.pool;
    const codes: codec.Codes12 = frame;
    var pcm: [2 * codec.samples_per_frame]f32 = undefined;
    for (b.times) |*ns| {
        const begin = b.start("liquid_codec");
        const first = try session.decodeFrame(codes, &pcm);
        const second = try session.decodeFrame(codes, pcm[first..]);
        const tail = try session.flush(pcm[first + second ..]);
        ns.* = try b.elapsed(begin);
        if (first != codec.first_frame_samples or second != codec.samples_per_frame or tail != codec.tail_samples) return error.UnexpectedSampleCount;
        try checkFinite(&pcm);
    }
    try b.report("liquid_codec", b.times, "frames=2 flush=true samples={d}", .{pcm.len});
}

fn fillInput(values: []f32) void {
    for (values, 0..) |*x, i| x.* = (@as(f32, @floatFromInt(i % 31)) - 15.0) / 16.0;
}

fn benchMatvec(b: *Bench, comptime dtype: engine.tensor.DataType) !void {
    const layout = engine.quant.Layout(dtype);
    const name = if (dtype == .Q8_0) "q8_0_matvec" else "q4_0_matvec";
    const matvec = if (dtype == .Q8_0) engine.kernels.matvecQ8_0 else engine.kernels.matvecQ4_0;
    b.current = name;
    var input: [2048]f32 = undefined;
    var output: [256]f32 = undefined;
    const weights = try allocator.alloc(u8, output.len * (try layout.rowBytes(input.len)));
    defer allocator.free(weights);
    for (weights, 0..) |*byte, i| byte.* = switch (i % layout.block_bytes) {
        0 => 0,
        1 => 0x28, // little-endian binary16 scale 1/32
        else => @truncate(i),
    };
    fillInput(&input);
    for (b.times) |*ns| {
        const begin = b.start(name);
        try matvec(.{ .pool = &b.pool }, weights, &input, &output);
        ns.* = try b.elapsed(begin);
        try checkFinite(&output);
    }
    try b.report(name, b.times, "m={d} k={d} n=1", .{ output.len, input.len });
}
