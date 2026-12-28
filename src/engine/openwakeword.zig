//! openWakeWord v0.5.1. A detector authenticates the two frontend models and
//! one selected head, then owns all weights and state for one PCM stream.
const std = @import("std");
const onnx = @import("wake/onnx.zig");
const mel = @import("wake/mel.zig");
const embedding = @import("wake/embedding.zig");
const Classifier = @import("wake/head.zig").Classifier;
const testing = std.testing;

pub const Head = onnx.Head;
pub const Scores = @import("wake/head.zig").Scores;
pub const timer_classes = onnx.timer_classes;

test "Alexa flattens oldest to newest across wrap, suppresses the first five scores and restarts cleanly" {
    const w1 = try testing.allocator.alloc(f32, 128 * 1536);
    defer testing.allocator.free(w1);
    const w3 = try testing.allocator.alloc(f32, 128 * 128);
    defer testing.allocator.free(w3);
    @memset(w1, 0);
    @memset(w3, 0);
    w1[0] = 1;
    w1[1535] = 2;
    w3[0] = 1;
    var w5: [128]f32 = @splat(0);
    w5[0] = 1;
    const zero: [128]f32 = @splat(0);
    const model: Classifier = .{
        .head = .alexa,
        .primary = .{
            .first = .{ .weight = w1, .bias = &zero },
            .second = .{ .weight = w3, .bias = &zero },
            .output = .{ .weight = &w5, .bias = &.{-1} },
        },
    };
    var seed: [10]embedding.Vector = @splat(@splat(0));
    seed[0][0] = 1;
    var ring: History = undefined;
    for (0..2) |_| {
        ring.reset(&seed);
        for (0..17) |i| {
            const x = ring.nextSlot();
            x.* = @splat(0);
            x[0] = @floatFromInt(i + 1);
            x[95] = 0.5;
            const p = (try ring.finish(&model)).values[0];
            if (i < 5) try testing.expectEqual(@as(f32, 0), p);
            if (i == 5 or i == 15) try testing.expectApproxEqAbs(@as(f32, 0.7310586), p, 1e-6);
            if (i == 6) try testing.expectApproxEqAbs(@as(f32, 0.5), p, 1e-6);
            if (i == 16) try testing.expectApproxEqAbs(@as(f32, 0.8807971), p, 1e-6);
        }
    }
}

test "openWakeWord v0.5.1 heads match ONNX in chronological and wrapped embedding windows" {
    const dir = testing.environ.getPosix("HOME_OWW_DIR") orelse return error.SkipZigTest;

    // Independent ONNX outputs for [1, frames, 96], with x[i] = (i % 31 - 15) / 8.
    // Timer includes background at index zero, followed by the six durations.
    const cases = [_]struct { head: Head, frames: usize = 16, expected: []const f32 }{
        .{ .head = .alexa, .expected = &.{0.4499116837978363} },
        .{ .head = .hey_jarvis, .expected = &.{0.997125506401062} },
        .{ .head = .hey_mycroft, .expected = &.{1.0} },
        .{ .head = .hey_rhasspy, .expected = &.{0.008061736822128296} },
        .{ .head = .timer, .frames = 34, .expected = &.{
            0.12475062161684036, 0.1513645201921463, 0.12475062161684036, 0.12475062161684036,
            0.15803614258766174, 0.1915968656539917, 0.12475062161684036,
        } },
        .{ .head = .weather, .frames = 22, .expected = &.{0.6584213376045227} },
    };
    var storage: [34 * 96]f32 = undefined;
    for (cases) |case| {
        errdefer std.debug.print("wake head: {t}\n", .{case.head});
        const detector = try Detector.initHead(testing.allocator, testing.io, dir, case.head);
        defer detector.deinit();
        const window = storage[0 .. case.frames * 96];
        for ([_]usize{ 0, 7 * 96, window.len - 96 }) |oldest| {
            for (0..window.len) |i| {
                window[(oldest + i) % window.len] = (@as(f32, @floatFromInt(i % 31)) - 15) / 8;
            }
            const scores = detector.classifier.score(window, oldest);
            try testing.expectEqual(case.expected.len, scores.len);
            for (case.expected, scores.values[0..scores.len]) |expected, actual| {
                try testing.expectApproxEqAbs(expected, actual, 1e-5);
            }
        }
    }
}

test "openWakeWord rejects substituted and corrupted timer heads, retries and resets a partial stream" {
    const path = testing.environ.getPosix("HOME_OWW_DIR") orelse return error.SkipZigTest;

    const a = testing.allocator;
    const io = testing.io;
    const source = try std.Io.Dir.cwd().openDir(io, path, .{});
    defer source.close(io);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir = buf[0..try tmp.dir.realPath(io, &buf)];
    const limit = 2 * 1024 * 1024;
    inline for (.{ "melspectrogram.onnx", "embedding_model.onnx" }) |name| {
        const bytes = try source.readFileAlloc(io, name, a, .limited(limit));
        defer a.free(bytes);
        try tmp.dir.writeFile(io, .{ .sub_path = name, .data = bytes });
    }
    const filename = "timer_v0.1.onnx";
    {
        const weather = try source.readFileAlloc(io, "weather_v0.1.onnx", a, .limited(limit));
        defer a.free(weather);
        try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = weather });
        try testing.expectError(error.FileMismatch, Detector.initHead(a, io, dir, .timer));
    }
    {
        const timer = try source.readFileAlloc(io, filename, a, .limited(limit));
        defer a.free(timer);
        try testing.expect(timer.len > 0);
        timer[timer.len / 2] ^= 1;
        try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = timer });
        try testing.expectError(error.FileMismatch, Detector.initHead(a, io, dir, .timer));
        timer[timer.len / 2] ^= 1;
        try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = timer });
    }
    const detector = try Detector.initHead(a, io, dir, .timer);
    defer detector.deinit();
    // The scalar API must not silently return background or consume a sample.
    try testing.expectError(error.MultiClassHead, detector.push(17));
    var live: [2][7]f32 = undefined;
    for (0..2) |pass| {
        if (pass != 0) detector.reset();
        var prng = std.Random.DefaultPrng.init(0x74696d6572);
        const pcm = prng.random();
        // Interrupt both a live history and the next 80 ms PCM block.
        for (0..7 * 1280 + 113) |i| {
            const result = try detector.pushScores(pcm.int(i16));
            if ((i + 1) % 1280 != 0) {
                try testing.expect(result == null);
                continue;
            }
            const scores = result orelse return error.MissingWakeScore;
            try testing.expectEqual(@as(usize, 7), scores.len);
            const block = i / 1280;
            if (block < 5) {
                for (scores.values) |p| try testing.expectEqual(@as(f32, 0), p);
                continue;
            }
            var sum: f32 = 0;
            for (scores.values) |p| {
                try testing.expect(p >= 0 and p <= 1);
                sum += p;
            }
            try testing.expectApproxEqAbs(@as(f32, 1), sum, 1e-6);
            if (pass == 0) {
                live[block - 5] = scores.values;
            } else {
                try testing.expectEqualSlices(f32, &live[block - 5], &scores.values);
            }
        }
    }
}

const suppression = 5;
const max_frames = Head.timer.frames();
const max_seed = max_frames - suppression - 1;

const History = struct {
    vectors: [max_frames]embedding.Vector,
    index: usize,
    suppress: usize,

    fn reset(self: *History, seed: []const embedding.Vector) void {
        // The first six slots will have been overwritten before scoring.
        @memcpy(self.vectors[suppression + 1 ..][0..seed.len], seed);
        self.index = 0;
        self.suppress = suppression;
    }

    fn nextSlot(self: *History) *embedding.Vector {
        return &self.vectors[self.index];
    }

    fn finish(self: *History, classifier: *const Classifier) !Scores {
        const frames = classifier.head.frames();
        self.index += 1;
        if (self.index == frames) self.index = 0;
        if (self.suppress != 0) {
            self.suppress -= 1;
            return .{ .len = classifier.head.outputs() };
        }
        const flat: *const [max_frames * 96]f32 = @ptrCast(&self.vectors);
        const scores = classifier.score(flat[0 .. frames * 96], self.index * 96);
        for (scores.values[0..scores.len]) |p| if (!std.math.isFinite(p)) return error.NonFinite;
        return scores;
    }
};

pub const Detector = struct {
    allocator: std.mem.Allocator,
    mel_bytes: []u8,
    head_bytes: []u8,
    front: mel.Model,
    network: embedding.Model,
    classifier: Classifier,
    initial: embedding.State,
    seed: [max_seed]embedding.Vector,
    samples: mel.Stream,
    state: embedding.State,
    history: History,

    pub fn init(a: std.mem.Allocator, io: std.Io, dir: []const u8) !*Detector {
        return initHead(a, io, dir, .alexa);
    }

    pub fn initHead(a: std.mem.Allocator, io: std.Io, dir: []const u8, head: Head) !*Detector {
        if (std.mem.findScalar(u8, dir, 0) != null) return error.InvalidPath;
        const root = try std.Io.Dir.cwd().openDir(io, dir, .{});
        defer root.close(io);
        const self = try a.create(Detector);
        errdefer a.destroy(self);
        self.allocator = a;
        self.mel_bytes = try onnx.load(a, io, root, .mel);
        errdefer a.free(self.mel_bytes);
        const mel_file = try onnx.Model.parse(self.mel_bytes);
        self.front = try mel.Model.init(&mel_file);
        self.head_bytes = try onnx.load(a, io, root, .{ .head = head });
        errdefer a.free(self.head_bytes);
        const head_file = try onnx.Model.parse(self.head_bytes);
        self.classifier = try Classifier.init(&head_file, head);
        {
            const bytes = try onnx.load(a, io, root, .embedding);
            defer a.free(bytes);
            const file = try onnx.Model.parse(bytes);
            try self.network.init(&file);
        }
        try self.prime();
        self.reset();
        return self;
    }

    pub fn deinit(self: *Detector) void {
        const a = self.allocator;
        std.crypto.secureZero(u8, std.mem.asBytes(&self.samples));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.state));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.history));
        a.free(self.head_bytes);
        a.free(self.mel_bytes);
        a.destroy(self);
    }

    fn seedCount(self: *const Detector) usize {
        return self.classifier.head.frames() - suppression - 1;
    }

    // AudioFeatures seeds its embedding queue from uniform int16 noise.
    // Keep only windows that survive until the first unsuppressed score.
    // Use a repeatable draw and cache both initial states for cheap resets.
    fn prime(self: *Detector) !void {
        const seed_count = self.seedCount();
        const count = embedding.receptive_field + (seed_count - 1) * embedding.stride;
        const pcm = try self.allocator.alloc(f32, mel.window + (count - 1) * mel.hop);
        defer self.allocator.free(pcm);
        var prng = std.Random.DefaultPrng.init(0x6f7777);
        const random = prng.random();
        for (pcm) |*value| value.* = @as(f32, @floatFromInt(random.uintLessThan(u16, 2000))) - 1000;
        var storage: [embedding.receptive_field + (max_seed - 1) * embedding.stride]mel.Row = undefined;
        const rows = storage[0..count];
        self.front.extract(pcm, rows);
        self.state = .{};
        var n: usize = 0;
        for (rows) |*row| {
            if (self.network.push(&self.state, row, &self.seed[n])) n += 1;
        }
        std.debug.assert(n == seed_count);

        // The live mel queue starts filled with ones. There is no PCM history
        // at startup, so the first block replaces five rows rather than eight.
        const ones: mel.Row = @splat(1);
        var unused: embedding.Vector = undefined;
        self.initial = .{};
        for (0..embedding.receptive_field - mel.frameCount(mel.samples_per_block)) |_| {
            const ready = self.network.push(&self.initial, &ones, &unused);
            std.debug.assert(!ready);
        }
    }

    pub fn reset(self: *Detector) void {
        self.samples.reset();
        self.state = self.initial;
        self.history.reset(self.seed[0..self.seedCount()]);
    }

    /// Binary heads only. Timer requires pushScores; an error consumes no sample.
    pub fn push(self: *Detector, sample: i16) !?f32 {
        if (self.classifier.head == .timer) return error.MultiClassHead;
        const pcm = self.samples.push(sample) orelse return null;
        return (try self.process(pcm)).values[0];
    }

    /// Feed one signed mono 16 kHz sample. Returns one score vector every
    /// 80 ms, zeroed for the first five blocks. Timer uses timer_classes order.
    pub fn pushScores(self: *Detector, sample: i16) !?Scores {
        const pcm = self.samples.push(sample) orelse return null;
        return try self.process(pcm);
    }

    fn process(self: *Detector, pcm: []const f32) !Scores {
        var rows: [embedding.stride]mel.Row = undefined;
        const batch = rows[0..mel.frameCount(pcm.len)];
        self.front.extract(pcm, batch);
        const out = self.history.nextSlot();
        for (batch, 0..) |*row, i| {
            const ready = self.network.push(&self.state, row, out);
            std.debug.assert(ready == (i + 1 == batch.len));
        }
        return self.history.finish(&self.classifier);
    }
};
