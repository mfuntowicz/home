//! openWakeWord Alexa v0.1. The three release ONNX files are authenticated
//! once; thereafter a detector owns all weights and state for one PCM stream.
const std = @import("std");
const onnx = @import("wake/onnx.zig");
const mel = @import("wake/mel.zig");
const embedding = @import("wake/embedding.zig");
const testing = std.testing;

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
    const model: Alexa = .{ .w1 = w1, .w3 = w3, .w5 = &w5, .b1 = &zero, .b3 = &zero, .b5 = -1 };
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
            const p = try ring.finish(&model);
            if (i < 5) try testing.expectEqual(@as(f32, 0), p);
            if (i == 5 or i == 15) try testing.expectApproxEqAbs(@as(f32, 0.7310586), p, 1e-6);
            if (i == 6) try testing.expectApproxEqAbs(@as(f32, 0.5), p, 1e-6);
            if (i == 16) try testing.expectApproxEqAbs(@as(f32, 0.8807971), p, 1e-6);
        }
    }
}

const context = 16;
const suppression = 5;
const seed_count = context - suppression - 1;
const Seed = [seed_count]embedding.Vector;

const Alexa = struct {
    w1: onnx.Floats,
    b1: onnx.Floats,
    w3: onnx.Floats,
    b3: onnx.Floats,
    w5: onnx.Floats,
    b5: f32,

    fn init(source: *const onnx.Model) !Alexa {
        return .{
            .w1 = try source.floats("1.weight", &.{ 128, 1536 }),
            .b1 = try source.floats("1.bias", &.{128}),
            .w3 = try source.floats("3.weight", &.{ 128, 128 }),
            .b3 = try source.floats("3.bias", &.{128}),
            .w5 = try source.floats("5.weight", &.{ 1, 128 }),
            .b5 = (try source.floats("5.bias", &.{1}))[0],
        };
    }

    fn score(self: *const Alexa, x: *const [1536]f32, oldest: usize) f32 {
        // Flatten in chronological order without moving the history.
        const first = x[oldest..];
        const second = x[0..oldest];
        var a: [128]f32 = undefined;
        for (&a, self.b1, 0..) |*value, bias, i| {
            const w = self.w1[i * 1536 ..][0..1536];
            const sum = onnx.dot(first, w[0..first.len]) + onnx.dot(second, w[first.len..]);
            value.* = @max(0, sum + bias);
        }
        var b: [128]f32 = undefined;
        for (&b, self.b3, 0..) |*value, bias, i| {
            value.* = @max(0, onnx.dot(&a, self.w3[i * 128 ..][0..128]) + bias);
        }
        const logit = onnx.dot(&b, self.w5) + self.b5;
        return 1 / (1 + @exp(-logit));
    }
};

const History = struct {
    vectors: [context]embedding.Vector,
    index: usize,
    suppress: usize,

    fn reset(self: *History, seed: *const Seed) void {
        // The first six slots will have been overwritten before scoring.
        @memcpy(self.vectors[context - seed_count ..], seed);
        self.index = 0;
        self.suppress = suppression;
    }

    fn nextSlot(self: *History) *embedding.Vector {
        return &self.vectors[self.index];
    }

    fn finish(self: *History, classifier: *const Alexa) !f32 {
        self.index = (self.index + 1) % context;
        if (self.suppress != 0) {
            self.suppress -= 1;
            return 0;
        }
        const p = classifier.score(@ptrCast(&self.vectors), self.index * 96);
        if (!std.math.isFinite(p)) return error.NonFinite;
        return p;
    }
};

pub const Detector = struct {
    allocator: std.mem.Allocator,
    mel_bytes: []u8,
    alexa_bytes: []u8,
    front: mel.Model,
    network: embedding.Model,
    classifier: Alexa,
    initial: embedding.State,
    seed: Seed,
    samples: mel.Stream,
    state: embedding.State,
    history: History,

    pub fn init(a: std.mem.Allocator, io: std.Io, dir: []const u8) !*Detector {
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
        self.alexa_bytes = try onnx.load(a, io, root, .alexa);
        errdefer a.free(self.alexa_bytes);
        const alexa_file = try onnx.Model.parse(self.alexa_bytes);
        self.classifier = try Alexa.init(&alexa_file);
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
        a.free(self.alexa_bytes);
        a.free(self.mel_bytes);
        a.destroy(self);
    }

    // AudioFeatures seeds its embedding queue from uniform int16 noise.
    // Only the last ten windows survive until the first unsuppressed score.
    // Use a repeatable draw and cache both initial states for cheap resets.
    fn prime(self: *Detector) !void {
        const count = embedding.receptive_field + (seed_count - 1) * embedding.stride;
        const pcm = try self.allocator.alloc(f32, mel.window + (count - 1) * mel.hop);
        defer self.allocator.free(pcm);
        var prng = std.Random.DefaultPrng.init(0x6f7777);
        const random = prng.random();
        for (pcm) |*value| value.* = @as(f32, @floatFromInt(random.uintLessThan(u16, 2000))) - 1000;
        var rows: [count]mel.Row = undefined;
        self.front.extract(pcm, &rows);
        self.state = .{};
        var n: usize = 0;
        for (&rows) |*row| {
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
        self.history.reset(&self.seed);
    }

    /// Feed one signed mono 16 kHz sample. Returns a probability every 80 ms.
    pub fn push(self: *Detector, sample: i16) !?f32 {
        const pcm = self.samples.push(sample) orelse return null;
        var rows: [embedding.stride]mel.Row = undefined;
        const batch = rows[0..mel.frameCount(pcm.len)];
        self.front.extract(pcm, batch);
        const out = self.history.nextSlot();
        for (batch, 0..) |*row, i| {
            const ready = self.network.push(&self.state, row, out);
            std.debug.assert(ready == (i + 1 == batch.len));
        }
        return try self.history.finish(&self.classifier);
    }
};
