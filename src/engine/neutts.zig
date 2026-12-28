//! A model owns the read-only GGUF mappings. Each pull stream owns one
//! utterance's conditioning, generation caches, decoder state and PCM buffer.
const std = @import("std");
const testing = std.testing;

test "leading pause is decoded but not returned; a fractional START consumes only part of the next frame" {
    var token: CancelToken = .{};
    var output = try Output.init(&token, 1);
    var pcm: [1920]f32 = @splat(-1);
    try testing.expect(try output.publish(&pcm, null) == null);
    try testing.expect(try output.publish(&pcm, null) == null);
    // START at 2 frames + 3 ticks, i.e. 220 ms. Leave exactly 20 ms here.
    pcm[1440] = 0.75;
    const first = (try output.publish(&pcm, 11)).?;
    try testing.expectEqual(480, first.len);
    try testing.expectEqual(0.75, first[0]);
    try testing.expect(!output.full());
    // The limit counts emitted samples, not reference padding or decoded frames.
    pcm[0] = 0.25;
    const last = (try output.publish(&pcm, 11)).?;
    try testing.expectEqual(1440, last.len);
    try testing.expectEqual(0.25, last[0]);
    try testing.expectEqual(1920, output.samples);
    try testing.expect(output.full());
}

test "a START on a frame boundary preserves the entire first frame" {
    var token: CancelToken = .{};
    var output = try Output.init(&token, null);
    const pcm: [1920]f32 = @splat(1);
    try testing.expect(try output.publish(&pcm, 4) == null);
    try testing.expectEqualSlices(f32, &pcm, (try output.publish(&pcm, 4)).?);
}

test "cancellation at the decoder boundary never publishes in-flight audio" {
    var token: CancelToken = .{};
    var output = try Output.init(&token, null);
    const pcm: [1920]f32 = @splat(1);
    _ = try output.publish(&pcm, 0);
    token.cancel();
    try testing.expectError(error.Cancelled, output.publish(&pcm, 0));
    try testing.expectEqual(1920, output.samples);
    try testing.expectError(error.Cancelled, Output.init(&token, 1));
}

test "invalid frame budgets fail before conversion into sample counts" {
    var token: CancelToken = .{};
    try testing.expectError(error.InvalidFrameLimit, Output.init(&token, 0));
    try testing.expectError(error.InvalidFrameLimit, Output.init(&token, std.math.maxInt(usize)));
}

test "a structurally valid substitute model with the right architecture is not activated" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var bytes: [132]u8 = @splat(0);
    var w = std.Io.Writer.fixed(&bytes);
    try w.writeAll("GGUF");
    try w.writeInt(u32, 3, .little);
    try w.writeInt(u64, 1, .little); // tensor count
    try w.writeInt(u64, 1, .little); // field count
    try w.writeInt(u64, "general.architecture".len, .little);
    try w.writeAll("general.architecture");
    try w.writeInt(u32, 8, .little); // string
    try w.writeInt(u64, "minitts".len, .little);
    try w.writeAll("minitts");
    try w.writeInt(u64, 1, .little);
    try w.writeAll("x");
    try w.writeInt(u32, 1, .little);
    try w.writeInt(u64, 1, .little);
    // The remaining zeroes encode F32, offset zero, padding and one value.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "neutts-backbone-q8_0.gguf", .data = &bytes });
    try testing.expectError(error.FileMismatch, Model.init(testing.allocator, testing.io, tmp.dir));
}

const Io = std.Io;
const Allocator = std.mem.Allocator;
const gguf = @import("gguf.zig");
const cpu = @import("neutts/cpu.zig");
const text = @import("neutts/text.zig");
const voice = @import("neutts/voice.zig");
const Generator = @import("neutts/generator.zig").Generator;
const Decoder = @import("neutts/decoder.zig").Decoder;

test {
    _ = gguf;
    _ = text;
    _ = voice;
    _ = cpu;
    _ = @import("neutts/branch.zig");
    _ = @import("neutts/flow.zig");
    _ = @import("neutts/seanet.zig");
    _ = Generator;
    _ = Decoder;
}

pub const CancelToken = @import("threadpool.zig").CancelToken;
pub const Pool = @import("threadpool.zig").Pool;
pub const revision = "0d00c58515ae2063ef41a9781a64005a0bab6ed0";
pub const sample_rate = 24_000;
pub const frame_samples = 1920;
pub const frame_cap = 375;
pub const max_voice_bytes = voice.max_bytes;

fn digest(comptime hex: *const [64]u8) [32]u8 {
    var result: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&result, hex) catch @compileError("invalid NeuTTS digest");
    return result;
}

const backbone_sha256 = digest("03385d49ed39ff33cb560cb996b4d687c2bd504d9f9cc4bc1e829ee6deb7c119");
const decoder_sha256 = digest("3d08dd4dc9ba827b15aa14dc6e3f84bf5fee78d72f4e70ceb204090025bdc72d");

pub const Model = struct {
    backbone: gguf.Model,
    decoder: gguf.Model,

    /// The caller can close dir after init. Do not modify the mapped files.
    pub fn init(a: Allocator, io: Io, dir: Io.Dir) !Model {
        var backbone = try gguf.Model.load(a, io, "neutts-backbone-q8_0.gguf", .{
            .dir = dir,
            .required_architecture = "minitts",
            .expected_sha256 = backbone_sha256,
        });
        errdefer backbone.deinit();
        return .{
            .backbone = backbone,
            .decoder = try gguf.Model.load(a, io, "neutts-decoder-q8_0.gguf", .{
                .dir = dir,
                .required_architecture = "minidec",
                .expected_sha256 = decoder_sha256,
            }),
        };
    }

    /// Release all streams before their model.
    pub fn deinit(self: *Model) void {
        self.decoder.deinit();
        self.backbone.deinit();
        self.* = undefined;
    }
};

pub const Request = struct {
    /// Raw MTV1 data, borrowed for the stream's lifetime.
    voice_bytes: []const u8,
    transcript: []const u8,
    text: []const u8,
    lang: []const u8 = "en",
    seed: u64 = 42,
    /// Upper bound in 80 ms of audible output, not including the leading pause.
    max_frames: ?usize = null,
    /// Optional per-utterance token. Keep it alive until deinit.
    cancel_token: ?*CancelToken = null,
    /// Borrowed exclusively from init through deinit at a stable address.
    /// With no pool, synthesis runs entirely on the calling thread.
    pool: ?*Pool = null,
    /// Supply an I/O clock only when collecting generation/decoder timings.
    bench_io: ?Io = null,
};

const Output = struct {
    token: *CancelToken,
    limit: usize,
    frames: usize = 0,
    samples: usize = 0,

    fn init(token: *CancelToken, max_frames: ?usize) !Output {
        try token.check();
        const n = max_frames orelse frame_cap;
        if (n == 0 or n > frame_cap) return error.InvalidFrameLimit;
        return .{ .token = token, .limit = n * frame_samples };
    }

    fn full(self: *const Output) bool {
        return self.samples == self.limit;
    }

    fn publish(self: *Output, pcm: *const [frame_samples]f32, first_start: ?usize) !?[]const f32 {
        try self.token.check();
        const frame_start = self.frames * frame_samples;
        self.frames += 1;
        // START is absolute in 20 ms ticks. Keep the decoder's causal history
        // across the gap, withholding both whole frames and the last subframe.
        const start = (first_start orelse return null) * (frame_samples / 4);
        const skip = start -| frame_start;
        if (skip >= frame_samples) return null;
        const n = @min(frame_samples - skip, self.limit - self.samples);
        self.samples += n;
        return pcm[skip..][0..n];
    }
};

pub const Stream = struct {
    allocator: Allocator,
    arena: std.heap.ArenaAllocator,
    local_token: CancelToken,
    output: Output,
    generator: Generator,
    decoder: Decoder,
    pcm: [frame_samples]f32,
    finished: bool,
    bench_io: ?Io,
    generation_ns: i96,
    decoder_ns: i96,

    /// Keep model at a stable address. The stream is single-consumer; only
    /// cancel may run concurrently, and the owner must join before deinit.
    pub fn init(a: Allocator, model: *const Model, req: Request) !*Stream {
        const self = try a.create(Stream);
        errdefer a.destroy(self);
        self.allocator = a;
        self.local_token = .{};
        self.output = try Output.init(req.cancel_token orelse &self.local_token, req.max_frames);
        const token = self.output.token;
        self.arena = .init(a);
        errdefer self.arena.deinit();
        const scratch = self.arena.allocator();
        const reference = try voice.parse(scratch, req.voice_bytes);
        const prompt = try text.prepare(scratch, &model.backbone, req.lang, req.transcript, req.text);
        try token.check();
        const exec: cpu.Execution = .{ .pool = req.pool, .token = token };
        self.generator = try Generator.init(a, &model.backbone, prompt, reference, req.seed, exec);
        errdefer self.generator.deinit();
        try token.check();
        self.decoder = try Decoder.init(a, &model.decoder, exec);
        errdefer self.decoder.deinit();
        // The generator may shorten its own timed prompt. The codec always
        // warms on the suffix of the original recording, with no emitted PCM.
        try self.decoder.warm(reference.frames);
        try token.check();
        self.finished = false;
        self.bench_io = req.bench_io;
        self.generation_ns = 0;
        self.decoder_ns = 0;
        return self;
    }

    pub fn deinit(self: *Stream) void {
        self.decoder.deinit();
        self.generator.deinit();
        self.arena.deinit();
        self.allocator.destroy(self);
    }

    pub fn cancel(self: *Stream) void {
        self.output.token.cancel();
    }

    fn now(self: *const Stream) i96 {
        const io = self.bench_io orelse return 0;
        return Io.Clock.awake.now(io).nanoseconds;
    }

    /// Returns at most one frame of mono float PCM, borrowed until the next
    /// pull or deinit. Null is EOF. Errors (including cancellation) are terminal.
    pub fn next(self: *Stream) !?[]const f32 {
        errdefer self.finished = true;
        while (true) {
            try self.output.token.check();
            if (self.finished or self.output.full()) return null;
            const before = self.now();
            const y = try self.generator.next();
            const generated = self.now();
            self.generation_ns += generated - before;
            try self.output.token.check();
            if (y) |*frame| {
                try self.decoder.push(frame, &self.pcm);
                self.decoder_ns += self.now() - generated;
                if (try self.output.publish(&self.pcm, self.generator.first_start)) |chunk| return chunk;
            } else {
                self.finished = true;
                if (self.output.samples == 0) return error.NoSpeech;
                return null;
            }
        }
    }
};
