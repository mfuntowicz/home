//! NeuTTS Nano French. A model shares its read-only weights and tokenizer;
//! each stream owns a reusable KV cache and one turn's prompt and sampler.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const threadpool = @import("threadpool.zig");
const llama = @import("nano/llama.zig");
const Tokenizer = @import("nano/tokenizer.zig").Tokenizer;

pub const safetensors = @import("safetensors.zig");
pub const french = @import("nano/french.zig");
pub const istft = @import("nano/istft.zig");
pub const codec = @import("nano/codec.zig");
pub const PcmStream = @import("nano/pcm.zig").PcmStream;

/// Total token budget shared by the prompt and generated speech.
pub const context = 2048;
const eos_id: u32 = 128261;
const logit_count = 1 + (1 << 16); // EOS, then speech_0 through speech_65535.
const min_codes = 50;

test "Nano masks EOS for 50 generated codes and preserves both endpoints" {
    var sampler = Sampler.init(42, 0, &.{});
    const logits = try testing.allocator.alloc(f32, logit_count);
    defer testing.allocator.free(logits);
    @memset(logits, -1);
    logits[0] = 8;
    logits[1] = 7;
    logits[2] = 7;
    try testing.expectEqual(@as(?u16, 0), try sampler.sample(logits, 49));
    try testing.expect(try sampler.sample(logits, 50) == null);
    logits[logits.len - 1] = 9;
    try testing.expectEqual(@as(?u16, 65535), try sampler.sample(logits, 50));
}

test "Nano samples in ID order with a stable softmax and all top-k threshold ties" {
    const logits = [_]f32{ 9998, 10000, 9999, 9990, 9999 };
    var heap: [2]f32 = undefined;
    // With k=2, indices 1, 2 and 4 have mass 1, exp(-1) and exp(-1).
    for ([_]f64{ 0, 0.6, 0.99 }, [_]usize{ 1, 2, 4 }) |draw, want| {
        var scores = logits;
        try testing.expectEqual(want, try choose(&scores, 1, draw, &heap));
    }
    var cold = logits;
    try testing.expectEqual(1, try choose(&cold, 0.1, 0.99, &heap));
    var unrestricted = logits;
    try testing.expectEqual(0, try choose(&unrestricted, 1, 0, &.{}));
}

test "Nano samplers replay independently and respect the request seed" {
    var heaps: [3][2]f32 = undefined;
    var first = Sampler.init(42, 1, &heaps[0]);
    var replay = Sampler.init(42, 1, &heaps[1]);
    var other = Sampler.init(43, 1, &heaps[2]);
    var differs = false;
    for (0..32) |i| {
        var a = [_]f32{ 100, -1, 5, 5 };
        var b = a;
        var c = a;
        const code = try first.sample(&a, i);
        try testing.expect(code == 1 or code == 2);
        try testing.expectEqual(code, try replay.sample(&b, i));
        if (code != try other.sample(&c, i)) differs = true;
    }
    try testing.expect(differs);
}

test "Nano rejects invalid sampling parameters and non-finite logits" {
    for ([_]f32{ -1, std.math.nan(f32), std.math.inf(f32) }) |bad| {
        try testing.expectError(error.InvalidTemperature, Sampler.heapSize(bad, 1));
    }
    try testing.expectError(error.InvalidTopK, Sampler.heapSize(1, logit_count + 1));
    var scores = [_]f32{ 1, std.math.nan(f32) };
    try testing.expectError(error.NonFinite, choose(&scores, 0, 0, &.{}));
}

fn digest(comptime hex: *const [64]u8) [32]u8 {
    var result: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&result, hex) catch @compileError("invalid Nano SHA-256 pin");
    return result;
}

const config_sha256 = digest("7c22dcad3647dbb9c76dfaa91d007ef08bd42bf89ee050635b4cd5af2c98a548");
const model_sha256 = digest("225828d7283b41f4395a40aa5cc5f62312d6852343a72454fbd4886557091de8");

// The graph is fixed to this configuration, not inferred from untrusted JSON.
fn verifyConfig(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, "config.json", .{ .follow_symlinks = false });
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.NotRegularFile;
    var bytes: [770]u8 = undefined;
    if (stat.size != bytes.len or try file.readPositionalAll(io, &bytes, 0) != bytes.len) return error.FileMismatch;
    var actual: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&bytes, &actual, .{});
    if (!std.mem.eql(u8, &actual, &config_sha256)) return error.FileMismatch;
}

pub const Model = struct {
    tokenizer: Tokenizer,
    mapped: safetensors.Mapped,
    arena: std.heap.ArenaAllocator,
    fp32: llama.Weights,
    q8: llama.Weights,

    /// The caller can close dir after init. Leave the mapped file unchanged
    /// until all streams have been released and the model has been destroyed.
    pub fn init(a: Allocator, io: Io, dir: Io.Dir) !Model {
        try verifyConfig(io, dir);
        var tokenizer = try Tokenizer.init(a, io, dir);
        errdefer tokenizer.deinit();
        var mapped = try safetensors.Mapped.init(a, io, dir, "model.safetensors", 914_843_656, model_sha256);
        errdefer mapped.deinit();
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        const fp32 = try llama.Weights.init(arena.allocator(), &mapped.file, .f32);
        const q8 = try llama.Weights.init(arena.allocator(), &mapped.file, .q8);
        return .{ .tokenizer = tokenizer, .mapped = mapped, .arena = arena, .fp32 = fp32, .q8 = q8 };
    }

    pub fn deinit(self: *Model) void {
        self.arena.deinit();
        self.mapped.deinit();
        self.tokenizer.deinit();
        self.* = undefined;
    }

    pub fn prompt(self: *const Model, reference_ipa: []const u8, text_ipa: []const u8, codes: []const u16, out: []u32) ![]const u32 {
        return self.tokenizer.prompt(reference_ipa, text_ipa, codes, out);
    }
};

pub const Request = struct {
    reference_ipa: []const u8,
    text_ipa: []const u8,
    codes: []const u16,
    max_tokens: usize = 512,
    seed: u64 = 42,
    /// Zero is greedy and resolves ties in favor of the lowest token ID.
    temperature: f32 = 1,
    /// Zero keeps the entire eligible vocabulary.
    top_k: usize = 50,
    precision: llama.Precision = .q8,
    pool: ?*threadpool.Pool = null,

    fn validate(self: Request) !usize {
        if (self.max_tokens == 0) return error.InvalidTokenLimit;
        return Sampler.heapSize(self.temperature, self.top_k);
    }

    fn prompt(self: Request, model: *const Model, out: []u32) ![]const u32 {
        const ids = try model.prompt(self.reference_ipa, self.text_ipa, self.codes, out);
        if (self.max_tokens > context - ids.len) return error.SequenceTooLong;
        return ids;
    }

    fn weights(self: Request, model: *const Model) *const llama.Weights {
        return switch (self.precision) {
            .f32 => &model.fp32,
            .q8 => &model.q8,
        };
    }
};

pub const Stream = struct {
    allocator: Allocator,
    model: *const Model,
    session: *llama.Session,
    token: threadpool.CancelToken,
    sampler: Sampler,
    ids: [context]u32,
    prompt_len: usize,
    pending: []const u32,
    logits: [logit_count]f32,
    generated: usize,
    limit: usize,

    /// Keep the model at a stable address until deinit, and the optional pool
    /// until the next successful restart or deinit. All request slices are
    /// consumed here. Prefill runs on the first pull.
    pub fn init(a: Allocator, model: *const Model, req: Request) !*Stream {
        const k = try req.validate();
        const self = try a.create(Stream);
        errdefer a.destroy(self);
        const ids = try req.prompt(model, &self.ids);
        const heap = try a.alloc(f32, k);
        errdefer a.free(heap);
        self.session = try llama.Session.init(a, req.weights(model), req.pool);
        self.allocator = a;
        self.model = model;
        self.begin(req, heap, ids.len, 0);
        return self;
    }

    /// Join all workers (including cancellation callers) and release any
    /// PcmStream before restarting. As in init, slices are consumed here and
    /// the new pool is borrowed for this turn. Failure leaves the old turn
    /// untouched, including pending output and cancellation.
    pub fn restart(self: *Stream, req: Request) !void {
        const k = try req.validate();
        var storage: [context]u32 = undefined;
        const ids = try req.prompt(self.model, &storage);
        var heap = self.sampler.heap;
        if (k != heap.len) {
            // The cutoff heap is scratch: never copy old scores on growth.
            heap = self.allocator.remap(heap, k) orelse blk: {
                const replacement = try self.allocator.alloc(f32, k);
                self.allocator.free(heap);
                break :blk replacement;
            };
        }

        const prefix = self.session.restart(req.weights(self.model), req.pool, self.ids[0..self.prompt_len], ids);
        @memcpy(self.ids[prefix..ids.len], ids[prefix..]);
        self.begin(req, heap, ids.len, prefix);
    }

    fn begin(self: *Stream, req: Request, heap: []f32, len: usize, prefix: usize) void {
        self.prompt_len = len;
        self.pending = self.ids[prefix..len];
        self.sampler = Sampler.init(req.seed, req.temperature, heap);
        self.token = .{};
        self.generated = 0;
        self.limit = req.max_tokens;
    }

    pub fn deinit(self: *Stream) void {
        self.session.deinit();
        self.allocator.free(self.sampler.heap);
        self.allocator.destroy(self);
    }

    /// Only cancellation may race a pull. Join the consumer before deinit.
    pub fn cancel(self: *Stream) void {
        self.token.cancel();
    }

    pub fn cancellation(self: *const Stream) *const threadpool.CancelToken {
        return &self.token;
    }

    /// One speech code, or null at EOS or the token limit. A pull error is
    /// terminal for this turn; restart or deinit instead of retrying.
    pub fn next(self: *Stream) !?u16 {
        try self.token.check();
        const ids = self.pending;
        if (ids.len == 0) return null;
        // Never retry a partially advanced KV cache. Only a successful sample
        // that leaves room for more speech re-arms the next pull.
        self.pending = &.{};
        try self.session.forward(ids, &self.logits, &self.token);
        const sampled = try self.sampler.sample(&self.logits, self.generated);
        try self.token.check();
        const code = sampled orelse return null;
        self.generated += 1;
        if (self.generated < self.limit) {
            // A positive token budget always leaves this slot outside the prompt.
            self.ids[context - 1] = eos_id + 1 + @as(u32, code);
            self.pending = self.ids[context - 1 ..];
        }
        return code;
    }
};

const Sampler = struct {
    rng: std.Random.Xoroshiro128,
    temperature: f32,
    heap: []f32,

    fn heapSize(temperature: f32, top_k: usize) !usize {
        if (!std.math.isFinite(temperature) or temperature < 0) return error.InvalidTemperature;
        if (top_k > logit_count) return error.InvalidTopK;
        return if (temperature == 0 or top_k == logit_count) 0 else top_k;
    }

    fn init(seed: u64, temperature: f32, heap: []f32) Sampler {
        return .{ .rng = .init(seed), .temperature = temperature, .heap = heap };
    }

    fn sample(self: *Sampler, logits: []f32, generated: usize) !?u16 {
        const start: usize = @intFromBool(generated < min_codes);
        const draw = if (self.temperature == 0) 0 else self.rng.random().float(f64);
        const row = start + try choose(logits[start..], self.temperature, draw, self.heap);
        return if (row == 0) null else @intCast(row - 1);
    }
};

// A k-element min-heap finds the cutoff without sorting the speech vocabulary.
fn cutoff(scores: []const f32, heap: []f32) f32 {
    if (heap.len == 0 or heap.len >= scores.len) return -std.math.inf(f32);
    @memcpy(heap, scores[0..heap.len]);
    var i = heap.len / 2;
    while (i != 0) {
        i -= 1;
        siftDown(heap, i);
    }
    for (scores[heap.len..]) |score| {
        if (score <= heap[0]) continue;
        heap[0] = score;
        siftDown(heap, 0);
    }
    return heap[0];
}

fn siftDown(heap: []f32, root: usize) void {
    const value = heap[root];
    var i = root;
    while (2 * i + 1 < heap.len) {
        var child = 2 * i + 1;
        if (child + 1 < heap.len and heap[child + 1] < heap[child]) child += 1;
        if (value <= heap[child]) break;
        heap[i] = heap[child];
        i = child;
    }
    heap[i] = value;
}

// Reuse the consumed logits for softmax masses. Keep every score at the kth
// threshold, accumulating in token ID order regardless of heap or worker order.
fn choose(scores: []f32, temperature: f32, draw: f64, heap: []f32) !usize {
    @setFloatMode(.strict);
    var best: usize = 0;
    for (scores, 0..) |score, i| {
        if (!std.math.isFinite(score)) return error.NonFinite;
        if (score > scores[best]) best = i;
    }
    if (temperature == 0) return best;
    const threshold = cutoff(scores, heap);
    const max: f64 = scores[best];
    var total: f64 = 0;
    for (scores) |*score| {
        score.* = if (score.* < threshold) 0 else @floatCast(@exp((@as(f64, score.*) - max) / temperature));
        total += score.*;
    }
    const target = draw * total;
    var cumulative: f64 = 0;
    for (scores, 0..) |mass, i| {
        cumulative += mass;
        if (target < cumulative) return i;
    }
    unreachable; // draw is in [0, 1), and the maximum has mass one.
}
