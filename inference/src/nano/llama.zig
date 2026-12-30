//! French NeuTTS Nano's tied Llama backbone. Weights are shared; a session
//! owns one FP32 history and a reusable prefill/decode tile.
const std = @import("std");
const ops = @import("../ops.zig");
const threadpool = @import("../threadpool.zig");
const File = @import("../safetensors.zig").File;
const Matrix = @import("matrix.zig").Matrix;
const Allocator = std.mem.Allocator;
const testing = std.testing;

pub const Precision = @import("matrix.zig").Precision;

test "Nano linear split-half RoPE uses absolute positions for both tiled keys and the last query" {
    const schedule = Rotary.init();
    var phases: [2][head_dim / 2]ops.Rope.Phase = undefined;
    const table = schedule.table(31, &phases);
    var keys: [2 * kv_width]f32 = @splat(0);
    keys[0] = 1;
    keys[kv_width + 2 * head_dim + 32] = 2;
    try rotate(kv_heads, &keys, 31, table);
    try testing.expectApproxEqAbs(@as(f32, @cos(31.0 / 32.0)), keys[0], 1e-6);
    try testing.expectApproxEqAbs(@as(f32, -2 * @sin(1.0)), keys[kv_width + 2 * head_dim], 1e-6);
    try testing.expectApproxEqAbs(@as(f32, 2 * @cos(1.0)), keys[kv_width + 2 * head_dim + 32], 1e-6);

    var query: [width]f32 = @splat(0);
    query[8 * head_dim + 16] = 1;
    try rotate(query_heads, &query, 32, table);
    try testing.expectApproxEqAbs(@as(f32, @sin(1.0 / @sqrt(500000.0))), query[8 * head_dim + 48], 1e-8);
}

test "Nano GQA sees the committed prefix and current row but not a future row in the same tile" {
    var keys: [3 * kv_width]f32 = @splat(0);
    keys[2 * head_dim] = 1;
    var values: [3 * kv_width]f32 = @splat(0);
    for ([_]f32{ 1, 3, 32 }, 0..) |value, row| {
        for (0..kv_heads) |kv| values[row * kv_width + kv * head_dim] = value * @as(f32, @floatFromInt(kv + 1));
    }
    var cache = try ops.KVCache.init(kv_heads, head_dim, &keys, &values);
    cache.next_position = 3;
    var query: [2 * width]f32 = @splat(0);
    query[6 * head_dim] = 8;
    query[7 * head_dim] = -8;
    var out: [2 * width]f32 = undefined;
    var scores: [2 * scores_per_worker]f32 = undefined;
    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    var cancel: threadpool.CancelToken = .{};
    var job: Attention = .{ .cache = &cache, .first = 1, .query = &query, .out = &out, .scores = &scores };
    cancel.cancel();
    try testing.expectError(error.Cancelled, job.run(&pool, &cancel));
    cancel = .{};
    query[width] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, job.run(&pool, &cancel));
    query[width] = 0;
    try job.run(&pool, &cancel);
    try testing.expectEqual(@as(f32, 2), out[2 * head_dim]);
    try testing.expectEqual(@as(f32, 4), out[3 * head_dim]);
    const p: f32 = 1.0 / (1.0 + @exp(-1.0));
    try testing.expectApproxEqAbs(@as(f32, 9 - 6 * p), out[6 * head_dim], 1e-6);
    try testing.expectApproxEqAbs(@as(f32, 3 + 6 * p), out[7 * head_dim], 1e-6);
    try testing.expectEqual(@as(f32, 6), out[8 * head_dim]);
    try testing.expectApproxEqAbs(@as(f32, 36), out[width + 8 * head_dim], 1e-5);
}

test "Nano admits the last vocabulary row and context slot, never a partial oversized append" {
    try validateAppend(2047, &.{194255}, 65537);
    try testing.expectError(error.SequenceTooLong, validateAppend(2047, &.{ 0, 1 }, 65537));
    try testing.expectError(error.SequenceTooLong, validateAppend(2048, &.{0}, 65537));
    try testing.expectError(error.InvalidToken, validateAppend(0, &.{ 128000, 194256 }, 65537));
    try testing.expectError(error.InvalidShape, validateAppend(0, &.{}, 65537));
    try testing.expectError(error.InvalidShape, validateAppend(0, &.{0}, 65536));
}

const layer_count = 24;
const query_heads = 9;
const kv_heads = 3;
const head_dim = 64;
const width = query_heads * head_dim;
const kv_width = kv_heads * head_dim;
const ffn_width = 2304;
const context = 2048;
const vocabulary = 194256;
const eos_id = 128261;
const logit_count = 1 + 65536;
const tile_rows = 32;
const scores_per_worker = context * (query_heads / kv_heads);
const rope: ops.Rope = .{ .n_rot = head_dim, .theta = 500000, .layout = .rotate_half };

const Rotary = struct {
    frequencies: [head_dim / 2]f32,

    fn init() Rotary {
        @setFloatMode(.strict);
        var schedule: Rotary = undefined;
        for (&schedule.frequencies, 0..) |*frequency, i| {
            const exponent = @as(f32, @floatFromInt(2 * i)) / head_dim;
            frequency.* = (1.0 / std.math.pow(f32, rope.theta, exponent)) / 32.0;
        }
        return schedule;
    }

    // Like the French checkpoint's linear RoPE, round the inverse frequency
    // and position product in f32. One phase table serves all 24 layers.
    fn table(self: *const Rotary, first: usize, phases: [][head_dim / 2]ops.Rope.Phase) ops.Rope.Table {
        @setFloatMode(.strict);
        for (phases, first..) |*row, position| {
            const pos: f32 = @floatFromInt(position);
            for (row, self.frequencies) |*phase, frequency| {
                const angle = pos * frequency;
                phase.* = .{ .cos = @cos(angle), .sin = @sin(angle) };
            }
        }
        return .{ .first = first, .n_rot = head_dim, .theta = rope.theta, .entries = @ptrCast(phases) };
    }
};

fn rotate(comptime heads: usize, data: []f32, first: usize, table: ops.Rope.Table) !void {
    const rows: [][heads][head_dim]f32 = @ptrCast(data);
    for (rows, first..) |*row, position| {
        for (row) |*head| try rope.apply(head, position, table);
    }
}

const Layer = struct {
    input_norm: []const f32,
    q: Matrix,
    k: Matrix,
    v: Matrix,
    o: Matrix,
    post_norm: []const f32,
    gate: Matrix,
    up: Matrix,
    down: Matrix,
};

const Loader = struct {
    arena: Allocator,
    file: *const File,
    precision: Precision,

    fn matrix(self: Loader, name: []const u8, input: usize, output: usize) !Matrix {
        const values = try self.file.floats(name, &.{ output, input });
        return Matrix.init(self.arena, values, input, output, self.precision);
    }

    fn norm(self: Loader, name: []const u8) ![]const f32 {
        const raw = try self.file.floats(name, &.{width});
        // A mapping is naturally aligned; a caller's parsed byte slice need not be.
        const values: []const f32 = if (@intFromPtr(raw.ptr) % @alignOf(f32) == 0) @alignCast(raw) else blk: {
            const aligned = try self.arena.alloc(f32, width);
            @memcpy(aligned, raw);
            break :blk aligned;
        };
        try ops.checkFinite(values);
        return values;
    }
};

/// The mapping and packing arena must outlive these views and all sessions.
pub const Weights = struct {
    embedding: Matrix,
    layers: [layer_count]Layer,
    final_norm: []const f32,
    rotary: Rotary,

    pub fn init(arena: Allocator, file: *const File, precision: Precision) !Weights {
        const loader: Loader = .{ .arena = arena, .file = file, .precision = precision };
        var weights: Weights = .{
            .embedding = try loader.matrix("model.embed_tokens.weight", width, vocabulary),
            .layers = undefined,
            .final_norm = try loader.norm("model.norm.weight"),
            .rotary = Rotary.init(),
        };
        inline for (&weights.layers, 0..) |*layer, i| {
            const prefix = std.fmt.comptimePrint("model.layers.{d}.", .{i});
            layer.* = .{
                .input_norm = try loader.norm(prefix ++ "input_layernorm.weight"),
                .q = try loader.matrix(prefix ++ "self_attn.q_proj.weight", width, width),
                .k = try loader.matrix(prefix ++ "self_attn.k_proj.weight", width, kv_width),
                .v = try loader.matrix(prefix ++ "self_attn.v_proj.weight", width, kv_width),
                .o = try loader.matrix(prefix ++ "self_attn.o_proj.weight", width, width),
                .post_norm = try loader.norm(prefix ++ "post_attention_layernorm.weight"),
                .gate = try loader.matrix(prefix ++ "mlp.gate_proj.weight", width, ffn_width),
                .up = try loader.matrix(prefix ++ "mlp.up_proj.weight", width, ffn_width),
                .down = try loader.matrix(prefix ++ "mlp.down_proj.weight", ffn_width, width),
            };
        }
        return weights;
    }
};

// A job owns all three adjacent query heads sharing one KV head. The pool
// joins before inspecting errors or reusing the score storage for the MLP.
const Attention = struct {
    cache: *const ops.KVCache,
    first: usize,
    query: []const f32,
    out: []f32,
    scores: []f32,
    failures: [threadpool.Pool.max_threads]?ops.Error = undefined,

    fn run(self: *Attention, pool: ?*threadpool.Pool, cancel: *const threadpool.CancelToken) !void {
        self.failures = @splat(null);
        const groups = self.query.len / width * kv_heads;
        if (pool) |p| {
            try p.runHot(groups, 1, self, attend, cancel, Matrix.worker_linger_ns);
        } else {
            try threadpool.runSerial(groups, 1, self, attend, cancel);
        }
        for (self.failures) |failure| if (failure) |err| return err;
    }

    fn attend(ptr: *anyopaque, worker: usize, begin: usize, end: usize) void {
        const self: *Attention = @ptrCast(@alignCast(ptr));
        const scores = self.scores[worker * scores_per_worker ..][0..scores_per_worker];
        for (begin..end) |index| {
            const row = index / kv_heads;
            const offset = row * width;
            self.cache.attentionKv(
                index % kv_heads,
                self.query[offset..][0..width],
                self.first + row,
                1.0 / @sqrt(@as(f32, head_dim)),
                null,
                scores,
                self.out[offset..][0..width],
            ) catch |err| {
                self.failures[worker] = err;
                return;
            };
        }
    }
};

fn validateAppend(position: usize, ids: []const u32, logits_len: usize) !void {
    if (ids.len == 0 or logits_len != logit_count) return error.InvalidShape;
    if (ids.len > context - position) return error.SequenceTooLong;
    for (ids) |id| if (id >= vocabulary) return error.InvalidToken;
}

const History = struct {
    keys: [context * kv_width]f32,
    values: [context * kv_width]f32,
};

pub const Session = struct {
    allocator: Allocator,
    weights: *const Weights,
    pool: ?*threadpool.Pool,
    position: usize,
    history: [layer_count]History,
    phases: [tile_rows][head_dim / 2]ops.Rope.Phase,
    hidden: [tile_rows][width]f32,
    normalized: [tile_rows * width]f32,
    gate: [tile_rows * ffn_width]f32,
    up: [tile_rows * ffn_width]f32,

    comptime {
        std.debug.assert(tile_rows * ffn_width >= scores_per_worker * threadpool.Pool.max_threads);
        std.debug.assert(tile_rows * ffn_width >= logit_count);
    }

    /// Both weights and the optional pool are borrowed at stable addresses.
    pub fn init(a: Allocator, w: *const Weights, pool: ?*threadpool.Pool) !*Session {
        const self = try a.create(Session);
        self.allocator = a;
        self.weights = w;
        self.pool = pool;
        self.position = 0;
        return self;
    }

    /// Retain only committed prompt rows under the same weights. Even on
    /// an exact replay, forward needs the last token to produce tied logits.
    pub fn restart(self: *Session, w: *const Weights, pool: ?*threadpool.Pool, previous: []const u32, prompt: []const u32) usize {
        var prefix: usize = 0;
        if (w == self.weights) {
            const end = @min(self.position, previous.len, prompt.len - 1);
            while (prefix < end and previous[prefix] == prompt[prefix]) prefix += 1;
        }
        self.weights = w;
        self.pool = pool;
        self.position = prefix;
        return prefix;
    }

    pub fn deinit(self: *Session) void {
        self.allocator.destroy(self);
    }

    /// Append the entire slice or leave the committed prefix and logits intact.
    /// A retry overwrites all speculative KV slots before attending to them.
    pub fn forward(self: *Session, ids: []const u32, logits: []f32, cancel: *const threadpool.CancelToken) !void {
        try cancel.check();
        try validateAppend(self.position, ids, logits.len);
        var offset: usize = 0;
        while (offset < ids.len) {
            const count = @min(ids.len - offset, tile_rows);
            try self.tile(ids[offset..][0..count], self.position + offset, offset + count == ids.len, cancel);
            offset += count;
        }

        // The tied head starts with EOS, then speech_0 through speech_65535.
        // No prompt, IPA or other vocabulary rows participate in sampling.
        const last = &self.hidden[(ids.len - 1) % tile_rows];
        try ops.rmsNorm(last, last, width, self.weights.final_norm);
        const head = self.weights.embedding.rows(eos_id, logit_count);
        const result = self.gate[0..logit_count];
        try head.mul(last, result, self.pool, cancel);
        try cancel.check();
        @memcpy(logits, result);
        self.position += ids.len;
    }

    fn tile(self: *Session, ids: []const u32, first: usize, final_tile: bool, cancel: *const threadpool.CancelToken) !void {
        const end = first + ids.len;
        const table = self.weights.rotary.table(first, self.phases[0..ids.len]);
        const rows = self.hidden[0..ids.len];
        for (ids, rows) |id, *row| self.weights.embedding.row(id, row);
        const hidden: []f32 = @ptrCast(rows);
        const normalized = self.normalized[0..hidden.len];
        for (&self.weights.layers, &self.history, 0..) |*layer, *history, i| {
            try ops.rmsNorm(hidden, normalized, width, layer.input_norm);
            // Project directly into the unused suffix. This local view can see
            // the whole tile, but each query's causal window ends at its row.
            var cache = try ops.KVCache.init(kv_heads, head_dim, &history.keys, &history.values);
            const keys = cache.keys[first * kv_width .. end * kv_width];
            const values = cache.values[first * kv_width .. end * kv_width];
            try layer.k.mul(normalized, keys, self.pool, cancel);
            try layer.v.mul(normalized, values, self.pool, cancel);
            try rotate(kv_heads, keys, first, table);
            cache.next_position = end;

            // In the last layer all rows contribute KV, but only the final
            // query contributes to a logit. Skip all other last-layer work.
            const final_layer = i == layer_count - 1;
            if (final_layer and !final_tile) break;
            const skip = if (final_layer) ids.len - 1 else 0;
            const x = hidden[skip * width ..];
            const h = normalized[skip * width ..];
            const q = self.gate[0..x.len];
            try layer.q.mul(h, q, self.pool, cancel);
            try rotate(query_heads, q, first + skip, table);
            var attention: Attention = .{
                .cache = &cache,
                .first = first + skip,
                .query = q,
                .out = h,
                .scores = &self.up,
            };
            try attention.run(self.pool, cancel);
            try layer.o.mul(h, q, self.pool, cancel);
            try ops.add(x, q);

            try ops.rmsNorm(x, h, width, layer.post_norm);
            const wide = (ids.len - skip) * ffn_width;
            const gate = self.gate[0..wide];
            const up = self.up[0..wide];
            try layer.gate.mul(h, gate, self.pool, cancel);
            try layer.up.mul(h, up, self.pool, cancel);
            try ops.swiGlu(up, gate);
            try layer.down.mul(up, h, self.pool, cancel);
            try ops.add(x, h);
        }
    }
};
