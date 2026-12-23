//! Causal LFM3-Omni text graph over read-only GGUF weights. A Model owns the
//! mapping; a Session borrows it and owns one sequence, its caches and scratch.
const std = @import("std");
const gguf = @import("gguf.zig");
const tensor = @import("tensor.zig");
const kernels = @import("kernels.zig");
const ops = @import("ops.zig");
const disjoint = @import("quant.zig").disjoint;
const Allocator = std.mem.Allocator;
const testing = std.testing;

// llama.cpp 8642541b, BOS + "Allume la liseuse du salon.", greedy decoding.
test "LFM3 pinned backbone prefill, greedy ranks on reference prefixes, reset and cancellation" {
    const path = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    const prompt = [_]u32{ 124894, 4215, 2494, 443, 308, 845, 1969, 992, 45873, 22 };
    const shared_prefix = [_]u32{ 1596, 308, 845, 1969, 669 };
    const expected_q8 = shared_prefix ++ [_]u32{ 612, 399, 1430 };
    const workers = @import("threadpool.zig");
    const allocator = testing.allocator;
    var model = try Model.init(allocator, testing.io, path, .{});
    defer model.deinit();
    const expected: []const u32 = switch (model.config.embedding_dtype) {
        .Q8_0 => &expected_q8,
        .Q6_K => &shared_prefix, // Q4_0 has a tied Q6_K table and a distinct continuation.
        else => return error.UnexpectedBackbone,
    };
    try testing.expectError(error.InvalidSequenceLength, Session.init(allocator, &model, 0));
    try testing.expectError(error.InvalidSequenceLength, Session.init(allocator, &model, max_seq + 1));

    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    var counter = testing.FailingAllocator.init(allocator, .{});
    var session = try Session.init(counter.allocator(), &model, prompt.len + expected.len);
    defer session.deinit();
    session.exec.pool = &pool;
    const allocations = counter.allocations;
    const logits = try allocator.alloc(f32, model.config.vocab_size);
    defer allocator.free(logits);
    const first = try allocator.alloc(f32, logits.len);
    defer allocator.free(first);

    try testing.expectError(error.EmptyPrompt, session.prefill(&.{}, logits));
    try testing.expectError(error.InvalidShape, session.prefill(&prompt, logits[1..]));
    try testing.expectError(error.InvalidToken, session.prefill(&.{ prompt[0], vocab_size }, logits));
    try session.forwardToken(prompt[0], 0, first);
    session.reset();
    try session.prefill(prompt[0..1], logits);
    try testing.expectEqualSlices(f32, first, logits);
    try testing.expectError(error.PositionUnavailable, session.forwardToken(prompt[1], 0, logits));
    try testing.expectError(error.PositionUnavailable, session.forwardToken(prompt[1], 2, logits));
    try session.prefill(prompt[1..], logits);
    for (expected, 0..) |reference_id, i| {
        if (i != 0) try session.forwardToken(expected[i - 1], prompt.len + i - 1, logits);
        var best: usize = 0;
        for (logits, 0..) |value, j| {
            try testing.expect(std.math.isFinite(value));
            if (value > logits[best]) best = j;
        }
        const predicted: u32 = @intCast(best);
        if (i == shared_prefix.len) {
            // Q8 step 5: llama.cpp's top logprobs are 612=-2.93624 and
            // 414=-2.94124. It quantizes activations to Q8_0; our matvec
            // keeps them in f32. Allow only these two winners, then feed
            // 612 so the remaining exact comparisons use the same prefix.
            try testing.expect(predicted == reference_id or predicted == 414);
        } else {
            try testing.expectEqual(reference_id, predicted);
        }
    }
    const id = expected[expected.len - 1];
    try testing.expectError(error.SequenceTooLong, session.prefill(&.{ id, id }, logits));
    var cancel: workers.CancelToken = .{};
    cancel.cancel();
    session.exec.cancel = &cancel;
    try testing.expectError(error.Cancelled, session.forwardToken(id, session.max_seq - 1, logits));
    try testing.expectEqual(0, session.next_position);
    for (session.storage) |value| try testing.expectEqual(0.0, value);
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

test "LFM3 pinned backbone reset reproduces serial logits bit-for-bit with 1/2/4 threads" {
    const path = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    const prompt = [_]u32{ 124894, 4215 };
    const workers = @import("threadpool.zig");
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    const allocator = counter.allocator();
    var model = try Model.init(allocator, testing.io, path, .{});
    defer model.deinit();
    var session = try Session.init(allocator, &model, prompt.len);
    defer session.deinit();
    const serial = try allocator.alloc(f32, model.config.vocab_size);
    defer allocator.free(serial);
    const parallel = try allocator.alloc(f32, serial.len);
    defer allocator.free(parallel);
    const allocations = counter.allocations;
    const deallocations = counter.deallocations;

    // Two tokens exercise both KV and convolution history. Replay on the
    // same session to catch stale history or positions after reset.
    try session.prefill(&prompt, serial);
    for ([_]usize{ 1, 2, 4 }) |threads| {
        var pool: workers.Pool = undefined;
        try pool.init(testing.io, threads);
        defer pool.deinit();
        session.reset();
        session.exec.pool = &pool;
        defer session.exec.pool = null;
        @memset(parallel, std.math.nan(f32));
        try session.prefill(&prompt, parallel);
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(serial), std.mem.sliceAsBytes(parallel));
    }
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(deallocations, counter.deallocations);
}

test "LFM3 pinned backbone embedding prefill matches tokens, preserves rejected prefixes and wipes cancelled turns" {
    const path = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    const prompt = [_]u32{ 124894, 4215 };
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    const allocator = counter.allocator();
    var model = try Model.init(allocator, testing.io, path, .{});
    defer model.deinit();
    const expected = try allocator.alloc(f32, vocab_size);
    defer allocator.free(expected);
    const logits = try allocator.alloc(f32, vocab_size);
    defer allocator.free(logits);
    var session = try Session.init(allocator, &model, prompt.len + 2);
    defer session.deinit();
    const allocations = counter.allocations;
    const deallocations = counter.deallocations;

    var rows: [(prompt.len + 1) * width]f32 = undefined;
    const embeddings = rows[0 .. prompt.len * width];
    const audio = rows[prompt.len * width ..];
    for (prompt, 0..) |id, i| try model.token_embd.embed(id, embeddings[i * width ..][0..width]);
    for (audio, 0..) |*value, i| value.* = @as(f32, @floatFromInt(i % 17)) / 16 - 0.5;
    try session.prefill(&prompt, expected);
    session.reset();
    try session.prefillEmbeddings(embeddings, logits);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(logits));

    try testing.expectError(error.EmptyPrompt, session.prefillEmbeddings(&.{}, logits));
    try testing.expectError(error.InvalidShape, session.prefillEmbeddings(embeddings[1..], logits));
    try testing.expectError(error.InvalidShape, session.prefillEmbeddings(audio, logits[1..]));
    try testing.expectError(error.SequenceTooLong, session.prefillEmbeddings(&rows, logits));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(logits[1..][0..width], logits));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(session.storage[0..width], logits));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(&session.scratch.hidden, logits));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(model.output_norm, logits));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(audio, session.storage[0..vocab_size]));
    // The entire batch must be checked before its first row updates the caches.
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32) }) |bad| {
        embeddings[embeddings.len - 1] = bad;
        try testing.expectError(error.NonFinite, session.prefillEmbeddings(embeddings, logits));
    }
    try testing.expectEqual(prompt.len, session.next_position);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(logits));

    // A continuation after rejection must match one on a clean token prefix.
    try session.prefillEmbeddings(audio, logits);
    for (logits) |value| try testing.expect(std.math.isFinite(value));
    session.reset();
    try session.prefill(&prompt, expected);
    try session.prefillEmbeddings(audio, expected);
    try testing.expectEqual(prompt.len + 1, session.next_position);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(logits));

    var cancel: @import("threadpool.zig").CancelToken = .{};
    cancel.cancel();
    session.exec.cancel = &cancel;
    try testing.expectError(error.Cancelled, session.prefillEmbeddings(audio, logits));
    try testing.expectEqual(0, session.next_position);
    try testing.expect(std.mem.allEqual(f32, session.storage, 0));
    try testing.expect(std.mem.allEqual(f32, logits, 0));
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(deallocations, counter.deallocations);
}

test "LFM3 pinned backbone audio span prefill matches three calls and rejects the whole turn before mutation" {
    const path = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    const allocator = testing.allocator;
    var model = try Model.init(allocator, testing.io, path, .{});
    defer model.deinit();
    const workers = @import("threadpool.zig");
    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    const prompt = [_]u32{ 124894, 125009 };
    const prefix = prompt[1..];
    const suffix = [_]u32{ 125010, 22 };
    var rows: [2 * width]f32 = undefined;
    for (&rows, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 17)) / 16 - 0.5;
    var counter = testing.FailingAllocator.init(allocator, .{});
    var session = try Session.init(counter.allocator(), &model, prompt.len + 2 + suffix.len);
    defer session.deinit();
    session.exec.pool = &pool;
    const logits = try allocator.alloc(f32, vocab_size);
    defer allocator.free(logits);
    const expected = try allocator.alloc(f32, vocab_size);
    defer allocator.free(expected);
    const allocations = counter.allocations;

    try session.prefill(prompt[0..1], logits);
    @memcpy(expected, logits);
    try testing.expectError(error.EmptyPrompt, session.prefillAudio(&.{}, &rows, &suffix, logits));
    try testing.expectError(error.EmptyPrompt, session.prefillAudio(prefix, &.{}, &suffix, logits));
    try testing.expectError(error.EmptyPrompt, session.prefillAudio(prefix, &rows, &.{}, logits));
    try testing.expectError(error.SequenceTooLong, session.prefillAudio(&prompt, &rows, &suffix, logits));
    try testing.expectError(error.InvalidToken, session.prefillAudio(&.{vocab_size}, &rows, &suffix, logits));
    try testing.expectError(error.InvalidToken, session.prefillAudio(prefix, &rows, &.{ suffix[0], vocab_size }, logits));
    try testing.expectError(error.InvalidShape, session.prefillAudio(prefix, rows[1..], &suffix, logits));
    try testing.expectError(error.InvalidShape, session.prefillAudio(prefix, &rows, &suffix, logits[1..]));
    try testing.expectError(error.AliasedOutput, session.prefillAudio(prefix, &rows, &suffix, session.storage[0..vocab_size]));
    for ([_][]const f32{ logits, session.storage, &session.scratch.hidden, model.output_norm }) |alias| {
        const ids: []const u32 = @ptrCast(alias[0..1]);
        try testing.expectError(error.AliasedOutput, session.prefillAudio(ids, &rows, &suffix, logits));
        try testing.expectError(error.AliasedOutput, session.prefillAudio(prefix, &rows, ids, logits));
        try testing.expectError(error.AliasedOutput, session.prefillAudio(prefix, alias[0..width], &suffix, logits));
    }
    const last = rows[rows.len - 1];
    rows[rows.len - 1] = std.math.inf(f32);
    try testing.expectError(error.NonFinite, session.prefillAudio(prefix, &rows, &suffix, logits));
    rows[rows.len - 1] = last;
    try testing.expectEqual(1, session.next_position);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(logits));

    // Continue the rejected prefix; compare with a fresh three-projection turn.
    try session.prefillAudio(prefix, &rows, &suffix, logits);
    try testing.expectEqual(session.max_seq, session.next_position);
    session.reset();
    try session.prefill(&prompt, expected);
    try session.prefillEmbeddings(&rows, expected);
    try session.prefill(&suffix, expected);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(logits));

    // A finite but overflowing second row fails *after* token and audio steps.
    session.reset();
    rows[rows.len - 1] = std.math.floatMax(f32);
    try testing.expectError(error.NonFinite, session.prefillAudio(prefix, &rows, &suffix, logits));
    try testing.expectEqual(0, session.next_position);
    try testing.expect(std.mem.allEqual(f32, session.storage, 0));
    try testing.expect(std.mem.allEqual(f32, logits, 0));
    rows[rows.len - 1] = last;
    try session.prefill(prompt[0..1], logits);
    var cancel: workers.CancelToken = .{};
    cancel.cancel();
    session.exec.cancel = &cancel;
    try testing.expectError(error.Cancelled, session.prefillAudio(prefix, &rows, &suffix, logits));
    try testing.expectEqual(0, session.next_position);
    try testing.expect(std.mem.allEqual(f32, session.storage, 0));
    try testing.expect(std.mem.allEqual(f32, logits, 0));
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

test "LFM3 full attention uses split halves, full frequency spacing and a masked tail" {
    var phases: [pairs]ops.Rope.Phase = undefined;
    var head: [head_dim]f32 = @splat(0);
    head[16] = 1;
    head[32] = 2;
    head[96] = -3;
    try full_rope.apply(&head, 10, try fullPhases(10, &phases));
    const angle: f32 = 0.31622777; // 10 * (1e6)^(-16/64)
    try testing.expectApproxEqAbs(@cos(angle), head[16], 1e-6);
    try testing.expectApproxEqAbs(@sin(angle), head[80], 1e-6);
    try testing.expectEqual(2.0, head[32]);
    try testing.expectEqual(-3.0, head[96]);
}

test "LFM3 rejects misplaced sliding layers, KV head counts and truncated patterns" {
    var counts = [_]i32{ 0, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0 };
    var sliding = [_]u8{ 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0 };
    try validatePattern(&counts, &sliding);
    try testing.expectError(error.InvalidMetadata, validatePattern(&counts, sliding[1..]));
    sliding[2] = 1;
    try testing.expectError(error.InvalidMetadata, validatePattern(&counts, &sliding));
    sliding[2] = 0;
    counts[4] = 0;
    try testing.expectError(error.InvalidMetadata, validatePattern(&counts, &sliding));
}

pub const vocab_size = 128_000;
/// Local turn budget, deliberately smaller than the model's training context.
pub const max_seq = 2048;
const context_length = 128_000;
const block_count = 24;
const width = 2048;
const ffn_width = 7680;
const heads = 16;
const kv_heads = 4;
const head_dim = 128;
const kv_width = kv_heads * head_dim;
const sliding_window = 256;
const taps = 7;
const pairs = head_dim / 2;
const active_pairs = pairs / 2;
const full_rope: ops.Rope = .{ .n_rot = head_dim, .theta = 1e6, .layout = .rotate_half };
const sliding_rope: ops.Rope = .{ .n_rot = head_dim, .theta = 1e4, .layout = .rotate_half };

pub const Config = struct {
    vocab_size: usize,
    max_seq: usize,
    context_length: usize,
    embedding_length: usize,
    embedding_dtype: tensor.DataType,
};

pub const Error = gguf.Error || kernels.Error || ops.Error || error{
    InvalidMetadata,
    InvalidSequenceLength,
    SequenceTooLong,
    EmptyPrompt,
    InvalidToken,
};

const LayerKind = enum { conv, full, sliding };

fn layerKind(index: usize) LayerKind {
    if (index == 0 or index % 2 == 1) return .conv;
    return if (index % 4 == 0) .sliding else .full;
}

fn validatePattern(counts: []const i32, sliding: []const u8) Error!void {
    if (counts.len != block_count or sliding.len != block_count) return error.InvalidMetadata;
    for (counts, sliding, 0..) |count, flag, i| {
        const kind = layerKind(i);
        const expected: i32 = if (kind == .conv) 0 else kv_heads;
        if (count != expected or flag != @intFromBool(kind == .sliding)) return error.InvalidMetadata;
    }
}

fn requireU32(file: *const gguf.Model, key: []const u8, expected: u32) Error!void {
    const value = file.metadata(key) orelse return error.InvalidMetadata;
    if (value != .uint32 or value.uint32 != expected) return error.InvalidMetadata;
}

fn requireF32(file: *const gguf.Model, key: []const u8, expected: f32) Error!void {
    const value = file.metadata(key) orelse return error.InvalidMetadata;
    if (value != .float32 or value.float32 != expected) return error.InvalidMetadata;
}

fn requireArray(file: *const gguf.Model, key: []const u8) Error!gguf.Array {
    const value = file.metadata(key) orelse return error.InvalidMetadata;
    if (value != .array) return error.InvalidMetadata;
    return value.array;
}

fn validateMetadata(file: *const gguf.Model) Error!void {
    try requireU32(file, "lfm3.block_count", block_count);
    try requireU32(file, "lfm3.context_length", context_length);
    try requireU32(file, "lfm3.embedding_length", width);
    try requireU32(file, "lfm3.feed_forward_length", ffn_width);
    try requireU32(file, "lfm3.attention.head_count", heads);
    try requireU32(file, "lfm3.attention.key_length", head_dim);
    try requireU32(file, "lfm3.attention.value_length", head_dim);
    try requireU32(file, "lfm3.attention.sliding_window", sliding_window);
    try requireU32(file, "lfm3.shortconv.l_cache", taps);
    try requireU32(file, "lfm3.rope.dimension_count", head_dim);
    try requireF32(file, "lfm3.rope.freq_base", full_rope.theta);
    try requireF32(file, "lfm3.rope.freq_base_swa", sliding_rope.theta);
    try requireF32(file, "lfm3.attention.layer_norm_rms_epsilon", 1e-5);
    if (file.metadata("lfm3.attention.causal")) |causal| {
        if (causal != .boolean or !causal.boolean) return error.InvalidMetadata;
    }
    const tokens = try requireArray(file, "tokenizer.ggml.tokens");
    if (tokens != .string or tokens.string.len != vocab_size) return error.InvalidMetadata;
    const counts = try requireArray(file, "lfm3.attention.head_count_kv");
    const sliding = try requireArray(file, "lfm3.attention.sliding_window_pattern");
    if (counts != .int32 or sliding != .boolean) return error.InvalidMetadata;
    try validatePattern(counts.int32, sliding.boolean);
}

// The loader requires little-endian data and at least 8-byte tensor alignment.
fn floats(bytes: []const u8) []const f32 {
    return @alignCast(std.mem.bytesAsSlice(f32, bytes));
}

const Matrix = struct {
    dtype: tensor.DataType,
    data: []const u8,

    fn project(self: Matrix, exec: kernels.Execution, input: []const f32, output: []f32) Error!void {
        return switch (self.dtype) {
            .F32 => kernels.matvecF32(exec, floats(self.data), input, output),
            .Q4_0 => kernels.matvecQ4_0(exec, self.data, input, output),
            .Q6_K => kernels.matvecQ6_K(exec, self.data, input, output),
            .Q8_0 => kernels.matvecQ8_0(exec, self.data, input, output),
            else => unreachable, // checked by Loader.matrix
        };
    }

    // Only the selected row of the tied vocabulary matrix is decoded.
    fn embed(self: Matrix, id: u32, output: *[width]f32) Error!void {
        const stride = self.data.len / vocab_size;
        const row = self.data[id * stride ..][0..stride];
        switch (self.dtype) {
            .F32 => @memcpy(output, floats(row)),
            .Q4_0 => try kernels.dequantizeQ4_0(row, output),
            .Q6_K => try kernels.dequantizeQ6_K(row, output),
            .Q8_0 => try kernels.dequantizeQ8_0(row, output),
            else => unreachable,
        }
    }
};

const Attention = struct {
    q: Matrix,
    k: Matrix,
    v: Matrix,
    gate: Matrix,
    output: Matrix,
    q_norm: []const f32,
    k_norm: []const f32,
    window: ?usize,
};

const Layer = struct {
    attn_norm: []const f32,
    post_attention_norm: []const f32,
    ffn_norm: []const f32,
    post_ffw_norm: []const f32,
    ffn_gate: Matrix,
    ffn_up: Matrix,
    ffn_down: Matrix,
    op: union(enum) {
        conv: struct { input: Matrix, kernel: []const f32, output: Matrix },
        attention: Attention,
    },

    fn stateLen(self: *const Layer, capacity: usize) usize {
        return switch (self.op) {
            .conv => (taps - 1) * width,
            .attention => |*a| 2 * kv_width * @min(capacity, a.window orelse capacity),
        };
    }
};

const Loader = struct {
    file: *const gguf.Model,
    block: ?usize = null,
    bound: usize = 0,

    fn weight(self: *Loader, comptime name: []const u8, dims: []const u64) Error!tensor.TensorView {
        var buffer: [64]u8 = undefined;
        const key = if (self.block) |i|
            std.fmt.bufPrint(&buffer, "blk.{d}." ++ name ++ ".weight", .{i}) catch unreachable
        else
            name ++ ".weight";
        const view = self.file.findTensor(key) orelse return error.MissingTensor;
        if (!std.mem.eql(u64, view.dims, dims)) return error.TensorMismatch;
        self.bound += 1;
        return view;
    }

    fn matrix(self: *Loader, comptime name: []const u8, rows: usize, columns: usize) Error!Matrix {
        // GGML's first dimension is the contiguous (input) dimension.
        const view = try self.weight(name, &.{ columns, rows });
        switch (view.dtype) {
            .F32, .Q4_0, .Q6_K, .Q8_0 => return .{ .dtype = view.dtype, .data = view.data },
            else => return error.TensorMismatch,
        }
    }

    fn fixed(self: *Loader, comptime name: []const u8, dims: []const u64) Error![]const f32 {
        const view = try self.weight(name, dims);
        if (view.dtype != .F32) return error.TensorMismatch;
        const values = floats(view.data);
        for (values) |value| if (!std.math.isFinite(value)) return error.NonFinite;
        return values;
    }

    fn layer(self: *Loader, index: usize) Error!Layer {
        self.block = index;
        const kind = layerKind(index);
        return .{
            .attn_norm = try self.fixed("attn_norm", &.{width}),
            .post_attention_norm = try self.fixed("post_attention_norm", &.{width}),
            .ffn_norm = try self.fixed("ffn_norm", &.{width}),
            .post_ffw_norm = try self.fixed("post_ffw_norm", &.{width}),
            .ffn_gate = try self.matrix("ffn_gate", ffn_width, width),
            .ffn_up = try self.matrix("ffn_up", ffn_width, width),
            .ffn_down = try self.matrix("ffn_down", width, ffn_width),
            .op = if (kind == .conv) .{ .conv = .{
                .input = try self.matrix("shortconv.in_proj", 3 * width, width),
                .kernel = try self.fixed("shortconv.conv", &.{ taps, width }),
                .output = try self.matrix("shortconv.out_proj", width, width),
            } } else .{ .attention = .{
                .q = try self.matrix("attn_q", heads * head_dim, width),
                .k = try self.matrix("attn_k", kv_width, width),
                .v = try self.matrix("attn_v", kv_width, width),
                .gate = try self.matrix("attn_gate", heads, width),
                .output = try self.matrix("attn_output", width, heads * head_dim),
                .q_norm = try self.fixed("attn_q_norm", &.{head_dim}),
                .k_norm = try self.fixed("attn_k_norm", &.{head_dim}),
                .window = if (kind == .sliding) sliding_window else null,
            } },
        };
    }
};

pub const Model = struct {
    file: gguf.Model,
    config: Config,
    token_embd: Matrix,
    output_norm: []const f32,
    layers: [block_count]Layer,

    /// Supply the immutable release's size and digest through options for
    /// activation. Graph checks alone do not authenticate model bytes.
    pub fn init(allocator: Allocator, io: std.Io, path: []const u8, options: gguf.LoadOptions) Error!Model {
        var checked = options;
        if (options.required_architecture) |arch| {
            if (!std.mem.eql(u8, arch, "lfm3")) return error.ArchitectureMismatch;
        }
        checked.required_architecture = "lfm3";
        var model: Model = undefined;
        model.file = try gguf.Model.load(allocator, io, path, checked);
        errdefer model.file.deinit();
        try validateMetadata(&model.file);
        var loader: Loader = .{ .file = &model.file };
        model.token_embd = try loader.matrix("token_embd", vocab_size, width);
        model.output_norm = try loader.fixed("output_norm", &.{width});
        const factors = try loader.fixed("rope_freqs", &.{pairs});
        for (factors, 0..) |factor, i| {
            const expected: f32 = if (i < active_pairs) 1 else 1e30;
            if (factor != expected) return error.TensorMismatch;
        }
        for (&model.layers, 0..) |*layer, i| layer.* = try loader.layer(i);
        // In particular, never silently ignore a separate output projection.
        if (loader.bound != model.file.tensorCount()) return error.TensorMismatch;
        model.config = .{
            .vocab_size = vocab_size,
            .max_seq = max_seq,
            .context_length = context_length,
            .embedding_length = width,
            .embedding_dtype = model.token_embd.dtype,
        };
        return model;
    }

    pub fn deinit(self: *Model) void {
        self.file.deinit();
        self.* = undefined;
    }
};

// NEOX pairs i with i+64. The GGUF 1e30 factors encode the zero-frequency
// tail, NOT a smaller n_rot: the active pairs still use the 128-wide schedule.
fn fullPhases(position: usize, storage: *[pairs]ops.Rope.Phase) Error!ops.Rope.Table {
    const table = try full_rope.precompute(position, storage);
    @memset(storage[active_pairs..], .{ .cos = 1, .sin = 0 });
    return table;
}

const State = union(enum) { conv: ops.ShortConv, attention: ops.KVCache };

const Scratch = struct {
    hidden: [width]f32,
    branch: [width]f32,
    full: [pairs]ops.Rope.Phase,
    sliding: [pairs]ops.Rope.Phase,
    work: union {
        conv: struct { bcx: [3 * width]f32, y: [width]f32 },
        attention: struct {
            q: [heads * head_dim]f32,
            k: [kv_width]f32,
            v: [kv_width]f32,
            gate: [heads]f32,
            scores: [max_seq]f32,
            attended: [heads * head_dim]f32,
        },
        ffn: struct { up: [ffn_width]f32, gate: [ffn_width]f32 },
    },

    fn residual(self: *Scratch, weight: []const f32) Error!void {
        @setFloatMode(.strict);
        try ops.rmsNorm(&self.branch, &self.branch, width, weight);
        for (&self.hidden, self.branch) |*value, update| {
            value.* += update;
            if (!std.math.isFinite(value.*)) return error.NonFinite;
        }
    }
};

pub const Session = struct {
    model: *const Model,
    allocator: Allocator,
    max_seq: usize,
    next_position: usize = 0,
    /// Optional borrowed pool and turn cancellation token, set between calls.
    exec: kernels.Execution = .{},
    storage: []f32,
    states: [block_count]State = undefined,
    scratch: *Scratch,

    /// Keep model at a stable address until deinit. All state sizes are bounded
    /// by the fixed graph and the 2048-position turn cap before allocating.
    pub fn init(allocator: Allocator, model: *const Model, capacity: usize) Error!Session {
        if (capacity == 0 or capacity > max_seq) return error.InvalidSequenceLength;
        var count: usize = 0;
        for (&model.layers) |*layer| count += layer.stateLen(capacity);
        const storage = try allocator.alloc(f32, count);
        errdefer allocator.free(storage);
        const scratch = try allocator.create(Scratch);
        errdefer allocator.destroy(scratch);
        var session: Session = .{
            .model = model,
            .allocator = allocator,
            .max_seq = capacity,
            .storage = storage,
            .scratch = scratch,
        };
        var remaining = storage;
        for (&model.layers, &session.states) |*layer, *state| {
            const len = layer.stateLen(capacity);
            const data = remaining[0..len];
            remaining = remaining[len..];
            state.* = switch (layer.op) {
                .conv => |*conv| .{ .conv = try ops.ShortConv.init(width, taps, conv.kernel, data) },
                .attention => .{ .attention = try ops.KVCache.init(kv_heads, head_dim, data[0 .. len / 2], data[len / 2 ..]) },
            };
        }
        return session;
    }

    pub fn deinit(self: *Session) void {
        self.reset();
        self.allocator.destroy(self.scratch);
        self.allocator.free(self.storage);
        self.* = undefined;
    }

    pub fn reset(self: *Session) void {
        for (&self.states) |*state| switch (state.*) {
            .conv => |*conv| conv.reset(),
            .attention => |*cache| cache.reset(),
        };
        std.crypto.secureZero(u8, std.mem.asBytes(self.scratch));
        self.next_position = 0;
    }

    /// Positions are absolute and contiguous, starting at zero after reset.
    pub fn forwardToken(self: *Session, token_id: u32, position: usize, logits_out: []f32) Error!void {
        if (position != self.next_position) return error.PositionUnavailable;
        return self.prefill(&.{token_id}, logits_out);
    }

    /// Append to the current prefix, returning only the final token's logits.
    /// Invalid requests preserve the prefix and logits. On execution failure
    /// (including cancellation) reset the turn and wipe logits after jobs drain.
    pub fn prefill(self: *Session, tokens: []const u32, logits_out: []f32) Error!void {
        return self.prefillParts(tokens, &.{}, &.{}, logits_out);
    }

    /// Append consecutive, row-major 2048-wide embeddings (e.g. audio positions)
    /// with the same position, logits and failure semantics as token prefill.
    pub fn prefillEmbeddings(self: *Session, embeddings: []const f32, logits_out: []f32) Error!void {
        return self.prefillParts(&.{}, embeddings, &.{}, logits_out);
    }

    /// Append three nonempty spans in order. The caller supplies any media
    /// markers in the token spans. Validate the entire request before the first
    /// step, and project only the final suffix token, with prefill's rollback.
    pub fn prefillAudio(self: *Session, prefix: []const u32, embeddings: []const f32, suffix: []const u32, logits_out: []f32) Error!void {
        if (prefix.len == 0 or embeddings.len == 0 or suffix.len == 0) return error.EmptyPrompt;
        return self.prefillParts(prefix, embeddings, suffix, logits_out);
    }

    fn prefillParts(self: *Session, prefix: []const u32, embeddings: []const f32, suffix: []const u32, logits_out: []f32) Error!void {
        if (embeddings.len % width != 0) return error.InvalidShape;
        const rows = embeddings.len / width;
        const count = prefix.len +| rows +| suffix.len;
        if (count == 0) return error.EmptyPrompt;
        if (count > self.max_seq - self.next_position) return error.SequenceTooLong;
        if (logits_out.len != vocab_size) return error.InvalidShape;
        try self.checkExternal(logits_out);
        for ([_][]const u32{ prefix, suffix }) |tokens| {
            if (tokens.len == 0) continue;
            try disjoint(logits_out, std.mem.sliceAsBytes(tokens));
            try self.checkExternal(@ptrCast(tokens));
            for (tokens) |id| if (id >= vocab_size) return error.InvalidToken;
        }
        if (rows != 0) {
            try disjoint(logits_out, std.mem.sliceAsBytes(embeddings));
            try self.checkExternal(embeddings);
            for (embeddings) |value| if (!std.math.isFinite(value)) return error.NonFinite;
        }

        errdefer self.abortPrefill(logits_out);
        for (prefix) |id| try self.step(id);
        for (0..rows) |i| {
            if (self.exec.cancel) |cancel| try cancel.check();
            @memcpy(&self.scratch.hidden, embeddings[i * width ..][0..width]);
            try self.stepEmbedding();
        }
        for (suffix) |id| try self.step(id);
        try self.projectLogits(logits_out);
    }

    fn checkExternal(self: *const Session, values: []const f32) Error!void {
        // Address checks only, including for read-only token and audio inputs.
        const buffer = @constCast(values);
        try disjoint(buffer, std.mem.asBytes(self));
        try disjoint(buffer, std.mem.sliceAsBytes(self.storage));
        try disjoint(buffer, std.mem.asBytes(self.scratch));
        try disjoint(buffer, std.mem.asBytes(self.model));
        try disjoint(buffer, self.model.file.mapping);
    }

    fn abortPrefill(self: *Session, logits_out: []f32) void {
        self.reset();
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(logits_out));
    }

    fn projectLogits(self: *Session, logits_out: []f32) Error!void {
        const s = self.scratch;
        try ops.rmsNorm(&s.hidden, &s.branch, width, self.model.output_norm);
        try self.model.token_embd.project(self.exec, &s.branch, logits_out);
    }

    fn step(self: *Session, id: u32) Error!void {
        if (self.exec.cancel) |cancel| try cancel.check();
        try self.model.token_embd.embed(id, &self.scratch.hidden);
        try self.stepEmbedding();
    }

    fn stepEmbedding(self: *Session) Error!void {
        @setFloatMode(.strict);
        const s = self.scratch;
        const full = try fullPhases(self.next_position, &s.full);
        const sliding = try sliding_rope.precompute(self.next_position, &s.sliding);
        for (&self.model.layers, &self.states) |*layer, *state| {
            try ops.rmsNorm(&s.hidden, &s.branch, width, layer.attn_norm);
            switch (layer.op) {
                .conv => |*conv| {
                    s.work = .{ .conv = undefined };
                    const c = &s.work.conv;
                    try conv.input.project(self.exec, &s.branch, &c.bcx);
                    try state.conv.glu(&c.bcx, &c.y);
                    try conv.output.project(self.exec, &c.y, &s.branch);
                },
                .attention => |*a| try self.attend(a, &state.attention, if (a.window == null) full else sliding),
            }
            try s.residual(layer.post_attention_norm);

            try ops.rmsNorm(&s.hidden, &s.branch, width, layer.ffn_norm);
            s.work = .{ .ffn = undefined };
            const f = &s.work.ffn;
            try layer.ffn_up.project(self.exec, &s.branch, &f.up);
            try layer.ffn_gate.project(self.exec, &s.branch, &f.gate);
            for (&f.up, f.gate) |*up, gate| {
                up.* *= try ops.silu(gate);
                if (!std.math.isFinite(up.*)) return error.NonFinite;
            }
            try layer.ffn_down.project(self.exec, &f.up, &s.branch);
            try s.residual(layer.post_ffw_norm);
        }
        self.next_position += 1;
    }

    fn attend(self: *Session, a: *const Attention, cache: *ops.KVCache, table: ops.Rope.Table) Error!void {
        @setFloatMode(.strict);
        const s = self.scratch;
        s.work = .{ .attention = undefined };
        const w = &s.work.attention;
        try a.q.project(self.exec, &s.branch, &w.q);
        try a.k.project(self.exec, &s.branch, &w.k);
        try a.v.project(self.exec, &s.branch, &w.v);
        try ops.rmsNorm(&w.q, &w.q, head_dim, a.q_norm);
        try ops.rmsNorm(&w.k, &w.k, head_dim, a.k_norm);
        const rope = if (a.window == null) full_rope else sliding_rope;
        const position = self.next_position;
        for (0..heads) |i| try rope.apply(w.q[i * head_dim ..][0..head_dim], position, table);
        for (0..kv_heads) |i| try rope.apply(w.k[i * head_dim ..][0..head_dim], position, table);
        if (try cache.append(&w.k, &w.v) != position) return error.PositionUnavailable;
        const scale: f32 = 1.0 / @sqrt(@as(f32, head_dim));
        try cache.attention(&w.q, position, scale, a.window, &w.scores, &w.attended);
        try a.gate.project(self.exec, &s.branch, &w.gate);
        for (w.gate, 0..) |gate, i| {
            const multiplier = try ops.sigmoid(gate);
            for (w.attended[i * head_dim ..][0..head_dim]) |*value| value.* *= multiplier;
        }
        try a.output.project(self.exec, &w.attended, &s.branch);
    }
};
