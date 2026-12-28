//! Causal LFM3-Omni text graph over read-only GGUF weights. A Model owns the
//! mapping and any prefill layouts; a Session borrows it and owns one
//! sequence, its caches and scratch.
const std = @import("std");
const omni = @import("lfm3_omni_config.zig");
const spec = omni.graph.text;
const chat_templates = @import("chat_templates.zig");
const gguf = @import("gguf.zig");
const tensor = @import("tensor.zig");
const kernels = @import("kernels.zig");
const paired = @import("hexagon/paired.zig");
const ops = @import("ops.zig");
const quant = @import("quant.zig");
const disjoint = quant.disjoint;
const Allocator = std.mem.Allocator;
const testing = std.testing;

test "LFM3 greedy selects the lowest token ID across tied lanes and blocks" {
    const logits = try testing.allocator.alloc(f32, vocab_size);
    defer testing.allocator.free(logits);
    @memset(logits, -std.math.floatMax(f32));
    try testing.expectEqual(0, try greedyToken(logits));
    logits[vocab_size - 1] = -1;
    try testing.expectEqual(vocab_size - 1, try greedyToken(logits));
    logits[31] = -0.0;
    logits[32] = 0.0;
    logits[63] = 0.0;
    try testing.expectEqual(31, try greedyToken(logits));
    logits[13] = std.math.floatMax(f32);
    logits[14] = logits[13];
    logits[vocab_size - 1] = logits[13];
    try testing.expectEqual(13, try greedyToken(logits));
}

test "LFM3 greedy rejects incomplete logits and non-finite values even after a winner" {
    const logits = try testing.allocator.alloc(f32, vocab_size);
    defer testing.allocator.free(logits);
    @memset(logits, 0);
    try testing.expectError(error.InvalidShape, greedyToken(logits[1..]));
    logits[0] = std.math.floatMax(f32);
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad| {
        logits[vocab_size - 1] = bad;
        try testing.expectError(error.NonFinite, greedyToken(logits));
    }
    logits[vocab_size - 1] = 0;
    logits[0] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, greedyToken(logits));
}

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
    try testing.expectError(error.InvalidToken, session.forwardToken(vocab_size, 0, logits));
    try testing.expectError(error.AliasedOutput, session.forwardToken(prompt[0], 0, session.storage[0..vocab_size]));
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
            // 414=-2.94124. Native dotprod projections use GGML Q8_0
            // activations, strict projections f32. Allow only these two
            // winners, then feed 612 to compare on the same prefix.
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
    var profiler: kernels.profile.Profiler = .{ .allocator = testing.allocator, .io = testing.io };
    defer profiler.deinit();
    session.exec.profile = &profiler;
    profiler.beginCapture();
    try session.prefill(&prompt, serial);
    profiler.endCapture();
    session.exec.profile = null;
    const events = profiler.events.items;
    try testing.expectEqual(session.prefillProjectionCount(prompt.len), events.len);
    for (events[0 .. events.len - 1]) |event| try testing.expect(event.m != vocab_size);
    const head = events[events.len - 1];
    try testing.expect(head.m == vocab_size and head.k == width and head.n == 1);
    session.reset();
    try session.forwardToken(prompt[0], 0, parallel);
    try session.forwardToken(prompt[1], 1, parallel);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(serial), std.mem.sliceAsBytes(parallel));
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
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(session.scratch.hidden[0..width], logits));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(session.scratch.hidden[(tile_size - 1) * width ..], logits));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(model.output_norm, logits));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(audio, session.storage[0..vocab_size]));
    if (model.prefill) |cache| {
        const alias = floats(cache.storage[0 .. vocab_size * @sizeOf(f32)]);
        try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(alias[0..width], logits));
        try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(audio, @constCast(alias)));
    }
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

test "native Hexagon reset erases the entire turn despite cancellation or a busy pool" {
    const workers = @import("threadpool.zig");
    // Only the layer kinds, windows and convolution kernels are needed to
    // allocate real cache views. Keep this independent of the GGUF and DSP.
    const kernel: [width * taps]f32 = @splat(1);
    var model: Model = undefined;
    model.hexagon_enabled = true;
    for (&model.layers, spec.layers) |*layer, kind| {
        if (kind == .conv) {
            layer.op = .{ .conv = .{ .input = undefined, .kernel = &kernel, .output = undefined } };
        } else {
            layer.op = .{ .attention = undefined };
            layer.op.attention.window = if (kind == .sliding) sliding_window else null;
        }
    }
    var session = try Session.init(testing.allocator, &model, 3);
    defer session.deinit();
    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    pool.hot_enabled = true; // Exercise the same dispatch on non-Arm hosts.
    var backend: kernels.hexagon.Backend = .{};
    var cancel: workers.CancelToken = .{};
    cancel.cancel();
    session.exec = .{ .pool = &pool, .cancel = &cancel, .hexagon_backend = &backend };

    for ([_]bool{ false, true }) |busy| {
        // Only row zero is live. Poison all rows, including unused capacity.
        @memset(session.storage, 42);
        @memset(std.mem.asBytes(session.scratch), 0xaa);
        session.next_position = 1;
        for (&session.states) |*state| switch (state.*) {
            .conv => {},
            .attention => |*cache| cache.next_position = 1,
        };
        if (busy) pool.gate.lockUncancelable(testing.io);
        defer if (busy) pool.gate.unlock(testing.io);
        session.reset();
        try testing.expectEqual(0, session.next_position);
        for (&session.states) |*state| switch (state.*) {
            .conv => {},
            .attention => |*cache| try testing.expectEqual(0, cache.next_position),
        };
        try testing.expect(std.mem.allEqual(u8, std.mem.sliceAsBytes(session.storage), 0));
        try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.scratch), 0));
        try testing.expectError(error.Cancelled, cancel.check());
    }
}

test "LFM3 native Hexagon panels reject aliases and wipe the turn on an unavailable backend" {
    const path = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    const allocator = testing.allocator;
    var model = try Model.initHexagon(allocator, testing.io, path, .{});
    defer model.deinit();
    try testing.expect(model.prefill == null);
    var session = try Session.init(allocator, &model, panel_size + 1);
    defer session.deinit();
    const logits = try allocator.alloc(f32, vocab_size);
    defer allocator.free(logits);
    const tokens: [panel_size]u32 = @splat(124894);
    try testing.expect(session.panel != null);
    const panel = session.panel.?;
    var pool: @import("threadpool.zig").Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    pool.hot_enabled = true;
    var backend: kernels.hexagon.Backend = .{};
    session.exec = .{ .pool = &pool, .hexagon_backend = &backend };
    @memset(std.mem.asBytes(panel), 0xaa);
    session.reset();
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(panel), 0));
    session.exec = .{};

    try session.prefill(tokens[0..1], logits);
    // Keep an existing CPU prefix. Strict precision still uses CPU tiles
    // with an attached backend, while native admits even a one-row tail.
    session.exec.hexagon_backend = &backend;
    session.exec.model_precision = .strict;
    try testing.expectEqual(2 * projections_per_tile + 1, session.prefillProjectionCount(tile_size + 1));
    session.exec.model_precision = .native;
    // Every native tile records QKVG as one projection per attention layer.
    const grouped = 2 * block_count;
    try testing.expectEqual(grouped + 1, session.prefillProjectionCount(1));
    try testing.expectEqual(grouped + 1, session.prefillProjectionCount(2));
    try testing.expectEqual(grouped + 1, session.prefillProjectionCount(tile_size + 1));
    try testing.expectEqual(grouped + 1, session.prefillProjectionCount(65));
    try testing.expectEqual(grouped + 1, session.prefillProjectionCount(panel_size));
    try testing.expectError(error.AliasedOutput, session.prefill(&tokens, panel.hidden[0..vocab_size]));
    try testing.expectError(error.AliasedOutput, session.forwardToken(tokens[0], 1, panel.hidden[0..vocab_size]));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(panel.hidden[0..width], logits));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(panel.hidden[(panel_size - 1) * width ..], logits));
    try testing.expectEqual(1, session.next_position);
    try testing.expectError(error.Unavailable, session.prefill(tokens[0..1], logits));
    try testing.expectEqual(0, session.next_position);
    try testing.expect(std.mem.allEqual(f32, session.storage, 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.scratch), 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(panel), 0));
    try testing.expect(std.mem.allEqual(f32, logits, 0));
    try testing.expectEqual(2 * grouped + 1, session.prefillProjectionCount(panel_size + 1));
    try testing.expectEqual(2 * grouped + 1, session.prefillProjectionCount(panel_size + 2));
    try testing.expectError(error.Unavailable, session.prefill(&tokens, logits));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(panel), 0));
    // Failure to acquire a panel must also release the backend for decode.
    try testing.expectError(error.Unavailable, session.forwardToken(tokens[0], 0, logits));
    try testing.expectEqual(0, session.next_position);
    try testing.expect(std.mem.allEqual(f32, logits, 0));
}

test "LFM3 native Hexagon profiling counts live W8 panels, pairs and decode tails" {
    // Reservation only consults the backend, panel availability and position.
    // Exercise it without requiring a mapped backbone or a connected DSP.
    var backend: kernels.hexagon.Backend = .{};
    var session: Session = undefined;
    session.exec = .{ .hexagon_backend = &backend, .model_precision = .native };
    session.panel = try testing.allocator.create(Scratch(panel_size));
    defer testing.allocator.destroy(session.panel.?);
    session.next_position = 0;
    const grouped = 2 * block_count;
    try testing.expectEqual(grouped + 1, session.prefillProjectionCount(1));
    try testing.expectEqual(2 * grouped + 1, session.prefillProjectionCount(513));
    try testing.expectEqual(2 * grouped + 1, session.prefillProjectionCount(577));
    try testing.expectEqual(3 * grouped + 1, session.prefillProjectionCount(1025));

    backend.int8_prefill = true;
    for (1..512) |n| try testing.expectEqual(grouped + 1, session.prefillProjectionCount(n));
    // The first 512 rows can run as two 256-row panels. A 65- or
    // 257-row suffix needs one more panel, not a separate decode event.
    try testing.expectEqual(2 * grouped + 1, session.prefillProjectionCount(512));
    try testing.expectEqual(3 * grouped + 1, session.prefillProjectionCount(513));
    try testing.expectEqual(3 * grouped + 1, session.prefillProjectionCount(577));
    try testing.expectEqual(3 * grouped + 1, session.prefillProjectionCount(769));
    try testing.expectEqual(2 * grouped + 1, session.prefillProjectionCount(1024));
    try testing.expectEqual(3 * grouped + 1, session.prefillProjectionCount(1025));
    try testing.expectEqual(4 * grouped + 1, session.prefillProjectionCount(1536));
    // At the narrow bank limit even one stale row would under-reserve.
    session.next_position = 1;
    try testing.expectEqual(40 * grouped + 1, session.prefillProjectionCount(19968));
    try testing.expectEqual(41 * grouped + 1, session.prefillProjectionCount(20992));
    session.next_position = 0;
    session.exec.model_precision = .strict;
    try testing.expectEqual(5 * projections_per_tile + 1, session.prefillProjectionCount(65));
}

test "W8 prompt pairs respect the second bank's full-attention prefix limit" {
    const Case = struct { first: usize, rows: usize, wide: usize, narrow: bool };
    for ([_]Case{
        .{ .first = 0, .rows = 511, .wide = 0, .narrow = false },
        .{ .first = 0, .rows = 512, .wide = 0, .narrow = true },
        .{ .first = 0, .rows = 513, .wide = 0, .narrow = true },
        .{ .first = 0, .rows = 1023, .wide = 0, .narrow = true },
        .{ .first = 0, .rows = 1024, .wide = 1, .narrow = false },
        .{ .first = 0, .rows = 1536, .wide = 1, .narrow = true },
        .{ .first = 18432, .rows = 1536, .wide = 1, .narrow = true },
        .{ .first = 18433, .rows = 1024, .wide = 0, .narrow = false },
        .{ .first = 19456, .rows = 512, .wide = 0, .narrow = true },
        .{ .first = 19457, .rows = 512, .wide = 0, .narrow = false },
    }) |case| {
        const plan = PairPlan.init(case.first, case.rows);
        try testing.expectEqual(case.wide, plan.wide);
        try testing.expectEqual(case.narrow, plan.narrow);
    }
}

test "LFM3 full attention uses split halves, full frequency spacing and a masked tail" {
    var phases: [pairs]ops.Rope.Phase = undefined;
    var head: [head_dim]f32 = @splat(0);
    head[16] = 1;
    head[32] = 2;
    head[96] = -3;
    const schedule = try FullSchedule.init();
    try full_rope.apply(&head, 10, try schedule.precompute(10, &phases));
    const angle: f32 = 0.31622777; // 10 * (1e6)^(-16/64)
    try testing.expectApproxEqAbs(@cos(angle), head[16], 1e-6);
    try testing.expectApproxEqAbs(@sin(angle), head[80], 1e-6);
    try testing.expectEqual(2.0, head[32]);
    try testing.expectEqual(-3.0, head[96]);
}

test "cached text RoPE schedules preserve absolute phases across tiles and the sliding boundary" {
    const full = try FullSchedule.init();
    const sliding = try SlidingSchedule.init();
    var actual: [3 * pairs]ops.Rope.Phase = undefined;
    var expected: [actual.len]ops.Rope.Phase = undefined;
    for ([_]usize{ 0, sliding_window - 1, max_seq - 3 }) |first| {
        _ = try sliding.precompute(first, &actual);
        _ = try sliding_rope.precompute(first, &expected);
        try testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&actual));
        _ = try full.precompute(first, &actual);
        _ = try full_rope.precompute(first, &expected);
        for (0..3) |row| {
            const start = row * pairs;
            try testing.expectEqualSlices(u8, std.mem.asBytes(expected[start..][0..active_pairs]), std.mem.asBytes(actual[start..][0..active_pairs]));
            for (actual[start + active_pairs ..][0 .. pairs - active_pairs]) |p| {
                try testing.expectEqual(1.0, p.cos);
                try testing.expectEqual(0.0, p.sin);
            }
        }
    }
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

test "LFM3 local turn capacity is pinned to 32K below the context bound" {
    try testing.expectEqual(@as(usize, 32768), max_seq);
    try testing.expectEqual(@as(usize, 128000), context_length);
    try testing.expect(max_seq <= context_length);
    try testing.expectEqual(max_seq * omni.Audio.downsample, omni.Audio.max_frames);
    try testing.expectEqual(max_seq, omni.Codec.max_frames);
}

test "LFM3 pinned backbone allocates, resets and reuses a max_seq session" {
    const path = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    const prompt = [_]u32{124894};
    const allocator = testing.allocator;
    var model = try Model.init(allocator, testing.io, path, .{});
    defer model.deinit();
    try testing.expectError(error.InvalidSequenceLength, Session.init(allocator, &model, 0));
    try testing.expectError(error.InvalidSequenceLength, Session.init(allocator, &model, max_seq + 1));

    var counter = testing.FailingAllocator.init(allocator, .{});
    var session = try Session.init(counter.allocator(), &model, max_seq);
    defer session.deinit();
    try testing.expectEqual(max_seq, session.max_seq);
    try testing.expectEqual(@as(usize, 0), session.next_position);
    const allocations = counter.allocations;
    const logits = try allocator.alloc(f32, model.config.vocab_size);
    defer allocator.free(logits);
    const first = try allocator.alloc(f32, logits.len);
    defer allocator.free(first);

    try testing.expectError(error.EmptyPrompt, session.prefill(&.{}, logits));
    try testing.expectError(error.InvalidShape, session.prefill(&prompt, logits[1..]));
    try testing.expectError(error.InvalidToken, session.prefill(&.{vocab_size}, logits));
    try testing.expectError(error.AliasedOutput, session.prefill(&prompt, session.storage[0..vocab_size]));
    try testing.expectError(error.PositionUnavailable, session.forwardToken(prompt[0], max_seq, logits));
    try testing.expectError(error.PositionUnavailable, session.forwardToken(prompt[0], max_seq + 1, logits));
    try testing.expectEqual(@as(usize, 0), session.next_position);

    try session.prefill(&prompt, logits);
    try testing.expectEqual(@as(usize, 1), session.next_position);
    for (logits) |value| try testing.expect(std.math.isFinite(value));
    @memcpy(first, logits);

    session.reset();
    try testing.expectEqual(@as(usize, 0), session.next_position);
    for (&session.states) |*state| {
        switch (state.*) {
            .conv => {},
            .attention => |*cache| try testing.expectEqual(@as(usize, 0), cache.next_position),
        }
    }

    const final_position = max_seq - 1;
    session.next_position = final_position;
    for (&session.states) |*state| {
        switch (state.*) {
            .conv => {},
            .attention => |*cache| cache.next_position = final_position,
        }
    }
    @memset(logits, std.math.nan(f32));
    try session.forwardToken(prompt[0], final_position, logits);
    try testing.expectEqual(max_seq, session.next_position);
    for (logits) |value| try testing.expect(std.math.isFinite(value));
    for (&session.states) |*state| {
        switch (state.*) {
            .conv => {},
            .attention => |*cache| try testing.expectEqual(max_seq, cache.next_position),
        }
    }

    const untouched: f32 = -12345.0;
    @memset(logits, untouched);
    try testing.expectError(error.SequenceTooLong, session.forwardToken(prompt[0], max_seq, logits));
    try testing.expectEqual(max_seq, session.next_position);
    for (logits) |value| try testing.expectEqual(untouched, value);
    for (&session.states) |*state| {
        switch (state.*) {
            .conv => {},
            .attention => |*cache| try testing.expectEqual(max_seq, cache.next_position),
        }
    }

    session.reset();
    try testing.expectEqual(@as(usize, 0), session.next_position);
    for (&session.states) |*state| {
        switch (state.*) {
            .conv => {},
            .attention => |*cache| try testing.expectEqual(@as(usize, 0), cache.next_position),
        }
    }
    @memset(logits, std.math.nan(f32));
    try session.prefill(&prompt, logits);
    try testing.expectEqual(@as(usize, 1), session.next_position);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(first), std.mem.sliceAsBytes(logits));
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

pub const vocab_size = spec.vocab_size;
/// Local turn budget, deliberately smaller than the model's training context.
pub const max_seq = spec.max_seq;
const context_length = spec.context_length;
const block_count = spec.layers.len;
const width = spec.width;
const ffn_width = spec.ffn_width;
const heads = spec.heads;
const kv_heads = spec.kv_heads;
const head_dim = spec.head_dim;
const kv_width = spec.kv_width;
const sliding_window = spec.window;
const taps = spec.taps;
const pairs = spec.pairs;
const active_pairs = spec.active_pairs;
const full_rope: ops.Rope = .{ .n_rot = head_dim, .theta = spec.rope_theta, .layout = omni.rope_layout };
const sliding_rope: ops.Rope = .{ .n_rot = head_dim, .theta = spec.sliding_theta, .layout = omni.rope_layout };
// Mask the zero-frequency tail without changing the full 128-wide schedule.
const FullSchedule = ops.Rope.Schedule(full_rope, active_pairs);
const SlidingSchedule = ops.Rope.Schedule(sliding_rope, pairs);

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

/// Validate a complete text projection and choose the lowest ID at its maximum.
pub fn greedyToken(logits: []const f32) error{ InvalidShape, NonFinite }!u32 {
    @setFloatMode(.strict);
    if (logits.len != vocab_size) return error.InvalidShape;
    const lanes = 16;
    const Values = @Vector(lanes, f32);
    const Ids = @Vector(lanes, u32);
    var ids: Ids = undefined;
    inline for (0..lanes) |j| ids[j] = j;
    var best_ids: Ids = @splat(0);
    var best: Values = @splat(-std.math.inf(f32));
    var peak: Ids = @splat(0);
    // Keep the first winner per lane. Track absolute IEEE bits separately
    // so even a NaN ignored by the floating-point maximum rejects the row.
    for (0..@divExact(vocab_size, lanes)) |i| {
        const values: Values = logits[i * lanes ..][0..lanes].*;
        peak = @max(peak, @as(Ids, @bitCast(@abs(values))));
        best_ids = @select(u32, values > best, ids, best_ids);
        best = @max(best, values);
        ids += @as(Ids, @splat(lanes));
    }
    if (@reduce(.Max, peak) >= @as(u32, @bitCast(std.math.inf(f32)))) return error.NonFinite;
    const winner: Values = @splat(@reduce(.Max, best));
    return @reduce(.Min, @select(u32, best == winner, best_ids, @as(Ids, @splat(vocab_size))));
}

fn validatePattern(counts: []const i32, sliding: []const u8) Error!void {
    if (counts.len != block_count or sliding.len != block_count) return error.InvalidMetadata;
    for (counts, sliding, spec.layers) |count, flag, kind| {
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

fn validateMetadata(file: *const gguf.Model) Error!tensor.DataType {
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
    try requireF32(file, "lfm3.attention.layer_norm_rms_epsilon", spec.norm_eps);
    if (file.metadata("lfm3.attention.causal")) |causal| {
        if (causal != .boolean or !causal.boolean) return error.InvalidMetadata;
    }
    const tokens = try requireArray(file, "tokenizer.ggml.tokens");
    if (tokens != .string or tokens.string.len != vocab_size) return error.InvalidMetadata;
    const counts = try requireArray(file, "lfm3.attention.head_count_kv");
    const sliding = try requireArray(file, "lfm3.attention.sliding_window_pattern");
    if (counts != .int32 or sliding != .boolean) return error.InvalidMetadata;
    try validatePattern(counts.int32, sliding.boolean);
    try chat_templates.validateBackbone(file);
    return omni.validateHeader(file, &.{});
}

// The loader requires little-endian data and at least 8-byte tensor alignment.
fn floats(bytes: []const u8) []const f32 {
    return @alignCast(std.mem.bytesAsSlice(f32, bytes));
}

const Matrix = struct {
    dtype: tensor.DataType,
    data: []const u8,
    columns: usize,
    prefill_blocks: ?[]const u8 = null,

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
    ln1: []const f32,
    post_attention: []const f32,
    ln2: []const f32,
    post_ffn: []const f32,
    gate: Matrix,
    up: Matrix,
    down: Matrix,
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
    dtype: tensor.DataType,
    block: ?usize = null,
    bound: usize = 0,

    fn weight(self: *Loader, comptime recipe: omni.Tensor) Error!tensor.TensorView {
        var buffer: [64]u8 = undefined;
        const key = if (self.block) |i|
            std.fmt.bufPrint(&buffer, spec.block_prefix ++ "{d}." ++ recipe.name, .{i}) catch unreachable
        else
            recipe.name;
        const view = self.file.findTensor(key) orelse return error.MissingTensor;
        if (view.dtype != recipe.dtype(self.dtype) or !std.mem.eql(u64, view.dims, recipe.dims)) return error.TensorMismatch;
        self.bound += 1;
        return view;
    }

    fn matrix(self: *Loader, comptime recipe: omni.Tensor) Error!Matrix {
        const view = try self.weight(recipe);
        return .{ .dtype = view.dtype, .data = view.data, .columns = @intCast(recipe.dims[0]) };
    }

    fn fixed(self: *Loader, comptime recipe: omni.Tensor) Error![]const f32 {
        if (recipe.storage != .fixed) @compileError("expected F32 tensor");
        const view = try self.weight(recipe);
        const values = floats(view.data);
        try ops.checkFinite(values);
        return values;
    }

    fn layer(self: *Loader, index: usize) Error!Layer {
        self.block = index;
        const kind = spec.layers[index];
        const weights = spec.block;
        return .{
            .ln1 = try self.fixed(weights.attn_norm),
            .post_attention = try self.fixed(weights.post_attention_norm),
            .ln2 = try self.fixed(weights.ffn_norm),
            .post_ffn = try self.fixed(weights.post_ffw_norm),
            .gate = try self.matrix(weights.ffn_gate),
            .up = try self.matrix(weights.ffn_up),
            .down = try self.matrix(weights.ffn_down),
            .op = if (kind == .conv) .{ .conv = .{
                .input = try self.matrix(weights.shortconv_in_proj),
                .kernel = try self.fixed(weights.shortconv_conv),
                .output = try self.matrix(weights.shortconv_out_proj),
            } } else .{ .attention = .{
                .q = try self.matrix(weights.attn_q),
                .k = try self.matrix(weights.attn_k),
                .v = try self.matrix(weights.attn_v),
                .gate = try self.matrix(weights.attn_gate),
                .output = try self.matrix(weights.attn_output),
                .q_norm = try self.fixed(weights.attn_q_norm),
                .k_norm = try self.fixed(weights.attn_k_norm),
                .window = if (kind == .sliding) sliding_window else null,
            } },
        };
    }
};

// The CPU prefill cache holds every matrix, including all three FFN projections.
const projections_per_tile = 2 * spec.conv_count + 5 * spec.attention_count + 3 * block_count;

// One immutable CPU allocation shared by all sessions. Only validated block
// projections participate: never expand the tied vocabulary or fixed tensors.
const PrefillCache = struct {
    allocator: Allocator,
    storage: []align(64) const u8,

    fn init(allocator: Allocator, layers: *[block_count]Layer) Error!PrefillCache {
        var buffer: [projections_per_tile]*Matrix = undefined;
        var matrices: std.ArrayList(*Matrix) = .initBuffer(&buffer);
        for (layers) |*layer| {
            matrices.appendSliceAssumeCapacity(&.{ &layer.gate, &layer.up, &layer.down });
            switch (layer.op) {
                .conv => |*c| matrices.appendSliceAssumeCapacity(&.{ &c.input, &c.output }),
                .attention => |*a| matrices.appendSliceAssumeCapacity(&.{ &a.q, &a.k, &a.v, &a.gate, &a.output }),
            }
        }
        var total: usize = 0;
        for (matrices.items) |matrix| {
            total = try std.math.add(usize, total, try quant.Prefill.byteLen(matrix.dtype, matrix.columns, matrix.data.len));
        }
        const storage = try allocator.alignedAlloc(u8, .fromByteUnits(64), total);
        errdefer {
            for (matrices.items) |matrix| matrix.prefill_blocks = null;
            allocator.free(storage);
        }
        var remaining: []u8 = storage;
        for (matrices.items) |matrix| {
            const len = try quant.Prefill.byteLen(matrix.dtype, matrix.columns, matrix.data.len);
            try quant.Prefill.pack(matrix.dtype, matrix.columns, matrix.data, remaining[0..len]);
            matrix.prefill_blocks = remaining[0..len];
            remaining = remaining[len..];
        }
        return .{ .allocator = allocator, .storage = storage };
    }
};

pub const Model = struct {
    file: gguf.Model,
    config: Config,
    token_embd: Matrix,
    output_norm: []const f32,
    layers: [block_count]Layer,
    full_schedule: FullSchedule,
    sliding_schedule: SlidingSchedule,
    prefill: ?PrefillCache = null,
    hexagon_enabled: bool = false,

    /// Supply the immutable release's size and digest through options for
    /// activation. Graph checks alone do not authenticate model bytes.
    pub fn init(allocator: Allocator, io: std.Io, path: []const u8, options: gguf.LoadOptions) Error!Model {
        return initForBackend(allocator, io, path, options, false);
    }

    /// Hexagon stages its own packed weights. Keep the GGUF for embeddings
    /// and strict execution without constructing a second CPU prefill layout.
    pub fn initHexagon(allocator: Allocator, io: std.Io, path: []const u8, options: gguf.LoadOptions) Error!Model {
        return initForBackend(allocator, io, path, options, true);
    }

    fn initForBackend(allocator: Allocator, io: std.Io, path: []const u8, options: gguf.LoadOptions, comptime use_hexagon: bool) Error!Model {
        var checked = options;
        if (options.required_architecture) |arch| {
            if (!std.mem.eql(u8, arch, "lfm3")) return error.ArchitectureMismatch;
        }
        checked.required_architecture = "lfm3";
        var model: Model = undefined;
        model.file = try gguf.Model.load(allocator, io, path, checked);
        errdefer model.file.deinit();
        var loader: Loader = .{ .file = &model.file, .dtype = try validateMetadata(&model.file) };
        model.token_embd = try loader.matrix(spec.weights.token_embd);
        model.output_norm = try loader.fixed(spec.weights.output_norm);
        const factors = try loader.fixed(spec.weights.rope_freqs);
        for (factors, 0..) |factor, i| {
            const expected: f32 = if (i < active_pairs) 1 else spec.masked_rope_factor;
            if (factor != expected) return error.TensorMismatch;
        }
        for (&model.layers, 0..) |*layer, i| layer.* = try loader.layer(i);
        // In particular, never silently ignore a separate output projection.
        if (loader.bound != model.file.tensorCount()) return error.TensorMismatch;
        model.full_schedule = try FullSchedule.init();
        model.sliding_schedule = try SlidingSchedule.init();
        model.config = .{
            .vocab_size = vocab_size,
            .max_seq = max_seq,
            .context_length = context_length,
            .embedding_length = width,
            .embedding_dtype = model.token_embd.dtype,
        };
        model.prefill = if (!use_hexagon and quant.has_dotprod and (loader.dtype == .Q4_0 or loader.dtype == .Q8_0))
            try PrefillCache.init(allocator, &model.layers)
        else
            null;
        model.hexagon_enabled = use_hexagon;
        return model;
    }

    pub fn deinit(self: *Model) void {
        if (self.prefill) |cache| cache.allocator.free(cache.storage);
        self.file.deinit();
        self.* = undefined;
    }
};

const State = union(enum) { conv: ops.ShortConv, attention: ops.KVCache };

// Bound scratch independently of context length. The tile spans ordinary
// short prompts; longer turns carry exactly the same KV and bx state across it.
const tile_size = 16;
// Hexagon accepts the actual number of rows in each panel, including the tail.
const panel_size = 512;
const pair_size = 2 * panel_size;

const PairPlan = struct {
    wide: usize,
    narrow: bool,

    fn init(first: usize, count: usize) PairPlan {
        // Bank B must fit the entire prefix (including A) and its own panel.
        const wide_end = 18944 + panel_size;
        const narrow_end = 19712 + panel_size / 2;
        const wide = @min(count, wide_end -| first) / pair_size;
        const used = wide * pair_size;
        const remaining = count - used;
        return .{
            .wide = wide,
            .narrow = remaining >= panel_size and remaining < pair_size and first + used <= narrow_end - panel_size,
        };
    }
};

fn Scratch(comptime capacity: usize) type {
    return struct {
        hidden: [capacity * width]f32,
        full: [capacity * pairs]ops.Rope.Phase,
        sliding: [capacity * pairs]ops.Rope.Phase,
        graph: kernels.CausalBatch(spec, capacity, ffn_width, max_seq),
    };
}

pub const Session = struct {
    model: *const Model,
    allocator: Allocator,
    max_seq: usize,
    next_position: usize = 0,
    /// Optional borrowed pool and turn cancellation token, set between calls.
    exec: kernels.Execution = .{},
    storage: []f32,
    states: [block_count]State = undefined,
    scratch: *Scratch(tile_size),
    panel: ?*Scratch(panel_size) = null,

    /// Keep model at a stable address until deinit. All state sizes are bounded
    /// by the fixed graph and the 32K local turn cap before allocating.
    pub fn init(allocator: Allocator, model: *const Model, capacity: usize) Error!Session {
        if (capacity == 0 or capacity > max_seq) return error.InvalidSequenceLength;
        var count: usize = 0;
        for (&model.layers) |*layer| count += layer.stateLen(capacity);
        const storage = try allocator.alloc(f32, count);
        errdefer allocator.free(storage);
        const scratch = try allocator.create(Scratch(tile_size));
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
        if (model.hexagon_enabled and capacity > tile_size)
            session.panel = try allocator.create(Scratch(panel_size));
        return session;
    }

    pub fn deinit(self: *Session) void {
        // The borrowed execution context may already be gone.
        self.wipe(null);
        if (self.panel) |panel| self.allocator.destroy(panel);
        self.allocator.destroy(self.scratch);
        self.allocator.free(self.storage);
        self.* = undefined;
    }

    pub fn reset(self: *Session) void {
        const pool = if (self.exec.hexagonBackend() != null) self.exec.pool else null;
        self.wipe(pool);
    }

    fn wipe(self: *Session, pool: ?*@import("threadpool.zig").Pool) void {
        // All convolution histories and both halves of every KV cache are
        // views into storage. Erase the allocation once, not just live rows.
        var job: Wipe = .{
            .storage = std.mem.sliceAsBytes(self.storage),
            .scratch = std.mem.asBytes(self.scratch),
            .panel = if (self.panel) |panel| std.mem.asBytes(panel) else &.{},
        };
        const total = job.storage.len + job.scratch.len + job.panel.len;
        if (pool != null and pool.?.supportsHotJobs()) {
            // Erasure outlives turn cancellation. runHot drains all workers
            // before returning, so a rejected dispatch can be done in place.
            pool.?.runHot(total, 64 * 1024, &job, Wipe.tile, null, 1600 * std.time.ns_per_us) catch
                Wipe.tile(&job, 0, 0, total);
        } else {
            Wipe.tile(&job, 0, 0, total);
        }
        for (&self.states) |*state| switch (state.*) {
            .conv => {},
            .attention => |*cache| cache.next_position = 0,
        };
        self.next_position = 0;
    }

    const Wipe = struct {
        storage: []u8,
        scratch: []u8,
        panel: []u8,

        // Treat the three allocations as one byte stream. Clip each tile
        // at allocation boundaries, including an unaligned final fragment.
        fn tile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
            const job: *const Wipe = @ptrCast(@alignCast(raw));
            if (begin < job.storage.len)
                @memset(job.storage[begin..@min(end, job.storage.len)], 0);
            if (end <= job.storage.len) return;
            const panel_start = job.storage.len + job.scratch.len;
            if (begin < panel_start)
                std.crypto.secureZero(u8, job.scratch[begin -| job.storage.len .. @min(end, panel_start) - job.storage.len]);
            if (end > panel_start)
                std.crypto.secureZero(u8, job.panel[begin -| panel_start .. end - panel_start]);
        }
    };

    /// Positions are absolute and contiguous, starting at zero after reset.
    pub fn forwardToken(self: *Session, token_id: u32, position: usize, logits_out: []f32) Error!void {
        if (position != self.next_position) return error.PositionUnavailable;
        try self.checkFrame(1, logits_out);
        if (token_id >= vocab_size) return error.InvalidToken;
        errdefer self.abortPrefill(logits_out);
        if (self.exec.cancel) |cancel| try cancel.check();
        const hidden = self.scratch.hidden[0..width];
        try self.model.token_embd.embed(token_id, hidden);
        try self.runTile(self.scratch, hidden);
        try self.projectLast(hidden, logits_out);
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

    fn checkFrame(self: *const Session, count: usize, logits_out: []f32) Error!void {
        if (count == 0) return error.EmptyPrompt;
        if (count > self.max_seq - self.next_position) return error.SequenceTooLong;
        if (logits_out.len != vocab_size) return error.InvalidShape;
        try self.checkExternal(logits_out);
    }

    fn prefillPanel(self: *const Session) ?*Scratch(panel_size) {
        return if (self.exec.hexagonBackend() != null) self.panel else null;
    }

    /// Hexagon reports FFNs as stages and QKVG as one projection per layer.
    /// Only the last tile projects the vocabulary.
    /// Reserve an upper bound even before reset. A long prefix may force
    /// ordinary panels instead of pairs, losing the terminal-row savings.
    pub fn prefillProjectionCount(self: *const Session, count: usize) usize {
        const backend = self.exec.hexagonBackend() orelse
            return ((count + tile_size - 1) / tile_size) * projections_per_tile + 1;
        const capacity: usize = if (self.panel != null) panel_size else tile_size;
        const grouped = 2 * block_count;
        var projections = ((count + capacity - 1) / capacity) * grouped + 1;
        // A pair records 93 projections: 22 layers twice, two final QKVGs
        // and three suffix projections. Budget two complete panels (96);
        // a narrow pair can split one more panel at the bank boundary.
        if (capacity == panel_size and backend.int8_prefill and PairPlan.init(0, count).narrow)
            projections += grouped;
        return projections;
    }

    fn prefillParts(self: *Session, prefix: []const u32, embeddings: []const f32, suffix: []const u32, logits_out: []f32) Error!void {
        const total = kernels.profile.Scope.begin(self.exec.profile);
        defer if (total.profiler) |p| p.setTotal(p.since(total.start));
        if (embeddings.len % width != 0) return error.InvalidShape;
        const rows = embeddings.len / width;
        const count = prefix.len +| rows +| suffix.len;
        try self.checkFrame(count, logits_out);
        for ([_][]const u32{ prefix, suffix }) |tokens| {
            if (tokens.len == 0) continue;
            try disjoint(logits_out, std.mem.sliceAsBytes(tokens));
            try self.checkExternal(@ptrCast(tokens));
            for (tokens) |id| if (id >= vocab_size) return error.InvalidToken;
        }
        if (rows != 0) {
            try disjoint(logits_out, std.mem.sliceAsBytes(embeddings));
            try self.checkExternal(embeddings);
            try ops.checkFinite(embeddings);
        }

        errdefer self.abortPrefill(logits_out);
        if (total.profiler) |p| p.recordStage(.other, p.since(total.start));
        if (self.prefillPanel()) |panel| return self.prefillTiles(panel, count, prefix, embeddings, suffix, logits_out);
        return self.prefillTiles(self.scratch, count, prefix, embeddings, suffix, logits_out);
    }

    const Prompt = struct {
        prefix: []const u32,
        media: []const f32,
        suffix: []const u32,

        const Embed = struct {
            table: *const Matrix,
            tokens: []const u32,
            hidden: []f32,
            failures: [@import("threadpool.zig").Pool.max_threads]?Error = @splat(null),

            fn rows(job: *const Embed, begin: usize, end: usize) Error!void {
                for (job.tokens[begin..end], begin..) |id, i|
                    try job.table.embed(id, job.hidden[i * width ..][0..width]);
            }

            fn tile(raw: *anyopaque, worker: usize, begin: usize, end: usize) void {
                const job: *Embed = @ptrCast(@alignCast(raw));
                if (job.failures[worker] != null) return;
                job.rows(begin, end) catch |err| {
                    job.failures[worker] = err;
                };
            }
        };

        fn fillTokens(session: *const Session, tokens: []const u32, hidden: []f32) Error!void {
            if (tokens.len == 0) return;
            var job = Embed{ .table = &session.model.token_embd, .tokens = tokens, .hidden = hidden };
            const pool = session.exec.pool;
            if (tokens.len < 64 or pool == null or !pool.?.supportsHotJobs()) return job.rows(0, tokens.len);
            // Only token decoding fans out. Join before advancing the prompt
            // cursor or returning an error to the turn-wide wipe.
            try pool.?.runHot(tokens.len, 8, &job, Embed.tile, session.exec.cancel, 1600 * std.time.ns_per_us);
            for (job.failures) |failure| if (failure) |err| return err;
        }

        // Consume one panel in order, copying contiguous media rows in bulk.
        fn fill(self: *Prompt, session: *const Session, hidden: []f32) Error!void {
            const n = hidden.len / width;
            const p = @min(n, self.prefix.len);
            const m = @min((n - p) * width, self.media.len);
            const s = n - p - m / width;
            try fillTokens(session, self.prefix[0..p], hidden[0 .. p * width]);
            if (m != 0) @memcpy(hidden[p * width ..][0..m], self.media[0..m]);
            try fillTokens(session, self.suffix[0..s], hidden[p * width + m ..]);
            self.prefix = self.prefix[p..];
            self.media = self.media[m..];
            self.suffix = self.suffix[s..];
        }
    };

    fn prefillTiles(self: *Session, scratch: anytype, count: usize, prefix: []const u32, embeddings: []const f32, suffix: []const u32, logits_out: []f32) Error!void {
        const capacity = scratch.hidden.len / width;
        var prompt: Prompt = .{ .prefix = prefix, .media = embeddings, .suffix = suffix };
        var remaining = count;
        if (capacity == panel_size and self.exec.hexagonBackend().?.int8_prefill) {
            const plan = PairPlan.init(self.next_position, count);
            inline for (.{ panel_size, panel_size / 2 }) |n| {
                const runs = if (n == panel_size) plan.wide else @intFromBool(plan.narrow);
                for (0..runs) |_| {
                    const last_panel = try self.runPair(n, scratch, &prompt);
                    remaining -= 2 * n;
                    if (remaining == 0) return self.projectLast(last_panel, logits_out);
                }
            }
        }
        while (remaining != 0) {
            var timer = kernels.profile.Scope.begin(self.exec.profile);
            if (self.exec.cancel) |cancel| try cancel.check();
            const n: usize = @min(capacity, remaining);
            const hidden = scratch.hidden[0 .. n * width];
            try prompt.fill(self, hidden);
            timer.stage(.embedding);
            try self.runTile(scratch, hidden);
            remaining -= n;
            if (remaining == 0) try self.projectLast(hidden, logits_out);
        }
    }

    fn projectLast(self: *Session, hidden: []f32, logits_out: []f32) Error!void {
        var timer = kernels.profile.Scope.begin(self.exec.profile);
        // The last hidden row is dead after the vocabulary projection.
        // Normalize it in place instead of touching another scratch row.
        const last = hidden[hidden.len - width ..][0..width];
        try ops.rmsNorm(last, last, width, self.model.output_norm);
        timer.stage(.output_norm);
        try self.scratch.graph.batch.project(self.exec, 1, self.model.token_embd, last, logits_out);
    }

    fn checkExternal(self: *const Session, values: []const f32) Error!void {
        // Address checks only, including for read-only token and audio inputs.
        const buffer = @constCast(values);
        try disjoint(buffer, std.mem.asBytes(self));
        try disjoint(buffer, std.mem.sliceAsBytes(self.storage));
        try disjoint(buffer, std.mem.asBytes(self.scratch));
        if (self.panel) |panel| try disjoint(buffer, std.mem.asBytes(panel));
        try disjoint(buffer, std.mem.asBytes(self.model));
        try disjoint(buffer, self.model.file.mapping);
        if (self.model.prefill) |cache| try disjoint(buffer, cache.storage);
    }

    fn abortPrefill(self: *Session, logits_out: []f32) void {
        self.wipe(null);
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(logits_out));
    }

    fn runPair(self: *Session, comptime n: usize, panel: *Scratch(panel_size), prompt: *Prompt) Error![]f32 {
        // No single-panel values are live here. The caller consumes the last
        // hidden row (if needed) before reusing the allocation for another tile.
        comptime {
            std.debug.assert(@sizeOf(paired.Scratch(n)) <= @sizeOf(Scratch(panel_size)));
            std.debug.assert(@alignOf(paired.Scratch(n)) <= @alignOf(Scratch(panel_size)));
        }
        const s: *paired.Scratch(n) = @ptrCast(std.mem.asBytes(panel));
        var timer = kernels.profile.Scope.begin(self.exec.profile);
        for (&s.hidden) |*hidden| {
            if (self.exec.cancel) |cancel| try cancel.check();
            try prompt.fill(self, hidden);
            timer.stage(.embedding);
        }
        try paired.run(n, s, self.exec, self.model, &self.states, self.next_position, full_rope, sliding_rope);
        self.next_position += 2 * n;
        // Earlier outputs of the terminal convolution are dead.
        return s.hidden[1][(n - 1) * width ..];
    }

    fn runTile(self: *Session, s: anytype, hidden: []f32) Error!void {
        var timer = kernels.profile.Scope.begin(self.exec.profile);
        const n = hidden.len / width;
        const full = try self.model.full_schedule.precompute(self.next_position, s.full[0 .. n * pairs]);
        const sliding = try self.model.sliding_schedule.precompute(self.next_position, s.sliding[0 .. n * pairs]);
        timer.stage(.schedule);
        var lease: ?kernels.hexagon.TextPanel = null;
        if (self.exec.hexagonBackend()) |backend| {
            lease = try backend.beginText(n, self.exec.cancel);
            lease.?.pool = self.exec.pool;
            timer.stage(.batch_bind);
        }
        const panel = if (lease) |*p| p else null;
        defer if (panel) |p| p.end();
        for (&self.model.layers, &self.states, 0..) |*layer, *state, index| {
            const window = switch (layer.op) {
                .attention => |*a| a.window,
                .conv => null,
            };
            // The final convolution needs only the suffix retained by the
            // preceding attention. Position and KV still cover the whole tile.
            const active = if (panel) |p| hidden[hidden.len - p.n * width ..] else hidden;
            try s.graph.runTextLayer(self.exec, panel, active, &self.model.layers, index, state, if (window == null) full_rope else sliding_rope, if (window == null) full else sliding, window);
        }
        self.next_position += n;
    }
};
