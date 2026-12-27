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
const ops = @import("ops.zig");
const quant = @import("quant.zig");
const hmx_prefill = @import("hmx_prefill.zig");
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

test "LFM3 HMX panels avoid a short final projection across split boundaries" {
    for ([_]struct { count: usize, lengths: []const usize }{
        .{ .count = 128, .lengths = &.{128} },
        .{ .count = 129, .lengths = &.{129} },
        .{ .count = 512, .lengths = &.{512} },
        .{ .count = 513, .lengths = &.{ 384, 129 } },
        .{ .count = 639, .lengths = &.{ 384, 255 } },
        .{ .count = 640, .lengths = &.{ 512, 128 } },
        .{ .count = 1024, .lengths = &.{ 512, 512 } },
        .{ .count = 1025, .lengths = &.{ 512, 384, 129 } },
        .{ .count = 1664, .lengths = &.{ 512, 512, 512, 128 } },
    }) |case| {
        var remaining = case.count;
        for (case.lengths) |expected| {
            const n = panelLength(panel_size, remaining);
            try testing.expectEqual(expected, n);
            try testing.expect(n >= kernels.hmx_min_tokens);
            remaining -= n;
        }
        try testing.expectEqual(0, remaining);
    }
    try testing.expectEqual(tile_size, panelLength(tile_size, tile_size + 1));
    try testing.expectEqual(1, panelLength(tile_size, 1));
}

test "LFM3 HMX panel rejects aliases and wipes the turn on an unavailable backend" {
    if (testing.environ.getPosix("HOME_TEST_HMX_ENGINE") == null) return error.SkipZigTest;
    const path = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    const allocator = testing.allocator;
    var model = try Model.init(allocator, testing.io, path, .{});
    defer model.deinit();
    try model.enableHmxW8(allocator);
    var session = try Session.init(allocator, &model, panel_size);
    defer session.deinit();
    var backend: kernels.hmx.Backend = .{};
    session.exec.hmx_backend = &backend;
    const logits = try allocator.alloc(f32, vocab_size);
    defer allocator.free(logits);
    const tokens: [panel_size]u32 = @splat(124894);
    try testing.expect(session.panel != null);
    const panel = session.panel.?;
    @memset(std.mem.asBytes(panel), 0xaa);
    session.reset();
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(panel), 0));

    try session.prefill(tokens[0..1], logits);
    try testing.expectError(error.AliasedOutput, session.prefill(tokens[1..], panel.hidden[0..vocab_size]));
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(panel.hidden[0..width], logits));
    const cached = floats(model.hmx.?.storage[0 .. width * @sizeOf(f32)]);
    try testing.expectError(error.AliasedOutput, session.prefillEmbeddings(cached, logits));
    try testing.expectEqual(1, session.next_position);
    try testing.expectError(error.Unavailable, session.prefill(tokens[1..], logits));
    try testing.expectEqual(0, session.next_position);
    try testing.expect(std.mem.allEqual(f32, session.storage, 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.scratch), 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(panel), 0));
    try testing.expect(std.mem.allEqual(f32, logits, 0));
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
    hmx_w8: ?[]const u8 = null,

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

// One immutable allocation shared by all sessions. Only validated block
// projections participate: never expand the tied vocabulary or fixed tensors.
const PrefillCache = ProjectionCache(quant.Prefill, "prefill_blocks", 64);
const HmxCache = ProjectionCache(hmx_prefill, "hmx_w8", 128);
const projections_per_tile = 5 * spec.conv_count + 8 * spec.attention_count;

fn ProjectionCache(comptime Layout: type, comptime field: []const u8, comptime alignment: usize) type {
    return struct {
        allocator: Allocator,
        storage: []align(alignment) const u8,

        fn init(allocator: Allocator, layers: *[block_count]Layer) Error!@This() {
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
                if (Layout == hmx_prefill and matrix.dtype != buffer[0].dtype) return error.TensorMismatch;
                total = try std.math.add(usize, total, try Layout.byteLen(matrix.dtype, matrix.columns, matrix.data.len));
            }
            const storage = try allocator.alignedAlloc(u8, .fromByteUnits(alignment), total);
            errdefer {
                for (matrices.items) |matrix| @field(matrix, field) = null;
                allocator.free(storage);
            }
            var remaining: []u8 = storage;
            for (matrices.items) |matrix| {
                const len = try Layout.byteLen(matrix.dtype, matrix.columns, matrix.data.len);
                try Layout.pack(matrix.dtype, matrix.columns, matrix.data, remaining[0..len]);
                @field(matrix, field) = remaining[0..len];
                remaining = remaining[len..];
            }
            return .{ .allocator = allocator, .storage = storage };
        }
    };
}

pub const Model = struct {
    file: gguf.Model,
    config: Config,
    token_embd: Matrix,
    output_norm: []const f32,
    layers: [block_count]Layer,
    full_schedule: FullSchedule,
    sliding_schedule: SlidingSchedule,
    prefill: ?PrefillCache = null,
    hmx: ?HmxCache = null,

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
        model.prefill = if (quant.has_dotprod and (loader.dtype == .Q4_0 or loader.dtype == .Q8_0))
            try PrefillCache.init(allocator, &model.layers)
        else
            null;
        model.hmx = null;
        return model;
    }

    /// Opt in before creating sessions. The original weights and CPU cache
    /// remain available for short prompts, decode and the tied vocabulary.
    pub fn enableHmxW8(self: *Model, allocator: Allocator) Error!void {
        if (self.hmx == null) self.hmx = try HmxCache.init(allocator, &self.layers);
    }

    pub fn hmxPackedBytes(self: *const Model) usize {
        return if (self.hmx) |cache| cache.storage.len else 0;
    }

    pub fn deinit(self: *Model) void {
        if (self.hmx) |cache| cache.allocator.free(cache.storage);
        if (self.prefill) |cache| cache.allocator.free(cache.storage);
        self.file.deinit();
        self.* = undefined;
    }
};

const State = union(enum) { conv: ops.ShortConv, attention: ops.KVCache };

// Bound scratch independently of context length. The tile spans ordinary
// short prompts; longer turns carry exactly the same KV and bx state across it.
const tile_size = 16;
// Eight native 64-token tiles amortize staging with bounded session scratch
// (~69 MiB), independent of the prompt length and only for opted-in models.
const panel_size = 512;

fn panelLength(capacity: usize, remaining: usize) usize {
    // Keep a full HMX-eligible final panel rather than forcing a short
    // remainder into the dense CPU path of the large scratch.
    if (capacity == panel_size and remaining > capacity and remaining - capacity < kernels.hmx_min_tokens)
        return capacity - kernels.hmx_min_tokens;
    return @min(capacity, remaining);
}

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
        if (model.hmx != null and capacity >= kernels.hmx_min_tokens)
            session.panel = try allocator.create(Scratch(panel_size));
        return session;
    }

    pub fn deinit(self: *Session) void {
        self.reset();
        if (self.panel) |panel| self.allocator.destroy(panel);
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
        if (self.panel) |panel| std.crypto.secureZero(u8, std.mem.asBytes(panel));
        self.next_position = 0;
    }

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

    fn prefillPanel(self: *const Session, count: usize) ?*Scratch(panel_size) {
        if (self.exec.model_precision == .native and self.exec.hmx_backend != null and count >= kernels.hmx_min_tokens)
            return self.panel;
        return null;
    }

    /// For a valid prefill, panelLength redistributes a short tail without
    /// changing the tile count. Only the final tile projects the vocabulary.
    pub fn prefillProjectionCount(self: *const Session, count: usize) usize {
        const capacity: usize = if (self.prefillPanel(count) != null) panel_size else tile_size;
        return ((count + capacity - 1) / capacity) * projections_per_tile + 1;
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
        if (self.prefillPanel(count)) |panel| return self.prefillTiles(panel, count, prefix, embeddings, suffix, logits_out);
        return self.prefillTiles(self.scratch, count, prefix, embeddings, suffix, logits_out);
    }

    fn prefillTiles(self: *Session, scratch: anytype, count: usize, prefix: []const u32, embeddings: []const f32, suffix: []const u32, logits_out: []f32) Error!void {
        const capacity = scratch.hidden.len / width;
        var before = prefix;
        var media = embeddings;
        var after = suffix;
        var remaining = count;
        while (remaining != 0) {
            var timer = kernels.profile.Scope.begin(self.exec.profile);
            if (self.exec.cancel) |cancel| try cancel.check();
            const n = panelLength(capacity, remaining);
            const hidden = scratch.hidden[0 .. n * width];
            // Split once per tile. Consecutive audio rows are one bulk copy.
            const p = @min(n, before.len);
            const m = @min((n - p) * width, media.len);
            const s = n - p - m / width;
            for (before[0..p], 0..) |id, i| try self.model.token_embd.embed(id, hidden[i * width ..][0..width]);
            if (m != 0) @memcpy(hidden[p * width ..][0..m], media[0..m]);
            for (after[0..s], n - s..) |id, i| try self.model.token_embd.embed(id, hidden[i * width ..][0..width]);
            before = before[p..];
            media = media[m..];
            after = after[s..];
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
        if (self.model.hmx) |cache| try disjoint(buffer, cache.storage);
    }

    fn abortPrefill(self: *Session, logits_out: []f32) void {
        self.reset();
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(logits_out));
    }

    fn runTile(self: *Session, s: anytype, hidden: []f32) Error!void {
        var timer = kernels.profile.Scope.begin(self.exec.profile);
        const n = hidden.len / width;
        const full = try self.model.full_schedule.precompute(self.next_position, s.full[0 .. n * pairs]);
        const sliding = try self.model.sliding_schedule.precompute(self.next_position, s.sliding[0 .. n * pairs]);
        timer.stage(.schedule);
        for (&self.model.layers, &self.states) |*layer, *state| {
            const window = switch (layer.op) {
                .attention => |*a| a.window,
                .conv => null,
            };
            try s.graph.runLayer(self.exec, hidden, layer, state, if (window == null) full_rope else sliding_rope, if (window == null) full else sliding, window);
        }
        self.next_position += n;
    }
};
