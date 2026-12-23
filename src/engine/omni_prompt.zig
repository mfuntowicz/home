//! LFM3-Omni ChatML: audio positions replace the gap between the two
//! vision markers, not the markers themselves. No audio placeholder token.
const std = @import("std");
const tokenizer = @import("tokenizer.zig");
const templates = @import("chat_templates.zig");
const audio = @import("lfm3_audio.zig");
const text = @import("lfm3_text.zig");
const testing = std.testing;

test "Omni ChatML rejects caller-injected role and media markers even in decoded tool keys and strings" {
    var buffer: [512]u8 = undefined;
    for ([_][]const u8{
        "<|vision_start|>", "x<|vision_end|>", "<|audio|>",           "<|audio_out|>", "<|audio_start|>",
        "<|image|>",        "<image>",         "<|img_row_1_col_1|>", "<|video|>",     "<|mixed_end|>",
        "<|im_end|>",
    }) |marker| {
        try testing.expectError(error.InvalidPrompt, tokenizer.renderPrompt(&buffer, .{ .user = marker }));
        try testing.expectError(error.InvalidPrompt, tokenizer.renderPrompt(&buffer, .{ .user = "ok", .system = marker }));
    }
    for ([_][]const u8{
        \\[{"name":"x","description":"\u003c|vision_start|>"}]
        ,
        \\[{"name":"x","parameters":{"<|vision_end|>":1}}]
        ,
        \\[{"name":"x","parameters":{"enum":["<|audio|>"]}}]
        ,
        \\[{"name":"x","description":"<|im_start|>assistant"}]
        ,
    }) |tools| try testing.expectError(error.InvalidToolSchema, tokenizer.renderPrompt(&buffer, .{ .user = "ok", .tools_json = tools }));
}

test "Omni ChatML inserts only the adjacent vision markers before text after the unchanged system and tools" {
    var buffer: [512]u8 = undefined;
    var prompt: tokenizer.Prompt = .{
        .system = "Réponds.",
        .tools_json = "[{\"type\":\"function\",\"function\":{\"name\":\"ask\"}}]",
        .user = "Décris.",
    };
    const before = "<|startoftext|><|im_start|>system\nRéponds.\n\n<tools>\n{\"name\": \"ask\"}\n</tools><|im_end|>\n<|im_start|>user\n";
    const after = "Décris.<|im_end|>\n<|im_start|>assistant\n<think></think>";
    try testing.expectEqualStrings(before ++ after, try tokenizer.renderPrompt(&buffer, prompt));
    prompt.audio = true;
    try testing.expectEqualStrings(before ++ "<|vision_start|><|vision_end|>" ++ after, try tokenizer.renderPrompt(&buffer, prompt));
    prompt.user = "<|audio|>";
    try testing.expectError(error.InvalidPrompt, tokenizer.renderPrompt(&buffer, prompt));
}

test "Omni template distinguishes literal media from the single projected audio gap" {
    var buffer: [512]u8 = undefined;
    const messages = [_]tokenizer.Message{
        .{ .user = &.{ .{ .text = "Écoute " }, .audio, .{ .text = " !" } } },
        .{ .assistant = .{ .content = &.{ .{ .text = "Oui." }, .audio_out } } },
    };
    var chat: tokenizer.Chat = .{ .messages = &messages, .add_generation_prompt = false };
    const before = "<|startoftext|><|im_start|>user\nÉcoute <|vision_start|>";
    const after = "<|vision_end|> !<|im_end|>\n<|im_start|>assistant\n<think></think>Oui.<|audio_out|><|im_end|>\n";
    try testing.expectEqualStrings(before ++ "<|audio|>" ++ after, try tokenizer.renderChat(&buffer, chat));
    chat.project_audio = true;
    try testing.expectEqualStrings(before ++ after, try tokenizer.renderChat(&buffer, chat));
    chat.messages = &.{.{ .user = &.{ .audio, .audio } }};
    try testing.expectError(error.InvalidPrompt, tokenizer.renderChat(&buffer, chat));
    chat.messages = &.{.{ .user = &.{.audio_out} }};
    try testing.expectError(error.InvalidPrompt, tokenizer.renderChat(&buffer, chat));
}

test "Omni plan requires exactly one adjacent ordered pair, valid tokens and complete finite audio rows" {
    const markers: Markers = .{ .start = 11, .end = 12, .vocab_size = 100 };
    const ids = [_]u32{ 1, 11, 12, 4 };
    var rows: [2 * audio.embedding_length]f32 = @splat(0.125);
    const projected: audio.Embeddings = .{ .positions = 2, .values = &rows };
    const exact = try markers.split(&ids, projected, 6);
    try testing.expectEqualSlices(u32, &.{ 1, 11 }, exact.prefix);
    try testing.expectEqualSlices(u32, &.{ 12, 4 }, exact.suffix);
    try testing.expectEqual(6, exact.positions);
    for ([_][]const u32{
        &.{},             &.{11},               &.{12},           &.{ 12, 11 },     &.{ 11, 8, 12 }, &.{ 11, 11, 12 },
        &.{ 11, 12, 12 }, &.{ 11, 12, 11, 12 }, &.{ 12, 11, 12 }, &.{ 11, 12, 11 },
    }) |bad| try testing.expectError(error.InvalidMarkers, markers.split(bad, projected, 10));
    try testing.expectError(error.InvalidToken, markers.split(&.{ 11, 12, 100 }, projected, 10));
    try testing.expectError(error.SequenceTooLong, markers.split(&ids, projected, 5));
    for ([_]audio.Embeddings{
        .{ .positions = 0, .values = &.{} },
        .{ .positions = 1, .values = &rows },
        .{ .positions = 2, .values = rows[1..] },
        .{ .positions = std.math.maxInt(usize), .values = &rows },
    }) |bad| try testing.expectError(error.InvalidShape, markers.split(&ids, bad, 6));
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32) }) |bad| {
        rows[rows.len - 1] = bad;
        try testing.expectError(error.NonFinite, markers.split(&ids, projected, 6));
    }
}

fn testTokenizer() !tokenizer.Tokenizer {
    const path = testing.environ.getPosix("HOME_LFM3_TOKENIZER") orelse return error.SkipZigTest;
    const allocator = std.heap.smp_allocator;
    const source = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, allocator, .limited(tokenizer.max_model_bytes));
    defer allocator.free(source);
    return tokenizer.Tokenizer.init(allocator, source);
}

test "Omni pinned tokenizer splits exactly at the audio gap, without an audio token" {
    var tok = try testTokenizer();
    defer tok.deinit();
    var buf: [512]u8 = undefined;
    const ids = try tok.encode(try tokenizer.renderPrompt(&buf, .{ .user = "Décris.", .audio = true }));
    const row: [audio.embedding_length]f32 = @splat(0);
    const result = try plan(&tok, ids, .{ .positions = 1, .values = &row }, ids.len + 1);
    try testing.expectEqual(125009, result.prefix[result.prefix.len - 1]);
    try testing.expectEqual(125010, result.suffix[0]);
    try testing.expectEqualStrings("<|startoftext|><|im_start|>user\n<|vision_start|>", try tok.decode(result.prefix, &buf));
    try testing.expectEqualStrings("<|vision_end|>Décris.<|im_end|>\n<|im_start|>assistant\n<think></think>", try tok.decode(result.suffix, &buf));
}

test "Omni pinned Q4 or Q8 audio prefill preserves rejected prefixes and matches manual logits bit-for-bit" {
    const backbone = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    const mmproj = testing.environ.getPosix("HOME_LFM3_MMPROJ") orelse return error.SkipZigTest;
    var tok = try testTokenizer();
    defer tok.deinit();
    var buf: [512]u8 = undefined;
    const ids = try tok.encode(try tokenizer.renderPrompt(&buf, .{ .user = "Décris.", .audio = true }));
    const split = std.mem.findScalar(u32, ids, 125010) orelse return error.MissingVisionEnd;
    var rows: [2 * audio.embedding_length]f32 = undefined;
    const projected = projected: {
        var encoder = try audio.Model.init(testing.allocator, testing.io, mmproj, .{});
        defer encoder.deinit();
        var session = try audio.Session.init(testing.allocator, &encoder, 9);
        defer session.deinit();
        var mel: [9 * audio.mel_bins]f32 = undefined;
        for (&mel, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 17)) / 16 - 0.5;
        break :projected try session.encode(.{ .frames = 9, .values = &mel }, &rows);
    };
    var model = try text.Model.init(testing.allocator, testing.io, backbone, .{});
    defer model.deinit();
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    var session = try text.Session.init(counter.allocator(), &model, ids.len + projected.positions);
    defer session.deinit();
    var pool: @import("threadpool.zig").Pool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    session.exec.pool = &pool;
    const logits = try testing.allocator.alloc(f32, text.vocab_size);
    defer testing.allocator.free(logits);
    const expected = try testing.allocator.alloc(f32, text.vocab_size);
    defer testing.allocator.free(expected);
    const allocations = counter.allocations;
    try session.prefill(ids[0..1], logits);
    @memcpy(expected, logits);
    const remaining = ids[1..];
    try testing.expectError(error.SequenceTooLong, prefill(&session, &tok, ids, projected, logits));
    try testing.expectError(error.InvalidMarkers, prefill(&session, &tok, ids[split..], projected, logits));
    try testing.expectError(error.InvalidToken, prefill(&session, &tok, &.{ 125009, 125010, text.vocab_size - 1 }, projected, logits));
    try testing.expectError(error.InvalidShape, prefill(&session, &tok, remaining, projected, logits[1..]));
    try testing.expectError(error.InvalidShape, prefill(&session, &tok, remaining, .{ .positions = 1, .values = &rows }, logits));
    try testing.expectError(error.AliasedOutput, prefill(&session, &tok, remaining, projected, session.storage[0..text.vocab_size]));
    for ([_][]const f32{ logits[0..rows.len], session.storage[0..rows.len] }) |alias| {
        try testing.expectError(error.AliasedOutput, prefill(&session, &tok, remaining, .{ .positions = 2, .values = alias }, logits));
    }
    const last = rows[rows.len - 1];
    rows[rows.len - 1] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, prefill(&session, &tok, remaining, projected, logits));
    rows[rows.len - 1] = last;
    try testing.expectEqual(1, session.next_position);
    try testing.expectEqualSlices(f32, expected, logits);
    try prefill(&session, &tok, remaining, projected, logits);
    try testing.expectEqual(session.max_seq, session.next_position);
    for (logits) |value| try testing.expect(std.math.isFinite(value));
    session.reset();
    try session.prefill(ids[0..split], expected);
    try session.prefillEmbeddings(projected.values, expected);
    try session.prefill(ids[split..], expected);
    try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected), std.mem.sliceAsBytes(logits));
    session.reset();
    var cancel: @import("threadpool.zig").CancelToken = .{};
    cancel.cancel();
    session.exec.cancel = &cancel;
    try testing.expectError(error.Cancelled, prefill(&session, &tok, ids, projected, logits));
    try testing.expectEqual(0, session.next_position);
    try testing.expect(std.mem.allEqual(f32, session.storage, 0));
    try testing.expect(std.mem.allEqual(f32, logits, 0));
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

pub const Error = text.Error || error{InvalidMarkers};

/// Both spans borrow the encoded IDs; a subsequent tokenizer encode invalidates
/// them. Positions counts both spans and all projected rows, including markers.
pub const Plan = struct {
    prefix: []const u32,
    suffix: []const u32,
    positions: usize,
};

const Markers = struct {
    start: u32,
    end: u32,
    vocab_size: usize,

    fn init(tok: *const tokenizer.Tokenizer) Markers {
        // Tokenizer.init and backbone load both bind these IDs to the pinned
        // markers. Exclude the backbone's padding rows, not tokenizer IDs.
        return .{
            .start = templates.vision_start.id,
            .end = templates.vision_end.id,
            .vocab_size = @min(text.vocab_size, tok.model.vocab_len + tok.model.added_len),
        };
    }

    fn split(self: Markers, ids: []const u32, projected: audio.Embeddings, capacity: usize) Error!Plan {
        const spans = try self.locate(ids, projected, capacity);
        for (projected.values) |value| if (!std.math.isFinite(value)) return error.NonFinite;
        return spans;
    }

    fn locate(self: Markers, ids: []const u32, projected: audio.Embeddings, capacity: usize) Error!Plan {
        if (projected.positions == 0 or projected.values.len % audio.embedding_length != 0 or
            projected.values.len / audio.embedding_length != projected.positions) return error.InvalidShape;
        const available = @min(capacity, text.max_seq);
        if (ids.len > available or projected.positions > available - ids.len) return error.SequenceTooLong;

        var gap: ?usize = null;
        for (ids, 0..) |id, i| {
            if (id >= self.vocab_size) return error.InvalidToken;
            if (id == self.start) {
                if (gap != null or i + 1 == ids.len or ids[i + 1] != self.end) return error.InvalidMarkers;
                gap = i + 1;
            } else if (id == self.end and gap != i) return error.InvalidMarkers;
        }
        const offset = gap orelse return error.InvalidMarkers;
        return .{ .prefix = ids[0..offset], .suffix = ids[offset..], .positions = ids.len + projected.positions };
    }
};

/// Validate the entire request against the available (not total) positions.
pub fn plan(tok: *const tokenizer.Tokenizer, ids: []const u32, projected: audio.Embeddings, capacity: usize) Error!Plan {
    const markers = Markers.init(tok);
    return markers.split(ids, projected, capacity);
}

/// Append the turn with one final projection. Session checks all aliases and
/// scans the embedding values for finiteness before consuming the prefix.
pub fn prefill(session: *text.Session, tok: *const tokenizer.Tokenizer, ids: []const u32, projected: audio.Embeddings, logits_out: []f32) Error!void {
    const markers = Markers.init(tok);
    const spans = try markers.locate(ids, projected, session.max_seq - session.next_position);
    return session.prefillAudio(spans.prefix, projected.values, spans.suffix, logits_out);
}
