const std = @import("std");
const testing = std.testing;
const nano = @import("speech.zig").nano;

test "NeuTTS Nano rejects missing, empty and malformed model files" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectError(error.FileNotFound, nano.Model.init(testing.allocator, testing.io, tmp.dir));

    for ([_][]const u8{ "config.json", "tokenizer.json", "model.safetensors" }) |name|
        try tmp.dir.writeFile(testing.io, .{ .sub_path = name, .data = "" });
    try testing.expectError(error.FileMismatch, nano.Model.init(testing.allocator, testing.io, tmp.dir));

    try tmp.dir.writeFile(testing.io, .{ .sub_path = "config.json", .data = "{\"model_type\":\"llama\"}" });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "tokenizer.json", .data = "{\"model\":{\"type\":\"BPE\"}}" });
    // The safetensors header declares 64 bytes, but only two follow.
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "model.safetensors", .data = "\x40\x00\x00\x00\x00\x00\x00\x00{}" });
    try testing.expectError(error.FileMismatch, nano.Model.init(testing.allocator, testing.io, tmp.dir));
}

test "NeuTTS Nano rejects a same-size substitute configuration" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const body = "{\"model_type\":\"llama\"}";
    var config: [770]u8 = @splat(' ');
    @memcpy(config[0..body.len], body);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "config.json", .data = &config });
    try testing.expectError(error.FileMismatch, nano.Model.init(testing.allocator, testing.io, tmp.dir));
}

const reference = "bɔ̃ʒˈuʁ";
const text = "salˈy";
const codes = [_]u16{ 0, 65535 };
const context = 2048;
// French release tokenizer: one BOS, IPA including the combining tilde, then both code endpoints.
const prompt_ids = [_]u32{
    128000, 882,    25,     7316,   279,    1495,   311,    8982, 25,     128257,
    65,     193802, 194105, 193864, 194046, 84,     193847, 4371, 194046, 88,
    128258, 198,    78191,  25,     128260, 128262, 193797,
};

fn checkPrompt(model: *nano.Model) !void {
    var out: [context + prompt_ids.len]u32 = undefined;
    for ([_][]const u8{
        "b<|TEXT_PROMPT_END|>ɔ̃",
        "s<|SPEECH_GENERATION_END|>al",
        "s<|speech_0|>al",
        "b<|begin_of_text|>ɔ̃",
    }) |injected| {
        try testing.expectError(error.InvalidPrompt, model.prompt(injected, text, &codes, &out));
        try testing.expectError(error.InvalidPrompt, model.prompt(reference, injected, &codes, &out));
    }

    // Both inputs overflow the context even with ample caller storage.
    const too_many: [context + 1 - (prompt_ids.len - codes.len)]u16 = @splat(1);
    try testing.expectError(error.SequenceTooLong, model.prompt(reference, text, &too_many, &out));
    const long_ipa: [context][2]u8 = @splat("ʁ".*);
    try testing.expectError(error.SequenceTooLong, model.prompt(reference, std.mem.sliceAsBytes(&long_ipa), &codes, &out));

    const last = prompt_ids.len - 1;
    out[last] = std.math.maxInt(u32);
    try testing.expectError(error.OutputTooSmall, model.prompt(reference, text, &codes, out[0..last]));
    try testing.expectEqual(std.math.maxInt(u32), out[last]);
    const ids = try model.prompt(reference, text, &codes, out[0..prompt_ids.len]);
    try testing.expectEqualSlices(u32, &prompt_ids, ids);
}

// Independent FP32 forward passes on the French weights, starting with prompt_ids.
const greedy = [_]u16{ 52722, 52450, 64166, 19188 };

fn expectCodes(stream: *nano.Stream, expected: []const u16) !void {
    for (expected) |code| try testing.expectEqual(@as(?u16, code), try stream.next());
    try testing.expect(try stream.next() == null);
    try testing.expect(try stream.next() == null);
}

fn checkGreedy(model: *const nano.Model) !void {
    var ref_ipa = reference.*;
    var text_ipa = text.*;
    var ref_codes = codes;
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    const req: nano.Request = .{
        .reference_ipa = &ref_ipa,
        .text_ipa = &text_ipa,
        .codes = &ref_codes,
        .max_tokens = greedy.len,
        .seed = 42,
        .temperature = 0,
        .precision = .f32,
    };
    const stream = try nano.Stream.init(counter.allocator(), model, req);
    defer stream.deinit();
    // Neither prefill nor decoding may borrow the request buffers or allocate.
    @memset(&ref_ipa, 0);
    @memset(&text_ipa, 0);
    @memset(&ref_codes, 1);
    counter.fail_index = counter.alloc_index;
    try testing.expectEqual(@as(?u16, greedy[0]), try stream.next());
    var sampled = req;
    sampled.reference_ipa = reference;
    sampled.text_ipa = text;
    sampled.codes = &codes;
    sampled.temperature = 1;
    try testing.expectError(error.OutOfMemory, stream.restart(sampled));
    try expectCodes(stream, greedy[1..]);

    // Greedy replay must not need a fresh session or sampler allocation.
    sampled.temperature = 0;
    try stream.restart(sampled);
    try expectCodes(stream, &greedy);
}

fn q8Stream(model: *const nano.Model, ipa: []const u8, limit: usize) !*nano.Stream {
    return nano.Stream.init(testing.allocator, model, .{
        .reference_ipa = reference,
        .text_ipa = ipa,
        .codes = &codes,
        .max_tokens = limit,
        .seed = 42,
        .temperature = 0,
    });
}

fn checkReplay(model: *const nano.Model) !void {
    try testing.expectError(error.InvalidPrompt, q8Stream(model, "sal<|speech_1|>ˈy", 4));
    try testing.expectError(error.InvalidTokenLimit, q8Stream(model, text, 0));
    try testing.expectError(error.SequenceTooLong, q8Stream(model, text, context - prompt_ids.len + 1));
    try testing.expectError(error.SequenceTooLong, q8Stream(model, text, std.math.maxInt(usize)));

    var recorded: [4]u16 = undefined;
    for ([_]enum { record, cancel, replay }{ .record, .cancel, .replay }) |pass| {
        const stream = try q8Stream(model, text, recorded.len);
        defer stream.deinit();
        for (&recorded) |*saved| {
            const code = try stream.next() orelse return error.TruncatedSpeech;
            if (pass == .record) saved.* = code else try testing.expectEqual(saved.*, code);
            if (pass == .cancel) {
                stream.cancel();
                try testing.expectError(error.Cancelled, stream.cancellation().check());
                try testing.expectError(error.Cancelled, stream.next());
                break;
            }
        } else {
            try testing.expect(try stream.next() == null);
            try testing.expect(try stream.next() == null);
        }
    }
    try checkRestart(model, &recorded);
}

fn checkRestart(model: *const nano.Model, recorded: []const u16) !void {
    const longer = codes ++ [_]u16{ 1234, 5678 };
    var sampled: [3]u16 = undefined;
    var req: nano.Request = .{
        .reference_ipa = reference,
        .text_ipa = text,
        .codes = &longer,
        .max_tokens = sampled.len,
        .seed = 713,
        .top_k = 17,
    };
    {
        const fresh = try nano.Stream.init(testing.allocator, model, req);
        defer fresh.deinit();
        for (&sampled) |*code| code.* = try fresh.next() orelse return error.TruncatedSpeech;
    }

    var pool: @import("speech.zig").threadpool.Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    const stream = try q8Stream(model, reference, 2);
    defer stream.deinit();
    const other = try stream.next() orelse return error.TruncatedSpeech;
    stream.cancel();
    try testing.expectError(error.Cancelled, stream.next());

    // Replace the text and sampler, and consume all borrowed inputs before the first pull.
    req.pool = &pool;
    var ref_ipa = reference.*;
    var text_ipa = text.*;
    var ref_codes = longer;
    var borrowed = req;
    borrowed.reference_ipa = &ref_ipa;
    borrowed.text_ipa = &text_ipa;
    borrowed.codes = &ref_codes;
    try stream.restart(borrowed);
    @memset(&ref_ipa, 0);
    @memset(&text_ipa, 0);
    @memset(&ref_codes, 0);
    try stream.cancellation().check();

    // A late validation failure must not overwrite the pending prompt or a pending code.
    var invalid = req;
    invalid.text_ipa = reference;
    invalid.max_tokens = context;
    try testing.expectError(error.SequenceTooLong, stream.restart(invalid));
    try testing.expectEqual(@as(?u16, sampled[0]), try stream.next());
    try testing.expectError(error.SequenceTooLong, stream.restart(invalid));
    try expectCodes(stream, sampled[1..]);

    // Replay the identical prompt after decoding, then truncate inside its code suffix.
    try stream.restart(req);
    try expectCodes(stream, &sampled);
    const short: nano.Request = .{
        .reference_ipa = reference,
        .text_ipa = text,
        .codes = &codes,
        .max_tokens = recorded.len,
        .temperature = 0,
    };
    try stream.restart(short);
    try expectCodes(stream, recorded);

    // Repeated unpulled requests cannot make their changed text a committed prefix.
    var changed = short;
    changed.text_ipa = reference;
    changed.max_tokens = 1;
    try stream.restart(changed);
    stream.cancel();
    try testing.expectError(error.Cancelled, stream.next());
    try stream.restart(changed);
    try stream.restart(changed);
    try expectCodes(stream, &.{other});

    try stream.restart(short);
    try testing.expectEqual(@as(?u16, recorded[0]), try stream.next());
    var fp32 = short;
    fp32.precision = .f32;
    fp32.max_tokens = greedy.len;
    try stream.restart(fp32);
    try expectCodes(stream, &greedy);
}

fn cancelBeforePrefill(a: std.mem.Allocator, model: *const nano.Model) !void {
    const stream = try nano.Stream.init(a, model, .{
        .reference_ipa = reference,
        .text_ipa = text,
        .codes = &codes,
    });
    defer stream.deinit();
    stream.cancel();
    try testing.expectError(error.Cancelled, stream.next());
}

test "NeuTTS Nano French prompt and greedy goldens, Q8 cancellation and bounded replay" {
    const path = testing.environ.getPosix("HOME_NEUTTS_NANO") orelse return error.SkipZigTest;
    const dir = try std.Io.Dir.cwd().openDir(testing.io, path, .{});
    defer dir.close(testing.io);
    // As with the Omni tokenizer, avoid per-string debug allocations for the full BPE vocabulary.
    var model = try nano.Model.init(std.heap.smp_allocator, testing.io, dir);
    defer model.deinit();
    try checkPrompt(&model);
    try testing.checkAllAllocationFailures(testing.allocator, cancelBeforePrefill, .{&model});
    try checkGreedy(&model);
    try checkReplay(&model);
}
