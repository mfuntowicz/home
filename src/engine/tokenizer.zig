//! Single-owner LFM3-Omni text front end. Only initialization needs the source
//! bytes or a model allocator. ChatML, not the encoder, inserts the BOS marker.
const std = @import("std");
const zztok = @import("zztok");

pub const max_model_bytes = 18 * 1024 * 1024;
pub const max_prompt_bytes = 16 * 1024;
pub const max_tokens = 2048;
const max_tools_bytes = 8 * 1024;
const max_tools = 8;
const max_schema_depth = 8;

// The G0 tokenizer.json pin is also the source identity of a zztok image.
const source_sha256 = blk: {
    var digest: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&digest, "41927bd314d17d7d7fadb44e10cd0919f7b71528d7741596d8cbd15c6945ec44") catch
        @compileError("invalid tokenizer pin");
    break :blk digest;
};

pub const Error = zztok.compile.CompileError || zztok.image.LoadError || zztok.worker.EncodeError || zztok.decode.DecodeError || error{
    ModelTooLarge,
    ModelMismatch,
    InputTooLong,
    TooManyTokens,
    OutputTooSmall,
    InvalidPrompt,
    InvalidToolSchema,
};

pub const Tokenizer = struct {
    model: *zztok.Model,
    worker: zztok.Worker,

    /// Accept tokenizer.json or the compiled cache of that same source. The
    /// image header identifies the source, not the integrity of the cache;
    /// the caller must provision images from the immutable model store.
    pub fn init(allocator: std.mem.Allocator, bytes: []const u8) Error!Tokenizer {
        if (bytes.len > max_model_bytes) return error.ModelTooLarge;
        const model = if (std.mem.startsWith(u8, bytes, zztok.image.image_magic))
            try zztok.image.loadFromSliceMatching(allocator, bytes, .{
                .source_sha256 = source_sha256,
                .grammar = .lfm3_split_byte_level,
                .normalizer = .none,
                .ignore_merges = true,
            })
        else model: {
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
            if (!std.mem.eql(u8, &digest, &source_sha256)) return error.ModelMismatch;
            break :model try zztok.compile.compileFromJson(allocator, bytes);
        };
        errdefer model.deinit();
        if (model.grammar != .lfm3_split_byte_level or model.vocab_len != 124_893 or
            model.merge_len != 293_320 or model.added_len != 140) return error.ModelMismatch;
        for (model.added_by_id, 0..) |token, i| {
            if (token.id != model.vocab_len + i) return error.ModelMismatch;
        }
        return initWorker(model);
    }

    /// Takes ownership of the immutable model on success only.
    fn initWorker(model: *zztok.Model) Error!Tokenizer {
        var worker = zztok.Worker.init(model, .{
            .cache_bytes = 0,
            .bpe_kernel = .ranked,
            .pair_check = .reencode,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Unsupported,
        };
        errdefer worker.deinit();

        // The null normalizer never expands text. At worst each input byte
        // starts a split or emits one id. Added matches never overlap and the
        // matcher stores the shortest literal last.
        const allocator = model.allocator;
        try worker.splits.ensureTotalCapacityPrecise(allocator, max_prompt_bytes);
        if (model.added.len != 0) {
            const shortest = model.added[model.added.len - 1].content.len;
            try worker.added_events.ensureTotalCapacityPrecise(allocator, max_prompt_bytes / shortest);
        }
        // Ranked adaptive-tiny uses local arrays through 16 bytes, then the
        // flat heap: one node per byte and at most three candidate pairs/node.
        const bpe = &worker.bpe_scratch;
        for ([_]*std.ArrayList(u32){ &worker.ids_scratch, &bpe.previous, &bpe.next, &bpe.length, &bpe.id }) |list| {
            try list.ensureTotalCapacityPrecise(allocator, max_prompt_bytes);
        }
        try bpe.candidates.ensureTotalCapacityPrecise(allocator, 3 * max_prompt_bytes);
        return .{ .model = model, .worker = worker };
    }

    /// Call once after the last turn. The worker borrows the model, so
    /// release its scratch and matcher before destroying the model indexes.
    pub fn deinit(self: *Tokenizer) void {
        self.worker.deinit();
        self.model.deinit();
        self.* = undefined;
    }

    /// Cold-path cache export. The caller owns the returned bytes.
    pub fn serialize(self: *const Tokenizer, allocator: std.mem.Allocator) ![]u8 {
        return zztok.image.serialize(allocator, self.model, source_sha256);
    }

    /// add_special_tokens=false: recognize explicit markers, insert nothing.
    /// The ids borrow worker scratch until the next encode or deinit.
    pub fn encode(self: *Tokenizer, text: []const u8) Error![]const u32 {
        if (text.len > max_prompt_bytes) return error.InputTooLong;
        self.worker.ids_scratch.clearRetainingCapacity();
        zztok.encode.encodeAppendToScratch(&self.worker, text, true) catch |err| switch (err) {
            error.Utf8CannotEncodeSurrogateHalf, error.CodepointTooLarge => return error.InvalidUtf8,
            else => |other| return other,
        };
        const ids = self.worker.ids_scratch.items;
        if (ids.len > max_tokens) return error.TooManyTokens;
        return ids;
    }

    /// Decode a complete UTF-8 sequence without stripping any markers. For
    /// incomplete UTF-8 at a generation boundary, consume tokenBytes instead.
    pub fn decode(self: *const Tokenizer, ids: []const u32, buffer: []u8) Error![]const u8 {
        if (ids.len > max_tokens) return error.TooManyTokens;
        const bytes = switch (try zztok.decode.decodeSlice(self.model, ids, buffer)) {
            .ok => |n| buffer[0..n],
            .space_left => return error.OutputTooSmall,
        };
        if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidUtf8;
        return bytes;
    }

    /// Literal added tokens include both special markers and ordinary tool tags.
    pub fn tokenId(self: *const Tokenizer, literal: []const u8) ?u32 {
        for (self.model.added) |token| {
            if (std.mem.eql(u8, literal, token.content)) return token.id;
        }
        if (literal.len > self.model.max_piece_len) return null;
        return self.model.bytes_to_id.get(literal);
    }

    /// Raw piece borrowed from the model, including partial UTF-8 byte runs.
    pub fn tokenBytes(self: *const Tokenizer, id: u32) Error![]const u8 {
        if (id < self.model.vocab_len) return self.model.vocabString(id);
        return self.model.addedString(id) orelse error.InvalidId;
    }
};

pub const vision_start = "<|vision_start|>";
pub const vision_end = "<|vision_end|>";

pub const Prompt = struct {
    system: []const u8 = "",
    user: []const u8,
    /// A JSON array of function schemas, either bare or under `function`.
    tools_json: ?[]const u8 = null,
    /// Reserve one gap for projected LFM3-Omni audio rows before user text.
    audio: bool = false,
};

/// The one-turn, enable_thinking=false subset of the pinned chat template.
/// No template expressions or roles are evaluated from the input strings.
pub fn renderPrompt(buffer: []u8, prompt: Prompt) Error![]const u8 {
    if (prompt.system.len > max_prompt_bytes or prompt.user.len > max_prompt_bytes) return error.InputTooLong;
    for ([_][]const u8{ prompt.system, prompt.user }) |text| {
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidUtf8;
        if (hasPromptMarker(text)) return error.InvalidPrompt;
    }
    var writer = std.Io.Writer.fixed(buffer[0..@min(buffer.len, max_prompt_bytes)]);
    writePrompt(&writer, prompt) catch |err| switch (err) {
        error.WriteFailed => return error.OutputTooSmall,
        else => |other| return other,
    };
    return writer.buffered();
}

fn hasPromptMarker(text: []const u8) bool {
    // Reserve the added-token namespace, including the numbered image tiles.
    if (std.mem.find(u8, text, "<|")) |start| {
        if (std.mem.find(u8, text[start + 2 ..], "|>") != null) return true;
    }
    for ([_][]const u8{ "<image>", "<tools>", "</tools>", "<tool_response>", "</tool_response>" }) |marker| {
        if (std.mem.find(u8, text, marker) != null) return true;
    }
    return false;
}

fn writePrompt(w: *std.Io.Writer, prompt: Prompt) !void {
    try w.writeAll("<|startoftext|>");
    const has_system = prompt.system.len != 0;
    if (has_system) {
        try w.writeAll("<|im_start|>system\n");
        try w.writeAll(prompt.system);
    }
    const has_tools = if (prompt.tools_json) |json| try writeTools(w, json, has_system) else false;
    if (has_system or has_tools) try w.writeAll("<|im_end|>\n");
    try w.writeAll("<|im_start|>user\n");
    if (prompt.audio) try w.writeAll(vision_start ++ vision_end);
    try w.writeAll(prompt.user);
    try w.writeAll("<|im_end|>\n<|im_start|>assistant\n<think></think>");
}

fn deferred(tool: std.json.Value) error{InvalidToolSchema}!bool {
    const flag = tool.object.get("defer_loading") orelse return false;
    if (flag != .bool) return error.InvalidToolSchema;
    return flag.bool;
}

fn writeTools(w: *std.Io.Writer, json: []const u8, has_system: bool) !bool {
    if (json.len > max_tools_bytes) return error.InputTooLong;
    var scratch: [64 * 1024]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&scratch);
    const tools = std.json.parseFromSliceLeaky(std.json.Value, fixed.allocator(), json, .{
        .duplicate_field_behavior = .@"error",
        // Keep -0 distinct from -0.0 and preserve integers larger than i64.
        .parse_numbers = false,
    }) catch return error.InvalidToolSchema;
    if (tools != .array or tools.array.items.len > max_tools) return error.InvalidToolSchema;
    var names: [max_tools][]const u8 = undefined;
    var count: usize = 0;
    for (tools.array.items) |tool| {
        if (tool != .object) return error.InvalidToolSchema;
        const function = tool.object.get("function") orelse tool;
        if (function != .object) return error.InvalidToolSchema;
        if (try deferred(tool) or try deferred(function)) continue;
        const name = function.object.get("name") orelse return error.InvalidToolSchema;
        if (name != .string or name.string.len == 0 or name.string.len > 64) return error.InvalidToolSchema;
        for (name.string) |c| {
            if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-') return error.InvalidToolSchema;
        }
        if (function.object.get("parameters")) |parameters| {
            if (parameters != .object) return error.InvalidToolSchema;
        }
        for (names[0..count]) |other| {
            if (std.mem.eql(u8, name.string, other)) return error.InvalidToolSchema;
        }
        names[count] = name.string;
        if (count == 0) {
            try w.writeAll(if (has_system) "\n\n" else "<|im_start|>system\n");
            try w.writeAll("<tools>");
        }
        try w.writeByte('\n');
        try writeSchema(w, function, 0);
        count += 1;
    }
    if (count != 0) try w.writeAll("\n</tools>");
    return count != 0;
}

const SchemaError = std.Io.Writer.Error || error{InvalidToolSchema};

fn writeSchemaString(w: *std.Io.Writer, value: []const u8) SchemaError!void {
    if (hasPromptMarker(value)) return error.InvalidToolSchema;
    try std.json.Stringify.value(value, .{}, w);
}

fn writeSchemaNumber(w: *std.Io.Writer, raw: []const u8) SchemaError!void {
    // The JSON scanner already requires canonical integer syntax except for -0.
    if (std.mem.findAny(u8, raw, ".eE") == null)
        return w.writeAll(if (std.mem.eql(u8, raw, "-0")) "0" else raw);

    const value = std.fmt.parseFloat(f64, raw) catch return error.InvalidToolSchema;
    if (!std.math.isFinite(value)) return error.InvalidToolSchema;

    // Python uses shortest round-trip digits, fixed for exponents -4 through 15.
    const magnitude = @abs(value);
    if (magnitude == 0 or (magnitude >= 1e-4 and magnitude < 1e16)) {
        try w.print("{d}", .{value});
        if (@trunc(value) == value) try w.writeAll(".0");
        return;
    }

    // Zig emits e7 or e-7; Python always signs and pads the exponent.
    var buf: [std.fmt.float.bufferSize(.scientific, f64)]u8 = undefined;
    const text = std.fmt.float.render(&buf, value, .{ .mode = .scientific }) catch unreachable;
    const start = std.mem.findScalar(u8, text, 'e').? + 1;
    const negative = text[start] == '-';
    const digits = text[start + @intFromBool(negative) ..];
    try w.writeAll(text[0..start]);
    try w.writeByte(if (negative) '-' else '+');
    if (digits.len < 2) try w.writeByte('0');
    try w.writeAll(digits);
}

// Hugging Face's tojson preserves insertion order and uses ', ' and ': ' even
// inside nested parameter schemas. Remove defer_loading only at function level.
fn writeSchema(w: *std.Io.Writer, value: std.json.Value, depth: usize) SchemaError!void {
    if (depth > max_schema_depth) return error.InvalidToolSchema;
    switch (value) {
        .object => |object| {
            try w.writeByte('{');
            var it = object.iterator();
            var first = true;
            while (it.next()) |field| {
                const key = field.key_ptr.*;
                if (depth == 0 and std.mem.eql(u8, key, "defer_loading")) continue;
                if (!first) try w.writeAll(", ");
                first = false;
                try writeSchemaString(w, key);
                try w.writeAll(": ");
                try writeSchema(w, field.value_ptr.*, depth + 1);
            }
            try w.writeByte('}');
        },
        .array => |array| {
            try w.writeByte('[');
            for (array.items, 0..) |element, i| {
                if (i != 0) try w.writeAll(", ");
                try writeSchema(w, element, depth + 1);
            }
            try w.writeByte(']');
        },
        .string => |text| try writeSchemaString(w, text),
        .number_string => |raw| try writeSchemaNumber(w, raw),
        else => try std.json.Stringify.value(value, .{}, w),
    }
}

const testing = std.testing;

const test_tools_prompt = Prompt{
    .system = "Réponds en français.",
    .user = "Allume {{ ici }}.",
    .tools_json =
    \\[{"type":"function","function":{"name":"set_light","description":"Éclaire ici.","parameters":{"type":"object","required":["area","state"]}}},
    \\ {"name":"hidden","defer_loading":true},{"name":"ask","defer_loading":false}]
    ,
};

test "LFM3 ChatML renders strings and schemas exactly once, without interpreting template expressions" {
    var buffer: [1024]u8 = undefined;
    try testing.expectEqualStrings(
        \\<|startoftext|><|im_start|>system
        \\Réponds en français.
        \\
        \\<tools>
        \\{"name": "set_light", "description": "Éclaire ici.", "parameters": {"type": "object", "required": ["area", "state"]}}
        \\{"name": "ask"}
        \\</tools><|im_end|>
        \\<|im_start|>user
        \\Allume {{ ici }}.<|im_end|>
        \\<|im_start|>assistant
        \\<think></think>
    , try renderPrompt(&buffer, test_tools_prompt));
    try testing.expectEqualStrings("<|startoftext|><|im_start|>user\nIci ?<|im_end|>\n<|im_start|>assistant\n<think></think>", try renderPrompt(&buffer, .{ .user = "Ici ?", .tools_json = "[]" }));
}

test "LFM3 ChatML uses Python JSON integer, float and exponent spellings in nested tool schemas" {
    var buffer: [1024]u8 = undefined;
    const tools =
        \\[{"name":"read","parameters":{
        \\"enum":[-0,-0.00,-0e3,1.00,1e2,1.2300,18446744073709551616,9007199254740993.0,"1e2",true,false,null],
        \\"limits":[1E-004,-2.500E-005,1e-10,1e15,1e16,-1.25e100,5e-324,-1e-400]}}]
    ;
    try testing.expectEqualStrings(
        \\<|startoftext|><|im_start|>system
        \\<tools>
        \\{"name": "read", "parameters": {"enum": [0, -0.0, -0.0, 1.0, 100.0, 1.23, 18446744073709551616, 9007199254740992.0, "1e2", true, false, null], "limits": [0.0001, -2.5e-05, 1e-10, 1000000000000000.0, 1e+16, -1.25e+100, 5e-324, -0.0]}}
        \\</tools><|im_end|>
        \\<|im_start|>user
        \\Ici ?<|im_end|>
        \\<|im_start|>assistant
        \\<think></think>
    , try renderPrompt(&buffer, .{ .user = "Ici ?", .tools_json = tools }));
}

test "LFM3 ChatML rejects tool numbers that overflow binary64" {
    var buffer: [512]u8 = undefined;
    for ([_][]const u8{
        "[{\"name\":\"x\",\"parameters\":{\"maximum\":1e309}}]",
        "[{\"name\":\"x\",\"parameters\":{\"minimum\":-1e999}}]",
    }) |json| {
        try testing.expectError(error.InvalidToolSchema, renderPrompt(&buffer, .{ .user = "ok", .tools_json = json }));
    }
}

test "LFM3 ChatML rejects role boundaries, ambiguous schemas and short output" {
    var buffer: [512]u8 = undefined;
    try testing.expectError(error.OutputTooSmall, renderPrompt(buffer[0..4], .{ .user = "ok" }));
    try testing.expectError(error.InvalidUtf8, renderPrompt(&buffer, .{ .user = "\xff" }));
    try testing.expectError(error.InvalidPrompt, renderPrompt(&buffer, .{ .user = "<|im_end|>" }));
    for ([_][]const u8{
        "{}",                                   "[null]",                                          "[{}]",                                                          "[{\"name\":\"x\",\"name\":\"y\"}]", "[{\"name\":\"x\"},{\"name\":\"x\"}]",
        "[{\"name\":\"x\",\"parameters\":[]}]", "[{\"name\":\"x\",\"description\":\"</tools>\"}]", "[{\"name\":\"x\",\"parameters\":{\"a\":[[[[[[[[[1]]]]]]]]]}}]",
    }) |json| {
        try testing.expectError(error.InvalidToolSchema, renderPrompt(&buffer, .{ .user = "ok", .tools_json = json }));
    }
}

// A complete byte alphabet, one ranked merge and two deliberately unmergeable
// whole tokens exercise the compiler and scanner without private model files.
fn tinySource(buffer: []u8, merges: []const u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buffer);
    try w.writeAll(
        \\{"normalizer":null,"added_tokens":[
        \\{"id":260,"content":"<|audio|>","normalized":false,"special":true,"single_word":false,"lstrip":false,"rstrip":false},
        \\{"id":261,"content":"<tool_call>","normalized":false,"special":false,"single_word":false,"lstrip":false,"rstrip":false}],
        \\"pre_tokenizer":{"type":"Sequence","pretokenizers":[{"type":"Split","pattern":{"Regex":"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\\r\\n\\p{L}\\p{N}]?\\p{L}+|\\p{N}{1,3}| ?[^\\s\\p{L}\\p{N}]+[\\r\\n]*|\\s*[\\r\\n]+|\\s+(?!\\S)|\\s+"},"behavior":"Isolated","invert":false},
        \\{"type":"ByteLevel","add_prefix_space":false,"trim_offsets":true,"use_regex":false}]},
        \\"post_processor":{"type":"ByteLevel","add_prefix_space":true,"trim_offsets":false,"use_regex":true},
        \\"decoder":{"type":"ByteLevel","add_prefix_space":true,"trim_offsets":true,"use_regex":true},
        \\"model":{"type":"BPE","dropout":null,"unk_token":null,"continuing_subword_prefix":null,"end_of_word_suffix":null,
        \\"fuse_unk":false,"byte_fallback":false,"ignore_merges":true,"vocab":{
    );
    for (zztok.model.byte_to_unicode, 0..) |codepoint, id| {
        var encoded: [4]u8 = undefined;
        const n = try std.unicode.utf8Encode(codepoint, &encoded);
        try std.json.Stringify.value(encoded[0..n], .{}, &w);
        try w.print(":{d},", .{id});
    }
    try w.writeAll("\"ab\":256,\"abc\":257,\"123\":258,\"1234\":259},\"merges\":");
    try w.writeAll(merges);
    try w.writeAll("}}");
    return w.buffered();
}

test "LFM3 array-pair BPE, numeric splits, raw added tags and image reload" {
    const allocator = testing.allocator;
    var source_buffer: [8192]u8 = undefined;
    const source = try tinySource(&source_buffer, "[[\"a\",\"b\"]]");
    const model = try zztok.compile.compileFromJson(allocator, source);
    defer model.deinit();
    const image = try zztok.image.serialize(allocator, model, @splat(0));
    defer allocator.free(image);
    try testing.expectError(error.BadImage, Tokenizer.init(allocator, image));
    var tokenizer = load: {
        const loaded = try zztok.image.loadFromSliceMatching(allocator, image, .{ .grammar = .lfm3_split_byte_level });
        errdefer loaded.deinit();
        break :load try Tokenizer.initWorker(loaded);
    };
    defer tokenizer.deinit();
    const text = "abc1234<|audio|><tool_call>abx";
    const ids = try tokenizer.encode(text);
    try testing.expectEqualSlices(u32, &.{ 257, 258, '4', 260, 261, 256, 'x' }, ids);
    var buffer: [64]u8 = undefined;
    try testing.expectEqualStrings(text, try tokenizer.decode(ids, &buffer));
    try testing.expectError(error.OutputTooSmall, tokenizer.decode(ids, buffer[0..1]));
    try testing.expectEqual(@as(?u32, 260), tokenizer.tokenId("<|audio|>"));
    try testing.expectEqualStrings("<tool_call>", try tokenizer.tokenBytes(261));
    try testing.expectError(error.InvalidId, tokenizer.decode(&.{262}, &buffer));
    try testing.expectError(error.InvalidUtf8, tokenizer.encode("\xff"));
    try testing.expectEqualSlices(u32, &.{ 'e', 0xcc, 0x81 }, try tokenizer.encode("e\u{301}"));
    const oversized: [max_prompt_bytes + 1]u8 = @splat('z');
    try testing.expectError(error.InputTooLong, tokenizer.encode(&oversized));
    try testing.expectError(error.TooManyTokens, tokenizer.encode(oversized[0..max_prompt_bytes]));
    try testing.expectEqualSlices(u32, &.{}, try tokenizer.encode(""));
}

test "LFM3 fingerprint rejects legacy string merges, malformed pairs and changed post-processing" {
    const allocator = testing.allocator;
    var buffer: [8192]u8 = undefined;
    try testing.expectError(error.InvalidMerges, zztok.compile.compileFromJson(allocator, try tinySource(&buffer, "[\"a b\"]")));
    try testing.expectError(error.InvalidJson, zztok.compile.compileFromJson(allocator, try tinySource(&buffer, "[[\"a\",\"b\",\"c\"]]")));
    const source = try tinySource(&buffer, "[[\"a\",\"b\"]]");
    const offset = std.mem.find(u8, source, "\"trim_offsets\":false").? + "\"trim_offsets\":".len;
    @memcpy(buffer[offset..][0..5], "true ");
    try testing.expectError(error.UnsupportedPipeline, zztok.compile.compileFromJson(allocator, source));
}

test "LFM3 pinned JSON and compiled image match llama.cpp --no-bos goldens" {
    const path = testing.environ.getPosix("HOME_LFM3_TOKENIZER") orelse return error.SkipZigTest;
    const io = testing.io;
    const cwd = std.Io.Dir.cwd();
    const fixtures = try cwd.readFileAlloc(io, "tests/fixtures/lfm3-tokenizer-cases.json", testing.allocator, .limited(16 * 1024));
    defer testing.allocator.free(fixtures);
    const Case = struct { text: []const u8, ids: []const u32, decode: []const u8 };
    const Goldens = struct { cases: []const Case, chatml_tools_ids: []const u32 };
    const goldens = try std.json.parseFromSlice(Goldens, testing.allocator, fixtures, .{});
    defer goldens.deinit();
    var prompt_buffer: [512]u8 = undefined;
    const rendered = try renderPrompt(&prompt_buffer, test_tools_prompt);
    // The pinned JSON includes hundreds of thousands of small BPE strings.
    const allocator = std.heap.smp_allocator;
    const source = try cwd.readFileAlloc(io, path, allocator, .limited(max_model_bytes));
    defer allocator.free(source);
    var tokenizer = try Tokenizer.init(allocator, source);
    defer tokenizer.deinit();
    const image = try tokenizer.serialize(allocator);
    defer allocator.free(image);
    var reloaded = try Tokenizer.init(allocator, image);
    defer reloaded.deinit();
    for ([_]*Tokenizer{ &tokenizer, &reloaded }) |t| {
        var buffer: [512]u8 = undefined;
        for (goldens.value.cases) |case| {
            try testing.expectEqualSlices(u32, case.ids, try t.encode(case.text));
            try testing.expectEqualStrings(case.decode, try t.decode(case.ids, &buffer));
        }
        try testing.expectEqualSlices(u32, goldens.value.chatml_tools_ids, try t.encode(rendered));
        try testing.expectEqualStrings(rendered, try t.decode(goldens.value.chatml_tools_ids, &buffer));
        const markers = "<|startoftext|><|vision_start|><|audio|><|audio|><|vision_end|><|image|><|audio_out|><think></think>";
        const ids = try t.encode(markers);
        try testing.expectEqualSlices(u32, &.{ 124894, 125009, 125031, 125031, 125010, 125030, 125032, 124901, 124902 }, ids);
        try testing.expectEqualStrings(markers, try t.decode(ids, &buffer));
    }
}
