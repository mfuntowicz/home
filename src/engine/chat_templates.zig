//! LiquidAI/LFM3-Omni-2B-GGUF (LFM Open License v1.0), both Q4_0 and Q8_0.
//! The base HF chat_template.jinja pinned by G0 (13,847 bytes, 9afb22cf…)
//! moves the generation boundary around thinking. It is not the GGUF template
//! and must not be used as a fallback. No Jinja is evaluated at runtime.
const std = @import("std");
const gguf = @import("gguf.zig");

pub const gguf_revision = "d508b88f08a5b4286f2d2805a6a8d69a0ff44c72";
pub const tokenizer_sha256 = digest("41927bd314d17d7d7fadb44e10cd0919f7b71528d7741596d8cbd15c6945ec44");

pub const Id = enum { chat, tts };

pub const Template = struct {
    id: Id,
    key: []const u8,
    source: []const u8,
    size_bytes: usize,
    sha256: [32]u8,
    required_markers: []const []const u8,

    /// Select static rendering fragments from the verified source, never
    /// from a runtime model, environment variable or user-supplied string.
    pub fn literal(comptime self: *const Template, comptime bytes: []const u8) []const u8 {
        return comptime blk: {
            @setEvalBranchQuota(200_000);
            const offset = std.mem.find(u8, self.source, bytes) orelse
                @compileError(self.key ++ " is missing " ++ bytes);
            break :blk self.source[offset..][0..bytes.len];
        };
    }
};

pub const registry = [_]Template{
    .{
        .id = .chat,
        .key = "tokenizer.chat_template",
        .source = @embedFile("templates/lfm3_omni_chat.jinja"),
        .size_bytes = 13_513,
        .sha256 = digest("ea74cc1d14319ed436dc0f37632893004d436913113e7605267f2b01694d65e4"),
        .required_markers = &.{
            "bos_token",                               "preserve_thinking",     "enable_thinking", "add_generation_prompt",
            "<|im_start|>system",                      "<|im_start|>assistant", "<|im_end|>",      "<think></think>",
            "<|vision_start|><|audio|><|vision_end|>", "<|audio_out|>",         "<tools>",         "<tool_call>",
            "<function=",                              "<parameter=",           "<tool_response>",
        },
    },
    .{
        .id = .tts,
        .key = "tokenizer.chat_template.tts",
        .source = @embedFile("templates/lfm3_omni_tts.jinja"),
        .size_bytes = 890,
        .sha256 = digest("2c01af755a6847ece59ebecc607490bce51c185b7fb5a12191cf21a7218e4017"),
        .required_markers = &.{
            "bos_token",        "language",   "voice",                 "<|im_start|>system",             "Perform TTS in ",
            "<|im_start|>user", "<|im_end|>", "<|im_start|>assistant", "<think></think><|audio_start|>",
        },
    },
};

pub fn get(id: Id) *const Template {
    return &registry[@backingInt(id)];
}

fn digest(comptime hex: *const [64]u8) [32]u8 {
    var result: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&result, hex) catch @compileError("invalid template or tokenizer pin");
    return result;
}

comptime {
    @setEvalBranchQuota(5_000_000);
    if (registry.len != @typeInfo(Id).@"enum".field_names.len) @compileError("incomplete template registry");
    for (&registry, 0..) |entry, i| {
        if (@backingInt(entry.id) != i) @compileError("misordered or duplicate template id");
        if (entry.source.len != entry.size_bytes) @compileError(entry.key ++ " size mismatch");
        var hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(entry.source, &hash, .{});
        if (!std.mem.eql(u8, &hash, &entry.sha256)) @compileError(entry.key ++ " SHA-256 mismatch");
        for (entry.required_markers) |marker| _ = entry.literal(marker);
    }
}

pub const Token = struct { id: u32, text: []const u8 };
pub const bos: Token = .{ .id = 124894, .text = "<|startoftext|>" };
pub const vision_start: Token = .{ .id = 125009, .text = get(.chat).literal("<|vision_start|>") };
pub const vision_end: Token = .{ .id = 125010, .text = get(.chat).literal("<|vision_end|>") };
pub const required_tokens = [_]Token{
    bos,
    .{ .id = 124899, .text = "<|im_start|>" },
    .{ .id = 124900, .text = "<|im_end|>" },
    .{ .id = 124901, .text = "<think>" },
    .{ .id = 124902, .text = "</think>" },
    vision_start,
    vision_end,
    .{ .id = 125012, .text = "<|audio_start|>" },
    .{ .id = 125017, .text = "<tools>" },
    .{ .id = 125018, .text = "</tools>" },
    .{ .id = 125019, .text = "<tool_call>" },
    .{ .id = 125020, .text = "</tool_call>" },
    .{ .id = 125021, .text = "<function=" },
    .{ .id = 125022, .text = "</function>" },
    .{ .id = 125023, .text = "<parameter=" },
    .{ .id = 125024, .text = "</parameter>" },
    .{ .id = 125025, .text = "<tool_response>" },
    .{ .id = 125026, .text = "</tool_response>" },
    .{ .id = 125027, .text = "<additional_tools>" },
    .{ .id = 125028, .text = "</additional_tools>" },
    .{ .id = 125031, .text = "<|audio|>" },
    .{ .id = 125032, .text = "<|audio_out|>" },
};

test "LFM3 rejects missing, swapped, non-string and same-length edited GGUF templates" {
    const chat = get(.chat);
    const tts = comptime get(.tts);
    try std.testing.expectError(error.InvalidMetadata, requireSource(chat, null));
    try std.testing.expectError(error.InvalidMetadata, requireSource(chat, .{ .boolean = true }));
    try std.testing.expectError(error.InvalidMetadata, requireSource(chat, .{ .string = tts.source }));
    var altered: [tts.size_bytes]u8 = undefined;
    @memcpy(&altered, tts.source);
    altered[std.mem.find(u8, &altered, "female").?] = 'F';
    try std.testing.expectError(error.InvalidMetadata, requireSource(tts, .{ .string = &altered }));
}

fn requireSource(entry: *const Template, value: ?gguf.Value) error{InvalidMetadata}!void {
    const field = value orelse return error.InvalidMetadata;
    if (field != .string or !std.mem.eql(u8, field.string, entry.source)) return error.InvalidMetadata;
}

/// Bind once at backbone load. The caller still authenticates the model file.
pub fn validateBackbone(file: *const gguf.Model) error{InvalidMetadata}!void {
    for (&registry) |*entry| try requireSource(entry, file.metadata(entry.key));
    const names = file.metadata("tokenizer.chat_templates") orelse return error.InvalidMetadata;
    if (names != .array or names.array != .string or names.array.string.len != 1 or
        !std.mem.eql(u8, names.array.string[0], @tagName(Id.tts))) return error.InvalidMetadata;
    const vocab = file.metadata("tokenizer.ggml.tokens") orelse return error.InvalidMetadata;
    if (vocab != .array or vocab.array != .string) return error.InvalidMetadata;
    for (required_tokens) |token| {
        if (token.id >= vocab.array.string.len or !std.mem.eql(u8, vocab.array.string[token.id], token.text))
            return error.InvalidMetadata;
    }
}

// The pinned TTS source starts with a flat, quoted dictionary. Keep that
// dictionary as the single source of language aliases and display names.
const languages = blk: {
    @setEvalBranchQuota(20_000);
    const source = get(.tts).source;
    const prefix = "{%- set names = {\"";
    if (!std.mem.startsWith(u8, source, prefix)) @compileError("unexpected TTS language dictionary");
    const body = source[prefix.len..std.mem.find(u8, source, "\"} -%}").?];
    const separator = "\", \"";
    const delimiter = "\": \"";
    var table: [1 + std.mem.count(u8, body, separator)]struct { code: []const u8, name: []const u8 } = undefined;
    var items = std.mem.splitSequence(u8, body, separator);
    for (&table) |*entry| {
        const item = items.next().?;
        const split = std.mem.find(u8, item, delimiter).?;
        entry.* = .{ .code = item[0..split], .name = item[split + delimiter.len ..] };
    }
    break :blk table;
};

pub fn languageName(language: []const u8) []const u8 {
    const code = if (language.len == 0) "en" else language;
    for (languages) |entry| if (std.ascii.eqlIgnoreCase(code, entry.code)) return entry.name;
    return language;
}
