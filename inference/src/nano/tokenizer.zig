//! NeuTTS Nano French: the release's Llama 3 byte BPE plus its IPA alphabet.
const std = @import("std");
const zztok = @import("zztok");
const Allocator = std.mem.Allocator;
const testing = std.testing;

test "Nano tokenizer refuses a different BPE before allocating its indexes" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "tokenizer.json", .data = "{\"model\":{\"type\":\"BPE\"}}" });
    try testing.expectError(error.FileMismatch, Tokenizer.init(testing.failing_allocator, testing.io, tmp.dir));
}

test "Nano ByteLevel vocabulary decodes JSON escapes, spaces and partial UTF-8" {
    var scanner = std.json.Scanner.initCompleteInput(testing.allocator,
        \\["Ġ\"Å","ĵ"]
    );
    defer scanner.deinit();
    try testing.expect(try scanner.next() == .array_begin);
    var piece: [128]u8 = undefined;
    try testing.expectEqualStrings(" \"\xc5", try readPiece(&scanner, &piece));
    try testing.expectEqualStrings("\x93", try readPiece(&scanner, &piece));
}

test "Nano French BPE keeps œ in byte BPE, detaches IPA marks and joins the reference with one space" {
    const path = testing.environ.getPosix("HOME_NEUTTS_NANO") orelse return error.SkipZigTest;
    const dir = try std.Io.Dir.cwd().openDir(testing.io, path, .{});
    defer dir.close(testing.io);
    var tokenizer = try Tokenizer.init(testing.allocator, testing.io, dir);
    defer tokenizer.deinit();

    var out: [2048]u32 = undefined;
    try testing.expectError(error.InvalidUtf8, tokenizer.prompt("s\xc9", "tœ̃", &.{1}, &out));
    try testing.expectError(error.InvalidUtf8, tokenizer.prompt("sɛ", "\x80", &.{1}, &out));
    const expected = [_]u32{
        128000, 882,    25,     7316,  279,    1495,   311,    8982,   25,     128257,
        82,     193809, 259,    52822, 194105, 259,    193809, 267,    294,    193807,
        1208,   348,    10196,  282,   193847, 193799, 194105, 82,     194046, 193809,
        89,     13,     128258, 198,   78191,  25,     128260, 128292, 129286,
    };
    const ids = try tokenizer.prompt("sɛ", "tœ̃ tɛst də la vwa fʁɑ̃sˈɛz.", &.{ 30, 1024 }, &out);
    try testing.expectEqualSlices(u32, &expected, ids);

    // Two text pieces ("a", " abc"); a separate space token would overflow.
    const codes: [2048 - 17]u16 = @splat(65535);
    const full = try tokenizer.prompt("a", "abc", &codes, &out);
    try testing.expectEqual(out.len, full.len);
    try testing.expectEqualSlices(u32, &.{ 64, 40122, 128258 }, full[10..13]);
    try testing.expectEqual(@as(u32, 193797), full[full.len - 1]);
}

const source_size = 29_928_966;
const source_sha256 = blk: {
    var digest: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&digest, "70f6258bdc563eb96650bbc811f3058e7e54b97aa821a3c053b1c3295b74d16a") catch
        @compileError("invalid Nano tokenizer SHA-256 pin");
    break :blk digest;
};

const context = 2048;
// Tokenize the static chat once, with BOS. The phones themselves use no BOS.
// user: Convert the text to speech:<|TEXT_PROMPT_START|>
const prefix = [_]u32{ 128000, 882, 25, 7316, 279, 1495, 311, 8982, 25, 128257 };
// <|TEXT_PROMPT_END|>\nassistant:<|SPEECH_GENERATION_START|>
const suffix = [_]u32{ 128258, 198, 78191, 25, 128260 };
const speech_zero: u32 = 128262;

pub const Tokenizer = struct {
    model: *zztok.Model,

    pub fn init(a: Allocator, io: std.Io, dir: std.Io.Dir) !Tokenizer {
        const file = try dir.openFile(io, "tokenizer.json", .{ .follow_symlinks = false });
        defer file.close(io);
        const stat = try file.stat(io);
        if (stat.kind != .file or stat.size != source_size) return error.FileMismatch;

        const bytes = try a.alloc(u8, source_size);
        defer a.free(bytes);
        if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.FileMismatch;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
        if (!std.mem.eql(u8, &digest, &source_sha256)) return error.FileMismatch;
        return .{ .model = try compile(a, bytes) };
    }

    pub fn deinit(self: *Tokenizer) void {
        self.model.deinit();
        self.* = undefined;
    }

    /// Only the indexes are shared. No worker, cache or allocator belonging
    /// to the model is mutated while building a prompt.
    pub fn prompt(
        self: *const Tokenizer,
        reference_ipa: []const u8,
        text_ipa: []const u8,
        codes: []const u16,
        out: []u32,
    ) ![]const u32 {
        const available = context - prefix.len - suffix.len;
        if (codes.len > available) return error.SequenceTooLong;
        const limit = available - codes.len;
        // Even a run of the longest possible BPE pieces must fit. This bounds
        // both the joined input and zztok's linear scratch before allocation.
        if (reference_ipa.len +| 1 +| text_ipa.len > limit * self.model.max_piece_len)
            return error.SequenceTooLong;

        var storage: [16 * 1024]u8 = undefined;
        var local = std.heap.BufferFirstAllocator.init(&storage, std.heap.page_allocator);
        const a = local.allocator();
        const phones = try std.mem.join(a, " ", &.{ reference_ipa, text_ipa });
        defer a.free(phones);
        const view = try std.unicode.Utf8View.init(phones);
        // Every non-IPA added token, including ordinary speech codes, starts here.
        if (std.mem.find(u8, phones, "<|") != null) return error.InvalidPrompt;

        var encoder: Encoder = .{
            .a = a,
            .model = self.model,
            .limit = limit,
            .ids = try .initCapacity(a, phones.len),
        };
        defer encoder.deinit();
        try encoder.encode(view);

        const ids = encoder.ids.items;
        const end = prefix.len + ids.len;
        const n = end + suffix.len + codes.len;
        if (out.len < n) return error.OutputTooSmall;
        @memcpy(out[0..prefix.len], &prefix);
        @memcpy(out[prefix.len..end], ids);
        @memcpy(out[end..][0..suffix.len], &suffix);
        for (out[end + suffix.len .. n], codes) |*id, code| id.* = speech_zero + code;
        return out[0..n];
    }
};

// The pinned added-token table ends with four runs of single scalars, all
// without strip or word constraints. Matching them precedes the Llama split;
// e.g. œ stays in BPE, but a following combining tilde is a separate token.
fn ipaId(cp: u32) ?u32 {
    return switch (cp) {
        0x0250...0x02af => 193798 + (cp - 0x0250),
        0x1d00...0x1d7f => 193894 + (cp - 0x1d00),
        0x02b0...0x036f => 194022 + (cp - 0x02b0),
        0xa700...0xa71f => 194214 + (cp - 0xa700),
        else => null,
    };
}

const Encoder = struct {
    a: Allocator,
    model: *const zztok.Model,
    limit: usize,
    ids: std.ArrayList(u32),
    splits: std.ArrayList(zztok.scanner.Split) = .empty,
    scratch: zztok.bpe.Scratch = .{},

    fn deinit(self: *Encoder) void {
        self.scratch.deinit(self.a);
        self.splits.deinit(self.a);
        self.ids.deinit(self.a);
    }

    fn encode(self: *Encoder, view: std.unicode.Utf8View) !void {
        var it = view.iterator();
        var start: usize = 0;
        while (it.i < view.bytes.len) {
            const end = it.i;
            const id = ipaId(it.nextCodepoint().?) orelse continue;
            try self.ordinary(view.bytes[start..end]);
            if (self.ids.items.len == self.limit) return error.SequenceTooLong;
            self.ids.appendAssumeCapacity(id);
            start = it.i;
        }
        try self.ordinary(view.bytes[start..]);
    }

    fn ordinary(self: *Encoder, bytes: []const u8) !void {
        if (bytes.len == 0) return;
        self.splits.clearRetainingCapacity();
        try zztok.scanner.splitWithGrammarOptions(self.a, bytes, .llama3, &self.splits, .{ .use_simd = false });
        if (self.splits.items.len > self.limit - self.ids.items.len) return error.SequenceTooLong;
        for (self.splits.items) |split| {
            const word = bytes[split.start..split.end];
            // ignore_merges=true means a whole pre-token hit takes precedence;
            // otherwise use the exact merge ranks, not longest-prefix lookup.
            if (self.model.bytes_to_id.get(word)) |id| {
                self.ids.appendAssumeCapacity(id);
            } else {
                // Every input byte can produce at most one id.
                try zztok.bpe.encodeReserved(self.a, self.model, &self.scratch, word, &self.ids);
            }
            if (self.ids.items.len > self.limit) return error.SequenceTooLong;
        }
    }
};

// zztok's Llama JSON compiler accepts string merges, whereas this release
// has array pairs. Stream them directly into its immutable indexes. The pin
// fixes the pool dimensions, vocabulary order and preprocessing metadata.
fn compile(a: Allocator, bytes: []const u8) !*zztok.Model {
    var scanner = std.json.Scanner.initCompleteInput(a, bytes);
    defer scanner.deinit();
    if (try scanner.next() != .object_begin) return error.FileMismatch;
    try seekField(&scanner, "model");
    if (try scanner.next() != .object_begin) return error.FileMismatch;
    try seekField(&scanner, "vocab");
    if (try scanner.next() != .object_begin) return error.FileMismatch;

    const strings = try a.alloc(u8, 831_311);
    errdefer a.free(strings);
    const offsets = try a.alloc(u32, 128_000 + 1);
    errdefer a.free(offsets);
    var byte_to_id: [256]u32 = @splat(zztok.index.NONE);
    var used: usize = 0;
    for (offsets[0 .. offsets.len - 1], 0..) |*offset, id| {
        offset.* = @intCast(used);
        const piece = try readPiece(&scanner, strings[used..]);
        const value = try scanner.next();
        if (value != .number or try std.fmt.parseInt(u32, value.number, 10) != id) return error.FileMismatch;
        if (piece.len == 1) byte_to_id[piece[0]] = @intCast(id);
        used += piece.len;
    }
    if (used != strings.len or try scanner.next() != .object_end) return error.FileMismatch;
    offsets[offsets.len - 1] = @intCast(used);
    const index = try zztok.index.BytesToId.build(a, strings, offsets);
    errdefer index.deinit();

    try seekField(&scanner, "merges");
    if (try scanner.next() != .array_begin) return error.FileMismatch;
    const merges = try a.alloc(zztok.Merge, 280_147);
    errdefer a.free(merges);
    var left_buf: [128]u8 = undefined;
    var right_buf: [128]u8 = undefined;
    for (merges) |*merge| {
        if (try scanner.next() != .array_begin) return error.FileMismatch;
        const left = try readPiece(&scanner, &left_buf);
        const right = try readPiece(&scanner, &right_buf);
        if (try scanner.next() != .array_end) return error.FileMismatch;
        merge.* = .{
            .left_id = index.get(left) orelse return error.FileMismatch,
            .right_id = index.get(right) orelse return error.FileMismatch,
            .result_id = index.getConcat(left, right) orelse return error.FileMismatch,
        };
    }
    if (try scanner.next() != .array_end) return error.FileMismatch;
    return zztok.Model.createOwnedWithBytesIndex(a, .{
        .vocab_strings = strings,
        .vocab_offsets = offsets,
        .byte_to_id = byte_to_id,
        .merges = merges,
        .added = &.{},
        .unicode_version = zztok.model.default_unicode_version,
        .grammar = .llama3_split_byte_level,
        .normalizer = .none,
        .ignore_merges = true,
    }, index);
}

fn seekField(scanner: *std.json.Scanner, name: []const u8) !void {
    while (true) {
        const key = try scanner.next();
        if (key != .string) return error.FileMismatch;
        if (std.mem.eql(u8, key.string, name)) return;
        try scanner.skipValue();
    }
}

fn readPiece(scanner: *std.json.Scanner, out: []u8) ![]const u8 {
    // Most keys borrow the input. Escaped quotes and backslashes need a
    // short-lived JSON string, never a heap allocation per vocabulary entry.
    var buf: [512]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&buf);
    const text: []const u8 = switch (try scanner.nextAlloc(fixed.allocator(), .alloc_if_needed)) {
        .string => |s| s,
        .allocated_string => |s| s,
        else => return error.FileMismatch,
    };
    var it = std.unicode.Utf8View.initUnchecked(text).iterator();
    var len: usize = 0;
    while (it.nextCodepoint()) |cp| {
        if (cp >= zztok.model.canonical_byte_inverse.len or len == out.len) return error.FileMismatch;
        const byte = zztok.model.canonical_byte_inverse[cp];
        if (byte > 255) return error.FileMismatch;
        out[len] = @intCast(byte);
        len += 1;
    }
    return out[0..len];
}
