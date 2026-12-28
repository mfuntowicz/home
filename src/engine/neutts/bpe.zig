//! Embedded Qwen2 byte BPE counts only the target, not the voice transcript.
const std = @import("std");
const zztok = @import("zztok");
const testing = std.testing;
const Allocator = std.mem.Allocator;

test "Qwen2 budget respects ranks, pre-token boundaries, byte encoding and control tokens" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // The title of the ChatML role must merge all the way to one token.
    const rules = [_][]const u8{
        "a s", "as s", "ass i", "assi s", "assis t", "assist a", "assista n", "assistan t",
        "b c", "a b",  "ab c",
        "Ġ ab",
        "1 2",
        "Ã ©",
        "' s", "a 's",
    };
    var alphabet: [256][4]u8 = undefined;
    var tokens: [256 + rules.len + 2][]const u8 = undefined;
    var types: [tokens.len]u32 = @splat(1);
    for (zztok.model.byte_to_unicode, 0..) |cp, i| {
        const n = try std.unicode.utf8Encode(cp, &alphabet[i]);
        tokens[i] = alphabet[i][0..n];
    }
    for (rules, 256..) |rule, i| {
        const sep = std.mem.findScalar(u8, rule, ' ').?;
        tokens[i] = try std.fmt.allocPrint(a, "{s}{s}", .{ rule[0..sep], rule[sep + 1 ..] });
    }
    tokens[tokens.len - 2] = "<|im_start|>";
    tokens[tokens.len - 1] = "<|im_end|>";
    @memset(types[types.len - 2 ..], 3);
    const tables: Tables = .{ .tokens = &tokens, .types = &types, .merges = &rules };
    // bc outranks ab, so abc cannot become the whole-vocabulary token abc.
    try testing.expectEqual(3, try tables.limitTokens(a, "abc ab"));
    // Qwen2 isolates numbers one by one, and 's cannot merge into a's.
    try testing.expectEqual(5, try tables.limitTokens(a, "12a'sé"));
    try testing.expectEqual(2, try tables.limitTokens(a, "ab<|im_end|>"));
    const run: [64]u8 = @splat('x');
    try testing.expectEqual(65, try tables.limitTokens(a, &run ++ "é"));
    var broken = tables;
    broken.types = types[0 .. types.len - 1];
    try testing.expectError(error.InvalidMetadata, broken.limitTokens(a, "ab"));
}

// The scanner's SIMD switch is runtime, so even scalar calls can retain
// references to the dispatch tables in Debug. Bind their entry points to
// zztok's portable classifier, preserving the x86 ladder's descending widths.
comptime {
    const kernel = zztok.simd_kernel;
    const tiers: []const kernel.Tier = switch (@import("builtin").cpu.arch) {
        .x86_64 => &.{ .sse2, .avx2, .avx512 },
        .aarch64 => &.{ .scalar, .neon, .sve, .sve2 },
        else => &.{.scalar},
    };
    for (tiers) |tier| {
        const Portable = struct {
            const chunk_width: u16 = switch (tier) {
                .avx512 => 64,
                .avx2 => 32,
                else => kernel.block_length,
            };

            fn width() callconv(.c) u32 {
                return chunk_width;
            }

            fn classify(block: [*c]const u8, classes: [*c]kernel.ChunkClass) callconv(.c) void {
                kernel.classifyChunkPortable(block, chunk_width, classes);
            }
        };
        @export(&Portable.width, .{ .name = "zztok_kernel_chunk_width_" ++ @tagName(tier) });
        @export(&Portable.classify, .{ .name = "zztok_kernel_classify_" ++ @tagName(tier) });
    }
}

const max_piece = 512;
const Pairs = std.bit_set.Static(256 * 256);

fn pair(left: u8, right: u8) usize {
    return @as(usize, left) * 256 + right;
}

/// A GGUF token is in the printable GPT-2 byte alphabet. Discard pieces
/// containing any byte boundary absent from this request: no BPE merge can
/// create such a piece. This keeps the per-call index small even for Qwen.
fn decodePiece(token: []const u8, possible: *const Pairs, buf: *[max_piece]u8) !?[]const u8 {
    var len: usize = 0;
    var i: usize = 0;
    while (i < token.len) {
        const cp: u21 = if (token[i] < 128) token[i] else blk: {
            // The alphabet ends at U+0143. A wider scalar cannot encode a byte.
            if (i + 1 == token.len or token[i] < 0xc2 or token[i] > 0xc5) return error.InvalidMetadata;
            const scalar = std.unicode.utf8Decode(token[i..][0..2]) catch return error.InvalidMetadata;
            i += 1;
            break :blk scalar;
        };
        i += 1;
        if (cp >= zztok.model.canonical_byte_inverse.len) return error.InvalidMetadata;
        const byte = zztok.model.canonical_byte_inverse[cp];
        if (byte > 255) return error.InvalidMetadata;
        buf[len] = @intCast(byte);
        if (len != 0 and !possible.isSet(pair(buf[len - 1], buf[len]))) return null;
        len += 1;
    }
    return buf[0..len];
}

fn longestFirst(_: void, x: zztok.AddedToken, y: zztok.AddedToken) bool {
    return if (x.content.len == y.content.len) x.id < y.id else x.content.len > y.content.len;
}

pub const Tables = struct {
    tokens: []const []const u8,
    types: []const u32,
    merges: []const []const u8,

    pub fn limitTokens(self: Tables, arena: Allocator, target: []const u8) !usize {
        if (self.types.len != self.tokens.len or self.tokens.len > 262144 or
            self.merges.len > 262144 or self.merges.len == 0) return error.InvalidMetadata;
        const text = try std.fmt.allocPrint(arena, "<|im_start|>assistant\n{s}<|im_end|>\n<|im_start|>assistant\n", .{target});
        var possible: Pairs = .empty;
        for (text[1..], 0..) |right, i| possible.set(pair(text[i], right));

        var added: std.ArrayList(zztok.AddedToken) = .empty;
        var ids: std.array_hash_map.String(void) = .empty;
        var bytes: std.ArrayList(u8) = .empty;
        var offsets: std.ArrayList(u32) = .empty;
        var byte_to_id: [256]u32 = @splat(zztok.index.NONE);
        var buf: [max_piece]u8 = undefined;
        for (self.tokens, self.types, 0..) |token, kind, i| {
            if (token.len == 0 or token.len > max_piece) return error.InvalidMetadata;
            switch (kind) {
                1, 5, 6 => {},
                2...4 => {
                    if (added.items.len >= 1024) return error.InvalidMetadata;
                    try added.append(arena, .{ .content = token, .id = @intCast(i), .special = true });
                    continue;
                },
                else => return error.InvalidMetadata,
            }
            const piece = try decodePiece(token, &possible, &buf) orelse continue;
            const slot = try ids.getOrPut(arena, token);
            if (slot.found_existing) return error.InvalidMetadata;
            if (piece.len == 1) byte_to_id[piece[0]] = @intCast(slot.index);
            try offsets.append(arena, @intCast(bytes.items.len));
            try bytes.appendSlice(arena, piece);
        }
        try offsets.append(arena, @intCast(bytes.items.len));
        if (std.mem.findScalar(u32, &byte_to_id, zztok.index.NONE) != null) return error.InvalidMetadata;

        // Remap the surviving rules in GGUF order. It is the relative rank,
        // not vocabulary ID or longest match, that determines each merge.
        var rules: std.ArrayList(zztok.Merge) = .empty;
        for (self.merges) |rule| {
            if (rule.len > max_piece + 1) return error.InvalidMetadata;
            const sep = std.mem.findScalar(u8, rule, ' ') orelse return error.InvalidMetadata;
            if (sep == 0 or sep + 1 == rule.len) return error.InvalidMetadata;
            const left = ids.getIndex(rule[0..sep]) orelse continue;
            const right = ids.getIndex(rule[sep + 1 ..]) orelse continue;
            if (!possible.isSet(pair(bytes.items[offsets.items[left + 1] - 1], bytes.items[offsets.items[right]]))) continue;
            @memcpy(buf[0..sep], rule[0..sep]);
            @memcpy(buf[sep .. rule.len - 1], rule[sep + 1 ..]);
            const result = ids.getIndex(buf[0 .. rule.len - 1]) orelse return error.InvalidMetadata;
            try rules.append(arena, .{ .left_id = @intCast(left), .right_id = @intCast(right), .result_id = @intCast(result) });
        }
        const model = .{
            .byte_to_id = &byte_to_id,
            .merges = rules.items,
            .pair_rank = try zztok.index.PairRank.build(arena, rules.items),
            .dense_pair_rank = try zztok.index.DensePairRank.build(arena, rules.items, bytes.items, offsets.items, byte_to_id),
            .boundary_bitmap = try zztok.index.BoundaryBitmap.build(arena, rules.items, bytes.items, offsets.items),
        };
        std.mem.sortUnstable(zztok.AddedToken, added.items, {}, longestFirst);
        var events: std.ArrayList(zztok.added.Event) = .empty;
        try zztok.added.scan(arena, added.items, text, &events);
        var splits: std.ArrayList(zztok.scanner.Split) = .empty;
        var result: std.ArrayList(u32) = .empty;
        var scratch: zztok.bpe.Scratch = .{};
        var start: usize = 0;
        for (0..events.items.len + 1) |i| {
            const end = if (i == events.items.len) text.len else events.items[i].start;
            const fragment = text[start..end];
            splits.clearRetainingCapacity();
            // Qwen2 has the same letter/mark and punctuation grammar as
            // Llama 3, but always splits numbers into individual scalars.
            try zztok.scanner.splitWithGrammarOptions(arena, fragment, .llama3, &splits, .{ .use_simd = false });
            for (splits.items) |split| {
                var word = fragment[split.start..split.end];
                const n = try std.unicode.utf8ByteSequenceLength(word[0]);
                if (n < word.len and zztok.cat_tables.isNumber(try std.unicode.utf8Decode(word[0..n]))) {
                    while (word.len != 0) {
                        const size = try std.unicode.utf8ByteSequenceLength(word[0]);
                        try zztok.bpe.encodeRanked(arena, &model, &scratch, word[0..size], &result);
                        word = word[size..];
                    }
                } else try zztok.bpe.encodeRanked(arena, &model, &scratch, word, &result);
            }
            if (i < events.items.len) start = events.items[i].end;
        }
        return (events.items.len + result.items.len) -| 8;
    }
};
