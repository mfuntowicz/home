//! MiniTTS consumes whitespace-separated spoken words, not phonemes or SSML.
//! Supply expanded numerals and abbreviations and already segmented Japanese.
const std = @import("std");
const cat = @import("zztok").cat_tables;
const gguf = @import("../gguf.zig");
const bpe = @import("bpe.zig");
const Allocator = std.mem.Allocator;
const testing = std.testing;

test "spoken text folds quotes and Unicode whitespace, supplies English stops and preserves Japanese units" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("It is part of the National Underground Railroad Network.", try normalize(a, "en", "It is part of the National Underground Railroad Network\n", true));
    try testing.expectEqualStrings("\"Don't\" ask!", try normalize(a, "en", "  “Don’t”\u{a0}\u{3000}ask! \t", false));
    try testing.expectEqualStrings("東京 です 。", try normalize(a, "ja", "東京 です", true));
    try testing.expectEqualStrings("東京です。", try budgetText(a, "ja", "東京 です 。"));
    try testing.expectError(error.InvalidUtf8, normalize(a, "en", "ok\xed\xa0\x80", false));
    try testing.expectError(error.InvalidText, normalize(a, "en", "a\x00b", false));
    try testing.expectError(error.InvalidText, normalize(a, "en", "— … ?", false));
    const long: [601]u8 = @splat('w');
    try testing.expectError(error.InputTooLong, normalize(a, "en", &long, false));
}

test "MiniTTS groups punctuation across reference and target, but only times target speech" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pieces = [_][]const u8{ "<unk>", "\"", "a", ",", "—", "é", "Ⅱ", "!" };
    var spm = try Unigram.init(a, &pieces, &@as([pieces.len]f32, @splat(-1)), &.{ 2, 1, 1, 1, 1, 1, 1, 1 }, 0, false);
    var ids: std.ArrayList(u32) = .empty;
    _ = try spm.appendSentence(a, "\" a ,", 42, &ids);
    const count = try spm.appendSentence(a, "— é Ⅱ !", 42, &ids);
    try testing.expectEqual(2, count);
    try testing.expectEqualSlices(u32, &.{ 42, 2, 3, 4, 5, 42, 6, 42, 7, 8 }, ids.items);
}

test "unigram Viterbi prefers better complete paths and expands unknown Unicode to ordered byte IDs" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var labels: [256][6]u8 = undefined;
    const ordinary = [_][]const u8{ "a", "ab", "bc", "c", "abc" };
    var pieces: [257 + ordinary.len][]const u8 = undefined;
    var scores: [pieces.len]f32 = @splat(0);
    var types: [pieces.len]u32 = @splat(6);
    pieces[0] = "<unk>";
    types[0] = 2;
    for (&labels, 0..) |*label, byte| {
        pieces[byte + 1] = try std.fmt.bufPrint(label, "<0x{X:0>2}>", .{byte});
    }
    @memcpy(pieces[257..], &ordinary);
    @memcpy(scores[257..], &[_]f32{ -1, -0.5, -1, -5, -4 });
    @memset(types[257..], 1);
    var spm = try Unigram.init(a, &pieces, &scores, &types, 0, true);
    var ids: std.ArrayList(u32) = .empty;
    _ = try spm.appendSentence(a, "abcé", 42, &ids);
    try testing.expectEqualSlices(u32, &.{ 42, 258, 260, 0xc3 + 2, 0xa9 + 2 }, ids.items);
    types[3] = 3;
    try testing.expectError(error.InvalidMetadata, Unigram.init(a, &pieces, &scores, &types, 0, true));
}

test "Hangul maps initial, vowel and optional final separately, without changing other text" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var scratch: std.ArrayList(u8) = .empty;
    const result = try mappedUnit(arena.allocator(), "가각힣!", true, "", &scratch);
    try testing.expectEqualStrings("\u{e000}\u{e100}\u{e000}\u{e100}\u{e201}\u{e012}\u{e114}\u{e21b}!", result);
}

test "language indexing and Qwen frame budget use the selected metadata row and reject overlong speech" {
    const langs = [_][]const u8{ "ja", "en", "ko" };
    try testing.expectEqual(1, try languageIndex(&langs, "EN_gb"));
    try testing.expectError(error.UnsupportedLanguage, languageIndex(&langs, "sv"));
    try testing.expectEqual(83, try frameBudget(3.6, 3, 375));
    try testing.expectEqual(375, try frameBudget(3.6, 40, 375));
    try testing.expectError(error.InputTooLong, frameBudget(3.6, 157, 375));
    try testing.expectError(error.InvalidMetadata, frameBudget(std.math.nan(f64), 1, 375));
}

test "MiniTTS rejects a language without a corresponding frame-rate entry" {
    const a = testing.allocator;
    var file: gguf.Model = undefined;
    file.fields = .empty;
    defer file.fields.deinit(a);
    try file.fields.put(a, "minitts.languages", .{ .array = .{ .string = &.{ "en", "fr", "de", "es", "it", "pt", "ja", "zh", "ko" } } });
    try file.fields.put(a, "minitts.ids.lang0", .{ .uint32 = 4001 });
    try file.fields.put(a, "minitts.ids.text_unit", .{ .uint32 = 4010 });
    try file.fields.put(a, "minitts.ids.timestamps", .{ .uint32 = 4011 });
    try file.fields.put(a, "minitts.tok_vocab", .{ .uint32 = 4000 });
    try file.fields.put(a, "minitts.settings.r50", .{ .array = .{ .float64 = &.{3.6} } });
    try testing.expectError(error.InvalidMetadata, prepare(a, &file, "ko", "네.", "안녕."));
}

test {
    _ = bpe;
}

const max_chars = 2000;
pub const max_bytes = max_chars * 4;

pub const Prompt = struct {
    prefix: [2]u32,
    text: []const u32,
    n_units: usize,
    max_frames: usize,
};

fn field(g: *const gguf.Model, comptime key: []const u8, comptime tag: gguf.MetadataType) !@FieldType(gguf.Value, @tagName(tag)) {
    const item = g.metadata("minitts." ++ key) orelse return error.InvalidMetadata;
    if (item != tag) return error.InvalidMetadata;
    return @field(item, @tagName(tag));
}

fn strings(g: *const gguf.Model, comptime key: []const u8) ![]const []const u8 {
    const value = try field(g, key, .array);
    if (value != .string) return error.InvalidMetadata;
    return value.string;
}

fn tokenTypes(g: *const gguf.Model, comptime key: []const u8) ![]const u32 {
    return switch (try field(g, key, .array)) {
        .uint32 => |values| values,
        .int32 => |values| @ptrCast(values),
        else => error.InvalidMetadata,
    };
}

fn languageIndex(languages: []const []const u8, lang: []const u8) !usize {
    if (lang.len > 64 or !std.unicode.utf8ValidateSlice(lang)) return error.UnsupportedLanguage;
    var parts = std.mem.splitAny(u8, lang, "-_");
    const base = parts.first();
    for (languages, 0..) |iso, index| {
        if (iso.len != 0 and std.ascii.eqlIgnoreCase(base, iso)) return index;
    }
    return error.UnsupportedLanguage;
}

fn frameBudget(r50: f64, tokens: usize, cap: u32) !usize {
    if (!std.math.isFinite(r50) or r50 <= 0 or cap == 0 or cap > 375) return error.InvalidMetadata;
    const n: f64 = @floatFromInt(tokens);
    if (r50 * n > 1.5 * @as(f64, @floatFromInt(cap))) return error.InputTooLong;
    const frames: usize = @intFromFloat(@ceil(3 * r50 * n));
    return @min(frames + 50, cap);
}

/// The returned token sequence and the temporary tokenizer indexes belong
/// to the request arena. Both the transcript and target are spoken text.
pub fn prepare(arena: Allocator, g: *const gguf.Model, lang: []const u8, transcript: []const u8, text: []const u8) !Prompt {
    const languages = try strings(g, "languages");
    const lang0 = try field(g, "ids.lang0", .uint32);
    const marker = try field(g, "ids.text_unit", .uint32);
    const timestamps = try field(g, "ids.timestamps", .uint32);
    if (languages.len != 9 or lang0 != 4001 or marker != 4010 or timestamps != 4011 or
        try field(g, "tok_vocab", .uint32) != 4000) return error.InvalidMetadata;
    const index = try languageIndex(languages, lang);
    const iso = languages[index];
    const rates = try field(g, "settings.r50", .array);
    const rate: f64 = switch (rates) {
        inline .float32, .float64 => |r| if (r.len == languages.len) r[index] else return error.InvalidMetadata,
        else => return error.InvalidMetadata,
    };
    const cap = try field(g, "settings.max_frames_cap", .uint32);
    const reference = try normalize(arena, iso, transcript, true);
    const target = try normalize(arena, iso, text, false);

    if (!std.mem.eql(u8, try field(g, "qwen.model", .string), "gpt2") or
        !std.mem.eql(u8, try field(g, "qwen.pre", .string), "qwen2")) return error.InvalidMetadata;
    const qwen: bpe.Tables = .{
        .tokens = try strings(g, "qwen.tokens"),
        .types = try tokenTypes(g, "qwen.token_type"),
        .merges = try strings(g, "qwen.merges"),
    };
    const n = try qwen.limitTokens(arena, try budgetText(arena, iso, target));
    const max_frames = try frameBudget(rate, n, cap);
    var spm = try Unigram.load(arena, g);
    var ids: std.ArrayList(u32) = .empty;
    _ = try spm.appendSentence(arena, reference, marker, &ids);
    const count = try spm.appendSentence(arena, target, marker, &ids);
    return .{
        .prefix = .{ lang0 + @as(u32, @intCast(index)), timestamps },
        .text = ids.items,
        .n_units = count,
        .max_frames = max_frames,
    };
}

// All input slices consumed here have passed UTF-8 validation.
fn nextScalar(bytes: []const u8, offset: *usize) u21 {
    const start = offset.*;
    const len = std.unicode.utf8ByteSequenceLength(bytes[start]) catch unreachable;
    offset.* += len;
    return std.unicode.utf8Decode(bytes[start..offset.*]) catch unreachable;
}

fn hasSpeech(unit: []const u8) bool {
    var i: usize = 0;
    while (i < unit.len) {
        const cp = nextScalar(unit, &i);
        if (cat.isLetter(cp) or cat.isNumber(cp)) return true;
    }
    return false;
}

fn endsSentence(text: []const u8, japanese: bool) bool {
    for ([_][]const u8{ "。", "！", "？" }) |c| if (std.mem.endsWith(u8, text, c)) return true;
    if (!japanese) {
        for ([_][]const u8{ ".", "!", "?", "…", "۔", "؟", "।" }) |c| if (std.mem.endsWith(u8, text, c)) return true;
    }
    return false;
}

fn normalize(a: Allocator, iso: []const u8, input: []const u8, reference: bool) ![]const u8 {
    if (input.len > max_bytes) return error.InputTooLong;
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidUtf8;
    if (std.mem.find(u8, input, "<phoneme") != null) return error.InvalidText;
    const buf = try a.alloc(u8, input.len + " 。".len);
    var len: usize = 0;
    var i: usize = 0;
    var run: usize = 0;
    var chars: usize = 0;
    while (i < input.len) {
        const start = i;
        const cp = nextScalar(input, &i);
        chars += 1;
        if (chars > max_chars) return error.InputTooLong;
        if (cat.isWhiteSpace(cp) or (cp >= 0x1c and cp <= 0x1f)) {
            run = 0;
            continue;
        }
        if (cp < 0x20 or cp == 0x7f) return error.InvalidText;
        if (run == 0 and len != 0) {
            buf[len] = ' ';
            len += 1;
        }
        run += 1;
        if (run > 600) return error.InputTooLong;
        const value: []const u8 = switch (cp) {
            '‘', '’' => "'",
            '“', '”' => "\"",
            else => input[start..i],
        };
        @memcpy(buf[len..][0..value.len], value);
        len += value.len;
    }
    if (!hasSpeech(buf[0..len])) return error.InvalidText;
    if (std.mem.eql(u8, iso, "en")) {
        while (std.mem.findScalar(u8, " ,:;-", buf[len - 1]) != null) len -= 1;
        const last = if (buf[len - 1] == '"' or buf[len - 1] == '\'') len - 1 else len;
        if (!endsSentence(buf[0..last], false)) {
            buf[len] = '.';
            len += 1;
        }
    } else if (reference and std.mem.eql(u8, iso, "ja") and !endsSentence(buf[0..len], true)) {
        @memcpy(buf[len..][0.." 。".len], " 。");
        len += " 。".len;
    }
    return buf[0..len];
}

fn budgetText(a: Allocator, iso: []const u8, target: []const u8) ![]const u8 {
    if (!std.mem.eql(u8, iso, "ja") or std.mem.findScalar(u8, target, ' ') == null) return target;
    const result = try a.alloc(u8, target.len);
    var len: usize = 0;
    for (target) |c| {
        if (c == ' ') continue;
        result[len] = c;
        len += 1;
    }
    return result[0..len];
}

fn mappedUnit(a: Allocator, unit: []const u8, hangul: bool, prefix: []const u8, scratch: *std.ArrayList(u8)) ![]const u8 {
    scratch.clearRetainingCapacity();
    try scratch.appendSlice(a, prefix);
    var from: usize = 0;
    if (hangul) {
        var i: usize = 0;
        while (i < unit.len) {
            const start = i;
            const cp = nextScalar(unit, &i);
            if (cp < 0xac00 or cp > 0xd7a3) continue;
            try scratch.appendSlice(a, unit[from..start]);
            from = i;
            const k = cp - 0xac00;
            const jamo = [_]u21{ 0xe000 + k / 588, 0xe100 + k / 28 % 21, 0xe200 + k % 28 };
            const n: usize = if (k % 28 == 0) 2 else 3;
            for (jamo[0..n]) |code| {
                var bytes: [4]u8 = undefined;
                const size = try std.unicode.utf8Encode(code, &bytes);
                try scratch.appendSlice(a, bytes[0..size]);
            }
        }
    }
    if (scratch.items.len == 0) return unit;
    try scratch.appendSlice(a, unit[from..]);
    return scratch.items;
}

const Unigram = struct {
    ids: std.array_hash_map.String(u32) = .empty,
    scores: []const f32,
    types: []const u32,
    unknown: u32,
    fallback: bool,
    byte_ids: [256]u32 = @splat(0),
    min_score: f32 = std.math.inf(f32),
    max_score: f32 = std.math.floatMin(f32),
    max_piece: usize = 0,
    hangul: bool = false,
    prefix: []const u8 = "",
    mapped: std.ArrayList(u8) = .empty,
    path: std.ArrayList(Node) = .empty,

    fn load(a: Allocator, g: *const gguf.Model) !Unigram {
        const pieces = try strings(g, "spm.pieces");
        const scores = try field(g, "spm.scores", .array);
        if (pieces.len != 4000 or scores != .float32 or
            !std.mem.eql(u8, try field(g, "spm.normalizer", .string), "identity")) return error.InvalidMetadata;
        var self = try init(a, pieces, scores.float32, try tokenTypes(g, "spm.types"), try field(g, "spm.unk_id", .uint32), try field(g, "spm.byte_fallback", .boolean));
        self.hangul = try field(g, "spm.hangul_pua", .boolean);
        // Units contain no whitespace; the only space SPM can see is its dummy prefix.
        if (try field(g, "spm.add_dummy_prefix", .boolean))
            self.prefix = if (try field(g, "spm.escape_whitespaces", .boolean)) "▁" else " ";
        return self;
    }

    fn init(a: Allocator, pieces: []const []const u8, scores: []const f32, types: []const u32, unknown: u32, fallback: bool) !Unigram {
        if (scores.len != pieces.len or types.len != pieces.len or unknown >= types.len or types[unknown] != 2)
            return error.InvalidMetadata;
        var self: Unigram = .{ .scores = scores, .types = types, .unknown = unknown, .fallback = fallback };
        try self.ids.ensureTotalCapacity(a, pieces.len);
        for (pieces, scores, types, 0..) |piece, score, kind, id| {
            if (piece.len == 0 or piece.len > 256 or !std.math.isFinite(score)) return error.InvalidMetadata;
            switch (kind) {
                1, 4 => {
                    if (kind == 1) {
                        self.min_score = @min(self.min_score, score);
                        self.max_score = @max(self.max_score, score);
                    }
                    self.max_piece = @max(self.max_piece, piece.len);
                    const slot = self.ids.getOrPutAssumeCapacity(piece);
                    if (slot.found_existing) return error.InvalidMetadata;
                    slot.value_ptr.* = @intCast(id);
                },
                2, 3, 5 => {},
                6 => {
                    if (piece.len != 6 or !std.mem.startsWith(u8, piece, "<0x") or piece[5] != '>') return error.InvalidMetadata;
                    const byte = std.fmt.parseInt(u8, piece[3..5], 16) catch return error.InvalidMetadata;
                    if (self.byte_ids[byte] != 0) return error.InvalidMetadata;
                    self.byte_ids[byte] = @intCast(id + 1);
                },
                else => return error.InvalidMetadata,
            }
        }
        if (!std.math.isFinite(self.min_score) or
            (fallback and std.mem.findScalar(u32, &self.byte_ids, 0) != null)) return error.InvalidMetadata;
        return self;
    }

    fn appendSentence(self: *Unigram, a: Allocator, sentence: []const u8, marker: u32, out: *std.ArrayList(u32)) !usize {
        var units = std.mem.tokenizeScalar(u8, sentence, ' ');
        var seen_speech = out.items.len != 0;
        var count: usize = 0;
        while (units.next()) |unit| {
            const timed = hasSpeech(unit);
            // Leading punctuation belongs to the first group. Once a word
            // has been seen, punctuation attaches to the preceding group.
            if (out.items.len == 0 or (timed and seen_speech)) try out.append(a, marker);
            if (timed) {
                count += 1;
                seen_speech = true;
            }
            const bytes = try mappedUnit(a, unit, self.hangul, self.prefix, &self.mapped);
            try self.encode(a, bytes, out);
        }
        return count;
    }

    const Node = struct {
        score: f32 = -std.math.inf(f32),
        from: usize = 0,
        id: u32 = 0,
        count: usize = 0,

        fn offer(self: *Node, prev: Node, from: usize, id: u32, score: f32, count: usize) !void {
            const total = prev.score + score;
            if (!std.math.isFinite(total)) return error.InvalidMetadata;
            if (total > self.score) self.* = .{ .score = total, .from = from, .id = id, .count = prev.count + count };
        }
    };

    fn encode(self: *Unigram, a: Allocator, bytes: []const u8, out: *std.ArrayList(u32)) !void {
        try self.path.resize(a, bytes.len + 1);
        const best = self.path.items;
        @memset(best, .{});
        best[0].score = 0;
        var i: usize = 0;
        while (i < bytes.len) {
            const width = std.unicode.utf8ByteSequenceLength(bytes[i]) catch unreachable;
            var single = false;
            const max_len = @min(bytes.len - i, self.max_piece);
            for (1..max_len + 1) |len| {
                const id = self.ids.get(bytes[i..][0..len]) orelse continue;
                const score = if (self.types[id] == 4) @as(f32, @floatFromInt(len)) * self.max_score - 0.1 else self.scores[id];
                try best[i + len].offer(best[i], i, id, score, 1);
                if (len == width) single = true;
            }
            if (!single)
                try best[i + width].offer(best[i], i, self.unknown, self.min_score - 10, if (self.fallback) width else 1);
            i += width;
        }

        // Trace backward directly into the final span. Unknown pieces
        // expand to their original bytes, each shifted by the model's +1.
        var pos = out.items.len + best[i].count;
        try out.resize(a, pos);
        while (i != 0) {
            const node = best[i];
            if (self.fallback and node.id == self.unknown) {
                pos -= i - node.from;
                for (bytes[node.from..i], pos..) |byte, j| out.items[j] = self.byte_ids[byte];
            } else {
                pos -= 1;
                out.items[pos] = node.id + 1;
            }
            i = node.from;
        }
    }
};
