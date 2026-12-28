//! Rule-based metropolitan French for spoken text. Spell out numbers and
//! abbreviations; use explicit IPA for names, homographs or different prosody.
const std = @import("std");

const Error = error{ InvalidPrompt, OutputTooSmall };
const Word = []const u8;
const Scratch = [256]u8;
const Token = union(enum) { word: Word, mark: Word, end };

/// Returns UTF-8 IPA in `buffer`, which must not overlap `text`. Keeps two
/// normalized words for lookahead, never the full utterance. A word including
/// any elisions or hyphens must fit in 256 normalized UTF-8 bytes.
pub fn phonemize(text: []const u8, buffer: []u8) Error![]const u8 {
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidPrompt;
    var input = Scanner{ .rest = text };
    var scratch: [2]Scratch = undefined;
    var slot: u1 = 0;
    var token = try input.next(&scratch[slot]);
    var out = Output{ .data = buffer };
    var spoken = false;
    var space = false;
    var quoted = false;
    var plural = false;
    while (token != .end) {
        slot ^= 1;
        const next = try input.next(&scratch[slot]);
        switch (token) {
            .word => |word| {
                if (space) try out.add(" ");
                var parts = std.mem.splitScalar(u8, word, '-');
                var part = parts.first();
                var joined = false;
                while (true) {
                    const compound = parts.next();
                    const following = compound orelse if (next == .word) next.word else "";
                    plural = try pronounce(&out, part, following, plural, joined, compound != null);
                    part = compound orelse break;
                    joined = true;
                }
                spoken = true;
                space = true;
            },
            .mark => |mark| {
                const cp = first(mark);
                if (cp == '"') quoted = !quoted;
                const open = switch (cp) {
                    '«', '“', '(', '[' => true,
                    '"' => quoted,
                    else => false,
                };
                if (space and (open or cp == '—' or cp == '–' or cp == '-')) try out.add(" ");
                try out.add(mark);
                space = !open;
                plural = false;
            },
            .end => unreachable,
        }
        token = next;
    }
    if (!spoken) return error.InvalidPrompt;
    return out.data[0..out.len];
}

// All slices below start at a scalar boundary in validated UTF-8.
fn width(s: Word) usize {
    return std.unicode.utf8ByteSequenceLength(s[0]) catch unreachable;
}

fn first(s: Word) u21 {
    if (s.len == 0) return 0;
    if (s[0] < 128) return s[0];
    return std.unicode.utf8Decode(s[0..width(s)]) catch unreachable;
}

fn lastStart(s: Word) usize {
    var i = s.len - 1;
    while (s[i] & 0xc0 == 0x80) i -= 1;
    return i;
}

fn vowel(c: u21) bool {
    return switch (c) {
        'a', 'à', 'â', 'ä', 'æ', 'e', 'é', 'è', 'ê', 'ë', 'i', 'î', 'ï', 'o', 'ô', 'ö', 'œ', 'u', 'ù', 'û', 'ü', 'y', 'ÿ' => true,
        else => false,
    };
}

fn compose(base: u8, mark: u21) Error!u21 {
    return switch (mark) {
        0x300 => switch (base) {
            'a' => 'à',
            'e' => 'è',
            'u' => 'ù',
            else => error.InvalidPrompt,
        },
        0x301 => if (base == 'e') 'é' else error.InvalidPrompt,
        0x302 => switch (base) {
            'a' => 'â',
            'e' => 'ê',
            'i' => 'î',
            'o' => 'ô',
            'u' => 'û',
            else => error.InvalidPrompt,
        },
        0x308 => switch (base) {
            'a' => 'ä',
            'e' => 'ë',
            'i' => 'ï',
            'o' => 'ö',
            'u' => 'ü',
            'y' => 'ÿ',
            else => error.InvalidPrompt,
        },
        0x327 => if (base == 'c') 'ç' else error.InvalidPrompt,
        else => error.InvalidPrompt,
    };
}

fn joiner(c: u8) bool {
    return c == '\'' or c == '-';
}

const Scanner = struct {
    rest: Word,

    fn next(self: *Scanner, buf: *Scratch) Error!Token {
        var len: usize = 0;
        while (self.rest.len != 0) {
            const bytes = self.rest[0..width(self.rest)];
            const cp = first(bytes);
            switch (cp) {
                ' ', '\t', '\n', '\r', 0xa0, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000 => {
                    self.rest = self.rest[bytes.len..];
                    if (len != 0) break;
                    continue;
                },
                '.', ',', '!', '?', ':', ';', '…', '«', '»', '“', '”', '"', '(', ')', '[', ']', '—', '–' => {
                    if (len != 0) break;
                    self.rest = self.rest[bytes.len..];
                    return .{ .mark = bytes };
                },
                else => {},
            }
            self.rest = self.rest[bytes.len..];
            if (cp == '-' and len == 0) return .{ .mark = bytes };
            const lower: u21 = switch (cp) {
                'A'...'Z', 'À'...'Ö', 'Ø'...'Þ' => cp + 32,
                'Œ' => 'œ',
                'Ÿ' => 'ÿ',
                '’', '‘', 'ʼ' => '\'',
                '‐', '‑' => '-',
                0x300...0x36f => blk: {
                    if (len == 0) return error.InvalidPrompt;
                    len -= 1;
                    break :blk try compose(buf[len], cp);
                },
                else => cp,
            };
            if (lower == '\'' or lower == '-') {
                if (len == 0 or joiner(buf[len - 1])) return error.InvalidPrompt;
            } else if (!(lower >= 'a' and lower <= 'z') and !vowel(lower) and lower != 'ç') {
                return error.InvalidPrompt;
            }
            const size: usize = if (lower < 128) 1 else 2;
            if (size > buf.len - len) return error.InvalidPrompt;
            if (size == 1) {
                buf[len] = @intCast(lower);
            } else {
                _ = std.unicode.utf8Encode(lower, buf[len..]) catch unreachable;
            }
            len += size;
        }
        if (len == 0) return .end;
        if (joiner(buf[len - 1])) return error.InvalidPrompt;
        return .{ .word = buf[0..len] };
    }
};

const Output = struct {
    data: []u8,
    len: usize = 0,

    fn add(self: *Output, bytes: Word) Error!void {
        if (bytes.len > self.data.len - self.len) return error.OutputTooSmall;
        @memcpy(self.data[self.len..][0..bytes.len], bytes);
        self.len += bytes.len;
    }

    // Mark the last pronounced nucleus, not a trailing mute e or a glide.
    fn finish(self: *Output, start: usize, stressed: bool) Error!void {
        var end = self.len;
        while (end > start) {
            end = lastStart(self.data[0..end]);
            switch (first(self.data[end..self.len])) {
                'a', 'ɑ', 'e', 'ɛ', 'ə', 'i', 'o', 'ɔ', 'œ', 'ø', 'u', 'y' => {
                    if (!stressed) return;
                    const stress = "ˈ";
                    if (stress.len > self.data.len - self.len) return error.OutputTooSmall;
                    std.mem.copyBackwards(u8, self.data[end + stress.len .. self.len + stress.len], self.data[end..self.len]);
                    @memcpy(self.data[end..][0..stress.len], stress);
                    self.len += stress.len;
                    return;
                },
                else => {},
            }
        }
        return error.InvalidPrompt;
    }
};

fn is(s: Word, value: Word) bool {
    return std.mem.eql(u8, s, value);
}

fn among(s: Word, options: []const Word) bool {
    for (options) |value| if (is(s, value)) return true;
    return false;
}

fn starts(s: Word, prefix: Word) bool {
    return std.mem.startsWith(u8, s, prefix);
}

fn ends(s: Word, suffix: Word) bool {
    return std.mem.endsWith(u8, s, suffix);
}

// H aspiré is a lexical property. It blocks liaison without producing /h/.
fn vowelOnset(next: Word) bool {
    if (next.len == 0) return false;
    if (next[0] != 'h') return vowel(first(next)) and !among(next, &.{ "oui", "onze", "onzième", "yaourt" });
    for ([_]Word{
        "hach",    "haie",
        "haï",
        "haine",   "hall",
        "halt",    "hamac",
        "hamburg", "handicap",
        "haricot", "hasard",
        "haut",
        "héros",
        "hibou",   "hockey",
        "honte",   "hors",
        "huit",    "hurl",
        "hérisson",
        "hâte",
        "hauss",   "houx",
        "hublot",
    }) |prefix| if (starts(next, prefix)) return false;
    return true;
}

fn liaison(word: Word, inverted: bool) Word {
    if (among(word, &.{
        "les",  "des",   "mes",       "tes",      "ses",      "ces",  "nos",    "vos",    "leurs", "aux",   "nous",  "vous", "ils", "elles",
        "deux", "trois", "plusieurs", "quelques", "certains", "tous", "petits", "grands", "bons",  "beaux", "vieux",
        "très",
        "plus", "moins", "chez",      "sans",     "sous",     "dans", "suis",   "pas",
    })) return "z";
    if (among(word, &.{ "un", "mon", "ton", "son", "en", "on", "bien", "rien", "aucun" })) return "n";
    if (among(word, &.{ "est", "sont", "ont", "était", "quand", "grand", "petit", "tout", "dont", "comment", "vingt", "cent" })) return "t";
    if (among(word, &.{ "premier", "dernier" })) return "ʁ";
    if (inverted and (ends(word, "t") or ends(word, "d"))) return "t";
    if (inverted and (ends(word, "s") or ends(word, "z"))) return "z";
    return "";
}

const clitics = std.StaticStringMap(Word).initComptime(.{
    .{ "c", "s" },         .{ "d", "d" },
    .{ "j", "ʒ" },
    .{ "l", "l" },         .{ "m", "m" },
    .{ "n", "n" },         .{ "s", "s" },
    .{ "t", "t" },         .{ "qu", "k" },
    .{ "jusqu", "ʒysk" },
    .{ "lorsqu", "lɔʁsk" },
    .{ "puisqu", "pɥisk" },
    .{ "quoiqu", "kwak" },
    .{ "quelqu", "kɛlk" },
    .{ "presqu", "pʁɛsk" },
    .{ "aujourd", "oʒuʁ" },
    .{ "entr", "ɑ̃tʁ" },
    .{ "grand", "ɡʁɑ̃" },
    .{ "prud", "pʁyd" },
});

// Grammatical words and lexical exceptions to the productive spelling rules.
const irregular = std.StaticStringMap(Word).initComptime(.{
    .{ "et", "e" },
    .{ "est", "ɛ" },
    .{ "es", "ɛ" },
    .{ "ai", "e" },
    .{ "eu", "y" },
    .{ "femme", "fam" },
    .{ "femmes", "fam" },
    .{ "fils", "fis" },
    .{ "pays", "pei" },
    .{ "œufs", "ø" },
    .{ "bœufs", "bø" },
    .{ "août", "ut" },
    .{ "monsieur", "məsjø" },
    .{ "messieurs", "mesjø" },
    .{ "sept", "sɛt" },
    .{ "huit", "ɥit" },
    .{ "second", "səɡɔ̃" },
    .{ "seconde", "səɡɔ̃d" },
    .{ "bus", "bys" },
    .{ "sud", "syd" },
    .{ "ouest", "wɛst" },
    .{ "ours", "uʁs" },
    .{ "mars", "maʁs" },
    .{ "clef", "kle" },
    .{ "hier", "jɛʁ" },
    .{ "test", "tɛst" },
    .{ "automne", "otɔn" },
});

fn pronounce(out: *Output, part: Word, next: Word, plural: bool, joined: bool, compound: bool) Error!bool {
    var word = part;
    while (std.mem.findScalar(u8, word, '\'')) |end| {
        try out.add(clitics.get(word[0..end]) orelse return error.InvalidPrompt);
        word = word[end + 1 ..];
    }
    if (joined and is(word, "t") and compound and vowelOnset(next)) {
        try out.add("t");
        return false;
    }
    if (joined and is(word, "ce")) {
        try out.add("s");
        return false;
    }
    const start = out.len;
    const link = vowelOnset(next);
    if (among(word, &.{ "six", "dix" })) {
        try out.add(word[0..1]);
        try out.add(if (link) "iz" else if (next.len == 0) "is" else "i");
    } else if (is(word, "neuf") and among(next, &.{ "ans", "heures" })) {
        try out.add("nœv");
    } else if (link and is(word, "bon")) {
        try out.add("bɔn");
    } else if (irregular.get(word)) |ipa| {
        try out.add(ipa);
    } else {
        var stem = word;
        if (ends(stem, "s") and !ends(stem, "ss")) stem = stem[0 .. stem.len - 1];
        // Third-person plural -ent leaves the same consonants as final -e;
        // the noun/adverb ending, by contrast, has an audible nasal vowel.
        if ((plural and ends(stem, "ent")) or ends(stem, "aient")) stem = stem[0 .. stem.len - 2];
        var i: usize = 0;
        while (i < stem.len) {
            const group = grapheme(stem, i, word);
            try out.add(group.ipa);
            i += group.size;
        }
    }
    const weak = among(word, &.{
        "le",   "la",  "les", "un",  "une",  "des",  "du",    "au",  "aux",
        "à",
        "en",   "de",  "et",  "ou",  "que",  "ne",   "ce",    "je",  "me",
        "te",   "se",  "tu",  "il",  "elle", "ils",  "elles", "on",  "nous",
        "vous", "ma",  "ta",  "sa",  "mon",  "ton",  "son",   "mes", "tes",
        "ses",  "nos", "vos", "ces", "est",  "sont", "ont",   "a",   "y",
    });
    try out.finish(start, next.len == 0 or !weak);
    if (link) try out.add(liaison(word, compound));
    return is(word, "ils") or is(word, "elles") or (!weak and (ends(word, "s") or ends(word, "x")));
}

const Group = struct { size: usize, ipa: Word };

fn sound(size: usize, ipa: Word) Group {
    return .{ .size = size, .ipa = ipa };
}

fn nasal(tail: Word) bool {
    if (tail.len == 0 or (tail[0] != 'n' and tail[0] != 'm')) return false;
    const after = first(tail[1..]);
    return after != 'n' and after != 'm' and !vowel(after);
}

fn soft(c: u21) bool {
    return switch (c) {
        'e', 'é', 'è', 'ê', 'ë', 'i', 'î', 'ï', 'y', 'ÿ', 'æ', 'œ' => true,
        else => false,
    };
}

fn glide(tail: Word) bool {
    return switch (first(tail)) {
        'a', 'à', 'â', 'é', 'è', 'ê', 'i', 'o', 'ô', 'u', 'œ' => true,
        'e' => tail.len > 1,
        else => false,
    };
}

fn grapheme(stem: Word, offset: usize, word: Word) Group {
    const s = stem[offset..];
    const prev = if (offset == 0) 0 else first(stem[lastStart(stem[0..offset])..]);
    const c = first(s);
    const n = width(s);
    const tail = s[n..];
    const b = first(tail);
    const after = if (tail.len == 0) 0 else first(tail[width(tail)..]);

    if (vowel(c)) {
        // Longest groups first: the i in -ail/-eil is part of /j/, and
        // the nasal consonant in -ain/-oin belongs to the whole vowel.
        if (starts(s, "aill") or is(s, "ail")) return sound(@min(s.len, 4), "aj");
        if (starts(s, "eill") or is(s, "eil")) return sound(@min(s.len, 4), "ɛj");
        if (starts(s, "ueill") or is(s, "ueil")) return sound(@min(s.len, 5), "œj");
        if (starts(s, "œil")) return sound(if (starts(s, "œill")) 5 else 4, "œj");
        if (starts(s, "ill") and !starts(stem, "vill") and !starts(stem, "mill") and !ends(stem, "ville") and !starts(stem, "tranquill"))
            return sound(3, if (vowel(prev)) "j" else "ij");
        if (is(s, "il") and vowel(prev)) return sound(2, "j");
        if (starts(s, "eau")) return sound(3, "o");
        if (starts(s, "aî")) return sound(3, "ɛ");
        if (starts(s, "eû")) return sound(3, "ø");
        if (starts(s, "au")) return sound(2, "o");
        if (starts(s, "ai") or starts(s, "ei")) {
            if (nasal(s[2..])) return sound(3, "ɛ̃");
            return sound(2, "ɛ");
        }
        if (starts(s, "oi")) {
            if (nasal(s[2..])) return sound(3, "wɛ̃");
            return sound(2, "wa");
        }
        if (starts(s, "oy") and vowel(after)) return sound(2, "waj");
        if (starts(s, "ay") and vowel(after)) return sound(2, "ɛj");
        if (starts(s, "ou") or starts(s, "oû") or starts(s, "où")) {
            const len = n + width(tail);
            return sound(len, if (glide(s[len..]) and !starts(s[len..], "ill")) "w" else "u");
        }
        if (starts(s, "eu") or starts(s, "œu") or starts(s, "oeu")) {
            const len: usize = if (c == 'e') 2 else 3;
            const rest = s[len..];
            return sound(len, if (rest.len == 0 or among(rest, &.{ "x", "t", "se", "z", "reux", "reuse" })) "ø" else "œ");
        }
        if (nasal(tail)) switch (c) {
            'a', 'e' => return sound(n + 1, if (c == 'e' and (prev == 'i' or prev == 'y' or prev == 'é')) "ɛ̃" else "ɑ̃"),
            'i', 'y' => return sound(n + 1, "ɛ̃"),
            'o' => return sound(n + 1, "ɔ̃"),
            'u' => return sound(n + 1, "œ̃"),
            else => {},
        };
        return switch (c) {
            'a', 'â', 'à', 'ä' => sound(n, "a"),
            'é', 'æ' => sound(n, "e"),
            'è', 'ê', 'ë' => sound(n, "ɛ"),
            'œ', 'ö' => sound(n, "œ"),
            'ô' => sound(n, "o"),
            'o' => sound(n, if (tail.len == 0 or among(tail, &.{ "t", "p", "d", "x", "se", "z" })) "o" else "ɔ"),
            'i', 'y' => sound(n, if (glide(tail)) "j" else "i"),
            'î', 'ï', 'ÿ' => sound(n, "i"),
            'u' => sound(n, if (glide(tail)) "ɥ" else "y"),
            'ù', 'û', 'ü' => sound(n, "y"),
            'e' => blk: {
                if (tail.len == 0) {
                    if (word.len == 3 and ends(word, "es")) break :blk sound(n, "e");
                    break :blk sound(n, if (stem.len <= 2 or is(stem, "que")) "ə" else "");
                }
                if (is(tail, "z") or is(tail, "d")) break :blk sound(2, "e");
                if (is(tail, "r") and !among(stem, &.{ "mer", "fer", "cher", "hiver", "enfer", "hier", "super", "ver" })) break :blk sound(2, "e");
                if (starts(tail, "ss") or b == 'x' or !vowel(after) or is(tail[width(tail)..], "e")) break :blk sound(n, "ɛ");
                break :blk sound(n, "ə");
            },
            else => unreachable,
        };
    }

    if (tail.len == 0) switch (c) {
        'd', 'g', 'p', 's', 't', 'x', 'z' => return sound(n, ""),
        'c' => if (prev == 'n' and !is(stem, "donc")) return sound(n, ""),
        else => {},
    };
    if (is(s, "gt")) return sound(2, "");
    if (starts(s, "ch")) {
        const hard = after == 'r' or after == 'l' or starts(s, "chor") or starts(s, "chno") or starts(s, "chni") or starts(s, "chest");
        return sound(2, if (hard) "k" else "ʃ");
    }
    if (starts(s, "ph")) return sound(2, "f");
    if (starts(s, "th")) return sound(2, "t");
    if (starts(s, "gn")) return sound(2, "ɲ");
    if (starts(s, "qu")) return sound(2, "k");
    if (starts(s, "gu") and soft(after)) return sound(2, "ɡ");
    if (starts(s, "ge") and (after == 'a' or after == 'o')) return sound(2, "ʒ");
    if (starts(s, "sc") and soft(after)) return sound(2, "s");
    if (starts(s, "cc") and soft(after)) return sound(2, "ks");
    if (prev != 's' and prev != 'x' and (starts(s, "tion") or starts(s, "tiel") or starts(s, "tienc"))) return sound(1, "s");
    const size = if (c == b) 2 * n else n;
    return sound(size, switch (c) {
        'c' => if (soft(b)) "s" else "k",
        'ç' => "s",
        'g' => if (soft(b)) "ʒ" else "ɡ",
        'h' => "",
        'j' => "ʒ",
        'q' => "k",
        'r' => "ʁ",
        's' => if (vowel(prev) and vowel(b)) "z" else "s",
        'x' => if (prev == 'e' and vowel(b)) "ɡz" else "ks",
        'w' => "w",
        else => s[0..n],
    });
}
