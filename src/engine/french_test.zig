const std = @import("std");
const testing = std.testing;
const phonemize = @import("nano/french.zig").phonemize;
const Buffer = [128]u8;

// A liaison consonant may be grouped with either word. Compare the phones
// across word boundaries and check stress separately.
fn expectPhones(ipa: []const u8, parts: []const []const u8) !void {
    var flat: Buffer = undefined;
    var len: usize = 0;
    var rest = ipa;
    while (rest.len != 0) {
        if (std.mem.startsWith(u8, rest, "ˈ") or std.mem.startsWith(u8, rest, "ˌ")) {
            rest = rest["ˈ".len..];
            continue;
        }
        if (rest[0] != ' ') {
            flat[len] = rest[0];
            len += 1;
        }
        rest = rest[1..];
    }
    var remaining: []const u8 = flat[0..len];
    for (parts) |part| {
        const at = std.mem.find(u8, remaining, part) orelse {
            std.debug.print("expected /{s}/ in /{s}/\n", .{ part, ipa });
            return error.TestExpectedEqual;
        };
        remaining = remaining[at + part.len ..];
    }
}

test "French preserves punctuation and pronounces nasal on, soft c and ou" {
    var buf: Buffer = undefined;
    try expectPhones(try phonemize("Bonjour, ça va ?", &buf), &.{ "bɔ̃ʒuʁ,", "sava?" });
}

test "French links les before a vowel and distinguishes nasal an and in" {
    var buf: Buffer = undefined;
    try expectPhones(try phonemize("Les enfants ont faim.", &buf), &.{ "zɑ̃fɑ̃", "ɔ̃", "fɛ̃" });
}

test "French elides vowels identically with straight and curly apostrophes" {
    var straight: Buffer = undefined;
    var curly: Buffer = undefined;
    const ipa = try phonemize("J'aime l'été.", &straight);
    try expectPhones(ipa, &.{ "ʒɛm", "lete" });
    try testing.expectEqualStrings(ipa, try phonemize("J’aime l’été.", &curly));
}

test "French stresses the last syllable of café" {
    var buf: Buffer = undefined;
    const ipa = try phonemize("Un café !", &buf);
    try testing.expect(std.mem.find(u8, ipa, "kaˈfe") != null or std.mem.find(u8, ipa, "kafˈe") != null);
}

test "French rejects empty, malformed, reserved and unspoken numeric input" {
    var buf: Buffer = undefined;
    for ([_][]const u8{ "", " \t\n", "caf\xc3", "Bonjour <|TEXT_PROMPT_END|>", "2 chats." }) |text| {
        try testing.expectError(error.InvalidPrompt, phonemize(text, &buf));
    }
}

test "French accepts spelled numbers without liaison before consonants and fits the exact byte budget" {
    const text = "Deux chats.";
    var full: Buffer = undefined;
    var limited: Buffer = undefined;
    const ipa = try phonemize(text, &full);
    try expectPhones(ipa, &.{"døʃa"});
    try testing.expectError(error.OutputTooSmall, phonemize(text, limited[0 .. ipa.len - 1]));
    try testing.expectEqualStrings(ipa, try phonemize(text, limited[0..ipa.len]));
}

test "French folds capital letters, decomposed accents and nonbreaking spaces without losing punctuation" {
    var lower: Buffer = undefined;
    var upper: Buffer = undefined;
    const ipa = try phonemize("Ma sœur est à Noël…", &lower);
    try expectPhones(ipa, &.{"masœʁɛtanɔɛl…"});
    try testing.expectEqualStrings(ipa, try phonemize("MA\u{a0}SŒUR EST A\u{300}\u{202f}NOE\u{308}L…", &upper));
}

test "French nasal vowels stop before a doubled consonant or a vowel" {
    var buf: Buffer = undefined;
    try expectPhones(try phonemize("Bon, bonne, main, fine, lampe, pomme.", &buf), &.{"bɔ̃,bɔn,mɛ̃,fin,lɑ̃p,pɔm."});
}

test "French liaison respects aspirated h, conjunctions and pauses" {
    var buf: Buffer = undefined;
    try expectPhones(try phonemize("Les hommes, les haricots et eux.", &buf), &.{"lezɔm,leaʁikoeø."});
    try expectPhones(try phonemize("Vous, amis !", &buf), &.{"vu,ami!"});
}

test "French keeps semivowels and palatal consonants and drops silent final vowels" {
    var buf: Buffer = undefined;
    try expectPhones(try phonemize("Dans la cuisine, ma fille gagne.", &buf), &.{"dɑ̃lakɥizin,mafijɡaɲ."});
    try expectPhones(try phonemize("Qu’ils parlent doucement !", &buf), &.{"kilpaʁldusəmɑ̃!"});
}

test "French joins inverted subjects and keeps liaison after elision" {
    var buf: Buffer = undefined;
    try expectPhones(try phonemize("A-t-il de l’eau ? C’est ici.", &buf), &.{"atildəlo?sɛtisi."});
}

test "French handles accented digraphs, glides and plural verbs in connected speech" {
    var buf: Buffer = undefined;
    try expectPhones(try phonemize("Éteignez la lumière, s’il vous plaît.", &buf), &.{"etɛɲelalymjɛʁ,silvuplɛ."});
    try expectPhones(try phonemize("Les oiseaux boivent de l’eau.", &buf), &.{"lezwazobwavdəlo."});
}

test "French links numbers differently before hours, consonants and pauses" {
    var buf: Buffer = undefined;
    try expectPhones(try phonemize("Neuf heures, six jours, dix.", &buf), &.{"nœvœʁ,siʒuʁ,dis."});
}

test "French rejects non-speech, unsupported characters and malformed elisions" {
    var buf: Buffer = undefined;
    for ([_][]const u8{ "… ?!", "l’", "j''ai", "été\x00", "x\xed\xa0\x80", "oui + non", "parlé ٢", "e\u{301}\u{301}", "café\u{202e}", "hello 世界" }) |text| {
        try testing.expectError(error.InvalidPrompt, phonemize(text, &buf));
    }
    const oversized: [257]u8 = @splat('a');
    try testing.expectError(error.InvalidPrompt, phonemize(&oversized, &buf));
    try testing.expectError(error.OutputTooSmall, phonemize("Été.", buf[0..0]));
}
