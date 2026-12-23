const std = @import("std");
const blocklist = @import("blocklist");

const fixture_source = @embedFile("fixtures/sample_blocklist.txt");
const fixture_source_digest = blk: {
    @setEvalBranchQuota(1_000_000);
    break :blk blocklist.sha256(fixture_source);
};
const fixture_meta = blocklist.EmbeddedMeta{
    .name = "sample-synthetic-blocklist",
    .version = "fixture-1",
    .provenance = "dnsd/tests/fixtures/sample_blocklist.txt; synthetic offline fixture",
    .license = "CC0-1.0",
    .source_sha256 = fixture_source_digest,
    .is_test_fixture = true,
};

comptime {
    // This is deliberately a compile-time check: embedded metadata must pin a
    // source identity and redistribution license before an asset can be used.
    blocklist.assertEmbeddedMeta(fixture_meta);
}

fn compileSnapshot(allocator: std.mem.Allocator, source: []const u8, options: blocklist.CompileOptions) !blocklist.Snapshot {
    const result = blocklist.compile(allocator, source, options) catch |err| return err;
    return switch (result) {
        .ok => |snapshot| snapshot,
        .err => |diag| {
            std.debug.print("unexpected blocklist diagnostic {s} at {d}:{d}: {s}\n", .{
                @tagName(diag.code),
                diag.line,
                diag.column,
                diag.message(),
            });
            return error.TestUnexpectedResult;
        },
    };
}

fn expectDiag(allocator: std.mem.Allocator, source: []const u8, options: blocklist.CompileOptions, expected: blocklist.DiagnosticCode) !void {
    const result = try blocklist.compile(allocator, source, options);
    switch (result) {
        .ok => |snapshot_value| {
            var snapshot = snapshot_value;
            defer snapshot.deinit();
            return error.TestUnexpectedResult;
        },
        .err => |diag| {
            try std.testing.expectEqual(expected, diag.code);
            try std.testing.expect(diag.line >= 1);
            try std.testing.expect(diag.column >= 1);
            try std.testing.expect(diag.message().len > 0);
        },
    }
}

fn expectMatch(view: blocklist.View, name: []const u8, exact: bool, subtree: bool) !void {
    const matched = view.matchCanonical(name);
    try std.testing.expectEqual(exact, matched.exact);
    try std.testing.expectEqual(subtree, matched.subtree);
}

fn readU16(bytes: []const u8, offset: usize) u16 {
    return (@as(u16, bytes[offset]) << 8) | @as(u16, bytes[offset + 1]);
}

fn readU32(bytes: []const u8, offset: usize) u32 {
    return (@as(u32, bytes[offset]) << 24) |
        (@as(u32, bytes[offset + 1]) << 16) |
        (@as(u32, bytes[offset + 2]) << 8) |
        @as(u32, bytes[offset + 3]);
}

fn writeU16(bytes: []u8, offset: usize, value: u16) void {
    bytes[offset] = @truncate(value >> 8);
    bytes[offset + 1] = @truncate(value);
}

fn writeU32(bytes: []u8, offset: usize, value: u32) void {
    bytes[offset] = @truncate(value >> 24);
    bytes[offset + 1] = @truncate(value >> 16);
    bytes[offset + 2] = @truncate(value >> 8);
    bytes[offset + 3] = @truncate(value);
}

fn recomputeDigest(bytes: []u8) void {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(bytes[0..64]);
    const zero: [32]u8 = @splat(0);
    hasher.update(zero[0..]);
    hasher.update(bytes[96..]);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    @memcpy(bytes[64..96], digest[0..]);
}

fn expectByteMutationError(
    allocator: std.mem.Allocator,
    base: []const u8,
    offset: usize,
    value: u8,
    rehash: bool,
    expected: anyerror,
) !void {
    const bytes = try allocator.dupe(u8, base);
    defer allocator.free(bytes);
    bytes[offset] = value;
    if (rehash) recomputeDigest(bytes);
    try std.testing.expectError(expected, blocklist.View.init(bytes));
}

fn expectU16MutationError(
    allocator: std.mem.Allocator,
    base: []const u8,
    offset: usize,
    value: u16,
    rehash: bool,
    expected: anyerror,
) !void {
    const bytes = try allocator.dupe(u8, base);
    defer allocator.free(bytes);
    writeU16(bytes, offset, value);
    if (rehash) recomputeDigest(bytes);
    try std.testing.expectError(expected, blocklist.View.init(bytes));
}

fn expectU32MutationError(
    allocator: std.mem.Allocator,
    base: []const u8,
    offset: usize,
    value: u32,
    rehash: bool,
    expected: anyerror,
) !void {
    const bytes = try allocator.dupe(u8, base);
    defer allocator.free(bytes);
    writeU32(bytes, offset, value);
    if (rehash) recomputeDigest(bytes);
    try std.testing.expectError(expected, blocklist.View.init(bytes));
}

fn makeEmptySnapshot(allocator: std.mem.Allocator) ![]u8 {
    // Two empty offset tables, with zero-length name blobs. This is a valid
    // encoding whose semantic empty-list validation must reject it.
    const total_size: usize = 104;
    const bytes = try allocator.alloc(u8, total_size);
    @memset(bytes, 0);
    @memcpy(bytes[0..8], blocklist.magic[0..]);
    writeU16(bytes, 8, blocklist.format_version);
    writeU16(bytes, 10, @intCast(blocklist.header_size));
    writeU16(bytes, 16, blocklist.digest_algorithm_sha256);
    writeU32(bytes, 20, @intCast(total_size));
    writeU32(bytes, 28, 96);
    writeU32(bytes, 32, 4);
    writeU32(bytes, 36, 100);
    writeU32(bytes, 40, 0);
    writeU32(bytes, 44, 0);
    writeU32(bytes, 48, 100);
    writeU32(bytes, 52, 4);
    writeU32(bytes, 56, 104);
    writeU32(bytes, 60, 0);
    recomputeDigest(bytes);
    return bytes;
}

fn comptimeTinySnapshot() [124]u8 {
    var bytes: [124]u8 = @splat(0);
    @memcpy(bytes[0..8], blocklist.magic[0..]);
    // Hand-built v1 asset: newly generated v2 snapshots must not break it.
    writeU16(bytes[0..], 8, 1);
    writeU16(bytes[0..], 10, @intCast(blocklist.header_size));
    writeU16(bytes[0..], 16, blocklist.digest_algorithm_sha256);
    writeU32(bytes[0..], 20, @intCast(bytes.len));
    writeU32(bytes[0..], 24, 1);
    writeU32(bytes[0..], 28, 96);
    writeU32(bytes[0..], 32, 8);
    writeU32(bytes[0..], 36, 104);
    writeU32(bytes[0..], 40, 14);
    writeU32(bytes[0..], 44, 0);
    writeU32(bytes[0..], 48, 120);
    writeU32(bytes[0..], 52, 4);
    writeU32(bytes[0..], 56, 124);
    writeU32(bytes[0..], 60, 0);
    writeU32(bytes[0..], 96, 0);
    writeU32(bytes[0..], 100, 14);
    @memcpy(bytes[104..118], "a.example.com.");
    writeU32(bytes[0..], 120, 0);
    recomputeDigest(bytes[0..]);
    return bytes;
}

const tiny_snapshot = blk: {
    @setEvalBranchQuota(1_000_000);
    break :blk comptimeTinySnapshot();
};
const tiny_embedded_asset = blk: {
    var meta = fixture_meta;
    meta.snapshot_digest = tiny_snapshot[64..96].*;
    break :blk blocklist.embedded(tiny_snapshot[0..], meta);
};

const ReferenceEntry = struct {
    name: []const u8,
    mode: blocklist.Mode,
};

// Kept independent of the parser: this is the expected fixture model used to
// check the binary matcher rather than deriving expectations from the compiler.
const reference_entries = [_]ReferenceEntry{
    .{ .name = "metrics.example.net.", .mode = .exact },
    .{ .name = "telemetry.example.org.", .mode = .exact },
    .{ .name = "strict.example.net.", .mode = .exact },
    .{ .name = "metrics.example.net.", .mode = .subtree },
    .{ .name = "ads.example.com.", .mode = .subtree },
    .{ .name = "tracker.example.com.", .mode = .subtree },
    .{ .name = "telemetry.example.org.", .mode = .subtree },
    .{ .name = "children.example.org.", .mode = .subtree },
    .{ .name = "ads-near.example.com.", .mode = .subtree },
    .{ .name = "notads.example.com.", .mode = .subtree },
    .{ .name = "nested.tracker.example.com.", .mode = .subtree },
};

fn wholeLabelSuffix(name: []const u8, suffix: []const u8) bool {
    if (!std.mem.endsWith(u8, name, suffix)) return false;
    if (name.len == suffix.len) return true;
    return name[name.len - suffix.len - 1] == '.';
}

fn referenceMatch(name: []const u8) blocklist.Match {
    var result = blocklist.Match{};
    for (reference_entries) |entry| {
        switch (entry.mode) {
            .exact => if (std.mem.eql(u8, name, entry.name)) {
                result.exact = true;
            },
            .subtree => if (wholeLabelSuffix(name, entry.name)) {
                result.subtree = true;
            },
        }
    }
    return result;
}

const ConcurrentReaderArgs = struct {
    manager: *blocklist.Manager,
    stop: *std.atomic.Value(bool),
    failures: *std.atomic.Value(u32),
};

fn concurrentReader(args: ConcurrentReaderArgs) void {
    while (!args.stop.load(.acquire)) {
        var reader = args.manager.acquire() orelse {
            _ = args.failures.fetchAdd(1, .acq_rel);
            return;
        };
        defer reader.deinit();
        const view = reader.view() orelse {
            _ = args.failures.fetchAdd(1, .acq_rel);
            return;
        };
        const base_hit = view.isBlocked("ads.example.com.");
        const update_hit = view.isBlocked("update.example.com.");
        if ((base_hit and update_hit) or (!base_hit and !update_hit)) {
            _ = args.failures.fetchAdd(1, .acq_rel);
            return;
        }
    }
}

fn expectRejected(manager: *blocklist.Manager, bytes: []const u8, reason: blocklist.RejectReason) !blocklist.Status {
    const before = manager.status();
    const outcome = manager.install(bytes);
    switch (outcome) {
        .installed => return error.TestUnexpectedResult,
        .rejected => |rejected| {
            try std.testing.expectEqual(reason, rejected.reason);
            try std.testing.expectEqual(before.generation, rejected.status.generation);
            try std.testing.expect(rejected.status.degraded);
            return rejected.status;
        },
    }
}

fn expectRejectedFile(manager: *blocklist.Manager, path: []const u8, reason: blocklist.RejectReason) !void {
    const before = manager.status();
    const outcome = manager.installFile(std.testing.io, path);
    switch (outcome) {
        .installed => return error.TestUnexpectedResult,
        .rejected => |rejected| {
            try std.testing.expectEqual(reason, rejected.reason);
            try std.testing.expectEqual(before.generation, rejected.status.generation);
            try std.testing.expect(rejected.status.degraded);
        },
    }
}

fn tmpFilePath(allocator: std.mem.Allocator, tmp: *std.testing.TmpDir, name: []const u8) ![]u8 {
    var buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, buffer[0..]);
    return std.fs.path.join(allocator, &.{ buffer[0..len], name });
}

test "fixture compiles with comments duplicates case and explicit modes" {
    var snapshot = try compileSnapshot(std.testing.allocator, fixture_source, .{});
    defer snapshot.deinit();

    try std.testing.expectEqual(@as(u32, 3), snapshot.view.exactCount());
    try std.testing.expectEqual(@as(u32, 8), snapshot.view.subtreeCount());
    try expectMatch(snapshot.view, "metrics.example.net.", true, true);
    try expectMatch(snapshot.view, "sub.metrics.example.net.", false, true);
    try expectMatch(snapshot.view, "ads.example.com.", false, true);
    try expectMatch(snapshot.view, "deep.ads.example.com.", false, true);
    try expectMatch(snapshot.view, "ads.example.com.evil.net.", false, false);
    try expectMatch(snapshot.view, "strict.example.net.", true, false);
    try expectMatch(snapshot.view, "sub.strict.example.net.", false, false);
    try expectMatch(snapshot.view, "telemetry.example.org.", true, true);
    try expectMatch(snapshot.view, "children.example.org.", false, true);
    try expectMatch(snapshot.view, "nested.tracker.example.com.", false, true);
    try expectMatch(snapshot.view, "notads.example.com.", false, true);
    try std.testing.expect(snapshot.view.exactEntryExists("strict.example.net."));
    try std.testing.expect(!snapshot.view.exactEntryExists("ads.example.com."));
    try std.testing.expect(!snapshot.view.isBlocked("ads.example.com.evil.net."));

    var loaded = try blocklist.loadFromBytes(std.testing.allocator, snapshot.data());
    defer loaded.deinit();
    try std.testing.expectEqual(snapshot.view.totalCount(), loaded.view.totalCount());
    try std.testing.expect(loaded.view.isBlocked("ads.example.com."));
    try std.testing.expectEqualSlices(u8, snapshot.view.digest()[0..], loaded.view.digest()[0..]);
}

test "compiler output is deterministic from shuffled duplicate input" {
    const reordered =
        "nested.tracker.example.com.\n" ++
        "notads.example.com\n" ++
        "subtree:children.example.org.\n" ++
        "exact:telemetry.example.org\n" ++
        "telemetry.example.org.\n" ++
        "exact:strict.example.net\n" ++
        "exact:strict.example.net.\n" ++
        "subtree:metrics.example.net\n" ++
        "exact:metrics.example.net\n" ++
        "subtree:ads.example.com\n" ++
        "subtree:ads.example.com.\n" ++
        "subtree:tracker.example.com\n" ++
        "subtree:tracker.example.com.\n" ++
        "subtree:ads-near.example.com\n" ++
        "subtree:metrics.example.net.\n" ++
        "subtree:ads.example.com.\n";

    var first = try compileSnapshot(std.testing.allocator, fixture_source, .{});
    defer first.deinit();
    var second = try compileSnapshot(std.testing.allocator, reordered, .{});
    defer second.deinit();
    try std.testing.expectEqualSlices(u8, first.data(), second.data());
    try std.testing.expectEqualSlices(u8, first.view.digest()[0..], second.view.digest()[0..]);
}

test "hosts parser accepts sink addresses aliases CRLF comments and modes" {
    const hosts_source =
        "0.0.0.0 ads.example.com exact:metrics.example.net subtree:tracker.example.com # inline\r\n" ++
        "127.0.0.1 exact:strict.example.net\r\n" ++
        ":: telemetry.example.org\r\n" ++
        "::1 exact:metrics.example.net\r\n" ++
        "0.0.0.0 ADS.EXAMPLE.COM.\r\n";
    var snapshot = try compileSnapshot(std.testing.allocator, hosts_source, .{ .format = .hosts });
    defer snapshot.deinit();

    try std.testing.expectEqual(@as(u32, 2), snapshot.view.exactCount());
    try std.testing.expectEqual(@as(u32, 3), snapshot.view.subtreeCount());
    try expectMatch(snapshot.view, "ads.example.com.", false, true);
    try expectMatch(snapshot.view, "metrics.example.net.", true, false);
    try expectMatch(snapshot.view, "tracker.example.com.", false, true);
    try expectMatch(snapshot.view, "strict.example.net.", true, false);
    try expectMatch(snapshot.view, "telemetry.example.org.", false, true);
    try std.testing.expect(!snapshot.view.isBlocked("sub.metrics.example.net."));
}

test "Adblock provider rules normalize and deduplicate without losing subtree semantics" {
    const options = blocklist.CompileOptions{ .format = .adblock, .default_mode = .exact };
    var snapshot = try compileSnapshot(std.testing.allocator, "\xef\xbb\xbf[Adblock Plus]\r\n! Title: Example #1\r\n\r\n" ++
        "||ADs.Example.Com.^\r\n ||ads.example.com^ \r\n" ++
        "[Adblock Plus]\n! other provider\n||x.ads.example.com^\n||telemetry.example.org^", options);
    defer snapshot.deinit();
    var shuffled = try compileSnapshot(std.testing.allocator, "||telemetry.example.org^\n||x.ads.example.com^\n||ads.example.com^\n", options);
    defer shuffled.deinit();
    try std.testing.expectEqualSlices(u8, snapshot.data(), shuffled.data());
    try std.testing.expectEqual(@as(u32, 0), snapshot.view.exactCount());
    try std.testing.expectEqual(@as(u32, 3), snapshot.view.subtreeCount());
    try expectMatch(snapshot.view, "ads.example.com.", false, true);
    try expectMatch(snapshot.view, "a.x.ads.example.com.", false, true);
    try expectMatch(snapshot.view, "badads.example.com.", false, false);
    try expectMatch(snapshot.view, "ads.example.com.evil.", false, false);
    try expectMatch(snapshot.view, "ads.example.com", false, false);
}

test "Adblock rejects whole input on unsupported filters or malformed domains" {
    const options = blocklist.CompileOptions{ .format = .adblock };
    for ([_][]const u8{
        "@@||except.example^",       "example.com##.ad",            "/ads[0-9]/",                    "||ok.example^$third-party",
        "||ok.example^#comment",     "||ok.example^;comment",       "||bad.example/path^",           "||*.example^",
        "||exact:override.example^", "||subtree:override.example^", "|example^",                     "||missing.example",
        "bare.example",              "[Adblock Plus 2.0]",          "||one.example^ ||two.example^", "!hidden\r@@||bad^",
    }) |rule| {
        var buf: [128]u8 = undefined;
        const source = try std.fmt.bufPrint(&buf, "[Adblock Plus]\n||ok.example^\n  {s}\n", .{rule});
        const result = try blocklist.compile(std.testing.allocator, source, options);
        switch (result) {
            .ok => |value| {
                var accepted = value;
                accepted.deinit();
                return error.TestUnexpectedResult;
            },
            .err => |diag| {
                try std.testing.expectEqual(@as(u32, 3), diag.line);
                try std.testing.expect(diag.column >= 3);
                try std.testing.expectEqual(blocklist.DiagnosticCode.unsupported_pattern, diag.code);
            },
        }
    }
    for ([_][]const u8{ "||^", "||bad..example^", "||bad-.example^", "||bad_example^", "||127.0.0.1^", "||bad name^" }) |rule| {
        try expectDiag(std.testing.allocator, rule, options, .invalid_domain);
    }
    try expectDiag(std.testing.allocator, "[Adblock Plus]\n! no rules", options, .empty_list);
    try expectDiag(std.testing.allocator, "||ads.example^", .{ .format = .adblock, .max_labels = 1 }, .too_many_labels);
    try expectDiag(std.testing.allocator, "||a^\n||a^", .{ .format = .adblock, .max_entries = 1 }, .too_many_entries);
}

test "bare names honor an explicit exact default mode" {
    var snapshot = try compileSnapshot(std.testing.allocator, "example.com\n", .{ .default_mode = .exact });
    defer snapshot.deinit();
    try expectMatch(snapshot.view, "example.com.", true, false);
    try expectMatch(snapshot.view, "sub.example.com.", false, false);
}

test "parser rejects unsupported patterns and malformed names with diagnostics" {
    try expectDiag(std.testing.allocator, "*.example.com\n", .{}, .unsupported_pattern);
    try expectDiag(std.testing.allocator, "||example.com^\n", .{}, .unsupported_pattern);
    try expectDiag(std.testing.allocator, "/ads.example/\n", .{}, .unsupported_pattern);
    try expectDiag(std.testing.allocator, "https://ads.example.com\n", .{}, .unsupported_pattern);
    try expectDiag(std.testing.allocator, ".example.com\n", .{}, .unsupported_pattern);
    try expectDiag(std.testing.allocator, "bad..example.com\n", .{}, .invalid_domain);
    try expectDiag(std.testing.allocator, "-bad.example.com\n", .{}, .invalid_domain);
    try expectDiag(std.testing.allocator, "bad-.example.com\n", .{}, .invalid_domain);
    try expectDiag(std.testing.allocator, "bad_name.example.com\n", .{}, .invalid_domain);
    try expectDiag(std.testing.allocator, "caf\xc3\xa9.example.com\n", .{}, .invalid_domain);
    try expectDiag(std.testing.allocator, "1.2.3.4\n", .{}, .invalid_domain);
    try expectDiag(std.testing.allocator, "127.0.0.1 ads.example.com\n", .{}, .unsupported_pattern);

    var long_label: [76]u8 = undefined;
    @memset(long_label[0..64], 'a');
    @memcpy(long_label[64..76], ".example.com");
    try expectDiag(std.testing.allocator, long_label[0..], .{}, .label_too_long);
}

test "compiler enforces empty input and resource bounds" {
    try expectDiag(std.testing.allocator, "", .{}, .empty_list);
    try expectDiag(std.testing.allocator, "# only a comment\n; another\n", .{}, .empty_list);
    try expectDiag(std.testing.allocator, "example.com\n", .{ .max_input_bytes = 3 }, .input_too_large);
    try expectDiag(std.testing.allocator, "example.com\n", .{ .max_work = 3 }, .work_limit);
    try expectDiag(std.testing.allocator, "example.com\n", .{ .max_line_bytes = 3 }, .line_too_long);
    try expectDiag(std.testing.allocator, "a.example\nb.example\nc.example\n", .{ .max_entries = 2 }, .too_many_entries);
    try expectDiag(std.testing.allocator, "example.com\n", .{ .max_name_bytes = 5 }, .name_too_long);
    try expectDiag(std.testing.allocator, "example.com\n", .{ .max_label_bytes = 3 }, .label_too_long);
    try expectDiag(std.testing.allocator, "a.example.com\n", .{ .max_labels = 2 }, .too_many_labels);
    try expectDiag(std.testing.allocator, "192.168.1.1 ads.example.com\n", .{ .format = .hosts }, .unsupported_hosts_address);
    try expectDiag(std.testing.allocator, "0.0.0.0\n", .{ .format = .hosts }, .missing_hosts_name);
}

test "binary header uses explicit big endian fields and a verified digest" {
    var snapshot = try compileSnapshot(std.testing.allocator, "exact:ads.example.com\nsubtree:tracker.example.com\n", .{});
    defer snapshot.deinit();
    const bytes = snapshot.data();
    try std.testing.expectEqualSlices(u8, blocklist.magic[0..], bytes[0..8]);
    try std.testing.expectEqual(blocklist.format_version, readU16(bytes, 8));
    try std.testing.expectEqual(blocklist.header_size, readU16(bytes, 10));
    try std.testing.expectEqual(@as(u32, 0), readU32(bytes, 12));
    try std.testing.expectEqual(blocklist.digest_algorithm_sha256, readU16(bytes, 16));
    try std.testing.expectEqual(@as(u16, 0), readU16(bytes, 18));
    try std.testing.expectEqual(@as(u32, @intCast(bytes.len)), readU32(bytes, 20));
    try std.testing.expectEqual(@as(u32, 1), readU32(bytes, 24));
    try std.testing.expectEqual(@as(u32, 1), readU32(bytes, 44));
    const view = try blocklist.View.init(bytes);
    try std.testing.expectEqual(@as(u32, 2), view.totalCount());
    try std.testing.expectEqualSlices(u8, bytes[64..96], view.digest()[0..]);
}

test "snapshot rejects wrong version truncation trailing bytes and corrupt digest" {
    var snapshot = try compileSnapshot(std.testing.allocator, "exact:ads.example.com\nsubtree:tracker.example.com\n", .{});
    defer snapshot.deinit();
    const base = snapshot.data();

    try expectByteMutationError(std.testing.allocator, base, 0, 'X', false, error.BadMagic);
    try expectU16MutationError(std.testing.allocator, base, 8, blocklist.format_version + 1, false, error.UnsupportedVersion);
    try expectU16MutationError(std.testing.allocator, base, 10, 95, false, error.BadHeaderSize);
    try expectU32MutationError(std.testing.allocator, base, 12, 1, false, error.BadFlags);
    try expectU16MutationError(std.testing.allocator, base, 16, 2, false, error.BadDigestAlgorithm);
    try expectU16MutationError(std.testing.allocator, base, 18, 1, false, error.NonZeroReserved);
    try expectU32MutationError(std.testing.allocator, base, 20, 95, false, error.BadTotalSize);
    try expectU32MutationError(std.testing.allocator, base, 20, @intCast(base.len + 1), false, error.Truncated);
    try expectByteMutationError(std.testing.allocator, base, 64, base[64] ^ 0xff, false, error.InvalidDigest);
    try std.testing.expectError(error.Truncated, blocklist.View.init(base[0 .. base.len - 1]));

    const trailing = try std.testing.allocator.alloc(u8, base.len + 1);
    defer std.testing.allocator.free(trailing);
    @memcpy(trailing[0..base.len], base);
    trailing[base.len] = 0;
    try std.testing.expectError(error.TrailingBytes, blocklist.View.init(trailing));

    const empty = try makeEmptySnapshot(std.testing.allocator);
    defer std.testing.allocator.free(empty);
    try std.testing.expectError(error.EmptyList, blocklist.View.init(empty));
}

test "snapshot rejects invalid offsets overlap alignment and arithmetic overflow" {
    var snapshot = try compileSnapshot(std.testing.allocator, "exact:a.example.com\nexact:b.example.com\nsubtree:tracker.example.com\nsubtree:ads.example.com\n", .{});
    defer snapshot.deinit();
    const base = snapshot.data();
    const exact_offsets = readU32(base, 28);

    try expectU32MutationError(std.testing.allocator, base, 32, 0, true, error.InvalidOffsetTable);
    try expectU32MutationError(std.testing.allocator, base, 28, exact_offsets + 1, true, error.UnalignedOffset);
    try expectU32MutationError(std.testing.allocator, base, 36, exact_offsets, true, error.Overlap);
    try expectU32MutationError(std.testing.allocator, base, 36, @intCast(base.len + 4), true, error.InvalidOffset);
    try expectU32MutationError(std.testing.allocator, base, 24, std.math.maxInt(u32), true, error.TooManyEntries);
    try expectU32MutationError(std.testing.allocator, base, 20, std.math.maxInt(u32), false, error.Truncated);
    try expectU32MutationError(std.testing.allocator, base, @intCast(exact_offsets), std.math.maxInt(u32), true, error.InvalidOffset);
}

test "snapshot rejects malformed unsorted and duplicate names with valid digest" {
    var snapshot = try compileSnapshot(std.testing.allocator, "exact:a.example.com\nexact:b.example.com\n", .{});
    defer snapshot.deinit();
    const base = snapshot.data();
    const names_offset = readU32(base, 36);

    try expectByteMutationError(std.testing.allocator, base, names_offset, 'B', true, error.InvalidName);
    try expectByteMutationError(std.testing.allocator, base, names_offset, 'z', true, error.UnsortedNames);
    try expectByteMutationError(std.testing.allocator, base, names_offset, 'b', true, error.DuplicateName);
}

test "independent reference matcher agrees over generated names and near matches" {
    var snapshot = try compileSnapshot(std.testing.allocator, fixture_source, .{});
    defer snapshot.deinit();

    const roots = [_][]const u8{
        "metrics.example.net.",
        "ads.example.com.",
        "tracker.example.com.",
        "telemetry.example.org.",
        "strict.example.net.",
        "children.example.org.",
        "notads.example.com.",
    };
    var state: u32 = 0xA5A5A5A5;
    for (0..256) |i| {
        state = state *% 1664525 +% 1013904223;
        const root = roots[@intCast(state % @as(u32, roots.len))];
        const variant = state % 4;
        var buffer: [256]u8 = undefined;
        const generated = switch (variant) {
            0 => try std.fmt.bufPrint(buffer[0..], "{s}", .{root}),
            1 => try std.fmt.bufPrint(buffer[0..], "host{d}.{s}", .{ i, root }),
            2 => try std.fmt.bufPrint(buffer[0..], "x{d}{s}", .{ i, root }),
            else => try std.fmt.bufPrint(buffer[0..], "{s}evil.test.", .{root}),
        };
        const expected = referenceMatch(generated);
        const actual = snapshot.view.matchCanonical(generated);
        try std.testing.expectEqual(expected.exact, actual.exact);
        try std.testing.expectEqual(expected.subtree, actual.subtree);
    }

    const near_names = [_][]const u8{
        "ads.example.com.evil.net.",
        "notnested.tracker.example.com.",
        "sub.strict.example.net.",
        "xads.example.com.",
        "metrics.example.net.evil.test.",
        "ads.example.com.",
    };
    for (near_names) |name| {
        const expected = referenceMatch(name);
        const actual = snapshot.view.matchCanonical(name);
        try std.testing.expectEqual(expected.exact, actual.exact);
        try std.testing.expectEqual(expected.subtree, actual.subtree);
    }
}

test "same bucket and fingerprint still require full name equality in both tables" {
    var snapshot = try compileSnapshot(std.testing.allocator, "exact:a.example.com\nexact:e.example.com\na.example.com\ne.example.com\n", .{});
    defer snapshot.deinit();
    // These names differ only in bits above the low two of the final byte
    // fed to reverse FNV. Check that the generated slots really collide.
    for ([_]blocklist.Table{ snapshot.view.exact, snapshot.view.subtree }) |table| {
        try std.testing.expectEqual(@as(u32, 3), table.index_mask);
        var bucket: ?u32 = null;
        var fingerprint: ?u32 = null;
        for ([_][]const u8{ "a.example.com.", "e.example.com.", "i.example.com." }) |query| {
            var hash: u64 = 14695981039346656037;
            var pos = query.len;
            while (pos != 0) {
                pos -= 1;
                hash = (hash ^ query[pos]) *% 1099511628211;
            }
            const home = @as(u32, @truncate(hash ^ (hash >> 32))) & table.index_mask;
            const tag: u32 = @intCast(hash >> 53);
            if (bucket) |first| try std.testing.expectEqual(first, home);
            if (fingerprint) |first| try std.testing.expectEqual(first, tag);
            bucket = home;
            fingerprint = tag;
        }
        const first = readU32(snapshot.data(), table.index_off + bucket.? * 4);
        const next = readU32(snapshot.data(), table.index_off + ((bucket.? + 1) & table.index_mask) * 4);
        try std.testing.expectEqual((fingerprint.? << 21) | 1, first);
        try std.testing.expectEqual((fingerprint.? << 21) | 2, next);
    }
    try expectMatch(snapshot.view, "a.example.com.", true, true);
    try expectMatch(snapshot.view, "e.example.com.", true, true);
    try expectMatch(snapshot.view, "x.e.example.com.", false, true);
    try expectMatch(snapshot.view, "i.example.com.", false, false);
    try expectMatch(snapshot.view, "x.i.example.com.", false, false);
}

test "rehashing cannot hide a missing, duplicated, mis-tagged or displaced index row" {
    var snapshot = try compileSnapshot(std.testing.allocator, "exact:a.example\nsubtree:b.example\n", .{});
    defer snapshot.deinit();
    const bytes = snapshot.bytes;
    for ([_]blocklist.Table{ snapshot.view.exact, snapshot.view.subtree }) |table| {
        const first = table.index_off;
        const occupied = if (readU32(bytes, first) != 0) first else first + 4;
        const empty = if (occupied == first) first + 4 else first;
        const slot = readU32(bytes, occupied);
        try expectU32MutationError(std.testing.allocator, bytes, occupied, 0, true, error.InvalidIndex);
        try expectU32MutationError(std.testing.allocator, bytes, occupied, slot ^ 0x80000000, true, error.InvalidIndex);
        try expectU32MutationError(std.testing.allocator, bytes, occupied, std.math.maxInt(u32), true, error.InvalidIndex);
        try expectU32MutationError(std.testing.allocator, bytes, empty, slot, true, error.InvalidIndex);
        writeU32(bytes, occupied, 0);
        writeU32(bytes, empty, slot);
        recomputeDigest(bytes);
        try std.testing.expectError(error.InvalidIndex, blocklist.View.init(bytes));
        writeU32(bytes, empty, 0);
        writeU32(bytes, occupied, slot);
        recomputeDigest(bytes);
    }
    const shortened = bytes[0 .. bytes.len - 4];
    writeU32(shortened, 20, @intCast(shortened.len));
    recomputeDigest(shortened);
    try std.testing.expectError(error.InvalidIndex, blocklist.View.init(shortened));
}

test "compile-time embedded asset validates its header and metadata" {
    const view = try tiny_embedded_asset.validate();
    try std.testing.expect(view.exactEntryExists("a.example.com."));
    try std.testing.expect(!view.isBlocked("b.example.com."));
    try std.testing.expect(tiny_embedded_asset.meta.is_test_fixture);
    const hex = blocklist.sha256Hex(fixture_source);
    try std.testing.expectEqualSlices(u8, std.fmt.bytesToHex(fixture_source_digest, .lower)[0..], hex[0..]);

    var manager = try blocklist.Manager.init(std.testing.allocator, tiny_embedded_asset);
    defer manager.deinit();
    try std.testing.expect(manager.status().active_is_fallback);
    try std.testing.expect(!manager.status().degraded);
}

test "pinned embedded baseline fails closed and survives file and control replacement" {
    var base = try compileSnapshot(std.testing.allocator, "||ads.example^\n", .{ .format = .adblock });
    defer base.deinit();
    var update = try compileSnapshot(std.testing.allocator, "exact:update.example\n", .{});
    defer update.deinit();
    var meta = fixture_meta;
    meta.snapshot_digest = base.view.digest();
    const asset = blocklist.EmbeddedAsset{ .bytes = base.data(), .meta = meta };
    try std.testing.expectError(error.InvalidDigest, blocklist.Manager.init(std.testing.allocator, .{ .bytes = update.data(), .meta = meta }));
    try std.testing.expectError(error.Truncated, blocklist.Manager.init(std.testing.allocator, .{ .bytes = base.data()[0 .. base.data().len - 1], .meta = meta }));
    base.bytes[base.bytes.len - 1] ^= 1;
    try std.testing.expectError(error.InvalidDigest, blocklist.Manager.init(std.testing.allocator, asset));
    base.bytes[base.bytes.len - 1] ^= 1;

    var manager = try blocklist.Manager.init(std.testing.allocator, asset);
    defer manager.deinit();
    const status = manager.status();
    try std.testing.expect(status.active_is_fallback and !status.degraded);
    try std.testing.expectEqual(@as(u32, 0), status.exact_count);
    try std.testing.expectEqual(@as(u32, 1), status.subtree_count);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "update.bin", .data = update.data() });
    const path = try tmpFilePath(std.testing.allocator, &tmp, "update.bin");
    defer std.testing.allocator.free(path);
    const installed = manager.installFile(std.testing.io, path).installed;
    try std.testing.expect(!installed.active_is_fallback and !installed.degraded);
    try std.testing.expectEqual(@as(u32, 1), installed.exact_count);
    try std.testing.expectEqual(@as(u32, 0), installed.subtree_count);
    try std.testing.expectEqual(@as(u64, 2), manager.install(tiny_embedded_asset.bytes).installed.generation);
    const rejected = try expectRejected(&manager, "broken", .invalid_snapshot);
    try std.testing.expect(!rejected.active_is_fallback);
    var reader = manager.acquire().?;
    defer reader.deinit();
    try expectMatch(reader.view().?.*, "a.example.com.", true, false);
    try expectMatch(reader.view().?.*, "ads.example.", false, false);
    try expectMatch(manager.fallback.?.view, "host.ads.example.", false, true);
}

test "embedded metadata and runtime fallback retain the last known good snapshot" {
    try std.testing.expect(fixture_meta.is_test_fixture);
    try std.testing.expectEqualStrings("CC0-1.0", fixture_meta.license);
    try std.testing.expectEqualSlices(u8, fixture_source_digest[0..], blocklist.sha256(fixture_source)[0..]);

    var base = try compileSnapshot(std.testing.allocator, fixture_source, .{});
    defer base.deinit();
    var update = try compileSnapshot(std.testing.allocator, "exact:update.example.com\nsubtree:update.example.net\n", .{});
    defer update.deinit();

    const asset = blocklist.EmbeddedAsset{ .bytes = base.data(), .meta = fixture_meta };
    const embedded_view = try asset.validate();
    try std.testing.expect(embedded_view.isBlocked("ads.example.com."));

    var manager = try blocklist.Manager.initWithFallbackCopy(std.testing.allocator, base.data());
    defer manager.deinit();
    try std.testing.expect(manager.status().has_snapshot);
    try std.testing.expect(manager.status().active_is_fallback);
    try std.testing.expect(!manager.status().degraded);

    var old_reader = manager.acquire().?;
    defer old_reader.deinit();
    const old_view = old_reader.view().?;
    try std.testing.expect(old_view.isBlocked("ads.example.com."));

    const installed = manager.install(update.data());
    switch (installed) {
        .installed => |status| {
            try std.testing.expectEqual(@as(u64, 1), status.generation);
            try std.testing.expect(!status.active_is_fallback);
            try std.testing.expect(!status.degraded);
        },
        .rejected => return error.TestUnexpectedResult,
    }
    // The old reader is still valid after the swap; a new reader sees the new list.
    try std.testing.expect(old_view.isBlocked("ads.example.com."));
    try std.testing.expect(!old_view.isBlocked("update.example.com."));
    var new_reader = manager.acquire().?;
    defer new_reader.deinit();
    try std.testing.expect(new_reader.view().?.isBlocked("update.example.com."));
    try std.testing.expect(!new_reader.view().?.isBlocked("ads.example.com."));

    var corrupt = try std.testing.allocator.dupe(u8, update.data());
    defer std.testing.allocator.free(corrupt);
    corrupt[64] ^= 0xff;
    _ = try expectRejected(&manager, corrupt, .invalid_snapshot);
    _ = try expectRejected(&manager, update.data()[0 .. update.data().len - 1], .invalid_snapshot);

    const wrong_version = try std.testing.allocator.dupe(u8, update.data());
    defer std.testing.allocator.free(wrong_version);
    writeU16(wrong_version, 8, blocklist.format_version + 1);
    _ = try expectRejected(&manager, wrong_version, .invalid_snapshot);

    const empty = try makeEmptySnapshot(std.testing.allocator);
    defer std.testing.allocator.free(empty);
    const empty_status = try expectRejected(&manager, empty, .empty_replacement);
    try std.testing.expectEqual(update.view.exactCount(), empty_status.exact_count);
    try std.testing.expectEqual(update.view.subtreeCount(), empty_status.subtree_count);
    try std.testing.expect(new_reader.view().?.isBlocked("update.example.com."));

    const recovered = manager.install(update.data());
    switch (recovered) {
        .installed => |status| {
            try std.testing.expect(!status.degraded);
            try std.testing.expectEqual(@as(?blocklist.RejectReason, null), status.last_reject);
        },
        .rejected => return error.TestUnexpectedResult,
    }
}

test "file loader validates snapshots and preserves current state on failures" {
    var base = try compileSnapshot(std.testing.allocator, fixture_source, .{});
    defer base.deinit();
    var update = try compileSnapshot(std.testing.allocator, "exact:update.example.com\n", .{});
    defer update.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "good.bin", .data = update.data() });
    const good_path = try tmpFilePath(std.testing.allocator, &tmp, "good.bin");
    defer std.testing.allocator.free(good_path);
    const bad_path = try tmpFilePath(std.testing.allocator, &tmp, "bad.bin");
    defer std.testing.allocator.free(bad_path);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "bad.bin", .data = update.data()[0 .. update.data().len - 1] });

    const wrong = try std.testing.allocator.dupe(u8, update.data());
    defer std.testing.allocator.free(wrong);
    writeU16(wrong, 8, blocklist.format_version + 1);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "wrong.bin", .data = wrong });
    const wrong_path = try tmpFilePath(std.testing.allocator, &tmp, "wrong.bin");
    defer std.testing.allocator.free(wrong_path);

    const empty = try makeEmptySnapshot(std.testing.allocator);
    defer std.testing.allocator.free(empty);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "empty.bin", .data = empty });
    const empty_path = try tmpFilePath(std.testing.allocator, &tmp, "empty.bin");
    defer std.testing.allocator.free(empty_path);
    const missing_path = try tmpFilePath(std.testing.allocator, &tmp, "missing.bin");
    defer std.testing.allocator.free(missing_path);

    var manager = try blocklist.Manager.initWithFallbackCopy(std.testing.allocator, base.data());
    defer manager.deinit();
    const installed = manager.installFile(std.testing.io, good_path);
    switch (installed) {
        .installed => {},
        .rejected => return error.TestUnexpectedResult,
    }
    var loaded = try blocklist.loadFromFile(std.testing.allocator, std.testing.io, good_path);
    defer loaded.deinit();
    try std.testing.expect(loaded.view.isBlocked("update.example.com."));

    try expectRejectedFile(&manager, bad_path, .invalid_snapshot);
    try expectRejectedFile(&manager, wrong_path, .invalid_snapshot);
    try expectRejectedFile(&manager, empty_path, .empty_replacement);
    try expectRejectedFile(&manager, missing_path, .io_failed);
    var reader = manager.acquire().?;
    defer reader.deinit();
    try std.testing.expect(reader.view().?.isBlocked("update.example.com."));
}

test "concurrent readers remain valid across repeated snapshot swaps" {
    var base = try compileSnapshot(std.testing.allocator, fixture_source, .{});
    defer base.deinit();
    var update = try compileSnapshot(std.testing.allocator, "exact:update.example.com\n", .{});
    defer update.deinit();
    var manager = try blocklist.Manager.initWithFallbackCopy(std.testing.allocator, base.data());
    defer manager.deinit();

    var stop = std.atomic.Value(bool).init(false);
    var failures = std.atomic.Value(u32).init(0);
    const thread = try std.Thread.spawn(.{}, concurrentReader, .{ConcurrentReaderArgs{
        .manager = &manager,
        .stop = &stop,
        .failures = &failures,
    }});
    var joined = false;
    defer {
        if (!joined) {
            stop.store(true, .release);
            thread.join();
        }
    }

    for (0..64) |i| {
        const bytes = if ((i % 2) == 0) update.data() else base.data();
        switch (manager.install(bytes)) {
            .installed => {},
            .rejected => return error.TestUnexpectedResult,
        }
        std.Thread.yield() catch {};
    }
    stop.store(true, .release);
    thread.join();
    joined = true;
    try std.testing.expectEqual(@as(u32, 0), failures.load(.acquire));
}
