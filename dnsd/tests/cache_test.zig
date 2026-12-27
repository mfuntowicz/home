const std = @import("std");
const c = @import("cache");

const testing = std.testing;

// Distinct generation-local tags, including two suffix rules at the same peer.
const public_namespace: u16 = 1;
const parent_namespace: u16 = 0x0102;
const child_namespace: u16 = 0x0202;

fn makeKey(name: []const u8, qtype: u16) !c.Key {
    return .{
        .name = try c.Name.init(name),
        .qtype = qtype,
        .route_namespace = public_namespace,
    };
}

fn putPositive(
    cache: *c.Cache,
    key: *const c.Key,
    payload: []const u8,
    ttl_sec: u32,
    now_ms: u64,
) !c.PutResult {
    const ttls = [_]u32{ttl_sec};
    return cache.put(key, .{
        .payload = payload,
        .ttl_values_sec = &ttls,
    }, now_ms);
}

fn putNegative(
    cache: *c.Cache,
    key: *const c.Key,
    payload: []const u8,
    rcode: u16,
    soa_ttl_sec: u32,
    soa_minimum_sec: u32,
    now_ms: u64,
) !c.PutResult {
    return cache.put(key, .{
        .payload = payload,
        .rcode = rcode,
        .soa = .{ .ttl_sec = soa_ttl_sec, .minimum_sec = soa_minimum_sec },
    }, now_ms);
}

fn putFailure(
    cache: *c.Cache,
    key: *const c.Key,
    payload: []const u8,
    rcode: u16,
    failure_ttl_sec: ?u32,
    now_ms: u64,
) !c.PutResult {
    return cache.put(key, .{
        .payload = payload,
        .rcode = rcode,
        .failure_ttl_sec = failure_ttl_sec,
    }, now_ms);
}

fn expectHit(cache: *c.Cache, key: *const c.Key, now_ms: u64) !c.CachedReply {
    const result = try cache.lookup(key, now_ms);
    return result orelse error.ExpectedHit;
}

fn expectMiss(cache: *c.Cache, key: *const c.Key, now_ms: u64) !void {
    const result = try cache.lookup(key, now_ms);
    if (result) |value| {
        var hit = value;
        defer hit.deinit();
        return error.ExpectedMiss;
    }
}

fn join(
    coalescer: *c.Coalescer,
    key: *const c.Key,
    id: u16,
    transport: c.Transport,
    udp_budget: u16,
    now_ms: u64,
) c.JoinError!c.JoinResult {
    return coalescer.join(.{
        .key = key,
        .client = .{ .id = id, .transport = transport, .udp_budget = udp_budget },
        .now_ms = now_ms,
    });
}

fn asLeader(result: c.JoinResult) !c.LookupHandle {
    return switch (result) {
        .leader => |handle| handle,
        .follower => error.ExpectedLeader,
    };
}

fn asFollower(result: c.JoinResult) !c.LookupHandle {
    return switch (result) {
        .follower => |handle| handle,
        .leader => error.ExpectedFollower,
    };
}

fn expectLookupRemoved(result: c.CancelResult) !void {
    switch (result) {
        .lookup_removed => {},
        else => return error.ExpectedLookupRemoved,
    }
}

fn expectWaiterRemoved(result: c.CancelResult) !void {
    switch (result) {
        .waiter_removed => {},
        else => return error.ExpectedWaiterRemoved,
    }
}

test "C01 canonical names are bounded and case folded" {
    var name = try c.Name.init("Example.COM.");
    try testing.expectEqualStrings("example.com.", name.slice());

    var root = try c.Name.init(".");
    try testing.expectEqualStrings(".", root.slice());

    var label63: [64]u8 = undefined;
    @memset(label63[0..63], 'a');
    label63[63] = '.';
    var max_label = try c.Name.init(label63[0..]);
    try testing.expectEqual(@as(usize, 64), max_label.slice().len);

    var label64: [65]u8 = undefined;
    @memset(label64[0..64], 'a');
    label64[64] = '.';
    try testing.expectError(error.InvalidName, c.Name.init(label64[0..]));
    try testing.expectError(error.InvalidName, c.Name.init("example.com"));
    try testing.expectError(error.InvalidName, c.Name.init("bad..example."));
    try testing.expectError(error.InvalidName, c.Name.init(".example."));
    try testing.expectError(error.InvalidName, c.Name.init(""));
    var labels: [1 + 2 * c.max_labels]u8 = @splat('.');
    labels[0] = 'a';
    for (0..c.max_labels) |i| labels[1 + 2 * i] = 'Z';
    const longest = try c.Name.init(labels[1..]);
    for (0..c.max_labels) |i| labels[1 + 2 * i] = 'z';
    try testing.expectEqualStrings(labels[1..], longest.slice());
    try testing.expectError(error.InvalidName, c.Name.init(&labels));
    for ([_][]const u8{ "a b.", "a\\b.", "a\x7f.", "a\x80." }) |invalid| {
        try testing.expectError(error.InvalidName, c.Name.init(invalid));
    }

    var upper = try makeKey("Example.COM.", 1);
    var lower = try makeKey("example.com.", 1);
    try testing.expect(c.Key.eqlExact(&upper, &lower));
    lower.qtype = 28;
    try testing.expect(!c.Key.eqlExact(&upper, &lower));
}

test "C01 positive TTL decrements at second boundaries and zero TTL is not cached" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4 });
    defer cache.deinit();

    var key = try makeKey("ttl.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &key, "answer", 2, 1000));

    {
        var hit = try expectHit(&cache, &key, 1000);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.positive, hit.kind);
        try testing.expectEqual(@as(u32, 2), hit.initial_ttl_sec);
        try testing.expectEqual(@as(u32, 2), hit.remaining_ttl_sec);
        try testing.expectEqual(@as(u64, 0), hit.elapsed_sec);
        try testing.expectEqualStrings("answer", hit.reply.payloadSlice());
    }
    {
        var hit = try expectHit(&cache, &key, 1999);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 2), hit.remaining_ttl_sec);
        try testing.expectEqual(@as(u64, 0), hit.elapsed_sec);
    }
    {
        var hit = try expectHit(&cache, &key, 2000);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 1), hit.remaining_ttl_sec);
        try testing.expectEqual(@as(u64, 1), hit.elapsed_sec);
    }
    {
        var hit = try expectHit(&cache, &key, 2999);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 1), hit.remaining_ttl_sec);
        try testing.expectEqual(@as(u64, 1), hit.elapsed_sec);
    }
    try expectMiss(&cache, &key, 3000);

    var zero = try makeKey("zero.example.", 1);
    try testing.expectEqual(c.PutResult.skipped_zero_ttl, try putPositive(&cache, &zero, "zero", 0, 0));
    try expectMiss(&cache, &zero, 0);
}

test "C01 mixed RRsets expire at the shortest RR TTL" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4 });
    defer cache.deinit();

    var key = try makeKey("mixed.example.", 1);
    const ttls = [_]u32{ 300, 60, 600 };
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&key, .{
        .payload = "mixed",
        .ttl_values_sec = &ttls,
    }, 0));

    {
        var hit = try expectHit(&cache, &key, 0);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 60), hit.initial_ttl_sec);
        try testing.expectEqual(@as(u32, 60), hit.remaining_ttl_sec);
    }
    {
        var hit = try expectHit(&cache, &key, 1000);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 59), hit.remaining_ttl_sec);
    }
    {
        var hit = try expectHit(&cache, &key, 59_999);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 1), hit.remaining_ttl_sec);
    }
    try expectMiss(&cache, &key, 60_000);
}

test "C01 RFC2308 SOA values bound NXDOMAIN and NODATA lifetimes" {
    var cache = try c.Cache.init(testing.allocator, .{
        .max_entries = 8,
        .max_negative_ttl_sec = 1000,
    });
    defer cache.deinit();

    var nx = try makeKey("missing.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putNegative(&cache, &nx, "nx", c.rcode_nxdomain, 600, 120, 0));
    {
        var hit = try expectHit(&cache, &nx, 0);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.negative_nxdomain, hit.kind);
        try testing.expectEqual(@as(u32, 120), hit.initial_ttl_sec);
    }
    {
        var hit = try expectHit(&cache, &nx, 119_999);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 1), hit.remaining_ttl_sec);
    }
    try expectMiss(&cache, &nx, 120_000);

    var nodata = try makeKey("nodata.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&nodata, .{
        .payload = "nodata",
        .nodata = true,
        .soa = .{ .ttl_sec = 30, .minimum_sec = 300 },
    }, 0));
    {
        var hit = try expectHit(&cache, &nodata, 0);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.negative_nodata, hit.kind);
        try testing.expectEqual(@as(u32, 30), hit.initial_ttl_sec);
    }

    var capped = try makeKey("capped.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putNegative(&cache, &capped, "cap", c.rcode_nxdomain, 5000, 4000, 0));
    {
        var hit = try expectHit(&cache, &capped, 0);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 1000), hit.initial_ttl_sec);
    }

    var zero = try makeKey("zero-negative.example.", 1);
    try testing.expectEqual(c.PutResult.skipped_zero_ttl, try putNegative(&cache, &zero, "zero", c.rcode_nxdomain, 100, 0, 0));
    try expectMiss(&cache, &zero, 0);

    var no_soa = try makeKey("no-soa.example.", 1);
    try testing.expectEqual(c.PutResult.skipped_missing_soa, try cache.put(&no_soa, .{
        .payload = "missing-soa",
        .rcode = c.rcode_nxdomain,
    }, 0));
    try expectMiss(&cache, &no_soa, 0);
}

test "C01 NXDOMAIN subtree scope differs from exact NODATA scope" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 16 });
    defer cache.deinit();

    var nx = try makeKey("missing.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putNegative(&cache, &nx, "nx", c.rcode_nxdomain, 100, 100, 0));

    var other_type = try makeKey("missing.example.", 28);
    {
        var hit = try expectHit(&cache, &other_type, 0);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.negative_nxdomain, hit.kind);
        try testing.expectEqualStrings("missing.example.", hit.matched_name.slice());
    }
    var descendant = try makeKey("deep.missing.example.", 16);
    {
        var hit = try expectHit(&cache, &descendant, 0);
        defer hit.deinit();
        try testing.expectEqualStrings("missing.example.", hit.matched_name.slice());
    }
    var false_suffix = try makeKey("xmissing.example.", 1);
    try expectMiss(&cache, &false_suffix, 0);

    var other_class = nx;
    other_class.qclass = 3;
    try expectMiss(&cache, &other_class, 0);

    var nodata = try makeKey("nodata.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&nodata, .{
        .payload = "nodata",
        .nodata = true,
        .soa = .{ .ttl_sec = 100, .minimum_sec = 100 },
    }, 0));
    {
        var hit = try expectHit(&cache, &nodata, 0);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.negative_nodata, hit.kind);
    }
    var nodata_other_type = try makeKey("nodata.example.", 28);
    try expectMiss(&cache, &nodata_other_type, 0);
    var nodata_child = try makeKey("sub.nodata.example.", 1);
    try expectMiss(&cache, &nodata_child, 0);

    var parent = try makeKey("ancestor.test.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putNegative(&cache, &parent, "parent", c.rcode_nxdomain, 300, 300, 0));
    var specific = try makeKey("a.ancestor.test.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putNegative(&cache, &specific, "specific", c.rcode_nxdomain, 50, 50, 0));
    var query = try makeKey("x.a.ancestor.test.", 1);
    {
        var hit = try expectHit(&cache, &query, 0);
        defer hit.deinit();
        try testing.expectEqualStrings("a.ancestor.test.", hit.matched_name.slice());
    }
    {
        var hit = try expectHit(&cache, &query, 50_000);
        defer hit.deinit();
        try testing.expectEqualStrings("ancestor.test.", hit.matched_name.slice());
    }
    try expectMiss(&cache, &query, 300_000);
}

test "C01 CNAME chains are owned canonicalized and keep negative scope safe" {
    var cache = try c.Cache.init(testing.allocator, .{
        .max_entries = 8,
        .max_cname_names = 4,
    });
    defer cache.deinit();

    var alias = try makeKey("Alias.Example.", 1);
    const chain = [_][]const u8{ "Target.Example.", "Final.Example." };
    const ttls = [_]u32{ 120, 60 };
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&alias, .{
        .payload = "cname",
        .ttl_values_sec = &ttls,
        .cname_chain = &chain,
    }, 0));
    {
        var hit = try expectHit(&cache, &alias, 0);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.positive, hit.kind);
        try testing.expectEqual(@as(u32, 60), hit.initial_ttl_sec);
        const returned_chain = hit.reply.cnameChain();
        try testing.expectEqual(@as(usize, 2), returned_chain.len);
        try testing.expectEqualStrings("target.example.", returned_chain[0].slice());
        try testing.expectEqualStrings("final.example.", returned_chain[1].slice());
    }
    var terminal = try makeKey("final.example.", 1);
    try expectMiss(&cache, &terminal, 0);

    var nodata_alias = try makeKey("alias-nodata.example.", 1);
    const nodata_chain = [_][]const u8{"target-nodata.example."};
    const chain_ttls = [_]u32{100};
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&nodata_alias, .{
        .payload = "cname-nodata",
        .nodata = true,
        .ttl_values_sec = &chain_ttls,
        .soa = .{ .ttl_sec = 300, .minimum_sec = 15 },
        .cname_chain = &nodata_chain,
    }, 0));
    {
        var hit = try expectHit(&cache, &nodata_alias, 0);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.negative_nodata, hit.kind);
        try testing.expectEqual(@as(u32, 15), hit.initial_ttl_sec);
    }
    try expectMiss(&cache, &nodata_alias, 15_000);

    var nx_alias = try makeKey("alias-nx.example.", 1);
    const nx_chain = [_][]const u8{"target-nx.example."};
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&nx_alias, .{
        .payload = "cname-nx",
        .rcode = c.rcode_nxdomain,
        .soa = .{ .ttl_sec = 100, .minimum_sec = 100 },
        .cname_chain = &nx_chain,
    }, 0));
    {
        var hit = try expectHit(&cache, &nx_alias, 0);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.negative_nxdomain, hit.kind);
    }
    var nx_alias_other_type = try makeKey("alias-nx.example.", 28);
    try expectMiss(&cache, &nx_alias_other_type, 0);
    var nx_alias_child = try makeKey("sub.alias-nx.example.", 1);
    try expectMiss(&cache, &nx_alias_child, 0);

    var bad_alias = try makeKey("bad-chain.example.", 1);
    const bad_chain = [_][]const u8{"not-canonical"};
    const one_ttl = [_]u32{30};
    try testing.expectError(error.InvalidName, cache.put(&bad_alias, .{
        .payload = "bad",
        .ttl_values_sec = &one_ttl,
        .cname_chain = &bad_chain,
    }, 0));
}

test "C01 failures have bounded exact scope and a separate entry budget" {
    var cache = try c.Cache.init(testing.allocator, .{
        .max_entries = 8,
        .max_failure_entries = 2,
        .max_failure_ttl_sec = 2,
        .default_failure_ttl_sec = 1,
    });
    defer cache.deinit();

    var flaky = try makeKey("flaky.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putFailure(&cache, &flaky, "servfail", c.rcode_servfail, 60, 0));
    {
        var hit = try expectHit(&cache, &flaky, 0);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.failure, hit.kind);
        try testing.expectEqual(@as(u32, 2), hit.initial_ttl_sec);
    }
    {
        var hit = try expectHit(&cache, &flaky, 1999);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 1), hit.remaining_ttl_sec);
    }
    var flaky_other_type = try makeKey("flaky.example.", 28);
    try expectMiss(&cache, &flaky_other_type, 1000);
    var flaky_child = try makeKey("sub.flaky.example.", 1);
    try expectMiss(&cache, &flaky_child, 1000);
    try expectMiss(&cache, &flaky, 2000);

    var refused = try makeKey("refused.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putFailure(&cache, &refused, "refused", c.rcode_refused, null, 0));
    {
        var hit = try expectHit(&cache, &refused, 999);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 1), hit.initial_ttl_sec);
    }
    try expectMiss(&cache, &refused, 1000);

    var formerr = try makeKey("formerr.example.", 1);
    try testing.expectEqual(c.PutResult.skipped_uncacheable_rcode, try putFailure(&cache, &formerr, "formerr", 1, 60, 0));
    try expectMiss(&cache, &formerr, 0);

    var zero_failure = try makeKey("zero-failure.example.", 1);
    try testing.expectEqual(c.PutResult.skipped_zero_ttl, try putFailure(&cache, &zero_failure, "zero", c.rcode_servfail, 0, 0));
    try expectMiss(&cache, &zero_failure, 0);

    var good = try makeKey("good.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &good, "good", 100, 3000));
    var fail1 = try makeKey("fail-one.example.", 1);
    var fail2 = try makeKey("fail-two.example.", 1);
    var fail3 = try makeKey("fail-three.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putFailure(&cache, &fail1, "f1", c.rcode_servfail, 60, 3000));
    try testing.expectEqual(c.PutResult.inserted, try putFailure(&cache, &fail2, "f2", c.rcode_servfail, 60, 3000));
    try testing.expectEqual(@as(usize, 2), cache.failureCount());
    try testing.expectEqual(c.PutResult.inserted, try putFailure(&cache, &fail3, "f3", c.rcode_servfail, 60, 3000));
    try testing.expectEqual(@as(usize, 2), cache.failureCount());
    try expectMiss(&cache, &fail1, 3000);
    {
        var hit = try expectHit(&cache, &good, 3000);
        defer hit.deinit();
        try testing.expectEqualStrings("good", hit.reply.payloadSlice());
    }
    {
        var hit = try expectHit(&cache, &fail2, 3000);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.failure, hit.kind);
    }
    {
        var hit = try expectHit(&cache, &fail3, 3000);
        defer hit.deinit();
        try testing.expectEqual(c.EntryKind.failure, hit.kind);
    }

    var no_failure_cache = try c.Cache.init(testing.allocator, .{
        .max_entries = 1,
        .max_failure_entries = 0,
    });
    defer no_failure_cache.deinit();
    var disabled = try makeKey("disabled-failure.example.", 1);
    try testing.expectEqual(c.PutResult.skipped_failure_limit, try putFailure(&no_failure_cache, &disabled, "no", c.rcode_servfail, 1, 0));
}

test "C01 deterministic LRU and byte eviction preserve owned replies" {
    var cache = try c.Cache.init(testing.allocator, .{
        .max_entries = 2,
        .max_bytes = 1024,
        .max_reply_bytes = 128,
    });
    defer cache.deinit();

    var a = try makeKey("a.example.", 1);
    var b = try makeKey("b.example.", 1);
    var third = try makeKey("c.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &a, "a", 100, 0));
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &b, "b", 100, 0));

    var retained = try expectHit(&cache, &a, 1000);
    defer retained.deinit();
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &third, "c", 100, 1000));
    try expectMiss(&cache, &b, 1000);
    {
        var hit = try expectHit(&cache, &a, 1000);
        defer hit.deinit();
        try testing.expectEqualStrings("a", hit.reply.payloadSlice());
    }
    {
        var hit = try expectHit(&cache, &third, 1000);
        defer hit.deinit();
        try testing.expectEqualStrings("c", hit.reply.payloadSlice());
    }
    try testing.expectEqualStrings("a", retained.reply.payloadSlice());

    try testing.expectEqual(c.PutResult.replaced, try putPositive(&cache, &a, "a2", 5, 2000));
    var d = try makeKey("d.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &d, "d", 100, 7000));
    try testing.expectEqual(@as(usize, 2), cache.entryCount());
    {
        var hit = try expectHit(&cache, &third, 7000);
        defer hit.deinit();
        try testing.expectEqualStrings("c", hit.reply.payloadSlice());
    }
    {
        var hit = try expectHit(&cache, &d, 7000);
        defer hit.deinit();
        try testing.expectEqualStrings("d", hit.reply.payloadSlice());
    }
    try testing.expectEqual(@as(usize, 1), cache.purgeExpired(101_000));
    {
        var hit = try expectHit(&cache, &d, 101_000);
        defer hit.deinit();
        try testing.expectEqualStrings("d", hit.reply.payloadSlice());
    }

    var byte_cache = try c.Cache.init(testing.allocator, .{
        .max_entries = 4,
        .max_bytes = 6,
        .max_reply_bytes = 4,
    });
    defer byte_cache.deinit();
    var p1 = try makeKey("p1.example.", 1);
    var p2 = try makeKey("p2.example.", 1);
    var p3 = try makeKey("p3.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&byte_cache, &p1, "aaa", 100, 0));
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&byte_cache, &p2, "bbb", 100, 0));
    {
        var hit = try expectHit(&byte_cache, &p1, 1000);
        defer hit.deinit();
    }
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&byte_cache, &p3, "ccc", 100, 1000));
    try testing.expectEqual(@as(usize, 2), byte_cache.entryCount());
    try testing.expectEqual(@as(usize, 6), byte_cache.usedBytes());
    try expectMiss(&byte_cache, &p2, 1000);
    {
        var hit = try expectHit(&byte_cache, &p1, 1000);
        defer hit.deinit();
        try testing.expectEqualStrings("aaa", hit.reply.payloadSlice());
    }
    {
        var hit = try expectHit(&byte_cache, &p3, 1000);
        defer hit.deinit();
        try testing.expectEqualStrings("ccc", hit.reply.payloadSlice());
    }
}

test "C01 boottime expiry and changed route policy view contexts never serve stale entries" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 8 });
    defer cache.deinit();

    var key = try makeKey("stale.example.", 1);
    key.view = 10;
    key.route_generation = 1;
    key.policy = .{ .scope_id = 7, .revision = 1 };
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &key, "stale", 60, 1000));

    var route_changed = key;
    route_changed.route_generation = 2;
    try expectMiss(&cache, &route_changed, 1000);
    var policy_changed = key;
    policy_changed.policy.revision = 2;
    try expectMiss(&cache, &policy_changed, 1000);
    var scope_changed = key;
    scope_changed.policy.scope_id = 8;
    try expectMiss(&cache, &scope_changed, 1000);
    var view_changed = key;
    view_changed.view = 20;
    try expectMiss(&cache, &view_changed, 1000);

    {
        var hit = try expectHit(&cache, &key, 60_999);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 1), hit.remaining_ttl_sec);
    }
    // A boottime jump (including suspend) expires at the exact boundary;
    // there is no wall-clock input that could resurrect this entry.
    try expectMiss(&cache, &key, 61_000);
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &key, "fresh", 2, 61_000));
    {
        var hit = try expectHit(&cache, &key, 61_000);
        defer hit.deinit();
        try testing.expectEqualStrings("fresh", hit.reply.payloadSlice());
        try testing.expectEqual(@as(u32, 2), hit.remaining_ttl_sec);
    }
}

test "C01 pause bypass is capped by its boottime deadline and never persists" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4 });
    defer cache.deinit();

    var paused = try makeKey("paused.example.", 1);
    paused.policy = .{
        .scope_id = 4,
        .revision = 1,
        .pause_generation = 3,
        .bypass_deadline_ms = 120_000,
    };
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &paused, "paused", 1000, 0));

    var unpaused = paused;
    unpaused.policy.pause_generation = 0;
    unpaused.policy.bypass_deadline_ms = null;
    try expectMiss(&cache, &unpaused, 0);

    {
        var hit = try expectHit(&cache, &paused, 119_999);
        defer hit.deinit();
        try testing.expectEqual(@as(u32, 1), hit.remaining_ttl_sec);
        try testing.expectEqual(@as(u32, 120), hit.initial_ttl_sec);
    }
    try expectMiss(&cache, &paused, 120_000);
    try testing.expectEqual(c.PutResult.skipped_policy_expired, try putPositive(&cache, &paused, "late", 1000, 120_000));

    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &unpaused, "current", 30, 120_000));
    {
        var hit = try expectHit(&cache, &unpaused, 120_000);
        defer hit.deinit();
        try testing.expectEqualStrings("current", hit.reply.payloadSlice());
    }
}

test "C01 overflow truncation unmodeled options and malformed chains fail closed" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4 });
    defer cache.deinit();

    var key = try makeKey("overflow.example.", 1);
    const huge_now: u64 = c.max_u64 - 500;
    try testing.expectError(error.TimeOverflow, putPositive(&cache, &key, "overflow", 1, huge_now));
    try expectMiss(&cache, &key, 0);

    var truncated = try makeKey("truncated.example.", 1);
    const ttls = [_]u32{30};
    try testing.expectEqual(c.PutResult.skipped_truncated, try cache.put(&truncated, .{
        .payload = "partial",
        .flags = .{ .truncated = true },
        .ttl_values_sec = &ttls,
    }, 0));
    try expectMiss(&cache, &truncated, 0);

    var unmodeled = try makeKey("unmodeled.example.", 1);
    unmodeled.options.unmodeled = true;
    try testing.expectEqual(c.PutResult.skipped_unmodeled_options, try putPositive(&cache, &unmodeled, "unmodeled", 30, 0));
    try expectMiss(&cache, &unmodeled, 0);

    var bad_chain = try makeKey("bad-chain.example.", 1);
    const invalid_chain = [_][]const u8{"missing-dot"};
    try testing.expectError(error.InvalidName, cache.put(&bad_chain, .{
        .payload = "bad",
        .ttl_values_sec = &ttls,
        .cname_chain = &invalid_chain,
    }, 0));

    var small_cache = try c.Cache.init(testing.allocator, .{
        .max_entries = 1,
        .max_bytes = 4,
        .max_reply_bytes = 2,
    });
    defer small_cache.deinit();
    var too_big = try makeKey("too-big.example.", 1);
    try testing.expectError(error.ReplyTooLarge, small_cache.put(&too_big, .{
        .payload = "abc",
        .ttl_values_sec = &ttls,
    }, 0));

    var no_chain_cache = try c.Cache.init(testing.allocator, .{
        .max_entries = 1,
        .max_cname_names = 0,
    });
    defer no_chain_cache.deinit();
    var too_many = try makeKey("too-many.example.", 1);
    const one_chain = [_][]const u8{"target.example."};
    try testing.expectError(error.TooManyCnames, no_chain_cache.put(&too_many, .{
        .payload = "chain",
        .ttl_values_sec = &ttls,
        .cname_chain = &one_chain,
    }, 0));
}

test "C02 equivalent misses coalesce and restore every client delivery" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4 });
    defer cache.deinit();
    var coalescer = try c.Coalescer.init(testing.allocator, .{
        .max_pending = 2,
        .max_waiters_per_lookup = 4,
    });
    defer coalescer.deinit();

    var key = try makeKey("shared.example.", 1);
    try expectMiss(&cache, &key, 0);
    const first = try asLeader(try join(&coalescer, &key, 0x1111, .udp, 512, 0));
    const second = try asFollower(try join(&coalescer, &key, 0x2222, .tcp, 4096, 0));
    const third = try asFollower(try join(&coalescer, &key, 0x3333, .udp, 1232, 0));
    try testing.expectEqual(first.lookup_id, second.lookup_id);
    try testing.expectEqual(first.lookup_id, third.lookup_id);
    try testing.expect(first.ticket != second.ticket);
    try testing.expect(second.ticket != third.ticket);
    try testing.expectEqual(@as(usize, 1), coalescer.pendingCount());
    try testing.expectEqual(@as(usize, 3), coalescer.waiterCount(first.lookup_id).?);

    const ttls = [_]u32{30};
    const spec = c.ReplySpec{ .payload = "shared", .ttl_values_sec = &ttls };
    var report = try coalescer.complete(first.lookup_id, .{ .reply = spec }, 10);
    defer report.deinit();
    try testing.expect(report.failure == null);
    try testing.expectEqual(@as(usize, 3), report.deliveries.len);
    try testing.expect(c.ClientMeta.eql(.{ .id = 0x1111, .transport = .udp, .udp_budget = 512 }, report.deliveries[0].client));
    try testing.expect(c.ClientMeta.eql(.{ .id = 0x2222, .transport = .tcp, .udp_budget = 4096 }, report.deliveries[1].client));
    try testing.expect(c.ClientMeta.eql(.{ .id = 0x3333, .transport = .udp, .udp_budget = 1232 }, report.deliveries[2].client));
    if (report.reply) |*reply| {
        try testing.expectEqualStrings("shared", reply.payloadSlice());
        try testing.expectEqual(c.rcode_noerror, reply.rcode);
    } else {
        return error.ExpectedReply;
    }
    try testing.expectEqual(@as(usize, 0), coalescer.pendingCount());

    try testing.expectEqual(c.PutResult.inserted, try cache.put(&key, spec, 10));
    {
        var hit = try expectHit(&cache, &key, 11);
        defer hit.deinit();
        try testing.expectEqualStrings("shared", hit.reply.payloadSlice());
    }
    try testing.expectError(error.UnknownLookup, coalescer.complete(first.lookup_id, .{ .failure = .timeout }, 10));
}

test "C02 every unsafe key dimension is isolated in cache and coalescer" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4 });
    defer cache.deinit();
    var coalescer = try c.Coalescer.init(testing.allocator, .{
        .max_pending = 4,
        .max_waiters_per_lookup = 2,
    });
    defer coalescer.deinit();

    var base = try makeKey("context.example.", 1);
    base.view = 10;
    base.route_generation = 1;
    base.policy = .{ .scope_id = 1, .revision = 1 };
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &base, "base", 60, 0));
    const base_handle = try asLeader(try join(&coalescer, &base, 1, .udp, 512, 0));

    var variants: [18]c.Key = undefined;
    variants[0] = base;
    variants[0].qtype = 28;
    variants[1] = base;
    variants[1].qclass = 3;
    variants[2] = base;
    variants[2].view = 20;
    variants[3] = base;
    variants[3].route_generation = 2;
    variants[4] = base;
    variants[4].policy.scope_id = 2;
    variants[5] = base;
    variants[5].policy.revision = 2;
    variants[6] = base;
    variants[6].policy.pause_generation = 1;
    variants[7] = base;
    variants[7].policy.bypass_deadline_ms = 1000;
    variants[8] = base;
    variants[8].flags.recursion_desired = false;
    variants[9] = base;
    variants[9].flags.checking_disabled = true;
    variants[10] = base;
    variants[10].flags.authentic_data = true;
    variants[11] = base;
    variants[11].flags.opcode = 1;
    variants[12] = base;
    variants[12].options.edns_present = true;
    variants[13] = base;
    variants[13].options.dnssec_ok = true;
    variants[14] = base;
    variants[14].options.edns_version = 1;
    variants[15] = base;
    variants[15].options.edns_udp_size = 1232;
    variants[16] = base;
    variants[16].options.option_fingerprint = 99;
    variants[17] = base;
    variants[17].route_namespace = child_namespace;

    for (&variants) |*variant| {
        try expectMiss(&cache, variant, 0);
        const handle = try asLeader(try join(&coalescer, variant, 2, .udp, 512, 0));
        try testing.expect(handle.lookup_id != base_handle.lookup_id);
        try testing.expectEqual(@as(usize, 2), coalescer.pendingCount());
        try expectLookupRemoved(coalescer.cancel(handle));
        try testing.expectEqual(@as(usize, 1), coalescer.pendingCount());
    }

    // A cut may cross qtypes, but no other key dimension.
    try testing.expectEqual(c.PutResult.replaced, try putNegative(&cache, &base, "cut", c.rcode_nxdomain, 60, 60, 0));
    for (variants[1..]) |*variant| try expectMiss(&cache, variant, 0);

    var unmodeled = base;
    unmodeled.options.unmodeled = true;
    try testing.expectEqual(c.PutResult.skipped_unmodeled_options, try putPositive(&cache, &unmodeled, "unmodeled", 30, 0));
    try expectMiss(&cache, &unmodeled, 0);
    try testing.expectError(error.UnshareableOptions, join(&coalescer, &unmodeled, 3, .udp, 512, 0));
    try testing.expectEqual(@as(usize, 1), coalescer.pendingCount());
    try expectLookupRemoved(coalescer.cancel(base_handle));
}

test "C02 waiter and pending bounds recover after completion" {
    var coalescer = try c.Coalescer.init(testing.allocator, .{
        .max_pending = 1,
        .max_waiters_per_lookup = 2,
    });
    defer coalescer.deinit();

    var first_key = try makeKey("bounded.example.", 1);
    var second_key = try makeKey("other.example.", 1);
    const leader = try asLeader(try join(&coalescer, &first_key, 1, .udp, 512, 0));
    _ = try asFollower(try join(&coalescer, &first_key, 2, .udp, 512, 0));
    try testing.expectError(error.TooManyWaiters, join(&coalescer, &first_key, 3, .udp, 512, 0));
    try testing.expectError(error.TooManyPending, join(&coalescer, &second_key, 4, .udp, 512, 0));
    try testing.expectEqual(@as(usize, 2), coalescer.waiterCount(leader.lookup_id).?);

    var report = try coalescer.complete(leader.lookup_id, .{ .failure = .timeout }, 0);
    defer report.deinit();
    try testing.expectEqual(@as(usize, 2), report.deliveries.len);
    try testing.expectEqual(c.FailureCode.timeout, report.failure.?);
    try testing.expectEqual(@as(usize, 0), coalescer.pendingCount());

    const recovered = try asLeader(try join(&coalescer, &second_key, 4, .udp, 512, 0));
    try testing.expect(recovered.lookup_id != leader.lookup_id);
    try expectLookupRemoved(coalescer.cancel(recovered));
}

test "C02 cancellation promotes leaders and removes only the cancelled waiter" {
    var coalescer = try c.Coalescer.init(testing.allocator, .{
        .max_pending = 2,
        .max_waiters_per_lookup = 4,
    });
    defer coalescer.deinit();

    var key = try makeKey("cancel.example.", 1);
    const leader = try asLeader(try join(&coalescer, &key, 10, .udp, 512, 0));
    const removed_follower = try asFollower(try join(&coalescer, &key, 11, .udp, 512, 0));
    const promoted = try asFollower(try join(&coalescer, &key, 12, .tcp, 4096, 0));
    try expectWaiterRemoved(coalescer.cancel(removed_follower));
    switch (coalescer.cancel(removed_follower)) {
        .not_found => {},
        else => return error.ExpectedNotFound,
    }
    try testing.expectEqual(@as(usize, 2), coalescer.waiterCount(leader.lookup_id).?);

    const new_leader = switch (coalescer.cancel(leader)) {
        .leader_promoted => |handle| handle,
        else => return error.ExpectedPromotion,
    };
    try testing.expectEqual(leader.lookup_id, new_leader.lookup_id);
    try testing.expectEqual(promoted.ticket, new_leader.ticket);
    try testing.expectEqual(@as(usize, 1), coalescer.waiterCount(leader.lookup_id).?);

    const late = try asFollower(try join(&coalescer, &key, 13, .udp, 1232, 0));
    try testing.expectEqual(new_leader.lookup_id, late.lookup_id);
    var report = try coalescer.complete(leader.lookup_id, .{ .failure = .timeout }, 0);
    defer report.deinit();
    try testing.expectEqual(@as(usize, 2), report.deliveries.len);
    try testing.expectEqual(@as(u16, 12), report.deliveries[0].client.id);
    try testing.expectEqual(c.Transport.tcp, report.deliveries[0].client.transport);
    try testing.expectEqual(@as(u16, 4096), report.deliveries[0].client.udp_budget);
    try testing.expectEqual(@as(u16, 13), report.deliveries[1].client.id);
    try testing.expectEqual(@as(u16, 1232), report.deliveries[1].client.udp_budget);
    switch (coalescer.cancel(new_leader)) {
        .not_found => {},
        else => return error.ExpectedNotFound,
    }

    const alone = try asLeader(try join(&coalescer, &key, 14, .udp, 512, 0));
    try expectLookupRemoved(coalescer.cancel(alone));
    try testing.expectEqual(@as(usize, 0), coalescer.pendingCount());
    try testing.expectError(error.UnknownLookup, coalescer.complete(alone.lookup_id, .{ .failure = .timeout }, 0));
}

test "C02 failures propagate to all waiters without affecting another lookup" {
    var coalescer = try c.Coalescer.init(testing.allocator, .{
        .max_pending = 2,
        .max_waiters_per_lookup = 3,
    });
    defer coalescer.deinit();

    var a_key = try makeKey("failure-a.example.", 1);
    var b_key = try makeKey("failure-b.example.", 1);
    const a_leader = try asLeader(try join(&coalescer, &a_key, 1, .udp, 512, 0));
    _ = try asFollower(try join(&coalescer, &a_key, 2, .udp, 512, 0));
    const b_leader = try asLeader(try join(&coalescer, &b_key, 3, .udp, 512, 0));

    var a_report = try coalescer.complete(a_leader.lookup_id, .{ .failure = .timeout }, 0);
    defer a_report.deinit();
    try testing.expectEqual(@as(usize, 2), a_report.deliveries.len);
    try testing.expect(a_report.reply == null);
    try testing.expectEqual(c.FailureCode.timeout, a_report.failure.?);
    try testing.expect(coalescer.isPending(b_leader.lookup_id));

    var b_report = try coalescer.complete(b_leader.lookup_id, .{ .failure = .upstream_unreachable }, 0);
    defer b_report.deinit();
    try testing.expectEqual(@as(usize, 1), b_report.deliveries.len);
    try testing.expectEqual(c.FailureCode.upstream_unreachable, b_report.failure.?);
    try testing.expectError(error.UnknownLookup, coalescer.complete(a_leader.lookup_id, .{ .failure = .timeout }, 0));
}

test "C02 direct and transitive self-wait and upstream-loop reentry are rejected" {
    var coalescer = try c.Coalescer.init(testing.allocator, .{
        .max_pending = 4,
        .max_waiters_per_lookup = 4,
    });
    defer coalescer.deinit();

    var a_key = try makeKey("loop-a.example.", 1);
    var b_key = try makeKey("loop-b.example.", 1);
    var c_key = try makeKey("loop-c.example.", 1);
    const a_leader = try asLeader(try join(&coalescer, &a_key, 1, .udp, 512, 0));

    try testing.expectError(error.SelfWait, coalescer.join(.{
        .key = &a_key,
        .client = .{ .id = 2 },
        .now_ms = 0,
        .caused_by_lookup = a_leader.lookup_id,
    }));
    try testing.expectEqual(@as(usize, 1), coalescer.waiterCount(a_leader.lookup_id).?);
    try testing.expectError(error.SelfWait, coalescer.join(.{
        .key = &a_key,
        .client = .{ .id = 3 },
        .now_ms = 0,
        .origin = .upstream_loop,
    }));
    try testing.expectError(error.SelfWait, coalescer.join(.{
        .key = &c_key,
        .client = .{ .id = 4 },
        .now_ms = 0,
        .origin = .upstream_loop,
    }));

    const b_leader = try asLeader(try coalescer.join(.{
        .key = &b_key,
        .client = .{ .id = 5 },
        .now_ms = 0,
        .caused_by_lookup = a_leader.lookup_id,
    }));
    try testing.expectError(error.SelfWait, coalescer.join(.{
        .key = &a_key,
        .client = .{ .id = 6 },
        .now_ms = 0,
        .caused_by_lookup = b_leader.lookup_id,
    }));
    try testing.expectError(error.SelfWait, coalescer.join(.{
        .key = &b_key,
        .client = .{ .id = 7 },
        .now_ms = 0,
        .caused_by_lookup = a_leader.lookup_id,
    }));
    try testing.expectEqual(@as(usize, 1), coalescer.waiterCount(a_leader.lookup_id).?);
    try testing.expectEqual(@as(usize, 1), coalescer.waiterCount(b_leader.lookup_id).?);

    try expectLookupRemoved(coalescer.cancel(b_leader));
    const recovered = try asFollower(try coalescer.join(.{
        .key = &a_key,
        .client = .{ .id = 8 },
        .now_ms = 0,
        .caused_by_lookup = b_leader.lookup_id,
    }));
    try testing.expectEqual(a_leader.lookup_id, recovered.lookup_id);
    try testing.expectEqual(@as(usize, 2), coalescer.waiterCount(a_leader.lookup_id).?);
}

test "C02 truncated completion is rejected and expired policy replies fail closed" {
    var coalescer = try c.Coalescer.init(testing.allocator, .{
        .max_pending = 2,
        .max_waiters_per_lookup = 2,
    });
    defer coalescer.deinit();

    var key = try makeKey("partial.example.", 1);
    const leader = try asLeader(try join(&coalescer, &key, 1, .udp, 512, 0));
    const ttls = [_]u32{30};
    try testing.expectError(error.TruncatedReply, coalescer.complete(leader.lookup_id, .{ .reply = .{
        .payload = "partial",
        .flags = .{ .truncated = true },
        .ttl_values_sec = &ttls,
    } }, 0));
    try testing.expectEqual(@as(usize, 1), coalescer.waiterCount(leader.lookup_id).?);

    var report = try coalescer.complete(leader.lookup_id, .{ .reply = .{
        .payload = "complete",
        .ttl_values_sec = &ttls,
    } }, 0);
    defer report.deinit();
    try testing.expectEqual(@as(usize, 1), report.deliveries.len);
    if (report.reply) |*reply| {
        try testing.expectEqualStrings("complete", reply.payloadSlice());
    } else {
        return error.ExpectedReply;
    }

    var paused = try makeKey("late-pause.example.", 1);
    paused.policy.bypass_deadline_ms = 100;
    const paused_leader = try asLeader(try join(&coalescer, &paused, 2, .udp, 512, 0));
    try testing.expectError(error.PolicyContextExpired, coalescer.complete(paused_leader.lookup_id, .{ .reply = .{
        .payload = "late",
        .ttl_values_sec = &ttls,
    } }, 100));
    var failed = try coalescer.complete(paused_leader.lookup_id, .{ .failure = .timeout }, 100);
    defer failed.deinit();
    try testing.expectEqual(c.FailureCode.timeout, failed.failure.?);
    try testing.expectError(error.PolicyContextExpired, join(&coalescer, &paused, 3, .udp, 512, 100));
}

test "C02 CNAME answers never cross view policy route or stale boundaries" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 16 });
    defer cache.deinit();

    var alias = try makeKey("alias.public.example.", 1);
    alias.view = 10;
    alias.route_generation = 1;
    alias.policy = .{ .scope_id = 100, .revision = 1 };
    const chain = [_][]const u8{"printer.iot.home.arpa."};
    const ttls = [_]u32{30};
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&alias, .{
        .payload = "alias-answer",
        .ttl_values_sec = &ttls,
        .cname_chain = &chain,
    }, 0));

    {
        var hit = try expectHit(&cache, &alias, 0);
        defer hit.deinit();
        try testing.expectEqualStrings("printer.iot.home.arpa.", hit.reply.cnameChain()[0].slice());
    }
    var other_view = alias;
    other_view.view = 20;
    try expectMiss(&cache, &other_view, 0);
    var other_policy = alias;
    other_policy.policy.scope_id = 101;
    try expectMiss(&cache, &other_policy, 0);
    var revised_policy = alias;
    revised_policy.policy.revision = 2;
    try expectMiss(&cache, &revised_policy, 0);
    var other_route = alias;
    other_route.route_generation = 2;
    try expectMiss(&cache, &other_route, 0);
    var target = try makeKey("printer.iot.home.arpa.", 1);
    target.view = 10;
    target.route_generation = 1;
    target.policy = alias.policy;
    try expectMiss(&cache, &target, 0);

    var paused = alias;
    paused.policy.pause_generation = 1;
    paused.policy.bypass_deadline_ms = 10_000;
    try expectMiss(&cache, &paused, 0);
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&paused, .{
        .payload = "paused-alias",
        .ttl_values_sec = &ttls,
        .cname_chain = &chain,
    }, 0));
    {
        var hit = try expectHit(&cache, &paused, 9999);
        defer hit.deinit();
        try testing.expectEqualStrings("paused-alias", hit.reply.payloadSlice());
    }
    try expectMiss(&cache, &paused, 10_000);
    {
        var hit = try expectHit(&cache, &alias, 10_000);
        defer hit.deinit();
        try testing.expectEqualStrings("alias-answer", hit.reply.payloadSlice());
    }
    try expectMiss(&cache, &alias, 30_000);
}

test "C01 hash lookup, lazy expiry, TTL offsets and prefetch threshold" {
    var cache = try c.Cache.init(testing.allocator, .{
        .max_entries = 8,
        .max_bytes = 1024,
        .max_reply_bytes = 128,
    });
    defer cache.deinit();

    var key = try makeKey("prefetch.example.", 1);
    const ttl = [_]u32{10};
    const offsets = [_]u16{ 4, 12 };
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&key, .{
        .payload = "0123456789abcdef",
        .ttl_values_sec = &ttl,
        .ttl_offsets = &offsets,
    }, 0));
    {
        var hit = try expectHit(&cache, &key, 0);
        defer hit.deinit();
        try testing.expect(!hit.prefetch_due);
        try testing.expectEqualSlices(u16, &offsets, hit.reply.ttl_offsets);
    }
    {
        var hit = try expectHit(&cache, &key, 9000);
        defer hit.deinit();
        try testing.expect(!hit.prefetch_due);
    }
    {
        var hit = try expectHit(&cache, &key, 9001);
        defer hit.deinit();
        try testing.expect(hit.prefetch_due);
    }
    try expectMiss(&cache, &key, 10_000);
    try testing.expectEqual(@as(usize, 0), cache.entryCount());

    var no_prefetch = try c.Cache.init(testing.allocator, .{
        .max_entries = 2,
        .prefetch_percent = 0,
    });
    defer no_prefetch.deinit();
    var k2 = try makeKey("noprefetch.example.", 1);
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&no_prefetch, &k2, "x", 10, 0));
    {
        var hit = try expectHit(&no_prefetch, &k2, 9001);
        defer hit.deinit();
        try testing.expect(!hit.prefetch_due);
    }
}

test "C01 audit-F07 only reachable same-class answers and terminal-zone negatives qualify" {
    const key = try makeKey("alias.example.", 1);
    var scratch: [c.hard_max_cname_names][]const u8 = undefined;
    const first = c.AnswerRecord{ .owner = "alias.example.", .rtype = 5, .target = "hop.example." };
    const middle = c.AnswerRecord{ .owner = "hop.example.", .rtype = 5, .target = "last.other." };
    const last = c.AnswerRecord{ .owner = "last.other.", .rtype = 1 };
    const proof = try c.proveAnswer(&key, 0, &.{ last, middle, first }, null, &scratch);
    try testing.expect(proof.cacheable and proof.has_data_answer);
    try testing.expectEqualStrings("hop.example.", proof.cname_chain[0]);
    try testing.expectEqualStrings("last.other.", proof.terminal_name);
    const soa = c.Soa{ .owner = "other.", .ttl_sec = 120, .minimum_sec = 60 };
    const negative = try c.proveAnswer(&key, 3, &.{ middle, first }, soa, &scratch);
    try testing.expect(negative.cacheable and !negative.has_data_answer);
    try testing.expectEqualStrings("last.other.", negative.cname_chain[1]);
    const incomplete = try c.proveAnswer(&key, 0, &.{first}, null, &scratch);
    try testing.expect(!incomplete.cacheable and !incomplete.has_data_answer);
    try testing.expect(!(try c.proveAnswer(&key, 0, &.{}, null, &scratch)).cacheable);

    var wrong_class = last;
    wrong_class.class = 3;
    var wrong_zone = soa;
    wrong_zone.owner = "example.";
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 0, &.{last}, null, &scratch));
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 0, &.{ first, middle, wrong_class }, null, &scratch));
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 3, &.{ first, middle, last }, soa, &scratch));
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 3, &.{ first, middle }, wrong_zone, &scratch));
    wrong_zone.owner = "ther.";
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 0, &.{ first, middle }, wrong_zone, &scratch));
    wrong_zone = soa;
    wrong_zone.class = 3;
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 0, &.{ first, middle }, wrong_zone, &scratch));
    const invalid_alias = c.AnswerRecord{ .owner = "alias.example.", .rtype = 5, .target = "bad..example." };
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 0, &.{invalid_alias}, null, &scratch));
    var loop = middle;
    loop.target = "ALIAS.example.";
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 0, &.{ loop, first }, null, &scratch));
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 0, &.{ middle, loop, first }, null, &scratch));
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 0, &.{ first, .{ .owner = "alias.example.", .rtype = 1 } }, null, &scratch));

    var direct = key;
    direct.qtype = 5;
    try testing.expect((try c.proveAnswer(&direct, 0, &.{first}, null, &scratch)).has_data_answer);
    direct.qtype = 255;
    try testing.expect((try c.proveAnswer(&direct, 0, &.{first}, null, &scratch)).has_data_answer);
    const dname = c.AnswerRecord{ .owner = "example.", .rtype = 39, .target = "other." };
    const synthesized = c.AnswerRecord{ .owner = "alias.example.", .rtype = 5, .target = "alias.other." };
    const address = c.AnswerRecord{ .owner = "alias.other.", .rtype = 1 };
    try testing.expect((try c.proveAnswer(&key, 0, &.{ synthesized, address, dname }, null, &scratch)).cacheable);
    try testing.expectError(error.InvalidAnswer, c.proveAnswer(&key, 0, &.{ first, middle, dname, last }, null, &scratch));
}

test "C02 audit-F08 owned and borrowed policy aliases retain every hop" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 1 });
    defer cache.deinit();
    const key = try makeKey("alias.example.", 1);
    const names = [_][]const u8{ "first.example.", "other.example.", "much-longer.example." };
    const spec = c.ReplySpec{ .payload = "aliases", .ttl_values_sec = &.{60}, .cname_chain = &names };
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&key, spec, 0));
    const view = (try cache.lookupView(&key, 0)).?;
    var scratch: [c.hard_max_cname_names][]const u8 = undefined;
    const warm = c.borrowAliases(view.cname_chain, &scratch);
    for (names, warm) |expected, actual| try testing.expectEqualStrings(expected, actual);
    var hit = try expectHit(&cache, &key, 0);
    defer hit.deinit();
    const held = c.borrowAliases(hit.reply.cnameChain(), &scratch);
    cache.clear();
    for (names, held) |expected, actual| try testing.expectEqualStrings(expected, actual);
    try testing.expectEqual(c.PutResult.skipped_uncacheable_scope, try cache.put(&key, .{
        .payload = "cycle",
        .ttl_values_sec = &.{60},
        .cname_chain = &.{ "one.example.", "two.example.", "ONE.example." },
    }, 0));
    try expectMiss(&cache, &key, 0);
}

test "C01 audit-F11 NX reuse distinguishes question replay from matched route cuts" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 8 });
    defer cache.deinit();
    const nx = try makeKey("Example.Net.", 1);
    const spec = c.ReplySpec{
        .payload = "original question and SOA",
        .rcode = c.rcode_nxdomain,
        .soa = .{ .owner = "net.", .ttl_sec = 120, .minimum_sec = 60 },
        .ttl_offsets = &.{12},
    };
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&nx, spec, 0));
    for ([_]u16{ 1, 28, 16 }) |qtype| {
        const key = try makeKey("eXample.NET.", qtype);
        const hit = (try cache.lookupView(&key, 0)).?;
        try testing.expectEqual(c.EntryKind.negative_nxdomain, hit.kind);
        try testing.expectEqual(qtype == 1, hit.exact_question);
        try testing.expectEqual(qtype == 1, hit.ttl_offsets.len != 0);
    }
    var child = try makeKey("x.lab.example.net.", 1);
    const cut = (try cache.lookupView(&child, 0)).?;
    try testing.expect(!cut.exact_question and cut.ttl_offsets.len == 0);
    child.route_namespace = child_namespace;
    try expectMiss(&cache, &child, 0);
    var local = nx;
    local.route_namespace = parent_namespace;
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&local, spec, 0));
    try expectMiss(&cache, &child, 0);
    child.route_namespace = parent_namespace;
    try testing.expectEqualStrings("example.net.", (try cache.lookupView(&child, 0)).?.matched_name.slice());
    child.options.edns_present = true;
    try expectMiss(&cache, &child, 0);
    child.options.edns_present = false;
    child.route_namespace = 0;
    local.route_namespace = 0;
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&local, spec, 0));
    try expectMiss(&cache, &child, 0);
    try testing.expect((try cache.lookupView(&local, 0)).?.exact_question);

    // An expired exact answer falls back to the same owner's other-qtype cut.
    // Only the producing question may replay TTL offsets or trigger prefetch.
    var other = nx;
    other.qtype = 28;
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &other, "address", 56, 0));
    try testing.expect((try cache.lookupView(&other, 55_999)).?.exact_question);
    var fallback = try expectHit(&cache, &other, 56_000);
    defer fallback.deinit();
    try testing.expectEqual(c.EntryKind.negative_nxdomain, fallback.kind);
    try testing.expect(!fallback.exact_question and !fallback.prefetch_due);
    try testing.expectEqual(@as(usize, 0), fallback.reply.ttl_offsets.len);
    const original = (try cache.lookupView(&nx, 56_000)).?;
    try testing.expect(original.exact_question and original.prefetch_due);
    try testing.expectEqualSlices(u16, &.{12}, original.ttl_offsets);
}

test "C01 audit-F12 effective SOA and per-record age expire at the freshness boundary" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4, .prefetch_percent = 0, .max_negative_ttl_sec = 60 });
    defer cache.deinit();
    const key = try makeKey("absent.example.", 1);
    for ([_]c.Soa{
        .{ .ttl_sec = 120, .minimum_sec = 60 },
        .{ .ttl_sec = 60, .minimum_sec = 120 },
        .{ .ttl_sec = 300, .minimum_sec = 120 },
    }) |soa| {
        for ([_]u64{ 0, 55, 60, 61, c.max_u64 }) |age| {
            const spec = c.ReplySpec{ .payload = "SOA", .rcode = 3, .soa = soa, .age_sec = age };
            const result = try cache.put(&key, spec, 0);
            if (age >= 60) {
                try testing.expectEqual(c.PutResult.skipped_zero_ttl, result);
                try expectMiss(&cache, &key, 0);
                continue;
            }
            try testing.expectEqual(c.PutResult.inserted, result);
            const hit = (try cache.lookupView(&key, 0)).?;
            try testing.expectEqual(@as(u32, if (age == 0) 60 else 5), hit.remaining_ttl_sec);
            try testing.expectEqual(age, hit.elapsed_sec);
            const expiry = (60 - age) * 1000;
            var last = try expectHit(&cache, &key, expiry - 1000);
            defer last.deinit();
            try testing.expectEqual(@as(u32, 1), last.remaining_ttl_sec);
            try testing.expectEqual(@as(u64, 59), last.elapsed_sec);
            try expectMiss(&cache, &key, expiry);
        }
    }
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&key, .{
        .payload = "alias NODATA",
        .nodata = true,
        .cname_chain = &.{"other.example."},
        .soa = .{ .ttl_sec = 120, .minimum_sec = 120 },
        .ttl_values_sec = &.{ 30, 120 },
        .age_sec = 25,
    }, 0));
    try testing.expectEqual(@as(u32, 5), (try cache.lookupView(&key, 0)).?.remaining_ttl_sec);
    try expectMiss(&cache, &key, 5000);
    try testing.expectEqual(c.PutResult.inserted, try cache.put(&key, .{
        .payload = "positive",
        .ttl_values_sec = &.{ 120, 60 },
        .age_sec = 55,
    }, 0));
    const positive = (try cache.lookupView(&key, 4000)).?;
    try testing.expectEqual(@as(u64, 59), positive.elapsed_sec);
    try testing.expectEqual(@as(u32, 1), positive.remaining_ttl_sec);
    try expectMiss(&cache, &key, 5000);
    try testing.expectEqual(c.PutResult.skipped_zero_ttl, try putPositive(&cache, &key, "bad", 0x80000001, 0));
    try testing.expectEqual(c.PutResult.skipped_zero_ttl, try putNegative(&cache, &key, "bad", 3, 0x80000001, 60, 0));
    try expectMiss(&cache, &key, 0);
}

test "C01 audit-F18 failed refresh cooldown neither extends nor replaces clipped warm data" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 2, .refresh_cooldown_ms = 5000 });
    defer cache.deinit();
    var key = try makeKey("hot.example.", 1);
    key.policy.bypass_deadline_ms = 60_000;
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &key, "warm", 3600, 0));
    try testing.expect(!(try cache.lookupView(&key, 54_000)).?.prefetch_due);
    try testing.expect((try cache.lookupView(&key, 54_001)).?.prefetch_due);
    cache.noteRefreshFailure(&key, 54_001);
    const warm = (try cache.lookupView(&key, 59_000)).?;
    try testing.expect(!warm.prefetch_due);
    try testing.expectEqualStrings("warm", warm.payload);
    try testing.expect((try cache.lookupView(&key, 59_001)).?.prefetch_due);
    cache.noteRefreshFailure(&key, 59_001);
    try expectMiss(&cache, &key, 60_000);
    key.policy.bypass_deadline_ms = null;
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &key, "warm", 60, 0));
    cache.noteRefreshFailure(&key, 55_000);
    try testing.expectEqual(c.PutResult.replaced, try putPositive(&cache, &key, "fresh", 2, 55_001));
    const fresh = (try cache.lookupView(&key, 56_999)).?;
    try testing.expectEqualStrings("fresh", fresh.payload);
    try testing.expect(fresh.prefetch_due);
    try expectMiss(&cache, &key, 57_001);
}

test "C02 audit-F18 refresh burst reserves foreground slots and a real waiter can join" {
    var coalescer = try c.Coalescer.init(testing.allocator, .{ .max_pending = 4, .max_waiters_per_lookup = 1 });
    defer coalescer.deinit();
    const hot = try makeKey("a.hot.example.", 1);
    const leader = coalescer.beginRefresh(&hot, 0).?;
    try testing.expect(coalescer.beginRefresh(&hot, 0) == null);
    try testing.expectEqual(@as(usize, 0), coalescer.waiterCount(leader.lookup_id).?);
    for ([_][]const u8{ "b.hot.example.", "c.hot.example." }) |name| {
        const key = try makeKey(name, 1);
        try testing.expect(coalescer.beginRefresh(&key, 0) != null);
    }
    const cold = try makeKey("cold.example.", 1);
    try testing.expect(coalescer.beginRefresh(&cold, 0) == null);
    const client = try asLeader(try join(&coalescer, &cold, 1, .udp, 512, 0));
    const waiter = try asFollower(try join(&coalescer, &hot, 2, .tcp, 4096, 0));
    try testing.expectEqual(leader.lookup_id, waiter.lookup_id);
    var report = try coalescer.complete(leader.lookup_id, .{ .failure = .timeout }, 1);
    defer report.deinit();
    try testing.expectEqual(@as(usize, 1), report.deliveries.len);
    try testing.expectEqual(@as(u16, 2), report.deliveries[0].client.id);
    try testing.expect(coalescer.isPending(client.lookup_id));
    try expectLookupRemoved(coalescer.cancel(client));
    const next = coalescer.beginRefresh(&hot, 2).?;
    try expectLookupRemoved(coalescer.cancel(next));

    var single = try c.Coalescer.init(testing.allocator, .{ .max_pending = 1 });
    defer single.deinit();
    try testing.expect(single.beginRefresh(&hot, 0) == null);
    _ = try asLeader(try join(&single, &cold, 1, .udp, 512, 0));
}

test "C01 audit-F24 suffix probes agree with longest live route cut across capacities" {
    const cuts = [_]struct { name: []const u8, ttl: u32, route: u16 = public_namespace }{
        .{ .name = "example.net.", .ttl = 100 },
        .{ .name = "one.example.net.", .ttl = 10 },
        .{ .name = "two.one.example.net.", .ttl = 5 },
        .{ .name = "x.two.one.example.net.", .ttl = 80, .route = child_namespace },
        .{ .name = "ample.net.", .ttl = 90 },
        .{ .name = "other.org.", .ttl = 100 },
        .{ .name = "org.", .ttl = 200 },
    };
    for ([_]usize{ 16, 256, 16_384 }) |capacity| {
        var cache = try c.Cache.init(testing.allocator, .{ .max_entries = capacity });
        defer cache.deinit();
        const miss = try makeKey("unrelated.invalid.", 28);
        try expectMiss(&cache, &miss, 0);
        try testing.expectEqual(@as(usize, 0), cache.negativeCutCount());
        try testing.expectEqual(@as(u64, 0), cache.cutProbeCount());
        const first = try makeKey("cut.example.", 1);
        _ = try putNegative(&cache, &first, "cut", 3, 1, 1, 0);
        try testing.expectEqual(@as(usize, 1), cache.negativeCutCount());
        try expectMiss(&cache, &miss, 0);
        try expectMiss(&cache, &miss, 1000);
        try testing.expect(cache.cutProbeCount() <= 6);
        const child = try makeKey("below.cut.example.", 16);
        try expectMiss(&cache, &child, 1000);
        try testing.expectEqual(@as(usize, 0), cache.entryCount());
        try testing.expectEqual(@as(usize, 0), cache.negativeCutCount());

        // Fill the rest of the table with unrelated owners in the same context.
        // None can be an ancestor of the oracle questions below.
        for (0..capacity - cuts.len) |i| {
            var buf: [32]u8 = undefined;
            const key = try makeKey(try std.fmt.bufPrint(&buf, "fill-{d}.test.", .{i}), 1);
            _ = try putNegative(&cache, &key, "", c.rcode_nxdomain, 600, 600, 1000);
        }
        for (cuts) |cut| {
            var key = try makeKey(cut.name, 1);
            key.route_namespace = cut.route;
            _ = try putNegative(&cache, &key, cut.name, 3, cut.ttl, cut.ttl, 1000);
        }
        try testing.expectEqual(capacity, cache.negativeCutCount());
        for ([_]u64{ 0, 5, 10, 100, 200 }) |seconds| {
            for ([_][]const u8{ "x.two.one.example.net.", "y.one.example.net.", "badexample.net.", "other.org.", "x.org.", "absent.invalid." }) |name| {
                const query = try makeKey(name, 28);
                var best: ?usize = null;
                for (cuts, 0..) |cut, i| {
                    if (cut.route != query.route_namespace or seconds >= cut.ttl) continue;
                    if (!std.mem.endsWith(u8, name, cut.name)) continue;
                    if (name.len > cut.name.len and name[name.len - cut.name.len - 1] != '.') continue;
                    if (best == null or cut.name.len > cuts[best.?].name.len) best = i;
                }
                const before = cache.cutProbeCount();
                const hit = try cache.lookupView(&query, 1000 + seconds * 1000);
                // One bucket per label plus collisions in this fixed corpus.
                var labels: u64 = 0;
                for (name) |byte| labels += @intFromBool(byte == '.');
                try testing.expect(cache.cutProbeCount() - before <= 6 * labels);
                if (best) |i| {
                    try testing.expectEqualStrings(cuts[i].name, hit.?.payload);
                    try testing.expectEqualStrings(cuts[i].name, hit.?.matched_name.slice());
                    try testing.expectEqual(cuts[i].ttl - @as(u32, @intCast(seconds)), hit.?.remaining_ttl_sec);
                    try testing.expect(!hit.?.exact_question);
                } else try testing.expect(hit == null);
            }
        }
    }
}

test "C01 audit-F24 full cache hits replacements and evictions match a linear LRU oracle" {
    const Resident = struct { qtype: u16, last_use: usize, ttl: u32 = 60 };
    for ([_]usize{ 16, 256, 16_384 }) |capacity| {
        var cache = try c.Cache.init(testing.allocator, .{ .max_entries = capacity });
        defer cache.deinit();
        const residents = try testing.allocator.alloc(Resident, capacity);
        defer testing.allocator.free(residents);
        var key = try makeKey("packed.example.", 1);
        for (residents, 0..) |*item, i| {
            key.qtype = @intCast(i + 1);
            try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &key, "", 60, 0));
            item.* = .{ .qtype = key.qtype, .last_use = i };
        }
        for (0..32) |round| {
            const touched = &residents[(round * 17) % capacity];
            key.qtype = touched.qtype;
            if (round % 2 == 0) {
                try testing.expectEqual(touched.ttl, (try cache.lookupView(&key, 0)).?.initial_ttl_sec);
            } else {
                touched.ttl += 1;
                try testing.expectEqual(c.PutResult.replaced, try putPositive(&cache, &key, "", touched.ttl, 0));
            }
            touched.last_use = capacity + round * 2;
            var victim = &residents[0];
            for (residents[1..]) |*item| {
                if (item.last_use < victim.last_use) victim = item;
            }
            const old_type = victim.qtype;
            key.qtype = @intCast(capacity + round + 1);
            try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &key, "", 60, 0));
            victim.* = .{ .qtype = key.qtype, .last_use = touched.last_use + 1 };
            key.qtype = old_type;
            try expectMiss(&cache, &key, 0);
        }
        try testing.expectEqual(capacity, cache.entryCount());
        try testing.expectEqual(@as(u64, 0), cache.expiryProbeCount());
        try testing.expectEqual(@as(u64, 0), cache.cutProbeCount());
        for (residents) |item| {
            key.qtype = item.qtype;
            try testing.expectEqual(item.ttl, (try cache.lookupView(&key, 0)).?.initial_ttl_sec);
        }

        // A single cut among live exact answers must not turn a miss into a
        // capacity scan, even at the maximum legal DNS name depth.
        try testing.expectEqual(c.PutResult.replaced, try putNegative(&cache, &key, "nx", c.rcode_nxdomain, 1, 1, 0));
        key.qtype = residents[0].qtype;
        try testing.expectEqual(c.EntryKind.positive, (try cache.lookupView(&key, 0)).?.kind);
        try testing.expectEqual(@as(u64, 0), cache.cutProbeCount());
        var deep: [c.max_name_len]u8 = @splat('.');
        for (0..c.max_labels) |i| deep[2 * i] = 'a';
        const miss = try makeKey(&deep, 28);
        try expectMiss(&cache, &miss, 0);
        try testing.expect(cache.cutProbeCount() >= c.max_labels and cache.cutProbeCount() <= 2 * c.max_labels);
        const child = try makeKey("below.packed.example.", 28);
        try testing.expectEqualStrings("nx", (try cache.lookupView(&child, 999)).?.payload);
        try expectMiss(&cache, &child, 1000);
        try testing.expectEqual(capacity - 1, cache.entryCount());
        try testing.expectEqual(@as(usize, 0), cache.negativeCutCount());
        const before = cache.cutProbeCount();
        try expectMiss(&cache, &miss, 1000);
        try testing.expectEqual(before, cache.cutProbeCount());
    }
}

test "C01 audit-F24 pressure reuses the lowest hole and reclaims the first expired slot" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 5 });
    defer cache.deinit();
    const keep = try makeKey("keep.example.", 1);
    const low = try makeKey("low.example.", 1);
    const early = try makeKey("early.example.", 1);
    const other = try makeKey("other.example.", 1);
    const high = try makeKey("high.example.", 1);
    _ = try putPositive(&cache, &keep, "live", 60, 0);
    _ = try putPositive(&cache, &low, "", 1, 0);
    _ = try putPositive(&cache, &early, "", 2, 0);
    _ = try putPositive(&cache, &other, "", 60, 0);
    _ = try putPositive(&cache, &high, "", 1, 0);
    try expectMiss(&cache, &low, 1000);
    try expectMiss(&cache, &high, 1000);
    _ = try putNegative(&cache, &low, "cut", c.rcode_nxdomain, 2, 2, 1000);
    _ = try putPositive(&cache, &high, "", 2, 1000);
    // Both the global LRU and the earliest deadline differ from the first
    // expired slot. Reclaim exactly that slot, not the whole expired set.
    const fresh = try makeKey("fresh.example.", 1);
    _ = try putPositive(&cache, &fresh, "", 60, 3000);
    try testing.expectEqual(@as(usize, 0), cache.negativeCutCount());
    try testing.expectEqual(c.PutResult.replaced, try putPositive(&cache, &high, "new", 60, 3000));
    try testing.expectEqual(@as(usize, 1), cache.purgeExpired(3000));
    try testing.expectEqualStrings("live", (try cache.lookupView(&keep, 3000)).?.payload);
    try testing.expectEqualStrings("new", (try cache.lookupView(&high, 3000)).?.payload);
    try testing.expectEqual(@as(usize, 0), cache.purgeExpired(3000));
}

test "C01 audit-F24 failure pressure stays separate and normal pressure compares both LRUs" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4, .max_failure_entries = 2 });
    defer cache.deinit();
    const good = try makeKey("good.example.", 1);
    const other = try makeKey("other.example.", 1);
    const a = try makeKey("a.example.", 1);
    const b = try makeKey("b.example.", 1);
    const d = try makeKey("d.example.", 1);
    _ = try putPositive(&cache, &good, "warm", 60, 0);
    _ = try putFailure(&cache, &a, "a", c.rcode_servfail, 2, 0);
    _ = try putFailure(&cache, &b, "b", c.rcode_servfail, 5, 0);
    _ = try putPositive(&cache, &other, "live", 60, 0);
    try testing.expectEqualStrings("a", (try cache.lookupView(&a, 1000)).?.payload);
    _ = try putFailure(&cache, &d, "d", c.rcode_servfail, 5, 1000);
    try expectMiss(&cache, &b, 1000);
    try testing.expectEqualStrings("a", (try cache.lookupView(&a, 1999)).?.payload);
    _ = try putFailure(&cache, &b, "b", c.rcode_servfail, 5, 2000);
    try testing.expectEqual(@as(usize, 2), cache.failureCount());
    try testing.expectEqualStrings("warm", (try cache.lookupView(&good, 2000)).?.payload);
    try testing.expectEqualStrings("live", (try cache.lookupView(&other, 2000)).?.payload);
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &a, "recovered", 60, 2000));
    try expectMiss(&cache, &d, 2000);
    try testing.expectEqualStrings("b", (try cache.lookupView(&b, 2000)).?.payload);
    try testing.expectEqual(@as(usize, 1), cache.failureCount());

    cache.clear();
    for ([_]*const c.Key{ &good, &other, &a, &b }, 0..) |key, i| {
        _ = try putPositive(&cache, key, "warm", if (i < 2) 1 else 60, 3000);
    }
    try testing.expectEqual(c.PutResult.skipped_failure_limit, try putFailure(&cache, &d, "", c.rcode_servfail, 1, 3999));
    try testing.expectEqual(c.PutResult.inserted, try putFailure(&cache, &d, "", c.rcode_servfail, 1, 4000));
    try testing.expectEqual(@as(usize, 3), cache.entryCount());
    try testing.expectEqual(@as(usize, 1), cache.failureCount());
}

test "C01 audit-F24 replacing a middle cut and expiring the head promotes the surviving ancestor" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4 });
    defer cache.deinit();
    const a = try makeKey("cut.example.", 1);
    const aaaa = try makeKey("cut.example.", 28);
    const txt = try makeKey("cut.example.", 16);
    const child = try makeKey("below.cut.example.", 1);
    const old = try makeKey("old.example.", 1);
    _ = try putNegative(&cache, &a, "first", c.rcode_nxdomain, 60, 60, 0);
    _ = try putNegative(&cache, &aaaa, "middle", c.rcode_nxdomain, 60, 60, 0);
    _ = try putNegative(&cache, &txt, "last", c.rcode_nxdomain, 1, 1, 0);
    _ = try putPositive(&cache, &old, "", 60, 0);
    try testing.expectEqual(c.PutResult.replaced, try putPositive(&cache, &aaaa, "exact", 60, 0));
    try testing.expectEqualStrings("last", (try cache.lookupView(&child, 999)).?.payload);
    try testing.expectEqualStrings("first", (try cache.lookupView(&child, 1000)).?.payload);
    try testing.expectEqual(@as(usize, 1), cache.negativeCutCount());
    // The subtree hit touched A, so the first live victim is now `old`.
    for ([_][]const u8{ "new.example.", "newer.example." }) |name| {
        const fresh = try makeKey(name, 1);
        _ = try putPositive(&cache, &fresh, "", 60, 1000);
    }
    try expectMiss(&cache, &old, 1000);
    try testing.expectEqualStrings("first", (try cache.lookupView(&child, 1000)).?.payload);
    try testing.expectEqualStrings("exact", (try cache.lookupView(&aaaa, 1000)).?.payload);
}

test "C01 audit-F24 sequence wrap breaks eviction ties by store sequence then slot" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 3 });
    defer cache.deinit();
    const keys = [_]c.Key{
        try makeKey("a.example.", 1), try makeKey("b.example.", 1), try makeKey("c.example.", 1),
        try makeKey("d.example.", 1), try makeKey("e.example.", 1), try makeKey("f.example.", 1),
    };
    for (keys[0..3]) |*key| _ = try putPositive(&cache, key, "old", 60, 0);
    cache.sequence = c.max_u64;
    try testing.expectEqualStrings("old", (try cache.lookupView(&keys[2], 0)).?.payload);
    // A and C now both have use=1. A was stored first. D then occupies
    // slot zero with use=store=2, tied with B in slot one.
    for (keys[3..], [_]usize{ 0, 2, 3 }) |*key, victim| {
        _ = try putPositive(&cache, key, "new", 60, 0);
        try expectMiss(&cache, &keys[victim], 0);
    }
    try testing.expectEqualStrings("old", (try cache.lookupView(&keys[1], 0)).?.payload);
}

test "C01 audit-F29 only exhausted foreground timeouts suppress exact retries for five seconds" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 4, .max_failure_entries = 1 });
    defer cache.deinit();
    const key = try makeKey("outage.example.", 1);
    const timeout = c.ResolutionFailure{ .code = .timeout, .exhausted = true, .refresh = false };
    for ([_]c.FailureCode{ .cancelled, .policy_denied, .loop_detected, .no_route, .upstream_error, .refused }) |code| {
        var ineligible = timeout;
        ineligible.code = code;
        _ = try cache.putResolutionFailure(&key, ineligible, 0);
    }
    _ = try cache.putResolutionFailure(&key, .{ .code = .timeout, .exhausted = false, .refresh = false }, 0);
    _ = try cache.putResolutionFailure(&key, .{ .code = .timeout, .exhausted = true, .refresh = true }, 0);
    try expectMiss(&cache, &key, 0);
    try testing.expectEqual(c.PutResult.inserted, try cache.putResolutionFailure(&key, timeout, 0));
    const hit = (try cache.lookupView(&key, 4999)).?;
    try testing.expectEqual(c.EntryKind.failure, hit.kind);
    try testing.expectEqual(c.rcode_servfail, hit.rcode);
    try testing.expect(!hit.prefetch_due);
    const child = try makeKey("sub.outage.example.", 1);
    try expectMiss(&cache, &child, 4999);
    var other = key;
    other.route_namespace = child_namespace;
    try expectMiss(&cache, &other, 4999);
    other = key;
    other.view = 1;
    try expectMiss(&cache, &other, 4999);
    other = key;
    other.policy.revision = 3;
    try expectMiss(&cache, &other, 4999);
    try expectMiss(&cache, &key, 5000);
    try testing.expectEqual(c.PutResult.inserted, try putPositive(&cache, &key, "recovered", 60, 5000));
    _ = try cache.putResolutionFailure(&key, timeout, 5001);
    _ = try cache.putResolutionFailure(&key, .{ .code = .timeout, .exhausted = true, .refresh = true }, 60_000);
    try testing.expectEqualStrings("recovered", (try cache.lookupView(&key, 64_999)).?.payload);
    try expectMiss(&cache, &key, 65_000);
}

test "C01 audit-F24 exact answers outrank cuts and replacement unlinks only its own cut" {
    var cache = try c.Cache.init(testing.allocator, .{ .max_entries = 2 });
    defer cache.deinit();
    const a = try makeKey("scope.example.", 1);
    const aaaa = try makeKey("scope.example.", 28);
    const child = try makeKey("deep.scope.example.", 16);
    _ = try putNegative(&cache, &a, "first", 3, 60, 60, 0);
    _ = try putNegative(&cache, &aaaa, "second", 3, 60, 60, 0);
    try testing.expectEqualStrings("first", (try cache.lookupView(&a, 0)).?.payload);
    try testing.expectEqualStrings("second", (try cache.lookupView(&child, 0)).?.payload);
    try testing.expectEqual(c.PutResult.replaced, try putPositive(&cache, &aaaa, "address", 60, 0));
    try testing.expectEqualStrings("first", (try cache.lookupView(&child, 0)).?.payload);
    try testing.expectEqualStrings("address", (try cache.lookupView(&aaaa, 0)).?.payload);
    const unrelated = try makeKey("other.example.", 1);
    _ = try putPositive(&cache, &unrelated, "evict", 60, 0);
    try expectMiss(&cache, &child, 0);
}

test "C02 audit-F18 cancelling refresh ownership preserves only live foreground waiters" {
    var coalescer = try c.Coalescer.init(testing.allocator, .{ .max_pending = 2 });
    defer coalescer.deinit();
    const key = try makeKey("refresh.example.", 1);
    const owner = coalescer.beginRefresh(&key, 0).?;
    const first = try asFollower(try join(&coalescer, &key, 1, .udp, 512, 0));
    try expectWaiterRemoved(coalescer.cancel(first));
    const second = try asFollower(try join(&coalescer, &key, 2, .udp, 512, 0));
    const promoted = switch (coalescer.cancel(owner)) {
        .leader_promoted => |handle| handle,
        else => return error.ExpectedPromotion,
    };
    try testing.expectEqual(second.ticket, promoted.ticket);
    try expectLookupRemoved(coalescer.cancel(promoted));
    const unattended = coalescer.beginRefresh(&key, 0).?;
    var report = try coalescer.complete(unattended.lookup_id, .{ .reply = .{ .payload = "fresh" } }, 1);
    defer report.deinit();
    try testing.expectEqual(@as(usize, 0), report.deliveries.len);
    try testing.expect(!coalescer.isPending(unattended.lookup_id));
}
