// Deterministic, host-portable statistics tests. No sockets, wall clock, or IO.
const std = @import("std");
const stats = @import("stats");

const testing = std.testing;

const Expected = struct {
    queries: u64 = 0,
    forwarded: u64 = 0,
    cached: u64 = 0,
    blocked: u64 = 0,
    local: u64 = 0,
    coalesced: u64 = 0,
    failed: u64 = 0,
    denied: u64 = 0,
    physical_sends: u64 = 0,
};

fn expectCounter(counter: stats.CounterSnapshot, expected: Expected) !void {
    try testing.expectEqual(expected.queries, counter.queries);
    try testing.expectEqual(expected.forwarded, counter.forwarded);
    try testing.expectEqual(expected.cached, counter.cached);
    try testing.expectEqual(expected.blocked, counter.blocked);
    try testing.expectEqual(expected.local, counter.local);
    try testing.expectEqual(expected.coalesced, counter.coalesced);
    try testing.expectEqual(expected.failed, counter.failed);
    try testing.expectEqual(expected.denied, counter.denied);
    try testing.expectEqual(expected.physical_sends, counter.physical_sends);
    try testing.expect(counter.reconciles());
    if (!counter.queries_saturated) try testing.expect(counter.exactReconciliation());
}

fn expectHost(snapshot: *const stats.Snapshot, key: stats.HostKey, expected: Expected) !void {
    const host = snapshot.findHost(key) orelse return error.MissingHost;
    try expectCounter(host.counter, expected);
}

fn expectVlan(snapshot: *const stats.Snapshot, vlan: stats.VlanId, expected: Expected) !void {
    const view = snapshot.findVlan(vlan) orelse return error.MissingVlan;
    try expectCounter(view.total, expected);
}

fn makeMeta(epoch: u64, sequence: u64) stats.SnapshotMeta {
    return .{
        .epoch = epoch,
        .sequence = sequence,
        .window = .{ .start_ms = 0, .end_ms = 1000 },
        .published_at_ms = 1000,
    };
}

fn registered(id: stats.RegistryId) stats.HostKey {
    return .{ .registered = id };
}

fn provisional(space: stats.SpaceId, epoch: u64, ip: stats.IpKey) stats.HostKey {
    return .{ .provisional = .{ .space = space, .epoch = epoch, .ip = ip } };
}

fn ip4(a: u8, b: u8, c: u8, d: u8) stats.IpKey {
    return .{ .v4 = .{ a, b, c, d } };
}

fn ip6(last: u8) stats.IpKey {
    var bytes: [16]u8 = @splat(0);
    bytes[0] = 0xfd;
    bytes[1] = 0x42;
    bytes[15] = last;
    return .{ .v6 = bytes };
}

fn question(
    worker: *stats.Worker,
    host: stats.HostKey,
    vlan: stats.VlanId,
    now_ms: u64,
    sends: usize,
    terminal: stats.Terminal,
) !stats.Outcome {
    const ticket = try worker.admit(host, vlan, now_ms);
    var i: usize = 0;
    while (i < sends) : (i += 1) try worker.recordUpstreamSend(ticket);
    return worker.complete(ticket, terminal);
}

fn flushMerge(
    worker: *stats.Worker,
    aggregator: *stats.Aggregator,
    allocator: std.mem.Allocator,
) !stats.MergeStatus {
    var batch = try worker.flush(allocator);
    defer batch.deinit(allocator);
    return aggregator.mergeBatch(&batch);
}

fn testConfig() stats.Config {
    return .{
        .max_vlans = 8,
        .max_known_hosts = 32,
        .max_unknown_hosts = 32,
        .max_workers = 4,
        .max_pending = 32,
        .worker_max_entries = 128,
    };
}

fn counterWith(outcome: stats.Outcome, count: u64, sends: u64) stats.Counter {
    var counter = stats.Counter{};
    counter.addOutcomeCount(outcome, count);
    counter.addPhysicalSendCount(sends);
    return counter;
}

fn provisionalEpoch(key: stats.HostKey) u64 {
    return switch (key) {
        .provisional => |p| p.epoch,
        .registered => 0,
    };
}

fn provisionalSpace(key: stats.HostKey) stats.SpaceId {
    return switch (key) {
        .provisional => |p| p.space,
        .registered => 0,
    };
}

fn isRegistered(key: stats.HostKey, id: stats.RegistryId) bool {
    return switch (key) {
        .registered => |value| value == id,
        .provisional => false,
    };
}

// ---------------------------------------------------------------------------
// S01: exact fixture, terminal precedence, retries, failures and epochs.

test "S01 exact fixture reconciles per host VLAN and global" {
    const alloc = testing.allocator;
    const config = testConfig();
    var aggregator = try stats.Aggregator.init(alloc, config, 7);
    defer aggregator.deinit();
    var worker = try stats.Worker.init(alloc, config, 7, 0);
    defer worker.deinit();

    const a = registered(101);
    const b = registered(202);

    // A leads the public miss; B joins before its terminal completion.
    const lead = try worker.admit(a, 10, 0);
    const follower = try worker.admit(b, 20, 0);
    try worker.recordUpstreamSend(lead);
    try testing.expectEqual(stats.Outcome.forwarded, try worker.complete(lead, .{ .lookup = .forwarded }));
    try testing.expectEqual(stats.Outcome.coalesced, try worker.complete(follower, .{ .lookup = .coalesced }));

    // A repeats after completion (warm cache), then blocks and resolves PTR.
    try testing.expectEqual(stats.Outcome.cached, try question(&worker, a, 10, 1, 0, .{ .lookup = .cached }));
    try testing.expectEqual(stats.Outcome.blocked, try question(&worker, a, 10, 2, 0, .{
        .filter_blocked = true,
        .lookup = .cached,
    }));
    try testing.expectEqual(stats.Outcome.forwarded, try question(&worker, a, 10, 3, 1, .{ .lookup = .forwarded }));

    // B: blocked, local, forbidden view, timeout after two physical sends.
    try testing.expectEqual(stats.Outcome.blocked, try question(&worker, b, 20, 4, 0, .{
        .filter_blocked = true,
        .lookup = .cached,
    }));
    try testing.expectEqual(stats.Outcome.local, try question(&worker, b, 20, 5, 0, .{ .lookup = .local }));
    try testing.expectEqual(stats.Outcome.denied, try question(&worker, b, 20, 6, 0, .{
        .access_denied = true,
        .lookup = .cached,
    }));
    try testing.expectEqual(stats.Outcome.failed, try question(&worker, b, 20, 7, 2, .{ .lookup = .failed }));

    try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&worker, &aggregator, alloc));
    var snapshot = try aggregator.snapshot(alloc, makeMeta(7, 1));
    defer snapshot.deinit(alloc);

    try expectHost(&snapshot, a, .{ .queries = 4, .forwarded = 2, .cached = 1, .blocked = 1, .physical_sends = 2 });
    try expectHost(&snapshot, b, .{ .queries = 5, .blocked = 1, .local = 1, .coalesced = 1, .failed = 1, .denied = 1, .physical_sends = 2 });
    try expectVlan(&snapshot, 10, .{ .queries = 4, .forwarded = 2, .cached = 1, .blocked = 1, .physical_sends = 2 });
    try expectVlan(&snapshot, 20, .{ .queries = 5, .blocked = 1, .local = 1, .coalesced = 1, .failed = 1, .denied = 1, .physical_sends = 2 });
    try expectCounter(snapshot.global, .{
        .queries = 9,
        .forwarded = 2,
        .cached = 1,
        .blocked = 2,
        .local = 1,
        .coalesced = 1,
        .failed = 1,
        .denied = 1,
        .physical_sends = 4,
    });

    try testing.expectEqual(@as(usize, 2), snapshot.hosts.len);
    try testing.expectEqual(@as(usize, 2), snapshot.vlans.len);
    try testing.expect(snapshot.reconcilesExact());
    try testing.expectEqual(@as(u64, 9), snapshot.aux.admitted);
    try testing.expectEqual(@as(u64, 0), snapshot.pending);
    try expectCounter(snapshot.overflow.host_overflow, .{});
    try expectCounter(snapshot.overflow.vlan_overflow, .{});
    try testing.expectEqual(@as(u64, 0), snapshot.overflow.host_table_rejections);
    try testing.expectEqual(@as(u64, 0), snapshot.overflow.vlan_table_rejections);

    const blocked_ratio = stats.blockedRatio(snapshot.global);
    try testing.expect(blocked_ratio.isAvailable());
    try testing.expectEqual(stats.RatioKind.blocked_over_queries, blocked_ratio.kind);
    try testing.expectEqual(@as(u64, 2), blocked_ratio.numerator);
    try testing.expectEqual(@as(u64, 9), blocked_ratio.denominator);
    try testing.expectEqual(@as(?u64, 222222), blocked_ratio.value_per_million);

    const cache_ratio = stats.cacheRatio(snapshot.global);
    try testing.expectEqual(stats.RatioKind.cached_over_queries, cache_ratio.kind);
    try testing.expectEqual(@as(?u64, 111111), cache_ratio.value_per_million);
    const lookup_ratio = stats.cacheLookupRatio(snapshot.global);
    try testing.expectEqual(stats.RatioKind.cached_over_cacheable_lookups, lookup_ratio.kind);
    try testing.expectEqual(@as(u64, 3), lookup_ratio.denominator);
    try testing.expectEqual(@as(?u64, 333333), lookup_ratio.value_per_million);
}

test "S01 duplicate retries coalescing negative answers and precedence" {
    const alloc = testing.allocator;
    const config = testConfig();
    var aggregator = try stats.Aggregator.init(alloc, config, 8);
    defer aggregator.deinit();
    var worker = try stats.Worker.init(alloc, config, 8, 0);
    defer worker.deinit();
    const host = registered(9);

    const duplicate = try worker.admit(host, 10, 0);
    try testing.expectEqual(stats.Outcome.forwarded, try worker.complete(duplicate, .{ .lookup = .forwarded }));
    try testing.expectError(error.QuestionAlreadyCompleted, worker.complete(duplicate, .{ .lookup = .cached }));
    var wrong_epoch = duplicate;
    wrong_epoch.epoch = 99;
    try testing.expectError(error.InvalidTicket, worker.complete(wrong_epoch, .{ .lookup = .cached }));

    // Independent client retries are separate admitted questions.
    _ = try question(&worker, host, 10, 1, 0, .{ .lookup = .cached });
    _ = try question(&worker, host, 10, 2, 0, .{ .lookup = .cached });

    // Physical retries do not create forwarded outcomes when resolution fails.
    _ = try question(&worker, host, 10, 3, 2, .{ .lookup = .failed });
    // A policy block wins over a forwarded lookup but retains its send.
    _ = try question(&worker, host, 10, 4, 1, .{
        .filter_blocked = true,
        .lookup = .forwarded,
    });
    // Access denial wins over both block and lookup method.
    _ = try question(&worker, host, 10, 5, 0, .{
        .access_denied = true,
        .filter_blocked = true,
        .lookup = .forwarded,
    });
    // A failed follower is failed, not coalesced.
    _ = try question(&worker, host, 10, 6, 0, .{
        .lookup = .coalesced,
        .follower_failed = true,
    });
    // Negative answers use the same terminal accounting as positive answers.
    _ = try question(&worker, host, 10, 7, 0, .{ .lookup = .forwarded }); // NXDOMAIN/NODATA upstream
    _ = try question(&worker, host, 10, 8, 0, .{ .lookup = .cached }); // cached negative
    _ = try question(&worker, host, 10, 9, 0, .{ .lookup = .local }); // local negative zone

    worker.recordMalformed();
    worker.recordDropped();
    worker.recordInternalEnrichment();
    try testing.expectEqual(@as(usize, 0), worker.pendingCount());

    try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&worker, &aggregator, alloc));
    var snapshot = try aggregator.snapshot(alloc, makeMeta(8, 1));
    defer snapshot.deinit(alloc);

    try expectHost(&snapshot, host, .{
        .queries = 10,
        .forwarded = 2,
        .cached = 3,
        .blocked = 1,
        .local = 1,
        .failed = 2,
        .denied = 1,
        .physical_sends = 3,
    });
    try expectCounter(snapshot.global, .{
        .queries = 10,
        .forwarded = 2,
        .cached = 3,
        .blocked = 1,
        .local = 1,
        .failed = 2,
        .denied = 1,
        .physical_sends = 3,
    });
    try testing.expect(snapshot.reconcilesExact());
    try testing.expectEqual(@as(u64, 10), snapshot.aux.admitted);
    try testing.expectEqual(@as(u64, 1), snapshot.aux.duplicate_terminal_rejected);
    try testing.expectEqual(@as(u64, 1), snapshot.aux.malformed);
    try testing.expectEqual(@as(u64, 1), snapshot.aux.dropped);
    try testing.expectEqual(@as(u64, 1), snapshot.aux.internal_enrichment);
    try testing.expectEqual(@as(u64, 0), snapshot.pending);
}

test "S01 pending closure and fixed width rollover" {
    const alloc = testing.allocator;
    const config = stats.Config{
        .max_vlans = 2,
        .max_known_hosts = 4,
        .max_unknown_hosts = 4,
        .max_workers = 1,
        .max_pending = 1,
        .worker_max_entries = 8,
    };
    var aggregator = try stats.Aggregator.init(alloc, config, 11);
    defer aggregator.deinit();
    var worker = try stats.Worker.init(alloc, config, 11, 0);
    defer worker.deinit();
    const host = registered(1);

    const pending_ticket = try worker.admit(host, 10, 0);
    try testing.expectError(error.PendingTableFull, worker.admit(host, 10, 0));
    try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&worker, &aggregator, alloc));
    var pending_snapshot = try aggregator.snapshot(alloc, makeMeta(11, 1));
    defer pending_snapshot.deinit(alloc);
    try expectCounter(pending_snapshot.global, .{});
    try testing.expectEqual(@as(u64, 1), pending_snapshot.aux.admitted);
    try testing.expectEqual(@as(u64, 1), pending_snapshot.aux.dropped);
    try testing.expectEqual(@as(u64, 1), pending_snapshot.pending);

    try testing.expectEqual(stats.Outcome.failed, try worker.complete(pending_ticket, .{ .lookup = .failed }));
    try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&worker, &aggregator, alloc));
    var closed_snapshot = try aggregator.snapshot(alloc, makeMeta(11, 2));
    defer closed_snapshot.deinit(alloc);
    try expectCounter(closed_snapshot.global, .{ .queries = 1, .failed = 1 });
    try testing.expectEqual(@as(u64, 0), closed_snapshot.pending);

    var counter = stats.Counter{};
    counter.addOutcomeCount(.forwarded, stats.max_u64 - 2);
    counter.addOutcomeCount(.forwarded, 5);
    counter.addOutcomeCount(.cached, 1); // force the fixed-width query sum to saturate too
    try testing.expectEqual(stats.max_u64, counter.outcomes[0]);
    try testing.expectEqual(stats.max_u64, counter.queries());
    try testing.expect(counter.querySum().saturated);
    try testing.expect(counter.overflow_events >= 1);
    const saturated_snapshot = counter.toSnapshot();
    try testing.expect(saturated_snapshot.queries_saturated);
    try testing.expect(saturated_snapshot.reconciles());
    try testing.expect(!saturated_snapshot.exactReconciliation());

    var other = stats.Counter{};
    other.addOutcomeCount(.forwarded, 4);
    var merged = stats.Counter{};
    merged.addOutcomeCount(.forwarded, stats.max_u64 - 1);
    merged.merge(other);
    try testing.expectEqual(stats.max_u64, merged.outcomes[0]);
    try testing.expect(merged.overflow_events >= 1);
    merged.addPhysicalSendCount(stats.max_u64);
    merged.addPhysicalSend();
    try testing.expectEqual(stats.max_u64, merged.physical_sends);
    try testing.expect(merged.overflow_events >= 2);
}

test "S01 F20 rejected admissions count once across a flush and physical retries" {
    const alloc = testing.allocator;
    var config = testConfig();
    config.max_pending = 1;
    var aggregator = try stats.Aggregator.init(alloc, config, 13);
    defer aggregator.deinit();
    var worker = try stats.Worker.init(alloc, config, 13, 0);
    defer worker.deinit();

    // Exercise both ways admission can fail without wrapping a ticket.
    worker.pending[0].generation = stats.max_u64 - 1;
    const ticket = try worker.admit(registered(1), 10, 0);
    try worker.recordUpstreamSend(ticket);
    try testing.expectError(error.PendingTableFull, worker.admit(registered(2), 20, 1));
    _ = try flushMerge(&worker, &aggregator, alloc);
    var held = try aggregator.snapshot(alloc, makeMeta(13, 1));
    defer held.deinit(alloc);
    try testing.expectEqual(@as(u64, 1), held.aux.dropped);
    try testing.expectEqual(@as(u64, 1), held.pending);
    try expectCounter(held.global, .{ .physical_sends = 1 });

    try worker.recordUpstreamSend(ticket);
    _ = try worker.complete(ticket, .{ .lookup = .forwarded });
    try testing.expectError(error.GenerationExhausted, worker.admit(registered(3), 20, 2));
    _ = try flushMerge(&worker, &aggregator, alloc);
    var closed = try aggregator.snapshot(alloc, makeMeta(13, 2));
    defer closed.deinit(alloc);
    try testing.expectEqual(@as(u64, 1), closed.aux.admitted);
    try testing.expectEqual(@as(u64, 2), closed.aux.dropped);
    try testing.expectEqual(@as(u64, 0), closed.pending);
    try expectHost(&closed, registered(1), .{ .queries = 1, .forwarded = 1, .physical_sends = 2 });
    try testing.expect(closed.findVlan(20) == null);
    try testing.expect(closed.reconcilesExact());
}

test "S01 F24 synchronous flush matches ordered owned batches across overflow and pending completion" {
    const alloc = testing.allocator;
    var counter = testing.FailingAllocator.init(alloc, .{});
    var config = testConfig();
    config.worker_max_entries = 2;
    config.max_known_hosts = 1;
    config.max_vlans = 1;
    var direct = try stats.Worker.init(counter.allocator(), config, 7, 0);
    defer direct.deinit();
    var aggregate = try stats.Aggregator.init(counter.allocator(), config, 7);
    defer aggregate.deinit();
    var queued = try stats.Worker.init(alloc, config, 7, 0);
    defer queued.deinit();
    var reference = try stats.Aggregator.init(alloc, config, 7);
    defer reference.deinit();
    const workers = [_]*stats.Worker{ &direct, &queued };
    var tickets: [2]stats.Ticket = undefined;
    for (workers, &tickets) |worker, *ticket| {
        ticket.* = try worker.admit(registered(8), 10, 0);
        try worker.recordUpstreamSend(ticket.*);
        _ = try question(worker, registered(7), 10, 1, 0, .{ .lookup = .cached });
        _ = try question(worker, registered(6), 10, 2, 0, .{ .lookup = .local });
        _ = try question(worker, registered(5), 20, 3, 0, .{ .lookup = .failed });
        worker.recordDropped();
    }
    // A failed attempt to own the overflow array must leave every delta live.
    var failing = testing.FailingAllocator.init(alloc, .{ .fail_index = 1 });
    try testing.expectError(error.OutOfMemory, direct.flush(failing.allocator()));
    const allocations = counter.allocations;
    for (1..4) |seq| {
        if (seq == 2) {
            for (workers, tickets) |worker, ticket| {
                try worker.recordUpstreamSend(ticket);
                _ = try worker.complete(ticket, .{ .lookup = .forwarded });
            }
        }
        if (seq == 1) {
            var stale = try stats.Aggregator.init(alloc, config, 8);
            defer stale.deinit();
            try testing.expectError(error.BatchRejected, direct.flushInto(&stale));
        }
        try direct.flushInto(&aggregate);
        try testing.expectEqual(allocations, counter.allocations);
        try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&queued, &reference, alloc));
        var actual = try aggregate.snapshot(alloc, makeMeta(7, seq));
        defer actual.deinit(alloc);
        var expected = try reference.snapshot(alloc, makeMeta(7, seq));
        defer expected.deinit(alloc);
        try testing.expectEqualDeep(expected, actual);
        try testing.expectEqual(@as(u64, if (seq == 1) 1 else 0), actual.pending);
        try testing.expectEqual(@as(u64, 1), actual.aux.dropped);
        try testing.expectEqual(@as(u64, 2), actual.aux.worker_overflow_events);
        try testing.expectEqual(@as(u64, 3), actual.overflow.host_overflow.queries);
        try testing.expectEqual(@as(u64, 1), actual.overflow.vlan_overflow.queries);
        try testing.expect(actual.findHost(registered(7)) == null);
        const retained = actual.findHost(registered(8)) orelse return error.MissingHost;
        try testing.expectEqual(@as(u64, if (seq == 1) 1 else 2), retained.counter.physical_sends);
    }
}

test "S01 restart epochs duplicate batches and sequence gaps" {
    const alloc = testing.allocator;
    const config = testConfig();
    var aggregator = try stats.Aggregator.init(alloc, config, 12);
    defer aggregator.deinit();
    const host = registered(1);

    const stale_counter = counterWith(.cached, 1, 0);
    const stale_entries = [_]stats.BatchEntry{.{
        .host = host,
        .vlan = 10,
        .counter = stale_counter,
    }};
    var stale_batch = stats.Batch{
        .epoch = 11,
        .worker_id = 0,
        .sequence = 1,
        .entries = stale_entries[0..],
    };
    try testing.expectEqual(stats.MergeStatus.stale_epoch, aggregator.mergeBatch(&stale_batch));
    var empty_snapshot = try aggregator.snapshot(alloc, makeMeta(12, 1));
    defer empty_snapshot.deinit(alloc);
    try expectCounter(empty_snapshot.global, .{});
    try testing.expectEqual(@as(u64, 1), empty_snapshot.aux.stale_epoch_batches);

    stale_batch.epoch = 12;
    try testing.expectEqual(stats.MergeStatus.applied, aggregator.mergeBatch(&stale_batch));
    try testing.expectEqual(stats.MergeStatus.duplicate, aggregator.mergeBatch(&stale_batch));

    const gap_counter = counterWith(.forwarded, 1, 1);
    const gap_entries = [_]stats.BatchEntry{.{
        .host = host,
        .vlan = 10,
        .counter = gap_counter,
    }};
    var gap_batch = stats.Batch{
        .epoch = 12,
        .worker_id = 0,
        .sequence = 3,
        .entries = gap_entries[0..],
    };
    try testing.expectEqual(stats.MergeStatus.applied_with_gap, aggregator.mergeBatch(&gap_batch));
    gap_batch.sequence = 0;
    try testing.expectEqual(stats.MergeStatus.invalid_sequence, aggregator.mergeBatch(&gap_batch));

    var snapshot = try aggregator.snapshot(alloc, makeMeta(12, 3));
    defer snapshot.deinit(alloc);
    try expectCounter(snapshot.global, .{ .queries = 2, .forwarded = 1, .cached = 1, .physical_sends = 1 });
    try testing.expectEqual(@as(u64, 1), snapshot.aux.replayed_batches);
    try testing.expectEqual(@as(u64, 1), snapshot.aux.sequence_gap_batches);
    try testing.expect(snapshot.reconcilesExact());

    // A zero-value empty denominator is unavailable, not zero or infinity.
    const empty_ratio = stats.blockedRatio(.{});
    try testing.expect(empty_ratio.isUnavailable());
    try testing.expect(empty_ratio.value_per_million == null);
    try testing.expect(stats.cacheRatio(.{}).isUnavailable());
}

// ---------------------------------------------------------------------------
// S02: lease evidence, privacy-safe host identity and bounded cardinality.

test "S02 lease identities isolate reuse stale PTR duplicate names and spaces" {
    const alloc = testing.allocator;
    var directory = try stats.HostDirectory.init(alloc, 64);
    defer directory.deinit();

    const tv_ip = ip4(192, 168, 10, 50);
    try testing.expectError(error.InvalidLeaseEpoch, directory.observeLease(.{
        .space = 10,
        .ip = tv_ip,
        .epoch = 0,
        .valid_until_ms = 1000,
        .observed_at_ms = 0,
    }));
    try testing.expectError(error.InvalidLease, directory.observeLease(.{
        .space = 10,
        .ip = tv_ip,
        .epoch = 1,
        .valid_until_ms = 0,
        .observed_at_ms = 0,
    }));
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = tv_ip,
        .epoch = 1,
        .valid_until_ms = 1000,
        .observed_at_ms = 0,
        .ptr_hint = "stale-ptr.example",
        .hostname_hint = "tv",
    });
    const original = directory.resolve(10, tv_ip, 0);
    try testing.expect(provisionalEpoch(original) != 0);
    try testing.expectEqual(@as(stats.SpaceId, 10), provisionalSpace(original));

    // Same lease identity renews even when untrusted hints change.
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = tv_ip,
        .epoch = 1,
        .valid_until_ms = 2000,
        .observed_at_ms = 10,
        .ptr_hint = "different-ptr.example",
        .hostname_hint = "different-hostname",
    });
    try testing.expect(stats.hostKeyEql(original, directory.resolve(10, tv_ip, 10)));

    // Expiry is half-open: now == valid_until is no longer the old identity.
    const expired = directory.resolve(10, tv_ip, 2000);
    try testing.expect(provisionalEpoch(expired) != 0);
    try testing.expect(!stats.hostKeyEql(original, expired));

    // Address reuse with a new lease and stale PTR does not inherit history.
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = tv_ip,
        .epoch = 2,
        .valid_until_ms = 3000,
        .observed_at_ms = 2000,
        .ptr_hint = "stale-ptr.example",
        .hostname_hint = "tv",
    });
    const reassigned = directory.resolve(10, tv_ip, 2000);
    try testing.expect(!stats.hostKeyEql(original, reassigned));
    try testing.expect(!stats.hostKeyEql(expired, reassigned));
    try testing.expect(provisionalEpoch(reassigned) != 0);

    // Even pruning followed by a recycled external epoch gets a new internal
    // incarnation; names/addresses cannot resurrect the old key.
    try testing.expectEqual(@as(usize, 1), directory.pruneExpired(3000));
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = tv_ip,
        .epoch = 2,
        .valid_until_ms = 4000,
        .observed_at_ms = 3000,
        .ptr_hint = "stale-ptr.example",
        .hostname_hint = "tv",
    });
    const recycled = directory.resolve(10, tv_ip, 3000);
    try testing.expect(!stats.hostKeyEql(reassigned, recycled));

    // Same hostname on two addresses is not one device.
    const duplicate_a = ip4(192, 168, 10, 51);
    const duplicate_b = ip4(192, 168, 10, 52);
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = duplicate_a,
        .epoch = 1,
        .valid_until_ms = 5000,
        .observed_at_ms = 0,
        .hostname_hint = "tv",
    });
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = duplicate_b,
        .epoch = 1,
        .valid_until_ms = 5000,
        .observed_at_ms = 0,
        .hostname_hint = "tv",
    });
    const duplicate_key_a = directory.resolve(10, duplicate_a, 0);
    const duplicate_key_b = directory.resolve(10, duplicate_b, 0);
    try testing.expect(!stats.hostKeyEql(duplicate_key_a, duplicate_key_b));

    // IPv6 privacy addresses stay separate without stable registry evidence.
    const privacy_a = ip6(1);
    const privacy_b = ip6(2);
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = privacy_a,
        .epoch = 1,
        .valid_until_ms = 5000,
        .observed_at_ms = 0,
        .hostname_hint = "phone",
    });
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = privacy_b,
        .epoch = 1,
        .valid_until_ms = 5000,
        .observed_at_ms = 0,
        .hostname_hint = "phone",
    });
    const privacy_key_a = directory.resolve(10, privacy_a, 0);
    const privacy_key_b = directory.resolve(10, privacy_b, 0);
    try testing.expect(!stats.hostKeyEql(privacy_key_a, privacy_key_b));

    // Trusted registry evidence may intentionally map privacy addresses to the
    // same stable device; this is ID-based, never name-based merging.
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = privacy_a,
        .epoch = 2,
        .valid_until_ms = 6000,
        .observed_at_ms = 100,
        .registry_id = 77,
        .hostname_hint = "phone",
    });
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = privacy_b,
        .epoch = 2,
        .valid_until_ms = 6000,
        .observed_at_ms = 100,
        .registry_id = 77,
        .hostname_hint = "phone",
    });
    const registry_a = directory.resolve(10, privacy_a, 100);
    const registry_b = directory.resolve(10, privacy_b, 100);
    try testing.expect(isRegistered(registry_a, 77));
    try testing.expect(stats.hostKeyEql(registry_a, registry_b));

    // Registered address reassignment to another device is a different host.
    const registered_ip = ip4(192, 168, 10, 60);
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = registered_ip,
        .epoch = 1,
        .valid_until_ms = 1000,
        .observed_at_ms = 0,
        .registry_id = 10,
        .hostname_hint = "tv",
    });
    const registered_old = directory.resolve(10, registered_ip, 0);
    _ = try directory.observeLease(.{
        .space = 10,
        .ip = registered_ip,
        .epoch = 2,
        .valid_until_ms = 2000,
        .observed_at_ms = 100,
        .registry_id = 20,
        .hostname_hint = "tv",
        .ptr_hint = "stale-ptr.example",
    });
    const registered_new = directory.resolve(10, registered_ip, 100);
    try testing.expect(isRegistered(registered_old, 10));
    try testing.expect(isRegistered(registered_new, 20));
    try testing.expect(!stats.hostKeyEql(registered_old, registered_new));

    // Overlapping address spaces never share a provisional history.
    _ = try directory.observeLease(.{
        .space = 20,
        .ip = tv_ip,
        .epoch = 1,
        .valid_until_ms = 5000,
        .observed_at_ms = 0,
        .hostname_hint = "tv",
    });
    const other_space = directory.resolve(20, tv_ip, 0);
    try testing.expectEqual(@as(stats.SpaceId, 20), provisionalSpace(other_space));
    try testing.expect(!stats.hostKeyEql(recycled, other_space));

    // One proxy/gateway address is one aggregate; direct clients remain split.
    const gateway = ip4(192, 168, 99, 1);
    const direct_a = ip4(192, 168, 99, 50);
    const direct_b = ip4(192, 168, 99, 51);
    const gateway_key_a = directory.resolve(99, gateway, 0);
    const gateway_key_b = directory.resolve(99, gateway, 0);
    try testing.expect(stats.hostKeyEql(gateway_key_a, gateway_key_b));
    try testing.expect(!stats.hostKeyEql(directory.resolve(99, direct_a, 0), directory.resolve(99, direct_b, 0)));
    try testing.expectEqual(@as(u64, 0), provisionalEpoch(gateway_key_a));

    // The resolved identities also keep independent counter histories; no
    // hostname/PTR/address reuse can transfer an earlier device's totals.
    const config = testConfig();
    var aggregator = try stats.Aggregator.init(alloc, config, 31);
    defer aggregator.deinit();
    var worker = try stats.Worker.init(alloc, config, 31, 0);
    defer worker.deinit();
    _ = try question(&worker, original, 10, 0, 0, .{ .lookup = .cached });
    _ = try question(&worker, expired, 10, 0, 0, .{ .lookup = .cached });
    _ = try question(&worker, reassigned, 10, 1, 0, .{ .lookup = .cached });
    _ = try question(&worker, reassigned, 10, 2, 0, .{ .lookup = .cached });
    _ = try question(&worker, recycled, 10, 3, 0, .{ .lookup = .cached });
    _ = try question(&worker, duplicate_key_a, 10, 4, 0, .{ .lookup = .cached });
    _ = try question(&worker, duplicate_key_b, 10, 5, 0, .{ .lookup = .cached });
    _ = try question(&worker, other_space, 20, 6, 0, .{ .lookup = .cached });
    _ = try question(&worker, privacy_key_a, 10, 7, 0, .{ .lookup = .cached });
    _ = try question(&worker, privacy_key_b, 10, 8, 0, .{ .lookup = .cached });
    _ = try question(&worker, registered_old, 10, 9, 0, .{ .lookup = .cached });
    _ = try question(&worker, registered_new, 10, 10, 0, .{ .lookup = .cached });
    try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&worker, &aggregator, alloc));
    var history = try aggregator.snapshot(alloc, makeMeta(31, 1));
    defer history.deinit(alloc);
    try expectHost(&history, original, .{ .queries = 1, .cached = 1 });
    try expectHost(&history, expired, .{ .queries = 1, .cached = 1 });
    try expectHost(&history, reassigned, .{ .queries = 2, .cached = 2 });
    try expectHost(&history, recycled, .{ .queries = 1, .cached = 1 });
    try expectHost(&history, duplicate_key_a, .{ .queries = 1, .cached = 1 });
    try expectHost(&history, duplicate_key_b, .{ .queries = 1, .cached = 1 });
    try expectHost(&history, other_space, .{ .queries = 1, .cached = 1 });
    try expectHost(&history, privacy_key_a, .{ .queries = 1, .cached = 1 });
    try expectHost(&history, privacy_key_b, .{ .queries = 1, .cached = 1 });
    try expectHost(&history, registered_old, .{ .queries = 1, .cached = 1 });
    try expectHost(&history, registered_new, .{ .queries = 1, .cached = 1 });
    try expectCounter(history.global, .{ .queries = 12, .cached = 12 });
    try testing.expect(history.reconcilesExact());
}

test "S02 F19 current observations order reassignment within a view and reject conflicts" {
    var directory = try stats.HostDirectory.init(testing.allocator, 2);
    defer directory.deinit();
    const ip = ip4(192, 168, 10, 50);
    const a = stats.LeaseBinding{
        .space = 10,
        .ip = ip,
        .epoch = 99,
        .observed_at_ms = 10,
        .valid_until_ms = 500,
        .registry_id = 11,
    };
    try testing.expectError(error.InvalidLease, directory.observeLeaseAt(a, 9));
    try testing.expectEqual(stats.LeaseObserveResult.inserted, try directory.observeLeaseAt(a, 15));
    try testing.expect(!isRegistered(directory.resolve(10, ip, 9), 11));
    try testing.expect(isRegistered(directory.resolve(10, ip, 15), 11));

    // A later authoritative observation wins even when the feed recycles epochs.
    var b = a;
    b.epoch = 2;
    b.observed_at_ms = 20;
    b.valid_until_ms = 100;
    b.registry_id = 22;
    try testing.expectEqual(stats.LeaseObserveResult.replaced, try directory.observeLeaseAt(b, 20));
    var other = a;
    other.space = 20;
    _ = try directory.observeLeaseAt(other, 21);
    try testing.expectError(error.StaleLease, directory.observeLeaseAt(a, 21));
    try testing.expectError(error.StaleLease, directory.observeLease(a));
    var invalid = b;
    invalid.observed_at_ms = 22;
    try testing.expectError(error.InvalidLease, directory.observeLeaseAt(invalid, 21));
    invalid.observed_at_ms = 20;
    invalid.valid_until_ms = 21;
    try testing.expectError(error.InvalidLease, directory.observeLeaseAt(invalid, 21));
    invalid = b;
    invalid.registry_id = a.registry_id;
    try testing.expectError(error.LeaseConflict, directory.observeLeaseAt(invalid, 21));
    invalid = b;
    invalid.valid_until_ms = 900;
    try testing.expectError(error.LeaseConflict, directory.observeLeaseAt(invalid, 21));
    try testing.expect(isRegistered(directory.resolve(10, ip, 21), 22));
    try testing.expect(isRegistered(directory.resolve(20, ip, 21), 11));

    b.ptr_hint = "not-identity.example.";
    try testing.expectEqual(stats.LeaseObserveResult.renewed, try directory.observeLeaseAt(b, 21));
    b.observed_at_ms = 30;
    b.valid_until_ms = 200;
    try testing.expectEqual(stats.LeaseObserveResult.renewed, try directory.observeLeaseAt(b, 30));
    try testing.expect(isRegistered(directory.resolve(10, ip, 100), 22));
    var next = b;
    next.epoch += 1;
    next.registry_id = 33;
    try testing.expectEqual(stats.LeaseObserveResult.replaced, try directory.observeLeaseAt(next, 100));
    try testing.expectError(error.StaleLease, directory.observeLeaseAt(b, 100));
    try testing.expect(isRegistered(directory.resolve(10, ip, 100), 33));
    try testing.expect(isRegistered(directory.resolve(20, ip, 100), 11));
}

test "S02 F19 pruning and single-slot churn cannot replay an unexpired predecessor" {
    var directory = try stats.HostDirectory.init(testing.allocator, 1);
    defer directory.deinit();
    const a = stats.LeaseBinding{
        .space = 10,
        .ip = ip6(1),
        .epoch = 1,
        .observed_at_ms = 10,
        .valid_until_ms = 500,
    };
    _ = try directory.observeLeaseAt(a, 10);
    const original = directory.resolve(10, a.ip, 10);
    var b = a;
    b.epoch = 2;
    b.observed_at_ms = 20;
    b.valid_until_ms = 30;
    _ = try directory.observeLeaseAt(b, 20);
    const replacement = directory.resolve(10, a.ip, 20);
    try testing.expect(!original.eql(replacement));
    var different = b;
    different.ip = ip6(2);
    different.valid_until_ms = 40;
    try testing.expectError(error.DirectoryFull, directory.observeLeaseAt(different, 29));
    try testing.expect(replacement.eql(directory.resolve(10, a.ip, 29)));
    const expired = directory.resolve(10, a.ip, 30);
    try testing.expect(!replacement.eql(expired));
    try testing.expectEqual(@as(usize, 1), directory.pruneExpired(30));
    try testing.expect(expired.eql(directory.resolve(10, a.ip, 30)));
    try testing.expectError(error.StaleLease, directory.observeLeaseAt(a, 30));

    different.observed_at_ms = 30;
    _ = try directory.observeLeaseAt(different, 30);
    try testing.expect(provisionalEpoch(directory.resolve(10, different.ip, 30)) != 0);
    // Also reclaim implicitly, without an intervening maintenance tick.
    different.ip = ip6(3);
    different.observed_at_ms = 40;
    different.valid_until_ms = 50;
    _ = try directory.observeLeaseAt(different, 40);
    try testing.expectEqual(@as(usize, 1), directory.pruneExpired(50));
    try testing.expectError(error.StaleLease, directory.observeLeaseAt(a, 50));
    var current = a;
    current.observed_at_ms = 50;
    _ = try directory.observeLeaseAt(current, 50);
    const recycled = directory.resolve(10, a.ip, 50);
    try testing.expect(provisionalEpoch(recycled) != 0);
    try testing.expect(!recycled.eql(original) and !recycled.eql(replacement) and !recycled.eql(expired));
}

test "S02 F19 an exhausted provisional replacement leaves the final registered slot usable" {
    var directory = try stats.HostDirectory.init(testing.allocator, 1);
    defer directory.deinit();
    var lease = stats.LeaseBinding{ .space = 10, .ip = ip6(1), .epoch = 1, .valid_until_ms = 100 };
    _ = try directory.observeLeaseAt(lease, 0);
    const original = directory.resolve(10, lease.ip, 0);
    directory.next_incarnation = stats.max_u64 - 1;
    lease.epoch = 2;
    try testing.expectError(error.EpochExhausted, directory.observeLeaseAt(lease, 1));
    try testing.expect(original.eql(directory.resolve(10, lease.ip, 1)));
    lease.registry_id = 77;
    _ = try directory.observeLeaseAt(lease, 1);
    try testing.expect(isRegistered(directory.resolve(10, lease.ip, 1), 77));
}

test "S02 F20 proxy tags map to views without merging hosts or overriding overlays" {
    const ip = ip4(192, 168, 10, 1);
    const direct = provisional(10, 0, ip);
    const proxy = provisional(0x8000_000a, 0, ip);
    try testing.expect(!direct.eql(proxy));
    try testing.expectEqual(@as(stats.SpaceId, 0x8000_000a), stats.proxySpace(10));
    try testing.expectEqual(@as(?stats.VlanId, 10), direct.viewId(null));
    try testing.expectEqual(@as(?stats.VlanId, 10), proxy.viewId(null));
    try testing.expectEqual(@as(?stats.VlanId, 10), proxy.viewId(0));
    try testing.expectEqual(@as(?stats.VlanId, 20), proxy.viewId(20));
    try testing.expectEqual(@as(?stats.VlanId, 65535), stats.viewForSpace(0x8000_ffff));
    for ([_]stats.SpaceId{ 0, 0x1_0000, 0x4000_000a, 0x8000_0000, 0x8001_000a, 0xffff_ffff }) |space| {
        const unknown = provisional(space, 0, ip);
        try testing.expect(unknown.viewId(null) == null);
        try testing.expectEqual(@as(?stats.VlanId, 30), unknown.viewId(30));
    }
    try testing.expect(registered(1).viewId(null) == null);
    try testing.expectEqual(@as(?stats.VlanId, 20), registered(1).viewId(20));
}

test "S02 bounded known unknown VLAN and worker overflow accounting" {
    const alloc = testing.allocator;
    const config = stats.Config{
        .max_vlans = 2,
        .max_known_hosts = 1,
        .max_unknown_hosts = 2,
        .max_workers = 1,
        .max_pending = 16,
        .worker_max_entries = 32,
    };
    var aggregator = try stats.Aggregator.init(alloc, config, 3);
    defer aggregator.deinit();
    var worker = try stats.Worker.init(alloc, config, 3, 0);
    defer worker.deinit();

    const known = registered(1);
    const second_known = registered(2);
    const unknown_a = provisional(10, 1, ip4(192, 168, 10, 51));
    const unknown_b = provisional(10, 1, ip4(192, 168, 10, 52));
    const unknown_c = provisional(10, 1, ip4(192, 168, 10, 53));

    _ = try question(&worker, known, 10, 0, 0, .{ .lookup = .cached });
    _ = try question(&worker, unknown_a, 10, 1, 0, .{ .lookup = .cached });
    _ = try question(&worker, unknown_b, 10, 2, 0, .{ .lookup = .cached });
    _ = try question(&worker, unknown_c, 10, 3, 0, .{ .lookup = .cached });
    _ = try question(&worker, second_known, 10, 4, 0, .{ .lookup = .cached });
    _ = try question(&worker, known, 20, 5, 0, .{ .lookup = .cached });
    _ = try question(&worker, known, 30, 6, 0, .{ .lookup = .cached }); // VLAN table full

    try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&worker, &aggregator, alloc));
    var snapshot = try aggregator.snapshot(alloc, makeMeta(3, 1));
    defer snapshot.deinit(alloc);

    try expectHost(&snapshot, known, .{ .queries = 3, .cached = 3 });
    try expectHost(&snapshot, unknown_a, .{ .queries = 1, .cached = 1 });
    try expectHost(&snapshot, unknown_b, .{ .queries = 1, .cached = 1 });
    try testing.expect(snapshot.findHost(unknown_c) == null);
    try testing.expect(snapshot.findHost(second_known) == null);
    try testing.expectEqual(@as(usize, 3), snapshot.hosts.len);

    try expectCounter(snapshot.overflow.host_overflow, .{ .queries = 2, .cached = 2 });
    try testing.expectEqual(@as(u64, 2), snapshot.overflow.host_table_rejections);
    try expectVlan(&snapshot, 10, .{ .queries = 5, .cached = 5 });
    try expectCounter(snapshot.findVlan(10).?.host_overflow, .{ .queries = 2, .cached = 2 });
    try expectVlan(&snapshot, 20, .{ .queries = 1, .cached = 1 });
    try testing.expect(snapshot.findVlan(30) == null);
    try expectCounter(snapshot.overflow.vlan_overflow, .{ .queries = 1, .cached = 1 });
    try testing.expectEqual(@as(u64, 1), snapshot.overflow.vlan_table_rejections);
    try expectCounter(snapshot.global, .{ .queries = 7, .cached = 7 });
    try testing.expect(snapshot.reconcilesExact());
    try testing.expectEqual(@as(u64, 0), snapshot.aux.worker_overflow_events);

    // Worker-local capacity overflow is also explicit and never charged to the
    // first known host, even when the central table still has room.
    const small_config = stats.Config{
        .max_vlans = 1,
        .max_known_hosts = 8,
        .max_unknown_hosts = 8,
        .max_workers = 1,
        .max_pending = 4,
        .worker_max_entries = 1,
    };
    var small_aggregator = try stats.Aggregator.init(alloc, small_config, 4);
    defer small_aggregator.deinit();
    var small_worker = try stats.Worker.init(alloc, small_config, 4, 0);
    defer small_worker.deinit();
    const first = registered(10);
    const second = registered(11);
    _ = try question(&small_worker, first, 10, 0, 0, .{ .lookup = .cached });
    _ = try question(&small_worker, second, 10, 1, 0, .{ .lookup = .cached });
    try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&small_worker, &small_aggregator, alloc));
    var small_snapshot = try small_aggregator.snapshot(alloc, makeMeta(4, 1));
    defer small_snapshot.deinit(alloc);
    try expectHost(&small_snapshot, first, .{ .queries = 1, .cached = 1 });
    try testing.expect(small_snapshot.findHost(second) == null);
    try expectCounter(small_snapshot.overflow.host_overflow, .{ .queries = 1, .cached = 1 });
    try expectCounter(small_snapshot.findVlan(10).?.host_overflow, .{ .queries = 1, .cached = 1 });
    try testing.expectEqual(@as(u64, 1), small_snapshot.aux.worker_overflow_events);
    try testing.expectEqual(@as(u64, 0), small_snapshot.overflow.host_table_rejections);
    try testing.expect(small_snapshot.reconcilesExact());
}

// ---------------------------------------------------------------------------
// S03: local-day windows, minute replay, rankings and snapshot freshness.

const spring_start_ms: stats.WallMs = 1_774_738_800_000; // 2026-03-28 23:00 UTC
const spring_end_ms: stats.WallMs = 1_774_821_600_000; // 2026-03-29 22:00 UTC
const autumn_start_ms: stats.WallMs = 1_792_879_200_000; // 2026-10-24 22:00 UTC
const autumn_end_ms: stats.WallMs = 1_792_969_200_000; // 2026-10-25 23:00 UTC
const normal_start_ms: stats.WallMs = 1_781_474_400_000; // 2026-06-14 22:00 UTC
const normal_end_ms: stats.WallMs = 1_781_560_800_000; // 2026-06-15 22:00 UTC

test "S03 Paris local days are half open across DST and rollover" {
    const spring = stats.dayWindow(spring_start_ms + stats.HOUR_MS, .europe_paris);
    try testing.expectEqual(@as(i32, 2026), spring.date.year);
    try testing.expectEqual(@as(u8, 3), spring.date.month);
    try testing.expectEqual(@as(u8, 29), spring.date.day);
    try testing.expectEqual(spring_start_ms, spring.start_ms);
    try testing.expectEqual(spring_end_ms, spring.end_ms);
    try testing.expectEqual(@as(i64, 23 * stats.HOUR_MS), spring.durationMs());

    const spring_at_start = stats.dayWindow(spring_start_ms, .europe_paris);
    try testing.expectEqual(spring_start_ms, spring_at_start.start_ms);
    try testing.expectEqual(spring_end_ms, spring_at_start.end_ms);
    const spring_before_end = stats.dayWindow(spring_end_ms - 1, .europe_paris);
    try testing.expectEqual(spring_start_ms, spring_before_end.start_ms);
    const spring_next = stats.dayWindow(spring_end_ms, .europe_paris);
    try testing.expectEqual(@as(u8, 30), spring_next.date.day);
    try testing.expectEqual(spring_end_ms, spring_next.start_ms);

    const autumn = stats.dayWindow(autumn_start_ms + stats.HOUR_MS, .europe_paris);
    try testing.expectEqual(@as(i32, 2026), autumn.date.year);
    try testing.expectEqual(@as(u8, 10), autumn.date.month);
    try testing.expectEqual(@as(u8, 25), autumn.date.day);
    try testing.expectEqual(autumn_start_ms, autumn.start_ms);
    try testing.expectEqual(autumn_end_ms, autumn.end_ms);
    try testing.expectEqual(@as(i64, 25 * stats.HOUR_MS), autumn.durationMs());
    try testing.expectEqual(@as(u8, 26), stats.dayWindow(autumn_end_ms, .europe_paris).date.day);

    const normal = stats.dayWindow(normal_start_ms + stats.HOUR_MS, .europe_paris);
    try testing.expectEqual(@as(u8, 6), normal.date.month);
    try testing.expectEqual(@as(u8, 15), normal.date.day);
    try testing.expectEqual(normal_start_ms, normal.start_ms);
    try testing.expectEqual(normal_end_ms, normal.end_ms);
    try testing.expectEqual(@as(i64, 24 * stats.HOUR_MS), normal.durationMs());

    const utc_day = stats.dayWindow(0, .utc);
    try testing.expectEqual(@as(i64, 0), utc_day.start_ms);
    try testing.expectEqual(stats.DAY_MS, utc_day.end_ms);
}

test "S03 minute store delayed flush replay missing intervals and bounds" {
    const alloc = testing.allocator;
    var store = try stats.MinuteStore.init(alloc, .{ .max_buckets = 8, .max_sources_per_bucket = 2 });
    defer store.deinit();
    const base: stats.WallMs = 1_800_000_000_000; // minute-aligned fixture
    try testing.expectEqual(@as(i64, 0), @rem(base, stats.MINUTE_MS));

    const first = stats.MinuteRecord{
        .bucket_start_ms = base,
        .epoch = 1,
        .source_id = 0,
        .revision = 1,
        .counts = counterWith(.forwarded, 1, 1),
    };
    try testing.expectEqual(stats.MinuteMergeStatus.applied, store.mergeRecord(first));
    try testing.expectEqual(stats.MinuteMergeStatus.applied, store.mergeRecord(.{
        .bucket_start_ms = base + stats.MINUTE_MS,
        .epoch = 1,
        .source_id = 0,
        .revision = 1,
        .counts = counterWith(.cached, 2, 0),
    }));
    // Delayed flush for an earlier minute is accepted out of order.
    try testing.expectEqual(stats.MinuteMergeStatus.applied, store.mergeRecord(.{
        .bucket_start_ms = base - stats.MINUTE_MS,
        .epoch = 1,
        .source_id = 1,
        .revision = 1,
        .counts = counterWith(.local, 1, 0),
    }));
    // Replaying the same source revision cannot duplicate increments.
    try testing.expectEqual(stats.MinuteMergeStatus.duplicate, store.mergeRecord(first));
    try testing.expectEqual(@as(u64, 1), store.duplicate_records);

    var replacement = first;
    replacement.revision = 2;
    replacement.counts = counterWith(.forwarded, 3, 2);
    try testing.expectEqual(stats.MinuteMergeStatus.replaced, store.mergeRecord(replacement));
    try testing.expectEqual(stats.MinuteMergeStatus.stale_revision, store.mergeRecord(first));
    try testing.expectEqual(@as(u64, 1), store.stale_records);

    try testing.expectEqual(stats.MinuteMergeStatus.applied, store.mergeRecord(.{
        .bucket_start_ms = base,
        .epoch = 1,
        .source_id = 1,
        .revision = 1,
        .counts = counterWith(.blocked, 1, 0),
    }));
    try testing.expectEqual(stats.MinuteMergeStatus.capacity_exceeded, store.mergeRecord(.{
        .bucket_start_ms = base,
        .epoch = 1,
        .source_id = 2,
        .revision = 1,
        .counts = counterWith(.denied, 1, 0),
    }));
    try testing.expectEqual(@as(u64, 1), store.overflow_records);
    try testing.expectEqual(stats.MinuteMergeStatus.invalid_bucket, store.mergeRecord(.{
        .bucket_start_ms = base + 1,
        .epoch = 1,
        .source_id = 0,
        .revision = 1,
        .counts = counterWith(.cached, 1, 0),
    }));
    try testing.expectEqual(@as(u64, 1), store.invalid_records);

    const base_counts = store.bucketCounters(base) orelse return error.MissingBucket;
    try expectCounter(base_counts.toSnapshot(), .{ .queries = 4, .forwarded = 3, .blocked = 1, .physical_sends = 2 });

    const all = try store.queryWindow(base - stats.MINUTE_MS, base + 2 * stats.MINUTE_MS);
    try expectCounter(all.counters, .{
        .queries = 7,
        .forwarded = 3,
        .cached = 2,
        .blocked = 1,
        .local = 1,
        .physical_sends = 2,
    });
    try testing.expect(all.complete);
    try testing.expectEqual(@as(u64, 3), all.buckets_expected);
    try testing.expectEqual(@as(u64, 3), all.buckets_present);
    try testing.expectEqual(@as(u64, 0), all.missing_intervals);

    const missing = try store.queryWindow(base + stats.MINUTE_MS, base + 3 * stats.MINUTE_MS);
    try testing.expect(!missing.complete);
    try testing.expectEqual(@as(u64, 2), missing.buckets_expected);
    try testing.expectEqual(@as(u64, 1), missing.buckets_present);
    try testing.expectEqual(@as(u64, 1), missing.missing_intervals);
    try expectCounter(missing.counters, .{ .queries = 2, .cached = 2 });

    const empty = try store.queryWindow(base + 2 * stats.MINUTE_MS, base + 4 * stats.MINUTE_MS);
    try testing.expect(!empty.complete);
    try testing.expectEqual(@as(u64, 2), empty.missing_intervals);
    try expectCounter(empty.counters, .{});
    try testing.expect(stats.blockedRatio(empty.counters).isUnavailable());
    try testing.expect(stats.cacheRatio(empty.counters).isUnavailable());

    try testing.expectError(error.InvalidWindow, store.queryWindow(base, base));
    try testing.expectError(error.UnalignedWindow, store.queryWindow(base + 1, base + stats.MINUTE_MS));

    var bounded = try stats.MinuteStore.init(alloc, .{ .max_buckets = 1, .max_sources_per_bucket = 1 });
    defer bounded.deinit();
    try testing.expectEqual(stats.MinuteMergeStatus.applied, bounded.mergeRecord(.{
        .bucket_start_ms = base,
        .epoch = 1,
        .source_id = 0,
        .revision = 1,
        .counts = counterWith(.local, 1, 0),
    }));
    try testing.expectEqual(stats.MinuteMergeStatus.capacity_exceeded, bounded.mergeRecord(.{
        .bucket_start_ms = base + stats.MINUTE_MS,
        .epoch = 1,
        .source_id = 0,
        .revision = 1,
        .counts = counterWith(.local, 1, 0),
    }));
    try testing.expectEqual(@as(u64, 1), bounded.overflow_records);
    const bounded_counts = bounded.bucketCounters(base) orelse return error.MissingBucket;
    try expectCounter(bounded_counts.toSnapshot(), .{ .queries = 1, .local = 1 });
}

test "S03 local day query includes only its DST half open minute buckets" {
    const alloc = testing.allocator;
    var store = try stats.MinuteStore.init(alloc, .{ .max_buckets = 8, .max_sources_per_bucket = 1 });
    defer store.deinit();

    try testing.expectEqual(stats.MinuteMergeStatus.applied, store.mergeRecord(.{
        .bucket_start_ms = spring_start_ms,
        .epoch = 1,
        .source_id = 0,
        .revision = 1,
        .counts = counterWith(.forwarded, 1, 1),
    }));
    try testing.expectEqual(stats.MinuteMergeStatus.applied, store.mergeRecord(.{
        .bucket_start_ms = spring_end_ms - stats.MINUTE_MS,
        .epoch = 1,
        .source_id = 0,
        .revision = 1,
        .counts = counterWith(.forwarded, 1, 1),
    }));
    // This bucket is exactly the next local day's start and must be excluded.
    try testing.expectEqual(stats.MinuteMergeStatus.applied, store.mergeRecord(.{
        .bucket_start_ms = spring_end_ms,
        .epoch = 1,
        .source_id = 0,
        .revision = 1,
        .counts = counterWith(.cached, 1, 0),
    }));

    const spring = try store.queryLocalDay(spring_start_ms + stats.HOUR_MS, .europe_paris);
    try testing.expectEqual(@as(u64, 1380), spring.buckets_expected);
    try testing.expectEqual(@as(u64, 2), spring.buckets_present);
    try testing.expectEqual(@as(u64, 1378), spring.missing_intervals);
    try testing.expect(!spring.complete);
    try expectCounter(spring.counters, .{ .queries = 2, .forwarded = 2, .physical_sends = 2 });
    try testing.expectEqual(@as(u64, 0), spring.counters.cached);

    const next_day = try store.queryLocalDay(spring_end_ms + stats.HOUR_MS, .europe_paris);
    try testing.expectEqual(@as(u64, 1440), next_day.buckets_expected);
    try testing.expectEqual(@as(u64, 1), next_day.buckets_present);
    try testing.expectEqual(@as(u64, 1439), next_day.missing_intervals);
    try expectCounter(next_day.counters, .{ .queries = 1, .cached = 1 });
}

test "S03 top N ties are deterministic by host key" {
    const alloc = testing.allocator;
    const config = testConfig();
    var aggregator = try stats.Aggregator.init(alloc, config, 20);
    defer aggregator.deinit();
    var worker = try stats.Worker.init(alloc, config, 20, 0);
    defer worker.deinit();

    const h10 = registered(10);
    const h20 = registered(20);
    const h30 = registered(30);
    const h40 = registered(40);
    // Deliberately shuffled insertion order; all initial query counts tie.
    const hosts = [_]stats.HostKey{ h30, h40, h10, h20 };
    for (hosts) |host| {
        _ = try question(&worker, host, 10, 0, 0, .{ .lookup = .cached });
        _ = try question(&worker, host, 10, 1, 0, .{ .lookup = .cached });
    }
    try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&worker, &aggregator, alloc));
    var snapshot = try aggregator.snapshot(alloc, makeMeta(20, 1));
    defer snapshot.deinit(alloc);

    const tied = try stats.rankTopHosts(alloc, &snapshot, .queries, 2);
    defer alloc.free(tied);
    try testing.expectEqual(@as(usize, 2), tied.len);
    try testing.expect(stats.hostKeyEql(tied[0].key, h10));
    try testing.expect(stats.hostKeyEql(tied[1].key, h20));
    try testing.expectEqual(@as(u64, 2), tied[0].value);
    try testing.expectEqual(@as(u64, 2), tied[1].value);

    _ = try question(&worker, h40, 10, 2, 0, .{ .lookup = .forwarded });
    try testing.expectEqual(stats.MergeStatus.applied, try flushMerge(&worker, &aggregator, alloc));
    var changed = try aggregator.snapshot(alloc, makeMeta(20, 2));
    defer changed.deinit(alloc);
    const ranked = try stats.rankTopHosts(alloc, &changed, .queries, 2);
    defer alloc.free(ranked);
    try testing.expect(stats.hostKeyEql(ranked[0].key, h40));
    try testing.expectEqual(@as(u64, 3), ranked[0].value);
    try testing.expect(stats.hostKeyEql(ranked[1].key, h10));
    try testing.expectEqual(@as(u64, 2), ranked[1].value);

    const none = try stats.rankTopHosts(alloc, &changed, .queries, 0);
    defer alloc.free(none);
    try testing.expectEqual(@as(usize, 0), none.len);
}

test "S03 snapshot freshness policy signals and sequence recovery" {
    const config = stats.SnapshotConfig{ .interval_ms = 1000, .stale_after_ms = 2500 };
    var tracker = try stats.SnapshotTracker.init(5, config, 1);
    try testing.expectEqual(stats.Freshness.unavailable, tracker.freshness(0));
    try testing.expect(tracker.shouldPublish(0));
    const first = try tracker.publish(0, 0, 1000);
    try testing.expectEqual(@as(u64, 5), first.epoch);
    try testing.expectEqual(@as(u64, 1), first.sequence);
    try testing.expectEqual(@as(u64, 0), first.window.start_ms);
    try testing.expectEqual(@as(u64, 1000), first.window.end_ms);
    try testing.expectEqual(stats.PublishReason.scheduled, first.reason);
    try testing.expect(!first.policy_changed);
    try testing.expect(!tracker.shouldPublish(999));
    try testing.expect(tracker.shouldPublish(1000));

    try testing.expectEqual(stats.Freshness.unavailable, stats.freshness(null, 0, 2500));
    try testing.expectEqual(stats.Freshness.fresh, stats.freshness(first, 0, 2500));
    try testing.expectEqual(stats.Freshness.fresh, first.freshness(2499, 2500));
    try testing.expectEqual(stats.Freshness.stale, first.freshness(2500, 2500));
    const stale = stats.Freshness.stale;
    try testing.expect(!stale.isAvailable());

    tracker.markPolicyChanged(2, 100);
    try testing.expectEqual(stats.PublishReason.policy_change, tracker.dueReason(100).?);
    const policy = try tracker.publish(100, 1000, 2000);
    try testing.expectEqual(@as(u64, 2), policy.sequence);
    try testing.expectEqual(@as(u64, 2), policy.policy_revision);
    try testing.expect(policy.policy_changed);
    try testing.expectEqual(stats.PublishReason.policy_change, policy.reason);
    try testing.expectEqual(stats.Freshness.stale, policy.freshness(99, 2500));
    try testing.expect(!tracker.shouldPublish(200));
    try testing.expect(tracker.shouldPublish(1100));
    try testing.expectEqual(stats.Freshness.fresh, tracker.freshness(100));
    try testing.expectEqual(stats.Freshness.stale, tracker.freshness(2600));

    try testing.expectError(error.InvalidWindow, tracker.publish(120, 3000, 2000));
    const scheduled = try tracker.publish(1100, 2000, 3000);
    try testing.expectEqual(@as(u64, 3), scheduled.sequence);
    try testing.expectEqual(stats.PublishReason.scheduled, scheduled.reason);

    var consumer = try stats.SnapshotTracker.init(5, config, 0);
    try testing.expectEqual(stats.SequenceStatus.ok, consumer.observe(first));
    try testing.expectEqual(stats.SequenceStatus.duplicate, consumer.observe(first));
    try testing.expectEqual(stats.SequenceStatus.ok, consumer.observe(policy));
    try testing.expectEqual(stats.SequenceStatus.out_of_order, consumer.observe(first));
    try testing.expect(!consumer.needsFreshSnapshot());

    var gap_meta = policy;
    gap_meta.sequence = 4;
    try testing.expectEqual(stats.SequenceStatus.gap, consumer.observe(gap_meta));
    try testing.expect(consumer.needsFreshSnapshot());
    var other_epoch = gap_meta;
    other_epoch.epoch = 6;
    try testing.expectEqual(stats.SequenceStatus.epoch_mismatch, consumer.observe(other_epoch));
    try testing.expect(consumer.needsFreshSnapshot());
    var invalid_meta = first;
    invalid_meta.sequence = 0;
    try testing.expectEqual(stats.SequenceStatus.invalid, consumer.observe(invalid_meta));

    consumer.requestFreshSnapshot();
    const fresh = try consumer.publish(200, 0, 1000);
    try testing.expectEqual(stats.PublishReason.forced_fresh, fresh.reason);
    try testing.expect(!consumer.needsFreshSnapshot());
}
