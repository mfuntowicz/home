const std = @import("std");
const builtin = @import("builtin");
const wire = @import("wire");
const routes = @import("routes");
const cache = @import("cache");
const policy = @import("policy");
const blocklist = @import("blocklist");

const usage_text =
    "Usage:\n" ++
    "  bench [options]\n" ++
    "\n" ++
    "Host-native deterministic dnsd benchmark driver. It exercises the pure\n" ++
    "wire, routing, cache, coalescer, policy and blocklist modules in-process\n" ++
    "with synthetic fixture data. It opens no sockets and contacts no network.\n" ++
    "Negative-cut cases compare exact misses at 16, 256 and 16384 entries.\n" ++
    "On a host without a verified Ventuno device-tree model, measurements are\n" ++
    "emitted but the G6 report status is BLOCKED, never a hardware PASS.\n" ++
    "\n" ++
    "Options:\n" ++
    "  --output=<path>              write the JSON report to a file\n" ++
    "  --samples=<path>             write raw samples as JSON Lines\n" ++
    "  --source-root=<path>         dnsd checkout root for source digest\n" ++
    "  --config=<path>              config digest input (default: embedded fixture)\n" ++
    "  --fixture=<path>             fixture digest input (default: embedded list)\n" ++
    "  --seed=<u64>                 deterministic PRNG seed (default: 1592591637)\n" ++
    "  --queries=<n>                operations per case per repetition (default: 128)\n" ++
    "  --repetitions=<n>            interleaved repetitions (default: 5)\n" ++
    "  --offered-qps=<n>            open-loop offered queries/second (default: 25000)\n" ++
    "  --timeout-budget-ns=<n>      per-query open-loop deadline (default: 5000000)\n" ++
    "  --target-name=<label>        reporting label only; never verifies hardware\n" ++
    "  --toolchain-version=<text>   Zig version for the report\n" ++
    "  --toolchain-revision=<text>  Zig revision for the report\n" ++
    "  --timestamp-utc=<text>       fixed UTC timestamp for deterministic reports\n" ++
    "  --help                       show this help\n";

const fixture_blocklist =
    "subtree:ads.example.com\n" ++
    "exact:tracker.example.net\n" ++
    "subtree:telemetry.example.org\n";

const fixture_config_text =
    "bench-fixture-v1\n" ++
    "views=home,iot,guest\n" ++
    "routers=R10,R20,R30,public\n" ++
    "shared_suffix_constraint=per-view visibility required\n";

const max_digest_input_bytes = 16 * 1024 * 1024;
const max_total_samples: usize = 262_144;

const Options = struct {
    output_path: ?[]const u8 = null,
    samples_path: ?[]const u8 = null,
    source_root: ?[]const u8 = null,
    config_path: ?[]const u8 = null,
    fixture_path: ?[]const u8 = null,
    seed: u64 = 0x5eedd05,
    queries: usize = 128,
    repetitions: usize = 5,
    offered_qps: u64 = 25_000,
    timeout_budget_ns: u64 = 5_000_000,
    target_name: ?[]const u8 = null,
    toolchain_version: ?[]const u8 = null,
    toolchain_revision: ?[]const u8 = null,
    timestamp_utc: ?[]const u8 = null,
};

const CutLoad = enum { zero, one_live, one_expired, many };
const cut_loads = [_]CutLoad{ .zero, .one_live, .one_expired, .many };
const cut_capacities = [_]usize{ 16, 256, 16_384 };
const cut_case_count = cut_loads.len * cut_capacities.len;

const CutCase = struct {
    capacity: usize,
    load: CutLoad,
    id: []const u8,
    workload: []const u8,
};

fn cutCase(comptime capacity: usize, comptime load: CutLoad) CutCase {
    return .{
        .capacity = capacity,
        .load = load,
        .id = std.fmt.comptimePrint("G6.negative_cut.{s}.{d}", .{ @tagName(load), capacity }),
        .workload = std.fmt.comptimePrint("negative-cut-{s}-{d}", .{ @tagName(load), capacity }),
    };
}

const CaseKind = union(enum) {
    warm_cache,
    cold_cache,
    mixed,
    coalesced,
    denied,
    local_router,
    ipv6,
    swap_under_load,
    negative_cut: CutCase,

    fn id(self: CaseKind) []const u8 {
        return switch (self) {
            .warm_cache => "G6.warm_cache",
            .cold_cache => "G6.cold_cache",
            .mixed => "G6.mixed",
            .coalesced => "G6.coalesced",
            .denied => "G6.denied",
            .local_router => "G6.local_router",
            .ipv6 => "G6.ipv6",
            .swap_under_load => "G6.swap_under_load",
            .negative_cut => |spec| spec.id,
        };
    }

    fn workload(self: CaseKind) []const u8 {
        return switch (self) {
            .warm_cache => "warm",
            .cold_cache => "cold",
            .mixed => "mixed",
            .coalesced => "coalesced",
            .denied => "denied",
            .local_router => "local-router",
            .ipv6 => "ipv6",
            .swap_under_load => "swap-under-load",
            .negative_cut => |spec| spec.workload,
        };
    }
};

const case_kinds = [_]CaseKind{
    .warm_cache,
    .cold_cache,
    .mixed,
    .coalesced,
    .denied,
    .local_router,
    .ipv6,
    .swap_under_load,
} ++ blk: {
    @setEvalBranchQuota(100_000);
    var matrix: [cut_case_count]CaseKind = undefined;
    for (cut_capacities, 0..) |capacity, i| {
        for (cut_loads, 0..) |load, j| {
            matrix[i * cut_loads.len + j] = .{ .negative_cut = cutCase(capacity, load) };
        }
    }
    break :blk matrix;
};

// No failures injected: use the allocator's successful-call and byte counters
// above the arena, not the number of pages acquired by its backing allocator.
const AllocationCounter = std.testing.FailingAllocator;

const Work = struct {
    allocations: usize = 0,
    allocated_bytes: usize = 0,
    payload_copies: usize = 0,
    payload_copy_bytes: usize = 0,
    cut_probes: u64 = 0,
    cuts_reclaimed: usize = 0,

    fn ownedPayload(self: *Work, len: usize) void {
        if (len == 0) return;
        self.payload_copies += 1;
        self.payload_copy_bytes += len;
    }

    fn add(self: *Work, other: Work) void {
        self.allocations += other.allocations;
        self.allocated_bytes += other.allocated_bytes;
        self.payload_copies += other.payload_copies;
        self.payload_copy_bytes += other.payload_copy_bytes;
        self.cut_probes += other.cut_probes;
        self.cuts_reclaimed += other.cuts_reclaimed;
    }
};

const CacheSize = struct {
    capacity: usize,
    entries: usize,
    cuts: usize,

    fn read(store: *const cache.Cache) CacheSize {
        return .{ .capacity = store.config.max_entries, .entries = store.entryCount(), .cuts = store.negativeCutCount() };
    }
};

const Observation = struct {
    work: Work,
    before: ?CacheSize = null,
    after: ?CacheSize = null,

    fn begin(counter: *const AllocationCounter, store: ?*const cache.Cache) Observation {
        return .{
            .work = .{
                .allocations = counter.allocations,
                .allocated_bytes = counter.allocated_bytes,
                .cut_probes = if (store) |s| s.cutProbeCount() else 0,
            },
            .before = if (store) |s| CacheSize.read(s) else null,
        };
    }

    fn finish(self: *Observation, counter: *const AllocationCounter, store: ?*const cache.Cache) Observation {
        self.work.allocations = counter.allocations - self.work.allocations;
        self.work.allocated_bytes = counter.allocated_bytes - self.work.allocated_bytes;
        if (store) |s| {
            self.after = CacheSize.read(s);
            self.work.cut_probes = s.cutProbeCount() - self.work.cut_probes;
            self.work.cuts_reclaimed = self.before.?.cuts -| self.after.?.cuts;
        }
        return self.*;
    }
};

const Outcome = struct {
    ok: bool,
    correct: bool,
    detail: []const u8,
};

const Sample = struct {
    case_id: []const u8,
    workload: []const u8,
    repetition: u16,
    sequence: usize,
    latency_ns: u64,
    arrival_ns: u64,
    start_ns: u64,
    completion_ns: u64,
    timeout: bool,
    dropped: bool,
    correct: bool,
    detail: []const u8,
    cut_load: ?CutLoad,
    observation: ?Observation,
};

const CaseStats = struct {
    kind: CaseKind,
    offered_qps: u64,
    timeout_budget_ns: u64,
    latencies_ns: std.ArrayList(u64) = .empty,
    attempted: usize = 0,
    completed: usize = 0,
    timeouts: usize = 0,
    drops: usize = 0,
    deadlines_missed: usize = 0,
    correctness_failures: usize = 0,
    virtual_elapsed_ns: u64 = 0,
    rep_sequence: usize = 0,
    rep_previous_completion_ns: u64 = 0,
    rep_index: u16 = 0,
    cut_fixture: ?*CutFixture = null,
    measured_operations: usize = 0,
    total_work: Work = .{},
    max_cut_probes: u64 = 0,
    first_size: ?CacheSize = null,
    last_size: ?CacheSize = null,

    fn beginRep(self: *CaseStats, repetition: u16) void {
        self.rep_index = repetition;
        self.rep_sequence = 0;
        self.rep_previous_completion_ns = 0;
    }

    fn record(
        self: *CaseStats,
        allocator: std.mem.Allocator,
        samples: *std.ArrayList(Sample),
        latency_ns: u64,
        outcome: Outcome,
        observation: ?Observation,
    ) !void {
        const period_ns: u64 = if (self.offered_qps == 0) 1 else @max(1, 1_000_000_000 / self.offered_qps);
        const seq_u64: u64 = @intCast(self.rep_sequence);
        const arrival_ns = seq_u64 *| period_ns;
        const start_ns = @max(self.rep_previous_completion_ns, arrival_ns);
        const completion_ns = start_ns +| latency_ns;
        const wait_ns = start_ns - arrival_ns;
        const timeout = wait_ns > self.timeout_budget_ns or
            (completion_ns -| arrival_ns) > self.timeout_budget_ns;
        const dropped = !outcome.ok;
        const correct = outcome.correct and !dropped;

        self.attempted += 1;
        if (outcome.ok) self.completed += 1;
        if (timeout) self.timeouts += 1;
        if ((completion_ns -| arrival_ns) > self.timeout_budget_ns) self.deadlines_missed += 1;
        if (dropped) self.drops += 1;
        if (!correct) self.correctness_failures += 1;
        if (observation) |observed| {
            if (self.measured_operations == 0) self.first_size = observed.before;
            self.last_size = observed.after;
            self.measured_operations += 1;
            self.total_work.add(observed.work);
            self.max_cut_probes = @max(self.max_cut_probes, observed.work.cut_probes);
        }
        try self.latencies_ns.append(allocator, latency_ns);
        try samples.append(allocator, .{
            .case_id = self.kind.id(),
            .workload = self.kind.workload(),
            .repetition = self.rep_index,
            .sequence = self.rep_sequence,
            .latency_ns = latency_ns,
            .arrival_ns = arrival_ns,
            .start_ns = start_ns,
            .completion_ns = completion_ns,
            .timeout = timeout,
            .dropped = dropped,
            .correct = correct,
            .detail = outcome.detail,
            .cut_load = if (self.kind == .negative_cut) self.kind.negative_cut.load else null,
            .observation = observation,
        });

        self.rep_previous_completion_ns = completion_ns;
        self.rep_sequence += 1;
    }

    fn finishRep(self: *CaseStats) void {
        self.virtual_elapsed_ns +|= self.rep_previous_completion_ns;
    }

    fn failed(self: *const CaseStats) bool {
        return self.attempted == 0 or
            self.completed != self.attempted or
            self.timeouts != 0 or
            self.drops != 0 or
            self.deadlines_missed != 0 or
            self.correctness_failures != 0;
    }
};

const Context = struct {
    allocator: std.mem.Allocator,
    route_primary: routes.RouteTable,
    route_revoked: routes.RouteTable,
    policy_engine: policy.PolicyEngine,
    filter_snapshot: blocklist.Snapshot,
    wire_ok: bool,

    fn init(allocator: std.mem.Allocator) !Context {
        const primary_config = try buildConfig();
        const route_primary = try primary_config.compile(1);
        var revoked_config = primary_config;
        try revoked_config.revokeDestination("home", "R20");
        const route_revoked = try revoked_config.compile(2);

        const rule_specs = [_]policy.RuleSpec{
            .{
                .scope = policy.Scope.globalScope(),
                .source = .global_manual,
                .subtree = true,
                .domain = "ads.example.com",
                .action = .deny,
            },
            .{
                .scope = policy.Scope.vlan(20),
                .source = .vlan,
                .subtree = true,
                .domain = "telemetry.example.org",
                .action = .deny,
            },
        };
        const policy_engine = try policy.PolicyEngine.initWithConfig(allocator, .{}, &rule_specs);

        const compiled = try blocklist.compile(allocator, fixture_blocklist, .{
            .format = .plain,
            .default_mode = .subtree,
        });
        const filter_snapshot = switch (compiled) {
            .ok => |snapshot| snapshot,
            .err => return error.InvalidBenchFixture,
        };

        return .{
            .allocator = allocator,
            .route_primary = route_primary,
            .route_revoked = route_revoked,
            .policy_engine = policy_engine,
            .filter_snapshot = filter_snapshot,
            .wire_ok = try checkWire(allocator),
        };
    }

    fn deinit(self: *Context) void {
        self.policy_engine.deinit();
        self.filter_snapshot.deinit();
    }
};

fn ip(text: []const u8) !routes.IpAddress {
    return routes.IpAddress.parse(text);
}

fn prefix(text: []const u8) !routes.IpPrefix {
    return routes.IpPrefix.parse(text);
}

fn dnsName(text: []const u8) !routes.DomainName {
    return routes.DomainName.parse(text);
}

fn buildConfig() !routes.Config {
    var cfg = routes.Config.init();
    try cfg.addListener(1, try ip("127.0.0.1"), 53);

    try cfg.addView("home");
    try cfg.addView("iot");
    try cfg.addView("guest");

    try cfg.addDestination("R10", try routes.Endpoint.parse("192.168.10.1"), false);
    try cfg.addDestination("R20", try routes.Endpoint.parse("192.168.20.1#5354"), false);
    try cfg.addDestination("R30", try routes.Endpoint.parse("192.168.30.1"), false);

    try cfg.addTrustedPrefix("home", try prefix("192.168.10.0/24"), null);
    try cfg.addTrustedPrefix("home", try prefix("fd42:10::/64"), null);
    try cfg.addTrustedPrefix("iot", try prefix("192.168.20.0/24"), null);
    try cfg.addTrustedPrefix("iot", try prefix("fd42:20::/64"), null);
    try cfg.addTrustedPrefix("guest", try prefix("192.168.30.0/24"), null);
    try cfg.addTrustedPrefix("guest", try prefix("fd42:30::/64"), null);

    try cfg.setViewLocalSuffix("home", try dnsName("home.home.arpa."));
    try cfg.setViewLocalSuffix("iot", try dnsName("iot.home.arpa."));
    try cfg.setViewLocalSuffix("guest", try dnsName("guest.home.arpa."));

    try cfg.allowDestination("home", "R10");
    try cfg.allowDestination("home", "R20");
    try cfg.allowDestination("iot", "R20");
    try cfg.allowDestination("guest", "R30");

    try cfg.addNativeRoute("home", "R10", try prefix("192.168.10.0/24"), try dnsName("home.home.arpa."), true);
    try cfg.addNativeRoute("home", "R10", try prefix("fd42:10::/64"), try dnsName("home.home.arpa."), true);
    try cfg.addNativeRoute("iot", "R20", try prefix("192.168.20.0/24"), try dnsName("iot.home.arpa."), true);
    try cfg.addNativeRoute("iot", "R20", try prefix("fd42:20::/64"), try dnsName("iot.home.arpa."), true);
    try cfg.addNativeRoute("home", "R20", try prefix("192.168.20.0/24"), try dnsName("iot.home.arpa."), true);
    try cfg.addNativeRoute("home", "R20", try prefix("fd42:20::/64"), try dnsName("iot.home.arpa."), true);
    try cfg.addNativeRoute("guest", "R30", try prefix("192.168.30.0/24"), try dnsName("guest.home.arpa."), true);
    try cfg.addNativeRoute("guest", "R30", try prefix("fd42:30::/64"), try dnsName("guest.home.arpa."), true);

    try cfg.setPublicUpstream("public", try routes.Endpoint.parse("203.0.113.53"));

    const compile_check = try cfg.compile(0);
    if (compile_check.counts().views != 3) return error.InvalidBenchFixture;
    return cfg;
}

fn checkWire(allocator: std.mem.Allocator) !bool {
    const name = try wire.Name.parse("www.example.com.");
    const original = try wire.Name.parsePreserveCase("Www.Example.Com.");
    const msg = wire.Message{
        .header = .{ .id = 0x1234, .flags = wire.flag_rd },
        .question = .{ .name = name, .original_name = original, .qtype = 1, .qclass = 1 },
    };
    const bytes = try wire.encodeMessageAlloc(allocator, &msg, 512);
    defer allocator.free(bytes);
    var decoded = wire.decodeQuery(allocator, bytes) catch return false;
    defer decoded.deinit(allocator);
    const question = decoded.question orelse return false;
    return decoded.header.id == 0x1234 and
        question.qtype == 1 and
        question.qclass == 1 and
        question.name.eql(&name) and
        std.mem.eql(u8, question.original_name.asSlice(), "Www.Example.Com.");
}

fn nextRandom(state: *u64) u64 {
    state.* = state.* *% 6364136223846793005 +% 1442695040888963407;
    return state.*;
}

fn ingressV4(text: []const u8) !routes.Ingress {
    return .{ .listener_id = 1, .source = try ip(text) };
}

fn expectDecision(
    table: *const routes.RouteTable,
    ingress: routes.Ingress,
    qname: []const u8,
    qtype: routes.QueryType,
    expected_destination: []const u8,
    expected_result: routes.ResultCode,
) Outcome {
    const decision = table.decide(ingress, .{ .name = qname, .qtype = qtype });
    if (decision.result != expected_result) {
        return .{ .ok = true, .correct = false, .detail = "unexpected route result" };
    }
    if (std.mem.eql(u8, expected_destination, "none")) {
        if (decision.destination != null) return .{ .ok = true, .correct = false, .detail = "unexpected destination" };
        return .{ .ok = true, .correct = true, .detail = "route-denied" };
    }
    const destination = decision.destination orelse
        return .{ .ok = true, .correct = false, .detail = "missing destination" };
    if (!std.mem.eql(u8, destination.name.slice(), expected_destination)) {
        return .{ .ok = true, .correct = false, .detail = "wrong destination" };
    }
    return .{ .ok = true, .correct = true, .detail = expected_destination };
}

fn evaluatePolicyExpected(
    engine: *policy.PolicyEngine,
    name_text: []const u8,
    ctx: policy.QueryContext,
    now_ms: u64,
    expected: policy.DecisionAction,
) Outcome {
    const name = policy.DnsName.initCanonical(name_text) catch
        return .{ .ok = true, .correct = false, .detail = "invalid policy name" };
    const decision = engine.evaluate(ctx, name, &.{}, .{ .boottime_ms = now_ms });
    if (decision.action == expected) {
        return .{ .ok = true, .correct = true, .detail = @tagName(expected) };
    }
    return .{ .ok = true, .correct = false, .detail = "unexpected policy action" };
}

fn warmKey(name_text: []const u8) !cache.Key {
    return .{
        .name = try cache.Name.init(name_text),
        .qtype = 1,
        .view = 10,
        .route_generation = 1,
    };
}

fn prewarmCache(cache_ptr: *cache.Cache, key: *const cache.Key, now_ms: u64) !void {
    const result = try cache_ptr.put(key, .{ .payload = "benchmark-answer", .ttl_values_sec = &.{60} }, now_ms);
    if (result != .inserted and result != .replaced) return error.InvalidBenchFixture;
}

fn doWarmLookup(cache_ptr: *cache.Cache, key: *const cache.Key, now_ms: u64, work: *Work) Outcome {
    var hit = cache_ptr.lookup(key, now_ms) catch
        return .{ .ok = false, .correct = false, .detail = "cache lookup error" };
    if (hit) |*cached| {
        defer cached.deinit();
        work.ownedPayload(cached.reply.payloadSlice().len);
        const valid = cached.kind == .positive and
            std.mem.eql(u8, cached.reply.payloadSlice(), "benchmark-answer");
        if (!valid) return .{ .ok = true, .correct = false, .detail = "unexpected cached answer" };
        return .{ .ok = true, .correct = true, .detail = "warm-hit" };
    }
    return .{ .ok = true, .correct = false, .detail = "warm miss" };
}

fn doColdLookup(cache_ptr: *cache.Cache, key: *const cache.Key, now_ms: u64, work: *Work) Outcome {
    cache_ptr.clear();
    const result = cache_ptr.put(key, .{ .payload = "benchmark-answer", .ttl_values_sec = &.{60} }, now_ms) catch
        return .{ .ok = false, .correct = false, .detail = "cache put error" };
    if (result != .inserted) return .{ .ok = true, .correct = false, .detail = "cold put skipped" };
    // This fixture stores exactly one payload and no aliases or TTL offsets.
    work.ownedPayload(cache_ptr.usedBytes());
    var hit = cache_ptr.lookup(key, now_ms) catch
        return .{ .ok = false, .correct = false, .detail = "cache lookup error" };
    if (hit) |*cached| {
        defer cached.deinit();
        work.ownedPayload(cached.reply.payloadSlice().len);
        const valid = cached.kind == .positive and std.mem.eql(u8, cached.reply.payloadSlice(), "benchmark-answer");
        return .{ .ok = true, .correct = valid, .detail = "cold-hit" };
    }
    return .{ .ok = true, .correct = false, .detail = "cold miss" };
}

fn doCoalesced(allocator: std.mem.Allocator, key: *const cache.Key, now_ms: u64, client_id: u16, work: *Work) !Outcome {
    var coalescer = try cache.Coalescer.init(allocator, .{ .max_pending = 1, .max_waiters_per_lookup = 2 });
    defer coalescer.deinit();

    const leader_result = coalescer.join(.{
        .key = key,
        .client = .{ .id = client_id, .transport = .udp, .udp_budget = 512 },
        .now_ms = now_ms,
    }) catch return .{ .ok = true, .correct = false, .detail = "leader join rejected" };
    const leader_handle = switch (leader_result) {
        .leader => |handle| handle,
        .follower => return .{ .ok = true, .correct = false, .detail = "first join was follower" },
    };

    const follower_result = coalescer.join(.{
        .key = key,
        .client = .{ .id = client_id +% 1, .transport = .tcp, .udp_budget = 512 },
        .now_ms = now_ms,
    }) catch {
        _ = coalescer.cancel(leader_handle);
        return .{ .ok = true, .correct = false, .detail = "follower join rejected" };
    };
    switch (follower_result) {
        .follower => {},
        .leader => {
            _ = coalescer.cancel(leader_handle);
            return .{ .ok = true, .correct = false, .detail = "second join became leader" };
        },
    }

    var report = coalescer.complete(
        leader_handle.lookup_id,
        .{ .reply = .{ .payload = "coalesced-answer", .ttl_values_sec = &.{60} } },
        now_ms,
    ) catch return .{ .ok = true, .correct = false, .detail = "coalesce completion failed" };
    defer report.deinit();
    if (report.reply) |*reply| work.ownedPayload(reply.payloadSlice().len);

    const valid = report.failure == null and
        report.reply != null and
        std.mem.eql(u8, report.reply.?.payloadSlice(), "coalesced-answer") and
        report.deliveries.len == 2 and
        report.deliveries[0].client.id == client_id and
        report.deliveries[1].client.id == client_id +% 1 and
        report.deliveries[1].client.transport == .tcp;
    if (!valid) return .{ .ok = true, .correct = false, .detail = "coalesced waiter mismatch" };
    return .{ .ok = true, .correct = true, .detail = "coalesced" };
}

const Cut = struct { name: []const u8, ttl_sec: u32 };
const live_cuts = [_]Cut{
    .{ .name = "cut.example.", .ttl_sec = 60 },
    .{ .name = "deep.cut.example.", .ttl_sec = 30 },
};
const expired_cuts = [_]Cut{.{ .name = "cut.example.", .ttl_sec = 1 }};

fn matchingCuts(load: CutLoad) []const Cut {
    return switch (load) {
        .zero => &.{},
        .one_live => live_cuts[0..1],
        .one_expired => &expired_cuts,
        .many => &live_cuts,
    };
}

fn cutKey(name: []const u8) !cache.Key {
    var key = try warmKey(name);
    key.route_namespace = 1;
    return key;
}

fn putCut(store: *cache.Cache, cut: Cut, now_ms: u64) !void {
    const key = try cutKey(cut.name);
    const result = try store.put(&key, .{
        .payload = cut.name,
        .rcode = cache.rcode_nxdomain,
        .soa = .{ .ttl_sec = cut.ttl_sec, .minimum_sec = cut.ttl_sec },
    }, now_ms);
    if (result != .inserted) return error.InvalidBenchFixture;
}

// Populate once, outside the timed repetitions. All loads have the same
// occupancy and unrelated names. Only the kind of stored answer changes.
const CutFixture = struct {
    counter: AllocationCounter,
    store: cache.Cache,

    fn init(self: *CutFixture, allocator: std.mem.Allocator, spec: CutCase) !void {
        self.counter = AllocationCounter.init(allocator, .{});
        self.store = try cache.Cache.init(self.counter.allocator(), .{ .max_entries = spec.capacity });
        errdefer self.store.deinit();
        const cuts = matchingCuts(spec.load);
        for (cuts) |cut| try putCut(&self.store, cut, 0);
        for (cuts.len..spec.capacity) |i| {
            var buf: [64]u8 = undefined;
            const name = try std.fmt.bufPrint(&buf, "p{d}.filler.invalid.", .{i});
            if (spec.load == .many) {
                try putCut(&self.store, .{ .name = name, .ttl_sec = 60 }, 0);
            } else {
                const key = try cutKey(name);
                const result = try self.store.put(&key, .{ .payload = name, .ttl_values_sec = &.{604_800} }, 0);
                if (result != .inserted) return error.InvalidBenchFixture;
            }
        }
    }
};

// The only possible ancestors of .example. queries are the explicit cuts
// above; unrelated capacity fillers are under .invalid. Scan the fixture,
// independently of the cache's index, label traversal and expiry checks.
fn checkCut(load: CutLoad, key: *const cache.Key, hit: ?cache.CachedView) Outcome {
    const name = key.name.slice();
    var best: ?Cut = null;
    for (matchingCuts(load)) |candidate| {
        if (key.route_namespace != 1 or candidate.ttl_sec <= 1) continue;
        if (!std.mem.endsWith(u8, name, candidate.name)) continue;
        if (name.len > candidate.name.len and name[name.len - candidate.name.len - 1] != '.') continue;
        if (best == null or candidate.name.len > best.?.name.len) best = candidate;
    }
    const expected = best orelse return .{
        .ok = true,
        .correct = hit == null,
        .detail = if (hit == null) "cut-miss" else "unexpected cut hit",
    };
    const view = hit orelse return .{ .ok = true, .correct = false, .detail = "missing cut hit" };
    const valid = view.kind == .negative_nxdomain and view.rcode == cache.rcode_nxdomain and
        !view.exact_question and view.ttl_offsets.len == 0 and view.cname_chain.len == 0 and
        view.initial_ttl_sec == expected.ttl_sec and view.remaining_ttl_sec == expected.ttl_sec - 1 and
        view.elapsed_sec == 1 and std.mem.eql(u8, view.matched_name.slice(), expected.name) and
        std.mem.eql(u8, view.payload, expected.name);
    return .{ .ok = true, .correct = valid, .detail = if (valid) expected.name else "wrong cut reply" };
}

fn runCutRep(allocator: std.mem.Allocator, stats: *CaseStats, samples: *std.ArrayList(Sample), queries: usize, seed: u64) !void {
    const spec = stats.kind.negative_cut;
    const fixture = stats.cut_fixture.?;
    const store = &fixture.store;
    const counter = &fixture.counter;
    // Every capacity/load pair sees the same sequence of unique exact misses:
    // overlapping cuts, unrelated, parent only, other route and label boundary.
    const suffixes = [_][]const u8{ "deep.cut.example.", "missing.example.", "cut.example.", "deep.cut.example.", "notcut.example." };
    var state = seed ^ (@as(u64, stats.rep_index) << 32) ^ 0x637574;
    for (0..queries) |i| {
        const branch = i % suffixes.len;
        var buf: [64]u8 = undefined;
        var key = try cutKey(try std.fmt.bufPrint(&buf, "q{x}.{s}", .{ nextRandom(&state), suffixes[branch] }));
        key.qtype = 28;
        if (branch == 3) key.route_namespace = 0x0202;

        // Expiry can reclaim the only indexed cut. Re-arm it before the next
        // observation and advance virtual time by its TTL, never time the put.
        const epoch_ms: u64 = if (spec.load == .one_expired) @as(u64, @intCast(stats.attempted)) * 1000 else 0;
        if (spec.load == .one_expired and store.negativeCutCount() == 0) {
            try putCut(store, expired_cuts[0], epoch_ms);
        }
        var observation = Observation.begin(counter, store);
        const t0 = monotonicNs();
        const result = store.lookupView(&key, epoch_ms + 1000);
        const t1 = monotonicNs();
        const observed = observation.finish(counter, store);
        var outcome = if (result) |hit| checkCut(spec.load, &key, hit) else |_| Outcome{
            .ok = false,
            .correct = false,
            .detail = "cut lookup error",
        };
        const expected_count: usize = switch (spec.load) {
            .zero => 0,
            .one_live, .one_expired => 1,
            .many => spec.capacity,
        };
        if (observed.before.?.entries != spec.capacity or observed.before.?.cuts != expected_count) {
            outcome.correct = false;
            outcome.detail = "wrong cut population";
        }
        const timed = timedOutcome(t0, t1, outcome);
        try stats.record(allocator, samples, timed.latency_ns, timed.outcome, observed);
    }
}

fn monotonicNs() u64 {
    if (builtin.os.tag != .linux) return 0;
    var ts: std.os.linux.timespec = std.mem.zeroes(std.os.linux.timespec);
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    const sec: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
    const nsec: u64 = if (ts.nsec < 0) 0 else @intCast(@min(ts.nsec, 999_999_999));
    return (std.math.mul(u64, sec, 1_000_000_000) catch std.math.maxInt(u64)) +| nsec;
}

fn timedOutcome(t0: u64, t1: u64, outcome: Outcome) struct { latency_ns: u64, outcome: Outcome } {
    return .{ .latency_ns = if (t1 > t0) t1 - t0 else 0, .outcome = outcome };
}

fn runCaseRep(
    allocator: std.mem.Allocator,
    ctx: *Context,
    stats: *CaseStats,
    samples: *std.ArrayList(Sample),
    repetition: u16,
    queries: usize,
    seed: u64,
) !void {
    stats.beginRep(repetition);
    var counter = AllocationCounter.init(allocator, .{});
    switch (stats.kind) {
        .negative_cut => try runCutRep(allocator, stats, samples, queries, seed),
        .warm_cache => {
            var cache_ptr = try cache.Cache.init(counter.allocator(), .{});
            defer cache_ptr.deinit();
            var keys = [_]cache.Key{
                try warmKey("www.example.com."),
                try warmKey("cdn.example.net."),
            };
            try prewarmCache(&cache_ptr, &keys[0], 1000);
            try prewarmCache(&cache_ptr, &keys[1], 1000);
            var i: usize = 0;
            while (i < queries) : (i += 1) {
                const key = &keys[i % keys.len];
                const now_ms: u64 = 1001 + @as(u64, @intCast(i));
                var observation = Observation.begin(&counter, &cache_ptr);
                const t0 = monotonicNs();
                const outcome = doWarmLookup(&cache_ptr, key, now_ms, &observation.work);
                const t1 = monotonicNs();
                const timed = timedOutcome(t0, t1, outcome);
                try stats.record(allocator, samples, timed.latency_ns, timed.outcome, observation.finish(&counter, &cache_ptr));
            }
        },
        .cold_cache => {
            var cache_ptr = try cache.Cache.init(counter.allocator(), .{});
            defer cache_ptr.deinit();
            const key = try warmKey("cold.example.com.");
            var i: usize = 0;
            while (i < queries) : (i += 1) {
                const now_ms: u64 = 1001 + @as(u64, @intCast(i));
                var observation = Observation.begin(&counter, &cache_ptr);
                const t0 = monotonicNs();
                const outcome = doColdLookup(&cache_ptr, &key, now_ms, &observation.work);
                const t1 = monotonicNs();
                const timed = timedOutcome(t0, t1, outcome);
                try stats.record(allocator, samples, timed.latency_ns, timed.outcome, observation.finish(&counter, &cache_ptr));
            }
        },
        .mixed => {
            var cache_ptr = try cache.Cache.init(counter.allocator(), .{});
            defer cache_ptr.deinit();
            const warm_key = try warmKey("www.example.com.");
            try prewarmCache(&cache_ptr, &warm_key, 1000);
            const ingress_home = try ingressV4("192.168.10.50");
            const ingress_guest = try ingressV4("192.168.30.50");
            const allowed_ctx = policy.QueryContext{ .vlan_id = 10, .access = .allowed };
            var state: u64 = seed ^ (@as(u64, repetition) << 32) ^ 0x6d69786564;
            var i: usize = 0;
            while (i < queries) : (i += 1) {
                const branch = nextRandom(&state) % 100;
                const now_ms: u64 = 1001 + @as(u64, @intCast(i));
                var observation = Observation.begin(&counter, &cache_ptr);
                const t0 = monotonicNs();
                var outcome: Outcome = undefined;
                if (branch < 55) {
                    outcome = doWarmLookup(&cache_ptr, &warm_key, now_ms, &observation.work);
                } else if (branch < 70) {
                    outcome = evaluatePolicyExpected(&ctx.policy_engine, "ads.example.com.", allowed_ctx, now_ms, .block);
                } else if (branch < 82) {
                    outcome = expectDecision(&ctx.route_primary, ingress_home, "printer.home.home.arpa.", .a, "R10", .noerror);
                } else if (branch < 92) {
                    outcome = expectDecision(&ctx.route_primary, ingress_guest, "tv.iot.home.arpa.", .a, "none", .refused);
                } else {
                    outcome = doColdLookup(&cache_ptr, &warm_key, now_ms, &observation.work);
                }
                const t1 = monotonicNs();
                const timed = timedOutcome(t0, t1, outcome);
                const measured = if (branch < 55 or branch >= 92) observation.finish(&counter, &cache_ptr) else null;
                try stats.record(allocator, samples, timed.latency_ns, timed.outcome, measured);
            }
        },
        .coalesced => {
            const key = try warmKey("coalesced.example.com.");
            var i: usize = 0;
            while (i < queries) : (i += 1) {
                const now_ms: u64 = 1001 + @as(u64, @intCast(i));
                const client_id: u16 = @truncate((@as(usize, repetition) * 1000 + i) & 0xfffe);
                var observation = Observation.begin(&counter, null);
                const t0 = monotonicNs();
                const outcome = doCoalesced(counter.allocator(), &key, now_ms, client_id, &observation.work) catch
                    Outcome{ .ok = false, .correct = false, .detail = "coalescer allocation error" };
                const t1 = monotonicNs();
                const timed = timedOutcome(t0, t1, outcome);
                try stats.record(allocator, samples, timed.latency_ns, timed.outcome, observation.finish(&counter, null));
            }
        },
        .denied => {
            const ingress_guest = try ingressV4("192.168.30.50");
            const allowed_ctx = policy.QueryContext{ .vlan_id = 10, .access = .allowed };
            const denied_ctx = policy.QueryContext{ .vlan_id = 10, .access = .denied };
            var i: usize = 0;
            while (i < queries) : (i += 1) {
                const now_ms: u64 = 1001 + @as(u64, @intCast(i));
                const t0 = monotonicNs();
                const outcome: Outcome = switch (i % 3) {
                    0 => evaluatePolicyExpected(&ctx.policy_engine, "ads.example.com.", allowed_ctx, now_ms, .block),
                    1 => evaluatePolicyExpected(&ctx.policy_engine, "www.example.com.", denied_ctx, now_ms, .deny),
                    else => expectDecision(&ctx.route_primary, ingress_guest, "tv.iot.home.arpa.", .aaaa, "none", .refused),
                };
                const t1 = monotonicNs();
                const timed = timedOutcome(t0, t1, outcome);
                try stats.record(allocator, samples, timed.latency_ns, timed.outcome, null);
            }
        },
        .local_router => {
            const ingress_home = try ingressV4("192.168.10.50");
            var i: usize = 0;
            while (i < queries) : (i += 1) {
                const t0 = monotonicNs();
                const outcome = if (i % 2 == 0)
                    expectDecision(&ctx.route_primary, ingress_home, "tv.iot.home.arpa.", .a, "R20", .noerror)
                else
                    expectDecision(&ctx.route_primary, ingress_home, "42.20.168.192.in-addr.arpa.", .ptr, "R20", .noerror);
                const t1 = monotonicNs();
                const timed = timedOutcome(t0, t1, outcome);
                try stats.record(allocator, samples, timed.latency_ns, timed.outcome, null);
            }
        },
        .ipv6 => {
            const ingress_home = try ingressV4("fd42:10::50");
            const ingress_guest = try ingressV4("fd42:30::50");
            const ptr_v6 = "a.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.d.f.ip6.arpa.";
            var i: usize = 0;
            while (i < queries) : (i += 1) {
                const t0 = monotonicNs();
                const outcome: Outcome = switch (i % 4) {
                    0 => expectDecision(&ctx.route_primary, ingress_home, "tv.iot.home.arpa.", .aaaa, "R20", .noerror),
                    1 => expectDecision(&ctx.route_primary, ingress_home, ptr_v6, .ptr, "R20", .noerror),
                    2 => expectDecision(&ctx.route_primary, ingress_guest, ptr_v6, .ptr, "none", .refused),
                    else => expectDecision(&ctx.route_primary, ingress_home, "printer.home.home.arpa.", .aaaa, "R10", .noerror),
                };
                const t1 = monotonicNs();
                const timed = timedOutcome(t0, t1, outcome);
                try stats.record(allocator, samples, timed.latency_ns, timed.outcome, null);
            }
        },
        .swap_under_load => {
            const ingress_home = try ingressV4("192.168.10.50");
            const ingress_guest = try ingressV4("192.168.30.50");
            const question = routes.Question{ .name = "tv.iot.home.arpa.", .qtype = .a };
            const planned_generation_one = ctx.route_primary.decide(ingress_home, question);
            var i: usize = 0;
            while (i < queries) : (i += 1) {
                const revoked = ((i / 16) % 2) == 1;
                const table = if (revoked) &ctx.route_revoked else &ctx.route_primary;
                const t0 = monotonicNs();
                var outcome = if (revoked)
                    expectDecision(table, ingress_home, "tv.iot.home.arpa.", .a, "none", .refused)
                else
                    expectDecision(table, ingress_home, "tv.iot.home.arpa.", .a, "R20", .noerror);
                if (outcome.correct and i > 0 and i % 16 == 0) {
                    const recheck = ctx.route_revoked.recheck(ingress_home, question, planned_generation_one);
                    const guest_reverse = expectDecision(table, ingress_guest, "42.20.168.192.in-addr.arpa.", .ptr, "none", .refused);
                    if (recheck.valid or !guest_reverse.correct or !table.isProtectedForwardName("printer.home.arpa.")) {
                        outcome = .{ .ok = true, .correct = false, .detail = "swap protection check failed" };
                    }
                }
                const t1 = monotonicNs();
                const timed = timedOutcome(t0, t1, outcome);
                try stats.record(allocator, samples, timed.latency_ns, timed.outcome, null);
            }
        },
    }
    stats.finishRep();
}

fn percentileIndex(count: usize, percent: u32) usize {
    const numerator = @as(u64, @intCast(count)) * percent;
    const rank = (numerator + 99) / 100;
    return @max(1, rank) - 1;
}

fn percentileNs(sorted: []const u64, percent: u32) u64 {
    if (sorted.len == 0) return 0;
    return sorted[percentileIndex(sorted.len, percent)];
}

fn sortedLatencies(allocator: std.mem.Allocator, source: []const u64) ![]u64 {
    const copy = try allocator.dupe(u64, source);
    std.mem.sort(u64, copy, {}, struct {
        fn lessThan(_: void, a: u64, b: u64) bool {
            return a < b;
        }
    }.lessThan);
    return copy;
}

fn asMs(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / 1_000_000.0;
}

fn writeFile(io: std.Io, path: []const u8, data: []const u8) !void {
    if (std.fs.path.isAbsolute(path)) {
        var file = try std.Io.Dir.createFileAbsolute(io, path, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, data);
        try file.sync(io);
    } else {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = data });
    }
}

fn readFileBytes(io: std.Io, allocator: std.mem.Allocator, path: []const u8, limit: usize) ?[]const u8 {
    var file = if (std.fs.path.isAbsolute(path))
        std.Io.Dir.openFileAbsolute(io, path, .{}) catch return null
    else
        std.Io.Dir.cwd().openFile(io, path, .{}) catch return null;
    defer file.close(io);
    var buffer: [4096]u8 = undefined;
    var reader = file.readerStreaming(io, &buffer);
    return reader.interface.allocRemaining(allocator, .limited(limit)) catch null;
}

fn hexDigest(hasher_final: [32]u8) [64]u8 {
    return std.fmt.bytesToHex(hasher_final, .lower);
}

fn digestBytes(allocator: std.mem.Allocator, data: []const u8) ![]const u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const hex = hexDigest(digest);
    return std.fmt.allocPrint(allocator, "sha256:{s}", .{hex[0..]});
}

fn digestOptionalFile(io: std.Io, allocator: std.mem.Allocator, path: ?[]const u8, fallback: []const u8) !struct { digest: []const u8, source: []const u8 } {
    if (path) |p| {
        const bytes = readFileBytes(io, allocator, p, max_digest_input_bytes) orelse return error.DigestInputUnreadable;
        return .{ .digest = try digestBytes(allocator, bytes), .source = p };
    }
    return .{ .digest = try digestBytes(allocator, fallback), .source = "embedded-bench-fixture" };
}

fn openDirAny(io: std.Io, path: []const u8) !std.Io.Dir {
    if (std.fs.path.isAbsolute(path)) return std.Io.Dir.openDirAbsolute(io, path, .{ .iterate = true });
    return std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
}

fn isDigestExcludedDir(name: []const u8) bool {
    const excluded = [_][]const u8{ ".git", ".zig-cache", "zig-out", "__pycache__", "reports", "artifacts" };
    for (excluded) |candidate| {
        if (std.mem.eql(u8, name, candidate)) return true;
    }
    return false;
}

fn collectSourceFiles(
    io: std.Io,
    allocator: std.mem.Allocator,
    root: []const u8,
    relative: []const u8,
    files: *std.ArrayList([]const u8),
) anyerror!void {
    const directory_path = if (relative.len == 0) root else try std.fs.path.join(allocator, &.{ root, relative });
    var directory = try openDirAny(io, directory_path);
    defer directory.close(io);
    var iterator = directory.iterate();
    while (try iterator.next(io)) |entry| {
        const name = entry.name;
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
        const child_relative = if (relative.len == 0)
            try allocator.dupe(u8, name)
        else
            try std.fs.path.join(allocator, &.{ relative, name });
        const stat = try directory.statFile(io, name, .{ .follow_symlinks = false });
        if (stat.kind == .directory) {
            if (!isDigestExcludedDir(name)) try collectSourceFiles(io, allocator, root, child_relative, files);
            continue;
        }
        if (stat.kind == .sym_link) {
            // Match pathlib's file handling without following symlinked dirs,
            // which could introduce cycles or escape the source tree.
            const target = directory.statFile(io, name, .{ .follow_symlinks = true }) catch continue;
            if (target.kind != .file) continue;
        } else if (stat.kind != .file) {
            continue;
        }
        if (std.mem.endsWith(u8, child_relative, ".pyc")) continue;
        try files.append(allocator, child_relative);
    }
}

fn sourceDigestAt(io: std.Io, allocator: std.mem.Allocator, root: []const u8) !?[]const u8 {
    var directory = openDirAny(io, root) catch {
        const bytes = readFileBytes(io, allocator, root, max_digest_input_bytes) orelse return null;
        return try digestBytes(allocator, bytes);
    };
    directory.close(io);
    const probe_path = try std.fs.path.join(allocator, &.{ root, "src/types.zig" });
    const probe_bytes = readFileBytes(io, allocator, probe_path, max_digest_input_bytes) orelse return null;
    if (probe_bytes.len == 0) return null;

    var files: std.ArrayList([]const u8) = .empty;
    try collectSourceFiles(io, allocator, root, "", &files);
    if (files.items.len == 0) return null;
    std.mem.sort([]const u8, files.items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("dnsd-source-v1\x00");
    for (files.items) |relative| {
        const path = try std.fs.path.join(allocator, &.{ root, relative });
        const contents = readFileBytes(io, allocator, path, max_digest_input_bytes) orelse return error.SourceDigestUnreadable;
        hasher.update(relative);
        hasher.update("\x00");
        hasher.update(contents);
        hasher.update("\x00");
    }
    var final: [32]u8 = undefined;
    hasher.final(&final);
    const hex = hexDigest(final);
    return try std.fmt.allocPrint(allocator, "sha256:{s}", .{hex[0..]});
}

fn computeSourceDigest(io: std.Io, allocator: std.mem.Allocator, configured_root: ?[]const u8) ![]const u8 {
    if (configured_root) |root| {
        return (try sourceDigestAt(io, allocator, root)) orelse return error.SourceRootInvalid;
    }
    const candidates = [_][]const u8{ "dnsd", ".", "..", "../.." };
    for (candidates) |root| {
        if (try sourceDigestAt(io, allocator, root)) |digest| return digest;
    }
    return error.SourceRootNotFound;
}

fn datasetDigest(allocator: std.mem.Allocator, fixture_digest: []const u8, config_digest: []const u8, seed: u64, queries: usize, repetitions: usize, offered_qps: u64) ![]const u8 {
    const text = try std.fmt.allocPrint(allocator, "dnsd-bench-dataset-v2\nfixture={s}\nconfig={s}\nseed={d}\nqueries={d}\nrepetitions={d}\noffered_qps={d}\n", .{
        fixture_digest, config_digest, seed, queries, repetitions, offered_qps,
    });
    return digestBytes(allocator, text);
}

fn readTrimmed(io: std.Io, allocator: std.mem.Allocator, path: []const u8, limit: usize) ?[]const u8 {
    const bytes = readFileBytes(io, allocator, path, limit) orelse return null;
    const trimmed = std.mem.trim(u8, bytes, " \t\r\n\x00");
    if (trimmed.len == 0) return null;
    return trimmed;
}

fn lineValue(text: []const u8, key: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, key)) {
            const value = std.mem.trim(u8, line[key.len..], " \t\r\n:");
            if (value.len > 0) return value;
        }
    }
    return null;
}

fn detectBoard(io: std.Io, allocator: std.mem.Allocator) struct { name: []const u8, source: []const u8, verified: bool } {
    const candidates = [_][]const u8{
        "/proc/device-tree/model",
        "/sys/firmware/devicetree/base/model",
    };
    for (candidates) |path| {
        if (readTrimmed(io, allocator, path, 256)) |model| {
            const is_ventuno = containsIgnoreCase(model, "ventuno");
            return .{ .name = model, .source = path, .verified = is_ventuno };
        }
    }
    return .{ .name = "unverified-host", .source = "no-device-tree-model", .verified = false };
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn utcTimestamp(allocator: std.mem.Allocator, override_value: ?[]const u8) ![]const u8 {
    if (override_value) |fixed| return fixed;
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    const seconds: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
    const epoch_seconds = std.time.epoch.EpochSeconds{ .secs = seconds };
    const epoch_day = epoch_seconds.getEpochDay();
    const year_day = epoch_day.calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_seconds = epoch_seconds.getDaySeconds();
    return std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        day_seconds.getHoursIntoDay(),
        day_seconds.getMinutesIntoHour(),
        day_seconds.getSecondsIntoMinute(),
    });
}

fn writeJsonString(writer: anytype, text: []const u8) !void {
    try writer.writeByte('"');
    for (text) |byte| {
        switch (byte) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            else => {
                if (byte < 0x20) {
                    try writer.print("\\u00{x:0>2}", .{byte});
                } else {
                    try writer.writeByte(byte);
                }
            },
        }
    }
    try writer.writeByte('"');
}

fn writeNumber(writer: anytype, value: f64) !void {
    if (std.math.isFinite(value)) {
        try writer.print("{d:.6}", .{value});
    } else {
        try writer.writeAll("0");
    }
}

fn emitCounters(writer: anytype, work: Work, before: ?CacheSize, after: ?CacheSize) !void {
    try writer.print("\"allocations\": {d}, \"allocated_bytes\": {d}, \"payload_copies\": {d}, \"payload_copy_bytes\": {d}", .{
        work.allocations, work.allocated_bytes, work.payload_copies, work.payload_copy_bytes,
    });
    if (before) |size| {
        try writer.print(", \"cache_capacity\": {d}, \"entry_count\": {d}, \"cut_count\": {d}, \"entry_count_after\": {d}, \"cut_count_after\": {d}, \"cut_probes\": {d}, \"cuts_reclaimed\": {d}", .{
            size.capacity, size.entries, size.cuts, after.?.entries, after.?.cuts, work.cut_probes, work.cuts_reclaimed,
        });
    }
}

fn emitSample(writer: anytype, sample: *const Sample) !void {
    try writer.writeAll("{\"case\": ");
    try writeJsonString(writer, sample.case_id);
    try writer.writeAll(", \"workload\": ");
    try writeJsonString(writer, sample.workload);
    try writer.print(", \"repetition\": {d}, \"sequence\": {d}, \"latency_ns\": {d}, \"arrival_ns\": {d}, \"start_ns\": {d}, \"completion_ns\": {d}, \"timeout\": {s}, \"dropped\": {s}, \"correct\": {s}, \"detail\": ", .{
        sample.repetition,
        sample.sequence,
        sample.latency_ns,
        sample.arrival_ns,
        sample.start_ns,
        sample.completion_ns,
        if (sample.timeout) "true" else "false",
        if (sample.dropped) "true" else "false",
        if (sample.correct) "true" else "false",
    });
    try writeJsonString(writer, sample.detail);
    if (sample.cut_load) |load| try writer.print(", \"cut_load\": \"{s}\"", .{@tagName(load)});
    if (sample.observation) |observed| {
        try writer.writeAll(", \"counters\": {");
        try emitCounters(writer, observed.work, observed.before, observed.after);
        try writer.writeAll("}");
    }
    try writer.writeAll("}");
}

const ReportMeta = struct {
    timestamp_utc: []const u8,
    source_digest: []const u8,
    config_digest: []const u8,
    config_source: []const u8,
    fixture_digest: []const u8,
    fixture_source: []const u8,
    dataset_digest: []const u8,
    toolchain_version: []const u8,
    toolchain_revision: []const u8,
    mode: []const u8,
    hostname: []const u8,
    kernel: []const u8,
    cpu_model: []const u8,
    governor: []const u8,
    thermal_text: []const u8,
    memory_text: []const u8,
    board_name: []const u8,
    board_source: []const u8,
    board_verified: bool,
    target_name: []const u8,
    wire_ok: bool,
};

fn emitJsonReport(
    allocator: std.mem.Allocator,
    writer: anytype,
    options: Options,
    stats: []const CaseStats,
    samples: []const Sample,
    meta: ReportMeta,
    status: []const u8,
    blocked_reason: ?[]const u8,
    duration_ms: f64,
) !void {
    var all_latency_values: std.ArrayList(u64) = .empty;
    defer all_latency_values.deinit(allocator);
    for (stats) |case_stats| {
        try all_latency_values.appendSlice(allocator, case_stats.latencies_ns.items);
    }
    const sorted_all = try sortedLatencies(allocator, all_latency_values.items);
    defer allocator.free(sorted_all);

    var total_attempted: usize = 0;
    var total_completed: usize = 0;
    var total_timeouts: usize = 0;
    var total_drops: usize = 0;
    var total_missed: usize = 0;
    var total_correctness_failures: usize = 0;
    var total_virtual_elapsed_ns: u64 = 0;
    for (stats) |case_stats| {
        total_attempted += case_stats.attempted;
        total_completed += case_stats.completed;
        total_timeouts += case_stats.timeouts;
        total_drops += case_stats.drops;
        total_missed += case_stats.deadlines_missed;
        total_correctness_failures += case_stats.correctness_failures;
        total_virtual_elapsed_ns +|= case_stats.virtual_elapsed_ns;
    }
    const throughput_qps: f64 = if (total_virtual_elapsed_ns == 0)
        0
    else
        @as(f64, @floatFromInt(total_completed)) * 1_000_000_000.0 / @as(f64, @floatFromInt(total_virtual_elapsed_ns));

    try writer.writeAll("{\n");
    try writer.print("  \"schema_version\": 1,\n  \"gate_id\": \"G6\",\n  \"run_id\": \"dnsd-bench-v1\",\n  \"suite_ids\": [],\n", .{});
    try writer.writeAll("  \"source_digest\": ");
    try writeJsonString(writer, meta.source_digest);
    try writer.writeAll(",\n  \"config_digest\": ");
    try writeJsonString(writer, meta.config_digest);
    try writer.writeAll(",\n  \"fixture_digest\": ");
    try writeJsonString(writer, meta.fixture_digest);
    try writer.writeAll(",\n  \"toolchain\": {\"name\": \"zig\", \"version\": ");
    try writeJsonString(writer, meta.toolchain_version);
    try writer.writeAll(", \"revision\": ");
    try writeJsonString(writer, meta.toolchain_revision);
    try writer.writeAll(", \"flags\": ");
    const flags = try std.fmt.allocPrint(allocator, "-Doptimize={s}", .{meta.mode});
    defer allocator.free(flags);
    try writeJsonString(writer, flags);
    try writer.writeAll("},\n  \"mode\": ");
    try writeJsonString(writer, meta.mode);
    try writer.writeAll(",\n  \"target\": ");
    try writeJsonString(writer, meta.target_name);
    try writer.print(",\n  \"seed\": {d},\n", .{options.seed});
    try writer.print("  \"duration_ms\": ", .{});
    try writeNumber(writer, duration_ms);
    try writer.writeAll(",\n  \"status\": ");
    try writeJsonString(writer, status);
    try writer.writeAll(",\n  \"counts\": {\"total\": 0, \"passed\": 0, \"failed\": 0, \"skipped\": 0, \"blocked\": 0, \"not_run\": 0},\n");
    try writer.writeAll("  \"environment\": {\"os\": ");
    try writeJsonString(writer, @tagName(builtin.os.tag));
    try writer.writeAll(", \"arch\": ");
    try writeJsonString(writer, @tagName(builtin.cpu.arch));
    try writer.writeAll(", \"host\": ");
    try writeJsonString(writer, meta.hostname);
    try writer.writeAll(", \"ci\": false, \"timestamp_utc\": ");
    try writeJsonString(writer, meta.timestamp_utc);
    try writer.writeAll(", \"kernel\": ");
    try writeJsonString(writer, meta.kernel);
    try writer.writeAll(", \"zig_flags\": ");
    try writeJsonString(writer, flags);
    try writer.writeAll(", \"network\": \"in-process; no sockets; no public traffic\"},\n");

    try writer.writeAll("  \"hardware\": {\"board\": ");
    try writeJsonString(writer, meta.board_name);
    try writer.writeAll(", \"board_source\": ");
    try writeJsonString(writer, meta.board_source);
    try writer.print(", \"target_verified\": {s}, \"cpu_model\": ", .{if (meta.board_verified) "true" else "false"});
    try writeJsonString(writer, meta.cpu_model);
    try writer.writeAll(", \"governor\": ");
    try writeJsonString(writer, meta.governor);
    try writer.writeAll(", \"thermal\": ");
    try writeJsonString(writer, meta.thermal_text);
    try writer.writeAll(", \"memory\": ");
    try writeJsonString(writer, meta.memory_text);
    try writer.writeAll(", \"unverified_fields\": [\"live UDP/TCP/TLS transaction boundary\", \"target-board governance/thermals\", \"soak\"]},\n");

    try writer.writeAll("  \"measurements\": {\"samples\": [");
    var first_sample = true;
    for (all_latency_values.items) |latency_ns| {
        if (!first_sample) try writer.writeAll(", ");
        first_sample = false;
        try writeNumber(writer, asMs(latency_ns));
    }
    try writer.writeAll("], \"metrics\": {");
    try writer.writeAll("\"p50_ms\": ");
    try writeNumber(writer, asMs(percentileNs(sorted_all, 50)));
    try writer.writeAll(", \"p95_ms\": ");
    try writeNumber(writer, asMs(percentileNs(sorted_all, 95)));
    try writer.writeAll(", \"p99_ms\": ");
    try writeNumber(writer, asMs(percentileNs(sorted_all, 99)));
    try writer.writeAll(", \"throughput_qps\": ");
    try writeNumber(writer, throughput_qps);
    try writer.print(", \"samples_count\": {d}", .{all_latency_values.items.len});
    try writer.print(", \"offered_count\": {d}", .{total_attempted});
    try writer.print(", \"completed_count\": {d}", .{total_completed});
    try writer.print(", \"timeout_count\": {d}", .{total_timeouts});
    try writer.print(", \"drop_count\": {d}", .{total_drops});
    try writer.print(", \"deadline_miss_count\": {d}", .{total_missed});
    try writer.print(", \"correctness_failure_count\": {d}", .{total_correctness_failures});
    try writer.print(", \"repetitions\": {d}, \"offered_qps\": {d}, \"timeout_budget_ns\": {d}", .{
        options.repetitions, options.offered_qps, options.timeout_budget_ns,
    });
    for (stats) |case_stats| {
        const case_sorted = try sortedLatencies(allocator, case_stats.latencies_ns.items);
        defer allocator.free(case_sorted);
        try writer.print(", \"{s}_p50_ms\": ", .{case_stats.kind.workload()});
        try writeNumber(writer, asMs(percentileNs(case_sorted, 50)));
        try writer.print(", \"{s}_p95_ms\": ", .{case_stats.kind.workload()});
        try writeNumber(writer, asMs(percentileNs(case_sorted, 95)));
        try writer.print(", \"{s}_p99_ms\": ", .{case_stats.kind.workload()});
        try writeNumber(writer, asMs(percentileNs(case_sorted, 99)));
    }
    try writer.writeAll("}, \"units\": {\"samples\": \"ms\", \"p50_ms\": \"ms\", \"p95_ms\": \"ms\", \"p99_ms\": \"ms\", \"throughput_qps\": \"completed queries/second (open-loop virtual schedule)\"}, \"notes\": ");
    try writeJsonString(writer, "Host-native in-process module benchmark. Open-loop offered load is simulated from measured operation service times; no sockets, no routing changes, no public traffic. Release qualification requires the target-board build plus live soak and VLAN canary evidence.");
    try writer.writeAll("},\n");

    try writer.writeAll("  \"benchmark\": {\"measurement_boundary\": \"in-process pure modules; not live UDP/TCP/TLS\", \"config_source\": ");
    try writeJsonString(writer, meta.config_source);
    try writer.writeAll(", \"fixture_source\": ");
    try writeJsonString(writer, meta.fixture_source);
    try writer.writeAll(", \"dataset_digest\": ");
    try writeJsonString(writer, meta.dataset_digest);
    try writer.print(", \"queries_per_repetition\": {d}", .{options.queries});
    try writer.writeAll(", \"connection_attempts\": null, \"counter_scope\": ");
    try writeJsonString(writer, "No transport: connection attempts not measured. Counters cover cache and coalescer operations only; setup, reporting and mixed non-cache branches excluded. Allocations are successful allocator calls above the arena, not heap events. Copies count nonempty owned reply payloads on store, clone and completion, not all memory traffic. Cache counts are resident entries and indexed cuts before/after each lookup (first/last for case totals), including unreclaimed expiry. Probes count suffix buckets plus candidates.");
    try writer.writeAll(", \"negative_cut_method\": ");
    try writeJsonString(writer, "Full caches, identical seeded exact misses, one-second fake age for live answers. Timed lookupView only; expired cut re-armed outside timing when reclaimed. Check longest live same-route label ancestor, payload, RCODE and TTL outside timing.");
    try writer.print(", \"wire_correctness\": {s}, \"open_loop_source\": \"deterministic virtual arrival deadlines at offered_qps\", \"cases\": [", .{if (meta.wire_ok) "true" else "false"});
    for (stats, 0..) |case_stats, case_index| {
        if (case_index != 0) try writer.writeAll(", ");
        const case_sorted = try sortedLatencies(allocator, case_stats.latencies_ns.items);
        defer allocator.free(case_sorted);
        try writer.writeAll("{\"id\": ");
        try writeJsonString(writer, case_stats.kind.id());
        try writer.writeAll(", \"workload\": ");
        try writeJsonString(writer, case_stats.kind.workload());
        try writer.print(", \"status\": \"{s}\", \"attempted\": {d}, \"completed\": {d}, \"timeouts\": {d}, \"drops\": {d}, \"deadlines_missed\": {d}, \"correctness_failures\": {d}, \"p50_ms\": ", .{
            if (case_stats.failed()) "FAIL" else "PASS",
            case_stats.attempted,
            case_stats.completed,
            case_stats.timeouts,
            case_stats.drops,
            case_stats.deadlines_missed,
            case_stats.correctness_failures,
        });
        try writeNumber(writer, asMs(percentileNs(case_sorted, 50)));
        try writer.writeAll(", \"p95_ms\": ");
        try writeNumber(writer, asMs(percentileNs(case_sorted, 95)));
        try writer.writeAll(", \"p99_ms\": ");
        try writeNumber(writer, asMs(percentileNs(case_sorted, 99)));
        try writer.writeAll(", \"throughput_qps\": ");
        const case_throughput: f64 = if (case_stats.virtual_elapsed_ns == 0)
            0
        else
            @as(f64, @floatFromInt(case_stats.completed)) * 1_000_000_000.0 / @as(f64, @floatFromInt(case_stats.virtual_elapsed_ns));
        try writeNumber(writer, case_throughput);
        if (case_stats.kind == .negative_cut) {
            try writer.print(", \"cut_load\": \"{s}\"", .{@tagName(case_stats.kind.negative_cut.load)});
        }
        if (case_stats.measured_operations != 0) {
            try writer.print(", \"counters\": {{\"measured_operations\": {d}, ", .{case_stats.measured_operations});
            try emitCounters(writer, case_stats.total_work, case_stats.first_size, case_stats.last_size);
            if (case_stats.first_size != null) try writer.print(", \"max_cut_probes\": {d}", .{case_stats.max_cut_probes});
            try writer.writeAll("}");
        }
        try writer.writeAll("}");
    }
    try writer.writeAll("], \"targets\": [");
    const warm_stats = &stats[0];
    const warm_sorted = try sortedLatencies(allocator, warm_stats.latencies_ns.items);
    defer allocator.free(warm_sorted);
    const denied_stats = &stats[4];
    const denied_sorted = try sortedLatencies(allocator, denied_stats.latencies_ns.items);
    defer allocator.free(denied_sorted);
    const warm_p99_ms = asMs(percentileNs(warm_sorted, 99));
    const denied_p99_ms = asMs(percentileNs(denied_sorted, 99));
    try writer.writeAll("{\"metric\": \"warm_p99_ms\", \"proposed_target\": \"< 0.1 ms\", \"measured\": ");
    try writeNumber(writer, warm_p99_ms);
    try writer.print(", \"met\": {s}, \"scope\": \"in-process cache path\"", .{if (warm_p99_ms < 0.1) "true" else "false"});
    try writer.writeAll("}, {\"metric\": \"filtering_p99_ms\", \"proposed_target\": \"< 0.01 ms\", \"measured\": ");
    try writeNumber(writer, denied_p99_ms);
    try writer.print(", \"met\": {s}, \"scope\": \"in-process policy/route denial path\"", .{if (denied_p99_ms < 0.01) "true" else "false"});
    try writer.writeAll("}, {\"metric\": \"throughput_qps\", \"proposed_target\": \"> 20000\", \"measured\": ");
    try writeNumber(writer, throughput_qps);
    try writer.print(", \"met\": {s}, \"scope\": \"in-process open-loop model\"", .{if (throughput_qps > 20_000.0) "true" else "false"});
    try writer.writeAll("}, {\"metric\": \"heap_allocs_per_query\", \"proposed_target\": \"0\", \"measured\": null, \"met\": false, \"scope\": \"NOT MEASURED end-to-end; allocator calls above the arena are not heap events\"}, {\"metric\": \"start_ms\", \"proposed_target\": \"< 250\", \"measured\": null, \"met\": false, \"scope\": \"NOT MEASURED in this driver\"}, {\"metric\": \"soak_hours\", \"proposed_target\": \">= 72\", \"measured\": null, \"met\": false, \"scope\": \"NOT MEASURED; live soak required for G7\"}], \"limitations\": [\"Host-native in-process measurements only; no live network traffic or target hardware verification.\", \"No soak, live VLAN canary, rollback or router changes are performed by this tool.\"]},\n");

    try writer.writeAll("  \"cases\": [],\n  \"negative_controls\": [],\n  \"skips\": [],\n  \"failures\": [");
    var first_failure = true;
    if (blocked_reason) |reason| {
        if (!first_failure) try writer.writeAll(", ");
        first_failure = false;
        try writeJsonString(writer, reason);
    }
    if (!meta.board_verified) {
        if (!first_failure) try writer.writeAll(", ");
        first_failure = false;
        try writeJsonString(writer, "target hardware is not verified (device-tree model does not identify a Ventuno target)");
    }
    if (total_correctness_failures != 0) {
        if (!first_failure) try writer.writeAll(", ");
        first_failure = false;
        try writeJsonString(writer, "one or more benchmark correctness checks failed");
    }
    try writer.writeAll("]");
    if (blocked_reason) |reason| {
        try writer.writeAll(",\n  \"blocked_gates\": [{\"gate_id\": \"G6\", \"reason\": ");
        try writeJsonString(writer, reason);
        try writer.writeAll(", \"missing_evidence\": [\"target board hardware verification\", \"live UDP/TCP/TLS boundary\", \"target soak\"]}]");
    }
    try writer.writeAll(",\n  \"raw_samples\": [");
    for (samples, 0..) |*sample, sample_index| {
        if (sample_index != 0) try writer.writeAll(", ");
        try emitSample(writer, sample);
    }
    try writer.writeAll("]\n}\n");
}

fn emitJsonLinesSamples(allocator: std.mem.Allocator, samples: []const Sample) ![]const u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    for (samples) |*sample| {
        try emitSample(writer, sample);
        try writer.writeByte('\n');
    }
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

fn emitHumanSummary(
    allocator: std.mem.Allocator,
    writer: anytype,
    options: Options,
    stats: []const CaseStats,
    samples: []const Sample,
    meta: ReportMeta,
    status: []const u8,
    blocked_reason: ?[]const u8,
    duration_ms: f64,
) !void {
    var all_values: std.ArrayList(u64) = .empty;
    defer all_values.deinit(allocator);
    var total_completed: usize = 0;
    var total_attempted: usize = 0;
    var total_timeouts: usize = 0;
    var total_drops: usize = 0;
    var total_missed: usize = 0;
    var total_correctness: usize = 0;
    var total_virtual_ns: u64 = 0;
    for (stats) |case_stats| {
        try all_values.appendSlice(allocator, case_stats.latencies_ns.items);
        total_attempted += case_stats.attempted;
        total_completed += case_stats.completed;
        total_timeouts += case_stats.timeouts;
        total_drops += case_stats.drops;
        total_missed += case_stats.deadlines_missed;
        total_correctness += case_stats.correctness_failures;
        total_virtual_ns +|= case_stats.virtual_elapsed_ns;
    }
    const sorted = try sortedLatencies(allocator, all_values.items);
    defer allocator.free(sorted);
    const throughput_qps: f64 = if (total_virtual_ns == 0)
        0
    else
        @as(f64, @floatFromInt(total_completed)) * 1_000_000_000.0 / @as(f64, @floatFromInt(total_virtual_ns));

    try writer.print("dnsd benchmark: {s} (gate G6)\n", .{status});
    try writer.print("target: {s} (verified={s}, source={s})\n", .{ meta.target_name, if (meta.board_verified) "true" else "false", meta.board_source });
    if (blocked_reason) |reason| try writer.print("blocked: {s}\n", .{reason});
    try writer.print("mode={s} seed={d} queries={d} repetitions={d} offered_qps={d} duration_ms={d:.3}\n", .{
        meta.mode, options.seed, options.queries, options.repetitions, options.offered_qps, duration_ms,
    });
    try writer.print("samples={d} attempted={d} completed={d} timeouts={d} drops={d} missed_deadlines={d} correctness_failures={d}\n", .{
        samples.len, total_attempted, total_completed, total_timeouts, total_drops, total_missed, total_correctness,
    });
    try writer.print("latency_ms: p50={d:.6} p95={d:.6} p99={d:.6} throughput_qps={d:.3}\n", .{
        asMs(percentileNs(sorted, 50)), asMs(percentileNs(sorted, 95)), asMs(percentileNs(sorted, 99)), throughput_qps,
    });
    try writer.print("source={s} config={s} fixture={s} dataset={s}\n", .{
        meta.source_digest, meta.config_digest, meta.fixture_digest, meta.dataset_digest,
    });
    try writer.print("hardware: board={s} cpu={s} gov={s} mem={s} thermal={s}\n", .{
        meta.board_name, meta.cpu_model, meta.governor, meta.memory_text, meta.thermal_text,
    });
    try writer.print("cases:\n", .{});
    for (stats) |case_stats| {
        const case_sorted = try sortedLatencies(allocator, case_stats.latencies_ns.items);
        defer allocator.free(case_sorted);
        try writer.print("  {s} [{s}]: attempted={d} timeouts={d} drops={d} missed={d} correctness_failures={d} p50_ms={d:.6} p95_ms={d:.6} p99_ms={d:.6}\n", .{
            case_stats.kind.workload(),
            if (case_stats.failed()) "FAIL" else "PASS",
            case_stats.attempted,
            case_stats.timeouts,
            case_stats.drops,
            case_stats.deadlines_missed,
            case_stats.correctness_failures,
            asMs(percentileNs(case_sorted, 50)),
            asMs(percentileNs(case_sorted, 95)),
            asMs(percentileNs(case_sorted, 99)),
        });
        if (case_stats.measured_operations != 0) {
            const work = case_stats.total_work;
            try writer.print("    measured_operations={d} allocations={d} allocated_bytes={d} payload_copies={d} payload_copy_bytes={d}", .{
                case_stats.measured_operations, work.allocations, work.allocated_bytes, work.payload_copies, work.payload_copy_bytes,
            });
            if (case_stats.first_size) |size| {
                try writer.print(" capacity={d} entries={d} cuts={d} cut_probes={d} max_cut_probes={d} cuts_reclaimed={d}", .{
                    size.capacity, size.entries, size.cuts, work.cut_probes, case_stats.max_cut_probes, work.cuts_reclaimed,
                });
            }
            try writer.writeByte('\n');
        }
    }
    try writer.writeAll("counters: cache/coalescer operations only, allocator calls above the arena and owned payload copies; no connection attempts measured.\n");
    try writer.writeAll("unverified: host-native in-process boundary, target-board thermals/governor, live UDP/TCP/TLS, soak, live VLAN canary, rollback.\n");
}

fn failUsage(io: std.Io, comptime format: []const u8, args: anytype) !u8 {
    var buf: [512]u8 = undefined;
    const text = std.fmt.bufPrint(buf[0..], format, args) catch "bench: invalid arguments\n";
    try std.Io.File.stderr().writeStreamingAll(io, text);
    try std.Io.File.stderr().writeStreamingAll(io, usage_text);
    return 2;
}

const OptionValue = union(enum) {
    not_option,
    missing,
    value: []const u8,
};

fn optionValue(args: []const []const u8, index: *usize, arg: []const u8, name: []const u8) OptionValue {
    if (std.mem.eql(u8, arg, name)) {
        if (index.* + 1 >= args.len) return .missing;
        index.* += 1;
        return .{ .value = args[index.*] };
    }
    if (arg.len > name.len and std.mem.startsWith(u8, arg, name) and arg[name.len] == '=') {
        return .{ .value = arg[name.len + 1 ..] };
    }
    return .not_option;
}

fn parseUnsigned(comptime T: type, value: []const u8) ?T {
    return std.fmt.parseInt(T, value, 10) catch null;
}

fn parseOptions(io: std.Io, args: []const []const u8) !union(enum) { done: u8, options: Options } {
    var options = Options{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            try std.Io.File.stdout().writeStreamingAll(io, usage_text);
            return .{ .done = 0 };
        }
        switch (optionValue(args, &i, arg, "--output")) {
            .value => |v| {
                options.output_path = v;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --output\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--samples")) {
            .value => |v| {
                options.samples_path = v;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --samples\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--source-root")) {
            .value => |v| {
                options.source_root = v;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --source-root\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--config")) {
            .value => |v| {
                options.config_path = v;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --config\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--fixture")) {
            .value => |v| {
                options.fixture_path = v;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --fixture\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--seed")) {
            .value => |v| {
                options.seed = parseUnsigned(u64, v) orelse return .{ .done = try failUsage(io, "bench: invalid --seed\n", .{}) };
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --seed\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--queries")) {
            .value => |v| {
                const parsed = parseUnsigned(usize, v) orelse return .{ .done = try failUsage(io, "bench: invalid --queries\n", .{}) };
                if (parsed == 0 or parsed > 1_000_000) return .{ .done = try failUsage(io, "bench: --queries out of range\n", .{}) };
                options.queries = parsed;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --queries\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--repetitions")) {
            .value => |v| {
                const parsed = parseUnsigned(usize, v) orelse return .{ .done = try failUsage(io, "bench: invalid --repetitions\n", .{}) };
                if (parsed == 0 or parsed > 1000) return .{ .done = try failUsage(io, "bench: --repetitions out of range\n", .{}) };
                options.repetitions = parsed;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --repetitions\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--offered-qps")) {
            .value => |v| {
                options.offered_qps = parseUnsigned(u64, v) orelse return .{ .done = try failUsage(io, "bench: invalid --offered-qps\n", .{}) };
                if (options.offered_qps == 0) return .{ .done = try failUsage(io, "bench: --offered-qps must be positive\n", .{}) };
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --offered-qps\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--timeout-budget-ns")) {
            .value => |v| {
                options.timeout_budget_ns = parseUnsigned(u64, v) orelse return .{ .done = try failUsage(io, "bench: invalid --timeout-budget-ns\n", .{}) };
                if (options.timeout_budget_ns == 0) return .{ .done = try failUsage(io, "bench: --timeout-budget-ns must be positive\n", .{}) };
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --timeout-budget-ns\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--target-name")) {
            .value => |v| {
                options.target_name = v;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --target-name\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--toolchain-version")) {
            .value => |v| {
                options.toolchain_version = v;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --toolchain-version\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--toolchain-revision")) {
            .value => |v| {
                options.toolchain_revision = v;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --toolchain-revision\n", .{}) },
            .not_option => {},
        }
        switch (optionValue(args, &i, arg, "--timestamp-utc")) {
            .value => |v| {
                options.timestamp_utc = v;
                continue;
            },
            .missing => return .{ .done = try failUsage(io, "bench: missing value for --timestamp-utc\n", .{}) },
            .not_option => {},
        }
        return .{ .done = try failUsage(io, "bench: unknown option '{s}'\n", .{arg}) };
    }
    if (options.queries > max_total_samples / options.repetitions / case_kinds.len) {
        return .{ .done = try failUsage(io, "bench: queries*repetitions*cases exceeds the {d}-sample bound\n", .{max_total_samples}) };
    }
    return .{ .options = options };
}

fn run(init: std.process.Init) !u8 {
    var arena = std.heap.ArenaAllocator.init(init.gpa);
    defer arena.deinit();
    const allocator = arena.allocator();

    var args_list: std.ArrayList([]const u8) = .empty;
    defer args_list.deinit(allocator);
    var iterator = init.minimal.args.iterate();
    defer iterator.deinit();
    _ = iterator.next();
    while (iterator.next()) |arg| try args_list.append(allocator, arg);

    const parsed = try parseOptions(init.io, args_list.items);
    const options = switch (parsed) {
        .done => |code| return code,
        .options => |value| value,
    };

    const config_info = try digestOptionalFile(init.io, allocator, options.config_path, fixture_config_text);
    const fixture_info = try digestOptionalFile(init.io, allocator, options.fixture_path, fixture_blocklist);
    const source_digest = try computeSourceDigest(init.io, allocator, options.source_root);
    const dataset_digest = try datasetDigest(
        allocator,
        fixture_info.digest,
        config_info.digest,
        options.seed,
        options.queries,
        options.repetitions,
        options.offered_qps,
    );

    var ctx = try Context.init(allocator);
    defer ctx.deinit();

    const per_case = options.queries * options.repetitions;
    var samples = try std.ArrayList(Sample).initCapacity(allocator, per_case * case_kinds.len);
    var cut_fixtures: [cut_case_count]CutFixture = undefined;
    var initialized: usize = 0;
    defer {
        for (cut_fixtures[0..initialized]) |*fixture| fixture.store.deinit();
    }
    var stats: [case_kinds.len]CaseStats = undefined;
    for (case_kinds, 0..) |kind, index| {
        stats[index] = .{
            .kind = kind,
            .offered_qps = options.offered_qps,
            .timeout_budget_ns = options.timeout_budget_ns,
            .latencies_ns = try std.ArrayList(u64).initCapacity(allocator, per_case),
        };
        if (kind == .negative_cut) {
            const fixture = &cut_fixtures[initialized];
            try fixture.init(allocator, kind.negative_cut);
            stats[index].cut_fixture = fixture;
            initialized += 1;
        }
    }
    defer {
        for (&stats) |*case_stats| case_stats.latencies_ns.deinit(allocator);
        samples.deinit(allocator);
    }

    const started_ns = monotonicNs();
    var repetition: usize = 0;
    while (repetition < options.repetitions) : (repetition += 1) {
        var offset: usize = 0;
        while (offset < case_kinds.len) : (offset += 1) {
            const index = (offset + (repetition % case_kinds.len)) % case_kinds.len;
            try runCaseRep(
                allocator,
                &ctx,
                &stats[index],
                &samples,
                @intCast(repetition),
                options.queries,
                options.seed,
            );
        }
    }
    const finished_ns = monotonicNs();
    const duration_ms = if (finished_ns > started_ns)
        @as(f64, @floatFromInt(finished_ns - started_ns)) / 1_000_000.0
    else
        0.0;

    var correctness_failures: usize = 0;
    var total_samples: usize = 0;
    for (stats) |case_stats| {
        correctness_failures += case_stats.correctness_failures + case_stats.drops;
        total_samples += case_stats.latencies_ns.items.len;
    }
    if (!ctx.wire_ok) correctness_failures += 1;

    const board = detectBoard(init.io, allocator);
    const target_name = options.target_name orelse board.name;
    const board_verified = board.verified;
    var blocked_reason: ?[]const u8 = null;
    var status: []const u8 = "PASS";
    if (correctness_failures != 0 or total_samples == 0) {
        status = "FAIL";
    } else if (!board_verified) {
        status = "BLOCKED";
        blocked_reason = "target-board hardware is not verified; host-native measurements are not a G6 release pass";
    }

    const cpuinfo = readTrimmed(init.io, allocator, "/proc/cpuinfo", 65536) orelse "";
    const cpu_model = lineValue(cpuinfo, "model name") orelse
        lineValue(cpuinfo, "Hardware") orelse
        "unknown";
    const meminfo = readTrimmed(init.io, allocator, "/proc/meminfo", 65536) orelse "";
    const memory_text = lineValue(meminfo, "MemTotal:") orelse "unknown";
    const governor = readTrimmed(init.io, allocator, "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", 128) orelse "unknown";
    const thermal_text = readTrimmed(init.io, allocator, "/sys/class/thermal/thermal_zone0/temp", 128) orelse "unknown";
    const hostname = readTrimmed(init.io, allocator, "/proc/sys/kernel/hostname", 256) orelse "unknown";
    const kernel = readTrimmed(init.io, allocator, "/proc/sys/kernel/osrelease", 256) orelse "unknown";
    const timestamp_utc = try utcTimestamp(allocator, options.timestamp_utc);

    const toolchain_version = options.toolchain_version orelse
        (if (@hasDecl(builtin, "zig_version_string")) builtin.zig_version_string else "unknown");
    const toolchain_revision = options.toolchain_revision orelse
        init.environ_map.get("ZIG_REVISION") orelse
        (if (@hasDecl(builtin, "zig_commit_hash")) builtin.zig_commit_hash else "unknown");
    const mode = switch (builtin.mode) {
        .debug => "Debug",
        .safe => "ReleaseSafe",
        .fast => "ReleaseFast",
        .small => "ReleaseSmall",
    };

    const meta = ReportMeta{
        .timestamp_utc = timestamp_utc,
        .source_digest = source_digest,
        .config_digest = config_info.digest,
        .config_source = config_info.source,
        .fixture_digest = fixture_info.digest,
        .fixture_source = fixture_info.source,
        .dataset_digest = dataset_digest,
        .toolchain_version = toolchain_version,
        .toolchain_revision = toolchain_revision,
        .mode = mode,
        .hostname = hostname,
        .kernel = kernel,
        .cpu_model = cpu_model,
        .governor = governor,
        .thermal_text = thermal_text,
        .memory_text = memory_text,
        .board_name = board.name,
        .board_source = board.source,
        .board_verified = board_verified,
        .target_name = target_name,
        .wire_ok = ctx.wire_ok,
    };

    var report_json = std.Io.Writer.Allocating.init(allocator);
    defer report_json.deinit();
    try emitJsonReport(allocator, &report_json.writer, options, stats[0..], samples.items, meta, status, blocked_reason, duration_ms);
    if (options.output_path) |path| try writeFile(init.io, path, report_json.written());
    if (options.samples_path) |path| {
        const jsonl = try emitJsonLinesSamples(allocator, samples.items);
        try writeFile(init.io, path, jsonl);
    }

    var human = std.Io.Writer.Allocating.init(allocator);
    defer human.deinit();
    try emitHumanSummary(allocator, &human.writer, options, stats[0..], samples.items, meta, status, blocked_reason, duration_ms);
    try std.Io.File.stdout().writeStreamingAll(init.io, human.written());
    if (options.output_path == null) {
        try std.Io.File.stdout().writeStreamingAll(init.io, "\nJSON report:\n");
        try std.Io.File.stdout().writeStreamingAll(init.io, report_json.written());
    }
    return if (std.mem.eql(u8, status, "FAIL")) 1 else 0;
}

pub fn main(init: std.process.Init) !void {
    const code = run(init) catch |err| blk: {
        var buf: [512]u8 = undefined;
        const text = std.fmt.bufPrint(buf[0..], "bench: error: {s}\n", .{@errorName(err)}) catch "bench: error\n";
        try std.Io.File.stderr().writeStreamingAll(init.io, text);
        break :blk @as(u8, 1);
    };
    if (code != 0) std.process.exit(code);
}

test "F24 measures the requested cut population on every lookup, including after expiry" {
    const allocator = std.testing.allocator;
    inline for (cut_loads) |load| {
        const spec = comptime cutCase(16, load);
        var fixture: CutFixture = undefined;
        try fixture.init(allocator, spec);
        defer fixture.store.deinit();
        var samples: std.ArrayList(Sample) = .empty;
        defer samples.deinit(allocator);
        var stats = CaseStats{
            .kind = .{ .negative_cut = spec },
            .cut_fixture = &fixture,
            .offered_qps = 1,
            .timeout_budget_ns = std.math.maxInt(u64),
        };
        defer stats.latencies_ns.deinit(allocator);
        for (0..2) |rep| {
            stats.beginRep(@intCast(rep));
            try runCutRep(allocator, &stats, &samples, 5, 42);
            stats.finishRep();
        }
        try std.testing.expect(!stats.failed());
        try std.testing.expectEqual(@as(usize, 10), samples.items.len);
        var probes: u64 = 0;
        for (samples.items) |sample| {
            const observation = sample.observation.?;
            try std.testing.expectEqual(@as(usize, 16), observation.before.?.entries);
            const cuts: usize = switch (load) {
                .zero => 0,
                .one_live, .one_expired => 1,
                .many => 16,
            };
            try std.testing.expectEqual(cuts, observation.before.?.cuts);
            try std.testing.expectEqual(@as(usize, 0), observation.work.allocations);
            probes += observation.work.cut_probes;
            const expected = switch (sample.sequence) {
                0 => switch (load) {
                    .many => "deep.cut.example.",
                    .one_live => "cut.example.",
                    else => "cut-miss",
                },
                2 => if (load == .many or load == .one_live) "cut.example." else "cut-miss",
                else => "cut-miss",
            };
            try std.testing.expectEqualStrings(expected, sample.detail);
            if (load == .one_expired and sample.sequence == 0) {
                try std.testing.expectEqual(@as(usize, 0), observation.after.?.cuts);
            }
        }
        try std.testing.expectEqual(load != .zero, probes > 0);
        try std.testing.expectEqual(probes, stats.total_work.cut_probes);
    }
}

test "cache counters distinguish cold storage and owned replay from warm replay alone" {
    var counter = AllocationCounter.init(std.testing.allocator, .{});
    var store = try cache.Cache.init(counter.allocator(), .{ .max_entries = 16 });
    defer store.deinit();
    const key = try warmKey("cold.example.");
    var cold = Observation.begin(&counter, &store);
    try std.testing.expect(doColdLookup(&store, &key, 1000, &cold.work).correct);
    const inserted = cold.finish(&counter, &store);
    var warm = Observation.begin(&counter, &store);
    try std.testing.expect(doWarmLookup(&store, &key, 1001, &warm.work).correct);
    const replayed = warm.finish(&counter, &store);
    try std.testing.expectEqual(@as(usize, 2), inserted.work.payload_copies);
    try std.testing.expectEqual(@as(usize, 1), replayed.work.payload_copies);
    try std.testing.expectEqual(@as(usize, "benchmark-answer".len), replayed.work.payload_copy_bytes);
    try std.testing.expectEqual(2 * replayed.work.payload_copy_bytes, inserted.work.payload_copy_bytes);
    try std.testing.expect(inserted.work.allocations > replayed.work.allocations);
    try std.testing.expectEqual(replayed.work.payload_copy_bytes, replayed.work.allocated_bytes);
}
