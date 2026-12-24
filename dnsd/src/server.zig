//! dnsd query pipeline.
//!
//! This module integrates the pure wire, routes, policy, blocklist, cache,
//! coalescer and stats modules behind a bounded, deterministic service.  It
//! performs no sockets and never reads a wall clock: callers inject a
//! boottime clock, an upstream transport and an output sink.  `main.zig` is
//! the only place that creates real Linux listeners; tests use the
//! in-process driver below.

const std = @import("std");
const types = @import("types");
const wire = @import("wire");
const upstream = @import("upstream");
const routes = @import("routes");
const policy = @import("policy");
const cache = @import("cache");
const blocklist = @import("blocklist");
const stats = @import("stats");

pub const server_version: u16 = 1;

pub const max_proxy_sources: usize = 16;
pub const max_local_records: usize = 64;
pub const max_view_ids: usize = routes.max_views;
pub const max_tls_name: usize = 128;
pub const max_identity_groups: usize = 8;
pub const max_health_event_kinds: usize = 12;
fn hashBytes(seed: u64, bytes: []const u8) u64 {
    var h = seed;
    for (bytes) |b| {
        h ^= @as(u64, b);
        h *%= 1099511628211;
    }
    return h;
}

fn hashIp(seed: u64, address: routes.IpAddress) u64 {
    return switch (address) {
        .v4 => |bytes| hashBytes(hashBytes(seed, &bytes), &.{0x04}),
        .v6 => |bytes| hashBytes(hashBytes(seed, &bytes), &.{0x06}),
    };
}

pub fn toTypesIp(address: routes.IpAddress) types.IpAddress {
    return switch (address) {
        .v4 => |bytes| .{ .v4 = bytes },
        .v6 => |bytes| .{ .v6 = bytes },
    };
}

fn routeQType(qtype: u16) routes.QueryType {
    return @fromBackingInt(@intCast(qtype));
}

fn typeResponseCode(rcode: u4) types.ResponseCode {
    return types.ResponseCode.fromU4(rcode);
}

fn clampAdd(a: u64, b: u64) u64 {
    return std.math.add(u64, a, b) catch std.math.maxInt(u64);
}

fn addCheckedU64(a: u64, b: u64) ?u64 {
    return std.math.add(u64, a, b) catch null;
}

// ---------------------------------------------------------------------------
// Public configuration.

pub const Limits = struct {
    max_query_bytes: usize = 4096,
    max_udp_response_bytes: usize = 4096,
    max_upstream_response_bytes: usize = wire.max_message_len,
    upstream_udp_payload_size: u16 = 1232,
    max_identity_bindings: usize = 256,
    max_enrichment_queue: usize = 64,
    enrichment_min_interval_ms: u64 = 1_000,
    enrichment_backoff_base_ms: u64 = 2_000,
    enrichment_backoff_max_ms: u64 = 60_000,
    enrichment_timeout_ms: u64 = 500,
    max_pending_per_peer: usize = 8,
    max_total_lifetime_ms: u64 = 5_000,
    upstream_timeout_ms: u64 = 1_000,
    max_sends_per_endpoint: u16 = 2,
    max_total_sends: u16 = 4,
    health_rate_limit_ms: u64 = 1_000,
    max_health_events: usize = 64,
    max_connections: usize = 64,
    max_connections_per_peer: usize = 8,
    max_tcp_output_bytes: usize = 64 * 1024,
    tcp_idle_timeout_ms: u64 = 5_000,
    tcp_write_timeout_ms: u64 = 5_000,
    udp_batch_limit: usize = 8,
};

pub const ViewIdSlot = struct {
    used: bool = false,
    name: routes.ShortName = .{},
    id: types.ViewId = 0,
};

pub const ProxySource = struct {
    used: bool = false,
    has_listener: bool = false,
    listener_id: u16 = 0,
    prefix: routes.IpPrefix = .{},
    aggregate_registry_id: ?u64 = null,
};

pub const LocalData = union(enum) {
    a: [4]u8,
    aaaa: [16]u8,
    ptr: routes.DomainName,
    cname: routes.DomainName,
    txt: struct {
        bytes: [255]u8 = @splat(0),
        len: u8 = 0,
    },
};

pub const LocalRecord = struct {
    name: routes.DomainName = .{},
    qtype: types.QType = .a,
    ttl: u32 = 60,
    data: LocalData = .{ .a = .{ 0, 0, 0, 0 } },
};

const LocalRecordSlot = struct {
    used: bool = false,
    record: LocalRecord = .{},
};

pub const Config = struct {
    routes: routes.Config = routes.Config.init(),
    limits: Limits = .{},
    policy_limits: policy.Limits = .{},
    cache: cache.CacheConfig = .{},
    coalescer: cache.CoalescerConfig = .{ .max_pending = 16, .max_waiters_per_lookup = 8 },
    stats: stats.Config = .{},
    stats_snapshot: stats.SnapshotConfig = .{},
    view_ids: [max_view_ids]ViewIdSlot = @splat(ViewIdSlot{}),
    proxy_sources: [max_proxy_sources]ProxySource = @splat(ProxySource{}),
    local_records: [max_local_records]LocalRecordSlot = @splat(LocalRecordSlot{}),
    public_transport: types.Transport = .tls,
    public_tls_name: [max_tls_name]u8 = @splat(0),
    public_tls_name_len: u8 = 0,
    public_http_path: [max_tls_name]u8 = @splat(0),
    public_http_path_len: u8 = 0,
    enrichment_enabled: bool = false,

    pub fn init() Config {
        return .{};
    }

    pub fn setViewId(self: *Config, view_name: []const u8, id: types.ViewId) routes.Error!void {
        if (id == 0) return error.InvalidId;
        const name = try routes.ShortName.init(view_name);
        for (&self.view_ids) |*slot| {
            if (!slot.used) continue;
            if (slot.id == id and !slot.name.eql(&name)) return error.InvalidId;
            if (slot.name.eql(&name)) {
                slot.id = id;
                return;
            }
        }
        for (&self.view_ids) |*slot| {
            if (!slot.used) {
                slot.* = .{ .used = true, .name = name, .id = id };
                return;
            }
        }
        return error.TooManyViews;
    }

    pub fn viewIdForName(self: *const Config, view_name: []const u8) ?types.ViewId {
        const name = routes.ShortName.init(view_name) catch return null;
        var index: usize = 0;
        while (index < self.view_ids.len) : (index += 1) {
            const slot = &self.view_ids[index];
            if (slot.used and slot.name.eql(&name)) return slot.id;
        }
        // Deterministic fallback for configurations that do not assign an
        // explicit VLAN id. The fixture/template assigns 10/20/30 explicitly.
        index = 0;
        while (index < self.routes.views.len) : (index += 1) {
            const view = &self.routes.views[index];
            if (view.used and view.name.eql(&name)) return @intCast(index + 1);
        }
        return null;
    }

    pub fn viewNameForId(self: *const Config, id: types.ViewId) ?routes.ShortName {
        if (id == 0) return null;
        for (self.view_ids) |slot| {
            if (slot.used and slot.id == id) return slot.name;
        }
        var index: usize = 0;
        while (index < self.routes.views.len) : (index += 1) {
            const view = &self.routes.views[index];
            if (view.used and @as(types.ViewId, @intCast(index + 1)) == id) return view.name;
        }
        return null;
    }

    pub fn viewNameForIndex(self: *const Config, index: u8) ?routes.ShortName {
        if (@as(usize, index) >= self.routes.views.len) return null;
        const view = &self.routes.views[@as(usize, index)];
        if (!view.used) return null;
        return view.name;
    }

    pub fn setPublicTlsName(self: *Config, name: []const u8) error{InvalidConfiguration}!void {
        if (name.len > self.public_tls_name.len or !upstream.validServerName(name)) return error.InvalidConfiguration;
        @memmove(self.public_tls_name[0..name.len], name);
        @memset(self.public_tls_name[name.len..], 0);
        self.public_tls_name_len = @intCast(name.len);
    }

    pub fn publicTlsName(self: *const Config) []const u8 {
        return self.public_tls_name[0..@as(usize, self.public_tls_name_len)];
    }

    pub fn setPublicHttpPath(self: *Config, path: []const u8) error{InvalidConfiguration}!void {
        if (path.len > self.public_http_path.len or !upstream.validDohPath(path)) return error.InvalidConfiguration;
        @memmove(self.public_http_path[0..path.len], path);
        @memset(self.public_http_path[path.len..], 0);
        self.public_http_path_len = @intCast(path.len);
    }

    pub fn publicHttpPath(self: *const Config) []const u8 {
        if (self.public_http_path_len == 0) return upstream.default_doh_path;
        return self.public_http_path[0..self.public_http_path_len];
    }

    pub fn addProxySource(self: *Config, listener_id: ?u16, prefix: routes.IpPrefix, aggregate_registry_id: ?u64) error{ InvalidConfiguration, TooManyProxySources }!void {
        var free: ?usize = null;
        for (&self.proxy_sources, 0..) |*slot, index| {
            if (slot.used) {
                if (slot.prefix.eql(prefix) and ((slot.has_listener and listener_id != null and slot.listener_id == listener_id.?) or
                    (!slot.has_listener and listener_id == null))) return;
            } else if (free == null) free = index;
        }
        const index = free orelse return error.TooManyProxySources;
        self.proxy_sources[index] = if (listener_id) |lid|
            .{ .used = true, .has_listener = true, .listener_id = lid, .prefix = prefix, .aggregate_registry_id = aggregate_registry_id }
        else
            .{ .used = true, .prefix = prefix, .aggregate_registry_id = aggregate_registry_id };
    }

    pub fn addLocalRecord(self: *Config, name: []const u8, qtype: types.QType, value: []const u8, ttl: u32) !void {
        const domain = routes.DomainName.parse(name) catch return error.InvalidName;
        var data: LocalData = undefined;
        switch (qtype) {
            .a => {
                const ip = routes.IpAddress.parse(value) catch return error.InvalidIpAddress;
                switch (ip) {
                    .v4 => |bytes| data = .{ .a = bytes },
                    .v6 => return error.InvalidIpAddress,
                }
            },
            .aaaa => {
                const ip = routes.IpAddress.parse(value) catch return error.InvalidIpAddress;
                switch (ip) {
                    .v6 => |bytes| data = .{ .aaaa = bytes },
                    .v4 => return error.InvalidIpAddress,
                }
            },
            .ptr, .cname => {
                const target = routes.DomainName.parse(value) catch return error.InvalidName;
                if (qtype == .ptr) data = .{ .ptr = target } else data = .{ .cname = target };
            },
            .txt => {
                if (value.len > 255) return error.InvalidConfiguration;
                var txt: @FieldType(LocalData, "txt") = .{};
                @memcpy(txt.bytes[0..value.len], value);
                txt.len = @intCast(value.len);
                data = .{ .txt = txt };
            },
            else => return error.InvalidConfiguration,
        }
        var free: ?usize = null;
        for (&self.local_records, 0..) |*slot, index| {
            if (slot.used) {
                if (slot.record.name.eqlText(domain.slice()) and slot.record.qtype == qtype) return error.DuplicateLocalRecord;
            } else if (free == null) free = index;
        }
        const index = free orelse return error.TooManyLocalRecords;
        self.local_records[index] = .{ .used = true, .record = .{
            .name = domain,
            .qtype = qtype,
            .ttl = ttl,
            .data = data,
        } };
    }

    fn findViewName(self: *const Config, name: routes.ShortName) ?routes.ShortName {
        for (self.routes.views) |slot| {
            if (slot.used and slot.name.eql(&name)) return slot.name;
        }
        return null;
    }

    fn listenerExists(self: *const Config, id: u16) bool {
        for (self.routes.listeners) |slot| {
            if (slot.used and slot.id == id) return true;
        }
        return false;
    }

    fn sameStatic(a: *const Config, b: *const Config) bool {
        if (!std.meta.eql(a.limits, b.limits)) return false;
        if (!std.meta.eql(a.policy_limits, b.policy_limits)) return false;
        if (!std.meta.eql(a.cache, b.cache)) return false;
        if (!std.meta.eql(a.coalescer, b.coalescer)) return false;
        if (!std.meta.eql(a.stats, b.stats)) return false;
        if (!std.meta.eql(a.stats_snapshot, b.stats_snapshot)) return false;
        return true;
    }

    pub fn validate(self: *const Config) !void {
        const l = self.limits;
        if (l.max_query_bytes < wire.header_len or l.max_query_bytes > wire.max_message_len) return error.InvalidLimits;
        if (l.max_udp_response_bytes < wire.min_udp_payload_size or l.max_udp_response_bytes > wire.max_message_len) return error.InvalidLimits;
        if (l.max_upstream_response_bytes < wire.header_len or l.max_upstream_response_bytes > wire.max_message_len) return error.InvalidLimits;
        if (l.upstream_udp_payload_size < wire.min_udp_payload_size) return error.InvalidLimits;
        if (l.max_identity_bindings == 0 or l.max_identity_bindings > 4096) return error.InvalidLimits;
        if (l.max_enrichment_queue == 0 or l.max_enrichment_queue > 1024) return error.InvalidLimits;
        if (l.max_pending_per_peer == 0 or l.max_pending_per_peer > 4096) return error.InvalidLimits;
        if (l.max_total_lifetime_ms == 0 or l.upstream_timeout_ms == 0) return error.InvalidLimits;
        if (l.max_sends_per_endpoint == 0 or l.max_sends_per_endpoint > 16) return error.InvalidLimits;
        if (l.max_total_sends < l.max_sends_per_endpoint or l.max_total_sends > 64) return error.InvalidLimits;
        if (l.max_health_events == 0 or l.max_health_events > 1024) return error.InvalidLimits;
        if (l.max_connections == 0 or l.max_connections_per_peer == 0 or l.max_connections_per_peer > l.max_connections) return error.InvalidLimits;
        if (l.max_tcp_output_bytes == 0 or l.max_tcp_output_bytes > 16 * 1024 * 1024) return error.InvalidLimits;
        if (l.tcp_idle_timeout_ms == 0 or l.tcp_write_timeout_ms == 0) return error.InvalidLimits;
        if (l.udp_batch_limit == 0 or l.udp_batch_limit > 256) return error.InvalidLimits;
        if (l.enrichment_min_interval_ms == 0 or l.enrichment_backoff_base_ms == 0 or l.enrichment_timeout_ms == 0) return error.InvalidLimits;
        if (l.enrichment_backoff_max_ms < l.enrichment_backoff_base_ms) return error.InvalidLimits;

        if (self.cache.max_entries == 0 or self.cache.max_entries > cache.hard_max_entries or
            self.cache.max_bytes == 0 or self.cache.max_bytes > cache.hard_max_bytes or
            self.cache.max_reply_bytes > cache.hard_max_reply_bytes or
            self.cache.max_reply_bytes > self.cache.max_bytes or
            self.cache.max_cname_names > cache.hard_max_cname_names or
            self.cache.prefetch_percent > 100) return error.InvalidCacheConfig;
        if (self.coalescer.max_pending == 0 or self.coalescer.max_pending > cache.hard_max_pending or
            self.coalescer.max_waiters_per_lookup == 0 or self.coalescer.max_waiters_per_lookup > cache.hard_max_waiters_per_lookup or
            self.coalescer.max_pending > cache.hard_max_total_waiters / self.coalescer.max_waiters_per_lookup) return error.InvalidCoalescerConfig;

        _ = try self.routes.compile(1);
        self.policy_limits.validate() catch return error.InvalidPolicyLimits;
        self.stats.validate() catch return error.InvalidStatsConfig;
        self.stats_snapshot.validate() catch return error.InvalidStatsConfig;

        var seen_ids: [max_view_ids]types.ViewId = @splat(0);
        var seen_count: usize = 0;
        for (self.view_ids) |slot| {
            if (!slot.used) continue;
            if (slot.id == 0) return error.InvalidConfiguration;
            if (self.findViewName(slot.name) == null) return error.UnknownView;
            var i: usize = 0;
            while (i < seen_count) : (i += 1) {
                if (seen_ids[i] == slot.id) return error.InvalidConfiguration;
            }
            seen_ids[seen_count] = slot.id;
            seen_count += 1;
        }

        for (self.proxy_sources) |slot| {
            if (!slot.used) continue;
            if (slot.has_listener and !self.listenerExists(slot.listener_id)) return error.UnknownListener;
        }
        for (self.local_records) |slot| {
            if (!slot.used) continue;
            const rec = slot.record;
            if (rec.name.len == 0) return error.InvalidConfiguration;
            switch (rec.data) {
                .a => if (rec.qtype != .a) return error.InvalidConfiguration,
                .aaaa => if (rec.qtype != .aaaa) return error.InvalidConfiguration,
                .ptr => if (rec.qtype != .ptr) return error.InvalidConfiguration,
                .cname => if (rec.qtype != .cname) return error.InvalidConfiguration,
                .txt => if (rec.qtype != .txt) return error.InvalidConfiguration,
            }
        }
        if (self.routes.public_upstream_set) {
            if (!self.public_transport.isEncrypted()) return error.InvalidConfiguration;
            if (self.public_tls_name_len > self.public_tls_name.len or
                self.public_http_path_len > self.public_http_path.len) return error.InvalidConfiguration;
            if (!upstream.validServerName(self.publicTlsName()) or
                !upstream.validDohPath(self.publicHttpPath())) return error.InvalidConfiguration;
        }
    }
};

pub fn validateConfig(config: *const Config) !void {
    try config.validate();
}

pub const RouteExplainInput = struct {
    listener_id: ?u16 = null,
    source: routes.IpAddress,
    lease_epoch: u32 = 0,
    qname: []const u8,
    qtype: routes.QueryType,
};

pub const RouteExplanation = struct {
    decision: routes.Decision = .{},
    view: routes.ShortName = .{},
    view_id: types.ViewId = 0,
    allowed: bool = false,
    protected_name: bool = false,
    local_record: bool = false,
    local_negative: bool = false,
    local_action: []const u8 = "upstream",
};

pub fn explainRoute(config: *const Config, input: RouteExplainInput) !RouteExplanation {
    try config.validate();
    const table = try config.routes.compile(0);
    const ingress = routes.Ingress{
        .listener_id = input.listener_id,
        .source = input.source,
        .lease_epoch = input.lease_epoch,
    };
    const decision = table.decide(ingress, .{ .name = input.qname, .qtype = input.qtype });
    var result = RouteExplanation{ .decision = decision };
    switch (table.resolveView(ingress)) {
        .found => {
            if (decision.view) |view| result.view = view;
            if (table.resolveViewName(ingress)) |name| {
                result.view_id = config.viewIdForName(name) orelse 0;
            }
        },
        else => if (decision.view) |view| {
            result.view = view;
        },
    }
    result.allowed = decision.result == .noerror or decision.result == .nxdomain;
    result.protected_name = table.isProtectedForwardName(input.qname) or
        (decision.reason == .local_nxdomain_protected_reverse or
            decision.reason == .local_nxdomain_home_arpa or
            decision.reason == .local_nxdomain_protected_name or
            decision.reason == .local_route);
    if (decision.result == .nxdomain) {
        result.local_negative = true;
        result.local_action = "local-negative";
    } else if (decision.result != .noerror) {
        result.local_action = "refused";
    } else if (findLocalRecord(config, input.qname, @backingInt(input.qtype)) != .none) {
        result.local_record = true;
        result.local_action = "local-record";
    } else {
        result.local_action = if (decision.destination) |dest|
            (if (dest.kind == .local_router) "local-router" else "public-tls")
        else
            "upstream";
    }
    return result;
}

// ---------------------------------------------------------------------------
// Caller-supplied clock, randomness, upstream transport and client output.

pub const Clock = struct {
    ptr: ?*anyopaque = null,
    now_fn: *const fn (?*anyopaque) u64,

    pub fn now(self: Clock) u64 {
        return self.now_fn(self.ptr);
    }
};

pub const RandomSource = struct {
    ptr: ?*anyopaque = null,
    fill_fn: *const fn (?*anyopaque, []u8) void,

    pub fn fill(self: RandomSource, out: []u8) void {
        self.fill_fn(self.ptr, out);
    }
};

pub const TransportFailure = enum {
    timeout,
    @"unreachable",
    connection_refused,
    malformed_response,
    wrong_peer,
    wrong_family,
    wrong_transport,
    tls_trust_failed,
    tls_hostname_mismatch,
    tls_unavailable,
    loop_detected,
    unsupported_transport,
    canceled,
    io_error,
};

pub const ResponseMeta = struct {
    peer_address: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    peer_port: u16 = 0,
    transport: types.Transport = .udp,
    tls_authenticated: bool = false,
    tls_server_name: []const u8 = "",
};

pub const ExchangeResult = union(enum) {
    response: struct {
        len: usize,
        meta: ResponseMeta,
    },
    pending: struct {
        token: u64 = 0,
    },
    failure: TransportFailure,
};

pub const ExchangeRequest = struct {
    service: *Service,
    attempt_id: u64,
    listener_id: ?u16,
    endpoint: routes.Endpoint,
    transport: types.Transport,
    view_id: types.ViewId,
    now_ms: u64,
    timeout_ms: u64,
    tls_server_name: []const u8,
    http_path: []const u8 = upstream.default_doh_path,
    upstream_id: u16,
    source_port: u16,
    query: []const u8,
    response_buf: []u8,
};

pub const UpstreamTransport = struct {
    ptr: ?*anyopaque = null,
    exchange_fn: *const fn (?*anyopaque, *const ExchangeRequest) ExchangeResult,
    cancel_fn: ?*const fn (?*anyopaque, endpoint: routes.Endpoint, token: u64) void = null,

    pub fn exchange(self: UpstreamTransport, req: *const ExchangeRequest) ExchangeResult {
        return self.exchange_fn(self.ptr, req);
    }

    pub fn cancel(self: UpstreamTransport, endpoint: routes.Endpoint, token: u64) void {
        if (self.cancel_fn) |f| f(self.ptr, endpoint, token);
    }
};

pub const IdentityMode = enum {
    direct_registered,
    direct_provisional,
    proxy_aggregate,
    unknown,
};

pub const DecisionExplanation = struct {
    route_reason: routes.Reason = .refused_malformed_name,
    response_code: types.ResponseCode = .servfail,
    destination_name: routes.ShortName = .{},
    endpoint: ?routes.Endpoint = null,
    kind: ?routes.DestinationKind = null,
    view: routes.ShortName = .{},
    view_id: types.ViewId = 0,
    protected_name: bool = false,
    allowed: bool = false,
    identity_mode: IdentityMode = .unknown,
    host_key: stats.HostKey = .{ .registered = 0 },
    policy_reason: ?policy.Reason = null,
    policy_rule_id: ?u64 = null,
    policy_source: ?types.RuleSource = null,
    policy_revision: u64 = 0,
    blocklisted: bool = false,
    blocklist_exact: bool = false,
    blocklist_subtree: bool = false,
    cached: bool = false,
    coalesced: bool = false,
    local: bool = false,
    outcome: types.Outcome = .failed,
};

pub const ClientReply = struct {
    client_tag: u64,
    listener_id: ?u16,
    source: routes.IpAddress,
    source_port: u16,
    transport: cache.Transport,
    client_id: u16,
    bytes: []const u8,
    truncated: bool,
    outcome: types.Outcome,
    explanation: DecisionExplanation,
};

pub const OutputSink = struct {
    ptr: ?*anyopaque = null,
    deliver_fn: *const fn (?*anyopaque, *const ClientReply) void,

    pub fn deliver(self: OutputSink, reply: *const ClientReply) void {
        self.deliver_fn(self.ptr, reply);
    }
};

pub const HookError = error{ Failed, Disconnected, Overloaded };

pub const HealthEventKind = enum(u8) {
    loop_detected = 0,
    upstream_failure = 1,
    tls_failure = 2,
    integrity_reject = 3,
    alias_boundary_reject = 4,
    blocklist_rejected = 5,
    control_failure = 6,
    queue_full = 7,
    config_swapped = 8,
    shutdown = 9,
};

pub const HealthEvent = struct {
    sequence: u64 = 0,
    kind: HealthEventKind = .upstream_failure,
    at_ms: u64 = 0,
};

pub const HookEvent = union(enum) {
    policy_changed: struct { revision: u64, at_ms: u64 },
    stats_published: stats.SnapshotMeta,
    health: HealthEvent,
};

pub const ControlHooks = struct {
    ptr: ?*anyopaque = null,
    notify_fn: ?*const fn (?*anyopaque, HookEvent) HookError!void = null,
};

fn discardOutput(_: ?*anyopaque, _: *const ClientReply) void {}

pub const ServiceOptions = struct {
    clock: Clock,
    transport: UpstreamTransport,
    sink: OutputSink = .{ .deliver_fn = discardOutput },
    random: ?RandomSource = null,
    hooks: ControlHooks = .{},
    /// Borrowed for the service lifetime; runtime installs replace only the active view.
    embedded_baseline: ?blocklist.EmbeddedAsset = null,
};

pub const QueryInput = struct {
    listener_id: ?u16 = null,
    source: routes.IpAddress,
    source_port: u16 = 0,
    lease_epoch: u32 = 0,
    transport: types.Transport = .udp,
    udp_budget: ?u16 = null,
    wire: []const u8 = &.{},
    client_tag: u64 = 0,
    deadline_ms: ?u64 = null,
    claimed_subnet: ?routes.IpPrefix = null,
};

pub const SubmitStatus = enum {
    replied,
    pending,
    malformed,
    dropped,
    shutting_down,
};

pub const LeaseObservation = struct {
    view_id: types.ViewId,
    listener_id: ?u16 = null,
    source: routes.IpAddress,
    lease_epoch: u32,
    valid_until_ms: u64,
    observed_at_ms: u64 = 0,
    registry_id: ?u64 = null,
    device_id: ?u32 = null,
    group_ids: []const u32 = &.{},
    ptr_hint: ?[]const u8 = null,
    hostname_hint: ?[]const u8 = null,
};

pub const HealthSnapshot = struct {
    shutting_down: bool = false,
    degraded: bool = false,
    hooks_degraded: bool = false,
    hook_failures: u64 = 0,
    stats_freshness: stats.Freshness = .unavailable,
    health_events_total: u64 = 0,
    health_events_suppressed: u64 = 0,
    last_health_event: ?HealthEvent = null,
    pending_lookups: usize = 0,
    pending_waiters: usize = 0,
    coalescer_pending: usize = 0,
    cache_entries: usize = 0,
    cache_bytes: usize = 0,
    blocklist_degraded: bool = true,
    blocklist_generation: u64 = 0,
    config_generation: u64 = 0,
    control_generation: u64 = 0,
    integrity_rejections: u64 = 0,
    loop_events: u64 = 0,
    physical_upstream_sends: u64 = 0,
    internal_enrichment_sends: u64 = 0,
    output_drops: u64 = 0,
};

pub const ControlStatus = struct {
    revision: u64 = 0,
    rule_count: usize = 0,
    exception_count: usize = 0,
    pause_count: usize = 0,
    active_pause_id: ?u64 = null,
    active_pause_deadline_ms: ?u64 = null,
    active_pause_scope: ?types.Scope = null,
    paused: bool = false,
    control_generation: u64 = 0,
    route_generation: u64 = 0,
    cache_entries: usize = 0,
    cache_bytes: usize = 0,
    blocklist_generation: u64 = 0,
    blocklist_degraded: bool = true,
    hook_failures: u64 = 0,
};

pub const EnrichmentCounters = struct {
    observed: u64 = 0,
    queued: u64 = 0,
    deduped: u64 = 0,
    queue_full: u64 = 0,
    rate_limited: u64 = 0,
    attempts: u64 = 0,
    physical_sends: u64 = 0,
    positive: u64 = 0,
    negative: u64 = 0,
    failed: u64 = 0,
};

// ---------------------------------------------------------------------------
// Immutable configuration snapshots and reference lifetime.

const ConfigSnapshot = struct {
    allocator: std.mem.Allocator,
    refs: std.atomic.Value(u32) = std.atomic.Value(u32).init(1),
    generation: u64,
    config: Config,
    table: routes.RouteTable,

    fn retain(self: *ConfigSnapshot) void {
        _ = self.refs.fetchAdd(1, .acq_rel);
    }

    fn release(self: *ConfigSnapshot) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const allocator = self.allocator;
            allocator.destroy(self);
        }
    }
};

const SnapshotGate = struct {
    held: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    fn lock(self: *SnapshotGate) void {
        while (self.held.swap(true, .acquire)) std.atomic.spinLoopHint();
    }

    fn unlock(self: *SnapshotGate) void {
        self.held.store(false, .release);
    }
};

const ConfigRef = struct {
    ptr: *ConfigSnapshot,

    fn release(self: *ConfigRef) void {
        self.ptr.release();
        self.ptr = undefined;
    }
};

// ---------------------------------------------------------------------------
// Runtime identity, waiters, pending lookups and enrichment entries.

const IdentityBinding = struct {
    used: bool = false,
    space: u32 = 0,
    ip: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    lease_epoch: u32 = 0,
    valid_until_ms: u64 = 0,
    device_id: ?u32 = null,
    registry_id: ?u64 = null,
    group_count: u8 = 0,
    groups: [max_identity_groups]u32 = @splat(0),
};

const ResolvedIdentity = struct {
    mode: IdentityMode = .unknown,
    host_key: stats.HostKey = .{ .registered = 0 },
    device_id: ?u32 = null,
    registry_id: ?u64 = null,
    groups: []const u32 = &.{},
    scope_id: u64 = 0,
};

const ClientQuestion = struct {
    canonical_name: wire.Name = .{},
    original_name: wire.Name = .{},
    qtype: u16 = 0,
    qclass: u16 = 1,
    rd: bool = true,
    cd: bool = false,
    ad: bool = false,
    edns_present: bool = false,
    edns_udp_size: u16 = 0,
    edns_do: bool = false,
    client_id: u16 = 0,
    client_transport: cache.Transport = .udp,
    udp_budget: u16 = wire.default_udp_payload_size,
    client_tag: u64 = 0,
    listener_id: ?u16 = null,
    source: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    source_port: u16 = 0,
    lease_epoch: u32 = 0,
    deadline_ms: u64 = 0,
    ingress: routes.Ingress = .{ .source = .{ .v4 = .{ 0, 0, 0, 0 } } },
    view_id: types.ViewId = 0,
};

const WaiterContext = struct {
    active: bool = false,
    ticket: cache.TicketId = 0,
    lookup_id: cache.LookupId = 0,
    stats_ticket: stats.Ticket = undefined,
    question: ClientQuestion = .{},
    explanation: DecisionExplanation = .{},
};

const PendingLookup = struct {
    active: bool = false,
    refresh: bool = false,
    lookup_id: cache.LookupId = 0,
    leader_ticket: cache.TicketId = 0,
    coalesce_key: cache.Key = undefined,
    cache_key: cache.Key = undefined,
    cache_key_valid: bool = false,
    question: ClientQuestion = .{},
    decision: routes.Decision = .{},
    route_generation: u64 = 0,
    policy_context: cache.PolicyContext = .{},
    explanation: DecisionExplanation = .{},
    created_at_ms: u64 = 0,
    deadline_ms: u64 = 0,
    current_endpoint: routes.Endpoint = .{},
    current_kind: routes.DestinationKind = .local_router,
    current_transport: types.Transport = .udp,
    tls_server_name: [max_tls_name]u8 = @splat(0),
    tls_server_name_len: u8 = 0,
    http_path: [max_tls_name]u8 = @splat(0),
    http_path_len: u8 = 0,
    current_sends: u16 = 0,
    total_attempts: u16 = 0,
    failover_attempted: bool = false,
    waiting: bool = false,
    pending_token: u64 = 0,
    attempt_deadline_ms: u64 = 0,
    attempt_id: u64 = 0,
    upstream_id: u16 = 0,
};

const EnrichmentEntry = struct {
    active: bool = false,
    view_id: types.ViewId = 0,
    listener_id: ?u16 = null,
    source: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    lease_epoch: u32 = 0,
    due_at_ms: u64 = 0,
    next_backoff_ms: u64 = 0,
    attempts: u32 = 0,
    upstream_id: u16 = 0,
    waiting: bool = false,
    pending_token: u64 = 0,
    attempt_deadline_ms: u64 = 0,
    current_endpoint: routes.Endpoint = .{},
    complete: bool = false,
};

// ---------------------------------------------------------------------------
// Service.

pub const Service = struct {
    allocator: std.mem.Allocator,
    options: ServiceOptions,
    gate: SnapshotGate = .{},
    current: *ConfigSnapshot,
    policy_engine: policy.PolicyEngine,
    blocklist_manager: blocklist.Manager,
    cache_store: cache.Cache,
    coalescer: cache.Coalescer,
    worker: stats.Worker,
    aggregator: stats.Aggregator,
    host_dir: stats.HostDirectory,
    snapshot_tracker: stats.SnapshotTracker,

    pending: []PendingLookup,
    waiters: []WaiterContext,
    bindings: []IdentityBinding,
    enrichment: []EnrichmentEntry,
    health_events: []HealthEvent,
    health_head: usize = 0,
    health_count: usize = 0,
    health_sequence: u64 = 0,
    health_suppressed: u64 = 0,
    health_events_total: u64 = 0,
    health_event_totals: [max_health_event_kinds]u64 = @splat(0),
    last_health_event: ?HealthEvent = null,
    last_health_event_ms: ?u64 = null,
    hook_failures: u64 = 0,
    integrity_rejections: u64 = 0,
    loop_events: u64 = 0,
    physical_upstream_sends: u64 = 0,
    internal_enrichment_sends: u64 = 0,
    output_drops: u64 = 0,
    enrichment_counters: EnrichmentCounters = .{},
    next_enrichment_ms: u64 = 0,
    control_generation: u64 = 1,
    next_attempt_id: u64 = 1,
    fallback_random: u64 = 0x9e3779b97f4a7c15,
    last_stats_window_end_ms: u64 = 0,
    shutting_down: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        config: Config,
        initial_policy_rules: []const policy.RuleSpec,
        options: ServiceOptions,
    ) !Service {
        try config.validate();
        const initial_generation: u64 = 1;
        const table = try config.routes.compile(initial_generation);

        const snapshot = try allocator.create(ConfigSnapshot);
        errdefer allocator.destroy(snapshot);
        snapshot.* = .{
            .allocator = allocator,
            .generation = initial_generation,
            .config = config,
            .table = table,
        };

        var policy_engine = try policy.PolicyEngine.initWithConfig(allocator, config.policy_limits, initial_policy_rules);
        errdefer policy_engine.deinit();

        var blocklist_manager = try blocklist.Manager.init(allocator, options.embedded_baseline);
        errdefer blocklist_manager.deinit();

        var cache_store = try cache.Cache.init(allocator, config.cache);
        errdefer cache_store.deinit();

        var coalescer = try cache.Coalescer.init(allocator, config.coalescer);
        errdefer coalescer.deinit();

        var effective_stats_config = config.stats;
        const total_waiters = config.coalescer.max_pending * config.coalescer.max_waiters_per_lookup;
        if (effective_stats_config.max_pending < total_waiters) effective_stats_config.max_pending = total_waiters;
        var worker = try stats.Worker.init(allocator, effective_stats_config, 1, 0);
        errdefer worker.deinit();
        var aggregator = try stats.Aggregator.init(allocator, effective_stats_config, 1);
        errdefer aggregator.deinit();
        var host_dir = try stats.HostDirectory.init(allocator, config.limits.max_identity_bindings);
        errdefer host_dir.deinit();
        const tracker = try stats.SnapshotTracker.init(1, config.stats_snapshot, policy_engine.currentRevision());

        const pending = try allocator.alloc(PendingLookup, config.coalescer.max_pending);
        errdefer allocator.free(pending);
        for (pending) |*slot| slot.* = .{};
        const waiters = try allocator.alloc(WaiterContext, total_waiters);
        errdefer allocator.free(waiters);
        for (waiters) |*slot| slot.* = .{};
        const bindings = try allocator.alloc(IdentityBinding, config.limits.max_identity_bindings);
        errdefer allocator.free(bindings);
        for (bindings) |*slot| slot.* = .{};
        const enrichment = try allocator.alloc(EnrichmentEntry, config.limits.max_enrichment_queue);
        errdefer allocator.free(enrichment);
        for (enrichment) |*slot| slot.* = .{};
        const health_events = try allocator.alloc(HealthEvent, config.limits.max_health_events);
        errdefer allocator.free(health_events);
        for (health_events) |*slot| slot.* = .{};

        return .{
            .allocator = allocator,
            .options = options,
            .current = snapshot,
            .policy_engine = policy_engine,
            .blocklist_manager = blocklist_manager,
            .cache_store = cache_store,
            .coalescer = coalescer,
            .worker = worker,
            .aggregator = aggregator,
            .host_dir = host_dir,
            .snapshot_tracker = tracker,
            .pending = pending,
            .waiters = waiters,
            .bindings = bindings,
            .enrichment = enrichment,
            .health_events = health_events,
        };
    }

    pub fn deinit(self: *Service) void {
        self.shutting_down = true;
        for (self.pending) |*slot| slot.active = false;
        for (self.waiters) |*slot| slot.active = false;
        self.coalescer.deinit();
        self.cache_store.deinit();
        self.blocklist_manager.deinit();
        self.policy_engine.deinit();
        self.worker.deinit();
        self.aggregator.deinit();
        self.host_dir.deinit();
        if (self.pending.len > 0) self.allocator.free(self.pending);
        if (self.waiters.len > 0) self.allocator.free(self.waiters);
        if (self.bindings.len > 0) self.allocator.free(self.bindings);
        if (self.enrichment.len > 0) self.allocator.free(self.enrichment);
        if (self.health_events.len > 0) self.allocator.free(self.health_events);
        self.pending = &.{};
        self.waiters = &.{};
        self.bindings = &.{};
        self.enrichment = &.{};
        self.health_events = &.{};
        self.current.release();
    }

    fn acquireConfig(self: *Service) ConfigRef {
        self.gate.lock();
        defer self.gate.unlock();
        self.current.retain();
        return .{ .ptr = self.current };
    }

    pub fn configGeneration(self: *Service) u64 {
        var ref = self.acquireConfig();
        defer ref.release();
        return ref.ptr.generation;
    }

    pub fn submit(self: *Service, input: QueryInput) SubmitStatus {
        return serviceSubmit(self, input);
    }

    pub fn deliverUpstream(self: *Service, token: u64, meta: ResponseMeta, bytes: []const u8) bool {
        return serviceDeliverUpstream(self, token, meta, bytes);
    }

    pub fn deliverUpstreamFailure(self: *Service, token: u64, failure: TransportFailure) bool {
        return serviceDeliverUpstreamFailure(self, token, failure);
    }

    pub fn tick(self: *Service) void {
        serviceTick(self);
    }

    pub fn cancelTag(self: *Service, tag: u64) bool {
        return serviceCancelTag(self, tag);
    }

    pub fn swapConfig(self: *Service, new_config: Config, now_ms: u64) !void {
        try serviceSwapConfig(self, new_config, now_ms);
    }

    pub fn applyPolicyOperation(self: *Service, operation: policy.Operation, now_ms: u64) !policy.OpResult {
        return serviceApplyPolicyOperation(self, operation, now_ms);
    }

    pub fn installBlocklist(self: *Service, bytes: []const u8) blocklist.InstallOutcome {
        return finishBlocklistInstall(self, self.blocklist_manager.install(bytes));
    }

    pub fn installBlocklistFile(self: *Service, io: std.Io, path: []const u8) blocklist.InstallOutcome {
        return finishBlocklistInstall(self, self.blocklist_manager.installFile(io, path));
    }

    pub fn observeLease(self: *Service, observation: LeaseObservation) !void {
        try serviceObserveLease(self, observation);
    }

    pub fn statsSnapshot(self: *Service, allocator: std.mem.Allocator, now_ms: u64) !stats.Snapshot {
        return serviceStatsSnapshot(self, allocator, now_ms);
    }

    pub fn publishStatsIfDue(self: *Service, allocator: std.mem.Allocator, now_ms: u64) !?stats.Snapshot {
        if (!self.snapshot_tracker.shouldPublish(now_ms)) return null;
        return try serviceStatsSnapshot(self, allocator, now_ms);
    }

    pub fn healthSnapshot(self: *Service, now_ms: u64) HealthSnapshot {
        return serviceHealthSnapshot(self, now_ms);
    }

    pub fn controlStatus(self: *Service, now_ms: u64, scope: ?types.Scope) ControlStatus {
        return serviceControlStatus(self, now_ms, scope);
    }

    pub fn enrichmentCountersSnapshot(self: *Service) EnrichmentCounters {
        return self.enrichment_counters;
    }

    pub fn copyHealthEvents(self: *Service, out: []HealthEvent) usize {
        return serviceCopyHealthEvents(self, out);
    }

    pub fn shutdown(self: *Service) void {
        serviceShutdown(self);
    }
};

// ---------------------------------------------------------------------------
// Query admission, identity and policy helpers.

const LocalMatch = enum { none, record, owner_exists };

fn findLocalRecord(config: *const Config, canonical: []const u8, qtype: u16) LocalMatch {
    var owner_exists = false;
    for (config.local_records) |slot| {
        if (!slot.used) continue;
        if (!slot.record.name.eqlText(canonical)) continue;
        owner_exists = true;
        if (slot.record.qtype.toU16() == qtype or slot.record.qtype == .cname) return .record;
    }
    return if (owner_exists) .owner_exists else .none;
}

fn findLocalRecordIndex(config: *const Config, canonical: []const u8, qtype: u16) ?usize {
    var cname_index: ?usize = null;
    for (config.local_records, 0..) |slot, index| {
        if (!slot.used) continue;
        if (!slot.record.name.eqlText(canonical)) continue;
        if (slot.record.qtype.toU16() == qtype) return index;
        if (slot.record.qtype == .cname and cname_index == null) cname_index = index;
    }
    return cname_index;
}

fn routeQuestionFromClient(question: *const ClientQuestion) routes.Question {
    return .{
        .name = question.canonical_name.asSlice(),
        .qtype = routeQType(question.qtype),
    };
}

fn responseCodeFromRoute(result: routes.ResultCode) types.ResponseCode {
    return switch (result) {
        .noerror => .noerror,
        .nxdomain => .nxdomain,
        .refused => .refused,
        .servfail => .servfail,
    };
}

fn explanationForDecision(
    config: *const Config,
    decision: routes.Decision,
    identity: ResolvedIdentity,
) DecisionExplanation {
    var explanation = DecisionExplanation{
        .route_reason = decision.reason,
        .response_code = responseCodeFromRoute(decision.result),
        .view = decision.view orelse routes.ShortName{},
        .view_id = if (decision.view) |view|
            config.viewIdForName(view.slice()) orelse 0
        else
            0,
        .allowed = decision.result == .noerror,
        .protected_name = decision.reason == .local_route or
            decision.reason == .local_nxdomain_home_arpa or
            decision.reason == .local_nxdomain_protected_name or
            decision.reason == .local_nxdomain_protected_reverse or
            decision.reason == .refused_visibility or
            decision.reason == .refused_shared_router_restricted or
            decision.reason == .refused_bare_label or
            decision.reason == .refused_mdns_local,
        .identity_mode = identity.mode,
        .host_key = identity.host_key,
        .local = decision.result == .nxdomain,
    };
    if (decision.destination) |destination| {
        explanation.destination_name = destination.name;
        explanation.endpoint = destination.endpoint;
        explanation.kind = destination.kind;
        if (destination.kind == .local_router) explanation.local = true;
    }
    return explanation;
}

fn resolveIdentity(
    self: *Service,
    config: *const Config,
    table: *const routes.RouteTable,
    ingress: routes.Ingress,
    now_ms: u64,
) ResolvedIdentity {
    var identity = ResolvedIdentity{};
    var view_id: types.ViewId = 0;
    var view_name: routes.ShortName = .{};
    switch (table.resolveView(ingress)) {
        .found => |index| {
            view_name = table.config.views[@as(usize, index)].name;
            view_id = config.viewIdForName(view_name.slice()) orelse 0;
        },
        else => {},
    }

    // A configured proxy collapses clients into one explicitly identified
    // aggregate. The proxy address, never an EDNS Client Subnet option, is
    // the identity evidence.
    if (view_id != 0) {
        for (config.proxy_sources) |proxy| {
            if (!proxy.used) continue;
            if (proxy.has_listener) {
                const lid = ingress.listener_id orelse continue;
                if (lid != proxy.listener_id) continue;
            }
            if (!proxy.prefix.contains(ingress.source)) continue;
            const proxy_space: u32 = 0x8000_0000 | @as(u32, view_id);
            const ip = toTypesIp(ingress.source);
            identity.mode = .proxy_aggregate;
            identity.host_key = if (proxy.aggregate_registry_id) |id|
                .{ .registered = id }
            else
                .{ .provisional = .{ .space = proxy_space, .epoch = 0, .ip = ip } };
            identity.scope_id = hashIp(0x2000_0000_0000_0000, ingress.source) ^ @as(u64, view_id);
            return identity;
        }
    }

    var binding: ?*const IdentityBinding = null;
    for (self.bindings) |*candidate| {
        if (!candidate.used) continue;
        if (candidate.space != view_id or !candidate.ip.eql(ingress.source)) continue;
        if (now_ms >= candidate.valid_until_ms) continue;
        if (ingress.lease_epoch != 0 and candidate.lease_epoch != ingress.lease_epoch) continue;
        binding = candidate;
        break;
    }

    if (binding) |lease| {
        identity.mode = if (lease.registry_id != null) .direct_registered else .direct_provisional;
        identity.device_id = lease.device_id;
        identity.registry_id = lease.registry_id;
        identity.groups = lease.groups[0..@as(usize, lease.group_count)];
        identity.host_key = if (lease.registry_id) |id|
            .{ .registered = id }
        else blk: {
            var key = self.host_dir.resolve(view_id, toTypesIp(ingress.source), now_ms);
            switch (key) {
                .registered => {},
                .provisional => |*provisional| {
                    if (provisional.epoch == 0) provisional.epoch = lease.lease_epoch;
                },
            }
            break :blk key;
        };
        identity.scope_id = if (lease.device_id) |device|
            0x1000_0000 | @as(u64, device)
        else if (lease.registry_id) |registry|
            hashBytes(0x1400_0000_0000_0000, std.mem.asBytes(&registry))
        else if (lease.group_count != 0)
            hashBytes(0x1800_0000_0000_0000, std.mem.sliceAsBytes(lease.groups[0..@as(usize, lease.group_count)]))
        else
            0x3000_0000 | @as(u64, view_id);
        return identity;
    }

    identity.mode = .direct_provisional;
    identity.host_key = .{ .provisional = .{
        .space = view_id,
        .epoch = ingress.lease_epoch,
        .ip = toTypesIp(ingress.source),
    } };
    identity.scope_id = if (view_id != 0)
        0x3000_0000 | @as(u64, view_id)
    else
        hashIp(0x4000_0000_0000_0000, ingress.source);
    return identity;
}

fn clientQuestionFromMessage(
    self: *Service,
    config: *const Config,
    input: QueryInput,
    msg: *const wire.Message,
    now_ms: u64,
) ClientQuestion {
    _ = self;
    const question = msg.question.?;
    var original = question.original_name;
    if (original.len == 0) original = question.name;
    var client = ClientQuestion{
        .canonical_name = question.name,
        .original_name = original,
        .qtype = question.qtype,
        .qclass = question.qclass,
        .rd = msg.header.rd(),
        .cd = msg.header.cd(),
        .ad = msg.header.ad(),
        .client_id = msg.header.id,
        .client_tag = input.client_tag,
        .listener_id = input.listener_id,
        .source = input.source,
        .source_port = input.source_port,
        .lease_epoch = input.lease_epoch,
        .ingress = .{
            .listener_id = input.listener_id,
            .source = input.source,
            .lease_epoch = input.lease_epoch,
            .claimed_subnet = input.claimed_subnet,
        },
    };
    client.client_transport = switch (input.transport) {
        .udp => .udp,
        .tcp, .tls, .doh, .doq => .tcp,
    };
    if (msg.edns) |edns| {
        client.edns_present = true;
        client.edns_udp_size = edns.udp_payload_size;
        client.edns_do = edns.doBit();
    }
    var budget: usize = input.udp_budget orelse if (input.transport == .udp)
        wire.udpPayloadBudget(msg.edns)
    else
        wire.default_udp_payload_size;
    if (budget < wire.min_udp_payload_size) budget = wire.min_udp_payload_size;
    if (budget > config.limits.max_udp_response_bytes) budget = config.limits.max_udp_response_bytes;
    client.udp_budget = @intCast(budget);
    client.deadline_ms = input.deadline_ms orelse clampAdd(now_ms, config.limits.max_total_lifetime_ms);
    return client;
}

const FilterResultKind = enum { allow, denied, blocked };

const FilterResult = struct {
    kind: FilterResultKind = .allow,
    decision: policy.Decision = .{},
    blocklist_match: ?blocklist.Match = null,
    blocked_by_list: bool = false,
};

fn initialPolicyContext(self: *Service, identity: ResolvedIdentity, revision: u64) cache.PolicyContext {
    return .{
        .scope_id = identity.scope_id,
        .revision = revision,
        .pause_generation = self.control_generation,
        .bypass_deadline_ms = null,
    };
}

fn evaluateNamesWithSnapshot(
    self: *Service,
    snapshot: policy.SnapshotRef,
    blocklist_view: ?*const blocklist.View,
    identity: ResolvedIdentity,
    view_id: types.ViewId,
    original: []const u8,
    aliases: []const []const u8,
    now_ms: u64,
    policy_context: *cache.PolicyContext,
) FilterResult {
    var original_name = types.BoundedDomain.initCanonical(original) catch return .{
        .kind = .blocked,
        .decision = .{ .action = .block, .reason = .alias_limit, .revision = snapshot.revision() },
    };
    const ctx = policy.QueryContext{
        .device_id = identity.device_id,
        .group_ids = identity.groups,
        .vlan_id = if (view_id != 0) view_id else null,
        .access = .allowed,
    };
    const now = policy.Now{ .boottime_ms = now_ms };
    const first = snapshot.evaluate(ctx, original_name, &.{}, now);
    if (first.action == .deny) return .{ .kind = .denied, .decision = first };
    if (first.action == .block) return .{ .kind = .blocked, .decision = first };
    if (first.reason == .paused) {
        policy_context.bypass_deadline_ms = first.pause_deadline_ms;
        return .{ .kind = .allow, .decision = first };
    }
    if (aliases.len >= self.policy_engine.limits.max_aliases) {
        return .{
            .kind = .blocked,
            .decision = .{ .action = .block, .reason = .alias_limit, .revision = snapshot.revision() },
        };
    }

    var total: usize = 0;
    while (total <= aliases.len) : (total += 1) {
        const text = if (total == 0) original else aliases[total - 1];
        var name = types.BoundedDomain.initCanonical(text) catch return .{
            .kind = .blocked,
            .decision = .{ .action = .block, .reason = .alias_limit, .revision = snapshot.revision() },
        };
        const decision = snapshot.evaluate(ctx, name, &.{}, now);
        switch (decision.action) {
            .deny => return .{ .kind = .denied, .decision = decision },
            .block => return .{ .kind = .blocked, .decision = decision },
            .allow => {},
        }
        if (decision.reason == .default_allow) {
            if (blocklist_view) |view| {
                const match = view.matchCanonical(name.slice());
                if (match.blocked()) {
                    return .{
                        .kind = .blocked,
                        .decision = decision,
                        .blocklist_match = match,
                        .blocked_by_list = true,
                    };
                }
            }
        }
        if (total == 0) original_name = name;
    }
    return .{ .kind = .allow, .decision = first };
}

fn nextRandomU16(self: *Service) u16 {
    if (self.options.random) |random| {
        var bytes: [2]u8 = undefined;
        random.fill(&bytes);
        return (@as(u16, bytes[0]) << 8) | @as(u16, bytes[1]);
    }
    self.fallback_random = self.fallback_random *% 6364136223846793005 +% 1442695040888963407;
    return @truncate(self.fallback_random >> 32);
}

fn nextSourcePort(self: *Service) u16 {
    const value = nextRandomU16(self);
    const span: u32 = 65_535 - 1_024;
    return @intCast(1_024 + (@as(u32, value) % span));
}

const edns_option_cookie: u16 = 10;
const edns_option_padding: u16 = 12;

fn cacheOptionsFromMessage(msg: *const wire.Message) cache.Options {
    if (msg.edns) |edns| {
        var fingerprint: u64 = 1469598103934665603;
        var unmodeled = false;
        var pos: usize = 0;
        while (pos < edns.options.len) {
            if (edns.options.len - pos < 4) {
                unmodeled = true;
                break;
            }
            const code: u16 = (@as(u16, edns.options[pos]) << 8) | edns.options[pos + 1];
            const value_len: usize = (@as(usize, edns.options[pos + 2]) << 8) | edns.options[pos + 3];
            const tlv_end = pos + 4 + value_len;
            if (tlv_end > edns.options.len) {
                unmodeled = true;
                break;
            }
            switch (code) {
                // RFC 7873 COOKIE and RFC 8467 PADDING are hop-by-hop between
                // the stub and dnsd; they do not affect the upstream answer.
                // Strip them from the shared cache/coalescing identity.
                edns_option_cookie, edns_option_padding => {},
                else => {
                    // ECS (code 8) and every unknown option can change the
                    // upstream answer or dnsd cannot prove it is hop-by-hop.
                    fingerprint = hashBytes(fingerprint, edns.options[pos..tlv_end]);
                    unmodeled = true;
                },
            }
            pos = tlv_end;
        }
        return .{
            .edns_present = true,
            .dnssec_ok = edns.doBit(),
            .edns_version = edns.version,
            .edns_udp_size = edns.udp_payload_size,
            .option_fingerprint = fingerprint,
            .unmodeled = unmodeled,
        };
    }
    return .{};
}

fn makeCacheKey(
    self: *Service,
    client: *const ClientQuestion,
    msg: *const wire.Message,
    view_id: types.ViewId,
    generation: u64,
    policy_context: cache.PolicyContext,
) !cache.Key {
    _ = self;
    return .{
        .name = try cache.Name.init(client.canonical_name.asSlice()),
        .qtype = client.qtype,
        .qclass = client.qclass,
        .view = view_id,
        .route_generation = generation,
        .policy = policy_context,
        .flags = .{
            .recursion_desired = client.rd,
            .checking_disabled = client.cd,
            .authentic_data = client.ad,
            .opcode = 0,
        },
        .options = cacheOptionsFromMessage(msg),
    };
}

fn uniqueCoalesceKey(self: *Service, original: cache.Key) cache.Key {
    var key = original;
    if (key.options.unmodeled) {
        self.next_attempt_id +%= 1;
        key.options.unmodeled = false;
        key.options.option_fingerprint = hashBytes(key.options.option_fingerprint, std.mem.asBytes(&self.next_attempt_id));
    }
    return key;
}

fn addExplanationPolicy(explanation: *DecisionExplanation, filter: FilterResult, policy_context: cache.PolicyContext) void {
    explanation.policy_revision = policy_context.revision;
    explanation.policy_reason = filter.decision.reason;
    explanation.policy_rule_id = filter.decision.rule_id;
    explanation.policy_source = filter.decision.source;
    if (filter.blocklist_match) |match| {
        explanation.blocklisted = match.blocked();
        explanation.blocklist_exact = match.exact;
        explanation.blocklist_subtree = match.subtree;
    }
    explanation.allowed = filter.kind == .allow;
}

// ---------------------------------------------------------------------------
// Client reply rendering and terminal completion.

fn putU32(out: []u8, pos: usize, value: u32) void {
    out[pos] = @truncate(value >> 24);
    out[pos + 1] = @truncate(value >> 16);
    out[pos + 2] = @truncate(value >> 8);
    out[pos + 3] = @truncate(value);
}

fn makeLocalSoa() [22]u8 {
    var bytes: [22]u8 = @splat(0);
    bytes[0] = 0; // root MNAME
    bytes[1] = 0; // root RNAME
    putU32(&bytes, 2, 1); // serial
    putU32(&bytes, 6, 3_600); // refresh
    putU32(&bytes, 10, 600); // retry
    putU32(&bytes, 14, 86_400); // expire
    putU32(&bytes, 18, 60); // minimum
    return bytes;
}

fn localSoaOwner(question: *const ClientQuestion) wire.Name {
    const canonical = question.canonical_name.asSlice();
    if (std.mem.endsWith(u8, canonical, "home.arpa.")) {
        return wire.Name.parse("home.arpa.") catch wire.Name.initRoot();
    }
    if (std.mem.endsWith(u8, canonical, "in-addr.arpa.")) {
        return wire.Name.parse("in-addr.arpa.") catch wire.Name.initRoot();
    }
    if (std.mem.endsWith(u8, canonical, "ip6.arpa.")) {
        return wire.Name.parse("ip6.arpa.") catch wire.Name.initRoot();
    }
    return wire.Name.initRoot();
}

fn ageRecordTtls(records: []const wire.Record, elapsed_sec: u64) void {
    if (elapsed_sec == 0) return;
    for (@constCast(records)) |*record| {
        if (elapsed_sec >= record.ttl) {
            record.ttl = 0;
        } else {
            record.ttl -= @intCast(elapsed_sec);
        }
    }
}

fn finishAndDeliver(
    self: *Service,
    stats_ticket: stats.Ticket,
    client: *const ClientQuestion,
    template: ?*const wire.Message,
    payload: ?[]const u8,
    rcode_override: ?types.ResponseCode,
    elapsed_sec: u64,
    terminal: stats.Terminal,
    initial_explanation: DecisionExplanation,
) void {
    const outcome = self.worker.complete(stats_ticket, terminal) catch {
        self.output_drops +|= 1;
        return;
    };
    var explanation = initial_explanation;
    explanation.outcome = outcome;

    var decoded: ?wire.Message = null;
    if (payload) |bytes| {
        decoded = wire.decodeMessage(self.allocator, bytes) catch {
            self.output_drops +|= 1;
            return;
        };
    }
    defer if (decoded) |*message| message.deinit(self.allocator);

    var msg = if (decoded) |message| message else blk: {
        if (template) |source| break :blk source.*;
        break :blk wire.Message{};
    };
    msg.header.id = client.client_id;
    msg.header.setQr(true);
    msg.header.setOpcode(0);
    msg.header.setRd(client.rd);
    msg.header.setCd(client.cd);
    msg.header.setAd(false);
    msg.header.setRa(true);
    msg.header.setZ(false);
    if (rcode_override) |rcode| msg.header.setRcode(rcode.toU4());
    msg.question = .{
        .name = client.canonical_name,
        .original_name = client.original_name,
        .qtype = client.qtype,
        .qclass = client.qclass,
    };
    if (client.edns_present) {
        msg.edns = .{
            .udp_payload_size = client.udp_budget,
            .ext_rcode = 0,
            .version = 0,
            .flags = if (client.edns_do) wire.edns_flag_do else 0,
            .options = &.{},
        };
    } else {
        msg.edns = null;
    }
    if (elapsed_sec != 0) {
        ageRecordTtls(msg.answers, elapsed_sec);
        ageRecordTtls(msg.authorities, elapsed_sec);
        ageRecordTtls(msg.additionals, elapsed_sec);
    }

    var encoded: ?[]u8 = null;
    defer if (encoded) |bytes| self.allocator.free(bytes);
    var truncated = false;
    if (client.client_transport == .udp) {
        const encoded_result = wire.encodeUdpResponse(self.allocator, &msg, client.udp_budget) catch {
            self.output_drops +|= 1;
            return;
        };
        encoded = encoded_result.bytes;
        truncated = encoded_result.truncated;
    } else {
        const raw = wire.encodeMessageAlloc(self.allocator, &msg, wire.max_message_len) catch {
            self.output_drops +|= 1;
            return;
        };
        defer self.allocator.free(raw);
        const framed = self.allocator.alloc(u8, raw.len + wire.tcp_length_prefix_len) catch {
            self.output_drops +|= 1;
            return;
        };
        _ = wire.writeTcpFrame(raw, framed) catch {
            self.allocator.free(framed);
            self.output_drops +|= 1;
            return;
        };
        encoded = framed;
    }

    const reply = ClientReply{
        .client_tag = client.client_tag,
        .listener_id = client.listener_id,
        .source = client.source,
        .source_port = client.source_port,
        .transport = client.client_transport,
        .client_id = client.client_id,
        .bytes = encoded.?,
        .truncated = truncated,
        .outcome = outcome,
        .explanation = explanation,
    };
    self.options.sink.deliver(&reply);
}

// home.arpa is protected local namespace, not a public DNSSEC delegation.
// RFC 8375 does not authorize dnsd to claim validation for it; synthesized
// local answers therefore never set AD, and DO/CD client bits never change the
// visibility decision.
fn deliverSynthetic(
    self: *Service,
    stats_ticket: stats.Ticket,
    client: *const ClientQuestion,
    rcode: types.ResponseCode,
    terminal: stats.Terminal,
    explanation: DecisionExplanation,
    include_soa: bool,
) void {
    var template = wire.Message{};
    template.question = .{
        .name = client.canonical_name,
        .original_name = client.original_name,
        .qtype = client.qtype,
        .qclass = client.qclass,
    };
    var soa_bytes: [22]u8 = undefined;
    var authorities: [1]wire.Record = undefined;
    if (include_soa) {
        soa_bytes = makeLocalSoa();
        authorities[0] = .{
            .name = localSoaOwner(client),
            .rtype = 6, // SOA
            .class = client.qclass,
            .ttl = 60,
            .data = .{ .unknown = soa_bytes[0..] },
        };
        template.authorities = authorities[0..];
    }
    finishAndDeliver(self, stats_ticket, client, &template, null, rcode, 0, terminal, explanation);
}

fn deliverLocalRecord(
    self: *Service,
    stats_ticket: stats.Ticket,
    client: *const ClientQuestion,
    record: *const LocalRecord,
    explanation: DecisionExplanation,
) void {
    const owner = wire.Name.parse(record.name.slice()) catch {
        deliverSynthetic(self, stats_ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
        return;
    };
    var answer: [1]wire.Record = undefined;
    var txt_raw: [256]u8 = undefined;
    var data: wire.RData = undefined;
    switch (record.data) {
        .a => |address| data = .{ .a = address },
        .aaaa => |address| data = .{ .aaaa = address },
        .ptr => |target| data = .{ .ptr = wire.Name.parse(target.slice()) catch {
            deliverSynthetic(self, stats_ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
            return;
        } },
        .cname => |target| data = .{ .cname = wire.Name.parse(target.slice()) catch {
            deliverSynthetic(self, stats_ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
            return;
        } },
        .txt => |txt| {
            txt_raw[0] = txt.len;
            if (txt.len > 0) @memcpy(txt_raw[1 .. 1 + @as(usize, txt.len)], txt.bytes[0..@as(usize, txt.len)]);
            data = .{ .txt = txt_raw[0 .. 1 + @as(usize, txt.len)] };
        },
    }
    answer[0] = .{
        .name = owner,
        .rtype = record.qtype.toU16(),
        .class = client.qclass,
        .ttl = record.ttl,
        .data = data,
    };
    var template = wire.Message{};
    template.answers = answer[0..];
    template.question = .{
        .name = client.canonical_name,
        .original_name = client.original_name,
        .qtype = client.qtype,
        .qclass = client.qclass,
    };
    template.header.setAa(true);
    finishAndDeliver(self, stats_ticket, client, &template, null, .noerror, 0, .{ .lookup = .local }, explanation);
}

fn deliverPayload(
    self: *Service,
    stats_ticket: stats.Ticket,
    client: *const ClientQuestion,
    payload: []const u8,
    elapsed_sec: u64,
    terminal: stats.Terminal,
    explanation: DecisionExplanation,
) void {
    finishAndDeliver(self, stats_ticket, client, null, payload, null, elapsed_sec, terminal, explanation);
}

fn cachedQuestionMatches(payload: []const u8, canonical: []const u8) bool {
    if (payload.len < 12 or payload[4] != 0 or payload[5] != 1) return false;
    var pos: usize = 12;
    var name_pos: usize = 0;
    while (pos < payload.len) {
        const label_len = payload[pos];
        pos += 1;
        if (label_len == 0) return name_pos == canonical.len;
        if (label_len & 0xc0 != 0) return false;
        if (label_len > payload.len - pos) return false;
        if (name_pos + label_len > canonical.len) return false;
        if (!std.mem.eql(u8, payload[pos .. pos + label_len], canonical[name_pos .. name_pos + label_len])) return false;
        pos += label_len;
        name_pos += label_len;
        if (name_pos >= canonical.len or canonical[name_pos] != '.') return false;
        name_pos += 1;
    }
    return false;
}

/// Patch a cached wire response directly into caller storage: copy once, patch
/// ID/flags and age pre-recorded TTL fields. Returns null for cases requiring
/// full re-encoding (EDNS clients, requester case, truncation, missing offsets
/// or insufficient output space).
fn writeFastCachedResponse(
    out: []u8,
    client: *const ClientQuestion,
    payload: []const u8,
    ttl_offsets: []const u16,
    elapsed_sec: u64,
) ?usize {
    if (client.edns_present or payload.len < 12) return null;
    if (!std.mem.eql(u8, client.original_name.asSlice(), client.canonical_name.asSlice())) return null;
    if (!cachedQuestionMatches(payload, client.canonical_name.asSlice())) return null;
    const ancount: usize = (@as(usize, payload[6]) << 8) | payload[7];
    const nscount: usize = (@as(usize, payload[8]) << 8) | payload[9];
    const arcount: usize = (@as(usize, payload[10]) << 8) | payload[11];
    if (ttl_offsets.len != ancount + nscount + arcount) return null;
    const framed = client.client_transport == .tcp;
    if (!framed and payload.len > client.udp_budget) return null;
    const prefix: usize = if (framed) wire.tcp_length_prefix_len else 0;
    if (payload.len > wire.max_message_len or (framed and payload.len > std.math.maxInt(u16))) return null;
    const total_len = prefix + payload.len;
    if (out.len < total_len) return null;
    for (ttl_offsets) |offset| {
        if (@as(usize, offset) + 4 > payload.len) return null;
    }
    if (framed) {
        out[0] = @truncate(payload.len >> 8);
        out[1] = @truncate(payload.len);
    }
    @memcpy(out[prefix..total_len], payload);

    const hdr = out[prefix..total_len];
    hdr[0] = @truncate(client.client_id >> 8);
    hdr[1] = @truncate(client.client_id);
    var flags: u16 = (@as(u16, hdr[2]) << 8) | hdr[3];
    flags &= 0x040f; // preserve AA and RCODE; clear stale flags/opcode
    flags |= 0x8000 | 0x0080; // QR + RA
    if (client.rd) flags |= 0x0100;
    if (client.cd) flags |= 0x0010;
    hdr[2] = @truncate(flags >> 8);
    hdr[3] = @truncate(flags);

    for (ttl_offsets) |offset| {
        const pos = prefix + @as(usize, offset);
        var ttl = readU32(out, pos);
        if (elapsed_sec >= @as(u64, ttl)) {
            ttl = 0;
        } else {
            ttl -= @intCast(elapsed_sec);
        }
        putU32(out, pos, ttl);
    }
    return total_len;
}

fn deliverEncodedReply(
    self: *Service,
    stats_ticket: stats.Ticket,
    client: *const ClientQuestion,
    bytes: []const u8,
    terminal: stats.Terminal,
    explanation: DecisionExplanation,
) void {
    const outcome = self.worker.complete(stats_ticket, terminal) catch {
        self.output_drops +|= 1;
        return;
    };
    var final_explanation = explanation;
    final_explanation.outcome = outcome;
    self.options.sink.deliver(&.{
        .client_tag = client.client_tag,
        .listener_id = client.listener_id,
        .source = client.source,
        .source_port = client.source_port,
        .transport = client.client_transport,
        .client_id = client.client_id,
        .bytes = bytes,
        .truncated = false,
        .outcome = outcome,
        .explanation = final_explanation,
    });
}

fn deliverCachedView(
    self: *Service,
    stats_ticket: stats.Ticket,
    client: *const ClientQuestion,
    cached: *const cache.CachedView,
    terminal: stats.Terminal,
    explanation: DecisionExplanation,
) void {
    // Common UDP/no-EDNS cache hit: patching into stack storage performs no
    // heap allocation, parsing or re-serialization.
    if (client.client_transport == .udp and !client.edns_present and
        cached.payload.len <= client.udp_budget and cached.payload.len <= 4096)
    {
        var stack_buf: [4096]u8 = undefined;
        if (writeFastCachedResponse(&stack_buf, client, cached.payload, cached.ttl_offsets, cached.elapsed_sec)) |len| {
            deliverEncodedReply(self, stats_ticket, client, stack_buf[0..len], terminal, explanation);
            return;
        }
    }
    if (client.client_transport == .tcp and !client.edns_present and cached.payload.len + 2 <= wire.max_message_len + 2) {
        const total = wire.tcp_length_prefix_len + cached.payload.len;
        if (self.allocator.alloc(u8, total)) |heap_buf| {
            defer self.allocator.free(heap_buf);
            if (writeFastCachedResponse(heap_buf, client, cached.payload, cached.ttl_offsets, cached.elapsed_sec)) |len| {
                deliverEncodedReply(self, stats_ticket, client, heap_buf[0..len], terminal, explanation);
                return;
            }
        } else |_| {}
    }
    deliverPayload(self, stats_ticket, client, cached.payload, cached.elapsed_sec, terminal, explanation);
}

fn startPrefetch(
    self: *Service,
    key: *const cache.Key,
    client: *const ClientQuestion,
    decision: routes.Decision,
    policy_context: cache.PolicyContext,
    explanation: DecisionExplanation,
    config: *const Config,
) void {
    if (self.shutting_down) return;
    const destination = decision.destination orelse return;
    const now_ms = self.options.clock.now();
    const join_result = self.coalescer.join(.{
        .key = key,
        .client = .{ .id = 0, .transport = client.client_transport, .udp_budget = client.udp_budget },
        .now_ms = now_ms,
        .origin = .client,
    }) catch return;
    const handle = switch (join_result) {
        .leader => |value| value,
        .follower => |value| {
            _ = self.coalescer.cancel(value);
            return;
        },
    };
    const pending_index = findFreePending(self) orelse {
        _ = self.coalescer.cancel(handle);
        return;
    };
    self.pending[pending_index] = .{
        .active = true,
        .refresh = true,
        .lookup_id = handle.lookup_id,
        .leader_ticket = handle.ticket,
        .coalesce_key = key.*,
        .cache_key = key.*,
        .cache_key_valid = true,
        .question = client.*,
        .decision = decision,
        .route_generation = decision.generation,
        .policy_context = policy_context,
        .explanation = explanation,
        .created_at_ms = now_ms,
        .deadline_ms = clampAdd(now_ms, config.limits.max_total_lifetime_ms),
        .current_endpoint = destination.endpoint,
        .current_kind = destination.kind,
        .current_transport = primaryTransport(config, destination.kind),
    };
    sendAttempt(self, handle.lookup_id, null);
}

// ---------------------------------------------------------------------------
// Health, pending state and upstream transport state machine.

fn notifyHook(self: *Service, event: HookEvent) void {
    const hooks = self.options.hooks;
    const callback = hooks.notify_fn orelse return;
    callback(hooks.ptr, event) catch {
        self.hook_failures +|= 1;
    };
}

fn recordHealth(self: *Service, kind: HealthEventKind, now_ms: u64) void {
    self.health_events_total +|= 1;
    const index = @backingInt(kind);
    if (index < self.health_event_totals.len) self.health_event_totals[index] +|= 1;
    if (kind == .loop_detected) self.loop_events +|= 1;
    if (self.last_health_event_ms) |last| {
        if (now_ms < last or now_ms - last < self.current.config.limits.health_rate_limit_ms) {
            self.health_suppressed +|= 1;
            return;
        }
    }
    self.health_sequence +|= 1;
    if (self.health_sequence == 0) self.health_sequence = 1;
    const event = HealthEvent{
        .sequence = self.health_sequence,
        .kind = kind,
        .at_ms = now_ms,
    };
    const slot = (self.health_head + self.health_count) % self.health_events.len;
    self.health_events[slot] = event;
    if (self.health_count < self.health_events.len) {
        self.health_count += 1;
    } else {
        self.health_head = (self.health_head + 1) % self.health_events.len;
    }
    self.last_health_event = event;
    self.last_health_event_ms = now_ms;
    notifyHook(self, .{ .health = event });
}

fn findPending(self: *Service, lookup_id: cache.LookupId) ?usize {
    for (self.pending, 0..) |slot, index| {
        if (slot.active and slot.lookup_id == lookup_id) return index;
    }
    return null;
}

fn findWaiterByTicket(self: *Service, ticket: cache.TicketId) ?usize {
    for (self.waiters, 0..) |slot, index| {
        if (slot.active and slot.ticket == ticket) return index;
    }
    return null;
}

fn findWaiter(self: *Service, lookup_id: cache.LookupId, ticket: cache.TicketId) ?usize {
    for (self.waiters, 0..) |slot, index| {
        if (slot.active and slot.lookup_id == lookup_id and slot.ticket == ticket) return index;
    }
    return null;
}

fn countPendingForPeer(self: *Service, client: *const ClientQuestion) usize {
    var count: usize = 0;
    for (self.waiters) |slot| {
        if (!slot.active) continue;
        const other = &slot.question;
        if (other.listener_id == client.listener_id and other.source.eql(client.source)) count += 1;
    }
    return count;
}

fn findReentry(self: *Service, client: *const ClientQuestion, decision: routes.Decision) ?cache.LookupId {
    const destination = decision.destination orelse return null;
    for (self.pending) |slot| {
        if (!slot.active) continue;
        if (slot.question.view_id != client.view_id) continue;
        if (slot.question.qtype != client.qtype or slot.question.qclass != client.qclass) continue;
        if (!slot.question.canonical_name.eql(&client.canonical_name)) continue;
        const original_destination = slot.decision.destination orelse continue;
        if ((slot.current_endpoint.address.eql(client.source) or original_destination.endpoint.address.eql(client.source)) and
            (slot.current_endpoint.address.eql(destination.endpoint.address) or original_destination.endpoint.address.eql(destination.endpoint.address)))
        {
            return slot.lookup_id;
        }
    }
    return null;
}

fn recordPhysicalSend(self: *Service, pending: *const PendingLookup) void {
    if (findWaiterByTicket(self, pending.leader_ticket)) |index| {
        self.worker.recordUpstreamSend(self.waiters[index].stats_ticket) catch {};
    }
    self.physical_upstream_sends +|= 1;
}

const AbortKind = enum { failed, denied, blocked };

fn abortPendingLookup(
    self: *Service,
    lookup_id: cache.LookupId,
    rcode: types.ResponseCode,
    kind: AbortKind,
    explanation: DecisionExplanation,
) void {
    const index = findPending(self, lookup_id) orelse return;
    const pending = &self.pending[index];
    const endpoint = pending.current_endpoint;
    const waiting = pending.waiting;
    const token = pending.pending_token;
    const refresh = pending.refresh;
    const leader_ticket = pending.leader_ticket;
    pending.active = false;
    pending.waiting = false;
    pending.pending_token = 0;
    if (waiting and token != 0) self.options.transport.cancel(endpoint, token);
    if (refresh) _ = self.coalescer.cancel(.{ .lookup_id = lookup_id, .ticket = leader_ticket });

    for (self.waiters) |*waiter| {
        if (!waiter.active or waiter.lookup_id != lookup_id) continue;
        const ticket = waiter.ticket;
        const stats_ticket = waiter.stats_ticket;
        const client = waiter.question;
        var final_explanation = waiter.explanation;
        final_explanation.response_code = rcode;
        final_explanation.allowed = false;
        final_explanation.local = false;
        waiter.active = false;
        _ = self.coalescer.cancel(.{ .lookup_id = lookup_id, .ticket = ticket });
        const terminal: stats.Terminal = switch (kind) {
            .failed => .{ .lookup = .failed },
            .denied => .{ .access_denied = true, .lookup = .failed },
            .blocked => .{ .filter_blocked = true, .lookup = .failed },
        };
        deliverSynthetic(self, stats_ticket, &client, rcode, terminal, final_explanation, false);
    }
    _ = explanation;
}

fn encodeUpstreamQuery(
    self: *Service,
    config: *const Config,
    client: *const ClientQuestion,
    upstream_id: u16,
) ![]u8 {
    var message = wire.Message{};
    message.header.id = upstream_id;
    message.header.setQr(false);
    message.header.setOpcode(0);
    message.header.setRd(client.rd);
    message.header.setCd(client.cd);
    message.question = .{
        .name = client.canonical_name,
        .original_name = client.original_name,
        .qtype = client.qtype,
        .qclass = client.qclass,
    };
    if (client.edns_present) {
        message.edns = .{
            .udp_payload_size = config.limits.upstream_udp_payload_size,
            .version = 0,
            .flags = if (client.edns_do) wire.edns_flag_do else 0,
            .options = &.{},
        };
    }
    return wire.encodeMessageAlloc(self.allocator, &message, wire.max_message_len);
}

fn verifyResponseMeta(
    meta: ResponseMeta,
    endpoint: routes.Endpoint,
    transport: types.Transport,
    tls_name: []const u8,
) ?TransportFailure {
    if (meta.peer_address.family() != endpoint.address.family()) return .wrong_family;
    if (!meta.peer_address.eql(endpoint.address)) return .wrong_peer;
    if (meta.peer_port != endpoint.port) return .wrong_peer;
    if (meta.transport != transport) return .wrong_transport;
    if (transport.isEncrypted()) {
        if (!meta.tls_authenticated) return .tls_trust_failed;
        if (!std.mem.eql(u8, meta.tls_server_name, tls_name)) return .tls_hostname_mismatch;
    }
    return null;
}

fn validateUpstreamMessage(
    self: *Service,
    bytes: []const u8,
    client: *const ClientQuestion,
    upstream_id: u16,
) !wire.Message {
    if (bytes.len < wire.header_len or bytes.len > self.current.config.limits.max_upstream_response_bytes) return error.InvalidResponse;
    var message = try wire.decodeMessage(self.allocator, bytes);
    errdefer message.deinit(self.allocator);
    if (!message.header.qr()) return error.InvalidResponse;
    if (message.header.id != upstream_id) return error.InvalidResponse;
    if (message.header.opcode() != 0) return error.InvalidResponse;
    const question = message.question orelse return error.InvalidResponse;
    if (!question.name.eql(&client.canonical_name)) return error.InvalidResponse;
    if (question.qtype != client.qtype or question.qclass != client.qclass) return error.InvalidResponse;
    return message;
}

fn collectCnameTargets(message: *const wire.Message, out: *[cache.hard_max_cname_names][]const u8) !usize {
    var count: usize = 0;
    for (message.answers) |*record| {
        if (record.rtype != wire.type_cname) continue;
        if (count >= out.len) return error.TooManyCnames;
        // Keep slices into the message's record storage, not a payload copy
        // whose backing array would go out of scope at the end of the loop.
        out[count] = record.data.cname.asSlice();
        count += 1;
    }
    return count;
}

fn aliasesWithinRoute(
    table: *const routes.RouteTable,
    client: *const ClientQuestion,
    planned: routes.Decision,
    aliases: []const []const u8,
) bool {
    const original_destination = planned.destination orelse return aliases.len == 0;
    for (aliases) |alias| {
        const decision = table.decide(client.ingress, .{
            .name = alias,
            .qtype = routeQType(client.qtype),
        });
        if (decision.result != .noerror) return false;
        const destination = decision.destination orelse return false;
        if (destination.kind != original_destination.kind) return false;
        if (!destination.endpoint.eql(original_destination.endpoint)) return false;
    }
    return true;
}

fn failureRouteOutcome(failure: TransportFailure) routes.UpstreamOutcome {
    return switch (failure) {
        .timeout, .canceled => .timeout,
        .@"unreachable", .connection_refused, .io_error, .unsupported_transport => .upstream_unreachable,
        else => .wrong_source,
    };
}

fn primaryTransport(config: *const Config, kind: routes.DestinationKind) types.Transport {
    return if (kind == .public_upstream) config.public_transport else .udp;
}

fn sendAttempt(self: *Service, lookup_id: cache.LookupId, transport_override: ?types.Transport) void {
    const index = findPending(self, lookup_id) orelse return;
    const pending = &self.pending[index];
    const now_ms = self.options.clock.now();
    if (now_ms >= pending.deadline_ms) {
        abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
        return;
    }
    if (pending.total_attempts >= self.current.config.limits.max_total_sends or
        pending.current_sends >= self.current.config.limits.max_sends_per_endpoint)
    {
        abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
        return;
    }

    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const config = &config_ref.ptr.config;
    if (pending.current_kind == .public_upstream and pending.current_sends == 0) {
        const name = config.publicTlsName();
        const path = config.publicHttpPath();
        @memcpy(pending.tls_server_name[0..name.len], name);
        pending.tls_server_name_len = @intCast(name.len);
        @memcpy(pending.http_path[0..path.len], path);
        pending.http_path_len = @intCast(path.len);
    }
    const transport = transport_override orelse pending.current_transport;
    pending.current_transport = transport;
    pending.total_attempts += 1;
    pending.current_sends += 1;
    pending.attempt_id = self.next_attempt_id;
    self.next_attempt_id +%= 1;
    if (self.next_attempt_id == 0) self.next_attempt_id = 1;
    pending.upstream_id = nextRandomU16(self);
    pending.waiting = false;
    pending.pending_token = 0;
    recordPhysicalSend(self, pending);

    const query = encodeUpstreamQuery(self, config, &pending.question, pending.upstream_id) catch {
        abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
        return;
    };
    defer self.allocator.free(query);
    const response_buf = self.allocator.alloc(u8, config.limits.max_upstream_response_bytes) catch {
        abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
        return;
    };
    defer self.allocator.free(response_buf);

    const request = ExchangeRequest{
        .service = self,
        .attempt_id = pending.attempt_id,
        .listener_id = pending.question.listener_id,
        .endpoint = pending.current_endpoint,
        .transport = transport,
        .view_id = pending.question.view_id,
        .now_ms = now_ms,
        .timeout_ms = config.limits.upstream_timeout_ms,
        .tls_server_name = pending.tls_server_name[0..@as(usize, pending.tls_server_name_len)],
        .http_path = if (pending.http_path_len == 0) upstream.default_doh_path else pending.http_path[0..pending.http_path_len],
        .upstream_id = pending.upstream_id,
        .source_port = nextSourcePort(self),
        .query = query,
        .response_buf = response_buf,
    };
    const result = self.options.transport.exchange(&request);

    // A transport callback is allowed to re-enter the in-process driver. The
    // re-entrant path may have completed or cancelled this lookup already.
    const after = findPending(self, lookup_id) orelse return;
    const after_pending = &self.pending[after];
    switch (result) {
        .response => |response| {
            if (response.len == 0 or response.len > response_buf.len) {
                recordHealth(self, .integrity_reject, now_ms);
                handleAttemptFailure(self, lookup_id, .wrong_source, .integrity_reject);
                return;
            }
            handleAttemptResponse(self, lookup_id, response.meta, response_buf[0..response.len]);
        },
        .pending => |token| {
            after_pending.waiting = true;
            after_pending.pending_token = if (token.token == 0) after_pending.attempt_id else token.token;
            const timeout_at = clampAdd(now_ms, config.limits.upstream_timeout_ms);
            after_pending.attempt_deadline_ms = @min(timeout_at, after_pending.deadline_ms);
        },
        .failure => |failure| handleTransportFailure(self, lookup_id, failure),
    }
}

fn handleTransportFailure(self: *Service, lookup_id: cache.LookupId, failure: TransportFailure) void {
    const index = findPending(self, lookup_id) orelse return;
    const pending = &self.pending[index];
    const now_ms = self.options.clock.now();
    switch (failure) {
        .loop_detected => {
            recordHealth(self, .loop_detected, now_ms);
            abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
            return;
        },
        .tls_trust_failed, .tls_hostname_mismatch, .tls_unavailable => {
            recordHealth(self, .tls_failure, now_ms);
            abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
            return;
        },
        .wrong_transport, .unsupported_transport => {
            // Neither retry an unavailable protocol nor downgrade a public route.
            if (pending.current_kind == .public_upstream) {
                recordHealth(self, if (failure == .unsupported_transport) .upstream_failure else .tls_failure, now_ms);
                abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
                return;
            }
        },
        else => {},
    }
    if (failure == .malformed_response or failure == .wrong_peer or failure == .wrong_family) {
        recordHealth(self, .integrity_reject, now_ms);
    }
    handleAttemptFailure(self, lookup_id, failureRouteOutcome(failure), .upstream_failure);
}

fn handleAttemptFailure(self: *Service, lookup_id: cache.LookupId, outcome: routes.UpstreamOutcome, health_kind: HealthEventKind) void {
    const index = findPending(self, lookup_id) orelse return;
    const now_ms = self.options.clock.now();
    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const table = &config_ref.ptr.table;
    const pending = &self.pending[index];
    const recheck = table.recheck(pending.question.ingress, routeQuestionFromClient(&pending.question), pending.decision);
    if (!recheck.valid) {
        abortPendingLookup(self, lookup_id, .refused, .denied, pending.explanation);
        return;
    }
    const disposition = routes.handleUpstreamOutcome(recheck.decision, outcome);
    if (disposition.health_event) recordHealth(self, health_kind, now_ms);

    if (disposition.retry_same_destination and
        pending.current_sends < self.current.config.limits.max_sends_per_endpoint and
        pending.total_attempts < self.current.config.limits.max_total_sends and
        now_ms < pending.deadline_ms)
    {
        sendAttempt(self, lookup_id, pending.current_transport);
        return;
    }
    if (disposition.failover_endpoint) |endpoint| {
        if (!pending.failover_attempted and pending.total_attempts < self.current.config.limits.max_total_sends) {
            if (table.isEndpointSelfTarget(endpoint)) {
                recordHealth(self, .integrity_reject, now_ms);
                abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
                return;
            }
            pending.current_endpoint = endpoint;
            pending.current_kind = .local_router;
            pending.current_transport = .udp;
            pending.current_sends = 0;
            pending.failover_attempted = true;
            pending.waiting = false;
            pending.pending_token = 0;
            sendAttempt(self, lookup_id, .udp);
            return;
        }
    }
    abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
}

const CompletionKind = enum { usable, failed_response };

fn completePendingWithReply(
    self: *Service,
    lookup_id: cache.LookupId,
    spec: cache.ReplySpec,
    completion_kind: CompletionKind,
    planned_decision: routes.Decision,
    explanation: DecisionExplanation,
) void {
    const pending_index = findPending(self, lookup_id) orelse return;
    const leader_ticket = self.pending[pending_index].leader_ticket;
    const now_ms = self.options.clock.now();
    var report = self.coalescer.complete(lookup_id, .{ .reply = spec }, now_ms) catch {
        abortPendingLookup(self, lookup_id, .servfail, .failed, explanation);
        return;
    };
    defer report.deinit();
    const owned = report.reply orelse {
        abortPendingLookup(self, lookup_id, .servfail, .failed, explanation);
        return;
    };
    self.pending[pending_index].active = false;

    var aliases: [cache.hard_max_cname_names][]const u8 = undefined;
    var alias_count: usize = 0;
    for (owned.cnameChain()) |name| {
        if (alias_count >= aliases.len) break;
        aliases[alias_count] = name.slice();
        alias_count += 1;
    }

    var config_ref = self.acquireConfig();
    defer config_ref.release();
    var policy_ref = self.policy_engine.acquire();
    defer policy_ref.release();
    var list_reader = self.blocklist_manager.acquire();
    defer if (list_reader) |*reader| reader.deinit();
    const list_view = if (list_reader) |*reader| reader.view() else null;

    for (report.deliveries) |delivery| {
        const waiter_index = findWaiter(self, lookup_id, delivery.ticket) orelse continue;
        const waiter = &self.waiters[waiter_index];
        const stats_ticket = waiter.stats_ticket;
        const client = waiter.question;
        const waiter_explanation = waiter.explanation;
        waiter.active = false;
        deliverCompletionWaiter(
            self,
            stats_ticket,
            &client,
            owned,
            aliases[0..alias_count],
            completion_kind,
            planned_decision,
            waiter_explanation,
            &config_ref.ptr.config,
            &config_ref.ptr.table,
            policy_ref,
            list_view,
            now_ms,
            delivery.ticket == leader_ticket,
        );
    }
}

fn deliverCompletionWaiter(
    self: *Service,
    stats_ticket: stats.Ticket,
    client: *const ClientQuestion,
    owned: cache.OwnedReply,
    aliases: []const []const u8,
    completion_kind: CompletionKind,
    planned_decision: routes.Decision,
    initial_explanation: DecisionExplanation,
    config: *const Config,
    table: *const routes.RouteTable,
    policy_ref: policy.SnapshotRef,
    list_view: ?*const blocklist.View,
    now_ms: u64,
    is_leader: bool,
) void {
    var explanation = initial_explanation;
    const recheck = table.recheck(client.ingress, routeQuestionFromClient(client), planned_decision);
    if (!recheck.valid) {
        explanation.response_code = .refused;
        explanation.allowed = false;
        deliverSynthetic(self, stats_ticket, client, .refused, .{ .access_denied = true, .lookup = .failed }, explanation, false);
        return;
    }
    const identity = resolveIdentity(self, config, table, client.ingress, now_ms);
    var policy_context = initialPolicyContext(self, identity, policy_ref.revision());
    const filter = evaluateNamesWithSnapshot(
        self,
        policy_ref,
        list_view,
        identity,
        explanation.view_id,
        client.canonical_name.asSlice(),
        aliases,
        now_ms,
        &policy_context,
    );
    addExplanationPolicy(&explanation, filter, policy_context);
    if (filter.kind == .denied) {
        explanation.response_code = .refused;
        explanation.allowed = false;
        deliverSynthetic(self, stats_ticket, client, .refused, .{ .access_denied = true, .lookup = .failed }, explanation, false);
        return;
    }
    if (filter.kind == .blocked) {
        explanation.response_code = .refused;
        explanation.allowed = false;
        deliverSynthetic(self, stats_ticket, client, .refused, .{ .filter_blocked = true, .lookup = .failed }, explanation, false);
        return;
    }

    const terminal: stats.Terminal = switch (completion_kind) {
        .usable => .{ .lookup = if (is_leader) .forwarded else .coalesced },
        .failed_response => .{ .lookup = .failed, .follower_failed = !is_leader },
    };
    explanation.cached = false;
    explanation.coalesced = completion_kind == .usable and !is_leader;
    explanation.response_code = typeResponseCode(@truncate(owned.rcode));
    deliverPayload(self, stats_ticket, client, owned.payloadSlice(), 0, terminal, explanation);
}

fn readU32(bytes: []const u8, pos: usize) u32 {
    return (@as(u32, bytes[pos]) << 24) |
        (@as(u32, bytes[pos + 1]) << 16) |
        (@as(u32, bytes[pos + 2]) << 8) |
        @as(u32, bytes[pos + 3]);
}

fn responseNeedsOriginal(message: *const wire.Message) bool {
    const sections = [_][]const wire.Record{ message.answers, message.authorities };
    for (sections) |records| {
        for (records) |record| {
            switch (record.data) {
                .unknown => |raw| {
                    if (record.rtype != 6) return true;
                    if (raw.len == 0) continue;
                    if ((raw[0] & 0xc0) == 0xc0) return true;
                    if (raw[0] == 0) {
                        if (raw.len > 1 and (raw[1] & 0xc0) == 0xc0) return true;
                    } else if (raw[0] <= 63) {
                        const next_name = 1 + @as(usize, raw[0]);
                        if (next_name < raw.len and (raw[next_name] & 0xc0) == 0xc0) return true;
                    }
                },
                else => {},
            }
        }
    }
    return false;
}

fn prepareResponsePayload(
    self: *Service,
    message: *wire.Message,
    client: *const ClientQuestion,
    original_bytes: []const u8,
    payload_out: *?[]u8,
    ttl_out: *[wire.max_total_records]u32,
    ttl_count: *usize,
    ttl_offsets_out: *[wire.max_total_records]u16,
    ttl_offsets_count: *usize,
    soa_out: *?cache.Soa,
    has_data_answer: *bool,
    preserve_original: *bool,
) !void {
    ttl_count.* = 0;
    ttl_offsets_count.* = 0;
    soa_out.* = null;
    has_data_answer.* = false;
    for (message.answers) |record| {
        if (ttl_count.* >= ttl_out.len) return error.TooManyRecords;
        ttl_out[ttl_count.*] = record.ttl;
        ttl_count.* += 1;
        if (client.qtype == 255 or record.rtype == client.qtype) has_data_answer.* = true;
    }
    for (message.authorities) |record| {
        if (ttl_count.* >= ttl_out.len) return error.TooManyRecords;
        ttl_out[ttl_count.*] = record.ttl;
        ttl_count.* += 1;
        if (record.rtype == 6 and soa_out.* == null) {
            switch (record.data) {
                .unknown => |raw| {
                    if (raw.len >= 22) {
                        soa_out.* = .{
                            .ttl_sec = record.ttl,
                            .minimum_sec = readU32(raw, raw.len - 4),
                        };
                    }
                },
                else => {},
            }
        }
    }
    preserve_original.* = responseNeedsOriginal(message);
    if (preserve_original.*) {
        // Unknown RDATA and compressed SOA names are delivered byte-for-byte
        // but never cached: re-encoding opaque compressed data could create
        // dangling compression pointers.
        payload_out.* = try self.allocator.dupe(u8, original_bytes);
        return;
    }
    // Additional records and upstream OPT options are deliberately excluded
    // from cache payloads. They are not needed to answer the original
    // question and must not create unrelated cache state.
    message.additionals = &.{};
    message.edns = null;
    message.header.setAd(false);
    const encoded = try wire.encodeMessageAlloc(self.allocator, message, wire.max_message_len);
    errdefer self.allocator.free(encoded);
    ttl_offsets_count.* = wire.collectTtlOffsets(encoded, ttl_offsets_out) catch 0;
    payload_out.* = encoded;
}

fn handleAttemptResponse(self: *Service, lookup_id: cache.LookupId, meta: ResponseMeta, bytes: []const u8) void {
    const index = findPending(self, lookup_id) orelse return;
    const pending = &self.pending[index];
    pending.waiting = false;
    pending.pending_token = 0;
    const endpoint = pending.current_endpoint;
    const transport = pending.current_transport;
    const upstream_id = pending.upstream_id;
    const question = pending.question;

    const expected_tls_name = pending.tls_server_name[0..pending.tls_server_name_len];
    if (verifyResponseMeta(meta, endpoint, transport, expected_tls_name)) |failure| {
        self.integrity_rejections +|= 1;
        handleTransportFailure(self, lookup_id, failure);
        return;
    }

    var message = validateUpstreamMessage(self, bytes, &question, upstream_id) catch {
        self.integrity_rejections +|= 1;
        handleAttemptFailure(self, lookup_id, .wrong_source, .integrity_reject);
        return;
    };
    defer message.deinit(self.allocator);

    const now_ms = self.options.clock.now();
    if (message.header.tc()) {
        if (transport == .udp and pending.current_sends < self.current.config.limits.max_sends_per_endpoint and
            pending.total_attempts < self.current.config.limits.max_total_sends)
        {
            // A truncated UDP answer is never handed to the cache. Retry the
            // same authorized endpoint over TCP.
            sendAttempt(self, lookup_id, .tcp);
            return;
        }
        self.integrity_rejections +|= 1;
        handleAttemptFailure(self, lookup_id, .wrong_source, .integrity_reject);
        return;
    }

    var aliases: [cache.hard_max_cname_names][]const u8 = undefined;
    const alias_count = collectCnameTargets(&message, &aliases) catch {
        recordHealth(self, .alias_boundary_reject, now_ms);
        abortPendingLookup(self, lookup_id, .refused, .blocked, pending.explanation);
        return;
    };

    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const table = &config_ref.ptr.table;
    const recheck = table.recheck(question.ingress, routeQuestionFromClient(&question), pending.decision);
    if (!recheck.valid) {
        abortPendingLookup(self, lookup_id, .refused, .denied, pending.explanation);
        return;
    }
    if (!aliasesWithinRoute(table, &question, recheck.decision, aliases[0..alias_count])) {
        recordHealth(self, .alias_boundary_reject, now_ms);
        abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
        return;
    }

    var policy_ref = self.policy_engine.acquire();
    defer policy_ref.release();
    var list_reader = self.blocklist_manager.acquire();
    defer if (list_reader) |*reader| reader.deinit();
    const list_view = if (list_reader) |*reader| reader.view() else null;
    const identity = resolveIdentity(self, &config_ref.ptr.config, table, question.ingress, now_ms);
    var policy_context = initialPolicyContext(self, identity, policy_ref.revision());
    if (alias_count >= self.policy_engine.limits.max_aliases) {
        abortPendingLookup(self, lookup_id, .refused, .blocked, pending.explanation);
        return;
    }
    const filter = evaluateNamesWithSnapshot(
        self,
        policy_ref,
        list_view,
        identity,
        pending.explanation.view_id,
        question.canonical_name.asSlice(),
        aliases[0..alias_count],
        now_ms,
        &policy_context,
    );
    if (filter.kind == .denied) {
        abortPendingLookup(self, lookup_id, .refused, .denied, pending.explanation);
        return;
    }
    if (filter.kind == .blocked) {
        abortPendingLookup(self, lookup_id, .refused, .blocked, pending.explanation);
        return;
    }

    var payload: ?[]u8 = null;
    defer if (payload) |bytes_to_free| self.allocator.free(bytes_to_free);
    var ttl_values: [wire.max_total_records]u32 = undefined;
    var ttl_count: usize = 0;
    var ttl_offsets: [wire.max_total_records]u16 = undefined;
    var ttl_offsets_count: usize = 0;
    var soa: ?cache.Soa = null;
    var has_data_answer = false;
    var preserve_original = false;
    prepareResponsePayload(self, &message, &question, bytes, &payload, &ttl_values, &ttl_count, &ttl_offsets, &ttl_offsets_count, &soa, &has_data_answer, &preserve_original) catch {
        abortPendingLookup(self, lookup_id, .servfail, .failed, pending.explanation);
        return;
    };
    const rcode = message.header.rcode();
    const spec = cache.ReplySpec{
        .payload = payload.?,
        .rcode = @as(u16, rcode),
        .flags = .{
            .truncated = false,
            .authoritative = message.header.aa(),
            .recursion_available = message.header.ra(),
            .authentic_data = false,
            .checking_disabled = message.header.cd(),
        },
        .ttl_values_sec = ttl_values[0..ttl_count],
        .ttl_offsets = ttl_offsets[0..ttl_offsets_count],
        .soa = soa,
        .nodata = rcode == 0 and !has_data_answer,
        .cname_chain = aliases[0..alias_count],
    };

    const usable = rcode == 0 or rcode == 3;
    if (usable and !preserve_original and !pending.policy_context.bypassExpiredAt(now_ms) and pending.cache_key_valid and pending.route_generation == config_ref.ptr.generation and
        pending.policy_context.revision == policy_ref.revision() and
        pending.policy_context.pause_generation == self.control_generation)
    {
        _ = self.cache_store.put(&pending.cache_key, spec, now_ms) catch {};
    }
    const completion_kind: CompletionKind = if (usable) .usable else .failed_response;
    completePendingWithReply(self, lookup_id, spec, completion_kind, recheck.decision, pending.explanation);
}

fn attachWaiter(
    self: *Service,
    handle: cache.LookupHandle,
    client: ClientQuestion,
    stats_ticket: stats.Ticket,
    explanation: DecisionExplanation,
) ?usize {
    for (self.waiters, 0..) |*slot, index| {
        if (slot.active) continue;
        slot.* = .{
            .active = true,
            .ticket = handle.ticket,
            .lookup_id = handle.lookup_id,
            .stats_ticket = stats_ticket,
            .question = client,
            .explanation = explanation,
        };
        return index;
    }
    return null;
}

fn findFreePending(self: *Service) ?usize {
    for (self.pending, 0..) |slot, index| {
        if (!slot.active) return index;
    }
    return null;
}

fn serviceSubmit(self: *Service, input: QueryInput) SubmitStatus {
    if (self.shutting_down) {
        self.worker.recordDropped();
        return .shutting_down;
    }
    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const config = &config_ref.ptr.config;
    const now_ms = self.options.clock.now();

    if (input.wire.len == 0 or input.wire.len > wire.max_message_len) {
        self.worker.recordMalformed();
        return .malformed;
    }
    if (input.wire.len > config.limits.max_query_bytes) {
        self.worker.recordDropped();
        return .dropped;
    }

    var message = wire.decodeQuery(self.allocator, input.wire) catch |err| {
        if (err == error.OutOfMemory) self.worker.recordDropped() else self.worker.recordMalformed();
        return if (err == error.OutOfMemory) .dropped else .malformed;
    };
    defer message.deinit(self.allocator);
    if (message.question == null or message.header.opcode() != 0) {
        self.worker.recordMalformed();
        return .malformed;
    }

    var client = clientQuestionFromMessage(self, config, input, &message, now_ms);
    const decision = config_ref.ptr.table.decide(client.ingress, routeQuestionFromClient(&client));
    client.view_id = if (decision.view) |view| config.viewIdForName(view.slice()) orelse 0 else 0;
    const identity = resolveIdentity(self, config, &config_ref.ptr.table, client.ingress, now_ms);
    const stats_ticket = self.worker.admit(identity.host_key, client.view_id, now_ms) catch {
        self.worker.recordDropped();
        return .dropped;
    };
    var explanation = explanationForDecision(config, decision, identity);

    if (config.enrichment_enabled and decision.view != null and decision.result == .noerror) {
        noteObservedClient(self, config, client.ingress, client.view_id, now_ms);
    }

    if (client.deadline_ms <= now_ms) {
        explanation.response_code = .servfail;
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    }

    if (decision.destination == null) {
        explanation.allowed = false;
        switch (decision.result) {
            .nxdomain => {
                explanation.local = true;
                explanation.response_code = .nxdomain;
                deliverSynthetic(self, stats_ticket, &client, .nxdomain, .{ .lookup = .local }, explanation, true);
            },
            .refused => {
                explanation.response_code = .refused;
                deliverSynthetic(self, stats_ticket, &client, .refused, .{ .access_denied = true, .lookup = .failed }, explanation, false);
            },
            .servfail, .noerror => {
                explanation.response_code = .servfail;
                deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
            },
        }
        return .replied;
    }

    var policy_ref = self.policy_engine.acquire();
    defer policy_ref.release();
    var list_reader = self.blocklist_manager.acquire();
    defer if (list_reader) |*reader| reader.deinit();
    const list_view = if (list_reader) |*reader| reader.view() else null;
    if (findReentry(self, &client, decision)) |loop_lookup| {
        recordHealth(self, .loop_detected, now_ms);
        abortPendingLookup(self, loop_lookup, .servfail, .failed, explanation);
        explanation.response_code = .servfail;
        explanation.allowed = false;
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    }

    var policy_context = initialPolicyContext(self, identity, policy_ref.revision());
    var filter = evaluateNamesWithSnapshot(
        self,
        policy_ref,
        list_view,
        identity,
        client.view_id,
        client.canonical_name.asSlice(),
        &.{},
        now_ms,
        &policy_context,
    );
    addExplanationPolicy(&explanation, filter, policy_context);
    if (filter.kind == .denied) {
        explanation.response_code = .refused;
        explanation.allowed = false;
        deliverSynthetic(self, stats_ticket, &client, .refused, .{ .access_denied = true, .lookup = .failed }, explanation, false);
        return .replied;
    }
    if (filter.kind == .blocked) {
        explanation.response_code = .refused;
        explanation.allowed = false;
        deliverSynthetic(self, stats_ticket, &client, .refused, .{ .filter_blocked = true, .lookup = .failed }, explanation, false);
        return .replied;
    }

    const local_match = findLocalRecord(config, client.canonical_name.asSlice(), client.qtype);
    if (local_match == .record) {
        const record_index = findLocalRecordIndex(config, client.canonical_name.asSlice(), client.qtype).?;
        const record = &config.local_records[record_index].record;
        if (record.qtype == .cname) {
            const target = record.data.cname.slice();
            const alias_list = [_][]const u8{target};
            if (!aliasesWithinRoute(&config_ref.ptr.table, &client, decision, alias_list[0..])) {
                recordHealth(self, .alias_boundary_reject, now_ms);
                deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
                return .replied;
            }
            filter = evaluateNamesWithSnapshot(self, policy_ref, list_view, identity, client.view_id, client.canonical_name.asSlice(), alias_list[0..], now_ms, &policy_context);
            addExplanationPolicy(&explanation, filter, policy_context);
            if (filter.kind == .denied) {
                explanation.response_code = .refused;
                deliverSynthetic(self, stats_ticket, &client, .refused, .{ .access_denied = true, .lookup = .failed }, explanation, false);
                return .replied;
            }
            if (filter.kind == .blocked) {
                explanation.response_code = .refused;
                deliverSynthetic(self, stats_ticket, &client, .refused, .{ .filter_blocked = true, .lookup = .failed }, explanation, false);
                return .replied;
            }
        }
        explanation.local = true;
        deliverLocalRecord(self, stats_ticket, &client, record, explanation);
        return .replied;
    }
    if (local_match == .owner_exists) {
        explanation.local = true;
        explanation.response_code = .noerror;
        deliverSynthetic(self, stats_ticket, &client, .noerror, .{ .lookup = .local }, explanation, true);
        return .replied;
    }

    const key = makeCacheKey(self, &client, &message, client.view_id, decision.generation, policy_context) catch {
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    };
    const maybe_cached = self.cache_store.lookupView(&key, now_ms) catch {
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    };
    if (maybe_cached) |cached| {
        const recheck = config_ref.ptr.table.recheck(client.ingress, routeQuestionFromClient(&client), decision);
        if (!recheck.valid) {
            explanation.response_code = .refused;
            explanation.allowed = false;
            deliverSynthetic(self, stats_ticket, &client, .refused, .{ .access_denied = true, .lookup = .failed }, explanation, false);
            return .replied;
        }
        var aliases: [cache.hard_max_cname_names][]const u8 = undefined;
        var alias_count: usize = 0;
        for (cached.cname_chain) |name| {
            if (alias_count >= aliases.len) break;
            aliases[alias_count] = name.slice();
            alias_count += 1;
        }
        if (!aliasesWithinRoute(&config_ref.ptr.table, &client, decision, aliases[0..alias_count])) {
            recordHealth(self, .alias_boundary_reject, now_ms);
            deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
            return .replied;
        }
        filter = evaluateNamesWithSnapshot(self, policy_ref, list_view, identity, client.view_id, client.canonical_name.asSlice(), aliases[0..alias_count], now_ms, &policy_context);
        addExplanationPolicy(&explanation, filter, policy_context);
        if (filter.kind == .denied) {
            explanation.response_code = .refused;
            explanation.allowed = false;
            deliverSynthetic(self, stats_ticket, &client, .refused, .{ .access_denied = true, .lookup = .failed }, explanation, false);
            return .replied;
        }
        if (filter.kind == .blocked) {
            explanation.response_code = .refused;
            explanation.allowed = false;
            deliverSynthetic(self, stats_ticket, &client, .refused, .{ .filter_blocked = true, .lookup = .failed }, explanation, false);
            return .replied;
        }
        explanation.cached = true;
        explanation.coalesced = false;
        explanation.response_code = typeResponseCode(@truncate(cached.rcode));
        deliverCachedView(self, stats_ticket, &client, &cached, .{ .lookup = .cached }, explanation);
        if (cached.prefetch_due) {
            startPrefetch(self, &key, &client, decision, policy_context, explanation, config);
        }
        return .replied;
    }

    if (countPendingForPeer(self, &client) >= config.limits.max_pending_per_peer) {
        recordHealth(self, .queue_full, now_ms);
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    }

    const coalesce_key = uniqueCoalesceKey(self, key);
    const join_result = self.coalescer.join(.{
        .key = &coalesce_key,
        .client = .{ .id = client.client_id, .transport = client.client_transport, .udp_budget = client.udp_budget },
        .now_ms = now_ms,
        .origin = .client,
    }) catch |err| {
        if (err == error.SelfWait) recordHealth(self, .loop_detected, now_ms) else recordHealth(self, .queue_full, now_ms);
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    };

    const handle = switch (join_result) {
        .leader => |value| value,
        .follower => |value| value,
    };
    const waiter_index = attachWaiter(self, handle, client, stats_ticket, explanation) orelse {
        _ = self.coalescer.cancel(handle);
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    };
    _ = waiter_index;

    switch (join_result) {
        .follower => {
            if (findWaiter(self, handle.lookup_id, handle.ticket)) |index| self.waiters[index].explanation.coalesced = true;
            return .pending;
        },
        .leader => {
            const pending_index = findFreePending(self) orelse {
                _ = self.coalescer.cancel(handle);
                if (findWaiter(self, handle.lookup_id, handle.ticket)) |index| self.waiters[index].active = false;
                deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
                return .replied;
            };
            const destination = decision.destination.?;
            self.pending[pending_index] = .{
                .active = true,
                .lookup_id = handle.lookup_id,
                .leader_ticket = handle.ticket,
                .coalesce_key = coalesce_key,
                .cache_key = key,
                .cache_key_valid = true,
                .question = client,
                .decision = decision,
                .route_generation = decision.generation,
                .policy_context = policy_context,
                .explanation = explanation,
                .created_at_ms = now_ms,
                .deadline_ms = client.deadline_ms,
                .current_endpoint = destination.endpoint,
                .current_kind = destination.kind,
                .current_transport = primaryTransport(config, destination.kind),
            };
            sendAttempt(self, handle.lookup_id, null);
            if (findPending(self, handle.lookup_id) != null) return .pending;
            return .replied;
        },
    }
}

fn serviceDeliverUpstreamFailure(self: *Service, token: u64, failure: TransportFailure) bool {
    if (token == 0) return false;
    const now_ms = self.options.clock.now();
    for (self.pending) |slot| {
        if (!slot.active or !slot.waiting or slot.pending_token != token) continue;
        const index = findPending(self, slot.lookup_id) orelse return false;
        const pending = &self.pending[index];
        pending.waiting = false;
        pending.pending_token = 0;
        if (now_ms >= pending.attempt_deadline_ms) {
            self.integrity_rejections +|= 1;
            handleAttemptFailure(self, pending.lookup_id, .timeout, .upstream_failure);
            return true;
        }
        handleTransportFailure(self, pending.lookup_id, failure);
        return true;
    }
    for (self.enrichment) |*entry| {
        if (!entry.active or !entry.waiting or entry.pending_token != token) continue;
        entry.waiting = false;
        entry.pending_token = 0;
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return true;
    }
    return false;
}

fn serviceDeliverUpstream(self: *Service, token: u64, meta: ResponseMeta, bytes: []const u8) bool {
    if (token == 0) return false;
    const now_ms = self.options.clock.now();
    for (self.pending) |slot| {
        if (!slot.active or !slot.waiting or slot.pending_token != token) continue;
        if (now_ms >= slot.attempt_deadline_ms) {
            self.integrity_rejections +|= 1;
            handleAttemptFailure(self, slot.lookup_id, .timeout, .upstream_failure);
            return false;
        }
        handleAttemptResponse(self, slot.lookup_id, meta, bytes);
        return true;
    }
    for (self.enrichment) |*entry| {
        if (!entry.active or !entry.waiting or entry.pending_token != token) continue;
        if (now_ms >= entry.attempt_deadline_ms) {
            entry.waiting = false;
            entry.pending_token = 0;
            self.enrichment_counters.failed +|= 1;
            scheduleEnrichmentBackoff(self, entry, now_ms);
            return false;
        }
        handleEnrichmentResponse(self, entry, meta, bytes);
        return true;
    }
    self.integrity_rejections +|= 1;
    return false;
}

fn cancelWaiterIndex(self: *Service, index: usize, deliver_timeout: bool) void {
    const waiter = &self.waiters[index];
    if (!waiter.active) return;
    const lookup_id = waiter.lookup_id;
    const ticket = waiter.ticket;
    const stats_ticket = waiter.stats_ticket;
    const client = waiter.question;
    var explanation = waiter.explanation;
    waiter.active = false;
    const cancellation = self.coalescer.cancel(.{ .lookup_id = lookup_id, .ticket = ticket });
    switch (cancellation) {
        .leader_promoted => |promoted| {
            if (findPending(self, lookup_id)) |pending_index| self.pending[pending_index].leader_ticket = promoted.ticket;
        },
        .lookup_removed => {
            if (findPending(self, lookup_id)) |pending_index| {
                const pending = &self.pending[pending_index];
                const endpoint = pending.current_endpoint;
                const token = pending.pending_token;
                const waiting = pending.waiting;
                pending.active = false;
                pending.waiting = false;
                pending.pending_token = 0;
                if (waiting and token != 0) self.options.transport.cancel(endpoint, token);
            }
        },
        else => {},
    }
    if (deliver_timeout) {
        explanation.response_code = .servfail;
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
    } else {
        _ = self.worker.complete(stats_ticket, .{ .lookup = .failed }) catch {};
    }
}

fn serviceCancelTag(self: *Service, tag: u64) bool {
    var cancelled = false;
    for (self.waiters, 0..) |slot, index| {
        if (slot.active and slot.question.client_tag == tag) {
            cancelWaiterIndex(self, index, false);
            cancelled = true;
        }
    }
    return cancelled;
}

fn serviceTick(self: *Service) void {
    if (self.shutting_down) return;
    const now_ms = self.options.clock.now();
    for (self.waiters, 0..) |slot, index| {
        if (slot.active and slot.question.deadline_ms <= now_ms) cancelWaiterIndex(self, index, true);
    }
    for (self.pending) |*slot| {
        if (!slot.active) continue;
        if (now_ms >= slot.deadline_ms) {
            abortPendingLookup(self, slot.lookup_id, .servfail, .failed, slot.explanation);
            continue;
        }
        if (slot.waiting and now_ms >= slot.attempt_deadline_ms) {
            slot.waiting = false;
            slot.pending_token = 0;
            handleAttemptFailure(self, slot.lookup_id, .timeout, .upstream_failure);
        }
    }
    for (self.enrichment) |*entry| {
        if (entry.active and entry.waiting and now_ms >= entry.attempt_deadline_ms) {
            entry.waiting = false;
            entry.pending_token = 0;
            self.enrichment_counters.failed +|= 1;
            scheduleEnrichmentBackoff(self, entry, now_ms);
        }
    }
    processEnrichment(self, now_ms);
}

fn serviceSwapConfig(self: *Service, new_config: Config, now_ms: u64) !void {
    try new_config.validate();
    var old_ref = self.acquireConfig();
    defer old_ref.release();
    if (!Config.sameStatic(&old_ref.ptr.config, &new_config)) return error.InvalidConfig;
    const next_generation = addCheckedU64(old_ref.ptr.generation, 1) orelse return error.Overflow;
    const new_table = try new_config.routes.compile(next_generation);
    const snapshot = try self.allocator.create(ConfigSnapshot);
    errdefer self.allocator.destroy(snapshot);
    snapshot.* = .{
        .allocator = self.allocator,
        .generation = next_generation,
        .config = new_config,
        .table = new_table,
    };

    self.gate.lock();
    const old = self.current;
    self.current = snapshot;
    self.gate.unlock();
    old.release();
    self.cache_store.clear();
    self.control_generation +|= 1;

    for (self.pending) |*pending| {
        if (!pending.active) continue;
        const recheck = snapshot.table.recheck(pending.question.ingress, routeQuestionFromClient(&pending.question), pending.decision);
        if (!recheck.valid) {
            abortPendingLookup(self, pending.lookup_id, .refused, .denied, pending.explanation);
        } else if (pending.current_kind == .public_upstream and
            (pending.current_transport != new_config.public_transport or
                !std.mem.eql(u8, pending.tls_server_name[0..pending.tls_server_name_len], new_config.publicTlsName()) or
                !std.mem.eql(u8, pending.http_path[0..pending.http_path_len], new_config.publicHttpPath())))
        {
            // Route rechecks cover the IP and port, not the encrypted endpoint identity.
            abortPendingLookup(self, pending.lookup_id, .servfail, .failed, pending.explanation);
        }
    }
    recordHealth(self, .config_swapped, now_ms);
}

fn serviceApplyPolicyOperation(self: *Service, operation: policy.Operation, now_ms: u64) !policy.OpResult {
    const result = try self.policy_engine.apply(operation, .{ .boottime_ms = now_ms });
    const has_effect = switch (result.effect) {
        .none => false,
        else => true,
    };
    if (result.status == .applied and (result.changed or has_effect)) {
        self.control_generation +|= 1;
        switch (result.effect) {
            .flush => self.cache_store.clear(),
            else => {},
        }
        self.snapshot_tracker.markPolicyChanged(result.revision, now_ms);
        notifyHook(self, .{ .policy_changed = .{ .revision = result.revision, .at_ms = now_ms } });
    }
    return result;
}

fn finishBlocklistInstall(self: *Service, outcome: blocklist.InstallOutcome) blocklist.InstallOutcome {
    const now_ms = self.options.clock.now();
    switch (outcome) {
        .installed => {
            self.control_generation +|= 1;
            self.snapshot_tracker.markPolicyChanged(self.policy_engine.currentRevision(), now_ms);
            notifyHook(self, .{ .policy_changed = .{ .revision = self.policy_engine.currentRevision(), .at_ms = now_ms } });
        },
        .rejected => recordHealth(self, .blocklist_rejected, now_ms),
    }
    return outcome;
}

fn serviceObserveLease(self: *Service, observation: LeaseObservation) !void {
    const now_ms = self.options.clock.now();
    if (observation.lease_epoch == 0) return error.InvalidLeaseEpoch;
    const observed_at = if (observation.observed_at_ms == 0) now_ms else observation.observed_at_ms;
    if (observation.valid_until_ms <= observed_at) return error.InvalidLease;
    if (observation.group_ids.len > max_identity_groups) return error.TooManyGroups;
    var config_ref = self.acquireConfig();
    defer config_ref.release();
    if (config_ref.ptr.config.viewNameForId(observation.view_id) == null) return error.UnknownView;

    _ = try self.host_dir.observeLease(.{
        .space = observation.view_id,
        .ip = toTypesIp(observation.source),
        .epoch = observation.lease_epoch,
        .valid_until_ms = observation.valid_until_ms,
        .observed_at_ms = observed_at,
        .registry_id = observation.registry_id,
        .ptr_hint = null,
        .hostname_hint = null,
    });

    var selected: ?*IdentityBinding = null;
    var free: ?*IdentityBinding = null;
    for (self.bindings) |*binding| {
        if (binding.used and binding.space == observation.view_id and binding.ip.eql(observation.source)) {
            selected = binding;
            break;
        }
        if (!binding.used and free == null) free = binding;
    }
    if (selected == null) selected = free;
    if (selected == null) {
        for (self.bindings) |*binding| {
            if (binding.used and now_ms >= binding.valid_until_ms) {
                selected = binding;
                break;
            }
        }
    }
    const binding = selected orelse return error.DirectoryFull;
    binding.* = .{
        .used = true,
        .space = observation.view_id,
        .ip = observation.source,
        .lease_epoch = observation.lease_epoch,
        .valid_until_ms = observation.valid_until_ms,
        .device_id = observation.device_id,
        .registry_id = observation.registry_id,
        .group_count = @intCast(observation.group_ids.len),
    };
    if (observation.group_ids.len > 0) @memcpy(binding.groups[0..observation.group_ids.len], observation.group_ids);
    if (config_ref.ptr.config.enrichment_enabled) {
        enqueueEnrichment(self, observation.listener_id, observation.view_id, observation.source, observation.lease_epoch, now_ms);
    }
}

fn noteObservedClient(self: *Service, config: *const Config, ingress: routes.Ingress, view_id: types.ViewId, now_ms: u64) void {
    if (!config.enrichment_enabled or view_id == 0) return;
    enqueueEnrichment(self, ingress.listener_id, view_id, ingress.source, ingress.lease_epoch, now_ms);
}

fn enqueueEnrichment(self: *Service, listener_id: ?u16, view_id: types.ViewId, source: routes.IpAddress, lease_epoch: u32, now_ms: u64) void {
    for (self.enrichment) |*entry| {
        if (!entry.active or entry.view_id != view_id or !entry.source.eql(source)) continue;
        if (entry.lease_epoch == lease_epoch or lease_epoch == 0) {
            self.enrichment_counters.deduped +|= 1;
            return;
        }
        entry.listener_id = listener_id;
        entry.lease_epoch = lease_epoch;
        entry.due_at_ms = now_ms;
        entry.next_backoff_ms = self.current.config.limits.enrichment_backoff_base_ms;
        entry.attempts = 0;
        entry.waiting = false;
        entry.pending_token = 0;
        entry.complete = false;
        self.enrichment_counters.observed +|= 1;
        self.enrichment_counters.queued +|= 1;
        return;
    }
    for (self.enrichment) |*entry| {
        if (entry.active) continue;
        entry.* = .{
            .active = true,
            .view_id = view_id,
            .listener_id = listener_id,
            .source = source,
            .lease_epoch = lease_epoch,
            .due_at_ms = now_ms,
            .next_backoff_ms = self.current.config.limits.enrichment_backoff_base_ms,
        };
        self.enrichment_counters.observed +|= 1;
        self.enrichment_counters.queued +|= 1;
        return;
    }
    self.enrichment_counters.queue_full +|= 1;
}

fn scheduleEnrichmentBackoff(self: *Service, entry: *EnrichmentEntry, now_ms: u64) void {
    const limits = self.current.config.limits;
    var backoff = entry.next_backoff_ms;
    if (backoff == 0) backoff = limits.enrichment_backoff_base_ms;
    entry.due_at_ms = clampAdd(now_ms, backoff);
    entry.next_backoff_ms = @min(clampAdd(backoff, backoff), limits.enrichment_backoff_max_ms);
    entry.complete = false;
}

fn reverseName(out: []u8, address: routes.IpAddress) ![]const u8 {
    return switch (address) {
        .v4 => |bytes| try std.fmt.bufPrint(out, "{d}.{d}.{d}.{d}.in-addr.arpa.", .{ bytes[3], bytes[2], bytes[1], bytes[0] }),
        .v6 => |bytes| blk: {
            const hex = "0123456789abcdef";
            var pos: usize = 0;
            var index: usize = 16;
            while (index > 0) : (index -= 1) {
                const byte = bytes[index - 1];
                if (pos + 5 >= out.len) return error.BufferTooSmall;
                out[pos] = hex[byte & 0x0f];
                out[pos + 1] = '.';
                out[pos + 2] = hex[byte >> 4];
                out[pos + 3] = '.';
                pos += 4;
            }
            const suffix = "ip6.arpa.";
            if (pos + suffix.len > out.len) return error.BufferTooSmall;
            @memcpy(out[pos .. pos + suffix.len], suffix);
            pos += suffix.len;
            break :blk out[0..pos];
        },
    };
}

fn encodeEnrichmentQuery(self: *Service, reverse_text: []const u8, upstream_id: u16) ![]u8 {
    const name = try wire.Name.parse(reverse_text);
    var message = wire.Message{};
    message.header.id = upstream_id;
    message.header.setQr(false);
    message.header.setRd(true);
    message.question = .{ .name = name, .original_name = name, .qtype = 12, .qclass = 1 };
    return wire.encodeMessageAlloc(self.allocator, &message, wire.max_message_len);
}

fn hasPtrAnswer(message: *const wire.Message) bool {
    for (message.answers) |record| {
        if (record.rtype == 12) return true;
    }
    return false;
}

fn handleEnrichmentResponse(self: *Service, entry: *EnrichmentEntry, meta: ResponseMeta, bytes: []const u8) void {
    const now_ms = self.options.clock.now();
    entry.waiting = false;
    entry.pending_token = 0;
    var reverse_buf: [128]u8 = undefined;
    const reverse_text = reverseName(&reverse_buf, entry.source) catch {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const decision = config_ref.ptr.table.decide(.{ .listener_id = entry.listener_id, .source = entry.source }, .{ .name = reverse_text, .qtype = .ptr });
    const destination = decision.destination orelse {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    if (verifyResponseMeta(meta, destination.endpoint, .udp, "") != null) {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    }
    const name = wire.Name.parse(reverse_text) catch {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    const client = ClientQuestion{ .canonical_name = name, .original_name = name, .qtype = 12, .qclass = 1 };
    var message = validateUpstreamMessage(self, bytes, &client, entry.upstream_id) catch {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    defer message.deinit(self.allocator);
    if (message.header.rcode() == 0 and hasPtrAnswer(&message)) {
        entry.complete = true;
        self.enrichment_counters.positive +|= 1;
    } else {
        self.enrichment_counters.negative +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
    }
}

fn processEnrichment(self: *Service, now_ms: u64) void {
    if (!self.current.config.enrichment_enabled) return;
    var selected: ?*EnrichmentEntry = null;
    for (self.enrichment) |*entry| {
        if (entry.active and !entry.complete and !entry.waiting and entry.due_at_ms <= now_ms) {
            selected = entry;
            break;
        }
    }
    const entry = selected orelse return;
    if (now_ms < self.next_enrichment_ms) {
        self.enrichment_counters.rate_limited +|= 1;
        return;
    }
    self.next_enrichment_ms = clampAdd(now_ms, self.current.config.limits.enrichment_min_interval_ms);
    entry.attempts +|= 1;
    self.enrichment_counters.attempts +|= 1;
    self.worker.recordInternalEnrichment();

    var reverse_buf: [128]u8 = undefined;
    const reverse_text = reverseName(&reverse_buf, entry.source) catch {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const config = &config_ref.ptr.config;
    const decision = config_ref.ptr.table.decide(.{ .listener_id = entry.listener_id, .source = entry.source }, .{ .name = reverse_text, .qtype = .ptr });
    const destination = decision.destination orelse {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    if (decision.result != .noerror or destination.kind != .local_router) {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    }
    const upstream_id = nextRandomU16(self);
    entry.upstream_id = upstream_id;
    const query = encodeEnrichmentQuery(self, reverse_text, upstream_id) catch {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    defer self.allocator.free(query);
    const response_buf = self.allocator.alloc(u8, config.limits.max_upstream_response_bytes) catch {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    defer self.allocator.free(response_buf);
    const attempt_id = self.next_attempt_id;
    self.next_attempt_id +%= 1;
    entry.current_endpoint = destination.endpoint;
    self.internal_enrichment_sends +|= 1;
    self.enrichment_counters.physical_sends +|= 1;
    const request = ExchangeRequest{
        .service = self,
        .attempt_id = attempt_id,
        .listener_id = entry.listener_id,
        .endpoint = destination.endpoint,
        .transport = .udp,
        .view_id = entry.view_id,
        .now_ms = now_ms,
        .timeout_ms = config.limits.enrichment_timeout_ms,
        .tls_server_name = "",
        .upstream_id = upstream_id,
        .source_port = nextSourcePort(self),
        .query = query,
        .response_buf = response_buf,
    };
    const result = self.options.transport.exchange(&request);
    switch (result) {
        .pending => |pending| {
            entry.waiting = true;
            entry.pending_token = if (pending.token == 0) attempt_id else pending.token;
            entry.attempt_deadline_ms = clampAdd(now_ms, config.limits.enrichment_timeout_ms);
        },
        .failure => {
            self.enrichment_counters.failed +|= 1;
            scheduleEnrichmentBackoff(self, entry, now_ms);
        },
        .response => |response| {
            if (response.len == 0 or response.len > response_buf.len) {
                self.enrichment_counters.failed +|= 1;
                scheduleEnrichmentBackoff(self, entry, now_ms);
                return;
            }
            handleEnrichmentResponse(self, entry, response.meta, response_buf[0..response.len]);
        },
    }
}

fn flushStatsBatch(self: *Service) !void {
    var batch = try self.worker.flush(self.allocator);
    defer batch.deinit(self.allocator);
    _ = self.aggregator.mergeBatch(&batch);
}

fn serviceStatsSnapshot(self: *Service, allocator: std.mem.Allocator, now_ms: u64) !stats.Snapshot {
    try flushStatsBatch(self);
    const window_start = @min(self.last_stats_window_end_ms, now_ms);
    const meta = try self.snapshot_tracker.publish(now_ms, window_start, now_ms);
    self.last_stats_window_end_ms = now_ms;
    const snapshot = try self.aggregator.snapshot(allocator, meta);
    notifyHook(self, .{ .stats_published = meta });
    return snapshot;
}

fn serviceHealthSnapshot(self: *Service, now_ms: u64) HealthSnapshot {
    const status = self.blocklist_manager.status();
    var pending_lookups: usize = 0;
    var pending_waiters: usize = 0;
    for (self.pending) |slot| {
        if (slot.active) pending_lookups += 1;
    }
    for (self.waiters) |slot| {
        if (slot.active) pending_waiters += 1;
    }
    return .{
        .shutting_down = self.shutting_down,
        .degraded = self.shutting_down or self.hook_failures != 0,
        .hooks_degraded = self.hook_failures != 0,
        .hook_failures = self.hook_failures,
        .stats_freshness = self.snapshot_tracker.freshness(now_ms),
        .health_events_total = self.health_events_total,
        .health_events_suppressed = self.health_suppressed,
        .last_health_event = self.last_health_event,
        .pending_lookups = pending_lookups,
        .pending_waiters = pending_waiters,
        .coalescer_pending = self.coalescer.pendingCount(),
        .cache_entries = self.cache_store.entryCount(),
        .cache_bytes = self.cache_store.usedBytes(),
        .blocklist_degraded = status.degraded,
        .blocklist_generation = status.generation,
        .config_generation = self.current.generation,
        .control_generation = self.control_generation,
        .integrity_rejections = self.integrity_rejections,
        .loop_events = self.loop_events,
        .physical_upstream_sends = self.physical_upstream_sends,
        .internal_enrichment_sends = self.internal_enrichment_sends,
        .output_drops = self.output_drops,
    };
}

fn serviceControlStatus(self: *Service, now_ms: u64, scope: ?types.Scope) ControlStatus {
    var snapshot = self.policy_engine.acquire();
    defer snapshot.release();
    var active_pause_count: usize = 0;
    var selected: ?policy.Pause = null;
    for (snapshot.ptr.pauses) |pause| {
        if (now_ms >= pause.deadline_boottime_ms) continue;
        active_pause_count += 1;
        if (scope) |wanted| {
            if (!types.Scope.eql(pause.scope, wanted)) continue;
        }
        if (selected == null or pause.deadline_boottime_ms < selected.?.deadline_boottime_ms) selected = pause;
    }
    const status = self.blocklist_manager.status();
    return .{
        .revision = snapshot.revision(),
        .rule_count = snapshot.ptr.ruleCount(),
        .exception_count = snapshot.ptr.exceptionCount(),
        .pause_count = active_pause_count,
        .active_pause_id = if (selected) |pause| pause.id else null,
        .active_pause_deadline_ms = if (selected) |pause| pause.deadline_boottime_ms else null,
        .active_pause_scope = if (selected) |pause| pause.scope else null,
        .paused = selected != null,
        .control_generation = self.control_generation,
        .route_generation = self.current.generation,
        .cache_entries = self.cache_store.entryCount(),
        .cache_bytes = self.cache_store.usedBytes(),
        .blocklist_generation = status.generation,
        .blocklist_degraded = status.degraded,
        .hook_failures = self.hook_failures,
    };
}

fn serviceCopyHealthEvents(self: *Service, out: []HealthEvent) usize {
    const count = @min(out.len, self.health_count);
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const index = (self.health_head + self.health_count - count + i) % self.health_events.len;
        out[i] = self.health_events[index];
    }
    return count;
}

fn serviceShutdown(self: *Service) void {
    if (self.shutting_down) return;
    self.shutting_down = true;
    const now_ms = self.options.clock.now();
    recordHealth(self, .shutdown, now_ms);
    for (self.pending) |*pending| {
        if (pending.active) abortPendingLookup(self, pending.lookup_id, .servfail, .failed, pending.explanation);
    }
    for (self.enrichment) |*entry| {
        if (!entry.active) continue;
        if (entry.waiting and entry.pending_token != 0) {
            self.options.transport.cancel(entry.current_endpoint, entry.pending_token);
        }
        entry.active = false;
        entry.waiting = false;
        entry.pending_token = 0;
    }
}

// ---------------------------------------------------------------------------
// Deterministic in-process driver used by integration tests and embedders.

pub const OwnedReply = struct {
    allocator: std.mem.Allocator,
    meta: ClientReply,
    bytes: []u8,

    pub fn deinit(self: *OwnedReply) void {
        self.allocator.free(self.bytes);
        self.bytes = &.{};
    }

    pub fn asReply(self: *const OwnedReply) ClientReply {
        var reply = self.meta;
        reply.bytes = self.bytes;
        return reply;
    }
};

fn driverDeliver(ptr: ?*anyopaque, reply: *const ClientReply) void {
    const self: *InProcessDriver = @ptrCast(@alignCast(ptr.?));
    if (self.reply_len == self.replies.len) {
        self.dropped_replies +|= 1;
        return;
    }
    const bytes = self.allocator.dupe(u8, reply.bytes) catch {
        self.dropped_replies +|= 1;
        return;
    };
    const slot = (self.reply_head + self.reply_len) % self.replies.len;
    var meta = reply.*;
    meta.bytes = bytes;
    self.replies[slot] = .{ .allocator = self.allocator, .meta = meta, .bytes = bytes };
    self.reply_len += 1;
}

pub const InProcessDriver = struct {
    allocator: std.mem.Allocator,
    service: Service,
    replies: []OwnedReply,
    reply_head: usize = 0,
    reply_len: usize = 0,
    dropped_replies: u64 = 0,

    pub fn create(
        allocator: std.mem.Allocator,
        config: Config,
        initial_policy_rules: []const policy.RuleSpec,
        options: ServiceOptions,
        reply_capacity: usize,
    ) !*InProcessDriver {
        if (reply_capacity == 0) return error.InvalidCapacity;
        const self = try allocator.create(InProcessDriver);
        errdefer allocator.destroy(self);
        const replies = try allocator.alloc(OwnedReply, reply_capacity);
        errdefer allocator.free(replies);
        for (replies) |*slot| slot.* = undefined;
        var service_options = options;
        service_options.sink = .{ .ptr = self, .deliver_fn = driverDeliver };
        self.* = .{
            .allocator = allocator,
            .service = try Service.init(allocator, config, initial_policy_rules, service_options),
            .replies = replies,
        };
        return self;
    }

    pub fn destroy(self: *InProcessDriver) void {
        self.service.deinit();
        var i: usize = 0;
        while (i < self.reply_len) : (i += 1) {
            const index = (self.reply_head + i) % self.replies.len;
            self.replies[index].deinit();
        }
        self.allocator.free(self.replies);
        self.allocator.destroy(self);
    }

    pub fn submit(self: *InProcessDriver, input: QueryInput) SubmitStatus {
        return self.service.submit(input);
    }

    pub fn deliverUpstream(self: *InProcessDriver, token: u64, meta: ResponseMeta, bytes: []const u8) bool {
        return self.service.deliverUpstream(token, meta, bytes);
    }

    pub fn tick(self: *InProcessDriver) void {
        self.service.tick();
    }

    pub fn cancelTag(self: *InProcessDriver, tag: u64) bool {
        return self.service.cancelTag(tag);
    }

    pub fn swapConfig(self: *InProcessDriver, config: Config, now_ms: u64) !void {
        try self.service.swapConfig(config, now_ms);
    }

    pub fn applyPolicyOperation(self: *InProcessDriver, operation: policy.Operation, now_ms: u64) !policy.OpResult {
        return self.service.applyPolicyOperation(operation, now_ms);
    }

    pub fn installBlocklist(self: *InProcessDriver, bytes: []const u8) blocklist.InstallOutcome {
        return self.service.installBlocklist(bytes);
    }

    pub fn observeLease(self: *InProcessDriver, observation: LeaseObservation) !void {
        try self.service.observeLease(observation);
    }

    pub fn statsSnapshot(self: *InProcessDriver, allocator: std.mem.Allocator, now_ms: u64) !stats.Snapshot {
        return self.service.statsSnapshot(allocator, now_ms);
    }

    pub fn healthSnapshot(self: *InProcessDriver, now_ms: u64) HealthSnapshot {
        return self.service.healthSnapshot(now_ms);
    }

    pub fn controlStatus(self: *InProcessDriver, now_ms: u64, scope: ?types.Scope) ControlStatus {
        return self.service.controlStatus(now_ms, scope);
    }

    pub fn copyHealthEvents(self: *InProcessDriver, out: []HealthEvent) usize {
        return self.service.copyHealthEvents(out);
    }

    pub fn shutdown(self: *InProcessDriver) void {
        self.service.shutdown();
    }

    pub fn configGeneration(self: *InProcessDriver) u64 {
        return self.service.configGeneration();
    }

    pub fn enrichmentCounters(self: *InProcessDriver) EnrichmentCounters {
        return self.service.enrichment_counters;
    }

    pub fn popReply(self: *InProcessDriver) ?OwnedReply {
        if (self.reply_len == 0) return null;
        const reply = self.replies[self.reply_head];
        self.reply_head = (self.reply_head + 1) % self.replies.len;
        self.reply_len -= 1;
        return reply;
    }

    pub fn pendingReplies(self: *const InProcessDriver) usize {
        return self.reply_len;
    }

    pub fn droppedReplies(self: *const InProcessDriver) u64 {
        return self.dropped_replies;
    }
};
