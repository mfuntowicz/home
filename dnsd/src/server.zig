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
pub const timing = @import("timing.zig");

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
    max_tcp_output_bytes: usize = wire.max_message_len + wire.tcp_length_prefix_len,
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

    fn effectiveViewId(self: *const Config, index: usize) types.ViewId {
        const name = &self.routes.views[index].name;
        for (&self.view_ids) |*slot| {
            if (slot.used and slot.name.eql(name)) return slot.id;
        }
        return @intCast(index + 1);
    }

    pub fn viewIdForName(self: *const Config, view_name: []const u8) ?types.ViewId {
        const name = routes.ShortName.init(view_name) catch return null;
        for (&self.routes.views, 0..) |*view, i| {
            if (view.used and view.name.eql(&name)) return self.effectiveViewId(i);
        }
        return null;
    }

    pub fn viewNameForId(self: *const Config, id: types.ViewId) ?routes.ShortName {
        if (id == 0) return null;
        for (&self.routes.views, 0..) |*view, i| {
            if (view.used and self.effectiveViewId(i) == id) return view.name;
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

    // Keep retired IDs reserved for the service lifetime. A removed view may
    // still have live leases, statistics and policy under its numeric ID.
    fn stageViews(self: *const Config, history: *[max_view_ids]ViewIdSlot) !void {
        for (&self.view_ids) |*slot| {
            if (!slot.used) continue;
            const id = self.viewIdForName(slot.name.slice()) orelse return error.UnknownView;
            if (id == 0 or id != slot.id) return error.InvalidConfiguration;
        }
        for (&self.routes.views, 0..) |*view, i| {
            if (!view.used) continue;
            const id = self.effectiveViewId(i);
            for (history) |*slot| {
                if (!slot.used) {
                    slot.* = .{ .used = true, .name = view.name, .id = id };
                    break;
                }
                if (slot.name.eql(&view.name)) {
                    if (slot.id != id) return error.InvalidConfiguration;
                    break;
                }
                if (slot.id == id) return error.InvalidConfiguration;
            } else return error.TooManyViews;
        }
    }

    fn validateEndpoints(self: *const Config) !void {
        var listeners: [routes.max_listeners]upstream.LocalListener = undefined;
        var listener_count: usize = 0;
        for (&self.routes.listeners) |*slot| {
            if (!slot.used) continue;
            listeners[listener_count] = .{ .address = toTypesIp(slot.address), .port = slot.port };
            listener_count += 1;
        }
        var local: [routes.max_local_addresses]types.IpAddress = undefined;
        var local_count: usize = 0;
        for (&self.routes.local_addresses) |*slot| {
            if (!slot.used) continue;
            local[local_count] = toTypesIp(slot.address);
            local_count += 1;
        }
        const exclusions = upstream.SelfExclusions{
            .listeners = listeners[0..listener_count],
            .local_addresses = local[0..local_count],
        };
        // Includes imported routes, backups and reverse-only destinations.
        for (&self.routes.destinations, 0..) |*slot, i| {
            if (!slot.used) continue;
            try upstream.validateEndpoint(&.{
                .id = @intCast(i + 1),
                .scope = .lan_router,
                .transport = .udp,
                .bootstrap = .{ .address = toTypesIp(slot.endpoint.address), .port = slot.endpoint.port },
            }, exclusions);
        }
        if (self.routes.public_upstream_set) {
            const endpoint = self.routes.public_upstream;
            try upstream.validateEndpoint(&.{
                .id = @intCast(routes.max_destinations + 1),
                .scope = .public_recursive,
                .transport = self.public_transport,
                .bootstrap = .{ .address = toTypesIp(endpoint.address), .port = endpoint.port },
                .tls = .{ .server_name = self.publicTlsName(), .trust_anchor_id = upstream.system_trust_anchor_id },
                .http_path = self.publicHttpPath(),
            }, exclusions);
        }
    }

    fn listenerExists(self: *const Config, id: u16) bool {
        for (&self.routes.listeners) |*slot| {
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
        var history: [max_view_ids]ViewIdSlot = @splat(ViewIdSlot{});
        _ = try self.compilePlan(1, null, &history);
    }

    fn compilePlan(
        self: *const Config,
        generation: u64,
        previous: ?*const routes.RouteTable,
        history: *[max_view_ids]ViewIdSlot,
    ) !routes.RouteTable {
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
        if (l.max_tcp_output_bytes < wire.max_message_len + wire.tcp_length_prefix_len or
            l.max_tcp_output_bytes > 16 * 1024 * 1024) return error.InvalidLimits;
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

        const table = if (previous) |old|
            try self.routes.compileWithPrevious(generation, old)
        else
            try self.routes.compile(generation);
        self.policy_limits.validate() catch return error.InvalidPolicyLimits;
        self.stats.validate() catch return error.InvalidStatsConfig;
        self.stats_snapshot.validate() catch return error.InvalidStatsConfig;

        try self.stageViews(history);

        for (&self.proxy_sources) |*slot| {
            if (!slot.used) continue;
            if (slot.has_listener and !self.listenerExists(slot.listener_id)) return error.UnknownListener;
        }
        for (&self.local_records) |*slot| {
            if (!slot.used) continue;
            const rec = &slot.record;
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
        try self.validateEndpoints();
        return table;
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
    var history: [max_view_ids]ViewIdSlot = @splat(ViewIdSlot{});
    const table = try config.compilePlan(0, null, &history);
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
    } else if (findLocalRecord(&config.local_records, input.qname, @backingInt(input.qtype)).owner_exists) {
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
    ambiguous_write,
    io_error,
};

pub const ResponseMeta = struct {
    peer_address: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    peer_port: u16 = 0,
    transport: types.Transport = .udp,
    tls_authenticated: bool = false,
    tls_server_name: []const u8 = "",
    http_age_sec: ?u32 = null,
    source_port: u16 = 0,
    received_at_ms: ?u64 = null,
    ambiguous: bool = false,
};

pub const ExchangeResult = union(enum) {
    response: struct {
        len: usize,
        meta: ResponseMeta,
    },
    pending: struct {
        token: u64 = 0,
        /// A UDP pool may reserve a different port from the requested one.
        source_port: ?u16 = null,
        /// Defaults to an already submitted request. Deferred adapters must
        /// set this false and call Service.noteUpstreamSent(token) when
        /// submission is confirmed or a write becomes ambiguous.
        sent: bool = true,
    },
    failure: TransportFailure,
};

pub const ResponseMode = enum {
    /// May return a synchronous response in ExchangeRequest.response_buf.
    caller_buffer,
    /// Owns its receive storage. Must return pending or failure.
    external_capacity,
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
    /// Maximum unframed reply size, including for deferred completions.
    response_capacity: usize,
    /// Borrowed for exchange() only; empty for external_capacity.
    response_buf: []u8,

    fn synchronousResponse(self: *const ExchangeRequest, len: usize) ?[]const u8 {
        if (len == 0 or len > self.response_capacity or len > self.response_buf.len) return null;
        return self.response_buf[0..len];
    }
};

pub const UpstreamTransport = struct {
    ptr: ?*anyopaque = null,
    response_mode: ResponseMode = .caller_buffer,
    exchange_fn: *const fn (?*anyopaque, *const ExchangeRequest) ExchangeResult,
    cancel_fn: ?*const fn (?*anyopaque, endpoint: routes.Endpoint, token: u64) void = null,

    fn responseBuffer(self: UpstreamTransport, allocator: std.mem.Allocator, capacity: usize) ![]u8 {
        if (self.response_mode == .external_capacity) return &.{};
        return allocator.alloc(u8, capacity);
    }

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
    /// Completing an admitted waiter, even if it timed out or was denied.
    from_pending: bool = false,
};

pub const OutputSink = struct {
    ptr: ?*anyopaque = null,
    deliver_fn: *const fn (?*anyopaque, *const ClientReply) void,

    pub fn deliver(self: OutputSink, reply: *const ClientReply) void {
        self.deliver_fn(self.ptr, reply);
    }
};

/// Private query data, not a diagnostic event. Both names are borrowed only
/// for the call to emit_fn. The origin is a display hint, never an identity.
pub const QueryEvent = struct {
    source: routes.IpAddress,
    origin_name: ?[]const u8 = null,
    qtype: u16,
    domain: []const u8,
    outcome: types.Outcome,
    cache_hit: bool,
    elapsed_ns: u64,
};

pub const QueryLog = struct {
    ptr: ?*anyopaque = null,
    emit_fn: *const fn (?*anyopaque, *const QueryEvent) void,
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
    query_log: ?QueryLog = null,
    /// Borrowed, single-owner recorder. The optional query log shares its
    /// nanosecond clock, falling back to boottime when no clock is provided.
    latency: ?*timing.Recorder = null,
    latency_clock: ?Clock = null,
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
    local_span: usize,
    proxy_span: usize,

    // Config slots can be sparse. Trim only the unused tail at publication.
    fn usedSpan(slots: anytype) usize {
        var end: usize = slots.len;
        while (end != 0 and !slots[end - 1].used) end -= 1;
        return end;
    }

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
    view_id: types.ViewId = 0,
    ip: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    lease_epoch: u32 = 0,
    observed_at_ms: u64 = 0,
    valid_until_ms: u64 = 0,
    device_id: ?u32 = null,
    registry_id: ?u64 = null,
    group_count: u8 = 0,
    groups: [max_identity_groups]u32 = @splat(0),
    query_name: ?[]const u8 = null,
};

const ResolvedIdentity = struct {
    mode: IdentityMode = .unknown,
    device_id: ?u32 = null,
    proxy_registry_id: ?u64 = null,
    groups: []const u32 = &.{},
    scope_id: u64 = 0,
    lease_epoch: u32 = 0,
    binding_index: ?u16 = null,
    valid_until_ms: u64 = std.math.maxInt(u64),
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
    edns_do: bool = false,
    client_id: u16 = 0,
    client_transport: cache.Transport = .udp,
    udp_budget: u16 = wire.default_udp_payload_size,
    client_tag: u64 = 0,
    listener_id: ?u16 = null,
    source: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    source_port: u16 = 0,
    deadline_ms: u64 = 0,
    ingress: routes.Ingress = .{ .source = .{ .v4 = .{ 0, 0, 0, 0 } } },
    view_id: types.ViewId = 0,
    query: ?LoggedQuery = null,
};

// Keep only admission stamps across pending lookups. The question already
// owns the DNS name; neither a callback nor a borrowed hint follows a waiter.
const LoggedQuery = struct {
    started_ns: u64,
    config_generation: u64,
    observed_at_ms: u64,
    lease_epoch: u32,
    binding_index: ?u16,
    failure_hit: bool = false,

    fn origin(self: *const LoggedQuery, service: *const Service, client: *const ClientQuestion, explanation: *const DecisionExplanation) ?[]const u8 {
        const snapshot = service.current;
        if (client.view_id == 0 or explanation.identity_mode == .proxy_aggregate or
            snapshot.generation != self.config_generation) return null;

        const now_ms = service.options.clock.now();
        if (self.binding_index) |index| {
            const lease = &service.bindings[index];
            if (!lease.used or lease.view_id != client.view_id or !lease.ip.eql(client.source) or
                lease.lease_epoch != self.lease_epoch or lease.observed_at_ms != self.observed_at_ms or
                now_ms < lease.observed_at_ms or now_ms >= lease.valid_until_ms) return null;
            if (lease.query_name) |name| return name;
        } else {
            // An unmatched epoch or the retained post-expiry incarnation is
            // not an unbound address. Nor can a new lease name an old query.
            if (client.ingress.lease_epoch != 0 or explanation.host_key.provisional.epoch != 0) return null;
            if (service.bindings[0].lease_epoch != 0 and
                !service.host_dir.resolve(client.view_id, toTypesIp(client.source), now_ms).eql(explanation.host_key)) return null;
        }

        if (snapshot.config.enrichment_enabled) {
            for (service.enrichment) |*entry| {
                if (!entry.active or !entry.complete or entry.view_id != client.view_id or
                    entry.ingress.lease_epoch != self.lease_epoch or !entry.ingress.source.eql(client.source) or
                    entry.decision.generation != snapshot.generation or
                    now_ms >= @min(entry.valid_until_ms, entry.deadline_ms)) continue;
                return entry.query_name;
            }
        }
        return localOriginName(snapshot.config.local_records[0..snapshot.local_span], client.source);
    }

    fn emit(self: *const LoggedQuery, service: *const Service, client: *const ClientQuestion, reply: *const ClientReply, end_ns: u64) void {
        const log = service.options.query_log orelse return;
        // The callback can itself replace a lease, retire an enrichment or
        // publish a configuration. Borrow only stack-owned data across it.
        var buf: [types.max_wire_name]u8 = undefined;
        var origin_name: ?[]const u8 = null;
        if (self.origin(service, client, &reply.explanation)) |name| {
            @memcpy(buf[0..name.len], name);
            origin_name = buf[0..name.len];
        }
        log.emit_fn(log.ptr, &.{
            .source = client.source,
            .origin_name = origin_name,
            .qtype = client.qtype,
            .domain = client.canonical_name.asSlice(),
            .outcome = reply.outcome,
            .cache_hit = reply.explanation.cached or self.failure_hit,
            .elapsed_ns = end_ns -| self.started_ns,
        });
    }
};

// Each submission owns its timestamps, including across reentrant transport
// and sink calls. Update the histograms after sampling the return boundary.
const SubmitTiming = struct {
    started_ns: u64,
    decode_ns: ?u64 = null,
    policy_ns: ?u64 = null,
    lookup_ns: ?u64 = null,
    lookup_end_ns: ?u64 = null,
    render_ns: ?u64 = null,
    sink_ns: ?u64 = null,
    prefetch_ns: ?u64 = null,
    cached: bool = false,

    fn finish(self: *const SubmitTiming, recorder: *timing.Recorder, end_ns: u64) void {
        const before_render = self.render_ns orelse end_ns;
        if (self.decode_ns) |start| recorder.decode.record((self.policy_ns orelse end_ns) -| start);
        if (self.policy_ns) |start| recorder.policy.record((self.lookup_ns orelse before_render) -| start);
        if (self.lookup_ns) |start| recorder.cache_lookup.record((self.lookup_end_ns orelse before_render) -| start);
        if (self.render_ns) |start| recorder.render_encode.record((self.sink_ns orelse end_ns) -| start);
        recorder.total.record(end_ns -| self.started_ns);
        // A refresh may use a synchronous upstream transport after delivery.
        if (self.cached) recorder.recordCached((self.prefetch_ns orelse end_ns) -| self.started_ns);
    }
};

// Only the stats ticket is retained by pending lookups. A subsequent delivery
// still measures the sink call, never the time spent waiting for upstream.
const DeliveryTicket = struct {
    stats_ticket: stats.Ticket,
    latency: ?*SubmitTiming = null,
    from_pending: bool = false,

    fn beginRender(self: DeliveryTicket, service: *const Service) void {
        const sample = self.latency orelse return;
        // The general renderer can follow an attempted fast-path patch.
        if (sample.render_ns == null) sample.render_ns = service.latencyNow();
    }

    fn deliver(self: DeliveryTicket, service: *Service, client: *const ClientQuestion, reply: *ClientReply) void {
        reply.from_pending = self.from_pending;
        const logging = client.query != null;
        const recorder = service.options.latency;
        if (!logging and recorder == null) return service.options.sink.deliver(reply);
        const start = if (recorder != null) service.latencyNow() else 0;
        service.options.sink.deliver(reply);
        const end = service.latencyNow();
        if (recorder) |metrics| {
            if (self.latency) |sample| {
                sample.sink_ns = start;
                sample.cached = reply.outcome == .cached;
            }
            metrics.sink.record(end -| start);
        }
        if (logging) client.query.?.emit(service, client, reply, end);
    }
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
    cache_key: cache.Key = undefined,
    question: ClientQuestion = .{},
    decision: routes.Decision = .{},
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
    attempt_started_ms: u64 = 0,
    source_port: u16 = 0,
    sent: bool = false,
    attempt_deadline_ms: u64 = 0,
    attempt_id: u64 = 0,
    upstream_id: u16 = 0,
};

const EnrichmentEntry = struct {
    active: bool = false,
    view_id: types.ViewId = 0,
    ingress: routes.Ingress = .{ .source = .{ .v4 = .{ 0, 0, 0, 0 } } },
    valid_until_ms: u64 = 0,
    deadline_ms: u64 = 0,
    due_at_ms: u64 = 0,
    next_backoff_ms: u64 = 0,
    attempts: u32 = 0,
    upstream_id: u16 = 0,
    waiting: bool = false,
    pending_token: u64 = 0,
    attempt_id: u64 = 0,
    attempt_started_ms: u64 = 0,
    source_port: u16 = 0,
    sent: bool = false,
    attempt_deadline_ms: u64 = 0,
    decision: routes.Decision = .{},
    complete: bool = false,
    query_name: ?[]const u8 = null,
};

// ---------------------------------------------------------------------------
// Service.

const CanceledToken = struct {
    token: u64 = 0,
    sent: bool = false,
    enrichment: bool = false,
};

pub const Service = struct {
    allocator: std.mem.Allocator,
    options: ServiceOptions,
    gate: SnapshotGate = .{},
    current: *ConfigSnapshot,
    view_history: [max_view_ids]ViewIdSlot,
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
    canceled_tokens: []CanceledToken,
    canceled_cursor: usize = 0,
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
        const initial_generation: u64 = 1;
        var view_history: [max_view_ids]ViewIdSlot = @splat(ViewIdSlot{});
        const table = try config.compilePlan(initial_generation, null, &view_history);

        const snapshot = try allocator.create(ConfigSnapshot);
        errdefer allocator.destroy(snapshot);
        snapshot.* = .{
            .allocator = allocator,
            .generation = initial_generation,
            .config = config,
            .table = table,
            .local_span = ConfigSnapshot.usedSpan(&config.local_records),
            .proxy_span = ConfigSnapshot.usedSpan(&config.proxy_sources),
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
        const canceled_tokens = try allocator.alloc(CanceledToken, pending.len + enrichment.len);
        errdefer allocator.free(canceled_tokens);
        @memset(canceled_tokens, CanceledToken{});
        const health_events = try allocator.alloc(HealthEvent, config.limits.max_health_events);
        errdefer allocator.free(health_events);
        for (health_events) |*slot| slot.* = .{};

        return .{
            .allocator = allocator,
            .options = options,
            .current = snapshot,
            .view_history = view_history,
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
            .canceled_tokens = canceled_tokens,
            .health_events = health_events,
        };
    }

    pub fn deinit(self: *Service) void {
        self.shutting_down = true;
        for (self.pending) |*slot| {
            if (!slot.active) continue;
            slot.active = false;
            cancelPendingAttempt(self, slot);
        }
        for (self.enrichment) |*entry| {
            if (entry.active) retireEnrichment(self, entry);
        }
        self.allocator.free(self.canceled_tokens);
        self.canceled_tokens = &.{};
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
        for (self.bindings) |*binding| {
            if (binding.query_name) |name| self.allocator.free(name);
        }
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

    fn latencyNow(self: *const Service) u64 {
        if (self.options.latency_clock) |clock| return clock.now();
        return self.options.clock.now() *| std.time.ns_per_ms;
    }

    pub fn submit(self: *Service, input: QueryInput) SubmitStatus {
        const recorder = self.options.latency orelse return serviceSubmit(self, input, null);
        var sample = SubmitTiming{ .started_ns = self.latencyNow() };
        const result = serviceSubmit(self, input, &sample);
        sample.finish(recorder, self.latencyNow());
        return result;
    }

    pub fn deliverUpstream(self: *Service, token: u64, meta: ResponseMeta, bytes: []const u8) bool {
        return serviceDeliverUpstream(self, token, meta, bytes);
    }

    pub fn deliverUpstreamFailure(self: *Service, token: u64, failure: TransportFailure) bool {
        return serviceDeliverUpstreamFailure(self, token, failure);
    }

    /// Called by deferred transports on the service thread, before completion.
    pub fn noteUpstreamSent(self: *Service, token: u64) void {
        if (token == 0) return;
        for (self.pending) |*slot| {
            if (!slot.active or !slot.waiting or slot.pending_token != token) continue;
            recordPhysicalSend(self, slot);
            return;
        }
        for (self.enrichment) |*entry| {
            if (!entry.active or !entry.waiting or entry.pending_token != token) continue;
            recordEnrichmentSend(self, entry);
            return;
        }
        // A canceled waiter no longer has a statistics ticket. A racing
        // transport submission still belongs in the physical send counters.
        for (self.canceled_tokens) |*canceled| {
            if (canceled.token != token) continue;
            if (canceled.sent) return;
            canceled.sent = true;
            if (canceled.enrichment) {
                self.internal_enrichment_sends +|= 1;
                self.enrichment_counters.physical_sends +|= 1;
            } else {
                self.physical_upstream_sends +|= 1;
            }
            return;
        }
    }

    /// Absolute boot-clock deadline. The receiver must not poll past it.
    pub fn nextDeadlineMs(self: *const Service) ?u64 {
        if (self.shutting_down) return null;
        var nearest: ?u64 = null;
        for (self.waiters) |*slot| {
            if (slot.active) nearest = @min(nearest orelse slot.question.deadline_ms, slot.question.deadline_ms);
        }
        for (self.pending) |*slot| {
            if (!slot.active) continue;
            const due = if (slot.waiting) slot.attempt_deadline_ms else slot.deadline_ms;
            nearest = @min(nearest orelse due, due);
        }
        for (self.enrichment) |*entry| {
            if (!entry.active) continue;
            var due = @min(entry.deadline_ms, entry.valid_until_ms);
            if (entry.waiting) {
                due = @min(due, entry.attempt_deadline_ms);
            } else if (!entry.complete) {
                due = @min(due, @max(entry.due_at_ms, self.next_enrichment_ms));
            }
            nearest = @min(nearest orelse due, due);
        }
        return nearest;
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

    /// Maintain the same counters, freshness and hook sequence as publication
    /// when no consumer needs owned, sorted host and VLAN tables.
    pub fn advanceStatsWindowIfDue(self: *Service, now_ms: u64) void {
        if (!self.snapshot_tracker.shouldPublish(now_ms)) return;
        const meta = advanceStatsWindow(self, now_ms) catch {
            recordHealth(self, .control_failure, now_ms);
            return;
        };
        notifyHook(self, .{ .stats_published = meta });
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

const LocalMatch = struct {
    owner_exists: bool = false,
    record: ?*const LocalRecord = null,
};

fn findLocalRecord(slots: []const LocalRecordSlot, canonical: []const u8, qtype: u16) LocalMatch {
    var match = LocalMatch{};
    for (slots) |*slot| {
        if (!slot.used or !slot.record.name.eqlText(canonical)) continue;
        match.owner_exists = true;
        if (slot.record.qtype.toU16() == qtype) {
            match.record = &slot.record;
            break;
        }
        // A later exact type still takes precedence over the first CNAME.
        if (slot.record.qtype == .cname and match.record == null) match.record = &slot.record;
    }
    return match;
}

fn localOriginName(slots: []const LocalRecordSlot, source: routes.IpAddress) ?[]const u8 {
    var ptr: ?*const routes.DomainName = null;
    var forward: ?*const routes.DomainName = null;
    var ambiguous = false;
    for (slots) |*slot| {
        if (!slot.used) continue;
        const record = &slot.record;
        switch (record.data) {
            .ptr => |*target| {
                const address = routes.decodeReverseName(record.name.slice()) catch continue;
                if (!address.eql(source)) continue;
                if (ptr) |other| if (!other.eql(target)) return null;
                ptr = target;
                continue;
            },
            .a => |address| if (!source.eql(.{ .v4 = address })) continue,
            .aaaa => |address| if (!source.eql(.{ .v6 = address })) continue,
            else => continue,
        }
        if (forward) |other| {
            if (!other.eql(&record.name)) ambiguous = true;
        }
        forward = &record.name;
    }
    if (ptr) |target| return target.slice();
    if (ambiguous) return null;
    return if (forward) |name| name.slice() else null;
}

// Only an opted-in service owns hints, at most one bounded name per binding
// or enrichment slot. Missing memory loses only the display name.
fn saveQueryName(self: *Service, value: ?[]const u8) ?[]const u8 {
    const name = routes.DomainName.parse(value orelse return null) catch return null;
    return self.allocator.dupe(u8, name.slice()) catch null;
}

fn enrichmentQueryName(self: *Service, records: []const wire.Record) ?[]const u8 {
    var target: ?[]const u8 = null;
    for (records) |*record| {
        if (record.rtype != wire.type_ptr) continue;
        const name = record.data.ptr.asSlice();
        if (target) |other| if (!std.ascii.eqlIgnoreCase(other, name)) return null;
        target = name;
    }
    return saveQueryName(self, target);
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
    decision: *const routes.Decision,
    view_id: types.ViewId,
    mode: IdentityMode,
    host_key: stats.HostKey,
) DecisionExplanation {
    var explanation = DecisionExplanation{
        .route_reason = decision.reason,
        .response_code = responseCodeFromRoute(decision.result),
        .view = decision.view orelse routes.ShortName{},
        .view_id = view_id,
        .allowed = decision.result == .noerror,
        .protected_name = decision.reason == .local_route or
            decision.reason == .local_nxdomain_home_arpa or
            decision.reason == .local_nxdomain_protected_name or
            decision.reason == .local_nxdomain_protected_reverse or
            decision.reason == .refused_visibility or
            decision.reason == .refused_shared_router_restricted or
            decision.reason == .refused_bare_label or
            decision.reason == .refused_mdns_local,
        .identity_mode = mode,
        .host_key = host_key,
        .local = decision.result == .nxdomain,
    };
    if (decision.destination) |*destination| {
        explanation.destination_name = destination.name;
        explanation.endpoint = destination.endpoint;
        explanation.kind = destination.kind;
        if (destination.kind == .local_router) explanation.local = true;
    }
    return explanation;
}

fn resolveIdentity(
    self: *Service,
    snapshot: *const ConfigSnapshot,
    client: *const ClientQuestion,
    now_ms: u64,
) ResolvedIdentity {
    var identity = ResolvedIdentity{};
    // The route decision already resolved ingress. On completion recheckAttempt
    // requires the same named view, whose numeric ID is pinned by stageViews.
    const view_id = client.view_id;
    const ingress = &client.ingress;

    // A configured proxy collapses clients into one explicitly identified
    // aggregate. The proxy address, never an EDNS Client Subnet option, is
    // the identity evidence.
    if (view_id != 0) {
        for (snapshot.config.proxy_sources[0..snapshot.proxy_span]) |*proxy| {
            if (!proxy.used) continue;
            if (proxy.has_listener) {
                const lid = ingress.listener_id orelse continue;
                if (lid != proxy.listener_id) continue;
            }
            if (!proxy.prefix.contains(ingress.source)) continue;
            identity.mode = .proxy_aggregate;
            identity.proxy_registry_id = proxy.aggregate_registry_id;
            identity.scope_id = hashIp(0x2000_0000_0000_0000, ingress.source) ^ @as(u64, view_id);
            return identity;
        }
    }

    for (self.bindings, 0..) |*lease, index| {
        // First-free insertion leaves a virgin tail. Pruning keeps the epoch
        // nonzero, so an expired hole never hides a later live binding.
        if (lease.lease_epoch == 0) break;
        if (!lease.used or lease.view_id != view_id or !lease.ip.eql(ingress.source)) continue;
        if (now_ms < lease.observed_at_ms or now_ms >= lease.valid_until_ms) continue;
        if (ingress.lease_epoch != 0 and lease.lease_epoch != ingress.lease_epoch) break;
        identity.mode = if (lease.registry_id != null) .direct_registered else .direct_provisional;
        identity.device_id = lease.device_id;
        identity.groups = lease.groups[0..@as(usize, lease.group_count)];
        identity.lease_epoch = lease.lease_epoch;
        identity.binding_index = @intCast(index);
        identity.valid_until_ms = lease.valid_until_ms;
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
    identity.scope_id = if (view_id != 0)
        0x3000_0000 | @as(u64, view_id)
    else
        hashIp(0x4000_0000_0000_0000, ingress.source);
    return identity;
}

// Host attribution is fixed at admission. Rechecks refresh policy identity
// without resolving the stats directory again or changing an existing ticket.
fn admissionHostKey(self: *const Service, client: *const ClientQuestion, identity: *const ResolvedIdentity, now_ms: u64) stats.HostKey {
    const ip = toTypesIp(client.source);
    if (identity.mode == .proxy_aggregate) {
        if (identity.proxy_registry_id) |id| return .{ .registered = id };
        return .{ .provisional = .{ .space = stats.proxySpace(client.view_id), .epoch = 0, .ip = ip } };
    }
    // A caller-supplied epoch cannot resurrect a predecessor. Once any lease
    // has existed, unversioned ingress must retain post-expiry incarnations.
    if (self.bindings[0].lease_epoch == 0 or (client.ingress.lease_epoch != 0 and identity.lease_epoch == 0))
        return .{ .provisional = .{ .space = client.view_id, .epoch = 0, .ip = ip } };
    return self.host_dir.resolve(client.view_id, ip, now_ms);
}

fn clientQuestionFromMessage(
    config: *const Config,
    input: QueryInput,
    msg: *const wire.Message,
    now_ms: u64,
) ClientQuestion {
    const question = &msg.question.?;
    var client = ClientQuestion{
        .canonical_name = undefined,
        .original_name = undefined,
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
        .ingress = .{
            .listener_id = input.listener_id,
            .source = input.source,
            .lease_epoch = input.lease_epoch,
            .claimed_subnet = input.claimed_subnet,
        },
    };
    // Only the occupied bytes of each bounded name are part of the question.
    const original = if (question.original_name.len == 0) &question.name else &question.original_name;
    client.canonical_name.len = question.name.len;
    client.original_name.len = original.len;
    @memcpy(client.canonical_name.bytes[0..question.name.len], question.name.asSlice());
    @memcpy(client.original_name.bytes[0..original.len], original.asSlice());
    client.client_transport = switch (input.transport) {
        .udp => .udp,
        .tcp, .tls, .doh, .doq => .tcp,
    };
    if (msg.edns) |edns| {
        client.edns_present = true;
        client.edns_do = edns.doBit();
    }
    var budget: usize = input.udp_budget orelse if (input.transport == .udp)
        wire.udpPayloadBudget(msg.edns)
    else
        wire.default_udp_payload_size;
    if (budget < wire.min_udp_payload_size) budget = wire.min_udp_payload_size;
    if (budget > config.limits.max_udp_response_bytes) budget = config.limits.max_udp_response_bytes;
    client.udp_budget = @intCast(budget);
    const deadline = clampAdd(now_ms, config.limits.max_total_lifetime_ms);
    client.deadline_ms = @min(input.deadline_ms orelse deadline, deadline);
    return client;
}

const FilterResultKind = enum { allow, denied, blocked };

const FilterResult = struct {
    kind: FilterResultKind = .allow,
    reason: policy.Reason = .default_allow,
    rule_id: ?u64 = null,
    source: ?types.RuleSource = null,
    blocklist_match: ?blocklist.Match = null,
};

fn initialPolicyContext(self: *Service, identity: *const ResolvedIdentity, revision: u64) cache.PolicyContext {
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
    identity: *const ResolvedIdentity,
    view_id: types.ViewId,
    original: []const u8,
    aliases: []const []const u8,
    now_ms: u64,
    policy_context: *cache.PolicyContext,
) FilterResult {
    const ctx = policy.QueryContext{
        .device_id = identity.device_id,
        .group_ids = identity.groups,
        .vlan_id = if (view_id != 0) view_id else null,
        .access = .allowed,
    };
    const now = policy.Now{ .boottime_ms = now_ms };
    const alias_limit = FilterResult{ .kind = .blocked, .reason = .alias_limit };
    var first: FilterResult = undefined;
    for (0..aliases.len + 1) |index| {
        const text = if (index == 0) original else aliases[index - 1];
        const name = types.BoundedDomain.initCanonical(text) catch return alias_limit;
        const decision = snapshot.evaluate(ctx, name, &.{}, now);
        var result = FilterResult{
            .kind = switch (decision.action) {
                .allow => .allow,
                .deny => .denied,
                .block => .blocked,
            },
            .reason = decision.reason,
            .rule_id = decision.rule_id,
            .source = decision.source,
        };
        if (result.kind != .allow) return result;
        if (index == 0) {
            if (decision.reason == .paused) {
                policy_context.bypass_deadline_ms = decision.pause_deadline_ms;
                return result;
            }
            if (aliases.len >= self.policy_engine.limits.max_aliases) return alias_limit;
            first = result;
        }
        if (decision.reason == .default_allow) {
            if (blocklist_view) |view| {
                const match = view.matchCanonical(name.slice());
                if (match.blocked()) {
                    result.kind = .blocked;
                    result.blocklist_match = match;
                    return result;
                }
            }
        }
    }
    return first;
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
    client: *const ClientQuestion,
    msg: *const wire.Message,
    decision: *const routes.Decision,
    policy_context: cache.PolicyContext,
) !cache.Key {
    return .{
        .name = try cache.Name.init(client.canonical_name.asSlice()),
        .qtype = client.qtype,
        .qclass = client.qclass,
        .view = client.view_id,
        .route_generation = decision.generation,
        .route_namespace = decision.namespace.tag(),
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

fn uniqueCoalesceKey(self: *Service, original: *const cache.Key, unique: *cache.Key) *const cache.Key {
    if (!original.options.unmodeled) return original;
    unique.* = original.*;
    self.next_attempt_id +%= 1;
    unique.options.unmodeled = false;
    unique.options.option_fingerprint = hashBytes(unique.options.option_fingerprint, std.mem.asBytes(&self.next_attempt_id));
    return unique;
}

fn addExplanationPolicy(explanation: *DecisionExplanation, filter: FilterResult, policy_context: cache.PolicyContext) void {
    explanation.policy_revision = policy_context.revision;
    explanation.policy_reason = filter.reason;
    explanation.policy_rule_id = filter.rule_id;
    explanation.policy_source = filter.source;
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

fn localSoaOwner(question: *const ClientQuestion) wire.Name {
    const canonical = question.canonical_name.asSlice();
    for ([_][]const u8{ "home.arpa.", "in-addr.arpa.", "ip6.arpa." }) |zone| {
        if (!std.mem.endsWith(u8, canonical, zone)) continue;
        const start = canonical.len - zone.len;
        if (start == 0 or canonical[start - 1] == '.') return wire.Name.parse(zone) catch unreachable;
    }
    return wire.Name.initRoot();
}

const Render = struct {
    status: ?wire.FullRcode = null,
    elapsed_sec: u64 = 0,
    negative_ttl_sec: ?u32 = null,
};

fn ageRecordTtls(records: []const wire.Record, elapsed_sec: u64, negative_ttl_sec: ?u32) void {
    if (elapsed_sec == 0 and negative_ttl_sec == null) return;
    for (@constCast(records)) |*record| {
        record.ttl = wire.remainingTtl(record.ttl, elapsed_sec);
        if (record.rtype == wire.type_soa) {
            if (negative_ttl_sec) |ttl| record.ttl = @min(record.ttl, ttl);
        }
    }
}

fn finishAndDeliver(
    self: *Service,
    ticket: DeliveryTicket,
    client: *const ClientQuestion,
    template: ?*const wire.Message,
    payload: ?[]const u8,
    render: Render,
    terminal: stats.Terminal,
    initial_explanation: DecisionExplanation,
) void {
    ticket.beginRender(self);
    const outcome = self.worker.complete(ticket.stats_ticket, terminal) catch {
        self.output_drops +|= 1;
        return;
    };
    var msg = if (payload) |bytes| wire.decodeMessage(self.allocator, bytes) catch {
        self.output_drops +|= 1;
        return;
    } else if (template) |source| source.* else wire.Message{};
    defer if (payload != null) msg.deinit(self.allocator);
    msg.header.id = client.client_id;
    msg.header.setQr(true);
    msg.header.setOpcode(0);
    msg.header.setRd(client.rd);
    msg.header.setCd(client.cd);
    msg.header.setAd(false);
    msg.header.setRa(true);
    msg.header.setZ(false);
    const status = (render.status orelse msg.fullRcode()).forClient(client.edns_present);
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
    msg.setFullRcode(status) catch unreachable;
    if (payload != null) {
        ageRecordTtls(msg.answers, render.elapsed_sec, null);
        ageRecordTtls(msg.authorities, render.elapsed_sec, render.negative_ttl_sec);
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

    var reply = ClientReply{
        .client_tag = client.client_tag,
        .listener_id = client.listener_id,
        .source = client.source,
        .source_port = client.source_port,
        .transport = client.client_transport,
        .client_id = client.client_id,
        .bytes = encoded.?,
        .truncated = truncated,
        .outcome = outcome,
        .explanation = initial_explanation,
    };
    reply.explanation.outcome = outcome;
    reply.explanation.response_code = typeResponseCode(@intCast(status.forClient(false).toU12()));
    ticket.deliver(self, client, &reply);
}

// home.arpa is protected local namespace, not a public DNSSEC delegation.
// RFC 8375 does not authorize dnsd to claim validation for it; synthesized
// local answers therefore never set AD, and DO/CD client bits never change the
// visibility decision.
fn deliverSynthetic(
    self: *Service,
    ticket: DeliveryTicket,
    client: *const ClientQuestion,
    rcode: types.ResponseCode,
    terminal: stats.Terminal,
    explanation: DecisionExplanation,
    include_soa: bool,
) void {
    ticket.beginRender(self);
    var template = wire.Message{};
    template.header.setRcode(rcode.toU4());
    const soa = wire.Soa{
        .mname = wire.Name.initRoot(),
        .rname = wire.Name.initRoot(),
        .serial = 1,
        .refresh = 3_600,
        .retry = 600,
        .expire = 86_400,
        .minimum = 60,
    };
    var authorities: [1]wire.Record = undefined;
    if (include_soa) {
        authorities[0] = .{
            .name = localSoaOwner(client),
            .rtype = wire.type_soa,
            .class = client.qclass,
            .ttl = 60,
            .data = .{ .soa = &soa },
        };
        template.authorities = authorities[0..];
    }
    finishAndDeliver(self, ticket, client, &template, null, .{}, terminal, explanation);
}

fn deliverLocalRecord(
    self: *Service,
    ticket: DeliveryTicket,
    client: *const ClientQuestion,
    record: *const LocalRecord,
    explanation: DecisionExplanation,
) void {
    ticket.beginRender(self);
    const owner = wire.Name.parse(record.name.slice()) catch {
        deliverSynthetic(self, ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
        return;
    };
    var answer: [1]wire.Record = undefined;
    var txt_raw: [256]u8 = undefined;
    var data: wire.RData = undefined;
    switch (record.data) {
        .a => |address| data = .{ .a = address },
        .aaaa => |address| data = .{ .aaaa = address },
        .ptr => |*target| data = .{ .ptr = wire.Name.parse(target.slice()) catch {
            deliverSynthetic(self, ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
            return;
        } },
        .cname => |*target| data = .{ .cname = wire.Name.parse(target.slice()) catch {
            deliverSynthetic(self, ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
            return;
        } },
        .txt => |*txt| {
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
    template.header.setAa(true);
    finishAndDeliver(self, ticket, client, &template, null, .{}, .{ .lookup = .local }, explanation);
}

fn sharedQuestionMatches(payload: []const u8, client: *const ClientQuestion) bool {
    const spelling = client.original_name.asSlice();
    if (payload.len < 12 or payload[4] != 0 or payload[5] != 1) return false;
    var pos: usize = 12;
    var name_pos: usize = 0;
    while (pos < payload.len) {
        const label_len = payload[pos];
        pos += 1;
        if (label_len == 0) {
            if (name_pos == 0 and std.mem.eql(u8, spelling, ".")) name_pos = 1;
            return name_pos == spelling.len and payload.len - pos >= 4 and
                std.mem.readInt(u16, payload[pos..][0..2], .big) == client.qtype and
                std.mem.readInt(u16, payload[pos + 2 ..][0..2], .big) == client.qclass;
        }
        if (label_len & 0xc0 != 0) return false;
        if (label_len > payload.len - pos) return false;
        if (name_pos + label_len > spelling.len) return false;
        if (!std.mem.eql(u8, payload[pos .. pos + label_len], spelling[name_pos .. name_pos + label_len])) return false;
        pos += label_len;
        name_pos += label_len;
        if (name_pos >= spelling.len or spelling[name_pos] != '.') return false;
        name_pos += 1;
    }
    return false;
}

fn patchWireResponse(
    hdr: []u8,
    client: *const ClientQuestion,
    ttl_offsets: []const u16,
    elapsed_sec: u64,
    negative_ttl_sec: ?u32,
) void {
    hdr[0] = @truncate(client.client_id >> 8);
    hdr[1] = @truncate(client.client_id);
    var flags: u16 = (@as(u16, hdr[2]) << 8) | hdr[3];
    flags &= 0x040f; // preserve AA and RCODE; clear stale flags/opcode
    flags |= 0x8000 | 0x0080; // QR + RA
    if (client.rd) flags |= 0x0100;
    if (client.cd) flags |= 0x0010;
    hdr[2] = @truncate(flags >> 8);
    hdr[3] = @truncate(flags);

    const ancount: usize = std.mem.readInt(u16, hdr[6..8], .big);
    const nscount: usize = std.mem.readInt(u16, hdr[8..10], .big);
    for (ttl_offsets, 0..) |offset, i| {
        var ttl = wire.remainingTtl(readU32(hdr, offset), elapsed_sec);
        if (negative_ttl_sec != null and i >= ancount and i < ancount + nscount and
            std.mem.readInt(u16, hdr[offset - 4 ..][0..2], .big) == wire.type_soa)
        {
            ttl = @min(ttl, negative_ttl_sec.?);
        }
        putU32(hdr, offset, ttl);
    }
}

/// The coalescer owns an immutable, validated packet. Change only fixed-width
/// fields in a client copy so even pointers inside opaque RDATA remain valid.
/// A null result requests a question-only TC response, never a partial packet.
fn encodeOriginalReply(
    allocator: std.mem.Allocator,
    client: *const ClientQuestion,
    owned: *const cache.OwnedReply,
    offsets: wire.ResponseOffsets,
    negative_ttl_sec: ?u32,
) !?[]u8 {
    const payload = owned.payloadSlice();
    const arcount = std.mem.readInt(u16, payload[10..12], .big);
    const add_opt = client.edns_present and offsets.opt == null and
        payload.len <= wire.max_message_len - wire.min_record_wire_len and
        arcount < wire.max_records_per_section and offsets.ttls.len < wire.max_total_records;
    const len = payload.len + @as(usize, if (add_opt) wire.min_record_wire_len else 0);
    const framed = client.client_transport == .tcp;
    if (!framed and len > client.udp_budget) return null;
    const prefix: usize = if (framed) wire.tcp_length_prefix_len else 0;
    const out = try allocator.alloc(u8, prefix + len);
    if (framed) std.mem.writeInt(u16, out[0..2], @intCast(len), .big);
    const packet = out[prefix..];
    @memcpy(packet[0..payload.len], payload);
    patchWireResponse(packet, client, offsets.ttls, owned.age_sec, negative_ttl_sec);

    // The sole question cannot point backwards to another name. Its canonical
    // form was matched on admission; waiters may differ only in letter case.
    var pos: usize = wire.header_len;
    while (packet[pos] != 0) {
        const n = packet[pos];
        @memcpy(packet[pos + 1 ..][0..n], client.original_name.asSlice()[pos - wire.header_len ..][0..n]);
        pos += 1 + n;
    }

    if (add_opt) {
        std.mem.writeInt(u16, packet[10..12], arcount + 1, .big);
        @memset(packet[payload.len..], 0);
        std.mem.writeInt(u16, packet[payload.len + 1 ..][0..2], wire.type_opt, .big);
    }
    if (offsets.opt orelse if (add_opt) payload.len + 1 else null) |opt| {
        std.mem.writeInt(u16, packet[opt + 2 ..][0..2], client.udp_budget, .big);
        putU32(packet, opt + 4, if (client.edns_do) wire.edns_flag_do else 0);
        // Never leak upstream cookies/options. A nonempty, validated TLV list
        // can always be replaced by one equally sized zero-padding option.
        const size: usize = std.mem.readInt(u16, packet[opt + 8 ..][0..2], .big);
        if (size != 0) {
            const options = packet[opt + 10 ..][0..size];
            std.mem.writeInt(u16, options[0..2], edns_option_padding, .big);
            std.mem.writeInt(u16, options[2..4], @intCast(size - 4), .big);
            @memset(options[4..], 0);
        }
    }
    return out;
}

fn deliverEncodedReply(
    self: *Service,
    ticket: DeliveryTicket,
    client: *const ClientQuestion,
    bytes: []const u8,
    terminal: stats.Terminal,
    explanation: *const DecisionExplanation,
) void {
    const outcome = self.worker.complete(ticket.stats_ticket, terminal) catch {
        self.output_drops +|= 1;
        return;
    };
    var reply = ClientReply{
        .client_tag = client.client_tag,
        .listener_id = client.listener_id,
        .source = client.source,
        .source_port = client.source_port,
        .transport = client.client_transport,
        .client_id = client.client_id,
        .bytes = bytes,
        .truncated = false,
        .outcome = outcome,
        .explanation = explanation.*,
    };
    reply.explanation.outcome = outcome;
    ticket.deliver(self, client, &reply);
}

/// Only for owned, re-encoded answers with upstream OPT and additionals
/// removed. Never patch the transport's original packet through this path.
fn deliverSharedReply(
    self: *Service,
    ticket: DeliveryTicket,
    client: *const ClientQuestion,
    payload: []const u8,
    ttl_offsets: ?[]const u16,
    render: Render,
    terminal: stats.Terminal,
    explanation: *const DecisionExplanation,
) void {
    ticket.beginRender(self);
    fast: {
        // Cuts, changed spelling, client OPT and truncation all need the
        // general renderer. Never change the shared bytes between waiters.
        const offsets = ttl_offsets orelse break :fast;
        if (client.edns_present or !sharedQuestionMatches(payload, client)) break :fast;
        const answers: usize = std.mem.readInt(u16, payload[6..8], .big);
        const authorities: usize = std.mem.readInt(u16, payload[8..10], .big);
        if (offsets.len != answers + authorities or std.mem.readInt(u16, payload[10..12], .big) != 0) break :fast;
        const framed = client.client_transport == .tcp;
        if (payload.len > wire.max_message_len or (!framed and payload.len > client.udp_budget)) break :fast;
        for (offsets) |offset| {
            if (offset < 4 or @as(usize, offset) + 4 > payload.len) break :fast;
        }
        const prefix: usize = if (framed) wire.tcp_length_prefix_len else 0;
        const len = prefix + payload.len;
        var stack: [4096]u8 = undefined;
        const out = if (len <= stack.len) stack[0..len] else self.allocator.alloc(u8, len) catch break :fast;
        defer if (len > stack.len) self.allocator.free(out);
        if (framed) std.mem.writeInt(u16, out[0..2], @intCast(payload.len), .big);
        @memcpy(out[prefix..], payload);
        patchWireResponse(out[prefix..], client, offsets, render.elapsed_sec, render.negative_ttl_sec);
        deliverEncodedReply(self, ticket, client, out, terminal, explanation);
        return;
    }
    finishAndDeliver(self, ticket, client, null, payload, render, terminal, explanation.*);
}

fn startPrefetch(
    self: *Service,
    key: *const cache.Key,
    client: *const ClientQuestion,
    decision: *const routes.Decision,
    config: *const Config,
) void {
    if (self.shutting_down) return;
    const destination = &decision.destination.?;
    const now_ms = self.options.clock.now();
    if (now_ms >= client.deadline_ms or self.current.generation != key.route_generation or
        key.policy.pause_generation != self.control_generation or key.policy.revision != self.policy_engine.currentRevision()) return;
    if (countPendingForPeer(self, client) + 1 >= config.limits.max_pending_per_peer) return;
    const handle = self.coalescer.beginRefresh(key, now_ms) orelse return;
    const pending_index = findFreePending(self) orelse {
        _ = self.coalescer.cancel(handle);
        return;
    };
    self.pending[pending_index] = .{
        .active = true,
        .refresh = true,
        .lookup_id = handle.lookup_id,
        .leader_ticket = handle.ticket,
        .cache_key = key.*,
        .question = client.*,
        .decision = decision.*,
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
    for (self.pending, 0..) |*slot, index| {
        if (slot.active and slot.lookup_id == lookup_id) return index;
    }
    return null;
}

fn findWaiter(self: *Service, lookup_id: cache.LookupId, ticket: cache.TicketId) ?usize {
    for (self.waiters, 0..) |*slot, index| {
        if (slot.active and slot.lookup_id == lookup_id and slot.ticket == ticket) return index;
    }
    return null;
}

fn countPendingForPeer(self: *Service, client: *const ClientQuestion) usize {
    var count: usize = 0;
    for (self.waiters) |*slot| {
        if (!slot.active) continue;
        const other = &slot.question;
        if (other.listener_id == client.listener_id and other.source.eql(client.source)) count += 1;
    }
    for (self.pending) |*slot| {
        if (!slot.active or !slot.refresh) continue;
        const other = &slot.question;
        if (other.listener_id == client.listener_id and other.source.eql(client.source)) count += 1;
    }
    return count;
}

fn findReentry(self: *Service, client: *const ClientQuestion, destination: routes.IpAddress) ?cache.LookupId {
    for (self.pending) |*slot| {
        if (!slot.active) continue;
        if (slot.question.view_id != client.view_id) continue;
        if (slot.question.qtype != client.qtype or slot.question.qclass != client.qclass) continue;
        if (!slot.question.canonical_name.eql(&client.canonical_name)) continue;
        const current = &slot.current_endpoint.address;
        const original = &slot.decision.destination.?.endpoint.address;
        if (!current.eql(client.source) and !original.eql(client.source)) continue;
        if (!current.eql(destination) and !original.eql(destination)) continue;
        return slot.lookup_id;
    }
    return null;
}

fn recordPhysicalSend(self: *Service, pending: *PendingLookup) void {
    if (pending.sent) return;
    pending.sent = true;
    if (findWaiter(self, pending.lookup_id, pending.leader_ticket)) |index| {
        self.worker.recordUpstreamSend(self.waiters[index].stats_ticket) catch {};
    }
    self.physical_upstream_sends +|= 1;
}

fn recordEnrichmentSend(self: *Service, entry: *EnrichmentEntry) void {
    if (entry.sent) return;
    entry.sent = true;
    self.internal_enrichment_sends +|= 1;
    self.enrichment_counters.physical_sends +|= 1;
}

fn failureImpliesSubmission(failure: TransportFailure) bool {
    return switch (failure) {
        .timeout, .malformed_response, .wrong_peer, .wrong_family, .ambiguous_write => true,
        else => false,
    };
}

fn cancelToken(self: *Service, endpoint: routes.Endpoint, canceled: CanceledToken) void {
    // A canceled job can still race its retirement notification. Distinguish
    // its late packet from an unsolicited token without keeping a job alive.
    self.canceled_tokens[self.canceled_cursor] = canceled;
    self.canceled_cursor = (self.canceled_cursor + 1) % self.canceled_tokens.len;
    self.options.transport.cancel(endpoint, canceled.token);
}

fn cancelPendingAttempt(self: *Service, pending: *PendingLookup) void {
    if (!pending.waiting) return;
    const token = pending.pending_token;
    pending.waiting = false;
    pending.pending_token = 0;
    cancelToken(self, pending.current_endpoint, .{ .token = token, .sent = pending.sent });
}

const AbortKind = enum { failed, denied, blocked };

fn abortPendingLookup(
    self: *Service,
    lookup_id: cache.LookupId,
    rcode: types.ResponseCode,
    kind: AbortKind,
) void {
    const index = findPending(self, lookup_id) orelse return;
    const pending = &self.pending[index];
    pending.active = false;
    if (pending.refresh) {
        self.cache_store.noteRefreshFailure(&pending.cache_key, self.options.clock.now());
        _ = self.coalescer.cancel(.{ .lookup_id = lookup_id, .ticket = pending.leader_ticket });
    }
    cancelPendingAttempt(self, pending);

    for (self.waiters) |*waiter| {
        if (!waiter.active or waiter.lookup_id != lookup_id) continue;
        const ticket = waiter.ticket;
        const stats_ticket = waiter.stats_ticket;
        // A reentrant sink may immediately reuse this slot. Only the query
        // log reads the question after the sink returns.
        var snapshot: ClientQuestion = undefined;
        var client = &waiter.question;
        if (client.query != null) {
            snapshot = client.*;
            client = &snapshot;
        }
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
        deliverSynthetic(self, .{ .stats_ticket = stats_ticket, .from_pending = true }, client, rcode, terminal, final_explanation, false);
    }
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
    source_port: u16,
    started_ms: u64,
    deadline_ms: u64,
    now_ms: u64,
) ?TransportFailure {
    if (meta.ambiguous) return .ambiguous_write;
    const received = meta.received_at_ms orelse now_ms;
    if (received < started_ms or received > now_ms) return .malformed_response;
    if (now_ms >= deadline_ms) return .timeout;
    if (transport == .udp and meta.source_port != 0 and meta.source_port != source_port) return .wrong_peer;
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
    if (!message.supportsEdnsVersion()) return error.InvalidResponse;
    if (message.edns) |*edns| {
        if (!edns.optionsValid()) return error.InvalidResponse;
    }
    if (message.question == null) return error.InvalidResponse;
    const question = &message.question.?;
    if (!question.name.eql(&client.canonical_name)) return error.InvalidResponse;
    if (question.qtype != client.qtype or question.qclass != client.qclass) return error.InvalidResponse;
    return message;
}

// The wire decoder has already checked DNAME's sole, uncompressed target.
// Only the answer proof needs its dotted spelling; no DNAME scratch escapes.
fn dnameTarget(raw: []const u8, out: *[wire.max_name_text_len]u8) []const u8 {
    if (raw.len == 1) return ".";
    var pos: usize = 0;
    while (raw[pos] != 0) {
        const len: usize = raw[pos];
        @memcpy(out[pos..][0..len], raw[pos + 1 ..][0..len]);
        out[pos + len] = '.';
        pos += len + 1;
    }
    return out[0..pos];
}

fn proveMessage(
    message: *const wire.Message,
    key: *const cache.Key,
    status: wire.FullRcode,
    scratch: *[cache.hard_max_cname_names][]const u8,
    soa: *?cache.Soa,
) !cache.AnswerProof {
    var answers: [wire.max_records_per_section]cache.AnswerRecord = undefined;
    var targets: [cache.hard_max_cname_names][wire.max_name_text_len]u8 = undefined;
    var dnames: usize = 0;
    for (message.answers, 0..) |*record, i| {
        answers[i] = .{
            .owner = record.name.asSlice(),
            .rtype = record.rtype,
            .class = record.class,
            .target = switch (record.rtype) {
                wire.type_cname => record.data.cname.asSlice(),
                wire.type_dname => blk: {
                    if (dnames == targets.len) return error.TooManyCnames;
                    dnames += 1;
                    break :blk dnameTarget(record.data.unknown, &targets[dnames - 1]);
                },
                else => null,
            },
        };
    }
    soa.* = null;
    for (message.authorities) |*record| {
        if (record.class != key.qclass) return error.InvalidAnswer;
        if (record.rtype != wire.type_soa) continue;
        if (soa.* != null) return error.InvalidAnswer;
        const value = try record.soa();
        soa.* = .{
            .owner = record.name.asSlice(),
            .class = record.class,
            .ttl_sec = record.ttl,
            .minimum_sec = value.minimum,
        };
    }
    return cache.proveAnswer(key, status.toU12(), answers[0..message.answers.len], soa.*, scratch);
}

fn aliasesWithinRoute(
    table: *const routes.RouteTable,
    client: *const ClientQuestion,
    planned: *const routes.Decision,
    peer: routes.Endpoint,
    aliases: []const []const u8,
) bool {
    for (aliases) |alias| {
        const checked = table.recheckAttempt(client.ingress, .{
            .name = alias,
            .qtype = routeQType(client.qtype),
        }, planned.*, peer);
        if (!checked.valid) return false;
    }
    return true;
}

fn failureRouteOutcome(failure: TransportFailure) routes.UpstreamOutcome {
    return switch (failure) {
        .timeout => .timeout,
        .@"unreachable", .connection_refused, .io_error => .upstream_unreachable,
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
        abortPendingLookup(self, lookup_id, .servfail, .failed);
        return;
    }
    if (pending.total_attempts >= self.current.config.limits.max_total_sends or
        pending.current_sends >= self.current.config.limits.max_sends_per_endpoint)
    {
        abortPendingLookup(self, lookup_id, .servfail, .failed);
        return;
    }

    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const config = &config_ref.ptr.config;
    const table = &config_ref.ptr.table;
    if (!table.recheckAttempt(pending.question.ingress, routeQuestionFromClient(&pending.question), pending.decision, pending.current_endpoint).valid or
        (pending.current_kind == .local_router and !upstream.isLanAddress(toTypesIp(pending.current_endpoint.address))))
    {
        abortPendingLookup(self, lookup_id, .refused, .denied);
        return;
    }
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
    pending.sent = false;

    const query = encodeUpstreamQuery(self, config, &pending.question, pending.upstream_id) catch {
        abortPendingLookup(self, lookup_id, .servfail, .failed);
        return;
    };
    defer self.allocator.free(query);
    const response_buf = self.options.transport.responseBuffer(self.allocator, config.limits.max_upstream_response_bytes) catch {
        abortPendingLookup(self, lookup_id, .servfail, .failed);
        return;
    };
    defer self.allocator.free(response_buf);

    const timeout_ms = @min(config.limits.upstream_timeout_ms, pending.deadline_ms - now_ms);
    pending.attempt_started_ms = now_ms;
    pending.attempt_deadline_ms = now_ms + timeout_ms;
    pending.source_port = nextSourcePort(self);
    const request = ExchangeRequest{
        .service = self,
        .attempt_id = pending.attempt_id,
        .listener_id = pending.question.listener_id,
        .endpoint = pending.current_endpoint,
        .transport = transport,
        .view_id = pending.question.view_id,
        .now_ms = now_ms,
        .timeout_ms = timeout_ms,
        .tls_server_name = pending.tls_server_name[0..@as(usize, pending.tls_server_name_len)],
        .http_path = if (pending.http_path_len == 0) upstream.default_doh_path else pending.http_path[0..pending.http_path_len],
        .upstream_id = pending.upstream_id,
        .source_port = pending.source_port,
        .query = query,
        .response_capacity = config.limits.max_upstream_response_bytes,
        .response_buf = response_buf,
    };
    const result = self.options.transport.exchange(&request);

    // A transport callback is allowed to re-enter the in-process driver. The
    // re-entrant path may have completed or cancelled this lookup already.
    const after = findPending(self, lookup_id) orelse {
        if (result == .pending) {
            const token = result.pending.token;
            cancelToken(self, request.endpoint, .{ .token = if (token == 0) request.attempt_id else token, .sent = result.pending.sent });
            if (result.pending.sent) self.physical_upstream_sends +|= 1;
        }
        return;
    };
    const after_pending = &self.pending[after];
    switch (result) {
        .response => |response| {
            recordPhysicalSend(self, after_pending);
            if (response.meta.ambiguous) return handleTransportFailure(self, lookup_id, .ambiguous_write);
            const bytes = request.synchronousResponse(response.len) orelse {
                recordHealth(self, .integrity_reject, now_ms);
                handleAttemptFailure(self, lookup_id, .wrong_source, .integrity_reject);
                return;
            };
            handleAttemptResponse(self, lookup_id, response.meta, bytes);
        },
        .pending => |token| {
            after_pending.waiting = true;
            after_pending.pending_token = if (token.token == 0) after_pending.attempt_id else token.token;
            after_pending.source_port = token.source_port orelse request.source_port;
            if (token.sent) recordPhysicalSend(self, after_pending);
        },
        .failure => |failure| {
            if (failureImpliesSubmission(failure)) recordPhysicalSend(self, after_pending);
            handleTransportFailure(self, lookup_id, failure);
        },
    }
}

fn handleTransportFailure(self: *Service, lookup_id: cache.LookupId, failure: TransportFailure) void {
    if (findPending(self, lookup_id) == null) return;
    const now_ms = self.options.clock.now();
    switch (failure) {
        .loop_detected => {
            recordHealth(self, .loop_detected, now_ms);
            abortPendingLookup(self, lookup_id, .servfail, .failed);
            return;
        },
        .tls_trust_failed, .tls_hostname_mismatch, .tls_unavailable => {
            recordHealth(self, .tls_failure, now_ms);
            abortPendingLookup(self, lookup_id, .servfail, .failed);
            return;
        },
        .ambiguous_write, .canceled, .unsupported_transport, .wrong_transport => {
            if (failure != .canceled) recordHealth(self, .upstream_failure, now_ms);
            abortPendingLookup(self, lookup_id, .servfail, .failed);
            return;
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
    const recheck = table.recheckAttempt(pending.question.ingress, routeQuestionFromClient(&pending.question), pending.decision, pending.current_endpoint);
    if (!recheck.valid) {
        abortPendingLookup(self, lookup_id, .refused, .denied);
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
        if (!pending.failover_attempted and pending.total_attempts < self.current.config.limits.max_total_sends and now_ms < pending.deadline_ms) {
            if (!table.recheckAttempt(pending.question.ingress, routeQuestionFromClient(&pending.question), pending.decision, endpoint).valid) {
                recordHealth(self, .integrity_reject, now_ms);
                abortPendingLookup(self, lookup_id, .servfail, .failed);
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
    if (outcome == .timeout) rememberTimeout(self, pending, now_ms);
    abortPendingLookup(self, lookup_id, .servfail, .failed);
}

fn rememberTimeout(self: *Service, pending: *const PendingLookup, now_ms: u64) void {
    if (pending.refresh or !pending.sent or pending.cache_key.route_generation != self.current.generation or
        pending.cache_key.policy.revision != self.policy_engine.currentRevision() or
        pending.cache_key.policy.pause_generation != self.control_generation) return;
    _ = self.cache_store.putResolutionFailure(&pending.cache_key, .{
        .code = .timeout,
        .exhausted = true,
        .refresh = false,
    }, now_ms) catch {};
}

const CompletionKind = union(enum) {
    /// Both layouts borrow scratch only during synchronous waiter delivery.
    usable: []const u16,
    original: wire.ResponseOffsets,
    failed_response,
};

fn completePendingWithReply(
    self: *Service,
    lookup_id: cache.LookupId,
    spec: cache.ReplySpec,
    completion_kind: CompletionKind,
    planned_decision: *const routes.Decision,
) void {
    const pending_index = findPending(self, lookup_id) orelse return;
    const leader_ticket = self.pending[pending_index].leader_ticket;
    const peer = self.pending[pending_index].current_endpoint;
    const negative_ttl_sec = if ((spec.nodata or spec.rcode == cache.rcode_nxdomain) and
        (spec.age_sec != 0 or self.pending[pending_index].current_transport == .doh))
        spec.negativeTtl(self.current.config.cache.max_negative_ttl_sec)
    else
        null;
    const now_ms = self.options.clock.now();
    var report = self.coalescer.complete(lookup_id, .{ .reply = spec }, now_ms) catch {
        abortPendingLookup(self, lookup_id, .servfail, .failed);
        return;
    };
    defer report.deinit();
    // A successful refresh with no foreground joiners has no owned reply.
    self.pending[pending_index].active = false;

    const owned = if (report.reply) |*reply| reply else return;
    var scratch: [cache.hard_max_cname_names][]const u8 = undefined;
    const aliases = cache.borrowAliases(owned.cnameChain(), &scratch);

    for (report.deliveries) |*delivery| {
        const waiter_index = findWaiter(self, lookup_id, delivery.ticket) orelse continue;
        const waiter = &self.waiters[waiter_index];
        const stats_ticket = waiter.stats_ticket;
        // The released slot can be reused by a health hook or sink. Snapshot
        // only this delivery, never the entire pending lookup or waiter table.
        const client = waiter.question;
        const waiter_explanation = waiter.explanation;
        waiter.active = false;
        deliverCompletionWaiter(
            self,
            stats_ticket,
            &client,
            owned,
            aliases,
            completion_kind,
            planned_decision,
            peer,
            negative_ttl_sec,
            waiter_explanation,
            delivery.ticket == leader_ticket,
        );
    }
}

fn deliverCompletionWaiter(
    self: *Service,
    waiter_ticket: stats.Ticket,
    client: *const ClientQuestion,
    owned: *const cache.OwnedReply,
    aliases: []const []const u8,
    completion_kind: CompletionKind,
    planned_decision: *const routes.Decision,
    peer: routes.Endpoint,
    negative_ttl_sec: ?u32,
    initial_explanation: DecisionExplanation,
    is_leader: bool,
) void {
    const stats_ticket = DeliveryTicket{ .stats_ticket = waiter_ticket, .from_pending = true };
    var explanation = initial_explanation;
    const now_ms = self.options.clock.now();
    if (now_ms >= client.deadline_ms) {
        deliverSynthetic(self, stats_ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
        return;
    }
    // Output callbacks can re-enter between two deliveries.
    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const table = &config_ref.ptr.table;
    const recheck = table.recheckAttempt(client.ingress, routeQuestionFromClient(client), planned_decision.*, peer);
    if (!recheck.valid) {
        explanation.response_code = .refused;
        explanation.allowed = false;
        deliverSynthetic(self, stats_ticket, client, .refused, .{ .access_denied = true, .lookup = .failed }, explanation, false);
        return;
    }
    if (planned_decision.destination.?.kind == .public_upstream and planned_decision.generation != config_ref.ptr.generation) {
        deliverSynthetic(self, stats_ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
        return;
    }
    if (!aliasesWithinRoute(table, client, planned_decision, peer, aliases)) {
        recordHealth(self, .alias_boundary_reject, now_ms);
        deliverSynthetic(self, stats_ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
        return;
    }
    if (!planned_decision.destination.?.endpoint.eql(peer)) {
        explanation.endpoint = peer;
        explanation.destination_name = planned_decision.failover_name.?;
    }
    var policy_ref = self.policy_engine.acquire();
    defer policy_ref.release();
    var list_reader = self.blocklist_manager.acquire();
    defer if (list_reader) |*reader| reader.deinit();
    const list_view = if (list_reader) |*reader| reader.view() else null;
    const identity = resolveIdentity(self, config_ref.ptr, client, now_ms);
    var policy_context = initialPolicyContext(self, &identity, policy_ref.revision());
    const filter = evaluateNamesWithSnapshot(
        self,
        policy_ref,
        list_view,
        &identity,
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
        .usable, .original => .{ .lookup = if (is_leader) .forwarded else .coalesced },
        .failed_response => .{ .lookup = .failed, .follower_failed = !is_leader },
    };
    explanation.cached = false;
    explanation.coalesced = completion_kind != .failed_response and !is_leader;
    const status: wire.FullRcode = @fromBackingInt(@intCast(owned.rcode));
    if (completion_kind == .failed_response) {
        finishAndDeliver(self, stats_ticket, client, null, null, .{ .status = status }, terminal, explanation);
        return;
    }
    explanation.response_code = typeResponseCode(@intCast(owned.rcode));
    if (completion_kind == .original) {
        const encoded = encodeOriginalReply(self.allocator, client, owned, completion_kind.original, negative_ttl_sec) catch {
            deliverSynthetic(self, stats_ticket, client, .servfail, .{ .lookup = .failed }, explanation, false);
            return;
        };
        if (encoded) |bytes| {
            defer self.allocator.free(bytes);
            deliverEncodedReply(self, stats_ticket, client, bytes, terminal, &explanation);
        } else {
            var tc = wire.Message{};
            tc.header.setAa(owned.flags.authoritative);
            tc.header.setTc(true);
            finishAndDeliver(self, stats_ticket, client, &tc, null, .{ .status = status }, terminal, explanation);
        }
        return;
    }
    deliverSharedReply(self, stats_ticket, client, owned.payloadSlice(), completion_kind.usable, .{
        .status = status,
        .elapsed_sec = owned.age_sec,
        .negative_ttl_sec = negative_ttl_sec,
    }, terminal, &explanation);
}

fn readU32(bytes: []const u8, pos: usize) u32 {
    return (@as(u32, bytes[pos]) << 24) |
        (@as(u32, bytes[pos + 1]) << 16) |
        (@as(u32, bytes[pos + 2]) << 8) |
        @as(u32, bytes[pos + 3]);
}

fn handleAttemptResponse(self: *Service, lookup_id: cache.LookupId, meta: ResponseMeta, bytes: []const u8) void {
    const index = findPending(self, lookup_id) orelse return;
    const pending = &self.pending[index];
    pending.waiting = false;
    pending.pending_token = 0;
    const endpoint = pending.current_endpoint;
    const transport = pending.current_transport;
    const upstream_id = pending.upstream_id;
    const question = &pending.question;

    const expected_tls_name = pending.tls_server_name[0..pending.tls_server_name_len];
    const now_ms = self.options.clock.now();
    if (verifyResponseMeta(meta, endpoint, transport, expected_tls_name, pending.source_port, pending.attempt_started_ms, pending.attempt_deadline_ms, now_ms)) |failure| {
        if (failure != .timeout and failure != .ambiguous_write) self.integrity_rejections +|= 1;
        handleTransportFailure(self, lookup_id, failure);
        return;
    }

    var message = validateUpstreamMessage(self, bytes, question, upstream_id) catch {
        self.integrity_rejections +|= 1;
        handleAttemptFailure(self, lookup_id, .wrong_source, .integrity_reject);
        return;
    };
    defer message.deinit(self.allocator);

    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const table = &config_ref.ptr.table;
    const recheck = table.recheckAttempt(question.ingress, routeQuestionFromClient(question), pending.decision, endpoint);
    if (!recheck.valid) {
        abortPendingLookup(self, lookup_id, .refused, .denied);
        return;
    }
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

    // Inspect the complete status before discarding hop-specific OPT state.
    const status = message.fullRcode();
    if (!status.isAnswerStatus()) {
        if (pending.refresh) self.cache_store.noteRefreshFailure(&pending.cache_key, now_ms);
        completePendingWithReply(self, lookup_id, .{
            .payload = &.{},
            .rcode = status.toU12(),
        }, .failed_response, &recheck.decision);
        return;
    }
    var scratch: [cache.hard_max_cname_names][]const u8 = undefined;
    var soa: ?cache.Soa = null;
    const proof = proveMessage(&message, &pending.cache_key, status, &scratch, &soa) catch {
        self.integrity_rejections +|= 1;
        recordHealth(self, .integrity_reject, now_ms);
        abortPendingLookup(self, lookup_id, .servfail, .failed);
        return;
    };
    if (!aliasesWithinRoute(table, question, &recheck.decision, endpoint, proof.cname_chain)) {
        recordHealth(self, .alias_boundary_reject, now_ms);
        abortPendingLookup(self, lookup_id, .servfail, .failed);
        return;
    }

    var policy_ref = self.policy_engine.acquire();
    defer policy_ref.release();
    var list_reader = self.blocklist_manager.acquire();
    defer if (list_reader) |*reader| reader.deinit();
    const list_view = if (list_reader) |*reader| reader.view() else null;
    const identity = resolveIdentity(self, config_ref.ptr, question, now_ms);
    var policy_context = initialPolicyContext(self, &identity, policy_ref.revision());
    if (proof.cname_chain.len >= self.policy_engine.limits.max_aliases) {
        abortPendingLookup(self, lookup_id, .refused, .blocked);
        return;
    }
    const filter = evaluateNamesWithSnapshot(
        self,
        policy_ref,
        list_view,
        &identity,
        question.view_id,
        question.canonical_name.asSlice(),
        proof.cname_chain,
        now_ms,
        &policy_context,
    );
    if (filter.kind == .denied) {
        abortPendingLookup(self, lookup_id, .refused, .denied);
        return;
    }
    if (filter.kind == .blocked) {
        abortPendingLookup(self, lookup_id, .refused, .blocked);
        return;
    }

    var ttl_values: [wire.max_total_records]u32 = undefined;
    for (message.answers, 0..) |*record, i| ttl_values[i] = record.ttl;
    for (message.authorities, message.answers.len..) |*record, i| ttl_values[i] = record.ttl;
    var spec = cache.ReplySpec{
        .payload = bytes,
        .rcode = status.toU12(),
        .age_sec = meta.http_age_sec orelse 0,
        .flags = .{
            .truncated = false,
            .authoritative = message.header.aa(),
            .recursion_available = message.header.ra(),
            .authentic_data = false,
            .checking_disabled = message.header.cd(),
        },
        .ttl_values_sec = ttl_values[0 .. message.answers.len + message.authorities.len],
        .soa = soa,
        .nodata = status == .noerror and !proof.has_data_answer,
        .cname_chain = proof.cname_chain,
    };

    if (message.needsOriginalWire()) {
        var offsets: [wire.max_total_records]u16 = undefined;
        const layout = wire.collectResponseOffsets(bytes, &offsets) catch unreachable; // Fully decoded above.
        if (pending.refresh) self.cache_store.noteRefreshFailure(&pending.cache_key, now_ms);
        completePendingWithReply(self, lookup_id, spec, .{ .original = layout }, &recheck.decision);
        return;
    }

    // Only validated, relocatable answers and authorities belong to the
    // shared packet. Keep all ordinary TTLs unaged until client rendering.
    message.additionals = &.{};
    message.edns = null;
    message.header.setAd(false);
    var offsets: [wire.max_total_records]u16 = undefined;
    const ttls = offsets[0..spec.ttl_values_sec.len];
    const payload = wire.encodeMessageAllocOptions(self.allocator, &message, wire.max_message_len, .{ .ttl_offsets = ttls }) catch {
        abortPendingLookup(self, lookup_id, .servfail, .failed);
        return;
    };
    defer self.allocator.free(payload);
    spec.payload = payload;

    var stored = false;
    if (proof.cacheable and pending.cache_key.shareable() and pending.cache_key.route_generation == config_ref.ptr.generation and
        pending.cache_key.policy.eql(policy_context) and !policy_context.bypassExpiredAt(now_ms))
    {
        var cache_spec = spec;
        cache_spec.ttl_offsets = ttls;
        if (self.cache_store.put(&pending.cache_key, cache_spec, now_ms)) |result| {
            stored = result == .inserted or result == .replaced;
        } else |_| {}
    }
    if (pending.refresh and !stored) self.cache_store.noteRefreshFailure(&pending.cache_key, now_ms);
    // The coalescer copies the packet for reentrant delivery. Its TTL layout
    // remains live on this stack, so it need not allocate a second index.
    completePendingWithReply(self, lookup_id, spec, .{ .usable = ttls }, &recheck.decision);
}

fn attachWaiter(
    self: *Service,
    handle: cache.LookupHandle,
    client: *const ClientQuestion,
    stats_ticket: stats.Ticket,
    explanation: *const DecisionExplanation,
) ?usize {
    for (self.waiters, 0..) |*slot, index| {
        if (slot.active) continue;
        slot.* = .{
            .active = true,
            .ticket = handle.ticket,
            .lookup_id = handle.lookup_id,
            .stats_ticket = stats_ticket,
            .question = client.*,
            .explanation = explanation.*,
        };
        return index;
    }
    return null;
}

fn findFreePending(self: *Service) ?usize {
    for (self.pending, 0..) |*slot, index| {
        if (!slot.active) return index;
    }
    return null;
}

// Only recover a question for a bounded FORMERR. Never admit the partial
// packet to normal resolution or reflect a response or untrusted ingress.
fn malformedQuery(input: QueryInput, table: *const routes.RouteTable) ?wire.Message {
    const question = wire.queryQuestion(input.wire) catch return null;
    const header = wire.Header{
        .id = std.mem.readInt(u16, input.wire[0..2], .big),
        .flags = std.mem.readInt(u16, input.wire[2..4], .big),
    };
    if (header.opcode() != 0 or table.resolveViewName(.{ .listener_id = input.listener_id, .source = input.source }) == null) return null;
    return .{ .header = header, .question = question };
}

fn serviceSubmit(self: *Service, input: QueryInput, latency: ?*SubmitTiming) SubmitStatus {
    if (self.shutting_down) {
        self.worker.recordDropped();
        return .shutting_down;
    }
    const query_start: ?u64 = if (self.options.query_log != null)
        if (latency) |sample| sample.started_ns else self.latencyNow()
    else
        null;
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

    var malformed = false;
    if (latency) |sample| sample.decode_ns = self.latencyNow();
    var message = wire.decodeQuery(self.allocator, input.wire) catch |err| blk: {
        if (err == error.OutOfMemory) {
            self.worker.recordDropped();
            return .dropped;
        }
        malformed = true;
        break :blk malformedQuery(input, &config_ref.ptr.table) orelse {
            self.worker.recordMalformed();
            return .malformed;
        };
    };
    defer message.deinit(self.allocator);
    if (latency) |sample| sample.policy_ns = self.latencyNow();
    if (message.question == null or message.header.opcode() != 0) {
        self.worker.recordMalformed();
        return .malformed;
    }

    var client = clientQuestionFromMessage(config, input, &message, now_ms);
    const decision = config_ref.ptr.table.decide(client.ingress, routeQuestionFromClient(&client));
    client.view_id = if (decision.view) |*view| config.viewIdForName(view.slice()) orelse 0 else 0;
    const identity = resolveIdentity(self, config_ref.ptr, &client, now_ms);
    const host_key = admissionHostKey(self, &client, &identity, now_ms);
    if (query_start) |start| {
        client.query = .{
            .started_ns = start,
            .config_generation = config_ref.ptr.generation,
            .observed_at_ms = if (identity.binding_index) |index| self.bindings[index].observed_at_ms else 0,
            .lease_epoch = identity.lease_epoch,
            .binding_index = identity.binding_index,
        };
    }
    const stats_ticket = DeliveryTicket{
        .stats_ticket = self.worker.admit(host_key, client.view_id, now_ms) catch return .dropped,
        .latency = latency,
    };
    var explanation = explanationForDecision(&decision, client.view_id, identity.mode, host_key);

    if (client.deadline_ms <= now_ms) {
        explanation.response_code = .servfail;
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    }

    if (decision.view != null) {
        if (malformed or message.header.tc() or message.header.aa() or message.header.ra() or message.header.z() or message.fullRcode() != .noerror or
            message.answers.len != 0 or message.authorities.len != 0 or message.additionals.len != 0 or
            (message.edns != null and !message.edns.?.optionsValid()))
        {
            deliverSynthetic(self, stats_ticket, &client, .formerr, .{ .lookup = .failed }, explanation, false);
            return .replied;
        }
        if (message.badversResponse(client.udp_budget)) |badvers| {
            finishAndDeliver(self, stats_ticket, &client, &badvers, null, .{}, .{ .lookup = .failed }, explanation);
            return .replied;
        }
        const unsupported = switch (client.qtype) {
            0, wire.type_opt, 249...254, 65535 => true,
            else => false,
        };
        if (client.qclass != wire.class_in or unsupported) {
            deliverSynthetic(self, stats_ticket, &client, .refused, .{ .lookup = .failed }, explanation, false);
            return .replied;
        }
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

    if (config.enrichment_enabled and identity.mode != .proxy_aggregate and
        (input.lease_epoch == 0 or input.lease_epoch == identity.lease_epoch))
    {
        var ingress = client.ingress;
        ingress.lease_epoch = identity.lease_epoch;
        enqueueEnrichment(self, ingress, client.view_id, identity.valid_until_ms, now_ms);
    }

    var policy_ref = self.policy_engine.acquire();
    defer policy_ref.release();
    var list_reader = self.blocklist_manager.acquire();
    defer if (list_reader) |*reader| reader.deinit();
    const list_view = if (list_reader) |*reader| reader.view() else null;
    if (findReentry(self, &client, decision.destination.?.endpoint.address)) |loop_lookup| {
        recordHealth(self, .loop_detected, now_ms);
        abortPendingLookup(self, loop_lookup, .servfail, .failed);
        explanation.response_code = .servfail;
        explanation.allowed = false;
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    }

    var policy_context = initialPolicyContext(self, &identity, policy_ref.revision());
    var filter = evaluateNamesWithSnapshot(
        self,
        policy_ref,
        list_view,
        &identity,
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

    const local_match = findLocalRecord(config.local_records[0..config_ref.ptr.local_span], client.canonical_name.asSlice(), client.qtype);
    if (local_match.record) |record| {
        if (record.qtype == .cname) {
            const target = record.data.cname.slice();
            const alias_list = [_][]const u8{target};
            if (!aliasesWithinRoute(&config_ref.ptr.table, &client, &decision, decision.destination.?.endpoint, &alias_list)) {
                recordHealth(self, .alias_boundary_reject, now_ms);
                deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
                return .replied;
            }
            filter = evaluateNamesWithSnapshot(self, policy_ref, list_view, &identity, client.view_id, client.canonical_name.asSlice(), alias_list[0..], now_ms, &policy_context);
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
    if (local_match.owner_exists) {
        explanation.local = true;
        explanation.response_code = .noerror;
        deliverSynthetic(self, stats_ticket, &client, .noerror, .{ .lookup = .local }, explanation, true);
        return .replied;
    }

    const key = makeCacheKey(&client, &message, &decision, policy_context) catch {
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    };
    if (latency) |sample| sample.lookup_ns = self.latencyNow();
    const maybe_cached = self.cache_store.lookupView(&key, now_ms) catch {
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    };
    if (latency) |sample| sample.lookup_end_ns = self.latencyNow();
    if (maybe_cached) |*cached| {
        // Only a .noerror decision for a named view has a destination. With
        // the same retained table, ingress and question, recheckAttempt for
        // that very primary would repeat decide. Aliases still need routing.
        const peer = decision.destination.?.endpoint;
        if (cached.kind == .failure) {
            // Failure suppression is a cache hit for the query log, but not
            // a successful cached answer in resolver statistics.
            if (client.query) |*query| query.failure_hit = true;
            explanation.allowed = false;
            deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
            return .replied;
        }
        var scratch: [cache.hard_max_cname_names][]const u8 = undefined;
        const aliases = cache.borrowAliases(cached.cname_chain, &scratch);
        if (!aliasesWithinRoute(&config_ref.ptr.table, &client, &decision, peer, aliases)) {
            recordHealth(self, .alias_boundary_reject, now_ms);
            deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
            return .replied;
        }
        // The original was just checked against these same retained snapshots.
        if (aliases.len != 0) {
            filter = evaluateNamesWithSnapshot(self, policy_ref, list_view, &identity, client.view_id, client.canonical_name.asSlice(), aliases, now_ms, &policy_context);
            addExplanationPolicy(&explanation, filter, policy_context);
        }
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
        explanation.response_code = typeResponseCode(@intCast(cached.rcode));
        const prefetch = cached.prefetch_due;
        deliverSharedReply(self, stats_ticket, &client, cached.payload, if (cached.exact_question) cached.ttl_offsets else null, .{
            .elapsed_sec = cached.elapsed_sec,
            .negative_ttl_sec = if (cached.kind == .positive) null else cached.remaining_ttl_sec,
        }, .{ .lookup = .cached }, &explanation);
        if (prefetch) {
            if (latency) |sample| sample.prefetch_ns = self.latencyNow();
            startPrefetch(self, &key, &client, &decision, config);
        }
        return .replied;
    }

    if (countPendingForPeer(self, &client) >= config.limits.max_pending_per_peer) {
        recordHealth(self, .queue_full, now_ms);
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    }

    var unique: cache.Key = undefined;
    const join_result = self.coalescer.join(.{
        .key = uniqueCoalesceKey(self, &key, &unique),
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
    const waiter_index = attachWaiter(self, handle, &client, stats_ticket.stats_ticket, &explanation) orelse {
        _ = self.coalescer.cancel(handle);
        deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
        return .replied;
    };

    switch (join_result) {
        .follower => {
            self.waiters[waiter_index].explanation.coalesced = true;
            return .pending;
        },
        .leader => {
            const pending_index = findFreePending(self) orelse {
                _ = self.coalescer.cancel(handle);
                self.waiters[waiter_index].active = false;
                deliverSynthetic(self, stats_ticket, &client, .servfail, .{ .lookup = .failed }, explanation, false);
                return .replied;
            };
            const destination = &decision.destination.?;
            self.pending[pending_index] = .{
                .active = true,
                .lookup_id = handle.lookup_id,
                .leader_ticket = handle.ticket,
                .cache_key = key,
                .question = client,
                .decision = decision,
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
    for (self.pending) |*pending| {
        if (!pending.active or !pending.waiting or pending.pending_token != token) continue;
        const late = now_ms >= pending.attempt_deadline_ms;
        pending.waiting = false;
        pending.pending_token = 0;
        if (failure == .ambiguous_write) recordPhysicalSend(self, pending);
        handleTransportFailure(self, pending.lookup_id, failure);
        return !late;
    }
    for (self.enrichment) |*entry| {
        if (!entry.active or !entry.waiting or entry.pending_token != token) continue;
        const late = now_ms >= @min(entry.attempt_deadline_ms, entry.valid_until_ms);
        if (failure == .ambiguous_write) recordEnrichmentSend(self, entry);
        entry.waiting = false;
        entry.pending_token = 0;
        failEnrichment(self, entry, failure, now_ms);
        return !late;
    }
    return false;
}

fn serviceDeliverUpstream(self: *Service, token: u64, meta: ResponseMeta, bytes: []const u8) bool {
    if (token == 0) return false;
    const now_ms = self.options.clock.now();
    for (self.pending) |*slot| {
        if (!slot.active or !slot.waiting or slot.pending_token != token) continue;
        const late = now_ms >= slot.attempt_deadline_ms;
        recordPhysicalSend(self, slot);
        handleAttemptResponse(self, slot.lookup_id, meta, bytes);
        return !late;
    }
    for (self.enrichment) |*entry| {
        if (!entry.active or !entry.waiting or entry.pending_token != token) continue;
        const late = now_ms >= @min(entry.attempt_deadline_ms, entry.valid_until_ms);
        recordEnrichmentSend(self, entry);
        handleEnrichmentResponse(self, entry, meta, bytes);
        return !late;
    }
    for (self.canceled_tokens) |canceled| if (canceled.token == token) return false;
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
            if (findPending(self, lookup_id)) |pending_index| {
                const pending = &self.pending[pending_index];
                pending.leader_ticket = promoted.ticket;
                const next = &self.waiters[findWaiter(self, lookup_id, promoted.ticket).?];
                pending.question = next.question;
            }
        },
        .lookup_removed => {
            if (findPending(self, lookup_id)) |pending_index| {
                const pending = &self.pending[pending_index];
                pending.active = false;
                cancelPendingAttempt(self, pending);
            }
        },
        else => {},
    }
    if (deliver_timeout) {
        explanation.response_code = .servfail;
        deliverSynthetic(self, .{ .stats_ticket = stats_ticket, .from_pending = true }, &client, .servfail, .{ .lookup = .failed }, explanation, false);
    } else {
        _ = self.worker.complete(stats_ticket, .{ .lookup = .failed }) catch {};
    }
}

fn serviceCancelTag(self: *Service, tag: u64) bool {
    var cancelled = false;
    for (self.waiters, 0..) |*slot, index| {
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
    pruneBindings(self, now_ms);
    for (self.pending) |*slot| {
        if (!slot.active) continue;
        if (slot.waiting and now_ms >= slot.attempt_deadline_ms) {
            const lookup_id = slot.lookup_id;
            const stream = slot.current_transport != .udp;
            cancelPendingAttempt(self, slot);
            if (stream) {
                // Without a definitive transport failure a stream write may
                // already have reached its peer. Never replay it on a timer.
                const index = findPending(self, lookup_id) orelse continue;
                const pending = &self.pending[index];
                rememberTimeout(self, pending, now_ms);
                recordHealth(self, .upstream_failure, now_ms);
                abortPendingLookup(self, lookup_id, .servfail, .failed);
            } else {
                handleAttemptFailure(self, lookup_id, .timeout, .upstream_failure);
            }
        } else if (now_ms >= slot.deadline_ms) {
            abortPendingLookup(self, slot.lookup_id, .servfail, .failed);
        }
    }
    for (self.waiters, 0..) |*slot, index| {
        if (slot.active and slot.question.deadline_ms <= now_ms) cancelWaiterIndex(self, index, true);
    }
    for (self.enrichment) |*entry| {
        if (!entry.active) continue;
        if (now_ms >= @min(entry.deadline_ms, entry.valid_until_ms)) {
            retireEnrichment(self, entry);
        } else if (entry.waiting and now_ms >= entry.attempt_deadline_ms) {
            cancelEnrichmentAttempt(self, entry);
            failEnrichment(self, entry, .timeout, now_ms);
        }
    }
    processEnrichment(self, now_ms);
}

fn serviceSwapConfig(self: *Service, new_config: Config, now_ms: u64) !void {
    var old_ref = self.acquireConfig();
    defer old_ref.release();
    if (!Config.sameStatic(&old_ref.ptr.config, &new_config)) return error.InvalidConfig;
    const next_generation = addCheckedU64(old_ref.ptr.generation, 1) orelse return error.Overflow;
    var history = self.view_history;
    const new_table = try new_config.compilePlan(next_generation, &old_ref.ptr.table, &history);
    const snapshot = try self.allocator.create(ConfigSnapshot);
    errdefer self.allocator.destroy(snapshot);
    snapshot.* = .{
        .allocator = self.allocator,
        .generation = next_generation,
        .config = new_config,
        .table = new_table,
        .local_span = ConfigSnapshot.usedSpan(&new_config.local_records),
        .proxy_span = ConfigSnapshot.usedSpan(&new_config.proxy_sources),
    };

    // No fallible work after this point. Invalidate revoked jobs before the
    // new grants become visible; finish their waiters under the new snapshot.
    for (self.pending) |*pending| {
        if (!pending.active or !pending.waiting) continue;
        if (!snapshot.table.recheckAttempt(pending.question.ingress, routeQuestionFromClient(&pending.question), pending.decision, pending.current_endpoint).valid or
            !encryptedIdentityMatches(pending, &new_config)) cancelPendingAttempt(self, pending);
    }
    for (self.enrichment) |*entry| {
        if (entry.active and (!new_config.enrichment_enabled or !enrichmentAuthorized(snapshot, entry))) retireEnrichment(self, entry);
    }
    self.gate.lock();
    const old = self.current;
    self.current = snapshot;
    self.view_history = history;
    self.gate.unlock();
    old.release();
    self.cache_store.clear();
    self.control_generation +|= 1;

    for (self.pending) |*pending| {
        if (!pending.active) continue;
        const recheck = snapshot.table.recheckAttempt(pending.question.ingress, routeQuestionFromClient(&pending.question), pending.decision, pending.current_endpoint);
        if (!recheck.valid) {
            abortPendingLookup(self, pending.lookup_id, .refused, .denied);
        } else if (!encryptedIdentityMatches(pending, &new_config)) {
            // Route rechecks cover the IP and port, not the encrypted endpoint identity.
            abortPendingLookup(self, pending.lookup_id, .servfail, .failed);
        }
    }
    recordHealth(self, .config_swapped, now_ms);
}

fn encryptedIdentityMatches(pending: *const PendingLookup, config: *const Config) bool {
    return pending.current_kind != .public_upstream or
        (pending.current_transport == config.public_transport and
            std.mem.eql(u8, pending.tls_server_name[0..pending.tls_server_name_len], config.publicTlsName()) and
            std.mem.eql(u8, pending.http_path[0..pending.http_path_len], config.publicHttpPath()));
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

fn pruneBindings(self: *Service, now_ms: u64) void {
    if (self.host_dir.pruneExpired(now_ms) == 0) return;
    for (self.bindings) |*binding| {
        if (binding.used and now_ms >= binding.valid_until_ms) {
            binding.used = false;
            if (binding.query_name) |name| self.allocator.free(name);
            binding.query_name = null;
        }
    }
}

fn serviceObserveLease(self: *Service, observation: LeaseObservation) !void {
    const now_ms = self.options.clock.now();
    if (observation.group_ids.len > max_identity_groups) return error.TooManyGroups;
    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const ingress = routes.Ingress{
        .listener_id = observation.listener_id,
        .source = observation.source,
        .lease_epoch = observation.lease_epoch,
    };
    const table = &config_ref.ptr.table;
    switch (table.resolveView(ingress)) {
        .found => |index| {
            if (config_ref.ptr.config.viewIdForName(table.viewName(index)) != observation.view_id) return error.UnknownView;
        },
        .unknown_listener => return error.UnknownListener,
        else => return error.UnknownView,
    }
    const evidence = stats.LeaseBinding{
        .space = observation.view_id,
        .ip = toTypesIp(observation.source),
        .epoch = observation.lease_epoch,
        .valid_until_ms = observation.valid_until_ms,
        .observed_at_ms = observation.observed_at_ms,
        .registry_id = observation.registry_id,
    };
    try evidence.validateAt(now_ms);
    pruneBindings(self, now_ms);

    var selected: ?*IdentityBinding = null;
    var free: ?*IdentityBinding = null;
    for (self.bindings) |*binding| {
        if (binding.used and binding.view_id == observation.view_id and binding.ip.eql(observation.source)) {
            selected = binding;
            break;
        }
        if (!binding.used and free == null) free = binding;
    }
    const binding = selected orelse free orelse return error.DirectoryFull;
    const same_policy = binding.device_id == observation.device_id and
        std.mem.eql(u32, binding.groups[0..binding.group_count], observation.group_ids);
    if (binding.used and binding.observed_at_ms == observation.observed_at_ms and
        binding.lease_epoch == observation.lease_epoch and !same_policy) return error.LeaseConflict;

    // Reserve policy capacity first. The directory owns freshness, replay
    // fences and incarnation allocation; the remaining commit cannot fail.
    const result = try self.host_dir.observeLeaseAt(evidence, now_ms);
    const superseded = result != .renewed or !same_policy or binding.lease_epoch != observation.lease_epoch;
    if (binding.query_name) |name| self.allocator.free(name);
    binding.* = .{
        .used = true,
        .view_id = observation.view_id,
        .ip = observation.source,
        .lease_epoch = observation.lease_epoch,
        .observed_at_ms = observation.observed_at_ms,
        .valid_until_ms = observation.valid_until_ms,
        .device_id = observation.device_id,
        .registry_id = observation.registry_id,
        .group_count = @intCast(observation.group_ids.len),
    };
    if (observation.group_ids.len > 0) @memcpy(binding.groups[0..observation.group_ids.len], observation.group_ids);
    if (self.options.query_log != null) {
        binding.query_name = saveQueryName(self, observation.hostname_hint) orelse saveQueryName(self, observation.ptr_hint);
    }
    if (config_ref.ptr.config.enrichment_enabled) {
        if (superseded) {
            for (self.enrichment) |*entry| {
                if (entry.active and entry.view_id == observation.view_id and entry.ingress.source.eql(observation.source))
                    retireEnrichment(self, entry);
            }
        }
        enqueueEnrichment(self, ingress, observation.view_id, observation.valid_until_ms, now_ms);
    }
}

fn cancelEnrichmentAttempt(self: *Service, entry: *EnrichmentEntry) void {
    if (!entry.waiting) return;
    const token = entry.pending_token;
    entry.waiting = false;
    entry.pending_token = 0;
    cancelToken(self, entry.decision.destination.?.endpoint, .{ .token = token, .sent = entry.sent, .enrichment = true });
}

fn retireEnrichment(self: *Service, entry: *EnrichmentEntry) void {
    entry.active = false;
    if (entry.query_name) |name| self.allocator.free(name);
    entry.query_name = null;
    cancelEnrichmentAttempt(self, entry);
}

fn enqueueEnrichment(self: *Service, ingress: routes.Ingress, view_id: types.ViewId, valid_until_ms: u64, now_ms: u64) void {
    var free: ?*EnrichmentEntry = null;
    for (self.enrichment) |*entry| {
        if (entry.active and now_ms >= @min(entry.valid_until_ms, entry.deadline_ms)) retireEnrichment(self, entry);
        if (entry.active and entry.view_id == view_id and entry.ingress.source.eql(ingress.source)) {
            if (entry.ingress.lease_epoch == ingress.lease_epoch) {
                entry.valid_until_ms = valid_until_ms;
                self.enrichment_counters.deduped +|= 1;
                return;
            }
            retireEnrichment(self, entry);
        }
        if (!entry.active and free == null) free = entry;
    }
    const entry = free orelse {
        self.enrichment_counters.queue_full +|= 1;
        return;
    };
    const limits = self.current.config.limits;
    entry.* = .{
        .active = true,
        .view_id = view_id,
        .ingress = ingress,
        .valid_until_ms = valid_until_ms,
        .deadline_ms = clampAdd(now_ms, limits.enrichment_backoff_max_ms),
        .due_at_ms = now_ms,
        .next_backoff_ms = limits.enrichment_backoff_base_ms,
    };
    self.enrichment_counters.observed +|= 1;
    self.enrichment_counters.queued +|= 1;
}

fn scheduleEnrichmentBackoff(self: *Service, entry: *EnrichmentEntry, now_ms: u64) void {
    const limits = self.current.config.limits;
    const backoff = entry.next_backoff_ms;
    entry.due_at_ms = clampAdd(now_ms, backoff);
    if (entry.attempts >= limits.max_total_sends or entry.due_at_ms >= @min(entry.valid_until_ms, entry.deadline_ms)) {
        retireEnrichment(self, entry);
        return;
    }
    entry.next_backoff_ms = @min(clampAdd(backoff, backoff), limits.enrichment_backoff_max_ms);
}

fn failEnrichment(self: *Service, entry: *EnrichmentEntry, failure: TransportFailure, now_ms: u64) void {
    self.enrichment_counters.failed +|= 1;
    if (failure == .ambiguous_write or failure == .canceled) {
        retireEnrichment(self, entry);
        return;
    }
    scheduleEnrichmentBackoff(self, entry, now_ms);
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

fn enrichmentAuthorized(snapshot: *const ConfigSnapshot, entry: *const EnrichmentEntry) bool {
    const view = snapshot.table.resolveViewName(entry.ingress) orelse return false;
    if (snapshot.config.viewIdForName(view) != entry.view_id) return false;
    const destination = entry.decision.destination orelse return true;
    var reverse_buf: [128]u8 = undefined;
    const reverse_text = reverseName(&reverse_buf, entry.ingress.source) catch return false;
    return snapshot.table.recheckAttempt(entry.ingress, .{ .name = reverse_text, .qtype = .ptr }, entry.decision, destination.endpoint).valid;
}

fn handleEnrichmentResponse(self: *Service, entry: *EnrichmentEntry, meta: ResponseMeta, bytes: []const u8) void {
    const now_ms = self.options.clock.now();
    entry.waiting = false;
    entry.pending_token = 0;
    const peer = entry.decision.destination.?.endpoint;
    if (verifyResponseMeta(meta, peer, .udp, "", entry.source_port, entry.attempt_started_ms, @min(entry.attempt_deadline_ms, entry.valid_until_ms), now_ms)) |failure| {
        return failEnrichment(self, entry, failure, now_ms);
    }
    var config_ref = self.acquireConfig();
    defer config_ref.release();
    if (!enrichmentAuthorized(config_ref.ptr, entry)) return failEnrichment(self, entry, .canceled, now_ms);
    var reverse_buf: [128]u8 = undefined;
    const reverse_text = reverseName(&reverse_buf, entry.ingress.source) catch unreachable;
    const name = wire.Name.parse(reverse_text) catch unreachable;
    const client = ClientQuestion{
        .canonical_name = name,
        .original_name = name,
        .qtype = wire.type_ptr,
        .qclass = wire.class_in,
        .ingress = entry.ingress,
        .view_id = entry.view_id,
    };
    var message = validateUpstreamMessage(self, bytes, &client, entry.upstream_id) catch
        return failEnrichment(self, entry, .malformed_response, now_ms);
    defer message.deinit(self.allocator);
    const status = message.fullRcode();
    if (message.header.tc() or !status.isAnswerStatus()) return failEnrichment(self, entry, .malformed_response, now_ms);
    const key = makeCacheKey(&client, &message, &entry.decision, .{}) catch unreachable;
    var scratch: [cache.hard_max_cname_names][]const u8 = undefined;
    var soa: ?cache.Soa = null;
    const proof = proveMessage(&message, &key, status, &scratch, &soa) catch
        return failEnrichment(self, entry, .malformed_response, now_ms);
    if (!aliasesWithinRoute(&config_ref.ptr.table, &client, &entry.decision, peer, proof.cname_chain))
        return failEnrichment(self, entry, .canceled, now_ms);
    if (proof.has_data_answer) {
        var ttl = config_ref.ptr.config.cache.max_positive_ttl_sec;
        for (message.answers) |*record| ttl = @min(ttl, record.ttl);
        const lifetime_ms = @min(@as(u64, ttl) * 1_000, config_ref.ptr.config.limits.enrichment_backoff_max_ms);
        entry.complete = true;
        entry.deadline_ms = clampAdd(now_ms, lifetime_ms);
        if (self.options.query_log != null and lifetime_ms != 0) {
            entry.query_name = enrichmentQueryName(self, message.answers);
        }
        self.enrichment_counters.positive +|= 1;
        if (lifetime_ms == 0) retireEnrichment(self, entry);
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

    var config_ref = self.acquireConfig();
    defer config_ref.release();
    const config = &config_ref.ptr.config;
    if (entry.attempts == 1) {
        entry.deadline_ms = @min(entry.deadline_ms, clampAdd(now_ms, config.limits.max_total_lifetime_ms));
    }
    if (!enrichmentAuthorized(config_ref.ptr, entry)) return failEnrichment(self, entry, .canceled, now_ms);
    var reverse_buf: [128]u8 = undefined;
    const reverse_text = reverseName(&reverse_buf, entry.ingress.source) catch unreachable;
    const decision = config_ref.ptr.table.decide(entry.ingress, .{ .name = reverse_text, .qtype = .ptr });
    const destination = decision.destination orelse return failEnrichment(self, entry, .@"unreachable", now_ms);
    if (decision.result != .noerror or destination.kind != .local_router or !upstream.isLanAddress(toTypesIp(destination.endpoint.address)))
        return failEnrichment(self, entry, .@"unreachable", now_ms);
    entry.decision = decision;
    const upstream_id = nextRandomU16(self);
    entry.upstream_id = upstream_id;
    const query = encodeEnrichmentQuery(self, reverse_text, upstream_id) catch {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    defer self.allocator.free(query);
    const response_buf = self.options.transport.responseBuffer(self.allocator, config.limits.max_upstream_response_bytes) catch {
        self.enrichment_counters.failed +|= 1;
        scheduleEnrichmentBackoff(self, entry, now_ms);
        return;
    };
    defer self.allocator.free(response_buf);
    const attempt_id = self.next_attempt_id;
    self.next_attempt_id +%= 1;
    entry.sent = false;
    if (self.next_attempt_id == 0) self.next_attempt_id = 1;
    entry.attempt_id = attempt_id;
    entry.attempt_started_ms = now_ms;
    entry.attempt_deadline_ms = @min(entry.deadline_ms, entry.valid_until_ms, clampAdd(now_ms, config.limits.enrichment_timeout_ms));
    entry.source_port = nextSourcePort(self);
    const request = ExchangeRequest{
        .service = self,
        .attempt_id = attempt_id,
        .listener_id = entry.ingress.listener_id,
        .endpoint = destination.endpoint,
        .transport = .udp,
        .view_id = entry.view_id,
        .now_ms = now_ms,
        .timeout_ms = entry.attempt_deadline_ms - now_ms,
        .tls_server_name = "",
        .upstream_id = upstream_id,
        .source_port = entry.source_port,
        .query = query,
        .response_capacity = config.limits.max_upstream_response_bytes,
        .response_buf = response_buf,
    };
    const result = self.options.transport.exchange(&request);
    if (!entry.active or entry.attempt_id != attempt_id) {
        if (result == .pending) {
            const token = result.pending.token;
            const id = if (token == 0) attempt_id else token;
            cancelToken(self, request.endpoint, .{ .token = id, .enrichment = true });
            if (result.pending.sent) self.noteUpstreamSent(id);
        }
        return;
    }
    switch (result) {
        .pending => |pending| {
            entry.waiting = true;
            entry.pending_token = if (pending.token == 0) attempt_id else pending.token;
            entry.source_port = pending.source_port orelse request.source_port;
            if (pending.sent) recordEnrichmentSend(self, entry);
        },
        .failure => |failure| {
            if (failureImpliesSubmission(failure)) recordEnrichmentSend(self, entry);
            failEnrichment(self, entry, failure, self.options.clock.now());
        },
        .response => |response| {
            recordEnrichmentSend(self, entry);
            if (response.meta.ambiguous) return failEnrichment(self, entry, .ambiguous_write, self.options.clock.now());
            const bytes = request.synchronousResponse(response.len) orelse
                return failEnrichment(self, entry, .malformed_response, self.options.clock.now());
            handleEnrichmentResponse(self, entry, response.meta, bytes);
        },
    }
}

fn advanceStatsWindow(self: *Service, now_ms: u64) !stats.SnapshotMeta {
    try self.worker.flushInto(&self.aggregator);
    const window_start = @min(self.last_stats_window_end_ms, now_ms);
    const meta = try self.snapshot_tracker.publish(now_ms, window_start, now_ms);
    self.last_stats_window_end_ms = now_ms;
    return meta;
}

fn serviceStatsSnapshot(self: *Service, allocator: std.mem.Allocator, now_ms: u64) !stats.Snapshot {
    const meta = try advanceStatsWindow(self, now_ms);
    const snapshot = try self.aggregator.snapshot(allocator, meta);
    notifyHook(self, .{ .stats_published = meta });
    return snapshot;
}

fn serviceHealthSnapshot(self: *Service, now_ms: u64) HealthSnapshot {
    const status = self.blocklist_manager.status();
    var pending_lookups: usize = 0;
    var pending_waiters: usize = 0;
    for (self.pending) |*slot| {
        if (slot.active) pending_lookups += 1;
    }
    for (self.waiters) |*slot| {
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
        if (pending.active) abortPendingLookup(self, pending.lookup_id, .servfail, .failed);
    }
    for (self.enrichment) |*entry| {
        if (entry.active) retireEnrichment(self, entry);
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
