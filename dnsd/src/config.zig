//! Typed, validated dnsd runtime configuration.
//!
//! Pure logic: no sockets, filesystem access, environment reads or clocks.
//! Invalid input fails atomically before a compiled configuration exists, and
//! `ConfigStore` publishes immutable compiled snapshots with bounded reader
//! leases so a failed update never exposes a partial configuration.

const std = @import("std");
const routes = @import("routes");
const blocklist = @import("blocklist");
const policy = @import("policy");
const cache = @import("cache");
const stats = @import("stats");
const types = @import("types");
const dns_upstream = @import("upstream");

// ---------------------------------------------------------------------------
// Bounds

pub const max_listeners: usize = routes.max_listeners;
pub const max_views: usize = routes.max_views;
pub const max_trusted_prefixes: usize = routes.max_trusted_prefixes;
pub const max_destinations: usize = routes.max_destinations;
pub const max_native_routes: usize = routes.max_prefix_routes;
pub const max_pihole_imports: usize = routes.max_suffix_routes;
pub const max_protected_prefixes: usize = routes.max_protected_prefixes;
pub const max_protected_zones: usize = routes.max_protected_suffixes;
pub const max_visibility_entries: usize = max_views * max_destinations;
pub const max_upstreams: usize = 8;
pub const max_bootstrap_addresses: usize = 8;
pub const max_blocklist_paths: usize = 16;
pub const max_control_peers: usize = 16;
pub const max_path_bytes: usize = 512;
pub const max_socket_path_bytes: usize = 107;
pub const max_import_line_bytes: usize = 512;
pub const max_baseline_text_bytes: usize = 128;

pub const min_control_frame_bytes: usize = 256;
pub const max_control_frame_bytes: usize = 16 * 1024;
pub const hard_max_sessions: u16 = 64;
pub const hard_max_history_events: usize = 1024;
pub const hard_max_history_retention_ms: u64 = 24 * 60 * 60 * 1000;
pub const hard_max_session_ttl_ms: u64 = 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------
// Errors

pub const ConfigError = error{
    InvalidListener,
    InvalidListenerAddress,
    ListenerFamilyMismatch,
    InvalidListenerTransport,
    ListenerBindConflict,
    NoListeners,
    MissingViewPrefix,
    InvalidTrustedPrefix,
    NoViews,
    InvalidDestinationAddress,
    InvalidDestination,
    NativeRouteRequiresCidr,
    TooManyNativeRoutes,
    TooManyPiholeImports,
    InvalidPiholeImport,
    InvalidProtectedNamespace,
    TooManyUpstreams,
    DuplicateUpstream,
    InvalidUpstreamAddress,
    InvalidUpstream,
    PublicUpstreamRequiresTls,
    PlaintextNotExplicitLan,
    PlaintextNotLan,
    MissingCertIdentity,
    InvalidCertIdentity,
    MissingBootstrap,
    TooManyBootstrapAddresses,
    DuplicateBootstrapAddress,
    InvalidBootstrapAddress,
    BootstrapSelfTarget,
    MultiplePublicUpstreams,
    TooManyBlocklistPaths,
    InvalidBlocklistPath,
    InvalidEmbeddedBaseline,
    EmptyPath,
    PathTooLong,
    InvalidPath,
    InvalidSocketPath,
    InvalidStoragePath,
    PathConflict,
    InvalidLimits,
    InvalidHistoryConfig,
    TooManyControlPeers,
    DuplicateControlPeer,
    InvalidControlPeer,
    StaleRevision,
    RevisionOverflow,
    OutOfMemory,
} || routes.Error;

// ---------------------------------------------------------------------------
// Bounded paths and text

fn validateAbsolutePath(text: []const u8, max_len: usize) error{ EmptyPath, PathTooLong, InvalidPath }!void {
    if (text.len == 0) return error.EmptyPath;
    if (text.len > max_len) return error.PathTooLong;
    if (text.len < 2 or text[0] != '/') return error.InvalidPath;
    if (text[text.len - 1] == '/') return error.InvalidPath;

    var i: usize = 1;
    while (i < text.len) {
        const start = i;
        while (i < text.len and text[i] != '/') : (i += 1) {
            const c = text[i];
            if (c < 0x20 or c == 0x7f) return error.InvalidPath;
        }
        const comp = text[start..i];
        if (comp.len == 0) return error.InvalidPath;
        if (std.mem.eql(u8, comp, ".") or std.mem.eql(u8, comp, "..")) return error.InvalidPath;
        if (i < text.len) i += 1;
    }
}

pub const BoundedPath = struct {
    len: u16 = 0,
    bytes: [max_path_bytes]u8 = @splat(0),

    pub fn init(text: []const u8, max_len: usize) error{ EmptyPath, PathTooLong, InvalidPath }!BoundedPath {
        try validateAbsolutePath(text, @min(max_len, max_path_bytes));
        var out = BoundedPath{};
        @memcpy(out.bytes[0..text.len], text);
        out.len = @intCast(text.len);
        return out;
    }

    pub fn slice(self: *const BoundedPath) []const u8 {
        return self.bytes[0..@as(usize, self.len)];
    }

    pub fn eql(self: *const BoundedPath, other: *const BoundedPath) bool {
        return std.mem.eql(u8, self.slice(), other.slice());
    }

    pub fn eqlText(self: *const BoundedPath, text: []const u8) bool {
        return std.mem.eql(u8, self.slice(), text);
    }
};

pub const BoundedSocketPath = struct {
    len: u8 = 0,
    bytes: [max_socket_path_bytes + 1]u8 = @splat(0),

    pub fn init(text: []const u8) ConfigError!BoundedSocketPath {
        validateAbsolutePath(text, max_socket_path_bytes) catch |err| switch (err) {
            error.EmptyPath => return error.InvalidSocketPath,
            error.PathTooLong => return error.InvalidSocketPath,
            error.InvalidPath => return error.InvalidSocketPath,
        };
        var out = BoundedSocketPath{};
        @memcpy(out.bytes[0..text.len], text);
        out.len = @intCast(text.len);
        return out;
    }

    pub fn slice(self: *const BoundedSocketPath) []const u8 {
        return self.bytes[0..@as(usize, self.len)];
    }

    pub fn eqlText(self: *const BoundedSocketPath, text: []const u8) bool {
        return std.mem.eql(u8, self.slice(), text);
    }
};

const BoundedText = struct {
    len: u8 = 0,
    bytes: [max_baseline_text_bytes]u8 = @splat(0),

    fn init(text: []const u8) error{ EmptyMetadata, MetadataTooLong }!BoundedText {
        if (text.len == 0) return error.EmptyMetadata;
        if (text.len > max_baseline_text_bytes) return error.MetadataTooLong;
        var out = BoundedText{};
        @memcpy(out.bytes[0..text.len], text);
        out.len = @intCast(text.len);
        return out;
    }

    fn slice(self: *const BoundedText) []const u8 {
        return self.bytes[0..@as(usize, self.len)];
    }

    fn eqlText(self: *const BoundedText, text: []const u8) bool {
        return std.mem.eql(u8, self.slice(), text);
    }
};

// ---------------------------------------------------------------------------
// Limits and history

pub const Limits = struct {
    max_connections: u16 = 64,
    max_frame_bytes: usize = 4096,
    max_sessions: u16 = 32,
    session_ttl_ms: u64 = 5 * 60 * 1000,
    max_requests_per_connection: u16 = 64,
    max_pending_requests: usize = 128,
    max_rules: usize = 4096,
    max_exceptions: usize = 1024,
    max_pauses: usize = 256,
    max_idempotency: usize = 512,
    max_pending_confirmations: usize = 64,
    max_aliases: usize = 32,
    max_duration_ms: u64 = 24 * 60 * 60 * 1000,
    confirmation_ttl_ms: u64 = policy.default_confirmation_ttl_ms,
    max_cache_entries: usize = 512,
    max_cache_bytes: usize = 4 * 1024 * 1024,
    max_blocklist_snapshot_bytes: usize = blocklist.max_snapshot_bytes,
    max_stats_vlans: usize = 64,
    max_stats_known_hosts: usize = 512,
    max_stats_unknown_hosts: usize = 256,
    max_stats_workers: usize = 16,
    max_stats_pending: usize = 128,
    stats_worker_max_entries: usize = 256,

    pub fn validate(self: Limits) error{InvalidLimits}!void {
        if (self.max_connections == 0 or self.max_connections > 1024) return error.InvalidLimits;
        if (self.max_frame_bytes < min_control_frame_bytes or self.max_frame_bytes > max_control_frame_bytes) {
            return error.InvalidLimits;
        }
        if (self.max_sessions == 0 or self.max_sessions > hard_max_sessions) return error.InvalidLimits;
        if (self.session_ttl_ms == 0 or self.session_ttl_ms > hard_max_session_ttl_ms) return error.InvalidLimits;
        if (self.max_requests_per_connection == 0 or self.max_requests_per_connection > 1024) return error.InvalidLimits;
        if (self.max_pending_requests == 0 or self.max_pending_requests > 65_536) return error.InvalidLimits;

        if (self.max_cache_entries == 0 or self.max_cache_entries > cache.hard_max_entries) return error.InvalidLimits;
        if (self.max_cache_bytes == 0 or self.max_cache_bytes > cache.hard_max_bytes) return error.InvalidLimits;
        if (self.max_blocklist_snapshot_bytes == 0 or self.max_blocklist_snapshot_bytes > blocklist.max_snapshot_bytes) {
            return error.InvalidLimits;
        }

        self.policyLimits().validate() catch return error.InvalidLimits;
        self.statsConfig().validate() catch return error.InvalidLimits;
    }

    pub fn policyLimits(self: Limits) policy.Limits {
        return .{
            .max_rules = self.max_rules,
            .max_exceptions = self.max_exceptions,
            .max_pauses = self.max_pauses,
            .max_idempotency = self.max_idempotency,
            .max_pending_confirmations = self.max_pending_confirmations,
            .max_aliases = self.max_aliases,
            .max_duration_ms = self.max_duration_ms,
            .confirmation_ttl_ms = self.confirmation_ttl_ms,
        };
    }

    pub fn cacheConfig(self: Limits) cache.CacheConfig {
        return .{
            .max_entries = self.max_cache_entries,
            .max_bytes = self.max_cache_bytes,
        };
    }

    pub fn statsConfig(self: Limits) stats.Config {
        return .{
            .max_vlans = self.max_stats_vlans,
            .max_known_hosts = self.max_stats_known_hosts,
            .max_unknown_hosts = self.max_stats_unknown_hosts,
            .max_workers = self.max_stats_workers,
            .max_pending = self.max_stats_pending,
            .worker_max_entries = self.stats_worker_max_entries,
        };
    }
};

pub const HistoryConfig = struct {
    enabled: bool = true,
    max_events: usize = 128,
    retention_ms: u64 = 5 * 60 * 1000,

    pub fn validate(self: HistoryConfig) error{InvalidHistoryConfig}!void {
        if (self.max_events > hard_max_history_events) return error.InvalidHistoryConfig;
        if (self.retention_ms > hard_max_history_retention_ms) return error.InvalidHistoryConfig;
        if (self.enabled) {
            if (self.max_events == 0 or self.retention_ms == 0) return error.InvalidHistoryConfig;
        }
    }
};

pub const Permission = struct {
    read: bool = false,
    dns_write: bool = false,
    maintenance: bool = false,

    pub fn any(self: Permission) bool {
        return self.read or self.dns_write or self.maintenance;
    }
};

pub const ControlPeer = struct {
    uid: u32 = 0,
    permissions: Permission = .{},
};

// ---------------------------------------------------------------------------
// Input configuration

pub const ListenerConfig = struct {
    id: u16 = 0,
    address: routes.IpAddress = .{ .v4 = .{ 127, 0, 0, 1 } },
    family: routes.IpFamily = .ipv4,
    port: u16 = routes.default_dns_port,
    udp: bool = true,
    tcp: bool = true,
};

pub const TrustedPrefixConfig = struct {
    prefix: routes.IpPrefix,
    listener_id: ?u16 = null,
};

pub const ViewConfig = struct {
    name: []const u8 = "",
    prefixes: []const TrustedPrefixConfig = &.{},
    local_suffix: ?routes.DomainName = null,
    allowed_destinations: []const []const u8 = &.{},
};

pub const DestinationConfig = struct {
    name: []const u8 = "",
    address: routes.IpAddress,
    port: u16 = routes.default_dns_port,
    enforce_views: bool = false,
};

pub const NativeRouteConfig = struct {
    view: []const u8 = "",
    destination: []const u8 = "",
    prefix: routes.IpPrefix,
    domain: ?routes.DomainName = null,
    enabled: bool = true,
    failover_destination: ?[]const u8 = null,
};

pub const PiholeImport = struct {
    view: []const u8 = "",
    destination: []const u8 = "",
    line: []const u8 = "",
};

pub const BootstrapAddress = struct {
    address: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    port: u16 = routes.default_dns_port,
};

pub const CertIdentity = struct {
    server_name: routes.DomainName,
    pinned_sha256: ?[32]u8 = null,
    verify_hostname: bool = true,
};

pub const UpstreamConfig = struct {
    name: []const u8 = "",
    address: routes.IpAddress,
    port: u16 = 853,
    transport: types.Transport = .tls,
    http_path: []const u8 = dns_upstream.default_doh_path,
    bootstrap: []const BootstrapAddress = &.{},
    cert_identity: ?CertIdentity = null,
    is_public_default: bool = false,
    explicit_plaintext_lan: bool = false,
};

pub const EmbeddedBaselineConfig = struct {
    meta: blocklist.EmbeddedMeta,
    snapshot: ?[]const u8 = null,
};

pub const BlocklistConfig = struct {
    paths: []const []const u8 = &.{},
    embedded_baseline: ?EmbeddedBaselineConfig = null,
};

pub const Config = struct {
    listeners: []const ListenerConfig = &.{},
    views: []const ViewConfig = &.{},
    destinations: []const DestinationConfig = &.{},
    native_routes: []const NativeRouteConfig = &.{},
    pihole_rev_servers: []const PiholeImport = &.{},
    protected_prefixes: []const routes.IpPrefix = &.{},
    protected_zones: []const routes.DomainName = &.{},
    upstreams: []const UpstreamConfig = &.{},
    blocklist: BlocklistConfig = .{},
    control_socket_path: []const u8 = "",
    storage_path: []const u8 = "",
    limits: Limits = .{},
    history: HistoryConfig = .{},
    control_peers: []const ControlPeer = &.{},
};

// ---------------------------------------------------------------------------
// Compiled immutable configuration

pub const CompiledView = struct {
    name: routes.ShortName = .{},
    local_suffix: ?routes.DomainName = null,
};

pub const CompiledTrustedPrefix = struct {
    view_index: u8 = 0,
    listener_id: ?u16 = null,
    prefix: routes.IpPrefix = .{},
};

pub const CompiledDestination = struct {
    name: routes.ShortName = .{},
    endpoint: routes.Endpoint = .{},
    enforce_views: bool = false,
};

pub const CompiledVisibility = struct {
    view_index: u8 = 0,
    destination_index: u8 = 0,
};

pub const CompiledNativeRoute = struct {
    view_index: u8 = 0,
    destination_index: u8 = 0,
    prefix: routes.IpPrefix = .{},
    suffix: ?routes.DomainName = null,
    enabled: bool = true,
    failover_destination_index: ?u8 = null,
};

pub const CompiledPiholeRoute = struct {
    view_index: u8 = 0,
    destination_index: u8 = 0,
    entry: routes.RevServerEntry = .{},
};

pub const CompiledUpstream = struct {
    name: routes.ShortName = .{},
    address: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    port: u16 = 0,
    transport: types.Transport = .udp,
    http_path: BoundedPath = .{},
    bootstrap: [max_bootstrap_addresses]BootstrapAddress = @splat(.{}),
    bootstrap_count: usize = 0,
    cert_identity: ?CertIdentity = null,
    is_public_default: bool = false,
};

pub const CompiledBaseline = struct {
    present: bool = false,
    name: BoundedText = .{},
    version: BoundedText = .{},
    provenance: BoundedText = .{},
    license: BoundedText = .{},
    source_sha256: [32]u8 = @splat(0),
    snapshot_sha256: [32]u8 = @splat(0),
    is_test_fixture: bool = false,
};

pub const CompiledConfig = struct {
    route_table: routes.RouteTable,
    route_generation: u64 = 0,
    listeners: [max_listeners]ListenerConfig = @splat(.{}),
    listener_count: usize = 0,
    views: [max_views]CompiledView = @splat(.{}),
    view_count: usize = 0,
    trusted_prefixes: [max_trusted_prefixes]CompiledTrustedPrefix = @splat(.{}),
    trusted_prefix_count: usize = 0,
    destinations: [max_destinations]CompiledDestination = @splat(.{}),
    destination_count: usize = 0,
    visibility: [max_visibility_entries]CompiledVisibility = @splat(.{}),
    visibility_count: usize = 0,
    native_routes: [max_native_routes]CompiledNativeRoute = @splat(.{}),
    native_route_count: usize = 0,
    pihole_routes: [max_pihole_imports]CompiledPiholeRoute = @splat(.{}),
    pihole_route_count: usize = 0,
    protected_prefixes: [max_protected_prefixes]routes.IpPrefix = @splat(.{}),
    protected_prefix_count: usize = 0,
    protected_zones: [max_protected_zones]routes.DomainName = @splat(.{}),
    protected_zone_count: usize = 0,
    upstreams: [max_upstreams]CompiledUpstream = @splat(.{}),
    upstream_count: usize = 0,
    blocklist_paths: [max_blocklist_paths]BoundedPath = @splat(.{}),
    blocklist_path_count: usize = 0,
    embedded_baseline: CompiledBaseline = .{},
    control_socket_path: BoundedSocketPath = .{},
    storage_path: BoundedPath = .{},
    limits: Limits = .{},
    history: HistoryConfig = .{},
    control_peers: [max_control_peers]ControlPeer = @splat(.{}),
    control_peer_count: usize = 0,

    pub fn routeTable(self: *const CompiledConfig) *const routes.RouteTable {
        return &self.route_table;
    }

    pub fn routeConfig(self: *const CompiledConfig) *const routes.Config {
        return &self.route_table.config;
    }

    pub fn emitRouteConfig(self: *const CompiledConfig) routes.Config {
        return self.route_table.config;
    }

    pub fn explainRoute(
        self: *const CompiledConfig,
        ingress: routes.Ingress,
        question: routes.Question,
    ) DecisionExplanation {
        return self.explainDecision(ingress, question);
    }

    pub fn explainDecision(
        self: *const CompiledConfig,
        ingress: routes.Ingress,
        question: routes.Question,
    ) DecisionExplanation {
        const decision = self.route_table.decide(ingress, question);
        var out = DecisionExplanation{
            .view = decision.view,
            .result = decision.result,
            .reason = decision.reason,
            .generation = decision.generation,
            .sends_upstream = decision.destination != null,
        };
        if (decision.destination) |dest| {
            out.destination_kind = dest.kind;
            out.destination_name = dest.name;
            out.destination_address = dest.endpoint.address;
            out.destination_port = dest.endpoint.port;
            out.destination_family = dest.endpoint.address.family();
        }
        if (decision.failover) |failover| {
            out.failover_address = failover.address;
            out.failover_port = failover.port;
        }
        if (routes.DomainName.parse(question.name)) |canonical| {
            const canonical_text = canonical.slice();
            if (routes.decodeReverseName(canonical_text)) |address| {
                out.protected_reverse = self.route_table.isProtectedReverseAddress(address);
            } else |_| {
                out.protected_name = decision.destination == null and self.route_table.isProtectedForwardName(canonical_text);
            }
        } else |_| {}
        return out;
    }

    pub fn formatRouteExplanation(self: *const CompiledConfig, out_buf: []u8) error{NoSpaceLeft}![]const u8 {
        var writer = TextWriter{ .out = out_buf };
        try writer.print(
            "listeners={d} views={d} destinations={d} native_routes={d} pihole_routes={d} protected_prefixes={d} protected_zones={d} upstreams={d}\n",
            .{
                self.listener_count,
                self.view_count,
                self.destination_count,
                self.native_route_count,
                self.pihole_route_count,
                self.protected_prefix_count,
                self.protected_zone_count,
                self.upstream_count,
            },
        );

        var i: usize = 0;
        while (i < self.listener_count) : (i += 1) {
            const listener = self.listeners[i];
            var addr_buf: [64]u8 = undefined;
            const addr_text = try formatAddress(listener.address, &addr_buf);
            try writer.print(
                "listener id={d} family={s} address={s} port={d} udp={s} tcp={s}\n",
                .{
                    listener.id,
                    @tagName(listener.family),
                    addr_text,
                    listener.port,
                    if (listener.udp) "yes" else "no",
                    if (listener.tcp) "yes" else "no",
                },
            );
        }

        i = 0;
        while (i < self.view_count) : (i += 1) {
            const view = &self.views[i];
            try writer.print("view name={s} suffix=", .{view.name.slice()});
            if (view.local_suffix) |suffix_value| {
                const suffix = suffix_value;
                try writer.print("{s}", .{suffix.slice()});
            } else {
                try writer.append("-");
            }
            try writer.append(" trusted=");
            var first = true;
            var j: usize = 0;
            while (j < self.trusted_prefix_count) : (j += 1) {
                const tp = self.trusted_prefixes[j];
                if (@as(usize, tp.view_index) != i) continue;
                if (!first) try writer.append(",");
                first = false;
                try writePrefix(&writer, tp.prefix);
                if (tp.listener_id) |lid| try writer.print("@listener:{d}", .{lid});
            }
            if (first) try writer.append("-");
            try writer.append(" visible=");
            first = true;
            j = 0;
            while (j < self.visibility_count) : (j += 1) {
                const vis = self.visibility[j];
                if (@as(usize, vis.view_index) != i) continue;
                if (!first) try writer.append(",");
                first = false;
                const dest = self.destinations[@as(usize, vis.destination_index)];
                try writer.append(dest.name.slice());
            }
            if (first) try writer.append("-");
            try writer.append("\n");
        }

        i = 0;
        while (i < self.destination_count) : (i += 1) {
            const dest = self.destinations[i];
            var addr_buf: [64]u8 = undefined;
            const addr_text = try formatAddress(dest.endpoint.address, &addr_buf);
            try writer.print(
                "destination name={s} address={s} port={d} family={s} enforce_views={s}\n",
                .{
                    dest.name.slice(),
                    addr_text,
                    dest.endpoint.port,
                    @tagName(dest.endpoint.address.family()),
                    if (dest.enforce_views) "yes" else "no",
                },
            );
        }

        i = 0;
        while (i < self.native_route_count) : (i += 1) {
            const route = self.native_routes[i];
            try writer.append("route source=native view=");
            try writer.append(self.views[@as(usize, route.view_index)].name.slice());
            try writer.append(" prefix=");
            try writePrefix(&writer, route.prefix);
            try writer.append(" suffix=");
            if (route.suffix) |suffix_value| {
                const suffix = suffix_value;
                try writer.print("{s}", .{suffix.slice()});
            } else {
                try writer.append("-");
            }
            try writer.append(" destination=");
            try writer.append(self.destinations[@as(usize, route.destination_index)].name.slice());
            try writer.print(" enabled={s}", .{if (route.enabled) "yes" else "no"});
            if (route.failover_destination_index) |failover_index| {
                try writer.append(" failover=");
                try writer.append(self.destinations[@as(usize, failover_index)].name.slice());
            }
            try writer.append("\n");
        }

        i = 0;
        while (i < self.pihole_route_count) : (i += 1) {
            const route = self.pihole_routes[i];
            try writer.append("route source=pihole view=");
            try writer.append(self.views[@as(usize, route.view_index)].name.slice());
            try writer.append(" prefix=");
            try writePrefix(&writer, route.entry.network);
            try writer.append(" suffix=");
            if (route.entry.domain) |domain_value| {
                const domain = domain_value;
                try writer.print("{s}", .{domain.slice()});
            } else {
                try writer.append("-");
            }
            try writer.append(" destination=");
            try writer.append(self.destinations[@as(usize, route.destination_index)].name.slice());
            try writer.print(" enabled={s}\n", .{if (route.entry.enabled) "yes" else "no"});
        }

        i = 0;
        while (i < self.protected_prefix_count) : (i += 1) {
            try writer.append("protected-prefix ");
            try writePrefix(&writer, self.protected_prefixes[i]);
            try writer.append("\n");
        }
        i = 0;
        while (i < self.protected_zone_count) : (i += 1) {
            const zone = self.protected_zones[i];
            try writer.print("protected-zone {s}\n", .{zone.slice()});
        }

        i = 0;
        while (i < self.upstream_count) : (i += 1) {
            const upstream = &self.upstreams[i];
            var addr_buf: [64]u8 = undefined;
            const addr_text = try formatAddress(upstream.address, &addr_buf);
            try writer.print(
                "upstream name={s} address={s} port={d} transport={s} public_default={s} bootstrap={d}",
                .{
                    upstream.name.slice(),
                    addr_text,
                    upstream.port,
                    @tagName(upstream.transport),
                    if (upstream.is_public_default) "yes" else "no",
                    upstream.bootstrap_count,
                },
            );
            if (upstream.cert_identity) |identity_value| {
                const server_name = identity_value.server_name;
                try writer.print(
                    " tls_name={s} pinned={s}",
                    .{ server_name.slice(), if (identity_value.pinned_sha256 != null) "yes" else "no" },
                );
            }
            try writer.append("\n");
        }

        try writer.print(
            "blocklist paths={d} embedded={s}",
            .{ self.blocklist_path_count, if (self.embedded_baseline.present) self.embedded_baseline.name.slice() else "none" },
        );
        if (self.embedded_baseline.present) {
            try writer.print(
                "@{s} fixture={s}",
                .{
                    self.embedded_baseline.version.slice(),
                    if (self.embedded_baseline.is_test_fixture) "yes" else "no",
                },
            );
        }
        try writer.append("\n");

        return out_buf[0..writer.pos];
    }
};

pub const DecisionExplanation = struct {
    view: ?routes.ShortName = null,
    result: routes.ResultCode = .refused,
    reason: routes.Reason = .refused_unknown_view,
    generation: u64 = 0,
    destination_kind: ?routes.DestinationKind = null,
    destination_name: routes.ShortName = .{},
    destination_address: ?routes.IpAddress = null,
    destination_port: u16 = 0,
    destination_family: ?routes.IpFamily = null,
    failover_address: ?routes.IpAddress = null,
    failover_port: u16 = 0,
    sends_upstream: bool = false,
    protected_name: bool = false,
    protected_reverse: bool = false,
};

pub const RouteExplanation = DecisionExplanation;

const TextWriter = struct {
    out: []u8,
    pos: usize = 0,

    fn append(self: *TextWriter, bytes: []const u8) error{NoSpaceLeft}!void {
        if (self.out.len - self.pos < bytes.len) return error.NoSpaceLeft;
        @memcpy(self.out[self.pos .. self.pos + bytes.len], bytes);
        self.pos += bytes.len;
    }

    fn print(self: *TextWriter, comptime fmt: []const u8, args: anytype) error{NoSpaceLeft}!void {
        const written = std.fmt.bufPrint(self.out[self.pos..], fmt, args) catch return error.NoSpaceLeft;
        self.pos += written.len;
    }
};

fn formatAddress(address: routes.IpAddress, buf: []u8) error{NoSpaceLeft}![]const u8 {
    return switch (address) {
        .v4 => |bytes| std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ bytes[0], bytes[1], bytes[2], bytes[3] }) catch error.NoSpaceLeft,
        .v6 => |bytes| blk: {
            var pos: usize = 0;
            var i: usize = 0;
            while (i < 8) : (i += 1) {
                const word: u16 = (@as(u16, bytes[i * 2]) << 8) | @as(u16, bytes[i * 2 + 1]);
                const part = std.fmt.bufPrint(buf[pos..], "{s}{x}", .{ if (i == 0) "" else ":", word }) catch return error.NoSpaceLeft;
                pos += part.len;
            }
            break :blk buf[0..pos];
        },
    };
}

fn writePrefix(writer: *TextWriter, prefix: routes.IpPrefix) error{NoSpaceLeft}!void {
    var buf: [64]u8 = undefined;
    const addr_text = try formatAddress(prefix.address, &buf);
    try writer.print("{s}/{d}", .{ addr_text, prefix.prefix_len });
}

// ---------------------------------------------------------------------------
// Validation helpers

fn isLoopbackOrLan(address: routes.IpAddress) bool {
    switch (address) {
        .v4 => |b| {
            if (b[0] == 127) return true;
            if (b[0] == 10) return true;
            if (b[0] == 172 and b[1] >= 16 and b[1] <= 31) return true;
            if (b[0] == 192 and b[1] == 168) return true;
            if (b[0] == 169 and b[1] == 254) return true;
            if (b[0] == 100 and b[1] >= 64 and b[1] <= 127) return true;
            return false;
        },
        .v6 => |b| {
            if (address.isLoopback()) return true;
            if ((b[0] & 0xfe) == 0xfc) return true; // fc00::/7 ULA
            if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) return true; // fe80::/10 link-local
            return false;
        },
    }
}

fn isExplicitUnicast(address: routes.IpAddress) bool {
    if (address.isUnspecified()) return false;
    return switch (address) {
        .v4 => |b| b[0] < 224,
        .v6 => |b| b[0] != 0xff,
    };
}

fn listenerIdExists(listeners: []const ListenerConfig, id: u16) bool {
    for (listeners) |listener| {
        if (listener.id == id) return true;
    }
    return false;
}

fn findViewIndex(compiled: *const CompiledConfig, name: []const u8) ?u8 {
    const target = routes.ShortName.init(name) catch return null;
    var i: usize = 0;
    while (i < compiled.view_count) : (i += 1) {
        if (compiled.views[i].name.eql(&target)) return @intCast(i);
    }
    return null;
}

fn findDestinationIndex(compiled: *const CompiledConfig, name: []const u8) ?u8 {
    const target = routes.ShortName.init(name) catch return null;
    var i: usize = 0;
    while (i < compiled.destination_count) : (i += 1) {
        if (compiled.destinations[i].name.eql(&target)) return @intCast(i);
    }
    return null;
}

fn addressMatchesListener(listeners: []const ListenerConfig, address: routes.IpAddress, port: u16) bool {
    for (listeners) |listener| {
        if (listener.port != port) continue;
        if (listener.address.eql(address)) return true;
    }
    return false;
}

fn validateBaseline(compiled: *CompiledConfig, baseline: ?EmbeddedBaselineConfig, max_snapshot_bytes: usize) ConfigError!void {
    const value = baseline orelse return;
    const meta = value.meta;
    const name = BoundedText.init(meta.name) catch return error.InvalidEmbeddedBaseline;
    const version = BoundedText.init(meta.version) catch return error.InvalidEmbeddedBaseline;
    const provenance = BoundedText.init(meta.provenance) catch return error.InvalidEmbeddedBaseline;
    const license = BoundedText.init(meta.license) catch return error.InvalidEmbeddedBaseline;
    const snapshot = value.snapshot orelse return error.InvalidEmbeddedBaseline;
    if (snapshot.len == 0 or snapshot.len > max_snapshot_bytes) return error.InvalidEmbeddedBaseline;
    const asset = blocklist.EmbeddedAsset{ .bytes = snapshot, .meta = meta };
    _ = asset.validate() catch return error.InvalidEmbeddedBaseline;
    const digest = blocklist.sha256(snapshot);
    compiled.embedded_baseline = .{
        .present = true,
        .name = name,
        .version = version,
        .provenance = provenance,
        .license = license,
        .source_sha256 = meta.source_sha256,
        .snapshot_sha256 = digest,
        .is_test_fixture = meta.is_test_fixture,
    };
}

fn validateBootstrap(
    upstream: UpstreamConfig,
    listeners: []const ListenerConfig,
    out: *CompiledUpstream,
) ConfigError!void {
    if (upstream.bootstrap.len > max_bootstrap_addresses) return error.TooManyBootstrapAddresses;
    var i: usize = 0;
    while (i < upstream.bootstrap.len) : (i += 1) {
        const bootstrap = upstream.bootstrap[i];
        if (bootstrap.port == 0 or !isExplicitUnicast(bootstrap.address)) return error.InvalidBootstrapAddress;
        if (addressMatchesListener(listeners, bootstrap.address, bootstrap.port)) return error.BootstrapSelfTarget;
        var j: usize = 0;
        while (j < i) : (j += 1) {
            const previous = upstream.bootstrap[j];
            if (previous.port == bootstrap.port and previous.address.eql(bootstrap.address)) {
                return error.DuplicateBootstrapAddress;
            }
        }
        out.bootstrap[i] = bootstrap;
    }
    out.bootstrap_count = upstream.bootstrap.len;
}

fn validateCertIdentity(identity: CertIdentity) ConfigError!void {
    const name = &identity.server_name;
    if (!identity.verify_hostname or name.len == 0 or name.len > name.bytes.len) return error.InvalidCertIdentity;
    // routes.DomainName stores a canonical trailing dot, unlike an SNI name.
    if (name.bytes[name.len - 1] != '.' or !dns_upstream.validServerName(name.bytes[0 .. name.len - 1])) return error.InvalidCertIdentity;
}

// ---------------------------------------------------------------------------
// Compilation and atomic publication

pub fn compileConfig(input: Config, generation: u64) ConfigError!CompiledConfig {
    return compileConfigWithPrevious(input, generation, null);
}

pub fn compileConfigWithPrevious(
    input: Config,
    generation: u64,
    previous: ?*const routes.RouteTable,
) ConfigError!CompiledConfig {
    input.limits.validate() catch return error.InvalidLimits;
    input.history.validate() catch return error.InvalidHistoryConfig;

    var compiled = CompiledConfig{ .route_table = undefined };
    compiled.route_generation = generation;
    compiled.limits = input.limits;
    compiled.history = input.history;

    compiled.control_socket_path = try BoundedSocketPath.init(input.control_socket_path);
    compiled.storage_path = BoundedPath.init(input.storage_path, max_path_bytes) catch |err| switch (err) {
        error.EmptyPath, error.PathTooLong, error.InvalidPath => return error.InvalidStoragePath,
    };
    if (compiled.control_socket_path.eqlText(compiled.storage_path.slice())) return error.PathConflict;

    if (input.blocklist.paths.len > max_blocklist_paths) return error.TooManyBlocklistPaths;
    var path_index: usize = 0;
    while (path_index < input.blocklist.paths.len) : (path_index += 1) {
        const raw_path = input.blocklist.paths[path_index];
        const path = BoundedPath.init(raw_path, max_path_bytes) catch |err| switch (err) {
            error.EmptyPath, error.PathTooLong, error.InvalidPath => return error.InvalidBlocklistPath,
        };
        if (path.eqlText(compiled.control_socket_path.slice()) or path.eqlText(compiled.storage_path.slice())) {
            return error.PathConflict;
        }
        var previous_index: usize = 0;
        while (previous_index < path_index) : (previous_index += 1) {
            if (compiled.blocklist_paths[previous_index].eql(&path)) return error.InvalidBlocklistPath;
        }
        compiled.blocklist_paths[path_index] = path;
    }
    compiled.blocklist_path_count = input.blocklist.paths.len;
    try validateBaseline(
        &compiled,
        input.blocklist.embedded_baseline,
        input.limits.max_blocklist_snapshot_bytes,
    );

    if (input.control_peers.len > max_control_peers) return error.TooManyControlPeers;
    var peer_index: usize = 0;
    while (peer_index < input.control_peers.len) : (peer_index += 1) {
        const peer = input.control_peers[peer_index];
        if (!peer.permissions.any()) return error.InvalidControlPeer;
        var earlier: usize = 0;
        while (earlier < peer_index) : (earlier += 1) {
            if (input.control_peers[earlier].uid == peer.uid) return error.DuplicateControlPeer;
        }
        compiled.control_peers[peer_index] = peer;
    }
    compiled.control_peer_count = input.control_peers.len;

    if (input.listeners.len == 0) return error.NoListeners;
    if (input.listeners.len > max_listeners) return error.TooManyListeners;
    if (input.views.len == 0) return error.NoViews;
    if (input.views.len > max_views) return error.TooManyViews;
    if (input.destinations.len > max_destinations) return error.TooManyDestinations;

    var route_cfg = routes.Config.init();

    var listener_index: usize = 0;
    while (listener_index < input.listeners.len) : (listener_index += 1) {
        const listener = input.listeners[listener_index];
        if (listener.id == 0) return error.InvalidListener;
        if (listener.port == 0) return error.InvalidPort;
        if (!isLoopbackOrLan(listener.address)) return error.InvalidListenerAddress;
        if (listener.address.family() != listener.family) return error.ListenerFamilyMismatch;
        if (!listener.udp and !listener.tcp) return error.InvalidListenerTransport;
        var earlier: usize = 0;
        while (earlier < listener_index) : (earlier += 1) {
            const other = input.listeners[earlier];
            if (other.id == listener.id) return error.DuplicateListener;
            if (other.port == listener.port and other.address.eql(listener.address)) {
                if ((other.udp and listener.udp) or (other.tcp and listener.tcp)) {
                    return error.ListenerBindConflict;
                }
            }
        }
        compiled.listeners[listener_index] = listener;
        try route_cfg.addListener(listener.id, listener.address, listener.port);
        try route_cfg.addLocalInterfaceAddress(listener.address);
    }
    compiled.listener_count = input.listeners.len;

    var view_index: usize = 0;
    while (view_index < input.views.len) : (view_index += 1) {
        const view = input.views[view_index];
        const name = try routes.ShortName.init(view.name);
        var earlier: usize = 0;
        while (earlier < view_index) : (earlier += 1) {
            if (compiled.views[earlier].name.eql(&name)) return error.DuplicateView;
        }
        compiled.views[view_index] = .{ .name = name, .local_suffix = view.local_suffix };
        try route_cfg.addView(name.slice());
        if (view.local_suffix) |suffix| {
            try route_cfg.setViewLocalSuffix(name.slice(), suffix);
        }
        if (view.prefixes.len == 0) return error.MissingViewPrefix;
        for (view.prefixes) |trusted| {
            if (trusted.prefix.prefix_len == 0 or trusted.prefix.address.isUnspecified()) {
                return error.InvalidTrustedPrefix;
            }
            if (trusted.listener_id) |listener_id| {
                if (!listenerIdExists(input.listeners, listener_id)) return error.UnknownListener;
            }
            if (compiled.trusted_prefix_count >= max_trusted_prefixes) return error.TooManyTrustedPrefixes;
            compiled.trusted_prefixes[compiled.trusted_prefix_count] = .{
                .view_index = @intCast(view_index),
                .listener_id = trusted.listener_id,
                .prefix = trusted.prefix,
            };
            compiled.trusted_prefix_count += 1;
            try route_cfg.addTrustedPrefix(name.slice(), trusted.prefix, trusted.listener_id);
        }
    }
    compiled.view_count = input.views.len;

    var destination_index: usize = 0;
    while (destination_index < input.destinations.len) : (destination_index += 1) {
        const destination = input.destinations[destination_index];
        const name = try routes.ShortName.init(destination.name);
        if (destination.port == 0) return error.InvalidPort;
        if (!isLoopbackOrLan(destination.address)) return error.InvalidDestinationAddress;
        var earlier: usize = 0;
        while (earlier < destination_index) : (earlier += 1) {
            if (compiled.destinations[earlier].name.eql(&name)) return error.DuplicateDestination;
        }
        const endpoint = try routes.Endpoint.init(destination.address, destination.port);
        compiled.destinations[destination_index] = .{
            .name = name,
            .endpoint = endpoint,
            .enforce_views = destination.enforce_views,
        };
        try route_cfg.addDestination(name.slice(), endpoint, destination.enforce_views);
    }
    compiled.destination_count = input.destinations.len;

    view_index = 0;
    while (view_index < input.views.len) : (view_index += 1) {
        const view = input.views[view_index];
        for (view.allowed_destinations) |allowed_name| {
            const dest_index = findDestinationIndex(&compiled, allowed_name) orelse return error.UnknownDestination;
            var duplicate = false;
            var vis_index: usize = 0;
            while (vis_index < compiled.visibility_count) : (vis_index += 1) {
                const existing = compiled.visibility[vis_index];
                if (@as(usize, existing.view_index) == view_index and
                    @as(usize, existing.destination_index) == @as(usize, dest_index))
                {
                    duplicate = true;
                    break;
                }
            }
            try route_cfg.allowDestination(compiled.views[view_index].name.slice(), allowed_name);
            if (duplicate) continue;
            if (compiled.visibility_count >= max_visibility_entries) return error.InvalidConfiguration;
            compiled.visibility[compiled.visibility_count] = .{
                .view_index = @intCast(view_index),
                .destination_index = dest_index,
            };
            compiled.visibility_count += 1;
        }
    }

    if (input.native_routes.len > max_native_routes) return error.TooManyNativeRoutes;
    var native_index: usize = 0;
    while (native_index < input.native_routes.len) : (native_index += 1) {
        const native = input.native_routes[native_index];
        const view_idx = findViewIndex(&compiled, native.view) orelse return error.UnknownView;
        const dest_idx = findDestinationIndex(&compiled, native.destination) orelse return error.UnknownDestination;
        if (native.prefix.prefix_len == 0 or native.prefix.address.isUnspecified()) {
            return error.NativeRouteRequiresCidr;
        }
        var failover_idx: ?u8 = null;
        var failover_name: ?[]const u8 = null;
        if (native.failover_destination) |failover_text| {
            failover_idx = findDestinationIndex(&compiled, failover_text) orelse return error.UnknownDestination;
            failover_name = failover_text;
        }
        compiled.native_routes[native_index] = .{
            .view_index = view_idx,
            .destination_index = dest_idx,
            .prefix = native.prefix,
            .suffix = native.domain,
            .enabled = native.enabled,
            .failover_destination_index = failover_idx,
        };
        try route_cfg.addNativeRouteWithFailover(
            compiled.views[@as(usize, view_idx)].name.slice(),
            compiled.destinations[@as(usize, dest_idx)].name.slice(),
            native.prefix,
            native.domain,
            native.enabled,
            failover_name,
        );
    }
    compiled.native_route_count = input.native_routes.len;

    if (input.pihole_rev_servers.len > max_pihole_imports) return error.TooManyPiholeImports;
    var pihole_index: usize = 0;
    while (pihole_index < input.pihole_rev_servers.len) : (pihole_index += 1) {
        const imported = input.pihole_rev_servers[pihole_index];
        if (imported.line.len == 0 or imported.line.len > max_import_line_bytes) return error.InvalidPiholeImport;
        const view_idx = findViewIndex(&compiled, imported.view) orelse return error.UnknownView;
        const dest_idx = findDestinationIndex(&compiled, imported.destination) orelse return error.UnknownDestination;
        const entry = routes.parseRevServerLine(imported.line) catch |err| return err;
        if (!compiled.destinations[@as(usize, dest_idx)].endpoint.eql(entry.server)) return error.EndpointMismatch;
        compiled.pihole_routes[pihole_index] = .{
            .view_index = view_idx,
            .destination_index = dest_idx,
            .entry = entry,
        };
        try route_cfg.installRevServerEntry(
            compiled.views[@as(usize, view_idx)].name.slice(),
            compiled.destinations[@as(usize, dest_idx)].name.slice(),
            entry,
        );
    }
    compiled.pihole_route_count = input.pihole_rev_servers.len;

    if (input.protected_prefixes.len > max_protected_prefixes) return error.TooManyProtectedNamespaces;
    var prefix_index: usize = 0;
    while (prefix_index < input.protected_prefixes.len) : (prefix_index += 1) {
        const prefix = input.protected_prefixes[prefix_index];
        compiled.protected_prefixes[prefix_index] = prefix;
        try route_cfg.addProtectedPrefix(prefix);
    }
    compiled.protected_prefix_count = input.protected_prefixes.len;

    if (input.protected_zones.len > max_protected_zones) return error.TooManyProtectedNamespaces;
    var zone_index: usize = 0;
    while (zone_index < input.protected_zones.len) : (zone_index += 1) {
        const zone = input.protected_zones[zone_index];
        compiled.protected_zones[zone_index] = zone;
        try route_cfg.addProtectedSuffix(zone);
    }
    compiled.protected_zone_count = input.protected_zones.len;

    if (input.upstreams.len > max_upstreams) return error.TooManyUpstreams;
    var public_count: usize = 0;
    var upstream_index: usize = 0;
    while (upstream_index < input.upstreams.len) : (upstream_index += 1) {
        const upstream = input.upstreams[upstream_index];
        const name = try routes.ShortName.init(upstream.name);
        if (upstream.port == 0) return error.InvalidPort;
        if (!isExplicitUnicast(upstream.address)) return error.InvalidUpstreamAddress;
        var earlier: usize = 0;
        while (earlier < upstream_index) : (earlier += 1) {
            if (compiled.upstreams[earlier].name.eql(&name)) return error.DuplicateUpstream;
        }

        var record = CompiledUpstream{
            .name = name,
            .address = upstream.address,
            .port = upstream.port,
            .transport = upstream.transport,
            .cert_identity = upstream.cert_identity,
            .is_public_default = upstream.is_public_default,
        };

        if (upstream.transport.isEncrypted()) {
            const identity = upstream.cert_identity orelse return error.MissingCertIdentity;
            try validateCertIdentity(identity);
            if (upstream.bootstrap.len == 0) return error.MissingBootstrap;
            try validateBootstrap(upstream, input.listeners, &record);
            if (!dns_upstream.validDohPath(upstream.http_path)) return error.InvalidPath;
            @memcpy(record.http_path.bytes[0..upstream.http_path.len], upstream.http_path);
            record.http_path.len = @intCast(upstream.http_path.len);
        } else {
            if (upstream.is_public_default) return error.PublicUpstreamRequiresTls;
            if (!upstream.explicit_plaintext_lan) return error.PlaintextNotExplicitLan;
            if (!isLoopbackOrLan(upstream.address)) return error.PlaintextNotLan;
            if (upstream.cert_identity != null) return error.InvalidUpstream;
            if (upstream.bootstrap.len > 0) {
                try validateBootstrap(upstream, input.listeners, &record);
            }
        }
        if (addressMatchesListener(input.listeners, upstream.address, upstream.port)) return error.SelfTarget;

        if (upstream.is_public_default) {
            public_count += 1;
            if (public_count > 1) return error.MultiplePublicUpstreams;
            const endpoint = try routes.Endpoint.init(upstream.address, upstream.port);
            try route_cfg.setPublicUpstream(name.slice(), endpoint);
        }
        compiled.upstreams[upstream_index] = record;
    }
    compiled.upstream_count = input.upstreams.len;

    if (previous) |table| {
        try route_cfg.copyProtectedFrom(table);
    }
    compiled.route_table = try route_cfg.compile(generation);
    return compiled;
}

pub fn buildRouteConfig(input: Config, generation: u64) ConfigError!routes.Config {
    const compiled = try compileConfig(input, generation);
    return compiled.emitRouteConfig();
}

// ---------------------------------------------------------------------------
// Atomic immutable publication with bounded reader lifetimes

const SpinMutex = struct {
    held: std.atomic.Value(bool) = .init(false),

    fn lock(self: *SpinMutex) void {
        while (self.held.swap(true, .acquire)) std.atomic.spinLoopHint();
    }

    fn unlock(self: *SpinMutex) void {
        self.held.store(false, .release);
    }
};

pub const ConfigSnapshot = struct {
    compiled: CompiledConfig,
    revision: u64,
    refs: std.atomic.Value(usize) = .init(1),
};

pub const ConfigLease = struct {
    snapshot: *ConfigSnapshot,
    allocator: std.mem.Allocator,

    pub fn compiled(self: *const ConfigLease) *const CompiledConfig {
        return &self.snapshot.compiled;
    }

    pub fn revision(self: *const ConfigLease) u64 {
        return self.snapshot.revision;
    }

    pub fn release(self: *ConfigLease) void {
        if (self.snapshot.refs.fetchSub(1, .acq_rel) == 1) {
            self.allocator.destroy(self.snapshot);
        }
    }
};

pub const ConfigStore = struct {
    allocator: std.mem.Allocator,
    mutex: SpinMutex = .{},
    current: ?*ConfigSnapshot = null,

    pub fn init(allocator: std.mem.Allocator, input: Config) ConfigError!ConfigStore {
        const compiled = try compileConfig(input, 1);
        const snapshot = allocator.create(ConfigSnapshot) catch return error.OutOfMemory;
        snapshot.* = .{
            .compiled = compiled,
            .revision = 1,
        };
        return .{ .allocator = allocator, .current = snapshot };
    }

    pub fn deinit(self: *ConfigStore) void {
        self.mutex.lock();
        const current = self.current;
        self.current = null;
        self.mutex.unlock();
        if (current) |snapshot| {
            if (snapshot.refs.fetchSub(1, .acq_rel) == 1) self.allocator.destroy(snapshot);
        }
    }

    pub fn revision(self: *ConfigStore) ?u64 {
        self.mutex.lock();
        defer self.mutex.unlock();
        const current = self.current orelse return null;
        return current.revision;
    }

    pub fn acquire(self: *ConfigStore) ?ConfigLease {
        self.mutex.lock();
        defer self.mutex.unlock();
        const current = self.current orelse return null;
        _ = current.refs.fetchAdd(1, .monotonic);
        return .{ .snapshot = current, .allocator = self.allocator };
    }

    /// Validate and compile before touching the published pointer. A rejected
    /// update leaves the previous revision and all active reader leases intact.
    pub fn publish(self: *ConfigStore, input: Config, expected_revision: ?u64) ConfigError!u64 {
        self.mutex.lock();
        defer self.mutex.unlock();

        const current_rev: u64 = if (self.current) |current| current.revision else 0;
        if (expected_revision) |expected| {
            if (expected != current_rev) return error.StaleRevision;
        }
        if (current_rev == std.math.maxInt(u64)) return error.RevisionOverflow;
        const new_revision = current_rev + 1;

        const previous_table: ?*const routes.RouteTable = if (self.current) |current|
            &current.compiled.route_table
        else
            null;
        const compiled = try compileConfigWithPrevious(input, new_revision, previous_table);
        const snapshot = self.allocator.create(ConfigSnapshot) catch return error.OutOfMemory;
        snapshot.* = .{
            .compiled = compiled,
            .revision = new_revision,
        };

        const old = self.current;
        self.current = snapshot;
        if (old) |old_snapshot| {
            if (old_snapshot.refs.fetchSub(1, .acq_rel) == 1) self.allocator.destroy(old_snapshot);
        }
        return new_revision;
    }
};
