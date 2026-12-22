//! Pure home registry and DNS capability reporting layer for dnsd.
//!
//! This module contains deterministic, host-portable identity, reporting and
//! privacy logic. It performs no sockets, storage, wall-clock reads, logging,
//! or hardware writes; callers supply monotonic and wall timestamps.
//!
//! Integration status: the live `homed` device registry and `voiced` speech
//! pipeline are not present in this dnsd work stream. `home_bridge.zig` is the
//! pure contract core used by deterministic fixtures in `voice_contract.zig`
//! and `dnsd/tests/home_test.zig`. Do not treat fixture data as live hardware
//! or live household state.
//!
//! Security invariants:
//! - A stable registry ID is bound only by trusted ingress context plus active,
//!   time-bounded local lease evidence.
//! - Hostnames and PTR strings are sanitized display hints only and never
//!   participate in identity matching or history transfer.
//! - Conflicting/overlapping lease evidence fails closed as ambiguous.
//! - Provisional IP identities are view-scoped and epoch-scoped; address reuse
//!   or expiry never inherits history or pauses.
//! - The registry and raw decision details are local-only. Remote exports are
//!   disabled by default and redacted aggregates contain no hostnames, PTRs,
//!   client addresses, domains, or decisions.

const std = @import("std");
const types = @import("types");
const stats = @import("stats");

pub const max_trusted_networks: usize = 32;
pub const max_leases: usize = 128;
pub const max_address_states: usize = 128;
pub const max_host_overlays: usize = 64;
pub const max_vlan_overlays: usize = 16;
pub const max_pause_states: usize = 16;
pub const max_capability_hosts: usize = 64;
pub const max_capability_vlans: usize = 16;
pub const max_decision_capacity: usize = 128;
pub const default_decision_capacity: usize = 64;
pub const max_display_hint_len: usize = 64;
pub const default_history_retention_ms: u64 = 5 * 60 * 1000;
pub const default_stale_after_ms: u64 = 2500;
pub const local_only_mapping: bool = true;

pub const RegistryId = u64;
pub const HostKey = stats.HostKey;
pub const ProvisionalKey = stats.ProvisionalKey;
pub const Counters = stats.CounterSnapshot;

const max_u64: u64 = std.math.maxInt(u64);

fn satAdd(a: u64, b: u64) u64 {
    const sum = a +% b;
    if (sum < a) return max_u64;
    return sum;
}

fn maxU64(a: u64, b: u64) u64 {
    return if (a >= b) a else b;
}

// ---------------------------------------------------------------------------
// Bounded trusted network prefixes

pub const PrefixError = error{InvalidPrefixLength};

pub const IpPrefix = struct {
    address: types.IpAddress,
    prefix_len: u8,

    pub fn init(address: types.IpAddress, prefix_len: u8) PrefixError!IpPrefix {
        const maximum: u8 = switch (address) {
            .v4 => 32,
            .v6 => 128,
        };
        if (prefix_len > maximum) return error.InvalidPrefixLength;
        return .{ .address = address, .prefix_len = prefix_len };
    }

    pub fn contains(self: *const IpPrefix, ip: types.IpAddress) bool {
        return switch (self.address) {
            .v4 => |a| switch (ip) {
                .v4 => |b| maskedEqual4(a, b, self.prefix_len),
                .v6 => false,
            },
            .v6 => |a| switch (ip) {
                .v6 => |b| maskedEqual6(a, b, self.prefix_len),
                .v4 => false,
            },
        };
    }
};

fn maskedEqual4(a: [4]u8, b: [4]u8, prefix_len: u8) bool {
    const full: usize = @as(usize, prefix_len) / 8;
    var i: usize = 0;
    while (i < full and i < a.len) : (i += 1) {
        if (a[i] != b[i]) return false;
    }
    if (i >= a.len) return true;
    const rem: u8 = prefix_len % 8;
    if (rem == 0) return true;
    const shift: u3 = @intCast(8 - rem);
    const mask: u8 = @as(u8, 0xff) << shift;
    return (a[i] & mask) == (b[i] & mask);
}

fn maskedEqual6(a: [16]u8, b: [16]u8, prefix_len: u8) bool {
    const full: usize = @as(usize, prefix_len) / 8;
    var i: usize = 0;
    while (i < full and i < a.len) : (i += 1) {
        if (a[i] != b[i]) return false;
    }
    if (i >= a.len) return true;
    const rem: u8 = prefix_len % 8;
    if (rem == 0) return true;
    const shift: u3 = @intCast(8 - rem);
    const mask: u8 = @as(u8, 0xff) << shift;
    return (a[i] & mask) == (b[i] & mask);
}

pub const TrustedNetwork = struct {
    view: types.ViewId = types.view_unknown,
    prefix: IpPrefix,
};

pub const IngressContext = struct {
    view: types.ViewId = types.view_unknown,
    source_ip: types.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    trusted: bool = false,
};

// ---------------------------------------------------------------------------
// Sanitized display hints

pub const HintSource = enum { none, ptr, hostname };

pub const DisplayHint = struct {
    buf: [max_display_hint_len]u8 = @splat(0),
    len: u8 = 0,
    source: HintSource = .none,
    truncated: bool = false,

    pub fn slice(self: *const DisplayHint) []const u8 {
        return self.buf[0..@as(usize, self.len)];
    }

    pub fn present(self: *const DisplayHint) bool {
        return self.len != 0;
    }
};

pub const SanitizedHint = struct {
    hint: DisplayHint = .{},
    rejected: bool = false,
};

fn isSafeHintByte(c: u8) bool {
    return (c >= 'a' and c <= 'z') or
        (c >= 'A' and c <= 'Z') or
        (c >= '0' and c <= '9') or
        c == ' ' or c == '.' or c == '-' or c == '_' or c == '\'';
}

/// Treat PTR and hostname values as untrusted text. Strip control, markup,
/// non-ASCII/zero-width bytes, collapse whitespace and bound the result.
/// The returned hint is for display only and is never an identity input.
pub fn sanitizeDisplayHint(raw: []const u8, source: HintSource) SanitizedHint {
    var out = DisplayHint{ .source = if (raw.len == 0) .none else source };
    if (raw.len == 0 or source == .none) return .{ .hint = out };

    var len: usize = 0;
    var pending_space = false;
    var truncated = false;
    var rejected = false;
    for (raw) |byte| {
        var c = byte;
        if (c < 0x20 or c >= 0x7f) {
            // Control bytes, DEL, non-ASCII/zero-width UTF-8 bytes and any
            // markup-like byte become a separator rather than executable text.
            if (c >= 0x80 or (c >= 0x20 and c < 0x7f and !isSafeHintByte(c))) {
                rejected = true;
            }
            pending_space = len != 0;
            continue;
        }
        c = if (isSafeHintByte(c)) c else ' ';
        if (c == ' ') {
            if (len != 0) pending_space = true;
            continue;
        }
        if (pending_space) {
            if (len >= max_display_hint_len) {
                truncated = true;
                pending_space = false;
                continue;
            }
            out.buf[len] = ' ';
            len += 1;
            pending_space = false;
        }
        if (len >= max_display_hint_len) {
            truncated = true;
            continue;
        }
        out.buf[len] = c;
        len += 1;
    }
    out.len = @intCast(len);
    out.truncated = truncated;
    if (len == 0) out.source = .none;
    return .{ .hint = out, .rejected = rejected };
}

// ---------------------------------------------------------------------------
// Lease-backed identity mapping

pub const LeaseSource = enum {
    router_dhcp,
    trusted_registry,
    static_lease,
};

pub const LeaseEvidence = struct {
    registry_id: ?RegistryId = null,
    view: types.ViewId = types.view_unknown,
    ip: types.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    lease_epoch: u64 = 1,
    valid_from_ms: types.ClockMs = 0,
    expires_at_ms: types.ClockMs = 0,
    source: LeaseSource = .router_dhcp,
    /// Untrusted display hints. Ignored for identity, matching and merging.
    ptr_hint: ?[]const u8 = null,
    hostname_hint: ?[]const u8 = null,
};

pub const LeaseObserveResult = enum { inserted, renewed, overlapping };

pub const LeaseError = error{
    InvalidView,
    UntrustedView,
    InvalidLeaseEpoch,
    InvalidLease,
    LeaseTableFull,
    AddressTableFull,
    EpochExhausted,
    TrustTableFull,
    PauseTableFull,
    OverlayTableFull,
    InvalidScope,
};

const LeaseRecord = struct {
    used: bool = false,
    registry_id: ?RegistryId = null,
    view: types.ViewId = types.view_unknown,
    ip: types.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    lease_epoch: u64 = 0,
    valid_from_ms: types.ClockMs = 0,
    expires_at_ms: types.ClockMs = 0,
    source: LeaseSource = .router_dhcp,
    provisional_epoch: u64 = 0,
    hint: DisplayHint = .{},
};

const AddressState = struct {
    used: bool = false,
    view: types.ViewId = types.view_unknown,
    ip: types.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    post_expiry_epoch: u64 = 0,
    last_registry_id: ?RegistryId = null,
    last_lease_epoch: u64 = 0,
    has_lease: bool = false,
};

pub const ResolvedRegistered = struct {
    view: types.ViewId,
    registry_id: RegistryId,
    host_key: HostKey,
    hint: DisplayHint,
    source: LeaseSource,
};

pub const ResolvedProvisional = struct {
    view: types.ViewId,
    epoch: u64,
    host_key: HostKey,
    hint: DisplayHint,
};

pub const ResolvedAmbiguous = struct {
    view: types.ViewId,
    ip: types.IpAddress,
    active_leases: u16,
};

pub const ResolvedUntrusted = struct {
    view: types.ViewId,
    ip: types.IpAddress,
};

pub const Resolution = union(enum) {
    registered: ResolvedRegistered,
    provisional: ResolvedProvisional,
    ambiguous: ResolvedAmbiguous,
    untrusted: ResolvedUntrusted,

    pub fn hostKey(self: *const Resolution) ?HostKey {
        return switch (self.*) {
            .registered => |r| r.host_key,
            .provisional => |p| p.host_key,
            .ambiguous, .untrusted => null,
        };
    }

    pub fn isRegistered(self: *const Resolution) bool {
        return switch (self.*) {
            .registered => true,
            else => false,
        };
    }
};

// ---------------------------------------------------------------------------
// Decisions and bounded recent-history ring

pub const DecisionOutcome = enum { allowed, blocked, denied };

pub const DecisionInput = struct {
    boottime_ms: types.ClockMs = 0,
    wall_ms: stats.WallMs = 0,
    host_key: ?HostKey = null,
    vlan: types.ViewId = types.view_unknown,
    /// Local-only canonical domain text. Never included in remote exports.
    domain: ?[]const u8 = null,
    outcome: DecisionOutcome = .blocked,
    rule_id: u64 = 0,
    source: types.RuleSource = .global_manual,
    scope: types.Scope = .{},
    revision: u64 = 0,
    action: types.RuleAction = .deny,
};

pub const DecisionRecord = struct {
    sequence: u64 = 0,
    boottime_ms: types.ClockMs = 0,
    wall_ms: stats.WallMs = 0,
    host_key: ?HostKey = null,
    vlan: types.ViewId = types.view_unknown,
    domain: types.BoundedDomain = .{},
    has_domain: bool = false,
    outcome: DecisionOutcome = .blocked,
    rule_id: u64 = 0,
    source: types.RuleSource = .global_manual,
    scope: types.Scope = .{},
    revision: u64 = 0,
    action: types.RuleAction = .deny,

    pub fn domainSlice(self: *const DecisionRecord) []const u8 {
        if (!self.has_domain) return "";
        return self.domain.slice();
    }
};

pub const HistoryStatus = enum {
    ok,
    empty,
    unavailable_disabled,
    unavailable_expired,
};

pub const HistoryQuery = struct {
    limit: usize = 16,
    host: ?HostKey = null,
    vlan: ?types.ViewId = null,
    only_blocked: bool = false,
    domain: ?[]const u8 = null,
    rule_id: ?u64 = null,
    sequence: ?u64 = null,
};

pub const HistoryResult = struct {
    status: HistoryStatus = .empty,
    written: usize = 0,
    truncated: bool = false,
};

pub const HistoryState = struct {
    enabled: bool = true,
    available: bool = true,
    expired: bool = false,
    count: usize = 0,
    capacity: usize = default_decision_capacity,
    retention_ms: u64 = default_history_retention_ms,
    evicted: u64 = 0,
    disabled_drops: u64 = 0,
};

pub const DecisionRing = struct {
    entries: [max_decision_capacity]DecisionRecord = @splat(.{}),
    capacity: usize = default_decision_capacity,
    len: usize = 0,
    head: usize = 0,
    next_sequence: u64 = 1,
    evicted: u64 = 0,
    disabled_drops: u64 = 0,
    has_recorded: bool = false,
    enabled: bool = true,
    retention_ms: u64 = default_history_retention_ms,

    pub fn init(capacity: usize, retention_ms: u64, enabled: bool) !DecisionRing {
        if (capacity == 0 or capacity > max_decision_capacity) return error.InvalidCapacity;
        if (retention_ms == 0) return error.InvalidRetention;
        return .{
            .capacity = capacity,
            .retention_ms = retention_ms,
            .enabled = enabled,
        };
    }

    pub fn configure(self: *DecisionRing, enabled: bool, retention_ms: u64) !void {
        if (retention_ms == 0) return error.InvalidRetention;
        self.enabled = enabled;
        self.retention_ms = retention_ms;
    }

    fn isLive(self: *const DecisionRing, entry: *const DecisionRecord, now_boottime_ms: types.ClockMs) bool {
        if (self.retention_ms == 0) return false;
        if (now_boottime_ms < entry.boottime_ms) return false;
        return (now_boottime_ms - entry.boottime_ms) < self.retention_ms;
    }

    pub fn recordDecision(self: *DecisionRing, input: DecisionInput) ?DecisionRecord {
        if (!self.enabled or self.capacity == 0 or self.capacity > max_decision_capacity) {
            self.disabled_drops = satAdd(self.disabled_drops, 1);
            return null;
        }
        if (self.next_sequence == 0) return null;
        var decision = DecisionRecord{
            .sequence = self.next_sequence,
            .boottime_ms = input.boottime_ms,
            .wall_ms = input.wall_ms,
            .host_key = input.host_key,
            .vlan = input.vlan,
            .outcome = input.outcome,
            .rule_id = input.rule_id,
            .source = input.source,
            .scope = input.scope,
            .revision = input.revision,
            .action = input.action,
        };
        if (input.domain) |raw| {
            if (raw.len != 0) {
                decision.domain = types.BoundedDomain.initCanonical(raw) catch return null;
                decision.has_domain = true;
            }
        }
        if (self.next_sequence == max_u64) {
            self.next_sequence = 0;
        } else {
            self.next_sequence += 1;
        }

        const write_index: usize = if (self.len < self.capacity)
            (self.head + self.len) % self.capacity
        else blk: {
            const overwrite = self.head;
            self.head = (self.head + 1) % self.capacity;
            self.evicted = satAdd(self.evicted, 1);
            break :blk overwrite;
        };
        if (self.len < self.capacity) self.len += 1;
        self.entries[write_index] = decision;
        self.has_recorded = true;
        return decision;
    }

    fn liveCount(self: *const DecisionRing, now_boottime_ms: types.ClockMs) usize {
        var count: usize = 0;
        var offset: usize = 0;
        while (offset < self.len) : (offset += 1) {
            const index = (self.head + offset) % self.capacity;
            if (self.isLive(&self.entries[index], now_boottime_ms)) count += 1;
        }
        return count;
    }

    pub fn state(self: *const DecisionRing, now_boottime_ms: types.ClockMs) HistoryState {
        const live = if (self.capacity == 0 or self.len == 0) 0 else self.liveCount(now_boottime_ms);
        const expired = self.has_recorded and live == 0;
        return .{
            .enabled = self.enabled,
            .available = self.enabled and !expired and self.retention_ms != 0,
            .expired = expired,
            .count = live,
            .capacity = self.capacity,
            .retention_ms = self.retention_ms,
            .evicted = self.evicted,
            .disabled_drops = self.disabled_drops,
        };
    }

    fn matchesQuery(
        entry: *const DecisionRecord,
        query: HistoryQuery,
        domain_filter: ?*const types.BoundedDomain,
    ) bool {
        if (query.host) |host| {
            const record_host = entry.host_key orelse return false;
            if (!stats.hostKeyEql(host, record_host)) return false;
        }
        if (query.vlan) |vlan| {
            if (entry.vlan != vlan) return false;
        }
        if (query.only_blocked and entry.outcome == .allowed) return false;
        if (query.rule_id) |rule_id| {
            if (entry.rule_id != rule_id) return false;
        }
        if (query.sequence) |sequence| {
            if (entry.sequence != sequence) return false;
        }
        if (domain_filter) |domain| {
            if (!entry.has_domain) return false;
            if (!entry.domain.eql(domain)) return false;
        }
        return true;
    }

    /// Copy newest-first live records into `out`. Returns an explicit
    /// unavailable status when history is disabled or every retained entry has
    /// expired. No entry is synthesized.
    pub fn copyRecent(
        self: *const DecisionRing,
        query: HistoryQuery,
        now_boottime_ms: types.ClockMs,
        out: []DecisionRecord,
    ) HistoryResult {
        if (!self.enabled) return .{ .status = .unavailable_disabled };
        if (self.retention_ms == 0) return .{ .status = .unavailable_expired };
        if (self.capacity == 0 or self.len == 0 or self.capacity > max_decision_capacity) {
            return .{ .status = if (self.has_recorded) .unavailable_expired else .empty };
        }
        const live_total = self.liveCount(now_boottime_ms);
        if (live_total == 0) {
            return .{ .status = if (self.has_recorded) .unavailable_expired else .empty };
        }

        var domain_filter: ?types.BoundedDomain = null;
        var domain_ptr: ?*const types.BoundedDomain = null;
        if (query.domain) |raw| {
            if (raw.len != 0) {
                domain_filter = types.BoundedDomain.initCanonical(raw) catch {
                    return .{ .status = .empty };
                };
                domain_ptr = &domain_filter.?;
            }
        }

        var result = HistoryResult{ .status = .ok };
        if (query.limit == 0 or out.len == 0) {
            result.status = .empty;
            return result;
        }
        var offset: usize = 0;
        while (offset < self.len) : (offset += 1) {
            const index = (self.head + self.len - 1 - offset) % self.capacity;
            const entry = &self.entries[index];
            if (!self.isLive(entry, now_boottime_ms)) continue;
            if (!matchesQuery(entry, query, domain_ptr)) continue;
            if (result.written < out.len and result.written < query.limit) {
                out[result.written] = entry.*;
                result.written += 1;
            } else {
                result.truncated = true;
            }
        }
        if (result.written == 0) result.status = .empty;
        return result;
    }

    pub fn explain(
        self: *const DecisionRing,
        query: HistoryQuery,
        now_boottime_ms: types.ClockMs,
        out: *DecisionRecord,
    ) HistoryStatus {
        var one: [1]DecisionRecord = undefined;
        var narrowed = query;
        narrowed.limit = 1;
        const result = self.copyRecent(narrowed, now_boottime_ms, &one);
        if (result.status == .ok and result.written == 1) {
            out.* = one[0];
            return .ok;
        }
        return result.status;
    }
};

// ---------------------------------------------------------------------------
// Capability overlays and snapshots

pub const CapabilityStatus = enum {
    available,
    paused,
    degraded,
    unavailable,
};

pub const HealthStatus = enum {
    healthy,
    degraded,
    unavailable,
};

pub const CapabilityOverlay = struct {
    status: CapabilityStatus = .available,
    health: HealthStatus = .healthy,
    latency_ms: ?u32 = null,
    revision: u64 = 0,
};

const HostOverlay = struct {
    used: bool = false,
    key: HostKey = .{ .registered = 0 },
    state: CapabilityOverlay = .{},
    display_hint: DisplayHint = .{},
    vlan: types.ViewId = types.view_unknown,
};

const VlanOverlay = struct {
    used: bool = false,
    vlan: types.ViewId = types.view_unknown,
    state: CapabilityOverlay = .{},
};

const PauseState = struct {
    used: bool = false,
    scope: types.Scope = .{},
    deadline_ms: u64 = 0,
    revision: u64 = 0,
};

pub const HostCapability = struct {
    host_key: HostKey = .{ .registered = 0 },
    display_hint: DisplayHint = .{},
    counters: stats.CounterSnapshot = .{},
    status: CapabilityStatus = .available,
    paused: bool = false,
    pause_deadline_ms: ?u64 = null,
    health: HealthStatus = .healthy,
    latency_ms: ?u32 = null,
    latency_available: bool = false,
    revision: u64 = 0,
    freshness: stats.Freshness = .fresh,
};

pub const VlanCapability = struct {
    vlan: types.ViewId = types.view_unknown,
    counters: stats.CounterSnapshot = .{},
    status: CapabilityStatus = .available,
    paused: bool = false,
    pause_deadline_ms: ?u64 = null,
    health: HealthStatus = .healthy,
    latency_ms: ?u32 = null,
    latency_available: bool = false,
    revision: u64 = 0,
    freshness: stats.Freshness = .fresh,
};

pub const GlobalCapability = struct {
    counters: stats.CounterSnapshot = .{},
    status: CapabilityStatus = .available,
    paused: bool = false,
    pause_deadline_ms: ?u64 = null,
    health: HealthStatus = .healthy,
    latency_ms: ?u32 = null,
    latency_available: bool = false,
    revision: u64 = 0,
    freshness: stats.Freshness = .fresh,
};

pub const HomeSnapshot = struct {
    revision: u64 = 0,
    epoch: u64 = 0,
    captured_at_ms: types.ClockMs = 0,
    captured_wall_ms: stats.WallMs = 0,
    freshness: stats.Freshness = .unavailable,
    stale_after_ms: u64 = default_stale_after_ms,
    global: GlobalCapability = .{},
    vlan_count: u8 = 0,
    vlan_truncated: bool = false,
    vlans: [max_capability_vlans]VlanCapability = @splat(.{}),
    host_count: u8 = 0,
    host_truncated: bool = false,
    hosts: [max_capability_hosts]HostCapability = @splat(.{}),
    history: HistoryState = .{},
    domain_entity_count: usize = 0,

    pub fn findHost(self: *const HomeSnapshot, key: HostKey) ?*const HostCapability {
        var i: usize = 0;
        const count: usize = @as(usize, self.host_count);
        while (i < count and i < self.hosts.len) : (i += 1) {
            if (stats.hostKeyEql(self.hosts[i].host_key, key)) return &self.hosts[i];
        }
        return null;
    }

    pub fn findVlan(self: *const HomeSnapshot, vlan: types.ViewId) ?*const VlanCapability {
        var i: usize = 0;
        const count: usize = @as(usize, self.vlan_count);
        while (i < count and i < self.vlans.len) : (i += 1) {
            if (self.vlans[i].vlan == vlan) return &self.vlans[i];
        }
        return null;
    }
};

fn scopeKindRank(kind: types.ScopeKind) u8 {
    return switch (kind) {
        .global => 1,
        .group => 2,
        .vlan => 3,
        .device => 4,
    };
}

fn scopeValid(scope: types.Scope) bool {
    if (scope.kind == .global) return scope.id == 0;
    return scope.id != 0;
}

const CapabilityState = struct {
    status: CapabilityStatus,
    paused: bool,
    pause_deadline_ms: ?u64,
    health: HealthStatus,
    latency_ms: ?u32,
    latency_available: bool,
};

fn computeCapability(
    overlay: CapabilityOverlay,
    freshness: stats.Freshness,
    pause: ?PauseState,
) CapabilityState {
    var state = CapabilityState{
        .status = overlay.status,
        .paused = false,
        .pause_deadline_ms = null,
        .health = overlay.health,
        .latency_ms = overlay.latency_ms,
        .latency_available = overlay.latency_ms != null,
    };
    if (freshness == .unavailable) {
        state.status = .unavailable;
        state.health = .unavailable;
    } else if (freshness == .stale) {
        if (state.status == .available) state.status = .degraded;
        if (state.health == .healthy) state.health = .degraded;
    }
    if (pause) |p| {
        state.paused = true;
        state.pause_deadline_ms = p.deadline_ms;
        state.status = .paused;
    }
    return state;
}

pub const HomeRegistry = struct {
    trusted: [max_trusted_networks]TrustedNetwork = undefined,
    trusted_len: usize = 0,
    leases: [max_leases]LeaseRecord = @splat(.{}),
    lease_count: usize = 0,
    addresses: [max_address_states]AddressState = @splat(.{}),
    address_count: usize = 0,
    next_incarnation: u64 = 1,
    rejected_leases: u64 = 0,
    ambiguous_resolutions: u64 = 0,
    local_only: bool = local_only_mapping,

    revision: u64 = 0,
    global_overlay: CapabilityOverlay = .{},
    host_overlays: [max_host_overlays]HostOverlay = @splat(.{}),
    host_overlay_count: usize = 0,
    vlan_overlays: [max_vlan_overlays]VlanOverlay = @splat(.{}),
    vlan_overlay_count: usize = 0,
    pause_states: [max_pause_states]PauseState = @splat(.{}),
    pause_count: usize = 0,
    ring: DecisionRing = .{},

    pub fn init() HomeRegistry {
        return .{};
    }

    pub fn deinit(self: *HomeRegistry) void {
        self.* = undefined;
    }

    pub fn addTrustedNetwork(self: *HomeRegistry, view: types.ViewId, prefix: IpPrefix) LeaseError!void {
        if (view == types.view_unknown) return error.InvalidView;
        var i: usize = 0;
        while (i < self.trusted_len) : (i += 1) {
            if (self.trusted[i].view == view and self.trusted[i].prefix.address.eql(prefix.address) and
                self.trusted[i].prefix.prefix_len == prefix.prefix_len)
            {
                return;
            }
        }
        if (self.trusted_len >= self.trusted.len) return error.TrustTableFull;
        self.trusted[self.trusted_len] = .{ .view = view, .prefix = prefix };
        self.trusted_len += 1;
    }

    fn hasTrustedView(self: *const HomeRegistry, view: types.ViewId) bool {
        var i: usize = 0;
        while (i < self.trusted_len) : (i += 1) {
            if (self.trusted[i].view == view) return true;
        }
        return false;
    }

    fn isTrustedContext(self: *const HomeRegistry, ctx: IngressContext) bool {
        if (!ctx.trusted or ctx.view == types.view_unknown) return false;
        var i: usize = 0;
        while (i < self.trusted_len) : (i += 1) {
            const entry = &self.trusted[i];
            if (entry.view == ctx.view and entry.prefix.contains(ctx.source_ip)) return true;
        }
        return false;
    }

    fn allocateIncarnation(self: *HomeRegistry) LeaseError!u64 {
        if (self.next_incarnation == 0 or self.next_incarnation == max_u64) {
            return error.EpochExhausted;
        }
        const value = self.next_incarnation;
        self.next_incarnation += 1;
        return value;
    }

    fn findAddressState(self: *HomeRegistry, view: types.ViewId, ip: types.IpAddress) ?*AddressState {
        var i: usize = 0;
        while (i < self.address_count) : (i += 1) {
            if (self.addresses[i].used and self.addresses[i].view == view and self.addresses[i].ip.eql(ip)) {
                return &self.addresses[i];
            }
        }
        return null;
    }

    fn findOrCreateAddressState(self: *HomeRegistry, view: types.ViewId, ip: types.IpAddress) LeaseError!*AddressState {
        if (self.findAddressState(view, ip)) |state| return state;
        if (self.address_count >= self.addresses.len) return error.AddressTableFull;
        var i: usize = 0;
        while (i < self.addresses.len) : (i += 1) {
            if (!self.addresses[i].used) {
                self.addresses[i] = .{
                    .used = true,
                    .view = view,
                    .ip = ip,
                };
                self.address_count += 1;
                return &self.addresses[i];
            }
        }
        return error.AddressTableFull;
    }

    fn recordActive(record: *const LeaseRecord, now_ms: types.ClockMs) bool {
        return record.used and now_ms >= record.valid_from_ms and now_ms < record.expires_at_ms;
    }

    fn sameIdentity(a: *const LeaseRecord, evidence: LeaseEvidence) bool {
        if (a.view != evidence.view or !a.ip.eql(evidence.ip)) return false;
        if (a.registry_id == null and evidence.registry_id == null) {
            return a.lease_epoch == evidence.lease_epoch;
        }
        if (a.registry_id) |aid| {
            if (evidence.registry_id) |bid| return aid == bid;
        }
        return false;
    }

    fn hintForEvidence(evidence: LeaseEvidence) DisplayHint {
        if (evidence.hostname_hint) |raw| {
            const sanitized = sanitizeDisplayHint(raw, .hostname);
            if (sanitized.hint.present()) return sanitized.hint;
        }
        if (evidence.ptr_hint) |raw| {
            const sanitized = sanitizeDisplayHint(raw, .ptr);
            if (sanitized.hint.present()) return sanitized.hint;
        }
        return .{};
    }

    /// Record local lease evidence for a configured trusted view. Renewal of
    /// the same stable registry ID (or the same provisional lease epoch)
    /// preserves identity; a conflicting active lease at the same address is
    /// retained so resolution fails closed as ambiguous rather than trusting
    /// whichever record arrived last.
    pub fn observeLease(
        self: *HomeRegistry,
        evidence: LeaseEvidence,
        now_ms: types.ClockMs,
    ) LeaseError!LeaseObserveResult {
        if (evidence.view == types.view_unknown) return error.InvalidView;
        if (!self.hasTrustedView(evidence.view)) return error.UntrustedView;
        if (evidence.lease_epoch == 0) return error.InvalidLeaseEpoch;
        if (evidence.registry_id) |id| {
            if (id == 0) return error.InvalidLease;
        }
        if (evidence.expires_at_ms <= evidence.valid_from_ms) return error.InvalidLease;
        if (evidence.expires_at_ms <= now_ms) return error.InvalidLease;

        var active_same_identity: ?usize = null;
        var active_overlap = false;
        var i: usize = 0;
        while (i < self.leases.len) : (i += 1) {
            const record = &self.leases[i];
            if (!recordActive(record, now_ms)) continue;
            if (record.view != evidence.view or !record.ip.eql(evidence.ip)) continue;
            if (sameIdentity(record, evidence) or
                (record.registry_id != null and evidence.registry_id != null and
                    record.registry_id.? == evidence.registry_id.?))
            {
                active_same_identity = i;
                continue;
            }
            active_overlap = true;
        }

        const sanitized_hint = hintForEvidence(evidence);

        if (active_same_identity) |index| {
            const record = &self.leases[index];
            record.lease_epoch = evidence.lease_epoch;
            record.valid_from_ms = evidence.valid_from_ms;
            record.expires_at_ms = evidence.expires_at_ms;
            record.source = evidence.source;
            record.hint = sanitized_hint;
            if (self.findAddressState(evidence.view, evidence.ip)) |state| {
                state.last_registry_id = evidence.registry_id;
                state.last_lease_epoch = evidence.lease_epoch;
                state.has_lease = true;
            }
            return if (active_overlap) .overlapping else .renewed;
        }

        if (self.lease_count >= self.leases.len) {
            _ = self.pruneExpired(now_ms);
        }
        if (self.lease_count >= self.leases.len) {
            self.rejected_leases = satAdd(self.rejected_leases, 1);
            return error.LeaseTableFull;
        }

        const state = try self.findOrCreateAddressState(evidence.view, evidence.ip);
        const post_epoch = try self.allocateIncarnation();
        state.post_expiry_epoch = post_epoch;
        state.last_registry_id = evidence.registry_id;
        state.last_lease_epoch = evidence.lease_epoch;
        state.has_lease = true;

        var provisional_epoch: u64 = 0;
        if (evidence.registry_id == null) {
            provisional_epoch = try self.allocateIncarnation();
        }

        var slot: ?usize = null;
        i = 0;
        while (i < self.leases.len) : (i += 1) {
            if (!self.leases[i].used) {
                slot = i;
                break;
            }
        }
        const write_index = slot orelse {
            self.rejected_leases = satAdd(self.rejected_leases, 1);
            return error.LeaseTableFull;
        };
        self.leases[write_index] = .{
            .used = true,
            .registry_id = evidence.registry_id,
            .view = evidence.view,
            .ip = evidence.ip,
            .lease_epoch = evidence.lease_epoch,
            .valid_from_ms = evidence.valid_from_ms,
            .expires_at_ms = evidence.expires_at_ms,
            .source = evidence.source,
            .provisional_epoch = provisional_epoch,
            .hint = sanitized_hint,
        };
        self.lease_count += 1;
        return if (active_overlap) .overlapping else .inserted;
    }

    pub fn pruneExpired(self: *HomeRegistry, now_ms: types.ClockMs) usize {
        var removed: usize = 0;
        var i: usize = 0;
        while (i < self.leases.len) : (i += 1) {
            if (self.leases[i].used and now_ms >= self.leases[i].expires_at_ms) {
                self.leases[i] = .{};
                if (self.lease_count > 0) self.lease_count -= 1;
                removed += 1;
            }
        }
        return removed;
    }

    pub fn resolve(self: *HomeRegistry, ctx: IngressContext, now_ms: types.ClockMs) Resolution {
        if (!self.isTrustedContext(ctx)) {
            return .{ .untrusted = .{ .view = ctx.view, .ip = ctx.source_ip } };
        }

        var active_count: usize = 0;
        var first_index: ?usize = null;
        var first_registered = false;
        var first_registry_id: RegistryId = 0;
        var first_lease_epoch: u64 = 0;
        var conflict = false;
        var i: usize = 0;
        while (i < self.leases.len) : (i += 1) {
            const record = &self.leases[i];
            if (!recordActive(record, now_ms)) continue;
            if (record.view != ctx.view or !record.ip.eql(ctx.source_ip)) continue;
            if (first_index == null) {
                first_index = i;
                first_registered = record.registry_id != null;
                first_registry_id = record.registry_id orelse 0;
                first_lease_epoch = record.lease_epoch;
                active_count = 1;
                continue;
            }
            active_count += 1;
            const is_registered = record.registry_id != null;
            if (is_registered != first_registered) {
                conflict = true;
            } else if (is_registered) {
                if (record.registry_id.? != first_registry_id) conflict = true;
            } else {
                if (record.lease_epoch != first_lease_epoch) conflict = true;
            }
        }

        if (active_count == 0) {
            const state = self.findAddressState(ctx.view, ctx.source_ip);
            const epoch: u64 = if (state) |s| s.post_expiry_epoch else 0;
            return .{ .provisional = .{
                .view = ctx.view,
                .epoch = epoch,
                .host_key = .{ .provisional = .{
                    .space = @as(stats.SpaceId, ctx.view),
                    .epoch = epoch,
                    .ip = ctx.source_ip,
                } },
                .hint = .{},
            } };
        }

        if (conflict) {
            self.ambiguous_resolutions = satAdd(self.ambiguous_resolutions, 1);
            return .{ .ambiguous = .{
                .view = ctx.view,
                .ip = ctx.source_ip,
                .active_leases = @intCast(@min(active_count, std.math.maxInt(u16))),
            } };
        }

        const record = &self.leases[first_index.?];
        if (first_registered) {
            return .{ .registered = .{
                .view = ctx.view,
                .registry_id = first_registry_id,
                .host_key = .{ .registered = first_registry_id },
                .hint = record.hint,
                .source = record.source,
            } };
        }

        const epoch: u64 = if (record.provisional_epoch != 0)
            record.provisional_epoch
        else blk: {
            const state = self.findAddressState(ctx.view, ctx.source_ip);
            break :blk if (state) |s| s.post_expiry_epoch else 0;
        };
        return .{ .provisional = .{
            .view = ctx.view,
            .epoch = epoch,
            .host_key = .{ .provisional = .{
                .space = @as(stats.SpaceId, ctx.view),
                .epoch = epoch,
                .ip = ctx.source_ip,
            } },
            .hint = record.hint,
        } };
    }

    /// Resolve only when exactly one trusted view advertises the source prefix.
    /// Used to fail closed when a listener cannot discriminate overlapping
    /// trusted address spaces.
    pub fn uniqueViewForSource(self: *const HomeRegistry, source_ip: types.IpAddress) ?types.ViewId {
        var found: ?types.ViewId = null;
        var i: usize = 0;
        while (i < self.trusted_len) : (i += 1) {
            if (!self.trusted[i].prefix.contains(source_ip)) continue;
            if (found) |existing| {
                if (existing != self.trusted[i].view) return null;
            } else {
                found = self.trusted[i].view;
            }
        }
        return found;
    }

    // -----------------------------------------------------------------------
    // Capability state and snapshots

    pub fn setGlobalState(self: *HomeRegistry, overlay: CapabilityOverlay) void {
        self.global_overlay = overlay;
    }

    pub fn setHostState(
        self: *HomeRegistry,
        key: HostKey,
        overlay: CapabilityOverlay,
        hint: ?DisplayHint,
    ) LeaseError!void {
        var i: usize = 0;
        while (i < self.host_overlay_count) : (i += 1) {
            if (self.host_overlays[i].used and stats.hostKeyEql(self.host_overlays[i].key, key)) {
                self.host_overlays[i].state = overlay;
                if (hint) |h| self.host_overlays[i].display_hint = h;
                return;
            }
        }
        if (self.host_overlay_count >= self.host_overlays.len) return error.OverlayTableFull;
        self.host_overlays[self.host_overlay_count] = .{
            .used = true,
            .key = key,
            .state = overlay,
            .display_hint = hint orelse .{},
        };
        self.host_overlay_count += 1;
    }

    pub fn setHostVlan(self: *HomeRegistry, key: HostKey, vlan: types.ViewId) LeaseError!void {
        var i: usize = 0;
        while (i < self.host_overlay_count) : (i += 1) {
            if (self.host_overlays[i].used and stats.hostKeyEql(self.host_overlays[i].key, key)) {
                self.host_overlays[i].vlan = vlan;
                return;
            }
        }
        if (self.host_overlay_count >= self.host_overlays.len) return error.OverlayTableFull;
        self.host_overlays[self.host_overlay_count] = .{
            .used = true,
            .key = key,
            .vlan = vlan,
        };
        self.host_overlay_count += 1;
    }

    pub fn setVlanState(self: *HomeRegistry, vlan: types.ViewId, overlay: CapabilityOverlay) LeaseError!void {
        if (vlan == types.view_unknown) return error.InvalidScope;
        var i: usize = 0;
        while (i < self.vlan_overlay_count) : (i += 1) {
            if (self.vlan_overlays[i].used and self.vlan_overlays[i].vlan == vlan) {
                self.vlan_overlays[i].state = overlay;
                return;
            }
        }
        if (self.vlan_overlay_count >= self.vlan_overlays.len) return error.OverlayTableFull;
        self.vlan_overlays[self.vlan_overlay_count] = .{
            .used = true,
            .vlan = vlan,
            .state = overlay,
        };
        self.vlan_overlay_count += 1;
    }

    fn findHostOverlay(self: *const HomeRegistry, key: HostKey) ?*const HostOverlay {
        var i: usize = 0;
        while (i < self.host_overlay_count) : (i += 1) {
            if (self.host_overlays[i].used and stats.hostKeyEql(self.host_overlays[i].key, key)) {
                return &self.host_overlays[i];
            }
        }
        return null;
    }

    fn findVlanOverlay(self: *const HomeRegistry, vlan: types.ViewId) ?*const VlanOverlay {
        var i: usize = 0;
        while (i < self.vlan_overlay_count) : (i += 1) {
            if (self.vlan_overlays[i].used and self.vlan_overlays[i].vlan == vlan) {
                return &self.vlan_overlays[i];
            }
        }
        return null;
    }

    pub fn setPause(
        self: *HomeRegistry,
        scope: types.Scope,
        deadline_ms: u64,
        revision: u64,
    ) LeaseError!void {
        if (!scopeValid(scope)) return error.InvalidScope;
        self.revision = maxU64(self.revision, revision);
        var i: usize = 0;
        while (i < self.pause_count) : (i += 1) {
            if (self.pause_states[i].used and types.Scope.eql(self.pause_states[i].scope, scope)) {
                if (deadline_ms == 0) {
                    var j = i;
                    while (j + 1 < self.pause_count) : (j += 1) self.pause_states[j] = self.pause_states[j + 1];
                    self.pause_count -= 1;
                    return;
                }
                self.pause_states[i].deadline_ms = deadline_ms;
                self.pause_states[i].revision = revision;
                return;
            }
        }
        if (deadline_ms == 0) return;
        if (self.pause_count >= self.pause_states.len) return error.PauseTableFull;
        self.pause_states[self.pause_count] = .{
            .used = true,
            .scope = scope,
            .deadline_ms = deadline_ms,
            .revision = revision,
        };
        self.pause_count += 1;
    }

    fn pauseBetter(candidate: *const PauseState, incumbent: *const PauseState) bool {
        const candidate_rank = scopeKindRank(candidate.scope.kind);
        const incumbent_rank = scopeKindRank(incumbent.scope.kind);
        if (candidate_rank != incumbent_rank) return candidate_rank > incumbent_rank;
        return candidate.deadline_ms > incumbent.deadline_ms;
    }

    fn activePauseFor(
        self: *const HomeRegistry,
        now_ms: types.ClockMs,
        host: ?HostKey,
        vlan: ?types.ViewId,
    ) ?PauseState {
        var best: ?PauseState = null;
        var i: usize = 0;
        while (i < self.pause_count) : (i += 1) {
            const pause = self.pause_states[i];
            if (!pause.used or now_ms >= pause.deadline_ms) continue;
            var applies = false;
            switch (pause.scope.kind) {
                .global => applies = true,
                .vlan => if (vlan) |v| {
                    applies = @as(u32, v) == pause.scope.id;
                },
                .device => if (host) |key| switch (key) {
                    .registered => |id| applies = id <= std.math.maxInt(u32) and @as(u32, @intCast(id)) == pause.scope.id,
                    .provisional => applies = false,
                },
                .group => applies = false,
            }
            if (!applies) continue;
            if (best) |current| {
                if (pauseBetter(&pause, &current)) best = pause;
            } else {
                best = pause;
            }
        }
        return best;
    }

    pub fn recordDecision(self: *HomeRegistry, input: DecisionInput) ?DecisionRecord {
        return self.ring.recordDecision(input);
    }

    pub fn copyRecentDecisions(
        self: *const HomeRegistry,
        query: HistoryQuery,
        now_ms: types.ClockMs,
        out: []DecisionRecord,
    ) HistoryResult {
        return self.ring.copyRecent(query, now_ms, out);
    }

    pub fn explainDecision(
        self: *const HomeRegistry,
        query: HistoryQuery,
        now_ms: types.ClockMs,
        out: *DecisionRecord,
    ) HistoryStatus {
        return self.ring.explain(query, now_ms, out);
    }

    pub fn historyState(self: *const HomeRegistry, now_ms: types.ClockMs) HistoryState {
        return self.ring.state(now_ms);
    }

    pub fn configureHistory(self: *HomeRegistry, enabled: bool, retention_ms: u64) !void {
        try self.ring.configure(enabled, retention_ms);
    }

    /// Build bounded host/VLAN/global capability snapshots from the shared
    /// stats snapshot. No per-domain entity is ever produced.
    pub fn buildCapabilitySnapshot(
        self: *const HomeRegistry,
        stats_snapshot: *const stats.Snapshot,
        out: *HomeSnapshot,
        now_ms: types.ClockMs,
        wall_ms: stats.WallMs,
        stale_after_ms: u64,
    ) void {
        out.* = .{};
        const effective_stale: u64 = if (stale_after_ms == 0) default_stale_after_ms else stale_after_ms;
        const freshness = stats_snapshot.freshness(now_ms, effective_stale);
        const base_revision = maxU64(maxU64(stats_snapshot.meta.policy_revision, self.revision), self.global_overlay.revision);

        out.epoch = stats_snapshot.meta.epoch;
        out.captured_at_ms = now_ms;
        out.captured_wall_ms = wall_ms;
        out.freshness = freshness;
        out.stale_after_ms = effective_stale;
        out.revision = base_revision;
        out.domain_entity_count = 0;
        out.history = self.ring.state(now_ms);

        const global_pause = self.activePauseFor(now_ms, null, null);
        const global_state = computeCapability(self.global_overlay, freshness, global_pause);
        out.global = .{
            .counters = stats_snapshot.global,
            .status = global_state.status,
            .paused = global_state.paused,
            .pause_deadline_ms = global_state.pause_deadline_ms,
            .health = global_state.health,
            .latency_ms = global_state.latency_ms,
            .latency_available = global_state.latency_available,
            .revision = base_revision,
            .freshness = freshness,
        };

        var vlan_index: usize = 0;
        for (stats_snapshot.vlans) |vlan_view| {
            if (vlan_index >= max_capability_vlans) {
                out.vlan_truncated = true;
                break;
            }
            const overlay = if (self.findVlanOverlay(vlan_view.vlan)) |entry| entry.state else CapabilityOverlay{};
            const vlan_pause = self.activePauseFor(now_ms, null, vlan_view.vlan);
            const state = computeCapability(overlay, freshness, vlan_pause);
            out.vlans[vlan_index] = .{
                .vlan = vlan_view.vlan,
                .counters = vlan_view.total,
                .status = state.status,
                .paused = state.paused,
                .pause_deadline_ms = state.pause_deadline_ms,
                .health = state.health,
                .latency_ms = state.latency_ms,
                .latency_available = state.latency_available,
                .revision = maxU64(base_revision, overlay.revision),
                .freshness = freshness,
            };
            vlan_index += 1;
        }
        out.vlan_count = @intCast(vlan_index);

        var host_index: usize = 0;
        for (stats_snapshot.hosts) |host_view| {
            if (host_index >= max_capability_hosts) {
                out.host_truncated = true;
                break;
            }
            const overlay_entry = self.findHostOverlay(host_view.key);
            const overlay = if (overlay_entry) |entry| entry.state else CapabilityOverlay{};
            const host_vlan: ?types.ViewId = blk: {
                if (overlay_entry) |entry| {
                    if (entry.vlan != types.view_unknown) break :blk entry.vlan;
                }
                switch (host_view.key) {
                    .provisional => |key| break :blk @as(types.ViewId, @intCast(key.space)),
                    .registered => break :blk null,
                }
            };
            const host_pause = self.activePauseFor(now_ms, host_view.key, host_vlan);
            const state = computeCapability(overlay, freshness, host_pause);
            out.hosts[host_index] = .{
                .host_key = host_view.key,
                .display_hint = if (overlay_entry) |entry| entry.display_hint else .{},
                .counters = host_view.counter,
                .status = state.status,
                .paused = state.paused,
                .pause_deadline_ms = state.pause_deadline_ms,
                .health = state.health,
                .latency_ms = state.latency_ms,
                .latency_available = state.latency_available,
                .revision = maxU64(base_revision, overlay.revision),
                .freshness = freshness,
            };
            host_index += 1;
        }
        out.host_count = @intCast(host_index);
    }
};

// ---------------------------------------------------------------------------
// Privacy: redacted traces and remote aggregate exports

pub const ExportConfig = struct {
    enabled: bool = false,
};

pub const AggregateExport = struct {
    queries: u64 = 0,
    forwarded: u64 = 0,
    cached: u64 = 0,
    blocked: u64 = 0,
    local: u64 = 0,
    coalesced: u64 = 0,
    failed: u64 = 0,
    denied: u64 = 0,
    host_count: u16 = 0,
    vlan_count: u16 = 0,
    revision: u64 = 0,
    history_available: bool = false,
    history_count: usize = 0,
};

/// Remote export is disabled by default. When explicitly enabled, only
/// aggregate counters and counts leave the service; no stable IDs, provisional
/// identities, addresses, display hints, domains, or decisions are present.
pub fn exportRedactedAggregate(
    snapshot: *const HomeSnapshot,
    config: ExportConfig,
) ?AggregateExport {
    if (!config.enabled) return null;
    return .{
        .queries = snapshot.global.counters.queries,
        .forwarded = snapshot.global.counters.forwarded,
        .cached = snapshot.global.counters.cached,
        .blocked = snapshot.global.counters.blocked,
        .local = snapshot.global.counters.local,
        .coalesced = snapshot.global.counters.coalesced,
        .failed = snapshot.global.counters.failed,
        .denied = snapshot.global.counters.denied,
        .host_count = @as(u16, snapshot.host_count),
        .vlan_count = @as(u16, snapshot.vlan_count),
        .revision = snapshot.revision,
        .history_available = snapshot.history.available,
        .history_count = snapshot.history.count,
    };
}

pub const TraceDecision = struct {
    outcome: DecisionOutcome = .blocked,
    revision: u64 = 0,
    had_rule: bool = false,
    redacted: bool = true,
};

/// Trace-safe projection: strips domains, host keys, client/vlan linkage,
/// rule IDs, scopes, sources, and timestamps.
pub fn redactDecisionForTrace(record: *const DecisionRecord) TraceDecision {
    return .{
        .outcome = record.outcome,
        .revision = record.revision,
        .had_rule = record.rule_id != 0,
    };
}
