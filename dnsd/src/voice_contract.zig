//! Typed voice-policy proposal and readback boundary for dnsd.
//!
//! The production `voiced` speech recognizer and the live `homed` capability
//! registry/Unix socket are not present in this work stream. This module
//! supplies the pure contract boundary plus deterministic fixture peers. It is
//! not a live voiced/homed integration and performs no physical writes,
//! sockets, storage, network calls, or ASR/NLU inference.
//!
//! Boundary invariants:
//! - DNS reads, DNS policy writes and administrative maintenance are separate
//!   explicit permissions, independent of any light-control permission.
//! - A wake word grants no authority. An authenticated session, actor and
//!   endpoint are required for every operation.
//! - Ambiguous names/devices, incomplete domains, public-suffix-wide
//!   exceptions and malformed IDNA fail closed without guessing.
//! - Broad, permanent, wildcard/subtree and global changes require explicit
//!   confirmation bound to actor, endpoint, action, scope, duration, current
//!   revision and a short expiry.
//! - A mutation succeeds only after committed state is read back and verified;
//!   a socket acknowledgement alone is never success. Client DNS caches and
//!   existing connections can outlive a policy change.
//! - Shadow mode is the default and never mutates state.

const std = @import("std");
pub const types = @import("types");
pub const stats = @import("stats");
pub const home_bridge = @import("home_bridge");

pub const max_hosts: usize = 16;
pub const max_rules: usize = 32;
pub const max_pauses: usize = 8;
pub const max_pending_confirmations: usize = 16;
pub const max_processed_ops: usize = 64;
pub const max_rankings: usize = 16;
pub const max_history_response: usize = 16;
pub const max_view_vlans: usize = 8;
pub const max_utterance_len: usize = 512;
pub const max_duration_ms: u64 = 7 * 24 * 60 * 60 * 1000;
pub const default_confirmation_ttl_ms: u64 = 30 * 1000;
pub const max_confirmation_ttl_ms: u64 = 5 * 60 * 1000;
pub const wake_word_grants_no_authority: bool = true;

pub const client_cache_notice_text =
    "Client DNS caches and existing connections can outlive this policy change; " ++
    "flush client caches or reconnect to apply the change immediately.";
pub const explain_causation_note =
    "This is an observed DNS policy decision with its rule, source, scope, revision and time. " ++
    "It does not prove that an unrelated application failure was caused by that DNS decision.";

pub const Now = struct {
    boottime_ms: types.ClockMs = 0,
    wall_ms: stats.WallMs = 0,
};

pub const Authority = struct {
    authenticated_peer: bool = false,
    actor_id: u64 = 0,
    endpoint_id: u64 = 0,
    session_id: u64 = 0,
    wake_word_only: bool = false,
    dns_read: bool = false,
    dns_policy_write: bool = false,
    dns_admin_maintenance: bool = false,
};

pub const PermissionKind = enum { read, policy_write, admin_maintenance };

pub const Reason = enum {
    none,
    wake_word_no_authority,
    unauthenticated_peer,
    missing_session,
    permission_denied_dns_read,
    permission_denied_dns_policy,
    permission_denied_admin_maintenance,
    shadow_mode,
    invalid_operation_id,
    invalid_scope,
    invalid_duration,
    invalid_rule_id,
    invalid_resume,
    incomplete_domain,
    ambiguous_utterance,
    unrecognized_utterance,
    missing_duration,
    invalid_domain,
    malformed_idna,
    wildcard_requires_confirmation,
    public_suffix_wide,
    ambiguous_device,
    device_not_found,
    host_unavailable,
    quoted_or_background_speech,
    negated_instruction,
    stale_revision,
    confirmation_table_full,
    confirmation_unknown,
    confirmation_expired,
    confirmation_binding_mismatch,
    history_disabled,
    history_expired,
    no_decision_evidence,
    readback_unavailable,
    readback_mismatch,
    ack_only_no_commit,
    commit_not_confirmed,
    ack_stale,
    ack_conflict,
    ack_denied,
    ack_invalid,
};

pub const ResultStatus = enum {
    ok,
    confirmation_required,
    clarification_required,
    rejected,
    permission_denied,
    stale,
    conflict,
    unavailable,
    failed,
    shadowed,
    readback_mismatch,
};

// ---------------------------------------------------------------------------
// Typed operations

pub const ScopeSpec = union(enum) {
    global,
    vlan: types.ViewId,
    group: u32,
    // The shared core Scope uses a u32 device ID; larger registry IDs are
    // rejected rather than truncated or guessed.
    device_id: u64,
    device_name: []const u8,
};

pub const TargetSpec = union(enum) {
    device_id: u64,
    device_name: []const u8,
};

pub const HostStatsRequest = struct {
    target: TargetSpec,
};

pub const RankingsRequest = struct {
    metric: stats.HostMetric = .blocked,
    limit: u8 = 5,
};

pub const HistoryRequest = struct {
    limit: u8 = 10,
    only_blocked: bool = false,
    host_id: ?u64 = null,
};

pub const ExplainRequest = struct {
    host_id: ?u64 = null,
    domain: ?[]const u8 = null,
    decision_sequence: ?u64 = null,
    rule_id: ?u64 = null,
};

pub const PauseRequest = struct {
    scope: ScopeSpec = .global,
    duration_ms: ?u64 = null,
    expected_revision: ?u64 = null,
    op_id: u64 = 0,
};

pub const ResumeRequest = struct {
    pause_id: ?u64 = null,
    scope: ?ScopeSpec = null,
    expected_revision: ?u64 = null,
    op_id: u64 = 0,
};

pub const RuleRequest = struct {
    domain: []const u8,
    scope: ScopeSpec = .global,
    duration_ms: ?u64 = null,
    persistent: bool = false,
    wildcard: bool = false,
    expected_revision: ?u64 = null,
    op_id: u64 = 0,
};

pub const RemoveRuleRequest = struct {
    rule_id: u64 = 0,
    expected_revision: ?u64 = null,
    op_id: u64 = 0,
};

pub const MaintenanceRequest = struct {
    expected_revision: ?u64 = null,
    op_id: u64 = 0,
};

pub const VoiceRequest = union(enum) {
    status,
    summary,
    host_stats: HostStatsRequest,
    rankings: RankingsRequest,
    recent_history: HistoryRequest,
    explain: ExplainRequest,
    pause: PauseRequest,
    @"resume": ResumeRequest,
    allow: RuleRequest,
    deny: RuleRequest,
    remove_rule: RemoveRuleRequest,
    flush_cache: MaintenanceRequest,
    refresh_lists: MaintenanceRequest,
};

pub const ActionKind = enum {
    pause,
    @"resume",
    allow_exact,
    deny_exact,
    remove_rule,
    flush_cache,
    refresh_lists,
};

// ---------------------------------------------------------------------------
// Domain normalization and public-suffix/IDNA rejection

pub const DomainIssue = enum {
    none,
    empty,
    incomplete,
    ambiguous,
    invalid_characters,
    malformed_idna,
    wildcard,
    public_suffix_wide,
    too_long,
};

pub const DomainCheck = struct {
    issue: DomainIssue = .none,
    domain: types.BoundedDomain = .{},
    subtree: bool = false,
};

fn decodePunyDigit(c: u8) ?u64 {
    if (c >= 'a' and c <= 'z') return @as(u64, c - 'a');
    if (c >= '0' and c <= '9') return @as(u64, c - '0' + 26);
    return null;
}

fn adaptBias(delta_in: u64, num_points: u64, first: bool) u64 {
    var delta = if (first) delta_in / 700 else delta_in / 2;
    if (num_points == 0) return std.math.maxInt(u32);
    delta += delta / num_points;
    var k: u64 = 0;
    while (delta > 455) {
        delta /= 35;
        k += 36;
        if (k > 1_000_000) return std.math.maxInt(u32);
    }
    return k + (36 * delta) / (delta + 38);
}

/// Conservative RFC 3492 punycode validation. Raw non-ASCII U-labels are
/// rejected by the caller; an A-label must decode to at least one non-basic
/// code point and remain within Unicode scalar/label bounds.
fn validPunycodeLabel(label: []const u8) bool {
    if (label.len <= 4 or label.len > 63) return false;
    if (!std.mem.startsWith(u8, label, "xn--")) return false;
    const payload = label[4..];
    if (payload.len == 0) return false;

    var last_hyphen: ?usize = null;
    for (payload, 0..) |c, i| {
        if (c == '-') last_hyphen = i;
    }

    var input_pos: usize = 0;
    var output_len: u64 = 0;
    if (last_hyphen) |pos| {
        for (payload[0..pos]) |c| {
            if (c >= 0x80) return false;
            if (c != '-' and !((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9'))) return false;
            output_len += 1;
            if (output_len > 63) return false;
        }
        input_pos = pos + 1;
    }

    var n: u64 = 128;
    var i: u64 = 0;
    var bias: u64 = 72;
    var saw_non_basic = false;
    while (input_pos < payload.len) {
        const old_i = i;
        var w: u64 = 1;
        var k: u64 = 36;
        while (true) {
            if (input_pos >= payload.len) return false;
            const digit = decodePunyDigit(payload[input_pos]) orelse return false;
            input_pos += 1;
            if (i > std.math.maxInt(u32)) return false;
            if (digit > (std.math.maxInt(u32) - i) / w) return false;
            i += digit * w;
            const t: u64 = if (k <= bias) 1 else if (k >= bias + 26) 26 else k - bias;
            if (digit < t) break;
            const factor = 36 - t;
            if (w > std.math.maxInt(u32) / factor) return false;
            w *= factor;
            k += 36;
            if (k > 1_000_000) return false;
        }
        const denominator = output_len + 1;
        if (denominator == 0) return false;
        bias = adaptBias(i - old_i, denominator, old_i == 0);
        if (bias == std.math.maxInt(u32)) return false;
        if (i / denominator > 0x10FFFF) return false;
        n += i / denominator;
        i %= denominator;
        if (n > 0x10FFFF or (n >= 0xD800 and n <= 0xDFFF)) return false;
        if (n >= 0x80) saw_non_basic = true;
        output_len += 1;
        if (output_len > 63) return false;
        i += 1;
        if (i > output_len) return false;
    }
    return output_len != 0 and saw_non_basic;
}

fn knownSingleLabelSuffix(label: []const u8) bool {
    const suffixes = [_][]const u8{
        "com",  "net", "org", "edu", "gov", "mil", "int", "io", "co",   "uk",
        "fr",   "de",  "ca",  "au",  "jp",  "cn",  "br",  "in", "arpa", "local",
        "home",
    };
    for (suffixes) |suffix| {
        if (std.mem.eql(u8, label, suffix)) return true;
    }
    return false;
}

fn knownMultiLabelSuffix(body: []const u8) bool {
    const suffixes = [_][]const u8{
        "co.uk",  "org.uk",  "ac.uk",   "gov.uk", "me.uk",     "net.uk",       "sch.uk",
        "ltd.uk", "plc.uk",  "com.au",  "net.au", "org.au",    "edu.au",       "gov.au",
        "asn.au", "co.nz",   "net.nz",  "org.nz", "govt.nz",   "co.jp",        "ne.jp",
        "or.jp",  "ac.jp",   "go.jp",   "com.br", "net.br",    "org.br",       "gov.br",
        "com.cn", "net.cn",  "org.cn",  "gov.cn", "co.in",     "net.in",       "org.in",
        "com.fr", "gouv.fr", "asso.fr", "nom.fr", "home.arpa", "in-addr.arpa", "ip6.arpa",
    };
    for (suffixes) |suffix| {
        if (std.mem.eql(u8, body, suffix)) return true;
    }
    return false;
}

/// Normalize an exact domain into BoundedDomain. `allow_wildcard` is an
/// explicit typed wildcard/subtree intent; a raw `*` without that intent is
/// rejected rather than guessed. Bare/incomplete names and public-suffix-wide
/// exceptions are distinguished so the caller can ask for clarification or
/// reject the proposal without a write.
pub fn canonicalizeDomain(raw: []const u8, allow_wildcard: bool) DomainCheck {
    var result = DomainCheck{};
    if (raw.len == 0) {
        result.issue = .empty;
        return result;
    }
    if (raw.len > types.max_wire_name) {
        result.issue = .too_long;
        return result;
    }

    var body = raw;
    if (body.len > 0 and body[body.len - 1] == '.') body = body[0 .. body.len - 1];
    if (body.len == 0) {
        result.issue = .empty;
        return result;
    }

    if (std.mem.startsWith(u8, body, "*.")) {
        if (!allow_wildcard) {
            result.issue = .wildcard;
            return result;
        }
        result.subtree = true;
        body = body[2..];
    } else if (allow_wildcard) {
        result.subtree = true;
    }
    if (body.len == 0) {
        result.issue = .incomplete;
        return result;
    }
    if (body[0] == '.') {
        result.issue = .ambiguous;
        return result;
    }

    var lower: [types.max_wire_name]u8 = @splat(0);
    var out_len: usize = 0;
    var label_count: usize = 0;
    var label_len: usize = 0;
    var index: usize = 0;
    while (index < body.len) : (index += 1) {
        const c = body[index];
        if (c == '.') {
            if (label_len == 0) {
                result.issue = .ambiguous;
                return result;
            }
            const label_start = index - label_len;
            const label = body[label_start..index];
            if (!validLabel(label)) {
                result.issue = if (std.mem.startsWith(u8, label, "xn--") or hasNonAscii(label))
                    .malformed_idna
                else
                    .invalid_characters;
                return result;
            }
            if (out_len >= lower.len - 1) {
                result.issue = .too_long;
                return result;
            }
            var label_index: usize = 0;
            while (label_index < label.len) : (label_index += 1) {
                lower[out_len + label_index] = std.ascii.toLower(label[label_index]);
            }
            out_len += label.len;
            lower[out_len] = '.';
            out_len += 1;
            label_count += 1;
            label_len = 0;
            continue;
        }
        if (c == '*' or c == '_' or c <= 0x20 or c == 0x7f) {
            result.issue = .invalid_characters;
            return result;
        }
        label_len += 1;
        if (label_len > types.max_label) {
            result.issue = .too_long;
            return result;
        }
    }
    if (label_len == 0) {
        result.issue = .ambiguous;
        return result;
    }
    const last_start = body.len - label_len;
    const last_label = body[last_start..];
    if (!validLabel(last_label)) {
        result.issue = if (std.mem.startsWith(u8, last_label, "xn--") or hasNonAscii(last_label))
            .malformed_idna
        else
            .invalid_characters;
        return result;
    }
    if (out_len + last_label.len + 1 > lower.len) {
        result.issue = .too_long;
        return result;
    }
    var last_index: usize = 0;
    while (last_index < last_label.len) : (last_index += 1) {
        lower[out_len + last_index] = std.ascii.toLower(last_label[last_index]);
    }
    out_len += last_label.len;
    lower[out_len] = '.';
    out_len += 1;
    label_count += 1;

    if (label_count == 1) {
        if (knownSingleLabelSuffix(lower[0 .. out_len - 1])) {
            result.issue = .public_suffix_wide;
        } else {
            result.issue = .incomplete;
        }
        return result;
    }
    if (knownMultiLabelSuffix(lower[0 .. out_len - 1])) {
        result.issue = .public_suffix_wide;
        return result;
    }

    result.domain = types.BoundedDomain.initCanonical(lower[0..out_len]) catch {
        result.issue = .invalid_characters;
        return result;
    };
    return result;
}

fn hasNonAscii(label: []const u8) bool {
    for (label) |c| {
        if (c >= 0x80) return true;
    }
    return false;
}

fn validLabel(label: []const u8) bool {
    if (label.len == 0 or label.len > types.max_label) return false;
    if (label[0] == '-' or label[label.len - 1] == '-') return false;
    for (label) |c| {
        if (c >= 0x80) return false;
        if (!((c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or c == '-')) return false;
    }
    if (std.mem.startsWith(u8, label, "xn--")) return validPunycodeLabel(label);
    if (label.len >= 4 and label[2] == '-' and label[3] == '-') return false;
    return true;
}

// ---------------------------------------------------------------------------
// Typed home adapter and bounded read model

pub const RuleCommand = struct {
    scope: types.Scope = .{},
    domain: types.BoundedDomain = .{},
    duration_ms: ?u64 = null,
    persistent: bool = false,
    subtree: bool = false,
};

pub const Command = union(enum) {
    pause: struct { scope: types.Scope, duration_ms: u64 },
    @"resume": struct { pause_id: ?u64, scope: ?types.Scope },
    allow: RuleCommand,
    deny: RuleCommand,
    remove_rule: struct { rule_id: u64 },
    flush_cache,
    refresh_lists,
};

pub const CommandMeta = struct {
    op_id: u64 = 0,
    expected_revision: u64 = 0,
};

pub const SubmitAck = struct {
    ack_status: types.ResponseStatus = .ok,
    ack_only: bool = false,
};

pub const HomeHost = struct {
    registry_id: u64 = 0,
    display_hint: home_bridge.DisplayHint = .{},
    vlan: types.ViewId = types.view_unknown,
    group_id: u32 = 0,
    visible: bool = true,
    counters: stats.CounterSnapshot = .{},
    paused: bool = false,
    pause_deadline_ms: ?u64 = null,
    status: home_bridge.CapabilityStatus = .available,
    health: home_bridge.HealthStatus = .healthy,
    latency_ms: ?u32 = null,
    revision: u64 = 0,
};

pub const HomeRule = struct {
    id: u64 = 0,
    scope: types.Scope = .{},
    source: types.RuleSource = .global_manual,
    action: types.RuleAction = .deny,
    domain: types.BoundedDomain = .{},
    subtree: bool = false,
    persistent: bool = false,
    expires_boottime_ms: ?u64 = null,
    revision: u64 = 0,
};

pub const HomePause = struct {
    id: u64 = 0,
    scope: types.Scope = .{},
    deadline_boottime_ms: u64 = 0,
    revision: u64 = 0,
};

pub const VlanCounters = struct {
    vlan: types.ViewId = types.view_unknown,
    counters: stats.CounterSnapshot = .{},
};

pub const HomeView = struct {
    revision: u64 = 0,
    wall_ms: stats.WallMs = 0,
    boottime_ms: types.ClockMs = 0,
    timezone: stats.TimeZone = .europe_paris,
    stale: bool = false,
    global: stats.CounterSnapshot = .{},
    vlan_count: u8 = 0,
    vlans: [max_view_vlans]VlanCounters = @splat(.{}),
    host_count: u8 = 0,
    hosts: [max_hosts]HomeHost = @splat(.{}),
    pause_count: u8 = 0,
    pauses: [max_pauses]HomePause = @splat(.{}),
    rule_count: u8 = 0,
    rules: [max_rules]HomeRule = @splat(.{}),
    history_status: home_bridge.HistoryStatus = .ok,
    history_retention_ms: u64 = home_bridge.default_history_retention_ms,
    history_capacity: usize = 0,
    decision_count: u8 = 0,
    decisions: [max_history_response]home_bridge.DecisionRecord = @splat(.{}),
    cache_generation: u64 = 0,
    list_generation: u64 = 0,
    health: home_bridge.HealthStatus = .healthy,
    latency_ms: ?u32 = null,

    pub fn findHostById(self: *const HomeView, registry_id: u64) ?*const HomeHost {
        var i: usize = 0;
        while (i < @as(usize, self.host_count)) : (i += 1) {
            if (self.hosts[i].registry_id == registry_id) return &self.hosts[i];
        }
        return null;
    }

    pub fn activePauseCount(self: *const HomeView, now_boottime_ms: u64) usize {
        var count: usize = 0;
        var i: usize = 0;
        while (i < @as(usize, self.pause_count)) : (i += 1) {
            if (now_boottime_ms < self.pauses[i].deadline_boottime_ms) count += 1;
        }
        return count;
    }

    pub fn activeExceptionCount(self: *const HomeView, now_boottime_ms: u64) usize {
        var count: usize = 0;
        var i: usize = 0;
        while (i < @as(usize, self.rule_count)) : (i += 1) {
            if (self.rules[i].expires_boottime_ms) |deadline| {
                if (now_boottime_ms < deadline) count += 1;
            }
        }
        return count;
    }

    pub fn findRuleById(self: *const HomeView, id: u64) ?*const HomeRule {
        var i: usize = 0;
        while (i < @as(usize, self.rule_count)) : (i += 1) {
            if (self.rules[i].id == id) return &self.rules[i];
        }
        return null;
    }

    pub fn findActiveRule(
        self: *const HomeView,
        scope: types.Scope,
        domain: *const types.BoundedDomain,
        action: types.RuleAction,
        subtree: bool,
        now_boottime_ms: u64,
    ) ?*const HomeRule {
        var i: usize = 0;
        while (i < @as(usize, self.rule_count)) : (i += 1) {
            const rule = &self.rules[i];
            if (rule.expires_boottime_ms) |deadline| {
                if (now_boottime_ms >= deadline) continue;
            }
            if (!types.Scope.eql(rule.scope, scope)) continue;
            if (rule.action != action or rule.subtree != subtree) continue;
            if (!rule.domain.eql(domain)) continue;
            return rule;
        }
        return null;
    }

    pub fn findPause(
        self: *const HomeView,
        scope: types.Scope,
        now_boottime_ms: u64,
    ) ?*const HomePause {
        var i: usize = 0;
        while (i < @as(usize, self.pause_count)) : (i += 1) {
            const pause = &self.pauses[i];
            if (now_boottime_ms >= pause.deadline_boottime_ms) continue;
            if (types.Scope.eql(pause.scope, scope)) return pause;
        }
        return null;
    }

    pub fn effectiveAction(
        self: *const HomeView,
        host_id: u64,
        vlan: types.ViewId,
        domain: *const types.BoundedDomain,
        now_boottime_ms: u64,
    ) types.RuleAction {
        return self.effectiveActionInternal(host_id, vlan, 0, domain, now_boottime_ms);
    }

    pub fn effectiveActionForHost(
        self: *const HomeView,
        host: *const HomeHost,
        domain: *const types.BoundedDomain,
        now_boottime_ms: u64,
    ) types.RuleAction {
        return self.effectiveActionInternal(host.registry_id, host.vlan, host.group_id, domain, now_boottime_ms);
    }

    fn effectiveActionInternal(
        self: *const HomeView,
        host_id: u64,
        vlan: types.ViewId,
        group_id: u32,
        domain: *const types.BoundedDomain,
        now_boottime_ms: u64,
    ) types.RuleAction {
        var found = false;
        var best_rank: u8 = 0;
        var best_labels: u16 = 0;
        var best_exact = false;
        var best_action: types.RuleAction = .allow;
        var i: usize = 0;
        while (i < @as(usize, self.rule_count)) : (i += 1) {
            const rule = &self.rules[i];
            if (rule.expires_boottime_ms) |deadline| {
                if (now_boottime_ms >= deadline) continue;
            }
            const scope_matches = switch (rule.scope.kind) {
                .global => true,
                .vlan => @as(u32, vlan) == rule.scope.id,
                .device => host_id <= std.math.maxInt(u32) and @as(u32, @intCast(host_id)) == rule.scope.id,
                .group => group_id != 0 and group_id == rule.scope.id,
            };
            if (!scope_matches) continue;
            if (!domainMatches(&rule.domain, rule.subtree, domain)) continue;
            const rank = sourceRank(rule.source);
            const labels = labelCount(&rule.domain);
            const exact = !rule.subtree;
            const better = !found or
                (rank > best_rank) or
                (rank == best_rank and labels > best_labels) or
                (rank == best_rank and labels == best_labels and exact and !best_exact) or
                (rank == best_rank and labels == best_labels and exact == best_exact and rule.action == .deny and best_action == .allow);
            if (better) {
                found = true;
                best_rank = rank;
                best_labels = labels;
                best_exact = exact;
                best_action = rule.action;
            }
        }
        return best_action;
    }
};

fn sourceRank(source: types.RuleSource) u8 {
    return switch (source) {
        .device => 4,
        .group => 3,
        .vlan => 2,
        .global_manual => 1,
        .subscription => 0,
    };
}

fn labelCount(domain: *const types.BoundedDomain) u16 {
    var count: u16 = 0;
    for (domain.slice()) |c| {
        if (c == '.') count += 1;
    }
    return count;
}

fn domainMatches(rule_domain: *const types.BoundedDomain, subtree: bool, query: *const types.BoundedDomain) bool {
    if (!subtree) return rule_domain.eql(query);
    const rule = rule_domain.slice();
    const name = query.slice();
    if (rule.len > name.len) return false;
    if (!std.mem.endsWith(u8, name, rule)) return false;
    if (name.len == rule.len) return true;
    return name[name.len - rule.len - 1] == '.';
}

pub const HomeAdapter = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        submit: *const fn (ctx: *anyopaque, command: Command, meta: CommandMeta, now: Now) SubmitAck,
        read_view: *const fn (ctx: *anyopaque, now: Now, out: *HomeView) void,
    };

    pub fn submit(self: HomeAdapter, command: Command, meta: CommandMeta, now: Now) SubmitAck {
        return self.vtable.submit(self.ctx, command, meta, now);
    }

    pub fn readView(self: HomeAdapter, now: Now, out: *HomeView) void {
        self.vtable.read_view(self.ctx, now, out);
    }
};

// ---------------------------------------------------------------------------
// Bounded deterministic home fixture (contract fixture, not live homed)

const FixtureHost = struct {
    registry_id: u64 = 0,
    display_hint: home_bridge.DisplayHint = .{},
    vlan: types.ViewId = types.view_unknown,
    group_id: u32 = 0,
    visible: bool = true,
    counters: stats.Counter = .{},
    day_start_ms: stats.WallMs = std.math.minInt(stats.WallMs),
};

const ProcessedOp = struct {
    op_id: u64 = 0,
    command_hash: u64 = 0,
    ack_status: types.ResponseStatus = .ok,
};

pub const FixtureHomePeer = struct {
    revision: u64 = 0,
    hosts: [max_hosts]FixtureHost = @splat(.{}),
    host_count: usize = 0,
    rules: [max_rules]HomeRule = @splat(.{}),
    rule_count: usize = 0,
    pauses: [max_pauses]HomePause = @splat(.{}),
    pause_count: usize = 0,
    next_rule_id: u64 = 1,
    next_pause_id: u64 = 1,
    history: home_bridge.DecisionRing = .{},
    timezone: stats.TimeZone = .europe_paris,
    cache_generation: u64 = 0,
    list_generation: u64 = 0,
    health: home_bridge.HealthStatus = .healthy,
    latency_ms: ?u32 = null,
    inject_stale_readback: bool = false,
    inject_ack_only_ok: bool = false,
    inject_lost_ack_after_commit: bool = false,
    processed: [max_processed_ops]ProcessedOp = @splat(.{}),
    processed_count: usize = 0,
    processed_evictions: u64 = 0,

    pub fn init() FixtureHomePeer {
        return .{};
    }

    pub fn addHost(self: *FixtureHomePeer, registry_id: u64, display_name: []const u8, vlan: types.ViewId) !void {
        if (registry_id == 0) return error.InvalidHost;
        if (self.host_count >= self.hosts.len) return error.HostTableFull;
        const sanitized = home_bridge.sanitizeDisplayHint(display_name, .hostname);
        self.hosts[self.host_count] = .{
            .registry_id = registry_id,
            .display_hint = sanitized.hint,
            .vlan = vlan,
        };
        self.host_count += 1;
    }

    pub fn setHostVisible(self: *FixtureHomePeer, registry_id: u64, visible: bool) !void {
        for (self.hosts[0..self.host_count]) |*host| {
            if (host.registry_id == registry_id) {
                host.visible = visible;
                return;
            }
        }
        return error.UnknownHost;
    }

    pub fn setHostGroup(self: *FixtureHomePeer, registry_id: u64, group_id: u32) !void {
        for (self.hosts[0..self.host_count]) |*host| {
            if (host.registry_id == registry_id) {
                host.group_id = group_id;
                return;
            }
        }
        return error.UnknownHost;
    }

    fn rollHostDay(self: *const FixtureHomePeer, host: *FixtureHost, wall_ms: stats.WallMs) void {
        const day_start = stats.dayWindow(wall_ms, self.timezone).start_ms;
        if (host.day_start_ms != day_start) {
            host.day_start_ms = day_start;
            host.counters = .{};
        }
    }

    pub fn recordOutcome(self: *FixtureHomePeer, registry_id: u64, outcome: types.Outcome, wall_ms: stats.WallMs) !void {
        for (self.hosts[0..self.host_count]) |*host| {
            if (host.registry_id == registry_id) {
                self.rollHostDay(host, wall_ms);
                host.counters.addOutcome(outcome);
                return;
            }
        }
        return error.UnknownHost;
    }

    pub fn recordDecision(self: *FixtureHomePeer, input: home_bridge.DecisionInput) bool {
        return self.history.recordDecision(input) != null;
    }

    pub fn configureHistory(self: *FixtureHomePeer, enabled: bool, retention_ms: u64) !void {
        try self.history.configure(enabled, retention_ms);
    }

    fn removeRuleAt(self: *FixtureHomePeer, index: usize) void {
        var i = index;
        while (i + 1 < self.rule_count) : (i += 1) self.rules[i] = self.rules[i + 1];
        self.rule_count -= 1;
    }

    fn removePauseAt(self: *FixtureHomePeer, index: usize) void {
        var i = index;
        while (i + 1 < self.pause_count) : (i += 1) self.pauses[i] = self.pauses[i + 1];
        self.pause_count -= 1;
    }

    fn cleanup(self: *FixtureHomePeer, now: Now) void {
        var i: usize = 0;
        while (i < self.rule_count) {
            const rule = self.rules[i];
            if (rule.expires_boottime_ms) |deadline| {
                if (now.boottime_ms >= deadline) {
                    self.removeRuleAt(i);
                    continue;
                }
            }
            i += 1;
        }
        i = 0;
        while (i < self.pause_count) {
            if (now.boottime_ms >= self.pauses[i].deadline_boottime_ms) {
                self.removePauseAt(i);
                continue;
            }
            i += 1;
        }
    }

    fn findProcessed(self: *FixtureHomePeer, op_id: u64) ?*ProcessedOp {
        var i: usize = 0;
        while (i < self.processed_count) : (i += 1) {
            if (self.processed[i].op_id == op_id) return &self.processed[i];
        }
        return null;
    }

    fn rememberProcessed(self: *FixtureHomePeer, op_id: u64, command_hash: u64, ack_status: types.ResponseStatus) void {
        if (self.processed_count >= self.processed.len) {
            var i: usize = 0;
            while (i + 1 < self.processed.len) : (i += 1) self.processed[i] = self.processed[i + 1];
            self.processed_count = self.processed.len - 1;
            self.processed_evictions += 1;
        }
        self.processed[self.processed_count] = .{
            .op_id = op_id,
            .command_hash = command_hash,
            .ack_status = ack_status,
        };
        self.processed_count += 1;
    }

    fn bumpRevision(self: *FixtureHomePeer) void {
        self.revision +|= 1;
    }

    fn applyCommand(self: *FixtureHomePeer, command: Command, now: Now) types.ResponseStatus {
        switch (command) {
            .pause => |pause| {
                if (pause.duration_ms == 0 or pause.duration_ms > max_duration_ms) return .invalid;
                if (self.pause_count >= self.pauses.len) return .queue_full;
                const deadline = now.boottime_ms +% pause.duration_ms;
                if (deadline < now.boottime_ms) return .invalid;
                const id = self.next_pause_id;
                if (id == 0) return .invalid;
                self.next_pause_id +|= 1;
                self.pauses[self.pause_count] = .{
                    .id = id,
                    .scope = pause.scope,
                    .deadline_boottime_ms = deadline,
                    .revision = self.revision + 1,
                };
                self.pause_count += 1;
                self.bumpRevision();
                return .ok;
            },
            .@"resume" => |resume_req| {
                var removed: usize = 0;
                var i: usize = 0;
                while (i < self.pause_count) {
                    const pause = self.pauses[i];
                    const matches = if (resume_req.pause_id) |id|
                        pause.id == id
                    else if (resume_req.scope) |scope|
                        types.Scope.eql(pause.scope, scope)
                    else
                        false;
                    if (matches) {
                        self.removePauseAt(i);
                        removed += 1;
                        continue;
                    }
                    i += 1;
                }
                if (removed != 0) self.bumpRevision();
                return .ok;
            },
            .allow, .deny => |rule| {
                if (self.rule_count >= self.rules.len) return .queue_full;
                if (!rule.persistent and (rule.duration_ms == null or rule.duration_ms.? == 0)) return .invalid;
                if (rule.duration_ms) |duration| {
                    if (duration > max_duration_ms) return .invalid;
                }
                var i: usize = 0;
                while (i < self.rule_count) : (i += 1) {
                    const existing = self.rules[i];
                    if (existing.expires_boottime_ms) |deadline| {
                        if (now.boottime_ms >= deadline) continue;
                    }
                    if (types.Scope.eql(existing.scope, rule.scope) and
                        existing.subtree == rule.subtree and existing.domain.eql(&rule.domain)) return .conflict;
                }
                const action: types.RuleAction = switch (command) {
                    .allow => .allow,
                    .deny => .deny,
                    else => unreachable,
                };
                const expires: ?u64 = if (rule.persistent)
                    null
                else blk: {
                    const deadline = now.boottime_ms +% rule.duration_ms.?;
                    if (deadline < now.boottime_ms) return .invalid;
                    break :blk deadline;
                };
                const id = self.next_rule_id;
                if (id == 0) return .invalid;
                self.next_rule_id +|= 1;
                self.rules[self.rule_count] = .{
                    .id = id,
                    .scope = rule.scope,
                    .source = switch (rule.scope.kind) {
                        .device => .device,
                        .group => .group,
                        .vlan => .vlan,
                        .global => .global_manual,
                    },
                    .action = action,
                    .domain = rule.domain,
                    .subtree = rule.subtree,
                    .persistent = rule.persistent,
                    .expires_boottime_ms = expires,
                    .revision = self.revision + 1,
                };
                self.rule_count += 1;
                self.bumpRevision();
                return .ok;
            },
            .remove_rule => |remove| {
                if (remove.rule_id == 0) return .invalid;
                var i: usize = 0;
                while (i < self.rule_count) : (i += 1) {
                    if (self.rules[i].id == remove.rule_id) {
                        self.removeRuleAt(i);
                        self.bumpRevision();
                        return .ok;
                    }
                }
                return .ok;
            },
            .flush_cache => {
                self.cache_generation +|= 1;
                self.bumpRevision();
                return .ok;
            },
            .refresh_lists => {
                self.list_generation +|= 1;
                self.bumpRevision();
                return .ok;
            },
        }
    }

    pub fn submitCommand(self: *FixtureHomePeer, command: Command, meta: CommandMeta, now: Now) SubmitAck {
        self.cleanup(now);
        if (meta.op_id == 0) return .{ .ack_status = .invalid };
        const command_hash = hashCommand(command);
        if (self.findProcessed(meta.op_id)) |entry| {
            if (entry.command_hash != command_hash) return .{ .ack_status = .conflict };
            return .{ .ack_status = entry.ack_status };
        }
        if (meta.expected_revision != self.revision) return .{ .ack_status = .stale };
        if (self.inject_ack_only_ok) return .{ .ack_status = .ok, .ack_only = true };

        const status = self.applyCommand(command, now);
        self.rememberProcessed(meta.op_id, command_hash, status);
        if (status == .ok and self.inject_lost_ack_after_commit) {
            return .{ .ack_status = .unavailable };
        }
        return .{ .ack_status = status };
    }

    pub fn readView(self: *FixtureHomePeer, now: Now, out: *HomeView) void {
        self.cleanup(now);
        out.* = .{};
        out.revision = self.revision;
        out.wall_ms = now.wall_ms;
        out.boottime_ms = now.boottime_ms;
        out.timezone = self.timezone;
        out.stale = self.inject_stale_readback;
        out.cache_generation = self.cache_generation;
        out.list_generation = self.list_generation;
        out.health = self.health;
        out.latency_ms = self.latency_ms;

        var global_counter = stats.Counter{};
        const VlanAccumulator = struct {
            vlan: types.ViewId = types.view_unknown,
            counter: stats.Counter = .{},
        };
        var vlan_accum: [max_view_vlans]VlanAccumulator = @splat(.{});
        var vlan_accum_count: usize = 0;

        var i: usize = 0;
        while (i < self.host_count and i < out.hosts.len) : (i += 1) {
            const host = &self.hosts[i];
            self.rollHostDay(host, now.wall_ms);
            const host_snapshot = host.counters.toSnapshot();
            global_counter.merge(host.counters);
            var vlan_index: ?usize = null;
            var j: usize = 0;
            while (j < vlan_accum_count) : (j += 1) {
                if (vlan_accum[j].vlan == host.vlan) {
                    vlan_index = j;
                    break;
                }
            }
            if (vlan_index == null and vlan_accum_count < vlan_accum.len) {
                vlan_index = vlan_accum_count;
                vlan_accum[vlan_accum_count].vlan = host.vlan;
                vlan_accum_count += 1;
            }
            if (vlan_index) |index| vlan_accum[index].counter.merge(host.counters);

            const pause = self.pauseForHost(host, now.boottime_ms);
            out.hosts[i] = .{
                .registry_id = host.registry_id,
                .display_hint = host.display_hint,
                .vlan = host.vlan,
                .group_id = host.group_id,
                .visible = host.visible,
                .counters = host_snapshot,
                .paused = pause != null,
                .pause_deadline_ms = if (pause) |p| p.deadline_boottime_ms else null,
                .status = if (pause != null) .paused else .available,
                .health = self.health,
                .latency_ms = self.latency_ms,
                .revision = self.revision,
            };
        }
        out.host_count = @intCast(@min(self.host_count, out.hosts.len));
        out.global = global_counter.toSnapshot();
        i = 0;
        while (i < vlan_accum_count and i < out.vlans.len) : (i += 1) {
            out.vlans[i] = .{
                .vlan = vlan_accum[i].vlan,
                .counters = vlan_accum[i].counter.toSnapshot(),
            };
        }
        out.vlan_count = @intCast(@min(vlan_accum_count, out.vlans.len));

        i = 0;
        while (i < self.pause_count and i < out.pauses.len) : (i += 1) {
            out.pauses[i] = self.pauses[i];
        }
        out.pause_count = @intCast(@min(self.pause_count, out.pauses.len));
        i = 0;
        while (i < self.rule_count and i < out.rules.len) : (i += 1) {
            out.rules[i] = self.rules[i];
        }
        out.rule_count = @intCast(@min(self.rule_count, out.rules.len));

        const history_result = self.history.copyRecent(
            .{ .limit = max_history_response },
            now.boottime_ms,
            out.decisions[0..],
        );
        out.history_status = history_result.status;
        out.history_retention_ms = self.history.retention_ms;
        out.history_capacity = self.history.capacity;
        out.decision_count = @intCast(history_result.written);
    }

    fn pauseForHost(self: *const FixtureHomePeer, host: *const FixtureHost, now_boottime_ms: u64) ?HomePause {
        var i: usize = 0;
        while (i < self.pause_count) : (i += 1) {
            const pause = self.pauses[i];
            if (now_boottime_ms >= pause.deadline_boottime_ms) continue;
            switch (pause.scope.kind) {
                .global => return pause,
                .vlan => if (@as(u32, host.vlan) == pause.scope.id) return pause,
                .device => if (host.registry_id <= std.math.maxInt(u32) and @as(u32, @intCast(host.registry_id)) == pause.scope.id) return pause,
                .group => if (host.group_id != 0 and host.group_id == pause.scope.id) return pause,
            }
        }
        return null;
    }

    pub fn adapter(self: *FixtureHomePeer) HomeAdapter {
        return .{ .ctx = @ptrCast(self), .vtable = &fixture_vtable };
    }

    const fixture_vtable = HomeAdapter.VTable{
        .submit = fixtureSubmit,
        .read_view = fixtureReadView,
    };

    fn fixtureSubmit(ctx: *anyopaque, command: Command, meta: CommandMeta, now: Now) SubmitAck {
        const self: *FixtureHomePeer = @ptrCast(@alignCast(ctx));
        return self.submitCommand(command, meta, now);
    }

    fn fixtureReadView(ctx: *anyopaque, now: Now, out: *HomeView) void {
        const self: *FixtureHomePeer = @ptrCast(@alignCast(ctx));
        self.readView(now, out);
    }
};

fn hashCommand(command: Command) u64 {
    var h: u64 = 14695981039346656037;
    hashByte(&h, switch (command) {
        .pause => 0,
        .@"resume" => 1,
        .allow => 2,
        .deny => 3,
        .remove_rule => 4,
        .flush_cache => 5,
        .refresh_lists => 6,
    });
    switch (command) {
        .pause => |pause| {
            hashScope(&h, pause.scope);
            hashU64(&h, pause.duration_ms);
        },
        .@"resume" => |resume_req| {
            hashOptionalU64(&h, resume_req.pause_id);
            if (resume_req.scope) |scope| {
                hashByte(&h, 1);
                hashScope(&h, scope);
            } else hashByte(&h, 0);
        },
        .allow, .deny => |rule| {
            hashScope(&h, rule.scope);
            hashText(&h, rule.domain.slice());
            hashOptionalU64(&h, rule.duration_ms);
            hashByte(&h, @intFromBool(rule.persistent));
            hashByte(&h, @intFromBool(rule.subtree));
        },
        .remove_rule => |remove| hashU64(&h, remove.rule_id),
        .flush_cache, .refresh_lists => {},
    }
    return h;
}

fn hashByte(h: *u64, value: u8) void {
    h.* = (h.* ^ @as(u64, value)) *% 1099511628211;
}

fn hashU64(h: *u64, value: u64) void {
    var x = value;
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        hashByte(h, @truncate(x & 0xff));
        x >>= 8;
    }
}

fn hashOptionalU64(h: *u64, value: ?u64) void {
    if (value) |v| {
        hashByte(h, 1);
        hashU64(h, v);
    } else hashByte(h, 0);
}

fn hashText(h: *u64, text: []const u8) void {
    hashU64(h, @intCast(text.len));
    for (text) |c| hashByte(h, c);
}

fn hashScope(h: *u64, scope: types.Scope) void {
    hashByte(h, @backingInt(scope.kind));
    hashU64(h, @as(u64, scope.id));
}

// ---------------------------------------------------------------------------
// Voice responses and confirmation bindings

pub const ReadbackSummary = struct {
    matches: bool = false,
    revision: u64 = 0,
    verified: bool = false,
    pause_active: bool = false,
    pause_id: u64 = 0,
    pause_scope: types.Scope = .{},
    pause_deadline_ms: ?u64 = null,
    rule_found: bool = false,
    rule_id: u64 = 0,
    rule_action: types.RuleAction = .deny,
    rule_scope: types.Scope = .{},
    rule_domain: types.BoundedDomain = .{},
    has_rule_domain: bool = false,
    rule_expires_boottime_ms: ?u64 = null,
    active_rule_count: usize = 0,
    remaining_exceptions: usize = 0,
    cache_generation: u64 = 0,
    list_generation: u64 = 0,
    effective_action_for_host: ?types.RuleAction = null,
};

pub const ConfirmationProof = struct {
    token: u64 = 0,
    op_id: u64 = 0,
    actor_id: u64 = 0,
    endpoint_id: u64 = 0,
    action: ActionKind = .pause,
    scope: types.Scope = .{},
    domain: types.BoundedDomain = .{},
    has_domain: bool = false,
    duration_ms: ?u64 = null,
    persistent: bool = false,
    subtree: bool = false,
    rule_id: u64 = 0,
    pause_id: ?u64 = null,
    expected_revision: u64 = 0,
    expires_at_ms: types.ClockMs = 0,
};

pub const StatusInfo = struct {
    revision: u64 = 0,
    paused: bool = false,
    pause_scope: types.Scope = .{},
    pause_deadline_ms: ?u64 = null,
    health: home_bridge.HealthStatus = .healthy,
    latency_ms: ?u32 = null,
    history_status: home_bridge.HistoryStatus = .ok,
    host_count: u8 = 0,
    vlan_count: u8 = 0,
    cache_generation: u64 = 0,
    list_generation: u64 = 0,
    fresh: bool = true,
};

pub const SummaryInfo = struct {
    counters: stats.CounterSnapshot = .{},
    paused: bool = false,
    pause_deadline_ms: ?u64 = null,
    revision: u64 = 0,
    host_count: u8 = 0,
    vlan_count: u8 = 0,
    health: home_bridge.HealthStatus = .healthy,
    history_status: home_bridge.HistoryStatus = .ok,
    domain_entity_count: usize = 0,
    freshness: stats.Freshness = .fresh,
};

pub const HostStatsInfo = struct {
    host_id: u64 = 0,
    display_hint: home_bridge.DisplayHint = .{},
    vlan: types.ViewId = types.view_unknown,
    counters: stats.CounterSnapshot = .{},
    window: stats.DayWindow = .{
        .date = .{ .year = 1970, .month = 1, .day = 1 },
        .start_ms = 0,
        .end_ms = 0,
        .timezone = .utc,
    },
    revision: u64 = 0,
    freshness: stats.Freshness = .fresh,
    paused: bool = false,
    pause_deadline_ms: ?u64 = null,
    health: home_bridge.HealthStatus = .healthy,
    latency_ms: ?u32 = null,
};

pub const RankEntry = struct {
    host_id: u64 = 0,
    vlan: types.ViewId = types.view_unknown,
    value: u64 = 0,
    display_hint: home_bridge.DisplayHint = .{},
};

pub const RankingsInfo = struct {
    metric: stats.HostMetric = .blocked,
    entries: [max_rankings]RankEntry = @splat(.{}),
    len: u8 = 0,
    limit: u8 = 0,
    revision: u64 = 0,
};

pub const HistoryInfo = struct {
    entries: [max_history_response]home_bridge.DecisionRecord = @splat(.{}),
    len: u8 = 0,
    revision: u64 = 0,
    truncated: bool = false,
};

pub const ExplainInfo = struct {
    record: home_bridge.DecisionRecord = .{},
    note: []const u8 = explain_causation_note,
};

pub const VoiceResponse = struct {
    op_id: u64 = 0,
    status: ResultStatus = .rejected,
    reason: Reason = .none,
    revision: u64 = 0,
    local_only: bool = true,
    commit_verified: bool = false,
    reconciled_from_readback: bool = false,
    client_cache_notice: bool = false,
    cache_notice_text: []const u8 = client_cache_notice_text,
    canonical_domain: types.BoundedDomain = .{},
    canonical_domain_present: bool = false,
    confirmation: ?ConfirmationProof = null,
    readback: ?ReadbackSummary = null,
    status_info: ?StatusInfo = null,
    summary_info: ?SummaryInfo = null,
    host_stats_info: ?HostStatsInfo = null,
    rankings_info: ?RankingsInfo = null,
    history_info: ?HistoryInfo = null,
    explain_info: ?ExplainInfo = null,
    remaining_exceptions: usize = 0,

    pub fn isSuccess(self: *const VoiceResponse) bool {
        return self.status == .ok;
    }

    pub fn isVerifiedMutation(self: *const VoiceResponse) bool {
        return self.status == .ok and self.commit_verified;
    }
};

pub const RedactedVoiceResponse = struct {
    status: ResultStatus = .rejected,
    reason: Reason = .none,
    revision: u64 = 0,
    commit_verified: bool = false,
    client_cache_notice: bool = false,
    redacted: bool = true,
};

pub fn redactResponseForExport(response: *const VoiceResponse) RedactedVoiceResponse {
    return .{
        .status = response.status,
        .reason = response.reason,
        .revision = response.revision,
        .commit_verified = response.commit_verified,
        .client_cache_notice = response.client_cache_notice,
    };
}

// ---------------------------------------------------------------------------
// Voice policy boundary

const RuleNormalized = struct {
    scope: types.Scope,
    domain: types.BoundedDomain,
    duration_ms: ?u64 = null,
    persistent: bool = false,
    subtree: bool = false,
};

const NormalizedMutation = union(enum) {
    pause: struct { scope: types.Scope, duration_ms: u64 },
    @"resume": struct { pause_id: ?u64, scope: ?types.Scope },
    allow: RuleNormalized,
    deny: RuleNormalized,
    remove_rule: struct { rule_id: u64 },
    flush_cache,
    refresh_lists,
};

const MutationMeta = struct {
    op_id: u64,
    expected_revision: ?u64 = null,
};

const PendingConfirmation = struct {
    proof: ConfirmationProof = .{},
};

pub const RuntimeMode = enum { shadow, active };

pub const BoundaryConfig = struct {
    mode: RuntimeMode = .shadow,
    confirmation_ttl_ms: u64 = default_confirmation_ttl_ms,
};

pub const VoicePolicyBoundary = struct {
    adapter: HomeAdapter,
    config: BoundaryConfig = .{},
    pending: [max_pending_confirmations]PendingConfirmation = @splat(.{}),
    pending_count: usize = 0,
    next_token: u64 = 1,

    pub fn init(adapter: HomeAdapter, config: BoundaryConfig) VoicePolicyBoundary {
        return .{ .adapter = adapter, .config = config };
    }

    pub fn setMode(self: *VoicePolicyBoundary, mode: RuntimeMode) void {
        self.config.mode = mode;
    }

    fn authorityDenial(authority: Authority, required: PermissionKind) ?Reason {
        if (authority.wake_word_only) return .wake_word_no_authority;
        if (!authority.authenticated_peer) return .unauthenticated_peer;
        if (authority.actor_id == 0 or authority.endpoint_id == 0 or authority.session_id == 0) return .missing_session;
        return switch (required) {
            .read => if (authority.dns_read) null else .permission_denied_dns_read,
            .policy_write => if (authority.dns_policy_write) null else .permission_denied_dns_policy,
            .admin_maintenance => if (authority.dns_admin_maintenance) null else .permission_denied_admin_maintenance,
        };
    }

    fn failure(op_id: u64, status: ResultStatus, reason: Reason) VoiceResponse {
        return .{ .op_id = op_id, .status = status, .reason = reason };
    }

    fn shadowFailure(op_id: u64) VoiceResponse {
        return failure(op_id, .shadowed, .shadow_mode);
    }

    fn readFreshView(self: *const VoicePolicyBoundary, now: Now, out: *HomeView) bool {
        self.adapter.readView(now, out);
        return !out.stale;
    }

    pub fn handle(self: *VoicePolicyBoundary, authority: Authority, request: VoiceRequest, now: Now) VoiceResponse {
        return switch (request) {
            .status => self.queryStatus(authority, now),
            .summary => self.querySummary(authority, now),
            .host_stats => |query| self.queryHostStats(authority, query, now),
            .rankings => |query| self.queryRankings(authority, query, now),
            .recent_history => |query| self.queryHistory(authority, query, now),
            .explain => |query| self.queryExplain(authority, query, now),
            .pause => |query| self.proposePause(authority, query, now),
            .@"resume" => |query| self.proposeResume(authority, query, now),
            .allow => |query| self.proposeRule(authority, query, now, true),
            .deny => |query| self.proposeRule(authority, query, now, false),
            .remove_rule => |query| self.proposeRemoveRule(authority, query, now),
            .flush_cache => |query| self.proposeMaintenance(authority, query, now, true),
            .refresh_lists => |query| self.proposeMaintenance(authority, query, now, false),
        };
    }

    // -----------------------------------------------------------------------
    // Read operations

    fn queryStatus(self: *VoicePolicyBoundary, authority: Authority, now: Now) VoiceResponse {
        if (authorityDenial(authority, .read)) |reason| return failure(0, .permission_denied, reason);
        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(0, .unavailable, .readback_unavailable);
        var info = StatusInfo{
            .revision = view.revision,
            .health = view.health,
            .latency_ms = view.latency_ms,
            .history_status = view.history_status,
            .host_count = view.host_count,
            .vlan_count = view.vlan_count,
            .cache_generation = view.cache_generation,
            .list_generation = view.list_generation,
            .fresh = true,
        };
        if (firstActivePause(&view, now.boottime_ms)) |pause| {
            info.paused = true;
            info.pause_scope = pause.scope;
            info.pause_deadline_ms = pause.deadline_boottime_ms;
        }
        const response = VoiceResponse{ .status = .ok, .revision = view.revision, .status_info = info };
        return response;
    }

    fn querySummary(self: *VoicePolicyBoundary, authority: Authority, now: Now) VoiceResponse {
        if (authorityDenial(authority, .read)) |reason| return failure(0, .permission_denied, reason);
        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(0, .unavailable, .readback_unavailable);
        var info = SummaryInfo{
            .counters = view.global,
            .revision = view.revision,
            .host_count = view.host_count,
            .vlan_count = view.vlan_count,
            .health = view.health,
            .history_status = view.history_status,
            .freshness = .fresh,
            .domain_entity_count = 0,
        };
        if (firstActivePause(&view, now.boottime_ms)) |pause| {
            info.paused = true;
            info.pause_deadline_ms = pause.deadline_boottime_ms;
        }
        return .{ .status = .ok, .revision = view.revision, .summary_info = info };
    }

    fn queryHostStats(self: *VoicePolicyBoundary, authority: Authority, query: HostStatsRequest, now: Now) VoiceResponse {
        if (authorityDenial(authority, .read)) |reason| return failure(0, .permission_denied, reason);
        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(0, .unavailable, .readback_unavailable);
        const target = resolveTarget(&view, query.target);
        const host = switch (target) {
            .host => |host| host,
            .clarify => |reason| return failure(0, .clarification_required, reason),
            .reject => |reason| return failure(0, .unavailable, reason),
        };
        const window = stats.dayWindow(now.wall_ms, view.timezone);
        const info = HostStatsInfo{
            .host_id = host.registry_id,
            .display_hint = host.display_hint,
            .vlan = host.vlan,
            .counters = host.counters,
            .window = window,
            .revision = view.revision,
            .freshness = .fresh,
            .paused = host.paused,
            .pause_deadline_ms = host.pause_deadline_ms,
            .health = host.health,
            .latency_ms = host.latency_ms,
        };
        return .{ .status = .ok, .revision = view.revision, .host_stats_info = info };
    }

    fn queryRankings(self: *VoicePolicyBoundary, authority: Authority, query: RankingsRequest, now: Now) VoiceResponse {
        if (authorityDenial(authority, .read)) |reason| return failure(0, .permission_denied, reason);
        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(0, .unavailable, .readback_unavailable);
        var all: [max_hosts]RankEntry = @splat(.{});
        var count: usize = 0;
        var i: usize = 0;
        while (i < @as(usize, view.host_count)) : (i += 1) {
            const host = &view.hosts[i];
            if (!host.visible) continue;
            all[count] = .{
                .host_id = host.registry_id,
                .vlan = host.vlan,
                .value = stats.hostMetricValue(host.counters, query.metric),
                .display_hint = host.display_hint,
            };
            count += 1;
        }
        insertionSortRanks(all[0..count]);
        const limit = @min(@as(usize, query.limit), @min(count, max_rankings));
        var info = RankingsInfo{
            .metric = query.metric,
            .limit = query.limit,
            .revision = view.revision,
        };
        i = 0;
        while (i < limit) : (i += 1) info.entries[i] = all[i];
        info.len = @intCast(limit);
        return .{ .status = .ok, .revision = view.revision, .rankings_info = info };
    }

    fn historyUnavailableResponse(op_id: u64, status: home_bridge.HistoryStatus) ?VoiceResponse {
        return switch (status) {
            .unavailable_disabled => failure(op_id, .unavailable, .history_disabled),
            .unavailable_expired => failure(op_id, .unavailable, .history_expired),
            else => null,
        };
    }

    fn queryHistory(self: *VoicePolicyBoundary, authority: Authority, query: HistoryRequest, now: Now) VoiceResponse {
        if (authorityDenial(authority, .read)) |reason| return failure(0, .permission_denied, reason);
        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(0, .unavailable, .readback_unavailable);
        if (historyUnavailableResponse(0, view.history_status)) |response| return response;
        var info = HistoryInfo{ .revision = view.revision };
        const limit = @min(@as(usize, query.limit), max_history_response);
        var i: usize = 0;
        while (i < @as(usize, view.decision_count)) : (i += 1) {
            const record = view.decisions[i];
            if (query.only_blocked and record.outcome == .allowed) continue;
            if (query.host_id) |host_id| {
                const key = record.host_key orelse continue;
                switch (key) {
                    .registered => |id| if (id != host_id) continue,
                    .provisional => continue,
                }
            }
            if (@as(usize, info.len) >= limit) {
                info.truncated = true;
                continue;
            }
            info.entries[info.len] = record;
            info.len += 1;
        }
        return .{ .status = .ok, .revision = view.revision, .history_info = info };
    }

    fn queryExplain(self: *VoicePolicyBoundary, authority: Authority, query: ExplainRequest, now: Now) VoiceResponse {
        if (authorityDenial(authority, .read)) |reason| return failure(0, .permission_denied, reason);
        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(0, .unavailable, .readback_unavailable);
        if (historyUnavailableResponse(0, view.history_status)) |response| return response;

        var domain_filter: ?types.BoundedDomain = null;
        if (query.domain) |raw| {
            const check = canonicalizeDomain(raw, false);
            if (check.issue != .none) {
                const reason: Reason = switch (check.issue) {
                    .malformed_idna => .malformed_idna,
                    .public_suffix_wide => .public_suffix_wide,
                    else => .invalid_domain,
                };
                return failure(0, .rejected, reason);
            }
            domain_filter = check.domain;
        }

        var i: usize = 0;
        while (i < @as(usize, view.decision_count)) : (i += 1) {
            const record = &view.decisions[i];
            if (record.outcome == .allowed) continue;
            if (query.host_id) |host_id| {
                const key = record.host_key orelse continue;
                switch (key) {
                    .registered => |id| if (id != host_id) continue,
                    .provisional => continue,
                }
            }
            if (query.decision_sequence) |sequence| {
                if (record.sequence != sequence) continue;
            }
            if (query.rule_id) |rule_id| {
                if (record.rule_id != rule_id) continue;
            }
            if (domain_filter) |domain| {
                if (!record.has_domain or !record.domain.eql(&domain)) continue;
            }
            return .{
                .status = .ok,
                .revision = view.revision,
                .explain_info = .{ .record = record.* },
            };
        }
        return failure(0, .unavailable, .no_decision_evidence);
    }

    // -----------------------------------------------------------------------
    // Mutation proposals

    fn proposePause(self: *VoicePolicyBoundary, authority: Authority, query: PauseRequest, now: Now) VoiceResponse {
        if (authorityDenial(authority, .policy_write)) |reason| return failure(query.op_id, .permission_denied, reason);
        if (self.config.mode == .shadow) return shadowFailure(query.op_id);
        if (query.op_id == 0) return failure(query.op_id, .rejected, .invalid_operation_id);
        const duration = query.duration_ms orelse return failure(query.op_id, .clarification_required, .missing_duration);
        if (duration == 0 or duration > max_duration_ms) return failure(query.op_id, .rejected, .invalid_duration);
        if (now.boottime_ms +% duration < now.boottime_ms) return failure(query.op_id, .rejected, .invalid_duration);

        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(query.op_id, .unavailable, .readback_unavailable);
        const scope = switch (resolveScope(&view, query.scope)) {
            .ok => |scope| scope,
            .clarify => |reason| return failure(query.op_id, .clarification_required, reason),
            .reject => |reason| return failure(query.op_id, .rejected, reason),
        };
        return self.proposePrepared(
            authority,
            .pause,
            .{ .pause = .{ .scope = scope, .duration_ms = duration } },
            .{ .op_id = query.op_id, .expected_revision = query.expected_revision },
            &view,
            now,
        );
    }

    fn proposeResume(self: *VoicePolicyBoundary, authority: Authority, query: ResumeRequest, now: Now) VoiceResponse {
        if (authorityDenial(authority, .policy_write)) |reason| return failure(query.op_id, .permission_denied, reason);
        if (self.config.mode == .shadow) return shadowFailure(query.op_id);
        if (query.op_id == 0) return failure(query.op_id, .rejected, .invalid_operation_id);
        if (query.pause_id == null and query.scope == null) return failure(query.op_id, .rejected, .invalid_resume);
        if (query.pause_id) |id| {
            if (id == 0) return failure(query.op_id, .rejected, .invalid_resume);
        }

        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(query.op_id, .unavailable, .readback_unavailable);
        var scope: ?types.Scope = null;
        if (query.scope) |spec| {
            scope = switch (resolveScope(&view, spec)) {
                .ok => |resolved| resolved,
                .clarify => |reason| return failure(query.op_id, .clarification_required, reason),
                .reject => |reason| return failure(query.op_id, .rejected, reason),
            };
        }
        return self.proposePrepared(
            authority,
            .@"resume",
            .{ .@"resume" = .{ .pause_id = query.pause_id, .scope = scope } },
            .{ .op_id = query.op_id, .expected_revision = query.expected_revision },
            &view,
            now,
        );
    }

    fn proposeRule(self: *VoicePolicyBoundary, authority: Authority, query: RuleRequest, now: Now, allow: bool) VoiceResponse {
        if (authorityDenial(authority, .policy_write)) |reason| return failure(query.op_id, .permission_denied, reason);
        if (self.config.mode == .shadow) return shadowFailure(query.op_id);
        if (query.op_id == 0) return failure(query.op_id, .rejected, .invalid_operation_id);

        const check = canonicalizeDomain(query.domain, query.wildcard);
        if (check.issue != .none) return domainFailure(query.op_id, check.issue);
        if (query.persistent and query.duration_ms != null) return failure(query.op_id, .rejected, .invalid_duration);
        if (!query.persistent and query.duration_ms == null) return failure(query.op_id, .clarification_required, .missing_duration);
        if (query.duration_ms) |duration| {
            if (duration == 0 or duration > max_duration_ms) return failure(query.op_id, .rejected, .invalid_duration);
            if (now.boottime_ms +% duration < now.boottime_ms) return failure(query.op_id, .rejected, .invalid_duration);
        }

        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(query.op_id, .unavailable, .readback_unavailable);
        const scope = switch (resolveScope(&view, query.scope)) {
            .ok => |resolved| resolved,
            .clarify => |reason| return failure(query.op_id, .clarification_required, reason),
            .reject => |reason| return failure(query.op_id, .rejected, reason),
        };
        const normalized = RuleNormalized{
            .scope = scope,
            .domain = check.domain,
            .duration_ms = if (query.persistent) null else query.duration_ms,
            .persistent = query.persistent,
            .subtree = check.subtree,
        };
        return self.proposePrepared(
            authority,
            if (allow) .allow_exact else .deny_exact,
            if (allow) .{ .allow = normalized } else .{ .deny = normalized },
            .{ .op_id = query.op_id, .expected_revision = query.expected_revision },
            &view,
            now,
        );
    }

    fn proposeRemoveRule(self: *VoicePolicyBoundary, authority: Authority, query: RemoveRuleRequest, now: Now) VoiceResponse {
        if (authorityDenial(authority, .policy_write)) |reason| return failure(query.op_id, .permission_denied, reason);
        if (self.config.mode == .shadow) return shadowFailure(query.op_id);
        if (query.op_id == 0) return failure(query.op_id, .rejected, .invalid_operation_id);
        if (query.rule_id == 0) return failure(query.op_id, .rejected, .invalid_rule_id);
        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(query.op_id, .unavailable, .readback_unavailable);
        return self.proposePrepared(
            authority,
            .remove_rule,
            .{ .remove_rule = .{ .rule_id = query.rule_id } },
            .{ .op_id = query.op_id, .expected_revision = query.expected_revision },
            &view,
            now,
        );
    }

    fn proposeMaintenance(self: *VoicePolicyBoundary, authority: Authority, query: MaintenanceRequest, now: Now, flush: bool) VoiceResponse {
        if (authorityDenial(authority, .admin_maintenance)) |reason| return failure(query.op_id, .permission_denied, reason);
        if (self.config.mode == .shadow) return shadowFailure(query.op_id);
        if (query.op_id == 0) return failure(query.op_id, .rejected, .invalid_operation_id);
        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(query.op_id, .unavailable, .readback_unavailable);
        return self.proposePrepared(
            authority,
            if (flush) .flush_cache else .refresh_lists,
            if (flush) .flush_cache else .refresh_lists,
            .{ .op_id = query.op_id, .expected_revision = query.expected_revision },
            &view,
            now,
        );
    }

    fn proposePrepared(
        self: *VoicePolicyBoundary,
        authority: Authority,
        action: ActionKind,
        normalized: NormalizedMutation,
        meta: MutationMeta,
        view: *const HomeView,
        now: Now,
    ) VoiceResponse {
        const current_revision = view.revision;
        if (meta.expected_revision) |expected| {
            if (expected != current_revision) return failure(meta.op_id, .stale, .stale_revision);
        }
        if (requiresConfirmation(action, normalized)) {
            const expires_at = now.boottime_ms +% self.config.confirmation_ttl_ms;
            if (self.config.confirmation_ttl_ms == 0 or
                self.config.confirmation_ttl_ms > max_confirmation_ttl_ms or
                expires_at < now.boottime_ms)
            {
                return failure(meta.op_id, .rejected, .invalid_duration);
            }
            self.prunePending(now.boottime_ms);
            if (self.pending_count >= self.pending.len) {
                return failure(meta.op_id, .unavailable, .confirmation_table_full);
            }
            var proof = ConfirmationProof{
                .token = self.nextToken(),
                .op_id = meta.op_id,
                .actor_id = authority.actor_id,
                .endpoint_id = authority.endpoint_id,
                .action = action,
                .expected_revision = current_revision,
                .expires_at_ms = expires_at,
            };
            fillProofFromNormalized(&proof, normalized);
            self.pending[self.pending_count] = .{ .proof = proof };
            self.pending_count += 1;
            var response = VoiceResponse{
                .op_id = meta.op_id,
                .status = .confirmation_required,
                .reason = .none,
                .revision = current_revision,
                .confirmation = proof,
            };
            if (proof.has_domain) {
                response.canonical_domain = proof.domain;
                response.canonical_domain_present = true;
            }
            return response;
        }
        return self.executePrepared(normalized, meta, view, now);
    }

    fn prunePending(self: *VoicePolicyBoundary, now_boottime_ms: u64) void {
        var i: usize = 0;
        while (i < self.pending_count) {
            if (now_boottime_ms >= self.pending[i].proof.expires_at_ms) {
                self.removePendingAt(i);
                continue;
            }
            i += 1;
        }
    }

    fn removePendingAt(self: *VoicePolicyBoundary, index: usize) void {
        var i = index;
        while (i + 1 < self.pending_count) : (i += 1) self.pending[i] = self.pending[i + 1];
        self.pending_count -= 1;
    }

    fn nextToken(self: *VoicePolicyBoundary) u64 {
        const token = self.next_token;
        self.next_token +|= 1;
        if (self.next_token == 0) self.next_token = 1;
        return if (token == 0) 1 else token;
    }

    pub fn confirm(self: *VoicePolicyBoundary, authority: Authority, proof: ConfirmationProof, now: Now) VoiceResponse {
        const required: PermissionKind = switch (proof.action) {
            .flush_cache, .refresh_lists => .admin_maintenance,
            else => .policy_write,
        };
        if (authorityDenial(authority, required)) |reason| return failure(proof.op_id, .permission_denied, reason);
        if (self.config.mode == .shadow) return shadowFailure(proof.op_id);

        var index: ?usize = null;
        var i: usize = 0;
        while (i < self.pending_count) : (i += 1) {
            if (self.pending[i].proof.token == proof.token) {
                index = i;
                break;
            }
        }
        const pending_index = index orelse return failure(proof.op_id, .stale, .confirmation_unknown);
        const pending = self.pending[pending_index].proof;
        if (!proofMatches(pending, proof) or
            authority.actor_id != pending.actor_id or
            authority.endpoint_id != pending.endpoint_id)
        {
            return failure(proof.op_id, .rejected, .confirmation_binding_mismatch);
        }
        if (now.boottime_ms >= pending.expires_at_ms) {
            self.removePendingAt(pending_index);
            return failure(proof.op_id, .stale, .confirmation_expired);
        }

        var view: HomeView = undefined;
        if (!self.readFreshView(now, &view)) return failure(proof.op_id, .unavailable, .readback_unavailable);
        if (view.revision != pending.expected_revision) {
            self.removePendingAt(pending_index);
            return failure(proof.op_id, .stale, .stale_revision);
        }
        const normalized = normalizedFromProof(pending);
        self.removePendingAt(pending_index);
        return self.executePrepared(
            normalized,
            .{ .op_id = pending.op_id, .expected_revision = pending.expected_revision },
            &view,
            now,
        );
    }

    fn executePrepared(
        self: *VoicePolicyBoundary,
        normalized: NormalizedMutation,
        meta: MutationMeta,
        before: *const HomeView,
        now: Now,
    ) VoiceResponse {
        const command = commandFromNormalized(normalized);
        const ack = self.adapter.submit(command, .{
            .op_id = meta.op_id,
            .expected_revision = before.revision,
        }, now);
        var after: HomeView = undefined;
        self.adapter.readView(now, &after);
        if (after.stale) {
            return failure(meta.op_id, .unavailable, .readback_unavailable);
        }

        var readback = verifyCommit(command, before, &after, now);
        readback.verified = false;
        var response = VoiceResponse{
            .op_id = meta.op_id,
            .revision = after.revision,
            .readback = readback,
        };
        setResponseDomain(&response, normalized);

        const ack_uncertain = ack.ack_status == .unavailable or
            ack.ack_status == .queue_full or ack.ack_status == .disconnected;
        if (readback.matches and (ack.ack_status == .ok or ack_uncertain)) {
            readback.verified = true;
            response.status = .ok;
            response.reason = .none;
            response.commit_verified = true;
            response.reconciled_from_readback = ack.ack_status != .ok;
            response.client_cache_notice = true;
            response.readback = readback;
            response.remaining_exceptions = readback.remaining_exceptions;
            return response;
        }

        response.readback = readback;
        if (ack.ack_only) {
            response.status = .readback_mismatch;
            response.reason = .ack_only_no_commit;
            return response;
        }
        switch (ack.ack_status) {
            .ok => {
                response.status = .readback_mismatch;
                response.reason = .readback_mismatch;
            },
            .stale => {
                response.status = .stale;
                response.reason = .stale_revision;
            },
            .conflict => {
                response.status = .conflict;
                response.reason = .ack_conflict;
            },
            .denied => {
                response.status = .rejected;
                response.reason = .ack_denied;
            },
            .invalid => {
                response.status = .rejected;
                response.reason = .ack_invalid;
            },
            .unavailable, .queue_full, .disconnected => {
                response.status = .unavailable;
                response.reason = .commit_not_confirmed;
            },
        }
        return response;
    }
};

fn firstActivePause(view: *const HomeView, now_boottime_ms: u64) ?HomePause {
    var i: usize = 0;
    while (i < @as(usize, view.pause_count)) : (i += 1) {
        const pause = view.pauses[i];
        if (now_boottime_ms < pause.deadline_boottime_ms) return pause;
    }
    return null;
}

fn domainFailure(op_id: u64, issue: DomainIssue) VoiceResponse {
    return switch (issue) {
        .empty, .incomplete, .ambiguous => .{ .op_id = op_id, .status = .clarification_required, .reason = .incomplete_domain },
        .wildcard => .{ .op_id = op_id, .status = .rejected, .reason = .wildcard_requires_confirmation },
        .public_suffix_wide => .{ .op_id = op_id, .status = .rejected, .reason = .public_suffix_wide },
        .malformed_idna => .{ .op_id = op_id, .status = .rejected, .reason = .malformed_idna },
        else => .{ .op_id = op_id, .status = .rejected, .reason = .invalid_domain },
    };
}

const ScopeResolution = union(enum) {
    ok: types.Scope,
    clarify: Reason,
    reject: Reason,
};

fn asciiEqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ca, cb| {
        if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
    }
    return true;
}

fn resolveDeviceByName(view: *const HomeView, raw_name: []const u8) ScopeResolution {
    const name = std.mem.trim(u8, raw_name, " \t\r\n");
    if (name.len == 0) return .{ .clarify = .device_not_found };
    var found_id: u64 = 0;
    var matches: usize = 0;
    var i: usize = 0;
    while (i < @as(usize, view.host_count)) : (i += 1) {
        const host = &view.hosts[i];
        if (!host.visible) continue;
        if (!asciiEqlIgnoreCase(host.display_hint.slice(), name)) continue;
        found_id = host.registry_id;
        matches += 1;
    }
    if (matches == 0) return .{ .clarify = .device_not_found };
    if (matches != 1) return .{ .clarify = .ambiguous_device };
    if (found_id > std.math.maxInt(u32)) return .{ .reject = .invalid_scope };
    return .{ .ok = types.Scope.device(@intCast(found_id)) };
}

fn resolveScope(view: *const HomeView, spec: ScopeSpec) ScopeResolution {
    return switch (spec) {
        .global => .{ .ok = types.Scope.globalScope() },
        .vlan => |vlan| if (vlan == types.view_unknown)
            .{ .reject = .invalid_scope }
        else
            .{ .ok = types.Scope.vlan(vlan) },
        .group => |id| if (id == 0)
            .{ .reject = .invalid_scope }
        else
            .{ .ok = types.Scope.group(id) },
        .device_id => |id| {
            var matches: usize = 0;
            var found_id: u64 = 0;
            var i: usize = 0;
            while (i < @as(usize, view.host_count)) : (i += 1) {
                const host = &view.hosts[i];
                if (!host.visible or host.registry_id != id) continue;
                found_id = host.registry_id;
                matches += 1;
            }
            if (matches == 0) return .{ .clarify = .device_not_found };
            if (matches != 1) return .{ .clarify = .ambiguous_device };
            if (found_id > std.math.maxInt(u32)) return .{ .reject = .invalid_scope };
            return .{ .ok = types.Scope.device(@intCast(found_id)) };
        },
        .device_name => |name| resolveDeviceByName(view, name),
    };
}

const TargetResolution = union(enum) {
    host: *const HomeHost,
    clarify: Reason,
    reject: Reason,
};

fn resolveTarget(view: *const HomeView, spec: TargetSpec) TargetResolution {
    switch (spec) {
        .device_id => |id| {
            var found: ?*const HomeHost = null;
            var matches: usize = 0;
            var i: usize = 0;
            while (i < @as(usize, view.host_count)) : (i += 1) {
                const host = &view.hosts[i];
                if (!host.visible or host.registry_id != id) continue;
                found = host;
                matches += 1;
            }
            if (matches == 0) return .{ .clarify = .device_not_found };
            if (matches != 1) return .{ .clarify = .ambiguous_device };
            return .{ .host = found.? };
        },
        .device_name => |name| {
            const trimmed = std.mem.trim(u8, name, " \t\r\n");
            if (trimmed.len == 0) return .{ .clarify = .device_not_found };
            var found: ?*const HomeHost = null;
            var matches: usize = 0;
            var i: usize = 0;
            while (i < @as(usize, view.host_count)) : (i += 1) {
                const host = &view.hosts[i];
                if (!host.visible) continue;
                if (!asciiEqlIgnoreCase(host.display_hint.slice(), trimmed)) continue;
                found = host;
                matches += 1;
            }
            if (matches == 0) return .{ .clarify = .device_not_found };
            if (matches != 1) return .{ .clarify = .ambiguous_device };
            return .{ .host = found.? };
        },
    }
}

fn insertionSortRanks(entries: []RankEntry) void {
    var i: usize = 1;
    while (i < entries.len) : (i += 1) {
        const item = entries[i];
        var j = i;
        while (j > 0 and rankBefore(item, entries[j - 1])) : (j -= 1) {
            entries[j] = entries[j - 1];
        }
        entries[j] = item;
    }
}

fn rankBefore(a: RankEntry, b: RankEntry) bool {
    if (a.value != b.value) return a.value > b.value;
    return a.host_id < b.host_id;
}

fn requiresConfirmation(action: ActionKind, normalized: NormalizedMutation) bool {
    return switch (action) {
        .pause => normalized.pause.scope.kind != .device,
        .@"resume" => false,
        .allow_exact, .deny_exact => blk: {
            const rule = if (action == .allow_exact) normalized.allow else normalized.deny;
            break :blk rule.persistent or rule.subtree or rule.scope.kind != .device;
        },
        .remove_rule => true,
        .flush_cache, .refresh_lists => false,
    };
}

fn fillProofFromNormalized(proof: *ConfirmationProof, normalized: NormalizedMutation) void {
    switch (normalized) {
        .pause => |pause| {
            proof.scope = pause.scope;
            proof.duration_ms = pause.duration_ms;
        },
        .@"resume" => |resume_req| {
            proof.pause_id = resume_req.pause_id;
            if (resume_req.scope) |scope| proof.scope = scope;
        },
        .allow => |rule| {
            proof.scope = rule.scope;
            proof.domain = rule.domain;
            proof.has_domain = true;
            proof.duration_ms = rule.duration_ms;
            proof.persistent = rule.persistent;
            proof.subtree = rule.subtree;
        },
        .deny => |rule| {
            proof.scope = rule.scope;
            proof.domain = rule.domain;
            proof.has_domain = true;
            proof.duration_ms = rule.duration_ms;
            proof.persistent = rule.persistent;
            proof.subtree = rule.subtree;
        },
        .remove_rule => |remove| {
            proof.rule_id = remove.rule_id;
        },
        .flush_cache, .refresh_lists => {},
    }
}

fn normalizedFromProof(proof: ConfirmationProof) NormalizedMutation {
    return switch (proof.action) {
        .pause => .{ .pause = .{ .scope = proof.scope, .duration_ms = proof.duration_ms orelse 0 } },
        .@"resume" => .{ .@"resume" = .{ .pause_id = proof.pause_id, .scope = proof.scope } },
        .allow_exact => .{ .allow = .{
            .scope = proof.scope,
            .domain = proof.domain,
            .duration_ms = proof.duration_ms,
            .persistent = proof.persistent,
            .subtree = proof.subtree,
        } },
        .deny_exact => .{ .deny = .{
            .scope = proof.scope,
            .domain = proof.domain,
            .duration_ms = proof.duration_ms,
            .persistent = proof.persistent,
            .subtree = proof.subtree,
        } },
        .remove_rule => .{ .remove_rule = .{ .rule_id = proof.rule_id } },
        .flush_cache => .flush_cache,
        .refresh_lists => .refresh_lists,
    };
}

fn proofMatches(a: ConfirmationProof, b: ConfirmationProof) bool {
    if (a.token != b.token or a.op_id != b.op_id or a.actor_id != b.actor_id or
        a.endpoint_id != b.endpoint_id or a.action != b.action or
        !types.Scope.eql(a.scope, b.scope) or a.has_domain != b.has_domain or
        a.duration_ms != b.duration_ms or a.persistent != b.persistent or
        a.subtree != b.subtree or a.rule_id != b.rule_id or a.pause_id != b.pause_id or
        a.expected_revision != b.expected_revision or a.expires_at_ms != b.expires_at_ms) return false;
    if (a.has_domain and !a.domain.eql(&b.domain)) return false;
    return true;
}

fn commandFromNormalized(normalized: NormalizedMutation) Command {
    return switch (normalized) {
        .pause => |pause| .{ .pause = .{ .scope = pause.scope, .duration_ms = pause.duration_ms } },
        .@"resume" => |resume_req| .{ .@"resume" = .{ .pause_id = resume_req.pause_id, .scope = resume_req.scope } },
        .allow => |rule| .{ .allow = .{
            .scope = rule.scope,
            .domain = rule.domain,
            .duration_ms = rule.duration_ms,
            .persistent = rule.persistent,
            .subtree = rule.subtree,
        } },
        .deny => |rule| .{ .deny = .{
            .scope = rule.scope,
            .domain = rule.domain,
            .duration_ms = rule.duration_ms,
            .persistent = rule.persistent,
            .subtree = rule.subtree,
        } },
        .remove_rule => |remove| .{ .remove_rule = .{ .rule_id = remove.rule_id } },
        .flush_cache => .flush_cache,
        .refresh_lists => .refresh_lists,
    };
}

fn setResponseDomain(response: *VoiceResponse, normalized: NormalizedMutation) void {
    switch (normalized) {
        .allow => |rule| {
            response.canonical_domain = rule.domain;
            response.canonical_domain_present = true;
        },
        .deny => |rule| {
            response.canonical_domain = rule.domain;
            response.canonical_domain_present = true;
        },
        else => {},
    }
}

fn verifyCommit(command: Command, before: *const HomeView, after: *const HomeView, now: Now) ReadbackSummary {
    var summary = ReadbackSummary{
        .revision = after.revision,
        .active_rule_count = after.rule_count,
        .remaining_exceptions = after.activeExceptionCount(now.boottime_ms),
        .cache_generation = after.cache_generation,
        .list_generation = after.list_generation,
    };
    summary.pause_active = after.activePauseCount(now.boottime_ms) != 0;
    switch (command) {
        .pause => |pause| {
            const expected_deadline = now.boottime_ms +% pause.duration_ms;
            var i: usize = 0;
            while (i < @as(usize, after.pause_count)) : (i += 1) {
                const active = after.pauses[i];
                if (now.boottime_ms >= active.deadline_boottime_ms) continue;
                if (!types.Scope.eql(active.scope, pause.scope)) continue;
                if (active.deadline_boottime_ms != expected_deadline) continue;
                summary.matches = true;
                summary.pause_active = true;
                summary.pause_id = active.id;
                summary.pause_scope = active.scope;
                summary.pause_deadline_ms = active.deadline_boottime_ms;
                break;
            }
        },
        .@"resume" => |resume_req| {
            var still_present = false;
            var i: usize = 0;
            while (i < @as(usize, after.pause_count)) : (i += 1) {
                const pause = after.pauses[i];
                if (now.boottime_ms >= pause.deadline_boottime_ms) continue;
                if (resume_req.pause_id) |id| {
                    if (pause.id == id) still_present = true;
                } else if (resume_req.scope) |scope| {
                    if (types.Scope.eql(pause.scope, scope)) still_present = true;
                }
            }
            summary.matches = !still_present;
        },
        .allow, .deny => |rule| {
            const expected_action: types.RuleAction = switch (command) {
                .allow => .allow,
                .deny => .deny,
                else => unreachable,
            };
            const expected_expiry: ?u64 = if (rule.persistent)
                null
            else if (rule.duration_ms) |duration|
                now.boottime_ms +% duration
            else
                null;
            if (after.findActiveRule(rule.scope, &rule.domain, expected_action, rule.subtree, now.boottime_ms)) |found| {
                if (found.expires_boottime_ms == expected_expiry) {
                    summary.matches = true;
                    summary.rule_found = true;
                    summary.rule_id = found.id;
                    summary.rule_action = found.action;
                    summary.rule_scope = found.scope;
                    summary.rule_domain = found.domain;
                    summary.has_rule_domain = true;
                    summary.rule_expires_boottime_ms = found.expires_boottime_ms;
                    var probe_host: ?*const HomeHost = null;
                    switch (rule.scope.kind) {
                        .device => probe_host = after.findHostById(@as(u64, rule.scope.id)),
                        .vlan => {
                            var host_index: usize = 0;
                            while (host_index < @as(usize, after.host_count)) : (host_index += 1) {
                                if (@as(u32, after.hosts[host_index].vlan) == rule.scope.id) {
                                    probe_host = &after.hosts[host_index];
                                    break;
                                }
                            }
                        },
                        .group => {
                            var host_index: usize = 0;
                            while (host_index < @as(usize, after.host_count)) : (host_index += 1) {
                                if (after.hosts[host_index].group_id == rule.scope.id) {
                                    probe_host = &after.hosts[host_index];
                                    break;
                                }
                            }
                        },
                        .global => {
                            if (after.host_count > 0) probe_host = &after.hosts[0];
                        },
                    }
                    if (probe_host) |host| {
                        const effective = after.effectiveActionForHost(host, &rule.domain, now.boottime_ms);
                        summary.effective_action_for_host = effective;
                        if (effective != expected_action) summary.matches = false;
                    }
                }
            }
        },
        .remove_rule => |remove| {
            summary.matches = after.findRuleById(remove.rule_id) == null;
        },
        .flush_cache => {
            summary.matches = after.cache_generation > before.cache_generation;
        },
        .refresh_lists => {
            summary.matches = after.list_generation > before.list_generation;
        },
    }
    return summary;
}

// ---------------------------------------------------------------------------
// Deterministic voice fixture: bounded utterance-to-typed-operation mapping
// (not an ASR/NLU implementation; live voiced integration is absent).

pub const SpeechFlags = struct {
    quoted: bool = false,
    background: bool = false,
    ambiguous: bool = false,
    negation: bool = false,
};

pub const Interpreted = union(enum) {
    request: VoiceRequest,
    clarify: Reason,
    ignored: Reason,
};

pub const FixtureVoicePeer = struct {
    next_op_id: u64 = 1,

    pub fn init() FixtureVoicePeer {
        return .{};
    }

    fn allocateOp(self: *FixtureVoicePeer) u64 {
        const id = self.next_op_id;
        self.next_op_id +|= 1;
        if (self.next_op_id == 0) self.next_op_id = 1;
        return id;
    }

    fn withOp(self: *FixtureVoicePeer, request: VoiceRequest) VoiceRequest {
        var result = request;
        switch (result) {
            .pause => |*pause| pause.op_id = self.allocateOp(),
            .@"resume" => |*resume_req| resume_req.op_id = self.allocateOp(),
            .allow => |*rule| rule.op_id = self.allocateOp(),
            .deny => |*rule| rule.op_id = self.allocateOp(),
            .remove_rule => |*remove| remove.op_id = self.allocateOp(),
            .flush_cache => |*maintenance| maintenance.op_id = self.allocateOp(),
            .refresh_lists => |*maintenance| maintenance.op_id = self.allocateOp(),
            else => {},
        }
        return result;
    }

    fn normalizedText(text: []const u8, out: *[max_utterance_len]u8) ?[]const u8 {
        if (text.len > max_utterance_len) return null;
        var start: usize = 0;
        var end: usize = text.len;
        while (start < end and (text[start] == ' ' or text[start] == '\t' or text[start] == '\r' or text[start] == '\n')) start += 1;
        while (end > start) {
            const c = text[end - 1];
            if (c == ' ' or c == '\t' or c == '\r' or c == '\n' or c == '.' or c == '!' or c == '?') {
                end -= 1;
                continue;
            }
            break;
        }
        if (start == end) return null;
        var len: usize = 0;
        for (text[start..end]) |c| {
            out[len] = if (c >= 'A' and c <= 'Z') c + 32 else c;
            len += 1;
        }
        return out[0..len];
    }

    pub fn interpretSpoken(self: *FixtureVoicePeer, text: []const u8, flags: SpeechFlags) Interpreted {
        if (flags.background or flags.quoted) return .{ .ignored = .quoted_or_background_speech };
        if (std.mem.indexOfScalar(u8, text, '"') != null or
            std.mem.indexOf(u8, text, "«") != null or
            std.mem.indexOf(u8, text, "»") != null)
        {
            return .{ .ignored = .quoted_or_background_speech };
        }
        if (flags.negation) return .{ .ignored = .negated_instruction };
        if (flags.ambiguous) return .{ .clarify = .ambiguous_utterance };

        var buffer: [max_utterance_len]u8 = @splat(0);
        const normalized = normalizedText(text, &buffer) orelse return .{ .clarify = .unrecognized_utterance };
        if (std.mem.indexOf(u8, normalized, "n'autorise pas") != null or
            std.mem.indexOf(u8, normalized, "n’autorise pas") != null or
            std.mem.indexOf(u8, normalized, "don't allow") != null or
            std.mem.indexOf(u8, normalized, "do not allow") != null or
            std.mem.indexOf(u8, normalized, "never allow") != null)
        {
            return .{ .ignored = .negated_instruction };
        }

        const request: VoiceRequest = if (std.mem.eql(u8, normalized, "how many queries did the tv block today") or
            std.mem.eql(u8, normalized, "combien de requêtes la tv a-t-elle bloquées aujourd'hui") or
            std.mem.eql(u8, normalized, "combien de requêtes la tv a-t-elle bloquées aujourd’hui"))
            .{ .host_stats = .{ .target = .{ .device_name = "TV" } } }
        else if (std.mem.eql(u8, normalized, "disable blocking for the next two minutes") or
            std.mem.eql(u8, normalized, "désactive le blocage pendant deux minutes"))
            .{ .pause = .{ .scope = .global, .duration_ms = 120_000 } }
        else if (std.mem.eql(u8, normalized, "enable blocking again") or
            std.mem.eql(u8, normalized, "réactive le blocage"))
            .{ .@"resume" = .{ .scope = .global } }
        else if (std.mem.eql(u8, normalized, "allow blablabla"))
            .{ .allow = .{ .domain = "blablabla", .scope = .global } }
        else if (std.mem.eql(u8, normalized, "allow example.com for the tv for five minutes") or
            std.mem.eql(u8, normalized, "autorise example.com pour la tv pendant cinq minutes"))
            .{ .allow = .{ .domain = "example.com", .scope = .{ .device_name = "TV" }, .duration_ms = 300_000 } }
        else if (std.mem.eql(u8, normalized, "allow example.com for the tv") or
            std.mem.eql(u8, normalized, "autorise example.com pour la tv"))
            .{ .allow = .{ .domain = "example.com", .scope = .{ .device_name = "TV" } } }
        else if (std.mem.eql(u8, normalized, "forbid example.com") or
            std.mem.eql(u8, normalized, "interdis example.com"))
            .{ .deny = .{ .domain = "example.com", .scope = .global, .persistent = true } }
        else if (std.mem.eql(u8, normalized, "why was this blocked") or
            std.mem.eql(u8, normalized, "pourquoi est-ce bloqué"))
            .{ .explain = .{} }
        else if (std.mem.eql(u8, normalized, "allow com for the tv for five minutes"))
            .{ .allow = .{ .domain = "com", .scope = .{ .device_name = "TV" }, .duration_ms = 300_000 } }
        else if (std.mem.eql(u8, normalized, "allow co.uk for the tv for five minutes"))
            .{ .allow = .{ .domain = "co.uk", .scope = .{ .device_name = "TV" }, .duration_ms = 300_000 } }
        else if (std.mem.eql(u8, normalized, "allow *.example.com for the tv for five minutes"))
            .{ .allow = .{ .domain = "example.com", .scope = .{ .device_name = "TV" }, .duration_ms = 300_000, .wildcard = true } }
        else if (std.mem.eql(u8, normalized, "allow * for the tv"))
            .{ .allow = .{ .domain = "*", .scope = .{ .device_name = "TV" }, .duration_ms = 300_000, .wildcard = true } }
        else
            return .{ .clarify = .unrecognized_utterance };
        return .{ .request = self.withOp(request) };
    }
};
