//! Deterministic DNS policy engine.
//!
//! Pure logic only: no sockets, storage, wall clock, OS clock, randomness, or
//! background tasks. All time enters as `Now`; only `boottime_ms` is used for
//! pause/exception/confirmation expiry, so suspend is handled and wall-clock
//! changes cannot affect decisions. Readers acquire immutable reference-counted
//! snapshots and release them; the swapper publishes complete snapshots and
//! safely reclaims old ones after the last reader releases them.
//!
//! Precedence (highest first):
//!   1. Visibility/access denial (always wins, even during a pause).
//!   2. Active matching pause scope (bypasses domain filtering only in scope).
//!   3. Rule source tier: device > group > VLAN > global manual > subscription.
//!   4. Most specific whole-label match, then exact over subtree, then an
//!      explicit temporary exception over a persistent rule.
//!   5. Equal conflicting matches resolve deny.
//!
//! Persistent rules survive `restart()`. Temporary exceptions and pauses are
//! cleared by `restart()`. Operation idempotency is retained across `restart()`
//! so a redelivered operation ID cannot recreate or extend a cleared pause.

const std = @import("std");
const types = @import("types");

pub const DnsName = types.BoundedDomain;
pub const DomainError = types.DomainError;
pub const Scope = types.Scope;
pub const ScopeKind = types.ScopeKind;
pub const RuleAction = types.RuleAction;
pub const RuleSource = types.RuleSource;
pub const Rule = types.PolicyRule;
pub const Pause = types.Pause;

pub const max_wire_name_len: usize = types.max_wire_name;
pub const max_label_len: usize = types.max_label;
pub const max_labels: usize = types.max_labels;

pub const hard_max_rules: usize = 65_536;
pub const hard_max_exceptions: usize = 65_536;
pub const hard_max_pauses: usize = 4_096;
pub const hard_max_idempotency: usize = 65_536;
pub const hard_max_pending_confirmations: usize = 1_024;
pub const hard_max_aliases: usize = 64;
pub const hard_max_duration_ms: u64 = 7 * 24 * 60 * 60 * 1000;
pub const hard_max_confirmation_ttl_ms: u64 = 5 * 60 * 1000;
pub const default_confirmation_ttl_ms: u64 = 30_000;
const max_u64: u64 = ~@as(u64, 0);

// ---------------------------------------------------------------------------
// Names and scopes

pub const MatchKind = enum { exact, subtree };

pub const Access = enum { allowed, denied };

pub const Now = struct {
    boottime_ms: u64 = 0,
    /// Carried for audit/display only. Expiry never reads this field.
    wall_unix_ms: i64 = 0,
};

pub const QueryContext = struct {
    device_id: ?u32 = null,
    group_ids: []const u32 = &.{},
    vlan_id: ?types.ViewId = null,
    access: Access = .allowed,
};

pub fn validateScope(scope: Scope) bool {
    if (scope.kind == .global) return scope.id == 0;
    return scope.id != 0;
}

fn scopeMatches(scope: Scope, ctx: QueryContext) bool {
    return switch (scope.kind) {
        .global => true,
        .vlan => if (ctx.vlan_id) |vlan| @as(u32, vlan) == scope.id else false,
        .group => blk: {
            for (ctx.group_ids) |group_id| {
                if (group_id == scope.id) break :blk true;
            }
            break :blk false;
        },
        .device => if (ctx.device_id) |device| device == scope.id else false,
    };
}

fn manualSourceForScope(scope: Scope) RuleSource {
    return switch (scope.kind) {
        .device => .device,
        .group => .group,
        .vlan => .vlan,
        .global => .global_manual,
    };
}

fn sourceRank(source: RuleSource) u8 {
    return switch (source) {
        .device => 4,
        .group => 3,
        .vlan => 2,
        .global_manual => 1,
        .subscription => 0,
    };
}

fn scopeKindRank(kind: ScopeKind) u8 {
    return switch (kind) {
        .device => 4,
        .group => 3,
        .vlan => 2,
        .global => 1,
    };
}

fn sourceMatchesScope(source: RuleSource, scope: Scope) bool {
    return switch (source) {
        .device => scope.kind == .device,
        .group => scope.kind == .group,
        .vlan => scope.kind == .vlan,
        .global_manual => scope.kind == .global,
        // Subscriptions may be narrowed to a scope but always rank last.
        .subscription => true,
    };
}

fn nameMatches(rule_domain: *const DnsName, subtree: bool, query: *const DnsName) bool {
    if (!subtree) return rule_domain.eql(query);
    if (rule_domain.eql(query)) return true;
    const rule_slice = rule_domain.slice();
    const query_slice = query.slice();
    if (query_slice.len <= rule_slice.len) return false;
    if (!std.mem.endsWith(u8, query_slice, rule_slice)) return false;
    // Whole-label boundary: the byte before the suffix must be the label dot.
    return query_slice[query_slice.len - rule_slice.len - 1] == '.';
}

fn nameLabelCount(name: *const DnsName) u16 {
    var count: u16 = 0;
    for (name.slice()) |ch| {
        if (ch == '.') count += 1;
    }
    return count;
}

// ---------------------------------------------------------------------------
// Bounds and time helpers

pub const Limits = struct {
    max_rules: usize = 4_096,
    max_exceptions: usize = 1_024,
    max_pauses: usize = 256,
    max_idempotency: usize = 512,
    max_pending_confirmations: usize = 64,
    max_aliases: usize = 32,
    max_duration_ms: u64 = hard_max_duration_ms,
    confirmation_ttl_ms: u64 = default_confirmation_ttl_ms,

    pub fn validate(self: Limits) error{InvalidLimits}!void {
        if (self.max_rules > hard_max_rules) return error.InvalidLimits;
        if (self.max_exceptions > hard_max_exceptions) return error.InvalidLimits;
        if (self.max_pauses > hard_max_pauses) return error.InvalidLimits;
        if (self.max_idempotency > hard_max_idempotency) return error.InvalidLimits;
        if (self.max_pending_confirmations > hard_max_pending_confirmations) return error.InvalidLimits;
        if (self.max_aliases == 0 or self.max_aliases > hard_max_aliases) return error.InvalidLimits;
        if (self.max_duration_ms == 0 or self.max_duration_ms > hard_max_duration_ms) return error.InvalidLimits;
        if (self.confirmation_ttl_ms == 0 or self.confirmation_ttl_ms > hard_max_confirmation_ttl_ms) return error.InvalidLimits;
    }
};

pub const ConfigError = error{
    EmptyName,
    InvalidCharacter,
    LeadingDot,
    EmptyLabel,
    LabelTooLong,
    NameTooLong,
    TooManyLabels,
    InvalidLimits,
    InvalidScope,
    InvalidSource,
    DuplicateRule,
    TooManyRules,
    OutOfMemory,
};

pub const ApplyError = error{OutOfMemory};
pub const RestartError = error{ OutOfMemory, Overflow };

pub const NameError = DomainError;

fn addChecked(a: u64, b: u64) ?u64 {
    const sum = a +% b;
    if (sum < a) return null;
    return sum;
}

// ---------------------------------------------------------------------------
// Decisions

pub const DecisionAction = enum { allow, block, deny };

pub const Reason = enum {
    default_allow,
    paused,
    rule,
    exception,
    access_denied,
    alias_limit,
};

pub const Decision = struct {
    action: DecisionAction = .allow,
    reason: Reason = .default_allow,
    matched_name: ?DnsName = null,
    rule_id: ?u64 = null,
    exception_id: ?u64 = null,
    pause_id: ?u64 = null,
    scope: ?Scope = null,
    source: ?RuleSource = null,
    revision: u64 = 0,
    pause_deadline_ms: ?u64 = null,
};

const Candidate = struct {
    action: RuleAction,
    rank: u8,
    label_count: u16,
    exact: bool,
    is_exception: bool,
    rule_id: ?u64 = null,
    exception_id: ?u64 = null,
    source: ?RuleSource = null,
    scope: Scope = .{},
};

fn candidateOutranks(candidate: Candidate, incumbent: Candidate) bool {
    if (candidate.rank != incumbent.rank) return candidate.rank > incumbent.rank;
    if (candidate.label_count != incumbent.label_count) return candidate.label_count > incumbent.label_count;
    if (candidate.exact != incumbent.exact) return candidate.exact;
    if (candidate.is_exception != incumbent.is_exception) return candidate.is_exception;
    if (candidate.action != incumbent.action) return candidate.action == .deny;
    return false;
}

// ---------------------------------------------------------------------------
// Immutable reference-counted snapshot

pub const Snapshot = struct {
    allocator: std.mem.Allocator,
    refs: std.atomic.Value(u32) = std.atomic.Value(u32).init(1),
    limits: Limits = .{},
    revision: u64 = 0,
    rules: []const Rule = &.{},
    exceptions: []const Exception = &.{},
    pauses: []const Pause = &.{},

    pub fn retain(self: *Snapshot) void {
        _ = self.refs.fetchAdd(1, .acq_rel);
    }

    pub fn release(self: *Snapshot) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) self.destroy();
    }

    fn destroy(self: *Snapshot) void {
        const allocator = self.allocator;
        if (self.rules.len > 0) allocator.free(self.rules);
        if (self.exceptions.len > 0) allocator.free(self.exceptions);
        if (self.pauses.len > 0) allocator.free(self.pauses);
        allocator.destroy(self);
    }

    fn createOwned(
        allocator: std.mem.Allocator,
        limits: Limits,
        revision: u64,
        rules: []const Rule,
        exceptions: []const Exception,
        pauses: []const Pause,
    ) error{OutOfMemory}!*Snapshot {
        const snapshot = try allocator.create(Snapshot);
        snapshot.* = .{
            .allocator = allocator,
            .limits = limits,
            .revision = revision,
            .rules = rules,
            .exceptions = exceptions,
            .pauses = pauses,
        };
        return snapshot;
    }

    fn activePause(self: *const Snapshot, ctx: QueryContext, now: Now) ?Pause {
        var best: ?Pause = null;
        for (self.pauses) |pause| {
            if (now.boottime_ms >= pause.deadline_boottime_ms) continue;
            if (!scopeMatches(pause.scope, ctx)) continue;
            if (best) |current| {
                const pause_rank = scopeKindRank(pause.scope.kind);
                const current_rank = scopeKindRank(current.scope.kind);
                if (pause_rank > current_rank or
                    (pause_rank == current_rank and
                        (pause.deadline_boottime_ms < current.deadline_boottime_ms or
                            (pause.deadline_boottime_ms == current.deadline_boottime_ms and pause.id < current.id))))
                {
                    best = pause;
                }
            } else {
                best = pause;
            }
        }
        return best;
    }

    fn evaluateName(self: *const Snapshot, ctx: QueryContext, query: *const DnsName, now: Now) Decision {
        var found = false;
        var best: Candidate = undefined;

        for (self.rules) |rule| {
            if (!scopeMatches(rule.scope, ctx)) continue;
            if (!nameMatches(&rule.domain, rule.subtree, query)) continue;
            const candidate = Candidate{
                .action = rule.action,
                .rank = sourceRank(rule.source),
                .label_count = nameLabelCount(&rule.domain),
                .exact = !rule.subtree,
                .is_exception = false,
                .rule_id = rule.id,
                .exception_id = null,
                .source = rule.source,
                .scope = rule.scope,
            };
            if (!found or candidateOutranks(candidate, best)) {
                best = candidate;
                found = true;
            }
        }

        for (self.exceptions) |exception| {
            if (now.boottime_ms >= exception.expires_boottime_ms) continue;
            if (!scopeMatches(exception.scope, ctx)) continue;
            if (!nameMatches(&exception.domain, exception.subtree, query)) continue;
            const candidate = Candidate{
                .action = exception.action,
                .rank = scopeKindRank(exception.scope.kind),
                .label_count = nameLabelCount(&exception.domain),
                .exact = !exception.subtree,
                .is_exception = true,
                .rule_id = null,
                .exception_id = exception.id,
                .source = null,
                .scope = exception.scope,
            };
            if (!found or candidateOutranks(candidate, best)) {
                best = candidate;
                found = true;
            }
        }

        if (!found) {
            return .{
                .action = .allow,
                .reason = .default_allow,
                .revision = self.revision,
            };
        }

        return .{
            .action = if (best.action == .deny) .block else .allow,
            .reason = if (best.is_exception) .exception else .rule,
            .matched_name = query.*,
            .rule_id = best.rule_id,
            .exception_id = best.exception_id,
            .scope = best.scope,
            .source = best.source,
            .revision = self.revision,
        };
    }

    /// Evaluate original name plus any CNAME aliases under the current
    /// snapshot. Any blocked alias blocks the whole answer. Access denial wins
    /// over pause and filtering. The alias slice excludes the original name;
    /// the total number of names is bounded by `limits.max_aliases`.
    pub fn evaluate(
        self: *const Snapshot,
        ctx: QueryContext,
        original: DnsName,
        aliases: []const DnsName,
        now: Now,
    ) Decision {
        if (ctx.access == .denied) {
            return .{
                .action = .deny,
                .reason = .access_denied,
                .revision = self.revision,
            };
        }

        if (self.activePause(ctx, now)) |pause| {
            return .{
                .action = .allow,
                .reason = .paused,
                .pause_id = pause.id,
                .scope = pause.scope,
                .revision = self.revision,
                .pause_deadline_ms = pause.deadline_boottime_ms,
            };
        }

        // Total chain length is 1 + aliases.len; fail closed on overflow.
        if (aliases.len >= self.limits.max_aliases) {
            return .{
                .action = .block,
                .reason = .alias_limit,
                .revision = self.revision,
            };
        }

        var matched_allow: ?Decision = null;
        const total = aliases.len + 1;
        var index: usize = 0;
        while (index < total) : (index += 1) {
            const current: *const DnsName = if (index == 0) &original else &aliases[index - 1];
            const decision = self.evaluateName(ctx, current, now);
            switch (decision.action) {
                .block, .deny => return decision,
                .allow => {
                    if (decision.reason != .default_allow and matched_allow == null) {
                        matched_allow = decision;
                    }
                },
            }
        }
        if (matched_allow) |decision| return decision;
        return .{
            .action = .allow,
            .reason = .default_allow,
            .revision = self.revision,
        };
    }

    pub fn ruleCount(self: *const Snapshot) usize {
        return self.rules.len;
    }

    pub fn exceptionCount(self: *const Snapshot) usize {
        return self.exceptions.len;
    }

    pub fn pauseCount(self: *const Snapshot) usize {
        return self.pauses.len;
    }
};

pub const SnapshotRef = struct {
    ptr: *Snapshot,

    pub fn evaluate(
        self: SnapshotRef,
        ctx: QueryContext,
        original: DnsName,
        aliases: []const DnsName,
        now: Now,
    ) Decision {
        return self.ptr.evaluate(ctx, original, aliases, now);
    }

    pub fn revision(self: SnapshotRef) u64 {
        return self.ptr.revision;
    }

    pub fn release(self: *SnapshotRef) void {
        self.ptr.release();
    }
};

// ---------------------------------------------------------------------------
// Rules, exceptions, pauses and typed operations

pub const RuleSpec = struct {
    scope: Scope = .{},
    source: RuleSource = .global_manual,
    subtree: bool = false,
    domain: []const u8,
    action: RuleAction = .deny,
};

pub const Exception = struct {
    id: u64 = 0,
    scope: Scope = .{},
    action: RuleAction = .allow,
    subtree: bool = false,
    domain: DnsName = .{},
    expires_boottime_ms: u64 = 0,
};

pub const RuleRequest = struct {
    scope: Scope = .{},
    subtree: bool = false,
    domain: []const u8,
    duration_ms: ?u64 = null,
};

pub const RuleKeyRequest = struct {
    scope: Scope = .{},
    /// Null selects the manual tier implied by the scope.
    source: ?RuleSource = null,
    subtree: bool = false,
    domain: []const u8,
};

pub const RemoveTarget = union(enum) {
    rule_id: u64,
    exception_id: u64,
    rule_key: RuleKeyRequest,
};

pub const PauseRequest = struct {
    scope: Scope = .{},
    duration_ms: ?u64 = null,
};

pub const ResumeRequest = struct {
    pause_id: ?u64 = null,
    scope: ?Scope = null,
};

pub const Op = union(enum) {
    allow: RuleRequest,
    deny: RuleRequest,
    remove: RemoveTarget,
    pause: PauseRequest,
    @"resume": ResumeRequest,
    flush,
    refresh,
};

pub const Operation = struct {
    op_id: u64,
    expected_revision: ?u64 = null,
    /// Boottime deadline for accepting or confirming this command.
    deadline_ms: ?u64 = null,
    confirm_token: ?u64 = null,
    op: Op,
};

pub const OpStatus = enum {
    applied,
    duplicate,
    needs_confirmation,
    stale_revision,
    conflict,
    expired,
    rejected,
};

pub const RejectReason = enum {
    invalid_operation_id,
    invalid_request,
    invalid_scope,
    invalid_source,
    invalid_name,
    invalid_duration,
    overflow,
    duplicate_rule,
    duplicate_exception,
    operation_conflict,
    too_many_rules,
    too_many_exceptions,
    too_many_pauses,
    idempotency_full,
    confirmation_table_full,
    confirmation_invalid,
};

pub const Effect = union(enum) {
    none,
    flush: u64,
    refresh: u64,
};

pub const Confirmation = struct {
    token: u64 = 0,
    request_hash: u64 = 0,
    base_revision: u64 = 0,
    expires_at_ms: u64 = 0,
};

pub const OpResult = struct {
    status: OpStatus = .rejected,
    reason: ?RejectReason = null,
    revision: u64 = 0,
    changed: bool = false,
    rule_id: ?u64 = null,
    exception_id: ?u64 = null,
    exception_deadline_ms: ?u64 = null,
    pause_id: ?u64 = null,
    pause_deadline_ms: ?u64 = null,
    removed: usize = 0,
    effect: Effect = .none,
    confirmation: ?Confirmation = null,
    original_status: ?OpStatus = null,
};

const ParsedRuleRequest = struct {
    scope: Scope = .{},
    subtree: bool = false,
    domain: DnsName = .{},
    duration_ms: ?u64 = null,
    deadline_ms: ?u64 = null,
};

const ParsedRuleKey = struct {
    scope: Scope = .{},
    source: RuleSource = .global_manual,
    subtree: bool = false,
    domain: DnsName = .{},
};

const ParsedPauseRequest = struct {
    scope: Scope = .{},
    deadline_ms: u64 = 0,
};

// ---------------------------------------------------------------------------
// Deterministic request hashes and confirmation tokens

const Hasher = struct {
    h: u64 = 14695981039346656037,

    fn byte(self: *Hasher, value: u8) void {
        self.h = (self.h ^ @as(u64, value)) *% 1099511628211;
    }

    fn u64le(self: *Hasher, value: u64) void {
        var x = value;
        var i: usize = 0;
        while (i < 8) : (i += 1) {
            self.byte(@truncate(x & 0xff));
            x >>= 8;
        }
    }

    fn boolean(self: *Hasher, value: bool) void {
        self.byte(if (value) 1 else 0);
    }

    fn optionalU64(self: *Hasher, value: ?u64) void {
        if (value) |v| {
            self.byte(1);
            self.u64le(v);
        } else {
            self.byte(0);
        }
    }

    fn text(self: *Hasher, value: []const u8) void {
        self.u64le(@as(u64, @intCast(value.len)));
        for (value) |b| self.byte(b);
    }

    fn scope(self: *Hasher, value: Scope) void {
        self.byte(switch (value.kind) {
            .global => 0,
            .vlan => 1,
            .group => 2,
            .device => 3,
        });
        self.u64le(@as(u64, value.id));
    }

    fn source(self: *Hasher, value: RuleSource) void {
        self.byte(switch (value) {
            .device => 0,
            .group => 1,
            .vlan => 2,
            .global_manual => 3,
            .subscription => 4,
        });
    }
};

fn optionalScopeHash(h: *Hasher, value: ?Scope) void {
    if (value) |scope| {
        h.byte(1);
        h.scope(scope);
    } else {
        h.byte(0);
    }
}

fn hashRuleRequest(h: *Hasher, req: RuleRequest) void {
    h.scope(req.scope);
    h.boolean(req.subtree);
    h.text(req.domain);
    h.optionalU64(req.duration_ms);
}

fn requestHash(operation: Operation) u64 {
    var h = Hasher{};
    h.optionalU64(operation.expected_revision);
    h.optionalU64(operation.deadline_ms);
    switch (operation.op) {
        .allow => |req| {
            h.byte(1);
            hashRuleRequest(&h, req);
        },
        .deny => |req| {
            h.byte(2);
            hashRuleRequest(&h, req);
        },
        .remove => |target| {
            h.byte(3);
            switch (target) {
                .rule_id => |id| {
                    h.byte(0);
                    h.u64le(id);
                },
                .exception_id => |id| {
                    h.byte(1);
                    h.u64le(id);
                },
                .rule_key => |key| {
                    h.byte(2);
                    h.scope(key.scope);
                    if (key.source) |src| {
                        h.byte(1);
                        h.source(src);
                    } else {
                        h.byte(0);
                    }
                    h.boolean(key.subtree);
                    h.text(key.domain);
                },
            }
        },
        .pause => |req| {
            h.byte(4);
            h.scope(req.scope);
            h.optionalU64(req.duration_ms);
        },
        .@"resume" => |req| {
            h.byte(5);
            h.optionalU64(req.pause_id);
            optionalScopeHash(&h, req.scope);
        },
        .flush => h.byte(6),
        .refresh => h.byte(7),
    }
    return h.h;
}

fn confirmationToken(request_hash: u64, base_revision: u64, expires_at_ms: u64) u64 {
    var h = Hasher{};
    h.u64le(request_hash);
    h.u64le(base_revision);
    h.u64le(expires_at_ms);
    h.byte(0xc3);
    const token = h.h;
    return if (token == 0) 1 else token;
}

// ---------------------------------------------------------------------------
// Slice copy helpers (all bounded by Limits)

fn freeOwned(comptime T: type, allocator: std.mem.Allocator, slice: []const T) void {
    if (slice.len > 0) allocator.free(slice);
}

fn cloneRules(allocator: std.mem.Allocator, source: []const Rule) error{OutOfMemory}![]const Rule {
    if (source.len == 0) return &.{};
    return try allocator.dupe(Rule, source);
}

fn appendRule(allocator: std.mem.Allocator, source: []const Rule, item: Rule) error{OutOfMemory}![]const Rule {
    const out = try allocator.alloc(Rule, source.len + 1);
    if (source.len > 0) @memcpy(out[0..source.len], source);
    out[source.len] = item;
    return out;
}

fn ruleRemoved(rule: Rule, remove_id: ?u64, key: ?*const ParsedRuleKey) bool {
    if (remove_id) |id| {
        if (rule.id == id) return true;
    }
    if (key) |k| {
        if (Scope.eql(rule.scope, k.scope) and rule.source == k.source and rule.subtree == k.subtree and rule.domain.eql(&k.domain)) {
            return true;
        }
    }
    return false;
}

fn copyRulesRemoving(
    allocator: std.mem.Allocator,
    source: []const Rule,
    remove_id: ?u64,
    key: ?*const ParsedRuleKey,
) error{OutOfMemory}![]const Rule {
    var keep: usize = 0;
    for (source) |rule| {
        if (!ruleRemoved(rule, remove_id, key)) keep += 1;
    }
    if (keep == 0) return &.{};
    const out = try allocator.alloc(Rule, keep);
    var index: usize = 0;
    for (source) |rule| {
        if (!ruleRemoved(rule, remove_id, key)) {
            out[index] = rule;
            index += 1;
        }
    }
    return out;
}

fn copyExceptions(
    allocator: std.mem.Allocator,
    source: []const Exception,
    now_ms: u64,
    add: ?Exception,
    remove_id: ?u64,
) error{OutOfMemory}![]const Exception {
    var keep: usize = 0;
    for (source) |exception| {
        if (exception.expires_boottime_ms <= now_ms) continue;
        if (remove_id) |id| {
            if (exception.id == id) continue;
        }
        keep += 1;
    }
    const total = keep + (if (add != null) @as(usize, 1) else 0);
    if (total == 0) return &.{};
    const out = try allocator.alloc(Exception, total);
    var index: usize = 0;
    for (source) |exception| {
        if (exception.expires_boottime_ms <= now_ms) continue;
        if (remove_id) |id| {
            if (exception.id == id) continue;
        }
        out[index] = exception;
        index += 1;
    }
    if (add) |exception| {
        out[index] = exception;
        index += 1;
    }
    return out;
}

fn pauseRemoved(pause: Pause, remove_id: ?u64, remove_scope: ?Scope) bool {
    if (remove_id) |id| {
        if (pause.id == id) return true;
    }
    if (remove_scope) |scope| {
        if (Scope.eql(pause.scope, scope)) return true;
    }
    return false;
}

fn copyPauses(
    allocator: std.mem.Allocator,
    source: []const Pause,
    now_ms: u64,
    add: ?Pause,
    remove_id: ?u64,
    remove_scope: ?Scope,
) error{OutOfMemory}![]const Pause {
    var keep: usize = 0;
    for (source) |pause| {
        if (pause.deadline_boottime_ms <= now_ms) continue;
        if (pauseRemoved(pause, remove_id, remove_scope)) continue;
        keep += 1;
    }
    const total = keep + (if (add != null) @as(usize, 1) else 0);
    if (total == 0) return &.{};
    const out = try allocator.alloc(Pause, total);
    var index: usize = 0;
    for (source) |pause| {
        if (pause.deadline_boottime_ms <= now_ms) continue;
        if (pauseRemoved(pause, remove_id, remove_scope)) continue;
        out[index] = pause;
        index += 1;
    }
    if (add) |pause| {
        out[index] = pause;
        index += 1;
    }
    return out;
}

fn countActivePauses(source: []const Pause, now_ms: u64) usize {
    var count: usize = 0;
    for (source) |pause| {
        if (pause.deadline_boottime_ms > now_ms) count += 1;
    }
    return count;
}

fn countActiveExceptions(source: []const Exception, now_ms: u64) usize {
    var count: usize = 0;
    for (source) |exception| {
        if (exception.expires_boottime_ms > now_ms) count += 1;
    }
    return count;
}

fn hasActiveException(source: []const Exception, now_ms: u64, id: u64) bool {
    for (source) |exception| {
        if (exception.id == id and exception.expires_boottime_ms > now_ms) return true;
    }
    return false;
}

fn countRemovedActivePauses(source: []const Pause, now_ms: u64, remove_id: ?u64, remove_scope: ?Scope) usize {
    var count: usize = 0;
    for (source) |pause| {
        if (pause.deadline_boottime_ms <= now_ms) continue;
        if (pauseRemoved(pause, remove_id, remove_scope)) count += 1;
    }
    return count;
}

// ---------------------------------------------------------------------------
// Engine state

const IdemEntry = struct {
    op_id: u64 = 0,
    request_hash: u64 = 0,
    result: OpResult = .{},
};

const PendingConfirmation = struct {
    op_id: u64 = 0,
    request_hash: u64 = 0,
    base_revision: u64 = 0,
    token: u64 = 0,
    expires_at_ms: u64 = 0,
};

const StateMutex = struct {
    held: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    fn lock(self: *StateMutex) void {
        while (self.held.swap(true, .acquire)) {
            std.atomic.spinLoopHint();
        }
    }

    fn unlock(self: *StateMutex) void {
        self.held.store(false, .release);
    }
};

fn rejectedResult(revision: u64, reason: RejectReason) OpResult {
    return .{
        .status = .rejected,
        .reason = reason,
        .revision = revision,
    };
}

fn conflictResult(revision: u64, reason: RejectReason) OpResult {
    return .{
        .status = .conflict,
        .reason = reason,
        .revision = revision,
    };
}

pub const PolicyEngine = struct {
    allocator: std.mem.Allocator,
    limits: Limits,
    mutex: StateMutex = .{},
    current: *Snapshot,
    next_id: u64 = 1,
    flush_epoch: u64 = 0,
    refresh_epoch: u64 = 0,
    idem_storage: []IdemEntry,
    idem_count: usize = 0,
    pending_storage: []PendingConfirmation,
    pending_count: usize = 0,

    pub fn init(allocator: std.mem.Allocator, limits: Limits) ConfigError!PolicyEngine {
        return initWithConfig(allocator, limits, &.{});
    }

    pub fn initWithConfig(allocator: std.mem.Allocator, limits: Limits, specs: []const RuleSpec) ConfigError!PolicyEngine {
        limits.validate() catch {
            return error.InvalidLimits;
        };
        const snapshot = try createInitialSnapshot(allocator, limits, specs);
        errdefer snapshot.release();

        const idem_storage = try allocator.alloc(IdemEntry, limits.max_idempotency);
        errdefer allocator.free(idem_storage);
        const pending_storage = try allocator.alloc(PendingConfirmation, limits.max_pending_confirmations);
        errdefer allocator.free(pending_storage);

        return .{
            .allocator = allocator,
            .limits = limits,
            .current = snapshot,
            .next_id = @as(u64, @intCast(specs.len)) + 1,
            .idem_storage = idem_storage,
            .pending_storage = pending_storage,
        };
    }

    pub fn deinit(self: *PolicyEngine) void {
        self.mutex.lock();
        self.current.release();
        self.mutex.unlock();
        if (self.idem_storage.len > 0) self.allocator.free(self.idem_storage);
        if (self.pending_storage.len > 0) self.allocator.free(self.pending_storage);
        self.idem_count = 0;
        self.pending_count = 0;
    }

    pub fn acquire(self: *PolicyEngine) SnapshotRef {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.current.retain();
        return .{ .ptr = self.current };
    }

    pub fn evaluate(
        self: *PolicyEngine,
        ctx: QueryContext,
        original: DnsName,
        aliases: []const DnsName,
        now: Now,
    ) Decision {
        var ref = self.acquire();
        defer ref.release();
        return ref.evaluate(ctx, original, aliases, now);
    }

    pub fn currentRevision(self: *PolicyEngine) u64 {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.current.revision;
    }

    pub fn apply(self: *PolicyEngine, operation: Operation, now: Now) ApplyError!OpResult {
        self.mutex.lock();
        defer self.mutex.unlock();

        const revision = self.current.revision;

        if (operation.op_id == 0) {
            return rejectedResult(revision, .invalid_operation_id);
        }

        const req_hash = requestHash(operation);

        // Terminal idempotency lookup happens before revision/deadline checks
        // so a duplicate delivery returns the original outcome and never
        // recreates or extends a pause.
        if (self.findIdem(operation.op_id)) |index| {
            const entry = self.idem_storage[index];
            if (entry.request_hash == req_hash) {
                return self.duplicateResult(entry.result);
            }
            return conflictResult(revision, .operation_conflict);
        }

        // Conflict/idempotency checks above must run before token validation so
        // a changed operation with the same ID is reported as a conflict, not a
        // generic field error. A new operation still cannot smuggle a token into
        // a request class that requires no confirmation.
        if (operation.confirm_token != null and !requiresConfirmation(operation.op)) {
            return rejectedResult(revision, .invalid_request);
        }

        var confirming = false;
        var pending_index: ?usize = null;

        if (operation.confirm_token) |token| {
            if (self.findPending(operation.op_id)) |index| {
                const pending = self.pending_storage[index];
                if (pending.request_hash != req_hash) {
                    return conflictResult(revision, .operation_conflict);
                }
                if (pending.base_revision != revision or
                    (operation.expected_revision != null and operation.expected_revision.? != revision))
                {
                    self.removePendingAt(index);
                    return .{ .status = .stale_revision, .revision = revision };
                }
                if (operation.deadline_ms != null and now.boottime_ms >= operation.deadline_ms.?) {
                    self.removePendingAt(index);
                    return .{ .status = .expired, .revision = revision };
                }
                if (now.boottime_ms >= pending.expires_at_ms) {
                    self.removePendingAt(index);
                    return .{ .status = .expired, .revision = revision };
                }
                if (token != pending.token) {
                    return rejectedResult(revision, .confirmation_invalid);
                }
                confirming = true;
                pending_index = index;
            } else if (requiresConfirmation(operation.op)) {
                return rejectedResult(revision, .confirmation_invalid);
            }
        } else {
            if (self.findPending(operation.op_id)) |index| {
                const pending = self.pending_storage[index];
                if (pending.request_hash != req_hash) {
                    return conflictResult(revision, .operation_conflict);
                }
                if (pending.base_revision != revision) {
                    self.removePendingAt(index);
                    return .{ .status = .stale_revision, .revision = revision };
                }
                if (operation.deadline_ms != null and now.boottime_ms >= operation.deadline_ms.?) {
                    self.removePendingAt(index);
                    return .{ .status = .expired, .revision = revision };
                }
                if (now.boottime_ms >= pending.expires_at_ms) {
                    self.removePendingAt(index);
                    return .{ .status = .expired, .revision = revision };
                }
                return .{
                    .status = .needs_confirmation,
                    .revision = revision,
                    .confirmation = .{
                        .token = pending.token,
                        .request_hash = pending.request_hash,
                        .base_revision = pending.base_revision,
                        .expires_at_ms = pending.expires_at_ms,
                    },
                };
            }
        }

        if (!confirming) {
            if (operation.expected_revision) |expected| {
                if (expected != revision) {
                    return .{ .status = .stale_revision, .revision = revision };
                }
            }
            if (operation.deadline_ms) |deadline| {
                if (now.boottime_ms >= deadline) {
                    return .{ .status = .expired, .revision = revision };
                }
            }
        }

        if (self.validateSyntax(operation.op, now)) |reason| {
            if (pending_index) |index| self.removePendingAt(index);
            return rejectedResult(revision, reason);
        }

        if (!confirming and requiresConfirmation(operation.op)) {
            self.pruneExpiredPending(now.boottime_ms);
            if (self.pending_count >= self.limits.max_pending_confirmations or
                self.pending_count >= self.pending_storage.len)
            {
                return rejectedResult(revision, .confirmation_table_full);
            }
            const ttl_deadline = addChecked(now.boottime_ms, self.limits.confirmation_ttl_ms) orelse {
                return rejectedResult(revision, .overflow);
            };
            var expires_at = ttl_deadline;
            if (operation.deadline_ms) |command_deadline| {
                if (command_deadline < expires_at) expires_at = command_deadline;
            }
            const token = confirmationToken(req_hash, revision, expires_at);
            self.pending_storage[self.pending_count] = .{
                .op_id = operation.op_id,
                .request_hash = req_hash,
                .base_revision = revision,
                .token = token,
                .expires_at_ms = expires_at,
            };
            self.pending_count += 1;
            return .{
                .status = .needs_confirmation,
                .revision = revision,
                .confirmation = .{
                    .token = token,
                    .request_hash = req_hash,
                    .base_revision = revision,
                    .expires_at_ms = expires_at,
                },
            };
        }

        if (self.idem_count >= self.limits.max_idempotency or self.idem_count >= self.idem_storage.len) {
            if (pending_index) |index| self.removePendingAt(index);
            return rejectedResult(revision, .idempotency_full);
        }

        const result = try self.executeOperation(operation.op, now, revision);

        if (pending_index) |index| self.removePendingAt(index);

        if (result.status == .applied) {
            self.recordIdem(operation.op_id, req_hash, result);
        }
        return result;
    }

    /// Simulate daemon restart: persistent rules survive, temporary exceptions
    /// and pauses are cleared, pending confirmations are discarded, and the
    /// revision increases. The idempotency ledger is retained so a redelivered
    /// operation ID cannot recreate or extend a cleared pause. Existing snapshot
    /// references remain valid and continue to observe the pre-restart view.
    pub fn restart(self: *PolicyEngine) RestartError!void {
        self.mutex.lock();
        defer self.mutex.unlock();

        const current = self.current;
        const next_revision = addChecked(current.revision, 1) orelse return error.Overflow;
        const new_rules = try cloneRules(self.allocator, current.rules);
        errdefer freeOwned(Rule, self.allocator, new_rules);
        const snapshot = try Snapshot.createOwned(
            self.allocator,
            self.limits,
            next_revision,
            new_rules,
            &.{},
            &.{},
        );
        self.publish(snapshot);
        self.pending_count = 0;
    }

    // -----------------------------------------------------------------------
    // Internal state helpers

    fn publish(self: *PolicyEngine, snapshot: *Snapshot) void {
        const old = self.current;
        self.current = snapshot;
        old.release();
    }

    fn findIdem(self: *const PolicyEngine, op_id: u64) ?usize {
        var index: usize = 0;
        while (index < self.idem_count) : (index += 1) {
            if (self.idem_storage[index].op_id == op_id) return index;
        }
        return null;
    }

    fn recordIdem(self: *PolicyEngine, op_id: u64, request_hash_value: u64, result: OpResult) void {
        if (self.idem_count >= self.limits.max_idempotency or self.idem_count >= self.idem_storage.len) return;
        self.idem_storage[self.idem_count] = .{
            .op_id = op_id,
            .request_hash = request_hash_value,
            .result = result,
        };
        self.idem_count += 1;
    }

    fn duplicateResult(self: *const PolicyEngine, stored: OpResult) OpResult {
        var result = stored;
        result.status = .duplicate;
        result.original_status = stored.status;
        result.revision = self.current.revision;
        result.changed = false;
        result.effect = .none;
        result.confirmation = null;
        result.reason = null;
        return result;
    }

    fn findPending(self: *const PolicyEngine, op_id: u64) ?usize {
        var index: usize = 0;
        while (index < self.pending_count) : (index += 1) {
            if (self.pending_storage[index].op_id == op_id) return index;
        }
        return null;
    }

    fn removePendingAt(self: *PolicyEngine, index: usize) void {
        var current = index;
        while (current + 1 < self.pending_count) : (current += 1) {
            self.pending_storage[current] = self.pending_storage[current + 1];
        }
        self.pending_count -= 1;
    }

    fn pruneExpiredPending(self: *PolicyEngine, now_ms: u64) void {
        var index: usize = 0;
        while (index < self.pending_count) {
            if (now_ms >= self.pending_storage[index].expires_at_ms) {
                self.removePendingAt(index);
            } else {
                index += 1;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Validation and parsing

    fn parseName(input: []const u8, out: *DnsName) ?RejectReason {
        const parsed = DnsName.initCanonical(input) catch {
            return .invalid_name;
        };
        out.* = parsed;
        return null;
    }

    fn parseRuleRequest(self: *const PolicyEngine, req: RuleRequest, now: Now, out: *ParsedRuleRequest) ?RejectReason {
        if (!validateScope(req.scope)) return .invalid_scope;
        var domain: DnsName = .{};
        if (parseName(req.domain, &domain)) |reason| return reason;
        var duration: ?u64 = null;
        var deadline: ?u64 = null;
        if (req.duration_ms) |value| {
            if (value == 0 or value > self.limits.max_duration_ms) return .invalid_duration;
            deadline = addChecked(now.boottime_ms, value) orelse return .overflow;
            duration = value;
        }
        out.* = .{
            .scope = req.scope,
            .subtree = req.subtree,
            .domain = domain,
            .duration_ms = duration,
            .deadline_ms = deadline,
        };
        return null;
    }

    fn parsePauseRequest(self: *const PolicyEngine, req: PauseRequest, now: Now, out: *ParsedPauseRequest) ?RejectReason {
        if (!validateScope(req.scope)) return .invalid_scope;
        const duration = req.duration_ms orelse return .invalid_duration;
        if (duration == 0 or duration > self.limits.max_duration_ms) return .invalid_duration;
        const deadline = addChecked(now.boottime_ms, duration) orelse return .overflow;
        out.* = .{
            .scope = req.scope,
            .deadline_ms = deadline,
        };
        return null;
    }

    fn parseRuleKey(key: RuleKeyRequest, out: *ParsedRuleKey) ?RejectReason {
        if (!validateScope(key.scope)) return .invalid_scope;
        const source = if (key.source) |src| src else manualSourceForScope(key.scope);
        if (!sourceMatchesScope(source, key.scope)) return .invalid_source;
        var domain: DnsName = .{};
        if (parseName(key.domain, &domain)) |reason| return reason;
        out.* = .{
            .scope = key.scope,
            .source = source,
            .subtree = key.subtree,
            .domain = domain,
        };
        return null;
    }

    fn validateResume(req: ResumeRequest) ?RejectReason {
        if (req.pause_id == null and req.scope == null) return .invalid_request;
        if (req.pause_id) |id| {
            if (id == 0) return .invalid_request;
        }
        if (req.scope) |scope| {
            if (!validateScope(scope)) return .invalid_scope;
        }
        return null;
    }

    fn validateSyntax(self: *const PolicyEngine, op: Op, now: Now) ?RejectReason {
        var parsed_rule: ParsedRuleRequest = .{};
        var parsed_pause: ParsedPauseRequest = .{};
        var parsed_key: ParsedRuleKey = .{};
        return switch (op) {
            .allow, .deny => |req| self.parseRuleRequest(req, now, &parsed_rule),
            .remove => |target| switch (target) {
                .rule_id => |id| if (id == 0) .invalid_request else null,
                .exception_id => |id| if (id == 0) .invalid_request else null,
                .rule_key => |key| parseRuleKey(key, &parsed_key),
            },
            .pause => |req| self.parsePauseRequest(req, now, &parsed_pause),
            .@"resume" => |req| validateResume(req),
            .flush => null,
            .refresh => null,
        };
    }

    // -----------------------------------------------------------------------
    // Execution

    fn executeOperation(self: *PolicyEngine, op: Op, now: Now, revision: u64) ApplyError!OpResult {
        return switch (op) {
            .allow => |req| self.executeRuleRequest(.allow, req, now, revision),
            .deny => |req| self.executeRuleRequest(.deny, req, now, revision),
            .remove => |target| self.executeRemove(target, now, revision),
            .pause => |req| self.executePause(req, now, revision),
            .@"resume" => |req| self.executeResume(req, now, revision),
            .flush => self.executeFlush(revision),
            .refresh => self.executeRefresh(revision),
        };
    }

    fn executeRuleRequest(
        self: *PolicyEngine,
        action: RuleAction,
        req: RuleRequest,
        now: Now,
        revision: u64,
    ) ApplyError!OpResult {
        var parsed: ParsedRuleRequest = .{};
        if (self.parseRuleRequest(req, now, &parsed)) |reason| {
            return rejectedResult(revision, reason);
        }
        const current = self.current;

        if (parsed.duration_ms == null) {
            for (current.rules) |rule| {
                if (Scope.eql(rule.scope, parsed.scope) and
                    rule.source == manualSourceForScope(parsed.scope) and
                    rule.subtree == parsed.subtree and
                    rule.domain.eql(&parsed.domain))
                {
                    return conflictResult(revision, .duplicate_rule);
                }
            }
            if (current.rules.len >= self.limits.max_rules) {
                return rejectedResult(revision, .too_many_rules);
            }
            if (self.next_id == max_u64) return rejectedResult(revision, .overflow);
            const next_revision = addChecked(revision, 1) orelse return rejectedResult(revision, .overflow);

            const new_rule = Rule{
                .id = self.next_id,
                .source = manualSourceForScope(parsed.scope),
                .scope = parsed.scope,
                .action = action,
                .domain = parsed.domain,
                .subtree = parsed.subtree,
                .revision = next_revision,
                .expires_boottime_ms = null,
            };

            const new_rules = try appendRule(self.allocator, current.rules, new_rule);
            errdefer freeOwned(Rule, self.allocator, new_rules);
            const new_exceptions = try copyExceptions(self.allocator, current.exceptions, now.boottime_ms, null, null);
            errdefer freeOwned(Exception, self.allocator, new_exceptions);
            const new_pauses = try copyPauses(self.allocator, current.pauses, now.boottime_ms, null, null, null);
            errdefer freeOwned(Pause, self.allocator, new_pauses);

            const snapshot = try Snapshot.createOwned(
                self.allocator,
                self.limits,
                next_revision,
                new_rules,
                new_exceptions,
                new_pauses,
            );
            self.publish(snapshot);
            self.next_id += 1;
            return .{
                .status = .applied,
                .revision = next_revision,
                .changed = true,
                .rule_id = new_rule.id,
            };
        }

        const deadline = parsed.deadline_ms.?;
        for (current.exceptions) |exception| {
            if (exception.expires_boottime_ms > now.boottime_ms and
                Scope.eql(exception.scope, parsed.scope) and
                exception.subtree == parsed.subtree and
                exception.domain.eql(&parsed.domain))
            {
                return conflictResult(revision, .duplicate_exception);
            }
        }
        if (countActiveExceptions(current.exceptions, now.boottime_ms) >= self.limits.max_exceptions) {
            return rejectedResult(revision, .too_many_exceptions);
        }
        if (self.next_id == max_u64) return rejectedResult(revision, .overflow);
        const next_revision = addChecked(revision, 1) orelse return rejectedResult(revision, .overflow);

        const new_exception = Exception{
            .id = self.next_id,
            .scope = parsed.scope,
            .action = action,
            .subtree = parsed.subtree,
            .domain = parsed.domain,
            .expires_boottime_ms = deadline,
        };

        const new_rules = try cloneRules(self.allocator, current.rules);
        errdefer freeOwned(Rule, self.allocator, new_rules);
        const new_exceptions = try copyExceptions(self.allocator, current.exceptions, now.boottime_ms, new_exception, null);
        errdefer freeOwned(Exception, self.allocator, new_exceptions);
        const new_pauses = try copyPauses(self.allocator, current.pauses, now.boottime_ms, null, null, null);
        errdefer freeOwned(Pause, self.allocator, new_pauses);

        const snapshot = try Snapshot.createOwned(
            self.allocator,
            self.limits,
            next_revision,
            new_rules,
            new_exceptions,
            new_pauses,
        );
        self.publish(snapshot);
        self.next_id += 1;
        return .{
            .status = .applied,
            .revision = next_revision,
            .changed = true,
            .exception_id = new_exception.id,
            .exception_deadline_ms = deadline,
        };
    }

    fn executeRemove(self: *PolicyEngine, target: RemoveTarget, now: Now, revision: u64) ApplyError!OpResult {
        const current = self.current;
        var remove_rule_id: ?u64 = null;
        var remove_exception_id: ?u64 = null;
        var parsed_key: ParsedRuleKey = .{};
        var key_pointer: ?*const ParsedRuleKey = null;
        var rule_found = false;

        switch (target) {
            .rule_id => |id| {
                if (id == 0) return rejectedResult(revision, .invalid_request);
                remove_rule_id = id;
                for (current.rules) |rule| {
                    if (rule.id == id) {
                        rule_found = true;
                        break;
                    }
                }
                if (!rule_found) {
                    return .{ .status = .applied, .revision = revision, .changed = false, .removed = 0 };
                }
            },
            .exception_id => |id| {
                if (id == 0) return rejectedResult(revision, .invalid_request);
                if (!hasActiveException(current.exceptions, now.boottime_ms, id)) {
                    return .{ .status = .applied, .revision = revision, .changed = false, .removed = 0 };
                }
                remove_exception_id = id;
            },
            .rule_key => |key| {
                if (parseRuleKey(key, &parsed_key)) |reason| return rejectedResult(revision, reason);
                key_pointer = &parsed_key;
                for (current.rules) |rule| {
                    if (ruleRemoved(rule, null, key_pointer)) {
                        rule_found = true;
                        break;
                    }
                }
                if (!rule_found) {
                    return .{ .status = .applied, .revision = revision, .changed = false, .removed = 0 };
                }
            },
        }

        const next_revision = addChecked(revision, 1) orelse return rejectedResult(revision, .overflow);

        const new_rules = if (rule_found or remove_rule_id != null)
            try copyRulesRemoving(self.allocator, current.rules, remove_rule_id, key_pointer)
        else
            try cloneRules(self.allocator, current.rules);
        errdefer freeOwned(Rule, self.allocator, new_rules);
        const new_exceptions = try copyExceptions(self.allocator, current.exceptions, now.boottime_ms, null, remove_exception_id);
        errdefer freeOwned(Exception, self.allocator, new_exceptions);
        const new_pauses = try copyPauses(self.allocator, current.pauses, now.boottime_ms, null, null, null);
        errdefer freeOwned(Pause, self.allocator, new_pauses);

        const snapshot = try Snapshot.createOwned(
            self.allocator,
            self.limits,
            next_revision,
            new_rules,
            new_exceptions,
            new_pauses,
        );
        self.publish(snapshot);
        return .{
            .status = .applied,
            .revision = next_revision,
            .changed = true,
            .removed = 1,
        };
    }

    fn executePause(self: *PolicyEngine, req: PauseRequest, now: Now, revision: u64) ApplyError!OpResult {
        var parsed: ParsedPauseRequest = .{};
        if (self.parsePauseRequest(req, now, &parsed)) |reason| {
            return rejectedResult(revision, reason);
        }
        const current = self.current;
        if (countActivePauses(current.pauses, now.boottime_ms) >= self.limits.max_pauses) {
            return rejectedResult(revision, .too_many_pauses);
        }
        if (self.next_id == max_u64) return rejectedResult(revision, .overflow);
        const next_revision = addChecked(revision, 1) orelse return rejectedResult(revision, .overflow);

        const new_pause = Pause{
            .id = self.next_id,
            .scope = parsed.scope,
            .deadline_boottime_ms = parsed.deadline_ms,
            .revision = next_revision,
        };

        const new_rules = try cloneRules(self.allocator, current.rules);
        errdefer freeOwned(Rule, self.allocator, new_rules);
        const new_exceptions = try copyExceptions(self.allocator, current.exceptions, now.boottime_ms, null, null);
        errdefer freeOwned(Exception, self.allocator, new_exceptions);
        const new_pauses = try copyPauses(self.allocator, current.pauses, now.boottime_ms, new_pause, null, null);
        errdefer freeOwned(Pause, self.allocator, new_pauses);

        const snapshot = try Snapshot.createOwned(
            self.allocator,
            self.limits,
            next_revision,
            new_rules,
            new_exceptions,
            new_pauses,
        );
        self.publish(snapshot);
        self.next_id += 1;
        return .{
            .status = .applied,
            .revision = next_revision,
            .changed = true,
            .pause_id = new_pause.id,
            .pause_deadline_ms = new_pause.deadline_boottime_ms,
        };
    }

    fn executeResume(self: *PolicyEngine, req: ResumeRequest, now: Now, revision: u64) ApplyError!OpResult {
        if (validateResume(req)) |reason| return rejectedResult(revision, reason);
        const current = self.current;
        var remove_id: ?u64 = null;
        var remove_scope: ?Scope = null;
        if (req.pause_id) |id| {
            remove_id = id;
        } else {
            remove_scope = req.scope.?;
        }

        const removed_count = countRemovedActivePauses(current.pauses, now.boottime_ms, remove_id, remove_scope);
        if (removed_count == 0) {
            return .{ .status = .applied, .revision = revision, .changed = false, .removed = 0 };
        }

        const next_revision = addChecked(revision, 1) orelse return rejectedResult(revision, .overflow);

        const new_rules = try cloneRules(self.allocator, current.rules);
        errdefer freeOwned(Rule, self.allocator, new_rules);
        const new_exceptions = try copyExceptions(self.allocator, current.exceptions, now.boottime_ms, null, null);
        errdefer freeOwned(Exception, self.allocator, new_exceptions);
        const new_pauses = try copyPauses(self.allocator, current.pauses, now.boottime_ms, null, remove_id, remove_scope);
        errdefer freeOwned(Pause, self.allocator, new_pauses);

        const snapshot = try Snapshot.createOwned(
            self.allocator,
            self.limits,
            next_revision,
            new_rules,
            new_exceptions,
            new_pauses,
        );
        self.publish(snapshot);
        return .{
            .status = .applied,
            .revision = next_revision,
            .changed = true,
            .removed = removed_count,
        };
    }

    fn executeFlush(self: *PolicyEngine, revision: u64) ApplyError!OpResult {
        if (self.flush_epoch == max_u64) return rejectedResult(revision, .overflow);
        self.flush_epoch += 1;
        return .{
            .status = .applied,
            .revision = revision,
            .changed = false,
            .effect = .{ .flush = self.flush_epoch },
        };
    }

    fn executeRefresh(self: *PolicyEngine, revision: u64) ApplyError!OpResult {
        if (self.refresh_epoch == max_u64) return rejectedResult(revision, .overflow);
        self.refresh_epoch += 1;
        return .{
            .status = .applied,
            .revision = revision,
            .changed = false,
            .effect = .{ .refresh = self.refresh_epoch },
        };
    }
};

fn requiresConfirmation(op: Op) bool {
    return switch (op) {
        .allow, .deny => |req| req.duration_ms == null or req.subtree or req.scope.kind != .device,
        .pause => |req| req.scope.kind == .global,
        .remove => false,
        .@"resume" => false,
        .flush => false,
        .refresh => false,
    };
}

fn createInitialSnapshot(
    allocator: std.mem.Allocator,
    limits: Limits,
    specs: []const RuleSpec,
) ConfigError!*Snapshot {
    if (specs.len > limits.max_rules) return error.TooManyRules;

    var owned_rules: []const Rule = &.{};
    errdefer if (owned_rules.len > 0) allocator.free(owned_rules);

    if (specs.len > 0) {
        const tmp = try allocator.alloc(Rule, specs.len);
        owned_rules = tmp;
        var index: usize = 0;
        while (index < specs.len) : (index += 1) {
            const spec = specs[index];
            if (!validateScope(spec.scope)) return error.InvalidScope;
            if (!sourceMatchesScope(spec.source, spec.scope)) return error.InvalidSource;
            const domain = try DnsName.initCanonical(spec.domain);

            var previous: usize = 0;
            while (previous < index) : (previous += 1) {
                if (Scope.eql(tmp[previous].scope, spec.scope) and
                    tmp[previous].source == spec.source and
                    tmp[previous].subtree == spec.subtree and
                    tmp[previous].domain.eql(&domain))
                {
                    return error.DuplicateRule;
                }
            }

            tmp[index] = Rule{
                .id = @as(u64, @intCast(index + 1)),
                .source = spec.source,
                .scope = spec.scope,
                .action = spec.action,
                .domain = domain,
                .subtree = spec.subtree,
                .revision = 0,
                .expires_boottime_ms = null,
            };
        }
    }

    return try Snapshot.createOwned(allocator, limits, 0, owned_rules, &.{}, &.{});
}
