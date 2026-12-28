const std = @import("std");
const home = @import("home");

pub const PublicId = home.PublicId;

pub const default_control_grant_ttl_ms: u64 = 15 * 60 * 1000;
pub const max_control_grant_ttl_ms: u64 = 15 * 60 * 1000;
pub const max_freshness_token_ttl_ms: u64 = 10 * 1000;

pub const Reason = enum {
    none,
    invalid_request,
    toggle_not_allowed,
    relative_not_allowed,
    action_list_not_allowed,
    invalid_value,
    unknown_target,
    target_unavailable,
    read_only,
    writes_disabled,
    target_not_allowed,
    denied,
    value_not_allowed,
    remote_disabled,
    remote_target_not_allowed,
    grant_missing,
    grant_expired,
    grant_revoked,
    freshness_expired,
    stale_revision,
    deadline_expired,
    duplicate_id,
    conflict,
    busy,
    outstanding_command,
    persistence_failed,
    driver_rejected,
    driver_unsupported,
    driver_offline,
    driver_error,
    readback_failed,
    readback_mismatch,
    partial_failure,
    reconciled_after_restart,
    write_only_assumed,
    climate_disabled,
    climate_locked_out,
    climate_protection,
    climate_restriction,
    climate_conflicting_room,
    climate_unverified,
    climate_group_status_stale,
    climate_setpoint_required,
    climate_unsupported_mode,
    manual_override,
    cancelled,
};

pub const PrincipalKind = enum {
    local_owner,
    local_user,
    remote,
    ai,
    rule,
    system,
};

pub const Channel = enum {
    local,
    remote,
    ai,
    rule,
};

pub const Principal = struct {
    id: [16]u8 = @splat(0),
    kind: PrincipalKind = .local_owner,

    pub fn eql(a: Principal, b: Principal) bool {
        return a.kind == b.kind and std.mem.eql(u8, &a.id, &b.id);
    }

    pub fn localOwner(id: [16]u8) Principal {
        return .{ .id = id, .kind = .local_owner };
    }
};

pub const Actor = struct {
    principal: Principal = .{},
    channel: Channel = .local,
    connection_id: ?[16]u8 = null,
    grant_id: ?[16]u8 = null,
    credential: [32]u8 = @splat(0),

    pub fn localOwner() Actor {
        return .{
            .principal = .{ .kind = .local_owner },
            .channel = .local,
        };
    }

    pub fn remote(
        principal: Principal,
        connection_id: [16]u8,
        credential: [32]u8,
    ) Actor {
        return .{
            .principal = principal,
            .channel = .remote,
            .connection_id = connection_id,
            .credential = credential,
        };
    }
};

pub const max_rgb_values = 64;

pub const ValueConstraint = union(enum) {
    any,
    boolean: bool,
    integer_range: struct {
        min: i64,
        max: i64,
    },
    symbols: []const []const u8,
    rgb: []const [3]u8,
};

pub const ValueDomain = struct {
    writable: bool = false,
    kind: home.Kind = .power,
    has_enum: bool = false,
    symbols: [8][]const u8 = undefined,
    symbol_count: u8 = 0,
    only_bool: ?bool = null,
    is_rgb: bool = false,
    colors: [max_rgb_values][3]u8 = undefined,
    color_count: u8 = 0,
    min: ?i64 = null,
    max: ?i64 = null,
    step: ?i64 = null,

    pub fn accepts(self: *const ValueDomain, value: home.Value) bool {
        if (!self.writable) return false;
        home.validateValue(self.kind, value) catch return false;

        if (self.has_enum) {
            const symbol = switch (value) {
                .symbol => |symbol| symbol,
                else => return false,
            };
            for (self.symbols[0..self.symbol_count]) |allowed| {
                if (std.mem.eql(u8, allowed, symbol)) return true;
            }
            return false;
        }
        if (self.is_rgb) {
            if (value != .rgb) return false;
            if (self.color_count == 0) return true; // Unconstrained local domain.
            for (self.colors[0..self.color_count]) |color| {
                if (std.mem.eql(u8, &color, &value.rgb)) return true;
            }
            return false;
        }
        return switch (value) {
            .boolean => |boolean| self.only_bool == null or self.only_bool.? == boolean,
            .integer => |integer| blk: {
                if (self.min) |minimum| {
                    if (integer < minimum) break :blk false;
                }
                if (self.max) |maximum| {
                    if (integer > maximum) break :blk false;
                }
                break :blk true;
            },
            else => false,
        };
    }

    pub fn range(self: *const ValueDomain) ?struct { min: i64, max: i64 } {
        if (self.has_enum or self.is_rgb or self.kind == .power) return null;
        if (self.min == null and self.max == null) return null;
        return .{ .min = self.min orelse std.math.minInt(i64), .max = self.max orelse std.math.maxInt(i64) };
    }
};

fn intersect(descriptor: home.Descriptor, constraint: ValueConstraint) ValueDomain {
    var domain = ValueDomain{ .kind = descriptor.kind };
    if (descriptor.access == .read) return domain;

    if (descriptor.enum_symbols.len != 0) {
        domain.has_enum = true;
        switch (constraint) {
            .any => {
                for (descriptor.enum_symbols) |symbol| {
                    if (domain.symbol_count < domain.symbols.len) {
                        domain.symbols[domain.symbol_count] = symbol;
                        domain.symbol_count += 1;
                    }
                }
            },
            .symbols => |allowed| {
                for (allowed) |candidate| {
                    var known = false;
                    for (descriptor.enum_symbols) |symbol| {
                        if (std.mem.eql(u8, candidate, symbol)) {
                            known = true;
                            break;
                        }
                    }
                    if (!known) continue;
                    var duplicate = false;
                    for (domain.symbols[0..domain.symbol_count]) |existing| {
                        if (std.mem.eql(u8, existing, candidate)) {
                            duplicate = true;
                            break;
                        }
                    }
                    if (duplicate) continue;
                    if (domain.symbol_count < domain.symbols.len) {
                        // Store the descriptor's canonical slice so policy
                        // memory is independent of caller allocation lifetime.
                        for (descriptor.enum_symbols) |symbol| {
                            if (std.mem.eql(u8, symbol, candidate)) {
                                domain.symbols[domain.symbol_count] = symbol;
                                domain.symbol_count += 1;
                                break;
                            }
                        }
                    }
                }
            },
            else => return domain,
        }
        domain.writable = domain.symbol_count > 0;
        return domain;
    }

    if (descriptor.unit == .rgb) {
        domain.is_rgb = true;
        switch (constraint) {
            .any => {},
            .rgb => |colors| {
                if (colors.len == 0 or colors.len > max_rgb_values) return domain;
                @memcpy(domain.colors[0..colors.len], colors);
                domain.color_count = @intCast(colors.len);
            },
            else => return domain,
        }
        domain.writable = true;
        return domain;
    }

    if (descriptor.unit == .none) {
        switch (constraint) {
            .any => {
                domain.writable = true;
            },
            .boolean => |boolean| {
                domain.only_bool = boolean;
                domain.writable = true;
            },
            else => {},
        }
        return domain;
    }

    const constraint_min: i128 = switch (constraint) {
        .any => std.math.minInt(i128),
        .integer_range => |range| range.min,
        else => return domain,
    };
    const constraint_max: i128 = switch (constraint) {
        .any => std.math.maxInt(i128),
        .integer_range => |range| range.max,
        else => return domain,
    };
    const descriptor_min: i128 = if (descriptor.min) |value| value else std.math.minInt(i128);
    const descriptor_max: i128 = if (descriptor.max) |value| value else std.math.maxInt(i128);
    const low = @max(constraint_min, descriptor_min);
    const high = @min(constraint_max, descriptor_max);
    if (low > high) return domain;

    const step: i128 = if (descriptor.step) |value| value else 1;
    if (step <= 0) return domain;
    const base: i128 = if (descriptor.min) |value| value else 0;
    var first = low;
    if (step > 1) {
        const remainder = @mod(first - base, step);
        if (remainder != 0) first += step - remainder;
    }
    if (first > high) return domain;

    domain.min = @intCast(low);
    domain.max = @intCast(high);
    domain.step = descriptor.step;
    domain.writable = true;
    return domain;
}

pub const GrantScopes = struct {
    local: bool = false,
    remote: bool = false,
    rule: bool = false,
    ai: bool = false,
};

pub const TargetGrant = struct {
    target: PublicId,
    // Explicitly denying all local scopes is not an unconfigured target.
    local_configured: bool = false,
    local: bool = false,
    remote: bool = false,
    rule: bool = false,
    ai: bool = false,
    domain: ValueDomain = .{},
    remote_domain: ValueDomain = .{},

    fn setLocal(self: *TargetGrant, domain: ValueDomain, scopes: GrantScopes) void {
        self.local_configured = true;
        self.local = scopes.local;
        self.rule = scopes.rule;
        self.ai = scopes.ai;
        self.domain = domain;
    }
};

pub const RemoteGrant = struct {
    id: [16]u8,
    principal: Principal,
    connection_id: [16]u8,
    credential: [32]u8,
    targets: []const PublicId,
    issued_mono_ms: u64,
    expires_mono_ms: u64,
    ttl_ms: u64,
    policy_version: u64,
};

pub const FreshnessToken = struct {
    id: [16]u8,
    connection_id: [16]u8,
    principal: Principal,
    credential: [32]u8 = @splat(0),
    issued_mono_ms: u64,
    expires_mono_ms: u64,
    ttl_ms: u64,
    policy_version: u64,
};

pub const AuthorizeRequest = struct {
    actor: Actor,
    target: PublicId,
    descriptor: home.Descriptor,
    value: home.Value,
    now: home.Clock,
    freshness_token_id: ?[16]u8 = null,
};

pub const AuthorizeDecision = struct {
    allowed: bool = false,
    reason: Reason = .none,
    domain: ValueDomain = .{},
};

pub const ClimateMode = enum {
    off,
    heat,
    cool,
    auto,
    dry,
    fan,

    pub fn symbol(self: ClimateMode) []const u8 {
        return switch (self) {
            .off => "off",
            .heat => "heat",
            .cool => "cool",
            .auto => "auto",
            .dry => "dry",
            .fan => "fan",
        };
    }
};

pub fn parseClimateMode(symbol: []const u8) ?ClimateMode {
    const info = @typeInfo(ClimateMode).@"enum";
    inline for (info.field_names, info.field_values) |name, value| {
        if (std.mem.eql(u8, symbol, name)) return @fromBackingInt(@intCast(value));
    }
    return null;
}

pub const ClimateProtocol = enum {
    combined_write,
    separate_writes,
};

pub const ClimateProtection = struct {
    lockout: bool = false,
    min_temperature: ?i64 = null,
    max_temperature: ?i64 = null,
    blocked_mode: ?ClimateMode = null,
};

pub const ClimateGroupConfig = struct {
    id: PublicId,
    name: []const u8 = "",
    mapping_verified: bool = false,
    allows_mixed_modes: bool = false,
    shared_outdoor: bool = true,
    max_status_age_ms: u64 = 10 * 1000,
};

pub const ClimateGroup = struct {
    id: PublicId,
    name: []const u8,
    mapping_verified: bool = false,
    allows_mixed_modes: bool = false,
    shared_outdoor: bool = true,
    max_status_age_ms: u64 = 10 * 1000,
    status_quality: home.Quality = .unknown,
    status_mode: ?ClimateMode = null,
    status_receipt_mono_ms: u64 = 0,
};

pub const ClimateUnitConfig = struct {
    id: PublicId,
    name: []const u8 = "",
    room: []const u8 = "",
    mode_capability: PublicId,
    temperature_capability: PublicId,
    group: ?PublicId = null,
    manufacturer_min: i64 = 50,
    manufacturer_max: i64 = 350,
    enabled: bool = false,
    min_temperature: ?i64 = null,
    max_temperature: ?i64 = null,
    remote_verified: bool = false,
    requires_group_mapping: bool = false,
    protocol: ClimateProtocol = .combined_write,
};

pub const ClimateUnit = struct {
    id: PublicId,
    name: []const u8,
    room: []const u8,
    mode_capability: PublicId,
    temperature_capability: PublicId,
    group: ?PublicId = null,
    manufacturer_min: i64,
    manufacturer_max: i64,
    enabled: bool,
    min_temperature: i64,
    max_temperature: i64,
    remote_verified: bool,
    requires_group_mapping: bool,
    protocol: ClimateProtocol,
    last_valid_setpoint: ?i64 = null,
    lockout: bool = false,
    protection: ?ClimateProtection = null,
    manual_override: bool = false,
};

pub const ClimateObservedUnit = struct {
    unit_id: PublicId,
    group: ?PublicId,
    room: []const u8,
    mode: ?[]const u8,
};

pub const ClimateDecision = struct {
    allowed: bool = true,
    reason: Reason = .none,
    conflicting_room: ?[]const u8 = null,
    is_climate: bool = false,
    unit_id: ?PublicId = null,
    group_id: ?PublicId = null,
    protocol: ClimateProtocol = .combined_write,
    is_mode: bool = false,
    is_setpoint: bool = false,
    is_heat: bool = false,
    approved_setpoint: ?i64 = null,
};

pub const PolicyError = error{
    OutOfMemory,
    InvalidDescriptor,
    InvalidClimateBounds,
    UnknownClimateGroup,
    UnknownClimateUnit,
    InvalidGrantTtl,
    InvalidFreshnessTokenTtl,
    RemoteDisabled,
    InvalidMode,
};

pub const Policy = struct {
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    version: u64 = 1,
    targets: std.AutoHashMapUnmanaged(u128, TargetGrant) = .empty,
    remote_enabled: bool = false,
    remote_kill_switch: bool = false,
    override_check: ?struct {
        ptr: *anyopaque,
        active: *const fn (*anyopaque, PublicId, home.Clock) bool,
    } = null,
    remote_grants: std.ArrayListUnmanaged(RemoteGrant) = .empty,
    freshness_tokens: std.ArrayListUnmanaged(FreshnessToken) = .empty,
    climate_units: std.ArrayListUnmanaged(ClimateUnit) = .empty,
    climate_groups: std.ArrayListUnmanaged(ClimateGroup) = .empty,
    next_grant_seq: u64 = 1,
    next_token_seq: u64 = 1,

    pub fn init(allocator: std.mem.Allocator) Policy {
        return .{
            .allocator = allocator,
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
    }

    pub fn deinit(self: *Policy) void {
        self.arena.deinit();
    }

    fn arenaAlloc(self: *Policy) std.mem.Allocator {
        return self.arena.allocator();
    }

    fn policyChanged(self: *Policy) void {
        self.version +%= 1;
        self.remote_grants.clearRetainingCapacity();
        self.freshness_tokens.clearRetainingCapacity();
    }

    fn targetForUpdate(self: *Policy, target: PublicId, descriptor: home.Descriptor) PolicyError!*TargetGrant {
        home.ensureCanonical(descriptor) catch return error.InvalidDescriptor;
        const entry = try self.targets.getOrPut(self.arenaAlloc(), stateKey(target));
        if (!entry.found_existing) entry.value_ptr.* = .{ .target = target };
        return entry.value_ptr;
    }

    /// Inventory defaults never replace owner policy or change remote authority.
    pub fn ensureLocalTarget(self: *Policy, target: PublicId, descriptor: home.Descriptor) PolicyError!void {
        const grant = try self.targetForUpdate(target, descriptor);
        if (grant.local_configured) return;
        grant.setLocal(intersect(descriptor, .any), .{ .local = true, .rule = true });
    }

    /// Local, rule and AI scopes share a domain. A remote-only update leaves
    /// that group untouched, and a local refresh never changes the allowlist.
    pub fn configureTarget(
        self: *Policy,
        target: PublicId,
        descriptor: home.Descriptor,
        constraint: ValueConstraint,
        scopes: GrantScopes,
    ) PolicyError!void {
        if (scopes.remote and self.remote_kill_switch) return error.RemoteDisabled;
        const grant = try self.targetForUpdate(target, descriptor);
        const domain = intersect(descriptor, constraint);
        if (!scopes.remote or scopes.local or scopes.rule or scopes.ai) {
            grant.setLocal(domain, scopes);
        }
        if (scopes.remote) {
            grant.remote = true;
            grant.remote_domain = domain;
        }
        self.policyChanged();
    }

    pub fn disableRemoteTarget(self: *Policy, target: PublicId) void {
        if (self.remote_kill_switch) return;
        const grant = self.targets.getPtr(stateKey(target)) orelse return;
        if (!grant.remote) return;
        grant.remote = false;
        grant.remote_domain = .{};
        self.policyChanged();
    }

    pub fn removeTarget(self: *Policy, target: PublicId) void {
        _ = self.targets.remove(stateKey(target));
        self.policyChanged();
    }

    pub fn targetGrant(self: *const Policy, target: PublicId) ?TargetGrant {
        return self.targets.get(stateKey(target));
    }

    pub fn setRemoteEnabled(self: *Policy, enabled: bool) void {
        if (self.remote_kill_switch) return;
        self.remote_enabled = enabled;
        if (!enabled) {
            self.remote_grants.clearRetainingCapacity();
            self.freshness_tokens.clearRetainingCapacity();
        }
        self.version +%= 1;
    }

    pub fn remoteKillSwitch(self: *Policy) void {
        self.remote_enabled = false;
        self.remote_kill_switch = true;
        self.remote_grants.clearRetainingCapacity();
        self.freshness_tokens.clearRetainingCapacity();
        self.version +%= 1;
    }

    pub fn releaseRemoteKillSwitch(self: *Policy) void {
        if (!self.remote_kill_switch) return;
        self.remote_kill_switch = false;
        self.policyChanged();
    }

    pub fn remoteGrants(self: *const Policy) []const RemoteGrant {
        return self.remote_grants.items;
    }

    pub fn freshnessTokens(self: *const Policy) []const FreshnessToken {
        return self.freshness_tokens.items;
    }

    fn pruneFreshnessTokens(self: *Policy, now: home.Clock) void {
        var index: usize = 0;
        while (index < self.freshness_tokens.items.len) {
            const token = self.freshness_tokens.items[index];
            if (token.policy_version != self.version or now.mono_ms >= token.expires_mono_ms) {
                _ = self.freshness_tokens.orderedRemove(index);
            } else {
                index += 1;
            }
        }
    }

    pub fn issueFreshnessToken(
        self: *Policy,
        now: home.Clock,
        connection_id: [16]u8,
        principal: Principal,
        credential: [32]u8,
        ttl_ms: u64,
    ) PolicyError!FreshnessToken {
        if (ttl_ms == 0 or ttl_ms > max_freshness_token_ttl_ms) return error.InvalidFreshnessTokenTtl;
        const expires = std.math.add(u64, now.mono_ms, ttl_ms) catch return error.InvalidFreshnessTokenTtl;
        self.pruneFreshnessTokens(now);
        const seq = self.next_token_seq;
        self.next_token_seq +%= 1;
        const id = makeSequenceId("home.freshness.v1", seq, self.version);
        const token = FreshnessToken{
            .id = id,
            .connection_id = connection_id,
            .principal = principal,
            .credential = credential,
            .issued_mono_ms = now.mono_ms,
            .expires_mono_ms = expires,
            .ttl_ms = ttl_ms,
            .policy_version = self.version,
        };
        self.freshness_tokens.append(self.arenaAlloc(), token) catch return error.OutOfMemory;
        return token;
    }

    pub fn validateFreshnessToken(self: *const Policy, token_id: [16]u8, actor: Actor, now: home.Clock) bool {
        const connection_id = actor.connection_id orelse return false;
        for (self.freshness_tokens.items) |token| {
            if (!std.mem.eql(u8, &token.id, &token_id)) continue;
            if (token.policy_version != self.version) return false;
            if (!std.mem.eql(u8, &token.connection_id, &connection_id)) return false;
            if (!token.principal.eql(actor.principal)) return false;
            if (!std.mem.eql(u8, &token.credential, &actor.credential)) return false;
            if (token.ttl_ms == 0 or token.ttl_ms > max_freshness_token_ttl_ms) return false;
            if (token.expires_mono_ms < token.issued_mono_ms) return false;
            if (token.expires_mono_ms - token.issued_mono_ms > max_freshness_token_ttl_ms) return false;
            if (now.mono_ms < token.issued_mono_ms) return false;
            if (now.mono_ms >= token.expires_mono_ms) return false;
            return true;
        }
        return false;
    }

    pub fn issueRemoteGrant(
        self: *Policy,
        now: home.Clock,
        principal: Principal,
        connection_id: [16]u8,
        credential: [32]u8,
        targets: []const PublicId,
        ttl_ms: u64,
    ) PolicyError!RemoteGrant {
        if (!self.remote_enabled or self.remote_kill_switch) return error.RemoteDisabled;
        if (targets.len == 0) return error.InvalidGrantTtl;
        if (ttl_ms == 0 or ttl_ms > max_control_grant_ttl_ms) return error.InvalidGrantTtl;
        const expires = std.math.add(u64, now.mono_ms, ttl_ms) catch return error.InvalidGrantTtl;
        const allocator = self.arenaAlloc();
        const target_copy = allocator.dupe(PublicId, targets) catch return error.OutOfMemory;
        const seq = self.next_grant_seq;
        self.next_grant_seq +%= 1;
        const grant = RemoteGrant{
            .id = makeSequenceId("home.grant.v1", seq, self.version),
            .principal = principal,
            .connection_id = connection_id,
            .credential = credential,
            .targets = target_copy,
            .issued_mono_ms = now.mono_ms,
            .expires_mono_ms = expires,
            .ttl_ms = ttl_ms,
            .policy_version = self.version,
        };
        self.remote_grants.append(allocator, grant) catch return error.OutOfMemory;
        return grant;
    }

    /// Remove naturally expired remote grants without changing the policy version.
    /// Expired grants already fail authorization; this keeps the bounded grant
    /// list from growing while unrelated grants stay valid.
    pub fn pruneExpiredRemoteGrants(self: *Policy, now: home.Clock) usize {
        var removed: usize = 0;
        var index: usize = 0;
        while (index < self.remote_grants.items.len) {
            if (now.mono_ms >= self.remote_grants.items[index].expires_mono_ms) {
                _ = self.remote_grants.orderedRemove(index);
                removed += 1;
            } else {
                index += 1;
            }
        }
        return removed;
    }

    pub fn revokeRemoteGrant(self: *Policy, grant_id: [16]u8) bool {
        var index: usize = 0;
        while (index < self.remote_grants.items.len) : (index += 1) {
            if (std.mem.eql(u8, &self.remote_grants.items[index].id, &grant_id)) {
                _ = self.remote_grants.orderedRemove(index);
                // This revokes authority, not the policy or another grant's token.
                return true;
            }
        }
        return false;
    }

    pub fn revokeRemoteGrantsForConnection(self: *Policy, connection_id: [16]u8) usize {
        var removed: usize = 0;
        var index: usize = 0;
        while (index < self.remote_grants.items.len) {
            if (std.mem.eql(u8, &self.remote_grants.items[index].connection_id, &connection_id)) {
                _ = self.remote_grants.orderedRemove(index);
                removed += 1;
            } else {
                index += 1;
            }
        }
        var token_index: usize = 0;
        while (token_index < self.freshness_tokens.items.len) {
            if (std.mem.eql(u8, &self.freshness_tokens.items[token_index].connection_id, &connection_id)) {
                _ = self.freshness_tokens.orderedRemove(token_index);
            } else {
                token_index += 1;
            }
        }
        if (removed != 0) self.version +%= 1;
        return removed;
    }

    pub fn revokeRemoteGrantsForPrincipal(self: *Policy, principal: Principal) usize {
        var removed: usize = 0;
        var index: usize = 0;
        while (index < self.remote_grants.items.len) {
            if (self.remote_grants.items[index].principal.eql(principal)) {
                _ = self.remote_grants.orderedRemove(index);
                removed += 1;
            } else {
                index += 1;
            }
        }
        var token_index: usize = 0;
        while (token_index < self.freshness_tokens.items.len) {
            if (self.freshness_tokens.items[token_index].principal.eql(principal)) {
                _ = self.freshness_tokens.orderedRemove(token_index);
            } else {
                token_index += 1;
            }
        }
        if (removed != 0) self.version +%= 1;
        return removed;
    }

    pub fn disconnect(self: *Policy, connection_id: [16]u8) void {
        _ = self.revokeRemoteGrantsForConnection(connection_id);
    }

    pub fn isOverridden(self: *const Policy, target: PublicId, now: home.Clock) bool {
        const check = self.override_check orelse return false;
        return check.active(check.ptr, target, now);
    }

    pub fn authorize(self: *const Policy, request: AuthorizeRequest) AuthorizeDecision {
        if (request.descriptor.access == .read) return denied(.read_only);
        const grant = self.targets.getPtr(stateKey(request.target)) orelse return denied(.target_not_allowed);
        const domain = if (request.actor.channel == .remote) blk: {
            if (!self.remote_enabled or self.remote_kill_switch) return denied(.remote_disabled);
            if (!grant.remote) return denied(.remote_target_not_allowed);
            break :blk &grant.remote_domain;
        } else &grant.domain;
        if (request.descriptor.kind != domain.kind) return denied(.target_not_allowed);
        if (!domain.writable) return denied(.writes_disabled);
        if (!domain.accepts(request.value)) return denied(.value_not_allowed);

        switch (request.actor.channel) {
            .local => {
                if (!grant.local) return denied(.target_not_allowed);
            },
            .rule => {
                if (!grant.rule) return denied(.target_not_allowed);
            },
            .ai => {
                if (!grant.ai) return denied(.denied);
            },
            .remote => {
                const connection_id = request.actor.connection_id orelse return denied(.grant_missing);
                var matched = false;
                var expired = false;
                for (self.remote_grants.items) |remote_grant| {
                    if (request.actor.grant_id) |id| {
                        if (!std.mem.eql(u8, &remote_grant.id, &id)) continue;
                    }
                    if (!remote_grant.principal.eql(request.actor.principal)) continue;
                    if (!std.mem.eql(u8, &remote_grant.connection_id, &connection_id)) continue;
                    if (!std.mem.eql(u8, &remote_grant.credential, &request.actor.credential)) continue;
                    if (remote_grant.policy_version != self.version) continue;
                    if (!containsTarget(remote_grant.targets, request.target)) continue;
                    if (request.now.mono_ms < remote_grant.issued_mono_ms) continue;
                    if (request.now.mono_ms >= remote_grant.expires_mono_ms) {
                        expired = true;
                        continue;
                    }
                    matched = true;
                    break;
                }
                if (!matched) return denied(if (expired) .grant_expired else .grant_missing);
                const token_id = request.freshness_token_id orelse return denied(.freshness_expired);
                if (!self.validateFreshnessToken(token_id, request.actor, request.now)) {
                    return denied(.freshness_expired);
                }
            },
        }

        // Check the live rule store at admission AND dispatch: a hold can
        // start while an already accepted command is waiting in the queue.
        if (self.isOverridden(request.target, request.now)) return denied(.manual_override);
        return .{
            .allowed = true,
            .reason = .none,
            .domain = domain.*,
        };
    }

    pub fn configureClimateGroup(self: *Policy, config: ClimateGroupConfig) PolicyError!void {
        const allocator = self.arenaAlloc();
        const name_copy = allocator.dupe(u8, config.name) catch return error.OutOfMemory;
        if (self.climateGroupById(config.id)) |existing| {
            existing.name = name_copy;
            existing.mapping_verified = config.mapping_verified;
            existing.allows_mixed_modes = config.allows_mixed_modes;
            existing.shared_outdoor = config.shared_outdoor;
            existing.max_status_age_ms = config.max_status_age_ms;
        } else {
            self.climate_groups.append(allocator, .{
                .id = config.id,
                .name = name_copy,
                .mapping_verified = config.mapping_verified,
                .allows_mixed_modes = config.allows_mixed_modes,
                .shared_outdoor = config.shared_outdoor,
                .max_status_age_ms = config.max_status_age_ms,
            }) catch return error.OutOfMemory;
        }
        self.policyChanged();
    }

    pub fn configureClimateUnit(self: *Policy, config: ClimateUnitConfig) PolicyError!void {
        const temperature_descriptor = home.descriptor(.target_temperature);
        const catalog_min = temperature_descriptor.min orelse 50;
        const catalog_max = temperature_descriptor.max orelse 350;
        if (config.manufacturer_min < catalog_min or config.manufacturer_max > catalog_max) {
            return error.InvalidClimateBounds;
        }
        if (config.manufacturer_min > config.manufacturer_max) return error.InvalidClimateBounds;
        const local_min = config.min_temperature orelse config.manufacturer_min;
        const local_max = config.max_temperature orelse config.manufacturer_max;
        if (local_min < config.manufacturer_min or local_max > config.manufacturer_max) {
            return error.InvalidClimateBounds;
        }
        if (local_min > local_max) return error.InvalidClimateBounds;
        if (config.group) |group_id| {
            if (self.climateGroupById(group_id) == null) return error.UnknownClimateGroup;
        }
        for (self.climate_units.items) |existing| {
            if (existing.id.eql(config.id)) continue;
            if (existing.mode_capability.eql(config.mode_capability) or
                existing.temperature_capability.eql(config.temperature_capability))
            {
                return error.InvalidClimateBounds;
            }
        }

        const allocator = self.arenaAlloc();
        const name_copy = allocator.dupe(u8, config.name) catch return error.OutOfMemory;
        const room_copy = allocator.dupe(u8, config.room) catch return error.OutOfMemory;
        const fresh = ClimateUnit{
            .id = config.id,
            .name = name_copy,
            .room = room_copy,
            .mode_capability = config.mode_capability,
            .temperature_capability = config.temperature_capability,
            .group = config.group,
            .manufacturer_min = config.manufacturer_min,
            .manufacturer_max = config.manufacturer_max,
            .enabled = config.enabled,
            .min_temperature = local_min,
            .max_temperature = local_max,
            .remote_verified = config.remote_verified,
            .requires_group_mapping = config.requires_group_mapping,
            .protocol = config.protocol,
        };
        if (self.climateUnitById(config.id)) |existing| {
            const last_setpoint = existing.last_valid_setpoint;
            const lockout = existing.lockout;
            const protection = existing.protection;
            const manual_override = existing.manual_override;
            existing.* = fresh;
            existing.last_valid_setpoint = last_setpoint;
            existing.lockout = lockout;
            existing.protection = protection;
            existing.manual_override = manual_override;
        } else {
            self.climate_units.append(allocator, fresh) catch return error.OutOfMemory;
        }
        self.policyChanged();
    }

    pub fn climateUnits(self: *const Policy) []const ClimateUnit {
        return self.climate_units.items;
    }

    pub fn climateUnitById(self: *Policy, unit_id: PublicId) ?*ClimateUnit {
        for (self.climate_units.items) |*unit| {
            if (unit.id.eql(unit_id)) return unit;
        }
        return null;
    }

    pub fn climateUnitByIdConst(self: *const Policy, unit_id: PublicId) ?*const ClimateUnit {
        for (self.climate_units.items) |*unit| {
            if (unit.id.eql(unit_id)) return unit;
        }
        return null;
    }

    pub fn climateUnitForCapability(self: *Policy, capability: PublicId) ?*ClimateUnit {
        for (self.climate_units.items) |*unit| {
            if (unit.mode_capability.eql(capability) or unit.temperature_capability.eql(capability)) {
                return unit;
            }
        }
        return null;
    }

    pub fn climateGroupById(self: *Policy, group_id: PublicId) ?*ClimateGroup {
        for (self.climate_groups.items) |*group| {
            if (group.id.eql(group_id)) return group;
        }
        return null;
    }

    pub fn climateGroupByIdConst(self: *const Policy, group_id: PublicId) ?*const ClimateGroup {
        for (self.climate_groups.items) |*group| {
            if (group.id.eql(group_id)) return group;
        }
        return null;
    }

    pub fn setClimateUnitEnabled(self: *Policy, unit_id: PublicId, enabled: bool, min_temperature: ?i64, max_temperature: ?i64) PolicyError!void {
        const unit = self.climateUnitById(unit_id) orelse return error.UnknownClimateUnit;
        const local_min = min_temperature orelse unit.manufacturer_min;
        const local_max = max_temperature orelse unit.manufacturer_max;
        if (local_min < unit.manufacturer_min or local_max > unit.manufacturer_max or local_min > local_max) {
            return error.InvalidClimateBounds;
        }
        unit.enabled = enabled;
        unit.min_temperature = local_min;
        unit.max_temperature = local_max;
        self.policyChanged();
    }

    pub fn setClimateUnitLimits(self: *Policy, unit_id: PublicId, min_temperature: i64, max_temperature: i64) PolicyError!void {
        const unit = self.climateUnitById(unit_id) orelse return error.UnknownClimateUnit;
        if (min_temperature < unit.manufacturer_min or max_temperature > unit.manufacturer_max or min_temperature > max_temperature) {
            return error.InvalidClimateBounds;
        }
        unit.min_temperature = min_temperature;
        unit.max_temperature = max_temperature;
        self.policyChanged();
    }

    pub fn setClimateUnitRemoteVerified(self: *Policy, unit_id: PublicId, verified: bool) PolicyError!void {
        const unit = self.climateUnitById(unit_id) orelse return error.UnknownClimateUnit;
        unit.remote_verified = verified;
        self.policyChanged();
    }

    pub fn setClimateUnitLockout(self: *Policy, unit_id: PublicId, lockout: bool) PolicyError!void {
        const unit = self.climateUnitById(unit_id) orelse return error.UnknownClimateUnit;
        unit.lockout = lockout;
        self.policyChanged();
    }

    pub fn setClimateUnitProtection(self: *Policy, unit_id: PublicId, protection: ?ClimateProtection) PolicyError!void {
        const unit = self.climateUnitById(unit_id) orelse return error.UnknownClimateUnit;
        unit.protection = protection;
        self.policyChanged();
    }

    pub fn setClimateUnitManualOverride(self: *Policy, unit_id: PublicId, manual_override: bool) PolicyError!void {
        const unit = self.climateUnitById(unit_id) orelse return error.UnknownClimateUnit;
        unit.manual_override = manual_override;
        self.policyChanged();
    }

    pub fn setClimateUnitLastValidSetpoint(self: *Policy, unit_id: PublicId, setpoint: ?i64) PolicyError!void {
        const unit = self.climateUnitById(unit_id) orelse return error.UnknownClimateUnit;
        unit.last_valid_setpoint = setpoint;
    }

    pub fn recordClimateSetpoint(self: *Policy, unit_id: PublicId, setpoint: i64) void {
        const unit = self.climateUnitById(unit_id) orelse return;
        if (self.setpointAllowed(unit, setpoint)) unit.last_valid_setpoint = setpoint;
    }

    pub fn updateClimateGroupStatus(
        self: *Policy,
        group_id: PublicId,
        mode_symbol: ?[]const u8,
        quality: home.Quality,
        receipt_mono_ms: u64,
    ) PolicyError!void {
        const group = self.climateGroupById(group_id) orelse return error.UnknownClimateGroup;
        var parsed: ?ClimateMode = null;
        if (mode_symbol) |symbol| {
            parsed = parseClimateMode(symbol) orelse return error.InvalidMode;
        }
        group.status_mode = parsed;
        group.status_quality = quality;
        group.status_receipt_mono_ms = receipt_mono_ms;
    }

    pub fn validateClimateCommand(
        self: *const Policy,
        target: PublicId,
        actor: Actor,
        value: home.Value,
        now: home.Clock,
        observed: []const ClimateObservedUnit,
    ) ClimateDecision {
        var unit_opt: ?*const ClimateUnit = null;
        for (self.climate_units.items) |*unit| {
            if (unit.mode_capability.eql(target) or unit.temperature_capability.eql(target)) {
                unit_opt = unit;
                break;
            }
        }
        const unit = unit_opt orelse return .{ .allowed = true };
        const is_mode = unit.mode_capability.eql(target);
        const is_setpoint = unit.temperature_capability.eql(target);
        if (!is_mode and !is_setpoint) return .{ .allowed = true };

        var decision = ClimateDecision{
            .allowed = false,
            .is_climate = true,
            .unit_id = unit.id,
            .group_id = unit.group,
            .protocol = unit.protocol,
        };

        if (!unit.enabled) return climateDeny(decision, .climate_disabled);
        if (unit.lockout) return climateDeny(decision, .climate_locked_out);
        if (unit.protection) |protection| {
            if (protection.lockout) return climateDeny(decision, .climate_locked_out);
        }
        if (unit.manual_override and actor.channel != .local) {
            return climateDeny(decision, .manual_override);
        }
        if (actor.channel == .remote and !unit.remote_verified) {
            return climateDeny(decision, .climate_unverified);
        }

        if (is_mode) {
            const mode_symbol = switch (value) {
                .symbol => |symbol| symbol,
                else => return climateDeny(decision, .climate_unsupported_mode),
            };
            const mode = parseClimateMode(mode_symbol) orelse return climateDeny(decision, .climate_unsupported_mode);
            if (mode != .heat and mode != .off) {
                return climateDeny(decision, .climate_unsupported_mode);
            }
            if (mode == .heat and self.isOverridden(unit.temperature_capability, now)) {
                return climateDeny(decision, .manual_override);
            }
            if (unit.protection) |protection| {
                if (protection.blocked_mode) |blocked| {
                    if (blocked == mode) return climateDeny(decision, .climate_protection);
                }
            }
            if (unit.requires_group_mapping and unit.group == null) {
                return climateDeny(decision, .climate_unverified);
            }
            if (unit.group) |group_id| {
                const group = self.climateGroupByIdConst(group_id) orelse return climateDeny(decision, .climate_unverified);
                if (!group.mapping_verified) return climateDeny(decision, .climate_unverified);
                if (group.shared_outdoor) {
                    if (!freshGroupStatus(group, now)) {
                        return climateDeny(decision, .climate_group_status_stale);
                    }
                    if (!group.allows_mixed_modes) {
                        for (observed) |other| {
                            if (other.unit_id.eql(unit.id)) continue;
                            if (other.group == null or !other.group.?.eql(group_id)) continue;
                            const other_symbol = other.mode orelse continue;
                            const other_mode = parseClimateMode(other_symbol) orelse continue;
                            if (other_mode != .off and other_mode != mode) {
                                decision.reason = .climate_conflicting_room;
                                decision.conflicting_room = other.room;
                                return decision;
                            }
                        }
                        if (mode != .off) {
                            if (group.status_mode) |group_mode| {
                                if (group_mode != .off and group_mode != mode) {
                                    decision.reason = .climate_conflicting_room;
                                    decision.conflicting_room = group.name;
                                    return decision;
                                }
                            }
                        }
                    }
                }
            }
            if (mode == .heat) {
                const setpoint = unit.last_valid_setpoint orelse return climateDeny(decision, .climate_setpoint_required);
                if (!self.setpointAllowed(unit, setpoint)) {
                    return climateDeny(decision, .climate_setpoint_required);
                }
                decision.approved_setpoint = setpoint;
            }
            decision.allowed = true;
            decision.reason = .none;
            decision.is_mode = true;
            decision.is_heat = mode == .heat;
            return decision;
        }

        const setpoint = switch (value) {
            .integer => |integer| integer,
            else => return climateDeny(decision, .invalid_value),
        };
        if (setpoint < unit.manufacturer_min or setpoint > unit.manufacturer_max) {
            return climateDeny(decision, .climate_protection);
        }
        if (setpoint < unit.min_temperature or setpoint > unit.max_temperature) {
            return climateDeny(decision, .climate_restriction);
        }
        if (unit.protection) |protection| {
            if (protection.min_temperature) |minimum| {
                if (setpoint < minimum) return climateDeny(decision, .climate_protection);
            }
            if (protection.max_temperature) |maximum| {
                if (setpoint > maximum) return climateDeny(decision, .climate_protection);
            }
        }
        home.validateValue(.target_temperature, value) catch return climateDeny(decision, .invalid_value);
        decision.allowed = true;
        decision.reason = .none;
        decision.is_setpoint = true;
        decision.approved_setpoint = setpoint;
        return decision;
    }

    fn setpointAllowed(self: *const Policy, unit: *const ClimateUnit, setpoint: i64) bool {
        _ = self;
        home.validateValue(.target_temperature, .{ .integer = setpoint }) catch return false;
        if (setpoint < unit.manufacturer_min or setpoint > unit.manufacturer_max) return false;
        if (setpoint < unit.min_temperature or setpoint > unit.max_temperature) return false;
        if (unit.protection) |protection| {
            if (protection.min_temperature) |minimum| {
                if (setpoint < minimum) return false;
            }
            if (protection.max_temperature) |maximum| {
                if (setpoint > maximum) return false;
            }
        }
        return true;
    }
};

fn climateDeny(decision: ClimateDecision, reason: Reason) ClimateDecision {
    var out = decision;
    out.allowed = false;
    out.reason = reason;
    return out;
}

fn freshGroupStatus(group: *const ClimateGroup, now: home.Clock) bool {
    if (group.status_receipt_mono_ms == 0) return false;
    if (now.mono_ms < group.status_receipt_mono_ms) return false;
    if (now.mono_ms - group.status_receipt_mono_ms > group.max_status_age_ms) return false;
    return group.status_quality == .confirmed or group.status_quality == .estimated;
}

fn denied(reason: Reason) AuthorizeDecision {
    return .{ .allowed = false, .reason = reason };
}

fn stateKey(id: PublicId) u128 {
    return @bitCast(id.bytes);
}

fn containsTarget(targets: []const PublicId, target: PublicId) bool {
    for (targets) |candidate| {
        if (candidate.eql(target)) return true;
    }
    return false;
}

fn makeSequenceId(domain: []const u8, sequence: u64, version: u64) [16]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(domain);
    hasher.update(std.mem.asBytes(&sequence));
    hasher.update(std.mem.asBytes(&version));
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    var out: [16]u8 = undefined;
    @memcpy(&out, digest[0..16]);
    return out;
}

test "descriptor and policy intersection disables empty grants and enforces scopes" {
    const allocator = std.testing.allocator;
    var policy = Policy.init(allocator);
    defer policy.deinit();

    const target = home.PublicId{ .bytes = @splat(1) };
    const brightness = home.descriptor(.brightness);

    // Empty numeric intersection disables writes entirely.
    try policy.configureTarget(target, brightness, .{ .integer_range = .{ .min = 200, .max = 300 } }, .{ .local = true });
    const empty = policy.targetGrant(target).?;
    try std.testing.expect(!empty.domain.writable);
    const now = home.Clock{ .mono_ms = 100, .utc_ms = 1_000 };
    var decision = policy.authorize(.{
        .actor = Actor.localOwner(),
        .target = target,
        .descriptor = brightness,
        .value = .{ .integer = 50 },
        .now = now,
    });
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.writes_disabled, decision.reason);

    // Narrowed range intersects with descriptor bounds and only named local
    // callers with the grant may write.
    try policy.configureTarget(target, brightness, .{ .integer_range = .{ .min = 20, .max = 150 } }, .{ .local = true });
    decision = policy.authorize(.{
        .actor = Actor.localOwner(),
        .target = target,
        .descriptor = brightness,
        .value = .{ .integer = 100 },
        .now = now,
    });
    try std.testing.expect(decision.allowed);
    decision = policy.authorize(.{
        .actor = Actor.localOwner(),
        .target = target,
        .descriptor = brightness,
        .value = .{ .integer = 151 },
        .now = now,
    });
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.value_not_allowed, decision.reason);
    decision = policy.authorize(.{
        .actor = Actor.remote(.{ .id = @splat(2), .kind = .remote }, @splat(3), @splat(4)),
        .target = target,
        .descriptor = brightness,
        .value = .{ .integer = 100 },
        .now = now,
    });
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.remote_disabled, decision.reason);

    // Read-only capability and unknown descriptor type remain non-writable.
    const motion = home.PublicId{ .bytes = @splat(9) };
    try policy.configureTarget(motion, home.descriptor(.motion), .any, .{ .local = true });
    try std.testing.expect(!policy.targetGrant(motion).?.domain.writable);
    decision = policy.authorize(.{
        .actor = Actor.localOwner(),
        .target = motion,
        .descriptor = home.descriptor(.motion),
        .value = .{ .boolean = true },
        .now = now,
    });
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.read_only, decision.reason);

    const climate = home.PublicId{ .bytes = @splat(10) };
    try policy.configureTarget(climate, home.descriptor(.climate_mode), .{ .symbols = &.{ "off", "heat" } }, .{ .local = true });
    const grant = policy.targetGrant(climate).?;
    try std.testing.expect(grant.domain.accepts(.{ .symbol = "heat" }));
    try std.testing.expect(!grant.domain.accepts(.{ .symbol = "cool" }));
    try std.testing.expect(!grant.domain.accepts(.{ .symbol = "bogus" }));

    // AI has no independent priority over the same local grant.
    const ai_decision = policy.authorize(.{
        .actor = .{ .principal = .{ .id = @splat(9), .kind = .ai }, .channel = .ai },
        .target = target,
        .descriptor = brightness,
        .value = .{ .integer = 50 },
        .now = now,
    });
    try std.testing.expect(!ai_decision.allowed);
}

test "removing a remote target revokes remote authority without widening local policy" {
    var policy = Policy.init(std.testing.allocator);
    defer policy.deinit();
    const target = PublicId{ .bytes = @splat(1) };
    const descriptor = home.descriptor(.power);
    try policy.configureTarget(target, descriptor, .{ .boolean = false }, .{ .local = true });
    try policy.configureTarget(target, descriptor, .any, .{ .remote = true });
    policy.setRemoteEnabled(true);
    const now = home.Clock{ .mono_ms = 100, .utc_ms = 1_000 };
    const actor = Actor.remote(.{ .kind = .remote }, @splat(2), @splat(3));
    _ = try policy.issueRemoteGrant(now, actor.principal, actor.connection_id.?, actor.credential, &.{target}, 60_000);
    const token = try policy.issueFreshnessToken(now, actor.connection_id.?, actor.principal, actor.credential, 5_000);
    var request = AuthorizeRequest{
        .actor = actor,
        .target = target,
        .descriptor = descriptor,
        .value = .{ .boolean = false },
        .now = now,
        .freshness_token_id = token.id,
    };
    try std.testing.expect(policy.authorize(request).allowed);
    policy.disableRemoteTarget(target);
    try std.testing.expectEqual(Reason.remote_target_not_allowed, policy.authorize(request).reason);
    try std.testing.expect(!policy.validateFreshnessToken(token.id, actor, now));
    request.actor = Actor.localOwner();
    try std.testing.expect(policy.authorize(request).allowed);
    request.value = .{ .boolean = true };
    try std.testing.expectEqual(Reason.value_not_allowed, policy.authorize(request).reason);
}

test "remote grants are scoped, expire monotonically, and are invalidated by revocation, disconnect, kill switch, policy change and restart" {
    const allocator = std.testing.allocator;
    var policy = Policy.init(allocator);
    defer policy.deinit();

    const brightness = home.descriptor(.brightness);
    const target_a = home.PublicId{ .bytes = @splat(1) };
    const target_b = home.PublicId{ .bytes = @splat(2) };
    try policy.configureTarget(target_a, brightness, .{ .integer_range = .{ .min = 0, .max = 100 } }, .{ .remote = true });
    try policy.configureTarget(target_b, brightness, .{ .integer_range = .{ .min = 0, .max = 100 } }, .{ .remote = true });

    const principal = Principal{ .id = @splat(7), .kind = .remote };
    const connection_id: [16]u8 = @splat(8);
    const credential: [32]u8 = @splat(9);
    const actor = Actor.remote(principal, connection_id, credential);
    var now = home.Clock{ .mono_ms = 1_000, .utc_ms = 1_000 };

    // Remote is disabled by default and cannot issue grants until enabled.
    var request = AuthorizeRequest{
        .actor = actor,
        .target = target_a,
        .descriptor = brightness,
        .value = .{ .integer = 40 },
        .now = now,
    };
    var decision = policy.authorize(request);
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.remote_disabled, decision.reason);
    try std.testing.expectError(error.RemoteDisabled, policy.issueRemoteGrant(now, principal, connection_id, credential, &.{target_a}, default_control_grant_ttl_ms));

    policy.setRemoteEnabled(true);
    try std.testing.expectError(error.InvalidFreshnessTokenTtl, policy.issueFreshnessToken(now, connection_id, principal, credential, max_freshness_token_ttl_ms + 1));
    const token = try policy.issueFreshnessToken(now, connection_id, principal, credential, max_freshness_token_ttl_ms);
    const grant = try policy.issueRemoteGrant(now, principal, connection_id, credential, &.{target_a}, default_control_grant_ttl_ms);
    try std.testing.expectEqual(@as(usize, 1), policy.remoteGrants().len);

    request.freshness_token_id = token.id;
    decision = policy.authorize(request);
    try std.testing.expect(decision.allowed);

    // Target B was never included in the grant allowlist.
    request.target = target_b;
    decision = policy.authorize(request);
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.grant_missing, decision.reason);
    request.target = target_a;

    // Freshness tokens are at most 10 seconds and expire on the monotonic clock.
    now.mono_ms += max_freshness_token_ttl_ms;
    request.now = now;
    decision = policy.authorize(request);
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.freshness_expired, decision.reason);

    const token2 = try policy.issueFreshnessToken(now, connection_id, principal, credential, 5_000);
    request.freshness_token_id = token2.id;
    request.now = now;
    decision = policy.authorize(request);
    try std.testing.expect(decision.allowed);

    // Grant TTL is capped at 15 minutes and checked monotonically.
    try std.testing.expectError(error.InvalidGrantTtl, policy.issueRemoteGrant(now, principal, connection_id, credential, &.{target_a}, max_control_grant_ttl_ms + 1));
    now.mono_ms = grant.expires_mono_ms;
    request.now = now;
    const token3 = try policy.issueFreshnessToken(now, connection_id, principal, credential, 1_000);
    request.freshness_token_id = token3.id;
    decision = policy.authorize(request);
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.grant_expired, decision.reason);

    // Revoking one grant must not revoke another using the same connection token.
    policy.setRemoteEnabled(true);
    request.now = now;
    const grant2 = try policy.issueRemoteGrant(now, principal, connection_id, credential, &.{target_a}, 60_000);
    _ = try policy.issueRemoteGrant(now, principal, connection_id, credential, &.{target_b}, 60_000);
    const token4 = try policy.issueFreshnessToken(now, connection_id, principal, credential, 1_000);
    request.freshness_token_id = token4.id;
    try std.testing.expect(policy.authorize(request).allowed);
    try std.testing.expect(policy.revokeRemoteGrant(grant2.id));
    try std.testing.expect(!policy.authorize(request).allowed);
    try std.testing.expectEqual(Reason.grant_missing, policy.authorize(request).reason);
    request.target = target_b;
    try std.testing.expect(policy.authorize(request).allowed);
    request.target = target_a;

    // Disconnect invalidates grants and tokens for that connection.
    _ = try policy.issueRemoteGrant(now, principal, connection_id, credential, &.{target_a}, 60_000);
    const token5 = try policy.issueFreshnessToken(now, connection_id, principal, credential, 1_000);
    request.freshness_token_id = token5.id;
    request.now = now;
    try std.testing.expect(policy.authorize(request).allowed);
    policy.disconnect(connection_id);
    try std.testing.expect(!policy.authorize(request).allowed);
    try std.testing.expectEqual(@as(usize, 0), policy.remoteGrants().len);

    // Policy change invalidates live grants.
    _ = try policy.issueRemoteGrant(now, principal, connection_id, credential, &.{target_a}, 60_000);
    const token6 = try policy.issueFreshnessToken(now, connection_id, principal, credential, 1_000);
    request.freshness_token_id = token6.id;
    request.now = now;
    try std.testing.expect(policy.authorize(request).allowed);
    try policy.configureTarget(target_a, brightness, .{ .integer_range = .{ .min = 0, .max = 90 } }, .{ .remote = true });
    try std.testing.expect(!policy.authorize(request).allowed);

    // Remote kill switch revokes everything and blocks new remote grants.
    _ = try policy.issueRemoteGrant(now, principal, connection_id, credential, &.{target_a}, 60_000);
    const token7 = try policy.issueFreshnessToken(now, connection_id, principal, credential, 1_000);
    request.freshness_token_id = token7.id;
    request.now = now;
    try std.testing.expect(policy.authorize(request).allowed);
    policy.remoteKillSwitch();
    try std.testing.expect(!policy.authorize(request).allowed);
    try std.testing.expectEqual(Reason.remote_disabled, policy.authorize(request).reason);
    try std.testing.expectError(error.RemoteDisabled, policy.issueRemoteGrant(now, principal, connection_id, credential, &.{target_a}, 60_000));
    try std.testing.expectEqual(@as(usize, 0), policy.remoteGrants().len);

    // A new Policy instance is a restart: memory-only grants do not survive.
    var restarted = Policy.init(allocator);
    defer restarted.deinit();
    restarted.setRemoteEnabled(true);
    try restarted.configureTarget(target_a, brightness, .{ .integer_range = .{ .min = 0, .max = 100 } }, .{ .remote = true });
    try std.testing.expectEqual(@as(usize, 0), restarted.remoteGrants().len);
    request.freshness_token_id = null;
    try std.testing.expect(!restarted.authorize(request).allowed);
}

test "climate policy enforces setpoint rules, bounds, protection, multi-split conflicts and verification" {
    const allocator = std.testing.allocator;
    var policy = Policy.init(allocator);
    defer policy.deinit();

    const mode_cap = home.PublicId{ .bytes = @splat(1) };
    const temp_cap = home.PublicId{ .bytes = @splat(2) };
    const other_mode_cap = home.PublicId{ .bytes = @splat(3) };
    const other_temp_cap = home.PublicId{ .bytes = @splat(4) };
    const group_id = home.PublicId{ .bytes = @splat(5) };
    const unit_id = home.PublicId{ .bytes = @splat(6) };
    const other_unit_id = home.PublicId{ .bytes = @splat(7) };
    const now = home.Clock{ .mono_ms = 10_000, .utc_ms = 10_000 };

    try policy.configureClimateGroup(.{
        .id = group_id,
        .name = "Outdoor group",
        .mapping_verified = true,
        .shared_outdoor = true,
        .max_status_age_ms = 10_000,
    });
    try policy.configureClimateUnit(.{
        .id = unit_id,
        .name = "Living",
        .room = "Living room",
        .mode_capability = mode_cap,
        .temperature_capability = temp_cap,
        .group = group_id,
        .manufacturer_min = 100,
        .manufacturer_max = 300,
        .enabled = true,
        .min_temperature = 120,
        .max_temperature = 240,
        .remote_verified = false,
    });
    try policy.configureClimateUnit(.{
        .id = other_unit_id,
        .name = "Bedroom",
        .room = "Bedroom",
        .mode_capability = other_mode_cap,
        .temperature_capability = other_temp_cap,
        .group = group_id,
        .manufacturer_min = 100,
        .manufacturer_max = 300,
        .enabled = true,
        .min_temperature = 120,
        .max_temperature = 240,
    });

    // Local interval may not exceed manufacturer bounds.
    try std.testing.expectError(error.InvalidClimateBounds, policy.setClimateUnitLimits(unit_id, 90, 200));
    try std.testing.expectError(error.InvalidClimateBounds, policy.setClimateUnitLimits(unit_id, 150, 310));

    try policy.updateClimateGroupStatus(group_id, "heat", .confirmed, now.mono_ms);
    var decision = policy.validateClimateCommand(mode_cap, Actor.localOwner(), .{ .symbol = "heat" }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_setpoint_required, decision.reason);

    // A setpoint outside local interval is a local restriction; outside
    // manufacturer bounds is an equipment protection.
    decision = policy.validateClimateCommand(temp_cap, Actor.localOwner(), .{ .integer = 250 }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_restriction, decision.reason);
    decision = policy.validateClimateCommand(temp_cap, Actor.localOwner(), .{ .integer = 320 }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_protection, decision.reason);

    decision = policy.validateClimateCommand(temp_cap, Actor.localOwner(), .{ .integer = 200 }, now, &.{});
    try std.testing.expect(decision.allowed);
    try std.testing.expectEqual(@as(i64, 200), decision.approved_setpoint.?);
    policy.recordClimateSetpoint(unit_id, 200);

    // One-click Heat uses the last approved setpoint once fresh group status
    // and a verified group mapping are present.
    decision = policy.validateClimateCommand(mode_cap, Actor.localOwner(), .{ .symbol = "heat" }, now, &.{});
    try std.testing.expect(decision.allowed);
    try std.testing.expectEqual(@as(i64, 200), decision.approved_setpoint.?);

    // Cool is rejected for the reversible heat/off unit, never silently
    // converted or routed to mains power.
    decision = policy.validateClimateCommand(mode_cap, Actor.localOwner(), .{ .symbol = "cool" }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_unsupported_mode, decision.reason);
    decision = policy.validateClimateCommand(mode_cap, Actor.localOwner(), .{ .symbol = "off" }, now, &.{});
    try std.testing.expect(decision.allowed);

    // Multi-split conflict identifies the conflicting room and does not
    // implicitly switch the other unit.
    const observed = [_]ClimateObservedUnit{
        .{ .unit_id = unit_id, .group = group_id, .room = "Living room", .mode = "heat" },
        .{ .unit_id = other_unit_id, .group = group_id, .room = "Bedroom", .mode = "cool" },
    };
    decision = policy.validateClimateCommand(mode_cap, Actor.localOwner(), .{ .symbol = "heat" }, now, &observed);
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_conflicting_room, decision.reason);
    try std.testing.expectEqualStrings("Bedroom", decision.conflicting_room.?);

    // Fresh group status is required after the status ages out.
    try policy.updateClimateGroupStatus(group_id, "heat", .confirmed, now.mono_ms);
    const later = home.Clock{ .mono_ms = now.mono_ms + 10_001, .utc_ms = now.utc_ms + 10_001 };
    decision = policy.validateClimateCommand(mode_cap, Actor.localOwner(), .{ .symbol = "heat" }, later, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_group_status_stale, decision.reason);

    // Equipment protection and lockout beat ordinary commands.
    try policy.setClimateUnitProtection(unit_id, .{ .max_temperature = 180, .blocked_mode = .off });
    decision = policy.validateClimateCommand(temp_cap, Actor.localOwner(), .{ .integer = 200 }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_protection, decision.reason);
    decision = policy.validateClimateCommand(mode_cap, Actor.localOwner(), .{ .symbol = "off" }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_protection, decision.reason);
    try policy.setClimateUnitProtection(unit_id, null);
    try policy.setClimateUnitLockout(unit_id, true);
    decision = policy.validateClimateCommand(mode_cap, Actor.localOwner(), .{ .symbol = "off" }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_locked_out, decision.reason);
    try policy.setClimateUnitLockout(unit_id, false);

    // Explicit manual override wins ahead of rules.
    try policy.setClimateUnitManualOverride(unit_id, true);
    decision = policy.validateClimateCommand(mode_cap, .{ .principal = .{ .kind = .rule }, .channel = .rule }, .{ .symbol = "off" }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.manual_override, decision.reason);
    try policy.setClimateUnitManualOverride(unit_id, false);

    // Remote HVAC stays disabled until the unit mapping/independent operation
    // is explicitly verified locally.
    const remote_principal = Principal{ .id = @splat(11), .kind = .remote };
    const connection_id: [16]u8 = @splat(12);
    const credential: [32]u8 = @splat(13);
    const remote_actor = Actor.remote(remote_principal, connection_id, credential);
    decision = policy.validateClimateCommand(mode_cap, remote_actor, .{ .symbol = "heat" }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_unverified, decision.reason);
    try policy.setClimateUnitRemoteVerified(unit_id, true);
    try policy.updateClimateGroupStatus(group_id, "heat", .confirmed, now.mono_ms);
    decision = policy.validateClimateCommand(mode_cap, remote_actor, .{ .symbol = "heat" }, now, &.{});
    try std.testing.expect(decision.allowed);

    // Missing group mapping is unverified when the unit requires one.
    const independent_mode = home.PublicId{ .bytes = @splat(20) };
    const independent_temp = home.PublicId{ .bytes = @splat(21) };
    const independent_id = home.PublicId{ .bytes = @splat(22) };
    try policy.configureClimateUnit(.{
        .id = independent_id,
        .name = "Attic",
        .room = "Attic",
        .mode_capability = independent_mode,
        .temperature_capability = independent_temp,
        .group = null,
        .enabled = true,
        .requires_group_mapping = true,
    });
    decision = policy.validateClimateCommand(independent_mode, Actor.localOwner(), .{ .symbol = "off" }, now, &.{});
    try std.testing.expect(!decision.allowed);
    try std.testing.expectEqual(Reason.climate_unverified, decision.reason);
}
