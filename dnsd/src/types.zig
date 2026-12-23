const std = @import("std");

/// Wire-format limits from the DNS contract. These are shared so the wire,
/// routing, cache and snapshot modules all enforce the same bounds.
pub const max_wire_name: usize = 255;
pub const max_label: usize = 63;
pub const max_labels: usize = 127;
pub const max_compression_pointers: usize = 128;
pub const max_message: usize = 65535;

/// Time values in boottime/monotonic milliseconds. Expiry decisions must use
/// `ClockMs`, never wall-clock time, unless explicitly documented otherwise.
pub const ClockMs = u64;
pub const DurationMs = u64;

/// Logical client view/destination identifiers. The fixture uses 10/20/30 for
/// the synthetic VLANs; 0 is always the unknown/refused view.
pub const ViewId = u16;
pub const view_unknown: ViewId = 0;

/// Logical upstream/server endpoint identifier. 0 is always "no destination".
pub const EndpointId = u16;
pub const endpoint_none: EndpointId = 0;

pub const Transport = enum {
    udp,
    tcp,
    tls,
    doh,
    doq,

    pub fn isEncrypted(self: Transport) bool {
        return switch (self) {
            .udp, .tcp => false,
            .tls, .doh, .doq => true,
        };
    }

    /// Whether DNS messages carry a two-byte length prefix on this transport.
    pub fn isFramed(self: Transport) bool {
        return switch (self) {
            .udp, .doh => false,
            .tcp, .tls, .doq => true,
        };
    }
};

pub const QType = enum(u16) {
    a = 1,
    ns = 2,
    cname = 5,
    soa = 6,
    ptr = 12,
    mx = 15,
    txt = 16,
    aaaa = 28,
    srv = 33,
    opt = 41,
    https = 65,
    any = 255,
    _,

    pub fn fromU16(value: u16) QType {
        return @fromBackingInt(@intCast(value));
    }

    pub fn toU16(self: QType) u16 {
        return @backingInt(self);
    }
};

pub const DnsClass = enum(u16) {
    in = 1,
    ch = 3,
    hs = 4,
    _,

    pub fn fromU16(value: u16) DnsClass {
        return @fromBackingInt(@intCast(value));
    }

    pub fn toU16(self: DnsClass) u16 {
        return @backingInt(self);
    }
};

pub const ResponseCode = enum(u4) {
    noerror = 0,
    formerr = 1,
    servfail = 2,
    nxdomain = 3,
    notimp = 4,
    refused = 5,
    _,

    pub fn fromU4(value: u4) ResponseCode {
        return @fromBackingInt(@intCast(value));
    }

    pub fn toU4(self: ResponseCode) u4 {
        return @backingInt(self);
    }
};

pub const IpAddress = union(enum) {
    v4: [4]u8,
    v6: [16]u8,

    pub fn eql(a: IpAddress, b: IpAddress) bool {
        switch (a) {
            .v4 => |av| switch (b) {
                .v4 => |bv| return av[0] == bv[0] and av[1] == bv[1] and av[2] == bv[2] and av[3] == bv[3],
                .v6 => return false,
            },
            .v6 => |av| switch (b) {
                .v6 => |bv| {
                    var i: usize = 0;
                    while (i < 16) : (i += 1) {
                        if (av[i] != bv[i]) return false;
                    }
                    return true;
                },
                .v4 => return false,
            },
        }
    }

    pub fn isV4(self: *const IpAddress) bool {
        return switch (self.*) {
            .v4 => true,
            .v6 => false,
        };
    }

    pub fn isV6(self: *const IpAddress) bool {
        return switch (self.*) {
            .v4 => false,
            .v6 => true,
        };
    }
};

pub const DomainError = error{
    EmptyName,
    InvalidCharacter,
    LeadingDot,
    EmptyLabel,
    LabelTooLong,
    NameTooLong,
    TooManyLabels,
};

/// Bounded canonical domain/name holder. Canonical form is lowercase ASCII
/// with a trailing dot. Copyable and allocation-free.
pub const BoundedDomain = struct {
    buf: [max_wire_name]u8 = @splat(0),
    len: u16 = 0,

    pub fn initCanonical(input: []const u8) DomainError!BoundedDomain {
        if (input.len == 0) return error.EmptyName;
        var body = input;
        if (body[body.len - 1] == '.') body = body[0 .. body.len - 1];
        if (body.len == 0) return error.EmptyName;
        if (body[0] == '.') return error.LeadingDot;

        var label_len: usize = 0;
        var label_count: usize = 1;
        var out_len: usize = 0;
        var i: usize = 0;
        while (i < body.len) : (i += 1) {
            const raw = body[i];
            if (raw == '.') {
                if (label_len == 0) return error.EmptyLabel;
                label_len = 0;
                label_count += 1;
                if (label_count > max_labels) return error.TooManyLabels;
                if (out_len >= max_wire_name - 1) return error.NameTooLong;
                out_len += 1;
                continue;
            }
            const c = std.ascii.toLower(raw);
            const valid = (c >= 'a' and c <= 'z') or
                (c >= '0' and c <= '9') or
                c == '-' or c == '_';
            if (!valid) return error.InvalidCharacter;
            label_len += 1;
            if (label_len > max_label) return error.LabelTooLong;
            if (out_len >= max_wire_name - 1) return error.NameTooLong;
            out_len += 1;
        }
        if (label_len == 0) return error.EmptyLabel;
        if (out_len + 1 > max_wire_name) return error.NameTooLong;

        var result = BoundedDomain{};
        // Re-scan to emit lowercase bytes and separators deterministically.
        var out: usize = 0;
        for (body) |raw| {
            if (raw == '.') {
                result.buf[out] = '.';
            } else {
                result.buf[out] = std.ascii.toLower(raw);
            }
            out += 1;
        }
        result.buf[out] = '.';
        out += 1;
        result.len = @intCast(out);
        return result;
    }

    pub fn slice(self: *const BoundedDomain) []const u8 {
        return self.buf[0..@as(usize, self.len)];
    }

    pub fn eql(self: *const BoundedDomain, other: *const BoundedDomain) bool {
        return std.mem.eql(u8, self.slice(), other.slice());
    }

    pub fn isBareLabel(self: *const BoundedDomain) bool {
        const full = self.slice();
        if (full.len == 0) return false;
        const body_len = if (full[full.len - 1] == '.') full.len - 1 else full.len;
        if (body_len == 0) return false;
        for (full[0..body_len]) |c| {
            if (c == '.') return false;
        }
        return true;
    }
};

pub const ScopeKind = enum {
    global,
    vlan,
    group,
    device,
};

pub const Scope = struct {
    kind: ScopeKind = .global,
    id: u32 = 0,

    pub fn globalScope() Scope {
        return .{ .kind = .global, .id = 0 };
    }

    pub fn vlan(id: ViewId) Scope {
        return .{ .kind = .vlan, .id = id };
    }

    pub fn group(id: u32) Scope {
        return .{ .kind = .group, .id = id };
    }

    pub fn device(id: u32) Scope {
        return .{ .kind = .device, .id = id };
    }

    pub fn eql(a: Scope, b: Scope) bool {
        return a.kind == b.kind and a.id == b.id;
    }
};

pub const RuleAction = enum {
    allow,
    deny,
};

pub const RuleSource = enum {
    device,
    group,
    vlan,
    global_manual,
    subscription,
};

pub const PolicyRule = struct {
    id: u64 = 0,
    source: RuleSource = .global_manual,
    scope: Scope = .{},
    action: RuleAction = .deny,
    domain: BoundedDomain = .{},
    subtree: bool = false,
    revision: u64 = 0,
    expires_boottime_ms: ?ClockMs = null,
};

pub const Pause = struct {
    id: u64 = 0,
    scope: Scope = .{},
    deadline_boottime_ms: ClockMs = 0,
    revision: u64 = 0,
};

pub const OperationKind = enum {
    status,
    pause,
    @"resume",
    allow_exact,
    deny_exact,
    remove_rule,
    flush_cache,
    refresh_lists,
};

/// Typed, bounded control-plane operation. No raw socket frames or arbitrary
/// strings are represented here; domain text is normalized into BoundedDomain.
pub const Operation = struct {
    request_id: u64 = 0,
    op_id: u64 = 0,
    expected_revision: u64 = 0,
    scope: Scope = .{},
    domain: BoundedDomain = .{},
    duration_ms: ?DurationMs = null,
    confirmed: bool = false,
    persistent: bool = false,
    deadline_boottime_ms: ?ClockMs = null,
    kind: OperationKind = .status,

    pub fn isMutating(self: *const Operation) bool {
        return self.kind != .status;
    }

    pub fn requiresConfirmation(self: *const Operation) bool {
        return switch (self.kind) {
            .status => false,
            .@"resume" => false,
            .flush_cache => false,
            .refresh_lists => false,
            .pause => true,
            .allow_exact => self.persistent,
            .deny_exact => true,
            .remove_rule => true,
        };
    }
};

pub const ResponseStatus = enum {
    ok,
    stale,
    conflict,
    denied,
    invalid,
    unavailable,
    queue_full,
    disconnected,
};

pub const OperationResult = struct {
    request_id: u64 = 0,
    op_id: u64 = 0,
    status: ResponseStatus = .invalid,
    revision: u64 = 0,
    active_pause_deadline_ms: ?ClockMs = null,
    active_rule_count: usize = 0,
    detail: u16 = 0,

    pub fn isSuccess(self: *const OperationResult) bool {
        return self.status == .ok;
    }
};

pub const Endpoint = struct {
    id: EndpointId = endpoint_none,
    view: ViewId = view_unknown,
    address: IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    port: u16 = 0,
    transport: Transport = .udp,
    is_router: bool = false,
};

pub const RouteReason = enum {
    local_suffix,
    reverse_prefix,
    public_default,
    local_protected,
    local_missing,
    visibility_denied,
    malformed,
    bare_label,
    mdns,
    unknown_view,
};

pub const RouteDecision = struct {
    destination: EndpointId = endpoint_none,
    response_code: ResponseCode = .refused,
    reason: RouteReason = .malformed,
    protected_name: bool = false,
};

/// One terminal outcome per admitted client question. Blocked/denied always
/// win over the underlying lookup method.
pub const Outcome = enum {
    forwarded,
    cached,
    blocked,
    local,
    coalesced,
    failed,
    denied,
};

pub const Counters = struct {
    queries: u64 = 0,
    forwarded: u64 = 0,
    cached: u64 = 0,
    blocked: u64 = 0,
    local: u64 = 0,
    coalesced: u64 = 0,
    failed: u64 = 0,
    denied: u64 = 0,
    upstream_sends: u64 = 0,

    pub fn record(self: *Counters, outcome: Outcome) void {
        self.queries +|= 1;
        switch (outcome) {
            .forwarded => self.forwarded +|= 1,
            .cached => self.cached +|= 1,
            .blocked => self.blocked +|= 1,
            .local => self.local +|= 1,
            .coalesced => self.coalesced +|= 1,
            .failed => self.failed +|= 1,
            .denied => self.denied +|= 1,
        }
    }

    pub fn recordPhysicalSend(self: *Counters) void {
        self.upstream_sends +|= 1;
    }

    pub fn merge(self: *Counters, other: Counters) void {
        self.queries +|= other.queries;
        self.forwarded +|= other.forwarded;
        self.cached +|= other.cached;
        self.blocked +|= other.blocked;
        self.local +|= other.local;
        self.coalesced +|= other.coalesced;
        self.failed +|= other.failed;
        self.denied +|= other.denied;
        self.upstream_sends +|= other.upstream_sends;
    }

    pub fn outcomeSum(self: *const Counters) u64 {
        var total: u64 = 0;
        total +|= self.forwarded;
        total +|= self.cached;
        total +|= self.blocked;
        total +|= self.local;
        total +|= self.coalesced;
        total +|= self.failed;
        total +|= self.denied;
        return total;
    }

    pub fn reconciles(self: *const Counters) bool {
        return self.queries == self.outcomeSum();
    }

    pub fn ratio(numerator: u64, denominator: u64) ?f64 {
        if (denominator == 0) return null;
        return @as(f64, @floatFromInt(numerator)) / @as(f64, @floatFromInt(denominator));
    }
};
