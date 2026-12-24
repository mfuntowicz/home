//! Bounded upstream DNS exchange for dnsd.
//!
//! Scope:
//! - Plaintext router DNS only for explicitly configured LAN endpoints.
//! - Public recursive upstreams over UDP, TCP, DNS-over-TLS and DNS-over-HTTPS.
//!   Public plaintext requires explicit opt-in; encrypted endpoints
//!   require an explicit bootstrap address, trust-anchor identity and server
//!   name. No system resolver is ever consulted for bootstrap.
//! - Every query has one monotonic total deadline; retries, backoff, UDP->TCP
//!   truncation retries and failover all share that budget.
//! - Responses are accepted only when the source peer/family, transaction ID,
//!   complete question and freshness checks pass. Malformed, truncated or
//!   stale replies never reach the caller as answers.
//! - Failover is only allowed to explicitly authorized, same-view route
//!   servers with the same or stronger security class. An encrypted route never
//!   downgrades to cleartext. Protected/local routes never fall back to public
//!   upstreams unless explicitly permitted by the caller.
//! - No cache is consulted or mutated here. `ValidatedResponse.encodeCacheable`
//!   explicitly strips additionals/OPT so callers cannot cache unrelated
//!   additional records.
//! - The exchange engine is synchronous and uses fixed bounds: no spawned
//!   tasks, threads or queues. The transport interface is deterministic and
//!   test-injectable; `SystemTransport` is the production OS-safe facility and
//!   uses `std.crypto.tls.Client` for certificate, SNI and hostname validation.
//!
//! Transport framing contract:
//! - UDP datagrams and DoH HTTP bodies carry raw DNS requests and responses.
//! - TCP, TLS (DoT) and DoQ carry exactly one DNS message with a 2-byte
//!   length prefix in each direction. The exchange engine validates/removes
//!   this prefix. DoQ requires an injected QUIC transport; SystemTransport
//!   reports UnsupportedTransport rather than sending via another protocol.

const std = @import("std");
const httpx = @import("httpx");
const home_io = @import("home_io");
const types = @import("types");
const wire = @import("wire");

// ---------------------------------------------------------------------------
// Bounds and constants
// ---------------------------------------------------------------------------

pub const max_query_wire_len: usize = 4096;
pub const max_udp_response_cap: usize = wire.max_message_len;
pub const max_tcp_frame_cap: usize = wire.max_message_len + wire.tcp_length_prefix_len;
pub const max_candidates_cap: usize = 8;
pub const max_failover_cap: usize = 4;
pub const max_attempts_per_server_cap: u8 = 8;
pub const max_total_attempts_cap: u8 = 16;
pub const max_timeout_cap_ms: u64 = 60_000;
pub const max_backoff_cap_ms: u64 = 5_000;
pub const default_timeout_ms: u64 = 2_000;
pub const default_attempt_timeout_ms: u64 = 1_000;
pub const internal_io_slice_ms: u64 = 100;
pub const default_doh_path: []const u8 = "/dns-query";
pub const system_trust_anchor_id: []const u8 = "system-ca";

// ---------------------------------------------------------------------------
// Errors and cancellation
// ---------------------------------------------------------------------------

pub const Error = error{
    InvalidQuery,
    InvalidEndpoint,
    InvalidLimits,
    MissingBootstrap,
    SelfBootstrapForbidden,
    LanRouterAddressRequired,
    PlaintextPublicDenied,
    InvalidTlsIdentity,
    UnauthorizedView,
    UnauthorizedFailover,
    PublicFallbackDenied,
    CleartextDowngradeDenied,
    TooManyCandidates,
    QueryTooLarge,
    QueryExceedsLimits,
    OutputTooSmall,
    InvalidTransport,
    UnsupportedTransport,
    Cancelled,
    DeadlineExceeded,
    AttemptBudgetExhausted,
    UpstreamTimeout,
    UpstreamUnreachable,
    TransportFailure,
    TlsTrustFailed,
    TlsHostnameMismatch,
    TlsHandshakeFailed,
    MalformedResponse,
    NotAResponse,
    WrongTransactionId,
    WrongQuestion,
    WrongPeer,
    WrongFamily,
    StaleResponse,
    TruncatedTcpResponse,
    UdpTruncated,
    ResponseTooLarge,
    OutOfMemory,
};

pub const TransportError = error{
    Timeout,
    UnsupportedTransport,
    Unreachable,
    Cancelled,
    TlsTrustFailed,
    TlsHostnameMismatch,
    TlsHandshakeFailed,
    MalformedFrame,
    ResponseTooLarge,
    ConnectionReset,
    TransportFailure,
};

const stream_exchange_attempts: usize = 2;

/// A fresh connection may still be needed after an upstream closes an idle
/// TLS/HTTP connection. Retry only errors that can represent a closed or
/// stale stream; trust, hostname, deadline, cancellation and malformed
/// responses remain terminal.
pub fn isRetryableStreamFailure(err: TransportError) bool {
    return switch (err) {
        error.ConnectionReset,
        error.TransportFailure,
        error.TlsHandshakeFailed,
        error.Unreachable,
        => true,
        else => false,
    };
}

pub const CancelFlag = std.atomic.Value(bool);

pub fn isCancelled(flag: ?*const CancelFlag) bool {
    if (flag) |value| return value.load(.acquire);
    return false;
}

pub const FailureClass = enum {
    temporary,
    tls,
    response_integrity,
    cancelled,
    budget,
    configuration,
};

/// Classifies failures for server-side counters/logging. All upstream
/// failures map to SERVFAIL in `serverResultForFailure`; temporary failures
/// never synthesize NXDOMAIN.
pub fn classifyFailure(err: Error) FailureClass {
    return switch (err) {
        error.Cancelled => .cancelled,
        error.DeadlineExceeded,
        error.AttemptBudgetExhausted,
        error.UpstreamTimeout,
        error.UpstreamUnreachable,
        error.TransportFailure,
        => .temporary,
        error.TlsTrustFailed,
        error.TlsHostnameMismatch,
        error.TlsHandshakeFailed,
        => .tls,
        error.MalformedResponse,
        error.NotAResponse,
        error.WrongTransactionId,
        error.WrongQuestion,
        error.WrongPeer,
        error.WrongFamily,
        error.StaleResponse,
        error.TruncatedTcpResponse,
        error.UdpTruncated,
        error.ResponseTooLarge,
        => .response_integrity,
        error.InvalidQuery,
        error.InvalidEndpoint,
        error.InvalidLimits,
        error.MissingBootstrap,
        error.SelfBootstrapForbidden,
        error.LanRouterAddressRequired,
        error.PlaintextPublicDenied,
        error.InvalidTlsIdentity,
        error.UnauthorizedView,
        error.UnauthorizedFailover,
        error.PublicFallbackDenied,
        error.CleartextDowngradeDenied,
        error.TooManyCandidates,
        error.QueryTooLarge,
        error.QueryExceedsLimits,
        error.OutputTooSmall,
        error.InvalidTransport,
        error.UnsupportedTransport,
        => .configuration,
        error.OutOfMemory => .temporary,
    };
}

pub fn isRetryableFailure(err: Error) bool {
    return switch (err) {
        error.UpstreamTimeout,
        error.UpstreamUnreachable,
        error.TransportFailure,
        error.TlsHandshakeFailed,
        error.MalformedResponse,
        error.NotAResponse,
        error.WrongTransactionId,
        error.WrongQuestion,
        error.WrongPeer,
        error.WrongFamily,
        error.StaleResponse,
        error.TruncatedTcpResponse,
        error.ResponseTooLarge,
        => true,
        else => false,
    };
}

/// Temporary failures, timeouts and exhausted budgets must produce SERVFAIL,
/// never NXDOMAIN. Cancellation is also mapped to SERVFAIL so a cancelled
/// internal lookup cannot accidentally look like a negative answer.
pub fn serverResultForFailure(_: Error) types.ResponseCode {
    return .servfail;
}

// ---------------------------------------------------------------------------
// Limits and configuration
// ---------------------------------------------------------------------------

pub const Limits = struct {
    max_udp_query_len: usize = max_query_wire_len,
    max_udp_response_len: usize = 4096,
    max_tcp_frame_len: usize = max_tcp_frame_cap,
    max_attempts_per_server: u8 = 2,
    max_total_attempts: u8 = 4,
    max_failover_servers: u8 = 2,
    max_candidate_servers: u8 = 4,
    attempt_timeout_ms: u64 = default_attempt_timeout_ms,
    max_timeout_ms: u64 = max_timeout_cap_ms,
    backoff_base_ms: u64 = 50,
    backoff_max_ms: u64 = 500,

    pub fn validate(self: *const Limits) Error!void {
        if (self.max_udp_query_len < wire.header_len or self.max_udp_query_len > max_query_wire_len) {
            return error.InvalidLimits;
        }
        if (self.max_udp_response_len < wire.header_len or self.max_udp_response_len > max_udp_response_cap) {
            return error.InvalidLimits;
        }
        if (self.max_tcp_frame_len < wire.tcp_length_prefix_len + wire.header_len or
            self.max_tcp_frame_len > max_tcp_frame_cap)
        {
            return error.InvalidLimits;
        }
        if (self.max_attempts_per_server == 0 or self.max_attempts_per_server > max_attempts_per_server_cap) {
            return error.InvalidLimits;
        }
        if (self.max_total_attempts == 0 or self.max_total_attempts > max_total_attempts_cap) {
            return error.InvalidLimits;
        }
        if (@as(usize, self.max_failover_servers) > max_failover_cap) return error.InvalidLimits;
        if (self.max_candidate_servers == 0 or @as(usize, self.max_candidate_servers) > max_candidates_cap) {
            return error.InvalidLimits;
        }
        if (@as(usize, self.max_candidate_servers) < @as(usize, self.max_failover_servers) + 1) {
            return error.InvalidLimits;
        }
        if (self.attempt_timeout_ms == 0 or self.attempt_timeout_ms > max_timeout_cap_ms) {
            return error.InvalidLimits;
        }
        if (self.max_timeout_ms == 0 or self.max_timeout_ms > max_timeout_cap_ms) {
            return error.InvalidLimits;
        }
        if (self.backoff_max_ms > max_backoff_cap_ms) return error.InvalidLimits;
        if (self.backoff_base_ms > self.backoff_max_ms) return error.InvalidLimits;
    }
};

pub const EndpointScope = enum {
    lan_router,
    public_recursive,
};

pub const TlsIdentity = struct {
    /// SNI and certificate hostname identity. Never resolved with the system
    /// resolver; the bootstrap address is explicit below.
    server_name: []const u8 = "",
    /// Identifier of the trust store/trust anchor expected for this endpoint.
    trust_anchor_id: []const u8 = "",
};

pub const Bootstrap = struct {
    /// Explicit IP literal. There is no hostname bootstrap path.
    address: ?types.IpAddress = null,
    port: u16 = 0,
};

pub const EndpointConfig = struct {
    id: types.EndpointId = types.endpoint_none,
    scope: EndpointScope = .lan_router,
    transport: types.Transport = .udp,
    bootstrap: Bootstrap = .{},
    tls: ?TlsIdentity = null,
    http_path: []const u8 = default_doh_path,
    /// Public plaintext UDP/TCP is allowed only when explicitly opted in.
    allow_public_plaintext: bool = false,
};

pub const ServerConfig = struct {
    endpoint: EndpointConfig = .{},
    view: types.ViewId = types.view_unknown,
    /// Required true for any server used as a failover target.
    authorized_failover: bool = false,
};

pub const LocalListener = struct {
    address: types.IpAddress,
    port: u16,
};

/// Local listeners/interfaces that must never be used as a bootstrap target.
pub const SelfExclusions = struct {
    listeners: []const LocalListener = &.{},
    local_addresses: []const types.IpAddress = &.{},
};

pub const Query = struct {
    /// Dotted DNS name with trailing dot. Original spelling is preserved in the
    /// outgoing question for response matching/echo semantics.
    name: []const u8,
    qtype: u16 = wire.type_a,
    qclass: u16 = wire.class_in,
    rd: bool = true,
    edns: ?wire.Edns = null,
};

// ---------------------------------------------------------------------------
// Deterministic interfaces
// ---------------------------------------------------------------------------

pub const Clock = struct {
    ctx: ?*anyopaque = null,
    now_ms: *const fn (ctx: ?*anyopaque) u64,
    sleep_ms: *const fn (ctx: ?*anyopaque, ms: u64) void,

    pub fn now(self: *const Clock) u64 {
        return self.now_ms(self.ctx);
    }

    pub fn sleep(self: *const Clock, ms: u64) void {
        if (ms == 0) return;
        self.sleep_ms(self.ctx, ms);
    }
};

pub const Entropy = struct {
    ctx: ?*anyopaque = null,
    next_txid: *const fn (ctx: ?*anyopaque) u16,
    next_source_port: *const fn (ctx: ?*anyopaque) u16,

    pub fn txid(self: *const Entropy) u16 {
        return self.next_txid(self.ctx);
    }

    pub fn sourcePort(self: *const Entropy) u16 {
        return self.next_source_port(self.ctx);
    }
};

pub const ResponseInfo = struct {
    from: types.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    port: u16 = 0,
    /// Optional monotonic timestamp supplied by a deterministic transport.
    /// Production transports leave this null; the exchange engine then uses
    /// the configured Clock for freshness checks.
    received_at_ms: ?u64 = null,
    truncated_by_buffer: bool = false,
};

pub const ExchangeRequest = struct {
    endpoint: EndpointConfig,
    /// Actual transport for this physical attempt. For a UDP truncation retry
    /// this is `.tcp` while `endpoint.transport` remains `.udp` (same route).
    transport: types.Transport,
    /// UDP/DoH: raw DNS query. TCP/TLS/DoQ: 2-byte length-prefixed query.
    payload: []const u8,
    txid: u16,
    source_port: u16,
    started_at_ms: u64,
    deadline_ms: u64,
    timeout_ms: u64,
    cancel: ?*const CancelFlag = null,
};

pub const Transport = struct {
    ctx: ?*anyopaque = null,
    exchange: *const fn (
        ctx: ?*anyopaque,
        request: *const ExchangeRequest,
        out: []u8,
        info: *ResponseInfo,
    ) TransportError!usize,
};

pub const ResolveRequest = struct {
    view: types.ViewId = types.view_unknown,
    query: Query,
    primary: *const ServerConfig,
    failover: []const *const ServerConfig = &.{},
    /// Allows a protected/local route to fail over to a public recursive
    /// server. Default false.
    allow_public_fallback: bool = false,
    /// True for local/protected names: public primary or public failover is
    /// always denied.
    protected_local: bool = false,
    timeout_ms: u64 = default_timeout_ms,
    cancel: ?*const CancelFlag = null,
};

// ---------------------------------------------------------------------------
// Response model
// ---------------------------------------------------------------------------

pub const ResponseClass = enum {
    answer,
    nodata,
    nxdomain,
    refused,
    servfail,
    other,
};

pub const ValidatedResponse = struct {
    /// Points into the caller-provided output buffer. For TCP/TLS/DoQ this is the
    /// DNS payload with the 2-byte length prefix removed.
    wire: []const u8,
    view: types.ViewId = types.view_unknown,
    endpoint_id: types.EndpointId = types.endpoint_none,
    scope: EndpointScope = .lan_router,
    transport: types.Transport = .udp,
    from: types.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    rcode: types.ResponseCode = .noerror,
    rcode_raw: u4 = 0,
    answer_count: u16 = 0,
    authority_count: u16 = 0,
    additional_count: u16 = 0,
    edns_present: bool = false,
    attempts: u8 = 0,
    elapsed_ms: u64 = 0,

    pub fn responseClass(self: *const ValidatedResponse) ResponseClass {
        return switch (self.rcode_raw) {
            0 => if (self.answer_count == 0) .nodata else .answer,
            2 => .servfail,
            3 => .nxdomain,
            5 => .refused,
            else => .other,
        };
    }

    /// Re-encodes only the answer and authority sections. Additional records
    /// and OPT/EDNS are dropped so callers can cache validated answers without
    /// caching unrelated additional records.
    pub fn encodeCacheable(self: *const ValidatedResponse, allocator: std.mem.Allocator, out: []u8) Error!usize {
        if (out.len == 0) return error.OutputTooSmall;
        var decoded = wire.decodeMessage(allocator, self.wire) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedResponse,
        };
        defer decoded.deinit(allocator);

        const cache_msg = wire.Message{
            .header = decoded.header,
            .question = decoded.question,
            .answers = decoded.answers,
            .authorities = decoded.authorities,
            .additionals = &.{},
            .edns = null,
        };
        return wire.encodeMessageInto(&cache_msg, out) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NoSpace, error.MessageTooLarge => return error.OutputTooSmall,
            else => return error.MalformedResponse,
        };
    }
};

const ExpectedQuestion = struct {
    name: wire.Name,
    qtype: u16,
    qclass: u16,
};

// ---------------------------------------------------------------------------
// Configuration security validation
// ---------------------------------------------------------------------------

pub fn validateEndpoint(endpoint: *const EndpointConfig, exclusions: SelfExclusions) Error!void {
    if (endpoint.id == types.endpoint_none) return error.InvalidEndpoint;
    if (endpoint.bootstrap.port == 0) return error.InvalidEndpoint;
    const address = endpoint.bootstrap.address orelse return error.MissingBootstrap;
    if (addressIsUnspecified(address) or addressIsMulticastOrBroadcast(address)) {
        return error.InvalidEndpoint;
    }
    if (endpoint.scope == .lan_router and !isLanAddress(address)) {
        return error.LanRouterAddressRequired;
    }
    if (isSelfBootstrap(address, endpoint.bootstrap.port, exclusions)) {
        return error.SelfBootstrapForbidden;
    }

    switch (endpoint.transport) {
        .udp, .tcp => {
            if (endpoint.tls != null) return error.InvalidTlsIdentity;
            if (endpoint.scope == .public_recursive and !endpoint.allow_public_plaintext) {
                return error.PlaintextPublicDenied;
            }
        },
        .tls, .doh, .doq => {
            const identity = endpoint.tls orelse return error.InvalidTlsIdentity;
            if (!validTlsIdentity(identity)) return error.InvalidTlsIdentity;
            if (endpoint.transport == .doh and !validDohPath(endpoint.http_path)) return error.InvalidEndpoint;
        },
    }
}

pub fn validateServer(
    server: *const ServerConfig,
    expected_view: types.ViewId,
    exclusions: SelfExclusions,
) Error!void {
    if (server.view == types.view_unknown or server.view != expected_view) {
        return error.UnauthorizedView;
    }
    try validateEndpoint(&server.endpoint, exclusions);
}

fn validateFailoverCandidate(
    previous_transport: types.Transport,
    candidate: *const ServerConfig,
    request: *const ResolveRequest,
    exclusions: SelfExclusions,
) Error!void {
    if (!candidate.authorized_failover) return error.UnauthorizedFailover;
    if (candidate.view == types.view_unknown or candidate.view != request.view) {
        return error.UnauthorizedFailover;
    }
    try validateServer(candidate, request.view, exclusions);

    const primary_scope = request.primary.endpoint.scope;
    const candidate_scope = candidate.endpoint.scope;

    if (request.protected_local and candidate_scope == .public_recursive) {
        return error.PublicFallbackDenied;
    }
    if (primary_scope == .lan_router and candidate_scope == .public_recursive) {
        if (!request.allow_public_fallback) return error.PublicFallbackDenied;
    }
    if (primary_scope == .public_recursive and candidate_scope != .public_recursive) {
        return error.UnauthorizedFailover;
    }
    // Once a route reaches an authenticated candidate, all remaining
    // candidates must also be authenticated, even with a plaintext primary.
    if (previous_transport.isEncrypted() and !candidate.endpoint.transport.isEncrypted()) {
        return error.CleartextDowngradeDenied;
    }
}

// ---------------------------------------------------------------------------
// Pure address/name validation helpers
// ---------------------------------------------------------------------------

fn addressIsUnspecified(address: types.IpAddress) bool {
    return switch (address) {
        .v4 => |bytes| bytes[0] == 0 and bytes[1] == 0 and bytes[2] == 0 and bytes[3] == 0,
        .v6 => |bytes| blk: {
            for (bytes) |byte| {
                if (byte != 0) break :blk false;
            }
            break :blk true;
        },
    };
}

fn addressIsMulticastOrBroadcast(address: types.IpAddress) bool {
    return switch (address) {
        .v4 => |bytes| bytes[0] >= 224,
        .v6 => |bytes| bytes[0] == 0xff,
    };
}

fn addressIsV4(address: types.IpAddress) bool {
    return switch (address) {
        .v4 => true,
        .v6 => false,
    };
}

fn mappedV4(bytes: [16]u8) ?[4]u8 {
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        if (bytes[i] != 0) return null;
    }
    if (bytes[10] != 0xff or bytes[11] != 0xff) return null;
    return [4]u8{ bytes[12], bytes[13], bytes[14], bytes[15] };
}

fn isLanV4(bytes: [4]u8) bool {
    if (bytes[0] == 10) return true;
    if (bytes[0] == 172 and bytes[1] >= 16 and bytes[1] <= 31) return true;
    if (bytes[0] == 192 and bytes[1] == 168) return true;
    if (bytes[0] == 127) return true;
    if (bytes[0] == 169 and bytes[1] == 254) return true;
    if (bytes[0] == 100 and bytes[1] >= 64 and bytes[1] <= 127) return true;
    return false;
}

fn isLanAddress(address: types.IpAddress) bool {
    return switch (address) {
        .v4 => |bytes| isLanV4(bytes),
        .v6 => |bytes| blk: {
            if (mappedV4(bytes)) |v4| break :blk isLanV4(v4);
            if (bytes[0] == 0xfc or bytes[0] == 0xfd) break :blk true;
            if (bytes[0] == 0xfe and (bytes[1] & 0xc0) == 0x80) break :blk true;
            var i: usize = 0;
            while (i < 15) : (i += 1) {
                if (bytes[i] != 0) break :blk false;
            }
            break :blk bytes[15] == 1;
        },
    };
}

fn isLoopbackAddress(address: types.IpAddress) bool {
    return switch (address) {
        .v4 => |bytes| bytes[0] == 127,
        .v6 => |bytes| blk: {
            if (mappedV4(bytes)) |v4| break :blk v4[0] == 127;
            var i: usize = 0;
            while (i < 15) : (i += 1) {
                if (bytes[i] != 0) break :blk false;
            }
            break :blk bytes[15] == 1;
        },
    };
}

fn isSelfBootstrap(address: types.IpAddress, port: u16, exclusions: SelfExclusions) bool {
    for (exclusions.listeners) |listener| {
        if (listener.port != port) continue;
        if (listener.address.eql(address)) return true;
        if (addressIsUnspecified(listener.address) and isLoopbackAddress(address)) {
            // An IPv6 wildcard may be dual-stack; an IPv4 wildcard only
            // aliases IPv4 loopback/local addresses.
            if (!addressIsV4(listener.address) or addressIsV4(address)) return true;
        }
    }
    for (exclusions.local_addresses) |local| {
        if (local.eql(address)) return true;
    }
    return false;
}

fn validLabel(label: []const u8) bool {
    if (label.len == 0 or label.len > 63) return false;
    if (label[0] == '-' or label[label.len - 1] == '-') return false;
    for (label) |byte| {
        const ok = (byte >= 'a' and byte <= 'z') or
            (byte >= 'A' and byte <= 'Z') or
            (byte >= '0' and byte <= '9') or
            byte == '-';
        if (!ok) return false;
    }
    return true;
}

pub fn validServerName(name: []const u8) bool {
    if (name.len == 0 or name.len > 253) return false;
    if (name[name.len - 1] == '.') return false;
    var label_start: usize = 0;
    var labels: usize = 0;
    var i: usize = 0;
    while (i < name.len) : (i += 1) {
        if (name[i] == '.') {
            if (!validLabel(name[label_start..i])) return false;
            labels += 1;
            label_start = i + 1;
        }
    }
    if (!validLabel(name[label_start..])) return false;
    labels += 1;
    return labels >= 2;
}

pub fn validDohPath(path: []const u8) bool {
    if (path.len == 0 or path.len > 128 or path[0] != '/') return false;
    for (path) |byte| {
        if (byte < 0x21 or byte > 0x7e) return false;
    }
    return true;
}

fn validTlsIdentity(identity: TlsIdentity) bool {
    if (!validServerName(identity.server_name)) return false;
    if (identity.trust_anchor_id.len == 0 or identity.trust_anchor_id.len > 128) return false;
    for (identity.trust_anchor_id) |byte| {
        if (byte < 0x21 or byte > 0x7e) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Query template construction
// ---------------------------------------------------------------------------

fn buildQueryTemplate(query: *const Query, out: []u8, limits: *const Limits) Error!usize {
    if (out.len < wire.header_len) return error.OutputTooSmall;
    const canonical = wire.Name.parse(query.name) catch return error.InvalidQuery;
    const original = wire.Name.parsePreserveCase(query.name) catch return error.InvalidQuery;

    if (query.edns) |edns| {
        if (edns.udp_payload_size > limits.max_udp_response_len) return error.QueryExceedsLimits;
        if (edns.options.len > limits.max_udp_query_len) return error.QueryTooLarge;
    }

    var flags: u16 = 0;
    if (query.rd) flags |= wire.flag_rd;
    const msg = wire.Message{
        .header = .{
            .id = 0,
            .flags = flags,
            .qdcount = 1,
        },
        .question = .{
            .name = canonical,
            .original_name = original,
            .qtype = query.qtype,
            .qclass = query.qclass,
        },
        .edns = query.edns,
    };
    const len = wire.encodeMessageInto(&msg, out) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.NoSpace, error.MessageTooLarge => return error.QueryTooLarge,
        else => return error.InvalidQuery,
    };
    if (len > limits.max_udp_query_len or len > max_query_wire_len) return error.QueryTooLarge;
    return len;
}

fn patchTransactionId(buf: []u8, transport: types.Transport, txid: u16) void {
    const offset: usize = if (transport.isFramed()) wire.tcp_length_prefix_len else 0;
    buf[offset] = @intCast((txid >> 8) & 0xFF);
    buf[offset + 1] = @intCast(txid & 0xFF);
}

// ---------------------------------------------------------------------------
// Exchange engine
// ---------------------------------------------------------------------------

pub const Resolver = struct {
    transport: Transport,
    clock: Clock,
    entropy: Entropy,
    limits: Limits = .{},
    self_exclusions: SelfExclusions = .{},

    pub fn init(transport: Transport, clock: Clock, entropy: Entropy) Resolver {
        return .{
            .transport = transport,
            .clock = clock,
            .entropy = entropy,
        };
    }

    pub fn validateServerConfig(self: *const Resolver, server: *const ServerConfig) Error!void {
        try self.limits.validate();
        const expected_view = server.view;
        if (expected_view == types.view_unknown) return error.UnauthorizedView;
        try validateServer(server, expected_view, self.self_exclusions);
    }

    pub fn exchange(
        self: *const Resolver,
        allocator: std.mem.Allocator,
        request: *const ResolveRequest,
        out: []u8,
    ) Error!ValidatedResponse {
        try self.limits.validate();
        if (request.timeout_ms == 0 or request.timeout_ms > self.limits.max_timeout_ms) {
            return error.InvalidLimits;
        }
        if (out.len < wire.header_len) return error.OutputTooSmall;

        if (request.failover.len > @as(usize, self.limits.max_failover_servers) or
            request.failover.len + 1 > @as(usize, self.limits.max_candidate_servers))
        {
            return error.TooManyCandidates;
        }

        try validateServer(request.primary, request.view, self.self_exclusions);
        if (request.protected_local and request.primary.endpoint.scope == .public_recursive) {
            return error.PublicFallbackDenied;
        }

        var candidates: [max_candidates_cap]*const ServerConfig = undefined;
        candidates[0] = request.primary;
        var candidate_count: usize = 1;
        for (request.failover) |candidate| {
            const previous = candidates[candidate_count - 1].endpoint.transport;
            try validateFailoverCandidate(previous, candidate, request, self.self_exclusions);
            for (candidates[0..candidate_count]) |existing| {
                if (existing.endpoint.id == candidate.endpoint.id) return error.UnauthorizedFailover;
            }
            candidates[candidate_count] = candidate;
            candidate_count += 1;
        }

        // Reserve the prefix once. All attempts share the same DNS bytes;
        // only the transaction ID changes between synchronous exchanges.
        var template_buf: [wire.tcp_length_prefix_len + max_query_wire_len]u8 = undefined;
        const template_len = try buildQueryTemplate(&request.query, template_buf[wire.tcp_length_prefix_len..], &self.limits);
        const frame = template_buf[0 .. wire.tcp_length_prefix_len + template_len];
        frame[0..wire.tcp_length_prefix_len].* = wire.tcpLengthPrefix(@intCast(template_len));
        const expected_name = wire.Name.parse(request.query.name) catch return error.InvalidQuery;

        const cancel = request.cancel;
        if (isCancelled(cancel)) return error.Cancelled;
        const start_ms = self.clock.now();
        const deadline_ms = start_ms +| request.timeout_ms;

        var attempts: u8 = 0;
        var last_error: Error = error.DeadlineExceeded;
        var candidate_index: usize = 0;
        while (candidate_index < candidate_count) : (candidate_index += 1) {
            const server = candidates[candidate_index];
            const endpoint = &server.endpoint;
            var attempts_on_server: u8 = 0;
            var force_tcp = false;
            var tcp_fallback_used = false;

            server_loop: while (true) {
                const fallback_now = force_tcp;
                force_tcp = false;
                if (!fallback_now and attempts_on_server >= self.limits.max_attempts_per_server) {
                    break :server_loop;
                }
                if (attempts >= self.limits.max_total_attempts) {
                    return error.AttemptBudgetExhausted;
                }
                if (isCancelled(cancel)) return error.Cancelled;

                const now_ms = self.clock.now();
                if (now_ms >= deadline_ms) return error.DeadlineExceeded;
                const remaining_ms = deadline_ms - now_ms;
                const attempt_timeout_ms = @min(self.limits.attempt_timeout_ms, remaining_ms);
                if (attempt_timeout_ms == 0) return error.DeadlineExceeded;

                const attempt_transport: types.Transport = if (fallback_now) .tcp else endpoint.transport;
                if (fallback_now and endpoint.transport != .udp) return error.InvalidTransport;

                const txid = self.entropy.txid();
                const source_port = self.entropy.sourcePort();

                const payload = if (attempt_transport.isFramed()) framed: {
                    if (frame.len > self.limits.max_tcp_frame_len) return error.QueryTooLarge;
                    if (out.len < wire.tcp_length_prefix_len + wire.header_len) return error.OutputTooSmall;
                    break :framed frame;
                } else frame[wire.tcp_length_prefix_len..];
                patchTransactionId(payload, attempt_transport, txid);

                if (!fallback_now) {
                    attempts_on_server += 1;
                } else {
                    tcp_fallback_used = true;
                }
                attempts += 1;

                if (self.attemptOnce(
                    allocator,
                    endpoint,
                    attempt_transport,
                    payload,
                    txid,
                    source_port,
                    now_ms,
                    deadline_ms,
                    attempt_timeout_ms,
                    &expected_name,
                    request.query.qtype,
                    request.query.qclass,
                    cancel,
                    out,
                )) |value| {
                    var response = value;
                    response.view = request.view;
                    response.endpoint_id = endpoint.id;
                    response.scope = endpoint.scope;
                    response.transport = attempt_transport;
                    response.attempts = attempts;
                    const finished_ms = self.clock.now();
                    response.elapsed_ms = if (finished_ms >= start_ms) finished_ms - start_ms else 0;
                    return response;
                } else |err| {
                    last_error = err;
                    if (err == error.Cancelled) return error.Cancelled;
                    if (err == error.UnsupportedTransport) return err;
                    if (err == error.UdpTruncated) {
                        if (endpoint.transport != .udp or attempt_transport != .udp or tcp_fallback_used) {
                            return error.MalformedResponse;
                        }
                        if (attempts >= self.limits.max_total_attempts) {
                            return error.AttemptBudgetExhausted;
                        }
                        tcp_fallback_used = true;
                        force_tcp = true;
                        continue :server_loop;
                    }
                    if (err == error.TlsTrustFailed or err == error.TlsHostnameMismatch) {
                        break :server_loop;
                    }
                    if (!isRetryableFailure(err)) break :server_loop;
                    if (attempts_on_server >= self.limits.max_attempts_per_server or
                        attempts >= self.limits.max_total_attempts)
                    {
                        break :server_loop;
                    }

                    const retry_index: u8 = if (attempts_on_server > 0) attempts_on_server - 1 else 0;
                    const delay_ms = self.backoffDelay(retry_index);
                    const before_sleep = self.clock.now();
                    if (before_sleep >= deadline_ms) return error.DeadlineExceeded;
                    const time_left = deadline_ms - before_sleep;
                    if (delay_ms >= time_left) return error.DeadlineExceeded;
                    if (delay_ms != 0) self.clock.sleep(delay_ms);
                    if (isCancelled(cancel)) return error.Cancelled;
                    const after_sleep = self.clock.now();
                    if (after_sleep >= deadline_ms) return error.DeadlineExceeded;
                    continue :server_loop;
                }
            }
        }

        return last_error;
    }

    fn backoffDelay(self: *const Resolver, retry_index: u8) u64 {
        var delay = self.limits.backoff_base_ms;
        var i: u8 = 0;
        while (i < retry_index and delay < self.limits.backoff_max_ms) : (i += 1) {
            if (delay > self.limits.backoff_max_ms / 2) {
                delay = self.limits.backoff_max_ms;
                break;
            }
            delay *= 2;
        }
        return @min(delay, self.limits.backoff_max_ms);
    }

    fn attemptOnce(
        self: *const Resolver,
        allocator: std.mem.Allocator,
        endpoint: *const EndpointConfig,
        attempt_transport: types.Transport,
        payload: []const u8,
        txid: u16,
        source_port: u16,
        started_at_ms: u64,
        deadline_ms: u64,
        timeout_ms: u64,
        expected_name: *const wire.Name,
        expected_qtype: u16,
        expected_qclass: u16,
        cancel: ?*const CancelFlag,
        out: []u8,
    ) Error!ValidatedResponse {
        const endpoint_address = endpoint.bootstrap.address orelse return error.MissingBootstrap;
        var info = ResponseInfo{};
        const exchange_request = ExchangeRequest{
            .endpoint = endpoint.*,
            .transport = attempt_transport,
            .payload = payload,
            .txid = txid,
            .source_port = source_port,
            .started_at_ms = started_at_ms,
            .deadline_ms = deadline_ms,
            .timeout_ms = timeout_ms,
            .cancel = cancel,
        };

        const received_len = self.transport.exchange(self.transport.ctx, &exchange_request, out, &info) catch |transport_err| {
            if (isCancelled(cancel)) return error.Cancelled;
            if (self.clock.now() >= deadline_ms) return error.DeadlineExceeded;
            return mapTransportError(transport_err);
        };
        if (isCancelled(cancel)) return error.Cancelled;

        if (info.truncated_by_buffer) return error.ResponseTooLarge;

        const now_after = self.clock.now();
        if (now_after < started_at_ms) return error.StaleResponse;
        if (info.received_at_ms) |received_at| {
            if (received_at < started_at_ms or received_at >= deadline_ms) return error.StaleResponse;
        }
        if (now_after >= deadline_ms) return error.DeadlineExceeded;

        if (received_len > out.len) return error.MalformedResponse;

        // Expected peer and family are checked before accepting any payload.
        if (addressIsV4(endpoint_address) != addressIsV4(info.from)) return error.WrongFamily;
        if (!endpoint_address.eql(info.from)) return error.WrongPeer;
        if (info.port != endpoint.bootstrap.port) return error.WrongPeer;

        var dns_wire: []const u8 = undefined;
        if (!attempt_transport.isFramed()) {
            if (received_len < wire.header_len) return error.MalformedResponse;
            const limit = if (attempt_transport == .udp) self.limits.max_udp_response_len else wire.max_message_len;
            if (received_len > limit) return error.ResponseTooLarge;
            dns_wire = out[0..received_len];
        } else {
            if (received_len < wire.tcp_length_prefix_len + wire.header_len) return error.MalformedResponse;
            if (received_len > self.limits.max_tcp_frame_len) return error.ResponseTooLarge;
            const prefix: [2]u8 = out[0..2].*;
            const declared = wire.tcpLengthFromPrefix(prefix);
            if (declared == 0) return error.MalformedResponse;
            if (@as(usize, declared) > wire.max_message_len) return error.ResponseTooLarge;
            if (wire.tcp_length_prefix_len + @as(usize, declared) != received_len) {
                return error.MalformedResponse;
            }
            dns_wire = out[wire.tcp_length_prefix_len..received_len];
        }

        var msg = wire.decodeMessage(allocator, dns_wire) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.MultipleQuestions, error.InvalidQuestionCount => return error.WrongQuestion,
            else => return error.MalformedResponse,
        };
        defer msg.deinit(allocator);

        if (!msg.header.qr()) return error.NotAResponse;
        if (msg.header.opcode() != 0) return error.WrongQuestion;
        if (msg.header.id != txid) return error.WrongTransactionId;
        if (msg.header.qdcount != 1 or msg.question == null) return error.WrongQuestion;
        const question = msg.question.?;
        if (!question.name.eql(expected_name)) return error.WrongQuestion;
        if (question.qtype != expected_qtype or question.qclass != expected_qclass) {
            return error.WrongQuestion;
        }
        if (msg.header.tc()) {
            if (attempt_transport == .udp) return error.UdpTruncated;
            return error.TruncatedTcpResponse;
        }

        const rcode_raw = msg.header.rcode();
        return ValidatedResponse{
            .wire = dns_wire,
            .transport = attempt_transport,
            .from = info.from,
            .rcode = types.ResponseCode.fromU4(rcode_raw),
            .rcode_raw = rcode_raw,
            .answer_count = @intCast(msg.answers.len),
            .authority_count = @intCast(msg.authorities.len),
            .additional_count = @intCast(msg.additionals.len),
            .edns_present = msg.edns != null,
        };
    }
};

fn mapTransportError(err: TransportError) Error {
    return switch (err) {
        error.Timeout => error.UpstreamTimeout,
        error.Unreachable => error.UpstreamUnreachable,
        error.UnsupportedTransport => error.UnsupportedTransport,
        error.Cancelled => error.Cancelled,
        error.TlsTrustFailed => error.TlsTrustFailed,
        error.TlsHostnameMismatch => error.TlsHostnameMismatch,
        error.TlsHandshakeFailed => error.TlsHandshakeFailed,
        error.MalformedFrame => error.MalformedResponse,
        error.ResponseTooLarge => error.ResponseTooLarge,
        error.ConnectionReset => error.TransportFailure,
        error.TransportFailure => error.TransportFailure,
    };
}

// ---------------------------------------------------------------------------
// Production OS-backed clock/entropy/transport
// ---------------------------------------------------------------------------

pub const SystemClock = struct {
    io: std.Io,

    pub fn init(io: std.Io) SystemClock {
        return .{ .io = io };
    }

    pub fn clock(self: *SystemClock) Clock {
        return .{
            .ctx = self,
            .now_ms = nowFn,
            .sleep_ms = sleepFn,
        };
    }

    fn nowFn(ctx: ?*anyopaque) u64 {
        const self: *SystemClock = @ptrCast(@alignCast(ctx.?));
        const timestamp = std.Io.Timestamp.now(self.io, .boot);
        const ms = timestamp.toMilliseconds();
        return if (ms <= 0) 0 else @intCast(ms);
    }

    fn sleepFn(ctx: ?*anyopaque, ms: u64) void {
        if (ms == 0) return;
        const self: *SystemClock = @ptrCast(@alignCast(ctx.?));
        const duration = std.Io.Clock.Duration{
            .raw = std.Io.Duration.fromMilliseconds(@intCast(@min(ms, max_backoff_cap_ms))),
            .clock = .boot,
        };
        duration.sleep(self.io) catch {};
    }
};

pub const SystemEntropy = struct {
    io: std.Io,

    pub fn init(io: std.Io) SystemEntropy {
        return .{ .io = io };
    }

    pub fn entropy(self: *SystemEntropy) Entropy {
        return .{
            .ctx = self,
            .next_txid = txidFn,
            .next_source_port = sourcePortFn,
        };
    }

    fn txidFn(ctx: ?*anyopaque) u16 {
        const self: *SystemEntropy = @ptrCast(@alignCast(ctx.?));
        var bytes: [2]u8 = undefined;
        std.Io.random(self.io, bytes[0..]);
        return (@as(u16, bytes[0]) << 8) | @as(u16, bytes[1]);
    }

    fn sourcePortFn(ctx: ?*anyopaque) u16 {
        const self: *SystemEntropy = @ptrCast(@alignCast(ctx.?));
        var bytes: [2]u8 = undefined;
        std.Io.random(self.io, bytes[0..]);
        const raw: u32 = (@as(u32, bytes[0]) << 8) | @as(u32, bytes[1]);
        const span: u32 = 65536 - 1024;
        return @intCast(1024 + (raw % span));
    }
};

pub const SystemTransport = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    trust_anchor_id: []const u8,
    ca_bundle: *std.crypto.Certificate.Bundle,
    ca_lock: *std.Io.RwLock,
    tls_client: ?httpx.tls.Client = null,
    raw_io: ?home_io.IoService = null,

    pub fn init(
        io: std.Io,
        gpa: std.mem.Allocator,
        trust_anchor_id: []const u8,
        ca_bundle: *std.crypto.Certificate.Bundle,
        ca_lock: *std.Io.RwLock,
    ) SystemTransport {
        return .{
            .io = io,
            .gpa = gpa,
            .trust_anchor_id = trust_anchor_id,
            .ca_bundle = ca_bundle,
            .ca_lock = ca_lock,
        };
    }

    fn ensureRawIo(self: *SystemTransport) TransportError!*home_io.IoService {
        if (self.raw_io) |*service| return service;
        self.raw_io = home_io.IoService.init(self.gpa, .{
            .max_inflight = 4,
            .reserved_control = 1,
            .max_buffer_bytes = max_tcp_frame_cap,
            .clock = .{},
        }) catch return error.TransportFailure;
        if (self.raw_io) |*service| return service;
        unreachable;
    }

    pub fn ioProbe(self: *const SystemTransport) ?*const home_io.Probe {
        if (self.raw_io) |*service| return service.probe();
        return null;
    }

    pub fn deinit(self: *SystemTransport) void {
        if (self.raw_io) |*service| service.deinit();
        self.raw_io = null;
        if (self.tls_client) |*client| client.deinit();
        self.tls_client = null;
    }

    fn ensureTlsClient(self: *SystemTransport) TransportError!*httpx.tls.Client {
        if (self.tls_client) |*client| return client;
        self.tls_client = httpx.tls.Client.init(self.gpa, self.io, .{
            .verify = .caBundle,
            .alpn = &.{ .h2, .@"http/1.1" },
            .transport = .native,
        }) catch {
            return error.TlsTrustFailed;
        };
        if (self.tls_client) |*client| return client;
        unreachable;
    }

    pub fn transport(self: *SystemTransport) Transport {
        return .{
            .ctx = self,
            .exchange = exchangeFn,
        };
    }

    fn exchangeFn(
        ctx: ?*anyopaque,
        request: *const ExchangeRequest,
        out: []u8,
        info: *ResponseInfo,
    ) TransportError!usize {
        const self: *SystemTransport = @ptrCast(@alignCast(ctx.?));
        return self.exchange(request, out, info);
    }

    pub fn exchange(
        self: *SystemTransport,
        request: *const ExchangeRequest,
        out: []u8,
        info: *ResponseInfo,
    ) TransportError!usize {
        if (isCancelled(request.cancel)) return error.Cancelled;
        const address = request.endpoint.bootstrap.address orelse return error.TransportFailure;
        if (request.endpoint.bootstrap.port == 0 or addressIsUnspecified(address) or
            addressIsMulticastOrBroadcast(address)) return error.TransportFailure;
        // Resolver validates these invariants before every exchange. Keep the
        // same fail-closed guard at the socket boundary so a direct transport
        // caller cannot bypass plaintext scope rules.
        if (request.endpoint.scope == .lan_router and !isLanAddress(address)) {
            return error.TransportFailure;
        }
        if (!request.transport.isEncrypted()) {
            if (request.endpoint.transport.isEncrypted() or request.endpoint.tls != null) return error.TransportFailure;
            if (request.endpoint.scope == .public_recursive and !request.endpoint.allow_public_plaintext) {
                return error.TransportFailure;
            }
        }
        return switch (request.transport) {
            .udp => self.exchangeUdp(request, address, out, info),
            .tcp, .tls, .doh => self.exchangeStreamWithRetry(request, address, out, info),
            // There is no QUIC stack here. Never substitute UDP, TCP or DoT.
            .doq => error.UnsupportedTransport,
        };
    }

    /// Keep the whole exchange inside the original deadline. A closed idle
    /// TLS/HTTP connection gets one fresh connect/request attempt before the
    /// failure is returned to serveRuntime.
    fn exchangeStreamWithRetry(
        self: *SystemTransport,
        request: *const ExchangeRequest,
        address: types.IpAddress,
        out: []u8,
        info: *ResponseInfo,
    ) TransportError!usize {
        const deadline = deadlineFromNow(self.io, request.timeout_ms);
        var attempt: usize = 0;
        while (attempt < stream_exchange_attempts) : (attempt += 1) {
            if (isCancelled(request.cancel)) return error.Cancelled;
            const remaining_ms = remainingTimeoutMs(self.io, deadline) catch |err| return err;
            var attempt_request = request.*;
            attempt_request.timeout_ms = remaining_ms;
            var attempt_info: ResponseInfo = .{};
            const result = switch (request.transport) {
                .tcp => self.exchangeTcp(&attempt_request, address, out, &attempt_info),
                .tls => self.exchangeTls(&attempt_request, address, out, &attempt_info),
                .doh => self.exchangeDoh(&attempt_request, address, out, &attempt_info),
                else => unreachable,
            };
            if (result) |received| {
                info.* = attempt_info;
                return received;
            } else |err| {
                if (!isRetryableStreamFailure(err) or attempt + 1 >= stream_exchange_attempts) {
                    return err;
                }
            }
        }
        unreachable;
    }

    fn exchangeUdp(
        self: *SystemTransport,
        request: *const ExchangeRequest,
        address: types.IpAddress,
        out: []u8,
        info: *ResponseInfo,
    ) TransportError!usize {
        if (out.len == 0) return error.ResponseTooLarge;
        const deadline_ms = (home_io.Clock{}).nowMs() +| request.timeout_ms;
        const service = try self.ensureRawIo();
        const local_address: std.Io.net.IpAddress = switch (address) {
            .v4 => .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = request.source_port } },
            .v6 => .{ .ip6 = .{ .bytes = @splat(0), .port = request.source_port } },
        };
        var socket = std.Io.net.IpAddress.bind(&local_address, self.io, .{ .mode = .dgram }) catch |err| {
            if (isCancelled(request.cancel)) return error.Cancelled;
            return mapNetError(err);
        };
        defer socket.close(self.io);

        const destination = toNetAddress(address, request.endpoint.bootstrap.port);
        var destination_storage: std.Io.Threaded.PosixAddress = undefined;
        const destination_bytes = toPosixAddressBytes(&destination, &destination_storage);
        var empty: [0]u8 = .{};
        _ = try submitRawAndWait(
            service,
            .connect,
            socket.handle,
            empty[0..],
            destination_bytes,
            deadline_ms,
            request.cancel,
        );
        const written = try submitRawAndWait(
            service,
            .write,
            socket.handle,
            @constCast(request.payload),
            &.{},
            deadline_ms,
            request.cancel,
        );
        if (written != request.payload.len) return error.TransportFailure;

        var response_buf: [wire.max_message_len + 1]u8 = undefined;
        const received = try submitRawAndWait(
            service,
            .read,
            socket.handle,
            response_buf[0..],
            &.{},
            deadline_ms,
            request.cancel,
        );
        if (received == response_buf.len or received > wire.max_message_len or received > out.len) {
            return error.ResponseTooLarge;
        }
        @memcpy(out[0..received], response_buf[0..received]);
        info.* = .{
            .from = address,
            .port = request.endpoint.bootstrap.port,
            .received_at_ms = null,
            .truncated_by_buffer = false,
        };
        return received;
    }

    fn exchangeTcp(
        self: *SystemTransport,
        request: *const ExchangeRequest,
        address: types.IpAddress,
        out: []u8,
        info: *ResponseInfo,
    ) TransportError!usize {
        if (out.len < wire.tcp_length_prefix_len + wire.header_len) return error.ResponseTooLarge;
        if (request.payload.len < wire.tcp_length_prefix_len + wire.header_len or
            request.payload.len > max_tcp_frame_cap) return error.MalformedFrame;
        if (wire.tcpLengthFromPrefix(request.payload[0..wire.tcp_length_prefix_len].*) !=
            request.payload.len - wire.tcp_length_prefix_len) return error.MalformedFrame;

        const deadline_ms = (home_io.Clock{}).nowMs() +| request.timeout_ms;
        const service = try self.ensureRawIo();
        const destination = toNetAddress(address, request.endpoint.bootstrap.port);
        var stream = try connectRawStream(self.io, service, &destination, deadline_ms, request.cancel);
        defer stream.close(self.io);

        var sent: usize = 0;
        while (sent < request.payload.len) {
            const written = try submitRawAndWait(
                service,
                .write,
                stream.socket.handle,
                @constCast(request.payload[sent..]),
                &.{},
                deadline_ms,
                request.cancel,
            );
            if (written == 0 or written > request.payload.len - sent) return error.TransportFailure;
            sent += written;
        }

        var prefix: [2]u8 = undefined;
        var prefix_got: usize = 0;
        while (prefix_got < prefix.len) {
            const read = try submitRawAndWait(
                service,
                .read,
                stream.socket.handle,
                prefix[prefix_got..],
                &.{},
                deadline_ms,
                request.cancel,
            );
            if (read == 0) return error.Unreachable;
            if (read > prefix.len - prefix_got) return error.TransportFailure;
            prefix_got += read;
        }
        const frame_len = wire.tcpLengthFromPrefix(prefix);
        if (frame_len == 0) return error.MalformedFrame;
        const total = wire.tcp_length_prefix_len + @as(usize, frame_len);
        if (total > out.len or total > max_tcp_frame_cap) return error.ResponseTooLarge;
        out[0] = prefix[0];
        out[1] = prefix[1];

        const body = out[wire.tcp_length_prefix_len..total];
        var body_got: usize = 0;
        while (body_got < body.len) {
            const read = try submitRawAndWait(
                service,
                .read,
                stream.socket.handle,
                body[body_got..],
                &.{},
                deadline_ms,
                request.cancel,
            );
            if (read == 0) return error.Unreachable;
            if (read > body.len - body_got) return error.TransportFailure;
            body_got += read;
        }

        info.* = .{
            .from = address,
            .port = request.endpoint.bootstrap.port,
            .received_at_ms = null,
            .truncated_by_buffer = false,
        };
        return total;
    }

    fn exchangeDoh(
        self: *SystemTransport,
        request: *const ExchangeRequest,
        address: types.IpAddress,
        out: []u8,
        info: *ResponseInfo,
    ) TransportError!usize {
        const identity = request.endpoint.tls orelse return error.TlsHandshakeFailed;
        if (!validTlsIdentity(identity)) return error.TlsTrustFailed;
        // Native httpx TLS verifies against the system trust store, so a DoH
        // endpoint must name that anchor and match this transport's anchor.
        if (!std.mem.eql(u8, identity.trust_anchor_id, self.trust_anchor_id) or
            !std.mem.eql(u8, identity.trust_anchor_id, system_trust_anchor_id))
        {
            return error.TlsTrustFailed;
        }
        if (out.len < wire.header_len) return error.ResponseTooLarge;
        if (request.payload.len < wire.header_len or request.payload.len > wire.max_message_len) {
            return error.MalformedFrame;
        }
        if (!validDohPath(request.endpoint.http_path)) return error.MalformedFrame;
        if (isCancelled(request.cancel)) return error.Cancelled;

        const deadline = deadlineFromNow(self.io, request.timeout_ms);
        const destination = toNetAddress(address, request.endpoint.bootstrap.port);
        const stream = try connectStream(self, &destination, deadline, request.cancel);
        var sock = httpx.tcp.Connection.init(stream, self.io);
        sock.setCancelFlag(request.cancel);
        var sock_open = true;
        defer {
            if (sock_open) sock.close();
        }

        const timeout_ms = try remainingTimeoutMs(self.io, deadline);
        sock.setReadTimeoutMs(timeout_ms);
        sock.setWriteTimeoutMs(timeout_ms);

        const tls_client = try self.ensureTlsClient();
        var conn = tls_client.connect(&sock, identity.server_name, .{
            .alpn = &.{ .h2, .@"http/1.1" },
            .transport = .native,
        }) catch |err| return self.mapDohFailure(request, deadline, err);
        sock_open = false;
        var conn_open = true;
        defer {
            if (conn_open) conn.deinit();
        }

        const negotiated = conn.alpn();
        if (negotiated == null or negotiated.? == .@"http/1.1") {
            conn.deinit();
            conn_open = false;
            return self.exchangeTlsUntil(request, address, out, info, deadline);
        }
        if (negotiated.? != .h2) return error.TlsHandshakeFailed;

        const h2 = httpx.http2.Client.connectTls(self.gpa, &conn) catch |err| {
            const mapped = self.mapDohFailure(request, deadline, err);
            conn.deinit();
            conn_open = false;
            return mapped;
        };
        conn_open = false;
        defer h2.deinit();

        var authority_buf: [320]u8 = undefined;
        const authority = if (request.endpoint.bootstrap.port == 443)
            identity.server_name
        else
            std.fmt.bufPrint(&authority_buf, "{s}:{d}", .{
                identity.server_name,
                request.endpoint.bootstrap.port,
            }) catch return error.TransportFailure;
        const headers = [_]httpx.http2.transport.Header{
            .{ .name = "accept", .value = doh_media_type },
            .{ .name = "content-type", .value = doh_media_type },
            .{ .name = "accept-encoding", .value = "identity" },
        };
        const max_bytes = @min(out.len, wire.max_message_len);
        if (isCancelled(request.cancel)) return error.Cancelled;
        if (deadlineExpired(self.io, deadline)) return error.Timeout;
        const response = h2.request(
            "POST",
            request.endpoint.http_path,
            &headers,
            "https",
            authority,
            request.payload,
            max_bytes,
        ) catch |err| return self.mapDohFailure(request, deadline, err);
        defer response.deinit();

        const total = validateDohResponse(response.status, response.headers, response.body, out) catch |err| return err;
        if (isCancelled(request.cancel)) return error.Cancelled;
        if (deadlineExpired(self.io, deadline)) return error.Timeout;
        info.* = .{
            .from = address,
            .port = request.endpoint.bootstrap.port,
            .truncated_by_buffer = false,
        };
        return total;
    }

    fn exchangeTls(
        self: *SystemTransport,
        request: *const ExchangeRequest,
        address: types.IpAddress,
        out: []u8,
        info: *ResponseInfo,
    ) TransportError!usize {
        return self.exchangeTlsUntil(
            request,
            address,
            out,
            info,
            deadlineFromNow(self.io, request.timeout_ms),
        );
    }

    fn exchangeTlsUntil(
        self: *SystemTransport,
        request: *const ExchangeRequest,
        address: types.IpAddress,
        out: []u8,
        info: *ResponseInfo,
        deadline: std.Io.Timestamp,
    ) TransportError!usize {
        const identity = request.endpoint.tls orelse return error.TlsHandshakeFailed;
        if (!validTlsIdentity(identity)) return error.TlsTrustFailed;
        if (!std.mem.eql(u8, identity.trust_anchor_id, self.trust_anchor_id)) {
            return error.TlsTrustFailed;
        }
        const prefix_len: usize = if (request.transport.isFramed()) wire.tcp_length_prefix_len else 0;
        if (out.len < prefix_len + wire.header_len) return error.ResponseTooLarge;
        if (request.payload.len < prefix_len + wire.header_len or
            request.payload.len > prefix_len + wire.max_message_len) return error.MalformedFrame;
        if (request.transport == .doh) {
            if (!validDohPath(request.endpoint.http_path)) return error.MalformedFrame;
        } else if (wire.tcpLengthFromPrefix(request.payload[0..2].*) != request.payload.len - prefix_len) {
            return error.MalformedFrame;
        }

        const destination = toNetAddress(address, request.endpoint.bootstrap.port);
        const stream = try connectStream(self, &destination, deadline, request.cancel);
        defer stream.close(self.io);

        const Scratch = struct {
            input_buffer: [std.crypto.tls.Client.min_buffer_len]u8,
            output_buffer: [std.crypto.tls.Client.min_buffer_len]u8,
            client_read_buffer: [std.crypto.tls.Client.min_buffer_len]u8,
            client_write_buffer: [std.crypto.tls.max_ciphertext_inner_record_len]u8,
        };
        const scratch = self.gpa.create(Scratch) catch return error.TransportFailure;
        defer self.gpa.destroy(scratch);

        var input = TlsInput{
            .interface = .{
                .vtable = &.{
                    .stream = tlsReaderStream,
                    .readVec = tlsReaderReadVec,
                },
                .buffer = scratch.input_buffer[0..],
                .seek = 0,
                .end = 0,
            },
            .io = self.io,
            .stream = stream,
            .deadline = deadline,
            .cancel = request.cancel,
        };
        var output = TlsOutput{
            .interface = .{
                .vtable = &.{ .drain = tlsWriterDrain },
                .buffer = scratch.output_buffer[0..],
                .end = 0,
            },
            .io = self.io,
            .stream = stream,
            .deadline = deadline,
            .cancel = request.cancel,
        };

        var entropy: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
        std.Io.randomSecure(self.io, entropy[0..]) catch |err| {
            if (err == error.Canceled) return error.Cancelled;
            return error.TlsHandshakeFailed;
        };

        var client = std.crypto.tls.Client.init(&input.interface, &output.interface, .{
            .host = .{ .explicit = identity.server_name },
            .ca = .{ .bundle = .{
                .gpa = self.gpa,
                .io = self.io,
                .lock = self.ca_lock,
                .bundle = self.ca_bundle,
            } },
            .write_buffer = scratch.client_write_buffer[0..],
            .read_buffer = scratch.client_read_buffer[0..],
            .entropy = &entropy,
            .realtime_now = std.Io.Timestamp.now(self.io, .real),
        }) catch |err| {
            if (isCancelled(request.cancel)) return error.Cancelled;
            if (input.err) |mapped| return mapped;
            if (output.err) |mapped| return mapped;
            return switch (err) {
                error.Canceled => error.Cancelled,
                error.CertificateHostMismatch => error.TlsHostnameMismatch,
                error.CertificateExpired,
                error.CertificateNotYetValid,
                error.TlsCertificateNotVerified,
                error.CertificateIssuerMismatch,
                error.CertificateSignatureInvalid,
                error.CertificateSignatureAlgorithmMismatch,
                error.CertificateSignatureAlgorithmUnsupported,
                error.CertificateSignatureInvalidLength,
                error.CertificateSignatureNamedCurveUnsupported,
                error.CertificateSignatureUnsupportedBitCount,
                error.CertificateTimeInvalid,
                error.CertificatePublicKeyInvalid,
                error.CertificateFieldHasInvalidLength,
                error.CertificateFieldHasWrongDataType,
                error.UnsupportedCertificateVersion,
                error.CertificateHasUnrecognizedObjectId,
                error.CertificateHasInvalidBitString,
                => error.TlsTrustFailed,
                else => error.TlsHandshakeFailed,
            };
        };

        writeTlsRequest(&client, request, identity) catch {
            if (isCancelled(request.cancel)) return error.Cancelled;
            if (output.err) |mapped| return mapped;
            return error.TlsHandshakeFailed;
        };

        const result = if (request.transport == .doh)
            readDohResponse(&client.reader, out)
        else
            readDotResponse(&client.reader, out);
        const total = result catch |err| {
            if (isCancelled(request.cancel)) return error.Cancelled;
            if (input.err) |mapped| return mapped;
            if (output.err) |mapped| return mapped;
            return err;
        };
        if (isCancelled(request.cancel)) return error.Cancelled;
        if (deadlineExpired(self.io, deadline)) return error.Timeout;
        info.* = .{ .from = address, .port = request.endpoint.bootstrap.port };
        return total;
    }

    fn mapDohFailure(
        self: *SystemTransport,
        request: *const ExchangeRequest,
        deadline: std.Io.Timestamp,
        err: anyerror,
    ) TransportError {
        if (isCancelled(request.cancel)) return error.Cancelled;
        if (deadlineExpired(self.io, deadline)) return error.Timeout;
        return switch (err) {
            error.CertificateHostMismatch, error.HostnameMismatch => error.TlsHostnameMismatch,
            error.CertificateExpired,
            error.CertificateNotYetValid,
            error.CertificateUntrusted,
            error.MissingCertificate,
            error.InvalidCertificateChain,
            error.InvalidCertificate,
            error.CertificateIssuerMismatch,
            error.CertificateSignatureInvalid,
            error.TlsCaUnavailable,
            error.TlsInitializationFailed,
            error.ClientCertificateInvalid,
            error.PrivateKeyInvalid,
            error.PrivateKeyMismatch,
            => error.TlsTrustFailed,
            error.TlsHandshakeFailed,
            error.AlpnNegotiationFailed,
            error.AlpnFailed,
            error.UnsupportedProtocol,
            error.UnsupportedCipher,
            error.HandshakeFailed,
            error.TlsRecordError,
            error.TlsAlert,
            error.TlsDecodeError,
            error.BufferTooSmall,
            error.SequenceOverflow,
            error.RecordTooLarge,
            error.InvalidKeyLength,
            error.InvalidIvLength,
            error.ClientCertificateRequired,
            => error.TlsHandshakeFailed,
            error.ConnectionResetByPeer,
            error.ConnectionTimedOut,
            error.ConnectionAborted,
            error.SocketUnconnected,
            error.Closed,
            error.UnexpectedEof,
            error.StreamClosed,
            error.ReadFailed,
            error.WriteFailed,
            error.IoError,
            => error.ConnectionReset,
            error.ResponseTooLarge => error.ResponseTooLarge,
            else => error.TransportFailure,
        };
    }
};

fn toPosixAddressBytes(
    address: *const std.Io.net.IpAddress,
    storage: *std.Io.Threaded.PosixAddress,
) []const u8 {
    const len = std.Io.Threaded.addressToPosix(address, storage);
    return std.mem.asBytes(storage)[0..len];
}

fn mapIoError(err: home_io.IoError) TransportError {
    return switch (err) {
        .connection_refused => error.Unreachable,
        .connection_reset, .broken_pipe => error.ConnectionReset,
        .would_block => error.TransportFailure,
        else => error.TransportFailure,
    };
}

fn submitRawAndWait(
    service: *home_io.IoService,
    op: home_io.OpKind,
    fd: std.posix.fd_t,
    buffer: []u8,
    addr: []const u8,
    deadline_ms: u64,
    cancel: ?*const CancelFlag,
) TransportError!usize {
    if (isCancelled(cancel)) return error.Cancelled;
    if (service.clock.nowMs() >= deadline_ms) return error.Timeout;
    const slot = service.submit(.{
        .op = op,
        .fd = fd,
        .buffer = buffer,
        .addr = addr,
        .deadline_mono_ms = deadline_ms,
    }) catch {
        if (service.clock.nowMs() >= deadline_ms) return error.Timeout;
        return error.TransportFailure;
    };
    var completions: [1]home_io.Completion = undefined;
    var cancel_sent = false;
    while (true) {
        const count = service.poll(&completions, @intCast(internal_io_slice_ms)) catch {
            // shutdown drains/completes every active slot before returning;
            // the caller still owns fd and closes it only after completion.
            service.shutdown();
            if (isCancelled(cancel)) return error.Cancelled;
            if (service.clock.nowMs() >= deadline_ms) return error.Timeout;
            return error.TransportFailure;
        };
        for (completions[0..count]) |completion| {
            if (!completion.slot.eql(slot)) continue;
            // IoService frees the slot before publishing its completion.
            // Sample cancel/deadline first so a late completion never turns
            // a cancelled or expired operation into success.
            if (isCancelled(cancel)) return error.Cancelled;
            if (service.clock.nowMs() >= deadline_ms) return error.Timeout;
            return switch (completion.result) {
                .ok => |n| n,
                .timeout => error.Timeout,
                .cancelled => error.Cancelled,
                .err => |err| mapIoError(err),
                .fd => error.TransportFailure,
            };
        }
        if (!cancel_sent and isCancelled(cancel)) {
            service.cancel(slot) catch {};
            cancel_sent = true;
        }
    }
}

fn connectStream(
    self: *SystemTransport,
    destination: *const std.Io.net.IpAddress,
    deadline: std.Io.Timestamp,
    cancel: ?*const CancelFlag,
) TransportError!std.Io.net.Stream {
    if (deadlineExpired(self.io, deadline)) return error.Timeout;
    const service = try self.ensureRawIo();
    const remaining_ms = try remainingTimeoutMs(self.io, deadline);
    const deadline_ms = service.clock.nowMs() +| @as(u64, remaining_ms);
    return connectRawStream(self.io, service, destination, deadline_ms, cancel);
}

fn connectRawStream(
    io: std.Io,
    service: *home_io.IoService,
    destination: *const std.Io.net.IpAddress,
    deadline_ms: u64,
    cancel: ?*const CancelFlag,
) TransportError!std.Io.net.Stream {
    const os = @import("builtin").os.tag;
    if (os == .windows or os == .wasi) return error.UnsupportedTransport;
    if (isCancelled(cancel)) return error.Cancelled;
    if (service.clock.nowMs() >= deadline_ms) return error.Timeout;
    const local: std.Io.net.IpAddress = switch (destination.*) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    var socket = local.bind(io, .{ .mode = .stream }) catch |err| return mapNetError(err);
    errdefer socket.close(io);
    var storage: std.Io.Threaded.PosixAddress = undefined;
    const addr_bytes = toPosixAddressBytes(destination, &storage);
    const connect_backend = service.probe().ops[@backingInt(home_io.OpKind.connect)].backend;
    if (connect_backend == .linux_io_uring) {
        var empty: [0]u8 = .{};
        _ = try submitRawAndWait(service, .connect, socket.handle, empty[0..], addr_bytes, deadline_ms, cancel);
    } else {
        try boundedPosixConnect(socket.handle, addr_bytes, deadline_ms, cancel, service.clock);
    }
    if (isCancelled(cancel)) return error.Cancelled;
    if (service.clock.nowMs() >= deadline_ms) return error.Timeout;
    return .{ .socket = socket };
}

fn boundedPosixConnect(
    fd: std.posix.fd_t,
    addr_bytes: []const u8,
    deadline_ms: u64,
    cancel: ?*const CancelFlag,
    clock: home_io.Clock,
) TransportError!void {
    // IoService's fallback connect cannot bound an in-progress TCP connect.
    // Issue exactly one nonblocking connect, then wait with poll/SO_ERROR so
    // a cancelled or expired connect can never linger past the deadline.
    const flags_rc = std.posix.system.fcntl(fd, std.posix.F.GETFL, 0);
    if (std.posix.errno(flags_rc) != .SUCCESS) return error.TransportFailure;
    const flags: u32 = @truncate(flags_rc);
    const nonblock_bits: u32 = @bitCast(std.posix.O{ .NONBLOCK = true });
    var restore_flags: ?u32 = null;
    if ((flags & nonblock_bits) == 0) {
        const set_rc = std.posix.system.fcntl(fd, std.posix.F.SETFL, flags | nonblock_bits);
        if (std.posix.errno(set_rc) != .SUCCESS) return error.TransportFailure;
        restore_flags = flags;
    }
    defer if (restore_flags) |original| {
        _ = std.posix.system.fcntl(fd, std.posix.F.SETFL, original);
    };

    if (isCancelled(cancel)) return error.Cancelled;
    if (clock.nowMs() >= deadline_ms) return error.Timeout;

    const connect_rc = std.posix.system.connect(fd, @ptrCast(addr_bytes.ptr), @intCast(addr_bytes.len));
    switch (std.posix.errno(connect_rc)) {
        .SUCCESS => return,
        .INPROGRESS, .AGAIN, .INTR => {},
        else => |err| return mapPosixConnectErrno(@backingInt(err)),
    }

    var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.OUT, .revents = 0 }};
    while (true) {
        if (isCancelled(cancel)) return error.Cancelled;
        const now = clock.nowMs();
        if (now >= deadline_ms) return error.Timeout;
        const remaining_ms = deadline_ms - now;
        const wait_ms: i32 = @intCast(@min(remaining_ms, internal_io_slice_ms));
        fds[0].revents = 0;
        const poll_rc = std.posix.system.poll(&fds, 1, wait_ms);
        switch (std.posix.errno(poll_rc)) {
            .SUCCESS => {
                if (poll_rc == 0) continue;
                if ((fds[0].revents & std.posix.POLL.NVAL) != 0) return error.TransportFailure;
                var socket_error: i32 = 0;
                var opt_len: std.posix.socklen_t = @sizeOf(i32);
                const opt_rc = std.posix.system.getsockopt(
                    fd,
                    std.posix.SOL.SOCKET,
                    std.posix.SO.ERROR,
                    @ptrCast(&socket_error),
                    &opt_len,
                );
                if (std.posix.errno(opt_rc) != .SUCCESS) return error.TransportFailure;
                if (socket_error == 0) return;
                if (socket_error == @as(i32, @backingInt(std.posix.E.INPROGRESS)) or
                    socket_error == @as(i32, @backingInt(std.posix.E.AGAIN)) or
                    socket_error == @as(i32, @backingInt(std.posix.E.INTR)))
                {
                    continue;
                }
                return mapPosixConnectErrno(socket_error);
            },
            .INTR => continue,
            else => {
                if (isCancelled(cancel)) return error.Cancelled;
                if (clock.nowMs() >= deadline_ms) return error.Timeout;
                return error.TransportFailure;
            },
        }
    }
}

fn mapPosixConnectErrno(code: i32) TransportError {
    if (code == @as(i32, @backingInt(std.posix.E.CONNREFUSED)) or
        code == @as(i32, @backingInt(std.posix.E.HOSTUNREACH)) or
        code == @as(i32, @backingInt(std.posix.E.NETUNREACH)) or
        code == @as(i32, @backingInt(std.posix.E.NETDOWN)) or
        code == @as(i32, @backingInt(std.posix.E.ADDRNOTAVAIL)) or
        code == @as(i32, @backingInt(std.posix.E.AFNOSUPPORT)))
    {
        return error.Unreachable;
    }
    if (code == @as(i32, @backingInt(std.posix.E.CONNRESET)) or
        code == @as(i32, @backingInt(std.posix.E.CONNABORTED)))
    {
        return error.ConnectionReset;
    }
    if (code == @as(i32, @backingInt(std.posix.E.TIMEDOUT))) return error.Timeout;
    return error.TransportFailure;
}

const doh_media_type = "application/dns-message";
pub const DohHeader = httpx.http2.transport.Header;

fn writeTlsRequest(
    client: *std.crypto.tls.Client,
    request: *const ExchangeRequest,
    identity: TlsIdentity,
) std.Io.Writer.Error!void {
    if (request.transport == .doh) {
        // Both interpolated fields were bounded and validated before connect.
        const port = request.endpoint.bootstrap.port;
        try client.writer.print("POST {s} HTTP/1.1\r\nHost: {s}", .{ request.endpoint.http_path, identity.server_name });
        if (port != 443) try client.writer.print(":{d}", .{port});
        try client.writer.print("\r\nAccept: " ++ doh_media_type ++ "\r\n" ++
            "Accept-Encoding: identity\r\nContent-Type: " ++ doh_media_type ++ "\r\n" ++
            "Content-Length: {d}\r\nConnection: close\r\n\r\n", .{request.payload.len});
    }
    try client.writer.writeAll(request.payload);
    // TLS flushes cleartext into its encrypted output writer, not the socket.
    try client.writer.flush();
    try client.output.flush();
}

fn readDotResponse(reader: *std.Io.Reader, out: []u8) TransportError!usize {
    try readExactTls(reader, out[0..wire.tcp_length_prefix_len]);
    const frame_len = wire.tcpLengthFromPrefix(out[0..2].*);
    if (frame_len < wire.header_len) return error.MalformedFrame;
    const total = wire.tcp_length_prefix_len + @as(usize, frame_len);
    if (total > out.len) return error.ResponseTooLarge;
    try readExactTls(reader, out[wire.tcp_length_prefix_len..total]);
    return total;
}

fn readExactTls(reader: *std.Io.Reader, out: []u8) TransportError!void {
    reader.readSliceAll(out) catch |err| switch (err) {
        error.EndOfStream => return error.MalformedFrame,
        error.ReadFailed => return error.TransportFailure,
    };
}

/// Read one HTTP/1.x response from an authenticated, single-use stream.
/// The returned range is the raw DNS body. A close-delimited response needs
/// authenticated EOF (the TLS client requires close_notify by default).
pub fn readDohResponse(reader: *std.Io.Reader, out: []u8) TransportError!usize {
    var http = DohReader{ .reader = reader };
    const status = try http.line();
    const http11 = std.mem.startsWith(u8, status, "HTTP/1.1 200 ");
    if (!http11 and !std.mem.startsWith(u8, status, "HTTP/1.0 200 ")) return error.MalformedFrame;

    var has_type = false;
    var has_encoding = false;
    var content_length: ?usize = null;
    var chunked = false;
    while (try http.header()) |field| {
        if (field.is("Content-Type")) {
            if (has_type) return error.MalformedFrame;
            const end = std.mem.findScalar(u8, field.value, ';') orelse field.value.len;
            if (!std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, field.value[0..end], " \t"), doh_media_type) or
                !validHttpParameters(field.value[end..], false)) return error.MalformedFrame;
            has_type = true;
        } else if (field.is("Content-Length")) {
            if (content_length != null or chunked) return error.MalformedFrame;
            content_length = try httpLength(field.value, 10);
        } else if (field.is("Transfer-Encoding")) {
            if (!http11 or chunked or content_length != null or
                !std.ascii.eqlIgnoreCase(field.value, "chunked")) return error.MalformedFrame;
            chunked = true;
        } else if (field.is("Content-Encoding")) {
            if (has_encoding or !std.ascii.eqlIgnoreCase(field.value, "identity")) return error.MalformedFrame;
            has_encoding = true;
        } else if (field.is("Content-Range")) {
            return error.MalformedFrame;
        }
    }
    if (!has_type) return error.MalformedFrame;

    const body = out[0..@min(out.len, wire.max_message_len)];
    const len = if (content_length) |n| fixed: {
        if (n > body.len) return error.ResponseTooLarge;
        try readExactTls(reader, body[0..n]);
        break :fixed n;
    } else if (chunked) try http.readChunks(body) else closed: {
        const n = reader.readSliceShort(body) catch return error.TransportFailure;
        if (n == body.len) {
            // A full buffer alone is not proof that the message ended.
            var extra: [1]u8 = undefined;
            if ((reader.readSliceShort(&extra) catch return error.TransportFailure) != 0) return error.ResponseTooLarge;
        }
        break :closed n;
    };
    if (len < wire.header_len or reader.bufferedLen() != 0) return error.MalformedFrame;
    return len;
}

/// Validate an HTTP/2 DoH response without any network access. The body is
/// already bounded by the HTTP/2 client; duplicate or forbidden metadata is
/// rejected rather than resolved by taking a last or first field.
pub fn validateDohResponse(
    status: u16,
    headers: []const DohHeader,
    body: []const u8,
    out: []u8,
) TransportError!usize {
    if (status != 200) return error.MalformedFrame;

    var has_type = false;
    var has_encoding = false;
    var content_length: ?usize = null;
    for (headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "Content-Type")) {
            if (has_type) return error.MalformedFrame;
            const value = std.mem.trim(u8, header.value, " \t");
            const end = std.mem.findScalar(u8, value, ';') orelse value.len;
            if (!std.ascii.eqlIgnoreCase(std.mem.trimEnd(u8, value[0..end], " \t"), doh_media_type) or
                !validHttpParameters(value[end..], false)) return error.MalformedFrame;
            has_type = true;
        } else if (std.ascii.eqlIgnoreCase(header.name, "Content-Length")) {
            if (content_length != null) return error.MalformedFrame;
            content_length = try httpLength(std.mem.trim(u8, header.value, " \t"), 10);
        } else if (std.ascii.eqlIgnoreCase(header.name, "Content-Encoding")) {
            if (has_encoding or !std.ascii.eqlIgnoreCase(std.mem.trim(u8, header.value, " \t"), "identity")) {
                return error.MalformedFrame;
            }
            has_encoding = true;
        } else if (std.ascii.eqlIgnoreCase(header.name, "Content-Range") or
            std.ascii.eqlIgnoreCase(header.name, "Transfer-Encoding"))
        {
            return error.MalformedFrame;
        }
    }
    if (!has_type) return error.MalformedFrame;
    if (body.len < wire.header_len) return error.MalformedFrame;
    if (body.len > wire.max_message_len or body.len > out.len) return error.ResponseTooLarge;
    if (content_length) |declared| {
        if (declared != body.len) return error.MalformedFrame;
    }
    @memcpy(out[0..body.len], body);
    return body.len;
}

const DohReader = struct {
    reader: *std.Io.Reader,
    // One budget for the status, headers, chunk framing and trailers. This
    // bounds overhead even when the peer sends many tiny chunks.
    remaining: usize = 8192,
    line_buf: [2048]u8 = undefined,

    fn line(self: *DohReader) TransportError![]const u8 {
        if (self.remaining == 0) return error.ResponseTooLarge;
        const reader = self.reader;
        const limit = @min(self.remaining, self.line_buf.len);
        const buffered = reader.buffered();
        const bytes = if (std.mem.findScalar(u8, buffered[0..@min(limit, buffered.len)], '\n')) |n| direct: {
            reader.toss(n + 1);
            break :direct buffered[0..n];
        } else split: {
            // Consume fragments before reading the next TLS record, so even
            // a maximum-sized record can always fit in the TLS read buffer.
            var writer = std.Io.Writer.fixed(&self.line_buf);
            _ = reader.streamDelimiterLimit(&writer, '\n', .limited(limit)) catch |err| switch (err) {
                error.ReadFailed => return error.TransportFailure,
                error.StreamTooLong => return error.ResponseTooLarge,
                error.WriteFailed => unreachable, // writer capacity >= limit
            };
            if (reader.bufferedLen() == 0) return error.MalformedFrame;
            reader.toss(1);
            break :split writer.buffered();
        };
        self.remaining -= bytes.len + 1;
        if (bytes.len == 0 or bytes[bytes.len - 1] != '\r') return error.MalformedFrame;
        const text = bytes[0 .. bytes.len - 1];
        for (text) |c| {
            if ((c < 0x20 and c != '\t') or c > 0x7e) return error.MalformedFrame;
        }
        return text;
    }

    const Header = struct {
        name: []const u8,
        value: []const u8,

        fn is(self: Header, name: []const u8) bool {
            return std.ascii.eqlIgnoreCase(self.name, name);
        }
    };

    fn header(self: *DohReader) TransportError!?Header {
        const text = try self.line();
        if (text.len == 0) return null;
        const end = httpTokenLen(text);
        if (end == 0 or end == text.len or text[end] != ':') return error.MalformedFrame;
        return .{ .name = text[0..end], .value = std.mem.trim(u8, text[end + 1 ..], " \t") };
    }

    fn readChunks(self: *DohReader, body: []u8) TransportError!usize {
        var used: usize = 0;
        while (true) {
            const size_line = try self.line();
            const digits = if (std.mem.findScalar(u8, size_line, ';')) |end| extended: {
                if (!validHttpParameters(size_line[end..], true)) return error.MalformedFrame;
                break :extended std.mem.trimEnd(u8, size_line[0..end], " \t");
            } else size_line;
            const size = try httpLength(digits, 16);
            if (size == 0) break;
            if (size > body.len - used) return error.ResponseTooLarge;
            try readExactTls(self.reader, body[used..][0..size]);
            used += size;
            if ((try self.line()).len != 0) return error.MalformedFrame;
        }
        while (try self.header()) |trailer| {
            if (trailer.is("Content-Length") or trailer.is("Transfer-Encoding") or
                trailer.is("Content-Type") or trailer.is("Content-Encoding") or
                trailer.is("Content-Range") or trailer.is("Connection") or trailer.is("Host"))
                return error.MalformedFrame;
        }
        return used;
    }
};

fn httpLength(digits: []const u8, comptime base: u8) TransportError!usize {
    if (digits.len == 0) return error.MalformedFrame;
    var value: usize = 0;
    for (digits) |c| {
        const digit = std.fmt.charToDigit(c, base) catch return error.MalformedFrame;
        value = value * base + digit;
        if (value > wire.max_message_len) return error.ResponseTooLarge;
    }
    return value;
}

fn httpTokenLen(text: []const u8) usize {
    for (text, 0..) |c, i| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return i;
    }
    return text.len;
}

// Media type parameters require values. Chunk extensions can be flags.
fn validHttpParameters(text: []const u8, allow_flags: bool) bool {
    var rest = text;
    while (rest.len > 0) {
        if (rest[0] != ';') return false;
        rest = std.mem.trimStart(u8, rest[1..], " \t");
        const name_len = httpTokenLen(rest);
        if (name_len == 0) return false;
        rest = std.mem.trimStart(u8, rest[name_len..], " \t");
        if (allow_flags and (rest.len == 0 or rest[0] == ';')) continue;
        if (rest.len == 0 or rest[0] != '=') return false;
        rest = std.mem.trimStart(u8, rest[1..], " \t");
        if (rest.len == 0) return false;
        if (rest[0] == '"') {
            var i: usize = 1;
            while (i < rest.len and rest[i] != '"') : (i += 1) {
                if (rest[i] == '\\') i += 1;
            }
            if (i >= rest.len) return false;
            rest = rest[i + 1 ..];
        } else {
            const value_len = httpTokenLen(rest);
            if (value_len == 0) return false;
            rest = rest[value_len..];
        }
        rest = std.mem.trimStart(u8, rest, " \t");
    }
    return true;
}

const TlsInput = struct {
    interface: std.Io.Reader,
    io: std.Io,
    stream: std.Io.net.Stream,
    deadline: std.Io.Timestamp,
    cancel: ?*const CancelFlag,
    err: ?TransportError = null,

    fn readTimed(self: *TlsInput, dest: [][]u8) TransportError!usize {
        while (true) {
            if (isCancelled(self.cancel)) return error.Cancelled;
            const operation_timeout = timeoutUntil(self.io, self.deadline, internal_io_slice_ms) orelse return error.Timeout;
            const result = self.io.operateTimeout(.{ .net_read = .{
                .socket_handle = self.stream.socket.handle,
                .data = dest,
            } }, operation_timeout) catch |err| switch (err) {
                error.Timeout => {
                    if (deadlineExpired(self.io, self.deadline)) return error.Timeout;
                    continue;
                },
                error.Canceled => return error.Cancelled,
                else => return error.TransportFailure,
            };
            const read_result = result.net_read catch |err| return mapNetError(err);
            return read_result.data_len;
        }
    }
};

const TlsOutput = struct {
    interface: std.Io.Writer,
    io: std.Io,
    stream: std.Io.net.Stream,
    deadline: std.Io.Timestamp,
    cancel: ?*const CancelFlag,
    err: ?TransportError = null,
};

fn tlsReaderStream(
    io_r: *std.Io.Reader,
    io_w: *std.Io.Writer,
    limit: std.Io.Limit,
) std.Io.Reader.StreamError!usize {
    const dest = limit.slice(try io_w.writableSliceGreedy(1));
    var data: [1][]u8 = .{dest};
    const n = try tlsReaderReadVec(io_r, data[0..]);
    io_w.advance(n);
    return n;
}

fn tlsReaderReadVec(io_r: *std.Io.Reader, data: [][]u8) std.Io.Reader.Error!usize {
    const self: *TlsInput = @alignCast(@fieldParentPtr("interface", io_r));
    var iovecs_buffer: [8][]u8 = undefined;
    const dest_n, const data_size = try io_r.writableVector(&iovecs_buffer, data);
    const dest = iovecs_buffer[0..dest_n];
    const result = self.readTimed(dest) catch |err| {
        self.err = err;
        return error.ReadFailed;
    };
    if (result == 0) return error.EndOfStream;
    if (result > data_size) {
        io_r.end += result - data_size;
        return data_size;
    }
    return result;
}

fn tlsWriterDrain(
    io_w: *std.Io.Writer,
    data: []const []const u8,
    splat: usize,
) std.Io.Writer.Error!usize {
    const self: *TlsOutput = @alignCast(@fieldParentPtr("interface", io_w));
    const buffered = io_w.buffered();
    while (true) {
        if (isCancelled(self.cancel)) {
            self.err = error.Cancelled;
            return error.WriteFailed;
        }
        const operation_timeout = timeoutUntil(self.io, self.deadline, internal_io_slice_ms) orelse {
            self.err = error.Timeout;
            return error.WriteFailed;
        };
        const result = self.io.operateTimeout(.{ .net_write = .{
            .socket_handle = self.stream.socket.handle,
            .header = buffered,
            .data = data,
            .splat = splat,
        } }, operation_timeout) catch |err| switch (err) {
            error.Timeout => {
                if (deadlineExpired(self.io, self.deadline)) {
                    self.err = error.Timeout;
                    return error.WriteFailed;
                }
                continue;
            },
            error.Canceled => {
                self.err = error.Cancelled;
                return error.WriteFailed;
            },
            else => {
                self.err = error.TransportFailure;
                return error.WriteFailed;
            },
        };
        const written = result.net_write catch |err| {
            self.err = mapNetError(err);
            return error.WriteFailed;
        };
        return io_w.consume(written);
    }
}

fn toNetAddress(address: types.IpAddress, port: u16) std.Io.net.IpAddress {
    return switch (address) {
        .v4 => |bytes| .{ .ip4 = .{ .bytes = bytes, .port = port } },
        .v6 => |bytes| .{ .ip6 = .{ .bytes = bytes, .port = port } },
    };
}

fn deadlineFromNow(io: std.Io, timeout_ms: u64) std.Io.Timestamp {
    return std.Io.Timestamp.now(io, .boot).addDuration(.{
        .nanoseconds = @as(i96, @intCast(timeout_ms)) * std.time.ns_per_ms,
    });
}

fn remainingTimeoutMs(io: std.Io, deadline: std.Io.Timestamp) TransportError!u32 {
    const now = std.Io.Timestamp.now(io, .boot);
    const left_ns = now.durationTo(deadline).nanoseconds;
    if (left_ns <= 0) return error.Timeout;
    const rounded_ms = @divTrunc(left_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms);
    const clamped_ms: u64 = @intCast(@min(rounded_ms, @as(i96, std.math.maxInt(u32))));
    return @intCast(@max(clamped_ms, 1));
}

fn timeoutUntil(io: std.Io, deadline: std.Io.Timestamp, max_slice_ms: u64) ?std.Io.Timeout {
    const now = std.Io.Timestamp.now(io, .boot);
    const left = now.durationTo(deadline);
    if (left.nanoseconds <= 0) return null;
    const max_slice_ns = @as(i96, @intCast(max_slice_ms)) * std.time.ns_per_ms;
    const ns = @min(left.nanoseconds, max_slice_ns);
    return .{
        .duration = .{
            .raw = std.Io.Duration.fromNanoseconds(ns),
            .clock = .boot,
        },
    };
}

fn deadlineExpired(io: std.Io, deadline: std.Io.Timestamp) bool {
    const now = std.Io.Timestamp.now(io, .boot);
    return now.durationTo(deadline).nanoseconds <= 0;
}

fn mapNetError(err: anyerror) TransportError {
    return switch (err) {
        error.Timeout => error.Timeout,
        error.Canceled => error.Cancelled,
        error.ConnectionResetByPeer,
        error.ConnectionTimedOut,
        error.SocketUnconnected,
        => error.ConnectionReset,
        error.ConnectionRefused,
        error.HostUnreachable,
        error.NetworkUnreachable,
        error.NetworkDown,
        error.AddressUnavailable,
        error.AddressFamilyUnsupported,
        error.SocketNotBound,
        => error.Unreachable,
        error.MessageOversize => error.ResponseTooLarge,
        else => error.TransportFailure,
    };
}
