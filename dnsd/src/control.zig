//! Typed, bounded dnsd control plane.
//!
//! The controller and frame codec are host-portable pure logic. Unix socket
//! transport is isolated below and uses Linux `SO_PEERCRED` for real peer UID
//! authentication. No operation accepts raw frames or unrestricted strings:
//! every request/response field has a bounded typed representation.

const std = @import("std");
const config = @import("config");
const types = @import("types");
const policy = @import("policy");
const stats = @import("stats");
const cache = @import("cache");
const blocklist = @import("blocklist");
const linux = std.os.linux;

// ---------------------------------------------------------------------------
// Protocol constants and enums

pub const protocol_version: u16 = 1;
pub const request_magic: [4]u8 = .{ 'D', 'N', 'S', 'C' };
pub const response_magic: [4]u8 = .{ 'D', 'N', 'S', 'R' };

pub const request_header_size: usize = 68;
pub const response_header_size: usize = 56;
pub const request_payload_prefix_size: usize = 80;
pub const response_result_size: usize = 80;
pub const host_selector_size: usize = 48;
pub const counter_wire_size: usize = 80;
pub const history_record_wire_size: usize = 80;
pub const status_payload_size: usize = 16;
pub const summary_payload_size: usize = 96;
pub const host_stats_payload_size: usize = 136;
pub const rankings_header_size: usize = 8;
pub const rank_entry_wire_size: usize = 56;
pub const history_header_size: usize = 8;
pub const stream_prefix_size: usize = 4;

pub const max_rankings: usize = 32;
pub const max_history_response: usize = 16;
pub const max_sessions: usize = config.hard_max_sessions;
pub const max_post_overrides: usize = 32;

const request_kind_offset: usize = 6;
const request_flags_offset: usize = 7;
const request_payload_len_offset: usize = 8;
const request_request_id_offset: usize = 12;
const request_op_id_offset: usize = 20;
const request_session_id_offset: usize = 28;
const request_revision_offset: usize = 36;
const request_deadline_offset: usize = 44;
const request_confirmation_offset: usize = 52;
const request_checksum_offset: usize = 60;
const request_reserved_offset: usize = 64;

const response_status_offset: usize = 6;
const response_kind_offset: usize = 7;
const response_reason_offset: usize = 8;
const response_payload_len_offset: usize = 12;
const response_request_id_offset: usize = 16;
const response_op_id_offset: usize = 24;
const response_revision_offset: usize = 32;
const response_session_id_offset: usize = 40;
const response_checksum_offset: usize = 48;
const response_reserved_offset: usize = 52;

const flag_revision: u8 = 1 << 0;
const flag_deadline: u8 = 1 << 1;
const flag_confirmation: u8 = 1 << 2;
const flag_persistent: u8 = 1 << 3;
const flag_duration: u8 = 1 << 4;
const known_request_flags: u8 = flag_revision | flag_deadline | flag_confirmation | flag_persistent | flag_duration;

pub const RequestKind = enum(u8) {
    status = 1,
    summary = 2,
    host_stats = 3,
    rankings = 4,
    recent_history = 5,
    explain = 6,
    pause = 7,
    @"resume" = 8,
    allow_exact = 9,
    deny_exact = 10,
    remove_rule = 11,
    flush_cache = 12,
    refresh_lists = 13,
    _,

    pub fn isReadOnly(self: RequestKind) bool {
        return switch (self) {
            .status, .summary, .host_stats, .rankings, .recent_history, .explain => true,
            else => false,
        };
    }

    pub fn isMutation(self: RequestKind) bool {
        return !self.isReadOnly();
    }
};

pub const Status = enum(u8) {
    ok = 1,
    duplicate = 2,
    needs_confirmation = 3,
    stale = 4,
    conflict = 5,
    denied = 6,
    invalid = 7,
    unavailable = 8,
    queue_full = 9,
    disconnected = 10,
    expired = 11,
    _,
};

pub const Reason = enum(u16) {
    none = 0,
    unauthorized_uid = 1,
    stale_session = 2,
    permission_denied = 3,
    invalid_frame = 4,
    unsupported_version = 5,
    unknown_field = 6,
    oversized_frame = 7,
    invalid_scope = 8,
    invalid_domain = 9,
    public_suffix = 10,
    bare_label = 11,
    ambiguous_name = 12,
    missing_duration = 13,
    invalid_duration = 14,
    missing_revision = 15,
    stale_revision = 16,
    expired_deadline = 17,
    expired_confirmation = 18,
    confirmation_required = 19,
    confirmation_invalid = 20,
    operation_conflict = 21,
    duplicate_operation = 22,
    duplicate_rule = 23,
    duplicate_exception = 24,
    capacity_exceeded = 25,
    history_disabled = 26,
    history_expired = 27,
    history_missing = 28,
    stats_unavailable = 29,
    stats_stale = 30,
    host_missing = 31,
    cache_unavailable = 32,
    refresh_unavailable = 33,
    refresh_failed = 34,
    readback_mismatch = 35,
    disconnected_peer = 36,
    policy_rejected = 37,
    policy_overflow = 38,
    out_of_memory = 39,
    invalid_operation_id = 40,
    invalid_request = 41,
    invalid_source = 42,
    _,
};

pub const ReportWindow = enum(u8) {
    current = 0,
    _,
};

pub const FrameError = error{
    FrameTooLarge,
    FrameTooSmall,
    Truncated,
    TrailingBytes,
    BadMagic,
    UnsupportedVersion,
    ChecksumMismatch,
    NonZeroReserved,
    UnknownFlags,
    UnknownKind,
    InvalidPayloadLength,
    InvalidField,
    InvalidDomain,
    InvalidHostSelector,
    InvalidResponsePayload,
    NoSpaceLeft,
};

// ---------------------------------------------------------------------------
// Typed requests and responses

pub const Request = struct {
    kind: RequestKind = .status,
    request_id: u64 = 0,
    op_id: u64 = 0,
    session_id: u64 = 0,
    expected_revision: ?u64 = null,
    deadline_ms: ?u64 = null,
    confirmation_token: ?u64 = null,
    persistent: bool = false,
    duration_ms: ?u64 = null,
    scope: types.Scope = .{},
    domain: ?types.BoundedDomain = null,
    host: ?stats.HostKey = null,
    metric: ?stats.HostMetric = null,
    window: ReportWindow = .current,
    limit: u16 = 0,
    decision_id: u64 = 0,
    pause_id: u64 = 0,
};

pub const StatusPayload = struct {
    history_enabled: bool = false,
    cache_configured: bool = false,
    refresh_configured: bool = false,
    stats_configured: bool = false,
    config_revision: u64 = 0,
};

pub const SummaryPayload = struct {
    scope: types.Scope = .{},
    counters: stats.CounterSnapshot = .{},
    freshness: stats.Freshness = .fresh,
};

pub const HostStatsPayload = struct {
    host: stats.HostKey = .{ .registered = 0 },
    counters: stats.CounterSnapshot = .{},
    freshness: stats.Freshness = .fresh,
};

pub const RankEntry = struct {
    host: stats.HostKey = .{ .registered = 0 },
    value: u64 = 0,
};

pub const RankingsPayload = struct {
    metric: stats.HostMetric = .queries,
    window: ReportWindow = .current,
    count: u16 = 0,
    entries: [max_rankings]RankEntry = @splat(.{}),
};

pub const HistoryRecord = struct {
    id: u64 = 0,
    recorded_boottime_ms: u64 = 0,
    recorded_wall_ms: i64 = 0,
    action: policy.DecisionAction = .allow,
    reason: policy.Reason = .default_allow,
    rule_id: ?u64 = null,
    exception_id: ?u64 = null,
    pause_id: ?u64 = null,
    pause_deadline_ms: ?u64 = null,
    source: ?types.RuleSource = null,
    scope: ?types.Scope = null,
    revision: u64 = 0,
};

pub const HistoryPayload = struct {
    count: u16 = 0,
    total_retained: u32 = 0,
    entries: [max_history_response]HistoryRecord = @splat(.{}),
};

pub const ExplainPayload = struct {
    record: HistoryRecord = .{},
};

pub const Response = struct {
    request_id: u64 = 0,
    op_id: u64 = 0,
    kind: RequestKind = .status,
    status: Status = .invalid,
    reason: Reason = .none,
    revision: u64 = 0,
    session_id: u64 = 0,
    confirmation_token: u64 = 0,
    confirmation_expires_at_ms: u64 = 0,
    active_pause_deadline_ms: ?u64 = null,
    active_rule_count: u32 = 0,
    removed: u32 = 0,
    rule_id: u64 = 0,
    exception_id: u64 = 0,
    exception_deadline_ms: ?u64 = null,
    pause_id: u64 = 0,
    pause_deadline_ms: ?u64 = null,
    changed: bool = false,
    original_status: ?Status = null,
    status_info: ?StatusPayload = null,
    summary: ?SummaryPayload = null,
    host_stats: ?HostStatsPayload = null,
    rankings: ?RankingsPayload = null,
    history: ?HistoryPayload = null,
    explain: ?ExplainPayload = null,

    pub fn isSuccess(self: *const Response) bool {
        return self.status == .ok;
    }
};

// ---------------------------------------------------------------------------
// Big-endian scalar helpers and frame checksum

fn putU16(out: []u8, offset: usize, value: u16) void {
    out[offset] = @truncate(value >> 8);
    out[offset + 1] = @truncate(value);
}

fn putU32(out: []u8, offset: usize, value: u32) void {
    out[offset] = @truncate(value >> 24);
    out[offset + 1] = @truncate(value >> 16);
    out[offset + 2] = @truncate(value >> 8);
    out[offset + 3] = @truncate(value);
}

fn putU64(out: []u8, offset: usize, value: u64) void {
    out[offset] = @truncate(value >> 56);
    out[offset + 1] = @truncate(value >> 48);
    out[offset + 2] = @truncate(value >> 40);
    out[offset + 3] = @truncate(value >> 32);
    out[offset + 4] = @truncate(value >> 24);
    out[offset + 5] = @truncate(value >> 16);
    out[offset + 6] = @truncate(value >> 8);
    out[offset + 7] = @truncate(value);
}

fn getU16(bytes: []const u8, offset: usize) u16 {
    return (@as(u16, bytes[offset]) << 8) | @as(u16, bytes[offset + 1]);
}

fn getU32(bytes: []const u8, offset: usize) u32 {
    return (@as(u32, bytes[offset]) << 24) |
        (@as(u32, bytes[offset + 1]) << 16) |
        (@as(u32, bytes[offset + 2]) << 8) |
        @as(u32, bytes[offset + 3]);
}

fn getU64(bytes: []const u8, offset: usize) u64 {
    return (@as(u64, bytes[offset]) << 56) |
        (@as(u64, bytes[offset + 1]) << 48) |
        (@as(u64, bytes[offset + 2]) << 40) |
        (@as(u64, bytes[offset + 3]) << 32) |
        (@as(u64, bytes[offset + 4]) << 24) |
        (@as(u64, bytes[offset + 5]) << 16) |
        (@as(u64, bytes[offset + 6]) << 8) |
        @as(u64, bytes[offset + 7]);
}

fn checksumFrame(bytes: []const u8, checksum_offset: usize) u32 {
    var hash: u32 = 2166136261;
    for (bytes, 0..) |byte, index| {
        const value: u8 = if (index >= checksum_offset and index < checksum_offset + 4) 0 else byte;
        hash = (hash ^ @as(u32, value)) *% 16777619;
    }
    return hash;
}

fn allZero(bytes: []const u8) bool {
    for (bytes) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

fn validStatusCode(value: u8) bool {
    return value >= @backingInt(Status.ok) and value <= @backingInt(Status.expired);
}

fn validReasonCode(value: u16) bool {
    return value <= @backingInt(Reason.invalid_source);
}

fn validKindCode(value: u8) bool {
    return value >= @backingInt(RequestKind.status) and value <= @backingInt(RequestKind.refresh_lists);
}

fn scopeKindCode(kind: types.ScopeKind) u8 {
    return switch (kind) {
        .global => 0,
        .vlan => 1,
        .group => 2,
        .device => 3,
    };
}

fn decodeScopeKind(value: u8) FrameError!types.ScopeKind {
    return switch (value) {
        0 => .global,
        1 => .vlan,
        2 => .group,
        3 => .device,
        else => error.InvalidField,
    };
}

fn hostMetricCode(metric: stats.HostMetric) u8 {
    return switch (metric) {
        .queries => 1,
        .forwarded => 2,
        .cached => 3,
        .blocked => 4,
        .local => 5,
        .coalesced => 6,
        .failed => 7,
        .denied => 8,
        .physical_sends => 9,
    };
}

fn decodeHostMetric(value: u8) FrameError!?stats.HostMetric {
    return switch (value) {
        0 => null,
        1 => .queries,
        2 => .forwarded,
        3 => .cached,
        4 => .blocked,
        5 => .local,
        6 => .coalesced,
        7 => .failed,
        8 => .denied,
        9 => .physical_sends,
        else => error.InvalidField,
    };
}

fn actionCode(action: policy.DecisionAction) u8 {
    return switch (action) {
        .allow => 0,
        .block => 1,
        .deny => 2,
    };
}

fn decodeAction(value: u8) FrameError!policy.DecisionAction {
    return switch (value) {
        0 => .allow,
        1 => .block,
        2 => .deny,
        else => error.InvalidField,
    };
}

fn reasonCode(reason: policy.Reason) u8 {
    return switch (reason) {
        .default_allow => 0,
        .paused => 1,
        .rule => 2,
        .exception => 3,
        .access_denied => 4,
        .alias_limit => 5,
    };
}

fn decodePolicyReason(value: u8) FrameError!policy.Reason {
    return switch (value) {
        0 => .default_allow,
        1 => .paused,
        2 => .rule,
        3 => .exception,
        4 => .access_denied,
        5 => .alias_limit,
        else => error.InvalidField,
    };
}

fn sourceCode(source: types.RuleSource) u8 {
    return switch (source) {
        .device => 0,
        .group => 1,
        .vlan => 2,
        .global_manual => 3,
        .subscription => 4,
    };
}

fn decodeSource(value: u8) FrameError!?types.RuleSource {
    return switch (value) {
        0 => .device,
        1 => .group,
        2 => .vlan,
        3 => .global_manual,
        4 => .subscription,
        0xff => null,
        else => error.InvalidField,
    };
}

fn freshnessCode(freshness: stats.Freshness) u8 {
    return switch (freshness) {
        .unavailable => 0,
        .fresh => 1,
        .stale => 2,
    };
}

fn decodeFreshness(value: u8) FrameError!stats.Freshness {
    return switch (value) {
        0 => .unavailable,
        1 => .fresh,
        2 => .stale,
        else => error.InvalidField,
    };
}

// ---------------------------------------------------------------------------
// Host selector and counter payloads

fn encodeHostSelector(host: ?stats.HostKey, out: []u8) void {
    std.debug.assert(out.len >= host_selector_size);
    const value = host orelse return;
    switch (value) {
        .registered => |id| {
            out[0] = 1;
            putU64(out, 16, id);
        },
        .provisional => |provisional| {
            switch (provisional.ip) {
                .v4 => |bytes| {
                    out[0] = 2;
                    @memcpy(out[24..28], &bytes);
                },
                .v6 => |bytes| {
                    out[0] = 3;
                    @memcpy(out[24..40], &bytes);
                },
            }
            putU32(out, 4, provisional.space);
            putU64(out, 8, provisional.epoch);
        },
    }
}

fn decodeHostSelector(bytes: []const u8) FrameError!?stats.HostKey {
    if (bytes.len < host_selector_size) return error.InvalidHostSelector;
    if (!allZero(bytes[1..4]) or !allZero(bytes[40..48])) return error.InvalidHostSelector;
    return switch (bytes[0]) {
        0 => blk: {
            if (!allZero(bytes[4..40])) return error.InvalidHostSelector;
            break :blk null;
        },
        1 => blk: {
            if (!allZero(bytes[4..16]) or !allZero(bytes[24..40])) return error.InvalidHostSelector;
            const id = getU64(bytes, 16);
            if (id == 0) return error.InvalidHostSelector;
            break :blk stats.HostKey{ .registered = id };
        },
        2 => blk: {
            if (getU64(bytes, 16) != 0 or !allZero(bytes[28..40])) return error.InvalidHostSelector;
            var ip_bytes: [4]u8 = undefined;
            @memcpy(&ip_bytes, bytes[24..28]);
            if (allZero(&ip_bytes)) return error.InvalidHostSelector;
            break :blk stats.HostKey{ .provisional = .{
                .space = getU32(bytes, 4),
                .epoch = getU64(bytes, 8),
                .ip = .{ .v4 = ip_bytes },
            } };
        },
        3 => blk: {
            if (getU64(bytes, 16) != 0) return error.InvalidHostSelector;
            var ip_bytes: [16]u8 = undefined;
            @memcpy(&ip_bytes, bytes[24..40]);
            if (allZero(&ip_bytes)) return error.InvalidHostSelector;
            break :blk stats.HostKey{ .provisional = .{
                .space = getU32(bytes, 4),
                .epoch = getU64(bytes, 8),
                .ip = .{ .v6 = ip_bytes },
            } };
        },
        else => error.InvalidHostSelector,
    };
}

fn encodeCounter(counter: stats.CounterSnapshot, out: []u8) void {
    std.debug.assert(out.len >= counter_wire_size);
    const values = [_]u64{
        counter.queries,
        counter.forwarded,
        counter.cached,
        counter.blocked,
        counter.local,
        counter.coalesced,
        counter.failed,
        counter.denied,
        counter.physical_sends,
        counter.overflow_events,
    };
    for (values, 0..) |value, index| putU64(out, index * 8, value);
}

fn decodeCounter(bytes: []const u8) FrameError!stats.CounterSnapshot {
    if (bytes.len < counter_wire_size) return error.InvalidResponsePayload;
    return .{
        .queries = getU64(bytes, 0),
        .forwarded = getU64(bytes, 8),
        .cached = getU64(bytes, 16),
        .blocked = getU64(bytes, 24),
        .local = getU64(bytes, 32),
        .coalesced = getU64(bytes, 40),
        .failed = getU64(bytes, 48),
        .denied = getU64(bytes, 56),
        .physical_sends = getU64(bytes, 64),
        .overflow_events = getU64(bytes, 72),
    };
}

// ---------------------------------------------------------------------------
// Request codec

pub fn encodeRequest(request: *const Request, out: []u8, max_frame_bytes: usize) FrameError!usize {
    if (max_frame_bytes == 0) return error.FrameTooLarge;
    const effective_max = @min(max_frame_bytes, config.max_control_frame_bytes);
    const domain_len: usize = if (request.domain) |domain_value| domain_value.slice().len else 0;
    if (domain_len > types.max_wire_name - 1) return error.InvalidDomain;
    const payload_len = request_payload_prefix_size + domain_len;
    const frame_len = request_header_size + payload_len;
    if (frame_len > effective_max) return error.FrameTooLarge;
    if (out.len < frame_len) return error.NoSpaceLeft;

    @memset(out[0..frame_len], 0);
    @memcpy(out[0..4], &request_magic);
    putU16(out, 4, protocol_version);
    out[request_kind_offset] = @backingInt(request.kind);
    var flags: u8 = 0;
    if (request.expected_revision != null) flags |= flag_revision;
    if (request.deadline_ms != null) flags |= flag_deadline;
    if (request.confirmation_token != null) flags |= flag_confirmation;
    if (request.persistent) flags |= flag_persistent;
    if (request.duration_ms != null) flags |= flag_duration;
    out[request_flags_offset] = flags;
    putU32(out, request_payload_len_offset, @intCast(payload_len));
    putU64(out, request_request_id_offset, request.request_id);
    putU64(out, request_op_id_offset, request.op_id);
    putU64(out, request_session_id_offset, request.session_id);
    putU64(out, request_revision_offset, request.expected_revision orelse 0);
    putU64(out, request_deadline_offset, request.deadline_ms orelse 0);
    putU64(out, request_confirmation_offset, request.confirmation_token orelse 0);

    const payload = out[request_header_size..frame_len];
    payload[0] = scopeKindCode(request.scope.kind);
    payload[1] = if (request.metric) |metric| hostMetricCode(metric) else 0;
    payload[2] = @backingInt(request.window);
    putU16(payload, 4, request.limit);
    putU16(payload, 6, @intCast(domain_len));
    putU32(payload, 8, request.scope.id);
    encodeHostSelector(request.host, payload[16..64]);
    putU64(payload, 64, if (request.kind == .@"resume") request.pause_id else request.decision_id);
    putU64(payload, 72, request.duration_ms orelse 0);
    if (request.domain) |domain_value| {
        const text = domain_value.slice();
        @memcpy(payload[request_payload_prefix_size .. request_payload_prefix_size + text.len], text);
    }

    const checksum = checksumFrame(out[0..frame_len], request_checksum_offset);
    putU32(out, request_checksum_offset, checksum);
    return frame_len;
}

pub fn decodeRequest(bytes: []const u8, max_frame_bytes: usize) FrameError!Request {
    if (max_frame_bytes == 0) return error.FrameTooLarge;
    const effective_max = @min(max_frame_bytes, config.max_control_frame_bytes);
    if (bytes.len > effective_max) return error.FrameTooLarge;
    if (bytes.len < request_header_size) return error.Truncated;
    if (!std.mem.eql(u8, bytes[0..4], &request_magic)) return error.BadMagic;
    if (getU16(bytes, 4) != protocol_version) return error.UnsupportedVersion;
    if (!validKindCode(bytes[request_kind_offset])) return error.UnknownKind;
    const flags = bytes[request_flags_offset];
    if ((flags & ~known_request_flags) != 0) return error.UnknownFlags;
    if (!allZero(bytes[request_reserved_offset..request_header_size])) return error.NonZeroReserved;

    const payload_len: usize = getU32(bytes, request_payload_len_offset);
    if (payload_len < request_payload_prefix_size) return error.InvalidPayloadLength;
    const expected_len = request_header_size + payload_len;
    if (expected_len > effective_max) return error.FrameTooLarge;
    if (bytes.len < expected_len) return error.Truncated;
    if (bytes.len > expected_len) return error.TrailingBytes;
    const stored_checksum = getU32(bytes, request_checksum_offset);
    if (checksumFrame(bytes[0..expected_len], request_checksum_offset) != stored_checksum) {
        return error.ChecksumMismatch;
    }

    const payload = bytes[request_header_size..expected_len];
    if (payload[3] != 0 or !allZero(payload[12..16])) return error.NonZeroReserved;
    const scope_kind = try decodeScopeKind(payload[0]);
    const metric = try decodeHostMetric(payload[1]);
    if (payload[2] != @backingInt(ReportWindow.current)) return error.InvalidField;
    const domain_len: usize = getU16(payload, 6);
    if (domain_len > types.max_wire_name - 1) return error.InvalidDomain;
    if (payload_len != request_payload_prefix_size + domain_len) return error.InvalidPayloadLength;
    const host = try decodeHostSelector(payload[16..64]);
    const raw_decision_id = getU64(payload, 64);
    const raw_duration = getU64(payload, 72);

    const kind: RequestKind = @fromBackingInt(@intCast(bytes[request_kind_offset]));
    var request = Request{
        .kind = kind,
        .request_id = getU64(bytes, request_request_id_offset),
        .op_id = getU64(bytes, request_op_id_offset),
        .session_id = getU64(bytes, request_session_id_offset),
        .expected_revision = if ((flags & flag_revision) != 0) getU64(bytes, request_revision_offset) else null,
        .deadline_ms = if ((flags & flag_deadline) != 0) getU64(bytes, request_deadline_offset) else null,
        .confirmation_token = if ((flags & flag_confirmation) != 0) getU64(bytes, request_confirmation_offset) else null,
        .persistent = (flags & flag_persistent) != 0,
        .duration_ms = if ((flags & flag_duration) != 0) raw_duration else null,
        .scope = .{ .kind = scope_kind, .id = getU32(payload, 8) },
        .host = host,
        .metric = metric,
        .limit = getU16(payload, 4),
    };
    if ((flags & flag_revision) == 0 and getU64(bytes, request_revision_offset) != 0) return error.NonZeroReserved;
    if ((flags & flag_deadline) == 0 and getU64(bytes, request_deadline_offset) != 0) return error.NonZeroReserved;
    if ((flags & flag_confirmation) == 0) {
        if (getU64(bytes, request_confirmation_offset) != 0) return error.NonZeroReserved;
    } else if (getU64(bytes, request_confirmation_offset) == 0) {
        return error.InvalidField;
    }
    if ((flags & flag_duration) == 0 and raw_duration != 0) return error.NonZeroReserved;

    if (kind == .@"resume") {
        request.pause_id = raw_decision_id;
    } else {
        request.decision_id = raw_decision_id;
    }
    if (domain_len > 0) {
        const domain = types.BoundedDomain.initCanonical(payload[request_payload_prefix_size..]) catch return error.InvalidDomain;
        request.domain = domain;
    }
    return request;
}

// ---------------------------------------------------------------------------
// History record codec

const history_flag_rule: u8 = 1 << 0;
const history_flag_exception: u8 = 1 << 1;
const history_flag_pause: u8 = 1 << 2;
const history_flag_pause_deadline: u8 = 1 << 3;
const history_flag_source: u8 = 1 << 4;
const history_flag_scope: u8 = 1 << 5;
const known_history_flags: u8 = history_flag_rule | history_flag_exception | history_flag_pause |
    history_flag_pause_deadline | history_flag_source | history_flag_scope;

fn encodeHistoryRecord(record: HistoryRecord, out: []u8) void {
    std.debug.assert(out.len >= history_record_wire_size);
    @memset(out[0..history_record_wire_size], 0);
    putU64(out, 0, record.id);
    putU64(out, 8, record.recorded_boottime_ms);
    const wall_bits: u64 = @bitCast(record.recorded_wall_ms);
    putU64(out, 16, wall_bits);
    putU64(out, 24, record.rule_id orelse 0);
    putU64(out, 32, record.exception_id orelse 0);
    putU64(out, 40, record.pause_id orelse 0);
    putU64(out, 48, record.pause_deadline_ms orelse 0);
    putU64(out, 56, record.revision);
    var flags: u8 = 0;
    if (record.rule_id != null) flags |= history_flag_rule;
    if (record.exception_id != null) flags |= history_flag_exception;
    if (record.pause_id != null) flags |= history_flag_pause;
    if (record.pause_deadline_ms != null) flags |= history_flag_pause_deadline;
    if (record.source != null) flags |= history_flag_source;
    if (record.scope != null) flags |= history_flag_scope;
    out[64] = flags;
    out[65] = actionCode(record.action);
    out[66] = reasonCode(record.reason);
    out[67] = if (record.source) |source| sourceCode(source) else 0xff;
    out[68] = if (record.scope) |scope| scopeKindCode(scope.kind) else 0xff;
    if (record.scope) |scope| putU32(out, 72, scope.id);
}

fn decodeHistoryRecord(bytes: []const u8) FrameError!HistoryRecord {
    if (bytes.len < history_record_wire_size) return error.InvalidResponsePayload;
    if (!allZero(bytes[69..72]) or !allZero(bytes[76..80])) return error.NonZeroReserved;
    const flags = bytes[64];
    if ((flags & ~known_history_flags) != 0) return error.UnknownFlags;
    const action = try decodeAction(bytes[65]);
    const reason = try decodePolicyReason(bytes[66]);
    const source = try decodeSource(bytes[67]);
    if ((flags & history_flag_source) != 0) {
        if (source == null) return error.InvalidField;
    } else if (bytes[67] != 0xff) {
        return error.InvalidField;
    }
    var scope: ?types.Scope = null;
    if ((flags & history_flag_scope) != 0) {
        const scope_kind = try decodeScopeKind(bytes[68]);
        scope = .{ .kind = scope_kind, .id = getU32(bytes, 72) };
    } else {
        if (bytes[68] != 0xff or getU32(bytes, 72) != 0) return error.InvalidField;
    }
    const rule_id = getU64(bytes, 24);
    const exception_id = getU64(bytes, 32);
    const pause_id = getU64(bytes, 40);
    const pause_deadline = getU64(bytes, 48);
    if (((flags & history_flag_rule) != 0) != (rule_id != 0)) return error.InvalidField;
    if (((flags & history_flag_exception) != 0) != (exception_id != 0)) return error.InvalidField;
    if (((flags & history_flag_pause) != 0) != (pause_id != 0)) return error.InvalidField;
    if (((flags & history_flag_pause_deadline) != 0) != (pause_deadline != 0)) return error.InvalidField;
    const wall_bits = getU64(bytes, 16);
    const recorded_wall_ms: i64 = @bitCast(wall_bits);
    return .{
        .id = getU64(bytes, 0),
        .recorded_boottime_ms = getU64(bytes, 8),
        .recorded_wall_ms = recorded_wall_ms,
        .action = action,
        .reason = reason,
        .rule_id = if ((flags & history_flag_rule) != 0) rule_id else null,
        .exception_id = if ((flags & history_flag_exception) != 0) exception_id else null,
        .pause_id = if ((flags & history_flag_pause) != 0) pause_id else null,
        .pause_deadline_ms = if ((flags & history_flag_pause_deadline) != 0) pause_deadline else null,
        .source = source,
        .scope = scope,
        .revision = getU64(bytes, 56),
    };
}

// ---------------------------------------------------------------------------
// Response codec

fn hasOptionalPayload(response: *const Response) bool {
    return response.status_info != null or response.summary != null or response.host_stats != null or
        response.rankings != null or response.history != null or response.explain != null;
}

fn encodeResponsePayload(response: *const Response, payload: []u8) FrameError!usize {
    if (payload.len < response_result_size) return error.NoSpaceLeft;
    @memset(payload[0..response_result_size], 0);
    putU64(payload, 0, response.confirmation_token);
    putU64(payload, 8, response.confirmation_expires_at_ms);
    putU64(payload, 16, response.active_pause_deadline_ms orelse 0);
    putU32(payload, 24, response.active_rule_count);
    putU32(payload, 28, response.removed);
    putU64(payload, 32, response.rule_id);
    putU64(payload, 40, response.exception_id);
    putU64(payload, 48, response.exception_deadline_ms orelse 0);
    putU64(payload, 56, response.pause_id);
    putU64(payload, 64, response.pause_deadline_ms orelse 0);
    payload[72] = if (response.changed) 1 else 0;
    payload[73] = if (response.original_status) |status| @backingInt(status) else 0;
    var pos: usize = response_result_size;

    if (response.status != .ok) {
        if (hasOptionalPayload(response)) return error.InvalidResponsePayload;
        return pos;
    }

    switch (response.kind) {
        .status => {
            const info = response.status_info orelse return error.InvalidResponsePayload;
            if (payload.len < pos + status_payload_size) return error.NoSpaceLeft;
            @memset(payload[pos .. pos + status_payload_size], 0);
            var flags: u8 = 0;
            if (info.history_enabled) flags |= 1 << 0;
            if (info.cache_configured) flags |= 1 << 1;
            if (info.refresh_configured) flags |= 1 << 2;
            if (info.stats_configured) flags |= 1 << 3;
            payload[pos] = flags;
            putU64(payload, pos + 8, info.config_revision);
            pos += status_payload_size;
        },
        .summary => {
            const summary = response.summary orelse return error.InvalidResponsePayload;
            if (payload.len < pos + summary_payload_size) return error.NoSpaceLeft;
            @memset(payload[pos .. pos + summary_payload_size], 0);
            payload[pos] = scopeKindCode(summary.scope.kind);
            putU32(payload, pos + 4, summary.scope.id);
            encodeCounter(summary.counters, payload[pos + 8 .. pos + 88]);
            payload[pos + 88] = if (summary.counters.queries_saturated) 1 else 0;
            payload[pos + 89] = freshnessCode(summary.freshness);
            pos += summary_payload_size;
        },
        .host_stats => {
            const host_stats = response.host_stats orelse return error.InvalidResponsePayload;
            if (payload.len < pos + host_stats_payload_size) return error.NoSpaceLeft;
            @memset(payload[pos .. pos + host_stats_payload_size], 0);
            encodeHostSelector(host_stats.host, payload[pos .. pos + host_selector_size]);
            encodeCounter(host_stats.counters, payload[pos + 48 .. pos + 128]);
            payload[pos + 128] = if (host_stats.counters.queries_saturated) 1 else 0;
            payload[pos + 129] = freshnessCode(host_stats.freshness);
            pos += host_stats_payload_size;
        },
        .rankings => {
            const rankings = response.rankings orelse return error.InvalidResponsePayload;
            if (@as(usize, rankings.count) > max_rankings) return error.InvalidResponsePayload;
            if (payload.len < pos + rankings_header_size + @as(usize, rankings.count) * rank_entry_wire_size) {
                return error.NoSpaceLeft;
            }
            @memset(payload[pos .. pos + rankings_header_size], 0);
            payload[pos] = hostMetricCode(rankings.metric);
            payload[pos + 1] = @backingInt(rankings.window);
            putU16(payload, pos + 2, rankings.count);
            pos += rankings_header_size;
            var index: usize = 0;
            while (index < @as(usize, rankings.count)) : (index += 1) {
                const entry = rankings.entries[index];
                @memset(payload[pos .. pos + rank_entry_wire_size], 0);
                encodeHostSelector(entry.host, payload[pos .. pos + host_selector_size]);
                putU64(payload, pos + 48, entry.value);
                pos += rank_entry_wire_size;
            }
        },
        .recent_history => {
            const history = response.history orelse return error.InvalidResponsePayload;
            if (@as(usize, history.count) > max_history_response) return error.InvalidResponsePayload;
            if (payload.len < pos + history_header_size + @as(usize, history.count) * history_record_wire_size) {
                return error.NoSpaceLeft;
            }
            @memset(payload[pos .. pos + history_header_size], 0);
            putU16(payload, pos, history.count);
            putU32(payload, pos + 4, history.total_retained);
            pos += history_header_size;
            var index: usize = 0;
            while (index < @as(usize, history.count)) : (index += 1) {
                encodeHistoryRecord(history.entries[index], payload[pos .. pos + history_record_wire_size]);
                pos += history_record_wire_size;
            }
        },
        .explain => {
            const explain = response.explain orelse return error.InvalidResponsePayload;
            if (payload.len < pos + history_record_wire_size) return error.NoSpaceLeft;
            encodeHistoryRecord(explain.record, payload[pos .. pos + history_record_wire_size]);
            pos += history_record_wire_size;
        },
        else => {
            if (hasOptionalPayload(response)) return error.InvalidResponsePayload;
        },
    }
    return pos;
}

pub fn encodeResponse(response: *const Response, out: []u8, max_frame_bytes: usize) FrameError!usize {
    if (max_frame_bytes == 0) return error.FrameTooLarge;
    const effective_max = @min(max_frame_bytes, config.max_control_frame_bytes);
    if (effective_max < response_header_size + response_result_size) return error.FrameTooLarge;
    if (out.len < response_header_size + response_result_size) return error.NoSpaceLeft;
    const payload_len = try encodeResponsePayload(response, out[response_header_size..]);
    const frame_len = response_header_size + payload_len;
    if (frame_len > effective_max) return error.FrameTooLarge;
    if (out.len < frame_len) return error.NoSpaceLeft;

    @memset(out[0..response_header_size], 0);
    @memcpy(out[0..4], &response_magic);
    putU16(out, 4, protocol_version);
    out[response_status_offset] = @backingInt(response.status);
    out[response_kind_offset] = @backingInt(response.kind);
    putU16(out, response_reason_offset, @backingInt(response.reason));
    putU32(out, response_payload_len_offset, @intCast(payload_len));
    putU64(out, response_request_id_offset, response.request_id);
    putU64(out, response_op_id_offset, response.op_id);
    putU64(out, response_revision_offset, response.revision);
    putU64(out, response_session_id_offset, response.session_id);
    const checksum = checksumFrame(out[0..frame_len], response_checksum_offset);
    putU32(out, response_checksum_offset, checksum);
    return frame_len;
}

fn decodeResponseResult(payload: []const u8) FrameError!Response {
    if (payload.len < response_result_size) return error.InvalidResponsePayload;
    if (!allZero(payload[74..80])) return error.NonZeroReserved;
    if (payload[72] > 1) return error.InvalidField;
    const original_status_code = payload[73];
    if (original_status_code != 0 and !validStatusCode(original_status_code)) return error.InvalidField;
    return .{
        .confirmation_token = getU64(payload, 0),
        .confirmation_expires_at_ms = getU64(payload, 8),
        .active_pause_deadline_ms = if (getU64(payload, 16) == 0) null else getU64(payload, 16),
        .active_rule_count = getU32(payload, 24),
        .removed = getU32(payload, 28),
        .rule_id = getU64(payload, 32),
        .exception_id = getU64(payload, 40),
        .exception_deadline_ms = if (getU64(payload, 48) == 0) null else getU64(payload, 48),
        .pause_id = getU64(payload, 56),
        .pause_deadline_ms = if (getU64(payload, 64) == 0) null else getU64(payload, 64),
        .changed = payload[72] == 1,
        .original_status = if (original_status_code == 0) null else @as(Status, @fromBackingInt(@intCast(original_status_code))),
    };
}

pub fn decodeResponse(bytes: []const u8, max_frame_bytes: usize) FrameError!Response {
    if (max_frame_bytes == 0) return error.FrameTooLarge;
    const effective_max = @min(max_frame_bytes, config.max_control_frame_bytes);
    if (bytes.len > effective_max) return error.FrameTooLarge;
    if (bytes.len < response_header_size) return error.Truncated;
    if (!std.mem.eql(u8, bytes[0..4], &response_magic)) return error.BadMagic;
    if (getU16(bytes, 4) != protocol_version) return error.UnsupportedVersion;
    if (!validStatusCode(bytes[response_status_offset])) return error.InvalidField;
    if (!validKindCode(bytes[response_kind_offset])) return error.UnknownKind;
    if (!validReasonCode(getU16(bytes, response_reason_offset))) return error.InvalidField;
    if (!allZero(bytes[10..12]) or !allZero(bytes[response_reserved_offset..response_header_size])) {
        return error.NonZeroReserved;
    }

    const payload_len: usize = getU32(bytes, response_payload_len_offset);
    if (payload_len < response_result_size) return error.InvalidPayloadLength;
    const expected_len = response_header_size + payload_len;
    if (expected_len > effective_max) return error.FrameTooLarge;
    if (bytes.len < expected_len) return error.Truncated;
    if (bytes.len > expected_len) return error.TrailingBytes;
    if (checksumFrame(bytes[0..expected_len], response_checksum_offset) != getU32(bytes, response_checksum_offset)) {
        return error.ChecksumMismatch;
    }

    const payload = bytes[response_header_size..expected_len];
    var response = try decodeResponseResult(payload);
    response.request_id = getU64(bytes, response_request_id_offset);
    response.op_id = getU64(bytes, response_op_id_offset);
    response.kind = @fromBackingInt(@intCast(bytes[response_kind_offset]));
    response.status = @fromBackingInt(@intCast(bytes[response_status_offset]));
    response.reason = @fromBackingInt(@intCast(getU16(bytes, response_reason_offset)));
    response.revision = getU64(bytes, response_revision_offset);
    response.session_id = getU64(bytes, response_session_id_offset);

    if (response.status != .ok) {
        if (payload_len != response_result_size) return error.InvalidResponsePayload;
        return response;
    }

    var pos: usize = response_result_size;
    switch (response.kind) {
        .status => {
            if (payload_len != pos + status_payload_size) return error.InvalidResponsePayload;
            const info_payload = payload[pos .. pos + status_payload_size];
            if (!allZero(info_payload[1..8])) return error.NonZeroReserved;
            if ((info_payload[0] & 0xf0) != 0) return error.UnknownFlags;
            response.status_info = .{
                .history_enabled = (info_payload[0] & (1 << 0)) != 0,
                .cache_configured = (info_payload[0] & (1 << 1)) != 0,
                .refresh_configured = (info_payload[0] & (1 << 2)) != 0,
                .stats_configured = (info_payload[0] & (1 << 3)) != 0,
                .config_revision = getU64(info_payload, 8),
            };
        },
        .summary => {
            if (payload_len != pos + summary_payload_size) return error.InvalidResponsePayload;
            const summary_payload = payload[pos .. pos + summary_payload_size];
            if (!allZero(summary_payload[1..4]) or !allZero(summary_payload[90..96])) return error.NonZeroReserved;
            if (summary_payload[88] > 1) return error.InvalidField;
            const scope_kind = try decodeScopeKind(summary_payload[0]);
            var counters = try decodeCounter(summary_payload[8..88]);
            counters.queries_saturated = summary_payload[88] == 1;
            response.summary = .{
                .scope = .{ .kind = scope_kind, .id = getU32(summary_payload, 4) },
                .counters = counters,
                .freshness = try decodeFreshness(summary_payload[89]),
            };
        },
        .host_stats => {
            if (payload_len != pos + host_stats_payload_size) return error.InvalidResponsePayload;
            const host_payload = payload[pos .. pos + host_stats_payload_size];
            if (!allZero(host_payload[130..136])) return error.NonZeroReserved;
            if (host_payload[128] > 1) return error.InvalidField;
            const host = (try decodeHostSelector(host_payload[0..48])) orelse return error.InvalidHostSelector;
            var counters = try decodeCounter(host_payload[48..128]);
            counters.queries_saturated = host_payload[128] == 1;
            response.host_stats = .{
                .host = host,
                .counters = counters,
                .freshness = try decodeFreshness(host_payload[129]),
            };
        },
        .rankings => {
            if (payload_len < pos + rankings_header_size) return error.InvalidResponsePayload;
            const header = payload[pos .. pos + rankings_header_size];
            if (!allZero(header[4..8])) return error.NonZeroReserved;
            if (header[1] != @backingInt(ReportWindow.current)) return error.InvalidField;
            const metric = (try decodeHostMetric(header[0])) orelse return error.InvalidField;
            const count: usize = getU16(header, 2);
            if (count > max_rankings) return error.InvalidResponsePayload;
            pos += rankings_header_size;
            if (payload_len != pos + count * rank_entry_wire_size) return error.InvalidResponsePayload;
            var rankings = RankingsPayload{ .metric = metric, .count = @intCast(count) };
            var index: usize = 0;
            while (index < count) : (index += 1) {
                const entry_bytes = payload[pos .. pos + rank_entry_wire_size];
                const host = (try decodeHostSelector(entry_bytes[0..48])) orelse return error.InvalidHostSelector;
                rankings.entries[index] = .{ .host = host, .value = getU64(entry_bytes, 48) };
                pos += rank_entry_wire_size;
            }
            response.rankings = rankings;
        },
        .recent_history => {
            if (payload_len < pos + history_header_size) return error.InvalidResponsePayload;
            const header = payload[pos .. pos + history_header_size];
            if (getU16(header, 2) != 0) return error.NonZeroReserved;
            const count: usize = getU16(header, 0);
            if (count > max_history_response) return error.InvalidResponsePayload;
            pos += history_header_size;
            if (payload_len != pos + count * history_record_wire_size) return error.InvalidResponsePayload;
            var history = HistoryPayload{ .count = @intCast(count), .total_retained = getU32(header, 4) };
            var index: usize = 0;
            while (index < count) : (index += 1) {
                history.entries[index] = try decodeHistoryRecord(payload[pos .. pos + history_record_wire_size]);
                pos += history_record_wire_size;
            }
            response.history = history;
        },
        .explain => {
            if (payload_len != pos + history_record_wire_size) return error.InvalidResponsePayload;
            response.explain = .{ .record = try decodeHistoryRecord(payload[pos .. pos + history_record_wire_size]) };
        },
        else => {
            if (payload_len != response_result_size) return error.InvalidResponsePayload;
        },
    }
    return response;
}

// ---------------------------------------------------------------------------
// Backend adapters and controller state

pub const PeerCredentials = struct {
    pid: i32 = 0,
    uid: u32 = 0,
    gid: u32 = 0,
};

pub const Clock = struct {
    ctx: ?*anyopaque = null,
    boottime_fn: ?*const fn (ctx: ?*anyopaque) u64 = null,
    wall_fn: ?*const fn (ctx: ?*anyopaque) i64 = null,

    pub fn boottimeMs(self: Clock) u64 {
        if (self.boottime_fn) |function| return function(self.ctx);
        return 0;
    }

    pub fn wallMs(self: Clock) i64 {
        if (self.wall_fn) |function| return function(self.ctx);
        return 0;
    }
};

pub const StatsProvider = struct {
    ctx: ?*anyopaque = null,
    snapshot_fn: ?*const fn (ctx: ?*anyopaque) ?*const stats.Snapshot = null,

    pub fn snapshot(self: StatsProvider) ?*const stats.Snapshot {
        if (self.snapshot_fn) |function| return function(self.ctx);
        return null;
    }
};

pub const RefreshOutcome = struct {
    generation: u64 = 0,
    degraded: bool = false,
};

pub const RefreshFn = *const fn (ctx: ?*anyopaque, now_ms: u64) anyerror!RefreshOutcome;

pub const Options = struct {
    policy_engine: *policy.PolicyEngine,
    cache: ?*cache.Cache = null,
    blocklist_manager: ?*blocklist.Manager = null,
    stats_provider: StatsProvider = .{},
    refresh_lists: ?RefreshFn = null,
    refresh_ctx: ?*anyopaque = null,
    clock: Clock = .{},
    limits: config.Limits = .{},
    history: config.HistoryConfig = .{},
    peers: []const config.ControlPeer = &.{},
    stale_after_ms: u64 = 2500,
    config_revision: u64 = 0,
};

const Session = struct {
    active: bool = false,
    id: u64 = 0,
    uid: u32 = 0,
    permissions: config.Permission = .{},
    expires_at_ms: u64 = 0,
    config_revision: u64 = 0,
};

const PostOverride = struct {
    op_id: u64 = 0,
    status: Status = .unavailable,
    reason: Reason = .none,
};

const ConfirmationBinding = struct {
    active: bool = false,
    op_id: u64 = 0,
    session_id: u64 = 0,
};

const SpinMutex = struct {
    held: std.atomic.Value(bool) = .init(false),

    fn lock(self: *SpinMutex) void {
        while (self.held.swap(true, .acquire)) std.atomic.spinLoopHint();
    }

    fn unlock(self: *SpinMutex) void {
        self.held.store(false, .release);
    }
};

pub const Controller = struct {
    allocator: std.mem.Allocator,
    policy_engine: *policy.PolicyEngine,
    cache: ?*cache.Cache,
    blocklist_manager: ?*blocklist.Manager,
    stats_provider: StatsProvider,
    refresh_lists: ?RefreshFn,
    refresh_ctx: ?*anyopaque,
    clock: Clock,
    limits: config.Limits,
    history_config: config.HistoryConfig,
    peers: [config.max_control_peers]config.ControlPeer = @splat(.{}),
    peer_count: usize = 0,
    mutex: SpinMutex = .{},
    sessions: [max_sessions]Session = @splat(.{}),
    next_session_id: u64 = 1,
    history_entries: []HistoryRecord = &.{},
    history_start: usize = 0,
    history_count: usize = 0,
    next_history_id: u64 = 1,
    post_overrides: [max_post_overrides]PostOverride = @splat(.{}),
    post_override_count: usize = 0,
    confirmation_bindings: []ConfirmationBinding = &.{},
    confirmation_binding_count: usize = 0,
    stale_after_ms: u64,
    config_revision: u64,

    pub fn init(allocator: std.mem.Allocator, options: Options) !Controller {
        options.limits.validate() catch return error.InvalidConfig;
        options.history.validate() catch return error.InvalidConfig;
        // Expiry must never silently fall back to a zero/eternal clock.
        if (options.clock.boottime_fn == null) return error.InvalidConfig;
        if (options.peers.len > config.max_control_peers) return error.InvalidConfig;
        if (options.stale_after_ms == 0) return error.InvalidConfig;

        var self = Controller{
            .allocator = allocator,
            .policy_engine = options.policy_engine,
            .cache = options.cache,
            .blocklist_manager = options.blocklist_manager,
            .stats_provider = options.stats_provider,
            .refresh_lists = options.refresh_lists,
            .refresh_ctx = options.refresh_ctx,
            .clock = options.clock,
            .limits = options.limits,
            .history_config = options.history,
            .stale_after_ms = options.stale_after_ms,
            .config_revision = options.config_revision,
        };

        for (options.peers, 0..) |peer, index| {
            if (!peer.permissions.any()) return error.InvalidConfig;
            for (options.peers[0..index]) |previous| {
                if (previous.uid == peer.uid) return error.InvalidConfig;
            }
            self.peers[index] = peer;
        }
        self.peer_count = options.peers.len;
        errdefer self.deinit();

        if (options.limits.max_pending_confirmations > 0) {
            self.confirmation_bindings = try allocator.alloc(ConfirmationBinding, options.limits.max_pending_confirmations);
            for (self.confirmation_bindings) |*binding| binding.* = .{};
        }
        if (options.history.enabled and options.history.max_events > 0) {
            self.history_entries = try allocator.alloc(HistoryRecord, options.history.max_events);
            for (self.history_entries) |*entry| entry.* = .{};
        }
        return self;
    }

    pub fn initFromCompiled(
        allocator: std.mem.Allocator,
        compiled: *const config.CompiledConfig,
        options: Options,
    ) !Controller {
        var effective = options;
        effective.limits = compiled.limits;
        effective.history = compiled.history;
        effective.peers = compiled.control_peers[0..compiled.control_peer_count];
        effective.config_revision = compiled.route_generation;
        return init(allocator, effective);
    }

    pub fn deinit(self: *Controller) void {
        if (self.history_entries.len > 0) self.allocator.free(self.history_entries);
        self.history_entries = &.{};
        self.history_count = 0;
        self.history_start = 0;
        if (self.confirmation_bindings.len > 0) self.allocator.free(self.confirmation_bindings);
        self.confirmation_bindings = &.{};
        self.confirmation_binding_count = 0;
    }

    pub fn peerPermissions(self: *const Controller, uid: u32) ?config.Permission {
        var index: usize = 0;
        while (index < self.peer_count) : (index += 1) {
            if (self.peers[index].uid == uid) return self.peers[index].permissions;
        }
        return null;
    }

    pub fn createSessionForPeer(self: *Controller, uid: u32, now_ms: u64) error{ Unauthorized, Capacity, Overflow }!u64 {
        const permissions = self.peerPermissions(uid) orelse return error.Unauthorized;
        self.mutex.lock();
        defer self.mutex.unlock();

        const capacity = @min(@as(usize, self.limits.max_sessions), max_sessions);
        for (self.sessions[0..capacity]) |*session| {
            if (session.active and now_ms >= session.expires_at_ms) {
                session.active = false;
                for (self.confirmation_bindings) |*binding| {
                    if (binding.active and binding.session_id == session.id) binding.active = false;
                }
            }
        }

        var slot: ?*Session = null;
        var index: usize = 0;
        while (index < capacity) : (index += 1) {
            if (!self.sessions[index].active) {
                slot = &self.sessions[index];
                break;
            }
        }
        const target = slot orelse return error.Capacity;
        if (now_ms > std.math.maxInt(u64) - self.limits.session_ttl_ms) return error.Overflow;
        const id = self.next_session_id;
        self.next_session_id +%= 1;
        if (self.next_session_id == 0) self.next_session_id = 1;
        target.* = .{
            .active = true,
            .id = id,
            .uid = uid,
            .permissions = permissions,
            .expires_at_ms = now_ms + self.limits.session_ttl_ms,
            .config_revision = self.config_revision,
        };
        return id;
    }

    fn validatedSession(self: *Controller, id: u64, uid: u32, now_ms: u64) ?Session {
        if (id == 0) return null;
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.sessions) |session| {
            if (!session.active or session.id != id) continue;
            if (session.uid != uid) return null;
            if (now_ms >= session.expires_at_ms) return null;
            if (session.config_revision != self.config_revision) return null;
            return session;
        }
        return null;
    }

    pub fn invalidateSession(self: *Controller, id: u64) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.sessions) |*session| {
            if (session.active and session.id == id) {
                session.active = false;
                break;
            }
        }
        for (self.confirmation_bindings) |*binding| {
            if (binding.active and binding.session_id == id) binding.active = false;
        }
    }

    pub fn invalidateAllSessions(self: *Controller) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.sessions) |*session| session.active = false;
        for (self.confirmation_bindings) |*binding| binding.active = false;
        self.confirmation_binding_count = 0;
    }

    pub fn onConfigPublished(self: *Controller, revision: u64) void {
        self.mutex.lock();
        self.config_revision = revision;
        self.mutex.unlock();
    }

    fn currentConfigRevision(self: *Controller) u64 {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.config_revision;
    }

    fn baseResponse(self: *Controller, request: Request) Response {
        return .{
            .request_id = request.request_id,
            .op_id = request.op_id,
            .kind = request.kind,
            .status = .invalid,
            .reason = .none,
            .revision = self.policy_engine.currentRevision(),
            .session_id = request.session_id,
        };
    }

    fn fail(self: *Controller, request: Request, reason: Reason) Response {
        var response = self.baseResponse(request);
        response.status = statusForReason(reason);
        response.reason = reason;
        return response;
    }

    fn activeState(self: *Controller, response: *Response, now_ms: u64) void {
        var ref = self.policy_engine.acquire();
        defer ref.release();
        response.revision = ref.revision();
        response.active_rule_count = @intCast(@min(ref.ptr.rules.len, @as(usize, std.math.maxInt(u32))));
        var earliest: ?u64 = null;
        for (ref.ptr.pauses) |pause| {
            if (pause.deadline_boottime_ms <= now_ms) continue;
            if (earliest == null or pause.deadline_boottime_ms < earliest.?) {
                earliest = pause.deadline_boottime_ms;
            }
        }
        response.active_pause_deadline_ms = earliest;
    }

    fn executeStatus(self: *Controller, request: Request, session_id: u64, now_ms: u64) Response {
        var response = self.baseResponse(request);
        response.status = .ok;
        response.reason = .none;
        response.session_id = session_id;
        self.activeState(&response, now_ms);
        response.status_info = .{
            .history_enabled = self.history_config.enabled,
            .cache_configured = self.cache != null,
            .refresh_configured = self.refresh_lists != null,
            .stats_configured = self.stats_provider.snapshot() != null,
            .config_revision = self.currentConfigRevision(),
        };
        return response;
    }

    const SnapshotResult = union(enum) {
        snapshot: *const stats.Snapshot,
        response: Response,
    };

    fn freshSnapshot(self: *Controller, request: Request, now_ms: u64) SnapshotResult {
        const snapshot = self.stats_provider.snapshot() orelse {
            return .{ .response = self.fail(request, .stats_unavailable) };
        };
        const fresh = snapshot.freshness(now_ms, self.stale_after_ms);
        if (fresh == .unavailable) return .{ .response = self.fail(request, .stats_unavailable) };
        if (fresh == .stale) return .{ .response = self.fail(request, .stats_stale) };
        return .{ .snapshot = snapshot };
    }

    fn executeQuery(self: *Controller, request: Request, now_ms: u64) Response {
        switch (request.kind) {
            .recent_history => return self.executeRecentHistory(request, now_ms),
            .explain => return self.executeExplain(request, now_ms),
            else => {},
        }

        const snapshot_result = self.freshSnapshot(request, now_ms);
        const snapshot = switch (snapshot_result) {
            .snapshot => |value| value,
            .response => |response| return response,
        };
        const fresh = snapshot.freshness(now_ms, self.stale_after_ms);
        var response = self.baseResponse(request);
        response.status = .ok;
        response.reason = .none;

        switch (request.kind) {
            .summary => {
                var counters = snapshot.global;
                if (request.scope.kind == .vlan) {
                    const vlan = snapshot.findVlan(@intCast(request.scope.id)) orelse {
                        return self.fail(request, .stats_unavailable);
                    };
                    counters = vlan.total;
                }
                response.summary = .{
                    .scope = request.scope,
                    .counters = counters,
                    .freshness = fresh,
                };
            },
            .host_stats => {
                const host = snapshot.findHost(request.host.?) orelse {
                    return self.fail(request, .host_missing);
                };
                response.host_stats = .{
                    .host = host.key,
                    .counters = host.counter,
                    .freshness = fresh,
                };
            },
            .rankings => {
                const ranks = stats.rankTopHosts(self.allocator, snapshot, request.metric.?, @as(usize, request.limit)) catch {
                    return self.fail(request, .out_of_memory);
                };
                defer self.allocator.free(ranks);
                var rankings = RankingsPayload{
                    .metric = request.metric.?,
                    .window = .current,
                    .count = @intCast(ranks.len),
                };
                for (ranks, 0..) |rank, index| {
                    rankings.entries[index] = .{ .host = rank.key, .value = rank.value };
                }
                response.rankings = rankings;
            },
            else => return self.fail(request, .invalid_request),
        }
        self.activeState(&response, now_ms);
        return response;
    }

    fn historyRecordFresh(record: HistoryRecord, now_ms: u64, retention_ms: u64) bool {
        if (now_ms < record.recorded_boottime_ms) return false;
        return now_ms - record.recorded_boottime_ms < retention_ms;
    }

    fn executeRecentHistory(self: *Controller, request: Request, now_ms: u64) Response {
        if (!self.history_config.enabled) return self.fail(request, .history_disabled);
        var response = self.baseResponse(request);
        self.mutex.lock();
        defer self.mutex.unlock();

        const limit: usize = if (request.limit == 0) max_history_response else @min(@as(usize, request.limit), max_history_response);
        var payload = HistoryPayload{};
        var valid_count: usize = 0;
        var index: usize = 0;
        while (index < self.history_count) : (index += 1) {
            const reverse_index = self.history_count - 1 - index;
            const slot = (self.history_start + reverse_index) % self.history_entries.len;
            const record = self.history_entries[slot];
            if (!historyRecordFresh(record, now_ms, self.history_config.retention_ms)) continue;
            valid_count += 1;
            if (@as(usize, payload.count) < limit) {
                payload.entries[@as(usize, payload.count)] = record;
                payload.count += 1;
            }
        }
        if (valid_count == 0 and self.history_count > 0) {
            response.status = statusForReason(.history_expired);
            response.reason = .history_expired;
            return response;
        }
        payload.total_retained = @intCast(@min(valid_count, @as(usize, std.math.maxInt(u32))));
        response.status = .ok;
        response.reason = .none;
        response.history = payload;
        return response;
    }

    fn executeExplain(self: *Controller, request: Request, now_ms: u64) Response {
        if (!self.history_config.enabled) return self.fail(request, .history_disabled);
        var response = self.baseResponse(request);
        self.mutex.lock();
        defer self.mutex.unlock();

        var selected: ?HistoryRecord = null;
        var saw_fresh = false;
        var saw_expired_match = false;
        var index: usize = 0;
        while (index < self.history_count) : (index += 1) {
            const reverse_index = self.history_count - 1 - index;
            const slot = (self.history_start + reverse_index) % self.history_entries.len;
            const record = self.history_entries[slot];
            const matches = request.decision_id == 0 or record.id == request.decision_id;
            const fresh = historyRecordFresh(record, now_ms, self.history_config.retention_ms);
            if (fresh) saw_fresh = true;
            if (matches) {
                if (!fresh) {
                    if (request.decision_id != 0) saw_expired_match = true;
                } else if (selected == null) {
                    selected = record;
                }
            }
        }

        const record = selected orelse {
            const failure_reason: Reason = if (saw_expired_match or (!saw_fresh and self.history_count > 0))
                .history_expired
            else
                .history_missing;
            response.status = statusForReason(failure_reason);
            response.reason = failure_reason;
            return response;
        };
        response.status = .ok;
        response.reason = .none;
        response.explain = .{ .record = record };
        return response;
    }

    pub fn recordDecision(self: *Controller, decision: policy.Decision, now: policy.Now) u64 {
        if (!self.history_config.enabled or self.history_entries.len == 0) return 0;
        self.mutex.lock();
        defer self.mutex.unlock();

        var slot: usize = undefined;
        if (self.history_count < self.history_entries.len) {
            slot = (self.history_start + self.history_count) % self.history_entries.len;
            self.history_count += 1;
        } else {
            slot = self.history_start;
            self.history_start = (self.history_start + 1) % self.history_entries.len;
        }
        const id = self.next_history_id;
        self.next_history_id +%= 1;
        if (self.next_history_id == 0) self.next_history_id = 1;
        self.history_entries[slot] = .{
            .id = id,
            .recorded_boottime_ms = now.boottime_ms,
            .recorded_wall_ms = now.wall_unix_ms,
            .action = decision.action,
            .reason = decision.reason,
            .rule_id = decision.rule_id,
            .exception_id = decision.exception_id,
            .pause_id = decision.pause_id,
            .pause_deadline_ms = decision.pause_deadline_ms,
            .source = decision.source,
            .scope = decision.scope,
            .revision = decision.revision,
        };
        return id;
    }

    fn mayRequireConfirmation(request: Request) bool {
        return switch (request.kind) {
            .pause => request.scope.kind == .global,
            .allow_exact, .deny_exact => request.persistent or request.scope.kind != .device,
            else => false,
        };
    }

    fn confirmationBindingAvailable(self: *Controller, op_id: u64) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.confirmation_bindings) |binding| {
            if (binding.active and binding.op_id == op_id) return true;
        }
        for (self.confirmation_bindings) |binding| {
            if (!binding.active) return true;
        }
        return false;
    }

    fn confirmationBindingMismatch(self: *Controller, op_id: u64, session_id: u64) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.confirmation_bindings) |binding| {
            if (binding.active and binding.op_id == op_id) return binding.session_id != session_id;
        }
        return false;
    }

    fn recordConfirmationBinding(self: *Controller, op_id: u64, session_id: u64) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var free_index: ?usize = null;
        for (self.confirmation_bindings, 0..) |binding, index| {
            if (binding.active and binding.op_id == op_id) {
                self.confirmation_bindings[index].session_id = session_id;
                return;
            }
            if (!binding.active and free_index == null) free_index = index;
        }
        const index = free_index orelse return;
        self.confirmation_bindings[index] = .{ .active = true, .op_id = op_id, .session_id = session_id };
        self.confirmation_binding_count += 1;
    }

    fn clearConfirmationBinding(self: *Controller, op_id: u64) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.confirmation_bindings) |*binding| {
            if (binding.active and binding.op_id == op_id) {
                binding.active = false;
                if (self.confirmation_binding_count > 0) self.confirmation_binding_count -= 1;
                return;
            }
        }
    }

    fn postOverride(self: *Controller, op_id: u64) ?PostOverride {
        self.mutex.lock();
        defer self.mutex.unlock();
        var index: usize = 0;
        while (index < self.post_override_count) : (index += 1) {
            if (self.post_overrides[index].op_id == op_id) return self.post_overrides[index];
        }
        return null;
    }

    fn recordPostOverride(self: *Controller, op_id: u64, status: Status, reason: Reason) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var index: usize = 0;
        while (index < self.post_override_count) : (index += 1) {
            if (self.post_overrides[index].op_id == op_id) {
                self.post_overrides[index] = .{ .op_id = op_id, .status = status, .reason = reason };
                return;
            }
        }
        if (self.post_override_count < max_post_overrides) {
            self.post_overrides[self.post_override_count] = .{ .op_id = op_id, .status = status, .reason = reason };
            self.post_override_count += 1;
        } else {
            self.post_overrides[0] = .{ .op_id = op_id, .status = status, .reason = reason };
        }
    }

    fn failPost(self: *Controller, request: Request, result: policy.OpResult, reason: Reason) Response {
        const status = statusForReason(reason);
        self.recordPostOverride(request.op_id, status, reason);
        var response = self.baseResponse(request);
        response.status = status;
        response.reason = reason;
        response.revision = result.revision;
        return response;
    }

    fn executeMutation(self: *Controller, request: Request, session_id: u64, now_ms: u64) Response {
        if (request.kind == .flush_cache and self.cache == null) return self.fail(request, .cache_unavailable);
        if (request.kind == .refresh_lists and self.refresh_lists == null) return self.fail(request, .refresh_unavailable);
        if (request.confirmation_token != null and self.confirmationBindingMismatch(request.op_id, session_id)) {
            return self.fail(request, .confirmation_invalid);
        }
        if (request.confirmation_token == null and mayRequireConfirmation(request) and
            !self.confirmationBindingAvailable(request.op_id))
        {
            return self.fail(request, .capacity_exceeded);
        }

        const operation = toPolicyOperation(&request);
        const result = self.policy_engine.apply(operation, .{
            .boottime_ms = now_ms,
            .wall_unix_ms = self.clock.wallMs(),
        }) catch {
            return self.fail(request, .out_of_memory);
        };
        if (result.status == .rejected and result.reason == .invalid_request and
            request.confirmation_token != null and !mayRequireConfirmation(request))
        {
            return self.fail(request, .unknown_field);
        }

        if (result.status != .applied) {
            if (result.status == .needs_confirmation) {
                self.recordConfirmationBinding(request.op_id, session_id);
            } else if (result.status == .expired or result.status == .stale_revision) {
                self.clearConfirmationBinding(request.op_id);
            }
            var response = self.responseFromPolicyResult(request, result, now_ms);
            if (result.status == .duplicate) {
                if (self.postOverride(request.op_id)) |override| {
                    response.status = override.status;
                    response.reason = override.reason;
                    response.original_status = null;
                }
            }
            return response;
        }

        self.clearConfirmationBinding(request.op_id);
        if (request.kind == .flush_cache) {
            const target = self.cache.?;
            target.clear();
            if (target.entryCount() != 0 or target.failureCount() != 0) {
                return self.failPost(request, result, .readback_mismatch);
            }
        } else if (request.kind == .refresh_lists) {
            const outcome = self.refresh_lists.?(self.refresh_ctx, now_ms) catch {
                return self.failPost(request, result, .refresh_failed);
            };
            if (self.blocklist_manager) |manager| {
                const status = manager.status();
                if (!status.has_snapshot or status.generation != outcome.generation or status.degraded != outcome.degraded) {
                    return self.failPost(request, result, .readback_mismatch);
                }
            }
        }

        if (!self.readbackMutation(request, result, now_ms)) {
            return self.failPost(request, result, .readback_mismatch);
        }

        var response = self.responseFromPolicyResult(request, result, now_ms);
        response.status = .ok;
        response.reason = .none;
        if (request.kind == .flush_cache or request.kind == .refresh_lists) response.changed = true;
        return response;
    }

    fn responseFromPolicyResult(self: *Controller, request: Request, result: policy.OpResult, now_ms: u64) Response {
        var response = self.baseResponse(request);
        response.revision = result.revision;
        response.removed = @intCast(@min(result.removed, @as(usize, std.math.maxInt(u32))));
        response.rule_id = result.rule_id orelse 0;
        response.exception_id = result.exception_id orelse 0;
        response.exception_deadline_ms = result.exception_deadline_ms;
        response.pause_id = result.pause_id orelse 0;
        response.pause_deadline_ms = result.pause_deadline_ms;
        response.changed = result.changed;

        switch (result.status) {
            .applied => {
                response.status = .ok;
                response.reason = .none;
            },
            .duplicate => {
                response.status = .duplicate;
                response.reason = .duplicate_operation;
                if (result.original_status) |original| response.original_status = mapPolicyStatus(original);
            },
            .needs_confirmation => {
                response.status = .needs_confirmation;
                response.reason = .confirmation_required;
                if (result.confirmation) |confirmation| {
                    response.confirmation_token = confirmation.token;
                    response.confirmation_expires_at_ms = confirmation.expires_at_ms;
                }
            },
            .stale_revision => {
                response.status = .stale;
                response.reason = .stale_revision;
            },
            .conflict => {
                response.status = .conflict;
                response.reason = mapPolicyRejectReason(result.reason);
            },
            .expired => {
                response.status = .expired;
                response.reason = if (request.confirmation_token != null) .expired_confirmation else .expired_deadline;
            },
            .rejected => {
                response.reason = mapPolicyRejectReason(result.reason);
                response.status = statusForReason(response.reason);
            },
        }
        self.activeState(&response, now_ms);
        return response;
    }

    fn readbackMutation(self: *Controller, request: Request, result: policy.OpResult, now_ms: u64) bool {
        var ref = self.policy_engine.acquire();
        defer ref.release();
        if (ref.revision() != result.revision) return false;
        const snapshot = ref.ptr;

        switch (request.kind) {
            .pause => {
                const id = result.pause_id orelse return false;
                const deadline = result.pause_deadline_ms orelse return false;
                if (deadline <= now_ms) return false;
                for (snapshot.pauses) |pause| {
                    if (pause.id == id and types.Scope.eql(pause.scope, request.scope) and
                        pause.deadline_boottime_ms == deadline and pause.revision == result.revision)
                    {
                        return true;
                    }
                }
                return false;
            },
            .@"resume" => {
                for (snapshot.pauses) |pause| {
                    if (pause.deadline_boottime_ms <= now_ms) continue;
                    if (request.pause_id != 0) {
                        if (pause.id == request.pause_id) return false;
                    } else if (types.Scope.eql(pause.scope, request.scope)) {
                        return false;
                    }
                }
                return true;
            },
            .allow_exact, .deny_exact => {
                const expected_action: types.RuleAction = if (request.kind == .allow_exact) .allow else .deny;
                const domain = request.domain.?;
                if (result.rule_id) |rule_id| {
                    for (snapshot.rules) |rule| {
                        if (rule.id != rule_id) continue;
                        return rule.action == expected_action and types.Scope.eql(rule.scope, request.scope) and
                            rule.domain.eql(&domain) and !rule.subtree and rule.revision == result.revision and
                            rule.expires_boottime_ms == null;
                    }
                    return false;
                }
                if (result.exception_id) |exception_id| {
                    const deadline = result.exception_deadline_ms orelse return false;
                    if (deadline <= now_ms) return false;
                    for (snapshot.exceptions) |exception| {
                        if (exception.id != exception_id) continue;
                        return exception.action == expected_action and types.Scope.eql(exception.scope, request.scope) and
                            exception.domain.eql(&domain) and !exception.subtree and
                            exception.expires_boottime_ms == deadline;
                    }
                    return false;
                }
                return false;
            },
            .remove_rule => {
                const domain = request.domain.?;
                const source = manualSourceForScope(request.scope);
                for (snapshot.rules) |rule| {
                    if (types.Scope.eql(rule.scope, request.scope) and rule.source == source and
                        !rule.subtree and rule.domain.eql(&domain))
                    {
                        return false;
                    }
                }
                return true;
            },
            .flush_cache => {
                const target = self.cache orelse return false;
                return target.entryCount() == 0 and target.failureCount() == 0;
            },
            .refresh_lists => {
                if (self.blocklist_manager) |manager| return manager.status().has_snapshot;
                return true;
            },
            else => return false,
        }
    }
};

fn statusForReason(reason: Reason) Status {
    return switch (reason) {
        .unauthorized_uid, .stale_session, .permission_denied, .confirmation_invalid => .denied,
        .duplicate_rule, .duplicate_exception, .operation_conflict => .conflict,
        .capacity_exceeded, .policy_overflow => .queue_full,
        .history_disabled, .history_expired, .history_missing, .stats_unavailable, .stats_stale, .host_missing, .cache_unavailable, .refresh_unavailable, .refresh_failed, .readback_mismatch, .out_of_memory, .disconnected_peer => .unavailable,
        .stale_revision => .stale,
        .expired_deadline, .expired_confirmation => .expired,
        .confirmation_required => .needs_confirmation,
        .duplicate_operation => .duplicate,
        else => .invalid,
    };
}

fn mapPolicyStatus(status: policy.OpStatus) Status {
    return switch (status) {
        .applied => .ok,
        .duplicate => .duplicate,
        .needs_confirmation => .needs_confirmation,
        .stale_revision => .stale,
        .conflict => .conflict,
        .expired => .expired,
        .rejected => .invalid,
    };
}

fn mapPolicyRejectReason(reason: ?policy.RejectReason) Reason {
    const value = reason orelse return .policy_rejected;
    return switch (value) {
        .invalid_operation_id => .invalid_operation_id,
        .invalid_request => .invalid_request,
        .invalid_scope => .invalid_scope,
        .invalid_source => .invalid_source,
        .invalid_name => .invalid_domain,
        .invalid_duration => .invalid_duration,
        .overflow => .policy_overflow,
        .duplicate_rule => .duplicate_rule,
        .duplicate_exception => .duplicate_exception,
        .operation_conflict => .operation_conflict,
        .too_many_rules, .too_many_exceptions, .too_many_pauses, .idempotency_full, .confirmation_table_full => .capacity_exceeded,
        .confirmation_invalid => .confirmation_invalid,
    };
}

fn manualSourceForScope(scope: types.Scope) types.RuleSource {
    return switch (scope.kind) {
        .device => .device,
        .group => .group,
        .vlan => .vlan,
        .global => .global_manual,
    };
}

fn hasPermission(kind: RequestKind, permissions: config.Permission) bool {
    return switch (kind) {
        .status, .summary, .host_stats, .rankings, .recent_history, .explain => permissions.read,
        .flush_cache, .refresh_lists => permissions.maintenance,
        else => permissions.dns_write,
    };
}

fn requestDomain(request: *const Request) []const u8 {
    // Keep the slice pointing into the caller's request storage for the
    // duration of PolicyEngine.apply(); slicing a by-value copy here would
    // leave a dangling slice in optimized builds.
    return if (request.domain) |*value| value.slice() else unreachable;
}

fn toPolicyOperation(request: *const Request) policy.Operation {
    const op: policy.Op = switch (request.kind) {
        .pause => .{ .pause = .{ .scope = request.scope, .duration_ms = request.duration_ms } },
        .@"resume" => .{ .@"resume" = .{
            .pause_id = if (request.pause_id != 0) request.pause_id else null,
            .scope = if (request.pause_id == 0) request.scope else null,
        } },
        .allow_exact => .{ .allow = .{
            .scope = request.scope,
            .subtree = false,
            .domain = requestDomain(request),
            .duration_ms = if (request.persistent) null else request.duration_ms,
        } },
        .deny_exact => .{ .deny = .{
            .scope = request.scope,
            .subtree = false,
            .domain = requestDomain(request),
            .duration_ms = if (request.persistent) null else request.duration_ms,
        } },
        .remove_rule => .{ .remove = .{ .rule_key = .{
            .scope = request.scope,
            .source = null,
            .subtree = false,
            .domain = requestDomain(request),
        } } },
        .flush_cache => .flush,
        .refresh_lists => .refresh,
        else => unreachable,
    };
    return .{
        .op_id = request.op_id,
        .expected_revision = request.expected_revision,
        .deadline_ms = request.deadline_ms,
        .confirm_token = request.confirmation_token,
        .op = op,
    };
}

fn isGlobalScope(scope: types.Scope) bool {
    return scope.kind == .global and scope.id == 0;
}

fn hasLabelSuffix(name: []const u8, suffix: []const u8) bool {
    if (name.len < suffix.len) return false;
    const start = name.len - suffix.len;
    if (!std.mem.eql(u8, name[start..], suffix)) return false;
    return start == 0 or name[start - 1] == '.';
}

fn validateExactDomain(domain: types.BoundedDomain) ?Reason {
    if (domain.len == 0) return .invalid_domain;
    const canonical = types.BoundedDomain.initCanonical(domain.slice()) catch return .invalid_domain;
    if (!canonical.eql(&domain)) return .invalid_domain;
    const text = domain.slice();
    const broad_suffixes = [_][]const u8{
        "com.",    "net.",    "org.",  "edu.",       "gov.",   "mil.",       "int.",     "io.",     "ai.",      "dev.",    "app.",
        "fr.",     "de.",     "uk.",   "jp.",        "au.",    "br.",        "co.uk.",   "org.uk.", "ac.uk.",   "com.au.", "co.jp.",
        "com.br.", "com.fr.", "arpa.", "home.arpa.", "local.", "localhost.", "invalid.", "test.",   "example.",
    };
    for (broad_suffixes) |suffix| {
        if (std.mem.eql(u8, text, suffix)) return .public_suffix;
    }
    if (hasLabelSuffix(text, "local.") or hasLabelSuffix(text, "home.arpa.") or hasLabelSuffix(text, "arpa.")) {
        return .public_suffix;
    }
    if (domain.isBareLabel()) return .bare_label;

    var label_start: usize = 0;
    while (label_start < text.len) {
        var label_end = label_start;
        while (label_end < text.len and text[label_end] != '.') : (label_end += 1) {}
        const label = text[label_start..label_end];
        if (label.len == 0) return .invalid_domain;
        if (label[0] == '-' or label[label.len - 1] == '-') return .invalid_domain;
        label_start = label_end + 1;
    }
    var last_dot: ?usize = null;
    var dot_index: usize = 0;
    while (dot_index + 1 < text.len) : (dot_index += 1) {
        if (text[dot_index] == '.') last_dot = dot_index;
    }
    const last_label = if (last_dot) |index| text[index + 1 .. text.len - 1] else text[0 .. text.len - 1];
    var numeric = last_label.len > 0;
    for (last_label) |c| {
        if (c < '0' or c > '9') {
            numeric = false;
            break;
        }
    }
    if (numeric) return .invalid_domain;
    return null;
}

fn validateRequest(request: Request, limits: config.Limits) ?Reason {
    if (request.request_id == 0) return .invalid_request;
    if (request.window != .current) return .unknown_field;
    if (request.kind.isReadOnly()) {
        if (request.op_id != 0 or request.expected_revision != null or request.deadline_ms != null or
            request.confirmation_token != null or request.persistent or request.duration_ms != null)
        {
            return .unknown_field;
        }
    } else {
        if (request.op_id == 0) return .invalid_operation_id;
        if (request.expected_revision == null) return .missing_revision;
        if (request.confirmation_token) |token| {
            if (token == 0) return .confirmation_invalid;
        }
    }

    switch (request.kind) {
        .status => {
            if (!isGlobalScope(request.scope) or request.domain != null or request.host != null or
                request.metric != null or request.limit != 0 or request.decision_id != 0 or request.pause_id != 0)
            {
                return .unknown_field;
            }
        },
        .summary => {
            if ((request.scope.kind != .global and request.scope.kind != .vlan) or !policy.validateScope(request.scope)) {
                return .invalid_scope;
            }
            if (request.scope.kind == .vlan and request.scope.id > @as(u32, std.math.maxInt(u16))) return .invalid_scope;
            if (request.domain != null or request.host != null or request.metric != null or request.limit != 0 or
                request.decision_id != 0 or request.pause_id != 0)
            {
                return .unknown_field;
            }
        },
        .host_stats => {
            if (!isGlobalScope(request.scope) or request.host == null or request.domain != null or
                request.metric != null or request.limit != 0 or request.decision_id != 0 or request.pause_id != 0)
            {
                return .unknown_field;
            }
        },
        .rankings => {
            if (!isGlobalScope(request.scope) or request.host != null or request.domain != null or
                request.metric == null or request.limit == 0 or @as(usize, request.limit) > max_rankings or
                request.decision_id != 0 or request.pause_id != 0)
            {
                return .invalid_request;
            }
        },
        .recent_history => {
            if (!isGlobalScope(request.scope) or request.host != null or request.domain != null or
                request.metric != null or @as(usize, request.limit) > max_history_response or request.decision_id != 0 or
                request.pause_id != 0)
            {
                return .unknown_field;
            }
        },
        .explain => {
            if (!isGlobalScope(request.scope) or request.host != null or request.domain != null or
                request.metric != null or request.limit != 0 or request.pause_id != 0)
            {
                return .unknown_field;
            }
        },
        .pause => {
            if (!policy.validateScope(request.scope)) return .invalid_scope;
            if (request.persistent) return .unknown_field;
            const duration = request.duration_ms orelse return .invalid_duration;
            if (duration == 0 or duration > limits.max_duration_ms) return .invalid_duration;
            if (request.domain != null or request.host != null or request.metric != null or request.limit != 0 or
                request.decision_id != 0 or request.pause_id != 0)
            {
                return .unknown_field;
            }
        },
        .@"resume" => {
            if (request.duration_ms != null or request.persistent) return .unknown_field;
            if (request.pause_id != 0) {
                if (!isGlobalScope(request.scope)) return .unknown_field;
            } else if (!policy.validateScope(request.scope)) {
                return .invalid_scope;
            }
            if (request.domain != null or request.host != null or request.metric != null or request.limit != 0 or
                request.decision_id != 0)
            {
                return .unknown_field;
            }
        },
        .allow_exact, .deny_exact => {
            if (!policy.validateScope(request.scope)) return .invalid_scope;
            const domain = request.domain orelse return .invalid_domain;
            if (validateExactDomain(domain)) |reason| return reason;
            if (request.persistent and request.duration_ms != null) return .invalid_duration;
            if (!request.persistent and request.duration_ms == null) return .missing_duration;
            if (request.duration_ms) |duration| {
                if (duration == 0 or duration > limits.max_duration_ms) return .invalid_duration;
            }
            if (request.host != null or request.metric != null or request.limit != 0 or
                request.decision_id != 0 or request.pause_id != 0)
            {
                return .unknown_field;
            }
        },
        .remove_rule => {
            if (!policy.validateScope(request.scope)) return .invalid_scope;
            const domain = request.domain orelse return .invalid_domain;
            if (validateExactDomain(domain)) |reason| return reason;
            if (request.persistent or request.duration_ms != null or request.host != null or request.metric != null or
                request.limit != 0 or request.decision_id != 0 or request.pause_id != 0)
            {
                return .unknown_field;
            }
        },
        .flush_cache, .refresh_lists => {
            if (!isGlobalScope(request.scope) or request.domain != null or request.host != null or
                request.metric != null or request.limit != 0 or request.decision_id != 0 or request.pause_id != 0 or
                request.persistent or request.duration_ms != null)
            {
                return .unknown_field;
            }
        },
        else => return .invalid_request,
    }
    return null;
}

fn dispatchValidated(self: *Controller, request: Request, session_id: u64, now_ms: u64) Response {
    if (request.kind == .status) return self.executeStatus(request, session_id, now_ms);
    return switch (request.kind) {
        .summary, .host_stats, .rankings, .recent_history, .explain => self.executeQuery(request, now_ms),
        else => self.executeMutation(request, session_id, now_ms),
    };
}

pub fn handleRequest(controller: *Controller, peer: PeerCredentials, request: Request) Response {
    const now_ms = controller.clock.boottimeMs();
    const permissions = controller.peerPermissions(peer.uid) orelse return controller.fail(request, .unauthorized_uid);
    if (!hasPermission(request.kind, permissions)) return controller.fail(request, .permission_denied);
    if (validateRequest(request, controller.limits)) |reason| return controller.fail(request, reason);

    if (request.kind == .status and request.session_id == 0) {
        const session_id = controller.createSessionForPeer(peer.uid, now_ms) catch |err| return switch (err) {
            error.Unauthorized => controller.fail(request, .unauthorized_uid),
            error.Capacity => controller.fail(request, .capacity_exceeded),
            error.Overflow => controller.fail(request, .policy_overflow),
        };
        return dispatchValidated(controller, request, session_id, now_ms);
    }

    if (request.session_id == 0) return controller.fail(request, .stale_session);
    const session = controller.validatedSession(request.session_id, peer.uid, now_ms) orelse {
        return controller.fail(request, .stale_session);
    };
    if (!hasPermission(request.kind, session.permissions)) return controller.fail(request, .permission_denied);
    return dispatchValidated(controller, request, session.id, now_ms);
}

// ---------------------------------------------------------------------------
// Unix stream framing and SO_PEERCRED transport (Linux)

pub const TransportError = FrameError || error{
    InvalidSocketPath,
    InsecureSocketMode,
    InvalidSocketConfig,
    PathInUse,
    SocketDirFailed,
    SocketFailed,
    SocketBindFailed,
    SocketModeFailed,
    SocketListenFailed,
    SocketAcceptFailed,
    SocketConnectFailed,
    PeerCredentialsFailed,
    PeerDisconnected,
    FrameReadFailed,
    FrameWriteFailed,
};

const Ucred = extern struct {
    pid: i32,
    uid: u32,
    gid: u32,
};

const PathKind = enum { missing, socket, other };

fn pathToZ(path: []const u8, buf: []u8) TransportError![*:0]const u8 {
    if (path.len == 0 or path.len > config.max_socket_path_bytes or path.len >= buf.len) {
        return error.InvalidSocketPath;
    }
    if (path[0] != '/' or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidSocketPath;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return @ptrCast(buf.ptr);
}

fn makeUnixAddr(path: []const u8, out: *linux.sockaddr.un) TransportError!usize {
    if (path.len == 0 or path.len >= out.path.len or path.len > config.max_socket_path_bytes) {
        return error.InvalidSocketPath;
    }
    if (path[0] != '/') return error.InvalidSocketPath;
    out.family = linux.AF.UNIX;
    @memset(&out.path, 0);
    @memcpy(out.path[0..path.len], path);
    return @offsetOf(linux.sockaddr.un, "path") + path.len + 1;
}

fn pathKind(path: []const u8) TransportError!PathKind {
    var zbuf: [config.max_socket_path_bytes + 1]u8 = undefined;
    const z = try pathToZ(path, &zbuf);
    var st: linux.Statx = undefined;
    const mask = linux.STATX{ .TYPE = true };
    const rc = linux.statx(linux.AT.FDCWD, z, linux.AT.SYMLINK_NOFOLLOW, mask, &st);
    return switch (linux.errno(rc)) {
        .SUCCESS => if (linux.S.ISSOCK(st.mode)) .socket else .other,
        .NOENT => .missing,
        else => error.SocketDirFailed,
    };
}

fn unlinkPath(path: []const u8) void {
    var zbuf: [config.max_socket_path_bytes + 1]u8 = undefined;
    const z = pathToZ(path, &zbuf) catch return;
    _ = linux.unlink(z);
}

pub fn getPeerCredentials(fd: linux.fd_t) TransportError!PeerCredentials {
    var cred = Ucred{ .pid = 0, .uid = 0, .gid = 0 };
    var cred_len: linux.socklen_t = @sizeOf(Ucred);
    const rc = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, @ptrCast(&cred), &cred_len);
    if (linux.errno(rc) != .SUCCESS or cred_len != @sizeOf(Ucred)) return error.PeerCredentialsFailed;
    return .{ .pid = cred.pid, .uid = cred.uid, .gid = cred.gid };
}

fn readExact(fd: linux.fd_t, bytes: []u8) TransportError!void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = linux.read(fd, bytes[offset..].ptr, bytes.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.PeerDisconnected;
                offset += rc;
            },
            .INTR => continue,
            else => return error.FrameReadFailed,
        }
    }
}

fn readFrameFd(fd: linux.fd_t, buffer: []u8, max_frame_bytes: usize) TransportError!usize {
    var prefix: [stream_prefix_size]u8 = undefined;
    try readExact(fd, &prefix);
    const length: usize = getU32(&prefix, 0);
    if (length == 0) return error.FrameTooSmall;
    if (length > max_frame_bytes or length > config.max_control_frame_bytes) return error.FrameTooLarge;
    if (length > buffer.len) return error.FrameTooLarge;
    try readExact(fd, buffer[0..length]);
    return length;
}

fn writeAllFd(fd: linux.fd_t, bytes: []const u8) TransportError!void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = linux.write(fd, bytes[offset..].ptr, bytes.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.PeerDisconnected;
                offset += rc;
            },
            .INTR => continue,
            else => return error.FrameWriteFailed,
        }
    }
}

fn writeFrameFd(fd: linux.fd_t, bytes: []const u8, max_frame_bytes: usize) TransportError!void {
    if (bytes.len == 0) return error.FrameTooSmall;
    if (bytes.len > max_frame_bytes or bytes.len > config.max_control_frame_bytes) return error.FrameTooLarge;
    var prefix: [stream_prefix_size]u8 = undefined;
    putU32(&prefix, 0, @intCast(bytes.len));
    try writeAllFd(fd, &prefix);
    try writeAllFd(fd, bytes);
}

pub const UnixServerConfig = struct {
    socket_path: []const u8,
    mode: u32 = 0o600,
    max_frame_bytes: ?usize = null,
};

pub const ServeOutcome = struct {
    accepted: bool = false,
    authorized: bool = false,
    dispatched: bool = false,
    response_written: bool = false,
    peer: ?PeerCredentials = null,
};

pub const UnixServer = struct {
    controller: *Controller,
    fd: linux.fd_t,
    path_buf: [config.max_socket_path_bytes + 1]u8 = @splat(0),
    path_len: u8 = 0,
    max_frame_bytes: usize,

    pub fn init(controller: *Controller, options: UnixServerConfig) TransportError!UnixServer {
        if (options.mode & 0o077 != 0 or (options.mode & 0o600) != 0o600) return error.InsecureSocketMode;
        const max_frame_bytes = options.max_frame_bytes orelse controller.limits.max_frame_bytes;
        if (max_frame_bytes < config.min_control_frame_bytes or max_frame_bytes > config.max_control_frame_bytes) {
            return error.InvalidSocketConfig;
        }
        var self = UnixServer{
            .controller = controller,
            .fd = -1,
            .max_frame_bytes = max_frame_bytes,
        };
        if (options.socket_path.len == 0 or options.socket_path.len > config.max_socket_path_bytes) {
            return error.InvalidSocketPath;
        }
        @memcpy(self.path_buf[0..options.socket_path.len], options.socket_path);
        self.path_len = @intCast(options.socket_path.len);

        switch (try pathKind(options.socket_path)) {
            .other => return error.PathInUse,
            .socket => unlinkPath(options.socket_path),
            .missing => {},
        }
        const socket_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(socket_rc) != .SUCCESS) return error.SocketFailed;
        const fd: linux.fd_t = @intCast(socket_rc);
        errdefer _ = linux.close(fd);
        var bound = false;
        errdefer if (bound) unlinkPath(options.socket_path);

        var addr: linux.sockaddr.un = undefined;
        const addr_len = try makeUnixAddr(options.socket_path, &addr);
        if (linux.errno(linux.bind(fd, @ptrCast(&addr), @intCast(addr_len))) != .SUCCESS) {
            return error.SocketBindFailed;
        }
        bound = true;
        var zbuf: [config.max_socket_path_bytes + 1]u8 = undefined;
        const z = try pathToZ(options.socket_path, &zbuf);
        if (linux.errno(linux.chmod(z, @intCast(options.mode))) != .SUCCESS) return error.SocketModeFailed;
        if (linux.errno(linux.listen(fd, 16)) != .SUCCESS) return error.SocketListenFailed;
        self.fd = fd;
        return self;
    }

    pub fn deinit(self: *UnixServer) void {
        if (self.fd >= 0) {
            _ = linux.close(self.fd);
            self.fd = -1;
        }
        if (self.path_len > 0) {
            unlinkPath(self.path_buf[0..@as(usize, self.path_len)]);
            self.path_len = 0;
        }
    }

    /// Accept one connection, verify real SO_PEERCRED, process at most one
    /// bounded request frame, write its typed response and close the connection.
    /// Malformed, oversized, partial or unauthorized input never dispatches.
    pub fn serveOne(self: *UnixServer) TransportError!ServeOutcome {
        const accept_rc = linux.accept4(self.fd, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(accept_rc) != .SUCCESS) return error.SocketAcceptFailed;
        const fd: linux.fd_t = @intCast(accept_rc);
        defer _ = linux.close(fd);

        const peer = getPeerCredentials(fd) catch {
            return .{ .accepted = true, .authorized = false };
        };
        if (self.controller.peerPermissions(peer.uid) == null) {
            return .{ .accepted = true, .authorized = false, .peer = peer };
        }

        var frame_buffer: [config.max_control_frame_bytes]u8 = undefined;
        const frame_len = readFrameFd(fd, &frame_buffer, self.max_frame_bytes) catch {
            return .{ .accepted = true, .authorized = true, .dispatched = false, .peer = peer };
        };
        const request = decodeRequest(frame_buffer[0..frame_len], self.max_frame_bytes) catch {
            return .{ .accepted = true, .authorized = true, .dispatched = false, .peer = peer };
        };
        const response = handleRequest(self.controller, peer, request);

        var out_buffer: [config.max_control_frame_bytes]u8 = undefined;
        const out_len = encodeResponse(&response, &out_buffer, self.max_frame_bytes) catch {
            return .{ .accepted = true, .authorized = true, .dispatched = true, .response_written = false, .peer = peer };
        };
        writeFrameFd(fd, out_buffer[0..out_len], self.max_frame_bytes) catch {
            return .{ .accepted = true, .authorized = true, .dispatched = true, .response_written = false, .peer = peer };
        };
        return .{ .accepted = true, .authorized = true, .dispatched = true, .response_written = true, .peer = peer };
    }
};

pub const UnixClient = struct {
    fd: linux.fd_t,

    pub fn connect(path: []const u8) TransportError!UnixClient {
        const socket_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(socket_rc) != .SUCCESS) return error.SocketFailed;
        const fd: linux.fd_t = @intCast(socket_rc);
        errdefer _ = linux.close(fd);
        var addr: linux.sockaddr.un = undefined;
        const addr_len = try makeUnixAddr(path, &addr);
        if (linux.errno(linux.connect(fd, @ptrCast(&addr), @intCast(addr_len))) != .SUCCESS) {
            return error.SocketConnectFailed;
        }
        return .{ .fd = fd };
    }

    pub fn close(self: *UnixClient) void {
        if (self.fd >= 0) {
            _ = linux.close(self.fd);
            self.fd = -1;
        }
    }

    pub fn writeRequest(self: *UnixClient, request: Request, max_frame_bytes: usize) TransportError!void {
        var buffer: [config.max_control_frame_bytes]u8 = undefined;
        const length = try encodeRequest(&request, &buffer, max_frame_bytes);
        try writeFrameFd(self.fd, buffer[0..length], max_frame_bytes);
    }

    pub fn readResponse(self: *UnixClient, max_frame_bytes: usize) TransportError!Response {
        var buffer: [config.max_control_frame_bytes]u8 = undefined;
        const length = try readFrameFd(self.fd, &buffer, max_frame_bytes);
        return decodeResponse(buffer[0..length], max_frame_bytes);
    }
};
