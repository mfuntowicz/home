//! Bounded, deterministic DNS cache and in-flight coalescer.
//!
//! This module is pure logic: it performs no I/O, never reads a clock, and has
//! no randomness, threads, or hidden allocations after initialization except
//! the bounded reply copies returned to callers. All time is supplied by the
//! caller as monotonic boottime milliseconds.
//!
//! Cache entries and coalescing keys cover the complete answer-affecting
//! context: canonical name, type, class, view, route generation, policy
//! context, DNS flags, and EDNS options. Unmodeled EDNS options are never
//! cached or coalesced. A policy bypass deadline only caps entry lifetime and
//! invalidates stale contexts; no bypass permission is stored or persisted.

const std = @import("std");

pub const max_name_len: usize = 254;
pub const max_label_len: usize = 63;
pub const max_labels: usize = 127;

pub const hard_max_entries: usize = 16_384;
pub const hard_max_bytes: usize = 64 * 1024 * 1024;
pub const hard_max_reply_bytes: usize = 65_535;
pub const hard_max_cname_names: usize = 32;

pub const hard_max_pending: usize = 4_096;
pub const hard_max_waiters_per_lookup: usize = 256;
pub const hard_max_total_waiters: usize = 65_536;

pub const max_u64: u64 = 0xffff_ffff_ffff_ffff;
pub const max_u32_u64: u64 = 0xffff_ffff;

pub const rcode_noerror: u16 = 0;
pub const rcode_servfail: u16 = 2;
pub const rcode_nxdomain: u16 = 3;
pub const rcode_refused: u16 = 5;

/// Canonical ASCII DNS name with a trailing dot.
///
/// Input is folded to lowercase ASCII. Empty labels, missing trailing dots,
/// labels longer than 63 octets, names longer than the wire maximum, and
/// non-printable or escaped presentation bytes are rejected.
pub const Name = struct {
    len: u16 = 0,
    bytes: [max_name_len]u8 = undefined,

    pub const InitError = error{InvalidName};

    pub fn init(input: []const u8) InitError!Name {
        if (input.len == 0 or input.len > max_name_len) return error.InvalidName;

        var result = Name{};
        const n: usize = input.len;

        if (n == 1 and input[0] == '.') {
            result.len = 1;
            result.bytes[0] = '.';
            return result;
        }
        if (input[n - 1] != '.') return error.InvalidName;

        var label_len: usize = 0;
        var label_count: usize = 0;
        var i: usize = 0;
        while (i < n) : (i += 1) {
            var c: u8 = input[i];
            if (c == '.') {
                if (label_len == 0) return error.InvalidName;
                label_count += 1;
                if (label_count > max_labels) return error.InvalidName;
                label_len = 0;
            } else {
                if (c <= 0x20 or c >= 0x7f) return error.InvalidName;
                if (c == 0x5c) return error.InvalidName; // backslash escapes unsupported
                if (c >= 'A' and c <= 'Z') c = c + 32;
                label_len += 1;
                if (label_len > max_label_len) return error.InvalidName;
            }
            result.bytes[i] = c;
        }
        if (label_len != 0 or label_count == 0) return error.InvalidName;

        result.len = @intCast(n);
        return result;
    }

    pub fn slice(self: *const Name) []const u8 {
        const n: usize = @intCast(self.len);
        return self.bytes[0..n];
    }

    pub fn eql(a: *const Name, b: *const Name) bool {
        if (a.len != b.len) return false;
        return std.mem.eql(u8, a.slice(), b.slice());
    }
};

fn optionalU64Eql(a: ?u64, b: ?u64) bool {
    if (a) |av| {
        if (b) |bv| return av == bv;
        return false;
    }
    return b == null;
}

/// Header flags that can affect the answer returned for a question.
pub const Flags = struct {
    recursion_desired: bool = true,
    checking_disabled: bool = false,
    authentic_data: bool = false,
    opcode: u8 = 0,

    pub fn eql(a: Flags, b: Flags) bool {
        return a.recursion_desired == b.recursion_desired and
            a.checking_disabled == b.checking_disabled and
            a.authentic_data == b.authentic_data and
            a.opcode == b.opcode;
    }
};

/// EDNS options that can affect the answer returned for a question.
///
/// `unmodeled` must be set when the request contains an EDNS option whose
/// answer-affecting semantics are not represented by `option_fingerprint`.
/// Such requests are deliberately neither cached nor coalesced.
pub const Options = struct {
    edns_present: bool = false,
    dnssec_ok: bool = false,
    edns_version: u8 = 0,
    edns_udp_size: u16 = 0,
    option_fingerprint: u64 = 0,
    unmodeled: bool = false,

    pub fn eql(a: Options, b: Options) bool {
        return a.edns_present == b.edns_present and
            a.dnssec_ok == b.dnssec_ok and
            a.edns_version == b.edns_version and
            a.edns_udp_size == b.edns_udp_size and
            a.option_fingerprint == b.option_fingerprint and
            a.unmodeled == b.unmodeled;
    }
};

/// Policy identity for a requester/resolution.
///
/// `scope_id` identifies the effective policy scope (for example an observed
/// device/group/VLAN decision context). `revision` changes on rule/list
/// changes; `pause_generation` changes on pause transitions. If a pause
/// currently applies, `bypass_deadline_ms` must be set to its boottime
/// deadline. The cache only caps entries to this deadline and rejects expired
/// contexts; it never stores or consults a bypass permission. Callers must
/// still apply the current policy on every cache hit and late response.
pub const PolicyContext = struct {
    scope_id: u64 = 0,
    revision: u64 = 0,
    pause_generation: u64 = 0,
    bypass_deadline_ms: ?u64 = null,

    pub fn eql(a: PolicyContext, b: PolicyContext) bool {
        return a.scope_id == b.scope_id and
            a.revision == b.revision and
            a.pause_generation == b.pause_generation and
            optionalU64Eql(a.bypass_deadline_ms, b.bypass_deadline_ms);
    }

    pub fn bypassExpiredAt(self: PolicyContext, now_ms: u64) bool {
        if (self.bypass_deadline_ms) |deadline| return now_ms >= deadline;
        return false;
    }
};

/// Complete cache/coalescing key. Client transaction ID, client transport and
/// client UDP delivery budget are intentionally not part of this key; those
/// remain per-waiter metadata restored by the coalescer.
pub const Key = struct {
    name: Name,
    qtype: u16,
    qclass: u16 = 1,
    view: u32 = 0,
    route_generation: u64 = 0,
    policy: PolicyContext = .{},
    flags: Flags = .{},
    options: Options = .{},

    pub fn eqlExact(a: *const Key, b: *const Key) bool {
        return Name.eql(&a.name, &b.name) and
            a.qtype == b.qtype and
            a.qclass == b.qclass and
            a.view == b.view and
            a.route_generation == b.route_generation and
            PolicyContext.eql(a.policy, b.policy) and
            Flags.eql(a.flags, b.flags) and
            Options.eql(a.options, b.options);
    }

    /// Compare everything except the canonical name and qtype. Used only for
    /// RFC 2308 NXDOMAIN scope matching; class and all answer-affecting context
    /// still have to match exactly.
    pub fn sameContextAndClass(a: *const Key, b: *const Key) bool {
        return a.qclass == b.qclass and
            a.view == b.view and
            a.route_generation == b.route_generation and
            PolicyContext.eql(a.policy, b.policy) and
            Flags.eql(a.flags, b.flags) and
            Options.eql(a.options, b.options);
    }

    pub fn shareable(self: *const Key) bool {
        return !self.options.unmodeled;
    }
};

pub const ReplyFlags = struct {
    truncated: bool = false,
    authoritative: bool = false,
    recursion_available: bool = true,
    authentic_data: bool = false,
    checking_disabled: bool = false,
};

/// RFC 2308 SOA authority data needed for negative caching.
pub const Soa = struct {
    ttl_sec: u32,
    minimum_sec: u32,
};

/// Borrowed, wire-independent response description supplied by the wire layer.
///
/// `payload` is opaque owned-by-caller bytes. For positive answers,
/// `ttl_values_sec` must contain the TTL of every cacheable RR in the reply;
/// the entry lifetime is the minimum. For NXDOMAIN/NODATA, `soa` is required
/// and the RFC 2308 lifetime is `min(SOA TTL, SOA MINIMUM)` further bounded by
/// any supplied RR TTLs and the configured negative cap. `nodata` marks a
/// NOERROR response that has no answer for the query type (for example a CNAME
/// chain ending in NODATA). `cname_chain` lists canonical CNAME targets in
/// order, excluding the original query name; callers must re-check policy for
/// every returned chain name before serving or forwarding it.
pub const ReplySpec = struct {
    payload: []const u8,
    rcode: u16 = rcode_noerror,
    flags: ReplyFlags = .{},
    ttl_values_sec: []const u32 = &.{},
    /// Optional pre-recorded big-endian TTL offsets in `payload` (RR TTL
    /// fields in wire order). Enables zero-decode wire patching on cache hits.
    ttl_offsets: []const u16 = &.{},
    soa: ?Soa = null,
    nodata: bool = false,
    cname_chain: []const []const u8 = &.{},
    failure_ttl_sec: ?u32 = null,
};

pub const ReplyLimits = struct {
    max_reply_bytes: usize = hard_max_reply_bytes,
    max_cname_names: usize = hard_max_cname_names,
};

/// Allocator-owned, immutable reply payload and metadata. Eviction or expiry
/// of a cache entry never invalidates a previously returned clone.
pub const OwnedReply = struct {
    allocator: std.mem.Allocator,
    payload: []u8,
    cname_chain: []Name,
    ttl_offsets: []u16 = &.{},
    rcode: u16,
    flags: ReplyFlags,

    pub const FromSpecError = error{
        InvalidName,
        ReplyTooLarge,
        TooManyCnames,
        OutOfMemory,
    };

    pub fn fromSpec(
        allocator: std.mem.Allocator,
        spec: ReplySpec,
        limits: ReplyLimits,
    ) FromSpecError!OwnedReply {
        if (spec.payload.len > limits.max_reply_bytes) return error.ReplyTooLarge;
        if (spec.cname_chain.len > limits.max_cname_names) return error.TooManyCnames;

        const payload = try allocator.alloc(u8, spec.payload.len);
        errdefer allocator.free(payload);
        if (spec.payload.len > 0) @memcpy(payload, spec.payload);

        const chain = try allocator.alloc(Name, spec.cname_chain.len);
        errdefer allocator.free(chain);
        var i: usize = 0;
        while (i < spec.cname_chain.len) : (i += 1) {
            chain[i] = try Name.init(spec.cname_chain[i]);
        }

        var offsets: []u16 = &.{};
        if (spec.ttl_offsets.len > 0) {
            offsets = try allocator.alloc(u16, spec.ttl_offsets.len);
            errdefer allocator.free(offsets);
            @memcpy(offsets, spec.ttl_offsets);
        }

        return .{
            .allocator = allocator,
            .payload = payload,
            .cname_chain = chain,
            .ttl_offsets = offsets,
            .rcode = spec.rcode,
            .flags = spec.flags,
        };
    }

    pub fn clone(self: *const OwnedReply) error{OutOfMemory}!OwnedReply {
        const payload = try self.allocator.alloc(u8, self.payload.len);
        errdefer self.allocator.free(payload);
        if (self.payload.len > 0) @memcpy(payload, self.payload);

        const chain = try self.allocator.alloc(Name, self.cname_chain.len);
        errdefer self.allocator.free(chain);
        var i: usize = 0;
        while (i < self.cname_chain.len) : (i += 1) {
            chain[i] = self.cname_chain[i];
        }

        var offsets: []u16 = &.{};
        if (self.ttl_offsets.len > 0) {
            offsets = try self.allocator.alloc(u16, self.ttl_offsets.len);
            errdefer self.allocator.free(offsets);
            @memcpy(offsets, self.ttl_offsets);
        }

        return .{
            .allocator = self.allocator,
            .payload = payload,
            .cname_chain = chain,
            .ttl_offsets = offsets,
            .rcode = self.rcode,
            .flags = self.flags,
        };
    }

    pub fn deinit(self: *OwnedReply) void {
        const payload = self.payload;
        const chain = self.cname_chain;
        const offsets = self.ttl_offsets;
        self.payload = payload[0..0];
        self.cname_chain = chain[0..0];
        self.ttl_offsets = offsets[0..0];
        self.allocator.free(payload);
        self.allocator.free(chain);
        if (offsets.len > 0) self.allocator.free(offsets);
    }

    pub fn payloadSlice(self: *const OwnedReply) []const u8 {
        return self.payload;
    }

    pub fn cnameChain(self: *const OwnedReply) []const Name {
        return self.cname_chain;
    }
};

pub const EntryKind = enum {
    positive,
    negative_nxdomain,
    negative_nodata,
    failure,
};

const NegativeScope = enum {
    exact,
    subtree,
};

pub const CachedReply = struct {
    reply: OwnedReply,
    kind: EntryKind,
    matched_name: Name,
    initial_ttl_sec: u32,
    remaining_ttl_sec: u32,
    elapsed_sec: u64,
    prefetch_due: bool = false,

    pub fn deinit(self: *CachedReply) void {
        self.reply.deinit();
    }
};

/// Borrowed cache-hit view for the hot server path. Valid only until the next
/// cache mutation; callers must copy/consume it before re-entering the service.
pub const CachedView = struct {
    payload: []const u8,
    cname_chain: []const Name,
    ttl_offsets: []const u16,
    kind: EntryKind,
    matched_name: Name,
    initial_ttl_sec: u32,
    remaining_ttl_sec: u32,
    elapsed_sec: u64,
    prefetch_due: bool = false,
    rcode: u16,
    flags: ReplyFlags,
};

pub const CacheConfig = struct {
    max_entries: usize = 512,
    max_bytes: usize = 4 * 1024 * 1024,
    max_reply_bytes: usize = hard_max_reply_bytes,
    max_failure_entries: usize = 64,
    max_cname_names: usize = 8,
    max_positive_ttl_sec: u32 = 7 * 24 * 60 * 60,
    max_negative_ttl_sec: u32 = 3_600,
    max_failure_ttl_sec: u32 = 5,
    default_failure_ttl_sec: u32 = 5,
    /// Fire a background refresh when a hit has less than this percent of
    /// its original TTL remaining. 0 disables TTL-threshold prefetching.
    prefetch_percent: u8 = 10,
};

pub const PutResult = enum {
    inserted,
    replaced,
    skipped_zero_ttl,
    skipped_truncated,
    skipped_missing_soa,
    skipped_uncacheable_rcode,
    skipped_unmodeled_options,
    skipped_policy_expired,
    skipped_failure_limit,
    skipped_uncacheable_scope,
};

pub const PutError = error{
    InvalidName,
    ReplyTooLarge,
    TooManyCnames,
    TimeOverflow,
    CacheFull,
    OutOfMemory,
};

const Classification = union(enum) {
    cacheable: Cacheable,
    skipped_zero_ttl,
    skipped_missing_soa,
    skipped_uncacheable_rcode,
    skipped_failure_limit,
};

const Cacheable = struct {
    kind: EntryKind,
    scope: NegativeScope,
    ttl_sec: u32,
};

const Entry = struct {
    occupied: bool = false,
    hash: u64 = 0,
    key: Key = undefined,
    kind: EntryKind = .positive,
    negative_scope: NegativeScope = .exact,
    reply: OwnedReply = undefined,
    inserted_at_ms: u64 = 0,
    expires_at_ms: u64 = 0,
    initial_ttl_sec: u32 = 0,
    stored_seq: u64 = 0,
    last_used_seq: u64 = 0,
    byte_cost: usize = 0,
};

const empty_slot: u32 = std.math.maxInt(u32);

const Slot = struct {
    hash: u64 = 0,
    index: u32 = empty_slot,
};

fn hashBytes(seed: u64, bytes: []const u8) u64 {
    var h = seed;
    for (bytes) |byte| {
        h ^= @as(u64, byte);
        h *%= 1099511628211;
    }
    return h;
}

fn hashInt(comptime T: type, seed: u64, value: T) u64 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, value, .little);
    return hashBytes(seed, &bytes);
}

fn keyHash(key: *const Key) u64 {
    var h: u64 = 1469598103934665603;
    h = hashBytes(h, key.name.slice());
    h = hashInt(u16, h, key.qtype);
    h = hashInt(u16, h, key.qclass);
    h = hashInt(u32, h, key.view);
    h = hashInt(u64, h, key.route_generation);
    h = hashInt(u64, h, key.policy.scope_id);
    h = hashInt(u64, h, key.policy.revision);
    h = hashInt(u64, h, key.policy.pause_generation);
    h = hashInt(u8, h, @intFromBool(key.policy.bypass_deadline_ms != null));
    if (key.policy.bypass_deadline_ms) |deadline| h = hashInt(u64, h, deadline);
    h = hashInt(u8, h, @intFromBool(key.flags.recursion_desired));
    h = hashInt(u8, h, @intFromBool(key.flags.checking_disabled));
    h = hashInt(u8, h, @intFromBool(key.flags.authentic_data));
    h = hashInt(u8, h, key.flags.opcode);
    h = hashInt(u8, h, @intFromBool(key.options.edns_present));
    h = hashInt(u8, h, @intFromBool(key.options.dnssec_ok));
    h = hashInt(u8, h, key.options.edns_version);
    h = hashInt(u16, h, key.options.edns_udp_size);
    h = hashInt(u64, h, key.options.option_fingerprint);
    h = hashInt(u8, h, @intFromBool(key.options.unmodeled));
    return h;
}

/// Bounded deterministic cache. The caller serializes access.
pub const Cache = struct {
    allocator: std.mem.Allocator,
    config: CacheConfig,
    entries: []Entry,
    slots: []Slot,
    slot_mask: usize,
    entry_count: usize = 0,
    failure_count: usize = 0,
    negative_subtree_count: usize = 0,
    used_bytes: usize = 0,
    sequence: u64 = 0,

    pub const InitError = error{InvalidConfig, OutOfMemory};
    pub const LookupError = error{OutOfMemory};

    pub fn init(allocator: std.mem.Allocator, config: CacheConfig) InitError!Cache {
        if (config.max_entries == 0 or config.max_entries > hard_max_entries) return error.InvalidConfig;
        if (config.max_bytes == 0 or config.max_bytes > hard_max_bytes) return error.InvalidConfig;
        if (config.max_reply_bytes > hard_max_reply_bytes) return error.InvalidConfig;
        if (config.max_reply_bytes > config.max_bytes) return error.InvalidConfig;
        if (config.max_cname_names > hard_max_cname_names) return error.InvalidConfig;
        if (config.prefetch_percent > 100) return error.InvalidConfig;

        // The default failure budget must also work for deliberately small
        // caches. Clamp it to the hard entry bound rather than allowing a
        // failure budget that can never be represented safely.
        var effective_config = config;
        if (effective_config.max_failure_entries > effective_config.max_entries) {
            effective_config.max_failure_entries = effective_config.max_entries;
        }

        const entries = try allocator.alloc(Entry, effective_config.max_entries);
        errdefer allocator.free(entries);
        var i: usize = 0;
        while (i < entries.len) : (i += 1) {
            entries[i] = .{};
        }
        var table_len: usize = 2;
        while (table_len < effective_config.max_entries * 2) table_len <<= 1;
        const slots = try allocator.alloc(Slot, table_len);
        @memset(slots, Slot{});
        return .{
            .allocator = allocator,
            .config = effective_config,
            .entries = entries,
            .slots = slots,
            .slot_mask = table_len - 1,
        };
    }

    pub fn deinit(self: *Cache) void {
        self.clear();
        const entries = self.entries;
        const slots = self.slots;
        self.entries = entries[0..0];
        self.slots = slots[0..0];
        self.allocator.free(slots);
        self.allocator.free(entries);
    }

    pub fn entryCount(self: *const Cache) usize {
        return self.entry_count;
    }

    pub fn failureCount(self: *const Cache) usize {
        return self.failure_count;
    }

    pub fn usedBytes(self: *const Cache) usize {
        return self.used_bytes;
    }

    pub fn clear(self: *Cache) void {
        for (self.entries) |*entry| {
            if (entry.occupied) entry.reply.deinit();
            entry.* = .{};
        }
        @memset(self.slots, Slot{});
        self.entry_count = 0;
        self.failure_count = 0;
        self.negative_subtree_count = 0;
        self.used_bytes = 0;
    }

    pub fn purgeExpired(self: *Cache, now_ms: u64) usize {
        var removed: usize = 0;
        var i: usize = 0;
        while (i < self.entries.len) : (i += 1) {
            const entry = &self.entries[i];
            if (entry.occupied and entry.expires_at_ms <= now_ms) {
                self.removeEntry(i);
                removed += 1;
            }
        }
        return removed;
    }

    pub fn put(self: *Cache, key: *const Key, spec: ReplySpec, now_ms: u64) PutError!PutResult {
        if (!key.shareable()) return .skipped_unmodeled_options;
        if (key.policy.bypassExpiredAt(now_ms)) return .skipped_policy_expired;
        if (spec.flags.truncated) return .skipped_truncated;
        if (spec.payload.len > self.config.max_reply_bytes) return error.ReplyTooLarge;
        if (spec.cname_chain.len > self.config.max_cname_names) return error.TooManyCnames;

        const cls: Cacheable = switch (self.classify(spec)) {
            .cacheable => |cacheable| cacheable,
            .skipped_zero_ttl => return .skipped_zero_ttl,
            .skipped_missing_soa => return .skipped_missing_soa,
            .skipped_uncacheable_rcode => return .skipped_uncacheable_rcode,
            .skipped_failure_limit => return .skipped_failure_limit,
        };

        if (cls.kind == .negative_nxdomain and cls.scope == .subtree and key.name.slice().len == 1) {
            return .skipped_uncacheable_scope;
        }

        const ttl_ms: u64 = @as(u64, cls.ttl_sec) * 1000;
        if (ttl_ms > max_u64 - now_ms) return error.TimeOverflow;
        var expires_at_ms: u64 = now_ms + ttl_ms;
        if (key.policy.bypass_deadline_ms) |deadline| {
            if (deadline <= now_ms) return .skipped_policy_expired;
            if (deadline < expires_at_ms) expires_at_ms = deadline;
        }
        if (expires_at_ms <= now_ms) return .skipped_zero_ttl;

        var maybe_reply: ?OwnedReply = try OwnedReply.fromSpec(self.allocator, spec, .{
            .max_reply_bytes = self.config.max_reply_bytes,
            .max_cname_names = self.config.max_cname_names,
        });
        defer if (maybe_reply) |*reply| reply.deinit();

        const chain_cost = maybe_reply.?.cname_chain.len * @sizeOf(Name);
        if (chain_cost > self.config.max_bytes) return error.ReplyTooLarge;
        const payload_len = maybe_reply.?.payload.len;
        const offsets_cost = maybe_reply.?.ttl_offsets.len * @sizeOf(u16);
        if (offsets_cost > self.config.max_bytes - chain_cost) return error.ReplyTooLarge;
        if (payload_len > self.config.max_bytes - chain_cost - offsets_cost) return error.ReplyTooLarge;
        const byte_cost = chain_cost + payload_len + offsets_cost;

        var replaced = false;
        if (self.findExactOccupied(key, keyHash(key))) |idx| {
            self.removeEntry(idx);
            replaced = true;
        }

        if (cls.kind == .failure) {
            while (self.failure_count >= self.config.max_failure_entries) {
                if (!self.evictOne(true, now_ms)) return .skipped_failure_limit;
            }
        }

        while (self.entry_count >= self.config.max_entries or
            self.used_bytes > self.config.max_bytes - byte_cost)
        {
            if (!self.evictOne(false, now_ms)) return error.CacheFull;
        }

        const slot = self.findFreeSlot() orelse return error.CacheFull;
        const seq = self.bumpSeq();
        const hash = keyHash(key);
        const entry = &self.entries[slot];
        entry.occupied = true;
        entry.hash = hash;
        entry.key = key.*;
        entry.kind = cls.kind;
        entry.negative_scope = cls.scope;
        entry.reply = maybe_reply.?;
        maybe_reply = null;
        entry.inserted_at_ms = now_ms;
        entry.expires_at_ms = expires_at_ms;
        entry.initial_ttl_sec = cls.ttl_sec;
        entry.stored_seq = seq;
        entry.last_used_seq = seq;
        entry.byte_cost = byte_cost;
        self.insertSlot(hash, slot);

        self.entry_count += 1;
        if (cls.kind == .failure) self.failure_count += 1;
        if (cls.kind == .negative_nxdomain and cls.scope == .subtree) self.negative_subtree_count += 1;
        self.used_bytes += byte_cost;
        return if (replaced) .replaced else .inserted;
    }

    fn findLookupIndex(self: *Cache, key: *const Key, now_ms: u64) ?usize {
        if (!key.shareable()) return null;
        if (key.policy.bypassExpiredAt(now_ms)) return null;

        const hash = keyHash(key);
        var probe = hash & self.slot_mask;
        while (true) {
            const slot = self.slots[probe];
            if (slot.index == empty_slot) break;
            if (slot.hash == hash) {
                const idx: usize = slot.index;
                const entry = &self.entries[idx];
                if (entry.occupied and Key.eqlExact(&entry.key, key)) {
                    if (now_ms < entry.expires_at_ms) return idx;
                    // Lazy expiry: never scan the whole table from put().
                    self.removeEntry(idx);
                    break;
                }
            }
            probe = (probe + 1) & self.slot_mask;
        }

        if (self.negative_subtree_count != 0) {
            var best_idx: ?usize = null;
            var best_name_len: usize = 0;
            var best_stored_seq: u64 = 0;
            var i: usize = 0;
            while (i < self.entries.len) : (i += 1) {
                const entry = &self.entries[i];
                if (!entry.occupied) continue;
                if (entry.kind != .negative_nxdomain or entry.negative_scope != .subtree) continue;
                if (now_ms >= entry.expires_at_ms) continue;
                if (!Key.sameContextAndClass(&entry.key, key)) continue;
                const cached_name = entry.key.name.slice();
                if (!isSubdomainOrEqual(key.name.slice(), cached_name)) continue;
                const name_len = cached_name.len;
                if (best_idx == null or name_len > best_name_len or
                    (name_len == best_name_len and entry.stored_seq > best_stored_seq))
                {
                    best_idx = i;
                    best_name_len = name_len;
                    best_stored_seq = entry.stored_seq;
                }
            }
            return best_idx;
        }
        return null;
    }

    pub fn lookupView(self: *Cache, key: *const Key, now_ms: u64) LookupError!?CachedView {
        const idx = self.findLookupIndex(key, now_ms) orelse return null;
        const entry = &self.entries[idx];
        const seq = self.bumpSeq();
        entry.last_used_seq = seq;
        return .{
            .payload = entry.reply.payloadSlice(),
            .cname_chain = entry.reply.cnameChain(),
            .ttl_offsets = entry.reply.ttl_offsets,
            .kind = entry.kind,
            .matched_name = entry.key.name,
            .initial_ttl_sec = entry.initial_ttl_sec,
            .remaining_ttl_sec = remainingTtlSec(entry.expires_at_ms, now_ms),
            .elapsed_sec = if (now_ms >= entry.inserted_at_ms) (now_ms - entry.inserted_at_ms) / 1000 else 0,
            .prefetch_due = self.prefetchDue(entry, now_ms),
            .rcode = entry.reply.rcode,
            .flags = entry.reply.flags,
        };
    }

    pub fn lookup(self: *Cache, key: *const Key, now_ms: u64) LookupError!?CachedReply {
        const idx = self.findLookupIndex(key, now_ms) orelse return null;
        const entry = &self.entries[idx];
        entry.last_used_seq = self.bumpSeq();
        var reply = try entry.reply.clone();
        errdefer reply.deinit();
        return CachedReply{
            .reply = reply,
            .kind = entry.kind,
            .matched_name = entry.key.name,
            .initial_ttl_sec = entry.initial_ttl_sec,
            .remaining_ttl_sec = remainingTtlSec(entry.expires_at_ms, now_ms),
            .elapsed_sec = if (now_ms >= entry.inserted_at_ms) (now_ms - entry.inserted_at_ms) / 1000 else 0,
            .prefetch_due = self.prefetchDue(entry, now_ms),
        };
    }

    fn prefetchDue(self: *const Cache, entry: *const Entry, now_ms: u64) bool {
        if (entry.kind == .failure or self.config.prefetch_percent == 0) return false;
        if (now_ms >= entry.expires_at_ms) return false;
        const remaining_ms = entry.expires_at_ms - now_ms;
        const initial_ms = @as(u64, entry.initial_ttl_sec) * 1000;
        return remaining_ms * 100 < initial_ms * @as(u64, self.config.prefetch_percent);
    }

    fn classify(self: *const Cache, spec: ReplySpec) Classification {
        if (spec.rcode == rcode_servfail or spec.rcode == rcode_refused) {
            if (self.config.max_failure_entries == 0) return .skipped_failure_limit;
            const requested = spec.failure_ttl_sec orelse self.config.default_failure_ttl_sec;
            const ttl = minU32(requested, self.config.max_failure_ttl_sec);
            if (ttl == 0) return .skipped_zero_ttl;
            return .{ .cacheable = .{
                .kind = .failure,
                .scope = .exact,
                .ttl_sec = ttl,
            } };
        }

        if (spec.rcode == rcode_noerror) {
            const is_nodata = spec.nodata or spec.ttl_values_sec.len == 0;
            if (!is_nodata) {
                var ttl = capByValues(self.config.max_positive_ttl_sec, spec.ttl_values_sec);
                if (spec.soa) |soa| ttl = minU32(ttl, soa.ttl_sec);
                if (ttl == 0) return .skipped_zero_ttl;
                return .{ .cacheable = .{
                    .kind = .positive,
                    .scope = .exact,
                    .ttl_sec = ttl,
                } };
            }
            const soa = spec.soa orelse return .skipped_missing_soa;
            var ttl = minU32(self.config.max_negative_ttl_sec, minU32(soa.ttl_sec, soa.minimum_sec));
            ttl = capByValues(ttl, spec.ttl_values_sec);
            if (ttl == 0) return .skipped_zero_ttl;
            return .{ .cacheable = .{
                .kind = .negative_nodata,
                .scope = .exact,
                .ttl_sec = ttl,
            } };
        }

        if (spec.rcode == rcode_nxdomain) {
            const soa = spec.soa orelse return .skipped_missing_soa;
            var ttl = minU32(self.config.max_negative_ttl_sec, minU32(soa.ttl_sec, soa.minimum_sec));
            ttl = capByValues(ttl, spec.ttl_values_sec);
            if (ttl == 0) return .skipped_zero_ttl;
            const scope: NegativeScope = if (spec.cname_chain.len > 0) .exact else .subtree;
            return .{ .cacheable = .{
                .kind = .negative_nxdomain,
                .scope = scope,
                .ttl_sec = ttl,
            } };
        }

        return .skipped_uncacheable_rcode;
    }

    fn insertSlot(self: *Cache, hash: u64, idx: usize) void {
        var pos = hash & self.slot_mask;
        while (self.slots[pos].index != empty_slot) {
            pos = (pos + 1) & self.slot_mask;
        }
        self.slots[pos] = .{ .hash = hash, .index = @intCast(idx) };
    }

    fn deleteSlot(self: *Cache, hash: u64, idx: usize) void {
        var pos = hash & self.slot_mask;
        while (self.slots[pos].index != empty_slot) {
            if (self.slots[pos].hash == hash and self.slots[pos].index == idx) break;
            pos = (pos + 1) & self.slot_mask;
        }
        if (self.slots[pos].index == empty_slot) return;

        // Backward-shift deletion keeps linear-probing clusters compact without
        // tombstones or periodic table rebuilds.
        var hole = pos;
        var next = (hole + 1) & self.slot_mask;
        while (self.slots[next].index != empty_slot) {
            const home = self.slots[next].hash & self.slot_mask;
            const next_distance = (next -% home) & self.slot_mask;
            const hole_distance = (hole -% home) & self.slot_mask;
            if (next_distance > hole_distance) {
                self.slots[hole] = self.slots[next];
                hole = next;
            }
            next = (next + 1) & self.slot_mask;
        }
        self.slots[hole] = .{};
    }

    fn removeEntry(self: *Cache, idx: usize) void {
        const entry = &self.entries[idx];
        if (!entry.occupied) return;
        const hash = entry.hash;
        const is_failure = entry.kind == .failure;
        const is_subtree = entry.kind == .negative_nxdomain and entry.negative_scope == .subtree;
        entry.reply.deinit();
        self.deleteSlot(hash, idx);
        if (is_failure and self.failure_count > 0) self.failure_count -= 1;
        if (is_subtree and self.negative_subtree_count > 0) self.negative_subtree_count -= 1;
        if (self.entry_count > 0) self.entry_count -= 1;
        if (entry.byte_cost <= self.used_bytes) {
            self.used_bytes -= entry.byte_cost;
        } else {
            self.used_bytes = 0;
        }
        entry.* = .{};
    }

    fn findExactOccupied(self: *const Cache, key: *const Key, hash: u64) ?usize {
        var pos = hash & self.slot_mask;
        while (self.slots[pos].index != empty_slot) {
            if (self.slots[pos].hash == hash) {
                const idx: usize = self.slots[pos].index;
                if (self.entries[idx].occupied and Key.eqlExact(&self.entries[idx].key, key)) return idx;
            }
            pos = (pos + 1) & self.slot_mask;
        }
        return null;
    }

    fn findFreeSlot(self: *const Cache) ?usize {
        var i: usize = 0;
        while (i < self.entries.len) : (i += 1) {
            if (!self.entries[i].occupied) return i;
        }
        return null;
    }

    fn evictOne(self: *Cache, only_failure: bool, now_ms: u64) bool {
        // Lazy expiration: reclaim an expired entry first, but only scan on
        // cache pressure rather than on every put or periodic timer tick.
        var i: usize = 0;
        while (i < self.entries.len) : (i += 1) {
            const entry = &self.entries[i];
            if (!entry.occupied or entry.expires_at_ms > now_ms) continue;
            if (only_failure and entry.kind != .failure) continue;
            self.removeEntry(i);
            return true;
        }

        var best_idx: ?usize = null;
        i = 0;
        while (i < self.entries.len) : (i += 1) {
            const entry = &self.entries[i];
            if (!entry.occupied) continue;
            if (only_failure and entry.kind != .failure) continue;
            if (best_idx) |current_best| {
                const best = &self.entries[current_best];
                const older_use = entry.last_used_seq < best.last_used_seq;
                const same_use = entry.last_used_seq == best.last_used_seq;
                const older_store = entry.stored_seq < best.stored_seq;
                if (older_use or (same_use and older_store)) best_idx = i;
            } else {
                best_idx = i;
            }
        }
        const idx = best_idx orelse return false;
        self.removeEntry(idx);
        return true;
    }

    fn bumpSeq(self: *Cache) u64 {
        if (self.sequence == max_u64) {
            self.sequence = 1;
        } else {
            self.sequence += 1;
        }
        return self.sequence;
    }
};

fn minU32(a: u32, b: u32) u32 {
    return if (a < b) a else b;
}

fn capByValues(initial: u32, values: []const u32) u32 {
    var ttl = initial;
    for (values) |value| {
        ttl = minU32(ttl, value);
    }
    return ttl;
}

fn remainingTtlSec(expires_at_ms: u64, now_ms: u64) u32 {
    if (expires_at_ms <= now_ms) return 0;
    const remaining_ms = expires_at_ms - now_ms;
    const secs: u64 = (remaining_ms - 1) / 1000 + 1;
    if (secs > max_u32_u64) return @intCast(max_u32_u64);
    return @as(u32, @intCast(secs));
}

fn isSubdomainOrEqual(query: []const u8, cached: []const u8) bool {
    if (std.mem.eql(u8, query, cached)) return true;
    if (cached.len <= 1) return false; // root is not a wildcard ancestor
    if (query.len <= cached.len) return false;
    const start = query.len - cached.len;
    if (query[start - 1] != '.') return false;
    return std.mem.eql(u8, query[start..], cached);
}

pub const Transport = enum {
    udp,
    tcp,
};

/// Per-client metadata preserved across coalescing. The reply renderer uses
/// these values to restore each client's transaction ID, transport framing and
/// UDP payload budget.
pub const ClientMeta = struct {
    id: u16,
    transport: Transport = .udp,
    udp_budget: u16 = 512,

    pub fn eql(a: ClientMeta, b: ClientMeta) bool {
        return a.id == b.id and a.transport == b.transport and a.udp_budget == b.udp_budget;
    }
};

pub const LookupId = u64;
pub const TicketId = u64;

pub const FailureCode = enum {
    timeout,
    upstream_unreachable,
    servfail,
    refused,
    no_route,
    loop_detected,
    policy_denied,
    cancelled,
    upstream_error,
};

pub const UpstreamOutcome = union(enum) {
    reply: ReplySpec,
    failure: FailureCode,
};

pub const LookupHandle = struct {
    lookup_id: LookupId,
    ticket: TicketId,
};

pub const JoinOrigin = enum {
    client,
    upstream_loop,
};

pub const JoinRequest = struct {
    key: *const Key,
    client: ClientMeta,
    now_ms: u64,
    origin: JoinOrigin = .client,
    /// When this lookup is part of resolving another in-flight lookup, set
    /// that lookup's ID. The coalescer uses the parent chain to reject joins
    /// that would create a self-wait or cycle.
    caused_by_lookup: ?LookupId = null,
};

pub const JoinResult = union(enum) {
    leader: LookupHandle,
    follower: LookupHandle,
};

pub const JoinError = error{
    UnshareableOptions,
    PolicyContextExpired,
    SelfWait,
    TooManyPending,
    TooManyWaiters,
};

pub const CancelResult = union(enum) {
    not_found,
    waiter_removed,
    leader_promoted: LookupHandle,
    lookup_removed,
};

pub const Delivery = struct {
    ticket: TicketId,
    client: ClientMeta,
};

/// Owned completion result for all waiters of one shared lookup.
pub const CompletionReport = struct {
    allocator: std.mem.Allocator,
    lookup_id: LookupId,
    key: Key,
    reply: ?OwnedReply,
    failure: ?FailureCode,
    deliveries: []Delivery,

    pub fn deinit(self: *CompletionReport) void {
        if (self.reply) |*reply| reply.deinit();
        self.reply = null;
        const deliveries = self.deliveries;
        self.deliveries = deliveries[0..0];
        self.allocator.free(deliveries);
    }
};

pub const CoalescerConfig = struct {
    max_pending: usize = 64,
    max_waiters_per_lookup: usize = 8,
};

const Waiter = struct {
    ticket: TicketId = 0,
    client: ClientMeta = undefined,
};

const Pending = struct {
    active: bool = false,
    id: LookupId = 0,
    key: Key = undefined,
    parent_lookup: ?LookupId = null,
    leader_ticket: TicketId = 0,
    waiters: []Waiter = undefined,
    waiter_count: usize = 0,
};

/// Bounded in-flight coalescer. All storage is allocated at initialization;
/// joining and cancellation perform no allocation. Completion allocates only
/// the owned reply copy and bounded delivery list, and leaves pending state
/// untouched if validation or allocation fails. The caller serializes access.
pub const Coalescer = struct {
    allocator: std.mem.Allocator,
    config: CoalescerConfig,
    pending: []Pending,
    waiter_storage: []Waiter,
    next_lookup_id: LookupId = 0,
    next_ticket_id: TicketId = 0,

    pub const InitError = error{InvalidConfig, OutOfMemory};
    pub const CompleteError = error{
        UnknownLookup,
        TruncatedReply,
        PolicyContextExpired,
        InvalidName,
        ReplyTooLarge,
        TooManyCnames,
        OutOfMemory,
    };

    pub fn init(allocator: std.mem.Allocator, config: CoalescerConfig) InitError!Coalescer {
        if (config.max_pending == 0 or config.max_pending > hard_max_pending) return error.InvalidConfig;
        if (config.max_waiters_per_lookup == 0 or
            config.max_waiters_per_lookup > hard_max_waiters_per_lookup)
        {
            return error.InvalidConfig;
        }
        if (config.max_pending > hard_max_total_waiters / config.max_waiters_per_lookup) {
            return error.InvalidConfig;
        }
        const total_waiters = config.max_pending * config.max_waiters_per_lookup;

        const pending = try allocator.alloc(Pending, config.max_pending);
        errdefer allocator.free(pending);
        const waiter_storage = try allocator.alloc(Waiter, total_waiters);
        errdefer allocator.free(waiter_storage);

        var i: usize = 0;
        while (i < pending.len) : (i += 1) {
            const start = i * config.max_waiters_per_lookup;
            pending[i] = .{
                .waiters = waiter_storage[start .. start + config.max_waiters_per_lookup],
            };
        }

        return .{
            .allocator = allocator,
            .config = config,
            .pending = pending,
            .waiter_storage = waiter_storage,
        };
    }

    pub fn deinit(self: *Coalescer) void {
        const pending = self.pending;
        const waiter_storage = self.waiter_storage;
        self.pending = pending[0..0];
        self.waiter_storage = waiter_storage[0..0];
        self.allocator.free(waiter_storage);
        self.allocator.free(pending);
    }

    pub fn pendingCount(self: *const Coalescer) usize {
        var count: usize = 0;
        for (self.pending) |entry| {
            if (entry.active) count += 1;
        }
        return count;
    }

    pub fn waiterCount(self: *const Coalescer, lookup_id: LookupId) ?usize {
        const idx = self.findActiveIndexById(lookup_id) orelse return null;
        return self.pending[idx].waiter_count;
    }

    pub fn isPending(self: *const Coalescer, lookup_id: LookupId) bool {
        return self.findActiveIndexById(lookup_id) != null;
    }

    pub fn join(self: *Coalescer, req: JoinRequest) JoinError!JoinResult {
        if (!req.key.shareable()) return error.UnshareableOptions;
        if (req.key.policy.bypassExpiredAt(req.now_ms)) return error.PolicyContextExpired;
        if (req.origin == .upstream_loop) return error.SelfWait;

        if (self.findActiveIndexByKey(req.key)) |idx| {
            const pending = &self.pending[idx];
            if (req.caused_by_lookup) |caused_by| {
                if (self.isAncestorOrSelf(pending.id, caused_by) or
                    self.isAncestorOrSelf(caused_by, pending.id))
                {
                    return error.SelfWait;
                }
            }
            if (pending.waiter_count >= pending.waiters.len) return error.TooManyWaiters;
            const ticket = self.bumpTicket();
            pending.waiters[pending.waiter_count] = .{
                .ticket = ticket,
                .client = req.client,
            };
            pending.waiter_count += 1;
            return .{ .follower = .{
                .lookup_id = pending.id,
                .ticket = ticket,
            } };
        }

        var free_slot: ?usize = null;
        var i: usize = 0;
        while (i < self.pending.len) : (i += 1) {
            if (!self.pending[i].active) {
                free_slot = i;
                break;
            }
        }
        const idx = free_slot orelse return error.TooManyPending;
        const lookup_id = self.bumpLookup();
        const ticket = self.bumpTicket();
        const pending = &self.pending[idx];
        pending.active = true;
        pending.id = lookup_id;
        pending.key = req.key.*;
        pending.parent_lookup = req.caused_by_lookup;
        pending.leader_ticket = ticket;
        pending.waiter_count = 1;
        pending.waiters[0] = .{
            .ticket = ticket,
            .client = req.client,
        };
        return .{ .leader = .{
            .lookup_id = lookup_id,
            .ticket = ticket,
        } };
    }

    pub fn cancel(self: *Coalescer, handle: LookupHandle) CancelResult {
        const idx = self.findActiveIndexById(handle.lookup_id) orelse return .not_found;
        const pending = &self.pending[idx];

        var waiter_idx: ?usize = null;
        var i: usize = 0;
        while (i < pending.waiter_count) : (i += 1) {
            if (pending.waiters[i].ticket == handle.ticket) {
                waiter_idx = i;
                break;
            }
        }
        const remove_idx = waiter_idx orelse return .not_found;
        const was_leader = pending.leader_ticket == handle.ticket;

        var j: usize = remove_idx;
        while (j + 1 < pending.waiter_count) : (j += 1) {
            pending.waiters[j] = pending.waiters[j + 1];
        }
        pending.waiter_count -= 1;

        if (pending.waiter_count == 0) {
            pending.active = false;
            pending.leader_ticket = 0;
            pending.parent_lookup = null;
            return .lookup_removed;
        }
        if (!was_leader) return .waiter_removed;

        const promoted_ticket = pending.waiters[0].ticket;
        pending.leader_ticket = promoted_ticket;
        return .{ .leader_promoted = .{
            .lookup_id = pending.id,
            .ticket = promoted_ticket,
        } };
    }

    pub fn complete(
        self: *Coalescer,
        lookup_id: LookupId,
        outcome: UpstreamOutcome,
        now_ms: u64,
    ) CompleteError!CompletionReport {
        const idx = self.findActiveIndexById(lookup_id) orelse return error.UnknownLookup;
        const pending = &self.pending[idx];

        switch (outcome) {
            .reply => |spec| {
                if (spec.flags.truncated) return error.TruncatedReply;
                if (pending.key.policy.bypassExpiredAt(now_ms)) return error.PolicyContextExpired;
            },
            .failure => {},
        }

        var owned_reply: ?OwnedReply = null;
        defer if (owned_reply) |*reply| reply.deinit();

        const failure_code: ?FailureCode = switch (outcome) {
            .reply => |spec| blk: {
                owned_reply = try OwnedReply.fromSpec(self.allocator, spec, .{});
                break :blk null;
            },
            .failure => |code| code,
        };

        const deliveries = try self.allocator.alloc(Delivery, pending.waiter_count);
        errdefer self.allocator.free(deliveries);

        var i: usize = 0;
        while (i < pending.waiter_count) : (i += 1) {
            deliveries[i] = .{
                .ticket = pending.waiters[i].ticket,
                .client = pending.waiters[i].client,
            };
        }

        const report = CompletionReport{
            .allocator = self.allocator,
            .lookup_id = lookup_id,
            .key = pending.key,
            .reply = owned_reply,
            .failure = failure_code,
            .deliveries = deliveries,
        };
        owned_reply = null;

        pending.active = false;
        pending.waiter_count = 0;
        pending.leader_ticket = 0;
        pending.parent_lookup = null;
        return report;
    }

    fn findActiveIndexByKey(self: *const Coalescer, key: *const Key) ?usize {
        var i: usize = 0;
        while (i < self.pending.len) : (i += 1) {
            const pending = &self.pending[i];
            if (!pending.active) continue;
            if (Key.eqlExact(&pending.key, key)) return i;
        }
        return null;
    }

    fn findActiveIndexById(self: *const Coalescer, lookup_id: LookupId) ?usize {
        var i: usize = 0;
        while (i < self.pending.len) : (i += 1) {
            const pending = &self.pending[i];
            if (pending.active and pending.id == lookup_id) return i;
        }
        return null;
    }

    fn isAncestorOrSelf(
        self: *const Coalescer,
        ancestor_id: LookupId,
        descendant_id: LookupId,
    ) bool {
        var current: ?LookupId = descendant_id;
        var steps: usize = 0;
        const limit = self.pending.len + 1;
        while (current) |id| {
            if (id == ancestor_id) return true;
            if (steps >= limit) return true; // fail closed if pending ancestry is cyclic
            steps += 1;
            const idx = self.findActiveIndexById(id) orelse return false;
            current = self.pending[idx].parent_lookup;
        }
        return false;
    }

    fn bumpLookup(self: *Coalescer) LookupId {
        if (self.next_lookup_id == max_u64) {
            self.next_lookup_id = 1;
        } else {
            self.next_lookup_id += 1;
        }
        return self.next_lookup_id;
    }

    fn bumpTicket(self: *Coalescer) TicketId {
        if (self.next_ticket_id == max_u64) {
            self.next_ticket_id = 1;
        } else {
            self.next_ticket_id += 1;
        }
        return self.next_ticket_id;
    }
};
