//! Bounded, deterministic DNS cache and in-flight coalescer.
//!
//! This module is pure logic: it performs no I/O, never reads a clock, and has
//! no randomness, threads, or hidden allocations after initialization except
//! the bounded reply copies returned to callers. All time is supplied by the
//! caller as monotonic boottime milliseconds.
//!
//! Cache entries and coalescing keys cover the complete answer-affecting
//! context: canonical name, type, class, view, route generation and matched
//! namespace, policy context, DNS flags, and EDNS options. Unmodeled options
//! are never cached or coalesced. A policy bypass deadline caps entry lifetime and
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
        var result: Name = undefined;
        try parse(input, &result);
        return result;
    }

    fn valid(input: []const u8) bool {
        parse(input, null) catch return false;
        return true;
    }

    // Validation-only callers borrow the original spelling, so omit the fold
    // and all output stores for them. Owned aliases parse into their final slot.
    inline fn parse(input: []const u8, out: ?*Name) InitError!void {
        if (input.len == 0 or input.len > max_name_len or input[input.len - 1] != '.') return error.InvalidName;
        if (input.len == 1) {
            if (out) |name| {
                name.len = 1;
                name.bytes[0] = '.';
            }
            return;
        }

        // Each nonempty label consumes at least one byte plus its dot.
        comptime std.debug.assert(max_name_len / 2 <= max_labels);
        var start: usize = 0;
        for (input, 0..) |c, i| {
            if (c == '.') {
                const len = i - start;
                if (len == 0 or len > max_label_len) return error.InvalidName;
                start = i + 1;
            } else if (c <= 0x20 or c >= 0x7f or c == '\\') return error.InvalidName;
            if (out) |name| name.bytes[i] = std.ascii.toLower(c);
        }
        if (out) |name| name.len = @intCast(input.len);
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

/// The returned slices borrow the actual array elements, not loop temporaries.
/// Keep both the reply (or unmodified cache) and `out` live for all checks.
pub fn borrowAliases(chain: []const Name, out: *[hard_max_cname_names][]const u8) []const []const u8 {
    for (chain, 0..) |*name, i| out[i] = name.slice();
    return out[0..chain.len];
}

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
    /// Decision.namespace.tag(), meaningful only within route_generation.
    /// An unknown namespace (zero) cannot authorize subtree reuse.
    route_namespace: u16 = 0,
    policy: PolicyContext = .{},
    flags: Flags = .{},
    options: Options = .{},

    pub fn eqlExact(a: *const Key, b: *const Key) bool {
        return a.qtype == b.qtype and Name.eql(&a.name, &b.name) and sameContextAndClass(a, b);
    }

    /// Compare everything except the canonical name and qtype. Used only for
    /// RFC 2308 NXDOMAIN scope matching; class and all answer-affecting context
    /// still have to match exactly.
    pub fn sameContextAndClass(a: *const Key, b: *const Key) bool {
        return a.qclass == b.qclass and
            a.view == b.view and
            a.route_generation == b.route_generation and
            a.route_namespace == b.route_namespace and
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
    /// Required for proof of a decoded reply. Trusted, already-classified
    /// wire-independent inputs may provide just the two lifetime fields.
    owner: ?[]const u8 = null,
    class: u16 = 1,

    fn covers(self: Soa, terminal: []const u8, qclass: u16) bool {
        const zone = self.owner orelse return false;
        if (self.class != qclass) return false;
        if (!Name.valid(zone)) return false;
        return zone.len == 1 or inZone(terminal, zone);
    }
};

/// A borrowed projection of a decoded answer RR. Only CNAME and DNAME
/// require the decoded target; no packet bytes or compression offsets here.
pub const AnswerRecord = struct {
    owner: []const u8,
    rtype: u16,
    class: u16 = 1,
    target: ?[]const u8 = null,
};

pub const AnswerProof = struct {
    terminal_name: []const u8,
    cname_chain: []const []const u8,
    has_data_answer: bool,
    cacheable: bool,
};

fn onPath(root: []const u8, chain: []const []const u8, name: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(root, name)) return true;
    for (chain) |hop| if (std.ascii.eqlIgnoreCase(hop, name)) return true;
    return false;
}

fn inZone(name: []const u8, zone: []const u8) bool {
    if (zone.len > name.len) return false;
    const start = name.len - zone.len;
    return (start == 0 or name[start - 1] == '.') and std.ascii.eqlIgnoreCase(name[start..], zone);
}

fn synthesizedBy(rr: *const AnswerRecord, root: []const u8, chain: []const []const u8) bool {
    const replacement = rr.target orelse return false;
    if (rr.owner.len <= 1) return false;
    const suffix = if (std.mem.eql(u8, replacement, ".")) "" else replacement;
    var source = root;
    for (chain) |target| {
        if (source.len > rr.owner.len and inZone(source, rr.owner)) {
            const prefix = source[0 .. source.len - rr.owner.len];
            if (target.len == prefix.len + suffix.len and
                std.ascii.eqlIgnoreCase(prefix, target[0..prefix.len]) and
                std.ascii.eqlIgnoreCase(suffix, target[prefix.len..])) return true;
        }
        source = target;
    }
    return false;
}

/// Call before applying alias policy or admitting a decoded NOERROR/NXDOMAIN
/// reply. Supply the sole authority SOA, if present, with its owner and class.
/// The proof borrows `key`, the decoded names and `out`. An incomplete alias
/// or referral can be delivered without installing an unjustified negative.
pub fn proveAnswer(
    key: *const Key,
    rcode: u16,
    answers: []const AnswerRecord,
    soa: ?Soa,
    out: *[hard_max_cname_names][]const u8,
) error{ InvalidAnswer, TooManyCnames }!AnswerProof {
    if (rcode != rcode_noerror and rcode != rcode_nxdomain) return error.InvalidAnswer;
    const root = key.name.slice();
    var terminal = root;
    var count: usize = 0;
    while (true) {
        var next: ?[]const u8 = null;
        for (answers) |*rr| {
            if (rr.rtype != 5 or !std.ascii.eqlIgnoreCase(rr.owner, terminal)) continue;
            const target = rr.target orelse return error.InvalidAnswer;
            if (next) |other| {
                if (!std.ascii.eqlIgnoreCase(other, target)) return error.InvalidAnswer;
            }
            next = target;
        }
        const target = next orelse break;
        if (count == out.len) return error.TooManyCnames;
        if (!Name.valid(target)) return error.InvalidAnswer;
        if (onPath(root, out[0..count], target)) return error.InvalidAnswer;
        out[count] = target;
        count += 1;
        terminal = target;
    }

    const chain = out[0..count];
    const any = key.qtype == 255;
    var has_data = count != 0 and (key.qtype == 5 or any);
    for (answers) |*rr| {
        if (rr.class != key.qclass) return error.InvalidAnswer;
        if (rr.rtype == 5) {
            if (!onPath(root, chain, rr.owner)) return error.InvalidAnswer;
            continue;
        }
        if (rr.rtype == 39) {
            if (!Name.valid(rr.target orelse return error.InvalidAnswer)) return error.InvalidAnswer;
            if (synthesizedBy(rr, root, chain)) continue;
        }
        // Accompanying signatures are not proof of the requested data.
        if (rr.rtype == 46 and key.qtype != 46 and !any) {
            if (!onPath(root, chain, rr.owner)) return error.InvalidAnswer;
            continue;
        }
        if ((!any and rr.rtype != key.qtype) or !std.ascii.eqlIgnoreCase(rr.owner, terminal)) return error.InvalidAnswer;
        has_data = true;
    }
    if (has_data and rcode == rcode_nxdomain) return error.InvalidAnswer;
    if (soa) |authority| {
        if (!authority.covers(terminal, key.qclass)) return error.InvalidAnswer;
    }
    return .{
        .terminal_name = terminal,
        .cname_chain = chain,
        .has_data_answer = has_data,
        .cacheable = has_data or soa != null,
    };
}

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
    /// HTTP Age. Payload, ordinary RR TTLs and SOA fields are still unaged.
    age_sec: u64 = 0,

    /// Age applies to the effective lifetime, not just the SOA RR TTL.
    /// MINIMUM in the SOA RDATA itself must never be patched.
    pub fn negativeTtl(self: *const ReplySpec, cap_sec: u32) ?u32 {
        const authority = self.soa orelse return null;
        const ttl = @min(cap_sec, ordinaryTtl(authority.ttl_sec), authority.minimum_sec);
        return agedTtl(capByValues(ttl, self.ttl_values_sec), self.age_sec);
    }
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
    age_sec: u64 = 0,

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
        if (spec.cname_chain.len > @min(limits.max_cname_names, hard_max_cname_names)) return error.TooManyCnames;

        const payload = try allocator.alloc(u8, spec.payload.len);
        errdefer allocator.free(payload);
        if (spec.payload.len > 0) @memcpy(payload, spec.payload);

        const chain = try allocator.alloc(Name, spec.cname_chain.len);
        errdefer allocator.free(chain);
        for (spec.cname_chain, chain) |target, *name| try Name.parse(target, name);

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
            .age_sec = spec.age_sec,
        };
    }

    pub fn clone(self: *const OwnedReply) error{OutOfMemory}!OwnedReply {
        return self.cloneForReplay(true);
    }

    fn cloneForReplay(self: *const OwnedReply, exact_question: bool) error{OutOfMemory}!OwnedReply {
        const payload = try self.allocator.alloc(u8, self.payload.len);
        errdefer self.allocator.free(payload);
        if (self.payload.len > 0) @memcpy(payload, self.payload);

        const chain = try self.allocator.alloc(Name, self.cname_chain.len);
        errdefer self.allocator.free(chain);
        @memcpy(chain, self.cname_chain);

        var offsets: []u16 = &.{};
        if (exact_question and self.ttl_offsets.len > 0) {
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
            .age_sec = self.age_sec,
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
    /// False for a reusable cut that must be rendered with a new question.
    exact_question: bool = true,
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
    /// Even a canonical match requires the renderer to verify client case.
    exact_question: bool = true,
    initial_ttl_sec: u32,
    remaining_ttl_sec: u32,
    /// HTTP Age plus whole seconds resident in this cache.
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
    refresh_cooldown_ms: u32 = 5000,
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
    cut_bucket: u32 = empty_slot,
    prev_cut: u32 = empty_slot,
    next_cut: u32 = empty_slot,
    lru_prev: u32 = empty_slot,
    lru_next: u32 = empty_slot,
    reply: OwnedReply = undefined,
    inserted_at_ms: u64 = 0,
    expires_at_ms: u64 = 0,
    refresh_after_ms: u64 = 0,
    initial_ttl_sec: u32 = 0,
    stored_seq: u64 = 0,
    last_used_seq: u64 = 0,
    byte_cost: usize = 0,
};

const empty_slot: u32 = std.math.maxInt(u32);

// Ordered free list: a bit per free entry and a bit per nonempty group.
// Two first-set operations preserve the old lowest-slot allocation order,
// which is observable when several entries have expired under pressure.
const FreeList = struct {
    const width = @bitSizeOf(u128);
    const all: u128 = std.math.maxInt(u128);

    nonempty: u128 = 0,
    groups: []u128,

    fn init(allocator: std.mem.Allocator, capacity: usize) error{OutOfMemory}!FreeList {
        comptime std.debug.assert(hard_max_entries <= width * width);
        var list = FreeList{ .groups = try allocator.alloc(u128, (capacity + width - 1) / width) };
        list.reset(capacity);
        return list;
    }

    fn reset(self: *FreeList, capacity: usize) void {
        self.nonempty = all >> @intCast(width - self.groups.len);
        @memset(self.groups, all);
        self.groups[self.groups.len - 1] >>= @intCast(self.groups.len * width - capacity);
    }

    fn take(self: *FreeList) ?usize {
        if (self.nonempty == 0) return null;
        const group: usize = @ctz(self.nonempty);
        const bits = &self.groups[group];
        const offset: usize = @ctz(bits.*);
        bits.* &= bits.* - 1;
        if (bits.* == 0) self.nonempty &= self.nonempty - 1;
        return group * width + offset;
    }

    fn release(self: *FreeList, idx: usize) void {
        const group = idx / width;
        self.groups[group] |= @as(u128, 1) << @intCast(idx % width);
        self.nonempty |= @as(u128, 1) << @intCast(group);
    }
};

// Each occupied slot belongs to exactly one list. The earlier of the two
// heads is the global LRU; failure-only admission uses just the failure head.
const Lru = struct {
    oldest: u32 = empty_slot,
    newest: u32 = empty_slot,

    fn older(entries: []const Entry, a: u32, b: u32) bool {
        const left = &entries[a];
        const right = &entries[b];
        if (left.last_used_seq != right.last_used_seq) return left.last_used_seq < right.last_used_seq;
        if (left.stored_seq != right.stored_seq) return left.stored_seq < right.stored_seq;
        return a < b;
    }

    fn insert(self: *Lru, entries: []Entry, idx: u32) void {
        // Normally append in O(1). Only sequence wrap can leave numerically
        // newer entries ahead of this use; preserve the scan's exact ties.
        var prev = self.newest;
        while (prev != empty_slot and older(entries, idx, prev)) prev = entries[prev].lru_prev;
        const next = if (prev == empty_slot) self.oldest else entries[prev].lru_next;
        entries[idx].lru_prev = prev;
        entries[idx].lru_next = next;
        if (prev == empty_slot) self.oldest = idx else entries[prev].lru_next = idx;
        if (next == empty_slot) self.newest = idx else entries[next].lru_prev = idx;
    }

    fn unlink(self: *Lru, entries: []Entry, idx: usize) void {
        const prev = entries[idx].lru_prev;
        const next = entries[idx].lru_next;
        if (prev == empty_slot) self.oldest = next else entries[prev].lru_next = next;
        if (next == empty_slot) self.newest = prev else entries[next].lru_prev = prev;
    }
};

// The prefix before `next` has no eligible expiry before `earliest_ms`.
// Removing an entry can only make this lower bound conservative. Reusing
// a slot in the prefix must lower the bound to include its new deadline.
const ExpiryScan = struct {
    next: usize = hard_max_entries,
    earliest_ms: ?u64 = null,

    fn include(self: *ExpiryScan, idx: usize, deadline_ms: u64) void {
        if (idx < self.next) self.earliest_ms = @min(self.earliest_ms orelse max_u64, deadline_ms);
    }
};

const Slot = struct {
    hash: u64 = 0,
    index: u32 = empty_slot,
    // Independent bucket head: never moved with a linear-probing slot.
    cut_head: u32 = empty_slot,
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

const KeyHashes = struct { context: u64, owner: u64, exact: u64 };

fn keyHashes(key: *const Key) KeyHashes {
    var h: u64 = 1469598103934665603;
    h = hashInt(u16, h, key.qclass);
    h = hashInt(u32, h, key.view);
    h = hashInt(u64, h, key.route_generation);
    h = hashInt(u16, h, key.route_namespace);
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
    const owner = hashBytes(h, key.name.slice());
    return .{ .context = h, .owner = owner, .exact = hashInt(u16, owner, key.qtype) };
}

/// Bounded deterministic cache. The caller serializes access.
pub const Cache = struct {
    allocator: std.mem.Allocator,
    config: CacheConfig,
    entries: []Entry,
    slots: []Slot,
    slot_mask: usize,
    free: FreeList,
    answer_lru: Lru = .{},
    failure_lru: Lru = .{},
    expiry: ExpiryScan = .{},
    failure_expiry: ExpiryScan = .{},
    entry_count: usize = 0,
    failure_count: usize = 0,
    negative_subtree_count: usize = 0,
    cut_probes: u64 = 0,
    expiry_probes: u64 = 0,
    used_bytes: usize = 0,
    sequence: u64 = 0,

    pub const InitError = error{ InvalidConfig, OutOfMemory };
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
        errdefer allocator.free(slots);
        @memset(slots, Slot{});
        return .{
            .allocator = allocator,
            .config = effective_config,
            .entries = entries,
            .slots = slots,
            .slot_mask = table_len - 1,
            .free = try FreeList.init(allocator, entries.len),
        };
    }

    pub fn deinit(self: *Cache) void {
        self.clear();
        const entries = self.entries;
        const slots = self.slots;
        const groups = self.free.groups;
        self.entries = entries[0..0];
        self.slots = slots[0..0];
        self.free.groups = groups[0..0];
        self.allocator.free(groups);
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

    /// Resident indexed NXDOMAIN cuts, including any not yet lazily expired.
    pub fn negativeCutCount(self: *const Cache) usize {
        return self.negative_subtree_count;
    }

    /// Cumulative suffix buckets and candidate entries examined on exact misses.
    pub fn cutProbeCount(self: *const Cache) u64 {
        return self.cut_probes;
    }

    /// Cumulative slots examined for expiry under pressure or explicit purge.
    pub fn expiryProbeCount(self: *const Cache) u64 {
        return self.expiry_probes;
    }

    pub fn clear(self: *Cache) void {
        for (self.entries) |*entry| {
            if (entry.occupied) entry.reply.deinit();
            entry.* = .{};
        }
        @memset(self.slots, Slot{});
        self.free.reset(self.entries.len);
        self.answer_lru = .{};
        self.failure_lru = .{};
        self.expiry = .{};
        self.failure_expiry = .{};
        self.entry_count = 0;
        self.failure_count = 0;
        self.negative_subtree_count = 0;
        self.used_bytes = 0;
    }

    pub fn purgeExpired(self: *Cache, now_ms: u64) usize {
        var removed: usize = 0;
        while (self.takeExpired(false, now_ms)) |idx| {
            self.removeEntry(idx);
            removed += 1;
        }
        return removed;
    }

    /// Back off only the producing question. A failed refresh never extends
    /// the lifetime, replaces the reply, or suppresses an ordinary miss.
    pub fn noteRefreshFailure(self: *Cache, key: *const Key, now_ms: u64) void {
        const idx = self.findExactOccupied(key, keyHashes(key).exact) orelse return;
        const entry = &self.entries[idx];
        entry.refresh_after_ms = @min(entry.expires_at_ms, now_ms +| self.config.refresh_cooldown_ms);
    }

    /// Service outage policy: only an exhausted foreground transport timeout.
    /// The caller synthesizes SERVFAIL for the actual client on a failure hit.
    pub fn putResolutionFailure(self: *Cache, key: *const Key, failure: ResolutionFailure, now_ms: u64) PutError!PutResult {
        if (failure.refresh) {
            self.noteRefreshFailure(key, now_ms);
            return .skipped_uncacheable_scope;
        }
        if (!failure.exhausted or failure.code != .timeout) return .skipped_uncacheable_scope;
        return self.put(key, .{ .payload = &.{}, .rcode = rcode_servfail }, now_ms);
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

        const subtree = cls.scope == .subtree and key.route_namespace != 0;
        if (subtree and key.name.len == 1) return .skipped_uncacheable_scope;
        for (spec.cname_chain, 0..) |target, i| {
            if (onPath(key.name.slice(), spec.cname_chain[0..i], target)) return .skipped_uncacheable_scope;
        }
        if (spec.soa) |soa| {
            const terminal = if (spec.cname_chain.len == 0) key.name.slice() else spec.cname_chain[spec.cname_chain.len - 1];
            if (soa.class != key.qclass or (soa.owner != null and !soa.covers(terminal, key.qclass))) return .skipped_uncacheable_scope;
        }
        if (cls.kind == .failure) {
            if (self.findLookupIndex(key, now_ms)) |hit| {
                if (self.entries[hit.index].kind != .failure) return .skipped_uncacheable_scope;
            }
        }

        const ttl_ms: u64 = @as(u64, cls.ttl_sec) * 1000;
        if (ttl_ms > max_u64 - now_ms) return error.TimeOverflow;
        var expires_at_ms: u64 = now_ms + ttl_ms;
        if (key.policy.bypass_deadline_ms) |deadline| {
            if (deadline <= now_ms) return .skipped_policy_expired;
            if (deadline < expires_at_ms) expires_at_ms = deadline;
        }
        if (expires_at_ms <= now_ms) return .skipped_zero_ttl;

        const chain_cost = spec.cname_chain.len * @sizeOf(Name);
        if (chain_cost > self.config.max_bytes) return error.ReplyTooLarge;
        if (spec.ttl_offsets.len > (self.config.max_bytes - chain_cost) / @sizeOf(u16)) return error.ReplyTooLarge;
        const offsets_cost = spec.ttl_offsets.len * @sizeOf(u16);
        if (spec.payload.len > self.config.max_bytes - chain_cost - offsets_cost) return error.ReplyTooLarge;
        const byte_cost = chain_cost + spec.payload.len + offsets_cost;

        var maybe_reply: ?OwnedReply = try OwnedReply.fromSpec(self.allocator, spec, .{
            .max_reply_bytes = self.config.max_reply_bytes,
            .max_cname_names = self.config.max_cname_names,
        });
        defer if (maybe_reply) |*reply| reply.deinit();

        const hashes = keyHashes(key);
        var replaced = false;
        if (self.findExactOccupied(key, hashes.exact)) |idx| {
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
            if (cls.kind == .failure) {
                if (!self.evictOne(true, now_ms) and self.purgeExpired(now_ms) == 0) return .skipped_failure_limit;
            } else if (!self.evictOne(false, now_ms)) return error.CacheFull;
        }

        const slot = self.free.take() orelse return error.CacheFull;
        const seq = self.bumpSeq();
        const entry = &self.entries[slot];
        entry.occupied = true;
        entry.hash = hashes.exact;
        entry.key = key.*;
        entry.kind = cls.kind;
        entry.reply = maybe_reply.?;
        maybe_reply = null;
        entry.inserted_at_ms = now_ms;
        entry.expires_at_ms = expires_at_ms;
        entry.initial_ttl_sec = remainingTtlSec(expires_at_ms, now_ms);
        entry.stored_seq = seq;
        entry.last_used_seq = seq;
        entry.byte_cost = byte_cost;
        self.insertSlot(hashes.exact, slot);
        self.lruFor(cls.kind).insert(self.entries, @intCast(slot));
        self.expiry.include(slot, expires_at_ms);

        self.entry_count += 1;
        if (cls.kind == .failure) {
            self.failure_count += 1;
            self.failure_expiry.include(slot, expires_at_ms);
        }
        if (subtree) {
            entry.cut_bucket = @intCast(hashes.owner & self.slot_mask);
            const head = &self.slots[entry.cut_bucket].cut_head;
            entry.next_cut = head.*;
            if (head.* != empty_slot) self.entries[head.*].prev_cut = @intCast(slot);
            head.* = @intCast(slot);
            self.negative_subtree_count += 1;
        }
        self.used_bytes += byte_cost;
        return if (replaced) .replaced else .inserted;
    }

    const LookupMatch = struct {
        index: u32,
        exact_question: bool,
    };

    fn findLookupIndex(self: *Cache, key: *const Key, now_ms: u64) ?LookupMatch {
        if (!key.shareable()) return null;
        if (key.policy.bypassExpiredAt(now_ms)) return null;

        const hashes = keyHashes(key);
        if (self.findExactOccupied(key, hashes.exact)) |idx| {
            if (now_ms < self.entries[idx].expires_at_ms) return .{ .index = idx, .exact_question = true };
            self.removeEntry(idx);
        }
        if (key.route_namespace == 0) return null;

        // A live exact question would have returned above. Even the full
        // owner suffix is now a cut from a different qtype, not a replay.
        // Longest suffix first; each bucket is newest first. No table scan:
        // at most one bucket per DNS label, and no work when there are no cuts.
        var suffix = key.name.slice();
        var owner_hash = hashes.owner;
        while (self.negative_subtree_count != 0 and suffix.len > 1) {
            self.cut_probes +|= 1;
            var link = &self.slots[owner_hash & self.slot_mask].cut_head;
            while (link.* != empty_slot) {
                self.cut_probes +|= 1;
                const idx = link.*;
                const entry = &self.entries[idx];
                if (now_ms >= entry.expires_at_ms) {
                    self.removeEntry(idx);
                    continue;
                }
                if (std.mem.eql(u8, suffix, entry.key.name.slice()) and
                    Key.sameContextAndClass(&entry.key, key)) return .{ .index = idx, .exact_question = false };
                link = &entry.next_cut;
            }
            const dot = std.mem.findScalar(u8, suffix, '.') orelse break;
            suffix = suffix[dot + 1 ..];
            owner_hash = hashBytes(hashes.context, suffix);
        }
        return null;
    }

    pub fn lookupView(self: *Cache, key: *const Key, now_ms: u64) LookupError!?CachedView {
        const hit = self.findLookupIndex(key, now_ms) orelse return null;
        return self.viewAt(hit, now_ms);
    }

    fn viewAt(self: *Cache, hit: LookupMatch, now_ms: u64) CachedView {
        const idx = hit.index;
        const entry = &self.entries[idx];
        const lru = self.lruFor(entry.kind);
        const previous_use = entry.last_used_seq;
        entry.last_used_seq = self.bumpSeq();
        if (lru.newest != idx or entry.last_used_seq < previous_use) {
            lru.unlink(self.entries, idx);
            lru.insert(self.entries, idx);
        }
        var view = CachedView{
            .payload = entry.reply.payloadSlice(),
            .cname_chain = entry.reply.cnameChain(),
            .ttl_offsets = if (hit.exact_question) entry.reply.ttl_offsets else &.{},
            .exact_question = hit.exact_question,
            .kind = entry.kind,
            .matched_name = .{ .len = entry.key.name.len },
            .initial_ttl_sec = entry.initial_ttl_sec,
            .remaining_ttl_sec = remainingTtlSec(entry.expires_at_ms, now_ms),
            .elapsed_sec = entry.reply.age_sec +| ((now_ms -| entry.inserted_at_ms) / 1000),
            .prefetch_due = hit.exact_question and self.prefetchDue(entry, now_ms),
            .rcode = entry.reply.rcode,
            .flags = entry.reply.flags,
        };
        @memcpy(view.matched_name.bytes[0..entry.key.name.len], entry.key.name.slice());
        return view;
    }

    pub fn lookup(self: *Cache, key: *const Key, now_ms: u64) LookupError!?CachedReply {
        const hit = self.findLookupIndex(key, now_ms) orelse return null;
        const view = self.viewAt(hit, now_ms);
        return CachedReply{
            .reply = try self.entries[hit.index].reply.cloneForReplay(hit.exact_question),
            .kind = view.kind,
            .matched_name = view.matched_name,
            .exact_question = view.exact_question,
            .initial_ttl_sec = view.initial_ttl_sec,
            .remaining_ttl_sec = view.remaining_ttl_sec,
            .elapsed_sec = view.elapsed_sec,
            .prefetch_due = view.prefetch_due,
        };
    }

    fn prefetchDue(self: *const Cache, entry: *const Entry, now_ms: u64) bool {
        if (entry.kind == .failure or self.config.prefetch_percent == 0) return false;
        if (now_ms < entry.refresh_after_ms) return false;
        const remaining_ms = entry.expires_at_ms - now_ms;
        const initial_ms = entry.expires_at_ms - entry.inserted_at_ms;
        return remaining_ms * 100 < initial_ms * @as(u64, self.config.prefetch_percent);
    }

    fn classify(self: *const Cache, spec: ReplySpec) Classification {
        if (spec.rcode == rcode_servfail or spec.rcode == rcode_refused) {
            if (self.config.max_failure_entries == 0) return .skipped_failure_limit;
            const requested = spec.failure_ttl_sec orelse self.config.default_failure_ttl_sec;
            const ttl = @min(requested, self.config.max_failure_ttl_sec);
            if (ttl == 0) return .skipped_zero_ttl;
            return .{ .cacheable = .{
                .kind = .failure,
                .scope = .exact,
                .ttl_sec = ttl,
            } };
        }

        if (spec.rcode != rcode_noerror and spec.rcode != rcode_nxdomain) return .skipped_uncacheable_rcode;
        const nx = spec.rcode == rcode_nxdomain;
        if (nx or spec.nodata or spec.ttl_values_sec.len == 0) {
            const ttl = spec.negativeTtl(self.config.max_negative_ttl_sec) orelse return .skipped_missing_soa;
            if (ttl == 0) return .skipped_zero_ttl;
            return .{ .cacheable = .{
                .kind = if (nx) .negative_nxdomain else .negative_nodata,
                .scope = if (nx and spec.cname_chain.len == 0) .subtree else .exact,
                .ttl_sec = ttl,
            } };
        }
        var ttl = capByValues(self.config.max_positive_ttl_sec, spec.ttl_values_sec);
        if (spec.soa) |soa| ttl = @min(ttl, ordinaryTtl(soa.ttl_sec));
        ttl = agedTtl(ttl, spec.age_sec);
        if (ttl == 0) return .skipped_zero_ttl;
        return .{ .cacheable = .{ .kind = .positive, .scope = .exact, .ttl_sec = ttl } };
    }

    fn insertSlot(self: *Cache, hash: u64, idx: usize) void {
        var pos = hash & self.slot_mask;
        while (self.slots[pos].index != empty_slot) {
            pos = (pos + 1) & self.slot_mask;
        }
        self.slots[pos].hash = hash;
        self.slots[pos].index = @intCast(idx);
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
                self.slots[hole].hash = self.slots[next].hash;
                self.slots[hole].index = self.slots[next].index;
                hole = next;
            }
            next = (next + 1) & self.slot_mask;
        }
        self.slots[hole].index = empty_slot;
    }

    fn removeEntry(self: *Cache, idx: usize) void {
        const entry = &self.entries[idx];
        if (!entry.occupied) return;
        const hash = entry.hash;
        const is_failure = entry.kind == .failure;
        self.lruFor(entry.kind).unlink(self.entries, idx);
        if (entry.cut_bucket != empty_slot) {
            if (entry.prev_cut == empty_slot) {
                self.slots[entry.cut_bucket].cut_head = entry.next_cut;
            } else {
                self.entries[entry.prev_cut].next_cut = entry.next_cut;
            }
            if (entry.next_cut != empty_slot) self.entries[entry.next_cut].prev_cut = entry.prev_cut;
            self.negative_subtree_count -= 1;
        }
        entry.reply.deinit();
        self.deleteSlot(hash, idx);
        if (is_failure and self.failure_count > 0) self.failure_count -= 1;
        if (self.entry_count > 0) self.entry_count -= 1;
        if (entry.byte_cost <= self.used_bytes) {
            self.used_bytes -= entry.byte_cost;
        } else {
            self.used_bytes = 0;
        }
        entry.* = .{};
        self.free.release(idx);
    }

    fn findExactOccupied(self: *const Cache, key: *const Key, hash: u64) ?u32 {
        var pos = hash & self.slot_mask;
        while (self.slots[pos].index != empty_slot) {
            if (self.slots[pos].hash == hash) {
                const idx = self.slots[pos].index;
                if (self.entries[idx].occupied and Key.eqlExact(&self.entries[idx].key, key)) return idx;
            }
            pos = (pos + 1) & self.slot_mask;
        }
        return null;
    }

    fn lruFor(self: *Cache, kind: EntryKind) *Lru {
        return if (kind == .failure) &self.failure_lru else &self.answer_lru;
    }

    // Keep the original first-expired-by-slot rule. Skip the whole array on
    // live pressure, and resume after the last victim for a batch of expiries.
    fn takeExpired(self: *Cache, comptime only_failure: bool, now_ms: u64) ?usize {
        const scan = if (only_failure) &self.failure_expiry else &self.expiry;
        if (scan.earliest_ms) |deadline| {
            if (deadline <= now_ms) scan.* = .{ .next = 0 };
        }
        while (scan.next < self.entries.len) {
            const idx = scan.next;
            scan.next += 1;
            self.expiry_probes +|= 1;
            const entry = &self.entries[idx];
            if (!entry.occupied or (only_failure and entry.kind != .failure)) continue;
            if (entry.expires_at_ms <= now_ms) return idx;
            scan.include(idx, entry.expires_at_ms);
        }
        return null;
    }

    fn evictOne(self: *Cache, comptime only_failure: bool, now_ms: u64) bool {
        const answer = self.answer_lru.oldest;
        const failure = self.failure_lru.oldest;
        const oldest = if (only_failure or answer == empty_slot)
            failure
        else if (failure == empty_slot or Lru.older(self.entries, answer, failure))
            answer
        else
            failure;
        if (oldest == empty_slot) return false;
        self.removeEntry(self.takeExpired(only_failure, now_ms) orelse oldest);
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

fn ordinaryTtl(raw: u32) u32 {
    return if (raw & 0x8000_0000 != 0) 0 else raw;
}

fn agedTtl(ttl: u32, age_sec: u64) u32 {
    return @intCast(@as(u64, ttl) -| age_sec);
}

fn capByValues(initial: u32, values: []const u32) u32 {
    var ttl = initial;
    for (values) |value| {
        ttl = @min(ttl, ordinaryTtl(value));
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

pub const ResolutionFailure = struct {
    code: FailureCode,
    exhausted: bool,
    refresh: bool,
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
    refresh: bool = false,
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

    pub const InitError = error{ InvalidConfig, OutOfMemory };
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

    /// Reserve one foreground slot even under refresh pressure. A refresh
    /// owns a cancellation ticket, not a fictional client or waiter slot.
    /// The service separately enforces the requesting peer's admission limit.
    pub fn beginRefresh(self: *Coalescer, key: *const Key, now_ms: u64) ?LookupHandle {
        if (!key.shareable() or key.policy.bypassExpiredAt(now_ms)) return null;
        if (self.findActiveIndexByKey(key) != null) return null;
        return self.startLookup(key, null, null);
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

        const handle = self.startLookup(req.key, req.caused_by_lookup, req.client) orelse return error.TooManyPending;
        return .{ .leader = handle };
    }

    fn startLookup(self: *Coalescer, key: *const Key, parent: ?LookupId, client: ?ClientMeta) ?LookupHandle {
        var reserve = client == null;
        for (self.pending) |*pending| {
            if (pending.active) continue;
            if (reserve) {
                reserve = false;
                continue;
            }
            const handle = LookupHandle{ .lookup_id = self.bumpLookup(), .ticket = self.bumpTicket() };
            pending.active = true;
            pending.refresh = client == null;
            pending.id = handle.lookup_id;
            pending.key = key.*;
            pending.parent_lookup = parent;
            pending.leader_ticket = handle.ticket;
            pending.waiter_count = @intFromBool(client != null);
            if (client) |meta| pending.waiters[0] = .{ .ticket = handle.ticket, .client = meta };
            return handle;
        }
        return null;
    }

    pub fn cancel(self: *Coalescer, handle: LookupHandle) CancelResult {
        const idx = self.findActiveIndexById(handle.lookup_id) orelse return .not_found;
        const pending = &self.pending[idx];

        const was_leader = pending.leader_ticket == handle.ticket;
        if (pending.refresh and was_leader) {
            pending.refresh = false;
        } else {
            var i: usize = 0;
            while (i < pending.waiter_count and pending.waiters[i].ticket != handle.ticket) : (i += 1) {}
            if (i == pending.waiter_count) return .not_found;
            while (i + 1 < pending.waiter_count) : (i += 1) {
                pending.waiters[i] = pending.waiters[i + 1];
            }
            pending.waiter_count -= 1;
            if (pending.refresh) return .waiter_removed;
        }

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
                // A refresh without foreground waiters has already updated
                // the cache. No delivery needs a second owned packet copy.
                if (pending.waiter_count != 0) owned_reply = try OwnedReply.fromSpec(self.allocator, spec, .{});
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
