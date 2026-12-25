// Pure dnsd statistics and reporting logic.
//
// No sockets, clocks, storage, or wall-clock time are read here. Callers supply
// monotonic boottime timestamps for TTL/pause freshness and explicit wall-clock
// timestamps for local-day reporting. All tables are bounded and allocated up
// front or at documented off-query-path boundaries.
const std = @import("std");
const types = @import("types");

pub const Outcome = types.Outcome;
pub const outcome_count: usize = 7;
pub const ClockMs = types.ClockMs;
pub const VlanId = types.ViewId;
pub const SpaceId = u32;
pub const RegistryId = u64;
pub const IpKey = types.IpAddress;
pub const WallMs = i64;

pub const max_u64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

fn satAdd(a: u64, b: u64) struct { value: u64, overflowed: bool } {
    if (a > max_u64 - b) return .{ .value = max_u64, .overflowed = true };
    return .{ .value = a + b, .overflowed = false };
}

fn satInc(value: u64) u64 {
    return satAdd(value, 1).value;
}

fn outcomeIndex(outcome: Outcome) usize {
    return @intCast(@intFromEnum(outcome));
}

// ---------------------------------------------------------------------------
// Terminal outcome resolution and fixed-width counters.

pub const LookupMethod = enum {
    forwarded,
    cached,
    local,
    coalesced,
    failed,
};

/// Facts about one admitted question at terminal completion. Policy decisions
/// take precedence over the lookup method; physical sends are counted
/// separately and never change the outcome.
pub const Terminal = struct {
    access_denied: bool = false,
    filter_blocked: bool = false,
    lookup: LookupMethod = .failed,
    follower_failed: bool = false,
};

pub fn followerLookup(usable: bool) LookupMethod {
    return if (usable) .coalesced else .failed;
}

/// Resolve exactly one terminal outcome. Access denials always win, then domain
/// filtering blocks, then failed coalescing followers, then the lookup method.
pub fn resolveOutcome(input: Terminal) Outcome {
    if (input.access_denied) return .denied;
    if (input.filter_blocked) return .blocked;
    if (input.follower_failed) return .failed;
    return switch (input.lookup) {
        .forwarded => .forwarded,
        .cached => .cached,
        .local => .local,
        .coalesced => .coalesced,
        .failed => .failed,
    };
}

pub const QuerySum = struct {
    value: u64,
    saturated: bool,
};

/// Fixed-width (64-bit) worker-local counter block. Incrementing a saturated
/// field never wraps; it records an explicit overflow event instead.
pub const Counter = struct {
    outcomes: [outcome_count]u64 = [_]u64{ 0, 0, 0, 0, 0, 0, 0 },
    physical_sends: u64 = 0,
    overflow_events: u64 = 0,

    fn bumpOverflow(self: *Counter) void {
        self.overflow_events = satInc(self.overflow_events);
    }

    pub fn addOutcome(self: *Counter, outcome: Outcome) void {
        self.addOutcomeCount(outcome, 1);
    }

    pub fn addOutcomeCount(self: *Counter, outcome: Outcome, count: u64) void {
        const idx = outcomeIndex(outcome);
        const sum = satAdd(self.outcomes[idx], count);
        self.outcomes[idx] = sum.value;
        if (sum.overflowed) self.bumpOverflow();
    }

    pub fn addPhysicalSend(self: *Counter) void {
        self.addPhysicalSendCount(1);
    }

    pub fn addPhysicalSendCount(self: *Counter, count: u64) void {
        const sum = satAdd(self.physical_sends, count);
        self.physical_sends = sum.value;
        if (sum.overflowed) self.bumpOverflow();
    }

    pub fn merge(self: *Counter, other: Counter) void {
        var i: usize = 0;
        while (i < outcome_count) : (i += 1) {
            const sum = satAdd(self.outcomes[i], other.outcomes[i]);
            self.outcomes[i] = sum.value;
            if (sum.overflowed) self.bumpOverflow();
        }
        const sends = satAdd(self.physical_sends, other.physical_sends);
        self.physical_sends = sends.value;
        if (sends.overflowed) self.bumpOverflow();

        const overflows = satAdd(self.overflow_events, other.overflow_events);
        self.overflow_events = overflows.value;
        if (overflows.overflowed) {
            self.overflow_events = max_u64;
        }
    }

    pub fn querySum(self: Counter) QuerySum {
        var total: u64 = 0;
        var saturated = false;
        for (self.outcomes) |value| {
            const sum = satAdd(total, value);
            total = sum.value;
            if (sum.overflowed) saturated = true;
        }
        return .{ .value = total, .saturated = saturated };
    }

    pub fn queries(self: Counter) u64 {
        return self.querySum().value;
    }

    pub fn isZero(self: Counter) bool {
        if (self.physical_sends != 0 or self.overflow_events != 0) return false;
        for (self.outcomes) |value| {
            if (value != 0) return false;
        }
        return true;
    }

    pub fn toSnapshot(self: Counter) CounterSnapshot {
        const sum = self.querySum();
        var overflow_events = self.overflow_events;
        if (sum.saturated) overflow_events = satInc(overflow_events);
        return .{
            .queries = sum.value,
            .forwarded = self.outcomes[0],
            .cached = self.outcomes[1],
            .blocked = self.outcomes[2],
            .local = self.outcomes[3],
            .coalesced = self.outcomes[4],
            .failed = self.outcomes[5],
            .denied = self.outcomes[6],
            .physical_sends = self.physical_sends,
            .overflow_events = overflow_events,
            .queries_saturated = sum.saturated,
        };
    }
};

pub const CounterSnapshot = struct {
    queries: u64 = 0,
    forwarded: u64 = 0,
    cached: u64 = 0,
    blocked: u64 = 0,
    local: u64 = 0,
    coalesced: u64 = 0,
    failed: u64 = 0,
    denied: u64 = 0,
    physical_sends: u64 = 0,
    overflow_events: u64 = 0,
    queries_saturated: bool = false,

    pub fn outcome(self: CounterSnapshot, which: Outcome) u64 {
        return switch (which) {
            .forwarded => self.forwarded,
            .cached => self.cached,
            .blocked => self.blocked,
            .local => self.local,
            .coalesced => self.coalesced,
            .failed => self.failed,
            .denied => self.denied,
        };
    }

    pub fn sumOutcomes(self: CounterSnapshot) QuerySum {
        var total: u64 = 0;
        var saturated = false;
        const values = [_]u64{
            self.forwarded,
            self.cached,
            self.blocked,
            self.local,
            self.coalesced,
            self.failed,
            self.denied,
        };
        for (values) |value| {
            const sum = satAdd(total, value);
            total = sum.value;
            if (sum.overflowed) saturated = true;
        }
        return .{ .value = total, .saturated = saturated };
    }

    /// Saturating reconciliation: queries always equals the saturating sum of
    /// the seven outcomes by construction (see queries_saturated for overflow).
    pub fn reconciles(self: CounterSnapshot) bool {
        const sum = self.sumOutcomes();
        if (self.queries_saturated or sum.saturated) return self.queries == max_u64;
        return self.queries == sum.value;
    }

    /// True only when the bucket is closed, representable, and has no
    /// saturation anywhere in its totals.
    pub fn exactReconciliation(self: CounterSnapshot) bool {
        const sum = self.sumOutcomes();
        return !self.queries_saturated and
            !sum.saturated and
            self.overflow_events == 0 and
            self.queries == sum.value;
    }

    pub fn toCounter(self: CounterSnapshot) Counter {
        return .{
            .outcomes = [_]u64{
                self.forwarded,
                self.cached,
                self.blocked,
                self.local,
                self.coalesced,
                self.failed,
                self.denied,
            },
            .physical_sends = self.physical_sends,
            .overflow_events = self.overflow_events,
        };
    }
};

pub const RatioKind = enum {
    blocked_over_queries,
    cached_over_queries,
    cached_over_cacheable_lookups,
};

/// Integer fixed-point ratio. The denominator is always named by `kind`.
/// `value_per_million` is null (unavailable) when the denominator is zero.
pub const Ratio = struct {
    kind: RatioKind,
    numerator: u64,
    denominator: u64,
    value_per_million: ?u64 = null,

    pub fn isAvailable(self: Ratio) bool {
        return self.value_per_million != null;
    }

    pub fn isUnavailable(self: Ratio) bool {
        return self.value_per_million == null;
    }
};

fn makeRatio(kind: RatioKind, numerator: u64, denominator: u64) Ratio {
    if (denominator == 0) {
        return .{
            .kind = kind,
            .numerator = numerator,
            .denominator = denominator,
            .value_per_million = null,
        };
    }
    const num: u128 = numerator;
    const den: u128 = denominator;
    const scaled = @divTrunc(num * 1_000_000, den);
    const value: u64 = if (scaled > @as(u128, max_u64)) max_u64 else @intCast(scaled);
    return .{
        .kind = kind,
        .numerator = numerator,
        .denominator = denominator,
        .value_per_million = value,
    };
}

/// Blocked share of all admitted closed questions: blocked / queries.
pub fn blockedRatio(counter: CounterSnapshot) Ratio {
    return makeRatio(.blocked_over_queries, counter.blocked, counter.queries);
}

/// Cache share of all admitted closed questions: cached / queries.
pub fn cacheRatio(counter: CounterSnapshot) Ratio {
    return makeRatio(.cached_over_queries, counter.cached, counter.queries);
}

/// Cache share among cacheable lookup outcomes: cached / (cached + forwarded).
pub fn cacheLookupRatio(counter: CounterSnapshot) Ratio {
    const cacheable = satAdd(counter.cached, counter.forwarded).value;
    return makeRatio(.cached_over_cacheable_lookups, counter.cached, cacheable);
}

// ---------------------------------------------------------------------------
// Stable identity and lease-backed attribution.

const proxy_space_tag: SpaceId = 0x8000_0000;

pub fn proxySpace(view_id: VlanId) SpaceId {
    return proxy_space_tag | @as(SpaceId, view_id);
}

/// Only a nonzero view, optionally tagged as a proxy aggregate, encodes a
/// VLAN. Never truncate arbitrary address spaces into a different view.
pub fn viewForSpace(space: SpaceId) ?VlanId {
    const view = space & ~proxy_space_tag;
    if (view == types.view_unknown or view > std.math.maxInt(VlanId)) return null;
    return @intCast(view);
}

/// Provisional identities are scoped by address space, IP and an internal
/// lease incarnation. Epoch zero means an address with no lease evidence;
/// expired leases retain a distinct nonzero incarnation for post-expiry traffic.
pub const ProvisionalKey = struct {
    space: SpaceId,
    epoch: u64,
    ip: IpKey,
};

fn ipLess(a: IpKey, b: IpKey) bool {
    return switch (a) {
        .v4 => |av| switch (b) {
            .v4 => |bv| {
                var i: usize = 0;
                while (i < 4) : (i += 1) {
                    if (av[i] != bv[i]) return av[i] < bv[i];
                }
                return false;
            },
            .v6 => true,
        },
        .v6 => |av| switch (b) {
            .v4 => false,
            .v6 => |bv| {
                var i: usize = 0;
                while (i < 16) : (i += 1) {
                    if (av[i] != bv[i]) return av[i] < bv[i];
                }
                return false;
            },
        },
    };
}

fn provisionalLess(a: ProvisionalKey, b: ProvisionalKey) bool {
    if (a.space != b.space) return a.space < b.space;
    if (a.epoch != b.epoch) return a.epoch < b.epoch;
    return ipLess(a.ip, b.ip);
}

fn provisionalEql(a: ProvisionalKey, b: ProvisionalKey) bool {
    return a.space == b.space and a.epoch == b.epoch and a.ip.eql(b.ip);
}

/// Stable registry IDs and view/space/lease-scoped provisional identities are
/// the only host keys. Hostnames, PTR strings and raw IPs are never sufficient
/// to merge histories.
pub const HostKey = union(enum) {
    registered: RegistryId,
    provisional: ProvisionalKey,

    pub fn eql(self: HostKey, other: HostKey) bool {
        return hostKeyEql(self, other);
    }

    /// An explicit overlay takes precedence. The tag is decoded for view
    /// attribution only; a proxy and a direct client remain distinct keys.
    pub fn viewId(self: HostKey, overlay: ?VlanId) ?VlanId {
        if (overlay) |view| {
            if (view != types.view_unknown) return view;
        }
        return switch (self) {
            .registered => null,
            .provisional => |key| viewForSpace(key.space),
        };
    }
};

pub fn hostKeyEql(a: HostKey, b: HostKey) bool {
    return switch (a) {
        .registered => |aid| switch (b) {
            .registered => |bid| aid == bid,
            .provisional => false,
        },
        .provisional => |ap| switch (b) {
            .registered => false,
            .provisional => |bp| provisionalEql(ap, bp),
        },
    };
}

pub fn hostKeyLess(a: HostKey, b: HostKey) bool {
    return switch (a) {
        .registered => |aid| switch (b) {
            .registered => |bid| aid < bid,
            .provisional => true,
        },
        .provisional => |ap| switch (b) {
            .registered => false,
            .provisional => |bp| provisionalLess(ap, bp),
        },
    };
}

pub const LeaseBinding = struct {
    space: SpaceId,
    ip: IpKey,
    /// Trusted incarnation, nonzero and ordered within one observation tick.
    /// Across ticks it can be recycled; observation time takes precedence.
    epoch: u64,
    valid_until_ms: ClockMs,
    observed_at_ms: ClockMs = 0,
    registry_id: ?RegistryId = null,
    /// Untrusted display hints. They are accepted for API clarity and ignored
    /// for identity, merging, and transfer decisions.
    ptr_hint: ?[]const u8 = null,
    hostname_hint: ?[]const u8 = null,

    pub fn validateAt(self: *const LeaseBinding, now_ms: ClockMs) !void {
        if (self.epoch == 0) return error.InvalidLeaseEpoch;
        if (self.observed_at_ms > now_ms or now_ms >= self.valid_until_ms) return error.InvalidLease;
    }
};

pub const LeaseObserveResult = enum {
    inserted,
    renewed,
    replaced,
};

const BindingSlot = struct {
    used: bool = false,
    space: SpaceId = 0,
    ip: IpKey = .{ .v4 = .{ 0, 0, 0, 0 } },
    registry_id: ?RegistryId = null,
    lease_epoch: u64 = 0,
    effective_epoch: u64 = 0,
    // Separate identity retained for traffic observed after this lease expires.
    expired_epoch: u64 = 0,
    observed_at_ms: ClockMs = 0,
    valid_until_ms: ClockMs = 0,
    // Longest validity seen for this address, including superseded evidence.
    replay_until_ms: ClockMs = 0,

    fn matches(self: *const BindingSlot, space: SpaceId, ip: IpKey) bool {
        return self.lease_epoch != 0 and self.space == space and self.ip.eql(ip);
    }

    fn checkOrder(self: *const BindingSlot, binding: *const LeaseBinding) !void {
        if (binding.observed_at_ms > self.observed_at_ms) return;
        if (binding.observed_at_ms < self.observed_at_ms or binding.epoch < self.lease_epoch)
            return error.StaleLease;
        if (binding.epoch > self.lease_epoch) return;
        if (!self.used) return error.StaleLease;
        if (!sameOptionalRegistry(self.registry_id, binding.registry_id) or self.valid_until_ms != binding.valid_until_ms)
            return error.LeaseConflict;
    }
};

fn sameOptionalRegistry(a: ?RegistryId, b: ?RegistryId) bool {
    if (a) |av| {
        if (b) |bv| return av == bv;
        return false;
    }
    return b == null;
}

/// Bounded lease-backed identity directory. It is keyed by `(space, ip)` only;
/// PTR and hostname hints are never consulted. Expired or reassigned leases do
/// not inherit the previous identity's history.
pub const HostDirectory = struct {
    allocator: std.mem.Allocator,
    slots: []BindingSlot,
    count: usize = 0,
    // Monotonic incarnation counter retained across expiry/pruning so a
    // recycled caller lease epoch can never revive an old provisional history.
    next_incarnation: u64 = 1,
    // Once a slot holding a still-replayable predecessor is reused, require
    // newly introduced addresses to come from beyond this feed watermark.
    // This bounds replay state without retaining every historical address.
    forgotten_through_ms: ClockMs = 0,
    forgotten_until_ms: ClockMs = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !HostDirectory {
        if (capacity == 0) return error.InvalidCapacity;
        const slots = try allocator.alloc(BindingSlot, capacity);
        for (slots) |*slot| slot.* = .{};
        return .{ .allocator = allocator, .slots = slots, .count = 0, .next_incarnation = 1 };
    }

    pub fn deinit(self: *HostDirectory) void {
        if (self.slots.len > 0) self.allocator.free(self.slots);
        self.slots = &.{};
        self.count = 0;
    }

    fn leaseSlot(self: *HostDirectory, binding: *const LeaseBinding, now_ms: ClockMs) ?*BindingSlot {
        var vacant: ?*BindingSlot = null;
        var expired: ?*BindingSlot = null;
        for (self.slots) |*slot| {
            if (slot.matches(binding.space, binding.ip)) return slot;
            if (slot.lease_epoch == 0) {
                if (vacant == null) vacant = slot;
            } else if (!slot.used or now_ms >= slot.valid_until_ms) {
                // Prefer to recycle an address with no outstanding replay risk.
                if (expired == null or (expired.?.replay_until_ms > now_ms and slot.replay_until_ms <= now_ms))
                    expired = slot;
            }
        }
        return vacant orelse expired;
    }

    /// For synchronous evidence observed at the caller's current boot time.
    /// A feed that can deliver delayed evidence must supply its clock separately.
    pub fn observeLease(self: *HostDirectory, binding: LeaseBinding) !LeaseObserveResult {
        return self.observeLeaseAt(binding, binding.observed_at_ms);
    }

    /// Check time, order and capacity before changing any state. A service
    /// mirroring policy metadata must reserve its slot and check any additional
    /// same-version fields first, then commit that slot only on success here.
    pub fn observeLeaseAt(self: *HostDirectory, binding: LeaseBinding, now_ms: ClockMs) !LeaseObserveResult {
        try binding.validateAt(now_ms);
        const slot = self.leaseSlot(&binding, now_ms) orelse return error.DirectoryFull;
        const same_address = slot.matches(binding.space, binding.ip);
        if (same_address) {
            try slot.checkOrder(&binding);
            if (slot.used and now_ms < slot.valid_until_ms and
                sameOptionalRegistry(slot.registry_id, binding.registry_id) and
                (binding.registry_id != null or slot.lease_epoch == binding.epoch))
            {
                slot.observed_at_ms = binding.observed_at_ms;
                slot.lease_epoch = binding.epoch;
                slot.valid_until_ms = binding.valid_until_ms;
                slot.replay_until_ms = @max(slot.replay_until_ms, binding.valid_until_ms);
                return .renewed;
            }
        } else if (now_ms < self.forgotten_until_ms and binding.observed_at_ms <= self.forgotten_through_ms) {
            return error.StaleLease;
        }

        // Reserve both incarnations together. Even counter exhaustion must
        // leave the live binding, available capacity and replay fence intact.
        const needed: u64 = if (binding.registry_id == null) 2 else 1;
        if (self.next_incarnation > max_u64 - needed) return error.EpochExhausted;
        const result: LeaseObserveResult = if (same_address and slot.used) .replaced else .inserted;
        const replay_until = if (same_address) @max(slot.replay_until_ms, binding.valid_until_ms) else binding.valid_until_ms;
        if (!same_address and slot.replay_until_ms > now_ms) {
            self.forgotten_through_ms = if (self.forgotten_until_ms > now_ms)
                @max(self.forgotten_through_ms, slot.observed_at_ms)
            else
                slot.observed_at_ms;
            self.forgotten_until_ms = @max(self.forgotten_until_ms, slot.replay_until_ms);
        }
        if (!slot.used) self.count += 1;
        slot.* = .{
            .used = true,
            .space = binding.space,
            .ip = binding.ip,
            .registry_id = binding.registry_id,
            .lease_epoch = binding.epoch,
            .effective_epoch = if (binding.registry_id == null) self.next_incarnation else binding.epoch,
            .expired_epoch = self.next_incarnation + needed - 1,
            .observed_at_ms = binding.observed_at_ms,
            .valid_until_ms = binding.valid_until_ms,
            .replay_until_ms = replay_until,
        };
        self.next_incarnation += needed;
        return result;
    }

    /// Resolve a trusted `(space, source ip, now)` to a host key. A missing
    /// lease yields the stable unknown identity (epoch 0). An expired lease
    /// yields its retained post-expiry incarnation, never the active lease's
    /// identity or a different device's unknown history.
    pub fn resolve(self: *const HostDirectory, space: SpaceId, ip: IpKey, now_ms: ClockMs) HostKey {
        for (self.slots) |*slot| {
            if (slot.matches(space, ip)) {
                if (now_ms < slot.observed_at_ms) break;
                if (slot.used and now_ms < slot.valid_until_ms) {
                    if (slot.registry_id) |id| return .{ .registered = id };
                    return .{ .provisional = .{
                        .space = space,
                        .epoch = slot.effective_epoch,
                        .ip = ip,
                    } };
                }
                return .{ .provisional = .{ .space = space, .epoch = slot.expired_epoch, .ip = ip } };
            }
        }
        return .{ .provisional = .{ .space = space, .epoch = 0, .ip = ip } };
    }

    /// Release capacity and identity off-path. Keep only the address's order
    /// and post-expiry identity until reuse, even if an older lease outlives it.
    pub fn pruneExpired(self: *HostDirectory, now_ms: ClockMs) usize {
        var removed: usize = 0;
        for (self.slots) |*slot| {
            if (slot.used and now_ms >= slot.valid_until_ms) {
                slot.used = false;
                slot.registry_id = null;
                slot.effective_epoch = 0;
                self.count -= 1;
                removed += 1;
            }
        }
        return removed;
    }
};

// ---------------------------------------------------------------------------
// Configuration and auxiliary metrics.

pub const Config = struct {
    max_vlans: usize = 64,
    max_known_hosts: usize = 512,
    max_unknown_hosts: usize = 256,
    max_workers: usize = 16,
    max_pending: usize = 128,
    worker_max_entries: usize = 256,

    pub fn validate(self: Config) !void {
        if (self.max_vlans == 0 or
            self.max_known_hosts == 0 or
            self.max_unknown_hosts == 0 or
            self.max_workers == 0 or
            self.max_pending == 0 or
            self.worker_max_entries == 0)
        {
            return error.InvalidConfig;
        }
        if (self.max_workers > 0xFFFF) return error.InvalidConfig;
        if (self.max_known_hosts > std.math.maxInt(usize) - self.max_unknown_hosts) {
            return error.InvalidConfig;
        }
    }
};

pub const AuxCounters = struct {
    admitted: u64 = 0,
    malformed: u64 = 0,
    dropped: u64 = 0,
    internal_enrichment: u64 = 0,
    duplicate_terminal_rejected: u64 = 0,
    worker_overflow_events: u64 = 0,
    replayed_batches: u64 = 0,
    stale_epoch_batches: u64 = 0,
    sequence_gap_batches: u64 = 0,
    overflow_events: u64 = 0,

    fn addField(self: *AuxCounters, field: *u64, delta: u64) void {
        const sum = satAdd(field.*, delta);
        field.* = sum.value;
        if (sum.overflowed) self.overflow_events = satInc(self.overflow_events);
    }

    pub fn addAdmitted(self: *AuxCounters) void {
        self.addField(&self.admitted, 1);
    }

    pub fn addMalformed(self: *AuxCounters) void {
        self.addField(&self.malformed, 1);
    }

    pub fn addDropped(self: *AuxCounters) void {
        self.addField(&self.dropped, 1);
    }

    pub fn addInternalEnrichment(self: *AuxCounters) void {
        self.addField(&self.internal_enrichment, 1);
    }

    pub fn addDuplicateTerminal(self: *AuxCounters) void {
        self.addField(&self.duplicate_terminal_rejected, 1);
    }

    pub fn addWorkerOverflowEvent(self: *AuxCounters) void {
        self.addField(&self.worker_overflow_events, 1);
    }

    pub fn addReplayedBatch(self: *AuxCounters) void {
        self.addField(&self.replayed_batches, 1);
    }

    pub fn addStaleEpochBatch(self: *AuxCounters) void {
        self.addField(&self.stale_epoch_batches, 1);
    }

    pub fn addSequenceGapBatch(self: *AuxCounters) void {
        self.addField(&self.sequence_gap_batches, 1);
    }

    pub fn merge(self: *AuxCounters, other: AuxCounters) void {
        self.addField(&self.admitted, other.admitted);
        self.addField(&self.malformed, other.malformed);
        self.addField(&self.dropped, other.dropped);
        self.addField(&self.internal_enrichment, other.internal_enrichment);
        self.addField(&self.duplicate_terminal_rejected, other.duplicate_terminal_rejected);
        self.addField(&self.worker_overflow_events, other.worker_overflow_events);
        self.addField(&self.replayed_batches, other.replayed_batches);
        self.addField(&self.stale_epoch_batches, other.stale_epoch_batches);
        self.addField(&self.sequence_gap_batches, other.sequence_gap_batches);
        self.addField(&self.overflow_events, other.overflow_events);
    }
};

// ---------------------------------------------------------------------------
// Worker-local fixed-width counters, pending tickets and bounded flush batches.

const LocalSlot = struct {
    used: bool = false,
    // Dense first-observed position within the current unflushed batch.
    order: usize = 0,
    host: HostKey = .{ .registered = 0 },
    vlan: VlanId = 0,
    counter: Counter = .{},
};

const OverflowSlot = struct {
    used: bool = false,
    vlan: VlanId = 0,
    counter: Counter = .{},
};

const PendingSlot = struct {
    active: bool = false,
    host: HostKey = .{ .registered = 0 },
    vlan: VlanId = 0,
    generation: u64 = 0,
    admitted_at_ms: ClockMs = 0,
};

pub const Ticket = struct {
    worker_id: u16,
    epoch: u64,
    slot: usize,
    generation: u64,
};

pub const BatchEntry = struct {
    host: HostKey,
    vlan: VlanId,
    counter: Counter,
};

pub const OverflowEntry = struct {
    vlan: ?VlanId,
    counter: Counter,
};

pub const Batch = struct {
    epoch: u64,
    worker_id: u16,
    sequence: u64,
    entries: []const BatchEntry = &.{},
    overflow_entries: []const OverflowEntry = &.{},
    unscoped_overflow: Counter = .{},
    aux: AuxCounters = .{},

    pub fn deinit(self: *Batch, allocator: std.mem.Allocator) void {
        if (self.entries.len > 0) allocator.free(self.entries);
        if (self.overflow_entries.len > 0) allocator.free(self.overflow_entries);
        self.entries = &.{};
        self.overflow_entries = &.{};
    }
};

const LocalTarget = union(enum) {
    slot: *LocalSlot,
    overflow: *OverflowSlot,
    unscoped: *Counter,
};

fn hashU64(h0: u64, value: u64) u64 {
    var h = h0;
    var v = value;
    var i: usize = 0;
    while (i < 8) : (i += 1) {
        h ^= v & 0xFF;
        h *%= 1099511628211;
        v >>= 8;
    }
    return h;
}

fn hashBytes(h0: u64, bytes: []const u8) u64 {
    var h = h0;
    for (bytes) |byte| {
        h ^= @as(u64, byte);
        h *%= 1099511628211;
    }
    return h;
}

fn hashIp(h0: u64, ip: IpKey) u64 {
    var h = h0;
    switch (ip) {
        .v4 => |bytes| {
            h = hashU64(h, 4);
            h = hashBytes(h, &bytes);
        },
        .v6 => |bytes| {
            h = hashU64(h, 6);
            h = hashBytes(h, &bytes);
        },
    }
    return h;
}

fn hashHostKey(h0: u64, host: HostKey) u64 {
    var h = h0;
    switch (host) {
        .registered => |id| {
            h = hashU64(h, 1);
            h = hashU64(h, id);
        },
        .provisional => |p| {
            h = hashU64(h, 2);
            h = hashU64(h, @as(u64, p.space));
            h = hashU64(h, p.epoch);
            h = hashIp(h, p.ip);
        },
    }
    return h;
}

fn hashKey(host: HostKey, vlan: VlanId) u64 {
    var h: u64 = 14695981039346656037;
    h = hashHostKey(h, host);
    h = hashU64(h, @as(u64, vlan));
    return h;
}

/// A Worker is single-owner (one DNS worker thread). Its bounded local deltas
/// are flushed off the hot path into an ordered per-worker channel.
pub const Worker = struct {
    allocator: std.mem.Allocator,
    config: Config,
    epoch: u64,
    worker_id: u16,

    slots: []LocalSlot,
    slot_count: usize = 0,
    overflow_slots: []OverflowSlot,
    overflow_count: usize = 0,
    unscoped_overflow: Counter = .{},

    pending: []PendingSlot,
    aux_delta: AuxCounters = .{},
    next_batch_sequence: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config, epoch: u64, worker_id: u16) !Worker {
        try config.validate();
        if (@as(usize, worker_id) >= config.max_workers) return error.InvalidWorkerId;

        const slots = try allocator.alloc(LocalSlot, config.worker_max_entries);
        errdefer allocator.free(slots);
        for (slots) |*slot| slot.* = .{};

        const overflow_slots = try allocator.alloc(OverflowSlot, config.max_vlans);
        errdefer allocator.free(overflow_slots);
        for (overflow_slots) |*slot| slot.* = .{};

        const pending = try allocator.alloc(PendingSlot, config.max_pending);
        errdefer allocator.free(pending);
        for (pending) |*slot| slot.* = .{};

        return .{
            .allocator = allocator,
            .config = config,
            .epoch = epoch,
            .worker_id = worker_id,
            .slots = slots,
            .overflow_slots = overflow_slots,
            .pending = pending,
        };
    }

    pub fn deinit(self: *Worker) void {
        if (self.slots.len > 0) self.allocator.free(self.slots);
        if (self.overflow_slots.len > 0) self.allocator.free(self.overflow_slots);
        if (self.pending.len > 0) self.allocator.free(self.pending);
        self.slots = &.{};
        self.overflow_slots = &.{};
        self.pending = &.{};
        self.slot_count = 0;
        self.overflow_count = 0;
    }

    fn findSlot(self: *Worker, host: HostKey, vlan: VlanId) ?*LocalSlot {
        if (self.slots.len == 0) return null;
        const len_u64: u64 = @intCast(self.slots.len);
        var idx: usize = @intCast(hashKey(host, vlan) % len_u64);
        var probes: usize = 0;
        while (probes < self.slots.len) : (probes += 1) {
            const slot = &self.slots[idx];
            if (!slot.used) return null;
            if (slot.vlan == vlan and hostKeyEql(slot.host, host)) return slot;
            idx += 1;
            if (idx == self.slots.len) idx = 0;
        }
        return null;
    }

    fn localTarget(self: *Worker, host: HostKey, vlan: VlanId) LocalTarget {
        if (self.findSlot(host, vlan)) |slot| return .{ .slot = slot };

        if (self.slot_count < self.slots.len) {
            const len_u64: u64 = @intCast(self.slots.len);
            var idx: usize = @intCast(hashKey(host, vlan) % len_u64);
            var probes: usize = 0;
            while (probes < self.slots.len) : (probes += 1) {
                const slot = &self.slots[idx];
                if (!slot.used) {
                    slot.* = .{
                        .used = true,
                        .order = self.slot_count,
                        .host = host,
                        .vlan = vlan,
                        .counter = .{},
                    };
                    self.slot_count += 1;
                    return .{ .slot = slot };
                }
                idx += 1;
                if (idx == self.slots.len) idx = 0;
            }
        }

        // Bounded local table is full. Route to explicit per-VLAN overflow,
        // then to unattributed overflow rather than evicting known hosts.
        self.aux_delta.addWorkerOverflowEvent();
        for (self.overflow_slots) |*slot| {
            if (slot.used and slot.vlan == vlan) return .{ .overflow = slot };
        }
        for (self.overflow_slots) |*slot| {
            if (!slot.used) {
                slot.* = .{ .used = true, .vlan = vlan, .counter = .{} };
                self.overflow_count += 1;
                return .{ .overflow = slot };
            }
        }
        return .{ .unscoped = &self.unscoped_overflow };
    }

    fn addOutcomeLocal(self: *Worker, host: HostKey, vlan: VlanId, outcome: Outcome) void {
        switch (self.localTarget(host, vlan)) {
            .slot => |slot| slot.counter.addOutcome(outcome),
            .overflow => |slot| slot.counter.addOutcome(outcome),
            .unscoped => |counter| counter.addOutcome(outcome),
        }
    }

    fn addSendLocal(self: *Worker, host: HostKey, vlan: VlanId) void {
        switch (self.localTarget(host, vlan)) {
            .slot => |slot| slot.counter.addPhysicalSend(),
            .overflow => |slot| slot.counter.addPhysicalSend(),
            .unscoped => |counter| counter.addPhysicalSend(),
        }
    }

    fn pendingFor(self: *Worker, ticket: Ticket) !*PendingSlot {
        if (ticket.epoch != self.epoch or
            ticket.worker_id != self.worker_id or
            ticket.slot >= self.pending.len)
        {
            return error.InvalidTicket;
        }
        const slot = &self.pending[ticket.slot];
        if (slot.generation == 0 or slot.generation != ticket.generation) return error.InvalidTicket;
        if (!slot.active) return error.QuestionAlreadyCompleted;
        return slot;
    }

    /// Own the drop for every rejected admission. Callers must not also
    /// recordDropped on this error path; no ticket or outcome was created.
    pub fn admit(self: *Worker, host: HostKey, vlan: VlanId, now_ms: ClockMs) !Ticket {
        errdefer self.aux_delta.addDropped();
        var free_index: ?usize = null;
        for (self.pending, 0..) |slot, index| {
            if (!slot.active) {
                free_index = index;
                break;
            }
        }
        const index = free_index orelse return error.PendingTableFull;
        const slot = &self.pending[index];
        if (slot.generation == max_u64) return error.GenerationExhausted;
        const generation = slot.generation + 1;
        slot.* = .{
            .active = true,
            .host = host,
            .vlan = vlan,
            .generation = generation,
            .admitted_at_ms = now_ms,
        };
        self.aux_delta.addAdmitted();
        return .{
            .worker_id = self.worker_id,
            .epoch = self.epoch,
            .slot = index,
            .generation = slot.generation,
        };
    }

    pub fn recordUpstreamSend(self: *Worker, ticket: Ticket) !void {
        const slot = try self.pendingFor(ticket);
        self.addSendLocal(slot.host, slot.vlan);
    }

    /// Complete exactly one admitted question. A duplicate completion is
    /// rejected without touching any counter.
    pub fn complete(self: *Worker, ticket: Ticket, terminal: Terminal) !Outcome {
        const slot = self.pendingFor(ticket) catch |err| {
            if (err == error.QuestionAlreadyCompleted) {
                self.aux_delta.addDuplicateTerminal();
            }
            return err;
        };
        const outcome = resolveOutcome(terminal);
        self.addOutcomeLocal(slot.host, slot.vlan, outcome);
        slot.active = false;
        return outcome;
    }

    pub fn recordMalformed(self: *Worker) void {
        self.aux_delta.addMalformed();
    }

    /// Count a drop outside admit, e.g. a packet rejected before admission.
    pub fn recordDropped(self: *Worker) void {
        self.aux_delta.addDropped();
    }

    pub fn recordInternalEnrichment(self: *Worker) void {
        self.aux_delta.addInternalEnrichment();
    }

    pub fn pendingCount(self: *const Worker) usize {
        var count: usize = 0;
        for (self.pending) |slot| {
            if (slot.active) count += 1;
        }
        return count;
    }

    /// Flush local deltas into an immutable bounded batch and reset local
    /// counters. Allocation happens before mutation, so OOM leaves the worker
    /// intact. Active pending questions remain pending across the flush.
    pub fn flush(self: *Worker, allocator: std.mem.Allocator) !Batch {
        if (self.next_batch_sequence == max_u64) return error.SequenceExhausted;
        const next_sequence = self.next_batch_sequence + 1;

        const entries_len = self.slot_count;
        const overflow_len = self.overflow_count;
        const entries: []BatchEntry = if (entries_len == 0)
            &.{}
        else
            try allocator.alloc(BatchEntry, entries_len);
        errdefer if (entries.len > 0) allocator.free(entries);
        const overflow_entries: []OverflowEntry = if (overflow_len == 0)
            &.{}
        else
            try allocator.alloc(OverflowEntry, overflow_len);
        errdefer if (overflow_entries.len > 0) allocator.free(overflow_entries);

        // Preserve first-observed order so bounded central tables retain the
        // hosts the worker saw first rather than whichever hashes lowest.
        for (self.slots) |slot| {
            if (!slot.used) continue;
            entries[slot.order] = .{
                .host = slot.host,
                .vlan = slot.vlan,
                .counter = slot.counter,
            };
        }
        var overflow_index: usize = 0;
        for (self.overflow_slots) |slot| {
            if (!slot.used) continue;
            overflow_entries[overflow_index] = .{
                .vlan = slot.vlan,
                .counter = slot.counter,
            };
            overflow_index += 1;
        }

        const batch = Batch{
            .epoch = self.epoch,
            .worker_id = self.worker_id,
            .sequence = next_sequence,
            .entries = entries,
            .overflow_entries = overflow_entries,
            .unscoped_overflow = self.unscoped_overflow,
            .aux = self.aux_delta,
        };

        for (self.slots) |*slot| slot.* = .{};
        for (self.overflow_slots) |*slot| slot.* = .{};
        self.slot_count = 0;
        self.overflow_count = 0;
        self.unscoped_overflow = .{};
        self.aux_delta = .{};
        self.next_batch_sequence = next_sequence;
        return batch;
    }
};

// ---------------------------------------------------------------------------
// Bounded aggregator and snapshot model.

const HostEntry = struct {
    used: bool = false,
    key: HostKey = .{ .registered = 0 },
    counter: Counter = .{},
};

const HostTable = struct {
    entries: []HostEntry,
    count: usize = 0,

    fn init(allocator: std.mem.Allocator, capacity: usize) !HostTable {
        const entries = try allocator.alloc(HostEntry, capacity);
        for (entries) |*entry| entry.* = .{};
        return .{ .entries = entries, .count = 0 };
    }

    fn deinit(self: *HostTable, allocator: std.mem.Allocator) void {
        if (self.entries.len > 0) allocator.free(self.entries);
        self.entries = &.{};
        self.count = 0;
    }

    fn find(self: *HostTable, key: HostKey) ?*HostEntry {
        for (self.entries) |*entry| {
            if (entry.used and hostKeyEql(entry.key, key)) return entry;
        }
        return null;
    }

    fn findOrInsert(self: *HostTable, key: HostKey) ?*HostEntry {
        if (self.find(key)) |entry| return entry;
        if (self.count >= self.entries.len) return null;
        for (self.entries) |*entry| {
            if (!entry.used) {
                entry.* = .{ .used = true, .key = key, .counter = .{} };
                self.count += 1;
                return entry;
            }
        }
        return null;
    }
};

const VlanEntry = struct {
    used: bool = false,
    vlan: VlanId = 0,
    total: Counter = .{},
    host_overflow: Counter = .{},
};

const VlanTable = struct {
    entries: []VlanEntry,
    count: usize = 0,

    fn init(allocator: std.mem.Allocator, capacity: usize) !VlanTable {
        const entries = try allocator.alloc(VlanEntry, capacity);
        for (entries) |*entry| entry.* = .{};
        return .{ .entries = entries, .count = 0 };
    }

    fn deinit(self: *VlanTable, allocator: std.mem.Allocator) void {
        if (self.entries.len > 0) allocator.free(self.entries);
        self.entries = &.{};
        self.count = 0;
    }

    fn find(self: *VlanTable, vlan: VlanId) ?*VlanEntry {
        for (self.entries) |*entry| {
            if (entry.used and entry.vlan == vlan) return entry;
        }
        return null;
    }

    fn findOrInsert(self: *VlanTable, vlan: VlanId) ?*VlanEntry {
        if (self.find(vlan)) |entry| return entry;
        if (self.count >= self.entries.len) return null;
        for (self.entries) |*entry| {
            if (!entry.used) {
                entry.* = .{ .used = true, .vlan = vlan, .total = .{}, .host_overflow = .{} };
                self.count += 1;
                return entry;
            }
        }
        return null;
    }
};

const WorkerSequence = struct {
    last_sequence: u64 = 0,
};

pub const MergeStatus = enum {
    applied,
    applied_with_gap,
    duplicate,
    stale_epoch,
    invalid_worker,
    invalid_sequence,
};

pub const OverflowView = struct {
    host_overflow: CounterSnapshot = .{},
    vlan_overflow: CounterSnapshot = .{},
    host_table_rejections: u64 = 0,
    vlan_table_rejections: u64 = 0,
};

pub const HostView = struct {
    key: HostKey,
    counter: CounterSnapshot,
};

pub const VlanView = struct {
    vlan: VlanId,
    total: CounterSnapshot,
    host_overflow: CounterSnapshot = .{},
};

pub const SnapshotMeta = struct {
    epoch: u64 = 0,
    sequence: u64 = 0,
    window: TimeWindow = .{ .start_ms = 0, .end_ms = 0 },
    published_at_ms: u64 = 0,
    policy_revision: u64 = 0,
    policy_changed: bool = false,
    reason: PublishReason = .scheduled,

    pub fn freshness(self: SnapshotMeta, now_ms: u64, stale_after_ms: u64) Freshness {
        return freshnessOf(self, now_ms, stale_after_ms);
    }
};

pub const PublishReason = enum {
    scheduled,
    policy_change,
    forced_fresh,
};

pub const TimeWindow = struct {
    start_ms: u64,
    end_ms: u64,
};

pub const Freshness = enum {
    unavailable,
    fresh,
    stale,

    pub fn isAvailable(self: Freshness) bool {
        return self == .fresh;
    }
};

fn freshnessOf(meta: SnapshotMeta, now_ms: u64, stale_after_ms: u64) Freshness {
    if (now_ms < meta.published_at_ms) return .stale;
    const age = now_ms - meta.published_at_ms;
    if (stale_after_ms == 0 or age >= stale_after_ms) return .stale;
    return .fresh;
}

/// Evaluate snapshot freshness. A missing snapshot is unavailable; an overdue
/// or clock-regressed snapshot is stale and must not be treated as usable.
pub fn freshness(meta: ?SnapshotMeta, now_ms: u64, stale_after_ms: u64) Freshness {
    if (meta) |m| return freshnessOf(m, now_ms, stale_after_ms);
    return .unavailable;
}

/// Snapshot counters are cumulative within the aggregator epoch. The metadata
/// window identifies the publication/flush interval; it does not reset totals.
pub const Snapshot = struct {
    meta: SnapshotMeta,
    global: CounterSnapshot = .{},
    vlans: []VlanView = &.{},
    hosts: []HostView = &.{},
    overflow: OverflowView = .{},
    aux: AuxCounters = .{},
    pending: u64 = 0,

    pub fn deinit(self: *Snapshot, allocator: std.mem.Allocator) void {
        if (self.vlans.len > 0) allocator.free(self.vlans);
        if (self.hosts.len > 0) allocator.free(self.hosts);
        self.vlans = &.{};
        self.hosts = &.{};
    }

    pub fn freshness(self: *const Snapshot, now_ms: u64, stale_after_ms: u64) Freshness {
        return freshnessOf(self.meta, now_ms, stale_after_ms);
    }

    pub fn findHost(self: *const Snapshot, key: HostKey) ?*const HostView {
        for (self.hosts) |*host| {
            if (hostKeyEql(host.key, key)) return host;
        }
        return null;
    }

    pub fn findVlan(self: *const Snapshot, vlan: VlanId) ?*const VlanView {
        for (self.vlans) |*view| {
            if (view.vlan == vlan) return view;
        }
        return null;
    }

    fn sameCounts(a: CounterSnapshot, b: CounterSnapshot) bool {
        return a.queries == b.queries and
            a.forwarded == b.forwarded and
            a.cached == b.cached and
            a.blocked == b.blocked and
            a.local == b.local and
            a.coalesced == b.coalesced and
            a.failed == b.failed and
            a.denied == b.denied and
            a.physical_sends == b.physical_sends and
            a.queries_saturated == b.queries_saturated;
    }

    /// Verify exact partition reconciliation without saturation:
    /// global = sum(hosts) + host_overflow
    /// global = sum(VLAN totals) + vlan_overflow.
    pub fn reconcilesExact(self: *const Snapshot) bool {
        if (!self.global.exactReconciliation()) return false;

        var host_sum = Counter{};
        for (self.hosts) |host| {
            if (!host.counter.exactReconciliation()) return false;
            host_sum.merge(host.counter.toCounter());
        }
        host_sum.merge(self.overflow.host_overflow.toCounter());
        if (!Snapshot.sameCounts(host_sum.toSnapshot(), self.global)) return false;

        var vlan_sum = Counter{};
        for (self.vlans) |vlan| {
            if (!vlan.total.exactReconciliation()) return false;
            vlan_sum.merge(vlan.total.toCounter());
        }
        vlan_sum.merge(self.overflow.vlan_overflow.toCounter());
        if (!Snapshot.sameCounts(vlan_sum.toSnapshot(), self.global)) return false;

        return true;
    }
};

fn hostViewLess(a: HostView, b: HostView) bool {
    return hostKeyLess(a.key, b.key);
}

fn insertionSortHosts(hosts: []HostView) void {
    var i: usize = 1;
    while (i < hosts.len) : (i += 1) {
        const item = hosts[i];
        var j: usize = i;
        while (j > 0 and hostViewLess(item, hosts[j - 1])) : (j -= 1) {
            hosts[j] = hosts[j - 1];
        }
        hosts[j] = item;
    }
}

fn insertionSortVlans(vlans: []VlanView) void {
    var i: usize = 1;
    while (i < vlans.len) : (i += 1) {
        const item = vlans[i];
        var j: usize = i;
        while (j > 0 and item.vlan < vlans[j - 1].vlan) : (j -= 1) {
            vlans[j] = vlans[j - 1];
        }
        vlans[j] = item;
    }
}

pub const Aggregator = struct {
    allocator: std.mem.Allocator,
    config: Config,
    epoch: u64,

    known: HostTable,
    unknown: HostTable,
    vlans: VlanTable,
    workers: []WorkerSequence,

    global: Counter = .{},
    host_overflow: Counter = .{},
    vlan_overflow: Counter = .{},
    aux: AuxCounters = .{},
    host_table_rejections: u64 = 0,
    vlan_table_rejections: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config, epoch: u64) !Aggregator {
        try config.validate();

        var known = try HostTable.init(allocator, config.max_known_hosts);
        errdefer known.deinit(allocator);
        var unknown = try HostTable.init(allocator, config.max_unknown_hosts);
        errdefer unknown.deinit(allocator);
        var vlans = try VlanTable.init(allocator, config.max_vlans);
        errdefer vlans.deinit(allocator);
        const workers = try allocator.alloc(WorkerSequence, config.max_workers);
        errdefer allocator.free(workers);
        for (workers) |*worker| worker.* = .{};

        return .{
            .allocator = allocator,
            .config = config,
            .epoch = epoch,
            .known = known,
            .unknown = unknown,
            .vlans = vlans,
            .workers = workers,
        };
    }

    pub fn deinit(self: *Aggregator) void {
        self.known.deinit(self.allocator);
        self.unknown.deinit(self.allocator);
        self.vlans.deinit(self.allocator);
        if (self.workers.len > 0) self.allocator.free(self.workers);
        self.workers = &.{};
    }

    fn applyHostCounter(self: *Aggregator, host: HostKey, vlan: VlanId, counter: Counter) void {
        if (counter.isZero()) return;
        self.global.merge(counter);

        const vlan_entry = self.vlans.findOrInsert(vlan);
        if (vlan_entry) |entry| {
            entry.total.merge(counter);
        } else {
            self.vlan_overflow.merge(counter);
            self.vlan_table_rejections = satInc(self.vlan_table_rejections);
        }

        const table = switch (host) {
            .registered => &self.known,
            .provisional => &self.unknown,
        };
        if (table.findOrInsert(host)) |entry| {
            entry.counter.merge(counter);
        } else {
            self.host_overflow.merge(counter);
            self.host_table_rejections = satInc(self.host_table_rejections);
            if (vlan_entry) |entry| entry.host_overflow.merge(counter);
        }
    }

    fn applyOverflowEntry(self: *Aggregator, entry: OverflowEntry) void {
        if (entry.counter.isZero()) return;
        self.global.merge(entry.counter);
        self.host_overflow.merge(entry.counter);

        if (entry.vlan) |vlan| {
            const vlan_entry = self.vlans.findOrInsert(vlan);
            if (vlan_entry) |ve| {
                ve.total.merge(entry.counter);
                ve.host_overflow.merge(entry.counter);
            } else {
                self.vlan_overflow.merge(entry.counter);
                self.vlan_table_rejections = satInc(self.vlan_table_rejections);
            }
        } else {
            self.vlan_overflow.merge(entry.counter);
        }
    }

    /// Merge one worker batch exactly once from its ordered per-worker channel.
    /// Duplicate replay, stale epochs and invalid sequence numbers have no
    /// effect on counters; a forward gap is reported and the newer batch is
    /// retained.
    pub fn mergeBatch(self: *Aggregator, batch: *const Batch) MergeStatus {
        const worker_slot: usize = @intCast(batch.worker_id);
        if (worker_slot >= self.workers.len) return .invalid_worker;
        if (batch.epoch != self.epoch) {
            self.aux.addStaleEpochBatch();
            return .stale_epoch;
        }
        if (batch.sequence == 0) return .invalid_sequence;

        const sequence_state = &self.workers[worker_slot];
        if (batch.sequence <= sequence_state.last_sequence) {
            self.aux.addReplayedBatch();
            return .duplicate;
        }

        var gap = false;
        if (sequence_state.last_sequence == 0) {
            if (batch.sequence != 1) gap = true;
        } else if (batch.sequence != sequence_state.last_sequence + 1) {
            gap = true;
        }
        sequence_state.last_sequence = batch.sequence;
        if (gap) self.aux.addSequenceGapBatch();

        for (batch.entries) |entry| {
            self.applyHostCounter(entry.host, entry.vlan, entry.counter);
        }
        for (batch.overflow_entries) |entry| {
            self.applyOverflowEntry(entry);
        }
        self.applyOverflowEntry(.{ .vlan = null, .counter = batch.unscoped_overflow });
        self.aux.merge(batch.aux);

        return if (gap) .applied_with_gap else .applied;
    }

    pub fn snapshot(
        self: *const Aggregator,
        allocator: std.mem.Allocator,
        meta: SnapshotMeta,
    ) !Snapshot {
        const host_count = self.known.count + self.unknown.count;
        const vlan_count = self.vlans.count;
        const hosts: []HostView = if (host_count == 0)
            &.{}
        else
            try allocator.alloc(HostView, host_count);
        errdefer if (hosts.len > 0) allocator.free(hosts);
        const vlans: []VlanView = if (vlan_count == 0)
            &.{}
        else
            try allocator.alloc(VlanView, vlan_count);
        errdefer if (vlans.len > 0) allocator.free(vlans);

        var host_index: usize = 0;
        for (self.known.entries) |entry| {
            if (!entry.used) continue;
            hosts[host_index] = .{
                .key = entry.key,
                .counter = entry.counter.toSnapshot(),
            };
            host_index += 1;
        }
        for (self.unknown.entries) |entry| {
            if (!entry.used) continue;
            hosts[host_index] = .{
                .key = entry.key,
                .counter = entry.counter.toSnapshot(),
            };
            host_index += 1;
        }
        insertionSortHosts(hosts);

        var vlan_index: usize = 0;
        for (self.vlans.entries) |entry| {
            if (!entry.used) continue;
            vlans[vlan_index] = .{
                .vlan = entry.vlan,
                .total = entry.total.toSnapshot(),
                .host_overflow = entry.host_overflow.toSnapshot(),
            };
            vlan_index += 1;
        }
        insertionSortVlans(vlans);

        const closed_queries = self.global.querySum().value;
        const pending: u64 = if (self.aux.admitted > closed_queries)
            self.aux.admitted - closed_queries
        else
            0;

        return .{
            .meta = meta,
            .global = self.global.toSnapshot(),
            .vlans = vlans,
            .hosts = hosts,
            .overflow = .{
                .host_overflow = self.host_overflow.toSnapshot(),
                .vlan_overflow = self.vlan_overflow.toSnapshot(),
                .host_table_rejections = self.host_table_rejections,
                .vlan_table_rejections = self.vlan_table_rejections,
            },
            .aux = self.aux,
            .pending = pending,
        };
    }
};

// ---------------------------------------------------------------------------
// Snapshot scheduling, policy-change signaling and sequence recovery.

pub const SnapshotConfig = struct {
    interval_ms: u64 = 1000,
    stale_after_ms: u64 = 2500,

    pub fn validate(self: SnapshotConfig) !void {
        if (self.interval_ms == 0 or self.stale_after_ms == 0) return error.InvalidConfig;
    }
};

pub const SequenceStatus = enum {
    ok,
    duplicate,
    out_of_order,
    gap,
    epoch_mismatch,
    invalid,
};

pub const SnapshotTracker = struct {
    epoch: u64,
    config: SnapshotConfig,
    policy_revision: u64 = 0,
    next_sequence: u64 = 1,
    last_published_ms: ?u64 = null,
    last_published_meta: ?SnapshotMeta = null,
    policy_dirty: bool = false,
    last_policy_change_ms: ?u64 = null,
    force_fresh: bool = false,
    observed_epoch: ?u64 = null,
    last_observed_sequence: u64 = 0,

    pub fn init(epoch: u64, config: SnapshotConfig, policy_revision: u64) !SnapshotTracker {
        try config.validate();
        return .{
            .epoch = epoch,
            .config = config,
            .policy_revision = policy_revision,
        };
    }

    pub fn markPolicyChanged(self: *SnapshotTracker, revision: u64, now_ms: u64) void {
        self.policy_revision = revision;
        self.policy_dirty = true;
        self.last_policy_change_ms = now_ms;
    }

    pub fn requestFreshSnapshot(self: *SnapshotTracker) void {
        self.force_fresh = true;
    }

    pub fn needsFreshSnapshot(self: *const SnapshotTracker) bool {
        return self.force_fresh;
    }

    pub fn dueReason(self: *const SnapshotTracker, now_ms: u64) ?PublishReason {
        if (self.policy_dirty) return .policy_change;
        if (self.force_fresh) return .forced_fresh;
        if (self.last_published_ms) |last| {
            if (now_ms < last) return .scheduled;
            if (now_ms - last >= self.config.interval_ms) return .scheduled;
            return null;
        }
        return .scheduled;
    }

    pub fn shouldPublish(self: *const SnapshotTracker, now_ms: u64) bool {
        return self.dueReason(now_ms) != null;
    }

    pub fn publish(
        self: *SnapshotTracker,
        now_ms: u64,
        window_start_ms: u64,
        window_end_ms: u64,
    ) !SnapshotMeta {
        if (window_end_ms < window_start_ms) return error.InvalidWindow;
        if (self.next_sequence == 0) return error.SequenceExhausted;

        const reason: PublishReason = if (self.policy_dirty)
            .policy_change
        else if (self.force_fresh)
            .forced_fresh
        else
            .scheduled;

        const sequence = self.next_sequence;
        if (sequence == max_u64) {
            self.next_sequence = 0;
        } else {
            self.next_sequence = sequence + 1;
        }

        const meta = SnapshotMeta{
            .epoch = self.epoch,
            .sequence = sequence,
            .window = .{ .start_ms = window_start_ms, .end_ms = window_end_ms },
            .published_at_ms = now_ms,
            .policy_revision = self.policy_revision,
            .policy_changed = reason == .policy_change,
            .reason = reason,
        };
        self.last_published_ms = now_ms;
        self.last_published_meta = meta;
        self.policy_dirty = false;
        self.force_fresh = false;
        return meta;
    }

    /// Supervise delivered snapshot sequence numbers. A gap or foreign epoch
    /// requests an immediate fresh snapshot; duplicates/out-of-order snapshots
    /// are not reapplied.
    pub fn observe(self: *SnapshotTracker, meta: SnapshotMeta) SequenceStatus {
        if (meta.sequence == 0) return .invalid;
        if (meta.epoch != self.epoch) {
            self.force_fresh = true;
            return .epoch_mismatch;
        }
        if (self.observed_epoch == null) {
            self.observed_epoch = meta.epoch;
            if (meta.sequence == 1) {
                self.last_observed_sequence = 1;
                return .ok;
            }
            self.last_observed_sequence = meta.sequence;
            self.force_fresh = true;
            return .gap;
        }
        if (meta.sequence <= self.last_observed_sequence) {
            if (meta.sequence == self.last_observed_sequence) return .duplicate;
            return .out_of_order;
        }
        if (meta.sequence != self.last_observed_sequence + 1) {
            self.last_observed_sequence = meta.sequence;
            self.force_fresh = true;
            return .gap;
        }
        self.last_observed_sequence = meta.sequence;
        return .ok;
    }

    pub fn freshness(self: *const SnapshotTracker, now_ms: u64) Freshness {
        if (self.last_published_meta) |meta| {
            return freshnessOf(meta, now_ms, self.config.stale_after_ms);
        }
        return .unavailable;
    }
};

// ---------------------------------------------------------------------------
// Stable top-N host ranking.

pub const HostMetric = enum {
    queries,
    forwarded,
    cached,
    blocked,
    local,
    coalesced,
    failed,
    denied,
    physical_sends,
};

pub fn hostMetricValue(counter: CounterSnapshot, metric: HostMetric) u64 {
    return switch (metric) {
        .queries => counter.queries,
        .forwarded => counter.forwarded,
        .cached => counter.cached,
        .blocked => counter.blocked,
        .local => counter.local,
        .coalesced => counter.coalesced,
        .failed => counter.failed,
        .denied => counter.denied,
        .physical_sends => counter.physical_sends,
    };
}

pub const HostRank = struct {
    key: HostKey,
    value: u64,
};

fn rankLess(a: HostRank, b: HostRank) bool {
    if (a.value != b.value) return a.value > b.value;
    return hostKeyLess(a.key, b.key);
}

fn insertionSortRanks(ranks: []HostRank) void {
    var i: usize = 1;
    while (i < ranks.len) : (i += 1) {
        const item = ranks[i];
        var j: usize = i;
        while (j > 0 and rankLess(item, ranks[j - 1])) : (j -= 1) {
            ranks[j] = ranks[j - 1];
        }
        ranks[j] = item;
    }
}

/// Deterministic top-N host ranking: value descending, then HostKey ascending.
pub fn rankTopHosts(
    allocator: std.mem.Allocator,
    snapshot: *const Snapshot,
    metric: HostMetric,
    limit: usize,
) ![]HostRank {
    const n = @min(limit, snapshot.hosts.len);
    if (n == 0) return try allocator.alloc(HostRank, 0);

    const all = try allocator.alloc(HostRank, snapshot.hosts.len);
    defer allocator.free(all);
    for (snapshot.hosts, 0..) |host, index| {
        all[index] = .{
            .key = host.key,
            .value = hostMetricValue(host.counter, metric),
        };
    }
    insertionSortRanks(all);

    const result = try allocator.alloc(HostRank, n);
    @memcpy(result, all[0..n]);
    return result;
}

// ---------------------------------------------------------------------------
// Local-day calendar windows (Europe/Paris DST) and minute aggregation.

pub const SECOND_MS: i64 = 1_000;
pub const MINUTE_MS: i64 = 60_000;
pub const HOUR_MS: i64 = 3_600_000;
pub const DAY_MS: i64 = 86_400_000;

pub const TimeZone = enum {
    utc,
    europe_paris,
};

pub const CivilDate = struct {
    year: i32,
    month: u8,
    day: u8,
};

pub const DayWindow = struct {
    date: CivilDate,
    start_ms: WallMs,
    end_ms: WallMs,
    timezone: TimeZone,

    pub fn durationMs(self: DayWindow) i64 {
        return self.end_ms - self.start_ms;
    }
};

fn floorDiv(a: i64, b: i64) i64 {
    // b is always positive in this module.
    var q = @divTrunc(a, b);
    const r = @rem(a, b);
    if (r < 0) q -= 1;
    return q;
}

fn daysFromCivil(year_in: i64, month: i64, day: i64) i64 {
    var y: i64 = year_in;
    if (month <= 2) y -= 1;
    const era = floorDiv(y, 400);
    const yoe = y - era * 400;
    const mp = month + (if (month > 2) @as(i64, -3) else @as(i64, 9));
    const doy = @divTrunc(153 * mp + 2, 5) + day - 1;
    const doe = yoe * 365 + @divTrunc(yoe, 4) - @divTrunc(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

fn civilFromDays(days_in: i64) CivilDate {
    const z = days_in + 719468;
    const era = floorDiv(z, 146097);
    const doe = z - era * 146097;
    const yoe = @divTrunc(doe - @divTrunc(doe, 1460) + @divTrunc(doe, 36524) - @divTrunc(doe, 146096), 365);
    var y: i64 = yoe + era * 400;
    const doy = doe - (365 * yoe + @divTrunc(yoe, 4) - @divTrunc(yoe, 100));
    const mp = @divTrunc(5 * doy + 2, 153);
    const d = doy - @divTrunc(153 * mp + 2, 5) + 1;
    const m: i64 = mp + (if (mp < 10) @as(i64, 3) else @as(i64, -9));
    if (m <= 2) y += 1;
    return .{
        .year = @intCast(y),
        .month = @intCast(m),
        .day = @intCast(d),
    };
}

fn isLeapYear(year: i64) bool {
    if (@rem(year, 4) != 0) return false;
    if (@rem(year, 100) != 0) return true;
    return @rem(year, 400) == 0;
}

fn daysInMonth(year: i64, month: i64) i64 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeapYear(year)) 29 else 28,
        else => 30,
    };
}

fn lastSundayDay(year: i64, month: i64) i64 {
    const last_day = daysInMonth(year, month);
    const days = daysFromCivil(year, month, last_day);
    // 1970-01-01 was Thursday (4 with Sunday = 0).
    const weekday = @mod(days + 4, 7);
    const back = weekday;
    return last_day - back;
}

fn parisOffsetMs(utc_ms: i64) i64 {
    const utc_day = floorDiv(utc_ms, DAY_MS);
    const date = civilFromDays(utc_day);
    const year: i64 = date.year;

    const spring_day = daysFromCivil(year, 3, lastSundayDay(year, 3));
    const autumn_day = daysFromCivil(year, 10, lastSundayDay(year, 10));
    const spring_ms = spring_day * DAY_MS + HOUR_MS; // 01:00 UTC
    const autumn_ms = autumn_day * DAY_MS + HOUR_MS;
    if (utc_ms >= spring_ms and utc_ms < autumn_ms) return 2 * HOUR_MS;
    return HOUR_MS;
}

fn offsetForZone(tz: TimeZone, utc_ms: i64) i64 {
    return switch (tz) {
        .utc => 0,
        .europe_paris => parisOffsetMs(utc_ms),
    };
}

fn localMidnightUtc(local_day: i64, tz: TimeZone) i64 {
    const local_wall_ms = local_day * DAY_MS;
    switch (tz) {
        .utc => return local_wall_ms,
        .europe_paris => {
            const guess_utc = local_wall_ms - HOUR_MS;
            var offset = offsetForZone(tz, guess_utc);
            var utc = local_wall_ms - offset;
            var iteration: usize = 0;
            while (iteration < 3) : (iteration += 1) {
                const next_offset = offsetForZone(tz, utc);
                if (next_offset == offset) break;
                offset = next_offset;
                utc = local_wall_ms - offset;
            }
            return utc;
        },
    }
}

fn dayWindowForLocalDay(local_day: i64, tz: TimeZone) DayWindow {
    const start_ms = localMidnightUtc(local_day, tz);
    const end_ms = localMidnightUtc(local_day + 1, tz);
    return .{
        .date = civilFromDays(local_day),
        .start_ms = start_ms,
        .end_ms = end_ms,
        .timezone = tz,
    };
}

/// Return the half-open local calendar day containing `utc_ms`.
pub fn dayWindow(utc_ms: WallMs, tz: TimeZone) DayWindow {
    const offset = offsetForZone(tz, utc_ms);
    const local_ms = utc_ms + offset;
    const local_day = floorDiv(local_ms, DAY_MS);
    return dayWindowForLocalDay(local_day, tz);
}

pub const MinuteConfig = struct {
    max_buckets: usize = 2048,
    max_sources_per_bucket: usize = 8,

    pub fn validate(self: MinuteConfig) !void {
        if (self.max_buckets == 0 or self.max_sources_per_bucket == 0) return error.InvalidConfig;
        if (self.max_buckets > std.math.maxInt(usize) / self.max_sources_per_bucket) {
            return error.InvalidConfig;
        }
    }
};

pub const MinuteRecord = struct {
    bucket_start_ms: WallMs,
    epoch: u64 = 0,
    source_id: u16 = 0,
    revision: u64 = 0,
    counts: Counter = .{},
};

pub const MinuteMergeStatus = enum {
    applied,
    replaced,
    duplicate,
    stale_revision,
    capacity_exceeded,
    invalid_bucket,
};

const SourceContribution = struct {
    epoch: u64 = 0,
    source_id: u16 = 0,
    revision: u64 = 0,
    counts: Counter = .{},
};

const MinuteBucketSlot = struct {
    used: bool = false,
    start_ms: WallMs = 0,
    source_base: usize = 0,
    source_count: usize = 0,
};

pub const WallWindow = struct {
    start_ms: WallMs,
    end_ms: WallMs,
};

pub const WindowAggregate = struct {
    window: WallWindow,
    counters: CounterSnapshot = .{},
    buckets_present: u64 = 0,
    buckets_expected: u64 = 0,
    missing_intervals: u64 = 0,
    complete: bool = false,
};

pub const WindowError = error{
    InvalidWindow,
    UnalignedWindow,
};

/// Bounded, allocation-free-on-merge minute store. Each bucket keeps at most
/// `max_sources_per_bucket` source contributions keyed by (epoch, source_id),
/// and each source revision replaces its own contribution. Replaying a record
/// is idempotent; capacity exhaustion is reported explicitly.
pub const MinuteStore = struct {
    allocator: std.mem.Allocator,
    config: MinuteConfig,
    buckets: []MinuteBucketSlot,
    sources: []SourceContribution,
    bucket_count: usize = 0,

    overflow_records: u64 = 0,
    invalid_records: u64 = 0,
    duplicate_records: u64 = 0,
    stale_records: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: MinuteConfig) !MinuteStore {
        try config.validate();
        const buckets = try allocator.alloc(MinuteBucketSlot, config.max_buckets);
        errdefer allocator.free(buckets);
        for (buckets) |*bucket| bucket.* = .{};
        const source_capacity = config.max_buckets * config.max_sources_per_bucket;
        const sources = try allocator.alloc(SourceContribution, source_capacity);
        errdefer allocator.free(sources);
        for (sources) |*source| source.* = .{};
        return .{
            .allocator = allocator,
            .config = config,
            .buckets = buckets,
            .sources = sources,
        };
    }

    pub fn deinit(self: *MinuteStore) void {
        if (self.buckets.len > 0) self.allocator.free(self.buckets);
        if (self.sources.len > 0) self.allocator.free(self.sources);
        self.buckets = &.{};
        self.sources = &.{};
        self.bucket_count = 0;
    }

    fn findBucket(self: *MinuteStore, start_ms: WallMs) ?*MinuteBucketSlot {
        for (self.buckets) |*bucket| {
            if (bucket.used and bucket.start_ms == start_ms) return bucket;
        }
        return null;
    }

    pub fn mergeRecord(self: *MinuteStore, record: MinuteRecord) MinuteMergeStatus {
        if (@rem(record.bucket_start_ms, MINUTE_MS) != 0) {
            self.invalid_records = satInc(self.invalid_records);
            return .invalid_bucket;
        }

        var bucket: *MinuteBucketSlot = undefined;
        if (self.findBucket(record.bucket_start_ms)) |existing| {
            bucket = existing;
        } else {
            if (self.bucket_count >= self.buckets.len) {
                self.overflow_records = satInc(self.overflow_records);
                return .capacity_exceeded;
            }
            var free_index: ?usize = null;
            for (self.buckets, 0..) |candidate, index| {
                if (!candidate.used) {
                    free_index = index;
                    break;
                }
            }
            const index = free_index orelse {
                self.overflow_records = satInc(self.overflow_records);
                return .capacity_exceeded;
            };
            const base = index * self.config.max_sources_per_bucket;
            for (self.sources[base .. base + self.config.max_sources_per_bucket]) |*source| {
                source.* = .{};
            }
            bucket = &self.buckets[index];
            bucket.* = .{
                .used = true,
                .start_ms = record.bucket_start_ms,
                .source_base = base,
                .source_count = 0,
            };
            self.bucket_count += 1;
        }

        var source_index: usize = 0;
        while (source_index < bucket.source_count) : (source_index += 1) {
            const source = &self.sources[bucket.source_base + source_index];
            if (source.epoch != record.epoch or source.source_id != record.source_id) continue;

            if (record.revision == source.revision) {
                self.duplicate_records = satInc(self.duplicate_records);
                return .duplicate;
            }
            if (record.revision < source.revision) {
                self.stale_records = satInc(self.stale_records);
                return .stale_revision;
            }
            source.revision = record.revision;
            source.counts = record.counts;
            return .replaced;
        }

        if (bucket.source_count >= self.config.max_sources_per_bucket) {
            self.overflow_records = satInc(self.overflow_records);
            return .capacity_exceeded;
        }
        const source = &self.sources[bucket.source_base + bucket.source_count];
        source.* = .{
            .epoch = record.epoch,
            .source_id = record.source_id,
            .revision = record.revision,
            .counts = record.counts,
        };
        bucket.source_count += 1;
        return .applied;
    }

    pub fn bucketCounters(self: *const MinuteStore, start_ms: WallMs) ?Counter {
        for (self.buckets) |bucket| {
            if (!bucket.used or bucket.start_ms != start_ms) continue;
            var total = Counter{};
            var i: usize = 0;
            while (i < bucket.source_count) : (i += 1) {
                total.merge(self.sources[bucket.source_base + i].counts);
            }
            return total;
        }
        return null;
    }

    pub fn queryWindow(self: *const MinuteStore, start_ms: WallMs, end_ms: WallMs) WindowError!WindowAggregate {
        if (end_ms <= start_ms) return error.InvalidWindow;
        if (@rem(start_ms, MINUTE_MS) != 0 or @rem(end_ms, MINUTE_MS) != 0) {
            return error.UnalignedWindow;
        }
        const span: i128 = @as(i128, end_ms) - @as(i128, start_ms);
        const expected_i128 = @divTrunc(span, @as(i128, MINUTE_MS));
        if (expected_i128 <= 0 or expected_i128 > @as(i128, max_u64)) return error.InvalidWindow;
        const expected: u64 = @intCast(expected_i128);

        var aggregate = Counter{};
        var present: u64 = 0;
        for (self.buckets) |bucket| {
            if (!bucket.used) continue;
            if (bucket.start_ms < start_ms or bucket.start_ms >= end_ms) continue;
            present = satInc(present);
            var i: usize = 0;
            while (i < bucket.source_count) : (i += 1) {
                aggregate.merge(self.sources[bucket.source_base + i].counts);
            }
        }
        const missing: u64 = if (expected >= present) expected - present else 0;
        return .{
            .window = .{ .start_ms = start_ms, .end_ms = end_ms },
            .counters = aggregate.toSnapshot(),
            .buckets_present = present,
            .buckets_expected = expected,
            .missing_intervals = missing,
            .complete = missing == 0,
        };
    }

    pub fn queryLocalDay(
        self: *const MinuteStore,
        utc_ms: WallMs,
        tz: TimeZone,
    ) WindowError!WindowAggregate {
        const window = dayWindow(utc_ms, tz);
        return self.queryWindow(window.start_ms, window.end_ms);
    }
};
