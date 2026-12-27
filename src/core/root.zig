// Single-owner core state engine, command pipeline, policy and timers.
const std = @import("std");
const home = @import("home");

pub const state = @import("state.zig");
pub const policy = @import("policy.zig");
pub const commands = @import("commands.zig");
pub const timers = @import("timers.zig");

pub const StateStore = state.StateStore;
pub const Policy = policy.Policy;
pub const CommandPipeline = commands.CommandPipeline;
pub const TimerService = timers.TimerService;
pub const Ports = commands.Ports;
pub const Persistence = commands.Persistence;
pub const DriverExecutor = commands.DriverExecutor;
pub const Readback = commands.Readback;
pub const ReadbackResult = commands.ReadbackResult;
pub const ReadbackStatus = commands.ReadbackStatus;
pub const ExecutionRequest = commands.ExecutionRequest;
pub const CommandRequest = commands.CommandRequest;
pub const CommandOutcome = commands.CommandOutcome;
pub const CommandRecord = commands.CommandRecord;
pub const CommandStatus = commands.CommandStatus;
pub const OwnedValue = commands.OwnedValue;
pub const Actor = policy.Actor;
pub const Principal = policy.Principal;
pub const Channel = policy.Channel;
pub const PrincipalKind = policy.PrincipalKind;
pub const Reason = policy.Reason;

pub const Config = struct {
    max_observations: usize = 1024,
    max_observation_bytes: usize = 256 * 1024,
    max_pending_commands: usize = 64,
    max_pending_command_bytes: usize = 128 * 1024,
    dedup_retention_ms: u64 = 24 * 60 * 60 * 1000,
    readback_max_age_ms: u64 = 10 * 1000,
    max_timers: usize = 1024,
    max_cause_depth: usize = timers.CauseChain.max_depth,
    max_fires_per_poll: usize = 64,
};

pub const ObservationKind = enum {
    measurement,
    event,
};

pub const EnqueueResult = enum {
    queued,
    coalesced,
};

pub const EnqueueError = error{
    UnknownTarget,
    Unavailable,
    InvalidValue,
    Busy,
    OutOfMemory,
};

pub const PendingObservation = struct {
    capability: home.PublicId,
    value: commands.OwnedValue,
    quality: home.Quality,
    observed_utc_ms: u64,
    receipt_mono_ms: u64,
    source: home.Source,
    kind: ObservationKind,
    coalescable: bool = false,
    /// Owned until the queue entry is drained. Never part of projected state.
    vendor_event_id: []const u8 = &.{},

    pub fn bytes(self: *const PendingObservation) usize {
        return @sizeOf(PendingObservation) + self.value.memoryBytes() + self.vendor_event_id.len;
    }
};

const ObservationQueue = struct {
    storage: std.ArrayListUnmanaged(PendingObservation) = .empty,
    // Only this live suffix owns event IDs. Hooks can inspect, replace or
    // append rows while an earlier observation is being dispatched.
    items: []PendingObservation = &.{},

    fn deinit(self: *ObservationQueue, allocator: std.mem.Allocator) void {
        for (self.items) |*pending| allocator.free(pending.vendor_event_id);
        self.storage.deinit(allocator);
    }

    fn pendingMeasurement(self: *const ObservationQueue, store: *StateStore, capability: *state.Capability) ?*PendingObservation {
        const slot = capability.pending_measurement_slot orelse return null;
        const storage = self.storage.items;
        const head = storage.len - self.items.len;
        if (slot >= head and slot < storage.len) {
            const pending = &storage[slot];
            if (pending.coalescable and pending.capability.eql(capability.id)) return pending;
        }

        // Compaction or rule-input partitioning can move many rows at once.
        // Repair all live hints on the first miss, not once per replacement.
        capability.pending_measurement_slot = null;
        for (self.items, head..) |*pending, index| {
            if (!pending.coalescable) continue;
            const target = store.capabilityById(pending.capability) orelse continue;
            target.pending_measurement_slot = index;
        }
        const repaired = capability.pending_measurement_slot orelse return null;
        return &storage[repaired];
    }

    fn append(self: *ObservationQueue, allocator: std.mem.Allocator, entry: PendingObservation) !usize {
        const storage = &self.storage;
        // Reclaim the consumed prefix before an append would grow the buffer.
        if (storage.items.len == storage.capacity and self.items.len < storage.items.len) {
            std.mem.copyForwards(PendingObservation, storage.items[0..self.items.len], self.items);
            storage.items.len = self.items.len;
        }
        const head = storage.items.len - self.items.len;
        try storage.append(allocator, entry);
        self.items = storage.items[head..];
        return storage.items.len - 1;
    }

    fn popFirst(self: *ObservationQueue) ?PendingObservation {
        if (self.items.len == 0) return null;
        const entry = self.items[0];
        self.items = self.items[1..];
        if (self.items.len == 0) self.storage.clearRetainingCapacity();
        return entry;
    }
};

pub const Stats = struct {
    observations_enqueued: u64 = 0,
    observations_applied: u64 = 0,
    observations_coalesced: u64 = 0,
    observations_dropped: u64 = 0,
    observations_rejected: u64 = 0,
    observation_gaps: u64 = 0,
    observation_queue_high_water: usize = 0,
    rule_evaluations: u64 = 0,
    timers_fired: u64 = 0,
};

pub const RuleId = [16]u8;

pub const CauseRecord = struct {
    cause_id: u64 = 0,
    rule_id: RuleId = @splat(0),
    trigger: home.PublicId = home.PublicId.nil(),
    trigger_revision: u64 = 0,
    value: commands.OwnedValue = .{},
    source: home.Source = .unknown,
    observed_utc_ms: u64 = 0,
    evaluated_mono_ms: u64 = 0,
    /// Correlation key for the bounded in-memory cause log, never projected.
    vendor_event_fingerprint: ?[32]u8 = null,
};

pub const RuleInvocation = struct {
    rule_id: RuleId,
    trigger: home.PublicId,
    handle: home.Handle,
    value: home.Value,
    quality: home.Quality,
    source: home.Source,
    revision: u64,
    observed_utc_ms: u64,
    cause: CauseRecord,
    /// Borrowed for the synchronous hook only, not persisted or replicated.
    vendor_event_id: []const u8 = &.{},
};

pub const RuleHook = *const fn (ctx: ?*anyopaque, invocation: *const RuleInvocation) void;

const RuleEntry = struct {
    id: RuleId,
    triggers: []home.PublicId,
    hook: ?RuleHook,
    ctx: ?*anyopaque,
};

pub const RuleIndex = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayListUnmanaged(RuleEntry) = .empty,
    dependencies: std.AutoHashMapUnmanaged(u128, std.ArrayListUnmanaged(usize)) = .empty,
    cause_log: std.ArrayListUnmanaged(CauseRecord) = .empty,
    max_cause_log: usize = 256,
    next_cause_id: u64 = 1,
    evaluations: u64 = 0,

    pub fn init(allocator: std.mem.Allocator) RuleIndex {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RuleIndex) void {
        const allocator = self.allocator;
        for (self.entries.items) |entry| allocator.free(entry.triggers);
        self.entries.deinit(allocator);
        var iterator = self.dependencies.iterator();
        while (iterator.next()) |entry| {
            entry.value_ptr.deinit(allocator);
        }
        self.dependencies.deinit(allocator);
        self.cause_log.deinit(allocator);
    }

    pub fn registerRule(
        self: *RuleIndex,
        id: RuleId,
        triggers: []const home.PublicId,
        hook: ?RuleHook,
        ctx: ?*anyopaque,
    ) !void {
        const allocator = self.allocator;
        const trigger_copy = try allocator.dupe(home.PublicId, triggers);
        errdefer allocator.free(trigger_copy);
        const entry_index = self.entries.items.len;
        try self.entries.append(allocator, .{
            .id = id,
            .triggers = trigger_copy,
            .hook = hook,
            .ctx = ctx,
        });
        for (trigger_copy) |trigger| {
            const key = @as(u128, @bitCast(trigger.bytes));
            const gop = try self.dependencies.getOrPut(allocator, key);
            if (!gop.found_existing) {
                gop.value_ptr.* = .empty;
            }
            var duplicate = false;
            for (gop.value_ptr.items) |existing| {
                if (existing == entry_index) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                gop.value_ptr.append(allocator, entry_index) catch |err| {
                    // Leave already-added dependencies intact; the entry is
                    // still registered and can be cleaned up on deinit.
                    return err;
                };
            }
        }
    }

    fn storeCause(self: *RuleIndex, cause: CauseRecord) void {
        if (self.max_cause_log == 0) return;
        if (self.cause_log.items.len >= self.max_cause_log) {
            _ = self.cause_log.orderedRemove(0);
        }
        self.cause_log.append(self.allocator, cause) catch {};
    }

    pub fn evaluate(
        self: *RuleIndex,
        trigger: home.PublicId,
        handle: home.Handle,
        value: home.Value,
        quality: home.Quality,
        source: home.Source,
        revision: u64,
        observed_utc_ms: u64,
        now_mono_ms: u64,
    ) usize {
        return self.evaluateWithEvent(trigger, handle, value, quality, source, revision, observed_utc_ms, now_mono_ms, &.{});
    }

    fn evaluateWithEvent(
        self: *RuleIndex,
        trigger: home.PublicId,
        handle: home.Handle,
        value: home.Value,
        quality: home.Quality,
        source: home.Source,
        revision: u64,
        observed_utc_ms: u64,
        now_mono_ms: u64,
        vendor_event_id: []const u8,
    ) usize {
        const key = @as(u128, @bitCast(trigger.bytes));
        const dependency_list = self.dependencies.getPtr(key) orelse return 0;
        const fingerprint = if (vendor_event_id.len != 0) eventFingerprint(vendor_event_id) else null;
        var count: usize = 0;
        // Copy entry indices because hooks are allowed to register more rules.
        const count_snapshot = dependency_list.items.len;
        var index: usize = 0;
        while (index < count_snapshot) : (index += 1) {
            const entry_index = dependency_list.items[index];
            if (entry_index >= self.entries.items.len) continue;
            const entry = self.entries.items[entry_index];
            const cause = CauseRecord{
                .cause_id = self.next_cause_id,
                .rule_id = entry.id,
                .trigger = trigger,
                .trigger_revision = revision,
                .value = commands.OwnedValue.fromValue(value) catch .{},
                .source = source,
                .observed_utc_ms = observed_utc_ms,
                .evaluated_mono_ms = now_mono_ms,
                .vendor_event_fingerprint = fingerprint,
            };
            self.next_cause_id +%= 1;
            self.storeCause(cause);
            const invocation = RuleInvocation{
                .rule_id = entry.id,
                .trigger = trigger,
                .handle = handle,
                .value = value,
                .quality = quality,
                .source = source,
                .revision = revision,
                .observed_utc_ms = observed_utc_ms,
                .cause = cause,
                .vendor_event_id = vendor_event_id,
            };
            if (entry.hook) |hook| hook(entry.ctx, &invocation);
            count += 1;
        }
        self.evaluations += count;
        return count;
    }
};

fn eventFingerprint(id: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(id, &digest, .{});
    return digest;
}

// A driver commits its cursor only after every callback succeeds. Keep the
// accepted prefix across failed attempts, even if the queue has since drained.
// The ring covers both 100-event pages of a UniFi refresh per instance.
const EventWindow = struct {
    const capacity = 256;
    accepted: std.ArrayListUnmanaged([32]u8) = .empty,
    next: usize = 0,
    retry: bool = false,

    fn begin(self: *EventWindow) void {
        // A successful driver can report another version of the same ID in
        // its next refresh (for example a Protect motion completion).
        if (self.retry) return;
        self.accepted.clearRetainingCapacity();
        self.next = 0;
    }

    fn reserve(self: *EventWindow, allocator: std.mem.Allocator, fingerprint: *const [32]u8) !bool {
        self.retry = false;
        for (self.accepted.items) |*prior| {
            if (std.mem.eql(u8, prior, fingerprint)) return false;
        }
        // Nothing may fail between accepting an observation and recording it.
        if (self.accepted.items.len < capacity) try self.accepted.ensureUnusedCapacity(allocator, 1);
        return true;
    }

    fn commit(self: *EventWindow, fingerprint: [32]u8) void {
        if (self.accepted.items.len < capacity) {
            self.accepted.appendAssumeCapacity(fingerprint);
        } else {
            self.accepted.items[self.next] = fingerprint;
            self.next = (self.next + 1) % capacity;
        }
    }
};

pub const DriverSink = struct {
    engine: *Engine,
    instance_id: home.PublicId,

    pub fn sink(self: *DriverSink) home.Sink {
        return .{
            .ptr = self,
            .observe_fn = observeHook,
            .event_fn = eventHook,
        };
    }

    fn markFailed(self: *DriverSink) void {
        if (self.engine.event_windows.getPtr(state.idKey(self.instance_id))) |window| window.retry = true;
    }

    fn observeHook(ptr: *anyopaque, key: home.Key, value: home.Value, quality: home.Quality, observed_utc_ms: u64) home.DriverError!void {
        const self: *DriverSink = @ptrCast(@alignCast(ptr));
        errdefer self.markFailed();
        const capability = self.engine.state.resolveKey(self.instance_id, key) orelse return error.InvalidResponse;
        _ = self.engine.enqueueObservation(capability, value, quality, observed_utc_ms, .driver, .measurement) catch |err| {
            return mapDriverError(err);
        };
    }

    fn eventHook(ptr: *anyopaque, key: home.Key, value: home.Value, vendor_event_id: []const u8) home.DriverError!void {
        const self: *DriverSink = @ptrCast(@alignCast(ptr));
        errdefer self.markFailed();
        // Covers the largest existing producer (Hue button IDs); reject
        // instead of truncating two distinct events into the same identity.
        if (vendor_event_id.len == 0 or vendor_event_id.len > 256) return error.InvalidResponse;
        const capability = self.engine.state.resolveKey(self.instance_id, key) orelse return error.InvalidResponse;
        // Button presses are independent edges, not a replayable event page.
        var window: ?*EventWindow = null;
        var fingerprint: [32]u8 = undefined;
        if (key.kind == .event) {
            const entry = try self.engine.event_windows.getOrPut(self.engine.allocator, state.idKey(self.instance_id));
            if (!entry.found_existing) entry.value_ptr.* = .{};
            fingerprint = eventFingerprint(vendor_event_id);
            if (!try entry.value_ptr.reserve(self.engine.allocator, &fingerprint)) {
                home.validateValue(key.kind, value) catch return error.InvalidResponse;
                return;
            }
            window = entry.value_ptr;
        }
        _ = self.engine.enqueueWithEvent(capability, value, .confirmed, self.engine.clock.utc_ms, .driver, .event, vendor_event_id) catch |err| {
            return mapDriverError(err);
        };
        if (window) |accepted| accepted.commit(fingerprint);
    }

    fn mapDriverError(err: EnqueueError) home.DriverError {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Busy => error.Busy,
            error.Unavailable => error.Offline,
            error.UnknownTarget, error.InvalidValue => error.InvalidResponse,
        };
    }
};

pub const Engine = struct {
    allocator: std.mem.Allocator,
    config: Config,
    state: StateStore,
    policy: Policy,
    commands: CommandPipeline,
    timers: TimerService,
    ports: Ports,
    rules: RuleIndex,
    observations: ObservationQueue = .{},
    event_windows: std.AutoHashMapUnmanaged(u128, EventWindow) = .empty,
    observation_bytes: usize = 0,
    stats: Stats = .{},
    input_gap: bool = false,
    clock: home.Clock = .{},
    trace: ?*home.Trace = null,
    /// The synchronous submission and its persistence callbacks share a
    /// context. The runtime copies only IDs for work deferred to a later pump.
    trace_context: ?home.TraceContext = null,

    pub fn init(allocator: std.mem.Allocator, config: Config, ports: Ports) Engine {
        return .{
            .allocator = allocator,
            .config = config,
            .state = StateStore.init(allocator),
            .policy = Policy.init(allocator),
            .commands = CommandPipeline.init(allocator, .{
                .max_pending_commands = config.max_pending_commands,
                .max_pending_bytes = config.max_pending_command_bytes,
                .dedup_retention_ms = config.dedup_retention_ms,
                .readback_max_age_ms = config.readback_max_age_ms,
            }),
            .timers = TimerService.init(allocator, .{
                .max_timers = config.max_timers,
                .max_cause_depth = config.max_cause_depth,
                .max_fires_per_poll = config.max_fires_per_poll,
            }),
            .ports = ports,
            .rules = RuleIndex.init(allocator),
        };
    }

    pub fn deinit(self: *Engine) void {
        self.observations.deinit(self.allocator);
        var windows = self.event_windows.valueIterator();
        while (windows.next()) |window| window.accepted.deinit(self.allocator);
        self.event_windows.deinit(self.allocator);
        self.rules.deinit();
        self.timers.deinit();
        self.commands.deinit();
        self.policy.deinit();
        self.state.deinit();
    }

    pub fn driverSink(self: *Engine, instance: home.PublicId) DriverSink {
        if (self.event_windows.getPtr(state.idKey(instance))) |window| window.begin();
        return .{ .engine = self, .instance_id = instance };
    }

    fn isReplaceableMeasurement(kind: home.Kind) bool {
        return switch (kind) {
            .temperature,
            .humidity,
            .illuminance,
            .battery,
            .energy,
            .power_draw,
            .power_flow,
            .energy_returned,
            .remaining_time,
            .brightness,
            .color_temperature,
            .target_temperature,
            .rgb,
            .client_count,
            .link_speed,
            => true,
            else => false,
        };
    }

    fn markObservationGap(self: *Engine, capability: ?home.PublicId) void {
        self.input_gap = true;
        self.stats.observation_gaps += 1;
        if (capability) |cap_id| {
            self.state.markNeedsReconcileForCapability(cap_id);
        } else {
            self.state.markAllNeedsReconcile();
        }
    }

    pub fn enqueueObservation(
        self: *Engine,
        capability_id: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        observed_utc_ms: u64,
        source: home.Source,
        kind: ObservationKind,
    ) EnqueueError!EnqueueResult {
        return self.enqueueWithEvent(capability_id, value, quality, observed_utc_ms, source, kind, &.{});
    }

    fn enqueueWithEvent(
        self: *Engine,
        capability_id: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        observed_utc_ms: u64,
        source: home.Source,
        kind: ObservationKind,
        vendor_event_id: []const u8,
    ) EnqueueError!EnqueueResult {
        const capability = self.state.capabilityById(capability_id) orelse return error.UnknownTarget;
        if (capability.tombstoned) return error.Unavailable;
        home.validateValue(capability.kind, value) catch return error.InvalidValue;
        const owned = commands.OwnedValue.fromValue(value) catch return error.InvalidValue;
        const coalescable = kind == .measurement and isReplaceableMeasurement(capability.kind);

        if (coalescable) {
            if (self.observations.pendingMeasurement(&self.state, capability)) |pending| {
                const old_bytes = pending.bytes();
                pending.value = owned;
                pending.quality = quality;
                pending.observed_utc_ms = observed_utc_ms;
                pending.receipt_mono_ms = self.clock.mono_ms;
                pending.source = source;
                const new_bytes = pending.bytes();
                if (new_bytes >= old_bytes) {
                    self.observation_bytes += new_bytes - old_bytes;
                } else if (self.observation_bytes >= old_bytes - new_bytes) {
                    self.observation_bytes -= old_bytes - new_bytes;
                } else {
                    self.observation_bytes = 0;
                }
                self.stats.observations_coalesced += 1;
                return .coalesced;
            }
        }

        var entry = PendingObservation{
            .capability = capability_id,
            .value = owned,
            .quality = quality,
            .observed_utc_ms = observed_utc_ms,
            .receipt_mono_ms = self.clock.mono_ms,
            .source = source,
            .kind = kind,
            .coalescable = coalescable,
            .vendor_event_id = vendor_event_id,
        };
        const entry_bytes = entry.bytes();
        if (self.observations.items.len >= self.config.max_observations or
            self.observation_bytes + entry_bytes > self.config.max_observation_bytes)
        {
            self.stats.observations_dropped += 1;
            self.markObservationGap(capability_id);
            return error.Busy;
        }
        if (vendor_event_id.len != 0) entry.vendor_event_id = try self.allocator.dupe(u8, vendor_event_id);
        errdefer self.allocator.free(entry.vendor_event_id);
        const slot = self.observations.append(self.allocator, entry) catch return error.OutOfMemory;
        if (coalescable) capability.pending_measurement_slot = slot;
        self.observation_bytes += entry_bytes;
        self.stats.observations_enqueued += 1;
        if (self.observations.items.len > self.stats.observation_queue_high_water) {
            self.stats.observation_queue_high_water = self.observations.items.len;
        }
        return .queued;
    }

    pub fn observe(
        self: *Engine,
        capability_id: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        observed_utc_ms: u64,
        source: home.Source,
    ) EnqueueError!EnqueueResult {
        return self.enqueueObservation(capability_id, value, quality, observed_utc_ms, source, .measurement);
    }

    pub fn observeEvent(
        self: *Engine,
        capability_id: home.PublicId,
        value: home.Value,
        observed_utc_ms: u64,
    ) EnqueueError!EnqueueResult {
        return self.enqueueObservation(capability_id, value, .confirmed, observed_utc_ms, .external, .event);
    }

    fn valueEqual(a: home.Value, b: home.Value) bool {
        if (std.meta.activeTag(a) != std.meta.activeTag(b)) return false;
        return switch (a) {
            .boolean => |value| value == b.boolean,
            .integer => |value| value == b.integer,
            .symbol => |value| std.mem.eql(u8, value, b.symbol),
            .rgb => |value| std.mem.eql(u8, &value, &b.rgb),
            .trigger => true,
        };
    }

    pub fn drainObservations(self: *Engine) void {
        while (self.observations.popFirst()) |observation| {
            defer self.allocator.free(observation.vendor_event_id);
            const bytes = observation.bytes();
            if (self.observation_bytes >= bytes) {
                self.observation_bytes -= bytes;
            } else {
                self.observation_bytes = 0;
            }
            const capability_ptr = self.state.capabilityById(observation.capability) orelse continue;
            if (observation.coalescable) capability_ptr.pending_measurement_slot = null;
            var state_source = observation.source;
            if (state_source == .driver) {
                const previous = capability_ptr.state.reported;
                const value_changed = previous == null or !valueEqual(previous.?, observation.value.toValue());
                if (value_changed or capability_ptr.state.pending_command_id != null) {
                    // Unexplained changes are external. We never infer that
                    // an unmatched observation was a physical button press.
                    state_source = .external;
                }
            }
            const result = self.state.applyObservation(
                capability_ptr.handle,
                observation.value.toValue(),
                observation.quality,
                observation.observed_utc_ms,
                observation.receipt_mono_ms,
                state_source,
            ) catch {
                self.stats.observations_rejected += 1;
                continue;
            };
            if (!result.applied) {
                self.stats.observations_rejected += 1;
                continue;
            }
            self.stats.observations_applied += 1;
            const current = self.state.capabilityById(observation.capability) orelse continue;
            const observed_value = current.state.reported orelse observation.value.toValue();
            const evaluations = self.rules.evaluateWithEvent(
                observation.capability,
                current.handle,
                observed_value,
                observation.quality,
                state_source,
                current.state.revision,
                observation.observed_utc_ms,
                self.clock.mono_ms,
                observation.vendor_event_id,
            );
            self.stats.rule_evaluations += evaluations;
            self.commands.notifyObservation(
                &self.state,
                self.clock,
                self.ports,
                observation.capability,
                observed_value,
                observation.quality,
                observation.observed_utc_ms,
                observation.receipt_mono_ms,
                state_source,
            );
        }
    }

    pub fn pump(self: *Engine) !void {
        self.drainObservations();
        self.commands.pollTimeouts(&self.state, self.clock, self.ports);
        try self.commands.pump(&self.state, &self.policy, self.clock, self.ports);
        const timer_stats = self.timers.poll(self.clock);
        self.stats.timers_fired += timer_stats.fired;
    }

    pub fn submitCommand(self: *Engine, request: CommandRequest) !CommandOutcome {
        var span = if (self.trace) |trace| trace.start(self.trace_context, .command_validate) else home.TraceSpan{};
        var result: home.trace.Outcome = .failed;
        defer span.finish(result);
        const parent = self.trace_context;
        self.trace_context = span.context();
        defer self.trace_context = parent;
        const outcome = try self.commands.submit(&self.state, &self.policy, self.ports, request, self.clock);
        result = switch (outcome.status) {
            .rejected => if (outcome.isBusy()) .busy else .rejected,
            .expired => .timeout,
            .conflict => .conflict,
            .failed => .failed,
            .unknown => .uncertain,
            else => .ok,
        };
        if (result != .ok and !outcome.deduplicated) {
            if (self.trace) |trace| trace.count(.rejected_commands, 1);
        }
        if (outcome.isBusy()) {
            self.input_gap = true;
            self.stats.observation_gaps += 1;
        }
        return outcome;
    }

    pub fn getCommandOutcome(self: *Engine, principal: Principal, command_id: [16]u8) ?CommandOutcome {
        return self.commands.getOutcome(principal, command_id);
    }

    pub fn refreshStaleness(self: *Engine) usize {
        return self.state.refreshStaleness(self.clock.mono_ms);
    }

    pub fn registerRule(
        self: *Engine,
        id: RuleId,
        triggers: []const home.PublicId,
        hook: ?RuleHook,
        ctx: ?*anyopaque,
    ) !void {
        try self.rules.registerRule(id, triggers, hook, ctx);
    }
};

const testing = std.testing;

fn addObservationFixture(engine: *Engine, kind: home.Kind) !home.PublicId {
    const instance = try engine.state.ensureInstance("test", "observation-bridge", "Bridge");
    const device = try engine.state.ensureDevice(instance, "sensor-1", "Sensor");
    return engine.state.ensureCapability(device, .{
        .external_device = "sensor-1",
        .endpoint = "main",
        .kind = kind,
    }, home.descriptor(kind));
}

test "observations coalesce replaceable measurements but preserve transitions and button edges" {
    const allocator = testing.allocator;
    var engine = Engine.init(allocator, .{}, .{});
    defer engine.deinit();
    engine.clock = .{ .mono_ms = 100, .utc_ms = 1_000 };

    const brightness = try addObservationFixture(&engine, .brightness);
    const motion = try engine.state.ensureCapability(
        engine.state.deviceById(state.deviceId(
            try engine.state.ensureInstance("test", "observation-bridge", "Bridge"),
            "sensor-1",
        )).?.id,
        .{ .external_device = "sensor-1", .endpoint = "motion", .kind = .motion },
        home.descriptor(.motion),
    );
    const button = try engine.state.ensureCapability(
        engine.state.deviceById(state.deviceId(
            try engine.state.ensureInstance("test", "observation-bridge", "Bridge"),
            "sensor-1",
        )).?.id,
        .{ .external_device = "sensor-1", .endpoint = "button", .kind = .button },
        home.descriptor(.button),
    );

    // Drivers only enqueue; the store is not mutated until the serialized loop
    // pumps the observation queue.
    _ = try engine.observe(brightness, .{ .integer = 10 }, .confirmed, 100, .driver);
    _ = try engine.observe(brightness, .{ .integer = 20 }, .confirmed, 101, .driver);
    _ = try engine.observe(brightness, .{ .integer = 30 }, .confirmed, 102, .driver);
    try testing.expectEqual(@as(usize, 1), engine.observations.items.len);
    try testing.expectEqual(@as(u64, 2), engine.stats.observations_coalesced);
    try testing.expect(engine.state.capabilityById(brightness).?.state.reported == null);

    // Motion transitions and button edges are never coalesced.
    _ = try engine.observe(motion, .{ .boolean = true }, .confirmed, 103, .driver);
    _ = try engine.observe(motion, .{ .boolean = false }, .confirmed, 104, .driver);
    _ = try engine.observeEvent(button, .{ .trigger = {} }, 105);
    _ = try engine.observeEvent(button, .{ .trigger = {} }, 106);
    try testing.expectEqual(@as(usize, 5), engine.observations.items.len);

    try engine.pump();
    try testing.expectEqual(@as(i64, 30), engine.state.capabilityById(brightness).?.state.reported.?.integer);
    try testing.expectEqual(@as(u64, 1), engine.state.capabilityById(brightness).?.state.revision);
    try testing.expectEqual(@as(bool, false), engine.state.capabilityById(motion).?.state.reported.?.boolean);
    try testing.expectEqual(@as(u64, 2), engine.state.capabilityById(motion).?.state.revision);
    try testing.expectEqual(@as(u64, 2), engine.state.capabilityById(button).?.state.revision);
    try testing.expectEqual(@as(usize, 0), engine.observations.items.len);
}

test "observation queue drains rule additions in FIFO order against the remaining budget" {
    const pairs = 16;
    const limit = 2 * pairs + 2;
    var engine = Engine.init(testing.allocator, .{
        .max_observations = limit,
        .max_observation_bytes = limit * @sizeOf(PendingObservation),
    }, .{});
    defer engine.deinit();
    const Hook = struct {
        engine: *Engine,
        pending: home.PublicId,
        motion: home.PublicId,
        button: home.PublicId,
        order: [limit + 1]u64 = undefined,
        count: usize = 0,
        result: anyerror!void = error.NotCalled,

        fn record(ctx: ?*anyopaque, invocation: *const RuleInvocation) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.order[self.count] = invocation.observed_utc_ms;
            self.count += 1;
            if (self.count == 1) self.result = self.refill(invocation.trigger);
        }

        fn refill(self: *@This(), current: home.PublicId) !void {
            const e = self.engine;
            for (0..pairs) |i| {
                _ = try e.observe(self.motion, .{ .boolean = i % 2 == 0 }, .confirmed, 3 + 2 * i, .driver);
                _ = try e.observeEvent(self.button, .{ .trigger = {} }, 4 + 2 * i);
            }
            // The dispatching measurement has freed its slot. Both pending
            // measurements can still be replaced in place at the limit.
            try testing.expectEqual(EnqueueResult.queued, try e.observe(current, .{ .integer = 30 }, .confirmed, 100, .driver));
            try testing.expectEqual(EnqueueResult.coalesced, try e.observe(self.pending, .{ .integer = 40 }, .confirmed, 101, .driver));
            try testing.expectEqual(EnqueueResult.coalesced, try e.observe(current, .{ .integer = 50 }, .confirmed, 102, .driver));
            try testing.expectError(error.Busy, e.observeEvent(self.button, .{ .trigger = {} }, 103));
        }
    };
    const first = try addObservationFixture(&engine, .brightness);
    var hook = Hook{
        .engine = &engine,
        .pending = try addObservationFixture(&engine, .battery),
        .motion = try addObservationFixture(&engine, .motion),
        .button = try addObservationFixture(&engine, .button),
    };
    try engine.registerRule(@splat(1), &.{ first, hook.pending, hook.motion, hook.button }, Hook.record, &hook);
    _ = try engine.observe(hook.pending, .{ .integer = 20 }, .confirmed, 2, .driver);
    _ = try engine.observe(first, .{ .integer = 10 }, .confirmed, 1, .driver);
    // Model the runtime's stable partition moving a rule input ahead of telemetry.
    std.mem.swap(PendingObservation, &engine.observations.items[0], &engine.observations.items[1]);
    engine.drainObservations();

    try hook.result;
    try testing.expectEqual(@as(usize, limit + 1), hook.count);
    try testing.expectEqualSlices(u64, &.{ 1, 101 }, hook.order[0..2]);
    for (hook.order[2..limit], 3..) |actual, expected| try testing.expectEqual(@as(u64, expected), actual);
    try testing.expectEqual(@as(u64, 102), hook.order[limit]);
    try testing.expectEqual(@as(i64, 40), engine.state.capabilityById(hook.pending).?.state.reported.?.integer);
    try testing.expectEqual(@as(i64, 50), engine.state.capabilityById(first).?.state.reported.?.integer);
    try testing.expectEqual(@as(usize, limit), engine.stats.observation_queue_high_water);
    try testing.expectEqual(@as(usize, 0), engine.observation_bytes);
}

test "observation queue keeps same-kind targets and events distinct through rejection and reuse" {
    var engine = Engine.init(testing.allocator, .{ .max_observations = 2 }, .{});
    defer engine.deinit();
    const first = try addObservationFixture(&engine, .brightness);
    const other = try engine.state.ensureCapability(engine.state.capabilityById(first).?.device_id, .{
        .external_device = "sensor-1",
        .endpoint = "other",
        .kind = .brightness,
    }, home.descriptor(.brightness));
    try engine.registerRule(@splat(1), &.{ first, other }, null, null);
    _ = try engine.observe(first, .{ .integer = 10 }, .confirmed, 1, .driver);
    _ = try engine.observeEvent(first, .{ .integer = 30 }, 3);
    try testing.expectError(error.Busy, engine.observe(other, .{ .integer = 35 }, .confirmed, 3, .driver));
    try testing.expectEqual(EnqueueResult.coalesced, try engine.observe(first, .{ .integer = 20 }, .confirmed, 2, .driver));
    engine.drainObservations();

    try testing.expectEqual(EnqueueResult.queued, try engine.observe(other, .{ .integer = 40 }, .confirmed, 4, .driver));
    _ = try engine.observe(first, .{ .integer = 50 }, .confirmed, 2, .driver);
    engine.drainObservations();
    try testing.expectEqual(@as(u64, 1), engine.stats.observations_rejected);
    try testing.expectEqual(EnqueueResult.queued, try engine.observe(first, .{ .integer = 60 }, .confirmed, 6, .driver));
    engine.drainObservations();

    const causes = engine.rules.cause_log.items;
    try testing.expectEqual(@as(usize, 4), causes.len);
    for (causes, [_]i64{ 20, 30, 40, 60 }) |*cause, value| try testing.expectEqual(value, cause.value.integer);
}

test "remaining time coalesces while appliance transitions stay non-coalesced" {
    const allocator = testing.allocator;
    var engine = Engine.init(allocator, .{}, .{});
    defer engine.deinit();
    engine.clock = .{ .mono_ms = 100, .utc_ms = 1_000 };

    const remaining = try addObservationFixture(&engine, .remaining_time);
    try testing.expectEqual(EnqueueResult.queued, try engine.observe(remaining, .{ .integer = 3600 }, .confirmed, 100, .driver));
    try testing.expectEqual(EnqueueResult.coalesced, try engine.observe(remaining, .{ .integer = 3599 }, .confirmed, 101, .driver));
    try testing.expectEqual(EnqueueResult.coalesced, try engine.observe(remaining, .{ .integer = 3598 }, .confirmed, 102, .driver));
    try testing.expectEqual(@as(usize, 1), engine.observations.items.len);
    try testing.expectEqual(@as(u64, 2), engine.stats.observations_coalesced);

    const transitions = [_]struct { kind: home.Kind, value: home.Value }{
        .{ .kind = .machine_state, .value = .{ .symbol = "ready" } },
        .{ .kind = .machine_action, .value = .{ .symbol = "start" } },
        .{ .kind = .wrinkle_prevention, .value = .{ .boolean = true } },
        .{ .kind = .sanitize, .value = .{ .boolean = true } },
        .{ .kind = .machine_remote_control, .value = .{ .boolean = true } },
    };
    for (transitions) |entry| {
        const capability = try addObservationFixture(&engine, entry.kind);
        try testing.expectEqual(EnqueueResult.queued, try engine.observe(capability, entry.value, .confirmed, 103, .driver));
        try testing.expectEqual(EnqueueResult.queued, try engine.observe(capability, entry.value, .confirmed, 104, .driver));
    }
    try testing.expectEqual(@as(usize, 1 + transitions.len * 2), engine.observations.items.len);
    try testing.expectEqual(@as(u64, 2), engine.stats.observations_coalesced);

    try engine.pump();
    try testing.expectEqual(@as(i64, 3598), engine.state.capabilityById(remaining).?.state.reported.?.integer);
    try testing.expectEqual(@as(u64, 1), engine.state.capabilityById(remaining).?.state.revision);
    try testing.expectEqual(@as(usize, 0), engine.observations.items.len);
}

test "observation overflow marks a gap, drops without fabricating, and flags source reconciliation" {
    const allocator = testing.allocator;
    var engine = Engine.init(allocator, .{ .max_observations = 2 }, .{});
    defer engine.deinit();
    engine.clock = .{ .mono_ms = 10, .utc_ms = 100 };
    const motion = try addObservationFixture(&engine, .motion);

    _ = try engine.observe(motion, .{ .boolean = true }, .confirmed, 100, .driver);
    _ = try engine.observe(motion, .{ .boolean = false }, .confirmed, 101, .driver);
    try testing.expectError(error.Busy, engine.observe(motion, .{ .boolean = true }, .confirmed, 102, .driver));
    try testing.expectEqual(@as(usize, 2), engine.observations.items.len);
    try testing.expectEqual(@as(u64, 1), engine.stats.observations_dropped);
    try testing.expectEqual(@as(u64, 1), engine.stats.observation_gaps);
    try testing.expect(engine.input_gap);
    const cap_state = engine.state.capabilityById(motion).?.state;
    try testing.expect(cap_state.reported == null);
    const device = engine.state.deviceById(engine.state.capabilityById(motion).?.device_id).?;
    try testing.expect(device.needs_reconcile);

    try engine.pump();
    // Only the two queued observations are applied; no missing event is
    // fabricated for the overloaded drop.
    try testing.expectEqual(@as(bool, false), engine.state.capabilityById(motion).?.state.reported.?.boolean);
    try testing.expectEqual(@as(u64, 2), engine.state.capabilityById(motion).?.state.revision);

    // Byte bound rejects independently of count.
    var byte_engine = Engine.init(allocator, .{ .max_observation_bytes = @sizeOf(PendingObservation) }, .{});
    defer byte_engine.deinit();
    const byte_cap = try addObservationFixture(&byte_engine, .motion);
    const first_bytes = byte_engine.observe(byte_cap, .{ .boolean = true }, .confirmed, 1, .driver) catch unreachable;
    try testing.expectEqual(EnqueueResult.queued, first_bytes);
    try testing.expectError(error.Busy, byte_engine.observe(byte_cap, .{ .boolean = false }, .confirmed, 2, .driver));
}

test "driver sink enqueues without mutating store, and rule index evaluates only dependencies with cause storage" {
    const allocator = testing.allocator;
    var engine = Engine.init(allocator, .{}, .{});
    defer engine.deinit();
    engine.clock = .{ .mono_ms = 500, .utc_ms = 5_000 };
    const brightness = try addObservationFixture(&engine, .brightness);
    const motion = try engine.state.ensureCapability(
        engine.state.deviceById(state.deviceId(
            try engine.state.ensureInstance("test", "observation-bridge", "Bridge"),
            "sensor-1",
        )).?.id,
        .{ .external_device = "sensor-1", .endpoint = "motion", .kind = .motion },
        home.descriptor(.motion),
    );
    const instance = try engine.state.ensureInstance("test", "observation-bridge", "Bridge");

    var rule_a_calls: usize = 0;
    var rule_b_calls: usize = 0;
    var last_cause: CauseRecord = .{};
    const Hooks = struct {
        var a_count: *usize = undefined;
        var b_count: *usize = undefined;
        var last: *CauseRecord = undefined;
        fn a(ctx: ?*anyopaque, invocation: *const RuleInvocation) void {
            _ = ctx;
            a_count.* += 1;
            last.* = invocation.cause;
        }
        fn b(ctx: ?*anyopaque, invocation: *const RuleInvocation) void {
            _ = ctx;
            _ = invocation;
            b_count.* += 1;
        }
    };
    Hooks.a_count = &rule_a_calls;
    Hooks.b_count = &rule_b_calls;
    Hooks.last = &last_cause;
    const rule_a_id: RuleId = @splat(1);
    const rule_b_id: RuleId = @splat(2);
    try engine.registerRule(rule_a_id, &.{brightness}, Hooks.a, null);
    try engine.registerRule(rule_b_id, &.{motion}, Hooks.b, null);

    var binding = engine.driverSink(instance);
    var sink = binding.sink();
    try sink.observe(.{ .external_device = "sensor-1", .endpoint = "main", .kind = .brightness }, .{ .integer = 55 }, .confirmed, 5_000);
    try testing.expect(engine.state.capabilityById(brightness).?.state.reported == null);
    try testing.expectEqual(@as(usize, 1), engine.observations.items.len);
    try engine.pump();
    try testing.expectEqual(@as(usize, 1), rule_a_calls);
    try testing.expectEqual(@as(usize, 0), rule_b_calls);
    try testing.expectEqual(@as(usize, 1), engine.rules.cause_log.items.len);
    try testing.expect(last_cause.rule_id[0] == 1);
    try testing.expectEqual(brightness, last_cause.trigger);
    try testing.expectEqual(@as(u64, 1), last_cause.trigger_revision);
    try testing.expectEqual(home.Source.external, last_cause.source);

    try sink.observe(.{ .external_device = "sensor-1", .endpoint = "motion", .kind = .motion }, .{ .boolean = true }, .confirmed, 5_001);
    try engine.pump();
    try testing.expectEqual(@as(usize, 1), rule_a_calls);
    try testing.expectEqual(@as(usize, 1), rule_b_calls);
    try testing.expectEqual(@as(usize, 2), engine.rules.cause_log.items.len);
    try testing.expectEqual(@as(u64, 2), engine.stats.rule_evaluations);
}

test "driver event IDs survive borrowed buffers and stay bounded through rule dispatch" {
    var engine = Engine.init(testing.allocator, .{ .max_observation_bytes = @sizeOf(PendingObservation) + 7 }, .{});
    defer engine.deinit();
    const event_id = try addObservationFixture(&engine, .event);
    const instance = try engine.state.ensureInstance("test", "observation-bridge", "Bridge");
    const key = home.Key{ .external_device = "sensor-1", .endpoint = "main", .kind = .event };
    const Hook = struct {
        fn record(ctx: ?*anyopaque, invocation: *const RuleInvocation) void {
            const received: *bool = @ptrCast(@alignCast(ctx.?));
            received.* = std.mem.eql(u8, invocation.vendor_event_id, "event-1");
        }
    };
    var received = false;
    try engine.registerRule(@splat(1), &.{event_id}, Hook.record, &received);
    var binding = engine.driverSink(instance);
    var sink = binding.sink();
    const edge = home.Value{ .trigger = {} };
    try testing.expectError(error.InvalidResponse, sink.event(key, edge, ""));
    const oversized: [257]u8 = @splat('a');
    try testing.expectError(error.InvalidResponse, sink.event(key, edge, &oversized));
    try testing.expectError(error.Busy, sink.event(key, edge, "event-10"));
    var borrowed = "event-1".*;
    try sink.event(key, edge, &borrowed);
    @memset(&borrowed, 'x');
    try engine.pump();
    try testing.expect(received);
    try testing.expectEqual(@as(usize, 0), engine.observation_bytes);
    var fingerprint: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("event-1", &fingerprint, .{});
    try testing.expectEqual(fingerprint, engine.rules.cause_log.items[0].vendor_event_fingerprint.?);
    // An undrained event is still owned and freed by engine.deinit.
    try sink.event(key, edge, "event-2");
}

test "a pending or retried event ID is local to one instance and never folds button presses" {
    var engine = Engine.init(testing.allocator, .{ .max_observations = 2 }, .{});
    defer engine.deinit();
    const first = try addObservationFixture(&engine, .event);
    const button = try addObservationFixture(&engine, .button);
    const key = home.Key{ .external_device = "sensor-1", .endpoint = "main", .kind = .event };
    const edge = home.Value{ .trigger = {} };
    const instance = state.instanceId("test", "observation-bridge");
    const other = try engine.state.ensureInstance("test", "other-bridge", "Other");
    const device = try engine.state.ensureDevice(other, key.external_device, "Other sensor");
    const second = try engine.state.ensureCapability(device, key, home.descriptor(.event));
    var binding = engine.driverSink(instance);
    var sink = binding.sink();
    try sink.event(key, edge, "shared");
    try sink.event(key, edge, "shared");
    try sink.event(key, edge, "next");
    try testing.expectError(error.Busy, sink.event(key, edge, "last"));
    engine.drainObservations();

    var other_binding = engine.driverSink(other);
    var other_sink = other_binding.sink();
    try other_sink.event(key, edge, "shared");
    var retry = engine.driverSink(instance);
    var retry_sink = retry.sink();
    for ([_][]const u8{ "shared", "next", "last" }) |id| try retry_sink.event(key, edge, id);
    engine.drainObservations();
    try testing.expectEqual(@as(u64, 3), engine.state.capabilityById(first).?.state.revision);
    try testing.expectEqual(@as(u64, 1), engine.state.capabilityById(second).?.state.revision);

    const button_key = engine.state.capabilityById(button).?.key();
    try retry_sink.event(button_key, edge, "shared");
    try retry_sink.event(button_key, edge, "shared");
    engine.drainObservations();
    try testing.expectEqual(@as(u64, 2), engine.state.capabilityById(button).?.state.revision);
    try testing.expectEqual(@as(u64, 1), engine.stats.observations_dropped);
    try testing.expectEqual(@as(u64, 0), engine.stats.observations_coalesced);
}

test "engine busy command overload exposes gaps and counters" {
    const allocator = testing.allocator;
    const FakePersistence = struct {
        intents: usize = 0,
        fn persistIntent(ctx: *anyopaque, record: *const CommandRecord) commands.PersistenceError!commands.IntentResult {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.intents += 1;
            return .{ .inserted = true, .status = record.status };
        }
        fn port(self: *@This()) Persistence {
            return .{ .ptr = self, .persist_intent_fn = persistIntent };
        }
    };
    var fake = FakePersistence{};
    var engine = Engine.init(allocator, .{ .max_pending_commands = 1 }, .{ .persistence = fake.port(), .executor = .{ .ptr = &fake, .execute_fn = struct {
        fn execute(ctx: *anyopaque, request: ExecutionRequest) home.DriverError!home.Delivery {
            _ = ctx;
            _ = request;
            return .submitted;
        }
    }.execute } });
    defer engine.deinit();
    engine.clock = .{ .mono_ms = 100, .utc_ms = 1_000 };
    const instance = try engine.state.ensureInstance("test", "busy-bridge", "Bridge");
    const device = try engine.state.ensureDevice(instance, "lamp", "Lamp");
    const cap1 = try engine.state.ensureCapability(device, .{ .external_device = "lamp", .endpoint = "main", .kind = .brightness }, home.descriptor(.brightness));
    const cap2 = try engine.state.ensureCapability(device, .{ .external_device = "lamp", .endpoint = "backup", .kind = .brightness }, home.descriptor(.brightness));
    try engine.policy.configureTarget(cap1, home.descriptor(.brightness), .any, .{ .local = true });
    try engine.policy.configureTarget(cap2, home.descriptor(.brightness), .any, .{ .local = true });

    _ = try engine.submitCommand(CommandRequest.absolute(Actor.localOwner(), @splat(1), cap1, .{ .integer = 50 }, 0, 5_000));
    const busy = try engine.submitCommand(CommandRequest.absolute(Actor.localOwner(), @splat(2), cap2, .{ .integer = 50 }, 0, 5_000));
    try testing.expect(busy.isBusy());
    try testing.expect(engine.input_gap);
    try testing.expectEqual(@as(u64, 1), engine.stats.observation_gaps);
    try testing.expectEqual(@as(u64, 1), engine.commands.stats.busy);
}

test {
    _ = state;
    _ = policy;
    _ = commands;
    _ = timers;
}
