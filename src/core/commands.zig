const std = @import("std");
const home = @import("home");
const state_mod = @import("state.zig");
const policy_mod = @import("policy.zig");

pub const Reason = policy_mod.Reason;
pub const Principal = policy_mod.Principal;
pub const PrincipalKind = policy_mod.PrincipalKind;
pub const Channel = policy_mod.Channel;
pub const Actor = policy_mod.Actor;
pub const PublicId = home.PublicId;

fn freshQuality(quality: home.Quality) bool {
    return quality == .confirmed or quality == .estimated;
}

pub const CommandStatus = enum {
    accepted,
    submitted,
    confirmed,
    assumed,
    unknown,
    failed,
    rejected,
    expired,
    conflict,
};

pub const Cause = enum {
    user,
    rule,
    automation,
    ai,
    retry,
    readback,
    system,
};

pub const CommandKind = union(enum) {
    absolute: home.Value,
    toggle: void,
    relative: i64,
    action_list: []const home.Value,
};

pub const OwnedValue = struct {
    tag: enum { boolean, integer, symbol, rgb, trigger } = .trigger,
    boolean: bool = false,
    integer: i64 = 0,
    symbol: [64]u8 = @splat(0),
    symbol_len: u8 = 0,
    rgb: [3]u8 = .{ 0, 0, 0 },

    pub fn fromValue(value: home.Value) !OwnedValue {
        var out = OwnedValue{};
        switch (value) {
            .boolean => |boolean| {
                out.tag = .boolean;
                out.boolean = boolean;
            },
            .integer => |integer| {
                out.tag = .integer;
                out.integer = integer;
            },
            .symbol => |symbol| {
                if (symbol.len > out.symbol.len) return error.InvalidValue;
                out.tag = .symbol;
                @memcpy(out.symbol[0..symbol.len], symbol);
                out.symbol_len = @intCast(symbol.len);
            },
            .rgb => |rgb| {
                out.tag = .rgb;
                out.rgb = rgb;
            },
            .trigger => {
                out.tag = .trigger;
            },
        }
        return out;
    }

    pub fn toValue(self: *const OwnedValue) home.Value {
        return switch (self.tag) {
            .boolean => .{ .boolean = self.boolean },
            .integer => .{ .integer = self.integer },
            .symbol => .{ .symbol = self.symbol[0..self.symbol_len] },
            .rgb => .{ .rgb = self.rgb },
            .trigger => .{ .trigger = {} },
        };
    }

    pub fn eql(self: *const OwnedValue, other: *const OwnedValue) bool {
        if (self.tag != other.tag) return false;
        return switch (self.tag) {
            .boolean => self.boolean == other.boolean,
            .integer => self.integer == other.integer,
            .symbol => self.symbol_len == other.symbol_len and
                std.mem.eql(u8, self.symbol[0..self.symbol_len], other.symbol[0..other.symbol_len]),
            .rgb => std.mem.eql(u8, &self.rgb, &other.rgb),
            .trigger => true,
        };
    }

    pub fn eqlValue(self: *const OwnedValue, value: home.Value) bool {
        var other = OwnedValue.fromValue(value) catch return false;
        return self.eql(&other);
    }

    pub fn memoryBytes(self: *const OwnedValue) usize {
        return self.symbol_len;
    }
};

pub const CommandRequest = struct {
    command_id: [16]u8,
    actor: Actor,
    target: home.PublicId,
    kind: CommandKind,
    expected_revision: ?u64 = null,
    deadline_mono_ms: u64,
    request_id: [16]u8 = @splat(0),
    correlation_id: [16]u8 = @splat(0),
    rule_id: ?[16]u8 = null,
    cause: Cause = .user,
    source: home.Source = .command,
    freshness_token_id: ?[16]u8 = null,

    pub fn absolute(
        actor: Actor,
        command_id: [16]u8,
        target: home.PublicId,
        value: home.Value,
        expected_revision: ?u64,
        deadline_mono_ms: u64,
    ) CommandRequest {
        return .{
            .command_id = command_id,
            .actor = actor,
            .target = target,
            .kind = .{ .absolute = value },
            .expected_revision = expected_revision,
            .deadline_mono_ms = deadline_mono_ms,
        };
    }
};

pub const CommandOutcome = struct {
    command_id: [16]u8,
    status: CommandStatus,
    reason: Reason = .none,
    deduplicated: bool = false,
    partial_failure: bool = false,
    conflict_room: ?[]const u8 = null,
    target: home.PublicId = home.PublicId.nil(),
    value: OwnedValue = .{},

    pub fn isBusy(self: CommandOutcome) bool {
        return self.status == .rejected and self.reason == .busy;
    }
};

const TerminalOutcome = struct {
    status: CommandStatus,
    reason: Reason,
};

pub const CommandRecord = struct {
    command_id: [16]u8 = @splat(0),
    principal: Principal = .{},
    actor: Actor = .{},
    source: home.Source = .command,
    target: home.PublicId = home.PublicId.nil(),
    value: OwnedValue = .{},
    kind: home.Kind = .power,
    request_id: [16]u8 = @splat(0),
    rule_id: ?[16]u8 = null,
    correlation_id: [16]u8 = @splat(0),
    cause: Cause = .user,
    freshness_token_id: ?[16]u8 = null,
    expected_revision: ?u64 = null,
    deadline_mono_ms: u64 = 0,
    accepted_revision: u64 = 0,
    status: CommandStatus = .accepted,
    reason: Reason = .none,
    delivery: ?home.Delivery = null,
    dispatch_count: u8 = 0,
    partial_failure: bool = false,
    conflict_room: [64]u8 = @splat(0),
    conflict_room_len: u8 = 0,
    fingerprint: [32]u8 = @splat(0),
    created_utc_ms: u64 = 0,
    created_mono_ms: u64 = 0,
    updated_utc_ms: u64 = 0,
    updated_mono_ms: u64 = 0,
    dispatch_started_mono_ms: u64 = 0,
    climate_unit: ?home.PublicId = null,
    climate_group: ?home.PublicId = null,
    climate_protocol: ?policy_mod.ClimateProtocol = null,
    climate_is_heat: bool = false,
    climate_approved_setpoint: ?i64 = null,
    is_write_only: bool = false,
    outcome_persisted: bool = false,
    unpersisted_outcome: ?TerminalOutcome = null,
    reconciled_after_restart: bool = false,

    pub fn conflictRoom(self: *const CommandRecord) []const u8 {
        return self.conflict_room[0..self.conflict_room_len];
    }

    pub fn setConflictRoom(self: *CommandRecord, room: ?[]const u8) void {
        const value = room orelse {
            self.conflict_room_len = 0;
            return;
        };
        const length = @min(value.len, self.conflict_room.len);
        @memcpy(self.conflict_room[0..length], value[0..length]);
        self.conflict_room_len = @intCast(length);
    }
};

pub const ExecutionRequest = struct {
    command_id: [16]u8,
    target: home.PublicId,
    capability: home.PublicId,
    key: home.Key,
    value: home.Value,
    write: home.Write,
    deadline_mono_ms: u64,
    now_mono_ms: u64,
    combined: bool = false,
    climate_mode: ?[]const u8 = null,
    target_temperature: ?i64 = null,
    preserved_fields: []const u8 = &.{},
    step_index: u8 = 0,
    step_count: u8 = 1,
};

pub const DriverExecutor = struct {
    ptr: ?*anyopaque = null,
    execute_fn: ?*const fn (*anyopaque, ExecutionRequest) home.DriverError!home.Delivery = null,

    pub fn execute(self: DriverExecutor, request: ExecutionRequest) home.DriverError!home.Delivery {
        const execute_fn = self.execute_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return execute_fn(ptr, request);
    }
};

pub const ReadbackStatus = enum {
    fresh,
    unavailable,
    timeout,
    not_ready,
};

pub const ReadbackRequest = struct {
    target: home.PublicId,
    capability: home.PublicId,
    key: home.Key,
    desired: home.Value,
    command_id: [16]u8,
    fresh: bool = false,
    now_mono_ms: u64,
    deadline_mono_ms: u64,
};

pub const ReadbackResult = struct {
    status: ReadbackStatus = .unavailable,
    value: ?home.Value = null,
    quality: home.Quality = .unknown,
    observed_utc_ms: u64 = 0,
    receipt_mono_ms: u64 = 0,
    preserved_fields: []const u8 = &.{},

    pub fn isFreshNow(self: *const ReadbackResult, now_mono_ms: u64, max_age_ms: u64) bool {
        if (self.status != .fresh) return false;
        if (self.value == null) return false;
        if (!freshQuality(self.quality)) return false;
        if (self.receipt_mono_ms > now_mono_ms) return false;
        if (now_mono_ms - self.receipt_mono_ms > max_age_ms) return false;
        return true;
    }

    pub fn isFreshEvidence(
        self: *const ReadbackResult,
        now_mono_ms: u64,
        dispatch_started_mono_ms: u64,
        max_age_ms: u64,
    ) bool {
        if (self.receipt_mono_ms < dispatch_started_mono_ms) return false;
        return self.isFreshNow(now_mono_ms, max_age_ms);
    }
};

pub const Readback = struct {
    ptr: ?*anyopaque = null,
    read_fn: ?*const fn (*anyopaque, ReadbackRequest) home.DriverError!ReadbackResult = null,

    pub fn read(self: Readback, request: ReadbackRequest) home.DriverError!ReadbackResult {
        const read_fn = self.read_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return read_fn(ptr, request);
    }
};

pub const PersistenceError = error{
    StorageFailed,
    CommandConflict,
    Unavailable,
    OutOfMemory,
};

pub const Ports = struct {
    persistence: Persistence = .{},
    executor: DriverExecutor = .{},
    readback: Readback = .{},
};

pub const IntentResult = struct {
    inserted: bool,
    status: CommandStatus,
};

pub const Persistence = struct {
    ptr: ?*anyopaque = null,
    load_fn: ?*const fn (*anyopaque, principal_id: [16]u8, command_id: [16]u8, out: *CommandRecord) PersistenceError!bool = null,
    persist_intent_fn: ?*const fn (*anyopaque, record: *const CommandRecord) PersistenceError!IntentResult = null,
    persist_outcome_fn: ?*const fn (*anyopaque, record: *const CommandRecord) PersistenceError!void = null,

    pub fn load(self: Persistence, principal_id: [16]u8, command_id: [16]u8, out: *CommandRecord) PersistenceError!bool {
        const load_fn = self.load_fn orelse return false;
        const ptr = self.ptr orelse return error.Unavailable;
        return load_fn(ptr, principal_id, command_id, out);
    }

    pub fn persistIntent(self: Persistence, record: *const CommandRecord) PersistenceError!IntentResult {
        const persist_intent_fn = self.persist_intent_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return persist_intent_fn(ptr, record);
    }

    pub fn persistOutcome(self: Persistence, record: *const CommandRecord) PersistenceError!void {
        const persist_outcome_fn = self.persist_outcome_fn orelse return error.Unavailable;
        const ptr = self.ptr orelse return error.Unavailable;
        return persist_outcome_fn(ptr, record);
    }
};

pub const Config = struct {
    max_pending_commands: usize = 64,
    max_pending_bytes: usize = 128 * 1024,
    dedup_retention_ms: u64 = 24 * 60 * 60 * 1000,
    readback_max_age_ms: u64 = 10 * 1000,
};

pub const CommandStats = struct {
    submitted: u64 = 0,
    accepted: u64 = 0,
    rejected: u64 = 0,
    expired: u64 = 0,
    conflicts: u64 = 0,
    dedup_hits: u64 = 0,
    busy: u64 = 0,
    observation_gaps: u64 = 0,
    dispatched: u64 = 0,
    confirmed: u64 = 0,
    assumed: u64 = 0,
    unknown: u64 = 0,
    failed: u64 = 0,
    persisted_intents: u64 = 0,
    persisted_outcomes: u64 = 0,
    outcome_persistence_failures: u64 = 0,
    timeouts: u64 = 0,
    readbacks: u64 = 0,
};

pub const CommandPipeline = struct {
    allocator: std.mem.Allocator,
    config: Config,
    records: std.AutoHashMapUnmanaged([32]u8, *CommandRecord) = .empty,
    pending: std.ArrayListUnmanaged(*CommandRecord) = .empty,
    pending_bytes: usize = 0,
    stats: CommandStats = .{},
    observation_gap: bool = false,

    pub fn init(allocator: std.mem.Allocator, config: Config) CommandPipeline {
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    pub fn deinit(self: *CommandPipeline) void {
        var iterator = self.records.iterator();
        while (iterator.next()) |entry| {
            self.allocator.destroy(entry.value_ptr.*);
        }
        self.records.deinit(self.allocator);
        self.pending.deinit(self.allocator);
    }

    fn isTerminal(status: CommandStatus) bool {
        return status != .accepted and status != .submitted;
    }

    fn recordKey(principal_id: [16]u8, command_id: [16]u8) [32]u8 {
        var key: [32]u8 = undefined;
        @memcpy(key[0..16], &principal_id);
        @memcpy(key[16..32], &command_id);
        return key;
    }

    fn isZeroId(id: [16]u8) bool {
        for (id) |byte| {
            if (byte != 0) return false;
        }
        return true;
    }

    fn fingerprint(owned: *const OwnedValue, target: home.PublicId, expected_revision: ?u64) [32]u8 {
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update("home.command.v1");
        hasher.update(&target.bytes);
        if (expected_revision) |revision| {
            var marker: [1]u8 = .{1};
            hasher.update(&marker);
            hasher.update(std.mem.asBytes(&revision));
        } else {
            var marker: [1]u8 = .{0};
            hasher.update(&marker);
        }
        const tag_byte: [1]u8 = .{@intFromEnum(owned.tag)};
        hasher.update(&tag_byte);
        switch (owned.tag) {
            .boolean => {
                var value: [1]u8 = .{@intFromBool(owned.boolean)};
                hasher.update(&value);
            },
            .integer => hasher.update(std.mem.asBytes(&owned.integer)),
            .symbol => {
                var length: [2]u8 = undefined;
                std.mem.writeInt(u16, &length, owned.symbol_len, .little);
                hasher.update(&length);
                hasher.update(owned.symbol[0..owned.symbol_len]);
            },
            .rgb => hasher.update(&owned.rgb),
            .trigger => {},
        }
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        return digest;
    }

    fn recordBytes(record: *const CommandRecord) usize {
        return @sizeOf(CommandRecord) + record.value.memoryBytes();
    }

    fn canQueue(self: *const CommandPipeline, bytes: usize) bool {
        return self.pending.items.len < self.config.max_pending_commands and
            self.pending_bytes + bytes <= self.config.max_pending_bytes;
    }

    fn enqueueReserved(self: *CommandPipeline, record: *CommandRecord) void {
        self.pending.appendAssumeCapacity(record);
        self.pending_bytes += recordBytes(record);
    }

    fn outcomeFromRecord(record: *const CommandRecord, deduplicated: bool) CommandOutcome {
        return .{
            .command_id = record.command_id,
            .status = record.status,
            .reason = record.reason,
            .deduplicated = deduplicated,
            .partial_failure = record.partial_failure,
            .conflict_room = if (record.conflict_room_len != 0) record.conflictRoom() else null,
            .target = record.target,
            .value = record.value,
        };
    }

    fn localOutcome(
        request: CommandRequest,
        owned: *const OwnedValue,
        status: CommandStatus,
        reason: Reason,
        conflict_room: ?[]const u8,
    ) CommandOutcome {
        return .{
            .command_id = request.command_id,
            .status = status,
            .reason = reason,
            .conflict_room = conflict_room,
            .target = request.target,
            .value = owned.*,
        };
    }

    fn statusForDeniedReason(reason: Reason) CommandStatus {
        return switch (reason) {
            .grant_expired, .freshness_expired, .deadline_expired => .expired,
            .duplicate_id, .stale_revision => .conflict,
            else => .rejected,
        };
    }

    fn buildRecord(
        request: CommandRequest,
        owned: *const OwnedValue,
        fingerprint_value: [32]u8,
        capability: ?*const state_mod.Capability,
        now: home.Clock,
    ) CommandRecord {
        const record = CommandRecord{
            .command_id = request.command_id,
            .principal = request.actor.principal,
            .actor = request.actor,
            .source = request.source,
            .target = request.target,
            .value = owned.*,
            .kind = if (capability) |cap| cap.kind else .power,
            .request_id = request.request_id,
            .rule_id = request.rule_id,
            .correlation_id = request.correlation_id,
            .cause = request.cause,
            .freshness_token_id = request.freshness_token_id,
            .expected_revision = request.expected_revision,
            .deadline_mono_ms = request.deadline_mono_ms,
            .fingerprint = fingerprint_value,
            .created_utc_ms = now.utc_ms,
            .created_mono_ms = now.mono_ms,
            .updated_utc_ms = now.utc_ms,
            .updated_mono_ms = now.mono_ms,
        };
        return record;
    }

    fn allocRecord(self: *CommandPipeline, record: CommandRecord) !*CommandRecord {
        const ptr = try self.allocator.create(CommandRecord);
        ptr.* = record;
        return ptr;
    }

    fn insertRecord(self: *CommandPipeline, record: CommandRecord) !*CommandRecord {
        const key = recordKey(record.principal.id, record.command_id);
        const ptr = try self.allocRecord(record);
        errdefer self.allocator.destroy(ptr);
        try self.records.put(self.allocator, key, ptr);
        return ptr;
    }

    fn removeRecordByKey(self: *CommandPipeline, key: [32]u8) void {
        if (self.records.fetchRemove(key)) |entry| {
            self.allocator.destroy(entry.value);
        }
    }

    pub fn pruneExpired(self: *CommandPipeline, now_utc_ms: u64) void {
        var expired: std.ArrayListUnmanaged([32]u8) = .empty;
        defer expired.deinit(self.allocator);
        var iterator = self.records.iterator();
        while (iterator.next()) |entry| {
            const record = entry.value_ptr.*;
            if (!isTerminal(record.status) or record.unpersisted_outcome != null) continue;
            if (now_utc_ms < record.created_utc_ms) continue;
            if (now_utc_ms - record.created_utc_ms <= self.config.dedup_retention_ms) continue;
            expired.append(self.allocator, entry.key_ptr.*) catch return;
        }
        for (expired.items) |key| self.removeRecordByKey(key);
    }

    fn lookupRecord(self: *CommandPipeline, principal: Principal, command_id: [16]u8, now_utc_ms: u64) ?*CommandRecord {
        const key = recordKey(principal.id, command_id);
        const record = self.records.get(key) orelse return null;
        if (isTerminal(record.status) and record.unpersisted_outcome == null and now_utc_ms >= record.created_utc_ms and
            now_utc_ms - record.created_utc_ms > self.config.dedup_retention_ms)
        {
            self.removeRecordByKey(key);
            return null;
        }
        return record;
    }

    fn lookupOrLoad(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        ports: Ports,
        principal: Principal,
        command_id: [16]u8,
        now: home.Clock,
    ) (PersistenceError || error{Busy})!?*CommandRecord {
        if (self.lookupRecord(principal, command_id, now.utc_ms)) |record| return record;
        const persistence = ports.persistence;
        if (persistence.load_fn == null) return null;
        var loaded: CommandRecord = .{};
        const found = try persistence.load(principal.id, command_id, &loaded);
        if (!found) return null;
        // The RAM retention window bounds the cache, not the durable ID's
        // lifetime. Only the storage owner can retire a persisted command.
        const reconcile = !isTerminal(loaded.status);
        loaded.outcome_persisted = !reconcile;
        if (reconcile) {
            // Reserve the same bounded retry slot as a live effect. A loaded
            // intent is never eligible for physical dispatch.
            if (!self.canQueue(recordBytes(&loaded))) return error.Busy;
            try self.pending.ensureUnusedCapacity(self.allocator, 1);
            loaded.reconciled_after_restart = true;
        }
        const ptr = try self.insertRecord(loaded);
        if (reconcile) {
            self.enqueueReserved(ptr);
            self.markTerminal(state, ports, ptr, .unknown, .reconciled_after_restart, now);
        }
        return ptr;
    }

    fn storeValidationOutcome(
        self: *CommandPipeline,
        request: CommandRequest,
        owned: *const OwnedValue,
        fingerprint_value: [32]u8,
        capability: ?*const state_mod.Capability,
        status: CommandStatus,
        reason: Reason,
        conflict_room: ?[]const u8,
        now: home.Clock,
    ) !CommandOutcome {
        var record = buildRecord(request, owned, fingerprint_value, capability, now);
        record.status = status;
        record.reason = reason;
        record.setConflictRoom(conflict_room);
        const ptr = try self.insertRecord(record);
        return outcomeFromRecord(ptr, false);
    }

    fn buildObservedClimate(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        policy: *policy_mod.Policy,
    ) ![]policy_mod.ClimateObservedUnit {
        const units = policy.climateUnits();
        const observed = try self.allocator.alloc(policy_mod.ClimateObservedUnit, units.len);
        for (units, 0..) |unit, index| {
            var mode_symbol: ?[]const u8 = null;
            if (state.capabilityById(unit.mode_capability)) |mode_cap| {
                if (mode_cap.state.reported) |reported| {
                    switch (reported) {
                        .symbol => |symbol| mode_symbol = symbol,
                        else => {},
                    }
                }
            }
            observed[index] = .{
                .unit_id = unit.id,
                .group = unit.group,
                .room = unit.room,
                .mode = mode_symbol,
            };
        }
        return observed;
    }

    fn targetAvailable(state: *state_mod.StateStore, capability: *const state_mod.Capability) bool {
        if (capability.tombstoned) return false;
        const device = state.deviceById(capability.device_id) orelse return false;
        if (device.tombstoned) return false;
        const instance = state.instanceById(device.instance_id) orelse return false;
        return instance.enabled and !instance.tombstoned;
    }

    fn validateForSubmission(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        policy: *policy_mod.Policy,
        request: CommandRequest,
        owned: *const OwnedValue,
        now: home.Clock,
    ) !struct {
        ok: bool,
        status: CommandStatus = .rejected,
        reason: Reason = .none,
        conflict_room: ?[]const u8 = null,
        capability: ?*state_mod.Capability = null,
        climate: ?policy_mod.ClimateDecision = null,
        accepted_revision: u64 = 0,
    } {
        const capability = state.capabilityById(request.target) orelse {
            return .{ .ok = false, .reason = .unknown_target };
        };
        if (!targetAvailable(state, capability)) return .{ .ok = false, .reason = .target_unavailable };
        const value = owned.toValue();
        home.validateValue(capability.kind, value) catch {
            return .{ .ok = false, .reason = .invalid_value };
        };
        if (capability.descriptor.access == .read) {
            return .{ .ok = false, .reason = .read_only };
        }
        if (request.deadline_mono_ms == 0 or now.mono_ms >= request.deadline_mono_ms) {
            return .{ .ok = false, .status = .expired, .reason = .deadline_expired };
        }
        const current_revision = capability.state.revision;
        if (request.expected_revision) |expected| {
            if (expected != current_revision) {
                return .{ .ok = false, .status = .conflict, .reason = .stale_revision };
            }
        } else if (request.actor.channel == .remote) {
            return .{ .ok = false, .reason = .invalid_request };
        }
        const accepted_revision = request.expected_revision orelse current_revision;

        const authorization = policy.authorize(.{
            .actor = request.actor,
            .target = request.target,
            .descriptor = capability.descriptor,
            .value = value,
            .now = now,
            .freshness_token_id = request.freshness_token_id,
        });
        if (!authorization.allowed) {
            return .{
                .ok = false,
                .status = statusForDeniedReason(authorization.reason),
                .reason = authorization.reason,
            };
        }

        var climate_decision: ?policy_mod.ClimateDecision = null;
        if (policy.climateUnitForCapability(request.target) != null) {
            const observed = try self.buildObservedClimate(state, policy);
            defer self.allocator.free(observed);
            const decision = policy.validateClimateCommand(request.target, request.actor, value, now, observed);
            if (!decision.allowed) {
                return .{
                    .ok = false,
                    .reason = decision.reason,
                    .conflict_room = decision.conflicting_room,
                };
            }
            climate_decision = decision;
        }
        return .{
            .ok = true,
            .capability = capability,
            .climate = climate_decision,
            .accepted_revision = accepted_revision,
        };
    }

    pub fn submit(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        policy: *policy_mod.Policy,
        ports: Ports,
        request: CommandRequest,
        now: home.Clock,
    ) !CommandOutcome {
        self.stats.submitted += 1;
        if (isZeroId(request.command_id)) {
            var owned = OwnedValue{};
            return localOutcome(request, &owned, .rejected, .invalid_request, null);
        }

        const owned = switch (request.kind) {
            .absolute => |value| OwnedValue.fromValue(value) catch {
                return localOutcome(request, &OwnedValue{}, .rejected, .invalid_value, null);
            },
            .toggle => return localOutcome(request, &OwnedValue{}, .rejected, .toggle_not_allowed, null),
            .relative => return localOutcome(request, &OwnedValue{}, .rejected, .relative_not_allowed, null),
            .action_list => return localOutcome(request, &OwnedValue{}, .rejected, .action_list_not_allowed, null),
        };
        const fingerprint_value = fingerprint(&owned, request.target, request.expected_revision);

        self.pruneExpired(now.utc_ms);
        const existing = self.lookupOrLoad(state, ports, request.actor.principal, request.command_id, now) catch |err| {
            switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Busy => return localOutcome(request, &owned, .rejected, .busy, null),
                else => return localOutcome(request, &owned, .failed, .persistence_failed, null),
            }
        };
        if (existing) |record| {
            if (std.mem.eql(u8, &record.fingerprint, &fingerprint_value)) {
                self.stats.dedup_hits += 1;
                return outcomeFromRecord(record, true);
            }
            self.stats.conflicts += 1;
            return localOutcome(request, &owned, .conflict, .duplicate_id, null);
        }

        const validation = try self.validateForSubmission(state, policy, request, &owned, now);
        if (!validation.ok) {
            const status = validation.status;
            switch (status) {
                .expired => self.stats.expired += 1,
                .conflict => self.stats.conflicts += 1,
                else => self.stats.rejected += 1,
            }
            if (status == .rejected and validation.reason == .busy) return localOutcome(request, &owned, status, validation.reason, validation.conflict_room);
            if (status == .rejected and validation.reason == .outstanding_command) {
                return localOutcome(request, &owned, status, validation.reason, validation.conflict_room);
            }
            return self.storeValidationOutcome(
                request,
                &owned,
                fingerprint_value,
                validation.capability,
                status,
                validation.reason,
                validation.conflict_room,
                now,
            );
        }

        const capability = validation.capability.?;
        // At most one outstanding mutation per target.
        for (self.pending.items) |pending_record| {
            if (std.mem.eql(u8, &pending_record.target.bytes, &request.target.bytes)) {
                return localOutcome(request, &owned, .rejected, .outstanding_command, null);
            }
        }
        // Global pending command count and byte budget.
        const record_size = @sizeOf(CommandRecord) + owned.memoryBytes();
        if (!self.canQueue(record_size)) {
            self.stats.busy += 1;
            self.observation_gap = true;
            self.stats.observation_gaps += 1;
            state.markAllNeedsReconcile();
            return localOutcome(request, &owned, .rejected, .busy, null);
        }

        var record = buildRecord(request, &owned, fingerprint_value, capability, now);
        record.accepted_revision = validation.accepted_revision;
        record.is_write_only = capability.write_only or capability.descriptor.access == .action;
        if (validation.climate) |climate| {
            record.climate_unit = climate.unit_id;
            record.climate_group = climate.group_id;
            record.climate_protocol = climate.protocol;
            record.climate_is_heat = climate.is_heat;
            record.climate_approved_setpoint = climate.approved_setpoint;
        }

        // Reserve tracking before committing the intent; no allocation is
        // needed to retain a failed outcome after physical dispatch.
        try self.records.ensureUnusedCapacity(self.allocator, 1);
        try self.pending.ensureUnusedCapacity(self.allocator, 1);
        const record_ptr = try self.allocRecord(record);
        const intent = ports.persistence.persistIntent(record_ptr) catch |err| {
            self.allocator.destroy(record_ptr);
            if (err == error.CommandConflict) {
                self.stats.conflicts += 1;
                return localOutcome(request, &owned, .conflict, .duplicate_id, null);
            }
            self.stats.rejected += 1;
            return localOutcome(request, &owned, .failed, .persistence_failed, null);
        };
        if (!intent.inserted) {
            // The unique-key insert is authoritative even when the preceding
            // lookup missed. Never adopt another dispatcher's pending intent.
            self.allocator.destroy(record_ptr);
            self.stats.dedup_hits += 1;
            var replay = localOutcome(request, &owned, intent.status, .none, null);
            replay.deduplicated = true;
            return replay;
        }
        self.stats.persisted_intents += 1;

        const key = recordKey(request.actor.principal.id, request.command_id);
        self.records.putAssumeCapacity(key, record_ptr);

        const value = owned.toValue();
        state.setDesired(request.target, value) catch {};
        state.setPendingCommand(request.target, request.command_id) catch {};
        self.enqueueReserved(record_ptr);
        self.stats.accepted += 1;
        if (validation.climate) |climate| {
            if (climate.is_setpoint) {
                if (climate.approved_setpoint) |setpoint| {
                    if (climate.unit_id) |unit_id| policy.recordClimateSetpoint(unit_id, setpoint);
                }
            }
        }
        return outcomeFromRecord(record_ptr, false);
    }

    fn removeFromPending(self: *CommandPipeline, record: *CommandRecord) bool {
        for (self.pending.items, 0..) |item, index| {
            if (item == record) {
                _ = self.pending.orderedRemove(index);
                const bytes = recordBytes(record);
                if (self.pending_bytes >= bytes) {
                    self.pending_bytes -= bytes;
                } else {
                    self.pending_bytes = 0;
                }
                return true;
            }
        }
        return false;
    }

    fn persistOutcome(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        ports: Ports,
        record: *CommandRecord,
        terminal: TerminalOutcome,
    ) void {
        // The persistence hook needs the final status, but readers of the
        // live record must not see it until the transaction has committed.
        var candidate = record.*;
        candidate.status = terminal.status;
        candidate.reason = terminal.reason;
        candidate.unpersisted_outcome = null;
        ports.persistence.persistOutcome(&candidate) catch {
            self.stats.outcome_persistence_failures += 1;
            record.unpersisted_outcome = terminal;
            record.status = .unknown;
            record.reason = .persistence_failed;
            return;
        };
        record.status = terminal.status;
        record.reason = terminal.reason;
        record.unpersisted_outcome = null;
        record.outcome_persisted = true;
        self.stats.persisted_outcomes += 1;
        state.clearPendingCommand(record.target, record.command_id);
        _ = self.removeFromPending(record);
        switch (terminal.status) {
            .confirmed => self.stats.confirmed += 1,
            .assumed => self.stats.assumed += 1,
            .unknown => self.stats.unknown += 1,
            .failed => self.stats.failed += 1,
            .rejected => self.stats.rejected += 1,
            .expired => self.stats.expired += 1,
            .conflict => self.stats.conflicts += 1,
            .accepted, .submitted => unreachable,
        }
    }

    fn markTerminal(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        ports: Ports,
        record: *CommandRecord,
        status: CommandStatus,
        reason: Reason,
        now: home.Clock,
    ) void {
        record.updated_utc_ms = now.utc_ms;
        record.updated_mono_ms = now.mono_ms;
        self.persistOutcome(state, ports, record, .{ .status = status, .reason = reason });
    }

    fn revalidateForDispatch(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        policy: *policy_mod.Policy,
        record: *CommandRecord,
        now: home.Clock,
    ) !struct {
        ok: bool,
        status: CommandStatus = .rejected,
        reason: Reason = .none,
        conflict_room: ?[]const u8 = null,
        capability: ?*state_mod.Capability = null,
        climate: ?policy_mod.ClimateDecision = null,
    } {
        if (record.deadline_mono_ms == 0 or now.mono_ms >= record.deadline_mono_ms) {
            return .{ .ok = false, .status = .expired, .reason = .deadline_expired };
        }
        const capability = state.capabilityById(record.target) orelse {
            return .{ .ok = false, .reason = .target_unavailable };
        };
        if (!targetAvailable(state, capability)) return .{ .ok = false, .reason = .target_unavailable };
        const expected_revision = record.expected_revision orelse record.accepted_revision;
        if (capability.state.revision != expected_revision) {
            return .{ .ok = false, .status = .conflict, .reason = .stale_revision };
        }
        const value = record.value.toValue();
        home.validateValue(capability.kind, value) catch {
            return .{ .ok = false, .reason = .invalid_value };
        };
        if (capability.descriptor.access == .read) {
            return .{ .ok = false, .reason = .read_only };
        }
        const authorization = policy.authorize(.{
            .actor = record.actor,
            .target = record.target,
            .descriptor = capability.descriptor,
            .value = value,
            .now = now,
            .freshness_token_id = record.freshness_token_id,
        });
        if (!authorization.allowed) {
            return .{
                .ok = false,
                .status = statusForDeniedReason(authorization.reason),
                .reason = authorization.reason,
            };
        }
        var climate_decision: ?policy_mod.ClimateDecision = null;
        if (policy.climateUnitForCapability(record.target) != null) {
            const observed = try self.buildObservedClimate(state, policy);
            defer self.allocator.free(observed);
            const decision = policy.validateClimateCommand(record.target, record.actor, value, now, observed);
            if (!decision.allowed) {
                return .{
                    .ok = false,
                    .reason = decision.reason,
                    .conflict_room = decision.conflicting_room,
                };
            }
            climate_decision = decision;
            record.climate_approved_setpoint = decision.approved_setpoint;
        }
        return .{
            .ok = true,
            .capability = capability,
            .climate = climate_decision,
        };
    }

    fn applyReadbackObservation(
        state: *state_mod.StateStore,
        capability: *state_mod.Capability,
        result: *const ReadbackResult,
    ) void {
        const observed_value = result.value orelse return;
        _ = state.applyObservation(
            capability.handle,
            observed_value,
            result.quality,
            result.observed_utc_ms,
            result.receipt_mono_ms,
            .driver,
        ) catch {};
    }

    fn readbackFor(
        self: *CommandPipeline,
        ports: Ports,
        record: *CommandRecord,
        capability: *state_mod.Capability,
        value: home.Value,
        fresh: bool,
        now: home.Clock,
    ) ?ReadbackResult {
        if (ports.readback.ptr == null or ports.readback.read_fn == null) return null;
        self.stats.readbacks += 1;
        const result = ports.readback.read(.{
            .target = record.target,
            .capability = record.target,
            .key = capability.key(),
            .desired = value,
            .command_id = record.command_id,
            .fresh = fresh,
            .now_mono_ms = now.mono_ms,
            .deadline_mono_ms = record.deadline_mono_ms,
        }) catch return null;
        return result;
    }

    fn timeoutReadback(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        ports: Ports,
        record: *CommandRecord,
        capability: *state_mod.Capability,
        value: home.Value,
        now: home.Clock,
    ) void {
        const maybe = self.readbackFor(ports, record, capability, value, false, now);
        if (maybe) |result| {
            if (result.status == .fresh and
                result.isFreshEvidence(now.mono_ms, record.dispatch_started_mono_ms, self.config.readback_max_age_ms))
            {
                if (record.value.eqlValue(result.value.?)) {
                    applyReadbackObservation(state, capability, &result);
                    self.markTerminal(state, ports, record, .confirmed, .none, now);
                    return;
                }
                applyReadbackObservation(state, capability, &result);
                self.markTerminal(state, ports, record, .failed, .readback_mismatch, now);
                return;
            }
        }
        if (record.is_write_only) {
            self.markTerminal(state, ports, record, .assumed, .write_only_assumed, now);
        } else {
            self.markTerminal(state, ports, record, .unknown, .readback_failed, now);
        }
    }

    fn confirmFromReadback(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        ports: Ports,
        record: *CommandRecord,
        capability: *state_mod.Capability,
        value: home.Value,
        now: home.Clock,
        preserved_before: []const u8,
    ) void {
        if (record.is_write_only) {
            self.markTerminal(state, ports, record, .assumed, .write_only_assumed, now);
            return;
        }
        const maybe = self.readbackFor(ports, record, capability, value, false, now);
        const result = maybe orelse {
            self.markTerminal(state, ports, record, .unknown, .readback_failed, now);
            return;
        };
        if (result.status == .not_ready) {
            record.updated_utc_ms = now.utc_ms;
            record.updated_mono_ms = now.mono_ms;
            return;
        }
        if (result.status != .fresh or
            !result.isFreshEvidence(now.mono_ms, record.dispatch_started_mono_ms, self.config.readback_max_age_ms))
        {
            self.markTerminal(state, ports, record, .unknown, .readback_failed, now);
            return;
        }
        const observed = result.value orelse {
            self.markTerminal(state, ports, record, .unknown, .readback_failed, now);
            return;
        };
        if (!record.value.eqlValue(observed)) {
            applyReadbackObservation(state, capability, &result);
            self.markTerminal(state, ports, record, .failed, .readback_mismatch, now);
            return;
        }
        if (preserved_before.len != 0 and result.preserved_fields.len != 0 and
            !std.mem.eql(u8, preserved_before, result.preserved_fields))
        {
            applyReadbackObservation(state, capability, &result);
            self.markTerminal(state, ports, record, .failed, .readback_mismatch, now);
            return;
        }
        applyReadbackObservation(state, capability, &result);
        self.markTerminal(state, ports, record, .confirmed, .none, now);
    }

    fn deliveryFailure(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        ports: Ports,
        record: *CommandRecord,
        capability: *state_mod.Capability,
        value: home.Value,
        err: home.DriverError,
        now: home.Clock,
    ) void {
        switch (err) {
            error.Timeout, error.Transport => {
                self.stats.timeouts += 1;
                self.timeoutReadback(state, ports, record, capability, value, now);
            },
            error.Offline => self.markTerminal(state, ports, record, .failed, .driver_offline, now),
            error.Unsupported => self.markTerminal(state, ports, record, .failed, .driver_unsupported, now),
            error.Cancelled => self.markTerminal(state, ports, record, .failed, .cancelled, now),
            else => self.markTerminal(state, ports, record, .failed, .driver_error, now),
        }
    }

    fn handleSubmittedDelivery(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        ports: Ports,
        record: *CommandRecord,
        capability: *state_mod.Capability,
        value: home.Value,
        delivery: home.Delivery,
        now: home.Clock,
        preserved_before: []const u8,
    ) void {
        record.delivery = delivery;
        switch (delivery) {
            .rejected => self.markTerminal(state, ports, record, .failed, .driver_rejected, now),
            .submitted => {
                self.confirmFromReadback(state, ports, record, capability, value, now, preserved_before);
            },
            .uncertain => {
                const maybe = self.readbackFor(ports, record, capability, value, false, now);
                if (maybe) |result| {
                    if (result.status == .fresh and
                        result.isFreshEvidence(now.mono_ms, record.dispatch_started_mono_ms, self.config.readback_max_age_ms))
                    {
                        if (record.value.eqlValue(result.value.?)) {
                            applyReadbackObservation(state, capability, &result);
                            self.markTerminal(state, ports, record, .confirmed, .none, now);
                        } else {
                            applyReadbackObservation(state, capability, &result);
                            self.markTerminal(state, ports, record, .failed, .readback_mismatch, now);
                        }
                        return;
                    }
                }
                self.markTerminal(state, ports, record, .unknown, .readback_failed, now);
            },
        }
    }

    fn executeStep(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        policy: *policy_mod.Policy,
        ports: Ports,
        record: *CommandRecord,
        capability: *state_mod.Capability,
        request: ExecutionRequest,
        now: home.Clock,
        preserved_before: []const u8,
    ) bool {
        _ = policy;
        const delivery = ports.executor.execute(request) catch |err| {
            self.deliveryFailure(state, ports, record, capability, record.value.toValue(), err, now);
            return true;
        };
        self.handleSubmittedDelivery(
            state,
            ports,
            record,
            capability,
            record.value.toValue(),
            delivery,
            now,
            preserved_before,
        );
        return true;
    }

    fn dispatchRecord(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        policy: *policy_mod.Policy,
        ports: Ports,
        record: *CommandRecord,
        capability: *state_mod.Capability,
        now: home.Clock,
    ) void {
        const value = record.value.toValue();
        const key = capability.key();
        const deadline_value: home.Write = .{
            .command_id = record.command_id,
            .key = key,
            .value = value,
            .deadline_mono_ms = record.deadline_mono_ms,
        };

        // Combined-write protocols must first read fresh state so unrelated
        // fields (fan mode, swing, ...) are preserved and the result is
        // confirmed against device evidence.
        var preserved_before: []const u8 = &.{};
        if (record.climate_protocol) |protocol| {
            if (protocol == .combined_write) {
                const pre = self.readbackFor(ports, record, capability, value, true, now) orelse {
                    self.markTerminal(state, ports, record, .unknown, .readback_failed, now);
                    return;
                };
                if (pre.status != .fresh or !pre.isFreshNow(now.mono_ms, self.config.readback_max_age_ms)) {
                    self.markTerminal(state, ports, record, .unknown, .readback_failed, now);
                    return;
                }
                preserved_before = pre.preserved_fields;
                var mode_symbol: ?[]const u8 = null;
                if (record.climate_is_heat) {
                    mode_symbol = "heat";
                } else if (record.value.tag == .symbol) {
                    mode_symbol = record.value.symbol[0..record.value.symbol_len];
                } else if (pre.value) |pre_value| {
                    switch (pre_value) {
                        .symbol => |symbol| mode_symbol = symbol,
                        else => {},
                    }
                }
                const target_temperature: ?i64 = if (record.climate_is_heat or record.value.tag == .integer)
                    record.climate_approved_setpoint orelse (if (record.value.tag == .integer) record.value.integer else null)
                else
                    null;
                const request = ExecutionRequest{
                    .command_id = record.command_id,
                    .target = record.target,
                    .capability = record.target,
                    .key = key,
                    .value = value,
                    .write = deadline_value,
                    .deadline_mono_ms = record.deadline_mono_ms,
                    .now_mono_ms = now.mono_ms,
                    .combined = true,
                    .climate_mode = mode_symbol,
                    .target_temperature = target_temperature,
                    .preserved_fields = preserved_before,
                    .step_index = 0,
                    .step_count = 1,
                };
                _ = self.executeStep(state, policy, ports, record, capability, request, now, preserved_before);
                return;
            }

            if (protocol == .separate_writes and record.climate_is_heat and record.climate_approved_setpoint != null) {
                const unit = policy.climateUnitById(record.climate_unit orelse capability.id) orelse {
                    self.markTerminal(state, ports, record, .failed, .driver_error, now);
                    return;
                };
                const temp_cap = state.capabilityById(unit.temperature_capability) orelse {
                    self.markTerminal(state, ports, record, .failed, .target_unavailable, now);
                    return;
                };
                const setpoint = record.climate_approved_setpoint.?;
                const temperature_preflight = home.Value{ .integer = setpoint };
                if (!targetAvailable(state, temp_cap) or temp_cap.descriptor.access == .read) {
                    self.markTerminal(state, ports, record, .failed, .target_unavailable, now);
                    return;
                }
                home.validateValue(temp_cap.kind, temperature_preflight) catch {
                    self.markTerminal(state, ports, record, .failed, .invalid_value, now);
                    return;
                };
                const temp_authorization = policy.authorize(.{
                    .actor = record.actor,
                    .target = temp_cap.id,
                    .descriptor = temp_cap.descriptor,
                    .value = temperature_preflight,
                    .now = now,
                    .freshness_token_id = record.freshness_token_id,
                });
                if (!temp_authorization.allowed) {
                    self.markTerminal(state, ports, record, statusForDeniedReason(temp_authorization.reason), temp_authorization.reason, now);
                    return;
                }
                const temp_climate = policy.validateClimateCommand(temp_cap.id, record.actor, temperature_preflight, now, &.{});
                if (!temp_climate.allowed) {
                    record.setConflictRoom(temp_climate.conflicting_room);
                    self.markTerminal(state, ports, record, .rejected, temp_climate.reason, now);
                    return;
                }
                const mode_step = ExecutionRequest{
                    .command_id = record.command_id,
                    .target = record.target,
                    .capability = record.target,
                    .key = key,
                    .value = value,
                    .write = deadline_value,
                    .deadline_mono_ms = record.deadline_mono_ms,
                    .now_mono_ms = now.mono_ms,
                    .climate_mode = "heat",
                    .step_index = 0,
                    .step_count = 2,
                };
                // Validate the complete multi-write operation before the first
                // physical write: both capability references and bounds are
                // already checked during admission.
                const delivery_one = ports.executor.execute(mode_step) catch |err| {
                    self.deliveryFailure(state, ports, record, capability, value, err, now);
                    return;
                };
                record.delivery = delivery_one;
                if (delivery_one != .submitted) {
                    self.handleSubmittedDelivery(state, ports, record, capability, value, delivery_one, now, &.{});
                    return;
                }
                const temperature_value = temperature_preflight;
                const temp_key = temp_cap.key();
                const temp_write = home.Write{
                    .command_id = record.command_id,
                    .key = temp_key,
                    .value = temperature_value,
                    .deadline_mono_ms = record.deadline_mono_ms,
                };
                const temp_step = ExecutionRequest{
                    .command_id = record.command_id,
                    .target = temp_cap.id,
                    .capability = temp_cap.id,
                    .key = temp_key,
                    .value = temperature_value,
                    .write = temp_write,
                    .deadline_mono_ms = record.deadline_mono_ms,
                    .now_mono_ms = now.mono_ms,
                    .target_temperature = setpoint,
                    .step_index = 1,
                    .step_count = 2,
                };
                const delivery_two = ports.executor.execute(temp_step) catch |err| {
                    record.partial_failure = true;
                    switch (err) {
                        error.Timeout, error.Transport => {
                            self.stats.timeouts += 1;
                            self.markTerminal(state, ports, record, .unknown, .partial_failure, now);
                        },
                        else => self.markTerminal(state, ports, record, .failed, .partial_failure, now),
                    }
                    return;
                };
                record.delivery = delivery_two;
                if (delivery_two != .submitted) {
                    record.partial_failure = true;
                    const status: CommandStatus = if (delivery_two == .uncertain) .unknown else .failed;
                    self.markTerminal(state, ports, record, status, .partial_failure, now);
                    return;
                }
                self.confirmFromReadback(state, ports, record, capability, value, now, &.{});
                return;
            }
        }

        const request = ExecutionRequest{
            .command_id = record.command_id,
            .target = record.target,
            .capability = record.target,
            .key = key,
            .value = value,
            .write = deadline_value,
            .deadline_mono_ms = record.deadline_mono_ms,
            .now_mono_ms = now.mono_ms,
        };
        _ = self.executeStep(state, policy, ports, record, capability, request, now, preserved_before);
    }

    fn pollTimeoutsInternal(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        ports: Ports,
        now: home.Clock,
    ) void {
        var index: usize = 0;
        while (index < self.pending.items.len) {
            const record = self.pending.items[index];
            if (record.unpersisted_outcome) |terminal| {
                // Retry only the commit, once per pass. Do not refresh the
                // evidence timestamp, repeat readback or reissue the effect.
                self.persistOutcome(state, ports, record, terminal);
            } else if (record.status == .submitted and now.mono_ms >= record.deadline_mono_ms) {
                if (state.capabilityById(record.target)) |capability| {
                    self.stats.timeouts += 1;
                    self.timeoutReadback(state, ports, record, capability, record.value.toValue(), now);
                } else {
                    self.markTerminal(state, ports, record, .failed, .target_unavailable, now);
                }
            }
            // Only a committed outcome removed the record at this index.
            if (!record.outcome_persisted) index += 1;
        }
    }

    pub fn pollTimeouts(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        now: home.Clock,
        ports: Ports,
    ) void {
        self.pollTimeoutsInternal(state, ports, now);
    }

    pub fn pump(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        policy: *policy_mod.Policy,
        now: home.Clock,
        ports: Ports,
    ) !void {
        self.pollTimeoutsInternal(state, ports, now);

        var index: usize = 0;
        while (index < self.pending.items.len) {
            const record = self.pending.items[index];
            if (record.status != .accepted) {
                index += 1;
                continue;
            }

            if (record.climate_group) |group_id| {
                var blocked = false;
                for (self.pending.items, 0..) |other, other_index| {
                    if (other == record) continue;
                    if (other.climate_group == null or !other.climate_group.?.eql(group_id)) continue;
                    if (other.status == .submitted or other.unpersisted_outcome != null) {
                        blocked = true;
                        break;
                    }
                    if (other_index < index and other.status == .accepted) {
                        blocked = true;
                        break;
                    }
                }
                if (blocked) {
                    index += 1;
                    continue;
                }
            }

            const revalidation = try self.revalidateForDispatch(state, policy, record, now);
            if (!revalidation.ok) {
                record.setConflictRoom(revalidation.conflict_room);
                self.markTerminal(state, ports, record, revalidation.status, revalidation.reason, now);
            } else {
                record.status = .submitted;
                record.dispatch_started_mono_ms = now.mono_ms;
                record.dispatch_count += 1;
                record.updated_utc_ms = now.utc_ms;
                record.updated_mono_ms = now.mono_ms;
                self.stats.dispatched += 1;
                self.dispatchRecord(state, policy, ports, record, revalidation.capability.?, now);
            }
            if (!record.outcome_persisted) index += 1;
        }
    }

    pub fn notifyObservation(
        self: *CommandPipeline,
        state: *state_mod.StateStore,
        now: home.Clock,
        ports: Ports,
        target: home.PublicId,
        value: home.Value,
        quality: home.Quality,
        observed_utc_ms: u64,
        receipt_mono_ms: u64,
        source: home.Source,
    ) void {
        _ = observed_utc_ms;
        _ = source;
        var index: usize = 0;
        while (index < self.pending.items.len) {
            const record = self.pending.items[index];
            if (record.status != .submitted or !record.target.eql(target)) {
                index += 1;
                continue;
            }
            if (!record.value.eqlValue(value) or !freshQuality(quality)) {
                index += 1;
                continue;
            }
            if (receipt_mono_ms < record.dispatch_started_mono_ms) {
                index += 1;
                continue;
            }
            var max_age = self.config.readback_max_age_ms;
            if (state.capabilityById(target)) |capability| {
                if (capability.descriptor.freshness_policy.max_age_ms) |age| max_age = age;
            }
            if (now.mono_ms < receipt_mono_ms or now.mono_ms - receipt_mono_ms > max_age) {
                index += 1;
                continue;
            }
            self.markTerminal(state, ports, record, .confirmed, .none, now);
            return;
        }
    }

    pub fn getOutcome(self: *const CommandPipeline, principal: Principal, command_id: [16]u8) ?CommandOutcome {
        const key = recordKey(principal.id, command_id);
        const record = self.records.get(key) orelse return null;
        return outcomeFromRecord(record, false);
    }

    pub fn getRecord(self: *const CommandPipeline, principal: Principal, command_id: [16]u8) ?*const CommandRecord {
        const key = recordKey(principal.id, command_id);
        return self.records.get(key);
    }
};

const testing = std.testing;

const TestPersistence = struct {
    allocator: std.mem.Allocator,
    intents: std.ArrayListUnmanaged(CommandRecord) = .empty,
    outcomes: std.ArrayListUnmanaged(CommandRecord) = .empty,
    fail_intent: bool = false,
    fail_outcome: bool = false,
    disable_load: bool = false,
    existing_status: ?CommandStatus = null,

    fn init(allocator: std.mem.Allocator) TestPersistence {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *TestPersistence) void {
        self.intents.deinit(self.allocator);
        self.outcomes.deinit(self.allocator);
    }

    fn port(self: *TestPersistence) Persistence {
        return .{
            .ptr = self,
            .load_fn = loadHook,
            .persist_intent_fn = intentHook,
            .persist_outcome_fn = outcomeHook,
        };
    }

    fn loadHook(ctx: *anyopaque, principal_id: [16]u8, command_id: [16]u8, out: *CommandRecord) PersistenceError!bool {
        const self: *TestPersistence = @ptrCast(@alignCast(ctx));
        if (self.disable_load) return false;
        var index = self.outcomes.items.len;
        while (index > 0) {
            index -= 1;
            const record = self.outcomes.items[index];
            if (std.mem.eql(u8, &record.principal.id, &principal_id) and
                std.mem.eql(u8, &record.command_id, &command_id))
            {
                out.* = record;
                return true;
            }
        }
        index = self.intents.items.len;
        while (index > 0) {
            index -= 1;
            const record = self.intents.items[index];
            if (std.mem.eql(u8, &record.principal.id, &principal_id) and
                std.mem.eql(u8, &record.command_id, &command_id))
            {
                out.* = record;
                return true;
            }
        }
        return false;
    }

    fn intentHook(ctx: *anyopaque, record: *const CommandRecord) PersistenceError!IntentResult {
        const self: *TestPersistence = @ptrCast(@alignCast(ctx));
        if (self.fail_intent) return error.StorageFailed;
        if (self.existing_status) |status| return .{ .inserted = false, .status = status };
        self.intents.append(self.allocator, record.*) catch return error.OutOfMemory;
        return .{ .inserted = true, .status = record.status };
    }

    fn outcomeHook(ctx: *anyopaque, record: *const CommandRecord) PersistenceError!void {
        const self: *TestPersistence = @ptrCast(@alignCast(ctx));
        if (self.fail_outcome) return error.StorageFailed;
        self.outcomes.append(self.allocator, record.*) catch return error.OutOfMemory;
    }
};

const TestExecutor = struct {
    calls: usize = 0,
    delivery: home.Delivery = .submitted,
    error_value: ?home.DriverError = null,
    error_on_call: ?usize = null,
    reject_on_call: ?usize = null,
    last: ?ExecutionRequest = null,
    last_preserved: [64]u8 = @splat(0),
    last_preserved_len: usize = 0,
    last_combined: bool = false,
    last_target_temperature: ?i64 = null,
    last_mode: [16]u8 = @splat(0),
    last_mode_len: usize = 0,

    fn port(self: *TestExecutor) DriverExecutor {
        return .{ .ptr = self, .execute_fn = executeHook };
    }

    fn executeHook(ctx: *anyopaque, request: ExecutionRequest) home.DriverError!home.Delivery {
        const self: *TestExecutor = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        self.last = request;
        self.last_combined = request.combined;
        self.last_target_temperature = request.target_temperature;
        if (request.climate_mode) |mode_symbol| {
            const len = @min(mode_symbol.len, self.last_mode.len);
            @memcpy(self.last_mode[0..len], mode_symbol[0..len]);
            self.last_mode_len = len;
        } else {
            self.last_mode_len = 0;
        }
        const preserved_len = @min(request.preserved_fields.len, self.last_preserved.len);
        @memcpy(self.last_preserved[0..preserved_len], request.preserved_fields[0..preserved_len]);
        self.last_preserved_len = preserved_len;
        if (self.error_on_call) |call_number| {
            if (self.calls == call_number) return self.error_value orelse error.Timeout;
        }
        if (self.reject_on_call) |call_number| {
            if (self.calls == call_number) return .rejected;
        }
        return self.delivery;
    }

    fn preserved(self: *const TestExecutor) []const u8 {
        return self.last_preserved[0..self.last_preserved_len];
    }

    fn mode(self: *const TestExecutor) []const u8 {
        return self.last_mode[0..self.last_mode_len];
    }
};

const TestReadback = struct {
    calls: usize = 0,
    status: ReadbackStatus = .fresh,
    quality: home.Quality = .confirmed,
    value: ?home.Value = null,
    fail: bool = false,
    preserved: [64]u8 = @splat(0),
    preserved_len: usize = 0,
    receipt_override: ?u64 = null,
    observed_utc_override: ?u64 = null,

    fn port(self: *TestReadback) Readback {
        return .{ .ptr = self, .read_fn = readHook };
    }

    fn setPreserved(self: *TestReadback, text: []const u8) void {
        const len = @min(text.len, self.preserved.len);
        @memcpy(self.preserved[0..len], text[0..len]);
        self.preserved_len = len;
    }

    fn readHook(ctx: *anyopaque, request: ReadbackRequest) home.DriverError!ReadbackResult {
        const self: *TestReadback = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        if (self.fail) return error.Timeout;
        const value = self.value orelse request.desired;
        return .{
            .status = self.status,
            .value = switch (self.status) {
                .fresh, .not_ready => value,
                else => null,
            },
            .quality = self.quality,
            .observed_utc_ms = self.observed_utc_override orelse request.now_mono_ms,
            .receipt_mono_ms = self.receipt_override orelse request.now_mono_ms,
            .preserved_fields = self.preserved[0..self.preserved_len],
        };
    }
};

const TestFixture = struct {
    allocator: std.mem.Allocator,
    store: state_mod.StateStore,
    policy: policy_mod.Policy,
    pipeline: CommandPipeline,
    persistence: TestPersistence,
    executor: TestExecutor,
    readback: TestReadback,
    now: home.Clock = .{ .mono_ms = 1_000, .utc_ms = 1_000_000 },

    fn init(allocator: std.mem.Allocator) TestFixture {
        return .{
            .allocator = allocator,
            .store = state_mod.StateStore.init(allocator),
            .policy = policy_mod.Policy.init(allocator),
            .pipeline = CommandPipeline.init(allocator, .{}),
            .persistence = TestPersistence.init(allocator),
            .executor = .{},
            .readback = .{},
        };
    }

    fn deinit(self: *TestFixture) void {
        self.persistence.deinit();
        self.pipeline.deinit();
        self.policy.deinit();
        self.store.deinit();
    }

    fn ports(self: *TestFixture) Ports {
        return .{
            .persistence = self.persistence.port(),
            .executor = self.executor.port(),
            .readback = self.readback.port(),
        };
    }

    fn addBrightness(self: *TestFixture, external: []const u8, endpoint: []const u8) !home.PublicId {
        const instance = try self.store.ensureInstance("test", "bridge", "Bridge");
        const device = try self.store.ensureDevice(instance, external, "Lamp");
        const cap = try self.store.ensureCapability(device, .{
            .external_device = external,
            .endpoint = endpoint,
            .kind = .brightness,
        }, home.descriptor(.brightness));
        try self.policy.configureTarget(cap, home.descriptor(.brightness), .{ .integer_range = .{ .min = 0, .max = 100 } }, .{ .local = true, .remote = true, .rule = true });
        return cap;
    }

    fn addClimateCapability(self: *TestFixture, external: []const u8, kind: home.Kind) !home.PublicId {
        const instance = try self.store.ensureInstance("daikin", "cloud-controller", "Daikin");
        const device = try self.store.ensureDevice(instance, external, "Unit");
        const cap = try self.store.ensureCapability(device, .{
            .external_device = external,
            .endpoint = "main",
            .kind = kind,
        }, home.descriptor(kind));
        return cap;
    }
};

fn localCommand(id_byte: u8, target: home.PublicId, value: home.Value, revision: ?u64, deadline: u64) CommandRequest {
    return .{
        .command_id = @splat(id_byte),
        .actor = Actor.localOwner(),
        .target = target,
        .kind = .{ .absolute = value },
        .expected_revision = revision,
        .deadline_mono_ms = deadline,
    };
}

fn rebuildPipeline(fixture: *TestFixture) !void {
    fixture.pipeline.deinit();
    fixture.pipeline = CommandPipeline.init(fixture.allocator, .{});
}

test "dedup identical retry and conflict on reused id with retention" {
    const allocator = testing.allocator;
    var fixture = TestFixture.init(allocator);
    defer fixture.deinit();

    const cap = try fixture.addBrightness("lamp-1", "main");
    const request = localCommand(1, cap, .{ .integer = 50 }, 0, fixture.now.mono_ms + 5_000);
    const accepted = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expectEqual(CommandStatus.accepted, accepted.status);
    try testing.expectEqual(@as(usize, 1), fixture.pipeline.pending.items.len);
    try testing.expectEqual(@as(usize, 1), fixture.persistence.intents.items.len);
    try testing.expectEqual(@as(i64, 50), fixture.store.capabilityById(cap).?.state.desired.?.integer);
    try testing.expect(fixture.store.capabilityById(cap).?.state.reported == null);
    try testing.expect(fixture.store.capabilityById(cap).?.state.pending_command_id != null);

    const retry = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expectEqual(CommandStatus.accepted, retry.status);
    try testing.expect(retry.deduplicated);
    try testing.expectEqual(@as(usize, 1), fixture.pipeline.pending.items.len);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);

    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);
    const confirmed = fixture.pipeline.getOutcome(request.actor.principal, request.command_id).?;
    try testing.expectEqual(CommandStatus.confirmed, confirmed.status);
    try testing.expectEqual(@as(i64, 50), fixture.store.capabilityById(cap).?.state.reported.?.integer);
    try testing.expect(fixture.store.capabilityById(cap).?.state.pending_command_id == null);

    const retry_after = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expect(retry_after.deduplicated);
    try testing.expectEqual(CommandStatus.confirmed, retry_after.status);
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);

    var conflicting = request;
    conflicting.kind = .{ .absolute = .{ .integer = 60 } };
    const conflict = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), conflicting, fixture.now);
    try testing.expectEqual(CommandStatus.conflict, conflict.status);
    try testing.expectEqual(Reason.duplicate_id, conflict.reason);
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);

    // The RAM cache expires after 24 hours; a retained row still owns the ID.
    fixture.now.utc_ms += 24 * 60 * 60 * 1000 + 1;
    const retained = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expect(retained.deduplicated);
    try testing.expectEqual(CommandStatus.confirmed, retained.status);
    const retained_conflict = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), conflicting, fixture.now);
    try testing.expectEqual(Reason.duplicate_id, retained_conflict.reason);
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);

    // Only physical eviction of the durable record permits reuse.
    fixture.persistence.intents.clearRetainingCapacity();
    fixture.persistence.outcomes.clearRetainingCapacity();
    conflicting.expected_revision = 1;
    const reused = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), conflicting, fixture.now);
    try testing.expectEqual(CommandStatus.accepted, reused.status);
    try testing.expect(!reused.deduplicated);
}

test "a concurrent intent already in storage is not enqueued or overwritten" {
    var fixture = TestFixture.init(testing.allocator);
    defer fixture.deinit();
    const cap = try fixture.addBrightness("light", "main");
    const request = localCommand(3, cap, .{ .integer = 42 }, null, fixture.now.mono_ms + 5_000);
    fixture.persistence.existing_status = .assumed;
    const result = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expect(result.deduplicated);
    try testing.expectEqual(CommandStatus.assumed, result.status);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);
    try testing.expectEqual(@as(usize, 0), fixture.persistence.outcomes.items.len);
    try testing.expect(fixture.store.capabilityById(cap).?.state.pending_command_id == null);
    try testing.expect(fixture.store.capabilityById(cap).?.state.desired == null);
}

test "remote value limits leave local commands intact and survive local grant refresh" {
    var fixture = TestFixture.init(testing.allocator);
    defer fixture.deinit();
    const cap = try fixture.addBrightness("shared-lamp", "main");
    const descriptor = home.descriptor(.brightness);
    const scopes = policy_mod.GrantScopes{ .local = true, .rule = true, .ai = true };
    try fixture.policy.configureTarget(cap, descriptor, .{ .integer_range = .{ .min = 10, .max = 90 } }, scopes);
    try fixture.policy.configureTarget(cap, descriptor, .{ .integer_range = .{ .min = 20, .max = 40 } }, .{ .remote = true });
    fixture.policy.setRemoteEnabled(true);

    const deadline = fixture.now.mono_ms + 5_000;
    const actors = [_]Actor{
        Actor.localOwner(),
        .{ .principal = .{ .kind = .rule }, .channel = .rule },
        .{ .principal = .{ .kind = .ai }, .channel = .ai },
    };
    for (actors, 0..) |actor, index| {
        const request = CommandRequest.absolute(actor, @splat(@intCast(index + 1)), cap, .{ .integer = 70 }, null, deadline);
        const accepted = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
        try testing.expectEqual(CommandStatus.accepted, accepted.status);
        try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
        try testing.expectEqual(CommandStatus.confirmed, fixture.pipeline.getOutcome(actor.principal, request.command_id).?.status);
    }
    const too_high = localCommand(4, cap, .{ .integer = 95 }, null, deadline);
    const denied = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), too_high, fixture.now);
    try testing.expectEqual(Reason.value_not_allowed, denied.reason);
    try testing.expectEqual(actors.len, fixture.executor.calls);

    // Refresh local permissions, then issue live authority under the new version.
    try fixture.policy.configureTarget(cap, descriptor, .any, scopes);
    const principal = Principal{ .id = @splat(7), .kind = .remote };
    const actor = Actor.remote(principal, @splat(8), @splat(9));
    _ = try fixture.policy.issueRemoteGrant(fixture.now, principal, actor.connection_id.?, actor.credential, &.{cap}, 60_000);
    const token = try fixture.policy.issueFreshnessToken(fixture.now, actor.connection_id.?, principal, actor.credential, 5_000);
    const revision = fixture.store.capabilityById(cap).?.state.revision;
    var remote = CommandRequest.absolute(actor, @splat(5), cap, .{ .integer = 70 }, revision, deadline);
    remote.freshness_token_id = token.id;
    const rejected = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), remote, fixture.now);
    try testing.expectEqual(Reason.value_not_allowed, rejected.reason);
    try testing.expectEqual(actors.len, fixture.executor.calls);
    remote.command_id = @splat(6);
    remote.kind = .{ .absolute = .{ .integer = 30 } };
    const accepted = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), remote, fixture.now);
    try testing.expectEqual(CommandStatus.accepted, accepted.status);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(actors.len + 1, fixture.executor.calls);
}

test "a remote command cannot borrow a sibling grant at acceptance or dispatch" {
    var fixture = TestFixture.init(testing.allocator);
    defer fixture.deinit();
    const hall = try fixture.addBrightness("hall", "main");
    const kitchen = try fixture.addBrightness("kitchen", "main");
    fixture.policy.setRemoteEnabled(true);
    const principal = Principal{ .id = @splat(1), .kind = .remote };
    const connection: [16]u8 = @splat(2);
    const credential: [32]u8 = @splat(3);
    const narrow = try fixture.policy.issueRemoteGrant(fixture.now, principal, connection, credential, &.{hall}, 60_000);
    const wide = try fixture.policy.issueRemoteGrant(fixture.now, principal, connection, credential, &.{ hall, kitchen }, 60_000);
    const token = try fixture.policy.issueFreshnessToken(fixture.now, connection, principal, credential, 5_000);

    const actor = Actor.remote(principal, connection, credential);
    var request = CommandRequest.absolute(actor, @splat(1), kitchen, .{ .integer = 40 }, 0, fixture.now.mono_ms + 5_000);
    request.actor.grant_id = narrow.id;
    request.freshness_token_id = token.id;
    const out_of_scope = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expectEqual(Reason.grant_missing, out_of_scope.reason);

    request.command_id = @splat(2);
    request.target = hall;
    const accepted = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expectEqual(CommandStatus.accepted, accepted.status);
    try testing.expect(fixture.policy.revokeRemoteGrant(narrow.id));
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    const revoked = fixture.pipeline.getOutcome(principal, request.command_id).?;
    try testing.expectEqual(Reason.grant_missing, revoked.reason);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);

    request.command_id = @splat(3);
    request.actor.grant_id = wide.id;
    const sibling = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expectEqual(CommandStatus.accepted, sibling.status);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);
}

test "expired authorization is rejected independently of dedup, and retries still return stored outcome" {
    const allocator = testing.allocator;
    var fixture = TestFixture.init(allocator);
    defer fixture.deinit();

    const cap = try fixture.addBrightness("remote-lamp", "main");
    const principal = Principal{ .id = @splat(7), .kind = .remote };
    const connection_id: [16]u8 = @splat(8);
    const credential: [32]u8 = @splat(9);
    const actor = Actor.remote(principal, connection_id, credential);
    fixture.policy.setRemoteEnabled(true);
    const token = try fixture.policy.issueFreshnessToken(fixture.now, connection_id, principal, credential, policy_mod.max_freshness_token_ttl_ms);
    const grant = try fixture.policy.issueRemoteGrant(
        fixture.now,
        principal,
        connection_id,
        credential,
        &.{cap},
        policy_mod.default_control_grant_ttl_ms,
    );
    var request = localCommand(2, cap, .{ .integer = 40 }, 0, fixture.now.mono_ms + 1_000_000);
    request.actor = actor;
    request.freshness_token_id = token.id;
    const accepted = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expectEqual(CommandStatus.accepted, accepted.status);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(CommandStatus.confirmed, fixture.pipeline.getOutcome(principal, request.command_id).?.status);

    // The grant is still valid but the freshness token is not: a fresh ID is
    // rejected as expired, while an identical retry returns the stored result.
    fixture.now.mono_ms = token.expires_mono_ms;
    const token_expired_retry = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expect(token_expired_retry.deduplicated);
    try testing.expectEqual(CommandStatus.confirmed, token_expired_retry.status);

    const new_token = try fixture.policy.issueFreshnessToken(fixture.now, connection_id, principal, credential, 1_000);
    _ = new_token;
    var fresh_command = localCommand(3, cap, .{ .integer = 41 }, 1, fixture.now.mono_ms + 1_000_000);
    fresh_command.actor = actor;
    fresh_command.freshness_token_id = token.id;
    const expired_freshness = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), fresh_command, fixture.now);
    try testing.expectEqual(CommandStatus.expired, expired_freshness.status);
    try testing.expectEqual(Reason.freshness_expired, expired_freshness.reason);
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);

    // Advance to grant expiry as well.
    fixture.now.mono_ms = grant.expires_mono_ms;
    const token2 = try fixture.policy.issueFreshnessToken(fixture.now, connection_id, principal, credential, 1_000);
    var expired_grant_command = fresh_command;
    expired_grant_command.command_id = @splat(4);
    expired_grant_command.freshness_token_id = token2.id;
    const expired_grant = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), expired_grant_command, fixture.now);
    try testing.expectEqual(CommandStatus.expired, expired_grant.status);
    try testing.expectEqual(Reason.grant_expired, expired_grant.reason);
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);
}

test "deadline, revision, policy and persistence revalidation block dispatch" {
    const allocator = testing.allocator;
    var fixture = TestFixture.init(allocator);
    defer fixture.deinit();
    const cap = try fixture.addBrightness("lamp-reval", "main");

    const expired_request = localCommand(10, cap, .{ .integer = 50 }, 0, fixture.now.mono_ms + 100);
    const accepted = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), expired_request, fixture.now);
    try testing.expectEqual(CommandStatus.accepted, accepted.status);
    fixture.now.mono_ms += 100;
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    const expired = fixture.pipeline.getOutcome(expired_request.actor.principal, expired_request.command_id).?;
    try testing.expectEqual(CommandStatus.expired, expired.status);
    try testing.expectEqual(Reason.deadline_expired, expired.reason);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);

    // Revision is revalidated after acceptance and before dispatch.
    const handle = fixture.store.capabilityHandle(cap).?;
    var revision_request = localCommand(11, cap, .{ .integer = 50 }, 0, fixture.now.mono_ms + 5_000);
    try testing.expectEqual(CommandStatus.accepted, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), revision_request, fixture.now)).status);
    _ = try fixture.store.applyObservation(handle, .{ .integer = 1 }, .confirmed, fixture.now.utc_ms, fixture.now.mono_ms, .external);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    const stale = fixture.pipeline.getOutcome(revision_request.actor.principal, revision_request.command_id).?;
    try testing.expectEqual(CommandStatus.conflict, stale.status);
    try testing.expectEqual(Reason.stale_revision, stale.reason);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);

    // Policy/ownership is revalidated before dispatch.
    revision_request.command_id = @splat(12);
    revision_request.expected_revision = 1;
    try testing.expectEqual(CommandStatus.accepted, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), revision_request, fixture.now)).status);
    try fixture.policy.configureTarget(cap, home.descriptor(.brightness), .{ .integer_range = .{ .min = 0, .max = 10 } }, .{ .local = true });
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    const denied = fixture.pipeline.getOutcome(revision_request.actor.principal, revision_request.command_id).?;
    try testing.expectEqual(CommandStatus.rejected, denied.status);
    try testing.expectEqual(Reason.value_not_allowed, denied.reason);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);

    // Persistence failure refuses acceptance without dispatch.
    fixture.persistence.fail_intent = true;
    const persistence_request = localCommand(13, cap, .{ .integer = 5 }, 1, fixture.now.mono_ms + 5_000);
    const persistence_failed = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), persistence_request, fixture.now);
    try testing.expectEqual(CommandStatus.failed, persistence_failed.status);
    try testing.expectEqual(Reason.persistence_failed, persistence_failed.reason);
    try testing.expectEqual(@as(usize, 0), fixture.pipeline.pending.items.len);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);
}

test "failed confirmation stays uncertain and reserves its target until the outcome commits" {
    var fixture = TestFixture.init(testing.allocator);
    defer fixture.deinit();
    const cap = try fixture.addBrightness("lamp-retry", "main");
    const request = localCommand(14, cap, .{ .integer = 55 }, 0, fixture.now.mono_ms + 100);
    const principal = request.actor.principal;
    fixture.persistence.fail_outcome = true;
    _ = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    const uncertain = fixture.pipeline.getOutcome(principal, request.command_id).?;
    try testing.expectEqual(CommandStatus.unknown, uncertain.status);
    try testing.expectEqual(Reason.persistence_failed, uncertain.reason);
    try testing.expectEqual(@as(u64, 0), fixture.pipeline.stats.confirmed);
    try testing.expectEqual(request.command_id, fixture.store.capabilityById(cap).?.state.pending_command_id.?);

    fixture.now.mono_ms += 200;
    fixture.now.utc_ms += fixture.pipeline.config.dedup_retention_ms + 1;
    const duplicate = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expect(duplicate.deduplicated);
    try testing.expectEqual(CommandStatus.unknown, duplicate.status);
    const other = localCommand(15, cap, .{ .integer = 60 }, null, fixture.now.mono_ms + 100);
    const denied = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), other, fixture.now);
    try testing.expectEqual(Reason.outstanding_command, denied.reason);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(@as(usize, 0), fixture.persistence.outcomes.items.len);
    try testing.expectEqual(@as(usize, 1), fixture.pipeline.pending.items.len);

    fixture.persistence.fail_outcome = false;
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(CommandStatus.confirmed, fixture.pipeline.getOutcome(principal, request.command_id).?.status);
    try testing.expectEqual(@as(usize, 1), fixture.persistence.outcomes.items.len);
    try testing.expectEqual(CommandStatus.confirmed, fixture.persistence.outcomes.items[0].status);
    try testing.expectEqual(Reason.none, fixture.persistence.outcomes.items[0].reason);
    try testing.expectEqual(@as(u64, 1), fixture.pipeline.stats.confirmed);
    try testing.expect(fixture.store.capabilityById(cap).?.state.pending_command_id == null);
    try testing.expectEqual(@as(usize, 0), fixture.pipeline.pending_bytes);
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);
    try testing.expectEqual(@as(usize, 1), fixture.readback.calls);
}

test "observation and timeout outcomes retry only the durable write" {
    for ([_]bool{ true, false }) |observe| {
        var fixture = TestFixture.init(testing.allocator);
        defer fixture.deinit();
        const cap = try fixture.addBrightness("lamp-evidence", "main");
        const request = localCommand(16, cap, .{ .integer = 35 }, 0, fixture.now.mono_ms + 100);
        fixture.readback.status = .not_ready;
        _ = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
        try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
        fixture.persistence.fail_outcome = true;
        if (observe) {
            const value = request.kind.absolute;
            _ = try fixture.store.applyObservation(fixture.store.capabilityHandle(cap).?, value, .confirmed, fixture.now.utc_ms, fixture.now.mono_ms, .external);
            fixture.pipeline.notifyObservation(&fixture.store, fixture.now, fixture.ports(), cap, value, .confirmed, fixture.now.utc_ms, fixture.now.mono_ms, .external);
        } else {
            fixture.now.mono_ms = request.deadline_mono_ms;
            fixture.readback.status = .fresh;
            fixture.readback.value = .{ .integer = 20 };
            fixture.pipeline.pollTimeouts(&fixture.store, fixture.now, fixture.ports());
        }
        try testing.expectEqual(Reason.persistence_failed, fixture.pipeline.getOutcome(request.actor.principal, request.command_id).?.reason);
        try testing.expect(fixture.store.capabilityById(cap).?.state.pending_command_id != null);
        const readbacks = fixture.readback.calls;
        fixture.persistence.fail_outcome = false;
        try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
        const final = fixture.pipeline.getOutcome(request.actor.principal, request.command_id).?;
        try testing.expectEqual(if (observe) CommandStatus.confirmed else CommandStatus.failed, final.status);
        try testing.expectEqual(if (observe) Reason.none else Reason.readback_mismatch, final.reason);
        try testing.expectEqual(final.status, fixture.persistence.outcomes.items[0].status);
        try testing.expect(fixture.store.capabilityById(cap).?.state.pending_command_id == null);
        try testing.expectEqual(readbacks, fixture.readback.calls);
        try testing.expectEqual(@as(usize, 1), fixture.executor.calls);
    }
}

test "disabled instances reject new and already accepted commands before execution" {
    var fixture = TestFixture.init(testing.allocator);
    defer fixture.deinit();
    const cap = try fixture.addBrightness("lamp-disabled", "main");
    const request = localCommand(17, cap, .{ .integer = 45 }, 0, fixture.now.mono_ms + 100);
    _ = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    const device = fixture.store.deviceById(fixture.store.capabilityById(cap).?.device_id).?;
    fixture.store.instanceById(device.instance_id).?.enabled = false;
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(Reason.target_unavailable, fixture.pipeline.getOutcome(request.actor.principal, request.command_id).?.reason);
    const other = localCommand(18, cap, .{ .integer = 50 }, 0, fixture.now.mono_ms + 100);
    const denied = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), other, fixture.now);
    try testing.expectEqual(Reason.target_unavailable, denied.reason);
    try testing.expectEqual(@as(usize, 1), fixture.persistence.intents.items.len);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);
}

test "single outstanding mutation, busy overload, gap marking and 64 pending cap" {
    const allocator = testing.allocator;
    var fixture = TestFixture.init(allocator);
    defer fixture.deinit();
    const first_cap = try fixture.addBrightness("lamp-single", "main");
    fixture.readback.value = null;

    const first = localCommand(20, first_cap, .{ .integer = 50 }, 0, fixture.now.mono_ms + 5_000);
    try testing.expectEqual(CommandStatus.accepted, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), first, fixture.now)).status);
    const second = localCommand(21, first_cap, .{ .integer = 60 }, 0, fixture.now.mono_ms + 5_000);
    const outstanding = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), second, fixture.now);
    try testing.expectEqual(CommandStatus.rejected, outstanding.status);
    try testing.expectEqual(Reason.outstanding_command, outstanding.reason);
    try testing.expectEqual(@as(usize, 1), fixture.pipeline.pending.items.len);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(CommandStatus.confirmed, fixture.pipeline.getOutcome(first.actor.principal, first.command_id).?.status);
    const calls_before_overload = fixture.executor.calls;

    var caps: [65]home.PublicId = undefined;
    for (0..65) |index| {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "overload-{d}", .{index});
        caps[index] = try fixture.addBrightness(name, "ep");
    }
    var submitted: usize = 0;
    for (caps[0..64], 0..) |cap, index| {
        const request = localCommand(@intCast(30 + index), cap, .{ .integer = 10 }, 0, fixture.now.mono_ms + 100_000);
        const outcome = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
        try testing.expectEqual(CommandStatus.accepted, outcome.status);
        submitted += 1;
    }
    try testing.expectEqual(@as(usize, 64), submitted);
    try testing.expectEqual(@as(usize, 64), fixture.pipeline.pending.items.len);

    const overflow = localCommand(99, caps[64], .{ .integer = 10 }, 0, fixture.now.mono_ms + 100_000);
    const busy = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), overflow, fixture.now);
    try testing.expect(busy.isBusy());
    try testing.expectEqual(CommandStatus.rejected, busy.status);
    try testing.expectEqual(Reason.busy, busy.reason);
    try testing.expectEqual(@as(u64, 1), fixture.pipeline.stats.busy);
    try testing.expect(fixture.pipeline.observation_gap);
    try testing.expectEqual(@as(usize, 64), fixture.pipeline.pending.items.len);
    try testing.expectEqual(calls_before_overload, fixture.executor.calls);
    // Overload marks sources for reconciliation.
    try testing.expect(fixture.store.deviceById(state_mod.deviceId(
        try fixture.store.ensureInstance("test", "bridge", "Bridge"),
        "lamp-single",
    )).?.needs_reconcile);
}

test "timeout triggers readback without replay; unknown vs assumed; external observation confirms without cause" {
    const allocator = testing.allocator;
    var fixture = TestFixture.init(allocator);
    defer fixture.deinit();
    const cap = try fixture.addBrightness("lamp-timeout", "main");

    fixture.executor.error_on_call = 1;
    fixture.executor.error_value = error.Timeout;
    fixture.readback.fail = false;
    const request = localCommand(40, cap, .{ .integer = 30 }, 0, fixture.now.mono_ms + 5_000);
    _ = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);
    try testing.expectEqual(@as(usize, 1), fixture.readback.calls);
    try testing.expectEqual(CommandStatus.confirmed, fixture.pipeline.getOutcome(request.actor.principal, request.command_id).?.status);
    // Never replayed.
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);

    // Timeout without fresh evidence ends unknown.
    fixture.executor.error_on_call = null;
    fixture.executor.delivery = .submitted;
    fixture.readback.status = .unavailable;
    const cap2 = try fixture.addBrightness("lamp-unknown", "main");
    const unknown_request = localCommand(41, cap2, .{ .integer = 20 }, 0, fixture.now.mono_ms + 5_000);
    _ = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), unknown_request, fixture.now);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(CommandStatus.unknown, fixture.pipeline.getOutcome(unknown_request.actor.principal, unknown_request.command_id).?.status);

    // Write-only capabilities may end assumed when the driver accepts them.
    fixture.readback.status = .fresh;
    const cap3 = try fixture.addBrightness("lamp-writeonly", "main");
    try fixture.store.setWriteOnly(cap3, true);
    const assumed_request = localCommand(42, cap3, .{ .integer = 25 }, 0, fixture.now.mono_ms + 5_000);
    _ = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), assumed_request, fixture.now);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    const assumed = fixture.pipeline.getOutcome(assumed_request.actor.principal, assumed_request.command_id).?;
    try testing.expectEqual(CommandStatus.assumed, assumed.status);
    try testing.expectEqual(Reason.write_only_assumed, assumed.reason);

    // A matching external observation confirms the resulting state without
    // proving the cause; source stays external in the state store.
    const cap4 = try fixture.addBrightness("lamp-external", "main");
    fixture.readback.status = .not_ready;
    const external_request = localCommand(43, cap4, .{ .integer = 55 }, 0, fixture.now.mono_ms + 5_000);
    _ = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), external_request, fixture.now);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(CommandStatus.submitted, fixture.pipeline.getOutcome(external_request.actor.principal, external_request.command_id).?.status);

    const handle4 = fixture.store.capabilityHandle(cap4).?;
    _ = try fixture.store.applyObservation(handle4, .{ .integer = 40 }, .confirmed, fixture.now.utc_ms, fixture.now.mono_ms, .external);
    fixture.pipeline.notifyObservation(
        &fixture.store,
        fixture.now,
        fixture.ports(),
        cap4,
        .{ .integer = 40 },
        .confirmed,
        fixture.now.utc_ms,
        fixture.now.mono_ms,
        .external,
    );
    try testing.expectEqual(CommandStatus.submitted, fixture.pipeline.getOutcome(external_request.actor.principal, external_request.command_id).?.status);

    _ = try fixture.store.applyObservation(handle4, .{ .integer = 55 }, .confirmed, fixture.now.utc_ms + 1, fixture.now.mono_ms + 1, .external);
    fixture.now.utc_ms += 1;
    fixture.now.mono_ms += 1;
    fixture.pipeline.notifyObservation(
        &fixture.store,
        fixture.now,
        fixture.ports(),
        cap4,
        .{ .integer = 55 },
        .confirmed,
        fixture.now.utc_ms,
        fixture.now.mono_ms,
        .external,
    );
    const confirmed = fixture.pipeline.getOutcome(external_request.actor.principal, external_request.command_id).?;
    try testing.expectEqual(CommandStatus.confirmed, confirmed.status);
    try testing.expectEqual(home.Source.external, fixture.store.capabilityById(cap4).?.state.source);
    try testing.expect(fixture.store.capabilityById(cap4).?.state.pending_command_id == null);

    // A submitted command waiting for evidence also reconciles through
    // readback at its deadline, never by replaying the physical write.
    const cap5 = try fixture.addBrightness("lamp-deadline-wait", "main");
    fixture.readback.status = .not_ready;
    const waiting = localCommand(44, cap5, .{ .integer = 35 }, 0, fixture.now.mono_ms + 1_000);
    const calls_before_wait = fixture.executor.calls;
    _ = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), waiting, fixture.now);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(calls_before_wait + 1, fixture.executor.calls);
    try testing.expectEqual(CommandStatus.submitted, fixture.pipeline.getOutcome(waiting.actor.principal, waiting.command_id).?.status);
    fixture.readback.status = .unavailable;
    const calls_before_deadline = fixture.executor.calls;
    const readbacks_before_deadline = fixture.readback.calls;
    fixture.now.mono_ms += 1_000;
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(CommandStatus.unknown, fixture.pipeline.getOutcome(waiting.actor.principal, waiting.command_id).?.status);
    try testing.expectEqual(calls_before_deadline, fixture.executor.calls);
    try testing.expect(fixture.readback.calls > readbacks_before_deadline);
}

test "climate setpoint and one-click heat use combined writes, and multi-write partial failure is surfaced" {
    const allocator = testing.allocator;
    var fixture = TestFixture.init(allocator);
    defer fixture.deinit();

    const mode_cap = try fixture.addClimateCapability("unit-1", .climate_mode);
    const temp_cap = try fixture.addClimateCapability("unit-1", .target_temperature);
    try fixture.policy.configureTarget(mode_cap, home.descriptor(.climate_mode), .any, .{ .local = true, .remote = true, .rule = true });
    try fixture.policy.configureTarget(temp_cap, home.descriptor(.target_temperature), .{ .integer_range = .{ .min = 100, .max = 300 } }, .{ .local = true, .remote = true, .rule = true });
    const group_id = home.PublicId{ .bytes = @splat(50) };
    const unit_id = home.PublicId{ .bytes = @splat(51) };
    try fixture.policy.configureClimateGroup(.{
        .id = group_id,
        .name = "Outdoor",
        .mapping_verified = true,
        .shared_outdoor = true,
        .max_status_age_ms = 10_000,
    });
    try fixture.policy.configureClimateUnit(.{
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
        .remote_verified = true,
        .protocol = .combined_write,
    });
    try fixture.policy.updateClimateGroupStatus(group_id, "heat", .confirmed, fixture.now.mono_ms);
    fixture.readback.setPreserved("fan=auto;swing=off");
    fixture.readback.value = null;

    // Setpoint write: combined protocol requires a fresh pre-read and passes
    // preserved unrelated fields to the driver.
    const setpoint_request = localCommand(50, temp_cap, .{ .integer = 200 }, 0, fixture.now.mono_ms + 5_000);
    try testing.expectEqual(CommandStatus.accepted, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), setpoint_request, fixture.now)).status);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(CommandStatus.confirmed, fixture.pipeline.getOutcome(setpoint_request.actor.principal, setpoint_request.command_id).?.status);
    try testing.expectEqual(@as(usize, 1), fixture.executor.calls);
    try testing.expect(fixture.executor.last_combined);
    try testing.expectEqualStrings("fan=auto;swing=off", fixture.executor.preserved());
    try testing.expectEqual(@as(?i64, 200), fixture.executor.last_target_temperature);
    try testing.expect(fixture.readback.calls >= 2);

    // One-click Heat uses the last valid approved setpoint.
    fixture.store.capabilityById(mode_cap).?.state.revision = 0;
    const heat_request = localCommand(51, mode_cap, .{ .symbol = "heat" }, 0, fixture.now.mono_ms + 5_000);
    try testing.expectEqual(CommandStatus.accepted, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), heat_request, fixture.now)).status);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(CommandStatus.confirmed, fixture.pipeline.getOutcome(heat_request.actor.principal, heat_request.command_id).?.status);
    try testing.expectEqualStrings("heat", fixture.executor.mode());
    try testing.expectEqual(@as(?i64, 200), fixture.executor.last_target_temperature);

    // Cool is rejected, not silently converted to heat/cool or mains power.
    const calls_before = fixture.executor.calls;
    const cool_request = localCommand(52, mode_cap, .{ .symbol = "cool" }, 1, fixture.now.mono_ms + 5_000);
    const cool = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), cool_request, fixture.now);
    try testing.expectEqual(CommandStatus.rejected, cool.status);
    try testing.expectEqual(Reason.climate_unsupported_mode, cool.reason);
    try testing.expectEqual(calls_before, fixture.executor.calls);

    // Protection/lockout wins ahead of dispatch.
    try fixture.policy.setClimateUnitLockout(unit_id, true);
    const locked_request = localCommand(53, temp_cap, .{ .integer = 200 }, 1, fixture.now.mono_ms + 5_000);
    const locked = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), locked_request, fixture.now);
    try testing.expectEqual(CommandStatus.rejected, locked.status);
    try testing.expectEqual(Reason.climate_locked_out, locked.reason);
    try testing.expectEqual(calls_before, fixture.executor.calls);
    try fixture.policy.setClimateUnitLockout(unit_id, false);

    // Conflicting multi-split mode identifies the other room and does not
    // implicitly switch the other unit.
    const other_mode = try fixture.addClimateCapability("unit-2", .climate_mode);
    const other_temp = try fixture.addClimateCapability("unit-2", .target_temperature);
    const other_unit = home.PublicId{ .bytes = @splat(52) };
    try fixture.policy.configureClimateUnit(.{
        .id = other_unit,
        .name = "Bedroom",
        .room = "Bedroom",
        .mode_capability = other_mode,
        .temperature_capability = other_temp,
        .group = group_id,
        .manufacturer_min = 100,
        .manufacturer_max = 300,
        .enabled = true,
        .min_temperature = 120,
        .max_temperature = 240,
        .protocol = .combined_write,
    });
    _ = try fixture.store.applyObservation(
        fixture.store.capabilityHandle(other_mode).?,
        .{ .symbol = "cool" },
        .confirmed,
        fixture.now.utc_ms,
        fixture.now.mono_ms,
        .driver,
    );
    const conflict_request = localCommand(54, mode_cap, .{ .symbol = "heat" }, 1, fixture.now.mono_ms + 5_000);
    const conflict = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), conflict_request, fixture.now);
    try testing.expectEqual(CommandStatus.rejected, conflict.status);
    try testing.expectEqual(Reason.climate_conflicting_room, conflict.reason);
    try testing.expectEqualStrings("Bedroom", conflict.conflict_room.?);
    try testing.expectEqual(calls_before, fixture.executor.calls);

    // Separate multi-write protocol: validate the whole operation, execute
    // steps serially, and surface a partial failure without blind replay.
    const separate_mode = try fixture.addClimateCapability("unit-3", .climate_mode);
    const separate_temp = try fixture.addClimateCapability("unit-3", .target_temperature);
    try fixture.policy.configureTarget(separate_mode, home.descriptor(.climate_mode), .{ .symbols = &.{ "off", "heat" } }, .{ .local = true });
    try fixture.policy.configureTarget(separate_temp, home.descriptor(.target_temperature), .{ .integer_range = .{ .min = 100, .max = 300 } }, .{ .local = true });
    const separate_unit = home.PublicId{ .bytes = @splat(53) };
    try fixture.policy.configureClimateUnit(.{
        .id = separate_unit,
        .name = "Office",
        .room = "Office",
        .mode_capability = separate_mode,
        .temperature_capability = separate_temp,
        .group = null,
        .manufacturer_min = 100,
        .manufacturer_max = 300,
        .enabled = true,
        .min_temperature = 120,
        .max_temperature = 240,
        .protocol = .separate_writes,
    });
    try fixture.policy.setClimateUnitLastValidSetpoint(separate_unit, 210);
    fixture.executor.calls = 0;
    fixture.executor.reject_on_call = 2;
    const separate_request = localCommand(55, separate_mode, .{ .symbol = "heat" }, 0, fixture.now.mono_ms + 5_000);
    try testing.expectEqual(CommandStatus.accepted, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), separate_request, fixture.now)).status);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    const partial = fixture.pipeline.getOutcome(separate_request.actor.principal, separate_request.command_id).?;
    try testing.expectEqual(CommandStatus.failed, partial.status);
    try testing.expect(partial.partial_failure);
    try testing.expectEqual(Reason.partial_failure, partial.reason);
    try testing.expectEqual(@as(usize, 2), fixture.executor.calls);
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(@as(usize, 2), fixture.executor.calls);
}

test "one-click heat without an approved setpoint is rejected without driver writes" {
    const allocator = testing.allocator;
    var fixture = TestFixture.init(allocator);
    defer fixture.deinit();
    const mode_cap = try fixture.addClimateCapability("unit-nosetpoint", .climate_mode);
    const temp_cap = try fixture.addClimateCapability("unit-nosetpoint", .target_temperature);
    try fixture.policy.configureTarget(mode_cap, home.descriptor(.climate_mode), .{ .symbols = &.{ "off", "heat" } }, .{ .local = true });
    try fixture.policy.configureTarget(temp_cap, home.descriptor(.target_temperature), .{ .integer_range = .{ .min = 100, .max = 300 } }, .{ .local = true });
    const unit_id = home.PublicId{ .bytes = @splat(60) };
    try fixture.policy.configureClimateUnit(.{
        .id = unit_id,
        .name = "Hall",
        .room = "Hall",
        .mode_capability = mode_cap,
        .temperature_capability = temp_cap,
        .group = null,
        .manufacturer_min = 100,
        .manufacturer_max = 300,
        .enabled = true,
        .min_temperature = 120,
        .max_temperature = 240,
        .protocol = .separate_writes,
    });
    const request = localCommand(60, mode_cap, .{ .symbol = "heat" }, 0, fixture.now.mono_ms + 5_000);
    const outcome = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expectEqual(CommandStatus.rejected, outcome.status);
    try testing.expectEqual(Reason.climate_setpoint_required, outcome.reason);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);
}

test "malformed command shapes, invalid values and stale revisions are rejected without driver writes" {
    const allocator = testing.allocator;
    var fixture = TestFixture.init(allocator);
    defer fixture.deinit();
    const cap = try fixture.addBrightness("lamp-malformed", "main");
    const base = localCommand(90, cap, .{ .integer = 50 }, 0, fixture.now.mono_ms + 5_000);

    var toggle = base;
    toggle.command_id = @splat(91);
    toggle.kind = .toggle;
    try testing.expectEqual(Reason.toggle_not_allowed, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), toggle, fixture.now)).reason);

    var relative = base;
    relative.command_id = @splat(92);
    relative.kind = .{ .relative = -5 };
    try testing.expectEqual(Reason.relative_not_allowed, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), relative, fixture.now)).reason);

    var batch = base;
    batch.command_id = @splat(93);
    batch.kind = .{ .action_list = &.{ .{ .integer = 1 }, .{ .integer = 2 } } };
    try testing.expectEqual(Reason.action_list_not_allowed, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), batch, fixture.now)).reason);

    var invalid_value = base;
    invalid_value.command_id = @splat(94);
    invalid_value.kind = .{ .absolute = .{ .integer = 101 } };
    try testing.expectEqual(Reason.invalid_value, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), invalid_value, fixture.now)).reason);

    var stale = base;
    stale.command_id = @splat(95);
    stale.expected_revision = 7;
    try testing.expectEqual(CommandStatus.conflict, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), stale, fixture.now)).status);

    var unknown = base;
    unknown.command_id = @splat(96);
    unknown.target = home.PublicId.nil();
    try testing.expectEqual(Reason.unknown_target, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), unknown, fixture.now)).reason);

    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);
    try testing.expectEqual(@as(usize, 0), fixture.pipeline.pending.items.len);
}

test "restart reconciliation never replays pending command and terminal outcomes round-trip through persistence" {
    const allocator = testing.allocator;
    var fixture = TestFixture.init(allocator);
    defer fixture.deinit();
    const cap = try fixture.addBrightness("lamp-restart", "main");
    const request = localCommand(70, cap, .{ .integer = 45 }, 0, fixture.now.mono_ms + 5_000);
    try testing.expectEqual(CommandStatus.accepted, (try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now)).status);
    try testing.expectEqual(@as(usize, 1), fixture.persistence.intents.items.len);

    // Simulate a new process after crash-before-dispatch: intent exists but no
    // outcome and the record is still accepted.
    try rebuildPipeline(&fixture);
    const replay = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expect(replay.deduplicated);
    try testing.expectEqual(CommandStatus.unknown, replay.status);
    try testing.expectEqual(Reason.reconciled_after_restart, replay.reason);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);
    const record = fixture.pipeline.getRecord(request.actor.principal, request.command_id).?;
    try testing.expect(record.reconciled_after_restart);
    try testing.expectEqual(@as(usize, 0), fixture.pipeline.pending.items.len);
}

test "a failed restart reconciliation commit is retried without dispatch" {
    var fixture = TestFixture.init(testing.allocator);
    defer fixture.deinit();
    const cap = try fixture.addBrightness("lamp-restart-retry", "main");
    const request = localCommand(71, cap, .{ .integer = 45 }, 0, fixture.now.mono_ms + 100);
    _ = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try rebuildPipeline(&fixture);
    fixture.persistence.fail_outcome = true;
    const replay = try fixture.pipeline.submit(&fixture.store, &fixture.policy, fixture.ports(), request, fixture.now);
    try testing.expect(replay.deduplicated);
    try testing.expectEqual(CommandStatus.unknown, replay.status);
    try testing.expectEqual(Reason.persistence_failed, replay.reason);
    fixture.persistence.fail_outcome = false;
    try fixture.pipeline.pump(&fixture.store, &fixture.policy, fixture.now, fixture.ports());
    try testing.expectEqual(@as(usize, 1), fixture.persistence.outcomes.items.len);
    try testing.expectEqual(Reason.reconciled_after_restart, fixture.persistence.outcomes.items[0].reason);
    try testing.expectEqual(@as(usize, 0), fixture.executor.calls);
}
