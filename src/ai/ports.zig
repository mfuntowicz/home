//! Injected storage, device-resolution and rule-validation ports. The AI
//! module owns no storage handle and no rule-engine dependency; the runtime
//! integration supplies adapters that enforce the same local authority checks.

const std = @import("std");
const home = @import("home");
const types = @import("types.zig");

pub const DecisionQuery = struct {
    event_id: u64,
    cause_id: u64,

    pub fn validate(self: DecisionQuery) types.Error!void {
        if (self.event_id == 0 or self.cause_id == 0) return types.Error.InvalidRequest;
    }
};

pub const DecisionKind = enum { edge, elapsed, schedule, release, timer_action };
pub const DecisionOutcome = enum {
    fired,
    condition_false,
    stale_input,
    loop_rejected,
    skipped_not_owned,
    skipped_missed,
};
pub const Quality = enum { unknown, restored, confirmed, estimated, assumed, stale, unavailable };
pub const Source = enum { unknown, driver, restored, command, external };
pub const ActionKind = enum { set, scene, scene_step, timer };
pub const ActionStatus = enum {
    accepted,
    rejected,
    skipped_override,
    skipped_condition,
    skipped_not_owned,
    skipped_stale,
    skipped_loop,
    scheduled,
    cancelled,
    not_fired,
};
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

pub const TriggerRecord = struct {
    cause_id: u64 = 0,
    capability_id: []const u8 = "",
    capability_name: []const u8 = "",
    value: []const u8 = "",
    quality: Quality = .unknown,
    source: Source = .unknown,
    observed_utc_ms: u64 = 0,
    revision: u64 = 0,
};

pub const ConditionRecord = struct {
    cause_id: u64 = 0,
    capability_id: []const u8 = "",
    capability_name: []const u8 = "",
    met: bool,
    detail: []const u8 = "",
};

pub const ActionRecord = struct {
    index: u16 = 0,
    cause_id: u64 = 0,
    kind: ActionKind = .set,
    capability_id: []const u8 = "",
    capability_name: []const u8 = "",
    value: []const u8 = "",
    status: ActionStatus = .accepted,
    command_id: ?[]const u8 = null,
    command_status: ?CommandStatus = null,
    policy_reason: []const u8 = "",
};

/// Allowlisted stored decision/cause record. It deliberately contains no raw
/// payload, packet, secret, token or unrestricted household text.
pub const StoredDecision = struct {
    event_id: u64,
    decision_id: u64,
    cause_id: u64,
    rule_id: []const u8,
    rule_name: []const u8 = "",
    kind: DecisionKind,
    outcome: DecisionOutcome,
    conditions_met: bool,
    correlation_id: []const u8 = "",
    cause_chain: []const u64 = &.{},
    trigger: TriggerRecord,
    conditions: []const ConditionRecord = &.{},
    actions: []const ActionRecord = &.{},
    evaluated_utc_ms: u64 = 0,
};

pub const ReadError = error{
    NotFound,
    Unavailable,
    InvalidRecord,
    OutOfMemory,
};

pub const DecisionReadPort = struct {
    ctx: ?*anyopaque = null,
    read_fn: ?*const fn (ctx: ?*anyopaque, query: DecisionQuery, out: *StoredDecision) ReadError!void = null,
    release_fn: ?*const fn (ctx: ?*anyopaque, record: *StoredDecision) void = null,

    pub fn read(self: DecisionReadPort, query: DecisionQuery) types.Error!StoredDecision {
        try query.validate();
        const read_fn = self.read_fn orelse return error.PortUnavailable;
        var record = StoredDecision{
            .event_id = 0,
            .decision_id = 0,
            .cause_id = 0,
            .rule_id = "",
            .kind = .edge,
            .outcome = .condition_false,
            .conditions_met = false,
            .trigger = .{},
        };
        read_fn(self.ctx, query, &record) catch |err| return switch (err) {
            error.NotFound => error.DecisionNotFound,
            error.Unavailable => error.PortUnavailable,
            error.InvalidRecord => error.InvalidRecord,
            error.OutOfMemory => error.OutOfMemory,
        };
        if (record.event_id != query.event_id or record.cause_id != query.cause_id) {
            self.release(&record);
            return error.InvalidRecord;
        }
        return record;
    }

    pub fn release(self: DecisionReadPort, record: *StoredDecision) void {
        if (self.release_fn) |release_fn| release_fn(self.ctx, record);
        record.* = undefined;
    }
};

pub const ResolvedCapability = struct {
    capability_id: []const u8,
    kind: home.Kind,
};

pub const ResolvedDevice = struct {
    device_id: []const u8,
    /// Optional household name. It is untrusted prompt data and is never used
    /// to resolve authority.
    name: []const u8 = "",
    capabilities: []const ResolvedCapability = &.{},
};

pub const ResolveError = error{
    NotFound,
    Unavailable,
    InvalidRecord,
    OutOfMemory,
};

pub const DeviceResolver = struct {
    ctx: ?*anyopaque = null,
    resolve_fn: ?*const fn (ctx: ?*anyopaque, device_id: []const u8, out: *ResolvedDevice) ResolveError!void = null,
    /// Optional bounded catalog used only for prompt context. Validation still
    /// resolves every proposed ID through `resolve_fn`.
    list_fn: ?*const fn (ctx: ?*anyopaque) ?[]const ResolvedDevice = null,

    pub fn resolve(self: DeviceResolver, device_id: []const u8) types.Error!ResolvedDevice {
        const resolve_fn = self.resolve_fn orelse return error.PortUnavailable;
        if (device_id.len == 0 or device_id.len > 64) return error.UnknownDevice;
        var device = ResolvedDevice{ .device_id = "", .capabilities = &.{} };
        resolve_fn(self.ctx, device_id, &device) catch |err| return switch (err) {
            error.NotFound => error.UnknownDevice,
            error.Unavailable => error.PortUnavailable,
            error.InvalidRecord => error.UnknownDevice,
            error.OutOfMemory => error.OutOfMemory,
        };
        if (!std.mem.eql(u8, device.device_id, device_id) or device.capabilities.len == 0) {
            return error.UnknownDevice;
        }
        return device;
    }

    pub fn knownDevices(self: DeviceResolver) ?[]const ResolvedDevice {
        const list_fn = self.list_fn orelse return null;
        return list_fn(self.ctx);
    }
};

pub const RuleValidationError = error{
    Rejected,
    InvalidRule,
    OutOfMemory,
};

/// Integration binds the existing `RuleEngine` rule-document validator. The AI
/// module never imports the rule engine directly.
pub const RuleValidator = struct {
    ctx: ?*anyopaque = null,
    validate_fn: ?*const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, rule_json: []const u8) RuleValidationError!void = null,

    pub fn validate(self: RuleValidator, allocator: std.mem.Allocator, rule_json: []const u8) types.Error!void {
        const validate_fn = self.validate_fn orelse return error.PortUnavailable;
        validate_fn(self.ctx, allocator, rule_json) catch |err| return switch (err) {
            error.Rejected => error.RuleRejected,
            error.InvalidRule => error.RuleRejected,
            error.OutOfMemory => error.OutOfMemory,
        };
    }
};
