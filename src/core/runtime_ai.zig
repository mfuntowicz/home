//! Runtime integration for local inference (§11, Stage 6).
//!
//! Wires the standalone `ai` module into homed:
//! - loopback-only inference endpoint configuration (CLI/env), disabled by
//!   default; a deterministic in-process fake behind an explicit simulation
//!   flag;
//! - review-only `homed ai explain|propose|draft-rule|status` commands that
//!   resolve stored rule decisions, known devices/capabilities and the rule
//!   grammar, returning inert proposals (no writes, no command socket);
//! - a bounded daemon worker whose health/restart backoff is driven from the
//!   runtime tick and whose measurements record backend/fallback without ever
//!   claiming native NPU acceptance without hardware evidence.
const std = @import("std");
const h = @import("home");
const ai = @import("ai");
const st = @import("storage");
const rules = @import("rules");

pub const Error = error{
    OutOfMemory,
    InvalidConfig,
    AiDisabled,
    StorageFailed,
    DecisionNotFound,
    InvalidInput,
    FileNotFound,
};

pub const default_model_id = "qwen/qwen3.5-4b";

pub const CliOptions = struct {
    db_path: []const u8,
    endpoint: ?[]const u8 = null,
    model_id: []const u8 = default_model_id,
    sim_fake: bool = false,
    request_timeout_ms: u32 = 10_000,
    max_queue: u16 = 4,
    trace: ?*h.Trace = null,
};

// ---------------------------------------------------------------------------
// Loopback endpoint helper: CLI/env carries `host:port`; the ai adapter
// requires a literal loopback `http://host:port` URL.

pub fn loopbackEndpointText(host_port: []const u8) Error![]const u8 {
    // Reject anything that already looks like a URL or a non-loopback host.
    if (std.mem.find(u8, host_port, "://") != null) return error.InvalidConfig;
    if (std.mem.findAny(u8, host_port, "/?#@\\ \t\r\n") != null) return error.InvalidConfig;
    const loopback = host_port.len != 0 and (
        std.mem.startsWith(u8, host_port, "127.") or
        std.mem.eql(u8, host_port, "[::1]") or
        std.mem.startsWith(u8, host_port, "[::1]:") or
        std.mem.eql(u8, host_port, "::1")
    );
    if (!loopback) return error.InvalidConfig;
    // Normalise a bare ::1 to bracketed form.
    if (std.mem.eql(u8, host_port, "::1")) {
        return std.fmt.allocPrint(std.heap.page_allocator, "http://[::1]", .{}) catch return error.OutOfMemory;
    }
    return std.fmt.allocPrint(std.heap.page_allocator, "http://{s}", .{host_port}) catch return error.OutOfMemory;
}

// ---------------------------------------------------------------------------
// Decision read port over stored rule_decision events.

const DecisionReader = struct {
    storage: *st.Storage,
    allocator: std.mem.Allocator,
    record: ai.StoredDecision = undefined,
    owned: OwnedDecision = .{},

    const OwnedDecision = struct {
        rule_id: []u8 = &.{},
        correlation_id: []u8 = &.{},
        trigger_capability_id: []u8 = &.{},
        trigger_capability_name: []u8 = &.{},
        trigger_value: []const u8 = &.{},
        cause_chain: []u64 = &.{},
        actions: []ai.ActionRecord = &.{},
        action_values: [][]u8 = &.{},
        action_strings: std.ArrayListUnmanaged([]u8) = .empty,

        fn deinit(self: *OwnedDecision, allocator: std.mem.Allocator) void {
            if (self.rule_id.len != 0) allocator.free(self.rule_id);
            if (self.correlation_id.len != 0) allocator.free(self.correlation_id);
            if (self.trigger_capability_id.len != 0) allocator.free(self.trigger_capability_id);
            if (self.trigger_capability_name.len != 0) allocator.free(self.trigger_capability_name);
            if (self.trigger_value.len != 0) allocator.free(self.trigger_value);
            if (self.cause_chain.len != 0) allocator.free(self.cause_chain);
            for (self.action_values) |value| allocator.free(value);
            for (self.action_strings.items) |value| allocator.free(value);
            self.action_strings.deinit(allocator);
            if (self.action_values.len != 0) allocator.free(self.action_values);
            if (self.actions.len != 0) allocator.free(self.actions);
            self.* = .{};
        }
    };

    fn read(ctx: ?*anyopaque, query: ai.DecisionQuery, out: *ai.StoredDecision) ai.ports.ReadError!void {
        const self: *DecisionReader = @ptrCast(@alignCast(ctx orelse return error.Unavailable));
        self.owned.deinit(self.allocator);
        self.owned = .{};
        errdefer {
            self.owned.deinit(self.allocator);
            self.owned = .{};
        }

        var tx = self.storage.beginRead() catch return error.Unavailable;
        defer tx.deinit();
        const db = tx.database() catch return error.Unavailable;

        var stmt = db.prepare(
            \\SELECT id, utc_ms, actor, correlation_id, payload_redacted_json
            \\FROM events
            \\WHERE id = ? AND kind = 'rule_decision' LIMIT 1;
        ) catch return error.Unavailable;
        defer stmt.finalize();
        stmt.bindU64(1, query.event_id) catch return error.Unavailable;
        if (!(stmt.step() catch return error.Unavailable)) return error.NotFound;

        const row_id: u64 = @intCast(stmt.columnInt(0));
        const utc_ms: u64 = blk: {
            const value = stmt.columnInt(1);
            break :blk if (value < 0) 0 else @intCast(value);
        };
        const actor = stmt.columnText(2) orelse "";
        const correlation_row = stmt.columnText(3) orelse "";
        const payload_text = stmt.columnText(4) orelse "{}";

        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var parsed = std.json.parseFromSlice(std.json.Value, arena, payload_text, .{}) catch return error.InvalidRecord;
        defer parsed.deinit();
        const root = switch (parsed.value) {
            .object => |obj| obj,
            else => return error.InvalidRecord,
        };

        const cause_id: u64 = blk: {
            const value = jsonInt(root, "cause_id") orelse return error.InvalidRecord;
            if (value <= 0) return error.InvalidRecord;
            break :blk @intCast(value);
        };
        const decision_id: u64 = blk: {
            const value = jsonInt(root, "decision_id") orelse 0;
            break :blk if (value < 0) 0 else @intCast(value);
        };

        const rule_text = jsonText(root, "rule");
        const rule_id = if (rule_text.len != 0) rule_text else actor;
        if (rule_id.len == 0) return error.InvalidRecord;
        self.owned.rule_id = self.allocator.dupe(u8, rule_id) catch return error.OutOfMemory;

        const correlation = jsonText(root, "correlation");
        self.owned.correlation_id = self.allocator.dupe(u8, if (correlation.len != 0) correlation else correlation_row) catch
            return error.OutOfMemory;

        const kind = std.meta.stringToEnum(ai.ports.DecisionKind, jsonText(root, "kind")) orelse ai.ports.DecisionKind.edge;
        const outcome = std.meta.stringToEnum(ai.ports.DecisionOutcome, jsonText(root, "outcome")) orelse ai.ports.DecisionOutcome.condition_false;
        const conditions_met = jsonBool(root, "conditions_met") orelse false;

        // cause chain
        var chain: []const u64 = &.{};
        if (jsonField(root, "cause_chain")) |chain_value| {
            if (chain_value == .array) {
                const items = chain_value.array.items;
                if (items.len != 0) {
                    const owned_chain = try self.allocator.alloc(u64, items.len);
                    for (items, 0..) |item, index| {
                        owned_chain[index] = if (item == .integer and item.integer >= 0)
                            @intCast(item.integer)
                        else
                            0;
                    }
                    self.owned.cause_chain = owned_chain;
                    chain = owned_chain;
                }
            }
        }

        // trigger
        var trigger = ai.TriggerRecord{ .cause_id = cause_id };
        if (jsonField(root, "trigger")) |trigger_value| {
            if (trigger_value == .object) {
                const trigger_obj = trigger_value.object;
                const cap = jsonText(trigger_obj, "cap");
                const cap_owned = try dupeOwned(self.allocator, cap);
                self.owned.trigger_capability_id = cap_owned;
                trigger.capability_id = cap_owned;
                trigger.capability_name = cap_owned;
                trigger.value = stringifyValue(self.allocator, trigger_obj.get("value")) catch return error.OutOfMemory;
                self.owned.trigger_value = trigger.value;
                trigger.quality = std.meta.stringToEnum(ai.ports.Quality, jsonText(trigger_obj, "quality")) orelse .unknown;
                trigger.source = std.meta.stringToEnum(ai.ports.Source, jsonText(trigger_obj, "source")) orelse .unknown;
                trigger.revision = blk: {
                    const rev = jsonInt(trigger_obj, "revision") orelse 0;
                    break :blk if (rev < 0) 0 else @intCast(rev);
                };
                trigger.observed_utc_ms = blk: {
                    const obs = jsonInt(trigger_obj, "observed_utc_ms") orelse @as(i64, @intCast(utc_ms));
                    break :blk if (obs < 0) utc_ms else @intCast(obs);
                };
            }
        }
        if (trigger.capability_id.len == 0) return error.InvalidRecord;

        // actions
        var actions: std.ArrayList(ai.ActionRecord) = .empty;
        var action_values: std.ArrayList([]u8) = .empty;
        if (jsonField(root, "actions")) |actions_value| {
            if (actions_value == .array) {
                for (actions_value.array.items, 0..) |item, index| {
                    if (item != .object) continue;
                    const action_obj = item.object;
                    var record = ai.ActionRecord{
                        .index = @intCast(jsonInt(action_obj, "index") orelse @as(i64, @intCast(index))),
                        .cause_id = cause_id,
                        .kind = std.meta.stringToEnum(ai.ports.ActionKind, jsonText(action_obj, "kind")) orelse .set,
                        .status = std.meta.stringToEnum(ai.ports.ActionStatus, jsonText(action_obj, "status")) orelse .accepted,
                    };
                    const cap = jsonText(action_obj, "cap");
                    const scene = jsonText(action_obj, "scene");
                    const timer = jsonText(action_obj, "timer");
                    const selected = if (cap.len != 0) cap else if (scene.len != 0) scene else if (timer.len != 0) timer else "action";
                    const selected_owned = try dupeOwned(self.allocator, selected);
                    record.capability_id = selected_owned;
                    record.capability_name = selected_owned;
                    try self.owned.action_strings.append(self.allocator, selected_owned);
                    const policy_reason = try dupeOwned(self.allocator, jsonText(action_obj, "policy_reason"));
                    record.policy_reason = policy_reason;
                    try self.owned.action_strings.append(self.allocator, policy_reason);
                    const value_text = stringifyValue(self.allocator, action_obj.get("value")) catch return error.OutOfMemory;
                    record.value = value_text;
                    try action_values.append(self.allocator, value_text);
                    const command_text = jsonText(action_obj, "command");
                    if (command_text.len == 32) {
                        const command_owned = try dupeOwned(self.allocator, command_text);
                        record.command_id = command_owned;
                        try self.owned.action_strings.append(self.allocator, command_owned);
                    }
                    const command_status = jsonText(action_obj, "command_status");
                    if (command_status.len != 0) {
                        record.command_status = std.meta.stringToEnum(ai.ports.CommandStatus, command_status);
                    }
                    try actions.append(self.allocator, record);
                }
            }
        }

        const evaluated_utc_ms: u64 = blk: {
            const value = jsonInt(root, "evaluated_utc_ms") orelse @as(i64, @intCast(utc_ms));
            break :blk if (value < 0) utc_ms else @intCast(value);
        };

        self.owned.actions = actions.toOwnedSlice(self.allocator) catch return error.OutOfMemory;
        self.owned.action_values = action_values.toOwnedSlice(self.allocator) catch return error.OutOfMemory;

        out.* = .{
            .event_id = row_id,
            .decision_id = decision_id,
            .cause_id = cause_id,
            .rule_id = self.owned.rule_id,
            .rule_name = "",
            .kind = kind,
            .outcome = outcome,
            .conditions_met = conditions_met,
            .correlation_id = self.owned.correlation_id,
            .cause_chain = chain,
            .trigger = trigger,
            .conditions = &.{},
            .actions = self.owned.actions,
            .evaluated_utc_ms = evaluated_utc_ms,
        };
    }

    fn release(ctx: ?*anyopaque, record: *ai.StoredDecision) void {
        const self: *DecisionReader = @ptrCast(@alignCast(ctx orelse return));
        self.owned.deinit(self.allocator);
        self.owned = .{};
        record.* = undefined;
    }

    fn port(self: *DecisionReader) ai.DecisionReadPort {
        return .{ .ctx = self, .read_fn = read, .release_fn = release };
    }

};

fn dupeOwned(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    if (text.len == 0) return &.{};
    return try allocator.dupe(u8, text);
}

fn jsonField(object: std.json.ObjectMap, name: []const u8) ?std.json.Value {
    return object.get(name);
}

fn jsonText(object: std.json.ObjectMap, name: []const u8) []const u8 {
    const value = object.get(name) orelse return "";
    return switch (value) {
        .string => |text| text,
        else => "",
    };
}

fn jsonInt(object: std.json.ObjectMap, name: []const u8) ?i64 {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .integer => |number| number,
        else => null,
    };
}

fn jsonBool(object: std.json.ObjectMap, name: []const u8) ?bool {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .bool => |flag| flag,
        else => null,
    };
}

fn stringifyValue(allocator: std.mem.Allocator, value: ?std.json.Value) Error![]u8 {
    const v = value orelse return allocator.dupe(u8, "null") catch return error.OutOfMemory;
    return switch (v) {
        .null => allocator.dupe(u8, "null") catch return error.OutOfMemory,
        .bool => |flag| allocator.dupe(u8, if (flag) "true" else "false") catch return error.OutOfMemory,
        .integer => |number| std.fmt.allocPrint(allocator, "{d}", .{number}) catch return error.OutOfMemory,
        .string, .number_string => allocator.dupe(u8, switch (v) {
            .string => |text| text,
            else => "",
        }) catch return error.OutOfMemory,
        else => blk: {
            const text = std.json.Stringify.valueAlloc(allocator, v, .{}) catch return error.OutOfMemory;
            break :blk text;
        },
    };
}

// ---------------------------------------------------------------------------
// Device catalog for proposal/draft resolution.

const DeviceCatalog = struct {
    allocator: std.mem.Allocator,
    devices: []const Device = &.{},

    const Capability = ai.ResolvedCapability;
    const Device = struct {
        identifiers: [][]const u8,
        name: []const u8,
        capabilities: []const Capability,
    };

    fn resolve(ctx: ?*anyopaque, device_id: []const u8, out: *ai.ResolvedDevice) ai.ports.ResolveError!void {
        const self: *DeviceCatalog = @ptrCast(@alignCast(ctx orelse return error.Unavailable));
        for (self.devices) |device| {
            for (device.identifiers) |identifier| {
                if (std.mem.eql(u8, identifier, device_id)) {
                    out.* = .{
                        .device_id = device_id,
                        .name = device.name,
                        .capabilities = device.capabilities,
                    };
                    return;
                }
            }
        }
        return error.NotFound;
    }

    fn list(ctx: ?*anyopaque) ?[]const ai.ResolvedDevice {
        const self: *DeviceCatalog = @ptrCast(@alignCast(ctx orelse return null));
        if (self.devices.len == 0) return null;
        // The catalog owns its device list; project to ai.ResolvedDevice lazily
        // is not possible without allocation, so expose an empty prompt list and
        // rely on resolve() for validation.
        return null;
    }

    fn port(self: *DeviceCatalog) ai.DeviceResolver {
        return .{ .ctx = self, .resolve_fn = resolve, .list_fn = list };
    }
};

fn buildDeviceCatalog(allocator: std.mem.Allocator, snapshot: *const st.StateSnapshot) Error!*DeviceCatalog {
    const catalog = try allocator.create(DeviceCatalog);
    errdefer allocator.destroy(catalog);
    var devices = std.ArrayList(DeviceCatalog.Device).empty;
    errdefer devices.deinit(allocator);

    for (snapshot.devices) |device| {
        if (device.tombstoned or !device.enabled) continue;
        var identifiers = std.ArrayList([]const u8).empty;
        var cap_list = std.ArrayList(DeviceCatalog.Capability).empty;
        var has_caps = false;
        for (snapshot.capabilities) |capability| {
            if (capability.tombstoned or !capability.enabled) continue;
            if (!capability.device_id.eql(device.id)) continue;
            has_caps = true;
            const endpoint = try allocator.dupe(u8, capability.endpoint);
            try identifiers.append(allocator, endpoint);
            try cap_list.append(allocator, .{ .capability_id = endpoint, .kind = capability.kind });
        }
        if (!has_caps) {
            identifiers.deinit(allocator);
            cap_list.deinit(allocator);
            continue;
        }
        const ext = try allocator.dupe(u8, device.external_device_id);
        try identifiers.append(allocator, ext);
        var hex_buf: [32]u8 = undefined;
        const hex = std.fmt.bufPrint(&hex_buf, "{x}", .{device.id.bytes}) catch return error.OutOfMemory;
        const hex_id = try allocator.dupe(u8, hex);
        try identifiers.append(allocator, hex_id);
        const name = device.alias orelse device.external_device_id;
        try devices.append(allocator, .{
            .identifiers = try identifiers.toOwnedSlice(allocator),
            .name = name,
            .capabilities = try cap_list.toOwnedSlice(allocator),
        });
    }

    catalog.* = .{ .allocator = allocator, .devices = try devices.toOwnedSlice(allocator) };
    return catalog;
}

// ---------------------------------------------------------------------------
// Rule validator over the shared rule grammar.

const RuleCheck = struct {
    references: rules.References,
    arena: std.heap.ArenaAllocator,

    fn validate(ctx: ?*anyopaque, allocator: std.mem.Allocator, rule_json: []const u8) ai.ports.RuleValidationError!void {
        const self: *RuleCheck = @ptrCast(@alignCast(ctx orelse return error.OutOfMemory));
        var diagnostic = rules.Diagnostic{};
        var parse_arena = std.heap.ArenaAllocator.init(allocator);
        defer parse_arena.deinit();
        _ = rules.parseRule(parse_arena.allocator(), rule_json, self.references, &diagnostic) catch |err| {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.Rejected,
            };
        };
    }

    fn port(self: *RuleCheck) ai.RuleValidator {
        return .{ .ctx = self, .validate_fn = validate };
    }
};

fn buildRuleCheck(allocator: std.mem.Allocator, snapshot: *const st.StateSnapshot) Error!*RuleCheck {
    const check = try allocator.create(RuleCheck);
    errdefer allocator.destroy(check);
    check.arena = std.heap.ArenaAllocator.init(allocator);
    const arena = check.arena.allocator();

    var endpoint_counts = std.StringHashMap(usize).init(arena);
    for (snapshot.capabilities) |*capability| {
        if (capability.tombstoned or !capability.enabled) continue;
        const gop = try endpoint_counts.getOrPut(capability.endpoint);
        if (gop.found_existing) gop.value_ptr.* += 1 else gop.value_ptr.* = 1;
    }

    var refs = std.ArrayList(rules.CapabilityRef).empty;
    var seen = std.StringHashMap(h.PublicId).init(arena);
    for (snapshot.capabilities) |*capability| {
        if (capability.tombstoned or !capability.enabled) continue;
        const descriptor = h.descriptor(capability.kind);
        var device_external: []const u8 = "";
        for (snapshot.devices) |device| {
            if (device.id.eql(capability.device_id)) {
                device_external = device.external_device_id;
                break;
            }
        }
        try addRuleRef(arena, &refs, &seen, capability.endpoint, capability.id, descriptor);
        const count = endpoint_counts.get(capability.endpoint) orelse 0;
        if (count > 1) {
            const qualified_kind = try std.fmt.allocPrint(arena, "{s}:{s}", .{ capability.endpoint, @tagName(capability.kind) });
            try addRuleRef(arena, &refs, &seen, qualified_kind, capability.id, descriptor);
        }
        if (device_external.len != 0) {
            const qualified = try std.fmt.allocPrint(arena, "{s}:{s}:{s}", .{
                device_external, capability.endpoint, @tagName(capability.kind),
            });
            try addRuleRef(arena, &refs, &seen, qualified, capability.id, descriptor);
        }
    }

    check.* = .{
        .references = .{
            .capabilities = try refs.toOwnedSlice(arena),
            .scenes = &.{},
            .rule_ids = &.{},
        },
        .arena = check.arena,
    };
    return check;
}

fn addRuleRef(
    arena: std.mem.Allocator,
    list: *std.ArrayList(rules.CapabilityRef),
    seen: *std.StringHashMap(h.PublicId),
    name: []const u8,
    capability: h.PublicId,
    descriptor: h.Descriptor,
) Error!void {
    const existing = seen.get(name) orelse blk: {
        const owned = try arena.dupe(u8, name);
        try seen.put(owned, capability);
        try list.append(arena, .{ .id = owned, .capability = capability, .descriptor = descriptor });
        break :blk capability;
    };
    _ = existing;
}

// ---------------------------------------------------------------------------
// Inference construction.

pub const InferenceBundle = struct {
    inference: ai.Inference,
    fake: ?*ai.FakeAdapter = null,
    clock: ?*ai.clock.FakeClock = null,

    pub fn deinit(self: *InferenceBundle, allocator: std.mem.Allocator) void {
        self.inference.deinit();
        if (self.fake) |f| {
            f.deinit(allocator);
            allocator.destroy(f);
        }
        if (self.clock) |c| allocator.destroy(c);
        allocator.destroy(self);
    }
};

fn buildInference(
    allocator: std.mem.Allocator,
    io: std.Io,
    opts: CliOptions,
    fake_content: []const u8,
) anyerror!*InferenceBundle {
    const bundle = try allocator.create(InferenceBundle);
    errdefer allocator.destroy(bundle);

    const config = ai.AdapterConfig{
        .endpoint = if (opts.sim_fake)
            "http://127.0.0.1:1"
        else
            (try loopbackEndpointText(opts.endpoint orelse return error.AiDisabled)),
        .model_id = opts.model_id,
        .request_timeout_ms = opts.request_timeout_ms,
        .max_queue = opts.max_queue,
    };

    if (opts.sim_fake) {
        // Heap-allocate the fake and its clock so the transport ctx and the
        // adapter clock stay valid for the bundle's whole lifetime.
        const fake = try allocator.create(ai.FakeAdapter);
        errdefer allocator.destroy(fake);
        fake.* = .{ .content = fake_content, .reported_backend = "npu" };
        const fclock = try allocator.create(ai.clock.FakeClock);
        errdefer allocator.destroy(fclock);
        fclock.* = .{};
        bundle.* = .{
            .inference = try ai.Inference.init(allocator, config, .{
                .transport = fake.transport(),
                .clock = fclock.port(),
                .trace = opts.trace,
            }),
            .fake = fake,
            .clock = fclock,
        };
    } else {
        bundle.* = .{
            .inference = try ai.Inference.init(allocator, config, .{
                .io = io,
                .clock = ai.clock.ClockPort.system(),
                .trace = opts.trace,
            }),
        };
    }
    errdefer bundle.deinit(allocator);
    return bundle;
}

// ---------------------------------------------------------------------------
// Deterministic fake content for the explicit simulation flag.

fn fakeExplainContent(allocator: std.mem.Allocator, event_id: u64, cause_id: u64) Error![]u8 {
    return std.fmt.allocPrint(allocator,
        "{{\"summary\":\"Motion triggered the hallway rule.\",\"claims\":[{{\"claim\":\"trigger\",\"event_id\":{d},\"cause_id\":{d}}}]}}",
        .{ event_id, cause_id },
    ) catch return error.OutOfMemory;
}

fn fakeProposalContent() []const u8 {
    return
        \\{"proposals":[{"device_id":"lamp-1","capability_id":"power","action":"set","value":true}]}
    ;
}

fn fakeDraftContent() []const u8 {
    return
        \\{"v":1,"id":"ai-draft","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":true}]}
    ;
}

// ---------------------------------------------------------------------------
// CLI entry points. Each returns an owned JSON document or a typed error.

pub fn explainCli(
    allocator: std.mem.Allocator,
    io: std.Io,
    opts: CliOptions,
    filter: ExplainFilter,
) anyerror![]u8 {
    if (opts.db_path.len == 0) return error.InvalidConfig;
    if (!opts.sim_fake and opts.endpoint == null) return error.AiDisabled;
    if (!st.sqlite.pathExists(opts.db_path)) return error.FileNotFound;

    const storage = st.Storage.open(allocator, .{
        .path = opts.db_path,
        .transition_batch_ms = 1,
        .telemetry_batch_ms = 1,
        .checkpoint_interval_ms = 0,
    }) catch return error.StorageFailed;
    defer storage.deinit();

    // Resolve the target decision row.
    var query_event: u64 = filter.event_id orelse 0;
    var query_cause: u64 = 0;
    {
        var tx = storage.beginRead() catch return error.StorageFailed;
        defer tx.deinit();
        const db = tx.database() catch return error.StorageFailed;
        var stmt = db.prepare(
            \\SELECT id, payload_redacted_json FROM events
            \\WHERE kind = 'rule_decision'
            \\  AND (? = 0 OR id = ?)
            \\  AND (? = 0 OR actor = ?)
            \\  AND (? = 0 OR lower(correlation_id) = lower(?))
            \\ORDER BY id DESC LIMIT 1;
        ) catch return error.StorageFailed;
        defer stmt.finalize();
        const event_arg: i64 = @intCast(filter.event_id orelse 0);
        try stmt.bindU64(1, @intCast(if (filter.event_id) |v| v else 0));
        try stmt.bindU64(2, @intCast(if (filter.event_id) |v| v else 0));
        if (filter.rule_id) |rule| {
            try stmt.bindText(3, rule);
            try stmt.bindText(4, rule);
        } else {
            try stmt.bindInt(3, 0);
            try stmt.bindNull(4);
        }
        if (filter.correlation_id) |corr| {
            try stmt.bindText(5, corr);
            try stmt.bindText(6, corr);
        } else {
            try stmt.bindInt(5, 0);
            try stmt.bindNull(6);
        }
        _ = event_arg;
        if (!(try stmt.step())) return error.DecisionNotFound;
        query_event = @intCast(stmt.columnInt(0));
        const payload_text = stmt.columnText(1) orelse "{}";
        var arena_state = std.heap.ArenaAllocator.init(allocator);
        defer arena_state.deinit();
        var parsed = std.json.parseFromSlice(std.json.Value, arena_state.allocator(), payload_text, .{}) catch return error.InvalidInput;
        defer parsed.deinit();
        const root = switch (parsed.value) {
            .object => |obj| obj,
            else => return error.InvalidInput,
        };
        const cause = jsonInt(root, "cause_id") orelse 0;
        if (cause <= 0) return error.InvalidInput;
        query_cause = @intCast(cause);
    }

    var reader = DecisionReader{ .storage = storage, .allocator = allocator };
    var fake_content: []const u8 = "";
    var fake_content_owned: ?[]u8 = null;
    defer if (fake_content_owned) |text| allocator.free(text);
    if (opts.sim_fake) {
        fake_content_owned = try fakeExplainContent(allocator, query_event, query_cause);
        fake_content = fake_content_owned.?;
    }
    var bundle = try buildInference(allocator, io, opts, fake_content);
    defer bundle.deinit(allocator);
    try bundle.inference.start();

    var explanation = ai.explainDecision(allocator, &bundle.inference, reader.port(), .{
        .event_id = query_event,
        .cause_id = query_cause,
    }) catch |err| return mapAiError(err);
    defer explanation.deinit(allocator);

    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    try writeJsonHeader(&out.writer, "explanation", &bundle.inference);
    try out.writer.writeAll(",\"summary\":");
    try ai.json.writeQuoted(&out.writer, explanation.summary, .json);
    try out.writer.writeAll(",\"claims\":[");
    for (explanation.claims, 0..) |claim, index| {
        if (index != 0) try out.writer.writeByte(',');
        try out.writer.print(
            "{{\"claim\":\"{s}\",\"event_id\":{d},\"cause_id\":{d}}}",
            .{ @tagName(claim.kind), claim.event_id, claim.cause_id },
        );
    }
    try out.writer.writeAll("],\"review_required\":true,\"automatic_physical_write\":false}");
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

pub const ExplainFilter = struct {
    rule_id: ?[]const u8 = null,
    correlation_id: ?[]const u8 = null,
    event_id: ?u64 = null,
};

pub fn proposeCli(
    allocator: std.mem.Allocator,
    io: std.Io,
    opts: CliOptions,
    intent: []const u8,
) anyerror![]u8 {
    return proposalCliCommon(allocator, io, opts, intent, false);
}

pub fn draftRuleCli(
    allocator: std.mem.Allocator,
    io: std.Io,
    opts: CliOptions,
    intent: []const u8,
) anyerror![]u8 {
    return proposalCliCommon(allocator, io, opts, intent, true);
}

fn proposalCliCommon(
    allocator: std.mem.Allocator,
    io: std.Io,
    opts: CliOptions,
    intent: []const u8,
    draft: bool,
) anyerror![]u8 {
    if (opts.db_path.len == 0) return error.InvalidConfig;
    if (!opts.sim_fake and opts.endpoint == null) return error.AiDisabled;
    if (!st.sqlite.pathExists(opts.db_path)) return error.FileNotFound;

    const storage = st.Storage.open(allocator, .{
        .path = opts.db_path,
        .transition_batch_ms = 1,
        .telemetry_batch_ms = 1,
        .checkpoint_interval_ms = 0,
    }) catch return error.StorageFailed;
    defer storage.deinit();

    var snapshot = storage.loadState(allocator) catch return error.StorageFailed;
    defer snapshot.deinit(allocator);

    const catalog = try buildDeviceCatalog(allocator, &snapshot);
    const rule_check = try buildRuleCheck(allocator, &snapshot);

    var fake_content_owned: ?[]u8 = null;
    defer if (fake_content_owned) |text| allocator.free(text);
    const fake_content = if (opts.sim_fake) blk: {
        fake_content_owned = if (draft) @constCast(fakeDraftContent()) else @constCast(fakeProposalContent());
        break :blk fake_content_owned.?;
    } else "";

    var bundle = try buildInference(allocator, io, opts, fake_content);
    defer bundle.deinit(allocator);
    try bundle.inference.start();

    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();

    if (draft) {
        var rule_draft = ai.draftRule(allocator, &bundle.inference, catalog.port(), rule_check.port(), .{
            .intent = intent,
        }) catch |err| return mapAiError(err);
        defer rule_draft.deinit(allocator);
        try writeJsonHeader(&out.writer, "rule_draft", &bundle.inference);
        try out.writer.writeAll(",\"rule_id\":");
        try ai.json.writeQuoted(&out.writer, rule_draft.rule_id, .json);
        try out.writer.writeAll(",\"rule\":");
        try out.writer.writeAll(rule_draft.rule_json);
        try out.writer.writeAll(",\"review_required\":true,\"automatic_physical_write\":false}");
    } else {
        var proposals = ai.proposeActions(allocator, &bundle.inference, catalog.port(), .{
            .intent = intent,
        }) catch |err| return mapAiError(err);
        defer proposals.deinit(allocator);
        try writeJsonHeader(&out.writer, "proposals", &bundle.inference);
        try out.writer.writeAll(",\"proposals\":[");
        for (proposals.proposals, 0..) |proposal, index| {
            if (index != 0) try out.writer.writeByte(',');
            try out.writer.writeAll("{\"device_id\":");
            try ai.json.writeQuoted(&out.writer, proposal.device_id, .json);
            try out.writer.writeAll(",\"capability_id\":");
            try ai.json.writeQuoted(&out.writer, proposal.capability_id, .json);
            try out.writer.writeAll(",\"action\":\"set\",\"value\":");
            try writeProposalValue(&out.writer, proposal.value);
            try out.writer.writeAll("}");
        }
        try out.writer.writeAll("],\"review_required\":true,\"automatic_physical_write\":false}");
    }
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

fn writeProposalValue(writer: *std.Io.Writer, value: ai.ProposalValue) !void {
    switch (value) {
        .boolean => |flag| try writer.writeAll(if (flag) "true" else "false"),
        .integer => |number| try writer.print("{d}", .{number}),
        .symbol => |symbol| try ai.json.writeQuoted(writer, symbol, .json),
        .rgb => |rgb| try writer.print("[{d},{d},{d}]", .{ rgb[0], rgb[1], rgb[2] }),
    }
}

pub fn statusCli(
    allocator: std.mem.Allocator,
    io: std.Io,
    opts: CliOptions,
) anyerror![]u8 {
    var bundle: ?*InferenceBundle = null;
    if (opts.sim_fake) {
        bundle = try buildInference(allocator, io, opts, "{}");
    } else if (opts.endpoint) |_| {
        bundle = try buildInference(allocator, io, opts, "{}");
    } else {
        return error.AiDisabled;
    }
    defer if (bundle) |b| b.deinit(allocator);
    const service = &bundle.?.inference;
    // A clean typed error path; the worker reports unavailable without blocking.
    if (service.start()) |_| {} else |_| {}

    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    try out.writer.writeAll("{\"schema_version\":1,\"kind\":\"ai_status\",\"simulated\":true,");
    const status = service.workerStatus();
    try out.writer.print("\"worker_state\":\"{s}\",\"measurement\":", .{@tagName(status.state)});
    const measurement = service.measurement();
    try measurement.writeJson(&out.writer);
    try out.writer.writeAll(",\"hardware_gap\":\"VENTUNO Q native NPU acceptance requires board hardware evidence; CPU and simulated backends cannot pass it\"}");
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

fn writeJsonHeader(writer: *std.Io.Writer, kind: []const u8, service: *ai.Inference) !void {
    try writer.print("{{\"schema_version\":1,\"kind\":\"{s}\",\"simulated\":true,", .{kind});
    const status = service.workerStatus();
    const measurement = service.measurement();
    try writer.print("\"backend\":\"{s}\",\"fallback\":\"{s}\",\"native_npu_accepted\":{s},\"hardware_gate\":\"{s}\"", .{
        @tagName(measurement.backend),
        @tagName(measurement.fallback),
        if (measurement.meetsNativeNpuAcceptance()) "true" else "false",
        @tagName(measurement.hardwareGate()),
    });
    try writer.print(",\"hardware_gap\":\"VENTUNO Q native NPU acceptance requires board hardware evidence; CPU and simulated backends cannot pass it\"", .{});
    _ = status;
}

fn mapAiError(err: ai.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.DecisionNotFound, error.CauseNotFound => error.DecisionNotFound,
        else => error.InvalidInput,
    };
}

// ---------------------------------------------------------------------------
// Daemon worker: bounded health/restart driven from the runtime tick.

pub const WorkerOptions = struct {
    endpoint: ?[]const u8 = null,
    model_id: []const u8 = default_model_id,
    sim_fake: bool = false,
    request_timeout_ms: u32 = 10_000,
    max_queue: u16 = 4,
    health_interval_ms: u64 = 30_000,
    trace: ?*h.Trace = null,
};

pub const AiWorker = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    bundle: *InferenceBundle,
    next_health_mono_ms: u64 = 0,
    health_interval_ms: u64,
    checks: u64 = 0,
    restarts: u64 = 0,
    started: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        opts: WorkerOptions,
    ) anyerror!*AiWorker {
        const worker = try allocator.create(AiWorker);
        errdefer allocator.destroy(worker);
        const cli_opts = CliOptions{
            .db_path = "",
            .endpoint = opts.endpoint,
            .model_id = opts.model_id,
            .sim_fake = opts.sim_fake,
            .request_timeout_ms = opts.request_timeout_ms,
            .max_queue = opts.max_queue,
            .trace = opts.trace,
        };
        worker.* = .{
            .allocator = allocator,
            .io = io,
            .bundle = try buildInference(allocator, io, cli_opts, "{}"),
            .health_interval_ms = opts.health_interval_ms,
        };
        return worker;
    }

    pub fn deinit(self: *AiWorker) void {
        self.bundle.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn start(self: *AiWorker) void {
        if (self.started) return;
        self.started = true;
        self.bundle.inference.start() catch {};
    }

    /// Health/restart maintenance. Never blocks the control path; failures are
    /// recorded and retried with the adapter's independent backoff.
    pub fn tick(self: *AiWorker, now_mono_ms: u64) void {
        const service = &self.bundle.inference;
        if (now_mono_ms < self.next_health_mono_ms) return;
        self.next_health_mono_ms = now_mono_ms +| self.health_interval_ms;
        const status = service.workerStatus();
        switch (status.state) {
            .stalled => {
                service.restartStalledWorker() catch {
                    self.restarts += 1;
                };
            },
            .backoff, .stopped => {
                service.start() catch {
                    self.restarts += 1;
                };
            },
            .healthy, .starting => {
                if (service.healthCheck()) |_| {} else |_| {}
            },
        }
        self.checks += 1;
    }

    pub fn measurementJson(self: *AiWorker, allocator: std.mem.Allocator) anyerror![]u8 {
        var out = std.Io.Writer.Allocating.init(allocator);
        errdefer out.deinit();
        try out.writer.writeAll("{\"schema_version\":1,\"kind\":\"ai_status\",\"simulated\":true,\"measurement\":");
        const measurement = self.bundle.inference.measurement();
        try measurement.writeJson(&out.writer);
        try out.writer.writeAll(",\"hardware_gap\":\"VENTUNO Q native NPU acceptance requires board hardware evidence\"}");
        return out.toOwnedSlice() catch return error.OutOfMemory;
    }

    pub fn inferencePtr(self: *AiWorker) *ai.Inference {
        return &self.bundle.inference;
    }
};