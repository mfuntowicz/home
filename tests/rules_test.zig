const std = @import("std");
const home = @import("home");
const core = @import("core");
const rules = @import("rules");

const testing = std.testing;

// ---------------------------------------------------------------------------
// Fixture loading and deterministic test harness.

fn loadFixture(allocator: std.mem.Allocator, rel_path: []const u8) ![]u8 {
    const cwd = std.Io.Dir.cwd();
    const prefixes = [_][]const u8{ "", "../", "../../", "../../../", "../../../../", "../../../../../" };
    for (prefixes) |prefix| {
        const joined = try std.fmt.allocPrint(allocator, "{s}{s}", .{ prefix, rel_path });
        defer allocator.free(joined);
        const result = cwd.readFileAlloc(std.testing.io, joined, allocator, .limited(1024 * 1024));
        if (result) |data| {
            return data;
        } else |_| {}
    }
    return error.FixtureNotFound;
}

const CommandPersistence = struct {
    allocator: std.mem.Allocator,
    intents: std.ArrayListUnmanaged(core.CommandRecord) = .empty,
    outcomes: std.ArrayListUnmanaged(core.CommandRecord) = .empty,

    fn init(allocator: std.mem.Allocator) CommandPersistence {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *CommandPersistence) void {
        self.intents.deinit(self.allocator);
        self.outcomes.deinit(self.allocator);
    }

    fn port(self: *CommandPersistence) core.Persistence {
        return .{
            .ptr = self,
            .load_fn = loadHook,
            .persist_intent_fn = intentHook,
            .persist_outcome_fn = outcomeHook,
        };
    }

    fn loadHook(ctx: *anyopaque, principal_id: [16]u8, command_id: [16]u8, out: *core.CommandRecord) core.commands.PersistenceError!bool {
        const self: *CommandPersistence = @ptrCast(@alignCast(ctx));
        for ([_][]const core.CommandRecord{ self.outcomes.items, self.intents.items }) |records| {
            var index = records.len;
            while (index != 0) {
                index -= 1;
                const record = &records[index];
                if (!std.mem.eql(u8, &record.principal.id, &principal_id)) continue;
                if (!std.mem.eql(u8, &record.command_id, &command_id)) continue;
                out.* = record.*;
                return true;
            }
        }
        return false;
    }

    fn intentHook(ctx: *anyopaque, record: *const core.CommandRecord) core.commands.PersistenceError!core.commands.IntentResult {
        const self: *CommandPersistence = @ptrCast(@alignCast(ctx));
        try self.intents.append(self.allocator, record.*);
        return .{ .inserted = true, .status = record.status };
    }

    fn outcomeHook(ctx: *anyopaque, record: *const core.CommandRecord) core.commands.PersistenceError!void {
        const self: *CommandPersistence = @ptrCast(@alignCast(ctx));
        try self.outcomes.append(self.allocator, record.*);
    }
};

const WriteLog = struct {
    capability: home.PublicId,
    value: core.OwnedValue,
    command_id: [16]u8,
};

const Executor = struct {
    allocator: std.mem.Allocator,
    engine: ?*core.Engine = null,
    logs: std.ArrayListUnmanaged(WriteLog) = .empty,
    echo_observation: bool = true,
    echo_source: home.Source = .command,
    delivery: home.Delivery = .submitted,

    fn init(allocator: std.mem.Allocator) Executor {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *Executor) void {
        self.logs.deinit(self.allocator);
    }

    fn port(self: *Executor) core.DriverExecutor {
        return .{ .ptr = self, .execute_fn = executeHook };
    }

    fn executeHook(ctx: *anyopaque, request: core.ExecutionRequest) home.DriverError!home.Delivery {
        const self: *Executor = @ptrCast(@alignCast(ctx));
        const owned = core.OwnedValue.fromValue(request.value) catch return error.InvalidResponse;
        try self.logs.append(self.allocator, .{
            .capability = request.capability,
            .value = owned,
            .command_id = request.command_id,
        });
        if (self.echo_observation) {
            if (self.engine) |engine| {
                _ = engine.enqueueObservation(
                    request.capability,
                    request.value,
                    .confirmed,
                    engine.clock.utc_ms,
                    self.echo_source,
                    .measurement,
                ) catch {};
            }
        }
        return self.delivery;
    }
};

const Readback = struct {
    calls: usize = 0,

    fn port(self: *Readback) core.Readback {
        return .{ .ptr = self, .read_fn = readHook };
    }

    fn readHook(ctx: *anyopaque, request: core.commands.ReadbackRequest) home.DriverError!core.ReadbackResult {
        const self: *Readback = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        return .{
            .status = .fresh,
            .value = request.desired,
            .quality = .confirmed,
            .observed_utc_ms = request.now_mono_ms,
            .receipt_mono_ms = request.now_mono_ms,
        };
    }
};

const FakeRulePersistence = struct {
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    rules: std.ArrayListUnmanaged(rules.RuleRecord) = .empty,
    timers: std.ArrayListUnmanaged(rules.TimerRecord) = .empty,
    removed_timers: std.ArrayListUnmanaged([]const u8) = .empty,
    overrides: std.ArrayListUnmanaged(rules.OverrideRecord) = .empty,
    removed_overrides: std.ArrayListUnmanaged([]const u8) = .empty,
    fail_removals: bool = false,

    fn init(allocator: std.mem.Allocator) FakeRulePersistence {
        return .{ .allocator = allocator, .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    fn deinit(self: *FakeRulePersistence) void {
        self.rules.deinit(self.allocator);
        self.timers.deinit(self.allocator);
        self.removed_timers.deinit(self.allocator);
        self.overrides.deinit(self.allocator);
        self.removed_overrides.deinit(self.allocator);
        self.arena.deinit();
    }

    fn port(self: *FakeRulePersistence) rules.Persistence {
        return .{
            .ptr = self,
            .put_rule_fn = putRuleHook,
            .put_timer_fn = putTimerHook,
            .remove_timer_fn = removeTimerHook,
            .put_override_fn = putOverrideHook,
            .remove_override_fn = removeOverrideHook,
        };
    }

    fn putRuleHook(ctx: *anyopaque, record: *const rules.RuleRecord) rules.PersistenceError!void {
        const self: *FakeRulePersistence = @ptrCast(@alignCast(ctx));
        const arena = self.arena.allocator();
        const copy = rules.RuleRecord{
            .id = arena.dupe(u8, record.id) catch return error.OutOfMemory,
            .version = record.version,
            .definition_json = arena.dupe(u8, record.definition_json) catch return error.OutOfMemory,
            .owner = arena.dupe(u8, record.owner) catch return error.OutOfMemory,
            .enabled = record.enabled,
            .tombstoned = record.tombstoned,
            .updated_utc_ms = record.updated_utc_ms,
        };
        self.rules.append(self.allocator, copy) catch return error.OutOfMemory;
    }

    fn putTimerHook(ctx: *anyopaque, record: *const rules.TimerRecord) rules.PersistenceError!void {
        const self: *FakeRulePersistence = @ptrCast(@alignCast(ctx));
        const arena = self.arena.allocator();
        const copy = rules.TimerRecord{
            .id = arena.dupe(u8, record.id) catch return error.OutOfMemory,
            .owner = arena.dupe(u8, record.owner) catch return error.OutOfMemory,
            .rule_id = if (record.rule_id) |id| arena.dupe(u8, id) catch return error.OutOfMemory else null,
            .due_utc_ms = record.due_utc_ms,
            .restart_behavior = record.restart_behavior,
            .target_revision = record.target_revision,
            .definition_json = arena.dupe(u8, record.definition_json) catch return error.OutOfMemory,
            .updated_utc_ms = record.updated_utc_ms,
        };
        self.timers.append(self.allocator, copy) catch return error.OutOfMemory;
    }

    fn removeTimerHook(ctx: *anyopaque, id: []const u8) rules.PersistenceError!void {
        const self: *FakeRulePersistence = @ptrCast(@alignCast(ctx));
        if (self.fail_removals) return error.StorageFailed;
        const copy = self.arena.allocator().dupe(u8, id) catch return error.OutOfMemory;
        self.removed_timers.append(self.allocator, copy) catch return error.OutOfMemory;
    }

    fn putOverrideHook(ctx: *anyopaque, record: *const rules.OverrideRecord) rules.PersistenceError!void {
        const self: *FakeRulePersistence = @ptrCast(@alignCast(ctx));
        const arena = self.arena.allocator();
        const copy = rules.OverrideRecord{
            .id = arena.dupe(u8, record.id) catch return error.OutOfMemory,
            .capability_id = record.capability_id,
            .owner = arena.dupe(u8, record.owner) catch return error.OutOfMemory,
            .version = record.version,
            .target_revision = record.target_revision,
            .definition_json = arena.dupe(u8, record.definition_json) catch return error.OutOfMemory,
            .expires_utc_ms = record.expires_utc_ms,
            .updated_utc_ms = record.updated_utc_ms,
        };
        self.overrides.append(self.allocator, copy) catch return error.OutOfMemory;
    }

    fn removeOverrideHook(ctx: *anyopaque, id: []const u8) rules.PersistenceError!void {
        const self: *FakeRulePersistence = @ptrCast(@alignCast(ctx));
        if (self.fail_removals) return error.StorageFailed;
        const copy = self.arena.allocator().dupe(u8, id) catch return error.OutOfMemory;
        self.removed_overrides.append(self.allocator, copy) catch return error.OutOfMemory;
    }
};

const DecisionCopy = struct {
    decision_id: u64,
    event_id: u64,
    cause_id: u64,
    rule_id: [64]u8,
    rule_id_len: u8,
    kind: rules.DecisionKind,
    outcome: rules.DecisionOutcome,
    correlation_id: [16]u8,
    action_count: usize,
    first_status: ?rules.ActionStatus,
    first_command: ?[16]u8,
};

const DecisionSinkFake = struct {
    allocator: std.mem.Allocator,
    copies: std.ArrayListUnmanaged(DecisionCopy) = .empty,

    fn init(allocator: std.mem.Allocator) DecisionSinkFake {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *DecisionSinkFake) void {
        self.copies.deinit(self.allocator);
    }

    fn sink(self: *DecisionSinkFake) rules.DecisionSink {
        return .{ .ptr = self, .record_fn = recordHook };
    }

    fn recordHook(ctx: ?*anyopaque, decision: *const rules.DecisionRecord) void {
        const self: *DecisionSinkFake = @ptrCast(@alignCast(ctx orelse return));
        var copy = DecisionCopy{
            .decision_id = decision.decision_id,
            .event_id = decision.event_id,
            .cause_id = decision.cause_id,
            .rule_id = decision.rule_id,
            .rule_id_len = decision.rule_id_len,
            .kind = decision.kind,
            .outcome = decision.outcome,
            .correlation_id = decision.correlation_id,
            .action_count = decision.action_results.len,
            .first_status = null,
            .first_command = null,
        };
        if (decision.action_results.len != 0) {
            copy.first_status = decision.action_results[0].status;
            copy.first_command = decision.action_results[0].command_id;
        }
        self.copies.append(self.allocator, copy) catch {};
    }
};

const Harness = struct {
    allocator: std.mem.Allocator,
    engine: core.Engine,
    rule_engine: rules.RuleEngine,
    cmd_persistence: CommandPersistence,
    executor: Executor,
    readback: Readback,
    rule_persistence: FakeRulePersistence,
    decision_sink: DecisionSinkFake,
    instance: home.PublicId,
    motion: home.PublicId,
    lux: home.PublicId,
    lamp1: home.PublicId,
    lamp2: home.PublicId,
    contact: home.PublicId,
    temp: home.PublicId,
    sw_a: home.PublicId,
    sw_b: home.PublicId,
    climate_mode: home.PublicId,
    climate_temp: home.PublicId,
    cap_refs: [10]rules.CapabilityRef,
    cap_ref_count: u8 = 0,

    fn create(allocator: std.mem.Allocator) !*Harness {
        return createWithNonce(allocator, 0x1111);
    }

    fn createWithNonce(allocator: std.mem.Allocator, comptime nonce: u128) !*Harness {
        const h = try allocator.create(Harness);
        errdefer allocator.destroy(h);
        h.* = .{
            .allocator = allocator,
            .engine = undefined,
            .rule_engine = undefined,
            .cmd_persistence = CommandPersistence.init(allocator),
            .executor = Executor.init(allocator),
            .readback = .{},
            .rule_persistence = FakeRulePersistence.init(allocator),
            .decision_sink = DecisionSinkFake.init(allocator),
            .instance = undefined,
            .motion = undefined,
            .lux = undefined,
            .lamp1 = undefined,
            .lamp2 = undefined,
            .contact = undefined,
            .temp = undefined,
            .sw_a = undefined,
            .sw_b = undefined,
            .climate_mode = undefined,
            .climate_temp = undefined,
            .cap_refs = undefined,
        };
        h.engine = core.Engine.init(allocator, .{}, .{
            .persistence = h.cmd_persistence.port(),
            .executor = h.executor.port(),
            .readback = h.readback.port(),
        });
        h.executor.engine = &h.engine;
        h.rule_engine = rules.RuleEngine.init(allocator, .{}, .{
            .persistence = h.rule_persistence.port(),
            .decisions = h.decision_sink.sink(),
            .command_nonce_fn = struct {
                fn get() error{EntropyUnavailable}!u128 {
                    return nonce;
                }
            }.get,
        });
        try h.rule_engine.attach(&h.engine);

        h.instance = try h.engine.state.ensureInstance("test", "bridge-1", "Test Bridge");
        h.motion = try h.addCap("motion-1", .motion);
        h.lux = try h.addCap("lux-1", .illuminance);
        h.lamp1 = try h.addCap("lamp-1", .power);
        h.lamp2 = try h.addCap("lamp-2", .brightness);
        h.contact = try h.addCap("contact-1", .contact);
        h.temp = try h.addCap("temp-1", .temperature);
        h.sw_a = try h.addCap("sw-a", .power);
        h.sw_b = try h.addCap("sw-b", .power);
        h.climate_mode = try h.addCap("climate-mode", .climate_mode);
        h.climate_temp = try h.addCap("climate-temp", .target_temperature);

        try h.grant(h.lamp1, .power);
        try h.grant(h.lamp2, .brightness);
        try h.grant(h.sw_a, .power);
        try h.grant(h.sw_b, .power);
        try h.grant(h.climate_mode, .climate_mode);
        try h.grant(h.climate_temp, .target_temperature);
        return h;
    }

    fn destroy(self: *Harness) void {
        self.rule_engine.deinit();
        self.engine.deinit();
        self.cmd_persistence.deinit();
        self.executor.deinit();
        self.rule_persistence.deinit();
        self.decision_sink.deinit();
        self.allocator.destroy(self);
    }

    fn addCap(self: *Harness, external: []const u8, kind: home.Kind) !home.PublicId {
        const device = try self.engine.state.ensureDevice(self.instance, external, external);
        const id = try self.engine.state.ensureCapability(device, .{
            .external_device = external,
            .endpoint = "main",
            .kind = kind,
        }, home.descriptor(kind));
        return id;
    }

    fn grant(self: *Harness, capability: home.PublicId, kind: home.Kind) !void {
        try self.engine.policy.configureTarget(capability, home.descriptor(kind), .any, .{ .local = true, .rule = true });
    }

    fn refs(self: *Harness, scenes: []const rules.Scene) rules.References {
        if (self.cap_ref_count == 0) {
            self.addRef("motion-1", self.motion, .motion);
            self.addRef("lux-1", self.lux, .illuminance);
            self.addRef("lamp-1", self.lamp1, .power);
            self.addRef("lamp-2", self.lamp2, .brightness);
            self.addRef("contact-1", self.contact, .contact);
            self.addRef("temp-1", self.temp, .temperature);
            self.addRef("sw-a", self.sw_a, .power);
            self.addRef("sw-b", self.sw_b, .power);
            self.addRef("climate-mode", self.climate_mode, .climate_mode);
            self.addRef("climate-temp", self.climate_temp, .target_temperature);
        }
        return .{
            .capabilities = self.cap_refs[0..self.cap_ref_count],
            .scenes = scenes,
        };
    }

    fn addRef(self: *Harness, name: []const u8, id: home.PublicId, kind: home.Kind) void {
        self.cap_refs[self.cap_ref_count] = .{
            .id = name,
            .capability = id,
            .descriptor = home.descriptor(kind),
        };
        self.cap_ref_count += 1;
    }

    fn save(self: *Harness, json: []const u8, scenes: []const rules.Scene, expected: ?u64) !u64 {
        var diagnostic = rules.Diagnostic{};
        return self.rule_engine.saveRule(json, self.refs(scenes), "owner-1", expected, self.engine.clock, &diagnostic) catch |err| {
            std.debug.print("save failed: {t}: {s}\n", .{ err, diagnostic.messageText() });
            return err;
        };
    }

    fn observe(self: *Harness, capability: home.PublicId, value: home.Value, quality: home.Quality, source: home.Source) void {
        _ = self.engine.enqueueObservation(capability, value, quality, self.engine.clock.utc_ms, source, .measurement) catch unreachable;
    }

    fn observeSample(self: *Harness, capability: home.PublicId, value: home.Value) void {
        self.observe(capability, value, .confirmed, .driver);
    }

    fn pump(self: *Harness, max_steps: usize) void {
        var step: usize = 0;
        while (step < max_steps) : (step += 1) {
            self.engine.pump() catch @panic("engine pump failed");
            if (self.engine.observations.items.len == 0 and self.engine.commands.pending.items.len == 0) break;
        }
    }

    fn setClock(self: *Harness, mono_ms: u64, utc_ms: u64) void {
        self.engine.clock = .{ .mono_ms = mono_ms, .utc_ms = utc_ms };
    }

    fn advance(self: *Harness, delta_ms: u64) void {
        self.engine.clock.mono_ms += delta_ms;
        self.engine.clock.utc_ms += delta_ms;
    }

    fn decisionCount(self: *Harness, rule_id: []const u8) usize {
        var count: usize = 0;
        for (self.rule_engine.decisions.items) |decision| {
            if (std.mem.eql(u8, decision.ruleIdText(), rule_id)) count += 1;
        }
        return count;
    }

    fn lastDecision(self: *Harness) ?*const rules.DecisionRecord {
        return self.rule_engine.lastDecision();
    }

    fn lastResult(self: *Harness, decision: *const rules.DecisionRecord, kind: rules.ActionKind) ?*const rules.ActionResult {
        _ = self;
        var index = decision.action_results.len;
        while (index > 0) {
            index -= 1;
            const result = &decision.action_results[index];
            if (result.kind == kind) return result;
        }
        return null;
    }
};

const evening_scene_steps = [_]rules.SceneStep{
    .{ .cap = "lamp-1", .value = .{ .boolean = true } },
    .{ .cap = "lamp-2", .value = .{ .integer = 40 } },
};
const evening_scene = [_]rules.Scene{
    .{ .id = "evening", .steps = &evening_scene_steps },
};

// ---------------------------------------------------------------------------
// Grammar, schema fixtures and reference validation.

test "valid rule fixtures parse to the documented grammar" {
    const allocator = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const cap_refs = [_]rules.CapabilityRef{
        .{ .id = "motion-1", .capability = .{ .bytes = @splat(1) }, .descriptor = home.descriptor(.motion) },
        .{ .id = "lux-1", .capability = .{ .bytes = @splat(2) }, .descriptor = home.descriptor(.illuminance) },
        .{ .id = "lamp-1", .capability = .{ .bytes = @splat(3) }, .descriptor = home.descriptor(.power) },
        .{ .id = "lamp-2", .capability = .{ .bytes = @splat(4) }, .descriptor = home.descriptor(.brightness) },
        .{ .id = "contact-1", .capability = .{ .bytes = @splat(5) }, .descriptor = home.descriptor(.contact) },
        .{ .id = "temp-1", .capability = .{ .bytes = @splat(6) }, .descriptor = home.descriptor(.temperature) },
    };
    const refs = rules.References{ .capabilities = &cap_refs, .scenes = &evening_scene };

    const hall_json = try loadFixture(allocator, "protocol/v1/rules/valid/hall-evening.json");
    defer allocator.free(hall_json);
    var diagnostic = rules.Diagnostic{};
    const hall = try rules.parseRule(arena, hall_json, refs, &diagnostic);
    try testing.expectEqualStrings("hall-evening", hall.id);
    try testing.expect(hall.when == .edge);
    try testing.expectEqualStrings("motion-1", hall.when.edge.cap);
    try testing.expect(hall.when.edge.op == .becomes);
    try testing.expectEqual(true, hall.when.edge.value.boolean);
    try testing.expectEqual(@as(usize, 1), hall.conditions.len);
    try testing.expectEqual(rules.CompareOp.lt, hall.conditions[0].compare.op);
    try testing.expectEqual(@as(i64, 40), hall.conditions[0].compare.value.integer);
    try testing.expectEqual(@as(usize, 1), hall.actions.len);
    try testing.expectEqualStrings("lamp-1", hall.actions[0].set.cap);
    try testing.expectEqual(true, hall.actions[0].set.value.boolean);
    const release = hall.release.?;
    try testing.expect(release.when == .elapsed);
    try testing.expectEqual(@as(u64, 120), release.when.elapsed.for_s);
    try testing.expectEqual(false, release.when.elapsed.value.boolean);

    const valid_names = [_][]const u8{
        "protocol/v1/rules/valid/hall-schedule.json",
        "protocol/v1/rules/valid/elapsed-timer.json",
        "protocol/v1/rules/valid/elapsed-becomes.json",
        "protocol/v1/rules/valid/night-scene-timer.json",
    };
    for (valid_names) |name| {
        const data = try loadFixture(allocator, name);
        defer allocator.free(data);
        var local = rules.Diagnostic{};
        const parsed = try rules.parseRule(arena, data, refs, &local);
        try testing.expect(parsed.id.len != 0);
    }

    const schedule_json = try loadFixture(allocator, "protocol/v1/rules/valid/hall-schedule.json");
    defer allocator.free(schedule_json);
    const schedule_rule = try rules.parseRule(arena, schedule_json, refs, &diagnostic);
    try testing.expect(schedule_rule.when == .schedule);
    try testing.expectEqual(@as(u16, 18 * 60 + 30), schedule_rule.when.schedule.minute_of_day);
    try testing.expectEqual(@as(u7, 0b0011111), schedule_rule.when.schedule.days_mask);
    try testing.expect(schedule_rule.conditions[1] == .window);
    try testing.expectEqual(@as(u16, 18 * 60), schedule_rule.conditions[1].window.start_minute);
    try testing.expectEqual(@as(u16, 23 * 60), schedule_rule.conditions[1].window.end_minute);

    // Registry validation rejects duplicate rule IDs.
    const duplicate_set = [_][]const u8{ hall_json, hall_json };
    try testing.expectError(error.InvalidValue, rules.validateRuleSet(arena, &duplicate_set, refs, &diagnostic));
}

test "invalid rule fixtures and malformed input are rejected with clear diagnostics" {
    const allocator = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const cap_refs = [_]rules.CapabilityRef{
        .{ .id = "motion-1", .capability = .{ .bytes = @splat(1) }, .descriptor = home.descriptor(.motion) },
        .{ .id = "lux-1", .capability = .{ .bytes = @splat(2) }, .descriptor = home.descriptor(.illuminance) },
        .{ .id = "lamp-1", .capability = .{ .bytes = @splat(3) }, .descriptor = home.descriptor(.power) },
        .{ .id = "temp-1", .capability = .{ .bytes = @splat(4) }, .descriptor = home.descriptor(.temperature) },
    };
    const refs = rules.References{ .capabilities = &cap_refs, .scenes = &evening_scene };

    const cases = [_]struct { name: []const u8, expected: anyerror }{
        .{ .name = "duplicate-json-keys.json", .expected = error.DuplicateField },
        .{ .name = "missing-required-field.json", .expected = error.MissingField },
        .{ .name = "temperature-not-in-tenths.json", .expected = error.InvalidValue },
        .{ .name = "unknown-action-field.json", .expected = error.UnknownField },
        .{ .name = "unknown-rule-field.json", .expected = error.UnknownField },
        .{ .name = "v-not-1.json", .expected = error.InvalidVersion },
        .{ .name = "wrong-type.json", .expected = error.WrongType },
        .{ .name = "unknown-trigger-field.json", .expected = error.UnknownField },
        .{ .name = "unknown-condition-field.json", .expected = error.UnknownField },
        .{ .name = "unknown-release-field.json", .expected = error.UnknownField },
        .{ .name = "invalid-time-format.json", .expected = error.InvalidTime },
        .{ .name = "invalid-minute-tens.json", .expected = error.InvalidTime },
        .{ .name = "window-equal.json", .expected = error.InvalidTime },
        .{ .name = "invalid-weekday.json", .expected = error.InvalidDays },
        .{ .name = "unknown-timezone.json", .expected = error.UnsupportedTimezone },
        .{ .name = "invalid-for-s.json", .expected = error.InvalidForSeconds },
        .{ .name = "two-condition-ops.json", .expected = error.InvalidValue },
        .{ .name = "invalid-scene-action.json", .expected = error.UnknownField },
        .{ .name = "invalid-timer-action.json", .expected = error.InvalidForSeconds },
        .{ .name = "empty-days.json", .expected = error.InvalidDays },
    };
    for (cases) |case| {
        const path = try std.fmt.allocPrint(allocator, "protocol/v1/rules/invalid/{s}", .{case.name});
        defer allocator.free(path);
        const data = try loadFixture(allocator, path);
        defer allocator.free(data);
        var diagnostic = rules.Diagnostic{};
        const result = rules.parseRule(arena, data, refs, &diagnostic);
        if (result) |_| {
            std.debug.print("fixture unexpectedly accepted: {s}\n", .{case.name});
            return error.TestUnexpectedResult;
        } else |err| {
            try testing.expectEqual(case.expected, err);
        }
        try testing.expect(diagnostic.message_len != 0);
    }

    // Reference validation on save: unknown capability and scene, read-only
    // target, incompatible value kind and ordering on a boolean.
    const unknown_cap =
        \\{"v":1,"id":"unknown-cap","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-9","set":true}]}
    ;
    var diagnostic = rules.Diagnostic{};
    try testing.expectError(error.UnknownCapability, rules.parseRule(arena, unknown_cap, refs, &diagnostic));
    try testing.expect(std.mem.indexOf(u8, diagnostic.messageText(), "lamp-9") != null);

    const unknown_scene =
        \\{"v":1,"id":"unknown-scene","when":{"cap":"motion-1","becomes":true},"then":[{"scene":"missing"}]}
    ;
    try testing.expectError(error.UnknownScene, rules.parseRule(arena, unknown_scene, refs, &diagnostic));
    try testing.expect(std.mem.indexOf(u8, diagnostic.messageText(), "missing") != null);

    const read_only_target =
        \\{"v":1,"id":"readonly","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"motion-1","set":true}]}
    ;
    try testing.expectError(error.ReadOnlyCapability, rules.parseRule(arena, read_only_target, refs, &diagnostic));

    const incompatible =
        \\{"v":1,"id":"incompatible","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":5}]}
    ;
    try testing.expectError(error.IncompatibleValue, rules.parseRule(arena, incompatible, refs, &diagnostic));

    const bool_order =
        \\{"v":1,"id":"bool-order","when":{"cap":"motion-1","becomes":true},"if":[{"cap":"motion-1","lt":true}],"then":[{"cap":"lamp-1","set":true}]}
    ;
    try testing.expectError(error.IncompatibleValue, rules.parseRule(arena, bool_order, refs, &diagnostic));

    const nested_timer =
        \\{"v":1,"id":"nested","when":{"cap":"motion-1","becomes":true},"then":[{"timer":{"name":"outer","after_s":5,"then":[{"timer":{"name":"inner","after_s":5,"then":[{"cap":"lamp-1","set":true}]}}]}}]}
    ;
    try testing.expectError(error.InvalidValue, rules.parseRule(arena, nested_timer, refs, &diagnostic));

    const release_schedule =
        \\{"v":1,"id":"rel-sched","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":true}],"release":{"when":{"schedule":{"time":"07:00"}},"then":[{"cap":"lamp-1","set":false}]}}
    ;
    try testing.expectError(error.InvalidValue, rules.parseRule(arena, release_schedule, refs, &diagnostic));

    // Bounds: oversized document, too many actions and too many conditions.
    const oversized = try allocator.alloc(u8, rules.max_rule_bytes + 1);
    defer allocator.free(oversized);
    @memset(oversized, ' ');
    try testing.expectError(error.OversizedRule, rules.parseRule(arena, oversized, refs, &diagnostic));

    var big_actions: std.ArrayListUnmanaged(u8) = .empty;
    defer big_actions.deinit(allocator);
    try big_actions.appendSlice(allocator, "{\"v\":1,\"id\":\"many-actions\",\"when\":{\"cap\":\"motion-1\",\"becomes\":true},\"then\":[");
    var action_index: usize = 0;
    while (action_index <= rules.max_actions) : (action_index += 1) {
        if (action_index != 0) try big_actions.append(allocator, ',');
        try big_actions.appendSlice(allocator, "{\"cap\":\"lamp-1\",\"set\":true}");
    }
    try big_actions.appendSlice(allocator, "]}");
    try testing.expectError(error.TooManyActions, rules.parseRule(arena, big_actions.items, refs, &diagnostic));

    var big_conditions: std.ArrayListUnmanaged(u8) = .empty;
    defer big_conditions.deinit(allocator);
    try big_conditions.appendSlice(allocator, "{\"v\":1,\"id\":\"many-conditions\",\"when\":{\"cap\":\"motion-1\",\"becomes\":true},\"if\":[");
    var condition_index: usize = 0;
    while (condition_index <= rules.max_conditions) : (condition_index += 1) {
        if (condition_index != 0) try big_conditions.append(allocator, ',');
        try big_conditions.appendSlice(allocator, "{\"cap\":\"lux-1\",\"lt\":40}");
    }
    try big_conditions.appendSlice(allocator, "],\"then\":[{\"cap\":\"lamp-1\",\"set\":true}]}");
    try testing.expectError(error.TooManyConditions, rules.parseRule(arena, big_conditions.items, refs, &diagnostic));

    const bad_id = "{\"v\":1,\"id\":\"bad id\",\"when\":{\"cap\":\"motion-1\",\"becomes\":true},\"then\":[{\"cap\":\"lamp-1\",\"set\":true}]}";
    try testing.expectError(error.InvalidId, rules.parseRule(arena, bad_id, refs, &diagnostic));
}

// ---------------------------------------------------------------------------
// Edge triggers, conditions and local windows.

test "observation edge requires fresh transition and evaluates typed conditions and time windows" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_json =
        \\{"v":1,"id":"hall-window","when":{"cap":"motion-1","becomes":true},"if":[{"cap":"lux-1","lt":40},{"window":{"start":"18:00","end":"23:00","days":["mon","tue","wed","thu","fri","sat","sun"]}}],"then":[{"cap":"lamp-1","set":true}]}
    ;
    _ = try h.save(rule_json, &.{}, 0);

    // Monday 2026-01-05 19:00 Europe/Paris (18:00 UTC).
    const monday_19_paris_utc: u64 = 1_767_636_000_000;
    h.setClock(100_000, monday_19_paris_utc);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(8);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);

    h.advance(2_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(true, h.executor.logs.items[0].value.boolean);
    try testing.expectEqual(h.lamp1, h.executor.logs.items[0].capability);
    const fired = h.rule_engine.lastDecision().?;
    try testing.expectEqualStrings("hall-window", fired.ruleIdText());
    try testing.expectEqual(rules.DecisionOutcome.fired, fired.outcome);
    try testing.expect(fired.conditions_met);
    try testing.expectEqual(@as(usize, 1), fired.action_results.len);
    try testing.expectEqual(rules.ActionStatus.accepted, fired.action_results[0].status);
    try testing.expect(fired.action_results[0].command_id != null);
    try testing.expect(fired.cause_id != 0);
    try testing.expect(fired.event_id != 0);

    // Conditions false (lux) after a fresh false baseline.
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.lux, .{ .integer = 50 });
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(rules.DecisionOutcome.condition_false, h.rule_engine.lastDecision().?.outcome);

    // Outside the local time window: Monday 17:00 Paris = 16:00 UTC.
    const monday_17_paris_utc: u64 = 1_762_632_000_000;
    h.setClock(200_000, monday_17_paris_utc);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(rules.DecisionOutcome.condition_false, h.rule_engine.lastDecision().?.outcome);

    // Initial inventory is never an edge: first observation of true is a baseline.
    const fresh_h = try Harness.create(testing.allocator);
    defer fresh_h.destroy();
    _ = try fresh_h.save(rule_json, &.{}, 0);
    fresh_h.setClock(100_000, monday_19_paris_utc);
    fresh_h.observeSample(fresh_h.lux, .{ .integer = 30 });
    fresh_h.observeSample(fresh_h.motion, .{ .boolean = true });
    fresh_h.pump(8);
    try testing.expectEqual(@as(usize, 0), fresh_h.executor.logs.items.len);
    try testing.expectEqual(@as(usize, 0), fresh_h.decisionCount("hall-window"));
    fresh_h.advance(1_000);
    fresh_h.observeSample(fresh_h.motion, .{ .boolean = false });
    fresh_h.advance(1_000);
    fresh_h.observeSample(fresh_h.motion, .{ .boolean = true });
    fresh_h.pump(8);
    try testing.expectEqual(@as(usize, 1), fresh_h.executor.logs.items.len);

    // Restored observations are never edges either.
    const restored_h = try Harness.create(testing.allocator);
    defer restored_h.destroy();
    _ = try restored_h.save(rule_json, &.{}, 0);
    restored_h.setClock(100_000, monday_19_paris_utc);
    restored_h.observeSample(restored_h.lux, .{ .integer = 30 });
    restored_h.observe(restored_h.motion, .{ .boolean = true }, .restored, .restored);
    restored_h.pump(8);
    try testing.expectEqual(@as(usize, 0), restored_h.executor.logs.items.len);
    try testing.expectEqual(@as(usize, 0), restored_h.decisionCount("hall-window"));
}

// ---------------------------------------------------------------------------
// Schedules, DST and clock rollback.

test "schedule fires in Europe/Paris and at most once across clock rollback" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_json =
        \\{"v":1,"id":"morning","when":{"schedule":{"time":"07:30"}},"then":[{"cap":"lamp-1","set":true}]}
    ;
    _ = try h.save(rule_json, &.{}, 0);
    // Monday 2026-01-05 07:00 Paris = 06:00 UTC; 07:30 Paris = 06:30 UTC.
    const seven_paris: u64 = 1_767_592_800_000;
    const seven_thirty_paris: u64 = 1_767_594_600_000;
    h.setClock(1_000, seven_paris);
    h.rule_engine.start(&h.engine, h.engine.clock);
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.pump(4);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);

    h.setClock(1_000 + 1_800_000, seven_thirty_paris);
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.pump(6);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(true, h.executor.logs.items[0].value.boolean);
    const decision = h.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.DecisionKind.schedule, decision.kind);
    try testing.expectEqual(rules.DecisionOutcome.fired, decision.outcome);

    // Roll the wall clock back before the occurrence, then forward again: the
    // same local occurrence must not fire twice.
    h.setClock(1_000 + 1_500_000, seven_thirty_paris - 60_000);
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.setClock(1_000 + 1_900_000, seven_thirty_paris);
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.pump(4);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
}

test "schedule skips nonexistent DST local times and fires once for the repeated DST hour" {
    // Spring-forward gap: 2026-03-29 02:30 does not exist in Europe/Paris.
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const gap_rule =
        \\{"v":1,"id":"dst-gap","when":{"schedule":{"time":"02:30","days":["sun"]}},"then":[{"cap":"lamp-1","set":true}]}
    ;
    _ = try h.save(gap_rule, &.{}, 0);
    const saturday_midday: u64 = 1_774_699_200_000; // 2026-03-28T12:00Z
    h.setClock(10_000, saturday_midday);
    h.rule_engine.start(&h.engine, h.engine.clock);
    // 2026-03-29T00:30Z is 01:30 CET, then 01:00Z is 03:00 CEST: 02:30 skipped.
    h.setClock(10_000 + 12_360_000 + 30 * 60_000, 1_774_744_200_000);
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.setClock(10_000 + 12_360_000 + 60 * 60_000, 1_774_746_000_000);
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.pump(4);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
    // Next Sunday 2026-04-05 02:30 CEST = 00:30 UTC fires once.
    h.setClock(10_000 + 7 * 86_400_000, 1_775_349_000_000);
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.pump(6);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);

    // Fall-back: 2026-10-25 02:30 occurs twice (00:30 UTC CEST, 01:30 UTC CET).
    const fallback = try Harness.create(testing.allocator);
    defer fallback.destroy();
    const fallback_rule =
        \\{"v":1,"id":"dst-fallback","when":{"schedule":{"time":"02:30","days":["sun"]}},"then":[{"cap":"lamp-1","set":true}]}
    ;
    _ = try fallback.save(fallback_rule, &.{}, 0);
    fallback.setClock(10_000, 1_792_843_200_000); // 2026-10-24T12:00Z
    fallback.rule_engine.start(&fallback.engine, fallback.engine.clock);
    fallback.setClock(10_000 + 12 * 3600_000 + 30 * 60_000, 1_792_888_200_000); // 00:30Z first 02:30 CEST
    fallback.rule_engine.tick(&fallback.engine, fallback.engine.clock);
    fallback.pump(6);
    try testing.expectEqual(@as(usize, 1), fallback.executor.logs.items.len);
    fallback.setClock(10_000 + 13 * 3600_000 + 30 * 60_000, 1_792_891_800_000); // 01:30Z second 02:30 CET
    fallback.rule_engine.tick(&fallback.engine, fallback.engine.clock);
    fallback.pump(4);
    try testing.expectEqual(@as(usize, 1), fallback.executor.logs.items.len);
}

// ---------------------------------------------------------------------------
// Elapsed-duration triggers.

test "elapsed trigger rechecks conditions on fire, cancels on change and fails closed on stale input" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_json =
        \\{"v":1,"id":"garage-close","when":{"cap":"contact-1","equals":true,"for_s":5},"if":[{"cap":"lux-1","lt":40}],"then":[{"cap":"lamp-1","set":true}]}
    ;
    _ = try h.save(rule_json, &.{}, 0);
    h.setClock(100_000, 1_767_636_000_000);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.contact, .{ .boolean = true });
    h.pump(6);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);

    h.advance(4_000);
    h.pump(4);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
    h.advance(1_000);
    h.pump(6);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(true, h.executor.logs.items[0].value.boolean);
    const fired = h.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.DecisionKind.elapsed, fired.kind);
    try testing.expectEqual(rules.DecisionOutcome.fired, fired.outcome);

    // Continuous equality does not re-arm after firing.
    h.advance(1_000);
    h.observeSample(h.contact, .{ .boolean = true });
    h.pump(4);
    h.advance(5_000);
    h.pump(4);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);

    // A fresh change cancels the pending timer.
    h.observeSample(h.contact, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.contact, .{ .boolean = true });
    h.advance(2_000);
    h.pump(4);
    h.observeSample(h.contact, .{ .boolean = false });
    h.pump(4);
    h.advance(10_000);
    h.pump(4);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);

    // Conditions are rechecked at fire time: lux changes above threshold.
    h.advance(1_000);
    h.observeSample(h.lux, .{ .integer = 60 });
    h.observeSample(h.contact, .{ .boolean = true });
    h.pump(4);
    h.advance(5_000);
    h.pump(6);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(rules.DecisionOutcome.condition_false, h.rule_engine.lastDecision().?.outcome);

    // Stale trigger state at fire time fails closed: contact max_age is 60 s.
    const stale_h = try Harness.create(testing.allocator);
    defer stale_h.destroy();
    const slow_rule =
        \\{"v":1,"id":"slow-close","when":{"cap":"contact-1","equals":true,"for_s":65},"if":[{"cap":"lux-1","lt":40}],"then":[{"cap":"lamp-1","set":true}]}
    ;
    _ = try stale_h.save(slow_rule, &.{}, 0);
    stale_h.setClock(100_000, 1_767_636_000_000);
    stale_h.observeSample(stale_h.lux, .{ .integer = 30 });
    stale_h.observeSample(stale_h.contact, .{ .boolean = true });
    stale_h.pump(4);
    stale_h.advance(65_000);
    stale_h.pump(6);
    try testing.expectEqual(@as(usize, 0), stale_h.executor.logs.items.len);
    try testing.expectEqual(rules.DecisionOutcome.stale_input, stale_h.rule_engine.lastDecision().?.outcome);
}

test "becomes duration trigger starts only on a fresh transition into the value" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_json =
        \\{"v":1,"id":"away-duration","when":{"cap":"motion-1","becomes":false,"for_s":5},"then":[{"cap":"lamp-1","set":false}]}
    ;
    _ = try h.save(rule_json, &.{}, 0);
    h.setClock(100_000, 1_767_636_000_000);
    // Initial false observation is a baseline, not a transition into false.
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(4);
    h.advance(10_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(5_000);
    h.pump(6);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
    try testing.expectEqual(@as(usize, 0), h.decisionCount("away-duration"));

    h.observeSample(h.motion, .{ .boolean = true });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(4);
    h.advance(5_000);
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(false, h.executor.logs.items[0].value.boolean);
    const decision = h.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.DecisionKind.elapsed, decision.kind);
    try testing.expectEqual(rules.DecisionOutcome.fired, decision.outcome);
}

// ---------------------------------------------------------------------------
// Release semantics.

const hall_rule_json =
    \\{"v":1,"id":"hall-evening","when":{"cap":"motion-1","becomes":true},"if":[{"cap":"lux-1","lt":40}],"then":[{"cap":"lamp-1","set":true}],"release":{"when":{"cap":"motion-1","equals":false,"for_s":120},"then":[{"cap":"lamp-1","set":false}]}}
;

fn refreshMotionFalse(h: *Harness, count: usize) void {
    var index: usize = 0;
    while (index < count) : (index += 1) {
        h.advance(25_000);
        h.observeSample(h.motion, .{ .boolean = false });
    }
}

test "release starts only after rule changed lamp and fires after fresh absence duration" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    _ = try h.save(hall_rule_json, &.{}, 0);
    h.setClock(100_000, 1_767_636_000_000);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(6);

    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(true, h.executor.logs.items[0].value.boolean);

    // Absence begins; keep fresh false observations so stale input is not
    // counted as absence.
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(4);
    // Total elapsed since the first fresh false observation: 120 s.
    refreshMotionFalse(h, 4); // +100 s
    h.pump(4);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    h.advance(25_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(8);
    try testing.expectEqual(@as(usize, 2), h.executor.logs.items.len);
    try testing.expectEqual(false, h.executor.logs.items[1].value.boolean);
    const release_decision = h.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.DecisionKind.release, release_decision.kind);
    try testing.expectEqual(rules.DecisionOutcome.fired, release_decision.outcome);
    try testing.expectEqual(rules.ActionStatus.accepted, release_decision.action_results[0].status);

    // Ownership was consumed; fresh false observations do not re-release.
    h.advance(25_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(130_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(6);
    try testing.expectEqual(@as(usize, 2), h.executor.logs.items.len);
}

test "fresh motion cancels release even when lux is above threshold" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    _ = try h.save(hall_rule_json, &.{}, 0);
    h.setClock(100_000, 1_767_636_000_000);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);

    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(4);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);

    // The lamp itself raised illuminance above the threshold. Fresh motion
    // still cancels the pending release even though conditions now fail.
    h.advance(10_000);
    h.observeSample(h.lux, .{ .integer = 60 });
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(6);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(rules.DecisionOutcome.condition_false, h.rule_engine.lastDecision().?.outcome);

    // Advance past the original release deadline with fresh false occupancy;
    // the cancelled release never fires.
    refreshMotionFalse(h, 7);
    h.pump(6);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
}

test "manual intervention cancels ownership and pending release" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    _ = try h.save(hall_rule_json, &.{}, 0);
    h.setClock(100_000, 1_767_636_000_000);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);

    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(4);

    // A local owner turns the lamp off manually; runtime reports the manual
    // intervention to the rule engine.
    var command_id: [16]u8 = @splat(0x55);
    command_id[0] = 1;
    const outcome = try h.engine.submitCommand(core.CommandRequest.absolute(
        core.Actor.localOwner(),
        command_id,
        h.lamp1,
        .{ .boolean = false },
        null,
        h.engine.clock.mono_ms + 5_000,
    ));
    try testing.expectEqual(core.CommandStatus.accepted, outcome.status);
    try testing.expect(h.rule_engine.onManualIntervention(&h.engine, h.lamp1));
    h.pump(6);
    try testing.expectEqual(@as(usize, 2), h.executor.logs.items.len);

    // Pending release is gone and no further rule action fires.
    refreshMotionFalse(h, 6);
    h.pump(6);
    try testing.expectEqual(@as(usize, 2), h.executor.logs.items.len);

    // Automatic detection: a human command submitted through the shared
    // pipeline without an explicit runtime hook still cancels ownership and
    // pending release before the deadline.
    const auto = try Harness.create(testing.allocator);
    defer auto.destroy();
    _ = try auto.save(hall_rule_json, &.{}, 0);
    auto.setClock(100_000, 1_767_636_000_000);
    auto.observeSample(auto.lux, .{ .integer = 30 });
    auto.observeSample(auto.motion, .{ .boolean = false });
    auto.advance(1_000);
    auto.observeSample(auto.motion, .{ .boolean = true });
    auto.pump(8);
    auto.advance(1_000);
    auto.observeSample(auto.motion, .{ .boolean = false });
    auto.pump(4);
    var auto_command_id: [16]u8 = @splat(0x66);
    auto_command_id[0] = 2;
    _ = try auto.engine.submitCommand(core.CommandRequest.absolute(
        core.Actor.localOwner(),
        auto_command_id,
        auto.lamp1,
        .{ .boolean = false },
        null,
        auto.engine.clock.mono_ms + 5_000,
    ));
    auto.pump(6);
    refreshMotionFalse(auto, 6);
    auto.pump(6);
    // Only the initial rule-on command and the human command reached the driver.
    try testing.expectEqual(@as(usize, 2), auto.executor.logs.items.len);
}

test "stale occupancy cannot count as absence" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    _ = try h.save(hall_rule_json, &.{}, 0);
    h.setClock(100_000, 1_767_636_000_000);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);

    // A stale false observation never arms a release timer.
    h.advance(1_000);
    h.observe(h.motion, .{ .boolean = false }, .stale, .driver);
    h.pump(4);
    h.advance(130_000);
    h.observe(h.motion, .{ .boolean = false }, .stale, .driver);
    h.pump(6);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);

    // Fresh absence starts a timer, but without fresh confirmation the state
    // ages stale before the deadline and the release fails closed.
    const aging = try Harness.create(testing.allocator);
    defer aging.destroy();
    _ = try aging.save(hall_rule_json, &.{}, 0);
    aging.setClock(100_000, 1_767_636_000_000);
    aging.observeSample(aging.lux, .{ .integer = 30 });
    aging.observeSample(aging.motion, .{ .boolean = false });
    aging.advance(1_000);
    aging.observeSample(aging.motion, .{ .boolean = true });
    aging.pump(8);
    aging.advance(1_000);
    aging.observeSample(aging.motion, .{ .boolean = false });
    aging.pump(4);
    aging.advance(120_000);
    aging.pump(8);
    try testing.expectEqual(@as(usize, 1), aging.executor.logs.items.len);
    try testing.expectEqual(rules.DecisionOutcome.stale_input, aging.rule_engine.lastDecision().?.outcome);
}

test "release does not start before this rule changed the lamp" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    _ = try h.save(hall_rule_json, &.{}, 0);
    h.setClock(100_000, 1_767_636_000_000);
    // Lux above threshold so the rule never changes the lamp.
    h.observeSample(h.lux, .{ .integer = 80 });
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(6);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);

    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = false });
    refreshMotionFalse(h, 5);
    h.pump(6);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
}

// ---------------------------------------------------------------------------
// Loop prevention.

test "cause chains stop rule loops with a bounded chain depth" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_a =
        \\{"v":1,"id":"loop-a","when":{"cap":"sw-a","becomes":true},"then":[{"cap":"sw-b","set":true}]}
    ;
    const rule_b =
        \\{"v":1,"id":"loop-b","when":{"cap":"sw-b","becomes":true},"then":[{"cap":"sw-a","set":false}]}
    ;
    const rule_c =
        \\{"v":1,"id":"loop-c","when":{"cap":"sw-a","becomes":false},"then":[{"cap":"sw-b","set":false}]}
    ;
    const rule_d =
        \\{"v":1,"id":"loop-d","when":{"cap":"sw-b","becomes":false},"then":[{"cap":"sw-a","set":true}]}
    ;
    _ = try h.save(rule_a, &.{}, 0);
    _ = try h.save(rule_b, &.{}, 0);
    _ = try h.save(rule_c, &.{}, 0);
    _ = try h.save(rule_d, &.{}, 0);
    h.executor.echo_source = .external;
    h.setClock(100_000, 1_767_636_000_000);
    h.observeSample(h.sw_a, .{ .boolean = false });
    h.observeSample(h.sw_b, .{ .boolean = false });
    h.pump(4);
    h.advance(1_000);
    h.observeSample(h.sw_a, .{ .boolean = true });
    h.pump(40);

    // A -> B -> C -> D -> A (repeated rule in the cause chain) is stopped.
    try testing.expectEqual(@as(usize, 4), h.executor.logs.items.len);
    try testing.expectEqual(true, h.executor.logs.items[0].value.boolean);
    try testing.expectEqual(false, h.executor.logs.items[1].value.boolean);
    try testing.expectEqual(false, h.executor.logs.items[2].value.boolean);
    try testing.expectEqual(true, h.executor.logs.items[3].value.boolean);
    var loop_decisions: usize = 0;
    for (h.rule_engine.decisions.items) |decision| {
        if (decision.outcome == .loop_rejected) {
            loop_decisions += 1;
            try testing.expectEqualStrings("loop-a", decision.ruleIdText());
            try testing.expect(decision.action_results.len == 0);
            try testing.expect(decision.cause_chain.len <= core.timers.CauseChain.max_depth);
        }
    }
    try testing.expect(loop_decisions >= 1);
}

// ---------------------------------------------------------------------------
// Scene, named timer and persistence.

test "scene returns individual action results including partial failures" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    // Restrict lamp-2 to local only so the rule action is denied by policy.
    try h.engine.policy.configureTarget(h.lamp2, home.descriptor(.brightness), .any, .{ .local = true });
    const rule_json =
        \\{"v":1,"id":"scene-rule","when":{"cap":"motion-1","becomes":true},"then":[{"scene":"evening"}]}
    ;
    _ = try h.save(rule_json, &evening_scene, 0);
    h.setClock(100_000, 1_767_636_000_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);

    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(h.lamp1, h.executor.logs.items[0].capability);
    try testing.expectEqual(true, h.executor.logs.items[0].value.boolean);

    const decision = h.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.DecisionOutcome.fired, decision.outcome);
    var summary: ?*const rules.ActionResult = null;
    var step_one: ?*const rules.ActionResult = null;
    var step_two: ?*const rules.ActionResult = null;
    for (decision.action_results) |*result| {
        switch (result.kind) {
            .scene => summary = result,
            .scene_step => {
                if (result.scene_step_index.? == 0) step_one = result else step_two = result;
            },
            else => {},
        }
    }
    try testing.expect(summary != null);
    try testing.expectEqual(rules.ActionStatus.rejected, summary.?.status);
    try testing.expectEqual(core.Reason.target_not_allowed, summary.?.policy_reason);
    try testing.expectEqualStrings("evening", summary.?.sceneText());
    try testing.expect(step_one != null and step_one.?.status == .accepted and step_one.?.command_id != null);
    try testing.expectEqualStrings("lamp-1", step_one.?.capText());
    try testing.expect(step_two != null and step_two.?.status == .rejected and step_two.?.command_id == null);
    try testing.expectEqual(core.Reason.target_not_allowed, step_two.?.policy_reason);
    try testing.expectEqualStrings("lamp-2", step_two.?.capText());
}

test "failed timer deletion retains a cancellation tombstone until storage recovers" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    _ = try h.save(
        \\{"v":1,"id":"delayed","when":{"cap":"motion-1","becomes":true},"then":[{"timer":{"name":"light","after_s":1,"then":[{"cap":"lamp-1","set":true}]}}]}
    , &.{}, 0);
    h.setClock(1_000, 1_767_636_000_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(100);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(4);
    const id = h.rule_persistence.timers.items[0].id;
    h.rule_persistence.fail_removals = true;
    try testing.expectError(error.StorageFailed, h.rule_engine.cancelTimer("delayed", "light"));
    h.advance(2_000);
    h.pump(4);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
    try testing.expectEqual(@as(usize, 0), h.rule_persistence.removed_timers.items.len);
    h.rule_persistence.fail_removals = false;
    h.rule_engine.tick(&h.engine, h.engine.clock);
    try testing.expectEqual(@as(usize, 1), h.rule_persistence.removed_timers.items.len);
    try testing.expectEqualStrings(id, h.rule_persistence.removed_timers.items[0]);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
}

test "a due timer cannot actuate before its durable row has been retired" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    _ = try h.save(
        \\{"v":1,"id":"once","when":{"cap":"motion-1","becomes":true},"then":[{"timer":{"name":"light","after_s":1,"then":[{"cap":"lamp-1","set":true}]}}]}
    , &.{}, 0);
    h.setClock(1_000, 1_767_636_000_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(100);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(4);
    h.rule_persistence.fail_removals = true;
    h.advance(1_000);
    h.pump(4);
    try testing.expectEqual(rules.DecisionOutcome.persistence_failed, h.rule_engine.lastDecision().?.outcome);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
    try testing.expectEqual(@as(usize, 0), h.rule_persistence.removed_timers.items.len);
    h.rule_persistence.fail_removals = false;
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.pump(4);
    try testing.expectEqualStrings("once:timer:light", h.rule_persistence.removed_timers.items[0]);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
}

test "named timer schedules with UTC deadline, rechecks conditions and is cancellable" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_json =
        \\{"v":1,"id":"named-timer","when":{"cap":"motion-1","becomes":true},"if":[{"cap":"lux-1","lt":40}],"then":[{"timer":{"name":"off-delay","after_s":30,"then":[{"cap":"lamp-1","set":false}]}}]}
    ;
    _ = try h.save(rule_json, &.{}, 0);
    const base_utc: u64 = 1_767_636_000_000;
    h.setClock(100_000, base_utc);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(6);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
    const scheduled = h.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.ActionStatus.scheduled, scheduled.action_results[0].status);
    try testing.expectEqualStrings("off-delay", scheduled.action_results[0].timerNameText());
    try testing.expectEqual(@as(usize, 1), h.rule_persistence.timers.items.len);
    const timer_record = h.rule_persistence.timers.items[0];
    try testing.expectEqualStrings("named-timer", timer_record.rule_id.?);
    try testing.expectEqual(base_utc + 1_000 + 30_000, timer_record.due_utc_ms);
    try testing.expectEqual(rules.RestartBehavior.skip_missed, timer_record.restart_behavior);
    try testing.expect(std.mem.indexOf(u8, timer_record.definition_json, "off-delay") != null);

    // Conditions are rechecked at fire time: lux rises above threshold.
    h.advance(10_000);
    h.observeSample(h.lux, .{ .integer = 60 });
    h.pump(4);
    h.advance(20_000);
    h.pump(6);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
    try testing.expectEqual(rules.DecisionOutcome.condition_false, h.rule_engine.lastDecision().?.outcome);
    try testing.expectEqual(rules.DecisionKind.timer_action, h.rule_engine.lastDecision().?.kind);
    try testing.expect(h.rule_persistence.removed_timers.items.len >= 1);
    try testing.expectEqualStrings("named-timer:timer:off-delay", h.rule_persistence.removed_timers.items[0]);

    // Re-arm with fresh conditions, then cancel explicitly.
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(6);
    try testing.expect(try h.rule_engine.cancelTimer("named-timer", "off-delay"));
    try testing.expect(!try h.rule_engine.cancelTimer("named-timer", "off-delay"));
    h.advance(30_000);
    h.pump(6);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);

    // Fresh conditions -> fires once and dispatches the target action.
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(4);
    h.advance(10_000);
    h.observeSample(h.lux, .{ .integer = 30 });
    h.pump(4);
    h.advance(20_000);
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(h.lamp1, h.executor.logs.items[0].capability);
    try testing.expectEqual(false, h.executor.logs.items[0].value.boolean);
    const fired = h.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.DecisionKind.timer_action, fired.kind);
    try testing.expectEqual(rules.DecisionOutcome.fired, fired.outcome);
    try testing.expectEqual(rules.ActionStatus.accepted, fired.action_results[0].status);
}

test "rule attachment fails closed when no secure command nonce is available" {
    var engine = core.Engine.init(testing.allocator, .{}, .{});
    defer engine.deinit();
    var rule_engine = rules.RuleEngine.init(testing.allocator, .{}, .{
        .command_nonce_fn = struct {
            fn get() error{EntropyUnavailable}!u128 {
                return error.EntropyUnavailable;
            }
        }.get,
    });
    defer rule_engine.deinit();
    try testing.expectError(error.EntropyUnavailable, rule_engine.attach(&engine));
}

test "fresh rule edges after restart dispatch despite the previous boot's retained command" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_json =
        \\{"v":1,"id":"restart-lamp","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":true}]}
    ;
    h.setClock(100_000, 1_767_636_000_000);
    _ = try h.save(rule_json, &.{}, 0);
    h.observeSample(h.motion, .{ .boolean = false });
    h.pump(4);
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    const first = h.cmd_persistence.outcomes.items[0];
    try testing.expectEqual(core.CommandStatus.confirmed, first.status);

    const restarted = try Harness.createWithNonce(testing.allocator, 0x2222);
    defer restarted.destroy();
    restarted.engine.ports.persistence = h.cmd_persistence.port();
    restarted.setClock(1_000, h.engine.clock.utc_ms + 60_000);
    const rule = h.rule_persistence.rules.items[0];
    var diagnostic = rules.Diagnostic{};
    try restarted.rule_engine.restoreRule(rule.definition_json, restarted.refs(&.{}), rule.owner, rule.version, restarted.engine.clock, &diagnostic);
    restarted.rule_engine.start(&restarted.engine, restarted.engine.clock);

    // A genuine new edge gets a new ID, as does each later firing in this boot.
    for (0..2) |index| {
        restarted.advance(1_000);
        restarted.observeSample(restarted.motion, .{ .boolean = false });
        restarted.pump(4);
        try testing.expectEqual(index, restarted.executor.logs.items.len);
        restarted.advance(1_000);
        restarted.observeSample(restarted.motion, .{ .boolean = true });
        restarted.pump(8);
        try testing.expectEqual(index + 1, restarted.executor.logs.items.len);
        const write = restarted.executor.logs.items[index];
        try testing.expectEqual(first.target, write.capability);
        try testing.expect(write.value.eql(&first.value));
        try testing.expect(!std.mem.eql(u8, &first.command_id, &write.command_id));
        const result = restarted.engine.getCommandOutcome(first.principal, write.command_id).?;
        try testing.expectEqual(core.CommandStatus.confirmed, result.status);
    }

    // The old ID is still retained: retrying that original request cannot actuate.
    const retry = try restarted.engine.submitCommand(core.CommandRequest.absolute(first.actor, first.command_id, first.target, first.value.toValue(), first.expected_revision, restarted.engine.clock.mono_ms + 5_000));
    try testing.expect(retry.deduplicated);
    try testing.expectEqual(core.CommandStatus.confirmed, retry.status);
    restarted.pump(4);
    try testing.expectEqual(@as(usize, 2), restarted.executor.logs.items.len);
}

test "restart skips missed physical actions and restores future timers on monotonic waits" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_json =
        \\{"v":1,"id":"restart-timer","when":{"cap":"motion-1","becomes":true},"then":[{"timer":{"name":"late-off","after_s":30,"then":[{"cap":"lamp-1","set":false}]}}]}
    ;
    _ = try h.save(rule_json, &.{}, 0);
    const base_utc: u64 = 1_767_636_000_000;
    h.setClock(100_000, base_utc);
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(6);
    try testing.expectEqual(@as(usize, 1), h.rule_persistence.timers.items.len);
    const persisted_record = h.rule_persistence.timers.items[0];
    try testing.expectEqual(base_utc + 31_000, persisted_record.due_utc_ms);

    // Restart after the deadline: the missed physical action is skipped.
    const restarted = try Harness.create(testing.allocator);
    defer restarted.destroy();
    _ = try restarted.save(rule_json, &.{}, 0);
    restarted.setClock(100_000, base_utc + 60_000);
    restarted.rule_engine.start(&restarted.engine, restarted.engine.clock);
    try restarted.rule_engine.restoreTimers(&restarted.engine, restarted.engine.clock, &.{persisted_record});
    restarted.pump(6);
    try testing.expectEqual(@as(usize, 0), restarted.executor.logs.items.len);
    const skipped = restarted.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.DecisionOutcome.skipped_missed, skipped.outcome);
    try testing.expectEqual(rules.DecisionKind.timer_action, skipped.kind);

    // A future timer restores and waits on the monotonic clock even when UTC jumps.
    const future = try Harness.create(testing.allocator);
    defer future.destroy();
    _ = try future.save(rule_json, &.{}, 0);
    var future_record = persisted_record;
    future_record.due_utc_ms = base_utc + 60_000;
    future.setClock(100_000, base_utc);
    future.rule_engine.start(&future.engine, future.engine.clock);
    try future.rule_engine.restoreTimers(&future.engine, future.engine.clock, &.{future_record});
    // UTC jumps ten minutes forward, but the monotonic deadline is 60 s away.
    future.setClock(100_000 + 59_999, base_utc + 600_000);
    future.pump(4);
    try testing.expectEqual(@as(usize, 0), future.executor.logs.items.len);
    future.setClock(100_000 + 60_000, base_utc + 600_000);
    future.pump(8);
    try testing.expectEqual(@as(usize, 1), future.executor.logs.items.len);
    try testing.expectEqual(false, future.executor.logs.items[0].value.boolean);
}

test "start primes schedules so missed occurrences after restart are skipped" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_json =
        \\{"v":1,"id":"missed-schedule","when":{"schedule":{"time":"07:30"}},"then":[{"cap":"lamp-1","set":true}]}
    ;
    _ = try h.save(rule_json, &.{}, 0);
    const eight_paris: u64 = 1_767_596_400_000; // 2026-01-05T07:00Z = 08:00 Paris
    h.setClock(100_000, eight_paris);
    h.rule_engine.start(&h.engine, h.engine.clock);
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.pump(4);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);

    // Next day 07:30 Paris (06:30 UTC) fires normally.
    const next_day_eight_thirty: u64 = 1_767_596_400_000 + 86_400_000 - 30 * 60_000;
    h.setClock(100_000 + 86_400_000, next_day_eight_thirty);
    h.rule_engine.tick(&h.engine, h.engine.clock);
    h.pump(6);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
}

// ---------------------------------------------------------------------------
// Protections, overrides and policy precedence.

test "inventory seeds only missing local permissions without invalidating live remote grants" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const policy = &h.engine.policy;
    const power = home.descriptor(.power);
    const added = try h.addCap("new-lamp", .power);
    const remote_only = try h.addCap("remote-lamp", .power);
    try policy.configureTarget(remote_only, power, .{ .boolean = true }, .{ .remote = true });
    try policy.configureTarget(h.lamp1, power, .{ .boolean = false }, .{ .local = true, .ai = true });
    try policy.configureTarget(h.sw_a, power, .any, .{});
    policy.setRemoteEnabled(true);
    const now = h.engine.clock;
    const principal = core.Principal{ .id = @splat(1), .kind = .remote };
    const connection: [16]u8 = @splat(2);
    const credential: [32]u8 = @splat(3);
    const grant = try policy.issueRemoteGrant(now, principal, connection, credential, &.{remote_only}, 60_000);
    const token = try policy.issueFreshnessToken(now, connection, principal, credential, 5_000);
    const version = policy.version;
    for ([_]home.PublicId{ added, remote_only, h.lamp1, h.sw_a, added }) |target| {
        try policy.ensureLocalTarget(target, power);
    }
    try testing.expectEqual(version, policy.version);

    var request = core.policy.AuthorizeRequest{
        .actor = core.Actor.remote(principal, connection, credential),
        .target = remote_only,
        .descriptor = power,
        .value = .{ .boolean = true },
        .now = now,
        .freshness_token_id = token.id,
    };
    request.actor.grant_id = grant.id;
    try testing.expect(policy.authorize(request).allowed);
    request.value = .{ .boolean = false };
    try testing.expectEqual(core.Reason.value_not_allowed, policy.authorize(request).reason);

    const rule_actor = core.Actor{ .principal = .{ .kind = .rule }, .channel = .rule };
    for ([_]home.PublicId{ added, remote_only }) |target| {
        request.target = target;
        request.actor = core.Actor.localOwner();
        try testing.expect(policy.authorize(request).allowed);
        request.actor = rule_actor;
        try testing.expect(policy.authorize(request).allowed);
    }
    request.target = h.lamp1;
    try testing.expectEqual(core.Reason.target_not_allowed, policy.authorize(request).reason);
    request.actor = .{ .principal = .{ .kind = .ai }, .channel = .ai };
    try testing.expect(policy.authorize(request).allowed);
    request.actor = core.Actor.localOwner();
    request.value = .{ .boolean = true };
    try testing.expectEqual(core.Reason.value_not_allowed, policy.authorize(request).reason);
    request.target = h.sw_a;
    try testing.expectEqual(core.Reason.target_not_allowed, policy.authorize(request).reason);
}

test "explicit override, policy restriction and equipment protections win ahead of rules" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const simple_rule =
        \\{"v":1,"id":"override-rule","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":true}]}
    ;
    _ = try h.save(simple_rule, &.{}, 0);
    const base_utc: u64 = 1_767_636_000_000;
    h.setClock(100_000, base_utc);
    h.observeSample(h.motion, .{ .boolean = false });

    // Active explicit override suppresses a matching rule action.
    try h.rule_engine.setOverride(.{
        .id = "override-1",
        .capability_id = h.lamp1,
        .owner = "owner-1",
        .expires_utc_ms = base_utc + 3_600_000,
        .updated_utc_ms = base_utc,
    }, h.engine.clock);
    try testing.expectEqual(@as(usize, 1), h.rule_persistence.overrides.items.len);
    try testing.expectEqualStrings("override-1", h.rule_persistence.overrides.items[0].id);
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(6);
    try testing.expectEqual(@as(usize, 0), h.executor.logs.items.len);
    const suppressed = h.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.DecisionOutcome.fired, suppressed.outcome);
    try testing.expectEqual(rules.ActionStatus.skipped_override, suppressed.action_results[0].status);
    try testing.expectEqual(core.Reason.manual_override, suppressed.action_results[0].policy_reason);

    // Clearing the override restores rule execution.
    h.rule_persistence.fail_removals = true;
    try testing.expectError(error.StorageFailed, h.rule_engine.clearOverride(h.lamp1));
    try testing.expect(h.rule_engine.isOverridden(h.lamp1, h.engine.clock));
    h.rule_persistence.fail_removals = false;
    try testing.expect(try h.rule_engine.clearOverride(h.lamp1));
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);
    try testing.expectEqual(true, h.executor.logs.items[0].value.boolean);

    // Expired overrides are ignored.
    try h.rule_engine.setOverride(.{
        .id = "override-expired",
        .capability_id = h.lamp1,
        .owner = "owner-1",
        .expires_utc_ms = base_utc,
        .updated_utc_ms = base_utc,
    }, h.engine.clock);
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 2), h.executor.logs.items.len);

    // Local restrictions: remove the rule grant for the lamp target.
    const restricted = try Harness.create(testing.allocator);
    defer restricted.destroy();
    try restricted.engine.policy.configureTarget(restricted.lamp1, home.descriptor(.power), .any, .{ .local = true });
    _ = try restricted.save(simple_rule, &.{}, 0);
    restricted.setClock(100_000, base_utc);
    restricted.observeSample(restricted.motion, .{ .boolean = false });
    restricted.advance(1_000);
    restricted.observeSample(restricted.motion, .{ .boolean = true });
    restricted.pump(6);
    try testing.expectEqual(@as(usize, 0), restricted.executor.logs.items.len);
    const denied = restricted.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.ActionStatus.rejected, denied.action_results[0].status);
    try testing.expectEqual(core.Reason.target_not_allowed, denied.action_results[0].policy_reason);

    // Equipment protection and explicit manual override for a climate unit
    // reject rule actions through the shared policy.
    const climate = try Harness.create(testing.allocator);
    defer climate.destroy();
    const unit_id = home.PublicId{ .bytes = @splat(0x77) };
    try climate.engine.policy.configureClimateUnit(.{
        .id = unit_id,
        .name = "Living",
        .room = "Living room",
        .mode_capability = climate.climate_mode,
        .temperature_capability = climate.climate_temp,
        .manufacturer_min = 50,
        .manufacturer_max = 350,
        .enabled = true,
        .min_temperature = 100,
        .max_temperature = 300,
    });
    const climate_rule =
        \\{"v":1,"id":"climate-rule","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"climate-mode","set":"off"}]}
    ;
    _ = try climate.save(climate_rule, &.{}, 0);
    try climate.engine.policy.setClimateUnitManualOverride(unit_id, true);
    climate.setClock(100_000, base_utc);
    climate.observeSample(climate.motion, .{ .boolean = false });
    climate.advance(1_000);
    climate.observeSample(climate.motion, .{ .boolean = true });
    climate.pump(6);
    try testing.expectEqual(@as(usize, 0), climate.executor.logs.items.len);
    const manual = climate.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.ActionStatus.rejected, manual.action_results[0].status);
    try testing.expectEqual(core.Reason.manual_override, manual.action_results[0].policy_reason);

    try climate.engine.policy.setClimateUnitManualOverride(unit_id, false);
    try climate.engine.policy.setClimateUnitProtection(unit_id, .{ .blocked_mode = .off });
    climate.observeSample(climate.motion, .{ .boolean = false });
    climate.advance(1_000);
    climate.observeSample(climate.motion, .{ .boolean = true });
    climate.pump(6);
    try testing.expectEqual(@as(usize, 0), climate.executor.logs.items.len);
    const protected_decision = climate.rule_engine.lastDecision().?;
    try testing.expectEqual(rules.ActionStatus.rejected, protected_decision.action_results[0].status);
    try testing.expectEqual(core.Reason.climate_protection, protected_decision.action_results[0].policy_reason);
}

// ---------------------------------------------------------------------------
// Persistence, decision storage and explanation.

test "rule persistence, decision records and cause queries explain every resulting action" {
    const h = try Harness.create(testing.allocator);
    defer h.destroy();
    const rule_json =
        \\{"v":1,"id":"explain-rule","when":{"cap":"motion-1","becomes":true},"then":[{"cap":"lamp-1","set":true}]}
    ;
    const version1 = try h.save(rule_json, &.{}, 0);
    try testing.expectEqual(@as(u64, 1), version1);
    try testing.expectEqual(@as(usize, 1), h.rule_persistence.rules.items.len);
    const stored_rule = h.rule_persistence.rules.items[0];
    try testing.expectEqualStrings("explain-rule", stored_rule.id);
    try testing.expectEqual(@as(u64, 1), stored_rule.version);
    try testing.expectEqualStrings("owner-1", stored_rule.owner);
    try testing.expect(stored_rule.enabled and !stored_rule.tombstoned);
    try testing.expect(std.mem.indexOf(u8, stored_rule.definition_json, "explain-rule") != null);

    var diagnostic = rules.Diagnostic{};
    try testing.expectError(error.Conflict, h.rule_engine.saveRule(rule_json, h.refs(&.{}), "owner-1", 0, h.engine.clock, &diagnostic));
    try testing.expect(diagnostic.message_len != 0);
    const version2 = try h.rule_engine.saveRule(rule_json, h.refs(&.{}), "owner-1", 1, h.engine.clock, &diagnostic);
    try testing.expectEqual(@as(u64, 2), version2);

    h.setClock(100_000, 1_767_636_000_000);
    h.observeSample(h.motion, .{ .boolean = false });
    h.advance(1_000);
    h.observeSample(h.motion, .{ .boolean = true });
    h.pump(8);
    try testing.expectEqual(@as(usize, 1), h.executor.logs.items.len);

    const decision = h.rule_engine.lastDecision().?;
    try testing.expectEqualStrings("explain-rule", decision.ruleIdText());
    try testing.expectEqual(@as(usize, 1), decision.action_results.len);
    const action_result = decision.action_results[0];
    try testing.expectEqual(rules.ActionStatus.accepted, action_result.status);
    try testing.expectEqual(core.CommandStatus.accepted, action_result.command_status.?);
    const command_id = action_result.command_id.?;
    try testing.expect(decision.cause_id != 0);
    try testing.expect(decision.event_id != 0);
    try testing.expect(decision.trigger_revision >= 1);
    try testing.expectEqual(home.Quality.confirmed, decision.trigger_quality);
    try testing.expectEqual(home.Source.external, decision.trigger_source);
    try testing.expectEqual(@as(u64, 1_767_636_000_000 + 1_000), decision.observed_utc_ms);
    try testing.expect(decision.evaluated_utc_ms == decision.observed_utc_ms);
    try testing.expect(decision.correlation_id[0] != 0 or decision.correlation_id[8] != 0);

    // Injected decision sink saw the same record.
    try testing.expect(h.decision_sink.copies.items.len >= 1);
    const copy = h.decision_sink.copies.items[h.decision_sink.copies.items.len - 1];
    try testing.expectEqual(decision.decision_id, copy.decision_id);
    try testing.expectEqual(decision.cause_id, copy.cause_id);
    try testing.expectEqual(@as(usize, 1), copy.action_count);
    try testing.expectEqual(rules.ActionStatus.accepted, copy.first_status.?);
    try testing.expectEqual(command_id, copy.first_command.?);
    try testing.expectEqualStrings("explain-rule", copy.rule_id[0..copy.rule_id_len]);

    // Query helpers by decision, cause, event, command, rule and correlation.
    try testing.expect(h.rule_engine.findDecision(decision.decision_id) == decision);
    try testing.expect(h.rule_engine.findDecisionByCause(decision.cause_id) == decision);
    try testing.expect(h.rule_engine.findDecisionByEvent(decision.event_id) == decision);
    try testing.expect(h.rule_engine.findDecisionByCommand(command_id) == decision);
    var rule_decisions: [8]*const rules.DecisionRecord = undefined;
    const rule_count = h.rule_engine.decisionsForRule("explain-rule", &rule_decisions);
    try testing.expect(rule_count >= 1);
    try testing.expectEqual(decision.decision_id, rule_decisions[rule_count - 1].decision_id);
    var correlation_decisions: [8]*const rules.DecisionRecord = undefined;
    const correlation_count = h.rule_engine.decisionsByCorrelation(decision.correlation_id, &correlation_decisions);
    try testing.expect(correlation_count >= 1);
    try testing.expect(correlation_decisions[0] == decision);

    // Explanation includes rule, cause, event, timestamps, trigger and outcome.
    const explanation = try h.rule_engine.explain(testing.allocator, decision.decision_id);
    defer testing.allocator.free(explanation);
    try testing.expect(std.mem.indexOf(u8, explanation, "rule=explain-rule") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "cause=") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "event=") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "trigger=lamp-1") == null);
    try testing.expect(std.mem.indexOf(u8, explanation, "trigger=motion-1") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "outcome=fired") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "status=accepted") != null);
    h.rule_engine.refreshCommandOutcomes(&h.engine);
    try testing.expectEqual(core.CommandStatus.confirmed, h.rule_engine.lastDecision().?.action_results[0].command_status.?);
    const refreshed_explanation = try h.rule_engine.explain(testing.allocator, decision.decision_id);
    defer testing.allocator.free(refreshed_explanation);
    try testing.expect(std.mem.indexOf(u8, refreshed_explanation, "command_status=confirmed") != null);

    // Remove tombstone persistence and optimistic concurrency.
    try testing.expectError(error.Conflict, h.rule_engine.removeRule("explain-rule", 1, h.engine.clock, &diagnostic));
    try h.rule_engine.removeRule("explain-rule", 2, h.engine.clock, &diagnostic);
    const tombstone = h.rule_persistence.rules.items[h.rule_persistence.rules.items.len - 1];
    try testing.expect(tombstone.tombstoned);
    try testing.expect(!tombstone.enabled);
    try testing.expectError(error.UnknownRule, h.rule_engine.removeRule("explain-rule", 3, h.engine.clock, &diagnostic));
}
