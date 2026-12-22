const std = @import("std");
const home = @import("home");

pub const TimerId = u64;

pub const TimerError = error{
    OutOfMemory,
    TooManyTimers,
    InvalidDeadline,
    LoopDetected,
    NotOwned,
};

pub const CauseChain = struct {
    pub const max_depth: usize = 8;
    ids: [max_depth]u64 = @splat(0),
    len: u8 = 0,

    pub fn contains(self: CauseChain, id: u64) bool {
        var index: usize = 0;
        while (index < self.len) : (index += 1) {
            if (self.ids[index] == id) return true;
        }
        return false;
    }

    fn withCause(self: CauseChain, id: u64, limit_depth: usize) TimerError!CauseChain {
        if (self.contains(id)) return error.LoopDetected;
        if (self.len >= limit_depth or self.len >= CauseChain.max_depth) return error.LoopDetected;
        var out = self;
        out.ids[out.len] = id;
        out.len += 1;
        return out;
    }
};

pub const TimerCondition = struct {
    ptr: ?*anyopaque = null,
    check_fn: ?*const fn (?*anyopaque) bool = null,

    pub fn check(self: TimerCondition) bool {
        if (self.check_fn) |check_fn| return check_fn(self.ptr);
        return true;
    }
};

pub const TimerFireFn = *const fn (ctx: ?*anyopaque, id: TimerId, chain: CauseChain) void;

pub const TimerAction = struct {
    ptr: ?*anyopaque = null,
    fire_fn: ?TimerFireFn = null,

    pub fn fire(self: TimerAction, id: TimerId, chain: CauseChain) void {
        if (self.fire_fn) |fire_fn| fire_fn(self.ptr, id, chain);
    }
};

pub const TimerSpec = struct {
    deadline_utc_ms: u64,
    deadline_mono_ms: ?u64 = null,
    condition: TimerCondition = .{},
    action: TimerAction = .{},
    cause: CauseChain = .{},
    cause_id: ?u64 = null,
    rule_id: ?u64 = null,
    skip_missed_after_restart: bool = true,
};

pub const RestoreSpec = struct {
    deadline_utc_ms: u64,
    condition: TimerCondition = .{},
    action: TimerAction = .{},
    cause: CauseChain = .{},
    cause_id: ?u64 = null,
    rule_id: ?u64 = null,
    skip_missed_after_restart: bool = true,
};

pub const RestoreOutcome = union(enum) {
    scheduled: TimerId,
    skipped: void,
};

pub const TimerRecord = struct {
    id: TimerId,
    deadline_utc_ms: u64,
    deadline_mono_ms: u64,
    condition: TimerCondition,
    action: TimerAction,
    cause_chain: CauseChain,
    rule_id: ?u64 = null,
    skip_missed_after_restart: bool = true,
};

pub const TimerConfig = struct {
    max_timers: usize = 1024,
    max_cause_depth: usize = CauseChain.max_depth,
    max_fires_per_poll: usize = 64,
};

pub const TimerStats = struct {
    scheduled: u64 = 0,
    cancelled: u64 = 0,
    fired: u64 = 0,
    condition_cancelled: u64 = 0,
    skipped_missed: u64 = 0,
    loop_rejected: u64 = 0,
};

pub const PollStats = struct {
    fired: usize = 0,
    condition_cancelled: usize = 0,
    limit_reached: bool = false,
};

pub const TimerService = struct {
    allocator: std.mem.Allocator,
    config: TimerConfig,
    timers: std.ArrayListUnmanaged(TimerRecord) = .empty,
    next_id: TimerId = 1,
    stats: TimerStats = .{},

    pub fn init(allocator: std.mem.Allocator, config: TimerConfig) TimerService {
        return .{ .allocator = allocator, .config = config };
    }

    pub fn deinit(self: *TimerService) void {
        self.timers.deinit(self.allocator);
    }

    fn validateCause(self: *TimerService, chain: CauseChain) TimerError!void {
        const limit = @min(self.config.max_cause_depth, CauseChain.max_depth);
        if (chain.len > limit) return error.LoopDetected;
    }

    fn prepareChain(self: *TimerService, cause: CauseChain, cause_id: ?u64) TimerError!CauseChain {
        try self.validateCause(cause);
        if (cause_id) |id| {
            const limit = @min(self.config.max_cause_depth, CauseChain.max_depth);
            if (cause.contains(id) or cause.len >= limit) {
                self.stats.loop_rejected += 1;
                return error.LoopDetected;
            }
            var out = cause;
            out.ids[out.len] = id;
            out.len += 1;
            return out;
        }
        return cause;
    }

    pub fn schedule(self: *TimerService, now: home.Clock, spec: TimerSpec) TimerError!TimerId {
        if (self.timers.items.len >= self.config.max_timers) return error.TooManyTimers;
        var deadline_mono: u64 = undefined;
        if (spec.deadline_mono_ms) |mono| {
            if (mono <= now.mono_ms) return error.InvalidDeadline;
            deadline_mono = mono;
        } else {
            if (spec.deadline_utc_ms <= now.utc_ms) return error.InvalidDeadline;
            const delta = spec.deadline_utc_ms - now.utc_ms;
            deadline_mono = std.math.add(u64, now.mono_ms, delta) catch return error.InvalidDeadline;
            if (deadline_mono <= now.mono_ms) return error.InvalidDeadline;
        }
        const chain = try self.prepareChain(spec.cause, spec.cause_id);
        const id = self.next_id;
        self.next_id +%= 1;
        self.timers.append(self.allocator, .{
            .id = id,
            .deadline_utc_ms = spec.deadline_utc_ms,
            .deadline_mono_ms = deadline_mono,
            .condition = spec.condition,
            .action = spec.action,
            .cause_chain = chain,
            .rule_id = spec.rule_id,
            .skip_missed_after_restart = spec.skip_missed_after_restart,
        }) catch return error.OutOfMemory;
        self.stats.scheduled += 1;
        return id;
    }

    pub fn restore(self: *TimerService, now: home.Clock, spec: RestoreSpec) TimerError!RestoreOutcome {
        if (self.timers.items.len >= self.config.max_timers) return error.TooManyTimers;
        const chain = try self.prepareChain(spec.cause, spec.cause_id);
        var deadline_mono: u64 = undefined;
        if (spec.deadline_utc_ms <= now.utc_ms) {
            if (spec.skip_missed_after_restart) {
                self.stats.skipped_missed += 1;
                return .{ .skipped = {} };
            }
            // Explicit catch-up mode: due immediately on the monotonic clock.
            deadline_mono = now.mono_ms;
        } else {
            const delta = spec.deadline_utc_ms - now.utc_ms;
            deadline_mono = std.math.add(u64, now.mono_ms, delta) catch return error.InvalidDeadline;
        }
        const id = self.next_id;
        self.next_id +%= 1;
        self.timers.append(self.allocator, .{
            .id = id,
            .deadline_utc_ms = spec.deadline_utc_ms,
            .deadline_mono_ms = deadline_mono,
            .condition = spec.condition,
            .action = spec.action,
            .cause_chain = chain,
            .rule_id = spec.rule_id,
            .skip_missed_after_restart = spec.skip_missed_after_restart,
        }) catch return error.OutOfMemory;
        self.stats.scheduled += 1;
        return .{ .scheduled = id };
    }

    pub fn cancel(self: *TimerService, id: TimerId) bool {
        var index: usize = 0;
        while (index < self.timers.items.len) : (index += 1) {
            if (self.timers.items[index].id == id) {
                _ = self.timers.orderedRemove(index);
                self.stats.cancelled += 1;
                return true;
            }
        }
        return false;
    }

    pub fn cancelByRule(self: *TimerService, rule_id: u64) usize {
        var removed: usize = 0;
        var index: usize = 0;
        while (index < self.timers.items.len) {
            if (self.timers.items[index].rule_id) |timer_rule| {
                if (timer_rule == rule_id) {
                    _ = self.timers.orderedRemove(index);
                    removed += 1;
                    continue;
                }
            }
            index += 1;
        }
        self.stats.cancelled += removed;
        return removed;
    }

    pub fn nextDeadlineMonoMs(self: *const TimerService) ?u64 {
        var earliest: ?u64 = null;
        for (self.timers.items) |timer| {
            if (earliest == null or timer.deadline_mono_ms < earliest.?) {
                earliest = timer.deadline_mono_ms;
            }
        }
        return earliest;
    }

    pub fn poll(self: *TimerService, now: home.Clock) PollStats {
        var stats = PollStats{};
        var rounds: usize = 0;
        while (rounds < self.config.max_fires_per_poll) : (rounds += 1) {
            var earliest_index: ?usize = null;
            var earliest_deadline: u64 = std.math.maxInt(u64);
            var earliest_id: TimerId = std.math.maxInt(TimerId);
            for (self.timers.items, 0..) |timer, index| {
                if (timer.deadline_mono_ms > now.mono_ms) continue;
                if (earliest_index == null or
                    timer.deadline_mono_ms < earliest_deadline or
                    (timer.deadline_mono_ms == earliest_deadline and timer.id < earliest_id))
                {
                    earliest_index = index;
                    earliest_deadline = timer.deadline_mono_ms;
                    earliest_id = timer.id;
                }
            }
            const index = earliest_index orelse break;
            const timer = self.timers.orderedRemove(index);
            if (!timer.condition.check()) {
                self.stats.condition_cancelled += 1;
                stats.condition_cancelled += 1;
                continue;
            }
            timer.action.fire(timer.id, timer.cause_chain);
            self.stats.fired += 1;
            stats.fired += 1;
        }
        if (rounds >= self.config.max_fires_per_poll) {
            for (self.timers.items) |timer| {
                if (timer.deadline_mono_ms <= now.mono_ms) {
                    stats.limit_reached = true;
                    break;
                }
            }
        }
        return stats;
    }
};

pub const ReleaseOwnership = struct {
    pub const Entry = struct {
        rule_id: u64,
        owned: bool = true,
        timer_id: ?TimerId = null,
    };

    allocator: std.mem.Allocator,
    entries: std.AutoHashMapUnmanaged(u128, Entry) = .empty,

    pub fn init(allocator: std.mem.Allocator) ReleaseOwnership {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *ReleaseOwnership) void {
        self.entries.deinit(self.allocator);
    }

    fn key(target: home.PublicId) u128 {
        return @bitCast(target.bytes);
    }

    pub fn markRuleChanged(self: *ReleaseOwnership, target: home.PublicId, rule_id: u64) !void {
        try self.entries.put(self.allocator, key(target), .{
            .rule_id = rule_id,
            .owned = true,
            .timer_id = null,
        });
    }

    pub fn owns(self: *const ReleaseOwnership, target: home.PublicId, rule_id: u64) bool {
        const entry = self.entries.get(key(target)) orelse return false;
        return entry.owned and entry.rule_id == rule_id;
    }

    pub fn scheduleRelease(
        self: *ReleaseOwnership,
        service: *TimerService,
        now: home.Clock,
        target: home.PublicId,
        rule_id: u64,
        deadline_utc_ms: u64,
        action: TimerAction,
        condition: TimerCondition,
        cause: CauseChain,
        cause_id: ?u64,
    ) TimerError!TimerId {
        const entry = self.entries.getPtr(key(target)) orelse return error.NotOwned;
        if (!entry.owned or entry.rule_id != rule_id) return error.NotOwned;
        if (entry.timer_id) |old_id| {
            _ = service.cancel(old_id);
            entry.timer_id = null;
        }
        const timer_id = try service.schedule(now, .{
            .deadline_utc_ms = deadline_utc_ms,
            .condition = condition,
            .action = action,
            .cause = cause,
            .cause_id = cause_id,
            .rule_id = rule_id,
        });
        entry.timer_id = timer_id;
        return timer_id;
    }

    /// Fresh motion always cancels a pending release, even if illuminance has
    /// since crossed back above the rule threshold.
    pub fn onFreshMotion(self: *ReleaseOwnership, service: *TimerService, target: home.PublicId) bool {
        const entry = self.entries.getPtr(key(target)) orelse return false;
        if (entry.timer_id) |timer_id| {
            _ = service.cancel(timer_id);
            entry.timer_id = null;
        }
        entry.owned = false;
        return true;
    }

    /// A manual intervention cancels rule ownership and its pending release.
    pub fn onManualIntervention(self: *ReleaseOwnership, service: *TimerService, target: home.PublicId) bool {
        const removed = self.entries.fetchRemove(key(target)) orelse return false;
        if (removed.value.timer_id) |timer_id| {
            _ = service.cancel(timer_id);
        }
        return true;
    }

    pub fn onReleaseFired(self: *ReleaseOwnership, target: home.PublicId) void {
        if (self.entries.getPtr(key(target))) |entry| {
            entry.owned = false;
            entry.timer_id = null;
        }
    }
};

const testing = std.testing;

const ConditionFlag = struct {
    allow: bool = true,
    fn check(ctx: ?*anyopaque) bool {
        const self: *ConditionFlag = @ptrCast(@alignCast(ctx orelse return false));
        return self.allow;
    }
};

const ActionCounter = struct {
    count: usize = 0,
    last_id: TimerId = 0,
    fn fire(ctx: ?*anyopaque, id: TimerId, chain: CauseChain) void {
        _ = chain;
        const self: *ActionCounter = @ptrCast(@alignCast(ctx orelse return));
        self.count += 1;
        self.last_id = id;
    }
};

test "timers use UTC deadlines with monotonic waits, cancel cleanly and recheck conditions" {
    const allocator = testing.allocator;
    var service = TimerService.init(allocator, .{});
    defer service.deinit();

    const now = home.Clock{ .mono_ms = 1_000, .utc_ms = 10_000 };
    var counter = ActionCounter{};
    var condition = ConditionFlag{};
    const action = TimerAction{ .ptr = &counter, .fire_fn = ActionCounter.fire };
    const cond = TimerCondition{ .ptr = &condition, .check_fn = ConditionFlag.check };

    const id1 = try service.schedule(now, .{
        .deadline_utc_ms = now.utc_ms + 1_000,
        .condition = cond,
        .action = action,
    });
    try testing.expectEqual(@as(?u64, 2_000), service.nextDeadlineMonoMs());
    try testing.expectEqual(@as(usize, 0), service.poll(.{ .mono_ms = 1_999, .utc_ms = 99_999 }).fired);
    try testing.expectEqual(@as(usize, 1), service.poll(.{ .mono_ms = 2_000, .utc_ms = 99_999 }).fired);
    try testing.expectEqual(@as(usize, 1), counter.count);
    try testing.expectEqual(id1, counter.last_id);

    // Cancel prevents firing.
    const id2 = try service.schedule(now, .{
        .deadline_utc_ms = now.utc_ms + 500,
        .action = action,
    });
    try testing.expect(service.cancel(id2));
    try testing.expectEqual(@as(usize, 0), service.poll(.{ .mono_ms = 5_000, .utc_ms = 50_000 }).fired);
    try testing.expectEqual(@as(usize, 1), counter.count);

    // Condition is re-evaluated at fire time, not only at scheduling.
    condition.allow = false;
    _ = try service.schedule(now, .{
        .deadline_utc_ms = now.utc_ms + 100,
        .condition = cond,
        .action = action,
    });
    const result = service.poll(.{ .mono_ms = 2_000, .utc_ms = 50_000 });
    try testing.expectEqual(@as(usize, 0), result.fired);
    try testing.expectEqual(@as(usize, 1), result.condition_cancelled);
    try testing.expectEqual(@as(usize, 1), counter.count);
    try testing.expectEqual(@as(u64, 1), service.stats.condition_cancelled);

    // UTC jumps do not move a live monotonic wait.
    var now2 = home.Clock{ .mono_ms = 10, .utc_ms = 100 };
    const id3 = try service.schedule(now2, .{ .deadline_utc_ms = 200, .action = action });
    try testing.expect(id3 != 0);
    now2.utc_ms = 1_000_000;
    try testing.expectEqual(@as(usize, 0), service.poll(.{ .mono_ms = 109, .utc_ms = now2.utc_ms }).fired);
    try testing.expectEqual(@as(usize, 1), service.poll(.{ .mono_ms = 110, .utc_ms = now2.utc_ms }).fired);
}

test "restored timers skip missed physical actions by default" {
    const allocator = testing.allocator;
    var service = TimerService.init(allocator, .{});
    defer service.deinit();
    var counter = ActionCounter{};
    const action = TimerAction{ .ptr = &counter, .fire_fn = ActionCounter.fire };
    const now = home.Clock{ .mono_ms = 1_000, .utc_ms = 10_000 };

    const skipped = try service.restore(now, .{
        .deadline_utc_ms = 5_000,
        .action = action,
    });
    try testing.expect(switch (skipped) {
        .skipped => true,
        .scheduled => false,
    });
    try testing.expectEqual(@as(usize, 0), service.poll(.{ .mono_ms = 20_000, .utc_ms = 20_000 }).fired);
    try testing.expectEqual(@as(u64, 1), service.stats.skipped_missed);

    // Explicit opt-in to catch-up actions is available but not the default.
    const caught_up = try service.restore(now, .{
        .deadline_utc_ms = 5_000,
        .action = action,
        .skip_missed_after_restart = false,
    });
    try testing.expect(switch (caught_up) {
        .scheduled => true,
        .skipped => false,
    });
    try testing.expectEqual(@as(usize, 1), service.poll(now).fired);
    try testing.expectEqual(@as(usize, 1), counter.count);

    const future = try service.restore(now, .{
        .deadline_utc_ms = 15_000,
        .action = action,
    });
    try testing.expect(switch (future) {
        .scheduled => true,
        .skipped => false,
    });
    // Original now + 5000ms delta from UTC deadline.
    try testing.expectEqual(@as(usize, 0), service.poll(.{ .mono_ms = 1_000 + 4_999, .utc_ms = 14_999 }).fired);
    try testing.expectEqual(@as(usize, 1), service.poll(.{ .mono_ms = 1_000 + 5_000, .utc_ms = 15_000 }).fired);
}

test "timer budget and cause-chain loop protection bound scheduling" {
    const allocator = testing.allocator;
    var service = TimerService.init(allocator, .{ .max_timers = 2, .max_cause_depth = 3 });
    defer service.deinit();
    const now = home.Clock{ .mono_ms = 100, .utc_ms = 100 };
    const noop = TimerAction{};

    const id1 = try service.schedule(now, .{
        .deadline_utc_ms = now.utc_ms + 100,
        .action = noop,
        .cause_id = 1,
    });
    _ = try service.schedule(now, .{
        .deadline_utc_ms = now.utc_ms + 200,
        .action = noop,
        .cause_id = 2,
    });
    try testing.expectError(error.TooManyTimers, service.schedule(now, .{
        .deadline_utc_ms = now.utc_ms + 300,
        .action = noop,
    }));
    try testing.expect(service.cancel(id1));

    // Same cause repeated in the chain is a loop and is rejected.
    const chain: CauseChain = .{ .ids = .{ 1, 0, 0, 0, 0, 0, 0, 0 }, .len = 1 };
    try testing.expectError(error.LoopDetected, service.schedule(now, .{
        .deadline_utc_ms = now.utc_ms + 300,
        .action = noop,
        .cause = chain,
        .cause_id = 1,
    }));
    // Depth is bounded even with distinct cause IDs.
    var current = chain;
    current = try current.withCause(2, 3);
    current = try current.withCause(3, 3);
    try testing.expectError(error.LoopDetected, service.schedule(now, .{
        .deadline_utc_ms = now.utc_ms + 300,
        .action = noop,
        .cause = current,
        .cause_id = 4,
    }));

    var loop_service = TimerService.init(allocator, .{ .max_timers = 4, .max_cause_depth = 3 });
    defer loop_service.deinit();
    var loop_ctx = struct {
        service: *TimerService,
        attempts: usize = 0,
        rejected: usize = 0,
        fn fire(ctx: ?*anyopaque, id: TimerId, fired_chain: CauseChain) void {
            _ = id;
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.attempts += 1;
            _ = self.service.schedule(.{ .mono_ms = 200, .utc_ms = 200 }, .{
                .deadline_utc_ms = 300,
                .action = .{ .ptr = self, .fire_fn = fire },
                .cause = fired_chain,
                .cause_id = 10,
            }) catch |err| {
                if (err == error.LoopDetected) self.rejected += 1;
            };
        }
    }{ .service = &loop_service };
    _ = try loop_service.schedule(now, .{
        .deadline_utc_ms = 200,
        .action = .{ .ptr = &loop_ctx, .fire_fn = @TypeOf(loop_ctx).fire },
        .cause_id = 10,
    });
    const fired = loop_service.poll(.{ .mono_ms = 200, .utc_ms = 200 });
    try testing.expectEqual(@as(usize, 1), fired.fired);
    try testing.expectEqual(@as(usize, 1), loop_ctx.attempts);
    try testing.expectEqual(@as(usize, 1), loop_ctx.rejected);
    try testing.expectEqual(@as(u64, 1), loop_service.stats.loop_rejected);
    try testing.expectEqual(@as(usize, 0), loop_service.timers.items.len);
}

test "release timers require rule ownership and are cancelled by fresh motion or manual intervention" {
    const allocator = testing.allocator;
    var service = TimerService.init(allocator, .{});
    defer service.deinit();
    var ownership = ReleaseOwnership.init(allocator);
    defer ownership.deinit();
    const now = home.Clock{ .mono_ms = 1_000, .utc_ms = 1_000 };
    const target = home.PublicId{ .bytes = @splat(1) };
    const rule_id: u64 = 42;
    var counter = ActionCounter{};
    const action = TimerAction{ .ptr = &counter, .fire_fn = ActionCounter.fire };

    // A release cannot start before the rule changed the lamp.
    try testing.expectError(error.NotOwned, ownership.scheduleRelease(
        &service,
        now,
        target,
        rule_id,
        now.utc_ms + 120_000,
        action,
        .{},
        .{},
        null,
    ));
    try testing.expectEqual(@as(usize, 0), service.timers.items.len);

    try ownership.markRuleChanged(target, rule_id);
    try testing.expect(ownership.owns(target, rule_id));
    _ = try ownership.scheduleRelease(
        &service,
        now,
        target,
        rule_id,
        now.utc_ms + 120_000,
        action,
        .{},
        .{},
        null,
    );
    // Fresh motion cancels even if another condition would allow the action.
    try testing.expect(ownership.onFreshMotion(&service, target));
    try testing.expect(!ownership.owns(target, rule_id));
    try testing.expectEqual(@as(usize, 0), service.poll(.{ .mono_ms = 10_000, .utc_ms = 10_000 }).fired);
    try testing.expectEqual(@as(usize, 0), counter.count);

    // A fresh change re-owns the lamp; manual intervention cancels ownership
    // and the pending timer.
    try ownership.markRuleChanged(target, rule_id);
    _ = try ownership.scheduleRelease(
        &service,
        now,
        target,
        rule_id,
        now.utc_ms + 120_000,
        action,
        .{},
        .{},
        null,
    );
    try testing.expect(ownership.onManualIntervention(&service, target));
    try testing.expect(!ownership.owns(target, rule_id));
    try testing.expectEqual(@as(usize, 0), service.poll(.{ .mono_ms = 10_000, .utc_ms = 10_000 }).fired);
    try testing.expectEqual(@as(usize, 0), counter.count);

    // Without cancellation the release fires after the rule changed the lamp.
    try ownership.markRuleChanged(target, rule_id);
    _ = try ownership.scheduleRelease(
        &service,
        now,
        target,
        rule_id,
        now.utc_ms + 120_000,
        action,
        .{},
        .{},
        null,
    );
    const fired = service.poll(.{ .mono_ms = 1_000 + 120_000, .utc_ms = 1_000 + 120_000 });
    try testing.expectEqual(@as(usize, 1), fired.fired);
    try testing.expectEqual(@as(usize, 1), counter.count);
    ownership.onReleaseFired(target);
    try testing.expect(!ownership.owns(target, rule_id));
}
