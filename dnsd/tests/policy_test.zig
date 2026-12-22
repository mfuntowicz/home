const std = @import("std");
const policy = @import("policy");

const testing = std.testing;
const Engine = policy.PolicyEngine;
const Scope = policy.Scope;
const DnsName = policy.DnsName;
const Operation = policy.Operation;
const OpResult = policy.OpResult;

fn name(text: []const u8) DnsName {
    return DnsName.initCanonical(text) catch unreachable;
}

fn boot(ms: u64) policy.Now {
    return .{ .boottime_ms = ms };
}

fn context(device_id: ?u32, vlan_id: ?u16, groups: []const u32) policy.QueryContext {
    return .{
        .device_id = device_id,
        .vlan_id = vlan_id,
        .group_ids = groups,
    };
}

fn evalOne(engine: *Engine, ctx: policy.QueryContext, qname: []const u8, now: policy.Now) policy.Decision {
    return engine.evaluate(ctx, name(qname), &.{}, now);
}

fn allowOp(op_id: u64, scope: Scope, subtree: bool, domain: []const u8, duration_ms: ?u64) Operation {
    return .{
        .op_id = op_id,
        .op = .{ .allow = .{
            .scope = scope,
            .subtree = subtree,
            .domain = domain,
            .duration_ms = duration_ms,
        } },
    };
}

fn denyOp(op_id: u64, scope: Scope, subtree: bool, domain: []const u8, duration_ms: ?u64) Operation {
    return .{
        .op_id = op_id,
        .op = .{ .deny = .{
            .scope = scope,
            .subtree = subtree,
            .domain = domain,
            .duration_ms = duration_ms,
        } },
    };
}

fn pauseOp(op_id: u64, scope: Scope, duration_ms: u64) Operation {
    return .{
        .op_id = op_id,
        .op = .{ .pause = .{ .scope = scope, .duration_ms = duration_ms } },
    };
}

fn resumeIdOp(op_id: u64, pause_id: u64) Operation {
    return .{
        .op_id = op_id,
        .op = .{ .@"resume" = .{ .pause_id = pause_id } },
    };
}

fn resumeScopeOp(op_id: u64, scope: Scope) Operation {
    return .{
        .op_id = op_id,
        .op = .{ .@"resume" = .{ .scope = scope } },
    };
}

fn removeRuleIdOp(op_id: u64, rule_id: u64) Operation {
    return .{
        .op_id = op_id,
        .op = .{ .remove = .{ .rule_id = rule_id } },
    };
}

fn removeExceptionIdOp(op_id: u64, exception_id: u64) Operation {
    return .{
        .op_id = op_id,
        .op = .{ .remove = .{ .exception_id = exception_id } },
    };
}

fn removeKeyOp(op_id: u64, scope: Scope, source: ?policy.RuleSource, subtree: bool, domain: []const u8) Operation {
    return .{
        .op_id = op_id,
        .op = .{ .remove = .{ .rule_key = .{
            .scope = scope,
            .source = source,
            .subtree = subtree,
            .domain = domain,
        } } },
    };
}

fn flushOp(op_id: u64) Operation {
    return .{ .op_id = op_id, .op = .flush };
}

fn refreshOp(op_id: u64) Operation {
    return .{ .op_id = op_id, .op = .refresh };
}

fn confirmOperation(engine: *Engine, operation: *Operation, now: policy.Now) !OpResult {
    const pending = try engine.apply(operation.*, now);
    try testing.expectEqual(policy.OpStatus.needs_confirmation, pending.status);
    try testing.expect(pending.confirmation != null);
    operation.confirm_token = pending.confirmation.?.token;
    return try engine.apply(operation.*, now);
}

fn expectFlush(result: OpResult, expected_epoch: u64) !void {
    switch (result.effect) {
        .flush => |epoch| try testing.expectEqual(expected_epoch, epoch),
        else => return error.ExpectedFlushEffect,
    }
}

fn expectRefresh(result: OpResult, expected_epoch: u64) !void {
    switch (result.effect) {
        .refresh => |epoch| try testing.expectEqual(expected_epoch, epoch),
        else => return error.ExpectedRefreshEffect,
    }
}

fn expectNoEffect(result: OpResult) !void {
    switch (result.effect) {
        .none => {},
        else => return error.UnexpectedEffect,
    }
}

// ---------------------------------------------------------------------------
// P01: names, precedence, matching, exceptions, aliases and conflicts

test "P01 canonical names reject malformed labels and enforce wire bounds" {
    const folded = try DnsName.initCanonical("Tv.IOT.Home.Arpa.");
    try testing.expectEqualStrings("tv.iot.home.arpa.", folded.slice());
    const dotted = try DnsName.initCanonical("Example.COM");
    try testing.expectEqualStrings("example.com.", dotted.slice());

    try testing.expectError(error.EmptyName, DnsName.initCanonical(""));
    try testing.expectError(error.EmptyName, DnsName.initCanonical("."));
    try testing.expectError(error.LeadingDot, DnsName.initCanonical(".example.com"));
    try testing.expectError(error.EmptyLabel, DnsName.initCanonical("a..example.com"));
    try testing.expectError(error.InvalidCharacter, DnsName.initCanonical("*.example.com"));
    try testing.expectError(error.InvalidCharacter, DnsName.initCanonical("bad name.example.com"));
    try testing.expectError(error.InvalidCharacter, DnsName.initCanonical("foo/bar.example.com"));
    try testing.expectError(error.InvalidCharacter, DnsName.initCanonical("ex\xc3\xa4mple.com"));

    var label63: [67]u8 = undefined;
    @memset(label63[0..63], 'a');
    @memcpy(label63[63..], ".com");
    const valid63 = try DnsName.initCanonical(label63[0..]);
    try testing.expectEqual(@as(usize, 68), valid63.slice().len);

    var label64: [68]u8 = undefined;
    @memset(label64[0..64], 'a');
    @memcpy(label64[64..], ".com");
    try testing.expectError(error.LabelTooLong, DnsName.initCanonical(label64[0..]));

    // 127 one-character labels: presentation length 254, wire length 255.
    var max_name: [254]u8 = undefined;
    var i: usize = 0;
    while (i < 127) : (i += 1) {
        max_name[2 * i] = 'a';
        max_name[2 * i + 1] = '.';
    }
    const valid_max = try DnsName.initCanonical(max_name[0..]);
    try testing.expectEqual(@as(usize, 254), valid_max.slice().len);

    // Four 63-octet labels exceed the 255-octet wire name even though every
    // individual label is legal.
    var too_long: [256]u8 = undefined;
    var offset: usize = 0;
    var label: usize = 0;
    while (label < 4) : (label += 1) {
        @memset(too_long[offset .. offset + 63], 'a');
        offset += 63;
        too_long[offset] = '.';
        offset += 1;
    }
    try testing.expectEqual(@as(usize, 256), offset);
    try testing.expectError(error.NameTooLong, DnsName.initCanonical(too_long[0..]));
}

test "P01 exact and subtree matching use whole-label boundaries" {
    const subtree_specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "example.com.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "home.arpa.", .action = .deny },
    };
    var subtree_engine = try Engine.initWithConfig(testing.allocator, .{}, subtree_specs[0..]);
    defer subtree_engine.deinit();
    const ctx = context(null, null, &.{});

    try testing.expectEqual(policy.DecisionAction.block, evalOne(&subtree_engine, ctx, "example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&subtree_engine, ctx, "a.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&subtree_engine, ctx, "deep.a.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&subtree_engine, ctx, "notexample.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&subtree_engine, ctx, "myexample.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&subtree_engine, ctx, "example.com.evil.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&subtree_engine, ctx, "com.", boot(0)).action);

    try testing.expectEqual(policy.DecisionAction.block, evalOne(&subtree_engine, ctx, "home.arpa.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&subtree_engine, ctx, "tv.iot.home.arpa.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&subtree_engine, ctx, "myhome.arpa.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&subtree_engine, ctx, "home.arpa.evil.", boot(0)).action);

    const exact_specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = false, .domain = "exact.example.com.", .action = .deny },
    };
    var exact_engine = try Engine.initWithConfig(testing.allocator, .{}, exact_specs[0..]);
    defer exact_engine.deinit();
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&exact_engine, ctx, "exact.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&exact_engine, ctx, "sub.exact.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&exact_engine, ctx, "notexact.example.com.", boot(0)).action);
}

test "P01 precedence walks device group vlan global manual then subscription" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "tier.example.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = true, .domain = "tier.example.", .action = .allow },
        .{ .scope = Scope.vlan(10), .source = .vlan, .subtree = true, .domain = "tier.example.", .action = .deny },
        .{ .scope = Scope.group(5), .source = .group, .subtree = true, .domain = "tier.example.", .action = .allow },
        .{ .scope = Scope.device(7), .source = .device, .subtree = true, .domain = "tier.example.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const ctx = context(7, 10, &[_]u32{5});

    var decision = evalOne(&engine, ctx, "tier.example.", boot(0));
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(policy.RuleSource.device, decision.source.?);

    var result = try engine.apply(removeKeyOp(1, Scope.device(7), .device, true, "tier.example."), boot(0));
    try testing.expect(result.changed);
    decision = evalOne(&engine, ctx, "tier.example.", boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.RuleSource.group, decision.source.?);

    result = try engine.apply(removeKeyOp(2, Scope.group(5), .group, true, "tier.example."), boot(0));
    try testing.expect(result.changed);
    decision = evalOne(&engine, ctx, "tier.example.", boot(0));
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(policy.RuleSource.vlan, decision.source.?);

    result = try engine.apply(removeKeyOp(3, Scope.vlan(10), .vlan, true, "tier.example."), boot(0));
    try testing.expect(result.changed);
    decision = evalOne(&engine, ctx, "tier.example.", boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.RuleSource.global_manual, decision.source.?);

    result = try engine.apply(removeKeyOp(4, Scope.globalScope(), .global_manual, true, "tier.example."), boot(0));
    try testing.expect(result.changed);
    decision = evalOne(&engine, ctx, "tier.example.", boot(0));
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(policy.RuleSource.subscription, decision.source.?);

    result = try engine.apply(removeKeyOp(5, Scope.globalScope(), .subscription, true, "tier.example."), boot(0));
    try testing.expect(result.changed);
    decision = evalOne(&engine, ctx, "tier.example.", boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.Reason.default_allow, decision.reason);
}

test "P01 source tier outranks more specific lower-tier matches" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = true, .domain = "example.com.", .action = .allow },
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = false, .domain = "specific.example.com.", .action = .deny },
        .{ .scope = Scope.group(5), .source = .group, .subtree = false, .domain = "specific.example.com.", .action = .deny },
        .{ .scope = Scope.device(7), .source = .device, .subtree = true, .domain = "example.com.", .action = .allow },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();

    // Global manual subtree allow outranks the more specific subscription deny.
    var decision = evalOne(&engine, context(9, 10, &.{}), "specific.example.com.", boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.RuleSource.global_manual, decision.source.?);

    // Group exact deny outranks global manual; device subtree allow outranks group.
    decision = evalOne(&engine, context(8, 10, &[_]u32{5}), "specific.example.com.", boot(0));
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(policy.RuleSource.group, decision.source.?);
    decision = evalOne(&engine, context(7, 10, &[_]u32{5}), "specific.example.com.", boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.RuleSource.device, decision.source.?);
}

test "P01 specificity picks most specific whole label then exact over subtree" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = true, .domain = "example.com.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = true, .domain = "safe.example.com.", .action = .allow },
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = false, .domain = "safe.example.com.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = true, .domain = "mixed.example.com.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = false, .domain = "mixed.example.com.", .action = .allow },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const ctx = context(null, null, &.{});

    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "other.example.com.", boot(0)).action);
    // safe.example.com subtree allow is more specific than example.com deny.
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, ctx, "deep.safe.example.com.", boot(0)).action);
    // At the same name, exact deny beats subtree allow.
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "safe.example.com.", boot(0)).action);
    // At the same name, exact allow beats subtree deny; descendants still deny.
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, ctx, "mixed.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "sub.mixed.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, ctx, "notexample.com.", boot(0)).action);
}

test "P01 duplicate identical rule and exception keys are rejected" {
    const duplicate = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = false, .domain = "dup.example.com.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = false, .domain = "dup.example.com.", .action = .deny },
    };
    try testing.expectError(error.DuplicateRule, Engine.initWithConfig(testing.allocator, .{}, duplicate[0..]));

    const contradictory = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = false, .domain = "dup.example.com.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = false, .domain = "dup.example.com.", .action = .allow },
    };
    try testing.expectError(error.DuplicateRule, Engine.initWithConfig(testing.allocator, .{}, contradictory[0..]));

    const existing = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .global_manual, .subtree = false, .domain = "dup.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, existing[0..]);
    defer engine.deinit();

    var op = allowOp(1, Scope.globalScope(), false, "dup.example.com.", null);
    const conflict = try confirmOperation(&engine, &op, boot(0));
    try testing.expectEqual(policy.OpStatus.conflict, conflict.status);
    try testing.expectEqual(policy.RejectReason.duplicate_rule, conflict.reason.?);
    try testing.expectEqual(@as(u64, 0), engine.currentRevision());
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(null, null, &.{}), "dup.example.com.", boot(0)).action);

    var timed_engine = try Engine.init(testing.allocator, .{});
    defer timed_engine.deinit();
    const first = try timed_engine.apply(allowOp(10, Scope.device(7), false, "dup.example.com.", 300_000), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, first.status);
    const duplicate_exception = try timed_engine.apply(allowOp(11, Scope.device(7), false, "dup.example.com.", 300_000), boot(0));
    try testing.expectEqual(policy.OpStatus.conflict, duplicate_exception.status);
    try testing.expectEqual(policy.RejectReason.duplicate_exception, duplicate_exception.reason.?);
}

test "P01 equal conflicting group matches resolve deny independent of order" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.group(1), .source = .group, .subtree = true, .domain = "group.example.com.", .action = .allow },
        .{ .scope = Scope.group(2), .source = .group, .subtree = true, .domain = "group.example.com.", .action = .deny },
        .{ .scope = Scope.device(7), .source = .device, .subtree = false, .domain = "group.example.com.", .action = .allow },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();

    var decision = evalOne(&engine, context(8, 10, &[_]u32{ 1, 2 }), "group.example.com.", boot(0));
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(policy.RuleSource.group, decision.source.?);
    try testing.expectEqual(@as(u32, 2), decision.scope.?.id);

    // Device tier wins over the equal conflicting group matches.
    decision = evalOne(&engine, context(7, 10, &[_]u32{ 1, 2 }), "group.example.com.", boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.RuleSource.device, decision.source.?);

    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(8, 10, &[_]u32{1}), "group.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(8, 10, &[_]u32{2}), "group.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(8, 10, &.{}), "group.example.com.", boot(0)).action);

    const reversed = [_]policy.RuleSpec{
        .{ .scope = Scope.group(2), .source = .group, .subtree = true, .domain = "group.example.com.", .action = .deny },
        .{ .scope = Scope.group(1), .source = .group, .subtree = true, .domain = "group.example.com.", .action = .allow },
    };
    var reversed_engine = try Engine.initWithConfig(testing.allocator, .{}, reversed[0..]);
    defer reversed_engine.deinit();
    decision = evalOne(&reversed_engine, context(8, 10, &[_]u32{ 1, 2 }), "group.example.com.", boot(0));
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(@as(u32, 2), decision.scope.?.id);
}

test "P01 temporary exceptions are exact scoped and expire on boottime" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "blocked.example.", .action = .deny },
        .{ .scope = Scope.device(7), .source = .device, .subtree = false, .domain = "exact.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const device7 = context(7, 10, &.{});
    const device8 = context(8, 10, &.{});

    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device7, "blocked.example.", boot(1_000)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device7, "exact.example.com.", boot(1_000)).action);

    const allow_blocked = try engine.apply(allowOp(1, Scope.device(7), false, "blocked.example.", 300_000), boot(1_000));
    try testing.expectEqual(policy.OpStatus.applied, allow_blocked.status);
    try testing.expectEqual(@as(u64, 301_000), allow_blocked.exception_deadline_ms.?);
    const allow_exact = try engine.apply(allowOp(2, Scope.device(7), false, "exact.example.com.", 300_000), boot(1_000));
    try testing.expectEqual(policy.OpStatus.applied, allow_exact.status);

    var decision = evalOne(&engine, device7, "blocked.example.", boot(1_000));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.Reason.exception, decision.reason);
    try testing.expectEqual(allow_blocked.exception_id.?, decision.exception_id.?);
    // Exact exceptions do not leak to subdomains or other devices.
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device7, "sub.blocked.example.", boot(1_000)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device8, "blocked.example.", boot(1_000)).action);

    // An explicit exception overrides a persistent rule with the same key.
    decision = evalOne(&engine, device7, "exact.example.com.", boot(1_000));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.Reason.exception, decision.reason);
    try testing.expectEqual(allow_exact.exception_id.?, decision.exception_id.?);

    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, device7, "blocked.example.", boot(300_999)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, device7, "exact.example.com.", boot(300_999)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device7, "blocked.example.", boot(301_000)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device7, "exact.example.com.", boot(301_000)).action);
}

test "P01 visibility denial wins over pause and explicit exception" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "blocked.example.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();

    _ = try engine.apply(allowOp(1, Scope.device(7), false, "blocked.example.", 300_000), boot(0));
    const paused = try engine.apply(pauseOp(2, Scope.device(7), 120_000), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, paused.status);

    const allowed = evalOne(&engine, context(7, 10, &.{}), "blocked.example.", boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, allowed.action);
    try testing.expectEqual(policy.Reason.paused, allowed.reason);

    var denied_context = context(7, 10, &.{});
    denied_context.access = .denied;
    const denied = evalOne(&engine, denied_context, "blocked.example.", boot(0));
    try testing.expectEqual(policy.DecisionAction.deny, denied.action);
    try testing.expectEqual(policy.Reason.access_denied, denied.reason);

    // Device-scoped pause/exception never changes another device's filtering.
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(8, 10, &.{}), "blocked.example.", boot(0)).action);
}

test "P01 alias chains block on any blocked alias and fail closed on overflow" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "tracker.example.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const ctx = context(7, 10, &.{});

    const blocked_aliases = [_]DnsName{name("tracker.example.")};
    var decision = engine.evaluate(ctx, name("www.example.com."), blocked_aliases[0..], boot(0));
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    const matched = decision.matched_name.?;
    try testing.expectEqualStrings("tracker.example.", matched.slice());

    const allowed_aliases = [_]DnsName{name("cdn.example.com.")};
    decision = engine.evaluate(ctx, name("www.example.com."), allowed_aliases[0..], boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.Reason.default_allow, decision.reason);

    const mixed_aliases = [_]DnsName{ name("cdn.example.com."), name("tracker.example.") };
    try testing.expectEqual(policy.DecisionAction.block, engine.evaluate(ctx, name("www.example.com."), mixed_aliases[0..], boot(0)).action);
    const cycle_aliases = [_]DnsName{ name("www.example.com."), name("www.example.com.") };
    try testing.expectEqual(policy.DecisionAction.allow, engine.evaluate(ctx, name("www.example.com."), cycle_aliases[0..], boot(0)).action);

    // An allow exception on the original name never whitelists a blocked alias.
    _ = try engine.apply(allowOp(1, Scope.device(7), false, "www.example.com.", 300_000), boot(0));
    try testing.expectEqual(policy.DecisionAction.block, engine.evaluate(ctx, name("www.example.com."), blocked_aliases[0..], boot(0)).action);

    var limited = try Engine.initWithConfig(testing.allocator, .{ .max_aliases = 4 }, specs[0..]);
    defer limited.deinit();
    const three = [_]DnsName{ name("a.example."), name("b.example."), name("c.example.") };
    try testing.expectEqual(policy.DecisionAction.allow, limited.evaluate(ctx, name("www.example.com."), three[0..], boot(0)).action);
    const four = [_]DnsName{ name("a.example."), name("b.example."), name("c.example."), name("d.example.") };
    decision = limited.evaluate(ctx, name("www.example.com."), four[0..], boot(0));
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(policy.Reason.alias_limit, decision.reason);
}

test "P01 warm snapshots stay immutable while late responses use new policy" {
    var engine = try Engine.init(testing.allocator, .{});
    defer engine.deinit();
    const ctx = context(7, 10, &.{});

    var before = engine.acquire();
    defer before.release();
    try testing.expectEqual(policy.DecisionAction.allow, before.evaluate(ctx, name("late.example.com."), &.{}, boot(0)).action);

    const denied = try engine.apply(denyOp(1, Scope.device(7), false, "late.example.com.", 300_000), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, denied.status);
    try testing.expectEqual(@as(u64, 1), denied.revision);

    // Fresh evaluation (cache hit or late response path) sees the deny.
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "late.example.com.", boot(0)).action);
    // A reader that retained the old snapshot still sees a coherent old view.
    try testing.expectEqual(policy.DecisionAction.allow, before.evaluate(ctx, name("late.example.com."), &.{}, boot(0)).action);
    try testing.expectEqual(@as(u64, 0), before.revision());

    var after = engine.acquire();
    defer after.release();
    try testing.expectEqual(policy.DecisionAction.block, after.evaluate(ctx, name("late.example.com."), &.{}, boot(0)).action);

    const removed = try engine.apply(removeExceptionIdOp(2, denied.exception_id.?), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, removed.status);
    try testing.expect(removed.changed);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, ctx, "late.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, after.evaluate(ctx, name("late.example.com."), &.{}, boot(0)).action);
}

// ---------------------------------------------------------------------------
// P02: pause deadlines, suspend, duplicates, cancellation, restart and overlap

test "P02 120 second pause checks 0 119999 and 120000 milliseconds" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "paused.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const start: u64 = 1_000_000;

    const applied = try engine.apply(pauseOp(1, Scope.device(7), 120_000), boot(start));
    try testing.expectEqual(policy.OpStatus.applied, applied.status);
    try testing.expectEqual(start + 120_000, applied.pause_deadline_ms.?);

    const ctx = context(7, 10, &.{});
    var decision = evalOne(&engine, ctx, "paused.example.com.", boot(start));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.Reason.paused, decision.reason);
    try testing.expectEqual(applied.pause_id.?, decision.pause_id.?);

    decision = evalOne(&engine, ctx, "paused.example.com.", boot(start + 119_999));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(policy.Reason.paused, decision.reason);

    // Expiry is now >= deadline, so exactly 120000 ms restores filtering.
    decision = evalOne(&engine, ctx, "paused.example.com.", boot(start + 120_000));
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(policy.Reason.rule, decision.reason);

    // The pause is scoped to device 7 only.
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(8, 10, &.{}), "paused.example.com.", boot(start)).action);
}

test "P02 suspend across expiry and wall clock changes cannot alter pause" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "suspend.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const applied = try engine.apply(pauseOp(1, Scope.device(7), 120_000), boot(1_000));
    const ctx = context(7, 10, &.{});

    const forward_wall = policy.Now{ .boottime_ms = 5_000, .wall_unix_ms = 9_999_999_999_999 };
    var decision = evalOne(&engine, ctx, "suspend.example.com.", forward_wall);
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(applied.pause_id.?, decision.pause_id.?);

    const backward_wall = policy.Now{ .boottime_ms = 5_000, .wall_unix_ms = -9_999_999_999_999 };
    decision = evalOne(&engine, ctx, "suspend.example.com.", backward_wall);
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(applied.pause_deadline_ms.?, decision.pause_deadline_ms.?);

    // Suspend advances boottime far beyond the deadline while wall time barely
    // moves; the pause must already be expired on the next query.
    const resumed_from_suspend = policy.Now{ .boottime_ms = 601_000, .wall_unix_ms = 1 };
    decision = evalOne(&engine, ctx, "suspend.example.com.", resumed_from_suspend);
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(policy.Reason.rule, decision.reason);
}

test "P02 duplicate pause delivery never resets deadline and conflicting ID fails" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "duplicate.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const ctx = context(7, 10, &.{});

    const operation = pauseOp(10, Scope.device(7), 120_000);
    const first = try engine.apply(operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, first.status);
    try testing.expectEqual(@as(u64, 120_000), first.pause_deadline_ms.?);

    const conflict = try engine.apply(pauseOp(10, Scope.device(7), 121_000), boot(1_000));
    try testing.expectEqual(policy.OpStatus.conflict, conflict.status);
    try testing.expectEqual(policy.RejectReason.operation_conflict, conflict.reason.?);

    const duplicate = try engine.apply(operation, boot(119_999));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate.status);
    try testing.expectEqual(policy.OpStatus.applied, duplicate.original_status.?);
    try testing.expect(!duplicate.changed);
    try testing.expectEqual(first.pause_id.?, duplicate.pause_id.?);
    try testing.expectEqual(@as(u64, 120_000), duplicate.pause_deadline_ms.?);
    try testing.expectEqual(first.revision, duplicate.revision);

    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, ctx, "duplicate.example.com.", boot(119_999)).action);
    // The redelivery did not extend the original deadline.
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "duplicate.example.com.", boot(120_000)).action);
}

test "P02 cancellation by id and scope is idempotent" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "cancel.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();

    const device_pause = try engine.apply(pauseOp(1, Scope.device(7), 120_000), boot(0));
    const vlan_pause = try engine.apply(pauseOp(2, Scope.vlan(10), 240_000), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, device_pause.status);
    try testing.expectEqual(policy.OpStatus.applied, vlan_pause.status);

    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(7, 10, &.{}), "cancel.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(8, 10, &.{}), "cancel.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(9, 20, &.{}), "cancel.example.com.", boot(0)).action);

    const cancel_device = resumeIdOp(3, device_pause.pause_id.?);
    const removed = try engine.apply(cancel_device, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, removed.status);
    try testing.expect(removed.changed);
    try testing.expectEqual(@as(usize, 1), removed.removed);
    // VLAN pause still covers both devices on VLAN 10.
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(7, 10, &.{}), "cancel.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(8, 10, &.{}), "cancel.example.com.", boot(0)).action);

    const duplicate = try engine.apply(cancel_device, boot(0));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate.status);
    try testing.expect(!duplicate.changed);
    try testing.expectEqual(removed.revision, duplicate.revision);

    const already_gone = try engine.apply(resumeIdOp(4, device_pause.pause_id.?), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, already_gone.status);
    try testing.expect(!already_gone.changed);
    try testing.expectEqual(@as(usize, 0), already_gone.removed);
    try testing.expectEqual(removed.revision, already_gone.revision);

    const removed_vlan = try engine.apply(resumeScopeOp(5, Scope.vlan(10)), boot(0));
    try testing.expect(removed_vlan.changed);
    try testing.expectEqual(@as(usize, 1), removed_vlan.removed);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(7, 10, &.{}), "cancel.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(8, 10, &.{}), "cancel.example.com.", boot(0)).action);

    const no_vlan_pause = try engine.apply(resumeScopeOp(6, Scope.vlan(10)), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, no_vlan_pause.status);
    try testing.expect(!no_vlan_pause.changed);
    const invalid = try engine.apply(.{ .op_id = 7, .op = .{ .@"resume" = .{} } }, boot(0));
    try testing.expectEqual(policy.OpStatus.rejected, invalid.status);
    try testing.expectEqual(policy.RejectReason.invalid_request, invalid.reason.?);
}

test "P02 overlapping scopes expire independently and retain narrower pause" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "overlap.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();

    var global_operation = pauseOp(1, Scope.globalScope(), 120_000);
    const global_pause = try confirmOperation(&engine, &global_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, global_pause.status);
    const device_pause = try engine.apply(pauseOp(2, Scope.device(7), 240_000), boot(0));
    const vlan_pause = try engine.apply(pauseOp(3, Scope.vlan(10), 180_000), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, device_pause.status);
    try testing.expectEqual(policy.OpStatus.applied, vlan_pause.status);

    const device7 = context(7, 10, &.{});
    const device8 = context(8, 10, &.{});
    const device9 = context(9, 20, &.{});

    var decision = evalOne(&engine, device7, "overlap.example.com.", boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, decision.action);
    try testing.expectEqual(device_pause.pause_id.?, decision.pause_id.?);
    decision = evalOne(&engine, device8, "overlap.example.com.", boot(0));
    try testing.expectEqual(vlan_pause.pause_id.?, decision.pause_id.?);
    decision = evalOne(&engine, device9, "overlap.example.com.", boot(0));
    try testing.expectEqual(global_pause.pause_id.?, decision.pause_id.?);

    // At global expiry, device and VLAN pauses still apply in their scopes.
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, device7, "overlap.example.com.", boot(120_000)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, device8, "overlap.example.com.", boot(120_000)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device9, "overlap.example.com.", boot(120_000)).action);

    // At VLAN expiry only the longer device pause remains.
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, device7, "overlap.example.com.", boot(180_000)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device8, "overlap.example.com.", boot(180_000)).action);

    const removed = try engine.apply(resumeIdOp(4, device_pause.pause_id.?), boot(180_000));
    try testing.expect(removed.changed);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device7, "overlap.example.com.", boot(180_000)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, device7, "overlap.example.com.", boot(240_000)).action);
}

test "P02 group vlan and global pauses match only their scopes" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "scopes.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();

    _ = try engine.apply(pauseOp(1, Scope.group(5), 120_000), boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(7, 10, &[_]u32{5}), "scopes.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(8, 10, &[_]u32{6}), "scopes.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(8, 10, &.{}), "scopes.example.com.", boot(0)).action);

    _ = try engine.apply(pauseOp(2, Scope.vlan(10), 120_000), boot(0));
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(8, 10, &[_]u32{6}), "scopes.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(9, 20, &[_]u32{6}), "scopes.example.com.", boot(0)).action);

    var global_operation = pauseOp(3, Scope.globalScope(), 120_000);
    const global_pause = try confirmOperation(&engine, &global_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, global_pause.status);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(9, 20, &[_]u32{6}), "scopes.example.com.", boot(0)).action);

    var denied_context = context(9, 20, &[_]u32{6});
    denied_context.access = .denied;
    const denied = evalOne(&engine, denied_context, "scopes.example.com.", boot(0));
    try testing.expectEqual(policy.DecisionAction.deny, denied.action);
    try testing.expectEqual(policy.Reason.access_denied, denied.reason);
}

test "P02 restart clears temporary state preserves rules and held snapshots" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = false, .domain = "blocked.example.com.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = false, .domain = "exception.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const ctx = context(7, 10, &.{});

    const exception_operation = allowOp(10, Scope.device(7), false, "exception.example.com.", 300_000);
    const exception_result = try engine.apply(exception_operation, boot(0));
    const pause_operation = pauseOp(11, Scope.device(7), 120_000);
    const pause_result = try engine.apply(pause_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, exception_result.status);
    try testing.expectEqual(policy.OpStatus.applied, pause_result.status);

    var persistent_operation = denyOp(13, Scope.device(7), false, "persistent.example.com.", null);
    const persistent_result = try confirmOperation(&engine, &persistent_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, persistent_result.status);
    // The active pause masks the new persistent deny until restart clears it.
    try testing.expectEqual(policy.Reason.paused, evalOne(&engine, ctx, "persistent.example.com.", boot(0)).reason);

    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, ctx, "exception.example.com.", boot(0)).action);
    try testing.expectEqual(policy.Reason.paused, evalOne(&engine, ctx, "blocked.example.com.", boot(0)).reason);

    var before = engine.acquire();
    defer before.release();

    var pending_global = pauseOp(12, Scope.globalScope(), 120_000);
    const pending = try engine.apply(pending_global, boot(0));
    try testing.expectEqual(policy.OpStatus.needs_confirmation, pending.status);
    const pending_token = pending.confirmation.?.token;

    const old_revision = engine.currentRevision();
    try engine.restart();
    const restarted_revision = engine.currentRevision();
    try testing.expect(restarted_revision > old_revision);

    // Restart restores filtering and clears both temporary exception and pause.
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "exception.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "blocked.example.com.", boot(0)).action);
    // Persistent subscription rules and an operation-created persistent manual
    // rule are still the blockers after restart.
    try testing.expectEqual(policy.RuleSource.subscription, evalOne(&engine, ctx, "blocked.example.com.", boot(0)).source.?);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "persistent.example.com.", boot(0)).action);
    try testing.expectEqual(policy.RuleSource.device, evalOne(&engine, ctx, "persistent.example.com.", boot(0)).source.?);

    // The retained pre-restart snapshot remains coherent for its reader.
    try testing.expectEqual(policy.DecisionAction.allow, before.evaluate(ctx, name("exception.example.com."), &.{}, boot(0)).action);
    try testing.expectEqual(policy.Reason.paused, before.evaluate(ctx, name("blocked.example.com."), &.{}, boot(0)).reason);
    try testing.expectEqual(old_revision, before.revision());

    // Pending confirmation cannot cross restart.
    pending_global.confirm_token = pending_token;
    const late_confirmation = try engine.apply(pending_global, boot(0));
    try testing.expectEqual(policy.OpStatus.rejected, late_confirmation.status);
    try testing.expectEqual(policy.RejectReason.confirmation_invalid, late_confirmation.reason.?);

    // Redelivery after restart returns the original result and does not
    // recreate the cleared temporary state.
    const duplicate_pause = try engine.apply(pause_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate_pause.status);
    const duplicate_exception = try engine.apply(exception_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate_exception.status);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "blocked.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "exception.example.com.", boot(0)).action);
    try testing.expectEqual(restarted_revision, engine.currentRevision());
}

test "P02 expired command and confirmation never extend an existing pause" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = true, .domain = "expire.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const ctx = context(7, 10, &.{});

    const original_operation = pauseOp(1, Scope.device(7), 120_000);
    const original = try engine.apply(original_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, original.status);
    try testing.expectEqual(@as(u64, 120_000), original.pause_deadline_ms.?);

    // A global pause command awaiting confirmation expires at its boottime
    // confirmation deadline instead of becoming a second pause.
    var late_global = pauseOp(2, Scope.globalScope(), 300_000);
    const pending = try engine.apply(late_global, boot(0));
    try testing.expectEqual(policy.OpStatus.needs_confirmation, pending.status);
    try testing.expectEqual(@as(u64, 30_000), pending.confirmation.?.expires_at_ms);
    late_global.confirm_token = pending.confirmation.?.token;
    const expired = try engine.apply(late_global, boot(30_000));
    try testing.expectEqual(policy.OpStatus.expired, expired.status);
    try testing.expectEqual(original.revision, expired.revision);

    // An envelope whose boottime command deadline has passed is rejected with
    // no effect even though another pause is active.
    var expired_envelope = pauseOp(3, Scope.device(7), 300_000);
    expired_envelope.deadline_ms = 500;
    const expired_command = try engine.apply(expired_envelope, boot(500));
    try testing.expectEqual(policy.OpStatus.expired, expired_command.status);

    // Duplicate delivery after expiry still cannot recreate or extend a pause.
    const duplicate = try engine.apply(original_operation, boot(120_000));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate.status);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "expire.example.com.", boot(120_000)).action);
    try testing.expectEqual(original.revision, engine.currentRevision());
}

test "P02 confirmation binds token action scope revision and expiry" {
    var engine = try Engine.init(testing.allocator, .{});
    defer engine.deinit();

    var operation = pauseOp(1, Scope.globalScope(), 120_000);
    operation.expected_revision = 5;
    const stale = try engine.apply(operation, boot(0));
    try testing.expectEqual(policy.OpStatus.stale_revision, stale.status);

    operation.expected_revision = 0;
    const pending = try engine.apply(operation, boot(0));
    try testing.expectEqual(policy.OpStatus.needs_confirmation, pending.status);
    try testing.expectEqual(@as(u64, 0), pending.confirmation.?.base_revision);
    try testing.expectEqual(@as(u64, 30_000), pending.confirmation.?.expires_at_ms);
    const token = pending.confirmation.?.token;
    try testing.expect(token != 0);

    // Repeating the same unconfirmed operation returns the same pending token.
    const repeated = try engine.apply(operation, boot(1_000));
    try testing.expectEqual(policy.OpStatus.needs_confirmation, repeated.status);
    try testing.expectEqual(token, repeated.confirmation.?.token);
    try testing.expectEqual(pending.confirmation.?.expires_at_ms, repeated.confirmation.?.expires_at_ms);

    // Any intervening committed operation invalidates the confirmation revision.
    _ = try engine.apply(allowOp(2, Scope.device(7), false, "revision.example.com.", 300_000), boot(1_000));
    operation.confirm_token = token;
    const stale_confirmation = try engine.apply(operation, boot(1_000));
    try testing.expectEqual(policy.OpStatus.stale_revision, stale_confirmation.status);
    try testing.expectEqual(@as(u64, 1), engine.currentRevision());

    // A wrong token does not consume the valid pending confirmation.
    var second = pauseOp(3, Scope.globalScope(), 120_000);
    const second_pending = try engine.apply(second, boot(1_000));
    try testing.expectEqual(policy.OpStatus.needs_confirmation, second_pending.status);
    second.confirm_token = second_pending.confirmation.?.token +% 1;
    const wrong_token = try engine.apply(second, boot(1_000));
    try testing.expectEqual(policy.OpStatus.rejected, wrong_token.status);
    try testing.expectEqual(policy.RejectReason.confirmation_invalid, wrong_token.reason.?);
    second.confirm_token = second_pending.confirmation.?.token;
    const confirmed = try engine.apply(second, boot(1_000));
    try testing.expectEqual(policy.OpStatus.applied, confirmed.status);
    try testing.expectEqual(@as(u64, 121_000), confirmed.pause_deadline_ms.?);

    const duplicate = try engine.apply(second, boot(1_000));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate.status);
    try testing.expectEqual(confirmed.revision, duplicate.revision);

    const invalid_id = try engine.apply(pauseOp(0, Scope.device(7), 120_000), boot(0));
    try testing.expectEqual(policy.OpStatus.rejected, invalid_id.status);
    try testing.expectEqual(policy.RejectReason.invalid_operation_id, invalid_id.reason.?);
}

test "P02 permanent subtree and broad scope rules require confirmation" {
    var engine = try Engine.init(testing.allocator, .{});
    defer engine.deinit();
    const ctx = context(7, 10, &.{});

    var persistent = denyOp(1, Scope.device(7), false, "persistent.example.com.", null);
    const persistent_result = try confirmOperation(&engine, &persistent, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, persistent_result.status);
    try testing.expect(persistent_result.rule_id != null);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "persistent.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(8, 10, &.{}), "persistent.example.com.", boot(0)).action);

    // Device-scoped exact timed exception is the narrow voice operation and
    // needs no confirmation hook; subtree and broad scope still require it.
    const narrow = try engine.apply(allowOp(2, Scope.device(7), false, "narrow.example.com.", 300_000), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, narrow.status);

    var subtree = allowOp(3, Scope.device(7), true, "subtree.example.com.", 300_000);
    const subtree_result = try confirmOperation(&engine, &subtree, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, subtree_result.status);
    try testing.expect(subtree_result.exception_id != null);

    var broad = allowOp(4, Scope.globalScope(), false, "broad.example.com.", 300_000);
    const broad_result = try confirmOperation(&engine, &broad, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, broad_result.status);
    try testing.expect(broad_result.exception_id != null);

    const removed = try engine.apply(removeRuleIdOp(5, persistent_result.rule_id.?), boot(0));
    try testing.expect(removed.changed);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, ctx, "persistent.example.com.", boot(0)).action);
}

test "P02 remove flush and refresh operations are idempotent" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = false, .domain = "remove.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{}, specs[0..]);
    defer engine.deinit();
    const ctx = context(null, null, &.{});
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "remove.example.com.", boot(0)).action);

    const flush_operation = flushOp(1);
    const flushed = try engine.apply(flush_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, flushed.status);
    try expectFlush(flushed, 1);
    try testing.expect(!flushed.changed);
    try testing.expectEqual(@as(u64, 0), flushed.revision);

    const duplicate_flush = try engine.apply(flush_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate_flush.status);
    try expectNoEffect(duplicate_flush);
    try testing.expectEqual(flushed.revision, duplicate_flush.revision);

    const flushed_again = try engine.apply(flushOp(2), boot(0));
    try expectFlush(flushed_again, 2);

    const refresh_operation = refreshOp(3);
    const refreshed = try engine.apply(refresh_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, refreshed.status);
    try expectRefresh(refreshed, 1);

    // The same operation ID cannot be reused for a different operation kind.
    var conflicting = flush_operation;
    conflicting.op_id = 3;
    const conflict = try engine.apply(conflicting, boot(0));
    try testing.expectEqual(policy.OpStatus.conflict, conflict.status);
    try testing.expectEqual(policy.RejectReason.operation_conflict, conflict.reason.?);
    try expectNoEffect(conflict);

    const refreshed_again = try engine.apply(refreshOp(4), boot(0));
    try expectRefresh(refreshed_again, 2);

    const remove_operation = removeRuleIdOp(5, 1);
    const removed = try engine.apply(remove_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, removed.status);
    try testing.expect(removed.changed);
    try testing.expectEqual(@as(usize, 1), removed.removed);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, ctx, "remove.example.com.", boot(0)).action);

    const duplicate_remove = try engine.apply(remove_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate_remove.status);
    try testing.expect(!duplicate_remove.changed);

    const missing = try engine.apply(removeRuleIdOp(6, 1), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, missing.status);
    try testing.expect(!missing.changed);
    try testing.expectEqual(@as(usize, 0), missing.removed);
    try testing.expectEqual(removed.revision, missing.revision);

    const missing_exception = try engine.apply(removeExceptionIdOp(7, 999), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, missing_exception.status);
    try testing.expect(!missing_exception.changed);
}

// ---------------------------------------------------------------------------
// Bounds, malformed operations and overflow accounting

test "P02 limits validation and persistent rule capacity fail closed" {
    try testing.expectError(error.InvalidLimits, Engine.init(testing.allocator, .{ .max_aliases = 0 }));
    try testing.expectError(error.InvalidLimits, Engine.init(testing.allocator, .{ .max_rules = policy.hard_max_rules + 1 }));
    try testing.expectError(error.InvalidLimits, Engine.init(testing.allocator, .{ .max_duration_ms = 0 }));
    try testing.expectError(error.InvalidLimits, Engine.init(testing.allocator, .{ .confirmation_ttl_ms = 0 }));

    const two_specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = false, .domain = "one.example.com.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = false, .domain = "two.example.com.", .action = .deny },
    };
    try testing.expectError(error.TooManyRules, Engine.initWithConfig(testing.allocator, .{ .max_rules = 1 }, two_specs[0..]));

    const one_spec = [_]policy.RuleSpec{two_specs[0]};
    var engine = try Engine.initWithConfig(testing.allocator, .{ .max_rules = 1 }, one_spec[0..]);
    defer engine.deinit();
    const ctx = context(null, null, &.{});

    var operation = denyOp(1, Scope.globalScope(), false, "two.example.com.", null);
    const full = try confirmOperation(&engine, &operation, boot(0));
    try testing.expectEqual(policy.OpStatus.rejected, full.status);
    try testing.expectEqual(policy.RejectReason.too_many_rules, full.reason.?);
    try testing.expectEqual(@as(u64, 0), engine.currentRevision());
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, ctx, "one.example.com.", boot(0)).action);
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, ctx, "two.example.com.", boot(0)).action);

    const bad_source = [_]policy.RuleSpec{
        .{ .scope = Scope.device(7), .source = .global_manual, .subtree = false, .domain = "bad.example.com.", .action = .deny },
    };
    try testing.expectError(error.InvalidSource, Engine.initWithConfig(testing.allocator, .{}, bad_source[0..]));
}

test "P02 malformed scopes durations and arithmetic overflow are rejected" {
    var engine = try Engine.init(testing.allocator, .{});
    defer engine.deinit();

    var result = try engine.apply(pauseOp(1, Scope.device(0), 120_000), boot(0));
    try testing.expectEqual(policy.OpStatus.rejected, result.status);
    try testing.expectEqual(policy.RejectReason.invalid_scope, result.reason.?);

    result = try engine.apply(pauseOp(2, .{ .kind = .global, .id = 1 }, 120_000), boot(0));
    try testing.expectEqual(policy.RejectReason.invalid_scope, result.reason.?);

    result = try engine.apply(pauseOp(3, Scope.device(7), 0), boot(0));
    try testing.expectEqual(policy.RejectReason.invalid_duration, result.reason.?);

    result = try engine.apply(.{ .op_id = 4, .op = .{ .pause = .{ .scope = Scope.device(7) } } }, boot(0));
    try testing.expectEqual(policy.RejectReason.invalid_duration, result.reason.?);

    result = try engine.apply(pauseOp(5, Scope.device(7), policy.hard_max_duration_ms + 1), boot(0));
    try testing.expectEqual(policy.RejectReason.invalid_duration, result.reason.?);

    result = try engine.apply(pauseOp(6, Scope.device(7), 120_000), boot(0xffff_ffff_ffff_ff00));
    try testing.expectEqual(policy.RejectReason.overflow, result.reason.?);

    result = try engine.apply(allowOp(7, Scope.device(7), false, "bad name.example.com.", 300_000), boot(0));
    try testing.expectEqual(policy.RejectReason.invalid_name, result.reason.?);

    // Rejections have no revision or decision effect on valid traffic.
    try testing.expectEqual(@as(u64, 0), engine.currentRevision());
    try testing.expectEqual(policy.DecisionAction.allow, evalOne(&engine, context(7, 10, &.{}), "valid.example.com.", boot(0)).action);
}

test "P02 exception and pause bounds reclaim expired entries" {
    const specs = [_]policy.RuleSpec{
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = false, .domain = "one.example.com.", .action = .deny },
        .{ .scope = Scope.globalScope(), .source = .subscription, .subtree = false, .domain = "two.example.com.", .action = .deny },
    };
    var engine = try Engine.initWithConfig(testing.allocator, .{ .max_exceptions = 1, .max_pauses = 1 }, specs[0..]);
    defer engine.deinit();

    const first_exception = try engine.apply(allowOp(1, Scope.device(7), false, "one.example.com.", 1_000), boot(0));
    try testing.expectEqual(policy.OpStatus.applied, first_exception.status);
    const full_exception = try engine.apply(allowOp(2, Scope.device(8), false, "two.example.com.", 1_000), boot(0));
    try testing.expectEqual(policy.OpStatus.rejected, full_exception.status);
    try testing.expectEqual(policy.RejectReason.too_many_exceptions, full_exception.reason.?);
    const duplicate_exception = try engine.apply(allowOp(3, Scope.device(7), false, "one.example.com.", 1_000), boot(0));
    try testing.expectEqual(policy.OpStatus.conflict, duplicate_exception.status);
    try testing.expectEqual(policy.RejectReason.duplicate_exception, duplicate_exception.reason.?);

    // At expiry the slot is reclaimed by the next committed snapshot.
    const second_exception = try engine.apply(allowOp(4, Scope.device(8), false, "two.example.com.", 1_000), boot(1_000));
    try testing.expectEqual(policy.OpStatus.applied, second_exception.status);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(7, 10, &.{}), "one.example.com.", boot(1_000)).action);
    try testing.expectEqual(policy.Reason.exception, evalOne(&engine, context(8, 10, &.{}), "two.example.com.", boot(1_000)).reason);

    const first_pause = try engine.apply(pauseOp(5, Scope.device(7), 1_000), boot(1_000));
    try testing.expectEqual(policy.OpStatus.applied, first_pause.status);
    const full_pause = try engine.apply(pauseOp(6, Scope.device(8), 1_000), boot(1_000));
    try testing.expectEqual(policy.OpStatus.rejected, full_pause.status);
    try testing.expectEqual(policy.RejectReason.too_many_pauses, full_pause.reason.?);

    const second_pause = try engine.apply(pauseOp(7, Scope.device(8), 1_000), boot(2_000));
    try testing.expectEqual(policy.OpStatus.applied, second_pause.status);
    try testing.expectEqual(policy.DecisionAction.block, evalOne(&engine, context(7, 10, &.{}), "one.example.com.", boot(2_000)).action);
}

test "P02 idempotency and pending confirmation tables are bounded" {
    var engine = try Engine.init(testing.allocator, .{ .max_idempotency = 2, .max_pending_confirmations = 1 });
    defer engine.deinit();

    const flush_operation = flushOp(1);
    const flushed = try engine.apply(flush_operation, boot(0));
    try expectFlush(flushed, 1);
    const device_pause_operation = pauseOp(2, Scope.device(7), 120_000);
    const paused = try engine.apply(device_pause_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.applied, paused.status);

    const full = try engine.apply(flushOp(3), boot(0));
    try testing.expectEqual(policy.OpStatus.rejected, full.status);
    try testing.expectEqual(policy.RejectReason.idempotency_full, full.reason.?);

    const duplicate_flush = try engine.apply(flush_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate_flush.status);
    try expectNoEffect(duplicate_flush);
    const duplicate_pause = try engine.apply(device_pause_operation, boot(119_999));
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate_pause.status);
    try testing.expectEqual(@as(u64, 120_000), duplicate_pause.pause_deadline_ms.?);

    var global_operation = pauseOp(4, Scope.globalScope(), 120_000);
    const pending = try engine.apply(global_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.needs_confirmation, pending.status);
    const second_pending = try engine.apply(pauseOp(5, Scope.globalScope(), 120_000), boot(0));
    try testing.expectEqual(policy.OpStatus.rejected, second_pending.status);
    try testing.expectEqual(policy.RejectReason.confirmation_table_full, second_pending.reason.?);

    const repeated = try engine.apply(global_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.needs_confirmation, repeated.status);
    try testing.expectEqual(pending.confirmation.?.token, repeated.confirmation.?.token);

    // Confirmation is still fail-closed if the idempotency ledger is full.
    global_operation.confirm_token = pending.confirmation.?.token;
    const cannot_commit = try engine.apply(global_operation, boot(0));
    try testing.expectEqual(policy.OpStatus.rejected, cannot_commit.status);
    try testing.expectEqual(policy.RejectReason.idempotency_full, cannot_commit.reason.?);
}
