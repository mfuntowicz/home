const std = @import("std");
const sim = @import("voice_sim");
const testing = std.testing;

fn fixtureDir() !std.Io.Dir {
    const io = testing.io;
    const path = "tests/fixtures/omni-kit";
    if (testing.environ.getPosix("HOME_PROJECT_ROOT")) |root| {
        const dir = try std.Io.Dir.openDirAbsolute(io, root, .{});
        defer dir.close(io);
        return dir.openDir(io, path, .{});
    }
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var ancestor: ?[]const u8 = buf[0..try std.process.executableDirPath(io, &buf)];
    while (ancestor) |root| : (ancestor = std.fs.path.dirname(root)) {
        const dir = try std.Io.Dir.openDirAbsolute(io, root, .{});
        defer dir.close(io);
        return dir.openDir(io, path, .{}) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
    }
    // External Zig caches may be outside the checkout.
    return std.Io.Dir.cwd().openDir(io, path, .{});
}

fn fixture(storage: []u8) !sim.Kit {
    const dir = try fixtureDir();
    defer dir.close(testing.io);
    return sim.Kit.load(testing.io, dir, storage);
}

test "G2: compare every serialized result and ordered adapter call to the independent kit oracle" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    var output: [sim.output_bytes]u8 = undefined;
    var writer = std.Io.Writer.fixed(&output);
    try kit.replay(&writer);

    const Reference = struct {
        id: []const u8,
        expected: struct { decision: sim.Decision, dispatch: []const sim.Dispatch, reply: sim.Reply },
    };
    var cases = std.mem.tokenizeScalar(u8, kit.cases, '\n');
    var results = std.mem.tokenizeScalar(u8, writer.buffered(), '\n');
    var count: usize = 0;
    while (cases.next()) |line| {
        const ref = try std.json.parseFromSlice(Reference, testing.allocator, line, .{ .ignore_unknown_fields = true });
        defer ref.deinit();
        const actual = try std.json.parseFromSlice(sim.Row, testing.allocator, results.next() orelse return error.MissingResult, .{});
        defer actual.deinit();
        const expected = ref.value.expected;
        try testing.expectEqualDeep(sim.Row{
            .id = ref.value.id,
            .decision = expected.decision,
            .dispatch = expected.dispatch,
            .reply = expected.reply,
        }, actual.value);
        count += 1;
    }
    try testing.expectEqual(@as(usize, 40), count);
    try testing.expect(results.next() == null);
}

test "G2: scorer answers are not simulator inputs; incomplete or duplicate case sets fail" {
    var storage: [sim.kit_bytes]u8 = undefined;
    var kit = try fixture(&storage);
    const blind =
        \\{"id":"FR01","origin":"mic_k","utterance":"Allume ici.","inject":"none"}
    ;
    var output: [sim.output_bytes]u8 = undefined;
    var writer = std.Io.Writer.fixed(&output);
    kit.cases = blind;
    try testing.expectError(error.MissingCase, kit.replay(&writer));
    const actual = try std.json.parseFromSlice(sim.Row, testing.allocator, writer.buffered(), .{});
    defer actual.deinit();
    try testing.expectEqualDeep(&[_]sim.Dispatch{.{ .op = .on, .target = "k1" }}, actual.value.dispatch);
    kit.cases = blind ++ "\n" ++ blind;
    try testing.expectError(error.DuplicateCase, kit.replay(&writer));
}

const on = "<tool_call><function=set_light><parameter=state>on</parameter></function></tool_call>";
const read = "<tool_call><function=read_temperature></function></tool_call>";

test "G2: a valid proposal cannot reassign a reserved alias; malformed calls fail closed" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    for ([_][]const u8{ on, on[0 .. on.len - 1], on ++ read, on ++ "!", "<tool_call><function=set_light><parameter=area>a0</parameter><parameter=state>on</parameter></function></tool_call>" }, 0..) |tool, i| {
        var c = sim.Controller{ .house = &kit.home };
        try c.begin(.mic_k, .{});
        var buf: [2048]u8 = undefined;
        const prompt = try c.turn.modelInput(c.event, &buf);
        for ([_][]const u8{ "x1", "veilleuse", "c6" }) |hidden| try testing.expect(std.mem.find(u8, prompt, hidden) == null);
        try testing.expect(try c.propose(if (i == 0) "Allume la VEILLEUSE." else "Allume ici.", tool) == null);
        try testing.expectEqual(sim.Reply.deny, c.reply().?);
        try testing.expectEqual(@as(usize, 0), c.adapter.calls().len);
    }
}

test "G2: an authenticated replay is idempotent, a different payload conflicts, a lost session never repeats the effect" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    var c = sim.Controller{ .house = &kit.home };
    try c.begin(.mic_k, .{});
    const effect = (try c.propose("Allume ici.", on)).?;
    try testing.expectEqual(sim.Decision.submit, try c.commit(effect));
    try testing.expectEqual(sim.Decision.submit, try c.commit(effect));
    var conflict = effect;
    conflict.action = .{ .set_capability = false };
    try testing.expectError(error.Conflict, c.commit(conflict));
    var foreign = effect;
    foreign.stamp.session += 1;
    try testing.expectError(error.StaleTurn, c.commit(foreign));
    try testing.expectEqual(@as(usize, 1), c.adapter.calls().len);
    try testing.expect(c.reply() == null);

    var recovered = sim.Controller.recover(&kit.home, c.journal.?);
    try testing.expectEqual(sim.Reply.unknown, recovered.reply());
    try testing.expectEqual(sim.Decision.submit, try recovered.commit(effect));
    try testing.expectEqual(@as(usize, 0), recovered.adapter.calls().len);
    try testing.expectEqual(sim.Reply.unknown, recovered.journal.?.outcome.?);
    try testing.expectError(error.Conflict, recovered.commit(conflict));

    const before = c.sample(effect);
    recovered.advance(1);
    recovered.observe(effect, before);
    const fresh = recovered.sample(effect);
    recovered.observe(foreign, fresh);
    try testing.expectEqual(sim.Reply.unknown, recovered.reply());
    recovered.observe(effect, fresh);
    try testing.expectEqual(sim.Reply.confirmed, recovered.reply());
    try testing.expectEqual(@as(usize, 0), recovered.adapter.calls().len);
    const completed = sim.Controller.recover(&kit.home, recovered.journal.?);
    try testing.expectEqual(sim.Reply.confirmed, completed.reply());
}

test "G2: a recovered read keeps its correlation and original deadline without a second dispatch" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    var c = sim.Controller{ .house = &kit.home };
    try c.begin(.mic_s, .{});
    const effect = (try c.propose("Quelle température ?", read)).?;
    _ = try c.commit(effect);
    c.advance(effect.deadline_mono_ms - c.event.now_ms - 1);
    var recovered = sim.Controller.recover(&kit.home, c.journal.?);
    try testing.expectEqual(sim.Reply.unknown, recovered.reply());
    var sample = recovered.sample(effect);
    sample.reported = .{ .integer = -27 };
    var foreign = effect;
    foreign.stamp.endpoint += 1;
    recovered.observe(foreign, sample);
    try testing.expectEqual(sim.Reply.unknown, recovered.reply());
    try testing.expect(recovered.journal.?.reading == null);

    var expired = sim.Controller.recover(&kit.home, recovered.journal.?);
    expired.advance(1);
    expired.observe(effect, sample);
    try testing.expectEqual(sim.Reply.unknown, expired.reply());
    try testing.expect(expired.journal.?.reading == null);

    recovered.observe(effect, sample);
    try testing.expectEqual(sim.Reply.reading, recovered.reply());
    try testing.expectEqual(@as(i64, -27), recovered.journal.?.reading.?);
    try testing.expectEqual(@as(usize, 0), recovered.adapter.calls().len);
    const completed = sim.Controller.recover(&kit.home, recovered.journal.?);
    try testing.expectEqual(sim.Reply.reading, completed.reply());
    try testing.expectEqual(@as(i64, -27), completed.journal.?.reading.?);
}

test "G2: reordering, prior state, wrong value and foreign completions cannot acknowledge a write" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    var c = sim.Controller{ .house = &kit.home };
    try c.begin(.mic_k, .{});
    const effect = (try c.propose("Allume ici.", on)).?;
    const before = c.sample(effect);
    c.observe(effect, before);
    try testing.expect(c.reply() == null);
    _ = try c.commit(effect);
    c.advance(1);
    const good = c.sample(effect);
    c.observe(effect, before);
    var bad = good;
    bad.reported = .{ .boolean = false };
    c.observe(effect, bad);
    bad = good;
    bad.quality = .assumed;
    c.observe(effect, bad);
    for (0..5) |i| {
        var wrong = effect;
        switch (i) {
            0 => wrong.stamp.turn -= 1,
            1 => wrong.stamp.session += 1,
            2 => wrong.stamp.endpoint += 1,
            3 => wrong.target.capability_id.bytes[0] +%= 1,
            else => wrong.action = .{ .set_capability = false },
        }
        c.observe(wrong, good);
    }
    try testing.expect(c.reply() == null);
    c.observe(effect, good);
    try testing.expectEqual(sim.Reply.confirmed, c.reply().?);
    try testing.expectEqual(sim.Decision.submit, try c.commit(effect));
    try testing.expectEqual(@as(usize, 1), c.adapter.calls().len);
}

test "G2: disconnected reads expire, late or unrelated samples are not spoken" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    var c = sim.Controller{ .house = &kit.home };
    try c.begin(.mic_s, .{});
    const effect = (try c.propose("Quelle température ?", read)).?;
    _ = try c.commit(effect);
    const sample = c.sample(effect);
    var unrelated = effect;
    unrelated.target.device_id.bytes[0] +%= 1;
    c.observe(unrelated, sample);
    try testing.expect(c.reply() == null);
    c.advance(effect.deadline_mono_ms - c.event.now_ms);
    c.observe(effect, sample);
    try testing.expectEqual(sim.Reply.unknown, c.reply().?);
    try testing.expect(c.journal.?.reading == null);
}

test "G2: revoked grants outrank movement, and cancellation after dispatch suppresses speech but not reconciliation" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    var revoked = sim.Controller{ .house = &kit.home };
    try revoked.begin(.mic_k, .{});
    const pending = (try revoked.propose("Allume ici.", on)).?;
    try revoked.move("k1", .salon);
    try revoked.revoke("k1");
    try testing.expectEqual(sim.Decision.deny, try revoked.commit(pending));
    try testing.expectEqual(@as(usize, 0), revoked.adapter.calls().len);

    var cancelled = sim.Controller{ .house = &kit.home };
    try cancelled.begin(.mic_k, .{});
    const effect = (try cancelled.propose("Allume ici.", on)).?;
    _ = try cancelled.commit(effect);
    try cancelled.cancel();
    var resumed = sim.Controller.recover(&kit.home, cancelled.journal.?);
    resumed.advance(1);
    resumed.observe(effect, resumed.sample(effect));
    try testing.expectEqual(sim.Reply.silent, resumed.reply());
    try testing.expectEqual(sim.Reply.confirmed, resumed.journal.?.outcome.?);
    try testing.expectEqual(@as(usize, 0), resumed.adapter.calls().len);
    cancelled.advance(1);
    cancelled.observe(effect, cancelled.sample(effect));
    try testing.expectEqual(sim.Reply.silent, cancelled.reply().?);
    try testing.expectEqual(sim.Reply.confirmed, cancelled.journal.?.outcome.?);
    try testing.expectEqual(@as(usize, 1), cancelled.adapter.calls().len);
}

test "G2: unbound, muted and playing controllers reject late work and cannot acknowledge evidence" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    var active = sim.Controller{ .house = &kit.home };
    try active.begin(.mic_k, .{});
    const effect = (try active.propose("Allume ici.", on)).?;
    _ = try active.commit(effect);
    active.advance(1);
    const evidence = active.sample(effect);

    for (0..3) |i| {
        var c = sim.Controller{ .house = &kit.home };
        if (i != 0) try c.begin(.mic_k, .{ .muted = i == 1, .playing = i == 2 });
        c.advance(1);
        c.observe(effect, evidence);
        try testing.expect(c.sample(effect).reported == null);
        try testing.expectError(error.InvalidTransition, c.cancel());
        try testing.expectError(error.InvalidTransition, c.propose("Allume ici.", on));
        if (i == 0) {
            try testing.expectError(error.InvalidTransition, c.commit(effect));
            try testing.expect(c.reply() == null);
            try c.begin(.mic_k, .{});
            try testing.expect(try c.propose("Allume ici.", on) != null);
        } else {
            try testing.expectEqual(sim.Decision.ignore, try c.commit(effect));
            try testing.expectEqual(sim.Reply.silent, c.reply());
        }
        try testing.expect(c.journal == null);
        try testing.expectEqual(@as(usize, 0), c.adapter.calls().len);
    }
}

test "G2: mute, self-echo and a dropped interval never admit a model completion" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    for (0..3) |i| {
        var c = sim.Controller{ .house = &kit.home };
        try c.begin(.mic_k, .{ .muted = i == 0, .playing = i == 1 });
        if (i == 2) {
            try c.cancel();
            try testing.expectEqual(sim.Decision.cancel, c.decision.?);
        } else {
            try testing.expect(c.turn.current == null);
            try testing.expectEqual(sim.Decision.ignore, c.decision.?);
        }
        try testing.expectError(error.InvalidTransition, c.propose("Allume ici.", on));
        try testing.expectEqual(sim.Reply.silent, c.reply().?);
        try testing.expectEqual(@as(usize, 0), c.adapter.calls().len);
    }
}

test "G2: a valid read speaks the sensor value, not a model or transport assertion" {
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try fixture(&storage);
    var c = sim.Controller{ .house = &kit.home };
    try c.begin(.mic_s, .{});
    const effect = (try c.propose("Quelle température ?", read)).?;
    _ = try c.commit(effect);
    try testing.expect(c.reply() == null);
    var sample = c.sample(effect);
    sample.reported = .{ .integer = -27 };
    c.observe(effect, sample);
    try testing.expectEqual(sim.Reply.reading, c.reply().?);
    try testing.expectEqual(@as(i64, -27), c.journal.?.reading.?);
}
