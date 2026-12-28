//! Portable single-owner protocol. Scheduler.init(allocator, *Validated,
//! Cursor, mapped_y) reserves staging up front. submit(Request, mappings,
//! now_ns) checks live bindings. step(Event, now_ns) consumes one event;
//! snapshot() exposes phase, cursor and successful per-request staging writes.
//! Only commit publishes. CPU projection results are supplied at the write
//! boundary; no calculation here is evidence of DSP execution or accuracy.
const std = @import("std");
const testing = std.testing;
const p = @import("plan.zig");
const f = @import("fixtures/h5_plan/graphs.zig");
const golden = @import("fixtures/h5_plan/golden.zig");
const s = @import("fixtures/h5_plan/schedules.zig");

const now = 0x100000000;
const initial: p.Cursor = .{
    .sequence_id = 0x5152535455565758,
    .sequence_no = 23,
    .generation = 16,
    .request_id = 0x6162636465666767,
    .position = 384,
};
const committed: p.Cursor = .{
    .sequence_id = 0x5152535455565758,
    .sequence_no = 24,
    .generation = 17,
    .request_id = 0x6162636465666768,
    .position = 513,
};
const elements = 129 * 512;
const guard = 128 / @sizeOf(f32);
const output_len = 2 * (guard + elements);
const untouched: f32 = -0x1p20;

const Rig = struct {
    validated: p.Validated,
    scheduler: p.Scheduler,
    output: []align(128) f32,
    samples: []f32,
    req: p.Request,
    reply: p.Completion,

    fn init(self: *Rig, allocator: std.mem.Allocator, cursor: p.Cursor) !void {
        self.validated = try p.Validated.init(allocator, f.session, &f.mappings, &golden.image);
        errdefer self.validated.deinit();
        self.output = try testing.allocator.alignedAlloc(f32, .fromByteUnits(128), output_len);
        errdefer testing.allocator.free(self.output);
        @memset(self.output, untouched);
        self.samples = try testing.allocator.alloc(f32, 2 * elements);
        errdefer testing.allocator.free(self.samples);
        self.fill(0);
        self.req = f.request;
        self.reply = f.completion;
        self.scheduler = try p.Scheduler.init(allocator, &self.validated, cursor, self.output);
    }

    fn deinit(self: *Rig) void {
        self.scheduler.deinit();
        testing.allocator.free(self.samples);
        testing.allocator.free(self.output);
        self.validated.deinit();
    }

    // Opposite signs distinguish K from V, the ramp distinguishes every
    // token and channel, and bias distinguishes consecutive requests.
    fn fill(self: *Rig, bias: f32) void {
        for (0..elements) |i| {
            self.samples[i] = bias + @as(f32, @floatFromInt(i + 1));
            self.samples[elements + i] = -self.samples[i];
        }
    }

    fn event(self: *const Rig, action: s.Action) p.Event {
        return switch (action) {
            .validate => .validate,
            .dispatch => .dispatch,
            .write_k, .write_v => blk: {
                const key = action == .write_k;
                const begin: usize = if (key) 0 else elements;
                break :blk .{ .write = .{
                    .request_id = self.req.request_id,
                    .generation = self.req.generation,
                    .op_id = if (key) 0x301 else 0x302,
                    .slot = if (key) 3 else 4,
                    .slot_generation = 13,
                    .offset = if (key) 128 else 264_320,
                    .values = self.samples[begin..][0 .. self.req.valid_tokens * 512],
                } };
            },
            .receive => .{ .receive = self.reply },
            .prepare => .prepare,
            .commit => .commit,
        };
    }

    fn start(self: *Rig, boundary: usize) !void {
        try self.scheduler.submit(self.req, &f.mappings, now);
        for (s.path[0..boundary]) |row| try self.scheduler.step(self.event(row.next.?), now);
    }

    fn expectHidden(self: *const Rig) !void {
        try testing.expect(std.mem.allEqual(f32, self.output, untouched));
    }

    fn expectPublished(self: *const Rig, n: u32, bias: f32) !void {
        const live = n * 512;
        const k = self.output[guard..][0..elements];
        const v = self.output[guard + elements ..][0..elements];
        try testing.expect(std.mem.allEqual(f32, self.output[0..guard], untouched));
        try testing.expect(std.mem.allEqual(f32, self.output[guard + 2 * elements ..], untouched));
        try testing.expect(std.mem.allEqual(f32, k[live..], untouched));
        try testing.expect(std.mem.allEqual(f32, v[live..], untouched));
        for (0..live) |i| {
            const expected = bias + @as(f32, @floatFromInt(i + 1));
            try testing.expectEqual(expected, k[i]);
            try testing.expectEqual(-expected, v[i]);
        }
    }

    fn reject(self: *Rig, event_value: p.Event, expected: anyerror) !void {
        const before = self.scheduler.snapshot();
        try testing.expectError(expected, self.scheduler.step(event_value, now));
        try testing.expectEqualDeep(before, self.scheduler.snapshot());
    }

    fn rejectSubmit(self: *Rig, req: p.Request, maps: []const p.Mapping, expected: anyerror) !void {
        const before = self.scheduler.snapshot();
        try testing.expectError(expected, self.scheduler.submit(req, maps, now));
        try testing.expectEqualDeep(before, self.scheduler.snapshot());
    }
};

test "H5 forced panel selection preserves the real partial chunk and rejects short or empty work" {
    try testing.expectError(error.InvalidTokenCount, p.nextPanel(512, 0));
    try testing.expectError(error.UnsupportedShape, p.nextPanel(512, 127));
    for (s.panels) |case| {
        var remaining = case.tokens;
        for (case.lengths) |expected| {
            const n = try p.nextPanel(512, remaining);
            try testing.expectEqual(expected, n);
            remaining -= n;
        }
        try testing.expectEqual(0, remaining);
    }
}

test "H5 transition table rejects all skipped and repeated edges and publishes only once without loop allocations" {
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    var rig: Rig = undefined;
    try rig.init(counter.allocator(), initial);
    defer rig.deinit();
    const allocations = counter.allocations;
    const frees = counter.deallocations;
    counter.fail_index = counter.alloc_index;
    for (s.path) |row| if (row.next) |action| try rig.reject(rig.event(action), error.InvalidState);
    try rig.start(0);
    for (s.path) |row| {
        const state = rig.scheduler.snapshot();
        try testing.expectEqual(row.phase, state.phase);
        try testing.expectEqual(row.writes, state.writes);
        try testing.expectEqualDeep(if (row.next == null) committed else initial, state.cursor);
        for (s.path) |candidate| {
            const action = candidate.next orelse continue;
            if (row.next == action) continue;
            const wrong_op = (row.next == .write_k and action == .write_v) or (row.next == .write_v and action == .write_k);
            try rig.reject(rig.event(action), if (wrong_op) error.BindingMismatch else error.InvalidState);
        }
        if (row.next) |action| {
            try rig.reject(.{ .cancel = rig.req.cancel_token - 1 }, error.StaleCancellation);
            try rig.expectHidden();
            // Staging consumed the slices already. A deferred read at commit
            // would now publish poison instead of the two expected tensors.
            if (action == .receive) @memset(rig.samples, std.math.nan(f32));
            try rig.scheduler.step(rig.event(action), now);
        }
    }
    try rig.expectPublished(129, 0);
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(frees, counter.deallocations);
    try testing.expect(!counter.has_induced_failure);
}

test "H5 cancellation at every mutation boundary closes both late writes and publication" {
    for (s.path, 0..) |row, boundary| {
        var rig: Rig = undefined;
        try rig.init(testing.allocator, initial);
        defer rig.deinit();
        try rig.start(boundary);
        try testing.expectEqual(row.phase, rig.scheduler.snapshot().phase);
        const cancel: p.Event = .{ .cancel = rig.req.cancel_token };
        if (row.phase == .done) {
            try rig.reject(cancel, error.AlreadyDone);
            try testing.expectEqualDeep(committed, rig.scheduler.snapshot().cursor);
            try rig.expectPublished(129, 0);
            continue;
        }
        try rig.expectHidden();
        try rig.scheduler.step(cancel, now);
        try testing.expectEqual(p.Phase.cancelled, rig.scheduler.snapshot().phase);
        try testing.expectEqualDeep(initial, rig.scheduler.snapshot().cursor);
        try rig.reject(cancel, error.InvalidState);
        for (s.path) |late| if (late.next) |action| try rig.reject(rig.event(action), error.InvalidState);
        try rig.expectHidden();
    }
}

test "H5 monotonic deadline is exclusive at admission and every pre-publication boundary" {
    for (s.path[0 .. s.path.len - 1], 0..) |row, boundary| {
        var rig: Rig = undefined;
        try rig.init(testing.allocator, initial);
        defer rig.deinit();
        var expired = rig.req;
        expired.deadline_ns = now;
        try rig.rejectSubmit(expired, &f.mappings, error.DeadlineExceeded);
        try rig.start(boundary);
        try testing.expectError(error.DeadlineExceeded, rig.scheduler.step(rig.event(row.next.?), rig.req.deadline_ns));
        try testing.expectEqual(p.Phase.failed, rig.scheduler.snapshot().phase);
        try testing.expectEqualDeep(initial, rig.scheduler.snapshot().cursor);
        try testing.expectError(error.InvalidState, rig.scheduler.step(.commit, rig.req.deadline_ns));
        try rig.expectHidden();
    }
}

test "H5 admission binds every request to the registered plan, one sequence, actual mapping slots and committed prefix" {
    var rig: Rig = undefined;
    try rig.init(testing.allocator, initial);
    defer rig.deinit();
    inline for (.{ "plan_id", "session_id", "epoch", "sequence_id" }) |field| {
        var req = f.request;
        @field(req, field) -= 1;
        try rig.rejectSubmit(req, &f.mappings, error.RequestMismatch);
    }
    for ([_]u32{ 383, 385 }) |position| {
        var req = f.request;
        req.start_position = position;
        try rig.rejectSubmit(req, &f.mappings, error.PositionConflict);
    }
    for ([_]u32{ 0, 130, std.math.maxInt(u32) }) |n| {
        var req = f.request;
        req.valid_tokens = n;
        try rig.rejectSubmit(req, &f.mappings, error.InvalidTokenCount);
    }
    var req = f.request;
    req.sequence_no = 23;
    try rig.rejectSubmit(req, &f.mappings, error.DuplicateSequence);
    req.sequence_no = 25;
    try rig.rejectSubmit(req, &f.mappings, error.SequenceGap);
    req = f.request;
    req.generation = 16;
    try rig.rejectSubmit(req, &f.mappings, error.StaleGeneration);
    for (0..3) |index| {
        var maps = f.mappings;
        maps[index].generation += 1;
        try rig.rejectSubmit(f.request, &maps, error.StaleGeneration);
        maps = f.mappings;
        maps[index].handle += 100;
        try rig.rejectSubmit(f.request, &maps, error.BindingMismatch);
    }
    var maps = f.mappings;
    maps[2].capacity = 528_511;
    try rig.rejectSubmit(f.request, &maps, error.OutOfBounds);
    maps = f.mappings;
    maps[2].rights = 1;
    try rig.rejectSubmit(f.request, &maps, error.PermissionDenied);
    try rig.start(2);
    try rig.rejectSubmit(f.request, &f.mappings, error.Busy);
    req = f.request;
    req.sequence_id += 1;
    req.request_id += 1;
    try rig.rejectSubmit(req, &f.mappings, error.Busy);
    try rig.expectHidden();
}

test "H5 exact end of context is legal but one more token is not" {
    var cursor = initial;
    cursor.position = 32_639;
    var rig: Rig = undefined;
    try rig.init(testing.allocator, cursor);
    defer rig.deinit();
    rig.req.start_position = cursor.position;
    rig.reply.end_position = 32_768;
    try rig.start(7);
    try testing.expectEqual(32_768, rig.scheduler.snapshot().cursor.position);
    try rig.expectPublished(129, 0);
    cursor.position += 1;
    var over: Rig = undefined;
    try over.init(testing.allocator, cursor);
    defer over.deinit();
    over.req.start_position = cursor.position;
    try over.rejectSubmit(over.req, &f.mappings, error.PositionConflict);
    try over.expectHidden();
}

test "H5 a shorter valid panel writes only live rows at each planned physical offset" {
    var rig: Rig = undefined;
    try rig.init(testing.allocator, initial);
    defer rig.deinit();
    rig.req.valid_tokens = 128;
    rig.reply.end_position = 512;
    rig.reply.macs = 268_435_456;
    // Bounding range includes the gap after K, but that padded row is not a write.
    rig.reply.output_bytes = 264_192 + 262_144;
    try rig.start(7);
    try testing.expectEqual(512, rig.scheduler.snapshot().cursor.position);
    try rig.expectPublished(128, 0);
}

test "H5 identical-shaped K and V cannot exchange destinations or accept stale and partial payloads" {
    var rig: Rig = undefined;
    try rig.init(testing.allocator, initial);
    defer rig.deinit();
    try rig.start(2);
    for ([_]s.Action{ .write_k, .write_v }, [_]s.Action{ .write_v, .write_k }) |action, other| {
        const good = rig.event(action);
        const alternate = rig.event(other);
        var crossed = good;
        crossed.write.slot = alternate.write.slot;
        crossed.write.offset = alternate.write.offset;
        try rig.reject(crossed, error.BindingMismatch);
        crossed = good;
        crossed.write.offset = alternate.write.offset;
        try rig.reject(crossed, error.BindingMismatch);
        crossed = good;
        crossed.write.slot_generation -= 1;
        try rig.reject(crossed, error.StaleGeneration);
        crossed = good;
        crossed.write.values = good.write.values[1..];
        try rig.reject(crossed, error.InvalidExtent);
        try rig.expectHidden();
        try rig.scheduler.step(good, now);
    }
    try rig.scheduler.step(rig.event(.receive), now);
    try rig.scheduler.step(.prepare, now);
    try rig.scheduler.step(.commit, now);
    try rig.expectPublished(129, 0);
}

test "H5 stale identities cannot complete current work, advance the cursor twice or cross a reused slot" {
    var rig: Rig = undefined;
    try rig.init(testing.allocator, initial);
    defer rig.deinit();
    const old_write = rig.event(.write_k);
    try rig.start(4);
    inline for (.{ "plan_id", "session_id", "epoch", "sequence_id", "sequence_no", "generation", "request_id" }) |field| {
        var stale = f.completion;
        @field(stale, field) -= 1;
        try rig.reject(.{ .receive = stale }, error.StaleCompletion);
        try rig.expectHidden();
    }
    try rig.scheduler.step(rig.event(.receive), now);
    try rig.scheduler.step(.prepare, now);
    try rig.scheduler.step(.commit, now);
    try rig.reject(rig.event(.receive), error.InvalidState);
    try rig.reject(.commit, error.InvalidState);

    rig.req.start_position = 513;
    rig.req.generation += 1;
    rig.req.request_id += 1;
    rig.req.cancel_token += 1;
    try rig.rejectSubmit(rig.req, &f.mappings, error.DuplicateSequence);
    rig.req.sequence_no += 1;
    var duplicate = rig.req;
    duplicate.request_id = f.request.request_id;
    try rig.rejectSubmit(duplicate, &f.mappings, error.DuplicateRequest);
    rig.reply.request_id += 1;
    rig.reply.generation += 1;
    rig.reply.sequence_no += 1;
    rig.reply.end_position = 642;
    rig.fill(100_000);
    try rig.start(2);
    try rig.reject(old_write, error.StaleGeneration);
    try rig.reject(.{ .cancel = f.request.cancel_token }, error.StaleCancellation);
    try rig.scheduler.step(rig.event(.write_k), now);
    try rig.scheduler.step(rig.event(.write_v), now);
    try rig.reject(.{ .receive = f.completion }, error.StaleCompletion);
    try testing.expectEqualDeep(committed, rig.scheduler.snapshot().cursor);
    try rig.expectPublished(129, 0);
    try rig.scheduler.step(rig.event(.receive), now);
    try rig.scheduler.step(.prepare, now);
    try rig.scheduler.step(.commit, now);
    try testing.expectEqual(642, rig.scheduler.snapshot().cursor.position);
    try testing.expectEqual(25, rig.scheduler.snapshot().cursor.sequence_no);
    try rig.expectPublished(129, 100_000);
}

test "H5 matching but failed, nonfinite, misrouted or inconsistent completions are terminal without publication" {
    const Fault = enum { failed, failed_op, route, position, mapping, offset, range, finite, macs };
    for ([_]Fault{ .failed, .failed_op, .route, .position, .mapping, .offset, .range, .finite, .macs }) |fault| {
        var rig: Rig = undefined;
        try rig.init(testing.allocator, initial);
        defer rig.deinit();
        try rig.start(4);
        switch (fault) {
            .failed => {
                rig.reply.status = 1;
                rig.reply.failed_op = 0x302;
            },
            .failed_op => rig.reply.failed_op = 0x301,
            .route => rig.reply.routes = 2,
            .position => rig.reply.end_position -= 1,
            .mapping => rig.reply.mapping = 1,
            .offset => rig.reply.output_offset = 0,
            .range => rig.reply.output_bytes -= 4,
            .finite => rig.reply.finite = 0,
            .macs => rig.reply.macs -= 1,
        }
        const expected: anyerror = switch (fault) {
            .failed => error.ExecutionFailed,
            .finite => error.NonFinite,
            else => error.CompletionMismatch,
        };
        try testing.expectError(expected, rig.scheduler.step(rig.event(.receive), now));
        try testing.expectEqual(p.Phase.failed, rig.scheduler.snapshot().phase);
        try testing.expectEqualDeep(initial, rig.scheduler.snapshot().cursor);
        try rig.reject(.{ .receive = f.completion }, error.InvalidState);
        try rig.reject(.commit, error.InvalidState);
        try rig.expectHidden();
    }
}

test "H5 a nonfinite last result cannot publish an otherwise valid first projection" {
    var rig: Rig = undefined;
    try rig.init(testing.allocator, initial);
    defer rig.deinit();
    try rig.start(3);
    rig.samples[2 * elements - 1] = std.math.inf(f32);
    try testing.expectError(error.NonFinite, rig.scheduler.step(rig.event(.write_v), now));
    try testing.expectEqual(p.Phase.failed, rig.scheduler.snapshot().phase);
    try testing.expectEqualDeep(initial, rig.scheduler.snapshot().cursor);
    try rig.reject(rig.event(.receive), error.InvalidState);
    try rig.expectHidden();
}
