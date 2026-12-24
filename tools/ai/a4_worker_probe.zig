//! A4, from the repository root (also pass -O ReleaseSafe):
//! zig test -lc -dynamic --test-filter A4 --dep engine --dep session -Mroot=tools/ai/a4_worker_probe.zig -Mengine=src/engine/root.zig -Msession=src/engine/hexagon/session.zig
//! Host transport tests: in a private directory $D build
//! zig cc -std=c11 -O2 -shared -fPIC -Idsp/hexagon tools/ai/a4_loopback.c dsp/hexagon/home_q8.c -o $D/libcdsprpc.so.1
//! then run with A4_LOOPBACK=1 LD_LIBRARY_PATH=$D (scalar only). Alternatively
//! set DSP_LIBRARY_PATH to one trusted Q8 skeleton directory on Ventuno.
//! No loopback, A1 fake, host RPC thread or create/join helper is a DSP resident.
const std = @import("std");
const t = std.testing;
const print = std.debug.print;
const api = @import("engine");
const rpc = api.kernels.hexagon;
const Backend = rpc.Backend;
const Token = api.threadpool.CancelToken;
const a1 = @import("session");
const probe = @import("hmx_probe.zig");
const ms = std.time.ns_per_ms;
const limit_ms = 500;
const count = 10_000;

// Exercise the real A1 FIFOs at capacity. The host checks both guard bands,
// the gap, the inactive tail and all source bytes, not just returned lengths.
const unit = a1.Session.capabilities.alignment;
const Memory = struct {
    bytes: [11 * unit]u8 align(unit) = undefined,

    fn request(self: *Memory, id: a1.BufferId, tag: usize) a1.Request {
        @memset(&self.bytes, 0x9b);
        const len = (1 + tag % 4) * unit;
        for (0..len) |i| self.bytes[unit + i] = byte(tag, i);
        return .{ .src = .{ .buffer = id, .offset = unit }, .dst = .{ .buffer = id, .offset = 6 * unit }, .len = len };
    }

    fn byte(tag: usize, i: usize) u8 {
        return @truncate((tag >> @intCast(8 * (i % 2))) ^ (i * 23));
    }

    fn check(self: *const Memory, tag: usize, written: bool) !void {
        const len = (1 + tag % 4) * unit;
        for (&self.bytes, 0..) |got, i| {
            const want = if (i >= unit and i < unit + len) byte(tag, i - unit) else if (written and i >= 6 * unit and i < 6 * unit + len) ~byte(tag, i - 6 * unit) else 0x9b;
            if (got != want) return error.CorruptTransferOrGuard;
        }
    }
};

fn terminal(s: *a1.Session, ticket: a1.Ticket, outcome: a1.Outcome) !void {
    const result = try s.poll();
    try t.expectEqual(ticket, result.ticket);
    try t.expectEqual(outcome, result.outcome);
    try t.expectError(error.InvalidTicket, s.cancel(ticket));
}

test "A4 A1 mixed full-ring wrap, stale replies, explicit loss, quarantine and restart" {
    var s = try a1.Session.init(37);
    var mem: [4]Memory = undefined;
    var previous: [3]?a1.Reply = @splat(null);
    var accepted: usize = 0;
    for (0..34) |epoch| {
        var ids: [4]a1.BufferId = undefined;
        for (&mem, &ids) |*buf, *id| id.* = try s.register(&buf.bytes);
        var tickets: [3]a1.Ticket = undefined;
        for (0..101) |round| {
            const tag = accepted;
            for (&tickets, 0..) |*ticket, i| {
                ticket.* = try s.submit(mem[i].request(ids[i], tag + i), if (i == 2 and round % 3 == 1) 1 else 20);
                accepted += 1;
            }
            try t.expectError(error.Full, s.submit(mem[3].request(ids[3], 0), 1));
            const first = try s.dispatch();
            const second = try s.dispatch();
            try t.expectEqual(tickets[0], first.ticket);
            try t.expectEqual(tickets[1], second.ticket);
            if (round == 100) {
                // One blocked, one reply held, one still queued (reader gone).
                const held = try s.dma(second);
                try s.lose();
                var seen: [3]bool = @splat(false);
                for (0..3) |_| {
                    const done = try s.poll();
                    try t.expectEqual(a1.Outcome.lost, done.outcome);
                    if (done.ticket.slot >= 3 or seen[done.ticket.slot]) return error.DuplicateTerminal;
                    seen[done.ticket.slot] = true;
                    for (tickets) |ticket| {
                        if (std.meta.eql(ticket, done.ticket)) break;
                    } else return error.StaleTerminal;
                }
                try t.expectError(error.Empty, s.poll());
                try t.expectError(error.InvalidTicket, s.dma(first));
                try t.expectError(error.InvalidTicket, s.complete(held));
                try t.expectError(error.InvalidState, s.reopen());
                try t.expectError(error.InvalidEpoch, s.confirmTeardown(s.epoch + 1));
                for (ids[0..2]) |id| try t.expectError(error.Quarantined, s.unregister(id));
                try s.unregister(ids[2]);
                try s.unregister(ids[3]);
                try s.confirmTeardown(s.epoch);
                for (ids[0..2]) |id| try s.unregister(id);
                for (0..3) |i| try mem[i].check(tag + i, i == 1);
                try t.expectEqual(38 + epoch, try s.reopen());
                break;
            }
            const third = round % 3 == 2;
            if (!third) {
                if (round % 3 == 0) try s.cancel(tickets[2]) else try s.advance(1);
                try terminal(&s, tickets[2], if (round % 3 == 0) .cancelled else .timed_out);
            }
            // Return out of order. Replay against an *active*, same-size slot.
            for (0..@as(usize, if (third) 3 else 2)) |j| {
                const i: usize = if (j < 2) 1 - j else 2;
                const cmd = switch (i) { 0 => first, 1 => second, else => try s.dispatch() };
                const reply = try s.dma(cmd);
                if (previous[reply.ticket.slot]) |old| {
                    try t.expectError(error.InvalidTicket, s.complete(.{ .ticket = old.ticket, .len = reply.len }));
                }
                var obsolete = reply;
                obsolete.ticket.epoch -= 1;
                try t.expectError(error.InvalidTicket, s.complete(obsolete));
                try s.complete(reply);
                try t.expectError(error.InvalidTicket, s.complete(reply));
                try terminal(&s, tickets[i], .completed);
                previous[reply.ticket.slot] = reply;
            }
            for (0..3) |i| try mem[i].check(tag + i, i < 2 or third);
            try t.expectError(error.Empty, s.dispatch());
            try t.expectError(error.Empty, s.poll());
        }
    }
    try s.shutdown();
    try s.confirmTeardown(s.epoch);
    try t.expectEqual(@as(usize, 10_302), accepted);
    print("A4 fake accepted={d} restarts=34 depth=3 stale/duplicate/guard/leak failures=0\n", .{accepted});
}

// Q8 v4: [5,32] x [32,N]. One logical vector per column. Exact integer
// arithmetic (< 2^24); row zero echoes a unique challenge for every vector.
const m = 5;
const k = 32;
const width = 4;
const guard = 32;
const poison: f32 = -8388607;
const Block = extern struct { d: f16, codes: [k]i8 };
const weights = blk: {
    var w: [m]Block = undefined;
    for (&w, 0..) |*row, r| {
        row.d = 1;
        for (&row.codes, 0..) |*code, j| code.* = if (r == 0) @intFromBool(j == 0) else @as(i8, @intCast((r * 11 + j * 5 + j * r * 3) % 23)) - 11;
    }
    break :blk w;
};
const Route = enum { per_op, batch, resident };
const has_resident = @hasDecl(Backend, "matmulResidentCancelable");
const has_trace = @hasDecl(Backend, "residentStats");
const has_fault = @hasDecl(Backend, "injectReaderFault");

const Fixture = struct {
    x: [k * width + guard * 2]f32 = @splat(poison),
    y: [m * width + guard * 2]f32 = @splat(poison),
    n: usize,
    tag: usize,
    route: Route,

    fn value(tag: usize, j: usize, col: usize) i32 {
        if (j == 0) return @intCast(tag * width + col + 1);
        return @as(i32, @intCast((tag * 13 + col * 7 + j * 3 + j * col) % 29)) - 14;
    }

    fn init(tag: usize, n: usize, route: Route) Fixture {
        var f = Fixture{ .n = n, .tag = tag, .route = route };
        for (0..n) |col| for (0..k) |j| {
            const index = if (route == .per_op) col * k + j else j * n + col;
            f.x[guard + index] = @floatFromInt(value(tag, j, col));
        };
        return f;
    }

    fn check(f: *const Fixture, success: bool) !void {
        const original = init(f.tag, f.n, f.route);
        if (!std.mem.eql(f32, &original.x, &f.x)) return error.InputChanged;
        if (!success) {
            if (!std.mem.allEqual(f32, &f.y, poison)) return error.PublishedFailedOutput;
            return;
        }
        if (!std.mem.allEqual(f32, f.y[0..guard], poison) or !std.mem.allEqual(f32, f.y[guard + f.n * m ..], poison)) return error.GuardChanged;
        for (weights, 0..) |row, r| for (0..f.n) |col| {
            var dot: i32 = 0;
            for (row.codes, 0..) |code, j| dot += @as(i32, code) * value(f.tag, j, col);
            const got = f.y[guard + if (f.route == .per_op) col * m + r else r * f.n + col];
            if (got != @as(f32, @floatFromInt(dot))) {
                print("A4 {s} tag={d} row={d} col={d} got={d} want={d}\n", .{ @tagName(f.route), f.tag, r, col, got, dot });
                return error.StaleOrIncorrectProduct;
            }
        };
    }

    fn submit(f: *Fixture, b: *Backend, cancel: ?*const Token) ![width]u64 {
        const n = if (f.route == .per_op) 1 else f.n;
        const shape: rpc.Shape = .{ .m = m, .k = k, .n = n };
        var times: [width]u64 = @splat(0);
        for (0..f.n / n) |i| {
            const x = f.x[guard + i * k ..][0 .. k * n];
            const y = f.y[guard + i * m ..][0 .. m * n];
            // After the first allocation each scratch span has a full page.
            // Guard the real wire reply tail too: a checked host copy alone
            // would conceal a one-word DMA overrun. Never peek on a timeout.
            const w = b.worker.?;
            const seq = w.sequence;
            const end = 16 + y.len * @sizeOf(f32);
            const guarded = f.route != .resident and w.output.bytes.len >= end + 128;
            if (guarded) @memset(w.output.bytes[end..][0..128], 0xa5);
            const start = now();
            if (f.route == .resident) {
                if (!has_resident) return error.MissingResidentDispatch;
                try b.matmulResidentCancelable(std.mem.asBytes(&weights), x, y, shape, cancel);
            } else {
                try b.matmulCancelable(std.mem.asBytes(&weights), x, y, shape, cancel);
            }
            times[i] = now() - start;
            if (times[i] > 750 * ms) return error.UnboundedSubmission;
            if (f.route != .resident and b.worker.?.sequence != seq + 1) return error.WrongRpcCount;
            if (guarded and !std.mem.allEqual(u8, w.output.bytes[end..][0..128], 0xa5)) return error.DmaGuardChanged;
        }
        return times;
    }
};

test "A4 pin matched and mixed Q8 input stream" {
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    sha.update(std.mem.asBytes(&weights));
    for (0..105 + count) |i| {
        const f = if (i < 105) Fixture.init(i, width, .batch) else Fixture.init(1000 + i - 105, (i - 105) % width + 1, .batch);
        sha.update(std.mem.sliceAsBytes(f.x[guard..][0 .. k * f.n]));
    }
    const hash = std.fmt.bytesToHex(sha.finalResult(), .lower);
    try t.expectEqualStrings("1eae79e860d3d2aaad31ee6ff281c7bf38d227919081dcf114a62a54865df574", &hash);
    print("A4 fixture_sha256={s}\n", .{&hash});
}

fn now() u64 {
    return @intCast(std.Io.Clock.awake.now(t.io).nanoseconds);
}

fn transport() !rpc.Mode {
    const loop = t.environ.getPosix("A4_LOOPBACK") != null;
    if (t.environ.getPosix("DSP_LIBRARY_PATH")) |path| {
        if (loop or !std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
        return .hvx128;
    }
    if (!loop) return error.SkipZigTest;
    return .scalar;
}

fn open(mode: rpc.Mode) !Backend {
    var b = try Backend.open(.{ .mode = mode, .threads = 1, .timeout_ms = limit_ms, .cache_bytes = 4096 });
    errdefer b.close() catch {};
    if (mode == .scalar and b.worker.?.lib.lookup(*const anyopaque, "home_q8_skel_handle_invoke") == null) return error.NotLoopback;
    try t.expectEqual(@as(u8, 1), b.effectiveThreads());
    return b;
}

fn close(b: *Backend) !void {
    const start = now();
    try b.close();
    const elapsed = now() - start;
    print("A4 shutdown_ns={d}\n", .{elapsed});
    if (elapsed > 750 * ms or b.available()) return error.UnboundedShutdown;
}

// A4 diagnostic surface: read-only local snapshots of DSP-published counters,
// not another wakeup. Held mask covers compute grants, locks and power votes.
// RES4 must be stamped by the executing resident, not the submitting host.
fn idleStats(b: *Backend, epoch: u64, tid: u64, completed: usize) !void {
    if (!has_trace) return error.MissingResidentTelemetry;
    const s = b.residentStats();
    if (s.kernel_id != 0x34534552 or s.epoch == 0 or s.epoch != epoch or s.tid == 0 or s.tid != tid or s.starts != 1) return error.WrongWorker;
    if (!s.sleeping or s.held_resources != 0 or s.wakes == 0) return error.WorkerNotIdle;
    if (s.submitted != completed or s.executions != completed or s.completed != completed or s.failed != 0 or
        s.slots != 0 or s.quarantined != 0 or s.guard_bad != 0) return error.InvalidAccounting;
}

const Samples = struct {
    raw: [100 * width]u64 = undefined,
    len: usize = 0,
    total: u64 = 0,

    fn record(self: *Samples, values: []const u64) void {
        for (values) |ns| {
            self.raw[self.len] = ns;
            self.len += 1;
            self.total += ns;
        }
    }

    fn report(self: *Samples, route: Route) void {
        std.mem.sort(u64, self.raw[0..self.len], {}, std.sort.asc(u64));
        print("A4 {s} submissions={d} vectors=400 mean_submit_ns={d} mean_vector_ns={d} p50_submit_ns={d} p95_submit_ns={d} max_ns={d}\n", .{
            @tagName(route), self.len, self.total / self.len, self.total / 400, self.raw[self.len / 2 - 1], self.raw[self.len * 95 / 100 - 1], self.raw[self.len - 1],
        });
    }
};

test "A4 compare equal payloads, idle wake, 10000 mixed submissions and bounded shutdown" {
    const mode = try transport();
    probe.installWatchdog();
    _ = std.c.alarm(30);
    defer _ = std.c.alarm(0);
    const start = now();
    var b = try open(mode);
    errdefer b.close() catch {};
    const worker = b.worker.?;
    const handle = worker.handle;
    const resident = has_resident and has_trace and mode == .hvx128;
    print("A4 transport={s} resident={} open_ns={d} timeout_ms={d} order_seed=0xa4030309\n", .{ @tagName(mode), resident, now() - start, limit_ms });
    var order = [_]Route{ .per_op, .batch, .resident };
    const routes = order[0..@as(usize, if (resident) 3 else 2)];
    var rng = std.Random.DefaultPrng.init(0xa4030309);
    var samples: [3]Samples = @splat(.{});
    for (0..105) |i| {
        rng.random().shuffleWithIndex(Route, routes, usize);
        for (routes, 0..) |route, position| {
            var f = Fixture.init(i, width, route);
            const ns = try f.submit(&b, null);
            try f.check(true);
            if (i < 5) continue;
            const values = ns[0..@as(usize, if (route == .per_op) width else 1)];
            samples[@intFromEnum(route)].record(values);
            print("A4 pair={d} order={d} route={s} submit_ns={any}\n", .{ i - 5, position, @tagName(route), values });
        }
    }
    for (routes) |route| samples[@intFromEnum(route)].report(route);
    const route: Route = if (resident) .resident else .batch;
    var pre = Fixture.init(106, 1, route);
    _ = try pre.submit(&b, null);
    try pre.check(true);
    var epoch: u64 = 0;
    var tid: u64 = 0;
    var wakes: u64 = 0;
    if (has_trace and resident) {
        const s = b.residentStats();
        epoch = s.epoch;
        tid = s.tid;
        wakes = s.wakes;
        try idleStats(&b, epoch, tid, 106);
    }
    const idle = now();
    const cpu = std.Io.Clock.cpu_process.now(t.io);
    try std.Io.sleep(t.io, .fromMilliseconds(100), .awake);
    const cpu_ns: u64 = @intCast(cpu.durationTo(std.Io.Clock.cpu_process.now(t.io)).nanoseconds);
    const wall = now() - idle;
    if (cpu_ns > wall / 5) return error.IdleSpin;
    if (has_trace and resident) {
        try idleStats(&b, epoch, tid, 106);
        try t.expectEqual(wakes, b.residentStats().wakes);
    }
    var wake = Fixture.init(107, 1, route);
    const wake_ns = (try wake.submit(&b, null))[0];
    try wake.check(true);
    if (has_trace and resident) try t.expectEqual(wakes + 1, b.residentStats().wakes);
    print("A4 {s} idle_wall_ns={d} idle_host_process_cpu_ns={d} wake_to_result_ns={d} epoch={d} tid={d}\n", .{ @tagName(route), wall, cpu_ns, wake_ns, epoch, tid });
    for (0..count) |i| {
        var f = Fixture.init(1000 + i, i % width + 1, route);
        _ = try f.submit(&b, null);
        try f.check(true);
        if (b.worker != worker or worker.handle != handle) return error.ReopenedSession;
        if (resident) try idleStats(&b, epoch, tid, 108 + i);
    }
    print("A4 {s} mixed={d} N=1..4 retained=true wrong_results=0 guard_changes=0\n", .{ @tagName(route), count });
    try close(&b);
    if (has_trace and resident) try stoppedStats(&b);
    if (mode == .hvx128 and !resident) return error.MissingResidentDispatch;
}

// Hold one real synchronous return inside the driver's function pointer.
// The production owner must escape before the gate opens. No timed sleep
// masquerades as a blocked call; atomic counters observe actual teardown.
const Hold = struct {
    const Counter = std.atomic.Value(u32);
    const Worker = std.meta.Child(std.meta.Child(@FieldType(Backend, "worker")));
    var real: @FieldType(Worker, "api") = undefined;
    var entered: std.atomic.Value(u64) = .init(0);
    var gate: std.Io.Event = .unset;
    var token: Token = .{};
    var abort: bool = false;
    var calls: Counter = .init(0);
    var frees: Counter = .init(0);
    var closes: Counter = .init(0);

    fn invoke(h: u64, method: u32, args: [*]probe.RemoteArg) callconv(.c) c_int {
        _ = calls.fetchAdd(1, .monotonic);
        const rc = real.remote_handle64_invoke(h, method, @ptrCast(args));
        entered.store(now(), .release);
        if (abort) token.cancel();
        gate.waitUncancelable(t.io);
        return rc;
    }

    fn free(p: *anyopaque) callconv(.c) void {
        _ = frees.fetchAdd(1, .monotonic);
        real.rpcmem_free(p);
    }

    fn finish(h: u64) callconv(.c) c_int {
        const rc = real.remote_handle64_close(h);
        if (rc == 0) _ = closes.fetchAdd(1, .release);
        return rc;
    }

    fn arm(b: *Backend, cancel: bool) void {
        gate.reset();
        token = .{};
        abort = cancel;
        calls.store(0, .monotonic);
        closes.store(0, .monotonic);
        frees.store(0, .monotonic);
        entered.store(0, .monotonic);
        const driver = &b.worker.?.api;
        real = driver.*;
        driver.remote_handle64_invoke = @ptrCast(&invoke);
        driver.rpcmem_free = free;
        driver.remote_handle64_close = finish;
    }
};

fn blocked(mode: rpc.Mode, abort: bool) !void {
    var b = try open(mode);
    errdefer b.close() catch {};
    var first = Fixture.init(12001, 1, .batch);
    _ = try first.submit(&b, null);
    try first.check(true);
    Hold.arm(&b, abort);
    defer Hold.gate.set(t.io);
    var outstanding = Fixture.init(12002, 1, .batch);
    const start = now();
    const result = outstanding.submit(&b, if (abort) &Hold.token else null);
    const end = now();
    try t.expectError(if (abort) error.Cancelled else error.RpcTimeout, result);
    const entered = Hold.entered.load(.acquire);
    if (entered < start or entered > end) return error.CallNotBlocked;
    print("A4 transport={s} abort={} blocked_ns={d} submit_to_return_ns={d}\n", .{ @tagName(mode), abort, end - entered, end - start });
    if (end - start > 750 * ms or (if (abort) end - entered > 100 * ms else end - start < limit_ms * ms)) return error.WrongDeadline;
    if (b.available() or Hold.calls.load(.acquire) != 1 or Hold.frees.load(.acquire) != 0 or Hold.closes.load(.acquire) != 0) return error.NotQuarantined;
    try outstanding.check(false);
    try t.expectError(error.Busy, open(mode));
    Hold.gate.set(t.io);
    // Only poll acquisition of the process lease. Never replay the old work.
    const until = now() + 1000 * ms;
    while (true) {
        b = open(mode) catch |err| {
            if (err != error.Busy or now() >= until) return err;
            try std.Io.sleep(t.io, .fromMilliseconds(1), .awake);
            continue;
        };
        break;
    }
    if (Hold.calls.load(.acquire) != 1 or Hold.closes.load(.acquire) != 1 or Hold.frees.load(.acquire) != 3) return error.DuplicateOrLeaked;
    try outstanding.check(false);
    var fresh = Fixture.init(12003, 1, .batch);
    _ = try fresh.submit(&b, null);
    try fresh.check(true);
    try close(&b);
}

test "A4 existing owner escapes a blocked invoke on deadline and abort without reuse, publication or replay" {
    const mode = try transport();
    probe.installWatchdog();
    _ = std.c.alarm(8);
    defer _ = std.c.alarm(0);
    try blocked(mode, false);
    try blocked(mode, true);
}

test "A4 requires DSP resident dispatch with execution, sleep and idle resource evidence" {
    if (!has_resident) return error.MissingResidentDispatch;
    if (!has_trace) return error.MissingResidentTelemetry;
}

fn stoppedStats(b: *Backend) !void {
    const stopped = b.residentStats();
    if (!stopped.teardown_confirmed or stopped.slots != 0 or stopped.quarantined != 0 or
        stopped.held_resources != 0 or stopped.guard_bad != 0) return error.UnconfirmedTeardown;
}

const Abort = struct {
    token: Token = .{},
    fired: u64 = 0,

    fn trigger(self: *Abort) void {
        std.Io.sleep(t.io, .fromMilliseconds(25), .awake) catch return;
        self.fired = now();
        self.token.cancel();
    }
};

// #30309 reported raw wait status 0x2f. Do not equate it with the Hexagon
// AEE_ENOMORE encoding. Faults occur at peek BEFORE dequeue, never by
// replaying an RPC whose submission state is unknown. Count active peeks
// only. A stale completion is delivered while the current slot is live.
test "A4 #30309 single and consecutive peek errors, stale completion and permanent reader loss" {
    if (!has_fault) return error.MissingReaderFaultInjection;
    if (!has_resident or !has_trace) return error.MissingResidentDispatch;
    if (try transport() != .hvx128) return error.SkipZigTest;
    probe.installWatchdog();
    _ = std.c.alarm(8);
    defer _ = std.c.alarm(0);
    var b = try open(.hvx128);
    errdefer b.close() catch {};
    var first = Fixture.init(13000, 1, .resident);
    _ = try first.submit(&b, null);
    try first.check(true);
    const initial = b.residentStats();
    try idleStats(&b, initial.epoch, initial.tid, 1);
    var done: usize = 1;
    for ([_]u32{ 0x2f, 0x8000042f }) |rc| for ([_]u32{ 1, 3, 0 }) |errors| {
        const before = b.residentStats();
        if (errors != 0) try b.injectReaderFault(.{ .peek_rc = rc, .count = errors, .stale = true });
        var f = Fixture.init(13000 + done, 4, .resident);
        const ns = (try f.submit(&b, null))[0];
        try f.check(true);
        done += 1;
        try idleStats(&b, initial.epoch, initial.tid, done);
        const after = b.residentStats();
        try t.expectEqual(before.peek_errors + errors, after.peek_errors);
        try t.expectEqual(before.peek_attempts + errors + 1, after.peek_attempts);
        try t.expectEqual(before.stale_rejected + @as(u64, @intFromBool(errors != 0)), after.stale_rejected);
        if (errors != 0) try t.expectEqual(rc, after.last_peek_rc);
        print("A4 peek=0x{x} errors={d} recovery_ns={d} submitted={d} executed={d}\n", .{ rc, errors, ns, after.submitted, after.executions });
    };
    // At most three retries of a peek that transferred no ownership. Also
    // lose the reader entirely, once with the host timer and once with a
    // cancellation independent of the waiting thread. No completion or
    // teardown ACK is possible before close in these injected cases.
    const Failure = enum { exhaust, timeout, abort };
    for ([_]Failure{ .exhaust, .timeout, .abort }, 0..) |failure, i| {
        const before = b.residentStats();
        if (failure == .exhaust) {
            try b.injectReaderFault(.{ .peek_rc = 0x8000042f, .count = 8 });
        } else {
            try b.injectReaderFault(.{ .lose = true });
        }
        var lost = Fixture.init(13010 + 2 * i, width, .resident);
        var abort: Abort = .{};
        const thread = if (failure == .abort) try std.Thread.spawn(.{}, Abort.trigger, .{&abort}) else null;
        const start = now();
        const result = lost.submit(&b, if (thread != null) &abort.token else null);
        const end = now();
        if (thread) |cancel| cancel.join();
        const elapsed = end - start;
        if (elapsed > 750 * ms) return error.WrongDeadline;
        const dead = b.residentStats();
        switch (failure) {
            .exhaust => {
                try t.expectError(error.RpcFailure, result);
                try t.expectEqual(before.peek_errors + 4, dead.peek_errors);
                try t.expectEqual(before.peek_attempts + 4, dead.peek_attempts);
            },
            .timeout => {
                try t.expectError(error.RpcTimeout, result);
                if (!dead.reader_lost or elapsed < limit_ms * ms) return error.WrongDeadline;
            },
            .abort => {
                try t.expectError(error.Cancelled, result);
                if (!dead.reader_lost or abort.fired < start or abort.fired > end or end - abort.fired > 100 * ms) return error.WrongAbort;
                print("A4 resident abort_ns={d}\n", .{end - abort.fired});
            },
        }
        if (dead.submitted != done + 1 or dead.executions != done or dead.completed != done or dead.failed != 1 or
            dead.quarantined != 1 or dead.slots != 1 or dead.guard_bad != 0) return error.UnaccountedLoss;
        try lost.check(false);
        try t.expectError(error.Busy, open(.hvx128));
        try close(&b);
        try stoppedStats(&b);
        b = try open(.hvx128);
        var fresh = Fixture.init(13011 + 2 * i, width, .resident);
        _ = try fresh.submit(&b, null);
        try fresh.check(true);
        try lost.check(false);
        const restarted = b.residentStats();
        if (restarted.epoch <= before.epoch) return error.StaleEpoch;
        done = 1;
        try idleStats(&b, restarted.epoch, restarted.tid, done);
        print("A4 fault={s} ns={d} failed={d} held={d} old_epoch={d} new_epoch={d}\n", .{ @tagName(failure), elapsed, dead.failed, dead.quarantined, before.epoch, restarted.epoch });
    }
    try close(&b);
    try stoppedStats(&b);
}
