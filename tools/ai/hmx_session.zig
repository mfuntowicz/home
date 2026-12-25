//! Opt-in H5.2C session and H5.2F FFN probes. Only the sleeping host invoker
//! may block in FastRPC. The owner arbitrates deadlines, visibility and ACK.
const std = @import("std");
const rpc = @import("hmx_probe.zig");
const model = @import("mapped_model");
const plan = @import("plan");
const pair = @import("hmx_session_plan.zig");
const wire = @import("hmx_session_wire.zig");
const ffn = pair.Ffn;
const FfnOracle = @import("hmx_ffn.zig").Oracle;
const Io = std.Io;
const allocator = std.heap.smp_allocator;
const Mode = enum { primary, tail, minimum, traffic, controls, ffn, ffn_diagnostic, @"ffn-learned8" };
const Memory = struct {
    rpcmem_alloc2: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    rpcmem_to_fd: *const fn (*anyopaque) callconv(.c) c_int,
    rpcmem_free: *const fn (*anyopaque) callconv(.c) void,
    fastrpc_mmap: *const fn (c_int, c_int, *anyopaque, c_int, usize, c_int) callconv(.c) c_int,
    fastrpc_munmap: *const fn (c_int, c_int, *anyopaque, usize) callconv(.c) c_int,

    fn alloc(mem: Memory, size: usize) ![]u8 {
        const ptr = mem.rpcmem_alloc2(25, 1, size) orelse return error.NoRpcmem;
        if (@intFromPtr(ptr) % model.page != 0) {
            mem.rpcmem_free(ptr);
            return error.Misaligned;
        }
        return @as([*]u8, @ptrCast(ptr))[0..size];
    }
};
extern "c" fn mprotect(addr: *anyopaque, len: usize, prot: c_int) c_int;

fn now(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}

fn hash(bytes: []const u8) [64]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

fn arg(bytes: []u8) rpc.RemoteArg {
    return .{ .buf = .{ .pv = bytes.ptr, .nLen = bytes.len } };
}

fn quarantine(reason: []const u8) noreturn {
    std.debug.print("H5.2C: {s}; retaining session storage through process exit; no replay\n", .{reason});
    std.c._exit(1);
}

const Trace = struct {
    out: *Io.Writer,
    count: u32 = 0,

    fn event(t: *Trace, name: []const u8, data: anytype) void {
        std.json.Stringify.value(.{ .index = t.count, .event = name, .data = data }, .{}, t.out) catch quarantine("lost event");
        t.out.writeByte('\n') catch quarantine("lost separator");
        t.out.flush() catch quarantine("lost log");
        t.count += 1;
    }
};

// A single owner submits one borrowed frame. No argument, allocation or
// worker is recycled until done. The hold gate is a diagnostic *after* a
// real FastRPC call; never an imitation of the DSP or a reader queue.
const Worker = struct {
    sync: Io.Threaded = .init_single_threaded,
    ready: Io.Event = .unset,
    done: Io.Event = .unset,
    release_reply: Io.Event = .unset,
    hold_reply: bool = false,
    invoke: @FieldType(rpc.Api, "remote_handle64_invoke"),
    handle: u64 = 0,
    scalar: u32 = 0,
    args: [*]rpc.RemoteArg = undefined,
    begin_ns: u64 = 0,
    end_ns: u64 = 0,
    thread: std.Thread.Id = 0,
    rc: c_int = 0,

    fn run(w: *Worker) void {
        const io = w.sync.io();
        w.thread = std.Thread.getCurrentId();
        while (true) {
            w.ready.waitUncancelable(io);
            w.ready.reset();
            if (w.scalar == 0) return;
            w.begin_ns = now(io);
            w.rc = w.invoke(w.handle, w.scalar, w.args);
            w.end_ns = now(io);
            if (w.hold_reply) w.release_reply.waitUncancelable(io);
            w.done.set(io);
        }
    }

    fn wait(w: *Worker, event: *Io.Event, deadline: u64) !void {
        const io = w.sync.io();
        const remaining = deadline -| now(io);
        if (remaining == 0) return error.DeadlineExceeded;
        event.waitTimeout(io, .{ .duration = .{ .clock = .awake, .raw = .fromNanoseconds(remaining) } }) catch
            return error.DeadlineExceeded;
    }
};

const Link = struct {
    trace: Trace,
    api: rpc.Api,
    mem: Memory,
    worker: Worker,

    fn io(l: *Link) Io {
        return l.worker.sync.io();
    }
};
const Region = struct { bytes: []u8 = &.{}, fd: c_int = -1, mapped: bool = false };
const Attempt = struct { ticket: plan.Request, dispatched: bool = false, cancelled: bool = false };
const Session = struct {
    link: *Link,
    handle: u64,
    mode: u32,
    epoch: u64,
    id: u64,
    negotiated: bool = false,
    registered: u32 = 0,
    regions: [7]Region = @splat(.{}),
    allocated: u32 = 0,
    cpu: ?struct { index: u32, access: u64 } = null,
    pending: ?Attempt = null,
    invalid: bool = false,
    committed: u32 = 0,
    last: plan.Request = std.mem.zeroes(plan.Request),
    close_claimed: std.atomic.Value(bool) = .init(false),
    closed: Io.Event = .unset,
    joined: Io.Event = .unset,
    close_callers: [2]std.Thread = undefined,
    owner: Io.Mutex = .init,

    fn open(link: *Link, mode: u32, epoch: u64, id: u64) !Session {
        _ = std.c.alarm(60);
        var handle: u64 = 0;
        const rc = link.api.remote_handle64_open(rpc.uri, &handle);
        link.trace.event("open", .{ .epoch = epoch, .session_id = id, .mode = mode, .rc = rc });
        if (rc != 0) return error.OpenFailed;
        return .{ .link = link, .handle = handle, .mode = mode, .epoch = epoch, .id = id };
    }

    fn header(s: *Session, op: u32) wire.Header {
        return .{ .op = op, .epoch = s.epoch, .session_id = s.id, .mode = s.mode };
    }

    fn clock(s: *Session) u64 {
        return now(s.link.io());
    }

    fn isFfn(s: *const Session) bool {
        return s.mode == wire.ffn_mode or s.mode == wire.ffn_diagnostic_mode or s.mode == wire.ffn_learned8_mode;
    }

    fn accept(s: *Session, id: u64, n: u32, timeout_ns: u64, plan_id: u64) !plan.Request {
        if (s.invalid or s.close_claimed.load(.acquire) or s.registered == 0 or s.pending != null) return error.NotAvailable;
        const stamp = s.clock();
        const graph = s.mode == wire.graph_mode or s.isFfn();
        const request = plan.Request{
            .plan_id = plan_id, .session_id = s.id, .epoch = s.epoch, .sequence_id = 51,
            .sequence_no = s.last.sequence_no + 1, .generation = if (graph) s.epoch + s.last.sequence_no + 1 else id,
            .request_id = id, .start_position = s.committed, .valid_tokens = n,
            .cancel_token = if (graph) id - 12 else id, .deadline_ns = stamp + timeout_ns,
        };
        if (graph) _ = try plan.decode(plan.Request, std.mem.asBytes(&request));
        if (id <= s.last.request_id or request.generation <= s.last.generation) return error.StaleGeneration;
        s.pending = .{ .ticket = request };
        s.link.trace.event("accept", .{ .request = request, .at_ns = stamp });
        return request;
    }

    fn cancelBeforeDispatch(s: *Session, id: u64, token: u64) void {
        const active = if (s.pending) |*p| p else s.fail("StaleCancellation");
        if (active.dispatched or active.cancelled or active.ticket.cancel_token != token or active.ticket.request_id != id)
            s.fail("StaleCancellation");
        active.cancelled = true;
        s.link.trace.event("cancel", .{ .at_ns = s.clock(), .cancel_token = token, .thread = std.Thread.getCurrentId() });
    }

    fn resolve(s: *Session, status: []const u8) void {
        const q = (s.pending orelse quarantine("duplicate resolution")).ticket;
        const stamp = s.clock();
        const ok = std.mem.eql(u8, status, "ok");
        if (ok and (s.invalid or stamp >= q.deadline_ns)) {
            s.invalidate("DeadlineExceeded");
            quarantine("late publication");
        }
        if (ok) {
            s.last = q;
            if (s.mode != wire.traffic_mode) s.committed += q.valid_tokens;
        } else {
            // Cancelled identities cannot be accepted again; the committed
            // sequence and prefix are unchanged until an acknowledged success.
            s.last.generation = q.generation;
            s.last.request_id = q.request_id;
        }
        s.pending = null;
        s.link.trace.event("resolve", .{ .request_id = q.request_id, .generation = q.generation,
            .status = status, .at_ns = stamp, .published = ok });
    }

    fn invalidate(s: *Session, reason: []const u8) void {
        s.invalid = true;
        s.link.trace.event("quarantine", .{ .epoch = s.epoch, .mapped = s.registered, .at_ns = s.clock(),
            .thread = std.Thread.getCurrentId(), .position = s.committed });
        if (s.pending != null) s.resolve(reason);
    }

    fn fail(s: *Session, reason: []const u8) noreturn {
        s.invalidate(reason);
        quarantine(reason);
    }

    fn invoke(s: *Session, scalar: u32, args: []rpc.RemoteArg, request: anytype, reply: anytype) !void {
        const w = &s.link.worker;
        const deadline = if (s.pending) |attempt| attempt.ticket.deadline_ns else s.clock() + 10_000_000_000;
        const submit = s.clock();
        if (submit >= deadline) s.fail("DeadlineExceeded");
        if (s.pending) |*attempt| {
            const op = if (@TypeOf(request.*) == wire.Call) request.h.op else s.fail("unexpected outstanding ticket");
            if (attempt.cancelled or !std.meta.eql(attempt.ticket, request.request) or
                (if (attempt.dispatched) op != wire.ack else op != wire.execute and op != wire.echo))
                s.fail("replayed or foreign request");
            attempt.dispatched = true;
        }
        w.scalar = scalar;
        w.handle = s.handle;
        w.args = args.ptr;
        _ = std.c.alarm(30);
        w.ready.set(s.link.io());
        w.wait(&w.done, deadline) catch {
            s.invalidate("DeadlineExceeded");
            if (!w.hold_reply) quarantine("uncertain transport timeout");
            // Controlled withheld reply: the owner has *already* resolved the
            // deadline. Only a drained worker and confirmed detach allow free.
            // Both callers start while the live RPC frame is still held.
            // The first must wait for the owner; the other joins its close.
            for (&s.close_callers) |*thread|
                thread.* = std.Thread.spawn(.{}, Session.close, .{s}) catch quarantine("close thread");
            w.wait(&s.joined, s.clock() + 3_000_000_000) catch quarantine("no concurrent close");
            s.link.trace.event("joining", .{ .epoch = s.epoch, .retained = s.allocated });
            w.release_reply.set(s.link.io());
            w.wait(&w.done, s.clock() + 3_000_000_000) catch quarantine("worker not quiescent");
        };
        const returned = s.clock();
        w.done.reset();
        const tx = std.fmt.bytesToHex(std.mem.asBytes(request).*, .lower);
        const rx = std.fmt.bytesToHex(std.mem.asBytes(reply).*, .lower);
        var sizes: [5]usize = undefined;
        for (args, 0..) |a, i| sizes[i] = a.buf.nLen;
        s.link.trace.event("rpc", .{ .scalar = scalar, .sizes = sizes[0..args.len], .request = @as([]const u8, &tx),
            .reply = @as([]const u8, &rx), .submit_ns = submit, .worker_ns = w.begin_ns, .completed_ns = w.end_ns,
            .returned_ns = returned, .thread = w.thread, .rc = w.rc });
        if (w.rc != 0) s.fail("UncertainTransport");
        if (w.hold_reply) {
            w.hold_reply = false;
            w.release_reply.reset();
            if (!s.invalid or s.pending != null) s.fail("missed watchdog control");
            return error.LateReply;
        }
        if (returned >= deadline) s.fail("DeadlineExceeded");
    }

    fn call(s: *Session, comptime T: type, command: anytype, expected: u32) !T {
        var req = command;
        var reply = std.mem.zeroes(T);
        var args = [_]rpc.RemoteArg{ arg(std.mem.asBytes(&req)), arg(std.mem.asBytes(&reply)) };
        try s.invoke(wire.scalar, &args, &req, &reply);
        const b = &reply.base;
        const q = if (@TypeOf(command) == wire.Call) command.request else std.mem.zeroes(plan.Request);
        if (!std.mem.eql(u8, std.mem.asBytes(&req), std.mem.asBytes(&command)) or !std.meta.eql(b.h, command.h) or
            b.arch != 75 or b.input_bytes != @sizeOf(@TypeOf(req)) or b.request_id != q.request_id or
            b.generation != q.generation or b.status == 7) s.fail("StaleCompletion");
        if (b.status != expected) s.fail("UnexpectedDispatchStatus");
        if (command.h.op == wire.register and b.status == 0) s.registered = s.allocated;
        if (command.h.op == wire.close and b.status == 0) s.registered = 0;
        if (b.mapped != s.registered) s.fail("unexpected live maps");
        return reply;
    }

    fn negotiate(s: *Session) !plan.Session {
        const result = try s.call(wire.Caps, wire.Call{ .h = s.header(wire.negotiate) }, 0);
        s.negotiated = true;
        const caps = try plan.decode(plan.Session, std.mem.asBytes(&result.session));
        if (caps.epoch != s.epoch or caps.session_id != s.id or caps.arch != 75 or caps.device_id != 75 or
            caps.capabilities != 3 or caps.max_mappings < pair.capacities.len or caps.max_ops < 2 or caps.max_tensors < 5)
            return error.CapabilityMismatch;
        return caps;
    }

    fn map(s: *Session, reg: anytype, size: u32, writable: bool) !void {
        if (s.allocated >= 7 or size == 0 or size % model.page != 0 or size > model.segment_limit) return error.InvalidCapacity;
        const i = s.allocated;
        const r = &s.regions[i];
        r.bytes = try s.link.mem.alloc(size);
        s.allocated += 1;
        r.fd = s.link.mem.rpcmem_to_fd(r.bytes.ptr);
        if (r.fd < 0) return error.InvalidFd;
        for (s.regions[0..i]) |p| {
            const base = @intFromPtr(r.bytes.ptr);
            const prior = @intFromPtr(p.bytes.ptr);
            if (p.fd == r.fd or (if (base < prior) prior - base < size else base - prior < p.bytes.len)) s.fail("aliased allocation");
        }
        const rc = s.link.mem.fastrpc_mmap(3, r.fd, r.bytes.ptr, 0, size, 3); // cDSP / FASTRPC_MAP_FD_DELAYED
        s.link.trace.event("map", .{ .index = i, .fd = r.fd, .bytes = size, .rc = rc });
        if (rc != 0) return error.MapFailed;
        r.mapped = true;
        reg.mappings[i] = pair.mapping(i, s.epoch, size, writable);
        reg.fds[i] = @intCast(r.fd);
    }

    fn sync(s: *Session, index: u32, flags: u64) void {
        const finish = flags & 4 != 0;
        if (s.cpu) |held| {
            if (!finish or index != held.index or flags != (held.access | 4)) s.fail("wrong handoff");
        } else if (finish) s.fail("unowned buffer");
        const linux = std.os.linux;
        const rc = linux.errno(linux.ioctl(s.regions[index].fd, 0x40086200, @intFromPtr(&flags)));
        s.link.trace.event("sync", .{ .index = index, .flags = flags, .rc = @backingInt(rc) });
        if (rc != .SUCCESS) s.fail("cache handoff failed");
        s.cpu = if (finish) null else .{ .index = index, .access = flags };
    }

    fn close(s: *Session) void {
        const io = s.link.io();
        if (s.close_claimed.swap(true, .acq_rel)) {
            s.joined.set(io);
            s.link.worker.wait(&s.closed, s.clock() + 15_000_000_000) catch quarantine("close join timed out");
            return;
        }
        s.owner.lockUncancelable(io);
        defer s.owner.unlock(io);
        defer s.closed.set(io);
        _ = std.c.alarm(20);
        if (s.pending != null) s.fail("unresolved turn at close");
        if (s.cpu) |held| s.sync(held.index, held.access | 4);
        if (s.negotiated) _ = s.call(wire.Reply, wire.Call{ .h = s.header(wire.close) }, 0) catch quarantine("detach failed");
        while (s.allocated != 0) {
            const i = s.allocated - 1;
            const r = &s.regions[i];
            if (r.mapped) {
                if (s.isFfn() and i == ffn.scratch and mprotect(r.bytes.ptr, r.bytes.len, 3) != 0)
                    quarantine("could not restore detached scratch");
                if (s.mode == wire.traffic_mode) {
                    s.sync(i, 3);
                    @memset(r.bytes, 0);
                    s.sync(i, 7);
                }
                const rc = s.link.mem.fastrpc_munmap(3, r.fd, r.bytes.ptr, r.bytes.len);
                s.link.trace.event("unmap", .{ .index = i, .fd = r.fd, .bytes = r.bytes.len, .rc = rc });
                if (rc != 0) quarantine("unconfirmed unmap");
            }
            s.link.mem.rpcmem_free(r.bytes.ptr);
            r.* = .{};
            s.allocated = i;
        }
        const rc = s.link.api.remote_handle64_close(s.handle);
        s.link.trace.event("close", .{ .epoch = s.epoch, .rc = rc, .live_slots = s.allocated });
        if (rc != 0) quarantine("unconfirmed close");
    }
};

// Integer ramps exercise every panel row and channel. Each K2048 row
// contains +/-127 exactly, so the existing integer kernel uses dx = 1.
fn fillInput(bytes: []u8, start: u32) void {
    const x: []f32 = @alignCast(std.mem.bytesAsSlice(f32, bytes));
    for (x, 0..) |*v, i| {
        const code: i32 = @intCast(((start + i / pair.k) * 17 + (i % pair.k) * 31) % 255);
        v.* = @floatFromInt(code - 127);
    }
}

fn finite(bytes: []const u8) bool {
    const values: []const u32 = @alignCast(std.mem.bytesAsSlice(u32, bytes));
    for (values) |v| if ((v & 0x7f800000) == 0x7f800000) return false;
    return true;
}

const References = struct {
    storage: []u8 = &.{},
    weights: [2][64]u8 = undefined,

    fn result(ref: *const References, start: u32, n: u32, i: usize) []u8 {
        // Pack by panel then by product, with independent guard lines.
        // The second method-6 call for a panel must not poison an already
        // computed result from the next panel of the first product.
        const guard_index = 2 * (start / (pair.panel - 128)) + i;
        const offset = (2 * start + i * n) * pair.m * 4 + guard_index * 128;
        return ref.storage[offset..][0 .. n * pair.m * 4];
    }

    // Independent plain method 6, before opening the mapped graph. Pack
    // directly twice from the same GGUF, never memcpy a packed weight.
    fn run(ref: *References, link: *Link, inv: *model.Inventory, oracle: []f32, total: u32) !void {
        var s = try Session.open(link, 0, 0, 0);
        defer s.close();
        ref.storage = try link.mem.alloc(total * pair.m * 8 + model.page);
        errdefer link.mem.rpcmem_free(ref.storage.ptr);
        const w = try link.mem.alloc(pair.w_bytes + model.page);
        defer link.mem.rpcmem_free(w.ptr);
        const x = try link.mem.alloc(pair.panel * pair.k * 4 + model.page);
        defer link.mem.rpcmem_free(x.ptr);
        var sequence: u32 = 0;
        for (0..2) |i| {
            var weight = inv.weights[i + 16];
            weight.offset = 0;
            @memset(w[pair.w_bytes..], 0xa5);
            try weight.pack(w, oracle);
            ref.weights[i] = hash(w[0..pair.w_bytes]);
            var start: u32 = 0;
            while (start < total) {
                const n = try plan.nextPanel(pair.panel, total - start);
                sequence += 1;
                var req = wire.Control{ .sequence = sequence, .n = n };
                const expected = req;
                var p = std.mem.zeroes(wire.ControlReply);
                const xb = n * pair.k * 4;
                fillInput(x[0..xb], start);
                @memset(x[xb..], 0xa5);
                const input_hash = hash(x[0..xb]);
                const y = ref.result(start, n, i);
                @memset(y, 0xff);
                @memset(y.ptr[y.len..][0..128], 0xa5);
                var args = [_]rpc.RemoteArg{ arg(std.mem.asBytes(&req)), arg(w[0..pair.w_bytes]), arg(x[0..xb]),
                    arg(std.mem.asBytes(&p)), arg(y) };
                try s.invoke(wire.m6, &args, &req, &p);
                const h = p.hap;
                if (!std.meta.eql(req, expected) or h.sequence != sequence or h.version != 1 or h.arch != 75 or
                    h.status != 0 or h.lock_rc != 0 or h.unlock_rc != 0 or h.sample_bits != 0x31494d48 or
                    p.checked != n * pair.m or p.reused != @intFromBool(sequence != 1) or !finite(y))
                    return error.MethodSixFailed;
                if (!std.mem.allEqual(u8, w[pair.w_bytes..], 0xa5) or !std.mem.allEqual(u8, x[xb..], 0xa5) or
                    !std.mem.allEqual(u8, y.ptr[y.len..][0..128], 0xa5) or !std.meta.eql(input_hash, hash(x[0..xb])) or
                    !std.meta.eql(ref.weights[i], hash(w[0..pair.w_bytes]))) return error.ReferenceMutation;
                const output_hash = hash(y);
                link.trace.event("reference", .{ .tensor = weight.source.name, .start = start, .n = n,
                    .input_sha256 = @as([]const u8, &input_hash), .sha256 = @as([]const u8, &output_hash),
                    .packed_sha256 = @as([]const u8, &ref.weights[i]) });
                start += n;
            }
        }
    }
};

fn registerWeights(s: *Session, reg: *wire.Registration, inv: *model.Inventory, oracle: []f32, ref: *const References) ![2]u32 {
    _ = std.c.alarm(120);
    var samples: [2]u32 = undefined;
    var at: usize = 0;
    for (0..pair.activation) |index| {
        const segment: u32 = @intCast(index);
        s.sync(segment, 3);
        const arena = s.regions[index].bytes;
        while (at < inv.count and inv.weights[at].mapping == index) : (at += 1) {
            const w = &inv.weights[at];
            try w.pack(arena, oracle);
            var packed_hash: [64]u8 = undefined;
            const used = at == 16 or at == 17;
            if (used) {
                const i = at - 16;
                const view = &reg.image.tensors[i];
                packed_hash = hash(arena[w.offset..][0..w.extent]);
                if (w.key.name_id != view.name_id or w.key.generation != s.epoch or w.key.transform != 0 or
                    w.mapping != view.mapping or w.offset != view.offset or w.extent != view.extent or
                    !std.meta.eql(packed_hash, ref.weights[i])) return error.WrongWeight;
                samples[i] = w.samples;
            }
            s.link.trace.event("pack", .{ .tensor = w.source.name, .name_id = w.key.name_id, .mapping = w.mapping,
                .offset = w.offset, .extent = w.extent, .samples = w.samples,
                .packed_sha256 = if (used) @as([]const u8, &packed_hash) else null });
        }
        s.sync(segment, 7);
        const rc = mprotect(arena.ptr, arena.len, 1);
        s.link.trace.event("readonly", .{ .index = index, .rc = rc });
        if (rc != 0) return error.ProtectionFailed;
    }
    if (at != model.body_ops) return error.IncompleteInventory;
    s.sync(pair.activation, 3);
    @memset(s.regions[pair.activation].bytes, 0xa5);
    s.sync(pair.activation, 7);
    const seal = try s.call(wire.Seal, reg.*, 0);
    if (!std.meta.eql(seal.samples, samples) or !std.meta.eql(seal.digest, reg.image.header.digest)) s.fail("BadRegistration");
    s.sync(pair.activation, 1);
    const activation = s.regions[pair.activation].bytes;
    if (!std.mem.allEqual(u8, activation, 0xa5)) s.fail("WriteBeforeValidation");
    s.link.trace.event("untouched", .{ .bytes = activation.len });
    s.sync(pair.activation, 5);
    for (inv.weights[0..inv.count]) |*w| w.sealed = true;
    return samples;
}

fn graphTurn(s: *Session, graph: *const plan.Validated, inv: *const model.Inventory, samples: [2]u32,
    ref: *const References, n: u32) !void {
    const io = s.link.io();
    s.owner.lockUncancelable(io);
    defer s.owner.unlock(io);
    if (s.invalid or s.close_claimed.load(.acquire)) return error.NotAvailable;
    const start = s.committed;
    if (start != 0) _ = try s.call(wire.Reply, wire.Call{ .h = s.header(wire.check) }, 0);
    for (graph.mappings, 0..) |binding, i| {
        const live = s.regions[i];
        if (!live.mapped or !std.meta.eql(binding, pair.mapping(@intCast(i), s.epoch, @intCast(live.bytes.len), i == pair.activation)))
            return error.BindingMismatch;
    }
    for ([_]u32{ 17, 18 }) |id| _ = try inv.lookup(id, s.epoch);
    const arena = s.regions[pair.activation].bytes;
    const xb = n * pair.k * 4;
    const yb = n * pair.m * 4;
    const x = arena[pair.x_offset..][0..xb];
    const guards = [_][]u8{ arena[0..pair.x_offset], arena[pair.x_offset + xb .. pair.y_offsets[0]],
        arena[pair.y_offsets[0] + yb .. pair.y_offsets[1]], arena[pair.y_offsets[1] + yb ..] };
    s.sync(pair.activation, 3);
    for (guards) |g| @memset(g, 0xa5);
    for (pair.y_offsets) |offset| @memset(arena[offset..][0..yb], 0xff);
    fillInput(x, start);
    const before = hash(x);
    const word = std.mem.readInt(u32, x[0..4], .little);
    s.sync(pair.activation, 7);
    s.link.trace.event("input", .{ .bytes = xb, .sha256 = @as([]const u8, &before) });
    const ticket = try s.accept(100 + s.last.sequence_no, n, 5_000_000_000, 42);
    const reply = try s.call(wire.Execution, wire.Call{ .h = s.header(wire.execute), .request = ticket }, 0);
    reply.validate(graph, ticket, samples, word) catch |err| s.fail(@errorName(err));
    s.sync(pair.activation, 1);
    const after = hash(x);
    if (!std.meta.eql(before, after)) s.fail("InputMutation");
    var lengths: [4]usize = undefined;
    for (guards, 0..) |g, i| {
        if (!std.mem.allEqual(u8, g, 0xa5)) s.fail("GuardChanged");
        lengths[i] = g.len;
    }
    s.link.trace.event("guards", .{ .checked_bytes = lengths, .changed_bytes = @as(u32, 0),
        .input_sha256 = @as([]const u8, &after) });
    for (pair.y_offsets, 0..) |offset, i| {
        const y = arena[offset..][0..yb];
        const expected = ref.result(start, n, i);
        if (!finite(y) or !std.mem.eql(u8, y, expected)) s.fail("ProjectionMismatch");
        const digest = hash(y);
        s.link.trace.event("readback", .{ .slot = i + 3, .offset = offset, .bytes = y.len,
            .compared_words = y.len / 4, .sha256 = @as([]const u8, &digest) });
    }
    s.sync(pair.activation, 5);
    _ = try s.call(wire.Reply, wire.Call{ .h = s.header(wire.ack), .request = ticket }, 0);
    s.resolve("ok");
}

fn pairTrial(link: *Link, path: []const u8, total: u32) !void {
    const epoch = now(link.io());
    var file = try model.load(link.io(), path);
    defer file.deinit();
    var inv = try model.Inventory.init(&file, epoch, false);
    if (inv.activation != pair.activation or !std.mem.eql(u32, inv.capacities[0..pair.activation], pair.capacities[0..pair.activation]))
        return error.WrongInventory;
    const source = try inv.sourceWitness();
    link.trace.event("model", .{ .epoch = epoch, .sha256 = model.sha256, .bytes = file.fileSize(), .source = source,
        .count = inv.count, .tokens = total, .transform = 0 });
    const oracle = try allocator.alloc(f32, inv.oracle_floats);
    defer allocator.free(oracle);
    var refs: References = .{};
    try refs.run(link, &inv, oracle, total);
    defer link.mem.rpcmem_free(refs.storage.ptr);
    var s = try Session.open(link, wire.graph_mode, epoch, epoch + 1);
    defer s.close();
    const caps = try s.negotiate();
    var reg = wire.Registration{ .h = s.header(wire.register) };
    for (pair.capacities, 0..) |size, i| try s.map(&reg, size, i == pair.activation);
    var graph = try pair.compile(caps, &reg.mappings, &reg.image);
    defer graph.deinit();
    const samples = try registerWeights(&s, &reg, &inv, oracle, &refs);
    while (s.committed < total)
        try graphTurn(&s, &graph, &inv, samples, &refs, try plan.nextPanel(caps.max_tokens, total - s.committed));
    const witness = try inv.sourceWitness();
    if (witness != source) return error.SourceMutation;
    link.trace.event("witness", .{ .source = witness, .committed = s.committed });
}

fn registerFfn(s: *Session, reg: *wire.FfnRegistration, inv: *model.Inventory, ref: *FfnOracle) !void {
    _ = std.c.alarm(120);
    const tmp = try allocator.create(FfnOracle.Workspace);
    defer allocator.destroy(tmp);
    const oracle = try allocator.alloc(f32, inv.weights[reg.image.weights.len].oracle_offset);
    defer allocator.free(oracle);
    try ref.init(inv);
    var at: usize = 0;
    for (0..ffn.scratch) |index| {
        const segment: u32 = @intCast(index);
        s.sync(segment, 3);
        const arena = s.regions[index].bytes;
        var used: usize = 0;
        while (at < reg.image.weights.len and reg.image.weights[at].mapping == index) : (at += 1) {
            const w = &inv.weights[at];
            const extent: u32 = if (at < 2 * ffn.layers) pair.w_bytes else ffn.down_bytes;
            if (w.mapping != index or w.offset != reg.image.weights[at].offset or w.offset != used or w.extent != extent or
                w.key.name_id != at + 1 or w.key.generation != s.epoch or w.key.scale_group != reg.image.scale_group or
                w.key.transform != reg.image.transform or w.key.packing_revision != reg.image.packing_revision or
                !std.meta.eql(w.key.model_sha256, reg.image.model_sha256)) return error.WrongWeight;
            try w.pack(arena, oracle);
            try ref.observe(tmp, at, arena[w.offset..][0..w.extent]);
            used += w.extent;
            s.link.trace.event("pack", .{ .tensor = w.source.name, .name_id = w.key.name_id, .mapping = w.mapping,
                .offset = w.offset, .extent = w.extent, .samples = w.samples });
        }
        if (index + 1 == ffn.scratch) {
            for (ref.norms) |norms| {
                for (norms) |gamma| {
                    const bytes = std.mem.sliceAsBytes(gamma);
                    @memcpy(arena[used..][0..bytes.len], bytes);
                    used += bytes.len;
                }
            }
        }
        if (used != arena.len) return error.WrongInventory;
        s.sync(segment, 7);
        if (mprotect(arena.ptr, arena.len, 1) != 0) return error.ProtectionFailed;
    }
    if (at != reg.image.weights.len) return error.IncompleteInventory;
    const private = s.regions[ffn.scratch].bytes;
    // Keep host access disabled until confirmed DSP detach, including
    // throughout all timed RPCs, guard checks and CPU comparisons.
    if (mprotect(private.ptr, private.len, 0) != 0) return error.ProtectionFailed;
    s.link.trace.event("private", .{ .index = ffn.scratch, .bytes = private.len, .prot = 0 });
    const seal = try s.call(wire.Seal, reg.*, 0);
    if (seal.samples[0] != inv.weights[0].samples or seal.samples[1] != inv.weights[at - 1].samples or
        !std.meta.eql(seal.digest, reg.image.digest)) s.fail("BadRegistration");
    for (inv.weights[0..at]) |*w| w.sealed = true;
}

fn ffnTurn(s: *Session, inv: *const model.Inventory, image: *const ffn.Inventory, ref: *const FfnOracle, layer: u32) !void {
    const io = s.link.io();
    s.owner.lockUncancelable(io);
    defer s.owner.unlock(io);
    const ids = [_]u32{ 2 * layer + 1, 2 * layer + 2, 2 * ffn.layers + layer + 1 };
    var samples: [3]u32 = undefined;
    for (ids, &samples) |id, *sample| sample.* = (try inv.lookup(id, s.epoch)).samples;
    const arena = s.regions[pair.activation].bytes;
    const x = arena[pair.x_offset..][0..ffn.io_bytes];
    const y = arena[ffn.out_offset..][0..ffn.io_bytes];
    const diagnostic = s.mode == wire.ffn_diagnostic_mode;
    const taps = arena[ffn.capture_offset..][0 .. if (diagnostic) ffn.capture_bytes else 0];
    const guards = [_][]u8{ arena[0..pair.x_offset], arena[pair.x_offset + x.len .. ffn.out_offset],
        arena[ffn.out_offset + y.len .. ffn.capture_offset], arena[ffn.capture_offset + taps.len ..] };
    s.sync(pair.activation, 3);
    for (guards) |g| @memset(g, 0xa5);
    ref.fill(x);
    const before = hash(x);
    @memset(y, 0xff);
    @memset(taps, 0xff);
    s.sync(pair.activation, 7);
    const ticket = try s.accept(100 + s.last.sequence_no, ffn.tokens, 5_000_000_000, ffn.base_id + layer);
    const reply = try s.call(wire.FfnExecution, wire.Call{ .h = s.header(wire.execute), .request = ticket }, 0);
    reply.validate(image, ticket, samples) catch |err| s.fail(@errorName(err));
    s.sync(pair.activation, 1);
    if (!std.meta.eql(before, hash(x))) s.fail("InputMutation");
    for (guards) |g| if (!std.mem.allEqual(u8, g, 0xa5)) s.fail("GuardChanged");
    const expected = ref.compare(layer, y) catch |err| s.fail(@errorName(err));
    const actual = hash(y);
    const metrics = expected.metrics;
    if (diagnostic) {
        const stages = ref.diagnostics(layer, taps, metrics) catch |err| s.fail(@errorName(err));
        s.link.trace.event("ffn_diagnostic", .{ .layer = layer, .timed = false, .input_sha256 = @as([]const u8, &before),
            .output_sha256 = @as([]const u8, &actual), .stages = stages });
    }
    s.sync(pair.activation, 5);
    s.link.trace.event("ffn", .{ .layer = layer, .compared_words = metrics.compared_words, .input_sha256 = @as([]const u8, &before),
        .cpu_sha256 = @as([]const u8, &expected.cpu_sha256), .output_sha256 = @as([]const u8, &actual),
        .finite = metrics.finite, .max_abs_error = metrics.max_abs_error, .relative_l2 = metrics.relative_l2,
        .cosine = metrics.cosine, .first_divergence = metrics.first_divergence });
    _ = try s.call(wire.Reply, wire.Call{ .h = s.header(wire.ack), .request = ticket }, 0);
    s.resolve("ok");
}

fn learned8Turn(s: *Session, image: *const ffn.Inventory) !void {
    const io = s.link.io();
    s.owner.lockUncancelable(io);
    defer s.owner.unlock(io);
    const arena = s.regions[pair.activation].bytes;
    s.sync(pair.activation, 3);
    @memset(arena, 0xa5);
    const capture = arena[ffn.capture_offset..][0..ffn.capture_bytes];
    const packet = try Io.Dir.cwd().readFile(io, "request.bin", capture);
    if (packet.len < 512 or std.mem.readInt(u32, packet[8..12], .little) != packet.len) return error.BadChallenge;
    const nonce = std.mem.readInt(u32, packet[12..16], .little);
    const requested = std.mem.readInt(u32, packet[28..32], .little);
    if (requested != wire.ffn_mode and requested != wire.ffn_learned8_mode) return error.Unsupported;
    const header = packet[0..128].*;
    const request_hash = hash(packet);
    s.sync(pair.activation, 7);
    const ticket = try s.accept(100, ffn.tokens, 5_000_000_000, ffn.base_id);
    const reply = try s.call(wire.FfnExecution, wire.Call{ .h = s.header(wire.execute), .request = ticket }, 0);
    reply.validateLearned8(image, ticket, packet.len, nonce, requested) catch |err| s.fail(@errorName(err));
    s.sync(pair.activation, 1);
    if (!std.mem.allEqual(u8, arena[0..ffn.capture_offset], 0xa5) or
        !std.mem.allEqual(u8, arena[ffn.capture_offset + packet.len ..], 0xa5) or
        !std.mem.eql(u8, &header, packet[0..128])) s.fail("GuardChanged");
    const reply_hash = hash(packet);
    const file = Io.Dir.cwd().createFile(io, "reply.bin", .{ .exclusive = true }) catch s.fail("NoDiagnosticFile");
    defer file.close(io);
    file.writeStreamingAll(io, packet) catch s.fail("LostDiagnostic");
    s.link.trace.event("learned8", .{ .request_sha256 = @as([]const u8, &request_hash),
        .reply_sha256 = @as([]const u8, &reply_hash), .bytes = packet.len });
    s.sync(pair.activation, 5);
    _ = try s.call(wire.Reply, wire.Call{ .h = s.header(wire.ack), .request = ticket }, 0);
    s.resolve("ok");
}

fn ffnTrial(link: *Link, path: []const u8, mode: Mode) !void {
    const diagnostic = mode == .ffn_diagnostic;
    const learned = mode == .@"ffn-learned8";
    const epoch = now(link.io());
    var file = try model.load(link.io(), path);
    defer file.deinit();
    var inv = try model.Inventory.init(&file, epoch, false);
    const source = try inv.sourceWitness();
    link.trace.event("model", .{ .epoch = epoch, .sha256 = model.sha256, .bytes = file.fileSize(),
        .source = source, .count = 3 * ffn.layers, .tokens = ffn.tokens, .transform = 0 });
    const variant: u32 = if (learned) wire.ffn_learned8_mode else if (diagnostic) wire.ffn_diagnostic_mode else wire.ffn_mode;
    var s = try Session.open(link, variant, epoch, epoch + 1);
    defer s.close();
    const caps = try s.negotiate();
    if (caps.max_ops < 7 or caps.max_tokens != ffn.tokens or caps.max_tensors < 5 * ffn.layers + 8) return error.CapabilityMismatch;
    var reg = wire.FfnRegistration{ .h = s.header(wire.register), .image = ffn.image() };
    for (0..ffn.sizes.len) |i| try s.map(&reg, ffn.capacity(i, diagnostic or learned), i >= ffn.scratch);
    const ref = try allocator.create(FfnOracle);
    defer allocator.destroy(ref);
    ref.taps = if (diagnostic) try allocator.alloc(FfnOracle.Taps, ffn.layers) else &.{};
    defer allocator.free(ref.taps);
    try registerFfn(&s, &reg, &inv, ref);
    if (learned) {
        try learned8Turn(&s, &reg.image);
    } else {
        try ffnTurn(&s, &inv, &reg.image, ref, 8);
        for (0..ffn.layers) |layer| try ffnTurn(&s, &inv, &reg.image, ref, @intCast(layer));
    }
    if (try inv.sourceWitness() != source) return error.SourceMutation;
}

fn registerEcho(s: *Session) !void {
    _ = try s.negotiate();
    var reg = wire.Registration{ .h = s.header(wire.register) };
    try s.map(&reg, model.page, true);
    _ = try s.call(wire.Seal, reg, 0);
    // Sample the freshly acquired writable slot *before* initializing it.
    s.sync(0, 1);
    const raw = s.regions[0].bytes[256..320];
    const before = std.fmt.bytesToHex(raw.*, .lower);
    s.link.trace.event("initial", .{ .before_first_write = @as([]const u8, &before) });
    if (!std.mem.allEqual(u8, raw, 0)) s.fail("CrossSessionLeak");
    s.sync(0, 5);
}

fn echoTurn(s: *Session, id: u32, cancel: bool, late_control: bool) !void {
    const io = s.link.io();
    s.owner.lockUncancelable(io);
    defer s.owner.unlock(io);
    if (s.invalid or s.close_claimed.load(.acquire)) return error.NotAvailable;
    const words = @as(u32, 1) << @as(u2, @intCast((id - 1) % 4));
    const bytes = 8 * words;
    const arena = s.regions[0].bytes;
    const x = arena[128..][0..bytes];
    const y = arena[256..][0..bytes];
    s.sync(0, 3);
    @memset(arena[0..256], 0xa5);
    @memset(arena[256..], 0x5a);
    for (0..words) |j| {
        std.mem.writeInt(u32, x[j * 8 ..][0..4], @intCast(s.epoch), .little);
        std.mem.writeInt(u32, x[j * 8 + 4 ..][0..4], id, .little);
    }
    const input = std.fmt.bytesToHex(arena[128..192].*, .lower);
    s.sync(0, 7);
    s.link.trace.event("challenge", .{ .input = @as([]const u8, input[0 .. bytes * 2]) });
    const ticket = try s.accept(id, words, if (late_control) 25_000_000 else 1_000_000_000, 0);
    var generation = ticket.generation;
    if (cancel) {
        s.cancelBeforeDispatch(id, id);
    } else {
        s.link.worker.hold_reply = late_control;
        const reply = try s.call(wire.Reply, wire.Call{ .h = s.header(wire.echo), .request = ticket }, 0);
        generation = reply.base.generation;
    }
    s.sync(0, 1);
    const prefix = std.fmt.bytesToHex(arena[240..256].*, .lower);
    const suffix = std.fmt.bytesToHex(arena[256 + bytes ..][0..16].*, .lower);
    const value = std.fmt.bytesToHex(arena[256..320].*, .lower);
    if (!std.mem.allEqual(u8, arena[0..128], 0xa5) or !std.mem.allEqual(u8, arena[128 + bytes .. 256], 0xa5) or
        !std.mem.allEqual(u8, arena[256 + bytes ..], 0x5a) or !std.meta.eql(input, std.fmt.bytesToHex(arena[128..192].*, .lower)))
        s.fail("GuardChanged");
    if (if (cancel) !std.mem.allEqual(u8, y, 0x5a) else !std.mem.eql(u8, x, y)) s.fail("CrossSessionLeak");
    s.link.trace.event("echo", .{ .output = @as([]const u8, value[0 .. bytes * 2]),
        .prefix = @as([]const u8, &prefix), .suffix = @as([]const u8, &suffix), .returned_generation = generation });
    s.sync(0, 5);
    s.resolve(if (cancel) "cancelled" else "ok");
}

fn traffic(link: *Link) !void {
    for (1..101) |epoch| {
        var s = try Session.open(link, wire.traffic_mode, epoch, 1000 + epoch);
        defer s.close();
        try registerEcho(&s);
        for (1..102) |id| try echoTurn(&s, @intCast(id), id == 51, false);
    }
}

fn badPlan(link: *Link) !void {
    const epoch = now(link.io());
    var s = try Session.open(link, wire.graph_mode, epoch, epoch + 1);
    defer s.close();
    var denied = wire.Call{ .h = s.header(wire.negotiate) };
    denied.h.capabilities = 1;
    _ = try s.call(wire.Caps, denied, 2);
    const caps = try s.negotiate();
    var reg = wire.Registration{ .h = s.header(wire.register) };
    for (pair.capacities, 0..) |size, i| try s.map(&reg, size, i == pair.activation);
    var graph = try pair.compile(caps, &reg.mappings, &reg.image);
    defer graph.deinit();
    const arena = s.regions[pair.activation].bytes;
    s.sync(pair.activation, 3);
    @memset(arena, 0xa5);
    s.sync(pair.activation, 7);
    // Corrupt after host validation and reseal. A digest-only receiver
    // would admit the second writer. Neither destination may be modified.
    reg.image.ops[1].output = reg.image.ops[0].output;
    pair.seal(&reg.image);
    _ = try s.call(wire.Seal, reg, 1);
    const ticket = plan.Request{ .plan_id = 42, .session_id = s.id, .epoch = epoch, .sequence_id = 51,
        .sequence_no = 1, .generation = epoch + 1, .request_id = 100, .start_position = 0,
        .valid_tokens = 256, .cancel_token = 88, .deadline_ns = s.clock() + 5_000_000_000 };
    _ = try s.call(wire.Execution, wire.Call{ .h = s.header(wire.execute), .request = ticket }, 1);
    s.sync(pair.activation, 1);
    if (!std.mem.allEqual(u8, arena, 0xa5)) s.fail("WriteBeforeValidation");
    s.link.trace.event("untouched", .{ .bytes = arena.len });
    s.sync(pair.activation, 5);
}

fn controls(link: *Link) !void {
    try badPlan(link);
    var s = try Session.open(link, wire.traffic_mode, 101, 1101);
    defer s.close();
    try registerEcho(&s);
    try echoTurn(&s, 1, false, false);
    const arena = s.regions[0].bytes;
    s.sync(0, 3);
    // Keep a valid challenge; a corrupted input must not be the reason
    // a duplicate or foreign submission was rejected.
    @memset(arena[256..], 0x5a);
    s.sync(0, 7);
    var stale = wire.Call{ .h = s.header(wire.echo), .request = s.last };
    _ = try s.call(wire.Reply, stale, 3);
    stale.h.epoch -= 1;
    _ = try s.call(wire.Reply, stale, 3);
    s.sync(0, 1);
    if (!std.mem.allEqual(u8, arena[0..128], 0xa5) or !std.mem.allEqual(u8, arena[136..256], 0xa5) or
        std.mem.readInt(u32, arena[128..132], .little) != s.epoch or std.mem.readInt(u32, arena[132..136], .little) != 1 or
        !std.mem.allEqual(u8, arena[256..], 0x5a)) s.fail("StaleWrite");
    s.link.trace.event("untouched", .{ .bytes = arena.len });
    s.sync(0, 5);
    if (echoTurn(&s, 2, false, true)) |_| return error.MissingWatchdog else |err| if (err != error.LateReply) return err;
    for (s.close_callers) |thread| thread.join();
    if (!s.invalid or s.pending != null or s.committed != 0) return error.UnresolvedDeadline;
    s.close();
    link.trace.event("joined", .{ .epoch = s.epoch, .live_slots = s.allocated });
    // Only after detach and worker quiescence. Echo has no mutating graph
    // prefix; start a new challenge rather than replay the timed-out RPC.
    var fresh = try Session.open(link, wire.traffic_mode, 102, 1102);
    defer fresh.close();
    try registerEcho(&fresh);
    try echoTurn(&fresh, 1, false, false);
    // Loss between setup and dispatch: confirmed DSP detach invalidates
    // the epoch even though the same transport handle and host FD live on.
    _ = try fresh.call(wire.Reply, wire.Call{ .h = fresh.header(wire.close) }, 0);
    _ = try fresh.call(wire.Reply, wire.Call{ .h = fresh.header(wire.check) }, 3);
}

pub fn main(init: std.process.Init) !void {
    var args = init.minimal.args.iterate();
    _ = args.skip();
    const mode = std.meta.stringToEnum(Mode, args.next() orelse return error.Usage) orelse return error.Usage;
    const requested_tokens: ?u32 = if (args.next()) |value|
        try std.fmt.parseInt(u32, value, 10)
    else
        null;
    if (args.next() != null or (requested_tokens != null and mode != .primary)) return error.Usage;
    if (requested_tokens) |n| {
        if (n < 128 or n > 32768) return error.InvalidTokenCount;
    }
    const dir = init.environ_map.get("DSP_LIBRARY_PATH") orelse return error.MissingPath;
    if (!std.mem.startsWith(u8, dir, "/") or std.mem.findAny(u8, dir, ";:") != null) return error.UntrustedPath;
    rpc.installWatchdog();
    _ = std.c.alarm(120);
    defer _ = std.c.alarm(0);
    var lib = try std.DynLib.open("libcdsprpc.so.1");
    defer lib.close();
    const api = rpc.Api.bind(&lib) orelse return error.MissingFastRpc;
    var mem: Memory = undefined;
    inline for (@typeInfo(Memory).@"struct".field_names) |name| {
        @field(mem, name) = lib.lookup(@TypeOf(@field(mem, name)), name) orelse return error.MissingMemoryApi;
    }
    if (!api.enableUnsigned() or (api.query(.UNSIGNED_PD_SUPPORT) orelse 0) != 1) return error.UnsignedDenied;
    if (mode == .@"ffn-learned8" and ((api.query(.ARCH_VER) orelse 0) != 0x8d75 or
        (api.query(.HVX_SUPPORT_128B) orelse 0) == 0)) return error.Unsupported;
    var buffer: [8192]u8 = undefined;
    var stdout = Io.File.stdout().writer(init.io, &buffer);
    var link = Link{ .trace = .{ .out = &stdout.interface }, .api = api, .mem = mem, .worker = .{ .invoke = api.remote_handle64_invoke } };
    const thread = try std.Thread.spawn(.{ .stack_size = 2 << 20 }, Worker.run, .{&link.worker});
    defer {
        link.worker.scalar = 0;
        link.worker.ready.set(link.io());
        thread.join();
    }
    const schema: []const u8 = if (mode == .@"ffn-learned8") "v75.s2.raw.v1" else if (mode == .ffn or mode == .ffn_diagnostic) "h5.2f.raw.v1" else "h5.2c.raw.v1";
    link.trace.event("start", .{ .schema = schema, .mode = @tagName(mode), .owner = std.Thread.getCurrentId(),
        .at_ns = now(link.io()), .domain = 3, .map_flags = 3, .budget = model.budget_limit });
    switch (mode) {
        .primary, .tail, .minimum => try pairTrial(&link, init.environ_map.get("HOME_LFM3_BACKBONE") orelse return error.MissingModel,
            requested_tokens orelse if (mode == .primary) 256 else if (mode == .tail) 513 else 640),
        .ffn, .ffn_diagnostic, .@"ffn-learned8" => try ffnTrial(&link,
            init.environ_map.get("HOME_LFM3_BACKBONE") orelse return error.MissingModel, mode),
        .traffic => try traffic(&link),
        .controls => try controls(&link),
    }
    link.trace.event("end", .{ .at_ns = now(link.io()), .events = link.trace.count + 1 });
}
