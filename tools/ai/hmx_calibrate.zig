//! H5.2A method-15 controls. JSONL includes warmups and short pilot windows;
//! h5_timer_runner.py selects whole qualifying windows, never individual tiles.
const std = @import("std");
const rpc = @import("hmx_probe.zig");
const Io = std.Io;
const control_sc = 0x0f010100;
const mapped_sc = 0x0f030200;
const max_batch = 64;
const tokens = 256;
const calls = 153;
const Op = enum(u32) { nop = 1, empty = 2, read = 3, touch = 4, w8 = 5 };
const Series = enum { warmup, timer_read, empty_loop, batch, no_payload, mapped_minimal, reuse_one, reuse_many, projection };
const Request = extern struct { version: u32, sequence: u32, op: u32, repeats: u32, m: u32, k: u32, n: u32 };
const Reply = extern struct {
    version: u32,
    sequence: u32,
    op: u32,
    repeats: u32,
    status: u32,
    arch: u32,
    entry: u32,
    exit: u32,
    acquire: u32,
    start: u32,
    fence: u32,
    end: u32,
    release: u32,
    completed: u32,
    checksum: u32,
    checked: u32,
    tag: u32,
    reused: u32,
    lock_rc: i32,
    unlock_rc: i32,
    completion: [max_batch]u32,
};
comptime {
    if (@sizeOf(Request) != 28 or @sizeOf(Reply) != 336 or @offsetOf(Reply, "completion") != 80)
        @compileError("invalid hmx_calibrate.h ABI");
}

const Shape = struct {
    m: u32,
    k: u32,
    count: u32,

    fn stride(s: Shape) u32 {
        return s.k / 32 * 1024 + (s.k + 2047) / 2048 * 256;
    }
};
const shapes = [_]Shape{
    .{ .m = 7680, .k = 2048, .count = 48 },   .{ .m = 2048, .k = 7680, .count = 24 },
    .{ .m = 2048, .k = 2048, .count = 35 },   .{ .m = 6144, .k = 2048, .count = 13 },
    .{ .m = 512, .k = 2048, .count = 22 },    .{ .m = 16, .k = 2048, .count = 11 },
};

fn now(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}

fn buffer(bytes: []u8) rpc.RemoteArg {
    return .{ .buf = .{ .pv = bytes.ptr, .nLen = bytes.len } };
}

// One sleeping worker, like the engine's synchronous submit path. The process
// watchdog exits without freeing or resubmitting any potentially live buffers.
const Worker = struct {
    sync: Io.Threaded = .init_single_threaded,
    ready: Io.Event = .unset,
    done: Io.Event = .unset,
    invoke: @FieldType(rpc.Api, "remote_handle64_invoke"),
    handle: u64,
    sc: u32 = 0,
    args: [*]rpc.RemoteArg = undefined,
    begin: u64 = 0,
    end: u64 = 0,
    rc: c_int = 0,

    fn run(w: *Worker) void {
        const io = w.sync.io();
        while (true) {
            w.ready.waitUncancelable(io);
            w.ready.reset();
            if (w.sc == 0) return;
            w.begin = now(io);
            w.rc = w.invoke(w.handle, w.sc, w.args);
            w.end = now(io);
            w.done.set(io);
        }
    }
};

const Memory = struct {
    rpcmem_alloc2: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    rpcmem_free: *const fn (*anyopaque) callconv(.c) void,

    fn alloc(mem: Memory, size: usize) ![]u8 {
        const len = std.mem.alignForward(usize, size + 128, 4096);
        const ptr = mem.rpcmem_alloc2(25, 1, len) orelse return error.RpcmemAllocation;
        errdefer mem.rpcmem_free(ptr);
        if (@intFromPtr(ptr) % 128 != 0) return error.RpcmemAlignment;
        const bytes: [*]u8 = @ptrCast(ptr);
        @memset(bytes[size..][0..128], 0xa5);
        return bytes[0..size];
    }
};

// Independent, exactly representable W8 oracle. One scaled signed code per
// slab, group sums incl. K=7680's tail, and alternating ±127 token rows (dx=1).
// Packed W, input X and all checked outputs live in ordinary cached rpcmem.
const Mapping = struct {
    id: u32,
    shape: Shape,
    w: []u8,
    x: []u8,
    y: []u8,
    input_hash: u64,

    fn code(id: u32, slab: usize) u8 {
        return @intCast(1 + (id + slab) % 7);
    }

    fn create(mem: Memory, id: u32, s: Shape) !Mapping {
        const slabs = (s.m + 31) / 32;
        const w = try mem.alloc(slabs * s.stride());
        errdefer mem.rpcmem_free(w.ptr);
        const x = try mem.alloc(tokens * s.k * 4);
        errdefer mem.rpcmem_free(x.ptr);
        const y = try mem.alloc(tokens * s.m * 4);
        @memset(y, 0xa5);
        for (0..slabs) |slab| {
            const base = slab * s.stride();
            const weight = code(id, slab);
            const codes = w[base..][0 .. s.k * 32];
            @memset(codes, weight);
            if (s.m == 16) {
                for (0..s.k / 4) |p| @memset(codes[p * 128 + 64 ..][0..64], 0);
            }
            const live = @min(s.m, 32);
            for (0..(s.k + 2047) / 2048) |group| {
                const meta = std.mem.bytesAsSlice(u32, w[base + codes.len + group * 256 ..][0..256]);
                const width: u32 = @intCast(@min(2048, s.k - group * 2048));
                @memset(meta, 0);
                @memset(meta[0..live], @bitCast(@as(f32, 1)));
                @memset(meta[32..][0..live], width * weight);
            }
        }
        const input = std.mem.bytesAsSlice(f32, x);
        for (0..tokens) |row| @memset(input[row * s.k ..][0..s.k], if (row % 2 == 0) 127 else -127);
        return .{ .id = id, .shape = s, .w = w, .x = x, .y = y, .input_hash = std.hash.Wyhash.hash(std.hash.Wyhash.hash(0, w), x) };
    }

    fn destroy(m: Mapping, mem: Memory) void {
        mem.rpcmem_free(m.y.ptr);
        mem.rpcmem_free(m.x.ptr);
        mem.rpcmem_free(m.w.ptr);
    }

    fn checkInputs(m: Mapping) !void {
        if (m.input_hash != std.hash.Wyhash.hash(std.hash.Wyhash.hash(0, m.w), m.x)) return error.InputMutation;
        for ([_][]u8{ m.w, m.x, m.y }) |bytes|
            if (!std.mem.allEqual(u8, bytes.ptr[bytes.len..][0..128], 0xa5)) return error.GuardChanged;
    }

    fn expected(m: Mapping, row: usize, slab: usize) f32 {
        const value: f32 = @floatFromInt(m.shape.k * 127 * code(m.id, slab));
        return if (row % 2 == 0) value else -value;
    }

    fn check(m: Mapping, req: Request, result: *const Reply) !u32 {
        const words: []u32 = @alignCast(std.mem.bytesAsSlice(u32, m.y));
        if (req.op == @backingInt(Op.touch)) {
            var sum = req.sequence;
            for ([_][]u8{ m.w, m.x }) |bytes| {
                const input = std.mem.bytesAsSlice(u32, bytes);
                sum = (sum ^ input[0]) *% 16777619;
                sum = (sum ^ input[input.len - 1]) *% 16777619;
            }
            if (words[0] != sum or words[words.len - 1] != ~sum) return error.StaleTouch;
            return sum;
        }
        if (result.lock_rc != 0 or result.unlock_rc != 0 or result.completed != req.repeats or
            result.checked != words.len or result.tag != 0x31494d48) return error.IncompleteProjection;
        const slabs = (req.m + 31) / 32;
        const first: u32 = @bitCast(m.expected(0, 0));
        const last: u32 = @bitCast(m.expected(tokens - 1, slabs - 1));
        var hash: u32 = 0;
        for (0..req.repeats) |_| hash = ((hash ^ first) *% 16777619) ^ last;
        for (0..tokens) |row| {
            for (0..slabs) |slab| {
                const offset = row * req.m + slab * 32;
                const want: u32 = @bitCast(m.expected(row, slab));
                if (!std.mem.allEqual(u32, words[offset..][0..@min(32, req.m)], want)) return error.WrongProduct;
            }
        }
        return hash;
    }
};

const Session = struct {
    io: Io,
    out: *Io.Writer,
    worker: Worker,
    memory: Memory,
    sequence: u32 = 0,
    retained: bool = false,

    fn call(s: *Session, series: Series, seq: u32, map: ?Mapping, repeats: u32) !u32 {
        const op: Op = switch (series) {
            .timer_read => .read,
            .empty_loop => .empty,
            .no_payload => .nop,
            .mapped_minimal, .reuse_one, .reuse_many => .touch,
            .warmup, .batch, .projection => .w8,
        };
        s.sequence += 1;
        var req = Request{
            .version = 1, .sequence = s.sequence, .op = @backingInt(op), .repeats = repeats,
            .m = if (map) |m| m.shape.m else 0, .k = if (map) |m| m.shape.k else 0, .n = if (map != null) tokens else 0,
        };
        const expected_request = req;
        var result = std.mem.zeroes(Reply);
        var args: [5]rpc.RemoteArg = undefined;
        args[0] = buffer(std.mem.asBytes(&req));
        const reply = buffer(std.mem.asBytes(&result));
        if (map) |m| {
            args[1] = buffer(m.w);
            args[2] = buffer(m.x);
            args[3] = reply;
            args[4] = buffer(m.y);
        } else args[1] = reply;
        const w = &s.worker;
        const io = w.sync.io();
        w.sc = if (map == null) control_sc else mapped_sc;
        w.args = &args;
        _ = std.c.alarm(8);
        const submit = now(s.io);
        w.ready.set(io);
        w.done.waitUncancelable(io);
        const returned = now(s.io);
        w.done.reset();
        if (w.rc != 0) {
            std.debug.print("calibrate seq={d} FastRPC rc={d}; no retry or buffer reuse\n", .{ s.sequence, w.rc });
            std.c._exit(1);
        }
        errdefer std.debug.print("calibrate seq={d} {s} status={d} lock={d} unlock={d}\n", .{ s.sequence, @tagName(series), result.status, result.lock_rc, result.unlock_rc });
        if (!std.meta.eql(req, expected_request) or result.version != req.version or result.sequence != req.sequence or
            result.op != req.op or result.repeats != repeats or result.arch != 75 or result.status != 0) return error.InvalidReply;
        if (op == .w8) {
            if (result.reused != @intFromBool(s.retained)) return error.GrantChanged;
            s.retained = true;
        }
        const checksum = if (map) |m| try m.check(req, &result) else 0;
        if (result.checksum != checksum) return error.BadWorkProof;
        const ranges: []const usize = if (map) |m| &.{ m.w.len, m.x.len, m.y.len } else &.{};
        try std.json.Stringify.value(.{
            .series = @tagName(series), .seq = seq, .mapping = if (map) |m| m.id else null,
            .scalar = w.sc, .ranges = ranges, .request = req, .reply = result, .expected_checksum = checksum,
            .submit = submit, .worker = w.begin, .worker_return = w.end, .returned = returned,
        }, .{}, s.out);
        try s.out.writeByte('\n');
        try s.out.flush();
        return result.end -% result.start;
    }

    fn timers(s: *Session) !void {
        var count: u32 = 1 << 14;
        var kept: u32 = 0;
        var step: u32 = 0;
        while (count <= 1 << 24) : (count *= 2) {
            const empty = try s.call(.empty_loop, step, null, count);
            const read = try s.call(.timer_read, step, null, count);
            step += 1;
            if (@min(empty, read) < 1000) continue;
            kept += 1;
            if (kept == 2) return;
        }
        return error.ShortTimerSweep;
    }

    fn batches(s: *Session, map: Mapping) !void {
        var repeats: u32 = 2;
        var kept: u32 = 0;
        var step: u32 = 0;
        while (repeats <= max_batch) : (repeats *= 2) {
            const ticks = try s.call(.batch, step, map, repeats);
            step += 1;
            if (ticks < 1000) continue;
            kept += 1;
            if (kept == 2) return;
        }
        return error.ShortBatchSweep;
    }

    fn capture(s: *Session) !void {
        const thread = try std.Thread.spawn(.{}, Worker.run, .{&s.worker});
        defer {
            s.worker.sc = 0;
            s.worker.ready.set(s.worker.sync.io());
            thread.join();
        }
        for (shapes, 0..) |shape, idx| {
            const map = try Mapping.create(s.memory, @intCast(calls + idx), shape);
            defer map.destroy(s.memory);
            _ = try s.call(.warmup, @intCast(idx), map, 1);
            if (idx == 0) try s.timers();
            try s.batches(map);
            try map.checkInputs();
        }
        for (0..calls) |i| _ = try s.call(.no_payload, @intCast(i), null, 1);
        // Use one bounded set of allocations at a time. Each matching pair
        // sees the same mapping generation and exact W/X/Y extents. Alternate
        // order to avoid giving either control all the first uses.
        var id: u32 = 0;
        for (shapes) |shape| {
            for (0..shape.count) |_| {
                const map = try Mapping.create(s.memory, id, shape);
                defer map.destroy(s.memory);
                if (id % 2 == 0) _ = try s.call(.mapped_minimal, id, map, 1);
                _ = try s.call(.projection, id, map, 1);
                if (id % 2 != 0) _ = try s.call(.mapped_minimal, id, map, 1);
                if (id == 0) {
                    _ = try s.call(.reuse_one, 0, map, 1);
                    for (0..calls) |i| _ = try s.call(.reuse_many, @intCast(i), map, 1);
                }
                try map.checkInputs();
                id += 1;
            }
        }
        if (id != calls) return error.InventoryMismatch;
    }
};

pub fn main(init: std.process.Init) !void {
    const path = init.environ_map.get("DSP_LIBRARY_PATH") orelse return error.MissingPath;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    rpc.installWatchdog();
    _ = std.c.alarm(8);
    defer _ = std.c.alarm(0);
    var lib = try std.DynLib.open("libcdsprpc.so.1");
    defer lib.close();
    const api = rpc.Api.bind(&lib) orelse return error.MissingFastRpc;
    var mem: Memory = undefined;
    inline for (@typeInfo(Memory).@"struct".field_names) |name| {
        @field(mem, name) = lib.lookup(@TypeOf(@field(mem, name)), name) orelse return error.MissingRpcmem;
    }
    if (!api.enableUnsigned() or (api.query(.UNSIGNED_PD_SUPPORT) orelse 0) != 1) return error.UnsignedDenied;
    var handle: u64 = 0;
    if (api.remote_handle64_open(rpc.uri, &handle) != 0) return error.OpenFailed;
    var bytes: [8192]u8 = undefined;
    var output = Io.File.stdout().writer(init.io, &bytes);
    var session = Session{
        .io = init.io, .out = &output.interface, .memory = mem,
        .worker = .{ .handle = handle, .invoke = api.remote_handle64_invoke },
    };
    const result = session.capture();
    if (api.remote_handle64_close(handle) != 0) return error.CloseFailed;
    try result;
}
