//! H5.2B only. One process owns one synchronous session. Never retry a
//! transport error, malformed completion, timeout, or uncertain teardown.
const std = @import("std");
const rpc = @import("hmx_probe.zig");
const model = @import("mapped_model");
const Io = std.Io;
const allocator = std.heap.smp_allocator;
const Mode = enum { projection, inventory, echo, bad_map, bad_unmap, short_alloc };
const scalar = 0x10010100;
const domain = 3;
const fd_delayed = 3; // Qualcomm FastRPC remote.h: FASTRPC_MAP_FD_DELAYED.
const begin = 1;
const bind = 2;
const seal = 3;
const project = 4;
const echo = 5;
const end = 6;

const Request = extern struct {
    version: u32 = 1,
    op: u32,
    generation: u64,
    seq: u32 = 0,
    slot_generation: u32 = 0,
    weight: u32 = 0,
    activation: u32 = 0,
    name_id: u32 = 0,
    offset: u32 = 0,
    extent: u32 = 0,
    m: u32 = 0,
    k: u32 = 0,
    x_offset: u32 = 0,
    y_offset: u32 = 0,
    fd: u32 = 0,
};
const Reply = extern struct {
    version: u32,
    op: u32,
    generation: u64,
    seq: u32,
    slot_generation: u32,
    weight: u32,
    activation: u32,
    status: u32,
    arch: u32,
    input_bytes: u32,
    mapped: u32,
    samples: u32,
    input_word: u32,
    output_word: u32,
    kernel: u32,
    checked: u32,
    staged_w_bytes: u32,
    grant: u32,
    bias_skip: u32,
    panels: u32,
    x_packs: u32,
    kernel_status: u32,
    reused: u32,
    lock_rc: i32,
    unlock_rc: i32,
    power_rc: u32,
    clock_hz: u32,
    dcvs: u32,
    cache_w_us: u32,
    cache_x_us: u32,
    cache_y_us: u32,
    relative_pages: [model.max_maps]u32,
};
comptime {
    if (@sizeOf(Request) != 64 or @offsetOf(Request, "fd") != 60 or @offsetOf(Request, "generation") != 8 or
        @sizeOf(Reply) != 160 or @offsetOf(Reply, "relative_pages") != 128 or @offsetOf(Reply, "seq") != 16)
        @compileError("invalid hmx_mapping.h ABI");
}

const Memory = struct {
    rpcmem_alloc2: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    rpcmem_to_fd: *const fn (*anyopaque) callconv(.c) c_int,
    rpcmem_free: *const fn (*anyopaque) callconv(.c) void,
    fastrpc_mmap: *const fn (c_int, c_int, *anyopaque, c_int, usize, c_int) callconv(.c) c_int,
    fastrpc_munmap: *const fn (c_int, c_int, *anyopaque, usize) callconv(.c) c_int,
};
extern "c" fn mprotect(addr: *anyopaque, len: usize, prot: c_int) c_int;

fn now(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}

const Trace = struct {
    io: Io,
    out: *Io.Writer,
    events: u32 = 0,

    fn write(t: *Trace, name: []const u8, data: anytype) !void {
        try std.json.Stringify.value(.{ .index = t.events, .event = name, .data = data }, .{}, t.out);
        try t.out.writeByte('\n');
        try t.out.flush();
        t.events += 1;
    }

    fn phase(t: *Trace, name: []const u8) !void {
        const stamp = now(t.io);
        try t.write(name, .{
            .at_ns = stamp,
            .pss_bytes = memorySample(t.io, "/proc/self/smaps_rollup", "Pss:") catch null,
            .rss_high_water_bytes = memorySample(t.io, "/proc/self/status", "VmHWM:") catch null,
        });
    }
};

fn memorySample(io: Io, path: []const u8, label: []const u8) !u64 {
    var buf: [8192]u8 = undefined;
    const text = try Io.Dir.cwd().readFile(io, path, &buf);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, label)) continue;
        var fields = std.mem.tokenizeAny(u8, line[label.len..], " \t");
        const value = try std.fmt.parseInt(u64, fields.next() orelse return error.NoSample, 10);
        if (!std.mem.eql(u8, fields.next() orelse return error.NoSample, "kB")) return error.NoSample;
        return try std.math.mul(u64, value, 1024);
    }
    return error.NoSample;
}

extern "c" fn dup(oldfd: c_int) c_int;

const Region = struct {
    bytes: []u8 = &.{},
    fd: c_int = -1,
    mapped: bool = false,
};

fn arg(bytes: []u8) rpc.RemoteArg {
    return .{ .buf = .{ .pv = bytes.ptr, .nLen = bytes.len } };
}

fn quarantine(reason: []const u8) noreturn {
    std.debug.print("H5.2B: {s}; no retry, release or buffer reuse; process quarantine\n", .{reason});
    std.c._exit(1);
}

const Session = struct {
    trace: *Trace,
    mode: Mode,
    api: rpc.Api,
    memory: Memory,
    handle: u64,
    generation: u64,
    started: bool = false,
    regions: [model.max_maps]Region = @splat(.{}),
    allocated: u32 = 0,
    bound: u32 = 0,
    retained: usize = 0,
    cpu_access: ?struct { index: u32, flags: u64 } = null,

    fn invoke(s: *Session, command: Request, want: u32) !Reply {
        var request = command;
        var reply = std.mem.zeroes(Reply);
        var args = [_]rpc.RemoteArg{ arg(std.mem.asBytes(&request)), arg(std.mem.asBytes(&reply)) };
        const input_bytes = [_]usize{args[0].buf.nLen};
        const reply_bytes = args[1].buf.nLen;
        _ = std.c.alarm(15);
        const submit = now(s.trace.io);
        const rc = s.api.remote_handle64_invoke(s.handle, scalar, &args);
        const returned = now(s.trace.io);
        s.trace.write("rpc", .{
            .scalar = scalar, .input_bytes = input_bytes, .reply_bytes = reply_bytes, .request = command,
            .reply = reply, .rc = rc, .submit = submit, .returned = returned,
        }) catch quarantine("lost RPC evidence");
        if (rc != 0 or !std.meta.eql(request, command) or reply.version != 1 or reply.op != command.op or
            reply.generation != command.generation or reply.seq != command.seq or reply.slot_generation != command.slot_generation or
            reply.weight != command.weight or reply.activation != command.activation or reply.arch != 75 or reply.input_bytes != 64)
            quarantine("ambiguous RPC completion");
        if (reply.status == 6) quarantine("DSP release failed");
        if (command.op == begin and reply.status == 2) return error.MappingUnsupported;
        if (command.op == bind and reply.status == 3) return error.DspMapDenied;
        if (reply.status != want) return error.DispatchFailed;
        if (command.op == bind) s.bound += 1;
        if (command.op == end) s.bound = 0;
        if (reply.mapped != s.bound) quarantine("wrong active mapping count");
        return reply;
    }

    fn start(s: *Session, count: u32, budget: u32) !void {
        _ = try s.invoke(.{ .op = begin, .generation = s.generation, .name_id = count, .extent = budget }, 0);
        s.started = true;
    }

    fn allocate(s: *Session, requested: u32, activation: bool) !void {
        if (s.allocated == model.max_maps or requested == 0 or requested % model.page != 0 or
            requested > model.segment_limit) return error.InvalidCapacity;
        // Negative control: ask the real allocator for a deliberately short
        // grant. Never pass the larger logical request to mmap or the DSP.
        const len = if (activation and s.mode == .short_alloc) requested - model.page else requested;
        const id = s.allocated + 1;
        const start_ns = now(s.trace.io);
        const ptr = s.memory.rpcmem_alloc2(25, 1, len);
        const ns = now(s.trace.io) - start_ns;
        const region = &s.regions[s.allocated];
        if (ptr) |p| {
            region.bytes = @as([*]u8, @ptrCast(p))[0..len];
            region.fd = s.memory.rpcmem_to_fd(p);
            s.allocated += 1;
        }
        try s.trace.write("allocate", .{
            .id = id, .arena = @as([]const u8, if (activation) "activation" else "weight"),
            .requested = requested, .granted = region.bytes.len, .fd = region.fd, .ns = ns,
        });
        if (ptr == null) return error.AllocationFailed;
        if (len != requested) return error.PartialAllocation;
        if (@intFromPtr(ptr.?) % model.page != 0 or region.fd < 0) return error.InvalidAllocation;
        for (s.regions[0 .. id - 1]) |prior| {
            const base = @intFromPtr(ptr.?);
            const other = @intFromPtr(prior.bytes.ptr);
            if (prior.fd == region.fd or (if (base < other) other - base < len else base - other < prior.bytes.len))
                quarantine("allocator alias");
        }
        // Fault injection is at the driver boundary, not a forged return code.
        const fd = if (activation and s.mode == .bad_map) -1 else region.fd;
        const before = now(s.trace.io);
        const rc = s.memory.fastrpc_mmap(domain, fd, ptr.?, 0, len, fd_delayed);
        const map_ns = now(s.trace.io) - before;
        region.mapped = rc == 0;
        try s.trace.write("map", .{ .id = id, .fd = fd, .flags = fd_delayed, .rc = rc, .ns = map_ns });
        if (rc != 0) return error.MapFailed;
        if (fd < 0) quarantine("invalid map accepted");
        _ = try s.invoke(.{
            .op = bind, .generation = s.generation, .weight = if (activation) 0 else id,
            .activation = if (activation) id else 0, .extent = len, .fd = @intCast(fd),
        }, 0);
    }

    // Linux dma-buf.h DMA_BUF_IOCTL_SYNC = _IOW('b', 0, __u64). These are
    // whole-FD ownership brackets. DSP range timings are separate observations.
    fn sync(s: *Session, index: u32, flags: u64) !void {
        const linux = std.os.linux;
        const r = s.regions[index];
        const finish = flags & 4 != 0;
        if (s.cpu_access) |access| {
            if (!finish or index != access.index or flags != (access.flags | 4)) return error.InvalidHandoff;
        } else if (finish) return error.InvalidHandoff;
        const before = now(s.trace.io);
        const rc = linux.errno(linux.ioctl(r.fd, 0x40086200, @intFromPtr(&flags)));
        const ns = now(s.trace.io) - before;
        if (rc == .SUCCESS) s.cpu_access = if (finish) null else .{ .index = index, .flags = flags };
        try s.trace.write("dma_buf_sync", .{ .id = index + 1, .flags = flags, .rc = @backingInt(rc), .bytes = r.bytes.len, .ns = ns });
        if (rc != .SUCCESS and finish) quarantine("unconfirmed CPU ownership handoff");
        if (rc != .SUCCESS) return error.CacheSyncFailed;
    }

    fn readonly(s: *Session, index: u32) !void {
        const r = s.regions[index];
        const rc = mprotect(r.bytes.ptr, r.bytes.len, 1); // PROT_READ
        try s.trace.write("readonly", .{ .id = index + 1, .rc = rc });
        if (rc != 0) return error.ProtectionFailed;
    }

    fn close(s: *Session) !void {
        _ = std.c.alarm(15);
        if (s.cpu_access) |access| try s.sync(access.index, access.flags | 4);
        if (s.started) _ = s.invoke(.{ .op = end, .generation = s.generation }, 0) catch quarantine("unconfirmed DSP detach");
        while (s.allocated != 0) {
            const id = s.allocated;
            s.allocated -= 1;
            const region = &s.regions[s.allocated];
            if (region.mapped) {
                // Negative control: an open but *unregistered* descriptor.
                // Exercise the runtime's map table, not a bad-argument path.
                const inject = s.mode == .bad_unmap and id == 2;
                const fd = if (inject) dup(region.fd) else region.fd;
                if (fd < 0) quarantine("could not construct unmap control");
                defer if (inject) {
                    _ = std.c.close(fd);
                };
                const before = now(s.trace.io);
                const rc = s.memory.fastrpc_munmap(domain, fd, region.bytes.ptr, region.bytes.len);
                const ns = now(s.trace.io) - before;
                s.trace.write("unmap", .{ .id = id, .fd = fd, .rc = rc, .ns = ns }) catch quarantine("lost unmap");
                if (rc != 0) {
                    s.retained += region.bytes.len;
                    continue; // An unconfirmed unmap never reaches rpcmem_free.
                }
                if (inject) quarantine("unregistered unmap accepted");
            }
            s.memory.rpcmem_free(region.bytes.ptr);
            region.* = .{};
            s.trace.write("release", .{ .id = id }) catch quarantine("lost release");
        }
        const rc = s.api.remote_handle64_close(s.handle);
        try s.trace.write("close", .{ .rc = rc, .quarantined_bytes = s.retained });
        if (rc != 0) return error.CloseFailed;
        if (s.retained != 0 and (s.mode != .bad_unmap or s.retained != model.page)) return error.UnmapFailed;
    }

    fn ownership(s: *Session, budget: u32) !void {
        try s.start(0, budget);
        try s.allocate(model.page, false);
        try s.sync(0, 3); // START | RW
        const marker = 0x84930217;
        std.mem.writeInt(u32, s.regions[0].bytes[0..4], marker, .little);
        try s.sync(0, 7); // END | RW
        try s.readonly(0);
        const sealed = try s.invoke(.{ .op = seal, .generation = s.generation, .weight = 1, .extent = model.page }, 0);
        if (sealed.samples != marker) return error.ReadbackMismatch;
        try s.allocate(if (s.mode == .short_alloc) 2 * model.page else model.page, true);
        const io = s.regions[1].bytes;
        const x = io[128..132];
        const y = io[256..260];
        for ([_]u32{ 0x77553311, 0x88664422 }, 0..) |value, i| {
            const seq: u32 = @intCast(i);
            try s.sync(1, 3);
            std.mem.writeInt(u32, x, value, .little);
            std.mem.writeInt(u32, y, ~value, .little);
            try s.trace.write("produce", .{ .seq = seq, .value = std.mem.readInt(u32, x, .little) });
            try s.sync(1, 7);
            const command = Request{
                .op = echo, .generation = s.generation, .weight = 1, .activation = 2,
                .x_offset = 128, .y_offset = 256, .seq = seq, .slot_generation = seq + 1,
            };
            if (i == 1) {
                var stale = command;
                stale.generation -= 1;
                _ = try s.invoke(stale, 4);
                stale = command;
                stale.slot_generation -= 1;
                _ = try s.invoke(stale, 4);
                try s.sync(1, 1);
                const untouched = std.mem.readInt(u32, y, .little);
                try s.trace.write("stale_guard", .{ .seq = seq, .observed = untouched });
                try s.sync(1, 5);
                if (untouched != ~value) return error.StaleSlotWritten;
            }
            const result = try s.invoke(command, 0);
            try s.sync(1, 1); // START | READ
            const observed = std.mem.readInt(u32, y, .little);
            try s.trace.write("consume", .{ .seq = seq, .observed = observed });
            try s.sync(1, 5); // END | READ
            if (observed != value or result.input_word != value or result.output_word != observed) return error.EchoMismatch;
        }
    }

    fn register(s: *Session, inv: *model.Inventory, oracle: []f32) !void {
        for (inv.capacities[0 .. inv.activation + 1], 0..) |cap, i| try s.allocate(cap, i == inv.activation);
        var i: u32 = 0;
        for (0..inv.activation) |index| {
            const segment: u32 = @intCast(index);
            const first = i;
            try s.sync(segment, 3);
            const arena = s.regions[segment].bytes;
            while (i < inv.count and inv.weights[i].mapping == segment) : (i += 1) {
                const w = &inv.weights[i];
                const before = now(s.trace.io);
                try w.pack(arena, oracle);
                const ns = now(s.trace.io) - before;
                const hex = std.fmt.bytesToHex(w.key.model_sha256, .lower);
                try s.trace.write("pack", .{
                    .tensor = w.source.name, .mapping = w.mapping, .offset = w.offset, .extent = w.extent,
                    .ns = ns, .samples = w.samples, .key = .{
                        .model_sha256 = @as([]const u8, &hex), .name_id = w.key.name_id, .packing_revision = w.key.packing_revision,
                        .shape = w.key.shape, .strides = w.key.strides, .scale_group = w.key.scale_group,
                        .transform = w.key.transform, .device_id = w.key.device_id, .generation = w.key.generation,
                    },
                });
            }
            try s.sync(segment, 7);
            try s.readonly(segment);
            for (inv.weights[first..i]) |*w| {
                const result = try s.invoke(.{
                    .op = seal, .generation = s.generation, .weight = w.mapping + 1, .name_id = w.key.name_id,
                    .offset = w.offset, .extent = w.extent, .m = w.key.shape[0], .k = w.key.shape[1],
                }, 0);
                if (result.samples != w.samples) return error.ReadbackMismatch;
                w.sealed = true;
            }
        }
        if (i != inv.count) return error.InventoryMismatch;
    }

    fn run(s: *Session, inv: *const model.Inventory, oracle: []const f32, seq: u32) !void {
        const w = try inv.lookup(1 + seq % inv.count, s.generation);
        const m = w.key.shape[0];
        const k = w.key.shape[1];
        const arena = s.regions[inv.activation].bytes;
        const xb = model.tokens * k * 4;
        const yb = model.tokens * m * 4;
        if (model.x_offset + xb + 256 > inv.y_offset or inv.y_offset + yb + 128 > arena.len)
            return error.InvalidActivation;
        const guards = [_][]u8{
            arena[0..128], arena[model.x_offset + xb ..][0..128],
            arena[inv.y_offset - 128 ..][0..128], arena[inv.y_offset + yb ..][0..128],
        };
        const x: []f32 = @alignCast(std.mem.bytesAsSlice(f32, arena[model.x_offset..][0..xb]));
        const y: []u32 = @alignCast(std.mem.bytesAsSlice(u32, arena[inv.y_offset..][0..yb]));
        try s.sync(inv.activation, 3);
        for (guards) |g| @memset(g, 0xa5);
        for (0..model.tokens) |r| @memset(x[r * k ..][0..k], if ((r + seq) % 2 == 0) 127 else -127);
        y[0] = 0x7fc00000;
        y[y.len - 1] = 0x7fc00000;
        const input_word: u32 = @bitCast(x[0]);
        try s.sync(inv.activation, 7);
        const result = try s.invoke(.{
            .op = project, .generation = s.generation, .seq = seq, .slot_generation = seq + 1,
            .weight = w.mapping + 1, .activation = inv.activation + 1, .name_id = w.key.name_id,
            .offset = w.offset, .extent = w.extent, .m = m, .k = k, .x_offset = model.x_offset, .y_offset = inv.y_offset,
        }, 0);
        if (result.checked != m * model.tokens or result.kernel != 0x31494d48 or result.kernel_status != 0 or
            result.reused != @intFromBool(seq != 0) or result.lock_rc != 0 or result.unlock_rc != 0 or
            result.panels != 1 or result.x_packs != 4 or result.staged_w_bytes != w.extent or
            result.grant == 0 or result.grant > 8 << 20 or result.bias_skip >= 2048) return error.InvalidKernel;
        if (result.samples != w.samples) return error.WeightMutation;
        try s.sync(inv.activation, 1);
        const output_word = y[0];
        if (input_word != result.input_word or output_word != result.output_word) return error.BadVisibility;
        for (guards) |g| if (!std.mem.allEqual(u8, g, 0xa5)) return error.GuardChanged;
        for (0..model.tokens) |r| {
            const sign = (r + seq) % 2;
            if (!std.mem.allEqual(f32, x[r * k ..][0..k], if (sign == 0) 127 else -127)) return error.InputMutation;
            const expected = oracle[w.oracle_offset + sign * m ..][0..m];
            if (!std.mem.eql(u8, std.mem.sliceAsBytes(y[r * m ..][0..m]), std.mem.sliceAsBytes(expected))) {
                std.debug.print("wrong product seq={d} row={d}\n", .{ seq, r });
                return error.WrongProduct;
            }
        }
        try s.sync(inv.activation, 5);
        try s.trace.write("checked", .{ .seq = seq, .input_word = input_word, .output_word = output_word, .words = y.len, .guards = guards.len });
    }

    fn trial(s: *Session, io: Io, path: []const u8, budget: u32) !void {
        const load_start = now(io);
        var file = try model.load(io, path);
        defer file.deinit();
        var inv = try model.Inventory.init(&file, s.generation, s.mode == .projection);
        const source = try inv.sourceWitness();
        try s.trace.write("model", .{
            .sha256 = model.sha256, .bytes = file.fileSize(), .source = source, .load_ns = now(io) - load_start,
            .count = inv.count, .mapped_bytes = inv.mapped_bytes, .capacities = inv.capacities[0 .. inv.activation + 1],
        });
        try s.trace.phase("cold_start");
        try s.start(inv.count, budget);
        if (inv.mapped_bytes > budget) return error.InsufficientCapacity;
        const oracle = try allocator.alloc(f32, inv.oracle_floats);
        defer allocator.free(oracle);
        try s.register(&inv, oracle);
        try s.trace.phase("cold_end");
        try s.trace.phase("warm_start");
        for (0..2 * inv.count) |seq| try s.run(&inv, oracle, @intCast(seq));
        try s.trace.phase("warm_end");
        const after = try inv.sourceWitness();
        if (source != after) return error.SourceMutation;
        try s.trace.write("decode", .{ .source = after, .oracle_bytes = oracle.len * 4 });
    }
};

pub fn main(init: std.process.Init) !void {
    var args = init.minimal.args.iterate();
    _ = args.skip();
    const mode = std.meta.stringToEnum(Mode, args.next() orelse return error.Usage) orelse return error.Usage;
    const budget = try std.fmt.parseInt(u32, args.next() orelse return error.Usage, 10);
    if (args.next() != null or budget < 2 * model.page or budget > model.budget_limit) return error.Usage;
    const path = init.environ_map.get("DSP_LIBRARY_PATH") orelse return error.MissingPath;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    rpc.installWatchdog();
    _ = std.c.alarm(60);
    defer _ = std.c.alarm(0);
    var buf: [8192]u8 = undefined;
    var output = Io.File.stdout().writer(init.io, &buf);
    var trace = Trace{ .io = init.io, .out = &output.interface };
    const generation = now(init.io);
    try trace.write("open", .{
        .schema = "h5.2b.raw.v1", .mode = @tagName(mode), .generation = generation, .budget = budget,
        .page = model.page, .max_maps = model.max_maps, .segment_limit = model.segment_limit, .domain = domain,
    });
    var lib = try std.DynLib.open("libcdsprpc.so.1");
    defer lib.close();
    const api = rpc.Api.bind(&lib) orelse return error.MissingFastRpc;
    var memory: Memory = undefined;
    inline for (@typeInfo(Memory).@"struct".field_names) |name| {
        @field(memory, name) = lib.lookup(@TypeOf(@field(memory, name)), name) orelse {
            try trace.write("unsupported", .{ .missing = name });
            try trace.write("outcome", .{ .failure = "MappingUnsupported" });
            return;
        };
    }
    if (!api.enableUnsigned() or (api.query(.UNSIGNED_PD_SUPPORT) orelse 0) != 1) return error.UnsignedDenied;
    var handle: u64 = 0;
    if (api.remote_handle64_open(rpc.uri, &handle) != 0) return error.OpenFailed;
    var s = Session{ .trace = &trace, .mode = mode, .api = api, .memory = memory, .handle = handle, .generation = generation };
    const result = switch (mode) {
        .projection, .inventory => s.trial(init.io, init.environ_map.get("HOME_LFM3_BACKBONE") orelse "", budget),
        else => s.ownership(budget),
    };
    s.close() catch |err| quarantine(@errorName(err));
    const failure: ?anyerror = if (result) |_| if (s.retained != 0) error.UnmapFailed else null else |err| err;
    try trace.write("outcome", .{ .failure = if (failure) |err| @errorName(err) else null });
    const expected: ?anyerror = switch (mode) {
        .bad_map => error.MapFailed,
        .bad_unmap => error.UnmapFailed,
        .short_alloc => error.PartialAllocation,
        else => null,
    };
    if (failure != expected) {
        if (failure) |err| {
            if (err == error.InsufficientCapacity or err == error.MappingUnsupported) return;
            return err;
        }
        return error.MissingDenial;
    }
    if (s.retained != 0) std.c._exit(0); // Keep the quarantine through process exit, including dlclose.
}
