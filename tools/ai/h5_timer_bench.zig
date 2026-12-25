//! H5.2A auxiliary capture: h5_timer_bench m6|cpu PAIRS
//!                         h5_timer_bench m14 PAIRS --profile-out PREFIX
//! Stock omni-bench only publishes medians and one profile. Use the same
//! engine, tokens and synchronous long-prefill/decode boundary, with a common
//! outer route recorder in all arms. Only m14 enables backend instrumentation.
const std = @import("std");
const builtin = @import("builtin");
const engine = @import("engine");
const rpc = @import("hmx_probe.zig");
const Io = std.Io;
const hmx = engine.kernels.hmx;
const text = engine.lfm3_text;
const Profiler = engine.kernels.profile.Profiler;
const allocator = std.heap.smp_allocator;
const Role = enum { m6, m14, cpu };
const prefill = 256;
const decode = 128;
const seed = 0; // Fixed ID cycle starts at index zero; no sampling or PRNG.
const prompt = [_]u32{ 5148, 91636, 443, 46924, 324, 443, 26883, 22 };

fn now(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}

// Record the actual FastRPC request and returned fields before the engine
// validates them. The real driver always executes; no new RPCs or replays.
// This process has one synchronous submitter, and only the worker writes
// records between its ready and done events. No worker references the stack.
const Wire = struct {
    const Request = extern struct { version: u32, sequence: u32, mode: u32, m: u32, k: u32, n: u32 };
    const Reply = extern struct {
        hap: rpc.HapReply,
        down: [3]i32,
        checked: u32,
        staging: [5]u32,
    };
    comptime {
        if (@sizeOf(Request) != 24 or @sizeOf(Reply) != 116 or @offsetOf(Reply, "checked") != 92)
            @compileError("invalid hmx_gemm.h ABI");
    }

    method: u32,
    request: Request,
    reply_bytes: usize,
    version: u32,
    sequence: u32,
    status: u32,
    arch: u32,
    unlock_rc: i32,
    checked: u32,
    tag: u32,
    profile_version: ?u32,

    const Worker = std.meta.Child(std.meta.Child(@FieldType(hmx.Backend, "worker")));
    var driver: @FieldType(Worker, "api") = undefined;
    var rows: [153]Wire = undefined;
    var count: usize = 0;

    fn observe(handle: u64, method: u32, args: [*]rpc.RemoteArg) callconv(.c) c_int {
        if (count == rows.len or (method != 0x06030200 and method != 0x0e030200) or
            args[0].buf.nLen != @sizeOf(Request) or args[3].buf.nLen != @as(usize, if (method == 0x06030200) 116 else 272)) return 1;
        const request: *const Request = @ptrCast(@alignCast(args[0].buf.pv));
        const snapshot = request.*;
        const rc = driver.remote_handle64_invoke(handle, method, @ptrCast(args));
        if (rc != 0) return rc;
        const reply: *const Reply = @ptrCast(@alignCast(args[3].buf.pv));
        const words: [*]const u32 = @ptrCast(@alignCast(args[3].buf.pv));
        rows[count] = .{
            .method = method,
            .request = snapshot,
            .reply_bytes = args[3].buf.nLen,
            .version = reply.hap.version,
            .sequence = reply.hap.sequence,
            .status = reply.hap.status,
            .arch = reply.hap.arch,
            .unlock_rc = reply.hap.unlock_rc,
            .checked = reply.checked,
            .tag = reply.hap.sample_bits,
            .profile_version = if (method == 0x0e030200) words[29] else null,
        };
        count += 1;
        return rc;
    }

    fn install(backend: *hmx.Backend) void {
        const api = &backend.worker.?.api;
        driver = api.*;
        api.remote_handle64_invoke = @ptrCast(&observe);
    }
};

// The profiler keeps only durations. Preserve its actual clock reads plus
// counters on entry to each read so the runner can verify interval endpoints
// and disjointness. Never synthesize a timeline from sorted stage totals.
const Timeline = struct {
    const Mark = struct { ns: u64, projections: usize, stage_ns: u64 };
    io: Io,
    collector: *Profiler,
    marks: [8192]Mark = undefined,
    used: usize = 0,
    dropped: usize = 0,

    fn tick(ctx: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
        const self: *Timeline = @ptrCast(@alignCast(ctx.?));
        const stamp = clock.now(self.io);
        if (clock != .awake or self.used == self.marks.len) {
            self.dropped += 1;
            return stamp;
        }
        var total: u64 = 0;
        inline for (@typeInfo(@TypeOf(self.collector.stages)).@"struct".field_names) |key|
            total += @field(self.collector.stages, key);
        self.marks[self.used] = .{
            .ns = @intCast(stamp.nanoseconds), .projections = self.collector.events.items.len, .stage_ns = total,
        };
        self.used += 1;
        return stamp;
    }
};

fn topToken(logits: []const f32) !usize {
    var best: usize = 0;
    for (logits, 0..) |value, index| {
        if (!std.math.isFinite(value)) return error.NonFinite;
        if (value > logits[best]) best = index;
    }
    return best;
}

fn emit(writer: *Io.Writer, record: anytype) !void {
    try std.json.Stringify.value(record, .{}, writer);
    try writer.writeByte('\n');
    try writer.flush();
}

pub fn main(init: std.process.Init) !void {
    var args = init.minimal.args.iterate();
    _ = args.skip();
    const role = std.meta.stringToEnum(Role, args.next() orelse return error.MissingRole) orelse return error.BadRole;
    const pairs = try std.fmt.parseInt(usize, args.next() orelse return error.MissingPairs, 10);
    if (pairs < 2 or pairs > 100) return error.BadPairs;
    const prefix = if (role == .m14) blk: {
        if (!std.mem.eql(u8, args.next() orelse return error.MissingProfile, "--profile-out")) return error.MissingProfile;
        break :blk args.next() orelse return error.MissingProfile;
    } else null;
    if (args.next() != null) return error.UnexpectedArgument;
    const path = init.environ_map.get("HOME_LFM3_BACKBONE") orelse return error.MissingModel;
    if (role != .cpu) {
        const lib = init.environ_map.get("DSP_LIBRARY_PATH") orelse return error.MissingPath;
        if (!std.mem.startsWith(u8, lib, "/") or std.mem.findAny(u8, lib, ";:") != null) return error.UntrustedPath;
    }
    const io = init.io;
    var pool: engine.threadpool.Pool = undefined;
    try pool.initConfig(io, .{ .threads = 4, .placement = .default });
    defer pool.deinit();
    var profiler: Profiler = .{ .io = io, .allocator = allocator };
    defer profiler.deinit();
    var backend: hmx.Backend = .{};
    if (role != .cpu) {
        backend = try hmx.Backend.open(.{ .profiler = if (role == .m14) &profiler else null });
        Wire.install(&backend);
    }
    errdefer if (backend.available()) backend.close() catch {};
    var model = try text.Model.init(allocator, io, path, .{});
    defer model.deinit();
    if (model.layers[0].up.dtype != .Q8_0) return error.WrongModel;
    if (role != .cpu) {
        const begin = now(io);
        try model.enableHmxW8(allocator);
        try profiler.recordConversion(model.hmxPackedBytes(), now(io) - begin);
    }
    var session = try text.Session.init(allocator, &model, prefill + decode);
    defer session.deinit();
    session.exec = .{ .pool = &pool, .hmx_backend = if (role != .cpu) &backend else null, .profile = &profiler };
    const projections = session.prefillProjectionCount(prefill);
    try profiler.reserveProjections(projections);
    const logits = try allocator.alloc(f32, model.config.vocab_size);
    defer allocator.free(logits);
    var ids: [prefill + decode]u32 = undefined;
    ids[0] = 124894;
    for (ids[1..], 0..) |*id, i| id.* = prompt[(i + seed) % prompt.len];
    var buf: [16384]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &buf);
    try emit(&stdout.interface, .{
        .schema = "h5.2a.prefill.v1", .role = @tagName(role), .pairs = pairs, .warmups = 1,
        .zig = builtin.zig_version_string, .optimize = @tagName(builtin.mode), .cpu = builtin.cpu.model.name,
        .arch = @tagName(builtin.cpu.arch), .os = @tagName(builtin.os.tag), .abi = @tagName(builtin.abi),
        .threads = pool.spawned + 1, .placement = pool.placementApplied(), .seed = seed,
        .input_ids = ids[0..prefill], .decode_ids = ids[prefill..], .conversions = profiler.conversions.items,
    });
    var traced_io = io.vtable.*;
    traced_io.now = Timeline.tick;
    var timeline = Timeline{ .io = io, .collector = &profiler };
    for (0..pairs + 1) |iteration| {
        session.reset();
        if (session.next_position != 0) return error.StalePrefix;
        Wire.count = 0;
        timeline.used = 0;
        if (iteration != 0) {
            profiler.beginCapture();
            if (role == .m14) profiler.io = .{ .userdata = &timeline, .vtable = &traced_io };
        }
        const start = now(io);
        try session.prefill(ids[0..prefill], logits);
        const end = now(io); // synchronous: logits and all session writes have returned
        profiler.io = io;
        profiler.endCapture();
        if (timeline.dropped != 0 or (iteration != 0 and profiler.events.items.len != projections)) return error.DroppedEvents;
        if (session.next_position != prefill) return error.UncommittedState;
        const top = try topToken(logits);
        const submitted = Wire.count;
        if (submitted != @as(usize, if (role == .cpu) 0 else 153)) return error.WrongRoute;
        const decode_start = now(io);
        for (ids[prefill..], prefill..) |id, position| try session.forwardToken(id, position, logits);
        const decode_end = now(io);
        try engine.ops.checkFinite(logits);
        if (session.next_position != ids.len or Wire.count != submitted) return error.WrongDecode;
        if (iteration == 0) continue;
        if (prefix) |base| {
            var name: [4096]u8 = undefined;
            try profiler.writeJson(try std.fmt.bufPrint(&name, "{s}-{d}.json", .{ base, iteration }));
        }
        try emit(&stdout.interface, .{
            .iteration = iteration, .start = start, .end = end, .top_token = top,
            .decode_start = decode_start, .decode_end = decode_end, .committed = session.next_position,
            .dropped_events = timeline.dropped, .ticks = timeline.marks[0..timeline.used], .wire = Wire.rows[0..submitted],
            .events = if (role == .m14) null else profiler.events.items,
        });
    }
    if (backend.available()) try backend.close();
}
