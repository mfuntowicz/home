//! A2.HVX hardware verification harness for the existing libhome_q8_skel.so
//! strict HVX128 Q8 kernel. Set DSP_LIBRARY_PATH to the trusted skeleton dir:
//!   DSP_LIBRARY_PATH=/tmp/q8 ~/.zig/latest/zig test tools/ai/hvx_probe.zig -lc -dynamic
//! The host oracle uses independent row-major Q8_0 arithmetic. Asymmetric
//! data, partial 32-row tiles and non-multiple-of-four column tails are used.
const std = @import("std");
const builtin = @import("builtin");
const print = std.debug.print;
const assert = std.testing.expect;
const expectEqual = std.testing.expectEqual;

const uri = "file:///libhome_q8_skel.so?home_q8_skel_handle_invoke&_modver=1.0&_dom=cdsp";
const product_sc: u32 = 0x02030100;
const version: u32 = 4;
const flags_scalar: u32 = 0;
const flags_hvx128: u32 = 1;
const max_rows = 35;
const k = 64;
const blocks = k / 32;

const Request = extern struct { version: u32, flags: u32, sequence: u32, m: u32, k: u32, n: u32, threads: u32 };
const Reply = extern struct { version: u32, flags: u32, sequence: u32, status: u32 };
const Block = extern struct { d: f16, codes: [32]i8 };
const RemoteArg = extern union {
    buf: extern struct { pv: *anyopaque, nLen: usize },
    h64: u64,
};
const Unsigned = extern struct { domain: i32, enable: i32 };
const Capability = extern struct { domain: u32, attribute_id: u32, capability: u32 };

comptime {
    if (@sizeOf(Request) != 28 or @sizeOf(Reply) != 16 or @sizeOf(Block) != 34 or @sizeOf(RemoteArg) != 16)
        @compileError("HVX probe ABI mismatch");
    if (builtin.os.tag != .linux or builtin.cpu.arch.endian() != .little)
        @compileError("HVX probe requires little-endian Linux");
}

const Api = struct {
    remote_session_control: *const fn (u32, *anyopaque, u32) callconv(.c) c_int,
    remote_handle_control: *const fn (u32, *anyopaque, u32) callconv(.c) c_int,
    remote_handle64_open: *const fn ([*:0]const u8, *u64) callconv(.c) c_int,
    remote_handle64_invoke: *const fn (u64, u32, [*]RemoteArg) callconv(.c) c_int,
    remote_handle64_close: *const fn (u64) callconv(.c) c_int,
    rpcmem_alloc2: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    rpcmem_free: *const fn (*anyopaque) callconv(.c) void,

    fn bind(lib: *std.DynLib) !Api {
        var api: Api = undefined;
        inline for (@typeInfo(Api).@"struct".field_names) |name| {
            @field(api, name) = lib.lookup(@TypeOf(@field(api, name)), name) orelse return error.MissingFastRpcSymbol;
        }
        return api;
    }

    fn query(self: *const Api) !void {
        var unsigned: Unsigned = .{ .domain = 3, .enable = 1 };
        if (self.remote_session_control(2, &unsigned, @sizeOf(Unsigned)) != 0) return error.UnsignedSession;
        var cap: Capability = .{ .domain = 3, .attribute_id = 1, .capability = 0 };
        if (self.remote_handle_control(2, &cap, @sizeOf(Capability)) != 0 or cap.capability != 1)
            return error.UnsignedDenied;
    }
};

const Session = struct {
    lib: std.DynLib,
    api: Api,
    handle: u64,
    sequence: u32 = 0,

    fn open() !Session {
        var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
        errdefer lib.close();
        const api = try Api.bind(&lib);
        try api.query();
        var handle: u64 = 0;
        if (api.remote_handle64_open(uri, &handle) != 0) return error.OpenFailed;
        return .{ .lib = lib, .api = api, .handle = handle };
    }

    fn close(self: *Session) void {
        _ = self.api.remote_handle64_close(self.handle);
        self.lib.close();
    }

    fn alloc(self: *Session, bytes: usize) ![]u8 {
        const length = std.mem.alignForward(usize, bytes, 4096);
        const ptr = self.api.rpcmem_alloc2(25, 1, length) orelse return error.DmaAllocationFailed;
        errdefer self.api.rpcmem_free(ptr);
        if (@intFromPtr(ptr) % 128 != 0) return error.DmaAlignment;
        return @as([*]u8, @ptrCast(ptr))[0..length];
    }

    fn free(self: *Session, bytes: []u8) void {
        self.api.rpcmem_free(bytes.ptr);
    }

    fn invoke(self: *Session, flags: u32, w: []u8, x: []const f32, n: usize, dst: []f32) !void {
        self.sequence +%= 1;
        const req_len = @sizeOf(Request);
        var req = Request{
            .version = version,
            .flags = flags,
            .sequence = self.sequence,
            .m = max_rows,
            .k = k,
            .n = @intCast(n),
            .threads = 1,
        };
        const out_bytes = @sizeOf(Reply) + 4 * max_rows * n;
        const out = try self.alloc(out_bytes);
        defer self.free(out);
        var args = [_]RemoteArg{
            .{ .buf = .{ .pv = &req, .nLen = req_len } },
            .{ .buf = .{ .pv = w.ptr, .nLen = w.len } },
            .{ .buf = .{ .pv = @constCast(x.ptr), .nLen = x.len * @sizeOf(f32) } },
            .{ .buf = .{ .pv = out.ptr, .nLen = out_bytes } },
        };
        const rc = self.api.remote_handle64_invoke(self.handle, product_sc, &args);
        if (rc != 0) return error.InvokeFailed;
        const reply: *const Reply = @ptrCast(@alignCast(out.ptr));
        if (reply.version != version or reply.flags != flags or reply.sequence != self.sequence)
            return error.InvalidReply;
        if (reply.status != 0) return error.DeviceStatus;
        const y_bytes = out[@sizeOf(Reply)..out_bytes];
        const values = std.mem.bytesAsSlice(f32, y_bytes);
        if (values.len != dst.len) return error.InvalidReply;
        @memcpy(dst, values);
    }
};

fn nextByte(state: *u32) u8 {
    state.* = state.* *% 1664525 +% 1013904223;
    return @truncate(state.* >> 24);
}

var fixture: [max_rows * blocks]Block = undefined;
var fixture_x: [k * 5]f32 = undefined;

fn initWeights() void {
    var state: u32 = 0x51A7C0DE;
    const scales = [_]f16{ 0.5, -0.25, 1.25, 0.0625, -0.125, 0.75, 0.1875, -0.375 };
    for (&fixture, 0..) |*block, i| {
        block.d = scales[i % scales.len];
        for (&block.codes) |*code| {
            const raw: i8 = @bitCast(nextByte(&state));
            code.* = @max(@as(i8, -127), raw);
        }
        // Asymmetry plus nonzero low/high nibble halves.
        if (i % 7 == 0) block.codes[0] = 127;
        if (i % 7 == 1) block.codes[31] = -127;
        if (i % 11 == 0) block.codes[16] = -5;
    }
}

fn initInput(n: usize) void {
    for (0..k * n) |i| {
        const row: i32 = @intCast(i / n);
        const col: i32 = @intCast(i % n);
        fixture_x[i] = @as(f32, @floatFromInt(@mod(row * 17 + col * 29, 37) - 18)) * 0.125;
    }
}

fn oracle(n: usize, out: []f32) void {
    @setFloatMode(.strict);
    for (0..max_rows) |m| {
        for (0..n) |c| {
            var sum: f32 = 0;
            for (0..blocks) |b| {
                const block = fixture[m * blocks + b];
                const d: f32 = @floatCast(block.d);
                for (0..32) |i| {
                    const p = (32 * b + i) * n + c;
                    sum += (d * @as(f32, @floatFromInt(block.codes[i]))) * fixture_x[p];
                }
            }
            out[m * n + c] = sum;
        }
    }
}

fn encodeRaw(out: []u8) void {
    var pos: usize = 0;
    for (fixture) |block| {
        const bits: u16 = @bitCast(block.d);
        std.mem.writeInt(u16, out[pos..][0..2], bits, .little);
        pos += 2;
        for (block.codes) |code| {
            out[pos] = @bitCast(code);
            pos += 1;
        }
    }
}

fn encodeTiled(out: []u8) void {
    const groups = (max_rows + 31) / 32;
    @memset(out, 0);
    for (0..groups) |g| {
        for (0..blocks) |b| {
            const tile = out[(g * blocks + b) * 1152 ..][0..1152];
            for (0..32) |r| {
                const m = g * 32 + r;
                if (m >= max_rows) continue;
                const block = fixture[m * blocks + b];
                const scale: f32 = @floatCast(block.d);
                std.mem.writeInt(u32, tile[r * 4 ..][0..4], @bitCast(scale), .little);
                for (0..32) |kk| {
                    tile[(1 + kk / 4) * 128 + r * 4 + (kk % 4)] = @bitCast(block.codes[kk]);
                }
            }
        }
    }
}

fn hardwareAvailable() bool {
    return std.testing.environ.getPosix("DSP_LIBRARY_PATH") != null;
}

fn checkCase(session: *Session, n: usize) !void {
    const raw_bytes = max_rows * blocks * 34;
    const tiled_bytes = ((max_rows + 31) / 32) * blocks * 1152;
    const w_raw = try session.alloc(raw_bytes);
    defer session.free(w_raw);
    const w_tiled = try session.alloc(tiled_bytes);
    defer session.free(w_tiled);
    encodeRaw(w_raw[0..raw_bytes]);
    encodeTiled(w_tiled[0..tiled_bytes]);
    initInput(n);
    const x = fixture_x[0 .. k * n];
    var scalar: [max_rows * 5]f32 = undefined;
    var hvx: [max_rows * 5]f32 = undefined;
    try session.invoke(flags_scalar, w_raw[0..raw_bytes], x, n, scalar[0 .. max_rows * n]);
    try session.invoke(flags_hvx128, w_tiled[0..tiled_bytes], x, n, hvx[0 .. max_rows * n]);
    var reference: [max_rows * 5]f32 = undefined;
    oracle(n, reference[0 .. max_rows * n]);
    var scalar_bad: usize = 0;
    var hvx_bad: usize = 0;
    for (0..max_rows * n) |i| {
        if (@as(u32, @bitCast(scalar[i])) != @as(u32, @bitCast(reference[i]))) scalar_bad += 1;
        if (@as(u32, @bitCast(hvx[i])) != @as(u32, @bitCast(reference[i]))) hvx_bad += 1;
    }
    print("A2.HVX n={d} rows={d} k={d} scalar_bad={d} hvx_bad={d} sample_scalar={d} sample_hvx={d} ref={d}\n", .{
        n, max_rows, k, scalar_bad, hvx_bad, scalar[0], hvx[0], reference[0],
    });
    try expectEqual(@as(usize, 0), scalar_bad);
    try expectEqual(@as(usize, 0), hvx_bad);
}

test "HVX ABI and host oracle fixture" {
    comptime {
        if (@sizeOf(Request) != 28 or @sizeOf(Reply) != 16 or @sizeOf(Block) != 34) @compileError("ABI");
    }
    initWeights();
    initInput(5);
    var ref: [max_rows * 5]f32 = undefined;
    oracle(5, ref[0 .. max_rows * 5]);
    try assert(ref[0] != 0 and ref[1] != ref[0]);
    try assert(@as(i32, fixture[0].codes[0]) == 127);
}

test "A2.HVX asymmetric data and tails match scalar and host oracle" {
    if (!hardwareAvailable()) return error.SkipZigTest;
    initWeights();
    var session = try Session.open();
    defer session.close();
    try checkCase(&session, 5);
    try checkCase(&session, 1);
}
