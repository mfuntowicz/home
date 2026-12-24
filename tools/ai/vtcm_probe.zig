//! A2.VTCM gate harness for libhome_hmx_probe.so method 7.
//! Run on Ventuno with DSP_LIBRARY_PATH set to the trusted skeleton directory:
//!   DSP_LIBRARY_PATH=/tmp/hmx ~/.zig/latest/zig test tools/ai/vtcm_probe.zig -lc -dynamic
//! Portable compilation and ABI checks run without hardware.
const std = @import("std");
const builtin = @import("builtin");
const probe = @import("hmx_probe.zig");
const print = std.debug.print;
const assert = std.testing.expect;
const expectEqual = std.testing.expectEqual;

const method: u32 = 0x07010100;
const version: u32 = 1;
const max_bytes: u32 = 8 << 20;
const mode_normal: u32 = 0;
const mode_fault: u32 = 1;
const mode_corrupt: u32 = 2;
const status_too_large: u32 = 19;
const status_invalid: u32 = 20;
const status_mismatch: u32 = 21;
const status_cleanup: u32 = 22;
const status_fault: u32 = 23;

const Request = extern struct { version: u32, sequence: u32, mode: u32, requested: u32 };
const Reply = extern struct {
    hap: probe.HapReply,
    requested: u32,
    grant_size: u32,
    alignment: u32,
    pattern_mismatches: u32,
    guard_mismatches: u32,
    first_release_rc: i32,
    contention_rc: i32,
    contention_size: u32,
    contention_mismatches: u32,
    contention_release_rc: i32,
    reacquire_rc: i32,
    reacquire_size: u32,
    reacquire_mismatches: u32,
    reacquire_release_rc: i32,
    fault_release_rc: i32,
    final_status: u32,
};

comptime {
    if (@sizeOf(Request) != 16 or @sizeOf(Reply) != 144 or @offsetOf(Reply, "final_status") != 140 or
        @sizeOf(probe.HapReply) != 80)
        @compileError("VTCM probe ABI mismatch");
    if (builtin.os.tag != .linux or builtin.cpu.arch.endian() != .little)
        @compileError("VTCM probe requires little-endian Linux");
}

const Session = struct {
    lib: std.DynLib,
    api: probe.Api,
    rpcmem_alloc2: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    rpcmem_free: *const fn (*anyopaque) callconv(.c) void,
    handle: u64,
    sequence: u32 = 0,

    fn open() !Session {
        var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
        errdefer lib.close();
        const api = probe.Api.bind(&lib) orelse return error.MissingFastRpc;
        var session = Session{
            .lib = lib,
            .api = api,
            .rpcmem_alloc2 = undefined,
            .rpcmem_free = undefined,
            .handle = 0,
        };
        inline for (.{ "rpcmem_alloc2", "rpcmem_free" }) |name| {
            @field(session, name) = lib.lookup(@TypeOf(@field(session, name)), name) orelse return error.MissingRpcmem;
        }
        if (!api.enableUnsigned()) return error.UnsignedSession;
        if ((api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
        if (api.remote_handle64_open(probe.uri, &session.handle) != 0) return error.OpenFailed;
        return session;
    }

    fn close(self: *Session) void {
        _ = self.api.remote_handle64_close(self.handle);
        self.lib.close();
    }

    fn allocReply(self: *Session) !*Reply {
        const bytes = std.mem.alignForward(usize, @sizeOf(Reply), 4096);
        const ptr = self.rpcmem_alloc2(25, 1, bytes) orelse return error.DmaAllocationFailed;
        errdefer self.rpcmem_free(ptr);
        if (@intFromPtr(ptr) % @alignOf(Reply) != 0) return error.DmaAlignment;
        const reply: *Reply = @ptrCast(@alignCast(ptr));
        reply.* = std.mem.zeroes(Reply);
        return reply;
    }

    fn invoke(self: *Session, req_version: u32, mode: u32, requested: u32) !Reply {
        self.sequence +%= 1;
        var req = Request{ .version = req_version, .sequence = self.sequence, .mode = mode, .requested = requested };
        const reply_ptr = try self.allocReply();
        defer self.rpcmem_free(reply_ptr);
        var args = [_]probe.RemoteArg{
            .{ .buf = .{ .pv = &req, .nLen = @sizeOf(Request) } },
            .{ .buf = .{ .pv = reply_ptr, .nLen = @sizeOf(Reply) } },
        };
        const rc = self.api.remote_handle64_invoke(self.handle, method, &args);
        if (rc != 0) return error.InvokeFailed;
        const reply = reply_ptr.*;
        if (reply.hap.version != version or reply.hap.sequence != req.sequence) return error.InvalidReply;
        if (reply.requested != requested) return error.InvalidReply;
        return reply;
    }
};

fn hardwareAvailable() bool {
    return std.testing.environ.getPosix("DSP_LIBRARY_PATH") != null;
}

fn expectCleanNormal(reply: Reply, requested: u32) !void {
    try expectEqual(@as(u32, 0), reply.final_status);
    try expectEqual(requested, reply.requested);
    try assert(reply.grant_size >= requested);
    try assert(reply.grant_size <= max_bytes);
    try assert(reply.alignment >= 128);
    try expectEqual(@as(u32, 0), reply.pattern_mismatches);
    try expectEqual(@as(u32, 0), reply.guard_mismatches);
    try expectEqual(@as(i32, 0), reply.first_release_rc);
    try expectEqual(@as(i32, 0), reply.hap.vtcm_rc);
    try assert(reply.hap.rctx != 0);
    try assert(reply.hap.vtcm_size >= requested);
    try assert(reply.hap.arch >= 73);
    try expectEqual(@as(i32, 0), reply.hap.power_rc);
    try expectEqual(@as(i32, 0), reply.hap.dcvs_rc);
    try expectEqual(@as(i32, 0), reply.hap.hvx_power_rc);
    try expectEqual(@as(i32, 0), reply.hap.attr_rc);
    if (reply.contention_rc == 0) {
        try assert(reply.contention_size >= requested);
        try assert(reply.contention_size <= max_bytes);
        try expectEqual(@as(u32, 0), reply.contention_mismatches);
        try expectEqual(@as(i32, 0), reply.contention_release_rc);
    } else {
        // A denied second context is acceptable only if the first grant stayed intact.
        try expectEqual(@as(u32, 0), reply.contention_size);
        try expectEqual(@as(u32, 0), reply.contention_mismatches);
        try expectEqual(@as(i32, 0), reply.contention_release_rc);
    }
    try expectEqual(@as(i32, 0), reply.reacquire_rc);
    try assert(reply.reacquire_size >= requested);
    try assert(reply.reacquire_size <= max_bytes);
    try expectEqual(@as(u32, 0), reply.reacquire_mismatches);
    try expectEqual(@as(i32, 0), reply.reacquire_release_rc);
}

test "ABI and status constants match the frozen VTCM contract" {
    try expectEqual(@as(usize, 16), @sizeOf(Request));
    try expectEqual(@as(usize, 144), @sizeOf(Reply));
    try expectEqual(@as(u32, 8 << 20), max_bytes);
    try assert(status_too_large == 19 and status_invalid == 20 and status_mismatch == 21 and
        status_cleanup == 22 and status_fault == 23);
}

test "A2.VTCM normal grant writes guarded patterns, contends, and reacquires" {
    if (!hardwareAvailable()) return error.SkipZigTest;
    var session = try Session.open();
    defer session.close();
    const reply = try session.invoke(version, mode_normal, max_bytes);
    print("A2.VTCM normal grant={d} alignment={d} pattern_bad={d} guard_bad={d} contention_rc={d} contention_size={d} contention_bad={d} reacquire_rc={d} reacquire_size={d} reacquire_bad={d}\n", .{
        reply.grant_size, reply.alignment, reply.pattern_mismatches, reply.guard_mismatches,
        reply.contention_rc, reply.contention_size, reply.contention_mismatches,
        reply.reacquire_rc, reply.reacquire_size, reply.reacquire_mismatches,
    });
    try expectCleanNormal(reply, max_bytes);
}

test "A2.VTCM rejects oversize requests, cleans fault paths, and reopens" {
    if (!hardwareAvailable()) return error.SkipZigTest;
    var session = try Session.open();
    defer session.close();

    const oversize = try session.invoke(version, mode_normal, max_bytes + 4096);
    try expectEqual(status_too_large, oversize.final_status);
    try expectEqual(@as(u32, 0), oversize.grant_size);
    try expectEqual(@as(u32, 0), oversize.hap.rctx);
    try expectEqual(@as(i32, 0), oversize.first_release_rc);

    const fault = try session.invoke(version, mode_fault, max_bytes);
    print("A2.VTCM oversize_status={d} fault_status={d} fault_release_rc={d} fault_pattern_bad={d}\n", .{
        oversize.final_status, fault.final_status, fault.fault_release_rc, fault.pattern_mismatches,
    });
    try expectEqual(status_fault, fault.final_status);
    try expectEqual(@as(u32, 0), fault.pattern_mismatches);
    try expectEqual(@as(u32, 0), fault.guard_mismatches);
    try expectEqual(@as(i32, 0), fault.fault_release_rc);

    const clean = try session.invoke(version, mode_normal, max_bytes);
    try expectCleanNormal(clean, max_bytes);
}

test "A2.VTCM rejects zero-size requests without acquiring a grant" {
    if (!hardwareAvailable()) return error.SkipZigTest;
    var session = try Session.open();
    defer session.close();
    const reply = try session.invoke(version, mode_normal, 0);
    try expectEqual(status_invalid, reply.final_status);
    try expectEqual(@as(u32, 0), reply.grant_size);
    try expectEqual(@as(u32, 0), reply.hap.rctx);
    const clean = try session.invoke(version, mode_normal, 1 << 20);
    try expectCleanNormal(clean, 1 << 20);
}

test "A2.VTCM detects deliberate first-grant corruption before contention recheck" {
    if (!hardwareAvailable()) return error.SkipZigTest;
    var session = try Session.open();
    defer session.close();
    const corrupt = try session.invoke(version, mode_corrupt, max_bytes);
    print("A2.VTCM corruption status={d} contention_bad={d} first_release_rc={d} reacquire_rc={d}\n", .{
        corrupt.final_status, corrupt.contention_mismatches, corrupt.first_release_rc, corrupt.reacquire_rc,
    });
    try expectEqual(status_mismatch, corrupt.final_status);
    try assert(corrupt.contention_mismatches != 0);
    try expectEqual(@as(i32, 0), corrupt.first_release_rc);
    try expectEqual(@as(i32, 0), corrupt.reacquire_rc);
    try expectEqual(@as(i32, 0), corrupt.reacquire_release_rc);
    const clean = try session.invoke(version, mode_normal, max_bytes);
    try expectCleanNormal(clean, max_bytes);
}
