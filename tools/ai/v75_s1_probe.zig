//! Method 18, one binary challenge and one raw cDSP reply. See build_v75_s1_probe.py.
const std = @import("std");
const builtin = @import("builtin");
const rpc = @import("hmx_probe.zig");
const pins = @import("build_id");
const print = std.debug.print;
const scalar = 0x12010100;
const selector = 0x31535648;
const ventuno_arch_ver = 0x8d75; // DSPRPC_GET_DSP_INFO raw value, not __HEXAGON_ARCH__.

comptime {
    if (builtin.cpu.arch != .aarch64 or builtin.os.tag != .linux)
        @compileError("S1 is a Ventuno cDSP probe, not a local CPU path");
}

fn fileDigest(io: std.Io, path: []const u8, self: bool) ![64]u8 {
    const file = try std.Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only, .follow_symlinks = self });
    defer file.close(io);
    const size = (try file.stat(io)).size;
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [16384]u8 = undefined;
    var off: u64 = 0;
    while (off < size) {
        const span = buf[0..@min(buf.len, size - off)];
        if (try file.readPositionalAll(io, span, off) != span.len) return error.TruncatedImage;
        hash.update(span);
        off += span.len;
    }
    return std.fmt.bytesToHex(hash.finalResult(), .lower);
}

pub fn main(init: std.process.Init) !void {
    const path = init.environ_map.get("DSP_LIBRARY_PATH") orelse return error.MissingPath;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null)
        return error.UntrustedPath;
    var name: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const skel = try std.fmt.bufPrint(&name, "{s}/libhome_hmx_probe.so", .{path});
    const host_hash = try fileDigest(init.io, "/proc/self/exe", true);
    const skel_hash = try fileDigest(init.io, skel, false);
    print("build_id={s} loaded_host_sha256={s} loaded_skeleton_sha256={s}\n", .{ pins.id, host_hash, skel_hash });
    if (!std.mem.eql(u8, &skel_hash, pins.skeleton)) return error.StaleSkeleton;

    var tx: [125 * 128]u8 align(128) = undefined;
    var rx: [227 * 128]u8 align(128) = @splat(0xa5);
    const request = try std.Io.Dir.cwd().readFile(init.io, "request.bin", &tx);
    if (request.len != tx.len or std.mem.readInt(u32, tx[4..8], .little) != selector or
        !std.mem.eql(u8, tx[64..128], pins.id)) return error.BadChallenge;
    rpc.installWatchdog();
    _ = std.c.alarm(8);
    defer _ = std.c.alarm(0);
    var lib = try std.DynLib.open("libcdsprpc.so.1");
    defer lib.close();
    const api = rpc.Api.bind(&lib) orelse return error.MissingFastRPC;
    if (!api.enableUnsigned() or (api.query(.UNSIGNED_PD_SUPPORT) orelse 0) != 1 or
        (api.query(.ARCH_VER) orelse 0) != ventuno_arch_ver or (api.query(.HVX_SUPPORT_128B) orelse 0) == 0)
        return error.Unsupported;
    var handle: u64 = 0;
    const open_rc = api.remote_handle64_open(rpc.uri, &handle);
    print("uri={s} DSP_LIBRARY_PATH={s} open_rc={d}\n", .{ rpc.uri, path, open_rc });
    if (open_rc != 0) return error.OpenFailed;
    var args = [_]rpc.RemoteArg{
        .{ .buf = .{ .pv = &tx, .nLen = tx.len } },
        .{ .buf = .{ .pv = &rx, .nLen = rx.len } },
    };
    const invoke_rc = api.remote_handle64_invoke(handle, scalar, &args);
    const close_rc = api.remote_handle64_close(handle);
    print("scalar=0x{x} tx={d} rx={d} invoke_rc={d} close_rc={d}\n", .{ scalar, tx.len, rx.len, invoke_rc, close_rc });
    if (invoke_rc != 0 or close_rc != 0) return error.FastRPCFailed;
    if (!std.mem.eql(u8, tx[0..12], rx[0..12]) or !std.mem.eql(u8, rx[64..128], pins.id) or
        std.mem.readInt(u32, rx[12..16], .little) != selector or std.mem.readInt(u32, rx[16..20], .little) != 0 or
        std.mem.readInt(u32, rx[20..24], .little) != 75 or std.mem.readInt(u32, rx[24..28], .little) != 128 or
        std.mem.readInt(u32, rx[60..64], .little) != 3) return error.WrongRoute;
    if (!std.mem.eql(u8, tx[128..], rx[rx.len - (tx.len - 128) ..])) return error.ChangedChallenge;
    try std.Io.File.stdout().writeStreamingAll(init.io, &rx);
}
