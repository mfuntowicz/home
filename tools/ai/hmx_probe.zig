//! Build with `zig build-exe tools/ai/hmx_probe.zig -lc -dynamic`.
const std = @import("std");
const builtin = @import("builtin");
const print = std.debug.print;

const domain = 3;
const uri = "file:///libhome_hmx_probe.so?home_hmx_probe_handle_invoke&_modver=1.0&_dom=cdsp";
const init_sc = 0x02010100;
const hvx_init_sc = 0x03010100;
const version = 1;
const Mode = enum { caps, int, hf, @"hvx-int", @"hvx-hf" };

// Qualcomm FastRPC inc/remote.h: enum remote_dsp_attributes. These are
// raw capability reports, not a reservation or permission to issue HMX.
const Attribute = enum(u32) {
    UNSIGNED_PD_SUPPORT = 1,
    HVX_SUPPORT_128B = 3,
    VTCM_PAGE = 4,
    VTCM_COUNT = 5,
    ARCH_VER = 6,
    HMX_SUPPORT_DEPTH = 7,
    HMX_SUPPORT_SPATIAL = 8,
};

// Native host remote_arg; FastRPC translates it to an 8-byte DSP argument.
const RemoteArg = extern union {
    buf: extern struct { pv: *anyopaque, nLen: usize },
    h64: u64,
};
const Request = extern struct { version: u32, sequence: u32, layout: u32, fill: f32 };
const Reply = extern struct { version: u32, sequence: u32, status: u32, arch: u32, context_rc: i32 };
const HvxReply = extern struct { clear: Reply, hvx_rc: i32 };
const Unsigned = extern struct { domain: i32, enable: i32 };
const Capability = extern struct { domain: u32, attribute_id: u32, capability: u32 };

comptime {
    if (builtin.os.tag != .linux or builtin.cpu.arch.endian() != .little or
        !builtin.link_libc or builtin.link_mode != .dynamic or @sizeOf(RemoteArg) != 16 or
        @sizeOf(Request) != 16 or @sizeOf(Reply) != 20 or @sizeOf(HvxReply) != 24 or
        @sizeOf(Unsigned) != 8 or @sizeOf(Capability) != 12)
        @compileError("HMX probe requires little-endian LP64 Linux and -lc -dynamic");
}

const Control = *const fn (u32, *anyopaque, u32) callconv(.c) c_int;
const Api = struct {
    remote_session_control: Control,
    remote_handle_control: Control,
    remote_handle64_open: *const fn ([*:0]const u8, *u64) callconv(.c) c_int,
    remote_handle64_invoke: *const fn (u64, u32, [*]RemoteArg) callconv(.c) c_int,
    remote_handle64_close: *const fn (u64) callconv(.c) c_int,

    fn query(self: *const Api, attr: Attribute) ?u32 {
        const id = @backingInt(attr);
        var q = Capability{ .domain = domain, .attribute_id = id, .capability = 0 };
        const rc = self.remote_handle_control(2, &q, @sizeOf(Capability)); // DSPRPC_GET_DSP_INFO
        if (rc != 0) {
            print("cdsp {s} id={d} rc={d} value=unknown\n", .{ @tagName(attr), id, rc });
            return null;
        }
        print("cdsp {s} id={d} rc=0 value={d}\n", .{ @tagName(attr), id, q.capability });
        return q.capability;
    }
};

fn usage(code: u8) u8 {
    print(
        \\usage: hmx_probe [caps]
        \\       DSP_LIBRARY_PATH=/absolute/trusted/dir hmx_probe int|hf|hvx-int|hvx-hf
        \\caps (default): query cDSP capabilities without opening the service.
        \\int/hf: request one integer/FP16 clear through a trusted HMX provider.
        \\hvx-int/hvx-hf: also lock HVX. HVX alone never authorizes HMX.
        \\exit: 0 queried/issued (no readback), 1 failure, 2 usage, 3 unavailable/denied, 124 timeout
        \\
    , .{});
    return code;
}

// Bound the entire synchronous experiment, including open and close. A
// timed-out process must not reuse live RPC buffers or attempt another call.
fn timedOut(_: std.posix.SIG) callconv(.c) void {
    std.c._exit(124);
}

pub fn main(init: std.process.Init) u8 {
    var args = init.minimal.args.iterate();
    _ = args.skip();
    const arg = args.next() orelse "caps";
    if (args.next() != null) return usage(2);
    const mode = std.meta.stringToEnum(Mode, arg) orelse
        return usage(if (std.mem.eql(u8, arg, "--help")) 0 else 2);
    const path = init.environ_map.get("DSP_LIBRARY_PATH") orelse "";
    if (mode != .caps and (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null))
        return usage(2);

    const action = std.posix.Sigaction{
        .handler = .{ .handler = timedOut },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.ALRM, &action, null);
    var mask = std.posix.sigemptyset();
    std.posix.sigaddset(&mask, .ALRM);
    std.posix.sigprocmask(std.posix.SIG.UNBLOCK, &mask, null);
    _ = std.c.alarm(8);
    defer _ = std.c.alarm(0);

    var lib = std.DynLib.open("libcdsprpc.so.1") catch |err| {
        print("dlopen libcdsprpc.so.1: {s}\n", .{@errorName(err)});
        return 1;
    };
    defer lib.close();
    var api: Api = undefined;
    inline for (@typeInfo(Api).@"struct".field_names) |name| {
        @field(api, name) = lib.lookup(@TypeOf(@field(api, name)), name) orelse {
            print("libcdsprpc.so.1: missing {s}\n", .{name});
            return 1;
        };
    }

    // Must be the first FastRPC call, before even the capability query.
    var unsigned: Unsigned = .{ .domain = domain, .enable = 1 };
    const session_rc = api.remote_session_control(2, &unsigned, @sizeOf(Unsigned));
    if (session_rc != 0) {
        print("unsigned cDSP session rc={d}\n", .{session_rc});
        return 1;
    }
    const unsigned_pd = api.query(.UNSIGNED_PD_SUPPORT);
    var complete = true;
    for ([_]Attribute{ .HVX_SUPPORT_128B, .VTCM_PAGE, .VTCM_COUNT, .ARCH_VER, .HMX_SUPPORT_DEPTH, .HMX_SUPPORT_SPATIAL }) |attr| {
        if (api.query(attr) == null) complete = false;
    }
    if (unsigned_pd == null) return 1;
    if (unsigned_pd.? != 1) return 3;
    if (mode == .caps) return if (complete) 0 else 1;

    // Older drivers may not implement every diagnostic. Only the unsigned
    // PD check gates open; context ownership is checked on the DSP.
    const with_hvx = mode == .@"hvx-int" or mode == .@"hvx-hf";
    const layout: u32 = if (mode == .int or mode == .@"hvx-int") 1 else 2;
    var handle: u64 = 0;
    const open_rc = api.remote_handle64_open(uri, &handle);
    if (open_rc != 0) {
        print("open {s} rc={d} DSP_LIBRARY_PATH={s}\n", .{ uri, open_rc, path });
        return 1;
    }

    var request: Request = .{ .version = version, .sequence = 1, .layout = layout, .fill = 0 };
    var result = std.mem.zeroes(HvxReply);
    var buffers = [_]RemoteArg{
        .{ .buf = .{ .pv = &request, .nLen = @sizeOf(Request) } },
        .{ .buf = .{ .pv = &result, .nLen = if (with_hvx) @sizeOf(HvxReply) else @sizeOf(Reply) } },
    };
    const start = std.Io.Clock.awake.now(init.io);
    const invoke_rc = api.remote_handle64_invoke(handle, if (with_hvx) hvx_init_sc else init_sc, &buffers);
    const elapsed = start.durationTo(std.Io.Clock.awake.now(init.io)).nanoseconds;
    const close_rc = api.remote_handle64_close(handle);
    if (invoke_rc != 0 or close_rc != 0) {
        print("invoke_rc={d} close_rc={d} elapsed_ns={d}\n", .{ invoke_rc, close_rc, elapsed });
        return 1;
    }
    const reply = result.clear;
    if (reply.version != version or reply.sequence != request.sequence) {
        print("invalid reply version={d} sequence={d} elapsed_ns={d}\n", .{ reply.version, reply.sequence, elapsed });
        return 1;
    }
    const status: []const u8 = switch (reply.status) {
        0 => "issued-no-readback",
        1 => "unavailable-no-context-provider",
        2 => "unsupported",
        3 => "bad-layout",
        4 => "nonfinite",
        5 => "context-denied",
        6 => "release-failed",
        7 => "hvx-locked-no-hmx-context-provider",
        8 => "hvx-lock-denied",
        9 => "hvx-unlock-failed",
        else => "invalid-status",
    };
    print("hmx_probe mode={s} compiled_arch={d} status={s}({d}) context_rc={d} hvx_rc={d} elapsed_ns={d}\n", .{
        arg, reply.arch, status, reply.status, reply.context_rc, result.hvx_rc, elapsed,
    });
    if (result.hvx_rc != 0 and reply.status != 8) return 1;
    return switch (reply.status) {
        0 => if (reply.arch >= 68 and reply.context_rc == 0) 0 else 1,
        1 => if (!with_hvx) 3 else 1,
        2, 5 => 3,
        7 => if (with_hvx and reply.context_rc == 0) 3 else 1,
        8 => if (with_hvx and result.hvx_rc != 0) 3 else 1,
        else => 1,
    };
}
