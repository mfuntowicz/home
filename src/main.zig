const std = @import("std");
const runtime = @import("runtime");

pub fn main(init: std.process.Init) !void {
    const args = init.minimal.args.vector;
    if (args.len < 2 or !std.mem.eql(u8, std.mem.span(args[1]), "agent"))
        return runtime.main(init);

    const arena = init.arena.allocator();
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try std.process.executableDirPath(init.io, &buf);
    const bin_dir = buf[0..len];
    const argv = try arena.alloc([]const u8, args.len);
    argv[0] = try std.fs.path.join(arena, &.{ bin_dir, "omni-infer" });
    argv[1] = "--chat";
    for (argv[2..], args[2..]) |*out, arg| out.* = std.mem.span(arg);

    // The local worker needs model and runtime paths, not controller credentials.
    var env = std.process.Environ.Map.init(arena);
    for ([_][]const u8{
        "HOME",
        "XDG_DATA_HOME",
        "HOME_LFM3_BACKBONE",
        "HOME_LFM3_TOKENIZER",
        "HOME_LFM3_BACKBONE_HMX",
        "DSP_LIBRARY_PATH",
        "LD_LIBRARY_PATH",
    }) |key| {
        if (init.environ_map.get(key)) |value| try env.put(key, value);
    }
    // Match install-omni's bin/ and lib/ layout, even through a PATH symlink.
    // Never use the caller's current directory as a DSP search path.
    if (env.get("DSP_LIBRARY_PATH") == null and std.mem.eql(u8, std.fs.path.basename(bin_dir), "bin")) {
        const prefix = std.fs.path.dirname(bin_dir).?;
        try env.put("DSP_LIBRARY_PATH", try std.fs.path.join(arena, &.{ prefix, "lib" }));
    }

    const err = std.process.replace(init.io, .{
        .exe = .{ .path = .cwd() },
        .argv = argv,
        .environ_map = &env,
    });
    std.log.err("homed agent: cannot start omni-infer ({s}); install it next to homed with `zig build`", .{@errorName(err)});
    std.process.exit(1);
}
