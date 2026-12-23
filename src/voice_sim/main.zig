const std = @import("std");
const sim = @import("voice_sim");

const usage = "Usage: voice-sim --kit-dir DIR --out PATH\n";

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var args = init.minimal.args.iterate();
    _ = args.next();
    var kit_dir: ?[]const u8 = null;
    var out: ?[]const u8 = null;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help")) return std.Io.File.stdout().writeStreamingAll(io, usage);
        const option = if (std.mem.eql(u8, arg, "--kit-dir")) &kit_dir else if (std.mem.eql(u8, arg, "--out")) &out else return error.InvalidArgument;
        if (option.* != null) return error.DuplicateArgument;
        const value = args.next() orelse return error.MissingArgument;
        if (value.len == 0 or std.mem.startsWith(u8, value, "--")) return error.InvalidArgument;
        option.* = value;
    }
    if (kit_dir == null or out == null) {
        try std.Io.File.stderr().writeStreamingAll(io, usage);
        return error.MissingArgument;
    }

    const cwd = std.Io.Dir.cwd();
    const dir = try cwd.openDir(io, kit_dir.?, .{});
    defer dir.close(io);
    var storage: [sim.kit_bytes]u8 = undefined;
    const kit = try sim.Kit.load(io, dir, &storage);
    var output: [sim.output_bytes]u8 = undefined;
    var writer = std.Io.Writer.fixed(&output);
    try kit.replay(&writer);
    try cwd.writeFile(io, .{ .sub_path = out.?, .data = writer.buffered() });
}
