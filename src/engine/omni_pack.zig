const std = @import("std");
const gguf = @import("gguf.zig");
const image = @import("hexagon/image.zig");

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.smp_allocator;
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();
    _ = args.next();
    const input = args.next() orelse return usage();
    const output = args.next() orelse return usage();
    if (args.next() != null) return usage();

    var file = try gguf.Model.load(allocator, init.io, input, .{});
    defer file.deinit();
    try image.write(init.io, &file, output);
}

fn usage() error{InvalidArguments} {
    std.debug.print("usage: zig build pack-omni -- input.gguf output.hmx\n", .{});
    return error.InvalidArguments;
}
