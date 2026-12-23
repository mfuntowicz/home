const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const tintDep = b.dependency("tint", .{ .target = target, .optimize = optimize });
    const ziganticDep = b.dependency("zigantic", .{ .target = target, .optimize = optimize });
    const ziganticModule = b.createModule(.{
        .root_source_file = ziganticDep.path("src/zigantic.zig"),
        .target = target,
        .optimize = optimize,
    });
    ziganticModule.addImport("tint", tintDep.module("tint"));

    const httpxModule = b.addModule("httpx", .{
        .root_source_file = b.path("src/httpx.zig"),
        .target = target,
        .optimize = optimize,
    });
    httpxModule.addImport("zigantic", ziganticModule);
    httpxModule.addImport("tint", tintDep.module("tint"));
}
