const std = @import("std");
const Io = std.Io;
const registry_gen = @import("registry_gen");
const build_options = @import("build_options");

fn tmpAbsolutePath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator) ![]u8 {
    var buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    return allocator.dupe(u8, buf[0..n]);
}

fn createIntegration(dir: Io.Dir, path: []const u8, content: []const u8) !void {
    const root_path = try std.fs.path.join(std.testing.allocator, &.{ path, "root.zig" });
    defer std.testing.allocator.free(root_path);
    try dir.writeFile(std.testing.io, .{ .sub_path = root_path, .data = content });
}

fn expectOk(outcome: registry_gen.Outcome) registry_gen.Listing {
    return switch (outcome) {
        .ok => |listing| listing,
        .failed => |diagnostic| {
            std.debug.print("unexpected diagnostic: {s}\n", .{diagnostic.detail});
            @panic("expected registry scan to succeed");
        },
    };
}

test "isValidIntegrationName enforces lowercase identifier grammar" {
    try std.testing.expect(registry_gen.isValidIntegrationName("a"));
    try std.testing.expect(registry_gen.isValidIntegrationName("hue"));
    try std.testing.expect(registry_gen.isValidIntegrationName("daikin_lan2"));
    try std.testing.expect(registry_gen.isValidIntegrationName("a_b_c"));
    try std.testing.expect(!registry_gen.isValidIntegrationName(""));
    try std.testing.expect(!registry_gen.isValidIntegrationName("1hue"));
    try std.testing.expect(!registry_gen.isValidIntegrationName("Hue"));
    try std.testing.expect(!registry_gen.isValidIntegrationName("hue-bridge"));
    try std.testing.expect(!registry_gen.isValidIntegrationName("hue.bridge"));
    try std.testing.expect(!registry_gen.isValidIntegrationName("hue bridge"));
    try std.testing.expect(!registry_gen.isValidIntegrationName("_hue"));
}

test "empty integrations directory generates valid zero-entry registry source" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    try tmp.dir.createDirPath(io, "integrations");
    const integrations = try std.fs.path.join(alloc, &.{ root, "integrations" });
    defer alloc.free(integrations);

    const outcome = try registry_gen.scanRoots(alloc, io, root, &.{integrations});
    const listing = expectOk(outcome);
    defer listing.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 0), listing.entries.len);

    const source = try registry_gen.renderRegistry(alloc, listing);
    defer alloc.free(source);
    try std.testing.expect(std.mem.find(u8, source, "pub const count: usize = 0;") != null);
    try std.testing.expect(std.mem.find(u8, source, "const h = @import(\"home\");") != null);
    try std.testing.expect(std.mem.find(u8, source, "integration_") == null);
}

test "staged directory under src/integrations is discovered without build edits" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    // Mirror the repository layout so the staged root is the source tree and
    // the generated registry derives entirely from directory membership.
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    try tmp.dir.createDirPath(io, "src/integrations");
    const integrations = try std.fs.path.join(alloc, &.{ root, "src", "integrations" });
    defer alloc.free(integrations);

    var outcome = try registry_gen.scanRoots(alloc, io, root, &.{integrations});
    var listing = expectOk(outcome);
    const initial_fp = try alloc.dupe(u8, listing.membership_fingerprint);
    defer alloc.free(initial_fp);
    listing.deinit(alloc);

    try tmp.dir.createDirPath(io, "src/integrations/zeta");
    try tmp.dir.createDirPath(io, "src/integrations/alpha");
    try tmp.dir.createDirPath(io, "src/integrations/no_root");
    try createIntegration(tmp.dir, "src/integrations/zeta", "// zeta\n");
    try createIntegration(tmp.dir, "src/integrations/alpha", "// alpha\n");

    outcome = try registry_gen.scanRoots(alloc, io, root, &.{integrations});
    listing = expectOk(outcome);
    defer listing.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 2), listing.entries.len);
    try std.testing.expectEqualStrings("alpha", listing.entries[0].id);
    try std.testing.expectEqualStrings("zeta", listing.entries[1].id);
    try std.testing.expect(!std.mem.eql(u8, initial_fp, listing.membership_fingerprint));

    const first_source = try registry_gen.renderRegistry(alloc, listing);
    defer alloc.free(first_source);
    const alpha_pos = std.mem.find(u8, first_source, "@import(\"integration_alpha\")") orelse return error.MissingAlpha;
    const zeta_pos = std.mem.find(u8, first_source, "@import(\"integration_zeta\")") orelse return error.MissingZeta;
    try std.testing.expect(alpha_pos < zeta_pos);
    try std.testing.expect(std.mem.find(u8, first_source, "comptime { h.validate.integration(\"alpha\", integration_alpha); }") != null);
    try std.testing.expect(std.mem.find(u8, first_source, "comptime { h.validate.integration(\"zeta\", integration_zeta); }") != null);
    try std.testing.expect(std.mem.find(u8, first_source, "pub const count: usize = 2;") != null);

    // Adding another directory must change both discovery output and fingerprint.
    try tmp.dir.createDirPath(io, "src/integrations/beta");
    try createIntegration(tmp.dir, "src/integrations/beta", "// beta\n");
    outcome = try registry_gen.scanRoots(alloc, io, root, &.{integrations});
    var listing2 = expectOk(outcome);
    defer listing2.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 3), listing2.entries.len);
    try std.testing.expectEqualStrings("alpha", listing2.entries[0].id);
    try std.testing.expectEqualStrings("beta", listing2.entries[1].id);
    try std.testing.expectEqualStrings("zeta", listing2.entries[2].id);
    try std.testing.expect(!std.mem.eql(u8, listing.membership_fingerprint, listing2.membership_fingerprint));
}

test "illegal integration directories are rejected with integration named" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    try tmp.dir.createDirPath(io, "integrations");
    const integrations = try std.fs.path.join(alloc, &.{ root, "integrations" });
    defer alloc.free(integrations);

    try tmp.dir.createDirPath(io, "integrations/good_one");
    try createIntegration(tmp.dir, "integrations/good_one", "// good\n");
    try tmp.dir.createDirPath(io, "integrations/Bad-Name");
    try createIntegration(tmp.dir, "integrations/Bad-Name", "// bad\n");

    const outcome = try registry_gen.scanRoots(alloc, io, root, &.{integrations});
    defer outcome.deinit(alloc);
    switch (outcome) {
        .failed => |diagnostic| {
            try std.testing.expectEqualStrings("Bad-Name", diagnostic.integration);
            try std.testing.expectEqualStrings("directory name", diagnostic.field);
            const msg = try diagnostic.format(alloc);
            defer alloc.free(msg);
            try std.testing.expect(std.mem.find(u8, msg, "Bad-Name") != null);
            try std.testing.expect(std.mem.find(u8, msg, "directory name") != null);
        },
        .ok => return error.ExpectedDiagnostic,
    }
}

test "symlink outside source tree is rejected" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const tmp_abs = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(tmp_abs);
    try tmp.dir.createDirPath(io, "project/integrations");
    try tmp.dir.createDirPath(io, "outside");
    try createIntegration(tmp.dir, "outside", "// outside\n");

    const project = try std.fs.path.join(alloc, &.{ tmp_abs, "project" });
    defer alloc.free(project);
    const integrations = try std.fs.path.join(alloc, &.{ project, "integrations" });
    defer alloc.free(integrations);
    const outside = try std.fs.path.join(alloc, &.{ tmp_abs, "outside" });
    defer alloc.free(outside);

    try tmp.dir.symLink(io, outside, "project/integrations/evil", .{ .is_directory = true });

    const outcome = try registry_gen.scanRoots(alloc, io, project, &.{integrations});
    defer outcome.deinit(alloc);
    switch (outcome) {
        .failed => |diagnostic| {
            try std.testing.expectEqualStrings("evil", diagnostic.integration);
            try std.testing.expectEqualStrings("symlink", diagnostic.field);
            try std.testing.expect(std.mem.find(u8, diagnostic.detail, "source tree") != null);
        },
        .ok => return error.ExpectedDiagnostic,
    }
}

test "symlink inside source tree is accepted" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    try tmp.dir.createDirPath(io, "project/integrations/linked");
    try tmp.dir.createDirPath(io, "project/shared");
    try tmp.dir.writeFile(io, .{ .sub_path = "project/shared/root.zig", .data = "// shared\n" });
    try tmp.dir.symLink(io, "../../shared/root.zig", "project/integrations/linked/root.zig", .{ .is_directory = false });

    const project = try std.fs.path.join(alloc, &.{ root, "project" });
    defer alloc.free(project);
    const integrations = try std.fs.path.join(alloc, &.{ project, "integrations" });
    defer alloc.free(integrations);

    const outcome = try registry_gen.scanRoots(alloc, io, project, &.{integrations});
    var listing = expectOk(outcome);
    defer listing.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), listing.entries.len);
    try std.testing.expectEqualStrings("linked", listing.entries[0].id);
}

test "root.zig symlink outside source tree is rejected" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const tmp_abs = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(tmp_abs);
    try tmp.dir.createDirPath(io, "project/integrations/evil_root");
    try tmp.dir.createDirPath(io, "outside");
    try tmp.dir.writeFile(io, .{ .sub_path = "outside/root.zig", .data = "// outside root\n" });
    const outside_file = try std.fs.path.join(alloc, &.{ tmp_abs, "outside", "root.zig" });
    defer alloc.free(outside_file);
    try tmp.dir.symLink(io, outside_file, "project/integrations/evil_root/root.zig", .{ .is_directory = false });

    const project = try std.fs.path.join(alloc, &.{ tmp_abs, "project" });
    defer alloc.free(project);
    const integrations = try std.fs.path.join(alloc, &.{ project, "integrations" });
    defer alloc.free(integrations);

    const outcome = try registry_gen.scanRoots(alloc, io, project, &.{integrations});
    defer outcome.deinit(alloc);
    switch (outcome) {
        .failed => |diagnostic| {
            try std.testing.expectEqualStrings("evil_root", diagnostic.integration);
            try std.testing.expectEqualStrings("root.zig", diagnostic.field);
            try std.testing.expect(std.mem.find(u8, diagnostic.detail, "source tree") != null);
        },
        .ok => return error.ExpectedDiagnostic,
    }
}

test "missing integrations directory yields zero entries" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const integrations = try std.fs.path.join(alloc, &.{ root, "missing_integrations" });
    defer alloc.free(integrations);

    const outcome = try registry_gen.scanRoots(alloc, io, root, &.{integrations});
    var listing = expectOk(outcome);
    defer listing.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 0), listing.entries.len);
}

test "directories without root.zig are ignored regardless of name" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    try tmp.dir.createDirPath(io, "integrations/notes");
    try tmp.dir.writeFile(io, .{ .sub_path = "integrations/notes/readme.txt", .data = "not a driver\n" });
    try tmp.dir.createDirPath(io, "integrations/Uppercase_No_Root");
    try tmp.dir.createDirPath(io, "integrations/good");
    try createIntegration(tmp.dir, "integrations/good", "// good\n");
    const integrations = try std.fs.path.join(alloc, &.{ root, "integrations" });
    defer alloc.free(integrations);

    const outcome = try registry_gen.scanRoots(alloc, io, root, &.{integrations});
    var listing = expectOk(outcome);
    defer listing.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 1), listing.entries.len);
    try std.testing.expectEqualStrings("good", listing.entries[0].id);
}

test "duplicate integration identifier across roots is rejected" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    try tmp.dir.createDirPath(io, "integrations_a/dupe");
    try tmp.dir.createDirPath(io, "integrations_b/dupe");
    try createIntegration(tmp.dir, "integrations_a/dupe", "// a\n");
    try createIntegration(tmp.dir, "integrations_b/dupe", "// b\n");
    const dir_a = try std.fs.path.join(alloc, &.{ root, "integrations_a" });
    defer alloc.free(dir_a);
    const dir_b = try std.fs.path.join(alloc, &.{ root, "integrations_b" });
    defer alloc.free(dir_b);

    const outcome = try registry_gen.scanRoots(alloc, io, root, &.{ dir_a, dir_b });
    defer outcome.deinit(alloc);
    switch (outcome) {
        .failed => |diagnostic| {
            try std.testing.expectEqualStrings("dupe", diagnostic.integration);
            try std.testing.expectEqualStrings("id", diagnostic.field);
        },
        .ok => return error.ExpectedDiagnostic,
    }
}

test "illegal directory fixture is rejected naming integration and field" {
    const alloc = std.testing.allocator;
    const integrations = try std.fs.path.join(alloc, &.{
        build_options.repo_root,
        build_options.invalid_fixtures_root,
        "illegal_directory_name",
        "integrations",
    });
    defer alloc.free(integrations);

    const outcome = try registry_gen.scanRoots(alloc, std.testing.io, build_options.repo_root, &.{integrations});
    defer outcome.deinit(alloc);
    switch (outcome) {
        .failed => |diagnostic| {
            try std.testing.expectEqualStrings("Bad-Name", diagnostic.integration);
            try std.testing.expectEqualStrings("directory name", diagnostic.field);
            const message = try diagnostic.format(alloc);
            defer alloc.free(message);
            try std.testing.expect(std.mem.find(u8, message, "Bad-Name") != null);
            try std.testing.expect(std.mem.find(u8, message, "directory name") != null);
        },
        .ok => return error.ExpectedDiagnostic,
    }
}

test "symlink outside source tree is rejected even when not a driver directory" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const tmp_abs = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(tmp_abs);
    try tmp.dir.createDirPath(io, "project/integrations");
    try tmp.dir.writeFile(io, .{ .sub_path = "outside.txt", .data = "outside\n" });
    const outside_file = try std.fs.path.join(alloc, &.{ tmp_abs, "outside.txt" });
    defer alloc.free(outside_file);
    try tmp.dir.symLink(io, outside_file, "project/integrations/outside_link", .{ .is_directory = false });

    const project = try std.fs.path.join(alloc, &.{ tmp_abs, "project" });
    defer alloc.free(project);
    const integrations = try std.fs.path.join(alloc, &.{ project, "integrations" });
    defer alloc.free(integrations);

    const outcome = try registry_gen.scanRoots(alloc, io, project, &.{integrations});
    defer outcome.deinit(alloc);
    switch (outcome) {
        .failed => |diagnostic| {
            try std.testing.expectEqualStrings("outside_link", diagnostic.integration);
            try std.testing.expectEqualStrings("symlink", diagnostic.field);
        },
        .ok => return error.ExpectedDiagnostic,
    }
}
