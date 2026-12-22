const std = @import("std");
const fsutil = @import("fsutil.zig");

pub const BackupConfig = struct {
    tool: Tool = .age,
    tool_path: []const u8 = "age",
    recipient: ?[]const u8 = null,
    identity_file: ?[]const u8 = null,
    require_separate_from_analytics: bool = true,
    /// All configured readable spool, projection and export roots. Separation
    /// cannot be established without knowing these directories.
    analytics_roots: []const []const u8 = &.{},
};

pub const Tool = enum {
    age,
    rage,
};

pub const EncryptInvocation = struct {
    program: []const u8,
    args: []const []const u8,
    temp_output_path: []const u8,
};

pub const Executor = struct {
    ptr: ?*anyopaque = null,
    run_fn: ?*const fn (*anyopaque, EncryptInvocation) anyerror!void = null,

    pub fn run(self: Executor, invocation: EncryptInvocation) !void {
        if (self.run_fn) |f| {
            if (self.ptr) |ptr| return f(ptr, invocation);
        }
        return error.ToolUnavailable;
    }
};

pub const EncryptReceipt = struct {
    program: []const u8,
    output_path: []const u8,
    command_summary: []const u8,
};

pub fn buildEncryptCommand(
    allocator: std.mem.Allocator,
    config: BackupConfig,
    source_path: []const u8,
    dest_path: []const u8,
) !EncryptInvocation {
    if (config.recipient == null) return error.RecipientRequired;

    var args = std.ArrayList([]const u8).empty;
    defer args.deinit(allocator);

    try args.append(allocator, "-r");
    try args.append(allocator, config.recipient.?);
    try args.append(allocator, "-o");
    try args.append(allocator, dest_path);
    try args.append(allocator, source_path);

    return .{
        .program = config.tool_path,
        .args = try args.toOwnedSlice(allocator),
        .temp_output_path = dest_path,
    };
}

pub fn encryptBackup(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: BackupConfig,
    source_path: []const u8,
    dest_path: []const u8,
    executor: Executor,
) !EncryptReceipt {
    if (config.recipient == null) return error.RecipientRequired;
    if (std.mem.eql(u8, source_path, dest_path)) return error.SamePath;

    const parent = std.fs.path.dirname(dest_path) orelse ".";
    const filename = std.fs.path.basename(dest_path);
    var dir = try std.Io.Dir.cwd().openDir(io, parent, .{ .iterate = true });
    defer dir.close(io);
    var parent_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const destination_dir = parent_buf[0..try dir.realPath(io, &parent_buf)];
    if (config.require_separate_from_analytics) {
        if (config.analytics_roots.len == 0) return error.AnalyticsRootsRequired;
        for (config.analytics_roots) |root| {
            var analytics = try std.Io.Dir.cwd().openDir(io, root, .{});
            defer analytics.close(io);
            var root_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
            const canonical = root_buf[0..try analytics.realPath(io, &root_buf)];
            if (std.mem.startsWith(u8, destination_dir, canonical) and
                (canonical.len == 1 or destination_dir.len == canonical.len or destination_dir[canonical.len] == std.fs.path.sep))
                return error.AnalyticsDestination;
        }
    }

    var temp = try fsutil.TempFile.create(io, dir, .fromMode(0o600));
    defer temp.deinit();
    const temp_path = try std.fs.path.join(allocator, &.{ destination_dir, &temp.name });
    defer allocator.free(temp_path);
    const invocation = try buildEncryptCommand(allocator, config, source_path, temp_path);
    defer allocator.free(invocation.args);

    try executor.run(invocation);

    // The executor must actually write the staging file we opened, not
    // substitute another path or leave an empty file behind.
    const output = try temp.file.stat(io);
    const named = dir.statFile(io, &temp.name, .{ .follow_symlinks = false }) catch return error.EncryptFailed;
    if (output.size == 0 or named.kind != .file or output.inode != named.inode) return error.EncryptFailed;
    try temp.commit(filename, .{});

    return .{
        .program = invocation.program,
        .output_path = dest_path,
        .command_summary = "encrypted",
    };
}

pub fn buildDecryptCommand(
    allocator: std.mem.Allocator,
    config: BackupConfig,
    encrypted_path: []const u8,
    restore_path: []const u8,
) !EncryptInvocation {
    if (config.identity_file == null) return error.IdentityRequired;

    var args = std.ArrayList([]const u8).empty;
    defer args.deinit(allocator);

    try args.append(allocator, "-d");
    try args.append(allocator, "-i");
    try args.append(allocator, config.identity_file.?);
    try args.append(allocator, "-o");
    try args.append(allocator, restore_path);
    try args.append(allocator, encrypted_path);

    return .{
        .program = config.tool_path,
        .args = try args.toOwnedSlice(allocator),
        .temp_output_path = restore_path,
    };
}

pub fn decryptBackup(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: BackupConfig,
    encrypted_path: []const u8,
    restore_path: []const u8,
    executor: Executor,
) !void {
    if (config.identity_file == null) return error.IdentityRequired;

    // Verify identity file exists.
    _ = std.Io.Dir.cwd().statFile(io, config.identity_file.?, .{}) catch return error.IdentityFileNotFound;

    const invocation = try buildDecryptCommand(allocator, config, encrypted_path, restore_path);
    defer allocator.free(invocation.args);

    try executor.run(invocation);
}

/// Document the offline-key contract.
pub const OfflineKeyContract = struct {
    pub const description =
        \\Recovery backups are encrypted with age using the recipient's public key.
        \\Recovery keys (identity files) must be stored offline and never on the board.
        \\To restore, provide the identity file path to decryptBackup; the tool will
        \\decrypt locally. Never log identity file contents or pass them through remote APIs.
        \\Encryption uses the public recipient only; the board never needs the private key.
    ;
};
