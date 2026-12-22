const std = @import("std");
const Io = std.Io;

pub const Step = enum {
    temp_written,
    file_synced,
    before_rename,
    renamed,
    dir_synced,
};

/// Hook used by tests to prove the exact durability order and to inject
/// failures between durable phases.
pub const Hook = struct {
    ptr: ?*anyopaque = null,
    call: ?*const fn (*anyopaque, Step) anyerror!void = null,

    pub fn notify(self: Hook, step: Step) !void {
        if (self.call) |f| {
            if (self.ptr) |ptr| return f(ptr, step);
        }
    }
};

pub fn syncDirectoryHandle(dir: Io.Dir) !void {
    const builtin = @import("builtin");
    switch (builtin.os.tag) {
        .windows => return,
        else => {
            const rc = std.posix.system.fsync(dir.handle);
            switch (std.posix.errno(rc)) {
                .SUCCESS => {},
                // Some filesystems (WSL2/9p, certain network mounts) reject
                // directory fsync; file fsync plus the atomic rename still
                // provide the durability contract there.
                .INVAL, .ROFS, .BADF, .NOSYS, .OPNOTSUPP => {},
                else => return error.IoError,
            }
        },
    }
}

/// Write `bytes` to `dir_path/final_name` using temporary file -> fsync ->
/// atomic rename on the same filesystem -> directory fsync. Existing final
/// files are never replaced unless `overwrite` is true.
pub const AtomicWriteOptions = struct {
    hook: Hook = .{},
    overwrite: bool = true,
    permissions: Io.File.Permissions = .default_file,
    /// Distinguish errors before publication from an error syncing the
    /// directory after a successful rename.
    renamed: ?*bool = null,
};

/// Same-directory staging shared by byte writes, streaming projections and
/// external encryption. The exclusive temporary name is independent of the
/// final name's length and cannot follow an existing symlink.
pub const TempFile = struct {
    io: Io,
    dir: Io.Dir,
    file: Io.File,
    name: [36]u8,
    open: bool = true,
    renamed: bool = false,

    pub fn create(io: Io, dir: Io.Dir, permissions: Io.File.Permissions) !TempFile {
        var nonce: [16]u8 = undefined;
        try io.randomSecure(&nonce);
        const hex = std.fmt.bytesToHex(nonce, .lower);
        var name: [36]u8 = undefined;
        @memcpy(name[0..32], &hex);
        @memcpy(name[32..], ".tmp");
        const file = try dir.createFile(io, &name, .{ .exclusive = true, .permissions = permissions });
        return .{ .io = io, .dir = dir, .file = file, .name = name };
    }

    pub fn deinit(self: *TempFile) void {
        if (self.open) self.file.close(self.io);
        if (!self.renamed) self.dir.deleteFile(self.io, &self.name) catch {};
    }

    pub fn commit(self: *TempFile, final_name: []const u8, options: AtomicWriteOptions) !void {
        try options.hook.notify(.temp_written);
        try self.file.sync(self.io);
        self.file.close(self.io);
        self.open = false;
        try options.hook.notify(.file_synced);
        try options.hook.notify(.before_rename);
        if (options.overwrite) {
            try self.dir.rename(&self.name, self.dir, final_name, self.io);
        } else {
            try self.dir.renamePreserve(&self.name, self.dir, final_name, self.io);
        }
        self.renamed = true;
        if (options.renamed) |flag| flag.* = true;
        try options.hook.notify(.renamed);
        try syncDirectoryHandle(self.dir);
        try options.hook.notify(.dir_synced);
    }
};

pub fn atomicWrite(
    io: Io,
    dir_path: []const u8,
    final_name: []const u8,
    bytes: []const u8,
    options: AtomicWriteOptions,
) !void {
    try Io.Dir.cwd().createDirPath(io, dir_path);
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);

    var temp = try TempFile.create(io, dir, options.permissions);
    defer temp.deinit();
    var buffer: [4096]u8 = undefined;
    var file_writer = temp.file.writer(io, &buffer);
    try file_writer.interface.writeAll(bytes);
    try file_writer.interface.flush();
    try temp.commit(final_name, options);
}

/// Removes a temporary file produced by a failed atomic write. Safe to call
/// repeatedly during orphan recovery.
pub fn removeTempFile(io: Io, dir_path: []const u8, name: []const u8) void {
    var dir = Io.Dir.cwd().openDir(io, dir_path, .{}) catch return;
    defer dir.close(io);
    dir.deleteFile(io, name) catch {};
}
