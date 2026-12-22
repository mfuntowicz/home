const std = @import("std");
const Io = std.Io;
const builtin = @import("builtin");

pub const io = Io.Threaded.global_single_threaded.io();

pub const sqlite3 = opaque {};
pub const sqlite3_stmt = opaque {};
pub const sqlite3_backup = opaque {};

pub const SQLITE_OK: c_int = 0;
pub const SQLITE_BUSY: c_int = 5;
pub const SQLITE_LOCKED: c_int = 6;
pub const SQLITE_NOMEM: c_int = 7;
pub const SQLITE_READONLY: c_int = 8;
pub const SQLITE_INTERRUPT: c_int = 9;
pub const SQLITE_IOERR: c_int = 10;
pub const SQLITE_CORRUPT: c_int = 11;
pub const SQLITE_FULL: c_int = 13;
pub const SQLITE_CANTOPEN: c_int = 14;
pub const SQLITE_CONSTRAINT: c_int = 19;
pub const SQLITE_NOTADB: c_int = 26;
pub const SQLITE_ROW: c_int = 100;
pub const SQLITE_DONE: c_int = 101;
pub const SQLITE_CONSTRAINT_FOREIGNKEY: c_int = SQLITE_CONSTRAINT | (3 << 8);
pub const SQLITE_CONSTRAINT_PRIMARYKEY: c_int = SQLITE_CONSTRAINT | (6 << 8);
pub const SQLITE_CONSTRAINT_UNIQUE: c_int = SQLITE_CONSTRAINT | (8 << 8);
pub const SQLITE_CONSTRAINT_ROWID: c_int = SQLITE_CONSTRAINT | (10 << 8);
pub const SQLITE_OPEN_READONLY: c_int = 0x00000001;
pub const SQLITE_OPEN_READWRITE: c_int = 0x00000002;
pub const SQLITE_OPEN_CREATE: c_int = 0x00000004;
pub const SQLITE_OPEN_NOMUTEX: c_int = 0x00008000;
const SQLITE_TRANSIENT: ?*anyopaque = @ptrFromInt(std.math.maxInt(usize));

extern fn sqlite3_libversion() [*:0]const u8;
extern fn sqlite3_open_v2(
    filename: [*:0]const u8,
    ppDb: *?*sqlite3,
    flags: c_int,
    zVfs: ?[*:0]const u8,
) c_int;
extern fn sqlite3_close_v2(db: ?*sqlite3) c_int;
extern fn sqlite3_busy_timeout(db: *sqlite3, ms: c_int) c_int;
extern fn sqlite3_errmsg(db: *sqlite3) ?[*:0]const u8;
extern fn sqlite3_errcode(db: *sqlite3) c_int;
extern fn sqlite3_extended_errcode(db: *sqlite3) c_int;
extern fn sqlite3_last_insert_rowid(db: *sqlite3) i64;
extern fn sqlite3_changes64(db: *sqlite3) i64;
extern fn sqlite3_exec(
    db: *sqlite3,
    sql: [*:0]const u8,
    callback: ?*anyopaque,
    arg: ?*anyopaque,
    errmsg: ?*?*anyopaque,
) c_int;
extern fn sqlite3_prepare_v2(
    db: *sqlite3,
    zSql: [*:0]const u8,
    nByte: c_int,
    ppStmt: *?*sqlite3_stmt,
    pzTail: ?*?[*:0]const u8,
) c_int;
extern fn sqlite3_finalize(stmt: ?*sqlite3_stmt) c_int;
extern fn sqlite3_reset(stmt: *sqlite3_stmt) c_int;
extern fn sqlite3_clear_bindings(stmt: *sqlite3_stmt) c_int;
extern fn sqlite3_bind_blob(
    stmt: *sqlite3_stmt,
    idx: c_int,
    value: ?*const anyopaque,
    n: c_int,
    destructor: ?*anyopaque,
) c_int;
extern fn sqlite3_bind_text(
    stmt: *sqlite3_stmt,
    idx: c_int,
    value: ?*const anyopaque,
    n: c_int,
    destructor: ?*anyopaque,
) c_int;
extern fn sqlite3_bind_int64(stmt: *sqlite3_stmt, idx: c_int, value: i64) c_int;
extern fn sqlite3_bind_null(stmt: *sqlite3_stmt, idx: c_int) c_int;
extern fn sqlite3_step(stmt: *sqlite3_stmt) c_int;
extern fn sqlite3_column_type(stmt: *sqlite3_stmt, idx: c_int) c_int;
extern fn sqlite3_column_int64(stmt: *sqlite3_stmt, idx: c_int) i64;
extern fn sqlite3_column_text(stmt: *sqlite3_stmt, idx: c_int) ?[*]const u8;
extern fn sqlite3_column_blob(stmt: *sqlite3_stmt, idx: c_int) ?*const anyopaque;
extern fn sqlite3_column_bytes(stmt: *sqlite3_stmt, idx: c_int) c_int;
extern fn sqlite3_progress_handler(
    db: *sqlite3,
    vm_steps: c_int,
    callback: ?*const fn (?*anyopaque) callconv(.c) c_int,
    arg: ?*anyopaque,
) void;
extern fn sqlite3_backup_init(
    dest: *sqlite3,
    dest_name: [*:0]const u8,
    source: *sqlite3,
    source_name: [*:0]const u8,
) ?*sqlite3_backup;
extern fn sqlite3_backup_step(backup: *sqlite3_backup, pages: c_int) c_int;
extern fn sqlite3_backup_finish(backup: *sqlite3_backup) c_int;
extern fn sqlite3_sleep(ms: c_int) c_int;

pub const Error = error{
    DurabilityFailure,
    UniqueConstraint,
    ForeignKeyConstraint,
    ConstraintViolation,
    SqliteBusy,
    ReadTimeout,
    SqliteError,
    OutOfMemory,
};

pub fn mapCode(code: c_int) Error {
    const primary = code & 0xff;
    return switch (primary) {
        SQLITE_READONLY,
        SQLITE_FULL,
        SQLITE_IOERR,
        SQLITE_CORRUPT,
        SQLITE_NOTADB,
        SQLITE_CANTOPEN,
        => error.DurabilityFailure,
        SQLITE_CONSTRAINT => switch (code) {
            SQLITE_CONSTRAINT_UNIQUE,
            SQLITE_CONSTRAINT_PRIMARYKEY,
            SQLITE_CONSTRAINT_ROWID,
            => error.UniqueConstraint,
            SQLITE_CONSTRAINT_FOREIGNKEY => error.ForeignKeyConstraint,
            else => error.ConstraintViolation,
        },
        SQLITE_BUSY, SQLITE_LOCKED => error.SqliteBusy,
        SQLITE_INTERRUPT => error.ReadTimeout,
        SQLITE_NOMEM => error.OutOfMemory,
        else => error.SqliteError,
    };
}

pub fn version() []const u8 {
    return std.mem.span(sqlite3_libversion());
}

pub fn nowUtcMs() u64 {
    const ts = Io.Timestamp.now(io, .real);
    const ms = @divFloor(ts.nanoseconds, std.time.ns_per_ms);
    return if (ms > 0) @intCast(ms) else 0;
}

pub fn nowMonoMs() u64 {
    const ts = Io.Timestamp.now(io, .awake);
    const ms = @divFloor(ts.nanoseconds, std.time.ns_per_ms);
    return if (ms > 0) @intCast(ms) else 0;
}

fn sqlSliceZ(sql: []const u8, stack: *[2048]u8) Error![:0]const u8 {
    if (sql.len >= stack.len) {
        const z = std.heap.c_allocator.dupeSentinel(u8, sql, 0) catch return error.OutOfMemory;
        return z;
    }
    @memcpy(stack[0..sql.len], sql);
    stack[sql.len] = 0;
    return stack[0..sql.len :0];
}

pub const Db = struct {
    handle: *sqlite3,

    pub fn open(path: [:0]const u8, flags: c_int, busy_timeout_ms: u32) Error!Db {
        var handle: ?*sqlite3 = null;
        const rc = sqlite3_open_v2(path.ptr, &handle, flags, null);
        if (rc != SQLITE_OK) {
            if (handle) |h| _ = sqlite3_close_v2(h);
            return mapCode(rc);
        }
        errdefer _ = sqlite3_close_v2(handle.?);
        const db = Db{ .handle = handle.? };
        if (busy_timeout_ms > 0) {
            const brc = sqlite3_busy_timeout(db.handle, @intCast(busy_timeout_ms));
            if (brc != SQLITE_OK) return mapCode(brc);
        }
        return db;
    }

    pub fn close(self: *Db) void {
        _ = sqlite3_close_v2(self.handle);
    }

    pub fn errmsg(self: *Db) []const u8 {
        const ptr = sqlite3_errmsg(self.handle) orelse return "sqlite error";
        return std.mem.span(ptr);
    }

    pub fn extendedErrcode(self: *Db) Error {
        return mapCode(sqlite3_extended_errcode(self.handle));
    }

    pub fn lastInsertRowId(self: *Db) i64 {
        return sqlite3_last_insert_rowid(self.handle);
    }

    pub fn changes(self: *Db) i64 {
        return sqlite3_changes64(self.handle);
    }

    pub fn exec(self: *Db, sql: []const u8) Error!void {
        var stack: [2048]u8 = undefined;
        const z = try sqlSliceZ(sql, &stack);
        defer if (z.ptr != &stack) std.heap.c_allocator.free(z);
        const rc = sqlite3_exec(self.handle, z.ptr, null, null, null);
        if (rc != SQLITE_OK) return self.extendedErrcode();
    }

    pub fn prepare(self: *Db, sql: [:0]const u8) Error!Stmt {
        var stmt: ?*sqlite3_stmt = null;
        const rc = sqlite3_prepare_v2(self.handle, sql.ptr, -1, &stmt, null);
        if (rc != SQLITE_OK) return self.extendedErrcode();
        return .{ .handle = stmt.?, .db = self.handle };
    }

    pub fn pragmaInt(self: *Db, sql: [:0]const u8) Error!i64 {
        var stmt = try self.prepare(sql);
        defer stmt.finalize();
        if (!try stmt.step()) return error.SqliteError;
        return stmt.columnInt(0);
    }

    pub fn pragmaText(self: *Db, sql: [:0]const u8, out: []u8) Error![]const u8 {
        var stmt = try self.prepare(sql);
        defer stmt.finalize();
        if (!try stmt.step()) return error.SqliteError;
        const text = stmt.columnText(0) orelse "";
        if (text.len > out.len) return error.SqliteError;
        @memcpy(out[0..text.len], text);
        return out[0..text.len];
    }

    /// Online backup using the SQLite backup API. Never copies a live file.
    pub fn backupTo(self: *Db, dest_path: [:0]const u8) Error!void {
        _ = removeFile(dest_path);
        var sidecar_buf: [4100]u8 = undefined;
        if (dest_path.len + 4 < sidecar_buf.len) {
            @memcpy(sidecar_buf[0..dest_path.len], dest_path);
            @memcpy(sidecar_buf[dest_path.len .. dest_path.len + 4], "-wal");
            _ = removeFile(sidecar_buf[0 .. dest_path.len + 4]);
            @memcpy(sidecar_buf[dest_path.len .. dest_path.len + 4], "-shm");
            _ = removeFile(sidecar_buf[0 .. dest_path.len + 4]);
        }
        var dest: ?*sqlite3 = null;
        const open_rc = sqlite3_open_v2(
            dest_path.ptr,
            &dest,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
            null,
        );
        if (open_rc != SQLITE_OK) {
            if (dest) |d| _ = sqlite3_close_v2(d);
            return mapCode(open_rc);
        }
        defer _ = sqlite3_close_v2(dest.?);
        const backup = sqlite3_backup_init(dest.?, "main", self.handle, "main") orelse
            return mapCode(sqlite3_errcode(dest.?));
        var step_rc: c_int = SQLITE_OK;
        while (true) {
            step_rc = sqlite3_backup_step(backup, -1);
            if (step_rc == SQLITE_DONE) break;
            if (step_rc == SQLITE_OK) continue;
            if (step_rc == SQLITE_BUSY or step_rc == SQLITE_LOCKED) {
                _ = sqlite3_sleep(1);
                continue;
            }
            break;
        }
        const finish_rc = sqlite3_backup_finish(backup);
        if (step_rc != SQLITE_DONE) return mapCode(step_rc);
        if (finish_rc != SQLITE_OK) return mapCode(finish_rc);
    }
};

pub const Stmt = struct {
    handle: *sqlite3_stmt,
    db: *sqlite3,

    pub fn finalize(self: *Stmt) void {
        _ = sqlite3_finalize(self.handle);
    }

    pub fn reset(self: *Stmt) void {
        _ = sqlite3_reset(self.handle);
        _ = sqlite3_clear_bindings(self.handle);
    }

    fn check(self: *Stmt, rc: c_int) Error!void {
        if (rc != SQLITE_OK) return mapCode(sqlite3_extended_errcode(self.db));
    }

    pub fn bindBlob(self: *Stmt, idx: c_int, bytes: []const u8) Error!void {
        const ptr: ?*const anyopaque = if (bytes.len == 0) @ptrCast(&blob_anchor) else @ptrCast(bytes.ptr);
        try self.check(sqlite3_bind_blob(self.handle, idx, ptr, @intCast(bytes.len), SQLITE_TRANSIENT));
    }

    pub fn bindText(self: *Stmt, idx: c_int, text: []const u8) Error!void {
        const ptr: ?*const anyopaque = if (text.len == 0) @ptrCast(&text_anchor) else @ptrCast(text.ptr);
        try self.check(sqlite3_bind_text(self.handle, idx, ptr, @intCast(text.len), SQLITE_TRANSIENT));
    }

    pub fn bindOptionalText(self: *Stmt, idx: c_int, text: ?[]const u8) Error!void {
        if (text) |t| {
            try self.bindText(idx, t);
        } else {
            try self.bindNull(idx);
        }
    }

    pub fn bindInt(self: *Stmt, idx: c_int, value: i64) Error!void {
        try self.check(sqlite3_bind_int64(self.handle, idx, value));
    }

    pub fn bindU64(self: *Stmt, idx: c_int, value: u64) Error!void {
        if (value > std.math.maxInt(i64)) return error.SqliteError;
        try self.bindInt(idx, @intCast(value));
    }

    pub fn bindOptionalU64(self: *Stmt, idx: c_int, value: ?u64) Error!void {
        if (value) |v| {
            try self.bindU64(idx, v);
        } else {
            try self.bindNull(idx);
        }
    }

    pub fn bindOptionalBlob(self: *Stmt, idx: c_int, bytes: ?[]const u8) Error!void {
        if (bytes) |b| {
            try self.bindBlob(idx, b);
        } else {
            try self.bindNull(idx);
        }
    }

    pub fn bindPublicId(self: *Stmt, idx: c_int, id: [16]u8) Error!void {
        try self.bindBlob(idx, &id);
    }

    pub fn bindOptionalPublicId(self: *Stmt, idx: c_int, id: ?[16]u8) Error!void {
        if (id) |value| {
            try self.bindPublicId(idx, value);
        } else {
            try self.bindNull(idx);
        }
    }

    pub fn bindNull(self: *Stmt, idx: c_int) Error!void {
        try self.check(sqlite3_bind_null(self.handle, idx));
    }

    pub fn step(self: *Stmt) Error!bool {
        const rc = sqlite3_step(self.handle);
        return switch (rc) {
            SQLITE_ROW => true,
            SQLITE_DONE => false,
            else => mapCode(sqlite3_extended_errcode(self.db)),
        };
    }

    pub fn columnType(self: *Stmt, idx: c_int) c_int {
        return sqlite3_column_type(self.handle, idx);
    }

    pub fn columnIsNull(self: *Stmt, idx: c_int) bool {
        return self.columnType(idx) == 5; // SQLITE_NULL
    }

    pub fn columnInt(self: *Stmt, idx: c_int) i64 {
        return sqlite3_column_int64(self.handle, idx);
    }

    pub fn columnBool(self: *Stmt, idx: c_int) bool {
        return self.columnInt(idx) != 0;
    }

    pub fn columnText(self: *Stmt, idx: c_int) ?[]const u8 {
        if (self.columnIsNull(idx)) return null;
        const ptr = sqlite3_column_text(self.handle, idx) orelse return "";
        const len: usize = @intCast(sqlite3_column_bytes(self.handle, idx));
        return ptr[0..len];
    }

    pub fn columnBlob(self: *Stmt, idx: c_int) ?[]const u8 {
        if (self.columnIsNull(idx)) return null;
        const len: usize = @intCast(sqlite3_column_bytes(self.handle, idx));
        if (len == 0) return "";
        const ptr = sqlite3_column_blob(self.handle, idx) orelse return "";
        return @as([*]const u8, @ptrCast(ptr))[0..len];
    }

    pub fn columnPublicId(self: *Stmt, idx: c_int) Error![16]u8 {
        const blob = self.columnBlob(idx) orelse return error.SqliteError;
        if (blob.len != 16) return error.SqliteError;
        var out: [16]u8 = undefined;
        @memcpy(&out, blob);
        return out;
    }

    pub fn columnOptionalPublicId(self: *Stmt, idx: c_int) Error!?[16]u8 {
        if (self.columnIsNull(idx)) return null;
        return try self.columnPublicId(idx);
    }
};

const blob_anchor: [1]u8 = .{0};
const text_anchor: [1]u8 = .{0};

pub fn configureForeignKeys(db: *Db) Error!void {
    try db.exec("PRAGMA foreign_keys = ON;");
    const enabled = try db.pragmaInt("PRAGMA foreign_keys;");
    if (enabled != 1) return error.SqliteError;
}

pub fn setProgressHandler(
    db: *Db,
    userdata: ?*anyopaque,
    callback: ?*const fn (?*anyopaque) callconv(.c) c_int,
) void {
    sqlite3_progress_handler(db.handle, 1000, callback, userdata);
}

pub fn progressDeadlineCallback(userdata: ?*anyopaque) callconv(.c) c_int {
    const deadline_ptr: *const std.atomic.Value(u64) = @ptrCast(@alignCast(userdata.?));
    const deadline = deadline_ptr.load(.acquire);
    if (deadline == 0) return 0;
    return if (nowMonoMs() > deadline) 1 else 0;
}

pub fn pathExists(path: []const u8) bool {
    _ = Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return true;
}

pub fn fileSize(path: []const u8) ?u64 {
    const st = Io.Dir.cwd().statFile(io, path, .{}) catch return null;
    return st.size;
}

const LinuxStatFs = extern struct {
    f_type: u64,
    f_bsize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_fsid: [2]u32,
    f_namelen: u64,
    f_frsize: u64,
    f_flags: u64,
    f_spare: [4]u64,
};

pub fn freeBytes(path: []const u8) ?u64 {
    if (builtin.os.tag != .linux) return null;
    var file = Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only }) catch return null;
    defer file.close(io);
    const linux = std.os.linux;
    var st: LinuxStatFs = std.mem.zeroes(LinuxStatFs);
    const rc = linux.syscall2(.fstatfs, @intCast(file.handle), @intFromPtr(&st));
    if (linux.errno(rc) != .SUCCESS) return null;
    const frsize: u64 = if (st.f_frsize > 0) st.f_frsize else st.f_bsize;
    return st.f_bavail * frsize;
}

pub fn removeFile(path: []const u8) bool {
    Io.Dir.cwd().deleteFile(io, path) catch return false;
    return true;
}

pub fn readFileAlloc(allocator: std.mem.Allocator, path: []const u8) Error![]u8 {
    return Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024 * 1024)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.SqliteError,
    };
}

pub const DirEntryName = struct {
    allocator: std.mem.Allocator,
    names: [][]u8,

    pub fn deinit(self: *DirEntryName) void {
        for (self.names) |name| self.allocator.free(name);
        self.allocator.free(self.names);
    }
};

/// Lists regular file names in `dir_path` (non-recursive). Used for idempotent
/// archive spool orphan recovery.
pub fn listRegularFiles(allocator: std.mem.Allocator, dir_path: []const u8) Error!DirEntryName {
    var dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch return error.SqliteError;
    defer dir.close(io);
    var list = std.ArrayList([]u8).empty;
    errdefer {
        for (list.items) |n| allocator.free(n);
        list.deinit(allocator);
    }
    var it = dir.iterate();
    while (it.next(io) catch return error.SqliteError) |entry| {
        if (entry.kind != .file) continue;
        const owned = allocator.dupe(u8, entry.name) catch return error.OutOfMemory;
        list.append(allocator, owned) catch {
            allocator.free(owned);
            return error.OutOfMemory;
        };
    }
    return .{
        .allocator = allocator,
        .names = list.toOwnedSlice(allocator) catch return error.OutOfMemory,
    };
}

test "sqlite wrapper exposes compiled library and pragmas" {
    try std.testing.expect(std.mem.startsWith(u8, version(), "3."));
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = tmp.dir.realPath(std.testing.io, &path_buf) catch unreachable;
    const dir_path = path_buf[0..n];
    const db_path = try std.fs.path.join(std.testing.allocator, &.{ dir_path, "sqlite-test.db" });
    defer std.testing.allocator.free(db_path);
    const db_path_z = try std.testing.allocator.dupeSentinel(u8, db_path, 0);
    defer std.testing.allocator.free(db_path_z);
    var db = try Db.open(db_path_z, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, 5000);
    defer db.close();
    try db.exec("PRAGMA journal_mode = WAL;");
    var mode_buf: [16]u8 = undefined;
    const mode = try db.pragmaText("PRAGMA journal_mode;", &mode_buf);
    try std.testing.expectEqualStrings("wal", mode);
    try configureForeignKeys(&db);
    try db.exec("PRAGMA synchronous = FULL;");
    try std.testing.expectEqual(@as(i64, 2), try db.pragmaInt("PRAGMA synchronous;"));
}
