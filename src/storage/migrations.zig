const std = @import("std");
const sqlite = @import("sqlite.zig");
const schema = @import("schema.zig");

pub const Migration = struct {
    version: u32,
    name: []const u8,
    sql: []const u8,
    /// Incompatible migrations back up the database before applying.
    incompatible: bool = false,
};

pub const builtin_migrations = [_]Migration{
    .{
        .version = 1,
        .name = "initial",
        .sql = schema.initial,
        .incompatible = false,
    },
    .{
        .version = 2,
        .name = "history",
        .sql = schema.history,
        .incompatible = false,
    },
    .{
        .version = 3,
        .name = "instance_preferences",
        .sql =
        \\ALTER TABLE instances ADD COLUMN area_id BLOB REFERENCES areas(id) ON DELETE SET NULL;
        \\ALTER TABLE instances ADD COLUMN reauth_required INTEGER NOT NULL DEFAULT 0 CHECK(reauth_required IN (0,1));
        \\DELETE FROM ignored WHERE ignored_utc_ms = 0;
        ,
    },
    .{
        .version = 4,
        .name = "history_retention",
        .sql =
        \\CREATE INDEX event_causes ON events(cause_event_id) WHERE cause_event_id IS NOT NULL;
        \\ALTER TABLE history_counters ADD COLUMN purge_anchor_utc_ms INTEGER CHECK(purge_anchor_utc_ms >= 0);
        \\ALTER TABLE history_counters ADD COLUMN purge_has_more INTEGER NOT NULL DEFAULT 0 CHECK(purge_has_more IN (0,1));
        \\UPDATE history_counters SET purge_anchor_utc_ms = last_purge_utc_ms WHERE purge_runs > 0;
        ,
    },
    .{
        .version = 5,
        .name = "projection_identity",
        .sql =
        \\CREATE TABLE projection_identity (
        \\  id INTEGER PRIMARY KEY CHECK(id = 1),
        \\  policy BLOB NOT NULL CHECK(length(policy) = 32),
        \\  projection_id BLOB NOT NULL CHECK(length(projection_id) = 16)
        \\) STRICT;
        ,
    },
};

pub const Report = struct {
    applied: u32 = 0,
    current_version: u32 = 0,
    backup_created: bool = false,
    backup_version: u32 = 0,
};

pub const Error = sqlite.Error || error{
    MigrationFailed,
    InvalidMigrationOrder,
    BackupFailed,
};

fn ensureMetaTable(db: *sqlite.Db) Error!void {
    try db.exec(
        \\CREATE TABLE IF NOT EXISTS schema_migrations (
        \\  version INTEGER PRIMARY KEY,
        \\  name TEXT NOT NULL,
        \\  applied_utc_ms INTEGER NOT NULL
        \\);
    );
}

pub fn currentVersion(db: *sqlite.Db) Error!u32 {
    var stmt = try db.prepare("SELECT COALESCE(MAX(version), 0) FROM schema_migrations;");
    defer stmt.finalize();
    if (!try stmt.step()) return error.MigrationFailed;
    const v = stmt.columnInt(0);
    if (v < 0 or v > std.math.maxInt(u32)) return error.MigrationFailed;
    return @intCast(v);
}

pub fn backupPath(buf: []u8, db_path: []const u8, version: u32) error{NoSpaceLeft}![:0]u8 {
    return std.fmt.bufPrintSentinel(buf, "{s}.pre-v{d}.bak", .{ db_path, version }, 0) catch return error.NoSpaceLeft;
}

fn applyOne(db: *sqlite.Db, migration: Migration, now_utc_ms: u64) Error!void {
    try db.exec("BEGIN IMMEDIATE;");
    var committed = false;
    errdefer if (!committed) {
        db.exec("ROLLBACK;") catch {};
    };
    try db.exec(migration.sql);
    var stmt = try db.prepare(
        "INSERT INTO schema_migrations (version, name, applied_utc_ms) VALUES (?, ?, ?);",
    );
    defer stmt.finalize();
    try stmt.bindInt(1, @intCast(migration.version));
    try stmt.bindText(2, migration.name);
    try stmt.bindU64(3, now_utc_ms);
    _ = try stmt.step();
    try db.exec("COMMIT;");
    committed = true;
}

/// Applies every migration newer than the recorded schema version in order.
/// Each migration and its version row commit in one transaction; any error
/// rolls back the entire migration. Incompatible migrations make an online
/// SQLite backup first (never a live file copy).
pub fn applyAll(
    db: *sqlite.Db,
    db_path: []const u8,
    list: []const Migration,
    now_utc_ms: u64,
) Error!Report {
    var previous: u32 = 0;
    for (list, 0..) |m, index| {
        if (m.version == 0 or m.name.len == 0) return error.InvalidMigrationOrder;
        if (index > 0 and m.version <= previous) return error.InvalidMigrationOrder;
        previous = m.version;
    }
    try ensureMetaTable(db);
    var current = try currentVersion(db);
    var report = Report{ .current_version = current };
    for (list) |m| {
        if (m.version <= current) continue;
        if (m.incompatible and current > 0) {
            var path_buf: [4096]u8 = undefined;
            const backup_path = backupPath(&path_buf, db_path, m.version) catch return error.BackupFailed;
            db.backupTo(backup_path) catch return error.BackupFailed;
            report.backup_created = true;
            report.backup_version = m.version;
        }
        applyOne(db, m, now_utc_ms) catch |err| return err;
        current = m.version;
        report.applied += 1;
        report.current_version = current;
    }
    return report;
}

fn testDbPath(allocator: std.mem.Allocator, tmp: *std.testing.TmpDir, name: []const u8) ![:0]u8 {
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = tmp.dir.realPath(std.testing.io, &path_buf) catch return error.TestUnexpectedResult;
    const joined = try std.fs.path.join(allocator, &.{ path_buf[0..n], name });
    defer allocator.free(joined);
    return try allocator.dupeSentinel(u8, joined, 0);
}

test "migration runner applies transactionally and rolls back failures" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try testDbPath(allocator, &tmp, "migrations.db");
    defer allocator.free(path);
    var db = try sqlite.Db.open(
        path,
        sqlite.SQLITE_OPEN_READWRITE | sqlite.SQLITE_OPEN_CREATE,
        5000,
    );
    defer db.close();
    try sqlite.configureForeignKeys(&db);

    const first = [_]Migration{
        .{ .version = 1, .name = "create_a", .sql = "CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT);" },
    };
    const report1 = try applyAll(&db, path, &first, 1_000);
    try std.testing.expectEqual(@as(u32, 1), report1.applied);
    try std.testing.expectEqual(@as(u32, 1), report1.current_version);

    try db.exec("INSERT INTO a (id, v) VALUES (1, 'kept');");

    const broken = [_]Migration{
        first[0],
        .{ .version = 2, .name = "broken", .sql = "CREATE TABLE b (id INTEGER); INSERT INTO missing_table VALUES (1);" },
    };
    const failed = applyAll(&db, path, &broken, 2_000);
    try std.testing.expectError(error.SqliteError, failed);
    try std.testing.expectEqual(@as(u32, 1), try currentVersion(&db));
    // Migration 2's partial DDL must be rolled back; v1 schema and data remain.
    var count_stmt = try db.prepare("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='b';");
    defer count_stmt.finalize();
    try std.testing.expect(try count_stmt.step());
    try std.testing.expectEqual(@as(i64, 0), count_stmt.columnInt(0));
    var a_stmt = try db.prepare("SELECT v FROM a WHERE id = 1;");
    defer a_stmt.finalize();
    try std.testing.expect(try a_stmt.step());
    try std.testing.expectEqualStrings("kept", a_stmt.columnText(0).?);

    // A successful later migration still applies after a failed one.
    const fixed = [_]Migration{
        first[0],
        .{ .version = 2, .name = "fixed", .sql = "CREATE TABLE b (id INTEGER PRIMARY KEY);" },
    };
    const report2 = try applyAll(&db, path, &fixed, 3_000);
    try std.testing.expectEqual(@as(u32, 1), report2.applied);
    try std.testing.expectEqual(@as(u32, 2), report2.current_version);
    // Reapplying is a no-op.
    const report3 = try applyAll(&db, path, &fixed, 4_000);
    try std.testing.expectEqual(@as(u32, 0), report3.applied);
    try std.testing.expectEqual(@as(u32, 2), report3.current_version);
}

test "incompatible migration backs up prior schema and data" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try testDbPath(allocator, &tmp, "backup-migration.db");
    defer allocator.free(path);
    var db = try sqlite.Db.open(
        path,
        sqlite.SQLITE_OPEN_READWRITE | sqlite.SQLITE_OPEN_CREATE,
        5000,
    );
    defer db.close();

    const list = [_]Migration{
        .{ .version = 1, .name = "v1", .sql = "CREATE TABLE legacy (id INTEGER PRIMARY KEY, payload TEXT);" },
        .{ .version = 2, .name = "v2", .sql = "CREATE TABLE modern (id INTEGER PRIMARY KEY);", .incompatible = true },
    };
    const report1 = try applyAll(&db, path, list[0..1], 1_000);
    try std.testing.expectEqual(@as(u32, 1), report1.current_version);
    try db.exec("INSERT INTO legacy (id, payload) VALUES (7, 'old-data');");

    const report2 = try applyAll(&db, path, &list, 2_000);
    try std.testing.expectEqual(@as(u32, 1), report2.applied);
    try std.testing.expect(report2.backup_created);
    try std.testing.expectEqual(@as(u32, 2), report2.backup_version);

    var backup_buf: [4096]u8 = undefined;
    const backup_path = try backupPath(&backup_buf, path, 2);
    try std.testing.expect(sqlite.pathExists(backup_path));
    var backup_db = try sqlite.Db.open(backup_path, sqlite.SQLITE_OPEN_READONLY, 5000);
    defer backup_db.close();
    var stmt = try backup_db.prepare("SELECT payload FROM legacy WHERE id = 7;");
    defer stmt.finalize();
    try std.testing.expect(try stmt.step());
    try std.testing.expectEqualStrings("old-data", stmt.columnText(0).?);
    var modern_stmt = try backup_db.prepare("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='modern';");
    defer modern_stmt.finalize();
    try std.testing.expect(try modern_stmt.step());
    try std.testing.expectEqual(@as(i64, 0), modern_stmt.columnInt(0));
}

test "history migration upgrades v1 database and rolls back failures" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try testDbPath(allocator, &tmp, "history-upgrade.db");
    defer allocator.free(path);
    var db = try sqlite.Db.open(
        path,
        sqlite.SQLITE_OPEN_READWRITE | sqlite.SQLITE_OPEN_CREATE,
        5000,
    );
    defer db.close();
    try sqlite.configureForeignKeys(&db);

    const v1_report = try applyAll(&db, path, builtin_migrations[0..1], 1_000);
    try std.testing.expectEqual(@as(u32, 1), v1_report.current_version);
    try db.exec("INSERT INTO areas (id, name) VALUES (zeroblob(16), 'Legacy room');");

    const upgraded = try applyAll(&db, path, &builtin_migrations, 2_000);
    try std.testing.expectEqual(@as(u32, builtin_migrations.len - 1), upgraded.applied);
    try std.testing.expectEqual(builtin_migrations[builtin_migrations.len - 1].version, upgraded.current_version);
    try std.testing.expect(!upgraded.backup_created);

    {
        var tables = try db.prepare(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('history_summaries','history_dirty','history_counters');",
        );
        defer tables.finalize();
        try std.testing.expect(try tables.step());
        try std.testing.expectEqual(@as(i64, 3), tables.columnInt(0));
        var legacy = try db.prepare("SELECT count(*) FROM areas WHERE name = 'Legacy room';");
        defer legacy.finalize();
        try std.testing.expect(try legacy.step());
        try std.testing.expectEqual(@as(i64, 1), legacy.columnInt(0));
        var counters = try db.prepare("SELECT count(*) FROM history_counters WHERE id = 1;");
        defer counters.finalize();
        try std.testing.expect(try counters.step());
        try std.testing.expectEqual(@as(i64, 1), counters.columnInt(0));
        var versions = try db.prepare("SELECT count(*) FROM schema_migrations;");
        defer versions.finalize();
        try std.testing.expect(try versions.step());
        try std.testing.expectEqual(@as(i64, builtin_migrations.len), versions.columnInt(0));
    }

    const repeat = try applyAll(&db, path, &builtin_migrations, 3_000);
    try std.testing.expectEqual(@as(u32, 0), repeat.applied);
    try std.testing.expectEqual(upgraded.current_version, repeat.current_version);

    // A failing version 2 migration rolls back every history object while the
    // version 1 schema and its data remain intact.
    const rollback_path = try testDbPath(allocator, &tmp, "history-rollback.db");
    defer allocator.free(rollback_path);
    var rollback_db = try sqlite.Db.open(
        rollback_path,
        sqlite.SQLITE_OPEN_READWRITE | sqlite.SQLITE_OPEN_CREATE,
        5000,
    );
    defer rollback_db.close();
    try sqlite.configureForeignKeys(&rollback_db);
    _ = try applyAll(&rollback_db, rollback_path, builtin_migrations[0..1], 1_000);
    try rollback_db.exec("INSERT INTO areas (id, name) VALUES (zeroblob(16), 'Kept');");
    const broken_sql = try std.mem.concat(allocator, u8, &.{
        schema.history,
        "INSERT INTO missing_history_table VALUES (1);",
    });
    defer allocator.free(broken_sql);
    const broken = [_]Migration{
        builtin_migrations[0],
        .{ .version = 2, .name = "broken_history", .sql = broken_sql },
    };
    try std.testing.expectError(error.SqliteError, applyAll(&rollback_db, rollback_path, &broken, 2_000));
    try std.testing.expectEqual(@as(u32, 1), try currentVersion(&rollback_db));
    var tables = try rollback_db.prepare(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('history_summaries','history_dirty','history_counters');",
    );
    defer tables.finalize();
    try std.testing.expect(try tables.step());
    try std.testing.expectEqual(@as(i64, 0), tables.columnInt(0));
    var kept = try rollback_db.prepare("SELECT count(*) FROM areas WHERE name = 'Kept';");
    defer kept.finalize();
    try std.testing.expect(try kept.step());
    try std.testing.expectEqual(@as(i64, 1), kept.columnInt(0));

    const recovered = try applyAll(&rollback_db, rollback_path, &builtin_migrations, 3_000);
    try std.testing.expectEqual(upgraded.applied, recovered.applied);
    try std.testing.expectEqual(upgraded.current_version, recovered.current_version);
}

test "v3 upgrade indexes sparse event causes for batched deletion" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try testDbPath(testing.allocator, &tmp, "event-upgrade.db");
    defer testing.allocator.free(path);
    var db = try sqlite.Db.open(path, sqlite.SQLITE_OPEN_READWRITE | sqlite.SQLITE_OPEN_CREATE, 5_000);
    defer db.close();
    try sqlite.configureForeignKeys(&db);

    const legacy = builtin_migrations[0..3];
    const before = try applyAll(&db, path, legacy, 1_000);
    try testing.expectEqual(@as(u32, 3), before.current_version);
    // Two expired causes tie on time. Only the first fits in the batch.
    try db.exec(
        \\INSERT INTO events (id, utc_ms, kind, cause_event_id) VALUES
        \\  (1, 10, 'first', NULL), (2, 10, 'second', NULL),
        \\  (3, 20, 'child', 1), (4, 21, 'child', 2),
        \\  (5, 22, 'child', 1), (6, 23, 'grandchild', 3);
        \\WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 128)
        \\INSERT INTO events (utc_ms, kind) SELECT 100+i, 'unlinked' FROM n;
    );
    const cause_index =
        \\SELECT idx.name FROM pragma_index_list('events') AS idx
        \\JOIN pragma_index_info(idx.name) AS col
        \\WHERE idx.partial = 1 AND col.seqno = 0 AND col.name = 'cause_event_id';
    ;
    {
        var old = try db.prepare(cause_index);
        defer old.finalize();
        try testing.expect(!try old.step());
    }

    const upgraded = try applyAll(&db, path, &builtin_migrations, 2_000);
    try testing.expectEqual(@as(u32, builtin_migrations.len - legacy.len), upgraded.applied);
    const first_children = "SELECT count(*) FROM events WHERE id IN (3,5) AND cause_event_id = 1;";
    const other_links = "SELECT count(*) FROM events WHERE (id = 4 AND cause_event_id = 2) OR (id = 6 AND cause_event_id = 3);";
    try testing.expectEqual(@as(i64, 2), try db.pragmaInt(first_children));
    try testing.expectEqual(@as(i64, 2), try db.pragmaInt(other_links));

    // Explain the DELETE from history.purgeOnDb, not just its indexed time-range SELECT:
    // SQLite must also find the surviving children for ON DELETE SET NULL.
    const delete_batch = "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE utc_ms < ? ORDER BY utc_ms ASC, id ASC LIMIT ?);";
    {
        var plan = try db.prepare("EXPLAIN QUERY PLAN " ++ delete_batch);
        defer plan.finalize();
        try plan.bindInt(1, 20);
        try plan.bindInt(2, 1);
        var indexed_cause = false;
        while (try plan.step()) {
            const detail = plan.columnText(3).?;
            try testing.expect(!std.mem.startsWith(u8, detail, "SCAN events"));
            if (!std.mem.startsWith(u8, detail, "SEARCH events") or std.mem.find(u8, detail, "cause_event_id") == null) continue;
            var indexes = try db.prepare(cause_index);
            defer indexes.finalize();
            while (try indexes.step()) {
                if (std.mem.find(u8, detail, indexes.columnText(0).?) != null) indexed_cause = true;
            }
        }
        try testing.expect(indexed_cause);
    }

    try db.exec("BEGIN IMMEDIATE;");
    var batch = try db.prepare(delete_batch);
    defer batch.finalize();
    try batch.bindInt(1, 20);
    try batch.bindInt(2, 1);
    try testing.expect(!try batch.step());
    try testing.expectEqual(@as(i64, 1), db.changes());
    try testing.expectEqual(@as(i64, 0), try db.pragmaInt("SELECT count(*) FROM events WHERE id = 1;"));
    try testing.expectEqual(@as(i64, 2), try db.pragmaInt("SELECT count(*) FROM events WHERE id IN (3,5) AND cause_event_id IS NULL;"));
    try testing.expectEqual(@as(i64, 2), try db.pragmaInt(other_links));
    try testing.expectEqual(@as(i64, 128), try db.pragmaInt("SELECT count(*) FROM events WHERE kind = 'unlinked' AND cause_event_id IS NULL;"));
    try db.exec("ROLLBACK;");
    try testing.expectEqual(@as(i64, 134), try db.pragmaInt("SELECT count(*) FROM events;"));
    try testing.expectEqual(@as(i64, 2), try db.pragmaInt(first_children));
    try testing.expectEqual(@as(i64, 2), try db.pragmaInt(other_links));
}

test "v3 event index upgrade rolls back if recording the migration fails" {
    const testing = std.testing;
    const path = ":memory:";
    var db = try sqlite.Db.open(path, sqlite.SQLITE_OPEN_READWRITE | sqlite.SQLITE_OPEN_CREATE, 0);
    defer db.close();
    try sqlite.configureForeignKeys(&db);
    _ = try applyAll(&db, path, builtin_migrations[0..3], 1_000);
    try db.exec(
        \\INSERT INTO events (id, utc_ms, kind, cause_event_id) VALUES (1, 10, 'cause', NULL), (2, 20, 'effect', 1);
        \\CREATE TEMP TRIGGER fail_version BEFORE INSERT ON schema_migrations BEGIN
        \\  SELECT RAISE(ABORT, 'cannot record version');
        \\END;
    );
    const index_count = "SELECT count(*) FROM pragma_index_list('events');";
    const original_indexes = try db.pragmaInt(index_count);
    try testing.expectError(error.ConstraintViolation, applyAll(&db, path, &builtin_migrations, 2_000));
    try testing.expectEqual(@as(u32, 3), try currentVersion(&db));
    try testing.expectEqual(original_indexes, try db.pragmaInt(index_count));
    try testing.expectEqual(@as(i64, 1), try db.pragmaInt("SELECT cause_event_id FROM events WHERE id = 2;"));

    try db.exec("DROP TRIGGER fail_version;");
    const recovered = try applyAll(&db, path, &builtin_migrations, 3_000);
    try testing.expectEqual(builtin_migrations[builtin_migrations.len - 1].version, recovered.current_version);
    try testing.expectEqual(@as(i64, 1), try db.pragmaInt("SELECT cause_event_id FROM events WHERE id = 2;"));
}
