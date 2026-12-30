const std = @import("std");
const Io = std.Io;
pub const sqlite = @import("sqlite.zig");
pub const migrations = @import("migrations.zig");
pub const schema = @import("schema.zig");
pub const history = @import("history.zig");
const home = @import("home");

pub const PublicId = home.PublicId;
pub const Value = home.Value;
pub const Quality = home.Quality;
pub const Source = home.Source;
pub const Kind = home.Kind;
pub const Reachability = home.Reachability;

pub const Error = sqlite.Error || history.Error || error{
    StorageClosed,
    ReadOnly,
    QueueFull,
    ReadersExhausted,
    IntegrityCheckFailed,
    CommandConflict,
    CommandNotFound,
    NotFound,
    ExportGap,
    InvalidArgument,
    IoError,
    MigrationFailed,
    InvalidMigrationOrder,
    BackupFailed,
};

pub const HistoryResolution = history.Resolution;
pub const HistoryQuery = history.Query;
pub const HistoryQueryResult = history.QueryResult;
pub const HistoryRow = history.Row;
pub const HistoryBuildOptions = history.BuildOptions;
pub const HistoryBuildReport = history.BuildReport;
pub const HistoryRetentionPolicy = history.RetentionPolicy;
pub const HistoryPurgeOptions = history.PurgeOptions;
pub const HistoryPurgeReport = history.PurgeReport;
pub const HistoryStats = history.Stats;
pub const HistorySample = history.Sample;
pub const HistorySummary = history.Summary;
pub const HistoryMetricClass = history.MetricClass;

pub const FailureInjection = enum(u8) {
    none = 0,
    read_only = 1,
    disk_full = 2,
};

/// Storage durability configuration. Batching values are targets, not hard upper bounds.
pub const Config = struct {
    path: []const u8,
    spool_dir: ?[]const u8 = null,
    busy_timeout_ms: u32 = 5_000,
    read_timeout_ms: u64 = 5_000,
    wal_autocheckpoint_pages: u32 = 1_000,
    /// Ordinary state transitions commit within this window (target <= 100 ms).
    transition_batch_ms: u64 = 100,
    /// Routine telemetry commits within this window (target <= 5 s).
    telemetry_batch_ms: u64 = 5_000,
    checkpoint_interval_ms: u64 = 60_000,
    max_queue: usize = 1_024,
    max_readers: usize = 4,
    injected_failure: FailureInjection = .none,
};

pub const Batch = enum { transition, telemetry };

pub const CommandStatus = enum {
    accepted,
    submitted,
    confirmed,
    assumed,
    unknown,
    failed,
    rejected,
    expired,
    conflict,

    pub fn isTerminal(self: CommandStatus) bool {
        return switch (self) {
            .accepted, .submitted => false,
            else => true,
        };
    }
};

fn parseCommandStatus(text: []const u8) Error!CommandStatus {
    return std.meta.stringToEnum(CommandStatus, text) orelse error.SqliteError;
}

pub const RestartBehavior = enum {
    skip_missed,
    fire_once,
    reschedule,
};

pub const ArchiveStatus = enum {
    sealed,
    uploading,
    verified,
    failed,
    missing_file,
};

pub const AreaRecord = struct {
    id: PublicId,
    parent_id: ?PublicId = null,
    name: []const u8,
    alias: ?[]const u8 = null,
    revision: u64 = 0,
    enabled: bool = true,
    tombstoned: bool = false,
    updated_utc_ms: u64 = 0,
};

pub const InstanceRecord = struct {
    id: PublicId,
    integration: []const u8,
    external_id: []const u8,
    config_version: u16 = 1,
    config_json: []const u8 = "{}",
    secret_ref: ?[]const u8 = null,
    alias: ?[]const u8 = null,
    revision: u64 = 0,
    enabled: bool = true,
    tombstoned: bool = false,
    updated_utc_ms: u64 = 0,
};

/// One writer transaction changes the instance and its children's assignment.
/// A null area clears the assignment only when assign_area is true.
pub const InstancePatch = struct {
    id: PublicId,
    enabled: bool,
    reauth_required: bool,
    assign_area: bool,
    area_id: ?PublicId,
    updated_utc_ms: u64,
};

pub const DeviceRecord = struct {
    id: PublicId,
    instance_id: PublicId,
    external_device_id: []const u8,
    alias: ?[]const u8 = null,
    area_id: ?PublicId = null,
    reachability: Reachability = .unknown,
    enabled: bool = true,
    tombstoned: bool = false,
    revision: u64 = 0,
    updated_utc_ms: u64 = 0,
};

pub const CapabilityRecord = struct {
    id: PublicId,
    device_id: PublicId,
    endpoint: []const u8,
    kind: Kind,
    descriptor_json: []const u8,
    alias: ?[]const u8 = null,
    enabled: bool = true,
    tombstoned: bool = false,
    revision: u64 = 0,
    updated_utc_ms: u64 = 0,
};

pub const TombstoneDevice = struct {
    id: PublicId,
    updated_utc_ms: u64,
};

pub const Observation = struct {
    capability_id: PublicId,
    value: Value,
    quality: Quality = .confirmed,
    source: Source = .driver,
    observed_utc_ms: u64,
    receipt_mono_ms: u64 = 0,
    revision: u64 = 0,
    observation_seq: u64 = 0,
    batch: Batch = .transition,
};

pub const EventRecord = struct {
    utc_ms: u64,
    kind: []const u8,
    capability_id: ?PublicId = null,
    actor: ?[]const u8 = null,
    cause_event_id: ?i64 = null,
    correlation_id: ?[]const u8 = null,
    request_id: ?[]const u8 = null,
    payload_redacted_json: []const u8 = "{}",
};

pub const CommandIntent = struct {
    principal: []const u8,
    command_id: [16]u8,
    fingerprint: [32]u8,
    capability_id: PublicId,
    status: CommandStatus = .accepted,
    request_redacted_json: []const u8 = "{}",
    created_utc_ms: u64,
    desired: ?Value = null,
    pending_command_id: ?[16]u8 = null,
    /// Dependent trigger evidence is flushed in the same durable transaction.
    audit_event: ?EventRecord = null,
};

pub const CommandOutcome = struct {
    principal: []const u8,
    command_id: [16]u8,
    status: CommandStatus,
    completed_utc_ms: u64,
    outcome_redacted_json: []const u8 = "{}",
    /// Confirmed state committed in the same transaction as the outcome.
    confirmed: ?Observation = null,
};

pub const RuleRecord = struct {
    id: []const u8,
    version: u64,
    definition_json: []const u8,
    owner: []const u8,
    enabled: bool = true,
    tombstoned: bool = false,
    updated_utc_ms: u64 = 0,
};

pub const TimerRecord = struct {
    id: []const u8,
    owner: []const u8,
    rule_id: ?[]const u8 = null,
    due_utc_ms: u64,
    restart_behavior: RestartBehavior = .skip_missed,
    target_revision: u64 = 0,
    definition_json: []const u8 = "{}",
    updated_utc_ms: u64 = 0,
};

pub const OverrideRecord = struct {
    id: []const u8,
    capability_id: PublicId,
    owner: []const u8,
    version: u64 = 0,
    target_revision: u64 = 0,
    definition_json: []const u8 = "{}",
    expires_utc_ms: ?u64 = null,
    updated_utc_ms: u64 = 0,
};

pub const GrantConfigRecord = struct {
    id: []const u8,
    public_key: []const u8,
    local_scope_json: []const u8,
    enabled: bool = true,
    revision: u64 = 0,
    created_utc_ms: u64 = 0,
    updated_utc_ms: u64 = 0,
};

pub const IgnoredRecord = struct {
    integration: []const u8,
    external_identity: []const u8,
    ignored_utc_ms: u64,
};

pub const ArchiveJobRecord = struct {
    id: []const u8,
    stream: []const u8,
    day_utc: []const u8,
    part: u32,
    range_start_seq: u64,
    range_end_seq: u64,
    byte_length: u64,
    row_count: u64,
    sha256_hex: []const u8,
    status: ArchiveStatus = .sealed,
    spool_path: []const u8 = "",
    receipt_json: ?[]const u8 = null,
    created_utc_ms: u64 = 0,
    updated_utc_ms: u64 = 0,
};

pub const ArchiveRecord = struct {
    stream: []const u8,
    kind: []const u8,
    utc_ms: u64,
    payload_json: []const u8,
    batch: Batch = .transition,
};

pub const AdvanceCursor = struct {
    stream: []const u8,
    commit_seq: u64,
};

pub const BackupRequest = struct {
    destination: []const u8,
};

pub const MigrationsRequest = struct {
    list: []const migrations.Migration,
    utc_ms: u64,
};

pub const CheckpointMode = enum { passive, full, restart, truncate };

pub const CheckpointResult = struct {
    mode: CheckpointMode,
    busy: bool = false,
    log_frames: u32 = 0,
    checkpointed_frames: u32 = 0,
};

pub const InspectResult = struct {
    journal_mode_buf: [16]u8 = undefined,
    journal_mode_len: usize = 0,
    foreign_keys: bool = false,
    synchronous_full: bool = false,
    query_only: bool = false,
    integrity_ok: bool = false,

    pub fn journalMode(self: *const InspectResult) []const u8 {
        return self.journal_mode_buf[0..self.journal_mode_len];
    }
};

pub const ObservationResult = struct {
    latest_updated: bool,
};

pub const CommandIntentResult = struct {
    inserted: bool,
    status: CommandStatus,
    audit_event_id: ?i64 = null,
};

const ProjectionResult = struct {
    id: [16]u8,
    changed: bool,
};

pub const WriteResult = union(enum) {
    ok,
    event: i64,
    observation: ObservationResult,
    command_intent: CommandIntentResult,
    projection_id: ProjectionResult,
    archive_record: i64,
    export_cursor: u64,
    checkpoint: CheckpointResult,
    migrations: migrations.Report,
    inspect: InspectResult,
    history_build: history.BuildReport,
    history_purge: history.PurgeReport,
    history_purge_delay: u64,
    removed: bool,
};

pub const Op = union(enum) {
    put_area: AreaRecord,
    put_instance: InstanceRecord,
    patch_instance: InstancePatch,
    put_device: DeviceRecord,
    rename_device: struct { id: PublicId, name: []const u8, updated_utc_ms: u64 },
    put_capability: CapabilityRecord,
    tombstone_device: TombstoneDevice,
    observe: Observation,
    event: EventRecord,
    command_intent: CommandIntent,
    command_outcome: CommandOutcome,
    put_rule: RuleRecord,
    put_timer: TimerRecord,
    put_override: OverrideRecord,
    remove_timer: []const u8,
    remove_override: []const u8,
    put_grant_config: GrantConfigRecord,
    projection_id: struct { policy: [32]u8, rotate: bool },
    put_ignored: IgnoredRecord,
    put_archive_job: ArchiveJobRecord,
    append_archive_record: ArchiveRecord,
    advance_export_cursor: AdvanceCursor,
    checkpoint: CheckpointMode,
    backup: BackupRequest,
    migrate: MigrationsRequest,
    inspect: void,
    history_build: history.BuildOptions,
    history_purge: history.PurgeOptions,
    history_purge_delay: struct { now_ms: u64, interval_ms: u64 },
};

pub const Request = struct {
    op: Op,
    result: WriteResult = .ok,
    failure: ?Error = null,
    /// Published after the writer's final access to the request and its
    /// borrowed inputs. An acquiring caller may then inspect or reuse both.
    done: std.atomic.Value(bool) = .init(false),
    enqueued_mono_ms: u64 = 0,

    pub fn completed(self: *const Request) bool {
        return self.done.load(.acquire);
    }
};

pub const Stats = struct {
    /// Depth and capacity cover the ordinary queue. Pending operations also
    /// include active writes and the dedicated background purge slot.
    queue_depth: usize,
    queue_capacity: usize,
    pending_ops: usize,
    queue_age_ms: u64,
    dropped_requests: u64,
    dropped_readers: u64,
    durability_failures: u64,
    last_commit_seq: u64,
    last_durable_commit_utc_ms: u64,
    free_space_bytes: ?u64,
    wal_size_bytes: u64,
    db_size_bytes: u64,
    reader_active: usize,
    reader_max: usize,
    checkpoint_count: u64,
    last_checkpoint_utc_ms: u64,
    checkpoint_busy_count: u64,
    last_checkpoint_busy: bool,
    last_checkpoint_log_frames: u32,
    last_checkpointed_frames: u32,
    integrity_ok: bool,
};

const SyncState = struct {
    mutex: Io.Mutex = .init,
    work_cond: Io.Condition = .init,
    done_cond: Io.Condition = .init,
    queue: []*Request = &.{},
    queue_head: usize = 0,
    queue_tail: usize = 0,
    queue_count: usize = 0,
    /// Remains occupied through completion, including while the purge runs.
    pending_purge: ?*Request = null,
    pending_ops: usize = 0,
    accepting: bool = true,
    closing: bool = false,
    flush_requested: bool = false,
    readers_closed: bool = false,
    writer_exited: bool = false,
    active_enqueued_mono_ms: u64 = 0,
    dropped_requests: u64 = 0,
    durability_failures: u64 = 0,
    last_commit_seq: u64 = 0,
    last_durable_commit_utc_ms: u64 = 0,
    checkpoint_count: u64 = 0,
    last_checkpoint_utc_ms: u64 = 0,
    checkpoint_busy_count: u64 = 0,
    last_checkpoint_busy: bool = false,
    last_checkpoint_log_frames: u32 = 0,
    last_checkpointed_frames: u32 = 0,

    fn shouldFlush(self: *const SyncState) bool {
        return self.closing or self.flush_requested or self.pending_purge != null;
    }
};

const ReaderSlot = struct {
    db: ?sqlite.Db = null,
    in_use: bool = false,
    deadline_ms: std.atomic.Value(u64) = .init(0),
};

pub const Storage = struct {
    allocator: std.mem.Allocator,
    path: []u8,
    path_z: [:0]u8,
    spool_dir: ?[]u8,
    config: Config,
    state: SyncState,
    batch_buf: []*Request,
    writer_thread: ?std.Thread = null,
    writer_db: sqlite.Db,
    reader_mutex: Io.Mutex = .init,
    reader_cond: Io.Condition = .init,
    readers: []ReaderSlot,
    reader_active: std.atomic.Value(usize) = .init(0),
    dropped_readers: std.atomic.Value(u64) = .init(0),
    failure_mode: std.atomic.Value(u8) = .init(0),
    closing_atomic: std.atomic.Value(bool) = .init(false),
    integrity_ok: bool = true,
    is_closed: bool = false,
    checkpoint_next_mono_ms: u64 = 0,
    read_only: bool,

    pub fn open(allocator: std.mem.Allocator, config: Config) Error!*Storage {
        return openMode(allocator, config, false);
    }

    /// Diagnostics attach to the live WAL without bootstrapping a writer,
    /// running migrations, reconciling intents, or checkpointing on exit.
    pub fn openReadOnly(allocator: std.mem.Allocator, config: Config) Error!*Storage {
        return openMode(allocator, config, true);
    }

    fn openMode(allocator: std.mem.Allocator, config: Config, read_only: bool) Error!*Storage {
        if (config.path.len == 0) return error.InvalidArgument;
        if ((!read_only and config.max_queue == 0) or config.max_readers == 0) return error.InvalidArgument;

        const self = allocator.create(Storage) catch return error.OutOfMemory;
        errdefer allocator.destroy(self);

        const path = allocator.dupe(u8, config.path) catch return error.OutOfMemory;
        errdefer allocator.free(path);
        const path_z = allocator.dupeSentinel(u8, config.path, 0) catch return error.OutOfMemory;
        errdefer allocator.free(path_z);
        const spool_dir = if (config.spool_dir) |sd| blk: {
            if (sd.len == 0) return error.InvalidArgument;
            const owned = allocator.dupe(u8, sd) catch return error.OutOfMemory;
            break :blk owned;
        } else null;
        errdefer if (spool_dir) |sd| allocator.free(sd);

        const queue = allocator.alloc(*Request, if (read_only) 0 else config.max_queue) catch return error.OutOfMemory;
        errdefer allocator.free(queue);
        const batch_buf = allocator.alloc(*Request, @min(queue.len, 256)) catch return error.OutOfMemory;
        errdefer allocator.free(batch_buf);
        const readers = allocator.alloc(ReaderSlot, config.max_readers) catch return error.OutOfMemory;
        errdefer allocator.free(readers);
        for (readers) |*slot| slot.* = .{};

        self.* = .{
            .allocator = allocator,
            .path = path,
            .path_z = path_z,
            .spool_dir = spool_dir,
            .config = config,
            .state = .{},
            .batch_buf = batch_buf,
            .writer_db = undefined,
            .readers = readers,
            .read_only = read_only,
        };
        self.config.path = path;
        self.config.spool_dir = spool_dir;
        self.state.queue = queue;
        if (read_only) {
            try self.openReader(&readers[0]);
            return self;
        }
        self.failure_mode.store(@backingInt(config.injected_failure), .release);

        var db = try sqlite.Db.open(
            path_z,
            sqlite.SQLITE_OPEN_READWRITE | sqlite.SQLITE_OPEN_CREATE,
            config.busy_timeout_ms,
        );
        errdefer db.close();

        // WAL on the writer; every connection enables foreign_keys.
        try db.exec("PRAGMA journal_mode = WAL;");
        var mode_buf: [16]u8 = undefined;
        const mode = try db.pragmaText("PRAGMA journal_mode;", &mode_buf);
        if (!std.ascii.eqlIgnoreCase(mode, "wal")) return error.SqliteError;
        try sqlite.configureForeignKeys(&db);
        try db.exec("PRAGMA synchronous = FULL;");
        if (try db.pragmaInt("PRAGMA synchronous;") != 2) return error.SqliteError;
        var pragma_buf: [80]u8 = undefined;
        const wal_sql = std.fmt.bufPrint(&pragma_buf, "PRAGMA wal_autocheckpoint = {d};", .{config.wal_autocheckpoint_pages}) catch
            return error.InvalidArgument;
        try db.exec(wal_sql);

        if (!try integrityCheckDb(&db)) return error.IntegrityCheckFailed;

        _ = migrations.applyAll(&db, path, &migrations.builtin_migrations, sqlite.nowUtcMs()) catch |err| return err;

        if (spool_dir) |sd| {
            recoverArchiveOrphans(&db, sd, allocator) catch |err| return err;
        }

        self.writer_db = db;
        self.checkpoint_next_mono_ms = if (config.checkpoint_interval_ms > 0)
            sqlite.nowMonoMs() + config.checkpoint_interval_ms
        else
            0;
        self.writer_thread = std.Thread.spawn(.{ .stack_size = 2 * 1024 * 1024 }, writerEntry, .{self}) catch
            return error.IoError;
        return self;
    }

    /// Rejects new work, drains queued requests, closes reader connections,
    /// joins the writer thread and performs a final WAL TRUNCATE checkpoint.
    pub fn close(self: *Storage) void {
        if (self.is_closed) return;
        self.is_closed = true;
        const io_ = sqlite.io;
        self.closing_atomic.store(true, .release);

        self.state.mutex.lockUncancelable(io_);
        self.state.accepting = false;
        self.state.closing = true;
        self.state.flush_requested = true;
        self.state.work_cond.broadcast(io_);
        while (self.state.pending_ops > 0) {
            self.state.done_cond.waitUncancelable(io_, &self.state.mutex);
        }
        self.state.mutex.unlock(io_);

        // Wait for active read transactions and close reader connections so
        // the final TRUNCATE checkpoint can reset the WAL.
        self.reader_mutex.lockUncancelable(io_);
        while (self.reader_active.load(.acquire) > 0) {
            self.reader_cond.waitUncancelable(io_, &self.reader_mutex);
        }
        for (self.readers) |*slot| {
            if (slot.db) |*db| {
                db.close();
                slot.db = null;
            }
        }
        self.reader_mutex.unlock(io_);

        self.state.mutex.lockUncancelable(io_);
        self.state.readers_closed = true;
        self.state.done_cond.broadcast(io_);
        self.state.mutex.unlock(io_);

        if (self.writer_thread) |thread| {
            thread.join();
            self.writer_thread = null;
        }
    }

    /// Closes the storage and releases all memory owned by the handle.
    pub fn deinit(self: *Storage) void {
        self.close();
        const allocator = self.allocator;
        allocator.free(self.state.queue);
        allocator.free(self.batch_buf);
        allocator.free(self.readers);
        allocator.free(self.path);
        allocator.free(self.path_z);
        if (self.spool_dir) |sd| allocator.free(sd);
        allocator.destroy(self);
    }

    pub fn flush(self: *Storage) void {
        const io_ = sqlite.io;
        self.state.mutex.lockUncancelable(io_);
        if (self.state.pending_ops == 0) {
            self.state.mutex.unlock(io_);
            return;
        }
        self.state.flush_requested = true;
        self.state.work_cond.broadcast(io_);
        while (self.state.pending_ops > 0) {
            self.state.done_cond.waitUncancelable(io_, &self.state.mutex);
        }
        self.state.flush_requested = false;
        self.state.mutex.unlock(io_);
    }

    pub fn setInjectedFailure(self: *Storage, mode: FailureInjection) void {
        self.failure_mode.store(@backingInt(mode), .release);
    }

    pub fn submit(self: *Storage, req: *Request) Error!void {
        return self.submitLeaving(req, 0);
    }

    /// Low-priority producers can leave queue space for durable controls.
    /// Admission and the reservation check share the same critical section.
    pub fn submitLeaving(self: *Storage, req: *Request, reserved: usize) Error!void {
        return self.enqueue(req, .{ .queue_leaving = reserved });
    }

    /// Run one purge when the ordinary queue drains. The caller owns the
    /// request and must keep it alive until completed() returns true.
    pub fn submitHistoryPurge(self: *Storage, req: *Request) Error!void {
        if (req.op != .history_purge) return error.InvalidArgument;
        return self.enqueue(req, .history_purge);
    }

    const Admission = union(enum) { queue_leaving: usize, history_purge };

    fn enqueue(self: *Storage, req: *Request, admission: Admission) Error!void {
        if (self.read_only) return error.ReadOnly;
        const io_ = sqlite.io;
        const enqueued_mono_ms = sqlite.nowMonoMs();
        const state = &self.state;
        state.mutex.lockUncancelable(io_);
        defer state.mutex.unlock(io_);
        errdefer state.dropped_requests += 1;
        if (!state.accepting or state.closing) return error.StorageClosed;
        switch (admission) {
            .queue_leaving => |reserved| {
                if (state.queue_count >= state.queue.len -| reserved) return error.QueueFull;
                state.queue[state.queue_tail] = req;
                state.queue_tail = (state.queue_tail + 1) % state.queue.len;
                state.queue_count += 1;
            },
            .history_purge => {
                if (state.pending_purge != null) return error.QueueFull;
                state.pending_purge = req;
            },
        }
        req.result = .ok;
        req.failure = null;
        req.done.store(false, .monotonic);
        req.enqueued_mono_ms = enqueued_mono_ms;
        state.pending_ops += 1;
        state.work_cond.signal(io_);
    }

    pub fn wait(self: *Storage, req: *Request) Error!WriteResult {
        const io_ = sqlite.io;
        self.state.mutex.lockUncancelable(io_);
        defer self.state.mutex.unlock(io_);
        while (!req.completed()) {
            self.state.done_cond.waitUncancelable(io_, &self.state.mutex);
        }
        if (req.failure) |err| return err;
        return req.result;
    }

    pub fn submitWait(self: *Storage, req: *Request) Error!WriteResult {
        try self.submit(req);
        return self.wait(req);
    }

    fn runOp(self: *Storage, op: Op) Error!WriteResult {
        var req = Request{ .op = op };
        return self.submitWait(&req);
    }

    pub fn putArea(self: *Storage, record: AreaRecord) Error!void {
        _ = try self.runOp(.{ .put_area = record });
    }

    pub fn putInstance(self: *Storage, record: InstanceRecord) Error!void {
        _ = try self.runOp(.{ .put_instance = record });
    }

    pub fn patchInstance(self: *Storage, patch: InstancePatch) Error!void {
        _ = try self.runOp(.{ .patch_instance = patch });
    }

    pub fn putDevice(self: *Storage, record: DeviceRecord) Error!void {
        _ = try self.runOp(.{ .put_device = record });
    }

    pub fn renameDevice(self: *Storage, id: PublicId, name: []const u8, updated_utc_ms: u64) Error!void {
        _ = try self.runOp(.{ .rename_device = .{ .id = id, .name = name, .updated_utc_ms = updated_utc_ms } });
    }

    pub fn putCapability(self: *Storage, record: CapabilityRecord) Error!void {
        _ = try self.runOp(.{ .put_capability = record });
    }

    pub fn tombstoneDevice(self: *Storage, record: TombstoneDevice) Error!void {
        _ = try self.runOp(.{ .tombstone_device = record });
    }

    pub fn observe(self: *Storage, observation: Observation) Error!ObservationResult {
        const res = try self.runOp(.{ .observe = observation });
        return res.observation;
    }

    pub fn appendEvent(self: *Storage, event: EventRecord) Error!i64 {
        const res = try self.runOp(.{ .event = event });
        return res.event;
    }

    pub fn commitCommandIntent(self: *Storage, intent: CommandIntent) Error!CommandIntentResult {
        const res = try self.runOp(.{ .command_intent = intent });
        return res.command_intent;
    }

    pub fn commitCommandOutcome(self: *Storage, outcome: CommandOutcome) Error!void {
        _ = try self.runOp(.{ .command_outcome = outcome });
    }

    pub fn putRule(self: *Storage, record: RuleRecord) Error!void {
        _ = try self.runOp(.{ .put_rule = record });
    }

    pub fn putTimer(self: *Storage, record: TimerRecord) Error!void {
        _ = try self.runOp(.{ .put_timer = record });
    }

    pub fn putOverride(self: *Storage, record: OverrideRecord) Error!void {
        _ = try self.runOp(.{ .put_override = record });
    }

    pub fn removeTimer(self: *Storage, id: []const u8) Error!bool {
        const res = try self.runOp(.{ .remove_timer = id });
        return res.removed;
    }

    pub fn removeOverride(self: *Storage, id: []const u8) Error!bool {
        const res = try self.runOp(.{ .remove_override = id });
        return res.removed;
    }

    pub fn putGrantConfig(self: *Storage, record: GrantConfigRecord) Error!void {
        _ = try self.runOp(.{ .put_grant_config = record });
    }

    /// Only the current filtered projection can retain its identity across boots.
    pub fn projectionId(self: *Storage, policy: [32]u8, rotate: bool) Error![16]u8 {
        const res = try self.runOp(.{ .projection_id = .{ .policy = policy, .rotate = rotate } });
        return res.projection_id.id;
    }

    pub fn putIgnored(self: *Storage, record: IgnoredRecord) Error!void {
        _ = try self.runOp(.{ .put_ignored = record });
    }

    pub fn putArchiveJob(self: *Storage, record: ArchiveJobRecord) Error!void {
        _ = try self.runOp(.{ .put_archive_job = record });
    }

    pub fn appendArchiveRecord(self: *Storage, record: ArchiveRecord) Error!i64 {
        const res = try self.runOp(.{ .append_archive_record = record });
        return res.archive_record;
    }

    pub fn advanceExportCursor(self: *Storage, stream: []const u8, commit_seq: u64) Error!u64 {
        const res = try self.runOp(.{ .advance_export_cursor = .{ .stream = stream, .commit_seq = commit_seq } });
        return res.export_cursor;
    }

    pub fn checkpoint(self: *Storage, mode: CheckpointMode) Error!CheckpointResult {
        const res = try self.runOp(.{ .checkpoint = mode });
        return res.checkpoint;
    }

    pub fn inspect(self: *Storage) Error!InspectResult {
        const res = try self.runOp(.{ .inspect = {} });
        return res.inspect;
    }

    pub fn backup(self: *Storage, destination: []const u8) Error!void {
        if (destination.len == 0) return error.InvalidArgument;
        if (std.mem.eql(u8, destination, self.path)) return error.InvalidArgument;
        _ = try self.runOp(.{ .backup = .{ .destination = destination } });
    }

    pub fn applyMigrations(self: *Storage, list: []const migrations.Migration, utc_ms: u64) Error!migrations.Report {
        const res = try self.runOp(.{ .migrate = .{ .list = list, .utc_ms = utc_ms } });
        return res.migrations;
    }

    pub fn stats(self: *Storage) Stats {
        const io_ = sqlite.io;
        const now_mono = sqlite.nowMonoMs();
        var queue_depth: usize = 0;
        var pending_ops: usize = 0;
        var queue_age_ms: u64 = 0;
        var dropped_requests: u64 = 0;
        var durability_failures: u64 = 0;
        var last_commit_seq: u64 = 0;
        var last_durable_commit_utc_ms: u64 = 0;
        var checkpoint_count: u64 = 0;
        var last_checkpoint_utc_ms: u64 = 0;
        var checkpoint_busy_count: u64 = 0;
        var last_checkpoint_busy = false;
        var last_checkpoint_log_frames: u32 = 0;
        var last_checkpointed_frames: u32 = 0;
        self.state.mutex.lockUncancelable(io_);
        queue_depth = self.state.queue_count;
        pending_ops = self.state.pending_ops;
        dropped_requests = self.state.dropped_requests;
        durability_failures = self.state.durability_failures;
        last_commit_seq = self.state.last_commit_seq;
        last_durable_commit_utc_ms = self.state.last_durable_commit_utc_ms;
        checkpoint_count = self.state.checkpoint_count;
        last_checkpoint_utc_ms = self.state.last_checkpoint_utc_ms;
        checkpoint_busy_count = self.state.checkpoint_busy_count;
        last_checkpoint_busy = self.state.last_checkpoint_busy;
        last_checkpoint_log_frames = self.state.last_checkpoint_log_frames;
        last_checkpointed_frames = self.state.last_checkpointed_frames;
        if (self.state.queue_count > 0) {
            const head_req = self.state.queue[self.state.queue_head];
            queue_age_ms = now_mono -| head_req.enqueued_mono_ms;
        } else if (self.state.active_enqueued_mono_ms != 0) {
            queue_age_ms = now_mono -| self.state.active_enqueued_mono_ms;
        } else if (self.state.pending_purge) |purge| {
            queue_age_ms = now_mono -| purge.enqueued_mono_ms;
        }
        self.state.mutex.unlock(io_);

        var wal_buf: [4096]u8 = undefined;
        const wal_path = std.fmt.bufPrint(&wal_buf, "{s}-wal", .{self.path}) catch null;
        return .{
            .queue_depth = queue_depth,
            .queue_capacity = self.state.queue.len,
            .pending_ops = pending_ops,
            .queue_age_ms = queue_age_ms,
            .dropped_requests = dropped_requests,
            .dropped_readers = self.dropped_readers.load(.acquire),
            .durability_failures = durability_failures,
            .last_commit_seq = last_commit_seq,
            .last_durable_commit_utc_ms = last_durable_commit_utc_ms,
            .free_space_bytes = sqlite.freeBytes(self.path),
            .wal_size_bytes = if (wal_path) |p| sqlite.fileSize(p) orelse 0 else 0,
            .db_size_bytes = sqlite.fileSize(self.path) orelse 0,
            .reader_active = self.reader_active.load(.acquire),
            .reader_max = self.readers.len,
            .checkpoint_count = checkpoint_count,
            .last_checkpoint_utc_ms = last_checkpoint_utc_ms,
            .checkpoint_busy_count = checkpoint_busy_count,
            .last_checkpoint_busy = last_checkpoint_busy,
            .last_checkpoint_log_frames = last_checkpoint_log_frames,
            .last_checkpointed_frames = last_checkpointed_frames,
            .integrity_ok = self.integrity_ok,
        };
    }

    fn openReader(self: *Storage, slot: *ReaderSlot) Error!void {
        const mode = if (self.read_only) sqlite.SQLITE_OPEN_READONLY else sqlite.SQLITE_OPEN_READWRITE;
        var db = try sqlite.Db.open(self.path_z, mode, self.config.busy_timeout_ms);
        errdefer db.close();
        try sqlite.configureForeignKeys(&db);
        try db.exec("PRAGMA query_only = ON;");
        slot.db = db;
        sqlite.setProgressHandler(&slot.db.?, @ptrCast(&slot.deadline_ms), sqlite.progressDeadlineCallback);
    }

    pub fn beginRead(self: *Storage) Error!ReadTx {
        const io_ = sqlite.io;
        if (self.closing_atomic.load(.acquire)) return error.StorageClosed;
        self.reader_mutex.lockUncancelable(io_);
        if (self.closing_atomic.load(.acquire)) {
            self.reader_mutex.unlock(io_);
            return error.StorageClosed;
        }
        var found: ?usize = null;
        for (self.readers, 0..) |*slot, idx| {
            if (!slot.in_use) {
                slot.in_use = true;
                found = idx;
                break;
            }
        }
        if (found != null) {
            _ = self.reader_active.fetchAdd(1, .release);
        }
        self.reader_mutex.unlock(io_);
        const idx = found orelse {
            _ = self.dropped_readers.fetchAdd(1, .release);
            return error.ReadersExhausted;
        };
        const slot = &self.readers[idx];
        if (slot.db == null) self.openReader(slot) catch |err| {
            releaseReaderSlot(self, idx);
            return err;
        };
        const timeout = self.config.read_timeout_ms;
        slot.deadline_ms.store(if (timeout > 0) sqlite.nowMonoMs() + timeout else 0, .release);
        if (slot.db) |*db| {
            db.exec("BEGIN;") catch |err| {
                slot.deadline_ms.store(0, .release);
                db.exec("ROLLBACK;") catch {};
                releaseReaderSlot(self, idx);
                return err;
            };
        }
        return .{ .storage = self, .slot_index = idx, .active = true };
    }

    pub fn loadState(self: *Storage, allocator: std.mem.Allocator) Error!StateSnapshot {
        var tx = try self.beginRead();
        defer tx.deinit();
        return tx.loadState(allocator);
    }

    pub fn loadLatest(self: *Storage, allocator: std.mem.Allocator, capability_id: PublicId) Error!?LoadedState {
        var tx = try self.beginRead();
        defer tx.deinit();
        return tx.loadLatest(allocator, capability_id);
    }

    pub fn loadSamples(self: *Storage, allocator: std.mem.Allocator, capability_id: PublicId) Error![]LoadedSample {
        var tx = try self.beginRead();
        defer tx.deinit();
        return tx.loadSamples(allocator, capability_id);
    }

    pub fn queryHistory(
        self: *Storage,
        allocator: std.mem.Allocator,
        query: history.Query,
    ) Error!history.QueryResult {
        var tx = try self.beginRead();
        defer tx.deinit();
        return tx.queryHistory(allocator, query);
    }

    /// Extends dirty summaries from exact in-memory prefixes when possible.
    /// Late changes, cold buckets and explicit ranges rebuild from raw samples.
    pub fn buildHistorySummaries(self: *Storage, options: history.BuildOptions) Error!history.BuildReport {
        const res = try self.runOp(.{ .history_build = options });
        return res.history_build;
    }

    /// Deletes expired raw telemetry, aggregates and semantic history in
    /// bounded batches. Archive jobs, records, cursors and receipts are never
    /// touched and no remote deletion is issued.
    pub fn purgeHistory(self: *Storage, options: history.PurgeOptions) Error!history.PurgeReport {
        const res = try self.runOp(.{ .history_purge = options });
        return res.history_purge;
    }

    /// Synchronous startup lookup; do not take a SQLite write lock to read
    /// the schedule left by the last committed purge.
    pub fn historyPurgeDelay(self: *Storage, now_ms: u64, interval_ms: u64) Error!u64 {
        const res = try self.runOp(.{ .history_purge_delay = .{ .now_ms = now_ms, .interval_ms = interval_ms } });
        return res.history_purge_delay;
    }

    pub fn historyStats(self: *Storage) Error!history.Stats {
        var tx = try self.beginRead();
        defer tx.deinit();
        return tx.historyStats();
    }

    pub fn exportCursor(self: *Storage, stream: []const u8) Error!?u64 {
        var tx = try self.beginRead();
        defer tx.deinit();
        return tx.exportCursor(stream);
    }

    pub fn integrityCheck(self: *Storage) Error!bool {
        var tx = try self.beginRead();
        defer tx.deinit();
        const db = try tx.database();
        const ok = try integrityCheckDb(db);
        const io_ = sqlite.io;
        self.state.mutex.lockUncancelable(io_);
        self.integrity_ok = ok;
        self.state.mutex.unlock(io_);
        return ok;
    }

    pub fn freeSamples(allocator: std.mem.Allocator, samples: []LoadedSample) void {
        for (samples) |*sample| {
            freeValue(allocator, sample.value);
        }
        allocator.free(samples);
    }
};

pub const LoadedArea = struct {
    id: PublicId,
    parent_id: ?PublicId,
    name: []const u8,
    alias: ?[]const u8,
    revision: u64,
    enabled: bool,
    tombstoned: bool,
    updated_utc_ms: u64,
};

pub const LoadedInstance = struct {
    id: PublicId,
    integration: []const u8,
    external_id: []const u8,
    config_version: u16,
    config_json: []const u8,
    secret_ref: ?[]const u8,
    alias: ?[]const u8,
    revision: u64,
    enabled: bool,
    area_id: ?PublicId,
    reauth_required: bool,
    tombstoned: bool,
    updated_utc_ms: u64,
};

pub const LoadedDevice = struct {
    id: PublicId,
    instance_id: PublicId,
    external_device_id: []const u8,
    alias: ?[]const u8,
    area_id: ?PublicId,
    reachability: Reachability,
    enabled: bool,
    tombstoned: bool,
    revision: u64,
    updated_utc_ms: u64,
};

pub const LoadedCapability = struct {
    id: PublicId,
    device_id: PublicId,
    endpoint: []const u8,
    kind: Kind,
    descriptor_json: []const u8,
    alias: ?[]const u8,
    enabled: bool,
    tombstoned: bool,
    revision: u64,
    updated_utc_ms: u64,
};

pub const LoadedState = struct {
    capability_id: PublicId,
    reported: ?Value,
    desired: ?Value,
    pending_command_id: ?[16]u8,
    quality: Quality,
    source: Source,
    observed_utc_ms: u64,
    receipt_mono_ms: u64,
    revision: u64,
    observation_seq: u64,
};

pub const LoadedSample = struct {
    capability_id: PublicId,
    observed_utc_ms: u64,
    sequence: u64,
    value: Value,
    quality: Quality,
    source: Source,
};

pub const LoadedRule = struct {
    id: []const u8,
    version: u64,
    definition_json: []const u8,
    owner: []const u8,
    enabled: bool,
    tombstoned: bool,
    updated_utc_ms: u64,
};

pub const LoadedTimer = struct {
    id: []const u8,
    owner: []const u8,
    rule_id: ?[]const u8,
    due_utc_ms: u64,
    restart_behavior: RestartBehavior,
    target_revision: u64,
    definition_json: []const u8,
    updated_utc_ms: u64,
};

pub const LoadedOverride = struct {
    id: []const u8,
    capability_id: PublicId,
    owner: []const u8,
    version: u64,
    target_revision: u64,
    definition_json: []const u8,
    expires_utc_ms: ?u64,
    updated_utc_ms: u64,
};

pub const LoadedGrantConfig = struct {
    id: []const u8,
    public_key: []const u8,
    local_scope_json: []const u8,
    enabled: bool,
    revision: u64,
    created_utc_ms: u64,
    updated_utc_ms: u64,
};

pub const LoadedIgnored = struct {
    integration: []const u8,
    external_identity: []const u8,
    ignored_utc_ms: u64,
};

pub const LoadedArchiveJob = struct {
    id: []const u8,
    stream: []const u8,
    day_utc: []const u8,
    part: u32,
    range_start_seq: u64,
    range_end_seq: u64,
    byte_length: u64,
    row_count: u64,
    sha256_hex: []const u8,
    status: ArchiveStatus,
    spool_path: []const u8,
    receipt_json: ?[]const u8,
    created_utc_ms: u64,
    updated_utc_ms: u64,
};

pub const StateSnapshot = struct {
    areas: []LoadedArea,
    instances: []LoadedInstance,
    devices: []LoadedDevice,
    capabilities: []LoadedCapability,
    states: []LoadedState,
    rules: []LoadedRule,
    timers: []LoadedTimer,
    overrides: []LoadedOverride,
    grants_config: []LoadedGrantConfig,
    ignored: []LoadedIgnored,
    archive_jobs: []LoadedArchiveJob,

    pub fn deinit(self: *StateSnapshot, allocator: std.mem.Allocator) void {
        for (self.areas) |item| {
            allocator.free(item.name);
            if (item.alias) |v| allocator.free(v);
        }
        allocator.free(self.areas);
        for (self.instances) |item| {
            allocator.free(item.integration);
            allocator.free(item.external_id);
            allocator.free(item.config_json);
            if (item.secret_ref) |v| allocator.free(v);
            if (item.alias) |v| allocator.free(v);
        }
        allocator.free(self.instances);
        for (self.devices) |item| {
            allocator.free(item.external_device_id);
            if (item.alias) |v| allocator.free(v);
        }
        allocator.free(self.devices);
        for (self.capabilities) |item| {
            allocator.free(item.endpoint);
            allocator.free(item.descriptor_json);
            if (item.alias) |v| allocator.free(v);
        }
        allocator.free(self.capabilities);
        for (self.states) |item| {
            freeValue(allocator, item.reported);
            freeValue(allocator, item.desired);
        }
        allocator.free(self.states);
        for (self.rules) |item| {
            allocator.free(item.id);
            allocator.free(item.definition_json);
            allocator.free(item.owner);
        }
        allocator.free(self.rules);
        for (self.timers) |item| {
            allocator.free(item.id);
            allocator.free(item.owner);
            if (item.rule_id) |v| allocator.free(v);
            allocator.free(item.definition_json);
        }
        allocator.free(self.timers);
        for (self.overrides) |item| {
            allocator.free(item.id);
            allocator.free(item.owner);
            allocator.free(item.definition_json);
        }
        allocator.free(self.overrides);
        for (self.grants_config) |item| {
            allocator.free(item.id);
            allocator.free(item.public_key);
            allocator.free(item.local_scope_json);
        }
        allocator.free(self.grants_config);
        for (self.ignored) |item| {
            allocator.free(item.integration);
            allocator.free(item.external_identity);
        }
        allocator.free(self.ignored);
        for (self.archive_jobs) |item| {
            allocator.free(item.id);
            allocator.free(item.stream);
            allocator.free(item.day_utc);
            allocator.free(item.sha256_hex);
            allocator.free(item.spool_path);
            if (item.receipt_json) |v| allocator.free(v);
        }
        allocator.free(self.archive_jobs);
    }
};

fn colU64(stmt: *sqlite.Stmt, idx: c_int) Error!u64 {
    const value = stmt.columnInt(idx);
    if (value < 0) return error.SqliteError;
    return @intCast(value);
}

fn colU32(stmt: *sqlite.Stmt, idx: c_int) Error!u32 {
    const value = stmt.columnInt(idx);
    if (value < 0 or value > std.math.maxInt(u32)) return error.SqliteError;
    return @intCast(value);
}

fn dupeRequired(allocator: std.mem.Allocator, text: ?[]const u8) Error![]const u8 {
    const value = text orelse return error.SqliteError;
    return allocator.dupe(u8, value) catch return error.OutOfMemory;
}

fn dupeOptional(allocator: std.mem.Allocator, text: ?[]const u8) Error!?[]const u8 {
    if (text) |value| {
        return allocator.dupe(u8, value) catch return error.OutOfMemory;
    }
    return null;
}

fn releaseReaderSlot(storage: *Storage, index: usize) void {
    const io_ = sqlite.io;
    storage.reader_mutex.lockUncancelable(io_);
    storage.readers[index].in_use = false;
    _ = storage.reader_active.fetchSub(1, .release);
    storage.reader_cond.broadcast(io_);
    storage.reader_mutex.unlock(io_);
}

pub const ReadTx = struct {
    storage: *Storage,
    slot_index: usize,
    active: bool = true,

    pub fn deinit(self: *ReadTx) void {
        if (!self.active) return;
        const slot = &self.storage.readers[self.slot_index];
        slot.deadline_ms.store(0, .release);
        if (slot.db) |*db| {
            db.exec("ROLLBACK;") catch {};
        }
        self.active = false;
        releaseReaderSlot(self.storage, self.slot_index);
    }

    pub fn database(self: *ReadTx) Error!*sqlite.Db {
        if (!self.active) return error.StorageClosed;
        const slot = &self.storage.readers[self.slot_index];
        if (slot.db) |*db| return db;
        return error.StorageClosed;
    }

    pub fn queryScalarInt(self: *ReadTx, sql: [:0]const u8) Error!i64 {
        const db = try self.database();
        var stmt = try db.prepare(sql);
        defer stmt.finalize();
        if (!try stmt.step()) return error.SqliteError;
        return stmt.columnInt(0);
    }

    pub fn queryScalarText(self: *ReadTx, sql: [:0]const u8, out: []u8) Error![]const u8 {
        const db = try self.database();
        var stmt = try db.prepare(sql);
        defer stmt.finalize();
        if (!try stmt.step()) return error.SqliteError;
        const text = stmt.columnText(0) orelse "";
        if (text.len > out.len) return error.SqliteError;
        @memcpy(out[0..text.len], text);
        return out[0..text.len];
    }

    pub fn loadState(self: *ReadTx, allocator: std.mem.Allocator) Error!StateSnapshot {
        const db = try self.database();
        return loadStateOnDb(db, allocator);
    }

    pub fn loadLatest(self: *ReadTx, allocator: std.mem.Allocator, capability_id: PublicId) Error!?LoadedState {
        const db = try self.database();
        return loadLatestOnDb(db, allocator, capability_id);
    }

    pub fn loadSamples(self: *ReadTx, allocator: std.mem.Allocator, capability_id: PublicId) Error![]LoadedSample {
        const db = try self.database();
        return loadSamplesOnDb(db, allocator, capability_id);
    }

    pub fn queryHistory(
        self: *ReadTx,
        allocator: std.mem.Allocator,
        query: history.Query,
    ) Error!history.QueryResult {
        const db = try self.database();
        return history.queryOnDb(db, allocator, query);
    }

    pub fn historyStats(self: *ReadTx) Error!history.Stats {
        const db = try self.database();
        return history.statsOnDb(db);
    }

    pub fn exportCursor(self: *ReadTx, stream: []const u8) Error!?u64 {
        const db = try self.database();
        var stmt = try db.prepare("SELECT commit_seq FROM archive_cursors WHERE stream = ?;");
        defer stmt.finalize();
        try stmt.bindText(1, stream);
        if (!try stmt.step()) return null;
        return try colU64(&stmt, 0);
    }
};

fn loadAreas(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedArea {
    var list = std.ArrayList(LoadedArea).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.name);
            if (item.alias) |v| allocator.free(v);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        "SELECT id, parent_id, name, alias, revision, enabled, tombstoned, updated_utc_ms FROM areas ORDER BY id;",
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        const item = LoadedArea{
            .id = try columnId(&stmt, 0),
            .parent_id = try columnOptId(&stmt, 1),
            .name = try dupeRequired(allocator, stmt.columnText(2)),
            .alias = try dupeOptional(allocator, stmt.columnText(3)),
            .revision = try colU64(&stmt, 4),
            .enabled = stmt.columnBool(5),
            .tombstoned = stmt.columnBool(6),
            .updated_utc_ms = try colU64(&stmt, 7),
        };
        list.append(allocator, item) catch {
            allocator.free(item.name);
            if (item.alias) |v| allocator.free(v);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadInstances(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedInstance {
    var list = std.ArrayList(LoadedInstance).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.integration);
            allocator.free(item.external_id);
            allocator.free(item.config_json);
            if (item.secret_ref) |v| allocator.free(v);
            if (item.alias) |v| allocator.free(v);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        \\SELECT id, integration, external_id, config_version, config_json, secret_ref, alias,
        \\       revision, enabled, tombstoned, updated_utc_ms, area_id, reauth_required
        \\FROM instances ORDER BY id;
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        const item = LoadedInstance{
            .id = try columnId(&stmt, 0),
            .integration = try dupeRequired(allocator, stmt.columnText(1)),
            .external_id = try dupeRequired(allocator, stmt.columnText(2)),
            .config_version = blk: {
                const v = try colU64(&stmt, 3);
                if (v > std.math.maxInt(u16)) return error.SqliteError;
                break :blk @intCast(v);
            },
            .config_json = try dupeRequired(allocator, stmt.columnText(4)),
            .secret_ref = try dupeOptional(allocator, stmt.columnText(5)),
            .alias = try dupeOptional(allocator, stmt.columnText(6)),
            .revision = try colU64(&stmt, 7),
            .enabled = stmt.columnBool(8),
            .tombstoned = stmt.columnBool(9),
            .updated_utc_ms = try colU64(&stmt, 10),
            .area_id = try columnOptId(&stmt, 11),
            .reauth_required = stmt.columnBool(12),
        };
        list.append(allocator, item) catch {
            allocator.free(item.integration);
            allocator.free(item.external_id);
            allocator.free(item.config_json);
            if (item.secret_ref) |v| allocator.free(v);
            if (item.alias) |v| allocator.free(v);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadDevices(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedDevice {
    var list = std.ArrayList(LoadedDevice).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.external_device_id);
            if (item.alias) |v| allocator.free(v);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        \\SELECT id, instance_id, external_device_id, alias, area_id, reachability,
        \\       enabled, tombstoned, revision, updated_utc_ms
        \\FROM devices ORDER BY id;
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        const reach_text = stmt.columnText(5) orelse return error.SqliteError;
        const reach = std.meta.stringToEnum(Reachability, reach_text) orelse return error.SqliteError;
        const item = LoadedDevice{
            .id = try columnId(&stmt, 0),
            .instance_id = try columnId(&stmt, 1),
            .external_device_id = try dupeRequired(allocator, stmt.columnText(2)),
            .alias = try dupeOptional(allocator, stmt.columnText(3)),
            .area_id = try columnOptId(&stmt, 4),
            .reachability = reach,
            .enabled = stmt.columnBool(6),
            .tombstoned = stmt.columnBool(7),
            .revision = try colU64(&stmt, 8),
            .updated_utc_ms = try colU64(&stmt, 9),
        };
        list.append(allocator, item) catch {
            allocator.free(item.external_device_id);
            if (item.alias) |v| allocator.free(v);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadCapabilities(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedCapability {
    var list = std.ArrayList(LoadedCapability).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.endpoint);
            allocator.free(item.descriptor_json);
            if (item.alias) |v| allocator.free(v);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        \\SELECT id, device_id, endpoint, kind, descriptor_json, alias,
        \\       enabled, tombstoned, revision, updated_utc_ms
        \\FROM capabilities ORDER BY id;
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        const kind_text = stmt.columnText(3) orelse return error.SqliteError;
        const kind = std.meta.stringToEnum(Kind, kind_text) orelse return error.SqliteError;
        const item = LoadedCapability{
            .id = try columnId(&stmt, 0),
            .device_id = try columnId(&stmt, 1),
            .endpoint = try dupeRequired(allocator, stmt.columnText(2)),
            .kind = kind,
            .descriptor_json = try dupeRequired(allocator, stmt.columnText(4)),
            .alias = try dupeOptional(allocator, stmt.columnText(5)),
            .enabled = stmt.columnBool(6),
            .tombstoned = stmt.columnBool(7),
            .revision = try colU64(&stmt, 8),
            .updated_utc_ms = try colU64(&stmt, 9),
        };
        list.append(allocator, item) catch {
            allocator.free(item.endpoint);
            allocator.free(item.descriptor_json);
            if (item.alias) |v| allocator.free(v);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

pub fn freeLoadedState(allocator: std.mem.Allocator, item: LoadedState) void {
    freeValue(allocator, item.reported);
    freeValue(allocator, item.desired);
}

fn loadLatestOnDb(db: *sqlite.Db, allocator: std.mem.Allocator, capability_id: PublicId) Error!?LoadedState {
    var stmt = try db.prepare(
        \\SELECT capability_id, reported_kind, reported_bool, reported_int, reported_symbol, reported_rgb,
        \\       quality, source, observed_utc_ms, receipt_mono_ms, revision, observation_seq,
        \\       desired_kind, desired_bool, desired_int, desired_symbol, desired_rgb, pending_command_id
        \\FROM latest WHERE capability_id = ?;
    );
    defer stmt.finalize();
    try bindId(&stmt, 1, capability_id);
    if (!try stmt.step()) return null;
    const loaded_id = try columnId(&stmt, 0);
    const reported = try decodeValueCols(&stmt, 1, allocator);
    errdefer freeValue(allocator, reported);
    const desired = try decodeValueCols(&stmt, 12, allocator);
    errdefer freeValue(allocator, desired);
    const q_text = stmt.columnText(6) orelse return error.SqliteError;
    const s_text = stmt.columnText(7) orelse return error.SqliteError;
    var quality = std.meta.stringToEnum(Quality, q_text) orelse return error.SqliteError;
    var source = std.meta.stringToEnum(Source, s_text) orelse return error.SqliteError;
    if (reported != null) {
        // Restored state never claims fresh confirmation.
        quality = .restored;
        source = .restored;
    }
    const pending = try stmt.columnOptionalPublicId(17);
    return LoadedState{
        .capability_id = loaded_id,
        .reported = reported,
        .desired = desired,
        .pending_command_id = pending,
        .quality = quality,
        .source = source,
        .observed_utc_ms = try colU64(&stmt, 8),
        .receipt_mono_ms = try colU64(&stmt, 9),
        .revision = try colU64(&stmt, 10),
        .observation_seq = try colU64(&stmt, 11),
    };
}

fn loadStates(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedState {
    var list = std.ArrayList(LoadedState).empty;
    errdefer {
        for (list.items) |item| freeLoadedState(allocator, item);
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        \\SELECT capability_id, reported_kind, reported_bool, reported_int, reported_symbol, reported_rgb,
        \\       quality, source, observed_utc_ms, receipt_mono_ms, revision, observation_seq,
        \\       desired_kind, desired_bool, desired_int, desired_symbol, desired_rgb, pending_command_id
        \\FROM latest ORDER BY capability_id;
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        const loaded_id = try columnId(&stmt, 0);
        const reported = try decodeValueCols(&stmt, 1, allocator);
        errdefer freeValue(allocator, reported);
        const desired = try decodeValueCols(&stmt, 12, allocator);
        errdefer freeValue(allocator, desired);
        const q_text = stmt.columnText(6) orelse return error.SqliteError;
        const s_text = stmt.columnText(7) orelse return error.SqliteError;
        var quality = std.meta.stringToEnum(Quality, q_text) orelse return error.SqliteError;
        var source = std.meta.stringToEnum(Source, s_text) orelse return error.SqliteError;
        if (reported != null) {
            quality = .restored;
            source = .restored;
        }
        const pending = try stmt.columnOptionalPublicId(17);
        const item = LoadedState{
            .capability_id = loaded_id,
            .reported = reported,
            .desired = desired,
            .pending_command_id = pending,
            .quality = quality,
            .source = source,
            .observed_utc_ms = try colU64(&stmt, 8),
            .receipt_mono_ms = try colU64(&stmt, 9),
            .revision = try colU64(&stmt, 10),
            .observation_seq = try colU64(&stmt, 11),
        };
        list.append(allocator, item) catch return error.OutOfMemory;
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

pub fn loadSamplesOnDb(db: *sqlite.Db, allocator: std.mem.Allocator, capability_id: PublicId) Error![]LoadedSample {
    var list = std.ArrayList(LoadedSample).empty;
    errdefer {
        for (list.items) |item| freeValue(allocator, item.value);
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        \\SELECT capability_id, observed_utc_ms, sequence, value_kind, bool_value, int_value,
        \\       symbol_value, rgb_value, quality, source
        \\FROM samples WHERE capability_id = ?
        \\ORDER BY observed_utc_ms ASC, sequence ASC;
    );
    defer stmt.finalize();
    try bindId(&stmt, 1, capability_id);
    while (try stmt.step()) {
        const value_opt = try decodeValueCols(&stmt, 3, allocator);
        errdefer freeValue(allocator, value_opt);
        const value = value_opt orelse return error.SqliteError;
        const q_text = stmt.columnText(8) orelse return error.SqliteError;
        const s_text = stmt.columnText(9) orelse return error.SqliteError;
        const quality = std.meta.stringToEnum(Quality, q_text) orelse return error.SqliteError;
        const source = std.meta.stringToEnum(Source, s_text) orelse return error.SqliteError;
        const item = LoadedSample{
            .capability_id = try columnId(&stmt, 0),
            .observed_utc_ms = try colU64(&stmt, 1),
            .sequence = try colU64(&stmt, 2),
            .value = value,
            .quality = quality,
            .source = source,
        };
        list.append(allocator, item) catch return error.OutOfMemory;
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadRules(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedRule {
    var list = std.ArrayList(LoadedRule).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.id);
            allocator.free(item.definition_json);
            allocator.free(item.owner);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        "SELECT id, version, definition_json, owner, enabled, tombstoned, updated_utc_ms FROM rules ORDER BY id;",
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        const item = LoadedRule{
            .id = try dupeRequired(allocator, stmt.columnText(0)),
            .version = try colU64(&stmt, 1),
            .definition_json = try dupeRequired(allocator, stmt.columnText(2)),
            .owner = try dupeRequired(allocator, stmt.columnText(3)),
            .enabled = stmt.columnBool(4),
            .tombstoned = stmt.columnBool(5),
            .updated_utc_ms = try colU64(&stmt, 6),
        };
        list.append(allocator, item) catch {
            allocator.free(item.id);
            allocator.free(item.definition_json);
            allocator.free(item.owner);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadTimers(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedTimer {
    var list = std.ArrayList(LoadedTimer).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.id);
            allocator.free(item.owner);
            if (item.rule_id) |v| allocator.free(v);
            allocator.free(item.definition_json);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        \\SELECT id, owner, rule_id, due_utc_ms, restart_behavior, target_revision, definition_json, updated_utc_ms
        \\FROM timers ORDER BY id;
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        const restart_text = stmt.columnText(4) orelse return error.SqliteError;
        const restart = std.meta.stringToEnum(RestartBehavior, restart_text) orelse return error.SqliteError;
        const item = LoadedTimer{
            .id = try dupeRequired(allocator, stmt.columnText(0)),
            .owner = try dupeRequired(allocator, stmt.columnText(1)),
            .rule_id = try dupeOptional(allocator, stmt.columnText(2)),
            .due_utc_ms = try colU64(&stmt, 3),
            .restart_behavior = restart,
            .target_revision = try colU64(&stmt, 5),
            .definition_json = try dupeRequired(allocator, stmt.columnText(6)),
            .updated_utc_ms = try colU64(&stmt, 7),
        };
        list.append(allocator, item) catch {
            allocator.free(item.id);
            allocator.free(item.owner);
            if (item.rule_id) |v| allocator.free(v);
            allocator.free(item.definition_json);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadOverrides(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedOverride {
    var list = std.ArrayList(LoadedOverride).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.id);
            allocator.free(item.owner);
            allocator.free(item.definition_json);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        \\SELECT id, capability_id, owner, version, target_revision, definition_json, expires_utc_ms, updated_utc_ms
        \\FROM overrides ORDER BY id;
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        var expires: ?u64 = null;
        if (!stmt.columnIsNull(6)) expires = try colU64(&stmt, 6);
        const item = LoadedOverride{
            .id = try dupeRequired(allocator, stmt.columnText(0)),
            .capability_id = try columnId(&stmt, 1),
            .owner = try dupeRequired(allocator, stmt.columnText(2)),
            .version = try colU64(&stmt, 3),
            .target_revision = try colU64(&stmt, 4),
            .definition_json = try dupeRequired(allocator, stmt.columnText(5)),
            .expires_utc_ms = expires,
            .updated_utc_ms = try colU64(&stmt, 7),
        };
        list.append(allocator, item) catch {
            allocator.free(item.id);
            allocator.free(item.owner);
            allocator.free(item.definition_json);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadGrantConfigs(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedGrantConfig {
    var list = std.ArrayList(LoadedGrantConfig).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.id);
            allocator.free(item.public_key);
            allocator.free(item.local_scope_json);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        \\SELECT id, public_key, local_scope_json, enabled, revision, created_utc_ms, updated_utc_ms
        \\FROM grants_config ORDER BY id;
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        const item = LoadedGrantConfig{
            .id = try dupeRequired(allocator, stmt.columnText(0)),
            .public_key = try dupeRequired(allocator, stmt.columnText(1)),
            .local_scope_json = try dupeRequired(allocator, stmt.columnText(2)),
            .enabled = stmt.columnBool(3),
            .revision = try colU64(&stmt, 4),
            .created_utc_ms = try colU64(&stmt, 5),
            .updated_utc_ms = try colU64(&stmt, 6),
        };
        list.append(allocator, item) catch {
            allocator.free(item.id);
            allocator.free(item.public_key);
            allocator.free(item.local_scope_json);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadIgnored(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedIgnored {
    var list = std.ArrayList(LoadedIgnored).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.integration);
            allocator.free(item.external_identity);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare("SELECT integration, external_identity, ignored_utc_ms FROM ignored ORDER BY integration, external_identity;");
    defer stmt.finalize();
    while (try stmt.step()) {
        const item = LoadedIgnored{
            .integration = try dupeRequired(allocator, stmt.columnText(0)),
            .external_identity = try dupeRequired(allocator, stmt.columnText(1)),
            .ignored_utc_ms = try colU64(&stmt, 2),
        };
        list.append(allocator, item) catch {
            allocator.free(item.integration);
            allocator.free(item.external_identity);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadArchiveJobs(db: *sqlite.Db, allocator: std.mem.Allocator) Error![]LoadedArchiveJob {
    var list = std.ArrayList(LoadedArchiveJob).empty;
    errdefer {
        for (list.items) |item| {
            allocator.free(item.id);
            allocator.free(item.stream);
            allocator.free(item.day_utc);
            allocator.free(item.sha256_hex);
            allocator.free(item.spool_path);
            if (item.receipt_json) |v| allocator.free(v);
        }
        list.deinit(allocator);
    }
    var stmt = try db.prepare(
        \\SELECT id, stream, day_utc, part, range_start_seq, range_end_seq, byte_length, row_count,
        \\       sha256_hex, status, spool_path, receipt_json, created_utc_ms, updated_utc_ms
        \\FROM archive_jobs ORDER BY id;
    );
    defer stmt.finalize();
    while (try stmt.step()) {
        const status_text = stmt.columnText(9) orelse return error.SqliteError;
        const status = std.meta.stringToEnum(ArchiveStatus, status_text) orelse return error.SqliteError;
        const item = LoadedArchiveJob{
            .id = try dupeRequired(allocator, stmt.columnText(0)),
            .stream = try dupeRequired(allocator, stmt.columnText(1)),
            .day_utc = try dupeRequired(allocator, stmt.columnText(2)),
            .part = try colU32(&stmt, 3),
            .range_start_seq = try colU64(&stmt, 4),
            .range_end_seq = try colU64(&stmt, 5),
            .byte_length = try colU64(&stmt, 6),
            .row_count = try colU64(&stmt, 7),
            .sha256_hex = try dupeRequired(allocator, stmt.columnText(8)),
            .status = status,
            .spool_path = try dupeRequired(allocator, stmt.columnText(10)),
            .receipt_json = try dupeOptional(allocator, stmt.columnText(11)),
            .created_utc_ms = try colU64(&stmt, 12),
            .updated_utc_ms = try colU64(&stmt, 13),
        };
        list.append(allocator, item) catch {
            allocator.free(item.id);
            allocator.free(item.stream);
            allocator.free(item.day_utc);
            allocator.free(item.sha256_hex);
            allocator.free(item.spool_path);
            if (item.receipt_json) |v| allocator.free(v);
            return error.OutOfMemory;
        };
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn loadStateOnDb(db: *sqlite.Db, allocator: std.mem.Allocator) Error!StateSnapshot {
    const areas = try loadAreas(db, allocator);
    errdefer {
        for (areas) |item| {
            allocator.free(item.name);
            if (item.alias) |v| allocator.free(v);
        }
        allocator.free(areas);
    }
    const instances = try loadInstances(db, allocator);
    errdefer {
        for (instances) |item| {
            allocator.free(item.integration);
            allocator.free(item.external_id);
            allocator.free(item.config_json);
            if (item.secret_ref) |v| allocator.free(v);
            if (item.alias) |v| allocator.free(v);
        }
        allocator.free(instances);
    }
    const devices = try loadDevices(db, allocator);
    errdefer {
        for (devices) |item| {
            allocator.free(item.external_device_id);
            if (item.alias) |v| allocator.free(v);
        }
        allocator.free(devices);
    }
    const capabilities = try loadCapabilities(db, allocator);
    errdefer {
        for (capabilities) |item| {
            allocator.free(item.endpoint);
            allocator.free(item.descriptor_json);
            if (item.alias) |v| allocator.free(v);
        }
        allocator.free(capabilities);
    }
    const states = try loadStates(db, allocator);
    errdefer {
        for (states) |item| freeLoadedState(allocator, item);
        allocator.free(states);
    }
    const rules = try loadRules(db, allocator);
    errdefer {
        for (rules) |item| {
            allocator.free(item.id);
            allocator.free(item.definition_json);
            allocator.free(item.owner);
        }
        allocator.free(rules);
    }
    const timers = try loadTimers(db, allocator);
    errdefer {
        for (timers) |item| {
            allocator.free(item.id);
            allocator.free(item.owner);
            if (item.rule_id) |v| allocator.free(v);
            allocator.free(item.definition_json);
        }
        allocator.free(timers);
    }
    const overrides = try loadOverrides(db, allocator);
    errdefer {
        for (overrides) |item| {
            allocator.free(item.id);
            allocator.free(item.owner);
            allocator.free(item.definition_json);
        }
        allocator.free(overrides);
    }
    const grants = try loadGrantConfigs(db, allocator);
    errdefer {
        for (grants) |item| {
            allocator.free(item.id);
            allocator.free(item.public_key);
            allocator.free(item.local_scope_json);
        }
        allocator.free(grants);
    }
    const ignored = try loadIgnored(db, allocator);
    errdefer {
        for (ignored) |item| {
            allocator.free(item.integration);
            allocator.free(item.external_identity);
        }
        allocator.free(ignored);
    }
    const archive_jobs = try loadArchiveJobs(db, allocator);
    return .{
        .areas = areas,
        .instances = instances,
        .devices = devices,
        .capabilities = capabilities,
        .states = states,
        .rules = rules,
        .timers = timers,
        .overrides = overrides,
        .grants_config = grants,
        .ignored = ignored,
        .archive_jobs = archive_jobs,
    };
}

fn integrityCheckDb(db: *sqlite.Db) Error!bool {
    var stmt = try db.prepare("PRAGMA integrity_check;");
    defer stmt.finalize();
    var saw_row = false;
    while (try stmt.step()) {
        saw_row = true;
        const text = stmt.columnText(0) orelse return false;
        if (!std.mem.eql(u8, text, "ok")) return false;
    }
    return saw_row;
}

fn recoverArchiveOrphans(db: *sqlite.Db, spool_dir: []const u8, allocator: std.mem.Allocator) Error!void {
    Io.Dir.cwd().createDirPath(sqlite.io, spool_dir) catch return error.IoError;
    var listing = sqlite.listRegularFiles(allocator, spool_dir) catch |err| return err;
    defer listing.deinit();

    try db.exec("BEGIN IMMEDIATE;");
    var committed = false;
    errdefer if (!committed) {
        db.exec("ROLLBACK;") catch {};
    };
    const now = sqlite.nowUtcMs();
    for (listing.names) |name| {
        if (std.mem.endsWith(u8, name, ".tmp")) {
            const full = std.fs.path.join(allocator, &.{ spool_dir, name }) catch return error.OutOfMemory;
            defer allocator.free(full);
            _ = sqlite.removeFile(full);
            continue;
        }
        if (!std.mem.endsWith(u8, name, ".jsonl")) continue;
        // Recover finalized orphan files idempotently: only insert when the
        // outbox has no row for this spool file or id.
        var exists_stmt = try db.prepare(
            "SELECT 1 FROM archive_jobs WHERE id = ? OR spool_path = ? LIMIT 1;",
        );
        defer exists_stmt.finalize();
        const full = std.fs.path.join(allocator, &.{ spool_dir, name }) catch return error.OutOfMemory;
        defer allocator.free(full);
        try exists_stmt.bindText(1, name);
        try exists_stmt.bindText(2, full);
        if (try exists_stmt.step()) continue;
        const data = sqlite.readFileAlloc(allocator, full) catch continue;
        defer allocator.free(data);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
        const hex = std.fmt.bytesToHex(digest, .lower);
        var rows: u64 = 0;
        for (data) |byte| if (byte == '\n') {
            rows += 1;
        };
        var stream_buf: []const u8 = "recovered";
        var day_buf: []const u8 = "unknown";
        var part: u32 = 0;
        var it = std.mem.splitSequence(u8, name, "__");
        const first = it.next() orelse "recovered";
        if (first.len > 0) stream_buf = first;
        const second = it.next() orelse "unknown";
        if (second.len > 0) day_buf = second;
        if (it.next()) |part_seg| {
            if (std.mem.startsWith(u8, part_seg, "part-")) {
                const tail = part_seg[5..];
                var digits_end: usize = 0;
                while (digits_end < tail.len and std.ascii.isDigit(tail[digits_end])) digits_end += 1;
                if (digits_end > 0) {
                    part = std.fmt.parseInt(u32, tail[0..digits_end], 10) catch 0;
                }
            }
        }
        var insert_stmt = try db.prepare(
            \\INSERT OR IGNORE INTO archive_jobs
            \\  (id, stream, day_utc, part, range_start_seq, range_end_seq, byte_length, row_count,
            \\   sha256_hex, status, spool_path, receipt_json, created_utc_ms, updated_utc_ms)
            \\VALUES (?, ?, ?, ?, 0, 0, ?, ?, ?, 'sealed', ?, NULL, ?, ?);
        );
        defer insert_stmt.finalize();
        try insert_stmt.bindText(1, name);
        try insert_stmt.bindText(2, stream_buf);
        try insert_stmt.bindText(3, day_buf);
        try insert_stmt.bindInt(4, @intCast(part));
        try insert_stmt.bindU64(5, data.len);
        try insert_stmt.bindU64(6, rows);
        try insert_stmt.bindText(7, &hex);
        try insert_stmt.bindText(8, full);
        try insert_stmt.bindU64(9, now);
        try insert_stmt.bindU64(10, now);
        _ = try insert_stmt.step();
    }
    // Outbox jobs whose spool file vanished are marked for operator visibility.
    var jobs_stmt = try db.prepare("SELECT id, spool_path FROM archive_jobs WHERE spool_path != '' AND status IN ('sealed', 'uploading');");
    defer jobs_stmt.finalize();
    var missing = std.ArrayList([]u8).empty;
    defer {
        for (missing.items) |m| allocator.free(m);
        missing.deinit(allocator);
    }
    while (try jobs_stmt.step()) {
        const id_text = jobs_stmt.columnText(0) orelse continue;
        const path_text = jobs_stmt.columnText(1) orelse continue;
        if (!sqlite.pathExists(path_text)) {
            const owned = allocator.dupe(u8, id_text) catch return error.OutOfMemory;
            missing.append(allocator, owned) catch {
                allocator.free(owned);
                return error.OutOfMemory;
            };
        }
    }
    for (missing.items) |id_text| {
        var upd = try db.prepare("UPDATE archive_jobs SET status = 'missing_file', updated_utc_ms = ? WHERE id = ?;");
        defer upd.finalize();
        try upd.bindU64(1, now);
        try upd.bindText(2, id_text);
        _ = try upd.step();
    }
    try db.exec("COMMIT;");
    committed = true;
}

fn bindId(stmt: *sqlite.Stmt, idx: c_int, id: PublicId) Error!void {
    try stmt.bindBlob(idx, &id.bytes);
}

fn bindOptId(stmt: *sqlite.Stmt, idx: c_int, id: ?PublicId) Error!void {
    if (id) |value| {
        try bindId(stmt, idx, value);
    } else {
        try stmt.bindNull(idx);
    }
}

fn columnId(stmt: *sqlite.Stmt, idx: c_int) Error!PublicId {
    return .{ .bytes = try stmt.columnPublicId(idx) };
}

fn columnOptId(stmt: *sqlite.Stmt, idx: c_int) Error!?PublicId {
    const bytes = try stmt.columnOptionalPublicId(idx);
    if (bytes) |b| return PublicId{ .bytes = b };
    return null;
}

fn requireNonEmpty(text: []const u8) Error!void {
    if (text.len == 0) return error.InvalidArgument;
}

fn validateValue(value: Value) Error!void {
    switch (value) {
        .symbol => |symbol| if (symbol.len == 0) return error.InvalidArgument,
        else => {},
    }
}

fn validateHex64(text: []const u8) Error!void {
    if (text.len != 64) return error.InvalidArgument;
    for (text) |ch| {
        if (!std.ascii.isHex(ch)) return error.InvalidArgument;
    }
}

fn bindValueFields(stmt: *sqlite.Stmt, start: c_int, value: ?Value) Error!void {
    if (value) |val| {
        switch (val) {
            .boolean => |b| {
                try stmt.bindText(start, "boolean");
                try stmt.bindInt(start + 1, if (b) 1 else 0);
                try stmt.bindNull(start + 2);
                try stmt.bindNull(start + 3);
                try stmt.bindNull(start + 4);
            },
            .integer => |i| {
                try stmt.bindText(start, "integer");
                try stmt.bindNull(start + 1);
                try stmt.bindInt(start + 2, i);
                try stmt.bindNull(start + 3);
                try stmt.bindNull(start + 4);
            },
            .symbol => |s| {
                if (s.len == 0) return error.InvalidArgument;
                try stmt.bindText(start, "symbol");
                try stmt.bindNull(start + 1);
                try stmt.bindNull(start + 2);
                try stmt.bindText(start + 3, s);
                try stmt.bindNull(start + 4);
            },
            .rgb => |rgb_arr| {
                try stmt.bindText(start, "rgb");
                try stmt.bindNull(start + 1);
                try stmt.bindNull(start + 2);
                try stmt.bindNull(start + 3);
                try stmt.bindBlob(start + 4, &rgb_arr);
            },
            .trigger => {
                try stmt.bindText(start, "trigger");
                try stmt.bindNull(start + 1);
                try stmt.bindNull(start + 2);
                try stmt.bindNull(start + 3);
                try stmt.bindNull(start + 4);
            },
        }
    } else {
        try stmt.bindNull(start);
        try stmt.bindNull(start + 1);
        try stmt.bindNull(start + 2);
        try stmt.bindNull(start + 3);
        try stmt.bindNull(start + 4);
    }
}

fn decodeValueCols(stmt: *sqlite.Stmt, start: c_int, allocator: std.mem.Allocator) Error!?Value {
    const kind = stmt.columnText(start) orelse return null;
    if (std.mem.eql(u8, kind, "boolean")) {
        return .{ .boolean = stmt.columnInt(start + 1) != 0 };
    }
    if (std.mem.eql(u8, kind, "integer")) {
        return .{ .integer = stmt.columnInt(start + 2) };
    }
    if (std.mem.eql(u8, kind, "symbol")) {
        const text = stmt.columnText(start + 3) orelse return error.SqliteError;
        if (text.len == 0) return error.SqliteError;
        const owned = allocator.dupe(u8, text) catch return error.OutOfMemory;
        return .{ .symbol = owned };
    }
    if (std.mem.eql(u8, kind, "rgb")) {
        const blob = stmt.columnBlob(start + 4) orelse return error.SqliteError;
        if (blob.len != 3) return error.SqliteError;
        return .{ .rgb = .{ blob[0], blob[1], blob[2] } };
    }
    if (std.mem.eql(u8, kind, "trigger")) {
        return .{ .trigger = {} };
    }
    return error.SqliteError;
}

fn freeValue(allocator: std.mem.Allocator, value: ?Value) void {
    if (value) |val| switch (val) {
        .symbol => |s| allocator.free(s),
        else => {},
    };
}

fn execObservation(db: *sqlite.Db, obs: Observation) Error!ObservationResult {
    try validateValue(obs.value);

    var sample = try db.prepareCached(
        \\INSERT INTO samples
        \\  (capability_id, observed_utc_ms, sequence, value_kind, bool_value, int_value,
        \\   symbol_value, rgb_value, quality, source)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(capability_id, observed_utc_ms, sequence) DO UPDATE SET
        \\  value_kind = excluded.value_kind, bool_value = excluded.bool_value,
        \\  int_value = excluded.int_value, symbol_value = excluded.symbol_value,
        \\  rgb_value = excluded.rgb_value, quality = excluded.quality, source = excluded.source
        \\WHERE (samples.value_kind, samples.bool_value, samples.int_value, samples.symbol_value,
        \\       samples.rgb_value, samples.quality, samples.source)
        \\  IS NOT (excluded.value_kind, excluded.bool_value, excluded.int_value, excluded.symbol_value,
        \\          excluded.rgb_value, excluded.quality, excluded.source);
    );
    defer sample.finalize();
    try bindId(&sample, 1, obs.capability_id);
    try sample.bindU64(2, obs.observed_utc_ms);
    try sample.bindU64(3, obs.observation_seq);
    try bindValueFields(&sample, 4, obs.value);
    try sample.bindText(9, @tagName(obs.quality));
    try sample.bindText(10, @tagName(obs.source));
    _ = try sample.step();
    if (db.changes() != 0) {
        try history.markDirtyOnDb(db, obs.capability_id, obs.observed_utc_ms, obs.observation_seq);
    }

    var latest = try db.prepareCached(
        \\INSERT INTO latest
        \\  (capability_id, reported_kind, reported_bool, reported_int, reported_symbol, reported_rgb,
        \\   quality, source, observed_utc_ms, receipt_mono_ms, revision, observation_seq, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(capability_id) DO UPDATE SET
        \\  reported_kind = excluded.reported_kind, reported_bool = excluded.reported_bool,
        \\  reported_int = excluded.reported_int, reported_symbol = excluded.reported_symbol,
        \\  reported_rgb = excluded.reported_rgb, quality = excluded.quality, source = excluded.source,
        \\  observed_utc_ms = excluded.observed_utc_ms, receipt_mono_ms = excluded.receipt_mono_ms,
        \\  revision = excluded.revision, observation_seq = excluded.observation_seq,
        \\  updated_utc_ms = excluded.updated_utc_ms
        \\WHERE latest.reported_kind IS NULL
        \\   OR excluded.observation_seq > latest.observation_seq
        \\   OR (excluded.observation_seq = latest.observation_seq
        \\       AND excluded.observed_utc_ms >= latest.observed_utc_ms);
    );
    defer latest.finalize();
    try bindId(&latest, 1, obs.capability_id);
    try bindValueFields(&latest, 2, obs.value);
    try latest.bindText(7, @tagName(obs.quality));
    try latest.bindText(8, @tagName(obs.source));
    try latest.bindU64(9, obs.observed_utc_ms);
    try latest.bindU64(10, obs.receipt_mono_ms);
    try latest.bindU64(11, obs.revision);
    try latest.bindU64(12, obs.observation_seq);
    try latest.bindU64(13, obs.observed_utc_ms);
    _ = try latest.step();
    const latest_updated = db.changes() > 0;
    return .{ .latest_updated = latest_updated };
}

fn execEvent(db: *sqlite.Db, event: EventRecord) Error!i64 {
    try requireNonEmpty(event.kind);
    var stmt = try db.prepareCached(
        \\INSERT INTO events
        \\  (utc_ms, kind, capability_id, actor, cause_event_id, correlation_id, request_id, payload_redacted_json)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?);
    );
    defer stmt.finalize();
    try stmt.bindU64(1, event.utc_ms);
    try stmt.bindText(2, event.kind);
    try bindOptId(&stmt, 3, event.capability_id);
    try stmt.bindOptionalText(4, event.actor);
    if (event.cause_event_id) |cause_id| {
        if (cause_id < 0) return error.InvalidArgument;
        try stmt.bindU64(5, @intCast(cause_id));
    } else {
        try stmt.bindNull(5);
    }
    try stmt.bindOptionalText(6, event.correlation_id);
    try stmt.bindOptionalText(7, event.request_id);
    try stmt.bindText(8, event.payload_redacted_json);
    _ = try stmt.step();
    return db.lastInsertRowId();
}

fn execPutArea(db: *sqlite.Db, r: AreaRecord) Error!void {
    try requireNonEmpty(r.name);
    var stmt = try db.prepare(
        \\INSERT INTO areas (id, parent_id, name, alias, revision, enabled, tombstoned, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  parent_id = excluded.parent_id, name = excluded.name, alias = excluded.alias,
        \\  revision = excluded.revision, enabled = excluded.enabled, tombstoned = excluded.tombstoned,
        \\  updated_utc_ms = excluded.updated_utc_ms;
    );
    defer stmt.finalize();
    try bindId(&stmt, 1, r.id);
    try bindOptId(&stmt, 2, r.parent_id);
    try stmt.bindText(3, r.name);
    try stmt.bindOptionalText(4, r.alias);
    try stmt.bindU64(5, r.revision);
    try stmt.bindInt(6, if (r.enabled) 1 else 0);
    try stmt.bindInt(7, if (r.tombstoned) 1 else 0);
    try stmt.bindU64(8, r.updated_utc_ms);
    _ = try stmt.step();
}

fn execPutInstance(db: *sqlite.Db, r: InstanceRecord) Error!void {
    try requireNonEmpty(r.integration);
    try requireNonEmpty(r.external_id);
    try requireNonEmpty(r.config_json);
    var stmt = try db.prepare(
        \\INSERT INTO instances
        \\  (id, integration, external_id, config_version, config_json, secret_ref, alias,
        \\   revision, enabled, tombstoned, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  integration = excluded.integration, external_id = excluded.external_id,
        \\  config_version = excluded.config_version, config_json = excluded.config_json,
        \\  secret_ref = excluded.secret_ref, alias = excluded.alias, revision = excluded.revision,
        \\  enabled = excluded.enabled, tombstoned = excluded.tombstoned, updated_utc_ms = excluded.updated_utc_ms;
    );
    defer stmt.finalize();
    try bindId(&stmt, 1, r.id);
    try stmt.bindText(2, r.integration);
    try stmt.bindText(3, r.external_id);
    try stmt.bindInt(4, r.config_version);
    try stmt.bindText(5, r.config_json);
    try stmt.bindOptionalText(6, r.secret_ref);
    try stmt.bindOptionalText(7, r.alias);
    try stmt.bindU64(8, r.revision);
    try stmt.bindInt(9, if (r.enabled) 1 else 0);
    try stmt.bindInt(10, if (r.tombstoned) 1 else 0);
    try stmt.bindU64(11, r.updated_utc_ms);
    _ = try stmt.step();
}

fn execPatchInstance(db: *sqlite.Db, patch: InstancePatch) Error!void {
    var instance = try db.prepare(
        \\UPDATE instances SET enabled = ?1, reauth_required = ?2,
        \\  area_id = CASE WHEN ?3 THEN ?4 ELSE area_id END,
        \\  revision = revision + 1, updated_utc_ms = ?5
        \\WHERE id = ?6 AND tombstoned = 0;
    );
    defer instance.finalize();
    try instance.bindInt(1, @intFromBool(patch.enabled));
    try instance.bindInt(2, @intFromBool(patch.reauth_required));
    try instance.bindInt(3, @intFromBool(patch.assign_area));
    try bindOptId(&instance, 4, patch.area_id);
    try instance.bindU64(5, patch.updated_utc_ms);
    try bindId(&instance, 6, patch.id);
    _ = try instance.step();
    if (db.changes() == 0) return error.NotFound;
    if (!patch.assign_area) return;
    var devices = try db.prepare(
        \\UPDATE devices SET area_id = ?, revision = revision + 1, updated_utc_ms = ?
        \\WHERE instance_id = ?;
    );
    defer devices.finalize();
    try bindOptId(&devices, 1, patch.area_id);
    try devices.bindU64(2, patch.updated_utc_ms);
    try bindId(&devices, 3, patch.id);
    _ = try devices.step();
}

fn execPutDevice(db: *sqlite.Db, r: DeviceRecord) Error!void {
    try requireNonEmpty(r.external_device_id);
    var stmt = try db.prepare(
        \\INSERT INTO devices
        \\  (id, instance_id, external_device_id, alias, area_id, reachability, enabled,
        \\   tombstoned, revision, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  instance_id = excluded.instance_id, external_device_id = excluded.external_device_id,
        \\  alias = excluded.alias, area_id = excluded.area_id, reachability = excluded.reachability,
        \\  enabled = excluded.enabled, tombstoned = excluded.tombstoned, revision = max(devices.revision, excluded.revision),
        \\  updated_utc_ms = excluded.updated_utc_ms;
    );
    defer stmt.finalize();
    try bindId(&stmt, 1, r.id);
    try bindId(&stmt, 2, r.instance_id);
    try stmt.bindText(3, r.external_device_id);
    try stmt.bindOptionalText(4, r.alias);
    try bindOptId(&stmt, 5, r.area_id);
    try stmt.bindText(6, @tagName(r.reachability));
    try stmt.bindInt(7, if (r.enabled) 1 else 0);
    try stmt.bindInt(8, if (r.tombstoned) 1 else 0);
    try stmt.bindU64(9, r.revision);
    try stmt.bindU64(10, r.updated_utc_ms);
    _ = try stmt.step();
}

fn execRenameDevice(db: *sqlite.Db, r: @FieldType(Op, "rename_device")) Error!void {
    try requireNonEmpty(r.name);
    var stmt = try db.prepare(
        \\UPDATE devices SET alias = ?, revision = revision + 1, updated_utc_ms = ?
        \\WHERE id = ? AND tombstoned = 0;
    );
    defer stmt.finalize();
    try stmt.bindText(1, r.name);
    try stmt.bindU64(2, r.updated_utc_ms);
    try bindId(&stmt, 3, r.id);
    _ = try stmt.step();
    if (db.changes() == 0) return error.NotFound;
}

fn execPutCapability(db: *sqlite.Db, r: CapabilityRecord) Error!void {
    try requireNonEmpty(r.endpoint);
    try requireNonEmpty(r.descriptor_json);
    var stmt = try db.prepare(
        \\INSERT INTO capabilities
        \\  (id, device_id, endpoint, kind, descriptor_json, alias, enabled, tombstoned, revision, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  device_id = excluded.device_id, endpoint = excluded.endpoint, kind = excluded.kind,
        \\  descriptor_json = excluded.descriptor_json, alias = excluded.alias,
        \\  enabled = excluded.enabled, tombstoned = excluded.tombstoned,
        \\  revision = excluded.revision, updated_utc_ms = excluded.updated_utc_ms;
    );
    defer stmt.finalize();
    try bindId(&stmt, 1, r.id);
    try bindId(&stmt, 2, r.device_id);
    try stmt.bindText(3, r.endpoint);
    try stmt.bindText(4, @tagName(r.kind));
    try stmt.bindText(5, r.descriptor_json);
    try stmt.bindOptionalText(6, r.alias);
    try stmt.bindInt(7, if (r.enabled) 1 else 0);
    try stmt.bindInt(8, if (r.tombstoned) 1 else 0);
    try stmt.bindU64(9, r.revision);
    try stmt.bindU64(10, r.updated_utc_ms);
    _ = try stmt.step();
}

fn execTombstoneDevice(db: *sqlite.Db, r: TombstoneDevice) Error!void {
    var stmt = try db.prepare(
        "UPDATE devices SET tombstoned = 1, enabled = 0, updated_utc_ms = ? WHERE id = ?;",
    );
    defer stmt.finalize();
    try stmt.bindU64(1, r.updated_utc_ms);
    try bindId(&stmt, 2, r.id);
    _ = try stmt.step();
    if (db.changes() == 0) return error.NotFound;
}

fn execCommandIntent(db: *sqlite.Db, intent: CommandIntent) Error!CommandIntentResult {
    try requireNonEmpty(intent.principal);
    if (intent.desired) |value| try validateValue(value);

    var existing = try db.prepareCached(
        "SELECT fingerprint, status FROM commands WHERE principal = ? AND command_id = ?;",
    );
    defer existing.finalize();
    try existing.bindText(1, intent.principal);
    try existing.bindBlob(2, &intent.command_id);
    if (try existing.step()) {
        const fp = existing.columnBlob(0) orelse return error.SqliteError;
        const status_text = existing.columnText(1) orelse return error.SqliteError;
        if (fp.len != 32 or !std.mem.eql(u8, fp, &intent.fingerprint)) return error.CommandConflict;
        return .{
            .inserted = false,
            .status = try parseCommandStatus(status_text),
        };
    }

    var insert = try db.prepareCached(
        \\INSERT INTO commands
        \\  (principal, command_id, fingerprint, capability_id, status, request_redacted_json,
        \\   outcome_redacted_json, created_utc_ms, updated_utc_ms, accepted_utc_ms,
        \\   submitted_utc_ms, completed_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, NULL, NULL);
    );
    defer insert.finalize();
    try insert.bindText(1, intent.principal);
    try insert.bindBlob(2, &intent.command_id);
    try insert.bindBlob(3, &intent.fingerprint);
    try bindId(&insert, 4, intent.capability_id);
    try insert.bindText(5, @tagName(intent.status));
    try insert.bindText(6, intent.request_redacted_json);
    try insert.bindU64(7, intent.created_utc_ms);
    try insert.bindU64(8, intent.created_utc_ms);
    try insert.bindU64(9, intent.created_utc_ms);
    _ = try insert.step();

    const pending_id = intent.pending_command_id orelse intent.command_id;
    var desired_stmt = try db.prepareCached(
        \\INSERT INTO latest
        \\  (capability_id, desired_kind, desired_bool, desired_int, desired_symbol, desired_rgb,
        \\   pending_command_id, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(capability_id) DO UPDATE SET
        \\  desired_kind = CASE WHEN excluded.desired_kind IS NULL THEN latest.desired_kind ELSE excluded.desired_kind END,
        \\  desired_bool = CASE WHEN excluded.desired_kind IS NULL THEN latest.desired_bool ELSE excluded.desired_bool END,
        \\  desired_int = CASE WHEN excluded.desired_kind IS NULL THEN latest.desired_int ELSE excluded.desired_int END,
        \\  desired_symbol = CASE WHEN excluded.desired_kind IS NULL THEN latest.desired_symbol ELSE excluded.desired_symbol END,
        \\  desired_rgb = CASE WHEN excluded.desired_kind IS NULL THEN latest.desired_rgb ELSE excluded.desired_rgb END,
        \\  pending_command_id = excluded.pending_command_id,
        \\  updated_utc_ms = excluded.updated_utc_ms;
    );
    defer desired_stmt.finalize();
    try bindId(&desired_stmt, 1, intent.capability_id);
    try bindValueFields(&desired_stmt, 2, intent.desired);
    try desired_stmt.bindBlob(7, &pending_id);
    try desired_stmt.bindU64(8, intent.created_utc_ms);
    _ = try desired_stmt.step();

    var audit_event_id: ?i64 = null;
    if (intent.audit_event) |ev| {
        audit_event_id = try execEvent(db, ev);
    }
    return .{
        .inserted = true,
        .status = intent.status,
        .audit_event_id = audit_event_id,
    };
}

fn execCommandOutcome(db: *sqlite.Db, outcome: CommandOutcome) Error!void {
    try requireNonEmpty(outcome.principal);
    if (outcome.status == .confirmed and outcome.confirmed == null) return error.InvalidArgument;
    if (outcome.confirmed) |obs| try validateValue(obs.value);

    var select = try db.prepareCached(
        "SELECT capability_id FROM commands WHERE principal = ? AND command_id = ?;",
    );
    defer select.finalize();
    try select.bindText(1, outcome.principal);
    try select.bindBlob(2, &outcome.command_id);
    if (!try select.step()) return error.CommandNotFound;
    const target_id = try columnId(&select, 0);
    if (outcome.confirmed) |obs| {
        if (!obs.capability_id.eql(target_id)) return error.InvalidArgument;
    }

    var update = try db.prepareCached(
        \\UPDATE commands SET
        \\  status = ?, updated_utc_ms = ?, completed_utc_ms = ?,
        \\  submitted_utc_ms = COALESCE(submitted_utc_ms, ?),
        \\  outcome_redacted_json = ?
        \\WHERE principal = ? AND command_id = ?;
    );
    defer update.finalize();
    try update.bindText(1, @tagName(outcome.status));
    try update.bindU64(2, outcome.completed_utc_ms);
    try update.bindU64(3, outcome.completed_utc_ms);
    try update.bindU64(4, outcome.completed_utc_ms);
    try update.bindText(5, outcome.outcome_redacted_json);
    try update.bindText(6, outcome.principal);
    try update.bindBlob(7, &outcome.command_id);
    _ = try update.step();

    if (outcome.confirmed) |obs| {
        _ = try execObservation(db, obs);
    }
    if (outcome.status.isTerminal()) {
        var clear = try db.prepareCached(
            "UPDATE latest SET pending_command_id = NULL, updated_utc_ms = ? WHERE capability_id = ? AND pending_command_id = ?;",
        );
        defer clear.finalize();
        try clear.bindU64(1, outcome.completed_utc_ms);
        try bindId(&clear, 2, target_id);
        try clear.bindBlob(3, &outcome.command_id);
        _ = try clear.step();
    }
}

fn execPutRule(db: *sqlite.Db, r: RuleRecord) Error!void {
    try requireNonEmpty(r.id);
    try requireNonEmpty(r.owner);
    try requireNonEmpty(r.definition_json);
    var stmt = try db.prepareCached(
        \\INSERT INTO rules (id, version, definition_json, owner, enabled, tombstoned, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  version = excluded.version, definition_json = excluded.definition_json,
        \\  owner = excluded.owner, enabled = excluded.enabled, tombstoned = excluded.tombstoned,
        \\  updated_utc_ms = excluded.updated_utc_ms;
    );
    defer stmt.finalize();
    try stmt.bindText(1, r.id);
    try stmt.bindU64(2, r.version);
    try stmt.bindText(3, r.definition_json);
    try stmt.bindText(4, r.owner);
    try stmt.bindInt(5, if (r.enabled) 1 else 0);
    try stmt.bindInt(6, if (r.tombstoned) 1 else 0);
    try stmt.bindU64(7, r.updated_utc_ms);
    _ = try stmt.step();
}

fn execPutTimer(db: *sqlite.Db, r: TimerRecord) Error!void {
    try requireNonEmpty(r.id);
    try requireNonEmpty(r.owner);
    try requireNonEmpty(r.definition_json);
    var stmt = try db.prepareCached(
        \\INSERT INTO timers
        \\  (id, owner, rule_id, due_utc_ms, restart_behavior, target_revision, definition_json, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  owner = excluded.owner, rule_id = excluded.rule_id, due_utc_ms = excluded.due_utc_ms,
        \\  restart_behavior = excluded.restart_behavior, target_revision = excluded.target_revision,
        \\  definition_json = excluded.definition_json, updated_utc_ms = excluded.updated_utc_ms;
    );
    defer stmt.finalize();
    try stmt.bindText(1, r.id);
    try stmt.bindText(2, r.owner);
    try stmt.bindOptionalText(3, r.rule_id);
    try stmt.bindU64(4, r.due_utc_ms);
    try stmt.bindText(5, @tagName(r.restart_behavior));
    try stmt.bindU64(6, r.target_revision);
    try stmt.bindText(7, r.definition_json);
    try stmt.bindU64(8, r.updated_utc_ms);
    _ = try stmt.step();
}

fn execRemoveTimer(db: *sqlite.Db, id: []const u8) Error!bool {
    try requireNonEmpty(id);
    var stmt = try db.prepareCached("DELETE FROM timers WHERE id = ?;");
    defer stmt.finalize();
    try stmt.bindText(1, id);
    _ = try stmt.step();
    return db.changes() > 0;
}

fn execRemoveOverride(db: *sqlite.Db, id: []const u8) Error!bool {
    try requireNonEmpty(id);
    var stmt = try db.prepareCached("DELETE FROM overrides WHERE id = ?;");
    defer stmt.finalize();
    try stmt.bindText(1, id);
    _ = try stmt.step();
    return db.changes() > 0;
}

fn execPutOverride(db: *sqlite.Db, r: OverrideRecord) Error!void {
    try requireNonEmpty(r.id);
    try requireNonEmpty(r.owner);
    try requireNonEmpty(r.definition_json);
    var stmt = try db.prepareCached(
        \\INSERT INTO overrides
        \\  (id, capability_id, owner, version, target_revision, definition_json, expires_utc_ms, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  capability_id = excluded.capability_id, owner = excluded.owner, version = excluded.version,
        \\  target_revision = excluded.target_revision, definition_json = excluded.definition_json,
        \\  expires_utc_ms = excluded.expires_utc_ms, updated_utc_ms = excluded.updated_utc_ms;
    );
    defer stmt.finalize();
    try stmt.bindText(1, r.id);
    try bindId(&stmt, 2, r.capability_id);
    try stmt.bindText(3, r.owner);
    try stmt.bindU64(4, r.version);
    try stmt.bindU64(5, r.target_revision);
    try stmt.bindText(6, r.definition_json);
    try stmt.bindOptionalU64(7, r.expires_utc_ms);
    try stmt.bindU64(8, r.updated_utc_ms);
    _ = try stmt.step();
}

fn execPutGrantConfig(db: *sqlite.Db, r: GrantConfigRecord) Error!void {
    try requireNonEmpty(r.id);
    try requireNonEmpty(r.public_key);
    try requireNonEmpty(r.local_scope_json);
    var stmt = try db.prepare(
        \\INSERT INTO grants_config
        \\  (id, public_key, local_scope_json, enabled, revision, created_utc_ms, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  public_key = excluded.public_key, local_scope_json = excluded.local_scope_json,
        \\  enabled = excluded.enabled, revision = excluded.revision,
        \\  updated_utc_ms = excluded.updated_utc_ms;
    );
    defer stmt.finalize();
    try stmt.bindText(1, r.id);
    try stmt.bindText(2, r.public_key);
    try stmt.bindText(3, r.local_scope_json);
    try stmt.bindInt(4, if (r.enabled) 1 else 0);
    try stmt.bindU64(5, r.revision);
    try stmt.bindU64(6, r.created_utc_ms);
    try stmt.bindU64(7, r.updated_utc_ms);
    _ = try stmt.step();
}

fn execProjectionId(db: *sqlite.Db, policy: [32]u8, rotate: bool) Error!ProjectionResult {
    if (!rotate) {
        var current = try db.prepare("SELECT projection_id FROM projection_identity WHERE id = 1 AND policy = ?;");
        defer current.finalize();
        try current.bindBlob(1, &policy);
        if (try current.step()) return .{ .id = try current.columnPublicId(0), .changed = false };
    }

    var upsert = try db.prepare(
        \\INSERT INTO projection_identity (id, policy, projection_id) VALUES (1, ?, randomblob(16))
        \\ON CONFLICT(id) DO UPDATE SET policy = excluded.policy, projection_id = excluded.projection_id
        \\RETURNING projection_id;
    );
    defer upsert.finalize();
    try upsert.bindBlob(1, &policy);
    if (!try upsert.step()) return error.SqliteError;
    const id = try upsert.columnPublicId(0);
    if (try upsert.step()) return error.SqliteError;
    return .{ .id = id, .changed = true };
}

fn execPutIgnored(db: *sqlite.Db, r: IgnoredRecord) Error!void {
    try requireNonEmpty(r.integration);
    try requireNonEmpty(r.external_identity);
    if (r.ignored_utc_ms == 0) {
        var remove = try db.prepare("DELETE FROM ignored WHERE integration = ? AND external_identity = ?;");
        defer remove.finalize();
        try remove.bindText(1, r.integration);
        try remove.bindText(2, r.external_identity);
        _ = try remove.step();
        return;
    }
    var stmt = try db.prepare(
        \\INSERT INTO ignored (integration, external_identity, ignored_utc_ms)
        \\VALUES (?, ?, ?)
        \\ON CONFLICT(integration, external_identity) DO UPDATE SET
        \\  ignored_utc_ms = excluded.ignored_utc_ms;
    );
    defer stmt.finalize();
    try stmt.bindText(1, r.integration);
    try stmt.bindText(2, r.external_identity);
    try stmt.bindU64(3, r.ignored_utc_ms);
    _ = try stmt.step();
}

fn execPutArchiveJob(db: *sqlite.Db, r: ArchiveJobRecord) Error!void {
    try requireNonEmpty(r.id);
    try requireNonEmpty(r.stream);
    try requireNonEmpty(r.day_utc);
    try validateHex64(r.sha256_hex);
    if (r.range_end_seq < r.range_start_seq) return error.InvalidArgument;
    var stmt = try db.prepare(
        \\INSERT INTO archive_jobs
        \\  (id, stream, day_utc, part, range_start_seq, range_end_seq, byte_length, row_count,
        \\   sha256_hex, status, spool_path, receipt_json, created_utc_ms, updated_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  stream = excluded.stream, day_utc = excluded.day_utc, part = excluded.part,
        \\  range_start_seq = excluded.range_start_seq, range_end_seq = excluded.range_end_seq,
        \\  byte_length = excluded.byte_length, row_count = excluded.row_count,
        \\  sha256_hex = excluded.sha256_hex, status = excluded.status,
        \\  spool_path = excluded.spool_path, receipt_json = excluded.receipt_json,
        \\  updated_utc_ms = excluded.updated_utc_ms;
    );
    defer stmt.finalize();
    try stmt.bindText(1, r.id);
    try stmt.bindText(2, r.stream);
    try stmt.bindText(3, r.day_utc);
    try stmt.bindInt(4, r.part);
    try stmt.bindU64(5, r.range_start_seq);
    try stmt.bindU64(6, r.range_end_seq);
    try stmt.bindU64(7, r.byte_length);
    try stmt.bindU64(8, r.row_count);
    try stmt.bindText(9, r.sha256_hex);
    try stmt.bindText(10, @tagName(r.status));
    try stmt.bindText(11, r.spool_path);
    try stmt.bindOptionalText(12, r.receipt_json);
    try stmt.bindU64(13, r.created_utc_ms);
    try stmt.bindU64(14, r.updated_utc_ms);
    _ = try stmt.step();
}

fn execAppendArchiveRecord(db: *sqlite.Db, r: ArchiveRecord) Error!i64 {
    try requireNonEmpty(r.stream);
    try requireNonEmpty(r.kind);
    try requireNonEmpty(r.payload_json);
    var stmt = try db.prepareCached(
        "INSERT INTO archive_records (stream, kind, utc_ms, payload_json) VALUES (?, ?, ?, ?);",
    );
    defer stmt.finalize();
    try stmt.bindText(1, r.stream);
    try stmt.bindText(2, r.kind);
    try stmt.bindU64(3, r.utc_ms);
    try stmt.bindText(4, r.payload_json);
    _ = try stmt.step();
    const seq = db.lastInsertRowId();
    if (seq <= 0) return error.SqliteError;
    return seq;
}

fn execAdvanceCursor(db: *sqlite.Db, adv: AdvanceCursor) Error!u64 {
    try requireNonEmpty(adv.stream);
    if (adv.commit_seq > std.math.maxInt(i64)) return error.InvalidArgument;
    var current: ?u64 = null;
    var cur_stmt = try db.prepare("SELECT commit_seq FROM archive_cursors WHERE stream = ?;");
    defer cur_stmt.finalize();
    try cur_stmt.bindText(1, adv.stream);
    if (try cur_stmt.step()) {
        const seq = cur_stmt.columnInt(0);
        if (seq < 0) return error.SqliteError;
        current = @intCast(seq);
        if (adv.commit_seq < current.?) return error.ExportGap;
        if (adv.commit_seq == current.?) return adv.commit_seq;
    }
    var record_stmt = try db.prepare(
        "SELECT 1 FROM archive_records WHERE commit_seq = ? AND stream = ? LIMIT 1;",
    );
    defer record_stmt.finalize();
    try record_stmt.bindU64(1, adv.commit_seq);
    try record_stmt.bindText(2, adv.stream);
    if (!try record_stmt.step()) return error.ExportGap;
    var upsert = try db.prepare(
        \\INSERT INTO archive_cursors (stream, commit_seq, updated_utc_ms)
        \\VALUES (?, ?, ?)
        \\ON CONFLICT(stream) DO UPDATE SET
        \\  commit_seq = excluded.commit_seq, updated_utc_ms = excluded.updated_utc_ms;
    );
    defer upsert.finalize();
    try upsert.bindText(1, adv.stream);
    try upsert.bindU64(2, adv.commit_seq);
    try upsert.bindU64(3, sqlite.nowUtcMs());
    _ = try upsert.step();
    return adv.commit_seq;
}

fn executeOp(storage: *Storage, req: *Request, summaries: *history.SummaryCache) Error!void {
    const db = &storage.writer_db;
    switch (req.op) {
        .put_area => |r| try execPutArea(db, r),
        .put_instance => |r| try execPutInstance(db, r),
        .patch_instance => |r| try execPatchInstance(db, r),
        .put_device => |r| try execPutDevice(db, r),
        .rename_device => |r| try execRenameDevice(db, r),
        .put_capability => |r| try execPutCapability(db, r),
        .tombstone_device => |r| try execTombstoneDevice(db, r),
        .observe => |o| req.result = .{ .observation = try execObservation(db, o) },
        .event => |e| req.result = .{ .event = try execEvent(db, e) },
        .command_intent => |i| req.result = .{ .command_intent = try execCommandIntent(db, i) },
        .command_outcome => |o| try execCommandOutcome(db, o),
        .put_rule => |r| try execPutRule(db, r),
        .put_timer => |r| try execPutTimer(db, r),
        .put_override => |r| try execPutOverride(db, r),
        .remove_timer => |id| req.result = .{ .removed = try execRemoveTimer(db, id) },
        .remove_override => |id| req.result = .{ .removed = try execRemoveOverride(db, id) },
        .put_grant_config => |r| try execPutGrantConfig(db, r),
        .projection_id => |q| req.result = .{ .projection_id = try execProjectionId(db, q.policy, q.rotate) },
        .put_ignored => |r| try execPutIgnored(db, r),
        .put_archive_job => |r| try execPutArchiveJob(db, r),
        .append_archive_record => |r| req.result = .{ .archive_record = try execAppendArchiveRecord(db, r) },
        .advance_export_cursor => |a| req.result = .{ .export_cursor = try execAdvanceCursor(db, a) },
        .history_build => |options| req.result = .{
            .history_build = try history.buildSummariesOnDb(db, storage.allocator, options, summaries),
        },
        .history_purge => |options| {
            const report = try history.purgeOnDb(db, options);
            if (report.raw_deleted != 0) summaries.clear();
            req.result = .{ .history_purge = report };
        },
        .checkpoint, .backup, .migrate, .inspect, .history_purge_delay => unreachable,
    }
}

fn recordCommit(storage: *Storage) void {
    const io_ = sqlite.io;
    const now = sqlite.nowUtcMs();
    storage.state.mutex.lockUncancelable(io_);
    storage.state.last_commit_seq += 1;
    storage.state.last_durable_commit_utc_ms = if (now == 0) 1 else now;
    storage.state.mutex.unlock(io_);
}

fn noteDurabilityFailures(storage: *Storage, count: u64) void {
    if (count == 0) return;
    const io_ = sqlite.io;
    storage.state.mutex.lockUncancelable(io_);
    storage.state.durability_failures += count;
    storage.state.mutex.unlock(io_);
}

fn completeReq(storage: *Storage, req: *Request) void {
    const io_ = sqlite.io;
    storage.state.mutex.lockUncancelable(io_);
    if (storage.state.pending_purge == req) storage.state.pending_purge = null;
    req.done.store(true, .release);
    if (storage.state.pending_ops > 0) storage.state.pending_ops -= 1;
    storage.state.done_cond.broadcast(io_);
    storage.state.mutex.unlock(io_);
}

fn completeBatch(storage: *Storage, batch: []*Request) void {
    const io_ = sqlite.io;
    storage.state.mutex.lockUncancelable(io_);
    for (batch) |req| {
        req.done.store(true, .release);
        if (storage.state.pending_ops > 0) storage.state.pending_ops -= 1;
    }
    storage.state.done_cond.broadcast(io_);
    storage.state.mutex.unlock(io_);
}

fn executeCheckpoint(storage: *Storage, mode: CheckpointMode) Error!CheckpointResult {
    const sql: [:0]const u8 = switch (mode) {
        .passive => "PRAGMA wal_checkpoint(PASSIVE);",
        .full => "PRAGMA wal_checkpoint(FULL);",
        .restart => "PRAGMA wal_checkpoint(RESTART);",
        .truncate => "PRAGMA wal_checkpoint(TRUNCATE);",
    };
    var stmt = try storage.writer_db.prepare(sql);
    defer stmt.finalize();
    var result = CheckpointResult{ .mode = mode };
    if (try stmt.step()) {
        result.busy = stmt.columnInt(0) != 0;
        const log = stmt.columnInt(1);
        const checked = stmt.columnInt(2);
        result.log_frames = if (log > 0) @intCast(@min(log, std.math.maxInt(u32))) else 0;
        result.checkpointed_frames = if (checked > 0) @intCast(@min(checked, std.math.maxInt(u32))) else 0;
    }
    const io_ = sqlite.io;
    const now = sqlite.nowUtcMs();
    storage.state.mutex.lockUncancelable(io_);
    storage.state.checkpoint_count += 1;
    storage.state.last_checkpoint_utc_ms = if (now == 0) 1 else now;
    storage.state.last_checkpoint_busy = result.busy;
    if (result.busy) storage.state.checkpoint_busy_count += 1;
    storage.state.last_checkpoint_log_frames = result.log_frames;
    storage.state.last_checkpointed_frames = result.checkpointed_frames;
    storage.state.mutex.unlock(io_);
    return result;
}

fn executeInspect(storage: *Storage) Error!InspectResult {
    var result = InspectResult{};
    const db = &storage.writer_db;
    const mode = try db.pragmaText("PRAGMA journal_mode;", result.journal_mode_buf[0..]);
    result.journal_mode_len = mode.len;
    result.foreign_keys = (try db.pragmaInt("PRAGMA foreign_keys;")) != 0;
    result.synchronous_full = (try db.pragmaInt("PRAGMA synchronous;")) == 2;
    result.query_only = (try db.pragmaInt("PRAGMA query_only;")) != 0;
    result.integrity_ok = try integrityCheckDb(db);
    return result;
}

fn executeBackup(storage: *Storage, req: BackupRequest) Error!void {
    if (req.destination.len == 0) return error.InvalidArgument;
    var buf: [4096]u8 = undefined;
    if (req.destination.len >= buf.len) return error.InvalidArgument;
    @memcpy(buf[0..req.destination.len], req.destination);
    buf[req.destination.len] = 0;
    const dest_z: [:0]const u8 = buf[0..req.destination.len :0];
    try storage.writer_db.backupTo(dest_z);
}

fn executeImmediate(storage: *Storage, req: *Request, summaries: *history.SummaryCache) void {
    switch (req.op) {
        .checkpoint => |mode| {
            const res = executeCheckpoint(storage, mode) catch |err| {
                req.failure = err;
                if (err == error.DurabilityFailure) noteDurabilityFailures(storage, 1);
                completeReq(storage, req);
                return;
            };
            req.result = .{ .checkpoint = res };
            completeReq(storage, req);
            return;
        },
        .backup => |b| {
            executeBackup(storage, b) catch |err| {
                req.failure = err;
                if (err == error.DurabilityFailure) noteDurabilityFailures(storage, 1);
                completeReq(storage, req);
                return;
            };
            completeReq(storage, req);
            return;
        },
        .migrate => |m| {
            if (storage.failure_mode.load(.acquire) != 0) {
                req.failure = error.DurabilityFailure;
                noteDurabilityFailures(storage, 1);
                completeReq(storage, req);
                return;
            }
            summaries.clear();
            const report = migrations.applyAll(&storage.writer_db, storage.path, m.list, m.utc_ms) catch |err| {
                req.failure = err;
                if (err == error.DurabilityFailure) noteDurabilityFailures(storage, 1);
                completeReq(storage, req);
                return;
            };
            if (report.applied > 0) recordCommit(storage);
            req.result = .{ .migrations = report };
            completeReq(storage, req);
            return;
        },
        .inspect => {
            const res = executeInspect(storage) catch |err| {
                req.failure = err;
                completeReq(storage, req);
                return;
            };
            req.result = .{ .inspect = res };
            completeReq(storage, req);
            return;
        },
        .history_purge_delay => |q| {
            const delay = history.purgeDelayOnDb(&storage.writer_db, q.now_ms, q.interval_ms) catch |err| {
                req.failure = err;
                completeReq(storage, req);
                return;
            };
            req.result = .{ .history_purge_delay = delay };
            completeReq(storage, req);
            return;
        },
        else => {},
    }

    if (storage.failure_mode.load(.acquire) != 0) {
        req.failure = error.DurabilityFailure;
        noteDurabilityFailures(storage, 1);
        completeReq(storage, req);
        return;
    }
    storage.writer_db.execCached("BEGIN IMMEDIATE;") catch |err| {
        req.failure = err;
        if (err == error.DurabilityFailure) noteDurabilityFailures(storage, 1);
        completeReq(storage, req);
        return;
    };
    executeOp(storage, req, summaries) catch |err| {
        if (req.op == .history_build) summaries.clear();
        storage.writer_db.exec("ROLLBACK;") catch {};
        req.failure = err;
        if (err == error.DurabilityFailure) noteDurabilityFailures(storage, 1);
        completeReq(storage, req);
        return;
    };
    storage.writer_db.execCached("COMMIT;") catch |err| {
        if (req.op == .history_build) summaries.clear();
        storage.writer_db.exec("ROLLBACK;") catch {};
        req.result = .ok;
        req.failure = err;
        if (err == error.DurabilityFailure) noteDurabilityFailures(storage, 1);
        completeReq(storage, req);
        return;
    };
    if (req.result != .projection_id or req.result.projection_id.changed) recordCommit(storage);
    completeReq(storage, req);
}

fn executeBatch(storage: *Storage, batch: []*Request, summaries: *history.SummaryCache) void {
    if (storage.failure_mode.load(.acquire) != 0) {
        var count: u64 = 0;
        for (batch) |req| {
            req.failure = error.DurabilityFailure;
            count += 1;
        }
        noteDurabilityFailures(storage, count);
        completeBatch(storage, batch);
        return;
    }
    storage.writer_db.execCached("BEGIN IMMEDIATE;") catch |err| {
        var count: u64 = 0;
        for (batch) |req| {
            req.failure = err;
            if (err == error.DurabilityFailure) count += 1;
        }
        noteDurabilityFailures(storage, count);
        completeBatch(storage, batch);
        return;
    };
    for (batch) |req| {
        storage.writer_db.execCached("SAVEPOINT batch_op;") catch |err| {
            req.failure = err;
            if (err == error.DurabilityFailure) noteDurabilityFailures(storage, 1);
            continue;
        };
        const outcome = executeOp(storage, req, summaries);
        if (outcome) |_| {
            storage.writer_db.execCached("RELEASE SAVEPOINT batch_op;") catch |err| {
                storage.writer_db.exec("ROLLBACK TO SAVEPOINT batch_op;") catch {};
                storage.writer_db.exec("RELEASE SAVEPOINT batch_op;") catch {};
                req.failure = err;
                if (err == error.DurabilityFailure) noteDurabilityFailures(storage, 1);
            };
        } else |err| {
            storage.writer_db.exec("ROLLBACK TO SAVEPOINT batch_op;") catch {};
            storage.writer_db.exec("RELEASE SAVEPOINT batch_op;") catch {};
            req.failure = err;
            if (err == error.DurabilityFailure) noteDurabilityFailures(storage, 1);
        }
    }
    var any_success = false;
    for (batch) |req| {
        if (req.failure == null) any_success = true;
    }
    storage.writer_db.execCached("COMMIT;") catch |err| {
        storage.writer_db.exec("ROLLBACK;") catch {};
        var count: u64 = 0;
        for (batch) |req| {
            if (req.failure == null) {
                req.failure = err;
                if (err == error.DurabilityFailure) count += 1;
            }
        }
        if (err == error.DurabilityFailure) noteDurabilityFailures(storage, count);
        completeBatch(storage, batch);
        return;
    };
    if (any_success) recordCommit(storage);
    completeBatch(storage, batch);
}

fn batchClassOf(op: Op) ?Batch {
    return switch (op) {
        .observe => |o| o.batch,
        .event => .transition,
        .append_archive_record => |a| a.batch,
        else => null,
    };
}

fn batchDeadline(storage: *const Storage, req: *const Request, class: Batch) u64 {
    const window = if (class == .transition) storage.config.transition_batch_ms else storage.config.telemetry_batch_ms;
    return req.enqueued_mono_ms +| window;
}

fn writerEntry(storage: *Storage) void {
    writerLoop(storage);
    writerFinalize(storage);
}

fn writerLoop(storage: *Storage) void {
    const io_ = sqlite.io;
    const state = &storage.state;
    var summaries = history.SummaryCache{};
    while (true) {
        var first: ?*Request = null;
        state.mutex.lockUncancelable(io_);
        while (true) {
            if (state.queue_count > 0) {
                first = state.queue[state.queue_head];
                state.queue_head = (state.queue_head + 1) % state.queue.len;
                state.queue_count -= 1;
                break;
            }
            if (state.pending_purge) |purge| {
                first = purge;
                break;
            }
            if (state.closing) {
                state.mutex.unlock(io_);
                return;
            }
            if (storage.config.checkpoint_interval_ms > 0) {
                const now = sqlite.nowMonoMs();
                if (now >= storage.checkpoint_next_mono_ms) {
                    state.mutex.unlock(io_);
                    _ = executeCheckpoint(storage, .passive) catch {};
                    storage.checkpoint_next_mono_ms = sqlite.nowMonoMs() + storage.config.checkpoint_interval_ms;
                    state.mutex.lockUncancelable(io_);
                    continue;
                }
                const wait_ms = storage.checkpoint_next_mono_ms - now;
                const timeout = Io.Timeout{ .duration = .{
                    .raw = Io.Duration.fromMilliseconds(@intCast(@min(wait_ms, std.math.maxInt(i64)))),
                    .clock = .awake,
                } };
                _ = state.work_cond.waitTimeout(io_, &state.mutex, timeout) catch {};
            } else {
                state.work_cond.waitUncancelable(io_, &state.mutex);
            }
        }
        const first_req = first.?;
        state.active_enqueued_mono_ms = first_req.enqueued_mono_ms;
        const cls = batchClassOf(first_req.op);
        if (cls == null) {
            state.mutex.unlock(io_);
            executeImmediate(storage, first_req, &summaries);
            state.mutex.lockUncancelable(io_);
            state.active_enqueued_mono_ms = 0;
            state.mutex.unlock(io_);
            continue;
        }
        state.mutex.unlock(io_);

        var batch_len: usize = 1;
        storage.batch_buf[0] = first_req;
        // A transition shortens a telemetry batch rather than forcing a
        // separate commit for every alternation of sensor and edge reports.
        var deadline = batchDeadline(storage, first_req, cls.?);
        while (batch_len < storage.batch_buf.len) {
            var stop = false;
            state.mutex.lockUncancelable(io_);
            while (state.queue_count > 0 and batch_len < storage.batch_buf.len) {
                const front = state.queue[state.queue_head];
                const front_class = batchClassOf(front.op) orelse {
                    stop = true;
                    break;
                };
                deadline = @min(deadline, batchDeadline(storage, front, front_class));
                state.queue_head = (state.queue_head + 1) % state.queue.len;
                state.queue_count -= 1;
                storage.batch_buf[batch_len] = front;
                batch_len += 1;
            }
            const flush_now = state.shouldFlush();
            state.mutex.unlock(io_);
            if (stop) break;
            if (batch_len >= storage.batch_buf.len) break;
            if (flush_now) break;
            const now = sqlite.nowMonoMs();
            if (now >= deadline) break;
            const remaining = deadline - now;
            state.mutex.lockUncancelable(io_);
            if (state.queue_count == 0 and !state.shouldFlush()) {
                const timeout = Io.Timeout{ .duration = .{
                    .raw = Io.Duration.fromMilliseconds(@intCast(@min(remaining, std.math.maxInt(i64)))),
                    .clock = .awake,
                } };
                _ = state.work_cond.waitTimeout(io_, &state.mutex, timeout) catch {};
            }
            state.mutex.unlock(io_);
        }
        executeBatch(storage, storage.batch_buf[0..batch_len], &summaries);
        state.mutex.lockUncancelable(io_);
        state.active_enqueued_mono_ms = 0;
        state.mutex.unlock(io_);
    }
}

fn writerFinalize(storage: *Storage) void {
    const io_ = sqlite.io;
    const state = &storage.state;
    state.mutex.lockUncancelable(io_);
    while (!state.readers_closed) {
        state.done_cond.waitUncancelable(io_, &state.mutex);
    }
    state.mutex.unlock(io_);
    // Clean shutdown always checkpoints and truncates the WAL after readers close.
    _ = executeCheckpoint(storage, .truncate) catch {};
    storage.writer_db.close();
    state.mutex.lockUncancelable(io_);
    state.writer_exited = true;
    state.done_cond.broadcast(io_);
    state.mutex.unlock(io_);
}

fn makeId(seed: u8) PublicId {
    var bytes: [16]u8 = undefined;
    for (&bytes, 0..) |*slot, idx| {
        slot.* = seed +% @as(u8, @intCast(idx));
    }
    return .{ .bytes = bytes };
}

fn tmpPathZ(allocator: std.mem.Allocator, tmp: *std.testing.TmpDir, name: []const u8) ![:0]u8 {
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = tmp.dir.realPath(std.testing.io, &buf) catch return error.TestUnexpectedResult;
    const joined = try std.fs.path.join(allocator, &.{ buf[0..n], name });
    defer allocator.free(joined);
    return try allocator.dupeSentinel(u8, joined, 0);
}

fn testConfig(path: []const u8) Config {
    return .{
        .path = path,
        .transition_batch_ms = 2,
        .telemetry_batch_ms = 5,
        .checkpoint_interval_ms = 0,
        .max_queue = 256,
        .max_readers = 4,
    };
}

const SeedIds = struct {
    area_id: PublicId,
    instance_id: PublicId,
    device_id: PublicId,
    capability_id: PublicId,
};

fn seedBase(storage: *Storage, seed: u8) !SeedIds {
    const ids = SeedIds{
        .area_id = makeId(seed),
        .instance_id = makeId(seed +% 1),
        .device_id = makeId(seed +% 2),
        .capability_id = makeId(seed +% 3),
    };
    try storage.putArea(.{
        .id = ids.area_id,
        .name = "Living room",
        .updated_utc_ms = 10,
    });
    try storage.putInstance(.{
        .id = ids.instance_id,
        .integration = "hue",
        .external_id = "bridge-1",
        .config_version = 7,
        .config_json = "{\"host\":\"10.0.0.5\"}",
        .secret_ref = "secret:bridge-cred",
        .alias = "Hall bridge",
        .updated_utc_ms = 20,
    });
    try storage.putDevice(.{
        .id = ids.device_id,
        .instance_id = ids.instance_id,
        .external_device_id = "bulb-1",
        .alias = "Lamp",
        .area_id = ids.area_id,
        .reachability = .reachable,
        .updated_utc_ms = 30,
    });
    try storage.putCapability(.{
        .id = ids.capability_id,
        .device_id = ids.device_id,
        .endpoint = "main",
        .kind = .power,
        .descriptor_json = "{\"kind\":\"power\"}",
        .alias = "Main power",
        .updated_utc_ms = 40,
    });
    return ids;
}

fn addCapability(storage: *Storage, device_id: PublicId, id_seed: u8, endpoint: []const u8, kind: Kind) !PublicId {
    const id = makeId(id_seed);
    try storage.putCapability(.{
        .id = id,
        .device_id = device_id,
        .endpoint = endpoint,
        .kind = kind,
        .descriptor_json = "{\"kind\":\"test\"}",
        .updated_utc_ms = 50,
    });
    return id;
}

fn writeTestFile(path: []const u8, data: []const u8) !void {
    var file = try std.Io.Dir.createFileAbsolute(std.testing.io, path, .{});
    defer file.close(std.testing.io);
    try file.writeStreamingAll(std.testing.io, data);
}

const ProducerArgs = struct {
    storage: *Storage,
    ids: []i64,
    failed: *std.atomic.Value(bool),
    prefix: []const u8,
    count: usize,
};

fn producerMain(args: ProducerArgs) void {
    var kind_buf: [64]u8 = undefined;
    for (0..args.count) |i| {
        const kind = std.fmt.bufPrint(&kind_buf, "{s}-{d}", .{ args.prefix, i }) catch {
            args.failed.store(true, .release);
            return;
        };
        var req = Request{ .op = .{ .event = .{
            .utc_ms = 10_000 + @as(u64, @intCast(i)),
            .kind = kind,
        } } };
        const result = args.storage.submitWait(&req) catch {
            args.failed.store(true, .release);
            return;
        };
        switch (result) {
            .event => |id| args.ids[i] = id,
            else => {
                args.failed.store(true, .release);
                return;
            },
        }
    }
}

test "diagnostic connections cannot create, migrate, write or checkpoint a live database" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "diagnostics.db");
    defer allocator.free(path);
    const config = testConfig(path);
    try std.testing.expectError(error.DurabilityFailure, Storage.openReadOnly(allocator, config));
    try std.testing.expect(!sqlite.pathExists(path));
    var db = try sqlite.Db.open(path, sqlite.SQLITE_OPEN_READWRITE | sqlite.SQLITE_OPEN_CREATE, 100);
    defer db.close();
    try db.exec("PRAGMA journal_mode=WAL; CREATE TABLE diagnostic(value INTEGER); INSERT INTO diagnostic VALUES (41);");
    const wal_path = try std.fmt.allocPrint(allocator, "{s}-wal", .{path});
    defer allocator.free(wal_path);
    const wal_size = sqlite.fileSize(wal_path).?;
    try std.testing.expect(wal_size > 0);
    {
        const reader = try Storage.openReadOnly(allocator, config);
        defer reader.deinit();
        try std.testing.expectError(error.ReadOnly, reader.checkpoint(.truncate));
        try std.testing.expectError(error.ReadOnly, reader.appendEvent(.{ .utc_ms = 1, .kind = "forbidden" }));
        var purge = Request{ .op = .{ .history_purge = .{ .now_ms = 1, .batch_size = 1 } } };
        try std.testing.expectError(error.ReadOnly, reader.submitHistoryPurge(&purge));
        var tx = try reader.beginRead();
        defer tx.deinit();
        try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt("PRAGMA query_only;"));
        try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt("PRAGMA foreign_keys;"));
        try std.testing.expectEqual(@as(i64, 41), try tx.queryScalarInt("SELECT value FROM diagnostic;"));
        const handle = try tx.database();
        try handle.exec("PRAGMA query_only=OFF;");
        try std.testing.expectError(error.DurabilityFailure, handle.exec("DELETE FROM diagnostic;"));
        for (0..2) |_| {
            var denied = try handle.prepareCached("DELETE FROM diagnostic;");
            defer denied.finalize();
            try std.testing.expectError(error.DurabilityFailure, denied.step());
        }
    }
    try std.testing.expectEqual(wal_size, sqlite.fileSize(wal_path).?);
    try std.testing.expectEqual(@as(i64, 1), try db.pragmaInt("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"));
    try db.exec("UPDATE diagnostic SET value=value+1;");
    try std.testing.expectEqual(@as(i64, 42), try db.pragmaInt("SELECT value FROM diagnostic;"));
}

test "open sets WAL foreign_keys synchronous FULL and exposes stats" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "pragmas.db");
    defer allocator.free(path);
    const config = testConfig(path);
    const storage = try Storage.open(allocator, config);
    defer storage.deinit();

    const insp = try storage.inspect();
    try std.testing.expectEqualStrings("wal", insp.journalMode());
    try std.testing.expect(insp.foreign_keys);
    try std.testing.expect(insp.synchronous_full);
    try std.testing.expect(insp.integrity_ok);
    try std.testing.expectEqualStrings("3.55.0", sqlite.version());

    {
        var tx = try storage.beginRead();
        defer tx.deinit();
        try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt("PRAGMA foreign_keys;"));
        try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt("PRAGMA query_only;"));
        var mode_buf: [16]u8 = undefined;
        const mode = try tx.queryScalarText("PRAGMA journal_mode;", &mode_buf);
        try std.testing.expectEqualStrings("wal", mode);
        var ver_buf: [32]u8 = undefined;
        const ver = try tx.queryScalarText("SELECT sqlite_version();", &ver_buf);
        try std.testing.expectEqualStrings("3.55.0", ver);
        try std.testing.expectEqual(@as(i64, 21), try tx.queryScalarInt(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('areas','instances','devices','capabilities','latest','samples','events','commands','rules','timers','overrides','grants_config','ignored','archive_jobs','archive_records','archive_cursors','schema_migrations','history_summaries','history_dirty','history_counters','projection_identity');",
        ));
        try std.testing.expectEqual(@as(i64, migrations.builtin_migrations.len), try tx.queryScalarInt(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;",
        ));
        // Active grants are never persisted.
        try std.testing.expectEqual(@as(i64, 0), try tx.queryScalarInt(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('active_grants','grants');",
        ));
    }

    // Foreign keys are enforced on the writer connection too.
    try std.testing.expectError(error.ForeignKeyConstraint, storage.putDevice(.{
        .id = makeId(0xE0),
        .instance_id = makeId(0xE1),
        .external_device_id = "orphan",
        .updated_utc_ms = 1,
    }));
    try storage.putInstance(.{
        .id = makeId(0x21),
        .integration = "hue",
        .external_id = "unique-bridge",
        .updated_utc_ms = 1,
    });
    try std.testing.expectError(error.UniqueConstraint, storage.putInstance(.{
        .id = makeId(0x22),
        .integration = "hue",
        .external_id = "unique-bridge",
        .updated_utc_ms = 2,
    }));
    const dev_id = makeId(0x23);
    try storage.putDevice(.{
        .id = dev_id,
        .instance_id = makeId(0x21),
        .external_device_id = "unique-device",
        .updated_utc_ms = 3,
    });
    try storage.putCapability(.{
        .id = makeId(0x24),
        .device_id = dev_id,
        .endpoint = "main",
        .kind = .power,
        .descriptor_json = "{}",
        .updated_utc_ms = 4,
    });
    try std.testing.expectError(error.UniqueConstraint, storage.putCapability(.{
        .id = makeId(0x25),
        .device_id = dev_id,
        .endpoint = "main",
        .kind = .power,
        .descriptor_json = "{}",
        .updated_utc_ms = 5,
    }));

    const cp = try storage.checkpoint(.truncate);
    try std.testing.expectEqual(CheckpointMode.truncate, cp.mode);
    try std.testing.expect(!cp.busy);
    const st = storage.stats();
    try std.testing.expectEqual(@as(usize, 0), st.queue_depth);
    try std.testing.expectEqual(config.max_queue, st.queue_capacity);
    try std.testing.expectEqual(@as(usize, 0), st.pending_ops);
    try std.testing.expectEqual(@as(u64, 0), st.dropped_requests);
    try std.testing.expectEqual(@as(u64, 0), st.dropped_readers);
    try std.testing.expectEqual(@as(u64, 0), st.durability_failures);
    try std.testing.expect(st.last_commit_seq >= 1);
    try std.testing.expect(st.last_durable_commit_utc_ms > 0);
    try std.testing.expect(st.free_space_bytes != null);
    try std.testing.expect(st.free_space_bytes.? > 0);
    try std.testing.expect(st.db_size_bytes > 0);
    try std.testing.expectEqual(@as(u64, 1), st.checkpoint_count);
    try std.testing.expect(st.last_checkpoint_utc_ms > 0);
    try std.testing.expectEqual(@as(u64, 0), st.wal_size_bytes);
    try std.testing.expectEqual(config.max_readers, st.reader_max);
    try std.testing.expectEqual(@as(usize, 0), st.reader_active);
    try std.testing.expect(st.integrity_ok);
}

test "projection identity survives restart but never returns to an old policy identity" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(testing.allocator, &tmp, "projection.db");
    defer testing.allocator.free(path);
    const policy: [32]u8 = @splat(1);
    const original = blk: {
        const storage = try Storage.open(testing.allocator, testConfig(path));
        defer storage.deinit();
        break :blk try storage.projectionId(policy, false);
    };

    const storage = try Storage.open(testing.allocator, testConfig(path));
    defer storage.deinit();
    const before = storage.stats().last_commit_seq;
    try testing.expectEqual(original, try storage.projectionId(policy, false));
    try testing.expectEqual(before, storage.stats().last_commit_seq);

    const changed = try storage.projectionId(@splat(2), false);
    try testing.expect(!std.mem.eql(u8, &original, &changed));
    const restored = try storage.projectionId(policy, false);
    try testing.expect(!std.mem.eql(u8, &original, &restored));
    try testing.expect(!std.mem.eql(u8, &changed, &restored));
    const rotated = try storage.projectionId(policy, true);
    try testing.expect(!std.mem.eql(u8, &restored, &rotated));
    try testing.expectEqual(rotated, try storage.projectionId(policy, false));
}

test "projection rotation cannot publish an identity on failed commit" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(testing.allocator, &tmp, "projection-rollback.db");
    defer testing.allocator.free(path);
    const storage = try Storage.open(testing.allocator, testConfig(path));
    defer storage.deinit();
    const policy: [32]u8 = @splat(1);
    const original = try storage.projectionId(policy, false);

    // Let RETURNING produce a new ID, then fail only when SQLite checks COMMIT.
    _ = try storage.applyMigrations(&.{.{
        .version = migrations.builtin_migrations[migrations.builtin_migrations.len - 1].version + 1,
        .name = "reject_projection_commit",
        .sql =
        \\CREATE TABLE invalid_reference (
        \\  id INTEGER REFERENCES projection_identity(id) DEFERRABLE INITIALLY DEFERRED
        \\);
        \\CREATE TRIGGER reject_rotation AFTER UPDATE ON projection_identity BEGIN
        \\  INSERT INTO invalid_reference VALUES (2);
        \\END;
        ,
    }}, 1_000);
    try testing.expectError(error.ForeignKeyConstraint, storage.projectionId(@splat(2), false));
    try testing.expectEqual(original, try storage.projectionId(policy, false));
}

test "storage open upgrades an existing version 1 database" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "v1-upgrade.db");
    defer allocator.free(path);

    var legacy = try sqlite.Db.open(
        path,
        sqlite.SQLITE_OPEN_READWRITE | sqlite.SQLITE_OPEN_CREATE,
        5_000,
    );
    _ = try migrations.applyAll(&legacy, path, migrations.builtin_migrations[0..1], 1_000);
    try legacy.exec("INSERT INTO areas (id, name) VALUES (zeroblob(16), 'Existing room');");
    legacy.close();

    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();
    var tx = try storage.beginRead();
    defer tx.deinit();
    try std.testing.expectEqual(@as(i64, migrations.builtin_migrations.len), try tx.queryScalarInt(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;",
    ));
    try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt(
        "SELECT count(*) FROM areas WHERE name = 'Existing room';",
    ));
    try std.testing.expectEqual(@as(i64, 3), try tx.queryScalarInt(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('history_summaries','history_dirty','history_counters');",
    ));
    const stats = try tx.historyStats();
    try std.testing.expectEqual(@as(u64, 0), stats.purge_runs);
    try std.testing.expectEqual(@as(u64, 0), stats.raw_rows);
}

test "storage migration runner rolls back and preserves previous schema" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "storage-migrations.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();
    const current_version = migrations.builtin_migrations[migrations.builtin_migrations.len - 1].version;

    const broken = [_]migrations.Migration{
        .{
            .version = current_version + 1,
            .name = "broken",
            .sql = "CREATE TABLE storage_extra (id INTEGER); INSERT INTO missing_table VALUES (1);",
        },
    };
    try std.testing.expectError(error.SqliteError, storage.applyMigrations(&broken, 2_000));
    {
        var tx = try storage.beginRead();
        defer tx.deinit();
        try std.testing.expectEqual(@as(i64, 0), try tx.queryScalarInt(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='storage_extra';",
        ));
        try std.testing.expectEqual(@as(i64, current_version), try tx.queryScalarInt(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;",
        ));
    }
    const good = [_]migrations.Migration{
        .{
            .version = current_version + 1,
            .name = "good",
            .sql = "CREATE TABLE storage_extra (id INTEGER PRIMARY KEY);",
        },
    };
    const report = try storage.applyMigrations(&good, 3_000);
    try std.testing.expectEqual(@as(u32, 1), report.applied);
    try std.testing.expectEqual(current_version + 1, report.current_version);
    {
        var tx = try storage.beginRead();
        defer tx.deinit();
        try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='storage_extra';",
        ));
        try std.testing.expectEqual(@as(i64, current_version + 1), try tx.queryScalarInt(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;",
        ));
    }
}

test "restart recovery loads last state as restored" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "restart.db");
    defer allocator.free(path);
    const config = testConfig(path);
    const command_id: [16]u8 = makeId(0x77).bytes;
    var fingerprint: [32]u8 = @splat(0);
    fingerprint[0] = 0xAB;
    fingerprint[31] = 0xCD;

    {
        const storage = try Storage.open(allocator, config);
        defer storage.deinit();
        const ids = try seedBase(storage, 0x10);
        const intent_result = try storage.commitCommandIntent(.{
            .principal = "local-owner",
            .command_id = command_id,
            .fingerprint = fingerprint,
            .capability_id = ids.capability_id,
            .created_utc_ms = 1_000,
            .desired = .{ .boolean = true },
        });
        try std.testing.expect(intent_result.inserted);
        const obs = try storage.observe(.{
            .capability_id = ids.capability_id,
            .value = .{ .integer = 215 },
            .quality = .confirmed,
            .source = .driver,
            .observed_utc_ms = 2_000,
            .receipt_mono_ms = 42,
            .revision = 4,
            .observation_seq = 7,
        });
        try std.testing.expect(obs.latest_updated);
        try storage.putRule(.{
            .id = "hall-evening",
            .version = 3,
            .definition_json = "{\"v\":1,\"id\":\"hall-evening\"}",
            .owner = "local-owner",
            .updated_utc_ms = 3_000,
        });
        try storage.putTimer(.{
            .id = "timer-1",
            .owner = "local-owner",
            .rule_id = "hall-evening",
            .due_utc_ms = 9_000,
            .restart_behavior = .skip_missed,
            .target_revision = 11,
            .updated_utc_ms = 3_100,
        });
        try storage.putOverride(.{
            .id = "override-1",
            .capability_id = ids.capability_id,
            .owner = "local-owner",
            .version = 2,
            .target_revision = 12,
            .definition_json = "{\"value\":false}",
            .updated_utc_ms = 3_200,
        });
        try storage.putGrantConfig(.{
            .id = "remote-key-1",
            .public_key = "cose-key-bytes",
            .local_scope_json = "{\"targets\":[\"main\"]}",
            .revision = 1,
            .created_utc_ms = 100,
            .updated_utc_ms = 200,
        });
        try storage.putIgnored(.{
            .integration = "ble",
            .external_identity = "aa:bb:cc:dd:ee:ff",
            .ignored_utc_ms = 400,
        });
        try storage.putArchiveJob(.{
            .id = "job-1",
            .stream = "events",
            .day_utc = "2026-12-21",
            .part = 1,
            .range_start_seq = 1,
            .range_end_seq = 2,
            .byte_length = 10,
            .row_count = 1,
            .sha256_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            .status = .verified,
            .spool_path = "/spool/part-0001",
            .receipt_json = "{\"ok\":true}",
            .created_utc_ms = 1,
            .updated_utc_ms = 2,
        });
        storage.close();
    }

    {
        const storage = try Storage.open(allocator, config);
        defer storage.deinit();
        try std.testing.expect(try storage.integrityCheck());
        var snapshot = try storage.loadState(allocator);
        defer snapshot.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), snapshot.areas.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.instances.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.devices.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.capabilities.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.states.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.rules.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.timers.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.overrides.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.grants_config.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.ignored.len);
        try std.testing.expectEqual(@as(usize, 1), snapshot.archive_jobs.len);

        try std.testing.expectEqualStrings("Living room", snapshot.areas[0].name);
        try std.testing.expectEqualStrings("hue", snapshot.instances[0].integration);
        try std.testing.expectEqualStrings("bridge-1", snapshot.instances[0].external_id);
        try std.testing.expectEqual(@as(u16, 7), snapshot.instances[0].config_version);
        try std.testing.expectEqualStrings("secret:bridge-cred", snapshot.instances[0].secret_ref.?);
        try std.testing.expectEqualStrings("bulb-1", snapshot.devices[0].external_device_id);
        try std.testing.expectEqualStrings("main", snapshot.capabilities[0].endpoint);
        try std.testing.expectEqual(Kind.power, snapshot.capabilities[0].kind);

        const state = snapshot.states[0];
        try std.testing.expect(state.reported != null);
        switch (state.reported.?) {
            .integer => |v| try std.testing.expectEqual(@as(i64, 215), v),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(Quality.restored, state.quality);
        try std.testing.expectEqual(Source.restored, state.source);
        try std.testing.expect(state.desired != null);
        switch (state.desired.?) {
            .boolean => |v| try std.testing.expect(v),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(u64, 7), state.observation_seq);
        try std.testing.expectEqual(@as(u64, 4), state.revision);
        try std.testing.expectEqual(@as(u64, 42), state.receipt_mono_ms);
        try std.testing.expect(state.pending_command_id != null);
        try std.testing.expect(std.mem.eql(u8, &state.pending_command_id.?, &command_id));

        try std.testing.expectEqualStrings("hall-evening", snapshot.rules[0].id);
        try std.testing.expectEqual(RestartBehavior.skip_missed, snapshot.timers[0].restart_behavior);
        try std.testing.expectEqual(@as(u64, 9_000), snapshot.timers[0].due_utc_ms);
        try std.testing.expectEqual(@as(u64, 12), snapshot.overrides[0].target_revision);
        try std.testing.expectEqualStrings("remote-key-1", snapshot.grants_config[0].id);
        try std.testing.expectEqualStrings("aa:bb:cc:dd:ee:ff", snapshot.ignored[0].external_identity);
        try std.testing.expectEqual(ArchiveStatus.verified, snapshot.archive_jobs[0].status);
        try std.testing.expectEqualStrings("{\"ok\":true}", snapshot.archive_jobs[0].receipt_json.?);
    }
}

test "command dedup conflict and identical retry persist across restart" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "dedup.db");
    defer allocator.free(path);
    const config = testConfig(path);
    const command_id: [16]u8 = makeId(0x41).bytes;
    var fingerprint: [32]u8 = @splat(0);
    fingerprint[0] = 1;
    fingerprint[1] = 2;
    var other_fingerprint = fingerprint;
    other_fingerprint[0] = 9;

    {
        const storage = try Storage.open(allocator, config);
        defer storage.deinit();
        const ids = try seedBase(storage, 0x30);
        // Trigger evidence that fails to insert rolls back the intent itself.
        try std.testing.expectError(error.ForeignKeyConstraint, storage.commitCommandIntent(.{
            .principal = "owner",
            .command_id = command_id,
            .fingerprint = fingerprint,
            .capability_id = ids.capability_id,
            .created_utc_ms = 50,
            .desired = .{ .boolean = true },
            .audit_event = .{
                .utc_ms = 50,
                .kind = "trigger.evidence",
                .cause_event_id = 999,
            },
        }));
        const first = try storage.commitCommandIntent(.{
            .principal = "owner",
            .command_id = command_id,
            .fingerprint = fingerprint,
            .capability_id = ids.capability_id,
            .created_utc_ms = 100,
            .desired = .{ .boolean = true },
            .audit_event = .{
                .utc_ms = 100,
                .kind = "trigger.evidence",
                .correlation_id = "cause-1",
            },
        });
        try std.testing.expect(first.inserted);
        try std.testing.expectEqual(CommandStatus.accepted, first.status);
        try std.testing.expect(first.audit_event_id != null);
        const dispatch_id = try storage.appendEvent(.{
            .utc_ms = 120,
            .kind = "dispatch",
            .capability_id = ids.capability_id,
            .cause_event_id = first.audit_event_id,
            .correlation_id = "cause-1",
            .request_id = "req-1",
        });
        try std.testing.expectEqual(@as(i64, 2), dispatch_id);

        const retry = try storage.commitCommandIntent(.{
            .principal = "owner",
            .command_id = command_id,
            .fingerprint = fingerprint,
            .capability_id = ids.capability_id,
            .created_utc_ms = 200,
            .desired = .{ .boolean = true },
        });
        try std.testing.expect(!retry.inserted);
        try std.testing.expectEqual(CommandStatus.accepted, retry.status);

        try std.testing.expectError(error.CommandConflict, storage.commitCommandIntent(.{
            .principal = "owner",
            .command_id = command_id,
            .fingerprint = other_fingerprint,
            .capability_id = ids.capability_id,
            .created_utc_ms = 300,
            .desired = .{ .boolean = false },
        }));

        {
            var tx = try storage.beginRead();
            defer tx.deinit();
            try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt(
                "SELECT count(*) FROM events WHERE id = 2 AND cause_event_id = 1 AND correlation_id = 'cause-1' AND request_id = 'req-1';",
            ));
            try std.testing.expectEqual(@as(i64, 2), try tx.queryScalarInt("SELECT count(*) FROM events;"));
        }
        const latest = (try storage.loadLatest(allocator, ids.capability_id)).?;
        defer freeLoadedState(allocator, latest);
        try std.testing.expect(latest.reported == null);
        try std.testing.expect(latest.desired != null);
        switch (latest.desired.?) {
            .boolean => |v| try std.testing.expect(v),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(latest.pending_command_id != null);
        try std.testing.expect(std.mem.eql(u8, &latest.pending_command_id.?, &command_id));
    }

    {
        const storage = try Storage.open(allocator, config);
        defer storage.deinit();
        const ids = makeId(0x30 +% 3);
        _ = ids;
        const retry = try storage.commitCommandIntent(.{
            .principal = "owner",
            .command_id = command_id,
            .fingerprint = fingerprint,
            .capability_id = makeId(0x30 +% 3),
            .created_utc_ms = 500,
            .desired = .{ .boolean = true },
        });
        try std.testing.expect(!retry.inserted);
        try std.testing.expectEqual(CommandStatus.accepted, retry.status);
        try std.testing.expectError(error.CommandConflict, storage.commitCommandIntent(.{
            .principal = "owner",
            .command_id = command_id,
            .fingerprint = other_fingerprint,
            .capability_id = makeId(0x30 +% 3),
            .created_utc_ms = 600,
            .desired = .{ .boolean = false },
        }));
    }
}

test "latest and samples commit atomically guarded by observation order" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "latest-samples.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();
    const ids = try seedBase(storage, 0x50);

    const first = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = false },
        .observed_utc_ms = 2_000,
        .observation_seq = 10,
    });
    try std.testing.expect(first.latest_updated);

    const stale = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = true },
        .observed_utc_ms = 3_000,
        .observation_seq = 5,
    });
    try std.testing.expect(!stale.latest_updated);

    const newer_same_ms = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = true },
        .observed_utc_ms = 2_000,
        .observation_seq = 12,
    });
    try std.testing.expect(newer_same_ms.latest_updated);

    const latest = (try storage.loadLatest(allocator, ids.capability_id)).?;
    defer freeLoadedState(allocator, latest);
    try std.testing.expectEqual(@as(u64, 12), latest.observation_seq);
    try std.testing.expectEqual(@as(u64, 2_000), latest.observed_utc_ms);
    switch (latest.reported.?) {
        .boolean => |v| try std.testing.expect(v),
        else => return error.TestUnexpectedResult,
    }

    const samples = try storage.loadSamples(allocator, ids.capability_id);
    defer Storage.freeSamples(allocator, samples);
    try std.testing.expectEqual(@as(usize, 3), samples.len);
    // Ordered by UTC time with sequence as the tie-breaker.
    try std.testing.expectEqual(@as(u64, 2_000), samples[0].observed_utc_ms);
    try std.testing.expectEqual(@as(u64, 10), samples[0].sequence);
    switch (samples[0].value) {
        .boolean => |v| try std.testing.expect(!v),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(u64, 2_000), samples[1].observed_utc_ms);
    try std.testing.expectEqual(@as(u64, 12), samples[1].sequence);
    switch (samples[1].value) {
        .boolean => |v| try std.testing.expect(v),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(u64, 3_000), samples[2].observed_utc_ms);
    try std.testing.expectEqual(@as(u64, 5), samples[2].sequence);
    try std.testing.expectEqual(Quality.confirmed, samples[0].quality);
    try std.testing.expectEqual(Source.driver, samples[0].source);

    // Default sequence (0) still advances by UTC observation time.
    const cap_default = try addCapability(storage, ids.device_id, 0x5F, "ep-default", .power);
    _ = try storage.observe(.{
        .capability_id = cap_default,
        .value = .{ .integer = 1 },
        .observed_utc_ms = 5_000,
    });
    _ = try storage.observe(.{
        .capability_id = cap_default,
        .value = .{ .integer = 2 },
        .observed_utc_ms = 6_000,
    });
    const default_latest = (try storage.loadLatest(allocator, cap_default)).?;
    defer freeLoadedState(allocator, default_latest);
    try std.testing.expectEqual(@as(u64, 6_000), default_latest.observed_utc_ms);
    switch (default_latest.reported.?) {
        .integer => |v| try std.testing.expectEqual(@as(i64, 2), v),
        else => return error.TestUnexpectedResult,
    }
}

test "batched commit windows group transitions and telemetry in order" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "batching.db");
    defer allocator.free(path);
    var config = testConfig(path);
    config.transition_batch_ms = 50;
    config.telemetry_batch_ms = 100;
    const storage = try Storage.open(allocator, config);
    defer storage.deinit();

    var req1 = Request{ .op = .{ .event = .{ .utc_ms = 1_000, .kind = "e1" } } };
    var req2 = Request{ .op = .{ .event = .{ .utc_ms = 1_001, .kind = "e2" } } };
    try storage.submit(&req1);
    try storage.submit(&req2);
    const res1 = try storage.wait(&req1);
    const res2 = try storage.wait(&req2);
    try std.testing.expectEqual(@as(i64, 1), res1.event);
    try std.testing.expectEqual(@as(i64, 2), res2.event);
    // Both transitions coalesced into one transaction.
    try std.testing.expectEqual(@as(u64, 1), storage.stats().last_commit_seq);

    const transition_start = sqlite.nowMonoMs();
    const e3 = try storage.appendEvent(.{ .utc_ms = 1_002, .kind = "e3" });
    const transition_elapsed = sqlite.nowMonoMs() - transition_start;
    try std.testing.expectEqual(@as(i64, 3), e3);
    try std.testing.expect(transition_elapsed >= 40);
    try std.testing.expect(transition_elapsed < 3_000);

    const telemetry_start = sqlite.nowMonoMs();
    const a1 = try storage.appendArchiveRecord(.{
        .stream = "events",
        .kind = "sample",
        .utc_ms = 2_000,
        .payload_json = "{\"v\":1}",
        .batch = .telemetry,
    });
    const telemetry_elapsed = sqlite.nowMonoMs() - telemetry_start;
    try std.testing.expectEqual(@as(i64, 1), a1);
    try std.testing.expect(telemetry_elapsed >= 80);
    try std.testing.expect(telemetry_elapsed < 3_000);

    const before_batch = storage.stats().last_commit_seq;
    var tra1 = Request{ .op = .{ .append_archive_record = .{
        .stream = "events",
        .kind = "sample",
        .utc_ms = 2_001,
        .payload_json = "{\"v\":2}",
        .batch = .telemetry,
    } } };
    var tra2 = Request{ .op = .{ .append_archive_record = .{
        .stream = "events",
        .kind = "sample",
        .utc_ms = 2_002,
        .payload_json = "{\"v\":3}",
        .batch = .telemetry,
    } } };
    try storage.submit(&tra1);
    try storage.submit(&tra2);
    const r1 = try storage.wait(&tra1);
    const r2 = try storage.wait(&tra2);
    try std.testing.expectEqual(@as(i64, 2), r1.archive_record);
    try std.testing.expectEqual(@as(i64, 3), r2.archive_record);
    // Both telemetry rows share one commit transaction, assigned commit-order keys.
    try std.testing.expectEqual(before_batch + 1, storage.stats().last_commit_seq);

    {
        var tx = try storage.beginRead();
        defer tx.deinit();
        var buf: [16]u8 = undefined;
        try std.testing.expectEqualStrings("e1", try tx.queryScalarText("SELECT kind FROM events WHERE id = 1;", &buf));
        try std.testing.expectEqualStrings("e2", try tx.queryScalarText("SELECT kind FROM events WHERE id = 2;", &buf));
        try std.testing.expectEqualStrings("e3", try tx.queryScalarText("SELECT kind FROM events WHERE id = 3;", &buf));
    }
}

test "command outcome and confirmed state commit in one transaction" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "outcome.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();
    const ids = try seedBase(storage, 0x60);
    const command_id: [16]u8 = makeId(0x61).bytes;
    var fingerprint: [32]u8 = @splat(0);
    fingerprint[0] = 0x5A;
    const intent = CommandIntent{
        .principal = "owner",
        .command_id = command_id,
        .fingerprint = fingerprint,
        .capability_id = ids.capability_id,
        .created_utc_ms = 100,
        .desired = .{ .boolean = true },
    };
    _ = try storage.commitCommandIntent(intent);

    try std.testing.expectError(error.InvalidArgument, storage.commitCommandOutcome(.{
        .principal = "owner",
        .command_id = command_id,
        .status = .confirmed,
        .completed_utc_ms = 200,
    }));
    try std.testing.expectEqual(CommandStatus.accepted, (try storage.commitCommandIntent(intent)).status);

    // Failure after the command row update must roll back the whole transaction.
    try std.testing.expectError(error.SqliteError, storage.commitCommandOutcome(.{
        .principal = "owner",
        .command_id = command_id,
        .status = .confirmed,
        .completed_utc_ms = 300,
        .confirmed = .{
            .capability_id = ids.capability_id,
            .value = .{ .boolean = true },
            .observed_utc_ms = 2_000,
            .observation_seq = std.math.maxInt(u64),
        },
    }));
    try std.testing.expectEqual(CommandStatus.accepted, (try storage.commitCommandIntent(intent)).status);
    {
        const samples = try storage.loadSamples(allocator, ids.capability_id);
        defer Storage.freeSamples(allocator, samples);
        try std.testing.expectEqual(@as(usize, 0), samples.len);
    }
    {
        const latest = (try storage.loadLatest(allocator, ids.capability_id)).?;
        defer freeLoadedState(allocator, latest);
        try std.testing.expect(latest.reported == null);
        try std.testing.expect(latest.pending_command_id != null);
    }

    try storage.commitCommandOutcome(.{
        .principal = "owner",
        .command_id = command_id,
        .status = .confirmed,
        .completed_utc_ms = 400,
        .outcome_redacted_json = "{\"ok\":true}",
        .confirmed = .{
            .capability_id = ids.capability_id,
            .value = .{ .boolean = true },
            .quality = .confirmed,
            .source = .driver,
            .observed_utc_ms = 2_000,
            .observation_seq = 1,
        },
    });
    {
        const latest = (try storage.loadLatest(allocator, ids.capability_id)).?;
        defer freeLoadedState(allocator, latest);
        try std.testing.expect(latest.reported != null);
        switch (latest.reported.?) {
            .boolean => |v| try std.testing.expect(v),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(latest.desired != null);
        switch (latest.desired.?) {
            .boolean => |v| try std.testing.expect(v),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(latest.pending_command_id == null);
    }
    {
        const samples = try storage.loadSamples(allocator, ids.capability_id);
        defer Storage.freeSamples(allocator, samples);
        try std.testing.expectEqual(@as(usize, 1), samples.len);
        switch (samples[0].value) {
            .boolean => |v| try std.testing.expect(v),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(Quality.confirmed, samples[0].quality);
        try std.testing.expectEqual(Source.driver, samples[0].source);
    }
    const stored = try storage.commitCommandIntent(intent);
    try std.testing.expect(!stored.inserted);
    try std.testing.expectEqual(CommandStatus.confirmed, stored.status);
}

test "export cursor never advances over uncommitted holes" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "cursor.db");
    defer allocator.free(path);
    var config = testConfig(path);
    config.transition_batch_ms = 15;
    config.telemetry_batch_ms = 80;
    const storage = try Storage.open(allocator, config);
    defer storage.deinit();

    const seq1 = try storage.appendArchiveRecord(.{
        .stream = "events",
        .kind = "change",
        .utc_ms = 1_000,
        .payload_json = "{\"n\":1}",
        .batch = .transition,
    });
    try std.testing.expectEqual(@as(i64, 1), seq1);
    try std.testing.expectEqual(@as(?u64, null), try storage.exportCursor("events"));
    try std.testing.expectEqual(@as(u64, 1), try storage.advanceExportCursor("events", 1));
    try std.testing.expectEqual(@as(?u64, 1), try storage.exportCursor("events"));
    // Future/uncommitted sequence cannot be skipped.
    try std.testing.expectError(error.ExportGap, storage.advanceExportCursor("events", 3));

    var pending = Request{ .op = .{ .append_archive_record = .{
        .stream = "events",
        .kind = "change",
        .utc_ms = 2_000,
        .payload_json = "{\"n\":2}",
        .batch = .telemetry,
    } } };
    try storage.submit(&pending);
    try std.testing.expectError(error.ExportGap, storage.advanceExportCursor("events", 3));
    const pending_result = try storage.wait(&pending);
    try std.testing.expectEqual(@as(i64, 2), pending_result.archive_record);
    try std.testing.expectEqual(@as(?u64, 1), try storage.exportCursor("events"));

    const seq3 = try storage.appendArchiveRecord(.{
        .stream = "events",
        .kind = "change",
        .utc_ms = 3_000,
        .payload_json = "{\"n\":3}",
        .batch = .transition,
    });
    try std.testing.expectEqual(@as(i64, 3), seq3);
    try std.testing.expectEqual(@as(u64, 2), try storage.advanceExportCursor("events", 2));
    try std.testing.expectEqual(@as(u64, 3), try storage.advanceExportCursor("events", 3));
    try std.testing.expectError(error.ExportGap, storage.advanceExportCursor("events", 2));
}

test "tombstone retains device capabilities and history" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "tombstone.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();
    const ids = try seedBase(storage, 0x70);
    _ = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = true },
        .observed_utc_ms = 1_000,
        .observation_seq = 1,
    });

    try std.testing.expectError(error.NotFound, storage.tombstoneDevice(.{
        .id = makeId(0xEE),
        .updated_utc_ms = 5,
    }));
    try storage.tombstoneDevice(.{
        .id = ids.device_id,
        .updated_utc_ms = 2_000,
    });
    try std.testing.expectError(error.NotFound, storage.renameDevice(ids.device_id, "New name", 2_001));

    var snapshot = try storage.loadState(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), snapshot.devices.len);
    try std.testing.expect(snapshot.devices[0].tombstoned);
    try std.testing.expect(!snapshot.devices[0].enabled);
    try std.testing.expectEqualStrings("Lamp", snapshot.devices[0].alias.?);
    try std.testing.expectEqual(@as(usize, 1), snapshot.capabilities.len);
    try std.testing.expectEqual(@as(usize, 1), snapshot.states.len);
    const samples = try storage.loadSamples(allocator, ids.capability_id);
    defer Storage.freeSamples(allocator, samples);
    try std.testing.expectEqual(@as(usize, 1), samples.len);
    const latest = (try storage.loadLatest(allocator, ids.capability_id)).?;
    defer freeLoadedState(allocator, latest);
    try std.testing.expect(latest.reported != null);
}

test "durability failures surface errors and the writer recovers" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "durability.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();
    const ids = try seedBase(storage, 0x80);

    storage.setInjectedFailure(.read_only);
    try std.testing.expectError(error.DurabilityFailure, storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = true },
        .observed_utc_ms = 1_000,
        .observation_seq = 1,
    }));
    try std.testing.expectError(error.DurabilityFailure, storage.commitCommandIntent(.{
        .principal = "owner",
        .command_id = makeId(0x81).bytes,
        .fingerprint = @splat(0x11),
        .capability_id = ids.capability_id,
        .created_utc_ms = 100,
        .desired = .{ .boolean = true },
    }));
    try std.testing.expect(storage.stats().durability_failures >= 2);
    {
        const samples = try storage.loadSamples(allocator, ids.capability_id);
        defer Storage.freeSamples(allocator, samples);
        try std.testing.expectEqual(@as(usize, 0), samples.len);
    }

    storage.setInjectedFailure(.disk_full);
    try std.testing.expectError(error.DurabilityFailure, storage.appendEvent(.{
        .utc_ms = 1,
        .kind = "should-fail",
    }));

    storage.setInjectedFailure(.none);
    const ok = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = true },
        .observed_utc_ms = 2_000,
        .observation_seq = 2,
    });
    try std.testing.expect(ok.latest_updated);
    const latest = (try storage.loadLatest(allocator, ids.capability_id)).?;
    defer freeLoadedState(allocator, latest);
    switch (latest.reported.?) {
        .boolean => |v| try std.testing.expect(v),
        else => return error.TestUnexpectedResult,
    }

    // A real SQLite read-only error maps to the same durability failure surface.
    var ro_db = try sqlite.Db.open(path, sqlite.SQLITE_OPEN_READONLY, 1000);
    defer ro_db.close();
    try std.testing.expectError(error.DurabilityFailure, ro_db.exec("CREATE TABLE nope (id INTEGER);"));
}

test "online backup creates a restorable copy without live file copy" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "backup-src.db");
    defer allocator.free(path);
    const backup_path = try std.fmt.allocPrint(allocator, "{s}.bak", .{path});
    defer allocator.free(backup_path);
    const config = testConfig(path);

    const storage = try Storage.open(allocator, config);
    const ids = try seedBase(storage, 0x90);
    _ = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = true },
        .observed_utc_ms = 1_000,
        .observation_seq = 1,
    });
    try storage.putRule(.{
        .id = "rule-backup",
        .version = 1,
        .definition_json = "{\"v\":1}",
        .owner = "owner",
        .updated_utc_ms = 10,
    });
    // The latest state is still only in the WAL; online backup must include it.
    try std.testing.expect(storage.stats().wal_size_bytes > 0);
    try std.testing.expectError(error.InvalidArgument, storage.backup(path));
    try storage.backup(backup_path);

    // Mutate the original after the backup.
    _ = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = false },
        .observed_utc_ms = 2_000,
        .observation_seq = 2,
    });
    try storage.putRule(.{
        .id = "rule-backup",
        .version = 2,
        .definition_json = "{\"v\":2}",
        .owner = "owner",
        .updated_utc_ms = 20,
    });
    storage.close();
    storage.deinit();

    const restored = try Storage.open(allocator, .{
        .path = backup_path,
        .transition_batch_ms = 2,
        .telemetry_batch_ms = 5,
        .checkpoint_interval_ms = 0,
    });
    defer restored.deinit();
    try std.testing.expect(try restored.integrityCheck());
    var snapshot = try restored.loadState(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), snapshot.rules.len);
    try std.testing.expectEqual(@as(u64, 1), snapshot.rules[0].version);
    try std.testing.expectEqual(@as(usize, 1), snapshot.states.len);
    try std.testing.expectEqual(@as(u64, 1), snapshot.states[0].observation_seq);
    switch (snapshot.states[0].reported.?) {
        .boolean => |v| try std.testing.expect(v),
        else => return error.TestUnexpectedResult,
    }
    const samples = try restored.loadSamples(allocator, ids.capability_id);
    defer Storage.freeSamples(allocator, samples);
    try std.testing.expectEqual(@as(usize, 1), samples.len);
}

test "writer thread serializes concurrent writes and clean shutdown checkpoints" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "concurrency.db");
    defer allocator.free(path);
    var config = testConfig(path);
    config.max_queue = 1024;
    config.transition_batch_ms = 10;
    const storage = try Storage.open(allocator, config);
    const ids = try seedBase(storage, 0xA0);

    const count = 25;
    var ids0: [count]i64 = undefined;
    var ids1: [count]i64 = undefined;
    var ids2: [count]i64 = undefined;
    var ids3: [count]i64 = undefined;
    var failed = std.atomic.Value(bool).init(false);
    const t0 = try std.Thread.spawn(.{}, producerMain, .{ProducerArgs{ .storage = storage, .ids = &ids0, .failed = &failed, .prefix = "a", .count = count }});
    const t1 = try std.Thread.spawn(.{}, producerMain, .{ProducerArgs{ .storage = storage, .ids = &ids1, .failed = &failed, .prefix = "b", .count = count }});
    const t2 = try std.Thread.spawn(.{}, producerMain, .{ProducerArgs{ .storage = storage, .ids = &ids2, .failed = &failed, .prefix = "c", .count = count }});
    const t3 = try std.Thread.spawn(.{}, producerMain, .{ProducerArgs{ .storage = storage, .ids = &ids3, .failed = &failed, .prefix = "d", .count = count }});
    t0.join();
    t1.join();
    t2.join();
    t3.join();
    try std.testing.expect(!failed.load(.acquire));

    var seen: [count * 4 + 1]bool = @splat(false);
    for ([_][]i64{ &ids0, &ids1, &ids2, &ids3 }) |list| {
        for (list) |id| {
            try std.testing.expect(id >= 1 and id <= count * 4);
            try std.testing.expect(!seen[@intCast(id)]);
            seen[@intCast(id)] = true;
        }
    }
    for (seen[1..]) |s| try std.testing.expect(s);
    try std.testing.expect(storage.stats().last_commit_seq > 0);

    // Shadow-check that the seeded capability is intact too.
    var pre_snapshot = try storage.loadState(allocator);
    defer pre_snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), pre_snapshot.capabilities.len);
    try std.testing.expectEqual(@as(usize, 1), pre_snapshot.devices.len);
    _ = ids;

    var wal_buf: [4096]u8 = undefined;
    const wal_path = try std.fmt.bufPrint(&wal_buf, "{s}-wal", .{path});
    storage.close();
    try std.testing.expect((sqlite.fileSize(wal_path) orelse 0) == 0);
    var dummy = Request{ .op = .{ .inspect = {} } };
    try std.testing.expectError(error.StorageClosed, storage.submit(&dummy));
    try std.testing.expectEqual(@as(u64, 1), storage.stats().dropped_requests);
    storage.deinit();

    const reopened = try Storage.open(allocator, config);
    defer reopened.deinit();
    var snapshot = try reopened.loadState(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), snapshot.instances.len);
    try std.testing.expectEqual(@as(usize, 1), snapshot.capabilities.len);
}

test "bounded writer queue rejects overflow and publishes queue age" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "queue.db");
    defer allocator.free(path);
    var config = testConfig(path);
    config.max_queue = 2;
    config.telemetry_batch_ms = 150;
    config.transition_batch_ms = 30;
    const storage = try Storage.open(allocator, config);
    defer storage.deinit();

    var first = Request{ .op = .{ .append_archive_record = .{
        .stream = "q",
        .kind = "k",
        .utc_ms = 1_000,
        .payload_json = "{}",
        .batch = .telemetry,
    } } };
    try storage.submit(&first);
    const sleep_timeout = Io.Timeout{ .duration = .{
        .raw = Io.Duration.fromMilliseconds(30),
        .clock = .awake,
    } };
    sleep_timeout.sleep(sqlite.io) catch {};
    const mid = storage.stats();
    try std.testing.expect(mid.pending_ops >= 1);
    try std.testing.expect(mid.queue_age_ms >= 15);

    var accepted: [3]Request = undefined;
    var accepted_count: usize = 0;
    var rejected_count: usize = 0;
    for (0..3) |i| {
        accepted[i] = .{ .op = .{ .append_archive_record = .{
            .stream = "q",
            .kind = "k",
            .utc_ms = 1_001 + @as(u64, @intCast(i)),
            .payload_json = "{}",
            .batch = .telemetry,
        } } };
        storage.submit(&accepted[i]) catch |err| {
            try std.testing.expectEqual(error.QueueFull, err);
            rejected_count += 1;
            continue;
        };
        accepted_count += 1;
    }
    try std.testing.expect(rejected_count >= 1);
    try std.testing.expectEqual(@as(u64, @intCast(rejected_count)), storage.stats().dropped_requests);

    storage.flush();
    try std.testing.expectEqual(@as(usize, 0), storage.stats().pending_ops);
    const first_res = try storage.wait(&first);
    try std.testing.expect(first_res.archive_record > 0);
    for (accepted[0..accepted_count]) |*req| {
        const res = try storage.wait(req);
        _ = res.archive_record;
    }
    try std.testing.expectEqual(@as(usize, 0), storage.stats().pending_ops);
}

test "background purge leaves room for later writes and drains after them on close" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "purge-queue.db");
    defer allocator.free(path);
    var config = testConfig(path);
    config.max_queue = 2;
    var first = Request{ .op = .{ .put_area = .{ .id = makeId(1), .name = "Hall", .updated_utc_ms = 1 } } };
    var purge = Request{ .op = .{ .history_purge = .{ .now_ms = 100 * history.day_ms, .batch_size = 2 } } };
    var other = Request{ .op = purge.op };
    var event = Request{ .op = .{ .event = .{ .utc_ms = 1, .kind = "rule.old" } } };
    const storage = try Storage.open(allocator, config);
    defer storage.deinit();

    // Keep the first write from finishing until all submissions are in.
    var lock = try sqlite.Db.open(path, sqlite.SQLITE_OPEN_READWRITE, 100);
    defer lock.close();
    try lock.exec("BEGIN IMMEDIATE;");
    try storage.submit(&first);
    try storage.submitHistoryPurge(&purge);
    try std.testing.expectError(error.QueueFull, storage.submitHistoryPurge(&other));
    try std.testing.expectError(error.InvalidArgument, storage.submitHistoryPurge(&event));
    try storage.submit(&event);
    const queued = storage.stats();
    try std.testing.expectEqual(@as(usize, 3), queued.pending_ops);
    try std.testing.expectEqual(@as(u64, 1), queued.dropped_requests);
    try lock.exec("COMMIT;");

    storage.close();
    try std.testing.expect(first.completed() and event.completed() and purge.completed());
    _ = try storage.wait(&first);
    _ = try storage.wait(&event);
    const report = (try storage.wait(&purge)).history_purge;
    try std.testing.expectEqual(@as(u64, 1), report.events_deleted);
    try std.testing.expectEqual(@as(usize, 0), storage.stats().pending_ops);
    try std.testing.expectError(error.StorageClosed, storage.submitHistoryPurge(&other));
}

test "concurrent reader pool is bounded and long reads time out" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "readers.db");
    defer allocator.free(path);
    var config = testConfig(path);
    config.max_readers = 2;
    config.read_timeout_ms = 25;
    const storage = try Storage.open(allocator, config);
    defer storage.deinit();
    _ = try seedBase(storage, 0xB0);

    var tx1 = try storage.beginRead();
    var tx2 = try storage.beginRead();
    defer tx1.deinit();
    defer tx2.deinit();
    try std.testing.expectError(error.ReadersExhausted, storage.beginRead());
    try std.testing.expect(storage.stats().dropped_readers >= 1);
    tx1.deinit();
    var tx3 = try storage.beginRead();
    defer tx3.deinit();
    try std.testing.expectError(error.ReadTimeout, tx3.queryScalarInt(
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 1000000000) SELECT count(*) FROM cnt;",
    ));
    tx3.deinit();
    tx2.deinit();
    const st = storage.stats();
    try std.testing.expectEqual(@as(usize, 0), st.reader_active);
    try std.testing.expectEqual(@as(usize, 2), st.reader_max);
}

test "orphan archive temp and final files recover idempotently" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "orphans.db");
    defer allocator.free(path);
    const spool_path = try tmpPathZ(allocator, &tmp, "spool");
    defer allocator.free(spool_path);
    std.Io.Dir.cwd().createDirPath(std.testing.io, spool_path) catch return error.TestUnexpectedResult;

    const orphan_tmp = try std.fs.path.join(allocator, &.{ spool_path, "orphan.tmp" });
    defer allocator.free(orphan_tmp);
    try writeTestFile(orphan_tmp, "uncommitted");

    const payload = "{\"x\":1}\n{\"x\":2}\n";
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(payload, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    const final_name = try std.fmt.allocPrint(
        allocator,
        "events__2026-12-21__part-0001-{s}.jsonl",
        .{hex},
    );
    defer allocator.free(final_name);
    const final_path = try std.fs.path.join(allocator, &.{ spool_path, final_name });
    defer allocator.free(final_path);
    try writeTestFile(final_path, payload);

    var config = testConfig(path);
    config.spool_dir = spool_path;

    {
        const storage = try Storage.open(allocator, config);
        defer storage.deinit();
        try std.testing.expect(!sqlite.pathExists(orphan_tmp));
        try std.testing.expect(sqlite.pathExists(final_path));
        var snapshot = try storage.loadState(allocator);
        defer snapshot.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), snapshot.archive_jobs.len);
        const job = snapshot.archive_jobs[0];
        try std.testing.expectEqualStrings(final_name, job.id);
        try std.testing.expectEqualStrings("events", job.stream);
        try std.testing.expectEqualStrings("2026-12-21", job.day_utc);
        try std.testing.expectEqual(@as(u32, 1), job.part);
        try std.testing.expectEqual(@as(u64, payload.len), job.byte_length);
        try std.testing.expectEqual(@as(u64, 2), job.row_count);
        try std.testing.expectEqualStrings(&hex, job.sha256_hex);
        try std.testing.expectEqual(ArchiveStatus.sealed, job.status);
        try std.testing.expectEqualStrings(final_path, job.spool_path);

        const missing_path = try std.fs.path.join(allocator, &.{ spool_path, "missing.jsonl" });
        defer allocator.free(missing_path);
        try storage.putArchiveJob(.{
            .id = "job-missing",
            .stream = "other",
            .day_utc = "2026-12-21",
            .part = 2,
            .range_start_seq = 0,
            .range_end_seq = 0,
            .byte_length = 0,
            .row_count = 0,
            .sha256_hex = "0000000000000000000000000000000000000000000000000000000000000000",
            .status = .sealed,
            .spool_path = missing_path,
        });
        storage.close();
    }

    const orphan_tmp2 = try std.fs.path.join(allocator, &.{ spool_path, "orphan2.tmp" });
    defer allocator.free(orphan_tmp2);
    try writeTestFile(orphan_tmp2, "second");
    {
        const storage = try Storage.open(allocator, config);
        defer storage.deinit();
        try std.testing.expect(!sqlite.pathExists(orphan_tmp2));
        var snapshot = try storage.loadState(allocator);
        defer snapshot.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 2), snapshot.archive_jobs.len);
        var missing_found = false;
        var final_count: usize = 0;
        for (snapshot.archive_jobs) |job| {
            if (std.mem.eql(u8, job.id, final_name)) final_count += 1;
            if (std.mem.eql(u8, job.id, "job-missing")) {
                missing_found = true;
                try std.testing.expectEqual(ArchiveStatus.missing_file, job.status);
            }
        }
        try std.testing.expectEqual(@as(usize, 1), final_count);
        try std.testing.expect(missing_found);
    }
}

test "value encoding keeps missing false zero off and trigger distinct" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "values.db");
    defer allocator.free(path);
    var config = testConfig(path);
    config.transition_batch_ms = 1;
    const storage = try Storage.open(allocator, config);
    defer storage.deinit();
    const ids = try seedBase(storage, 0xC0);
    const cap_int = try addCapability(storage, ids.device_id, 0xC5, "ep-int", .brightness);
    const cap_sym = try addCapability(storage, ids.device_id, 0xC6, "ep-sym", .climate_mode);
    const cap_missing = try addCapability(storage, ids.device_id, 0xC7, "ep-missing", .power);
    const cap_trigger = try addCapability(storage, ids.device_id, 0xC8, "ep-trigger", .button);

    _ = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = false },
        .observed_utc_ms = 100,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_int,
        .value = .{ .integer = 0 },
        .observed_utc_ms = 100,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_sym,
        .value = .{ .symbol = "off" },
        .observed_utc_ms = 100,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_trigger,
        .value = .{ .trigger = {} },
        .observed_utc_ms = 100,
        .observation_seq = 1,
    });
    _ = try storage.commitCommandIntent(.{
        .principal = "owner",
        .command_id = makeId(0xC9).bytes,
        .fingerprint = @splat(0x22),
        .capability_id = cap_missing,
        .created_utc_ms = 100,
        .desired = .{ .boolean = false },
    });

    const bool_state = (try storage.loadLatest(allocator, ids.capability_id)).?;
    defer freeLoadedState(allocator, bool_state);
    try std.testing.expect(bool_state.reported != null);
    switch (bool_state.reported.?) {
        .boolean => |v| try std.testing.expect(!v),
        else => return error.TestUnexpectedResult,
    }

    const int_state = (try storage.loadLatest(allocator, cap_int)).?;
    defer freeLoadedState(allocator, int_state);
    try std.testing.expect(int_state.reported != null);
    switch (int_state.reported.?) {
        .integer => |v| try std.testing.expectEqual(@as(i64, 0), v),
        else => return error.TestUnexpectedResult,
    }

    const sym_state = (try storage.loadLatest(allocator, cap_sym)).?;
    defer freeLoadedState(allocator, sym_state);
    try std.testing.expect(sym_state.reported != null);
    switch (sym_state.reported.?) {
        .symbol => |s| try std.testing.expectEqualStrings("off", s),
        else => return error.TestUnexpectedResult,
    }

    const trigger_state = (try storage.loadLatest(allocator, cap_trigger)).?;
    defer freeLoadedState(allocator, trigger_state);
    try std.testing.expect(trigger_state.reported != null);
    switch (trigger_state.reported.?) {
        .trigger => {},
        else => return error.TestUnexpectedResult,
    }

    const missing_state = (try storage.loadLatest(allocator, cap_missing)).?;
    defer freeLoadedState(allocator, missing_state);
    try std.testing.expect(missing_state.reported == null);
    try std.testing.expect(missing_state.desired != null);
    switch (missing_state.desired.?) {
        .boolean => |v| try std.testing.expect(!v),
        else => return error.TestUnexpectedResult,
    }
}

test "periodic checkpointing is monitored" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "periodic-checkpoint.db");
    defer allocator.free(path);
    var config = testConfig(path);
    config.checkpoint_interval_ms = 20;
    const storage = try Storage.open(allocator, config);
    defer storage.deinit();
    try storage.putArea(.{ .id = makeId(0xD0), .name = "Checkpoint room", .updated_utc_ms = 1 });

    const sleep_timeout = Io.Timeout{ .duration = .{
        .raw = Io.Duration.fromMilliseconds(100),
        .clock = .awake,
    } };
    sleep_timeout.sleep(sqlite.io) catch {};
    const st = storage.stats();
    try std.testing.expect(st.checkpoint_count >= 1);
    try std.testing.expect(st.last_checkpoint_utc_ms > 0);
    try std.testing.expect(st.last_checkpoint_busy == false);

    const explicit = try storage.checkpoint(.passive);
    try std.testing.expectEqual(CheckpointMode.passive, explicit.mode);
    try std.testing.expect(storage.stats().checkpoint_count >= st.checkpoint_count + 1);
}

fn expectIntValue(value: Value, expected: i64) !void {
    switch (value) {
        .integer => |actual| try std.testing.expectEqual(expected, actual),
        else => return error.TestUnexpectedResult,
    }
}

fn expectBoolValue(value: Value, expected: bool) !void {
    switch (value) {
        .boolean => |actual| try std.testing.expectEqual(expected, actual),
        else => return error.TestUnexpectedResult,
    }
}

fn expectSymbolValue(value: Value, expected: []const u8) !void {
    switch (value) {
        .symbol => |actual| try std.testing.expectEqualStrings(expected, actual),
        else => return error.TestUnexpectedResult,
    }
}

test "history query raw pagination bounds and typed rows" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "history-query.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();

    const ids = try seedBase(storage, 0xE8);
    const cap_gauge = try addCapability(storage, ids.device_id, 0xEC, "ep-gauge", .brightness);
    const cap_symbol = try addCapability(storage, ids.device_id, 0xED, "ep-mode", .climate_mode);
    const total_samples: usize = 2_005;

    var reqs: [128]Request = undefined;
    var start_index: usize = 0;
    while (start_index < total_samples) {
        const count = @min(reqs.len, total_samples - start_index);
        for (0..count) |offset| {
            const index = start_index + offset;
            reqs[offset] = .{
                .op = .{ .observe = .{
                    .capability_id = cap_gauge,
                    .value = .{ .integer = @intCast(index % 101) },
                    .observed_utc_ms = @as(u64, @intCast(index)) * 1_000,
                    .observation_seq = 1,
                    .batch = .telemetry,
                } },
            };
            try storage.submit(&reqs[offset]);
        }
        for (reqs[0..count]) |*req| {
            _ = try storage.wait(req);
        }
        start_index += count;
    }

    _ = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = false },
        .observed_utc_ms = 100,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_symbol,
        .value = .{ .symbol = "off" },
        .observed_utc_ms = 100,
        .observation_seq = 1,
    });

    var first = try storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 0,
        .end_utc_ms = @as(u64, @intCast(total_samples - 1)) * 1_000,
        .resolution = .raw,
        .limit = 5_000,
    });
    defer first.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2_000), first.rows.len);
    try std.testing.expect(first.next_cursor != null);
    try std.testing.expectEqual(@as(u64, 0), first.rows[0].observed_utc_ms);
    try expectIntValue(first.rows[0].value, 0);
    try std.testing.expectEqual(home.Unit.percent, first.rows[0].unit);
    try std.testing.expectEqual(home.Quality.confirmed, first.rows[0].quality);
    try std.testing.expectEqual(home.Source.driver, first.rows[0].source);
    try std.testing.expectEqual(@as(u64, 1_999_000), first.rows[1_999].observed_utc_ms);
    try expectIntValue(first.rows[1_999].value, @intCast(1_999 % 101));

    var second = try storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 0,
        .end_utc_ms = @as(u64, @intCast(total_samples - 1)) * 1_000,
        .resolution = .raw,
        .cursor = first.next_cursor.?,
        .limit = 5_000,
    });
    defer second.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 5), second.rows.len);
    try std.testing.expect(second.next_cursor == null);
    try std.testing.expectEqual(@as(u64, 2_000_000), second.rows[0].observed_utc_ms);
    try expectIntValue(second.rows[0].value, @intCast(2_000 % 101));
    try std.testing.expectEqual(@as(u64, 2_004_000), second.rows[4].observed_utc_ms);
    try expectIntValue(second.rows[4].value, @intCast(2_004 % 101));

    var symbol_result = try storage.queryHistory(allocator, .{
        .capability_id = cap_symbol,
        .start_utc_ms = 100,
        .end_utc_ms = 100,
        .resolution = .raw,
    });
    defer symbol_result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), symbol_result.rows.len);
    try std.testing.expectEqual(home.Unit.none, symbol_result.rows[0].unit);
    try expectSymbolValue(symbol_result.rows[0].value, "off");

    // Multiple samples at the same timestamp paginate by sequence tie-breaker.
    _ = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = true },
        .observed_utc_ms = 100,
        .observation_seq = 2,
    });
    _ = try storage.observe(.{
        .capability_id = ids.capability_id,
        .value = .{ .boolean = false },
        .observed_utc_ms = 100,
        .observation_seq = 3,
    });
    var tie_first = try storage.queryHistory(allocator, .{
        .capability_id = ids.capability_id,
        .start_utc_ms = 100,
        .end_utc_ms = 100,
        .resolution = .raw,
        .limit = 2,
    });
    defer tie_first.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), tie_first.rows.len);
    try std.testing.expect(tie_first.next_cursor != null);
    try expectBoolValue(tie_first.rows[0].value, false);
    try expectBoolValue(tie_first.rows[1].value, true);
    var tie_second = try storage.queryHistory(allocator, .{
        .capability_id = ids.capability_id,
        .start_utc_ms = 100,
        .end_utc_ms = 100,
        .resolution = .raw,
        .cursor = tie_first.next_cursor.?,
        .limit = 2,
    });
    defer tie_second.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), tie_second.rows.len);
    try std.testing.expect(tie_second.next_cursor == null);
    try expectBoolValue(tie_second.rows[0].value, false);

    try std.testing.expectError(error.InvalidCursor, storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 0,
        .end_utc_ms = 1_000,
        .resolution = .raw,
        .cursor = "cursor-1",
    }));
    try std.testing.expectError(error.InvalidArgument, storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 0,
        .end_utc_ms = 1_000,
        .resolution = .raw,
        .limit = 0,
    }));
    try std.testing.expectError(error.InvalidArgument, storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 1_000,
        .end_utc_ms = 10,
        .resolution = .raw,
    }));
}

test "history replay is clean, ordered appends read just the suffix and corrections rebuild" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "history-incremental.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();
    const ids = try seedBase(storage, 0x70);
    const gauge = try addCapability(storage, ids.device_id, 0x74, "gauge", .temperature);
    const meter = try addCapability(storage, ids.device_id, 0x75, "meter", .energy);

    for ([_]PublicId{ ids.capability_id, gauge, meter }) |cap| {
        var sample = Observation{
            .capability_id = cap,
            .value = if (cap.eql(ids.capability_id)) .{ .boolean = true } else .{ .integer = 17 },
            .observed_utc_ms = 11,
            .observation_seq = 1,
        };
        _ = try storage.observe(sample);
        const first = try storage.buildHistorySummaries(.{ .now_ms = 30 });
        try std.testing.expectEqual(@as(u64, 2), first.summaries_written);
        const before = try storage.historyStats();

        sample.revision += 1;
        try std.testing.expect((try storage.observe(sample)).latest_updated);
        try std.testing.expectEqual(@as(u64, 0), (try storage.historyStats()).dirty_buckets);
        try std.testing.expectEqual(@as(u32, 0), (try storage.buildHistorySummaries(.{ .now_ms = 31 })).buckets_processed);

        // The last segment was projected to 30. A subsequently received
        // reading at 23 must replace that projection, not double-count it.
        sample.observed_utc_ms = 23;
        sample.observation_seq = 2;
        sample.value = if (cap.eql(ids.capability_id)) .{ .boolean = false } else .{ .integer = 5 };
        _ = try storage.observe(sample);
        const append = try storage.buildHistorySummaries(.{ .now_ms = 50 });
        try std.testing.expectEqual(@as(u64, 2), append.samples_read);
        try std.testing.expectEqual(@as(u64, 2), append.summaries_written);
        try std.testing.expectEqual(before.summary_rebuilds, (try storage.historyStats()).summary_rebuilds);
        for ([_]HistoryResolution{ .hourly, .daily }) |resolution| {
            const query = HistoryQuery{ .capability_id = cap, .start_utc_ms = 0, .end_utc_ms = 50, .resolution = resolution };
            var incremental = try storage.queryHistory(allocator, query);
            defer incremental.deinit(allocator);
            try std.testing.expectEqual(@as(?u64, 2), incremental.rows[0].sample_count);
            _ = try storage.buildHistorySummaries(.{
                .capability_id = cap,
                .resolution = resolution,
                .range_start_utc_ms = 0,
                .range_end_utc_ms = 50,
                .now_ms = 50,
            });
            var full = try storage.queryHistory(allocator, query);
            defer full.deinit(allocator);
            try std.testing.expectEqualDeep(full.rows, incremental.rows);
        }

        // A later append in the same writer window cannot hide a correction
        // to an already aggregated row, including its quality and source.
        sample.quality = .estimated;
        sample.source = .external;
        _ = try storage.observe(sample);
        sample.observed_utc_ms = 40;
        sample.observation_seq = 3;
        _ = try storage.observe(sample);
        const corrected = try storage.buildHistorySummaries(.{ .now_ms = 60 });
        try std.testing.expectEqual(@as(u64, 6), corrected.samples_read);
        try std.testing.expectEqual(@as(u64, 2), corrected.dirty_cleared);
        var rows = try storage.queryHistory(allocator, .{
            .capability_id = cap,
            .start_utc_ms = 0,
            .end_utc_ms = 60,
            .resolution = .hourly,
        });
        defer rows.deinit(allocator);
        try std.testing.expectEqual(@as(?u64, 3), rows.rows[0].sample_count);
        try std.testing.expectEqual(Quality.estimated, rows.rows[0].quality);
        try std.testing.expectEqual(Source.external, rows.rows[0].source);
    }
}

test "late prior and future observations keep dependent history correct after restart" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "history-prior.db");
    defer allocator.free(path);
    const hour = history.hour_ms;
    const restored_id = blk: {
        const storage = try Storage.open(allocator, testConfig(path));
        defer storage.deinit();
        const ids = try seedBase(storage, 0x80);
        const cap = ids.capability_id;
        _ = try storage.observe(.{ .capability_id = cap, .observed_utc_ms = 1, .value = .{ .boolean = false } });
        _ = try storage.observe(.{ .capability_id = cap, .observed_utc_ms = hour + 50, .value = .{ .boolean = false } });
        _ = try storage.observe(.{ .capability_id = cap, .observed_utc_ms = hour + 90, .value = .{ .boolean = true } });
        _ = try storage.buildHistorySummaries(.{ .now_ms = hour + 60 });
        try std.testing.expectEqual(@as(u32, 0), (try storage.buildHistorySummaries(.{ .now_ms = hour + 70 })).buckets_processed);
        _ = try storage.observe(.{ .capability_id = cap, .observed_utc_ms = 20, .value = .{ .boolean = true } });
        _ = try storage.buildHistorySummaries(.{ .now_ms = hour + 80 });
        var open = try storage.queryHistory(allocator, .{
            .capability_id = cap,
            .start_utc_ms = hour,
            .end_utc_ms = hour + 80,
            .resolution = .hourly,
        });
        defer open.deinit(allocator);
        try std.testing.expectEqual(@as(?u64, 50), open.rows[0].duration_true_ms);
        break :blk cap;
    };
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();
    _ = try storage.buildHistorySummaries(.{ .now_ms = hour + 100 });
    var closed = try storage.queryHistory(allocator, .{
        .capability_id = restored_id,
        .start_utc_ms = hour,
        .end_utc_ms = hour + 100,
        .resolution = .hourly,
    });
    defer closed.deinit(allocator);
    try std.testing.expectEqual(@as(?u64, 60), closed.rows[0].duration_true_ms);
    try std.testing.expectEqual(@as(?u64, 40), closed.rows[0].duration_false_ms);
    try std.testing.expectEqual(@as(u64, 0), (try storage.historyStats()).dirty_buckets);
}

test "history summaries aggregate metrics and handle late samples idempotently" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "history-summaries.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();

    const ids = try seedBase(storage, 0xF0);
    const cap_gauge = try addCapability(storage, ids.device_id, 0xF4, "ep-gauge", .temperature);
    const cap_motion = try addCapability(storage, ids.device_id, 0xF5, "ep-motion", .motion);
    const cap_energy = try addCapability(storage, ids.device_id, 0xF6, "ep-energy", .energy);
    const base = history.hour_ms;

    _ = try storage.observe(.{
        .capability_id = cap_gauge,
        .value = .{ .integer = 10 },
        .observed_utc_ms = 10 * 60 * 1_000,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_gauge,
        .value = .{ .integer = 20 },
        .observed_utc_ms = 20 * 60 * 1_000,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_gauge,
        .value = .{ .integer = 40 },
        .observed_utc_ms = 40 * 60 * 1_000,
        .observation_seq = 1,
    });

    _ = try storage.observe(.{
        .capability_id = cap_motion,
        .value = .{ .boolean = false },
        .observed_utc_ms = 1,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_motion,
        .value = .{ .boolean = true },
        .observed_utc_ms = base + 5 * 60 * 1_000,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_motion,
        .value = .{ .boolean = false },
        .observed_utc_ms = base + 20 * 60 * 1_000,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_motion,
        .value = .{ .boolean = true },
        .observed_utc_ms = base + 50 * 60 * 1_000,
        .observation_seq = 1,
    });

    _ = try storage.observe(.{
        .capability_id = cap_energy,
        .value = .{ .integer = 100 },
        .observed_utc_ms = 1,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_energy,
        .value = .{ .integer = 130 },
        .observed_utc_ms = base + 10 * 60 * 1_000,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_energy,
        .value = .{ .integer = 170 },
        .observed_utc_ms = base + 20 * 60 * 1_000,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_energy,
        .value = .{ .integer = 5 },
        .observed_utc_ms = base + 30 * 60 * 1_000,
        .observation_seq = 1,
    });
    _ = try storage.observe(.{
        .capability_id = cap_energy,
        .value = .{ .integer = 25 },
        .observed_utc_ms = base + 50 * 60 * 1_000,
        .observation_seq = 1,
    });

    const built = try storage.buildHistorySummaries(.{
        .now_ms = 4 * base,
        .max_buckets = 32,
        .range_start_utc_ms = 0,
        .range_end_utc_ms = 2 * base,
    });
    try std.testing.expect(!built.has_more);
    try std.testing.expectEqual(@as(u32, 8), built.buckets_processed);
    try std.testing.expectEqual(@as(u64, 8), built.summaries_written);

    var gauge_hourly = try storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 0,
        .end_utc_ms = 0,
        .resolution = .hourly,
    });
    defer gauge_hourly.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), gauge_hourly.rows.len);
    try std.testing.expectEqual(@as(u64, 0), gauge_hourly.rows[0].observed_utc_ms);
    try std.testing.expectEqual(home.Unit.celsius_tenths, gauge_hourly.rows[0].unit);
    try expectIntValue(gauge_hourly.rows[0].value, 26);
    try std.testing.expectApproxEqAbs(@as(f64, 26.0), gauge_hourly.rows[0].average.?, 0.0001);
    try std.testing.expectEqual(@as(?u64, 50 * 60 * 1_000), gauge_hourly.rows[0].coverage_ms);
    try std.testing.expectEqual(@as(?u64, 3), gauge_hourly.rows[0].sample_count);

    var motion_hourly = try storage.queryHistory(allocator, .{
        .capability_id = cap_motion,
        .start_utc_ms = base,
        .end_utc_ms = base,
        .resolution = .hourly,
    });
    defer motion_hourly.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), motion_hourly.rows.len);
    try expectBoolValue(motion_hourly.rows[0].value, true);
    try std.testing.expectEqual(@as(?u64, 25 * 60 * 1_000), motion_hourly.rows[0].duration_true_ms);
    try std.testing.expectEqual(@as(?u64, 35 * 60 * 1_000), motion_hourly.rows[0].duration_false_ms);
    try std.testing.expectEqual(@as(?u64, base), motion_hourly.rows[0].coverage_ms);

    var motion_page = try storage.queryHistory(allocator, .{
        .capability_id = cap_motion,
        .start_utc_ms = 0,
        .end_utc_ms = 2 * base,
        .resolution = .hourly,
        .limit = 1,
    });
    defer motion_page.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), motion_page.rows.len);
    try std.testing.expect(motion_page.next_cursor != null);
    var motion_next = try storage.queryHistory(allocator, .{
        .capability_id = cap_motion,
        .start_utc_ms = 0,
        .end_utc_ms = 2 * base,
        .resolution = .hourly,
        .cursor = motion_page.next_cursor.?,
        .limit = 1,
    });
    defer motion_next.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), motion_next.rows.len);
    try std.testing.expect(motion_next.next_cursor == null);
    try std.testing.expectEqual(@as(u64, base), motion_next.rows[0].observed_utc_ms);
    try expectBoolValue(motion_next.rows[0].value, true);

    var energy_hourly = try storage.queryHistory(allocator, .{
        .capability_id = cap_energy,
        .start_utc_ms = base,
        .end_utc_ms = base,
        .resolution = .hourly,
    });
    defer energy_hourly.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), energy_hourly.rows.len);
    try expectIntValue(energy_hourly.rows[0].value, 95);
    try std.testing.expectEqual(@as(?i64, 95), energy_hourly.rows[0].delta);
    try std.testing.expectEqual(@as(?u64, 1), energy_hourly.rows[0].reset_count);
    try std.testing.expectEqual(@as(?u64, 4), energy_hourly.rows[0].sample_count);
    try std.testing.expectEqual(home.Unit.watt_hour, energy_hourly.rows[0].unit);

    var gauge_daily = try storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 0,
        .end_utc_ms = 0,
        .resolution = .daily,
    });
    defer gauge_daily.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), gauge_daily.rows.len);
    try expectIntValue(gauge_daily.rows[0].value, 37);
    try std.testing.expectApproxEqAbs(@as(f64, 36.9565), gauge_daily.rows[0].average.?, 0.001);
    try std.testing.expectEqual(@as(?u64, 3), gauge_daily.rows[0].sample_count);

    // A late, out-of-order sample rebuilds the complete dirty hourly and daily
    // buckets instead of being dropped or double-counted.
    _ = try storage.observe(.{
        .capability_id = cap_gauge,
        .value = .{ .integer = 100 },
        .observed_utc_ms = 30 * 60 * 1_000,
        .observation_seq = 1,
    });
    const late = try storage.buildHistorySummaries(.{ .now_ms = 4 * base, .max_buckets = 8 });
    try std.testing.expectEqual(@as(u32, 2), late.buckets_processed);
    try std.testing.expectEqual(@as(u64, 2), late.dirty_cleared);
    try std.testing.expectEqual(@as(u64, 2), late.summaries_written);

    var gauge_hourly_late = try storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 0,
        .end_utc_ms = 0,
        .resolution = .hourly,
    });
    defer gauge_hourly_late.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), gauge_hourly_late.rows.len);
    try expectIntValue(gauge_hourly_late.rows[0].value, 42);
    try std.testing.expectEqual(@as(?u64, 4), gauge_hourly_late.rows[0].sample_count);

    var gauge_daily_late = try storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 0,
        .end_utc_ms = 0,
        .resolution = .daily,
    });
    defer gauge_daily_late.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), gauge_daily_late.rows.len);
    try expectIntValue(gauge_daily_late.rows[0].value, 40);
    try std.testing.expectEqual(@as(?u64, 4), gauge_daily_late.rows[0].sample_count);

    const empty = try storage.buildHistorySummaries(.{ .now_ms = 4 * base, .max_buckets = 8 });
    try std.testing.expectEqual(@as(u32, 0), empty.buckets_processed);
    try std.testing.expect(!empty.has_more);

    const rebuild = try storage.buildHistorySummaries(.{
        .now_ms = 4 * base,
        .max_buckets = 8,
        .capability_id = cap_gauge,
        .resolution = .hourly,
        .range_start_utc_ms = 0,
        .range_end_utc_ms = base,
    });
    try std.testing.expectEqual(@as(u32, 1), rebuild.buckets_processed);
    try std.testing.expectEqual(@as(u64, 1), rebuild.summaries_written);
    const rebuild_again = try storage.buildHistorySummaries(.{
        .now_ms = 4 * base,
        .max_buckets = 8,
        .capability_id = cap_gauge,
        .resolution = .hourly,
        .range_start_utc_ms = 0,
        .range_end_utc_ms = base,
    });
    try std.testing.expectEqual(@as(u32, 1), rebuild_again.buckets_processed);
    try std.testing.expectEqual(@as(u64, 1), rebuild_again.summaries_written);

    var gauge_final = try storage.queryHistory(allocator, .{
        .capability_id = cap_gauge,
        .start_utc_ms = 0,
        .end_utc_ms = 0,
        .resolution = .hourly,
    });
    defer gauge_final.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), gauge_final.rows.len);
    try expectIntValue(gauge_final.rows[0].value, 42);
    try std.testing.expectEqual(@as(?u64, 4), gauge_final.rows[0].sample_count);

    // Dirty work is bounded per writer op and reports whether more remains.
    const before_append = try storage.historyStats();
    _ = try storage.observe(.{
        .capability_id = cap_gauge,
        .value = .{ .integer = 15 },
        .observed_utc_ms = base + 10 * 60 * 1_000,
        .observation_seq = 1,
    });
    const pending_one = try storage.buildHistorySummaries(.{ .now_ms = 4 * base, .max_buckets = 1 });
    try std.testing.expectEqual(@as(u32, 1), pending_one.buckets_processed);
    try std.testing.expect(pending_one.has_more);
    const pending_two = try storage.buildHistorySummaries(.{ .now_ms = 4 * base, .max_buckets = 1 });
    try std.testing.expectEqual(@as(u32, 1), pending_two.buckets_processed);
    try std.testing.expect(!pending_two.has_more);
    const pending_done = try storage.buildHistorySummaries(.{ .now_ms = 4 * base, .max_buckets = 1 });
    try std.testing.expectEqual(@as(u32, 0), pending_done.buckets_processed);

    const stats = try storage.historyStats();
    try std.testing.expectEqual(@as(u64, 0), stats.dirty_buckets);
    try std.testing.expectEqual(@as(u64, 4 * base), stats.last_build_utc_ms);
    // The hour is new; the existing day's exact prefix can be extended.
    try std.testing.expectEqual(before_append.summary_rebuilds + 1, stats.summary_rebuilds);
    try std.testing.expect(stats.hourly_summaries >= 4);
    try std.testing.expect(stats.daily_summaries >= 1);
}

test "history retention purges bounded batches and never touches archives" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "history-retention.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();

    const ids = try seedBase(storage, 0xD8);
    const cap = try addCapability(storage, ids.device_id, 0xE4, "ep-retain", .brightness);
    const day = history.day_ms;
    const now = 20_000 * day;
    const cutoff_raw = now - 30 * day;
    const cutoff_summary = now - 365 * day;
    const cutoff_semantic = now - 90 * day;

    const raw_expired_a = cutoff_raw - 10_000;
    const raw_expired_b = cutoff_raw - 5_000;
    const raw_expired_c = cutoff_raw - 1_000;
    const summary_old_ts = cutoff_summary - history.hour_ms;
    const summary_boundary_ts = cutoff_summary;
    const raw_boundary_ts = cutoff_raw;
    const recent_ts = now - 1_000;

    const seeded_samples = [_]struct { ts: u64, value: i64 }{
        .{ .ts = raw_expired_a, .value = 10 },
        .{ .ts = raw_expired_b, .value = 20 },
        .{ .ts = raw_expired_c, .value = 30 },
        .{ .ts = summary_old_ts, .value = 11 },
        .{ .ts = summary_boundary_ts, .value = 12 },
        .{ .ts = raw_boundary_ts, .value = 40 },
        .{ .ts = recent_ts, .value = 60 },
    };
    for (seeded_samples) |sample| {
        _ = try storage.observe(.{
            .capability_id = cap,
            .value = .{ .integer = sample.value },
            .observed_utc_ms = sample.ts,
            .observation_seq = 1,
        });
    }

    const built = try storage.buildHistorySummaries(.{
        .now_ms = now,
        .max_buckets = 64,
        .range_start_utc_ms = 0,
        .range_end_utc_ms = now,
    });
    try std.testing.expect(!built.has_more);
    try std.testing.expectEqual(@as(u32, 10), built.buckets_processed);
    try std.testing.expectEqual(@as(u64, 10), built.summaries_written);

    _ = try storage.appendEvent(.{ .utc_ms = cutoff_semantic - 1, .kind = "rule.old" });
    _ = try storage.appendEvent(.{ .utc_ms = cutoff_semantic, .kind = "rule.boundary" });
    _ = try storage.appendEvent(.{ .utc_ms = now - 10, .kind = "rule.recent" });

    _ = try storage.commitCommandIntent(.{
        .principal = "owner",
        .command_id = makeId(0x61).bytes,
        .fingerprint = @splat(0x11),
        .capability_id = cap,
        .created_utc_ms = cutoff_semantic - 1,
    });
    _ = try storage.commitCommandIntent(.{
        .principal = "owner",
        .command_id = makeId(0x62).bytes,
        .fingerprint = @splat(0x12),
        .capability_id = cap,
        .created_utc_ms = cutoff_semantic,
    });
    _ = try storage.commitCommandIntent(.{
        .principal = "owner",
        .command_id = makeId(0x63).bytes,
        .fingerprint = @splat(0x13),
        .capability_id = cap,
        .created_utc_ms = now - 100,
    });

    try storage.putArchiveJob(.{
        .id = "archive-old",
        .stream = "telemetry",
        .day_utc = "2023-01-01",
        .part = 0,
        .range_start_seq = 0,
        .range_end_seq = 1,
        .byte_length = 10,
        .row_count = 1,
        .sha256_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .status = .verified,
        .spool_path = "/var/lib/home/spool/old.jsonl",
        .receipt_json = "{\"verified\":true}",
        .created_utc_ms = 100,
        .updated_utc_ms = 100,
    });
    const archive_seq = try storage.appendArchiveRecord(.{
        .stream = "telemetry",
        .kind = "sample",
        .utc_ms = 100,
        .payload_json = "{}",
    });
    _ = try storage.advanceExportCursor("telemetry", @intCast(archive_seq));

    const first_purge = try storage.purgeHistory(.{ .now_ms = now, .batch_size = 2 });
    try std.testing.expectEqual(@as(u64, 2), first_purge.raw_deleted);
    try std.testing.expectEqual(@as(u64, 1), first_purge.hourly_deleted);
    try std.testing.expectEqual(@as(u64, 1), first_purge.daily_deleted);
    try std.testing.expectEqual(@as(u64, 1), first_purge.events_deleted);
    try std.testing.expectEqual(@as(u64, 1), first_purge.commands_deleted);
    try std.testing.expectEqual(@as(u64, 2), first_purge.semantic_deleted);
    try std.testing.expectEqual(@as(u64, 6), first_purge.total_deleted);
    try std.testing.expect(first_purge.has_more);
    try std.testing.expectEqual(@as(u32, 2), first_purge.batch_size);
    try std.testing.expectEqual(cutoff_raw, first_purge.raw_cutoff_utc_ms);
    try std.testing.expectEqual(cutoff_summary, first_purge.summary_cutoff_utc_ms);
    try std.testing.expectEqual(cutoff_semantic, first_purge.semantic_cutoff_utc_ms);

    const second_purge = try storage.purgeHistory(.{ .now_ms = now, .batch_size = 2 });
    try std.testing.expectEqual(@as(u64, 2), second_purge.raw_deleted);
    try std.testing.expectEqual(@as(u64, 0), second_purge.hourly_deleted);
    try std.testing.expectEqual(@as(u64, 0), second_purge.daily_deleted);
    try std.testing.expectEqual(@as(u64, 0), second_purge.events_deleted);
    try std.testing.expectEqual(@as(u64, 0), second_purge.commands_deleted);
    try std.testing.expect(second_purge.has_more);

    const third_purge = try storage.purgeHistory(.{ .now_ms = now, .batch_size = 2 });
    try std.testing.expectEqual(@as(u64, 1), third_purge.raw_deleted);
    try std.testing.expectEqual(@as(u64, 1), third_purge.total_deleted);
    try std.testing.expect(!third_purge.has_more);

    // Raw boundary and summary boundary rows survive; older summary buckets go.
    var boundary_raw = try storage.queryHistory(allocator, .{
        .capability_id = cap,
        .start_utc_ms = raw_boundary_ts,
        .end_utc_ms = raw_boundary_ts,
        .resolution = .raw,
    });
    defer boundary_raw.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), boundary_raw.rows.len);
    try expectIntValue(boundary_raw.rows[0].value, 40);

    var recent_raw = try storage.queryHistory(allocator, .{
        .capability_id = cap,
        .start_utc_ms = recent_ts,
        .end_utc_ms = recent_ts,
        .resolution = .raw,
    });
    defer recent_raw.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), recent_raw.rows.len);
    try expectIntValue(recent_raw.rows[0].value, 60);

    const boundary_hour = try history.bucketStart(.hourly, summary_boundary_ts);
    var boundary_hourly = try storage.queryHistory(allocator, .{
        .capability_id = cap,
        .start_utc_ms = boundary_hour,
        .end_utc_ms = boundary_hour,
        .resolution = .hourly,
    });
    defer boundary_hourly.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), boundary_hourly.rows.len);
    try expectIntValue(boundary_hourly.rows[0].value, 12);

    const boundary_day = try history.bucketStart(.daily, summary_boundary_ts);
    var boundary_daily = try storage.queryHistory(allocator, .{
        .capability_id = cap,
        .start_utc_ms = boundary_day,
        .end_utc_ms = boundary_day,
        .resolution = .daily,
    });
    defer boundary_daily.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), boundary_daily.rows.len);
    try expectIntValue(boundary_daily.rows[0].value, 12);

    const old_hour = try history.bucketStart(.hourly, summary_old_ts);
    var old_hourly = try storage.queryHistory(allocator, .{
        .capability_id = cap,
        .start_utc_ms = old_hour,
        .end_utc_ms = old_hour,
        .resolution = .hourly,
    });
    defer old_hourly.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), old_hourly.rows.len);

    const old_day = try history.bucketStart(.daily, summary_old_ts);
    var old_daily = try storage.queryHistory(allocator, .{
        .capability_id = cap,
        .start_utc_ms = old_day,
        .end_utc_ms = old_day,
        .resolution = .daily,
    });
    defer old_daily.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), old_daily.rows.len);

    const mid_stats = try storage.historyStats();
    try std.testing.expectEqual(@as(u64, 2), mid_stats.raw_rows);
    try std.testing.expectEqual(@as(?u64, cutoff_raw), mid_stats.raw_oldest_utc_ms);
    try std.testing.expectEqual(@as(?u64, recent_ts), mid_stats.raw_newest_utc_ms);
    try std.testing.expectEqual(@as(u64, 4), mid_stats.hourly_summaries);
    try std.testing.expectEqual(@as(u64, 4), mid_stats.daily_summaries);
    try std.testing.expectEqual(@as(u64, 2), mid_stats.semantic_events);
    try std.testing.expectEqual(@as(u64, 2), mid_stats.commands);
    try std.testing.expectEqual(@as(u64, 4), mid_stats.semantic_rows);
    try std.testing.expectEqual(@as(u64, 0), mid_stats.dirty_buckets);
    try std.testing.expectEqual(@as(u64, 3), mid_stats.purge_runs);
    try std.testing.expectEqual(@as(u64, 5), mid_stats.purged_raw_rows);
    try std.testing.expectEqual(@as(u64, 2), mid_stats.purged_summary_rows);
    try std.testing.expectEqual(@as(u64, 2), mid_stats.purged_semantic_rows);
    try std.testing.expectEqual(@as(u64, 10), mid_stats.summary_rebuilds);
    try std.testing.expectEqual(@as(u64, now), mid_stats.last_purge_utc_ms);
    try std.testing.expectEqual(@as(u64, now), mid_stats.last_build_utc_ms);

    // Advance the injectable clock ten years and purge the rest. Local rows
    // disappear; archive jobs, records, cursors and receipts remain intact.
    const far_now = now + 10 * 365 * day;
    const far_purge = try storage.purgeHistory(.{ .now_ms = far_now, .batch_size = 500 });
    try std.testing.expectEqual(@as(u64, 2), far_purge.raw_deleted);
    try std.testing.expectEqual(@as(u64, 4), far_purge.hourly_deleted);
    try std.testing.expectEqual(@as(u64, 4), far_purge.daily_deleted);
    try std.testing.expectEqual(@as(u64, 2), far_purge.events_deleted);
    try std.testing.expectEqual(@as(u64, 2), far_purge.commands_deleted);
    try std.testing.expectEqual(@as(u64, 4), far_purge.semantic_deleted);
    try std.testing.expect(!far_purge.has_more);

    const final_stats = try storage.historyStats();
    try std.testing.expectEqual(@as(u64, 0), final_stats.raw_rows);
    try std.testing.expectEqual(@as(u64, 0), final_stats.hourly_summaries);
    try std.testing.expectEqual(@as(u64, 0), final_stats.daily_summaries);
    try std.testing.expectEqual(@as(u64, 0), final_stats.semantic_events);
    try std.testing.expectEqual(@as(u64, 0), final_stats.commands);
    try std.testing.expectEqual(@as(u64, 0), final_stats.semantic_rows);
    try std.testing.expectEqual(@as(u64, 0), final_stats.dirty_buckets);
    try std.testing.expectEqual(@as(u64, 4), final_stats.purge_runs);
    try std.testing.expectEqual(@as(u64, 7), final_stats.purged_raw_rows);
    try std.testing.expectEqual(@as(u64, 10), final_stats.purged_summary_rows);
    try std.testing.expectEqual(@as(u64, 6), final_stats.purged_semantic_rows);
    try std.testing.expectEqual(@as(u64, far_now), final_stats.last_purge_utc_ms);

    {
        var tx = try storage.beginRead();
        defer tx.deinit();
        try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt("SELECT count(*) FROM archive_jobs;"));
        try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt("SELECT count(*) FROM archive_records;"));
        try std.testing.expectEqual(@as(i64, 1), try tx.queryScalarInt("SELECT count(*) FROM archive_cursors;"));
        const db = try tx.database();
        var receipt = try db.prepare("SELECT receipt_json FROM archive_jobs WHERE id = 'archive-old';");
        defer receipt.finalize();
        try std.testing.expect(try receipt.step());
        try std.testing.expectEqualStrings("{\"verified\":true}", receipt.columnText(0).?);
    }
}

test {
    _ = @import("sqlite.zig");
    _ = @import("migrations.zig");
    _ = @import("history.zig");
}

test "timer and override removal ops delete persisted rows idempotently" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try tmpPathZ(allocator, &tmp, "remove-rules.db");
    defer allocator.free(path);
    const storage = try Storage.open(allocator, testConfig(path));
    defer storage.deinit();
    const ids = try seedBase(storage, 0xEE);
    try storage.putTimer(.{
        .id = "timer-remove-1",
        .owner = "owner-1",
        .rule_id = null,
        .due_utc_ms = 9_000,
        .restart_behavior = .skip_missed,
        .target_revision = 1,
        .definition_json = "{\"rule\":\"r1\",\"kind\":\"release\",\"name\":\"\"}",
        .updated_utc_ms = 1_000,
    });
    try storage.putOverride(.{
        .id = "override-remove-1",
        .capability_id = ids.capability_id,
        .owner = "owner-1",
        .version = 1,
        .target_revision = 1,
        .definition_json = "{\"manual\":true}",
        .updated_utc_ms = 1_000,
    });
    var snapshot = try storage.loadState(allocator);
    defer snapshot.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), snapshot.timers.len);
    try std.testing.expectEqual(@as(usize, 1), snapshot.overrides.len);

    try std.testing.expect(try storage.removeTimer("timer-remove-1"));
    try std.testing.expect(!try storage.removeTimer("timer-remove-1"));
    try std.testing.expect(try storage.removeOverride("override-remove-1"));
    try std.testing.expect(!try storage.removeOverride("override-remove-1"));
    try std.testing.expectError(error.InvalidArgument, storage.removeTimer(""));
    try std.testing.expectError(error.InvalidArgument, storage.removeOverride(""));

    var after = try storage.loadState(allocator);
    defer after.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), after.timers.len);
    try std.testing.expectEqual(@as(usize, 0), after.overrides.len);
}
