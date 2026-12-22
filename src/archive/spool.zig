const std = @import("std");
const schema = @import("schema.zig");
const clock = @import("clock.zig");
const fsutil = @import("fsutil.zig");

/// One row of the SQLite outbox contract (mirrors `archive_jobs` semantics).
pub const OutboxJob = struct {
    id: []const u8,
    stream: []const u8,
    day_utc: []const u8,
    part: u32,
    range_start_seq: u64,
    range_end_seq: u64,
    byte_length: u64,
    row_count: u64,
    sha256_hex: []const u8,
    status: []const u8 = "sealed",
    spool_path: []const u8 = "",
    receipt_json: ?[]const u8 = null,
    created_utc_ms: u64 = 0,
    updated_utc_ms: u64 = 0,
};

/// Injected port matching the storage archive_jobs/archive_records contract.
/// All callbacks are optional; missing callbacks fail closed where an
/// acknowledgement is required.
pub const OutboxPort = struct {
    ptr: ?*anyopaque = null,
    put_job_fn: ?*const fn (*anyopaque, *const OutboxJob) anyerror!void = null,
    has_path_fn: ?*const fn (*anyopaque, []const u8) anyerror!bool = null,
    mark_missing_fn: ?*const fn (*anyopaque, []const u8, u64) anyerror!void = null,
    put_receipt_fn: ?*const fn (*anyopaque, []const u8, []const u8, []const u8) anyerror!void = null,
    /// Enumerates known jobs so missing-file recovery can be idempotent.
    each_job_fn: ?*const fn (*anyopaque, *const fn (*anyopaque, *const OutboxJob) anyerror!void, ?*anyopaque) anyerror!void = null,

    pub fn putJob(self: OutboxPort, job: *const OutboxJob) !void {
        if (self.put_job_fn) |f| {
            if (self.ptr) |ptr| return f(ptr, job);
        }
        return error.OutboxUnavailable;
    }

    pub fn hasPath(self: OutboxPort, path: []const u8) !bool {
        if (self.has_path_fn) |f| {
            if (self.ptr) |ptr| return f(ptr, path);
        }
        return false;
    }

    pub fn markMissing(self: OutboxPort, id: []const u8, now_ms: u64) !void {
        if (self.mark_missing_fn) |f| {
            if (self.ptr) |ptr| return f(ptr, id, now_ms);
        }
    }

    pub fn putReceipt(self: OutboxPort, destination: []const u8, job_id: []const u8, receipt_json: []const u8) !void {
        if (self.put_receipt_fn) |f| {
            if (self.ptr) |ptr| return f(ptr, destination, job_id, receipt_json);
        }
        return error.OutboxUnavailable;
    }

    pub fn eachJob(
        self: OutboxPort,
        Ctx: type,
        ctx: Ctx,
        callback: *const fn (Ctx, *const OutboxJob) anyerror!void,
    ) !void {
        if (self.each_job_fn) |f| {
            if (self.ptr) |ptr| {
                const Box = struct {
                    ctx: Ctx,
                    callback: *const fn (Ctx, *const OutboxJob) anyerror!void,
                    fn invoke(raw: *anyopaque, job: *const OutboxJob) anyerror!void {
                        const box: *@This() = @ptrCast(@alignCast(raw));
                        return box.callback(box.ctx, job);
                    }
                };
                var box = Box{ .ctx = ctx, .callback = callback };
                return f(ptr, Box.invoke, @ptrCast(&box));
            }
        }
    }
};

pub const QuotaConfig = struct {
    capacity_bytes: u64 = 0,
    reserved_db_bytes: u64 = 0,
    warn_bytes: u64 = 0,
};

pub const QuotaState = struct {
    capacity_bytes: u64 = 0,
    reserved_db_bytes: u64 = 0,
    used_bytes: u64 = 0,
    warn_bytes: u64 = 0,
    paused: bool = false,
    paused_remaining_bytes: u64 = 0,
    alerts: u64 = 0,

    /// Bytes still available for new archive creation while keeping the
    /// reserved database capacity untouched.
    pub fn remainingBeforeReserve(self: *const QuotaState) u64 {
        // Zero capacity means "no quota configured": unlimited.
        if (self.capacity_bytes == 0) return std.math.maxInt(u64);
        return self.capacity_bytes -| self.used_bytes -| self.reserved_db_bytes;
    }

    pub fn canSeal(self: *const QuotaState, projected_bytes: u64) bool {
        return !self.paused and projected_bytes <= self.remainingBeforeReserve();
    }

    pub fn noteBytes(self: *QuotaState, bytes: u64) void {
        self.used_bytes +|= bytes;
        if (self.capacity_bytes != 0 and self.remainingBeforeReserve() <= self.warn_bytes) self.pause();
    }

    pub fn pause(self: *QuotaState) void {
        if (!self.paused) {
            self.alerts += 1;
            self.paused_remaining_bytes = self.remainingBeforeReserve();
        }
        self.paused = true;
    }
};

pub const SpoolConfig = struct {
    root_dir: []const u8,
    quota: QuotaConfig = .{},
    /// Global RAM budget for all unsealed streams/days, even without a disk quota.
    max_active_bytes: u64 = 64 * 1024 * 1024,
    clock: clock.Clock = .{},
    outbox: OutboxPort = .{},
    hook: fsutil.Hook = .{},
};

const StreamDay = struct {
    stream: schema.Stream,
    day: [10]u8,
};

const ActivePart = struct {
    bytes: std.ArrayList(u8) = .empty,
    row_count: u64 = 0,
    range_start_seq: u64 = std.math.maxInt(u64),
    range_end_seq: u64 = 0,
    /// After rename, only immutable metadata is retained until outbox ack.
    pending: ?SealedJob = null,
};

pub const SealedJob = struct {
    allocator: std.mem.Allocator,
    id: []u8,
    stream: []u8,
    day_utc: []u8,
    part: u32,
    range_start_seq: u64,
    range_end_seq: u64,
    byte_length: u64,
    row_count: u64,
    sha256_hex: [64]u8,
    spool_path: []u8,
    created_utc_ms: u64,
    updated_utc_ms: u64,

    pub fn outbox(self: *const SealedJob) OutboxJob {
        return .{
            .id = self.id,
            .stream = self.stream,
            .day_utc = self.day_utc,
            .part = self.part,
            .range_start_seq = self.range_start_seq,
            .range_end_seq = self.range_end_seq,
            .byte_length = self.byte_length,
            .row_count = self.row_count,
            .sha256_hex = &self.sha256_hex,
            .status = "sealed",
            .spool_path = self.spool_path,
            .receipt_json = null,
            .created_utc_ms = self.created_utc_ms,
            .updated_utc_ms = self.updated_utc_ms,
        };
    }

    pub fn deinit(self: *SealedJob) void {
        self.allocator.free(self.id);
        self.allocator.free(self.stream);
        self.allocator.free(self.day_utc);
        self.allocator.free(self.spool_path);
        self.* = undefined;
    }
};

const ParsedName = struct {
    stream: schema.Stream,
    day: [10]u8,
    part: u32,
};

/// Parses `stream__YYYY-MM-DD__part-NNNN.jsonl` spool file names.
fn parseSealedName(name: []const u8) ?ParsedName {
    const suffix = ".jsonl";
    if (name.len <= suffix.len or !std.mem.endsWith(u8, name, suffix)) return null;
    const stem = name[0 .. name.len - suffix.len];
    var it = std.mem.splitSequence(u8, stem, "__");
    const stream_name = it.next() orelse return null;
    const day_token = it.next() orelse return null;
    const part_token = it.next() orelse return null;
    const stream = schema.streamFromName(stream_name) orelse return null;
    if (schema.parseDayUtc(day_token) == null or it.next() != null) return null;
    const day: [10]u8 = day_token[0..10].*;
    if (!std.mem.startsWith(u8, part_token, "part-")) return null;
    const part = std.fmt.parseInt(u32, part_token["part-".len..], 10) catch return null;
    if (part == 0) return null;
    return .{ .stream = stream, .day = day, .part = part };
}

const FileMetadata = struct {
    size: u64,
    rows: u64,
    sha256_hex: [64]u8,
};

fn inspectFile(io: std.Io, dir: std.Io.Dir, name: []const u8) !FileMetadata {
    const file = try dir.openFile(io, name, .{ .follow_symlinks = false });
    defer file.close(io);
    var digest = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [16 * 1024]u8 = undefined;
    var size: u64 = 0;
    var rows: u64 = 0;
    while (true) {
        const n = try file.readPositional(io, &.{buf[0..]}, size);
        if (n == 0) break;
        size += n;
        digest.update(buf[0..n]);
        for (buf[0..n]) |byte| {
            if (byte == '\n') rows += 1;
        }
    }
    var hash: [32]u8 = undefined;
    digest.final(&hash);
    return .{ .size = size, .rows = rows, .sha256_hex = std.fmt.bytesToHex(hash, .lower) };
}

pub const Spool = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config: SpoolConfig,
    root_dir_owned: []u8,
    quota: QuotaState,
    sealed_max: std.AutoHashMap(StreamDay, u32),
    active: std.AutoHashMap(StreamDay, ActivePart),
    active_bytes: u64 = 0,
    scratch: std.Io.Writer.Allocating,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, config: SpoolConfig) !Spool {
        _ = try std.Io.Dir.cwd().createDirPath(io, config.root_dir);
        const owned_root = try allocator.dupe(u8, config.root_dir);
        var owned_config = config;
        owned_config.root_dir = owned_root;
        var self = Spool{
            .allocator = allocator,
            .io = io,
            .config = owned_config,
            .root_dir_owned = owned_root,
            .quota = .{
                .capacity_bytes = config.quota.capacity_bytes,
                .reserved_db_bytes = config.quota.reserved_db_bytes,
                .warn_bytes = config.quota.warn_bytes,
            },
            .sealed_max = std.AutoHashMap(StreamDay, u32).init(allocator),
            .active = std.AutoHashMap(StreamDay, ActivePart).init(allocator),
            .scratch = .init(allocator),
        };
        errdefer self.deinit();
        try self.refreshQuota();
        return self;
    }

    pub fn deinit(self: *Spool) void {
        var it = self.active.valueIterator();
        while (it.next()) |part| {
            part.bytes.deinit(self.allocator);
            if (part.pending) |*job| job.deinit();
        }
        self.scratch.deinit();
        self.active.deinit();
        self.sealed_max.deinit();
        self.allocator.free(self.root_dir_owned);
        self.* = undefined;
    }

    /// Reconcile actual disk use independently of whether a file has an
    /// outbox row. A failed scan never resets the previous usage estimate.
    pub fn refreshQuota(self: *Spool) !void {
        var dir = try std.Io.Dir.cwd().openDir(self.io, self.config.root_dir, .{ .iterate = true });
        defer dir.close(self.io);
        var iter = dir.iterate();
        var used: u64 = 0;
        while (try iter.next(self.io)) |entry| {
            if (entry.kind != .file) continue;
            const parsed = parseSealedName(entry.name) orelse continue;
            const stat = try dir.statFile(self.io, entry.name, .{ .follow_symlinks = false });
            used +|= stat.size;
            const key = StreamDay{ .stream = parsed.stream, .day = parsed.day };
            const max_part = (try self.sealed_max.getOrPutValue(key, 0)).value_ptr;
            max_part.* = @max(max_part.*, parsed.part);
        }
        self.quota.used_bytes = used;
        const remaining = self.quota.remainingBeforeReserve();
        if (remaining > self.quota.paused_remaining_bytes and remaining > self.quota.warn_bytes)
            self.quota.paused = false;
        if (self.quota.capacity_bytes != 0 and remaining <= self.quota.warn_bytes) self.quota.pause();
    }

    /// Appends one record to the active part for its UTC day. Records for a
    /// day that was already sealed open the next numbered correction part.
    pub fn append(self: *Spool, stream: schema.Stream, record: schema.Record, source_seq: u64) !void {
        if (self.quota.paused) return error.QuotaPressure;
        // Bound raw input before growing the reusable serializer. Escaping may
        // expand it; the final encoded line is checked independently below.
        const text_len = if (record.value == .text) record.value.text.len else 0;
        const correlation_len = if (record.correlation) |correlation| correlation.len else 0;
        const raw_bytes = record.event_id.len +| record.device_pseudonym.len +| record.capability_pseudonym.len +|
            record.unit.len +| correlation_len +| text_len;
        if (raw_bytes > schema.max_record_bytes) return error.RecordTooLarge;
        self.scratch.writer.end = 0;
        try schema.writeRecord(&self.scratch.writer, record);
        try self.appendLine(.{ .stream = stream, .day = schema.utcDayString(record.ts_utc_ms) }, self.scratch.written(), source_seq);
    }

    /// Appends a pre-serialized JSONL line to the active part for the given
    /// UTC day. Used by the operations dataset, whose summary schema differs
    /// from cold records but shares sealing, quotas and correction parts.
    pub fn appendRaw(self: *Spool, stream: schema.Stream, day_utc: [10]u8, line: []const u8, source_seq: u64) !void {
        if (self.quota.paused) return error.QuotaPressure;
        if (line.len > schema.max_record_bytes) return error.RecordTooLarge;
        if (line.len == 0 or std.mem.findScalar(u8, line, '\n') != null or schema.parseDayUtc(&day_utc) == null)
            return error.InvalidRecord;
        try self.appendLine(.{ .stream = stream, .day = day_utc }, line, source_seq);
    }

    fn appendLine(self: *Spool, key: StreamDay, line: []const u8, source_seq: u64) !void {
        if (line.len > schema.max_record_bytes) return error.RecordTooLarge;
        const added = line.len + 1;
        if (added > self.quota.remainingBeforeReserve() -| self.active_bytes) {
            self.quota.pause();
            return error.QuotaPressure;
        }
        if (added > self.config.max_active_bytes -| self.active_bytes) return error.ActiveLimitExceeded;
        const entry = try self.active.getOrPut(key);
        const builder = entry.value_ptr;
        if (!entry.found_existing) builder.* = .{};
        errdefer if (!entry.found_existing) {
            _ = self.active.remove(key);
        };
        if (builder.pending != null) return error.SealPending;
        try builder.bytes.ensureUnusedCapacity(self.allocator, added);
        builder.bytes.appendSliceAssumeCapacity(line);
        builder.bytes.appendAssumeCapacity('\n');
        self.active_bytes += added;

        builder.row_count += 1;
        builder.range_start_seq = @min(builder.range_start_seq, source_seq);
        builder.range_end_seq = @max(builder.range_end_seq, source_seq);
    }

    /// Roll back an incomplete in-memory ingestion batch. A renamed file can
    /// only be acknowledged, never discarded or appended to.
    pub fn discardActive(self: *Spool, stream: schema.Stream, day: [10]u8) void {
        const key = StreamDay{ .stream = stream, .day = day };
        const part = self.active.getPtr(key) orelse return;
        if (part.pending != null) return;
        self.active_bytes -= part.bytes.items.len;
        part.bytes.deinit(self.allocator);
        _ = self.active.remove(key);
    }

    fn prepareJob(self: *Spool, key: StreamDay, part: u32, builder: *const ActivePart) !SealedJob {
        const id = try std.fmt.allocPrint(self.allocator, "{s}__{s}__part-{d:0>4}.jsonl", .{
            key.stream.name(), &key.day, part,
        });
        errdefer self.allocator.free(id);
        const stream = try self.allocator.dupe(u8, key.stream.name());
        errdefer self.allocator.free(stream);
        const day = try self.allocator.dupe(u8, &key.day);
        errdefer self.allocator.free(day);
        const path = try std.fs.path.join(self.allocator, &.{ self.config.root_dir, id });
        const now = self.config.clock.nowMs();
        return .{
            .allocator = self.allocator,
            .id = id,
            .stream = stream,
            .day_utc = day,
            .part = part,
            .range_start_seq = builder.range_start_seq,
            .range_end_seq = builder.range_end_seq,
            .byte_length = builder.bytes.items.len,
            .row_count = builder.row_count,
            .sha256_hex = schema.sha256(builder.bytes.items),
            .spool_path = path,
            .created_utc_ms = now,
            .updated_utc_ms = now,
        };
    }

    fn resumePending(self: *Spool, dir: std.Io.Dir, job: *const SealedJob) !void {
        const meta = try inspectFile(self.io, dir, job.id);
        if (meta.size != job.byte_length or !std.mem.eql(u8, &meta.sha256_hex, &job.sha256_hex))
            return error.SourceDigestMismatch;
        // Also handles a failure between rename and the directory sync.
        try fsutil.syncDirectoryHandle(dir);
        if (!try self.config.outbox.hasPath(job.spool_path)) try self.config.outbox.putJob(&job.outbox());
    }

    /// Prepare all fallible metadata before the rename. Once visible, the
    /// immutable part owns its quota and sequence range, even if putJob fails.
    pub fn seal(self: *Spool, stream: schema.Stream, day_utc: [10]u8) !?SealedJob {
        const key = StreamDay{ .stream = stream, .day = day_utc };
        const builder = self.active.getPtr(key) orelse return null;
        if (builder.pending) |*job| {
            var dir = try std.Io.Dir.cwd().openDir(self.io, self.config.root_dir, .{ .iterate = true });
            defer dir.close(self.io);
            try self.resumePending(dir, job);
        } else {
            if (!self.quota.canSeal(builder.bytes.items.len)) {
                self.quota.pause();
                return error.QuotaPressure;
            }
            const last = (try self.sealed_max.getOrPutValue(key, 0)).value_ptr;
            if (last.* == std.math.maxInt(u32)) return error.PartLimitExceeded;
            var job = try self.prepareJob(key, last.* + 1, builder);
            var renamed = false;
            var sync_error: ?anyerror = null;
            fsutil.atomicWrite(self.io, self.config.root_dir, job.id, builder.bytes.items, .{
                .hook = self.config.hook,
                .overwrite = false,
                .renamed = &renamed,
            }) catch |err| {
                if (!renamed) {
                    job.deinit();
                    return err;
                }
                sync_error = err;
            };
            last.* = job.part;
            self.active_bytes -= job.byte_length;
            self.quota.noteBytes(job.byte_length);
            builder.bytes.deinit(self.allocator);
            builder.bytes = .empty;
            builder.pending = job;
            if (sync_error) |err| return err;
            try self.config.outbox.putJob(&job.outbox());
        }
        const sealed = builder.pending.?;
        _ = self.active.remove(key);
        return sealed;
    }

    /// Idempotent recovery of orphan temp files, sealed files whose outbox
    /// job is missing, and outbox jobs whose spool file vanished.
    pub fn recoverOrphans(self: *Spool) !void {
        try self.refreshQuota();
        var dir = try std.Io.Dir.cwd().openDir(self.io, self.config.root_dir, .{ .iterate = true });
        defer dir.close(self.io);
        var iter = dir.iterate();
        const now = self.config.clock.nowMs();

        while (try iter.next(self.io)) |entry| {
            if (entry.kind != .file) continue;
            if (std.mem.endsWith(u8, entry.name, ".tmp")) {
                fsutil.removeTempFile(self.io, self.config.root_dir, entry.name);
                continue;
            }
            const parsed = parseSealedName(entry.name) orelse continue;
            const key = StreamDay{ .stream = parsed.stream, .day = parsed.day };
            if (self.active.getPtr(key)) |part| {
                if (part.pending) |*pending| {
                    if (std.mem.eql(u8, pending.id, entry.name)) {
                        try self.resumePending(dir, pending);
                        continue;
                    }
                }
            }
            const full_path = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{
                self.config.root_dir, entry.name,
            });
            defer self.allocator.free(full_path);

            if (try self.config.outbox.hasPath(full_path)) continue;
            const meta = try inspectFile(self.io, dir, entry.name);

            const job = OutboxJob{
                .id = entry.name,
                .stream = parsed.stream.name(),
                .day_utc = &parsed.day,
                .part = parsed.part,
                .range_start_seq = 0,
                .range_end_seq = 0,
                .byte_length = meta.size,
                .row_count = meta.rows,
                .sha256_hex = &meta.sha256_hex,
                .status = "sealed",
                .spool_path = full_path,
                .created_utc_ms = now,
                .updated_utc_ms = now,
            };
            try self.config.outbox.putJob(&job);
        }

        // Outbox jobs whose spool file vanished are flagged, never deleted.
        const Ctx = struct {
            spool: *Spool,
            now: u64,
        };
        const ctx = Ctx{ .spool = self, .now = now };
        const Check = struct {
            fn run(c: Ctx, job: *const OutboxJob) !void {
                if (job.spool_path.len == 0) return;
                if (!std.mem.eql(u8, job.status, "sealed") and !std.mem.eql(u8, job.status, "uploading")) return;
                const stat = std.Io.Dir.cwd().statFile(c.spool.io, job.spool_path, .{}) catch null;
                if (stat == null) try c.spool.config.outbox.markMissing(job.id, c.now);
            }
        };
        try self.config.outbox.eachJob(Ctx, ctx, Check.run);
    }
};

