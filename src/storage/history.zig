const std = @import("std");
const home = @import("home");
const sqlite = @import("sqlite.zig");

pub const hour_ms: u64 = 60 * 60 * 1000;
pub const day_ms: u64 = 24 * hour_ms;
/// Command deduplication records are retained for at least this long even when
/// a caller configures a shorter semantic-history retention window.
pub const command_min_retention_ms: u64 = 24 * hour_ms;
pub const max_rows: usize = 2_000;
pub const default_purge_batch: usize = 500;
pub const max_purge_batch: usize = 10_000;
pub const default_build_buckets: u32 = 128;
pub const max_build_buckets: u32 = 1_024;

pub const Error = sqlite.Error || error{
    InvalidArgument,
    InvalidCursor,
    InvalidResolution,
};

pub const Resolution = enum {
    raw,
    hourly,
    daily,

    pub fn parse(text: []const u8) Error!Resolution {
        if (std.mem.eql(u8, text, "raw")) return .raw;
        if (std.mem.eql(u8, text, "hourly") or
            std.mem.eql(u8, text, "hour") or
            std.mem.eql(u8, text, "1h")) return .hourly;
        if (std.mem.eql(u8, text, "daily") or
            std.mem.eql(u8, text, "day") or
            std.mem.eql(u8, text, "1d")) return .daily;
        return error.InvalidResolution;
    }

    pub fn name(self: Resolution) []const u8 {
        return @tagName(self);
    }

    pub fn bucketMs(self: Resolution) Error!u64 {
        return switch (self) {
            .raw => error.InvalidArgument,
            .hourly => hour_ms,
            .daily => day_ms,
        };
    }
};

pub fn bucketStart(resolution: Resolution, utc_ms: u64) Error!u64 {
    const width = try resolution.bucketMs();
    return (utc_ms / width) * width;
}

pub fn bucketEnd(resolution: Resolution, start_utc_ms: u64) Error!u64 {
    const width = try resolution.bucketMs();
    return std.math.add(u64, start_utc_ms, width) catch return error.InvalidArgument;
}

pub const Sample = struct {
    observed_utc_ms: u64,
    sequence: u64 = 0,
    value: home.Value,
    quality: home.Quality = .confirmed,
    source: home.Source = .driver,
};

pub const MetricClass = enum { gauge, binary, cumulative, latest };

pub fn classifyKind(kind: home.Kind) MetricClass {
    return switch (kind) {
        .energy, .energy_returned => .cumulative,
        .power, .motion, .contact, .wrinkle_prevention, .sanitize, .machine_remote_control => .binary,
        .rgb, .climate_mode, .fan_mode, .button, .cover_action, .machine_state, .machine_action, .device_status, .wan_status, .port_state, .recording_state, .event => .latest,
        .client_count, .link_speed => .gauge,
        else => .gauge,
    };
}

pub const Summary = struct {
    capability_id: home.PublicId,
    resolution: Resolution,
    bucket_start_utc_ms: u64,
    bucket_end_utc_ms: u64,
    sample_count: u64,
    coverage_ms: u64,
    average: ?f64,
    min_value: ?i64,
    max_value: ?i64,
    duration_true_ms: u64,
    duration_false_ms: u64,
    delta_value: ?i64,
    reset_count: u64,
    last_value: home.Value,
    quality: home.Quality,
    source: home.Source,

    pub fn deinit(self: *Summary, allocator: std.mem.Allocator) void {
        freeValue(allocator, self.last_value);
        self.last_value = .{ .trigger = {} };
    }
};

const Accumulator = struct {
    allocator: std.mem.Allocator,
    capability_id: home.PublicId,
    kind: home.Kind,
    class: MetricClass,
    resolution: Resolution,
    bucket_start_utc_ms: u64,
    bucket_end_utc_ms: u64,
    effective_end_utc_ms: u64,
    sample_count: u64 = 0,
    last_sample_utc_ms: u64 = 0,
    coverage_ms: u64 = 0,
    weighted_sum: i128 = 0,
    min_value: ?i64 = null,
    max_value: ?i64 = null,
    duration_true_ms: u64 = 0,
    duration_false_ms: u64 = 0,
    delta_total: i128 = 0,
    reset_count: u64 = 0,
    has_current: bool = false,
    current_is_bool: bool = false,
    current_bool: bool = false,
    current_int: i64 = 0,
    seg_start_utc_ms: u64,
    prev_meter: ?i64 = null,
    last_value: ?home.Value = null,
    quality: home.Quality = .unknown,
    source: home.Source = .unknown,

    fn init(
        allocator: std.mem.Allocator,
        capability_id: home.PublicId,
        kind: home.Kind,
        resolution: Resolution,
        bucket_start_utc_ms: u64,
        bucket_end_utc_ms: u64,
        effective_end_utc_ms: u64,
    ) Accumulator {
        return .{
            .allocator = allocator,
            .capability_id = capability_id,
            .kind = kind,
            .class = classifyKind(kind),
            .resolution = resolution,
            .bucket_start_utc_ms = bucket_start_utc_ms,
            .bucket_end_utc_ms = bucket_end_utc_ms,
            .effective_end_utc_ms = effective_end_utc_ms,
            .seg_start_utc_ms = bucket_start_utc_ms,
        };
    }

    fn deinit(self: *Accumulator) void {
        if (self.last_value) |value| {
            freeValue(self.allocator, value);
            self.last_value = null;
        }
    }

    fn setPrior(self: *Accumulator, sample: Sample) void {
        if (sample.observed_utc_ms >= self.bucket_start_utc_ms) return;
        switch (self.class) {
            .gauge => switch (sample.value) {
                .integer => |v| {
                    self.has_current = true;
                    self.current_is_bool = false;
                    self.current_int = v;
                    self.seg_start_utc_ms = self.bucket_start_utc_ms;
                },
                else => {},
            },
            .binary => switch (sample.value) {
                .boolean => |b| {
                    self.has_current = true;
                    self.current_is_bool = true;
                    self.current_bool = b;
                    self.seg_start_utc_ms = self.bucket_start_utc_ms;
                },
                else => {},
            },
            .cumulative => switch (sample.value) {
                .integer => |v| self.prev_meter = v,
                else => {},
            },
            .latest => {},
        }
    }

    fn closeSegment(self: *Accumulator, dur_ms: u64) void {
        if (dur_ms == 0 or !self.has_current) return;
        const dur: i128 = @intCast(dur_ms);
        switch (self.class) {
            .gauge => {
                if (!self.current_is_bool) {
                    self.weighted_sum += @as(i128, self.current_int) * dur;
                    self.coverage_ms += dur_ms;
                }
            },
            .binary => {
                if (self.current_is_bool) {
                    if (self.current_bool) {
                        self.duration_true_ms += dur_ms;
                    } else {
                        self.duration_false_ms += dur_ms;
                    }
                    self.coverage_ms += dur_ms;
                }
            },
            else => {},
        }
    }

    fn advanceTo(self: *Accumulator, timestamp_utc_ms: u64) void {
        const at = @min(timestamp_utc_ms, self.effective_end_utc_ms);
        if (at > self.seg_start_utc_ms) {
            self.closeSegment(at - self.seg_start_utc_ms);
            self.seg_start_utc_ms = at;
        }
    }

    fn setLast(self: *Accumulator, sample: Sample) Error!void {
        var owned = sample.value;
        switch (sample.value) {
            .symbol => |symbol| {
                owned = .{ .symbol = self.allocator.dupe(u8, symbol) catch return error.OutOfMemory };
            },
            else => {},
        }
        if (self.last_value) |old| freeValue(self.allocator, old);
        self.last_value = owned;
        self.quality = sample.quality;
        self.source = sample.source;
    }

    fn add(self: *Accumulator, sample: Sample) Error!void {
        if (sample.observed_utc_ms < self.bucket_start_utc_ms) return;
        if (sample.observed_utc_ms >= self.bucket_end_utc_ms) return;
        if (sample.observed_utc_ms > self.effective_end_utc_ms) return;

        const t = sample.observed_utc_ms;

        switch (self.class) {
            .gauge => self.advanceTo(t),
            .binary => self.advanceTo(t),
            else => {},
        }

        try self.setLast(sample);
        self.sample_count += 1;
        self.last_sample_utc_ms = t;

        switch (sample.value) {
            .integer => |v| {
                if (self.class == .gauge or self.class == .cumulative) {
                    self.min_value = if (self.min_value) |m| @min(m, v) else v;
                    self.max_value = if (self.max_value) |m| @max(m, v) else v;
                }
            },
            else => {},
        }

        switch (self.class) {
            .gauge => {
                switch (sample.value) {
                    .integer => |v| {
                        self.has_current = true;
                        self.current_is_bool = false;
                        self.current_int = v;
                    },
                    else => {
                        self.has_current = false;
                    },
                }
                self.seg_start_utc_ms = @max(self.seg_start_utc_ms, @min(t, self.effective_end_utc_ms));
            },
            .binary => {
                switch (sample.value) {
                    .boolean => |b| {
                        self.has_current = true;
                        self.current_is_bool = true;
                        self.current_bool = b;
                    },
                    else => {
                        self.has_current = false;
                    },
                }
                self.seg_start_utc_ms = @max(self.seg_start_utc_ms, @min(t, self.effective_end_utc_ms));
            },
            .cumulative => {
                switch (sample.value) {
                    .integer => |v| {
                        if (self.prev_meter) |prev| {
                            if (v >= prev) {
                                self.delta_total += @as(i128, v) - @as(i128, prev);
                            } else {
                                self.reset_count += 1;
                                if (v > 0) self.delta_total += v;
                            }
                        }
                        self.prev_meter = v;
                    },
                    else => {},
                }
            },
            .latest => {},
        }
    }

    fn takeSummary(self: *Accumulator) Error!?Summary {
        if (self.sample_count == 0) return null;
        self.advanceTo(self.effective_end_utc_ms);
        const last_value = self.last_value orelse return error.InvalidArgument;

        var average: ?f64 = null;
        var delta_value: ?i64 = null;
        switch (self.class) {
            .gauge => {
                if (self.coverage_ms > 0) {
                    average = @as(f64, @floatFromInt(self.weighted_sum)) /
                        @as(f64, @floatFromInt(self.coverage_ms));
                } else switch (last_value) {
                    .integer => |v| average = @floatFromInt(v),
                    else => {},
                }
            },
            .cumulative => delta_value = clampI128ToI64(self.delta_total),
            else => {},
        }

        self.last_value = null;
        return .{
            .capability_id = self.capability_id,
            .resolution = self.resolution,
            .bucket_start_utc_ms = self.bucket_start_utc_ms,
            .bucket_end_utc_ms = self.bucket_end_utc_ms,
            .sample_count = self.sample_count,
            .coverage_ms = self.coverage_ms,
            .average = average,
            .min_value = self.min_value,
            .max_value = self.max_value,
            .duration_true_ms = self.duration_true_ms,
            .duration_false_ms = self.duration_false_ms,
            .delta_value = delta_value,
            .reset_count = self.reset_count,
            .last_value = last_value,
            .quality = self.quality,
            .source = self.source,
        };
    }
};

fn clampI128ToI64(value: i128) i64 {
    if (value > std.math.maxInt(i64)) return std.math.maxInt(i64);
    if (value < std.math.minInt(i64)) return std.math.minInt(i64);
    return @intCast(value);
}

fn averageToMicros(average: ?f64) ?i64 {
    const value = average orelse return null;
    if (!std.math.isFinite(value)) return null;
    const scaled = value * 1_000_000.0;
    if (scaled >= @as(f64, @floatFromInt(std.math.maxInt(i64)))) return std.math.maxInt(i64);
    if (scaled <= @as(f64, @floatFromInt(std.math.minInt(i64)))) return std.math.minInt(i64);
    return @intFromFloat(@round(scaled));
}

fn microsToRoundedInt(micros: i64) i64 {
    const signed: i128 = micros;
    const absolute = if (signed < 0) -signed else signed;
    const rounded = @divTrunc(absolute + 500_000, 1_000_000);
    const result = if (signed < 0) -rounded else rounded;
    return clampI128ToI64(result);
}

pub fn aggregateSamples(
    allocator: std.mem.Allocator,
    capability_id: home.PublicId,
    kind: home.Kind,
    resolution: Resolution,
    bucket_start_utc_ms: u64,
    prior: ?Sample,
    samples: []const Sample,
    now_ms: u64,
) Error!?Summary {
    const width = try resolution.bucketMs();
    const end = std.math.add(u64, bucket_start_utc_ms, width) catch return error.InvalidArgument;
    const capped = if (now_ms == 0) end else @min(end, now_ms);
    const effective_end = if (capped < bucket_start_utc_ms) bucket_start_utc_ms else capped;

    var acc = Accumulator.init(
        allocator,
        capability_id,
        kind,
        resolution,
        bucket_start_utc_ms,
        end,
        effective_end,
    );
    defer acc.deinit();
    if (prior) |p| acc.setPrior(p);
    for (samples) |sample| try acc.add(sample);
    return try acc.takeSummary();
}

pub const Row = struct {
    capability_id: home.PublicId,
    observed_utc_ms: u64,
    value: home.Value,
    quality: home.Quality,
    source: home.Source,
    unit: home.Unit,
    coverage_ms: ?u64 = null,
    sample_count: ?u64 = null,
    average: ?f64 = null,
    duration_true_ms: ?u64 = null,
    duration_false_ms: ?u64 = null,
    delta: ?i64 = null,
    reset_count: ?u64 = null,
};

pub const Query = struct {
    capability_id: home.PublicId,
    start_utc_ms: u64,
    end_utc_ms: u64,
    resolution: Resolution = .raw,
    /// Return the last sample in each UTC bucket instead of a metric aggregate.
    /// Raw cursors keep their sequence tie-breaker; bucket cursors name a bucket.
    last_sample_bucket_ms: ?u64 = null,
    cursor: ?[]const u8 = null,
    limit: usize = max_rows,
};

pub const QueryResult = struct {
    rows: []Row,
    next_cursor: ?[]u8 = null,

    pub fn deinit(self: *QueryResult, allocator: std.mem.Allocator) void {
        for (self.rows) |row| freeValue(allocator, row.value);
        allocator.free(self.rows);
        if (self.next_cursor) |cursor| allocator.free(cursor);
        self.* = .{ .rows = &.{}, .next_cursor = null };
    }
};

pub const BuildOptions = struct {
    now_ms: u64 = 0,
    max_buckets: u32 = default_build_buckets,
    capability_id: ?home.PublicId = null,
    resolution: ?Resolution = null,
    range_start_utc_ms: ?u64 = null,
    range_end_utc_ms: ?u64 = null,
};

pub const BuildReport = struct {
    buckets_processed: u32 = 0,
    summaries_written: u64 = 0,
    samples_read: u64 = 0,
    dirty_cleared: u64 = 0,
    has_more: bool = false,
    max_buckets: u32 = 0,
};

pub const RetentionPolicy = struct {
    raw_ms: u64 = 30 * day_ms,
    hourly_ms: u64 = 365 * day_ms,
    daily_ms: u64 = 365 * day_ms,
    semantic_ms: u64 = 90 * day_ms,
};

pub const PurgeOptions = struct {
    now_ms: u64,
    retention: RetentionPolicy = .{},
    batch_size: usize = default_purge_batch,
};

pub const PurgeReport = struct {
    raw_deleted: u64 = 0,
    hourly_deleted: u64 = 0,
    daily_deleted: u64 = 0,
    events_deleted: u64 = 0,
    commands_deleted: u64 = 0,
    semantic_deleted: u64 = 0,
    total_deleted: u64 = 0,
    has_more: bool = false,
    batch_size: u32 = 0,
    raw_cutoff_utc_ms: u64 = 0,
    summary_cutoff_utc_ms: u64 = 0,
    semantic_cutoff_utc_ms: u64 = 0,
};

pub const Stats = struct {
    raw_rows: u64 = 0,
    raw_oldest_utc_ms: ?u64 = null,
    raw_newest_utc_ms: ?u64 = null,
    hourly_summaries: u64 = 0,
    hourly_oldest_utc_ms: ?u64 = null,
    hourly_newest_utc_ms: ?u64 = null,
    daily_summaries: u64 = 0,
    daily_oldest_utc_ms: ?u64 = null,
    daily_newest_utc_ms: ?u64 = null,
    semantic_events: u64 = 0,
    semantic_oldest_utc_ms: ?u64 = null,
    semantic_newest_utc_ms: ?u64 = null,
    commands: u64 = 0,
    commands_oldest_utc_ms: ?u64 = null,
    commands_newest_utc_ms: ?u64 = null,
    semantic_rows: u64 = 0,
    semantic_rows_oldest_utc_ms: ?u64 = null,
    semantic_rows_newest_utc_ms: ?u64 = null,
    dirty_buckets: u64 = 0,
    purge_runs: u64 = 0,
    purged_raw_rows: u64 = 0,
    purged_summary_rows: u64 = 0,
    purged_semantic_rows: u64 = 0,
    summary_rebuilds: u64 = 0,
    last_purge_utc_ms: u64 = 0,
    last_build_utc_ms: u64 = 0,
};

// ---------------------------------------------------------------------------
// SQLite helpers
// ---------------------------------------------------------------------------

fn validateTimestamp(value: u64) Error!void {
    if (value > std.math.maxInt(i64)) return error.InvalidArgument;
}

fn colU64(stmt: *sqlite.Stmt, idx: c_int) Error!u64 {
    const value = stmt.columnInt(idx);
    if (value < 0) return error.SqliteError;
    return @intCast(value);
}

fn colOptionalU64(stmt: *sqlite.Stmt, idx: c_int) Error!?u64 {
    if (stmt.columnIsNull(idx)) return null;
    return try colU64(stmt, idx);
}

fn colOptionalI64(stmt: *sqlite.Stmt, idx: c_int) Error!?i64 {
    if (stmt.columnIsNull(idx)) return null;
    return stmt.columnInt(idx);
}

fn bindOptionalI64(stmt: *sqlite.Stmt, idx: c_int, value: ?i64) Error!void {
    if (value) |v| {
        try stmt.bindInt(idx, v);
    } else {
        try stmt.bindNull(idx);
    }
}

fn bindId(stmt: *sqlite.Stmt, idx: c_int, id: home.PublicId) Error!void {
    try stmt.bindBlob(idx, &id.bytes);
}

fn bindValueFields(stmt: *sqlite.Stmt, start: c_int, value: home.Value) Error!void {
    switch (value) {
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
        .rgb => |rgb| {
            try stmt.bindText(start, "rgb");
            try stmt.bindNull(start + 1);
            try stmt.bindNull(start + 2);
            try stmt.bindNull(start + 3);
            try stmt.bindBlob(start + 4, &rgb);
        },
        .trigger => {
            try stmt.bindText(start, "trigger");
            try stmt.bindNull(start + 1);
            try stmt.bindNull(start + 2);
            try stmt.bindNull(start + 3);
            try stmt.bindNull(start + 4);
        },
    }
}

fn decodeValueCols(stmt: *sqlite.Stmt, start: c_int, allocator: std.mem.Allocator) Error!home.Value {
    const kind = stmt.columnText(start) orelse return error.SqliteError;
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

fn freeValue(allocator: std.mem.Allocator, value: home.Value) void {
    switch (value) {
        .symbol => |symbol| allocator.free(symbol),
        else => {},
    }
}

fn parseQuality(text: ?[]const u8) Error!home.Quality {
    const value = text orelse return error.SqliteError;
    return std.meta.stringToEnum(home.Quality, value) orelse error.SqliteError;
}

fn parseSource(text: ?[]const u8) Error!home.Source {
    const value = text orelse return error.SqliteError;
    return std.meta.stringToEnum(home.Source, value) orelse error.SqliteError;
}

fn lookupCapabilityKind(db: *sqlite.Db, capability_id: home.PublicId) Error!?home.Kind {
    var stmt = try db.prepare("SELECT kind FROM capabilities WHERE id = ?;");
    defer stmt.finalize();
    try bindId(&stmt, 1, capability_id);
    if (!try stmt.step()) return null;
    return try capabilityKind(&stmt, 0);
}

fn decodeSampleRow(stmt: *sqlite.Stmt, allocator: std.mem.Allocator) Error!Sample {
    const ts = try colU64(stmt, 0);
    const seq = try colU64(stmt, 1);
    const value = try decodeValueCols(stmt, 2, allocator);
    const quality = parseQuality(stmt.columnText(7)) catch |err| {
        freeValue(allocator, value);
        return err;
    };
    const source = parseSource(stmt.columnText(8)) catch |err| {
        freeValue(allocator, value);
        return err;
    };
    return .{
        .observed_utc_ms = ts,
        .sequence = seq,
        .value = value,
        .quality = quality,
        .source = source,
    };
}

// ---------------------------------------------------------------------------
// Dirty tracking and summary building
// ---------------------------------------------------------------------------

pub fn markDirtyOnDb(db: *sqlite.Db, capability_id: home.PublicId, observed_utc_ms: u64, sequence: u64) Error!void {
    try validateTimestamp(observed_utc_ms);
    try markBuckets(db, capability_id, observed_utc_ms, observed_utc_ms);

    // A late sample can also change the prior value of the next occupied
    // bucket, even across a gap. A newer sample in this hour shields it.
    var next = try db.prepareCached(
        \\SELECT observed_utc_ms FROM samples
        \\WHERE capability_id = ? AND (observed_utc_ms, sequence) > (?, ?)
        \\ORDER BY observed_utc_ms, sequence LIMIT 1;
    );
    defer next.finalize();
    try bindId(&next, 1, capability_id);
    try next.bindU64(2, observed_utc_ms);
    try next.bindU64(3, sequence);
    if (try next.step()) {
        const following = try colU64(&next, 0);
        if (following / hour_ms != observed_utc_ms / hour_ms) {
            try markBuckets(db, capability_id, following, observed_utc_ms);
        }
    }
}

fn markBuckets(db: *sqlite.Db, id: home.PublicId, at: u64, changed_at: u64) Error!void {
    // Preserve the earliest change since the last successful build. Later
    // appends in a burst need neither a second marker nor an UPDATE.
    var stmt = try db.prepareCached(
        \\INSERT INTO history_dirty (capability_id, resolution, bucket_start_utc_ms, marked_utc_ms)
        \\VALUES (?1, 'hourly', ?2, ?4), (?1, 'daily', ?3, ?4)
        \\ON CONFLICT(capability_id, resolution, bucket_start_utc_ms) DO UPDATE SET
        \\  marked_utc_ms = excluded.marked_utc_ms
        \\WHERE excluded.marked_utc_ms < history_dirty.marked_utc_ms;
    );
    defer stmt.finalize();
    try bindId(&stmt, 1, id);
    try stmt.bindU64(2, at / hour_ms * hour_ms);
    try stmt.bindU64(3, at / day_ms * day_ms);
    try stmt.bindU64(4, changed_at);
    _ = try stmt.step();
}

const BuildTicket = struct {
    capability_id: home.PublicId,
    resolution: Resolution,
    bucket_start_utc_ms: u64,
    kind: home.Kind,
    dirty_from_utc_ms: ?u64 = null, // explicit ranges always recompute
};

const RebuildOutcome = struct {
    samples_read: u64 = 0,
    wrote: bool = false,
    rebuilt: bool,
    pending_utc_ms: ?u64 = null,
};

/// Writer-local, disposable exact prefixes. No rounded averages or projected
/// durations are fed back into a later build. Eviction just costs a raw scan.
pub const SummaryCache = struct {
    entries: [32]Accumulator = undefined,
    len: usize = 0,
    next: usize = 0,

    pub fn clear(self: *SummaryCache) void {
        self.len = 0;
        self.next = 0;
    }

    fn find(self: *SummaryCache, ticket: BuildTicket) ?*Accumulator {
        for (self.entries[0..self.len]) |*entry| {
            if (entry.bucket_start_utc_ms == ticket.bucket_start_utc_ms and
                entry.resolution == ticket.resolution and entry.capability_id.eql(ticket.capability_id)) return entry;
        }
        return null;
    }

    fn save(self: *SummaryCache, existing: ?*Accumulator, acc: *const Accumulator) void {
        // Never retain an allocated symbol or a pointer to SQLite row data.
        if (acc.last_value == null or acc.last_value.? == .symbol) {
            if (existing) |entry| entry.sample_count = 0;
            return;
        }
        const slot = existing orelse blk: {
            const replacement = &self.entries[self.next];
            self.next = (self.next + 1) % self.entries.len;
            self.len = @min(self.len + 1, self.entries.len);
            break :blk replacement;
        };
        slot.* = acc.*;
    }
};

fn writeSummaryOnDb(db: *sqlite.Db, summary: *const Summary, built_utc_ms: u64) Error!void {
    var stmt = try db.prepareCached(
        \\INSERT INTO history_summaries
        \\  (capability_id, resolution, bucket_start_utc_ms, bucket_end_utc_ms, sample_count,
        \\   coverage_ms, average_micros, min_value, max_value, duration_true_ms,
        \\   duration_false_ms, delta_value, reset_count, last_kind, last_bool, last_int,
        \\   last_symbol, last_rgb, quality, source, built_utc_ms)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(capability_id, resolution, bucket_start_utc_ms) DO UPDATE SET
        \\  bucket_end_utc_ms = excluded.bucket_end_utc_ms,
        \\  sample_count = excluded.sample_count,
        \\  coverage_ms = excluded.coverage_ms,
        \\  average_micros = excluded.average_micros,
        \\  min_value = excluded.min_value,
        \\  max_value = excluded.max_value,
        \\  duration_true_ms = excluded.duration_true_ms,
        \\  duration_false_ms = excluded.duration_false_ms,
        \\  delta_value = excluded.delta_value,
        \\  reset_count = excluded.reset_count,
        \\  last_kind = excluded.last_kind,
        \\  last_bool = excluded.last_bool,
        \\  last_int = excluded.last_int,
        \\  last_symbol = excluded.last_symbol,
        \\  last_rgb = excluded.last_rgb,
        \\  quality = excluded.quality,
        \\  source = excluded.source,
        \\  built_utc_ms = excluded.built_utc_ms;
    );
    defer stmt.finalize();
    try bindId(&stmt, 1, summary.capability_id);
    try stmt.bindText(2, summary.resolution.name());
    try stmt.bindU64(3, summary.bucket_start_utc_ms);
    try stmt.bindU64(4, summary.bucket_end_utc_ms);
    try stmt.bindU64(5, summary.sample_count);
    try stmt.bindU64(6, summary.coverage_ms);
    try bindOptionalI64(&stmt, 7, averageToMicros(summary.average));
    try bindOptionalI64(&stmt, 8, summary.min_value);
    try bindOptionalI64(&stmt, 9, summary.max_value);
    try stmt.bindU64(10, summary.duration_true_ms);
    try stmt.bindU64(11, summary.duration_false_ms);
    try bindOptionalI64(&stmt, 12, summary.delta_value);
    try stmt.bindU64(13, summary.reset_count);
    try bindValueFields(&stmt, 14, summary.last_value);
    try stmt.bindText(19, @tagName(summary.quality));
    try stmt.bindText(20, @tagName(summary.source));
    try stmt.bindU64(21, built_utc_ms);
    _ = try stmt.step();
}

fn rebuildSummaryOnDb(
    db: *sqlite.Db,
    allocator: std.mem.Allocator,
    ticket: BuildTicket,
    cache: *SummaryCache,
    now_ms: u64,
) Error!RebuildOutcome {
    const capability_id = ticket.capability_id;
    const bucket_start_utc_ms = ticket.bucket_start_utc_ms;
    const bucket_end = try bucketEnd(ticket.resolution, bucket_start_utc_ms);
    try validateTimestamp(bucket_start_utc_ms);
    try validateTimestamp(bucket_end);

    const capped = if (now_ms == 0) bucket_end else @min(bucket_end, now_ms);
    const effective_end = if (capped < bucket_start_utc_ms) bucket_start_utc_ms else capped;
    const cached = cache.find(ticket);
    // Strict inequality: corrections or new sequences at the same timestamp
    // must be read back in (observed_utc_ms, sequence) order.
    const extend = if (cached) |entry|
        entry.sample_count != 0 and entry.kind == ticket.kind and
            entry.last_sample_utc_ms <= effective_end and
            (ticket.dirty_from_utc_ms orelse 0) > entry.last_sample_utc_ms
    else
        false;
    var acc = if (extend) cached.?.* else Accumulator.init(
        allocator,
        capability_id,
        ticket.kind,
        ticket.resolution,
        bucket_start_utc_ms,
        bucket_end,
        effective_end,
    );
    acc.effective_end_utc_ms = effective_end;
    defer acc.deinit();

    if (!extend and acc.class != .latest) {
        // The last sample before the bucket establishes the initial
        // value/duration state and the cumulative meter baseline.
        var prior_stmt = try db.prepareCached(
            \\SELECT observed_utc_ms, sequence, value_kind, bool_value, int_value,
            \\       symbol_value, rgb_value, quality, source
            \\FROM samples
            \\WHERE capability_id = ? AND observed_utc_ms < ?
            \\ORDER BY observed_utc_ms DESC, sequence DESC
            \\LIMIT 1;
        );
        defer prior_stmt.finalize();
        try bindId(&prior_stmt, 1, capability_id);
        try prior_stmt.bindU64(2, bucket_start_utc_ms);
        if (try prior_stmt.step()) {
            const prior = try decodeSampleRow(&prior_stmt, allocator);
            defer freeValue(allocator, prior.value);
            acc.setPrior(prior);
        }
    }

    var samples_stmt = try db.prepareCached(
        \\SELECT observed_utc_ms, sequence, value_kind, bool_value, int_value,
        \\       symbol_value, rgb_value, quality, source
        \\FROM samples
        \\WHERE capability_id = ? AND observed_utc_ms >= ? AND observed_utc_ms < ?
        \\ORDER BY observed_utc_ms ASC, sequence ASC;
    );
    defer samples_stmt.finalize();
    try bindId(&samples_stmt, 1, capability_id);
    try samples_stmt.bindU64(2, if (extend) acc.last_sample_utc_ms + 1 else bucket_start_utc_ms);
    try samples_stmt.bindU64(3, bucket_end);

    var result = RebuildOutcome{ .rebuilt = !extend };
    while (try samples_stmt.step()) {
        const at = try colU64(&samples_stmt, 0);
        if (now_ms != 0 and at > now_ms) {
            result.pending_utc_ms = at;
            break;
        }
        const sample = try decodeSampleRow(&samples_stmt, allocator);
        defer freeValue(allocator, sample.value);
        try acc.add(sample);
        result.samples_read += 1;
    }

    // takeSummary projects the last segment to now and transfers last_value.
    // Keep only the exact prefix up to the last actual observation.
    cache.save(cached, &acc);
    const maybe_summary = try acc.takeSummary();
    if (maybe_summary) |summary_initial| {
        var summary = summary_initial;
        defer summary.deinit(allocator);
        try writeSummaryOnDb(db, &summary, now_ms);
        result.wrote = true;
    }
    return result;
}

fn collectRangeTickets(
    db: *sqlite.Db,
    allocator: std.mem.Allocator,
    options: BuildOptions,
    resolution: Resolution,
    remaining: u32,
    tickets: *std.ArrayList(BuildTicket),
    has_more: *bool,
) Error!void {
    if (remaining == 0) return;
    const start = options.range_start_utc_ms orelse 0;
    const end = options.range_end_utc_ms orelse return error.InvalidArgument;
    const width = try resolution.bucketMs();
    const fetch_limit: u64 = @as(u64, remaining) + 1;

    var stmt = try db.prepareCached(
        \\SELECT DISTINCT s.capability_id, (observed_utc_ms / ?) * ? AS bucket, c.kind
        \\FROM samples s JOIN capabilities c ON c.id = s.capability_id
        \\WHERE observed_utc_ms >= ? AND observed_utc_ms < ?
        \\  AND (? IS NULL OR s.capability_id = ?)
        \\ORDER BY bucket ASC, capability_id ASC
        \\LIMIT ?;
    );
    defer stmt.finalize();
    try stmt.bindU64(1, width);
    try stmt.bindU64(2, width);
    try stmt.bindU64(3, start);
    try stmt.bindU64(4, end);
    if (options.capability_id) |cap| {
        const bytes = cap.bytes;
        try stmt.bindBlob(5, &bytes);
        try stmt.bindBlob(6, &bytes);
    } else {
        try stmt.bindNull(5);
        try stmt.bindNull(6);
    }
    try stmt.bindU64(7, fetch_limit);

    var accepted: u32 = 0;
    while (try stmt.step()) {
        if (accepted >= remaining) {
            has_more.* = true;
            break;
        }
        const cap_bytes = try stmt.columnPublicId(0);
        const bucket = try colU64(&stmt, 1);
        try tickets.append(allocator, .{
            .capability_id = .{ .bytes = cap_bytes },
            .resolution = resolution,
            .bucket_start_utc_ms = bucket,
            .kind = try capabilityKind(&stmt, 2),
        });
        accepted += 1;
    }
}

fn capabilityKind(stmt: *sqlite.Stmt, col: c_int) Error!home.Kind {
    const text = stmt.columnText(col) orelse return error.SqliteError;
    return std.meta.stringToEnum(home.Kind, text) orelse error.SqliteError;
}

pub fn buildSummariesOnDb(
    db: *sqlite.Db,
    allocator: std.mem.Allocator,
    options: BuildOptions,
    cache: *SummaryCache,
) Error!BuildReport {
    if (options.max_buckets == 0) return error.InvalidArgument;
    const range_mode = options.range_start_utc_ms != null or options.range_end_utc_ms != null;
    if (range_mode) {
        const start = options.range_start_utc_ms orelse return error.InvalidArgument;
        const end = options.range_end_utc_ms orelse return error.InvalidArgument;
        try validateTimestamp(start);
        try validateTimestamp(end);
        if (start >= end) return error.InvalidArgument;
    }
    if (options.now_ms != 0) try validateTimestamp(options.now_ms);

    const max_buckets: u32 = @min(options.max_buckets, max_build_buckets);
    var report = BuildReport{ .max_buckets = max_buckets };
    var tickets = std.ArrayList(BuildTicket).empty;
    defer tickets.deinit(allocator);

    if (range_mode) {
        if (options.resolution) |resolution| {
            if (resolution == .raw) return error.InvalidArgument;
            try collectRangeTickets(db, allocator, options, resolution, max_buckets, &tickets, &report.has_more);
        } else {
            try collectRangeTickets(db, allocator, options, .hourly, max_buckets, &tickets, &report.has_more);
            const used: u32 = @intCast(@min(tickets.items.len, max_buckets));
            const remaining: u32 = if (report.has_more) 0 else max_buckets - used;
            if (remaining > 0) {
                try collectRangeTickets(db, allocator, options, .daily, remaining, &tickets, &report.has_more);
            } else if (!report.has_more and tickets.items.len >= max_buckets) {
                // Hourly work alone filled the batch; daily aggregates for the
                // same range are still pending.
                report.has_more = true;
            }
        }
    } else {
        const resolution_name: ?[]const u8 = if (options.resolution) |resolution| blk: {
            if (resolution == .raw) return error.InvalidArgument;
            break :blk resolution.name();
        } else null;
        var stmt = try db.prepareCached(
            \\SELECT d.capability_id, d.resolution, d.bucket_start_utc_ms, d.marked_utc_ms, c.kind
            \\FROM history_dirty d JOIN capabilities c ON c.id = d.capability_id
            \\WHERE (? IS NULL OR d.capability_id = ?)
            \\  AND (? IS NULL OR d.resolution = ?)
            \\  AND (?5 = 0 OR (d.marked_utc_ms <= ?5 AND d.bucket_start_utc_ms <= ?5))
            \\ORDER BY d.bucket_start_utc_ms ASC, d.capability_id ASC, d.resolution ASC
            \\LIMIT ?6;
        );
        defer stmt.finalize();
        if (options.capability_id) |cap| {
            const bytes = cap.bytes;
            try stmt.bindBlob(1, &bytes);
            try stmt.bindBlob(2, &bytes);
        } else {
            try stmt.bindNull(1);
            try stmt.bindNull(2);
        }
        if (resolution_name) |name| {
            try stmt.bindText(3, name);
            try stmt.bindText(4, name);
        } else {
            try stmt.bindNull(3);
            try stmt.bindNull(4);
        }
        try stmt.bindU64(5, options.now_ms);
        try stmt.bindU64(6, @as(u64, max_buckets) + 1);
        while (try stmt.step()) {
            if (tickets.items.len >= max_buckets) {
                report.has_more = true;
                break;
            }
            const cap_bytes = try stmt.columnPublicId(0);
            const res_text = stmt.columnText(1) orelse return error.SqliteError;
            const resolution = std.meta.stringToEnum(Resolution, res_text) orelse return error.SqliteError;
            if (resolution == .raw) return error.SqliteError;
            const bucket = try colU64(&stmt, 2);
            try tickets.append(allocator, .{
                .capability_id = .{ .bytes = cap_bytes },
                .resolution = resolution,
                .bucket_start_utc_ms = bucket,
                .dirty_from_utc_ms = try colU64(&stmt, 3),
                .kind = try capabilityKind(&stmt, 4),
            });
        }
    }

    var rebuilds: u64 = 0;
    for (tickets.items) |ticket| {
        const outcome = try rebuildSummaryOnDb(db, allocator, ticket, cache, options.now_ms);
        if (outcome.rebuilt) rebuilds += 1;
        report.buckets_processed += 1;
        report.samples_read += outcome.samples_read;
        if (outcome.wrote) report.summaries_written += 1;

        if (outcome.pending_utc_ms) |next| {
            // A future-dated sample was deliberately excluded. Keep it due
            // across restarts without making it crowd out ready buckets.
            var pending = try db.prepareCached(
                \\INSERT INTO history_dirty (capability_id, resolution, bucket_start_utc_ms, marked_utc_ms)
                \\VALUES (?, ?, ?, ?)
                \\ON CONFLICT(capability_id, resolution, bucket_start_utc_ms) DO UPDATE SET
                \\  marked_utc_ms = excluded.marked_utc_ms;
            );
            defer pending.finalize();
            try bindId(&pending, 1, ticket.capability_id);
            try pending.bindText(2, ticket.resolution.name());
            try pending.bindU64(3, ticket.bucket_start_utc_ms);
            try pending.bindU64(4, next);
            _ = try pending.step();
            continue;
        }
        var del = try db.prepareCached(
            \\DELETE FROM history_dirty
            \\WHERE capability_id = ? AND resolution = ? AND bucket_start_utc_ms = ?;
        );
        defer del.finalize();
        try bindId(&del, 1, ticket.capability_id);
        try del.bindText(2, ticket.resolution.name());
        try del.bindU64(3, ticket.bucket_start_utc_ms);
        _ = try del.step();
        if (db.changes() > 0) report.dirty_cleared += 1;
    }

    var counters = try db.prepareCached(
        \\INSERT INTO history_counters (id, summary_rebuilds, last_build_utc_ms) VALUES (1, ?, ?)
        \\ON CONFLICT(id) DO UPDATE SET
        \\  summary_rebuilds = history_counters.summary_rebuilds + excluded.summary_rebuilds,
        \\  last_build_utc_ms = excluded.last_build_utc_ms;
    );
    defer counters.finalize();
    try counters.bindU64(1, rebuilds);
    try counters.bindU64(2, options.now_ms);
    _ = try counters.step();

    return report;
}

// ---------------------------------------------------------------------------
// Query
// ---------------------------------------------------------------------------

const CursorKey = struct {
    utc_ms: u64,
    sequence: u64 = 0,
};

fn parseCursorU64(text: []const u8) ?u64 {
    if (text.len == 0 or text.len > 20) return null;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
    }
    if (text.len > 1 and text[0] == '0') return null;
    const parsed = std.fmt.parseInt(u64, text, 10) catch return null;
    if (parsed > std.math.maxInt(i64)) return null;
    return parsed;
}

fn parseCursor(text: []const u8, resolution: Resolution) Error!CursorKey {
    const prefix = switch (resolution) {
        .raw => "raw:",
        .hourly => "hourly:",
        .daily => "daily:",
    };
    if (!std.mem.startsWith(u8, text, prefix)) return error.InvalidCursor;
    const rest = text[prefix.len..];
    if (resolution == .raw) {
        const separator = std.mem.indexOfScalar(u8, rest, ':') orelse return error.InvalidCursor;
        const ts = parseCursorU64(rest[0..separator]) orelse return error.InvalidCursor;
        const seq = parseCursorU64(rest[separator + 1 ..]) orelse return error.InvalidCursor;
        return .{ .utc_ms = ts, .sequence = seq };
    }
    const ts = parseCursorU64(rest) orelse return error.InvalidCursor;
    return .{ .utc_ms = ts };
}

fn allocCursor(
    allocator: std.mem.Allocator,
    resolution: Resolution,
    utc_ms: u64,
    sequence: u64,
) Error![]u8 {
    return switch (resolution) {
        .raw => std.fmt.allocPrint(allocator, "raw:{d}:{d}", .{ utc_ms, sequence }) catch return error.OutOfMemory,
        .hourly => std.fmt.allocPrint(allocator, "hourly:{d}", .{utc_ms}) catch return error.OutOfMemory,
        .daily => std.fmt.allocPrint(allocator, "daily:{d}", .{utc_ms}) catch return error.OutOfMemory,
    };
}

fn queryLastSamples(
    db: *sqlite.Db,
    allocator: std.mem.Allocator,
    query: Query,
    width: u64,
    unit: home.Unit,
    limit: usize,
) Error!QueryResult {
    if (query.resolution != .raw) return error.InvalidResolution;
    const summary: ?Resolution = switch (width) {
        60_000, 300_000 => null,
        hour_ms => .hourly,
        day_ms => .daily,
        else => return error.InvalidResolution,
    };
    var lower = query.start_utc_ms;
    if (query.cursor) |text| {
        const prefix = "cursor-";
        if (!std.mem.startsWith(u8, text, prefix)) return error.InvalidCursor;
        const bucket = parseCursorU64(text[prefix.len..]) orelse return error.InvalidCursor;
        if (bucket % width != 0 or bucket > query.end_utc_ms or bucket + width <= lower) return error.InvalidCursor;
        lower = bucket + width;
    }

    // Two index seeks per occupied bucket: find the first sample in range,
    // then the last (timestamp, sequence) within that bucket. Avoid sorting
    // the entire retained series or walking every minute of a sparse range.
    var raw = try db.prepare(
        \\SELECT observed_utc_ms / ?4 * ?4, sequence, value_kind, bool_value, int_value,
        \\       symbol_value, rgb_value, quality, source
        \\FROM samples WHERE capability_id = ?1 AND observed_utc_ms BETWEEN ?2 AND min(?3, (
        \\  SELECT (observed_utc_ms / ?4 + 1) * ?4 - 1 FROM samples
        \\  WHERE capability_id = ?1 AND observed_utc_ms BETWEEN ?2 AND ?3
        \\  ORDER BY observed_utc_ms, sequence LIMIT 1
        \\)) ORDER BY observed_utc_ms DESC, sequence DESC LIMIT 1;
    );
    defer raw.finalize();
    // Once raw rows have aged out, complete hourly/daily buckets can still
    // supply their original last value (not the gauge average or meter delta).
    var retained: ?sqlite.Stmt = if (summary != null) try db.prepare(
        \\SELECT bucket_start_utc_ms, 0, last_kind, last_bool, last_int,
        \\       last_symbol, last_rgb, quality, source
        \\FROM history_summaries WHERE capability_id = ? AND resolution = ?
        \\  AND bucket_start_utc_ms BETWEEN ? AND ? AND bucket_end_utc_ms - 1 <= ?
        \\  AND sample_count > 0 ORDER BY bucket_start_utc_ms LIMIT ?;
    ) else null;
    defer if (retained) |*stmt| stmt.finalize();
    var have_summary = false;
    if (retained) |*stmt| {
        try bindId(stmt, 1, query.capability_id);
        try stmt.bindText(2, summary.?.name());
        try stmt.bindU64(3, @min(lower, std.math.maxInt(i64)));
        try stmt.bindU64(4, query.end_utc_ms);
        try stmt.bindU64(5, query.end_utc_ms);
        try stmt.bindU64(6, limit + 1);
        have_summary = try stmt.step();
    }
    var rows = std.ArrayList(Row).empty;
    errdefer {
        for (rows.items) |row| freeValue(allocator, row.value);
        rows.deinit(allocator);
    }
    var has_more = false;
    while (lower <= query.end_utc_ms) {
        raw.reset();
        try bindId(&raw, 1, query.capability_id);
        try raw.bindU64(2, lower);
        try raw.bindU64(3, query.end_utc_ms);
        try raw.bindU64(4, width);
        const have_raw = try raw.step();
        if (!have_raw and !have_summary) break;
        if (rows.items.len == limit) {
            has_more = true;
            break;
        }
        const raw_ts = if (have_raw) try colU64(&raw, 0) else std.math.maxInt(u64);
        const summary_ts = if (have_summary) try colU64(&retained.?, 0) else std.math.maxInt(u64);
        const sample = try decodeSampleRow(if (raw_ts <= summary_ts) &raw else &retained.?, allocator);
        rows.append(allocator, .{
            .capability_id = query.capability_id,
            .observed_utc_ms = sample.observed_utc_ms,
            .value = sample.value,
            .quality = sample.quality,
            .source = sample.source,
            .unit = unit,
        }) catch {
            freeValue(allocator, sample.value);
            return error.OutOfMemory;
        };
        if (summary_ts <= raw_ts) have_summary = try retained.?.step();
        lower = sample.observed_utc_ms + width;
    }
    var result = QueryResult{ .rows = try rows.toOwnedSlice(allocator) };
    errdefer result.deinit(allocator);
    if (has_more) result.next_cursor = try std.fmt.allocPrint(allocator, "cursor-{d}", .{lower - width});
    return result;
}

pub fn queryOnDb(db: *sqlite.Db, allocator: std.mem.Allocator, query: Query) Error!QueryResult {
    try validateTimestamp(query.start_utc_ms);
    try validateTimestamp(query.end_utc_ms);
    if (query.start_utc_ms > query.end_utc_ms) return error.InvalidArgument;
    if (query.limit == 0) return error.InvalidArgument;
    const effective_limit: usize = @min(query.limit, max_rows);

    const kind = (try lookupCapabilityKind(db, query.capability_id)) orelse return error.InvalidArgument;
    const unit = home.descriptor(kind).unit;
    if (query.last_sample_bucket_ms) |width| return queryLastSamples(db, allocator, query, width, unit, effective_limit);
    const cursor = if (query.cursor) |text| try parseCursor(text, query.resolution) else null;

    var rows = std.ArrayList(Row).empty;
    errdefer {
        for (rows.items) |row| freeValue(allocator, row.value);
        rows.deinit(allocator);
    }
    var has_more = false;
    var last_bucket: u64 = 0;
    var last_sequence: u64 = 0;

    switch (query.resolution) {
        .raw => {
            if (cursor) |key| {
                if (key.utc_ms < query.start_utc_ms or key.utc_ms > query.end_utc_ms) return error.InvalidCursor;
            }
            var stmt = try db.prepare(
                \\SELECT observed_utc_ms, sequence, value_kind, bool_value, int_value,
                \\       symbol_value, rgb_value, quality, source
                \\FROM samples
                \\WHERE capability_id = ?
                \\  AND observed_utc_ms >= ? AND observed_utc_ms <= ?
                \\  AND (? IS NULL OR observed_utc_ms > ?
                \\       OR (observed_utc_ms = ? AND sequence > ?))
                \\ORDER BY observed_utc_ms ASC, sequence ASC
                \\LIMIT ?;
            );
            defer stmt.finalize();
            try bindId(&stmt, 1, query.capability_id);
            try stmt.bindU64(2, if (cursor) |key| key.utc_ms else query.start_utc_ms);
            try stmt.bindU64(3, query.end_utc_ms);
            if (cursor) |key| {
                try stmt.bindU64(4, key.utc_ms);
                try stmt.bindU64(5, key.utc_ms);
                try stmt.bindU64(6, key.utc_ms);
                try stmt.bindU64(7, key.sequence);
            } else {
                try stmt.bindNull(4);
                try stmt.bindNull(5);
                try stmt.bindNull(6);
                try stmt.bindNull(7);
            }
            try stmt.bindU64(8, @as(u64, effective_limit) + 1);

            while (try stmt.step()) {
                if (rows.items.len >= effective_limit) {
                    has_more = true;
                    break;
                }
                const ts = try colU64(&stmt, 0);
                const seq = try colU64(&stmt, 1);
                const value = try decodeValueCols(&stmt, 2, allocator);
                const quality = parseQuality(stmt.columnText(7)) catch |err| {
                    freeValue(allocator, value);
                    return err;
                };
                const source = parseSource(stmt.columnText(8)) catch |err| {
                    freeValue(allocator, value);
                    return err;
                };
                rows.append(allocator, .{
                    .capability_id = query.capability_id,
                    .observed_utc_ms = ts,
                    .value = value,
                    .quality = quality,
                    .source = source,
                    .unit = unit,
                }) catch {
                    freeValue(allocator, value);
                    return error.OutOfMemory;
                };
                last_bucket = ts;
                last_sequence = seq;
            }
        },
        .hourly, .daily => {
            const resolution_name = query.resolution.name();
            var stmt = try db.prepare(
                \\SELECT bucket_start_utc_ms, sample_count, coverage_ms, average_micros,
                \\       min_value, max_value, duration_true_ms, duration_false_ms,
                \\       delta_value, reset_count, last_kind, last_bool, last_int,
                \\       last_symbol, last_rgb, quality, source
                \\FROM history_summaries
                \\WHERE capability_id = ? AND resolution = ?
                \\  AND bucket_start_utc_ms >= ? AND bucket_start_utc_ms <= ?
                \\  AND (? IS NULL OR bucket_start_utc_ms > ?)
                \\ORDER BY bucket_start_utc_ms ASC
                \\LIMIT ?;
            );
            defer stmt.finalize();
            try bindId(&stmt, 1, query.capability_id);
            try stmt.bindText(2, resolution_name);
            try stmt.bindU64(3, query.start_utc_ms);
            try stmt.bindU64(4, query.end_utc_ms);
            if (cursor) |key| {
                try stmt.bindU64(5, key.utc_ms);
                try stmt.bindU64(6, key.utc_ms);
            } else {
                try stmt.bindNull(5);
                try stmt.bindNull(6);
            }
            try stmt.bindU64(7, @as(u64, effective_limit) + 1);

            while (try stmt.step()) {
                if (rows.items.len >= effective_limit) {
                    has_more = true;
                    break;
                }
                const bucket = try colU64(&stmt, 0);
                const sample_count = try colU64(&stmt, 1);
                const coverage_ms = try colU64(&stmt, 2);
                const average_micros = try colOptionalI64(&stmt, 3);
                const duration_true_ms = try colU64(&stmt, 6);
                const duration_false_ms = try colU64(&stmt, 7);
                const delta_value = try colOptionalI64(&stmt, 8);
                const reset_count = try colU64(&stmt, 9);
                const last_value = try decodeValueCols(&stmt, 10, allocator);
                const quality = parseQuality(stmt.columnText(15)) catch |err| {
                    freeValue(allocator, last_value);
                    return err;
                };
                const source = parseSource(stmt.columnText(16)) catch |err| {
                    freeValue(allocator, last_value);
                    return err;
                };

                const class = classifyKind(kind);
                var value = last_value;
                if (kind == .energy or kind == .energy_returned) {
                    if (delta_value) |delta| {
                        freeValue(allocator, last_value);
                        value = .{ .integer = delta };
                    }
                } else if (class == .gauge) {
                    if (average_micros) |micros| {
                        freeValue(allocator, last_value);
                        value = .{ .integer = microsToRoundedInt(micros) };
                    }
                }

                rows.append(allocator, .{
                    .capability_id = query.capability_id,
                    .observed_utc_ms = bucket,
                    .value = value,
                    .quality = quality,
                    .source = source,
                    .unit = unit,
                    .coverage_ms = coverage_ms,
                    .sample_count = sample_count,
                    .average = if (average_micros) |micros| @as(f64, @floatFromInt(micros)) / 1_000_000.0 else null,
                    .duration_true_ms = if (class == .binary) duration_true_ms else null,
                    .duration_false_ms = if (class == .binary) duration_false_ms else null,
                    .delta = if (class == .cumulative) delta_value else null,
                    .reset_count = if (class == .cumulative) reset_count else null,
                }) catch {
                    freeValue(allocator, value);
                    return error.OutOfMemory;
                };
                last_bucket = bucket;
            }
        },
    }

    const owned_rows = rows.toOwnedSlice(allocator) catch return error.OutOfMemory;
    var result = QueryResult{ .rows = owned_rows, .next_cursor = null };
    errdefer result.deinit(allocator);
    if (has_more and result.rows.len > 0) {
        result.next_cursor = try allocCursor(allocator, query.resolution, last_bucket, last_sequence);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Retention purge and statistics
// ---------------------------------------------------------------------------

fn retentionCutoff(now_ms: u64, retention_ms: u64) u64 {
    if (now_ms > retention_ms) return now_ms - retention_ms;
    return 0;
}

fn executeDeleteBatch(db: *sqlite.Db, sql: [:0]const u8, cutoff: u64, batch: u32) Error!u64 {
    var stmt = try db.prepare(sql);
    defer stmt.finalize();
    try stmt.bindU64(1, cutoff);
    try stmt.bindU64(2, batch);
    _ = try stmt.step();
    const changed = db.changes();
    if (changed < 0) return 0;
    return @intCast(changed);
}

fn hasExpiredRow(db: *sqlite.Db, sql: [:0]const u8, cutoff: u64) Error!bool {
    var stmt = try db.prepare(sql);
    defer stmt.finalize();
    try stmt.bindU64(1, cutoff);
    return try stmt.step();
}

/// Run on the serialized writer at startup. Only the first enabled startup
/// sets the anchor; thereafter successful purge batches advance it.
pub fn purgeDelayOnDb(db: *sqlite.Db, now_ms: u64, interval_ms: u64) Error!u64 {
    try validateTimestamp(now_ms);
    {
        var counters = try db.prepare("SELECT purge_anchor_utc_ms, purge_has_more FROM history_counters WHERE id = 1;");
        defer counters.finalize();
        if (!try counters.step()) return error.SqliteError;
        if (try colOptionalU64(&counters, 0)) |anchor| {
            // A backward UTC jump must not postpone maintenance until the clock catches up.
            if (now_ms < anchor) return 0;
            const delay = if (counters.columnBool(1)) @min(1_000, interval_ms) else interval_ms;
            return delay -| (now_ms - anchor);
        }
    }

    var init = try db.prepare("UPDATE history_counters SET purge_anchor_utc_ms = ? WHERE id = 1 AND purge_anchor_utc_ms IS NULL;");
    defer init.finalize();
    try init.bindU64(1, now_ms);
    _ = try init.step();
    return interval_ms;
}

pub fn purgeOnDb(db: *sqlite.Db, options: PurgeOptions) Error!PurgeReport {
    if (options.batch_size == 0) return error.InvalidArgument;
    try validateTimestamp(options.now_ms);
    const batch: u32 = @intCast(@min(options.batch_size, max_purge_batch));
    const raw_cutoff = retentionCutoff(options.now_ms, options.retention.raw_ms);
    const hourly_cutoff = retentionCutoff(options.now_ms, options.retention.hourly_ms);
    const daily_cutoff = retentionCutoff(options.now_ms, options.retention.daily_ms);
    const semantic_cutoff = retentionCutoff(options.now_ms, options.retention.semantic_ms);
    const command_cutoff = @min(
        semantic_cutoff,
        retentionCutoff(options.now_ms, command_min_retention_ms),
    );

    var report = PurgeReport{
        .batch_size = batch,
        .raw_cutoff_utc_ms = raw_cutoff,
        .summary_cutoff_utc_ms = hourly_cutoff,
        .semantic_cutoff_utc_ms = semantic_cutoff,
    };

    report.raw_deleted = try executeDeleteBatch(
        db,
        "DELETE FROM samples WHERE rowid IN (SELECT rowid FROM samples WHERE observed_utc_ms < ? ORDER BY observed_utc_ms ASC, rowid ASC LIMIT ?);",
        raw_cutoff,
        batch,
    );

    report.hourly_deleted = try executeDeleteBatch(
        db,
        "DELETE FROM history_summaries WHERE rowid IN (SELECT rowid FROM history_summaries WHERE resolution = 'hourly' AND bucket_start_utc_ms < ? ORDER BY bucket_start_utc_ms ASC, rowid ASC LIMIT ?);",
        hourly_cutoff,
        batch,
    );

    report.daily_deleted = try executeDeleteBatch(
        db,
        "DELETE FROM history_summaries WHERE rowid IN (SELECT rowid FROM history_summaries WHERE resolution = 'daily' AND bucket_start_utc_ms < ? ORDER BY bucket_start_utc_ms ASC, rowid ASC LIMIT ?);",
        daily_cutoff,
        batch,
    );

    report.events_deleted = try executeDeleteBatch(
        db,
        "DELETE FROM events WHERE id IN (SELECT id FROM events WHERE utc_ms < ? ORDER BY utc_ms ASC, id ASC LIMIT ?);",
        semantic_cutoff,
        batch,
    );

    report.commands_deleted = try executeDeleteBatch(
        db,
        "DELETE FROM commands WHERE rowid IN (SELECT rowid FROM commands WHERE created_utc_ms < ? ORDER BY created_utc_ms ASC, rowid ASC LIMIT ?);",
        command_cutoff,
        batch,
    );

    report.semantic_deleted = report.events_deleted + report.commands_deleted;
    report.total_deleted = report.raw_deleted + report.hourly_deleted + report.daily_deleted + report.semantic_deleted;

    report.has_more =
        try hasExpiredRow(db, "SELECT 1 FROM samples WHERE observed_utc_ms < ? LIMIT 1;", raw_cutoff) or
        try hasExpiredRow(db, "SELECT 1 FROM history_summaries WHERE resolution = 'hourly' AND bucket_start_utc_ms < ? LIMIT 1;", hourly_cutoff) or
        try hasExpiredRow(db, "SELECT 1 FROM history_summaries WHERE resolution = 'daily' AND bucket_start_utc_ms < ? LIMIT 1;", daily_cutoff) or
        try hasExpiredRow(db, "SELECT 1 FROM events WHERE utc_ms < ? LIMIT 1;", semantic_cutoff) or
        try hasExpiredRow(db, "SELECT 1 FROM commands WHERE created_utc_ms < ? LIMIT 1;", command_cutoff);

    try db.exec("INSERT OR IGNORE INTO history_counters (id) VALUES (1);");
    var counters = try db.prepare(
        \\UPDATE history_counters SET
        \\  purge_runs = purge_runs + 1,
        \\  purged_raw_rows = purged_raw_rows + ?1,
        \\  purged_hourly_rows = purged_hourly_rows + ?2,
        \\  purged_daily_rows = purged_daily_rows + ?3,
        \\  purged_events = purged_events + ?4,
        \\  purged_commands = purged_commands + ?5,
        \\  last_purge_utc_ms = ?6,
        \\  purge_anchor_utc_ms = ?6,
        \\  purge_has_more = ?7
        \\WHERE id = 1;
    );
    defer counters.finalize();
    try counters.bindU64(1, report.raw_deleted);
    try counters.bindU64(2, report.hourly_deleted);
    try counters.bindU64(3, report.daily_deleted);
    try counters.bindU64(4, report.events_deleted);
    try counters.bindU64(5, report.commands_deleted);
    try counters.bindU64(6, options.now_ms);
    try counters.bindInt(7, if (report.has_more) 1 else 0);
    _ = try counters.step();

    return report;
}

const CountRange = struct {
    count: u64 = 0,
    oldest: ?u64 = null,
    newest: ?u64 = null,
};

fn countRangeOnDb(db: *sqlite.Db, sql: [:0]const u8) Error!CountRange {
    var stmt = try db.prepare(sql);
    defer stmt.finalize();
    if (!try stmt.step()) return .{};
    const count = try colU64(&stmt, 0);
    if (count == 0) return .{};
    return .{
        .count = count,
        .oldest = try colOptionalU64(&stmt, 1),
        .newest = try colOptionalU64(&stmt, 2),
    };
}

fn minOptional(a: ?u64, b: ?u64) ?u64 {
    if (a) |av| {
        if (b) |bv| return @min(av, bv);
        return av;
    }
    return b;
}

fn maxOptional(a: ?u64, b: ?u64) ?u64 {
    if (a) |av| {
        if (b) |bv| return @max(av, bv);
        return av;
    }
    return b;
}

pub fn statsOnDb(db: *sqlite.Db) Error!Stats {
    const raw = try countRangeOnDb(
        db,
        "SELECT count(*), MIN(observed_utc_ms), MAX(observed_utc_ms) FROM samples;",
    );
    const hourly = try countRangeOnDb(
        db,
        "SELECT count(*), MIN(bucket_start_utc_ms), MAX(bucket_start_utc_ms) FROM history_summaries WHERE resolution = 'hourly';",
    );
    const daily = try countRangeOnDb(
        db,
        "SELECT count(*), MIN(bucket_start_utc_ms), MAX(bucket_start_utc_ms) FROM history_summaries WHERE resolution = 'daily';",
    );
    const events = try countRangeOnDb(
        db,
        "SELECT count(*), MIN(utc_ms), MAX(utc_ms) FROM events;",
    );
    const commands = try countRangeOnDb(
        db,
        "SELECT count(*), MIN(created_utc_ms), MAX(created_utc_ms) FROM commands;",
    );
    const dirty = try countRangeOnDb(db, "SELECT count(*), NULL, NULL FROM history_dirty;");

    var stats = Stats{
        .raw_rows = raw.count,
        .raw_oldest_utc_ms = raw.oldest,
        .raw_newest_utc_ms = raw.newest,
        .hourly_summaries = hourly.count,
        .hourly_oldest_utc_ms = hourly.oldest,
        .hourly_newest_utc_ms = hourly.newest,
        .daily_summaries = daily.count,
        .daily_oldest_utc_ms = daily.oldest,
        .daily_newest_utc_ms = daily.newest,
        .semantic_events = events.count,
        .semantic_oldest_utc_ms = events.oldest,
        .semantic_newest_utc_ms = events.newest,
        .commands = commands.count,
        .commands_oldest_utc_ms = commands.oldest,
        .commands_newest_utc_ms = commands.newest,
        .semantic_rows = events.count + commands.count,
        .semantic_rows_oldest_utc_ms = minOptional(events.oldest, commands.oldest),
        .semantic_rows_newest_utc_ms = maxOptional(events.newest, commands.newest),
        .dirty_buckets = dirty.count,
    };

    var counters = try db.prepare(
        \\SELECT purge_runs, purged_raw_rows, purged_hourly_rows, purged_daily_rows,
        \\       purged_events, purged_commands, summary_rebuilds, last_purge_utc_ms,
        \\       last_build_utc_ms
        \\FROM history_counters WHERE id = 1;
    );
    defer counters.finalize();
    if (try counters.step()) {
        stats.purge_runs = try colU64(&counters, 0);
        stats.purged_raw_rows = try colU64(&counters, 1);
        const purged_hourly = try colU64(&counters, 2);
        const purged_daily = try colU64(&counters, 3);
        stats.purged_summary_rows = purged_hourly + purged_daily;
        const purged_events = try colU64(&counters, 4);
        const purged_commands = try colU64(&counters, 5);
        stats.purged_semantic_rows = purged_events + purged_commands;
        stats.summary_rebuilds = try colU64(&counters, 6);
        stats.last_purge_utc_ms = try colU64(&counters, 7);
        stats.last_build_utc_ms = try colU64(&counters, 8);
    }
    return stats;
}

test "time weighted gauge aggregate reports coverage and average" {
    const allocator = std.testing.allocator;
    const cap = home.PublicId{ .bytes = @splat(1) };
    const samples = [_]Sample{
        .{ .observed_utc_ms = 10 * 60 * 1000, .value = .{ .integer = 10 } },
        .{ .observed_utc_ms = 20 * 60 * 1000, .value = .{ .integer = 20 } },
        .{ .observed_utc_ms = 40 * 60 * 1000, .value = .{ .integer = 40 } },
    };
    const summary = (try aggregateSamples(
        allocator,
        cap,
        .temperature,
        .hourly,
        0,
        null,
        &samples,
        hour_ms * 2,
    )).?;
    defer freeValue(allocator, summary.last_value);
    try std.testing.expectEqual(@as(u64, 3), summary.sample_count);
    try std.testing.expectEqual(@as(u64, 50 * 60 * 1000), summary.coverage_ms);
    try std.testing.expect(summary.average != null);
    try std.testing.expect(std.math.approxEqAbs(f64, 26.0, summary.average.?, 0.0001));
    try std.testing.expectEqual(@as(?i64, 10), summary.min_value);
    try std.testing.expectEqual(@as(?i64, 40), summary.max_value);
    try std.testing.expectEqual(@as(?i64, null), summary.delta_value);
}

test "binary aggregate totals true and false durations" {
    const allocator = std.testing.allocator;
    const cap = home.PublicId{ .bytes = @splat(2) };
    const base = hour_ms;
    const prior = Sample{
        .observed_utc_ms = 1,
        .value = .{ .boolean = false },
    };
    const samples = [_]Sample{
        .{ .observed_utc_ms = base + 5 * 60 * 1000, .value = .{ .boolean = true } },
        .{ .observed_utc_ms = base + 20 * 60 * 1000, .value = .{ .boolean = false } },
        .{ .observed_utc_ms = base + 50 * 60 * 1000, .value = .{ .boolean = true } },
    };
    const summary = (try aggregateSamples(
        allocator,
        cap,
        .motion,
        .hourly,
        base,
        prior,
        &samples,
        base + hour_ms,
    )).?;
    defer freeValue(allocator, summary.last_value);
    try std.testing.expectEqual(@as(u64, 25 * 60 * 1000), summary.duration_true_ms);
    try std.testing.expectEqual(@as(u64, 35 * 60 * 1000), summary.duration_false_ms);
    try std.testing.expectEqual(@as(u64, hour_ms), summary.coverage_ms);
    try std.testing.expectEqual(home.Value{ .boolean = true }, summary.last_value);
}

test "cumulative meter delta is reset aware" {
    const allocator = std.testing.allocator;
    const cap = home.PublicId{ .bytes = @splat(3) };
    const base = hour_ms;
    const prior = Sample{
        .observed_utc_ms = 1,
        .value = .{ .integer = 100 },
    };
    const samples = [_]Sample{
        .{ .observed_utc_ms = base + 10 * 60 * 1000, .value = .{ .integer = 130 } },
        .{ .observed_utc_ms = base + 20 * 60 * 1000, .value = .{ .integer = 170 } },
        .{ .observed_utc_ms = base + 30 * 60 * 1000, .value = .{ .integer = 5 } },
        .{ .observed_utc_ms = base + 50 * 60 * 1000, .value = .{ .integer = 25 } },
    };
    const summary = (try aggregateSamples(
        allocator,
        cap,
        .energy,
        .hourly,
        base,
        prior,
        &samples,
        base + hour_ms,
    )).?;
    defer freeValue(allocator, summary.last_value);
    try std.testing.expectEqual(@as(?i64, 95), summary.delta_value);
    try std.testing.expectEqual(@as(u64, 1), summary.reset_count);
    try std.testing.expectEqual(@as(u64, 4), summary.sample_count);
    try std.testing.expectEqual(home.Value{ .integer = 25 }, summary.last_value);
}

test "resolution parsing and bucket boundaries" {
    try std.testing.expectEqual(Resolution.raw, try Resolution.parse("raw"));
    try std.testing.expectEqual(Resolution.hourly, try Resolution.parse("hourly"));
    try std.testing.expectEqual(Resolution.hourly, try Resolution.parse("1h"));
    try std.testing.expectEqual(Resolution.daily, try Resolution.parse("daily"));
    try std.testing.expectError(error.InvalidResolution, Resolution.parse("1m"));
    try std.testing.expectEqual(@as(u64, hour_ms), try bucketStart(.hourly, hour_ms + 123));
    try std.testing.expectEqual(@as(u64, day_ms), try bucketStart(.daily, day_ms + 123));
}

test "metric classification matches catalog semantics" {
    try std.testing.expectEqual(MetricClass.cumulative, classifyKind(.energy));
    try std.testing.expectEqual(MetricClass.cumulative, classifyKind(.energy_returned));
    try std.testing.expectEqual(MetricClass.gauge, classifyKind(.power_draw));
    try std.testing.expectEqual(MetricClass.gauge, classifyKind(.temperature));
    try std.testing.expectEqual(MetricClass.binary, classifyKind(.power));
    try std.testing.expectEqual(MetricClass.binary, classifyKind(.motion));
    try std.testing.expectEqual(MetricClass.binary, classifyKind(.contact));
    try std.testing.expectEqual(MetricClass.latest, classifyKind(.climate_mode));
    try std.testing.expectEqual(MetricClass.latest, classifyKind(.rgb));
    try std.testing.expectEqual(MetricClass.gauge, classifyKind(.remaining_time));
    try std.testing.expectEqual(MetricClass.latest, classifyKind(.machine_state));
    try std.testing.expectEqual(MetricClass.latest, classifyKind(.machine_action));
    try std.testing.expectEqual(MetricClass.binary, classifyKind(.wrinkle_prevention));
    try std.testing.expectEqual(MetricClass.binary, classifyKind(.sanitize));
    try std.testing.expectEqual(MetricClass.binary, classifyKind(.machine_remote_control));
    try std.testing.expectEqual(MetricClass.latest, classifyKind(.device_status));
    try std.testing.expectEqual(MetricClass.latest, classifyKind(.wan_status));
    try std.testing.expectEqual(MetricClass.gauge, classifyKind(.client_count));
    try std.testing.expectEqual(MetricClass.latest, classifyKind(.port_state));
    try std.testing.expectEqual(MetricClass.gauge, classifyKind(.link_speed));
    try std.testing.expectEqual(MetricClass.latest, classifyKind(.recording_state));
    try std.testing.expectEqual(MetricClass.latest, classifyKind(.event));
}
