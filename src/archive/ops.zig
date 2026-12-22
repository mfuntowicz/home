const std = @import("std");
const schema = @import("schema.zig");
const spool = @import("spool.zig");

/// Operational dataset export policy (§10.1). Disabled by default; sampled
/// trace rows require a second explicit switch. Correlation IDs are remapped
/// per export with `export_salt` so different exports cannot be linked.
pub const OpsExportConfig = struct {
    enabled: bool = false,
    include_sampled_traces: bool = false,
    dataset_repo: []const u8 = "",
    export_salt: [16]u8 = @splat(0),
};

/// Caller-mapped view of a `home.trace.Record`. Integration maps the trace
/// enums to allowlisted strings at the boundary so this module stays free
/// of compile-time dependencies on other modules.
pub const TraceSample = struct {
    ts_utc_ms: u64,
    trace_id: [16]u8,
    service: []const u8,
    operation: []const u8,
    outcome: []const u8,
    error_code: ?[]const u8 = null,
    duration_us: u64,
};

pub const HourSummary = struct {
    count: u64 = 0,
    total_duration_us: u64 = 0,
    max_duration_us: u64 = 0,
};

pub const max_sampled_rows = 256;
pub const max_summary_rows = 2048;
const max_label_bytes = 96;

fn validLabel(label: []const u8) bool {
    if (label.len == 0 or label.len > max_label_bytes) return false;
    for (label) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-' and c != '.') return false;
    }
    return true;
}

/// Per-export remapped trace row. Raw trace/span IDs and exact timestamps are
/// never exported; only coarse hour buckets and salted correlation IDs are.
pub const SampledTraceRow = struct {
    bucket_start_utc_ms: u64,
    service: []const u8,
    operation: []const u8,
    outcome: []const u8,
    error_code: ?[]const u8,
    duration_us: u64,
    correlation_id: []u8,

    pub fn deinit(self: *SampledTraceRow, allocator: std.mem.Allocator) void {
        allocator.free(self.service);
        allocator.free(self.operation);
        allocator.free(self.outcome);
        if (self.error_code) |code| allocator.free(code);
        allocator.free(self.correlation_id);
        self.* = undefined;
    }
};

fn hourBucket(ts_ms: u64) u64 {
    return (ts_ms / 3_600_000) * 3_600_000;
}

/// Remaps a raw correlation/trace ID for one export. The same input maps to
/// the same output within an export; different salts never collide.
pub fn remapTraceId(raw_id: []const u8, export_salt: [16]u8, allocator: std.mem.Allocator) ![]u8 {
    return remapWithContext(raw_id, export_salt, "", allocator);
}

fn remapWithContext(raw_id: []const u8, export_salt: [16]u8, day: []const u8, allocator: std.mem.Allocator) ![]u8 {
    var digest = std.crypto.hash.sha2.Sha256.init(.{});
    digest.update(&export_salt);
    digest.update(day);
    digest.update(raw_id);
    var final_digest: [32]u8 = undefined;
    digest.final(&final_digest);
    const hex = std.fmt.bytesToHex(&final_digest, .lower);
    return try allocator.dupe(u8, &hex);
}

pub const HourlyAggregator = struct {
    allocator: std.mem.Allocator,
    summaries: std.StringHashMap(HourSummary),
    sampled: std.ArrayList(SampledTraceRow) = .empty,
    sampled_dropped: u64 = 0,
    summaries_dropped: u64 = 0,

    pub fn init(allocator: std.mem.Allocator) HourlyAggregator {
        return .{
            .allocator = allocator,
            .summaries = std.StringHashMap(HourSummary).init(allocator),
        };
    }

    pub fn deinit(self: *HourlyAggregator) void {
        var it = self.summaries.keyIterator();
        while (it.next()) |key| self.allocator.free(key.*);
        self.summaries.deinit();
        for (self.sampled.items) |*row| row.deinit(self.allocator);
        self.sampled.deinit(self.allocator);
    }

    pub fn add(self: *HourlyAggregator, service: []const u8, operation: []const u8, outcome: []const u8, ts_ms: u64, duration_us: u64) !void {
        if (!validLabel(service) or !validLabel(operation) or !validLabel(outcome)) {
            self.summaries_dropped += 1;
            return;
        }
        var buffer: [3 * max_label_bytes + 3 + 20]u8 = undefined;
        const key = try std.fmt.bufPrint(&buffer, "{s}|{s}|{s}|{d}", .{ service, operation, outcome, hourBucket(ts_ms) });
        if (self.summaries.getPtr(key)) |summary| {
            summary.count +|= 1;
            summary.total_duration_us +|= duration_us;
            summary.max_duration_us = @max(summary.max_duration_us, duration_us);
            return;
        }
        if (self.summaries.count() >= max_summary_rows) {
            self.summaries_dropped += 1;
            return;
        }
        const owned = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(owned);
        try self.summaries.putNoClobber(owned, .{
            .count = 1,
            .total_duration_us = duration_us,
            .max_duration_us = duration_us,
        });
    }

    /// Takes ownership of correlation_id on success, including a counted
    /// drop. All labels are borrowed and must be copied before returning.
    pub fn addSampled(self: *HourlyAggregator, row: SampledTraceRow) !void {
        if (self.sampled.items.len >= max_sampled_rows or !validLabel(row.service) or
            !validLabel(row.operation) or !validLabel(row.outcome) or
            (row.error_code != null and !validLabel(row.error_code.?)) or !schema.isLowerHex64(row.correlation_id))
        {
            self.allocator.free(row.correlation_id);
            self.sampled_dropped += 1;
            return;
        }
        try self.sampled.ensureUnusedCapacity(self.allocator, 1);
        var owned = row;
        owned.service = try self.allocator.dupe(u8, row.service);
        errdefer self.allocator.free(owned.service);
        owned.operation = try self.allocator.dupe(u8, row.operation);
        errdefer self.allocator.free(owned.operation);
        owned.outcome = try self.allocator.dupe(u8, row.outcome);
        errdefer self.allocator.free(owned.outcome);
        if (row.error_code) |code| owned.error_code = try self.allocator.dupe(u8, code);
        self.sampled.appendAssumeCapacity(owned);
    }

    /// Transfer the exact rows staged for a pending seal. No strings are
    /// copied and all allocation happens before the first ownership change.
    fn takeDay(self: *HourlyAggregator, day: [10]u8) !HourlyAggregator {
        var snapshot = HourlyAggregator.init(self.allocator);
        errdefer snapshot.deinit();
        try snapshot.summaries.ensureTotalCapacity(self.summaries.count());
        try snapshot.sampled.ensureTotalCapacity(self.allocator, self.sampled.items.len);
        var it = self.summaries.iterator();
        while (it.next()) |entry| {
            const key = entry.key_ptr.*;
            const sep = std.mem.findScalarLast(u8, key, '|') orelse unreachable;
            const bucket = std.fmt.parseInt(u64, key[sep + 1 ..], 10) catch unreachable;
            if (!std.mem.eql(u8, &schema.utcDayString(bucket), &day)) continue;
            snapshot.summaries.putAssumeCapacity(key, entry.value_ptr.*);
            self.summaries.removeByPtr(entry.key_ptr);
        }
        var i: usize = 0;
        while (i < self.sampled.items.len) {
            if (std.mem.eql(u8, &schema.utcDayString(self.sampled.items[i].bucket_start_utc_ms), &day)) {
                snapshot.sampled.appendAssumeCapacity(self.sampled.swapRemove(i));
            } else {
                i += 1;
            }
        }
        return snapshot;
    }

    /// Serializes hourly summaries (and optionally sampled rows) as
    /// schema-stable JSONL. Private fields (raw IDs, exact timestamps, names,
    /// values) are never emitted.
    pub fn serialize(self: *HourlyAggregator, allocator: std.mem.Allocator, include_sampled: bool) ![]u8 {
        return self.serializeFiltered(allocator, null, include_sampled);
    }

    /// Serializes only rows whose coarse bucket falls in the requested UTC day.
    pub fn serializeForDay(
        self: *HourlyAggregator,
        allocator: std.mem.Allocator,
        day_utc: [10]u8,
        include_sampled: bool,
    ) ![]u8 {
        return self.serializeFiltered(allocator, day_utc, include_sampled);
    }

    fn serializeFiltered(
        self: *HourlyAggregator,
        allocator: std.mem.Allocator,
        day_filter: ?[10]u8,
        include_sampled: bool,
    ) ![]u8 {
        var out = std.Io.Writer.Allocating.init(allocator);
        errdefer out.deinit();

        var it = self.summaries.iterator();
        while (it.next()) |entry| {
            var parts = std.mem.splitScalar(u8, entry.key_ptr.*, '|');
            const service = parts.next() orelse continue;
            const operation = parts.next() orelse continue;
            const outcome = parts.next() orelse continue;
            const bucket_start = std.fmt.parseInt(u64, parts.next() orelse continue, 10) catch continue;
            if (day_filter) |day| {
                const bucket_day = schema.utcDay(bucket_start).format();
                if (!std.mem.eql(u8, &bucket_day, &day)) continue;
            }
            try out.writer.print(
                "{{\"schema_version\":1,\"kind\":\"summary\",\"bucket_start_utc_ms\":{d},\"service\":\"{s}\",\"operation\":\"{s}\",\"outcome\":\"{s}\",\"count\":{d},\"total_duration_us\":{d},\"max_duration_us\":{d}}}\n",
                .{
                    bucket_start,
                    service,
                    operation,
                    outcome,
                    entry.value_ptr.count,
                    entry.value_ptr.total_duration_us,
                    entry.value_ptr.max_duration_us,
                },
            );
        }

        if (include_sampled) {
            for (self.sampled.items) |row| {
                if (day_filter) |day| {
                    const bucket_day = schema.utcDay(row.bucket_start_utc_ms).format();
                    if (!std.mem.eql(u8, &bucket_day, &day)) continue;
                }
                try out.writer.print(
                    "{{\"schema_version\":1,\"kind\":\"trace\",\"bucket_start_utc_ms\":{d},\"service\":\"{s}\",\"operation\":\"{s}\",\"outcome\":\"{s}\",\"error_code\":",
                    .{
                        row.bucket_start_utc_ms,
                        row.service,
                        row.operation,
                        row.outcome,
                    },
                );
                if (row.error_code) |code| {
                    try schema.writeJsonString(&out.writer, code);
                } else {
                    try out.writer.writeAll("null");
                }
                try out.writer.print(",\"duration_us\":{d},\"correlation_id\":\"{s}\"}}\n", .{
                    row.duration_us,
                    row.correlation_id,
                });
            }
        }

        return out.toOwnedSlice();
    }
};

pub const OpsExporter = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config: OpsExportConfig,
    spool_instance: *spool.Spool,
    aggregator: HourlyAggregator,
    pending: ?struct {
        day: [10]u8,
        rows: HourlyAggregator,
    } = null,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: OpsExportConfig,
        spool_instance: *spool.Spool,
    ) !OpsExporter {
        return .{
            .allocator = allocator,
            .io = io,
            .config = config,
            .spool_instance = spool_instance,
            .aggregator = HourlyAggregator.init(allocator),
        };
    }

    pub fn deinit(self: *OpsExporter) void {
        self.aggregator.deinit();
        if (self.pending) |*batch| batch.rows.deinit();
        self.* = undefined;
    }

    /// Bounded, non-blocking observation. Disabled exports drop everything
    /// without error so home control and the main Bucket are never delayed.
    pub fn observe(self: *OpsExporter, service: []const u8, operation: []const u8, outcome: []const u8, ts_ms: u64, duration_us: u64) void {
        if (!self.config.enabled) return;
        self.aggregator.add(service, operation, outcome, ts_ms, duration_us) catch {
            self.aggregator.summaries_dropped += 1;
        };
    }

    /// Maps a caller-supplied trace sample onto the aggregator. Raw
    /// trace/span IDs are never exported; only the salted correlation remap
    /// leaves this module.
    pub fn observeTrace(self: *OpsExporter, sample: TraceSample) void {
        if (!self.config.enabled) return;
        self.observe(sample.service, sample.operation, sample.outcome, sample.ts_utc_ms, sample.duration_us);
        if (!self.config.include_sampled_traces) return;
        if (self.aggregator.sampled.items.len >= max_sampled_rows) {
            self.aggregator.sampled_dropped += 1;
            return;
        }
        const day = schema.utcDayString(sample.ts_utc_ms);
        const correlation = remapWithContext(&sample.trace_id, self.config.export_salt, &day, self.allocator) catch {
            self.aggregator.sampled_dropped += 1;
            return;
        };
        self.aggregator.addSampled(.{
            .bucket_start_utc_ms = hourBucket(sample.ts_utc_ms),
            .service = sample.service,
            .operation = sample.operation,
            .outcome = sample.outcome,
            .error_code = sample.error_code,
            .duration_us = sample.duration_us,
            .correlation_id = correlation,
        }) catch {
            self.allocator.free(correlation);
            self.aggregator.sampled_dropped += 1;
        };
    }

    /// Seals the day's operational summaries through the same spool with the
    /// operations stream's independent outbox/receipts. Failures are returned
    /// to the caller and never propagated into the main archive path.
    pub fn flushDay(self: *OpsExporter, day_utc: [10]u8) !?spool.SealedJob {
        if (!self.config.enabled) return null;
        if (self.pending) |*batch| {
            if (!std.mem.eql(u8, &batch.day, &day_utc)) return error.FlushPending;
        } else {
            const jsonl = try self.aggregator.serializeForDay(self.allocator, day_utc, self.config.include_sampled_traces);
            defer self.allocator.free(jsonl);
            if (jsonl.len == 0) return null;
            // Until the entire batch has been staged an append failure must
            // roll back its prefix, not retry it as another cumulative count.
            errdefer self.spool_instance.discardActive(.operations, day_utc);
            var lines = std.mem.splitScalar(u8, jsonl, '\n');
            while (lines.next()) |line| {
                if (line.len == 0) continue;
                try self.spool_instance.appendRaw(.operations, day_utc, line, 0);
            }
            self.pending = .{ .day = day_utc, .rows = try self.aggregator.takeDay(day_utc) };
        }
        // A failed seal keeps the frozen rows for retry. Late observations
        // accumulate separately and will become a correction part.
        const job = (try self.spool_instance.seal(.operations, day_utc)) orelse return error.MissingActivePart;
        self.pending.?.rows.deinit();
        self.pending = null;
        return job;
    }
};
