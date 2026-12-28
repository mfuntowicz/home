const std = @import("std");
const schema = @import("schema.zig");
const fsutil = @import("fsutil.zig");

/// Export policy. Remote export is OFF by default; live display and
/// historical export have separate channel allowlists. Sensitive channels
/// are excluded by default and require an explicit operator override.
pub const ExportConfig = struct {
    remote_export_enabled: bool = false,
    live_channels: []const schema.Channel = &[_]schema.Channel{},
    historical_channels: []const schema.Channel = &[_]schema.Channel{},
    allow_sensitive_explicitly: bool = false,
    private_bucket: []const u8 = "home-private",

    pub fn channelAllowedForLive(self: ExportConfig, ch: schema.Channel) bool {
        if (!self.remote_export_enabled) return false;
        if (ch.isSensitiveByDefault() and !self.allow_sensitive_explicitly) return false;
        for (self.live_channels) |allowed| {
            if (allowed == ch) return true;
        }
        return false;
    }

    pub fn channelAllowedForHistorical(self: ExportConfig, ch: schema.Channel) bool {
        if (!self.remote_export_enabled) return false;
        if (ch.isSensitiveByDefault() and !self.allow_sensitive_explicitly) return false;
        for (self.historical_channels) |allowed| {
            if (allowed == ch) return true;
        }
        return false;
    }
};

/// Pre-seal ingestion gate: only channels approved for historical export may
/// enter the cold spool that feeds the SQL projection.
pub const IngestGate = struct {
    config: ExportConfig,

    pub fn allowsHistorical(self: IngestGate, ch: schema.Channel) bool {
        return self.config.channelAllowedForHistorical(ch);
    }

    pub fn allowsLive(self: IngestGate, ch: schema.Channel) bool {
        return self.config.channelAllowedForLive(ch);
    }

    pub fn check(self: IngestGate, ch: schema.Channel) !void {
        if (!self.allowsHistorical(ch)) return error.ChannelDenied;
    }
};

pub const ProjectionSource = enum {
    local_spool,
    bucket_sql,
    bucket_to_dataset_copy,
};

pub const StreamProjectionConfig = struct {
    stream: schema.Stream,
    enabled: bool = false,
    dataset_repo: []const u8 = "",
    config_name: []const u8 = "",
    source: ProjectionSource = .local_spool,
};

/// One config per stream, enforced by the fixed-size array.
pub const DatasetRegistry = struct {
    configs: [schema.stream_count]StreamProjectionConfig,
    /// Re-evaluated for every projection, including previously sealed days.
    export_config: ExportConfig = .{},

    pub fn init() DatasetRegistry {
        return .{ .configs = @splat(.{
            .stream = .semantic_events,
            .enabled = false,
            .dataset_repo = "",
            .config_name = "",
            .source = .local_spool,
        }) };
    }

    pub fn validate(self: DatasetRegistry) !void {
        for (self.configs, 0..) |cfg, i| {
            if (!cfg.enabled) continue;
            if (cfg.stream != @as(schema.Stream, @fromBackingInt(@intCast(i)))) return error.StreamMismatch;
            // No arbitrary Bucket SQL and no server-side copy: projections
            // always read the local spool.
            if (cfg.source != .local_spool) return error.InvalidProjectionSource;
            if (cfg.dataset_repo.len == 0) return error.DatasetRepoRequired;
            if (cfg.config_name.len == 0) return error.ConfigNameRequired;
        }
    }

    pub fn get(self: DatasetRegistry, stream: schema.Stream) StreamProjectionConfig {
        return self.configs[@backingInt(stream)];
    }
};

pub const AccountEligibility = struct {
    dataset_writes_enabled: bool,
    private_repo: bool,
    reason: []const u8 = "",
};

pub const EligibilityPort = struct {
    ptr: ?*anyopaque = null,
    check_fn: ?*const fn (*anyopaque) anyerror!AccountEligibility = null,

    pub fn check(self: EligibilityPort) !AccountEligibility {
        if (self.check_fn) |f| {
            if (self.ptr) |ptr| return f(ptr);
        }
        return error.EligibilityUnavailable;
    }
};

fn stringField(obj: *const std.json.ObjectMap, name: []const u8) ![]const u8 {
    const value = obj.get(name) orelse return error.CountMismatch;
    if (value != .string) return error.CountMismatch;
    return value.string;
}

/// Parse the closed v1 schema, including scalar-only values. Never forward a
/// raw line or an unvalidated JSON subtree to a readable projection.
fn parseRecord(allocator: std.mem.Allocator, line: []const u8) !schema.Record {
    const parsed = std.json.parseFromSliceLeaky(std.json.Value, allocator, line, .{}) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.CountMismatch,
    };
    if (parsed != .object) return error.CountMismatch;
    const obj = &parsed.object;
    if (obj.count() != @typeInfo(schema.Record).@"struct".field_names.len) return error.CountMismatch;
    const version = obj.get("schema_version") orelse return error.CountMismatch;
    if (version != .integer or version.integer != schema.schema_version) return error.CountMismatch;
    const timestamp = obj.get("ts_utc_ms") orelse return error.CountMismatch;
    if (timestamp != .integer or timestamp.integer < 0) return error.CountMismatch;
    const record = schema.Record{
        .event_id = try stringField(obj, "event_id"),
        .ts_utc_ms = @intCast(timestamp.integer),
        .device_pseudonym = try stringField(obj, "device_pseudonym"),
        .capability_pseudonym = try stringField(obj, "capability_pseudonym"),
        .value = switch (obj.get("value") orelse return error.CountMismatch) {
            .null => .null_value,
            .bool => |b| .{ .boolean = b },
            .integer => |n| .{ .integer = n },
            .float => |n| .{ .number = n },
            .string => |s| .{ .text = s },
            else => return error.CountMismatch,
        },
        .unit = try stringField(obj, "unit"),
        .quality = std.meta.stringToEnum(schema.Quality, try stringField(obj, "quality")) orelse return error.CountMismatch,
        .source = std.meta.stringToEnum(schema.Source, try stringField(obj, "source")) orelse return error.CountMismatch,
        .correlation = switch (obj.get("correlation") orelse return error.CountMismatch) {
            .null => null,
            .string => |s| s,
            else => return error.CountMismatch,
        },
    };
    record.validate() catch return error.CountMismatch;
    return record;
}

fn recordChannel(stream: schema.Stream, record: schema.Record) schema.Channel {
    return switch (stream) {
        .numeric_telemetry => .measurement,
        .operations => .operations,
        .semantic_events => switch (record.value) {
            .text => |kind| schema.eventChannel(kind),
            else => .semantic_event,
        },
    };
}

pub const DatasetProjector = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    registry: DatasetRegistry,
    spool_root: []const u8,
    output_root: []const u8,
    eligibility: EligibilityPort,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        registry: DatasetRegistry,
        spool_root: []const u8,
        output_root: []const u8,
        eligibility: EligibilityPort,
    ) DatasetProjector {
        return .{
            .allocator = allocator,
            .io = io,
            .registry = registry,
            .spool_root = spool_root,
            .output_root = output_root,
            .eligibility = eligibility,
        };
    }

    /// Projects approved, schema-stable rows from the local spool only.
    /// Any unparseable or schema-incomplete row makes the projection fail
    /// with CountMismatch instead of silently dropping data.
    pub fn projectStream(self: *DatasetProjector, stream: schema.Stream) !void {
        const cfg = self.registry.get(stream);
        if (!cfg.enabled) return;
        try self.registry.validate();

        const elig = try self.eligibility.check();
        if (!elig.dataset_writes_enabled or !elig.private_repo) {
            return error.AccountNotEligible;
        }

        var dir = try std.Io.Dir.cwd().openDir(self.io, self.spool_root, .{ .iterate = true });
        defer dir.close(self.io);
        var iter = dir.iterate();

        const gate = IngestGate{ .config = self.registry.export_config };
        var name_buf: [64]u8 = undefined;
        const output_name = try std.fmt.bufPrint(&name_buf, "dataset_{s}_schema_v1.jsonl", .{stream.name()});
        try std.Io.Dir.cwd().createDirPath(self.io, self.output_root);
        var output = try std.Io.Dir.cwd().openDir(self.io, self.output_root, .{ .iterate = true });
        defer output.close(self.io);
        var temp = try fsutil.TempFile.create(self.io, output, .fromMode(0o600));
        defer temp.deinit();
        var write_buf: [8192]u8 = undefined;
        var writer = temp.file.writer(self.io, &write_buf);
        var read_buf: [schema.max_record_bytes + 1]u8 = undefined;
        var row_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer row_arena.deinit();
        var saw_row = false;
        var projected = false;
        var prefix_buf: [32]u8 = undefined;
        const prefix = try std.fmt.bufPrint(&prefix_buf, "{s}__", .{stream.name()});

        while (try iter.next(self.io)) |entry| {
            if (entry.kind != .file) continue;
            if (!std.mem.startsWith(u8, entry.name, prefix)) continue;
            if (!std.mem.endsWith(u8, entry.name, ".jsonl")) continue;

            const file = try dir.openFile(self.io, entry.name, .{ .follow_symlinks = false });
            defer file.close(self.io);
            var reader = file.reader(self.io, &read_buf);
            while (reader.interface.takeDelimiter('\n') catch |err| switch (err) {
                error.StreamTooLong => return error.CountMismatch,
                else => return err,
            }) |line| {
                if (line.len == 0) continue;
                saw_row = true;
                _ = row_arena.reset(.retain_capacity);
                const record = try parseRecord(row_arena.allocator(), line);
                if (!gate.allowsHistorical(recordChannel(stream, record))) continue;
                try schema.writeRecord(&writer.interface, record);
                try writer.interface.writeByte('\n');
                projected = true;
            }
        }

        if (!projected) {
            if (!saw_row) return;
            // A revoked allowlist must not leave the old readable projection
            // available. Only the derived local file is removed.
            output.deleteFile(self.io, output_name) catch |err| switch (err) {
                error.FileNotFound => return error.ChannelDenied,
                else => return err,
            };
            try fsutil.syncDirectoryHandle(output);
            return error.ChannelDenied;
        }
        try writer.interface.flush();
        try temp.commit(output_name, .{});
    }

    pub fn projectAll(self: *DatasetProjector) !void {
        inline for (0..schema.stream_count) |index| {
            try self.projectStream(@fromBackingInt(@intCast(index)));
        }
    }
};

/// Typed stand-in for the Data Studio / DuckDB fixture query so the local
/// projection can be verified without a SQL engine.
pub const QuerySpec = struct {
    stream: schema.Stream,
    metric: Metric = .count,
    filter_quality: ?schema.Quality = null,
};

pub const Metric = enum {
    count,
    sum_value,
    avg_value,
};

pub const QueryResult = struct {
    count: u64,
    sum: f64 = 0,
};

/// Runs the fixture query over the projected file. Only approved readable
/// data exists in the projection, so the query never needs channel filters.
pub fn queryProjection(allocator: std.mem.Allocator, io: std.Io, output_root: []const u8, spec: QuerySpec) !QueryResult {
    const filename = try std.fmt.allocPrint(allocator, "dataset_{s}_schema_v1.jsonl", .{spec.stream.name()});
    defer allocator.free(filename);

    const full_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ output_root, filename });
    defer allocator.free(full_path);

    const file = try std.Io.Dir.cwd().openFile(io, full_path, .{ .follow_symlinks = false });
    defer file.close(io);
    var read_buf: [schema.max_record_bytes + 1]u8 = undefined;
    var reader = file.reader(io, &read_buf);

    var result = QueryResult{ .count = 0, .sum = 0 };
    var numeric_count: u64 = 0;
    while (try reader.interface.takeDelimiter('\n')) |line| {
        if (line.len == 0) continue;
        const parsed = std.json.parseFromSlice(std.json.Value, allocator, line, .{}) catch return error.InvalidProjection;
        defer parsed.deinit();
        const obj = switch (parsed.value) {
            .object => |o| o,
            else => return error.InvalidProjection,
        };
        if (spec.filter_quality) |q| {
            const quality_value = obj.get("quality") orelse return error.InvalidProjection;
            if (quality_value != .string or !std.mem.eql(u8, quality_value.string, @tagName(q))) continue;
        }
        result.count += 1;
        if (spec.metric != .count) {
            const value = obj.get("value") orelse return error.InvalidProjection;
            const num: f64 = switch (value) {
                .integer => |i| @floatFromInt(i),
                .float => |f| f,
                else => continue,
            };
            result.sum += num;
            numeric_count += 1;
        }
    }
    if (spec.metric == .avg_value and numeric_count > 0) {
        result.sum /= @as(f64, @floatFromInt(numeric_count));
    }
    return result;
}
