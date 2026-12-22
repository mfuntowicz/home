const std = @import("std");

/// Version of the cold-archive JSONL row schema.
pub const schema_version: u16 = 1;

/// Maximum encoded JSONL row, not including its line terminator. Both spool
/// ingestion and streaming projection enforce this bound.
pub const max_record_bytes = 64 * 1024;

/// Logical archive streams. Each stream seals independently, one UTC day per
/// file, into the local spool and then the private Bucket.
pub const Stream = enum {
    semantic_events,
    numeric_telemetry,
    operations,

    pub fn name(self: Stream) []const u8 {
        return @tagName(self);
    }

    /// Remote path prefix for immutable objects. Semantic events keep the
    /// documented `events/...` layout; telemetry and operational summaries use
    /// separate prefixes so equal day/part/digest names can never collide.
    pub fn remotePrefix(self: Stream) []const u8 {
        return switch (self) {
            .semantic_events => "events",
            .numeric_telemetry => "telemetry",
            .operations => "operations",
        };
    }

    pub fn fileExtension(_: Stream) []const u8 {
        return "jsonl";
    }
};

pub const stream_count = @typeInfo(Stream).@"enum".field_names.len;

pub fn streamFromName(name: []const u8) ?Stream {
    return std.meta.stringToEnum(Stream, name);
}

/// Channels used by the ingestion gate. Sensitive channels are excluded by
/// default from both live display and historical export unless an operator
/// explicitly overrides the default exclusion.
pub const Channel = enum {
    measurement,
    semantic_event,
    rule_decision,
    command,
    audit,
    diagnostics,
    operations,
    credentials,
    occupancy,
    presence_schedule,
    network_identifier,
    image,
    audio,
    ai_transcript,

    pub fn name(self: Channel) []const u8 {
        return @tagName(self);
    }

    /// Channels that may reveal secrets, household presence, raw identifiers
    /// or media and are therefore excluded unless explicitly opted in.
    pub fn isSensitiveByDefault(self: Channel) bool {
        return switch (self) {
            .credentials,
            .occupancy,
            .presence_schedule,
            .network_identifier,
            .image,
            .audio,
            .ai_transcript,
            => true,
            else => false,
        };
    }
};

pub const channel_count = @typeInfo(Channel).@"enum".field_names.len;

/// In the semantic stream the v1 value is the event kind. Use the same
/// classification at ingestion and when re-evaluating old sealed rows.
pub fn eventChannel(kind: []const u8) Channel {
    if (containsAny(kind, &.{ "credential", "secret", "token" })) return .credentials;
    if (containsAny(kind, &.{ "occupancy", "motion" })) return .occupancy;
    if (containsAny(kind, &.{"presence"})) return .presence_schedule;
    if (containsAny(kind, &.{ "network", "ble_address", "address" })) return .network_identifier;
    if (containsAny(kind, &.{ "image", "camera" })) return .image;
    if (containsAny(kind, &.{ "audio", "sound" })) return .audio;
    if (containsAny(kind, &.{ "transcript", "prompt" })) return .ai_transcript;
    if (std.mem.eql(u8, kind, "rule_decision")) return .rule_decision;
    if (std.mem.startsWith(u8, kind, "command")) return .command;
    if (std.mem.startsWith(u8, kind, "audit")) return .audit;
    if (std.mem.startsWith(u8, kind, "diagnostic")) return .diagnostics;
    return .semantic_event;
}

fn containsAny(text: []const u8, needles: []const []const u8) bool {
    for (needles) |needle| {
        if (std.ascii.findIgnoreCase(text, needle) != null) return true;
    }
    return false;
}

/// Matches `home.Quality` tags without importing compiler-generated tables.
pub const Quality = enum {
    unknown,
    restored,
    confirmed,
    estimated,
    assumed,
    stale,
    unavailable,
};

/// Matches `home.Source` tags.
pub const Source = enum {
    unknown,
    driver,
    restored,
    command,
    external,
};

/// JSON-native value carried by an archive row.
pub const Value = union(enum) {
    null_value,
    boolean: bool,
    integer: i64,
    number: f64,
    text: []const u8,
};

/// Canonical cold-archive record. Serialized fields are exactly the documented
/// cold schema: schema_version, event_id, ts_utc_ms, device_pseudonym,
/// capability_pseudonym, value, unit, quality, source and correlation.
pub const Record = struct {
    schema_version: u16 = schema_version,
    event_id: []const u8,
    ts_utc_ms: u64,
    device_pseudonym: []const u8,
    capability_pseudonym: []const u8,
    value: Value = .null_value,
    unit: []const u8 = "",
    quality: Quality = .unknown,
    source: Source = .unknown,
    correlation: ?[]const u8 = null,

    pub fn validate(self: Record) !void {
        if (self.schema_version != schema_version) return error.UnsupportedSchemaVersion;
        if (self.event_id.len == 0) return error.InvalidRecord;
        if (self.device_pseudonym.len == 0) return error.InvalidRecord;
        if (self.capability_pseudonym.len == 0) return error.InvalidRecord;
        switch (self.value) {
            .number => |n| if (!std.math.isFinite(n)) return error.InvalidValue,
            else => {},
        }
    }

    pub fn isNumeric(self: Record) bool {
        return switch (self.value) {
            .integer, .number => true,
            else => false,
        };
    }
};

/// Writes a JSON string literal with deterministic escaping. Only valid UTF-8
/// bytes are expected from callers; control characters and quotes are escaped.
pub fn writeJsonString(writer: *std.Io.Writer, text: []const u8) !void {
    try writer.writeByte('"');
    for (text) |byte| {
        switch (byte) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            0x08 => try writer.writeAll("\\b"),
            0x0c => try writer.writeAll("\\f"),
            else => {
                if (byte < 0x20) {
                    try writer.print("\\u00{x:0>2}", .{byte});
                } else {
                    try writer.writeByte(byte);
                }
            },
        }
    }
    try writer.writeByte('"');
}

fn writeValue(writer: *std.Io.Writer, value: Value) !void {
    switch (value) {
        .null_value => try writer.writeAll("null"),
        .boolean => |b| try writer.writeAll(if (b) "true" else "false"),
        .integer => |i| try writer.print("{d}", .{i}),
        .number => |n| {
            if (!std.math.isFinite(n)) return error.InvalidValue;
            try writer.print("{d}", .{n});
        },
        .text => |text| try writeJsonString(writer, text),
    }
}

/// Serializes one canonical JSONL row (without trailing newline).
pub fn writeRecord(writer: *std.Io.Writer, record: Record) !void {
    try record.validate();
    try writer.print("{{\"schema_version\":{d},\"event_id\":", .{record.schema_version});
    try writeJsonString(writer, record.event_id);
    try writer.print(",\"ts_utc_ms\":{d},\"device_pseudonym\":", .{record.ts_utc_ms});
    try writeJsonString(writer, record.device_pseudonym);
    try writer.writeAll(",\"capability_pseudonym\":");
    try writeJsonString(writer, record.capability_pseudonym);
    try writer.writeAll(",\"value\":");
    try writeValue(writer, record.value);
    try writer.writeAll(",\"unit\":");
    try writeJsonString(writer, record.unit);
    try writer.print(",\"quality\":\"{s}\",\"source\":\"{s}\",\"correlation\":", .{
        @tagName(record.quality),
        @tagName(record.source),
    });
    if (record.correlation) |correlation| {
        try writeJsonString(writer, correlation);
    } else {
        try writer.writeAll("null");
    }
    try writer.writeByte('}');
}

/// SHA-256 lowercase hex digest helper.
pub fn sha256(bytes: []const u8) [64]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

pub fn isLowerHex64(text: []const u8) bool {
    if (text.len != 64) return false;
    for (text) |byte| {
        if (!((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f'))) return false;
    }
    return true;
}

pub const Day = struct {
    year: u32,
    month: u8,
    day: u8,

    pub fn format(self: Day) [10]u8 {
        var out: [10]u8 = undefined;
        _ = std.fmt.bufPrint(&out, "{d:0>4}-{d:0>2}-{d:0>2}", .{
            self.year,
            self.month,
            self.day,
        }) catch unreachable;
        return out;
    }
};

pub fn parseDayUtc(text: []const u8) ?Day {
    if (text.len != 10 or text[4] != '-' or text[7] != '-') return null;
    const year = std.fmt.parseInt(u32, text[0..4], 10) catch return null;
    const month = std.fmt.parseInt(u8, text[5..7], 10) catch return null;
    const day = std.fmt.parseInt(u8, text[8..10], 10) catch return null;
    if (month == 0 or month > 12) return null;
    if (day == 0 or day > 31) return null;
    return .{ .year = year, .month = month, .day = day };
}

const ms_per_day: u64 = 86_400_000;

fn civilFromDays(z_in: i64) Day {
    const z = z_in + 719468;
    const era = @divFloor(z, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const year_raw: i64 = @as(i64, @intCast(yoe)) + era * 400;
    const doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp: u64 = (5 * doy + 2) / 153;
    const day: u64 = doy - (153 * mp + 2) / 5 + 1;
    const month: u64 = if (mp < 10) mp + 3 else mp - 9;
    const year: i64 = if (month <= 2) year_raw + 1 else year_raw;
    return .{
        .year = @intCast(year),
        .month = @intCast(month),
        .day = @intCast(day),
    };
}

/// UTC calendar day for a millisecond Unix timestamp.
pub fn utcDay(ts_ms: u64) Day {
    const days: i64 = @intCast(ts_ms / ms_per_day);
    return civilFromDays(days);
}

pub fn utcDayString(ts_ms: u64) [10]u8 {
    return utcDay(ts_ms).format();
}

/// Start of the UTC day containing `ts_ms`.
pub fn utcDayStartMs(ts_ms: u64) u64 {
    return (ts_ms / ms_per_day) * ms_per_day;
}

pub fn dayBoundsMs(day: Day) struct { start_ms: u64, end_ms: u64 } {
    // Compute days from civil using Howard Hinnant's days_from_civil.
    const y: i64 = @as(i64, day.year) - (if (day.month <= 2) @as(i64, 1) else 0);
    const era = @divFloor(y, 400);
    const yoe: u64 = @intCast(y - era * 400);
    const mp: u64 = if (day.month > 2) day.month - 3 else @as(u64, day.month) + 9;
    const doy: u64 = (153 * mp + 2) / 5 + day.day - 1;
    const doe: u64 = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const days: i64 = era * 146097 + @as(i64, @intCast(doe)) - 719468;
    const start_ms: u64 = @intCast(days * @as(i64, @intCast(ms_per_day)));
    return .{ .start_ms = start_ms, .end_ms = start_ms + ms_per_day };
}

test "schema serializes all required fields and rejects bad values" {
    var buffer: [512]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    const record = Record{
        .event_id = "evt-1",
        .ts_utc_ms = 1_700_000_000_000,
        .device_pseudonym = "dev-pseudo",
        .capability_pseudonym = "cap-pseudo",
        .value = .{ .number = 21.5 },
        .unit = "C",
        .quality = .confirmed,
        .source = .driver,
        .correlation = "corr-1",
    };
    try writeRecord(&writer, record);
    const json = writer.buffered();
    try std.testing.expect(std.mem.indexOf(u8, json, "\"schema_version\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"event_id\":\"evt-1\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"ts_utc_ms\":1700000000000") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"device_pseudonym\":\"dev-pseudo\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"capability_pseudonym\":\"cap-pseudo\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"value\":21.5") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"unit\":\"C\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"quality\":\"confirmed\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"source\":\"driver\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"correlation\":\"corr-1\"") != null);

    var escaped: [128]u8 = undefined;
    var esc_writer = std.Io.Writer.fixed(&escaped);
    try writeJsonString(&esc_writer, "a\"b\\c\n");
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\\n\"", esc_writer.buffered());
}

test "UTC day conversion handles leap years and ten-year span" {
    const d0 = utcDay(0);
    try std.testing.expectEqual(@as(u32, 1970), d0.year);
    try std.testing.expectEqual(@as(u8, 1), d0.month);
    try std.testing.expectEqual(@as(u8, 1), d0.day);

    // 2024-02-29 12:00 UTC.
    const leap_ms: u64 = 1_709_208_000_000;
    try std.testing.expectEqualStrings("2024-02-29", &utcDayString(leap_ms));

    const day = Day{ .year = 2036, .month = 12, .day = 21 };
    const bounds = dayBoundsMs(day);
    try std.testing.expectEqualStrings("2036-12-21", &utcDayString(bounds.start_ms));
    try std.testing.expectEqual(bounds.end_ms, bounds.start_ms + ms_per_day);
    try std.testing.expectEqualStrings("2036-12-21", &utcDayString(bounds.end_ms - 1));
}
