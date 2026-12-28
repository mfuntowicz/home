// Local schedule and time-window arithmetic for the minimal automation
// engine. Only Europe/Paris is supported in v1: CET (UTC+1) and CEST (UTC+2)
// with the EU DST rule (last Sunday of March 01:00 UTC to last Sunday of
// October 01:00 UTC). Nonexistent local times on spring-forward are skipped;
// ambiguous local times on fall-back resolve to the first (earlier UTC)
// occurrence so a schedule fires at most once per local occurrence.
const std = @import("std");

pub const ms_per_second: i64 = 1000;
pub const seconds_per_day: i64 = 86_400;
pub const minutes_per_day: u16 = 1440;

pub const Day = enum(u3) {
    mon = 0,
    tue = 1,
    wed = 2,
    thu = 3,
    fri = 4,
    sat = 5,
    sun = 6,

    pub fn bit(self: Day) u7 {
        return @as(u7, 1) << @backingInt(self);
    }
};

pub const all_days: u7 = 0x7f;

pub const days = [_][]const u8{ "mon", "tue", "wed", "thu", "fri", "sat", "sun" };

pub fn parseDay(text: []const u8) ?Day {
    for (days, 0..) |name, index| {
        if (std.mem.eql(u8, name, text)) return @fromBackingInt(@intCast(index));
    }
    return null;
}

pub fn parseDaysMask(items: []const []const u8) ?u7 {
    if (items.len == 0 or items.len > 7) return null;
    var mask: u7 = 0;
    for (items) |item| {
        const day = parseDay(item) orelse return null;
        const bit = day.bit();
        if (mask & bit != 0) return null; // duplicate weekday
        mask |= bit;
    }
    return mask;
}

pub fn parseMinuteOfDay(hour: u8, minute: u8) ?u16 {
    if (hour > 23 or minute > 59) return null;
    return @as(u16, hour) * 60 + minute;
}

/// Parse strict "HH:MM" (zero-padded, 00:00..23:59).
pub fn parseTimeOfDay(text: []const u8) ?u16 {
    if (text.len != 5) return null;
    if (text[2] != ':') return null;
    if (text[0] < '0' or text[0] > '9') return null;
    if (text[1] < '0' or text[1] > '9') return null;
    if (text[3] < '0' or text[3] > '9') return null;
    if (text[4] < '0' or text[4] > '9') return null;
    const hour: u8 = @intCast((text[0] - '0') * 10 + (text[1] - '0'));
    const minute: u8 = @intCast((text[3] - '0') * 10 + (text[4] - '0'));
    return parseMinuteOfDay(hour, minute);
}

pub const LocalTime = struct {
    year: i32,
    month: u8,
    day: u8,
    weekday: Day,
    hour: u8,
    minute: u8,
    second: u8,
    minute_of_day: u16,
    seconds_of_day: u32,
    days_since_epoch: i64,
};

fn floorDiv(a: i64, b: i64) i64 {
    const q = @divTrunc(a, b);
    const r = @rem(a, b);
    return if (r < 0) q - 1 else q;
}

fn floorMod(a: i64, b: i64) i64 {
    const r = @rem(a, b);
    return if (r < 0) r + b else r;
}

fn isLeap(year: i32) bool {
    return (@rem(year, 4) == 0 and @rem(year, 100) != 0) or @rem(year, 400) == 0;
}

fn daysInMonth(year: i32, month: u8) u8 {
    return switch (month) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeap(year)) 29 else 28,
        else => 0,
    };
}

/// Days since 1970-01-01 from a proleptic Gregorian civil date.
pub fn daysFromCivil(year_in: i32, month: u8, day: u8) i64 {
    var year: i64 = year_in;
    if (month <= 2) year -= 1;
    const era = @divFloor(year, 400);
    const yoe = year - era * 400; // [0, 399]
    const m: i64 = @intCast(month);
    const d: i64 = @intCast(day);
    const doy = @divTrunc(153 * (m + (if (m > 2) @as(i64, -3) else 9)) + 2, 5) + d - 1;
    const doe = yoe * 365 + @divTrunc(yoe, 4) - @divTrunc(yoe, 100) + doy;
    return era * 146_097 + doe - 719_468;
}

pub const CivilDate = struct {
    year: i32,
    month: u8,
    day: u8,
};

/// Civil date from days since 1970-01-01.
pub fn civilFromDays(days_since_epoch: i64) CivilDate {
    const z = days_since_epoch + 719_468;
    const era = @divFloor(z, 146_097);
    const doe = z - era * 146_097; // [0, 146096]
    const yoe = @divTrunc(doe - @divTrunc(doe, 1460) + @divTrunc(doe, 36_524) - @divTrunc(doe, 146_096), 365);
    const y = yoe + era * 400;
    const doy = doe - (365 * yoe + @divTrunc(yoe, 4) - @divTrunc(yoe, 100));
    const mp = @divTrunc(5 * doy + 2, 153);
    const d = doy - @divTrunc(153 * mp + 2, 5) + 1;
    const m = mp + (if (mp < 10) @as(i64, 3) else -9);
    return .{
        .year = @intCast(y + (if (m <= 2) @as(i64, 1) else 0)),
        .month = @intCast(m),
        .day = @intCast(d),
    };
}

/// 1970-01-01 was a Thursday: Monday=0 ... Sunday=6.
pub fn weekdayFromDays(days_since_epoch: i64) Day {
    const index: u3 = @intCast(floorMod(days_since_epoch + 3, 7));
    return @fromBackingInt(@intCast(index));
}

fn lastSundayDays(year: i32, month: u8) i64 {
    const last_day: u8 = daysInMonth(year, month);
    const last = daysFromCivil(year, month, last_day);
    const weekday_index: i64 = @backingInt(weekdayFromDays(last)); // Monday=0, Sunday=6
    const offset: i64 = @rem(weekday_index + 1, 7);
    return last - offset;
}

/// 01:00 UTC on the last Sunday of March.
pub fn dstStartUtcSeconds(year: i32) i64 {
    return lastSundayDays(year, 3) * seconds_per_day + 3600;
}

/// 01:00 UTC on the last Sunday of October.
pub fn dstEndUtcSeconds(year: i32) i64 {
    return lastSundayDays(year, 10) * seconds_per_day + 3600;
}

pub fn parisOffsetSeconds(utc_seconds: i64) i64 {
    const days_since_epoch = floorDiv(utc_seconds, seconds_per_day);
    const year = civilFromDays(days_since_epoch).year;
    if (utc_seconds >= dstStartUtcSeconds(year) and utc_seconds < dstEndUtcSeconds(year)) {
        return 7_200; // CEST
    }
    return 3_600; // CET
}

fn localSecondsAtUtc(utc_seconds: i64) i64 {
    return utc_seconds + parisOffsetSeconds(utc_seconds);
}

fn localTimeFromSeconds(local_seconds: i64) LocalTime {
    const days_since_epoch = floorDiv(local_seconds, seconds_per_day);
    const secs_of_day: u32 = @intCast(floorMod(local_seconds, seconds_per_day));
    const civil = civilFromDays(days_since_epoch);
    const hour: u8 = @intCast(secs_of_day / 3600);
    const minute: u8 = @intCast((secs_of_day % 3600) / 60);
    const second: u8 = @intCast(secs_of_day % 60);
    return .{
        .year = civil.year,
        .month = civil.month,
        .day = civil.day,
        .weekday = weekdayFromDays(days_since_epoch),
        .hour = hour,
        .minute = minute,
        .second = second,
        .minute_of_day = @as(u16, hour) * 60 + minute,
        .seconds_of_day = secs_of_day,
        .days_since_epoch = days_since_epoch,
    };
}

pub fn utcMsToLocal(utc_ms: u64) LocalTime {
    const seconds: i64 = @intCast(utc_ms / 1000);
    return localTimeFromSeconds(localSecondsAtUtc(seconds) + @as(i64, @intCast(utc_ms % 1000)) * 0);
}

pub const LocalDateTime = struct {
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
};

/// Convert a local Europe/Paris wall time to UTC milliseconds.
/// Returns null when the validator rejects the date/time or the local time
/// does not exist (spring-forward gap). For ambiguous fall-back times the
/// first (earlier UTC) occurrence is returned.
pub fn localToUtcMs(local: LocalDateTime) ?u64 {
    if (local.month < 1 or local.month > 12) return null;
    if (local.day < 1 or local.day > daysInMonth(local.year, local.month)) return null;
    if (local.hour > 23 or local.minute > 59 or local.second > 59) return null;
    const local_seconds = daysFromCivil(local.year, local.month, local.day) * seconds_per_day +
        @as(i64, local.hour) * 3600 + @as(i64, local.minute) * 60 + local.second;
    const cet_utc = local_seconds - 3600;
    const cest_utc = local_seconds - 7200;
    const cet_valid = localSecondsAtUtc(cet_utc) == local_seconds;
    const cest_valid = localSecondsAtUtc(cest_utc) == local_seconds;
    var chosen: ?i64 = null;
    if (cet_valid) chosen = cet_utc;
    if (cest_valid) {
        if (chosen) |existing| {
            if (cest_utc < existing) chosen = cest_utc;
        } else {
            chosen = cest_utc;
        }
    }
    const utc_seconds = chosen orelse return null;
    if (utc_seconds < 0) return null;
    return @as(u64, @intCast(utc_seconds)) * 1000;
}

pub const Occurrence = struct {
    /// Local occurrence identity (days since epoch * 1440 + minute of day).
    key: u64,
    due_utc_ms: u64,
};

/// Latest scheduled local occurrence at or before `now_utc_ms` within the
/// previous seven local days. Nonexistent DST local times are skipped.
pub fn latestOccurrence(minute_of_day: u16, days_mask: u7, now_utc_ms: u64) ?Occurrence {
    if (minute_of_day >= minutes_per_day or days_mask == 0) return null;
    const local_now = utcMsToLocal(now_utc_ms);
    var back: i64 = 0;
    while (back <= 7) : (back += 1) {
        const day_days = local_now.days_since_epoch - back;
        if (day_days < 0) break;
        const weekday = weekdayFromDays(day_days);
        if (days_mask & weekday.bit() == 0) continue;
        const civil = civilFromDays(day_days);
        const due = localToUtcMs(.{
            .year = civil.year,
            .month = civil.month,
            .day = civil.day,
            .hour = @intCast(minute_of_day / 60),
            .minute = @intCast(minute_of_day % 60),
            .second = 0,
        }) orelse continue; // nonexistent local time (spring-forward gap)
        if (due <= now_utc_ms) {
            return .{
                .key = @intCast(day_days * @as(i64, minutes_per_day) + @as(i64, minute_of_day)),
                .due_utc_ms = due,
            };
        }
    }
    return null;
}

/// Local time window [start, end) evaluated in Europe/Paris. When end is
/// earlier than start the window wraps past midnight; day membership applies
/// to the local day on which the window started.
pub fn windowContains(start_minute: u16, end_minute: u16, days_mask: u7, now_utc_ms: u64) bool {
    if (start_minute >= minutes_per_day or end_minute >= minutes_per_day) return false;
    if (start_minute == end_minute) return false;
    const local = utcMsToLocal(now_utc_ms);
    const secs = local.seconds_of_day;
    const start_sec: u32 = @as(u32, start_minute) * 60;
    const end_sec: u32 = @as(u32, end_minute) * 60;
    if (start_minute < end_minute) {
        if (secs < start_sec or secs >= end_sec) return false;
        return days_mask & local.weekday.bit() != 0;
    }
    // Wraps midnight: [start, 24:00) belongs to today, [00:00, end) belongs to
    // the previous local day.
    if (secs >= start_sec) return days_mask & local.weekday.bit() != 0;
    if (secs < end_sec) {
        const yesterday = weekdayFromDays(local.days_since_epoch - 1);
        return days_mask & yesterday.bit() != 0;
    }
    return false;
}

const testing = std.testing;

test "Europe/Paris DST conversions skip nonexistent times and pick the first ambiguous occurrence" {
    // 2026-03-29 is the last Sunday of March. 01:00 UTC jumps from 02:00 CET
    // to 03:00 CEST.
    const start = LocalDateTime{ .year = 2026, .month = 3, .day = 29, .hour = 2, .minute = 30, .second = 0 };
    try testing.expect(localToUtcMs(start) == null);
    const before = localToUtcMs(.{ .year = 2026, .month = 3, .day = 29, .hour = 1, .minute = 30, .second = 0 }).?;
    try testing.expectEqual(@as(u64, 1774744200000), before);
    const after = localToUtcMs(.{ .year = 2026, .month = 3, .day = 29, .hour = 3, .minute = 30, .second = 0 }).?;
    try testing.expectEqual(@as(u64, 1774747800000), after);
    const local = utcMsToLocal(after);
    try testing.expectEqual(@as(u8, 3), local.hour);
    try testing.expectEqual(@as(u8, 30), local.minute);
    try testing.expectEqual(Day.sun, local.weekday);

    // 2026-10-25 is the last Sunday of October. 01:00 UTC falls back from
    // 03:00 CEST to 02:00 CET. 02:30 occurs twice; the first occurrence is
    // 00:30 UTC (CEST).
    const ambiguous = localToUtcMs(.{ .year = 2026, .month = 10, .day = 25, .hour = 2, .minute = 30, .second = 0 }).?;
    try testing.expectEqual(@as(u64, 1792888200000), ambiguous);
    const early = utcMsToLocal(ambiguous);
    try testing.expectEqual(@as(u8, 2), early.hour);
    try testing.expectEqual(@as(u8, 30), early.minute);
    const later_local = utcMsToLocal(ambiguous + 3600 * 1000);
    try testing.expectEqual(@as(u8, 2), later_local.hour);
    try testing.expectEqual(@as(u8, 30), later_local.minute);
}

test "schedule occurrence skips DST gap and reports the same local key across rollback" {
    // Sunday 02:30 schedule in Paris.
    const sunday_mask = Day.sun.bit();
    // 2026-03-29 03:00 local (01:00 UTC): today's 02:30 does not exist, so the
    // latest occurrence is the previous Sunday 2026-03-22 02:30 CET.
    const after_gap = latestOccurrence(2 * 60 + 30, sunday_mask, 1774746000000).?;
    const previous_civil = civilFromDays(@intCast(after_gap.key / minutes_per_day));
    try testing.expectEqual(@as(i32, 2026), previous_civil.year);
    try testing.expectEqual(@as(u8, 3), previous_civil.month);
    try testing.expectEqual(@as(u8, 22), previous_civil.day);

    // Fall-back day: the first 02:30 CEST (00:30 UTC) and second 02:30 CET
    // (01:30 UTC) both map to the same local occurrence key.
    const first_utc: u64 = 1792888200000;
    const first = latestOccurrence(2 * 60 + 30, sunday_mask, first_utc).?;
    try testing.expectEqual(first_utc, first.due_utc_ms);
    const second = latestOccurrence(2 * 60 + 30, sunday_mask, first_utc + 3600 * 1000).?;
    try testing.expectEqual(first.key, second.key);
    try testing.expectEqual(first_utc, second.due_utc_ms);
}

test "time windows respect inclusive start, exclusive end, weekdays and midnight wrap" {
    const mon_mask = Day.mon.bit();
    // Monday 2026-01-05 19:00 Paris = 18:00 UTC (CET).
    const monday_19 = 1767636000000; // 2026-01-05T18:00:00Z
    try testing.expect(windowContains(18 * 60, 23 * 60, mon_mask, monday_19));
    // Monday 23:00 Paris = 22:00 UTC, end is exclusive.
    const monday_23 = monday_19 + 4 * 3600 * 1000;
    try testing.expect(!windowContains(18 * 60, 23 * 60, mon_mask, monday_23));
    // Tuesday 02:00 Paris = 01:00 UTC: belongs to Monday's 22:00-06:00 window.
    const tuesday_02 = monday_19 + 7 * 3600 * 1000;
    const tuesday = utcMsToLocal(tuesday_02);
    try testing.expectEqual(Day.tue, tuesday.weekday);
    try testing.expect(windowContains(22 * 60, 6 * 60, mon_mask, tuesday_02));
    try testing.expect(!windowContains(22 * 60, 6 * 60, Day.tue.bit(), tuesday_02));
    // Monday 23:00 Paris belongs to Monday's wrapping window.
    const monday_23_prev = monday_19 + 4 * 3600 * 1000;
    try testing.expect(windowContains(22 * 60, 6 * 60, mon_mask, monday_23_prev));

    // UTC conversion sanity for the fixture timestamp.
    const local = utcMsToLocal(monday_19);
    try testing.expectEqual(@as(u8, 19), local.hour);
    try testing.expectEqual(Day.mon, local.weekday);
}
