const std = @import("std");
const h = @import("home");

/// Canonical 16-byte Bluetooth SIG UUIDs, network order.
/// 0x180F Battery Service, 0x2A19 Battery Level characteristic.
pub const battery_service_uuid = [16]u8{
    0x00, 0x00, 0x18, 0x0F, 0x00, 0x00, 0x10, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
};
pub const battery_level_characteristic_uuid = [16]u8{
    0x00, 0x00, 0x2A, 0x19, 0x00, 0x00, 0x10, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
};

pub const PercentError = error{InvalidResponse};

pub fn isBatteryService(uuid: [16]u8) bool {
    return std.mem.eql(u8, &uuid, &battery_service_uuid);
}

pub fn isBatteryLevelCharacteristic(uuid: [16]u8) bool {
    return std.mem.eql(u8, &uuid, &battery_level_characteristic_uuid);
}

/// Battery Level is a single byte percentage in 0..100. Empty, multi-byte,
/// out-of-range and non-integer encodings are rejected at the driver boundary.
pub fn parseBatteryLevel(bytes: []const u8) PercentError!u8 {
    if (bytes.len != 1) return error.InvalidResponse;
    const level = bytes[0];
    if (level > 100) return error.InvalidResponse;
    h.validateValue(.battery, .{ .integer = @intCast(level) }) catch return error.InvalidResponse;
    return level;
}

/// Maps a monotonic receipt timestamp onto the UTC observation time using the
/// host clock pairing. A zero or future receipt maps to the callback time.
pub fn receiptUtcMs(clock: *const h.Clock, receipt_mono_ms: u64) u64 {
    if (receipt_mono_ms == 0 or receipt_mono_ms > clock.mono_ms) return clock.utc_ms;
    const elapsed = clock.mono_ms - receipt_mono_ms;
    if (elapsed >= clock.utc_ms) return 0;
    return clock.utc_ms - elapsed;
}

/// Validates a GATT value against this driver's enrolled endpoint locator,
/// expected service/characteristic UUIDs and Battery Level encoding.
pub fn validateValue(value: h.GattValue, expected_locator: []const u8) PercentError!u8 {
    if (!isBatteryService(value.service_uuid)) return error.InvalidResponse;
    if (!isBatteryLevelCharacteristic(value.characteristic_uuid)) return error.InvalidResponse;
    if (expected_locator.len == 0) return error.InvalidResponse;
    if (!std.mem.eql(u8, value.locator, expected_locator)) return error.InvalidResponse;
    return parseBatteryLevel(value.value);
}

/// Remembers the last accepted notification so the host queue cannot deliver
/// the same notification twice as a fresh observation. A new receipt time or
/// value is fresh data; a reconnect uses a new driver state.
pub const NotificationDeduper = struct {
    last_value: u8 = 0,
    last_receipt_mono_ms: u64 = 0,
    has_last: bool = false,

    pub fn isDuplicate(self: *const NotificationDeduper, level: u8, receipt_mono_ms: u64) bool {
        return self.has_last and
            self.last_value == level and
            self.last_receipt_mono_ms == receipt_mono_ms;
    }

    pub fn record(self: *NotificationDeduper, level: u8, receipt_mono_ms: u64) void {
        self.last_value = level;
        self.last_receipt_mono_ms = receipt_mono_ms;
        self.has_last = true;
    }
};

test "battery service and characteristic UUIDs use canonical 16-byte form" {
    try std.testing.expectEqual(@as(usize, 16), battery_service_uuid.len);
    try std.testing.expectEqual(@as(usize, 16), battery_level_characteristic_uuid.len);
    try std.testing.expectEqual(@as(u8, 0x18), battery_service_uuid[2]);
    try std.testing.expectEqual(@as(u8, 0x0F), battery_service_uuid[3]);
    try std.testing.expectEqual(@as(u8, 0x2A), battery_level_characteristic_uuid[2]);
    try std.testing.expectEqual(@as(u8, 0x19), battery_level_characteristic_uuid[3]);
    try std.testing.expect(isBatteryService(battery_service_uuid));
    try std.testing.expect(!isBatteryService(battery_level_characteristic_uuid));
    try std.testing.expect(isBatteryLevelCharacteristic(battery_level_characteristic_uuid));
    try std.testing.expect(!isBatteryLevelCharacteristic(battery_service_uuid));
}

test "battery level parser accepts only single-byte percentages" {
    try std.testing.expectEqual(@as(u8, 0), try parseBatteryLevel(&.{0}));
    try std.testing.expectEqual(@as(u8, 77), try parseBatteryLevel(&.{77}));
    try std.testing.expectEqual(@as(u8, 100), try parseBatteryLevel(&.{100}));
    try std.testing.expectError(error.InvalidResponse, parseBatteryLevel(&.{}));
    try std.testing.expectError(error.InvalidResponse, parseBatteryLevel(&.{ 50, 50 }));
    try std.testing.expectError(error.InvalidResponse, parseBatteryLevel(&.{101}));
    try std.testing.expectError(error.InvalidResponse, parseBatteryLevel(&.{255}));
}

test "receipt timestamps map onto UTC observation time" {
    const clock = h.Clock{ .mono_ms = 10_000, .utc_ms = 1_700_000_500_000 };
    try std.testing.expectEqual(@as(u64, 1_700_000_500_000), receiptUtcMs(&clock, 10_000));
    try std.testing.expectEqual(@as(u64, 1_700_000_499_750), receiptUtcMs(&clock, 9_750));
    try std.testing.expectEqual(@as(u64, 1_700_000_500_000), receiptUtcMs(&clock, 0));
    try std.testing.expectEqual(@as(u64, 1_700_000_500_000), receiptUtcMs(&clock, 10_500));
}

test "gatt validation requires matching UUIDs, enrolled locator and valid payload" {
    const service = battery_service_uuid;
    const characteristic = battery_level_characteristic_uuid;
    const locator = "/org/bluez/hci0/dev_11_22_33_44_55_66";
    const level = [_]u8{77};

    const valid = h.GattValue{
        .service_uuid = service,
        .characteristic_uuid = characteristic,
        .locator = locator,
        .value = &level,
        .receipt_mono_ms = 500,
    };
    try std.testing.expectEqual(@as(u8, 77), try validateValue(valid, locator));

    var wrong_service = valid;
    wrong_service.service_uuid = @splat(0);
    try std.testing.expectError(error.InvalidResponse, validateValue(wrong_service, locator));

    var wrong_characteristic = valid;
    wrong_characteristic.characteristic_uuid = @splat(0);
    try std.testing.expectError(error.InvalidResponse, validateValue(wrong_characteristic, locator));

    var stale_locator = valid;
    stale_locator.locator = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF";
    try std.testing.expectError(error.InvalidResponse, validateValue(stale_locator, locator));
    try std.testing.expectError(error.InvalidResponse, validateValue(valid, ""));

    var malformed = valid;
    malformed.value = &.{};
    try std.testing.expectError(error.InvalidResponse, validateValue(malformed, locator));
    malformed.value = &.{ 50, 50 };
    try std.testing.expectError(error.InvalidResponse, validateValue(malformed, locator));
    malformed.value = &.{101};
    try std.testing.expectError(error.InvalidResponse, validateValue(malformed, locator));
    malformed.value = &.{255};
    try std.testing.expectError(error.InvalidResponse, validateValue(malformed, locator));
}

test "notification deduper drops exact duplicates and keeps fresh samples" {
    var deduper = NotificationDeduper{};
    try std.testing.expect(!deduper.isDuplicate(77, 1_000));
    deduper.record(77, 1_000);
    try std.testing.expect(deduper.isDuplicate(77, 1_000));
    try std.testing.expect(!deduper.isDuplicate(77, 1_001));
    try std.testing.expect(!deduper.isDuplicate(76, 1_000));
    deduper.record(76, 1_000);
    try std.testing.expect(deduper.isDuplicate(76, 1_000));
    try std.testing.expect(!deduper.isDuplicate(77, 1_000));
}
