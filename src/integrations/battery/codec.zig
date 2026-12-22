const std = @import("std");
const h = @import("home");

/// Synthetic reference vendor identifier for the separate manufacturer
/// advertisement decoder fixture. The standard path remains GATT Battery
/// Service 0x180F / Battery Level 0x2A19.
pub const manufacturer_company_id: u16 = 0x1234;
pub const manufacturer_prefix = [_]u8{ 0x42, 0x54, 0x01 };
pub const max_manufacturer_records: usize = 32;
pub const max_manufacturer_data_bytes: usize = 27;

pub const max_external_id_len: usize = 128;
pub const max_locator_len: usize = 256;
pub const max_credential_len: usize = 512;
pub const max_settings_len: usize = 8 * 1024;
pub const max_candidate_text_len: usize = 8 * 1024;

fn isHexChar(character: u8) bool {
    return (character >= '0' and character <= '9') or
        (character >= 'a' and character <= 'f') or
        (character >= 'A' and character <= 'F');
}

fn isSeparatedAddress(text: []const u8, separator: u8) bool {
    if (text.len != 17) return false;
    var index: usize = 0;
    while (index < text.len) : (index += 1) {
        if (index % 3 == 2) {
            if (text[index] != separator) return false;
        } else if (!isHexChar(text[index])) {
            return false;
        }
    }
    return true;
}

/// Detects raw BLE addresses in common display/BlueZ forms so they are never
/// accepted as persistent external identity or projected capability keys.
pub fn isRawBleAddress(value: []const u8) bool {
    if (isSeparatedAddress(value, ':') or isSeparatedAddress(value, '-')) return true;
    if (value.len == 12) {
        for (value) |character| {
            if (!isHexChar(character)) return false;
        }
        return true;
    }
    if (std.mem.startsWith(u8, value, "dev_") and value.len == 4 + 17) {
        return isSeparatedAddress(value[4..], '_');
    }
    return false;
}

fn printableText(value: []const u8, max_len: usize) bool {
    if (value.len > max_len) return false;
    if (!std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |character| {
        if (character < 0x20 or character == 0x7f) return false;
    }
    return true;
}

fn tokenText(value: []const u8, max_len: usize) bool {
    if (value.len == 0 or value.len > max_len) return false;
    for (value) |character| {
        if (character < 0x21 or character > 0x7e) return false;
    }
    return true;
}

/// Stable enrolled identity: bounded printable token that is not a raw BLE
/// address. A rotating address or device name never satisfies this check.
pub fn validExternalId(value: []const u8) bool {
    if (!tokenText(value, max_external_id_len)) return false;
    return !isRawBleAddress(value);
}

/// BlueZ object path or scoped locator for the enrolled endpoint.
pub fn validLocator(value: []const u8) bool {
    return tokenText(value, max_locator_len);
}

pub fn validCredential(value: []const u8) bool {
    return tokenText(value, max_credential_len);
}

pub fn validSettings(value: []const u8) bool {
    if (value.len == 0 or value.len > max_settings_len) return false;
    if (!std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |character| {
        if (character == 0) return false;
    }
    return true;
}

/// Validates the selected discovered/manual candidate before showing the
/// owner confirmation step. Matching metadata is only a hint; enrollment and
/// identity verification happen after confirmation through init.
pub fn validBleCandidate(candidate: h.Candidate) bool {
    const advertisement = candidate.advertisement;
    if (advertisement.transport != .ble) return false;
    if (advertisement.port != null) return false;
    if (!printableText(advertisement.instance_name, max_external_id_len)) return false;
    if (!printableText(advertisement.service_type, max_external_id_len)) return false;
    if (!printableText(advertisement.attributes, max_candidate_text_len)) return false;
    if (advertisement.addresses.len > 4) return false;
    for (advertisement.addresses) |address| {
        if (!tokenText(address, 64)) return false;
    }
    const has_hint = if (candidate.hint) |hint| hint.external_id != null or hint.model != null else false;
    if (advertisement.instance_name.len == 0 and
        advertisement.service_type.len == 0 and
        advertisement.addresses.len == 0 and
        !has_hint) return false;
    return true;
}

/// Pure manufacturer advertisement decoder. Unknown companies, malformed
/// payload lengths, wrong prefixes, out-of-range levels and conflicting valid
/// records are ignored. The result is untrusted metadata, never confirmed
/// identity or authorization.
pub fn decodeManufacturerBattery(report: h.BleReport) ?u8 {
    return decodeManufacturerRecords(report.manufacturer_records);
}

pub fn decodeManufacturerRecords(records: []const h.BleManufacturerRecord) ?u8 {
    if (records.len > max_manufacturer_records) return null;
    var found: ?u8 = null;
    for (records) |record| {
        if (record.company_id != manufacturer_company_id) continue;
        if (record.data.len > max_manufacturer_data_bytes) continue;
        if (record.data.len != manufacturer_prefix.len + 1) continue;
        if (!std.mem.eql(u8, record.data[0..manufacturer_prefix.len], &manufacturer_prefix)) continue;
        const level = record.data[manufacturer_prefix.len];
        h.validateValue(.battery, .{ .integer = @intCast(level) }) catch continue;
        if (found) |previous| {
            if (previous != level) return null;
            continue;
        }
        found = level;
    }
    return found;
}

test "manufacturer decoder accepts exact company prefix and single byte percentage" {
    const valid = manufacturer_prefix ++ [_]u8{77};
    const valid_zero = manufacturer_prefix ++ [_]u8{0};
    const valid_full = manufacturer_prefix ++ [_]u8{100};
    const records = [_]h.BleManufacturerRecord{
        .{ .company_id = manufacturer_company_id, .data = &valid },
    };
    try std.testing.expectEqual(@as(?u8, 77), decodeManufacturerRecords(&records));
    const report = h.BleReport{
        .address = "AA:BB:CC:DD:EE:FF",
        .manufacturer_records = &records,
        .last_seen_mono_ms = 1,
    };
    try std.testing.expectEqual(@as(?u8, 77), decodeManufacturerBattery(report));

    const zero_records = [_]h.BleManufacturerRecord{
        .{ .company_id = manufacturer_company_id, .data = &valid_zero },
    };
    try std.testing.expectEqual(@as(?u8, 0), decodeManufacturerRecords(&zero_records));
    const full_records = [_]h.BleManufacturerRecord{
        .{ .company_id = manufacturer_company_id, .data = &valid_full },
    };
    try std.testing.expectEqual(@as(?u8, 100), decodeManufacturerRecords(&full_records));
}

test "manufacturer decoder ignores unknown company and malformed lengths" {
    const valid = manufacturer_prefix ++ [_]u8{77};
    const short = [_]u8{ 0x42, 0x54 };
    const prefix_only = [_]u8{ 0x42, 0x54, 0x01 };
    const long = manufacturer_prefix ++ [_]u8{ 77, 0 };
    const wrong_prefix = [_]u8{ 0x42, 0x54, 0x02, 77 };
    const empty = [_]u8{};
    const level_101 = manufacturer_prefix ++ [_]u8{101};
    const level_255 = manufacturer_prefix ++ [_]u8{255};

    const unknown = [_]h.BleManufacturerRecord{
        .{ .company_id = 0x9999, .data = &valid },
    };
    try std.testing.expectEqual(@as(?u8, null), decodeManufacturerRecords(&unknown));

    const malformed = [_]h.BleManufacturerRecord{
        .{ .company_id = manufacturer_company_id, .data = &empty },
        .{ .company_id = manufacturer_company_id, .data = &short },
        .{ .company_id = manufacturer_company_id, .data = &prefix_only },
        .{ .company_id = manufacturer_company_id, .data = &long },
        .{ .company_id = manufacturer_company_id, .data = &wrong_prefix },
        .{ .company_id = manufacturer_company_id, .data = &level_101 },
        .{ .company_id = manufacturer_company_id, .data = &level_255 },
    };
    try std.testing.expectEqual(@as(?u8, null), decodeManufacturerRecords(&malformed));
    try std.testing.expectEqual(@as(?u8, null), decodeManufacturerRecords(&.{}));

    const mixed = [_]h.BleManufacturerRecord{
        .{ .company_id = 0x9999, .data = &valid },
        .{ .company_id = manufacturer_company_id, .data = &short },
        .{ .company_id = manufacturer_company_id, .data = &long },
        .{ .company_id = manufacturer_company_id, .data = &valid },
    };
    try std.testing.expectEqual(@as(?u8, 77), decodeManufacturerRecords(&mixed));

    const valid_100 = manufacturer_prefix ++ [_]u8{100};
    const conflicting = [_]h.BleManufacturerRecord{
        .{ .company_id = manufacturer_company_id, .data = &valid },
        .{ .company_id = manufacturer_company_id, .data = &valid_100 },
    };
    try std.testing.expectEqual(@as(?u8, null), decodeManufacturerRecords(&conflicting));
}

test "identity and configuration validators fail closed on raw addresses and empty fields" {
    try std.testing.expect(validExternalId("bonded-battery-001"));
    try std.testing.expect(!validExternalId(""));
    try std.testing.expect(!validExternalId("has space"));
    try std.testing.expect(!validExternalId("AA:BB:CC:DD:EE:FF"));
    try std.testing.expect(!validExternalId("aa-bb-cc-dd-ee-ff"));
    try std.testing.expect(!validExternalId("AABBCCDDEEFF"));
    try std.testing.expect(!validExternalId("dev_AA_BB_CC_DD_EE_FF"));
    try std.testing.expect(isRawBleAddress("AA:BB:CC:DD:EE:FF"));
    try std.testing.expect(isRawBleAddress("dev_AA_BB_CC_DD_EE_FF"));
    try std.testing.expect(!isRawBleAddress("bonded-battery-001"));

    try std.testing.expect(validLocator("/org/bluez/hci0/dev_11_22"));
    try std.testing.expect(!validLocator(""));
    try std.testing.expect(!validLocator("/org/bluez/hci0 with space"));
    try std.testing.expect(validCredential("fixture-secret"));
    try std.testing.expect(!validCredential(""));
    try std.testing.expect(!validCredential("line\nbreak"));
    try std.testing.expect(validSettings("{}"));
    try std.testing.expect(!validSettings(""));
    try std.testing.expect(!validSettings("bad\x00json"));
}

test "candidate validation requires BLE metadata and rejects malformed fields" {
    const candidate = h.Candidate{ .advertisement = .{
        .transport = .ble,
        .interface = "hci0",
        .service_type = "180f",
        .instance_name = "Battery sensor",
    } };
    try std.testing.expect(validBleCandidate(candidate));

    var wrong_transport = candidate;
    wrong_transport.advertisement.transport = .mdns;
    try std.testing.expect(!validBleCandidate(wrong_transport));

    var with_port = candidate;
    with_port.advertisement.port = 8080;
    try std.testing.expect(!validBleCandidate(with_port));

    var control_name = candidate;
    control_name.advertisement.instance_name = "bad\nname";
    try std.testing.expect(!validBleCandidate(control_name));

    const empty = h.Candidate{ .advertisement = .{ .transport = .ble } };
    try std.testing.expect(!validBleCandidate(empty));

    const partial = h.Candidate{ .advertisement = .{
        .transport = .ble,
        .service_type = "180f",
    } };
    try std.testing.expect(validBleCandidate(partial));

    const unnamed_with_hint = h.Candidate{
        .advertisement = .{ .transport = .ble },
        .hint = .{ .external_id = "bonded-battery-001" },
    };
    try std.testing.expect(validBleCandidate(unnamed_with_hint));
}
