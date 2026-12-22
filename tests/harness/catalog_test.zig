const std = @import("std");
const h = @import("home");

const expected_kind_names = [_][]const u8{
    "power",             "brightness",
    "color_temperature", "rgb",
    "motion",            "illuminance",
    "contact",           "temperature",
    "humidity",          "battery",
    "button",            "climate_mode",
    "target_temperature","fan_mode",
    "cover_position",    "cover_action",
    "energy",            "power_draw",
    "power_flow",        "energy_returned",
};

test "Kind catalog exactly contains the required semantic types" {
    const names = @typeInfo(h.Kind).@"enum".field_names;
    try std.testing.expectEqual(expected_kind_names.len, names.len);
    for (names, expected_kind_names) |name, expected| {
        try std.testing.expectEqualStrings(expected, name);
    }
}

test "catalog is the single descriptor source for every Kind" {
    const names = @typeInfo(h.Kind).@"enum".field_names;
    for (names) |name| {
        const kind = std.meta.stringToEnum(h.Kind, name).?;
        const desc = h.descriptor(kind);
        try std.testing.expectEqual(kind, desc.kind);
        try h.ensureCanonical(desc);
        try desc.validate();
    }
}

test "descriptors carry unit access bounds precision control and policies" {
    const power = h.descriptor(.power);
    try std.testing.expectEqual(h.Unit.none, power.unit);
    try std.testing.expectEqual(h.Access.read_write, power.access);
    try std.testing.expectEqual(h.Control.switch_toggle, power.default_control);
    try std.testing.expect(power.freshness_policy.max_age_ms != null);

    const brightness = h.descriptor(.brightness);
    try std.testing.expectEqual(h.Unit.percent, brightness.unit);
    try std.testing.expectEqual(@as(?i64, 0), brightness.min);
    try std.testing.expectEqual(@as(?i64, 100), brightness.max);
    try std.testing.expectEqual(@as(?i64, 1), brightness.step);
    try std.testing.expectEqual(@as(u8, 0), brightness.precision);

    const temperature = h.descriptor(.temperature);
    try std.testing.expectEqual(h.Unit.celsius_tenths, temperature.unit);
    try std.testing.expectEqual(@as(u8, 1), temperature.precision);

    const energy = h.descriptor(.energy);
    try std.testing.expectEqual(h.Unit.watt_hour, energy.unit);
    try std.testing.expectEqual(h.HistoryPolicy.retained, energy.history_policy);

    const power_flow = h.descriptor(.power_flow);
    try std.testing.expectEqual(h.Unit.watt, power_flow.unit);
    try std.testing.expectEqual(h.Access.read, power_flow.access);
    try std.testing.expectEqual(@as(?i64, -100_000), power_flow.min);
    try std.testing.expectEqual(@as(?i64, 100_000), power_flow.max);
    try std.testing.expectEqual(@as(?i64, 1), power_flow.step);
    try std.testing.expectEqual(@as(u8, 0), power_flow.precision);
    try std.testing.expectEqual(h.Control.none, power_flow.default_control);
    try std.testing.expectEqual(h.HistoryPolicy.changes, power_flow.history_policy);
    try std.testing.expectEqual(@as(?u64, 60_000), power_flow.freshness_policy.max_age_ms);
    try std.testing.expect(power_flow.freshness_policy.stale_on_missed_poll);

    const energy_returned = h.descriptor(.energy_returned);
    try std.testing.expectEqual(h.Unit.watt_hour, energy_returned.unit);
    try std.testing.expectEqual(h.Access.read, energy_returned.access);
    try std.testing.expectEqual(@as(?i64, 0), energy_returned.min);
    try std.testing.expectEqual(@as(?i64, 1_000_000_000_000), energy_returned.max);
    try std.testing.expectEqual(@as(?i64, 1), energy_returned.step);
    try std.testing.expectEqual(@as(u8, 0), energy_returned.precision);
    try std.testing.expectEqual(h.Control.none, energy_returned.default_control);
    try std.testing.expectEqual(h.HistoryPolicy.retained, energy_returned.history_policy);
    try std.testing.expectEqual(@as(?u64, 300_000), energy_returned.freshness_policy.max_age_ms);
    try std.testing.expect(energy_returned.freshness_policy.stale_on_missed_poll);

    const climate = h.descriptor(.climate_mode);
    try std.testing.expectEqualStrings("heat", climate.enum_symbols[1]);
    try std.testing.expectEqualStrings("off", climate.enum_symbols[0]);

    const cover_action = h.descriptor(.cover_action);
    try std.testing.expectEqual(h.Access.action, cover_action.access);
    try std.testing.expectEqualStrings("stop", cover_action.enum_symbols[2]);
}

test "temperature percentages and energy use explicit wire units" {
    try std.testing.expectEqual(@as(i64, 212), try h.celsiusToTenths(21.2));
    try std.testing.expectEqual(@as(i64, 50), try h.percentageFromRatio(0.5));
    try std.testing.expectEqual(@as(i64, 1), try h.energyWhFromJoules(3600));
    try std.testing.expectError(error.NonFinite, h.celsiusToTenths(std.math.nan(f64)));
    try std.testing.expectError(error.NonFinite, h.celsiusToTenths(std.math.inf(f64)));
    try std.testing.expectError(error.Overflow, h.celsiusToTenths(1e300));
    try std.testing.expectError(error.OutOfRange, h.celsiusToTenths(125.1));
    try std.testing.expectError(error.NonFinite, h.percentageFromRatio(std.math.nan(f64)));
    try std.testing.expectError(error.OutOfRange, h.percentageFromRatio(1.01));
    try std.testing.expectError(error.OutOfRange, h.percentageFromRatio(-0.01));
    try std.testing.expectError(error.NonFinite, h.energyWhFromJoules(std.math.inf(f64)));
    try std.testing.expectError(error.Overflow, h.energyWhFromJoules(1e300));
    try std.testing.expectError(error.OutOfRange, h.energyWhFromJoules(-1));
}

test "value validation enforces descriptor shape bounds symbols and steps" {
    try h.validateValue(.power, .{ .boolean = true });
    try h.validateValue(.power_flow, .{ .integer = -100_000 });
    try h.validateValue(.power_flow, .{ .integer = 0 });
    try h.validateValue(.power_flow, .{ .integer = 100_000 });
    try h.validateValue(.energy_returned, .{ .integer = 0 });
    try h.validateValue(.energy_returned, .{ .integer = 1_000_000_000_000 });
    try h.validateValue(.brightness, .{ .integer = 73 });
    try h.validateValue(.temperature, .{ .integer = 215 });
    try h.validateValue(.battery, .{ .integer = 100 });
    try h.validateValue(.rgb, .{ .rgb = .{ 1, 2, 3 } });
    try h.validateValue(.button, .{ .trigger = {} });
    try h.validateValue(.climate_mode, .{ .symbol = "heat" });
    try h.validateValue(.cover_action, .{ .symbol = "stop" });

    try std.testing.expectError(error.InvalidType, h.validateValue(.power, .{ .integer = 1 }));
    try std.testing.expectError(error.OutOfRange, h.validateValue(.power_flow, .{ .integer = -100_001 }));
    try std.testing.expectError(error.OutOfRange, h.validateValue(.power_flow, .{ .integer = 100_001 }));
    try std.testing.expectError(error.InvalidType, h.validateValue(.power_flow, .{ .boolean = true }));
    try std.testing.expectError(error.OutOfRange, h.validateValue(.energy_returned, .{ .integer = -1 }));
    try std.testing.expectError(error.OutOfRange, h.validateValue(.energy_returned, .{ .integer = 1_000_000_000_001 }));
    try std.testing.expectError(error.InvalidType, h.validateValue(.energy_returned, .{ .boolean = true }));
    try std.testing.expectError(error.OutOfRange, h.validateValue(.brightness, .{ .integer = 101 }));
    try std.testing.expectError(error.OutOfRange, h.validateValue(.temperature, .{ .integer = 1_251 }));
    try std.testing.expectError(error.OutOfRange, h.validateValue(.target_temperature, .{ .integer = 40 }));
    try std.testing.expectError(error.InvalidStep, h.validateValue(.target_temperature, .{ .integer = 206 }));
    try std.testing.expectError(error.UnknownSymbol, h.validateValue(.climate_mode, .{ .symbol = "HEAT" }));
    try std.testing.expectError(error.InvalidType, h.validateValue(.climate_mode, .{ .integer = 1 }));
    try std.testing.expectError(error.InvalidType, h.validateValue(.rgb, .{ .integer = 1 }));
    try std.testing.expectError(error.InvalidType, h.validateValue(.button, .{ .boolean = false }));
}

test "tampered descriptors are rejected by canonical catalog validation" {
    var desc = h.descriptor(.brightness);
    desc.max = 200;
    try std.testing.expectError(error.InvalidBounds, desc.validate());

    desc = h.descriptor(.temperature);
    desc.unit = .percent;
    try std.testing.expectError(error.InvalidUnit, desc.validate());

    desc = h.descriptor(.power);
    desc.access = .action;
    try std.testing.expectError(error.InvalidAccess, desc.validate());

    desc = h.descriptor(.climate_mode);
    desc.enum_symbols = &[_][]const u8{"heat"};
    try std.testing.expectError(error.InvalidSymbols, desc.validate());

    desc = h.descriptor(.power);
    desc.freshness_policy.max_age_ms = 1;
    try std.testing.expectError(error.InvalidFreshnessPolicy, desc.validate());

    desc = h.descriptor(.power);
    desc.freshness_policy.stale_on_missed_poll = false;
    try std.testing.expectError(error.InvalidFreshnessPolicy, desc.validate());
}

test "canonical validation compares enum content rather than slice identity" {
    var symbols = [_][]const u8{ "off", "heat", "cool", "auto", "dry", "fan" };
    var desc = h.descriptor(.climate_mode);
    desc.enum_symbols = &symbols;
    try h.ensureCanonical(desc);
    symbols[4] = "warm";
    try std.testing.expectError(error.InvalidSymbols, h.ensureCanonical(desc));
}
