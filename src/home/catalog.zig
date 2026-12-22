const std = @import("std");

pub const Access = enum {
    read,
    read_write,
    action,
};

pub const Kind = enum {
    power,
    brightness,
    color_temperature,
    rgb,
    motion,
    illuminance,
    contact,
    temperature,
    humidity,
    battery,
    button,
    climate_mode,
    target_temperature,
    fan_mode,
    cover_position,
    cover_action,
    energy,
    power_draw,
    power_flow,
    energy_returned,
    machine_state,
    remaining_time,
    machine_action,
    wrinkle_prevention,
    sanitize,
    machine_remote_control,
    device_status,
    wan_status,
    client_count,
    port_state,
    link_speed,
    recording_state,
    event,
};

pub const Unit = enum {
    none,
    percent,
    celsius_tenths,
    mired,
    lux,
    watt_hour,
    watt,
    rgb,
    seconds,
    count,
    mbps,
};

pub const Value = union(enum) {
    boolean: bool,
    integer: i64,
    symbol: []const u8,
    rgb: [3]u8,
    trigger: void,
};

pub const Control = enum {
    none,
    switch_toggle,
    slider,
    color,
    selector,
    button,
};

pub const HistoryPolicy = enum {
    none,
    changes,
    retained,
};

pub const FreshnessPolicy = struct {
    max_age_ms: ?u64 = null,
    stale_on_missed_poll: bool = false,

    pub fn validate(self: FreshnessPolicy) DescriptorError!void {
        if (self.max_age_ms) |age| {
            if (age == 0) return error.InvalidFreshnessPolicy;
        }
    }
};

pub const Descriptor = struct {
    kind: Kind,
    unit: Unit,
    access: Access,
    enum_symbols: []const []const u8 = &.{},
    min: ?i64 = null,
    max: ?i64 = null,
    step: ?i64 = null,
    precision: u8 = 0,
    default_control: Control = .none,
    history_policy: HistoryPolicy = .changes,
    freshness_policy: FreshnessPolicy = .{},

    pub fn validate(self: Descriptor) DescriptorError!void {
        const canonical = descriptor(self.kind);
        if (self.unit != canonical.unit) return error.InvalidUnit;
        if (self.access != canonical.access) return error.InvalidAccess;
        if (self.default_control != canonical.default_control) return error.InvalidDefaultControl;
        if (self.history_policy != canonical.history_policy) return error.InvalidHistoryPolicy;
        if (!std.meta.eql(self.freshness_policy, canonical.freshness_policy)) return error.InvalidFreshnessPolicy;
        try self.freshness_policy.validate();
        try validateBounds(self);
        try validateSymbols(self);
    }
};

pub const DescriptorError = error{
    InvalidDescriptor,
    InvalidKind,
    InvalidUnit,
    InvalidAccess,
    InvalidDefaultControl,
    InvalidHistoryPolicy,
    InvalidFreshnessPolicy,
    InvalidBounds,
    InvalidStep,
    InvalidSymbols,
    InvalidPrecision,
};

pub const ValueError = error{
    InvalidDescriptor,
    InvalidType,
    OutOfRange,
    InvalidStep,
    UnknownSymbol,
    NonFinite,
    Overflow,
};

const climate_mode_symbols = [_][]const u8{ "off", "heat", "cool", "auto", "dry", "fan" };
const fan_mode_symbols = [_][]const u8{ "auto", "low", "medium", "high" };
const cover_action_symbols = [_][]const u8{ "open", "close", "stop" };
const machine_state_symbols = [_][]const u8{ "off", "ready", "delayed", "running", "paused", "finished", "error" };
const machine_action_symbols = [_][]const u8{ "start", "pause", "stop" };
const device_status_symbols = [_][]const u8{ "online", "offline", "degraded", "pending", "upgrading", "unknown" };
const wan_status_symbols = [_][]const u8{ "up", "down", "degraded", "unknown" };
const port_state_symbols = [_][]const u8{ "up", "down", "disabled", "unknown" };
const recording_state_symbols = [_][]const u8{ "recording", "idle", "disabled", "unavailable", "unknown" };

pub fn descriptor(kind: Kind) Descriptor {
    return switch (kind) {
        .power => .{
            .kind = kind,
            .unit = .none,
            .access = .read_write,
            .default_control = .switch_toggle,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .brightness => .{
            .kind = kind,
            .unit = .percent,
            .access = .read_write,
            .min = 0,
            .max = 100,
            .step = 1,
            .precision = 0,
            .default_control = .slider,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .color_temperature => .{
            .kind = kind,
            .unit = .mired,
            .access = .read_write,
            .min = 153,
            .max = 500,
            .step = 1,
            .precision = 0,
            .default_control = .slider,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .rgb => .{
            .kind = kind,
            .unit = .rgb,
            .access = .read_write,
            .default_control = .color,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .motion => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .freshness_policy = .{ .max_age_ms = 30_000, .stale_on_missed_poll = true },
        },
        .illuminance => .{
            .kind = kind,
            .unit = .lux,
            .access = .read,
            .min = 0,
            .max = 100_000,
            .step = 1,
            .precision = 0,
            .freshness_policy = .{ .max_age_ms = 30_000, .stale_on_missed_poll = true },
        },
        .contact => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .temperature => .{
            .kind = kind,
            .unit = .celsius_tenths,
            .access = .read,
            .min = -400,
            .max = 1_250,
            .step = 1,
            .precision = 1,
            .freshness_policy = .{ .max_age_ms = 120_000, .stale_on_missed_poll = true },
        },
        .humidity => .{
            .kind = kind,
            .unit = .percent,
            .access = .read,
            .min = 0,
            .max = 100,
            .step = 1,
            .precision = 0,
            .freshness_policy = .{ .max_age_ms = 120_000, .stale_on_missed_poll = true },
        },
        .battery => .{
            .kind = kind,
            .unit = .percent,
            .access = .read,
            .min = 0,
            .max = 100,
            .step = 1,
            .precision = 0,
            .freshness_policy = .{ .max_age_ms = 300_000, .stale_on_missed_poll = true },
        },
        .button => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .default_control = .button,
            .history_policy = .none,
            .freshness_policy = .{ .stale_on_missed_poll = true },
        },
        .climate_mode => .{
            .kind = kind,
            .unit = .none,
            .access = .read_write,
            .enum_symbols = &climate_mode_symbols,
            .default_control = .selector,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .target_temperature => .{
            .kind = kind,
            .unit = .celsius_tenths,
            .access = .read_write,
            .min = 50,
            .max = 350,
            .step = 5,
            .precision = 1,
            .default_control = .slider,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .fan_mode => .{
            .kind = kind,
            .unit = .none,
            .access = .read_write,
            .enum_symbols = &fan_mode_symbols,
            .default_control = .selector,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .cover_position => .{
            .kind = kind,
            .unit = .percent,
            .access = .read_write,
            .min = 0,
            .max = 100,
            .step = 1,
            .precision = 0,
            .default_control = .slider,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .cover_action => .{
            .kind = kind,
            .unit = .none,
            .access = .action,
            .enum_symbols = &cover_action_symbols,
            .default_control = .button,
            .history_policy = .none,
            .freshness_policy = .{ .stale_on_missed_poll = true },
        },
        .energy => .{
            .kind = kind,
            .unit = .watt_hour,
            .access = .read,
            .min = 0,
            .max = 1_000_000_000_000,
            .step = 1,
            .precision = 0,
            .history_policy = .retained,
            .freshness_policy = .{ .max_age_ms = 300_000, .stale_on_missed_poll = true },
        },
        .power_draw => .{
            .kind = kind,
            .unit = .watt,
            .access = .read,
            .min = 0,
            .max = 100_000,
            .step = 1,
            .precision = 0,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .power_flow => .{
            .kind = kind,
            .unit = .watt,
            .access = .read,
            .min = -100_000,
            .max = 100_000,
            .step = 1,
            .precision = 0,
            .history_policy = .changes,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .energy_returned => .{
            .kind = kind,
            .unit = .watt_hour,
            .access = .read,
            .min = 0,
            .max = 1_000_000_000_000,
            .step = 1,
            .precision = 0,
            .history_policy = .retained,
            .freshness_policy = .{ .max_age_ms = 300_000, .stale_on_missed_poll = true },
        },
        .machine_state => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .enum_symbols = &machine_state_symbols,
            .freshness_policy = .{ .max_age_ms = 120_000, .stale_on_missed_poll = true },
        },
        .remaining_time => .{
            .kind = kind,
            .unit = .seconds,
            .access = .read,
            .min = 0,
            .max = 31_536_000,
            .step = 1,
            .precision = 0,
            .freshness_policy = .{ .max_age_ms = 120_000, .stale_on_missed_poll = true },
        },
        .machine_action => .{
            .kind = kind,
            .unit = .none,
            .access = .action,
            .enum_symbols = &machine_action_symbols,
            .default_control = .button,
            .history_policy = .none,
            .freshness_policy = .{ .stale_on_missed_poll = true },
        },
        .wrinkle_prevention => .{
            .kind = kind,
            .unit = .none,
            .access = .read_write,
            .default_control = .switch_toggle,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .sanitize => .{
            .kind = kind,
            .unit = .none,
            .access = .read_write,
            .default_control = .switch_toggle,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .machine_remote_control => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .device_status => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .enum_symbols = &device_status_symbols,
            .default_control = .none,
            .history_policy = .changes,
            .freshness_policy = .{ .max_age_ms = 120_000, .stale_on_missed_poll = true },
        },
        .wan_status => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .enum_symbols = &wan_status_symbols,
            .default_control = .none,
            .history_policy = .changes,
            .freshness_policy = .{ .max_age_ms = 120_000, .stale_on_missed_poll = true },
        },
        .client_count => .{
            .kind = kind,
            .unit = .count,
            .access = .read,
            .min = 0,
            .max = 1_000_000,
            .step = 1,
            .precision = 0,
            .default_control = .none,
            .history_policy = .changes,
            .freshness_policy = .{ .max_age_ms = 60_000, .stale_on_missed_poll = true },
        },
        .port_state => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .enum_symbols = &port_state_symbols,
            .default_control = .none,
            .history_policy = .changes,
            .freshness_policy = .{ .max_age_ms = 120_000, .stale_on_missed_poll = true },
        },
        .link_speed => .{
            .kind = kind,
            .unit = .mbps,
            .access = .read,
            .min = 0,
            .max = 1_000_000,
            .step = 1,
            .precision = 0,
            .default_control = .none,
            .history_policy = .changes,
            .freshness_policy = .{ .max_age_ms = 120_000, .stale_on_missed_poll = true },
        },
        .recording_state => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .enum_symbols = &recording_state_symbols,
            .default_control = .none,
            .history_policy = .changes,
            .freshness_policy = .{ .max_age_ms = 120_000, .stale_on_missed_poll = true },
        },
        .event => .{
            .kind = kind,
            .unit = .none,
            .access = .read,
            .default_control = .none,
            .history_policy = .none,
            .freshness_policy = .{ .stale_on_missed_poll = true },
        },
    };
}

pub fn ensureCanonical(candidate: Descriptor) DescriptorError!void {
    try candidate.validate();
}

pub fn validateValue(kind: Kind, value: Value) (ValueError || DescriptorError)!void {
    const desc = descriptor(kind);
    try ensureCanonical(desc);

    if (desc.enum_symbols.len != 0) {
        const symbol = switch (value) {
            .symbol => |symbol| symbol,
            else => return error.InvalidType,
        };
        for (desc.enum_symbols) |allowed| {
            if (std.mem.eql(u8, allowed, symbol)) return;
        }
        return error.UnknownSymbol;
    }

    if (desc.unit == .rgb) {
        switch (value) {
            .rgb => return,
            else => return error.InvalidType,
        }
    }

    if (kind == .button or kind == .event) {
        switch (value) {
            .trigger => return,
            else => return error.InvalidType,
        }
    }

    if (desc.unit == .none) {
        switch (value) {
            .boolean => return,
            else => return error.InvalidType,
        }
    }

    const integer = switch (value) {
        .integer => |integer| integer,
        else => return error.InvalidType,
    };
    if (desc.min) |min| {
        if (integer < min) return error.OutOfRange;
    }
    if (desc.max) |max| {
        if (integer > max) return error.OutOfRange;
    }
    if (desc.step) |step| {
        if (step <= 0) return error.InvalidStep;
        if (desc.min) |min| {
            const offset = integer -% min;
            if (@rem(offset, step) != 0) return error.InvalidStep;
        }
    }
}

pub const ConversionError = error{
    NonFinite,
    Overflow,
    OutOfRange,
};

pub fn celsiusToTenths(celsius: f64) ConversionError!i64 {
    if (std.math.isNan(celsius)) return error.NonFinite;
    if (std.math.isInf(celsius)) return error.NonFinite;
    const scaled = celsius * 10.0;
    if (scaled < @as(f64, @floatFromInt(std.math.minInt(i64))) or
        scaled > @as(f64, @floatFromInt(std.math.maxInt(i64)))) return error.Overflow;
    const rounded = @round(scaled);
    const result: i64 = @intFromFloat(rounded);
    const desc = descriptor(.temperature);
    if (result < desc.min.? or result > desc.max.?) return error.OutOfRange;
    return result;
}

pub fn percentageFromRatio(ratio: f64) ConversionError!i64 {
    if (std.math.isNan(ratio)) return error.NonFinite;
    if (std.math.isInf(ratio)) return error.NonFinite;
    if (ratio < 0.0 or ratio > 1.0) return error.OutOfRange;
    const scaled = ratio * 100.0;
    if (scaled < @as(f64, @floatFromInt(std.math.minInt(i64))) or
        scaled > @as(f64, @floatFromInt(std.math.maxInt(i64)))) return error.Overflow;
    const result: i64 = @intFromFloat(@round(scaled));
    return result;
}

pub fn energyWhFromJoules(joules: f64) ConversionError!i64 {
    if (std.math.isNan(joules)) return error.NonFinite;
    if (std.math.isInf(joules)) return error.NonFinite;
    if (joules < 0.0) return error.OutOfRange;
    const scaled = joules / 3600.0;
    if (scaled < @as(f64, @floatFromInt(std.math.minInt(i64))) or
        scaled > @as(f64, @floatFromInt(std.math.maxInt(i64)))) return error.Overflow;
    const result: i64 = @intFromFloat(@round(scaled));
    const desc = descriptor(.energy);
    if (result < desc.min.? or result > desc.max.?) return error.OutOfRange;
    return result;
}

fn validateBounds(desc: Descriptor) DescriptorError!void {
    const canonical = descriptor(desc.kind);
    if (!std.meta.eql(desc.min, canonical.min) or
        !std.meta.eql(desc.max, canonical.max) or
        !std.meta.eql(desc.step, canonical.step) or
        desc.precision != canonical.precision) return error.InvalidBounds;

    if (desc.min) |min| {
        if (desc.max) |max| {
            if (min > max) return error.InvalidBounds;
        }
    }
    if (desc.step) |step| {
        if (step <= 0) return error.InvalidStep;
    }
    if (desc.precision > 3) return error.InvalidPrecision;
}

fn validateSymbols(desc: Descriptor) DescriptorError!void {
    const canonical = descriptor(desc.kind);
    if (desc.enum_symbols.len == 0 and canonical.enum_symbols.len != 0) return error.InvalidSymbols;
    if (desc.enum_symbols.len != 0) {
        if (canonical.enum_symbols.len == 0) return error.InvalidSymbols;
        if (desc.enum_symbols.len != canonical.enum_symbols.len) return error.InvalidSymbols;
        for (desc.enum_symbols, canonical.enum_symbols) |actual, expected| {
            if (!std.mem.eql(u8, actual, expected)) return error.InvalidSymbols;
        }
    }
}
