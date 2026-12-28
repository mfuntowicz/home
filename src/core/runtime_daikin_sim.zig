//! Sanitized Daikin reversible-unit simulator matching the exact transport keys
//! and payload shapes used by `src/integrations/daikin/client.zig`. Local LAN
//! and ONECTA cloud paths share one deterministic unit state. No network I/O
//! happens here and no compressor activity is inferred from Heat mode.
const std = @import("std");
const h = @import("home");
const faults = @import("runtime_sim_faults.zig");

pub const Unit = struct {
    model: []const u8 = "FTXM25R",
    firmware: []const u8 = "1.2.3",
    controller: []const u8 = "BRP069B41",
    outdoor_group: []const u8 = "OUT-1",
    power: bool = false,
    mode: []const u8 = "heat",
    target_tenths: i64 = 220,
    fan: []const u8 = "auto",
    measured_tenths: ?i64 = 215,
    active: ?bool = false,
    lockout: bool = false,
    protect: []const u8 = "none",
    shum: i64 = 0,
    dt1: []const u8 = "22.0",
    dt2: []const u8 = "M",
    dt3: []const u8 = "22.0",
    dt4: []const u8 = "22.0",
    dh1: i64 = 0,
    dh2: i64 = 0,
    dh3: i64 = 0,
    dh4: i64 = 0,
    swing: []const u8 = "off",
    f_rate: i64 = 0,
};

pub const Member = struct {
    unit_id: []const u8,
    room: []const u8,
    mode: []const u8 = "off",
};

pub const DaikinState = struct {
    unit: Unit = .{},
    group_mode: []const u8 = "heat",
    members: []Member = &.{},
    faults: []faults.Fault = &.{},
    writes: u64 = 0,
    write_requests: u64 = 0,
    control_requests: u64 = 0,
};

pub const Outcome = struct {
    status: u16 = 200,
    body: []u8 = &.{},
    changed: bool = false,
    applied_write: bool = false,
    err: ?h.DriverError = null,
};

pub const local_get_model = "GET /aircon/get_model_info";
pub const local_get_control = "GET /aircon/get_control_info";
pub const local_get_sensor = "GET /aircon/get_sensor_info";
pub const local_get_group = "GET /aircon/get_group_info";
pub const local_set_control = "PUT /aircon/set_control_info";
pub const cloud_get_model = "GET /onecta/v1/model_info";
pub const cloud_get_control = "GET /onecta/v1/control_info";
pub const cloud_get_sensor = "GET /onecta/v1/sensor_info";
pub const cloud_get_group = "GET /onecta/v1/group_info";
pub const cloud_put_mode = "PUT /onecta/v1/mode";
pub const cloud_put_temperature = "PUT /onecta/v1/temperature";
pub const cloud_put_fan = "PUT /onecta/v1/fan";

pub fn isRequest(key: []const u8) bool {
    const keys = [_][]const u8{
        local_get_model,   local_get_control,     local_get_sensor,
        local_get_group,   local_set_control,     cloud_get_model,
        cloud_get_control, cloud_get_sensor,      cloud_get_group,
        cloud_put_mode,    cloud_put_temperature, cloud_put_fan,
    };
    for (keys) |candidate| {
        if (std.mem.eql(u8, key, candidate)) return true;
    }
    return false;
}

pub fn validate(state: *const DaikinState) bool {
    const unit = state.unit;
    if (unit.model.len == 0 or unit.firmware.len == 0 or unit.controller.len == 0 or unit.outdoor_group.len == 0) return false;
    if (!std.mem.eql(u8, unit.mode, "heat") and !std.mem.eql(u8, unit.mode, "off")) return false;
    if (unit.power and !std.mem.eql(u8, unit.mode, "heat")) return false;
    if (unit.active == true and !unit.power) return false;
    if (unit.target_tenths < 50 or unit.target_tenths > 350) return false;
    if (!validFan(unit.fan)) return false;
    if (!validProtect(unit.protect)) return false;
    if (unit.dt1.len == 0 or unit.dt2.len == 0 or unit.dt3.len == 0 or unit.dt4.len == 0 or unit.swing.len == 0) return false;
    if (!faults.validateState(state.faults)) return false;
    if (!validMode(state.group_mode)) return false;
    if (state.members.len == 0 or state.members.len > 32) return false;
    for (state.members, 0..) |member, outer| {
        if (member.unit_id.len == 0 or member.room.len == 0) return false;
        if (!validMode(member.mode)) return false;
        if (std.mem.findAny(u8, member.room, ":;\"\\") != null) return false;
        for (state.members[outer + 1 ..]) |other| {
            if (std.mem.eql(u8, other.unit_id, member.unit_id)) return false;
        }
    }
    return true;
}

fn validMode(value: []const u8) bool {
    const modes = [_][]const u8{ "off", "heat", "cool", "auto", "dry", "fan" };
    for (modes) |mode| {
        if (std.mem.eql(u8, value, mode)) return true;
    }
    return false;
}

fn validFan(value: []const u8) bool {
    const fans = [_][]const u8{ "auto", "low", "medium", "high" };
    for (fans) |fan| {
        if (std.mem.eql(u8, value, fan)) return true;
    }
    return false;
}

fn validProtect(value: []const u8) bool {
    const values = [_][]const u8{ "none", "defrost", "freeze_guard", "hot_start" };
    for (values) |candidate| {
        if (std.mem.eql(u8, value, candidate)) return true;
    }
    return false;
}

fn formatTenths(buffer: []u8, tenths: i64) ![]const u8 {
    if (tenths < -400 or tenths > 1250) return error.InvalidResponse;
    const negative = tenths < 0;
    const absolute: i64 = if (negative) -tenths else tenths;
    return std.fmt.bufPrint(buffer, "{s}{d}.{d}", .{
        if (negative) "-" else "",
        @divTrunc(absolute, 10),
        @rem(absolute, 10),
    }) catch error.InvalidResponse;
}

fn parseTenths(text: []const u8) ?i64 {
    var index: usize = 0;
    var negative = false;
    if (text.len == 0) return null;
    if (text[0] == '-') {
        negative = true;
        index = 1;
    }
    if (index >= text.len) return null;
    var whole: i64 = 0;
    var digits: usize = 0;
    while (index < text.len and text[index] >= '0' and text[index] <= '9') : (index += 1) {
        whole = whole * 10 + @as(i64, text[index] - '0');
        digits += 1;
    }
    if (digits == 0) return null;
    var fraction: i64 = 0;
    if (index < text.len) {
        if (text[index] != '.' or index + 1 != text.len - 1) return null;
        if (text[index + 1] < '0' or text[index + 1] > '9') return null;
        fraction = text[index + 1] - '0';
        index += 2;
    }
    if (index != text.len) return null;
    const tenths = whole * 10 + fraction;
    if (tenths > 4_000) return null;
    return if (negative) -tenths else tenths;
}

fn writeModel(writer: *std.Io.Writer, state: *const DaikinState) !void {
    try writer.print("ret=OK,model={s},sw={s},controller={s},outdoor_group={s}", .{
        state.unit.model,
        state.unit.firmware,
        state.unit.controller,
        state.unit.outdoor_group,
    });
}

fn writeControl(writer: *std.Io.Writer, state: *const DaikinState) !void {
    var stemp: [16]u8 = undefined;
    const target = try formatTenths(&stemp, state.unit.target_tenths);
    try writer.print(
        "ret=OK,pow={d},mode={s},stemp={s},fan={s},shum={d},dt1={s},dt2={s},dt3={s},dt4={s},dh1={d},dh2={d},dh3={d},dh4={d},swing={s},f_rate={d}",
        .{
            @intFromBool(state.unit.power),
            state.unit.mode,
            target,
            state.unit.fan,
            state.unit.shum,
            state.unit.dt1,
            state.unit.dt2,
            state.unit.dt3,
            state.unit.dt4,
            state.unit.dh1,
            state.unit.dh2,
            state.unit.dh3,
            state.unit.dh4,
            state.unit.swing,
            state.unit.f_rate,
        },
    );
    if (state.unit.active) |active| {
        try writer.print(",active={d}", .{@intFromBool(active)});
    }
    try writer.print(",lockout={d},protect={s}", .{
        @intFromBool(state.unit.lockout),
        state.unit.protect,
    });
}

fn writeSensor(writer: *std.Io.Writer, state: *const DaikinState) !void {
    if (state.unit.measured_tenths) |tenths| {
        var buffer: [16]u8 = undefined;
        const text = try formatTenths(&buffer, tenths);
        try writer.print("ret=OK,htemp={s},otemp=12.0", .{text});
    } else {
        try writer.writeAll("ret=OK,htemp=--,otemp=12.0");
    }
}

fn writeGroup(writer: *std.Io.Writer, state: *const DaikinState) !void {
    try writer.print("ret=OK,outdoor_group={s},mode={s},members=", .{
        state.unit.outdoor_group,
        state.group_mode,
    });
    for (state.members, 0..) |member, index| {
        if (index != 0) try writer.writeByte(';');
        try writer.print("{s}:{s}:{s}", .{ member.unit_id, member.room, member.mode });
    }
}

fn statusResponse(allocator: std.mem.Allocator, status: u16, body: []const u8) !Outcome {
    var out = std.Io.Writer.Allocating.init(allocator);
    try out.writer.writeAll(body);
    var list = out.toArrayList();
    return .{ .status = status, .body = try list.toOwnedSlice(allocator) };
}

const FaultResult = struct {
    outcome: ?Outcome = null,
    changed: bool = false,
};

fn readFault(state: *DaikinState, allocator: std.mem.Allocator, operation: []const u8) !FaultResult {
    const pending = faults.find(state.faults, operation) orelse return .{};
    if (pending.skipped) {
        faults.consumeSkip(state.faults, pending.index);
        return .{ .changed = true };
    }
    faults.consume(allocator, state.faults, pending.index);
    if (faults.errorFor(pending.fault)) |err| {
        return .{ .outcome = .{ .err = err, .changed = true }, .changed = true };
    }
    var outcome = try statusResponse(allocator, pending.fault.status, "");
    outcome.changed = true;
    return .{ .outcome = outcome, .changed = true };
}

const ParsedField = struct { key: []const u8, value: []const u8 };

fn parseFields(arena_allocator: std.mem.Allocator, body: []const u8, allowed: []const []const u8) ![]ParsedField {
    var list = std.ArrayList(ParsedField).empty;
    errdefer list.deinit(arena_allocator);
    var parts = std.mem.splitScalar(u8, body, '&');
    while (parts.next()) |part| {
        const eq = std.mem.indexOfScalar(u8, part, '=') orelse return error.InvalidResponse;
        const key = part[0..eq];
        const value = part[eq + 1 ..];
        var known = false;
        for (allowed) |candidate| {
            if (std.mem.eql(u8, candidate, key)) known = true;
        }
        if (!known) return error.InvalidResponse;
        if (value.len == 0 or value.len > 256) return error.InvalidResponse;
        for (value) |character| {
            if (character <= 0x20 or character >= 0x7f or character == ',' or character == '=' or character == '&') return error.InvalidResponse;
        }
        for (list.items) |existing| {
            if (std.mem.eql(u8, existing.key, key)) return error.InvalidResponse;
        }
        try list.append(arena_allocator, .{ .key = key, .value = value });
    }
    return list.toOwnedSlice(arena_allocator);
}

fn required(fields: []const ParsedField, key: []const u8) ![]const u8 {
    for (fields) |field| {
        if (std.mem.eql(u8, field.key, key)) return field.value;
    }
    return error.InvalidResponse;
}

fn parseBool(text: []const u8) !bool {
    if (std.mem.eql(u8, text, "0")) return false;
    if (std.mem.eql(u8, text, "1")) return true;
    return error.InvalidResponse;
}

fn applyFields(state: *DaikinState, fields: []const ParsedField) !void {
    const unit = &state.unit;
    const power = try parseBool(try required(fields, "pow"));
    const mode = try required(fields, "mode");
    if (!std.mem.eql(u8, mode, "heat") and !std.mem.eql(u8, mode, "off")) return error.InvalidResponse;
    if (power and !std.mem.eql(u8, mode, "heat")) return error.InvalidResponse;
    const stemp = parseTenths(try required(fields, "stemp")) orelse return error.InvalidResponse;
    if (stemp < 50 or stemp > 350) return error.InvalidResponse;
    const fan = try required(fields, "fan");
    if (!validFan(fan)) return error.InvalidResponse;
    const protect = try required(fields, "protect");
    if (!validProtect(protect)) return error.InvalidResponse;

    unit.power = power;
    unit.mode = mode;
    unit.target_tenths = stemp;
    unit.fan = fan;
    unit.protect = protect;
    unit.shum = try std.fmt.parseInt(i64, try required(fields, "shum"), 10);
    unit.dt1 = try required(fields, "dt1");
    unit.dt2 = try required(fields, "dt2");
    unit.dt3 = try required(fields, "dt3");
    unit.dt4 = try required(fields, "dt4");
    unit.dh1 = try std.fmt.parseInt(i64, try required(fields, "dh1"), 10);
    unit.dh2 = try std.fmt.parseInt(i64, try required(fields, "dh2"), 10);
    unit.dh3 = try std.fmt.parseInt(i64, try required(fields, "dh3"), 10);
    unit.dh4 = try std.fmt.parseInt(i64, try required(fields, "dh4"), 10);
    unit.swing = try required(fields, "swing");
    unit.f_rate = try std.fmt.parseInt(i64, try required(fields, "f_rate"), 10);
    if (std.mem.findAny(u8, unit.dt1, ",=") != null or std.mem.findAny(u8, unit.dt2, ",=") != null or
        std.mem.findAny(u8, unit.dt3, ",=") != null or std.mem.findAny(u8, unit.dt4, ",=") != null or
        std.mem.findAny(u8, unit.swing, ",=") != null) return error.InvalidResponse;
    unit.lockout = try parseBool(try required(fields, "lockout"));
    unit.active = try parseBool(try required(fields, "active"));
    if (unit.active.? and !unit.power) return error.InvalidResponse;
}

pub fn handle(
    state: *DaikinState,
    allocator: std.mem.Allocator,
    request: h.TransportRequest,
) !Outcome {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    if (std.mem.eql(u8, request.key, local_get_model) or std.mem.eql(u8, request.key, cloud_get_model)) {
        const fault = try readFault(state, allocator, "get_model");
        if (fault.outcome) |outcome| return outcome;
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try writeModel(&out.writer, state);
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = fault.changed,
        };
    }
    if (std.mem.eql(u8, request.key, local_get_control) or std.mem.eql(u8, request.key, cloud_get_control)) {
        state.control_requests += 1;
        const fault = try readFault(state, allocator, "get_control");
        if (fault.outcome) |outcome| return outcome;
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try writeControl(&out.writer, state);
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = fault.changed,
        };
    }
    if (std.mem.eql(u8, request.key, local_get_sensor) or std.mem.eql(u8, request.key, cloud_get_sensor)) {
        const fault = try readFault(state, allocator, "get_sensor");
        if (fault.outcome) |outcome| return outcome;
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try writeSensor(&out.writer, state);
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = fault.changed,
        };
    }
    if (std.mem.eql(u8, request.key, local_get_group) or std.mem.eql(u8, request.key, cloud_get_group)) {
        const fault = try readFault(state, allocator, "get_group");
        if (fault.outcome) |outcome| return outcome;
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try writeGroup(&out.writer, state);
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = fault.changed,
        };
    }

    const write_keys = [_][]const u8{
        local_set_control,
        cloud_put_mode,
        cloud_put_temperature,
        cloud_put_fan,
    };
    for (write_keys) |write_key| {
        if (!std.mem.eql(u8, request.key, write_key)) continue;
        state.write_requests += 1;
        const operation = if (std.mem.eql(u8, write_key, local_set_control))
            "set_control"
        else if (std.mem.eql(u8, write_key, cloud_put_mode))
            "cloud_put_mode"
        else if (std.mem.eql(u8, write_key, cloud_put_temperature))
            "cloud_put_temperature"
        else
            "cloud_put_fan";
        var changed = false;
        if (faults.find(state.faults, operation)) |candidate| {
            if (candidate.skipped) {
                faults.consumeSkip(state.faults, candidate.index);
                changed = true;
            } else if (!candidate.after_write) {
                faults.consume(allocator, state.faults, candidate.index);
                if (faults.errorFor(candidate.fault)) |err| {
                    return .{ .err = err, .changed = true };
                }
                return try statusResponse(allocator, candidate.fault.status, "");
            } else {
                if (applyRequest(state, alloc, request.body)) |_| {
                    state.writes += 1;
                    faults.consume(allocator, state.faults, candidate.index);
                    if (faults.errorFor(candidate.fault)) |err| {
                        return .{ .err = err, .changed = true, .applied_write = true };
                    }
                    var outcome = try statusResponse(allocator, candidate.fault.status, "ret=OK");
                    outcome.changed = true;
                    outcome.applied_write = true;
                    return outcome;
                } else |_| {
                    return try statusResponse(allocator, 400, "ret=NG");
                }
            }
        }
        if (applyRequest(state, alloc, request.body)) |_| {
            state.writes += 1;
            var outcome = try statusResponse(allocator, 200, "ret=OK");
            outcome.changed = true;
            outcome.applied_write = true;
            return outcome;
        } else |_| {
            return try statusResponse(allocator, 400, "ret=NG");
        }
    }
    return error.InvalidResponse;
}

fn applyRequest(state: *DaikinState, arena_allocator: std.mem.Allocator, body: []const u8) !void {
    if (std.mem.indexOfScalar(u8, body, '&') != null) {
        const allowed = [_][]const u8{
            "pow", "mode", "stemp", "fan", "shum",  "dt1",    "dt2",    "dt3",     "dt4",
            "dh1", "dh2",  "dh3",   "dh4", "swing", "f_rate", "active", "lockout", "protect",
        };
        const fields = try parseFields(arena_allocator, body, &allowed);
        for (allowed) |key| _ = try required(fields, key);
        try applyFields(state, fields);
        return;
    }
    if (std.mem.startsWith(u8, body, "mode=")) {
        const allowed = [_][]const u8{"mode"};
        const fields = try parseFields(arena_allocator, body, &allowed);
        const mode = try required(fields, "mode");
        if (!std.mem.eql(u8, mode, "heat") and !std.mem.eql(u8, mode, "off")) return error.InvalidResponse;
        state.unit.mode = mode;
        state.unit.power = std.mem.eql(u8, mode, "heat");
        return;
    }
    if (std.mem.startsWith(u8, body, "stemp=")) {
        const allowed = [_][]const u8{"stemp"};
        const fields = try parseFields(arena_allocator, body, &allowed);
        const tenths = parseTenths(try required(fields, "stemp")) orelse return error.InvalidResponse;
        if (tenths < 50 or tenths > 350) return error.InvalidResponse;
        state.unit.target_tenths = tenths;
        return;
    }
    if (std.mem.startsWith(u8, body, "fan=")) {
        const allowed = [_][]const u8{"fan"};
        const fields = try parseFields(arena_allocator, body, &allowed);
        const fan = try required(fields, "fan");
        if (!validFan(fan)) return error.InvalidResponse;
        state.unit.fan = fan;
        return;
    }
    return error.InvalidResponse;
}
