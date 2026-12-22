//! Sanitized TaHoma developer-mode simulator matching the exact transport keys
//! and payload shapes used by `src/integrations/somfy/client.zig`. No network
//! I/O happens here. All identifiers and tokens are synthetic test values.
const std = @import("std");
const h = @import("home");
const faults = @import("runtime_sim_faults.zig");

pub const Gateway = struct {
    gateway_id: []const u8 = "tahoma-fixture-001",
    model: []const u8 = "TaHoma Switch",
    firmware: []const u8 = "2025.1.1",
    developer_mode: bool = true,
    expected_token: []const u8 = "",
};

pub const Cover = struct {
    device_url: []const u8,
    label: []const u8 = "Somfy cover",
    ui_class: []const u8 = "RollerShutter",
    controllable_name: []const u8 = "io:RollerShutterGenericIOComponent",
    oid: []const u8 = "1234-5678-9012",
    available: bool = true,
    feedback: bool = true,
    position: i64 = 0,
};

pub const Listener = struct {
    id: []const u8 = "listener-1",
    ttl_ms: u64 = 600_000,
    active: bool = false,
    expires_mono_ms: u64 = 0,
};

pub const WireState = struct {
    name: []const u8,
    value: std.json.Value,
};

pub const Event = struct {
    id: []const u8 = "",
    name: []const u8 = "DeviceStateUpdate",
    deviceURL: []const u8 = "",
    states: []WireState = &.{},
};

pub const SomfyState = struct {
    gateway: Gateway = .{},
    listener: Listener = .{},
    covers: []Cover = &.{},
    events: []Event = &.{},
    faults: []faults.Fault = &.{},
    writes: u64 = 0,
    command_requests: u64 = 0,
    fetch_requests: u64 = 0,
    register_requests: u64 = 0,
    unregister_requests: u64 = 0,
    rate_violations: u64 = 0,
    last_fetch_mono_ms: ?u64 = null,
};

pub const Outcome = struct {
    status: u16 = 200,
    body: []u8 = &.{},
    changed: bool = false,
    applied_write: bool = false,
    err: ?h.DriverError = null,
};

const max_encoded_device_url = 192;
const max_state_name_len = 128;

pub fn isRequest(key: []const u8) bool {
    if (std.mem.eql(u8, key, "GET /api/gateway")) return true;
    if (std.mem.eql(u8, key, "GET /setup/devices")) return true;
    if (std.mem.eql(u8, key, "POST /api/events/register")) return true;
    if (std.mem.startsWith(u8, key, "GET /setup/devices/") and
        std.mem.endsWith(u8, key, "/states")) return true;
    if (std.mem.startsWith(u8, key, "POST /setup/devices/") and
        std.mem.endsWith(u8, key, "/commands")) return true;
    if (std.mem.startsWith(u8, key, "GET /api/events/") and
        std.mem.endsWith(u8, key, "/fetch")) return true;
    if (std.mem.startsWith(u8, key, "POST /api/events/") and
        std.mem.endsWith(u8, key, "/unregister")) return true;
    return false;
}

pub fn validate(state: *const SomfyState) bool {
    if (state.gateway.gateway_id.len == 0 or state.gateway.model.len == 0) return false;
    if (state.listener.id.len == 0 or state.listener.id.len > 128) return false;
    if (state.listener.ttl_ms == 0 or state.listener.ttl_ms > 86_400_000) return false;
    if (!faults.validateState(state.faults)) return false;
    if (state.covers.len > 512) return false;
    for (state.covers, 0..) |cover, outer| {
        if (cover.device_url.len == 0 or cover.device_url.len > max_encoded_device_url) return false;
        if (cover.position < 0 or cover.position > 100) return false;
        if (!startsWithPrefix(cover.controllable_name, "rts:")) {
            if (!startsWithPrefix(cover.controllable_name, "io:") and
                !startsWithPrefix(cover.controllable_name, "rtd:")) return false;
        }
        if (cover.feedback and !startsWithPrefix(cover.controllable_name, "io:") and
            !startsWithPrefix(cover.controllable_name, "rtd:")) return false;
        for (state.covers[outer + 1 ..]) |other| {
            if (std.mem.eql(u8, other.device_url, cover.device_url)) return false;
        }
    }
    if (state.events.len > 1024) return false;
    for (state.events) |event| {
        if (event.deviceURL.len == 0) return false;
        if (event.states.len == 0) return false;
        for (event.states) |wire| {
            if (wire.name.len == 0 or wire.name.len > max_state_name_len) return false;
        }
    }
    return true;
}

fn startsWithPrefix(text: []const u8, prefix: []const u8) bool {
    return std.ascii.startsWithIgnoreCase(text, prefix);
}

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) !void {
    std.json.Stringify.encodeJsonString(text, .{}, writer) catch return error.OutOfMemory;
}

fn parseJson(arena_allocator: std.mem.Allocator, body: []const u8) !std.json.Value {
    return std.json.parseFromSliceLeaky(std.json.Value, arena_allocator, body, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 64 * 1024,
        .parse_numbers = true,
    });
}

fn object(value: std.json.Value) !std.json.ObjectMap {
    return switch (value) {
        .object => |map| map,
        .null => error.InvalidResponse,
        else => error.InvalidResponse,
    };
}

fn percentDecode(input: []const u8, output: []u8) ![]const u8 {
    var in: usize = 0;
    var out: usize = 0;
    while (in < input.len) {
        if (input[in] == '%') {
            if (in + 2 >= input.len) return error.InvalidResponse;
            const high = std.fmt.charToDigit(input[in + 1], 16) catch return error.InvalidResponse;
            const low = std.fmt.charToDigit(input[in + 2], 16) catch return error.InvalidResponse;
            if (out >= output.len) return error.InvalidResponse;
            output[out] = (high << 4) | low;
            out += 1;
            in += 3;
        } else {
            if (out >= output.len) return error.InvalidResponse;
            output[out] = input[in];
            out += 1;
            in += 1;
        }
    }
    return output[0..out];
}

fn coverFor(state: *const SomfyState, device_url: []const u8) ?*const Cover {
    for (state.covers) |*cover| {
        if (std.mem.eql(u8, cover.device_url, device_url)) return cover;
    }
    return null;
}

fn mutableCoverFor(state: *SomfyState, device_url: []const u8) ?*Cover {
    for (state.covers) |*cover| {
        if (std.mem.eql(u8, cover.device_url, device_url)) return cover;
    }
    return null;
}

fn writeGateway(writer: *std.Io.Writer, state: *const SomfyState) !void {
    writer.writeAll("{\"gatewayId\":") catch return error.OutOfMemory;
    try writeJsonString(writer, state.gateway.gateway_id);
    writer.writeAll(",\"model\":") catch return error.OutOfMemory;
    try writeJsonString(writer, state.gateway.model);
    writer.writeAll(",\"firmware\":") catch return error.OutOfMemory;
    try writeJsonString(writer, state.gateway.firmware);
    writer.print(",\"developerMode\":{s}}}", .{if (state.gateway.developer_mode) "true" else "false"}) catch return error.OutOfMemory;
}

fn writePositionState(writer: *std.Io.Writer, position: i64) !void {
    writer.writeAll("[{\"name\":\"core:PositionState\",\"value\":") catch return error.OutOfMemory;
    try writer.print("{d}", .{position});
    writer.writeAll("}]") catch return error.OutOfMemory;
}

fn writeDevices(writer: *std.Io.Writer, state: *const SomfyState) !void {
    writer.writeByte('[') catch return error.OutOfMemory;
    for (state.covers, 0..) |cover, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        writer.writeAll("{\"label\":") catch return error.OutOfMemory;
        try writeJsonString(writer, cover.label);
        writer.writeAll(",\"deviceURL\":") catch return error.OutOfMemory;
        try writeJsonString(writer, cover.device_url);
        writer.writeAll(",\"controllableName\":") catch return error.OutOfMemory;
        try writeJsonString(writer, cover.controllable_name);
        writer.writeAll(",\"uiClass\":") catch return error.OutOfMemory;
        try writeJsonString(writer, cover.ui_class);
        writer.writeAll(",\"oid\":") catch return error.OutOfMemory;
        try writeJsonString(writer, cover.oid);
        writer.writeAll(",\"available\":") catch return error.OutOfMemory;
        writer.writeAll(if (cover.available) "true" else "false") catch return error.OutOfMemory;
        writer.writeAll(",\"states\":") catch return error.OutOfMemory;
        if (cover.feedback) try writePositionState(writer, cover.position) else writer.writeAll("[]") catch return error.OutOfMemory;
        writer.writeByte('}') catch return error.OutOfMemory;
    }
    writer.writeByte(']') catch return error.OutOfMemory;
}

fn writeEventValue(writer: *std.Io.Writer, value: std.json.Value) !void {
    switch (value) {
        .integer => |number| try writer.print("{d}", .{number}),
        .float => |number| try writer.print("{d}", .{number}),
        .string => |text| try writeJsonString(writer, text),
        .bool => |flag| try writer.writeAll(if (flag) "true" else "false"),
        .null => try writer.writeAll("null"),
        else => return error.InvalidResponse,
    }
}

fn writeEvents(writer: *std.Io.Writer, events: []const Event) !void {
    writer.writeByte('[') catch return error.OutOfMemory;
    for (events, 0..) |event, event_index| {
        if (event_index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        writer.writeAll("{\"id\":") catch return error.OutOfMemory;
        try writeJsonString(writer, event.id);
        writer.writeAll(",\"name\":") catch return error.OutOfMemory;
        try writeJsonString(writer, event.name);
        writer.writeAll(",\"deviceURL\":") catch return error.OutOfMemory;
        try writeJsonString(writer, event.deviceURL);
        writer.writeAll(",\"states\":[") catch return error.OutOfMemory;
        for (event.states, 0..) |wire, state_index| {
            if (state_index != 0) writer.writeByte(',') catch return error.OutOfMemory;
            writer.writeAll("{\"name\":") catch return error.OutOfMemory;
            try writeJsonString(writer, wire.name);
            writer.writeAll(",\"value\":") catch return error.OutOfMemory;
            try writeEventValue(writer, wire.value);
            writer.writeByte('}') catch return error.OutOfMemory;
        }
        writer.writeAll("]}") catch return error.OutOfMemory;
    }
    writer.writeByte(']') catch return error.OutOfMemory;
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

fn handleFault(state: *SomfyState, allocator: std.mem.Allocator, operation: []const u8) !FaultResult {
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


fn parsedCommand(arena_allocator: std.mem.Allocator, body: []const u8) !struct { name: []const u8, closure: ?i64 } {
    const parsed = try parseJson(arena_allocator, body);
    const root = try object(parsed);
    const actions_value = root.get("actions") orelse return error.InvalidResponse;
    const actions = switch (actions_value) {
        .array => |items| items.items,
        else => return error.InvalidResponse,
    };
    if (actions.len != 1) return error.InvalidResponse;
    const action = try object(actions[0]);
    const commands_value = action.get("commands") orelse return error.InvalidResponse;
    const commands = switch (commands_value) {
        .array => |items| items.items,
        else => return error.InvalidResponse,
    };
    if (commands.len != 1) return error.InvalidResponse;
    const command = try object(commands[0]);
    const name = switch (command.get("name") orelse return error.InvalidResponse) {
        .string => |text| text,
        else => return error.InvalidResponse,
    };
    if (std.mem.eql(u8, name, "setClosure")) {
        const parameters = switch (command.get("parameters") orelse return error.InvalidResponse) {
            .array => |items| items.items,
            else => return error.InvalidResponse,
        };
        if (parameters.len != 1) return error.InvalidResponse;
        const closure = switch (parameters[0]) {
            .integer => |value| value,
            else => return error.InvalidResponse,
        };
        if (closure < 0 or closure > 100) return error.InvalidResponse;
        return .{ .name = name, .closure = closure };
    }
    if (std.mem.eql(u8, name, "open") or std.mem.eql(u8, name, "close") or std.mem.eql(u8, name, "stop")) {
        const parameters = switch (command.get("parameters") orelse return error.InvalidResponse) {
            .array => |items| items.items,
            else => return error.InvalidResponse,
        };
        if (parameters.len != 0) return error.InvalidResponse;
        return .{ .name = name, .closure = null };
    }
    return error.InvalidResponse;
}

pub fn handle(
    state: *SomfyState,
    allocator: std.mem.Allocator,
    request: h.TransportRequest,
    now_mono_ms: u64,
    presented_secret: []const u8,
) !Outcome {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    if (std.mem.eql(u8, request.key, "GET /api/gateway")) {
        if (state.gateway.expected_token.len != 0 and
            !std.mem.eql(u8, presented_secret, state.gateway.expected_token))
        {
            return try statusResponse(allocator, 401, "");
        }
        const fault = try handleFault(state, allocator, "gateway");
        if (fault.outcome) |outcome| return outcome;
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try writeGateway(&out.writer, state);
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = fault.changed,
        };
    }

    if (std.mem.eql(u8, request.key, "GET /setup/devices")) {
        const fault = try handleFault(state, allocator, "devices");
        if (fault.outcome) |outcome| return outcome;
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try writeDevices(&out.writer, state);
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = fault.changed,
        };
    }

    if (std.mem.startsWith(u8, request.key, "GET /setup/devices/")) {
        var decoded: [max_encoded_device_url * 3]u8 = undefined;
        const encoded = request.key["GET /setup/devices/".len .. request.key.len - "/states".len];
        const device_url = try percentDecode(encoded, &decoded);
        const fault = try handleFault(state, allocator, "states");
        if (fault.outcome) |outcome| return outcome;
        const cover = coverFor(state, device_url) orelse
            return try statusResponse(allocator, 404, "");
        if (!cover.feedback) return try statusResponse(allocator, 404, "");
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try writePositionState(&out.writer, cover.position);
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = fault.changed,
        };
    }

    if (std.mem.startsWith(u8, request.key, "POST /setup/devices/")) {
        var decoded: [max_encoded_device_url * 3]u8 = undefined;
        const encoded = request.key["POST /setup/devices/".len .. request.key.len - "/commands".len];
        const device_url = try percentDecode(encoded, &decoded);
        state.command_requests += 1;
        const command = parsedCommand(alloc, request.body) catch
            return try statusResponse(allocator, 400, "");
        const cover = mutableCoverFor(state, device_url) orelse
            return try statusResponse(allocator, 404, "");
        if (faults.find(state.faults, "command")) |candidate| {
            if (candidate.skipped) {
                faults.consumeSkip(state.faults, candidate.index);
            } else if (!candidate.after_write) {
                faults.consume(allocator, state.faults, candidate.index);
                if (faults.errorFor(candidate.fault)) |err| {
                    return .{ .err = err, .changed = true };
                }
                return try statusResponse(allocator, candidate.fault.status, "");
            } else {
                if (cover.feedback and !std.mem.eql(u8, command.name, "stop")) {
                    if (command.closure) |closure| {
                        cover.position = 100 - closure;
                    } else if (std.mem.eql(u8, command.name, "open")) {
                        cover.position = 0;
                    } else if (std.mem.eql(u8, command.name, "close")) {
                        cover.position = 100;
                    }
                }
                state.writes += 1;
                faults.consume(allocator, state.faults, candidate.index);
                if (faults.errorFor(candidate.fault)) |err| {
                    return .{ .err = err, .changed = true, .applied_write = true };
                }
                var outcome = try statusResponse(allocator, candidate.fault.status, "");
                outcome.changed = true;
                outcome.applied_write = true;
                return outcome;
            }
        }
        if (cover.feedback and !std.mem.eql(u8, command.name, "stop")) {
            if (command.closure) |closure| {
                cover.position = 100 - closure;
            } else if (std.mem.eql(u8, command.name, "open")) {
                cover.position = 0;
            } else if (std.mem.eql(u8, command.name, "close")) {
                cover.position = 100;
            }
        }
        state.writes += 1;
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try out.writer.writeAll("{\"execId\":\"sim-command\",\"state\":\"COMPLETED\"}");
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = true,
            .applied_write = true,
        };
    }

    if (std.mem.eql(u8, request.key, "POST /api/events/register")) {
        state.register_requests += 1;
        const fault = try handleFault(state, allocator, "register");
        if (fault.outcome) |outcome| return outcome;
        if (state.listener.id.len == 0) state.listener.id = "listener-1";
        state.listener.active = true;
        state.listener.expires_mono_ms = now_mono_ms +| state.listener.ttl_ms;
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try out.writer.writeAll("{\"id\":");
        try writeJsonString(&out.writer, state.listener.id);
        try out.writer.print(",\"expiresInMs\":{d}}}", .{state.listener.ttl_ms});
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = true,
        };
    }

    if (std.mem.startsWith(u8, request.key, "GET /api/events/")) {
        const listener_id = request.key["GET /api/events/".len .. request.key.len - "/fetch".len];
        state.fetch_requests += 1;
        if (state.last_fetch_mono_ms) |last| {
            if (now_mono_ms >= last and now_mono_ms - last < 1_000) state.rate_violations += 1;
        }
        state.last_fetch_mono_ms = now_mono_ms;
        const fault = try handleFault(state, allocator, "fetch");
        if (fault.outcome) |outcome| return outcome;
        if (!std.mem.eql(u8, state.listener.id, listener_id) or !state.listener.active or
            now_mono_ms >= state.listener.expires_mono_ms)
        {
            state.listener.active = false;
            var outcome = try statusResponse(allocator, 404, "");
            outcome.changed = true;
            return outcome;
        }
        if (state.events.len == 0) {
            var outcome = try statusResponse(allocator, 204, "");
            outcome.changed = fault.changed;
            return outcome;
        }
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try writeEvents(&out.writer, state.events);
        state.events = &.{};
        var list = out.toArrayList();
        return .{
            .body = try list.toOwnedSlice(allocator),
            .changed = true,
        };
    }

    if (std.mem.startsWith(u8, request.key, "POST /api/events/")) {
        const listener_id = request.key["POST /api/events/".len .. request.key.len - "/unregister".len];
        state.unregister_requests += 1;
        const fault = try handleFault(state, allocator, "unregister");
        if (fault.outcome) |outcome| return outcome;
        if (std.mem.eql(u8, state.listener.id, listener_id)) state.listener.active = false;
        var outcome = try statusResponse(allocator, 200, "{}");
        outcome.changed = true;
        return outcome;
    }

    return error.InvalidResponse;
}
