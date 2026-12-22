const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const group_mod = @import("group.zig");
const setup_mod = @import("setup.zig");

pub const capability_endpoint = "main";

/// Shared catalog capabilities emitted by every supported reversible unit.
/// The manifest and enumerate path share this single source.
pub const supported_kinds = [_]h.Kind{
    .climate_mode,
    .target_temperature,
    .temperature,
    .fan_mode,
};

const ReadbackMismatch = error{Mismatch};

const DriverTransport = union(codec.Protocol) {
    local_lan: struct { base: h.Transport, peer: h.TransportRequest.HttpPeer },
    onecta_cloud: h.Transport.Authenticated,

    fn send(self: *const DriverTransport, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        return switch (self.*) {
            .local_lan => |lan| {
                var bound = request;
                bound.http_peer = lan.peer;
                return lan.base.send(bound, response);
            },
            .onecta_cloud => |*cloud| cloud.send(request, response),
        };
    }

    fn deinit(self: *DriverTransport, allocator: std.mem.Allocator) void {
        if (self.* == .onecta_cloud) self.onecta_cloud.deinit(allocator);
    }
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    transport: DriverTransport,
    clock: *const h.Clock,
    cancellation: *h.Cancellation,
    logger: h.Logger,
    config: setup_mod.Config,
    closed: bool = false,
    auth_failed: bool = false,
    operation_active: bool = false,
    last_valid_setpoint: ?i64 = null,
    last_active_heating: ?bool = null,
    last_readback_quality: h.Quality = .unknown,
    last_conflict_room: [64]u8 = @splat(0),
    last_conflict_len: usize = 0,
    last_conflict_group: [64]u8 = @splat(0),
    last_conflict_group_len: usize = 0,
    last_partial_failure: bool = false,

    pub fn open(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Client {
        try ctx.checkCancelled();
        var parsed = try setup_mod.parseConfig(ctx.allocator, config);
        errdefer parsed.deinit();
        var transport: DriverTransport = switch (parsed.protocol) {
            .local_lan => .{ .local_lan = .{
                .base = ctx.transport,
                .peer = .{ .endpoint = parsed.endpoint, .port = parsed.port orelse 80 },
            } },
            .onecta_cloud => blk: {
                // ONECTA config contains an account ID, not a verified host.
                // Refuse the real driver before even looking up its token.
                if (!ctx.transport.simulated) return error.Unsupported;
                const token = try ctx.secret(config.secret orelse return error.InvalidConfig);
                if (!codec.validCredential(token)) return error.Unauthorized;
                break :blk .{ .onecta_cloud = .{
                    .base = ctx.transport,
                    .name = "Authorization",
                    .value = try std.fmt.allocPrint(ctx.allocator, "Bearer {s}", .{token}),
                } };
            },
        };
        errdefer transport.deinit(ctx.allocator);
        try ctx.checkCancelled();
        return .{
            .allocator = ctx.allocator,
            .transport = transport,
            .clock = ctx.clock,
            .cancellation = ctx.cancellation,
            .logger = ctx.logger,
            .config = parsed,
        };
    }

    pub fn close(self: *Client) void {
        if (self.closed) return;
        self.closed = true;
        self.transport.deinit(self.allocator);
        self.config.deinit();
        self.last_conflict_len = 0;
        self.last_conflict_group_len = 0;
        self.last_partial_failure = false;
        self.last_valid_setpoint = null;
        self.last_active_heating = null;
        self.last_readback_quality = .unknown;
    }

    fn precheck(self: *const Client) h.DriverError!void {
        if (self.closed) return error.Cancelled;
        try self.cancellation.check();
        if (self.auth_failed) return error.Unauthorized;
    }

    fn failAuth(self: *Client) h.DriverError {
        if (!self.auth_failed) {
            self.auth_failed = true;
            self.logger.warn("Daikin credential rejected; local reauthentication required", .{});
        }
        return error.Unauthorized;
    }

    pub fn groupMappingVerified(self: *const Client) bool {
        return self.config.mapping.verified;
    }

    pub fn unverified(self: *const Client) bool {
        return !self.config.mapping.verified;
    }

    pub fn remoteHvacEnabled(self: *const Client) bool {
        return self.config.enabled and self.config.mapping.verified;
    }

    pub fn internetDependent(self: *const Client) bool {
        return self.config.internet_dependent;
    }

    pub fn cloudOnly(self: *const Client) bool {
        return self.config.cloud_only;
    }

    pub fn lastActiveHeating(self: *const Client) ?bool {
        return self.last_active_heating;
    }

    pub fn lastReadbackQuality(self: *const Client) h.Quality {
        return self.last_readback_quality;
    }

    pub fn lastValidSetpoint(self: *const Client) ?i64 {
        return self.last_valid_setpoint;
    }

    pub fn lastPartialFailure(self: *const Client) bool {
        return self.last_partial_failure;
    }

    pub fn lastConflictRoom(self: *const Client) []const u8 {
        return self.last_conflict_room[0..self.last_conflict_len];
    }

    pub fn lastConflictGroup(self: *const Client) []const u8 {
        return self.last_conflict_group[0..self.last_conflict_group_len];
    }

    fn timeoutFor(self: *const Client, deadline_mono_ms: u64) h.DriverError!u32 {
        const remaining = self.clock.remainingMs(deadline_mono_ms);
        if (remaining == 0) return error.Timeout;
        return @min(remaining, codec.default_lan_timeout_ms);
    }

    fn sendRead(self: *Client, key: []const u8, timeout_ms: u32, response: *h.TransportResponse) h.DriverError!void {
        self.transport.send(.{ .key = key, .body = &.{}, .timeout_ms = timeout_ms }, response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
        if (response.status >= 200 and response.status < 300) return;
        if (response.status == 401 or response.status == 403) return self.failAuth();
        if (response.status == 408) return error.Timeout;
        if (response.status >= 500) return error.Offline;
        return error.InvalidResponse;
    }

    fn readBody(self: *Client, key: []const u8, timeout_ms: u32) h.DriverError![]const u8 {
        var response: h.TransportResponse = undefined;
        try self.sendRead(key, timeout_ms, &response);
        if (response.body.len > codec.max_body_bytes) return error.InvalidResponse;
        return response.body;
    }

    fn readModelIdentity(self: *Client, arena: std.mem.Allocator, timeout_ms: u32) h.DriverError!codec.ModelIdentity {
        const body = try self.readBody(codec.getModelKey(self.config.protocol), timeout_ms);
        const identity = codec.parseModelInfo(arena, body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
        if (!self.config.metadataMatches(identity)) {
            self.logger.warn("Daikin persisted model, firmware, controller or outdoor group mismatch", .{});
            return error.InvalidResponse;
        }
        return identity;
    }

    fn readControl(self: *Client, arena: std.mem.Allocator, timeout_ms: u32) h.DriverError!codec.ControlState {
        const body = try self.readBody(codec.getControlKey(self.config.protocol), timeout_ms);
        return codec.parseControl(arena, body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
    }

    fn readSensor(self: *Client, arena: std.mem.Allocator, timeout_ms: u32) h.DriverError!?i64 {
        const body = try self.readBody(codec.getSensorKey(self.config.protocol), timeout_ms);
        return codec.parseSensor(arena, body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
    }

    fn readGroup(self: *Client, arena: std.mem.Allocator, timeout_ms: u32) h.DriverError!struct { status: codec.GroupStatus, receipt_mono_ms: u64 } {
        const body = try self.readBody(codec.getGroupKey(self.config.protocol), timeout_ms);
        const status = codec.parseGroupStatus(arena, body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => return error.InvalidResponse,
        };
        if (!std.mem.eql(u8, status.outdoor_group, self.config.outdoor_group)) {
            self.logger.warn("Daikin group status outdoor unit mismatch", .{});
            return error.InvalidResponse;
        }
        for (self.config.mapping.members) |member| {
            var found = false;
            for (status.members) |observed| {
                if (std.mem.eql(u8, observed.unit_id, member.unit_id)) {
                    if (!std.mem.eql(u8, observed.room, member.room)) {
                        self.logger.warn("Daikin group room mapping mismatch", .{});
                        return error.InvalidResponse;
                    }
                    found = true;
                    break;
                }
            }
            if (!found) {
                self.logger.warn("Daikin group status missing a mapped room unit", .{});
                return error.InvalidResponse;
            }
        }
        return .{ .status = status, .receipt_mono_ms = self.clock.mono_ms };
    }

    fn noteProtection(self: *Client, control: codec.ControlState) void {
        if (control.lockout) {
            self.logger.warn("Daikin controller lockout active; command rejected", .{});
        } else if (control.protective_mode != .none) {
            self.logger.warn("Daikin equipment protective mode active: {s}; command rejected", .{control.protective_mode.label()});
        }
    }

    pub fn enumerate(self: *Client, inventory: *h.Inventory) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const timeout_ms = try self.timeoutFor(self.clock.mono_ms + codec.default_lan_timeout_ms);
        _ = try self.readModelIdentity(arena_state.allocator(), timeout_ms);

        var name_buffer: [128]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buffer, "Daikin {s}", .{self.config.room}) catch return error.InvalidResponse;
        try inventory.device(self.config.external_id, name);
        for (supported_kinds) |kind| {
            try self.cancellation.check();
            const descriptor = h.descriptor(kind);
            h.ensureCanonical(descriptor) catch return error.InvalidResponse;
            try inventory.capability(.{
                .external_device = self.config.external_id,
                .endpoint = capability_endpoint,
                .kind = kind,
            }, descriptor);
        }
    }

    pub fn refresh(self: *Client, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const timeout_ms = try self.timeoutFor(self.clock.mono_ms + codec.default_lan_timeout_ms);

        // Parse the complete response set before emitting anything so a
        // malformed payload cannot leave a partial observation set behind.
        _ = try self.readModelIdentity(arena, timeout_ms);
        const control = try self.readControl(arena, timeout_ms);
        const sensor = try self.readSensor(arena, timeout_ms);

        self.noteProtection(control);
        const observed_utc_ms = self.clock.utc_ms;
        if (sensor) |tenths| {
            try out.observe(.{
                .external_device = self.config.external_id,
                .endpoint = capability_endpoint,
                .kind = .temperature,
            }, .{ .integer = tenths }, .confirmed, observed_utc_ms);
        }
        try out.observe(.{
            .external_device = self.config.external_id,
            .endpoint = capability_endpoint,
            .kind = .climate_mode,
        }, .{ .symbol = control.effectiveModeSymbol() }, .confirmed, observed_utc_ms);
        try out.observe(.{
            .external_device = self.config.external_id,
            .endpoint = capability_endpoint,
            .kind = .target_temperature,
        }, .{ .integer = control.target_tenths }, .confirmed, observed_utc_ms);
        try out.observe(.{
            .external_device = self.config.external_id,
            .endpoint = capability_endpoint,
            .kind = .fan_mode,
        }, .{ .symbol = control.fan_mode }, .confirmed, observed_utc_ms);

        if (self.config.intervalAllows(control.target_tenths)) {
            self.last_valid_setpoint = control.target_tenths;
        }
        self.last_active_heating = control.active_heating;
        self.last_readback_quality = .confirmed;
    }

    fn setConflict(self: *Client, room: []const u8, group: []const u8) void {
        self.last_conflict_len = @min(room.len, self.last_conflict_room.len);
        @memcpy(self.last_conflict_room[0..self.last_conflict_len], room[0..self.last_conflict_len]);
        self.last_conflict_group_len = @min(group.len, self.last_conflict_group.len);
        @memcpy(self.last_conflict_group[0..self.last_conflict_group_len], group[0..self.last_conflict_group_len]);
    }

    fn clearConflict(self: *Client) void {
        self.last_conflict_len = 0;
        self.last_conflict_group_len = 0;
    }

    const ModeCheck = enum { allowed, rejected };

    fn checkMode(self: *Client, arena: std.mem.Allocator, deadline_mono_ms: u64, requested: group_mod.ClimateMode) h.DriverError!ModeCheck {
        if (!self.config.mapping.verified) {
            self.logger.warn("Daikin group mapping unverified; mode change disabled", .{});
            return .rejected;
        }
        const timeout_ms = try self.timeoutFor(deadline_mono_ms);
        const group = try self.readGroup(arena, timeout_ms);
        const decision = group_mod.checkModeConflict(
            &self.config.mapping,
            self.config.external_id,
            requested,
            group.status.mode,
            group.status.members,
            group.receipt_mono_ms,
            self.clock.mono_ms,
            group_mod.max_status_age_ms,
        );
        switch (decision) {
            .allowed => return .allowed,
            .unverified => {
                self.logger.warn("Daikin group mapping unverified; mode change disabled", .{});
                return .rejected;
            },
            .stale => {
                self.logger.warn("Daikin group status stale; mode change rejected", .{});
                return .rejected;
            },
            .conflict => |conflict| {
                self.setConflict(conflict.room, conflict.group);
                self.logger.warn("Daikin multi-split mode conflict; command rejected", .{});
                return .rejected;
            },
        }
    }

    pub fn execute(self: *Client, cmd: h.Write) h.DriverError!h.Delivery {
        try self.precheck();
        if (self.operation_active) return error.Busy;
        self.operation_active = true;
        defer self.operation_active = false;
        self.clearConflict();
        self.last_partial_failure = false;

        if (!std.mem.eql(u8, cmd.key.external_device, self.config.external_id) or
            !std.mem.eql(u8, cmd.key.endpoint, capability_endpoint)) return error.Unsupported;

        const requested_mode: ?group_mod.ClimateMode = switch (cmd.key.kind) {
            .climate_mode => blk: {
                const symbol = switch (cmd.value) {
                    .symbol => |value| value,
                    else => return error.InvalidConfig,
                };
                if (std.mem.eql(u8, symbol, "heat")) break :blk .heat;
                if (std.mem.eql(u8, symbol, "off")) break :blk .off;
                // Never convert an unsupported mode into heat, off or a mains
                // power cut.
                if (group_mod.parseClimateMode(symbol) != null) return error.Unsupported;
                return error.InvalidConfig;
            },
            else => null,
        };

        if (cmd.key.kind == .target_temperature) {
            const tenths = switch (cmd.value) {
                .integer => |value| value,
                else => return error.InvalidConfig,
            };
            h.validateValue(.target_temperature, cmd.value) catch return error.InvalidConfig;
            if (!self.config.intervalAllows(tenths)) {
                self.logger.warn("Daikin target temperature outside the allowed heating interval", .{});
                return .rejected;
            }
        } else if (cmd.key.kind == .fan_mode) {
            if (!self.config.supports_fan) return error.Unsupported;
            h.validateValue(.fan_mode, cmd.value) catch return error.InvalidConfig;
        } else if (cmd.key.kind != .climate_mode) {
            return error.Unsupported;
        }

        if (requested_mode != null and !self.config.mapping.verified) {
            self.logger.warn("Daikin group mapping unverified; mode change disabled", .{});
            return .rejected;
        }

        if (self.config.protocol == .local_lan) {
            return self.executeCombined(cmd, requested_mode);
        }
        return self.executeSeparate(cmd, requested_mode);
    }

    fn executeCombined(self: *Client, cmd: h.Write, requested_mode: ?group_mod.ClimateMode) h.DriverError!h.Delivery {
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const timeout_ms = try self.timeoutFor(cmd.deadline_mono_ms);
        const before = try self.readControl(arena, timeout_ms);
        if (before.lockout or before.protective_mode != .none) {
            self.noteProtection(before);
            return .rejected;
        }

        var setpoint: ?i64 = null;
        var desired_fan: ?[]const u8 = null;
        var overrides: [3]codec.Override = undefined;
        var override_count: usize = 0;
        if (requested_mode) |mode| {
            if (try self.checkMode(arena, cmd.deadline_mono_ms, mode) != .allowed) return .rejected;
            if (mode == .heat) {
                const approved = self.last_valid_setpoint orelse {
                    self.logger.warn("Daikin heat requires a valid approved setpoint", .{});
                    return .rejected;
                };
                if (!self.config.intervalAllows(approved)) {
                    self.logger.warn("Daikin approved setpoint is no longer valid", .{});
                    return .rejected;
                }
                setpoint = approved;
                overrides[override_count] = .{ .key = "pow", .value = "1" };
                override_count += 1;
                overrides[override_count] = .{ .key = "mode", .value = "heat" };
                override_count += 1;
                var tenths_buffer: [16]u8 = undefined;
                const stemp = codec.formatTenths(&tenths_buffer, approved) catch return .rejected;
                overrides[override_count] = .{ .key = "stemp", .value = stemp };
                override_count += 1;
            } else {
                // Off is the unit's own standby mode. Unrelated fields,
                // including the preserved operating mode, are not changed and
                // this is never converted into a mains power cut.
                overrides[override_count] = .{ .key = "pow", .value = "0" };
                override_count += 1;
            }
        } else if (cmd.key.kind == .target_temperature) {
            const tenths = switch (cmd.value) {
                .integer => |value| value,
                else => return error.InvalidConfig,
            };
            var tenths_buffer: [16]u8 = undefined;
            const stemp = codec.formatTenths(&tenths_buffer, tenths) catch return .rejected;
            overrides[override_count] = .{ .key = "stemp", .value = stemp };
            override_count += 1;
            setpoint = tenths;
        } else if (cmd.key.kind == .fan_mode) {
            const symbol = switch (cmd.value) {
                .symbol => |value| value,
                else => return error.InvalidConfig,
            };
            desired_fan = symbol;
            overrides[override_count] = .{ .key = "fan", .value = symbol };
            override_count += 1;
        } else return error.Unsupported;

        const body = codec.encodeControlWrite(arena, before.fields, overrides[0..override_count]) catch |err| switch (err) {
            error.InvalidResponse => return error.InvalidConfig,
            error.OutOfMemory => return error.OutOfMemory,
        };
        const delivery = self.sendWrite(codec.local_set_control, body, cmd.deadline_mono_ms) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            else => return err,
        };
        if (delivery != .submitted) return delivery;

        const readback = self.readbackControl(arena, cmd.deadline_mono_ms) orelse {
            self.last_readback_quality = .unknown;
            self.logger.warn("Daikin readback unavailable; effect uncertain", .{});
            return .uncertain;
        };
        if (!confirmCombined(before, readback, requested_mode, setpoint, desired_fan)) {
            self.last_readback_quality = .unknown;
            self.logger.warn("Daikin readback mismatch; effect uncertain", .{});
            return .uncertain;
        }
        self.last_readback_quality = .confirmed;
        self.last_active_heating = readback.active_heating;
        if (setpoint) |value| self.last_valid_setpoint = value;
        return .submitted;
    }

    fn sendWrite(self: *Client, key: []const u8, body: []const u8, deadline_mono_ms: u64) h.DriverError!h.Delivery {
        const timeout_ms = try self.timeoutFor(deadline_mono_ms);
        var response: h.TransportResponse = undefined;
        self.transport.send(.{ .key = key, .body = body, .timeout_ms = timeout_ms }, &response) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return self.failAuth(),
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.logger.warn("Daikin write result uncertain; command not replayed", .{});
                return .uncertain;
            },
        };
        if (response.status >= 200 and response.status < 300) {
            var arena_state = std.heap.ArenaAllocator.init(self.allocator);
            defer arena_state.deinit();
            const accepted = codec.parseWriteResponse(arena_state.allocator(), response.body) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidResponse => {
                    self.logger.warn("Daikin write response malformed; effect uncertain", .{});
                    return .uncertain;
                },
            };
            if (!accepted) {
                self.logger.warn("Daikin unit rejected the control request", .{});
                return .rejected;
            }
            return .submitted;
        }
        if (response.status == 401 or response.status == 403) return self.failAuth();
        if (response.status >= 400 and response.status < 500 and response.status != 408) {
            self.logger.warn("Daikin unit rejected the control request", .{});
            return .rejected;
        }
        self.logger.warn("Daikin write result uncertain; command not replayed", .{});
        return .uncertain;
    }

    fn readbackControl(self: *Client, arena: std.mem.Allocator, deadline_mono_ms: u64) ?codec.ControlState {
        const timeout_ms = self.timeoutFor(deadline_mono_ms) catch return null;
        return self.readControl(arena, timeout_ms) catch null;
    }

    fn confirmCombined(
        before: codec.ControlState,
        readback: codec.ControlState,
        requested_mode: ?group_mod.ClimateMode,
        setpoint: ?i64,
        desired_fan: ?[]const u8,
    ) bool {
        if (requested_mode) |mode| {
            switch (mode) {
                .heat => {
                    if (!readback.power or readback.effectiveMode() != .heat) return false;
                    return setpoint != null and readback.target_tenths == setpoint.?;
                },
                .off => {
                    if (readback.power) return false;
                    return readback.target_tenths == before.target_tenths;
                },
                else => return false,
            }
        }
        if (readback.power != before.power or readback.effectiveMode() != before.effectiveMode()) return false;
        if (setpoint) |value| return readback.target_tenths == value;
        if (desired_fan) |fan| return std.mem.eql(u8, readback.fan_mode, fan);
        return readback.target_tenths == before.target_tenths;
    }

    fn executeSeparate(self: *Client, cmd: h.Write, requested_mode: ?group_mod.ClimateMode) h.DriverError!h.Delivery {
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const timeout_ms = try self.timeoutFor(cmd.deadline_mono_ms);
        const before = try self.readControl(arena, timeout_ms);
        if (before.lockout or before.protective_mode != .none) {
            self.noteProtection(before);
            return .rejected;
        }

        var setpoint: ?i64 = null;
        var desired_fan: ?[]const u8 = null;
        if (requested_mode) |mode| {
            if (try self.checkMode(arena, cmd.deadline_mono_ms, mode) != .allowed) return .rejected;
            if (mode == .heat) {
                const approved = self.last_valid_setpoint orelse {
                    self.logger.warn("Daikin heat requires a valid approved setpoint", .{});
                    return .rejected;
                };
                if (!self.config.intervalAllows(approved)) {
                    self.logger.warn("Daikin approved setpoint is no longer valid", .{});
                    return .rejected;
                }
                setpoint = approved;
            }
        } else if (cmd.key.kind == .target_temperature) {
            const tenths = switch (cmd.value) {
                .integer => |value| value,
                else => return error.InvalidConfig,
            };
            setpoint = tenths;
        }

        // Validate and serialize every step before the first physical write.
        var step_index: usize = 0;
        var steps: [2]Step = undefined;
        switch (cmd.key.kind) {
            .climate_mode => {
                const mode = requested_mode.?;
                const body = try codec.encodePair(arena, "mode", mode.symbol());
                steps[step_index] = .{ .key = codec.cloud_put_mode, .body = body };
                step_index += 1;
                if (mode == .heat) {
                    var tenths_buffer: [16]u8 = undefined;
                    const stemp = codec.formatTenths(&tenths_buffer, setpoint.?) catch return .rejected;
                    const temp_body = try codec.encodePair(arena, "stemp", stemp);
                    steps[step_index] = .{ .key = codec.cloud_put_temperature, .body = temp_body };
                    step_index += 1;
                }
            },
            .target_temperature => {
                var tenths_buffer: [16]u8 = undefined;
                const stemp = codec.formatTenths(&tenths_buffer, setpoint.?) catch return .rejected;
                const body = try codec.encodePair(arena, "stemp", stemp);
                steps[step_index] = .{ .key = codec.cloud_put_temperature, .body = body };
                step_index += 1;
            },
            .fan_mode => {
                const symbol = switch (cmd.value) {
                    .symbol => |value| value,
                    else => return error.InvalidConfig,
                };
                desired_fan = symbol;
                const body = try codec.encodePair(arena, "fan", symbol);
                steps[step_index] = .{ .key = codec.cloud_put_fan, .body = body };
                step_index += 1;
            },
            else => return error.Unsupported,
        }

        for (steps[0..step_index], 0..) |step, accepted_steps| {
            const delivery = self.sendWrite(step.key, step.body, cmd.deadline_mono_ms) catch |err| {
                if (accepted_steps != 0) return self.partialFailure();
                return err;
            };
            if (delivery != .submitted) {
                if (accepted_steps != 0) return self.partialFailure();
                return delivery;
            }
        }

        const readback = self.readbackControl(arena, cmd.deadline_mono_ms) orelse {
            self.last_readback_quality = .unknown;
            self.logger.warn("Daikin readback unavailable; effect uncertain", .{});
            return .uncertain;
        };
        if (!confirmSeparate(before, readback, requested_mode, setpoint, cmd.key.kind, desired_fan)) {
            self.last_readback_quality = .unknown;
            self.logger.warn("Daikin readback mismatch; effect uncertain", .{});
            return .uncertain;
        }
        self.last_readback_quality = .confirmed;
        self.last_active_heating = readback.active_heating;
        if (setpoint) |value| {
            if (cmd.key.kind == .target_temperature or (requested_mode != null and requested_mode.? == .heat)) {
                self.last_valid_setpoint = value;
            }
        }
        return .submitted;
    }

    fn partialFailure(self: *Client) h.Delivery {
        self.last_partial_failure = true;
        self.last_readback_quality = .unknown;
        self.logger.warn("Daikin multi-write partial failure; command not replayed", .{});
        return .uncertain;
    }

    const Step = struct { key: []const u8, body: []const u8 };

    fn confirmSeparate(
        before: codec.ControlState,
        readback: codec.ControlState,
        requested_mode: ?group_mod.ClimateMode,
        setpoint: ?i64,
        kind: h.Kind,
        desired_fan: ?[]const u8,
    ) bool {
        if (requested_mode) |mode| {
            switch (mode) {
                .heat => return readback.power and readback.effectiveMode() == .heat and setpoint != null and readback.target_tenths == setpoint.?,
                .off => return !readback.power and readback.target_tenths == before.target_tenths,
                else => return false,
            }
        }
        switch (kind) {
            .target_temperature => return setpoint != null and readback.target_tenths == setpoint.? and
                readback.power == before.power and readback.effectiveMode() == before.effectiveMode(),
            .fan_mode => {
                const fan = desired_fan orelse return false;
                return std.mem.eql(u8, readback.fan_mode, fan) and
                    readback.power == before.power and
                    readback.effectiveMode() == before.effectiveMode() and
                    readback.target_tenths == before.target_tenths;
            },
            else => return false,
        }
    }
};
