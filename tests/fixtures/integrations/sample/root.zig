const std = @import("std");
const h = @import("home");

/// Sample fixture integration: a simulated device used to exercise the driver
/// contract end to end. It is NOT a production driver.
pub const manifest: h.Manifest = .{
    .id = "sample",
    .name = "Sample Fixture Device",
    .config_version = 1,
    .link = .local_poll,
    .matches = &.{.{ .mdns = "_sample._tcp.local." }},
    .capabilities = &.{ .power, .brightness, .temperature, .battery, .button },
};

pub const battery_service_uuid = [16]u8{ 0x00, 0x00, 0x18, 0x0F, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB };
pub const battery_char_uuid = [16]u8{ 0x00, 0x00, 0x2A, 0x19, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB };

const range_options = [_]h.EnumOption{
    .{ .value = "low", .label = "Low" },
    .{ .value = "high", .label = "High" },
};

const form_fields = [_]h.FormField{
    .{ .id = "host", .label = "Host", .kind = .host },
    .{ .id = "pairing_code", .label = "Pairing code", .kind = .pin },
    .{ .id = "api_token", .label = "API token", .kind = .secret },
    .{ .id = "enable_polling", .label = "Enable polling", .kind = .boolean, .required = false },
    .{ .id = "range_mode", .label = "Range mode", .kind = .@"enum", .options = &range_options },
    .{ .id = "device_name", .label = "Device name", .kind = .text },
};

const Parsed = struct {
    power: ?bool = null,
    brightness: ?i64 = null,
    temperature: ?i64 = null,
    battery: ?i64 = null,
};

fn parseIntField(value: []const u8) error{InvalidResponse}!i64 {
    return std.fmt.parseInt(i64, value, 10) catch return error.InvalidResponse;
}

fn parseStateBody(body: []const u8) error{InvalidResponse}!Parsed {
    var parsed = Parsed{};
    var it = std.mem.splitScalar(u8, body, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.InvalidResponse;
        const name = line[0..eq];
        const value = line[eq + 1 ..];
        if (std.mem.eql(u8, name, "power")) {
            if (parsed.power != null) return error.InvalidResponse;
            if (std.mem.eql(u8, value, "1")) {
                parsed.power = true;
            } else if (std.mem.eql(u8, value, "0")) {
                parsed.power = false;
            } else return error.InvalidResponse;
        } else if (std.mem.eql(u8, name, "brightness")) {
            if (parsed.brightness != null) return error.InvalidResponse;
            parsed.brightness = try parseIntField(value);
            h.validateValue(.brightness, .{ .integer = parsed.brightness.? }) catch return error.InvalidResponse;
        } else if (std.mem.eql(u8, name, "temperature")) {
            if (parsed.temperature != null) return error.InvalidResponse;
            parsed.temperature = try parseIntField(value);
            h.validateValue(.temperature, .{ .integer = parsed.temperature.? }) catch return error.InvalidResponse;
        } else if (std.mem.eql(u8, name, "battery")) {
            if (parsed.battery != null) return error.InvalidResponse;
            parsed.battery = try parseIntField(value);
            h.validateValue(.battery, .{ .integer = parsed.battery.? }) catch return error.InvalidResponse;
        } else return error.InvalidResponse;
    }
    return parsed;
}

fn findValue(values: []const h.FieldValue, id: []const u8) ?h.FieldInputValue {
    for (values) |field| {
        if (std.mem.eql(u8, field.id, id)) return field.value;
    }
    return null;
}

fn validateFields(values: []const h.FieldValue) bool {
    const host_val = findValue(values, "host") orelse return false;
    switch (host_val) {
        .host => |s| if (s.len == 0) return false,
        else => return false,
    }
    const pin_val = findValue(values, "pairing_code") orelse return false;
    switch (pin_val) {
        .pin => |p| {
            if (p.len != 4) return false;
            for (p) |c| {
                if (c < '0' or c > '9') return false;
            }
        },
        else => return false,
    }
    const token_val = findValue(values, "api_token") orelse return false;
    switch (token_val) {
        .secret => |s| if (s.len == 0) return false,
        else => return false,
    }
    const name_val = findValue(values, "device_name") orelse return false;
    switch (name_val) {
        .text => |s| if (s.len == 0) return false,
        else => return false,
    }
    const mode_val = findValue(values, "range_mode") orelse return false;
    switch (mode_val) {
        .@"enum" => |e| {
            var ok = false;
            for (range_options) |opt| {
                if (std.mem.eql(u8, opt.value, e)) ok = true;
            }
            if (!ok) return false;
        },
        else => return false,
    }
    if (findValue(values, "enable_polling")) |polling| {
        switch (polling) {
            .boolean => {},
            else => return false,
        }
    }
    return true;
}

/// Pure vendor-metadata filter. No I/O inside matching.
pub fn identify(ad: h.Advertisement) ?h.Hint {
    if (!std.mem.eql(u8, ad.service_type, "_sample._tcp.local.")) return null;
    if (ad.instance_name.len == 0) return null;
    return .{ .external_id = ad.instance_name, .model = "sample-v1" };
}

/// Optional vendor active discovery. The host supplies interfaces, deadline,
/// transport limits and the candidate sink.
pub fn discover(ctx: *h.DiscoveryContext) h.DriverError!void {
    try ctx.cancellation.check();
    if (ctx.interfaces.len == 0) return;
    if (ctx.clock.mono_ms >= ctx.deadline_mono_ms) return error.Timeout;
    const addrs = [_][]const u8{"192.0.2.10"};
    try ctx.sink.candidate(.{
        .transport = .vendor,
        .interface = ctx.interfaces[0].name,
        .service_type = "_sample._tcp.local.",
        .instance_name = "sample-discovery",
        .addresses = &addrs,
        .port = 8080,
        .attributes = "fixture",
        .expires_mono_ms = ctx.deadline_mono_ms,
    });
}

pub const Driver = struct {
    allocator: std.mem.Allocator,
    transport: h.Transport,
    ble: h.BleService,
    clock: *const h.Clock,
    cancellation: *h.Cancellation,
    external_id: []const u8,
    config_version: u16,
    deinitialized: bool = false,

    fn key(self: *Driver, kind: h.Kind) h.Key {
        return .{ .external_device = self.external_id, .endpoint = "main", .kind = kind };
    }

    pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
        return switch (input) {
            .cancel => .{ .failure = .{ .token = flow.nextToken(), .message = "Setup cancelled", .recoverable = false } },
            .start => blk: {
                const token = flow.nextToken();
                if (flow.candidate.advertisement.instance_name.len == 0) {
                    break :blk .{ .failure = .{ .token = token, .message = "No candidate selected", .recoverable = true } };
                }
                break :blk .{ .physical_button = .{ .token = token, .instruction = "Press the button on the sample device to pair." } };
            },
            .confirmation => .{ .form = .{ .token = flow.nextToken(), .title = "Sample device setup", .description = "Enter connection details.", .fields = &form_fields } },
            .retry => .{ .form = .{ .token = flow.nextToken(), .title = "Sample device setup", .description = "Enter connection details.", .fields = &form_fields } },
            .fields => |fields| blk: {
                if (!validateFields(fields.values)) {
                    break :blk .{ .failure = .{ .token = flow.nextToken(), .message = "Enter a non-empty host and a 4-digit pairing code.", .recoverable = true } };
                }
                break :blk .{ .completion = .{ .token = flow.nextToken() } };
            },
        };
    }

    pub fn init(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Driver {
        if (config.config_version != manifest.config_version) return error.InvalidConfig;
        if (config.external_id.len == 0 or config.endpoint.len == 0) return error.InvalidConfig;
        const secret_ref = config.secret orelse return error.InvalidConfig;
        _ = try ctx.secret(secret_ref);
        const external_id = try ctx.allocator.dupe(u8, config.external_id);
        return .{
            .allocator = ctx.allocator,
            .transport = ctx.transport,
            .ble = ctx.ble,
            .clock = ctx.clock,
            .cancellation = ctx.cancellation,
            .external_id = external_id,
            .config_version = config.config_version,
        };
    }

    pub fn enumerate(self: *Driver, sink: *h.Inventory) h.DriverError!void {
        try self.cancellation.check();
        try sink.device(self.external_id, "Sample Fixture Device");
        for (manifest.capabilities) |kind| {
            try sink.capability(self.key(kind), h.descriptor(kind));
        }
    }

    pub fn refresh(self: *Driver, out: *h.Sink) h.DriverError!void {
        try self.cancellation.check();
        var resp: h.TransportResponse = undefined;
        try self.transport.send(.{ .key = "GET state", .timeout_ms = 3000 }, &resp);
        if (resp.status < 200 or resp.status >= 300) return error.InvalidResponse;
        const parsed = try parseStateBody(resp.body);
        if (parsed.power) |v| try out.observe(self.key(.power), .{ .boolean = v }, .confirmed, self.clock.utc_ms);
        if (parsed.brightness) |v| try out.observe(self.key(.brightness), .{ .integer = v }, .confirmed, self.clock.utc_ms);
        if (parsed.temperature) |v| try out.observe(self.key(.temperature), .{ .integer = v }, .confirmed, self.clock.utc_ms);
        if (parsed.battery) |v| try out.observe(self.key(.battery), .{ .integer = v }, .confirmed, self.clock.utc_ms);
    }

    pub fn poll(self: *Driver, out: *h.Sink, budget_ms: u32) h.DriverError!void {
        try self.cancellation.check();
        if (budget_ms == 0) return;
        const timeout = @min(budget_ms, 50);
        var resp: h.TransportResponse = undefined;
        try self.transport.send(.{ .key = "poll", .timeout_ms = timeout }, &resp);
        if (resp.status == 204) return;
        if (resp.status < 200 or resp.status >= 300) return error.InvalidResponse;
        if (resp.body.len == 0) return;
        const line = std.mem.trimEnd(u8, resp.body, "\r\n");
        if (std.mem.indexOfAny(u8, line, "\r\n") != null) return error.InvalidResponse;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse return error.InvalidResponse;
        const name = line[0..eq];
        const id = line[eq + 1 ..];
        if (!std.mem.eql(u8, name, "button")) return error.InvalidResponse;
        if (id.len == 0) return error.InvalidResponse;
        try out.event(self.key(.button), .{ .trigger = {} }, id);
    }

    pub fn execute(self: *Driver, cmd: h.Write) h.DriverError!h.Delivery {
        try self.cancellation.check();
        if (!std.mem.eql(u8, cmd.key.external_device, self.external_id)) return error.Unsupported;
        if (!std.mem.eql(u8, cmd.key.endpoint, "main")) return error.Unsupported;
        const req_key = switch (cmd.key.kind) {
            .power => "SET power",
            .brightness => "SET brightness",
            else => return error.Unsupported,
        };
        const remaining_ms = self.clock.remainingMs(cmd.deadline_mono_ms);
        if (remaining_ms == 0) return error.Timeout;
        h.validateValue(cmd.key.kind, cmd.value) catch return error.InvalidConfig;
        var body_buf: [64]u8 = undefined;
        const body: []const u8 = switch (cmd.value) {
            .boolean => |b| if (b) "true" else "false",
            .integer => |n| std.fmt.bufPrint(&body_buf, "{d}", .{n}) catch return error.InvalidConfig,
            else => return error.InvalidConfig,
        };
        var resp: h.TransportResponse = undefined;
        self.transport.send(.{ .key = req_key, .body = body, .timeout_ms = @min(remaining_ms, 3000) }, &resp) catch |err| switch (err) {
            error.Timeout => return .uncertain,
            else => return err,
        };
        if (resp.status >= 200 and resp.status < 300) return .submitted;
        if (resp.status >= 400 and resp.status < 500) return .rejected;
        return error.InvalidResponse;
    }

    pub fn deinit(self: *Driver) void {
        if (self.deinitialized) return;
        self.deinitialized = true;
        self.allocator.free(self.external_id);
        self.external_id = "";
    }

    pub fn onAdvertisement(self: *Driver, ad: h.BleReport, out: *h.Sink) h.DriverError!void {
        for (ad.manufacturer_records) |record| {
            if (record.company_id != 0x1234) continue;
            if (record.data.len == 0) return error.InvalidResponse;
            const pct: i64 = record.data[0];
            if (pct > 100) return error.InvalidResponse;
            try out.observe(self.key(.battery), .{ .integer = pct }, .confirmed, self.clock.utc_ms);
            return;
        }
    }

    pub fn onGattValue(self: *Driver, value: h.GattValue, out: *h.Sink) h.DriverError!void {
        if (!std.mem.eql(u8, &value.service_uuid, &battery_service_uuid)) return;
        if (!std.mem.eql(u8, &value.characteristic_uuid, &battery_char_uuid)) return;
        if (value.value.len != 1) return error.InvalidResponse;
        const pct: i64 = value.value[0];
        if (pct > 100) return error.InvalidResponse;
        try out.observe(self.key(.battery), .{ .integer = pct }, .confirmed, self.clock.utc_ms);
    }
};
