//! Static setup state machine and persisted instance configuration for the
//! read-only Shelly Gen2 energy-meter driver.
//!
//! Manual and discovered flows obtain the meter host from either typed fields
//! or the verified mDNS advertisement. Both require an explicit boolean local
//! opt-in, probe only unauthenticated HTTP on port 80 with GET requests, and
//! verify the live `Shelly.GetDeviceInfo` identity against the candidate hint
//! before returning a completion.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

pub const integration_id = codec.integration_id;
pub const field_host = "host";
pub const field_port = "port";
pub const field_local_opt_in = "local_opt_in";

pub const manual_form_fields = [_]h.FormField{
    .{ .id = field_host, .label = "Local host", .kind = .host, .required = true },
    .{ .id = field_port, .label = "Local HTTP port (80)", .kind = .text, .required = false },
    .{ .id = field_local_opt_in, .label = "Explicit local read-only opt-in", .kind = .boolean, .required = true },
};

pub const discovered_form_fields = [_]h.FormField{
    .{ .id = field_local_opt_in, .label = "Explicit local read-only opt-in", .kind = .boolean, .required = true },
};

pub const form_title = "Shelly Energy Meter";
pub const manual_form_description = "Enter the Shelly meter host and port 80. Setup uses unauthenticated read-only local HTTP and never writes to the device. Explicit local opt-in is required.";
pub const discovered_form_description = "Confirm explicit local read-only opt-in for the discovered Shelly energy meter. Setup uses unauthenticated local HTTP on port 80 and never writes to the device.";

pub const cancelled_message = "Shelly setup cancelled.";
pub const invalid_candidate_message = "Select a manually entered host or a discovered Shelly energy meter with a valid device identity.";
pub const rejected_confirmation_message = "Complete the Shelly setup form before confirming.";
pub const invalid_fields_message = "Enter a valid local host, port 80 and explicit local read-only opt-in. Discovered meters accept only the opt-in field.";
pub const unreachable_message = "Could not reach the Shelly energy meter over local HTTP port 80.";
pub const invalid_device_message = "The Shelly device is not a supported unauthenticated Gen2-Gen9 energy meter.";
pub const identity_mismatch_message = "The Shelly device identity does not match the selected candidate.";
pub const invalid_status_message = "The Shelly energy meter returned malformed or unsupported channel status.";
pub const auth_message = "The Shelly device requires authentication; this read-only driver only supports auth_en=false local meters.";

pub const Config = struct {
    allocator: std.mem.Allocator,
    external_id: []u8 = &.{},
    endpoint: []u8 = &.{},
    port: u16 = codec.http_port,
    app: ?[]u8 = null,
    model: ?[]u8 = null,
    local_opt_in: bool = false,

    pub fn deinit(self: *Config) void {
        const allocator = self.allocator;
        if (self.external_id.len != 0) allocator.free(self.external_id);
        if (self.endpoint.len != 0) allocator.free(self.endpoint);
        if (self.app) |app| allocator.free(app);
        if (self.model) |model| allocator.free(model);
        self.* = .{
            .allocator = allocator,
            .external_id = &.{},
            .endpoint = &.{},
            .port = codec.http_port,
            .app = null,
            .model = null,
            .local_opt_in = false,
        };
    }
};

/// Parses and validates the persisted instance configuration. Settings are a
/// closed JSON schema; local opt-in must be explicitly true. App and model
/// metadata are optional for stored instances and validated when present.
pub fn parseConfig(allocator: std.mem.Allocator, config: h.InstanceConfig) h.DriverError!Config {
    if (!std.mem.eql(u8, config.integration_id, integration_id)) return error.InvalidConfig;
    if (config.config_version != 1) return error.InvalidConfig;
    if (!codec.validDeviceId(config.external_id)) return error.InvalidConfig;
    if (!codec.validEndpoint(config.endpoint)) return error.InvalidConfig;
    if (!codec.portAllowed(config.port)) return error.InvalidConfig;
    if (config.settings.len == 0 or config.settings.len > codec.max_settings_bytes) return error.InvalidConfig;
    if (!std.unicode.utf8ValidateSlice(config.settings)) return error.InvalidConfig;

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena_state.allocator(), config.settings, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = codec.max_settings_bytes,
        .parse_numbers = true,
        .allocate = .alloc_if_needed,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidConfig,
    };
    const object = switch (value) {
        .object => |object| object,
        else => return error.InvalidConfig,
    };

    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        const key = entry.key_ptr.*;
        if (!std.mem.eql(u8, key, field_local_opt_in) and
            !std.mem.eql(u8, key, "app") and
            !std.mem.eql(u8, key, "model")) return error.InvalidConfig;
    }

    const opt_in_value = object.get(field_local_opt_in) orelse return error.InvalidConfig;
    const opt_in = switch (opt_in_value) {
        .bool => |flag| flag,
        else => return error.InvalidConfig,
    };
    if (!opt_in) return error.InvalidConfig;

    var app_copy: ?[]u8 = null;
    errdefer if (app_copy) |slice| allocator.free(slice);
    if (object.get("app")) |app_value| {
        const app = switch (app_value) {
            .string => |text| text,
            else => return error.InvalidConfig,
        };
        if (!codec.isEnergyMeterApp(app)) return error.InvalidConfig;
        app_copy = try allocator.dupe(u8, app);
    }

    var model_copy: ?[]u8 = null;
    errdefer if (model_copy) |slice| allocator.free(slice);
    if (object.get("model")) |model_value| {
        const model = switch (model_value) {
            .string => |text| text,
            else => return error.InvalidConfig,
        };
        if (!codec.validModel(model)) return error.InvalidConfig;
        model_copy = try allocator.dupe(u8, model);
    }

    const external_copy = try allocator.dupe(u8, config.external_id);
    errdefer allocator.free(external_copy);
    const endpoint_copy = try allocator.dupe(u8, config.endpoint);
    errdefer allocator.free(endpoint_copy);

    return .{
        .allocator = allocator,
        .external_id = external_copy,
        .endpoint = endpoint_copy,
        .port = codec.http_port,
        .app = app_copy,
        .model = model_copy,
        .local_opt_in = true,
    };
}

const CandidateKind = enum { manual, discovered };

fn classifyCandidate(candidate: h.Candidate) ?CandidateKind {
    const ad = candidate.advertisement;
    if (ad.transport == .manual) {
        if (ad.service_type.len != 0 or ad.addresses.len != 0 or ad.port != null) return null;
        if (candidate.hint) |hint| {
            if (hint.external_id) |id| {
                if (codec.instanceIdentity(id) == null) return null;
            }
        }
        return .manual;
    }
    if (ad.transport != .mdns) return null;
    if (!codec.isShellyServiceType(ad.service_type)) return null;
    const instance_id = codec.instanceIdentity(ad.instance_name) orelse return null;
    if (!codec.portAllowed(ad.port)) return null;
    if (ad.addresses.len == 0) return null;
    var has_valid_address = false;
    for (ad.addresses) |address| {
        if (codec.validEndpoint(address)) {
            has_valid_address = true;
            break;
        }
    }
    if (!has_valid_address) return null;
    if (candidate.hint) |hint| {
        if (hint.external_id) |id| {
            const hint_id = codec.instanceIdentity(id) orelse return null;
            if (!std.mem.eql(u8, hint_id, instance_id)) return null;
        }
    }
    return .discovered;
}

fn fieldMatchesKind(expected: h.FieldKind, value: h.FieldInputValue) bool {
    return switch (expected) {
        .host => switch (value) {
            .host => true,
            else => false,
        },
        .text => switch (value) {
            .text => true,
            else => false,
        },
        .boolean => switch (value) {
            .boolean => true,
            else => false,
        },
        else => false,
    };
}

fn parsePortText(text: []const u8) ?u16 {
    if (text.len == 0 or text.len > 5) return null;
    var value: u32 = 0;
    for (text) |character| {
        if (character < '0' or character > '9') return null;
        value = value * 10 + @as(u32, character - '0');
        if (value > 65_535) return null;
    }
    return @intCast(value);
}

const ValidatedFields = struct {
    host: ?[]const u8 = null,
    port: u16 = codec.http_port,
};

fn validateFields(kind: CandidateKind, values: []const h.FieldValue) ?ValidatedFields {
    const expected_fields: []const h.FormField = switch (kind) {
        .manual => manual_form_fields[0..],
        .discovered => discovered_form_fields[0..],
    };
    if (values.len > expected_fields.len) return null;

    var host_text: ?[]const u8 = null;
    var port_value: ?u16 = null;
    var opt_in_seen = false;

    for (values, 0..) |field, outer| {
        for (values[outer + 1 ..]) |other| {
            if (std.mem.eql(u8, field.id, other.id)) return null;
        }
        var expected: ?h.FormField = null;
        for (expected_fields) |candidate_field| {
            if (std.mem.eql(u8, candidate_field.id, field.id)) {
                expected = candidate_field;
                break;
            }
        }
        const form_field = expected orelse return null;
        if (!fieldMatchesKind(form_field.kind, field.value)) return null;
        switch (form_field.kind) {
            .host => {
                const text = field.value.host;
                if (!codec.validEndpoint(text)) return null;
                host_text = text;
            },
            .text => {
                if (!std.mem.eql(u8, form_field.id, field_port)) return null;
                const port = parsePortText(field.value.text) orelse return null;
                if (port != codec.http_port) return null;
                port_value = port;
            },
            .boolean => {
                if (!field.value.boolean) return null;
                opt_in_seen = true;
            },
            else => return null,
        }
    }

    if (!opt_in_seen) return null;
    if (kind == .manual) {
        if (host_text == null) return null;
        return .{ .host = host_text, .port = port_value orelse codec.http_port };
    }
    return .{ .host = null, .port = codec.http_port };
}

pub fn settingsJson(allocator: std.mem.Allocator, app: []const u8, model: []const u8) ![]u8 {
    if (!codec.isEnergyMeterApp(app) or !codec.validModel(model)) return error.InvalidConfig;
    return std.fmt.allocPrint(
        allocator,
        "{{\"local_opt_in\":true,\"app\":\"{s}\",\"model\":\"{s}\"}}",
        .{ app, model },
    );
}

fn failure(flow: *h.Flow, message: []const u8, recoverable: bool) h.Step {
    return .{ .failure = .{
        .token = flow.nextToken(),
        .message = message,
        .recoverable = recoverable,
    } };
}

fn formStep(flow: *h.Flow, kind: CandidateKind) h.Step {
    return switch (kind) {
        .manual => .{ .form = .{
            .token = flow.nextToken(),
            .title = form_title,
            .description = manual_form_description,
            .fields = &manual_form_fields,
        } },
        .discovered => .{ .form = .{
            .token = flow.nextToken(),
            .title = form_title,
            .description = discovered_form_description,
            .fields = &discovered_form_fields,
        } },
    };
}

fn isRetryableStatus(status: u16) bool {
    return status == 408 or status >= 500;
}

fn sendProbe(
    flow: *h.Flow,
    key: []const u8,
    address: []const u8,
    response: *h.TransportResponse,
) h.DriverError!void {
    response.* = .{ .status = 0, .body = "" };
    return flow.transport.send(.{
        .key = key,
        .body = &.{},
        .timeout_ms = codec.default_http_timeout_ms,
        .headers = &.{},
        .http_peer = .{ .endpoint = address, .port = codec.http_port },
        .tls_peer = null,
    }, response);
}

fn probeAndComplete(
    flow: *h.Flow,
    kind: CandidateKind,
    fields: ValidatedFields,
) h.DriverError!h.Step {
    const ad = flow.candidate.advertisement;
    var manual_address: [1][]const u8 = undefined;
    const addresses: []const []const u8 = if (kind == .manual) blk: {
        manual_address[0] = fields.host.?;
        break :blk manual_address[0..];
    } else ad.addresses;
    var last_failure: []const u8 = unreachable_message;

    for (addresses) |address| {
        if (!codec.validEndpoint(address)) continue;

        var info_response: h.TransportResponse = .{ .status = 0, .body = "" };
        sendProbe(flow, codec.rpc_get_device_info, address, &info_response) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return failure(flow, auth_message, true),
            else => {
                last_failure = unreachable_message;
                continue;
            },
        };
        if (info_response.status == 401 or info_response.status == 403) {
            return failure(flow, auth_message, true);
        }
        if (isRetryableStatus(info_response.status)) {
            last_failure = unreachable_message;
            continue;
        }
        if (info_response.status < 200 or info_response.status >= 300) {
            last_failure = invalid_device_message;
            continue;
        }
        if (info_response.body.len > codec.max_body_bytes) {
            last_failure = invalid_device_message;
            continue;
        }

        const info = codec.parseDeviceInfo(flow.allocator, info_response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => {
                last_failure = invalid_device_message;
                continue;
            },
        };

        if (kind == .discovered) {
            const instance_id = codec.instanceIdentity(ad.instance_name) orelse {
                last_failure = identity_mismatch_message;
                continue;
            };
            if (!std.mem.eql(u8, info.id, instance_id)) {
                last_failure = identity_mismatch_message;
                continue;
            }
        }
        if (flow.candidate.hint) |hint| {
            if (hint.external_id) |raw_expected_id| {
                const expected_id = codec.instanceIdentity(raw_expected_id) orelse {
                    last_failure = identity_mismatch_message;
                    continue;
                };
                if (!std.mem.eql(u8, info.id, expected_id)) {
                    last_failure = identity_mismatch_message;
                    continue;
                }
            }
        }

        var status_response: h.TransportResponse = .{ .status = 0, .body = "" };
        sendProbe(flow, codec.rpc_get_status, address, &status_response) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Cancelled => return error.Cancelled,
            error.Unauthorized => return failure(flow, auth_message, true),
            else => {
                last_failure = unreachable_message;
                continue;
            },
        };
        if (status_response.status == 401 or status_response.status == 403) {
            return failure(flow, auth_message, true);
        }
        if (isRetryableStatus(status_response.status)) {
            last_failure = unreachable_message;
            continue;
        }
        if (status_response.status < 200 or status_response.status >= 300) {
            last_failure = invalid_status_message;
            continue;
        }
        if (status_response.body.len > codec.max_body_bytes) {
            last_failure = invalid_status_message;
            continue;
        }
        const status = codec.parseStatus(flow.allocator, status_response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidResponse => {
                last_failure = invalid_status_message;
                continue;
            },
        };
        if (status.channels.len == 0) {
            last_failure = invalid_status_message;
            continue;
        }

        const settings = settingsJson(flow.allocator, info.app, info.model) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidConfig => {
                last_failure = invalid_device_message;
                continue;
            },
        };
        if (settings.len > codec.max_settings_bytes) {
            last_failure = invalid_device_message;
            continue;
        }

        return .{ .completion = .{
            .token = flow.nextToken(),
            .external_id = info.id,
            .endpoint = address,
            .port = codec.http_port,
            .settings_json = settings,
            .no_secret = true,
        } };
    }

    return failure(flow, last_failure, true);
}

pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
    if (!std.mem.eql(u8, flow.integration_id, integration_id)) return error.InvalidConfig;
    const kind = classifyCandidate(flow.candidate);

    return switch (input) {
        .cancel => failure(flow, cancelled_message, false),
        .start, .retry => if (kind) |candidate_kind|
            formStep(flow, candidate_kind)
        else
            failure(flow, invalid_candidate_message, true),
        .confirmation => if (kind != null)
            failure(flow, rejected_confirmation_message, true)
        else
            failure(flow, invalid_candidate_message, true),
        .fields => |submitted| blk: {
            const candidate_kind = kind orelse break :blk failure(flow, invalid_candidate_message, true);
            const fields = validateFields(candidate_kind, submitted.values) orelse
                break :blk failure(flow, invalid_fields_message, true);
            break :blk try probeAndComplete(flow, candidate_kind, fields);
        },
    };
}

test "manual and discovered forms declare the required field ids and kinds" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");

    var manual_flow = fx.FakeFlow{};
    manual_flow.init(integration_id, .{ .advertisement = .{ .transport = .manual } });
    const manual_step = try manual_flow.dispatchSetup(root, .start);
    try std.testing.expect(manual_step == .form);
    try std.testing.expectEqual(@as(usize, 3), manual_step.form.fields.len);
    try std.testing.expectEqualStrings(field_host, manual_step.form.fields[0].id);
    try std.testing.expectEqual(h.FieldKind.host, manual_step.form.fields[0].kind);
    try std.testing.expectEqualStrings(field_port, manual_step.form.fields[1].id);
    try std.testing.expectEqual(h.FieldKind.text, manual_step.form.fields[1].kind);
    try std.testing.expect(!manual_step.form.fields[1].required);
    try std.testing.expectEqualStrings(field_local_opt_in, manual_step.form.fields[2].id);
    try std.testing.expectEqual(h.FieldKind.boolean, manual_step.form.fields[2].kind);

    var discovered_flow = fx.FakeFlow{};
    discovered_flow.init(integration_id, fx.discoveredCandidate());
    const discovered_step = try discovered_flow.dispatchSetup(root, .start);
    try std.testing.expect(discovered_step == .form);
    try std.testing.expectEqual(@as(usize, 1), discovered_step.form.fields.len);
    try std.testing.expectEqualStrings(field_local_opt_in, discovered_step.form.fields[0].id);
    try std.testing.expectEqual(h.FieldKind.boolean, discovered_step.form.fields[0].kind);

    const cancelled = try discovered_flow.dispatchSetup(root, .cancel);
    try std.testing.expect(cancelled == .failure and !cancelled.failure.recoverable);
    const confirmation = try discovered_flow.dispatchSetup(root, .{ .confirmation = .{ .token = discovered_flow.current_token.? } });
    try std.testing.expect(confirmation == .failure and confirmation.failure.recoverable);
}

test "manual setup completes only after probing device info and status with opt-in" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    try transport.script(codec.rpc_get_device_info, 200, fx.device_info);
    try transport.script(codec.rpc_get_status, 200, fx.status_two_channels);

    var flow = fx.FakeFlow{};
    flow.init(integration_id, .{ .advertisement = .{ .transport = .manual } });
    flow.flow.transport = transport.asTransport();
    const start = try flow.dispatchSetup(root, .start);
    const values = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.endpoint } },
        .{ .id = field_port, .value = .{ .text = "80" } },
        .{ .id = field_local_opt_in, .value = .{ .boolean = true } },
    };
    const completed = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
    try std.testing.expect(completed == .completion);
    try std.testing.expectEqualStrings(fx.device_id, completed.completion.external_id.?);
    try std.testing.expectEqualStrings(fx.endpoint, completed.completion.endpoint.?);
    try std.testing.expectEqual(@as(?u16, codec.http_port), completed.completion.port);
    try std.testing.expectEqualStrings(fx.settings, completed.completion.settings_json.?);
    try std.testing.expect(completed.completion.no_secret);
    try std.testing.expect(completed.completion.secret_key == null);
    try std.testing.expect(completed.completion.secret_value == null);

    try std.testing.expectEqual(@as(usize, 2), transport.requestCount());
    try std.testing.expectEqual(@as(usize, 1), transport.requestCountFor(codec.rpc_get_device_info));
    try std.testing.expectEqual(@as(usize, 1), transport.requestCountFor(codec.rpc_get_status));
    for (transport.requests.items) |request| {
        try std.testing.expectEqualStrings(fx.endpoint, request.endpoint);
        try std.testing.expectEqual(@as(u16, 80), request.port);
        try std.testing.expectEqual(@as(usize, 0), request.headers);
        try std.testing.expect(!request.has_tls);
        try std.testing.expectEqual(@as(usize, 0), request.body.len);
        try std.testing.expect(std.mem.startsWith(u8, request.key, "GET "));
    }

    // Omitting the optional port also defaults to 80.
    var default_flow = fx.FakeFlow{};
    default_flow.init(integration_id, .{ .advertisement = .{ .transport = .manual } });
    transport.clearReplies();
    try transport.script(codec.rpc_get_device_info, 200, fx.device_info);
    try transport.script(codec.rpc_get_status, 200, fx.status_two_channels);
    default_flow.flow.transport = transport.asTransport();
    const default_start = try default_flow.dispatchSetup(root, .start);
    const default_values = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.endpoint } },
        .{ .id = field_local_opt_in, .value = .{ .boolean = true } },
    };
    const default_completed = try default_flow.dispatchSetup(root, .{ .fields = .{ .token = default_start.form.token, .values = &default_values } });
    try std.testing.expect(default_completed == .completion);
    try std.testing.expectEqual(@as(?u16, 80), default_completed.completion.port);
}

test "discovered setup verifies candidate identity and rejects mismatches or auth" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");

    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();

    var flow = fx.FakeFlow{};
    flow.init(integration_id, fx.discoveredCandidate());
    flow.flow.transport = transport.asTransport();
    const start = try flow.dispatchSetup(root, .start);
    try transport.script(codec.rpc_get_device_info, 200, fx.device_info);
    try transport.script(codec.rpc_get_status, 200, fx.status_two_channels);
    const values = [_]h.FieldValue{.{ .id = field_local_opt_in, .value = .{ .boolean = true } }};
    const completed = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
    try std.testing.expect(completed == .completion);
    try std.testing.expectEqualStrings(fx.device_id, completed.completion.external_id.?);
    try std.testing.expectEqualStrings(fx.endpoint, completed.completion.endpoint.?);

    // A live device with another stable ID fails the candidate match.
    var mismatch_flow = fx.FakeFlow{};
    mismatch_flow.init(integration_id, fx.discoveredCandidate());
    mismatch_flow.flow.transport = transport.asTransport();
    const mismatch_start = try mismatch_flow.dispatchSetup(root, .start);
    transport.clearReplies();
    try transport.script(codec.rpc_get_device_info, 200, fx.device_info_other_id);
    const mismatch = try mismatch_flow.dispatchSetup(root, .{ .fields = .{ .token = mismatch_start.form.token, .values = &values } });
    try std.testing.expect(mismatch == .failure and mismatch.failure.recoverable);

    // A candidate hint that disagrees with the advertised instance is rejected.
    var bad_candidate = fx.discoveredCandidate();
    bad_candidate.hint = .{ .external_id = fx.other_device_id };
    var hint_flow = fx.FakeFlow{};
    hint_flow.init(integration_id, bad_candidate);
    const hint_start = try hint_flow.dispatchSetup(root, .start);
    try std.testing.expect(hint_start == .failure and hint_start.failure.recoverable);

    // Authentication-enabled and unsupported devices fail recoverably.
    const device_fixtures = [_][]const u8{
        fx.device_info_auth_enabled,
        fx.device_info_gen1,
        fx.device_info_gen10,
        fx.device_info_unsupported_app,
        fx.device_info_malformed,
        fx.device_info_duplicate_field,
    };
    for (device_fixtures) |body| {
        var denied_flow = fx.FakeFlow{};
        denied_flow.init(integration_id, fx.discoveredCandidate());
        denied_flow.flow.transport = transport.asTransport();
        const denied_start = try denied_flow.dispatchSetup(root, .start);
        transport.clearReplies();
        try transport.script(codec.rpc_get_device_info, 200, body);
        const denied = try denied_flow.dispatchSetup(root, .{ .fields = .{ .token = denied_start.form.token, .values = &values } });
        try std.testing.expect(denied == .failure and denied.failure.recoverable);
    }
}

test "setup rejects missing opt-in bad inputs malformed status and re-probes on retry" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();

    var flow = fx.FakeFlow{};
    flow.init(integration_id, .{ .advertisement = .{ .transport = .manual } });
    flow.flow.transport = transport.asTransport();
    var start = try flow.dispatchSetup(root, .start);

    const no_opt_in = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.endpoint } },
        .{ .id = field_port, .value = .{ .text = "80" } },
        .{ .id = field_local_opt_in, .value = .{ .boolean = false } },
    };
    const rejected = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &no_opt_in } });
    try std.testing.expect(rejected == .failure and rejected.failure.recoverable);
    try std.testing.expectEqual(@as(usize, 0), transport.requestCount());

    start = try flow.dispatchSetup(root, .{ .retry = .{ .token = rejected.failure.token } });
    const bad_hosts = [_][]const u8{
        "http://192.0.2.40",
        "127.0.0.1",
        "169.254.169.254",
        "8.8.8.8",
        "localhost",
        "",
    };
    for (bad_hosts) |bad_host| {
        const bad_values = [_]h.FieldValue{
            .{ .id = field_host, .value = .{ .host = bad_host } },
            .{ .id = field_local_opt_in, .value = .{ .boolean = true } },
        };
        const bad = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &bad_values } });
        try std.testing.expect(bad == .failure and bad.failure.recoverable);
        try std.testing.expectEqual(@as(usize, 0), transport.requestCount());
        start = try flow.dispatchSetup(root, .{ .retry = .{ .token = bad.failure.token } });
    }
    const bad_ports = [_][]const u8{ "0", "443", "8080", "99999", "abc", "" };
    for (bad_ports) |bad_port| {
        const bad_values = [_]h.FieldValue{
            .{ .id = field_host, .value = .{ .host = fx.endpoint } },
            .{ .id = field_port, .value = .{ .text = bad_port } },
            .{ .id = field_local_opt_in, .value = .{ .boolean = true } },
        };
        const bad = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &bad_values } });
        try std.testing.expect(bad == .failure and bad.failure.recoverable);
        start = try flow.dispatchSetup(root, .{ .retry = .{ .token = bad.failure.token } });
    }
    const unknown_field = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.endpoint } },
        .{ .id = "extra", .value = .{ .text = "x" } },
        .{ .id = field_local_opt_in, .value = .{ .boolean = true } },
    };
    const bad_field = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &unknown_field } });
    try std.testing.expect(bad_field == .failure and bad_field.failure.recoverable);
    start = try flow.dispatchSetup(root, .{ .retry = .{ .token = bad_field.failure.token } });

    const good_values = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.endpoint } },
        .{ .id = field_port, .value = .{ .text = "80" } },
        .{ .id = field_local_opt_in, .value = .{ .boolean = true } },
    };

    // Retryable status failure is recoverable and a retry succeeds.
    transport.clearReplies();
    try transport.script(codec.rpc_get_device_info, 503, "");
    try transport.script(codec.rpc_get_device_info, 200, fx.device_info);
    try transport.script(codec.rpc_get_status, 200, fx.status_two_channels);
    const failed = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &good_values } });
    try std.testing.expect(failed == .failure and failed.failure.recoverable);
    const retry_form = try flow.dispatchSetup(root, .{ .retry = .{ .token = failed.failure.token } });
    try std.testing.expect(retry_form == .form);
    const completed = try flow.dispatchSetup(root, .{ .fields = .{ .token = retry_form.form.token, .values = &good_values } });
    try std.testing.expect(completed == .completion);

    // Malformed status fails recoverably and never completes.
    for ([_][]const u8{ fx.status_malformed, fx.status_missing_em1data, fx.status_negative_energy, fx.status_power_overflow }) |bad_status| {
        var status_flow = fx.FakeFlow{};
        status_flow.init(integration_id, .{ .advertisement = .{ .transport = .manual } });
        status_flow.flow.transport = transport.asTransport();
        const status_start = try status_flow.dispatchSetup(root, .start);
        transport.clearReplies();
        try transport.script(codec.rpc_get_device_info, 200, fx.device_info);
        try transport.script(codec.rpc_get_status, 200, bad_status);
        const denied = try status_flow.dispatchSetup(root, .{ .fields = .{ .token = status_start.form.token, .values = &good_values } });
        try std.testing.expect(denied == .failure and denied.failure.recoverable);
    }

    // Discovered candidates reject a host field.
    var discovered_flow = fx.FakeFlow{};
    discovered_flow.init(integration_id, fx.discoveredCandidate());
    discovered_flow.flow.transport = transport.asTransport();
    const discovered_start = try discovered_flow.dispatchSetup(root, .start);
    const host_submitted = try discovered_flow.dispatchSetup(root, .{ .fields = .{ .token = discovered_start.form.token, .values = &good_values } });
    try std.testing.expect(host_submitted == .failure and host_submitted.failure.recoverable);
}

test "discovered setup retries the next advertised address after a transport failure" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    const moved_endpoint = "192.0.2.41";
    const addresses = [_][]const u8{ fx.endpoint, moved_endpoint };

    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    transport.expected_endpoint = null;
    transport.reject_endpoint = fx.endpoint;
    try transport.script(codec.rpc_get_device_info, 200, fx.device_info);
    try transport.script(codec.rpc_get_status, 200, fx.status_two_channels);

    var flow = fx.FakeFlow{};
    flow.init(integration_id, .{ .advertisement = .{
        .transport = .mdns,
        .interface = "eth0",
        .service_type = codec.service_type,
        .instance_name = fx.device_id ++ ".",
        .addresses = &addresses,
        .port = 80,
        .attributes = fx.discovery_txt,
    }, .hint = .{ .external_id = fx.device_id } });
    flow.flow.transport = transport.asTransport();
    const start = try flow.dispatchSetup(root, .start);
    const values = [_]h.FieldValue{.{ .id = field_local_opt_in, .value = .{ .boolean = true } }};
    const completed = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
    try std.testing.expect(completed == .completion);
    try std.testing.expectEqualStrings(moved_endpoint, completed.completion.endpoint.?);
    try std.testing.expectEqual(@as(usize, 3), transport.requestCount());
    try std.testing.expectEqual(@as(usize, 2), transport.requestCountFor(codec.rpc_get_device_info));
    try std.testing.expectEqual(@as(usize, 1), transport.requestCountFor(codec.rpc_get_status));
}

test "setup rejects unsupported candidate shapes and non-Shelly integration" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    const candidates = [_]h.Candidate{
        .{ .advertisement = .{ .transport = .mdns, .service_type = "_hue._tcp.local.", .instance_name = fx.device_id, .addresses = &.{fx.endpoint}, .port = 80, .attributes = fx.discovery_txt } },
        .{ .advertisement = .{ .transport = .mdns, .service_type = codec.service_type, .instance_name = "ShellyProEM50-001122334455", .addresses = &.{fx.endpoint}, .port = 80, .attributes = fx.discovery_txt } },
        .{ .advertisement = .{ .transport = .mdns, .service_type = codec.service_type, .instance_name = fx.device_id, .addresses = &.{}, .port = 80, .attributes = fx.discovery_txt } },
        .{ .advertisement = .{ .transport = .mdns, .service_type = codec.service_type, .instance_name = fx.device_id, .addresses = &.{fx.endpoint}, .port = 8443, .attributes = fx.discovery_txt } },
        .{ .advertisement = .{ .transport = .mdns, .service_type = codec.service_type, .instance_name = fx.device_id, .addresses = &.{"127.0.0.1"}, .port = 80, .attributes = fx.discovery_txt } },
        .{ .advertisement = .{ .transport = .vendor, .service_type = codec.service_type, .instance_name = fx.device_id, .addresses = &.{fx.endpoint}, .port = 80, .attributes = fx.discovery_txt } },
    };
    for (candidates) |candidate| {
        var flow = fx.FakeFlow{};
        flow.init(integration_id, candidate);
        const step = try flow.dispatchSetup(root, .start);
        try std.testing.expect(step == .failure and step.failure.recoverable);
    }

    var wrong = fx.FakeFlow{};
    wrong.init("hue", .{ .advertisement = .{ .transport = .manual } });
    try std.testing.expectError(error.InvalidConfig, wrong.dispatchSetup(root, .start));
}

test "persisted settings require opt-in and reject unknown or duplicate keys" {
    const fx = @import("fixtures.zig");
    var config = try parseConfig(std.testing.allocator, fx.localConfig(fx.settings));
    defer config.deinit();
    try std.testing.expect(config.local_opt_in);
    try std.testing.expectEqualStrings(fx.device_id, config.external_id);
    try std.testing.expectEqualStrings(fx.endpoint, config.endpoint);
    try std.testing.expectEqual(@as(u16, 80), config.port);
    try std.testing.expectEqualStrings(fx.app, config.app.?);
    try std.testing.expectEqualStrings(fx.model, config.model.?);

    const invalid = [_][]const u8{
        fx.settings_no_opt_in,
        fx.settings_missing_opt_in,
        fx.settings_duplicate_key,
        fx.settings_unknown_field,
        "[]",
        "{",
        "{\"local_opt_in\":true,\"app\":\"Plus1PM\",\"model\":\"SPEM-002CEBEU50\"}",
        "{\"local_opt_in\":true,\"app\":\"ProEM\",\"model\":\"\"}",
    };
    for (invalid) |settings| {
        try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, fx.localConfig(settings)));
    }

    var bad = fx.localConfig(fx.settings);
    bad.external_id = "ShellyProEM50-001122334455";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.endpoint = "127.0.0.1";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.port = 8443;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.integration_id = "hue";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.config_version = 2;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
}

test "canonical settings JSON matches the persisted contract" {
    const fx = @import("fixtures.zig");
    const settings = try settingsJson(std.testing.allocator, fx.app, fx.model);
    defer std.testing.allocator.free(settings);
    try std.testing.expectEqualStrings(fx.settings, settings);
    try std.testing.expectError(error.InvalidConfig, settingsJson(std.testing.allocator, "Plus1PM", fx.model));
    try std.testing.expectError(error.InvalidConfig, settingsJson(std.testing.allocator, fx.app, "bad\"model"));
}
