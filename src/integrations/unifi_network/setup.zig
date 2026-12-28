//! Manual-only UniFi Network setup and persisted pinned-TLS configuration.
//!
//! Setup validates a local host, one of the two UDM-Pro HTTPS ports, a scoped
//! API key and a leaf-certificate SHA-256 pin. A pinned GET discovers the
//! gateway identity independently of the rotatable certificate.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

pub const integration_id = codec.integration_id;
pub const secret_scope = codec.integration_id;
pub const secret_key = codec.secret_key;
pub const credential_key = codec.secret_key;

pub const field_host = "host";
pub const field_port = "port";
pub const field_api_key = "api_key";
pub const field_certificate_sha256 = "certificate_sha256";

pub const manual_form_fields = [_]h.FormField{
    .{ .id = field_host, .label = "UniFi Network host", .kind = .host, .required = true },
    .{ .id = field_port, .label = "UniFi OS HTTPS port (443 or 8443; default 443)", .kind = .text, .required = false },
    .{ .id = field_api_key, .label = "UniFi Network API key", .kind = .secret, .required = true },
    .{ .id = field_certificate_sha256, .label = "Pinned TLS certificate SHA-256", .kind = .text, .required = true },
};

pub const form_title = "Ubiquiti UniFi Network";
pub const form_description = "Manual UDM-Pro setup. Enter the local host, HTTPS port (443 or 8443), API key and leaf-certificate SHA-256 pin. Only read-only GET requests are used; the API key is stored as a scoped secret.";
pub const cancelled_message = "UniFi Network setup cancelled.";
pub const invalid_candidate_message = "Select a manually entered UniFi Network controller.";
pub const rejected_confirmation_message = "Complete the UniFi Network host, port, API key and certificate pin form before confirming.";
pub const invalid_fields_message = "Enter a valid local host, port 443 or 8443 (blank defaults to 443), a printable API key and exactly 64 hexadecimal certificate-pin digits.";

pub const Config = struct {
    allocator: std.mem.Allocator,
    external_id: []u8 = &.{},
    endpoint: []u8 = &.{},
    port: u16 = codec.default_port,
    certificate_sha256: []u8 = &.{},

    pub fn deinit(self: *Config) void {
        const allocator = self.allocator;
        if (self.external_id.len != 0) allocator.free(self.external_id);
        if (self.endpoint.len != 0) allocator.free(self.endpoint);
        if (self.certificate_sha256.len != 0) allocator.free(self.certificate_sha256);
        self.* = .{
            .allocator = allocator,
            .external_id = &.{},
            .endpoint = &.{},
            .port = codec.default_port,
            .certificate_sha256 = &.{},
        };
    }
};

/// Validate persisted configuration without reading the secret. A missing
/// secret reference is an invalid instance shape; a wrong scope or malformed
/// key reference is an authorization failure, matching the other local drivers.
pub fn parseConfig(allocator: std.mem.Allocator, config: h.InstanceConfig) h.DriverError!Config {
    if (!std.mem.eql(u8, config.integration_id, integration_id)) return error.InvalidConfig;
    if (config.config_version != 1) return error.InvalidConfig;
    if (!h.lan_address.validEndpoint(config.endpoint)) return error.InvalidConfig;
    const port = config.port orelse codec.default_port;
    if (!codec.portAllowed(port)) return error.InvalidConfig;

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const pin = codec.parsePinFromSettings(arena_state.allocator(), config.settings) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidConfig => return error.InvalidConfig,
    };
    if (!codec.validExternalId(config.external_id)) return error.InvalidConfig;

    const secret_ref = config.secret orelse return error.InvalidConfig;
    if (!std.mem.eql(u8, secret_ref.scope, secret_scope) or secret_ref.key.len == 0 or secret_ref.key.len > 128) {
        return error.Unauthorized;
    }

    const endpoint_copy = try allocator.dupe(u8, config.endpoint);
    errdefer allocator.free(endpoint_copy);
    const pin_copy = try allocator.dupe(u8, pin);
    errdefer allocator.free(pin_copy);
    const external_copy = try allocator.dupe(u8, config.external_id);
    errdefer allocator.free(external_copy);
    return .{
        .allocator = allocator,
        .external_id = external_copy,
        .endpoint = endpoint_copy,
        .port = port,
        .certificate_sha256 = pin_copy,
    };
}

fn candidateValid(candidate: h.Candidate) bool {
    const advertisement = candidate.advertisement;
    if (advertisement.transport != .manual) return false;
    if (advertisement.service_type.len != 0) return false;
    if (advertisement.addresses.len != 0) return false;
    if (advertisement.port != null) return false;
    return true;
}

const ValidatedFields = struct {
    host: []const u8,
    port: u16,
    api_key: []const u8,
    pin: [64]u8,
};

fn parsePortText(text: []const u8) ?u16 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    if (trimmed.len == 0) return codec.default_port;
    if (std.mem.eql(u8, trimmed, "443")) return 443;
    if (std.mem.eql(u8, trimmed, "8443")) return 8443;
    return null;
}

fn validateFields(values: []const h.FieldValue) ?ValidatedFields {
    if (values.len > manual_form_fields.len) return null;
    var host: ?[]const u8 = null;
    var port: u16 = codec.default_port;
    var api_key: ?[]const u8 = null;
    var pin: ?[64]u8 = null;

    for (values, 0..) |field, outer| {
        for (values[outer + 1 ..]) |other| {
            if (std.mem.eql(u8, field.id, other.id)) return null;
        }
        if (std.mem.eql(u8, field.id, field_host)) {
            const text = switch (field.value) {
                .host => |value| value,
                else => return null,
            };
            if (!h.lan_address.validEndpoint(text)) return null;
            host = text;
        } else if (std.mem.eql(u8, field.id, field_port)) {
            const text = switch (field.value) {
                .text => |value| value,
                else => return null,
            };
            port = parsePortText(text) orelse return null;
        } else if (std.mem.eql(u8, field.id, field_api_key)) {
            const text = switch (field.value) {
                .secret => |value| value,
                else => return null,
            };
            if (!codec.validApiKey(text)) return null;
            api_key = text;
        } else if (std.mem.eql(u8, field.id, field_certificate_sha256)) {
            const text = switch (field.value) {
                .text => |value| value,
                else => return null,
            };
            pin = codec.normalizePin(text) orelse return null;
        } else {
            return null;
        }
    }
    return .{
        .host = host orelse return null,
        .port = port,
        .api_key = api_key orelse return null,
        .pin = pin orelse return null,
    };
}

fn failure(flow: *h.Flow, message: []const u8, recoverable: bool) h.Step {
    return .{ .failure = .{
        .token = flow.nextToken(),
        .message = message,
        .recoverable = recoverable,
    } };
}

fn formStep(flow: *h.Flow) h.Step {
    return .{ .form = .{
        .token = flow.nextToken(),
        .title = form_title,
        .description = form_description,
        .fields = &manual_form_fields,
    } };
}

/// The host authenticates the certificate, not the application-level _id.
/// Build the peer on the stack so no borrowed submitted credential escapes.
pub fn sendPinned(
    transport: h.Transport,
    endpoint: []const u8,
    port: u16,
    pin: []const u8,
    api_key: []const u8,
    key: []const u8,
    timeout_ms: u32,
) h.DriverError!h.TransportResponse {
    if (!codec.isAllowedGetKey(key) or !codec.validPin(pin)) return error.InvalidConfig;
    var id_buffer: [71]u8 = undefined;
    const tls_id = std.fmt.bufPrint(&id_buffer, "sha256:{s}", .{pin}) catch unreachable;
    var response: h.TransportResponse = .{ .status = 0, .body = "" };
    try transport.send(.{
        .key = key,
        .timeout_ms = timeout_ms,
        .headers = &.{
            .{ .name = codec.header_api_key, .value = api_key },
            .{ .name = codec.header_accept, .value = codec.header_accept_value },
        },
        .tls_peer = .{ .endpoint = endpoint, .port = port, .external_id = tls_id, .certificate_sha256 = pin },
    }, &response);
    if (!std.mem.eql(u8, response.verified_peer_id orelse return error.Unauthorized, tls_id)) return error.Unauthorized;
    return response;
}

fn completeForm(flow: *h.Flow, fields: ValidatedFields) h.DriverError!h.Step {
    const pin = fields.pin[0..];
    const response = sendPinned(flow.transport, fields.host, fields.port, pin, fields.api_key, codec.request_devices, codec.default_http_timeout_ms) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Cancelled => return failure(flow, cancelled_message, false),
        error.Unauthorized => return failure(flow, "Cannot verify the UniFi Network certificate. Check the SHA-256 pin.", true),
        else => return failure(flow, "Cannot reach UniFi Network. Check the host and HTTPS port.", true),
    };
    if (response.status == 401 or response.status == 403) return failure(flow, "UniFi Network rejected the API key.", true);
    if (response.status < 200 or response.status >= 300) return failure(flow, "Cannot read UniFi Network devices.", true);
    const gateway_id = codec.parseIdentity(flow.allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidResponse => return failure(flow, "Cannot identify a unique UniFi Network gateway.", true),
    };
    const settings = codec.encodeSettingsJson(flow.allocator, pin) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidConfig => return failure(flow, invalid_fields_message, true),
    };
    const external_id = try flow.allocator.dupe(u8, gateway_id);
    const endpoint = flow.allocator.dupe(u8, fields.host) catch return error.OutOfMemory;
    return .{
        .completion = .{
            .token = flow.nextToken(),
            .external_id = external_id,
            .endpoint = endpoint,
            .port = fields.port,
            .settings_json = settings,
            .secret_key = secret_key,
            // The host copies the submitted secret before the flow scratch resets.
            .secret_value = fields.api_key,
        },
    };
}

pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
    if (!std.mem.eql(u8, flow.integration_id, integration_id)) return error.InvalidConfig;
    const valid_candidate = candidateValid(flow.candidate);
    return switch (input) {
        .cancel => failure(flow, cancelled_message, false),
        .start, .retry => if (valid_candidate)
            formStep(flow)
        else
            failure(flow, invalid_candidate_message, true),
        .confirmation => if (valid_candidate)
            failure(flow, rejected_confirmation_message, true)
        else
            failure(flow, invalid_candidate_message, true),
        .fields => |submitted| blk: {
            if (!valid_candidate) break :blk failure(flow, invalid_candidate_message, true);
            const fields = validateFields(submitted.values) orelse break :blk failure(flow, invalid_fields_message, true);
            break :blk try completeForm(flow, fields);
        },
    };
}

// ---------------------------------------------------------------------------
// Embedded setup and persisted-config tests.

fn normalizedColonPin(buffer: []u8, uppercase: bool) []const u8 {
    const fx = @import("fixtures.zig");
    var length: usize = 0;
    for (fx.certificate_sha256, 0..) |character, index| {
        if (index != 0 and (index % 2) == 0) {
            buffer[length] = ':';
            length += 1;
        }
        buffer[length] = if (uppercase and character >= 'a' and character <= 'f')
            character - ('a' - 'A')
        else
            character;
        length += 1;
    }
    return buffer[0..length];
}

fn initFlowWithTransport(flow: *@import("fixtures.zig").FakeFlow, candidate: h.Candidate, transport: *@import("fixtures.zig").FakeTransport) void {
    flow.init(integration_id, candidate);
    flow.flow.transport = transport.asTransport();
}

test "manual setup exposes exact typed fields and rejects unsupported candidates" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    var flow: fx.FakeFlow = .{};
    initFlowWithTransport(&flow, fx.manualCandidate(), &transport);
    const start = try flow.dispatchSetup(root, .start);
    try std.testing.expect(start == .form);
    try std.testing.expectEqual(@as(usize, 4), start.form.fields.len);
    try std.testing.expectEqualStrings(field_host, start.form.fields[0].id);
    try std.testing.expectEqual(h.FieldKind.host, start.form.fields[0].kind);
    try std.testing.expect(start.form.fields[0].required);
    try std.testing.expectEqualStrings(field_port, start.form.fields[1].id);
    try std.testing.expectEqual(h.FieldKind.text, start.form.fields[1].kind);
    try std.testing.expect(!start.form.fields[1].required);
    try std.testing.expectEqualStrings(field_api_key, start.form.fields[2].id);
    try std.testing.expectEqual(h.FieldKind.secret, start.form.fields[2].kind);
    try std.testing.expect(start.form.fields[2].required);
    try std.testing.expectEqualStrings(field_certificate_sha256, start.form.fields[3].id);
    try std.testing.expectEqual(h.FieldKind.text, start.form.fields[3].kind);
    try std.testing.expect(start.form.fields[3].required);

    const confirmation = try flow.dispatchSetup(root, .{ .confirmation = .{ .token = start.form.token } });
    try std.testing.expect(confirmation == .failure and confirmation.failure.recoverable);
    const cancelled = try flow.dispatchSetup(root, .cancel);
    try std.testing.expect(cancelled == .failure and !cancelled.failure.recoverable);

    var non_manual: fx.FakeFlow = .{};
    initFlowWithTransport(&non_manual, fx.nonManualCandidate(), &transport);
    const rejected = try non_manual.dispatchSetup(root, .start);
    try std.testing.expect(rejected == .failure and rejected.failure.recoverable);
    const values = fx.fieldValues(fx.host, "8443", fx.api_key, fx.certificate_sha256);
    const rejected_fields = try non_manual.dispatchSetup(root, .{ .fields = .{ .token = non_manual.current_token.?, .values = &values } });
    try std.testing.expect(rejected_fields == .failure and rejected_fields.failure.recoverable);

    var wrong: fx.FakeFlow = .{};
    initFlowWithTransport(&wrong, fx.manualCandidate(), &transport);
    wrong.flow.integration_id = "other";
    try std.testing.expectError(error.InvalidConfig, wrong.dispatchSetup(root, .start));
    try std.testing.expectEqual(@as(usize, 0), transport.requestCount());
}

test "manual setup normalizes pins and returns exact scoped completion metadata" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    var flow: fx.FakeFlow = .{};
    initFlowWithTransport(&flow, fx.manualCandidate(), &transport);
    const start = try flow.dispatchSetup(root, .start);
    var pin_buffer: [96]u8 = undefined;
    const pin_text = normalizedColonPin(&pin_buffer, true);
    const values = fx.fieldValues(fx.host, "8443", fx.api_key, pin_text);
    try fx.scriptEnumeration(&transport);
    const completed = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
    try std.testing.expect(completed == .completion);
    try std.testing.expectEqualStrings(fx.external_id, completed.completion.external_id.?);
    try std.testing.expectEqualStrings(fx.host, completed.completion.endpoint.?);
    try std.testing.expectEqual(@as(?u16, 8443), completed.completion.port);
    try std.testing.expectEqualStrings(secret_key, completed.completion.secret_key.?);
    try std.testing.expectEqualStrings(fx.api_key, completed.completion.secret_value.?);
    try std.testing.expectEqualStrings(fx.settings, completed.completion.settings_json.?);
    try std.testing.expect(!completed.completion.no_secret);
    try std.testing.expectEqual(@as(usize, 1), transport.requestCount());
    const request = transport.lastRequest().?;
    try std.testing.expectEqualStrings(codec.request_devices, request.key);
    try std.testing.expectEqualStrings(fx.tls_id, request.peer_external_id);
    try std.testing.expectEqualStrings(fx.certificate_sha256, request.peer_certificate_sha256);
    try std.testing.expect(request.api_key_ok and request.accept_ok and request.body.len == 0);

    // Both an omitted port and a blank port default to 443.
    transport.expected_port = codec.default_port;
    for ([_]?[]const u8{ null, "", " \t\r\n" }) |optional_port| {
        var default_flow: fx.FakeFlow = .{};
        initFlowWithTransport(&default_flow, fx.manualCandidate(), &transport);
        const default_start = try default_flow.dispatchSetup(root, .start);
        var default_values: [4]h.FieldValue = undefined;
        var count: usize = 0;
        default_values[count] = .{ .id = field_host, .value = .{ .host = fx.host } };
        count += 1;
        if (optional_port) |text| {
            default_values[count] = .{ .id = field_port, .value = .{ .text = text } };
            count += 1;
        }
        default_values[count] = .{ .id = field_api_key, .value = .{ .secret = fx.api_key } };
        count += 1;
        default_values[count] = .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } };
        count += 1;
        try fx.scriptEnumeration(&transport);
        const default_completed = try default_flow.dispatchSetup(root, .{ .fields = .{
            .token = default_start.form.token,
            .values = default_values[0..count],
        } });
        try std.testing.expect(default_completed == .completion);
        try std.testing.expectEqual(@as(?u16, 443), default_completed.completion.port);
        try std.testing.expectEqualStrings(fx.settings, default_completed.completion.settings_json.?);
    }
    try std.testing.expectEqual(@as(usize, 4), transport.requestCount());
}

test "manual probe failures allow retry and pin rotation preserves gateway identity" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    var flow: fx.FakeFlow = .{};
    initFlowWithTransport(&flow, fx.manualCandidate(), &transport);
    var step = try flow.dispatchSetup(root, .start);
    const values = fx.fieldValues(fx.host, "8443", fx.api_key, fx.certificate_sha256);
    try transport.scriptError(codec.request_devices, error.Offline);
    try transport.scriptError(codec.request_devices, error.Unauthorized);
    try transport.script(codec.request_devices, 401, "");
    try transport.script(codec.request_devices, 403, "");
    try transport.script(codec.request_devices, 200, fx.devices_ports_out_of_order_json);
    for ([_][]const u8{ "reach", "certificate", "API key", "API key", "gateway" }) |message| {
        const failed = try flow.dispatchSetup(root, .{ .fields = .{ .token = step.form.token, .values = &values } });
        try std.testing.expect(failed == .failure and failed.failure.recoverable);
        try std.testing.expect(std.mem.find(u8, failed.failure.message, message) != null);
        try std.testing.expect(std.mem.find(u8, failed.failure.message, fx.api_key) == null);
        step = try flow.dispatchSetup(root, .{ .retry = .{ .token = failed.failure.token } });
    }
    transport.expected_pin = fx.other_pin;
    transport.expected_external_id = "sha256:" ++ fx.other_pin;
    transport.verified_peer_id = transport.expected_external_id;
    try fx.scriptEnumeration(&transport);
    const rotated = fx.fieldValues(fx.host, "8443", fx.api_key, fx.other_pin);
    const completed = try flow.dispatchSetup(root, .{ .fields = .{ .token = step.form.token, .values = &rotated } });
    try std.testing.expectEqualStrings(fx.external_id, completed.completion.external_id.?);
    try std.testing.expectEqualStrings(fx.rotated_settings, completed.completion.settings_json.?);
}

test "manual setup rejects malformed fields recoverably without transport I/O" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    var flow: fx.FakeFlow = .{};
    initFlowWithTransport(&flow, fx.manualCandidate(), &transport);
    var start = try flow.dispatchSetup(root, .start);

    const bad_hosts = [_][]const u8{ "", "http://192.0.2.55", "127.0.0.1", "8.8.8.8", "localhost", "169.254.169.254", "192.0.2.55/path" };
    for (bad_hosts) |bad_host| {
        const values = fx.fieldValues(bad_host, "8443", fx.api_key, fx.certificate_sha256);
        const step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
        try std.testing.expect(step == .failure and step.failure.recoverable);
        start = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });
    }
    const bad_ports = [_][]const u8{ "0", "80", "8444", "99999", "abc", "443x", "0443" };
    for (bad_ports) |bad_port| {
        const values = fx.fieldValues(fx.host, bad_port, fx.api_key, fx.certificate_sha256);
        const step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
        try std.testing.expect(step == .failure and step.failure.recoverable);
        start = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });
    }
    const bad_keys = [_][]const u8{ "", "has space", "line\nfeed", "tab\tkey", "control\x01key" };
    for (bad_keys) |bad_key| {
        const values = fx.fieldValues(fx.host, "8443", bad_key, fx.certificate_sha256);
        const step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
        try std.testing.expect(step == .failure and step.failure.recoverable);
        start = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });
    }
    const long_key: [513]u8 = @splat('A');
    const long_values = fx.fieldValues(fx.host, "8443", &long_key, fx.certificate_sha256);
    const long_step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &long_values } });
    try std.testing.expect(long_step == .failure and long_step.failure.recoverable);
    start = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });

    const bad_pins = [_][]const u8{ "", "abc", "not-a-pin", fx.certificate_sha256[0..63], fx.certificate_sha256 ++ "0", "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg" };
    for (bad_pins) |bad_pin| {
        const values = fx.fieldValues(fx.host, "8443", fx.api_key, bad_pin);
        const step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
        try std.testing.expect(step == .failure and step.failure.recoverable);
        start = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });
    }

    const missing_pin = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.host } },
        .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
    };
    const missing = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &missing_pin } });
    try std.testing.expect(missing == .failure and missing.failure.recoverable);
    start = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });
    const no_host = [_]h.FieldValue{
        .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
        .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
    };
    const no_key = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.host } },
        .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
    };
    for ([_][]const h.FieldValue{ &no_host, &no_key }) |missing_values| {
        const missing_step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = missing_values } });
        try std.testing.expect(missing_step == .failure and missing_step.failure.recoverable);
        start = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });
    }

    const unknown = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.host } },
        .{ .id = "unknown", .value = .{ .text = "x" } },
        .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
        .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
    };
    const unknown_step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &unknown } });
    try std.testing.expect(unknown_step == .failure and unknown_step.failure.recoverable);
    start = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });

    const duplicate = fx.fieldValues(fx.host, "8443", fx.api_key, fx.certificate_sha256);
    var duplicate_values: [5]h.FieldValue = undefined;
    @memcpy(duplicate_values[0..4], duplicate[0..]);
    duplicate_values[4] = duplicate[0];
    const duplicate_step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &duplicate_values } });
    try std.testing.expect(duplicate_step == .failure and duplicate_step.failure.recoverable);
    start = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });

    var wrong_kind = fx.fieldValues(fx.host, "8443", fx.api_key, fx.certificate_sha256);
    wrong_kind[2].value = .{ .text = fx.api_key };
    const wrong_kind_step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &wrong_kind } });
    try std.testing.expect(wrong_kind_step == .failure and wrong_kind_step.failure.recoverable);
    try std.testing.expectEqual(@as(usize, 0), transport.requestCount());
}

test "persisted config validates pin identity endpoint ports and scoped secret" {
    const fx = @import("fixtures.zig");
    var parsed = try parseConfig(std.testing.allocator, fx.localConfig(fx.settings));
    defer parsed.deinit();
    try std.testing.expectEqualStrings(fx.external_id, parsed.external_id);
    try std.testing.expectEqualStrings(fx.host, parsed.endpoint);
    try std.testing.expectEqual(@as(u16, 8443), parsed.port);
    try std.testing.expectEqualStrings(fx.certificate_sha256, parsed.certificate_sha256);

    var default_port_config = fx.localConfig(fx.settings);
    default_port_config.port = null;
    var default_parsed = try parseConfig(std.testing.allocator, default_port_config);
    defer default_parsed.deinit();
    try std.testing.expectEqual(@as(u16, 443), default_parsed.port);

    var other_key_config = fx.localConfig(fx.settings);
    other_key_config.secret = .{ .scope = integration_id, .key = "api_key-12345678" };
    var other_key_parsed = try parseConfig(std.testing.allocator, other_key_config);
    defer other_key_parsed.deinit();
    try std.testing.expectEqualStrings(fx.external_id, other_key_parsed.external_id);

    const invalid_settings = [_][]const u8{
        "",
        "{}",
        "[]",
        "{\"certificate_sha256\":\"" ++ fx.certificate_sha256 ++ "\",\"extra\":true}",
        "{\"certificate_sha256\":\"" ++ fx.certificate_sha256 ++ "\",\"certificate_sha256\":\"" ++ fx.certificate_sha256 ++ "\"}",
        "{\"certificate_sha256\":\"ABC\"}",
        "{\"certificate_sha256\":\"" ++ fx.certificate_sha256[0..63] ++ "\"}",
        "{",
    };
    for (invalid_settings) |settings_text| {
        try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, fx.localConfig(settings_text)));
    }

    var bad = fx.localConfig(fx.settings);
    bad.integration_id = "other";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.config_version = 2;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.external_id = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.external_id = "invalid gateway/id";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    for ([_][]const u8{ "", "127.0.0.1", "8.8.8.8", "http://192.0.2.55", "localhost" }) |endpoint| {
        bad = fx.localConfig(fx.settings);
        bad.endpoint = endpoint;
        try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    }
    for ([_]?u16{ 0, 80, 4430, 8444, 65535 }) |bad_port| {
        bad = fx.localConfig(fx.settings);
        bad.port = bad_port;
        try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    }
    bad = fx.localConfig(fx.settings);
    bad.secret = null;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.secret = .{ .scope = "other", .key = secret_key };
    try std.testing.expectError(error.Unauthorized, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.secret = .{ .scope = integration_id, .key = "" };
    try std.testing.expectError(error.Unauthorized, parseConfig(std.testing.allocator, bad));
    const long_secret_key: [129]u8 = @splat('x');
    bad = fx.localConfig(fx.settings);
    bad.secret = .{ .scope = integration_id, .key = &long_secret_key };
    try std.testing.expectError(error.Unauthorized, parseConfig(std.testing.allocator, bad));
}
