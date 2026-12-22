//! Manual UniFi Protect setup and persisted configuration.
//!
//! Setup validates the local host, allowed HTTPS port, API key and pinned
//! certificate fingerprint. A pinned bootstrap GET identifies the NVR.
//! Persisted settings are a closed one-field JSON object containing only the
//! normalized certificate pin.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

pub const integration_id = codec.integration_id;
pub const secret_scope = integration_id;
pub const credential_key = codec.credential_key;

pub const field_host = "host";
pub const field_port = "port";
pub const field_api_key = "api_key";
pub const field_certificate_sha256 = "certificate_sha256";

pub const manual_form_fields = [_]h.FormField{
    .{ .id = field_host, .label = "UniFi Protect NVR host", .kind = .host, .required = true },
    .{ .id = field_port, .label = "HTTPS port (443 or 8443; default 443)", .kind = .text, .required = false },
    .{ .id = field_api_key, .label = "UniFi Protect API key", .kind = .secret, .required = true },
    .{ .id = field_certificate_sha256, .label = "Pinned TLS certificate SHA-256 (64 hex characters)", .kind = .text, .required = true },
};

pub const form_title = "Ubiquiti UniFi Protect";
pub const form_description = "Manual setup only. Enter the local UniFi Protect NVR host, HTTPS port, API key and pinned certificate SHA-256 fingerprint. Reads are GET-only.";
pub const cancelled_message = "UniFi Protect setup cancelled.";
pub const invalid_candidate_message = "Select a manually entered UniFi Protect NVR; discovery candidates are not supported.";
pub const rejected_confirmation_message = "Complete the UniFi Protect host, API key and certificate pin form before confirming.";
pub const invalid_fields_message = "Enter a valid local host, port 443 or 8443, a printable API key and exactly 64 hexadecimal certificate-pin characters.";

pub const Config = struct {
    allocator: std.mem.Allocator,
    external_id: []u8,
    endpoint: []u8,
    port: u16,
    certificate_sha256: [64]u8,

    pub fn deinit(self: *Config) void {
        if (self.external_id.len != 0) self.allocator.free(self.external_id);
        if (self.endpoint.len != 0) self.allocator.free(self.endpoint);
        self.external_id = &.{};
        self.endpoint = &.{};
        self.port = codec.default_port;
        @memset(self.certificate_sha256[0..], 0);
    }
};

pub fn validApiKey(value: []const u8) bool {
    if (value.len == 0 or value.len > 512) return false;
    for (value) |character| {
        if (character < 0x21 or character > 0x7e) return false;
    }
    return true;
}

pub fn validCanonicalPin(value: []const u8) bool {
    if (value.len != 64) return false;
    for (value) |character| {
        const valid = (character >= '0' and character <= '9') or
            (character >= 'a' and character <= 'f');
        if (!valid) return false;
    }
    return true;
}

fn isPinWhitespace(character: u8) bool {
    return character == ' ' or character == '\t' or character == '\r' or
        character == '\n' or character == 0x0b or character == 0x0c;
}

/// Strip optional colon/whitespace separators and normalize exactly 64 hex
/// digits to lowercase. No other input is accepted.
pub fn normalizeCertificateSha256(raw: []const u8) ?[64]u8 {
    if (raw.len == 0 or raw.len > 512) return null;
    var result: [64]u8 = undefined;
    var count: usize = 0;
    for (raw) |character| {
        if (character == ':' or isPinWhitespace(character)) continue;
        const normalized: u8 = switch (character) {
            '0'...'9', 'a'...'f' => character,
            'A'...'F' => character + 32,
            else => return null,
        };
        if (count >= result.len) return null;
        result[count] = normalized;
        count += 1;
    }
    if (count != result.len) return null;
    return result;
}

pub fn settingsJson(allocator: std.mem.Allocator, pin: []const u8) h.DriverError![]u8 {
    if (!validCanonicalPin(pin)) return error.InvalidConfig;
    return std.fmt.allocPrint(allocator, "{{\"certificate_sha256\":\"{s}\"}}", .{pin});
}

fn parseSettingsPin(allocator: std.mem.Allocator, settings: []const u8) h.DriverError![64]u8 {
    if (settings.len == 0 or settings.len > codec.max_settings_bytes) return error.InvalidConfig;
    if (!std.unicode.utf8ValidateSlice(settings)) return error.InvalidConfig;
    for (settings) |character| {
        if (character == 0) return error.InvalidConfig;
    }

    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena_state.allocator(), settings, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = codec.max_settings_bytes,
        .parse_numbers = true,
        .allocate = .alloc_if_needed,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidConfig,
    };
    const object = switch (value) {
        .object => |object_value| object_value,
        else => return error.InvalidConfig,
    };
    if (object.count() != 1) return error.InvalidConfig;
    const pin_value = object.get(field_certificate_sha256) orelse return error.InvalidConfig;
    const pin_text = switch (pin_value) {
        .string => |text| text,
        else => return error.InvalidConfig,
    };
    if (!validCanonicalPin(pin_text)) return error.InvalidConfig;
    var pin: [64]u8 = undefined;
    @memcpy(pin[0..], pin_text);
    return pin;
}

pub fn parseConfig(allocator: std.mem.Allocator, config: h.InstanceConfig) h.DriverError!Config {
    if (!std.mem.eql(u8, config.integration_id, integration_id)) return error.InvalidConfig;
    if (config.config_version != 1) return error.InvalidConfig;
    if (!h.lan_address.validEndpoint(config.endpoint)) return error.InvalidConfig;
    if (!codec.portAllowed(config.port)) return error.InvalidConfig;
    const port = config.port orelse codec.default_port;
    const pin = try parseSettingsPin(allocator, config.settings);

    if (!codec.validNvrId(config.external_id)) return error.InvalidConfig;

    const secret_ref = config.secret orelse return error.InvalidConfig;
    if (!std.mem.eql(u8, secret_ref.scope, secret_scope) or secret_ref.key.len == 0 or secret_ref.key.len > 128) {
        return error.Unauthorized;
    }

    const external_copy = try allocator.dupe(u8, config.external_id);
    errdefer allocator.free(external_copy);
    const endpoint_copy = try allocator.dupe(u8, config.endpoint);
    errdefer allocator.free(endpoint_copy);
    return .{
        .allocator = allocator,
        .external_id = external_copy,
        .endpoint = endpoint_copy,
        .port = port,
        .certificate_sha256 = pin,
    };
}

const ValidatedFields = struct {
    host: []const u8,
    port: u16,
    api_key: []const u8,
    pin: [64]u8,
};

fn candidateValid(candidate: h.Candidate) bool {
    const advertisement = candidate.advertisement;
    if (advertisement.transport != .manual) return false;
    if (advertisement.service_type.len != 0) return false;
    if (advertisement.addresses.len != 0) return false;
    if (advertisement.port != null) return false;
    return true;
}

fn parsePortText(text: []const u8) ?u16 {
    if (text.len > 32) return null;
    const trimmed = std.mem.trim(u8, text, " \t\r\n\x0b\x0c");
    if (trimmed.len == 0) return codec.default_port;
    if (trimmed.len > 5 or trimmed[0] == '0') return null;
    var value: u32 = 0;
    for (trimmed) |character| {
        if (character < '0' or character > '9') return null;
        value = value * 10 + @as(u32, character - '0');
        if (value > 65_535) return null;
    }
    const port: u16 = @intCast(value);
    if (!codec.validPort(port)) return null;
    return port;
}

fn validateFields(values: []const h.FieldValue) ?ValidatedFields {
    if (values.len > manual_form_fields.len) return null;
    var host: ?[]const u8 = null;
    var port: u16 = codec.default_port;
    var api_key: ?[]const u8 = null;
    var pin: ?[64]u8 = null;
    var port_seen = false;

    for (values) |field| {
        if (std.mem.eql(u8, field.id, field_host)) {
            if (host != null) return null;
            const text = switch (field.value) {
                .host => |value| value,
                else => return null,
            };
            if (!h.lan_address.validEndpoint(text)) return null;
            host = text;
        } else if (std.mem.eql(u8, field.id, field_port)) {
            if (port_seen) return null;
            port_seen = true;
            const text = switch (field.value) {
                .text => |value| value,
                else => return null,
            };
            port = parsePortText(text) orelse return null;
        } else if (std.mem.eql(u8, field.id, field_api_key)) {
            if (api_key != null) return null;
            const text = switch (field.value) {
                .secret => |value| value,
                else => return null,
            };
            if (!validApiKey(text)) return null;
            api_key = text;
        } else if (std.mem.eql(u8, field.id, field_certificate_sha256)) {
            if (pin != null) return null;
            const text = switch (field.value) {
                .text => |value| value,
                else => return null,
            };
            pin = normalizeCertificateSha256(text) orelse return null;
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

/// The transport verifies the pinned certificate before sending any HTTP
/// bytes. Its peer ID is distinct from the stable NVR identity in the body.
pub fn sendPinned(
    transport: h.Transport,
    endpoint: []const u8,
    port: u16,
    pin: []const u8,
    api_key: []const u8,
    key: []const u8,
    timeout_ms: u32,
) h.DriverError!h.TransportResponse {
    if (!codec.isAllowedGetKey(key) or !validCanonicalPin(pin)) return error.InvalidConfig;
    var id_buffer: [71]u8 = undefined;
    const tls_id = std.fmt.bufPrint(&id_buffer, "sha256:{s}", .{pin}) catch unreachable;
    var response: h.TransportResponse = .{ .status = 0, .body = "" };
    try transport.send(.{
        .key = key,
        .timeout_ms = timeout_ms,
        .headers = &.{
            .{ .name = codec.header_api_key, .value = api_key },
            .{ .name = codec.header_accept, .value = codec.accept_json },
        },
        .tls_peer = .{ .endpoint = endpoint, .port = port, .external_id = tls_id, .certificate_sha256 = pin },
    }, &response);
    if (!std.mem.eql(u8, response.verified_peer_id orelse return error.Unauthorized, tls_id)) return error.Unauthorized;
    return response;
}

fn complete(flow: *h.Flow, fields: ValidatedFields) h.DriverError!h.Step {
    const response = sendPinned(flow.transport, fields.host, fields.port, &fields.pin, fields.api_key, codec.path_bootstrap, codec.default_http_timeout_ms) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Cancelled => return failure(flow, cancelled_message, false),
        error.Unauthorized => return failure(flow, "Cannot verify the UniFi Protect certificate. Check the SHA-256 pin.", true),
        else => return failure(flow, "Cannot reach UniFi Protect. Check the host and HTTPS port.", true),
    };
    if (response.status == 401 or response.status == 403) return failure(flow, "UniFi Protect rejected the API key.", true);
    if (response.status < 200 or response.status >= 300) return failure(flow, "Cannot read the UniFi Protect bootstrap.", true);
    const nvr_id = codec.parseIdentity(flow.allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidResponse => return failure(flow, "Cannot identify the UniFi Protect NVR.", true),
    };
    const external_id = try flow.allocator.dupe(u8, nvr_id);
    errdefer flow.allocator.free(external_id);
    const settings = try settingsJson(flow.allocator, fields.pin[0..]);
    errdefer flow.allocator.free(settings);
    const endpoint = try flow.allocator.dupe(u8, fields.host);
    errdefer flow.allocator.free(endpoint);
    return .{ .completion = .{
        .token = flow.nextToken(),
        .external_id = external_id,
        .endpoint = endpoint,
        .port = fields.port,
        .settings_json = settings,
        .secret_key = credential_key,
        .secret_value = fields.api_key,
    } };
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
            break :blk try complete(flow, fields);
        },
    };
}

test "manual setup declares the exact host port key and pin form" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var flow = fx.FakeFlow{};
    flow.init(integration_id, fx.manualCandidate());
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
}

test "setup probes the pinned NVR and completes with separate identity and settings" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    var flow = fx.FakeFlow{};
    flow.init(integration_id, fx.manualCandidate());
    flow.flow.transport = transport.asTransport();
    const start = try flow.dispatchSetup(root, .start);
    const values = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.endpoint } },
        .{ .id = field_port, .value = .{ .text = "8443" } },
        .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
        .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256_upper } },
    };
    transport.expected_port = codec.alternate_port;
    try transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    const completed = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
    try std.testing.expect(completed == .completion);
    try std.testing.expectEqualStrings(fx.external_id, completed.completion.external_id.?);
    try std.testing.expectEqualStrings(fx.endpoint, completed.completion.endpoint.?);
    try std.testing.expectEqual(@as(?u16, codec.alternate_port), completed.completion.port);
    try std.testing.expectEqualStrings(credential_key, completed.completion.secret_key.?);
    try std.testing.expectEqualStrings(fx.api_key, completed.completion.secret_value.?);
    try std.testing.expectEqualStrings(fx.settings, completed.completion.settings_json.?);
    try std.testing.expect(!completed.completion.no_secret);
    try std.testing.expectEqual(@as(usize, 1), transport.requestCount());
    const request = transport.lastRequest().?;
    try std.testing.expectEqualStrings(codec.path_bootstrap, request.key);
    try std.testing.expectEqualStrings(fx.tls_id, request.tls_peer.?.external_id);
    try std.testing.expectEqualStrings(fx.certificate_sha256, request.tls_peer.?.certificate_sha256.?);
    try std.testing.expect(request.body.len == 0 and !request.has_http_peer);

    const pin_variants = [_][]const u8{
        fx.certificate_sha256,
        fx.certificate_sha256_upper,
        fx.certificate_sha256_colons,
        fx.certificate_sha256_spaced,
    };
    for (pin_variants) |raw_pin| {
        const normalized = normalizeCertificateSha256(raw_pin) orelse return error.MissingPin;
        try std.testing.expectEqualStrings(fx.certificate_sha256, normalized[0..]);
        try std.testing.expect(validCanonicalPin(normalized[0..]));
    }

    // Omitting the optional port, or submitting a blank one, defaults to 443.
    const omitted_values = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = "nvr.synthetic.local" } },
        .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
        .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256_colons } },
    };
    var omitted_flow = fx.FakeFlow{};
    omitted_flow.init(integration_id, fx.manualCandidate());
    omitted_flow.flow.transport = transport.asTransport();
    transport.expected_port = codec.default_port;
    transport.expected_endpoint = "nvr.synthetic.local";
    try transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    const omitted_start = try omitted_flow.dispatchSetup(root, .start);
    const omitted = try omitted_flow.dispatchSetup(root, .{ .fields = .{ .token = omitted_start.form.token, .values = &omitted_values } });
    try std.testing.expect(omitted == .completion);
    try std.testing.expectEqual(@as(?u16, codec.default_port), omitted.completion.port);
    try std.testing.expectEqualStrings("nvr.synthetic.local", omitted.completion.endpoint.?);

    var blank_flow = fx.FakeFlow{};
    blank_flow.init(integration_id, fx.manualCandidate());
    blank_flow.flow.transport = transport.asTransport();
    transport.expected_endpoint = fx.endpoint;
    try transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    const blank_start = try blank_flow.dispatchSetup(root, .start);
    const blank_values = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.endpoint } },
        .{ .id = field_port, .value = .{ .text = " \t" } },
        .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
        .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
    };
    const blank = try blank_flow.dispatchSetup(root, .{ .fields = .{ .token = blank_start.form.token, .values = &blank_values } });
    try std.testing.expect(blank == .completion);
    try std.testing.expectEqual(@as(?u16, codec.default_port), blank.completion.port);
}

test "probe failures are recoverable and a new certificate keeps the same NVR identity" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    var flow = fx.FakeFlow{};
    flow.init(integration_id, fx.manualCandidate());
    flow.flow.transport = transport.asTransport();
    var step = try flow.dispatchSetup(root, .start);
    var values = [_]h.FieldValue{
        .{ .id = field_host, .value = .{ .host = fx.endpoint } },
        .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
        .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
    };
    try transport.scriptError(codec.path_bootstrap, error.Timeout);
    try transport.scriptError(codec.path_bootstrap, error.Unauthorized);
    try transport.script(codec.path_bootstrap, 401, "");
    try transport.script(codec.path_bootstrap, 403, "");
    try transport.script(codec.path_bootstrap, 200, fx.bootstrap_missing_identity);
    for ([_][]const u8{ "reach", "certificate", "API key", "API key", "identify" }) |message| {
        const failed = try flow.dispatchSetup(root, .{ .fields = .{ .token = step.form.token, .values = &values } });
        try std.testing.expect(failed == .failure and failed.failure.recoverable);
        try std.testing.expect(std.mem.find(u8, failed.failure.message, message) != null);
        try std.testing.expect(std.mem.find(u8, failed.failure.message, fx.api_key) == null);
        step = try flow.dispatchSetup(root, .{ .retry = .{ .token = failed.failure.token } });
    }
    transport.expected_certificate_sha256 = fx.other_pin;
    transport.expected_external_id = "sha256:" ++ fx.other_pin;
    transport.verified_peer_id = transport.expected_external_id;
    try transport.script(codec.path_bootstrap, 200, fx.bootstrap_valid);
    values[2].value = .{ .text = fx.other_pin };
    const completed = try flow.dispatchSetup(root, .{ .fields = .{ .token = step.form.token, .values = &values } });
    try std.testing.expectEqualStrings(fx.external_id, completed.completion.external_id.?);
    try std.testing.expectEqualStrings(fx.rotated_settings, completed.completion.settings_json.?);
}

test "setup rejects malformed pins ports credentials fields and candidates recoverably" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();

    const bad_pins = [_][]const u8{
        "",
        "abc",
        fx.certificate_sha256[0..63],
        fx.certificate_sha256 ++ "0",
        "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
        "0123-4567-89ab-cdef",
        "0123456789abcdef0123456789abcdefz123456789abcdef0123456789abcdef",
    };
    for (bad_pins) |bad_pin| {
        try std.testing.expect(normalizeCertificateSha256(bad_pin) == null);
        var flow = fx.FakeFlow{};
        flow.init(integration_id, fx.manualCandidate());
        flow.flow.transport = transport.asTransport();
        const start = try flow.dispatchSetup(root, .start);
        const values = [_]h.FieldValue{
            .{ .id = field_host, .value = .{ .host = fx.endpoint } },
            .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
            .{ .id = field_certificate_sha256, .value = .{ .text = bad_pin } },
        };
        const step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
        try std.testing.expect(step == .failure and step.failure.recoverable);
        try std.testing.expect(std.mem.find(u8, step.failure.message, fx.api_key) == null);
    }
    try std.testing.expectEqual(@as(usize, 0), transport.requestCount());

    const bad_ports = [_][]const u8{ "0", "80", "444", "8444", "65536", "abc", "0443", "443443", "443x" };
    for (bad_ports) |bad_port| {
        var flow = fx.FakeFlow{};
        flow.init(integration_id, fx.manualCandidate());
        const start = try flow.dispatchSetup(root, .start);
        const values = [_]h.FieldValue{
            .{ .id = field_host, .value = .{ .host = fx.endpoint } },
            .{ .id = field_port, .value = .{ .text = bad_port } },
            .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
            .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
        };
        const step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
        try std.testing.expect(step == .failure and step.failure.recoverable);
    }

    const bad_hosts = [_][]const u8{ "", "http://192.0.2.30", "127.0.0.1", "localhost", "169.254.169.254", "8.8.8.8" };
    for (bad_hosts) |bad_host| {
        var flow = fx.FakeFlow{};
        flow.init(integration_id, fx.manualCandidate());
        const start = try flow.dispatchSetup(root, .start);
        const values = [_]h.FieldValue{
            .{ .id = field_host, .value = .{ .host = bad_host } },
            .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
            .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
        };
        const step = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
        try std.testing.expect(step == .failure and step.failure.recoverable);
    }

    try std.testing.expect(!validApiKey(""));
    try std.testing.expect(!validApiKey("has space"));
    try std.testing.expect(!validApiKey("bad\r\nX-Injected: value"));
    try std.testing.expect(!validApiKey("\x7f"));
    try std.testing.expect(validApiKey("!"));
    try std.testing.expect(validApiKey("~"));
    var key_512: [512]u8 = undefined;
    @memset(key_512[0..], 'a');
    try std.testing.expect(validApiKey(&key_512));
    var key_513: [513]u8 = undefined;
    @memset(key_513[0..], 'a');
    try std.testing.expect(!validApiKey(&key_513));

    const invalid_field_sets = [_][]const h.FieldValue{
        &.{.{ .id = field_host, .value = .{ .host = fx.endpoint } }},
        &.{
            .{ .id = field_host, .value = .{ .host = fx.endpoint } },
            .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
        },
        &.{
            .{ .id = field_host, .value = .{ .host = fx.endpoint } },
            .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
            .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
            .{ .id = "extra", .value = .{ .text = "x" } },
        },
        &.{
            .{ .id = field_host, .value = .{ .host = fx.endpoint } },
            .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
            .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
            .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
        },
        &.{
            .{ .id = field_host, .value = .{ .text = fx.endpoint } },
            .{ .id = field_api_key, .value = .{ .secret = fx.api_key } },
            .{ .id = field_certificate_sha256, .value = .{ .text = fx.certificate_sha256 } },
        },
    };
    for (invalid_field_sets) |values| {
        var invalid_flow = fx.FakeFlow{};
        invalid_flow.init(integration_id, fx.manualCandidate());
        const invalid_start = try invalid_flow.dispatchSetup(root, .start);
        const step = try invalid_flow.dispatchSetup(root, .{ .fields = .{ .token = invalid_start.form.token, .values = values } });
        try std.testing.expect(step == .failure and step.failure.recoverable);
    }

    const non_manual = [_]h.Candidate{
        .{ .advertisement = .{ .transport = .mdns, .service_type = "_unifi._tcp.local." } },
        .{ .advertisement = .{ .transport = .ssdp } },
        .{ .advertisement = .{ .transport = .ble } },
        .{ .advertisement = .{ .transport = .vendor } },
        .{ .advertisement = .{ .transport = .manual, .service_type = "_unifi._tcp.local." } },
        .{ .advertisement = .{ .transport = .manual, .addresses = &.{fx.endpoint} } },
        .{ .advertisement = .{ .transport = .manual, .port = codec.default_port } },
    };
    for (non_manual) |candidate| {
        var rejected_flow = fx.FakeFlow{};
        rejected_flow.init(integration_id, candidate);
        const rejected = try rejected_flow.dispatchSetup(root, .start);
        try std.testing.expect(rejected == .failure and rejected.failure.recoverable);
    }

    var wrong = fx.FakeFlow{};
    wrong.init("hue", fx.manualCandidate());
    try std.testing.expectError(error.InvalidConfig, wrong.dispatchSetup(root, .start));
}

test "persisted config requires strict pin settings identity endpoint and secret scope" {
    const fx = @import("fixtures.zig");
    var parsed = try parseConfig(std.testing.allocator, fx.localConfig(fx.settings));
    defer parsed.deinit();
    try std.testing.expectEqualStrings(fx.external_id, parsed.external_id);
    try std.testing.expectEqualStrings(fx.endpoint, parsed.endpoint);
    try std.testing.expectEqual(codec.default_port, parsed.port);
    try std.testing.expectEqualStrings(fx.certificate_sha256, parsed.certificate_sha256[0..]);
    parsed.deinit();
    parsed.deinit();

    var alternate = fx.localConfig(fx.settings);
    alternate.port = codec.alternate_port;
    var alternate_parsed = try parseConfig(std.testing.allocator, alternate);
    defer alternate_parsed.deinit();
    try std.testing.expectEqual(codec.alternate_port, alternate_parsed.port);

    var omitted_port = fx.localConfig(fx.settings);
    omitted_port.port = null;
    var omitted_parsed = try parseConfig(std.testing.allocator, omitted_port);
    defer omitted_parsed.deinit();
    try std.testing.expectEqual(codec.default_port, omitted_parsed.port);

    const invalid_settings = [_][]const u8{
        "",
        "{",
        "[]",
        "{}",
        "{\"certificate_sha256\":null}",
        fx.settings_extra,
        fx.settings_duplicate,
        fx.settings_upper,
        fx.settings_nonstring,
    };
    for (invalid_settings) |settings_text| {
        try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, fx.localConfig(settings_text)));
    }
    const colon_settings = try std.fmt.allocPrint(std.testing.allocator, "{{\"certificate_sha256\":\"{s}\"}}", .{fx.certificate_sha256_colons});
    defer std.testing.allocator.free(colon_settings);
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, fx.localConfig(colon_settings)));

    var bad = fx.localConfig(fx.settings);
    bad.integration_id = "hue";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.config_version = 2;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.endpoint = "127.0.0.1";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.endpoint = "https://nvr.synthetic.local";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.port = 80;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.port = 8444;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.external_id = "sha256:" ++ fx.other_pin;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.external_id = "invalid nvr/id";
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.secret = null;
    try std.testing.expectError(error.InvalidConfig, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.secret = .{ .scope = "hue", .key = credential_key };
    try std.testing.expectError(error.Unauthorized, parseConfig(std.testing.allocator, bad));
    bad = fx.localConfig(fx.settings);
    bad.secret = .{ .scope = integration_id, .key = "" };
    try std.testing.expectError(error.Unauthorized, parseConfig(std.testing.allocator, bad));
}

test "canonical settings JSON contains only the normalized certificate pin" {
    const fx = @import("fixtures.zig");
    const settings = try settingsJson(std.testing.allocator, fx.certificate_sha256);
    defer std.testing.allocator.free(settings);
    try std.testing.expectEqualStrings(fx.settings, settings);
    try std.testing.expectError(error.InvalidConfig, settingsJson(std.testing.allocator, fx.certificate_sha256_upper));
    try std.testing.expectError(error.InvalidConfig, settingsJson(std.testing.allocator, "not-a-pin"));
}
