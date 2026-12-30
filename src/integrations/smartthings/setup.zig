//! Manual SmartThings setup: validate a local host/port, mint a scoped DTLS
//! credential, verify `/oic/d`, and return a completion containing only the
//! combined PEM secret. Persisted configuration parsing and PEM splitting are
//! shared with the instance client.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

pub const integration_id = codec.integration_id;
pub const secret_scope = codec.integration_id;
pub const credential_key = codec.secret_key;

pub const field_host = "host";
pub const field_port = "port";

pub const manual_form_fields = [_]h.FormField{
    .{ .id = field_host, .label = "SmartThings appliance host", .kind = .host, .required = true },
    .{ .id = field_port, .label = "DTLS UDP port (default 49154; 49152-49160 or 5684)", .kind = .text, .required = false },
};

pub const form_title = "Samsung SmartThings";
pub const form_description = "Enter the local Samsung SmartThings appliance host and DTLS port. Setup creates a self-signed client certificate, opens DTLS, and verifies the appliance identity with a CoAP CBOR GET /oic/d.";
pub const cancelled_message = "SmartThings setup cancelled.";
pub const invalid_candidate_message = "Select a manually entered Samsung SmartThings appliance.";
pub const rejected_confirmation_message = "Complete the SmartThings host and port form before confirming.";
pub const invalid_fields_message = "Enter a valid local host and a DTLS port in 49152-49160 or 5684 (default 49154).";
pub const mint_failed_message = "Could not create a local DTLS client certificate.";
pub const open_failed_message = "Could not open a DTLS session to the SmartThings appliance.";
pub const probe_failed_message = "The SmartThings appliance did not answer the CoAP identity request.";
pub const identity_failed_message = "The SmartThings appliance returned an invalid or unsupported identity.";

pub const Config = struct {
    allocator: std.mem.Allocator,
    external_id: []u8,
    endpoint: []u8,
    port: u16,

    pub fn deinit(self: *Config) void {
        const allocator = self.allocator;
        if (self.external_id.len != 0) allocator.free(self.external_id);
        if (self.endpoint.len != 0) allocator.free(self.endpoint);
        self.* = .{
            .allocator = allocator,
            .external_id = &.{},
            .endpoint = &.{},
            .port = codec.default_port,
        };
    }
};

fn validateSettings(allocator: std.mem.Allocator, settings: []const u8) h.DriverError!void {
    // Empty settings are accepted for hand-written configurations; setup always
    // persists the canonical empty JSON object.
    if (settings.len == 0) return;
    if (settings.len > codec.max_settings_bytes or !std.unicode.utf8ValidateSlice(settings)) {
        return error.InvalidConfig;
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
    if (object.count() != 0) return error.InvalidConfig;
}

pub fn parseConfig(allocator: std.mem.Allocator, config: h.InstanceConfig) h.DriverError!Config {
    if (!std.mem.eql(u8, config.integration_id, integration_id)) return error.InvalidConfig;
    if (config.config_version != 1) return error.InvalidConfig;
    if (!codec.validDi(config.external_id)) return error.InvalidConfig;
    if (!h.lan_address.validEndpoint(config.endpoint)) return error.InvalidConfig;
    const port = config.port orelse codec.default_port;
    if (!codec.portAllowed(port)) return error.InvalidConfig;
    try validateSettings(allocator, config.settings);

    const secret_ref = config.secret orelse return error.InvalidConfig;
    if (!std.mem.eql(u8, secret_ref.scope, secret_scope) or secret_ref.key.len == 0 or secret_ref.key.len > 64) {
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
    };
}

pub const PemParts = struct {
    certificate_chain_pem: []const u8,
    private_key_pem: []const u8,
};

const pem_certificate_begin = "-----BEGIN CERTIFICATE-----";
const pem_certificate_end = "-----END CERTIFICATE-----";
const pem_private_begin = "-----BEGIN " ++ "PRIVATE KEY-----";
const pem_private_end = "-----END " ++ "PRIVATE KEY-----";
const pem_ec_private_begin = "-----BEGIN " ++ "EC PRIVATE KEY-----";
const pem_ec_private_end = "-----END " ++ "EC PRIVATE KEY-----";
const pem_rsa_private_begin = "-----BEGIN " ++ "RSA PRIVATE KEY-----";
const pem_rsa_private_end = "-----END " ++ "RSA PRIVATE KEY-----";

const PrivateMarker = struct {
    begin: usize,
    end_marker: []const u8,
};

fn findPrivateMarker(pem: []const u8) ?PrivateMarker {
    var best: ?PrivateMarker = null;
    const candidates = [_]struct { begin: []const u8, end: []const u8 }{
        .{ .begin = pem_private_begin, .end = pem_private_end },
        .{ .begin = pem_ec_private_begin, .end = pem_ec_private_end },
        .{ .begin = pem_rsa_private_begin, .end = pem_rsa_private_end },
    };
    for (candidates) |candidate| {
        const begin = std.mem.indexOf(u8, pem, candidate.begin) orelse continue;
        if (best == null or begin < best.?.begin) {
            best = .{ .begin = begin, .end_marker = candidate.end };
        }
    }
    return best;
}

fn onlyWhitespace(text: []const u8) bool {
    for (text) |character| {
        if (character != ' ' and character != '\t' and character != '\r' and character != '\n') return false;
    }
    return true;
}

/// Split a combined certificate-chain/private-key PEM bundle without
/// allocating. The returned slices borrow the secret until the next secret or
/// DTLS operation; callers use them only for the synchronous open call.
pub fn splitPem(pem: []const u8) h.DriverError!PemParts {
    if (pem.len == 0 or pem.len > codec.max_pem_bytes) return error.InvalidConfig;
    const certificate_begin = std.mem.indexOf(u8, pem, pem_certificate_begin) orelse return error.InvalidConfig;
    if (!onlyWhitespace(pem[0..certificate_begin])) return error.InvalidConfig;
    const private_marker = findPrivateMarker(pem) orelse return error.InvalidConfig;
    if (private_marker.begin <= certificate_begin) return error.InvalidConfig;

    const certificate_region = pem[certificate_begin..private_marker.begin];
    const certificate_end_relative = std.mem.lastIndexOf(u8, certificate_region, pem_certificate_end) orelse return error.InvalidConfig;
    const certificate_end = certificate_end_relative + pem_certificate_end.len;
    if (certificate_end > certificate_region.len) return error.InvalidConfig;
    if (!onlyWhitespace(certificate_region[certificate_end..])) return error.InvalidConfig;

    const private_region = pem[private_marker.begin..];
    const private_end_relative = std.mem.indexOf(u8, private_region, private_marker.end_marker) orelse return error.InvalidConfig;
    const private_end = private_marker.begin + private_end_relative + private_marker.end_marker.len;
    if (private_end > pem.len) return error.InvalidConfig;
    if (!onlyWhitespace(pem[private_end..])) return error.InvalidConfig;
    if (findPrivateMarker(pem[private_end..]) != null) return error.InvalidConfig;

    return .{
        // Preserve the PEM boundary whitespace as well as the markers. This
        // keeps the certificate/key slices byte-for-byte identical to the
        // combined credential while the checks above reject non-PEM content.
        .certificate_chain_pem = pem[certificate_begin..private_marker.begin],
        .private_key_pem = pem[private_marker.begin..],
    };
}

pub fn combinePem(
    allocator: std.mem.Allocator,
    certificate_chain_pem: []const u8,
    private_key_pem: []const u8,
) h.DriverError![]u8 {
    if (certificate_chain_pem.len == 0 or private_key_pem.len == 0) return error.InvalidConfig;
    const separator: usize = if (certificate_chain_pem[certificate_chain_pem.len - 1] == '\n') 0 else 1;
    const total = certificate_chain_pem.len + separator + private_key_pem.len;
    if (total > codec.max_pem_bytes) return error.InvalidConfig;
    const combined = try allocator.alloc(u8, total);
    errdefer allocator.free(combined);
    @memcpy(combined[0..certificate_chain_pem.len], certificate_chain_pem);
    if (separator != 0) combined[certificate_chain_pem.len] = '\n';
    @memcpy(combined[certificate_chain_pem.len + separator ..], private_key_pem);
    return combined;
}

const ValidatedFields = struct {
    host: []const u8,
    port: u16,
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
    if (text.len == 0 or text.len > 5) return null;
    var value: u32 = 0;
    for (text) |character| {
        if (character < '0' or character > '9') return null;
        value = value * 10 + @as(u32, character - '0');
        if (value > 65_535) return null;
    }
    const port: u16 = @intCast(value);
    if (!codec.portAllowed(port)) return null;
    return port;
}

fn fieldKindMatches(expected: h.FieldKind, value: h.FieldInputValue) bool {
    return switch (expected) {
        .host => switch (value) {
            .host => true,
            else => false,
        },
        .text => switch (value) {
            .text => true,
            else => false,
        },
        else => false,
    };
}

fn validateFields(values: []const h.FieldValue) ?ValidatedFields {
    if (values.len > manual_form_fields.len) return null;
    var host: ?[]const u8 = null;
    var port: u16 = codec.default_port;
    for (values, 0..) |field, outer| {
        for (values[outer + 1 ..]) |other| {
            if (std.mem.eql(u8, field.id, other.id)) return null;
        }
        if (std.mem.eql(u8, field.id, field_host)) {
            if (!fieldKindMatches(.host, field.value)) return null;
            const text = field.value.host;
            if (!h.lan_address.validEndpoint(text)) return null;
            host = text;
        } else if (std.mem.eql(u8, field.id, field_port)) {
            if (!fieldKindMatches(.text, field.value)) return null;
            port = parsePortText(field.value.text) orelse return null;
        } else {
            return null;
        }
    }
    return .{ .host = host orelse return null, .port = port };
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

fn setupError(flow: *h.Flow, err: h.DriverError, message: []const u8) h.DriverError!h.Step {
    switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Cancelled => return error.Cancelled,
        else => return failure(flow, message, true),
    }
}

fn pair(flow: *h.Flow, fields: ValidatedFields) h.DriverError!h.Step {
    var certificate: h.DtlsCertificate = undefined;
    flow.dtls.mintCertificate(&certificate) catch |err| return setupError(flow, err, mint_failed_message);
    if (certificate.certificate_pem.len == 0 or certificate.private_key_pem.len == 0 or
        certificate.certificate_pem.len > codec.max_pem_bytes or certificate.private_key_pem.len > codec.max_pem_bytes)
    {
        return failure(flow, mint_failed_message, true);
    }

    // DTLS certificate results are borrowed until the next DTLS call. Copy both
    // before open, and retain a separate combined copy for the completion.
    const certificate_copy = flow.allocator.dupe(u8, certificate.certificate_pem) catch |err| {
        return setupError(flow, err, mint_failed_message);
    };
    const key_copy = flow.allocator.dupe(u8, certificate.private_key_pem) catch |err| {
        return setupError(flow, err, mint_failed_message);
    };
    const combined = combinePem(flow.allocator, certificate_copy, key_copy) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return failure(flow, mint_failed_message, true),
    };

    var session_id: u64 = 0;
    flow.dtls.open(.{
        .endpoint = fields.host,
        .port = fields.port,
        .certificate_chain_pem = certificate_copy,
        .private_key_pem = key_copy,
        .timeout_ms = codec.dtls_open_timeout_ms,
        .mtu = codec.mtu,
    }, &session_id) catch |err| return setupError(flow, err, open_failed_message);

    var close_pending = true;
    defer if (close_pending) flow.dtls.close(session_id, codec.close_timeout_ms) catch {};

    var coap: codec.CoapClient = .{};
    var response = coap.request(flow.dtls, session_id, flow.allocator, .{
        .method = .get,
        .path = codec.path_oic_d,
        .accept = codec.content_format_cbor,
    }, codec.dtls_open_timeout_ms) catch |err| return setupError(flow, err, probe_failed_message);
    defer response.deinit();
    if (!codec.isSuccessCode(response.code)) return failure(flow, identity_failed_message, true);

    const di = codec.parseDi(flow.allocator, response.payload) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return failure(flow, identity_failed_message, true),
    };
    const di_copy = flow.allocator.dupe(u8, di) catch |err| return setupError(flow, err, identity_failed_message);
    const endpoint_copy = flow.allocator.dupe(u8, fields.host) catch |err| return setupError(flow, err, identity_failed_message);

    flow.dtls.close(session_id, codec.close_timeout_ms) catch {};
    close_pending = false;
    return .{ .completion = .{
        .token = flow.nextToken(),
        .external_id = di_copy,
        .endpoint = endpoint_copy,
        .port = fields.port,
        .settings_json = codec.settings_json,
        .secret_key = credential_key,
        .secret_value = combined,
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
            break :blk try pair(flow, fields);
        },
    };
}

test "manual setup declares host and bounded DTLS port fields" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var fake = fx.FakeDtlsTransport.init(std.testing.allocator);
    defer fake.deinit();
    var flow: fx.FakeSetupFlow = .{};
    flow.init(std.testing.allocator, integration_id, fx.manualCandidate(), fake.asTransport());
    defer flow.deinit();

    const start = try flow.dispatchSetup(root, .start);
    try std.testing.expect(start == .form);
    try std.testing.expectEqual(@as(usize, 2), start.form.fields.len);
    try std.testing.expectEqualStrings(field_host, start.form.fields[0].id);
    try std.testing.expectEqual(h.FieldKind.host, start.form.fields[0].kind);
    try std.testing.expect(start.form.fields[0].required);
    try std.testing.expectEqualStrings(field_port, start.form.fields[1].id);
    try std.testing.expectEqual(h.FieldKind.text, start.form.fields[1].kind);
    try std.testing.expect(!start.form.fields[1].required);

    const confirmation = try flow.dispatchSetup(root, .{ .confirmation = .{ .token = start.form.token } });
    try std.testing.expect(confirmation == .failure and confirmation.failure.recoverable);
    const cancelled = try flow.dispatchSetup(root, .cancel);
    try std.testing.expect(cancelled == .failure and !cancelled.failure.recoverable);

    const bad_ports = [_][]const u8{ "0", "49151", "49161", "5683", "5685", "80", "abc", "" };
    for (bad_ports) |bad_port| {
        var bad_flow: fx.FakeSetupFlow = .{};
        bad_flow.init(std.testing.allocator, integration_id, fx.manualCandidate(), fake.asTransport());
        defer bad_flow.deinit();
        const bad_start = try bad_flow.dispatchSetup(root, .start);
        const values = [_]h.FieldValue{
            .{ .id = field_host, .value = .{ .host = fx.host } },
            .{ .id = field_port, .value = .{ .text = bad_port } },
        };
        const rejected = try bad_flow.dispatchSetup(root, .{ .fields = .{ .token = bad_start.form.token, .values = &values } });
        try std.testing.expect(rejected == .failure and rejected.failure.recoverable);
    }
    try std.testing.expectEqual(@as(usize, 0), fake.mint_count);
    try std.testing.expectEqual(@as(usize, 0), fake.open_count);
}

test "setup mints copies and closes DTLS after CoAP identity verification" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var fake = fx.FakeDtlsTransport.init(std.testing.allocator);
    defer fake.deinit();
    try fx.scriptCapture(&fake, std.testing.allocator, fx.air_dresser_di, fx.air_dresser_capture_json);
    var flow: fx.FakeSetupFlow = .{};
    flow.init(std.testing.allocator, integration_id, fx.manualCandidate(), fake.asTransport());
    defer flow.deinit();
    const start = try flow.dispatchSetup(root, .start);
    const values = [_]h.FieldValue{.{ .id = field_host, .value = .{ .host = fx.host } }};
    const completed = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
    try std.testing.expect(completed == .completion);
    try std.testing.expectEqualStrings(fx.air_dresser_di, completed.completion.external_id.?);
    try std.testing.expectEqual(@as(?u16, codec.default_port), completed.completion.port);
    try std.testing.expectEqualStrings(fx.combined_pem, completed.completion.secret_value.?);
    try std.testing.expectEqualStrings(credential_key, completed.completion.secret_key.?);
    try std.testing.expectEqualStrings(codec.settings_json, completed.completion.settings_json.?);
    try std.testing.expectEqual(@as(usize, 1), fake.mint_count);
    try std.testing.expectEqual(@as(usize, 1), fake.open_count);
    try std.testing.expectEqual(@as(usize, 1), fake.close_count);
    try std.testing.expectEqual(@as(u32, codec.dtls_open_timeout_ms), fake.last_open.?.timeout_ms);
    try std.testing.expectEqual(@as(u16, codec.mtu), fake.last_open.?.mtu);
    try std.testing.expectEqualStrings(fx.certificate_pem, fake.last_open.?.certificate_chain_pem);
    try std.testing.expectEqualStrings(fx.private_key_pem, fake.last_open.?.private_key_pem);
    try std.testing.expectEqual(@as(usize, 1), fake.countMethodPath(.get, codec.path_oic_d));
}

test "setup closes partial sessions and rejects malformed identities without replay" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var fake = fx.FakeDtlsTransport.init(std.testing.allocator);
    defer fake.deinit();
    try fx.scriptCapture(&fake, std.testing.allocator, fx.air_dresser_di, fx.air_dresser_capture_json);
    const values = [_]h.FieldValue{.{ .id = field_host, .value = .{ .host = fx.host } }};

    fake.open_error = error.Timeout;
    var open_flow: fx.FakeSetupFlow = .{};
    open_flow.init(std.testing.allocator, integration_id, fx.manualCandidate(), fake.asTransport());
    defer open_flow.deinit();
    const open_start = try open_flow.dispatchSetup(root, .start);
    const open_failure = try open_flow.dispatchSetup(root, .{ .fields = .{ .token = open_start.form.token, .values = &values } });
    try std.testing.expect(open_failure == .failure and open_failure.failure.recoverable);
    try std.testing.expectEqual(@as(usize, 0), fake.close_count);
    fake.open_error = null;

    const invalid_identities = [_][]const u8{
        &fx.malformed_cbor,
        &fx.duplicate_di_cbor,
        "\xbf\x62di\x61a", // Unterminated after a valid identity.
        "\xbf\x62di\x61a\x62di\x61b\xff",
        "\xbf\x62di\x01\xff",
        "\xbf\x62di\x61 \xff",
        "\xbf\x63rep\xbf\x62di\x61a\xff\xff", // No top-level identity.
    };
    for (invalid_identities) |bad_identity| {
        try fake.putScript(codec.path_oic_d, .{ .payload = bad_identity });
        var flow: fx.FakeSetupFlow = .{};
        flow.init(std.testing.allocator, integration_id, fx.manualCandidate(), fake.asTransport());
        defer flow.deinit();
        const start = try flow.dispatchSetup(root, .start);
        const failed = try flow.dispatchSetup(root, .{ .fields = .{ .token = start.form.token, .values = &values } });
        try std.testing.expect(failed == .failure and failed.failure.recoverable);
    }
    try std.testing.expectEqual(invalid_identities.len, fake.close_count);
    try std.testing.expectEqual(invalid_identities.len, fake.countMethodPath(.get, codec.path_oic_d));
    try std.testing.expectEqual(@as(usize, 0), fake.postCount());
}

test "combined PEM credentials split and validate without retaining secret buffers" {
    const fx = @import("fixtures.zig");
    const parts = try splitPem(fx.combined_pem);
    try std.testing.expectEqualStrings(fx.certificate_pem, parts.certificate_chain_pem);
    try std.testing.expectEqualStrings(fx.private_key_pem, parts.private_key_pem);
    const combined = try combinePem(std.testing.allocator, fx.certificate_pem, fx.private_key_pem);
    defer std.testing.allocator.free(combined);
    try std.testing.expectEqualStrings(fx.combined_pem, combined);
    try std.testing.expectError(error.InvalidConfig, splitPem("not a pem"));
    try std.testing.expectError(error.InvalidConfig, splitPem(fx.certificate_pem));
    const duplicated = try std.fmt.allocPrint(std.testing.allocator, "{s}{s}", .{ fx.combined_pem, fx.private_key_pem });
    defer std.testing.allocator.free(duplicated);
    try std.testing.expectError(error.InvalidConfig, splitPem(duplicated));
}
