const std = @import("std");
const h = @import("home");
const fx = @import("fixtures.zig");
const codec = @import("codec.zig");

pub const integration_id = "somfy";
/// The host stores the TaHoma developer token under this scoped reference.
pub const secret_scope = "somfy";
pub const credential_key = "developer_token";
pub const token_field_id = "developer_token";
pub const token_field_label = "TaHoma developer token";
pub const form_title = "Somfy TaHoma setup";
pub const form_description = "Enter the scoped TaHoma developer token for this gateway.";
pub const invalid_candidate_message = "Select a discovered Somfy TaHoma gateway with developer mode enabled.";
pub const invalid_token_message = "Enter a valid TaHoma developer token.";
pub const cancelled_message = "Somfy setup cancelled.";
pub const rejected_input_message = "Somfy setup expects the TaHoma developer token.";

const form_fields = [_]h.FormField{
    .{
        .id = token_field_id,
        .label = token_field_label,
        .kind = .secret,
        .required = true,
    },
};

fn candidateGatewayId(candidate: h.Candidate) ?[]const u8 {
    const attribute_id = codec.extractGatewayId(candidate.advertisement.attributes);
    if (candidate.hint) |hint| {
        if (hint.external_id) |hint_id| {
            if (!codec.validGatewayId(hint_id)) return null;
            if (attribute_id) |id| {
                if (!std.mem.eql(u8, id, hint_id)) return null;
                return id;
            }
            return hint_id;
        }
    }
    return attribute_id;
}

fn validateCandidate(candidate: h.Candidate) bool {
    const ad = candidate.advertisement;
    if (ad.service_type.len != 0) {
        if (!codec.isSomfyServiceType(ad.service_type)) return false;
    } else if (ad.transport != .manual) {
        return false;
    }
    if (ad.instance_name.len == 0 or ad.instance_name.len > 128) return false;
    for (ad.instance_name) |char| {
        if (char < 0x20 or char == 0x7f) return false;
    }
    if (!codec.portAllowed(ad.port)) return false;
    if (ad.addresses.len == 0) return false;
    for (ad.addresses) |address| {
        if (codec.validEndpoint(address)) break;
    } else return false;
    const gateway_id = candidateGatewayId(candidate) orelse return false;
    if (!codec.validGatewayId(gateway_id)) return false;
    const model = codec.extractModel(ad.attributes) orelse return false;
    if (!codec.modelSupports(model)) return false;
    if (candidate.hint) |hint| {
        if (hint.model) |model_hint| {
            if (!codec.modelSupports(model_hint)) return false;
        }
    }
    const developer_mode = codec.extractDeveloperMode(ad.attributes) orelse return false;
    return developer_mode;
}

fn validateFields(values: []const h.FieldValue) bool {
    var token_found = false;
    for (values) |field| {
        if (!std.mem.eql(u8, field.id, token_field_id)) return false;
        if (token_found) return false;
        switch (field.value) {
            .secret => |secret| {
                if (!codec.validCredential(secret)) return false;
            },
            else => return false,
        }
        token_found = true;
    }
    return token_found;
}

fn failure(flow: *h.Flow, message: []const u8, recoverable: bool) h.Step {
    return .{ .failure = .{
        .token = flow.nextToken(),
        .message = message,
        .recoverable = recoverable,
    } };
}

fn selectGateway(flow: *h.Flow) h.DriverError!?[]const u8 {
    const ad = flow.candidate.advertisement;
    const gateway_id = candidateGatewayId(flow.candidate).?;
    for (ad.addresses) |address| {
        if (!codec.validEndpoint(address)) continue;
        // Never present a token while selecting a gateway. A login challenge
        // is sufficient only after vendor TLS and gateway ID verification.
        var response: h.TransportResponse = .{ .status = 0, .body = "" };
        flow.transport.send(.{
            .key = "GET /api/gateway",
            .tls_peer = .{ .endpoint = address, .port = ad.port orelse 8443, .external_id = gateway_id },
        }, &response) catch |err| switch (err) {
            error.Offline, error.Timeout, error.Transport, error.InvalidConfig, error.InvalidResponse, error.Unauthorized => continue,
            else => return err,
        };
        if (!std.mem.eql(u8, response.verified_peer_id orelse continue, gateway_id)) continue;
        switch (response.status) {
            401, 403 => return address,
            200 => {
                if (response.body.len > codec.max_body_bytes) continue;
                const gateway = codec.parseGatewayInfo(flow.allocator, response.body) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidResponse => continue,
                };
                if (std.mem.eql(u8, gateway.gateway_id, gateway_id) and gateway.developer_mode and codec.modelSupports(gateway.model)) return address;
            },
            else => continue,
        }
    }
    return null;
}

/// Static setup flow. The host owns flow tokens, secret persistence and the
/// post-completion driver initialization that verifies the gateway and token.
pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
    if (!std.mem.eql(u8, flow.integration_id, integration_id)) return error.InvalidConfig;
    const candidate_valid = validateCandidate(flow.candidate);

    return switch (input) {
        .cancel => failure(flow, cancelled_message, false),
        .start, .retry => if (candidate_valid)
            .{ .form = .{
                .token = flow.nextToken(),
                .title = form_title,
                .description = form_description,
                .fields = &form_fields,
            } }
        else
            failure(flow, invalid_candidate_message, true),
        .confirmation => if (candidate_valid)
            failure(flow, rejected_input_message, true)
        else
            failure(flow, invalid_candidate_message, true),
        .fields => |fields| blk: {
            if (!candidate_valid) break :blk failure(flow, invalid_candidate_message, true);
            if (!validateFields(fields.values)) break :blk failure(flow, invalid_token_message, true);
            const endpoint = try selectGateway(flow) orelse break :blk failure(flow, invalid_candidate_message, true);
            break :blk .{ .completion = .{
                .token = flow.nextToken(),
                .endpoint = endpoint,
                .port = flow.candidate.advertisement.port orelse 8443,
            } };
        },
    };
}

const GatewayProbe = struct {
    verified_id: ?[]const u8 = fx.gateway_id,
    sent_credentials: bool = false,
    malformed_probes: usize = 0,

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (request.headers.len != 0 or request.body.len != 0) self.sent_credentials = true;
        const peer = request.tls_peer orelse return error.Unauthorized;
        if (peer.port != fx.port or !std.mem.eql(u8, peer.external_id, fx.gateway_id) or
            !std.mem.eql(u8, request.key, "GET /api/gateway")) return error.Unauthorized;
        if (std.mem.eql(u8, peer.endpoint, fx.endpoint_moved)) {
            self.malformed_probes += 1;
            return error.InvalidResponse;
        }
        if (!std.mem.eql(u8, peer.endpoint, fx.gateway_endpoint)) return error.Offline;
        response.* = .{ .status = 401, .body = "", .verified_peer_id = self.verified_id };
    }
};

test "Somfy skips an invalid first probe without presenting the developer token" {
    const root = @import("root.zig");
    var flow = fx.FakeFlow{};
    flow.init("somfy", .{ .advertisement = .{
        .transport = .mdns,
        .service_type = fx.service_type,
        .instance_name = "TaHoma Switch",
        .addresses = &.{ fx.endpoint_moved, fx.gateway_endpoint },
        .port = fx.port,
        .attributes = fx.discovery_txt,
    } });
    var probe = GatewayProbe{};
    flow.flow.transport = .{ .ptr = &probe, .send_fn = GatewayProbe.send };
    _ = try flow.dispatchSetup(root, .start);
    const result = try flow.dispatchSetup(root, .{ .fields = .{
        .token = flow.current_token.?,
        .values = &.{.{ .id = token_field_id, .value = .{ .secret = fx.developer_token } }},
    } });
    try std.testing.expectEqual(@as(usize, 1), probe.malformed_probes);
    try std.testing.expectEqualStrings(fx.gateway_endpoint, result.completion.endpoint.?);
    try std.testing.expect(!probe.sent_credentials);
}

test "setup presents a typed secret form and completes with a valid token" {
    const root = @import("root.zig");
    const addresses = [_][]const u8{ "169.254.10.59", fx.endpoint_moved, fx.gateway_endpoint };
    const candidate = h.Candidate{ .advertisement = .{
        .transport = .mdns,
        .service_type = fx.service_type,
        .instance_name = "TaHoma Switch",
        .addresses = &addresses,
        .port = fx.port,
        .attributes = fx.discovery_txt,
    } };

    var flow = fx.FakeFlow{};
    flow.init("somfy", candidate);
    var probe = GatewayProbe{};
    flow.flow.transport = .{ .ptr = &probe, .send_fn = GatewayProbe.send };
    const start = try flow.dispatchSetup(root, .start);
    try std.testing.expect(start == .form);
    try std.testing.expectEqual(@as(usize, 1), start.form.fields.len);
    try std.testing.expectEqualStrings(token_field_id, start.form.fields[0].id);
    try std.testing.expectEqual(h.FieldKind.secret, start.form.fields[0].kind);
    try std.testing.expect(start.form.fields[0].required);

    const retry = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });
    try std.testing.expect(retry == .form);

    const values = [_]h.FieldValue{
        .{ .id = token_field_id, .value = .{ .secret = fx.developer_token } },
    };
    for ([_]?[]const u8{ null, fx.other_gateway_id }) |wrong_peer| {
        probe.verified_id = wrong_peer;
        const denied = try flow.dispatchSetup(root, .{ .fields = .{ .token = flow.current_token.?, .values = &values } });
        try std.testing.expect(denied == .failure and denied.failure.recoverable);
        try std.testing.expect(!probe.sent_credentials);
        _ = try flow.dispatchSetup(root, .{ .retry = .{ .token = flow.current_token.? } });
    }
    probe.verified_id = fx.gateway_id;
    const done = try flow.dispatchSetup(root, .{ .fields = .{
        .token = flow.current_token.?,
        .values = &values,
    } });
    try std.testing.expect(done == .completion);
    try std.testing.expectEqualStrings(fx.gateway_endpoint, done.completion.endpoint.?);
    try std.testing.expectEqual(fx.port, done.completion.port.?);
    try std.testing.expect(!probe.sent_credentials);

    const confirmed = try flow.dispatchSetup(root, .{ .confirmation = .{ .token = flow.current_token.? } });
    _ = confirmed; // unreachable after completion in the host; driver stays safe
}

test "setup rejects stale tokens, cancellation and unsupported input shapes" {
    const root = @import("root.zig");
    const addresses = [_][]const u8{fx.gateway_endpoint};
    const candidate = h.Candidate{ .advertisement = .{
        .transport = .mdns,
        .service_type = fx.service_type,
        .instance_name = "TaHoma Switch",
        .addresses = &addresses,
        .port = fx.port,
        .attributes = fx.discovery_txt,
    } };

    var flow = fx.FakeFlow{};
    flow.init("somfy", candidate);
    _ = try flow.dispatchSetup(root, .start);
    const stale = h.Input{ .confirmation = .{ .token = std.mem.zeroes(h.StepToken) } };
    try std.testing.expectError(error.InvalidConfig, flow.dispatchSetup(root, stale));
    try std.testing.expect(flow.stale_rejections > 0);

    var cancel_flow = fx.FakeFlow{};
    cancel_flow.init("somfy", candidate);
    const cancelled = try cancel_flow.dispatchSetup(root, .cancel);
    try std.testing.expect(cancelled == .failure);
    try std.testing.expect(!cancelled.failure.recoverable);

    var wrong_integration = fx.FakeFlow{};
    wrong_integration.init("hue", candidate);
    try std.testing.expectError(error.InvalidConfig, wrong_integration.dispatchSetup(root, .start));
}

test "setup rejects candidates without verified Somfy developer-mode identity" {
    const root = @import("root.zig");
    const addresses = [_][]const u8{fx.gateway_endpoint};

    const cases = [_]h.Candidate{
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "TaHoma",
            .addresses = &addresses,
            .port = fx.port,
            .attributes = fx.discovery_txt_missing_id,
        } },
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "TaHoma",
            .addresses = &addresses,
            .port = fx.port,
            .attributes = fx.discovery_txt_missing_model,
        } },
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "TaHoma",
            .addresses = &addresses,
            .port = fx.port,
            .attributes = fx.discovery_txt_missing_dm,
        } },
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "TaHoma",
            .addresses = &addresses,
            .port = fx.port,
            .attributes = fx.discovery_txt_developer_mode_off,
        } },
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "TaHoma",
            .addresses = &addresses,
            .port = fx.port,
            .attributes = fx.discovery_txt_unsupported_model,
        } },
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = "_hue._tcp.local.",
            .instance_name = "TaHoma",
            .addresses = &addresses,
            .port = fx.port,
            .attributes = fx.discovery_txt,
        } },
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "",
            .addresses = &addresses,
            .port = fx.port,
            .attributes = fx.discovery_txt,
        } },
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "TaHoma",
            .addresses = &[_][]const u8{"127.0.0.1"},
            .port = fx.port,
            .attributes = fx.discovery_txt,
        } },
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "TaHoma",
            .addresses = &[_][]const u8{"8.8.8.8"},
            .port = fx.port,
            .attributes = fx.discovery_txt,
        } },
        .{ .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "TaHoma",
            .addresses = &addresses,
            .port = 80,
            .attributes = fx.discovery_txt,
        } },
    };

    for (cases) |candidate| {
        var flow = fx.FakeFlow{};
        flow.init("somfy", candidate);
        const step = try flow.dispatchSetup(root, .start);
        try std.testing.expect(step == .failure);
        try std.testing.expect(step.failure.recoverable);
    }

    const mismatched_hint = h.Candidate{
        .advertisement = .{
            .transport = .mdns,
            .service_type = fx.service_type,
            .instance_name = "TaHoma",
            .addresses = &addresses,
            .port = fx.port,
            .attributes = fx.discovery_txt,
        },
        .hint = .{ .external_id = fx.other_gateway_id },
    };
    var mismatch_flow = fx.FakeFlow{};
    mismatch_flow.init("somfy", mismatched_hint);
    const mismatch = try mismatch_flow.dispatchSetup(root, .start);
    try std.testing.expect(mismatch == .failure);
}

test "setup rejects missing, malformed or mistyped developer tokens" {
    const root = @import("root.zig");
    const addresses = [_][]const u8{fx.gateway_endpoint};
    const candidate = h.Candidate{ .advertisement = .{
        .transport = .mdns,
        .service_type = fx.service_type,
        .instance_name = "TaHoma Switch",
        .addresses = &addresses,
        .port = fx.port,
        .attributes = fx.discovery_txt,
    } };

    const bad_values = [_][]const h.FieldValue{
        &[_]h.FieldValue{},
        &[_]h.FieldValue{.{ .id = "host", .value = .{ .host = fx.gateway_endpoint } }},
        &[_]h.FieldValue{.{ .id = token_field_id, .value = .{ .text = fx.developer_token } }},
        &[_]h.FieldValue{.{ .id = token_field_id, .value = .{ .secret = "" } }},
        &[_]h.FieldValue{.{ .id = token_field_id, .value = .{ .secret = "short" } }},
        &[_]h.FieldValue{.{ .id = token_field_id, .value = .{ .secret = "token with spaces" } }},
        &[_]h.FieldValue{
            .{ .id = token_field_id, .value = .{ .secret = fx.developer_token } },
            .{ .id = token_field_id, .value = .{ .secret = fx.developer_token } },
        },
    };

    for (bad_values) |values| {
        var flow = fx.FakeFlow{};
        flow.init("somfy", candidate);
        _ = try flow.dispatchSetup(root, .start);
        const step = try flow.dispatchSetup(root, .{ .fields = .{
            .token = flow.current_token.?,
            .values = values,
        } });
        try std.testing.expect(step == .failure);
        try std.testing.expect(step.failure.recoverable);
    }
}
