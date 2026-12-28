const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

pub const integration_id = "hue";
/// The host stores the bridge application key under this scoped reference.
pub const secret_scope = "hue";
pub const credential_key = "clip_v2";

pub const physical_button_instruction = "Press the pairing button on the Hue bridge.";
pub const invalid_candidate_message = "Select a discovered Hue bridge with a verified bridge identity.";
pub const cancelled_message = "Hue setup cancelled.";
pub const rejected_input_message = "Hue setup does not accept typed fields.";
const pairing_failed_message = "Could not pair with the verified Hue bridge. Press the link button and try again.";

pub fn validCredential(value: []const u8) bool {
    if (value.len == 0 or value.len > 512) return false;
    for (value) |char| {
        if (char <= 0x20 or char >= 0x7f) return false;
    }
    return true;
}

fn validateCandidate(candidate: h.Candidate) bool {
    const ad = candidate.advertisement;
    if (ad.instance_name.len == 0 or ad.instance_name.len > 128) return false;
    for (ad.instance_name) |char| {
        if (char < 0x20 or char == 0x7f) return false;
    }
    if (ad.service_type.len != 0) {
        if (!codec.isHueServiceType(ad.service_type)) return false;
    } else if (ad.transport != .manual) {
        return false;
    }
    if (ad.addresses.len == 0 or !codec.portAllowed(ad.port)) return false;
    for (ad.addresses) |address| {
        if (codec.validEndpoint(address)) break;
    } else return false;
    const bridge_id = codec.extractBridgeId(ad.attributes) orelse return false;
    if (candidate.hint) |hint| {
        if (hint.external_id) |id| {
            if (!std.ascii.eqlIgnoreCase(bridge_id, id)) return false;
        }
    }
    return true;
}

fn failure(flow: *h.Flow, message: []const u8, recoverable: bool) h.Step {
    return .{ .failure = .{
        .token = flow.nextToken(),
        .message = message,
        .recoverable = recoverable,
    } };
}

fn selectBridge(flow: *h.Flow, bridge_id: []const u8) h.DriverError!?[]const u8 {
    const addresses = flow.candidate.advertisement.addresses;
    var first: ?[]const u8 = null;
    for (addresses) |address| {
        if (!codec.validEndpoint(address)) continue;
        if (first != null) break;
        first = address;
    } else return first;

    // A pairing POST may have succeeded despite a timeout. Only probe using
    // idempotent, unauthenticated GETs; send the POST once to the verified peer.
    for (addresses) |address| {
        if (!codec.validEndpoint(address)) continue;
        var response: h.TransportResponse = .{ .status = 0, .body = "" };
        flow.transport.send(.{
            .key = "GET /api/config",
            .tls_peer = .{ .endpoint = address, .port = 443, .external_id = bridge_id },
        }, &response) catch |err| switch (err) {
            error.Offline, error.Timeout, error.Transport, error.InvalidConfig, error.InvalidResponse, error.Unauthorized => continue,
            else => return err,
        };
        if (response.status == 200 and std.ascii.eqlIgnoreCase(bridge_id, response.verified_peer_id orelse continue)) return address;
    }
    return null;
}

fn pair(flow: *h.Flow) h.DriverError!h.Step {
    const ad = flow.candidate.advertisement;
    // The TXT value is hexadecimal in either case; the certificate CN is
    // lowercase and the transport intentionally performs an exact match.
    var canonical: [16]u8 = undefined;
    const bridge_id = std.ascii.lowerString(&canonical, codec.extractBridgeId(ad.attributes).?);
    const endpoint = try selectBridge(flow, bridge_id) orelse return failure(flow, pairing_failed_message, true);
    var response: h.TransportResponse = .{ .status = 0, .body = "" };
    flow.transport.send(.{
        .key = "POST /api",
        .body = "{\"devicetype\":\"home#homed\"}",
        .tls_peer = .{ .endpoint = endpoint, .port = 443, .external_id = bridge_id },
    }, &response) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return failure(flow, pairing_failed_message, true),
    };
    const peer = response.verified_peer_id orelse return failure(flow, invalid_candidate_message, true);
    if (!std.ascii.eqlIgnoreCase(bridge_id, peer)) return failure(flow, invalid_candidate_message, true);
    if (response.status != 200 or response.body.len > 2048) return failure(flow, pairing_failed_message, true);

    // The bridge also returns HTTP 200 for link-button errors. Accept one
    // unambiguous success, never an error or a mixed array.
    const Reply = struct { success: struct { username: []const u8, clientkey: ?[]const u8 = null } };
    const reply = std.json.parseFromSliceLeaky([1]Reply, flow.allocator, response.body, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 512,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return failure(flow, pairing_failed_message, true),
    };
    const username = reply[0].success.username;
    if (!validCredential(username)) return failure(flow, pairing_failed_message, true);
    return .{ .completion = .{
        .token = flow.nextToken(),
        .endpoint = endpoint,
        .port = 443,
        .secret_key = credential_key,
        .secret_value = username,
    } };
}

pub fn setup(flow: *h.Flow, input: h.Input) h.DriverError!h.Step {
    if (!std.mem.eql(u8, flow.integration_id, integration_id)) return error.InvalidConfig;
    const candidate_valid = validateCandidate(flow.candidate);

    return switch (input) {
        .cancel => failure(flow, cancelled_message, false),
        .start, .retry => if (candidate_valid)
            .{ .physical_button = .{
                .token = flow.nextToken(),
                .instruction = physical_button_instruction,
            } }
        else
            failure(flow, invalid_candidate_message, true),
        .confirmation => if (candidate_valid)
            try pair(flow)
        else
            failure(flow, invalid_candidate_message, true),
        .fields => failure(flow, rejected_input_message, true),
    };
}

test "setup prompts for bridge button and completes only with verified candidate" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    const addresses = [_][]const u8{ "169.254.10.59", "192.0.2.10" };
    const candidate = h.Candidate{ .advertisement = .{
        .transport = .mdns,
        .service_type = "_hue._tcp.local.",
        .instance_name = "Philips Hue bridge",
        .addresses = &addresses,
        .port = 443,
        .attributes = fx.discovery_txt,
    } };

    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    try transport.script("POST /api", 200, fx.pairing_success);
    var flow = fx.FakeFlow{};
    flow.init("hue", candidate);
    flow.flow.transport = transport.asTransport();
    const start = try flow.dispatchSetup(root, .start);
    try std.testing.expect(start == .physical_button);
    try std.testing.expectEqualStrings(physical_button_instruction, start.physical_button.instruction);

    // A stale token is rejected by the flow before the driver sees it.
    var stale_flow = fx.FakeFlow{};
    stale_flow.init("hue", candidate);
    stale_flow.flow.transport = transport.asTransport();
    _ = try stale_flow.dispatchSetup(root, .start);
    const stale_input = h.Input{ .confirmation = .{ .token = std.mem.zeroes(h.StepToken) } };
    try std.testing.expectError(error.InvalidConfig, stale_flow.dispatchSetup(root, stale_input));
    try std.testing.expect(stale_flow.stale_rejections > 0);
    try std.testing.expectEqual(@as(usize, 0), transport.requestCount());

    const confirmed = try flow.dispatchSetup(root, .{ .confirmation = .{ .token = flow.current_token.? } });
    try std.testing.expect(confirmed == .completion);
    try std.testing.expectEqual(@as(usize, 1), transport.requestCount());
    try std.testing.expectEqualStrings("{\"devicetype\":\"home#homed\"}", transport.lastRequest().?.body);
    try std.testing.expectEqualStrings(credential_key, confirmed.completion.secret_key.?);
    try std.testing.expectEqualStrings("192.0.2.10", confirmed.completion.endpoint.?);
    try std.testing.expectEqualStrings(transport.expected_application_key, confirmed.completion.secret_value.?);

    var retry_flow = fx.FakeFlow{};
    retry_flow.init("hue", candidate);
    _ = try retry_flow.dispatchSetup(root, .start);
    const retry_step = try retry_flow.dispatchSetup(root, .{ .retry = .{ .token = retry_flow.current_token.? } });
    try std.testing.expect(retry_step == .physical_button);

    const fields = [_]h.FieldValue{.{ .id = "host", .value = .{ .host = "192.0.2.10" } }};
    const rejected = try retry_flow.dispatchSetup(root, .{ .fields = .{ .token = retry_flow.current_token.?, .values = &fields } });
    try std.testing.expect(rejected == .failure);
    try std.testing.expect(rejected.failure.recoverable);

    const cancelled = try retry_flow.dispatchSetup(root, .cancel);
    try std.testing.expect(cancelled == .failure);
    try std.testing.expect(!cancelled.failure.recoverable);
}

test "Hue skips an invalid first probe and never replays a possibly delivered pairing POST" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    const Probe = struct {
        const ula = "fdbb:c479:da2b:4da6:eeb5:faff:fea3:102f";
        posts: usize = 0,
        probes: usize = 0,
        malformed_first: bool,

        fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const peer = request.tls_peer orelse return error.Unauthorized;
            if (request.headers.len != 0 or !std.mem.eql(u8, peer.external_id, fx.primary_bridge_id)) return error.Unauthorized;
            if (std.mem.eql(u8, request.key, "GET /api/config")) {
                self.probes += 1;
                if (!std.mem.eql(u8, peer.endpoint, ula)) {
                    if (self.malformed_first) return error.InvalidResponse;
                    return error.Offline;
                }
                response.* = .{ .status = 200, .body = "{}", .verified_peer_id = fx.primary_bridge_id };
                return;
            }
            self.posts += 1;
            if (!std.mem.eql(u8, peer.endpoint, ula) or !std.mem.eql(u8, request.key, "POST /api")) return error.Unauthorized;
            if (!self.malformed_first) return error.Timeout;
            response.* = .{ .status = 200, .body = fx.pairing_success, .verified_peer_id = fx.primary_bridge_id };
        }
    };
    for ([_]bool{ false, true }) |malformed_first| {
        var probe = Probe{ .malformed_first = malformed_first };
        var flow = fx.FakeFlow{};
        flow.init(integration_id, .{ .advertisement = .{
            .transport = .mdns,
            .service_type = "_hue._tcp.local.",
            .instance_name = "Hue",
            .addresses = &.{ "192.0.2.10", Probe.ula, "192.0.2.11" },
            .port = 443,
            .attributes = fx.discovery_txt,
        } });
        flow.flow.transport = .{ .ptr = &probe, .send_fn = Probe.send };
        _ = try flow.dispatchSetup(root, .start);
        const step = try flow.dispatchSetup(root, .{ .confirmation = .{ .token = flow.current_token.? } });
        if (malformed_first) {
            try std.testing.expectEqualStrings(Probe.ula, step.completion.endpoint.?);
        } else {
            try std.testing.expect(step == .failure and step.failure.recoverable);
        }
        try std.testing.expectEqual(@as(usize, 2), probe.probes);
        try std.testing.expectEqual(@as(usize, 1), probe.posts);
    }
}

test "Hue pairing rejects unverified peers, link errors, malformed successes and timeouts without replay" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");
    var transport = fx.FakeTransport.init(std.testing.allocator);
    defer transport.deinit();
    var flow = fx.FakeFlow{};
    flow.init(integration_id, .{ .advertisement = .{
        .transport = .mdns,
        .service_type = "_hue._tcp.local.",
        .instance_name = "Hue bridge",
        .addresses = &.{"192.0.2.10"},
        .port = 443,
        .attributes = fx.discovery_txt_uppercase,
    } });
    flow.flow.transport = transport.asTransport();
    _ = try flow.dispatchSetup(root, .start);
    const Case = struct { body: []const u8, peer: ?[]const u8 = fx.primary_bridge_id, status: u16 = 200 };
    const cases = [_]Case{
        .{ .body = fx.pairing_success, .peer = null },
        .{ .body = fx.pairing_success, .peer = fx.other_bridge_id },
        .{ .body = fx.button_not_pressed },
        .{ .body = fx.pairing_success, .status = 401 },
        .{ .body = "[{\"success\":{}}]" },
        .{ .body = "[{\"success\":{\"username\":\"\"}}]" },
        .{ .body = "[{\"success\":{\"username\":\"bad\\r\\nheader\"}}]" },
        .{ .body = "[{\"success\":{\"username\":\"a\",\"username\":\"b\"}}]" },
        .{ .body = "[{\"success\":{\"username\":\"a\"}},{\"error\":{}}]" },
    };
    for (cases, 0..) |case, index| {
        transport.verified_bridge_id = case.peer;
        try transport.script("POST /api", case.status, case.body);
        const token = flow.current_token.?;
        const denied = try flow.dispatchSetup(root, .{ .confirmation = .{ .token = token } });
        try std.testing.expect(denied == .failure and denied.failure.recoverable);
        try std.testing.expect(!std.mem.eql(u8, &token, &denied.failure.token));
        const retry = try flow.dispatchSetup(root, .{ .retry = .{ .token = denied.failure.token } });
        try std.testing.expect(retry == .physical_button);
        try std.testing.expectEqual(index + 1, transport.requestCount());
    }
    try transport.scriptError("POST /api", error.Timeout);
    const timed_out = try flow.dispatchSetup(root, .{ .confirmation = .{ .token = flow.current_token.? } });
    try std.testing.expect(timed_out == .failure and timed_out.failure.recoverable);
    try std.testing.expectEqual(cases.len + 1, transport.requestCount());
}

test "setup rejects candidates without Hue identity or with spoofed endpoint" {
    const fx = @import("fixtures.zig");
    const root = @import("root.zig");

    const missing_id = h.Candidate{ .advertisement = .{
        .transport = .mdns,
        .service_type = "_hue._tcp.local.",
        .instance_name = "Hue bridge",
        .addresses = &.{"192.0.2.10"},
        .port = 443,
        .attributes = fx.discovery_txt_missing_id,
    } };
    var flow = fx.FakeFlow{};
    flow.init("hue", missing_id);
    const step = try flow.dispatchSetup(root, .start);
    try std.testing.expect(step == .failure);
    try std.testing.expect(step.failure.recoverable);

    const wrong_service = h.Candidate{ .advertisement = .{
        .transport = .mdns,
        .service_type = "_sample._tcp.local.",
        .instance_name = "Hue bridge",
        .addresses = &.{"192.0.2.10"},
        .port = 443,
        .attributes = fx.discovery_txt,
    } };
    var flow2 = fx.FakeFlow{};
    flow2.init("hue", wrong_service);
    const step2 = try flow2.dispatchSetup(root, .start);
    try std.testing.expect(step2 == .failure);

    const loopback = h.Candidate{ .advertisement = .{
        .transport = .mdns,
        .service_type = "_hue._tcp.local.",
        .instance_name = "Hue bridge",
        .addresses = &.{"127.0.0.1"},
        .port = 443,
        .attributes = fx.discovery_txt,
    } };
    var flow3 = fx.FakeFlow{};
    flow3.init("hue", loopback);
    const step3 = try flow3.dispatchSetup(root, .start);
    try std.testing.expect(step3 == .failure);

    // Confirmation against an unverified candidate must not complete.
    const bad = h.Candidate{ .advertisement = .{
        .transport = .mdns,
        .service_type = "_hue._tcp.local.",
        .instance_name = "Hue bridge",
        .port = 8443,
        .attributes = fx.discovery_txt,
    } };
    var flow4 = fx.FakeFlow{};
    flow4.init("hue", bad);
    _ = try flow4.dispatchSetup(root, .start);
    const confirm = try flow4.dispatchSetup(root, .{ .confirmation = .{ .token = flow4.current_token.? } });
    try std.testing.expect(confirm == .failure);
}
