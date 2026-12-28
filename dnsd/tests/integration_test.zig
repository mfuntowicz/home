const std = @import("std");
const types = @import("types");
const routes = @import("routes");
const policy = @import("policy");
const cache = @import("cache");
const blocklist = @import("blocklist");
const stats = @import("stats");
const server = @import("server");
const harness = @import("harness.zig");
const timing = server.timing;

const testing = std.testing;
const Allocator = std.mem.Allocator;

fn ip(text: []const u8) routes.IpAddress {
    return routes.IpAddress.parse(text) catch unreachable;
}

fn prefix(text: []const u8) routes.IpPrefix {
    return routes.IpPrefix.parse(text) catch unreachable;
}

fn domain(text: []const u8) routes.DomainName {
    return routes.DomainName.parse(text) catch unreachable;
}

fn fromTypesIp(address: types.IpAddress) routes.IpAddress {
    return switch (address) {
        .v4 => |bytes| .{ .v4 = bytes },
        .v6 => |bytes| .{ .v6 = bytes },
    };
}

fn routeEndpoint(endpoint: types.Endpoint) routes.Endpoint {
    return .{ .address = fromTypesIp(endpoint.address), .port = endpoint.port };
}

fn viewSource(view: types.ViewId) routes.IpAddress {
    return switch (view) {
        harness.view_home => ip("192.168.10.50"),
        harness.view_iot => ip("192.168.20.50"),
        harness.view_guest => ip("192.168.30.50"),
        else => ip("192.168.40.50"),
    };
}

fn viewListener(_: types.ViewId) ?u16 {
    return 1;
}

fn routeQType(qtype: types.QType) routes.QueryType {
    return @fromBackingInt(@intCast(qtype.toU16()));
}

fn clockNow(ptr: ?*anyopaque) u64 {
    const clock: *harness.FakeClock = @ptrCast(@alignCast(ptr.?));
    return clock.nowBoottime();
}

fn randomFill(ptr: ?*anyopaque, out: []u8) void {
    const state: *u64 = @ptrCast(@alignCast(ptr.?));
    for (out) |*byte| {
        state.* = state.* *% 6364136223846793005 +% 1442695040888963407;
        byte.* = @truncate(state.* >> 32);
    }
}

fn fixtureConfig(cluster: *const harness.FakeDnsCluster) !server.Config {
    var config = server.Config.init();
    try config.routes.addListener(1, ip("127.0.0.1"), 5353);
    try config.routes.addView("home");
    try config.routes.addView("iot");
    try config.routes.addView("guest");
    try config.setViewId("home", harness.view_home);
    try config.setViewId("iot", harness.view_iot);
    try config.setViewId("guest", harness.view_guest);
    try config.routes.addTrustedPrefix("home", prefix("192.168.10.0/24"), null);
    try config.routes.addTrustedPrefix("home", prefix("fd42:10::/64"), null);
    try config.routes.addTrustedPrefix("iot", prefix("192.168.20.0/24"), null);
    try config.routes.addTrustedPrefix("iot", prefix("fd42:20::/64"), null);
    try config.routes.addTrustedPrefix("guest", prefix("192.168.30.0/24"), null);
    try config.routes.setViewLocalSuffix("home", domain("home.home.arpa."));
    try config.routes.setViewLocalSuffix("iot", domain("iot.home.arpa."));
    try config.routes.setViewLocalSuffix("guest", domain("guest.home.arpa."));
    try config.routes.importRevServerLine("home", "R10", "true,192.168.10.0/24,192.168.10.1,home.home.arpa");
    try config.routes.importRevServerLine("home", "R10", "true,fd42:10::/64,192.168.10.1,home.home.arpa");
    try config.routes.importRevServerLine("iot", "R20", "true,192.168.20.0/24,192.168.20.1#5354,iot.home.arpa");
    try config.routes.importRevServerLine("iot", "R20", "true,fd42:20::/64,192.168.20.1#5354,iot.home.arpa");
    try config.routes.importRevServerLine("guest", "R30", "true,192.168.30.0/24,192.168.30.1,guest.home.arpa");
    try config.routes.allowDestination("home", "R10");
    try config.routes.allowDestination("home", "R20");
    try config.routes.allowDestination("iot", "R20");
    try config.routes.allowDestination("guest", "R30");
    try config.routes.setPublicUpstream("P", routeEndpoint(cluster.public.endpoint));
    try config.setPublicTlsName("dns.fixture");
    return config;
}

const ResponseFault = enum {
    none,
    wrong_id,
    wrong_question,
    wrong_address,
    wrong_port,
    wrong_family,
    malformed,
    truncated_udp,
};

const TlsMode = enum { normal, trust_failure, hostname_failure };

const PendingResponse = struct {
    active: bool = false,
    token: u64 = 0,
    endpoint: routes.Endpoint = .{},
    meta: server.ResponseMeta = .{},
    bytes: [types.max_message]u8 = undefined,
    len: usize = 0,
};

const CustomFn = *const fn (?*anyopaque, *const server.ExchangeRequest, []u8) anyerror!usize;

const FixtureTransport = struct {
    cluster: *harness.FakeDnsCluster,
    backup_server: ?*harness.FakeDnsServer = null,
    service: ?*server.Service = null,
    hold_next: bool = false,
    pending: PendingResponse = .{},
    fault: ResponseFault = .none,
    fault_count: usize = 0,
    tls_mode: TlsMode = .normal,
    force_timeout: bool = false,
    timeout_endpoint: ?routes.Endpoint = null,
    reentry: bool = false,
    custom_fn: ?CustomFn = null,
    custom_ctx: ?*anyopaque = null,

    fn serverFor(self: *FixtureTransport, endpoint: routes.Endpoint) ?*harness.FakeDnsServer {
        if (routeEndpoint(self.cluster.r10.endpoint).eql(endpoint)) return &self.cluster.r10;
        if (routeEndpoint(self.cluster.r20.endpoint).eql(endpoint)) return &self.cluster.r20;
        if (routeEndpoint(self.cluster.r30.endpoint).eql(endpoint)) return &self.cluster.r30;
        if (routeEndpoint(self.cluster.public.endpoint).eql(endpoint)) return &self.cluster.public;
        if (self.backup_server) |backup| {
            if (routeEndpoint(backup.endpoint).eql(endpoint)) return backup;
        }
        return null;
    }

    fn sendNormal(self: *FixtureTransport, req: *const server.ExchangeRequest) !usize {
        const target = self.serverFor(req.endpoint) orelse return error.UnknownDestination;
        var meta = harness.SendMeta{
            .view = req.view_id,
            .now_ms = req.now_ms,
            .source_port = req.source_port,
            .udp_budget = 512,
            .tls = .{
                .trusted = self.tls_mode == .normal,
                .verify_hostname = true,
                .server_name = req.tls_server_name,
            },
        };
        if (self.tls_mode == .hostname_failure) meta.tls.server_name = "wrong.fixture";
        if (req.transport == .udp) return target.sendUdp(req.query, meta, req.response_buf);

        var frame: [types.max_message + 2]u8 = undefined;
        if (req.query.len > types.max_message) return error.MessageTooLarge;
        frame[0] = @truncate(req.query.len >> 8);
        frame[1] = @truncate(req.query.len);
        @memcpy(frame[2 .. 2 + req.query.len], req.query);
        var stream_out: [types.max_message + 2]u8 = undefined;
        const stream_len = if (req.transport == .tcp)
            try target.sendTcp(frame[0 .. 2 + req.query.len], meta, &stream_out)
        else
            try target.sendTls(frame[0 .. 2 + req.query.len], meta, meta.tls, &stream_out);
        if (stream_len < 2 or stream_len - 2 > req.response_buf.len) return error.MalformedResponse;
        @memcpy(req.response_buf[0 .. stream_len - 2], stream_out[2..stream_len]);
        return stream_len - 2;
    }

    fn applyFault(self: *FixtureTransport, req: *const server.ExchangeRequest, len: *usize, meta: *server.ResponseMeta) !void {
        if (self.fault == .none or self.fault_count == 0) return;
        self.fault_count -= 1;
        switch (self.fault) {
            .none => {},
            .wrong_id => {
                if (len.* > 0) req.response_buf[0] ^= 0x01;
            },
            .wrong_question => if (len.* > 14) {
                req.response_buf[13] = if (req.response_buf[13] == 'z') 'y' else 'z';
            },
            .wrong_address => {
                meta.peer_address = switch (req.endpoint.address) {
                    .v4 => .{ .v4 = .{ 192, 0, 2, 1 } },
                    .v6 => .{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
                };
            },
            .wrong_port => meta.peer_port = req.endpoint.port +| 1,
            .wrong_family => {
                meta.peer_address = switch (req.endpoint.address) {
                    .v4 => .{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
                    .v6 => .{ .v4 = .{ 192, 0, 2, 1 } },
                };
            },
            .malformed => len.* = @min(len.*, 8),
            .truncated_udp => {
                if (req.transport == .udp) len.* = try harness.buildTruncatedResponse(req.query, req.response_buf);
            },
        }
    }

    fn exchange(ptr: ?*anyopaque, req: *const server.ExchangeRequest) server.ExchangeResult {
        const self: *FixtureTransport = @ptrCast(@alignCast(ptr.?));
        if (self.reentry and req.endpoint.address.eql(ip("192.168.20.1"))) {
            const target = self.serverFor(req.endpoint) orelse return .{ .failure = .@"unreachable" };
            var discarded: [512]u8 = undefined;
            target.injectNext(.loop);
            _ = target.sendUdp(req.query, .{ .view = req.view_id, .now_ms = req.now_ms, .source_port = req.source_port }, &discarded) catch {};
            const loop_input = server.QueryInput{
                .listener_id = req.listener_id,
                .source = req.endpoint.address,
                .source_port = 5353,
                .transport = .udp,
                .wire = req.query,
                .client_tag = 0xeeee,
            };
            if (self.service) |service| _ = service.submit(loop_input);
            return .{ .failure = .loop_detected };
        }

        if (self.force_timeout and (self.timeout_endpoint == null or self.timeout_endpoint.?.eql(req.endpoint))) {
            _ = self.sendNormal(req) catch {};
            return .{ .failure = .timeout };
        }

        var response_len: usize = 0;
        var meta = server.ResponseMeta{
            .peer_address = req.endpoint.address,
            .peer_port = req.endpoint.port,
            .transport = req.transport,
            .tls_authenticated = req.transport == .tls and self.tls_mode == .normal,
            .tls_server_name = req.tls_server_name,
        };
        if (self.custom_fn) |custom| {
            // Record the physical send through the independent fake server,
            // then let the deterministic fixture replace its response bytes.
            _ = self.sendNormal(req) catch |err| {
                return .{ .failure = mapHarnessError(err) };
            };
            response_len = custom(self.custom_ctx, req, req.response_buf) catch {
                return .{ .failure = .malformed_response };
            };
        } else {
            response_len = self.sendNormal(req) catch |err| {
                return .{ .failure = mapHarnessError(err) };
            };
        }
        self.applyFault(req, &response_len, &meta) catch {
            return .{ .failure = .malformed_response };
        };
        if (self.hold_next) {
            self.hold_next = false;
            self.pending.active = true;
            self.pending.token = req.attempt_id;
            self.pending.endpoint = req.endpoint;
            self.pending.meta = meta;
            self.pending.len = @min(response_len, self.pending.bytes.len);
            if (self.pending.len > 0) @memcpy(self.pending.bytes[0..self.pending.len], req.response_buf[0..self.pending.len]);
            return .{ .pending = .{ .token = req.attempt_id } };
        }
        return .{ .response = .{ .len = response_len, .meta = meta } };
    }
};

fn mapHarnessError(err: anyerror) server.TransportFailure {
    return switch (err) {
        error.Timeout => .timeout,
        error.WrongSource => .wrong_peer,
        error.ForwardingLoop => .loop_detected,
        error.TlsTrustFailed => .tls_trust_failed,
        error.TlsHostnameMismatch => .tls_hostname_mismatch,
        error.MalformedResponse => .malformed_response,
        else => .@"unreachable",
    };
}

const ConfigHook = *const fn (*server.Config) anyerror!void;

const TestEnv = struct {
    allocator: Allocator,
    clock: harness.FakeClock,
    cluster: harness.FakeDnsCluster,
    transport: FixtureTransport,
    random_state: u64,
    driver: *server.InProcessDriver,
    config: server.Config,

    fn create(allocator: Allocator, rules: []const policy.RuleSpec) !*TestEnv {
        return createWith(allocator, rules, null);
    }

    fn createWith(allocator: Allocator, rules: []const policy.RuleSpec, configure: ?ConfigHook) !*TestEnv {
        const self = try allocator.create(TestEnv);
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .clock = harness.FakeClock.init(1_000, 1_700_000_000_000),
            .cluster = try harness.FakeDnsCluster.init(allocator, 256),
            .transport = undefined,
            .random_state = 0x1234_5678_9abc_def0,
            .driver = undefined,
            .config = undefined,
        };
        errdefer self.cluster.deinit();
        self.transport = .{ .cluster = &self.cluster };
        self.config = try fixtureConfig(&self.cluster);
        if (configure) |hook| try hook(&self.config);
        const options = server.ServiceOptions{
            .clock = .{ .ptr = &self.clock, .now_fn = clockNow },
            .transport = .{ .ptr = &self.transport, .exchange_fn = FixtureTransport.exchange },
            .random = .{ .ptr = &self.random_state, .fill_fn = randomFill },
        };
        self.driver = try server.InProcessDriver.create(allocator, self.config, rules, options, 256);
        self.transport.service = &self.driver.service;
        return self;
    }

    fn destroy(self: *TestEnv) void {
        self.driver.destroy();
        self.cluster.deinit();
        self.allocator.destroy(self);
    }

    fn submit(self: *TestEnv, view: types.ViewId, id: u16, qtype: types.QType, qname: []const u8) !server.SubmitStatus {
        return self.submitWith(qname, qtype, .{
            .listener_id = viewListener(view),
            .source = viewSource(view),
            .source_port = 53_000 + @as(u16, @intCast(id % 1000)),
            .transport = .udp,
            .client_tag = id,
        }, id);
    }

    fn submitWith(self: *TestEnv, qname: []const u8, qtype: types.QType, input: server.QueryInput, id: u16) !server.SubmitStatus {
        var query: [types.max_wire_name + 64]u8 = undefined;
        const query_len = try harness.buildQuery(&query, id, qtype, qname);
        var request = input;
        request.wire = query[0..query_len];
        return self.driver.submit(request);
    }

    fn pop(self: *TestEnv) !server.OwnedReply {
        return self.driver.popReply() orelse error.ExpectedReply;
    }

    fn drain(self: *TestEnv) void {
        while (self.driver.popReply()) |reply_value| {
            var reply = reply_value;
            reply.deinit();
        }
    }

    fn clearPackets(self: *TestEnv) void {
        self.cluster.clearPackets();
        self.drain();
    }

    fn deliverPending(self: *TestEnv) !void {
        if (!self.transport.pending.active) return error.NoPendingResponse;
        const pending = &self.transport.pending;
        const accepted = self.driver.deliverUpstream(pending.token, pending.meta, pending.bytes[0..pending.len]);
        self.transport.pending.active = false;
        if (!accepted) return error.StaleResponseRejected;
        try testing.expect(accepted);
    }

    fn deliverLatePending(self: *TestEnv) !void {
        if (!self.transport.pending.active) return error.NoPendingResponse;
        const pending = &self.transport.pending;
        const accepted = self.driver.deliverUpstream(pending.token, pending.meta, pending.bytes[0..pending.len]);
        self.transport.pending.active = false;
        try testing.expect(!accepted);
    }
};

fn responseTransport(transport: cache.Transport) types.Transport {
    return switch (transport) {
        .udp => .udp,
        .tcp => .tcp,
    };
}

fn responseRcode(reply: *const server.OwnedReply) !types.ResponseCode {
    return harness.responseCode(responseTransport(reply.meta.transport), reply.bytes);
}

fn responseId(reply: *const server.OwnedReply) u16 {
    const offset: usize = if (reply.meta.transport == .udp) 0 else 2;
    return (@as(u16, reply.bytes[offset]) << 8) | reply.bytes[offset + 1];
}

fn responseFlags(reply: *const server.OwnedReply) u16 {
    const offset: usize = if (reply.meta.transport == .udp) 0 else 2;
    return (@as(u16, reply.bytes[offset + 2]) << 8) | reply.bytes[offset + 3];
}

fn responseQuestionEqual(reply: *const server.OwnedReply, query: []const u8) !bool {
    var name_buf: [types.max_wire_name]u8 = undefined;
    const query_view = try harness.parseQuery(query, &name_buf);
    const offset: usize = if (reply.meta.transport == .udp) 0 else 2;
    if (reply.bytes.len < offset + query_view.question_end) return false;
    return std.mem.eql(u8, reply.bytes[offset + 12 .. offset + query_view.question_end], query[12..query_view.question_end]);
}

fn destinationFor(cluster: *const harness.FakeDnsCluster, id: types.EndpointId) routes.Endpoint {
    return switch (id) {
        harness.server_r10 => routeEndpoint(cluster.r10.endpoint),
        harness.server_r20 => routeEndpoint(cluster.r20.endpoint),
        harness.server_r30 => routeEndpoint(cluster.r30.endpoint),
        harness.server_public => routeEndpoint(cluster.public.endpoint),
        else => unreachable,
    };
}

fn expectVector(vector: harness.RouteVector, index: usize) !void {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var query: [types.max_wire_name + 64]u8 = undefined;
    const query_len = try harness.buildQuery(&query, @intCast(0x2000 + index), vector.qtype, vector.qname);
    const status = try env.submitWith(vector.qname, vector.qtype, .{
        .listener_id = viewListener(vector.view),
        .source = viewSource(vector.view),
        .source_port = 53_000 + @as(u16, @intCast(index)),
        .transport = .udp,
        .client_tag = 0x2000 + index,
    }, @intCast(0x2000 + index));
    try testing.expectEqual(server.SubmitStatus.replied, status);
    var reply = try env.pop();
    defer reply.deinit();
    try testing.expectEqual(vector.expected_result, try responseRcode(&reply));
    try testing.expectEqual(@as(u16, @intCast(0x2000 + index)), responseId(&reply));
    try testing.expect(try responseQuestionEqual(&reply, query[0..query_len]));
    if (vector.expected_destination == types.endpoint_none) {
        try testing.expectEqual(@as(usize, 0), env.cluster.totalPackets());
        try testing.expect(reply.meta.explanation.endpoint == null);
        if (vector.expected_result == .refused) {
            try testing.expectEqual(types.Outcome.denied, reply.meta.outcome);
        } else if (vector.expected_result == .nxdomain) {
            try testing.expectEqual(types.Outcome.local, reply.meta.outcome);
        }
    } else {
        try testing.expectEqual(@as(usize, 1), env.cluster.totalPackets());
        const expected_endpoint = destinationFor(&env.cluster, vector.expected_destination);
        try testing.expect(reply.meta.explanation.endpoint != null);
        try testing.expect(reply.meta.explanation.endpoint.?.eql(expected_endpoint));
        try testing.expectEqual(types.Outcome.forwarded, reply.meta.outcome);
        const server_log = env.cluster.server(vector.expected_destination) orelse return error.MissingDestination;
        try testing.expectEqual(@as(usize, 1), server_log.packetCount());
        try testing.expectEqual(vector.view, server_log.packetAt(0).?.view);
        if (vector.expected_destination == harness.server_public) {
            try testing.expectEqual(types.Transport.tls, server_log.packetAt(0).?.transport);
        }
    }
    try harness.assertNoProtectedPublicPackets(&env.cluster);
}

const expected_vector_ids = [_][]const u8{
    "V01", "V02", "V03", "V04", "V05", "V06", "V07", "V08", "V09", "V10",
    "V11", "V12", "V13", "V14", "V15", "V16", "V17", "V18", "V19", "V20",
};

test "V01-V20 Section 3 query pipeline vectors" {
    try testing.expectEqual(expected_vector_ids.len, harness.routing_vectors.len);
    for (harness.routing_vectors, 0..) |vector, index| {
        try testing.expectEqualStrings(expected_vector_ids[index], vector.id);
        try expectVector(vector, index);
    }
}

// Independent fixture encoders. They intentionally do not use wire.zig to
// construct expected response semantics.
fn put16(out: []u8, pos: usize, value: u16) void {
    out[pos] = @truncate(value >> 8);
    out[pos + 1] = @truncate(value);
}

fn put32(out: []u8, pos: usize, value: u32) void {
    out[pos] = @truncate(value >> 24);
    out[pos + 1] = @truncate(value >> 16);
    out[pos + 2] = @truncate(value >> 8);
    out[pos + 3] = @truncate(value);
}

fn get16(bytes: []const u8, pos: usize) u16 {
    return (@as(u16, bytes[pos]) << 8) | bytes[pos + 1];
}

fn get32(bytes: []const u8, pos: usize) u32 {
    return (@as(u32, bytes[pos]) << 24) |
        (@as(u32, bytes[pos + 1]) << 16) |
        (@as(u32, bytes[pos + 2]) << 8) |
        @as(u32, bytes[pos + 3]);
}

fn v6Ptr(out: []u8, bytes: [16]u8) ![]const u8 {
    const hex = "0123456789abcdef";
    var pos: usize = 0;
    var index: usize = 16;
    while (index > 0) : (index -= 1) {
        const byte = bytes[index - 1];
        out[pos] = hex[byte & 0x0f];
        out[pos + 1] = '.';
        out[pos + 2] = hex[byte >> 4];
        out[pos + 3] = '.';
        pos += 4;
    }
    const suffix = "ip6.arpa.";
    @memcpy(out[pos .. pos + suffix.len], suffix);
    return out[0 .. pos + suffix.len];
}

fn startResponse(query_message: []const u8, out: []u8, rcode: types.ResponseCode, answers: u16, authorities: u16) !struct { view: harness.QueryView, pos: usize } {
    var name_buf: [types.max_wire_name]u8 = undefined;
    const query = try harness.parseQuery(query_message, &name_buf);
    if (out.len < query.question_end) return error.BufferTooSmall;
    put16(out, 0, query.id);
    put16(out, 2, 0x8000 | 0x0080 | (query.flags & 0x0100) | rcode.toU4());
    put16(out, 4, 1);
    put16(out, 6, answers);
    put16(out, 8, authorities);
    put16(out, 10, 0);
    @memcpy(out[12..query.question_end], query_message[12..query.question_end]);
    return .{ .view = query, .pos = query.question_end };
}

fn writeRecordHeader(out: []u8, pos: usize, rtype: u16, class: u16, ttl: u32, rdlen: usize) !void {
    if (pos + 12 + rdlen > out.len) return error.BufferTooSmall;
    put16(out, pos, 0xc00c);
    put16(out, pos + 2, rtype);
    put16(out, pos + 4, class);
    put32(out, pos + 6, ttl);
    put16(out, pos + 10, @intCast(rdlen));
}

fn buildNegativeWithSoa(query: []const u8, out: []u8, rcode: types.ResponseCode) !usize {
    var started = try startResponse(query, out, rcode, 0, 1);
    const rdata_len: usize = 22;
    try writeRecordHeader(out, started.pos, 6, started.view.qclass, 120, rdata_len);
    const rdata_start = started.pos + 12;
    out[rdata_start] = 0;
    out[rdata_start + 1] = 0;
    put32(out, rdata_start + 2, 1);
    put32(out, rdata_start + 6, 3600);
    put32(out, rdata_start + 10, 600);
    put32(out, rdata_start + 14, 86400);
    put32(out, rdata_start + 18, 60);
    started.pos += 12 + rdata_len;
    return started.pos;
}

fn buildPtrResponse(query: []const u8, out: []u8, target: []const u8) !usize {
    var started = try startResponse(query, out, .noerror, 1, 0);
    var rdata: [types.max_wire_name]u8 = undefined;
    const rdata_len = try harness.encodeName(target, &rdata);
    try writeRecordHeader(out, started.pos, 12, started.view.qclass, 60, rdata_len);
    @memcpy(out[started.pos + 12 .. started.pos + 12 + rdata_len], rdata[0..rdata_len]);
    started.pos += 12 + rdata_len;
    return started.pos;
}

fn buildCnameResponse(query: []const u8, out: []u8, target: []const u8, include_a: bool, address: [4]u8) !usize {
    var started = try startResponse(query, out, .noerror, if (include_a) 2 else 1, 0);
    var target_wire: [types.max_wire_name]u8 = undefined;
    const target_len = try harness.encodeName(target, &target_wire);
    try writeRecordHeader(out, started.pos, 5, started.view.qclass, 60, target_len);
    @memcpy(out[started.pos + 12 .. started.pos + 12 + target_len], target_wire[0..target_len]);
    started.pos += 12 + target_len;
    if (include_a) {
        // The second owner is the canonical alias target, not the original
        // question, so the fixture really contains a CNAME chain.
        const owner_len = try harness.encodeName(target, out[started.pos..]);
        const next = started.pos + owner_len;
        // The owner is already encoded above; write only the remaining RR
        // header fields instead of adding a second compression pointer.
        put16(out, next, 1);
        put16(out, next + 2, started.view.qclass);
        put32(out, next + 4, 60);
        put16(out, next + 8, 4);
        @memcpy(out[next + 10 .. next + 14], &address);
        started.pos = next + 14;
    }
    return started.pos;
}

const CustomCname = struct {
    target: []const u8,
    include_a: bool = false,
    address: [4]u8 = .{ 203, 0, 113, 99 },
};

fn buildEcsQuery(out: []u8, id: u16, qtype: types.QType, qname: []const u8, claimed_address: [4]u8) !usize {
    const base_len = try harness.buildQuery(out, id, qtype, qname);
    if (base_len + 23 > out.len) return error.BufferTooSmall;
    put16(out, 10, 1); // one OPT additional record
    var pos = base_len;
    out[pos] = 0; // root owner
    put16(out, pos + 1, 41); // OPT
    put16(out, pos + 3, 1232);
    put32(out, pos + 5, 0);
    put16(out, pos + 9, 12); // one ECS option TLV
    put16(out, pos + 11, 8); // ECS option code
    put16(out, pos + 13, 8); // option length
    put16(out, pos + 15, 1); // IPv4 family
    out[pos + 17] = 24; // source prefix length
    out[pos + 18] = 0; // scope prefix length
    @memcpy(out[pos + 19 .. pos + 23], &claimed_address);
    pos += 23;
    return pos;
}

fn customNxdomain(_: ?*anyopaque, req: *const server.ExchangeRequest, out: []u8) !usize {
    return buildNegativeWithSoa(req.query, out, .nxdomain);
}

fn customNodata(_: ?*anyopaque, req: *const server.ExchangeRequest, out: []u8) !usize {
    return buildNegativeWithSoa(req.query, out, .noerror);
}

fn customPtr(ctx: ?*anyopaque, req: *const server.ExchangeRequest, out: []u8) !usize {
    const target: *const CustomCname = @ptrCast(@alignCast(ctx.?));
    return buildPtrResponse(req.query, out, target.target);
}

fn customCname(ctx: ?*anyopaque, req: *const server.ExchangeRequest, out: []u8) !usize {
    const cname: *const CustomCname = @ptrCast(@alignCast(ctx.?));
    const len = try buildCnameResponse(req.query, out, cname.target, cname.include_a, cname.address);
    return len;
}

fn customCnameWithSoa(ctx: ?*anyopaque, req: *const server.ExchangeRequest, out: []u8) !usize {
    const cname: *const CustomCname = @ptrCast(@alignCast(ctx.?));
    if (cname.include_a) return customCname(ctx, req, out);
    var started = try startResponse(req.query, out, .noerror, 1, 1);
    var target_wire: [types.max_wire_name]u8 = undefined;
    const target_len = try harness.encodeName(cname.target, &target_wire);
    try writeRecordHeader(out, started.pos, 5, started.view.qclass, 60, target_len);
    @memcpy(out[started.pos + 12 .. started.pos + 12 + target_len], target_wire[0..target_len]);
    started.pos += 12 + target_len;
    try writeRecordHeader(out, started.pos, 6, started.view.qclass, 120, 22);
    const rdata_start = started.pos + 12;
    @memset(out[rdata_start .. rdata_start + 22], 0);
    put32(out, rdata_start + 2, 1);
    put32(out, rdata_start + 6, 3600);
    put32(out, rdata_start + 10, 600);
    put32(out, rdata_start + 14, 86400);
    put32(out, rdata_start + 18, 60);
    return started.pos + 34;
}

fn expectSingle(env: *TestEnv, view: types.ViewId, qtype: types.QType, qname: []const u8, rcode: types.ResponseCode) !server.OwnedReply {
    const id: u16 = 0x4000 + @as(u16, @intCast(env.cluster.totalPackets() + 1));
    try testing.expectEqual(server.SubmitStatus.replied, try env.submit(view, id, qtype, qname));
    var reply = try env.pop();
    errdefer reply.deinit();
    try testing.expectEqual(rcode, try responseRcode(&reply));
    return reply;
}

fn expectNoReply(env: *TestEnv) !void {
    try testing.expectEqual(@as(usize, 0), env.driver.pendingReplies());
}

fn flushCache(env: *TestEnv, op_id: u64) !void {
    const result = try env.driver.applyPolicyOperation(.{ .op_id = op_id, .op = .flush }, env.clock.nowBoottime());
    try testing.expectEqual(policy.OpStatus.applied, result.status);
}

fn authorityTtl(reply: *const server.OwnedReply, query: []const u8) !struct { ttl: u32, minimum: u32 } {
    var name_buf: [types.max_wire_name]u8 = undefined;
    const view = try harness.parseQuery(query, &name_buf);
    const offset: usize = if (reply.meta.transport == .udp) 0 else 2;
    const pos = offset + view.question_end;
    if (reply.bytes.len < pos + 34) return error.MissingSoa;
    return .{
        .ttl = get32(reply.bytes, pos + 6),
        .minimum = get32(reply.bytes, pos + 12 + 18),
    };
}

test "N01 router contract resolves forward reverse IPv6 and reverse-only leases" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    const names = [_]struct { view: types.ViewId, qtype: types.QType, name: []const u8, endpoint: types.EndpointId }{
        .{ .view = harness.view_home, .qtype = .a, .name = "printer.home.home.arpa.", .endpoint = harness.server_r10 },
        .{ .view = harness.view_home, .qtype = .aaaa, .name = "printer.home.home.arpa.", .endpoint = harness.server_r10 },
        .{ .view = harness.view_iot, .qtype = .a, .name = "tv.iot.home.arpa.", .endpoint = harness.server_r20 },
        .{ .view = harness.view_iot, .qtype = .aaaa, .name = "tv.iot.home.arpa.", .endpoint = harness.server_r20 },
        .{ .view = harness.view_guest, .qtype = .a, .name = "phone.guest.home.arpa.", .endpoint = harness.server_r30 },
        .{ .view = harness.view_guest, .qtype = .aaaa, .name = "phone.guest.home.arpa.", .endpoint = harness.server_r30 },
        .{ .view = harness.view_iot, .qtype = .ptr, .name = "42.20.168.192.in-addr.arpa.", .endpoint = harness.server_r20 },
        .{ .view = harness.view_iot, .qtype = .ptr, .name = "a.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.d.f.ip6.arpa.", .endpoint = harness.server_r20 },
        .{ .view = harness.view_guest, .qtype = .ptr, .name = "50.30.168.192.in-addr.arpa.", .endpoint = harness.server_r30 },
    };
    for (names) |item| {
        var reply = try expectSingle(env, item.view, item.qtype, item.name, .noerror);
        defer reply.deinit();
        try testing.expect(reply.meta.explanation.endpoint.?.eql(destinationFor(&env.cluster, item.endpoint)));
    }

    // Home IPv6 PTR is supplied by a deterministic lease fixture, rather
    // than inventing a hostname from an absent router PTR.
    var ptr_context = CustomCname{ .target = "tv.home.home.arpa." };
    env.transport.custom_fn = customPtr;
    env.transport.custom_ctx = &ptr_context;
    var home_ptr_name_buf: [128]u8 = undefined;
    const home_ptr_name = try v6Ptr(&home_ptr_name_buf, .{ 0xfd, 0x42, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50 });
    var home_ptr = try expectSingle(env, harness.view_home, .ptr, home_ptr_name, .noerror);
    defer home_ptr.deinit();
    env.transport.custom_fn = null;
    env.transport.custom_ctx = null;

    var next_config = env.config;
    try next_config.routes.addNativeRoute("home", "R10", prefix("192.168.77.0/24"), null, true);
    try env.driver.swapConfig(next_config, env.clock.nowBoottime());
    env.config = next_config;
    env.transport.custom_fn = customPtr;
    env.transport.custom_ctx = &ptr_context;
    var reverse_only = try expectSingle(env, harness.view_home, .ptr, "1.77.168.192.in-addr.arpa.", .noerror);
    defer reverse_only.deinit();
    env.transport.custom_fn = null;
    env.transport.custom_ctx = null;
    var public_forward = try expectSingle(env, harness.view_home, .a, "host.77.example.com.", .noerror);
    defer public_forward.deinit();
    try testing.expect(public_forward.meta.explanation.endpoint.?.eql(routeEndpoint(env.cluster.public.endpoint)));
}

test "N01 missing PTR uses asynchronous rate-limited backoff without inventing identity" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var config = env.config;
    config.enrichment_enabled = true;
    try env.driver.swapConfig(config, env.clock.nowBoottime());
    env.config = config;
    try env.driver.observeLease(.{
        .view_id = harness.view_home,
        .listener_id = 1,
        .source = ip("192.168.10.77"),
        .lease_epoch = 7,
        .valid_until_ms = env.clock.nowBoottime() + 100_000,
        .observed_at_ms = env.clock.nowBoottime(),
    });
    try testing.expectEqual(@as(usize, 0), env.cluster.totalPackets());

    env.driver.tick();
    try testing.expectEqual(@as(usize, 1), env.cluster.r10.packetCount());
    var counters = env.driver.enrichmentCounters();
    try testing.expectEqual(@as(u64, 1), counters.attempts);
    try testing.expectEqual(@as(u64, 1), counters.negative);

    env.clock.advanceBoottime(100);
    env.driver.tick();
    try testing.expectEqual(@as(usize, 1), env.cluster.r10.packetCount());
    env.clock.advanceBoottime(1_900);
    env.driver.tick();
    try testing.expectEqual(@as(usize, 2), env.cluster.r10.packetCount());
    counters = env.driver.enrichmentCounters();
    try testing.expectEqual(@as(u64, 2), counters.attempts);

    var reply = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer reply.deinit();
    try testing.expect(reply.meta.explanation.identity_mode != .direct_registered);
    switch (reply.meta.explanation.host_key) {
        .registered => return error.UnexpectedRegisteredIdentity,
        .provisional => {},
    }
}

test "N02 protected names never leak during pause empty lists and router failure" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var config = env.config;
    try config.routes.addProtectedPrefix(prefix("8.8.4.0/24"));
    try env.driver.swapConfig(config, env.clock.nowBoottime());
    env.config = config;

    const protected = [_]struct { view: types.ViewId, qtype: types.QType, name: []const u8 }{
        .{ .view = harness.view_home, .qtype = .ptr, .name = "42.20.168.192.in-addr.arpa." },
        .{ .view = harness.view_iot, .qtype = .ptr, .name = "42.10.168.192.in-addr.arpa." },
        .{ .view = harness.view_home, .qtype = .a, .name = "unknown.home.arpa." },
        .{ .view = harness.view_home, .qtype = .a, .name = "notiot.home.arpa." },
        .{ .view = harness.view_home, .qtype = .a, .name = "tv.local." },
        .{ .view = harness.view_iot, .qtype = .a, .name = "printer." },
        .{ .view = harness.view_home, .qtype = .ptr, .name = "1.0.0.127.in-addr.arpa." },
        .{ .view = harness.view_home, .qtype = .ptr, .name = "1.0.0.0.in-addr.arpa." },
        .{ .view = harness.view_home, .qtype = .ptr, .name = "a.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.d.f.ip6.arpa." },
        .{ .view = harness.view_home, .qtype = .ptr, .name = "1.4.8.8.in-addr.arpa." },
    };
    for (protected) |query| {
        _ = try env.submit(query.view, 0x5000, query.qtype, query.name);
        env.drain();
    }
    try harness.assertNoProtectedPublicPackets(&env.cluster);
    try testing.expectEqual(@as(usize, 0), env.cluster.public.packetCount());

    var pause = policy.Operation{ .op_id = 0x5001, .expected_revision = 0, .op = .{ .pause = .{ .scope = .{ .kind = .global, .id = 0 }, .duration_ms = 120_000 } } };
    const first = try env.driver.applyPolicyOperation(pause, env.clock.nowBoottime());
    try testing.expectEqual(policy.OpStatus.needs_confirmation, first.status);
    pause.confirm_token = first.confirmation.?.token;
    const committed = try env.driver.applyPolicyOperation(pause, env.clock.nowBoottime());
    try testing.expectEqual(policy.OpStatus.applied, committed.status);
    for (protected) |query| {
        _ = try env.submit(query.view, 0x5002, query.qtype, query.name);
        env.drain();
    }
    try harness.assertNoProtectedPublicPackets(&env.cluster);
    try testing.expectEqual(@as(usize, 0), env.cluster.public.packetCount());

    env.transport.force_timeout = true;
    env.transport.timeout_endpoint = routeEndpoint(env.cluster.r20.endpoint);
    var failed = try expectSingle(env, harness.view_home, .a, "tv.iot.home.arpa.", .servfail);
    defer failed.deinit();
    env.transport.force_timeout = false;
    env.transport.timeout_endpoint = null;
    var public_ok = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer public_ok.deinit();
    try harness.assertNoProtectedPublicPackets(&env.cluster);
}

test "N02 home.arpa DNSSEC synthesis never sets AD or forwards privately" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var query: [types.max_wire_name + 64]u8 = undefined;
    const base_len = try harness.buildQuery(&query, 0x5101, .a, "unknown.home.arpa.");
    // AD/CD are client request bits, not evidence that dnsd validated a
    // home.arpa delegation (RFC 8375). Add an EDNS DO record as well.
    query[3] |= 0x30;
    const opt_pos = base_len;
    put16(&query, 10, 1);
    query[opt_pos] = 0;
    put16(&query, opt_pos + 1, 41);
    put16(&query, opt_pos + 3, 1232);
    put32(&query, opt_pos + 5, 0);
    put16(&query, opt_pos + 7, 0x8000); // DO bit in OPT TTL flags
    put16(&query, opt_pos + 9, 0);
    const query_len = opt_pos + 11;
    try testing.expectEqual(server.SubmitStatus.replied, env.driver.submit(.{
        .listener_id = 1,
        .source = viewSource(harness.view_home),
        .source_port = 53001,
        .transport = .udp,
        .wire = query[0..query_len],
    }));
    var reply = try env.pop();
    defer reply.deinit();
    try testing.expectEqual(types.ResponseCode.nxdomain, try responseRcode(&reply));
    try testing.expectEqual(@as(u16, 0), responseFlags(&reply) & 0x0020);
    try testing.expectEqual(@as(usize, 0), env.cluster.public.packetCount());
}

test "N03 self-targets are rejected and forwarding loops terminate with recovery" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var bad = env.config;
    try bad.routes.addDestination("self", .{ .address = ip("127.0.0.1"), .port = 5353 }, false);
    try testing.expectError(error.SelfTarget, bad.routes.compile(1));
    var wildcard = env.config;
    try wildcard.routes.addListener(2, ip("0.0.0.0"), 5353);
    try wildcard.routes.addDestination("wildcard-self", .{ .address = ip("127.0.0.1"), .port = 5353 }, false);
    try testing.expectError(error.SelfTarget, wildcard.routes.compile(1));

    env.transport.reentry = true;
    const status = try env.submit(harness.view_iot, 0x6001, .a, "loop.iot.home.arpa.");
    try testing.expectEqual(server.SubmitStatus.replied, status);
    var saw_original = false;
    var saw_loop = false;
    while (env.driver.popReply()) |value| {
        var reply = value;
        defer reply.deinit();
        try testing.expectEqual(types.ResponseCode.servfail, try responseRcode(&reply));
        if (reply.meta.client_tag == 0x6001) saw_original = true;
        if (reply.meta.client_tag == 0xeeee) saw_loop = true;
    }
    try testing.expect(saw_original and saw_loop);
    try testing.expectEqual(@as(usize, 1), env.cluster.r20.packetCount());
    try testing.expect(env.driver.healthSnapshot(env.clock.nowBoottime()).loop_events >= 1);

    env.transport.reentry = false;
    var recovered = try expectSingle(env, harness.view_iot, .a, "tv.iot.home.arpa.", .noerror);
    defer recovered.deinit();
    try testing.expectEqual(types.Outcome.forwarded, recovered.meta.outcome);
}

test "N03 canonical names distinguish a router's unrelated miss from reentry" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    const router = server.QueryInput{ .listener_id = 1, .source = fromTypesIp(env.cluster.r20.endpoint.address), .source_port = 5353 };
    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_iot, 1, .a, "av.iot.home.arpa."));

    try testing.expectEqual(server.SubmitStatus.replied, try env.submitWith("Tv.IoT.Home.Arpa.", .a, router, 2));
    var unrelated = try env.pop();
    defer unrelated.deinit();
    try testing.expectEqual(@as(u16, 2), responseId(&unrelated));
    try testing.expectEqual(types.ResponseCode.noerror, try responseRcode(&unrelated));
    try testing.expectEqual(types.Outcome.forwarded, unrelated.meta.outcome);

    try testing.expectEqual(server.SubmitStatus.replied, try env.submitWith("aV.IoT.Home.Arpa.", .a, router, 3));
    var saw_original = false;
    var saw_loop = false;
    while (env.driver.popReply()) |value| {
        var reply = value;
        defer reply.deinit();
        try testing.expectEqual(types.ResponseCode.servfail, try responseRcode(&reply));
        if (responseId(&reply) == 1) saw_original = true;
        if (responseId(&reply) == 3) saw_loop = true;
    }
    try testing.expect(saw_original and saw_loop);
    try testing.expectEqual(@as(usize, 2), env.cluster.r20.packetCount());
    try env.deliverLatePending();
    try expectNoReply(env);
}

test "N04 negative answers failure budgets and authorized failover" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    env.transport.custom_fn = customNxdomain;
    var nx = try expectSingle(env, harness.view_iot, .a, "tv.iot.home.arpa.", .nxdomain);
    defer nx.deinit();
    var query_buf: [types.max_wire_name + 64]u8 = undefined;
    const query_len = try harness.buildQuery(&query_buf, 0x7001, .a, "tv.iot.home.arpa.");
    const negative = try authorityTtl(&nx, query_buf[0..query_len]);
    try testing.expectEqual(@as(u32, 120), negative.ttl);
    try testing.expectEqual(@as(u32, 60), negative.minimum);
    try flushCache(env, 0x7002);

    env.transport.custom_fn = customNodata;
    var nodata = try expectSingle(env, harness.view_iot, .aaaa, "tv.iot.home.arpa.", .noerror);
    defer nodata.deinit();
    try testing.expectEqual(types.Outcome.forwarded, nodata.meta.outcome);
    try flushCache(env, 0x7003);
    env.transport.custom_fn = null;

    env.cluster.r20.injectNext(.refused);
    var refused = try expectSingle(env, harness.view_iot, .a, "tv.iot.home.arpa.", .refused);
    defer refused.deinit();
    try testing.expectEqual(types.Outcome.failed, refused.meta.outcome);
    try flushCache(env, 0x7004);

    env.transport.force_timeout = true;
    env.transport.timeout_endpoint = routeEndpoint(env.cluster.r20.endpoint);
    const before_timeout = env.cluster.r20.packetCount();
    var failed = try expectSingle(env, harness.view_iot, .a, "tv.iot.home.arpa.", .servfail);
    defer failed.deinit();
    try testing.expectEqual(before_timeout + 2, env.cluster.r20.packetCount());
    env.transport.force_timeout = false;
    env.transport.timeout_endpoint = null;

    var config = env.config;
    try config.routes.addDestination("R20B", .{ .address = ip("192.168.20.2"), .port = 53 }, false);
    try config.routes.allowDestination("iot", "R20B");
    try config.routes.addNativeRouteWithFailover("iot", "R20", prefix("192.168.20.0/24"), domain("iot.home.arpa."), true, "R20B");
    try env.driver.swapConfig(config, env.clock.nowBoottime());
    env.config = config;
    var backup = try harness.FakeDnsServer.init(testing.allocator, .{
        .id = harness.server_r20,
        .view = harness.view_iot,
        .address = .{ .v4 = .{ 192, 168, 20, 2 } },
        .port = 53,
        .is_router = true,
    }, 32);
    defer backup.deinit();
    env.transport.backup_server = &backup;
    env.transport.force_timeout = true;
    env.transport.timeout_endpoint = routeEndpoint(env.cluster.r20.endpoint);
    var failover = try expectSingle(env, harness.view_iot, .a, "tv.iot.home.arpa.", .noerror);
    defer failover.deinit();
    try testing.expectEqual(@as(usize, 1), backup.packetCount());
    try testing.expectEqual(types.Outcome.forwarded, failover.meta.outcome);
    env.transport.force_timeout = false;
    env.transport.timeout_endpoint = null;

    var unauthorized = env.config;
    try unauthorized.routes.revokeDestination("iot", "R20B");
    try env.driver.swapConfig(unauthorized, env.clock.nowBoottime());
    env.config = unauthorized;
    env.transport.force_timeout = true;
    env.transport.timeout_endpoint = routeEndpoint(env.cluster.r20.endpoint);
    const backup_before = backup.packetCount();
    var denied_failover = try expectSingle(env, harness.view_iot, .a, "tv.iot.home.arpa.", .servfail);
    defer denied_failover.deinit();
    try testing.expectEqual(backup_before, backup.packetCount());
    env.transport.force_timeout = false;
    env.transport.timeout_endpoint = null;
    var public_ok = try expectSingle(env, harness.view_iot, .a, "www.example.com.", .noerror);
    defer public_ok.deinit();
}

fn applyGlobalDeny(env: *TestEnv, op_id: u64, name: []const u8) !void {
    const revision = env.driver.controlStatus(env.clock.nowBoottime(), null).revision;
    var operation = policy.Operation{
        .op_id = op_id,
        .expected_revision = revision,
        .op = .{ .deny = .{ .scope = .{ .kind = .global, .id = 0 }, .domain = name, .subtree = false } },
    };
    const first = try env.driver.applyPolicyOperation(operation, env.clock.nowBoottime());
    try testing.expectEqual(policy.OpStatus.needs_confirmation, first.status);
    operation.confirm_token = first.confirmation.?.token;
    const committed = try env.driver.applyPolicyOperation(operation, env.clock.nowBoottime());
    try testing.expectEqual(policy.OpStatus.applied, committed.status);
}

test "N05 route and visibility changes are transactional with warm and in-flight revoke" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var cold = try expectSingle(env, harness.view_home, .a, "tv.iot.home.arpa.", .noerror);
    defer cold.deinit();
    const sends_after_cold = env.cluster.r20.packetCount();
    var warm = try expectSingle(env, harness.view_home, .a, "tv.iot.home.arpa.", .noerror);
    defer warm.deinit();
    try testing.expectEqual(types.Outcome.cached, warm.meta.outcome);
    try testing.expectEqual(sends_after_cold, env.cluster.r20.packetCount());

    var revoked = env.config;
    try revoked.routes.revokeDestination("home", "R20");
    try env.driver.swapConfig(revoked, env.clock.nowBoottime());
    env.config = revoked;
    var denied = try expectSingle(env, harness.view_home, .a, "tv.iot.home.arpa.", .refused);
    defer denied.deinit();
    try testing.expectEqual(types.Outcome.denied, denied.meta.outcome);
    try testing.expectEqual(sends_after_cold, env.cluster.r20.packetCount());

    var restored = env.config;
    try restored.routes.allowDestination("home", "R20");
    try env.driver.swapConfig(restored, env.clock.nowBoottime());
    env.config = restored;
    var public_cold = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer public_cold.deinit();
    const public_sends = env.cluster.public.packetCount();
    var public_warm = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer public_warm.deinit();
    try testing.expectEqual(types.Outcome.cached, public_warm.meta.outcome);
    try testing.expectEqual(public_sends, env.cluster.public.packetCount());

    try applyGlobalDeny(env, 0x8001, "www.example.com.");
    var blocked = try expectSingle(env, harness.view_home, .a, "www.example.com.", .refused);
    defer blocked.deinit();
    try testing.expectEqual(types.Outcome.blocked, blocked.meta.outcome);

    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 0x8002, .a, "tv.iot.home.arpa."));
    try applyGlobalDeny(env, 0x8003, "tv.iot.home.arpa.");
    try env.deliverPending();
    var late = try env.pop();
    defer late.deinit();
    try testing.expectEqual(types.ResponseCode.refused, try responseRcode(&late));
    try testing.expectEqual(types.Outcome.blocked, late.meta.outcome);

    var ambiguous = env.config;
    try ambiguous.routes.addTrustedPrefix("home", prefix("192.168.20.0/24"), 1);
    try testing.expectError(error.AmbiguousTrustedPrefix, env.driver.swapConfig(ambiguous, env.clock.nowBoottime()));
    var still_works = try expectSingle(env, harness.view_home, .a, "other.example.org.", .noerror);
    defer still_works.deinit();

    var overlap = server.Config.init();
    try overlap.routes.addListener(1, ip("127.0.0.1"), 5353);
    try overlap.routes.addListener(2, ip("127.0.0.2"), 5353);
    try overlap.routes.addView("home");
    try overlap.routes.addView("iot");
    try overlap.setViewId("home", harness.view_home);
    try overlap.setViewId("iot", harness.view_iot);
    try overlap.routes.addTrustedPrefix("home", prefix("192.168.10.0/24"), 1);
    try overlap.routes.addTrustedPrefix("iot", prefix("192.168.10.0/24"), 2);
    try overlap.routes.setPublicUpstream("P", routeEndpoint(env.cluster.public.endpoint));
    try overlap.setPublicTlsName("dns.fixture");
    try env.driver.swapConfig(overlap, env.clock.nowBoottime());
    env.config = overlap;
    const no_listener = try env.submitWith("other.example.org.", .a, .{ .source = ip("192.168.10.50"), .source_port = 53000, .transport = .udp }, 0x8004);
    try testing.expectEqual(server.SubmitStatus.replied, no_listener);
    var no_view = try env.pop();
    defer no_view.deinit();
    try testing.expectEqual(types.ResponseCode.refused, try responseRcode(&no_view));
    try testing.expectEqual(types.Outcome.denied, no_view.meta.outcome);
    const one_listener = try env.submitWith("other.example.org.", .a, .{ .listener_id = 1, .source = ip("192.168.10.50"), .source_port = 53000, .transport = .udp }, 0x8005);
    try testing.expectEqual(server.SubmitStatus.replied, one_listener);
    var one = try env.pop();
    defer one.deinit();
    try testing.expectEqual(types.ResponseCode.noerror, try responseRcode(&one));
}

test "N05 canonical names preserve question case without sharing warm answers across grants" {
    const env = try TestEnv.create(testing.allocator, &.{.{
        .scope = .{ .kind = .vlan, .id = harness.view_iot },
        .source = .vlan,
        .domain = "IoT.Home.Arpa",
        .subtree = true,
        .action = .deny,
    }});
    defer env.destroy();
    var cold = try expectSingle(env, harness.view_home, .a, "tv.iot.home.arpa.", .noerror);
    defer cold.deinit();

    const mixed = "Tv.IoT.HOME.Arpa.";
    var query: [64]u8 = undefined;
    const len = try harness.buildQuery(&query, 0x8101, .a, mixed);
    try testing.expectEqual(server.SubmitStatus.replied, try env.submit(harness.view_home, 0x8101, .a, mixed));
    var hit = try env.pop();
    defer hit.deinit();
    try testing.expectEqual(types.Outcome.cached, hit.meta.outcome);
    try testing.expectEqual(@as(u16, 0x8101), responseId(&hit));
    try testing.expect(try responseQuestionEqual(&hit, query[0..len]));

    var blocked = try expectSingle(env, harness.view_iot, .a, mixed, .refused);
    defer blocked.deinit();
    try testing.expectEqual(types.Outcome.blocked, blocked.meta.outcome);
    var denied = try expectSingle(env, harness.view_guest, .a, mixed, .refused);
    defer denied.deinit();
    try testing.expectEqual(types.Outcome.denied, denied.meta.outcome);
    try testing.expectEqual(@as(usize, 1), env.cluster.totalPackets());
}

test "N06 direct and proxy identity ignores client subnet claims and isolates reassigned pauses" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    for ([_][]const u8{ "192.168.10.50", "192.168.10.51" }, 0..) |source, index| {
        _ = try env.submitWith("www.example.com.", .a, .{
            .listener_id = 1,
            .source = ip(source),
            .source_port = 53_000 + @as(u16, @intCast(index)),
            .transport = .udp,
            .client_tag = index + 1,
        }, @intCast(index + 1));
        env.drain();
    }
    var direct_snapshot = try env.driver.statsSnapshot(testing.allocator, env.clock.nowBoottime());
    defer direct_snapshot.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), direct_snapshot.hosts.len);

    const proxy_env = try TestEnv.create(testing.allocator, &.{});
    defer proxy_env.destroy();
    var proxy_config = proxy_env.config;
    try proxy_config.addProxySource(1, prefix("192.168.10.60/32"), null);
    try proxy_env.driver.swapConfig(proxy_config, proxy_env.clock.nowBoottime());
    proxy_env.config = proxy_config;
    for (0..2) |index| {
        var query: [types.max_wire_name + 96]u8 = undefined;
        const query_len = try buildEcsQuery(&query, @intCast(index + 1), .a, "www.example.com.", .{ 192, 168, 20, 50 });
        const status = proxy_env.driver.submit(.{
            .listener_id = 1,
            .source = ip("192.168.10.60"),
            .source_port = 53_000 + @as(u16, @intCast(index)),
            .transport = .udp,
            .client_tag = index + 10,
            .claimed_subnet = prefix("192.168.20.0/24"),
            .wire = query[0..query_len],
        });
        try testing.expectEqual(server.SubmitStatus.replied, status);
        var reply = try proxy_env.pop();
        defer reply.deinit();
        try testing.expectEqual(server.IdentityMode.proxy_aggregate, reply.meta.explanation.identity_mode);
        try testing.expectEqual(types.ResponseCode.noerror, try responseRcode(&reply));
    }
    var proxy_snapshot = try proxy_env.driver.statsSnapshot(testing.allocator, proxy_env.clock.nowBoottime());
    defer proxy_snapshot.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), proxy_snapshot.hosts.len);
    try testing.expectEqual(@as(u64, 2), proxy_snapshot.global.queries);

    const rules = [_]policy.RuleSpec{.{
        .scope = .{ .kind = .global, .id = 0 },
        .source = .global_manual,
        .action = .deny,
        .domain = "www.example.com.",
        .subtree = false,
    }};
    const paused_env = try TestEnv.create(testing.allocator, rules[0..]);
    defer paused_env.destroy();
    try paused_env.driver.observeLease(.{
        .view_id = harness.view_home,
        .listener_id = 1,
        .source = ip("192.168.10.50"),
        .lease_epoch = 1,
        .valid_until_ms = paused_env.clock.nowBoottime() + 100_000,
        .observed_at_ms = paused_env.clock.nowBoottime(),
        .device_id = 42,
    });
    const pause = try paused_env.driver.applyPolicyOperation(.{
        .op_id = 0x9001,
        .expected_revision = 0,
        .op = .{ .pause = .{ .scope = .{ .kind = .device, .id = 42 }, .duration_ms = 60_000 } },
    }, paused_env.clock.nowBoottime());
    try testing.expectEqual(policy.OpStatus.applied, pause.status);
    const allowed = try paused_env.submitWith("www.example.com.", .a, .{ .listener_id = 1, .source = ip("192.168.10.50"), .source_port = 53000, .lease_epoch = 1, .transport = .udp }, 0x9002);
    try testing.expectEqual(server.SubmitStatus.replied, allowed);
    var allowed_reply = try paused_env.pop();
    defer allowed_reply.deinit();
    try testing.expectEqual(types.ResponseCode.noerror, try responseRcode(&allowed_reply));

    try paused_env.driver.observeLease(.{
        .view_id = harness.view_home,
        .listener_id = 1,
        .source = ip("192.168.10.50"),
        .lease_epoch = 2,
        .valid_until_ms = paused_env.clock.nowBoottime() + 100_000,
        .observed_at_ms = paused_env.clock.nowBoottime(),
        .device_id = 43,
    });
    _ = try paused_env.submitWith("www.example.com.", .a, .{ .listener_id = 1, .source = ip("192.168.10.50"), .source_port = 53000, .lease_epoch = 2, .transport = .udp }, 0x9003);
    var blocked_new = try paused_env.pop();
    defer blocked_new.deinit();
    try testing.expectEqual(types.ResponseCode.refused, try responseRcode(&blocked_new));
    try testing.expectEqual(types.Outcome.blocked, blocked_new.meta.outcome);
    _ = try paused_env.submitWith("www.example.com.", .a, .{ .listener_id = 1, .source = ip("192.168.10.50"), .source_port = 53000, .lease_epoch = 1, .transport = .udp }, 0x9004);
    var blocked_old = try paused_env.pop();
    defer blocked_old.deinit();
    try testing.expectEqual(types.Outcome.blocked, blocked_old.meta.outcome);

    // Pruning the earlier address leaves a hole before this live binding.
    try paused_env.driver.observeLease(.{
        .view_id = harness.view_home,
        .listener_id = 1,
        .source = ip("192.168.10.51"),
        .lease_epoch = 1,
        .valid_until_ms = paused_env.clock.nowBoottime() + 200_000,
        .observed_at_ms = paused_env.clock.nowBoottime(),
        .registry_id = 51,
    });
    paused_env.clock.advanceBoottime(100_000);
    paused_env.driver.tick();
    _ = try paused_env.submitWith("www.example.com.", .a, .{ .listener_id = 1, .source = ip("192.168.10.51"), .source_port = 53000, .transport = .udp }, 0x9005);
    var registered = try paused_env.pop();
    defer registered.deinit();
    try testing.expectEqual(server.IdentityMode.direct_registered, registered.meta.explanation.identity_mode);
}

const FailingHooks = struct {
    calls: usize = 0,

    fn notify(ptr: ?*anyopaque, _: server.HookEvent) server.HookError!void {
        const self: *FailingHooks = @ptrCast(@alignCast(ptr.?));
        self.calls += 1;
        return error.Disconnected;
    }
};

test "N07 control and sibling failures do not stop DNS and retries are idempotent" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var failing = FailingHooks{};
    env.driver.service.options.hooks = .{ .ptr = &failing, .notify_fn = FailingHooks.notify };
    var pause = policy.Operation{ .op_id = 0xa001, .expected_revision = 0, .op = .{ .pause = .{ .scope = .{ .kind = .global, .id = 0 }, .duration_ms = 120_000 } } };
    const first = try env.driver.applyPolicyOperation(pause, env.clock.nowBoottime());
    try testing.expectEqual(policy.OpStatus.needs_confirmation, first.status);
    pause.confirm_token = first.confirmation.?.token;
    const committed = try env.driver.applyPolicyOperation(pause, env.clock.nowBoottime());
    try testing.expectEqual(policy.OpStatus.applied, committed.status);
    try testing.expect(env.driver.healthSnapshot(env.clock.nowBoottime()).hook_failures > 0);

    const deadline = committed.pause_deadline_ms.?;
    const duplicate = try env.driver.applyPolicyOperation(.{
        .op_id = pause.op_id,
        .expected_revision = pause.expected_revision,
        .op = pause.op,
    }, env.clock.nowBoottime());
    try testing.expectEqual(policy.OpStatus.duplicate, duplicate.status);
    try testing.expect(!duplicate.changed);
    const status = env.driver.controlStatus(env.clock.nowBoottime(), .{ .kind = .global, .id = 0 });
    try testing.expectEqual(deadline, status.active_pause_deadline_ms.?);
    try testing.expectEqual(@as(usize, 1), status.pause_count);
    var still_dns = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer still_dns.deinit();
    try testing.expect(failing.calls > 0);
}

test "N07 voice crash cannot leave an indefinite bypass" {
    const rules = [_]policy.RuleSpec{.{
        .scope = .{ .kind = .global, .id = 0 },
        .source = .global_manual,
        .action = .deny,
        .domain = "www.example.com.",
        .subtree = false,
    }};
    const env = try TestEnv.create(testing.allocator, rules[0..]);
    defer env.destroy();
    var pause = policy.Operation{ .op_id = 0xa002, .expected_revision = 0, .op = .{ .pause = .{ .scope = .{ .kind = .global, .id = 0 }, .duration_ms = 120_000 } } };
    const first = try env.driver.applyPolicyOperation(pause, env.clock.nowBoottime());
    pause.confirm_token = first.confirmation.?.token;
    _ = try env.driver.applyPolicyOperation(pause, env.clock.nowBoottime());
    var allowed = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer allowed.deinit();
    env.clock.suspendFor(119_999);
    var almost = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer almost.deinit();
    env.clock.suspendFor(1);
    var expired = try expectSingle(env, harness.view_home, .a, "www.example.com.", .refused);
    defer expired.deinit();
    try testing.expectEqual(types.Outcome.blocked, expired.meta.outcome);
}

test "N08 F24 deferred transport owns response storage for misses and PTR enrichment" {
    const Probe = struct {
        fixture: *FixtureTransport,
        capacity: usize = 0,
        buffer_len: usize = 0,

        fn configure(config: *server.Config) !void {
            config.limits.max_upstream_response_bytes = 8192;
        }

        fn exchange(ptr: ?*anyopaque, req: *const server.ExchangeRequest) server.ExchangeResult {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            self.capacity = req.response_capacity;
            self.buffer_len = req.response_buf.len;
            var request = req.*;
            var external: [512]u8 = undefined;
            if (request.response_buf.len == 0) request.response_buf = &external;
            return FixtureTransport.exchange(self.fixture, &request);
        }
    };
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    const env = try TestEnv.createWith(counter.allocator(), &.{}, Probe.configure);
    defer env.destroy();
    var probe = Probe{ .fixture = &env.transport };
    const transport = &env.driver.service.options.transport;
    transport.* = .{ .ptr = &probe, .exchange_fn = Probe.exchange };
    const capacity = env.config.limits.max_upstream_response_bytes;

    env.transport.hold_next = true;
    const start = counter.allocated_bytes;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 1, .a, "www.example.com."));
    const caller_bytes = counter.allocated_bytes - start;
    try testing.expectEqual(capacity, probe.capacity);
    try testing.expectEqual(capacity, probe.buffer_len);
    try env.deliverPending();
    var caller = try env.pop();
    defer caller.deinit();
    try flushCache(env, 1);

    transport.response_mode = .external_capacity;
    env.transport.hold_next = true;
    const before = counter.allocated_bytes;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 1, .a, "www.example.com."));
    const deferred_bytes = counter.allocated_bytes - before;
    try testing.expect(deferred_bytes < capacity);
    try testing.expectEqual(caller_bytes, deferred_bytes + capacity);
    try testing.expectEqual(capacity, probe.capacity);
    try testing.expectEqual(@as(usize, 0), probe.buffer_len);
    try env.deliverPending();
    var deferred = try env.pop();
    defer deferred.deinit();
    try testing.expectEqual(types.Outcome.forwarded, deferred.meta.outcome);
    try testing.expectEqualSlices(u8, caller.bytes, deferred.bytes);

    // A valid but oversized deferred datagram must fail before its additional
    // record can be stripped to make a smaller, apparently usable answer.
    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_iot, 2, .a, "tv.iot.home.arpa."));
    const pending = &env.transport.pending;
    put16(&pending.bytes, 10, 1);
    try writeRecordHeader(&pending.bytes, pending.len, 0xff00, 1, 60, capacity + 1 - pending.len - 12);
    @memset(pending.bytes[pending.len + 12 .. capacity + 1], 0);
    pending.len = capacity + 1;
    try env.deliverPending();
    var oversized = try env.pop();
    defer oversized.deinit();
    try testing.expectEqual(types.ResponseCode.servfail, try responseRcode(&oversized));

    // The adapter cannot return a synchronous length into storage it owns.
    try flushCache(env, 2);
    var invalid = try expectSingle(env, harness.view_home, .a, "www.example.com.", .servfail);
    defer invalid.deinit();
    try testing.expectEqual(types.Outcome.failed, invalid.meta.outcome);

    // Earlier client queries would queue their own PTR lookups ahead of this lease.
    env.config.enrichment_enabled = true;
    try env.driver.swapConfig(env.config, env.clock.nowBoottime());
    try env.driver.observeLease(.{
        .view_id = harness.view_home,
        .listener_id = 1,
        .source = ip("192.168.10.77"),
        .lease_epoch = 1,
        .valid_until_ms = env.clock.nowBoottime() + 100_000,
        .observed_at_ms = env.clock.nowBoottime(),
    });
    env.transport.hold_next = true;
    const ptr_start = counter.allocated_bytes;
    env.driver.tick();
    try testing.expect(counter.allocated_bytes - ptr_start < capacity);
    try testing.expectEqual(capacity, probe.capacity);
    try testing.expectEqual(@as(usize, 0), probe.buffer_len);
    const packet = env.cluster.r10.packetAt(0) orelse return error.ExpectedPtrQuery;
    var name: [types.max_wire_name]u8 = undefined;
    const question = try harness.parseQuery(packet.payload(), &name);
    try testing.expectEqual(types.QType.ptr, question.qtype);
    try testing.expectEqualStrings("77.10.168.192.in-addr.arpa.", name[0..question.name_len]);
    try env.deliverPending();
    try testing.expectEqual(@as(u64, 1), env.driver.enrichmentCounters().negative);
}

test "N08 F24 sanitized fresh, coalesced and cached answers match independent client bytes" {
    const Fixture = struct {
        // A literal owner forces relocation. Neither the extra address nor the
        // upstream cookie, flags or OPT size belongs in any client's answer.
        const answer = "\x01x\x04info\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";
        const extras = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x11\x00\x04\xc0\x00\x02\x77" ++
            "\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x0c\x00\x0a\x00\x08upstream";

        fn respond(ctx: ?*anyopaque, req: *const server.ExchangeRequest, out: []u8) !usize {
            const count: *const u16 = @ptrCast(@alignCast(ctx.?));
            const started = try startResponse(req.query, out, .noerror, count.*, 0);
            put16(out, 2, 0x8460); // QR AA Z AD, no RD/RA
            put16(out, 10, 2);
            var pos = started.pos;
            for (0..count.*) |i| {
                @memcpy(out[pos..][0..answer.len], answer);
                pos += answer.len;
                out[pos - 1] = @intCast(i + 1);
            }
            @memcpy(out[pos..][0..extras.len], extras);
            return pos + extras.len;
        }
    };
    const Probe = struct {
        sink: server.OutputSink,
        counter: *testing.FailingAllocator,
        after_leader: ?usize = null,
        follower_allocations: ?usize = null,

        fn deliver(ptr: ?*anyopaque, reply: *const server.ClientReply) void {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            if (reply.client_id == 2) self.follower_allocations = self.counter.allocations - self.after_leader.?;
            self.sink.deliver(reply);
            if (reply.client_id == 1) self.after_leader = self.counter.allocations;
        }
    };
    const clients = [_]struct { name: []const u8, transport: types.Transport, budget: u16 }{
        .{ .name = "x.info.", .transport = .udp, .budget = 512 },
        .{ .name = "x.info.", .transport = .udp, .budget = 1232 },
        .{ .name = "X.Info.", .transport = .udp, .budget = 1232 },
        .{ .name = "x.info.", .transport = .tcp, .budget = 512 },
    };
    const cases = [_]struct { records: u16, edns: bool }{
        .{ .records = 1, .edns = false },
        .{ .records = 31, .edns = false }, // Bare answer exceeds 512 bytes.
        .{ .records = 30, .edns = true }, // Only the client OPT pushes it over.
    };
    for (cases) |case| {
        const edns = case.edns;
        var counter = testing.FailingAllocator.init(testing.allocator, .{});
        const env = try TestEnv.create(counter.allocator(), &.{});
        defer env.destroy();
        var probe = Probe{ .sink = env.driver.service.options.sink, .counter = &counter };
        env.driver.service.options.sink = .{ .ptr = &probe, .deliver_fn = Probe.deliver };
        var count = case.records;
        env.transport.custom_fn = Fixture.respond;
        env.transport.custom_ctx = &count;
        env.transport.hold_next = true;
        for (0..2) |round| {
            for (clients, 1..) |client, id| {
                var query: [64]u8 = undefined;
                const len = if (edns)
                    try buildEdnsAQuery(&query, @intCast(id), client.name, "\x00\x0a\x00\x08client01")
                else
                    try harness.buildQuery(&query, @intCast(id), .a, client.name);
                if (edns) {
                    put16(&query, 2, 0x0130); // RD AD CD
                    put32(&query, 24 + 5, 0x8000); // DO
                    query[len - 1] = @intCast(id);
                }
                const result = env.driver.submit(.{
                    .listener_id = 1,
                    .source = viewSource(harness.view_home),
                    .source_port = @intCast(53000 + id),
                    .client_tag = id,
                    .transport = client.transport,
                    .udp_budget = client.budget,
                    .wire = query[0..len],
                });
                try testing.expectEqual(if (round == 0) server.SubmitStatus.pending else .replied, result);
            }
            if (round == 0) {
                try env.deliverPending();
                if (!edns) try testing.expectEqual(@as(usize, 0), probe.follower_allocations.?);
            }
            for (clients, 1..) |client, id| {
                var reply = try env.pop();
                defer reply.deinit();
                const tc = count > 1 and client.transport == .udp and client.budget == 512;
                const prefix_len: usize = if (client.transport == .tcp) 2 else 0;
                var expected: [600]u8 = undefined;
                const packet = expected[prefix_len..];
                var pos = try harness.buildQuery(packet, @intCast(id), .a, client.name);
                const flags: u16 = if (edns) 0x8590 else 0x8580;
                put16(packet, 2, if (tc) flags | 0x0200 else flags);
                if (!tc) {
                    put16(packet, 6, count);
                    for (0..count) |i| {
                        try writeRecordHeader(packet, pos, 1, 1, if (round == 0) 60 else 57, 4);
                        put32(packet, pos + 12, 0xc0000201 + @as(u32, @intCast(i)));
                        pos += 16;
                    }
                }
                if (edns) {
                    put16(packet, 10, 1);
                    @memcpy(packet[pos..][0..11], "\x00\x00\x29\x00\x00\x00\x00\x80\x00\x00\x00");
                    put16(packet, pos + 3, client.budget);
                    pos += 11;
                }
                if (prefix_len != 0) put16(&expected, 0, @intCast(pos));
                try testing.expectEqualSlices(u8, expected[0 .. pos + prefix_len], reply.bytes);
                try testing.expectEqual(tc, reply.meta.truncated);
                const outcome: types.Outcome = if (round == 1) .cached else if (id == 1) .forwarded else .coalesced;
                try testing.expectEqual(outcome, reply.meta.outcome);
                try testing.expectEqual(round == 0, reply.meta.from_pending);
            }
            try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());
            env.clock.elapse(3000);
        }
    }
}

test "N08 F24 only cached negatives cap the authority TTL and echo the actual question" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    env.transport.custom_fn = customNxdomain;
    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 1, .a, "x.info."));
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 2, .a, "X.Info."));
    try env.deliverPending();
    env.clock.elapse(3_000);
    try testing.expectEqual(server.SubmitStatus.replied, try env.submit(harness.view_home, 3, .a, "x.info."));
    env.clock.elapse(53_000);
    try testing.expectEqual(server.SubmitStatus.replied, try env.submit(harness.view_home, 4, .aaaa, "x.info."));
    // Both waiters see the original SOA TTL. Exact replay and a different
    // question at the same NXDOMAIN cut use the remaining negative lifetime.
    for ([_]u32{ 120, 120, 57, 4 }, 1..) |ttl, id| {
        var reply = try env.pop();
        defer reply.deinit();
        var query: [64]u8 = undefined;
        const len = try harness.buildQuery(&query, @intCast(id), if (id == 4) .aaaa else .a, if (id == 2) "X.Info." else "x.info.");
        var expected: [128]u8 = undefined;
        const end = try buildNegativeWithSoa(query[0..len], &expected, .nxdomain);
        put32(&expected, len + 6, ttl);
        try testing.expectEqualSlices(u8, expected[0..end], reply.bytes);
        try testing.expectEqual(types.ResponseCode.nxdomain, reply.meta.explanation.response_code);
    }
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());
    env.clock.elapse(4_000);
    var expired = try expectSingle(env, harness.view_home, .a, "x.info.", .nxdomain);
    defer expired.deinit();
    try testing.expectEqual(types.Outcome.forwarded, expired.meta.outcome);
}

test "N08 mismatched responses are rejected without cache pollution" {
    const faults = [_]ResponseFault{ .wrong_id, .wrong_question, .wrong_address, .wrong_port, .wrong_family, .malformed };
    for (faults) |fault| {
        const env = try TestEnv.create(testing.allocator, &.{});
        defer env.destroy();
        env.transport.fault = fault;
        env.transport.fault_count = 2;
        var rejected = try expectSingle(env, harness.view_home, .a, "www.example.com.", .servfail);
        defer rejected.deinit();
        try testing.expectEqual(types.Outcome.failed, rejected.meta.outcome);
        env.transport.fault = .none;
        env.transport.fault_count = 0;
        var recovered = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
        defer recovered.deinit();
        try testing.expectEqual(types.Outcome.forwarded, recovered.meta.outcome);
    }
}

test "N08 legacy RP retains a moving target for every waiter and never enters cache" {
    const Fixture = struct {
        // QNAME x.info. ends at 20. The literal answer owner puts mail.info.
        // at 42; compressing just that owner would move it to 36. Both the RP
        // text domain and the additional owner refer to that original offset.
        const answer = "\x01x\x04info\x00\x00\x11\x00\x01\x00\x00\x00\x3c\x00\x0d" ++
            "\x04mail\x04info\x00\xc0\x2a";
        const extra = "\xc0\x2a\x00\x10\x00\x01\x00\x00\x00\x28\x00\x03\x02ok";
        const opt = "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00";
        const Opt = enum { empty, absent, cookie };
        const cookie = "\x00\x00\x29\x10\x00\x00\x00\x80\x00\x00\x0c\x00\x0a\x00\x08abcdefgh";
        const padding = "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x0c\x00\x0c\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00";

        fn respond(ctx: ?*anyopaque, req: *const server.ExchangeRequest, out: []u8) !usize {
            const mode: *const Opt = @ptrCast(@alignCast(ctx.?));
            const started = try startResponse(req.query, out, .noerror, 1, 0);
            put16(out, 2, 0x84f0); // AA, AD, CD and Z; RD not echoed by upstream
            put16(out, 10, if (mode.* == .absent) 1 else 2);
            const records: []const u8 = switch (mode.*) {
                .empty => answer ++ opt ++ extra,
                .absent => answer ++ extra,
                .cookie => answer ++ cookie ++ extra,
            };
            @memcpy(out[started.pos..][0..records.len], records);
            return started.pos + records.len;
        }

        fn submit(env: *TestEnv, id: u16, name: []const u8, transport: types.Transport) !server.SubmitStatus {
            var query: [64]u8 = undefined;
            const len = try buildEdnsAQuery(&query, id, name, &.{});
            put16(&query, 20, 17); // RP
            return env.driver.submit(.{
                .listener_id = 1,
                .source = viewSource(harness.view_home),
                .source_port = 53000 + id,
                .transport = transport,
                .udp_budget = 1232,
                .wire = query[0..len],
                .client_tag = id,
            });
        }
    };

    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    env.transport.custom_fn = Fixture.respond;
    var mode: Fixture.Opt = .empty;
    env.transport.custom_ctx = &mode;
    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try Fixture.submit(env, 1, "x.info.", .udp));
    try testing.expectEqual(server.SubmitStatus.pending, try Fixture.submit(env, 2, "X.Info.", .tcp));
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());
    try env.deliverPending();
    for (0..2) |_| {
        var reply = try env.pop();
        defer reply.deinit();
        const tcp = reply.meta.transport == .tcp;
        const packet = if (tcp) reply.bytes[2..] else reply.bytes;
        if (tcp) try testing.expectEqual(packet.len, get16(reply.bytes, 0));
        try testing.expectEqual(@as(u16, if (tcp) 2 else 1), responseId(&reply));
        try testing.expectEqual(@as(u16, 0x8580), responseFlags(&reply));
        try testing.expectEqual(if (tcp) types.Outcome.coalesced else .forwarded, reply.meta.outcome);
        try testing.expectEqualSlices(u8, if (tcp) "\x01X\x04Info\x00" else "\x01x\x04info\x00", packet[12..20]);
        try testing.expectEqualSlices(u8, Fixture.answer ++ Fixture.opt ++ Fixture.extra, packet[24..]);
        var name: [types.max_wire_name]u8 = undefined;
        const target = try harness.decodeName(packet, get16(packet, 53) & 0x3fff, &name);
        try testing.expectEqualStrings("mail.info.", name[0..target.len]);
    }
    // Missing OPT can be appended without relocating any records. Existing
    // upstream cookies must not leak or move a following additional record.
    mode = .absent;
    try testing.expectEqual(server.SubmitStatus.replied, try Fixture.submit(env, 3, "x.info.", .udp));
    var next = try env.pop();
    defer next.deinit();
    try testing.expectEqual(types.Outcome.forwarded, next.meta.outcome);
    try testing.expectEqual(@as(usize, 2), env.cluster.public.packetCount());
    try testing.expectEqual(@as(u16, 2), get16(next.bytes, 10));
    try testing.expectEqualSlices(u8, Fixture.answer ++ Fixture.extra ++ Fixture.opt, next.bytes[24..]);
    mode = .cookie;
    try testing.expectEqual(server.SubmitStatus.replied, try Fixture.submit(env, 4, "x.info.", .udp));
    var redacted = try env.pop();
    defer redacted.deinit();
    try testing.expectEqualSlices(u8, Fixture.answer ++ Fixture.padding ++ Fixture.extra, redacted.bytes[24..]);
    var snapshot = try env.driver.statsSnapshot(testing.allocator, env.clock.nowBoottime());
    defer snapshot.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 0), snapshot.global.cached);
    try testing.expectEqual(@as(u64, 1), snapshot.global.coalesced);
    try testing.expect(snapshot.reconcilesExact());
}

test "N08 legacy additional keeps original offsets, normalizes high-bit TTLs and respects UDP budget" {
    const Fixture = struct {
        fn respond(_: ?*anyopaque, req: *const server.ExchangeRequest, out: []u8) !usize {
            const started = try startResponse(req.query, out, .noerror, 1, 0);
            put16(out, 10, 2);
            const records = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01" ++
                "\xc0\x0c\x00\x11\x00\x01\x00\x00\x00\x28\x00\x04\xc0\x0c\xc0\x0c" ++
                "\xc0\x0c\xff\x00\x00\x01\x80\x00\x00\x04\x02\x00";
            @memcpy(out[started.pos..][0..records.len], records);
            const end = started.pos + records.len;
            @memset(out[end..][0..512], 0);
            return end + 512;
        }
    };
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    env.transport.custom_fn = Fixture.respond;
    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 1, .a, "x.info."));
    try testing.expectEqual(server.SubmitStatus.pending, try env.submitWith("x.info.", .a, .{
        .listener_id = 1,
        .source = viewSource(harness.view_home),
        .source_port = 53002,
        .transport = .tcp,
    }, 2));
    try env.deliverPending();
    for (0..2) |_| {
        var reply = try env.pop();
        defer reply.deinit();
        if (reply.meta.transport == .udp) {
            try testing.expect(reply.meta.truncated);
            try testing.expectEqual(@as(u16, 0x8380), responseFlags(&reply));
            try testing.expectEqualSlices(u8, "\x00\x00\x00\x00\x00\x00\x01x\x04info\x00\x00\x01\x00\x01", reply.bytes[6..]);
        } else {
            const packet = reply.bytes[2..];
            try testing.expectEqual(@as(u16, 2), get16(packet, 10));
            try testing.expectEqual(@as(u32, 60), get32(packet, 30));
            try testing.expectEqual(@as(u32, 40), get32(packet, 46));
            try testing.expectEqualSlices(u8, "\xc0\x0c\xc0\x0c", packet[52..56]);
            try testing.expectEqual(@as(u32, 0), get32(packet, 62));
        }
    }
    var next = try expectSingle(env, harness.view_home, .a, "x.info.", .noerror);
    defer next.deinit();
    try testing.expectEqual(types.Outcome.forwarded, next.meta.outcome);
    try testing.expectEqual(@as(usize, 2), env.cluster.public.packetCount());
}

test "N08 stale replies TLS failures truncation and CNAME boundaries" {
    const stale_env = try TestEnv.create(testing.allocator, &.{});
    defer stale_env.destroy();
    stale_env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try stale_env.submit(harness.view_home, 0xb001, .a, "www.example.com."));
    stale_env.transport.force_timeout = true;
    stale_env.transport.timeout_endpoint = routeEndpoint(stale_env.cluster.public.endpoint);
    stale_env.clock.advanceBoottime(1_001);
    stale_env.driver.tick();
    var stale_reply = try stale_env.pop();
    defer stale_reply.deinit();
    try testing.expectEqual(types.ResponseCode.servfail, try responseRcode(&stale_reply));
    try stale_env.deliverLatePending();
    stale_env.transport.force_timeout = false;
    stale_env.transport.timeout_endpoint = null;
    stale_env.clock.advanceBoottime(5_000);
    var stale_recovered = try expectSingle(stale_env, harness.view_home, .a, "www.example.com.", .noerror);
    defer stale_recovered.deinit();

    for ([_]TlsMode{ .trust_failure, .hostname_failure }) |mode| {
        const env = try TestEnv.create(testing.allocator, &.{});
        defer env.destroy();
        env.transport.tls_mode = mode;
        var failed = try expectSingle(env, harness.view_home, .a, "www.example.com.", .servfail);
        defer failed.deinit();
        for (0..env.cluster.public.packetCount()) |index| {
            try testing.expectEqual(types.Transport.tls, env.cluster.public.packetAt(index).?.transport);
        }
        env.transport.tls_mode = .normal;
        var recovered = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
        defer recovered.deinit();
        try testing.expectEqual(types.Outcome.forwarded, recovered.meta.outcome);
    }

    const tcp_env = try TestEnv.create(testing.allocator, &.{});
    defer tcp_env.destroy();
    tcp_env.transport.fault = .truncated_udp;
    tcp_env.transport.fault_count = 1;
    var tcp_answer = try expectSingle(tcp_env, harness.view_iot, .a, "tv.iot.home.arpa.", .noerror);
    defer tcp_answer.deinit();
    try testing.expectEqual(@as(usize, 2), tcp_env.cluster.r20.packetCount());
    try testing.expectEqual(types.Transport.udp, tcp_env.cluster.r20.packetAt(0).?.transport);
    try testing.expectEqual(types.Transport.tcp, tcp_env.cluster.r20.packetAt(1).?.transport);
    const tcp_sends = tcp_env.cluster.r20.packetCount();
    var tcp_cached = try expectSingle(tcp_env, harness.view_iot, .a, "tv.iot.home.arpa.", .noerror);
    defer tcp_cached.deinit();
    try testing.expectEqual(types.Outcome.cached, tcp_cached.meta.outcome);
    try testing.expectEqual(tcp_sends, tcp_env.cluster.r20.packetCount());

    const boundary_rules = [_]policy.RuleSpec{.{
        .scope = .{ .kind = .global, .id = 0 },
        .source = .global_manual,
        .action = .deny,
        .domain = "blocked.example.com.",
        .subtree = false,
    }};
    const boundary_env = try TestEnv.create(testing.allocator, boundary_rules[0..]);
    defer boundary_env.destroy();
    var policy_cname = CustomCname{ .target = "blocked.example.com.", .include_a = true };
    boundary_env.transport.custom_fn = customCname;
    boundary_env.transport.custom_ctx = &policy_cname;
    var blocked_alias = try expectSingle(boundary_env, harness.view_home, .a, "alias.example.org.", .refused);
    defer blocked_alias.deinit();
    try testing.expectEqual(types.Outcome.blocked, blocked_alias.meta.outcome);

    var protected_cname = CustomCname{ .target = "tv.iot.home.arpa.", .include_a = true };
    boundary_env.transport.custom_ctx = &protected_cname;
    var protected_alias = try expectSingle(boundary_env, harness.view_home, .a, "alias.example.org.", .servfail);
    defer protected_alias.deinit();
    try testing.expectEqual(@as(usize, 0), boundary_env.cluster.r20.packetCount());

    var allowed_cname = CustomCname{ .target = "cdn.example.org.", .include_a = true };
    boundary_env.transport.custom_ctx = &allowed_cname;
    var allowed_alias = try expectSingle(boundary_env, harness.view_home, .a, "alias.example.org.", .noerror);
    defer allowed_alias.deinit();
    try testing.expectEqual(types.Outcome.forwarded, allowed_alias.meta.outcome);
}

fn toTypesIp(address: routes.IpAddress) types.IpAddress {
    return switch (address) {
        .v4 => |bytes| .{ .v4 = bytes },
        .v6 => |bytes| .{ .v6 = bytes },
    };
}

fn hostCounterForIp(snapshot: *const stats.Snapshot, view: types.ViewId, source: routes.IpAddress) ?stats.CounterSnapshot {
    const wanted = toTypesIp(source);
    for (snapshot.hosts) |host| {
        switch (host.key) {
            .registered => continue,
            .provisional => |key| {
                if (key.space == view and key.ip.eql(wanted)) return host.counter;
            },
        }
    }
    return null;
}

test "S03 F24 consumerless windows flush pending work and signal policy changes without allocating" {
    const Observer = struct {
        calls: usize = 0,
        last: stats.SnapshotMeta = .{},

        fn notify(ptr: ?*anyopaque, event: server.HookEvent) server.HookError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            if (event != .stats_published) return;
            self.calls += 1;
            self.last = event.stats_published;
        }
    };
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    const env = try TestEnv.create(counter.allocator(), &.{});
    defer env.destroy();
    const service = &env.driver.service;
    var observer = Observer{};
    service.options.hooks = .{ .ptr = &observer, .notify_fn = Observer.notify };
    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 1, .a, "www.example.com."));
    const start = env.clock.nowBoottime();
    const before = counter.allocations;
    service.advanceStatsWindowIfDue(start);
    try testing.expectEqual(before, counter.allocations);
    try testing.expectEqual(@as(usize, 1), observer.calls);
    try testing.expectEqual(stats.PublishReason.scheduled, observer.last.reason);
    try testing.expectEqual(stats.Freshness.fresh, service.healthSnapshot(start).stats_freshness);
    var held = try service.aggregator.snapshot(testing.allocator, observer.last);
    defer held.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), held.pending);
    try testing.expectEqual(@as(u64, 1), held.global.physical_sends);
    try env.deliverPending();
    env.clock.elapse(100);
    const now = env.clock.nowBoottime();
    service.advanceStatsWindowIfDue(now);
    try testing.expectEqual(@as(usize, 1), observer.calls);
    try flushCache(env, 1);
    const at_policy = counter.allocations;
    service.advanceStatsWindowIfDue(now);
    try testing.expectEqual(at_policy, counter.allocations);
    try testing.expectEqual(@as(usize, 2), observer.calls);
    try testing.expectEqual(stats.PublishReason.policy_change, observer.last.reason);
    try testing.expectEqual(start, observer.last.window.start_ms);
    try testing.expectEqual(now, observer.last.window.end_ms);
    try testing.expect((try service.publishStatsIfDue(testing.allocator, now)) == null);
    var closed = try service.aggregator.snapshot(testing.allocator, observer.last);
    defer closed.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 0), closed.pending);
    try testing.expectEqual(@as(u64, 1), closed.global.forwarded);
    try testing.expect(closed.reconcilesExact());
    const next = now + env.config.stats_snapshot.interval_ms;
    var published = (try service.publishStatsIfDue(testing.allocator, next)).?;
    defer published.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 3), published.meta.sequence);
    try testing.expectEqualDeep(published.meta, observer.last);
    try testing.expectEqual(now, published.meta.window.start_ms);
    try testing.expectEqual(next, published.meta.window.end_ms);
    closed.meta = published.meta;
    try testing.expectEqualDeep(closed, published);
}

test "S01 exact terminal outcome and physical-send reconciliation" {
    const rules = [_]policy.RuleSpec{.{
        .scope = .{ .kind = .global, .id = 0 },
        .source = .global_manual,
        .action = .deny,
        .domain = "ads.example.com.",
        .subtree = false,
    }};
    const env = try TestEnv.create(testing.allocator, rules[0..]);
    defer env.destroy();
    const a = ip("192.168.10.50");
    const b = ip("192.168.10.51");

    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submitWith("www.example.com.", .a, .{ .listener_id = 1, .source = a, .source_port = 53001, .transport = .udp, .client_tag = 1 }, 1));
    try testing.expectEqual(server.SubmitStatus.pending, try env.submitWith("www.example.com.", .a, .{ .listener_id = 1, .source = b, .source_port = 53002, .transport = .udp, .client_tag = 2 }, 2));
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());
    try env.deliverPending();
    var saw_a_forwarded = false;
    var saw_b_coalesced = false;
    while (env.driver.popReply()) |value| {
        var reply = value;
        defer reply.deinit();
        if (reply.meta.client_tag == 1) {
            saw_a_forwarded = reply.meta.outcome == .forwarded;
        } else if (reply.meta.client_tag == 2) {
            saw_b_coalesced = reply.meta.outcome == .coalesced;
        }
    }
    try testing.expect(saw_a_forwarded and saw_b_coalesced);

    var a_cached = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer a_cached.deinit();
    try testing.expectEqual(types.Outcome.cached, a_cached.meta.outcome);
    // `expectSingle` uses A's source. All following A/B operations use
    // explicit source inputs to keep attribution independent of destination.

    const a_blocked_status = try env.submitWith("ads.example.com.", .a, .{ .listener_id = 1, .source = a, .source_port = 53001, .transport = .udp, .client_tag = 3 }, 3);
    try testing.expectEqual(server.SubmitStatus.replied, a_blocked_status);
    var a_blocked = try env.pop();
    defer a_blocked.deinit();
    try testing.expectEqual(types.Outcome.blocked, a_blocked.meta.outcome);

    const b_blocked_status = try env.submitWith("ads.example.com.", .a, .{ .listener_id = 1, .source = b, .source_port = 53002, .transport = .udp, .client_tag = 4 }, 4);
    try testing.expectEqual(server.SubmitStatus.replied, b_blocked_status);
    var b_blocked = try env.pop();
    defer b_blocked.deinit();
    try testing.expectEqual(types.Outcome.blocked, b_blocked.meta.outcome);

    var local_config = env.config;
    // Even when the first matching owner is a blocked alias, an exact type
    // takes priority. A different type must still pass the alias policy.
    try local_config.addLocalRecord("host.local.example.org.", .cname, "ads.example.com.", 10);
    try local_config.addLocalRecord("host.local.example.org.", .a, "192.0.2.55", 60);
    try env.driver.swapConfig(local_config, env.clock.nowBoottime());
    env.config = local_config;
    const b_local_status = try env.submitWith("host.local.example.org.", .a, .{ .listener_id = 1, .source = b, .source_port = 53002, .transport = .udp, .client_tag = 5 }, 5);
    try testing.expectEqual(server.SubmitStatus.replied, b_local_status);
    var b_local = try env.pop();
    defer b_local.deinit();
    try testing.expectEqual(types.Outcome.local, b_local.meta.outcome);
    try testing.expectEqual(@as(u32, 60), try responseAnswerTtl(&b_local));

    var denied_config = env.config;
    try denied_config.routes.revokeDestination("home", "R20");
    try env.driver.swapConfig(denied_config, env.clock.nowBoottime());
    env.config = denied_config;
    const b_denied_status = try env.submitWith("tv.iot.home.arpa.", .a, .{ .listener_id = 1, .source = b, .source_port = 53002, .transport = .udp, .client_tag = 6 }, 6);
    try testing.expectEqual(server.SubmitStatus.replied, b_denied_status);
    var b_denied = try env.pop();
    defer b_denied.deinit();
    try testing.expectEqual(types.Outcome.denied, b_denied.meta.outcome);

    var a_ptr = try expectSingle(env, harness.view_home, .ptr, "10.10.168.192.in-addr.arpa.", .noerror);
    defer a_ptr.deinit();

    env.transport.force_timeout = true;
    env.transport.timeout_endpoint = routeEndpoint(env.cluster.public.endpoint);
    const b_failed_status = try env.submitWith("timeout.example.org.", .a, .{ .listener_id = 1, .source = b, .source_port = 53002, .transport = .udp, .client_tag = 7 }, 7);
    try testing.expectEqual(server.SubmitStatus.replied, b_failed_status);
    var b_failed = try env.pop();
    defer b_failed.deinit();
    try testing.expectEqual(types.Outcome.failed, b_failed.meta.outcome);
    env.transport.force_timeout = false;
    env.transport.timeout_endpoint = null;

    var snapshot = try env.driver.statsSnapshot(testing.allocator, env.clock.nowBoottime());
    defer snapshot.deinit(testing.allocator);
    const a_counter = hostCounterForIp(&snapshot, harness.view_home, a) orelse return error.MissingHostA;
    const b_counter = hostCounterForIp(&snapshot, harness.view_home, b) orelse return error.MissingHostB;
    try testing.expectEqual(@as(u64, 4), a_counter.queries);
    try testing.expectEqual(@as(u64, 2), a_counter.forwarded);
    try testing.expectEqual(@as(u64, 1), a_counter.cached);
    try testing.expectEqual(@as(u64, 1), a_counter.blocked);
    try testing.expectEqual(@as(u64, 0), a_counter.local);
    try testing.expectEqual(@as(u64, 0), a_counter.coalesced);
    try testing.expectEqual(@as(u64, 0), a_counter.failed);
    try testing.expectEqual(@as(u64, 0), a_counter.denied);
    try testing.expectEqual(@as(u64, 5), b_counter.queries);
    try testing.expectEqual(@as(u64, 0), b_counter.forwarded);
    try testing.expectEqual(@as(u64, 0), b_counter.cached);
    try testing.expectEqual(@as(u64, 1), b_counter.blocked);
    try testing.expectEqual(@as(u64, 1), b_counter.local);
    try testing.expectEqual(@as(u64, 1), b_counter.coalesced);
    try testing.expectEqual(@as(u64, 1), b_counter.failed);
    try testing.expectEqual(@as(u64, 1), b_counter.denied);
    try testing.expectEqual(@as(u64, 9), snapshot.global.queries);
    try testing.expectEqual(@as(u64, 2), snapshot.global.forwarded);
    try testing.expectEqual(@as(u64, 1), snapshot.global.cached);
    try testing.expectEqual(@as(u64, 2), snapshot.global.blocked);
    try testing.expectEqual(@as(u64, 1), snapshot.global.local);
    try testing.expectEqual(@as(u64, 1), snapshot.global.coalesced);
    try testing.expectEqual(@as(u64, 1), snapshot.global.failed);
    try testing.expectEqual(@as(u64, 1), snapshot.global.denied);
    try testing.expectEqual(@as(u64, 4), snapshot.global.physical_sends);
    try testing.expect(snapshot.reconcilesExact());

    var alias = try expectSingle(env, harness.view_home, .aaaa, "host.local.example.org.", .refused);
    defer alias.deinit();
    try testing.expectEqual(types.Outcome.blocked, alias.meta.outcome);
}

fn smallBounds(config: *server.Config) !void {
    config.coalescer.max_pending = 1;
    config.coalescer.max_waiters_per_lookup = 1;
    config.limits.max_pending_per_peer = 1;
    config.stats.max_pending = 2;
}

test "F01 cold boot invalid config bounded queues and safe shutdown" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var invalid = env.config;
    try invalid.routes.addDestination("self", .{ .address = ip("127.0.0.1"), .port = 5353 }, false);
    try testing.expectError(error.SelfTarget, invalid.validate());

    var bounded = harness.BoundedAllocator.init(testing.allocator, 4 * 1024 * 1024, 4096);
    const bounded_env = try TestEnv.create(bounded.allocator(), &.{});
    bounded.failNext(1);
    _ = try bounded_env.submit(harness.view_home, 0xc001, .a, "www.example.com.");
    bounded.clearFaults();
    var recovered = try expectSingle(bounded_env, harness.view_home, .a, "www.example.com.", .noerror);
    recovered.deinit();
    bounded_env.destroy();
    try testing.expect(!bounded.hasLeaks());

    const small = try TestEnv.createWith(testing.allocator, &.{}, smallBounds);
    defer small.destroy();
    small.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try small.submit(harness.view_home, 0xc002, .a, "www.example.com."));
    var limited = try expectSingle(small, harness.view_home, .a, "other.example.org.", .servfail);
    defer limited.deinit();
    try testing.expectEqual(types.Outcome.failed, limited.meta.outcome);
    try small.deliverPending();

    const shutdown_env = try TestEnv.create(testing.allocator, &.{});
    defer shutdown_env.destroy();
    shutdown_env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try shutdown_env.submit(harness.view_home, 0xc003, .a, "www.example.com."));
    shutdown_env.driver.shutdown();
    var shutdown_reply = try shutdown_env.pop();
    defer shutdown_reply.deinit();
    try testing.expectEqual(types.ResponseCode.servfail, try responseRcode(&shutdown_reply));
    try testing.expectEqual(server.SubmitStatus.shutting_down, try shutdown_env.submit(harness.view_home, 0xc004, .a, "www.example.com."));
    try shutdown_env.deliverLatePending();
    var after_shutdown = try shutdown_env.driver.statsSnapshot(testing.allocator, shutdown_env.clock.nowBoottime());
    defer after_shutdown.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 0), after_shutdown.pending);
}

test "N03 loop health is rate limited and total packets stay bounded" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    env.transport.reentry = true;
    for (0..2) |index| {
        _ = try env.submit(harness.view_iot, @intCast(0x6100 + index), .a, "loop.iot.home.arpa.");
        env.drain();
    }
    const health = env.driver.healthSnapshot(env.clock.nowBoottime());
    try testing.expect(health.loop_events >= 2);
    try testing.expect(health.health_events_suppressed >= 1);
    try testing.expectEqual(@as(usize, 2), env.cluster.r20.packetCount());
    try testing.expectEqual(@as(u64, 1_000), env.clock.nowBoottime());
    env.transport.reentry = false;
    var recovered = try expectSingle(env, harness.view_iot, .a, "tv.iot.home.arpa.", .noerror);
    defer recovered.deinit();
}

test "F01 blocklist swaps and partial IPv6 failure preserve independent DNS paths" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var before = try expectSingle(env, harness.view_home, .a, "swap.example.org.", .noerror);
    defer before.deinit();
    const compiled = try blocklist.compile(testing.allocator, "swap.example.org\n", .{});
    switch (compiled) {
        .err => return error.BlocklistCompileFailed,
        .ok => |snapshot_value| {
            var snapshot = snapshot_value;
            defer snapshot.deinit();
            switch (env.driver.installBlocklist(snapshot.data())) {
                .installed => {},
                .rejected => return error.BlocklistInstallFailed,
            }
        },
    }
    var blocked = try expectSingle(env, harness.view_home, .a, "swap.example.org.", .refused);
    defer blocked.deinit();
    try testing.expectEqual(types.Outcome.blocked, blocked.meta.outcome);
    const invalid_install = env.driver.installBlocklist(&.{ 0, 1, 2, 3 });
    switch (invalid_install) {
        .installed => return error.ExpectedBlocklistRejection,
        .rejected => {},
    }
    var still_blocked = try expectSingle(env, harness.view_home, .a, "swap.example.org.", .refused);
    defer still_blocked.deinit();

    var config = env.config;
    try config.routes.addDestination("R10V6", .{ .address = ip("fd42:10::1"), .port = 53 }, false);
    try config.routes.allowDestination("home", "R10V6");
    try config.routes.addNativeRoute("home", "R10V6", prefix("fd42:99::/64"), null, true);
    try env.driver.swapConfig(config, env.clock.nowBoottime());
    env.config = config;
    var v6_server = try harness.FakeDnsServer.init(testing.allocator, .{
        .id = harness.server_r10,
        .view = harness.view_home,
        .address = .{ .v6 = .{ 0xfd, 0x42, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        .port = 53,
        .is_router = true,
    }, 16);
    defer v6_server.deinit();
    env.transport.backup_server = &v6_server;
    env.transport.force_timeout = true;
    env.transport.timeout_endpoint = .{ .address = ip("fd42:10::1"), .port = 53 };
    var ptr_name_buf: [128]u8 = undefined;
    const ptr_name = try v6Ptr(&ptr_name_buf, .{ 0xfd, 0x42, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 });
    var v6_failure = try expectSingle(env, harness.view_home, .ptr, ptr_name, .servfail);
    defer v6_failure.deinit();
    try testing.expectEqual(@as(usize, 2), v6_server.packetCount());
    env.transport.force_timeout = false;
    env.transport.timeout_endpoint = null;
    var ipv4_ok = try expectSingle(env, harness.view_home, .a, "printer.home.home.arpa.", .noerror);
    defer ipv4_ok.deinit();
    var public_ok = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer public_ok.deinit();
}

test "CLI validate and explain route paths stay read-only and fail closed" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    try server.validateConfig(&env.config);
    const explanation = try server.explainRoute(&env.config, .{
        .listener_id = 1,
        .source = viewSource(harness.view_home),
        .qname = "tv.iot.home.arpa.",
        .qtype = .a,
    });
    try testing.expectEqual(routes.ResultCode.noerror, explanation.decision.result);
    try testing.expect(explanation.decision.destination.?.endpoint.eql(routeEndpoint(env.cluster.r20.endpoint)));
    const unknown = try server.explainRoute(&env.config, .{
        .listener_id = 1,
        .source = ip("192.168.40.50"),
        .qname = "www.example.com.",
        .qtype = .a,
    });
    try testing.expectEqual(routes.ResultCode.refused, unknown.decision.result);
    try testing.expect(unknown.decision.destination == null);
    try testing.expectEqual(@as(usize, 0), env.cluster.totalPackets());
}

fn appendEdnsOption(out: []u8, pos: *usize, code: u16, value: []const u8) !void {
    if (out.len - pos.* < 4 + value.len) return error.BufferTooSmall;
    put16(out, pos.*, code);
    put16(out, pos.* + 2, @intCast(value.len));
    @memcpy(out[pos.* + 4 .. pos.* + 4 + value.len], value);
    pos.* += 4 + value.len;
}

fn buildEdnsAQuery(out: []u8, id: u16, qname: []const u8, options: []const u8) !usize {
    var len = try harness.buildQuery(out, id, .a, qname);
    if (out.len - len < 11 + options.len) return error.BufferTooSmall;
    put16(out, 10, 1); // ARCOUNT: one OPT record
    out[len] = 0; // root owner name
    len += 1;
    put16(out, len, 41); // OPT
    put16(out, len + 2, 1232); // requester UDP payload size
    put32(out, len + 4, 0);
    put16(out, len + 8, @intCast(options.len));
    len += 10;
    @memcpy(out[len .. len + options.len], options);
    return len + options.len;
}

fn skipQueryName(message: []const u8, pos: usize) !usize {
    var i = pos;
    while (i < message.len) {
        const len = message[i];
        if (len == 0) return i + 1;
        if (len & 0xc0 == 0xc0) {
            if (message.len - i < 2) return error.TruncatedQuery;
            return i + 2;
        }
        if (len & 0xc0 != 0) return error.InvalidQuery;
        const next = i + 1 + len;
        if (next > message.len) return error.TruncatedQuery;
        i = next;
    }
    return error.TruncatedQuery;
}

fn queryOptRdataLen(message: []const u8) !?usize {
    if (message.len < 12) return error.TruncatedQuery;
    const qdcount = get16(message, 4);
    const arcount = get16(message, 10);
    var pos: usize = 12;
    for (0..qdcount) |_| {
        pos = try skipQueryName(message, pos);
        if (message.len - pos < 4) return error.TruncatedQuery;
        pos += 4;
    }
    for (0..arcount) |_| {
        pos = try skipQueryName(message, pos);
        if (message.len - pos < 10) return error.TruncatedQuery;
        const rtype = get16(message, pos);
        const rdlen = get16(message, pos + 8);
        pos += 10;
        if (rdlen > message.len - pos) return error.TruncatedQuery;
        if (rtype == 41) return rdlen;
        pos += rdlen;
    }
    return null;
}

fn submitRawEdns(env: *TestEnv, id: u16, wire: []const u8) !server.SubmitStatus {
    return env.driver.submit(.{
        .listener_id = viewListener(harness.view_home),
        .source = viewSource(harness.view_home),
        .source_port = 53_000 + id,
        .transport = .udp,
        .client_tag = id,
        .wire = wire,
    });
}

test "EDNS cookie and padding are hop-by-hop cache keys; ECS and unknown options stay unshareable" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var query_buf: [512]u8 = undefined;
    var options_buf: [128]u8 = undefined;

    const cookie1 = [_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    const cookie2 = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02 };
    const padding1 = [_]u8{ 0, 0, 0, 0 };
    const padding2 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0 };

    var opt1_len: usize = 0;
    try appendEdnsOption(&options_buf, &opt1_len, 10, &cookie1);
    try appendEdnsOption(&options_buf, &opt1_len, 12, &padding1);
    const q1_len = try buildEdnsAQuery(&query_buf, 0x1001, "www.example.com.", options_buf[0..opt1_len]);
    var q1: [512]u8 = undefined;
    @memcpy(q1[0..q1_len], query_buf[0..q1_len]);
    try testing.expectEqual(server.SubmitStatus.replied, try submitRawEdns(env, 0x1001, q1[0..q1_len]));
    var first = try env.pop();
    defer first.deinit();
    try testing.expectEqual(types.ResponseCode.noerror, try responseRcode(&first));
    try testing.expect(!first.meta.explanation.cached);
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());
    try testing.expectEqual(@as(?usize, 0), try queryOptRdataLen(env.cluster.public.packetAt(0).?.payload()));

    var opt2_len: usize = 0;
    try appendEdnsOption(&options_buf, &opt2_len, 10, &cookie2);
    try appendEdnsOption(&options_buf, &opt2_len, 12, &padding2);
    const q2_len = try buildEdnsAQuery(&query_buf, 0x1002, "WWW.Example.COM.", options_buf[0..opt2_len]);
    var q2: [512]u8 = undefined;
    @memcpy(q2[0..q2_len], query_buf[0..q2_len]);
    try testing.expectEqual(server.SubmitStatus.replied, try submitRawEdns(env, 0x1002, q2[0..q2_len]));
    var second = try env.pop();
    defer second.deinit();
    try testing.expectEqual(types.ResponseCode.noerror, try responseRcode(&second));
    try testing.expect(second.meta.explanation.cached);
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());

    // A second distinct public query with different cookies must coalesce
    // while the first upstream exchange is pending.
    env.clearPackets();
    env.transport.hold_next = true;
    var opt3_len: usize = 0;
    try appendEdnsOption(&options_buf, &opt3_len, 10, &cookie1);
    const c1_len = try buildEdnsAQuery(&query_buf, 0x1003, "coalesce.example.com.", options_buf[0..opt3_len]);
    var c1: [512]u8 = undefined;
    @memcpy(c1[0..c1_len], query_buf[0..c1_len]);
    try testing.expectEqual(server.SubmitStatus.pending, try submitRawEdns(env, 0x1003, c1[0..c1_len]));
    var opt4_len: usize = 0;
    try appendEdnsOption(&options_buf, &opt4_len, 10, &cookie2);
    try appendEdnsOption(&options_buf, &opt4_len, 12, &padding2);
    const c2_len = try buildEdnsAQuery(&query_buf, 0x1004, "Coalesce.Example.Com.", options_buf[0..opt4_len]);
    var c2: [512]u8 = undefined;
    @memcpy(c2[0..c2_len], query_buf[0..c2_len]);
    try testing.expectEqual(server.SubmitStatus.pending, try submitRawEdns(env, 0x1004, c2[0..c2_len]));
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());
    try env.deliverPending();
    var c_reply1 = try env.pop();
    defer c_reply1.deinit();
    var c_reply2 = try env.pop();
    defer c_reply2.deinit();
    try testing.expectEqual(types.ResponseCode.noerror, try responseRcode(&c_reply1));
    try testing.expectEqual(types.ResponseCode.noerror, try responseRcode(&c_reply2));
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());

    // ECS (code 8) and an unknown option remain unmodeled: no cache hit and no
    // upstream coalescing. Hop-by-hop options are still stripped upstream.
    env.clearPackets();
    const ecs = [_]u8{ 0, 1, 0, 24, 192, 168, 10, 0 }; // family 1, source/scope prefix, IPv4
    var opt5_len: usize = 0;
    try appendEdnsOption(&options_buf, &opt5_len, 8, &ecs);
    const e1_len = try buildEdnsAQuery(&query_buf, 0x1005, "ecs.example.com.", options_buf[0..opt5_len]);
    var e1: [512]u8 = undefined;
    @memcpy(e1[0..e1_len], query_buf[0..e1_len]);
    try testing.expectEqual(server.SubmitStatus.replied, try submitRawEdns(env, 0x1005, e1[0..e1_len]));
    var ecs_reply1 = try env.pop();
    defer ecs_reply1.deinit();
    const e2_len = try buildEdnsAQuery(&query_buf, 0x1006, "ecs.example.com.", options_buf[0..opt5_len]);
    var e2: [512]u8 = undefined;
    @memcpy(e2[0..e2_len], query_buf[0..e2_len]);
    try testing.expectEqual(server.SubmitStatus.replied, try submitRawEdns(env, 0x1006, e2[0..e2_len]));
    var ecs_reply2 = try env.pop();
    defer ecs_reply2.deinit();
    try testing.expect(!ecs_reply2.meta.explanation.cached);
    try testing.expectEqual(@as(usize, 2), env.cluster.public.packetCount());
    try testing.expectEqual(@as(?usize, 0), try queryOptRdataLen(env.cluster.public.packetAt(0).?.payload()));

    var opt6_len: usize = 0;
    try appendEdnsOption(&options_buf, &opt6_len, 65001, &.{ 1, 2, 3, 4 });
    const unk1_len = try buildEdnsAQuery(&query_buf, 0x1007, "unknown.example.com.", options_buf[0..opt6_len]);
    var unk1: [512]u8 = undefined;
    @memcpy(unk1[0..unk1_len], query_buf[0..unk1_len]);
    try testing.expectEqual(server.SubmitStatus.replied, try submitRawEdns(env, 0x1007, unk1[0..unk1_len]));
    var unk_reply1 = try env.pop();
    defer unk_reply1.deinit();
    const unk2_len = try buildEdnsAQuery(&query_buf, 0x1008, "unknown.example.com.", options_buf[0..opt6_len]);
    var unk2: [512]u8 = undefined;
    @memcpy(unk2[0..unk2_len], query_buf[0..unk2_len]);
    try testing.expectEqual(server.SubmitStatus.replied, try submitRawEdns(env, 0x1008, unk2[0..unk2_len]));
    var unk_reply2 = try env.pop();
    defer unk_reply2.deinit();
    try testing.expect(!unk_reply2.meta.explanation.cached);
    try testing.expectEqual(@as(usize, 4), env.cluster.public.packetCount());
}

fn responseAnswerTtl(reply: *const server.OwnedReply) !u32 {
    const base: usize = if (reply.meta.transport == .udp) 0 else 2;
    if (reply.bytes.len < base + 12) return error.TruncatedResponse;
    if (get16(reply.bytes, base + 6) == 0) return error.MissingAnswer;
    var pos = base + 12;
    pos = try skipQueryName(reply.bytes, pos);
    if (reply.bytes.len - pos < 4) return error.TruncatedResponse;
    pos += 4;
    pos = try skipQueryName(reply.bytes, pos);
    if (reply.bytes.len - pos < 10) return error.TruncatedResponse;
    return get32(reply.bytes, pos + 4);
}

test "latency histograms use nearest ranks, preserve extremes and cannot wrap" {
    var histogram: timing.Histogram = .{};
    try testing.expectEqualDeep(timing.Summary{}, histogram.summary());
    for (0..51) |ns| histogram.record(ns);
    try testing.expectEqualDeep(timing.Summary{
        .count = 51,
        .min_ns = 0,
        .p50_ns = 25,
        .p95_ns = 48,
        .p99_ns = 50,
        .max_ns = 50,
    }, histogram.summary());

    // At 64 ns the bucket width doubles. Quantiles are bounded above
    // by the observed maximum even when it falls inside the last bucket.
    histogram = .{};
    histogram.record(64);
    histogram.record(66);
    try testing.expectEqual(@as(u64, 65), histogram.summary().p50_ns);
    try testing.expectEqual(@as(u64, 66), histogram.summary().p99_ns);

    const largest = std.math.maxInt(u64);
    histogram = .{};
    histogram.record(largest);
    try testing.expectEqual(largest, histogram.summary().p50_ns);
    // Model a nearly saturated run without iterating 2^64 times.
    histogram.count = largest - 1;
    histogram.buckets[histogram.buckets.len - 1] = largest - 1;
    histogram.record(largest);
    histogram.record(0);
    const saturated = histogram.summary();
    try testing.expectEqual(largest, saturated.count);
    try testing.expectEqual(largest, saturated.min_ns);
    try testing.expectEqual(largest, saturated.p99_ns);
    try testing.expectEqual(largest, saturated.max_ns);
}

test "latency JSON includes every stage and each empty or populated summary" {
    const Fields = struct {
        count: u64,
        min_ns: u64,
        p50_ns: u64,
        p95_ns: u64,
        p99_ns: u64,
        max_ns: u64,
    };
    const Report = struct {
        schema_version: u32,
        clock: []const u8,
        stages: struct {
            decode: Fields,
            policy: Fields,
            cache_lookup: Fields,
            render_encode: Fields,
            sink: Fields,
            total: Fields,
        },
        cached_total: Fields,
        output_drops: u64,
        pending_udp_replies: usize,
        cached_at_or_above_100us: u64,
    };
    var recorder: timing.Recorder = .{};
    recorder.total.record(1234);
    recorder.cached_total.record(1234);
    recorder.output_drops = 3;
    recorder.pending_udp_replies = 2;
    recorder.cached_at_or_above_100us = 1;
    var buffer: [2048]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try recorder.writeJson(&writer);
    const report = try std.json.parseFromSlice(Report, testing.allocator, writer.buffered(), .{});
    defer report.deinit();
    try testing.expectEqual(1, report.value.schema_version);
    try testing.expectEqualStrings("monotonic_ns", report.value.clock);
    const stages = report.value.stages;
    for ([_]Fields{ stages.decode, stages.policy, stages.cache_lookup, stages.render_encode, stages.sink }) |empty| {
        try testing.expectEqualDeep(std.mem.zeroes(Fields), empty);
    }
    try testing.expectEqual(1, stages.total.count);
    try testing.expectEqual(1234, stages.total.p95_ns);
    try testing.expectEqualDeep(stages.total, report.value.cached_total);
    try testing.expectEqual(3, report.value.output_drops);
    try testing.expectEqual(2, report.value.pending_udp_replies);
    try testing.expectEqual(1, report.value.cached_at_or_above_100us);
}

test "cached latency preserves the exact 100 us boundary within a quantile bucket" {
    var recorder: timing.Recorder = .{};
    for ([_]u64{ 99_999, 100_000, 100_001 }) |ns| recorder.recordCached(ns);
    try testing.expectEqual(3, recorder.cached_total.count);
    try testing.expectEqual(2, recorder.cached_at_or_above_100us);
    recorder.cached_total.count = std.math.maxInt(u64);
    recorder.recordCached(200_000);
    try testing.expectEqual(2, recorder.cached_at_or_above_100us);
}

test "latency is opt-in and separates cached rendering, sink work and upstream waits" {
    const Probe = struct {
        ns: u64 = 0,
        sink: server.OutputSink,

        fn now(ptr: ?*anyopaque) u64 {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            self.ns += 10;
            return self.ns;
        }

        fn deliver(ptr: ?*anyopaque, reply: *const server.ClientReply) void {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            self.ns += 1000;
            self.sink.deliver(reply);
        }

        fn slowRefresh(ptr: ?*anyopaque, req: *const server.ExchangeRequest, out: []u8) !usize {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            self.ns += std.time.ns_per_s;
            return customNxdomain(null, req, out);
        }
    };
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    const options = &env.driver.service.options;
    var probe = Probe{ .sink = options.sink };
    options.latency_clock = .{ .ptr = &probe, .now_fn = Probe.now };
    var cold = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer cold.deinit();
    var disabled = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer disabled.deinit();
    try testing.expectEqual(types.Outcome.cached, disabled.meta.outcome);
    try testing.expectEqual(0, probe.ns);

    var recorder: timing.Recorder = .{};
    options.latency = &recorder;
    options.sink = .{ .ptr = &probe, .deliver_fn = Probe.deliver };
    // Identical spelling uses the patcher; changed spelling needs full encoding.
    for ([_][]const u8{ "www.example.com.", "Www.Example.Com." }) |name| {
        var reply = try expectSingle(env, harness.view_home, .a, name, .noerror);
        defer reply.deinit();
        try testing.expectEqual(types.Outcome.cached, reply.meta.outcome);
    }
    for ([_]*const timing.Histogram{ &recorder.decode, &recorder.policy, &recorder.cache_lookup, &recorder.render_encode }) |stage| {
        const summary = stage.summary();
        try testing.expectEqual(2, summary.count);
        try testing.expectEqual(10, summary.min_ns);
        try testing.expectEqual(10, summary.max_ns);
    }
    try testing.expectEqual(2, recorder.sink.count);
    try testing.expectEqual(1010, recorder.sink.summary().max_ns);
    try testing.expectEqual(2, recorder.cached_total.count);
    try testing.expect(recorder.cached_total.summary().min_ns >= 1050);
    try testing.expectEqualDeep(recorder.total.summary(), recorder.cached_total.summary());

    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 99, .a, "tv.iot.home.arpa."));
    const before_wait = recorder.total.summary();
    probe.ns += std.time.ns_per_s;
    try env.deliverPending();
    env.drain();
    try testing.expectEqualDeep(before_wait, recorder.total.summary());
    try testing.expectEqual(2, recorder.cached_total.count);

    // The response is already delivered when a due refresh is dispatched.
    env.clock.elapse(54_001);
    env.transport.custom_fn = Probe.slowRefresh;
    env.transport.custom_ctx = &probe;
    var refreshed = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer refreshed.deinit();
    try testing.expectEqual(types.Outcome.cached, refreshed.meta.outcome);
    try testing.expectEqual(3, recorder.cached_total.count);
    // The slow background refresh was never on the hit's critical path.
    try testing.expectEqual(0, recorder.cached_at_or_above_100us);
    try testing.expect(recorder.total.summary().max_ns >= std.time.ns_per_s);
    try testing.expect(recorder.cached_total.summary().max_ns < std.time.ns_per_s);
}

const QueryCapture = struct {
    events: [4]server.QueryEvent = undefined,
    names: [4][2][types.max_wire_name]u8 = undefined,
    count: usize = 0,

    fn attach(self: *QueryCapture, env: *TestEnv) void {
        env.driver.service.options.query_log = .{ .ptr = self, .emit_fn = emit };
    }

    fn save(buf: []u8, text: []const u8) []const u8 {
        @memcpy(buf[0..text.len], text);
        return buf[0..text.len];
    }

    fn emit(ptr: ?*anyopaque, event: *const server.QueryEvent) void {
        const self: *QueryCapture = @ptrCast(@alignCast(ptr.?));
        const i = self.count;
        self.count += 1;
        if (i >= self.events.len) return;
        self.events[i] = event.*;
        self.events[i].domain = save(&self.names[i][0], event.domain);
        if (event.origin_name) |name| self.events[i].origin_name = save(&self.names[i][1], name);
    }
};

test "query log names denied queries only for a live matching lease" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var log: QueryCapture = .{};
    log.attach(env);
    const guest = viewSource(harness.view_guest);
    var hint = "tablet.guest.home.arpa.".*;
    try env.driver.observeLease(.{
        .view_id = harness.view_guest,
        .listener_id = 1,
        .source = guest,
        .lease_epoch = 7,
        .observed_at_ms = env.clock.nowBoottime(),
        .valid_until_ms = env.clock.nowBoottime() + 25,
        .hostname_hint = &hint,
    });
    @memset(&hint, 'x');
    const cases = [_]struct { source: routes.IpAddress, epoch: u32, advance_ms: u64 = 0, name: ?[]const u8 = null }{
        .{ .source = guest, .epoch = 7, .name = "tablet.guest.home.arpa." },
        .{ .source = ip("192.168.30.51"), .epoch = 7 },
        .{ .source = guest, .epoch = 8 },
        .{ .source = guest, .epoch = 7, .advance_ms = 25 },
    };
    for (cases, 0..) |case, i| {
        env.clock.advanceBoottime(case.advance_ms);
        _ = try env.submitWith("Tv.Iot.Home.Arpa.", .a, .{ .listener_id = 1, .source = case.source, .lease_epoch = case.epoch }, @intCast(i + 1));
        var reply = try env.pop();
        defer reply.deinit();
        try testing.expectEqual(types.ResponseCode.refused, try responseRcode(&reply));
        try testing.expectEqual(i + 1, log.count);
        try testing.expectEqualDeep(server.QueryEvent{
            .source = case.source,
            .origin_name = case.name,
            .qtype = 1,
            .domain = "tv.iot.home.arpa.",
            .outcome = .denied,
            .cache_hit = false,
            .elapsed_ns = 0,
        }, log.events[i]);
    }
    try testing.expectEqual(0, env.cluster.totalPackets());
}

test "query log times each coalesced miss from admission and reports the next hit once" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var log: QueryCapture = .{};
    log.attach(env);
    var latency_ns = harness.FakeClock.init(1_000_000, 0);
    env.driver.service.options.latency_clock = .{ .ptr = &latency_ns, .now_fn = clockNow };
    const a = viewSource(harness.view_home);
    const b = ip("192.168.10.51");
    const name = "www.example.com.";
    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 1, .aaaa, "Www.Example.Com."));
    latency_ns.advanceBoottime(3_001);
    try testing.expectEqual(server.SubmitStatus.pending, try env.submitWith(name, .aaaa, .{ .listener_id = 1, .source = b, .client_tag = 2 }, 2));
    try testing.expectEqual(0, log.count);
    latency_ns.advanceBoottime(7_002);
    try env.deliverPending();
    try testing.expectEqual(2, env.driver.pendingReplies());
    env.drain();
    try testing.expectEqual(2, log.count);
    const leader: usize = if (log.events[0].source.eql(a)) 0 else 1;
    try testing.expectEqualDeep(server.QueryEvent{
        .source = a,
        .qtype = 28,
        .domain = name,
        .outcome = .forwarded,
        .cache_hit = false,
        .elapsed_ns = 10_003,
    }, log.events[leader]);
    try testing.expectEqualDeep(server.QueryEvent{
        .source = b,
        .qtype = 28,
        .domain = name,
        .outcome = .coalesced,
        .cache_hit = false,
        .elapsed_ns = 7_002,
    }, log.events[1 - leader]);

    var hit = try expectSingle(env, harness.view_home, .aaaa, name, .noerror);
    defer hit.deinit();
    try testing.expectEqual(types.Outcome.cached, hit.meta.outcome);
    try testing.expectEqual(1, env.cluster.totalPackets());
    try testing.expectEqual(3, log.count);
    try testing.expectEqualDeep(server.QueryEvent{
        .source = a,
        .qtype = 28,
        .domain = name,
        .outcome = .cached,
        .cache_hit = true,
        .elapsed_ns = 0,
    }, log.events[2]);
}

test "query log records the timeout reply but not malformed input or a canceled waiter" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    var log: QueryCapture = .{};
    log.attach(env);
    const source = viewSource(harness.view_home);
    try testing.expectEqual(server.SubmitStatus.malformed, env.driver.submit(.{ .listener_id = 1, .source = source, .wire = "\x01" }));
    env.transport.hold_next = true;
    const name = "timeout.example.com.";
    try testing.expectEqual(server.SubmitStatus.pending, try env.submit(harness.view_home, 1, .a, name));
    try testing.expectEqual(server.SubmitStatus.pending, try env.submitWith(name, .a, .{
        .listener_id = 1,
        .source = source,
        .client_tag = 2,
        .deadline_ms = env.clock.nowBoottime() + 7,
    }, 2));
    try testing.expect(env.driver.cancelTag(1));
    try expectNoReply(env);
    try testing.expectEqual(0, log.count);
    env.clock.advanceBoottime(7);
    env.driver.tick();
    try env.deliverLatePending();
    var reply = try env.pop();
    defer reply.deinit();
    try testing.expectEqual(types.ResponseCode.servfail, try responseRcode(&reply));
    try testing.expectEqual(1, log.count);
    try testing.expectEqualDeep(server.QueryEvent{
        .source = source,
        .qtype = 1,
        .domain = name,
        .outcome = .failed,
        .cache_hit = false,
        .elapsed_ns = 7 * std.time.ns_per_ms,
    }, log.events[0]);
}

test "query log borrows an authorized PTR hint without logging the enrichment lookup" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    env.config.enrichment_enabled = true;
    try env.driver.swapConfig(env.config, env.clock.nowBoottime());
    var log: QueryCapture = .{};
    log.attach(env);
    var first = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer first.deinit();
    try testing.expectEqual(1, log.count);
    try testing.expect(log.events[0].origin_name == null);
    env.transport.hold_next = true;
    env.driver.tick();
    try env.deliverPending();
    try testing.expectEqual(1, log.count);
    var next = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer next.deinit();
    try testing.expectEqual(2, log.count);
    try testing.expectEqualStrings("tv.home.home.arpa.", log.events[1].origin_name orelse return error.MissingPtrHint);
    try testing.expectEqual(1, env.cluster.r10.packetCount());
    try testing.expectEqual(2, env.cluster.totalPackets());
}

test "C01 cache hit TTL prefetch returns cached wire reply and refreshes before expiry" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();

    var first = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer first.deinit();
    try testing.expectEqual(@as(u32, 60), try responseAnswerTtl(&first));
    env.clearPackets();

    // Move to 9.998% remaining TTL: hit returns immediately and refreshes in
    // the background without producing a second client reply.
    env.clock.elapse(54_001);
    env.transport.hold_next = true;
    try testing.expectEqual(server.SubmitStatus.replied, try env.submit(harness.view_home, 0x4100, .a, "www.example.com."));
    var cached_reply = try env.pop();
    defer cached_reply.deinit();
    try testing.expectEqual(types.ResponseCode.noerror, try responseRcode(&cached_reply));
    try testing.expect(cached_reply.meta.explanation.cached);
    try testing.expectEqual(@as(u32, 6), try responseAnswerTtl(&cached_reply));
    try testing.expectEqual(@as(u16, 0x4100), responseId(&cached_reply));
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());
    try testing.expect(env.transport.pending.active);
    try testing.expectEqual(@as(usize, 0), env.driver.pendingReplies());

    try env.deliverPending();
    try testing.expectEqual(@as(usize, 0), env.driver.pendingReplies());
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());
    env.transport.hold_next = false;

    // Old entry expired at +60s; the prefetched entry is valid for +60s from
    // refresh, and is served from cache without another upstream send.
    env.clock.elapse(6_001);
    try testing.expectEqual(server.SubmitStatus.replied, try env.submit(harness.view_home, 0x4101, .a, "www.example.com."));
    var refreshed = try env.pop();
    defer refreshed.deinit();
    try testing.expect(refreshed.meta.explanation.cached);
    try testing.expectEqual(@as(usize, 1), env.cluster.public.packetCount());
    try testing.expectEqual(@as(u32, 54), try responseAnswerTtl(&refreshed));
}

test "F01 WAN outage leaves router names available and recovery needs no restart" {
    const env = try TestEnv.create(testing.allocator, &.{});
    defer env.destroy();
    env.transport.force_timeout = true;
    env.transport.timeout_endpoint = routeEndpoint(env.cluster.public.endpoint);
    var wan_failed = try expectSingle(env, harness.view_home, .a, "www.example.com.", .servfail);
    defer wan_failed.deinit();
    var router_ok = try expectSingle(env, harness.view_home, .a, "printer.home.home.arpa.", .noerror);
    defer router_ok.deinit();
    env.transport.force_timeout = false;
    env.transport.timeout_endpoint = null;
    const before_retry = env.cluster.public.packetCount();
    env.clock.advanceBoottime(4_999);
    var suppressed = try expectSingle(env, harness.view_home, .a, "www.example.com.", .servfail);
    defer suppressed.deinit();
    try testing.expectEqual(types.Outcome.failed, suppressed.meta.outcome);
    try testing.expect(!suppressed.meta.explanation.cached);
    try testing.expectEqual(before_retry, env.cluster.public.packetCount());
    env.clock.advanceBoottime(1);
    var recovered = try expectSingle(env, harness.view_home, .a, "www.example.com.", .noerror);
    defer recovered.deinit();
    try testing.expectEqual(types.Outcome.forwarded, recovered.meta.outcome);
}
