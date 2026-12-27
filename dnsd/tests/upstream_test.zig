const std = @import("std");
const testing = std.testing;
const upstream = @import("upstream");
const wire = @import("wire");
const types = @import("types");
const tls = @import("tls");
const ng = @import("nghttp2");

// ---------------------------------------------------------------------------
// Deterministic fixtures (no sockets, no public traffic, no real sleeps)
// ---------------------------------------------------------------------------

fn v4(a: u8, b: u8, c: u8, d: u8) types.IpAddress {
    return .{ .v4 = .{ a, b, c, d } };
}

fn v6Loopback() types.IpAddress {
    var bytes: [16]u8 = @splat(0);
    bytes[15] = 1;
    return .{ .v6 = bytes };
}

fn mapped(address: types.IpAddress) types.IpAddress {
    return .{ .v6 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff } ++ address.v4 };
}

fn bootNow() u64 {
    return @intCast(std.Io.Timestamp.now(testing.io, .boot).toMilliseconds());
}

fn be16(bytes: []const u8, offset: usize) u16 {
    return (@as(u16, bytes[offset]) << 8) | @as(u16, bytes[offset + 1]);
}

const FakeClock = struct {
    now_ms: u64 = 0,
    sleeps: [32]u64 = @splat(0),
    sleep_count: usize = 0,

    fn init(start_ms: u64) FakeClock {
        return .{ .now_ms = start_ms };
    }

    fn advance(self: *FakeClock, delta_ms: u64) void {
        self.now_ms +|= delta_ms;
    }

    fn nowFn(ctx: ?*anyopaque) u64 {
        const self: *FakeClock = @ptrCast(@alignCast(ctx.?));
        return self.now_ms;
    }

    fn sleepFn(ctx: ?*anyopaque, ms: u64) void {
        const self: *FakeClock = @ptrCast(@alignCast(ctx.?));
        if (self.sleep_count < self.sleeps.len) {
            self.sleeps[self.sleep_count] = ms;
        }
        self.sleep_count += 1;
        self.now_ms +|= ms;
    }

    fn clock(self: *FakeClock) upstream.Clock {
        return .{ .ctx = self, .now_ms = nowFn, .sleep_ms = sleepFn };
    }
};

const ScriptedRandom = struct {
    txid_calls: usize = 0,
    source_port_calls: usize = 0,

    fn nextTxid(ctx: ?*anyopaque) u16 {
        const self: *ScriptedRandom = @ptrCast(@alignCast(ctx.?));
        self.txid_calls += 1;
        return 0x2000 + @as(u16, @intCast(self.txid_calls));
    }

    fn nextSourcePort(ctx: ?*anyopaque) u16 {
        const self: *ScriptedRandom = @ptrCast(@alignCast(ctx.?));
        self.source_port_calls += 1;
        return 40_000 + @as(u16, @intCast(self.source_port_calls));
    }

    fn entropy(self: *ScriptedRandom) upstream.Entropy {
        return .{ .ctx = self, .next_txid = nextTxid, .next_source_port = nextSourcePort };
    }
};

const Fault = enum {
    none,
    timeout,
    @"unreachable",
    tls_handshake_failed,
    connection_reset,
    ambiguous_write,
    cancel_and_success,
    unsupported_transport,
    malformed_frame,
    wrong_txid,
    wrong_question_name,
    wrong_question_type,
    wrong_question_class,
    zero_question,
    multiple_question,
    not_response,
    wrong_peer_address,
    wrong_peer_port,
    wrong_family,
    stale_received_at,
    future_received_at,
    stale_clock,
    udp_truncated,
    tcp_truncated_flag,
    nxdomain_with_soa,
    nodata_with_soa,
    refused,
    servfail,
    additional_record,
    response_too_large,
    cancel_and_timeout,
};

const Step = struct {
    fault: Fault = .none,
    rcode: u12 = 0,
    edns_version: u8 = 0,
    http_age_sec: u32 = 0,
    soa_ttl: u32 = 300,
    soa_minimum: u32 = 5,
    setup_ms: ?u64 = null,
    advance_ms: u64 = 0,
};

const RecordedRequest = struct {
    endpoint_id: types.EndpointId = types.endpoint_none,
    transport: types.Transport = .udp,
    txid: u16 = 0,
    source_port: u16 = 0,
    started_at_ms: u64 = 0,
    deadline_ms: u64 = 0,
    timeout_ms: u64 = 0,
    payload_len: usize = 0,
    payload_truncated: bool = false,
    bytes: [512]u8 = undefined,

    fn payload(self: *const RecordedRequest) []const u8 {
        return self.bytes[0..@min(self.payload_len, self.bytes.len)];
    }
};

const TestTlsPeer = struct {
    server_name: []const u8 = "dns.test",
    trust_anchor_id: []const u8 = "test-root",

    fn verify(self: *const TestTlsPeer, identity: upstream.TlsIdentity) upstream.TransportError!void {
        if (!std.mem.eql(u8, identity.trust_anchor_id, self.trust_anchor_id)) {
            return error.TlsTrustFailed;
        }
        if (!std.mem.eql(u8, identity.server_name, self.server_name)) {
            return error.TlsHostnameMismatch;
        }
    }
};

const ScriptedTransport = struct {
    clock: *FakeClock,
    allocator: std.mem.Allocator,
    steps: [32]Step = undefined,
    step_count: usize = 0,
    step_index: usize = 0,
    recorded: [32]RecordedRequest = undefined,
    recorded_count: usize = 0,
    tls_peer: TestTlsPeer = .{},
    cancel_flag: ?*upstream.CancelFlag = null,

    fn init(clock: *FakeClock, allocator: std.mem.Allocator) ScriptedTransport {
        return .{ .clock = clock, .allocator = allocator };
    }

    fn addStep(self: *ScriptedTransport, step: Step) void {
        if (self.step_count >= self.steps.len) unreachable;
        self.steps[self.step_count] = step;
        self.step_count += 1;
    }

    fn transport(self: *ScriptedTransport) upstream.Transport {
        return .{ .ctx = self, .exchange = exchangeFn };
    }

    fn recordRequest(self: *ScriptedTransport, request: *const upstream.ExchangeRequest) void {
        if (self.recorded_count >= self.recorded.len) return;
        var entry = RecordedRequest{
            .endpoint_id = request.endpoint.id,
            .transport = request.transport,
            .txid = request.txid,
            .source_port = request.source_port,
            .started_at_ms = request.started_at_ms,
            .deadline_ms = request.deadline_ms,
            .timeout_ms = request.timeout_ms,
            .payload_len = request.payload.len,
        };
        const copy_len = @min(request.payload.len, entry.bytes.len);
        if (copy_len > 0) @memcpy(entry.bytes[0..copy_len], request.payload[0..copy_len]);
        entry.payload_truncated = copy_len != request.payload.len;
        self.recorded[self.recorded_count] = entry;
        self.recorded_count += 1;
    }

    fn queryBytes(request: *const upstream.ExchangeRequest) upstream.TransportError![]const u8 {
        if (!request.transport.isFramed()) return request.payload;
        if (request.payload.len < wire.tcp_length_prefix_len) return error.MalformedFrame;
        const prefix: [2]u8 = request.payload[0..2].*;
        const declared = wire.tcpLengthFromPrefix(prefix);
        if (declared == 0) return error.MalformedFrame;
        if (@as(usize, declared) + wire.tcp_length_prefix_len != request.payload.len) {
            return error.MalformedFrame;
        }
        return request.payload[wire.tcp_length_prefix_len..];
    }

    fn writeMalformed(request: *const upstream.ExchangeRequest, out: []u8) upstream.TransportError!usize {
        if (!request.transport.isFramed()) {
            if (out.len < 3) return error.ResponseTooLarge;
            out[0] = 1;
            out[1] = 2;
            out[2] = 3;
            return 3;
        }
        if (out.len < 5) return error.ResponseTooLarge;
        out[0] = 0;
        out[1] = 3;
        out[2] = 1;
        out[3] = 2;
        out[4] = 3;
        return 5;
    }

    fn exchangeFn(
        ctx: ?*anyopaque,
        request: *const upstream.ExchangeRequest,
        out: []u8,
        info: *upstream.ResponseInfo,
    ) upstream.TransportError!usize {
        const self: *ScriptedTransport = @ptrCast(@alignCast(ctx.?));
        if (upstream.isCancelled(request.cancel)) return error.Cancelled;
        self.recordRequest(request);
        if (self.step_index >= self.step_count) return error.TransportFailure;
        const step = self.steps[self.step_index];
        self.step_index += 1;

        info.from = request.endpoint.bootstrap.address orelse return error.TransportFailure;
        info.port = request.endpoint.bootstrap.port;
        info.received_at_ms = null;
        info.truncated_by_buffer = false;
        info.http_age_sec = step.http_age_sec;

        if (step.fault == .unsupported_transport) return error.UnsupportedTransport;
        if (step.fault == .tls_handshake_failed) return error.TlsHandshakeFailed;
        if (request.transport.isEncrypted()) {
            const identity = request.endpoint.tls orelse return error.TlsHandshakeFailed;
            try self.tls_peer.verify(identity);
        }

        // A transport with only the caller's millisecond clock can report
        // just the setup boundary. Resolver measures the remaining exchange.
        if (step.setup_ms) |setup_ms| {
            self.clock.advance(setup_ms);
            info.telemetry.setup_ns = setup_ms * std.time.ns_per_ms;
        }
        info.submission = .submitted;
        switch (step.fault) {
            .timeout => {
                if (step.advance_ms != 0) self.clock.advance(step.advance_ms);
                return error.Timeout;
            },
            .@"unreachable" => {
                if (step.advance_ms != 0) self.clock.advance(step.advance_ms);
                return error.Unreachable;
            },
            .connection_reset => return error.ConnectionReset,
            .ambiguous_write => {
                info.submission = .ambiguous;
                return error.ConnectionReset;
            },
            .cancel_and_success => if (self.cancel_flag) |flag| {
                flag.store(true, .release);
            },
            .response_too_large => return error.ResponseTooLarge,
            .cancel_and_timeout => {
                if (self.cancel_flag) |flag| flag.store(true, .release);
                return error.Timeout;
            },
            .malformed_frame => return writeMalformed(request, out),
            else => {},
        }

        if (step.fault == .wrong_peer_address) info.from = v4(192, 0, 2, 200);
        if (step.fault == .wrong_peer_port) info.port = request.endpoint.bootstrap.port + 1;
        if (step.fault == .wrong_family) info.from = v6Loopback();
        if (step.fault == .stale_received_at) info.received_at_ms = request.started_at_ms -| 1;
        if (step.fault == .future_received_at) info.received_at_ms = self.clock.now_ms + 1;
        if (step.fault == .stale_clock) {
            self.clock.now_ms = request.deadline_ms +| 1;
            info.received_at_ms = request.deadline_ms;
        }
        if (step.advance_ms != 0 and step.fault != .stale_clock) {
            self.clock.advance(step.advance_ms);
        }
        return self.buildResponse(request, step, out);
    }

    fn buildResponse(
        self: *ScriptedTransport,
        request: *const upstream.ExchangeRequest,
        step: Step,
        out: []u8,
    ) upstream.TransportError!usize {
        const query_bytes = try queryBytes(request);
        var query_msg = wire.decodeMessage(self.allocator, query_bytes) catch return error.MalformedFrame;
        defer query_msg.deinit(self.allocator);
        const question = query_msg.question orelse return error.MalformedFrame;

        var response = wire.Message{
            .header = .{
                .id = query_msg.header.id,
                .flags = wire.flag_qr | wire.flag_ra,
            },
            .question = query_msg.question,
        };
        response.header.setRd(query_msg.header.rd());
        response.header.setCd(query_msg.header.cd());
        if (query_msg.edns) |opt| {
            response.edns = .{
                .udp_payload_size = opt.udp_payload_size,
                .flags = opt.flags,
                .version = step.edns_version,
                .ext_rcode = @intCast(step.rcode >> 4),
                .options = "\x00\x0c\x00\x02\x00\x00",
            };
        }

        var answers: [1]wire.Record = undefined;
        var answer_count: usize = 0;
        var authorities: [1]wire.Record = undefined;
        var authority_count: usize = 0;
        var additionals: [1]wire.Record = undefined;
        var additional_count: usize = 0;

        const truncated = step.fault == .udp_truncated or step.fault == .tcp_truncated_flag;
        const no_answer = truncated or
            step.fault == .zero_question or
            step.fault == .nxdomain_with_soa or
            step.fault == .nodata_with_soa or
            step.fault == .refused or
            step.fault == .servfail or
            step.rcode != 0;
        if (!no_answer) {
            if (question.qtype == wire.type_aaaa) {
                answers[0] = .{
                    .name = question.name,
                    .rtype = wire.type_aaaa,
                    .class = wire.class_in,
                    .ttl = 60,
                    .data = .{ .aaaa = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
                };
            } else {
                answers[0] = .{
                    .name = question.name,
                    .rtype = wire.type_a,
                    .class = wire.class_in,
                    .ttl = 60,
                    .data = .{ .a = .{ 192, 0, 2, 1 } },
                };
            }
            answer_count = 1;
        }

        const soa = wire.Soa{
            .mname = wire.Name.initRoot(),
            .rname = wire.Name.initRoot(),
            .serial = 1,
            .refresh = 2,
            .retry = 3,
            .expire = 4,
            .minimum = step.soa_minimum,
        };
        if (step.fault == .nxdomain_with_soa or step.fault == .nodata_with_soa) {
            authorities[0] = .{
                .name = question.name,
                .rtype = wire.type_soa,
                .class = wire.class_in,
                .ttl = step.soa_ttl,
                .data = .{ .soa = &soa },
            };
            authority_count = 1;
        }
        if (step.fault == .additional_record) {
            additionals[0] = .{
                .name = wire.Name.parse("extra.example.") catch unreachable,
                .rtype = wire.type_a,
                .class = wire.class_in,
                .ttl = 30,
                .data = .{ .a = .{ 192, 0, 2, 99 } },
            };
            additional_count = 1;
        }

        response.answers = answers[0..answer_count];
        response.authorities = authorities[0..authority_count];
        response.additionals = additionals[0..additional_count];

        switch (step.fault) {
            .nxdomain_with_soa => response.header.setRcode(3),
            .refused => response.header.setRcode(5),
            .servfail => response.header.setRcode(2),
            else => response.header.setRcode(@truncate(step.rcode)),
        }
        if (step.fault == .wrong_txid) response.header.id ^= 1;
        if (step.fault == .wrong_question_name) {
            var changed = question;
            const other = wire.Name.parse("other.example.") catch unreachable;
            changed.name = other;
            changed.original_name = other;
            response.question = changed;
        }
        if (step.fault == .wrong_question_type) {
            var changed = question;
            changed.qtype = if (question.qtype == wire.type_a) wire.type_aaaa else wire.type_a;
            response.question = changed;
        }
        if (step.fault == .wrong_question_class) {
            var changed = question;
            changed.qclass = if (question.qclass == wire.class_in) wire.class_ch else wire.class_in;
            response.question = changed;
        }
        if (step.fault == .zero_question) response.question = null;
        if (step.fault == .not_response) response.header.setQr(false);
        if (truncated) response.header.setTc(true);

        const encoded_len = if (!request.transport.isFramed()) blk: {
            break :blk wire.encodeMessageInto(&response, out) catch |err| switch (err) {
                error.NoSpace, error.MessageTooLarge => return error.ResponseTooLarge,
                else => return error.TransportFailure,
            };
        } else blk: {
            var dns_buf: [2048]u8 = undefined;
            const dns_len = wire.encodeMessageInto(&response, &dns_buf) catch return error.TransportFailure;
            break :blk wire.writeTcpFrame(dns_buf[0..dns_len], out) catch |err| switch (err) {
                error.OutputTooSmall, error.FrameTooLarge => return error.ResponseTooLarge,
                else => return error.MalformedFrame,
            };
        };

        if (step.fault == .multiple_question) {
            const offset: usize = if (request.transport.isFramed()) wire.tcp_length_prefix_len else 0;
            out[offset + 4] = 0;
            out[offset + 5] = 2;
        }
        return encoded_len;
    }
};

const TestRig = struct {
    clock: FakeClock = .{},
    random: ScriptedRandom = .{},
    scripted: ScriptedTransport = undefined,
    resolver: upstream.Resolver = undefined,
    out: [4096]u8 = undefined,

    fn init(self: *TestRig, start_ms: u64) void {
        self.clock = FakeClock.init(start_ms);
        self.random = .{};
        self.scripted = ScriptedTransport.init(&self.clock, testing.allocator);
        self.resolver = upstream.Resolver.init(
            self.scripted.transport(),
            self.clock.clock(),
            self.random.entropy(),
        );
    }
};

fn makeEndpoint(
    id: types.EndpointId,
    scope: upstream.EndpointScope,
    transport: types.Transport,
    address: types.IpAddress,
    port: u16,
) upstream.EndpointConfig {
    return .{
        .id = id,
        .scope = scope,
        .transport = transport,
        .bootstrap = .{ .address = address, .port = port },
    };
}

fn makeServer(
    id: types.EndpointId,
    view: types.ViewId,
    scope: upstream.EndpointScope,
    transport: types.Transport,
    address: types.IpAddress,
    port: u16,
) upstream.ServerConfig {
    return .{
        .endpoint = makeEndpoint(id, scope, transport, address, port),
        .view = view,
    };
}

fn makeTlsServer(
    id: types.EndpointId,
    view: types.ViewId,
    address: types.IpAddress,
    port: u16,
    server_name: []const u8,
    trust_anchor_id: []const u8,
) upstream.ServerConfig {
    var server = makeServer(id, view, .public_recursive, .tls, address, port);
    server.endpoint.tls = .{
        .server_name = server_name,
        .trust_anchor_id = trust_anchor_id,
    };
    return server;
}

fn basicRequest(
    view: types.ViewId,
    primary: *const upstream.ServerConfig,
    name: []const u8,
) upstream.ResolveRequest {
    return .{
        .view = view,
        .query = .{ .name = name },
        .primary = primary,
        .timeout_ms = 1000,
    };
}

fn expectReject(expected: upstream.Error, result: upstream.Error!upstream.ValidatedResponse) !void {
    if (result) |response| {
        _ = response;
        return error.ExpectedUpstreamRejection;
    } else |err| {
        try testing.expect(err == expected);
    }
}

fn expectNoSends(rig: *const TestRig) !void {
    try testing.expectEqual(@as(usize, 0), rig.scripted.recorded_count);
}

fn routerServer(id: types.EndpointId, view: types.ViewId, octet: u8) upstream.ServerConfig {
    return makeServer(id, view, .lan_router, .udp, v4(192, 168, octet, 1), 53);
}

fn publicUdpServer(id: types.EndpointId, view: types.ViewId) upstream.ServerConfig {
    var server = makeServer(id, view, .public_recursive, .udp, v4(203, 0, 113, 53), 53);
    server.endpoint.allow_public_plaintext = true;
    return server;
}

// ---------------------------------------------------------------------------
// N08: response integrity and transport fallback
// ---------------------------------------------------------------------------

test "N08 wrong transaction question peer family and stale replies are rejected" {
    const Case = struct { fault: Fault, expected: upstream.Error };
    const cases = [_]Case{
        .{ .fault = .wrong_txid, .expected = error.WrongTransactionId },
        .{ .fault = .wrong_question_name, .expected = error.WrongQuestion },
        .{ .fault = .wrong_question_type, .expected = error.WrongQuestion },
        .{ .fault = .wrong_question_class, .expected = error.WrongQuestion },
        .{ .fault = .zero_question, .expected = error.WrongQuestion },
        .{ .fault = .multiple_question, .expected = error.WrongQuestion },
        .{ .fault = .wrong_peer_address, .expected = error.WrongPeer },
        .{ .fault = .wrong_peer_port, .expected = error.WrongPeer },
        .{ .fault = .wrong_family, .expected = error.WrongFamily },
        .{ .fault = .stale_received_at, .expected = error.StaleResponse },
        .{ .fault = .future_received_at, .expected = error.StaleResponse },
        .{ .fault = .stale_clock, .expected = error.StaleResponse },
        .{ .fault = .malformed_frame, .expected = error.MalformedResponse },
        .{ .fault = .not_response, .expected = error.NotAResponse },
        .{ .fault = .response_too_large, .expected = error.ResponseTooLarge },
    };

    for (cases) |case| {
        var rig = TestRig{};
        rig.init(1000);
        rig.resolver.limits.max_attempts_per_server = 1;
        rig.resolver.limits.max_total_attempts = 1;
        rig.scripted.addStep(.{ .fault = case.fault });
        var primary = publicUdpServer(4, 10);
        var request = basicRequest(10, &primary, "www.example.com.");
        try expectReject(case.expected, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
    }
}

test "N08 audit-F24 setup and DNS timings exclude retry backoff and reset on pre-send cancellation" {
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.limits.backoff_base_ms = 31;
    rig.scripted.addStep(.{ .fault = .timeout, .setup_ms = 3, .advance_ms = 7 });
    rig.scripted.addStep(.{ .setup_ms = 5, .advance_ms = 11 });
    const primary = encryptedServer(.tls);
    var request = basicRequest(10, &primary, "x.");
    var history: upstream.AttemptHistory = .{};
    request.attempt_history = &history;
    const response = try rig.resolver.exchange(testing.allocator, &request, &rig.out);
    try testing.expectEqual(@as(u64, 57), response.elapsed_ms);
    const attempts = history.items();
    try testing.expectEqual(@as(usize, 2), attempts.len);
    try testing.expectEqual(@as(?u64, 3 * std.time.ns_per_ms), attempts[0].telemetry.setup_ns);
    try testing.expectEqual(@as(?u64, 7 * std.time.ns_per_ms), attempts[0].telemetry.dns_exchange_ns);
    try testing.expectEqual(@as(?u64, 5 * std.time.ns_per_ms), response.telemetry.setup_ns);
    try testing.expectEqual(@as(?u64, 11 * std.time.ns_per_ms), response.telemetry.dns_exchange_ns);
    try testing.expectEqualDeep(attempts[1].telemetry, response.telemetry);

    var cancelled = upstream.CancelFlag.init(true);
    request.cancel = &cancelled;
    try expectReject(error.Cancelled, rig.resolver.exchange(testing.allocator, &request, &rig.out));
    try testing.expectEqual(@as(usize, 0), history.items().len);
    try testing.expectEqual(@as(usize, 2), rig.scripted.recorded_count);
}

test "N08 audit-F24 attempt history retains the entire bounded failure path across failover" {
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.limits.max_attempts_per_server = upstream.max_attempts_per_server_cap;
    rig.resolver.limits.max_total_attempts = upstream.max_total_attempts_cap;
    rig.resolver.limits.backoff_base_ms = 0;
    const primary = encryptedServer(.doh);
    var backup = encryptedServer(.tls);
    backup.endpoint.id = 5;
    backup.authorized_failover = true;
    var request = basicRequest(10, &primary, "x.");
    request.failover = &.{&backup};
    var history: upstream.AttemptHistory = .{};
    request.attempt_history = &history;
    for (0..upstream.max_total_attempts_cap) |_| {
        rig.scripted.addStep(.{ .fault = .timeout, .setup_ms = 1, .advance_ms = 2 });
    }
    try expectReject(error.UpstreamTimeout, rig.resolver.exchange(testing.allocator, &request, &rig.out));
    try testing.expectEqual(@as(usize, upstream.max_total_attempts_cap), history.items().len);
    for (history.items(), 0..) |sample, index| {
        const transport: types.Transport = if (index < upstream.max_attempts_per_server_cap) .doh else .tls;
        try testing.expectEqual(transport, sample.transport);
        try testing.expectEqual(@as(?u64, 2 * std.time.ns_per_ms), sample.telemetry.dns_exchange_ns);
    }
}

test "N08 truncated UDP response retries over TCP on same route with wire framing" {
    var rig = TestRig{};
    rig.init(1000);
    rig.scripted.addStep(.{ .fault = .udp_truncated, .setup_ms = 0, .advance_ms = 2 });
    rig.scripted.addStep(.{ .setup_ms = 4, .advance_ms = 9 });
    var primary = routerServer(1, 10, 10);
    var request = basicRequest(10, &primary, "tv.home.home.arpa.");
    var history: upstream.AttemptHistory = .{};
    request.attempt_history = &history;

    const response = try rig.resolver.exchange(testing.allocator, &request, rig.out[0..]);
    try testing.expect(response.transport == .tcp);
    try testing.expectEqual(@as(u8, 2), response.attempts);
    const attempts = history.items();
    try testing.expectEqual(@as(usize, 2), attempts.len);
    try testing.expectEqual(types.Transport.udp, attempts[0].transport);
    try testing.expectEqual(@as(?u64, 2 * std.time.ns_per_ms), attempts[0].telemetry.dns_exchange_ns);
    try testing.expectEqual(types.Transport.tcp, attempts[1].transport);
    try testing.expectEqual(@as(?u64, 4 * std.time.ns_per_ms), attempts[1].telemetry.setup_ns);
    try testing.expectEqual(@as(?u64, 9 * std.time.ns_per_ms), attempts[1].telemetry.dns_exchange_ns);
    try testing.expectEqualDeep(attempts[1].telemetry, response.telemetry);
    try testing.expectEqual(@as(usize, 2), rig.scripted.recorded_count);
    try testing.expectEqual(@as(usize, 2), rig.random.txid_calls);
    try testing.expectEqual(@as(usize, 2), rig.random.source_port_calls);

    const first = &rig.scripted.recorded[0];
    const second = &rig.scripted.recorded[1];
    try testing.expect(first.transport == .udp);
    try testing.expect(second.transport == .tcp);
    try testing.expectEqual(first.endpoint_id, second.endpoint_id);
    try testing.expect(first.txid != second.txid);
    try testing.expect(first.source_port != second.source_port);
    try testing.expectEqual(first.txid, be16(first.payload(), 0));
    try testing.expectEqual(second.txid, be16(second.payload(), wire.tcp_length_prefix_len));

    const second_payload = second.payload();
    const prefix: [2]u8 = second_payload[0..2].*;
    try testing.expectEqual(@as(usize, wire.tcpLengthFromPrefix(prefix)) + wire.tcp_length_prefix_len, second_payload.len);
    try testing.expectEqual(second.txid, be16(response.wire, 0));
    try testing.expect(response.responseClass() == .answer);
    try testing.expectEqual(@as(usize, 0), rig.clock.sleep_count);
}

test "N08 truncated TCP response is rejected without accepting partial payload" {
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.limits.max_attempts_per_server = 1;
    rig.resolver.limits.max_total_attempts = 1;
    rig.scripted.addStep(.{ .fault = .tcp_truncated_flag });
    var primary = makeServer(1, 10, .lan_router, .tcp, v4(192, 168, 10, 1), 53);
    var request = basicRequest(10, &primary, "tv.home.home.arpa.");
    try expectReject(error.TruncatedTcpResponse, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
    try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
}

test "N08 mixed-case question matches canonical response question" {
    var rig = TestRig{};
    rig.init(1000);
    rig.scripted.addStep(.{});
    var primary = publicUdpServer(4, 10);
    var request = basicRequest(10, &primary, "WWW.Example.COM.");
    const response = try rig.resolver.exchange(testing.allocator, &request, rig.out[0..]);
    try testing.expect(response.responseClass() == .answer);
    try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
}

test "N08 unrelated additional records are excluded from cache payload" {
    var rig = TestRig{};
    rig.init(1000);
    rig.scripted.addStep(.{ .fault = .additional_record });
    var primary = publicUdpServer(4, 10);
    var request = basicRequest(10, &primary, "www.example.com.");
    const response = try rig.resolver.exchange(testing.allocator, &request, rig.out[0..]);
    try testing.expectEqual(@as(u16, 1), response.answer_count);
    try testing.expectEqual(@as(u16, 1), response.additional_count);

    var original = try wire.decodeMessage(testing.allocator, response.wire);
    defer original.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), original.additionals.len);

    var cache_buf: [4096]u8 = undefined;
    const cache_len = try response.encodeCacheable(testing.allocator, cache_buf[0..]);
    var cached = try wire.decodeMessage(testing.allocator, cache_buf[0..cache_len]);
    defer cached.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), cached.answers.len);
    try testing.expectEqual(@as(usize, 0), cached.additionals.len);
    try testing.expect(cached.edns == null);
    try testing.expectEqual(original.header.id, cached.header.id);
    try testing.expectEqual(original.question.?.qtype, cached.question.?.qtype);
}

test "N08 audit-F02 LAN-only primary and backup reject invalid unicast and mapped self before send" {
    const ula: types.IpAddress = .{ .v6 = .{ 0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
    const multicast: types.IpAddress = .{ .v6 = .{ 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
    const invalid = [_]types.IpAddress{
        v4(198, 51, 100, 1),            mapped(v4(198, 51, 100, 1)), v4(224, 0, 0, 1),     multicast,
        v4(255, 255, 255, 255),         v4(0, 0, 0, 0),              .{ .v6 = @splat(0) }, mapped(v4(0, 0, 0, 0)),
        mapped(v4(255, 255, 255, 255)), mapped(v4(224, 0, 0, 1)),    v4(192, 168, 1, 255), v4(172, 32, 0, 1),
        v4(100, 128, 0, 1),
    };
    var rig = TestRig{};
    rig.init(1000);
    const primary = routerServer(1, 10, 10);
    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    var lock: std.Io.RwLock = .init;
    var system = upstream.SystemTransport.init(testing.io, testing.allocator, "test-root", &bundle, &lock);
    defer system.deinit();
    for (invalid) |addr| {
        try testing.expect(!upstream.isLanAddress(addr));
        for ([_]types.Transport{ .udp, .tcp }) |transport| {
            var backup = makeServer(2, 10, .lan_router, transport, addr, 53);
            backup.authorized_failover = true;
            var req = basicRequest(10, &primary, "ptr.home.arpa.");
            req.failover = &.{&backup};
            const result = rig.resolver.exchange(testing.allocator, &req, &rig.out);
            if (result) |_| return error.UnexpectedAnswer else |err| {
                try testing.expect(err == error.LanRouterAddressRequired or err == error.InvalidEndpoint);
            }
            // Even bypassing Resolver must not initialize a socket backend.
            // The expired deadline is a second barrier against real egress.
            var info = upstream.ResponseInfo{ .submission = .submitted };
            try testing.expectError(error.TransportFailure, system.exchange(&.{
                .endpoint = backup.endpoint,
                .transport = transport,
                .payload = &.{},
                .txid = 0,
                .source_port = 0,
                .started_at_ms = 0,
                .deadline_ms = 0,
                .timeout_ms = 0,
            }, &rig.out, &info));
            try testing.expectEqual(upstream.Submission.unsent, info.submission);
        }
    }
    try testing.expect(system.ioProbe() == null);
    const lan = v4(192, 168, 10, 1);
    for ([_]types.IpAddress{ lan, mapped(lan) }) |addr| {
        const alias = if (addr.isV4()) mapped(lan) else lan;
        const target = makeServer(2, 10, .lan_router, .udp, addr, 53);
        rig.resolver.self_exclusions = .{ .listeners = &.{.{ .address = alias, .port = 53 }} };
        const req = basicRequest(10, &target, "ptr.home.arpa.");
        try expectReject(error.SelfBootstrapForbidden, rig.resolver.exchange(testing.allocator, &req, &rig.out));
        rig.resolver.self_exclusions = .{ .local_addresses = &.{alias} };
        try expectReject(error.SelfBootstrapForbidden, rig.resolver.exchange(testing.allocator, &req, &rig.out));
    }
    try expectNoSends(&rig);
    rig.resolver.self_exclusions = .{};
    for ([_]types.IpAddress{ lan, ula, v6Loopback(), v4(127, 0, 0, 1), v4(10, 0, 0, 1), v4(172, 31, 0, 1), v4(169, 254, 1, 1), v4(100, 64, 0, 1) }) |addr| {
        try testing.expect(upstream.isLanAddress(addr));
        const target = makeServer(2, 10, .lan_router, .udp, addr, 53);
        const req = basicRequest(10, &target, "printer.home.arpa.");
        rig.scripted.addStep(.{ .fault = .udp_truncated });
        rig.scripted.addStep(.{});
        const answer = try rig.resolver.exchange(testing.allocator, &req, &rig.out);
        try testing.expect(answer.from.eql(addr));
        try testing.expectEqual(types.Transport.tcp, answer.transport);
    }
}

test "N08 audit-F06 cacheable relocation rewrites moved targets but preserves opaque bytes" {
    const question = "\x01x\x00\x00\x0f\x00\x01";
    const timers = "\x80\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x3c";
    // ns.x. starts at 32; compression moves it to 31. The SOA MNAME
    // moves from 83 to 78 and RNAME references that moving target.
    const packet = "\x20\x01\x81\xa0\x00\x01\x00\x03\x00\x01\x00\x01" ++ question ++
        "\x01x\x00\x00\x02\x00\x01\x00\x00\x00\x3c\x00\x06\x02ns\x01x\x00" ++
        "\x01x\x00\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x04\x00\x0a\xc0\x20" ++
        "\x01x\x00\xff\x00\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x0c" ++
        "\x01x\x00\x00\x06\x00\x01\x00\x00\x00\x78\x00\x1e\x01a\x01b\xc0\x20\x01r\xc0\x53" ++ timers ++
        "\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00";
    const expected = "\x20\x01\x81\x80\x00\x01\x00\x03\x00\x01\x00\x00" ++ question ++
        "\xc0\x0c\x00\x02\x00\x01\x00\x00\x00\x3c\x00\x05\x02ns\xc0\x0c" ++
        "\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x04\x00\x0a\xc0\x1f" ++
        "\xc0\x0c\xff\x00\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x0c" ++
        "\xc0\x0c\x00\x06\x00\x01\x00\x00\x00\x78\x00\x1e\x01a\x01b\xc0\x1f\x01r\xc0\x4e" ++ timers;
    var out: [256]u8 = undefined;
    const response = upstream.ValidatedResponse{ .wire = packet };
    const len = try response.encodeCacheable(testing.allocator, &out);
    try testing.expectEqualSlices(u8, expected, out[0..len]);
    var broken = packet.*;
    broken[54] = 0x53; // forward pointer in MX
    const invalid = upstream.ValidatedResponse{ .wire = &broken };
    try testing.expectError(error.MalformedResponse, invalid.encodeCacheable(testing.allocator, &out));
}

test "N08 legacy RP pointer prevents cache encoding in every section" {
    // In this ANY response the literal owner puts ns.x. at 32. Re-encoding
    // it as c00c moves ns.x. to 31, so c020 would land on the 'n' instead.
    var packet = ("\x20\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" ++
        "\x01x\x00\x00\xff\x00\x01" ++
        "\x01x\x00\x00\x02\x00\x01\x00\x00\x00\x3c\x00\x06\x02ns\x01x\x00" ++
        "\xc0\x0c\x00\x11\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x20\xc0\x0c").*;
    var out: [128]u8 = undefined;
    for ([_]usize{ 7, 9, 11 }) |count| {
        packet[count] += 1;
        const response = upstream.ValidatedResponse{ .wire = &packet };
        try testing.expectError(error.UncacheableResponse, response.encodeCacheable(testing.allocator, &out));
        packet[count] -= 1;
    }
}

test "N08 audit-F09 full extended status survives validation but never becomes cacheable base status" {
    for ([_]types.Transport{ .udp, .tcp, .doh }) |transport| {
        var rig = TestRig{};
        rig.init(1000);
        var primary = if (transport == .doh) encryptedServer(.doh) else routerServer(1, 10, 10);
        primary.endpoint.transport = transport;
        var request = basicRequest(10, &primary, "MiXeD.example.");
        request.query.cd = true;
        request.query.edns = .{ .udp_payload_size = 1232, .flags = wire.edns_flag_do | 1, .options = "\x00\x0a\x00\x08abcdefgh\x00\x0c\x00\x00" };
        for ([_]u8{ 1, 255 }) |version| {
            request.query.edns.?.version = version;
            try expectReject(error.InvalidQuery, rig.resolver.exchange(testing.allocator, &request, &rig.out));
        }
        request.query.edns.?.version = 0;
        request.query.qclass = wire.class_ch;
        try expectReject(error.InvalidQuery, rig.resolver.exchange(testing.allocator, &request, &rig.out));
        request.query.qclass = wire.class_in;
        for ([_]u16{ 0, wire.type_opt, 249, 250, 251, 252, 253, 254, 65535 }) |qtype| {
            request.query.qtype = qtype;
            try expectReject(error.InvalidQuery, rig.resolver.exchange(testing.allocator, &request, &rig.out));
        }
        try expectNoSends(&rig);
        request.query.qtype = wire.type_a;
        const valid_options = request.query.edns.?.options;
        request.query.edns.?.options = "\x00\x0c\x00\x02\x00";
        try expectReject(error.InvalidQuery, rig.resolver.exchange(testing.allocator, &request, &rig.out));
        try expectNoSends(&rig);
        request.query.edns.?.options = valid_options;
        for ([_]u12{ 16, 19, 23, 4095 }) |code| {
            for ([_]Fault{ .none, .nodata_with_soa }) |fault| {
                rig.scripted.addStep(.{ .fault = fault, .rcode = code });
                const response = try rig.resolver.exchange(testing.allocator, &request, &rig.out);
                try testing.expectEqual(code, response.rcode_raw);
                try testing.expectEqual(code, response.fullRcode().toU12());
                try testing.expectEqual(types.ResponseCode.servfail, response.rcode);
                try testing.expectEqual(upstream.ResponseClass.other, response.responseClass());
                try testing.expect(response.edns_present);
                try testing.expectEqual(@as(u8, @intCast(code >> 4)), response.edns.?.ext_rcode);
                try testing.expectEqual(@as(u8, 0), response.edns.?.version);
                try testing.expectEqual(wire.edns_flag_do, response.edns.?.flags);
                try testing.expectEqual(@as(usize, 0), response.edns.?.options.len);
                var cache_buf: [512]u8 = undefined;
                try testing.expectError(error.UncacheableResponse, response.encodeCacheable(testing.allocator, &cache_buf));
            }
        }
        const sent = rig.scripted.recorded[0].payload();
        const offset: usize = if (transport.isFramed()) 2 else 0;
        var msg = try wire.decodeQuery(testing.allocator, sent[offset..]);
        defer msg.deinit(testing.allocator);
        try testing.expectEqualStrings(request.query.name, msg.question.?.original_name.asSlice());
        try testing.expect(msg.header.cd() and !msg.header.ad());
        try testing.expectEqual(wire.edns_flag_do, msg.edns.?.flags);
        try testing.expectEqual(@as(usize, 0), msg.edns.?.options.len);
        rig.scripted.addStep(.{ .edns_version = 1 });
        try expectReject(error.MalformedResponse, rig.resolver.exchange(testing.allocator, &request, &rig.out));
    }
}

test "N04 audit-F12 DoH carries unaged wire and ages positive and negative cache material once" {
    var rig = TestRig{};
    rig.init(1000);
    const primary = encryptedServer(.doh);
    var request = basicRequest(10, &primary, "MiXeD.example.");
    request.query.edns = .{ .udp_payload_size = 1232, .flags = wire.edns_flag_do };
    for ([_]u32{ 0, 55, 60, 61, std.math.maxInt(u32) }) |age| {
        for ([_]Fault{ .none, .nodata_with_soa, .nxdomain_with_soa }) |fault| {
            const ttl: u32 = if (fault == .nodata_with_soa) 120 else 60;
            const minimum: u32 = 180 - ttl;
            rig.scripted.addStep(.{ .fault = fault, .soa_ttl = ttl, .soa_minimum = minimum, .http_age_sec = age });
            const response = try rig.resolver.exchange(testing.allocator, &request, &rig.out);
            try testing.expectEqual(age, response.http_age_sec);
            try testing.expectEqual(@as(u64, 0), response.elapsed_ms);
            var buf: [512]u8 = undefined;
            const len = try response.encodeCacheable(testing.allocator, &buf);
            var decoded = try wire.decodeMessage(testing.allocator, response.wire);
            defer decoded.deinit(testing.allocator);
            const raw = if (fault == .none) decoded.answers else decoded.authorities;
            try testing.expectEqual(ttl, raw[0].ttl);
            try testing.expectEqual(wire.edns_flag_do, decoded.edns.?.flags);
            var cache = try wire.decodeMessage(testing.allocator, buf[0..len]);
            defer cache.deinit(testing.allocator);
            const aged = if (fault == .none) cache.answers else cache.authorities;
            try testing.expectEqual(@as(u32, 60) -| age, aged[0].ttl);
            if (fault != .none) try testing.expectEqual(minimum, (try aged[0].soa()).minimum);
        }
    }
}

// ---------------------------------------------------------------------------
// N04: negative/failure answers, budgets and authorized failover
// ---------------------------------------------------------------------------

test "N04 NXDOMAIN NODATA and REFUSED preserve rcode authority and TTL" {
    const Case = struct { fault: Fault, class: upstream.ResponseClass, rcode: u4, authority: u16 };
    const cases = [_]Case{
        .{ .fault = .nxdomain_with_soa, .class = .nxdomain, .rcode = 3, .authority = 1 },
        .{ .fault = .nodata_with_soa, .class = .nodata, .rcode = 0, .authority = 1 },
        .{ .fault = .refused, .class = .refused, .rcode = 5, .authority = 0 },
    };
    for (cases) |case| {
        var rig = TestRig{};
        rig.init(1000);
        rig.scripted.addStep(.{ .fault = case.fault });
        var primary = routerServer(1, 10, 10);
        var request = basicRequest(10, &primary, "missing.home.home.arpa.");
        const response = try rig.resolver.exchange(testing.allocator, &request, rig.out[0..]);
        try testing.expect(response.responseClass() == case.class);
        try testing.expectEqual(@as(u12, case.rcode), response.rcode_raw);
        try testing.expectEqual(case.authority, response.authority_count);
        try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);

        var decoded = try wire.decodeMessage(testing.allocator, response.wire);
        defer decoded.deinit(testing.allocator);
        try testing.expectEqual(case.rcode, decoded.header.rcode());
        if (case.authority != 0) {
            try testing.expectEqual(@as(usize, 1), decoded.authorities.len);
            try testing.expectEqual(@as(u16, 6), decoded.authorities[0].rtype);
            try testing.expectEqual(@as(u32, 300), decoded.authorities[0].ttl);
        }

        var cache_buf: [4096]u8 = undefined;
        const cache_len = try response.encodeCacheable(testing.allocator, cache_buf[0..]);
        var cached = try wire.decodeMessage(testing.allocator, cache_buf[0..cache_len]);
        defer cached.deinit(testing.allocator);
        try testing.expectEqual(case.authority, @as(u16, @intCast(cached.authorities.len)));
        if (case.authority != 0) {
            try testing.expectEqual(@as(u32, 5), cached.authorities[0].ttl);
            try testing.expectEqual(@as(u32, 5), (try cached.authorities[0].soa()).minimum);
        }
    }
}

test "N04 unreachable and exhausted retry budget produce SERVFAIL not NXDOMAIN" {
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.limits.max_attempts_per_server = 2;
    rig.resolver.limits.max_total_attempts = 2;
    rig.resolver.limits.attempt_timeout_ms = 50;
    rig.resolver.limits.backoff_base_ms = 10;
    rig.resolver.limits.backoff_max_ms = 20;
    rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 50 });
    rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 50 });
    var primary = routerServer(1, 10, 10);
    var request = basicRequest(10, &primary, "printer.home.home.arpa.");
    try expectReject(error.UpstreamTimeout, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
    try testing.expectEqual(@as(usize, 2), rig.scripted.recorded_count);
    try testing.expectEqual(@as(usize, 1), rig.clock.sleep_count);
    try testing.expect(rig.clock.sleeps[0] <= 20);
    try testing.expect(upstream.classifyFailure(error.UpstreamTimeout) == .temporary);
    try testing.expect(upstream.serverResultForFailure(error.UpstreamTimeout) == .servfail);
    try testing.expect(upstream.serverResultForFailure(error.AttemptBudgetExhausted) == .servfail);
    try testing.expect(upstream.serverResultForFailure(error.UpstreamTimeout) != .nxdomain);

    var unreachable_rig = TestRig{};
    unreachable_rig.init(1000);
    unreachable_rig.resolver.limits.max_attempts_per_server = 1;
    unreachable_rig.resolver.limits.max_total_attempts = 1;
    unreachable_rig.scripted.addStep(.{ .fault = .@"unreachable" });
    var unreachable_request = basicRequest(10, &primary, "printer.home.home.arpa.");
    try expectReject(error.UpstreamUnreachable, unreachable_rig.resolver.exchange(testing.allocator, &unreachable_request, unreachable_rig.out[0..]));
    try testing.expectEqual(@as(usize, 1), unreachable_rig.scripted.recorded_count);
    try testing.expect(upstream.serverResultForFailure(error.UpstreamUnreachable) == .servfail);

    var deadline_rig = TestRig{};
    deadline_rig.init(1000);
    deadline_rig.resolver.limits.max_attempts_per_server = 2;
    deadline_rig.resolver.limits.max_total_attempts = 4;
    deadline_rig.resolver.limits.attempt_timeout_ms = 25;
    deadline_rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 70 });
    var deadline_request = basicRequest(10, &primary, "printer.home.home.arpa.");
    deadline_request.timeout_ms = 60;
    try expectReject(error.DeadlineExceeded, deadline_rig.resolver.exchange(testing.allocator, &deadline_request, deadline_rig.out[0..]));
    try testing.expectEqual(@as(usize, 1), deadline_rig.scripted.recorded_count);
    try testing.expect(upstream.serverResultForFailure(error.DeadlineExceeded) == .servfail);

    // The same absolute deadline also bounds failover; it is never reset per server.
    var failover_rig = TestRig{};
    failover_rig.init(1000);
    failover_rig.resolver.limits.max_attempts_per_server = 1;
    failover_rig.resolver.limits.max_total_attempts = 4;
    failover_rig.resolver.limits.attempt_timeout_ms = 20;
    failover_rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 40 });
    failover_rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 40 });
    var failover_primary = routerServer(1, 10, 10);
    var failover_backup = makeServer(2, 10, .lan_router, .udp, v4(192, 168, 10, 2), 53);
    failover_backup.authorized_failover = true;
    var failover_targets = [_]*const upstream.ServerConfig{&failover_backup};
    var failover_request = basicRequest(10, &failover_primary, "printer.home.home.arpa.");
    failover_request.failover = failover_targets[0..];
    failover_request.timeout_ms = 60;
    try expectReject(error.DeadlineExceeded, failover_rig.resolver.exchange(testing.allocator, &failover_request, failover_rig.out[0..]));
    try testing.expectEqual(@as(usize, 2), failover_rig.scripted.recorded_count);
}

test "N04 failover uses only explicitly authorized same-view route servers" {
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.limits.max_attempts_per_server = 1;
    rig.resolver.limits.max_total_attempts = 2;
    rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 1 });
    rig.scripted.addStep(.{});
    var primary = routerServer(1, 10, 10);
    var backup = makeServer(2, 10, .lan_router, .udp, v4(192, 168, 10, 2), 53);
    backup.authorized_failover = true;
    var failovers = [_]*const upstream.ServerConfig{&backup};
    var request = basicRequest(10, &primary, "printer.home.home.arpa.");
    request.failover = failovers[0..];

    const response = try rig.resolver.exchange(testing.allocator, &request, rig.out[0..]);
    try testing.expectEqual(@as(types.EndpointId, 2), response.endpoint_id);
    try testing.expectEqual(@as(u8, 2), response.attempts);
    try testing.expectEqual(@as(usize, 2), rig.scripted.recorded_count);
    try testing.expectEqual(@as(types.EndpointId, 1), rig.scripted.recorded[0].endpoint_id);
    try testing.expectEqual(@as(types.EndpointId, 2), rig.scripted.recorded[1].endpoint_id);
    try testing.expectEqual(@as(usize, 0), rig.clock.sleep_count);
}

test "N04 unauthorized failover and protected public fallback are denied before egress" {
    // Unauthorized failover flag.
    {
        var rig = TestRig{};
        rig.init(1000);
        var primary = routerServer(1, 10, 10);
        var backup = makeServer(2, 10, .lan_router, .udp, v4(192, 168, 10, 2), 53);
        var failovers = [_]*const upstream.ServerConfig{&backup};
        var request = basicRequest(10, &primary, "printer.home.home.arpa.");
        request.failover = failovers[0..];
        try expectReject(error.UnauthorizedFailover, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);
    }
    // Cross-view failover is never authorized.
    {
        var rig = TestRig{};
        rig.init(1000);
        var primary = routerServer(1, 10, 10);
        var backup = routerServer(2, 20, 20);
        backup.authorized_failover = true;
        var failovers = [_]*const upstream.ServerConfig{&backup};
        var request = basicRequest(10, &primary, "printer.home.home.arpa.");
        request.failover = failovers[0..];
        try expectReject(error.UnauthorizedFailover, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);
    }
    // Public fallback from a protected local route requires explicit permission.
    {
        var rig = TestRig{};
        rig.init(1000);
        var primary = routerServer(1, 10, 10);
        var public = publicUdpServer(4, 10);
        public.authorized_failover = true;
        var failovers = [_]*const upstream.ServerConfig{&public};
        var request = basicRequest(10, &primary, "printer.home.home.arpa.");
        request.failover = failovers[0..];
        try expectReject(error.PublicFallbackDenied, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);

        request.protected_local = true;
        request.allow_public_fallback = true;
        try expectReject(error.PublicFallbackDenied, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);
    }
    // A protected name cannot use a public primary either.
    {
        var rig = TestRig{};
        rig.init(1000);
        var public = publicUdpServer(4, 10);
        var request = basicRequest(10, &public, "printer.home.home.arpa.");
        request.protected_local = true;
        try expectReject(error.PublicFallbackDenied, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);
    }
}

test "N04 public resolution continues independently while router is unavailable" {
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.limits.max_attempts_per_server = 1;
    rig.resolver.limits.max_total_attempts = 1;
    rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 1 });
    rig.scripted.addStep(.{});
    var router = routerServer(1, 10, 10);
    var router_request = basicRequest(10, &router, "printer.home.home.arpa.");
    try expectReject(error.UpstreamTimeout, rig.resolver.exchange(testing.allocator, &router_request, rig.out[0..]));

    var public = publicUdpServer(4, 10);
    var public_request = basicRequest(10, &public, "www.example.com.");
    const response = try rig.resolver.exchange(testing.allocator, &public_request, rig.out[0..]);
    try testing.expect(response.responseClass() == .answer);
    try testing.expectEqual(@as(usize, 2), rig.scripted.recorded_count);
    try testing.expectEqual(@as(types.EndpointId, 4), rig.scripted.recorded[1].endpoint_id);
}

// ---------------------------------------------------------------------------
// N08: TLS identity/trust and cleartext policy
// ---------------------------------------------------------------------------

test "N08 TLS trust and hostname failures never downgrade to cleartext" {
    // A correctly authenticated test-only TLS peer succeeds over TLS framing.
    {
        var rig = TestRig{};
        rig.init(1000);
        rig.scripted.addStep(.{});
        var primary = makeTlsServer(4, 10, v4(203, 0, 113, 53), 853, "dns.test", "test-root");
        var request = basicRequest(10, &primary, "www.example.com.");
        const response = try rig.resolver.exchange(testing.allocator, &request, rig.out[0..]);
        try testing.expect(response.transport == .tls);
        try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
        try testing.expect(rig.scripted.recorded[0].transport == .tls);
    }
    // Hostname mismatch is explicit, one TLS attempt, no cleartext retry.
    {
        var rig = TestRig{};
        rig.init(1000);
        rig.scripted.addStep(.{});
        var primary = makeTlsServer(4, 10, v4(203, 0, 113, 53), 853, "wrong.example", "test-root");
        var request = basicRequest(10, &primary, "www.example.com.");
        try expectReject(error.TlsHostnameMismatch, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
        try testing.expect(rig.scripted.recorded[0].transport == .tls);
        try testing.expectEqual(@as(usize, 1), rig.random.txid_calls);
    }
    // Trust-anchor mismatch is also explicit and never downgraded.
    {
        var rig = TestRig{};
        rig.init(1000);
        rig.scripted.addStep(.{});
        var primary = makeTlsServer(4, 10, v4(203, 0, 113, 53), 853, "dns.test", "other-root");
        var request = basicRequest(10, &primary, "www.example.com.");
        try expectReject(error.TlsTrustFailed, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
        try testing.expect(rig.scripted.recorded[0].transport == .tls);
    }
    // An explicitly authorized same-view TLS failover remains allowed; it is
    // not a cleartext downgrade.
    {
        var rig = TestRig{};
        rig.init(1000);
        rig.scripted.addStep(.{});
        rig.scripted.addStep(.{});
        var primary = makeTlsServer(4, 10, v4(203, 0, 113, 53), 853, "wrong.example", "test-root");
        var backup = makeTlsServer(5, 10, v4(203, 0, 113, 54), 853, "dns.test", "test-root");
        backup.authorized_failover = true;
        var failovers = [_]*const upstream.ServerConfig{&backup};
        var request = basicRequest(10, &primary, "www.example.com.");
        request.failover = failovers[0..];
        const response = try rig.resolver.exchange(testing.allocator, &request, rig.out[0..]);
        try testing.expectEqual(@as(types.EndpointId, 5), response.endpoint_id);
        try testing.expect(response.transport == .tls);
        try testing.expectEqual(@as(usize, 2), rig.scripted.recorded_count);
        try testing.expect(rig.scripted.recorded[0].transport == .tls);
        try testing.expect(rig.scripted.recorded[1].transport == .tls);
    }
    // A TLS primary cannot fail over to a cleartext public server, even when
    // that server was explicitly configured for public plaintext.
    {
        var rig = TestRig{};
        rig.init(1000);
        var primary = makeTlsServer(4, 10, v4(203, 0, 113, 53), 853, "dns.test", "test-root");
        var cleartext = publicUdpServer(5, 10);
        cleartext.authorized_failover = true;
        var failovers = [_]*const upstream.ServerConfig{&cleartext};
        var request = basicRequest(10, &primary, "www.example.com.");
        request.failover = failovers[0..];
        try expectReject(error.CleartextDowngradeDenied, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);
    }
    // The same rule applies to a TCP cleartext failover target.
    {
        var rig = TestRig{};
        rig.init(1000);
        var primary = makeTlsServer(4, 10, v4(203, 0, 113, 53), 853, "dns.test", "test-root");
        var cleartext = makeServer(5, 10, .public_recursive, .tcp, v4(203, 0, 113, 54), 53);
        cleartext.endpoint.allow_public_plaintext = true;
        cleartext.authorized_failover = true;
        var failovers = [_]*const upstream.ServerConfig{&cleartext};
        var request = basicRequest(10, &primary, "www.example.com.");
        request.failover = failovers[0..];
        try expectReject(error.CleartextDowngradeDenied, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);
    }
}

fn encryptedServer(transport: types.Transport) upstream.ServerConfig {
    const port: u16 = if (transport == .doh) 443 else 853;
    var server = makeTlsServer(4, 10, v4(203, 0, 113, 53), port, "dns.test", "test-root");
    server.endpoint.transport = transport;
    return server;
}

test "N08 DoH carries raw DNS and DoQ frames each query and response" {
    for ([_]types.Transport{ .doh, .doq }) |transport| {
        var rig = TestRig{};
        rig.init(1000);
        rig.scripted.addStep(.{});
        const primary = encryptedServer(transport);
        const request = basicRequest(10, &primary, "www.example.com.");
        const response = try rig.resolver.exchange(testing.allocator, &request, &rig.out);
        const sent = &rig.scripted.recorded[0];
        try testing.expectEqual(transport, sent.transport);
        try testing.expectEqual(transport, response.transport);
        try testing.expectEqual(upstream.ResponseClass.answer, response.responseClass());
        const offset: usize = if (transport == .doh) 0 else 2;
        if (transport == .doq) {
            try testing.expectEqual(sent.payload_len - 2, @as(usize, be16(sent.payload(), 0)));
            try testing.expectEqual(response.wire.len, @as(usize, be16(&rig.out, 0)));
        }
        try testing.expectEqual(sent.txid, be16(sent.payload(), offset));
        try testing.expectEqual(sent.txid, be16(&rig.out, offset));
        try testing.expectEqual(sent.txid, be16(response.wire, 0));
        try testing.expect(response.wire.ptr == rig.out[offset..].ptr);
    }
}

test "N08 encrypted candidates require an explicit bootstrap and identity; DoH rejects unsafe request targets" {
    for ([_]types.Transport{ .doh, .doq }) |transport| {
        var server = encryptedServer(transport);
        try upstream.validateEndpoint(&server.endpoint, .{});
        server.endpoint.bootstrap.address = null;
        try testing.expectError(error.MissingBootstrap, upstream.validateEndpoint(&server.endpoint, .{}));
        server.endpoint.bootstrap.address = v4(203, 0, 113, 53);
        server.endpoint.tls.?.server_name = "bad\r\nHost: attacker.test";
        try testing.expectError(error.InvalidTlsIdentity, upstream.validateEndpoint(&server.endpoint, .{}));
        server.endpoint.tls = null;
        try testing.expectError(error.InvalidTlsIdentity, upstream.validateEndpoint(&server.endpoint, .{}));
    }

    var primary = encryptedServer(.doh);
    const tail: [128]u8 = @splat('a');
    const long_path = "/" ++ tail;
    for ([_][]const u8{ "/", "/custom?dns=1", long_path[0..128] }) |path| {
        primary.endpoint.http_path = path;
        try upstream.validateEndpoint(&primary.endpoint, .{});
    }
    var rig = TestRig{};
    rig.init(1000);
    const request = basicRequest(10, &primary, "www.example.com.");
    for ([_][]const u8{ "", "dns-query", "/a b", "/\t", "/\r\nHost:x", "/\x00", "/\x7f", "/\x80", long_path[0..] }) |path| {
        primary.endpoint.http_path = path;
        try expectReject(error.InvalidEndpoint, rig.resolver.exchange(testing.allocator, &request, &rig.out));
    }
    try expectNoSends(&rig);
}

test "N08 encrypted failures cannot switch to plaintext or trigger UDP truncation fallback" {
    for ([_]types.Transport{ .doh, .doq }) |transport| {
        var primary = encryptedServer(transport);
        var request = basicRequest(10, &primary, "www.example.com.");
        var rig = TestRig{};
        rig.init(1000);
        var backup = publicUdpServer(5, 10);
        backup.authorized_failover = true;
        const targets = [_]*const upstream.ServerConfig{&backup};
        request.failover = &targets;
        for ([_]types.Transport{ .udp, .tcp }) |cleartext| {
            backup.endpoint.transport = cleartext;
            try expectReject(error.CleartextDowngradeDenied, rig.resolver.exchange(testing.allocator, &request, &rig.out));
        }
        try expectNoSends(&rig);
        request.failover = &.{};
        primary.endpoint.tls.?.server_name = "wrong.test";
        rig.scripted.addStep(.{});
        try expectReject(error.TlsHostnameMismatch, rig.resolver.exchange(testing.allocator, &request, &rig.out));
        primary.endpoint.tls.?.server_name = "dns.test";
        primary.endpoint.tls.?.trust_anchor_id = "untrusted";
        rig.scripted.addStep(.{});
        try expectReject(error.TlsTrustFailed, rig.resolver.exchange(testing.allocator, &request, &rig.out));
        primary.endpoint.tls.?.trust_anchor_id = "test-root";
        rig.resolver.limits.max_attempts_per_server = 1;
        rig.scripted.addStep(.{ .fault = .tcp_truncated_flag });
        try expectReject(error.TruncatedTcpResponse, rig.resolver.exchange(testing.allocator, &request, &rig.out));
        try testing.expectEqual(@as(usize, 3), rig.scripted.recorded_count);
        for (rig.scripted.recorded[0..3]) |*sent| try testing.expectEqual(transport, sent.transport);
    }
}

test "N08 DoH to DoT failover reframes the same question with a fresh transaction ID" {
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.limits.max_attempts_per_server = 1;
    rig.scripted.addStep(.{ .fault = .wrong_txid });
    rig.scripted.addStep(.{});
    const primary = encryptedServer(.doh);
    var backup = makeTlsServer(5, 10, v4(203, 0, 113, 54), 853, "dns.test", "test-root");
    backup.authorized_failover = true;
    var request = basicRequest(10, &primary, "www.example.com.");
    request.failover = &.{&backup};
    const response = try rig.resolver.exchange(testing.allocator, &request, &rig.out);
    try testing.expectEqual(types.Transport.tls, response.transport);
    try testing.expectEqual(@as(u8, 2), response.attempts);
    const first = rig.scripted.recorded[0].payload();
    const second = rig.scripted.recorded[1].payload();
    try testing.expectEqual(first.len, @as(usize, be16(second, 0)));
    try testing.expect(be16(first, 0) != be16(second, 2));
    try testing.expectEqualSlices(u8, first[2..], second[4..]);
}

test "N08 unsupported DoQ is explicit, terminal and never sent on a substitute transport" {
    var rig = TestRig{};
    rig.init(1000);
    const primary = encryptedServer(.doq);
    var request = basicRequest(10, &primary, "www.example.com.");
    var history: upstream.AttemptHistory = .{};
    request.attempt_history = &history;
    rig.scripted.addStep(.{ .fault = .unsupported_transport });
    try expectReject(error.UnsupportedTransport, rig.resolver.exchange(testing.allocator, &request, &rig.out));
    try testing.expectEqual(@as(usize, 0), history.items().len);
    try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
    try testing.expectEqual(upstream.FailureClass.configuration, upstream.classifyFailure(error.UnsupportedTransport));
    try testing.expectEqual(types.ResponseCode.servfail, upstream.serverResultForFailure(error.UnsupportedTransport));

    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    var lock: std.Io.RwLock = .init;
    var system = upstream.SystemTransport.init(testing.io, testing.allocator, "test-root", &bundle, &lock);
    defer system.deinit();
    const sent = &rig.scripted.recorded[0];
    var info: upstream.ResponseInfo = .{ .telemetry = .{
        .fresh_connection_attempts = 1,
        .setup_ns = 10,
        .dns_exchange_ns = 20,
    } };
    try testing.expectError(error.UnsupportedTransport, system.exchange(&.{
        .endpoint = primary.endpoint,
        .transport = .doq,
        .payload = sent.payload(),
        .txid = sent.txid,
        .source_port = sent.source_port,
        .started_at_ms = sent.started_at_ms,
        .deadline_ms = sent.deadline_ms,
        .timeout_ms = sent.timeout_ms,
    }, &rig.out, &info));
    try testing.expectEqual(upstream.Submission.unsent, info.submission);
    try testing.expectEqualDeep(upstream.AttemptTelemetry{}, info.telemetry);
    try testing.expect(system.ioProbe() == null);
}

// Deterministic loopback peers for raw SystemTransport exchanges. The worker
// threads use raw Linux sockets only; the client side uses `testing.io` and
// the shared IoService backend selected at runtime.
const LoopbackUdpServer = struct {
    const linux = std.os.linux;

    socket: std.Io.net.Socket,
    port: u16,
    expected_query: []const u8,
    reply: []const u8,
    before_reply: []const []const u8 = &.{},
    wrong_peer: ?[]const u8 = null,
    observed_port: u16 = 0,
    thread: ?std.Thread = null,
    failure: ?anyerror = null,

    fn init(expected_query: []const u8, reply: []const u8) !LoopbackUdpServer {
        const address: std.Io.net.IpAddress = .{ .ip4 = .{
            .bytes = .{ 127, 0, 0, 1 },
            .port = 0,
        } };
        const socket = try address.bind(testing.io, .{ .mode = .dgram });
        return .{
            .socket = socket,
            .port = socket.address.getPort(),
            .expected_query = expected_query,
            .reply = reply,
        };
    }

    fn start(self: *LoopbackUdpServer) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn join(self: *LoopbackUdpServer) !void {
        if (self.thread) |thread| thread.join();
        self.thread = null;
        if (self.failure) |err| return err;
    }

    fn deinit(self: *LoopbackUdpServer) void {
        if (self.thread) |thread| thread.join();
        self.thread = null;
        self.socket.close(testing.io);
    }

    fn run(self: *LoopbackUdpServer) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }

    fn serve(self: *LoopbackUdpServer) !void {
        const fd = self.socket.handle;
        if (!waitRaw(fd, linux.POLL.IN, 2_000)) return error.TestTimeout;
        var source: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        var source_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
        var buffer: [256]u8 = undefined;
        const received = linux.recvfrom(fd, &buffer, buffer.len, linux.MSG.DONTWAIT | linux.MSG.TRUNC, @ptrCast(&source), &source_len);
        if (linux.errno(received) != .SUCCESS) return error.ReadFailed;
        if (received > buffer.len) return error.UnexpectedQuery;
        if (!std.mem.eql(u8, buffer[0..received], self.expected_query)) return error.UnexpectedQuery;
        const peer: *const linux.sockaddr.in = @ptrCast(&source);
        self.observed_port = std.mem.bigToNative(u16, peer.port);
        if (self.wrong_peer) |extra| {
            const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
            if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
            const other: i32 = @intCast(rc);
            defer _ = linux.close(other);
            const n = linux.sendto(other, extra.ptr, extra.len, linux.MSG.NOSIGNAL, @ptrCast(&source), source_len);
            if (linux.errno(n) != .SUCCESS or n != extra.len) return error.WriteFailed;
        }
        for (self.before_reply) |extra| {
            const n = linux.sendto(fd, extra.ptr, extra.len, linux.MSG.NOSIGNAL, @ptrCast(&source), source_len);
            if (linux.errno(n) != .SUCCESS or n != extra.len) return error.WriteFailed;
        }
        const sent = linux.sendto(fd, self.reply.ptr, self.reply.len, linux.MSG.NOSIGNAL, @ptrCast(&source), source_len);
        if (linux.errno(sent) != .SUCCESS or sent != self.reply.len) return error.WriteFailed;
    }
};

const LoopbackTcpServer = struct {
    const linux = std.os.linux;

    listener: std.Io.net.Server,
    port: u16,
    expected_query: []const u8,
    reply: []const u8,
    attempts: usize = 1,
    disconnects: usize = 0,
    observed: usize = 0,
    cancel: ?*upstream.CancelFlag = null,
    interrupt: ?*upstream.StreamInterrupt = null,
    late_interrupt: ?*upstream.StreamInterrupt = null,
    thread: ?std.Thread = null,
    failure: ?anyerror = null,

    fn init(expected_query: []const u8, reply: []const u8) !LoopbackTcpServer {
        const address: std.Io.net.IpAddress = .{ .ip4 = .{
            .bytes = .{ 127, 0, 0, 1 },
            .port = 0,
        } };
        const listener = try address.listen(testing.io, .{});
        return .{
            .listener = listener,
            .port = listener.socket.address.getPort(),
            .expected_query = expected_query,
            .reply = reply,
        };
    }

    fn start(self: *LoopbackTcpServer) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn join(self: *LoopbackTcpServer) !void {
        if (self.thread) |thread| thread.join();
        self.thread = null;
        if (self.failure) |err| return err;
    }

    fn deinit(self: *LoopbackTcpServer) void {
        if (self.thread) |thread| thread.join();
        self.thread = null;
        self.listener.deinit(testing.io);
    }

    fn run(self: *LoopbackTcpServer) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }

    fn serve(self: *LoopbackTcpServer) !void {
        for (0..self.attempts) |index| try self.serveOne(index);
    }

    fn serveOne(self: *LoopbackTcpServer, index: usize) !void {
        const fd = self.listener.socket.handle;
        if (!waitRaw(fd, linux.POLL.IN, 2_000)) return error.TestTimeout;
        const rc = linux.accept4(fd, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return error.AcceptFailed;
        const conn: i32 = @intCast(rc);
        defer _ = linux.close(conn);

        var prefix: [2]u8 = undefined;
        try readExactRaw(conn, prefix[0..]);
        const body_len = wire.tcpLengthFromPrefix(prefix);
        const body_len_usize: usize = @intCast(body_len);
        if (body_len_usize != self.expected_query.len) return error.UnexpectedQuery;
        var body: [128]u8 = undefined;
        if (body_len_usize > body.len) return error.UnexpectedQuery;
        try readExactRaw(conn, body[0..body_len_usize]);
        if (index == 0) {
            if (!std.mem.eql(u8, body[0..body_len_usize], self.expected_query)) return error.UnexpectedQuery;
        } else {
            if (!std.mem.eql(u8, body[2..body_len_usize], self.expected_query[2..]) or
                be16(&body, 0) == be16(self.expected_query, 0)) return error.UnexpectedQuery;
        }
        self.observed += 1;
        if (self.late_interrupt) |interrupt| interrupt.cancel(testing.io, self.cancel.?);
        if (self.interrupt) |interrupt| {
            interrupt.cancel(testing.io, self.cancel.?);
            if (!waitRaw(conn, linux.POLL.IN, 500)) return error.TestTimeout;
            const n = linux.recvfrom(conn, &body, body.len, linux.MSG.DONTWAIT, null, null);
            if (n != 0) return error.ExpectedShutdown;
            return;
        }
        if (index < self.disconnects) return;
        if (self.reply.len > std.math.maxInt(u16)) return error.UnexpectedReply;
        const reply_prefix = wire.tcpLengthPrefix(@intCast(self.reply.len));
        try writeAllRaw(conn, reply_prefix[0..]);
        try writeAllRaw(conn, self.reply);
    }
};

fn waitRaw(fd: i32, events: i16, timeout_ms: i32) bool {
    const linux = std.os.linux;
    while (true) {
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, timeout_ms);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                const ready = (pfd[0].revents & (events | linux.POLL.ERR | linux.POLL.HUP)) != 0;
                return rc != 0 and ready;
            },
            .INTR => continue,
            else => return false,
        }
    }
}

fn readExactRaw(fd: i32, dest: []u8) !void {
    const linux = std.os.linux;
    var got: usize = 0;
    while (got < dest.len) {
        if (!waitRaw(fd, linux.POLL.IN, 2_000)) return error.TestTimeout;
        const rc = linux.recvfrom(fd, dest[got..].ptr, dest.len - got, linux.MSG.DONTWAIT, null, null);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.EndOfStream;
                got += rc;
            },
            .AGAIN, .INTR => continue,
            else => return error.ReadFailed,
        }
    }
}

fn writeAllRaw(fd: i32, bytes: []const u8) !void {
    const linux = std.os.linux;
    var sent: usize = 0;
    while (sent < bytes.len) {
        if (!waitRaw(fd, linux.POLL.OUT, 2_000)) return error.TestTimeout;
        const rc = linux.sendto(fd, bytes[sent..].ptr, bytes.len - sent, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.WriteFailed;
                sent += rc;
            },
            .AGAIN, .INTR => continue,
            else => return error.WriteFailed,
        }
    }
}

test "N08 audit-F13 failed secure entropy never substitutes a predictable ID or source port" {
    const Draw = struct {
        count: usize = 0,
        fail_at: usize,

        fn random(ctx: ?*anyopaque, out: []u8) std.Io.RandomSecureError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.count += 1;
            if (self.count == self.fail_at) return error.EntropyUnavailable;
            @memset(out, 0xa5);
        }
    };
    var vtable = testing.io.vtable.*;
    vtable.randomSecure = Draw.random;
    for ([_]usize{ 1, 2 }) |fail_at| {
        var draw = Draw{ .fail_at = fail_at };
        var secure = upstream.SystemEntropy.init(.{ .vtable = &vtable, .userdata = &draw });
        var rig = TestRig{};
        rig.init(1000);
        rig.resolver.entropy = secure.entropy();
        const primary = routerServer(1, 10, 10);
        const req = basicRequest(10, &primary, "x.");
        try expectReject(error.EntropyUnavailable, rig.resolver.exchange(testing.allocator, &req, &rig.out));
        try expectNoSends(&rig);
        rig.scripted.addStep(.{});
        const response = try rig.resolver.exchange(testing.allocator, &req, &rig.out);
        try testing.expectEqual(@as(u16, 0xa5a5), be16(response.wire, 0));
    }
}

fn expectSystemTelemetry(telemetry: upstream.AttemptTelemetry, connections: u8) !void {
    try testing.expectEqual(connections, telemetry.fresh_connection_attempts);
    // Nanosecond boot samples span a socket setup and a loopback round trip.
    // Do not impose a latency target or a minimum number of milliseconds.
    try testing.expect((telemetry.setup_ns orelse return error.MissingSetupTiming) > 0);
    try testing.expect((telemetry.dns_exchange_ns orelse return error.MissingDnsTiming) > 0);
}

test "N08 audit-F13 raw UDP discards unrelated datagrams before retiring the matching transaction" {
    const query = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01X\x00\x00\x01\x00\x01";
    const reply = "\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01";
    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    var lock: std.Io.RwLock = .init;
    var system = upstream.SystemTransport.init(testing.io, testing.allocator, "test-root", &bundle, &lock);
    defer system.deinit();

    var server = try LoopbackUdpServer.init(query, reply);
    defer server.deinit();
    server.wrong_peer = "\x12\x34\x83" ++ reply[3..];
    server.before_reply = &.{
        "\x12\x35" ++ reply[2..],
        query,
        "\x12\x34\x89" ++ reply[3..],
        reply[0..13] ++ "y" ++ reply[14..],
        reply[0..16] ++ "\x1c\x00\x01",
        reply[0..18] ++ "\x03",
    };
    try server.start();

    const address = v4(127, 0, 0, 1);
    var out: [64]u8 = undefined;
    var info: upstream.ResponseInfo = .{};
    const start = bootNow();
    const received = try system.exchange(&.{
        .endpoint = .{
            .id = 1,
            .scope = .lan_router,
            .transport = .udp,
            .bootstrap = .{ .address = address, .port = server.port },
        },
        .transport = .udp,
        .payload = query,
        .txid = 0x1234,
        .source_port = 0,
        .started_at_ms = start,
        .deadline_ms = start + 2_000,
        .timeout_ms = 2_000,
        .cancel = null,
    }, &out, &info);
    try server.join();
    try testing.expectEqual(reply.len, received);
    try testing.expectEqualSlices(u8, reply, out[0..received]);
    try testing.expect(info.from.eql(address));
    try testing.expectEqual(server.port, info.port);
    try testing.expectEqual(upstream.Submission.submitted, info.submission);
    try expectSystemTelemetry(info.telemetry, 0);
    try testing.expect(server.observed_port != 0);
    try testing.expectEqual(server.observed_port, info.source_port);
    try testing.expect(!waitRaw(server.socket.handle, std.os.linux.POLL.IN, 0));
    try testing.expect(!info.truncated_by_buffer);
    const probe = system.ioProbe() orelse return error.MissingIoProbe;
    switch (probe.backend) {
        .linux_io_uring, .fallback => {},
        else => return error.UnexpectedIoBackend,
    }
}

test "SystemTransport raw TCP exchange uses shared IoService on loopback" {
    const query = "dns-query-tcp";
    const reply = "dns-reply-tcp";
    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    var lock: std.Io.RwLock = .init;
    var system = upstream.SystemTransport.init(testing.io, testing.allocator, "test-root", &bundle, &lock);
    defer system.deinit();

    var server = try LoopbackTcpServer.init(query, reply);
    defer server.deinit();
    try server.start();

    const address = v4(127, 0, 0, 1);
    var query_frame: [wire.tcp_length_prefix_len + query.len]u8 = undefined;
    const frame_len = wire.writeTcpFrame(query, &query_frame) catch return error.TestUnexpectedResult;
    var out: [64]u8 = undefined;
    var info: upstream.ResponseInfo = .{};
    const start = bootNow();
    const received = try system.exchange(&.{
        .endpoint = .{
            .id = 1,
            .scope = .public_recursive,
            .transport = .tcp,
            .bootstrap = .{ .address = address, .port = server.port },
            .allow_public_plaintext = true,
            .http_path = upstream.default_doh_path,
        },
        .transport = .tcp,
        .payload = query_frame[0..frame_len],
        .txid = 1,
        .source_port = 0,
        .started_at_ms = start,
        .deadline_ms = start + 2_000,
        .timeout_ms = 2_000,
        .cancel = null,
    }, &out, &info);
    try server.join();
    try testing.expectEqual(wire.tcp_length_prefix_len + reply.len, received);
    const reply_prefix = wire.tcpLengthPrefix(@intCast(reply.len));
    try testing.expectEqualSlices(u8, reply_prefix[0..], out[0..wire.tcp_length_prefix_len]);
    try testing.expectEqualSlices(u8, reply, out[wire.tcp_length_prefix_len..received]);
    try testing.expect(info.from.eql(address));
    try testing.expectEqual(server.port, info.port);
    try testing.expectEqual(upstream.Submission.submitted, info.submission);
    try expectSystemTelemetry(info.telemetry, 1);
    try testing.expect(!info.truncated_by_buffer);
    const probe = system.ioProbe() orelse return error.MissingIoProbe;
    switch (probe.backend) {
        .linux_io_uring, .fallback => {},
        else => return error.UnexpectedIoBackend,
    }
}

test "SystemTransport raw TCP exchange maps an unanswered loopback deadline to Timeout" {
    const query = "dns-query-timeout";
    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    var lock: std.Io.RwLock = .init;
    var system = upstream.SystemTransport.init(testing.io, testing.allocator, "test-root", &bundle, &lock);
    defer system.deinit();

    // The kernel completes the loopback handshake and holds the query, but
    // this listener never accepts, so the client deadline is the only exit.
    const listener_address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try listener_address.listen(testing.io, .{});
    defer listener.deinit(testing.io);

    const address = v4(127, 0, 0, 1);
    var query_frame: [wire.tcp_length_prefix_len + query.len]u8 = undefined;
    const frame_len = wire.writeTcpFrame(query, &query_frame) catch return error.TestUnexpectedResult;
    var out: [64]u8 = undefined;
    var info: upstream.ResponseInfo = .{};
    const start = bootNow();
    try testing.expectError(error.Timeout, system.exchange(&.{
        .endpoint = .{
            .id = 1,
            .scope = .public_recursive,
            .transport = .tcp,
            .bootstrap = .{ .address = address, .port = listener.socket.address.getPort() },
            .allow_public_plaintext = true,
            .http_path = upstream.default_doh_path,
        },
        .transport = .tcp,
        .payload = query_frame[0..frame_len],
        .txid = 1,
        .source_port = 0,
        .started_at_ms = start,
        .deadline_ms = start + 100,
        .timeout_ms = 100,
        .cancel = null,
    }, &out, &info));
    try testing.expectEqual(upstream.Submission.submitted, info.submission);
    try expectSystemTelemetry(info.telemetry, 1);
    const probe = system.ioProbe() orelse return error.MissingIoProbe;
    switch (probe.backend) {
        .linux_io_uring, .fallback => {},
        else => return error.UnexpectedIoBackend,
    }
}

const loop_query = "\x20\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01";
const loop_reply = "\x20\x01\x81\x80" ++ loop_query[4..];

test "N08 audit-F16 physical stream budget" {
    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    var lock: std.Io.RwLock = .init;
    var system = upstream.SystemTransport.init(testing.io, testing.allocator, "test-root", &bundle, &lock);
    defer system.deinit();
    var clock = upstream.SystemClock.init(testing.io);
    const Case = struct { per_peer: u8, total: u8, disconnects: usize };
    for ([_]Case{
        .{ .per_peer = 1, .total = 2, .disconnects = 1 },
        .{ .per_peer = 2, .total = 1, .disconnects = 1 },
        .{ .per_peer = 2, .total = 2, .disconnects = 2 },
        .{ .per_peer = 2, .total = 2, .disconnects = 1 },
    }) |case| {
        var server = try LoopbackTcpServer.init(loop_query, "\x20\x02" ++ loop_reply[2..]);
        defer server.deinit();
        server.attempts = @min(case.per_peer, case.total);
        server.disconnects = case.disconnects;
        try server.start();
        var random: ScriptedRandom = .{};
        var resolver = upstream.Resolver.init(system.transport(), clock.clock(), random.entropy());
        resolver.limits.max_attempts_per_server = case.per_peer;
        resolver.limits.max_total_attempts = case.total;
        resolver.limits.backoff_base_ms = 0;
        const primary = makeServer(1, 10, .lan_router, .tcp, v4(127, 0, 0, 1), server.port);
        var request = basicRequest(10, &primary, "x.");
        var history: upstream.AttemptHistory = .{};
        request.attempt_history = &history;
        var out: [256]u8 = undefined;
        const result = resolver.exchange(testing.allocator, &request, &out);
        try server.join();
        try testing.expectEqual(server.attempts, server.observed);
        try testing.expectEqual(server.observed, history.items().len);
        for (history.items()) |attempt| {
            try testing.expectEqual(types.Transport.tcp, attempt.transport);
            try testing.expectEqual(upstream.Submission.submitted, attempt.submission);
            try expectSystemTelemetry(attempt.telemetry, 1);
        }
        try testing.expect(!waitRaw(server.listener.socket.handle, std.os.linux.POLL.IN, 0));
        if (server.attempts == server.disconnects) {
            try testing.expectError(error.ConnectionReset, result);
        } else {
            const response = try result;
            try testing.expectEqual(@as(u8, 2), response.attempts);
            try testing.expectEqualDeep(history.items()[1].telemetry, response.telemetry);
            try testing.expectEqualSlices(u8, server.reply, response.wire);
        }
    }
}

test "F01 audit-F15 blocked stream cancellation interrupts the socket without closing a later exchange" {
    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    var lock: std.Io.RwLock = .init;
    var system = upstream.SystemTransport.init(testing.io, testing.allocator, "test-root", &bundle, &lock);
    defer system.deinit();
    var clock = upstream.SystemClock.init(testing.io);
    var flag = upstream.CancelFlag.init(false);
    var interrupt: upstream.StreamInterrupt = .{};
    for ([_]bool{ true, false }) |cancel| {
        var server = try LoopbackTcpServer.init(loop_query, loop_reply);
        defer server.deinit();
        server.cancel = &flag;
        server.interrupt = if (cancel) &interrupt else null;
        server.late_interrupt = if (!cancel) &interrupt else null;
        try server.start();
        var random: ScriptedRandom = .{};
        const resolver = upstream.Resolver.init(system.transport(), clock.clock(), random.entropy());
        const primary = makeServer(1, 10, .lan_router, .tcp, v4(127, 0, 0, 1), server.port);
        var request = basicRequest(10, &primary, "x.");
        request.cancel = if (cancel) &flag else null;
        request.interrupt = if (cancel) &interrupt else null;
        var history: upstream.AttemptHistory = .{};
        request.attempt_history = &history;
        var out: [128]u8 = undefined;
        const result = resolver.exchange(testing.allocator, &request, &out);
        try server.join();
        interrupt.cancel(testing.io, &flag);
        try testing.expectEqual(@as(usize, 1), server.observed);
        try testing.expectEqual(@as(usize, 1), history.items().len);
        try expectSystemTelemetry(history.items()[0].telemetry, 1);
        if (cancel) {
            try testing.expectError(error.Cancelled, result);
        } else {
            try testing.expectEqualSlices(u8, loop_reply, (try result).wire);
        }
    }
}

test "N08 audit-F16 one caller budget covers TC and ambiguous writes never replay" {
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.limits.max_attempts_per_server = 1;
    rig.scripted.addStep(.{ .fault = .udp_truncated });
    const primary = routerServer(1, 10, 10);
    const request = basicRequest(10, &primary, "x.");
    try expectReject(error.AttemptBudgetExhausted, rig.resolver.exchange(testing.allocator, &request, &rig.out));
    try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
    for ([_]types.Transport{ .tls, .doh }) |transport| {
        rig.init(1000);
        const encrypted = encryptedServer(transport);
        var req = basicRequest(10, &encrypted, "x.");
        var history: upstream.AttemptHistory = .{};
        req.attempt_history = &history;
        rig.scripted.addStep(.{ .fault = .ambiguous_write });
        try expectReject(error.AmbiguousWrite, rig.resolver.exchange(testing.allocator, &req, &rig.out));
        try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
        try testing.expectEqual(@as(usize, 1), history.items().len);
        try testing.expectEqual(upstream.Submission.ambiguous, history.items()[0].submission);
        rig.scripted.addStep(.{ .fault = .connection_reset });
        rig.scripted.addStep(.{});
        const answer = try rig.resolver.exchange(testing.allocator, &req, &rig.out);
        try testing.expectEqual(@as(u8, 2), answer.attempts);
        try testing.expectEqual(transport, answer.transport);
        try testing.expectEqual(@as(usize, 3), rig.scripted.recorded_count);
    }
}

// Exercise the real certificate, SAN, ALPN and request framing paths against
// the repository's offline loopback credential. Freeze only certificate time;
// all actual I/O deadlines use the live boot clock.
const TlsPeer = struct {
    const Kind = enum { dot, h2, h1, no_alpn };
    const Mode = enum {
        reply,
        disconnect,
        cancel,
        cancel_handshake,
        wrong_name,
        untrusted,
        wrong_status,
        missing_end,
        duplicate_age,
        trailer_age,
        short_body,
        long_body,
        small_output,
        oversized_field,
        oversized_metadata,
    };
    const host = "resolver.test";
    const path = "/custom/dns-query";

    io: std.Io,
    listener: *std.Io.net.Server,
    auth: *tls.config.CertKeyPair,
    kind: Kind,
    mode: Mode,
    flag: upstream.CancelFlag = .init(false),
    interrupt: upstream.StreamInterrupt = .{},
    accepted: u8 = 0,
    observed: usize = 0,
    failure: ?anyerror = null,

    fn now(_: ?*anyopaque, clock: std.Io.Clock) std.Io.Timestamp {
        if (clock == .real) return .fromNanoseconds(1_830_297_600 * std.time.ns_per_s);
        return std.Io.Timestamp.now(testing.io, clock);
    }

    fn run(self: *TlsPeer) void {
        self.serve() catch |err| {
            self.failure = err;
        };
    }

    // Keep an incomplete handshake or request from stranding the peer thread.
    fn timedOperate(_: ?*anyopaque, op: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        return testing.io.operateTimeout(op, .{ .duration = .{
            .clock = .boot,
            .raw = .fromMilliseconds(2_000),
        } }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout, error.ConcurrencyUnavailable => switch (op) {
                .net_read => .{ .net_read = error.ConnectionTimedOut },
                .net_write => .{ .net_write = error.ConnectionTimedOut },
                else => unreachable,
            },
        };
    }

    fn serve(self: *TlsPeer) !void {
        if (!waitRaw(self.listener.socket.handle, std.os.linux.POLL.IN, 2_000)) return error.TestTimeout;
        const stream = try self.listener.accept(self.io);
        defer stream.close(self.io);
        self.accepted += 1;
        if (self.mode == .cancel_handshake) {
            // Cancel after a complete ClientHello, before sending ServerHello.
            const fd = stream.socket.handle;
            var header: [5]u8 = undefined;
            try readExactRaw(fd, &header);
            var hello: [16 * 1024]u8 = undefined;
            const n = be16(&header, 3);
            if (header[0] != 22 or n == 0 or n > hello.len) return error.UnexpectedQuery;
            try readExactRaw(fd, hello[0..n]);
            if (hello[0] != 1) return error.UnexpectedQuery;
            self.interrupt.cancel(self.io, &self.flag);
            if (!waitRaw(fd, std.os.linux.POLL.IN, 500)) return error.ExpectedShutdown;
            if (std.os.linux.recvfrom(fd, &header, header.len, std.os.linux.MSG.DONTWAIT, null, null) != 0)
                return error.UnexpectedQuery;
            return;
        }
        var vtable = self.io.vtable.*;
        vtable.operate = timedOperate;
        const socket_io: std.Io = .{ .vtable = &vtable, .userdata = self.io.userdata };
        var input_buf: [tls.input_buffer_len]u8 = undefined;
        var output_buf: [tls.output_buffer_len]u8 = undefined;
        var input = stream.reader(socket_io, &input_buf);
        var output = stream.writer(socket_io, &output_buf);
        const rng: std.Random.IoSource = .{ .io = self.io };
        var conn = tls.server(&input.interface, &output.interface, .{
            .auth = self.auth,
            .now = .now(self.io, .real),
            .rng = rng.interface(),
            .alpn_protocols = switch (self.kind) {
                .h2 => &.{"h2"},
                .h1 => &.{"http/1.1"},
                .dot, .no_alpn => &.{},
            },
        }) catch |err| {
            if (self.kind == .h1 and err == error.TlsNoApplicationProtocol) return;
            // A verifying client aborts before sending Finished.
            if (self.mode == .wrong_name or self.mode == .untrusted) return;
            return err;
        };
        if (self.mode == .wrong_name or self.mode == .untrusted) return error.AcceptedInvalidCertificate;
        switch (self.kind) {
            .h1 => return error.WrongAlpn, // The client must not even offer HTTP/1.1.
            .no_alpn => {
                var one: [1]u8 = undefined;
                if (try conn.read(&one) != 0) return error.UnexpectedQuery;
                return;
            },
            .h2 => {
                if (!std.mem.eql(u8, conn.alpn_protocol orelse return error.WrongAlpn, "h2")) return error.WrongAlpn;
                return H2Peer.serve(self, &conn);
            },
            .dot => {},
        }
        var prefix: [2]u8 = undefined;
        var query: [loop_query.len]u8 = undefined;
        if (try conn.readAll(&prefix) != prefix.len or wire.tcpLengthFromPrefix(prefix) != query.len)
            return error.UnexpectedQuery;
        if (try conn.readAll(&query) != query.len) return error.UnexpectedQuery;
        if (!std.mem.eql(u8, loop_query, &query)) return error.UnexpectedQuery;
        self.observed += 1;
        if (self.mode == .disconnect) return;
        if (self.mode == .cancel) {
            self.interrupt.cancel(self.io, &self.flag);
            var one: [1]u8 = undefined;
            if (try conn.read(&one) != 0) return error.ExpectedShutdown;
            return;
        }
        try conn.writeAll("\x00\x13" ++ loop_reply);
    }

    fn exercise(io: std.Io, auth: *tls.config.CertKeyPair, kind: Kind, mode: Mode) !void {
        const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        var listener = try addr.listen(io, .{});
        defer listener.deinit(io);
        var peer = TlsPeer{ .io = io, .auth = auth, .listener = &listener, .kind = kind, .mode = mode };
        var untrusted: std.crypto.Certificate.Bundle = .empty;
        var lock: std.Io.RwLock = .init;
        const trust = if (mode == .untrusted) &untrusted else &auth.bundle;
        var system = upstream.SystemTransport.init(io, testing.allocator, upstream.system_trust_anchor_id, trust, &lock);
        defer system.deinit();
        const transport: types.Transport = if (kind == .dot) .tls else .doh;
        var endpoint = makeEndpoint(4, .public_recursive, transport, v4(127, 0, 0, 1), listener.socket.address.getPort());
        endpoint.tls = .{
            .server_name = if (mode == .wrong_name) "not-local.invalid" else host,
            .trust_anchor_id = upstream.system_trust_anchor_id,
        };
        endpoint.http_path = path;
        var info: upstream.ResponseInfo = .{};
        var out: [128]u8 = undefined;
        const capacity: usize = if (mode == .small_output) loop_reply.len - 1 else out.len;
        const thread = try std.Thread.spawn(.{}, run, .{&peer});
        const start = bootNow();
        const result = system.exchange(&.{
            .endpoint = endpoint,
            .transport = transport,
            .payload = if (kind == .dot) "\x00\x13" ++ loop_query else loop_query,
            .txid = 0x2001,
            .source_port = 0,
            .started_at_ms = start,
            .deadline_ms = start + 4_000,
            .timeout_ms = 4_000,
            .cancel = &peer.flag,
            .interrupt = &peer.interrupt,
        }, out[0..capacity], &info);
        thread.join();
        if (peer.failure) |err| return err;
        // A second connection would be queued even if the client already closed it.
        try testing.expect(!waitRaw(listener.socket.handle, std.os.linux.POLL.IN, 0));
        try testing.expectEqual(@as(u8, 1), peer.accepted);
        if (kind == .h1 or kind == .no_alpn) {
            try testing.expectError(error.TlsHandshakeFailed, result);
            try testing.expectEqual(@as(usize, 0), peer.observed);
            try testing.expectEqual(upstream.Submission.unsent, info.submission);
            try testing.expectEqualDeep(upstream.AttemptTelemetry{}, info.telemetry);
            return;
        }
        const sent = mode != .wrong_name and mode != .untrusted and mode != .cancel_handshake;
        try testing.expectEqual(@as(usize, @intFromBool(sent)), peer.observed);
        if (sent) {
            try expectSystemTelemetry(info.telemetry, peer.accepted);
        } else {
            try testing.expectEqualDeep(upstream.AttemptTelemetry{}, info.telemetry);
        }
        // Cancellation may race the final write completion, but not erase a POST.
        if (kind == .h2 and mode == .cancel) {
            try testing.expect(info.submission == .submitted or info.submission == .ambiguous);
        } else {
            const submission: upstream.Submission = if (sent) .submitted else .unsent;
            try testing.expectEqual(submission, info.submission);
        }
        switch (mode) {
            .wrong_name => try testing.expectError(error.TlsHostnameMismatch, result),
            .untrusted => try testing.expectError(error.TlsTrustFailed, result),
            .disconnect, .missing_end => try testing.expectError(error.ConnectionReset, result),
            .cancel, .cancel_handshake => try testing.expectError(error.Cancelled, result),
            .wrong_status, .duplicate_age, .trailer_age, .short_body, .long_body => try testing.expectError(error.MalformedFrame, result),
            .small_output, .oversized_field, .oversized_metadata => try testing.expectError(error.ResponseTooLarge, result),
            .reply => {
                const n = try result;
                const expected: []const u8 = if (kind == .dot) "\x00\x13" ++ loop_reply else loop_reply;
                try testing.expectEqualSlices(u8, expected, out[0..n]);
                try testing.expectEqual(if (kind == .dot) @as(u32, 0) else 55, info.http_age_sec);
                try testing.expect(info.source_port != 0);
                try testing.expectEqual(endpoint.bootstrap.port, info.port);
            },
        }
    }
};

// Use a server session to decode the client's HPACK and stream boundaries:
// neither header order, frame sizes, stream number nor TLS record layout matter.
const H2Peer = struct {
    peer: *TlsPeer,
    expected: [5]upstream.DohHeader,
    seen: [5]bool = @splat(false),
    stream_id: i32 = 0,
    received: usize = 0,
    sent: usize = 0,

    fn serve(peer: *TlsPeer, conn: *tls.Connection) !void {
        var authority_buf: [64]u8 = undefined;
        const authority = try std.fmt.bufPrint(&authority_buf, TlsPeer.host ++ ":{d}", .{peer.listener.socket.address.getPort()});
        var self = H2Peer{ .peer = peer, .expected = .{
            .{ .name = ":method", .value = "POST" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = authority },
            .{ .name = ":path", .value = TlsPeer.path },
            .{ .name = "content-type", .value = "application/dns-message" },
        } };
        var callbacks: ?*ng.nghttp2_session_callbacks = null;
        if (ng.nghttp2_session_callbacks_new(&callbacks) != 0) return error.OutOfMemory;
        defer ng.nghttp2_session_callbacks_del(callbacks);
        ng.nghttp2_session_callbacks_set_on_header_callback(callbacks, onHeader);
        ng.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, onData);
        ng.nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, onFrame);
        var session: ?*ng.nghttp2_session = null;
        if (ng.nghttp2_session_server_new(&session, callbacks, &self) != 0) return error.OutOfMemory;
        defer ng.nghttp2_session_del(session);
        if (ng.nghttp2_submit_settings(session, ng.NGHTTP2_FLAG_NONE, null, 0) != 0) return error.SettingsFailed;
        try flush(session, conn, false);

        var buf: [4096]u8 = undefined;
        var remaining: usize = 16 * 1024;
        while (remaining != 0) {
            const n = try conn.read(buf[0..@min(buf.len, remaining)]);
            if (n == 0) {
                if (peer.observed == 0) return error.MissingQuery;
                return;
            }
            remaining -= n;
            const done = peer.observed != 0;
            if (ng.nghttp2_session_mem_recv2(session, &buf, n) != n) return error.UnexpectedQuery;
            // Keep reading control frames until shutdown to catch a second POST.
            if (done) continue;
            if (peer.observed == 0) {
                try flush(session, conn, false);
                continue;
            }
            switch (peer.mode) {
                .disconnect => return,
                .cancel => peer.interrupt.cancel(peer.io, &peer.flag),
                else => {
                    try self.reply(session);
                    try flush(session, conn, peer.mode == .reply);
                    if (self.sent != loop_reply.len) return error.IncompleteReply;
                    if (peer.mode == .missing_end) try conn.close();
                },
            }
        }
        return error.RequestTooLarge;
    }

    fn onHeader(
        _: ?*ng.nghttp2_session,
        _: [*c]const ng.nghttp2_frame,
        name: [*c]const u8,
        name_len: usize,
        value: [*c]const u8,
        value_len: usize,
        _: u8,
        ctx: ?*anyopaque,
    ) callconv(.c) c_int {
        const self: *H2Peer = @ptrCast(@alignCast(ctx.?));
        if (self.stream_id != 0) return ng.NGHTTP2_ERR_CALLBACK_FAILURE;
        for (self.expected, 0..) |want, i| {
            if (!std.mem.eql(u8, want.name, name[0..name_len])) continue;
            if (self.seen[i] or !std.mem.eql(u8, want.value, value[0..value_len])) return ng.NGHTTP2_ERR_CALLBACK_FAILURE;
            self.seen[i] = true;
        }
        return 0;
    }

    fn onData(
        _: ?*ng.nghttp2_session,
        _: u8,
        stream_id: i32,
        data: [*c]const u8,
        len: usize,
        ctx: ?*anyopaque,
    ) callconv(.c) c_int {
        const self: *H2Peer = @ptrCast(@alignCast(ctx.?));
        const rest = loop_query[self.received..];
        if (stream_id != self.stream_id or len > rest.len or !std.mem.eql(u8, rest[0..len], data[0..len]))
            return ng.NGHTTP2_ERR_CALLBACK_FAILURE;
        self.received += len;
        return 0;
    }

    fn onFrame(_: ?*ng.nghttp2_session, frame: [*c]const ng.nghttp2_frame, ctx: ?*anyopaque) callconv(.c) c_int {
        const self: *H2Peer = @ptrCast(@alignCast(ctx.?));
        const hd = frame.*.hd;
        switch (hd.type) {
            ng.NGHTTP2_HEADERS => {
                if (self.stream_id != 0 or std.mem.findScalar(bool, &self.seen, false) != null)
                    return ng.NGHTTP2_ERR_CALLBACK_FAILURE;
                self.stream_id = hd.stream_id;
            },
            ng.NGHTTP2_DATA => if (hd.stream_id != self.stream_id) return ng.NGHTTP2_ERR_CALLBACK_FAILURE,
            else => return 0,
        }
        if (hd.flags & ng.NGHTTP2_FLAG_END_STREAM != 0) {
            if (self.received != loop_query.len) return ng.NGHTTP2_ERR_CALLBACK_FAILURE;
            self.peer.observed += 1;
        }
        return 0;
    }

    fn field(name: []const u8, value: []const u8) ng.nghttp2_nv {
        return .{ .name = @constCast(name.ptr), .namelen = name.len, .value = @constCast(value.ptr), .valuelen = value.len };
    }

    fn reply(self: *H2Peer, session: ?*ng.nghttp2_session) !void {
        const mode = self.peer.mode;
        var fields: [8]ng.nghttp2_nv = undefined;
        var headers: std.ArrayList(ng.nghttp2_nv) = .initBuffer(&fields);
        headers.appendAssumeCapacity(field(":status", if (mode == .wrong_status) "302" else "200"));
        headers.appendAssumeCapacity(field("content-type", "application/dns-message"));
        // Without Content-Length the client must enforce capacity on DATA.
        if (mode != .small_output) headers.appendAssumeCapacity(field("content-length", switch (mode) {
            .short_body => "20",
            .long_body => "18",
            else => "19",
        }));
        if (mode != .trailer_age) headers.appendAssumeCapacity(field("age", "55"));
        const large: [2048]u8 = @splat('x');
        switch (mode) {
            .duplicate_age => headers.appendAssumeCapacity(field("age", "55")),
            .oversized_field => headers.appendAssumeCapacity(field("x", &large)),
            .oversized_metadata => for (0..4) |_| headers.appendAssumeCapacity(field("x", large[0..2047])),
            else => {},
        }
        const provider: ng.nghttp2_data_provider2 = .{ .read_callback = provide };
        if (ng.nghttp2_submit_response2(session, self.stream_id, headers.items.ptr, headers.items.len, &provider) != 0)
            return error.ReplyFailed;
    }

    fn provide(
        session: ?*ng.nghttp2_session,
        stream_id: i32,
        buf: [*c]u8,
        len: usize,
        flags: [*c]u32,
        _: [*c]ng.nghttp2_data_source,
        ctx: ?*anyopaque,
    ) callconv(.c) ng.nghttp2_ssize {
        const self: *H2Peer = @ptrCast(@alignCast(ctx.?));
        // Force multiple DATA frames, ending only on the last fragment.
        const n = @min(len, 7, loop_reply.len - self.sent);
        @memcpy(buf[0..n], loop_reply[self.sent..][0..n]);
        self.sent += n;
        if (self.sent == loop_reply.len) {
            flags.* = ng.NGHTTP2_DATA_FLAG_EOF;
            if (self.peer.mode == .missing_end or self.peer.mode == .trailer_age)
                flags.* |= ng.NGHTTP2_DATA_FLAG_NO_END_STREAM;
            if (self.peer.mode == .trailer_age) {
                const trailer = field("age", "55");
                if (ng.nghttp2_submit_trailer(session, stream_id, &trailer, 1) != 0) return ng.NGHTTP2_ERR_CALLBACK_FAILURE;
            }
        }
        return @intCast(n);
    }

    fn flush(session: ?*ng.nghttp2_session, conn: *tls.Connection, split: bool) !void {
        // Send malformed responses in one write so an early rejection cannot
        // race a subsequent write. Split the final valid DATA frame across TLS.
        var buf: [16 * 1024]u8 = undefined;
        var writer = std.Io.Writer.fixed(&buf);
        while (true) {
            var data: [*c]const u8 = null;
            const n = ng.nghttp2_session_mem_send2(session, &data);
            if (n < 0) return error.ReplyFailed;
            if (n == 0) break;
            try writer.writeAll(data[0..@intCast(n)]);
        }
        const bytes = writer.buffered();
        if (split) {
            if (bytes.len < 2) return error.IncompleteReply;
            try conn.writeAll(bytes[0 .. bytes.len - 1]);
            try conn.writeAll(bytes[bytes.len - 1 ..]);
        } else {
            try conn.writeAll(bytes);
        }
    }
};

fn exerciseTls(cases: []const TlsPeer.Mode, kinds: []const TlsPeer.Kind) !void {
    var vtable = testing.io.vtable.*;
    vtable.now = TlsPeer.now;
    const io = std.Io{ .vtable = &vtable, .userdata = testing.io.userdata };
    var auth = try tls.config.CertKeyPair.fromSlice(
        testing.allocator,
        io,
        @embedFile("fixtures/doh-cert.pem"),
        @embedFile("fixtures/doh-key.pem"),
    );
    defer auth.deinit(testing.allocator);
    for (kinds) |kind| {
        for (cases) |mode| try TlsPeer.exercise(io, &auth, kind, mode);
    }
}

test "N08 audit-F16 local CA DoT and H2 send once, reject H1 before DNS, preserve trust reset and Age" {
    try exerciseTls(&.{.reply}, &.{ .h1, .no_alpn });
    try exerciseTls(&.{ .reply, .disconnect, .cancel, .cancel_handshake, .wrong_name, .untrusted }, &.{ .dot, .h2 });
}

test "N08 audit-F28 fragmented HTTP/2 DoH rejects incomplete streams, invalid headers and oversized data" {
    try exerciseTls(&.{
        .wrong_status,
        .missing_end,
        .duplicate_age,
        .trailer_age,
        .short_body,
        .long_body,
        .small_output,
        .oversized_field,
        .oversized_metadata,
    }, &.{.h2});
}

test "stream retry classification rejects terminal TLS and protocol errors" {
    try testing.expect(upstream.isRetryableStreamFailure(error.ConnectionReset));
    try testing.expect(upstream.isRetryableStreamFailure(error.TransportFailure));
    try testing.expect(!upstream.isRetryableStreamFailure(error.TlsHandshakeFailed));
    try testing.expect(upstream.isRetryableStreamFailure(error.Unreachable));
    try testing.expect(!upstream.isRetryableStreamFailure(error.TlsTrustFailed));
    try testing.expect(!upstream.isRetryableStreamFailure(error.TlsHostnameMismatch));
    try testing.expect(!upstream.isRetryableStreamFailure(error.Timeout));
    try testing.expect(!upstream.isRetryableStreamFailure(error.Cancelled));
    try testing.expect(!upstream.isRetryableStreamFailure(error.MalformedFrame));
    try testing.expect(!upstream.isRetryableStreamFailure(error.ResponseTooLarge));
}

const doh_body = "\x20\x01\x81\x80\x00\x00\x00\x00\x00\x00\x00\x00";

test "N08 audit-F12 HTTP/2 Age defaults to zero, saturates and rejects malformed or duplicate values" {
    const Case = struct { value: []const u8, expected: u32 };
    var out: [64]u8 = undefined;
    const media: upstream.DohHeader = .{ .name = "content-type", .value = "application/dns-message" };
    const nines: [100]u8 = @splat('9');
    try testing.expectEqual(@as(u32, 0), (try upstream.validateDohResponseWithMetadata(200, &.{media}, doh_body, &out)).http_age_sec);
    for ([_]Case{
        .{ .value = "0", .expected = 0 },
        .{ .value = "\t0055 ", .expected = 55 },
        .{ .value = "60", .expected = 60 },
        .{ .value = "61", .expected = 61 },
        .{ .value = &nines, .expected = std.math.maxInt(u32) },
    }) |case| {
        const h2 = try upstream.validateDohResponseWithMetadata(200, &.{ media, .{ .name = "AGE", .value = case.value } }, doh_body, &out);
        try testing.expectEqual(case.expected, h2.http_age_sec);
        try testing.expectEqualSlices(u8, doh_body, out[0..h2.len]);
    }
    for ([_][]const u8{ "", " ", "-1", "+1", "1.5", "1_2", "0x1", "2, 3", nines ++ "z" }) |value| {
        try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(200, &.{ media, .{ .name = "age", .value = value } }, doh_body, &out));
    }
    const age: upstream.DohHeader = .{ .name = "Age", .value = "0" };
    try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(200, &.{ media, age, age }, doh_body, &out));
}

test "N08 audit-F28 HTTP/2 DoH preserves trailing DNS bytes for wire validation and bounds declared lengths" {
    var out: [64]u8 = undefined;
    const media: upstream.DohHeader = .{ .name = "content-type", .value = "application/dns-message" };
    const n = try upstream.validateDohResponse(200, &.{media}, loop_reply ++ "X", &out);
    try testing.expectError(error.TrailingBytes, wire.decodeMessage(testing.allocator, out[0..n]));
    const nines: [100]u8 = @splat('9');
    for ([_][]const u8{ "65536", &nines }) |length| {
        try testing.expectError(error.ResponseTooLarge, upstream.validateDohResponse(200, &.{
            media, .{ .name = "content-length", .value = length },
        }, doh_body, &out));
    }
    const zeros: [100]u8 = @splat('0');
    try testing.expectEqual(doh_body.len, try upstream.validateDohResponse(200, &.{
        media, .{ .name = "content-length", .value = zeros ++ "12" },
    }, doh_body, &out));
    try testing.expectEqualSlices(u8, doh_body, out[0..doh_body.len]);
}

test "F01 HTTP/2 DoH bounds individual fields and the entire uncompressed field section" {
    const media: upstream.DohHeader = .{ .name = "content-type", .value = "application/dns-message" };
    const value: [2048]u8 = @splat('a');
    const full: upstream.DohHeader = .{ .name = "x", .value = value[0..2047] };
    var out: [doh_body.len]u8 = undefined;
    try testing.expectError(error.ResponseTooLarge, upstream.validateDohResponse(200, &.{
        media, .{ .name = "x", .value = &value },
    }, doh_body, &out));

    // RFC 9113 counts 32 octets per decoded field, including :status.
    const used = ":status".len + "200".len + 32 + media.name.len + media.value.len + 32 + 3 * (2048 + 32);
    const tail = 8192 - used - "x".len - 32;
    var fields = [_]upstream.DohHeader{ media, full, full, full, .{ .name = "x", .value = value[0..tail] } };
    try testing.expectEqual(doh_body.len, try upstream.validateDohResponse(200, &fields, doh_body, &out));
    fields[4].value = value[0 .. tail + 1];
    try testing.expectError(error.ResponseTooLarge, upstream.validateDohResponse(200, &fields, doh_body, &out));
}

test "N08 HTTP/2 DoH validation accepts DNS bodies and valid metadata" {
    const content_types = [_][]const u8{
        "application/dns-message",
        "Application/DNS-Message; charset=\"binary\"",
        " \tapplication/dns-message ; charset=binary\t ",
    };
    var out: [doh_body.len + 4]u8 = undefined;
    for (content_types) |content_type| {
        @memset(out[0..], 0xa5);
        const headers = [_]upstream.DohHeader{
            .{ .name = "content-type", .value = content_type },
            .{ .name = "Content-Length", .value = " 12 " },
            .{ .name = "Content-Encoding", .value = " identity " },
            .{ .name = "X-Trace", .value = "ok" },
        };
        const n = try upstream.validateDohResponse(200, &headers, doh_body, &out);
        try testing.expectEqual(@as(usize, doh_body.len), n);
        try testing.expectEqualSlices(u8, doh_body, out[0..n]);
        try testing.expectEqual(@as(u8, 0xa5), out[n]);
    }
}

test "N08 HTTP/2 DoH validation rejects status, content-type and unsafe header metadata" {
    var out: [64]u8 = undefined;
    const ok_type = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
    };
    try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(302, &ok_type, doh_body, &out));

    const duplicate_type = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
        .{ .name = "CONTENT-TYPE", .value = "application/dns-message" },
    };
    const wrong_type = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message-bad" },
    };
    const bad_parameters = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message; p=\"bad" },
    };
    const invalid_encoding = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
        .{ .name = "Content-Encoding", .value = "gzip" },
    };
    const duplicate_encoding = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
        .{ .name = "Content-Encoding", .value = "identity" },
        .{ .name = "Content-Encoding", .value = "identity" },
    };
    const content_range = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
        .{ .name = "Content-Range", .value = "bytes 0-11/12" },
    };
    const transfer_encoding = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
        .{ .name = "Transfer-Encoding", .value = "chunked" },
    };
    const invalid = [_][]const upstream.DohHeader{
        &[_]upstream.DohHeader{},
        &duplicate_type,
        &wrong_type,
        &bad_parameters,
        &invalid_encoding,
        &duplicate_encoding,
        &content_range,
        &transfer_encoding,
    };
    for (invalid) |headers| {
        try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(200, headers, doh_body, &out));
    }
    for ([_]upstream.DohHeader{
        .{ .name = "Bad Name", .value = "value" },
        .{ .name = "x-header", .value = "bad\x00value" },
        .{ .name = "x-header", .value = "bad\r\nvalue" },
    }) |header| {
        try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(200, &.{ ok_type[0], header }, doh_body, &out));
    }
}

test "N08 HTTP/2 DoH validation enforces content-length and bounded body sizes" {
    var small_out: [64]u8 = undefined;
    const ok_type = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
    };
    const duplicate_length = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
        .{ .name = "Content-Length", .value = "12" },
        .{ .name = "content-length", .value = "12" },
    };
    const invalid_length = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
        .{ .name = "Content-Length", .value = "1_2" },
    };
    const mismatch = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
        .{ .name = "Content-Length", .value = "13" },
    };
    try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(200, &ok_type, doh_body[0 .. wire.header_len - 1], &small_out));
    try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(200, &duplicate_length, doh_body, &small_out));
    try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(200, &invalid_length, doh_body, &small_out));
    try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(200, &mismatch, doh_body, &small_out));
    try testing.expectError(error.MalformedFrame, upstream.validateDohResponse(200, &.{
        ok_type[0], .{ .name = "content-length", .value = "11" },
    }, doh_body, &small_out));
    try testing.expectError(error.ResponseTooLarge, upstream.validateDohResponse(200, &ok_type, doh_body, small_out[0 .. doh_body.len - 1]));

    const maximum: [wire.max_message_len]u8 = @splat(0x5a);
    var out: [wire.max_message_len + 1]u8 = undefined;
    var cl_buf: [16]u8 = undefined;
    const cl = try std.fmt.bufPrint(&cl_buf, "{d}", .{wire.max_message_len});
    const max_headers = [_]upstream.DohHeader{
        .{ .name = "Content-Type", .value = "application/dns-message" },
        .{ .name = "Content-Length", .value = cl },
    };
    try testing.expectEqual(wire.max_message_len, try upstream.validateDohResponse(200, &max_headers, &maximum, &out));
    try testing.expectEqualSlices(u8, &maximum, out[0..wire.max_message_len]);

    const over_body: [wire.max_message_len + 1]u8 = @splat(0);
    try testing.expectError(error.ResponseTooLarge, upstream.validateDohResponse(200, &ok_type, &over_body, &out));
}

test "N08 explicit public TCP uses length-prefixed framing" {
    var rig = TestRig{};
    rig.init(1000);
    rig.scripted.addStep(.{});
    var primary = makeServer(4, 10, .public_recursive, .tcp, v4(203, 0, 113, 53), 53);
    primary.endpoint.allow_public_plaintext = true;
    var request = basicRequest(10, &primary, "www.example.com.");
    const response = try rig.resolver.exchange(testing.allocator, &request, rig.out[0..]);
    try testing.expect(response.transport == .tcp);
    try testing.expect(response.responseClass() == .answer);
    try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
    const recorded_request = &rig.scripted.recorded[0];
    const recorded = recorded_request.payload();
    const prefix: [2]u8 = recorded[0..2].*;
    try testing.expectEqual(@as(usize, wire.tcpLengthFromPrefix(prefix)) + wire.tcp_length_prefix_len, recorded.len);
}

test "N08 plaintext router public opt-in and self-bootstrap rules fail closed" {
    // Router plaintext is allowed only for an explicitly configured LAN address.
    {
        var rig = TestRig{};
        rig.init(1000);
        var primary = makeServer(1, 10, .lan_router, .udp, v4(203, 0, 113, 53), 53);
        var request = basicRequest(10, &primary, "printer.home.home.arpa.");
        try expectReject(error.LanRouterAddressRequired, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);
    }
    // Public plaintext requires explicit opt-in; an explicit UDP public route works.
    {
        var rig = TestRig{};
        rig.init(1000);
        var denied = makeServer(4, 10, .public_recursive, .udp, v4(203, 0, 113, 53), 53);
        var denied_request = basicRequest(10, &denied, "www.example.com.");
        try expectReject(error.PlaintextPublicDenied, rig.resolver.exchange(testing.allocator, &denied_request, rig.out[0..]));
        try expectNoSends(&rig);

        var allowed = publicUdpServer(4, 10);
        rig.scripted.addStep(.{});
        var allowed_request = basicRequest(10, &allowed, "www.example.com.");
        const response = try rig.resolver.exchange(testing.allocator, &allowed_request, rig.out[0..]);
        try testing.expect(response.responseClass() == .answer);
    }
    // TLS requires explicit bootstrap IP, server name and trust-anchor identity.
    {
        var rig = TestRig{};
        rig.init(1000);
        var missing_bootstrap = makeTlsServer(4, 10, v4(203, 0, 113, 53), 853, "dns.test", "test-root");
        missing_bootstrap.endpoint.bootstrap.address = null;
        var request = basicRequest(10, &missing_bootstrap, "www.example.com.");
        try expectReject(error.MissingBootstrap, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);

        var missing_name = makeTlsServer(4, 10, v4(203, 0, 113, 53), 853, "", "test-root");
        request = basicRequest(10, &missing_name, "www.example.com.");
        try expectReject(error.InvalidTlsIdentity, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));

        var missing_anchor = makeTlsServer(4, 10, v4(203, 0, 113, 53), 853, "dns.test", "");
        request = basicRequest(10, &missing_anchor, "www.example.com.");
        try expectReject(error.InvalidTlsIdentity, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));

        var missing_tls = makeServer(4, 10, .public_recursive, .tls, v4(203, 0, 113, 53), 853);
        request = basicRequest(10, &missing_tls, "www.example.com.");
        try expectReject(error.InvalidTlsIdentity, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);
    }
    // Wildcard listeners and local interface addresses are self-bootstrap targets.
    {
        var rig = TestRig{};
        rig.init(1000);
        const listeners = [_]upstream.LocalListener{.{ .address = v4(0, 0, 0, 0), .port = 53 }};
        rig.resolver.self_exclusions.listeners = listeners[0..];
        var loopback_primary = makeServer(1, 10, .lan_router, .udp, v4(127, 0, 0, 1), 53);
        var loopback_request = basicRequest(10, &loopback_primary, "printer.home.home.arpa.");
        try expectReject(error.SelfBootstrapForbidden, rig.resolver.exchange(testing.allocator, &loopback_request, rig.out[0..]));
        try expectNoSends(&rig);

        var primary = routerServer(1, 10, 10);
        var request = basicRequest(10, &primary, "printer.home.home.arpa.");
        const local_addresses = [_]types.IpAddress{v4(192, 168, 10, 1)};
        rig.resolver.self_exclusions.local_addresses = local_addresses[0..];
        try expectReject(error.SelfBootstrapForbidden, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);

        rig.resolver.self_exclusions.listeners = &.{};
        try expectReject(error.SelfBootstrapForbidden, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
        try expectNoSends(&rig);
    }
}

// ---------------------------------------------------------------------------
// F01: cancellation, allocation failure and bounded resources
// ---------------------------------------------------------------------------

test "F01 cancellation before and during exchange stops bounded work" {
    var rig = TestRig{};
    rig.init(1000);
    var primary = publicUdpServer(4, 10);
    var cancelled = upstream.CancelFlag.init(true);
    var request = basicRequest(10, &primary, "www.example.com.");
    request.cancel = &cancelled;
    try expectReject(error.Cancelled, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));
    try expectNoSends(&rig);
    try testing.expectEqual(@as(usize, 0), rig.clock.sleep_count);

    var during = TestRig{};
    during.init(1000);
    var during_flag = upstream.CancelFlag.init(false);
    during.scripted.cancel_flag = &during_flag;
    during.scripted.addStep(.{ .fault = .cancel_and_timeout });
    var during_request = basicRequest(10, &primary, "www.example.com.");
    during_request.cancel = &during_flag;
    try expectReject(error.Cancelled, during.resolver.exchange(testing.allocator, &during_request, during.out[0..]));
    try testing.expectEqual(@as(usize, 1), during.scripted.recorded_count);
    try testing.expectEqual(@as(usize, 1), during.random.txid_calls);
}

test "F01 audit-F14 F15 elapsed boot deadlines and cancellation beat a ready answer" {
    var rig = TestRig{};
    const primary = encryptedServer(.doh);
    var request = basicRequest(10, &primary, "x.");
    request.timeout_ms = 20;
    rig.init(1000);
    rig.scripted.addStep(.{ .advance_ms = 120_000 });
    try expectReject(error.DeadlineExceeded, rig.resolver.exchange(testing.allocator, &request, &rig.out));
    try testing.expectEqual(@as(u64, 20), rig.scripted.recorded[0].timeout_ms);
    try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);
    var flag = upstream.CancelFlag.init(false);
    rig.scripted.cancel_flag = &flag;
    request.cancel = &flag;
    rig.scripted.addStep(.{ .fault = .cancel_and_success });
    try expectReject(error.Cancelled, rig.resolver.exchange(testing.allocator, &request, &rig.out));
    try testing.expectEqual(@as(usize, 2), rig.scripted.recorded_count);

    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    var lock: std.Io.RwLock = .init;
    var system = upstream.SystemTransport.init(testing.io, testing.allocator, "test-root", &bundle, &lock);
    defer system.deinit();
    const now = bootNow();
    for ([_]types.Transport{ .udp, .tcp, .tls, .doh }) |transport| {
        var target = if (transport.isEncrypted()) encryptedServer(transport) else routerServer(1, 10, 10);
        target.endpoint.transport = transport;
        target.endpoint.bootstrap.address = v4(127, 0, 0, 1);
        var req = upstream.ExchangeRequest{
            .endpoint = target.endpoint,
            .transport = transport,
            .payload = loop_query,
            .txid = 0x2001,
            .source_port = 0,
            .started_at_ms = now -| 1000,
            .deadline_ms = now,
            .timeout_ms = 5_000,
        };
        var info = upstream.ResponseInfo{};
        try testing.expectError(error.Timeout, system.exchange(&req, &rig.out, &info));
        try testing.expectEqualDeep(upstream.AttemptTelemetry{}, info.telemetry);
        req.deadline_ms = now + 5_000;
        req.timeout_ms = 1;
        try testing.expectError(error.Timeout, system.exchange(&req, &rig.out, &info));
        req.cancel = &flag;
        try testing.expectError(error.Cancelled, system.exchange(&req, &rig.out, &info));
        try testing.expectEqual(upstream.Submission.unsent, info.submission);
        try testing.expectEqualDeep(upstream.AttemptTelemetry{}, info.telemetry);
    }
    try testing.expect(system.ioProbe() == null);
}

test "F01 allocation failure and size limits are reported without partial answers" {
    var rig = TestRig{};
    rig.init(1000);
    rig.scripted.addStep(.{});
    var primary = publicUdpServer(4, 10);
    var request = basicRequest(10, &primary, "www.example.com.");

    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try expectReject(error.OutOfMemory, rig.resolver.exchange(failing.allocator(), &request, rig.out[0..]));
    try testing.expect(failing.has_induced_failure);
    try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);

    var tiny: [4]u8 = undefined;
    try expectReject(error.OutputTooSmall, rig.resolver.exchange(testing.allocator, &request, tiny[0..]));
    try testing.expectEqual(@as(usize, 1), rig.scripted.recorded_count);

    var bounded = TestRig{};
    bounded.init(1000);
    bounded.resolver.limits.max_udp_query_len = wire.header_len + 1;
    var bounded_request = basicRequest(10, &primary, "www.example.com.");
    try expectReject(error.QueryTooLarge, bounded.resolver.exchange(testing.allocator, &bounded_request, bounded.out[0..]));
    try expectNoSends(&bounded);

    var invalid = TestRig{};
    invalid.init(1000);
    invalid.resolver.limits.max_total_attempts = 0;
    var invalid_request = basicRequest(10, &primary, "www.example.com.");
    try expectReject(error.InvalidLimits, invalid.resolver.exchange(testing.allocator, &invalid_request, invalid.out[0..]));
    try expectNoSends(&invalid);
}

test "F01 retries backoff and source randomization hooks remain bounded" {
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.limits.max_attempts_per_server = 3;
    rig.resolver.limits.max_total_attempts = 3;
    rig.resolver.limits.attempt_timeout_ms = 10;
    rig.resolver.limits.backoff_base_ms = 10;
    rig.resolver.limits.backoff_max_ms = 15;
    rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 1 });
    rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 1 });
    rig.scripted.addStep(.{ .fault = .timeout, .advance_ms = 1 });
    var primary = routerServer(1, 10, 10);
    var request = basicRequest(10, &primary, "printer.home.home.arpa.");
    try expectReject(error.UpstreamTimeout, rig.resolver.exchange(testing.allocator, &request, rig.out[0..]));

    try testing.expectEqual(@as(usize, 3), rig.scripted.recorded_count);
    try testing.expectEqual(@as(usize, 3), rig.random.txid_calls);
    try testing.expectEqual(@as(usize, 3), rig.random.source_port_calls);
    try testing.expectEqual(@as(usize, 2), rig.clock.sleep_count);
    try testing.expectEqual(@as(u64, 10), rig.clock.sleeps[0]);
    try testing.expectEqual(@as(u64, 15), rig.clock.sleeps[1]);
    try testing.expect(rig.scripted.recorded[0].txid != rig.scripted.recorded[1].txid);
    try testing.expect(rig.scripted.recorded[1].txid != rig.scripted.recorded[2].txid);
    try testing.expect(rig.scripted.recorded[0].source_port != rig.scripted.recorded[1].source_port);
}

test "F01 audit-F14 unavailable boot clock cannot create a fresh upstream budget" {
    const Clock = struct {
        fn unavailable(_: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
            return .{ .nanoseconds = 0 };
        }
    };
    var vtable = testing.io.vtable.*;
    vtable.now = Clock.unavailable;
    var clock = upstream.SystemClock.init(.{ .userdata = testing.io.userdata, .vtable = &vtable });
    var rig = TestRig{};
    rig.init(1000);
    rig.resolver.clock = clock.clock();
    const primary = routerServer(1, 10, 10);
    const req = basicRequest(10, &primary, "x.");
    rig.scripted.addStep(.{});
    try expectReject(error.DeadlineExceeded, rig.resolver.exchange(testing.allocator, &req, &rig.out));
    try expectNoSends(&rig);
}
