const std = @import("std");
const routes = @import("routes");

const testing = std.testing;

fn ip(text: []const u8) routes.IpAddress {
    return routes.IpAddress.parse(text) catch unreachable;
}

fn prefix(text: []const u8) routes.IpPrefix {
    return routes.IpPrefix.parse(text) catch unreachable;
}

fn endpoint(text: []const u8) routes.Endpoint {
    return routes.Endpoint.parse(text) catch unreachable;
}

fn dnsName(text: []const u8) routes.DomainName {
    return routes.DomainName.parse(text) catch unreachable;
}

fn ingressForView(view_name: []const u8) routes.Ingress {
    if (std.mem.eql(u8, view_name, "home")) return .{ .source = ip("192.168.10.50") };
    if (std.mem.eql(u8, view_name, "iot")) return .{ .source = ip("192.168.20.50") };
    if (std.mem.eql(u8, view_name, "guest")) return .{ .source = ip("192.168.30.50") };
    return .{ .source = ip("192.168.40.50") };
}

fn fixtureConfigWith(iot_enabled: bool, iot_server: []const u8) !routes.Config {
    var config = routes.Config.init();
    try config.addView("home");
    try config.addView("iot");
    try config.addView("guest");

    try config.addTrustedPrefix("home", prefix("192.168.10.0/24"), null);
    try config.addTrustedPrefix("home", prefix("fd42:10::/64"), null);
    try config.addTrustedPrefix("iot", prefix("192.168.20.0/24"), null);
    try config.addTrustedPrefix("iot", prefix("fd42:20::/64"), null);
    try config.addTrustedPrefix("guest", prefix("192.168.30.0/24"), null);

    try config.setViewLocalSuffix("home", dnsName("home.home.arpa."));
    try config.setViewLocalSuffix("iot", dnsName("iot.home.arpa."));
    try config.setViewLocalSuffix("guest", dnsName("guest.home.arpa."));

    try config.importRevServerLine("home", "home", "true,192.168.10.0/24,192.168.10.1,home.home.arpa");
    try config.importRevServerLine("home", "home", "true,fd42:10::/64,192.168.10.1,home.home.arpa");

    const enabled_text = if (iot_enabled) "true" else "false";
    var iot_v4_buffer: [160]u8 = undefined;
    const iot_v4_line = try std.fmt.bufPrint(
        &iot_v4_buffer,
        "{s},192.168.20.0/24,{s},iot.home.arpa",
        .{ enabled_text, iot_server },
    );
    try config.importRevServerLine("iot", "iot", iot_v4_line);
    var iot_v6_buffer: [160]u8 = undefined;
    const iot_v6_line = try std.fmt.bufPrint(
        &iot_v6_buffer,
        "{s},fd42:20::/64,{s},iot.home.arpa",
        .{ enabled_text, iot_server },
    );
    try config.importRevServerLine("iot", "iot", iot_v6_line);

    try config.importRevServerLine("guest", "guest", "true,192.168.30.0/24,192.168.30.1,guest.home.arpa");

    try config.allowDestination("home", "home");
    try config.allowDestination("home", "iot");
    try config.allowDestination("iot", "iot");
    try config.allowDestination("guest", "guest");
    try config.setPublicUpstream("P", endpoint("198.51.100.10"));
    return config;
}

fn fixtureConfig() !routes.Config {
    return fixtureConfigWith(true, "192.168.20.1#5354");
}

fn fixtureTable() !routes.RouteTable {
    const config = try fixtureConfig();
    return config.compile(1);
}

fn expectDecision(
    table: *const routes.RouteTable,
    ingress: routes.Ingress,
    qtype: routes.QueryType,
    qname: []const u8,
    expected_result: routes.ResultCode,
    expected_name: ?[]const u8,
    expected_endpoint: ?routes.Endpoint,
) !void {
    const decision = table.decide(ingress, .{ .name = qname, .qtype = qtype });
    try testing.expectEqual(expected_result, decision.result);
    try testing.expectEqual(table.generation, decision.generation);
    if (expected_endpoint) |expected| {
        const destination = decision.destination orelse return error.ExpectedUpstreamDestination;
        try testing.expect(destination.endpoint.eql(expected));
        if (expected_name) |name| {
            try testing.expectEqualStrings(name, destination.name.slice());
        }
        try testing.expect(decision.sendsUpstream());
    } else {
        try testing.expect(decision.destination == null);
        try testing.expect(!decision.sendsUpstream());
    }
}

fn hexDigit(value: u8) u8 {
    return if (value < 10) '0' + value else 'a' + (value - 10);
}

fn v6ReverseName(buffer: []u8, bytes: [16]u8) []const u8 {
    var len: usize = 0;
    var index: usize = 0;
    while (index < 16) : (index += 1) {
        const byte = bytes[15 - index];
        buffer[len] = hexDigit(byte & 0x0f);
        len += 1;
        buffer[len] = '.';
        len += 1;
        buffer[len] = hexDigit(byte >> 4);
        len += 1;
        buffer[len] = '.';
        len += 1;
    }
    const suffix = "ip6.arpa.";
    @memcpy(buffer[len .. len + suffix.len], suffix);
    return buffer[0 .. len + suffix.len];
}

fn reverseName(buffer: []u8, address: routes.IpAddress) []const u8 {
    return switch (address) {
        .v4 => |bytes| std.fmt.bufPrint(
            buffer,
            "{d}.{d}.{d}.{d}.in-addr.arpa.",
            .{ bytes[3], bytes[2], bytes[1], bytes[0] },
        ) catch unreachable,
        .v6 => |bytes| v6ReverseName(buffer, bytes),
    };
}

fn expectReverse(
    table: *const routes.RouteTable,
    view_name: []const u8,
    address_text: []const u8,
    expected_result: routes.ResultCode,
    expected_name: ?[]const u8,
    expected_endpoint: ?routes.Endpoint,
) !void {
    var buffer: [160]u8 = undefined;
    const qname = reverseName(&buffer, ip(address_text));
    try expectDecision(table, ingressForView(view_name), .ptr, qname, expected_result, expected_name, expected_endpoint);
}

const Vector = struct {
    id: []const u8,
    view: []const u8,
    qtype: routes.QueryType,
    qname: []const u8,
    expected_destination: ?[]const u8,
    result: routes.ResultCode,
};

fn expectedVectorDestination(label: []const u8) struct { name: []const u8, endpoint: routes.Endpoint, kind: routes.DestinationKind } {
    if (std.mem.eql(u8, label, "R10")) return .{ .name = "home", .endpoint = endpoint("192.168.10.1"), .kind = .local_router };
    if (std.mem.eql(u8, label, "R20")) return .{ .name = "iot", .endpoint = endpoint("192.168.20.1#5354"), .kind = .local_router };
    if (std.mem.eql(u8, label, "R30")) return .{ .name = "guest", .endpoint = endpoint("192.168.30.1"), .kind = .local_router };
    if (std.mem.eql(u8, label, "P")) return .{ .name = "P", .endpoint = endpoint("198.51.100.10"), .kind = .public_upstream };
    unreachable;
}

test "V01-V20 Section 3 routing matrix" {
    const table = try fixtureTable();
    const vectors = [_]Vector{
        .{ .id = "V01", .view = "home", .qtype = .ptr, .qname = "42.20.168.192.in-addr.arpa.", .expected_destination = "R20", .result = .noerror },
        .{ .id = "V02", .view = "iot", .qtype = .ptr, .qname = "42.10.168.192.in-addr.arpa.", .expected_destination = null, .result = .refused },
        .{ .id = "V03", .view = "home", .qtype = .aaaa, .qname = "Tv.IOT.Home.Arpa.", .expected_destination = "R20", .result = .noerror },
        .{ .id = "V04", .view = "guest", .qtype = .a, .qname = "tv.iot.home.arpa.", .expected_destination = null, .result = .refused },
        .{ .id = "V05", .view = "home", .qtype = .ptr, .qname = "a.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.d.f.ip6.arpa.", .expected_destination = "R20", .result = .noerror },
        .{ .id = "V06", .view = "guest", .qtype = .ptr, .qname = "a.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.d.f.ip6.arpa.", .expected_destination = null, .result = .refused },
        .{ .id = "V07", .view = "home", .qtype = .a, .qname = "unknown.home.arpa.", .expected_destination = null, .result = .nxdomain },
        .{ .id = "V08", .view = "iot", .qtype = .ptr, .qname = "1.99.168.192.in-addr.arpa.", .expected_destination = null, .result = .nxdomain },
        .{ .id = "V09", .view = "home", .qtype = .a, .qname = "notiot.home.arpa.", .expected_destination = null, .result = .nxdomain },
        .{ .id = "V10", .view = "home", .qtype = .a, .qname = "tv.iot.home.arpa.example.com.", .expected_destination = "P", .result = .noerror },
        .{ .id = "V11", .view = "guest", .qtype = .a, .qname = "www.example.com.", .expected_destination = "P", .result = .noerror },
        .{ .id = "V12", .view = "iot", .qtype = .a, .qname = "printer.", .expected_destination = null, .result = .refused },
        .{ .id = "V13", .view = "home", .qtype = .ptr, .qname = "8.8.8.8.in-addr.arpa.", .expected_destination = "P", .result = .noerror },
        .{ .id = "V14", .view = "home", .qtype = .a, .qname = "printer.home.home.arpa.", .expected_destination = "R10", .result = .noerror },
        .{ .id = "V15", .view = "unknown", .qtype = .a, .qname = "www.example.com.", .expected_destination = null, .result = .refused },
        .{ .id = "V16", .view = "guest", .qtype = .aaaa, .qname = "phone.guest.home.arpa.", .expected_destination = "R30", .result = .noerror },
        .{ .id = "V17", .view = "iot", .qtype = .srv, .qname = "_service._tcp.iot.home.arpa.", .expected_destination = "R20", .result = .noerror },
        .{ .id = "V18", .view = "home", .qtype = .a, .qname = "tv.local.", .expected_destination = null, .result = .refused },
        .{ .id = "V19", .view = "iot", .qtype = .ptr, .qname = "42.20.168.192.in-addr.arpa.", .expected_destination = "R20", .result = .noerror },
        .{ .id = "V20", .view = "guest", .qtype = .ptr, .qname = "42.20.168.192.in-addr.arpa.", .expected_destination = null, .result = .refused },
    };
    try testing.expectEqual(@as(usize, 20), vectors.len);
    for (vectors) |vector| {
        const decision = table.decide(ingressForView(vector.view), .{ .name = vector.qname, .qtype = vector.qtype });
        try testing.expectEqual(vector.result, decision.result);
        try testing.expectEqual(table.generation, decision.generation);
        if (vector.expected_destination) |label| {
            const expected = expectedVectorDestination(label);
            const destination = decision.destination orelse return error.ExpectedUpstreamDestination;
            try testing.expectEqualStrings(expected.name, destination.name.slice());
            try testing.expect(destination.endpoint.eql(expected.endpoint));
            try testing.expectEqual(expected.kind, destination.kind);
            try testing.expect(decision.sendsUpstream());
        } else {
            try testing.expect(decision.destination == null);
            try testing.expect(!decision.sendsUpstream());
        }
    }
}

test "R01 Pi-hole import merges equivalent suffix routes and protects disabled namespaces" {
    var config = try fixtureConfig();
    try config.importRevServerLine("home", "home", "false,192.168.99.0/24,192.168.10.1,retired.home.arpa");
    try config.importRevServerLine("home", "home", "true,192.168.77.0/24,192.168.10.1");
    const table = try config.compile(1);
    const counts = table.counts();
    try testing.expectEqual(@as(usize, 3), counts.views);
    try testing.expectEqual(@as(usize, 3), counts.destinations);
    // Five fixture prefixes plus one disabled and one reverse-only prefix.
    try testing.expectEqual(@as(usize, 7), counts.prefix_routes);
    // The IPv4/IPv6 entries for each domain merge into one suffix route;
    // only the disabled retired domain adds another suffix.
    try testing.expectEqual(@as(usize, 4), counts.suffix_routes);

    try expectDecision(&table, ingressForView("home"), .a, "tv.iot.home.arpa.", .noerror, "iot", endpoint("192.168.20.1#5354"));
    try expectDecision(&table, ingressForView("home"), .a, "retired.home.arpa.", .nxdomain, null, null);
    try expectDecision(&table, ingressForView("home"), .a, "host.retired.home.arpa.", .nxdomain, null, null);
    try expectReverse(&table, "home", "192.168.99.1", .nxdomain, null, null);
    try expectReverse(&table, "home", "192.168.77.1", .noerror, "home", endpoint("192.168.10.1"));

    const parsed = try routes.parseRevServerLine("true,192.168.20.0/24,192.168.20.1#5354");
    try testing.expect(parsed.enabled);
    try testing.expect(parsed.domain == null);
    try testing.expectEqual(@as(u16, 5354), parsed.server.port);
    const with_domain = try routes.parseRevServerLine("TRUE,fd42:10::/64,192.168.10.1,Home.Home.Arpa");
    try testing.expect(with_domain.enabled);
    try testing.expectEqualStrings("home.home.arpa.", with_domain.domain.?.slice());
}

test "R01 F04 mixed enabled owners reject the entire route pair in either order" {
    for ([_]bool{ true, false }) |enabled| {
        var config = try fixtureConfig();
        const network = prefix("8.8.4.0/24");
        const suffix = dnsName("lab.example.net.");
        const peer = endpoint("192.168.20.1#5354");
        try config.addNativeRoute("iot", "iot", network, suffix, enabled);
        try testing.expectError(error.ConflictingPrefixRoute, config.addNativeRoute(
            "guest",
            "iot",
            network,
            dnsName("unused.example.net."),
            !enabled,
        ));
        try testing.expectError(error.ConflictingSuffixRoute, config.installRevServerEntry("guest", "unused", .{
            .network = prefix("8.8.5.0/24"),
            .domain = suffix,
            .server = peer,
            .enabled = !enabled,
        }));
        try testing.expectError(error.UnknownDestination, config.allowDestination("guest", "unused"));

        // The rejected owner must not turn a single-owner cross-grant into a
        // shared route, and an equivalent second address family still merges.
        try config.addNativeRoute("iot", "iot", prefix("fd42:77::/64"), suffix, enabled);
        const table = try config.compile(1);
        const result: routes.ResultCode = if (enabled) .noerror else .nxdomain;
        const target: ?routes.Endpoint = if (enabled) peer else null;
        try expectDecision(&table, ingressForView("home"), .a, "host.lab.example.net.", result, "iot", target);
        try expectReverse(&table, "home", "8.8.4.1", result, "iot", target);
        try expectReverse(&table, "home", "fd42:77::1", result, "iot", target);
        try expectDecision(&table, ingressForView("home"), .a, "unused.example.net.", .noerror, "P", endpoint("198.51.100.10"));
        try expectReverse(&table, "home", "8.8.5.1", .noerror, "P", endpoint("198.51.100.10"));
    }
}

test "R01 F04 disabled children block parent routes but allow more specific enabled rules" {
    var config = try fixtureConfig();
    try config.addNativeRoute("home", "home", prefix("8.8.0.0/16"), dnsName("example.net."), true);
    try config.addNativeRoute("iot", "iot", prefix("8.8.4.0/24"), dnsName("lab.example.net."), false);
    try config.addNativeRoute("iot", "iot", prefix("8.8.4.128/25"), dnsName("open.lab.example.net."), true);
    const table = try config.compile(1);
    const home = ingressForView("home");
    try expectDecision(&table, home, .aaaa, "lab.example.net.", .nxdomain, null, null);
    try expectDecision(&table, home, .a, "host.Lab.example.net.", .nxdomain, null, null);
    try expectReverse(&table, "home", "8.8.4.1", .nxdomain, null, null);
    try expectDecision(&table, home, .a, "host.open.lab.example.net.", .noerror, "iot", endpoint("192.168.20.1#5354"));
    try expectReverse(&table, "home", "8.8.4.129", .noerror, "iot", endpoint("192.168.20.1#5354"));
    try expectDecision(&table, home, .a, "notlab.example.net.", .noerror, "home", endpoint("192.168.10.1"));
    try expectReverse(&table, "home", "8.8.5.1", .noerror, "home", endpoint("192.168.10.1"));
}

test "R01 native CIDR is explicit and endpoint ports are typed" {
    try testing.expectError(error.MissingCidr, routes.IpPrefix.parse("192.168.10.1"));
    try testing.expectError(error.NonCanonicalPrefix, routes.IpPrefix.parse("192.168.10.1/24"));
    try testing.expectError(error.InvalidPrefixLength, routes.IpPrefix.parse("192.168.10.0/33"));
    try testing.expectError(error.InvalidPrefixLength, routes.IpPrefix.parse("fd42:10::/129"));
    try testing.expectError(error.MissingCidr, routes.parseRevServerLine("true,192.168.10.1,192.168.10.1,home.home.arpa"));
    try testing.expectError(error.InvalidImportLine, routes.parseRevServerLine("true,192.168.10.0/24"));
    try testing.expectError(error.InvalidEnabledFlag, routes.parseRevServerLine("yes,192.168.10.0/24,192.168.10.1"));
    try testing.expectError(error.InvalidImportLine, routes.parseRevServerLine("true,192.168.10.0/24,192.168.10.1,bad domain"));
    try testing.expectError(error.InvalidPort, routes.parseRevServerLine("true,192.168.10.0/24,192.168.10.1#0"));

    const custom = endpoint("192.168.20.1#5354");
    try testing.expectEqual(@as(u16, 5354), custom.port);
    try testing.expect(custom.address.eql(ip("192.168.20.1")));
    const v6_custom = endpoint("[fd42::1]#5354");
    try testing.expectEqual(@as(u16, 5354), v6_custom.port);
    try testing.expect(v6_custom.address.eql(ip("fd42::1")));
    const v6_unbracketed = endpoint("fd42::1#5354");
    try testing.expect(v6_unbracketed.address.eql(ip("fd42::1")));
    try testing.expectEqual(@as(u16, 5354), v6_unbracketed.port);
}

test "R01 longest prefix, IPv4 /25, IPv6 /61 and exact hosts" {
    var config = routes.Config.init();
    try config.addView("home");
    try config.addTrustedPrefix("home", prefix("192.168.10.0/24"), null);
    try config.addDestination("a", endpoint("192.0.2.1"), false);
    try config.addDestination("b", endpoint("192.0.2.2#5354"), false);
    try config.addDestination("exact4", endpoint("192.0.2.3"), false);
    try config.addDestination("v6wide", endpoint("192.0.2.4"), false);
    try config.addDestination("v6exact", endpoint("192.0.2.5"), false);
    try config.allowDestination("home", "a");
    try config.allowDestination("home", "b");
    try config.allowDestination("home", "exact4");
    try config.allowDestination("home", "v6wide");
    try config.allowDestination("home", "v6exact");
    try config.addNativeRoute("home", "a", prefix("192.168.10.0/25"), null, true);
    try config.addNativeRoute("home", "b", prefix("192.168.10.128/25"), null, true);
    try config.addNativeRoute("home", "exact4", prefix("192.168.10.5/32"), null, true);
    try config.addNativeRoute("home", "v6wide", prefix("fd00::/61"), null, true);
    try config.addNativeRoute("home", "v6exact", prefix("fd00:0:0:0::1/128"), null, true);
    const table = try config.compile(11);

    try expectReverse(&table, "home", "192.168.10.1", .noerror, "a", endpoint("192.0.2.1"));
    try expectReverse(&table, "home", "192.168.10.127", .noerror, "a", endpoint("192.0.2.1"));
    try expectReverse(&table, "home", "192.168.10.128", .noerror, "b", endpoint("192.0.2.2#5354"));
    try expectReverse(&table, "home", "192.168.10.255", .noerror, "b", endpoint("192.0.2.2#5354"));
    try expectReverse(&table, "home", "192.168.10.5", .noerror, "exact4", endpoint("192.0.2.3"));
    try expectReverse(&table, "home", "192.168.10.6", .noerror, "a", endpoint("192.0.2.1"));
    try expectReverse(&table, "home", "192.168.20.1", .nxdomain, null, null);

    try expectReverse(&table, "home", "fd00:0:0:7::1", .noerror, "v6wide", endpoint("192.0.2.4"));
    try expectReverse(&table, "home", "fd00:0:0:8::1", .nxdomain, null, null);
    try expectReverse(&table, "home", "fd00:0:0:0::1", .noerror, "v6exact", endpoint("192.0.2.5"));
    try expectReverse(&table, "home", "fd00:0:0:0::2", .noerror, "v6wide", endpoint("192.0.2.4"));
}

test "R01 longest whole-label suffix wins without false-suffix matches" {
    var config = routes.Config.init();
    try config.addView("home");
    try config.addTrustedPrefix("home", prefix("192.168.10.0/24"), null);
    try config.addDestination("short", endpoint("192.0.2.10"), false);
    try config.addDestination("long", endpoint("192.0.2.20"), false);
    try config.allowDestination("home", "short");
    try config.allowDestination("home", "long");
    try config.addNativeRoute("home", "short", prefix("192.168.40.0/24"), dnsName("home.arpa"), true);
    try config.addNativeRoute("home", "long", prefix("192.168.41.0/24"), dnsName("iot.home.arpa"), true);
    try config.setPublicUpstream("P", endpoint("198.51.100.10"));
    const table = try config.compile(1);

    try expectDecision(&table, ingressForView("home"), .a, "tv.iot.home.arpa.", .noerror, "long", endpoint("192.0.2.20"));
    try expectDecision(&table, ingressForView("home"), .a, "iot.home.arpa.", .noerror, "long", endpoint("192.0.2.20"));
    try expectDecision(&table, ingressForView("home"), .a, "unknown.home.arpa.", .noerror, "short", endpoint("192.0.2.10"));
    // The longer iot suffix must not match the tail of "notiot".
    try expectDecision(&table, ingressForView("home"), .a, "notiot.home.arpa.", .noerror, "short", endpoint("192.0.2.10"));
    try expectDecision(&table, ingressForView("home"), .a, "tv.iot.home.arpa.example.com.", .noerror, "P", endpoint("198.51.100.10"));
}

test "R01 conflicting destinations and shared-router address rules" {
    var conflicting = try fixtureConfig();
    try conflicting.addDestination("other", endpoint("192.168.20.2"), false);
    try testing.expectError(
        error.ConflictingPrefixRoute,
        conflicting.addNativeRoute("iot", "other", prefix("192.168.20.0/24"), null, true),
    );
    try testing.expectError(
        error.ConflictingSuffixRoute,
        conflicting.addNativeRoute("iot", "other", prefix("192.168.99.0/24"), dnsName("iot.home.arpa"), true),
    );

    const table = try sharedRouterTable(false);
    try expectDecision(&table, .{ .source = ip("192.168.10.50") }, .a, "host.shared.home.arpa.", .noerror, "shared", endpoint("192.168.99.1#5354"));
    try expectDecision(&table, .{ .source = ip("192.168.20.50") }, .a, "host.shared.home.arpa.", .noerror, "shared", endpoint("192.168.99.1#5354"));
    const restricted = table.decide(.{ .source = ip("192.168.30.50") }, .{ .name = "host.shared.home.arpa." });
    try testing.expectEqual(routes.ResultCode.refused, restricted.result);
    try testing.expectEqual(routes.Reason.refused_shared_router_restricted, restricted.reason);
    try testing.expect(restricted.destination == null);

    const enforcing = try sharedRouterTable(true);
    try expectDecision(&enforcing, .{ .source = ip("192.168.30.50") }, .a, "host.shared.home.arpa.", .noerror, "shared", endpoint("192.168.99.1#5354"));
}

fn sharedRouterTable(enforce_views: bool) !routes.RouteTable {
    var config = routes.Config.init();
    try config.addView("a");
    try config.addView("b");
    try config.addView("c");
    try config.addTrustedPrefix("a", prefix("192.168.10.0/24"), null);
    try config.addTrustedPrefix("b", prefix("192.168.20.0/24"), null);
    try config.addTrustedPrefix("c", prefix("192.168.30.0/24"), null);
    try config.addDestination("shared", endpoint("192.168.99.1#5354"), enforce_views);
    try config.allowDestination("a", "shared");
    try config.allowDestination("b", "shared");
    try config.allowDestination("c", "shared");
    try config.addNativeRoute("a", "shared", prefix("192.168.99.0/24"), dnsName("shared.home.arpa"), true);
    try config.addNativeRoute("b", "shared", prefix("192.168.99.0/24"), dnsName("shared.home.arpa"), true);
    return config.compile(1);
}

test "R01 F04 endpoint aliases cannot contradict named grants, owners or enforcement" {
    var config = try fixtureConfig();
    const peer = endpoint("192.168.10.1#53");
    try config.addDestination("alias", peer, false);
    for ([_][]const u8{ "home", "iot", "guest" }) |view| {
        try config.allowDestination(view, "home");
        try config.allowDestination(view, "alias");
    }
    try config.addNativeRoute("home", "alias", prefix("8.8.4.0/24"), dnsName("lab.example.net."), true);
    const original = try config.compile(1);
    try expectDecision(&original, ingressForView("guest"), .a, "lab.example.net.", .noerror, "alias", peer);
    try expectReverse(&original, "guest", "8.8.4.1", .noerror, "alias", peer);

    try config.revokeDestination("guest", "alias");
    try testing.expectError(error.ConflictingDestinationAlias, config.compile(2));
    try config.revokeDestination("guest", "home");
    const revoked = try config.compile(2);
    try expectDecision(&revoked, ingressForView("guest"), .a, "lab.example.net.", .refused, null, null);
    try expectReverse(&revoked, "guest", "8.8.4.1", .refused, null, null);
    try expectReverse(&revoked, "iot", "8.8.4.1", .noerror, "alias", peer);

    // Even an exact duplicate must retain its named ownership for validation.
    try config.addNativeRoute("iot", "alias", prefix("192.168.10.0/24"), dnsName("home.home.arpa."), true);
    try testing.expectError(error.ConflictingDestinationAlias, config.compile(3));

    var enforcement = try fixtureConfig();
    try enforcement.addDestination("alias", peer, true);
    try enforcement.allowDestination("home", "alias");
    try enforcement.addNativeRoute("home", "alias", prefix("8.8.4.0/24"), null, true);
    try testing.expectError(error.ConflictingDestinationAlias, enforcement.compile(1));
}

test "N04 F04 shared PTR and backup choices respect the selected router's view enforcement" {
    const restricted = try sharedRouterTable(false);
    try expectReverse(&restricted, "guest", "192.168.99.42", .refused, null, null);
    try expectReverse(&restricted, "home", "192.168.99.42", .noerror, "shared", endpoint("192.168.99.1#5354"));

    for ([_]bool{ false, true }) |enforced| {
        var config = (try sharedRouterTable(true)).config;
        const backup = endpoint("192.168.99.2");
        try config.addDestination("backup", backup, enforced);
        try config.allowDestination("a", "backup");
        try config.allowDestination("c", "backup");
        try config.addNativeRouteWithFailover("a", "shared", prefix("192.168.99.0/24"), dnsName("shared.home.arpa."), true, "backup");
        const table = try config.compile(2);
        for ([_]routes.Question{
            .{ .name = "host.shared.home.arpa." },
            .{ .name = "42.99.168.192.in-addr.arpa.", .qtype = .ptr },
        }) |question| {
            const owner = table.decide(ingressForView("home"), question);
            try testing.expect(owner.failover.?.eql(backup));
            const third = table.decide(ingressForView("guest"), question);
            try testing.expect(third.destination.?.endpoint.eql(endpoint("192.168.99.1#5354")));
            try testing.expectEqual(enforced, third.failover != null);
        }
    }
}

test "R02 F11 negative cut identity follows the matched rule, not the peer or query type" {
    var config = routes.Config.init();
    try config.addView("home");
    try config.addTrustedPrefix("home", prefix("192.168.10.0/24"), null);
    const peer = endpoint("192.168.10.1");
    try config.setPublicUpstream("P", peer);
    try config.addDestination("router", peer, false);
    try config.allowDestination("home", "router");
    try config.addNativeRoute("home", "router", prefix("8.8.4.0/24"), dnsName("lab.example.net."), true);
    try config.addNativeRoute("home", "router", prefix("8.8.4.128/25"), dnsName("sub.lab.example.net."), true);
    const table = try config.compile(1);
    const home = ingressForView("home");
    const public = table.decide(home, .{ .name = "example.net." });
    const parent = table.decide(home, .{ .name = "lab.example.net." });
    const child = table.decide(home, .{ .name = "x.sub.lab.example.net." });
    const reverse = table.decide(home, .{ .name = "1.4.8.8.in-addr.arpa.", .qtype = .ptr });
    const subprefix = table.decide(home, .{ .name = "129.4.8.8.in-addr.arpa.", .qtype = .ptr });
    try testing.expect(public.namespace.kind == .public);
    try testing.expect(parent.namespace.kind == .suffix);
    try testing.expect(reverse.namespace.kind == .prefix);
    try testing.expect(public.namespace.tag() != parent.namespace.tag());
    try testing.expect(parent.namespace.tag() != child.namespace.tag());
    try testing.expect(parent.namespace.tag() != reverse.namespace.tag());
    try testing.expect(reverse.namespace.tag() != subprefix.namespace.tag());
    for ([_]routes.QueryType{ .a, .aaaa, .txt }) |qtype| {
        const same = table.decide(home, .{ .name = "x.LAB.example.net", .qtype = qtype });
        const near = table.decide(home, .{ .name = "x.notlab.example.net.", .qtype = qtype });
        try testing.expectEqual(parent.namespace.tag(), same.namespace.tag());
        try testing.expectEqual(public.namespace.tag(), near.namespace.tag());
    }
}

test "R02 canonical names, complete reverse decoding and malformed rejection" {
    const folded = try routes.DomainName.parse("Tv.IOT.Home.Arpa");
    try testing.expectEqualStrings("tv.iot.home.arpa.", folded.slice());
    const rooted = try routes.DomainName.parse("Tv.IOT.Home.Arpa.");
    try testing.expect(folded.eql(&rooted));

    const v4 = try routes.decodeReverseName("42.20.168.192.IN-ADDR.ARPA");
    try testing.expect(v4.eql(ip("192.168.20.42")));
    const v6 = try routes.decodeReverseName("a.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.d.f.ip6.arpa.");
    try testing.expect(v6.eql(ip("fd42:20::2a")));
    const v6_upper = try routes.decodeReverseName("A.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.D.F.IP6.ARPA.");
    try testing.expect(v6_upper.eql(ip("fd42:20::2a")));

    const malformed = [_][]const u8{
        "20.168.192.in-addr.arpa.",
        "1.42.20.168.192.in-addr.arpa.",
        "256.20.168.192.in-addr.arpa.",
        "042.20.168.192.in-addr.arpa.",
        "a.20.168.192.in-addr.arpa.",
        "in-addr.arpa.",
        "ip6.arpa.",
        "a.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.d.ip6.arpa.",
        "g.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.2.4.d.f.ip6.arpa.",
    };
    for (malformed) |qname| {
        try testing.expectError(error.MalformedReverseName, routes.decodeReverseName(qname));
    }
    const not_reverse = [_][]const u8{ "printer.", "foo.example.com.", "notin-addr.arpa." };
    for (not_reverse) |qname| {
        try testing.expectError(error.NotReverseName, routes.decodeReverseName(qname));
    }

    const table = try fixtureTable();
    try expectDecision(&table, ingressForView("home"), .ptr, "20.168.192.in-addr.arpa.", .refused, null, null);
    try expectDecision(&table, ingressForView("home"), .ptr, "foo.in-addr.arpa.", .refused, null, null);
    try expectDecision(&table, ingressForView("home"), .a, "notiot.home.arpa.", .nxdomain, null, null);
    try expectDecision(&table, ingressForView("iot"), .a, "printer", .refused, null, null);
}

test "R02 DNS label and wire-name boundaries" {
    var label63: [64]u8 = undefined;
    @memset(label63[0..63], 'a');
    label63[63] = '.';
    const valid63 = try routes.DomainName.parse(&label63);
    try testing.expectEqual(@as(usize, 64), valid63.slice().len);

    var label64: [65]u8 = undefined;
    @memset(label64[0..64], 'a');
    label64[64] = '.';
    try testing.expectError(error.LabelTooLong, routes.DomainName.parse(&label64));

    // 127 one-octet labels are exactly 255 wire octets including length/root.
    var max_name: [254]u8 = undefined;
    for (0..127) |index| {
        max_name[index * 2] = 'a';
        max_name[index * 2 + 1] = '.';
    }
    const max = try routes.DomainName.parse(&max_name);
    try testing.expectEqual(@as(usize, 254), max.slice().len);
    try testing.expectEqual(@as(usize, 127), max.labelCount());

    var too_long: [256]u8 = undefined;
    for (0..128) |index| {
        too_long[index * 2] = 'a';
        too_long[index * 2 + 1] = '.';
    }
    try testing.expectError(error.NameTooLong, routes.DomainName.parse(&too_long));
    try testing.expectError(error.EmptyName, routes.DomainName.parse(""));
    try testing.expectError(error.InvalidName, routes.DomainName.parse("."));
    try testing.expectError(error.InvalidName, routes.DomainName.parse("a..b."));
    try testing.expectError(error.InvalidName, routes.DomainName.parse(".a."));
    try testing.expectError(error.InvalidNameCharacter, routes.DomainName.parse("bad space."));
}

test "N02 protected local and reverse names never leak to the public upstream" {
    const table = try fixtureTable();
    const views = [_][]const u8{ "home", "iot", "guest" };
    const local_cases = [_]struct { qname: []const u8, result: routes.ResultCode }{
        .{ .qname = "unknown.home.arpa.", .result = .nxdomain },
        .{ .qname = "notiot.home.arpa.", .result = .nxdomain },
        .{ .qname = "foo.arpa.", .result = .nxdomain },
        .{ .qname = "foo.localhost.", .result = .nxdomain },
        .{ .qname = "foo.invalid.", .result = .nxdomain },
        .{ .qname = "foo.test.", .result = .nxdomain },
        .{ .qname = "foo.example.", .result = .nxdomain },
        .{ .qname = "foo.onion.", .result = .nxdomain },
        .{ .qname = "tv.local.", .result = .refused },
        .{ .qname = "printer.", .result = .refused },
    };
    for (views) |view_name| {
        for (local_cases) |case| {
            try expectDecision(&table, ingressForView(view_name), .a, case.qname, case.result, null, null);
        }
    }

    const protected_addresses = [_][]const u8{
        "10.0.0.1",
        "172.16.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "127.0.0.1",
        "0.0.0.0",
        "fd00::1",
        "fe80::1",
        "2001:db8::1",
        "ff02::1",
        "::1",
        "::",
    };
    for (views) |view_name| {
        for (protected_addresses) |address| {
            try expectReverse(&table, view_name, address, .nxdomain, null, null);
        }
    }

    // Routing has no filtering-list or pause input. These decisions are
    // therefore unchanged by an empty list or a confirmed filtering pause.
    // A router failure still cannot turn a protected name into a public send.
    const protected_route = table.decide(ingressForView("home"), .{ .name = "tv.iot.home.arpa." });
    try testing.expect(protected_route.destination != null);
    try testing.expectEqual(routes.DestinationKind.local_router, protected_route.destination.?.kind);
    const failed = routes.handleUpstreamOutcome(protected_route, .timeout);
    try testing.expectEqual(routes.ResponseClass.servfail, failed.response);
    try testing.expect(!failed.public_fallback_allowed);
    try testing.expect(failed.failover_endpoint == null);

    const local_negative = table.decide(ingressForView("home"), .{ .name = "unknown.home.arpa." });
    const no_send = routes.handleUpstreamOutcome(local_negative, .timeout);
    try testing.expectEqual(routes.ResponseClass.not_forwarded, no_send.response);
    try testing.expect(!no_send.public_fallback_allowed);

    try expectDecision(&table, ingressForView("home"), .a, "www.example.com.", .noerror, "P", endpoint("198.51.100.10"));
}

test "N02 configured globally routable internal prefixes stay protected when withdrawn" {
    var config = try fixtureConfig();
    try config.addDestination("internal", endpoint("192.0.2.250"), false);
    try config.allowDestination("home", "internal");
    try config.addNativeRoute("home", "internal", prefix("8.8.4.0/24"), null, true);
    const table = try config.compile(4);
    try expectReverse(&table, "home", "8.8.4.1", .noerror, "internal", endpoint("192.0.2.250"));
    try expectReverse(&table, "iot", "8.8.4.1", .refused, null, null);
    try expectReverse(&table, "guest", "8.8.4.1", .refused, null, null);

    var withdrawn = try fixtureConfig();
    try withdrawn.copyProtectedFrom(&table);
    const withdrawn_table = try withdrawn.compile(5);
    try expectReverse(&withdrawn_table, "home", "8.8.4.1", .nxdomain, null, null);
    try expectDecision(&withdrawn_table, ingressForView("home"), .a, "www.example.com.", .noerror, "P", endpoint("198.51.100.10"));
}

test "N05 F05 route compilation inherits withdrawals through two swaps and allows reinstatement" {
    var config = try fixtureConfig();
    try config.addNativeRoute("home", "home", prefix("8.8.4.0/24"), dnsName("lab.example.net."), true);
    try config.addProtectedSuffix(dnsName("retired.example.net."));
    try config.addProtectedPrefix(prefix("8.8.5.0/24"));
    const first = try config.compile(1);
    const candidate = try fixtureConfig();
    const second = try candidate.compileWithPrevious(2, &first);
    const third = try candidate.compileWithPrevious(3, &second);
    for ([_]*const routes.RouteTable{ &second, &third }) |table| {
        for ([_][]const u8{ "home", "iot", "guest" }) |view| {
            try expectDecision(table, ingressForView(view), .a, "x.lab.example.net.", .nxdomain, null, null);
            try expectDecision(table, ingressForView(view), .a, "x.retired.example.net.", .nxdomain, null, null);
            try expectReverse(table, view, "8.8.4.1", .nxdomain, null, null);
            try expectReverse(table, view, "8.8.5.1", .nxdomain, null, null);
            try expectDecision(table, ingressForView(view), .a, "other.example.net.", .noerror, "P", endpoint("198.51.100.10"));
        }
    }
    const restored = try config.compileWithPrevious(4, &third);
    try expectDecision(&restored, ingressForView("home"), .a, "x.lab.example.net.", .noerror, "home", endpoint("192.168.10.1"));
    try expectReverse(&restored, "home", "8.8.4.1", .noerror, "home", endpoint("192.168.10.1"));
}

test "N05 F05 failed protection union and invalid replacement preserve the live table and candidate" {
    var config = try fixtureConfig();
    try config.addNativeRoute("home", "home", prefix("8.8.4.0/24"), dnsName("lab.example.net."), true);
    const live = try config.compile(7);
    var full = try fixtureConfig();
    for (0..routes.max_protected_suffixes) |i| {
        var buf: [64]u8 = undefined;
        try full.addProtectedSuffix(dnsName(try std.fmt.bufPrint(&buf, "s{d}.example.net.", .{i})));
    }
    try testing.expectError(error.TooManyProtectedNamespaces, full.compileWithPrevious(8, &live));
    try testing.expectError(error.TooManyProtectedNamespaces, full.copyProtectedFrom(&live));
    const untouched = try full.compile(8);
    try expectReverse(&untouched, "home", "8.8.4.1", .noerror, "P", endpoint("198.51.100.10"));

    var invalid = try fixtureConfig();
    try invalid.addTrustedPrefix("iot", prefix("192.168.10.0/24"), null);
    try testing.expectError(error.AmbiguousTrustedPrefix, invalid.compileWithPrevious(8, &live));
    try testing.expectEqual(@as(u64, 7), live.generation);
    try expectDecision(&live, ingressForView("home"), .a, "x.lab.example.net.", .noerror, "home", endpoint("192.168.10.1"));
    try expectReverse(&live, "home", "8.8.4.1", .noerror, "home", endpoint("192.168.10.1"));
}

fn loopTargetConfig(
    listener_text: []const u8,
    listener_port: u16,
    target_text: []const u8,
    local_address_text: ?[]const u8,
    public_target: bool,
) !routes.Config {
    var config = routes.Config.init();
    try config.addListener(1, ip(listener_text), listener_port);
    if (local_address_text) |address| try config.addLocalInterfaceAddress(ip(address));
    if (public_target) {
        try config.setPublicUpstream("P", endpoint(target_text));
    } else {
        try config.addDestination("router", endpoint(target_text), false);
    }
    return config;
}

test "N03 self-target and wildcard-bind aliases are rejected" {
    var exact = try loopTargetConfig("192.168.10.2", 53, "192.168.10.2", null, false);
    try testing.expectError(error.SelfTarget, exact.compile(1));
    var wildcard_v4 = try loopTargetConfig("0.0.0.0", 5354, "127.0.0.1#5354", null, false);
    try testing.expectError(error.SelfTarget, wildcard_v4.compile(1));
    var wildcard_local = try loopTargetConfig("0.0.0.0", 5354, "192.168.10.2#5354", "192.168.10.2", false);
    try testing.expectError(error.SelfTarget, wildcard_local.compile(1));
    var wildcard_v6 = try loopTargetConfig("::", 5355, "::1#5355", null, false);
    try testing.expectError(error.SelfTarget, wildcard_v6.compile(1));
    var wildcard_v6_local = try loopTargetConfig("::", 5355, "fd42::1#5355", "fd42::1", false);
    try testing.expectError(error.SelfTarget, wildcard_v6_local.compile(1));
    var public_loop = try loopTargetConfig("0.0.0.0", 53, "127.0.0.1", null, true);
    try testing.expectError(error.SelfTarget, public_loop.compile(1));

    // A wildcard bind aliases local addresses, not every remote router that
    // happens to use the same DNS port.
    var remote_v4 = try loopTargetConfig("0.0.0.0", 5354, "192.168.10.1#5354", null, false);
    _ = try remote_v4.compile(1);
    var remote_v6 = try loopTargetConfig("::", 5355, "fd42::2#5355", null, false);
    _ = try remote_v6.compile(1);
}

test "N03 loop detection is bounded, refuses reentry and recovers" {
    const table = try fixtureTable();
    var guard = routes.LoopGuard.init();
    const question = routes.Question{ .name = "www.example.com.", .qtype = .a };
    const ingress = ingressForView("home");
    const first = table.admit(ingress, question, &guard);
    try testing.expect(first.key != null);
    try testing.expect(!first.health_event);
    try testing.expectEqual(@as(usize, 1), guard.count());
    try testing.expect(first.decision.destination != null);

    const reentered = table.admit(ingress, question, &guard);
    try testing.expectEqual(routes.ResultCode.servfail, reentered.decision.result);
    try testing.expectEqual(routes.Reason.servfail_loop, reentered.decision.reason);
    try testing.expect(reentered.decision.destination == null);
    try testing.expect(reentered.health_event);
    try testing.expect(!reentered.decision.sendsUpstream());

    guard.finish(first.key.?);
    try testing.expectEqual(@as(usize, 0), guard.count());
    const recovered = table.admit(ingress, question, &guard);
    try testing.expect(recovered.key != null);
    try testing.expect(recovered.decision.destination != null);
    guard.finish(recovered.key.?);

    var index: usize = 0;
    while (index < routes.max_loop_entries) : (index += 1) {
        var buffer: [64]u8 = undefined;
        const qname = try std.fmt.bufPrint(&buffer, "host{d}.example.com.", .{index});
        const admitted = table.admit(ingress, .{ .name = qname, .qtype = .a }, &guard);
        try testing.expect(admitted.key != null);
        try testing.expect(!admitted.health_event);
    }
    try testing.expectEqual(routes.max_loop_entries, guard.count());
    const overflow = table.admit(ingress, .{ .name = "overflow.example.com.", .qtype = .a }, &guard);
    try testing.expectEqual(routes.ResultCode.servfail, overflow.decision.result);
    try testing.expectEqual(routes.Reason.servfail_loop_capacity, overflow.decision.reason);
    try testing.expect(overflow.decision.destination == null);
    try testing.expect(overflow.health_event);
}

test "N04 negative and failure answers preserve class and never public-fallback" {
    const table = try fixtureTable();
    const router_decision = table.decide(ingressForView("home"), .{ .name = "tv.iot.home.arpa.", .qtype = .aaaa });
    try testing.expect(router_decision.destination != null);

    const positive = routes.handleUpstreamOutcome(router_decision, .positive_answer);
    try testing.expectEqual(routes.ResponseClass.answer, positive.response);
    try testing.expectEqual(routes.ResultCode.noerror, positive.result);
    const nodata = routes.handleUpstreamOutcome(router_decision, .nodata);
    try testing.expectEqual(routes.ResponseClass.nodata, nodata.response);
    try testing.expectEqual(routes.ResultCode.noerror, nodata.result);
    const nxdomain = routes.handleUpstreamOutcome(router_decision, .nxdomain);
    try testing.expectEqual(routes.ResponseClass.nxdomain, nxdomain.response);
    try testing.expectEqual(routes.ResultCode.nxdomain, nxdomain.result);
    try testing.expect(!nxdomain.retry_same_destination);
    const refused = routes.handleUpstreamOutcome(router_decision, .refused);
    try testing.expectEqual(routes.ResponseClass.refused, refused.response);
    try testing.expectEqual(routes.ResultCode.refused, refused.result);
    try testing.expect(!refused.retry_same_destination);

    const transient = [_]routes.UpstreamOutcome{ .timeout, .upstream_unreachable, .wrong_source };
    for (transient) |outcome| {
        const disposition = routes.handleUpstreamOutcome(router_decision, outcome);
        try testing.expectEqual(routes.ResponseClass.servfail, disposition.response);
        try testing.expectEqual(routes.ResultCode.servfail, disposition.result);
        try testing.expect(disposition.retry_same_destination);
        try testing.expect(disposition.health_event);
        try testing.expect(!disposition.public_fallback_allowed);
        try testing.expect(disposition.failover_endpoint == null);
    }

    // Public lookups remain independent of a router-only failure.
    try expectDecision(&table, ingressForView("home"), .a, "www.example.com.", .noerror, "P", endpoint("198.51.100.10"));
}

test "N04 failover requires explicit same-view route authorization" {
    var config = routes.Config.init();
    try config.addView("home");
    try config.addTrustedPrefix("home", prefix("192.168.10.0/24"), null);
    try config.addDestination("primary", endpoint("192.168.20.1#5354"), false);
    try config.addDestination("backup", endpoint("192.168.20.2#5354"), false);
    try config.allowDestination("home", "primary");
    try config.allowDestination("home", "backup");
    try config.addNativeRouteWithFailover(
        "home",
        "primary",
        prefix("192.168.20.0/24"),
        dnsName("fail.home.arpa"),
        true,
        "backup",
    );
    const table = try config.compile(1);
    const decision = table.decide(ingressForView("home"), .{ .name = "host.fail.home.arpa." });
    try testing.expect(decision.destination != null);
    try testing.expect(decision.destination.?.endpoint.eql(endpoint("192.168.20.1#5354")));
    try testing.expect(decision.failover != null);
    try testing.expect(decision.failover.?.eql(endpoint("192.168.20.2#5354")));
    const failed = routes.handleUpstreamOutcome(decision, .timeout);
    try testing.expectEqual(routes.ResponseClass.servfail, failed.response);
    try testing.expect(failed.failover_endpoint != null);
    try testing.expect(failed.failover_endpoint.?.eql(endpoint("192.168.20.2#5354")));
    try testing.expect(!failed.public_fallback_allowed);

    var unauthorized_config = config;
    try unauthorized_config.revokeDestination("home", "backup");
    const unauthorized = try unauthorized_config.compile(2);
    const denied_failover = unauthorized.decide(ingressForView("home"), .{ .name = "host.fail.home.arpa." });
    try testing.expect(denied_failover.destination != null);
    try testing.expect(denied_failover.failover == null);
    const no_failover = routes.handleUpstreamOutcome(denied_failover, .timeout);
    try testing.expect(no_failover.failover_endpoint == null);
    try testing.expect(!no_failover.public_fallback_allowed);
}

fn attemptConfig(backup_name: []const u8, backup: routes.Endpoint, backup_first: bool) !routes.Config {
    var config = routes.Config.init();
    try config.addView("home");
    try config.addTrustedPrefix("home", prefix("192.168.10.0/24"), null);
    if (backup_first) try config.addDestination(backup_name, backup, false);
    try config.addDestination("primary", endpoint("192.168.10.1"), false);
    if (!backup_first) try config.addDestination(backup_name, backup, false);
    try config.allowDestination("home", "primary");
    try config.allowDestination("home", backup_name);
    try config.addNativeRouteWithFailover("home", "primary", prefix("8.8.4.0/24"), dnsName("lab.example.net."), true, backup_name);
    return config;
}

test "N04 F05 recheck binds the attempted primary or backup by name and endpoint across swaps" {
    const backup = endpoint("192.168.10.2#5354");
    const config = try attemptConfig("backup", backup, false);
    const original = try config.compile(1);
    var reordered = try attemptConfig("backup", backup, true);
    const unchanged = try reordered.compileWithPrevious(2, &original);
    try reordered.revokeDestination("home", "backup");
    const revoked = try reordered.compileWithPrevious(3, &unchanged);
    const renamed_config = try attemptConfig("replacement", backup, false);
    const renamed = try renamed_config.compileWithPrevious(4, &original);
    const moved_config = try attemptConfig("backup", endpoint("192.168.10.2#5355"), false);
    const moved = try moved_config.compileWithPrevious(5, &original);
    const home = ingressForView("home");
    for ([_]routes.Question{
        .{ .name = "host.lab.example.net." },
        .{ .name = "1.4.8.8.in-addr.arpa.", .qtype = .ptr },
    }) |question| {
        const planned = original.decide(home, question);
        try testing.expectEqualStrings("backup", planned.failover_name.?.slice());
        try testing.expect(unchanged.recheckAttempt(home, question, planned, backup).valid);
        try testing.expect(!original.recheckAttempt(home, question, planned, endpoint("192.168.10.99")).valid);
        for ([_]*const routes.RouteTable{ &revoked, &renamed, &moved }) |table| {
            try testing.expect(!table.recheckAttempt(home, question, planned, backup).valid);
            try testing.expect(table.recheckAttempt(home, question, planned, planned.destination.?.endpoint).valid);
        }
        const without_backup = revoked.decide(home, question);
        try testing.expect(without_backup.failover_name == null);
        try testing.expect(!unchanged.recheckAttempt(home, question, without_backup, backup).valid);
    }
}

test "N05 route replacement and visibility revocation invalidate pending decisions" {
    const first_config = try fixtureConfig();
    const first = try first_config.compile(1);
    const question = routes.Question{ .name = "tv.iot.home.arpa.", .qtype = .aaaa };
    const ingress = ingressForView("home");
    const planned = first.decide(ingress, question);
    try testing.expect(planned.destination != null);
    try testing.expect(planned.destination.?.endpoint.eql(endpoint("192.168.20.1#5354")));
    try testing.expectEqual(@as(u64, 1), planned.generation);

    var revoked_config = first_config;
    try revoked_config.revokeDestination("home", "iot");
    const revoked = try revoked_config.compile(2);
    const recheck = revoked.recheck(ingress, question, planned);
    try testing.expect(!recheck.valid);
    try testing.expectEqual(routes.ResultCode.refused, recheck.decision.result);
    try testing.expect(recheck.decision.destination == null);
    try testing.expectEqual(@as(u64, 2), recheck.decision.generation);
    // The old immutable table remains valid for its own generation.
    const old_decision = first.decide(ingress, question);
    try testing.expect(old_decision.destination != null);
    try testing.expectEqual(@as(u64, 1), old_decision.generation);

    const replacement_config = try fixtureConfigWith(true, "192.168.20.2#5354");
    const replacement = try replacement_config.compile(3);
    const replaced = replacement.recheck(ingress, question, planned);
    try testing.expect(!replaced.valid);
    try testing.expect(replaced.decision.destination != null);
    try testing.expect(replaced.decision.destination.?.endpoint.eql(endpoint("192.168.20.2#5354")));
}

test "N05 disabled subnet stays protected and public routing continues" {
    const disabled_config = try fixtureConfigWith(false, "192.168.20.1#5354");
    const disabled = try disabled_config.compile(2);
    try expectDecision(&disabled, ingressForView("home"), .a, "tv.iot.home.arpa.", .nxdomain, null, null);
    try expectReverse(&disabled, "home", "192.168.20.42", .nxdomain, null, null);
    try expectReverse(&disabled, "home", "192.168.10.42", .noerror, "home", endpoint("192.168.10.1"));
    try expectDecision(&disabled, ingressForView("home"), .a, "www.example.com.", .noerror, "P", endpoint("198.51.100.10"));

    var ambiguous = try fixtureConfig();
    try ambiguous.addTrustedPrefix("iot", prefix("192.168.10.0/24"), null);
    try testing.expectError(error.AmbiguousTrustedPrefix, ambiguous.compile(99));
    // Rejecting the replacement does not disturb the old table.
    try expectDecision(&disabled, ingressForView("home"), .a, "www.example.com.", .noerror, "P", endpoint("198.51.100.10"));
}

test "N05 listener discriminator resolves overlapping trusted CIDRs and fails closed" {
    var config = routes.Config.init();
    try config.addView("a");
    try config.addView("b");
    try config.addListener(1, ip("192.0.2.10"), 15353);
    try config.addListener(2, ip("192.0.2.11"), 15354);
    try config.addTrustedPrefix("a", prefix("192.168.10.0/24"), 1);
    try config.addTrustedPrefix("b", prefix("192.168.10.0/24"), 2);
    try config.addDestination("ra", endpoint("192.168.99.1"), false);
    try config.addDestination("rb", endpoint("192.168.99.2"), false);
    try config.allowDestination("a", "ra");
    try config.allowDestination("b", "rb");
    try config.addNativeRoute("a", "ra", prefix("192.168.99.0/25"), dnsName("a.home.arpa"), true);
    try config.addNativeRoute("b", "rb", prefix("192.168.99.128/25"), dnsName("b.home.arpa"), true);
    const table = try config.compile(1);

    const listener_one = table.resolveView(.{ .listener_id = 1, .source = ip("192.168.10.50") });
    switch (listener_one) {
        .found => |index| try testing.expectEqualStrings("a", table.viewName(index)),
        else => return error.ExpectedViewA,
    }
    const listener_two = table.resolveView(.{ .listener_id = 2, .source = ip("192.168.10.50") });
    switch (listener_two) {
        .found => |index| try testing.expectEqualStrings("b", table.viewName(index)),
        else => return error.ExpectedViewB,
    }
    try testing.expect(table.resolveViewName(.{ .source = ip("192.168.10.50") }) == null);
    try testing.expect(table.resolveViewName(.{ .listener_id = 99, .source = ip("192.168.10.50") }) == null);
    try expectDecision(&table, .{ .listener_id = 1, .source = ip("192.168.10.50") }, .a, "host.a.home.arpa.", .noerror, "ra", endpoint("192.168.99.1"));
    try expectDecision(&table, .{ .listener_id = 2, .source = ip("192.168.10.50") }, .a, "host.a.home.arpa.", .refused, null, null);

    var no_discriminator = routes.Config.init();
    try no_discriminator.addView("a");
    try no_discriminator.addView("b");
    try no_discriminator.addTrustedPrefix("a", prefix("192.168.10.0/24"), null);
    try no_discriminator.addTrustedPrefix("b", prefix("192.168.10.0/24"), null);
    try testing.expectError(error.AmbiguousTrustedPrefix, no_discriminator.compile(1));
}

test "N06 identity/view separation, proxy aggregation and reassignment" {
    const table = try fixtureTable();
    const direct_a = routes.Ingress{ .source = ip("192.168.10.50"), .lease_epoch = 1 };
    const direct_b = routes.Ingress{ .source = ip("192.168.10.51"), .lease_epoch = 1 };
    const key_a = table.clientKey(direct_a).?;
    const key_b = table.clientKey(direct_b).?;
    try testing.expect(!key_a.eql(&key_b));
    try testing.expectEqualStrings("home", key_a.view.slice());
    try testing.expectEqualStrings("home", key_b.view.slice());

    const proxy_a = routes.Ingress{ .source = ip("192.168.10.2"), .lease_epoch = 7 };
    const proxy_b = routes.Ingress{ .source = ip("192.168.10.2"), .lease_epoch = 7 };
    const proxy_key_a = table.clientKey(proxy_a).?;
    const proxy_key_b = table.clientKey(proxy_b).?;
    try testing.expect(proxy_key_a.eql(&proxy_key_b));

    // A client-supplied subnet hint never changes identity or view.
    var spoofed = direct_a;
    spoofed.claimed_subnet = prefix("192.168.30.0/24");
    const spoofed_key = table.clientKey(spoofed).?;
    try testing.expect(spoofed_key.eql(&key_a));
    try testing.expectEqualStrings("home", table.resolveViewName(spoofed).?);

    // Lease epoch is part of the key, so reassignment cannot inherit a pause
    // or other device-scoped state attached to the old identity.
    var reassigned = direct_a;
    reassigned.lease_epoch = 2;
    const reassigned_key = table.clientKey(reassigned).?;
    try testing.expect(!reassigned_key.eql(&key_a));

    const question = routes.Question{ .name = "tv.iot.home.arpa.", .qtype = .aaaa };
    const home_decision = table.decide(ingressForView("home"), question);
    const guest_decision = table.decide(ingressForView("guest"), question);
    try testing.expect(home_decision.destination != null);
    try testing.expect(home_decision.destination.?.endpoint.eql(endpoint("192.168.20.1#5354")));
    try testing.expectEqual(routes.ResultCode.refused, guest_decision.result);
    try testing.expect(guest_decision.destination == null);
    try testing.expect(!guest_decision.sendsUpstream());
}
