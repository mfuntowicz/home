// Deterministic config and control-plane tests. No public traffic, production
// listeners, sleeps or privileged operations. Unix peer tests use only a
// temporary pathname socket and are isolated from the host-portable core tests.
const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;

const config = @import("config");
const control = @import("control");
const routes = @import("routes");
const types = @import("types");
const policy = @import("policy");
const stats = @import("stats");
const cache = @import("cache");
const blocklist = @import("blocklist");
const linux = std.os.linux;

// ---------------------------------------------------------------------------
// Shared fixture values (synthetic documentation/test addresses only)

const fixture_home_prefixes = [_]config.TrustedPrefixConfig{
    .{ .prefix = .{ .address = .{ .v4 = .{ 192, 168, 10, 0 } }, .prefix_len = 24 } },
    .{ .prefix = .{ .address = .{ .v6 = .{ 0xfd, 0x42, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } }, .prefix_len = 64 } },
};
const fixture_iot_prefixes = [_]config.TrustedPrefixConfig{
    .{ .prefix = .{ .address = .{ .v4 = .{ 192, 168, 20, 0 } }, .prefix_len = 24 } },
    .{ .prefix = .{ .address = .{ .v6 = .{ 0xfd, 0x42, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } }, .prefix_len = 64 } },
};
const fixture_guest_prefixes = [_]config.TrustedPrefixConfig{
    .{ .prefix = .{ .address = .{ .v4 = .{ 192, 168, 30, 0 } }, .prefix_len = 24 } },
};
const fixture_home_visible = [_][]const u8{ "R10", "R20" };
const fixture_iot_visible = [_][]const u8{"R20"};
const fixture_guest_visible = [_][]const u8{"R30"};

const fixture_destinations = [_]config.DestinationConfig{
    .{ .name = "R10", .address = .{ .v4 = .{ 192, 168, 10, 1 } }, .port = 53 },
    .{ .name = "R20", .address = .{ .v4 = .{ 192, 168, 20, 1 } }, .port = 5354 },
    .{ .name = "R30", .address = .{ .v4 = .{ 192, 168, 30, 1 } }, .port = 53 },
};

const fixture_listeners = [_]config.ListenerConfig{
    .{ .id = 1, .address = .{ .v4 = .{ 127, 0, 0, 1 } }, .family = .ipv4, .port = 1053, .udp = true, .tcp = true },
    .{ .id = 2, .address = .{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }, .family = .ipv6, .port = 1053, .udp = true, .tcp = true },
};

const fixture_pihole_imports = [_]config.PiholeImport{
    .{ .view = "home", .destination = "R10", .line = "true,192.168.10.0/24,192.168.10.1,home.home.arpa" },
    .{ .view = "home", .destination = "R10", .line = "true,fd42:10::/64,192.168.10.1,home.home.arpa" },
    .{ .view = "iot", .destination = "R20", .line = "true,192.168.20.0/24,192.168.20.1#5354,iot.home.arpa" },
    .{ .view = "iot", .destination = "R20", .line = "true,fd42:20::/64,192.168.20.1#5354,iot.home.arpa" },
    .{ .view = "guest", .destination = "R30", .line = "true,192.168.30.0/24,192.168.30.1,guest.home.arpa" },
};

const fixture_blocklist_paths = [_][]const u8{"/var/lib/dnsd-test/baseline.dnsdbl"};
const fixture_peers = [_]config.ControlPeer{
    .{ .uid = 1000, .permissions = .{ .read = true, .dns_write = true, .maintenance = true } },
};
const fixture_bootstrap = [_]config.BootstrapAddress{
    .{ .address = .{ .v4 = .{ 127, 0, 0, 2 } }, .port = 5353 },
};
const fixture_pin: [32]u8 = @splat(0xab);

fn ip(text: []const u8) routes.IpAddress {
    return routes.IpAddress.parse(text) catch unreachable;
}

fn prefix(text: []const u8) routes.IpPrefix {
    return routes.IpPrefix.parse(text) catch unreachable;
}

fn domain(text: []const u8) routes.DomainName {
    return routes.DomainName.parse(text) catch unreachable;
}

fn dnsName(text: []const u8) types.BoundedDomain {
    return types.BoundedDomain.initCanonical(text) catch unreachable;
}

fn publicUpstream() config.UpstreamConfig {
    return .{
        .name = "P",
        .address = .{ .v4 = .{ 127, 0, 0, 2 } },
        .port = 2053,
        .transport = .tls,
        .bootstrap = &fixture_bootstrap,
        .cert_identity = .{
            .server_name = domain("resolver.example"),
            .pinned_sha256 = fixture_pin,
            .verify_hostname = true,
        },
        .is_public_default = true,
    };
}

fn withPublicUpstream(input: *config.Config, upstreams: []const config.UpstreamConfig) void {
    input.upstreams = upstreams;
}

fn ingress(text: []const u8) routes.Ingress {
    return .{ .source = ip(text) };
}

fn question(name: []const u8, qtype: routes.QueryType) routes.Question {
    return .{ .name = name, .qtype = qtype };
}

fn comptimeDomain(comptime text: []const u8) routes.DomainName {
    var out = routes.DomainName{};
    var index: usize = 0;
    while (index < text.len) : (index += 1) {
        out.bytes[index] = text[index];
    }
    out.bytes[text.len] = '.';
    out.len = @intCast(text.len + 1);
    return out;
}

const fixture_views_initialized = [_]config.ViewConfig{
    .{
        .name = "home",
        .prefixes = &fixture_home_prefixes,
        .local_suffix = comptimeDomain("home.home.arpa"),
        .allowed_destinations = &fixture_home_visible,
    },
    .{
        .name = "iot",
        .prefixes = &fixture_iot_prefixes,
        .local_suffix = comptimeDomain("iot.home.arpa"),
        .allowed_destinations = &fixture_iot_visible,
    },
    .{
        .name = "guest",
        .prefixes = &fixture_guest_prefixes,
        .local_suffix = comptimeDomain("guest.home.arpa"),
        .allowed_destinations = &fixture_guest_visible,
    },
};

fn fixtureConfig() config.Config {
    return .{
        .listeners = &fixture_listeners,
        .views = &fixture_views_initialized,
        .destinations = &fixture_destinations,
        .pihole_rev_servers = &fixture_pihole_imports,
        .blocklist = .{ .paths = &fixture_blocklist_paths },
        .control_socket_path = "/run/dnsd-test/control.sock",
        .storage_path = "/var/lib/dnsd-test/state.db",
        .control_peers = &fixture_peers,
    };
}

// ---------------------------------------------------------------------------
// Configuration validation, import, publication and route explanations

test "config pihole import merges equivalent suffix routes and emits safe explanations" {
    const upstreams = [_]config.UpstreamConfig{publicUpstream()};
    var input = fixtureConfig();
    withPublicUpstream(&input, &upstreams);

    const compiled = try config.compileConfig(input, 7);
    try testing.expectEqual(@as(u64, 7), compiled.route_table.generation);
    try testing.expectEqual(@as(u64, 7), compiled.route_generation);
    const counts = compiled.route_table.counts();
    try testing.expectEqual(@as(usize, 3), counts.views);
    try testing.expectEqual(@as(usize, 3), counts.destinations);
    try testing.expectEqual(@as(usize, 5), counts.prefix_routes);
    try testing.expectEqual(@as(usize, 3), counts.suffix_routes);

    const route_decision = compiled.explainDecision(
        ingress("192.168.10.50"),
        question("Tv.IOT.Home.Arpa.", .aaaa),
    );
    try testing.expectEqual(routes.ResultCode.noerror, route_decision.result);
    try testing.expectEqual(routes.Reason.local_route, route_decision.reason);
    try testing.expect(route_decision.sends_upstream);
    try testing.expectEqualStrings("R20", route_decision.destination_name.slice());
    try testing.expectEqual(@as(u16, 5354), route_decision.destination_port);
    try testing.expectEqual(routes.IpFamily.ipv4, route_decision.destination_family.?);
    try testing.expect(!route_decision.protected_name);

    const protected_decision = compiled.explainDecision(
        ingress("192.168.10.50"),
        question("unknown.home.arpa.", .a),
    );
    try testing.expectEqual(routes.ResultCode.nxdomain, protected_decision.result);
    try testing.expect(!protected_decision.sends_upstream);

    const forbidden = compiled.explainDecision(
        ingress("192.168.30.50"),
        question("tv.iot.home.arpa.", .a),
    );
    try testing.expectEqual(routes.ResultCode.refused, forbidden.result);
    try testing.expectEqual(routes.Reason.refused_visibility, forbidden.reason);
    try testing.expect(!forbidden.sends_upstream);

    const unknown = compiled.explainDecision(
        ingress("192.168.40.50"),
        question("www.example.com.", .a),
    );
    try testing.expectEqual(routes.ResultCode.refused, unknown.result);
    try testing.expectEqual(routes.Reason.refused_unknown_view, unknown.reason);
    try testing.expect(unknown.view == null);

    var explanation_buf: [8192]u8 = undefined;
    const explanation = try compiled.formatRouteExplanation(&explanation_buf);
    try testing.expect(std.mem.indexOf(u8, explanation, "source=pihole") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "home.home.arpa.") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "iot.home.arpa.") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "guest.home.arpa.") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "R20") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "5354") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "tls_name=resolver.example") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "pinned=yes") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "Tv.IOT.Home.Arpa") == null);
    try testing.expect(std.mem.indexOf(u8, explanation, "control.sock") == null);
    try testing.expect(std.mem.indexOf(u8, explanation, "state.db") == null);
    try testing.expect(std.mem.indexOf(u8, explanation, "abab") == null);

    const emitted = compiled.emitRouteConfig();
    const recompiled = try emitted.compile(8);
    try testing.expectEqual(@as(u64, 8), recompiled.generation);
    try testing.expectEqual(counts.prefix_routes, recompiled.counts().prefix_routes);
}

test "config native explicit-CIDR routes are equivalent to pihole imports" {
    const native_routes = [_]config.NativeRouteConfig{
        .{ .view = "home", .destination = "R10", .prefix = prefix("192.168.10.0/24"), .domain = domain("home.home.arpa") },
        .{ .view = "home", .destination = "R10", .prefix = prefix("fd42:10::/64"), .domain = domain("home.home.arpa") },
        .{ .view = "iot", .destination = "R20", .prefix = prefix("192.168.20.0/24"), .domain = domain("iot.home.arpa") },
        .{ .view = "iot", .destination = "R20", .prefix = prefix("fd42:20::/64"), .domain = domain("iot.home.arpa") },
        .{ .view = "guest", .destination = "R30", .prefix = prefix("192.168.30.0/24"), .domain = domain("guest.home.arpa") },
    };
    const imported_input = fixtureConfig();
    const imported = try config.compileConfig(imported_input, 3);

    var native_input = fixtureConfig();
    native_input.pihole_rev_servers = &.{};
    native_input.native_routes = &native_routes;
    const native = try config.compileConfig(native_input, 3);

    const imported_counts = imported.route_table.counts();
    const native_counts = native.route_table.counts();
    try testing.expectEqual(imported_counts.views, native_counts.views);
    try testing.expectEqual(imported_counts.destinations, native_counts.destinations);
    try testing.expectEqual(imported_counts.prefix_routes, native_counts.prefix_routes);
    try testing.expectEqual(imported_counts.suffix_routes, native_counts.suffix_routes);

    const cases = [_]struct { source: []const u8, name: []const u8, qtype: routes.QueryType }{
        .{ .source = "192.168.10.50", .name = "42.20.168.192.in-addr.arpa.", .qtype = .ptr },
        .{ .source = "192.168.10.50", .name = "Tv.IOT.Home.Arpa.", .qtype = .aaaa },
        .{ .source = "192.168.30.50", .name = "tv.iot.home.arpa.", .qtype = .a },
        .{ .source = "192.168.20.50", .name = "printer.home.home.arpa.", .qtype = .a },
        .{ .source = "192.168.30.50", .name = "phone.guest.home.arpa.", .qtype = .aaaa },
    };
    for (cases) |case| {
        const left = imported.explainDecision(ingress(case.source), question(case.name, case.qtype));
        const right = native.explainDecision(ingress(case.source), question(case.name, case.qtype));
        try testing.expectEqual(left.result, right.result);
        try testing.expectEqual(left.reason, right.reason);
        try testing.expectEqual(left.destination_port, right.destination_port);
        try testing.expectEqualStrings(left.destination_name.slice(), right.destination_name.slice());
    }
}

test "config disabled and withdrawn local namespaces remain protected" {
    const disabled_imports = [_]config.PiholeImport{
        fixture_pihole_imports[0],
        fixture_pihole_imports[1],
        .{ .view = "iot", .destination = "R20", .line = "false,192.168.20.0/24,192.168.20.1#5354,iot.home.arpa" },
        .{ .view = "iot", .destination = "R20", .line = "false,fd42:20::/64,192.168.20.1#5354,iot.home.arpa" },
        fixture_pihole_imports[4],
    };
    const upstreams = [_]config.UpstreamConfig{publicUpstream()};
    const withdrawn_routes = [_]config.NativeRouteConfig{.{
        .view = "home",
        .destination = "R10",
        .prefix = prefix("192.168.10.0/24"),
        .domain = domain("legacy.example"),
    }};
    var input = fixtureConfig();
    input.pihole_rev_servers = &disabled_imports;
    input.native_routes = &withdrawn_routes;
    withPublicUpstream(&input, &upstreams);
    const compiled = try config.compileConfig(input, 1);

    const decision = compiled.explainDecision(
        ingress("192.168.20.50"),
        question("tv.iot.home.arpa.", .a),
    );
    try testing.expectEqual(routes.ResultCode.nxdomain, decision.result);
    try testing.expectEqual(routes.Reason.local_nxdomain_protected_name, decision.reason);
    try testing.expect(!decision.sends_upstream);
    try testing.expect(compiled.route_table.isProtectedForwardName("tv.iot.home.arpa."));

    // A config update that withdraws the active suffix keeps the previous
    // namespace protected in the newly published table.
    var store = try config.ConfigStore.init(testing.allocator, input);
    defer store.deinit();
    var without_routes = fixtureConfig();
    without_routes.pihole_rev_servers = &.{};
    withPublicUpstream(&without_routes, &upstreams);
    const new_revision = try store.publish(without_routes, 1);
    try testing.expectEqual(@as(u64, 2), new_revision);
    var lease = store.acquire().?;
    defer lease.release();
    try testing.expect(lease.compiled().route_table.isProtectedForwardName("home.home.arpa."));
    try testing.expect(lease.compiled().route_table.isProtectedForwardName("iot.home.arpa."));
    try testing.expect(lease.compiled().route_table.isProtectedForwardName("host.legacy.example."));
    const withdrawn = lease.compiled().explainDecision(ingress("192.168.10.50"), question("host.legacy.example.", .a));
    try testing.expect(!withdrawn.sends_upstream);
    try testing.expectEqual(routes.ResultCode.nxdomain, withdrawn.result);
    try testing.expectEqual(routes.Reason.local_nxdomain_protected_name, withdrawn.reason);
}

test "config explicit protected zones and prefixes are never externally forwarded" {
    const upstreams = [_]config.UpstreamConfig{publicUpstream()};
    var input = fixtureConfig();
    withPublicUpstream(&input, &upstreams);
    const zones = [_]routes.DomainName{domain("corp.internal.")};
    const protected_prefixes = [_]routes.IpPrefix{prefix("10.0.0.0/8")};
    input.protected_zones = &zones;
    input.protected_prefixes = &protected_prefixes;
    const compiled = try config.compileConfig(input, 4);
    try testing.expectEqual(@as(usize, 1), compiled.route_table.counts().protected_prefixes);
    try testing.expectEqual(@as(usize, 1), compiled.route_table.counts().protected_suffixes);

    const forward = compiled.explainDecision(ingress("192.168.10.50"), question("host.corp.internal.", .a));
    try testing.expectEqual(routes.ResultCode.nxdomain, forward.result);
    try testing.expectEqual(routes.Reason.local_nxdomain_protected_name, forward.reason);
    try testing.expect(forward.protected_name);
    try testing.expect(!forward.sends_upstream);

    const reverse = compiled.explainDecision(ingress("192.168.10.50"), question("1.0.0.10.in-addr.arpa.", .ptr));
    try testing.expectEqual(routes.ResultCode.nxdomain, reverse.result);
    try testing.expectEqual(routes.Reason.local_nxdomain_protected_reverse, reverse.reason);
    try testing.expect(reverse.protected_reverse);
    try testing.expect(!reverse.sends_upstream);

    const public = compiled.explainDecision(ingress("192.168.10.50"), question("www.example.com.", .a));
    try testing.expectEqual(routes.ResultCode.noerror, public.result);
    try testing.expectEqual(routes.Reason.public_route, public.reason);
    try testing.expect(public.sends_upstream);
    try testing.expect(!public.protected_name);

    var explanation_buf: [8192]u8 = undefined;
    const explanation = try compiled.formatRouteExplanation(&explanation_buf);
    try testing.expect(std.mem.indexOf(u8, explanation, "protected-zone corp.internal.") != null);
    try testing.expect(std.mem.indexOf(u8, explanation, "protected-prefix 10.0.0.0/8") != null);
}

test "config validation rejects listener, CIDR, ambiguity, self-target and route conflicts" {
    var input = fixtureConfig();
    var listeners = fixture_listeners;
    listeners[0].address = ip("0.0.0.0");
    input.listeners = &listeners;
    try testing.expectError(error.InvalidListenerAddress, config.compileConfig(input, 0));

    input = fixtureConfig();
    listeners = fixture_listeners;
    listeners[0].family = .ipv6;
    input.listeners = &listeners;
    try testing.expectError(error.ListenerFamilyMismatch, config.compileConfig(input, 0));

    input = fixtureConfig();
    listeners = fixture_listeners;
    listeners[0].udp = false;
    listeners[0].tcp = false;
    input.listeners = &listeners;
    try testing.expectError(error.InvalidListenerTransport, config.compileConfig(input, 0));

    input = fixtureConfig();
    listeners = fixture_listeners;
    listeners[1].address = ip("127.0.0.1");
    listeners[1].family = .ipv4;
    listeners[1].tcp = false;
    input.listeners = &listeners;
    try testing.expectError(error.ListenerBindConflict, config.compileConfig(input, 0));

    input = fixtureConfig();
    var views = fixture_views_initialized;
    const catch_all = [_]config.TrustedPrefixConfig{.{ .prefix = prefix("0.0.0.0/0") }};
    views[0].prefixes = &catch_all;
    input.views = &views;
    try testing.expectError(error.InvalidTrustedPrefix, config.compileConfig(input, 0));

    input = fixtureConfig();
    const shared_prefixes = [_]config.TrustedPrefixConfig{.{ .prefix = prefix("192.168.10.0/24") }};
    const ambiguous_views = [_]config.ViewConfig{
        .{ .name = "one", .prefixes = &shared_prefixes, .allowed_destinations = &.{} },
        .{ .name = "two", .prefixes = &shared_prefixes, .allowed_destinations = &.{} },
    };
    input.views = &ambiguous_views;
    input.pihole_rev_servers = &.{};
    try testing.expectError(error.AmbiguousTrustedPrefix, config.compileConfig(input, 0));

    input = fixtureConfig();
    var self_destinations = fixture_destinations;
    self_destinations[0].address = ip("127.0.0.1");
    self_destinations[0].port = 1053;
    input.destinations = &self_destinations;
    input.pihole_rev_servers = &.{};
    try testing.expectError(error.SelfTarget, config.compileConfig(input, 0));

    input = fixtureConfig();
    const conflicting_routes = [_]config.NativeRouteConfig{
        .{ .view = "home", .destination = "R10", .prefix = prefix("192.168.10.0/24"), .domain = domain("shared.example") },
        .{ .view = "home", .destination = "R20", .prefix = prefix("192.168.20.0/24"), .domain = domain("shared.example") },
    };
    input.pihole_rev_servers = &.{};
    input.native_routes = &conflicting_routes;
    try testing.expectError(error.ConflictingSuffixRoute, config.compileConfig(input, 0));

    input = fixtureConfig();
    const missing_cidr = [_]config.NativeRouteConfig{
        .{ .view = "home", .destination = "R10", .prefix = .{} },
    };
    input.native_routes = &missing_cidr;
    try testing.expectError(error.NativeRouteRequiresCidr, config.compileConfig(input, 0));
}

test "config pihole syntax errors are atomic" {
    const malformed = [_]config.PiholeImport{
        .{ .view = "home", .destination = "R10", .line = "true,192.168.10.0/24" },
    };
    var input = fixtureConfig();
    input.pihole_rev_servers = &malformed;
    try testing.expectError(error.InvalidImportLine, config.compileConfig(input, 0));

    const bad_enabled = [_]config.PiholeImport{
        .{ .view = "home", .destination = "R10", .line = "yes,192.168.10.0/24,192.168.10.1" },
    };
    input.pihole_rev_servers = &bad_enabled;
    try testing.expectError(error.InvalidEnabledFlag, config.compileConfig(input, 0));
}

test "config upstream TLS bootstrap identity and plaintext LAN validation" {
    var input = fixtureConfig();
    var upstream = publicUpstream();
    upstream.cert_identity = null;
    const missing_identity = [_]config.UpstreamConfig{upstream};
    withPublicUpstream(&input, &missing_identity);
    try testing.expectError(error.MissingCertIdentity, config.compileConfig(input, 0));

    input = fixtureConfig();
    upstream = publicUpstream();
    upstream.cert_identity = .{
        .server_name = domain("resolver.example"),
        .pinned_sha256 = fixture_pin,
        .verify_hostname = false,
    };
    const bad_identity = [_]config.UpstreamConfig{upstream};
    withPublicUpstream(&input, &bad_identity);
    try testing.expectError(error.InvalidCertIdentity, config.compileConfig(input, 0));

    input = fixtureConfig();
    upstream = publicUpstream();
    upstream.cert_identity = .{
        .server_name = domain("localhost"),
        .pinned_sha256 = fixture_pin,
        .verify_hostname = true,
    };
    const bare_identity = [_]config.UpstreamConfig{upstream};
    withPublicUpstream(&input, &bare_identity);
    try testing.expectError(error.InvalidCertIdentity, config.compileConfig(input, 0));

    input = fixtureConfig();
    upstream = publicUpstream();
    upstream.bootstrap = &.{};
    const missing_bootstrap = [_]config.UpstreamConfig{upstream};
    withPublicUpstream(&input, &missing_bootstrap);
    try testing.expectError(error.MissingBootstrap, config.compileConfig(input, 0));

    input = fixtureConfig();
    upstream = publicUpstream();
    upstream.address = ip("127.0.0.1");
    upstream.port = 1053;
    const self_upstream = [_]config.UpstreamConfig{upstream};
    withPublicUpstream(&input, &self_upstream);
    try testing.expectError(error.SelfTarget, config.compileConfig(input, 0));

    input = fixtureConfig();
    const plaintext = [_]config.UpstreamConfig{.{
        .name = "plaintext",
        .address = ip("192.168.10.1"),
        .port = 53,
        .transport = .udp,
        .is_public_default = true,
        .explicit_plaintext_lan = true,
    }};
    withPublicUpstream(&input, &plaintext);
    try testing.expectError(error.PublicUpstreamRequiresTls, config.compileConfig(input, 0));

    input = fixtureConfig();
    upstream = publicUpstream();
    upstream.transport = .doq;
    const unsupported = [_]config.UpstreamConfig{upstream};
    withPublicUpstream(&input, &unsupported);
    try testing.expectError(error.PublicUpstreamRequiresTls, config.compileConfig(input, 0));

    input = fixtureConfig();
    const self_bootstrap = [_]config.BootstrapAddress{.{ .address = ip("127.0.0.1"), .port = 1053 }};
    upstream = publicUpstream();
    upstream.bootstrap = &self_bootstrap;
    const bad_bootstrap = [_]config.UpstreamConfig{upstream};
    withPublicUpstream(&input, &bad_bootstrap);
    try testing.expectError(error.BootstrapSelfTarget, config.compileConfig(input, 0));
}

test "config embedded baseline is validated and marked as fixture" {
    const alloc = testing.allocator;
    const result = try blocklist.compile(alloc, "ads.example\n", .{});
    var snapshot = switch (result) {
        .ok => |value| value,
        .err => return error.BlocklistCompileFailed,
    };
    defer snapshot.deinit();

    var input = fixtureConfig();
    input.blocklist.embedded_baseline = .{
        .meta = .{
            .name = "offline-fixture",
            .version = "1",
            .provenance = "test-only",
            .license = "CC0",
            .source_sha256 = @splat(0),
            .is_test_fixture = true,
        },
        .snapshot = snapshot.data(),
    };
    const compiled = try config.compileConfig(input, 0);
    try testing.expect(compiled.embedded_baseline.present);
    try testing.expect(compiled.embedded_baseline.is_test_fixture);
    const expected_digest = blocklist.sha256(snapshot.data());
    try testing.expectEqualSlices(u8, &expected_digest, &compiled.embedded_baseline.snapshot_sha256);

    var invalid = fixtureConfig();
    invalid.blocklist.embedded_baseline = .{
        .meta = .{
            .name = "bad",
            .version = "1",
            .provenance = "test-only",
            .license = "CC0",
            .source_sha256 = @splat(0),
            .is_test_fixture = true,
        },
        .snapshot = "not-a-snapshot",
    };
    try testing.expectError(error.InvalidEmbeddedBaseline, config.compileConfig(invalid, 0));
}

test "config publication is atomic and keeps previous reader leases valid" {
    const alloc = testing.allocator;
    var store = try config.ConfigStore.init(alloc, fixtureConfig());
    defer store.deinit();
    try testing.expectEqual(@as(?u64, 1), store.revision());

    var original_lease = store.acquire().?;
    defer original_lease.release();
    try testing.expectEqual(@as(u64, 1), original_lease.compiled().route_table.generation);

    var invalid = fixtureConfig();
    invalid.control_socket_path = "relative.sock";
    try testing.expectError(error.InvalidSocketPath, store.publish(invalid, 1));
    try testing.expectEqual(@as(?u64, 1), store.revision());
    try testing.expectEqual(@as(u64, 1), original_lease.compiled().route_table.generation);

    const new_revision = try store.publish(fixtureConfig(), 1);
    try testing.expectEqual(@as(u64, 2), new_revision);
    try testing.expectEqual(@as(?u64, 2), store.revision());
    var new_lease = store.acquire().?;
    defer new_lease.release();
    try testing.expectEqual(@as(u64, 2), new_lease.compiled().route_table.generation);
    try testing.expectEqual(@as(u64, 1), original_lease.compiled().route_table.generation);

    try testing.expectError(error.StaleRevision, store.publish(fixtureConfig(), 1));
    try testing.expectEqual(@as(?u64, 2), store.revision());
}

test "config limits history and peer validation fail closed" {
    var input = fixtureConfig();
    input.limits.max_frame_bytes = 0;
    try testing.expectError(error.InvalidLimits, config.compileConfig(input, 0));

    input = fixtureConfig();
    input.limits.max_frame_bytes = config.max_control_frame_bytes + 1;
    try testing.expectError(error.InvalidLimits, config.compileConfig(input, 0));

    input = fixtureConfig();
    input.history.enabled = true;
    input.history.max_events = 0;
    try testing.expectError(error.InvalidHistoryConfig, config.compileConfig(input, 0));

    input = fixtureConfig();
    input.control_peers = &.{
        .{ .uid = 1000, .permissions = .{ .read = true } },
        .{ .uid = 1000, .permissions = .{ .maintenance = true } },
    };
    try testing.expectError(error.DuplicateControlPeer, config.compileConfig(input, 0));

    input = fixtureConfig();
    input.history.enabled = false;
    input.history.max_events = 0;
    const disabled = try config.compileConfig(input, 0);
    try testing.expect(!disabled.history.enabled);
}

// ---------------------------------------------------------------------------
// Control fixtures and typed operation helpers

const peer_full: u32 = 1000;
const peer_read: u32 = 1001;
const peer_write: u32 = 1002;
const peer_maintenance: u32 = 1003;

const controller_peers = [_]config.ControlPeer{
    .{ .uid = peer_full, .permissions = .{ .read = true, .dns_write = true, .maintenance = true } },
    .{ .uid = peer_read, .permissions = .{ .read = true } },
    .{ .uid = peer_write, .permissions = .{ .read = true, .dns_write = true } },
    .{ .uid = peer_maintenance, .permissions = .{ .read = true, .maintenance = true } },
};

const TestClock = struct {
    boot_ms: u64 = 1000,
    wall_ms: i64 = 1_700_000_000_000,

    fn nowBoot(ctx: ?*anyopaque) u64 {
        const self: *TestClock = @ptrCast(@alignCast(ctx.?));
        return self.boot_ms;
    }

    fn nowWall(ctx: ?*anyopaque) i64 {
        const self: *TestClock = @ptrCast(@alignCast(ctx.?));
        return self.wall_ms;
    }

    fn clock(self: *TestClock) control.Clock {
        return .{ .ctx = @ptrCast(self), .boottime_fn = nowBoot, .wall_fn = nowWall };
    }
};

fn testLimits() config.Limits {
    var limits = config.Limits{};
    limits.session_ttl_ms = 10_000;
    limits.confirmation_ttl_ms = 1_000;
    limits.max_duration_ms = 600_000;
    limits.max_frame_bytes = 4096;
    return limits;
}

fn testHistory() config.HistoryConfig {
    return .{ .enabled = true, .max_events = 8, .retention_ms = 5000 };
}

fn initCache(alloc: std.mem.Allocator) !cache.Cache {
    return cache.Cache.init(alloc, .{ .max_entries = 16, .max_bytes = 8192, .max_reply_bytes = 1024 });
}

fn initController(
    alloc: std.mem.Allocator,
    engine: *policy.PolicyEngine,
    dns_cache: *cache.Cache,
    clock: *TestClock,
    history: config.HistoryConfig,
) !control.Controller {
    return control.Controller.init(alloc, .{
        .policy_engine = engine,
        .cache = dns_cache,
        .clock = clock.clock(),
        .limits = testLimits(),
        .history = history,
        .peers = &controller_peers,
        .stale_after_ms = 100,
    });
}

fn peer(uid: u32) control.PeerCredentials {
    return .{ .pid = 100, .uid = uid, .gid = uid };
}

fn statusRequest(request_id: u64, session_id: u64) control.Request {
    return .{ .kind = .status, .request_id = request_id, .session_id = session_id };
}

fn openSession(controller: *control.Controller, uid: u32) !u64 {
    const response = control.handleRequest(controller, peer(uid), statusRequest(1, 0));
    try testing.expectEqual(control.Status.ok, response.status);
    try testing.expect(response.session_id != 0);
    return response.session_id;
}

fn mutationRequest(kind: control.RequestKind, request_id: u64, op_id: u64, session_id: u64, revision: u64) control.Request {
    return .{
        .kind = kind,
        .request_id = request_id,
        .op_id = op_id,
        .session_id = session_id,
        .expected_revision = revision,
    };
}

fn policyRevision(engine: *policy.PolicyEngine) u64 {
    return engine.currentRevision();
}

fn ruleCount(engine: *policy.PolicyEngine) usize {
    var ref = engine.acquire();
    defer ref.release();
    return ref.ptr.rules.len;
}

fn pauseCount(engine: *policy.PolicyEngine) usize {
    var ref = engine.acquire();
    defer ref.release();
    return ref.ptr.pauses.len;
}

fn exceptionCount(engine: *policy.PolicyEngine) usize {
    var ref = engine.acquire();
    defer ref.release();
    return ref.ptr.exceptions.len;
}

fn evaluate(engine: *policy.PolicyEngine, device_id: ?u32, name: []const u8, now_ms: u64) policy.Decision {
    return engine.evaluate(
        .{ .device_id = device_id },
        dnsName(name),
        &.{},
        .{ .boottime_ms = now_ms },
    );
}

fn expectRejected(controller: *control.Controller, uid: u32, request: control.Request, reason: control.Reason) !void {
    const response = control.handleRequest(controller, peer(uid), request);
    try testing.expect(response.status != .ok);
    try testing.expectEqual(reason, response.reason);
}

// ---------------------------------------------------------------------------
// A01 frame codec, authentication, replay and deadline cases

test "A01 request response frames roundtrip and reject malformed bounded input" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    var request = mutationRequest(.pause, 9, 9, session, 0);
    request.scope = types.Scope.globalScope();
    request.duration_ms = 120_000;
    request.deadline_ms = 5000;

    var frame: [2048]u8 = undefined;
    const frame_len = try control.encodeRequest(&request, &frame, 4096);
    const decoded = try control.decodeRequest(frame[0..frame_len], 4096);
    try testing.expectEqual(control.RequestKind.pause, decoded.kind);
    try testing.expectEqual(request.request_id, decoded.request_id);
    try testing.expectEqual(request.op_id, decoded.op_id);
    try testing.expectEqual(request.session_id, decoded.session_id);
    try testing.expectEqual(request.expected_revision.?, decoded.expected_revision.?);
    try testing.expectEqual(request.deadline_ms.?, decoded.deadline_ms.?);
    try testing.expectEqual(request.duration_ms.?, decoded.duration_ms.?);
    try testing.expect(types.Scope.eql(request.scope, decoded.scope));

    const provisional_request = control.Request{
        .kind = .host_stats,
        .request_id = 10,
        .session_id = session,
        .host = .{ .provisional = .{
            .space = 10,
            .epoch = 3,
            .ip = .{ .v4 = .{ 192, 168, 10, 50 } },
        } },
    };
    var provisional_frame: [2048]u8 = undefined;
    const provisional_len = try control.encodeRequest(&provisional_request, &provisional_frame, 4096);
    const decoded_provisional = try control.decodeRequest(provisional_frame[0..provisional_len], 4096);
    try testing.expect(stats.hostKeyEql(provisional_request.host.?, decoded_provisional.host.?));

    var corrupted: [2048]u8 = undefined;
    @memcpy(corrupted[0..frame_len], frame[0..frame_len]);
    corrupted[0] = 'X';
    try testing.expectError(error.BadMagic, control.decodeRequest(corrupted[0..frame_len], 4096));

    @memcpy(corrupted[0..frame_len], frame[0..frame_len]);
    corrupted[4] = 0;
    corrupted[5] = 2;
    try testing.expectError(error.UnsupportedVersion, control.decodeRequest(corrupted[0..frame_len], 4096));

    @memcpy(corrupted[0..frame_len], frame[0..frame_len]);
    corrupted[6] = 99;
    try testing.expectError(error.UnknownKind, control.decodeRequest(corrupted[0..frame_len], 4096));

    @memcpy(corrupted[0..frame_len], frame[0..frame_len]);
    corrupted[7] |= 0x80;
    try testing.expectError(error.UnknownFlags, control.decodeRequest(corrupted[0..frame_len], 4096));

    @memcpy(corrupted[0..frame_len], frame[0..frame_len]);
    corrupted[64] = 1;
    try testing.expectError(error.NonZeroReserved, control.decodeRequest(corrupted[0..frame_len], 4096));

    @memcpy(corrupted[0..frame_len], frame[0..frame_len]);
    corrupted[frame_len - 1] ^= 1;
    try testing.expectError(error.ChecksumMismatch, control.decodeRequest(corrupted[0..frame_len], 4096));

    try testing.expectError(error.FrameTooLarge, control.decodeRequest(frame[0..frame_len], 128));
    try testing.expectError(error.Truncated, control.decodeRequest(frame[0 .. frame_len - 1], 4096));

    var with_trailing: [2049]u8 = undefined;
    @memcpy(with_trailing[0..frame_len], frame[0..frame_len]);
    with_trailing[frame_len] = 0;
    try testing.expectError(error.TrailingBytes, control.decodeRequest(with_trailing[0 .. frame_len + 1], 4096));

    // Unknown typed fields are rejected by the controller without touching state.
    var unknown_field = statusRequest(2, session);
    unknown_field.metric = .queries;
    try expectRejected(&controller, peer_full, unknown_field, .unknown_field);
    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));
    try testing.expectEqual(@as(usize, 0), pauseCount(&engine));
}

test "A01 authenticated peer stale session and unauthorized UID fail closed" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();

    const unauthorized = control.handleRequest(&controller, peer(9999), statusRequest(1, 0));
    try testing.expectEqual(control.Status.denied, unauthorized.status);
    try testing.expectEqual(control.Reason.unauthorized_uid, unauthorized.reason);
    try testing.expectEqual(@as(u64, 0), unauthorized.session_id);

    const session = try openSession(&controller, peer_full);
    const bound_to_other = control.handleRequest(&controller, peer(peer_read), statusRequest(2, session));
    try testing.expectEqual(control.Status.denied, bound_to_other.status);
    try testing.expectEqual(control.Reason.stale_session, bound_to_other.reason);

    const unknown_session = control.handleRequest(&controller, peer(peer_full), statusRequest(3, 987654));
    try testing.expectEqual(control.Reason.stale_session, unknown_session.reason);

    controller.onConfigPublished(1);
    const stale = control.handleRequest(&controller, peer(peer_full), statusRequest(4, session));
    try testing.expectEqual(control.Status.denied, stale.status);
    try testing.expectEqual(control.Reason.stale_session, stale.reason);
    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));

    const expiring_session = try openSession(&controller, peer_full);
    clock.boot_ms += testLimits().session_ttl_ms;
    const expired_session = control.handleRequest(&controller, peer(peer_full), statusRequest(5, expiring_session));
    try testing.expectEqual(control.Reason.stale_session, expired_session.reason);
}

test "A01 global pause confirmation replay conflict and old revision" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    var pause = mutationRequest(.pause, 2, 11, session, 0);
    pause.scope = types.Scope.globalScope();
    pause.duration_ms = 120_000;
    pause.deadline_ms = clock.boot_ms + 60_000;

    const first = control.handleRequest(&controller, peer(peer_full), pause);
    try testing.expectEqual(control.Status.needs_confirmation, first.status);
    try testing.expectEqual(control.Reason.confirmation_required, first.reason);
    try testing.expect(first.confirmation_token != 0);
    try testing.expectEqual(@as(usize, 0), pauseCount(&engine));
    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));

    // Confirmation tokens are bound to the issuing authenticated session, not
    // merely to a UID or a caller-supplied operation ID.
    const other_session = try openSession(&controller, peer_full);
    var cross_session = pause;
    cross_session.session_id = other_session;
    cross_session.confirmation_token = first.confirmation_token;
    try expectRejected(&controller, peer_full, cross_session, .confirmation_invalid);
    try testing.expectEqual(@as(usize, 0), pauseCount(&engine));

    pause.confirmation_token = first.confirmation_token;
    const applied = control.handleRequest(&controller, peer(peer_full), pause);
    try testing.expectEqual(control.Status.ok, applied.status);
    try testing.expectEqual(@as(u64, 1), applied.revision);
    try testing.expectEqual(@as(usize, 1), pauseCount(&engine));
    try testing.expectEqual(@as(?u64, clock.boot_ms + 120_000), applied.pause_deadline_ms);
    try testing.expectEqual(@as(?u64, clock.boot_ms + 120_000), applied.active_pause_deadline_ms);

    const replay = control.handleRequest(&controller, peer(peer_full), pause);
    try testing.expectEqual(control.Status.duplicate, replay.status);
    try testing.expectEqual(control.Reason.duplicate_operation, replay.reason);
    try testing.expectEqual(@as(usize, 1), pauseCount(&engine));
    try testing.expectEqual(@as(u64, 1), policyRevision(&engine));
    try testing.expectEqual(applied.pause_deadline_ms, replay.pause_deadline_ms);

    var conflicting = pause;
    conflicting.scope = types.Scope.device(42);
    const conflict = control.handleRequest(&controller, peer(peer_full), conflicting);
    try testing.expectEqual(control.Status.conflict, conflict.status);
    try testing.expectEqual(control.Reason.operation_conflict, conflict.reason);
    try testing.expectEqual(@as(usize, 1), pauseCount(&engine));
    try testing.expectEqual(@as(u64, 1), policyRevision(&engine));

    var old_revision = mutationRequest(.pause, 3, 12, session, 0);
    old_revision.scope = types.Scope.device(42);
    old_revision.duration_ms = 1000;
    const stale = control.handleRequest(&controller, peer(peer_full), old_revision);
    try testing.expectEqual(control.Status.stale, stale.status);
    try testing.expectEqual(control.Reason.stale_revision, stale.reason);
    try testing.expectEqual(@as(usize, 1), pauseCount(&engine));
}

test "A01 expired confirmation and expired command deadline never mutate" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    var pause = mutationRequest(.pause, 2, 21, session, 0);
    pause.scope = types.Scope.globalScope();
    pause.duration_ms = 120_000;
    const pending = control.handleRequest(&controller, peer(peer_full), pause);
    try testing.expectEqual(control.Status.needs_confirmation, pending.status);
    pause.confirmation_token = pending.confirmation_token;
    clock.boot_ms = pending.confirmation_expires_at_ms;
    const expired = control.handleRequest(&controller, peer(peer_full), pause);
    try testing.expectEqual(control.Status.expired, expired.status);
    try testing.expectEqual(control.Reason.expired_confirmation, expired.reason);
    try testing.expectEqual(@as(usize, 0), pauseCount(&engine));
    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));

    var deadline = mutationRequest(.pause, 3, 22, session, 0);
    deadline.scope = types.Scope.globalScope();
    deadline.duration_ms = 1000;
    deadline.deadline_ms = clock.boot_ms;
    const expired_deadline = control.handleRequest(&controller, peer(peer_full), deadline);
    try testing.expectEqual(control.Status.expired, expired_deadline.status);
    try testing.expectEqual(control.Reason.expired_deadline, expired_deadline.reason);
    try testing.expectEqual(@as(usize, 0), pauseCount(&engine));
}

test "A01 invalid operation IDs revisions scopes durations are rejected without effects" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    var invalid = mutationRequest(.pause, 2, 0, session, 0);
    invalid.scope = types.Scope.globalScope();
    invalid.duration_ms = 1000;
    try expectRejected(&controller, peer_full, invalid, .invalid_operation_id);

    invalid = mutationRequest(.pause, 3, 1, session, 0);
    invalid.expected_revision = null;
    invalid.scope = types.Scope.globalScope();
    invalid.duration_ms = 1000;
    try expectRejected(&controller, peer_full, invalid, .missing_revision);

    invalid = mutationRequest(.pause, 4, 2, session, 0);
    invalid.scope = .{ .kind = .vlan, .id = 0 };
    invalid.duration_ms = 1000;
    try expectRejected(&controller, peer_full, invalid, .invalid_scope);

    invalid = mutationRequest(.pause, 5, 3, session, 0);
    invalid.scope = types.Scope.globalScope();
    invalid.duration_ms = null;
    try expectRejected(&controller, peer_full, invalid, .invalid_duration);

    invalid = mutationRequest(.pause, 6, 4, session, 0);
    invalid.scope = types.Scope.globalScope();
    invalid.duration_ms = 0;
    try expectRejected(&controller, peer_full, invalid, .invalid_duration);

    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));
    try testing.expectEqual(@as(usize, 0), pauseCount(&engine));
}

test "A01 permission separation denies DNS writes and maintenance independently" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();

    const read_session = try openSession(&controller, peer_read);
    var pause = mutationRequest(.pause, 2, 31, read_session, 0);
    pause.scope = types.Scope.globalScope();
    pause.duration_ms = 1000;
    try expectRejected(&controller, peer_read, pause, .permission_denied);
    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));

    const key = cache.Key{ .name = try cache.Name.init("example.com."), .qtype = 1 };
    const ttls = [_]u32{60};
    _ = try dns_cache.put(&key, .{ .payload = "answer", .ttl_values_sec = &ttls }, 0);
    try testing.expect(dns_cache.entryCount() > 0);
    const writer_session = try openSession(&controller, peer_write);
    const flush = mutationRequest(.flush_cache, 3, 32, writer_session, 0);
    try expectRejected(&controller, peer_write, flush, .permission_denied);
    try testing.expect(dns_cache.entryCount() > 0);

    const maintenance_session = try openSession(&controller, peer_maintenance);
    var maintenance_pause = mutationRequest(.pause, 4, 33, maintenance_session, 0);
    maintenance_pause.scope = types.Scope.globalScope();
    maintenance_pause.duration_ms = 1000;
    try expectRejected(&controller, peer_maintenance, maintenance_pause, .permission_denied);
    try testing.expectEqual(@as(usize, 0), pauseCount(&engine));
}

test "A01 cache flush readback and replay do not clear later entries" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    const key = cache.Key{ .name = try cache.Name.init("example.com."), .qtype = 1 };
    const ttls = [_]u32{60};
    _ = try dns_cache.put(&key, .{ .payload = "answer", .ttl_values_sec = &ttls }, 0);
    try testing.expectEqual(@as(usize, 1), dns_cache.entryCount());

    const flush = mutationRequest(.flush_cache, 2, 41, session, 0);
    const flushed = control.handleRequest(&controller, peer(peer_full), flush);
    try testing.expectEqual(control.Status.ok, flushed.status);
    try testing.expectEqual(@as(usize, 0), dns_cache.entryCount());
    try testing.expectEqual(@as(usize, 0), dns_cache.failureCount());

    _ = try dns_cache.put(&key, .{ .payload = "later", .ttl_values_sec = &ttls }, 0);
    try testing.expectEqual(@as(usize, 1), dns_cache.entryCount());
    const replay = control.handleRequest(&controller, peer(peer_full), flush);
    try testing.expectEqual(control.Status.duplicate, replay.status);
    try testing.expectEqual(@as(usize, 1), dns_cache.entryCount());
}

test "A01 resume cancels the identified pause idempotently and readback confirms filtering" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    var pause = mutationRequest(.pause, 2, 45, session, 0);
    pause.scope = types.Scope.globalScope();
    pause.duration_ms = 120_000;
    const pending = control.handleRequest(&controller, peer(peer_full), pause);
    pause.confirmation_token = pending.confirmation_token;
    const paused = control.handleRequest(&controller, peer(peer_full), pause);
    try testing.expectEqual(control.Status.ok, paused.status);
    try testing.expectEqual(@as(usize, 1), pauseCount(&engine));
    try testing.expectEqual(policy.Reason.paused, evaluate(&engine, 42, "other.example", clock.boot_ms).reason);

    var resume_req = mutationRequest(.@"resume", 3, 46, session, paused.revision);
    resume_req.pause_id = paused.pause_id;
    const resumed = control.handleRequest(&controller, peer(peer_full), resume_req);
    try testing.expectEqual(control.Status.ok, resumed.status);
    try testing.expectEqual(@as(u32, 1), resumed.removed);
    try testing.expectEqual(@as(usize, 0), pauseCount(&engine));
    try testing.expect(resumed.active_pause_deadline_ms == null);
    try testing.expectEqual(policy.Reason.default_allow, evaluate(&engine, 42, "other.example", clock.boot_ms).reason);

    const replay = control.handleRequest(&controller, peer(peer_full), resume_req);
    try testing.expectEqual(control.Status.duplicate, replay.status);
    try testing.expectEqual(@as(usize, 0), pauseCount(&engine));
}

// ---------------------------------------------------------------------------
// A02 exact rules, invalid speech-derived requests and readback

test "A02 exact device allow is timed scoped and never covers other hosts or subdomains" {
    const specs = [_]policy.RuleSpec{.{
        .scope = types.Scope.globalScope(),
        .source = .global_manual,
        .subtree = true,
        .domain = "example.com",
        .action = .deny,
    }};
    var engine = try policy.PolicyEngine.initWithConfig(testing.allocator, testLimits().policyLimits(), &specs);
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    var allow = mutationRequest(.allow_exact, 2, 51, session, 0);
    allow.scope = types.Scope.device(42);
    allow.domain = dnsName("Example.COM");
    allow.duration_ms = 300_000;
    const allowed = control.handleRequest(&controller, peer(peer_full), allow);
    try testing.expectEqual(control.Status.ok, allowed.status);
    try testing.expect(allowed.exception_id != 0);
    try testing.expectEqual(@as(?u64, clock.boot_ms + 300_000), allowed.exception_deadline_ms);
    try testing.expectEqual(@as(usize, 1), exceptionCount(&engine));

    try testing.expectEqual(policy.DecisionAction.allow, evaluate(&engine, 42, "example.com", clock.boot_ms).action);
    try testing.expectEqual(policy.Reason.exception, evaluate(&engine, 42, "example.com", clock.boot_ms).reason);
    try testing.expectEqual(policy.DecisionAction.block, evaluate(&engine, 43, "example.com", clock.boot_ms).action);
    try testing.expectEqual(policy.DecisionAction.block, evaluate(&engine, 42, "sub.example.com", clock.boot_ms).action);

    const replay = control.handleRequest(&controller, peer(peer_full), allow);
    try testing.expectEqual(control.Status.duplicate, replay.status);
    try testing.expectEqual(@as(usize, 1), exceptionCount(&engine));

    clock.boot_ms = allowed.exception_deadline_ms.?;
    try testing.expectEqual(policy.DecisionAction.block, evaluate(&engine, 42, "example.com", clock.boot_ms).action);
}

test "A02 deny confirmation readback remove rule and negation never becomes allow" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    var deny = mutationRequest(.deny_exact, 2, 61, session, 0);
    deny.scope = types.Scope.globalScope();
    deny.domain = dnsName("example.com");
    deny.persistent = true;
    const pending = control.handleRequest(&controller, peer(peer_full), deny);
    try testing.expectEqual(control.Status.needs_confirmation, pending.status);
    try testing.expectEqual(@as(usize, 0), ruleCount(&engine));

    deny.confirmation_token = pending.confirmation_token;
    const denied = control.handleRequest(&controller, peer(peer_full), deny);
    try testing.expectEqual(control.Status.ok, denied.status);
    try testing.expect(denied.rule_id != 0);
    try testing.expectEqual(@as(usize, 1), ruleCount(&engine));
    const decision = evaluate(&engine, 42, "example.com", clock.boot_ms);
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    try testing.expectEqual(policy.Reason.rule, decision.reason);

    // The same rule key cannot silently become an allow through another request.
    var allow_same = mutationRequest(.allow_exact, 3, 62, session, denied.revision);
    allow_same.scope = types.Scope.globalScope();
    allow_same.domain = dnsName("example.com");
    allow_same.persistent = true;
    const allow_pending = control.handleRequest(&controller, peer(peer_full), allow_same);
    try testing.expectEqual(control.Status.needs_confirmation, allow_pending.status);
    allow_same.confirmation_token = allow_pending.confirmation_token;
    const conflict = control.handleRequest(&controller, peer(peer_full), allow_same);
    try testing.expectEqual(control.Status.conflict, conflict.status);
    try testing.expectEqual(control.Reason.duplicate_rule, conflict.reason);
    try testing.expectEqual(policy.DecisionAction.block, evaluate(&engine, 42, "example.com", clock.boot_ms).action);

    var remove = mutationRequest(.remove_rule, 4, 63, session, denied.revision);
    remove.scope = types.Scope.globalScope();
    remove.domain = dnsName("example.com");
    const removed = control.handleRequest(&controller, peer(peer_full), remove);
    try testing.expectEqual(control.Status.ok, removed.status);
    try testing.expectEqual(@as(u32, 1), removed.removed);
    try testing.expectEqual(@as(usize, 0), ruleCount(&engine));
    try testing.expectEqual(policy.DecisionAction.allow, evaluate(&engine, 42, "example.com", clock.boot_ms).action);

    const replay = control.handleRequest(&controller, peer(peer_full), remove);
    try testing.expectEqual(control.Status.duplicate, replay.status);
    try testing.expectEqual(@as(usize, 0), ruleCount(&engine));
}

test "A02 wildcard public suffix incomplete ambiguous and missing duration requests fail closed" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    // Wildcards, quoted instructions, TV-audio-like text and non-ASCII IDNA
    // never become typed canonical domains in the first place.
    try testing.expectError(error.InvalidCharacter, types.BoundedDomain.initCanonical("*.example.com"));
    try testing.expectError(error.InvalidCharacter, types.BoundedDomain.initCanonical("\"allow example.com\""));
    try testing.expectError(error.InvalidCharacter, types.BoundedDomain.initCanonical("exa mple.com"));
    try testing.expectError(error.InvalidCharacter, types.BoundedDomain.initCanonical("exemple.fr/tele"));
    try testing.expectError(error.InvalidCharacter, types.BoundedDomain.initCanonical("éxample.com"));

    var request = mutationRequest(.allow_exact, 2, 71, session, 0);
    request.scope = types.Scope.device(42);
    request.domain = dnsName("blablabla");
    request.duration_ms = 1000;
    try expectRejected(&controller, peer_full, request, .bare_label);

    request.op_id = 72;
    request.domain = dnsName("com.");
    try expectRejected(&controller, peer_full, request, .public_suffix);

    request.op_id = 73;
    request.domain = dnsName("co.uk.");
    try expectRejected(&controller, peer_full, request, .public_suffix);

    request.op_id = 74;
    request.domain = dnsName("printer.local.");
    try expectRejected(&controller, peer_full, request, .public_suffix);

    request.op_id = 75;
    request.domain = dnsName("example.com");
    request.duration_ms = null;
    try expectRejected(&controller, peer_full, request, .missing_duration);

    request.op_id = 76;
    request.duration_ms = 0;
    try expectRejected(&controller, peer_full, request, .invalid_duration);

    request.op_id = 77;
    request.duration_ms = testLimits().max_duration_ms + 1;
    try expectRejected(&controller, peer_full, request, .invalid_duration);

    request.op_id = 78;
    request.duration_ms = 1000;
    request.persistent = true;
    try expectRejected(&controller, peer_full, request, .invalid_duration);

    request.op_id = 79;
    request.persistent = false;
    request.scope = .{ .kind = .device, .id = 0 };
    try expectRejected(&controller, peer_full, request, .invalid_scope);

    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));
    try testing.expectEqual(@as(usize, 0), ruleCount(&engine));
    try testing.expectEqual(@as(usize, 0), exceptionCount(&engine));
}

// ---------------------------------------------------------------------------
// Status, statistics, rankings and history/explain

const SnapshotHolder = struct {
    snapshot: ?*const stats.Snapshot = null,

    fn get(ctx: ?*anyopaque) ?*const stats.Snapshot {
        const self: *SnapshotHolder = @ptrCast(@alignCast(ctx.?));
        return self.snapshot;
    }

    fn provider(self: *SnapshotHolder) control.StatsProvider {
        return .{ .ctx = @ptrCast(self), .snapshot_fn = get };
    }
};

fn makeStatsSnapshot(alloc: std.mem.Allocator, now_ms: u64) !stats.Snapshot {
    const stats_config = stats.Config{
        .max_vlans = 8,
        .max_known_hosts = 16,
        .max_unknown_hosts = 16,
        .max_workers = 2,
        .max_pending = 16,
        .worker_max_entries = 32,
    };
    var aggregator = try stats.Aggregator.init(alloc, stats_config, 1);
    defer aggregator.deinit();
    var worker = try stats.Worker.init(alloc, stats_config, 1, 0);
    defer worker.deinit();

    const host_a = stats.HostKey{ .registered = 42 };
    const host_b = stats.HostKey{ .registered = 7 };
    const first = try worker.admit(host_a, 10, now_ms);
    try worker.recordUpstreamSend(first);
    _ = try worker.complete(first, .{ .lookup = .forwarded });
    const second = try worker.admit(host_a, 10, now_ms);
    _ = try worker.complete(second, .{ .filter_blocked = true, .lookup = .cached });
    const third = try worker.admit(host_b, 20, now_ms);
    _ = try worker.complete(third, .{ .lookup = .cached });

    var batch = try worker.flush(alloc);
    defer batch.deinit(alloc);
    try testing.expectEqual(stats.MergeStatus.applied, aggregator.mergeBatch(&batch));
    return aggregator.snapshot(alloc, .{
        .epoch = 1,
        .sequence = 1,
        .window = .{ .start_ms = 0, .end_ms = 1000 },
        .published_at_ms = now_ms,
    });
}

test "control status summary host stats rankings use real stats APIs and typed frames" {
    const alloc = testing.allocator;
    var engine = try policy.PolicyEngine.init(alloc, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(alloc);
    defer dns_cache.deinit();
    var controller = try initController(alloc, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();

    var snapshot = try makeStatsSnapshot(alloc, clock.boot_ms);
    defer snapshot.deinit(alloc);
    var holder = SnapshotHolder{ .snapshot = &snapshot };
    controller.stats_provider = holder.provider();
    const session = try openSession(&controller, peer_full);

    const status = control.handleRequest(&controller, peer(peer_full), statusRequest(2, session));
    try testing.expectEqual(control.Status.ok, status.status);
    try testing.expect(status.status_info.?.stats_configured);
    try testing.expect(status.status_info.?.cache_configured);
    try testing.expect(status.status_info.?.history_enabled);

    var summary_request = control.Request{ .kind = .summary, .request_id = 3, .session_id = session };
    const summary = control.handleRequest(&controller, peer(peer_full), summary_request);
    try testing.expectEqual(control.Status.ok, summary.status);
    try testing.expectEqual(@as(u64, 3), summary.summary.?.counters.queries);
    try testing.expectEqual(@as(u64, 1), summary.summary.?.counters.forwarded);
    try testing.expectEqual(@as(u64, 1), summary.summary.?.counters.blocked);
    try testing.expectEqual(@as(u64, 1), summary.summary.?.counters.cached);
    try testing.expectEqual(@as(u64, 1), summary.summary.?.counters.physical_sends);

    var summary_buf: [2048]u8 = undefined;
    const summary_len = try control.encodeResponse(&summary, &summary_buf, 4096);
    const decoded_summary = try control.decodeResponse(summary_buf[0..summary_len], 4096);
    try testing.expectEqual(control.Status.ok, decoded_summary.status);
    try testing.expectEqual(@as(u64, 3), decoded_summary.summary.?.counters.queries);

    summary_request.scope = types.Scope.vlan(10);
    const vlan_summary = control.handleRequest(&controller, peer(peer_full), summary_request);
    try testing.expectEqual(control.Status.ok, vlan_summary.status);
    try testing.expectEqual(@as(u64, 2), vlan_summary.summary.?.counters.queries);

    const host_request = control.Request{
        .kind = .host_stats,
        .request_id = 4,
        .session_id = session,
        .host = .{ .registered = 42 },
    };
    const host = control.handleRequest(&controller, peer(peer_full), host_request);
    try testing.expectEqual(control.Status.ok, host.status);
    try testing.expectEqual(@as(u64, 2), host.host_stats.?.counters.queries);
    try testing.expectEqual(@as(u64, 1), host.host_stats.?.counters.blocked);

    var host_buf: [2048]u8 = undefined;
    const host_len = try control.encodeResponse(&host, &host_buf, 4096);
    const decoded_host = try control.decodeResponse(host_buf[0..host_len], 4096);
    try testing.expectEqual(control.Status.ok, decoded_host.status);
    try testing.expectEqual(@as(u64, 2), decoded_host.host_stats.?.counters.queries);

    const ranking_request = control.Request{
        .kind = .rankings,
        .request_id = 5,
        .session_id = session,
        .metric = .queries,
        .limit = 2,
    };
    const rankings = control.handleRequest(&controller, peer(peer_full), ranking_request);
    try testing.expectEqual(control.Status.ok, rankings.status);
    try testing.expectEqual(@as(u16, 2), rankings.rankings.?.count);
    try testing.expectEqual(@as(u64, 42), rankings.rankings.?.entries[0].host.registered);
    try testing.expectEqual(@as(u64, 2), rankings.rankings.?.entries[0].value);
    try testing.expectEqual(@as(u64, 7), rankings.rankings.?.entries[1].host.registered);

    var response_buf: [4096]u8 = undefined;
    const response_len = try control.encodeResponse(&rankings, &response_buf, 4096);
    const decoded_rankings = try control.decodeResponse(response_buf[0..response_len], 4096);
    try testing.expectEqual(control.Status.ok, decoded_rankings.status);
    try testing.expectEqual(@as(u16, 2), decoded_rankings.rankings.?.count);
    try testing.expectEqual(@as(u64, 42), decoded_rankings.rankings.?.entries[0].host.registered);

    var request_buf: [2048]u8 = undefined;
    const request_len = try control.encodeRequest(&ranking_request, &request_buf, 4096);
    const decoded_request = try control.decodeRequest(request_buf[0..request_len], 4096);
    try testing.expectEqual(control.RequestKind.rankings, decoded_request.kind);
    try testing.expectEqual(stats.HostMetric.queries, decoded_request.metric.?);
    try testing.expectEqual(@as(u16, 2), decoded_request.limit);

    const missing_host = control.Request{
        .kind = .host_stats,
        .request_id = 6,
        .session_id = session,
        .host = .{ .registered = 999 },
    };
    try expectRejected(&controller, peer_full, missing_host, .host_missing);
}

test "control stale statistics and unavailable providers never return stale success" {
    const alloc = testing.allocator;
    var engine = try policy.PolicyEngine.init(alloc, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{ .boot_ms = 10_000 };
    var dns_cache = try initCache(alloc);
    defer dns_cache.deinit();
    var controller = try initController(alloc, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    var snapshot = try makeStatsSnapshot(alloc, 0);
    defer snapshot.deinit(alloc);
    var holder = SnapshotHolder{ .snapshot = &snapshot };
    controller.stats_provider = holder.provider();
    const summary_request = control.Request{ .kind = .summary, .request_id = 2, .session_id = session };
    try expectRejected(&controller, peer_full, summary_request, .stats_stale);

    holder.snapshot = null;
    try expectRejected(&controller, peer_full, summary_request, .stats_unavailable);
}

test "control recent history explain disabled and expired observations are explicit" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    var deny = mutationRequest(.deny_exact, 2, 81, session, 0);
    deny.scope = types.Scope.globalScope();
    deny.domain = dnsName("example.com");
    deny.persistent = true;
    const pending = control.handleRequest(&controller, peer(peer_full), deny);
    deny.confirmation_token = pending.confirmation_token;
    const denied = control.handleRequest(&controller, peer(peer_full), deny);
    try testing.expectEqual(control.Status.ok, denied.status);
    const decision = evaluate(&engine, 42, "example.com", clock.boot_ms);
    try testing.expectEqual(policy.DecisionAction.block, decision.action);
    const record_id = controller.recordDecision(decision, .{ .boottime_ms = clock.boot_ms, .wall_unix_ms = clock.wall_ms });
    try testing.expect(record_id != 0);

    const recent_request = control.Request{ .kind = .recent_history, .request_id = 3, .session_id = session, .limit = 4 };
    const recent = control.handleRequest(&controller, peer(peer_full), recent_request);
    try testing.expectEqual(control.Status.ok, recent.status);
    try testing.expectEqual(@as(u16, 1), recent.history.?.count);
    try testing.expectEqual(record_id, recent.history.?.entries[0].id);
    try testing.expectEqual(denied.rule_id, recent.history.?.entries[0].rule_id.?);
    try testing.expectEqual(types.RuleSource.global_manual, recent.history.?.entries[0].source.?);
    try testing.expectEqual(clock.boot_ms, recent.history.?.entries[0].recorded_boottime_ms);

    const explain_request = control.Request{ .kind = .explain, .request_id = 4, .session_id = session, .decision_id = record_id };
    const explained = control.handleRequest(&controller, peer(peer_full), explain_request);
    try testing.expectEqual(control.Status.ok, explained.status);
    try testing.expectEqual(record_id, explained.explain.?.record.id);
    try testing.expectEqual(policy.DecisionAction.block, explained.explain.?.record.action);

    var explain_buf: [2048]u8 = undefined;
    const explain_len = try control.encodeResponse(&explained, &explain_buf, 4096);
    const decoded_explain = try control.decodeResponse(explain_buf[0..explain_len], 4096);
    try testing.expectEqual(control.Status.ok, decoded_explain.status);
    try testing.expectEqual(record_id, decoded_explain.explain.?.record.id);

    var response_buf: [4096]u8 = undefined;
    const response_len = try control.encodeResponse(&recent, &response_buf, 4096);
    const decoded = try control.decodeResponse(response_buf[0..response_len], 4096);
    try testing.expectEqual(control.Status.ok, decoded.status);
    try testing.expectEqual(@as(u16, 1), decoded.history.?.count);
    try testing.expectEqual(record_id, decoded.history.?.entries[0].id);

    clock.boot_ms += testHistory().retention_ms;
    try expectRejected(&controller, peer_full, recent_request, .history_expired);
    try expectRejected(&controller, peer_full, explain_request, .history_expired);

    var disabled_engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer disabled_engine.deinit();
    var disabled_cache = try initCache(testing.allocator);
    defer disabled_cache.deinit();
    var disabled_clock = TestClock{};
    var disabled_history = testHistory();
    disabled_history.enabled = false;
    disabled_history.max_events = 0;
    var disabled_controller = try initController(testing.allocator, &disabled_engine, &disabled_cache, &disabled_clock, disabled_history);
    defer disabled_controller.deinit();
    const disabled_session = try openSession(&disabled_controller, peer_full);
    const disabled_recent = control.Request{ .kind = .recent_history, .request_id = 5, .session_id = disabled_session, .limit = 1 };
    try expectRejected(&disabled_controller, peer_full, disabled_recent, .history_disabled);
    const disabled_explain = control.Request{ .kind = .explain, .request_id = 6, .session_id = disabled_session };
    try expectRejected(&disabled_controller, peer_full, disabled_explain, .history_disabled);
}

// ---------------------------------------------------------------------------
// Refresh adapter with real blocklist manager

const RefreshFixture = struct {
    manager: *blocklist.Manager,
    bytes: []const u8,
    calls: usize = 0,
    fail: bool = false,

    fn refresh(ctx: ?*anyopaque, now_ms: u64) anyerror!control.RefreshOutcome {
        _ = now_ms;
        const self: *RefreshFixture = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        if (self.fail) return error.InjectedRefreshFailure;
        return switch (self.manager.install(self.bytes)) {
            .installed => |status| .{ .generation = status.generation, .degraded = status.degraded },
            .rejected => error.InstallRejected,
        };
    }
};

fn compileBlocklist(alloc: std.mem.Allocator) !blocklist.Snapshot {
    const result = try blocklist.compile(alloc, "ads.example\n", .{});
    return switch (result) {
        .ok => |snapshot| snapshot,
        .err => error.BlocklistCompileFailed,
    };
}

test "control refresh lists readback success failure and replay" {
    const alloc = testing.allocator;
    var snapshot = try compileBlocklist(alloc);
    defer snapshot.deinit();
    var manager = try blocklist.Manager.init(alloc, null);
    defer manager.deinit();
    var fixture = RefreshFixture{ .manager = &manager, .bytes = snapshot.data() };

    var engine = try policy.PolicyEngine.init(alloc, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(alloc);
    defer dns_cache.deinit();
    var controller = try initController(alloc, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    controller.blocklist_manager = &manager;
    controller.refresh_lists = RefreshFixture.refresh;
    controller.refresh_ctx = @ptrCast(&fixture);
    const session = try openSession(&controller, peer_full);

    const refresh = mutationRequest(.refresh_lists, 2, 91, session, 0);
    const refreshed = control.handleRequest(&controller, peer(peer_full), refresh);
    try testing.expectEqual(control.Status.ok, refreshed.status);
    try testing.expectEqual(@as(usize, 1), fixture.calls);
    try testing.expect(manager.status().has_snapshot);
    try testing.expectEqual(@as(u64, 1), manager.status().generation);
    try testing.expect(!manager.status().degraded);

    const replay = control.handleRequest(&controller, peer(peer_full), refresh);
    try testing.expectEqual(control.Status.duplicate, replay.status);
    try testing.expectEqual(@as(usize, 1), fixture.calls);
    try testing.expectEqual(@as(u64, 1), manager.status().generation);

    var failing_snapshot = try compileBlocklist(alloc);
    defer failing_snapshot.deinit();
    var failing_manager = try blocklist.Manager.init(alloc, null);
    defer failing_manager.deinit();
    var failing_fixture = RefreshFixture{ .manager = &failing_manager, .bytes = failing_snapshot.data(), .fail = true };
    var failing_engine = try policy.PolicyEngine.init(alloc, testLimits().policyLimits());
    defer failing_engine.deinit();
    var failing_clock = TestClock{};
    var failing_cache = try initCache(alloc);
    defer failing_cache.deinit();
    var failing_controller = try initController(alloc, &failing_engine, &failing_cache, &failing_clock, testHistory());
    defer failing_controller.deinit();
    failing_controller.blocklist_manager = &failing_manager;
    failing_controller.refresh_lists = RefreshFixture.refresh;
    failing_controller.refresh_ctx = @ptrCast(&failing_fixture);
    const failing_session = try openSession(&failing_controller, peer_full);
    const failing_refresh = mutationRequest(.refresh_lists, 3, 92, failing_session, 0);

    const failed = control.handleRequest(&failing_controller, peer(peer_full), failing_refresh);
    try testing.expectEqual(control.Status.unavailable, failed.status);
    try testing.expectEqual(control.Reason.refresh_failed, failed.reason);
    try testing.expect(!failing_manager.status().has_snapshot);
    try testing.expectEqual(@as(usize, 1), failing_fixture.calls);
    const failed_replay = control.handleRequest(&failing_controller, peer(peer_full), failing_refresh);
    try testing.expectEqual(control.Status.unavailable, failed_replay.status);
    try testing.expectEqual(control.Reason.refresh_failed, failed_replay.reason);
    try testing.expectEqual(@as(usize, 1), failing_fixture.calls);
}

test "control unavailable refresh and response size bounds fail closed" {
    var engine = try policy.PolicyEngine.init(testing.allocator, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(testing.allocator);
    defer dns_cache.deinit();
    var controller = try initController(testing.allocator, &engine, &dns_cache, &clock, testHistory());
    defer controller.deinit();
    const session = try openSession(&controller, peer_full);

    const refresh = mutationRequest(.refresh_lists, 2, 95, session, 0);
    try expectRejected(&controller, peer_full, refresh, .refresh_unavailable);
    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));

    var oversized = control.Response{
        .request_id = 1,
        .kind = .rankings,
        .status = .ok,
        .rankings = .{ .metric = .queries, .count = @intCast(control.max_rankings) },
    };
    for (&oversized.rankings.?.entries) |*entry| {
        entry.* = .{ .host = .{ .registered = 42 }, .value = 1 };
    }
    var out: [4096]u8 = undefined;
    try testing.expectError(error.FrameTooLarge, control.encodeResponse(&oversized, &out, 256));
    var tiny: [64]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, control.encodeResponse(&oversized, &tiny, 4096));

    const invalid = control.Response{ .request_id = 1, .kind = .status, .status = .ok };
    try testing.expectError(error.InvalidResponsePayload, control.encodeResponse(&invalid, &out, 4096));
}

// ---------------------------------------------------------------------------
// Real Unix socket peer checks (isolated Linux-only integration)

fn tmpSocketPath(tmp: *std.testing.TmpDir, buffer: []u8, name: []const u8) ![]const u8 {
    var root_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const root_len = try tmp.dir.realPath(std.testing.io, &root_buf);
    return std.fmt.bufPrint(buffer, "{s}/{s}", .{ root_buf[0..root_len], name });
}

fn socketMode(path: []const u8) !u32 {
    var zbuf: [config.max_socket_path_bytes + 1]u8 = undefined;
    @memcpy(zbuf[0..path.len], path);
    zbuf[path.len] = 0;
    const z: [*:0]const u8 = @ptrCast(zbuf[0..].ptr);
    var st: linux.Statx = undefined;
    const rc = linux.statx(linux.AT.FDCWD, z, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true }, &st);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    return @as(u32, st.mode) & 0o777;
}

fn rawWriteAll(fd: linux.fd_t, bytes: []const u8) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = linux.write(fd, bytes[offset..].ptr, bytes.len - offset);
        if (linux.errno(rc) != .SUCCESS or rc == 0) return error.WriteFailed;
        offset += rc;
    }
}

test "A01 real unix SO_PEERCRED socket mode authorization and disconnected peers" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const socket_path = try tmpSocketPath(&tmp, &path_buf, "dnsd-control.sock");
    const uid: u32 = @intCast(linux.getuid());
    const peers = [_]config.ControlPeer{.{ .uid = uid, .permissions = .{ .read = true, .dns_write = true, .maintenance = true } }};

    var engine = try policy.PolicyEngine.init(alloc, testLimits().policyLimits());
    defer engine.deinit();
    var clock = TestClock{};
    var dns_cache = try initCache(alloc);
    defer dns_cache.deinit();
    var controller = try control.Controller.init(alloc, .{
        .policy_engine = &engine,
        .cache = &dns_cache,
        .clock = clock.clock(),
        .limits = testLimits(),
        .history = testHistory(),
        .peers = &peers,
    });
    defer controller.deinit();
    try testing.expectError(error.InsecureSocketMode, control.UnixServer.init(&controller, .{
        .socket_path = socket_path,
        .mode = 0o660,
    }));
    var server = try control.UnixServer.init(&controller, .{ .socket_path = socket_path });
    defer server.deinit();
    try testing.expectEqual(@as(u32, 0o600), try socketMode(socket_path));

    var client = try control.UnixClient.connect(socket_path);
    defer client.close();
    try client.writeRequest(statusRequest(1, 0), 4096);
    const served = try server.serveOne();
    try testing.expect(served.accepted);
    try testing.expect(served.authorized);
    try testing.expect(served.dispatched);
    try testing.expect(served.response_written);
    try testing.expectEqual(uid, served.peer.?.uid);
    const response = try client.readResponse(4096);
    try testing.expectEqual(control.Status.ok, response.status);
    try testing.expect(response.session_id != 0);
    try testing.expect(response.status_info != null);

    // A truncated frame followed by disconnect cannot dispatch an operation.
    var partial_client = try control.UnixClient.connect(socket_path);
    const partial = [_]u8{ 0, 0 };
    try rawWriteAll(partial_client.fd, &partial);
    partial_client.close();
    const partial_outcome = try server.serveOne();
    try testing.expect(partial_outcome.accepted);
    try testing.expect(!partial_outcome.dispatched);
    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));

    // Oversized length prefixes are rejected before any body allocation/read.
    var oversized_client = try control.UnixClient.connect(socket_path);
    const oversized_prefix = [_]u8{ 0, 1, 0, 0 };
    try rawWriteAll(oversized_client.fd, &oversized_prefix);
    oversized_client.close();
    const oversized_outcome = try server.serveOne();
    try testing.expect(!oversized_outcome.dispatched);
    try testing.expectEqual(@as(u64, 0), policyRevision(&engine));

    // A separate controller whose allow-list excludes this real UID is closed
    // at accept time, before any operation can be dispatched.
    var denied_path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const denied_path = try tmpSocketPath(&tmp, &denied_path_buf, "dnsd-control-denied.sock");
    const denied_uid = uid +% 1;
    const denied_peers = [_]config.ControlPeer{.{ .uid = denied_uid, .permissions = .{ .read = true } }};
    var denied_engine = try policy.PolicyEngine.init(alloc, testLimits().policyLimits());
    defer denied_engine.deinit();
    var denied_cache = try initCache(alloc);
    defer denied_cache.deinit();
    var denied_controller = try control.Controller.init(alloc, .{
        .policy_engine = &denied_engine,
        .cache = &denied_cache,
        .clock = clock.clock(),
        .limits = testLimits(),
        .history = testHistory(),
        .peers = &denied_peers,
    });
    defer denied_controller.deinit();
    var denied_server = try control.UnixServer.init(&denied_controller, .{ .socket_path = denied_path });
    defer denied_server.deinit();
    var denied_client = try control.UnixClient.connect(denied_path);
    defer denied_client.close();
    try denied_client.writeRequest(statusRequest(2, 0), 4096);
    const denied_outcome = try denied_server.serveOne();
    try testing.expect(denied_outcome.accepted);
    try testing.expect(!denied_outcome.authorized);
    try testing.expect(!denied_outcome.dispatched);
    const denied_read_failed = blk: {
        _ = denied_client.readResponse(4096) catch break :blk true;
        break :blk false;
    };
    try testing.expect(denied_read_failed);
    try testing.expectEqual(@as(u64, 0), policyRevision(&denied_engine));
}
