//! dnsd command line and explicit Linux UDP/TCP listener runtime.
//!
//! `validate-config` and `explain-route` are deliberately read-only. Real
//! sockets are created only by `serve` after a complete configuration has
//! validated and at least one configured listener id was explicitly selected.
//! No DHCP, router, firewall, or system resolver changes are made here.

const std = @import("std");
const linux = std.os.linux;
const home_io = @import("home_io");
const server = @import("server");
const upstream = @import("upstream");
const routes = @import("routes");
const policy = @import("policy");
const blocklist = @import("blocklist");
const types = @import("types");
const wire = @import("wire");
const dnsd_options = @import("dnsd_options");

const embedded_baseline: ?blocklist.EmbeddedAsset = if (dnsd_options.has_blocklist)
    blocklist.embedded(@embedFile("dnsd_snapshot"), .{
        .name = dnsd_options.name,
        .version = dnsd_options.version,
        .provenance = dnsd_options.provenance,
        .license = dnsd_options.license,
        .source_sha256 = dnsd_options.source_sha256,
        .snapshot_digest = dnsd_options.snapshot_digest,
    })
else
    null;

const max_config_bytes: usize = 1024 * 1024;
const max_listener_specs: usize = routes.max_listeners;

const LoadedDocument = struct {
    parsed: std.json.Parsed(std.json.Value),
    source: []u8,
    config: server.Config,
    policy_rules: []policy.RuleSpec = &.{},
    blocklist_path: ?[]const u8 = null,

    fn deinit(self: *LoadedDocument, allocator: std.mem.Allocator) void {
        self.parsed.deinit();
        allocator.free(self.source);
        self.source = &.{};
        if (self.policy_rules.len > 0) allocator.free(self.policy_rules);
        self.policy_rules = &.{};
    }
};

fn object(value: std.json.Value) !std.json.ObjectMap {
    return switch (value) {
        .object => |obj| obj,
        else => error.InvalidConfig,
    };
}

fn field(obj: std.json.ObjectMap, name: []const u8) ?std.json.Value {
    return obj.get(name);
}

fn requiredField(obj: std.json.ObjectMap, name: []const u8) !std.json.Value {
    return field(obj, name) orelse error.InvalidConfig;
}

fn stringValue(value: std.json.Value) ![]const u8 {
    return switch (value) {
        .string => |text| if (text.len == 0) error.InvalidConfig else text,
        else => error.InvalidConfig,
    };
}

fn optionalString(obj: std.json.ObjectMap, name: []const u8) !?[]const u8 {
    const value = field(obj, name) orelse return null;
    return switch (value) {
        .null => null,
        else => try stringValue(value),
    };
}

fn boolValue(value: std.json.Value) !bool {
    return switch (value) {
        .bool => |flag| flag,
        else => error.InvalidConfig,
    };
}

fn uintValue(value: std.json.Value, maximum: u64) !u64 {
    return switch (value) {
        .integer => |number| {
            if (number < 0) return error.InvalidConfig;
            const unsigned: u64 = @intCast(number);
            if (unsigned > maximum) return error.InvalidConfig;
            return unsigned;
        },
        else => error.InvalidConfig,
    };
}

fn optionalUint(obj: std.json.ObjectMap, name: []const u8, maximum: u64) !?u64 {
    const value = field(obj, name) orelse return null;
    return try uintValue(value, maximum);
}

fn arrayValue(value: std.json.Value) !std.json.Array {
    return switch (value) {
        .array => |items| items,
        else => error.InvalidConfig,
    };
}

fn parseU16(value: std.json.Value, name: []const u8) !u16 {
    _ = name;
    const number = try uintValue(value, 65_535);
    if (number == 0) return error.InvalidConfig;
    return @intCast(number);
}

fn parseU32(value: std.json.Value) !u32 {
    const number = try uintValue(value, std.math.maxInt(u32));
    return @intCast(number);
}

fn parseQType(text: []const u8) !types.QType {
    if (std.ascii.eqlIgnoreCase(text, "A")) return .a;
    if (std.ascii.eqlIgnoreCase(text, "NS")) return .ns;
    if (std.ascii.eqlIgnoreCase(text, "CNAME")) return .cname;
    if (std.ascii.eqlIgnoreCase(text, "SOA")) return .soa;
    if (std.ascii.eqlIgnoreCase(text, "PTR")) return .ptr;
    if (std.ascii.eqlIgnoreCase(text, "MX")) return .mx;
    if (std.ascii.eqlIgnoreCase(text, "TXT")) return .txt;
    if (std.ascii.eqlIgnoreCase(text, "AAAA")) return .aaaa;
    if (std.ascii.eqlIgnoreCase(text, "SRV")) return .srv;
    if (std.ascii.eqlIgnoreCase(text, "HTTPS")) return .https;
    if (std.ascii.eqlIgnoreCase(text, "ANY")) return .any;
    return error.InvalidQType;
}

fn parseRouteQType(text: []const u8) !routes.QueryType {
    const qtype = try parseQType(text);
    return @fromBackingInt(@intCast(qtype.toU16()));
}

fn parseEndpoint(value: std.json.Value) !routes.Endpoint {
    const obj = try object(value);
    if (try optionalString(obj, "endpoint")) |text| return routes.Endpoint.parse(text);
    const address_text = try stringValue(try requiredField(obj, "address"));
    const address = routes.IpAddress.parse(address_text) catch return error.InvalidEndpoint;
    const port = if (field(obj, "port")) |port_value| try parseU16(port_value, "port") else routes.default_dns_port;
    return .{ .address = address, .port = port };
}

fn parsePublicTransport(text: []const u8) !types.Transport {
    if (std.mem.eql(u8, text, "tls") or std.mem.eql(u8, text, "dot")) return .tls;
    if (std.mem.eql(u8, text, "doh")) return .doh;
    if (std.mem.eql(u8, text, "doq")) return .doq;
    return error.InvalidTransport;
}

fn parsePrefixText(text: []const u8) !routes.IpPrefix {
    return routes.IpPrefix.parse(text) catch return error.InvalidPrefix;
}

fn parseDomainText(text: []const u8) !routes.DomainName {
    return routes.DomainName.parse(text) catch return error.InvalidName;
}

fn parseListenerId(text: []const u8) !u16 {
    const id = std.fmt.parseInt(u16, text, 10) catch return error.InvalidListener;
    if (id == 0) return error.InvalidListener;
    return id;
}

fn parseListeners(config: *server.Config, value: std.json.Value) !void {
    const listeners = try arrayValue(value);
    for (listeners.items) |item| {
        const obj = try object(item);
        const id = try parseU16(try requiredField(obj, "id"), "id");
        const address_text = try stringValue(try requiredField(obj, "address"));
        const address = routes.IpAddress.parse(address_text) catch return error.InvalidIpAddress;
        const port = if (field(obj, "port")) |port_value| try parseU16(port_value, "port") else routes.default_dns_port;
        try config.routes.addListener(id, address, port);
    }
}

fn parseViews(config: *server.Config, value: std.json.Value) !void {
    const views = try arrayValue(value);
    for (views.items) |item| {
        const obj = try object(item);
        const name = try stringValue(try requiredField(obj, "name"));
        try config.routes.addView(name);
        if (try optionalUint(obj, "id", std.math.maxInt(u16))) |id| try config.setViewId(name, @intCast(id));
        if (try optionalString(obj, "local_suffix")) |suffix| {
            try config.routes.setViewLocalSuffix(name, try parseDomainText(suffix));
        }
        if (field(obj, "trusted")) |trusted_value| {
            const trusted = try arrayValue(trusted_value);
            for (trusted.items) |entry| {
                switch (entry) {
                    .string => |prefix_text| try config.routes.addTrustedPrefix(name, try parsePrefixText(prefix_text), null),
                    .object => |trusted_obj| {
                        const prefix_text = try stringValue(try requiredField(trusted_obj, "prefix"));
                        const listener_id = if (try optionalUint(trusted_obj, "listener_id", std.math.maxInt(u16))) |id| @as(u16, @intCast(id)) else null;
                        try config.routes.addTrustedPrefix(name, try parsePrefixText(prefix_text), listener_id);
                    },
                    else => return error.InvalidConfig,
                }
            }
        }
    }
}

fn parseDestinations(config: *server.Config, value: std.json.Value) !void {
    const destinations = try arrayValue(value);
    for (destinations.items) |item| {
        const obj = try object(item);
        const name = try stringValue(try requiredField(obj, "name"));
        const endpoint = try parseEndpoint(item);
        const enforce_views = if (field(obj, "enforce_views")) |flag| try boolValue(flag) else false;
        try config.routes.addDestination(name, endpoint, enforce_views);
    }
}

fn parseRoutes(config: *server.Config, value: std.json.Value) !void {
    const route_items = try arrayValue(value);
    for (route_items.items) |item| {
        const obj = try object(item);
        const view = try stringValue(try requiredField(obj, "view"));
        const destination = try stringValue(try requiredField(obj, "destination"));
        const prefix = try parsePrefixText(try stringValue(try requiredField(obj, "prefix")));
        const suffix = if (try optionalString(obj, "suffix")) |text| try parseDomainText(text) else null;
        const enabled = if (field(obj, "enabled")) |flag| try boolValue(flag) else true;
        const failover = try optionalString(obj, "failover");
        try config.routes.addNativeRouteWithFailover(view, destination, prefix, suffix, enabled, failover);
    }
}

fn parseRevServers(config: *server.Config, value: std.json.Value) !void {
    const entries = try arrayValue(value);
    for (entries.items) |item| {
        const obj = try object(item);
        const view = try stringValue(try requiredField(obj, "view"));
        const destination = try stringValue(try requiredField(obj, "destination"));
        const line = try stringValue(try requiredField(obj, "line"));
        try config.routes.importRevServerLine(view, destination, line);
    }
}

fn parseVisibility(config: *server.Config, value: std.json.Value) !void {
    const entries = try arrayValue(value);
    for (entries.items) |item| {
        const obj = try object(item);
        const view = try stringValue(try requiredField(obj, "view"));
        const destination = try stringValue(try requiredField(obj, "destination"));
        try config.routes.allowDestination(view, destination);
    }
}

fn parseLocalRecords(config: *server.Config, value: std.json.Value) !void {
    const records = try arrayValue(value);
    for (records.items) |item| {
        const obj = try object(item);
        const name = try stringValue(try requiredField(obj, "name"));
        const qtype = try parseQType(try stringValue(try requiredField(obj, "type")));
        const record_value = try stringValue(try requiredField(obj, "value"));
        const ttl = if (try optionalUint(obj, "ttl", std.math.maxInt(u32))) |value_u64| @as(u32, @intCast(value_u64)) else 60;
        try config.addLocalRecord(name, qtype, record_value, ttl);
    }
}

fn parseProxySources(config: *server.Config, value: std.json.Value) !void {
    const proxies = try arrayValue(value);
    for (proxies.items) |item| {
        const obj = try object(item);
        const prefix = try parsePrefixText(try stringValue(try requiredField(obj, "prefix")));
        const listener_id = if (try optionalUint(obj, "listener_id", std.math.maxInt(u16))) |id| @as(u16, @intCast(id)) else null;
        const aggregate_id = if (try optionalUint(obj, "aggregate_registry_id", std.math.maxInt(u64))) |id| id else null;
        try config.addProxySource(listener_id, prefix, aggregate_id);
    }
}

fn parsePolicyRules(allocator: std.mem.Allocator, value: std.json.Value) ![]policy.RuleSpec {
    const entries = try arrayValue(value);
    const rules = try allocator.alloc(policy.RuleSpec, entries.items.len);
    errdefer allocator.free(rules);
    for (entries.items, 0..) |item, index| {
        const obj = try object(item);
        const scope_obj = try object(try requiredField(obj, "scope"));
        const kind_text = try stringValue(try requiredField(scope_obj, "kind"));
        const kind: types.ScopeKind = if (std.mem.eql(u8, kind_text, "global"))
            .global
        else if (std.mem.eql(u8, kind_text, "vlan"))
            .vlan
        else if (std.mem.eql(u8, kind_text, "group"))
            .group
        else if (std.mem.eql(u8, kind_text, "device"))
            .device
        else
            return error.InvalidScope;
        const scope_id = if (kind == .global) 0 else try parseU32(try requiredField(scope_obj, "id"));
        const action_text = try stringValue(try requiredField(obj, "action"));
        const action: types.RuleAction = if (std.mem.eql(u8, action_text, "allow")) .allow else if (std.mem.eql(u8, action_text, "deny")) .deny else return error.InvalidConfig;
        const domain = try stringValue(try requiredField(obj, "domain"));
        const subtree = if (field(obj, "subtree")) |flag| try boolValue(flag) else false;
        rules[index] = .{
            .scope = .{ .kind = kind, .id = scope_id },
            .source = switch (kind) {
                .global => .global_manual,
                .vlan => .vlan,
                .group => .group,
                .device => .device,
            },
            .subtree = subtree,
            .domain = domain,
            .action = action,
        };
    }
    return rules;
}

fn parseLimits(config: *server.Config, value: std.json.Value) !void {
    const obj = try object(value);
    if (try optionalUint(obj, "max_query_bytes", wire.max_message_len)) |v| config.limits.max_query_bytes = @intCast(v);
    if (try optionalUint(obj, "max_udp_response_bytes", wire.max_message_len)) |v| config.limits.max_udp_response_bytes = @intCast(v);
    if (try optionalUint(obj, "max_upstream_response_bytes", wire.max_message_len)) |v| config.limits.max_upstream_response_bytes = @intCast(v);
    if (try optionalUint(obj, "upstream_udp_payload_size", std.math.maxInt(u16))) |v| config.limits.upstream_udp_payload_size = @intCast(v);
    if (try optionalUint(obj, "max_identity_bindings", 4096)) |v| config.limits.max_identity_bindings = @intCast(v);
    if (try optionalUint(obj, "max_enrichment_queue", 1024)) |v| config.limits.max_enrichment_queue = @intCast(v);
    if (try optionalUint(obj, "max_pending_per_peer", 4096)) |v| config.limits.max_pending_per_peer = @intCast(v);
    if (try optionalUint(obj, "max_total_lifetime_ms", std.math.maxInt(u64))) |v| config.limits.max_total_lifetime_ms = v;
    if (try optionalUint(obj, "upstream_timeout_ms", std.math.maxInt(u64))) |v| config.limits.upstream_timeout_ms = v;
    if (try optionalUint(obj, "max_sends_per_endpoint", 16)) |v| config.limits.max_sends_per_endpoint = @intCast(v);
    if (try optionalUint(obj, "max_total_sends", 64)) |v| config.limits.max_total_sends = @intCast(v);
    if (try optionalUint(obj, "health_rate_limit_ms", std.math.maxInt(u64))) |v| config.limits.health_rate_limit_ms = v;
    if (try optionalUint(obj, "max_health_events", 1024)) |v| config.limits.max_health_events = @intCast(v);
    if (try optionalUint(obj, "max_connections", 4096)) |v| config.limits.max_connections = @intCast(v);
    if (try optionalUint(obj, "max_connections_per_peer", 4096)) |v| config.limits.max_connections_per_peer = @intCast(v);
    if (try optionalUint(obj, "max_tcp_output_bytes", 16 * 1024 * 1024)) |v| config.limits.max_tcp_output_bytes = @intCast(v);
    if (try optionalUint(obj, "tcp_idle_timeout_ms", std.math.maxInt(u64))) |v| config.limits.tcp_idle_timeout_ms = v;
    if (try optionalUint(obj, "tcp_write_timeout_ms", std.math.maxInt(u64))) |v| config.limits.tcp_write_timeout_ms = v;
    if (try optionalUint(obj, "udp_batch_limit", 256)) |v| config.limits.udp_batch_limit = @intCast(v);
    if (try optionalUint(obj, "enrichment_min_interval_ms", std.math.maxInt(u64))) |v| config.limits.enrichment_min_interval_ms = v;
    if (try optionalUint(obj, "enrichment_backoff_base_ms", std.math.maxInt(u64))) |v| config.limits.enrichment_backoff_base_ms = v;
    if (try optionalUint(obj, "enrichment_backoff_max_ms", std.math.maxInt(u64))) |v| config.limits.enrichment_backoff_max_ms = v;
    if (try optionalUint(obj, "enrichment_timeout_ms", std.math.maxInt(u64))) |v| config.limits.enrichment_timeout_ms = v;
}

fn parseDocument(allocator: std.mem.Allocator, text: []const u8) !LoadedDocument {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, text, .{
        .max_value_len = max_config_bytes,
        .duplicate_field_behavior = .@"error",
    });
    errdefer parsed.deinit();
    const root = try object(parsed.value);
    var config = server.Config.init();

    if (field(root, "listeners")) |value| try parseListeners(&config, value);
    if (field(root, "views")) |value| try parseViews(&config, value);
    if (field(root, "destinations")) |value| try parseDestinations(&config, value);
    if (field(root, "routes")) |value| try parseRoutes(&config, value);
    if (field(root, "revservers")) |value| try parseRevServers(&config, value);
    if (field(root, "allow")) |value| try parseVisibility(&config, value);
    if (field(root, "local_records")) |value| try parseLocalRecords(&config, value);
    if (field(root, "proxy_sources")) |value| try parseProxySources(&config, value);
    if (field(root, "protected_prefixes")) |value| {
        for ((try arrayValue(value)).items) |entry| try config.routes.addProtectedPrefix(try parsePrefixText(try stringValue(entry)));
    }
    if (field(root, "protected_suffixes")) |value| {
        for ((try arrayValue(value)).items) |entry| try config.routes.addProtectedSuffix(try parseDomainText(try stringValue(entry)));
    }
    if (field(root, "local_addresses")) |value| {
        for ((try arrayValue(value)).items) |entry| {
            const address = routes.IpAddress.parse(try stringValue(entry)) catch return error.InvalidIpAddress;
            try config.routes.addLocalInterfaceAddress(address);
        }
    }
    if (field(root, "public_upstream")) |value| {
        const obj = try object(value);
        const address = routes.IpAddress.parse(try stringValue(try requiredField(obj, "address"))) catch return error.InvalidEndpoint;
        const port = try parseU16(try requiredField(obj, "port"), "port");
        const name = if (try optionalString(obj, "name")) |upstream_name| upstream_name else "P";
        try config.routes.setPublicUpstream(name, .{ .address = address, .port = port });
        if (field(obj, "transport")) |transport| config.public_transport = try parsePublicTransport(try stringValue(transport));
        if (field(obj, "path")) |path| try config.setPublicHttpPath(try stringValue(path));
        const tls_name = try stringValue(try requiredField(obj, "tls_server_name"));
        try config.setPublicTlsName(tls_name);
    }
    if (field(root, "limits")) |value| try parseLimits(&config, value);
    if (field(root, "enrichment_enabled")) |value| config.enrichment_enabled = try boolValue(value);

    var policy_rules: []policy.RuleSpec = &.{};
    errdefer if (policy_rules.len > 0) allocator.free(policy_rules);
    if (field(root, "policy_rules")) |value| policy_rules = try parsePolicyRules(allocator, value);
    return .{
        .parsed = parsed,
        .source = @constCast(text),
        .config = config,
        .policy_rules = policy_rules,
        .blocklist_path = if (try optionalString(root, "blocklist_path")) |path| path else null,
    };
}

fn readConfig(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !LoadedDocument {
    if (path.len == 0) return error.InvalidConfig;
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_config_bytes)) catch |err| return err;
    errdefer allocator.free(text);
    return parseDocument(allocator, text);
}

fn formatIp(out: []u8, address: routes.IpAddress) ![]const u8 {
    return switch (address) {
        .v4 => |bytes| std.fmt.bufPrint(out, "{d}.{d}.{d}.{d}", .{ bytes[0], bytes[1], bytes[2], bytes[3] }),
        .v6 => |bytes| blk: {
            var groups: [8]u16 = undefined;
            for (0..8) |index| groups[index] = (@as(u16, bytes[index * 2]) << 8) | bytes[index * 2 + 1];
            break :blk std.fmt.bufPrint(out, "{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}", .{ groups[0], groups[1], groups[2], groups[3], groups[4], groups[5], groups[6], groups[7] });
        },
    };
}

fn formatEndpoint(out: []u8, endpoint: routes.Endpoint) ![]const u8 {
    var ip_buf: [128]u8 = undefined;
    const ip = try formatIp(&ip_buf, endpoint.address);
    return std.fmt.bufPrint(out, "{s}#{d}", .{ ip, endpoint.port });
}

/// Send a minimal sd_notify datagram when the service manager provides
/// NOTIFY_SOCKET. Manual runs without systemd are a no-op.
fn sendNotify(environ_map: *const std.process.Environ.Map, state: []const u8) !void {
    const raw = environ_map.get("NOTIFY_SOCKET") orelse return;
    if (raw.len == 0) return error.InvalidNotifySocket;
    var addr = std.mem.zeroes(linux.sockaddr.un);
    addr.family = linux.AF.UNIX;
    var addr_len: linux.socklen_t = undefined;
    if (raw[0] == '@') {
        const name = raw[1..];
        if (name.len == 0 or name.len > addr.path.len - 1) return error.InvalidNotifySocket;
        @memset(&addr.path, 0);
        @memcpy(addr.path[1..][0..name.len], name);
        addr_len = @intCast(@offsetOf(linux.sockaddr.un, "path") + 1 + name.len);
    } else {
        if (raw.len >= addr.path.len) return error.InvalidNotifySocket;
        @memcpy(addr.path[0..raw.len], raw);
        addr.path[raw.len] = 0;
        addr_len = @intCast(@offsetOf(linux.sockaddr.un, "path") + raw.len + 1);
    }
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.NotifySocketFailed;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    const sent = linux.sendto(fd, state.ptr, state.len, linux.MSG.NOSIGNAL, @ptrCast(&addr), addr_len);
    if (linux.errno(sent) != .SUCCESS) return error.NotifySendFailed;
    if (sent != state.len) return error.NotifyShortWrite;
}

fn writeOut(io: std.Io, text: []const u8) !void {
    try std.Io.File.stdout().writeStreamingAll(io, text);
}

fn writeErr(io: std.Io, text: []const u8) !void {
    try std.Io.File.stderr().writeStreamingAll(io, text);
}

fn usage(io: std.Io) !void {
    try writeOut(io, "dnsd - bounded DNS caching/filtering forwarder\n" ++
        "  dnsd validate-config --config FILE\n" ++
        "  dnsd explain-route --config FILE --source IP --qname NAME [--qtype TYPE] [--listener-id ID] [--lease-epoch N]\n" ++
        "  dnsd serve --config FILE --listen LISTENER_ID [--listen LISTENER_ID ...]\n" ++
        "JSON config sections: listeners, views, destinations, routes, revservers, allow, public_upstream, protected_prefixes, protected_suffixes, local_records, proxy_sources, limits, blocklist_path.\n" ++
        "public_upstream requires address (IP), port and tls_server_name; optional transport: tls/dot (default), doh, doq (unsupported at runtime); optional path: /dns-query (default).\n" ++
        "No listener is created unless serve names configured listener ids explicitly.\n");
}

fn errorText(io: std.Io, comptime fmt: []const u8, args: anytype) !void {
    var buffer: [1024]u8 = undefined;
    const text = std.fmt.bufPrint(&buffer, fmt, args) catch "dnsd: invalid command or configuration\n";
    try writeErr(io, text);
}

fn checkBlocklistInstall(io: std.Io, outcome: blocklist.InstallOutcome) !bool {
    switch (outcome) {
        .installed => return true,
        .rejected => |rejection| {
            try errorText(io, "dnsd: blocklist activation failed: {s}\n", .{@tagName(rejection.reason)});
            return false;
        },
    }
}

fn runValidateConfig(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !u8 {
    var document = readConfig(allocator, io, path) catch |err| {
        try errorText(io, "dnsd: configuration is invalid: {s}\n", .{@errorName(err)});
        return 1;
    };
    defer document.deinit(allocator);
    server.validateConfig(&document.config) catch |err| {
        try errorText(io, "dnsd: configuration is invalid: {s}\n", .{@errorName(err)});
        return 1;
    };
    var policy_engine = policy.PolicyEngine.initWithConfig(allocator, document.config.policy_limits, document.policy_rules) catch |err| {
        try errorText(io, "dnsd: policy configuration is invalid: {s}\n", .{@errorName(err)});
        return 1;
    };
    defer policy_engine.deinit();
    var manager = blocklist.Manager.init(allocator, embedded_baseline) catch |err| {
        try errorText(io, "dnsd: embedded blocklist is invalid: {s}\n", .{@errorName(err)});
        return 1;
    };
    defer manager.deinit();
    if (document.blocklist_path) |block_path| {
        if (!try checkBlocklistInstall(io, manager.installFile(io, block_path))) return 1;
    }
    const table = document.config.routes.compile(0) catch |err| {
        try errorText(io, "dnsd: route compilation failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    const counts = table.counts();
    var buffer: [512]u8 = undefined;
    const text = std.fmt.bufPrint(&buffer, "ok views={d} destinations={d} prefix_routes={d} suffix_routes={d} protected_prefixes={d} protected_suffixes={d}\n", .{ counts.views, counts.destinations, counts.prefix_routes, counts.suffix_routes, counts.protected_prefixes, counts.protected_suffixes }) catch "ok\n";
    try writeOut(io, text);
    if (embedded_baseline) |asset| {
        const status = manager.status();
        const meta = asset.meta;
        var details: [1024]u8 = undefined;
        try writeOut(io, try std.fmt.bufPrint(&details, "embedded_blocklist={s} version={s} license={s} provenance={s} source_sha256={s}\n" ++
            "blocklist active_is_fallback={} degraded={} generation={d} exact={d} subtree={d}\n", .{ meta.name, meta.version, meta.license, meta.provenance, std.fmt.bytesToHex(meta.source_sha256, .lower), status.active_is_fallback, status.degraded, status.generation, status.exact_count, status.subtree_count }));
    }
    return 0;
}

fn runExplainRoute(allocator: std.mem.Allocator, io: std.Io, path: []const u8, source_text: []const u8, qname: []const u8, qtype: routes.QueryType, listener_id: ?u16, lease_epoch: u32) !u8 {
    var document = readConfig(allocator, io, path) catch |err| {
        try errorText(io, "dnsd: configuration is invalid: {s}\n", .{@errorName(err)});
        return 1;
    };
    defer document.deinit(allocator);
    const source = routes.IpAddress.parse(source_text) catch {
        try errorText(io, "dnsd: invalid source address\n", .{});
        return 2;
    };
    const explanation = server.explainRoute(&document.config, .{
        .listener_id = listener_id,
        .source = source,
        .lease_epoch = lease_epoch,
        .qname = qname,
        .qtype = qtype,
    }) catch |err| {
        try errorText(io, "dnsd: route explanation failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    var buffer: [2048]u8 = undefined;
    var endpoint_buf: [256]u8 = undefined;
    var pos: usize = 0;
    const view_text = explanation.view.slice();
    const base = std.fmt.bufPrint(buffer[pos..], "view={s} view_id={d} result={s} reason={s} protected={} allowed={} local_action={s}", .{ if (view_text.len == 0) "unknown" else view_text, explanation.view_id, @tagName(explanation.decision.result), @tagName(explanation.decision.reason), explanation.protected_name, explanation.allowed, explanation.local_action }) catch return error.OutputTooSmall;
    pos += base.len;
    if (explanation.decision.destination) |destination| {
        const endpoint = try formatEndpoint(&endpoint_buf, destination.endpoint);
        const suffix = std.fmt.bufPrint(buffer[pos..], " destination={s} endpoint={s} kind={s}\n", .{ destination.name.slice(), endpoint, @tagName(destination.kind) }) catch return error.OutputTooSmall;
        pos += suffix.len;
    } else {
        const suffix = std.fmt.bufPrint(buffer[pos..], " destination=none\n", .{}) catch return error.OutputTooSmall;
        pos += suffix.len;
    }
    try writeOut(io, buffer[0..pos]);
    return 0;
}

// ---------------------------------------------------------------------------
// Real boottime clock, OS randomness and bounded upstream socket transport.

fn realNowMs() u64 {
    var ts: linux.timespec = std.mem.zeroes(linux.timespec);
    // DNS TTLs have one-second resolution; CLOCK_MONOTONIC_COARSE is served
    // from the vDSO without a syscall and is accurate enough for cache TTL,
    // prefetch-threshold and request-deadline arithmetic.
    _ = linux.clock_gettime(.MONOTONIC_COARSE, &ts);
    const sec: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
    const nsec: u64 = if (ts.nsec < 0) 0 else @intCast(ts.nsec);
    return std.math.add(u64, std.math.mul(u64, sec, 1_000) catch std.math.maxInt(u64), nsec / 1_000_000) catch std.math.maxInt(u64);
}

fn realClockNow(_: ?*anyopaque) u64 {
    return realNowMs();
}

fn realRandomFill(_: ?*anyopaque, out: []u8) void {
    var offset: usize = 0;
    while (offset < out.len) {
        const rc = linux.getrandom(out[offset..].ptr, out.len - offset, 0);
        if (linux.errno(rc) == .SUCCESS) {
            if (rc == 0) break;
            offset += rc;
        } else if (linux.errno(rc) == .INTR) {
            continue;
        } else {
            // Linux getrandom is expected to be available. Keep a bounded,
            // non-blocking fallback only for an unexpected kernel failure;
            // the listener still fails closed on invalid route/TLS config.
            const now = realNowMs();
            out[offset] = @truncate(now >> (@as(u6, @intCast((offset % 8) * 8))));
            offset += 1;
        }
    }
}

const PeerAddress = struct {
    address: routes.IpAddress,
    port: u16,
};

fn setSockaddr(address: routes.IpAddress, port: u16, out: *linux.sockaddr.storage) linux.socklen_t {
    @memset(std.mem.asBytes(out), 0);
    switch (address) {
        .v4 => |bytes| {
            const sin: *linux.sockaddr.in = @ptrCast(out);
            sin.* = .{
                .family = linux.AF.INET,
                .port = std.mem.nativeToBig(u16, port),
                .addr = @bitCast(bytes),
            };
            return @sizeOf(linux.sockaddr.in);
        },
        .v6 => |bytes| {
            const sin6: *linux.sockaddr.in6 = @ptrCast(out);
            sin6.* = .{
                .family = linux.AF.INET6,
                .port = std.mem.nativeToBig(u16, port),
                .flowinfo = 0,
                .addr = bytes,
                .scope_id = 0,
            };
            return @sizeOf(linux.sockaddr.in6);
        },
    }
}

fn decodeSockaddr(addr: *const linux.sockaddr.storage, len: linux.socklen_t) ?PeerAddress {
    if (len < @sizeOf(@TypeOf(addr.family))) return null;
    if (addr.family == linux.AF.INET and len >= @sizeOf(linux.sockaddr.in)) {
        const sin: *const linux.sockaddr.in = @ptrCast(addr);
        const bytes: [4]u8 = @bitCast(sin.addr);
        return .{ .address = .{ .v4 = bytes }, .port = std.mem.bigToNative(u16, sin.port) };
    }
    if (addr.family == linux.AF.INET6 and len >= @sizeOf(linux.sockaddr.in6)) {
        const sin6: *const linux.sockaddr.in6 = @ptrCast(addr);
        return .{ .address = .{ .v6 = sin6.addr }, .port = std.mem.bigToNative(u16, sin6.port) };
    }
    return null;
}

fn socketFamily(address: routes.IpAddress) u32 {
    return switch (address) {
        .v4 => linux.AF.INET,
        .v6 => linux.AF.INET6,
    };
}

fn armAsyncUdpSocket(self: *RuntimeState, index: usize) !void {
    const sock = &self.async_udp_sockets[index];
    if (sock.fd < 0 or sock.recv_slot != null) return;
    const slot = try self.receiver.submit(.{
        .op = .recvfrom,
        .fd = sock.fd,
        .buffer = sock.buffer,
        .tag = async_udp_recv_tag_bit | index,
    });
    sock.recv_slot = slot;
}

fn ensureAsyncUdpFamily(self: *RuntimeState, is_v4: bool) !void {
    const ready = if (is_v4) &self.async_udp_v4_ready else &self.async_udp_v6_ready;
    if (ready.*) return;
    const base: usize = if (is_v4) 0 else async_udp_sockets_per_family;
    const wildcard = if (is_v4) routes.IpAddress{ .v4 = @splat(0) } else routes.IpAddress{ .v6 = @splat(0) };
    for (0..async_udp_sockets_per_family) |offset| {
        const index = base + offset;
        const sock = &self.async_udp_sockets[index];
        if (sock.fd < 0) {
            const fd = try bindOne(wildcard, 0, false, 1);
            sock.fd = fd;
            sock.buffer = self.allocator.alloc(u8, self.config.limits.max_upstream_response_bytes) catch |err| {
                _ = linux.close(fd);
                sock.fd = -1;
                return err;
            };
        }
        try armAsyncUdpSocket(self, index);
    }
    ready.* = true;
}

fn armPendingAsyncUdpSockets(self: *RuntimeState) void {
    for (&self.async_udp_sockets, 0..) |*sock, index| {
        if (sock.fd >= 0 and sock.recv_slot == null) {
            armAsyncUdpSocket(self, index) catch {
                self.upstream_udp_drops +|= 1;
            };
        }
    }
}

fn enqueueAsyncUdp(self: *RuntimeState, req: *const server.ExchangeRequest) server.ExchangeResult {
    if (req.query.len > upstream.max_query_wire_len) return .{ .failure = .malformed_response };
    const is_v4 = switch (req.endpoint.address) {
        .v4 => true,
        .v6 => false,
    };
    ensureAsyncUdpFamily(self, is_v4) catch return .{ .failure = .io_error };
    var slot_index: ?usize = null;
    for (&self.async_udp_attempts, 0..) |*attempt, index| {
        if (!attempt.active and attempt.send_slot == null) {
            slot_index = index;
            break;
        }
    }
    const index = slot_index orelse return .{ .failure = .io_error };
    const base: usize = if (is_v4) 0 else async_udp_sockets_per_family;
    var random_byte: [1]u8 = undefined;
    realRandomFill(null, &random_byte);
    const socket_index = base + (@as(usize, random_byte[0]) % async_udp_sockets_per_family);
    const sock = &self.async_udp_sockets[socket_index];
    if (sock.fd < 0 or sock.recv_slot == null) {
        armAsyncUdpSocket(self, socket_index) catch return .{ .failure = .io_error };
        if (sock.recv_slot == null) return .{ .failure = .io_error };
    }

    var target: linux.sockaddr.storage = undefined;
    const target_len = setSockaddr(req.endpoint.address, req.endpoint.port, &target);
    const now_ms = realNowMs();
    const attempt = &self.async_udp_attempts[index];
    attempt.* = .{
        .active = true,
        .token = req.attempt_id,
        .socket_index = socket_index,
        .upstream_id = req.upstream_id,
        .endpoint = req.endpoint,
        .deadline_ms = now_ms +| req.timeout_ms,
        .response_cap = req.response_buf.len,
        .query_len = req.query.len,
        .send_slot = null,
    };
    const send_slot = self.receiver.submit(.{
        .op = .sendto,
        .fd = sock.fd,
        .buffer = @constCast(req.query),
        .addr = std.mem.asBytes(&target)[0..target_len],
        .tag = async_udp_send_tag_bit | index,
        .deadline_mono_ms = self.receiver.clock.nowMs() +| req.timeout_ms,
    }) catch {
        attempt.* = .{};
        return .{ .failure = .io_error };
    };
    attempt.send_slot = send_slot;
    return .{ .pending = .{ .token = req.attempt_id } };
}

fn handleAsyncUdpSend(self: *RuntimeState, completion: *const home_io.Completion) void {
    const index = completion.tag & ~async_udp_send_tag_bit;
    if (index >= self.async_udp_attempts.len) return;
    const attempt = &self.async_udp_attempts[index];
    const pending_slot = attempt.send_slot orelse return;
    if (!pending_slot.eql(completion.slot)) return;
    attempt.send_slot = null;
    const failure: ?server.TransportFailure = switch (completion.result) {
        .ok => |sent| if (sent == attempt.query_len) null else .io_error,
        .timeout => .timeout,
        .cancelled => .canceled,
        .err => .io_error,
        else => .io_error,
    };
    if (failure) |reason| {
        if (!attempt.active or attempt.token == 0) return;
        const token = attempt.token;
        attempt.active = false;
        attempt.token = 0;
        _ = self.service.deliverUpstreamFailure(token, reason);
    }
}

fn handleAsyncUdpRecv(self: *RuntimeState, completion: *const home_io.Completion, draining: bool) void {
    const socket_index = completion.tag & ~async_udp_recv_tag_bit;
    if (socket_index >= self.async_udp_sockets.len) return;
    const sock = &self.async_udp_sockets[socket_index];
    if (sock.recv_slot) |slot| {
        if (!slot.eql(completion.slot)) return;
        sock.recv_slot = null;
    }
    if (completion.result == .ok) {
        const received = completion.result.ok;
        const peer = decodeSockaddr(@ptrCast(&completion.peer), completion.peer_len);
        if (peer) |peer_address| {
            if (received >= wire.header_len and sock.buffer.len >= wire.header_len) {
                const response_id: u16 = (@as(u16, sock.buffer[0]) << 8) | sock.buffer[1];
                var matched: ?usize = null;
                for (&self.async_udp_attempts, 0..) |*attempt, index| {
                    if (!attempt.active or attempt.socket_index != socket_index) continue;
                    if (attempt.upstream_id != response_id) continue;
                    if (!attempt.endpoint.address.eql(peer_address.address) or attempt.endpoint.port != peer_address.port) continue;
                    matched = index;
                    break;
                }
                if (matched) |index| {
                    const attempt = &self.async_udp_attempts[index];
                    const token = attempt.token;
                    const response_cap = attempt.response_cap;
                    const endpoint = attempt.endpoint;
                    attempt.active = false;
                    attempt.token = 0;
                    if (token == 0) {
                        self.upstream_udp_drops +|= 1;
                    } else if (received > response_cap or received > sock.buffer.len or received < wire.header_len) {
                        _ = self.service.deliverUpstreamFailure(token, .malformed_response);
                    } else {
                        _ = self.service.deliverUpstream(token, .{
                            .peer_address = endpoint.address,
                            .peer_port = endpoint.port,
                            .transport = .udp,
                            .tls_authenticated = false,
                        }, sock.buffer[0..received]);
                    }
                } else {
                    self.upstream_udp_drops +|= 1;
                }
            } else {
                self.upstream_udp_drops +|= 1;
            }
        } else {
            self.upstream_udp_drops +|= 1;
        }
    } else if (completion.result != .cancelled and completion.result != .timeout) {
        self.upstream_udp_drops +|= 1;
    }
    if (!draining) {
        armAsyncUdpSocket(self, socket_index) catch {
            self.upstream_udp_drops +|= 1;
        };
    }
}

fn expireAsyncUdpAttempts(self: *RuntimeState, now_ms: u64) void {
    for (&self.async_udp_attempts) |*attempt| {
        if (attempt.active and now_ms >= attempt.deadline_ms) {
            attempt.active = false;
            attempt.token = 0;
        }
    }
}

fn realUpstreamExchange(ptr: ?*anyopaque, req: *const server.ExchangeRequest) server.ExchangeResult {
    const state: *RuntimeState = @ptrCast(@alignCast(ptr orelse return .{ .failure = .tls_unavailable }));
    if (req.transport == .udp) return enqueueAsyncUdp(state, req);
    if (req.transport == .doq) return .{ .failure = .unsupported_transport };
    const encrypted = req.transport.isEncrypted();
    state.ensureSystemForTransport(encrypted) catch return .{ .failure = if (encrypted) .tls_unavailable else .io_error };
    if (req.tls_server_name.len > server.max_tls_name or
        req.http_path.len > server.max_tls_name or
        req.query.len > upstream.max_query_wire_len)
    {
        return .{ .failure = .malformed_response };
    }
    if (state.upstream_pool == null) {
        state.upstream_pool = UpstreamPool.create(
            state.allocator,
            state.io,
            upstream.system_trust_anchor_id,
            &state.ca_bundle,
            &state.ca_lock,
        ) catch return .{ .failure = .io_error };
    }
    const query = state.allocator.dupe(u8, req.query) catch return .{ .failure = .io_error };
    const job = state.allocator.create(UpstreamJob) catch {
        state.allocator.free(query);
        return .{ .failure = .io_error };
    };
    job.* = .{
        .token = req.attempt_id,
        .endpoint = req.endpoint,
        .transport = req.transport,
        .encrypted = encrypted,
        .tls_name = @splat(0),
        .tls_name_len = @intCast(req.tls_server_name.len),
        .http_path = @splat(0),
        .http_path_len = @intCast(req.http_path.len),
        .query = query,
        .upstream_id = req.upstream_id,
        .source_port = req.source_port,
        .deadline_ms = req.now_ms +| req.timeout_ms,
        .response_cap = req.response_buf.len,
    };
    @memcpy(job.tls_name[0..job.tls_name_len], req.tls_server_name);
    @memcpy(job.http_path[0..job.http_path_len], req.http_path);
    if (!state.upstream_pool.?.enqueue(job)) {
        state.allocator.free(query);
        state.allocator.destroy(job);
        return .{ .failure = .io_error };
    }
    return .{ .pending = .{ .token = req.attempt_id } };
}

// ---------------------------------------------------------------------------
// Explicit listener state and bounded TCP framing.

const Listener = struct {
    used: bool = false,
    id: u16 = 0,
    address: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    port: u16 = 0,
    udp_fd: i32 = -1,
    tcp_fd: i32 = -1,
};

const tcp_read_bytes = 16 * 1024;

const TcpConnection = struct {
    fd: i32 = -1,
    open: bool = false,
    generation: u32 = 0,
    listener_id: u16 = 0,
    source: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    source_port: u16 = 0,
    decoder: wire.TcpFrameDecoder = undefined,
    input: [tcp_read_bytes]u8 = undefined,
    read_slot: ?home_io.Slot = null,
    write_slot: ?home_io.Slot = null,
    out: []u8 = &.{},
    out_len: usize = 0,
    out_head: usize = 0,
    last_activity_ms: u64 = 0,
    close_after_flush: bool = false,

    // Appending a reply must never move bytes borrowed by a pending write.
    fn enqueue(self: *TcpConnection, bytes: []const u8) bool {
        if (bytes.len > self.out.len - self.out_len) return false;
        const tail = (self.out_head + self.out_len) % self.out.len;
        const first = @min(bytes.len, self.out.len - tail);
        @memcpy(self.out[tail..][0..first], bytes[0..first]);
        @memcpy(self.out[0 .. bytes.len - first], bytes[first..]);
        self.out_len += bytes.len;
        return true;
    }

    fn retire(self: *TcpConnection) void {
        _ = linux.close(self.fd);
        self.fd = -1;
        self.decoder.deinit();
    }
};

const upstream_worker_count: usize = 16;
const upstream_job_capacity: usize = 64;
const upstream_completion_capacity: usize = 64;

const async_udp_sockets_per_family: usize = 8;
const async_udp_socket_count: usize = async_udp_sockets_per_family * 2;
const async_udp_attempt_capacity: usize = 128;
const async_udp_recv_tag_bit: usize = @as(usize, 1) << 62;
const async_udp_send_tag_bit: usize = @as(usize, 1) << 63;

const AsyncUdpSocket = struct {
    fd: i32 = -1,
    buffer: []u8 = &.{},
    recv_slot: ?home_io.Slot = null,
};

const AsyncUdpAttempt = struct {
    active: bool = false,
    token: u64 = 0,
    socket_index: usize = 0,
    upstream_id: u16 = 0,
    endpoint: routes.Endpoint = .{},
    deadline_ms: u64 = 0,
    response_cap: usize = 0,
    query_len: usize = 0,
    send_slot: ?home_io.Slot = null,
};

const UpstreamJob = struct {
    token: u64,
    endpoint: routes.Endpoint,
    transport: types.Transport,
    encrypted: bool,
    tls_name: [server.max_tls_name]u8 = @splat(0),
    tls_name_len: u8 = 0,
    http_path: [server.max_tls_name]u8 = @splat(0),
    http_path_len: u8 = 0,
    query: []u8,
    upstream_id: u16,
    source_port: u16,
    deadline_ms: u64,
    response_cap: usize,
};

const UpstreamResponse = struct {
    meta: server.ResponseMeta,
    buffer: []u8,
    offset: usize,
    len: usize,
    tls_name: [server.max_tls_name]u8,
    tls_name_len: u8,
};

const UpstreamCompletion = struct {
    token: u64,
    result: union(enum) {
        response: UpstreamResponse,
        failure: server.TransportFailure,
    },

    fn deinit(self: *UpstreamCompletion, allocator: std.mem.Allocator) void {
        switch (self.result) {
            .response => |response| allocator.free(response.buffer),
            .failure => {},
        }
        self.* = undefined;
    }
};

const UpstreamPool = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    trust_anchor_id: []const u8,
    ca_bundle: *std.crypto.Certificate.Bundle,
    ca_lock: *std.Io.RwLock,
    mutex: std.Io.Mutex = .init,
    jobs_ready: std.Io.Condition = .init,
    completion_space: std.Io.Condition = .init,
    jobs: [upstream_job_capacity]?*UpstreamJob = @splat(null),
    jobs_head: usize = 0,
    jobs_len: usize = 0,
    completions: [upstream_completion_capacity]UpstreamCompletion = undefined,
    completions_head: usize = 0,
    completions_len: usize = 0,
    inflight: usize = 0,
    stopping: bool = false,
    threads: [upstream_worker_count]std.Thread = undefined,
    thread_count: usize = 0,

    fn create(
        allocator: std.mem.Allocator,
        io: std.Io,
        trust_anchor_id: []const u8,
        ca_bundle: *std.crypto.Certificate.Bundle,
        ca_lock: *std.Io.RwLock,
    ) !*UpstreamPool {
        const self = try allocator.create(UpstreamPool);
        self.* = .{
            .allocator = allocator,
            .io = io,
            .trust_anchor_id = trust_anchor_id,
            .ca_bundle = ca_bundle,
            .ca_lock = ca_lock,
        };
        errdefer allocator.destroy(self);
        for (0..upstream_worker_count) |i| {
            self.threads[i] = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, upstreamWorkerMain, .{self}) catch {
                self.mutex.lockUncancelable(self.io);
                self.stopping = true;
                self.jobs_ready.broadcast(self.io);
                self.completion_space.broadcast(self.io);
                self.mutex.unlock(self.io);
                for (self.threads[0..self.thread_count]) |thread| thread.join();
                return error.WorkerSpawnFailed;
            };
            self.thread_count += 1;
        }
        return self;
    }

    fn destroy(self: *UpstreamPool) void {
        self.mutex.lockUncancelable(self.io);
        self.stopping = true;
        self.jobs_ready.broadcast(self.io);
        self.completion_space.broadcast(self.io);
        self.mutex.unlock(self.io);
        for (self.threads[0..self.thread_count]) |thread| thread.join();
        for (0..self.jobs_len) |i| {
            const index = (self.jobs_head + i) % self.jobs.len;
            if (self.jobs[index]) |job| {
                self.allocator.free(job.query);
                self.allocator.destroy(job);
            }
        }
        for (0..self.completions_len) |i| {
            const index = (self.completions_head + i) % self.completions.len;
            var completion = self.completions[index];
            completion.deinit(self.allocator);
        }
        self.jobs_len = 0;
        self.completions_len = 0;
        const allocator = self.allocator;
        allocator.destroy(self);
    }

    fn enqueue(self: *UpstreamPool, job: *UpstreamJob) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping or self.jobs_len == self.jobs.len) return false;
        const index = (self.jobs_head + self.jobs_len) % self.jobs.len;
        self.jobs[index] = job;
        self.jobs_len += 1;
        self.inflight += 1;
        self.jobs_ready.signal(self.io);
        return true;
    }

    fn popJob(self: *UpstreamPool) ?*UpstreamJob {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (!self.stopping and self.jobs_len == 0) self.jobs_ready.waitUncancelable(self.io, &self.mutex);
        if (self.stopping or self.jobs_len == 0) return null;
        const job = self.jobs[self.jobs_head] orelse return null;
        self.jobs[self.jobs_head] = null;
        self.jobs_head = (self.jobs_head + 1) % self.jobs.len;
        self.jobs_len -= 1;
        return job;
    }

    fn pushCompletion(self: *UpstreamPool, completion: UpstreamCompletion) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (!self.stopping and self.completions_len == self.completions.len)
            self.completion_space.waitUncancelable(self.io, &self.mutex);
        if (self.inflight > 0) self.inflight -= 1;
        if (self.stopping) return false;
        const index = (self.completions_head + self.completions_len) % self.completions.len;
        self.completions[index] = completion;
        self.completions_len += 1;
        return true;
    }

    fn popCompletion(self: *UpstreamPool) ?UpstreamCompletion {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.completions_len == 0) return null;
        const completion = self.completions[self.completions_head];
        self.completions_head = (self.completions_head + 1) % self.completions.len;
        self.completions_len -= 1;
        self.completion_space.broadcast(self.io);
        return completion;
    }

    fn hasInflight(self: *UpstreamPool) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.inflight != 0;
    }
};

fn mapUpstreamFailure(err: anyerror) server.TransportFailure {
    return switch (err) {
        error.TlsTrustFailed => .tls_trust_failed,
        error.TlsHostnameMismatch => .tls_hostname_mismatch,
        error.TlsHandshakeFailed => .tls_unavailable,
        error.Timeout => .timeout,
        error.Unreachable => .@"unreachable",
        error.ConnectionReset, error.TransportFailure => .io_error,
        error.MalformedFrame, error.ResponseTooLarge => .malformed_response,
        error.Cancelled => .canceled,
        error.UnsupportedTransport => .unsupported_transport,
        else => .io_error,
    };
}

fn failedCompletion(token: u64, failure: server.TransportFailure) UpstreamCompletion {
    return .{ .token = token, .result = .{ .failure = failure } };
}

fn runUpstreamJob(pool: *UpstreamPool, system: *upstream.SystemTransport, job: *const UpstreamJob) UpstreamCompletion {
    if (job.query.len > upstream.max_query_wire_len) return failedCompletion(job.token, .malformed_response);
    const framed = job.transport.isFramed();
    const prefix: usize = if (framed) wire.tcp_length_prefix_len else 0;
    var framed_query: [upstream.max_query_wire_len + wire.tcp_length_prefix_len]u8 = undefined;
    var payload: []const u8 = job.query;
    if (framed) {
        const len = wire.writeTcpFrame(job.query, &framed_query) catch return failedCompletion(job.token, .malformed_response);
        payload = framed_query[0..len];
    }
    const out_len = std.math.add(usize, job.response_cap, prefix) catch return failedCompletion(job.token, .malformed_response);
    const response_buf = pool.allocator.alloc(u8, out_len) catch return failedCompletion(job.token, .io_error);
    const now_ms = (home_io.Clock{}).nowMs();
    if (job.deadline_ms <= now_ms) {
        pool.allocator.free(response_buf);
        return failedCompletion(job.token, .timeout);
    }
    const address = server.toTypesIp(job.endpoint.address);
    const endpoint_cfg = upstream.EndpointConfig{
        .id = 1,
        .scope = if (job.encrypted) .public_recursive else .lan_router,
        .transport = job.transport,
        .bootstrap = .{ .address = address, .port = job.endpoint.port },
        .tls = if (job.encrypted) .{
            .server_name = job.tls_name[0..job.tls_name_len],
            .trust_anchor_id = upstream.system_trust_anchor_id,
        } else null,
        .http_path = if (job.http_path_len == 0) upstream.default_doh_path else job.http_path[0..job.http_path_len],
        .allow_public_plaintext = false,
    };
    const request = upstream.ExchangeRequest{
        .endpoint = endpoint_cfg,
        .transport = job.transport,
        .payload = payload,
        .txid = job.upstream_id,
        .source_port = job.source_port,
        .started_at_ms = now_ms,
        .deadline_ms = job.deadline_ms,
        .timeout_ms = job.deadline_ms - now_ms,
        .cancel = null,
    };
    var info = upstream.ResponseInfo{};
    const received = system.exchange(&request, response_buf, &info) catch |err| {
        pool.allocator.free(response_buf);
        return failedCompletion(job.token, mapUpstreamFailure(err));
    };
    if (!info.from.eql(address) or info.port != job.endpoint.port) {
        pool.allocator.free(response_buf);
        return failedCompletion(job.token, .wrong_peer);
    }
    if (info.truncated_by_buffer or received < prefix + wire.header_len or received > response_buf.len) {
        pool.allocator.free(response_buf);
        return failedCompletion(job.token, .malformed_response);
    }
    const offset: usize = prefix;
    const msg_len: usize = received - prefix;
    if (framed) {
        if (received < wire.tcp_length_prefix_len) {
            pool.allocator.free(response_buf);
            return failedCompletion(job.token, .malformed_response);
        }
        const declared = wire.tcpLengthFromPrefix(response_buf[0..wire.tcp_length_prefix_len].*);
        if (declared != msg_len or msg_len > job.response_cap) {
            pool.allocator.free(response_buf);
            return failedCompletion(job.token, .malformed_response);
        }
    } else if (msg_len > job.response_cap) {
        pool.allocator.free(response_buf);
        return failedCompletion(job.token, .malformed_response);
    }
    var tls_name: [server.max_tls_name]u8 = @splat(0);
    @memcpy(tls_name[0..job.tls_name_len], job.tls_name[0..job.tls_name_len]);
    return .{
        .token = job.token,
        .result = .{ .response = .{
            .meta = .{
                .peer_address = job.endpoint.address,
                .peer_port = job.endpoint.port,
                .transport = job.transport,
                .tls_authenticated = job.encrypted,
            },
            .buffer = response_buf,
            .offset = offset,
            .len = msg_len,
            .tls_name = tls_name,
            .tls_name_len = job.tls_name_len,
        } },
    };
}

fn upstreamWorkerMain(pool: *UpstreamPool) void {
    var system = upstream.SystemTransport.init(
        pool.io,
        pool.allocator,
        pool.trust_anchor_id,
        pool.ca_bundle,
        pool.ca_lock,
    );
    defer system.deinit();
    while (true) {
        const job = pool.popJob() orelse break;
        var completion = runUpstreamJob(pool, &system, job);
        pool.allocator.free(job.query);
        pool.allocator.destroy(job);
        if (!pool.pushCompletion(completion)) completion.deinit(pool.allocator);
    }
}

const RuntimeState = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    ca_bundle: std.crypto.Certificate.Bundle = .empty,
    ca_lock: std.Io.RwLock = .init,
    upstream_pool: ?*UpstreamPool = null,
    async_udp_sockets: [async_udp_socket_count]AsyncUdpSocket = undefined,
    async_udp_attempts: [async_udp_attempt_capacity]AsyncUdpAttempt = undefined,
    async_udp_v4_ready: bool = false,
    async_udp_v6_ready: bool = false,
    upstream_udp_drops: u64 = 0,
    ca_loaded: bool = false,
    config: server.Config,
    service: server.Service = undefined,
    service_ready: bool = false,
    listeners: [max_listener_specs]Listener = @splat(Listener{}),
    listener_count: usize = 0,
    connections: []TcpConnection = &.{},
    receiver: home_io.IoService,
    udp_buffer: []u8 = &.{},
    udp_replies: usize = 0,
    output_drops: u64 = 0,

    fn create(allocator: std.mem.Allocator, io: std.Io, config: server.Config, policy_rules: []const policy.RuleSpec, selected_ids: []const u16) !*RuntimeState {
        const self = try allocator.create(RuntimeState);
        // Reserve independent windows for receives and replies so output
        // backpressure cannot prevent listener rearming or TCP progress.
        const datagrams = selected_ids.len * config.limits.udp_batch_limit;
        const capacity: u32 = @intCast(2 * datagrams + selected_ids.len + 2 * config.limits.max_connections + async_udp_socket_count + async_udp_attempt_capacity);
        const max_buffer_bytes = @max(
            @max(config.limits.max_query_bytes, config.limits.max_udp_response_bytes),
            @max(config.limits.max_tcp_output_bytes, @max(tcp_read_bytes, config.limits.max_upstream_response_bytes)),
        );
        {
            errdefer allocator.destroy(self);
            self.* = .{
                .allocator = allocator,
                .io = io,
                .config = config,
                .receiver = try home_io.IoService.init(allocator, .{
                    .max_inflight = capacity + 1,
                    .reserved_control = 1,
                    .max_completions = capacity,
                    .max_buffer_bytes = max_buffer_bytes,
                }),
            };
            for (&self.async_udp_sockets) |*sock| sock.* = .{};
            for (&self.async_udp_attempts) |*attempt| attempt.* = .{};
        }
        errdefer self.deinit();

        if (config.routes.public_upstream_set) try self.ensureUpstreamSystem();

        self.udp_buffer = try allocator.alloc(u8, datagrams * config.limits.max_query_bytes);
        self.connections = try allocator.alloc(TcpConnection, config.limits.max_connections);
        // Initialize every slot before any per-connection allocation can fail:
        // errdefer deinit walks the whole slice.
        for (self.connections) |*connection| connection.* = .{};
        for (self.connections) |*connection| {
            connection.out = try allocator.alloc(u8, config.limits.max_tcp_output_bytes);
        }

        const options = server.ServiceOptions{
            .clock = .{ .now_fn = realClockNow },
            .transport = .{ .ptr = self, .exchange_fn = realUpstreamExchange },
            .sink = .{ .ptr = self, .deliver_fn = realClientDeliver },
            .random = .{ .fill_fn = realRandomFill },
            .embedded_baseline = embedded_baseline,
        };
        self.service = try server.Service.init(allocator, config, policy_rules, options);
        self.service_ready = true;

        for (selected_ids) |selected_id| {
            var found = false;
            for (&self.listeners) |*listener| {
                if (listener.used and listener.id == selected_id) return error.DuplicateListener;
            }
            for (config.routes.listeners) |slot| {
                if (!slot.used or slot.id != selected_id) continue;
                if (slot.address.isUnspecified()) return error.UnspecifiedListener;
                self.listeners[self.listener_count] = .{
                    .used = true,
                    .id = slot.id,
                    .address = slot.address,
                    .port = slot.port,
                };
                self.listener_count += 1;
                found = true;
                break;
            }
            if (!found) return error.UnknownListener;
        }
        return self;
    }

    fn deinit(self: *RuntimeState) void {
        // Stop and join blocking-upstream workers before tearing down the
        // shared CA bundle or runtime allocator.
        if (self.upstream_pool) |pool| {
            pool.destroy();
            self.upstream_pool = null;
        }
        // Drain original operations, not just cancellation acknowledgements,
        // before closing descriptors or releasing any borrowed buffers.
        self.receiver.deinit();
        for (&self.async_udp_sockets) |*sock| {
            if (sock.fd >= 0) _ = linux.close(sock.fd);
            if (sock.buffer.len > 0) self.allocator.free(sock.buffer);
            sock.* = .{};
        }
        for (&self.listeners) |*listener| {
            if (listener.udp_fd >= 0) _ = linux.close(listener.udp_fd);
            if (listener.tcp_fd >= 0) _ = linux.close(listener.tcp_fd);
            listener.udp_fd = -1;
            listener.tcp_fd = -1;
        }
        for (self.connections) |*connection| {
            if (connection.fd >= 0) connection.retire();
            if (connection.out.len > 0) self.allocator.free(connection.out);
            connection.out = &.{};
        }
        if (self.connections.len > 0) self.allocator.free(self.connections);
        if (self.udp_buffer.len > 0) self.allocator.free(self.udp_buffer);
        self.connections = &.{};
        self.udp_buffer = &.{};
        if (self.service_ready) self.service.deinit();
        self.service_ready = false;
        self.ca_loaded = false;
        self.ca_bundle.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn ensureUpstreamSystem(self: *RuntimeState) !void {
        try self.ensureSystemForTransport(true);
    }

    fn ensureSystemForTransport(self: *RuntimeState, requires_tls: bool) !void {
        if (requires_tls and !self.ca_loaded) {
            try self.ca_bundle.rescan(self.allocator, self.io, std.Io.Timestamp.now(self.io, .real));
            self.ca_loaded = true;
        }
        if (requires_tls and self.ca_bundle.map.count() == 0) return error.EmptyCaBundle;
    }

    fn bindListeners(self: *RuntimeState) !void {
        const batch = self.config.limits.udp_batch_limit;
        for (self.listeners[0..self.listener_count], 0..) |*listener, index| {
            listener.udp_fd = try bindOne(listener.address, listener.port, false, self.config.limits.max_connections);
            listener.tcp_fd = try bindOne(listener.address, listener.port, true, self.config.limits.max_connections);
            try self.armListener(.accept, index);
            for (0..batch) |i| try self.armListener(.recvfrom, index * batch + i);
        }
    }

    fn udpSlice(self: *RuntimeState, tag: usize) []u8 {
        const len = self.config.limits.max_query_bytes;
        return self.udp_buffer[tag * len ..][0..len];
    }

    fn armListener(self: *RuntimeState, op: home_io.OpKind, tag: usize) !void {
        _ = try self.receiver.submit(switch (op) {
            .accept => .{ .op = .accept, .fd = self.listeners[tag].tcp_fd, .tag = tag },
            .recvfrom => .{
                .op = .recvfrom,
                .fd = self.listeners[tag / self.config.limits.udp_batch_limit].udp_fd,
                .buffer = self.udpSlice(tag),
                .tag = tag,
            },
            else => unreachable,
        });
    }

    fn findListener(self: *RuntimeState, id: ?u16) ?*Listener {
        const wanted = id orelse return null;
        for (self.listeners[0..self.listener_count]) |*listener| {
            if (listener.used and listener.id == wanted) return listener;
        }
        return null;
    }

    fn queueUdpReply(self: *RuntimeState, reply: *const server.ClientReply) bool {
        if (self.udp_replies >= self.listener_count * self.config.limits.udp_batch_limit) return false;
        const listener = self.findListener(reply.listener_id) orelse return false;
        if (listener.udp_fd < 0 or reply.source_port == 0) return false;
        var target: linux.sockaddr.storage = undefined;
        const len = setSockaddr(reply.source, reply.source_port, &target);
        // The service releases reply.bytes as soon as the sink returns.
        // IoService copies both this payload and the stack address on submit.
        _ = self.receiver.submit(.{
            .op = .sendto,
            .fd = listener.udp_fd,
            .buffer = @constCast(reply.bytes),
            .addr = std.mem.asBytes(&target)[0..len],
            .tag = reply.bytes.len,
            .deadline_mono_ms = self.receiver.clock.nowMs() +| self.config.limits.max_total_lifetime_ms,
        }) catch return false;
        self.udp_replies += 1;
        return true;
    }

    fn findConnection(self: *RuntimeState, token: u64) ?*TcpConnection {
        const index: usize = @intCast(token >> 32);
        if (index >= self.connections.len) return null;
        const generation: u32 = @truncate(token);
        const connection = &self.connections[index];
        if (!connection.open or connection.generation != generation) return null;
        return connection;
    }

    fn closeConnection(self: *RuntimeState, index: usize) void {
        // A closing connection is no longer a reply target, but its fd and
        // storage remain occupied until both original operations retire.
        const connection = &self.connections[index];
        if (!connection.open) return;
        connection.open = false;
        for ([_]?home_io.Slot{ connection.read_slot, connection.write_slot }) |pending| {
            const slot = pending orelse continue;
            self.receiver.cancel(slot) catch |err| switch (err) {
                error.NotFound => {}, // The final completion is already queued.
                error.ShuttingDown => unreachable,
            };
        }
    }
};

fn bindOne(address: routes.IpAddress, port: u16, stream: bool, backlog: usize) !i32 {
    const kind: u32 = if (stream) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const rc = linux.socket(socketFamily(address), kind | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.BindFailed;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    var one: i32 = 1;
    const one_bytes = std.mem.asBytes(&one);
    if (linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, one_bytes, one_bytes.len)) != .SUCCESS) return error.BindFailed;
    switch (address) {
        .v6 => {
            if (linux.errno(linux.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.V6ONLY, one_bytes, one_bytes.len)) != .SUCCESS) return error.BindFailed;
        },
        else => {},
    }
    var local: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const local_len = setSockaddr(address, port, &local);
    if (linux.errno(linux.bind(fd, @ptrCast(&local), local_len)) != .SUCCESS) return error.BindFailed;
    if (stream and linux.errno(linux.listen(fd, @intCast(@min(backlog, 128)))) != .SUCCESS) return error.ListenFailed;
    return fd;
}

fn realClientDeliver(ptr: ?*anyopaque, reply: *const server.ClientReply) void {
    const self: *RuntimeState = @ptrCast(@alignCast(ptr.?));
    switch (reply.transport) {
        .udp => if (!self.queueUdpReply(reply)) {
            self.output_drops +|= 1;
        },
        .tcp => {
            const index: usize = @intCast(reply.client_tag >> 32);
            const connection = self.findConnection(reply.client_tag) orelse return;
            if (!connection.enqueue(reply.bytes)) {
                self.output_drops +|= 1;
                self.closeConnection(index);
            }
        },
    }
}

fn appendConnectionToken(index: usize, generation: u32) u64 {
    return (@as(u64, index) << 32) | @as(u64, generation);
}

fn acceptTcp(self: *RuntimeState, listener_index: usize, fd: i32) !void {
    if (linux.errno(linux.fcntl(fd, linux.F.SETFL, linux.SOCK.NONBLOCK)) != .SUCCESS) return error.NonblockingFailed;
    var peer: linux.sockaddr.storage = undefined;
    var peer_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    if (linux.errno(linux.getpeername(fd, @ptrCast(&peer), &peer_len)) != .SUCCESS) return error.InvalidPeer;
    const address = decodeSockaddr(&peer, peer_len) orelse return error.InvalidPeer;
    var same_peer: usize = 0;
    var free: ?*TcpConnection = null;
    for (self.connections) |*connection| {
        if (connection.open and connection.source.eql(address.address)) same_peer += 1;
        if (connection.fd < 0 and free == null) free = connection;
    }
    if (same_peer >= self.config.limits.max_connections_per_peer) return error.TooManyConnections;
    const connection = free orelse return error.TooManyConnections;
    connection.decoder = try wire.TcpFrameDecoder.init(self.allocator, .{
        .max_frame_len = self.config.limits.max_query_bytes,
        .stall_timeout_ms = self.config.limits.tcp_idle_timeout_ms,
    });
    connection.generation +%= 1;
    if (connection.generation == 0) connection.generation = 1;
    connection.fd = fd;
    connection.open = true;
    connection.listener_id = self.listeners[listener_index].id;
    connection.source = address.address;
    connection.source_port = address.port;
    connection.out_len = 0;
    connection.out_head = 0;
    connection.last_activity_ms = realNowMs();
    connection.close_after_flush = false;
}

fn handleUdp(self: *RuntimeState, completion: *const home_io.Completion) void {
    const received = completion.result.ok;
    const buffer = self.udpSlice(completion.tag);
    if (received == 0 or received > buffer.len) return;
    const peer = decodeSockaddr(@ptrCast(&completion.peer), completion.peer_len) orelse return;
    const listener = &self.listeners[completion.tag / self.config.limits.udp_batch_limit];
    _ = self.service.submit(.{
        .listener_id = listener.id,
        .source = peer.address,
        .source_port = peer.port,
        .transport = .udp,
        .wire = buffer[0..received],
    });
}

fn handleTcpRead(self: *RuntimeState, index: usize, received: usize) void {
    const connection = &self.connections[index];
    const now_ms = realNowMs();
    if (received == 0) {
        connection.close_after_flush = true;
        connection.decoder.finish() catch self.closeConnection(index);
        return;
    }
    connection.last_activity_ms = now_ms;
    var offset: usize = 0;
    var frames: usize = 0;
    while (offset < received) {
        if (frames >= 32) {
            self.closeConnection(index);
            return;
        }
        const feed = connection.decoder.feed(connection.input[offset..received], now_ms) catch {
            self.closeConnection(index);
            return;
        };
        const consumed = connection.decoder.consumed;
        if (consumed == 0) {
            self.closeConnection(index);
            return;
        }
        offset += consumed;
        switch (feed) {
            .need_more => break,
            .frame => |frame| {
                _ = self.service.submit(.{
                    .listener_id = connection.listener_id,
                    .source = connection.source,
                    .source_port = connection.source_port,
                    .transport = .tcp,
                    .wire = frame,
                    .client_tag = appendConnectionToken(index, connection.generation),
                });
                if (!connection.open) return;
                connection.decoder.release();
                frames += 1;
            },
        }
    }
}

fn completeTcp(self: *RuntimeState, completion: *const home_io.Completion, draining: bool) void {
    const index = completion.tag;
    const connection = &self.connections[index];
    const reading = completion.op == .read;
    const pending = if (reading) &connection.read_slot else &connection.write_slot;
    std.debug.assert(pending.*.?.eql(completion.slot));
    pending.* = null;
    if (!connection.open or (draining and reading)) return;
    switch (completion.result) {
        .ok => |count| {
            if (reading) return handleTcpRead(self, index, count);
            if (count == 0) return self.closeConnection(index);
            connection.out_len -= count;
            connection.out_head = if (connection.out_len == 0) 0 else (connection.out_head + count) % connection.out.len;
        },
        .err => |err| if (err != .would_block) self.closeConnection(index),
        else => self.closeConnection(index),
    }
}

fn driveTcp(self: *RuntimeState, now_ms: u64, draining: bool) !bool {
    var writing = false;
    for (self.connections, 0..) |*connection, index| {
        if (connection.fd < 0) continue;
        const idle = now_ms -| connection.last_activity_ms >= self.config.limits.tcp_idle_timeout_ms;
        if (!draining and (idle or (connection.close_after_flush and connection.out_len == 0))) {
            self.closeConnection(index);
        }
        if (!connection.open) {
            if (connection.read_slot == null and connection.write_slot == null) connection.retire();
            continue;
        }
        if (!draining and !connection.close_after_flush and connection.read_slot == null) {
            connection.read_slot = try self.receiver.submit(.{
                .op = .read,
                .fd = connection.fd,
                .buffer = &connection.input,
                .borrow_buffer = true,
                .tag = index,
            });
        }
        if (connection.out_len == 0) continue;
        writing = true;
        if (connection.write_slot == null) {
            const start = connection.out_head;
            const end = @min(start + connection.out_len, connection.out.len);
            connection.write_slot = try self.receiver.submit(.{
                .op = .write,
                .fd = connection.fd,
                .buffer = connection.out[start..end],
                .borrow_buffer = true,
                .tag = index,
            });
        }
    }
    return writing;
}

fn pollReceiver(self: *RuntimeState, timeout_ms: i32, draining: bool) !void {
    var completions: [64]home_io.Completion = undefined;
    const count = try self.receiver.poll(&completions, timeout_ms);
    for (completions[0..count]) |*completion| {
        switch (completion.op) {
            .recvfrom => {
                if ((completion.tag & async_udp_recv_tag_bit) != 0) {
                    handleAsyncUdpRecv(self, completion, draining);
                } else if (!draining and completion.result == .ok) {
                    handleUdp(self, completion);
                }
            },
            .sendto => {
                if ((completion.tag & async_udp_send_tag_bit) != 0) {
                    handleAsyncUdpSend(self, completion);
                } else {
                    self.udp_replies -= 1;
                    if (completion.result != .ok or completion.result.ok != completion.tag) self.output_drops +|= 1;
                }
            },
            .accept => if (completion.result == .fd) {
                const fd = completion.result.fd;
                if (draining) {
                    _ = linux.close(fd);
                } else {
                    acceptTcp(self, completion.tag, fd) catch {
                        _ = linux.close(fd);
                    };
                }
            },
            .read, .write => completeTcp(self, completion, draining),
            .connect => unreachable,
        }
    }
    // Take ownership of all accepted fds before any fallible resubmission.
    if (draining) return;
    for (completions[0..count]) |*completion| {
        if (completion.op != .accept and completion.op != .recvfrom) continue;
        if (completion.op == .recvfrom and (completion.tag & async_udp_recv_tag_bit) != 0) continue;
        if (completion.result == .err) switch (completion.result.err) {
            .permission, .invalid_argument, .not_supported => return error.ListenerFailed,
            else => {},
        };
        try self.armListener(completion.op, completion.tag);
    }
}

fn drainUpstreamCompletions(self: *RuntimeState) void {
    const pool = self.upstream_pool orelse return;
    while (pool.popCompletion()) |completion_value| {
        var completion = completion_value;
        defer completion.deinit(self.allocator);
        switch (completion.result) {
            .response => |response| {
                var meta = response.meta;
                meta.tls_server_name = response.tls_name[0..response.tls_name_len];
                _ = self.service.deliverUpstream(
                    completion.token,
                    meta,
                    response.buffer[response.offset..response.offset + response.len],
                );
            },
            .failure => |failure| {
                _ = self.service.deliverUpstreamFailure(completion.token, failure);
            },
        }
    }
}

fn serveRuntime(self: *RuntimeState) !void {
    errdefer self.service.shutdown();
    while (!shutdown_requested.load(.acquire)) {
        armPendingAsyncUdpSockets(self);
        const timeout_ms: i32 = if (self.upstream_pool) |pool|
            (if (pool.hasInflight()) 2 else 100)
        else
            100;
        try pollReceiver(self, timeout_ms, false);
        drainUpstreamCompletions(self);
        self.service.tick();
        const now_ms = realNowMs();
        expireAsyncUdpAttempts(self, now_ms);
        _ = try driveTcp(self, now_ms, false);
        if (self.service.publishStatsIfDue(self.allocator, now_ms) catch null) |snapshot_value| {
            var snapshot = snapshot_value;
            snapshot.deinit(self.allocator);
        }
    }
    self.service.shutdown();
    // Give queued replies a bounded opportunity to finish, without accepting
    // new requests. Receiver teardown cancels and drains any remaining I/O.
    const deadline = realNowMs() +| 100;
    while (try driveTcp(self, realNowMs(), true) or self.udp_replies != 0) {
        const remaining = deadline -| realNowMs();
        if (remaining == 0) break;
        try pollReceiver(self, @intCast(remaining), true);
    }
}

fn runServe(allocator: std.mem.Allocator, io: std.Io, environ_map: *const std.process.Environ.Map, path: []const u8, selected_ids: []const u16) !u8 {
    if (selected_ids.len == 0) {
        try errorText(io, "dnsd: serve requires at least one explicit --listen LISTENER_ID\n", .{});
        return 2;
    }
    var document = readConfig(allocator, io, path) catch |err| {
        try errorText(io, "dnsd: configuration is invalid: {s}\n", .{@errorName(err)});
        return 1;
    };
    defer document.deinit(allocator);
    server.validateConfig(&document.config) catch |err| {
        try errorText(io, "dnsd: refusing to start with invalid configuration: {s}\n", .{@errorName(err)});
        return 1;
    };

    const state = RuntimeState.create(allocator, io, document.config, document.policy_rules, selected_ids) catch |err| {
        try errorText(io, "dnsd: listener startup failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    defer state.deinit();
    if (document.blocklist_path) |block_path| {
        if (!try checkBlocklistInstall(io, state.service.installBlocklistFile(io, block_path))) return 1;
    }
    state.bindListeners() catch |err| {
        try errorText(io, "dnsd: listener startup failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    installServeSignals();
    sendNotify(environ_map, "READY=1") catch |err| {
        try errorText(io, "dnsd: systemd readiness notification failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    serveRuntime(state) catch |err| {
        try errorText(io, "dnsd: listener stopped: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn findConfigPath(args: []const []const u8) ![]const u8 {
    var path: ?[]const u8 = null;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        if (std.mem.eql(u8, args[index], "--config")) {
            if (index + 1 >= args.len) return error.MissingConfig;
            path = args[index + 1];
            index += 1;
        }
    }
    if (path) |value| return value;
    if (args.len == 1 and args[0].len > 0 and args[0][0] != '-') return args[0];
    return error.MissingConfig;
}

fn runValidateArgs(allocator: std.mem.Allocator, io: std.Io, args: []const []const u8) !u8 {
    const path = findConfigPath(args) catch {
        try errorText(io, "dnsd: --config FILE is required\n", .{});
        return 2;
    };
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        if (std.mem.eql(u8, args[index], "--config")) {
            index += 1;
            continue;
        }
        if (args.len == 1 and index == 0 and args[index][0] != '-') continue;
        try errorText(io, "dnsd: unexpected argument '{s}'\n", .{args[index]});
        return 2;
    }
    return runValidateConfig(allocator, io, path);
}

fn runExplainArgs(allocator: std.mem.Allocator, io: std.Io, args: []const []const u8) !u8 {
    const path = findConfigPath(args) catch {
        try errorText(io, "dnsd: --config FILE is required\n", .{});
        return 2;
    };
    var source: ?[]const u8 = null;
    var qname: ?[]const u8 = null;
    var qtype: routes.QueryType = .a;
    var listener_id: ?u16 = null;
    var lease_epoch: u32 = 0;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const arg = args[index];
        if (std.mem.eql(u8, arg, "--config")) {
            index += 1;
            continue;
        }
        if (std.mem.eql(u8, arg, "--source") or std.mem.eql(u8, arg, "--qname") or std.mem.eql(u8, arg, "--qtype") or std.mem.eql(u8, arg, "--listener-id") or std.mem.eql(u8, arg, "--lease-epoch")) {
            if (index + 1 >= args.len) {
                try errorText(io, "dnsd: missing value for {s}\n", .{arg});
                return 2;
            }
            const value = args[index + 1];
            if (std.mem.eql(u8, arg, "--source")) {
                source = value;
            } else if (std.mem.eql(u8, arg, "--qname")) {
                qname = value;
            } else if (std.mem.eql(u8, arg, "--qtype")) {
                qtype = parseRouteQType(value) catch {
                    try errorText(io, "dnsd: unsupported query type '{s}'\n", .{value});
                    return 2;
                };
            } else if (std.mem.eql(u8, arg, "--listener-id")) {
                listener_id = parseListenerId(value) catch {
                    try errorText(io, "dnsd: invalid listener id '{s}'\n", .{value});
                    return 2;
                };
            } else {
                lease_epoch = std.fmt.parseInt(u32, value, 10) catch {
                    try errorText(io, "dnsd: invalid lease epoch '{s}'\n", .{value});
                    return 2;
                };
            }
            index += 1;
            continue;
        }
        if (args.len == 1 and index == 0 and arg[0] != '-') continue;
        try errorText(io, "dnsd: unexpected argument '{s}'\n", .{arg});
        return 2;
    }
    return runExplainRoute(allocator, io, path, source orelse {
        try errorText(io, "dnsd: --source IP is required\n", .{});
        return 2;
    }, qname orelse {
        try errorText(io, "dnsd: --qname NAME is required\n", .{});
        return 2;
    }, qtype, listener_id, lease_epoch);
}

fn runServeArgs(allocator: std.mem.Allocator, io: std.Io, environ_map: *const std.process.Environ.Map, args: []const []const u8) !u8 {
    const path = findConfigPath(args) catch {
        try errorText(io, "dnsd: --config FILE is required\n", .{});
        return 2;
    };
    var selected: [max_listener_specs]u16 = undefined;
    var selected_count: usize = 0;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        if (std.mem.eql(u8, args[index], "--config")) {
            index += 1;
            continue;
        }
        if (std.mem.eql(u8, args[index], "--listen")) {
            if (index + 1 >= args.len) {
                try errorText(io, "dnsd: --listen requires a listener id\n", .{});
                return 2;
            }
            if (selected_count >= selected.len) {
                try errorText(io, "dnsd: too many listeners\n", .{});
                return 2;
            }
            selected[selected_count] = parseListenerId(args[index + 1]) catch {
                try errorText(io, "dnsd: invalid listener id '{s}'\n", .{args[index + 1]});
                return 2;
            };
            selected_count += 1;
            index += 1;
            continue;
        }
        try errorText(io, "dnsd: unexpected argument '{s}'\n", .{args[index]});
        return 2;
    }
    return runServe(allocator, io, environ_map, path, selected[0..selected_count]);
}

fn run(init: std.process.Init) !u8 {
    var arena = std.heap.ArenaAllocator.init(init.gpa);
    defer arena.deinit();
    const allocator = arena.allocator();
    var args_list: std.ArrayList([]const u8) = .empty;
    defer args_list.deinit(allocator);
    var iterator = init.minimal.args.iterate();
    defer iterator.deinit();
    _ = iterator.next();
    while (iterator.next()) |arg| try args_list.append(allocator, arg);
    if (args_list.items.len == 0) {
        try usage(init.io);
        return 2;
    }
    const command = args_list.items[0];
    if (std.mem.eql(u8, command, "--help") or std.mem.eql(u8, command, "-h") or std.mem.eql(u8, command, "help")) {
        try usage(init.io);
        return 0;
    }
    const args = args_list.items[1..];
    if (std.mem.eql(u8, command, "validate-config")) return runValidateArgs(allocator, init.io, args);
    if (std.mem.eql(u8, command, "explain-route")) return runExplainArgs(allocator, init.io, args);
    if (std.mem.eql(u8, command, "serve")) {
        // init.gpa is SafeAllocator in Debug/ReleaseSafe; its page-backed
        // buckets cause mmap/munmap syscalls on every query's short-lived
        // allocations. Use the thread-safe production allocator for the
        // long-lived serving runtime; tests still inject their own allocator.
        return runServeArgs(std.heap.smp_allocator, init.io, init.environ_map, args);
    }
    try errorText(init.io, "dnsd: unknown command '{s}'\n", .{command});
    try usage(init.io);
    return 2;
}

pub fn main(init: std.process.Init) !void {
    const code = run(init) catch |err| blk: {
        try errorText(init.io, "dnsd: fatal error: {s}\n", .{@errorName(err)});
        break :blk @as(u8, 1);
    };
    if (code != 0) std.process.exit(code);
}

var shutdown_requested = std.atomic.Value(bool).init(false);

fn handleSignal(_: std.posix.SIG) callconv(.c) void {
    shutdown_requested.store(true, .release);
}

// Install signal handlers only in the explicitly requested serve path. The
// read-only commands never change process signal state or open sockets.
pub fn installServeSignals() void {
    shutdown_requested.store(false, .release);
    const action = std.posix.Sigaction{
        .handler = .{ .handler = handleSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.TERM, &action, null);
    std.posix.sigaction(.INT, &action, null);
    // Raw socket writes can surface EPIPE asynchronously (IoService uses
    // write semantics); never let a reset upstream terminate dnsd.
    const ignore = std.posix.Sigaction{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.PIPE, &ignore, null);
}

const testing = std.testing;
const loopback = routes.IpAddress{ .v4 = .{ 127, 0, 0, 1 } };

fn testReceiver(mock_io: bool) !*RuntimeState {
    var config = server.Config.init();
    config.limits = .{
        .udp_batch_limit = 1,
        .max_udp_response_bytes = 32 * 1024,
        .max_connections = 2,
        .max_connections_per_peer = 1,
        .max_tcp_output_bytes = 8,
    };
    try config.routes.addListener(1, loopback, 53);
    const state = try RuntimeState.create(testing.allocator, testing.io, config, &.{}, &.{1});
    errdefer state.deinit();
    if (mock_io) {
        const receiver = try home_io.IoService.initTest(testing.allocator, .{ .config = state.receiver.config });
        state.receiver.deinit();
        state.receiver = receiver;
    }
    state.listeners[0].port = 0; // Kernel-assigned, no shared test ports.
    try state.bindListeners();
    return state;
}

fn testReply(port: u16, bytes: []const u8) server.ClientReply {
    return .{
        .client_tag = 0,
        .listener_id = 1,
        .source = loopback,
        .source_port = port,
        .transport = .udp,
        .client_id = 1,
        .bytes = bytes,
        .truncated = false,
        .outcome = .failed,
        .explanation = .{},
    };
}

fn testLocalAddress(fd: i32) !linux.sockaddr.in {
    var local: linux.sockaddr.in = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockname(fd, @ptrCast(&local), &len)));
    return local;
}

test "UDP replies copy ephemeral bytes, drop excess and count failed sends while draining" {
    const state = try testReceiver(false);
    defer state.deinit();
    const client = try bindOne(loopback, 0, false, 1);
    defer _ = linux.close(client);
    const addr = try testLocalAddress(client);
    var payload = "answer".*;
    var reply = testReply(std.mem.bigToNative(u16, addr.port), &payload);
    realClientDeliver(state, &reply);
    @memset(&payload, 0);
    realClientDeliver(state, &reply);
    try testing.expectEqual(1, state.udp_replies);
    try testing.expectEqual(1, state.output_drops);
    try pollReceiver(state, 500, true);
    try testing.expectEqual(0, state.udp_replies);
    var received: [16]u8 = undefined;
    const n = linux.recvfrom(client, &received, received.len, linux.MSG.DONTWAIT, null, null);
    try testing.expectEqual(payload.len, n);
    try testing.expectEqualStrings("answer", received[0..n]);
    // IPv6 destination on an IPv4 socket fails at completion, not submission.
    reply.source = .{ .v6 = @splat(0) };
    realClientDeliver(state, &reply);
    try testing.expectEqual(1, state.udp_replies);
    try pollReceiver(state, 500, true);
    try testing.expectEqual(0, state.udp_replies);
    try testing.expectEqual(2, state.output_drops);
    try testing.expectEqual(2, state.receiver.probe().ops[@backingInt(home_io.OpKind.sendto)].completed);
}

fn testAccept(state: *RuntimeState) !void {
    const listener = state.listeners[0].tcp_fd;
    const addr = try testLocalAddress(listener);
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const client: i32 = @intCast(rc);
    defer _ = linux.close(client);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(client, @ptrCast(&addr), @sizeOf(linux.sockaddr.in))));
    const accepted = linux.accept4(listener, null, null, linux.SOCK.CLOEXEC);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(accepted));
    const fd: i32 = @intCast(accepted);
    errdefer _ = linux.close(fd);
    try acceptTcp(state, 0, fd);
}

test "full listener and reply windows preserve TCP capacity, pending writes and retirement" {
    const state = try testReceiver(true);
    defer state.deinit();
    try testAccept(state);
    try testing.expectError(error.TooManyConnections, testAccept(state));
    state.config.limits.max_connections_per_peer = 2;
    try testAccept(state);
    const first = &state.connections[0];
    const token = appendConnectionToken(0, first.generation);
    var reply = testReply(53, "udp");
    realClientDeliver(state, &reply);
    try testing.expect(first.enqueue("abcd"));
    try testing.expect(state.connections[1].enqueue("z"));
    try testing.expect(try driveTcp(state, realNowMs(), false));
    // Accept, receive, send, and two independent read/write pairs.
    try testing.expectEqual(7, state.receiver.activeCount());
    // Fill the remaining ring slots (reserved for upstream UDP I/O) and verify
    // the bounded window still fails closed with QueueFull, then release the
    // filler completions without rearming listener operations.
    var filler_slots: [256]home_io.Slot = undefined;
    var filler_len: usize = 0;
    while (true) {
        const filler_slot = state.receiver.submit(.{
            .op = .recvfrom,
            .fd = state.listeners[0].udp_fd,
            .buffer = state.udpSlice(0),
        }) catch |err| {
            try testing.expectEqual(error.QueueFull, err);
            break;
        };
        if (filler_len >= filler_slots.len) return error.TestUnexpectedResult;
        filler_slots[filler_len] = filler_slot;
        filler_len += 1;
    }
    try testing.expect(filler_len > 0);
    var filler_offset: usize = 0;
    while (filler_offset < filler_len) {
        const end = @min(filler_offset + 64, filler_len);
        for (filler_slots[filler_offset..end]) |slot| try state.receiver.testComplete(slot, .cancelled);
        try pollReceiver(state, 0, true);
        filler_offset = end;
    }
    try testing.expectEqual(7, state.receiver.activeCount());

    reply.transport = .tcp;
    reply.client_tag = token;
    reply.bytes = "ef";
    realClientDeliver(state, &reply);
    try state.receiver.testComplete(first.write_slot.?, .{ .ok = 3 });
    try pollReceiver(state, 0, false);
    _ = try driveTcp(state, realNowMs(), false);
    const writing = first.write_slot.?;
    const reading = first.read_slot.?;
    reply.bytes = "ghij";
    realClientDeliver(state, &reply);
    try testing.expectEqualStrings("def", state.receiver.slots[writing.index].buffer);
    try testing.expectEqualStrings("ij", first.out[0..2]);
    reply.bytes = "kl"; // Overflow while both original operations are active.
    realClientDeliver(state, &reply);
    try testing.expectEqual(1, state.output_drops);
    try testing.expect(state.findConnection(token) == null);
    try state.receiver.testComplete(reading, .cancelled);
    try pollReceiver(state, 0, false);
    _ = try driveTcp(state, realNowMs(), false);
    try testing.expectError(error.TooManyConnections, testAccept(state));
    try state.receiver.testComplete(writing, .{ .ok = 3 });
    try pollReceiver(state, 0, false);
    _ = try driveTcp(state, realNowMs(), false);
    try testing.expectEqual(-1, first.fd);
    try testAccept(state);
    realClientDeliver(state, &reply);
    try testing.expectEqual(0, first.out_len);
}

test "async UDP upstream matches peer and transaction id, rearms, and reports send failure" {
    const state = try testReceiver(true);
    defer state.deinit();
    const endpoint = routes.Endpoint{ .address = .{ .v4 = .{ 192, 168, 1, 1 } }, .port = 53 };
    var query: [12]u8 = @splat(0);
    query[0] = 0x12;
    query[1] = 0x34;
    var response_buf: [512]u8 = undefined;
    const req = server.ExchangeRequest{
        .service = &state.service,
        .attempt_id = 42,
        .listener_id = null,
        .endpoint = endpoint,
        .transport = .udp,
        .view_id = 0,
        .now_ms = realNowMs(),
        .timeout_ms = 1000,
        .tls_server_name = "",
        .upstream_id = 0x1234,
        .source_port = 0,
        .query = &query,
        .response_buf = &response_buf,
    };
    const result = realUpstreamExchange(state, &req);
    try testing.expect(result == .pending);
    try testing.expectEqual(@as(u64, 42), result.pending.token);

    var attempt_index: ?usize = null;
    for (&state.async_udp_attempts, 0..) |*attempt, index| {
        if (attempt.active and attempt.token == 42) attempt_index = index;
    }
    const index = attempt_index orelse return error.TestUnexpectedResult;
    const attempt = &state.async_udp_attempts[index];
    const socket_index = attempt.socket_index;
    const send_slot = attempt.send_slot orelse return error.TestUnexpectedResult;
    try state.receiver.testComplete(send_slot, .{ .ok = query.len });
    try pollReceiver(state, 0, false);
    try testing.expect(attempt.active);
    try testing.expect(attempt.send_slot == null);

    const sock = &state.async_udp_sockets[socket_index];
    const first_recv_slot = sock.recv_slot orelse return error.TestUnexpectedResult;
    var peer_storage: linux.sockaddr.storage = undefined;
    const peer_len = setSockaddr(endpoint.address, endpoint.port, &peer_storage);
    const peer_bytes = std.mem.asBytes(&peer_storage)[0..peer_len];
    var wrong_id: [12]u8 = @splat(0);
    wrong_id[0] = 0x99;
    wrong_id[1] = 0x99;
    try state.receiver.testComplete(first_recv_slot, .{ .datagram = .{ .data = &wrong_id, .peer = peer_bytes } });
    try pollReceiver(state, 0, false);
    try testing.expect(attempt.active);
    try testing.expect(state.upstream_udp_drops == 1);
    const second_recv_slot = sock.recv_slot orelse return error.TestUnexpectedResult;
    try testing.expect(!second_recv_slot.eql(first_recv_slot));

    var response: [12]u8 = @splat(0);
    response[0] = 0x12;
    response[1] = 0x34;
    try state.receiver.testComplete(second_recv_slot, .{ .datagram = .{ .data = &response, .peer = peer_bytes } });
    try pollReceiver(state, 0, false);
    try testing.expect(!attempt.active);
    try testing.expect(state.upstream_udp_drops == 1);
    try testing.expect(sock.recv_slot != null);

    const req2 = server.ExchangeRequest{
        .service = &state.service,
        .attempt_id = 43,
        .listener_id = null,
        .endpoint = endpoint,
        .transport = .udp,
        .view_id = 0,
        .now_ms = realNowMs(),
        .timeout_ms = 1000,
        .tls_server_name = "",
        .upstream_id = 0x5678,
        .source_port = 0,
        .query = &query,
        .response_buf = &response_buf,
    };
    const result2 = realUpstreamExchange(state, &req2);
    try testing.expect(result2 == .pending);
    try testing.expectEqual(@as(u64, 43), result2.pending.token);
    var second_attempt: ?*AsyncUdpAttempt = null;
    for (&state.async_udp_attempts) |*candidate| {
        if (candidate.active and candidate.token == 43) second_attempt = candidate;
    }
    const pending_second = second_attempt orelse return error.TestUnexpectedResult;
    const second_send = pending_second.send_slot orelse return error.TestUnexpectedResult;
    try state.receiver.testComplete(second_send, .{ .err = .io });
    try pollReceiver(state, 0, false);
    try testing.expect(!pending_second.active);
    try testing.expect(pending_second.send_slot == null);
}
