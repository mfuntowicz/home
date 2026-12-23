//! dnsd command line and explicit Linux UDP/TCP listener runtime.
//!
//! `validate-config` and `explain-route` are deliberately read-only. Real
//! sockets are created only by `serve` after a complete configuration has
//! validated and at least one configured listener id was explicitly selected.
//! No DHCP, router, firewall, or system resolver changes are made here.

const std = @import("std");
const linux = std.os.linux;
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
    _ = linux.clock_gettime(.BOOTTIME, &ts);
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

const RealIoError = error{ Timeout, Transport };

fn waitFd(fd: i32, events: i16, deadline_ms: u64) bool {
    while (true) {
        const now = realNowMs();
        if (now >= deadline_ms) return false;
        const remaining = deadline_ms - now;
        const timeout: i32 = if (remaining > std.math.maxInt(i32)) std.math.maxInt(i32) else @intCast(remaining);
        var pfd = [_]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, timeout);
        switch (linux.errno(rc)) {
            .SUCCESS => return rc != 0,
            .INTR => continue,
            else => return false,
        }
    }
}

fn sendAll(fd: i32, bytes: []const u8, deadline_ms: u64) RealIoError!void {
    var sent: usize = 0;
    while (sent < bytes.len) {
        if (realNowMs() >= deadline_ms) return error.Timeout;
        const rc = linux.sendto(fd, bytes[sent..].ptr, bytes.len - sent, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.Transport;
                sent += rc;
            },
            .AGAIN, .INTR => if (!waitFd(fd, linux.POLL.OUT, deadline_ms)) return error.Timeout,
            else => return error.Transport,
        }
    }
}

fn recvExact(fd: i32, bytes: []u8, deadline_ms: u64) RealIoError!void {
    var received: usize = 0;
    while (received < bytes.len) {
        if (realNowMs() >= deadline_ms) return error.Timeout;
        const rc = linux.recvfrom(fd, bytes[received..].ptr, bytes.len - received, linux.MSG.DONTWAIT, null, null);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.Transport;
                received += rc;
            },
            .AGAIN, .INTR => if (!waitFd(fd, linux.POLL.IN, deadline_ms)) return error.Timeout,
            else => return error.Transport,
        }
    }
}

fn realUdpExchange(req: *const server.ExchangeRequest) server.ExchangeResult {
    const rc = linux.socket(socketFamily(req.endpoint.address), linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return .{ .failure = .@"unreachable" };
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);

    var target: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const target_len = setSockaddr(req.endpoint.address, req.endpoint.port, &target);
    const send_rc = linux.sendto(fd, req.query.ptr, req.query.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, @ptrCast(&target), target_len);
    if (linux.errno(send_rc) != .SUCCESS or send_rc != req.query.len) return .{ .failure = .@"unreachable" };
    const deadline = realNowMs() +| req.timeout_ms;
    if (!waitFd(fd, linux.POLL.IN, deadline)) {
        return .{ .failure = if (realNowMs() >= deadline) .timeout else .@"unreachable" };
    }
    var source: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    var source_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    const received = linux.recvfrom(fd, req.response_buf.ptr, req.response_buf.len, linux.MSG.DONTWAIT | linux.MSG.TRUNC, @ptrCast(&source), &source_len);
    if (linux.errno(received) != .SUCCESS) return .{ .failure = .@"unreachable" };
    if (received == 0 or received > req.response_buf.len) return .{ .failure = .malformed_response };
    const peer = decodeSockaddr(&source, source_len) orelse return .{ .failure = .wrong_family };
    return .{ .response = .{
        .len = received,
        .meta = .{
            .peer_address = peer.address,
            .peer_port = peer.port,
            .transport = .udp,
        },
    } };
}

fn realTcpExchange(req: *const server.ExchangeRequest) server.ExchangeResult {
    const rc = linux.socket(socketFamily(req.endpoint.address), linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return .{ .failure = .@"unreachable" };
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    const deadline = realNowMs() +| req.timeout_ms;

    var target: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const target_len = setSockaddr(req.endpoint.address, req.endpoint.port, &target);
    const connect_rc = linux.connect(fd, @ptrCast(&target), target_len);
    if (linux.errno(connect_rc) != .SUCCESS and linux.errno(connect_rc) != .INPROGRESS) return .{ .failure = .@"unreachable" };
    if (!waitFd(fd, linux.POLL.OUT, deadline)) return .{ .failure = if (realNowMs() >= deadline) .timeout else .@"unreachable" };
    var so_error: i32 = 0;
    var so_len: linux.socklen_t = @sizeOf(i32);
    if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, std.mem.asBytes(&so_error).ptr, &so_len)) != .SUCCESS or so_error != 0) {
        return .{ .failure = .@"unreachable" };
    }
    if (req.query.len > std.math.maxInt(u16)) return .{ .failure = .malformed_response };
    const prefix = wire.tcpLengthPrefix(@intCast(req.query.len));
    sendAll(fd, prefix[0..], deadline) catch |err| return .{ .failure = if (err == error.Timeout) .timeout else .@"unreachable" };
    sendAll(fd, req.query, deadline) catch |err| return .{ .failure = if (err == error.Timeout) .timeout else .@"unreachable" };

    var response_prefix: [2]u8 = undefined;
    recvExact(fd, response_prefix[0..], deadline) catch |err| return .{ .failure = if (err == error.Timeout) .timeout else .@"unreachable" };
    const response_len = wire.tcpLengthFromPrefix(response_prefix);
    if (response_len == 0 or @as(usize, response_len) > req.response_buf.len) return .{ .failure = .malformed_response };
    recvExact(fd, req.response_buf[0..@as(usize, response_len)], deadline) catch |err| return .{ .failure = if (err == error.Timeout) .timeout else .@"unreachable" };
    return .{ .response = .{
        .len = @as(usize, response_len),
        .meta = .{
            .peer_address = req.endpoint.address,
            .peer_port = req.endpoint.port,
            .transport = .tcp,
        },
    } };
}

fn realEncryptedExchange(ptr: ?*anyopaque, req: *const server.ExchangeRequest) server.ExchangeResult {
    const state: *RuntimeState = @ptrCast(@alignCast(ptr orelse return .{ .failure = .tls_unavailable }));
    if (req.transport == .doq) return .{ .failure = .unsupported_transport };
    if (state.upstream_system == null) state.ensureUpstreamSystem() catch return .{ .failure = .tls_unavailable };
    const transport = if (state.upstream_system) |*system| system.transport() else return .{ .failure = .tls_unavailable };
    const address = server.toTypesIp(req.endpoint.address);
    const framed = req.transport.isFramed();
    var query_frame: [upstream.max_query_wire_len + wire.tcp_length_prefix_len]u8 = undefined;
    const payload = if (framed) blk: {
        const len = wire.writeTcpFrame(req.query, &query_frame) catch return .{ .failure = .malformed_response };
        break :blk query_frame[0..len];
    } else req.query;
    const request = upstream.ExchangeRequest{
        .endpoint = .{
            .id = 1,
            .scope = .public_recursive,
            .transport = req.transport,
            .bootstrap = .{ .address = address, .port = req.endpoint.port },
            .tls = .{ .server_name = req.tls_server_name, .trust_anchor_id = upstream.system_trust_anchor_id },
            .http_path = req.http_path,
            .allow_public_plaintext = false,
        },
        .transport = req.transport,
        .payload = payload,
        .txid = req.upstream_id,
        .source_port = req.source_port,
        .started_at_ms = req.now_ms,
        .deadline_ms = req.now_ms +| req.timeout_ms,
        .timeout_ms = req.timeout_ms,
        .cancel = null,
    };

    // DoH returns the raw DNS body directly into the caller's buffer.
    var response_frame: [upstream.max_tcp_frame_cap]u8 = undefined;
    const prefix_len: usize = if (framed) wire.tcp_length_prefix_len else 0;
    const out = if (framed) response_frame[0 .. req.response_buf.len + prefix_len] else req.response_buf;
    var info = upstream.ResponseInfo{};
    const received = transport.exchange(transport.ctx, &request, out, &info) catch |err| return .{ .failure = switch (err) {
        error.TlsTrustFailed => .tls_trust_failed,
        error.TlsHostnameMismatch => .tls_hostname_mismatch,
        error.TlsHandshakeFailed => .tls_unavailable,
        error.Timeout => .timeout,
        error.Unreachable => .@"unreachable",
        error.ConnectionReset, error.TransportFailure => .io_error,
        error.MalformedFrame, error.ResponseTooLarge => .malformed_response,
        error.Cancelled => .canceled,
        error.UnsupportedTransport => .unsupported_transport,
    } };
    if (!info.from.eql(address) or info.port != req.endpoint.port) return .{ .failure = .wrong_peer };
    if (info.truncated_by_buffer or received > out.len or received < prefix_len + wire.header_len) return .{ .failure = .malformed_response };
    const len = received - prefix_len;
    if (framed) {
        if (wire.tcpLengthFromPrefix(out[0..wire.tcp_length_prefix_len].*) != len) return .{ .failure = .malformed_response };
        @memcpy(req.response_buf[0..len], out[prefix_len..received]);
    }
    return .{ .response = .{
        .len = len,
        .meta = .{
            .peer_address = req.endpoint.address,
            .peer_port = req.endpoint.port,
            .transport = req.transport,
            .tls_authenticated = true,
            .tls_server_name = req.tls_server_name,
        },
    } };
}

fn realUpstreamExchange(ptr: ?*anyopaque, req: *const server.ExchangeRequest) server.ExchangeResult {
    return switch (req.transport) {
        .udp => realUdpExchange(req),
        .tcp => realTcpExchange(req),
        .tls, .doh, .doq => realEncryptedExchange(ptr, req),
    };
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

const TcpConnection = struct {
    fd: i32 = -1,
    open: bool = false,
    generation: u32 = 0,
    listener_id: u16 = 0,
    source: routes.IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    source_port: u16 = 0,
    decoder: wire.TcpFrameDecoder = undefined,
    decoder_ready: bool = false,
    out: []u8 = &.{},
    out_len: usize = 0,
    out_sent: usize = 0,
    last_activity_ms: u64 = 0,
    stop_reading: bool = false,
    close_after_flush: bool = false,
};

const PollKind = enum { udp_listener, tcp_listener, tcp_connection };

const RuntimeState = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    ca_bundle: std.crypto.Certificate.Bundle = .empty,
    ca_lock: std.Io.RwLock = .init,
    upstream_system: ?upstream.SystemTransport = null,
    config: server.Config,
    service: server.Service = undefined,
    service_ready: bool = false,
    listeners: [max_listener_specs]Listener = @splat(Listener{}),
    listener_count: usize = 0,
    connections: []TcpConnection = &.{},
    poll_fds: []linux.pollfd = &.{},
    poll_kinds: []PollKind = &.{},
    poll_indices: []usize = &.{},
    udp_buffer: []u8 = &.{},
    output_drops: u64 = 0,

    fn create(allocator: std.mem.Allocator, io: std.Io, config: server.Config, policy_rules: []const policy.RuleSpec, selected_ids: []const u16) !*RuntimeState {
        const self = try allocator.create(RuntimeState);
        self.* = .{ .allocator = allocator, .io = io, .config = config };
        errdefer self.deinit();

        if (config.routes.public_upstream_set) try self.ensureUpstreamSystem();

        self.udp_buffer = try allocator.alloc(u8, config.limits.max_query_bytes);
        self.connections = try allocator.alloc(TcpConnection, config.limits.max_connections);
        // Initialize every slot before any per-connection allocation can fail:
        // errdefer deinit walks the whole slice.
        for (self.connections) |*connection| connection.* = .{};
        for (self.connections) |*connection| {
            connection.out = try allocator.alloc(u8, config.limits.max_tcp_output_bytes);
        }
        const poll_capacity = selected_ids.len * 2 + config.limits.max_connections;
        self.poll_fds = try allocator.alloc(linux.pollfd, poll_capacity);
        self.poll_kinds = try allocator.alloc(PollKind, poll_capacity);
        self.poll_indices = try allocator.alloc(usize, poll_capacity);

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
        for (&self.listeners) |*listener| {
            if (listener.udp_fd >= 0) _ = linux.close(listener.udp_fd);
            if (listener.tcp_fd >= 0) _ = linux.close(listener.tcp_fd);
            listener.udp_fd = -1;
            listener.tcp_fd = -1;
        }
        for (self.connections) |*connection| {
            if (connection.fd >= 0) _ = linux.close(connection.fd);
            connection.fd = -1;
            connection.open = false;
            if (connection.decoder_ready) connection.decoder.deinit();
            connection.decoder_ready = false;
            if (connection.out.len > 0) self.allocator.free(connection.out);
            connection.out = &.{};
        }
        if (self.poll_indices.len > 0) self.allocator.free(self.poll_indices);
        if (self.poll_kinds.len > 0) self.allocator.free(self.poll_kinds);
        if (self.poll_fds.len > 0) self.allocator.free(self.poll_fds);
        if (self.connections.len > 0) self.allocator.free(self.connections);
        if (self.udp_buffer.len > 0) self.allocator.free(self.udp_buffer);
        self.poll_indices = &.{};
        self.poll_kinds = &.{};
        self.poll_fds = &.{};
        self.connections = &.{};
        self.udp_buffer = &.{};
        if (self.service_ready) self.service.deinit();
        self.service_ready = false;
        self.ca_bundle.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn ensureUpstreamSystem(self: *RuntimeState) !void {
        if (self.upstream_system != null) return;
        try self.ca_bundle.rescan(self.allocator, self.io, std.Io.Timestamp.now(self.io, .real));
        if (self.ca_bundle.map.count() == 0) return error.EmptyCaBundle;
        self.upstream_system = upstream.SystemTransport.init(
            self.io,
            self.allocator,
            upstream.system_trust_anchor_id,
            &self.ca_bundle,
            &self.ca_lock,
        );
    }

    fn bindListeners(self: *RuntimeState) !void {
        for (self.listeners[0..self.listener_count]) |*listener| {
            listener.udp_fd = try bindOne(listener.address, listener.port, false, self.config.limits.max_connections);
            listener.tcp_fd = try bindOne(listener.address, listener.port, true, self.config.limits.max_connections);
        }
    }

    fn findListener(self: *RuntimeState, id: ?u16) ?*Listener {
        const wanted = id orelse return null;
        for (self.listeners[0..self.listener_count]) |*listener| {
            if (listener.used and listener.id == wanted) return listener;
        }
        return null;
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
        if (index >= self.connections.len) return;
        const connection = &self.connections[index];
        if (connection.fd >= 0) _ = linux.close(connection.fd);
        connection.fd = -1;
        connection.open = false;
        connection.stop_reading = true;
        connection.close_after_flush = false;
        connection.out_len = 0;
        connection.out_sent = 0;
        if (connection.decoder_ready) connection.decoder.deinit();
        connection.decoder_ready = false;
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
        .udp => {
            const listener = self.findListener(reply.listener_id) orelse return;
            if (listener.udp_fd < 0 or reply.source_port == 0) return;
            var target: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
            const target_len = setSockaddr(reply.source, reply.source_port, &target);
            const rc = linux.sendto(listener.udp_fd, reply.bytes.ptr, reply.bytes.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, @ptrCast(&target), target_len);
            if (linux.errno(rc) != .SUCCESS or rc != reply.bytes.len) self.output_drops +|= 1;
        },
        .tcp => {
            const index: usize = @intCast(reply.client_tag >> 32);
            const connection = self.findConnection(reply.client_tag) orelse return;
            if (index >= self.connections.len) return;
            if (connection.out_sent > 0) {
                const remaining = connection.out_len - connection.out_sent;
                if (remaining > 0) std.mem.copyForwards(u8, connection.out[0..remaining], connection.out[connection.out_sent..connection.out_len]);
                connection.out_len = remaining;
                connection.out_sent = 0;
            }
            if (reply.bytes.len > connection.out.len - connection.out_len) {
                self.output_drops +|= 1;
                self.closeConnection(index);
                return;
            }
            @memcpy(connection.out[connection.out_len .. connection.out_len + reply.bytes.len], reply.bytes);
            connection.out_len += reply.bytes.len;
        },
    }
}

fn appendConnectionToken(index: usize, generation: u32) u64 {
    return (@as(u64, index) << 32) | @as(u64, generation);
}

fn acceptTcp(self: *RuntimeState, listener_index: usize) void {
    const listener = &self.listeners[listener_index];
    if (listener.tcp_fd < 0) return;
    while (true) {
        var peer: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        var peer_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
        const rc = linux.accept4(listener.tcp_fd, @ptrCast(&peer), &peer_len, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return;
        const fd: i32 = @intCast(rc);
        const address = decodeSockaddr(&peer, peer_len) orelse {
            _ = linux.close(fd);
            continue;
        };
        var same_peer: usize = 0;
        var free_index: ?usize = null;
        for (self.connections, 0..) |connection, index| {
            if (connection.open and connection.source.eql(address.address)) same_peer += 1;
            if (!connection.open and free_index == null) free_index = index;
        }
        if (same_peer >= self.config.limits.max_connections_per_peer or free_index == null) {
            _ = linux.close(fd);
            continue;
        }
        const index = free_index.?;
        const connection = &self.connections[index];
        connection.generation +%= 1;
        if (connection.generation == 0) connection.generation = 1;
        connection.fd = fd;
        connection.open = true;
        connection.listener_id = listener.id;
        connection.source = address.address;
        connection.source_port = address.port;
        connection.out_len = 0;
        connection.out_sent = 0;
        connection.last_activity_ms = realNowMs();
        connection.stop_reading = false;
        connection.close_after_flush = false;
        connection.decoder = wire.TcpFrameDecoder.init(self.allocator, .{
            .max_frame_len = self.config.limits.max_query_bytes,
            .stall_timeout_ms = self.config.limits.tcp_idle_timeout_ms,
        }) catch {
            self.closeConnection(index);
            continue;
        };
        connection.decoder_ready = true;
    }
}

fn handleUdp(self: *RuntimeState, listener_index: usize) void {
    const listener = &self.listeners[listener_index];
    if (listener.udp_fd < 0) return;
    var packets: usize = 0;
    while (packets < self.config.limits.udp_batch_limit) : (packets += 1) {
        var source: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
        var source_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
        const received = linux.recvfrom(listener.udp_fd, self.udp_buffer.ptr, self.udp_buffer.len, linux.MSG.DONTWAIT | linux.MSG.TRUNC, @ptrCast(&source), &source_len);
        switch (linux.errno(received)) {
            .SUCCESS => {},
            .AGAIN, .INTR => return,
            else => return,
        }
        if (received == 0 or received > self.udp_buffer.len) continue;
        const peer = decodeSockaddr(&source, source_len) orelse continue;
        _ = self.service.submit(.{
            .listener_id = listener.id,
            .source = peer.address,
            .source_port = peer.port,
            .transport = .udp,
            .wire = self.udp_buffer[0..received],
        });
    }
}

fn handleTcpRead(self: *RuntimeState, index: usize) void {
    if (index >= self.connections.len) return;
    const connection = &self.connections[index];
    if (!connection.open) return;
    var buffer: [16 * 1024]u8 = undefined;
    const received = linux.recvfrom(connection.fd, &buffer, buffer.len, linux.MSG.DONTWAIT, null, null);
    switch (linux.errno(received)) {
        .SUCCESS => {},
        .AGAIN, .INTR => return,
        else => {
            self.closeConnection(index);
            return;
        },
    }
    const now_ms = realNowMs();
    if (received == 0) {
        connection.stop_reading = true;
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
        const feed = connection.decoder.feed(buffer[offset..received], now_ms) catch {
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
                connection.decoder.release();
                frames += 1;
            },
        }
    }
}

fn flushTcp(self: *RuntimeState, index: usize) void {
    if (index >= self.connections.len) return;
    const connection = &self.connections[index];
    if (!connection.open or connection.out_sent >= connection.out_len) return;
    while (connection.out_sent < connection.out_len) {
        const rc = linux.sendto(connection.fd, connection.out[connection.out_sent..connection.out_len].ptr, connection.out_len - connection.out_sent, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) {
                    self.closeConnection(index);
                    return;
                }
                connection.out_sent += rc;
            },
            .AGAIN, .INTR => return,
            else => {
                self.closeConnection(index);
                return;
            },
        }
    }
    connection.out_len = 0;
    connection.out_sent = 0;
    if (connection.close_after_flush) self.closeConnection(index);
}

fn closeIdleTcp(self: *RuntimeState, now_ms: u64) void {
    for (self.connections, 0..) |connection, index| {
        if (!connection.open) continue;
        if (now_ms >= connection.last_activity_ms and now_ms - connection.last_activity_ms >= self.config.limits.tcp_idle_timeout_ms) {
            self.closeConnection(index);
            continue;
        }
        if (connection.close_after_flush and connection.out_sent >= connection.out_len) self.closeConnection(index);
    }
}

fn buildPoll(self: *RuntimeState) usize {
    var count: usize = 0;
    for (self.listeners[0..self.listener_count], 0..) |listener, index| {
        if (listener.udp_fd >= 0) {
            self.poll_fds[count] = .{ .fd = listener.udp_fd, .events = linux.POLL.IN, .revents = 0 };
            self.poll_kinds[count] = .udp_listener;
            self.poll_indices[count] = index;
            count += 1;
        }
        if (listener.tcp_fd >= 0) {
            self.poll_fds[count] = .{ .fd = listener.tcp_fd, .events = linux.POLL.IN, .revents = 0 };
            self.poll_kinds[count] = .tcp_listener;
            self.poll_indices[count] = index;
            count += 1;
        }
    }
    for (self.connections, 0..) |connection, index| {
        if (!connection.open) continue;
        var events: i16 = 0;
        if (!connection.stop_reading) events |= linux.POLL.IN;
        if (connection.out_sent < connection.out_len) events |= linux.POLL.OUT;
        if (events == 0) continue;
        self.poll_fds[count] = .{ .fd = connection.fd, .events = events, .revents = 0 };
        self.poll_kinds[count] = .tcp_connection;
        self.poll_indices[count] = index;
        count += 1;
    }
    return count;
}

fn serveRuntime(self: *RuntimeState) !void {
    defer self.service.shutdown();
    while (!shutdown_requested.load(.acquire)) {
        const count = buildPoll(self);
        const rc = linux.poll(self.poll_fds.ptr, count, 100);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.PollFailed,
        }
        if (rc > 0) {
            for (self.poll_fds[0..count], self.poll_kinds[0..count], self.poll_indices[0..count]) |pfd, kind, index| {
                if (pfd.revents == 0) continue;
                switch (kind) {
                    .udp_listener => handleUdp(self, index),
                    .tcp_listener => acceptTcp(self, index),
                    .tcp_connection => {
                        if (pfd.revents & (linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR | linux.POLL.NVAL) != 0) handleTcpRead(self, index);
                        if (pfd.revents & linux.POLL.OUT != 0) flushTcp(self, index);
                    },
                }
            }
        }
        self.service.tick();
        const now_ms = realNowMs();
        closeIdleTcp(self, now_ms);
        for (self.connections, 0..) |connection, index| {
            if (connection.open and connection.out_sent < connection.out_len) flushTcp(self, index);
        }
        if (self.service.publishStatsIfDue(self.allocator, now_ms) catch null) |snapshot_value| {
            var snapshot = snapshot_value;
            snapshot.deinit(self.allocator);
        }
    }
    self.service.shutdown();
    for (self.connections, 0..) |connection, index| {
        if (connection.open and connection.out_sent < connection.out_len) flushTcp(self, index);
    }
}

fn runServe(allocator: std.mem.Allocator, io: std.Io, path: []const u8, selected_ids: []const u16) !u8 {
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

fn runServeArgs(allocator: std.mem.Allocator, io: std.Io, args: []const []const u8) !u8 {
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
    return runServe(allocator, io, path, selected[0..selected_count]);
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
    if (std.mem.eql(u8, command, "serve")) return runServeArgs(allocator, init.io, args);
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
}
