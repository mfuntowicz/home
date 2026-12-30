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

// The listener sockets are V6ONLY. Resolve mapped aliases at configuration
// time, never when comparing a received packet's actual peer and family.
fn canonicalAddress(address: routes.IpAddress) routes.IpAddress {
    if (address == .v6) {
        if (std.Io.net.Ip4Address.fromIp6(.{ .bytes = address.v6, .port = 0 })) |ip| return .{ .v4 = ip.bytes };
    }
    return address;
}

fn routerEndpoint(endpoint: routes.Endpoint) !routes.Endpoint {
    const address = canonicalAddress(endpoint.address);
    if (!upstream.isLanAddress(server.toTypesIp(address))) return error.LanRouterAddressRequired;
    return .{ .address = address, .port = endpoint.port };
}

fn parseEndpoint(value: std.json.Value) !routes.Endpoint {
    const obj = try object(value);
    if (try optionalString(obj, "endpoint")) |text| {
        if (field(obj, "address") != null or field(obj, "port") != null) return error.InvalidEndpoint;
        return routerEndpoint(try routes.Endpoint.parse(text));
    }
    const address_text = try stringValue(try requiredField(obj, "address"));
    const address = routes.IpAddress.parse(address_text) catch return error.InvalidEndpoint;
    const port = if (field(obj, "port")) |port_value| try parseU16(port_value, "port") else routes.default_dns_port;
    return routerEndpoint(.{ .address = address, .port = port });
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

fn validListenerAddress(address: routes.IpAddress) bool {
    return switch (address) {
        .v4 => |ip| ip[0] != 0 and ip[0] < 224 and ip[3] != 255,
        .v6 => |ip| !address.isUnspecified() and ip[0] != 0xff,
    };
}

fn parseListeners(config: *server.Config, value: std.json.Value) !void {
    const listeners = try arrayValue(value);
    if (listeners.items.len == 0) return error.NoListeners;
    for (listeners.items) |item| {
        const obj = try object(item);
        const id = try parseU16(try requiredField(obj, "id"), "id");
        const address_text = try stringValue(try requiredField(obj, "address"));
        const address = canonicalAddress(routes.IpAddress.parse(address_text) catch return error.InvalidIpAddress);
        if (!validListenerAddress(address)) return error.InvalidListenerAddress;
        const port = if (field(obj, "port")) |port_value| try parseU16(port_value, "port") else routes.default_dns_port;
        for (&config.routes.listeners) |*listener| {
            if (listener.used and listener.port == port and listener.address.eql(address)) return error.DuplicateListener;
        }
        try config.routes.addListener(id, address, port);
    }
}

fn addTrustedPrefix(config: *server.Config, view: []const u8, text: []const u8, listener_id: ?u16) !void {
    var prefix = try parsePrefixText(text);
    const address = canonicalAddress(prefix.address);
    if (address.family() != prefix.address.family()) prefix = try routes.IpPrefix.init(address, prefix.prefix_len - 96);
    if (prefix.prefix_len == 0 or address.isUnspecified()) return error.InvalidTrustedPrefix;
    for (&config.routes.listeners) |*listener| {
        if (!listener.used or (listener_id != null and listener_id.? != listener.id)) continue;
        if (listener.address.family() == address.family()) return config.routes.addTrustedPrefix(view, prefix, listener_id);
    }
    return error.InvalidTrustedPrefix;
}

fn parseViews(config: *server.Config, value: std.json.Value) !void {
    const views = try arrayValue(value);
    if (views.items.len == 0) return error.NoViews;
    for (views.items) |item| {
        const obj = try object(item);
        const name = try stringValue(try requiredField(obj, "name"));
        try config.routes.addView(name);
        if (try optionalUint(obj, "id", std.math.maxInt(u16))) |id| try config.setViewId(name, @intCast(id));
        if (try optionalString(obj, "local_suffix")) |suffix| {
            try config.routes.setViewLocalSuffix(name, try parseDomainText(suffix));
        }
        const trusted = try arrayValue(try requiredField(obj, "trusted"));
        if (trusted.items.len == 0) return error.MissingViewPrefix;
        for (trusted.items) |entry| {
            switch (entry) {
                .string => |text| try addTrustedPrefix(config, name, text, null),
                .object => |trusted_obj| {
                    const text = try stringValue(try requiredField(trusted_obj, "prefix"));
                    const listener_id = if (field(trusted_obj, "listener_id")) |id| try parseU16(id, "listener_id") else null;
                    try addTrustedPrefix(config, name, text, listener_id);
                },
                else => return error.InvalidConfig,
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
        var entry = try routes.parseRevServerLine(line);
        entry.server = try routerEndpoint(entry.server);
        try config.routes.installRevServerEntry(view, destination, entry);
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

    try parseListeners(&config, try requiredField(root, "listeners"));
    try parseViews(&config, try requiredField(root, "views"));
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
            try config.routes.addLocalInterfaceAddress(canonicalAddress(address));
        }
    }
    if (field(root, "public_upstream")) |value| {
        const obj = try object(value);
        const address = routes.IpAddress.parse(try stringValue(try requiredField(obj, "address"))) catch return error.InvalidEndpoint;
        const port = try parseU16(try requiredField(obj, "port"), "port");
        const name = if (try optionalString(obj, "name")) |upstream_name| upstream_name else "P";
        try config.routes.setPublicUpstream(name, .{ .address = canonicalAddress(address), .port = port });
        if (field(obj, "transport")) |transport| {
            const text_transport = try stringValue(transport);
            if (std.mem.eql(u8, text_transport, "doq")) return error.UnsupportedTransport;
            if (!std.mem.eql(u8, text_transport, "tls") and !std.mem.eql(u8, text_transport, "dot")) return error.InvalidTransport;
        }
        if (field(obj, "path") != null) return error.UnexpectedUpstreamPath;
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

/// Opt-in local data only. Keep the sender unconnected so the next query
/// can reach a restarted namespace without retrying or buffering old data.
const QueryJournal = struct {
    fd: linux.fd_t,
    address: linux.sockaddr.un,
    address_len: linux.socklen_t,
    dropped: u64 = 0,

    fn init() !QueryJournal {
        const path = "/run/systemd/journal.dnsd-queries/socket";
        var address = std.mem.zeroes(linux.sockaddr.un);
        address.family = linux.AF.UNIX;
        @memcpy(address.path[0..path.len], path);
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.QueryJournalSocketFailed;
        return .{
            .fd = @intCast(rc),
            .address = address,
            .address_len = @offsetOf(linux.sockaddr.un, "path") + path.len + 1,
        };
    }

    fn deinit(self: *QueryJournal) void {
        _ = linux.close(self.fd);
    }

    fn onQuery(ptr: ?*anyopaque, event: *const server.QueryEvent) void {
        const self: *QueryJournal = @ptrCast(@alignCast(ptr.?));
        self.emit(event);
    }

    fn emit(self: *QueryJournal, event: *const server.QueryEvent) void {
        self.send(event) catch {
            self.dropped +|= 1;
        };
    }

    fn writeName(out: *std.Io.Writer, name: []const u8) !void {
        const text = if (name.len > 1 and name[name.len - 1] == '.') name[0 .. name.len - 1] else name;
        // Percent-encode everything outside the unreserved ASCII set, including
        // whitespace, '=' and '%' itself. A name cannot introduce another field.
        try std.Uri.Component.formatEscaped(.{ .raw = text }, out);
    }

    fn send(self: *const QueryJournal, event: *const server.QueryEvent) !void {
        // Two fully escaped DNS names plus the fixed fields and numeric values.
        var buffer: [2 * 3 * types.max_text_name + 160]u8 = undefined;
        var out = std.Io.Writer.fixed(&buffer);
        try out.writeAll("PRIORITY=6\nSYSLOG_IDENTIFIER=dnsd-query\nMESSAGE=origin=");
        if (event.origin_name) |name| {
            try writeName(&out, name);
        } else {
            const ip = try formatIp(out.unusedCapacitySlice(), event.source);
            out.advance(ip.len);
        }
        try out.writeAll(" type=");
        if (std.enums.tagName(types.QType, types.QType.fromU16(event.qtype))) |tag| {
            _ = std.ascii.upperString(try out.writableSlice(tag.len), tag);
        } else {
            try out.print("TYPE{d}", .{event.qtype});
        }
        try out.writeAll(" domain=");
        try writeName(&out, event.domain);
        try out.print(" cache={s} duration_us={d} outcome={s}\n", .{
            if (event.cache_hit) "hit" else "miss", event.elapsed_ns / std.time.ns_per_us, @tagName(event.outcome),
        });
        const packet = out.buffered();
        const sent = linux.sendto(self.fd, packet.ptr, packet.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, @ptrCast(&self.address), self.address_len);
        if (sent != packet.len) return error.QueryJournalSendFailed;
    }
};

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
        "  dnsd serve --config FILE --listen LISTENER_ID [--listen LISTENER_ID ...] [--latency-report PATH] [--query-log] [--dashboard-counters]\n" ++
        "    --latency-report PATH writes aggregate stage timings as JSON on graceful shutdown.\n" ++
        "    --query-log logs client names or IPs and domains at INFO in the local dnsd-queries journal only (off by default).\n" ++
        "    --dashboard-counters publishes global counts only in /run/dnsd-metrics/counters.json (off by default).\n" ++
        "JSON config sections: listeners, views, destinations, routes, revservers, allow, public_upstream, protected_prefixes, protected_suffixes, local_records, proxy_sources, limits, blocklist_path.\n" ++
        "public_upstream uses DNS-over-TLS only: address (IP), port (usually 853), tls_server_name; optional transport: tls (default) or dot.\n" ++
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
        .source = canonicalAddress(source),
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
    // Same suspend-inclusive timebase as SystemTransport and its TLS deadlines.
    var ts: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.BOOTTIME, &ts)) != .SUCCESS or ts.sec < 0 or ts.nsec < 0)
        return std.math.maxInt(u64);
    const sec: u64 = @intCast(ts.sec);
    const nsec: u64 = @intCast(ts.nsec);
    const ms = (sec *| 1_000) +| (nsec / 1_000_000);
    return if (ms == 0) std.math.maxInt(u64) else ms;
}

fn receiverClockNow(_: *anyopaque) u64 {
    return realNowMs();
}

fn realClockNow(ptr: ?*anyopaque) u64 {
    const state: *RuntimeState = @ptrCast(@alignCast(ptr.?));
    return state.receiver.clock.nowMs();
}

fn realNowNs(ptr: ?*anyopaque) u64 {
    const state: *RuntimeState = @ptrCast(@alignCast(ptr.?));
    // CLOCK_MONOTONIC, independent of the suspend-aware DNS deadline clock.
    return std.math.lossyCast(u64, std.Io.Clock.awake.now(state.io).nanoseconds);
}

fn realRandomFill(ptr: ?*anyopaque, out: []u8) void {
    const state: *RuntimeState = @ptrCast(@alignCast(ptr.?));
    state.io.randomSecure(out) catch {
        // RandomSource has no error channel. Keep the error across both
        // draws; realUpstreamExchange rejects this attempt before egress.
        state.entropy_failed = true;
        @memset(out, 0);
    };
}

const PeerAddress = struct {
    address: routes.IpAddress,
    port: u16,
};

fn setSockaddr(address: routes.IpAddress, port: u16, out: *linux.sockaddr.storage) linux.socklen_t {
    // Callers pass only the initialized family-specific prefix to the kernel.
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
    if (sock.fd < 0 or sock.recv_slot != null or sock.early != null) return;
    const slot = try self.receiver.submit(.{
        .op = .recvfrom,
        .fd = sock.fd,
        .buffer = sock.buffer,
        .tag = async_udp_recv_tag_bit | index,
    });
    sock.recv_slot = slot;
}

fn bindUpstreamUdpSocket(self: *RuntimeState, wildcard: routes.IpAddress, sock: *AsyncUdpSocket) !void {
    // Do not share a source port with another process, listener or pool entry.
    // A collision during bind has not submitted a DNS request.
    for (0..16) |_| {
        var port: u16 = undefined;
        try self.io.randomSecure(std.mem.asBytes(&port));
        if (port < 1024) continue;
        const fd = bindSocket(wildcard, port, .upstream_udp, 0) catch |err| switch (err) {
            error.AddressInUse => continue,
            else => return err,
        };
        errdefer _ = linux.close(fd);
        var local: linux.sockaddr.storage = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
        if (linux.errno(linux.getsockname(fd, @ptrCast(&local), &len)) != .SUCCESS) return error.BindFailed;
        const bound = decodeSockaddr(&local, len) orelse return error.BindFailed;
        if (bound.port != port or !bound.address.eql(wildcard)) return error.BindFailed;
        sock.buffer = try self.allocator.alloc(u8, self.config.limits.max_upstream_response_bytes);
        sock.fd = fd;
        sock.source_port = bound.port;
        return;
    }
    return error.AddressInUse;
}

fn ensureAsyncUdpFamily(self: *RuntimeState, is_v4: bool) !void {
    const ready = if (is_v4) &self.async_udp_v4_ready else &self.async_udp_v6_ready;
    if (ready.*) return;
    const base: usize = if (is_v4) 0 else async_udp_sockets_per_family;
    const wildcard = if (is_v4) routes.IpAddress{ .v4 = @splat(0) } else routes.IpAddress{ .v6 = @splat(0) };
    for (0..async_udp_sockets_per_family) |offset| {
        const index = base + offset;
        const sock = &self.async_udp_sockets[index];
        if (sock.fd < 0) try bindUpstreamUdpSocket(self, wildcard, sock);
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

fn rejectAsyncUdp(self: *RuntimeState, reason: server.TransportFailure) server.ExchangeResult {
    self.upstream_udp_drops +|= 1;
    return .{ .failure = reason };
}

fn enqueueAsyncUdp(self: *RuntimeState, req: *const server.ExchangeRequest, deadline_ms: u64) server.ExchangeResult {
    if (!upstream.isLanAddress(server.toTypesIp(req.endpoint.address))) return rejectAsyncUdp(self, .wrong_peer);
    const question = wire.queryQuestion(req.query) catch return rejectAsyncUdp(self, .malformed_response);
    var slot_index: ?usize = null;
    var occupied: [async_udp_socket_count]bool = @splat(false);
    for (&self.async_udp_attempts, 0..) |*attempt, index| {
        if (!attempt.active and attempt.send_slot == null) {
            if (slot_index == null) slot_index = index;
            continue;
        }
        if (attempt.token == req.attempt_id) return rejectAsyncUdp(self, .io_error);
        if (attempt.upstream_id == req.upstream_id) occupied[attempt.socket_index] = true;
    }
    const index = slot_index orelse return rejectAsyncUdp(self, .io_error);
    const is_v4 = req.endpoint.address == .v4;
    ensureAsyncUdpFamily(self, is_v4) catch return rejectAsyncUdp(self, .io_error);
    const now_ms = self.receiver.clock.nowMs();
    if (now_ms < req.now_ms or now_ms >= deadline_ms) return rejectAsyncUdp(self, .timeout);

    // The service's independently secure port draw selects the first socket.
    // Report the actual bound port, not the draw, to the transaction owner.
    const base: usize = if (is_v4) 0 else async_udp_sockets_per_family;
    const window = now_ms / @max(self.config.limits.upstream_timeout_ms, self.config.limits.enrichment_timeout_ms);
    const socket_index = for (0..async_udp_sockets_per_family) |offset| {
        const i = base + (@as(usize, req.source_port) + offset) % async_udp_sockets_per_family;
        const sock = &self.async_udp_sockets[i];
        if (occupied[i] or sock.recv_slot == null) continue;
        if (sock.reserveId(req.upstream_id, window)) break i;
    } else return rejectAsyncUdp(self, .io_error);
    const sock = &self.async_udp_sockets[socket_index];

    var target: linux.sockaddr.storage = undefined;
    const target_len = setSockaddr(req.endpoint.address, req.endpoint.port, &target);
    // IoService copies both the stack sockaddr and the borrowed query.
    const attempt = &self.async_udp_attempts[index];
    attempt.* = .{
        .active = true,
        .token = req.attempt_id,
        .socket_index = socket_index,
        .upstream_id = req.upstream_id,
        .endpoint = req.endpoint,
        .question = question,
        .started_at_ms = req.now_ms,
        .deadline_ms = deadline_ms,
        .response_cap = req.response_capacity,
        .query_len = req.query.len,
        .send_slot = null,
    };
    const send_slot = self.receiver.submit(.{
        .op = .sendto,
        .fd = sock.fd,
        .buffer = @constCast(req.query),
        .addr = std.mem.asBytes(&target)[0..target_len],
        .tag = async_udp_send_tag_bit | index,
        .deadline_mono_ms = deadline_ms,
    }) catch {
        attempt.* = .{};
        return rejectAsyncUdp(self, .io_error);
    };
    attempt.send_slot = send_slot;
    return .{ .pending = .{ .token = req.attempt_id, .source_port = sock.source_port, .sent = false } };
}

fn deliverAsyncUdp(self: *RuntimeState, attempt: *AsyncUdpAttempt, len: usize, received_at_ms: u64) void {
    const sock = &self.async_udp_sockets[attempt.socket_index];
    const token = attempt.token;
    attempt.active = false;
    attempt.token = 0;
    _ = self.service.deliverUpstream(token, .{
        .peer_address = attempt.endpoint.address,
        .peer_port = attempt.endpoint.port,
        .transport = .udp,
        .source_port = sock.source_port,
        .received_at_ms = received_at_ms,
    }, sock.buffer[0..len]);
}

fn handleAsyncUdpSend(self: *RuntimeState, completion: *const home_io.Completion) void {
    const index = completion.tag & ~async_udp_send_tag_bit;
    if (index >= self.async_udp_attempts.len) return;
    const attempt = &self.async_udp_attempts[index];
    const pending_slot = attempt.send_slot orelse return;
    if (!pending_slot.eql(completion.slot)) return;
    attempt.send_slot = null;
    if (completion.result == .ok) self.service.noteUpstreamSent(attempt.token);
    if (!attempt.active) return;
    const sock = &self.async_udp_sockets[attempt.socket_index];
    const early = if (sock.early != null and sock.early.?.index == index) sock.early else null;
    if (early != null) sock.early = null;
    const failure: ?server.TransportFailure = switch (completion.result) {
        .ok => |sent| if (sent == attempt.query_len) null else .ambiguous_write,
        .timeout => .timeout,
        .cancelled => .canceled,
        .err => .io_error,
        .fd => unreachable,
    };
    if (failure) |reason| {
        self.upstream_udp_drops +|= 1;
        const token = attempt.token;
        attempt.active = false;
        attempt.token = 0;
        _ = self.service.deliverUpstreamFailure(token, reason);
    } else if (early) |packet| {
        if (self.receiver.clock.nowMs() < attempt.deadline_ms) {
            deliverAsyncUdp(self, attempt, packet.len, packet.received_at_ms);
        } else {
            self.upstream_udp_drops +|= 1;
        }
    }
}

fn handleAsyncUdpRecv(self: *RuntimeState, completion: *const home_io.Completion, draining: bool) void {
    const socket_index = completion.tag & ~async_udp_recv_tag_bit;
    if (socket_index >= self.async_udp_sockets.len) return;
    const sock = &self.async_udp_sockets[socket_index];
    const slot = sock.recv_slot orelse return;
    if (!slot.eql(completion.slot)) return;
    sock.recv_slot = null;
    if (draining) return;
    defer armAsyncUdpSocket(self, socket_index) catch {
        self.upstream_udp_drops +|= 1;
    };
    const received = switch (completion.result) {
        .ok => |len| len,
        .cancelled, .timeout => return,
        else => {
            self.upstream_udp_drops +|= 1;
            return;
        },
    };
    const received_at_ms = self.receiver.clock.nowMs();
    if (received >= wire.header_len and received <= sock.buffer.len and completion.peer_len <= completion.peer.len) {
        if (decodeSockaddr(@ptrCast(&completion.peer), completion.peer_len)) |peer| {
            const bytes = sock.buffer[0..received];
            const id = std.mem.readInt(u16, bytes[0..2], .big);
            for (&self.async_udp_attempts, 0..) |*attempt, index| {
                if (!attempt.active or attempt.socket_index != socket_index or attempt.upstream_id != id) continue;
                if (received_at_ms < attempt.started_at_ms or received_at_ms >= attempt.deadline_ms or received > attempt.response_cap) break;
                upstream.validatePeer(server.toTypesIp(attempt.endpoint.address), attempt.endpoint.port, server.toTypesIp(peer.address), peer.port) catch break;
                if (!upstream.matchesUdpResponse(bytes, attempt.upstream_id, &attempt.question)) break;
                if (attempt.send_slot != null) {
                    // CQEs may arrive out of order. Keep the receive buffer
                    // unarmed until the original send's final CQE confirms it.
                    sock.early = .{ .index = index, .len = received, .received_at_ms = received_at_ms };
                } else {
                    deliverAsyncUdp(self, attempt, received, received_at_ms);
                }
                return;
            }
        }
    }
    self.upstream_udp_drops +|= 1;
}

fn cancelAsyncUdpAttempt(self: *RuntimeState, index: usize) void {
    const attempt = &self.async_udp_attempts[index];
    const sock = &self.async_udp_sockets[attempt.socket_index];
    if (sock.early != null and sock.early.?.index == index) sock.early = null;
    attempt.active = false;
    // Keep the slot occupied until the original send completes, including
    // when the completion has already left the kernel's submission queue.
    if (attempt.send_slot) |slot| self.receiver.cancel(slot) catch |err| switch (err) {
        error.NotFound => {},
        error.ShuttingDown => unreachable,
    };
}

fn hasPendingUdpSends(self: *const RuntimeState) bool {
    for (&self.async_udp_attempts) |*attempt| if (attempt.send_slot != null) return true;
    return false;
}

fn expireAsyncUdpAttempts(self: *RuntimeState, now_ms: u64) u64 {
    var nearest: u64 = std.math.maxInt(u64);
    for (&self.async_udp_attempts, 0..) |*attempt, index| {
        if (!attempt.active) continue;
        if (now_ms < attempt.deadline_ms) {
            nearest = @min(nearest, attempt.deadline_ms);
            continue;
        }
        const token = attempt.token;
        const failure: server.TransportFailure = if (attempt.send_slot != null) .ambiguous_write else .timeout;
        cancelAsyncUdpAttempt(self, index);
        _ = self.service.deliverUpstreamFailure(token, failure);
    }
    return nearest;
}

fn realUpstreamCancel(ptr: ?*anyopaque, endpoint: routes.Endpoint, token: u64) void {
    const self: *RuntimeState = @ptrCast(@alignCast(ptr.?));
    for (&self.async_udp_attempts, 0..) |*attempt, index| {
        if (attempt.active and attempt.token == token and attempt.endpoint.eql(endpoint)) {
            cancelAsyncUdpAttempt(self, index);
            return;
        }
    }
    if (self.upstream_pool) |pool| pool.cancel(endpoint, token);
}

fn transportEndpoint(endpoint: routes.Endpoint, transport: types.Transport, name: []const u8) upstream.EndpointConfig {
    return .{
        .id = 1,
        .scope = if (transport.isEncrypted()) .public_recursive else .lan_router,
        .transport = transport,
        .bootstrap = .{ .address = server.toTypesIp(endpoint.address), .port = endpoint.port },
        .tls = if (transport.isEncrypted()) .{ .server_name = name, .trust_anchor_id = upstream.system_trust_anchor_id } else null,
    };
}

fn realUpstreamExchange(ptr: ?*anyopaque, req: *const server.ExchangeRequest) server.ExchangeResult {
    const state: *RuntimeState = @ptrCast(@alignCast(ptr orelse return .{ .failure = .tls_unavailable }));
    if (state.entropy_failed) {
        state.entropy_failed = false;
        return if (req.transport == .udp) rejectAsyncUdp(state, .io_error) else .{ .failure = .io_error };
    }
    if (req.transport == .doq) return .{ .failure = .unsupported_transport };
    if (req.attempt_id == 0 or req.view_id == types.view_unknown or req.endpoint.port == 0 or req.source_port < 1024 or
        req.query.len < wire.header_len or req.query.len > upstream.max_query_wire_len or
        std.mem.readInt(u16, req.query[0..2], .big) != req.upstream_id or
        req.response_capacity < wire.header_len or req.response_capacity > state.config.limits.max_upstream_response_bytes)
        return .{ .failure = .malformed_response };
    const deadline_ms = req.now_ms +| req.timeout_ms;
    const now_ms = state.receiver.clock.nowMs();
    if (now_ms < req.now_ms or now_ms >= deadline_ms) return .{ .failure = .timeout };
    const encrypted = req.transport.isEncrypted();
    if (!encrypted and req.tls_server_name.len != 0) return .{ .failure = .wrong_transport };
    if (req.transport == .udp) return enqueueAsyncUdp(state, req, deadline_ms);
    if (req.tls_server_name.len > server.max_tls_name) return .{ .failure = .wrong_transport };
    const endpoint = transportEndpoint(req.endpoint, req.transport, req.tls_server_name);
    upstream.validateEndpoint(&endpoint, .{}) catch return .{ .failure = .wrong_peer };
    _ = wire.queryQuestion(req.query) catch return .{ .failure = .malformed_response };
    state.ensureSystemForTransport(encrypted) catch return .{ .failure = if (encrypted) .tls_unavailable else .io_error };
    if (state.upstream_pool == null) {
        state.upstream_pool = UpstreamPool.create(state) catch return .{ .failure = .io_error };
    }
    const job = state.allocator.create(UpstreamJob) catch return .{ .failure = .io_error };
    // UDP goes through enqueueAsyncUdp. Both worker transports (TCP and DoT) are framed.
    const prefix = wire.tcp_length_prefix_len;
    job.* = .{
        .token = req.attempt_id,
        .endpoint = req.endpoint,
        .transport = req.transport,
        .tls_name_len = @intCast(req.tls_server_name.len),
        .payload_len = prefix + req.query.len,
        .upstream_id = req.upstream_id,
        .source_port = req.source_port,
        .started_at_ms = req.now_ms,
        .deadline_ms = deadline_ms,
        .response_cap = req.response_capacity,
    };
    @memcpy(job.tls_name[0..job.tls_name_len], req.tls_server_name);
    job.payload[0..prefix].* = wire.tcpLengthPrefix(@intCast(req.query.len));
    @memcpy(job.payload[prefix..job.payload_len], req.query);
    if (!state.upstream_pool.?.enqueue(job)) {
        state.allocator.destroy(job);
        return .{ .failure = .io_error };
    }
    return .{ .pending = .{ .token = req.attempt_id, .sent = false } };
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

// The service releases reply.bytes when the sink returns. Keep one stable
// buffer per reply credit for classic DNS; larger EDNS replies use IoService's
// owned copy. Disjoint free lists keep a delayed fanout from starving hits.
const UdpReplySlot = struct {
    next_free: usize,
    send_slot: home_io.Slot,
    len: usize,
    bytes: [wire.default_udp_payload_size]u8,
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
    // Two rolling windows prevent a delayed or duplicate reply from being
    // attributed to a new transaction on the same socket, even for the same
    // peer and question. A window spans the longest configured UDP attempt.
    const IdWindow = struct {
        number: u64 = 0,
        ids: std.StaticBitSet(1 << 16) = .empty,
    };
    fd: i32 = -1,
    source_port: u16 = 0,
    buffer: []u8 = &.{},
    recv_slot: ?home_io.Slot = null,
    early: ?struct { index: usize, len: usize, received_at_ms: u64 } = null,

    recent: [2]IdWindow = @splat(.{}),

    fn reserveId(self: *AsyncUdpSocket, id: u16, number: u64) bool {
        const current: usize = @intCast(number % 2);
        const previous = &self.recent[1 - current];
        if (previous.number +| 1 == number and previous.ids.isSet(id)) return false;
        const window = &self.recent[current];
        if (window.number != number) window.* = .{ .number = number };
        if (window.ids.isSet(id)) return false;
        window.ids.set(id);
        return true;
    }
};

const AsyncUdpAttempt = struct {
    active: bool = false,
    token: u64 = 0,
    socket_index: usize = 0,
    upstream_id: u16 = 0,
    endpoint: routes.Endpoint = .{},
    question: wire.Question = undefined,
    started_at_ms: u64 = 0,
    deadline_ms: u64 = 0,
    response_cap: usize = 0,
    query_len: usize = 0,
    send_slot: ?home_io.Slot = null,
};

const UpstreamJob = struct {
    token: u64,
    endpoint: routes.Endpoint,
    transport: types.Transport,
    tls_name: [server.max_tls_name]u8 = @splat(0),
    tls_name_len: u8 = 0,
    payload: [upstream.max_query_wire_len + wire.tcp_length_prefix_len]u8 = undefined,
    payload_len: usize,
    upstream_id: u16,
    source_port: u16,
    started_at_ms: u64,
    deadline_ms: u64,
    response_cap: usize,
    cancel_flag: upstream.CancelFlag = .init(false),
    interrupt: upstream.StreamInterrupt = .{},

    fn cancel(self: *UpstreamJob, io: std.Io) void {
        self.interrupt.cancel(io, &self.cancel_flag);
    }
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
    sent: bool,
    canceled: bool = false,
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

// IoService probes blocking pipe reads and their cancellation. Use separate
// ends so the worker and signal handler can write without blocking, while
// an empty io_uring read waits for readiness instead of returning EAGAIN.
const ReceiverWake = struct {
    read_fd: i32,
    write_fd: i32,
    slot: ?home_io.Slot = null,
    bytes: [upstream_completion_capacity]u8 = undefined,

    fn init() !ReceiverWake {
        var fds: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })) != .SUCCESS) return error.WakeFailed;
        const wake = ReceiverWake{ .read_fd = fds[0], .write_fd = fds[1] };
        errdefer wake.close();
        const nonblock: u32 = @bitCast(linux.O{ .NONBLOCK = true });
        if (linux.errno(linux.fcntl(wake.write_fd, linux.F.SETFL, nonblock)) != .SUCCESS) return error.WakeFailed;
        return wake;
    }

    fn close(self: *const ReceiverWake) void {
        _ = linux.close(self.write_fd);
        _ = linux.close(self.read_fd);
    }

    fn arm(self: *ReceiverWake, receiver: *home_io.IoService) !void {
        if (self.slot != null) return;
        self.slot = try receiver.submit(.{
            .op = .read,
            .fd = self.read_fd,
            .buffer = &self.bytes,
            .borrow_buffer = true,
            .priority = .control,
        });
    }
};

fn notifyReceiver(fd: i32) bool {
    while (true) switch (linux.errno(linux.write(fd, "\x01", 1))) {
        .SUCCESS, .AGAIN => return true, // A full pipe already has a wake pending.
        .INTR => continue,
        else => return false,
    };
}

const UpstreamPool = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    trust_anchor_id: []const u8,
    ca_bundle: *std.crypto.Certificate.Bundle,
    ca_lock: *std.Io.RwLock,
    wake_fd: i32,
    wake_failed: bool = false,
    mutex: std.Io.Mutex = .init,
    jobs_ready: std.Io.Condition = .init,
    completion_space: std.Io.Condition = .init,
    jobs: [upstream_job_capacity]?*UpstreamJob = @splat(null),
    jobs_head: usize = 0,
    jobs_len: usize = 0,
    // The pool mutex guards the queue-to-worker handoff and every lookup
    // by token. Workers alone detach and close streams, then free their job.
    running: [upstream_worker_count]?*UpstreamJob = @splat(null),
    // At shutdown the completion queue may be full. Each worker can still
    // finish at most one running submission before it joins.
    shutdown_sends: [upstream_worker_count]?u64 = @splat(null),
    completions: [upstream_completion_capacity]UpstreamCompletion = undefined,
    completions_head: usize = 0,
    completions_len: usize = 0,
    stopping: bool = false,
    threads: [upstream_worker_count]std.Thread = undefined,
    thread_count: usize = 0,

    fn allocate(state: *RuntimeState) !*UpstreamPool {
        const self = try state.allocator.create(UpstreamPool);
        self.* = .{
            .allocator = state.allocator,
            .io = state.io,
            .trust_anchor_id = upstream.system_trust_anchor_id,
            .ca_bundle = &state.ca_bundle,
            .ca_lock = &state.ca_lock,
            .wake_fd = state.wake.write_fd,
        };
        return self;
    }

    fn create(state: *RuntimeState) !*UpstreamPool {
        const self = try allocate(state);
        errdefer self.allocator.destroy(self);
        for (0..upstream_worker_count) |i| {
            self.threads[i] = std.Thread.spawn(.{ .stack_size = upstream.SystemTransport.worker_stack_size }, upstreamWorkerMain, .{ self, i }) catch {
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

    fn destroy(self: *UpstreamPool, service: *server.Service) void {
        self.mutex.lockUncancelable(self.io);
        self.stopping = true;
        for (self.jobs) |entry| if (entry) |job| job.cancel(self.io);
        for (self.running) |entry| if (entry) |job| job.cancel(self.io);
        self.jobs_ready.broadcast(self.io);
        self.completion_space.broadcast(self.io);
        self.mutex.unlock(self.io);
        for (self.threads[0..self.thread_count]) |thread| thread.join();
        for (self.shutdown_sends) |entry| if (entry) |token| service.noteUpstreamSent(token);
        for (self.jobs) |entry| if (entry) |job| self.allocator.destroy(job);
        for (0..self.completions_len) |i| {
            const index = (self.completions_head + i) % self.completions.len;
            const completion = &self.completions[index];
            if (completion.sent) service.noteUpstreamSent(completion.token);
            completion.deinit(self.allocator);
        }
        self.jobs_len = 0;
        self.completions_len = 0;
        const allocator = self.allocator;
        allocator.destroy(self);
    }

    fn cancel(self: *UpstreamPool, endpoint: routes.Endpoint, token: u64) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.jobs) |entry| {
            const job = entry orelse continue;
            if (job.token == token and job.endpoint.eql(endpoint)) return job.cancel(self.io);
        }
        for (self.running) |entry| {
            const job = entry orelse continue;
            if (job.token != token or !job.endpoint.eql(endpoint)) continue;
            job.cancel(self.io);
            self.completion_space.broadcast(self.io);
            return;
        }
        // A worker may already have handed off its result. Its submission
        // still counts, but the retired lookup must not receive the answer.
        for (0..self.completions_len) |i| {
            const completion = &self.completions[(self.completions_head + i) % self.completions.len];
            if (completion.token == token) {
                completion.canceled = true;
                return;
            }
        }
    }

    fn enqueue(self: *UpstreamPool, job: *UpstreamJob) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping or self.jobs_len == self.jobs.len) return false;
        const index = (self.jobs_head + self.jobs_len) % self.jobs.len;
        self.jobs[index] = job;
        self.jobs_len += 1;
        self.jobs_ready.signal(self.io);
        return true;
    }

    fn popJob(self: *UpstreamPool, worker: usize) ?*UpstreamJob {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (!self.stopping and self.jobs_len == 0) self.jobs_ready.waitUncancelable(self.io, &self.mutex);
        if (self.stopping or self.jobs_len == 0) return null;
        const job = self.jobs[self.jobs_head] orelse return null;
        self.jobs[self.jobs_head] = null;
        self.jobs_head = (self.jobs_head + 1) % self.jobs.len;
        self.jobs_len -= 1;
        self.running[worker] = job;
        return job;
    }

    fn pushCompletion(self: *UpstreamPool, worker: usize, completion: UpstreamCompletion) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const job = self.running[worker].?;
        defer self.running[worker] = null;
        while (!self.stopping and self.completions_len == self.completions.len and
            (completion.sent or !upstream.isCancelled(&job.cancel_flag)))
            self.completion_space.waitUncancelable(self.io, &self.mutex);
        if (self.stopping) {
            if (completion.sent) self.shutdown_sends[worker] = completion.token;
            return false;
        }
        const canceled = upstream.isCancelled(&job.cancel_flag);
        if (canceled and !completion.sent) return false;
        if (completion.result == .failure and completion.result.failure == .timeout) job.cancel(self.io);
        const index = (self.completions_head + self.completions_len) % self.completions.len;
        self.completions[index] = completion;
        self.completions[index].canceled = canceled;
        self.completions_len += 1;
        // Publish under the same mutex used by the final empty check. The
        // byte remains readable even if no receiver read is armed yet.
        if (self.completions_len == 1 and !notifyReceiver(self.wake_fd)) self.wake_failed = true;
        return true;
    }

    fn popCompletion(self: *UpstreamPool) error{WakeFailed}!?UpstreamCompletion {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.completions_len == 0) {
            // On a failed write the service timer still bounds the wait.
            // Drain the owned results before reporting the broken wake.
            if (self.wake_failed) return error.WakeFailed;
            return null;
        }
        const completion = self.completions[self.completions_head];
        self.completions_head = (self.completions_head + 1) % self.completions.len;
        self.completions_len -= 1;
        self.completion_space.broadcast(self.io);
        return completion;
    }
};

fn mapUpstreamFailure(err: anyerror) server.TransportFailure {
    return switch (err) {
        error.TlsTrustFailed => .tls_trust_failed,
        error.TlsHostnameMismatch => .tls_hostname_mismatch,
        error.TlsHandshakeFailed => .tls_unavailable,
        error.Timeout => .timeout,
        error.Unreachable => .@"unreachable",
        error.AmbiguousWrite => .ambiguous_write,
        error.WrongFamily => .wrong_family,
        error.WrongPeer => .wrong_peer,
        error.ConnectionReset, error.TransportFailure => .io_error,
        error.MalformedFrame, error.ResponseTooLarge => .malformed_response,
        error.Cancelled => .canceled,
        error.UnsupportedTransport => .unsupported_transport,
        else => .io_error,
    };
}

fn runUpstreamJob(pool: *UpstreamPool, system: *upstream.SystemTransport, job: *UpstreamJob, info: *upstream.ResponseInfo) !UpstreamResponse {
    if (upstream.isCancelled(&job.cancel_flag)) return error.Cancelled;
    const now_ms = realNowMs();
    if (now_ms < job.started_at_ms or now_ms >= job.deadline_ms) return error.Timeout;
    const prefix = wire.tcp_length_prefix_len;
    const response_buf = try pool.allocator.alloc(u8, job.response_cap + prefix);
    errdefer pool.allocator.free(response_buf);
    const endpoint_cfg = transportEndpoint(job.endpoint, job.transport, job.tls_name[0..job.tls_name_len]);
    // Queueing has already consumed part of the service's clipped budget.
    // Exactly one physical exchange; only Service can authorize another.
    const request = upstream.ExchangeRequest{
        .endpoint = endpoint_cfg,
        .transport = job.transport,
        .payload = job.payload[0..job.payload_len],
        .txid = job.upstream_id,
        .source_port = job.source_port,
        .started_at_ms = now_ms,
        .deadline_ms = job.deadline_ms,
        .timeout_ms = job.deadline_ms - now_ms,
        .cancel = &job.cancel_flag,
        .interrupt = &job.interrupt,
    };
    const received = system.exchange(&request, response_buf, info) catch |err| {
        if (info.submission == .ambiguous) return error.AmbiguousWrite;
        return err;
    };
    try upstream.validatePeer(endpoint_cfg.bootstrap.address.?, job.endpoint.port, info.from, info.port);
    if (info.source_port == 0) return error.WrongPeer;
    const received_at_ms = info.received_at_ms orelse return error.MalformedFrame;
    if (received_at_ms < now_ms or received_at_ms >= job.deadline_ms or received_at_ms > realNowMs()) return error.Timeout;
    if (info.truncated_by_buffer or received < prefix + wire.header_len or received > response_buf.len) return error.MalformedFrame;
    const message = response_buf[prefix..received];
    if (wire.tcpLengthFromPrefix(response_buf[0..prefix].*) != message.len) return error.MalformedFrame;
    if (std.mem.readInt(u16, message[0..2], .big) != job.upstream_id) return error.MalformedFrame;
    return .{
        .meta = .{
            .peer_address = job.endpoint.address,
            .peer_port = job.endpoint.port,
            .transport = job.transport,
            .tls_authenticated = job.transport.isEncrypted(),
            .source_port = info.source_port,
            .received_at_ms = received_at_ms,
            .ambiguous = info.submission == .ambiguous,
        },
        .buffer = response_buf,
        .offset = prefix,
        .len = message.len,
        .tls_name = job.tls_name,
        .tls_name_len = job.tls_name_len,
    };
}

fn upstreamWorkerMain(pool: *UpstreamPool, worker: usize) void {
    var system = upstream.SystemTransport.init(
        pool.io,
        pool.allocator,
        pool.trust_anchor_id,
        pool.ca_bundle,
        pool.ca_lock,
    );
    defer system.deinit();
    while (true) {
        const job = pool.popJob(worker) orelse break;
        defer pool.allocator.destroy(job);
        var info = upstream.ResponseInfo{};
        const result = runUpstreamJob(pool, &system, job, &info);
        var completion = UpstreamCompletion{
            .token = job.token,
            .sent = info.submission != .unsent,
            .result = if (result) |response|
                .{ .response = response }
            else |err|
                .{ .failure = mapUpstreamFailure(err) },
        };
        if (!pool.pushCompletion(worker, completion)) completion.deinit(pool.allocator);
    }
}

const LatencyReport = struct {
    output: std.Io.File.Atomic,
    recorder: server.timing.Recorder = .{},

    fn publish(self: *LatencyReport, io: std.Io) !void {
        var buffer: [2048]u8 = undefined;
        var out = self.output.file.writer(io, &buffer);
        try self.recorder.writeJson(&out.interface);
        try out.interface.flush();
        try self.output.file.sync(io);
        try self.output.replace(io);
    }
};

/// No query-path work. Copy only aggregate numbers from a closed statistics
/// window. A busy or unavailable writer skips a publication, not DNS traffic;
/// the next cumulative sample includes the intervening queries.
const DashboardCounters = struct {
    dir: std.Io.Dir,
    generation: [32]u8,
    next_ms: u64 = 1,
    writers: std.Io.Group = .init,
    busy: std.atomic.Value(bool) = .init(false),
    dropped: std.atomic.Value(u64) = .init(0),

    const Reading = struct { at: i64, queries: u64, served: u64, blocked: u64 };

    fn init(io: std.Io) !DashboardCounters {
        var id: [16]u8 = undefined;
        try io.randomSecure(&id);
        return .{
            .generation = std.fmt.bytesToHex(id, .lower),
            .dir = try std.Io.Dir.openDirAbsolute(io, "/run/dnsd-metrics", .{ .follow_symlinks = false }),
        };
    }

    fn offer(self: *DashboardCounters, io: std.Io, service: *const server.Service, at: i64) void {
        const totals = service.aggregator.global.toSnapshot();
        if (at <= 0 or !totals.exactReconciliation() or self.busy.swap(true, .acq_rel)) {
            _ = self.dropped.fetchAdd(1, .monotonic);
            return;
        }
        const reading = Reading{
            .at = at,
            .queries = totals.queries,
            .served = totals.forwarded + totals.cached + totals.local + totals.coalesced,
            .blocked = totals.blocked,
        };
        self.writers.concurrent(io, writeReading, .{ self, io, reading }) catch {
            _ = self.dropped.fetchAdd(1, .monotonic);
            self.busy.store(false, .release);
        };
    }

    fn writeReading(self: *DashboardCounters, io: std.Io, reading: Reading) void {
        defer self.busy.store(false, .release);
        self.publish(io, reading) catch {
            _ = self.dropped.fetchAdd(1, .monotonic);
        };
    }

    fn publish(self: *DashboardCounters, io: std.Io, reading: Reading) !void {
        var buf: [256]u8 = undefined;
        const json = try std.fmt.bufPrint(&buf,
            \\{{"generation":"{s}","at":{d},"queries":{d},"served":{d},"blocked":{d}}}
        , .{ self.generation, reading.at, reading.queries, reading.served, reading.blocked });
        var output = try self.dir.createFileAtomic(io, "counters.json", .{
            .replace = true,
            .permissions = .fromMode(0o640),
        });
        defer output.deinit(io);
        try output.file.writeStreamingAll(io, json);
        try output.replace(io);
    }
};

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
    entropy_failed: bool = false,
    ca_loaded: bool = false,
    config: server.Config,
    service: server.Service = undefined,
    service_ready: bool = false,
    latency_report: ?*LatencyReport = null,
    query_journal: ?QueryJournal = null,
    dashboard: ?DashboardCounters = null,
    listeners: [max_listener_specs]Listener = @splat(Listener{}),
    listener_count: usize = 0,
    connections: []TcpConnection = &.{},
    tcp_in_use: usize = 0, // Includes closing descriptors until final I/O retirement.
    receiver: home_io.IoService,
    wake: ReceiverWake,
    udp_buffer: []u8 = &.{},
    udp_tx: []UdpReplySlot = &.{},
    udp_tx_head: usize = 0,
    udp_pending_start: usize = 0,
    udp_pending_head: usize = 0,
    udp_replies: usize = 0,
    output_drops: u64 = 0,

    fn create(allocator: std.mem.Allocator, io: std.Io, config: server.Config, policy_rules: []const policy.RuleSpec, selected_ids: []const u16) !*RuntimeState {
        const self = try allocator.create(RuntimeState);
        // Reserve independent windows for receives and replies so output
        // backpressure cannot prevent listener rearming or TCP progress.
        const datagrams = selected_ids.len * config.limits.udp_batch_limit;
        // A single upstream completion can release multiple waiters, and
        // several completions may arrive together. Bound the extra window
        // by the receiver's upstream capacity, not by the listener batch.
        const deferred = @min(config.coalescer.max_pending * config.coalescer.max_waiters_per_lookup, async_udp_attempt_capacity);
        const capacity: u32 = @intCast(2 * datagrams + deferred + selected_ids.len + 2 * config.limits.max_connections +
            async_udp_socket_count + async_udp_attempt_capacity + 1); // One outstanding wake read.
        const max_buffer_bytes = @max(
            @max(config.limits.max_query_bytes, config.limits.max_udp_response_bytes),
            @max(config.limits.max_tcp_output_bytes, @max(tcp_read_bytes, config.limits.max_upstream_response_bytes)),
        );
        {
            errdefer allocator.destroy(self);
            const wake = try ReceiverWake.init();
            errdefer wake.close();
            self.* = .{
                .allocator = allocator,
                .io = io,
                .config = config,
                .wake = wake,
                .receiver = try home_io.IoService.init(allocator, .{
                    .max_inflight = capacity + 1,
                    .reserved_control = 1,
                    .max_completions = capacity,
                    .max_buffer_bytes = max_buffer_bytes,
                    .clock = .{ .context = self, .now_ms_fn = receiverClockNow },
                }),
            };
            for (&self.async_udp_sockets) |*sock| sock.* = .{};
            for (&self.async_udp_attempts) |*attempt| attempt.* = .{};
        }
        errdefer self.deinit();

        if (config.routes.public_upstream_set) try self.ensureUpstreamSystem();

        self.udp_buffer = try allocator.alloc(u8, datagrams * config.limits.max_query_bytes);
        self.udp_tx = try allocator.alloc(UdpReplySlot, datagrams + deferred);
        self.udp_pending_start = datagrams;
        self.udp_pending_head = datagrams;
        for (self.udp_tx, 0..) |*tx, i| tx.next_free = i + 1;
        self.udp_tx[datagrams - 1].next_free = self.udp_tx.len;
        self.connections = try allocator.alloc(TcpConnection, config.limits.max_connections);
        // Initialize every slot before any per-connection allocation can fail:
        // errdefer deinit walks the whole slice.
        for (self.connections) |*connection| connection.* = .{};
        for (self.connections) |*connection| {
            connection.out = try allocator.alloc(u8, config.limits.max_tcp_output_bytes);
        }

        const options = server.ServiceOptions{
            .clock = .{ .ptr = self, .now_fn = realClockNow },
            .transport = .{
                .ptr = self,
                .exchange_fn = realUpstreamExchange,
                .cancel_fn = realUpstreamCancel,
                .response_mode = .external_capacity,
            },
            .sink = .{ .ptr = self, .deliver_fn = realClientDeliver },
            .random = .{ .ptr = self, .fill_fn = realRandomFill },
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
                if (!validListenerAddress(slot.address)) return error.InvalidListenerAddress;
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

    fn enableLatencyReport(self: *RuntimeState, path: []const u8, config_path: []const u8, blocklist_path: ?[]const u8) !void {
        // Stage in the destination directory before binding. Do not truncate
        // a previous report, follow output symlinks or replace a startup input.
        const dir = std.Io.Dir.cwd();
        if (dir.statFile(self.io, path, .{ .follow_symlinks = false })) |existing| {
            if (existing.kind != .file or existing.inode == (try dir.statFile(self.io, config_path, .{})).inode)
                return error.InvalidLatencyReportPath;
            if (blocklist_path) |block_path| {
                if (existing.inode == (try dir.statFile(self.io, block_path, .{})).inode)
                    return error.InvalidLatencyReportPath;
            }
            try dir.access(self.io, path, .{ .write = true });
        } else |err| if (err != error.FileNotFound) return err;

        const report = try self.allocator.create(LatencyReport);
        errdefer self.allocator.destroy(report);
        report.* = .{ .output = try dir.createFileAtomic(self.io, path, .{
            .replace = true,
            .permissions = .fromMode(0o600),
        }) };
        self.latency_report = report;
        self.service.options.latency = &report.recorder;
        self.service.options.latency_clock = .{ .ptr = self, .now_fn = realNowNs };
    }

    fn enableQueryLog(self: *RuntimeState) void {
        self.query_journal = QueryJournal.init() catch {
            writeErr(self.io, "dnsd: warning: cannot create query journal socket; query logging disabled\n") catch {};
            return;
        };
        self.service.options.query_log = .{ .ptr = &self.query_journal.?, .emit_fn = QueryJournal.onQuery };
        self.service.options.latency_clock = .{ .ptr = self, .now_fn = realNowNs };
    }

    fn enableDashboard(self: *RuntimeState) void {
        self.dashboard = DashboardCounters.init(self.io) catch {
            writeErr(self.io, "dnsd: dashboard counters unavailable\n") catch {};
            return;
        };
    }

    fn deinit(self: *RuntimeState) void {
        if (self.service_ready) self.service.shutdown();
        if (self.dashboard) |*output| {
            output.writers.cancel(self.io);
            output.dir.close(self.io);
            const drops = output.dropped.load(.monotonic);
            if (drops != 0) errorText(self.io, "dnsd: dropped {d} counter snapshots\n", .{drops}) catch {};
        }
        // Stop and join blocking-upstream workers before tearing down the
        // shared CA bundle or runtime allocator.
        if (self.upstream_pool) |pool| {
            pool.destroy(&self.service);
            self.upstream_pool = null;
        }
        // Drain original operations, not just cancellation acknowledgements,
        // before closing descriptors or releasing any borrowed buffers.
        self.receiver.deinit();
        self.wake.close();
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
        if (self.udp_tx.len > 0) self.allocator.free(self.udp_tx);
        self.connections = &.{};
        self.udp_buffer = &.{};
        if (self.service_ready) self.service.deinit();
        self.service_ready = false;
        if (self.query_journal) |*journal| {
            journal.deinit();
            if (journal.dropped != 0) errorText(self.io, "dnsd: dropped {d} query journal entries\n", .{journal.dropped}) catch {};
        }
        if (self.latency_report) |report| {
            report.output.deinit(self.io);
            self.allocator.destroy(report);
        }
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
                .defer_recvfrom = true,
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

    fn recordDelivery(self: *const RuntimeState, recorder: *server.timing.Recorder) void {
        recorder.output_drops = self.output_drops +| self.service.output_drops;
        // After the bounded shutdown drain these could still complete or
        // be cancelled during teardown. They are not confirmed drops.
        recorder.pending_udp_replies = self.udp_replies;
    }

    fn queueUdpReply(self: *RuntimeState, reply: *const server.ClientReply) bool {
        const head = if (reply.from_pending) &self.udp_pending_head else &self.udp_tx_head;
        const index = head.*;
        if (index == self.udp_tx.len) return false;
        const listener = self.findListener(reply.listener_id) orelse return false;
        if (listener.udp_fd < 0 or reply.source_port == 0) return false;
        var target: linux.sockaddr.storage = undefined;
        const len = setSockaddr(reply.source, reply.source_port, &target);
        const tx = &self.udp_tx[index];
        const small = reply.bytes.len <= tx.bytes.len;
        const buffer = if (small) tx.bytes[0..reply.bytes.len] else @constCast(reply.bytes);
        if (small) @memcpy(buffer, reply.bytes);
        // IoService copies the stack address in both cases. Pop the credit
        // only after successful submission, and return it only on final CQE.
        tx.send_slot = self.receiver.submit(.{
            .op = .sendto,
            .fd = listener.udp_fd,
            .buffer = buffer,
            .borrow_buffer = small,
            .addr = std.mem.asBytes(&target)[0..len],
            .tag = index,
            .deadline_mono_ms = self.receiver.clock.nowMs() +| self.config.limits.max_total_lifetime_ms,
        }) catch return false;
        tx.len = buffer.len;
        head.* = tx.next_free;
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
        _ = self.service.cancelTag(appendConnectionToken(index, connection.generation));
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
    return bindSocket(address, port, if (stream) .listener_tcp else .listener_udp, backlog);
}

fn bindSocket(address: routes.IpAddress, port: u16, mode: enum { listener_tcp, listener_udp, upstream_udp }, backlog: usize) !i32 {
    const stream = mode == .listener_tcp;
    const kind: u32 = if (stream) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const rc = linux.socket(socketFamily(address), kind | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.BindFailed;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    var one: i32 = 1;
    const one_bytes = std.mem.asBytes(&one);
    if (mode != .upstream_udp and linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, one_bytes, one_bytes.len)) != .SUCCESS) return error.BindFailed;
    switch (address) {
        .v6 => {
            if (linux.errno(linux.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.V6ONLY, one_bytes, one_bytes.len)) != .SUCCESS) return error.BindFailed;
        },
        else => {},
    }
    var local: linux.sockaddr.storage = std.mem.zeroes(linux.sockaddr.storage);
    const local_len = setSockaddr(address, port, &local);
    switch (linux.errno(linux.bind(fd, @ptrCast(&local), local_len))) {
        .SUCCESS => {},
        .ADDRINUSE => return error.AddressInUse,
        else => return error.BindFailed,
    }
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
    self.tcp_in_use += 1;
    connection.listener_id = self.listeners[listener_index].id;
    connection.source = address.address;
    connection.source_port = address.port;
    connection.out_len = 0;
    connection.out_head = 0;
    connection.last_activity_ms = self.receiver.clock.nowMs();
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
    const now_ms = self.receiver.clock.nowMs();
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

const TcpProgress = struct {
    writing: bool = false,
    idle_deadline_ms: u64 = std.math.maxInt(u64),
};

fn driveTcp(self: *RuntimeState, now_ms: u64, draining: bool) !TcpProgress {
    if (self.tcp_in_use == 0) return .{};
    var progress = TcpProgress{};
    for (self.connections, 0..) |*connection, index| {
        if (connection.fd < 0) continue;
        const idle_deadline_ms = connection.last_activity_ms +| self.config.limits.tcp_idle_timeout_ms;
        if (!draining and (now_ms >= idle_deadline_ms or (connection.close_after_flush and connection.out_len == 0))) {
            self.closeConnection(index);
        }
        if (!connection.open) {
            if (connection.read_slot == null and connection.write_slot == null) {
                connection.retire();
                self.tcp_in_use -= 1;
            }
            continue;
        }
        progress.idle_deadline_ms = @min(progress.idle_deadline_ms, idle_deadline_ms);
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
        progress.writing = true;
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
    return progress;
}

fn pollReceiver(self: *RuntimeState, timeout_ms: i32, draining: bool) !void {
    var completions: [64]home_io.Completion = undefined;
    const count = try self.receiver.poll(&completions, timeout_ms);
    var wake_failed = false;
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
                    const tx = &self.udp_tx[completion.tag];
                    std.debug.assert(tx.send_slot.eql(completion.slot));
                    const head = if (completion.tag >= self.udp_pending_start) &self.udp_pending_head else &self.udp_tx_head;
                    tx.next_free = head.*;
                    head.* = completion.tag;
                    self.udp_replies -= 1;
                    if (completion.result != .ok or completion.result.ok != tx.len) self.output_drops +|= 1;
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
            .read, .write => {
                if (self.wake.slot != null and self.wake.slot.?.eql(completion.slot)) {
                    self.wake.slot = null;
                    wake_failed = completion.result != .ok or completion.result.ok == 0;
                } else {
                    completeTcp(self, completion, draining);
                }
            },
            .connect => unreachable,
        }
    }
    // Take ownership of all accepted fds before any fallible resubmission.
    if (draining) return;
    if (wake_failed) return error.WakeFailed;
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

fn drainUpstreamCompletions(self: *RuntimeState) !void {
    const pool = self.upstream_pool orelse return;
    while (try pool.popCompletion()) |completion_value| {
        var completion = completion_value;
        defer completion.deinit(self.allocator);
        if (completion.sent) self.service.noteUpstreamSent(completion.token);
        if (completion.canceled) continue;
        switch (completion.result) {
            .response => |response| {
                var meta = response.meta;
                meta.tls_server_name = response.tls_name[0..response.tls_name_len];
                _ = self.service.deliverUpstream(
                    completion.token,
                    meta,
                    response.buffer[response.offset .. response.offset + response.len],
                );
            },
            .failure => |failure| {
                _ = self.service.deliverUpstreamFailure(completion.token, failure);
            },
        }
    }
}

fn prepareReceiver(self: *RuntimeState) !i32 {
    // Drain before sleeping. If a producer races the empty check, either
    // the armed read completes or the next arm consumes its queued byte.
    try drainUpstreamCompletions(self);
    try self.wake.arm(&self.receiver);
    const now_ms = self.receiver.clock.nowMs();
    const udp_deadline = expireAsyncUdpAttempts(self, now_ms);
    self.service.tick();
    const tcp = try driveTcp(self, now_ms, false);
    self.service.advanceStatsWindowIfDue(now_ms);
    if (self.dashboard) |*output| {
        const closed = self.service.last_stats_window_end_ms;
        if (closed >= output.next_ms) {
            output.next_ms = closed +| 10_000;
            output.offer(self.io, &self.service, std.Io.Timestamp.now(self.io, .real).toMilliseconds());
        }
    }
    armPendingAsyncUdpSockets(self);

    // IoService additionally clips the wait to its own operation deadlines.
    // Never spin on an overdue stats window if publishing failed.
    const interval = self.config.stats_snapshot.interval_ms;
    const stats_deadline = self.service.last_stats_window_end_ms +| interval;
    const deadline = @min(
        self.service.nextDeadlineMs() orelse std.math.maxInt(u64),
        udp_deadline,
        tcp.idle_deadline_ms,
        if (stats_deadline > now_ms) stats_deadline else now_ms +| interval,
    );
    const before_poll = self.receiver.clock.nowMs();
    if (before_poll == std.math.maxInt(u64)) return error.ClockFailed;
    return @intCast(@min(std.math.maxInt(i32), deadline -| before_poll));
}

fn serveRuntime(self: *RuntimeState) !void {
    errdefer self.service.shutdown();
    while (!shutdown_requested.load(.acquire)) {
        const timeout_ms = try prepareReceiver(self);
        try pollReceiver(self, timeout_ms, false);
    }
    try drainUpstreamCompletions(self);
    self.service.shutdown();
    // Give queued replies a bounded opportunity to finish, without accepting
    // new requests. Receiver teardown cancels and drains any remaining I/O.
    const deadline = realNowMs() +| 100;
    while ((try driveTcp(self, realNowMs(), true)).writing or self.udp_replies != 0 or hasPendingUdpSends(self)) {
        const remaining = deadline -| realNowMs();
        if (remaining == 0) break;
        try pollReceiver(self, @intCast(remaining), true);
    }
}

fn runServe(
    allocator: std.mem.Allocator,
    io: std.Io,
    environ_map: *const std.process.Environ.Map,
    path: []const u8,
    selected_ids: []const u16,
    latency_report_path: ?[]const u8,
    query_log: bool,
    dashboard_counters: bool,
) !u8 {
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
    if (latency_report_path) |report_path| {
        state.enableLatencyReport(report_path, path, document.blocklist_path) catch |err| {
            try errorText(io, "dnsd: cannot open latency report: {s}\n", .{@errorName(err)});
            return 1;
        };
    }
    state.bindListeners() catch |err| {
        try errorText(io, "dnsd: listener startup failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    try state.wake.arm(&state.receiver);
    shutdown_wake_fd.store(state.wake.write_fd, .release);
    defer shutdown_wake_fd.store(-1, .release);
    installServeSignals();
    sendNotify(environ_map, "READY=1") catch |err| {
        try errorText(io, "dnsd: systemd readiness notification failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    if (query_log) state.enableQueryLog();
    if (dashboard_counters) state.enableDashboard();
    serveRuntime(state) catch |err| {
        try errorText(io, "dnsd: listener stopped: {s}\n", .{@errorName(err)});
        return 1;
    };
    if (state.latency_report) |report| {
        state.recordDelivery(&report.recorder);
        report.publish(io) catch |err| {
            try errorText(io, "dnsd: cannot write latency report: {s}\n", .{@errorName(err)});
            return 1;
        };
    }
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
    var latency_report_path: ?[]const u8 = null;
    var query_log = false;
    var dashboard_counters = false;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        if (std.mem.eql(u8, args[index], "--config")) {
            index += 1;
            continue;
        }
        if (std.mem.eql(u8, args[index], "--dashboard-counters")) {
            if (dashboard_counters) {
                try errorText(io, "dnsd: --dashboard-counters may be specified only once\n", .{});
                return 2;
            }
            dashboard_counters = true;
            continue;
        }
        if (std.mem.eql(u8, args[index], "--query-log")) {
            if (query_log) {
                try errorText(io, "dnsd: --query-log may be specified only once\n", .{});
                return 2;
            }
            query_log = true;
            continue;
        }
        if (std.mem.eql(u8, args[index], "--latency-report")) {
            if (latency_report_path != null or index + 1 >= args.len or args[index + 1].len == 0 or
                std.mem.startsWith(u8, args[index + 1], "--") or std.mem.endsWith(u8, args[index + 1], "/"))
            {
                try errorText(io, "dnsd: --latency-report requires one file path and may be specified only once\n", .{});
                return 2;
            }
            index += 1;
            latency_report_path = args[index];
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
    return runServe(allocator, io, environ_map, path, selected[0..selected_count], latency_report_path, query_log, dashboard_counters);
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
var shutdown_wake_fd = std.atomic.Value(i32).init(-1);

fn handleSignal(_: std.posix.SIG) callconv(.c) void {
    shutdown_requested.store(true, .release);
    // IoService retries interrupted waits; a signal can also land on a worker.
    const fd = shutdown_wake_fd.load(.acquire);
    if (fd >= 0) _ = notifyReceiver(fd);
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
    return testReceiverWithBatch(mock_io, 1);
}

fn testReceiverWithBatch(mock_io: bool, batch: usize) !*RuntimeState {
    var config = server.Config.init();
    config.limits = .{
        .udp_batch_limit = batch,
        .max_udp_response_bytes = 32 * 1024,
        .max_connections = 2,
        .max_connections_per_peer = 1,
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

const TestQueryPeer = struct {
    const header = "PRIORITY=6\nSYSLOG_IDENTIFIER=dnsd-query\nMESSAGE=origin=";

    fd: linux.fd_t,
    packet: [1024]u8 = undefined,

    fn init(journal: *QueryJournal) !TestQueryPeer {
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        // A private abstract address, left unbound until the receiver is ready.
        journal.address = std.mem.zeroes(linux.sockaddr.un);
        journal.address.family = linux.AF.UNIX;
        testing.io.random(journal.address.path[1..]);
        journal.address_len = @sizeOf(linux.sockaddr.un);
        return .{ .fd = @intCast(rc) };
    }

    fn bind(self: *const TestQueryPeer, journal: *const QueryJournal) !void {
        const rc = linux.bind(self.fd, @ptrCast(&journal.address), journal.address_len);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    }

    fn receive(self: *TestQueryPeer) ![]const u8 {
        const n = linux.recvfrom(self.fd, &self.packet, self.packet.len, linux.MSG.DONTWAIT | linux.MSG.TRUNC, null, null);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(n));
        try testing.expect(n <= self.packet.len);
        return self.packet[0..n];
    }
};

test "query journal emits readable info datagrams without injected fields" {
    var journal = try QueryJournal.init();
    defer journal.deinit();
    var peer = try TestQueryPeer.init(&journal);
    defer _ = linux.close(peer.fd);
    try peer.bind(&journal);

    var event = server.QueryEvent{
        .source = try routes.IpAddress.parse("192.0.2.7"),
        .origin_name = "kitchen.",
        .qtype = 28,
        .domain = "example.org.",
        .cache_hit = true,
        .elapsed_ns = 75_999,
        .outcome = .cached,
    };
    const tail = " cache=hit duration_us=75 outcome=cached\n";
    journal.emit(&event);
    try testing.expectEqualStrings(TestQueryPeer.header ++ "kitchen type=AAAA domain=example.org" ++ tail, try peer.receive());

    event.origin_name = "kitchen\tbad name\nPRIORITY=0";
    event.domain = "bad name\r\nMESSAGE=x\x00.";
    journal.emit(&event);
    const packet = try peer.receive();
    try testing.expect(std.mem.startsWith(u8, packet, TestQueryPeer.header));
    try testing.expect(std.mem.endsWith(u8, packet, tail));
    var names = std.mem.splitSequence(u8, packet[TestQueryPeer.header.len .. packet.len - tail.len], " type=AAAA domain=");
    for (0..2) |_| {
        const name = names.next() orelse return error.MissingName;
        try testing.expect(name.len != 0);
        for (name) |c| try testing.expect(c > ' ' and c != '=' and c != 0x7f);
    }
    try testing.expect(names.next() == null);

    event.origin_name = null;
    event.domain = ".";
    event.qtype = 65432;
    event.cache_hit = false;
    event.elapsed_ns = 999;
    event.outcome = .forwarded;
    journal.emit(&event);
    try testing.expectEqualStrings(TestQueryPeer.header ++ "192.0.2.7 type=TYPE65432 domain=. cache=miss duration_us=0 outcome=forwarded\n", try peer.receive());
    try testing.expectEqual(0, journal.dropped);
}

test "query journal counts drops without blocking and recovers after missing and busy receivers" {
    var journal = try QueryJournal.init();
    defer journal.deinit();
    var peer = try TestQueryPeer.init(&journal);
    defer _ = linux.close(peer.fd);

    // Fail before filling a blocking sender. Bound the queue even on hosts with a high max_dgram_qlen.
    const flags = linux.fcntl(journal.fd, linux.F.GETFL, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(flags));
    try testing.expect(flags & linux.SOCK.NONBLOCK != 0);
    try testing.expectEqual(linux.FD_CLOEXEC, linux.fcntl(journal.fd, linux.F.GETFD, 0));
    const size = std.mem.asBytes(&@as(i32, 4096));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setsockopt(journal.fd, linux.SOL.SOCKET, linux.SO.SNDBUF, size, size.len)));

    var event = server.QueryEvent{
        .source = try routes.IpAddress.parse("2001:db8::7"),
        .qtype = 1,
        .domain = "queued.test.",
        .cache_hit = false,
        .elapsed_ns = 12_000,
        .outcome = .local,
    };
    journal.emit(&event);
    try testing.expectEqual(1, journal.dropped);
    try peer.bind(&journal);
    const queued = for (0..64) |n| {
        journal.emit(&event);
        if (journal.dropped != 1) break n;
    } else return error.ExpectedBackpressure;
    try testing.expect(queued > 0);
    try testing.expectEqual(2, journal.dropped);
    for (0..queued) |_| _ = try peer.receive();

    event.domain = "resumed.test.";
    journal.emit(&event);
    try testing.expectEqualStrings(TestQueryPeer.header ++ "2001:db8:0:0:0:0:0:7 type=A domain=resumed.test cache=miss duration_us=12 outcome=local\n", try peer.receive());
    try testing.expectEqual(2, journal.dropped);
}

test "dashboard publishes only reconciled global DNS counters, never queries or upstream attempts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const state = try testReceiver(true);
    defer state.deinit();
    try testing.expect(state.dashboard == null);
    var output: DashboardCounters = .{ .dir = tmp.dir, .generation = @splat('a') };
    defer output.writers.cancel(testing.io);
    const global = &state.service.aggregator.global;
    global.addOutcomeCount(.forwarded, 4);
    global.addOutcomeCount(.cached, 3);
    global.addOutcome(.local);
    global.addOutcomeCount(.coalesced, 2);
    global.addOutcomeCount(.blocked, 5);
    global.addOutcome(.failed);
    global.addOutcome(.denied);
    global.addPhysicalSendCount(42);

    output.offer(testing.io, &state.service, 1700000012345);
    try output.writers.await(testing.io);
    const bytes = try tmp.dir.readFileAlloc(testing.io, "counters.json", testing.allocator, .limited(512));
    defer testing.allocator.free(bytes);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, bytes, .{});
    defer parsed.deinit();
    const fields = parsed.value.object;
    try testing.expectEqual(5, fields.count());
    try testing.expectEqualStrings(&output.generation, fields.get("generation").?.string);
    try testing.expectEqual(1700000012345, fields.get("at").?.integer);
    try testing.expectEqual(17, fields.get("queries").?.integer);
    try testing.expectEqual(10, fields.get("served").?.integer);
    try testing.expectEqual(5, fields.get("blocked").?.integer);

    // Neither an invalid clock nor saturation can replace a valid reading.
    output.offer(testing.io, &state.service, -1);
    global.addOutcomeCount(.blocked, std.math.maxInt(u64));
    output.offer(testing.io, &state.service, 1700000022345);
    try output.writers.await(testing.io);
    const retained = try tmp.dir.readFileAlloc(testing.io, "counters.json", testing.allocator, .limited(512));
    defer testing.allocator.free(retained);
    try testing.expectEqualStrings(bytes, retained);
}

test "dashboard uses closed stats windows, including idle zeros, and recovers after a failed write" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(testing.io, "counters.json", .default_dir);
    const state = try testReceiver(true);
    defer state.deinit();
    state.dashboard = .{ .dir = tmp.dir, .generation = @splat('b') };
    // The test owns tmp.dir; production opens its own handle.
    defer state.dashboard = null;
    const output = &state.dashboard.?;
    defer output.writers.cancel(testing.io);
    try state.receiver.testAdvanceClock(1_000);
    _ = try prepareReceiver(state);
    try output.writers.await(testing.io);
    try testing.expectEqual(1, output.dropped.load(.monotonic));
    try tmp.dir.deleteDir(testing.io, "counters.json");
    try state.receiver.testAdvanceClock(9_000);
    _ = try prepareReceiver(state);
    try output.writers.await(testing.io);
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(testing.io, "counters.json", .{}));
    try state.receiver.testAdvanceClock(1_000);
    _ = try prepareReceiver(state);
    try output.writers.await(testing.io);
    const bytes = try tmp.dir.readFileAlloc(testing.io, "counters.json", testing.allocator, .limited(512));
    defer testing.allocator.free(bytes);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, bytes, .{});
    defer parsed.deinit();
    try testing.expectEqual(0, parsed.value.object.get("queries").?.integer);
    try testing.expectEqualStrings(&output.generation, parsed.value.object.get("generation").?.string);
}

test "latency report rejects input paths and publishes only on successful shutdown" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(testing.io, &dir_buf)];
    var config_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var report_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const config_path = try std.fmt.bufPrint(&config_buf, "{s}/config.json", .{dir});
    const report_path = try std.fmt.bufPrint(&report_buf, "{s}/latency.json", .{dir});
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "config.json", .data = "{}" });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "latency.json", .data = "previous" });

    var config = server.Config.init();
    config.limits = .{ .udp_batch_limit = 1, .max_connections = 1, .max_connections_per_peer = 1 };
    try config.routes.addListener(1, loopback, 53);
    const state = try RuntimeState.create(testing.allocator, testing.io, config, &.{}, &.{1});
    defer state.deinit();
    try testing.expectError(error.InvalidLatencyReportPath, state.enableLatencyReport(config_path, config_path, null));
    try testing.expectError(error.InvalidLatencyReportPath, state.enableLatencyReport(report_path, config_path, report_path));
    try state.enableLatencyReport(report_path, config_path, null);
    const old = try tmp.dir.readFileAlloc(testing.io, "latency.json", testing.allocator, .limited(2048));
    defer testing.allocator.free(old);
    try testing.expectEqualStrings("previous", old);
    try testing.expectEqual(server.SubmitStatus.malformed, state.service.submit(.{ .source = loopback }));
    state.service.shutdown();
    try state.latency_report.?.publish(testing.io);
    const bytes = try tmp.dir.readFileAlloc(testing.io, "latency.json", testing.allocator, .limited(2048));
    defer testing.allocator.free(bytes);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, bytes, .{});
    defer parsed.deinit();
    const stages = parsed.value.object.get("stages").?.object;
    try testing.expectEqual(1, stages.get("total").?.object.get("count").?.integer);
    try testing.expectEqual(0, stages.get("decode").?.object.get("count").?.integer);
}

test "runtime accepts explicit global unicast listeners and rejects unspecified, multicast and broadcast addresses" {
    const ipv4 = routes.IpAddress{ .v4 = .{ 192, 0, 2, 10 } };
    const ipv6 = routes.IpAddress{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };
    var config = server.Config.init();
    config.limits = .{ .udp_batch_limit = 1, .max_connections = 1, .max_connections_per_peer = 1 };
    try config.routes.addListener(1, ipv4, 53);
    try config.routes.addListener(2, ipv6, 53);

    const state = try RuntimeState.create(testing.allocator, testing.io, config, &.{}, &.{ 1, 2 });
    defer state.deinit();
    try testing.expectEqual(2, state.listener_count);
    try testing.expect(state.listeners[0].address.eql(ipv4));
    try testing.expect(state.listeners[1].address.eql(ipv6));

    try testing.expect(!validListenerAddress(.{ .v4 = @splat(0) }));
    try testing.expect(!validListenerAddress(.{ .v6 = @splat(0) }));
    try testing.expect(!validListenerAddress(.{ .v4 = .{ 224, 0, 0, 1 } }));
    try testing.expect(!validListenerAddress(.{ .v6 = .{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }));
    try testing.expect(!validListenerAddress(.{ .v4 = .{ 192, 0, 2, 255 } }));
    try testing.expect(!validListenerAddress(.{ .v4 = @splat(255) }));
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
    var report: server.timing.Recorder = .{};
    state.recordDelivery(&report);
    try testing.expectEqual(1, report.output_drops);
    try testing.expectEqual(1, report.pending_udp_replies);
    try pollReceiver(state, 500, true);
    try testing.expectEqual(0, state.udp_replies);
    state.recordDelivery(&report);
    try testing.expectEqual(1, report.output_drops);
    try testing.expectEqual(0, report.pending_udp_replies);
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

test "UDP listener rearms across interleaved replies, send failure and shutdown" {
    const Client = struct {
        port: u16,
        query: []const u8,

        fn receive(self: @This(), state: *RuntimeState, tag: usize) !void {
            for (state.receiver.slots, 0..) |*slot, i| {
                if (slot.state != .active or slot.op != .recvfrom or slot.tag != tag) continue;
                var peer: linux.sockaddr.storage = undefined;
                const len = setSockaddr(loopback, self.port, &peer);
                return state.receiver.testComplete(.{ .index = @intCast(i), .generation = slot.generation }, .{
                    .datagram = .{ .data = self.query, .peer = std.mem.asBytes(&peer)[0..len] },
                });
            }
            return error.TestUnexpectedResult;
        }

        fn expectReply(self: @This(), state: *RuntimeState) !home_io.Slot {
            for (state.receiver.slots, 0..) |*slot, i| {
                if (slot.state != .active or slot.op != .sendto) continue;
                const peer = decodeSockaddr(@ptrCast(&slot.addr), slot.addr_len) orelse return error.TestUnexpectedResult;
                if (peer.port != self.port) continue;
                try testing.expect(peer.address.eql(loopback));
                // No trusted view: immediate REFUSED, echoing the ID and original question.
                try testing.expectEqual(self.query.len, slot.buffer.len);
                try testing.expectEqualSlices(u8, self.query[0..2], slot.buffer[0..2]);
                try testing.expectEqualSlices(u8, "\x81\x85", slot.buffer[2..4]);
                try testing.expectEqualSlices(u8, self.query[4..], slot.buffer[4..]);
                return .{ .index = @intCast(i), .generation = slot.generation };
            }
            return error.TestUnexpectedResult;
        }
    };
    const header = "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";
    const a = Client{ .port = 40_001, .query = "\x12\x34" ++ header ++ "\x01A\x00\x00\x01\x00\x01" };
    const b = Client{ .port = 40_002, .query = "\x56\x78" ++ header ++ "\x01b\x00\x00\x1c\x00\x01" };
    const c = Client{ .port = 40_003, .query = "\x9a\xbc" ++ header ++ "\x03New\x00\x00\x01\x00\x01" };
    const state = try testReceiverWithBatch(true, 2);
    defer state.deinit();
    _ = try prepareReceiver(state);
    try a.receive(state, 1);
    try b.receive(state, 0);
    try pollReceiver(state, 0, false);
    const first = try a.expectReply(state);
    const second = try b.expectReply(state);

    // Only the second credit returns. Reuse the first receive buffer while its send is live.
    try state.receiver.testComplete(second, .{ .err = .io });
    try c.receive(state, 1);
    try pollReceiver(state, 0, false);
    try testing.expectEqual(1, state.output_drops);
    try testing.expectEqual(2, state.udp_replies);
    try testing.expect(first.eql(try a.expectReply(state)));
    const third = try c.expectReply(state);

    state.service.shutdown();
    try state.receiver.testComplete(third, .{ .ok = c.query.len });
    try b.receive(state, 0);
    try state.receiver.testComplete(state.wake.slot.?, .{ .data = "w" });
    try a.receive(state, 1);
    try state.receiver.testComplete(first, .{ .ok = a.query.len });
    try pollReceiver(state, 0, true);
    try testing.expect(state.wake.slot == null);
    try testing.expectEqual(0, state.udp_replies);
    try testing.expectEqual(1, state.output_drops);
    try testing.expectEqual(1, state.receiver.activeCount()); // Only accept; no new receives or replies.
}

test "a pending UDP burst cannot consume the cache hit reply window" {
    const state = try testReceiver(true);
    defer state.deinit();
    var pending = testReply(53, "upstream");
    pending.from_pending = true;
    var hit = testReply(53, "cached");
    hit.outcome = .cached;
    // Both successful and failed upstream completions can fan out.
    for (0..state.config.coalescer.max_pending) |i| {
        pending.outcome = if (i % 2 == 0) .forwarded else .failed;
        try testing.expect(state.queueUdpReply(&pending));
    }
    try testing.expect(state.queueUdpReply(&hit));
    try testing.expect(!state.queueUdpReply(&hit));
    // Returning only a deferred credit must not release the live hit.
    const done = state.udp_tx[1].send_slot;
    try state.receiver.testComplete(done, .{ .ok = pending.bytes.len });
    try pollReceiver(state, 0, true);
    try testing.expect(!state.queueUdpReply(&hit));
    try testing.expectEqualStrings("cached", state.receiver.slots[state.udp_tx[0].send_slot.index].buffer);
    try state.receiver.testComplete(state.udp_tx[0].send_slot, .{ .ok = hit.bytes.len });
    try pollReceiver(state, 0, true);
    try testing.expect(state.queueUdpReply(&hit));
    try testing.expectEqual(0, state.output_drops);
}

test "UDP reply credits retire out of order across cancellation, late success and large replies" {
    const state = try testReceiverWithBatch(true, 2);
    defer state.deinit();
    var bytes: [wire.default_udp_payload_size + 1]u8 = @splat('a');
    var reply = testReply(53, bytes[0..wire.default_udp_payload_size]);
    const first = &state.udp_tx[state.udp_tx_head];
    try testing.expect(state.queueUdpReply(&reply));
    const pending = first.send_slot;
    try state.receiver.cancel(pending);

    @memset(&bytes, 'b');
    reply.bytes = &bytes;
    const second = &state.udp_tx[state.udp_tx_head];
    try testing.expect(state.queueUdpReply(&reply));
    @memset(&bytes, 'c');
    const staged = state.receiver.slots[second.send_slot.index].buffer;
    try testing.expectEqual(bytes.len, staged.len);
    try testing.expectEqual('b', staged[staged.len - 1]);
    try state.receiver.testComplete(second.send_slot, .{ .ok = bytes.len - 1 });
    try pollReceiver(state, 0, false);
    try testing.expectEqual(1, state.output_drops); // Short send.

    reply.bytes = "replacement";
    try testing.expect(state.queueUdpReply(&reply));
    const replacement = second.send_slot;
    try testing.expectEqualStrings(reply.bytes, state.receiver.slots[replacement.index].buffer);
    const borrowed = state.receiver.slots[pending.index].buffer;
    try testing.expect(borrowed.ptr == first.bytes[0..].ptr);
    try testing.expectEqual('a', borrowed[borrowed.len - 1]);
    try state.receiver.testComplete(pending, .{ .ok = borrowed.len });
    // The I/O slot can be free before the receiver sees the final completion.
    try testing.expect(!state.queueUdpReply(&reply));
    try pollReceiver(state, 0, true);
    try testing.expectEqual(1, state.output_drops);
    try testing.expectEqual(1, state.udp_replies);
    try state.receiver.testComplete(replacement, .cancelled);
    try pollReceiver(state, 0, true);
    try testing.expectEqual(2, state.output_drops);
    try testing.expectEqual(0, state.udp_replies);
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
    // Exercise wrap-around and backpressure with a tiny ring after normal
    // startup has validated and allocated full-capacity TCP output buffers.
    for (state.connections) |*connection| connection.out = try testing.allocator.realloc(connection.out, 8);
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
    try testing.expect((try driveTcp(state, state.receiver.clock.nowMs(), false)).writing);
    // Accept, receive, send, and two independent read/write pairs.
    try testing.expectEqual(7, state.receiver.activeCount());
    // Fill the remaining ring slots (upstream I/O and pending replies) and verify
    // the bounded window still fails closed with QueueFull, then release the
    // filler completions without rearming listener operations.
    const filler_slots = try testing.allocator.alloc(home_io.Slot, state.receiver.config.max_inflight);
    defer testing.allocator.free(filler_slots);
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
    _ = try driveTcp(state, state.receiver.clock.nowMs(), false);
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
    _ = try driveTcp(state, state.receiver.clock.nowMs(), false);
    try testing.expectError(error.TooManyConnections, testAccept(state));
    try state.receiver.testComplete(writing, .{ .ok = 3 });
    try pollReceiver(state, 0, false);
    _ = try driveTcp(state, state.receiver.clock.nowMs(), false);
    try testing.expectEqual(-1, first.fd);
    try testAccept(state);
    realClientDeliver(state, &reply);
    try testing.expectEqual(0, first.out_len);
}

test "async UDP upstream matches peer and transaction id, rearms, and reports send failure" {
    const state = try testReceiver(true);
    defer state.deinit();
    const endpoint = routes.Endpoint{ .address = .{ .v4 = .{ 192, 168, 1, 1 } }, .port = 53 };
    const query = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01X\x00\x00\x01\x00\x01";
    const response = "\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x00\x00\x01\x00\x01";
    const req = server.ExchangeRequest{
        .service = &state.service,
        .attempt_id = 42,
        .listener_id = null,
        .endpoint = endpoint,
        .transport = .udp,
        .view_id = 10,
        .now_ms = state.receiver.clock.nowMs(),
        .timeout_ms = 1000,
        .tls_server_name = "",
        .upstream_id = 0x1234,
        .source_port = 40_001,
        .query = query,
        .response_buf = &.{},
        .response_capacity = response.len,
    };
    var invalid = req;
    invalid.response_capacity = wire.header_len - 1;
    try testing.expectEqual(server.TransportFailure.malformed_response, realUpstreamExchange(state, &invalid).failure);
    invalid.response_capacity = wire.max_message_len + 1;
    try testing.expectEqual(server.TransportFailure.malformed_response, realUpstreamExchange(state, &invalid).failure);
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
    const local = try testLocalAddress(sock.fd);
    try testing.expect(sock.source_port != 0);
    try testing.expectEqual(std.mem.bigToNative(u16, local.port), result.pending.source_port.?);
    const first_recv_slot = sock.recv_slot orelse return error.TestUnexpectedResult;
    var peer_storage: linux.sockaddr.storage = undefined;
    // A valid but larger answer fits the shared socket, not this exchange.
    const larger = response[0..7] ++ "\x01" ++ response[8..] ++ "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\xc0\xa8\x01\x02";
    const peer_len = setSockaddr(endpoint.address, endpoint.port, &peer_storage);
    const peer_bytes = std.mem.asBytes(&peer_storage)[0..peer_len];
    const wrong_id = "\x99\x99" ++ response[2..];
    try state.receiver.testComplete(first_recv_slot, .{ .datagram = .{ .data = larger, .peer = peer_bytes } });
    try pollReceiver(state, 0, false);
    try testing.expect(attempt.active);
    try state.receiver.testComplete(sock.recv_slot.?, .{ .datagram = .{ .data = wrong_id, .peer = peer_bytes } });
    try pollReceiver(state, 0, false);
    try testing.expect(attempt.active);
    try testing.expectEqual(2, state.upstream_udp_drops);
    const second_recv_slot = sock.recv_slot orelse return error.TestUnexpectedResult;
    try testing.expect(!second_recv_slot.eql(first_recv_slot));

    const wrong_question = response[0..13] ++ "y" ++ response[14..];
    try state.receiver.testComplete(second_recv_slot, .{ .datagram = .{ .data = wrong_question, .peer = peer_bytes } });
    try pollReceiver(state, 0, false);
    try testing.expect(attempt.active);
    var wrong_peer: linux.sockaddr.storage = undefined;
    const wrong_len = setSockaddr(endpoint.address, 54, &wrong_peer);
    try state.receiver.testComplete(sock.recv_slot.?, .{ .datagram = .{ .data = response, .peer = std.mem.asBytes(&wrong_peer)[0..wrong_len] } });
    try pollReceiver(state, 0, false);
    try testing.expect(attempt.active);
    try state.receiver.testComplete(sock.recv_slot.?, .{ .datagram = .{ .data = query, .peer = peer_bytes } });
    try pollReceiver(state, 0, false);
    try testing.expect(attempt.active);
    try state.receiver.testComplete(sock.recv_slot.?, .{ .datagram = .{ .data = response, .peer = peer_bytes } });
    try pollReceiver(state, 0, false);
    try testing.expect(!attempt.active);
    try testing.expectEqual(5, state.upstream_udp_drops);
    try testing.expect(sock.recv_slot != null);

    var req2 = req;
    req2.attempt_id = 43;
    req2.upstream_id = 0x5678;
    req2.query = "\x56\x78" ++ query[2..];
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

    // Reusing the same secure draws must not accept a duplicate from the
    // original socket. Cancellation holds the send slot until its final CQE.
    var req3 = req;
    req3.attempt_id = 44;
    const result3 = realUpstreamExchange(state, &req3);
    try testing.expect(result3 == .pending);
    try testing.expect(result3.pending.source_port.? != result.pending.source_port.?);
    try state.receiver.testComplete(sock.recv_slot.?, .{ .datagram = .{ .data = response, .peer = peer_bytes } });
    try pollReceiver(state, 0, false);
    try testing.expect(attempt.active);
    const last_send = attempt.send_slot.?;
    state.service.options.transport.cancel(endpoint, 44);
    try testing.expect(!attempt.active);
    try testing.expect(attempt.send_slot.?.eql(last_send));
    try state.receiver.testComplete(last_send, .{ .ok = query.len });
    try pollReceiver(state, 0, false);
    try testing.expect(attempt.send_slot == null);

    req3.endpoint.address = .{ .v4 = .{ 198, 51, 100, 1 } };
    const active = state.receiver.activeCount();
    try testing.expect(realUpstreamExchange(state, &req3) == .failure);
    try testing.expectEqual(active, state.receiver.activeCount());

    // Queueing consumes the original budget. A valid early datagram must
    // not become a response if its send CQE arrives at the deadline.
    var delayed = req;
    delayed.attempt_id = 45;
    delayed.timeout_ms = 5;
    try state.receiver.testAdvanceClock(4);
    try testing.expect(realUpstreamExchange(state, &delayed) == .pending);
    const queued = for (&state.async_udp_attempts) |*candidate| {
        if (candidate.active and candidate.token == 45) break candidate;
    } else return error.TestUnexpectedResult;
    const pending_socket = &state.async_udp_sockets[queued.socket_index];
    try state.receiver.testComplete(pending_socket.recv_slot.?, .{ .datagram = .{ .data = response, .peer = peer_bytes } });
    try pollReceiver(state, 0, false);
    try testing.expect(queued.active);
    try state.receiver.testAdvanceClock(1);
    try state.receiver.testComplete(queued.send_slot.?, .{ .ok = query.len });
    try pollReceiver(state, 0, false);
    try testing.expect(queued.active);
    _ = expireAsyncUdpAttempts(state, state.receiver.clock.nowMs());
    try testing.expect(!queued.active);
    armPendingAsyncUdpSockets(state);
    try testing.expect(pending_socket.recv_slot != null);
}

test "idle receiver sleeps to the stats window, TCP idle time or UDP deadline and retires its wake on shutdown" {
    const state = try testReceiver(true);
    defer state.deinit();
    const interval: i32 = @intCast(state.config.stats_snapshot.interval_ms);
    try testing.expectEqual(interval, try prepareReceiver(state));
    const wake = state.wake.slot.?;
    try state.receiver.testAdvanceClock(7);
    try testing.expectEqual(interval - 7, try prepareReceiver(state));

    state.config.limits.tcp_idle_timeout_ms = 31;
    try testAccept(state);
    try testing.expectEqual(31, try prepareReceiver(state));
    const read_slot = state.connections[0].read_slot.?;
    state.async_udp_attempts[0] = .{ .active = true, .token = 17, .deadline_ms = 16 };
    try testing.expectEqual(9, try prepareReceiver(state));
    try state.receiver.testAdvanceClock(9);
    try testing.expectEqual(22, try prepareReceiver(state));
    try testing.expect(!state.async_udp_attempts[0].active);
    try state.receiver.testAdvanceClock(22);
    try testing.expectEqual(interval - 38, try prepareReceiver(state));
    try testing.expect(!state.connections[0].open);
    try state.receiver.testComplete(read_slot, .cancelled);
    try pollReceiver(state, 0, false);
    try state.receiver.testAdvanceClock(@intCast(interval - 38));
    try testing.expectEqual(interval, try prepareReceiver(state));
    try testing.expectEqual(-1, state.connections[0].fd);
    try testing.expect(wake.eql(state.wake.slot.?));

    try state.receiver.testComplete(wake, .{ .data = "w" });
    try pollReceiver(state, 0, false);
    try testing.expect(state.wake.slot == null);
    _ = try prepareReceiver(state);
    try testing.expect(!wake.eql(state.wake.slot.?));
    try state.receiver.testComplete(state.wake.slot.?, .cancelled);
    try pollReceiver(state, 0, true);
    try testing.expect(state.wake.slot == null);
    try testing.expectEqual(2, state.receiver.activeCount()); // Only the two listeners.
}

test "final worker answer between drain and sleep beats a 20 ms deadline without other traffic" {
    const Fixture = struct {
        now_ms: u64 = 1_000,
        replies: usize = 0,
        valid_answer: bool = false,

        fn now(ptr: *anyopaque) u64 {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            return self.now_ms;
        }

        fn exchange(ptr: ?*anyopaque, req: *const server.ExchangeRequest) server.ExchangeResult {
            if (req.response_buf.len != 0 or req.response_capacity != 512) return .{ .failure = .malformed_response };
            // Hold the first datagram for a synthetic TC reply. The service
            // then submits the stream retry to the real runtime queue.
            if (req.transport == .udp) return .{ .pending = .{} };
            return realUpstreamExchange(ptr, req);
        }

        fn deliver(ptr: ?*anyopaque, reply: *const server.ClientReply) void {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            self.replies += 1;
            self.valid_answer = reply.bytes.len >= wire.header_len and
                std.mem.eql(u8, reply.bytes[0..2], "\x12\x34") and
                reply.bytes[3] & 0x0f == 0 and reply.bytes[7] == 1 and
                std.mem.endsWith(u8, reply.bytes, "\xc0\xa8\x0a\x02");
        }
    };
    var config = server.Config.init();
    config.limits = .{ .max_connections = 1, .max_connections_per_peer = 1, .upstream_timeout_ms = 20, .max_upstream_response_bytes = 512 };
    try config.routes.addListener(1, loopback, 53);
    try config.routes.addView("home");
    try config.setViewId("home", 10);
    try config.routes.addTrustedPrefix("home", try routes.IpPrefix.parse("192.168.10.0/24"), null);
    try config.routes.importRevServerLine("home", "R10", "true,192.168.10.0/24,192.168.10.1,home.home.arpa");
    try config.routes.allowDestination("home", "R10");
    const query = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01x\x04home\x04home\x04arpa\x00\x00\x01\x00\x01";
    for ([_]home_io.BackendPreference{ .auto, .fallback }) |backend| {
        var fixture = Fixture{};
        const state = try RuntimeState.create(testing.allocator, testing.io, config, &.{}, &.{1});
        defer state.deinit();
        if (backend == .fallback) {
            var options = state.receiver.config;
            options.backend = .fallback;
            const receiver = try home_io.IoService.init(testing.allocator, options);
            state.receiver.deinit();
            state.receiver = receiver;
        }
        state.service.options.random = null; // Deterministic service IDs and ports.
        state.receiver.clock = .{ .context = &fixture, .now_ms_fn = Fixture.now };
        state.service.options.transport.exchange_fn = Fixture.exchange;
        state.service.options.sink = .{ .ptr = &fixture, .deliver_fn = Fixture.deliver };
        const pool = try UpstreamPool.allocate(state);
        state.upstream_pool = pool; // Drive the worker handoff synchronously.
        try testing.expectEqual(server.SubmitStatus.pending, state.service.submit(.{
            .listener_id = 1,
            .source = .{ .v4 = .{ 192, 168, 10, 50 } },
            .source_port = 41_000,
            .wire = query,
        }));
        const pending = for (state.service.pending) |*lookup| {
            if (lookup.active) break lookup;
        } else return error.TestUnexpectedResult;
        var truncated = query.*;
        std.mem.writeInt(u16, truncated[0..2], pending.upstream_id, .big);
        truncated[2] = 0x83;
        try testing.expect(state.service.deliverUpstream(pending.pending_token, .{
            .peer_address = pending.current_endpoint.address,
            .peer_port = pending.current_endpoint.port,
            .source_port = pending.source_port,
        }, &truncated));
        try testing.expectEqual(1, pool.jobs_len);
        const job = pool.popJob(0).?;
        defer {
            pool.running[0] = null;
            testing.allocator.destroy(job);
        }
        try testing.expectEqual(512, job.response_cap);
        const wait_ms = try prepareReceiver(state);
        try testing.expectEqual(20, wait_ms);
        const first_wake = state.wake.slot.?;
        fixture.now_ms += 19;
        const answer = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\xc0\xa8\x0a\x02";
        const frame = try testing.allocator.dupe(u8, "\x00\x00" ++ query ++ answer);
        frame[0..2].* = wire.tcpLengthPrefix(@intCast(frame.len - 2));
        std.mem.writeInt(u16, frame[2..4], job.upstream_id, .big);
        frame[4] = 0x81;
        frame[5] = 0x80;
        frame[9] = 1;
        try testing.expect(pool.pushCompletion(0, .{
            .token = job.token,
            .sent = true,
            .result = .{ .response = .{
                .meta = .{
                    .peer_address = job.endpoint.address,
                    .peer_port = job.endpoint.port,
                    .transport = .tcp,
                    .received_at_ms = fixture.now_ms,
                },
                .buffer = frame,
                .offset = 2,
                .len = frame.len - 2,
                .tls_name = job.tls_name,
                .tls_name_len = 0,
            } },
        }));
        try pollReceiver(state, wait_ms, false);
        try testing.expect(state.wake.slot == null);
        try drainUpstreamCompletions(state);
        try testing.expectEqual(1, fixture.replies);
        try testing.expect(fixture.valid_answer);
        try testing.expectEqual(2, state.service.physical_upstream_sends);

        // Two sent results race cancellation on opposite sides of the
        // handoff, after the drain but before rearm. Neither may be delivered.
        for ([_]u64{ 91, 92 }) |token| {
            const result = realUpstreamExchange(state, &.{
                .service = &state.service,
                .attempt_id = token,
                .listener_id = 1,
                .endpoint = job.endpoint,
                .transport = .tcp,
                .view_id = 10,
                .now_ms = fixture.now_ms,
                .timeout_ms = 20,
                .tls_server_name = "",
                .upstream_id = 0x1234,
                .source_port = 41_001,
                .query = query,
                .response_buf = &.{},
                .response_capacity = 512,
            });
            try testing.expect(result == .pending);
            const buffer = try testing.allocator.dupe(u8, &truncated);
            errdefer testing.allocator.free(buffer);
            const canceled = pool.popJob(1).?;
            defer testing.allocator.destroy(canceled);
            if (token == 91) realUpstreamCancel(state, job.endpoint, token);
            try testing.expect(pool.pushCompletion(1, .{
                .token = token,
                .sent = true,
                .result = .{ .response = .{
                    .meta = .{ .transport = .tcp },
                    .buffer = buffer,
                    .offset = 0,
                    .len = truncated.len,
                    .tls_name = canceled.tls_name,
                    .tls_name_len = 0,
                } },
            }));
            if (token == 92) realUpstreamCancel(state, job.endpoint, token);
        }
        _ = try prepareReceiver(state);
        try testing.expectEqual(0, pool.completions_len);
        try testing.expectEqual(0, state.service.integrity_rejections);
        try testing.expect(!first_wake.eql(state.wake.slot.?));
        try pollReceiver(state, wait_ms, false);
        try testing.expect(state.wake.slot == null);
        _ = try prepareReceiver(state);
        const armed = state.wake.slot.?;
        try pollReceiver(state, 0, false);
        try testing.expect(armed.eql(state.wake.slot.?));
        try testing.expectEqual(1, fixture.replies);
        // Leave the borrowed read active for receiver shutdown to cancel.
    }
}

test "broken wake reports failure only after draining the accepted worker result" {
    const state = try testReceiver(true);
    defer state.deinit();
    const pool = try UpstreamPool.allocate(state);
    state.upstream_pool = pool;
    pool.wake_fd = -1; // Inject a failed notification without closing a borrowed descriptor.
    var job = UpstreamJob{
        .token = 71,
        .endpoint = .{ .address = .{ .v4 = .{ 192, 168, 1, 1 } }, .port = 53 },
        .transport = .tcp,
        .payload_len = 0,
        .upstream_id = 12,
        .source_port = 40_001,
        .started_at_ms = 0,
        .deadline_ms = 20,
        .response_cap = 512,
    };
    pool.running[0] = &job;
    try testing.expect(pool.pushCompletion(0, .{
        .token = job.token,
        .sent = false,
        .result = .{ .failure = .io_error },
    }));
    try testing.expectError(error.WakeFailed, prepareReceiver(state));
    try testing.expectEqual(0, pool.completions_len);
    try testing.expect(pool.running[0] == null);
}
