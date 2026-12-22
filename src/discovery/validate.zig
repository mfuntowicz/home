//! Network and pairing boundary validation (§5.3).
//!
//! Every destination check is fail-closed: unknown interfaces, ports,
//! protocols, public addresses and disallowed link-local/metadata targets are
//! rejected. Scoped multicast is permitted only for mDNS/SSDP discovery.
const std = @import("std");
const h = @import("home");
const normalize = @import("normalize.zig");

pub const Protocol = enum {
    mdns,
    ssdp,
    http,
    https,
    vendor_tcp,
    vendor_udp,
    ble,
    legacy_tcp,
    legacy_http,
};

pub const PortRange = struct {
    first: u16,
    last: u16,

    pub fn single(port: u16) PortRange {
        return .{ .first = port, .last = port };
    }

    pub fn contains(self: PortRange, port: u16) bool {
        return port >= self.first and port <= self.last;
    }
};

pub const LegacyOptIn = struct {
    explicit_local_opt_in: bool = false,
    restricted_iot_network: bool = false,
    visible_risk_indicator: bool = false,

    pub fn satisfied(self: LegacyOptIn) bool {
        return self.explicit_local_opt_in and self.restricted_iot_network and self.visible_risk_indicator;
    }
};

pub const Policy = struct {
    allowed_interfaces: []const h.Interface = &.{},
    allowed_ports: []const PortRange = &.{},
    allowed_protocols: []const Protocol = &.{},
    /// Scoped multicast is permitted only for mDNS/SSDP discovery targets
    /// when this explicit switch is enabled.
    allow_scoped_multicast_discovery: bool = false,
    /// Protocol-specific IPv6 link-local control peers require explicit
    /// permission and a matching scope ID.
    allow_ipv6_link_local_peer: bool = false,
    is_lan_protocol: bool = true,
    legacy_unauthenticated: bool = false,
    legacy_opt_in: ?LegacyOptIn = null,

    pub fn legacyRiskRequired(self: Policy) bool {
        return self.legacy_unauthenticated;
    }

    pub fn allowsProtocol(self: Policy, protocol: Protocol) bool {
        for (self.allowed_protocols) |allowed| {
            if (allowed == protocol) return true;
        }
        return false;
    }

    pub fn allowsPort(self: Policy, port: u16) bool {
        if (self.allowed_ports.len == 0) return false;
        for (self.allowed_ports) |range| {
            if (range.contains(port)) return true;
        }
        return false;
    }
};

pub const Destination = struct {
    protocol: Protocol,
    interface: []const u8 = "",
    address: []const u8 = "",
    port: ?u16 = null,
    is_discovery: bool = false,
};

pub const Error = error{
    ProtocolNotAllowed,
    InterfaceNotAllowed,
    PortNotAllowed,
    AddressInvalid,
    LoopbackBlocked,
    LinkLocalBlocked,
    MetadataEndpointBlocked,
    MulticastControlBlocked,
    MulticastDiscoveryNotAllowed,
    DiscoveryTargetInvalid,
    UnspecifiedBlocked,
    BroadcastBlocked,
    PublicDestinationBlocked,
    ScopeRequired,
    ScopeMismatch,
    RedirectBlocked,
    FileUrlBlocked,
    InvalidUrl,
    UnsupportedScheme,
    InvalidHost,
    InvalidPort,
    HostnameNotAllowed,
    NotAHost,
    LegacyUnauthenticatedNotOptedIn,
    CredentialReuseUnverified,
    PeerNotResolved,
    OutOfMemory,
};

fn defaultPort(protocol: Protocol) ?u16 {
    return switch (protocol) {
        .mdns => 5353,
        .ssdp => 1900,
        .http => 80,
        .https => 443,
        else => null,
    };
}

fn interfaceEntry(policy: Policy, name: []const u8) ?h.Interface {
    if (name.len == 0) return null;
    for (policy.allowed_interfaces) |iface| {
        if (std.mem.eql(u8, iface.name, name)) return iface;
        if (iface.name.len == 0 and iface.index != 0) {
            var buffer: [16]u8 = undefined;
            const index_text = std.fmt.bufPrint(&buffer, "{d}", .{iface.index}) catch continue;
            if (std.mem.eql(u8, index_text, name)) return iface;
        }
    }
    return null;
}

fn scopeMatchesInterface(iface: h.Interface, scope: []const u8) bool {
    if (iface.name.len != 0 and std.mem.eql(u8, iface.name, scope)) return true;
    if (iface.index != 0) {
        var buffer: [16]u8 = undefined;
        const index_text = std.fmt.bufPrint(&buffer, "{d}", .{iface.index}) catch return false;
        if (std.mem.eql(u8, index_text, scope)) return true;
    }
    return false;
}

fn isMetadataIpv4(bytes: [4]u8) bool {
    // Cloud instance metadata services (all link-local or provider reserved).
    if (bytes[0] == 169 and bytes[1] == 254 and bytes[2] == 169 and bytes[3] == 254) return true;
    if (bytes[0] == 169 and bytes[1] == 254 and bytes[2] == 170 and bytes[3] == 2) return true;
    if (bytes[0] == 100 and bytes[1] == 100 and bytes[2] == 100 and bytes[3] == 200) return true;
    return false;
}

fn isMetadataIpv6(bytes: [16]u8) bool {
    const aws_imds = [_]u8{ 0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54 };
    if (std.mem.eql(u8, &bytes, &aws_imds)) return true;
    const aws_link_local = [_]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9, 0xfe };
    if (std.mem.eql(u8, &bytes, &aws_link_local)) return true;
    return false;
}

fn isMappedIpv4(bytes: [16]u8) ?[4]u8 {
    const prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (!std.mem.eql(u8, bytes[0..12], &prefix)) return null;
    return bytes[12..16].*;
}

fn ipv4IsNonPublic(bytes: [4]u8) bool {
    if (bytes[0] == 10) return true;
    if (bytes[0] == 172 and bytes[1] >= 16 and bytes[1] <= 31) return true;
    if (bytes[0] == 192 and bytes[1] == 168) return true;
    if (bytes[0] == 100 and bytes[1] >= 64 and bytes[1] <= 127) return true; // CGNAT
    if (bytes[0] == 169 and bytes[1] == 254) return true; // link-local, handled separately
    if (bytes[0] == 198 and (bytes[1] == 18 or bytes[1] == 19)) return true; // benchmark
    // RFC 5737 documentation ranges keep deterministic fixtures offline.
    if (bytes[0] == 192 and bytes[1] == 0 and bytes[2] == 2) return true;
    if (bytes[0] == 198 and bytes[1] == 51 and bytes[2] == 100) return true;
    if (bytes[0] == 203 and bytes[1] == 0 and bytes[2] == 113) return true;
    return false;
}

fn ipv6IsNonPublic(bytes: [16]u8) bool {
    if ((bytes[0] & 0xfe) == 0xfc) return true; // ULA fc00::/7
    if (bytes[0] == 0xfe and (bytes[1] & 0xc0) == 0x80) return true; // link-local
    if (bytes[0] == 0x20 and bytes[1] == 0x01 and bytes[2] == 0x0d and bytes[3] == 0xb8) return true; // docs
    return false;
}

fn checkLegacy(policy: Policy) Error!void {
    if (!policy.legacy_unauthenticated) return;
    const opt_in = policy.legacy_opt_in orelse return error.LegacyUnauthenticatedNotOptedIn;
    if (!opt_in.satisfied()) return error.LegacyUnauthenticatedNotOptedIn;
}

fn checkInterfaceProtocolPort(policy: Policy, interface: []const u8, protocol: Protocol, port: u16) Error!h.Interface {
    const iface = interfaceEntry(policy, interface) orelse return error.InterfaceNotAllowed;
    if (!policy.allowsProtocol(protocol)) return error.ProtocolNotAllowed;
    if (!policy.allowsPort(port)) return error.PortNotAllowed;
    return iface;
}

fn validateUnicast(parsed: normalize.ParsedAddress, destination: Destination, iface: h.Interface, policy: Policy) Error!void {
    if (parsed.kind == .ipv4) {
        try validateIpv4(parsed.ipv4Bytes(), destination, iface, policy);
        return;
    }
    const bytes = parsed.ipv6Bytes();
    if (isMappedIpv4(bytes)) |mapped| {
        if (parsed.scope != null) return error.ScopeMismatch;
        try validateIpv4(mapped, destination, iface, policy);
        return;
    }
    if (isMetadataIpv6(bytes)) return error.MetadataEndpointBlocked;
    if (parsed.loopback) return error.LoopbackBlocked;
    if (parsed.unspecified) return error.UnspecifiedBlocked;
    if (parsed.multicast) return error.MulticastControlBlocked;
    if (parsed.link_local) {
        if (!policy.allow_ipv6_link_local_peer) return error.LinkLocalBlocked;
        const scope = parsed.scope orelse return error.ScopeRequired;
        if (!scopeMatchesInterface(iface, scope)) return error.ScopeMismatch;
    } else if (parsed.scope != null) {
        return error.ScopeMismatch;
    }
    if (policy.is_lan_protocol and !ipv6IsNonPublic(bytes)) return error.PublicDestinationBlocked;
    try checkLegacy(policy);
}

fn validateIpv4(bytes: [4]u8, destination: Destination, iface: h.Interface, policy: Policy) Error!void {
    _ = destination;
    _ = iface;
    if (isMetadataIpv4(bytes)) return error.MetadataEndpointBlocked;
    if (bytes[0] == 127) return error.LoopbackBlocked;
    if (bytes[0] == 0 and bytes[1] == 0 and bytes[2] == 0 and bytes[3] == 0) return error.UnspecifiedBlocked;
    if (bytes[0] == 255 and bytes[1] == 255 and bytes[2] == 255 and bytes[3] == 255) return error.BroadcastBlocked;
    if (bytes[0] >= 224 and bytes[0] <= 239) return error.MulticastControlBlocked;
    if (bytes[0] == 169 and bytes[1] == 254) return error.LinkLocalBlocked;
    if (policy.is_lan_protocol and !ipv4IsNonPublic(bytes)) return error.PublicDestinationBlocked;
    try checkLegacy(policy);
}

fn validateDiscovery(parsed: normalize.ParsedAddress, destination: Destination, iface: h.Interface, policy: Policy) Error!void {
    if (destination.protocol != .mdns and destination.protocol != .ssdp) return error.ProtocolNotAllowed;
    if (!policy.allowsProtocol(destination.protocol)) return error.ProtocolNotAllowed;
    if (!parsed.multicast) {
        // Unicast discovery responses follow the unicast policy.
        const port = destination.port orelse defaultPort(destination.protocol) orelse return error.PortNotAllowed;
        if (!policy.allowsPort(port)) return error.PortNotAllowed;
        try validateUnicast(parsed, destination, iface, policy);
        return;
    }
    if (!policy.allow_scoped_multicast_discovery) return error.MulticastDiscoveryNotAllowed;
    const port = destination.port orelse defaultPort(destination.protocol) orelse return error.DiscoveryTargetInvalid;
    if (parsed.kind == .ipv4) {
        const bytes = parsed.ipv4Bytes();
        switch (destination.protocol) {
            .mdns => {
                if (!(bytes[0] == 224 and bytes[1] == 0 and bytes[2] == 0 and bytes[3] == 251) or port != 5353) {
                    return error.DiscoveryTargetInvalid;
                }
            },
            .ssdp => {
                if (!(bytes[0] == 239 and bytes[1] == 255 and bytes[2] == 255 and bytes[3] == 250) or port != 1900) {
                    return error.DiscoveryTargetInvalid;
                }
            },
            else => unreachable,
        }
        return;
    }
    // IPv6 scoped multicast must be link-local (ff02::/16) and carry a scope
    // that resolves to the allowed owner-selected interface.
    const bytes = parsed.ipv6Bytes();
    if (bytes[0] != 0xff or (bytes[1] & 0x0f) != 0x02) return error.DiscoveryTargetInvalid;
    const scope = parsed.scope orelse return error.ScopeRequired;
    if (!scopeMatchesInterface(iface, scope)) return error.ScopeMismatch;
    switch (destination.protocol) {
        .mdns => {
            const ff02_fb = [_]u8{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb };
            if (!std.mem.eql(u8, &bytes, &ff02_fb) or port != 5353) return error.DiscoveryTargetInvalid;
        },
        .ssdp => {
            const ff02_c = [_]u8{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c };
            if (!std.mem.eql(u8, &bytes, &ff02_c) or port != 1900) return error.DiscoveryTargetInvalid;
        },
        else => unreachable,
    }
}

/// Validate one destination against allowed interface, protocol/port policy
/// and unicast address ranges.
pub fn validateDestination(destination: Destination, policy: Policy) Error!void {
    const iface = interfaceEntry(policy, destination.interface) orelse return error.InterfaceNotAllowed;
    const parsed = normalize.parseAddress(destination.address) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.AddressInvalid,
    };
    if (destination.is_discovery) {
        return validateDiscovery(parsed, destination, iface, policy);
    }
    if (parsed.multicast) return error.MulticastControlBlocked;
    if (!policy.allowsProtocol(destination.protocol)) return error.ProtocolNotAllowed;
    const port = destination.port orelse defaultPort(destination.protocol) orelse return error.PortNotAllowed;
    if (!policy.allowsPort(port)) return error.PortNotAllowed;
    return validateUnicast(parsed, destination, iface, policy);
}

fn addressLiteralEql(a: []const u8, b: []const u8) bool {
    const pa = normalize.parseAddress(a) catch return false;
    const pb = normalize.parseAddress(b) catch return false;
    if (pa.kind != pb.kind) return false;
    if (!std.mem.eql(u8, &pa.bytes, &pb.bytes)) return false;
    if (pa.scope == null and pb.scope == null) return true;
    if (pa.scope == null or pb.scope == null) return false;
    return std.mem.eql(u8, pa.scope.?, pb.scope.?);
}

pub const ResolvedPeer = struct {
    interface: []const u8,
    protocol: Protocol,
    port: ?u16 = null,
    addresses: []const []const u8,
    connected_address: []const u8,
    is_discovery: bool = false,
};

/// Check every address returned by DNS resolution and the actual connected
/// peer against the same destination policy.
pub fn validateResolvedPeer(peer: ResolvedPeer, policy: Policy) Error!void {
    if (peer.addresses.len == 0) return error.PeerNotResolved;
    var connected_validated = false;
    for (peer.addresses) |address| {
        try validateDestination(.{
            .protocol = peer.protocol,
            .interface = peer.interface,
            .address = address,
            .port = peer.port,
            .is_discovery = peer.is_discovery,
        }, policy);
        if (std.mem.eql(u8, address, peer.connected_address) or addressLiteralEql(address, peer.connected_address)) {
            connected_validated = true;
        }
    }
    if (!connected_validated) return error.PeerNotResolved;
    try validateDestination(.{
        .protocol = peer.protocol,
        .interface = peer.interface,
        .address = peer.connected_address,
        .port = peer.port,
        .is_discovery = peer.is_discovery,
    }, policy);
}

/// LAN control requests must never follow redirects or contact file URLs.
pub fn validateNoRedirect(status: u16, location: ?[]const u8) Error!void {
    if (location) |raw| {
        const parsed = normalize.parseHttpLocation(raw) catch |err| switch (err) {
            error.InvalidUrl => return error.InvalidUrl,
            error.FileUrlBlocked => return error.FileUrlBlocked,
            error.UnsupportedScheme => return error.UnsupportedScheme,
            error.InvalidPort => return error.InvalidPort,
            error.InvalidHost => return error.InvalidHost,
        };
        _ = parsed;
        return error.RedirectBlocked;
    }
    if (status >= 300 and status < 400) return error.RedirectBlocked;
}

pub const SsdpLocation = struct {
    scheme: normalize.Scheme,
    address: []u8,
    port: u16,

    pub fn deinit(self: *SsdpLocation, allocator: std.mem.Allocator) void {
        allocator.free(self.address);
        self.address = &.{};
    }
};

/// Parse and validate an SSDP LOCATION URL. Hostnames are rejected because
/// LOCATION is untrusted and must not trigger DNS or HTTP before local review.
pub fn validateSsdpLocation(
    allocator: std.mem.Allocator,
    raw: []const u8,
    interface: []const u8,
    policy: Policy,
) Error!SsdpLocation {
    const location = normalize.parseHttpLocation(raw) catch |err| switch (err) {
        error.InvalidUrl => return error.InvalidUrl,
        error.FileUrlBlocked => return error.FileUrlBlocked,
        error.UnsupportedScheme => return error.UnsupportedScheme,
        error.InvalidPort => return error.InvalidPort,
        error.InvalidHost => return error.InvalidHost,
    };
    var literal_buffer: [normalize.max_address_bytes + normalize.max_scope_bytes + 8]u8 = undefined;
    const literal = normalize.hostLiteralBuffer(&literal_buffer, location.host, location.scope) catch return error.InvalidHost;
    _ = normalize.parseAddress(literal) catch return error.HostnameNotAllowed;
    const canonical = normalize.normalizeAddress(allocator, literal, null) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidScope => return error.InvalidHost,
        else => return error.AddressInvalid,
    };
    errdefer allocator.free(canonical);
    const protocol: Protocol = switch (location.scheme) {
        .http => .http,
        .https => .https,
    };
    const port = location.effectivePort();
    try validateDestination(.{
        .protocol = protocol,
        .interface = interface,
        .address = canonical,
        .port = port,
        .is_discovery = false,
    }, policy);
    return .{
        .scheme = location.scheme,
        .address = canonical,
        .port = port,
    };
}

/// Validate a redirect/Location URL target; only literal LAN HTTP(S) hosts
/// pass, and the policy validates the resulting destination.
pub fn validateHttpUrl(raw: []const u8, interface: []const u8, policy: Policy) Error!void {
    const location = normalize.parseHttpLocation(raw) catch |err| switch (err) {
        error.InvalidUrl => return error.InvalidUrl,
        error.FileUrlBlocked => return error.FileUrlBlocked,
        error.UnsupportedScheme => return error.UnsupportedScheme,
        error.InvalidPort => return error.InvalidPort,
        error.InvalidHost => return error.InvalidHost,
    };
    var literal_buffer: [normalize.max_address_bytes + normalize.max_scope_bytes + 8]u8 = undefined;
    const literal = normalize.hostLiteralBuffer(&literal_buffer, location.host, location.scope) catch return error.InvalidHost;
    _ = normalize.parseAddress(literal) catch return error.HostnameNotAllowed;
    const protocol: Protocol = switch (location.scheme) {
        .http => .http,
        .https => .https,
    };
    try validateDestination(.{
        .protocol = protocol,
        .interface = interface,
        .address = literal,
        .port = location.effectivePort(),
        .is_discovery = false,
    }, policy);
}

fn validHostname(host: []const u8) bool {
    if (host.len == 0 or host.len > 253) return false;
    var body = host;
    if (body[body.len - 1] == '.') body = body[0 .. body.len - 1];
    if (body.len == 0) return false;
    var label_len: usize = 0;
    var previous_dash = false;
    for (body, 0..) |c, index| {
        if (c == '.') {
            if (label_len == 0 or label_len > 63 or previous_dash) return false;
            label_len = 0;
            previous_dash = false;
            continue;
        }
        const alpha = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z');
        const digit = c >= '0' and c <= '9';
        if (!alpha and !digit and c != '-') return false;
        if (c == '-' and label_len == 0) return false;
        previous_dash = c == '-';
        label_len += 1;
        if (label_len > 63) return false;
        if (index == body.len - 1 and c == '-') return false;
    }
    return label_len > 0;
}

/// Manual setup accepts a host literal or hostname plus an allowed port for
/// one selected driver. Arbitrary URLs, paths, credentials and scripts fail.
pub fn validateManualHost(
    host: []const u8,
    port: u16,
    interface: []const u8,
    protocol: Protocol,
    policy: Policy,
) Error!void {
    if (host.len == 0 or host.len > 255) return error.NotAHost;
    if (port == 0) return error.PortNotAllowed;
    for (host) |c| {
        if (c <= 0x20 or c == 0x7f) return error.NotAHost;
        switch (c) {
            '/', '\\', '@', '?', '#', '[', ']', ';', '&', '|', '`', '$', '<', '>', '"', '\'' => return error.NotAHost,
            else => {},
        }
    }
    if (std.mem.find(u8, host, "://") != null) return error.NotAHost;

    const has_colon = std.mem.findScalar(u8, host, ':') != null;
    const all_digits_dots = blk: {
        if (has_colon) break :blk false;
        for (host) |c| {
            if ((c < '0' or c > '9') and c != '.') break :blk false;
        }
        break :blk true;
    };
    if (has_colon or all_digits_dots) {
        _ = normalize.parseAddress(host) catch return error.NotAHost;
        try validateDestination(.{
            .protocol = protocol,
            .interface = interface,
            .address = host,
            .port = port,
            .is_discovery = false,
        }, policy);
        return;
    }
    if (!validHostname(host)) return error.NotAHost;
    _ = try checkInterfaceProtocolPort(policy, interface, protocol, port);
    try checkLegacy(policy);
}

/// A credential may be forwarded only to a verified, unchanged endpoint.
pub fn validateCredentialForward(
    identity_verified: bool,
    endpoint_verification_required: bool,
    target_matches_verified_endpoint: bool,
) Error!void {
    if (!identity_verified or endpoint_verification_required or !target_matches_verified_endpoint) {
        return error.CredentialReuseUnverified;
    }
}

test "destination validation blocks unsafe targets" {
    const interfaces = [_]h.Interface{.{ .name = "eth0", .index = 2 }};
    const ports = [_]PortRange{PortRange.single(443)};
    const protocols = [_]Protocol{.https};
    const policy = Policy{
        .allowed_interfaces = &interfaces,
        .allowed_ports = &ports,
        .allowed_protocols = &protocols,
    };
    try validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "192.168.1.10", .port = 443 }, policy);
    try std.testing.expectError(error.LoopbackBlocked, validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "127.0.0.1", .port = 443 }, policy));
    try std.testing.expectError(error.MetadataEndpointBlocked, validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "169.254.169.254", .port = 443 }, policy));
    try std.testing.expectError(error.PublicDestinationBlocked, validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "8.8.8.8", .port = 443 }, policy));
    try std.testing.expectError(error.MulticastControlBlocked, validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "224.0.0.251", .port = 443 }, policy));
    try std.testing.expectError(error.InterfaceNotAllowed, validateDestination(.{ .protocol = .https, .interface = "wlan0", .address = "192.168.1.10", .port = 443 }, policy));
    try std.testing.expectError(error.PortNotAllowed, validateDestination(.{ .protocol = .https, .interface = "eth0", .address = "192.168.1.10", .port = 8443 }, policy));
    try std.testing.expectError(error.RedirectBlocked, validateNoRedirect(302, null));
    try std.testing.expectError(error.FileUrlBlocked, validateNoRedirect(302, "file:///etc/passwd"));
    try std.testing.expectError(error.LegacyUnauthenticatedNotOptedIn, validateDestination(
        .{ .protocol = .https, .interface = "eth0", .address = "192.168.1.10", .port = 443 },
        .{ .allowed_interfaces = &interfaces, .allowed_ports = &ports, .allowed_protocols = &protocols, .legacy_unauthenticated = true },
    ));
}
