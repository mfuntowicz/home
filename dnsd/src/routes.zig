//! Pure dnsd routing, views and conditional-forwarding policy.
//!
//! This module owns the typed route/view model, the bounded Pi-hole
//! `revServers` import subset and deterministic pure routing decisions. It
//! performs no sockets, IO, clock reads, persistence or per-query
//! allocation. All storage is fixed-capacity and copyable so configuration
//! transitions can be compiled atomically into a new immutable `RouteTable`.

const std = @import("std");

// ---------------------------------------------------------------------------
// Limits and errors

pub const max_wire_name_bytes: usize = 255;
pub const max_canonical_name_bytes: usize = 254;
pub const max_label_bytes: usize = 63;
pub const max_labels: usize = 127;
pub const max_id_bytes: usize = 32;
pub const default_dns_port: u16 = 53;

pub const max_views: usize = 16;
pub const max_destinations: usize = 16;
pub const max_trusted_prefixes: usize = 32;
pub const max_listeners: usize = 16;
pub const max_local_addresses: usize = 16;
pub const max_prefix_routes: usize = 64;
pub const max_suffix_routes: usize = 32;
pub const max_protected_prefixes: usize = 32;
pub const max_protected_suffixes: usize = 32;
pub const max_loop_entries: usize = 8;

comptime {
    if (max_views > 32 or max_destinations > 32) {
        @compileError("view/destination bitmask capacity exceeded");
    }
}

pub const Error = error{
    InvalidIpAddress,
    MissingCidr,
    InvalidPrefixLength,
    NonCanonicalPrefix,
    InvalidPort,
    InvalidEndpoint,
    InvalidName,
    EmptyName,
    LabelTooLong,
    NameTooLong,
    TooManyLabels,
    InvalidNameCharacter,
    InvalidId,
    IdTooLong,
    InvalidImportLine,
    InvalidEnabledFlag,
    UnknownView,
    DuplicateView,
    TooManyViews,
    UnknownDestination,
    DuplicateDestination,
    ConflictingDestinationAlias,
    TooManyDestinations,
    UnknownListener,
    DuplicateListener,
    TooManyListeners,
    TooManyTrustedPrefixes,
    TooManyLocalAddresses,
    AmbiguousTrustedPrefix,
    InvalidConfiguration,
    TooManyPrefixRoutes,
    TooManySuffixRoutes,
    ConflictingPrefixRoute,
    ConflictingSuffixRoute,
    TooManyProtectedNamespaces,
    SelfTarget,
    EndpointMismatch,
    InvalidRouteSuffix,
    InvalidFailover,
    UnknownVisibility,
    NotReverseName,
    MalformedReverseName,
};

// ---------------------------------------------------------------------------
// Small bounded ASCII helpers

fn isWhitespace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\r' or c == '\n';
}

fn trimWhitespace(text: []const u8) []const u8 {
    var start: usize = 0;
    var end: usize = text.len;
    while (start < end and isWhitespace(text[start])) start += 1;
    while (end > start and isWhitespace(text[end - 1])) end -= 1;
    return text[start..end];
}

fn isAsciiUpper(c: u8) bool {
    return c >= 'A' and c <= 'Z';
}

fn isAsciiLower(c: u8) bool {
    return c >= 'a' and c <= 'z';
}

fn isAsciiDigit(c: u8) bool {
    return c >= '0' and c <= '9';
}

fn lowerAscii(c: u8) u8 {
    return if (isAsciiUpper(c)) c + 32 else c;
}

fn findChar(text: []const u8, needle: u8) ?usize {
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        if (text[i] == needle) return i;
    }
    return null;
}

fn findCharFrom(text: []const u8, start: usize, needle: u8) ?usize {
    if (start >= text.len) return null;
    var i: usize = start;
    while (i < text.len) : (i += 1) {
        if (text[i] == needle) return i;
    }
    return null;
}

fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var i: usize = 0;
    while (i < a.len) : (i += 1) {
        if (lowerAscii(a[i]) != lowerAscii(b[i])) return false;
    }
    return true;
}

fn endsWithSuffix(name: []const u8, suffix: []const u8) bool {
    if (suffix.len == 0 or name.len < suffix.len) return false;
    const start = name.len - suffix.len;
    if (!std.mem.eql(u8, name[start..], suffix)) return false;
    if (start == 0) return true;
    return name[start - 1] == '.';
}

fn maskBit(index: u8) u32 {
    const shift: u5 = @intCast(index);
    return @as(u32, 1) << shift;
}

fn maskHas(mask: u32, index: u8) bool {
    return (mask & maskBit(index)) != 0;
}

fn maskCount(mask: u32) u8 {
    var value = mask;
    var count: u8 = 0;
    while (value != 0) : (value >>= 1) {
        if ((value & 1) != 0) count += 1;
    }
    return count;
}

fn parsePrefixLen(text: []const u8) Error!u8 {
    if (text.len == 0 or text.len > 3) return error.InvalidPrefixLength;
    var value: u16 = 0;
    for (text) |c| {
        if (!isAsciiDigit(c)) return error.InvalidPrefixLength;
        value = value * 10 + @as(u16, c - '0');
        if (value > 128) return error.InvalidPrefixLength;
    }
    return @intCast(value);
}

fn parsePort(text: []const u8) Error!u16 {
    if (text.len == 0 or text.len > 5) return error.InvalidPort;
    var value: u32 = 0;
    for (text) |c| {
        if (!isAsciiDigit(c)) return error.InvalidPort;
        value = value * 10 + @as(u32, c - '0');
        if (value > 65_535) return error.InvalidPort;
    }
    if (value == 0) return error.InvalidPort;
    return @intCast(value);
}

// ---------------------------------------------------------------------------
// Typed address, prefix and endpoint primitives

pub const IpFamily = enum { ipv4, ipv6 };

pub const IpAddress = union(enum) {
    v4: [4]u8,
    v6: [16]u8,

    pub fn parse(text: []const u8) Error!IpAddress {
        if (text.len == 0) return error.InvalidIpAddress;
        if (findChar(text, ':') != null) {
            if (findChar(text, '[') != null or findChar(text, ']') != null) return error.InvalidIpAddress;
            switch (std.Io.net.Ip6Address.Unresolved.parse(text)) {
                .success => |parsed| return .{ .v6 = parsed.bytes },
                else => return error.InvalidIpAddress,
            }
        }
        const parsed = std.Io.net.Ip4Address.parse(text, 0) catch return error.InvalidIpAddress;
        return .{ .v4 = parsed.bytes };
    }

    pub fn family(self: IpAddress) IpFamily {
        return switch (self) {
            .v4 => .ipv4,
            .v6 => .ipv6,
        };
    }

    pub fn eql(self: IpAddress, other: IpAddress) bool {
        return switch (self) {
            .v4 => |a| switch (other) {
                .v4 => |b| a[0] == b[0] and a[1] == b[1] and a[2] == b[2] and a[3] == b[3],
                .v6 => false,
            },
            .v6 => |a| switch (other) {
                .v6 => |b| blk: {
                    var i: usize = 0;
                    while (i < 16) : (i += 1) {
                        if (a[i] != b[i]) break :blk false;
                    }
                    break :blk true;
                },
                .v4 => false,
            },
        };
    }

    pub fn isUnspecified(self: IpAddress) bool {
        return switch (self) {
            .v4 => |b| b[0] == 0 and b[1] == 0 and b[2] == 0 and b[3] == 0,
            .v6 => |b| blk: {
                for (b) |x| {
                    if (x != 0) break :blk false;
                }
                break :blk true;
            },
        };
    }

    pub fn isLoopback(self: IpAddress) bool {
        return switch (self) {
            .v4 => |b| b[0] == 127,
            .v6 => |b| blk: {
                var first_fifteen_zero = true;
                for (b[0..15]) |x| {
                    if (x != 0) {
                        first_fifteen_zero = false;
                        break;
                    }
                }
                if (first_fifteen_zero and b[15] == 1) break :blk true;
                if (v4MappedBytes(b)) |v4| {
                    if (v4[0] == 127) break :blk true;
                }
                break :blk false;
            },
        };
    }
};

fn v4MappedBytes(bytes: [16]u8) ?[4]u8 {
    var i: usize = 0;
    while (i < 10) : (i += 1) {
        if (bytes[i] != 0) return null;
    }
    if (bytes[10] != 0xff or bytes[11] != 0xff) return null;
    return [4]u8{ bytes[12], bytes[13], bytes[14], bytes[15] };
}

fn maskIpv4(bytes: [4]u8, prefix_len: u8) [4]u8 {
    var out = bytes;
    var bit: usize = 0;
    while (bit < 32) : (bit += 1) {
        if (bit >= @as(usize, prefix_len)) {
            const shift: u3 = @intCast(7 - (bit % 8));
            out[bit / 8] &= ~(@as(u8, 1) << shift);
        }
    }
    return out;
}

fn maskIpv6(bytes: [16]u8, prefix_len: u8) [16]u8 {
    var out = bytes;
    var bit: usize = 0;
    while (bit < 128) : (bit += 1) {
        if (bit >= @as(usize, prefix_len)) {
            const shift: u3 = @intCast(7 - (bit % 8));
            out[bit / 8] &= ~(@as(u8, 1) << shift);
        }
    }
    return out;
}

fn maskAddress(address: IpAddress, prefix_len: u8) IpAddress {
    return switch (address) {
        .v4 => |bytes| IpAddress{ .v4 = maskIpv4(bytes, prefix_len) },
        .v6 => |bytes| IpAddress{ .v6 = maskIpv6(bytes, prefix_len) },
    };
}

pub const IpPrefix = struct {
    address: IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    prefix_len: u8 = 0,

    pub fn parse(text: []const u8) Error!IpPrefix {
        const slash = findChar(text, '/') orelse return error.MissingCidr;
        if (findCharFrom(text, slash + 1, '/') != null) return error.InvalidPrefixLength;
        const address_text = text[0..slash];
        const len_text = text[slash + 1 ..];
        if (address_text.len == 0 or len_text.len == 0) return error.InvalidPrefixLength;
        const prefix_len = try parsePrefixLen(len_text);
        const address = try IpAddress.parse(address_text);
        return try init(address, prefix_len);
    }

    pub fn init(address: IpAddress, prefix_len: u8) Error!IpPrefix {
        const max_len: u8 = switch (address.family()) {
            .ipv4 => 32,
            .ipv6 => 128,
        };
        if (prefix_len > max_len) return error.InvalidPrefixLength;
        const masked = maskAddress(address, prefix_len);
        if (!masked.eql(address)) return error.NonCanonicalPrefix;
        return .{ .address = masked, .prefix_len = prefix_len };
    }

    pub fn contains(self: IpPrefix, address: IpAddress) bool {
        if (self.address.family() != address.family()) return false;
        const masked = maskAddress(address, self.prefix_len);
        return masked.eql(self.address);
    }

    pub fn eql(self: IpPrefix, other: IpPrefix) bool {
        return self.prefix_len == other.prefix_len and self.address.eql(other.address);
    }

    pub fn overlaps(self: IpPrefix, other: IpPrefix) bool {
        if (self.address.family() != other.address.family()) return false;
        return self.contains(other.address) or other.contains(self.address);
    }
};

pub const Endpoint = struct {
    address: IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    port: u16 = default_dns_port,

    pub fn init(address: IpAddress, port: u16) Error!Endpoint {
        if (port == 0) return error.InvalidPort;
        return .{ .address = address, .port = port };
    }

    /// Parse `address`, `address#port`, `[ipv6]`, `[ipv6]#port` or
    /// `[ipv6]:port`. The Pi-hole subset uses `#port`.
    pub fn parse(raw: []const u8) Error!Endpoint {
        const text = trimWhitespace(raw);
        if (text.len == 0) return error.InvalidEndpoint;
        var host = text;
        var port: u16 = default_dns_port;
        if (text[0] == '[') {
            const close = findChar(text, ']') orelse return error.InvalidEndpoint;
            if (close <= 1) return error.InvalidEndpoint;
            host = text[1..close];
            const rest = text[close + 1 ..];
            if (rest.len > 0) {
                if (rest[0] != '#' and rest[0] != ':') return error.InvalidEndpoint;
                if (rest.len == 1) return error.InvalidPort;
                port = try parsePort(rest[1..]);
            }
        } else if (findChar(text, '#')) |hash| {
            if (hash == 0 or hash + 1 >= text.len) return error.InvalidEndpoint;
            if (findCharFrom(text, hash + 1, '#') != null) return error.InvalidEndpoint;
            host = text[0..hash];
            port = try parsePort(text[hash + 1 ..]);
        }
        if (host.len == 0) return error.InvalidEndpoint;
        if (findChar(host, '[') != null or findChar(host, ']') != null) return error.InvalidEndpoint;
        const address = IpAddress.parse(host) catch return error.InvalidEndpoint;
        if (port == 0) return error.InvalidPort;
        return .{ .address = address, .port = port };
    }

    pub fn eql(self: Endpoint, other: Endpoint) bool {
        return self.port == other.port and self.address.eql(other.address);
    }
};

// ---------------------------------------------------------------------------
// Canonical DNS name and short identifier holders

pub const DomainName = struct {
    bytes: [max_wire_name_bytes]u8 = @splat(0),
    len: u16 = 0,

    pub fn parse(raw: []const u8) Error!DomainName {
        if (raw.len == 0) return error.EmptyName;
        var body = raw;
        if (body[body.len - 1] == '.') body = body[0 .. body.len - 1];
        if (body.len == 0) return error.InvalidName;
        if (body.len + 1 > max_canonical_name_bytes) return error.NameTooLong;

        var out = DomainName{};
        var out_len: usize = 0;
        var label_len: usize = 0;
        var labels: usize = 0;
        for (body) |raw_char| {
            if (raw_char == '.') {
                if (label_len == 0) return error.InvalidName;
                if (label_len > max_label_bytes) return error.LabelTooLong;
                labels += 1;
                if (labels > max_labels) return error.TooManyLabels;
                out.bytes[out_len] = '.';
                out_len += 1;
                label_len = 0;
                continue;
            }
            const c = lowerAscii(raw_char);
            const valid = isAsciiLower(c) or isAsciiDigit(c) or c == '-' or c == '_';
            if (!valid) return error.InvalidNameCharacter;
            label_len += 1;
            if (label_len > max_label_bytes) return error.LabelTooLong;
            if (out_len >= max_canonical_name_bytes) return error.NameTooLong;
            out.bytes[out_len] = c;
            out_len += 1;
        }
        if (label_len == 0) return error.InvalidName;
        if (label_len > max_label_bytes) return error.LabelTooLong;
        labels += 1;
        if (labels > max_labels) return error.TooManyLabels;
        if (out_len + 1 > max_canonical_name_bytes) return error.NameTooLong;
        out.bytes[out_len] = '.';
        out_len += 1;
        out.len = @intCast(out_len);
        return out;
    }

    pub fn slice(self: *const DomainName) []const u8 {
        return self.bytes[0..@as(usize, self.len)];
    }

    pub fn eql(self: *const DomainName, other: *const DomainName) bool {
        return std.mem.eql(u8, self.slice(), other.slice());
    }

    pub fn eqlText(self: *const DomainName, text: []const u8) bool {
        return std.mem.eql(u8, self.slice(), text);
    }

    pub fn labelCount(self: *const DomainName) usize {
        var count: usize = 0;
        for (self.slice()) |c| {
            if (c == '.') count += 1;
        }
        return count;
    }

    pub fn isBareLabel(self: *const DomainName) bool {
        return self.labelCount() == 1;
    }
};

pub const ShortName = struct {
    bytes: [max_id_bytes]u8 = @splat(0),
    len: u8 = 0,

    pub fn init(raw: []const u8) Error!ShortName {
        if (raw.len == 0) return error.InvalidId;
        if (raw.len > max_id_bytes) return error.IdTooLong;
        var out = ShortName{};
        for (raw, 0..) |c, i| {
            const valid = isAsciiUpper(c) or isAsciiLower(c) or isAsciiDigit(c) or c == '-' or c == '_';
            if (!valid) return error.InvalidId;
            out.bytes[i] = c;
        }
        out.len = @intCast(raw.len);
        return out;
    }

    pub fn slice(self: *const ShortName) []const u8 {
        return self.bytes[0..@as(usize, self.len)];
    }

    pub fn eql(self: *const ShortName, other: *const ShortName) bool {
        return std.mem.eql(u8, self.slice(), other.slice());
    }

    pub fn eqlText(self: *const ShortName, text: []const u8) bool {
        return std.mem.eql(u8, self.slice(), text);
    }

    pub fn isEmpty(self: *const ShortName) bool {
        return self.len == 0;
    }
};

// ---------------------------------------------------------------------------
// Reverse-name decoding and protected namespaces

pub fn decodeReverseName(raw: []const u8) Error!IpAddress {
    const name = try DomainName.parse(raw);
    return decodeReverseCanonical(name.slice());
}

fn nameLooksReverse(canonical: []const u8) bool {
    return endsWithSuffix(canonical, "in-addr.arpa.") or endsWithSuffix(canonical, "ip6.arpa.");
}

fn parseDecimalOctet(label: []const u8) Error!u8 {
    if (label.len == 0 or label.len > 3) return error.MalformedReverseName;
    if (label.len > 1 and label[0] == '0') return error.MalformedReverseName;
    var value: u16 = 0;
    for (label) |c| {
        if (!isAsciiDigit(c)) return error.MalformedReverseName;
        value = value * 10 + @as(u16, c - '0');
    }
    if (value > 255) return error.MalformedReverseName;
    return @intCast(value);
}

fn parseHexNibble(label: []const u8) Error!u8 {
    if (label.len != 1) return error.MalformedReverseName;
    const c = lowerAscii(label[0]);
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    return error.MalformedReverseName;
}

fn splitReversePrefix(canonical: []const u8, suffix: []const u8) Error![]const u8 {
    if (std.mem.eql(u8, canonical, suffix)) return error.MalformedReverseName;
    if (!endsWithSuffix(canonical, suffix)) return error.MalformedReverseName;
    const prefix_with_dot = canonical[0 .. canonical.len - suffix.len];
    if (prefix_with_dot.len < 2) return error.MalformedReverseName;
    if (prefix_with_dot[prefix_with_dot.len - 1] != '.') return error.MalformedReverseName;
    return prefix_with_dot[0 .. prefix_with_dot.len - 1];
}

fn decodeReverseV4(canonical: []const u8) Error!IpAddress {
    const prefix = try splitReversePrefix(canonical, "in-addr.arpa.");
    var labels: [4][]const u8 = undefined;
    var count: usize = 0;
    var start: usize = 0;
    var i: usize = 0;
    while (i < prefix.len) : (i += 1) {
        if (prefix[i] == '.') {
            if (i == start) return error.MalformedReverseName;
            if (count >= 4) return error.MalformedReverseName;
            labels[count] = prefix[start..i];
            count += 1;
            start = i + 1;
        }
    }
    if (start >= prefix.len) return error.MalformedReverseName;
    if (count >= 4) return error.MalformedReverseName;
    labels[count] = prefix[start..];
    count += 1;
    if (count != 4) return error.MalformedReverseName;

    var bytes: [4]u8 = undefined;
    var index: usize = 0;
    while (index < 4) : (index += 1) {
        const octet = try parseDecimalOctet(labels[index]);
        bytes[3 - index] = octet;
    }
    return .{ .v4 = bytes };
}

fn decodeReverseV6(canonical: []const u8) Error!IpAddress {
    const prefix = try splitReversePrefix(canonical, "ip6.arpa.");
    var nibbles: [32]u8 = undefined;
    var count: usize = 0;
    var start: usize = 0;
    var i: usize = 0;
    while (i < prefix.len) : (i += 1) {
        if (prefix[i] == '.') {
            if (i == start) return error.MalformedReverseName;
            if (count >= 32) return error.MalformedReverseName;
            nibbles[count] = try parseHexNibble(prefix[start..i]);
            count += 1;
            start = i + 1;
        }
    }
    if (start >= prefix.len) return error.MalformedReverseName;
    if (count >= 32) return error.MalformedReverseName;
    nibbles[count] = try parseHexNibble(prefix[start..]);
    count += 1;
    if (count != 32) return error.MalformedReverseName;

    var bytes: [16]u8 = undefined;
    var pair: usize = 0;
    while (pair < 16) : (pair += 1) {
        const low = nibbles[pair * 2];
        const high = nibbles[pair * 2 + 1];
        bytes[15 - pair] = (high << 4) | low;
    }
    return .{ .v6 = bytes };
}

fn decodeReverseCanonical(canonical: []const u8) Error!IpAddress {
    if (endsWithSuffix(canonical, "in-addr.arpa.")) return decodeReverseV4(canonical);
    if (endsWithSuffix(canonical, "ip6.arpa.")) return decodeReverseV6(canonical);
    return error.NotReverseName;
}

fn isProtectedV4(b: [4]u8) bool {
    if (b[0] == 0 or b[0] == 10 or b[0] == 127) return true;
    if (b[0] == 100 and b[1] >= 64 and b[1] <= 127) return true;
    if (b[0] == 169 and b[1] == 254) return true;
    if (b[0] == 172 and b[1] >= 16 and b[1] <= 31) return true;
    if (b[0] == 192 and b[1] == 168) return true;
    if (b[0] == 192 and b[1] == 0 and (b[2] == 0 or b[2] == 2)) return true;
    if (b[0] == 192 and b[1] == 88 and b[2] == 99) return true;
    if (b[0] == 198 and b[1] == 51 and b[2] == 100) return true;
    if (b[0] == 198 and (b[1] == 18 or b[1] == 19)) return true;
    if (b[0] == 203 and b[1] == 0 and b[2] == 113) return true;
    if (b[0] >= 224) return true;
    return false;
}

fn isProtectedV6(b: [16]u8) bool {
    var all_zero = true;
    for (b) |x| {
        if (x != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return true;
    var first_fifteen_zero = true;
    for (b[0..15]) |x| {
        if (x != 0) {
            first_fifteen_zero = false;
            break;
        }
    }
    if (first_fifteen_zero and b[15] == 1) return true;
    if (b[0] == 0xff) return true;
    if ((b[0] & 0xfe) == 0xfc) return true;
    if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) return true;
    if (b[0] == 0x20 and b[1] == 0x01 and b[2] == 0x0d and b[3] == 0xb8) return true;
    if (v4MappedBytes(b)) |v4| return isProtectedV4(v4);
    return false;
}

pub fn isProtectedAddress(address: IpAddress) bool {
    return switch (address) {
        .v4 => |b| isProtectedV4(b),
        .v6 => |b| isProtectedV6(b),
    };
}

fn isProtectedForwardStatic(canonical: []const u8) bool {
    if (endsWithSuffix(canonical, "home.arpa.")) return true;
    if (endsWithSuffix(canonical, "local.")) return true;
    if (endsWithSuffix(canonical, "localhost.")) return true;
    if (endsWithSuffix(canonical, "invalid.")) return true;
    if (endsWithSuffix(canonical, "test.")) return true;
    if (endsWithSuffix(canonical, "example.")) return true;
    if (endsWithSuffix(canonical, "onion.")) return true;
    if (endsWithSuffix(canonical, "arpa.")) return true;
    return false;
}

fn isForbiddenRouteSuffix(canonical: []const u8) bool {
    if (endsWithSuffix(canonical, "local.")) return true;
    if (nameLooksReverse(canonical)) return true;
    return false;
}

// ---------------------------------------------------------------------------
// Pi-hole revServers import subset

pub const RevServerEntry = struct {
    enabled: bool = false,
    network: IpPrefix = .{},
    server: Endpoint = .{},
    domain: ?DomainName = null,
};

/// Parse one Pi-hole `dns.revServers` line:
/// `enabled,network/prefix,server[#port][,domain]`.
pub fn parseRevServerLine(line: []const u8) Error!RevServerEntry {
    const text = trimWhitespace(line);
    if (text.len == 0) return error.InvalidImportLine;

    var fields: [4][]const u8 = undefined;
    var field_count: usize = 0;
    var start: usize = 0;
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        if (text[i] == ',') {
            if (field_count >= 4) return error.InvalidImportLine;
            const field = trimWhitespace(text[start..i]);
            if (field.len == 0) return error.InvalidImportLine;
            fields[field_count] = field;
            field_count += 1;
            start = i + 1;
        }
    }
    const last = trimWhitespace(text[start..]);
    if (last.len == 0) return error.InvalidImportLine;
    if (field_count >= 4) return error.InvalidImportLine;
    fields[field_count] = last;
    field_count += 1;
    if (field_count < 3 or field_count > 4) return error.InvalidImportLine;

    const enabled = if (eqlIgnoreCase(fields[0], "true"))
        true
    else if (eqlIgnoreCase(fields[0], "false"))
        false
    else
        return error.InvalidEnabledFlag;

    const network = try IpPrefix.parse(fields[1]);
    const server = try Endpoint.parse(fields[2]);
    var domain: ?DomainName = null;
    if (field_count == 4) {
        const parsed = DomainName.parse(fields[3]) catch return error.InvalidImportLine;
        if (isForbiddenRouteSuffix(parsed.slice())) return error.InvalidRouteSuffix;
        domain = parsed;
    }
    return .{
        .enabled = enabled,
        .network = network,
        .server = server,
        .domain = domain,
    };
}

// ---------------------------------------------------------------------------
// Public decision and identity types

pub const QueryType = enum(u16) {
    a = 1,
    ns = 2,
    cname = 5,
    soa = 6,
    ptr = 12,
    mx = 15,
    txt = 16,
    aaaa = 28,
    srv = 33,
    opt = 41,
    https = 65,
    any = 255,
    _,
};

pub const Question = struct {
    name: []const u8,
    qtype: QueryType = .a,
};

pub const Ingress = struct {
    listener_id: ?u16 = null,
    source: IpAddress,
    /// Trusted lease-observation epoch supplied by the local lease registry.
    /// Never take this from the client packet.
    lease_epoch: u32 = 0,
    /// Optional parser-supplied EDNS Client Subnet value. It is deliberately
    /// ignored for view and identity selection.
    claimed_subnet: ?IpPrefix = null,
};

pub const ResultCode = enum {
    noerror,
    nxdomain,
    refused,
    servfail,
};

pub const Reason = enum {
    local_route,
    public_route,
    refused_unknown_view,
    refused_unknown_listener,
    refused_ambiguous_view,
    refused_visibility,
    refused_shared_router_restricted,
    refused_bare_label,
    refused_mdns_local,
    refused_malformed_name,
    refused_malformed_reverse,
    local_nxdomain_home_arpa,
    local_nxdomain_protected_name,
    local_nxdomain_protected_reverse,
    servfail_no_public_upstream,
    servfail_loop,
    servfail_loop_capacity,
};

pub const DestinationKind = enum { local_router, public_upstream };

pub const DestinationRef = struct {
    name: ShortName = .{},
    endpoint: Endpoint = .{},
    kind: DestinationKind = .local_router,
};

/// A rule slot is stable only together with the immutable table generation.
/// Public queries share one namespace, regardless of the question or peer.
pub const Namespace = packed struct(u16) {
    kind: enum(u8) { none, public, suffix, prefix } = .none,
    slot: u8 = 0,

    pub fn tag(self: Namespace) u16 {
        return @bitCast(self);
    }
};

pub const Decision = struct {
    result: ResultCode = .refused,
    reason: Reason = .refused_unknown_view,
    destination: ?DestinationRef = null,
    failover: ?Endpoint = null,
    failover_name: ?ShortName = null,
    namespace: Namespace = .{},
    view: ?ShortName = null,
    generation: u64 = 0,

    pub fn sendsUpstream(self: *const Decision) bool {
        return self.destination != null;
    }
};

pub const ViewResolution = union(enum) {
    found: u8,
    unknown,
    unknown_listener,
    ambiguous,
};

pub const ClientKey = struct {
    view: ShortName = .{},
    listener_id: ?u16 = null,
    source: IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    lease_epoch: u32 = 0,

    pub fn eql(self: *const ClientKey, other: *const ClientKey) bool {
        if (!self.view.eql(&other.view)) return false;
        if (!self.source.eql(other.source)) return false;
        if (self.lease_epoch != other.lease_epoch) return false;
        if (self.listener_id) |a| {
            if (other.listener_id) |b| return a == b;
            return false;
        }
        return other.listener_id == null;
    }
};

// ---------------------------------------------------------------------------
// Bounded configuration slots and builder

const no_destination: u8 = 255;

const ViewSlot = struct {
    used: bool = false,
    name: ShortName = .{},
    local_suffix: DomainName = .{},
    local_suffix_set: bool = false,
    visible_mask: u32 = 0,
};

const DestinationSlot = struct {
    used: bool = false,
    name: ShortName = .{},
    endpoint: Endpoint = .{},
    enforce_views: bool = false,
    // Keep each name's claims even when an equivalent route is merged into
    // another name's slot. Grants alone cannot disambiguate conflicting owners.
    declared_owners: u32 = 0,
};

const TrustedPrefixSlot = struct {
    used: bool = false,
    view_index: u8 = 0,
    listener_id: u16 = 0,
    has_listener: bool = false,
    prefix: IpPrefix = .{},
};

const ListenerSlot = struct {
    used: bool = false,
    id: u16 = 0,
    address: IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
    port: u16 = default_dns_port,
};

const LocalAddressSlot = struct {
    used: bool = false,
    address: IpAddress = .{ .v4 = .{ 0, 0, 0, 0 } },
};

const PrefixRouteSlot = struct {
    used: bool = false,
    prefix: IpPrefix = .{},
    destination: u8 = 0,
    owner_mask: u32 = 0,
    enabled: bool = false,
    failover: u8 = no_destination,
};

const SuffixRouteSlot = struct {
    used: bool = false,
    suffix: DomainName = .{},
    destination: u8 = 0,
    owner_mask: u32 = 0,
    enabled: bool = false,
    failover: u8 = no_destination,
};

const ProtectedPrefixSlot = struct {
    used: bool = false,
    prefix: IpPrefix = .{},
};

const ProtectedSuffixSlot = struct {
    used: bool = false,
    suffix: DomainName = .{},
};

pub const Config = struct {
    views: [max_views]ViewSlot,
    destinations: [max_destinations]DestinationSlot,
    trusted_prefixes: [max_trusted_prefixes]TrustedPrefixSlot,
    listeners: [max_listeners]ListenerSlot,
    local_addresses: [max_local_addresses]LocalAddressSlot,
    prefix_routes: [max_prefix_routes]PrefixRouteSlot,
    suffix_routes: [max_suffix_routes]SuffixRouteSlot,
    protected_prefixes: [max_protected_prefixes]ProtectedPrefixSlot,
    protected_suffixes: [max_protected_suffixes]ProtectedSuffixSlot,
    public_upstream: Endpoint,
    public_name: ShortName,
    public_upstream_set: bool,

    pub fn init() Config {
        return .{
            .views = @splat(ViewSlot{}),
            .destinations = @splat(DestinationSlot{}),
            .trusted_prefixes = @splat(TrustedPrefixSlot{}),
            .listeners = @splat(ListenerSlot{}),
            .local_addresses = @splat(LocalAddressSlot{}),
            .prefix_routes = @splat(PrefixRouteSlot{}),
            .suffix_routes = @splat(SuffixRouteSlot{}),
            .protected_prefixes = @splat(ProtectedPrefixSlot{}),
            .protected_suffixes = @splat(ProtectedSuffixSlot{}),
            .public_upstream = .{},
            .public_name = .{},
            .public_upstream_set = false,
        };
    }

    fn findViewIndex(self: *const Config, name: []const u8) ?u8 {
        const id = ShortName.init(name) catch return null;
        var i: usize = 0;
        while (i < max_views) : (i += 1) {
            const slot = &self.views[i];
            if (slot.used and slot.name.eql(&id)) return @intCast(i);
        }
        return null;
    }

    fn findDestinationIndex(self: *const Config, name: []const u8) ?u8 {
        const id = ShortName.init(name) catch return null;
        var i: usize = 0;
        while (i < max_destinations) : (i += 1) {
            const slot = &self.destinations[i];
            if (slot.used and slot.name.eql(&id)) return @intCast(i);
        }
        return null;
    }

    fn listenerExists(self: *const Config, id: u16) bool {
        return listenerExistsConfig(self, id);
    }

    pub fn addListener(self: *Config, id: u16, address: IpAddress, port: u16) Error!void {
        if (port == 0) return error.InvalidPort;
        var free: ?usize = null;
        var i: usize = 0;
        while (i < max_listeners) : (i += 1) {
            const slot = &self.listeners[i];
            if (slot.used) {
                if (slot.id == id) return error.DuplicateListener;
            } else if (free == null) {
                free = i;
            }
        }
        const index = free orelse return error.TooManyListeners;
        self.listeners[index] = .{ .used = true, .id = id, .address = address, .port = port };
    }

    pub fn addLocalInterfaceAddress(self: *Config, address: IpAddress) Error!void {
        if (address.isUnspecified()) return error.InvalidIpAddress;
        var free: ?usize = null;
        var i: usize = 0;
        while (i < max_local_addresses) : (i += 1) {
            const slot = &self.local_addresses[i];
            if (slot.used) {
                if (slot.address.eql(address)) return;
            } else if (free == null) {
                free = i;
            }
        }
        const index = free orelse return error.TooManyLocalAddresses;
        self.local_addresses[index] = .{ .used = true, .address = address };
    }

    pub fn addView(self: *Config, name: []const u8) Error!void {
        const id = try ShortName.init(name);
        var free: ?usize = null;
        var i: usize = 0;
        while (i < max_views) : (i += 1) {
            const slot = &self.views[i];
            if (slot.used) {
                if (slot.name.eql(&id)) return error.DuplicateView;
            } else if (free == null) {
                free = i;
            }
        }
        const index = free orelse return error.TooManyViews;
        self.views[index] = .{ .used = true, .name = id };
    }

    pub fn addDestination(self: *Config, name: []const u8, endpoint: Endpoint, enforce_views: bool) Error!void {
        if (endpoint.port == 0) return error.InvalidPort;
        const id = try ShortName.init(name);
        var free: ?usize = null;
        var i: usize = 0;
        while (i < max_destinations) : (i += 1) {
            const slot = &self.destinations[i];
            if (slot.used) {
                if (slot.name.eql(&id)) return error.DuplicateDestination;
            } else if (free == null) {
                free = i;
            }
        }
        const index = free orelse return error.TooManyDestinations;
        self.destinations[index] = .{
            .used = true,
            .name = id,
            .endpoint = endpoint,
            .enforce_views = enforce_views,
        };
    }

    pub fn addTrustedPrefix(self: *Config, view_name: []const u8, prefix: IpPrefix, listener_id: ?u16) Error!void {
        const view_index = self.findViewIndex(view_name) orelse return error.UnknownView;
        if (listener_id) |lid| {
            if (!self.listenerExists(lid)) return error.UnknownListener;
        }
        var free: ?usize = null;
        var i: usize = 0;
        while (i < max_trusted_prefixes) : (i += 1) {
            const slot = &self.trusted_prefixes[i];
            if (slot.used) {
                if (slot.view_index == view_index and slot.prefix.eql(prefix)) {
                    if (listener_id) |lid| {
                        if (slot.has_listener and slot.listener_id == lid) return;
                    } else if (!slot.has_listener) {
                        return;
                    }
                }
            } else if (free == null) {
                free = i;
            }
        }
        const index = free orelse return error.TooManyTrustedPrefixes;
        self.trusted_prefixes[index] = if (listener_id) |lid|
            .{
                .used = true,
                .view_index = view_index,
                .listener_id = lid,
                .has_listener = true,
                .prefix = prefix,
            }
        else
            .{
                .used = true,
                .view_index = view_index,
                .prefix = prefix,
            };
    }

    pub fn setViewLocalSuffix(self: *Config, view_name: []const u8, suffix: DomainName) Error!void {
        const view_index = self.findViewIndex(view_name) orelse return error.UnknownView;
        if (isForbiddenRouteSuffix(suffix.slice())) return error.InvalidRouteSuffix;
        self.views[view_index].local_suffix = suffix;
        self.views[view_index].local_suffix_set = true;
    }

    pub fn allowDestination(self: *Config, view_name: []const u8, destination_name: []const u8) Error!void {
        const view_index = self.findViewIndex(view_name) orelse return error.UnknownView;
        const dest_index = self.findDestinationIndex(destination_name) orelse return error.UnknownDestination;
        self.views[view_index].visible_mask |= maskBit(dest_index);
    }

    pub fn revokeDestination(self: *Config, view_name: []const u8, destination_name: []const u8) Error!void {
        const view_index = self.findViewIndex(view_name) orelse return error.UnknownView;
        const dest_index = self.findDestinationIndex(destination_name) orelse return error.UnknownDestination;
        const bit = maskBit(dest_index);
        if ((self.views[view_index].visible_mask & bit) == 0) return error.UnknownVisibility;
        self.views[view_index].visible_mask &= ~bit;
    }

    pub fn setPublicUpstream(self: *Config, name: []const u8, endpoint: Endpoint) Error!void {
        if (endpoint.port == 0) return error.InvalidPort;
        const id = try ShortName.init(name);
        self.public_name = id;
        self.public_upstream = endpoint;
        self.public_upstream_set = true;
    }

    pub fn addProtectedPrefix(self: *Config, prefix: IpPrefix) Error!void {
        var free: ?usize = null;
        var i: usize = 0;
        while (i < max_protected_prefixes) : (i += 1) {
            const slot = &self.protected_prefixes[i];
            if (slot.used) {
                if (slot.prefix.eql(prefix)) return;
            } else if (free == null) {
                free = i;
            }
        }
        const index = free orelse return error.TooManyProtectedNamespaces;
        self.protected_prefixes[index] = .{ .used = true, .prefix = prefix };
    }

    pub fn addProtectedSuffix(self: *Config, suffix: DomainName) Error!void {
        var free: ?usize = null;
        var i: usize = 0;
        while (i < max_protected_suffixes) : (i += 1) {
            const slot = &self.protected_suffixes[i];
            if (slot.used) {
                if (slot.suffix.eql(&suffix)) return;
            } else if (free == null) {
                free = i;
            }
        }
        const index = free orelse return error.TooManyProtectedNamespaces;
        self.protected_suffixes[index] = .{ .used = true, .suffix = suffix };
    }

    /// Carry every local namespace from a previous table into this config as
    /// protected, even when an active route has been withdrawn.
    pub fn copyProtectedFrom(self: *Config, table: *const RouteTable) Error!void {
        // A merge only fills free slots. Journal occupancy, not whole names,
        // so a late suffix overflow also rolls back the prefix additions.
        var prefixes: [max_protected_prefixes]bool = undefined;
        var suffixes: [max_protected_suffixes]bool = undefined;
        for (&self.protected_prefixes, &prefixes) |*slot, *used| used.* = slot.used;
        for (&self.protected_suffixes, &suffixes) |*slot, *used| used.* = slot.used;
        errdefer {
            for (&self.protected_prefixes, prefixes) |*slot, used| {
                if (!used) slot.* = .{};
            }
            for (&self.protected_suffixes, suffixes) |*slot, used| {
                if (!used) slot.* = .{};
            }
        }
        try self.inheritProtections(table);
    }

    fn inheritProtections(self: *Config, table: *const RouteTable) Error!void {
        for (&table.config.prefix_routes) |*slot| {
            if (slot.used) try self.addProtectedPrefix(slot.prefix);
        }
        for (&table.config.suffix_routes) |*slot| {
            if (slot.used) try self.addProtectedSuffix(slot.suffix);
        }
        for (&table.config.protected_prefixes) |*slot| {
            if (slot.used) try self.addProtectedPrefix(slot.prefix);
        }
        for (&table.config.protected_suffixes) |*slot| {
            if (slot.used) try self.addProtectedSuffix(slot.suffix);
        }
        for (&table.config.views) |*slot| {
            if (slot.used and slot.local_suffix_set) try self.addProtectedSuffix(slot.local_suffix);
        }
        for (&table.config.trusted_prefixes) |*slot| {
            if (slot.used) try self.addProtectedPrefix(slot.prefix);
        }
    }

    pub fn addNativeRoute(
        self: *Config,
        view_name: []const u8,
        destination_name: []const u8,
        prefix: IpPrefix,
        suffix: ?DomainName,
        enabled: bool,
    ) Error!void {
        return self.addNativeRouteWithFailover(view_name, destination_name, prefix, suffix, enabled, null);
    }

    pub fn addNativeRouteWithFailover(
        self: *Config,
        view_name: []const u8,
        destination_name: []const u8,
        prefix: IpPrefix,
        suffix: ?DomainName,
        enabled: bool,
        failover_destination_name: ?[]const u8,
    ) Error!void {
        const view_index = self.findViewIndex(view_name) orelse return error.UnknownView;
        const dest_index = self.findDestinationIndex(destination_name) orelse return error.UnknownDestination;
        var failover_index: u8 = no_destination;
        if (failover_destination_name) |fail_name| {
            failover_index = self.findDestinationIndex(fail_name) orelse return error.UnknownDestination;
        }
        return self.addRoutePairInternal(view_index, dest_index, prefix, suffix, enabled, failover_index);
    }

    pub fn installRevServerEntry(
        self: *Config,
        view_name: []const u8,
        destination_name: []const u8,
        entry: RevServerEntry,
    ) Error!void {
        const view_index = self.findViewIndex(view_name) orelse return error.UnknownView;
        const dest_id = try ShortName.init(destination_name);
        var dest_index: u8 = undefined;
        var created_destination = false;
        if (self.findDestinationIndex(destination_name)) |existing| {
            dest_index = existing;
            if (!self.destinations[@as(usize, dest_index)].endpoint.eql(entry.server)) return error.EndpointMismatch;
        } else {
            var free: ?usize = null;
            var i: usize = 0;
            while (i < max_destinations) : (i += 1) {
                const slot = &self.destinations[i];
                if (slot.used and slot.name.eql(&dest_id)) return error.DuplicateDestination;
                if (!slot.used and free == null) free = i;
            }
            const index = free orelse return error.TooManyDestinations;
            self.destinations[index] = .{
                .used = true,
                .name = dest_id,
                .endpoint = entry.server,
                .enforce_views = false,
            };
            dest_index = @intCast(index);
            created_destination = true;
        }

        self.addRoutePairInternal(view_index, dest_index, entry.network, entry.domain, entry.enabled, no_destination) catch |err| {
            if (created_destination) self.destinations[@as(usize, dest_index)] = .{};
            return err;
        };
    }

    pub fn importRevServerLine(
        self: *Config,
        view_name: []const u8,
        destination_name: []const u8,
        line: []const u8,
    ) Error!void {
        const entry = try parseRevServerLine(line);
        try self.installRevServerEntry(view_name, destination_name, entry);
    }

    fn addRoutePairInternal(
        self: *Config,
        view_index: u8,
        dest_index: u8,
        prefix: IpPrefix,
        suffix: ?DomainName,
        enabled: bool,
        failover_index: u8,
    ) Error!void {
        try validateRouteFailover(self, dest_index, failover_index);
        if (suffix) |suf| {
            if (isForbiddenRouteSuffix(suf.slice())) return error.InvalidRouteSuffix;
        }

        const new_endpoint = self.destinations[@as(usize, dest_index)].endpoint;

        var prefix_existing: ?usize = null;
        var prefix_free: ?usize = null;
        var i: usize = 0;
        while (i < max_prefix_routes) : (i += 1) {
            const slot = &self.prefix_routes[i];
            if (!slot.used) {
                if (prefix_free == null) prefix_free = i;
                continue;
            }
            if (slot.prefix.eql(prefix)) {
                const slot_endpoint = self.destinations[@as(usize, slot.destination)].endpoint;
                if (slot.enabled != enabled or !slot_endpoint.eql(new_endpoint)) return error.ConflictingPrefixRoute;
                if (slot.failover != no_destination and failover_index != no_destination and
                    slot.failover != failover_index) return error.InvalidFailover;
                if (prefix_existing == null) prefix_existing = i;
            }
        }

        var suffix_existing: ?usize = null;
        var suffix_free: ?usize = null;
        if (suffix) |suf| {
            i = 0;
            while (i < max_suffix_routes) : (i += 1) {
                const slot = &self.suffix_routes[i];
                if (!slot.used) {
                    if (suffix_free == null) suffix_free = i;
                    continue;
                }
                if (slot.suffix.eql(&suf)) {
                    const slot_endpoint = self.destinations[@as(usize, slot.destination)].endpoint;
                    if (slot.enabled != enabled or !slot_endpoint.eql(new_endpoint)) return error.ConflictingSuffixRoute;
                    if (slot.failover != no_destination and failover_index != no_destination and
                        slot.failover != failover_index) return error.InvalidFailover;
                    if (suffix_existing == null) suffix_existing = i;
                }
            }
            if (suffix_existing == null and suffix_free == null) return error.TooManySuffixRoutes;
        }
        if (prefix_existing == null and prefix_free == null) return error.TooManyPrefixRoutes;

        const owner_bit = maskBit(view_index);
        self.destinations[dest_index].declared_owners |= owner_bit;
        if (failover_index != no_destination) self.destinations[failover_index].declared_owners |= owner_bit;
        if (prefix_existing) |index| {
            const slot = &self.prefix_routes[index];
            slot.owner_mask |= owner_bit;
            if (slot.failover == no_destination and failover_index != no_destination) slot.failover = failover_index;
        } else {
            const index = prefix_free.?;
            self.prefix_routes[index] = .{
                .used = true,
                .prefix = prefix,
                .destination = dest_index,
                .owner_mask = owner_bit,
                .enabled = enabled,
                .failover = failover_index,
            };
        }

        if (suffix) |suf| {
            if (suffix_existing) |index| {
                const slot = &self.suffix_routes[index];
                slot.owner_mask |= owner_bit;
                if (slot.failover == no_destination and failover_index != no_destination) slot.failover = failover_index;
            } else {
                const index = suffix_free.?;
                self.suffix_routes[index] = .{
                    .used = true,
                    .suffix = suf,
                    .destination = dest_index,
                    .owner_mask = owner_bit,
                    .enabled = enabled,
                    .failover = failover_index,
                };
            }
        }
    }

    pub fn compile(self: *const Config, generation: u64) Error!RouteTable {
        try validateConfig(self);
        return .{ .config = self.*, .generation = generation };
    }

    /// Stage a replacement without mutating either input. Publish only the
    /// returned table, retaining its inherited protections for the next swap.
    pub fn compileWithPrevious(self: *const Config, generation: u64, previous: *const RouteTable) Error!RouteTable {
        var staged = RouteTable{ .config = self.*, .generation = generation };
        try staged.config.inheritProtections(previous);
        try validateConfig(&staged.config);
        return staged;
    }
};

fn listenerExistsConfig(config: *const Config, id: u16) bool {
    for (config.listeners) |slot| {
        if (slot.used and slot.id == id) return true;
    }
    return false;
}

fn localHostAddressConfig(config: *const Config, address: IpAddress) bool {
    if (address.isUnspecified() or address.isLoopback()) return true;
    for (config.local_addresses) |slot| {
        if (slot.used and slot.address.eql(address)) return true;
    }
    for (config.listeners) |slot| {
        if (slot.used and !slot.address.isUnspecified() and slot.address.eql(address)) return true;
    }
    return false;
}

fn endpointIsSelfTargetConfig(config: *const Config, endpoint: Endpoint) bool {
    if (endpoint.port == 0) return true;
    if (endpoint.address.isUnspecified()) return true;
    for (config.listeners) |listener| {
        if (!listener.used) continue;
        if (listener.port != endpoint.port) continue;
        if (listener.address.eql(endpoint.address)) return true;
        if (listener.address.isUnspecified()) {
            if (listener.address.family() == .ipv4) {
                if (endpoint.address.family() == .ipv4 and localHostAddressConfig(config, endpoint.address)) return true;
            } else {
                // A wildcard IPv6 listener may be dual-stack; treat local
                // aliases of either family as self-targets, but never remote
                // router addresses.
                if (localHostAddressConfig(config, endpoint.address)) return true;
            }
        }
    }
    return false;
}

fn explicitUnicastConfig(address: IpAddress) bool {
    if (address.isUnspecified()) return false;
    return switch (address) {
        .v4 => |b| b[0] < 224,
        .v6 => |b| b[0] != 0xff,
    };
}

fn routerAddress(address: IpAddress) IpAddress {
    if (address == .v6) {
        if (v4MappedBytes(address.v6)) |mapped| return .{ .v4 = mapped };
    }
    return address;
}

fn sameRouterEndpoint(a: Endpoint, b: Endpoint) bool {
    return a.port == b.port and routerAddress(a.address).eql(routerAddress(b.address));
}

fn validateAlias(config: *const Config, a: u8, b: u8) Error!void {
    const left = &config.destinations[a];
    const right = &config.destinations[b];
    if (left.enforce_views != right.enforce_views) return error.ConflictingDestinationAlias;
    if (left.declared_owners != 0 and right.declared_owners != 0 and
        left.declared_owners != right.declared_owners) return error.ConflictingDestinationAlias;
    for (&config.views) |*view| {
        if (view.used and maskHas(view.visible_mask, a) != maskHas(view.visible_mask, b)) {
            return error.ConflictingDestinationAlias;
        }
    }
}

fn validateOwnerMask(config: *const Config, mask: u32) Error!void {
    if (mask == 0) return error.InvalidConfiguration;
    var index: usize = 0;
    while (index < max_views) : (index += 1) {
        if ((mask & maskBit(@intCast(index))) == 0) continue;
        if (!config.views[index].used) return error.UnknownView;
    }
}

fn validateRouteDestination(config: *const Config, destination: u8) Error!void {
    if (destination >= max_destinations) return error.UnknownDestination;
    if (!config.destinations[@as(usize, destination)].used) return error.UnknownDestination;
}

fn validateRouteFailover(config: *const Config, destination: u8, failover: u8) Error!void {
    if (failover == no_destination) return;
    if (failover >= max_destinations) return error.UnknownDestination;
    if (!config.destinations[@as(usize, failover)].used) return error.UnknownDestination;
    if (failover == destination) return error.InvalidFailover;
    if (sameRouterEndpoint(config.destinations[destination].endpoint, config.destinations[failover].endpoint)) {
        return error.InvalidFailover;
    }
}

fn trustedScopesCanOverlap(a: *const TrustedPrefixSlot, b: *const TrustedPrefixSlot) bool {
    if (a.has_listener and b.has_listener) return a.listener_id == b.listener_id;
    return true;
}

fn validateConfig(config: *const Config) Error!void {
    var i: usize = 0;
    while (i < max_listeners) : (i += 1) {
        const slot = &config.listeners[i];
        if (!slot.used) continue;
        if (slot.port == 0) return error.InvalidPort;
        var j: usize = 0;
        while (j < i) : (j += 1) {
            const other = &config.listeners[j];
            if (other.used and other.id == slot.id) return error.DuplicateListener;
        }
    }

    i = 0;
    while (i < max_destinations) : (i += 1) {
        const slot = &config.destinations[i];
        if (!slot.used) continue;
        if (slot.endpoint.port == 0) return error.InvalidPort;
        if (slot.endpoint.address.isUnspecified()) return error.InvalidEndpoint;
        if (endpointIsSelfTargetConfig(config, slot.endpoint)) return error.SelfTarget;
        var j: usize = 0;
        while (j < i) : (j += 1) {
            const other = &config.destinations[j];
            if (!other.used) continue;
            if (other.name.eql(&slot.name)) return error.DuplicateDestination;
            if (sameRouterEndpoint(slot.endpoint, other.endpoint)) try validateAlias(config, @intCast(i), @intCast(j));
        }
    }

    if (config.public_upstream_set) {
        if (config.public_name.isEmpty()) return error.InvalidConfiguration;
        if (config.public_upstream.port == 0) return error.InvalidPort;
        if (!explicitUnicastConfig(config.public_upstream.address)) return error.InvalidEndpoint;
        if (endpointIsSelfTargetConfig(config, config.public_upstream)) return error.SelfTarget;
    }

    i = 0;
    while (i < max_views) : (i += 1) {
        const view = &config.views[i];
        if (!view.used) continue;
        if (view.local_suffix_set) {
            if (isForbiddenRouteSuffix(view.local_suffix.slice())) return error.InvalidRouteSuffix;
        }
        var j: usize = 0;
        while (j < i) : (j += 1) {
            const other = &config.views[j];
            if (other.used and other.name.eql(&view.name)) return error.DuplicateView;
        }
    }

    i = 0;
    while (i < max_trusted_prefixes) : (i += 1) {
        const slot = &config.trusted_prefixes[i];
        if (!slot.used) continue;
        if (slot.view_index >= max_views or !config.views[@as(usize, slot.view_index)].used) {
            return error.InvalidConfiguration;
        }
        if (slot.has_listener and !listenerExistsConfig(config, slot.listener_id)) return error.UnknownListener;
        var j: usize = 0;
        while (j < i) : (j += 1) {
            const other = &config.trusted_prefixes[j];
            if (!other.used) continue;
            if (other.view_index == slot.view_index) continue;
            if (!slot.prefix.overlaps(other.prefix)) continue;
            if (trustedScopesCanOverlap(slot, other)) return error.AmbiguousTrustedPrefix;
        }
    }

    i = 0;
    while (i < max_prefix_routes) : (i += 1) {
        const slot = &config.prefix_routes[i];
        if (!slot.used) continue;
        try validateRouteDestination(config, slot.destination);
        try validateOwnerMask(config, slot.owner_mask);
        try validateRouteFailover(config, slot.destination, slot.failover);
        var j: usize = 0;
        while (j < i) : (j += 1) {
            const other = &config.prefix_routes[j];
            if (!other.used) continue;
            if (!slot.prefix.eql(other.prefix)) continue;
            if (slot.enabled != other.enabled) return error.ConflictingPrefixRoute;
            if (!config.destinations[@as(usize, slot.destination)].endpoint.eql(
                config.destinations[@as(usize, other.destination)].endpoint,
            )) return error.ConflictingPrefixRoute;
        }
    }

    i = 0;
    while (i < max_suffix_routes) : (i += 1) {
        const slot = &config.suffix_routes[i];
        if (!slot.used) continue;
        if (isForbiddenRouteSuffix(slot.suffix.slice())) return error.InvalidRouteSuffix;
        try validateRouteDestination(config, slot.destination);
        try validateOwnerMask(config, slot.owner_mask);
        try validateRouteFailover(config, slot.destination, slot.failover);
        var j: usize = 0;
        while (j < i) : (j += 1) {
            const other = &config.suffix_routes[j];
            if (!other.used) continue;
            if (!slot.suffix.eql(&other.suffix)) continue;
            if (slot.enabled != other.enabled) return error.ConflictingSuffixRoute;
            if (!config.destinations[@as(usize, slot.destination)].endpoint.eql(
                config.destinations[@as(usize, other.destination)].endpoint,
            )) return error.ConflictingSuffixRoute;
        }
    }
}

// ---------------------------------------------------------------------------
// Immutable compiled route table and pure decisions

pub const RouteCounts = struct {
    views: usize = 0,
    destinations: usize = 0,
    prefix_routes: usize = 0,
    suffix_routes: usize = 0,
    protected_prefixes: usize = 0,
    protected_suffixes: usize = 0,
};

pub const RouteTable = struct {
    config: Config,
    generation: u64 = 0,

    pub fn counts(self: *const RouteTable) RouteCounts {
        var result = RouteCounts{};
        for (self.config.views) |slot| {
            if (slot.used) result.views += 1;
        }
        for (self.config.destinations) |slot| {
            if (slot.used) result.destinations += 1;
        }
        for (self.config.prefix_routes) |slot| {
            if (slot.used) result.prefix_routes += 1;
        }
        for (self.config.suffix_routes) |slot| {
            if (slot.used) result.suffix_routes += 1;
        }
        for (self.config.protected_prefixes) |slot| {
            if (slot.used) result.protected_prefixes += 1;
        }
        for (self.config.protected_suffixes) |slot| {
            if (slot.used) result.protected_suffixes += 1;
        }
        return result;
    }

    pub fn resolveView(self: *const RouteTable, ingress: Ingress) ViewResolution {
        if (ingress.listener_id) |lid| {
            if (!listenerExistsConfig(&self.config, lid)) return .unknown_listener;
        }
        var matched_mask: u32 = 0;
        for (self.config.trusted_prefixes) |slot| {
            if (!slot.used) continue;
            if (slot.has_listener) {
                const ingress_listener = ingress.listener_id orelse continue;
                if (ingress_listener != slot.listener_id) continue;
            }
            if (slot.prefix.contains(ingress.source)) {
                matched_mask |= maskBit(slot.view_index);
            }
        }
        if (matched_mask == 0) return .unknown;
        if (maskCount(matched_mask) > 1) return .ambiguous;
        var index: usize = 0;
        while (index < max_views) : (index += 1) {
            if ((matched_mask & maskBit(@intCast(index))) != 0) return .{ .found = @intCast(index) };
        }
        return .unknown;
    }

    pub fn viewName(self: *const RouteTable, index: u8) []const u8 {
        if (index >= max_views) return "";
        const slot = &self.config.views[@as(usize, index)];
        if (!slot.used) return "";
        return slot.name.bytes[0..@as(usize, slot.name.len)];
    }

    pub fn resolveViewName(self: *const RouteTable, ingress: Ingress) ?[]const u8 {
        return switch (self.resolveView(ingress)) {
            .found => |index| self.viewName(index),
            else => null,
        };
    }

    pub fn clientKey(self: *const RouteTable, ingress: Ingress) ?ClientKey {
        return switch (self.resolveView(ingress)) {
            .found => |index| .{
                .view = self.config.views[@as(usize, index)].name,
                .listener_id = ingress.listener_id,
                .source = ingress.source,
                .lease_epoch = ingress.lease_epoch,
            },
            else => null,
        };
    }

    pub fn isEndpointSelfTarget(self: *const RouteTable, endpoint: Endpoint) bool {
        return endpointIsSelfTargetConfig(&self.config, endpoint);
    }

    pub fn isProtectedReverseAddress(self: *const RouteTable, address: IpAddress) bool {
        if (isProtectedAddress(address)) return true;
        for (self.config.prefix_routes) |slot| {
            if (slot.used and slot.prefix.contains(address)) return true;
        }
        for (self.config.protected_prefixes) |slot| {
            if (slot.used and slot.prefix.contains(address)) return true;
        }
        for (self.config.trusted_prefixes) |slot| {
            if (slot.used and slot.prefix.contains(address)) return true;
        }
        return false;
    }

    fn isProtectedForwardConfigured(self: *const RouteTable, canonical: []const u8) bool {
        for (self.config.suffix_routes) |slot| {
            if (slot.used and endsWithSuffix(canonical, slot.suffix.slice())) return true;
        }
        for (self.config.protected_suffixes) |slot| {
            if (slot.used and endsWithSuffix(canonical, slot.suffix.slice())) return true;
        }
        for (self.config.views) |slot| {
            if (!slot.used or !slot.local_suffix_set) continue;
            if (endsWithSuffix(canonical, slot.local_suffix.slice())) return true;
        }
        return false;
    }

    pub fn isProtectedForwardName(self: *const RouteTable, raw: []const u8) bool {
        const name = DomainName.parse(raw) catch return true;
        const canonical = name.slice();
        if (nameLooksReverse(canonical)) return true;
        if (isProtectedForwardStatic(canonical)) return true;
        return self.isProtectedForwardConfigured(canonical);
    }

    pub fn decide(self: *const RouteTable, ingress: Ingress, question: Question) Decision {
        var canonical: DomainName = .{};
        return self.decideInternal(ingress, question, &canonical);
    }

    fn decideInternal(
        self: *const RouteTable,
        ingress: Ingress,
        question: Question,
        canonical_out: *DomainName,
    ) Decision {
        canonical_out.len = 0;
        const view_index = switch (self.resolveView(ingress)) {
            .found => |index| index,
            .unknown => return self.rejected(null, .refused, .refused_unknown_view),
            .unknown_listener => return self.rejected(null, .refused, .refused_unknown_listener),
            .ambiguous => return self.rejected(null, .refused, .refused_ambiguous_view),
        };
        const view_name = self.config.views[@as(usize, view_index)].name;

        const canonical = DomainName.parse(question.name) catch {
            return self.rejected(view_name, .refused, .refused_malformed_name);
        };
        canonical_out.* = canonical;
        const text = canonical.slice();

        if (canonical.isBareLabel()) {
            return self.rejected(view_name, .refused, .refused_bare_label);
        }
        if (endsWithSuffix(text, "local.")) {
            return self.rejected(view_name, .refused, .refused_mdns_local);
        }
        if (nameLooksReverse(text)) {
            const address = decodeReverseCanonical(text) catch {
                return self.rejected(view_name, .refused, .refused_malformed_reverse);
            };
            return self.decideReverse(view_index, view_name, address);
        }
        return self.decideForward(view_index, view_name, text);
    }

    fn decideForward(
        self: *const RouteTable,
        view_index: u8,
        view_name: ShortName,
        canonical: []const u8,
    ) Decision {
        var best_index: ?usize = null;
        var best_len: usize = 0;
        for (&self.config.suffix_routes, 0..) |*slot, index| {
            if (!slot.used) continue;
            const suffix = slot.suffix.slice();
            if (!endsWithSuffix(canonical, suffix)) continue;
            if (best_index == null or suffix.len > best_len) {
                best_index = index;
                best_len = suffix.len;
            }
        }
        if (best_index) |index| {
            var decision = self.decideLocal(view_index, view_name, &self.config.suffix_routes[index], .local_nxdomain_protected_name);
            decision.namespace = .{ .kind = .suffix, .slot = @intCast(index) };
            return decision;
        }

        if (self.isProtectedForwardConfigured(canonical)) {
            return self.rejected(view_name, .nxdomain, .local_nxdomain_protected_name);
        }
        if (endsWithSuffix(canonical, "home.arpa.")) {
            return self.rejected(view_name, .nxdomain, .local_nxdomain_home_arpa);
        }
        if (isProtectedForwardStatic(canonical)) {
            return self.rejected(view_name, .nxdomain, .local_nxdomain_protected_name);
        }
        return self.publicDecision(view_name);
    }

    fn decideReverse(
        self: *const RouteTable,
        view_index: u8,
        view_name: ShortName,
        address: IpAddress,
    ) Decision {
        var best_index: ?usize = null;
        var best_len: u8 = 0;
        for (&self.config.prefix_routes, 0..) |*slot, index| {
            if (!slot.used) continue;
            if (!slot.prefix.contains(address)) continue;
            if (best_index == null or slot.prefix.prefix_len > best_len) {
                best_index = index;
                best_len = slot.prefix.prefix_len;
            }
        }
        if (best_index) |index| {
            var decision = self.decideLocal(view_index, view_name, &self.config.prefix_routes[index], .local_nxdomain_protected_reverse);
            decision.namespace = .{ .kind = .prefix, .slot = @intCast(index) };
            return decision;
        }
        if (self.isProtectedReverseAddress(address)) {
            return self.rejected(view_name, .nxdomain, .local_nxdomain_protected_reverse);
        }
        return self.publicDecision(view_name);
    }

    fn rejected(self: *const RouteTable, view_name: ?ShortName, result: ResultCode, reason: Reason) Decision {
        return .{
            .result = result,
            .reason = reason,
            .destination = null,
            .failover = null,
            .view = view_name,
            .generation = self.generation,
        };
    }

    fn decideLocal(
        self: *const RouteTable,
        view_index: u8,
        view_name: ShortName,
        slot: anytype,
        disabled_reason: Reason,
    ) Decision {
        // Specificity wins before enablement or authorization. A disabled or
        // forbidden child must never be retried against its parent.
        if (!slot.enabled) return self.rejected(view_name, .nxdomain, disabled_reason);
        const visible = self.config.views[view_index].visible_mask;
        if (!maskHas(visible, slot.destination)) return self.rejected(view_name, .refused, .refused_visibility);
        const dest = &self.config.destinations[slot.destination];
        if (sharedRouterRestricted(slot.owner_mask, dest, view_index)) {
            return self.rejected(view_name, .refused, .refused_shared_router_restricted);
        }

        var failover: ?*const DestinationSlot = null;
        if (slot.failover != no_destination and maskHas(visible, slot.failover)) {
            const backup = &self.config.destinations[slot.failover];
            if (!sharedRouterRestricted(slot.owner_mask, backup, view_index)) failover = backup;
        }
        return .{
            .result = .noerror,
            .reason = .local_route,
            .destination = DestinationRef{
                .name = dest.name,
                .endpoint = dest.endpoint,
                .kind = .local_router,
            },
            .failover = if (failover) |backup| backup.endpoint else null,
            .failover_name = if (failover) |backup| backup.name else null,
            .view = view_name,
            .generation = self.generation,
        };
    }

    fn publicDecision(self: *const RouteTable, view_name: ShortName) Decision {
        if (!self.config.public_upstream_set) {
            return self.rejected(view_name, .servfail, .servfail_no_public_upstream);
        }
        return .{
            .result = .noerror,
            .reason = .public_route,
            .namespace = .{ .kind = .public },
            .destination = DestinationRef{
                .name = self.config.public_name,
                .endpoint = self.config.public_upstream,
                .kind = .public_upstream,
            },
            .failover = null,
            .view = view_name,
            .generation = self.generation,
        };
    }

    /// Reauthorize the planned primary. Use recheckAttempt for in-flight work
    /// which may have selected a backup.
    pub fn recheck(
        self: *const RouteTable,
        ingress: Ingress,
        question: Question,
        planned: Decision,
    ) RecheckResult {
        const current = self.decide(ingress, question);
        if (planned.destination == null or current.destination == null) {
            return .{ .valid = false, .decision = current };
        }
        const planned_dest = planned.destination.?;
        const current_dest = current.destination.?;
        if (planned.result != .noerror or current.result != .noerror) {
            return .{ .valid = false, .decision = current };
        }
        if (planned.view == null or current.view == null) {
            return .{ .valid = false, .decision = current };
        }
        var valid = planned_dest.endpoint.eql(current_dest.endpoint) and
            planned_dest.kind == current_dest.kind;
        if (valid) {
            const planned_view = planned.view.?;
            const current_view = current.view.?;
            valid = planned_view.eql(&current_view) and planned_dest.name.eql(&current_dest.name);
        }
        return .{ .valid = valid, .decision = current };
    }

    /// Bind the actual peer to the same named grant in both plans. Primary
    /// and backup endpoints cannot coincide, and slots may change on reload.
    pub fn recheckAttempt(
        self: *const RouteTable,
        ingress: Ingress,
        question: Question,
        planned: Decision,
        peer: Endpoint,
    ) RecheckResult {
        var checked = self.recheck(ingress, question, planned);
        if (!checked.valid or planned.destination.?.endpoint.eql(peer)) return checked;
        const current = &checked.decision;
        checked.valid = planned.failover != null and planned.failover.?.eql(peer) and
            current.failover != null and current.failover.?.eql(peer) and
            planned.failover_name != null and current.failover_name != null and
            planned.failover_name.?.eql(&current.failover_name.?);
        return checked;
    }

    pub fn admit(self: *const RouteTable, ingress: Ingress, question: Question, guard: *LoopGuard) LoopAdmission {
        var canonical: DomainName = .{};
        const decision = self.decideInternal(ingress, question, &canonical);
        if (decision.destination == null or canonical.len == 0) {
            return .{ .decision = decision, .key = null, .health_event = false };
        }
        const key = LoopKey{
            .view = decision.view orelse ShortName{},
            .name = canonical,
            .qtype = @backingInt(question.qtype),
        };
        switch (guard.begin(key)) {
            .started => return .{ .decision = decision, .key = key, .health_event = false },
            .loop_detected => return .{
                .decision = self.rejected(decision.view, .servfail, .servfail_loop),
                .key = null,
                .health_event = true,
            },
            .capacity_exceeded => return .{
                .decision = self.rejected(decision.view, .servfail, .servfail_loop_capacity),
                .key = null,
                .health_event = true,
            },
        }
    }
};

fn sharedRouterRestricted(owner_mask: u32, destination: *const DestinationSlot, view_index: u8) bool {
    return !destination.enforce_views and !maskHas(owner_mask, view_index) and maskCount(owner_mask) > 1;
}

pub const RecheckResult = struct {
    valid: bool = false,
    decision: Decision = .{},
};

// ---------------------------------------------------------------------------
// Runtime loop detection and upstream failure handling

pub const LoopKey = struct {
    view: ShortName = .{},
    name: DomainName = .{},
    qtype: u16 = 0,

    pub fn eql(self: *const LoopKey, other: *const LoopKey) bool {
        return self.qtype == other.qtype and self.view.eql(&other.view) and self.name.eql(&other.name);
    }
};

pub const LoopBegin = enum { started, loop_detected, capacity_exceeded };

pub const LoopGuard = struct {
    entries: [max_loop_entries]LoopKey,
    len: usize,

    pub fn init() LoopGuard {
        return .{
            .entries = @splat(LoopKey{}),
            .len = 0,
        };
    }

    pub fn begin(self: *LoopGuard, key: LoopKey) LoopBegin {
        var i: usize = 0;
        while (i < self.len) : (i += 1) {
            if (self.entries[i].eql(&key)) return .loop_detected;
        }
        if (self.len >= max_loop_entries) return .capacity_exceeded;
        self.entries[self.len] = key;
        self.len += 1;
        return .started;
    }

    pub fn finish(self: *LoopGuard, key: LoopKey) void {
        var i: usize = 0;
        while (i < self.len) : (i += 1) {
            if (self.entries[i].eql(&key)) {
                self.len -= 1;
                if (i < self.len) self.entries[i] = self.entries[self.len];
                return;
            }
        }
    }

    pub fn count(self: *const LoopGuard) usize {
        return self.len;
    }
};

pub const LoopAdmission = struct {
    decision: Decision = .{},
    key: ?LoopKey = null,
    health_event: bool = false,
};

pub const UpstreamOutcome = enum {
    positive_answer,
    nodata,
    nxdomain,
    refused,
    timeout,
    upstream_unreachable,
    wrong_source,
};

pub const ResponseClass = enum {
    answer,
    nodata,
    nxdomain,
    refused,
    servfail,
    not_forwarded,
};

pub const OutcomeDisposition = struct {
    response: ResponseClass = .not_forwarded,
    result: ResultCode = .servfail,
    retry_same_destination: bool = false,
    failover_endpoint: ?Endpoint = null,
    public_fallback_allowed: bool = false,
    health_event: bool = false,
};

/// Map an upstream result to a pure routing/failure decision. Temporary
/// failures never synthesize NXDOMAIN and never fall back to the public
/// upstream; only a route's explicitly authorized, view-visible failover
/// endpoint is offered.
pub fn handleUpstreamOutcome(decision: Decision, outcome: UpstreamOutcome) OutcomeDisposition {
    if (decision.destination == null) {
        return .{
            .response = .not_forwarded,
            .result = decision.result,
            .retry_same_destination = false,
            .failover_endpoint = null,
            .public_fallback_allowed = false,
            .health_event = false,
        };
    }
    switch (outcome) {
        .positive_answer => return .{
            .response = .answer,
            .result = .noerror,
            .retry_same_destination = false,
            .failover_endpoint = null,
            .public_fallback_allowed = false,
            .health_event = false,
        },
        .nodata => return .{
            .response = .nodata,
            .result = .noerror,
            .retry_same_destination = false,
            .failover_endpoint = null,
            .public_fallback_allowed = false,
            .health_event = false,
        },
        .nxdomain => return .{
            .response = .nxdomain,
            .result = .nxdomain,
            .retry_same_destination = false,
            .failover_endpoint = null,
            .public_fallback_allowed = false,
            .health_event = false,
        },
        .refused => return .{
            .response = .refused,
            .result = .refused,
            .retry_same_destination = false,
            .failover_endpoint = null,
            .public_fallback_allowed = false,
            .health_event = false,
        },
        .timeout, .upstream_unreachable, .wrong_source => return .{
            .response = .servfail,
            .result = .servfail,
            .retry_same_destination = true,
            .failover_endpoint = if (decision.destination.?.kind == .local_router) decision.failover else null,
            .public_fallback_allowed = false,
            .health_event = true,
        },
    }
}
