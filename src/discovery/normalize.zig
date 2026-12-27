//! Normalization for shared LAN discovery advertisements.
//!
//! The rules here are deliberately boring: DNS names become lowercase with a
//! trailing dot, IP literals are canonicalized while IPv6 scope IDs are
//! preserved, opaque vendor identifiers are never rewritten, and every input
//! is bounded before allocation.
const std = @import("std");
const h = @import("home");

pub const Error = error{
    InvalidName,
    EmptyName,
    LabelTooLong,
    NameTooLong,
    InvalidAddress,
    InvalidScope,
    InvalidPort,
    InvalidAttributes,
    InvalidUtf8,
    TooManyAddresses,
    MetadataTooLarge,
    InvalidUrl,
    FileUrlBlocked,
    UnsupportedScheme,
    OutOfMemory,
};

pub const max_name_bytes = 255;
pub const max_label_bytes = 63;
pub const max_address_bytes = 128;
pub const max_addresses = 8;
pub const max_scope_bytes = 32;
pub const max_attributes_bytes = 8 * 1024;
pub const max_opaque_id_bytes = 256;
pub const max_model_bytes = 128;

fn isAsciiLower(c: u8) bool {
    return c >= 'a' and c <= 'z';
}

fn isAsciiUpper(c: u8) bool {
    return c >= 'A' and c <= 'Z';
}

fn isAsciiDigit(c: u8) bool {
    return c >= '0' and c <= '9';
}

fn asciiLower(c: u8) u8 {
    return if (isAsciiUpper(c)) c + 32 else c;
}

/// Canonicalize a DNS name: lowercase ASCII, trailing dot, validated labels.
/// Returns a slice into `buffer`.
pub fn normalizeDnsNameInto(buffer: []u8, raw: []const u8) Error![]const u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.EmptyName;
    var body = trimmed;
    if (body[body.len - 1] == '.') body = body[0 .. body.len - 1];
    if (body.len == 0) return error.EmptyName;
    if (!std.unicode.utf8ValidateSlice(body)) return error.InvalidUtf8;

    var out_len: usize = 0;
    var label_len: usize = 0;
    for (body) |raw_char| {
        if (raw_char == '.') {
            if (label_len == 0) return error.InvalidName;
            if (label_len > max_label_bytes) return error.LabelTooLong;
            if (out_len + 1 > buffer.len) return error.NameTooLong;
            buffer[out_len] = '.';
            out_len += 1;
            label_len = 0;
            continue;
        }
        if (raw_char < 0x20 or raw_char == 0x7f or raw_char == '\\') return error.InvalidName;
        label_len += 1;
        if (label_len > max_label_bytes) return error.LabelTooLong;
        if (out_len + 1 > buffer.len) return error.NameTooLong;
        buffer[out_len] = asciiLower(raw_char);
        out_len += 1;
    }
    if (label_len == 0) return error.InvalidName;
    if (out_len + 1 > buffer.len or out_len + 1 > max_name_bytes) return error.NameTooLong;
    buffer[out_len] = '.';
    out_len += 1;
    return buffer[0..out_len];
}

pub fn normalizeDnsName(allocator: std.mem.Allocator, raw: []const u8) Error![]u8 {
    var buffer: [max_name_bytes]u8 = undefined;
    const canonical = try normalizeDnsNameInto(&buffer, raw);
    return try allocator.dupe(u8, canonical);
}

/// DNS-SD service types, mirroring the manifest validation rules: lowercase
/// labels of `[a-z0-9_-]` with a trailing dot.
pub fn isValidServiceType(canonical: []const u8) bool {
    if (canonical.len < 3) return false;
    if (canonical[canonical.len - 1] != '.') return false;
    var label_len: usize = 0;
    for (canonical[0 .. canonical.len - 1]) |character| {
        if (character == '.') {
            if (label_len == 0) return false;
            label_len = 0;
            continue;
        }
        const valid = isAsciiLower(character) or isAsciiDigit(character) or
            character == '-' or character == '_';
        if (!valid) return false;
        label_len += 1;
    }
    return label_len != 0;
}

pub fn normalizeServiceType(allocator: std.mem.Allocator, raw: []const u8) Error![]u8 {
    var buffer: [max_name_bytes]u8 = undefined;
    const canonical = normalizeDnsNameInto(&buffer, raw) catch return error.InvalidName;
    if (!isValidServiceType(canonical)) return error.InvalidName;
    return try allocator.dupe(u8, canonical);
}

pub fn canonicalServiceTypeKeyInto(buffer: []u8, raw: []const u8) Error![]const u8 {
    var temp: [max_name_bytes]u8 = undefined;
    const canonical = normalizeDnsNameInto(&temp, raw) catch return error.InvalidName;
    if (!isValidServiceType(canonical)) return error.InvalidName;
    if (canonical.len > buffer.len) return error.NameTooLong;
    @memcpy(buffer[0..canonical.len], canonical);
    return buffer[0..canonical.len];
}

/// Plain non-DNS names (SSDP USN, vendor instance names). Preserves display
/// case and opaque bytes, rejects controls and bounds the length.
pub fn normalizePlainName(allocator: std.mem.Allocator, raw: []const u8) Error![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.EmptyName;
    if (trimmed.len > max_name_bytes) return error.NameTooLong;
    if (!validText(trimmed, false)) return error.InvalidName;
    return try allocator.dupe(u8, trimmed);
}

/// Validate opaque vendor identifiers byte-for-byte (no case folding).
pub fn validateOpaqueId(raw: []const u8) Error!void {
    if (raw.len == 0) return error.EmptyName;
    if (raw.len > max_opaque_id_bytes) return error.NameTooLong;
    if (!validText(raw, false)) return error.InvalidName;
}

/// Printable UTF-8 text; allows newlines/tabs only when `allow_multiline`.
pub fn validText(raw: []const u8, comptime allow_multiline: bool) bool {
    if (!std.unicode.utf8ValidateSlice(raw)) return false;
    for (raw) |c| {
        if (c == 0) return false;
        if (c < 0x20) {
            if (!allow_multiline or (c != '\n' and c != '\t' and c != '\r')) return false;
        }
        if (c == 0x7f) return false;
    }
    return true;
}

pub fn normalizeAttributes(allocator: std.mem.Allocator, raw: []const u8, max_bytes: usize) Error![]u8 {
    if (raw.len > max_bytes) return error.MetadataTooLarge;
    if (raw.len == 0) return allocator.dupe(u8, "") catch return error.OutOfMemory;
    if (!validText(raw, true)) return error.InvalidAttributes;
    return allocator.dupe(u8, raw) catch return error.OutOfMemory;
}

pub const ParsedAddress = struct {
    kind: enum { ipv4, ipv6 },
    bytes: [16]u8 = @splat(0),
    scope: ?[]const u8 = null,
    link_local: bool = false,
    loopback: bool = false,
    multicast: bool = false,
    unspecified: bool = false,
    broadcast: bool = false,

    pub fn isIpv6(self: ParsedAddress) bool {
        return self.kind == .ipv6;
    }

    pub fn ipv4Bytes(self: ParsedAddress) [4]u8 {
        return self.bytes[0..4].*;
    }

    pub fn ipv6Bytes(self: ParsedAddress) [16]u8 {
        return self.bytes;
    }
};

fn validateScope(scope: []const u8) Error!void {
    if (scope.len == 0 or scope.len > max_scope_bytes) return error.InvalidScope;
    for (scope) |c| {
        if (c < 0x21 or c > 0x7e) return error.InvalidScope;
        if (c == '%' or c == '/' or c == '\\' or c == '?' or c == '#') return error.InvalidScope;
    }
}

/// Parse an IPv4 or IPv6 literal (no brackets). IPv6 scope IDs (`%iface` or
/// `%<index>`) are validated and returned verbatim.
pub fn parseAddress(raw: []const u8) Error!ParsedAddress {
    const text = std.mem.trim(u8, raw, " \t\r\n");
    if (text.len == 0 or text.len > max_address_bytes) return error.InvalidAddress;
    if (std.mem.findScalar(u8, text, '[') != null or std.mem.findScalar(u8, text, ']') != null) {
        return error.InvalidAddress;
    }
    if (std.mem.findScalar(u8, text, ':') != null) {
        return parseIpv6(text);
    }
    return parseIpv4(text);
}

fn parseIpv4(text: []const u8) Error!ParsedAddress {
    const parsed = std.Io.net.Ip4Address.parse(text, 0) catch return error.InvalidAddress;
    var result = ParsedAddress{
        .kind = .ipv4,
        .bytes = @splat(0),
    };
    @memcpy(result.bytes[0..4], &parsed.bytes);
    const b = parsed.bytes;
    result.unspecified = b[0] == 0 and b[1] == 0 and b[2] == 0 and b[3] == 0;
    result.loopback = b[0] == 127;
    result.multicast = b[0] >= 224 and b[0] <= 239;
    result.link_local = b[0] == 169 and b[1] == 254;
    result.broadcast = b[0] == 255 and b[1] == 255 and b[2] == 255 and b[3] == 255;
    return result;
}

fn parseIpv6(text: []const u8) Error!ParsedAddress {
    var base = text;
    var scope: ?[]const u8 = null;
    if (std.mem.findScalar(u8, text, '%')) |percent_index| {
        base = text[0..percent_index];
        scope = text[percent_index + 1 ..];
        if (std.mem.findScalar(u8, scope.?, '%') != null) return error.InvalidScope;
        try validateScope(scope.?);
    }
    const Unresolved = std.Io.net.Ip6Address.Unresolved;
    var parsed = Unresolved.parse(base);
    // Zig 0.17.0 assumes every ::ffff: suffix is dotted IPv4. Make one
    // leading zero explicit, retaining :: so a second compression stays invalid.
    if (comptime Unresolved.parse("::ffff:0:0") == .invalid_ip4_mapping) {
        if (parsed == .invalid_ip4_mapping and std.mem.findScalar(u8, base, '.') == null) {
            var expanded: [1 + max_address_bytes]u8 = undefined;
            expanded[0] = '0';
            @memcpy(expanded[1..][0..base.len], base);
            parsed = Unresolved.parse(expanded[0 .. 1 + base.len]);
        }
    }
    switch (parsed) {
        .success => |unresolved| {
            var result = ParsedAddress{
                .kind = .ipv6,
                .bytes = unresolved.bytes,
                .scope = scope,
            };
            const bytes = unresolved.bytes;
            result.multicast = bytes[0] == 0xff;
            result.link_local = bytes[0] == 0xfe and (bytes[1] & 0xc0) == 0x80;
            var all_zero = true;
            for (bytes) |byte| {
                if (byte != 0) {
                    all_zero = false;
                    break;
                }
            }
            var first_fifteen_zero = true;
            for (bytes[0..15]) |byte| {
                if (byte != 0) {
                    first_fifteen_zero = false;
                    break;
                }
            }
            result.unspecified = all_zero;
            result.loopback = first_fifteen_zero and bytes[15] == 1;
            return result;
        },
        else => return error.InvalidAddress,
    }
}

fn writeHex16(out: []u8, len: *usize, value: u16) Error!void {
    if (len.* >= out.len) return error.InvalidAddress;
    const digits = "0123456789abcdef";
    var started = false;
    var shift: u4 = 12;
    var running = true;
    while (running) {
        const nibble: u4 = @truncate(value >> shift);
        if (nibble != 0 or started or shift == 0) {
            if (len.* >= out.len) return error.InvalidAddress;
            out[len.*] = digits[nibble];
            len.* += 1;
            started = true;
        }
        if (shift == 0) {
            running = false;
        } else {
            shift -= 4;
        }
    }
}

/// RFC 5952-style canonical IPv6 formatting (lowercase, longest zero run).
fn formatIp6(bytes: [16]u8, scope: ?[]const u8, output: []u8) Error![]const u8 {
    var parts: [8]u16 = undefined;
    for (0..8) |index| {
        parts[index] = std.mem.readInt(u16, bytes[index * 2 ..][0..2], .big);
    }
    var best_start: usize = 8;
    var best_len: usize = 0;
    var current_start: usize = 0;
    var current_len: usize = 0;
    for (parts, 0..) |part, index| {
        if (part == 0) {
            if (current_len == 0) current_start = index;
            current_len += 1;
            if (current_len > best_len) {
                best_start = current_start;
                best_len = current_len;
            }
        } else {
            current_len = 0;
        }
    }
    if (best_len < 2) {
        best_start = 8;
        best_len = 0;
    }

    var out_len: usize = 0;
    var wrote_any = false;
    var just_compressed = false;
    var index: usize = 0;
    while (index < 8) {
        if (index == best_start) {
            if (out_len + 2 > output.len) return error.InvalidAddress;
            output[out_len] = ':';
            output[out_len + 1] = ':';
            out_len += 2;
            index += best_len;
            wrote_any = true;
            just_compressed = true;
            continue;
        }
        if (wrote_any and !just_compressed) {
            if (out_len + 1 > output.len) return error.InvalidAddress;
            output[out_len] = ':';
            out_len += 1;
        }
        try writeHex16(output, &out_len, parts[index]);
        wrote_any = true;
        just_compressed = false;
        index += 1;
    }
    if (scope) |zone| {
        if (out_len + 1 + zone.len > output.len) return error.InvalidAddress;
        output[out_len] = '%';
        out_len += 1;
        @memcpy(output[out_len .. out_len + zone.len], zone);
        out_len += zone.len;
    }
    return output[0..out_len];
}

/// Canonicalize an IP literal. IPv6 scopes are preserved; a link-local IPv6
/// address without a scope inherits the supplying interface name.
pub fn normalizeAddress(allocator: std.mem.Allocator, raw: []const u8, interface_name: ?[]const u8) Error![]u8 {
    const parsed = try parseAddress(raw);
    var buffer: [max_address_bytes + max_scope_bytes + 8]u8 = undefined;
    const canonical = switch (parsed.kind) {
        .ipv4 => blk: {
            const b = parsed.ipv4Bytes();
            const text = std.fmt.bufPrint(&buffer, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }) catch return error.InvalidAddress;
            break :blk text;
        },
        .ipv6 => blk: {
            var zone = parsed.scope;
            if (zone == null and parsed.link_local) {
                if (interface_name) |iface| {
                    if (iface.len > 0) {
                        try validateScope(iface);
                        zone = iface;
                    }
                }
            }
            break :blk try formatIp6(parsed.ipv6Bytes(), zone, &buffer);
        },
    };
    return allocator.dupe(u8, canonical) catch return error.OutOfMemory;
}

pub fn formatIpv4Bytes(allocator: std.mem.Allocator, bytes: [4]u8) Error![]u8 {
    var buffer: [16]u8 = undefined;
    const text = std.fmt.bufPrint(&buffer, "{d}.{d}.{d}.{d}", .{ bytes[0], bytes[1], bytes[2], bytes[3] }) catch return error.InvalidAddress;
    return allocator.dupe(u8, text) catch return error.OutOfMemory;
}

pub fn formatIpv6Bytes(allocator: std.mem.Allocator, bytes: [16]u8, scope: ?[]const u8) Error![]u8 {
    var buffer: [max_address_bytes + max_scope_bytes + 8]u8 = undefined;
    const text = try formatIp6(bytes, scope, &buffer);
    return allocator.dupe(u8, text) catch return error.OutOfMemory;
}

/// Lowercase ASCII copy used for case-insensitive provisional keys.
pub fn appendLowerAscii(list: *std.ArrayList(u8), allocator: std.mem.Allocator, text: []const u8) !void {
    for (text) |c| {
        try list.append(allocator, asciiLower(c));
    }
}

pub const HintOwned = struct {
    external_id: ?[]u8 = null,
    model: ?[]u8 = null,

    pub fn deinit(self: *HintOwned, allocator: std.mem.Allocator) void {
        if (self.external_id) |value| allocator.free(value);
        if (self.model) |value| allocator.free(value);
        self.* = .{};
    }
};

pub fn copyHint(allocator: std.mem.Allocator, hint: ?h.Hint) Error!HintOwned {
    const source = hint orelse return .{};
    var result = HintOwned{};
    errdefer result.deinit(allocator);
    if (source.external_id) |value| {
        try validateOpaqueId(value);
        result.external_id = try allocator.dupe(u8, value);
    }
    if (source.model) |value| {
        if (value.len == 0 or value.len > max_model_bytes) return error.InvalidName;
        if (!validText(value, false)) return error.InvalidAttributes;
        result.model = try allocator.dupe(u8, value);
    }
    return result;
}

pub fn cloneAdvertisement(allocator: std.mem.Allocator, ad: h.Advertisement) !h.Advertisement {
    const interface = try allocator.dupe(u8, ad.interface);
    errdefer allocator.free(interface);
    const service_type = try allocator.dupe(u8, ad.service_type);
    errdefer allocator.free(service_type);
    const instance_name = try allocator.dupe(u8, ad.instance_name);
    errdefer allocator.free(instance_name);
    const attributes = try allocator.dupe(u8, ad.attributes);
    errdefer allocator.free(attributes);

    const addresses = try allocator.alloc([]const u8, ad.addresses.len);
    var copied: usize = 0;
    errdefer {
        for (addresses[0..copied]) |address| allocator.free(address);
        allocator.free(addresses);
    }
    for (ad.addresses) |address| {
        addresses[copied] = try allocator.dupe(u8, address);
        copied += 1;
    }
    return .{
        .transport = ad.transport,
        .interface = interface,
        .service_type = service_type,
        .instance_name = instance_name,
        .addresses = addresses,
        .port = ad.port,
        .attributes = attributes,
        .expires_mono_ms = ad.expires_mono_ms,
    };
}

pub fn freeAdvertisement(allocator: std.mem.Allocator, ad: h.Advertisement) void {
    allocator.free(ad.interface);
    allocator.free(ad.service_type);
    allocator.free(ad.instance_name);
    allocator.free(ad.attributes);
    for (ad.addresses) |address| allocator.free(address);
    allocator.free(ad.addresses);
}

/// Bytes of normalized metadata attributed to one candidate record.
pub fn metadataBytes(
    ad: h.Advertisement,
    integration_id: []const u8,
    advertised_id: ?[]const u8,
    hint: ?h.Hint,
) usize {
    var total: usize = integration_id.len;
    total +|= ad.interface.len;
    total +|= ad.service_type.len;
    total +|= ad.instance_name.len;
    total +|= ad.attributes.len;
    for (ad.addresses) |address| total +|= address.len;
    if (advertised_id) |id| total +|= id.len;
    if (hint) |value| {
        if (value.external_id) |id| total +|= id.len;
        if (value.model) |model| total +|= model.len;
    }
    return total;
}

pub const Scheme = enum { http, https };

pub const ParsedLocation = struct {
    scheme: Scheme,
    host: []const u8,
    scope: ?[]const u8 = null,
    host_is_ipv6: bool = false,
    port: ?u16 = null,
    path: []const u8,

    pub fn effectivePort(self: ParsedLocation) u16 {
        if (self.port) |port| return port;
        return switch (self.scheme) {
            .http => 80,
            .https => 443,
        };
    }
};

pub const UrlError = error{
    InvalidUrl,
    FileUrlBlocked,
    UnsupportedScheme,
    InvalidPort,
    InvalidHost,
};

fn validSchemeChar(c: u8) bool {
    return isAsciiLower(c) or isAsciiUpper(c) or isAsciiDigit(c) or c == '+' or c == '-' or c == '.';
}

/// Parse a constrained HTTP(S) location. File URLs and other schemes are
/// rejected explicitly; userinfo, fragments, controls and backslashes fail.
pub fn parseHttpLocation(raw: []const u8) UrlError!ParsedLocation {
    if (raw.len == 0 or raw.len > 1024) return error.InvalidUrl;
    for (raw) |c| {
        if (c <= 0x20 or c == 0x7f or c == '\\' or c == '"' or c == '<' or c == '>') return error.InvalidUrl;
    }
    const colon = std.mem.findScalar(u8, raw, ':') orelse return error.InvalidUrl;
    const scheme_text = raw[0..colon];
    if (scheme_text.len == 0) return error.InvalidUrl;
    for (scheme_text) |c| {
        if (!validSchemeChar(c)) return error.InvalidUrl;
    }
    if (std.ascii.eqlIgnoreCase(scheme_text, "file")) return error.FileUrlBlocked;
    const scheme: Scheme = if (std.ascii.eqlIgnoreCase(scheme_text, "http"))
        .http
    else if (std.ascii.eqlIgnoreCase(scheme_text, "https"))
        .https
    else
        return error.UnsupportedScheme;

    const after_scheme = raw[colon + 1 ..];
    if (after_scheme.len < 2 or after_scheme[0] != '/' or after_scheme[1] != '/') return error.InvalidUrl;
    const rest = after_scheme[2..];
    if (rest.len == 0) return error.InvalidUrl;

    var authority_end = rest.len;
    for (rest, 0..) |c, index| {
        if (c == '/' or c == '?') {
            authority_end = index;
            break;
        }
        if (c == '#') return error.InvalidUrl;
    }
    const authority = rest[0..authority_end];
    if (authority.len == 0) return error.InvalidUrl;
    if (std.mem.findScalar(u8, authority, '@') != null) return error.InvalidUrl;

    var result = ParsedLocation{
        .scheme = scheme,
        .host = "",
        .path = rest[authority_end..],
    };

    if (authority[0] == '[') {
        const close_index = std.mem.findScalar(u8, authority, ']') orelse return error.InvalidHost;
        const bracket_host = authority[1..close_index];
        if (bracket_host.len == 0) return error.InvalidHost;
        if (close_index + 1 < authority.len) {
            if (authority[close_index + 1] != ':') return error.InvalidHost;
            result.port = try parsePortText(authority[close_index + 2 ..]);
        }
        // RFC 6874 encodes the zone separator as %25 inside a URI.
        if (std.mem.find(u8, bracket_host, "%25")) |zone_marker| {
            result.host = bracket_host[0..zone_marker];
            result.scope = bracket_host[zone_marker + 3 ..];
            if (result.scope.?.len == 0) return error.InvalidHost;
        } else {
            result.host = bracket_host;
        }
        result.host_is_ipv6 = true;
    } else {
        var host_end = authority.len;
        if (std.mem.findScalar(u8, authority, ':')) |port_colon| {
            if (std.mem.findScalarPos(u8, authority, port_colon + 1, ':')) |_| return error.InvalidHost;
            result.port = try parsePortText(authority[port_colon + 1 ..]);
            host_end = port_colon;
        }
        const host = authority[0..host_end];
        if (host.len == 0 or host.len > 253) return error.InvalidHost;
        for (host) |c| {
            const valid = isAsciiLower(c) or isAsciiUpper(c) or isAsciiDigit(c) or c == '-' or c == '.';
            if (!valid) return error.InvalidHost;
        }
        result.host = host;
    }

    if (std.mem.findScalar(u8, result.path, '#') != null) return error.InvalidUrl;
    return result;
}

fn parsePortText(text: []const u8) UrlError!u16 {
    if (text.len == 0 or text.len > 5) return error.InvalidPort;
    for (text) |c| {
        if (!isAsciiDigit(c)) return error.InvalidPort;
    }
    const value = std.fmt.parseInt(u16, text, 10) catch return error.InvalidPort;
    if (value == 0) return error.InvalidPort;
    return value;
}

/// Combine a URL host (and optional decoded IPv6 scope) into an address
/// literal suitable for `parseAddress`.
pub fn hostLiteralBuffer(buffer: []u8, host: []const u8, scope: ?[]const u8) UrlError![]const u8 {
    if (scope) |zone| {
        if (host.len + 1 + zone.len > buffer.len) return error.InvalidHost;
        @memcpy(buffer[0..host.len], host);
        buffer[host.len] = '%';
        @memcpy(buffer[host.len + 1 .. host.len + 1 + zone.len], zone);
        return buffer[0 .. host.len + 1 + zone.len];
    }
    if (host.len > buffer.len) return error.InvalidHost;
    @memcpy(buffer[0..host.len], host);
    return buffer[0..host.len];
}

test "normalize DNS names and addresses" {
    const allocator = std.testing.allocator;
    const service = try normalizeServiceType(allocator, "_Hue._TCP.LOCAL");
    defer allocator.free(service);
    try std.testing.expectEqualStrings("_hue._tcp.local.", service);

    const instance = try normalizeDnsName(allocator, "Living Room");
    defer allocator.free(instance);
    try std.testing.expectEqualStrings("living room.", instance);

    try std.testing.expectError(error.InvalidName, normalizeServiceType(allocator, "bad service.local."));

    const v6 = try normalizeAddress(allocator, "FE80:0:0:0:0:0:0:1%eth0", null);
    defer allocator.free(v6);
    try std.testing.expectEqualStrings("fe80::1%eth0", v6);

    const scoped = try normalizeAddress(allocator, "fe80::1", "wlan0");
    defer allocator.free(scoped);
    try std.testing.expectEqualStrings("fe80::1%wlan0", scoped);

    const v4 = try normalizeAddress(allocator, "192.168.1.10", null);
    defer allocator.free(v4);
    try std.testing.expectEqualStrings("192.168.1.10", v4);
}

test "IPv4-mapped IPv6 literals accept equivalent hexadecimal and dotted forms" {
    const dotted = try parseAddress("::ffff:192.0.2.1");
    for ([_][]const u8{ "::ffff:c000:201%eth.0", "::fFfF:C000:0201%eth.0" }) |text| {
        const mapped = try parseAddress(text);
        try std.testing.expectEqualSlices(u8, &dotted.bytes, &mapped.bytes);
        try std.testing.expectEqualStrings("eth.0", mapped.scope.?);
    }

    for ([_][]const u8{ "::ffff:g000:201", "::ffff:10000:1", "::ffff::1", "::ffff:192.0.2.256" }) |text| {
        try std.testing.expectError(error.InvalidAddress, parseAddress(text));
    }
}

test "normalize URL parsing rejects file and malformed URLs" {
    const location = try parseHttpLocation("http://192.168.1.20:80/desc.xml");
    try std.testing.expectEqual(@as(u16, 80), location.effectivePort());
    try std.testing.expectEqualStrings("192.168.1.20", location.host);
    try std.testing.expectEqualStrings("/desc.xml", location.path);
    try std.testing.expectError(error.FileUrlBlocked, parseHttpLocation("file:///etc/passwd"));
    try std.testing.expectError(error.UnsupportedScheme, parseHttpLocation("ftp://192.168.1.2/x"));
    try std.testing.expectError(error.InvalidUrl, parseHttpLocation("http://user:pass@192.168.1.2/"));
    try std.testing.expectError(error.InvalidPort, parseHttpLocation("http://192.168.1.2:0/"));

    const v6 = try parseHttpLocation("https://[fe80::1%25eth0]:8443/desc");
    try std.testing.expect(v6.host_is_ipv6);
    try std.testing.expectEqualStrings("fe80::1", v6.host);
    try std.testing.expectEqualStrings("eth0", v6.scope.?);
}
