//! Bounded SSDP M-SEARCH/response codec.
//!
//! Messages are parsed from raw bytes without allocation or network side
//! effects. `LOCATION` is only parsed as a constrained URL shape; destination
//! policy validation happens in `validate.zig` and the engine never fetches a
//! LOCATION target while ingesting an advertisement.
const std = @import("std");
const normalize = @import("normalize.zig");

pub const Error = error{
    InvalidMessage,
    Truncated,
    TooLarge,
    TooManyHeaders,
    LineTooLong,
    InvalidHeader,
    InvalidMethod,
    InvalidRequestLine,
    InvalidStatusLine,
    InvalidHeaderName,
    InvalidHeaderValue,
    DuplicateHeader,
    InvalidServiceType,
    InvalidUsn,
    InvalidMan,
    InvalidMx,
    MissingHeader,
    InvalidCacheControl,
    InvalidUrl,
    FileUrlBlocked,
    UnsupportedScheme,
    InvalidPort,
    InvalidHost,
    OutOfMemory,
};

pub const ParseLimits = struct {
    max_packet_bytes: usize = 8192,
    max_headers: usize = 64,
    max_line_bytes: usize = 1024,
    max_header_value_bytes: usize = 2048,
    max_type_bytes: usize = 256,
    max_location_bytes: usize = 1024,
    max_mx: u16 = 120,
};

pub const Request = struct {
    target: []const u8,
    host: []const u8,
    man: []const u8,
    st: []const u8,
    mx: u16,
};

pub const Response = struct {
    status: u16,
    reason: []const u8,
    location_raw: []const u8,
    location: normalize.ParsedLocation,
    usn: []const u8,
    st: ?[]const u8,
    nt: ?[]const u8,
    max_age_s: ?u64,
};

pub const Message = union(enum) {
    request: Request,
    response: Response,

    pub fn isResponse(self: Message) bool {
        return self == .response;
    }
};

fn validTokenText(text: []const u8, max_len: usize) bool {
    if (text.len == 0 or text.len > max_len) return false;
    for (text) |c| {
        if (c < 0x21 or c > 0x7e) return false;
    }
    return true;
}

fn validHeaderValue(text: []const u8) bool {
    if (!std.unicode.utf8ValidateSlice(text)) return false;
    for (text) |c| {
        if (c == '\r' or c == '\n' or c == 0 or c == 0x7f) return false;
        if (c < 0x20 and c != '\t') return false;
    }
    return true;
}

const Headers = struct {
    host: ?[]const u8 = null,
    man: ?[]const u8 = null,
    st: ?[]const u8 = null,
    nt: ?[]const u8 = null,
    usn: ?[]const u8 = null,
    location: ?[]const u8 = null,
    mx: ?[]const u8 = null,
    cache_control: ?[]const u8 = null,
    count: usize = 0,
};

fn trimOws(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \t");
}

fn parseHeaders(packet: []const u8, start: usize, limits: ParseLimits, headers: *Headers) Error!usize {
    var position = start;
    var header_count: usize = 0;
    while (true) {
        if (position >= packet.len) return error.Truncated;
        const line_end = std.mem.find(u8, packet[position..], "\r\n") orelse return error.Truncated;
        const line = packet[position .. position + line_end];
        position += line_end + 2;
        if (line.len > limits.max_line_bytes) return error.LineTooLong;
        if (line.len == 0) return position;
        if (line[0] == ' ' or line[0] == '\t') return error.InvalidHeader;
        if (std.mem.findScalar(u8, line, '\r') != null or std.mem.findScalar(u8, line, '\n') != null) return error.InvalidHeader;

        const colon = std.mem.findScalar(u8, line, ':') orelse return error.InvalidHeader;
        const name = line[0..colon];
        if (name.len == 0 or name.len > 64) return error.InvalidHeaderName;
        for (name) |c| {
            const valid = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
                (c >= '0' and c <= '9') or c == '-';
            if (!valid) return error.InvalidHeaderName;
        }
        const value = trimOws(line[colon + 1 ..]);
        if (value.len > limits.max_header_value_bytes) return error.InvalidHeaderValue;
        if (!validHeaderValue(value)) return error.InvalidHeaderValue;

        header_count += 1;
        if (header_count > limits.max_headers) return error.TooManyHeaders;

        if (std.ascii.eqlIgnoreCase(name, "host")) {
            if (headers.host != null) return error.DuplicateHeader;
            headers.host = value;
        } else if (std.ascii.eqlIgnoreCase(name, "man")) {
            if (headers.man != null) return error.DuplicateHeader;
            headers.man = value;
        } else if (std.ascii.eqlIgnoreCase(name, "st")) {
            if (headers.st != null) return error.DuplicateHeader;
            headers.st = value;
        } else if (std.ascii.eqlIgnoreCase(name, "nt")) {
            if (headers.nt != null) return error.DuplicateHeader;
            headers.nt = value;
        } else if (std.ascii.eqlIgnoreCase(name, "usn")) {
            if (headers.usn != null) return error.DuplicateHeader;
            headers.usn = value;
        } else if (std.ascii.eqlIgnoreCase(name, "location")) {
            if (headers.location != null) return error.DuplicateHeader;
            headers.location = value;
        } else if (std.ascii.eqlIgnoreCase(name, "mx")) {
            if (headers.mx != null) return error.DuplicateHeader;
            headers.mx = value;
        } else if (std.ascii.eqlIgnoreCase(name, "cache-control")) {
            if (headers.cache_control != null) return error.DuplicateHeader;
            headers.cache_control = value;
        }
    }
}

fn parseMaxAge(value: []const u8) Error!?u64 {
    var search_start: usize = 0;
    while (search_start < value.len) {
        const segment_end = std.mem.findScalarPos(u8, value, search_start, ',') orelse value.len;
        const segment = trimOws(value[search_start..segment_end]);
        if (std.ascii.startsWithIgnoreCase(segment, "max-age")) {
            const after = segment[7..];
            var rest = std.mem.trimStart(u8, after, " \t");
            if (rest.len == 0 or rest[0] != '=') return error.InvalidCacheControl;
            rest = std.mem.trimStart(u8, rest[1..], " \t");
            if (rest.len == 0 or rest.len > 10) return error.InvalidCacheControl;
            for (rest) |c| {
                if (c < '0' or c > '9') return error.InvalidCacheControl;
            }
            return std.fmt.parseInt(u64, rest, 10) catch return error.InvalidCacheControl;
        }
        if (segment_end >= value.len) break;
        search_start = segment_end + 1;
        if (search_start >= value.len) break;
    }
    return null;
}

const FirstLine = union(enum) {
    request,
    response: struct { status: u16, reason: []const u8 },
};

fn parseFirstLine(line: []const u8) Error!FirstLine {
    if (line.len == 0 or line.len > 256) return error.InvalidMessage;
    if (std.mem.startsWith(u8, line, "M-SEARCH ")) {
        var iterator = std.mem.tokenizeScalar(u8, line, ' ');
        const method = iterator.next() orelse return error.InvalidRequestLine;
        const target = iterator.next() orelse return error.InvalidRequestLine;
        const version = iterator.next() orelse return error.InvalidRequestLine;
        if (iterator.next() != null) return error.InvalidRequestLine;
        if (!std.mem.eql(u8, method, "M-SEARCH") or !std.mem.eql(u8, target, "*") or !std.mem.eql(u8, version, "HTTP/1.1")) {
            return error.InvalidRequestLine;
        }
        return .request;
    }
    if (std.mem.startsWith(u8, line, "HTTP/1.1 ")) {
        const rest = line[9..];
        if (rest.len < 3) return error.InvalidStatusLine;
        const code_text = rest[0..3];
        for (code_text) |c| {
            if (c < '0' or c > '9') return error.InvalidStatusLine;
        }
        const status = std.fmt.parseInt(u16, code_text, 10) catch return error.InvalidStatusLine;
        if (status < 100 or status > 599) return error.InvalidStatusLine;
        var reason = rest[3..];
        if (reason.len > 0 and reason[0] != ' ') return error.InvalidStatusLine;
        reason = trimOws(reason);
        if (!validHeaderValue(reason)) return error.InvalidStatusLine;
        return .{ .response = .{ .status = status, .reason = reason } };
    }
    return error.InvalidMessage;
}

pub fn parseMessage(packet: []const u8, limits: ParseLimits) Error!Message {
    if (packet.len == 0) return error.Truncated;
    if (packet.len > limits.max_packet_bytes) return error.TooLarge;
    const first_end = std.mem.find(u8, packet, "\r\n") orelse return error.Truncated;
    const first_line = packet[0..first_end];
    if (first_line.len > limits.max_line_bytes) return error.LineTooLong;
    if (!validHeaderValue(first_line)) return error.InvalidMessage;
    const kind = try parseFirstLine(first_line);

    var headers = Headers{};
    const end_position = try parseHeaders(packet, first_end + 2, limits, &headers);
    if (end_position != packet.len) return error.InvalidMessage;

    switch (kind) {
        .request => {
            if (headers.host == null) return error.MissingHeader;
            const host = headers.host.?;
            if (!std.ascii.eqlIgnoreCase(host, "239.255.255.250:1900") and
                !std.ascii.eqlIgnoreCase(host, "[ff02::c]:1900"))
            {
                return error.InvalidHeaderValue;
            }
            if (headers.man == null) return error.MissingHeader;
            if (!std.ascii.eqlIgnoreCase(headers.man.?, "\"ssdp:discover\"")) return error.InvalidMan;
            if (headers.st == null) return error.MissingHeader;
            if (!validTokenText(headers.st.?, limits.max_type_bytes)) return error.InvalidServiceType;
            if (headers.mx == null) return error.MissingHeader;
            if (headers.mx.?.len == 0 or headers.mx.?.len > 3) return error.InvalidMx;
            for (headers.mx.?) |c| {
                if (c < '0' or c > '9') return error.InvalidMx;
            }
            const mx = std.fmt.parseInt(u16, headers.mx.?, 10) catch return error.InvalidMx;
            if (mx == 0 or mx > limits.max_mx) return error.InvalidMx;
            return .{ .request = .{
                .target = "*",
                .host = host,
                .man = headers.man.?,
                .st = headers.st.?,
                .mx = mx,
            } };
        },
        .response => |first| {
            if (headers.usn == null) return error.MissingHeader;
            if (!validTokenText(headers.usn.?, limits.max_type_bytes)) return error.InvalidUsn;
            if (headers.st == null and headers.nt == null) return error.MissingHeader;
            if (headers.st) |st| {
                if (!validTokenText(st, limits.max_type_bytes)) return error.InvalidServiceType;
            }
            if (headers.nt) |nt| {
                if (!validTokenText(nt, limits.max_type_bytes)) return error.InvalidServiceType;
            }
            if (headers.location == null) return error.MissingHeader;
            const location_raw = headers.location.?;
            if (location_raw.len > limits.max_location_bytes) return error.InvalidHeaderValue;
            const location = normalize.parseHttpLocation(location_raw) catch |err| switch (err) {
                error.InvalidUrl => return error.InvalidUrl,
                error.FileUrlBlocked => return error.FileUrlBlocked,
                error.UnsupportedScheme => return error.UnsupportedScheme,
                error.InvalidPort => return error.InvalidPort,
                error.InvalidHost => return error.InvalidHost,
            };
            const max_age = if (headers.cache_control) |cc| try parseMaxAge(cc) else null;
            return .{ .response = .{
                .status = first.status,
                .reason = first.reason,
                .location_raw = location_raw,
                .location = location,
                .usn = headers.usn.?,
                .st = headers.st,
                .nt = headers.nt,
                .max_age_s = max_age,
            } };
        },
    }
}

/// Build a targeted SSDP M-SEARCH request.
pub fn buildSearch(allocator: std.mem.Allocator, target_type: []const u8, mx: u16) Error![]u8 {
    if (!validTokenText(target_type, 256)) return error.InvalidServiceType;
    if (mx == 0 or mx > 120) return error.InvalidMx;
    return std.fmt.allocPrint(
        allocator,
        "M-SEARCH * HTTP/1.1\r\n" ++
            "HOST: 239.255.255.250:1900\r\n" ++
            "MAN: \"ssdp:discover\"\r\n" ++
            "MX: {d}\r\n" ++
            "ST: {s}\r\n\r\n",
        .{ mx, target_type },
    ) catch return error.OutOfMemory;
}

test "SSDP codec parses search requests and rejects malformed messages" {
    const allocator = std.testing.allocator;
    const built = try buildSearch(allocator, "urn:schemas-upnp-org:device:Basic:1", 1);
    defer allocator.free(built);
    const message = try parseMessage(built, .{});
    try std.testing.expect(message == .request);
    try std.testing.expectEqualStrings("urn:schemas-upnp-org:device:Basic:1", message.request.st);

    const response_text =
        "HTTP/1.1 200 OK\r\n" ++
        "LOCATION: http://192.168.1.20:80/desc.xml\r\n" ++
        "USN: uuid:fixture-bridge\r\n" ++
        "ST: urn:schemas-upnp-org:device:Basic:1\r\n" ++
        "CACHE-CONTROL: max-age=120\r\n\r\n";
    const response = try parseMessage(response_text, .{});
    try std.testing.expect(response == .response);
    try std.testing.expectEqual(@as(u16, 200), response.response.status);
    try std.testing.expectEqualStrings("uuid:fixture-bridge", response.response.usn);
    try std.testing.expectEqual(@as(?u64, 120), response.response.max_age_s);

    const file_location =
        "HTTP/1.1 200 OK\r\n" ++
        "LOCATION: file:///etc/passwd\r\n" ++
        "USN: uuid:x\r\nST: test\r\n\r\n";
    try std.testing.expectError(error.FileUrlBlocked, parseMessage(file_location, .{}));
}
