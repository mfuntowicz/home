//! Loopback-only HTTP transport for the supervised GenieX-style process.
//! It supports only literal loopback endpoints, bounded responses, explicit
//! timeouts and cooperative cancellation. No shell, arbitrary network tools,
//! credentials, command socket or redirect following is provided.

const std = @import("std");
const home = @import("home");
const types = @import("types.zig");

pub const HttpError = error{
    Unavailable,
    Timeout,
    Cancelled,
    TransportFailure,
    OutOfMemory,
    ResponseTooLarge,
    ProtocolError,
};

pub const Method = enum { get, post };

pub const HttpRequest = struct {
    method: Method = .get,
    path: []const u8 = "/",
    body: []const u8 = "",
    timeout_ms: u32 = 1_000,
    connect_timeout_ms: u32 = 500,
    max_response_bytes: usize = 64 * 1024,
    cancellation: ?*const home.Cancellation = null,

    pub fn validate(self: HttpRequest) HttpError!void {
        if (self.path.len == 0 or self.path[0] != '/') return error.ProtocolError;
        if (std.mem.findAny(u8, self.path, " \t\r\n?#\\") != null) return error.ProtocolError;
        if (self.timeout_ms == 0 or self.timeout_ms > 120_000) return error.ProtocolError;
        if (self.connect_timeout_ms == 0 or self.connect_timeout_ms > 120_000) return error.ProtocolError;
        if (self.body.len > 256 * 1024) return error.ProtocolError;
    }
};

pub const HttpResponse = struct {
    status: u16 = 0,
    body: []u8 = &.{},

    pub fn deinit(self: *HttpResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
        self.* = .{};
    }
};

pub const HttpTransport = struct {
    ctx: ?*anyopaque = null,
    send_fn: ?*const fn (
        ctx: ?*anyopaque,
        allocator: std.mem.Allocator,
        request: HttpRequest,
        out: *HttpResponse,
    ) HttpError!void = null,

    pub fn send(
        self: HttpTransport,
        allocator: std.mem.Allocator,
        request: HttpRequest,
    ) HttpError!HttpResponse {
        const send_fn = self.send_fn orelse return error.TransportFailure;
        var response = HttpResponse{};
        errdefer response.deinit(allocator);
        try request.validate();
        try send_fn(self.ctx, allocator, request, &response);
        return response;
    }
};

fn timeoutFromMs(duration_ms: u32) std.Io.Timeout {
    return .{ .duration = .{
        .raw = .{ .nanoseconds = @as(i96, duration_ms) * std.time.ns_per_ms },
        .clock = .awake,
    } };
}

fn remainingTimeout(deadline: std.Io.Timestamp, now: std.Io.Timestamp, max_chunk_ms: u32) ?std.Io.Timeout {
    const remaining = now.durationTo(deadline);
    if (remaining.nanoseconds <= 0) return null;
    const remaining_ns = @min(remaining.nanoseconds, @as(i96, max_chunk_ms) * std.time.ns_per_ms);
    return .{ .duration = .{ .raw = .{ .nanoseconds = remaining_ns }, .clock = .awake } };
}

fn mapConnectError(err: anyerror) HttpError {
    return switch (err) {
        error.Canceled => error.Cancelled,
        error.Timeout => error.Timeout,
        error.ConnectionRefused,
        error.ConnectionResetByPeer,
        error.NetworkDown,
        error.HostUnreachable,
        error.NetworkUnreachable,
        error.AddressUnavailable,
        => error.Unavailable,
        else => error.TransportFailure,
    };
}

fn mapIoError(err: anyerror) HttpError {
    return switch (err) {
        error.Canceled => error.Cancelled,
        error.Timeout => error.Timeout,
        error.ConnectionResetByPeer,
        error.NetworkDown,
        error.SocketUnconnected,
        => error.Unavailable,
        else => error.TransportFailure,
    };
}

fn checkCancellation(cancellation: ?*const home.Cancellation) HttpError!void {
    if (cancellation) |cancellation_ptr| {
        if (cancellation_ptr.isCancelled()) return error.Cancelled;
    }
}

fn writeAllBytes(
    io: std.Io,
    stream: std.Io.net.Stream,
    bytes: []const u8,
    deadline: std.Io.Timestamp,
    cancellation: ?*const home.Cancellation,
) HttpError!void {
    var sent: usize = 0;
    while (sent < bytes.len) {
        try checkCancellation(cancellation);
        const now = std.Io.Timestamp.now(io, .awake);
        const timeout = remainingTimeout(deadline, now, 250) orelse return error.Timeout;
        const result = io.operateTimeout(.{
            .net_write = .{
                .socket_handle = stream.socket.handle,
                .header = &.{},
                .data = &[_][]const u8{bytes[sent..]},
                .splat = 1,
            },
        }, timeout) catch |err| return mapIoError(err);
        const written = result.net_write catch |err| return mapIoError(err);
        if (written == 0) return error.TransportFailure;
        sent += written;
    }
}

fn readLoopbackResponse(
    io: std.Io,
    stream: std.Io.net.Stream,
    allocator: std.mem.Allocator,
    request: HttpRequest,
) HttpError!HttpResponse {
    var raw: std.ArrayListUnmanaged(u8) = .empty;
    defer raw.deinit(allocator);
    const raw_limit = std.math.add(usize, request.max_response_bytes, 8 * 1024 + 4096) catch return error.ResponseTooLarge;
    var chunk: [4096]u8 = undefined;
    var read_buffers = [_][]u8{&chunk};
    const deadline = std.Io.Timestamp.now(io, .awake).addDuration(.{ .nanoseconds = @as(i96, request.timeout_ms) * std.time.ns_per_ms });
    var eof = false;
    while (!eof) {
        try checkCancellation(request.cancellation);
        const now = std.Io.Timestamp.now(io, .awake);
        const timeout = remainingTimeout(deadline, now, 250) orelse return error.Timeout;
        const result = io.operateTimeout(.{
            .net_read = .{
                .socket_handle = stream.socket.handle,
                .data = &read_buffers,
            },
        }, timeout) catch |err| return mapIoError(err);
        const read_result = result.net_read catch |err| return mapIoError(err);
        const count = read_result.data_len;
        if (count == 0) {
            eof = true;
            break;
        }
        const new_len = std.math.add(usize, raw.items.len, count) catch return error.ResponseTooLarge;
        if (new_len > raw_limit) return error.ResponseTooLarge;
        try raw.appendSlice(allocator, chunk[0..count]);
    }

    const raw_bytes = raw.items;
    const header_end = std.mem.findScalar(u8, raw_bytes, 0x0a) orelse return error.ProtocolError;
    if (header_end + 1 >= raw_bytes.len) return error.ProtocolError;
    const status_line = raw_bytes[0..header_end];
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 ") and !std.mem.startsWith(u8, status_line, "HTTP/1.0 ")) return error.ProtocolError;
    const status = parseStatus(status_line) orelse return error.ProtocolError;

    const header_block_end = std.mem.indexOf(u8, raw_bytes[header_end + 1 ..], "\r\n\r\n") orelse return error.ProtocolError;
    const header_block = raw_bytes[header_end + 1 ..][0 .. header_block_end + 2];
    if (header_block.len > 8 * 1024) return error.ResponseTooLarge;
    const body_start = header_end + 1 + header_block_end + 4;

    var content_length: ?usize = null;
    var chunked = false;
    var line_iter = std.mem.splitScalar(u8, header_block, '\n');
    while (line_iter.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, "\r");
        if (line.len == 0) continue;
        const separator = std.mem.findScalar(u8, line, ':') orelse return error.ProtocolError;
        const name = std.mem.trim(u8, line[0..separator], " ");
        const value = std.mem.trim(u8, line[separator + 1 ..], " ");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseInt(usize, value, 10) catch return error.ProtocolError;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            chunked = std.ascii.eqlIgnoreCase(value, "chunked");
            if (!chunked and !std.ascii.eqlIgnoreCase(value, "identity")) return error.ProtocolError;
        } else if (std.ascii.eqlIgnoreCase(name, "content-encoding")) {
            if (value.len != 0 and !std.ascii.eqlIgnoreCase(value, "identity")) return error.ProtocolError;
        }
    }

    const body_bytes = raw_bytes[body_start..];
    if (content_length) |length| {
        if (length > request.max_response_bytes) return error.ResponseTooLarge;
        if (body_bytes.len < length) return error.ProtocolError;
        const body = try allocator.dupe(u8, body_bytes[0..length]);
        errdefer allocator.free(body);
        return .{ .status = status, .body = body };
    }
    if (chunked) {
        const body = try decodeChunked(allocator, body_bytes, request.max_response_bytes);
        errdefer allocator.free(body);
        return .{ .status = status, .body = body };
    }
    if (body_bytes.len > request.max_response_bytes) return error.ResponseTooLarge;
    const body = try allocator.dupe(u8, body_bytes);
    errdefer allocator.free(body);
    return .{ .status = status, .body = body };
}

fn decodeChunked(allocator: std.mem.Allocator, input: []const u8, max_body: usize) HttpError![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    var pos: usize = 0;
    while (true) {
        const line_end = std.mem.findScalar(u8, input[pos..], '\n') orelse return error.ProtocolError;
        const size_text = std.mem.trim(u8, input[pos .. pos + line_end], "\r");
        const size = std.fmt.parseInt(usize, size_text, 16) catch return error.ProtocolError;
        pos += line_end + 1;
        if (size == 0) break;
        const new_len = std.math.add(usize, out.items.len, size) catch return error.ResponseTooLarge;
        if (new_len > max_body) return error.ResponseTooLarge;
        if (pos + size + 2 > input.len) return error.ProtocolError;
        if (!std.mem.eql(u8, input[pos + size ..][0..2], "\r\n")) return error.ProtocolError;
        try out.appendSlice(allocator, input[pos .. pos + size]);
        pos += size + 2;
    }
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn parseStatus(line: []const u8) ?u16 {
    const space = std.mem.findScalar(u8, line, ' ') orelse return null;
    const text = line[space + 1 ..];
    if (text.len < 3) return null;
    return std.fmt.parseInt(u16, text[0..3], 10) catch null;
}

fn deadlineFromRequest(io: std.Io, request: HttpRequest) std.Io.Timestamp {
    return std.Io.Timestamp.now(io, .awake).addDuration(.{ .nanoseconds = @as(i96, request.timeout_ms) * std.time.ns_per_ms });
}

fn addressFromEndpoint(endpoint: types.Endpoint) std.Io.net.IpAddress {
    if (endpoint.family == .ipv4) {
        return .{ .ip4 = .{
            .bytes = endpoint.bytes[0..4].*,
            .port = endpoint.port,
        } };
    }
    const ip6 = std.Io.net.Ip6Address{ .bytes = endpoint.bytes, .port = endpoint.port };
    return .{ .ip6 = ip6 };
}

fn hostHeader(writer: *std.Io.Writer, endpoint: types.Endpoint) HttpError!void {
    if (endpoint.family == .ipv4) {
        const bytes = endpoint.bytes[0..4];
        writer.print("{d}.{d}.{d}.{d}:{d}", .{ bytes[0], bytes[1], bytes[2], bytes[3], endpoint.port }) catch return error.OutOfMemory;
    } else {
        writer.print("[::1]:{d}", .{endpoint.port}) catch return error.OutOfMemory;
    }
}

fn requestBytes(
    allocator: std.mem.Allocator,
    endpoint: types.Endpoint,
    request: HttpRequest,
) HttpError![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    const method_name = switch (request.method) {
        .get => "GET",
        .post => "POST",
    };
    writer.writeAll(method_name) catch return error.OutOfMemory;
    writer.writeByte(' ') catch return error.OutOfMemory;
    writer.writeAll(request.path) catch return error.OutOfMemory;
    writer.writeAll(" HTTP/1.1\r\nHost: ") catch return error.OutOfMemory;
    try hostHeader(writer, endpoint);
    writer.writeAll("\r\nAccept: application/json\r\nUser-Agent: homed-ai/1\r\nConnection: close\r\n") catch return error.OutOfMemory;
    if (request.body.len != 0) {
        writer.print("Content-Type: application/json\r\nContent-Length: {d}\r\n", .{request.body.len}) catch return error.OutOfMemory;
    } else if (request.method == .post) {
        writer.writeAll("Content-Length: 0\r\n") catch return error.OutOfMemory;
    }
    writer.writeAll("\r\n") catch return error.OutOfMemory;
    const bytes = out.toOwnedSlice() catch return error.OutOfMemory;
    errdefer allocator.free(bytes);

    const full = try allocator.alloc(u8, bytes.len + request.body.len);
    @memcpy(full[0..bytes.len], bytes);
    @memcpy(full[bytes.len..], request.body);
    allocator.free(bytes);
    return full;
}

/// Sends one bounded HTTP request to the configured loopback endpoint and
/// returns an allocated response body. The endpoint is already validated and
/// can never be a hostname, non-loopback address, path or credential URL.
pub fn sendLoopback(
    io: std.Io,
    allocator: std.mem.Allocator,
    endpoint: types.Endpoint,
    request: HttpRequest,
) HttpError!HttpResponse {
    request.validate() catch |err| return err;
    try checkCancellation(request.cancellation);

    const address = addressFromEndpoint(endpoint);
    const stream = std.Io.net.IpAddress.connect(&address, io, .{
        .mode = .stream,
    }) catch |err| return mapConnectError(err);
    defer stream.close(io);
    try checkCancellation(request.cancellation);

    const request_payload = requestBytes(allocator, endpoint, request) catch |err| return err;
    defer allocator.free(request_payload);
    const deadline = std.Io.Timestamp.now(io, .awake).addDuration(.{ .nanoseconds = @as(i96, request.timeout_ms) * std.time.ns_per_ms });
    try writeAllBytes(io, stream, request_payload, deadline, request.cancellation);
    return readLoopbackResponse(io, stream, allocator, request);
}
