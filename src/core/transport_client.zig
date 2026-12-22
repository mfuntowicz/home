//! One device HTTP exchange per Unix connection. The Rust service owns DNS,
//! HTTP framing and TLS. No failed exchange is replayed here, including when
//! the peer closes before acknowledging a write.
const std = @import("std");
const h = @import("home");
const linux = std.os.linux;

const max_request = 128 * 1024;
const max_body = 4 * 1024 * 1024;
const max_response = 6 * max_body + 1024;
const max_headers = 32;
const max_header_bytes = 32 * 1024;

pub const TransportClient = struct {
    pub const default_socket = "/run/home-http-transport/transport.sock";

    allocator: std.mem.Allocator,
    address: linux.sockaddr.un,
    address_len: linux.socklen_t,
    next_id: u64 = 1,
    reply: ?std.json.Parsed(Response) = null,
    /// A service-reported device error is not an IPC outage.
    socket_unavailable: bool = false,

    pub fn init(allocator: std.mem.Allocator, path: []const u8) h.DriverError!TransportClient {
        var address = std.mem.zeroes(linux.sockaddr.un);
        if (!std.fs.path.isAbsolute(path) or path.len >= address.path.len or hasControl(path)) return error.InvalidConfig;
        address.family = linux.AF.UNIX;
        @memcpy(address.path[0..path.len], path);
        return .{
            .allocator = allocator,
            .address = address,
            .address_len = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1),
        };
    }

    pub fn deinit(self: *TransportClient) void {
        self.clearReply();
        self.* = undefined;
    }

    fn clearReply(self: *TransportClient) void {
        if (self.reply) |parsed| parsed.deinit();
        self.reply = null;
    }

    pub fn transport(self: *TransportClient) h.Transport {
        return .{ .ptr = self, .send_fn = send };
    }

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *TransportClient = @ptrCast(@alignCast(ptr));
        errdefer self.clearReply();
        var frame: [4 + max_request]u8 = undefined;
        var writer = std.Io.Writer.fixed(frame[4..]);
        defer @memset(@as([]volatile u8, writer.buffered()), 0);
        const id = self.next_id;
        try encode(&writer, request, id);
        const size = writer.buffered().len;
        std.mem.writeInt(u32, frame[0..4], @intCast(size), .big);
        self.next_id = if (id == std.math.maxInt(u64)) 1 else id + 1;

        const payload = self.exchange(frame[0 .. 4 + size], request) catch |err| {
            self.socket_unavailable = err == error.Transport or err == error.Unauthorized;
            return err;
        };
        self.socket_unavailable = false;
        defer self.allocator.free(payload);
        // Keep only the decoded strings, not the potentially 6x larger JSON
        // frame. The previous reply may itself be referenced by this request.
        const parsed = std.json.parseFromSlice(Response, self.allocator, payload, .{
            .allocate = .alloc_always,
            .max_value_len = max_body,
        }) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidResponse;
        errdefer parsed.deinit();
        response.* = try parsed.value.unpack(id, request.tls_peer);
        self.clearReply();
        self.reply = parsed;
    }

    fn exchange(self: *TransportClient, frame: []const u8, request: h.TransportRequest) h.DriverError![]u8 {
        const deadline = nowMs() + request.timeout_ms;
        const fd = try self.connect(deadline);
        defer _ = linux.close(fd);
        try writeAll(fd, frame, deadline);
        // Rust intentionally drains a Hue stream until its entire HTTP budget
        // expires, then returns complete SSE blocks. Allow a bounded IPC turn
        // for that final frame without extending a physical write's deadline.
        const reply_deadline = if (std.mem.eql(u8, request.key, "GET /eventstream/clip/v2")) deadline + 50 else deadline;
        var prefix: [4]u8 = undefined;
        try readAll(fd, &prefix, reply_deadline, error.Transport);
        const len = std.mem.readInt(u32, &prefix, .big);
        if (len == 0 or len > max_response) return error.InvalidResponse;
        const payload = try self.allocator.alloc(u8, len);
        errdefer self.allocator.free(payload);
        try readAll(fd, payload, reply_deadline, error.InvalidResponse);
        return payload;
    }

    fn connect(self: *const TransportClient, deadline: u64) h.DriverError!linux.fd_t {
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.Transport;
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        switch (linux.errno(linux.connect(fd, @ptrCast(&self.address), self.address_len))) {
            .SUCCESS => {},
            .INPROGRESS, .INTR => {
                try waitFd(fd, linux.POLL.OUT, deadline);
                var socket_error: i32 = 0;
                var len: linux.socklen_t = @sizeOf(i32);
                const result = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&socket_error), &len);
                if (linux.errno(result) != .SUCCESS or socket_error != 0) return error.Transport;
            },
            .ACCES, .PERM => return error.Unauthorized,
            // AF_UNIX EAGAIN means the listener's queue is full, not that a
            // connection has been established or is pending on this fd.
            else => return error.Transport,
        }
        return fd;
    }
};

fn nowMs() u64 {
    return (h.io.Clock{}).nowMs();
}

fn waitFd(fd: linux.fd_t, events: i16, deadline: u64) h.DriverError!void {
    var fds = [_]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
    while (true) {
        const remaining = deadline -| nowMs();
        if (remaining == 0) return error.Timeout;
        const rc = linux.poll(&fds, 1, @intCast(remaining));
        switch (linux.errno(rc)) {
            .INTR => continue,
            .SUCCESS => {
                if (rc == 0) return error.Timeout;
                // A stream can have both queued data and POLLHUP. Let read
                // consume the last bytes and distinguish EOF from a short frame.
                if (fds[0].revents & events != 0) return;
                if (events == linux.POLL.IN and fds[0].revents & linux.POLL.HUP != 0) return;
                return error.Transport;
            },
            else => return error.Transport,
        }
    }
}

fn writeAll(fd: linux.fd_t, bytes: []const u8, deadline: u64) h.DriverError!void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        if (nowMs() >= deadline) return error.Timeout;
        const rc = linux.sendto(fd, bytes[offset..].ptr, bytes.len - offset, linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.Transport;
                offset += rc;
            },
            .INTR => continue,
            .AGAIN => try waitFd(fd, linux.POLL.OUT, deadline),
            else => return error.Transport,
        }
    }
}

fn readAll(fd: linux.fd_t, bytes: []u8, deadline: u64, empty_error: h.DriverError) h.DriverError!void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        if (nowMs() >= deadline) return error.Timeout;
        const rc = linux.read(fd, bytes[offset..].ptr, bytes.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return if (offset == 0) empty_error else error.InvalidResponse;
                offset += rc;
            },
            .INTR => continue,
            .AGAIN => try waitFd(fd, linux.POLL.IN, deadline),
            else => return error.Transport,
        }
    }
}

fn hasControl(bytes: []const u8) bool {
    for (bytes) |c| if (c < 0x20 or c == 0x7f) return true;
    return false;
}

fn encode(writer: *std.Io.Writer, request: h.TransportRequest, id: u64) h.DriverError!void {
    if (request.timeout_ms == 0 or request.timeout_ms > 60_000 or request.headers.len > max_headers or
        request.key.len > max_header_bytes or request.body.len > max_request or
        hasControl(request.body) or !std.unicode.utf8ValidateSlice(request.body)) return error.InvalidConfig;
    const space = std.mem.findScalar(u8, request.key, ' ') orelse return error.InvalidConfig;
    const method = request.key[0..space];
    for ([_][]const u8{ "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE" }) |allowed| {
        if (std.mem.eql(u8, method, allowed)) break;
    } else return error.InvalidConfig;
    const path = request.key[space + 1 ..];
    if (path.len == 0 or path[0] != '/' or std.mem.startsWith(u8, path, "//")) return error.InvalidConfig;
    for (path) |c| if (c < 0x21 or c > 0x7e or c == '#' or c == '\\') return error.InvalidConfig;

    const target: h.TransportRequest.HttpPeer = if (request.tls_peer) |peer| blk: {
        if (request.http_peer != null or (peer.port != 443 and peer.port != 8443) or
            peer.external_id.len == 0 or peer.external_id.len > 128) return error.InvalidConfig;
        for (peer.external_id) |c| {
            if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_' and c != '.' and c != ':') return error.InvalidConfig;
        }
        break :blk .{ .endpoint = peer.endpoint, .port = peer.port };
    } else if (request.http_peer) |peer| blk: {
        if (peer.port != 80) return error.InvalidConfig;
        break :blk peer;
    } else return error.InvalidConfig;
    if (!h.lan_address.validEndpoint(target.endpoint)) return error.InvalidConfig;
    var header_bytes = request.key.len + target.endpoint.len;
    for (request.headers) |header| {
        if (header.name.len == 0 or header.name.len > max_header_bytes or header.value.len > max_header_bytes) return error.InvalidConfig;
        header_bytes += header.name.len + header.value.len + 4;
        if (header_bytes > max_header_bytes) return error.InvalidConfig;
        for (header.name) |c| {
            if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return error.InvalidConfig;
        }
        for (header.value) |c| if (c < 0x20 or c > 0x7e) return error.InvalidConfig;
        if (request.tls_peer == null and (std.ascii.eqlIgnoreCase(header.name, "Authorization") or
            std.ascii.eqlIgnoreCase(header.name, "Cookie") or std.ascii.eqlIgnoreCase(header.name, "hue-application-key"))) return error.InvalidConfig;
    }

    std.json.Stringify.value(.{
        .version = @as(u8, 1),
        .request_id = id,
        .method = method,
        .path = path,
        .endpoint = target.endpoint,
        .port = target.port,
        .headers = request.headers,
        .body = request.body,
        .timeout_ms = request.timeout_ms,
        .tls = request.tls_peer != null,
        .tls_external_id = if (request.tls_peer) |peer| peer.external_id else null,
    }, .{ .emit_null_optional_fields = false }, writer) catch return error.InvalidConfig;
}

// The generic integer and byte-slice JSON decoders also accept quoted numbers
// and arrays of bytes. Neither is part of this protocol.
const Number = struct {
    value: u64,

    pub fn jsonParse(_: std.mem.Allocator, scanner: *std.json.Scanner, _: std.json.ParseOptions) !Number {
        const token = try scanner.next();
        if (token != .number) return error.UnexpectedToken;
        return .{ .value = try std.fmt.parseInt(u64, token.number, 10) };
    }
};

const Text = struct {
    value: []const u8,

    pub fn jsonParse(allocator: std.mem.Allocator, scanner: *std.json.Scanner, options: std.json.ParseOptions) !Text {
        if (try scanner.peekNextTokenType() != .string) return error.UnexpectedToken;
        return .{ .value = try std.json.innerParse([]const u8, allocator, scanner, options) };
    }
};

const Response = struct {
    version: Number,
    request_id: Number,
    ok: bool,
    status: Number,
    body: Text,
    verified_peer_id: ?Text = null,
    @"error": ?Text = null,

    fn unpack(self: Response, id: u64, expected: ?h.TransportRequest.TlsPeer) h.DriverError!h.TransportResponse {
        if (self.version.value != 1 or self.request_id.value != id) return error.InvalidResponse;
        if (!self.ok) {
            if (self.status.value != 0 or self.body.value.len != 0 or self.verified_peer_id != null) return error.InvalidResponse;
            const code = (self.@"error" orelse return error.InvalidResponse).value;
            if (std.mem.eql(u8, code, "unauthorized")) return error.Unauthorized;
            if (std.mem.eql(u8, code, "timeout")) return error.Timeout;
            if (std.mem.eql(u8, code, "invalid_response")) return error.InvalidResponse;
            if (std.mem.eql(u8, code, "invalid_config")) return error.InvalidConfig;
            return error.Transport;
        }
        if (self.@"error" != null or self.status.value < 200 or self.status.value > 599 or self.body.value.len > max_body) return error.InvalidResponse;
        const verified = if (self.verified_peer_id) |peer| peer.value else null;
        if (expected) |peer| {
            if (!std.mem.eql(u8, verified orelse return error.Unauthorized, peer.external_id)) return error.Unauthorized;
        } else if (verified != null) return error.InvalidResponse;
        return .{ .status = @intCast(self.status.value), .body = self.body.value, .verified_peer_id = verified };
    }
};
