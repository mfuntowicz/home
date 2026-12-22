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
const max_dtls_response = 512 * 1024;
const max_dtls_payload = 16 * 1024;
const max_dtls_certificate = 32 * 1024;
const max_dtls_events = 8;
const max_dtls_wait_ms = 50;
const dtls_poll_ipc_grace_ms = 1_000;
const dtls_mint_timeout_ms = 12_000;

pub const TransportClient = struct {
    pub const default_socket = "/run/home-http-transport/transport.sock";

    allocator: std.mem.Allocator,
    address: linux.sockaddr.un,
    address_len: linux.socklen_t,
    next_id: u64 = 1,
    reply: ?std.json.Parsed(Response) = null,
    /// Decoded DTLS response allocations. They are borrowed until the next
    /// DTLS call, then zeroed and released before the next IPC exchange.
    dtls_buffers: std.ArrayListUnmanaged([]u8) = .empty,
    dtls_events: []h.DtlsEvent = &.{},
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
        self.clearDtls();
        self.dtls_buffers.deinit(self.allocator);
        self.* = undefined;
    }

    fn clearReply(self: *TransportClient) void {
        if (self.reply) |parsed| parsed.deinit();
        self.reply = null;
    }

    fn clearDtls(self: *TransportClient) void {
        for (self.dtls_buffers.items) |buffer| {
            @memset(@as([]volatile u8, buffer), 0);
            self.allocator.free(buffer);
        }
        self.dtls_buffers.clearRetainingCapacity();
        if (self.dtls_events.len != 0) {
            self.allocator.free(self.dtls_events);
            self.dtls_events = &.{};
        }
    }

    pub fn transport(self: *TransportClient) h.Transport {
        return .{ .ptr = self, .send_fn = send };
    }

    pub fn dtlsTransport(self: *TransportClient) h.DtlsTransport {
        return .{
            .ptr = self,
            .open_fn = openDtlsFn,
            .send_fn = sendDtlsFn,
            .poll_fn = pollDtlsFn,
            .close_fn = closeDtlsFn,
            .mint_certificate_fn = mintDtlsCertificateFn,
        };
    }

    fn openDtlsFn(ptr: *anyopaque, options: h.DtlsOpenOptions, session_id: *u64) h.DriverError!void {
        const self: *TransportClient = @ptrCast(@alignCast(ptr));
        return self.dtlsOpen(options, session_id);
    }

    fn sendDtlsFn(ptr: *anyopaque, session_id: u64, payload: []const u8, timeout_ms: u32) h.DriverError!void {
        const self: *TransportClient = @ptrCast(@alignCast(ptr));
        return self.dtlsSend(session_id, payload, timeout_ms);
    }

    fn pollDtlsFn(ptr: *anyopaque, session_id: u64, after_seq: u64, wait_ms: u32, max_events: u8, result: *h.DtlsPollResult) h.DriverError!void {
        const self: *TransportClient = @ptrCast(@alignCast(ptr));
        return self.dtlsPoll(session_id, after_seq, wait_ms, max_events, result);
    }

    fn closeDtlsFn(ptr: *anyopaque, session_id: u64, timeout_ms: u32) h.DriverError!void {
        const self: *TransportClient = @ptrCast(@alignCast(ptr));
        return self.dtlsClose(session_id, timeout_ms);
    }

    fn mintDtlsCertificateFn(ptr: *anyopaque, certificate: *h.DtlsCertificate) h.DriverError!void {
        const self: *TransportClient = @ptrCast(@alignCast(ptr));
        return self.dtlsMintCertificate(certificate);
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
        // Rust intentionally drains a Hue stream until its entire HTTP budget
        // expires, then returns complete SSE blocks. Allow a bounded IPC turn
        // for that final frame without extending a physical write's deadline.
        const grace: u32 = if (std.mem.eql(u8, request.key, "GET /eventstream/clip/v2")) 50 else 0;
        return self.exchangeFrame(frame, request.timeout_ms, grace, max_response);
    }

    fn exchangeFrame(self: *TransportClient, frame: []const u8, timeout_ms: u32, reply_grace_ms: u32, max_response_bytes: usize) h.DriverError![]u8 {
        const deadline = nowMs() +| timeout_ms;
        const fd = try self.connect(deadline);
        defer _ = linux.close(fd);
        try writeAll(fd, frame, deadline);
        const reply_deadline = deadline +| reply_grace_ms;
        var prefix: [4]u8 = undefined;
        try readAll(fd, &prefix, reply_deadline, error.Transport);
        const len = std.mem.readInt(u32, &prefix, .big);
        if (len == 0 or @as(usize, len) > max_response_bytes) return error.InvalidResponse;
        const payload = try self.allocator.alloc(u8, len);
        errdefer self.allocator.free(payload);
        try readAll(fd, payload, reply_deadline, error.InvalidResponse);
        return payload;
    }

    fn exchangeDtls(self: *TransportClient, frame: []const u8, timeout_ms: u32, reply_grace_ms: u32) h.DriverError![]u8 {
        const payload = self.exchangeFrame(frame, timeout_ms, reply_grace_ms, max_dtls_response) catch |err| {
            self.socket_unavailable = err == error.Transport or err == error.Unauthorized;
            return err;
        };
        self.socket_unavailable = false;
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

    pub fn dtlsOpen(self: *TransportClient, options: h.DtlsOpenOptions, session_id: *u64) h.DriverError!void {
        if (!validDtlsOpenOptions(options)) return error.InvalidConfig;
        var frame: [4 + max_request]u8 = undefined;
        var writer = std.Io.Writer.fixed(frame[4..]);
        defer @memset(@as([]volatile u8, writer.buffered()), 0);
        const id = self.next_id;
        std.json.Stringify.value(.{
            .v = @as(u8, 2),
            .request_id = id,
            .protocol = "dtls",
            .operation = "open",
            .endpoint = options.endpoint,
            .port = options.port,
            .timeout_ms = options.timeout_ms,
            .mtu = options.mtu,
            .certificate_chain_pem = options.certificate_chain_pem,
            .private_key_pem = options.private_key_pem,
        }, .{ .emit_null_optional_fields = false }, &writer) catch return error.InvalidConfig;
        const size = writer.buffered().len;
        if (size == 0 or size > max_request) return error.InvalidConfig;
        std.mem.writeInt(u32, frame[0..4], @intCast(size), .big);
        self.next_id = if (id == std.math.maxInt(u64)) 1 else id + 1;
        // The certificate may be borrowed from the previous mint response;
        // serialize it before releasing that response's buffers.
        self.clearDtls();
        const payload = try self.exchangeDtls(frame[0 .. 4 + size], options.timeout_ms, 50);
        defer self.allocator.free(payload);
        const parsed = try self.parseDtlsResponse(payload);
        defer parsed.deinit();
        try parsed.value.unpack(id, .open);
        session_id.* = parsed.value.session_id.?.value;
    }

    pub fn dtlsSend(self: *TransportClient, session_id: u64, payload: []const u8, timeout_ms: u32) h.DriverError!void {
        if (!validDtlsTimeout(timeout_ms) or payload.len > max_dtls_payload) return error.InvalidConfig;
        const encoded = try self.allocator.alloc(u8, std.base64.standard.Encoder.calcSize(payload.len));
        defer freeDtlsBuffer(self.allocator, encoded);
        const payload_b64 = std.base64.standard.Encoder.encode(encoded, payload);
        var frame: [4 + max_request]u8 = undefined;
        var writer = std.Io.Writer.fixed(frame[4..]);
        defer @memset(@as([]volatile u8, writer.buffered()), 0);
        const id = self.next_id;
        std.json.Stringify.value(.{
            .v = @as(u8, 2),
            .request_id = id,
            .protocol = "dtls",
            .operation = "send",
            .session_id = session_id,
            .payload_b64 = payload_b64,
            .timeout_ms = timeout_ms,
        }, .{ .emit_null_optional_fields = false }, &writer) catch return error.InvalidConfig;
        const size = writer.buffered().len;
        if (size == 0 or size > max_request) return error.InvalidConfig;
        std.mem.writeInt(u32, frame[0..4], @intCast(size), .big);
        self.next_id = if (id == std.math.maxInt(u64)) 1 else id + 1;
        self.clearDtls();
        const reply = try self.exchangeDtls(frame[0 .. 4 + size], timeout_ms, 50);
        defer self.allocator.free(reply);
        const parsed = try self.parseDtlsResponse(reply);
        defer parsed.deinit();
        try parsed.value.unpack(id, .send);
    }

    pub fn dtlsPoll(self: *TransportClient, session_id: u64, after_seq: u64, wait_ms: u32, max_events: u8, result: *h.DtlsPollResult) h.DriverError!void {
        if (wait_ms > max_dtls_wait_ms or max_events == 0 or max_events > max_dtls_events) return error.InvalidConfig;
        var frame: [4 + max_request]u8 = undefined;
        var writer = std.Io.Writer.fixed(frame[4..]);
        defer @memset(@as([]volatile u8, writer.buffered()), 0);
        const id = self.next_id;
        std.json.Stringify.value(.{
            .v = @as(u8, 2),
            .request_id = id,
            .protocol = "dtls",
            .operation = "poll",
            .session_id = session_id,
            .after_seq = after_seq,
            .wait_ms = wait_ms,
            .max_events = max_events,
        }, .{ .emit_null_optional_fields = false }, &writer) catch return error.InvalidConfig;
        const size = writer.buffered().len;
        if (size == 0 or size > max_request) return error.InvalidConfig;
        std.mem.writeInt(u32, frame[0..4], @intCast(size), .big);
        self.next_id = if (id == std.math.maxInt(u64)) 1 else id + 1;
        self.clearDtls();
        result.* = .{};
        const reply = try self.exchangeDtls(frame[0 .. 4 + size], wait_ms +| dtls_poll_ipc_grace_ms, 0);
        defer self.allocator.free(reply);
        const parsed = try self.parseDtlsResponse(reply);
        defer parsed.deinit();
        try parsed.value.unpack(id, .poll);
        const wire = parsed.value;
        const wire_events = wire.events.?;
        if (wire_events.len > max_events) return error.InvalidResponse;
        const gap_after_seq: ?u64 = if (wire.gap) |gap| gap.after_seq.value else null;
        const gap_dropped: u32 = if (wire.gap) |gap| blk: {
            if (gap.dropped.value > std.math.maxInt(u32)) return error.InvalidResponse;
            break :blk @intCast(gap.dropped.value);
        } else 0;
        const close_reason: ?h.DtlsCloseReason = if (wire.close_reason) |reason|
            try parseDtlsCloseReason(reason.value)
        else
            null;

        var decoded: [max_dtls_events][]u8 = undefined;
        var decoded_count: usize = 0;
        errdefer for (decoded[0..decoded_count]) |buffer| freeDtlsBuffer(self.allocator, buffer);
        try self.dtls_buffers.ensureUnusedCapacity(self.allocator, wire_events.len);
        var events: []h.DtlsEvent = &.{};
        if (wire_events.len != 0) events = try self.allocator.alloc(h.DtlsEvent, wire_events.len);
        errdefer if (events.len != 0) self.allocator.free(events);
        for (wire_events, 0..) |event, index| {
            const buffer = try decodeDtlsBase64(self.allocator, event.payload_b64.value, max_dtls_payload);
            decoded[index] = buffer;
            decoded_count += 1;
            events[index] = .{ .seq = event.seq.value, .payload = buffer };
        }
        for (decoded[0..decoded_count]) |buffer| self.dtls_buffers.appendAssumeCapacity(buffer);
        self.dtls_events = events;
        result.* = .{
            .events = self.dtls_events,
            .latest_seq = wire.latest_seq.?.value,
            .gap_after_seq = gap_after_seq,
            .gap_dropped = gap_dropped,
            .close_reason = close_reason,
        };
    }

    pub fn dtlsClose(self: *TransportClient, session_id: u64, timeout_ms: u32) h.DriverError!void {
        if (!validDtlsTimeout(timeout_ms)) return error.InvalidConfig;
        var frame: [4 + max_request]u8 = undefined;
        var writer = std.Io.Writer.fixed(frame[4..]);
        defer @memset(@as([]volatile u8, writer.buffered()), 0);
        const id = self.next_id;
        std.json.Stringify.value(.{
            .v = @as(u8, 2),
            .request_id = id,
            .protocol = "dtls",
            .operation = "close",
            .session_id = session_id,
            .timeout_ms = timeout_ms,
        }, .{ .emit_null_optional_fields = false }, &writer) catch return error.InvalidConfig;
        const size = writer.buffered().len;
        if (size == 0 or size > max_request) return error.InvalidConfig;
        std.mem.writeInt(u32, frame[0..4], @intCast(size), .big);
        self.next_id = if (id == std.math.maxInt(u64)) 1 else id + 1;
        self.clearDtls();
        const reply = try self.exchangeDtls(frame[0 .. 4 + size], timeout_ms, 50);
        defer self.allocator.free(reply);
        const parsed = try self.parseDtlsResponse(reply);
        defer parsed.deinit();
        try parsed.value.unpack(id, .close);
    }

    pub fn dtlsMintCertificate(self: *TransportClient, certificate: *h.DtlsCertificate) h.DriverError!void {
        var frame: [4 + max_request]u8 = undefined;
        var writer = std.Io.Writer.fixed(frame[4..]);
        defer @memset(@as([]volatile u8, writer.buffered()), 0);
        const id = self.next_id;
        std.json.Stringify.value(.{
            .v = @as(u8, 2),
            .request_id = id,
            .protocol = "dtls",
            .operation = "mint_certificate",
        }, .{ .emit_null_optional_fields = false }, &writer) catch return error.InvalidConfig;
        const size = writer.buffered().len;
        if (size == 0 or size > max_request) return error.InvalidConfig;
        std.mem.writeInt(u32, frame[0..4], @intCast(size), .big);
        self.next_id = if (id == std.math.maxInt(u64)) 1 else id + 1;
        self.clearDtls();
        certificate.* = .{ .certificate_pem = &.{}, .private_key_pem = &.{} };
        const reply = try self.exchangeDtls(frame[0 .. 4 + size], dtls_mint_timeout_ms, 50);
        defer self.allocator.free(reply);
        const parsed = try self.parseDtlsResponse(reply);
        defer parsed.deinit();
        try parsed.value.unpack(id, .mint_certificate);
        const certificate_b64 = parsed.value.certificate_pem_b64.?.value;
        const private_key_b64 = parsed.value.private_key_pem_b64.?.value;
        if (certificate_b64.len == 0 or private_key_b64.len == 0) return error.InvalidResponse;
        try self.dtls_buffers.ensureUnusedCapacity(self.allocator, 2);
        const certificate_pem = try decodeDtlsBase64(self.allocator, certificate_b64, max_dtls_certificate);
        errdefer freeDtlsBuffer(self.allocator, certificate_pem);
        const private_key_pem = try decodeDtlsBase64(self.allocator, private_key_b64, max_dtls_certificate);
        errdefer freeDtlsBuffer(self.allocator, private_key_pem);
        self.dtls_buffers.appendAssumeCapacity(certificate_pem);
        self.dtls_buffers.appendAssumeCapacity(private_key_pem);
        certificate.* = .{ .certificate_pem = certificate_pem, .private_key_pem = private_key_pem };
    }

    fn parseDtlsResponse(self: *TransportClient, payload: []const u8) h.DriverError!std.json.Parsed(DtlsResponse) {
        return std.json.parseFromSlice(DtlsResponse, self.allocator, payload, .{
            .allocate = .alloc_always,
            .duplicate_field_behavior = .@"error",
            .max_value_len = max_dtls_response,
        }) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidResponse;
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
        if (peer.certificate_sha256) |pin| {
            if (pin.len != 64) return error.InvalidConfig;
            for (pin) |c| {
                if (!std.ascii.isDigit(c) and (c < 'a' or c > 'f')) return error.InvalidConfig;
            }
            if (peer.external_id.len != 7 + pin.len or !std.mem.startsWith(u8, peer.external_id, "sha256:") or
                !std.mem.eql(u8, peer.external_id[7..], pin)) return error.InvalidConfig;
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
        .tls_certificate_sha256 = if (request.tls_peer) |peer| peer.certificate_sha256 else null,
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

fn freeDtlsBuffer(allocator: std.mem.Allocator, buffer: []u8) void {
    @memset(@as([]volatile u8, buffer), 0);
    allocator.free(buffer);
}

fn validDtlsTimeout(timeout_ms: u32) bool {
    return timeout_ms >= 1 and timeout_ms <= 60_000;
}

fn validDtlsEndpoint(endpoint: []const u8) bool {
    if (endpoint.len == 0 or endpoint.len > 255) return false;
    for (endpoint) |character| {
        if (character <= 0x20 or character == 0x7f) return false;
    }
    return h.lan_address.validEndpoint(endpoint);
}

fn validDtlsPem(pem: []const u8) bool {
    if (pem.len == 0 or pem.len > max_dtls_certificate or !std.unicode.utf8ValidateSlice(pem)) return false;
    for (pem) |character| {
        if (character == 0) return false;
    }
    return true;
}

fn validDtlsOpenOptions(options: h.DtlsOpenOptions) bool {
    return options.port != 0 and validDtlsTimeout(options.timeout_ms) and
        options.mtu >= 576 and options.mtu <= 1500 and
        validDtlsEndpoint(options.endpoint) and
        validDtlsPem(options.certificate_chain_pem) and validDtlsPem(options.private_key_pem);
}

fn decodeDtlsBase64(allocator: std.mem.Allocator, source: []const u8, max_decoded: usize) h.DriverError![]u8 {
    if (source.len > max_dtls_response) return error.InvalidResponse;
    const size = std.base64.standard.Decoder.calcSizeForSlice(source) catch return error.InvalidResponse;
    if (size > max_decoded) return error.InvalidResponse;
    const buffer = try allocator.alloc(u8, size);
    errdefer freeDtlsBuffer(allocator, buffer);
    std.base64.standard.Decoder.decode(buffer, source) catch return error.InvalidResponse;
    return buffer;
}

fn parseDtlsCloseReason(text: []const u8) h.DriverError!h.DtlsCloseReason {
    if (std.mem.eql(u8, text, "peer")) return .peer;
    if (std.mem.eql(u8, text, "timeout")) return .timeout;
    if (std.mem.eql(u8, text, "transport")) return .transport;
    if (std.mem.eql(u8, text, "idle")) return .idle;
    if (std.mem.eql(u8, text, "overflow")) return .overflow;
    if (std.mem.eql(u8, text, "service_shutdown")) return .service_shutdown;
    return error.InvalidResponse;
}

const DtlsOperation = enum { open, send, poll, close, mint_certificate };

const DtlsGapResponse = struct {
    after_seq: Number,
    dropped: Number,
};

const DtlsEventResponse = struct {
    seq: Number,
    payload_b64: Text,
};

const DtlsResponse = struct {
    v: Number,
    request_id: Number,
    protocol: Text,
    ok: bool,
    session_id: ?Number = null,
    dtls_version: ?Text = null,
    cipher_suite: ?Text = null,
    sent: ?bool = null,
    events: ?[]DtlsEventResponse = null,
    latest_seq: ?Number = null,
    gap: ?DtlsGapResponse = null,
    close_reason: ?Text = null,
    certificate_pem_b64: ?Text = null,
    private_key_pem_b64: ?Text = null,
    @"error": ?Text = null,

    fn noOperationFields(self: DtlsResponse) bool {
        return self.session_id == null and self.dtls_version == null and self.cipher_suite == null and
            self.sent == null and self.events == null and self.latest_seq == null and self.gap == null and
            self.close_reason == null and self.certificate_pem_b64 == null and self.private_key_pem_b64 == null;
    }

    fn failure(self: DtlsResponse) h.DriverError {
        if (!self.noOperationFields()) return error.InvalidResponse;
        const code = (self.@"error" orelse return error.InvalidResponse).value;
        if (std.mem.eql(u8, code, "unauthorized")) return error.Unauthorized;
        if (std.mem.eql(u8, code, "timeout")) return error.Timeout;
        if (std.mem.eql(u8, code, "transport")) return error.Transport;
        if (std.mem.eql(u8, code, "invalid_response")) return error.InvalidResponse;
        if (std.mem.eql(u8, code, "invalid_config")) return error.InvalidConfig;
        if (std.mem.eql(u8, code, "busy")) return error.Busy;
        if (std.mem.eql(u8, code, "closed")) return error.Offline;
        return error.Transport;
    }

    fn unpack(self: DtlsResponse, id: u64, operation: DtlsOperation) h.DriverError!void {
        if (self.v.value != 2 or self.request_id.value != id or !std.mem.eql(u8, self.protocol.value, "dtls")) {
            return error.InvalidResponse;
        }
        if (!self.ok) return self.failure();
        if (self.@"error" != null) return error.InvalidResponse;
        switch (operation) {
            .open => {
                if (self.session_id == null or self.dtls_version == null or self.cipher_suite == null) return error.InvalidResponse;
                if (self.sent != null or self.events != null or self.latest_seq != null or self.gap != null or
                    self.close_reason != null or self.certificate_pem_b64 != null or self.private_key_pem_b64 != null) return error.InvalidResponse;
                if (self.dtls_version.?.value.len == 0 or self.dtls_version.?.value.len > 128 or
                    self.cipher_suite.?.value.len == 0 or self.cipher_suite.?.value.len > 128) return error.InvalidResponse;
            },
            .send => {
                if (self.sent == null or !self.sent.? or self.session_id != null or self.dtls_version != null or
                    self.cipher_suite != null or self.events != null or self.latest_seq != null or self.gap != null or
                    self.close_reason != null or self.certificate_pem_b64 != null or self.private_key_pem_b64 != null) return error.InvalidResponse;
            },
            .poll => {
                if (self.events == null or self.latest_seq == null or self.session_id != null or self.dtls_version != null or
                    self.cipher_suite != null or self.sent != null or self.certificate_pem_b64 != null or self.private_key_pem_b64 != null) return error.InvalidResponse;
            },
            .close => {
                if (!self.noOperationFields()) return error.InvalidResponse;
            },
            .mint_certificate => {
                if (self.certificate_pem_b64 == null or self.private_key_pem_b64 == null or self.session_id != null or
                    self.dtls_version != null or self.cipher_suite != null or self.sent != null or self.events != null or
                    self.latest_seq != null or self.gap != null or self.close_reason != null) return error.InvalidResponse;
            },
        }
    }
};

test "encode accepts a pinned TLS peer and rejects invalid pin bindings" {
    const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const id = "sha256:" ++ pin;
    var frame: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&frame);
    try encode(&writer, .{
        .key = "GET /",
        .tls_peer = .{ .endpoint = "192.168.1.20", .port = 8443, .external_id = id, .certificate_sha256 = pin },
    }, 1);
    try std.testing.expectEqualStrings(
        "{\"version\":1,\"request_id\":1,\"method\":\"GET\",\"path\":\"/\",\"endpoint\":\"192.168.1.20\",\"port\":8443,\"headers\":[],\"body\":\"\",\"timeout_ms\":3000,\"tls\":true,\"tls_external_id\":\"sha256:" ++ pin ++ "\",\"tls_certificate_sha256\":\"" ++ pin ++ "\"}",
        writer.buffered(),
    );

    const invalid = [_]h.TransportRequest{
        .{ .key = "GET /", .tls_peer = .{ .endpoint = "192.168.1.20", .port = 443, .external_id = id, .certificate_sha256 = "a" } },
        .{ .key = "GET /", .tls_peer = .{ .endpoint = "192.168.1.20", .port = 443, .external_id = id, .certificate_sha256 = "A" ++ pin[1..] } },
        .{ .key = "GET /", .tls_peer = .{ .endpoint = "192.168.1.20", .port = 443, .external_id = "bridge", .certificate_sha256 = pin } },
        .{ .key = "GET /", .tls_peer = .{ .endpoint = "192.168.1.20", .port = 80, .external_id = id, .certificate_sha256 = pin } },
    };
    for (invalid) |bad| {
        var bad_writer = std.Io.Writer.fixed(&frame);
        try std.testing.expectError(error.InvalidConfig, encode(&bad_writer, bad, 1));
    }

    writer = std.Io.Writer.fixed(&frame);
    try encode(&writer, .{
        .key = "GET /",
        .tls_peer = .{ .endpoint = "192.168.1.20", .port = 443, .external_id = "bridge" },
    }, 1);
    try std.testing.expect(std.mem.indexOf(u8, writer.buffered(), "tls_certificate_sha256") == null);
}

test "Response.unpack verifies a pinned peer id against its external id" {
    const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const id = "sha256:" ++ pin;
    const peer = h.TransportRequest.TlsPeer{
        .endpoint = "192.168.1.20",
        .port = 443,
        .external_id = id,
        .certificate_sha256 = pin,
    };
    const response = Response{
        .version = .{ .value = 1 },
        .request_id = .{ .value = 1 },
        .ok = true,
        .status = .{ .value = 200 },
        .body = .{ .value = "" },
        .verified_peer_id = .{ .value = id },
    };
    const unpacked = try response.unpack(1, peer);
    try std.testing.expectEqualStrings(id, unpacked.verified_peer_id.?);
    var wrong = response;
    wrong.verified_peer_id = .{ .value = "other" };
    try std.testing.expectError(error.Unauthorized, wrong.unpack(1, peer));
}
