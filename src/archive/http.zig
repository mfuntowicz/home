const std = @import("std");

pub const Method = enum { GET, HEAD, PUT, POST, DELETE };

pub const Header = struct { name: []const u8, value: []const u8 };

pub const Response = struct {
    status: u16,
    headers: []const Header = &[_]Header{},
};

/// Strict transport boundary. TLS/auth are the caller's responsibility.
/// send_fn announces the response status before streaming body chunks. This
/// lets the receiver discard error pages without buffering successful GETs.
pub const ByteSink = struct {
    ptr: ?*anyopaque = null,
    write_fn: ?*const fn (*anyopaque, []const u8) anyerror!void = null,
    status_fn: ?*const fn (*anyopaque, u16) void = null,

    pub fn beginResponse(self: ByteSink, status: u16) void {
        if (self.status_fn) |f| {
            if (self.ptr) |ptr| f(ptr, status);
        }
    }

    pub fn write(self: ByteSink, bytes: []const u8) !void {
        if (self.write_fn) |f| {
            if (self.ptr) |ptr| return f(ptr, bytes);
        }
    }
};

pub const BodySource = struct {
    ptr: ?*anyopaque = null,
    length: u64 = 0,
    read_fn: ?*const fn (*anyopaque, offset: u64, buf: []u8) anyerror!usize = null,

    pub fn readAt(self: BodySource, offset: u64, buf: []u8) !usize {
        if (self.read_fn) |f| {
            if (self.ptr) |ptr| return f(ptr, offset, buf);
        }
        return 0;
    }
};

pub const BytesBody = struct {
    data: []const u8,

    pub fn readAt(self: *BytesBody, offset: u64, buf: []u8) !usize {
        const off: usize = @intCast(offset);
        if (off >= self.data.len) return 0;
        const remaining = self.data.len - off;
        const n = @min(buf.len, remaining);
        @memcpy(buf[0..n], self.data[off..][0..n]);
        return n;
    }

    pub fn body(self: *BytesBody) BodySource {
        return .{
            .ptr = self,
            .length = self.data.len,
            .read_fn = struct {
                fn read(ptr: *anyopaque, offset: u64, buf: []u8) anyerror!usize {
                    return @as(*BytesBody, @ptrCast(@alignCast(ptr))).readAt(offset, buf);
                }
            }.read,
        };
    }
};

pub const FileBody = struct {
    io: std.Io,
    file: std.Io.File,
    length: u64,

    pub fn readAt(self: *FileBody, offset: u64, buf: []u8) !usize {
        const n = try self.file.readPositional(self.io, &.{buf}, offset);
        return n;
    }

    pub fn body(self: *FileBody) BodySource {
        return .{
            .ptr = self,
            .length = self.length,
            .read_fn = struct {
                fn read(ptr: *anyopaque, offset: u64, buf: []u8) anyerror!usize {
                    return @as(*FileBody, @ptrCast(@alignCast(ptr))).readAt(offset, buf);
                }
            }.read,
        };
    }
};

pub const Request = struct {
    method: Method,
    url: []const u8,
    headers: []const Header = &[_]Header{},
    body: ?BodySource = null,
};

pub const Transport = struct {
    ptr: ?*anyopaque = null,
    send_fn: ?*const fn (*anyopaque, *const Request, *ByteSink) anyerror!Response = null,

    pub fn send(self: Transport, req: *const Request, response_body: *ByteSink) !Response {
        if (self.send_fn) |f| {
            if (self.ptr) |ptr| return f(ptr, req, response_body);
        }
        return error.TransportFailure;
    }
};

pub fn headerFrom(response: Response, name: []const u8) ?[]const u8 {
    for (response.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

pub fn isRetryableStatus(status: u16) bool {
    return status == 408 or status == 429 or
        status == 500 or status == 502 or status == 503 or status == 504;
}

pub const RetryPolicy = struct {
    max_attempts: u32 = 4,
    base_delay_ms: u64 = 250,
    max_delay_ms: u64 = 30_000,

    pub fn delayFor(self: RetryPolicy, attempt: u32) u64 {
        if (attempt == 0) return 0;
        const shift: u6 = @intCast(@min(attempt - 1, @as(u32, 20)));
        const delay = self.base_delay_ms * (@as(u64, 1) << shift);
        return @min(delay, self.max_delay_ms);
    }
};
