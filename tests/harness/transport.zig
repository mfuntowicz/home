const std = @import("std");
const h = @import("home");
const faults_mod = @import("faults.zig");

pub const Reply = struct {
    key: []const u8,
    status: u16 = 200,
    body: []const u8 = "",
    err: ?h.DriverError = null,
    used: bool = false,
};

pub const RequestRecord = struct {
    key: []const u8,
    body: []const u8,
    timeout_ms: u32,
};

/// Deterministic keyed transport. Replies are scripted per request key and
/// consumed in order; every request is recorded for assertions. Faults are
/// checked before matching so timeouts/cancellation can be injected.
pub const KeyedTransport = struct {
    allocator: std.mem.Allocator,
    faults: ?*faults_mod.FaultInjector = null,
    replies: std.ArrayList(Reply) = .empty,
    requests: std.ArrayList(RequestRecord) = .empty,

    pub fn init(allocator: std.mem.Allocator, faults: ?*faults_mod.FaultInjector) KeyedTransport {
        return .{ .allocator = allocator, .faults = faults };
    }

    pub fn deinit(self: *KeyedTransport) void {
        for (self.replies.items) |reply| {
            self.allocator.free(reply.key);
            self.allocator.free(reply.body);
        }
        self.replies.deinit(self.allocator);
        for (self.requests.items) |record| {
            self.allocator.free(record.key);
            self.allocator.free(record.body);
        }
        self.requests.deinit(self.allocator);
    }

    pub fn script(self: *KeyedTransport, key: []const u8, status: u16, body: []const u8) !void {
        try self.replies.append(self.allocator, .{
            .key = try self.allocator.dupe(u8, key),
            .status = status,
            .body = try self.allocator.dupe(u8, body),
        });
    }

    pub fn scriptError(self: *KeyedTransport, key: []const u8, err: h.DriverError) !void {
        try self.replies.append(self.allocator, .{
            .key = try self.allocator.dupe(u8, key),
            .err = err,
        });
    }

    pub fn asTransport(self: *KeyedTransport) h.Transport {
        return .{ .ptr = self, .send_fn = send };
    }

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *KeyedTransport = @ptrCast(@alignCast(ptr));
        if (self.faults) |faults| try faults.check(.transport_send, request.key);

        try self.requests.append(self.allocator, .{
            .key = try self.allocator.dupe(u8, request.key),
            .body = try self.allocator.dupe(u8, request.body),
            .timeout_ms = request.timeout_ms,
        });

        for (self.replies.items) |*reply| {
            if (reply.used or !std.mem.eql(u8, reply.key, request.key)) continue;
            reply.used = true;
            if (reply.err) |err| return err;
            response.status = reply.status;
            response.body = reply.body;
            return;
        }
        return error.Transport;
    }

    pub fn requestCount(self: *const KeyedTransport) usize {
        return self.requests.items.len;
    }

    pub fn lastRequest(self: *const KeyedTransport) ?RequestRecord {
        if (self.requests.items.len == 0) return null;
        return self.requests.items[self.requests.items.len - 1];
    }
};

test "keyed transport returns scripted replies in order and records requests" {
    const alloc = std.testing.allocator;
    var transport = KeyedTransport.init(alloc, null);
    defer transport.deinit();
    try transport.script("GET state", 200, "power=1\n");
    try transport.script("GET state", 200, "power=0\n");

    var response: h.TransportResponse = undefined;
    var handle = transport.asTransport();
    try handle.send(.{ .key = "GET state" }, &response);
    try std.testing.expectEqualStrings("power=1\n", response.body);
    try handle.send(.{ .key = "GET state" }, &response);
    try std.testing.expectEqualStrings("power=0\n", response.body);
    // Exhausted scripts fail closed rather than fabricating data.
    try std.testing.expectError(error.Transport, handle.send(.{ .key = "GET state" }, &response));
    try std.testing.expectEqual(@as(usize, 3), transport.requestCount());
    try std.testing.expectEqualStrings("GET state", transport.lastRequest().?.key);
}

test "keyed transport injects scripted errors" {
    const alloc = std.testing.allocator;
    var transport = KeyedTransport.init(alloc, null);
    defer transport.deinit();
    try transport.scriptError("GET state", error.Timeout);

    var response: h.TransportResponse = undefined;
    var handle = transport.asTransport();
    try std.testing.expectError(error.Timeout, handle.send(.{ .key = "GET state" }, &response));
}
