//! Deterministic fake GenieX-style adapter for tests and offline operation.
//! It never binds a socket and never claims hardware evidence.

const std = @import("std");
const types = @import("types.zig");
const clock_mod = @import("clock.zig");
const http = @import("http.zig");
const json = @import("json.zig");

pub const Mode = enum {
    ok,
    offline,
    timeout,
    cancel,
    malformed,
    empty_content,
};

pub const HookFn = *const fn (ctx: ?*anyopaque) void;

pub const FakeAdapter = struct {
    mode: Mode = .ok,
    health_ok: bool = true,
    status: u16 = 200,
    reported_backend: []const u8 = "npu",
    content: []const u8 = "{}",
    delay_ms: u64 = 0,
    clock: ?*clock_mod.FakeClock = null,
    request_count: u64 = 0,
    health_count: u64 = 0,
    completion_count: u64 = 0,
    hook: ?HookFn = null,
    hook_ctx: ?*anyopaque = null,
    capture_requests: bool = false,
    captured_body: []u8 = &.{},
    captured_count: u64 = 0,

    pub fn deinit(self: *FakeAdapter, allocator: std.mem.Allocator) void {
        allocator.free(self.captured_body);
        self.captured_body = &.{};
    }

    pub fn transport(self: *FakeAdapter) http.HttpTransport {
        return .{ .ctx = self, .send_fn = FakeAdapter.send };
    }

    fn send(
        ctx: ?*anyopaque,
        allocator: std.mem.Allocator,
        request: http.HttpRequest,
        out: *http.HttpResponse,
    ) http.HttpError!void {
        const self: *FakeAdapter = @ptrCast(@alignCast(ctx.?));
        self.request_count += 1;
        if (self.capture_requests and std.mem.eql(u8, request.path, "/v1/chat/completions")) {
            allocator.free(self.captured_body);
            self.captured_body = try allocator.dupe(u8, request.body);
            self.captured_count += 1;
        }
        if (std.mem.eql(u8, request.path, "/health")) {
            self.health_count += 1;
            if (!self.health_ok or self.mode == .offline) return error.Unavailable;
            var body_buffer = std.Io.Writer.Allocating.init(allocator);
            defer body_buffer.deinit();
            const writer = &body_buffer.writer;
            writer.writeAll("{\"status\":\"ok\",\"backend\":") catch return error.OutOfMemory;
            json.writeQuoted(writer, self.reported_backend, .json) catch return error.OutOfMemory;
            writer.writeAll("}") catch return error.OutOfMemory;
            out.status = 200;
            out.body = body_buffer.toOwnedSlice() catch return error.OutOfMemory;
            return;
        }
        if (!std.mem.eql(u8, request.path, "/v1/chat/completions")) return error.ProtocolError;
        self.completion_count += 1;
        if (self.hook) |hook| hook(self.hook_ctx);
        if (self.delay_ms != 0) {
            if (self.clock) |fake_clock| fake_clock.port().sleepMs(self.delay_ms);
        }
        switch (self.mode) {
            .ok => {},
            .offline => return error.Unavailable,
            .timeout => return error.Timeout,
            .cancel => return error.Cancelled,
            .malformed => {
                out.status = 200;
                out.body = try allocator.dupe(u8, "not-json");
                return;
            },
            .empty_content => {
                out.status = 200;
                out.body = try allocator.dupe(u8, "{\"choices\":[{\"message\":{\"content\":\"\"}}]}");
                return;
            },
        }
        var response = std.Io.Writer.Allocating.init(allocator);
        defer response.deinit();
        const writer = &response.writer;
        writer.writeAll("{\"choices\":[{\"message\":{\"content\":") catch return error.OutOfMemory;
        json.writeQuoted(writer, self.content, .json) catch return error.OutOfMemory;
        writer.writeAll("}}]}") catch return error.OutOfMemory;
        out.status = self.status;
        out.body = response.toOwnedSlice() catch return error.OutOfMemory;
    }
};
