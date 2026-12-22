//! Deterministic fake GenieX-style adapter for tests and offline operation.
//! It never binds a socket and never claims hardware evidence.

const std = @import("std");
const types = @import("types.zig");
const clock_mod = @import("clock.zig");
const http = @import("http.zig");
const json = @import("json.zig");

const sync_io = std.Io.Threaded.global_single_threaded.io();

pub const Mode = enum {
    ok,
    offline,
    timeout,
    cancel,
    malformed,
    empty_content,
};

pub const HookFn = *const fn (ctx: ?*anyopaque) void;

/// Requests may overlap. Configure the script and inspect captures only
/// between requests; join the supervisor before releasing the fake.
pub const FakeAdapter = struct {
    mode: Mode = .ok,
    health_ok: bool = true,
    status: u16 = 200,
    reported_backend: []const u8 = "npu",
    content: []const u8 = "{}",
    delay_ms: u64 = 0,
    mutex: std.Io.Mutex = .init,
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
        self.mutex.lockUncancelable(sync_io);
        defer self.mutex.unlock(sync_io);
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
        const health = std.mem.eql(u8, request.path, "/health");
        {
            // Only the bookkeeping is shared. In particular hooks can wait
            // for a health check or re-enter the adapter without deadlocking.
            self.mutex.lockUncancelable(sync_io);
            defer self.mutex.unlock(sync_io);
            self.request_count += 1;
            if (health) {
                self.health_count += 1;
            } else {
                if (!std.mem.eql(u8, request.path, "/v1/chat/completions")) return error.ProtocolError;
                if (self.capture_requests) {
                    const body = try allocator.dupe(u8, request.body);
                    allocator.free(self.captured_body);
                    self.captured_body = body;
                    self.captured_count += 1;
                }
                self.completion_count += 1;
            }
        }
        if (health) {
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
        if (self.hook) |hook| hook(self.hook_ctx);
        if (self.delay_ms != 0) {
            if (self.clock) |fake_clock| {
                self.mutex.lockUncancelable(sync_io);
                defer self.mutex.unlock(sync_io);
                fake_clock.port().sleepMs(self.delay_ms);
            }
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
