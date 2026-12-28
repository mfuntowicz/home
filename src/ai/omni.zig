//! Home's native inference port and terminal policy for a borrowed LFM3 generator.
const std = @import("std");
const ai = @import("ai");
const engine = @import("engine");
const Allocator = std.mem.Allocator;
const Native = ai.adapter.Native;

pub const chat = @import("omni_chat.zig");

/// Keep both the adapter and its exclusive generator at stable addresses
/// until the inference worker has stopped borrowing the native port.
pub const Adapter = struct {
    const State = enum(u8) { idle, running, failed };

    generator: *engine.lfm3.Generator,
    state: std.atomic.Value(State) = .init(.idle),
    stream: ?*chat.Stream = null,

    pub fn native(self: *Adapter) Native {
        return .{
            .ctx = self,
            .backend = if (self.generator.session.exec.hexagonBackend() != null) .home_hexagon else .home_cpu,
            .ready = ready,
            .generate = generate,
        };
    }

    fn ready(ctx: *anyopaque) bool {
        const self: *Adapter = @ptrCast(@alignCast(ctx));
        // Health checks can run during a turn. Busy is not a worker failure.
        return self.state.load(.acquire) != .failed;
    }

    fn generate(ctx: *anyopaque, allocator: Allocator, request: ai.CompletionRequest, max_tokens: u16, max_bytes: usize, timeout_ms: u32) ai.Error!Native.Generated {
        const self: *Adapter = @ptrCast(@alignCast(ctx));
        if (self.state.cmpxchgStrong(.idle, .running, .acquire, .acquire)) |state| {
            return if (state == .running) error.Busy else error.AdapterUnavailable;
        }
        var next: State = .idle;
        defer self.state.store(next, .release);

        const io = self.generator.io;
        const start = std.Io.Clock.awake.now(io);
        const cancel: engine.threadpool.CancelToken = .{
            .external = if (request.cancellation) |c| &c.flag else null,
            .deadline = .{ .io = io, .at = start.addDuration(.{ .nanoseconds = @as(i96, timeout_ms) * std.time.ns_per_ms }) },
        };
        const turn: engine.lfm3.Generator.Request = .{
            .system_prompt = request.system_prompt,
            .user_prompt = request.user_prompt,
            .max_tokens = @min(max_tokens, request.max_output_tokens orelse max_tokens),
            .output = .{ .owned = .{ .allocator = allocator, .max_bytes = max_bytes } },
            .retain = self.stream != null,
            .start = start,
            .cancel = &cancel,
        };
        const result = (if (self.stream) |stream|
            self.generator.turn(turn, stream)
        else
            self.generator.turn(turn, null)) catch |err| {
            // Cancellation while polling may leave a command unacknowledged.
            // Only the owner inspects transport state, after the graph drains.
            if (self.generator.session.exec.hexagonBackend()) |device| {
                if (err != error.Busy and device.transport.phase != .active) next = .failed;
            }
            switch (err) {
                error.Cancelled => return error.Cancelled,
                error.DeadlineExceeded, error.RpcTimeout => return error.Timeout,
                error.Busy => return error.Busy,
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidRequest, error.InvalidPrompt, error.InvalidUtf8 => return error.InvalidRequest,
                error.InputTooLong, error.OutputTooSmall, error.TooManyTokens, error.OversizedPrompt => return error.OversizedPrompt,
                error.OversizedResponse => return error.OversizedResponse,
                error.InvalidResponse, error.NonFinite => return error.InvalidResponse,
                error.WriteFailed => return error.TransportFailure,
                else => {
                    next = .failed;
                    return error.AdapterUnavailable;
                },
            }
        };
        return .{ .content = result.content, .ttft_us = result.ttft_us };
    }
};

/// Exclusive to one local terminal. Inference still admits and validates
/// each turn, including its own deadline check after native generation.
pub const Chat = struct {
    adapter: *Adapter,
    inference: *ai.Inference,

    pub fn respond(self: *Chat, prompt: []const u8, out: *std.Io.Writer) !void {
        const generator = self.adapter.generator;
        const previous = generator.used;
        var stream: chat.Stream = .{ .out = out };
        defer std.crypto.secureZero(u8, std.mem.asBytes(&stream));
        self.adapter.stream = &stream;
        defer self.adapter.stream = null;
        const allocator = generator.session.allocator;
        errdefer generator.rollback(previous);
        var result = try self.inference.complete(allocator, .{ .user_prompt = prompt });
        defer result.deinit(allocator);
        std.crypto.secureZero(u8, result.content);
    }

    pub fn clear(self: *Chat) void {
        self.adapter.generator.clear();
    }
};

test {
    _ = chat;
    _ = @import("omni_test.zig");
}
