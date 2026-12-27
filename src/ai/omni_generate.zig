//! The one-shot port wipes its prefix on return. A terminal session keeps
//! just the accepted token IDs and their KV/ShortConv state between turns.
const std = @import("std");
const ai = @import("ai");
const engine = @import("engine");
const Models = @import("omni.zig").Models;
const Stream = @import("omni_chat.zig").Stream;
const tokenizer = engine.tokenizer;
const text = engine.lfm3_text;
const CancelToken = engine.threadpool.CancelToken;
const Native = ai.adapter.Native;
const Allocator = std.mem.Allocator;

pub const Generator = struct {
    const State = enum(u8) { idle, running, failed };

    io: std.Io,
    state: std.atomic.Value(State) = .init(.idle),
    session: text.Session,
    tok: tokenizer.Tokenizer,
    prompt: []u8,
    logits: []f32,
    ids: []u32,
    chat: ?*Chat = null,

    /// Exclusive to one local terminal. Keep the generator and its native
    /// inference port at stable addresses until this chat has finished.
    pub const Chat = struct {
        generator: *Generator,
        inference: *ai.Inference,
        used: usize = 0,
        stream: Stream = undefined,

        pub fn respond(self: *Chat, prompt: []const u8, out: *std.Io.Writer) !void {
            const gen = self.generator;
            const previous = self.used;
            self.stream = .{ .out = out };
            gen.chat = self;
            defer gen.chat = null;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&self.stream));
            const allocator = gen.session.allocator;
            var result = self.inference.complete(allocator, .{ .user_prompt = prompt }) catch |err| {
                // Input rejection preserves the live cache. A failed graph or
                // partial reply requires rebuilding only the accepted prefix.
                if (self.used != previous) self.truncate(previous);
                return err;
            };
            defer result.deinit(allocator);
            std.crypto.secureZero(u8, result.content);
        }

        pub fn clear(self: *Chat) void {
            self.truncate(0);
        }

        fn truncate(self: *Chat, keep: usize) void {
            const gen = self.generator;
            if (gen.session.next_position != 0) gen.session.reset();
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(gen.ids[keep..self.used]));
            self.used = keep;
        }
    };

    pub fn init(allocator: Allocator, io: std.Io, models: *Models, tokenizer_path: []const u8, base: engine.kernels.Execution, capacity: usize) !Generator {
        // Cancellation is borrowed per request, never from a previous turn.
        if (base.cancel != null or base.gpu_backend != null) return error.InvalidConfig;
        var session = try models.textSession(allocator, capacity, base);
        errdefer session.deinit();
        var tok = try loadTokenizer(allocator, io, tokenizer_path);
        errdefer tok.deinit();
        const prompt = try allocator.alloc(u8, tokenizer.max_prompt_bytes);
        errdefer allocator.free(prompt);
        const logits = try allocator.alloc(f32, text.vocab_size);
        errdefer allocator.free(logits);
        return .{
            .io = io,
            .session = session,
            .tok = tok,
            .prompt = prompt,
            .logits = logits,
            .ids = try allocator.alloc(u32, capacity),
        };
    }

    fn loadTokenizer(allocator: Allocator, io: std.Io, path: []const u8) !tokenizer.Tokenizer {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(tokenizer.max_model_bytes));
        defer allocator.free(bytes);
        // Tokenizer.init authenticates the JSON bytes. A compiled image's
        // embedded source digest does not authenticate the image itself.
        if (!std.mem.startsWith(u8, std.mem.trim(u8, bytes, " \t\r\n"), "{")) return error.ModelMismatch;
        return tokenizer.Tokenizer.init(allocator, bytes);
    }

    pub fn deinit(self: *Generator) void {
        const allocator = self.session.allocator;
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.ids));
        allocator.free(self.ids);
        allocator.free(self.logits);
        allocator.free(self.prompt);
        self.tok.deinit();
        self.session.deinit();
        self.* = undefined;
    }

    pub fn native(self: *Generator) Native {
        return .{
            .ctx = self,
            .backend = if (self.session.exec.hexagonBackend() != null) .home_hexagon else .home_cpu,
            .ready = ready,
            .generate = generate,
        };
    }

    fn ready(ctx: *anyopaque) bool {
        const self: *Generator = @ptrCast(@alignCast(ctx));
        // Health checks can run during a turn. Busy is not a worker failure.
        return self.state.load(.acquire) != .failed;
    }

    fn generate(ctx: *anyopaque, allocator: Allocator, request: ai.CompletionRequest, max_tokens: u16, max_bytes: usize, timeout_ms: u32) ai.Error!Native.Generated {
        const self: *Generator = @ptrCast(@alignCast(ctx));
        if (self.state.cmpxchgStrong(.idle, .running, .acquire, .acquire)) |state| {
            return if (state == .running) error.Busy else error.AdapterUnavailable;
        }
        var next: State = .idle;
        defer self.state.store(next, .release);

        const start = std.Io.Clock.awake.now(self.io);
        const cancel: CancelToken = .{
            .external = if (request.cancellation) |c| &c.flag else null,
            .deadline = .{ .io = self.io, .at = start.addDuration(.{ .nanoseconds = @as(i96, timeout_ms) * std.time.ns_per_ms }) },
        };
        const result = self.turn(allocator, request, max_tokens, max_bytes, start, &cancel) catch |err| {
            // Cancellation while polling may leave a command unacknowledged.
            // Only the owner inspects transport state, after the graph drains.
            if (self.session.exec.hexagonBackend()) |device| {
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
        // Include scratch erasure in the request deadline.
        cancel.check() catch |err| {
            std.crypto.secureZero(u8, result.content);
            allocator.free(result.content);
            return if (err == error.Cancelled) error.Cancelled else error.Timeout;
        };
        return result;
    }

    fn turn(self: *Generator, allocator: Allocator, request: ai.CompletionRequest, max_tokens: u16, max_bytes: usize, start: std.Io.Timestamp, cancel: *const CancelToken) !Native.Generated {
        try cancel.check();
        const budget = @min(max_tokens, request.max_output_tokens orelse max_tokens);
        if (budget == 0 or request.user_prompt.len == 0) return error.InvalidRequest;
        defer std.crypto.secureZero(u8, self.prompt);
        const previous = if (self.chat) |chat| chat.used else 0;
        const rendered = if (previous != 0)
            try tokenizer.renderFollowUp(self.prompt, request.user_prompt)
        else
            try tokenizer.renderPrompt(self.prompt, .{
                .system = request.system_prompt,
                .user = request.user_prompt,
            });
        try cancel.check();
        defer std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.tok.worker.ids_scratch.items));
        const prompt_ids = try self.tok.encode(rendered);
        try cancel.check();
        const remaining = self.session.max_seq - previous;
        if (prompt_ids.len >= remaining) return error.OversizedPrompt;
        const limit = @min(budget, remaining - prompt_ids.len);

        self.session.exec.cancel = cancel;
        defer self.session.exec.cancel = null;
        defer {
            if (self.chat == null and self.session.next_position != 0) self.session.reset();
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.logits));
        }
        var prefill = prompt_ids;
        var output = self.ids;
        if (self.chat) |chat| {
            // At a token-budget stop the last emitted token has not yet been
            // forwarded. At EOS all emitted tokens are cached. Both cases, plus
            // replay after an aborted graph, use the same contiguous suffix.
            @memcpy(self.ids[previous..][0..prompt_ids.len], prompt_ids);
            chat.used += prompt_ids.len;
            prefill = self.ids[self.session.next_position..chat.used];
            output = self.ids[chat.used..];
        }
        try self.session.prefill(prefill, self.logits);
        var count: usize = 0;
        defer if (self.chat == null) std.crypto.secureZero(u8, std.mem.sliceAsBytes(output[0..count]));
        var bytes: usize = 0;
        var ttft_us: u64 = 0;
        while (count < limit) {
            try cancel.check();
            const id = try text.greedyToken(self.logits);
            const special = engine.lfm3_omni_config.Text.tokens;
            if (id == special.im_end or id == special.eos) break;
            // ChatML already supplied <think></think>. Neither another role,
            // reasoning, media, tool tags nor padding is a text completion.
            if (id >= self.tok.model.vocab_len) return error.InvalidResponse;
            const piece = try self.tok.tokenBytes(id);
            if (piece.len > max_bytes - bytes) return error.OversizedResponse;
            if (count == 0) {
                const elapsed = start.durationTo(std.Io.Clock.awake.now(self.io)).nanoseconds;
                ttft_us = std.math.cast(u64, @divTrunc(elapsed, std.time.ns_per_us)) orelse return error.InvalidClock;
            }
            bytes += piece.len;
            output[count] = id;
            count += 1;
            if (self.chat) |chat| {
                chat.used += 1;
                try chat.stream.write(piece);
            }
            if (count == limit) break;
            try self.session.forwardToken(id, self.session.next_position, self.logits);
        }
        try cancel.check();
        if (bytes == 0) return error.InvalidResponse;
        if (self.chat) |chat| try chat.stream.finish();
        const content = try allocator.alloc(u8, bytes);
        errdefer {
            std.crypto.secureZero(u8, content);
            allocator.free(content);
        }
        // Validate UTF-8 once, across piece boundaries, including budget stops.
        _ = self.tok.decode(output[0..count], content) catch return error.InvalidResponse;
        return .{ .content = content, .ttft_us = ttft_us };
    }
};
