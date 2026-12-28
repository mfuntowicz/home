//! LFM3-Omni graph ownership, shared placement and single-owner text turns.
const std = @import("std");
const engine = @import("root.zig");
const Execution = engine.kernels.Execution;
const hexagon = engine.kernels.hexagon;
const tokenizer = engine.tokenizer;
const text = engine.lfm3_text;
const CancelToken = engine.threadpool.CancelToken;
const Allocator = std.mem.Allocator;

pub const Placement = enum { cpu, hexagon };

pub const Asset = struct {
    path: []const u8,
    packed_path: ?[]const u8 = null,
    options: engine.gguf.LoadOptions = .{},
};

pub const Config = struct {
    placement: Placement = .cpu,
    int8_prefill: bool = false,
    hexagon_sleep: bool = false,
    backbone: ?Asset = null,
    mmproj: ?Asset = null,
    timeout_ms: u32 = 60_000,

    fn validate(self: Config) !void {
        if (self.backbone == null and self.mmproj == null) return error.InvalidConfig;
        if (self.int8_prefill and (self.placement != .hexagon or self.backbone == null)) return error.InvalidConfig;
        if (self.hexagon_sleep and self.placement != .hexagon) return error.InvalidConfig;
        if (self.timeout_ms == 0 or self.timeout_ms > 120_000) return error.InvalidConfig;
        for ([_]?Asset{ self.backbone, self.mmproj }) |entry| {
            const asset = entry orelse continue;
            if (asset.path.len == 0) return error.InvalidConfig;
            if (asset.packed_path) |path| {
                if (self.placement == .cpu or path.len == 0) return error.InvalidConfig;
            }
        }
    }
};

fn elapsed(io: std.Io, start: std.Io.Timestamp) !u64 {
    const ns = start.durationTo(std.Io.Clock.awake.now(io)).nanoseconds;
    return std.math.cast(u64, ns) orelse error.InvalidClock;
}

/// Keep at a stable address after init. One worker serializes graph calls and
/// destroys all borrowing sessions before closing the shared registration.
pub const Models = struct {
    placement: Placement,
    text: ?engine.lfm3_text.Model = null,
    audio: ?engine.lfm3_audio.Model = null,
    depth: ?engine.lfm3_depth.Model = null,
    codec: ?engine.liquid_codec.Model = null,
    device: ?hexagon.Backend = null,
    load_ns: struct {
        text: u64 = 0,
        audio: u64 = 0,
        depth: u64 = 0,
        codec: u64 = 0,
    } = .{},
    prepare_ns: u64 = 0,

    pub fn init(allocator: Allocator, io: std.Io, config: Config) !Models {
        try config.validate();
        var models: Models = .{ .placement = config.placement };
        models.load(allocator, io, config) catch |err| {
            try models.deinit();
            return err;
        };
        return models;
    }

    fn load(self: *Models, allocator: Allocator, io: std.Io, config: Config) !void {
        if (config.backbone) |asset| {
            const start = std.Io.Clock.awake.now(io);
            self.text = switch (self.placement) {
                .cpu => try engine.lfm3_text.Model.init(allocator, io, asset.path, asset.options),
                .hexagon => try engine.lfm3_text.Model.initHexagon(allocator, io, asset.path, asset.options),
            };
            self.load_ns.text = try elapsed(io, start);
        }
        if (config.mmproj) |asset| {
            var start = std.Io.Clock.awake.now(io);
            self.audio = try engine.lfm3_audio.Model.init(allocator, io, asset.path, asset.options);
            self.load_ns.audio = try elapsed(io, start);
            // Compare preset projections, not the Q4 backbone's tied Q6_K table.
            const preset = self.audio.?.pre_encode.weight.dtype;
            if (self.text) |*model| {
                if (model.layers[0].up.dtype != preset) return error.InvalidMetadata;
            }

            start = std.Io.Clock.awake.now(io);
            self.depth = try engine.lfm3_depth.Model.init(allocator, io, asset.path, asset.options);
            self.load_ns.depth = try elapsed(io, start);
            if (self.depth.?.out_embd.dtype != preset) return error.InvalidMetadata;

            start = std.Io.Clock.awake.now(io);
            self.codec = try engine.liquid_codec.Model.init(allocator, io, asset.path, asset.options);
            self.load_ns.codec = try elapsed(io, start);
            if (self.codec.?.input.weight.dtype != preset) return error.InvalidMetadata;
        }
        if (self.placement == .cpu) return;

        var sources: [2]hexagon.Source = undefined;
        var count: usize = 0;
        if (self.text) |*model| {
            sources[count] = .{ .file = &model.file, .packed_path = config.backbone.?.packed_path };
            count += 1;
        }
        var aliases: [2]*const engine.gguf.Model = undefined;
        if (self.audio) |*model| {
            aliases = .{ &self.depth.?.file, &self.codec.?.file };
            sources[count] = .{ .file = &model.file, .packed_path = config.mmproj.?.packed_path, .aliases = &aliases };
            count += 1;
        }
        const start = std.Io.Clock.awake.now(io);
        self.device = try hexagon.Backend.open(config.timeout_ms);
        self.device.?.int8_prefill = config.int8_prefill;
        if (config.hexagon_sleep) self.device.?.transport.wait_mode = .sleep;
        try self.device.?.prepare(io, sources[0..count]);
        self.prepare_ns = try elapsed(io, start);
    }

    pub fn deinit(self: *Models) !void {
        var shutdown: hexagon.Error!void = {};
        if (self.device) |*device| {
            device.close() catch |err| {
                // Busy refused the close; the running graph still borrows its
                // mappings. Other failures retain only transport-owned buffers.
                if (err == error.Busy) return err;
                shutdown = err;
            };
            self.device = null;
        }
        if (self.codec) |*model| model.deinit();
        if (self.depth) |*model| model.deinit();
        if (self.audio) |*model| model.deinit();
        if (self.text) |*model| model.deinit();
        self.codec = null;
        self.depth = null;
        self.audio = null;
        self.text = null;
        return shutdown;
    }

    pub fn execution(self: *Models, base: Execution) !Execution {
        if (self.text == null and self.audio == null) return error.Unavailable;
        if (base.gpu_backend != null) return error.InvalidConfig;
        if (self.placement == .cpu) {
            if (base.hexagon_backend != null) return error.InvalidConfig;
            return base;
        }
        const device = if (self.device) |*d| d else return error.Unavailable;
        if (base.model_precision == .strict or (base.hexagon_backend != null and base.hexagon_backend != device))
            return error.InvalidConfig;
        if (device.busy.load(.acquire)) return error.Busy;
        if (device.state != .active or device.transport.phase != .active) return error.Unavailable;
        var exec = base;
        exec.hexagon_backend = device;
        return exec;
    }

    pub fn textSession(self: *Models, allocator: Allocator, capacity: usize, base: Execution) !engine.lfm3_text.Session {
        const model = if (self.text) |*m| m else return error.Unavailable;
        const exec = try self.execution(base);
        var session = try engine.lfm3_text.Session.init(allocator, model, capacity);
        session.exec = exec;
        return session;
    }

    pub fn audioSession(self: *Models, allocator: Allocator, frames: usize, base: Execution) !engine.lfm3_audio.Session {
        const model = if (self.audio) |*m| m else return error.Unavailable;
        const exec = try self.execution(base);
        var session = try engine.lfm3_audio.Session.init(allocator, model, frames);
        session.exec = exec;
        return session;
    }

    pub fn depthSession(self: *Models, allocator: Allocator, base: Execution) !engine.lfm3_depth.Session {
        const model = if (self.depth) |*m| m else return error.Unavailable;
        const exec = try self.execution(base);
        var session = try engine.lfm3_depth.Session.init(allocator, model);
        session.exec = exec;
        return session;
    }

    pub fn codecSession(self: *Models, allocator: Allocator, base: Execution) !engine.liquid_codec.Session {
        const model = if (self.codec) |*m| m else return error.Unavailable;
        const exec = try self.execution(base);
        var session = try engine.liquid_codec.Session.init(allocator, model);
        session.exec = exec;
        return session;
    }

    pub fn speechSession(self: *Models, allocator: Allocator, sampling: engine.lfm3_speech.Sampling) !engine.lfm3_speech.Session {
        const depth_model = if (self.depth) |*m| m else return error.Unavailable;
        const codec_model = if (self.codec) |*m| m else return error.Unavailable;
        var config = sampling;
        config.exec = try self.execution(sampling.exec);
        return engine.lfm3_speech.Session.init(allocator, depth_model, codec_model, config);
    }
};

/// Owns the text session, pinned tokenizer and bounded scratch. Serialize
/// turns and keep the backing Models and any borrowed pool alive until deinit.
pub const Generator = struct {
    pub const Output = union(enum) {
        /// No turn allocations. The result aliases this caller-owned buffer.
        buffer: []u8,
        /// Allocate exactly the final byte count, transferring it on success.
        owned: struct { allocator: Allocator, max_bytes: usize },

        fn discard(self: Output, content: []u8) void {
            std.crypto.secureZero(u8, content);
            if (self == .owned) self.owned.allocator.free(content);
        }
    };

    pub const Request = struct {
        system_prompt: []const u8 = "",
        user_prompt: []const u8,
        max_tokens: usize,
        output: Output,
        /// Keep accepted IDs and graph state for follow-ups. Clear the
        /// history before another system prompt or a one-shot request.
        retain: bool = false,
        cancel: *const CancelToken = &.{},
        /// Optional .awake timestamp to include caller setup in TTFT.
        start: ?std.Io.Timestamp = null,
    };

    pub const Result = struct {
        content: []u8,
        ttft_us: u64,
    };

    io: std.Io,
    session: text.Session,
    tok: tokenizer.Tokenizer,
    prompt: []u8,
    logits: []f32,
    ids: []u32,
    used: usize = 0,

    pub fn init(allocator: Allocator, io: std.Io, models: *Models, tokenizer_path: []const u8, base: Execution, capacity: usize) !Generator {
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

    pub fn clear(self: *Generator) void {
        self.rollback(0);
    }

    /// Restore a prior accepted `used` count if the caller rejects a completed
    /// reply. A rejected input leaves the live cache untouched; after a graph
    /// change the next prefill must replay just the retained IDs.
    pub fn rollback(self: *Generator, keep: usize) void {
        if (keep == self.used) return;
        if (self.session.next_position != 0) self.session.reset();
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.ids[keep..self.used]));
        self.used = keep;
    }

    /// `stream` is null or a sink with write(piece) and finish() methods.
    /// Pieces can split UTF-8 code points. A sink error aborts the turn.
    pub fn turn(self: *Generator, request: Request, stream: anytype) !Result {
        const previous = self.used;
        errdefer self.rollback(previous);
        const result = try self.generate(request, stream);
        errdefer request.output.discard(result.content);
        // Include scratch erasure in the deadline.
        try request.cancel.check();
        return result;
    }

    fn generate(self: *Generator, request: Request, stream: anytype) !Result {
        const streaming = @TypeOf(stream) != @TypeOf(null);
        const start = request.start orelse std.Io.Clock.awake.now(self.io);
        const cancel = request.cancel;
        try cancel.check();
        if (request.max_tokens == 0 or request.user_prompt.len == 0) return error.InvalidRequest;
        if (self.used != 0 and (!request.retain or request.system_prompt.len != 0)) return error.InvalidRequest;
        defer std.crypto.secureZero(u8, self.prompt);
        const previous = self.used;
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
        const limit = @min(request.max_tokens, remaining - prompt_ids.len);
        const max_bytes = switch (request.output) {
            .buffer => |buffer| buffer.len,
            .owned => |owned| owned.max_bytes,
        };

        self.session.exec.cancel = cancel;
        defer self.session.exec.cancel = null;
        defer {
            if (!request.retain and self.session.next_position != 0) self.session.reset();
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.logits));
        }
        var prefill = prompt_ids;
        var output = self.ids;
        if (request.retain) {
            // At a token-budget stop the last emitted token has not yet been
            // forwarded. At EOS all emitted tokens are cached. Both cases, plus
            // replay after an aborted graph, use the same contiguous suffix.
            @memcpy(self.ids[previous..][0..prompt_ids.len], prompt_ids);
            self.used += prompt_ids.len;
            prefill = self.ids[self.session.next_position..self.used];
            output = self.ids[self.used..];
        }
        try self.session.prefill(prefill, self.logits);
        var count: usize = 0;
        defer if (!request.retain) std.crypto.secureZero(u8, std.mem.sliceAsBytes(output[0..count]));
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
            if (count == 0) ttft_us = (try elapsed(self.io, start)) / std.time.ns_per_us;
            bytes += piece.len;
            output[count] = id;
            count += 1;
            if (request.retain) self.used += 1;
            if (streaming) try stream.write(piece);
            if (count == limit) break;
            try self.session.forwardToken(id, self.session.next_position, self.logits);
        }
        try cancel.check();
        if (bytes == 0) return error.InvalidResponse;
        if (streaming) try stream.finish();
        const content = switch (request.output) {
            .buffer => |buffer| buffer[0..bytes],
            .owned => |owned| try owned.allocator.alloc(u8, bytes),
        };
        errdefer request.output.discard(content);
        // Validate UTF-8 once, across piece boundaries, including budget stops.
        _ = self.tok.decode(output[0..count], content) catch return error.InvalidResponse;
        return .{ .content = content, .ttft_us = ttft_us };
    }
};
