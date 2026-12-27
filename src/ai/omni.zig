//! Inference-worker ownership of LFM3-Omni mappings and optional Hexagon execution.
const std = @import("std");
const engine = @import("engine");
const Allocator = std.mem.Allocator;
const Execution = engine.kernels.Execution;
const hexagon = engine.kernels.hexagon;

pub const Generator = @import("omni_generate.zig").Generator;
pub const chat = @import("omni_chat.zig");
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

test {
    _ = chat;
    _ = @import("omni_test.zig");
}
