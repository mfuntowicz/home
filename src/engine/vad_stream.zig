//! Silero VAD v6.3 streaming endpoints for mono 16 kHz PCM. Use Iterator
//! for normalized f32 chunks or Stream for signed 16-bit samples.
const std = @import("std");
const silero_vad = @import("silero_vad.zig");
const testing = std.testing;

fn expectEvent(expected: ?Event, actual: ?Event) !void {
    try testing.expectEqualDeep(expected, actual);
}

test "Silero stream pads the trigger and waits for 1600 samples after the first low chunk" {
    var tracker = try Tracker.init(.{});
    try expectEvent(null, try tracker.observe(0.49, 512));
    try expectEvent(.{ .start = 32 }, try tracker.observe(0.5, 512));
    try expectEvent(null, try tracker.observe(0.35, 512));
    // The first low chunk ends at 2048. Three more only span 1536 samples.
    for (0..4) |_| try expectEvent(null, try tracker.observe(0.34, 512));
    try expectEvent(.{ .end = 2016 }, try tracker.observe(0.34, 512));
    try expectEvent(null, try tracker.observe(0, 512));
}

test "Silero stream holds pending silence in the hysteresis band and never overlaps padded starts" {
    const config: Config = .{ .neg_threshold = 0.25, .min_silence_samples = 512, .speech_pad_samples = 1024 };
    var tracker = try Tracker.init(config);
    try expectEvent(.{ .start = 0 }, try tracker.observe(1, 512));
    try expectEvent(null, try tracker.observe(0.24, 512));
    try expectEvent(null, try tracker.observe(0.25, 512));
    try expectEvent(.{ .end = 1536 }, try tracker.observe(0.24, 512));
    try expectEvent(.{ .start = 1536 }, try tracker.observe(0.5, 512));
    try expectEvent(null, try tracker.observe(0, 512));
    tracker.reset();
    try testing.expectEqualDeep(try Tracker.init(config), tracker);
    try expectEvent(.{ .start = 0 }, try tracker.observe(0.5, 512));
}

test "Silero stream floors the exit threshold and renewed speech cancels a pending end" {
    var tracker = try Tracker.init(.{ .threshold = 0.1, .min_silence_samples = 512, .speech_pad_samples = 0 });
    try expectEvent(.{ .start = 0 }, try tracker.observe(0.1, 512));
    try expectEvent(null, try tracker.observe(0, 512));
    try expectEvent(null, try tracker.observe(0.1, 512));
    try expectEvent(null, try tracker.observe(0.01, 512));
    try expectEvent(null, try tracker.observe(0.009, 512));
    try expectEvent(.{ .end = 2048 }, try tracker.observe(0.009, 512));
}

test "Silero stream rejects invalid settings and observations without consuming samples" {
    for ([_]Config{
        .{ .threshold = 0 },        .{ .threshold = 1.01 },        .{ .threshold = std.math.nan(f32) },
        .{ .neg_threshold = -0.1 }, .{ .neg_threshold = 0.51 },    .{ .neg_threshold = std.math.inf(f32) },
        .{ .threshold = 0.005 },    .{ .min_silence_samples = 0 }, .{ .min_silence_samples = 60 * sample_rate + 1 },
    }) |config| try testing.expectError(error.InvalidParameter, Tracker.init(config));

    var tracker = try Tracker.init(.{ .threshold = 1, .neg_threshold = 0 });
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad| {
        try testing.expectError(error.NonFinite, tracker.observe(bad, 512));
    }
    try testing.expectError(error.InvalidParameter, tracker.observe(-0.1, 512));
    try testing.expectError(error.InvalidParameter, tracker.observe(1.1, 512));
    try testing.expectError(error.InvalidShape, tracker.observe(1, 0));
    try expectEvent(.{ .start = 0 }, try tracker.observe(1, 512));
}

test "Silero stream clamps short endpoints and rejects clock and padding overflow atomically" {
    var small = try Tracker.init(.{ .min_silence_samples = 1, .speech_pad_samples = 0 });
    try expectEvent(.{ .start = 0 }, try small.observe(1, 1));
    try expectEvent(null, try small.observe(0, 1));
    try expectEvent(.{ .end = 0 }, try small.observe(0, 3));

    var tracker = try Tracker.init(.{ .min_silence_samples = 1, .speech_pad_samples = 4 });
    try expectEvent(.{ .start = 0 }, try tracker.observe(1, std.math.maxInt(u64) - 2));
    try expectEvent(null, try tracker.observe(0, 1));
    const before = tracker;
    try testing.expectError(error.Overflow, tracker.observe(0, 2));
    try testing.expectError(error.Overflow, tracker.observe(0, 1));
    try testing.expectEqualDeep(before, tracker);
}

test "Silero stream replays the same endpoints after reset without allocating on push" {
    const path = testing.environ.getPosix("HOME_SILERO_VAD") orelse return error.SkipZigTest;
    var model = try silero_vad.Model.init(testing.allocator, testing.io, path, .{});
    defer model.deinit();
    var counter = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    // The v6.3 silence reference drops from 0.01813 to 0.01213 on chunk two.
    var iterator = try Iterator.init(counter.allocator(), &model, .{
        .threshold = 0.016,
        .neg_threshold = 0.016,
        .min_silence_samples = 512,
    });
    defer iterator.deinit();
    const allocations = counter.allocations;
    var samples: [chunk_samples]f32 = @splat(0);
    for (0..2) |_| {
        try expectEvent(.{ .start = 0 }, try iterator.push(&samples));
        try testing.expectError(error.InvalidShape, iterator.push(samples[1..]));
        samples[0] = std.math.nan(f32);
        try testing.expectError(error.NonFinite, iterator.push(&samples));
        samples[0] = 0;
        try expectEvent(null, try iterator.push(&samples));
        try expectEvent(.{ .end = 992 }, try iterator.push(&samples));
        iterator.reset();
    }
    try testing.expectEqual(allocations, counter.allocations);
}

fn expectPcmHop(session: *silero_vad.Session, tracker: *Tracker, pcm: []const i16, actual: ?Observation) !void {
    const observation = actual orelse return error.MissingObservation;
    var normalized: [chunk_samples]f32 = @splat(0);
    for (pcm, 0..) |sample, i| normalized[i] = @as(f32, @floatFromInt(sample)) / 32768.0;
    const probability = try session.step(&normalized);
    try testing.expectEqual(probability, observation.probability);
    try expectEvent(try tracker.observe(probability, pcm.len), observation.event);
}

test "Silero signed PCM stream matches normalized hops across uneven buffers and discards a partial hop on reset" {
    const path = testing.environ.getPosix("HOME_SILERO_VAD") orelse return error.SkipZigTest;
    var model = try silero_vad.Model.init(testing.allocator, testing.io, path, pinned_options);
    defer model.deinit();
    var session = try silero_vad.Session.init(testing.allocator, &model);
    defer session.deinit();
    var tracker = try Tracker.init(.{});
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    try testing.expectError(error.InvalidParameter, Stream.init(testing.allocator, &model, .{ .threshold = 0 }));
    var stream = try Stream.init(counter.allocator(), &model, .{});
    defer stream.deinit();
    const allocations = counter.allocations;

    const wave = [_]i16{ -32768, -7001, -1, 0, 1, 15829, 32767 };
    var pcm: [2 * chunk_samples + 89]i16 = undefined;
    for (&pcm, 0..) |*sample, i| sample.* = wave[i % wave.len];
    for (0..2) |pass| {
        if (pass != 0) {
            // Replay from sample zero with both recurrent state and an unflushed tail.
            stream.reset();
            session.reset();
            tracker.reset();
        }
        var offset: usize = 0;
        for ([_]usize{ 1, chunk_samples - 1, chunk_samples + 3, pcm.len }) |end| {
            for (pcm[offset..end]) |sample| {
                const actual = try stream.push(sample);
                offset += 1;
                if (offset % chunk_samples == 0) {
                    try expectPcmHop(&session, &tracker, pcm[offset - chunk_samples .. offset], actual);
                } else try testing.expect(actual == null);
            }
        }
    }
    try expectPcmHop(&session, &tracker, pcm[2 * chunk_samples ..], try stream.finish());
    try testing.expect((try stream.finish()) == null);
    try testing.expectError(error.StreamFinished, stream.push(-32768));
    try testing.expect((try stream.finish()) == null);
    try testing.expectError(error.StreamFinished, stream.push(32767));
    stream.reset();
    try testing.expect((try stream.finish()) == null);
    try testing.expectError(error.StreamFinished, stream.push(0));
    try testing.expectEqual(allocations, counter.allocations);
}

test "Silero signed PCM stream counts real samples, not EOF padding, toward a pending silence endpoint" {
    const path = testing.environ.getPosix("HOME_SILERO_VAD") orelse return error.SkipZigTest;
    var model = try silero_vad.Model.init(testing.allocator, testing.io, path, pinned_options);
    defer model.deinit();
    var session = try silero_vad.Session.init(testing.allocator, &model);
    defer session.deinit();
    // Silence triggers on hop one and starts the silence clock at the end of hop two.
    const required = 137;
    const config: Config = .{
        .threshold = 0.016,
        .neg_threshold = 0.016,
        .min_silence_samples = required,
        .speech_pad_samples = 0,
    };
    var stream = try Stream.init(testing.allocator, &model, config);
    defer stream.deinit();
    const silence: [chunk_samples]i16 = @splat(0);
    for ([_]usize{ 0, required - 1, required }) |tail| {
        stream.reset();
        session.reset();
        var tracker = try Tracker.init(config);
        for (0..2) |_| {
            for (0..chunk_samples - 1) |_| try testing.expect((try stream.push(0)) == null);
            try expectPcmHop(&session, &tracker, &silence, try stream.push(0));
        }
        for (0..tail) |_| try testing.expect((try stream.push(0)) == null);
        const actual = try stream.finish();
        if (tail == 0) {
            try testing.expect(actual == null);
        } else {
            try expectPcmHop(&session, &tracker, silence[0..tail], actual);
            try testing.expectEqual(tail == required, actual.?.event != null);
        }
        try testing.expect((try stream.finish()) == null);
        try testing.expectError(error.StreamFinished, stream.push(0));
    }
}

test "Silero signed PCM cancellation suppresses both a completed hop and EOF until reset" {
    const path = testing.environ.getPosix("HOME_SILERO_VAD") orelse return error.SkipZigTest;
    var model = try silero_vad.Model.init(testing.allocator, testing.io, path, pinned_options);
    defer model.deinit();
    var stream = try Stream.init(testing.allocator, &model, .{ .threshold = 0.016 });
    defer stream.deinit();

    for (0..chunk_samples - 1) |_| try testing.expect((try stream.push(0)) == null);
    const first = (try stream.push(0)).?;
    try expectEvent(.{ .start = 0 }, first.event);
    for (0..chunk_samples - 1) |_| try testing.expect((try stream.push(-32768)) == null);
    stream.cancel();
    try testing.expectError(error.Cancelled, stream.push(32767));
    try testing.expectError(error.Cancelled, stream.finish());

    stream.reset();
    try testing.expect((try stream.push(0)) == null);
    try testing.expectEqualDeep(first, (try stream.finish()).?);
}

/// Pass to silero_vad.Model.init for the v6.3 16 kHz F32 GGUF release.
pub const pinned_options: @import("gguf.zig").LoadOptions = .{
    .expected_size = 1_239_744,
    .expected_sha256 = blk: {
        var digest: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&digest, "39f76372c7077d7eb31ed8ef67eb0cded625744643e3dfbbbcbbb29d0c81bfd9") catch @compileError("invalid Silero digest");
        break :blk digest;
    },
};

pub const sample_rate = silero_vad.sample_rate;
pub const chunk_samples = silero_vad.chunk_samples;
const TrackerError = error{ InvalidParameter, InvalidShape, NonFinite, Overflow };
pub const Error = silero_vad.Error || TrackerError;
pub const StreamError = Error || error{ Cancelled, StreamFinished };

pub const Config = struct {
    threshold: f32 = 0.5,
    /// Defaults to max(threshold - 0.15, 0.01). Supply an explicit value
    /// at or below threshold when using a trigger below 0.01.
    neg_threshold: ?f32 = null,
    /// One sample through one minute, measured from the first low chunk's end.
    min_silence_samples: u32 = 1600,
    speech_pad_samples: u32 = 480,
};

/// Padded sample offsets from the last reset. End is exclusive and is
/// reported only once the silence window has elapsed, not at its onset.
pub const Event = union(enum) { start: u64, end: u64 };

pub const Observation = struct {
    probability: f32,
    event: ?Event,
};

/// Pure VADIterator state machine for one sequence of chunk probabilities.
pub const Tracker = struct {
    threshold: f32,
    neg_threshold: f32,
    min_silence_samples: u64,
    speech_pad_samples: u64,
    triggered: bool = false,
    temp_end: u64 = 0,
    current_sample: u64 = 0,
    last_speech_end: u64 = 0,

    pub fn init(config: Config) TrackerError!Tracker {
        const neg = config.neg_threshold orelse @max(config.threshold - 0.15, 0.01);
        if (!std.math.isFinite(config.threshold) or config.threshold <= 0 or config.threshold > 1 or
            !std.math.isFinite(neg) or neg < 0 or neg > config.threshold or
            config.min_silence_samples == 0 or config.min_silence_samples > 60 * sample_rate)
            return error.InvalidParameter;
        return .{
            .threshold = config.threshold,
            .neg_threshold = neg,
            .min_silence_samples = config.min_silence_samples,
            .speech_pad_samples = config.speech_pad_samples,
        };
    }

    pub fn reset(self: *Tracker) void {
        self.triggered = false;
        self.temp_end = 0;
        self.current_sample = 0;
        self.last_speech_end = 0;
    }

    /// A rejected observation leaves the clock and pending endpoint unchanged.
    pub fn observe(self: *Tracker, probability: f32, chunk_len: u64) TrackerError!?Event {
        if (chunk_len == 0) return error.InvalidShape;
        if (!std.math.isFinite(probability)) return error.NonFinite;
        if (probability < 0 or probability > 1) return error.InvalidParameter;
        const previous = self.current_sample;
        self.current_sample = try std.math.add(u64, previous, chunk_len);
        errdefer self.current_sample = previous;

        if (probability >= self.threshold) {
            self.temp_end = 0;
            if (self.triggered) return null;
            self.triggered = true;
            return .{ .start = @max(self.last_speech_end, previous -| self.speech_pad_samples) };
        }
        if (!self.triggered or probability >= self.neg_threshold) return null;
        if (self.temp_end == 0) self.temp_end = self.current_sample;
        if (self.current_sample - self.temp_end < self.min_silence_samples) return null;

        // Combine the offsets first so temp_end + pad cannot spuriously overflow.
        const end = if (self.speech_pad_samples > chunk_len)
            try std.math.add(u64, self.temp_end, self.speech_pad_samples - chunk_len)
        else
            self.temp_end -| (chunk_len - self.speech_pad_samples);
        self.temp_end = 0;
        self.triggered = false;
        self.last_speech_end = end;
        return .{ .end = end };
    }
};

pub const Iterator = struct {
    session: silero_vad.Session,
    tracker: Tracker,

    /// The borrowed model must remain alive at a stable address until deinit.
    /// Only session initialization allocates; push and reset reuse its storage.
    pub fn init(allocator: std.mem.Allocator, model: *const silero_vad.Model, config: Config) Error!Iterator {
        const tracker = try Tracker.init(config);
        return .{ .session = try silero_vad.Session.init(allocator, model), .tracker = tracker };
    }

    pub fn deinit(self: *Iterator) void {
        self.session.deinit();
        self.* = undefined;
    }

    pub fn reset(self: *Iterator) void {
        self.session.reset();
        self.tracker.reset();
    }

    /// Exactly 512 samples. Session errors (including malformed PCM) consume
    /// nothing and can be retried. A tracker error after successful inference
    /// resets both states so the next push starts a new stream at sample zero.
    pub fn push(self: *Iterator, samples: []const f32) Error!?Event {
        return (try self.predict(samples, chunk_samples)).event;
    }

    fn predict(self: *Iterator, samples: []const f32, real_samples: usize) Error!Observation {
        const probability = try self.session.step(samples);
        errdefer self.reset();
        return .{ .probability = probability, .event = try self.tracker.observe(probability, real_samples) };
    }
};

/// Single consumer. Only cancel can race push or finish. Join the caller of
/// cancel before resetting or releasing the stream and its borrowed model.
pub const Stream = struct {
    iterator: Iterator,
    samples: [chunk_samples]f32 = undefined,
    filled: usize = 0,
    finished: bool = false,
    cancelled: std.atomic.Value(bool) = .init(false),

    /// Keep model at a stable address. Only session initialization allocates.
    pub fn init(allocator: std.mem.Allocator, model: *const silero_vad.Model, config: Config) Error!Stream {
        return .{ .iterator = try Iterator.init(allocator, model, config) };
    }

    pub fn deinit(self: *Stream) void {
        self.iterator.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.samples));
        self.* = undefined;
    }

    /// Discard any tail and restart both the recurrent state and sample clock.
    pub fn reset(self: *Stream) void {
        self.iterator.reset();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.samples));
        self.filled = 0;
        self.finished = false;
        self.cancelled.store(false, .release);
    }

    /// Suppress further predictions until reset, including one in flight.
    pub fn cancel(self: *Stream) void {
        self.cancelled.store(true, .release);
    }

    /// Returns one observation per 512 input samples (32 ms).
    pub fn push(self: *Stream, sample: i16) StreamError!?Observation {
        if (self.cancelled.load(.acquire)) return error.Cancelled;
        if (self.finished) return error.StreamFinished;
        self.samples[self.filled] = @as(f32, @floatFromInt(sample)) / 32768.0;
        self.filled += 1;
        if (self.filled < chunk_samples) return null;
        return try self.predict();
    }

    /// Emit a partial last hop only once. Pad the network input, not the
    /// endpoint clock. EOF by itself does not imply a silence observation.
    pub fn finish(self: *Stream) StreamError!?Observation {
        if (self.cancelled.load(.acquire)) return error.Cancelled;
        if (self.finished) return null;
        self.finished = true;
        if (self.filled == 0) return null;
        @memset(self.samples[self.filled..], 0);
        return try self.predict();
    }

    fn predict(self: *Stream) StreamError!Observation {
        // A failed observation cannot be skipped on the same sample clock.
        errdefer self.finished = true;
        const result = try self.iterator.predict(&self.samples, self.filled);
        self.filled = 0;
        if (self.cancelled.load(.acquire)) return error.Cancelled;
        return result;
    }
};
