//! Bounded mono 16 kHz utterances. One owner serializes push, reset and deinit.
const std = @import("std");
const vad = @import("vad_stream.zig");
const silero = @import("silero_vad.zig");
const disjoint = @import("quant.zig").disjoint;
const testing = std.testing;
const chunk = vad.chunk_samples;

fn numberedChunk(index: usize) [chunk]f32 {
    var samples: [chunk]f32 = undefined;
    for (&samples, 0..) |*value, i| value.* = @floatFromInt(index * chunk + i + 1);
    return samples;
}

fn expectWindow(window: Window, start: u64, end: u64) !void {
    try testing.expectEqual(start, window.start);
    try testing.expectEqual(end - start, window.samples.len);
    for (window.samples, 0..) |value, i| try testing.expectEqual(@as(f32, @floatFromInt(start + i + 1)), value);
}

test "utterance retains the exact wrapped pre-roll, trims trailing silence and replays after mute" {
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    var stream = try Assembler.init(counter.allocator(), .{});
    defer stream.deinit();
    const allocations = counter.allocations;
    var previous: ?Window = null;
    for (0..2) |_| {
        // No endpoint for silence, even after the history has wrapped twice.
        for (0..51) |i| try testing.expect(try stream.push(&numberedChunk(i), null) == null);
        const start = 51 * chunk - 12_000;
        try testing.expect(try stream.push(&numberedChunk(51), .{ .start = start }) == null);
        try testing.expect(try stream.push(&numberedChunk(52), null) == null);
        const end = 52 * chunk + 93;
        const first = (try stream.push(&numberedChunk(53), .{ .end = end })).?;
        try expectWindow(first, start, end);
        try testing.expect(stream.isCurrent(first));
        if (previous) |old| try testing.expect(!stream.isCurrent(old));
        previous = first;
        // Re-trigger from within the retained tail without replaying the first turn.
        try testing.expect(try stream.push(&numberedChunk(54), .{ .start = end }) == null);
        try testing.expect(!stream.isCurrent(first));
        const second = (try stream.push(&numberedChunk(55), .{ .end = 55 * chunk + 35 })).?;
        try expectWindow(second, end, 55 * chunk + 35);
        stream.reset();
        try testing.expect(!stream.isCurrent(second));
        try testing.expect(std.mem.allEqual(f32, stream.pcm, 0));
    }
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

test "utterance malformed PCM can be retried without advancing an active window or revoking a result" {
    var stream = try Assembler.init(testing.allocator, .{});
    defer stream.deinit();
    try testing.expect(try stream.push(&numberedChunk(0), .{ .start = 0 }) == null);
    var invalid = numberedChunk(1);
    try testing.expectError(error.InvalidShape, stream.push(invalid[1..], .{ .end = 601 }));
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad| {
        invalid[chunk - 1] = bad;
        try testing.expectError(error.NonFinite, stream.push(&invalid, .{ .end = 601 }));
    }
    const window = (try stream.push(&numberedChunk(1), .{ .end = 601 })).?;
    try testing.expectError(error.NonFinite, stream.push(&invalid, null));
    try testing.expectError(error.AliasedOutput, stream.push(window.samples[0..chunk], null));
    try testing.expect(stream.isCurrent(window));
    try expectWindow(window, 0, 601);
}

test "utterance rejects missing history, overlapping or impossible endpoints, overflow and excessive duration atomically" {
    const config: Config = .{ .pre_roll_samples = 3, .max_utterance_samples = 2 * chunk };
    var stream = try Assembler.init(testing.allocator, config);
    defer stream.deinit();
    const samples = numberedChunk(0);
    try testing.expectError(error.InvalidEvent, stream.push(&samples, .{ .end = 1 }));
    try testing.expectError(error.InvalidEvent, stream.push(&samples, .{ .start = 1 }));
    _ = try stream.push(&samples, null);
    try testing.expectError(error.PreRollLost, stream.push(&samples, .{ .start = chunk - 4 }));
    for ([_]vad.Event{ .{ .start = chunk }, .{ .end = 0 }, .{ .end = 2 * chunk + 1 } }) |event| {
        _ = try stream.push(&samples, .{ .start = 0 });
        try testing.expectError(error.InvalidEvent, stream.push(&samples, event));
    }
    _ = try stream.push(&samples, .{ .start = 0 });
    _ = try stream.push(&samples, null);
    const exact = (try stream.push(&samples, .{ .end = 2 * chunk })).?;
    try testing.expectEqual(2 * chunk, exact.samples.len);
    try testing.expectError(error.InvalidEvent, stream.push(&samples, .{ .start = 2 * chunk - 1 }));
    for ([_]?vad.Event{ null, .{ .end = 2 * chunk + 1 } }) |event| {
        _ = try stream.push(&samples, .{ .start = 0 });
        _ = try stream.push(&samples, null);
        try testing.expectError(error.CommandTooLong, stream.push(&samples, event));
        try testing.expectEqual(0, stream.current_sample);
        try testing.expect(std.mem.allEqual(f32, stream.pcm, 0));
    }
    stream.current_sample = std.math.maxInt(u64) - chunk + 1;
    try testing.expectError(error.Overflow, stream.push(&samples, null));
    try testing.expectEqual(0, stream.current_sample);
    _ = try stream.push(&samples, .{ .start = 0 });
    stream.reset();
    try testing.expect(std.mem.allEqual(f32, stream.pcm, 0));
    try testing.expectError(error.InvalidEvent, stream.push(&samples, .{ .end = 1 }));
}

test "utterance rejects impossible storage bounds before allocation" {
    for ([_]Config{
        .{ .pre_roll_samples = 0, .max_utterance_samples = chunk - 1 },
        .{ .pre_roll_samples = 1, .max_utterance_samples = chunk },
        .{ .pre_roll_samples = std.math.maxInt(usize) },
        .{ .max_utterance_samples = std.math.maxInt(usize) },
    }) |config| try testing.expectError(error.InvalidParameter, Assembler.init(testing.failing_allocator, config));
}

test "utterance pinned Silero returns exactly [0,992), retries malformed chunks and resets on model failure" {
    const path = testing.environ.getPosix("HOME_SILERO_VAD") orelse return error.SkipZigTest;
    var model = try silero.Model.init(testing.allocator, testing.io, path, .{});
    defer model.deinit();
    const config: vad.Config = .{ .threshold = 0.016, .neg_threshold = 0.016, .min_silence_samples = 512 };
    try testing.expectError(error.InvalidParameter, Stream.init(testing.allocator, &model, .{ .pre_roll_samples = 479 }, config));
    try testing.expectError(error.InvalidParameter, Stream.init(testing.allocator, &model, .{}, .{ .min_silence_samples = 512, .speech_pad_samples = 1025 }));
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    var stream = try Stream.init(counter.allocator(), &model, .{}, config);
    defer stream.deinit();
    const allocations = counter.allocations;
    const silence: [chunk]f32 = @splat(0);
    var invalid: [chunk]f32 = @splat(std.math.floatMax(f32));
    _ = try stream.push(&silence);
    try testing.expectError(error.NonFinite, stream.push(&invalid));
    try testing.expectEqual(0, stream.iterator.tracker.current_sample);
    invalid[0] = std.math.nan(f32);
    for (0..2) |_| {
        try testing.expect(try stream.push(&silence) == null);
        try testing.expectError(error.InvalidShape, stream.push(silence[1..]));
        try testing.expectError(error.NonFinite, stream.push(&invalid));
        try testing.expect(try stream.push(&silence) == null);
        const window = (try stream.push(&silence)).?;
        try testing.expect(stream.isCurrent(window));
        try testing.expectEqual(0, window.start);
        try testing.expectEqual(992, window.samples.len);
        try testing.expect(std.mem.allEqual(f32, window.samples, 0));
        stream.reset();
        try testing.expect(!stream.isCurrent(window));
        for (stream.iterator.session.state()) |*row| try testing.expect(std.mem.allEqual(f32, row, 0));
    }
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

pub const Config = struct {
    /// History preceding the trigger chunk. Zero disables look-back.
    pre_roll_samples: usize = 12_000,
    /// Includes padding. Allow up to one minute, like the VAD silence bound.
    max_utterance_samples: usize = 8 * vad.sample_rate,
};

pub const Error = vad.Error || error{ InvalidEvent, PreRollLost, CommandTooLong };

/// Borrowed until the next accepted chunk, reset or deinit. Offsets count
/// samples since reset. Use isCurrent on the live owner before deferred use.
pub const Window = struct {
    start: u64,
    samples: []const f32,
    generation: u64,
};

/// Pure endpoint assembly. The history is circular; the active utterance
/// occupies the disjoint, contiguous remainder of the same allocation.
pub const Assembler = struct {
    allocator: std.mem.Allocator,
    pcm: []f32,
    history_len: usize,
    current_sample: u64 = 0,
    active_start: ?u64 = null,
    last_end: u64 = 0,
    live_len: usize = 0,
    generation: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config) Error!Assembler {
        const capacity = config.max_utterance_samples;
        if (capacity < chunk or capacity > 60 * vad.sample_rate or config.pre_roll_samples > capacity - chunk)
            return error.InvalidParameter;
        const history_len = config.pre_roll_samples + chunk;
        return .{
            .allocator = allocator,
            .pcm = try allocator.alloc(f32, history_len + capacity),
            .history_len = history_len,
        };
    }

    pub fn deinit(self: *Assembler) void {
        self.reset();
        self.allocator.free(self.pcm);
        self.* = undefined;
    }

    pub fn reset(self: *Assembler) void {
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.pcm));
        self.current_sample = 0;
        self.active_start = null;
        self.last_end = 0;
        self.live_len = 0;
        // Never reuse a generation on replay of an identical utterance.
    }

    pub fn isCurrent(self: *const Assembler, window: Window) bool {
        return self.live_len != 0 and window.generation == self.generation and
            window.samples.ptr == self.pcm[self.history_len..].ptr and window.samples.len == self.live_len and
            window.start == self.last_end - self.live_len;
    }

    /// Inject the endpoint for this chunk only. Malformed PCM is retryable;
    /// all clock, ordering and capacity failures wipe the entire stream.
    pub fn push(self: *Assembler, samples: []const f32, event: ?vad.Event) Error!?Window {
        try self.checkInput(samples);
        errdefer self.reset();
        return self.consume(samples, event);
    }

    fn checkInput(self: *const Assembler, samples: []const f32) Error!void {
        if (samples.len != chunk) return error.InvalidShape;
        try disjoint(self.pcm, std.mem.sliceAsBytes(samples));
        for (samples) |value| if (!std.math.isFinite(value)) return error.NonFinite;
    }

    fn consume(self: *Assembler, samples: []const f32, event: ?vad.Event) Error!?Window {
        const previous = self.current_sample;
        const next = try std.math.add(u64, previous, chunk);
        const history = self.pcm[0..self.history_len];
        const capture = self.pcm[self.history_len..];
        if (self.live_len != 0) {
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(capture[0..self.live_len]));
            self.live_len = 0;
        }

        // Retain even the trimmed part of an end chunk for the next trigger.
        const at: usize = @intCast(previous % history.len);
        const first = @min(history.len - at, chunk);
        @memcpy(history[at..][0..first], samples[0..first]);
        @memcpy(history[0 .. chunk - first], samples[first..]);
        self.current_sample = next;

        if (event) |endpoint| switch (endpoint) {
            .start => |start| {
                if (self.active_start != null or start < self.last_end or start > previous) return error.InvalidEvent;
                if (next - start > history.len) return error.PreRollLost;
                const len: usize = @intCast(next - start);
                const from: usize = @intCast(start % history.len);
                const head = @min(len, history.len - from);
                @memcpy(capture[0..head], history[from..][0..head]);
                @memcpy(capture[head..len], history[0 .. len - head]);
                self.active_start = start;
                return null;
            },
            .end => |end| {
                const start = self.active_start orelse return error.InvalidEvent;
                if (end <= start or end > next) return error.InvalidEvent;
                if (end - start > capture.len) return error.CommandTooLong;
                const len: usize = @intCast(end - start);
                const stored: usize = @intCast(previous - start);
                if (len > stored) {
                    @memcpy(capture[stored..len], samples[0 .. len - stored]);
                } else {
                    std.crypto.secureZero(u8, std.mem.sliceAsBytes(capture[len..stored]));
                }
                self.generation = try std.math.add(u64, self.generation, 1);
                self.live_len = len;
                self.last_end = end;
                self.active_start = null;
                return .{ .start = start, .samples = capture[0..len], .generation = self.generation };
            },
        };
        if (self.active_start) |start| {
            if (next - start > capture.len) return error.CommandTooLong;
            const stored: usize = @intCast(previous - start);
            @memcpy(capture[stored..][0..chunk], samples);
        }
        return null;
    }
};

/// One Silero session and matching PCM clock. The model stays at a stable
/// address until deinit. Only initialization allocates.
pub const Stream = struct {
    assembler: Assembler,
    iterator: vad.Iterator,

    pub fn init(allocator: std.mem.Allocator, model: *const silero.Model, config: Config, endpoints: vad.Config) Error!Stream {
        // The pad must fit before a trigger and cannot put an exclusive end
        // beyond the first low chunk plus the rounded-up silence interval.
        const silence_chunks = (@as(u64, endpoints.min_silence_samples) + chunk - 1) / chunk;
        if (endpoints.speech_pad_samples > config.pre_roll_samples or
            endpoints.speech_pad_samples > (1 + silence_chunks) * chunk) return error.InvalidParameter;
        var assembler = try Assembler.init(allocator, config);
        errdefer assembler.deinit();
        return .{ .assembler = assembler, .iterator = try vad.Iterator.init(allocator, model, endpoints) };
    }

    pub fn deinit(self: *Stream) void {
        self.iterator.deinit();
        self.assembler.deinit();
        self.* = undefined;
    }

    pub fn reset(self: *Stream) void {
        self.iterator.reset();
        self.assembler.reset();
    }

    pub fn isCurrent(self: *const Stream, window: Window) bool {
        return self.assembler.isCurrent(window);
    }

    /// Validate before inference to distinguish retryable bad input from a
    /// nonfinite intermediate inside Silero. Every execution error resets both.
    pub fn push(self: *Stream, samples: []const f32) Error!?Window {
        try self.assembler.checkInput(samples);
        try disjoint(@constCast(samples), std.mem.asBytes(self.iterator.session.storage));
        errdefer self.reset();
        const event = try self.iterator.push(samples);
        return self.assembler.consume(samples, event);
    }
};
