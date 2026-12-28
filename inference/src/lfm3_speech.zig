//! LFM3-Omni speech output, one post-output-norm hidden state at a time.
//! A single owner serializes Session and Playback operations. For asynchronous
//! interruption, cancel the borrowed turn token; both model jobs and playback
//! observe it. No model, pool, token or audio device is owned by this module.
const std = @import("std");
const spec = @import("lfm3_omni_config.zig").graph.depth;
const depth = @import("lfm3_depth.zig");
const codec = @import("liquid_codec.zig");
const kernels = @import("kernels.zig");
const workers = @import("threadpool.zig");
const Allocator = std.mem.Allocator;
const testing = std.testing;
const Rng = std.Random.Xoroshiro128;
const bytes = std.mem.asBytes;
const sliceBytes = std.mem.sliceAsBytes;

test "speech sampling rejects unbounded windows, invalid probabilities and frame limits" {
    for ([_]Sampling{
        .{ .temperature = std.math.nan(f32) },
        .{ .temperature = -std.math.inf(f32) },
        .{ .top_k = depth.vocab_size + 1 },
        .{ .repeat_penalty = std.math.inf(f32) },
        .{ .repeat_penalty = 0.9 },
        .{ .repeat_window = codec.max_frames + 1 },
        .{ .max_frames = 0 },
        .{ .max_frames = codec.max_frames + 1 },
    }) |bad| try testing.expectError(error.InvalidConfig, bad.validate());
    try (Sampling{ .temperature = -1, .repeat_window = 0, .max_frames = 1 }).validate();
}

test "speech shuffle is a seeded permutation and advances once per frame" {
    var a = Rng.init(0);
    var b = Rng.init(0);
    const first = shuffled(&a);
    const second = shuffled(&a);
    try testing.expectEqual(first, shuffled(&b));
    try testing.expectEqual(second, shuffled(&b));
    try testing.expect(!std.mem.eql(usize, &first, &second));
    var seen: [depth.codebooks]bool = @splat(false);
    for (first) |cb| {
        try testing.expect(cb < seen.len and !seen[cb]);
        seen[cb] = true;
    }
}

test "speech greedy breaks ties by first ID; temperature and top-k keep all threshold ties" {
    const logits = [_]f32{ 0, 3, 2, 0, 2, -1 };
    var scratch: [logits.len]f64 = undefined;
    try testing.expectEqual(1, choose(&.{ 1, 4, 4 }, 0, 0, 0.99, &scratch));
    try testing.expectEqual(1, choose(&logits, -1, 2, 0.99, &scratch));
    // With k=2 the masses are 1, exp(-1), exp(-1) at IDs 1, 2 and 4.
    try testing.expectEqual(1, choose(&logits, 1, 2, 0, &scratch));
    try testing.expectEqual(2, choose(&logits, 1, 2, 0.6, &scratch));
    try testing.expectEqual(4, choose(&logits, 1, 2, 0.99, &scratch));
    try testing.expectEqual(1, choose(&logits, 0.1, 2, 0.99, &scratch));
    try testing.expectEqual(0, choose(&logits, 1, 0, 0.01, &scratch));
}

test "speech penalty is sign-aware, local to one book and applied once per distinct recent code" {
    var frames: [3]depth.Codes = undefined;
    var history = History{ .frames = &frames };
    for ([_]i32{ 0, 2, 1, 1 }) |id| {
        var frame: depth.Codes = @splat(3);
        frame[7] = id;
        history.append(&frame);
    }
    var logits = [_]f32{ 8, 6, -4, 6 };
    try history.penalize(7, &logits, 2);
    try testing.expectEqualSlices(f32, &.{ 8, 3, -8, 6 }, &logits);
    try history.penalize(0, &logits, 2);
    try testing.expectEqualSlices(f32, &.{ 8, 3, -8, 3 }, &logits);
}

test "speech ends the entire frame on EOS in any revealed slot" {
    for (0..depth.codebooks) |cb| {
        var codes: depth.Codes = @splat(depth.eos_code - 1);
        try testing.expect(!normalizeEos(&codes));
        codes[cb] = depth.eos_code;
        try testing.expect(normalizeEos(&codes));
        try testing.expect(std.mem.allEqual(i32, &codes, depth.eos_code));
    }
}

test "speech playback wraps without partial writes; cancellation clears and silences the sink" {
    var storage: [5]f32 = undefined;
    var queue = Playback.init(&storage);
    var out: [6]f32 = @splat(-1);
    try queue.enqueue(&.{ 1, 2, 3 });
    try testing.expectEqual(2, try queue.pop(out[0..2]));
    try testing.expectEqualSlices(f32, &.{ 1, 2 }, out[0..2]);
    try queue.enqueue(&.{ 4, 5, 6, 7 });
    try testing.expectError(error.PlaybackFull, queue.enqueue(&.{8}));
    try testing.expectEqual(5, queue.pending());
    try testing.expectEqual(5, try queue.pop(&out));
    try testing.expectEqualSlices(f32, &.{ 3, 4, 5, 6, 7, -1 }, &out);
    try queue.enqueue(&.{ 8, 9 });
    queue.cancel();
    try testing.expectEqual(0, queue.pending());
    try testing.expect(std.mem.allEqual(f32, &storage, 0));
    try testing.expectError(error.Cancelled, queue.enqueue(&.{10}));
    try testing.expectError(error.Cancelled, queue.pop(&out));
    try testing.expectEqualSlices(f32, &.{ 3, 4, 5, 6, 7, -1 }, &out);
}

test "speech playback observes turn cancellation between enqueue and the next sink read" {
    var token: workers.CancelToken = .{};
    var storage: [4]f32 = undefined;
    var queue = Playback.init(&storage);
    queue.token = &token;
    try queue.enqueue(&.{ 1, 2, 3 });
    token.cancel();
    var out: [2]f32 = @splat(-1);
    try testing.expectEqual(0, queue.pending());
    try testing.expectError(error.Cancelled, queue.pop(&out));
    try testing.expectEqualSlices(f32, &.{ -1, -1 }, &out);
    try testing.expectError(error.Cancelled, queue.enqueue(&.{4}));
    try testing.expect(std.mem.allEqual(f32, &storage, 0));
}

test "speech playback discards a wrapped copy when cancellation races the read" {
    // Cancel after the entry check reads the flag, while its clock still
    // reports a valid deadline. Only a second check can reject the copy.
    const Clock = struct {
        fn now(raw: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
            const token: *workers.CancelToken = @ptrCast(@alignCast(raw.?));
            token.cancel();
            return .fromNanoseconds(0);
        }
    };
    var storage: [4]f32 = undefined;
    var queue = Playback.init(&storage);
    var out: [5]f32 = @splat(-1);
    try queue.enqueue(&.{ 1, 2, 3 });
    try testing.expectEqual(2, try queue.pop(out[0..2]));
    try queue.enqueue(&.{ 4, 5, 6 });
    var vtable = testing.io.vtable.*;
    vtable.now = Clock.now;
    var token: workers.CancelToken = .{};
    token.deadline = .{
        .io = .{ .userdata = &token, .vtable = &vtable },
        .at = .fromNanoseconds(1),
    };
    queue.token = &token;
    try testing.expectError(error.Cancelled, queue.pop(&out));
    try testing.expectEqualSlices(f32, &.{ 0, 0, 0, 0, -1 }, &out);
    try testing.expect(std.mem.allEqual(f32, &storage, 0));
    try testing.expectError(error.Cancelled, queue.enqueue(&.{7}));
}

test "speech 1s, 3s and 7s frames drain and retry through a wrapped bounded playback ring" {
    const Values = struct {
        fn at(index: usize) f32 {
            return @as(f32, @floatFromInt(index % 257)) * 0.25 - 32.0;
        }
    };
    const capacity = codec.samples_per_frame + 77;
    for ([_]usize{ 13, 38, 88 }) |frame_count| {
        var storage: [capacity]f32 = undefined;
        var queue = Playback.init(&storage);
        var buffer: [codec.samples_per_frame]f32 = undefined;
        var out: [137]f32 = undefined;
        var produced: usize = 0;
        var consumed: usize = 0;
        var frame: usize = 0;
        while (frame < frame_count) {
            const n = outputSamples(frame, false);
            for (0..n) |i| buffer[i] = Values.at(produced + i);
            while (true) {
                queue.enqueue(buffer[0..n]) catch |err| switch (err) {
                    error.PlaybackFull => {
                        const got = try queue.pop(&out);
                        try testing.expect(got > 0);
                        for (out[0..got], 0..) |sample, i| try testing.expectEqual(Values.at(consumed + i), sample);
                        consumed += got;
                        continue;
                    },
                    else => return err,
                };
                produced += n;
                frame += 1;
                break;
            }
            if (frame % 5 == 0 and queue.pending() != 0) {
                const got = try queue.pop(out[0..100]);
                try testing.expect(got > 0);
                for (out[0..got], 0..) |sample, i| try testing.expectEqual(Values.at(consumed + i), sample);
                consumed += got;
            }
            try testing.expect(queue.pending() <= capacity);
        }
        const tail = outputSamples(frame_count, true);
        try testing.expectEqual(codec.tail_samples, tail);
        for (0..tail) |i| buffer[i] = Values.at(produced + i);
        while (true) {
            queue.enqueue(buffer[0..tail]) catch |err| switch (err) {
                error.PlaybackFull => {
                    const got = try queue.pop(&out);
                    try testing.expect(got > 0);
                    for (out[0..got], 0..) |sample, i| try testing.expectEqual(Values.at(consumed + i), sample);
                    consumed += got;
                    continue;
                },
                else => return err,
            };
            produced += tail;
            break;
        }
        while (queue.pending() != 0) {
            const got = try queue.pop(&out);
            try testing.expect(got > 0);
            for (out[0..got], 0..) |sample, i| try testing.expectEqual(Values.at(consumed + i), sample);
            consumed += got;
        }
        try testing.expectEqual(frame_count * codec.samples_per_frame, produced);
        try testing.expectEqual(produced, consumed);
        queue.cancel();
        try testing.expectEqual(0, queue.pending());
        try testing.expect(std.mem.allEqual(f32, &storage, 0));
        try testing.expectEqual(0, queue.head);
        try testing.expectError(error.Cancelled, queue.enqueue(&.{1}));
    }
}

test "speech repeat history keeps bounded and validated multi-frame windows" {
    for ([_]usize{ 13, 38, 88 }) |frame_count| {
        var frames: [spec.repeat_window]depth.Codes = undefined;
        var history = History{ .frames = &frames };
        for (0..frame_count) |frame| {
            var codes: depth.Codes = @splat(7);
            codes[0] = @intCast(frame % 12);
            codes[1] = 15;
            codes[2] = if (frame == 0) 42 else 43;
            history.append(&codes);
        }
        try testing.expectEqual(frame_count, history.count);
        var logits: [depth.vocab_size]f32 = @splat(8);
        try history.penalize(2, &logits, 2);
        try testing.expectEqual(if (frame_count <= spec.repeat_window) @as(f32, 4) else @as(f32, 8), logits[42]);
        try testing.expectEqual(@as(f32, 4), logits[43]);
        try testing.expectEqual(@as(f32, 8), logits[44]);
        var repeated: [depth.vocab_size]f32 = @splat(8);
        try history.penalize(1, &repeated, 2);
        try testing.expectEqual(@as(f32, 4), repeated[15]);
        try testing.expectEqual(@as(f32, 8), repeated[16]);
        var cycle: [depth.vocab_size]f32 = @splat(8);
        try history.penalize(0, &cycle, 2);
        for (0..12) |id| try testing.expectEqual(@as(f32, 4), cycle[id]);
        try testing.expectEqual(@as(f32, 8), cycle[12]);
    }
    var frames: [2]depth.Codes = undefined;
    frames[0] = @splat(3);
    frames[1] = @splat(3);
    var history = History{ .frames = &frames };
    history.count = 2;
    var logits: [depth.vocab_size]f32 = @splat(1);
    frames[0][4] = -1;
    try testing.expectError(error.InvalidCode, history.penalize(4, &logits, 2));
    frames[0][4] = depth.eos_code;
    try testing.expectError(error.InvalidCode, history.penalize(4, &logits, 2));
}

test "speech output sizing and EOS feedback policy cover 1s, 3s and 7s frames" {
    try testing.expectEqual(0, outputSamples(0, true));
    try testing.expectEqual(codec.first_frame_samples, outputSamples(0, false));
    for ([_]usize{ 1, 13, 38, 88 }) |frames| {
        try testing.expectEqual(codec.samples_per_frame, outputSamples(frames, false));
        try testing.expectEqual(codec.tail_samples, outputSamples(frames, true));
    }
    for ([_]usize{ 13, 38, 88 }) |frames| {
        var total: usize = outputSamples(frames, true);
        for (0..frames) |frame| total += outputSamples(frame, false);
        try testing.expectEqual(frames * codec.samples_per_frame, total);
        try testing.expectEqual(frames * 80 * codec.sample_rate_hz / 1000, total);
    }
    try testing.expect(!feedbackNeeded(true, false));
    try testing.expect(feedbackNeeded(true, true));
    try testing.expect(feedbackNeeded(false, false));
    try testing.expect(feedbackNeeded(false, true));
    const known: depth.Codes = .{ 0, 2015, 99, 1, 47, 1500, 81, 3, 2, 101, 982, 800 };
    for ([_]usize{ 13, 38, 88 }) |frames| {
        for (0..frames) |_| {
            var codes = known;
            try testing.expect(!normalizeEos(&codes));
            try testing.expectEqual(known, codes);
            codes[frames % depth.codebooks] = depth.eos_code;
            try testing.expect(normalizeEos(&codes));
            try testing.expect(std.mem.allEqual(i32, &codes, depth.eos_code));
        }
    }
    try (Sampling{ .max_frames = codec.max_frames, .repeat_window = codec.max_frames }).validate();
    try testing.expectError(error.InvalidConfig, (Sampling{ .max_frames = codec.max_frames + 1 }).validate());
    try testing.expectError(error.InvalidConfig, (Sampling{ .repeat_window = codec.max_frames + 1 }).validate());
}

test "speech playback zero capacity and clear stay bounded and wiped" {
    var empty_storage: [0]f32 = undefined;
    var empty = Playback.init(&empty_storage);
    var out: [2]f32 = @splat(-1);
    try testing.expectEqual(0, try empty.pop(&out));
    try empty.enqueue(&.{});
    try testing.expectError(error.PlaybackFull, empty.enqueue(&.{1}));
    try testing.expectEqual(0, empty.pending());
    try testing.expectEqualSlices(f32, &.{ -1, -1 }, &out);
    var storage: [8]f32 = undefined;
    var queue = Playback.init(&storage);
    try queue.enqueue(&.{ 1, 2, 3, 4 });
    try testing.expectEqual(2, try queue.pop(&out));
    queue.clear();
    try testing.expectEqual(0, queue.pending());
    try testing.expectEqual(0, queue.head);
    try testing.expect(std.mem.allEqual(f32, &storage, 0));
    try queue.enqueue(&.{ 5, 6, 7, 8 });
    var out4: [4]f32 = undefined;
    try testing.expectEqual(4, try queue.pop(&out4));
    try testing.expectEqualSlices(f32, &.{ 5, 6, 7, 8 }, &out4);
}

test "LFM3 speech pinned mmproj: reproducible frames, feedback, queued PCM, EOS tail and cancellation" {
    const path = testing.environ.getPosix("HOME_LFM3_MMPROJ") orelse return error.SkipZigTest;
    var depth_model = try depth.Model.init(testing.allocator, testing.io, path, .{});
    defer depth_model.deinit();
    var codec_model = try codec.Model.init(testing.allocator, testing.io, path, .{});
    defer codec_model.deinit();
    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    var token: workers.CancelToken = .{};
    var storage: [codec.samples_per_frame]f32 = undefined;
    var queue = Playback.init(&storage);
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    var session = try Session.init(counter.allocator(), &depth_model, &codec_model, .{
        // A broad distribution avoids making synthetic hidden states into a
        // model-specific greedy EOS fixture. Force a stop after one PCM frame.
        .seed = 42,
        .temperature = 1e6,
        .max_frames = 1,
        .continuing = true,
        .exec = .{ .pool = &pool, .cancel = &token },
    });
    defer session.deinit();
    const allocations = counter.allocations;
    counter.fail_index = counter.alloc_index;
    var hidden: [depth.embedding_length]f32 = @splat(0);
    hidden[5] = 0.25;
    var codes: depth.Codes = @splat(-1);
    var embedding: [depth.embedding_length]f32 = @splat(-1);
    var eos = false;
    try testing.expectError(error.InvalidShape, session.sampleFrame(hidden[1..], &codes, &embedding, &eos));
    try testing.expectError(error.InvalidShape, session.sampleFrame(&hidden, &codes, embedding[1..], &eos));
    try testing.expectError(error.AliasedOutput, session.sampleFrame(&hidden, &codes, &hidden, &eos));
    try testing.expectError(error.AliasedOutput, session.sampleFrame(&hidden, @ptrCast(&embedding), &embedding, &eos));
    hidden[5] = std.math.inf(f32);
    try testing.expectError(error.NonFinite, session.sampleFrame(&hidden, &codes, &embedding, &eos));
    try testing.expect(std.mem.allEqual(f32, &embedding, -1));
    hidden[5] = 0.25;
    try session.sampleFrame(&hidden, &codes, &embedding, &eos);
    try testing.expect(!eos);
    for (codes) |code| try testing.expect(code >= 0 and code < depth.eos_code);
    for (embedding) |value| try testing.expect(std.math.isFinite(value));
    var checked: [depth.embedding_length]f32 = undefined;
    try session.feedback(&codes, &checked);
    try testing.expectEqualSlices(f32, &embedding, &checked);
    var reference: [codec.samples_per_frame]f32 = undefined;
    const first = try session.decodeFrame(&codes, &reference);
    try testing.expectEqual(codec.first_frame_samples, first);
    try testing.expectEqual(codec.tail_samples, try session.flush(reference[first..]));
    for (reference) |sample| try testing.expect(std.math.isFinite(sample));
    try testing.expect(!std.mem.allEqual(f32, &reference, 0));

    session.reset();
    var pcm: [codec.samples_per_frame]f32 = undefined;
    try queue.enqueue(&reference);
    try testing.expectError(error.PlaybackFull, session.renderFrame(&hidden, &pcm, &queue));
    session.cancel();
    try testing.expectEqual(0, queue.pending());
    try testing.expect(std.mem.allEqual(f32, &storage, 0));
    try testing.expectError(error.Cancelled, queue.pop(&pcm));
    session.reset();
    try queue.enqueue(reference[0 .. codec.tail_samples + 1]);
    try testing.expectError(error.PlaybackFull, session.renderFrame(&hidden, &pcm, &queue));
    try testing.expectEqual(codec.tail_samples + 1, queue.pending());
    queue.clear();
    const frame = try session.renderFrame(&hidden, &pcm, &queue);
    try testing.expect(!frame.is_eos);
    try testing.expectEqual(codes, frame.codes);
    try testing.expectEqualSlices(f32, &embedding, frame.feedback);
    try testing.expectEqual(first, frame.samples);
    try testing.expectEqualSlices(f32, reference[0..first], pcm[0..first]);
    const end = try session.renderFrame(&hidden, &pcm, &queue);
    try testing.expect(end.is_eos and std.mem.allEqual(i32, &end.codes, depth.eos_code));
    try testing.expectEqual(codec.tail_samples, end.samples);
    try session.feedback(&end.codes, &checked);
    try testing.expectEqualSlices(f32, &checked, end.feedback);
    try testing.expectEqual(0, (try session.renderFrame(&hidden, &pcm, &queue)).samples);
    try testing.expectEqual(reference.len, try queue.pop(&pcm));
    try testing.expectEqualSlices(f32, &reference, &pcm);

    try queue.enqueue(&pcm);
    session.cancel();
    try testing.expectEqual(0, queue.pending());
    try testing.expectError(error.Cancelled, session.renderFrame(&hidden, &pcm, &queue));
    try testing.expect(std.mem.allEqual(f32, &pcm, 0));
    try testing.expectError(error.Cancelled, queue.enqueue(&reference));
    try testing.expectError(error.Cancelled, session.sampleFrame(&hidden, &codes, &embedding, &eos));
    try testing.expect(std.mem.allEqual(f32, &embedding, 0));
    try testing.expect(std.mem.allEqual(i32, &codes, 0));
    session.reset();
    try queue.enqueue(&reference);
    try testing.expectError(error.PlaybackFull, session.renderFrame(&hidden, &pcm, &queue));
    token.cancel();
    try testing.expectError(error.Cancelled, queue.pop(&pcm));
    try testing.expectError(error.Cancelled, session.renderFrame(&hidden, &pcm, &queue));
    try testing.expectEqual(0, queue.pending());
    try testing.expectError(error.Cancelled, session.flush(&pcm));
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
    try testing.expect(!counter.has_induced_failure);
}

pub const Error = depth.Error || codec.Error || error{ InvalidConfig, InvalidPlayback, PlaybackFull };

pub const Sampling = struct {
    /// Nonpositive temperatures are greedy. Zero top_k keeps the full vocabulary.
    temperature: f32 = spec.temperature,
    top_k: usize = 0,
    repeat_penalty: f32 = spec.repeat_penalty,
    repeat_window: usize = spec.repeat_window,
    max_frames: usize = codec.max_frames,
    seed: u64 = 0,
    /// A continued response needs the all-EOS embedding to resume in text.
    continuing: bool = false,
    exec: kernels.Execution = .{},

    pub fn validate(self: Sampling) error{InvalidConfig}!void {
        if (!std.math.isFinite(self.temperature) or self.top_k > depth.vocab_size or
            !std.math.isFinite(self.repeat_penalty) or self.repeat_penalty < 1 or
            self.repeat_window > codec.max_frames or self.max_frames == 0 or self.max_frames > codec.max_frames)
            return error.InvalidConfig;
    }
};

fn shuffled(rng: *Rng) [depth.codebooks]usize {
    var order: [depth.codebooks]usize = undefined;
    for (&order, 0..) |*cb, i| cb.* = i;
    var remaining: usize = order.len;
    while (remaining > 1) : (remaining -= 1) {
        const index = rng.random().uintLessThan(usize, remaining);
        if (index != remaining - 1) std.mem.swap(usize, &order[remaining - 1], &order[index]);
    }
    return order;
}

/// The finite depth logits have already been penalized. Reuse the CDF space
/// for the optional threshold search; preserve vocabulary order for sampling.
fn choose(logits: []const f32, temperature: f32, top_k: usize, draw: f64, scratch: []f64) i32 {
    @setFloatMode(.strict);
    var best: usize = 0;
    for (logits, 0..) |score, i| {
        if (score > logits[best]) best = i;
    }
    if (temperature <= 0) return @intCast(best);
    const cdf = scratch[0..logits.len];
    const cutoff: f32 = if (top_k == 1) logits[best] else if (top_k > 1 and top_k < logits.len) blk: {
        for (cdf, logits) |*x, score| x.* = score;
        std.mem.sortUnstable(f64, cdf, {}, std.sort.desc(f64));
        break :blk @floatCast(cdf[top_k - 1]);
    } else -std.math.inf(f32);
    var sum: f64 = 0;
    for (logits, cdf) |score, *p| {
        if (score >= cutoff) sum += @exp(@as(f64, score - logits[best]) / temperature);
        p.* = sum;
    }
    const target = draw * sum;
    for (cdf, 0..) |p, i| if (target < p) return @intCast(i);
    unreachable; // draw is in [0, 1) and the maximum has mass one.
}

const History = struct {
    frames: []depth.Codes,
    count: usize = 0,
    next: usize = 0,

    fn append(self: *History, codes: *const depth.Codes) void {
        if (self.frames.len != 0) {
            self.frames[self.next] = codes.*;
            self.next += 1;
            if (self.next == self.frames.len) self.next = 0;
        }
        self.count += 1;
    }

    fn penalize(self: *const History, cb: usize, logits: []f32, penalty: f32) Error!void {
        @setFloatMode(.strict);
        const used = @min(self.frames.len, self.count);
        if (used == 0) return;
        var seen: std.StaticBitSet(depth.vocab_size) = .empty;
        for (self.frames[0..used]) |*frame| {
            const code = frame[cb];
            if (code < 0 or code >= depth.eos_code) return error.InvalidCode;
            const id: usize = @intCast(code);
            if (id >= logits.len) return error.InvalidCode;
            if (seen.isSet(id)) continue;
            seen.set(id);
            const x = logits[id];
            logits[id] = if (x > 0) x / penalty else x * penalty;
            if (!std.math.isFinite(logits[id])) return error.NonFinite;
        }
    }
};

fn normalizeEos(codes: *depth.Codes) bool {
    if (std.mem.findScalar(i32, codes, depth.eos_code) == null) return false;
    codes.* = @splat(depth.eos_code);
    return true;
}

/// Fixed-capacity mono PCM queue. Supply a dedicated array (e.g. Buffer) that
/// stays at a stable address. No partially accepted writes, no overwrite of
/// unread samples. A cancelled queue stays silent even across clear().
pub const Playback = struct {
    pub const Buffer = [2 * codec.sample_rate_hz]f32;

    samples: []f32,
    head: usize = 0,
    len: usize = 0,
    cancelled: bool = false,
    token: ?*const workers.CancelToken = null,

    pub fn init(samples: []f32) Playback {
        return .{ .samples = samples };
    }

    pub fn pending(self: *const Playback) usize {
        if (self.token) |token| token.check() catch return 0;
        return self.len;
    }

    pub fn clear(self: *Playback) void {
        std.crypto.secureZero(u8, sliceBytes(self.samples));
        self.head = 0;
        self.len = 0;
    }

    pub fn cancel(self: *Playback) void {
        if (self.cancelled) return;
        self.cancelled = true;
        self.clear();
    }

    fn check(self: *Playback) Error!void {
        if (self.cancelled) return error.Cancelled;
        if (self.token) |token| token.check() catch |err| {
            self.cancel();
            return err;
        };
    }

    // (index + amount) % capacity without a modulo or an overflowing add.
    // Callers guarantee amount <= capacity, so index + amount < capacity on
    // the non-wrapping branch.
    fn advance(index: usize, amount: usize, capacity: usize) usize {
        const remaining = capacity -| amount;
        return if (index >= remaining) index - remaining else index + amount;
    }

    pub fn enqueue(self: *Playback, pcm: []const f32) Error!void {
        try self.check();
        if (pcm.len > self.samples.len -| self.len) return error.PlaybackFull;
        if (pcm.len == 0) return;
        try disjoint(sliceBytes(pcm), sliceBytes(self.samples));
        const tail = advance(self.head, self.len, self.samples.len);
        const n = @min(pcm.len, self.samples.len -| tail);
        @memcpy(self.samples[tail..][0..n], pcm[0..n]);
        @memcpy(self.samples[0 .. pcm.len - n], pcm[n..]);
        try self.check();
        self.len += pcm.len;
    }

    /// An empty or already cancelled queue leaves out untouched. If the turn
    /// is cancelled during a read, wipe only the copied prefix before returning.
    pub fn pop(self: *Playback, out: []f32) Error!usize {
        try self.check();
        const count = @min(out.len, self.len);
        if (count == 0) return 0;
        try disjoint(sliceBytes(out), sliceBytes(self.samples));
        try disjoint(sliceBytes(out), bytes(self));
        if (self.token) |token| try disjoint(sliceBytes(out), bytes(token));
        const n = @min(count, self.samples.len -| self.head);
        @memcpy(out[0..n], self.samples[self.head..][0..n]);
        @memcpy(out[n..count], self.samples[0 .. count - n]);
        errdefer std.crypto.secureZero(u8, sliceBytes(out[0..count]));
        try self.check();
        self.head = advance(self.head, count, self.samples.len);
        self.len -= count;
        return count;
    }
};

pub const Frame = struct {
    codes: depth.Codes,
    /// Borrowed until the next render, reset, cancellation or execution error.
    feedback: []const f32,
    samples: usize,
    is_eos: bool,
};

const Storage = struct {
    logits: depth.Logits,
    cdf: [depth.vocab_size]f64,
    feedback: [depth.embedding_length]f32,
};

// Unlike the f32 kernels, the outputs here also include i32 codes and a bool.
fn disjoint(a: []const u8, b: []const u8) error{AliasedOutput}!void {
    if (a.len == 0 or b.len == 0) return;
    const x = @intFromPtr(a.ptr);
    const y = @intFromPtr(b.ptr);
    if (if (x <= y) y - x < a.len else x - y < b.len) return error.AliasedOutput;
}

fn checkHidden(hidden: []const f32) Error!void {
    if (hidden.len != depth.embedding_length) return error.InvalidShape;
    for (hidden) |x| if (!std.math.isFinite(x)) return error.NonFinite;
}

fn codecCodes(codes: *const depth.Codes) Error!codec.Codes12 {
    var result: codec.Codes12 = undefined;
    for (codes, &result) |code, *id| {
        if (code < 0 or code >= codec.eos_code) return error.InvalidCode;
        id.* = @intCast(code);
    }
    return result;
}

fn outputSamples(num_frames: usize, tail: bool) usize {
    const first = num_frames == 0;
    if (tail) return if (first) 0 else codec.tail_samples;
    return if (first) codec.first_frame_samples else codec.samples_per_frame;
}

// Non-EOS frames always feed back. EOS feeds back only when continuing a
// response in text; plain TTS zeroes the feedback instead.
fn feedbackNeeded(ended: bool, continuing: bool) bool {
    return !ended or continuing;
}

/// One utterance. Invalid arguments and backpressure consume no state and
/// don't write outputs. Execution errors wipe the turn and caller outputs.
/// Cancellation is sticky until reset; reset never re-arms a borrowed token.
pub const Session = struct {
    config: Sampling,
    depth_session: depth.Session,
    codec_session: codec.Session,
    storage: *Storage,
    history: History,
    rng: Rng,
    ended: bool = false,
    cancelled: bool = false,
    playback: ?*Playback = null,

    /// Both models and the optional execution resources must outlive Session.
    pub fn init(allocator: Allocator, depth_model: *const depth.Model, codec_model: *const codec.Model, config: Sampling) Error!Session {
        try config.validate();
        var d = try depth.Session.init(allocator, depth_model);
        errdefer d.deinit();
        var c = try codec.Session.init(allocator, codec_model);
        errdefer c.deinit();
        d.exec = config.exec;
        c.exec = config.exec;
        const storage = try allocator.create(Storage);
        errdefer allocator.destroy(storage);
        const window = if (config.repeat_penalty == 1) 0 else @min(config.repeat_window, config.max_frames);
        return .{
            .config = config,
            .depth_session = d,
            .codec_session = c,
            .storage = storage,
            .history = .{ .frames = try allocator.alloc(depth.Codes, window) },
            .rng = Rng.init(config.seed),
        };
    }

    fn wipeSampler(self: *Session) void {
        std.crypto.secureZero(u8, bytes(self.storage));
        std.crypto.secureZero(u8, sliceBytes(self.history.frames));
        self.history.count = 0;
        self.history.next = 0;
        self.ended = false;
        self.rng.seed(self.config.seed);
    }

    fn releasePlayback(self: *Session) void {
        if (self.playback) |queue| {
            queue.clear();
            queue.* = Playback.init(queue.samples);
            self.playback = null;
        }
    }

    pub fn deinit(self: *Session) void {
        self.releasePlayback();
        self.wipeSampler();
        const allocator = self.depth_session.allocator;
        allocator.free(self.history.frames);
        allocator.destroy(self.storage);
        self.codec_session.deinit();
        self.depth_session.deinit();
        self.* = undefined;
    }

    pub fn reset(self: *Session) void {
        self.releasePlayback();
        self.wipeSampler();
        self.depth_session.reset();
        self.codec_session.reset();
        self.cancelled = false;
    }

    pub fn cancel(self: *Session) void {
        if (self.cancelled) return;
        self.cancelled = true;
        if (self.playback) |queue| queue.cancel();
        self.wipeSampler();
        self.depth_session.reset();
        self.codec_session.reset();
    }

    fn fail(self: *Session, err: Error, out: []f32) Error {
        if (err == error.Cancelled) self.cancel() else self.reset();
        std.crypto.secureZero(u8, sliceBytes(out));
        return err;
    }

    fn begin(self: *Session, out: []f32) Error!void {
        self.checkActive() catch |err| return self.fail(err, out);
    }

    fn checkActive(self: *const Session) Error!void {
        if (self.cancelled) return error.Cancelled;
        if (self.playback) |queue| if (queue.cancelled) return error.Cancelled;
        if (self.config.exec.cancel) |token| try token.check();
    }

    fn checkBuffers(self: *const Session, buffers: []const []const u8) Error!void {
        const d = &self.depth_session;
        const c = &self.codec_session;
        for (buffers, 0..) |buf, i| {
            for (buffers[0..i]) |earlier| try disjoint(buf, earlier);
            try disjoint(buf, bytes(self));
            try disjoint(buf, bytes(self.storage));
            try disjoint(buf, sliceBytes(self.history.frames));
            try disjoint(buf, bytes(d.storage));
            try disjoint(buf, bytes(c.storage));
            try disjoint(buf, bytes(d.model));
            try disjoint(buf, bytes(c.model));
            try disjoint(buf, d.model.file.mapping);
            try disjoint(buf, c.model.file.mapping);
            if (self.config.exec.cancel) |token| try disjoint(buf, bytes(token));
            if (self.config.exec.pool) |pool| try disjoint(buf, bytes(pool));
            if (self.playback) |queue| {
                try disjoint(buf, bytes(queue));
                try disjoint(buf, sliceBytes(queue.samples));
            }
        }
    }

    fn stopping(self: *const Session) bool {
        return self.ended or self.history.count >= self.config.max_frames;
    }

    fn sample(self: *Session, h_state: []const f32, codes: *depth.Codes, out: []f32) Error!bool {
        if (self.stopping()) {
            codes.* = @splat(depth.eos_code);
            self.ended = true;
        } else {
            const order = shuffled(&self.rng);
            codes.* = @splat(-1);
            var mask: depth.Mask = @splat(0);
            // A pass sees all earlier groups, never its own partial reveals.
            var offset: usize = 0;
            for (spec.maskgit_schedule) |count| {
                try self.depth_session.pass(h_state, codes, &mask, &self.storage.logits);
                for (order[offset..][0..count]) |cb| {
                    const row = &self.storage.logits[cb];
                    try self.history.penalize(cb, row, self.config.repeat_penalty);
                    const temp = self.config.temperature;
                    const draw = if (temp > 0) self.rng.random().float(f64) else 0;
                    codes[cb] = choose(row, temp, self.config.top_k, draw, &self.storage.cdf);
                    mask[cb] = 1;
                }
                offset += count;
            }
            self.ended = normalizeEos(codes);
        }
        if (feedbackNeeded(self.ended, self.config.continuing)) {
            try self.depth_session.feedback(codes, out);
        } else @memset(out, 0);
        try self.checkActive();
        if (!self.ended) self.history.append(codes);
        return self.ended;
    }

    /// h_state is the language model's final normalized hidden row, not logits.
    /// The call after max_frames returns EOS without another depth pass. EOS
    /// feedback is zero for TTS or the all-EOS embedding when continuing.
    pub fn sampleFrame(self: *Session, h_state: []const f32, codes_out: *depth.Codes, feedback_out: []f32, is_eos: *bool) Error!void {
        if (feedback_out.len != depth.embedding_length) return error.InvalidShape;
        try self.checkBuffers(&.{ sliceBytes(h_state), bytes(codes_out), sliceBytes(feedback_out), bytes(is_eos) });
        try checkHidden(h_state);
        errdefer {
            std.crypto.secureZero(u8, bytes(codes_out));
            is_eos.* = false;
        }
        try self.begin(feedback_out);
        is_eos.* = self.sample(h_state, codes_out, feedback_out) catch |err| return self.fail(err, feedback_out);
    }

    /// Rebuild a known frame's embedding without sampling or changing history.
    pub fn feedback(self: *Session, codes: *const depth.Codes, out: []f32) Error!void {
        if (out.len != depth.embedding_length) return error.InvalidShape;
        try self.checkBuffers(&.{ bytes(codes), sliceBytes(out) });
        for (codes) |code| if (code < 0 or code > depth.eos_code) return error.InvalidCode;
        try self.begin(out);
        self.depth_session.feedback(codes, out) catch |err| return self.fail(err, out);
    }

    fn outputSize(self: *const Session, tail: bool) usize {
        return outputSamples(self.codec_session.num_frames, tail);
    }

    /// Decode one non-EOS frame into 1440 samples initially, then 1920.
    pub fn decodeFrame(self: *Session, codes: *const depth.Codes, pcm_out: []f32) Error!usize {
        if (self.codec_session.num_frames >= self.config.max_frames) return error.SequenceTooLong;
        if (pcm_out.len < self.outputSize(false)) return error.OutputTooSmall;
        try self.checkBuffers(&.{ bytes(codes), sliceBytes(pcm_out) });
        const ids = try codecCodes(codes);
        try self.begin(pcm_out);
        return self.codec_session.decodeFrame(ids, pcm_out) catch |err| return self.fail(err, pcm_out);
    }

    /// Finish the codec stream, returning its 480-sample tail at most once.
    pub fn flush(self: *Session, pcm_out: []f32) Error!usize {
        if (pcm_out.len < self.outputSize(true)) return error.OutputTooSmall;
        try self.checkBuffers(&.{sliceBytes(pcm_out)});
        try self.begin(pcm_out);
        return self.codec_session.flush(pcm_out) catch |err| return self.fail(err, pcm_out);
    }

    /// The first valid call binds the queue even on PlaybackFull. Keep it
    /// and its array stationary until reset/deinit; cancel and reset clear
    /// queued PCM. Drain and retry with the same queue on PlaybackFull: no
    /// RNG, history or codec state advances. EOS enqueues only the ISTFT tail.
    pub fn renderFrame(self: *Session, h_state: []const f32, pcm_out: []f32, playback: *Playback) Error!Frame {
        if (self.playback) |current| if (current != playback) return error.InvalidPlayback;
        const buffers = [_][]const u8{ sliceBytes(h_state), sliceBytes(pcm_out), bytes(playback), sliceBytes(playback.samples) };
        try self.checkBuffers(if (self.playback == null) &buffers else buffers[0..2]);
        try checkHidden(h_state);
        const need = self.outputSize(self.stopping());
        if (pcm_out.len < need) return error.OutputTooSmall;
        return self.render(h_state, pcm_out, playback, need) catch |err| {
            if (err == error.PlaybackFull) return err;
            if (err == error.Cancelled) playback.cancel();
            return self.fail(err, pcm_out);
        };
    }

    fn render(self: *Session, h_state: []const f32, pcm_out: []f32, playback: *Playback, need: usize) Error!Frame {
        try self.checkActive();
        if (playback.cancelled) return error.Cancelled;
        self.playback = playback;
        playback.token = self.config.exec.cancel;
        if (need > playback.samples.len -| playback.len) return error.PlaybackFull;
        var codes: depth.Codes = undefined;
        const out = &self.storage.feedback;
        const eos = try self.sample(h_state, &codes, out);
        const n = if (eos)
            try self.codec_session.flush(pcm_out)
        else
            try self.codec_session.decodeFrame(try codecCodes(&codes), pcm_out);
        try playback.enqueue(pcm_out[0..n]);
        return .{ .codes = codes, .feedback = out, .samples = n, .is_eos = eos };
    }
};
