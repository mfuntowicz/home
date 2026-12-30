//! Streaming NeuCodec synthesis. The decoder sees context on both sides of
//! each stride; only the generated timeline is exposed to the caller.
const std = @import("std");
const testing = std.testing;
const CancelToken = @import("../threadpool.zig").CancelToken;
const nano = @import("../nano.zig");
const Stream = nano.Stream;
const Decoder = @import("codec.zig").Decoder;

test "Nano PCM keeps the reference suffix but emits exactly one hop per generated code" {
    const token: CancelToken = .{};
    var timeline: [73 + 130]u16 = undefined;
    for (&timeline, 0..) |*code, i| code.* = @intCast(i + 1);
    var pcm: [81 * 480]f32 = undefined;

    for ([_]usize{ 0, 2, 73 }) |prefix| {
        for ([_]usize{ 0, 1, 24, 25, 29, 30, 31, 54, 55, 80, 109, 130 }) |total| {
            var reference = timeline[0..73].*;
            var window = Window.init(reference[0..prefix]);
            @memset(&reference, 65535);
            var read: usize = 0;
            var emitted: usize = 0;
            while (true) {
                while (window.needsCode()) {
                    if (read == total) {
                        window.push(null);
                    } else {
                        window.push(timeline[prefix + read]);
                        read += 1;
                    }
                }
                const codes = try window.input(&token) orelse break;
                const start = prefix + emitted;
                const pending: usize = @min(30, total - emitted);
                try testing.expectEqual(emitted + pending, read);
                try testing.expectEqualSlices(u16, timeline[start -| 51 .. start + pending], codes);

                // Label each decoded hop with its absolute position, including
                // history. A repeated or leaked hop changes the audible labels.
                for (codes, 0..) |code, i| @memset(pcm[i * 480 ..][0..480], @floatFromInt(code));
                const out = try window.publish(pcm[0 .. codes.len * 480], &token);
                const frames: usize = if (pending == 30) 25 else pending;
                try testing.expectEqual(frames * 480, out.len);
                for (0..frames) |i| {
                    const expected: f32 = @floatFromInt(timeline[start + i]);
                    try testing.expectApproxEqAbs(expected, out[i * 480], 1e-4);
                    try testing.expectApproxEqAbs(expected, out[(i + 1) * 480 - 1], 1e-4);
                }
                emitted += frames;
            }
            try testing.expectEqual(total * 480, emitted * 480);
            try testing.expect(!window.needsCode());
            try testing.expect(try window.input(&token) == null);
        }
    }
}

test "Nano PCM accepts only whole first hops from 20 through 500 ms" {
    for (1..26) |frames| _ = try Window.initFirst(&.{}, frames * 20);
    for ([_]usize{ 0, 1, 19, 21, 199, 499, 501, 520 }) |ms|
        try testing.expectError(error.InvalidChunkDuration, Window.initFirst(&.{}, ms));
}

test "Nano PCM shortens only the first stride and blends using both actual supports" {
    const token: CancelToken = .{};
    var timeline: [73 + 80]u16 = undefined;
    for (&timeline, 0..) |*code, i| code.* = @intCast(i + 1);
    var pcm: [81 * 480]f32 = undefined;

    for ([_]usize{ 1, 10, 25 }) |first| {
        for ([_]usize{ 1, first + 4, first + 5, first + 6, first + 29, first + 30, first + 31, first + 55 }) |total| {
            var window = try Window.initFirst(timeline[0..73], first * 20);
            var read: usize = 0;
            var emitted: usize = 0;
            var previous_support: usize = 0;
            var scale: f32 = 1.0 / 256.0;
            while (emitted < total) {
                const step = if (emitted == 0) first else 25;
                const final = total - emitted < step + 5;
                const end = @min(total, emitted + step + 5);
                while (read < end) : (read += 1) {
                    try testing.expect(window.needsCode());
                    window.push(timeline[73 + read]);
                }
                if (final) {
                    try testing.expect(window.needsCode());
                    window.push(null);
                }
                try testing.expect(!window.needsCode());
                const codes = (try window.input(&token)).?;
                try testing.expectEqualSlices(u16, timeline[73 + emitted - 51 .. 73 + read], codes);

                // Alternate sign so a saved hop differs from its new decode.
                for (codes, 0..) |code, j| @memset(pcm[j * 480 ..][0..480], scale * @as(f32, @floatFromInt(code)));
                const out = try window.publish(pcm[0 .. codes.len * 480], &token);
                const frames = if (final) total - emitted else step;
                try testing.expectEqual(frames * 480, out.len);
                const support = if (final) out.len else out.len + 960;
                for (out, 0..) |sample, i| {
                    var expected = scale * @as(f32, @floatFromInt(timeline[73 + emitted + i / 480]));
                    if (previous_support != 0 and i < 960) {
                        const down = @as(f32, @floatFromInt(960 - i)) / @as(f32, @floatFromInt(previous_support + 1));
                        const up = @as(f32, @floatFromInt(i + 1)) / @as(f32, @floatFromInt(support + 1));
                        expected *= (up - down) / (up + down);
                    }
                    try testing.expectApproxEqAbs(expected, sample, 1e-6);
                }
                scale = -scale;
                previous_support = support;
                emitted += frames;
            }
            try testing.expectEqual(total, emitted);
            try testing.expect(!window.needsCode());
            try testing.expect(try window.input(&token) == null);
        }
    }
}

test "Nano PCM normalizes the triangular overlap for full strides and unequal final windows" {
    const token: CancelToken = .{};
    var pcm: [81 * 480]f32 = undefined;
    for ([_]usize{ 5, 29 }) |remaining| {
        var window = Window.init(&.{});
        for (0..30) |_| window.push(1);
        @memset(pcm[0 .. 30 * 480], 0);
        @memset(pcm[12000..12960], 1);
        const first = try window.publish(pcm[0 .. 30 * 480], &token);
        try testing.expectEqual(12000, first.len);
        try testing.expectEqual(0, first[11999]);

        for (0..25) |_| window.push(2);
        @memset(pcm[0 .. 55 * 480], 0);
        const second = try window.publish(pcm[0 .. 55 * 480], &token);
        for (0..960) |i| {
            const falling: f32 = @floatFromInt(960 - i);
            try testing.expectApproxEqAbs(falling / 961, second[i], 1e-6);
        }
        try testing.expectEqual(0, second[960]);

        for (5..remaining) |_| window.push(3);
        window.push(null);
        const last = pcm[0 .. (50 + remaining) * 480];
        @memset(last, 1);
        const tail = try window.publish(last, &token);
        try testing.expectEqual(remaining * 480, tail.len);
        for (0..960) |i| {
            const prev = @as(f32, @floatFromInt(960 - i)) / 12961;
            const next = @as(f32, @floatFromInt(i + 1)) / @as(f32, @floatFromInt(tail.len + 1));
            try testing.expectApproxEqAbs(next / (prev + next), tail[i], 1e-6);
        }
        try testing.expectEqual(1, tail[960]);
        try testing.expectEqual(1, tail[tail.len - 1]);
    }
}

test "Nano PCM preserves sample order through a cancelled stride and a short EOF crossfade" {
    // Give each decode a different waveform at the same absolute sample.
    const Signal = struct {
        fn sample(position: usize, pull: usize) f32 {
            const phase = (position * (7919 + 31 * pull)) % 65536;
            return @as(f32, @floatFromInt(phase)) / 32768 - 1;
        }
    };
    var timeline: [51 + 62]u16 = undefined;
    for (&timeline, 0..) |*code, i| code.* = @intCast(i);
    var window = Window.init(timeline[0..51]);
    var guarded: [1 + 81 * 480 + 1]f32 = undefined;
    var read: usize = 51;
    var emitted: usize = 0;
    const active: CancelToken = .{};

    // Retry the cancelled decode with fresh PCM and a live token. Both its
    // input history and the previous decode's saved overlap must survive.
    for ([_]usize{ 25, 0, 25, 12 }) |frames| {
        while (window.needsCode()) {
            if (read == timeline.len) {
                window.push(null);
            } else {
                window.push(timeline[read]);
                read += 1;
            }
        }
        const codes = (try window.input(&active)).?;
        try testing.expectEqualSlices(u16, timeline[emitted / 480 .. read], codes);
        const pull = emitted / 12000;
        const pcm = guarded[1..][0 .. codes.len * 480];
        @memset(guarded[0 .. 1 + 51 * 480], -2);
        guarded[1 + pcm.len] = -2;
        for (codes[51..], 0..) |code, j| {
            for (pcm[(51 + j) * 480 ..][0..480], 0..) |*s, k|
                s.* = Signal.sample(@as(usize, code) * 480 + k, pull);
        }
        var token: CancelToken = .{};
        if (frames == 0) token.cancel();
        const result = window.publish(pcm, &token);
        for (guarded[0 .. 1 + 51 * 480]) |s| try testing.expectEqual(-2, s);
        try testing.expectEqual(-2, guarded[1 + pcm.len]);
        if (frames == 0) {
            try testing.expectError(error.Cancelled, result);
            continue;
        }
        const out = try result;
        try testing.expectEqual(frames * 480, out.len);
        // A nonterminal triangle includes the 960 samples saved for the next pull.
        const support = if (emitted / 480 + frames == timeline.len - 51) frames * 480 else 12960;
        for (out, 0..) |s, i| {
            const position = 51 * 480 + emitted + i;
            var expected: f64 = Signal.sample(position, pull);
            if (pull != 0 and i < 960) {
                const down = @as(f64, @floatFromInt(960 - i)) / 12961;
                const up = @as(f64, @floatFromInt(i + 1)) / @as(f64, @floatFromInt(support + 1));
                expected += (Signal.sample(position, pull - 1) - expected) * down / (down + up);
            }
            try testing.expectApproxEqAbs(expected, @as(f64, s), 1e-6);
        }
        emitted += out.len;
    }
    try testing.expect(try window.input(&active) == null);
}

test "Nano PCM cancellation between decoding and publication also stops subsequent pulls" {
    var token: CancelToken = .{};
    var window = Window.init(&.{7});
    window.push(8);
    window.push(null);
    try testing.expectEqualSlices(u16, &.{ 7, 8 }, (try window.input(&token)).?);
    var pcm: [960]f32 = @splat(1);
    token.cancel();
    try testing.expectError(error.Cancelled, window.publish(&pcm, &token));
    try testing.expectError(error.Cancelled, window.input(&token));
    try testing.expectError(error.Cancelled, window.input(&token));
}

const hop = 480;
const hop_ms = 20;
const stride = 25;
const default_chunk_ms = stride * hop_ms;
const lookahead = 5;
const overlap = 1;
const history_limit = 50 + overlap;
const window_limit = history_limit + stride + lookahead;
const blend_samples = 2 * overlap * hop;

const Window = struct {
    codes: [window_limit]u16 = undefined,
    history: usize,
    step: usize,
    pending: usize = 0,
    ended: bool = false,
    tail: [blend_samples]f32 = undefined,
    tail_support: usize = 0,

    fn init(reference: []const u16) Window {
        return initFirst(reference, default_chunk_ms) catch unreachable;
    }

    fn initFirst(reference: []const u16, ms: usize) !Window {
        if (!PcmStream.validFirstChunk(ms)) return error.InvalidChunkDuration;
        const suffix = reference[reference.len -| history_limit..];
        var window: Window = .{ .history = suffix.len, .step = ms / hop_ms };
        @memcpy(window.codes[0..suffix.len], suffix);
        return window;
    }

    fn needsCode(self: *const Window) bool {
        return !self.ended and self.pending < self.step + lookahead;
    }

    fn push(self: *Window, code: ?u16) void {
        if (code) |id| {
            self.codes[self.history + self.pending] = id;
            self.pending += 1;
        } else {
            self.ended = true;
        }
    }

    fn input(self: *const Window, token: *const CancelToken) !?[]const u16 {
        try token.check();
        if (self.pending == 0) return null;
        return self.codes[0 .. self.history + self.pending];
    }

    fn publish(self: *Window, pcm: []f32, token: *const CancelToken) ![]const f32 {
        // Even the final decode starts at the first unplayed code. The
        // previous right overlap is already aligned with this position.
        const fresh = pcm[self.history * hop ..];
        const stride_samples = self.step * hop;
        const frame = if (self.ended) fresh else fresh[0 .. stride_samples + blend_samples];
        if (self.tail_support != 0) {
            // Triangular weights at interior points k/(length+1). Only the
            // descending and ascending edges overlap, even on a five-hop tail.
            const ratio = @as(f32, @floatFromInt(frame.len + 1)) / @as(f32, @floatFromInt(self.tail_support + 1));
            for (&self.tail, frame[0..blend_samples], 0..) |previous, *sample, i| {
                const down = @as(f32, @floatFromInt(blend_samples - i)) * ratio;
                const up: f32 = @floatFromInt(i + 1);
                sample.* = (down * previous + up * sample.*) / (down + up);
            }
        }
        try token.check();
        if (self.ended) {
            self.pending = 0;
            return frame;
        }

        @memcpy(&self.tail, frame[stride_samples..]);
        self.tail_support = frame.len;
        self.history += self.step;
        self.pending -= self.step;
        self.step = stride;
        if (self.history > history_limit) {
            const drop = self.history - history_limit;
            self.history = history_limit;
            const keep = self.history + self.pending;
            std.mem.copyForwards(u16, self.codes[0..keep], self.codes[drop..][0..keep]);
        }
        return frame[0..stride_samples];
    }
};

pub const PcmStream = struct {
    allocator: std.mem.Allocator,
    tokens: *Stream,
    decoder: *Decoder,
    window: Window,
    pcm: [window_limit * hop]f32,

    /// Full context with a one-hop first pull, as many steady strides as
    /// leave the required lookahead, and one final pull to drain it.
    pub const max_chunks: usize = 2 + (nano.context - 1 - lookahead) / stride;

    pub const Options = struct {
        /// First stride in 20 ms hops, from 20 through 500 ms. Shortening it
        /// changes decoder windows and can change the waveform, not its length.
        first_chunk_ms: usize = default_chunk_ms,
    };

    pub fn validFirstChunk(ms: usize) bool {
        return ms >= hop_ms and ms <= default_chunk_ms and ms % hop_ms == 0;
    }

    /// Use 500 ms strides. As in initWithOptions, the caller retains ownership
    /// of the token stream and decoder, but lends them exclusively until deinit.
    pub fn init(a: std.mem.Allocator, tokens: *Stream, decoder: *Decoder, reference: []const u16) !*PcmStream {
        return initWithOptions(a, tokens, decoder, reference, .{});
    }

    /// Borrow tokens and decoder exclusively until deinit. The reference
    /// suffix is copied here. Only cancel can run concurrently with next.
    pub fn initWithOptions(a: std.mem.Allocator, tokens: *Stream, decoder: *Decoder, reference: []const u16, options: Options) !*PcmStream {
        const window = try Window.initFirst(reference, options.first_chunk_ms);
        try tokens.cancellation().check();
        const self = try a.create(PcmStream);
        self.allocator = a;
        self.tokens = tokens;
        self.decoder = decoder;
        self.window = window;
        return self;
    }

    /// After all pulls and cancellation calls finish, release the borrows
    /// before restarting the token stream or reusing the decoder.
    pub fn deinit(self: *PcmStream) void {
        self.allocator.destroy(self);
    }

    pub fn cancel(self: *PcmStream) void {
        self.tokens.cancel();
    }

    /// Mono 24 kHz samples borrowed until the next pull or deinit. Nonfinal
    /// pulls yield the configured first stride, then 12,000 samples each.
    /// At EOF the last pull drains 1–29 hops of 480 samples, then returns null.
    /// Errors terminate the stream; cancellation remains observable.
    pub fn next(self: *PcmStream) !?[]const f32 {
        errdefer {
            self.window.ended = true;
            self.window.pending = 0;
        }
        const token = self.tokens.cancellation();
        while (self.window.needsCode()) self.window.push(try self.tokens.next());
        const codes = try self.window.input(token) orelse return null;
        const pcm = self.pcm[0 .. codes.len * hop];
        try self.decoder.decode(codes, pcm, token);
        return try self.window.publish(pcm, token);
    }
};
