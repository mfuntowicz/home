//! Streaming NeuCodec synthesis. The decoder sees context on both sides of
//! each stride; only the generated timeline is exposed to the caller.
const std = @import("std");
const testing = std.testing;
const CancelToken = @import("../threadpool.zig").CancelToken;
const Stream = @import("../nano.zig").Stream;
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
const stride = 25;
const lookahead = 5;
const overlap = 1;
const history_limit = 50 + overlap;
const window_limit = history_limit + stride + lookahead;
const stride_samples = stride * hop;
const blend_samples = 2 * overlap * hop;
const frame_samples = stride_samples + blend_samples;

const Window = struct {
    codes: [window_limit]u16 = undefined,
    history: usize,
    pending: usize = 0,
    ended: bool = false,
    tail: [blend_samples]f32 = undefined,
    has_tail: bool = false,

    fn init(reference: []const u16) Window {
        const suffix = reference[reference.len -| history_limit..];
        var window: Window = .{ .history = suffix.len };
        @memcpy(window.codes[0..suffix.len], suffix);
        return window;
    }

    fn needsCode(self: *const Window) bool {
        return !self.ended and self.pending < stride + lookahead;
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
        const frame: []f32 = if (self.ended) fresh else fresh[0..frame_samples];
        if (self.has_tail) {
            // Triangular weights at interior points k/(length+1). Only the
            // descending and ascending edges overlap, even on a five-hop tail.
            const ratio = @as(f32, @floatFromInt(frame.len + 1)) / (frame_samples + 1);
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
        self.has_tail = true;
        self.history += stride;
        self.pending -= stride;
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

    /// Borrow both streams exclusively through deinit. The reference codes
    /// need only be valid during init. Only cancel can run concurrently.
    pub fn init(a: std.mem.Allocator, tokens: *Stream, decoder: *Decoder, reference: []const u16) !*PcmStream {
        try tokens.cancellation().check();
        const self = try a.create(PcmStream);
        self.allocator = a;
        self.tokens = tokens;
        self.decoder = decoder;
        self.window = .init(reference);
        return self;
    }

    pub fn deinit(self: *PcmStream) void {
        self.allocator.destroy(self);
    }

    pub fn cancel(self: *PcmStream) void {
        self.tokens.cancel();
    }

    /// Mono 24 kHz samples borrowed until the next pull or deinit. Null is
    /// EOF. Errors terminate the stream; cancellation remains observable.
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
