//! One Mini utterance. Reference audio conditions only the full branch;
//! generated frames and events then advance both branches in lockstep.
const std = @import("std");
const testing = std.testing;
const gguf = @import("../gguf.zig");
const branch = @import("branch.zig");
const cpu = @import("cpu.zig");
const Head = @import("flow.zig").Head;
const Draws = @import("draws.zig");
const text = @import("text.zig");
const voice = @import("voice.zig");

test "Mini timed units enforce first duration, exact end slots, internal gaps and aligned trailing silence" {
    var grammar = Grammar.init(2, 32, 8, 3);
    try testing.expectEqual(start0 + 3, grammar.choice().forced);
    grammar.advance(start0 + 3);
    for (grammar.choice().draw, 0..) |ok, i| try testing.expectEqual(i >= dur0 + 8, ok);
    grammar.advance(dur0 + 9);
    for (0..3) |_| {
        try testing.expect(grammar.choice() == .frame_only);
        grammar.advance(frame);
    }
    try testing.expectEqual(end0, grammar.choice().forced);
    grammar.advance(end0);
    for (grammar.choice().draw, 0..) |ok, i| try testing.expectEqual(i == start0 or i > dur0, ok);
    grammar.advance(dur0 + 7);
    try testing.expect(grammar.choice() == .frame_only);
    grammar.advance(frame);
    try testing.expectEqual(start0 + 3, grammar.choice().forced);
    grammar.advance(start0 + 3);
    for (grammar.choice().draw, 0..) |ok, i| try testing.expectEqual(i > dur0, ok);
    grammar.advance(dur0 + 2);
    try testing.expect(grammar.choice() == .frame_only);
    grammar.advance(frame);
    try testing.expectEqual(end0 + 1, grammar.choice().forced);
    grammar.advance(end0 + 1);
    for (grammar.choice().draw, 0..) |ok, i| try testing.expectEqual(i > dur0 and (i - dur0) % 4 == 3, ok);
    grammar.advance(dur0 + 7);
    for (0..2) |_| {
        try testing.expect(grammar.choice() == .frame_only);
        grammar.advance(frame);
    }
    try testing.expectEqual(eos, grammar.choice().forced);
}

test "Mini untimed starts allow leading frames; EOS is optional only on a final boundary" {
    var grammar = Grammar.init(1, 16, 0, null);
    grammar.advance(frame);
    for (grammar.choice().draw, 0..) |ok, i| try testing.expectEqual(i == frame or (i >= start0 and i < end0), ok);
    grammar.advance(start0 + 2);
    try testing.expect(!grammar.choice().draw[dur0]);
    grammar.advance(dur0 + 2);
    grammar.advance(frame);
    grammar.advance(end0);
    for (grammar.choice().draw, 0..) |ok, i| try testing.expectEqual(i == eos or (i > dur0 and (i - dur0) % 4 == 0), ok);
    grammar.advance(eos);
    try testing.expect(grammar.closed);
}

test "Mini caps both emitted frames and consecutive sub-frame events" {
    var short = Grammar.init(1, 1, 8, null);
    short.advance(frame);
    try testing.expect(short.closed);
    try testing.expectEqual(1, short.frames);

    var dense = Grammar.init(3, 2, 1, 0);
    for ([_]usize{ start0, dur0 + 1, end0 + 1, start0 + 1, dur0 + 1, end0 + 2, start0 + 2, dur0 + 1 }) |c| dense.advance(c);
    try testing.expect(!dense.closed);
    dense.advance(end0 + 3);
    try testing.expect(dense.closed);
    try testing.expectEqual(0, dense.frames);
}

test "Mini reference gap truncates the recorded tail and reserves one real frame before speech" {
    const short = Gap.plan(10, 5, 3, 6, 12);
    try testing.expectEqual(7, short.kept);
    try testing.expectEqual(1, short.until);
    try testing.expectEqual(0, short.pauses);
    const long = Gap.plan(7, 5, 3, 19, 12);
    try testing.expectEqual(7, long.kept);
    try testing.expectEqual(14, long.until);
    try testing.expectEqual(2, long.pauses);
    try testing.expectEqual(0, Gap.plan(7, 5, 3, 19, 3).pauses);
}

test "Mini reference prefill stops at the last END but checks the discarded stream too" {
    const frames: [4][512]f32 = @splat(@splat(0));
    var codes = [_]i32{ start0, dur0 + 1, -1, end0, start0, dur0 + 7, -1, -1, end0 + 2, dur0 + 8, -1 };
    const v: voice.Voice = .{ .frames = &frames, .stream = &codes };
    const ref = try Reference.inspect(v, true);
    try testing.expectEqual(9, ref.count);
    try testing.expectEqual(3, ref.frames);
    try testing.expectEqual(2, ref.end_slot.?);
    try testing.expectEqual(11, ref.capacity(frames.len));
    const unchanged = try Reference.inspect(v, false);
    try testing.expectEqual(codes.len, unchanged.count);
    try testing.expectEqual(frames.len, unchanged.frames);
    codes[9] = classes;
    try testing.expectError(error.InvalidVoice, Reference.inspect(v, true));
}

test "Mini generation rejects impossible event tables, empty duration masks and non-finite noise scales" {
    var g: gguf.Model = undefined;
    g.fields = .empty;
    const a = testing.allocator;
    defer g.fields.deinit(a);
    try g.fields.put(a, "minitts.ids.ev0", .{ .uint32 = 4012 });
    try g.fields.put(a, "minitts.ids.n_ipa", .{ .uint32 = 60 });
    try g.fields.put(a, "minitts.table_size", .{ .uint32 = 4183 });
    try g.fields.put(a, "minitts.settings.temp", .{ .float64 = 0.25 });
    try g.fields.put(a, "minitts.settings.voice", .{ .float64 = 0.3 });
    try g.fields.put(a, "minitts.settings.text", .{ .float64 = 1 });
    try g.fields.put(a, "minitts.settings.max_frames_cap", .{ .uint32 = 375 });
    try testing.expectEqual(0.5, (try Settings.load(&g)).noise_scale);
    try g.fields.put(a, "minitts.settings.dur_floor", .{ .uint32 = 101 });
    try testing.expectError(error.InvalidMetadata, Settings.load(&g));
    try g.fields.put(a, "minitts.settings.dur_floor", .{ .uint32 = 8 });
    try g.fields.put(a, "minitts.settings.temp", .{ .float64 = std.math.nan(f64) });
    try testing.expectError(error.InvalidMetadata, Settings.load(&g));
    try g.fields.put(a, "minitts.settings.temp", .{ .float64 = 0.3 });
    try g.fields.put(a, "minitts.ids.ev0", .{ .uint32 = std.math.maxInt(u32) });
    try testing.expectError(error.InvalidMetadata, Settings.load(&g));
}

test "Mini cancellation during latent feedback is terminal before either branch advances" {
    var cancel: @import("../threadpool.zig").CancelToken = .{};
    const exec: cpu.Execution = .{ .token = &cancel };
    var s: State = undefined;
    // The pending feedback would overflow its input projection if run.
    const weights: [96 * 512]f32 = @splat(std.math.floatMax(f32));
    s.model.emb = .{ .input = 512, .output = 1, .weights = .{ .dense = weights[0..512] } };
    s.model.inp = .{ .input = 96, .output = 512, .weights = .{ .dense = &weights } };
    s.x = @splat(1);
    s.conditioned = try branch.Branch.init(testing.allocator, &s.model, 1, exec);
    defer s.conditioned.deinit();
    s.dropped = try branch.Branch.init(testing.allocator, &s.model, 1, exec);
    defer s.dropped.?.deinit();
    var gen: Generator = .{
        .allocator = testing.allocator,
        .state = &s,
        .grammar = Grammar.init(1, 2, 1, null),
        .pauses = 0,
        .kept = 1,
    };
    gen.grammar.advance(frame);
    cancel.cancel();
    try testing.expectError(error.Cancelled, gen.next());
    try testing.expectEqual(0, s.conditioned.position);
    try testing.expectEqual(0, s.dropped.?.position);
    try testing.expect(try gen.next() == null);
}

const frame = 0;
const eos = 1;
const slots = 4;
const start0 = 2;
const end0 = start0 + slots;
const dur0 = end0 + slots;
const max_duration = 100;
const classes = dur0 + max_duration + 1;

const Settings = struct {
    event_base: u32,
    ref_gap: bool,
    dur_floor: usize,
    frame_cap: usize,
    voice_scale: f32,
    noise_scale: f32,
    event_temp: f32,

    fn load(g: *const gguf.Model) !Settings {
        const base = try field(g, "ids.ev0", .uint32, null);
        const ipa = try field(g, "ids.n_ipa", .uint32, null);
        const table = try field(g, "table_size", .uint32, null);
        const floor = try field(g, "settings.dur_floor", .uint32, 0);
        const cap = try field(g, "settings.max_frames_cap", .uint32, null);
        const temp = try field(g, "settings.temp", .float64, null);
        const event_temp = try field(g, "settings.event_temp", .float64, 1);
        const voice_scale = try field(g, "settings.voice", .float64, null);
        // This two-branch Mini graph has no text-dropped branch.
        if (try field(g, "settings.text", .float64, null) != 1 or
            @as(u64, base) + classes + ipa != table or floor > max_duration or cap == 0 or cap > 375 or
            !std.math.isFinite(temp) or temp < 0 or @sqrt(temp) > std.math.floatMax(f32) or
            !std.math.isFinite(event_temp) or event_temp < 0 or event_temp > std.math.floatMax(f32) or
            !std.math.isFinite(voice_scale) or @abs(voice_scale) > std.math.floatMax(f32))
            return error.InvalidMetadata;
        return .{
            .event_base = base,
            .ref_gap = try field(g, "settings.ref_gap", .boolean, false),
            .dur_floor = floor,
            .frame_cap = cap,
            .voice_scale = @floatCast(voice_scale),
            .noise_scale = @floatCast(@sqrt(temp)),
            .event_temp = @floatCast(@max(event_temp, 1e-4)),
        };
    }

    fn field(
        g: *const gguf.Model,
        comptime key: []const u8,
        comptime kind: gguf.MetadataType,
        fallback: ?@FieldType(gguf.Value, @tagName(kind)),
    ) !@FieldType(gguf.Value, @tagName(kind)) {
        const v = g.metadata("minitts." ++ key) orelse return fallback orelse error.InvalidMetadata;
        if (v != kind) return error.InvalidMetadata;
        return @field(v, @tagName(kind));
    }

    fn tokenId(self: Settings, event: usize) u32 {
        return self.event_base + @as(u32, @intCast(event));
    }
};

/// All times are integral 20 ms ticks relative to the next 80 ms frame.
/// A pending START/END is forced in its own frame, but preceding frame-only
/// steps are sampled steps and therefore consume an entire event race.
const Grammar = struct {
    const Phase = enum { free, duration, playing, gap, pause };
    const Choice = union(enum) { forced: usize, frame_only, draw: [classes]bool };

    phase: Phase,
    remaining: usize,
    tick: usize,
    min_duration: usize,
    max_frames: usize,
    frames: usize = 0,
    steps: usize = 0,
    closed: bool = false,

    fn init(n: usize, max_frames: usize, floor: usize, until: ?usize) Grammar {
        return .{
            .phase = if (until == null) .free else .pause,
            .remaining = n,
            .tick = until orelse 0,
            .min_duration = @max(1, floor),
            .max_frames = max_frames,
        };
    }

    fn choice(self: *const Grammar) Choice {
        var allowed: [classes]bool = @splat(false);
        switch (self.phase) {
            .free => {
                allowed[frame] = true;
                @memset(allowed[start0..end0], true);
            },
            .duration => @memset(allowed[dur0 + self.min_duration ..], true),
            .playing, .pause => {
                if (self.tick >= slots) return .frame_only;
                if (self.phase == .playing) return .{ .forced = end0 + self.tick };
                return .{ .forced = if (self.remaining == 0) eos else start0 + self.tick };
            },
            .gap => {
                if (self.remaining != 0) {
                    allowed[start0 + self.tick] = true;
                    @memset(allowed[dur0 + 1 ..], true);
                } else {
                    allowed[eos] = self.tick == 0;
                    var i = dur0 + slots - self.tick;
                    while (i < classes) : (i += slots) allowed[i] = true;
                }
            },
        }
        return .{ .draw = allowed };
    }

    fn advance(self: *Grammar, event: usize) void {
        switch (event) {
            eos => {
                self.closed = true;
                return;
            },
            frame => {
                self.frames += 1;
                if (self.phase != .free) self.tick -= slots;
            },
            start0...end0 - 1 => {
                self.tick = event - start0;
                self.phase = .duration;
            },
            end0...dur0 - 1 => {
                self.remaining -= 1;
                self.min_duration = 1;
                self.phase = .gap;
            },
            else => {
                self.tick += event - dur0;
                self.phase = if (self.phase == .gap) .pause else .playing;
            },
        }
        self.steps += 1;
        self.closed = self.frames >= self.max_frames or self.steps > 4 * self.max_frames;
    }
};

const Gap = struct {
    kept: usize,
    until: usize,
    pauses: usize,

    fn plan(total: usize, before: usize, end_slot: usize, duration: usize, max_frames: usize) Gap {
        const ticks = end_slot + duration;
        const retain = @min(total - before, ticks / slots);
        const until = ticks - retain * slots;
        const lead = until / slots;
        return .{
            .kept = before + retain,
            .until = until,
            .pauses = if (lead >= 2 and lead < max_frames) lead - 1 else 0,
        };
    }
};

const Reference = struct {
    count: usize,
    frames: usize,
    timed: bool,
    end_slot: ?usize = null,

    fn inspect(v: voice.Voice, regenerate_gap: bool) !Reference {
        var ref: Reference = .{
            .count = v.stream.len,
            .frames = v.frames.len,
            .timed = v.frames.len != v.stream.len,
        };
        var n: usize = 0;
        for (v.stream, 0..) |code, i| {
            if (code == -1) {
                n += 1;
            } else if (code < start0 or code >= classes) {
                return error.InvalidVoice;
            } else if (regenerate_gap and code >= end0 and code < dur0) {
                ref.count = i + 1;
                ref.frames = n;
                ref.end_slot = @intCast(code - end0);
            }
        }
        if (n == 0 or n != v.frames.len) return error.InvalidVoice;
        return ref;
    }

    fn capacity(self: Reference, total: usize) usize {
        const offset = self.end_slot orelse return self.count;
        return self.count + 1 + @min(total - self.frames, (offset + max_duration) / slots);
    }
};

// One stable allocation owns the model referenced by both branch caches.
const State = struct {
    settings: Settings,
    model: branch.Model,
    head: Head,
    draws: Draws,
    conditioned: branch.Branch,
    dropped: ?branch.Branch,
    zc: [128]f32,
    zv: [128]f32,
    x: [96]f32,

    fn guide(self: *const State, out: *[128]f32) *const [128]f32 {
        if (self.dropped == null) return &self.zc;
        for (out, self.zc, self.zv) |*z, c, v| z.* = c + self.settings.voice_scale * (c - v);
        return out;
    }

    fn referenceFrame(self: *State, batch: *branch.Prefill, y: *const [512]f32) !void {
        try self.head.toX(y, &self.x);
        try batch.push(.{ .frame = &self.x });
    }

    fn prefill(self: *State, p: text.Prompt, v: voice.Voice, ref: Reference) !Gap {
        var batch = try branch.Prefill.init(&self.conditioned);
        defer batch.deinit();
        for (p.prefix) |id| try batch.push(.{ .token = id });
        for (p.text) |id| try batch.push(.{ .token = id });
        try batch.push(.bos);
        try batch.flush(if (self.dropped != null) &self.zv else null);
        if (self.dropped) |*d| d.copyPrefix(&self.conditioned);

        var fi: usize = 0;
        for (v.stream[0..ref.count]) |event| {
            if (event == -1) {
                try self.referenceFrame(&batch, &v.frames[fi]);
                fi += 1;
            } else {
                try batch.push(.{ .token = self.settings.tokenId(@intCast(event)) });
            }
        }
        try batch.flush(&self.zc);
        const offset = ref.end_slot orelse return .{ .kept = fi, .until = 0, .pauses = 0 };
        // Only this race includes the zero-duration token, and only its
        // 101 duration classes consume randomness (not the whole alphabet).
        var z: [128]f32 = undefined;
        var logits: [classes]f32 = undefined;
        try self.head.logits(self.guide(&z), &logits);
        const all: [max_duration + 1]bool = @splat(true);
        const duration = try self.draws.choose(logits[dur0..], &all, self.settings.event_temp);
        const gap = Gap.plan(v.frames.len, fi, offset, duration, p.max_frames);
        try batch.push(.{ .token = self.settings.tokenId(dur0 + duration) });
        for (v.frames[fi..gap.kept]) |*y| try self.referenceFrame(&batch, y);
        try batch.flush(&self.zc);
        return gap;
    }
};

pub const Generator = struct {
    allocator: std.mem.Allocator,
    state: *State,
    grammar: Grammar,
    pauses: usize,
    /// Number of original reference frames retained, excluding new silence.
    kept: usize,
    /// Generated 20 ms ticks to trim after decoding, including pause frames.
    first_start: ?usize = null,

    /// The GGUF and execution resources must outlive the generator; prompt
    /// and voice are borrowed only during prefill. No per-step allocation.
    pub fn init(a: std.mem.Allocator, g: *const gguf.Model, p: text.Prompt, v: voice.Voice, seed: u64, exec: cpu.Execution) !Generator {
        const settings = try Settings.load(g);
        if (p.n_units == 0 or p.max_frames == 0 or p.max_frames > settings.frame_cap) return error.InvalidPrompt;
        const ref = try Reference.inspect(v, settings.ref_gap);
        // A unit costs at most START, DUR, END and a gap in addition to audio.
        const generation = @min(4 * p.max_frames, p.max_frames +| 4 *| p.n_units);
        const common = p.text.len +| p.prefix.len +| 1 +| generation;
        const s = try a.create(State);
        errdefer a.destroy(s);
        s.settings = settings;
        s.model = try branch.Model.init(g);
        s.head = try Head.init(g);
        s.draws = Draws.init(seed);
        s.conditioned = try branch.Branch.init(a, &s.model, common +| ref.capacity(v.frames.len), exec);
        errdefer s.conditioned.deinit();
        s.dropped = if (settings.voice_scale != 0) try branch.Branch.init(a, &s.model, common, exec) else null;
        errdefer if (s.dropped) |*d| d.deinit();
        const gap = try s.prefill(p, v, ref);
        return .{
            .allocator = a,
            .state = s,
            .grammar = Grammar.init(p.n_units, p.max_frames, settings.dur_floor, if (ref.timed) gap.until else null),
            .pauses = gap.pauses,
            .kept = gap.kept,
        };
    }

    pub fn deinit(self: *Generator) void {
        if (self.state.dropped) |*d| d.deinit();
        self.state.conditioned.deinit();
        self.allocator.destroy(self.state);
        self.* = undefined;
    }

    /// Pull one postprocessed latent. Delay feeding it back until the next
    /// pull so a caller stopping at a frame boundary pays no extra passes.
    pub fn next(self: *Generator) !?[512]f32 {
        if (self.grammar.closed) return null;
        errdefer self.grammar.closed = true;
        const s = self.state;
        var feedback = self.grammar.frames != 0;
        while (true) {
            const choice = self.grammar.choice();
            if (feedback and !(choice == .forced and choice.forced == eos)) {
                try s.conditioned.frame(&s.x, &s.zc);
                // A failed second append must not leave the pair one step apart.
                errdefer s.conditioned.position -= 1;
                if (s.dropped) |*d| try d.frame(&s.x, &s.zv);
                feedback = false;
            }
            var guided: [128]f32 = undefined;
            const z = if (choice == .forced or self.pauses != 0) null else s.guide(&guided);
            const event = switch (choice) {
                .forced => |c| c,
                .frame_only => blk: {
                    s.draws.skipEvents(classes);
                    break :blk frame;
                },
                .draw => |*allowed| blk: {
                    var logits: [classes]f32 = undefined;
                    try s.head.logits(z.?, &logits);
                    break :blk try s.draws.choose(&logits, allowed, s.settings.event_temp);
                },
            };
            // The two streams are independent. Delay the Gaussian transform
            // until the race determines whether this step needs flow at all.
            const synthesize = event == frame and self.pauses == 0;
            var noise: [96]f32 = undefined;
            s.draws.normal(if (synthesize) &noise else null, s.settings.noise_scale);
            if (self.first_start == null and event >= start0 and event < end0)
                self.first_start = self.grammar.frames * slots + (event - start0);
            self.grammar.advance(event);
            if (event == frame) {
                if (synthesize) {
                    try s.head.sample(z.?, &noise, &s.x);
                } else {
                    self.pauses -= 1;
                    s.x = pause_latent;
                }
                var y: [512]f32 = undefined;
                try s.head.toY(&s.x, &y);
                return y;
            }
            if (self.grammar.closed) return null;
            const id = s.settings.tokenId(event);
            try s.conditioned.token(id, &s.zc);
            errdefer s.conditioned.position -= 1;
            if (s.dropped) |*d| try d.token(id, &s.zv);
        }
    }
};

// Mini's calibrated pause in the 96-dimensional frame basis, before output
// postprocessing. It conditions both branches during long reference gaps.
const pause_latent = [96]f32{
    0.6112762,   0.24949366,   0.1665063,    0.4025403,   0.5646205,    -0.4149166,
    0.10755532,  -0.038453653, 0.3853294,    0.1757354,   -0.550444,    0.10692329,
    0.10014097,  -0.23271012,  0.26907453,   0.61406296,  -0.047926623, 0.5332284,
    -1.126599,   -0.2731144,   0.3273891,    0.3373711,   -0.9643106,   0.1506864,
    -0.35352263, -0.20590968,  0.1990969,    -0.52834076, -0.06728998,  -0.39207283,
    0.41507992,  0.03517689,   0.04766832,   0.43705487,  0.25113392,   -0.8302005,
    0.20948689,  -0.48914346,  -0.18777925,  1.1601789,   -0.03142424,  -0.18367578,
    0.29389355,  0.030138498,  -0.1018864,   0.31021658,  -0.19949816,  -0.11135071,
    0.49549243,  -0.27706102,  -0.16384463,  0.38984975,  -0.22244768,  -0.5266474,
    0.11486789,  -0.15722695,  -0.39986977,  -0.36638632, -0.52667964,  -0.26790655,
    0.19017392,  0.4445065,    -0.11385598,  0.12889928,  -0.27398425,  0.35831022,
    -0.3820128,  -0.547522,    -1.0243864,   0.65310645,  0.12512888,   0.74695355,
    -0.06483613, 0.02257923,   0.020700276,  -0.6066596,  -0.25877777,  -0.30546424,
    0.29634687,  -0.0680371,   0.17914379,   -0.10488617, 0.29672763,   -0.3475399,
    0.18124537,  0.005471935,  -0.41592774,  0.028068697, 0.11583642,   0.38030186,
    0.21914835,  -0.11258179,  -0.015433341, -0.40923777, 0.5304573,    0.0395652,
};
