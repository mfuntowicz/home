//! B2.INT: zig test -lc -dynamic -O Debug --test-filter B2.INT --dep w8 --dep ops -Mroot=tools/ai/b2_int_probe.zig -Mw8=src/engine/hmx_prefill.zig -Mops=src/engine/ops.zig
//! HOME_LFM3_BACKBONE selects the B2.HVX BOS capture, mandatory on hardware.
//! DSP_LIBRARY_PATH opts in to one trusted Ventuno skeleton. No fallback.
//! Method 6: [request, packed W, f32 X] -> [reply, f32 Y], G=2048, FWHT off.
//! No oracle or trace on the wire. Additional unit-scale projections expose
//! integer group contributions and sums, not the kernel's internal scratch.
const std = @import("std");
const probe = @import("hmx_probe.zig");
const b1 = @import("quant_oracle.zig");
const w8 = @import("w8");
const ops = @import("ops");
const testing = std.testing;
const print = std.debug.print;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Allocator = std.mem.Allocator;

const method: u32 = 0x06030200;
const hmi1: u32 = 0x31494d48;
const prepacked: u32 = 0x80000000;
const fresh: u32 = 0x40000000;
const guard = 128;
const absent = std.math.maxInt(u32);
const watchdog_s = 8;
const Mode = enum(u32) {
    W8A8_Q4 = 6,
    W8A8_Q8 = 7,

    fn blockBytes(mode: Mode) usize {
        return if (mode == .W8A8_Q4) 18 else 34;
    }
};
const Request = extern struct { version: u32 = 1, sequence: u32, mode: u32, m: u32, k: u32, n: u32 };
const Reply = extern struct {
    hap: probe.HapReply,
    hmx_down_rc: i32,
    hvx_down_rc: i32,
    destroy_rc: i32,
    checked: u32,
    staged_bytes: u32,
    staging_us: u32,
    locked_us: u32,
    setup_us: u32,
    reused: u32,
};
comptime {
    if (@sizeOf(Request) != 24 or @offsetOf(Request, "mode") != 8 or @offsetOf(Request, "n") != 20 or
        @sizeOf(Reply) != 116 or @offsetOf(Reply, "hap") + @offsetOf(probe.HapReply, "sample_bits") != 76 or
        @offsetOf(Reply, "checked") != 92 or @offsetOf(Reply, "reused") != 112)
        @compileError("B2.INT method 6 ABI mismatch");
}

// Contract order: M tokens, N channels. Only the RPC reverses M and N.
const Shape = struct {
    m: usize = 1,
    k: usize = 2048,
    n: usize = 16,

    fn blocks(s: Shape) usize {
        return (s.k + 31) / 32;
    }
    fn groups(s: Shape) usize {
        return (s.k + 2047) / 2048;
    }
    fn slab(s: Shape) usize {
        return s.blocks() * 1024 + s.groups() * 256;
    }
    fn lengths(s: Shape) [5]u32 {
        return .{ @sizeOf(Request), @intCast(((s.n + 31) / 32) * s.slab()), @intCast(4 * s.m * s.k), @sizeOf(Reply), @intCast(4 * s.m * s.n) };
    }
    fn isolated(s: Shape) Shape {
        return .{ .m = (s.m + 1) * s.groups(), .k = s.k, .n = s.n };
    }
};
const shapes = [_]Shape{
    .{ .n = 6144 }, // Q8 first: captured layer-0 shortconv.in_proj
    .{ .m = 4, .n = 2048 },
    .{ .m = 5, .n = 512 },
    .{ .n = 7680 },
    .{ .k = 7680, .n = 2048 }, // FFN down: 2048 + 2048 + 2048 + 1536
    .{}, .{ .m = 4 }, .{ .m = 5 }, .{ .m = 32 }, .{ .m = 128 }, .{ .m = 512 },
    .{ .m = 65, .k = 2051, .n = 35 }, // partial K word, channel slab and CM tile
};
const edge = Shape{ .m = 5, .k = 2051, .n = 17 };

fn hex(h: Sha256) [64]u8 {
    var copy = h;
    return std.fmt.bytesToHex(copy.finalResult(), .lower);
}
fn digest(bytes: []const u8) [64]u8 {
    var h = Sha256.init(.{});
    h.update(bytes);
    return hex(h);
}

// Same three pinned GGUF spans and engine normalization as B2.HVX. No
// personal input, GGUF contents or raw activation leaves the local machine.
fn capture(path: []const u8, src: []u8, x: []f32) !void {
    const file = try std.Io.Dir.cwd().openFile(testing.io, path, .{ .mode = .read_only, .follow_symlinks = false });
    defer file.close(testing.io);
    if ((try file.stat(testing.io)).size != 1_846_240_768) return error.WrongBackbone;
    var embedding: [64 * 34]u8 = undefined;
    var norm: [2048]f32 = undefined;
    var h = Sha256.init(.{});
    for ([_][]u8{ &embedding, std.mem.asBytes(&norm), src }, [_]u64{ 8_258_048 + 124894 * 2176, 286_786_048, 337_011_200 }) |span, off| {
        if (try file.readPositionalAll(testing.io, span, off) != span.len) return error.Truncated;
        h.update(span);
    }
    try testing.expectEqualStrings("ff3ba0ed71935ea23e9f5072904c8daec3ec55203ef8c0c17abb718d31495dec", &hex(h));
    try b1.dequantize(.{ .format = .q8_0, .bytes = &embedding, .rows = 1, .k = 2048, .stride_bytes = embedding.len }, x, 2048);
    try ops.rmsNorm(x, x, 2048, &norm);
    h.update(std.mem.sliceAsBytes(x));
    try testing.expectEqualStrings("61b944a00e7988bfd9b1d76ba2c80eca59ea11e31a2292090866bce4e0a7affc", &hex(h));
}

fn seed(mode: Mode, s: Shape, src: []u8, x: []f32) void {
    const peaks = [_]f16{ 0x1p-5, 0x1p-3, 0x1p-6, 0x1p-4 };
    const ratios = [_]f16{ 1, -0.5, 0.5, -1, 0.25, -0.75, 0 };
    const size = mode.blockBytes();
    for (0..s.n) |c| {
        for (0..s.blocks()) |b| {
            const group = b / 64;
            const block = src[(c * s.blocks() + b) * size ..][0..size];
            // Channel 4 distinguishes the Q8 upper bound from Q4's.
            const peak: f16 = if (mode == .W8A8_Q8 and c == 4 and group == 0) 8192 else peaks[(c + 3 * group) % 4];
            const d: f16 = if (c == 0) peak else if (c == 1) -peak else if (c == 2 or (c == 3 and group == 1)) 0 else peak * ratios[b % 64 % ratios.len];
            std.mem.writeInt(u16, block[0..2], @bitCast(d), .little);
            for (block[2..], 0..) |*byte, j| {
                byte.* = if (c < 2) (if (mode == .W8A8_Q4) 0 else 128) else @truncate(53 * c + 67 * b + 5 * (c / 17) + 19 * group + (13 + 3 * b) * j);
            }
        }
    }
    const units = [_]f32{ 0x1p-4, 0x1p-5, 0x1p-6, 0x1p-2 };
    for (x, 0..) |*v, i| {
        const r = i / s.k;
        const g = i % s.k / 2048;
        const j = i % s.k % 2048;
        // Force >24-bit raw dots of both signs, exact even integer readback,
        // zero rows, half ties, and different scales across adjacent groups.
        const q: i32 = if (r == 1) (if (j == 2047) 250 else 254) else if (r == 2) 0 else switch (j) {
            0 => 254,
            1 => -254,
            2 => 3,
            3 => -5,
            else => @as(i32, @intCast((37 * j + 19 * (j / 29) + 53 * r + 91 * g) % 507)) - 253,
        };
        v.* = @as(f32, @floatFromInt(q)) * units[(r + g) % 4];
    }
}

// Scalar source decoder: no engine quantizer, vector shuffle or DSP packed
// indexing in the dot. B1's f64 division agrees with method 6's f32 reciprocal
// on the dyadic inputs and the frozen BOS capture. Integer products use i64.
const Oracle = struct {
    codes: []u8,
    dx: []f32,
    bias: []i32,
    raw: []i32,
    corrected: []i32,
    y: []f32,

    fn init(a: Allocator, s: Shape, x: []const f32) !Oracle {
        const ng = s.groups();
        const o = Oracle{
            .codes = try a.alloc(u8, x.len),
            .dx = try a.alloc(f32, s.m * ng),
            .bias = try a.alloc(i32, ng * s.n),
            .raw = try a.alloc(i32, s.m * ng * s.n),
            .corrected = try a.alloc(i32, s.m * ng * s.n),
            .y = try a.alloc(f32, s.m * s.n),
        };
        for (0..s.m) |r| {
            for (0..ng) |g| {
                const start = r * s.k + 2048 * g;
                const end = @min(start + 2048, (r + 1) * s.k);
                o.dx[r * ng + g] = try b1.quantizeActivations(x[start..end], null, o.codes[start..end]);
            }
        }
        return o;
    }

    fn evaluate(o: Oracle, mode: Mode, s: Shape, src: []const u8, packed_w: []const u8) !void {
        @setFloatMode(.strict);
        const size = mode.blockBytes();
        const ng = s.groups();
        @memset(o.y, 0);
        for (0..(s.n + 31) / 32 * 32) |c| {
            const slab = packed_w[c / 32 * s.slab() ..][0..s.slab()];
            const lane = 4 * (c % 32);
            for (0..ng) |g| {
                const start = g * 2048;
                const live = @min(s.k - start, 2048);
                const blocks = (live + 31) / 32;
                var peak: f32 = 0;
                var sum: i32 = 0;
                var w: [2048]i8 = @splat(0);
                if (c < s.n) {
                    const data = src[(c * s.blocks() + g * 64) * size ..][0 .. blocks * size];
                    var ds: [64]f32 = undefined;
                    for (ds[0..blocks], 0..) |*d, b| {
                        d.* = @as(f16, @bitCast(std.mem.readInt(u16, data[b * size ..][0..2], .little)));
                        peak = @max(peak, @abs(d.*));
                    }
                    if (peak != 0) for (ds[0..blocks], 0..) |d, b| {
                        const mul: i32 = @intFromFloat(@floor(127 * d / peak + 0.5));
                        const values = data[b * size + 2 ..];
                        for (0..@min(32, live - b * 32)) |j| {
                            const u: i32 = switch (mode) {
                                .W8A8_Q4 => 16 * (@as(i32, if (j < 16) values[j] & 15 else values[j - 16] >> 4) - 8),
                                .W8A8_Q8 => @as(i8, @bitCast(values[j])),
                            };
                            const product = u * mul;
                            const up = @mod(product, 128) >= (if (j & 4 == 0) @as(i32, 64) else 65);
                            const code = @divFloor(product, 128) + @as(i32, @intFromBool(up));
                            w[b * 32 + j] = @intCast(code);
                            sum += code;
                        }
                    };
                }
                const dw = peak * (if (mode == .W8A8_Q4) @as(f32, 8) else 128) / 127;
                const meta = slab[s.blocks() * 1024 + g * 256 + lane ..];
                if (std.mem.readInt(u32, meta[0..4], .little) != @as(u32, @bitCast(dw)) or
                    std.mem.readInt(i32, meta[128..132], .little) != sum) return error.WeightMetadataMismatch;
                // Compare every K4 including partial words, whole missing words
                // and all 32 lanes of the last slab, even on a zero group.
                for (0..blocks * 8) |word| {
                    const off = (start / 4 + word) * 128 + lane;
                    if (!std.mem.eql(u8, slab[off..][0..4], std.mem.sliceAsBytes(w[word * 4 ..][0..4]))) return error.WeightPackMismatch;
                }
                if (c >= s.n) continue;
                const bias = 128 * sum;
                o.bias[g * s.n + c] = bias;
                for (0..s.m) |r| {
                    const rg = r * ng + g;
                    const i = rg * s.n + c;
                    var signed: i64 = 0;
                    for (o.codes[r * s.k + start ..][0..live], w[0..live]) |u, v| signed += (@as(i64, u) - 128) * v;
                    o.raw[i] = @intCast(signed + bias);
                    o.corrected[i] = @intCast(signed);
                    o.y[r * s.n + c] += @as(f32, @floatFromInt(signed)) * (o.dx[rg] * dw);
                }
            }
        }
    }

    fn hash(o: Oracle, h: *Sha256) void {
        inline for (.{ "codes", "dx", "bias", "raw", "corrected", "y" }) |field| h.update(std.mem.sliceAsBytes(@field(o, field)));
    }
};

const Projection = struct { w: []u8, x: []f32, y: []f32 };
const Fixture = struct {
    src: []u8,
    p: Projection,
    oracle: Oracle,
    pack_ns: i96,

    fn init(a: Allocator, mode: Mode, s: Shape, model: ?[]const u8) !Fixture {
        const src = try a.alloc(u8, s.n * s.blocks() * mode.blockBytes());
        const x = try a.alloc(f32, s.m * s.k);
        if (model) |path| try capture(path, src, x) else seed(mode, s, src, x);
        const w = try a.alloc(u8, s.lengths()[1]);
        const begin = std.Io.Clock.awake.now(testing.io);
        try w8.pack(if (mode == .W8A8_Q4) .Q4_0 else .Q8_0, s.k, src, w);
        const ns = begin.durationTo(std.Io.Clock.awake.now(testing.io)).nanoseconds;
        const o = try Oracle.init(a, s, x);
        try o.evaluate(mode, s, src, w);
        if (model != null) {
            var h = Sha256.init(.{});
            o.hash(&h);
            try testing.expectEqualStrings("5f08b1f6979baba7e349da644a28199cdf998d8e675074e6a00a95ee72f4451a", &digest(w));
            try testing.expectEqualStrings("cafb751fd8e7e8dadfb18f6fb408944302275b71eae3f990b8469bc1588d4559", &hex(h));
            print("B2.INT B2.HVX capture Q8_0 BOS layer=0 shortconv.in_proj bias0={d} raw0={d} corrected0={d} y0={d}\n", .{ o.bias[0], o.raw[0], o.corrected[0], o.y[0] });
        }
        return .{ .src = src, .p = .{ .w = w, .x = x, .y = o.y }, .oracle = o, .pack_ns = ns };
    }

    // After checking the real output, change ONLY the scales in W. For each
    // (token,group) replay the signed codes as X, all other groups zero. Each
    // active row has peak 127 (dx=1); a zero row contributes exactly zero.
    // One extra row per group with +127 throughout yields 127*sum(w), fixing
    // 128*sum(w) independently of a token's dot. No lossy f32 integer casts.
    fn isolate(f: Fixture, a: Allocator, s: Shape) !Projection {
        const o = f.oracle;
        const ng = s.groups();
        const x = try a.alloc(f32, s.isolated().m * s.k);
        const y = try a.alloc(f32, s.isolated().m * s.n);
        @memset(x, 0);
        for (0..s.m + 1) |r| {
            for (0..ng) |g| {
                const rg = r * ng + g;
                const start = g * 2048;
                const live = @min(s.k - start, 2048);
                const row = x[rg * s.k + start ..][0..live];
                if (r == s.m) {
                    @memset(row, 127);
                } else {
                    var peak: f32 = 0;
                    for (row, o.codes[r * s.k + start ..][0..live]) |*v, u| {
                        v.* = @floatFromInt(@as(i32, u) - 128);
                        peak = @max(peak, @abs(v.*));
                    }
                    if (peak != 0 and peak != 127) return error.NonUnitReplay;
                }
                for (0..s.n) |c| {
                    const i = rg * s.n + c;
                    if (r == s.m) {
                        const off = c / 32 * s.slab() + s.blocks() * 1024 + g * 256 + c % 32 * 4;
                        std.mem.writeInt(u32, f.p.w[off..][0..4], 0x3f800000, .little);
                    }
                    const exact = if (r == s.m) 127 * @divExact(o.bias[g * s.n + c], 128) else o.corrected[i];
                    y[i] = @floatFromInt(exact);
                    if (@as(i32, @intFromFloat(y[i])) != exact) return error.LossyIntegerReplay;
                }
            }
        }
        return .{ .w = f.p.w, .x = x, .y = y };
    }
};

test "B2.INT independent Q4/Q8 scalar goldens, all packed bytes, bias, corrected partials and unit replays" {
    const goldens = [_][]const u8{
        "af8a2bb09474c0c5e8ce7d95cc2659234bd251332fcf52cb6f555480cdbfb291",
        "c9f5d6c0a0a62a93b2a5dca31fe4900a06f45a5e59ee707d4a03e3a40a9123ab",
    };
    for ([_]Mode{ .W8A8_Q4, .W8A8_Q8 }, goldens) |mode, golden| {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const f = try Fixture.init(a, mode, edge, null);
        const o = f.oracle;
        try testing.expectEqualSlices(u8, &.{ 255, 1, 130, 126 }, o.codes[0..4]);
        try testing.expectEqual(@as(i32, 33_292_288), o.bias[1]);
        try testing.expectEqual(@as(i32, 66_324_226), o.raw[35]);
        try testing.expectEqual(@as(i32, 33_031_938), o.corrected[35]);
        try testing.expect(std.mem.allEqual(f32, o.y[34..51], 0));
        var h = Sha256.init(.{});
        h.update(f.src);
        h.update(std.mem.sliceAsBytes(f.p.x));
        h.update(f.p.w);
        o.hash(&h);
        // A sum-preserving byte swap cannot be detected by the DSP's sum
        // check. Reject against the source before submission instead.
        const w = f.p.w;
        std.mem.swap(u8, &w[12], &w[13]);
        try testing.expectError(error.WeightPackMismatch, o.evaluate(mode, edge, f.src, w));
        std.mem.swap(u8, &w[12], &w[13]);
        for ([_]usize{ 2048 * 32 + 3, 4 * edge.n }) |off| {
            w[off] ^= 1;
            try testing.expectError(error.WeightPackMismatch, o.evaluate(mode, edge, f.src, w));
            w[off] ^= 1;
        }
        for ([_]usize{ 0, 128, 256, 384, 256 + 4 * edge.n }) |off| {
            const i = edge.blocks() * 1024 + off;
            w[i] ^= 1;
            try testing.expectError(error.WeightMetadataMismatch, o.evaluate(mode, edge, f.src, w));
            w[i] ^= 1;
        }
        try o.evaluate(mode, edge, f.src, w);
        const replay = try f.isolate(a, edge);
        h.update(replay.w);
        h.update(std.mem.sliceAsBytes(replay.x));
        h.update(std.mem.sliceAsBytes(replay.y));
        try testing.expectEqualStrings(golden, &hex(h));
    }
}

test "B2.INT pinned B2.HVX capture and full six-plane golden" {
    const model = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    _ = try Fixture.init(arena.allocator(), .W8A8_Q8, shapes[0], model);
}

const Trial = enum {
    acquire_fresh, cached, isolated,
    bad_code, bad_sum, k_padding, channel_padding, padded_scale, zero_scale,
    negative_scale, tiny_scale, excessive_scale, inf_scale, nan_x, tiny_x,
    bad_version, no_pack, unknown_mode, zero_m, zero_k, zero_n, overflow,
    over_m, over_k, over_n, short_req, short_w, short_x, short_reply, short_y, skew_w, alias_wx,

    // Null means rc=1 before publication. Otherwise require a complete,
    // matching lifecycle report, including on rejected computations.
    fn status(t: Trial) ?u32 {
        return switch (t) {
            .acquire_fresh, .cached, .isolated => 0,
            .bad_code, .bad_sum, .k_padding, .channel_padding, .padded_scale, .zero_scale, .negative_scale, .tiny_scale, .excessive_scale => 3,
            .inf_scale, .nan_x, .tiny_x => 4,
            else => null,
        };
    }

    fn shape(t: Trial) Shape {
        // Coherent mappings one past each method-6 limit: incorrect lengths
        // cannot explain these rejections. Keep the other two axes tiny.
        return switch (t) {
            .over_m => .{ .m = 4097, .k = 1, .n = 1 },
            .over_k => .{ .k = 8193, .n = 1 },
            .over_n => .{ .k = 1, .n = 8193 },
            .alias_wx => .{ .m = 10, .k = 32, .n = 1 }, // both inputs exactly 1280 bytes
            else => edge,
        };
    }

    fn mutate(t: Trial, mode: Mode, req: *Request, lens: *[5]u32, p: Projection) void {
        const offset = edge.blocks() * 1024;
        switch (t) {
            .acquire_fresh => req.mode |= fresh,
            .cached, .isolated, .over_m, .over_k, .over_n, .skew_w, .alias_wx => {},
            .bad_code => p.w[2048 * 32 + 2] ^= 1,
            .bad_sum => p.w[offset + 256 + 128] ^= 1,
            .k_padding => {
                p.w[2048 * 32 + 3] = 1;
                const sum = p.w[offset + 256 + 128 ..][0..4];
                std.mem.writeInt(i32, sum, std.mem.readInt(i32, sum, .little) + 1, .little);
            },
            .channel_padding => {
                // Nonzero padded codes with a matching zero sum.
                p.w[edge.n * 4 ..][0..2].* = .{ 1, 255 };
            },
            .padded_scale => std.mem.writeInt(u32, p.w[offset + 4 * edge.n ..][0..4], 0x3f800000, .little),
            .zero_scale, .negative_scale, .tiny_scale, .excessive_scale, .inf_scale => {
                const scale: f32 = switch (t) {
                    .zero_scale => 0,
                    .negative_scale => -1,
                    .tiny_scale => 0x1p-32,
                    .excessive_scale => if (mode == .W8A8_Q4) 8192 else 131072,
                    .inf_scale => std.math.inf(f32),
                    else => unreachable,
                };
                std.mem.writeInt(u32, p.w[offset + 256 ..][0..4], @bitCast(scale), .little);
            },
            .nan_x => p.x[p.x.len - 1] = std.math.nan(f32),
            .tiny_x => @memset(p.x[p.x.len - 3 ..], std.math.floatMin(f32)),
            .bad_version => req.version = 2,
            .no_pack => req.mode &= ~prepacked,
            .unknown_mode => req.mode |= 0x20000000,
            .zero_m => req.n = 0,
            .zero_k => req.k = 0,
            .zero_n => req.m = 0,
            .overflow => req.k = 0xffffffff,
            .short_req => lens[0] -= 1,
            .short_w => lens[1] -= 1,
            .short_x => lens[2] -= 1,
            .short_reply => lens[3] -= 1,
            .short_y => lens[4] -= 1,
        }
    }
};
const denials = [_]Trial{
    .bad_code, .cached, .bad_sum, .k_padding, .channel_padding, .padded_scale,
    .zero_scale, .negative_scale, .tiny_scale, .excessive_scale, .inf_scale,
    .cached, .nan_x, .tiny_x, .bad_version, .no_pack, .unknown_mode, .zero_m,
    .zero_k, .zero_n, .overflow, .over_m, .over_k, .over_n, .short_req,
    .cached, .short_w, .short_x, .short_reply, .short_y, .skew_w, .alias_wx,
    .cached, .cached, .acquire_fresh, .cached, .cached,
};

const Grant = struct { id: u32, bytes: u32 };
fn checkReply(t: Trial, s: Shape, sequence: u32, previous: ?Grant, r: Reply) !void {
    const h = r.hap;
    const status = t.status() orelse return error.UnexpectedPublication;
    if (h.version != 1 or h.sequence != sequence) return error.StaleReply;
    if (h.status != status) return error.DeviceStatus;
    if (h.arch != 75 or h.power_rc != 0 or h.dcvs_rc != 0 or h.hvx_power_rc != 0 or
        (if (h.hmx_v2_rc == 0) h.hmx_v1_rc != -1 else h.hmx_v1_rc != 0) or
        h.attr_rc != 0 or h.vtcm_rc != 0 or h.rctx == 0 or h.vtcm_size < 1 << 20 or h.vtcm_size > 8 << 20 or
        h.lock_rc != 0 or h.lock2_rc != -1 or h.lock3_rc != -1 or h.unlock_rc != 0) return error.InvalidLifecycle;
    const reuse = t != .acquire_fresh and previous != null;
    if (r.reused != @intFromBool(reuse) or (reuse and (h.rctx != previous.?.id or h.vtcm_size != previous.?.bytes))) return error.InvalidReuse;
    const down: i32 = if (status == 0 and t != .acquire_fresh) -1 else 0;
    if (h.release_rc != down or r.hmx_down_rc != down or r.hvx_down_rc != down or r.destroy_rc != down) return error.InvalidTeardown;
    if (h.mismatches != 0 or r.setup_us > watchdog_s * 1_000_000) return error.InvalidReport;
    if (status != 0) {
        if (h.sample_bits != 0 or r.checked != 0 or r.staged_bytes != 0 or r.staging_us != absent or r.locked_us != absent) return error.DirtyRejection;
        return;
    }
    // V75 single-panel fixtures. Count the four 128-byte descriptors, CM
    // tiles, row scales and all packed W slabs, not workspace or RPC bytes.
    const tiles = (s.m + 63) / 64;
    const required = 2048 + 32768 + std.mem.alignForward(usize, s.slab(), 2048) + 4 * s.groups() * 8192 + tiles * (s.blocks() + 1) * 2048;
    const staged = 512 + tiles * (s.blocks() * 2048 + s.groups() * 256) + s.lengths()[1];
    if (h.vtcm_size < required or r.checked != s.m * s.n or r.staged_bytes != staged or
        r.staging_us > r.locked_us or @as(u64, r.setup_us) + r.locked_us > watchdog_s * 1_000_000) return error.InvalidReport;
    if (h.sample_bits == 0) return error.MissingDeviceKernelId;
    if (h.sample_bits != hmi1) return error.WrongDeviceKernelId;
}

fn checkValues(expected: []const f32, actual: []const f32, seq: ?u32) !void {
    if (expected.len != actual.len) return error.WrongOutputSize;
    for (expected, actual, 0..) |want, got, i| {
        if (!std.math.isFinite(want) or !std.math.isFinite(got)) return error.NonFiniteOutput;
        if (@as(u32, @bitCast(want)) != @as(u32, @bitCast(got))) {
            if (seq) |id| print("B2.INT seq={d} first_mismatch={d} expected={d} got={d}\n", .{ id, i, want, got });
            return error.ProjectionMismatch;
        }
    }
}

test "B2.INT rejects fallback, stale or partial completion, resource failures and false denials" {
    const s = Shape{};
    var r = std.mem.zeroes(Reply);
    r.hap.version = 1;
    r.hap.sequence = 9;
    r.hap.arch = 75;
    r.hap.hmx_v1_rc = -1;
    r.hap.lock2_rc = -1;
    r.hap.lock3_rc = -1;
    r.hap.rctx = 42;
    r.hap.vtcm_size = 1 << 20;
    r.hap.sample_bits = hmi1;
    r.checked = 16;
    r.staged_bytes = 197632;
    try checkReply(.acquire_fresh, s, 9, null, r);
    try testing.expectError(error.StaleReply, checkReply(.acquire_fresh, s, 10, null, r));
    try testing.expectError(error.UnexpectedPublication, checkReply(.short_w, s, 9, null, r));
    try testing.expectError(error.DeviceStatus, checkReply(.bad_sum, s, 9, null, r));
    var deny = r;
    deny.hap.status = 3;
    deny.checked = 0;
    deny.staged_bytes = 0;
    deny.staging_us = absent;
    deny.locked_us = absent;
    try testing.expectError(error.DirtyRejection, checkReply(.bad_sum, s, 9, null, deny));
    deny.hap.sample_bits = 0;
    try checkReply(.bad_sum, s, 9, null, deny);
    for ([_]u32{ 0, 0x31555043, 0x31585648, 0x31464d48 }) |id| {
        var bad = r;
        bad.hap.sample_bits = id;
        try testing.expectError(if (id == 0) error.MissingDeviceKernelId else error.WrongDeviceKernelId, checkReply(.acquire_fresh, s, 9, null, bad));
    }
    inline for (.{ "power_rc", "dcvs_rc", "hvx_power_rc", "hmx_v2_rc", "attr_rc", "vtcm_rc", "lock_rc", "unlock_rc" }) |field| {
        var bad = r;
        @field(bad.hap, field) = 1;
        try testing.expectError(error.InvalidLifecycle, checkReply(.acquire_fresh, s, 9, null, bad));
    }
    inline for (.{ "arch", "rctx", "vtcm_size", "lock2_rc", "lock3_rc" }) |field| {
        var bad = r;
        @field(bad.hap, field) = 0;
        try testing.expectError(error.InvalidLifecycle, checkReply(.acquire_fresh, s, 9, null, bad));
    }
    inline for (.{ "checked", "staged_bytes", "locked_us", "staging_us", "setup_us" }) |field| {
        var bad = r;
        @field(bad, field) = absent;
        try testing.expectError(error.InvalidReport, checkReply(.acquire_fresh, s, 9, null, bad));
    }
    inline for (.{ "hmx_down_rc", "hvx_down_rc", "destroy_rc" }) |field| {
        var bad = r;
        @field(bad, field) = -1;
        try testing.expectError(error.InvalidTeardown, checkReply(.acquire_fresh, s, 9, null, bad));
    }
    r.hap.release_rc = -1;
    try testing.expectError(error.InvalidTeardown, checkReply(.acquire_fresh, s, 9, null, r));
    r.hmx_down_rc = -1;
    r.hvx_down_rc = -1;
    r.destroy_rc = -1;
    r.reused = 1;
    const grant = Grant{ .id = 42, .bytes = 1 << 20 };
    try checkReply(.cached, s, 9, grant, r);
    try testing.expectError(error.InvalidReuse, checkReply(.cached, s, 9, null, r));
    r.hap.rctx += 1;
    try testing.expectError(error.InvalidReuse, checkReply(.isolated, s, 9, grant, r));
}

// nLen excludes both guards. Use rpcmem for both outputs: a copied-out
// FastRPC buffer could overwrite poison even on a rejected envelope.
const Page = struct {
    bytes: []u8,
    start: usize,
    len: usize,
    input: ?[]const u8,

    fn payload(p: Page) []u8 {
        return p.bytes[p.start..][0..p.len];
    }
    fn prepare(p: Page) void {
        @memset(p.bytes[0..p.start], 0x3c);
        if (p.input) |src| @memcpy(p.payload(), src) else @memset(p.payload(), 0xff);
        @memset(p.bytes[p.start + p.len ..], 0xc3);
    }
    fn check(p: Page) !void {
        if (!std.mem.allEqual(u8, p.bytes[0..p.start], 0x3c) or !std.mem.allEqual(u8, p.bytes[p.start + p.len ..], 0xc3)) return error.GuardChanged;
        if (p.input) |src| if (!std.mem.eql(u8, p.payload(), src)) return error.InputChanged;
    }
    fn untouched(p: Page) !void {
        if (!std.mem.allEqual(u8, p.payload(), 0xff)) return error.OutputOnRejection;
    }
};

test "B2.INT detects guard and slack changes, input corruption, dirty denials and nonfinite or stale outputs" {
    var bytes: [4096]u8 align(128) = undefined;
    const src = [_]u8{ 9, 8, 7, 6 };
    var page = Page{ .bytes = &bytes, .start = guard, .len = src.len, .input = &src };
    page.prepare();
    try page.check();
    for ([_]usize{ 0, 127, 132, 259, 4095 }) |i| {
        bytes[i] ^= 1;
        try testing.expectError(error.GuardChanged, page.check());
        bytes[i] ^= 1;
    }
    bytes[128] ^= 1;
    try testing.expectError(error.InputChanged, page.check());
    page.input = null;
    page.prepare();
    try page.untouched();
    bytes[131] = 0;
    try testing.expectError(error.OutputOnRejection, page.untouched());
    const expected = [_]f32{ 1, 0, 33031938 };
    try checkValues(&expected, &expected, null);
    try testing.expectError(error.WrongOutputSize, checkValues(&expected, expected[0..2], null));
    try testing.expectError(error.ProjectionMismatch, checkValues(&expected, &.{ 1, 0, 33031940 }, null));
    try testing.expectError(error.ProjectionMismatch, checkValues(&expected, &.{ 1, -0.0, 33031938 }, null));
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad| {
        try testing.expectError(error.NonFiniteOutput, checkValues(&expected, &.{ 1, 0, bad }, null));
    }
}

const Session = struct {
    api: probe.Api,
    handle: u64 = 0,
    alloc: *const fn (c_int, u32, usize) callconv(.c) ?*anyopaque,
    free: *const fn (*anyopaque) callconv(.c) void,
    // Keep an RPC mapping only across identical live ranges. Page-rounded
    // capacity alone does not describe the range registered with FastRPC.
    mapped: [4]struct { bytes: []u8 = &.{}, offset: usize = 0, advertised: u32 = 0 } = @splat(.{}),
    sequence: u32 = 0,
    retained: ?Grant = null,
    missing: [2]usize = .{ 0, 0 },
    wire: Sha256 = Sha256.init(.{}),

    fn invoke(self: *Session, mode: Mode, s: Shape, t: Trial, p: Projection, pack_ns: i96) !void {
        self.sequence += 1;
        var req = Request{ .sequence = self.sequence, .mode = prepacked | @backingInt(mode), .m = @intCast(s.n), .k = @intCast(s.k), .n = @intCast(s.m) };
        const lengths = s.lengths();
        var lens = lengths;
        t.mutate(mode, &req, &lens, p);
        const inputs = [_]?[]const u8{ p.w, std.mem.sliceAsBytes(p.x), null, null };
        var args: [5]probe.RemoteArg = undefined;
        var pages: [5]Page = undefined;
        // Match hmx_gemm and A3.INT: copy the small control, not the data.
        var control: [@sizeOf(Request) + 2 * guard]u8 align(128) = undefined;
        pages[0] = .{ .bytes = &control, .start = guard, .len = lengths[0], .input = std.mem.asBytes(&req) };
        pages[0].prepare();
        args[0] = .{ .buf = .{ .pv = pages[0].payload().ptr, .nLen = lens[0] } };
        _ = std.c.alarm(watchdog_s);
        for (&self.mapped, pages[1..], args[1..], lengths[1..], lens[1..], inputs, 1..) |*mapping, *page, *arg, len, advertised, input, i| {
            const off: usize = if (t == .skew_w and i == 1) guard + 4 else guard;
            const size = std.mem.alignForward(usize, off + len + guard, 4096);
            if (mapping.offset != off or mapping.advertised != advertised or mapping.bytes.len != size) {
                if (mapping.bytes.len != 0) self.free(mapping.bytes.ptr);
                mapping.* = .{};
                const ptr = self.alloc(25, 1, size) orelse return error.DmaAllocationFailed;
                mapping.* = .{ .bytes = @as([*]u8, @ptrCast(ptr))[0..size], .offset = off, .advertised = advertised };
                if (@intFromPtr(ptr) % guard != 0) return error.DmaAlignment;
            }
            page.* = .{ .bytes = mapping.bytes, .start = off, .len = len, .input = input };
            page.prepare();
            arg.* = .{ .buf = .{ .pv = page.payload().ptr, .nLen = advertised } };
        }
        if (t == .alias_wx) args[2].buf.pv = args[1].buf.pv;
        const begin = std.Io.Clock.awake.now(testing.io);
        const rc = self.api.remote_handle64_invoke(self.handle, method, &args);
        const ns = begin.durationTo(std.Io.Clock.awake.now(testing.io)).nanoseconds;
        _ = std.c.alarm(0);
        print("B2.INT seq={d} requested=HMX method=0x{x} mode={s} flags=0x{x} M={d} K={d} N={d} G=2048 FWHT=0 case={s} rc={d} w_pack_ns={d} rpc_ns={d} wire_in={d} wire_out={d}\n", .{
            self.sequence, method, @tagName(mode), req.mode, req.n, req.k, req.m, @tagName(t), rc, pack_ns, ns, lens[0] + lens[1] + lens[2], lens[3] + lens[4],
        });
        // Synchronous return is the ownership fence. Check all host mappings
        // before consuming any result or reusing a buffer, including on rc=1.
        for (pages) |page| try page.check();
        if (ns <= 0 or (t != .isolated and pack_ns <= 0)) return error.InvalidClock;
        self.wire.update(std.mem.asBytes(&method));
        self.wire.update(std.mem.asBytes(&lens));
        for (args[0..3]) |arg| self.wire.update(@as([*]const u8, @ptrCast(arg.buf.pv))[0..arg.buf.nLen]);
        const status = t.status() orelse {
            if (rc != 1) return error.ExpectedRequestRejection;
            try pages[3].untouched();
            try pages[4].untouched();
            self.retained = null;
            return;
        };
        if (rc != 0) return error.InvokeFailed;
        const reply: *const Reply = @ptrCast(@alignCast(pages[3].payload().ptr));
        const h = reply.hap;
        print("B2.INT seq={d} status={d} execution_tag=0x{x:0>8} arch={d} rctx={d} vtcm={d} reused={d} power/dcvs/hvx/v2/v1={d}/{d}/{d}/{d}/{d} attr/vtcm={d}/{d} lock/2/3/unlock={d}/{d}/{d}/{d} release/down_hmx/down_hvx/destroy={d}/{d}/{d}/{d} checked={d} mismatches={d} staged_bytes={d} setup/staging/locked_us={d}/{d}/{d}\n", .{
            self.sequence, h.status, h.sample_bits, h.arch, h.rctx, h.vtcm_size, reply.reused, h.power_rc, h.dcvs_rc, h.hvx_power_rc, h.hmx_v2_rc, h.hmx_v1_rc,
            h.attr_rc, h.vtcm_rc, h.lock_rc, h.lock2_rc, h.lock3_rc, h.unlock_rc, h.release_rc, reply.hmx_down_rc, reply.hvx_down_rc, reply.destroy_rc,
            reply.checked, h.mismatches, reply.staged_bytes, reply.setup_us, reply.staging_us, reply.locked_us,
        });
        // Collect the entire legacy matrix on missing tags, but never turn a
        // numerical match into path evidence. Wrong IDs fail immediately.
        checkReply(t, s, self.sequence, self.retained, reply.*) catch |err| switch (err) {
            error.MissingDeviceKernelId => self.missing[@backingInt(mode) - 6] += 1,
            else => return err,
        };
        if (status == 0) {
            const out = pages[4].payload();
            try checkValues(p.y, @alignCast(std.mem.bytesAsSlice(f32, out)), self.sequence);
            print("B2.INT seq={d} exact_finite={d} Y_sha256={s}\n", .{ self.sequence, p.y.len, &digest(out) });
        } else try pages[4].untouched();
        self.retained = if (status == 0 and t != .acquire_fresh) .{ .id = h.rctx, .bytes = h.vtcm_size } else null;
    }

    fn run(self: *Session, model: []const u8) !void {
        _ = std.c.alarm(0);
        for ([_]Mode{ .W8A8_Q8, .W8A8_Q4 }) |mode| {
            for (shapes, 0..) |s, i| {
                var arena = std.heap.ArenaAllocator.init(testing.allocator);
                defer arena.deinit();
                const a = arena.allocator();
                const captured = mode == .W8A8_Q8 and i == 0;
                const f = try Fixture.init(a, mode, s, if (captured) model else null);
                try self.invoke(mode, s, if (captured or i == 1) .acquire_fresh else .cached, f.p, f.pack_ns);
                try self.invoke(mode, s.isolated(), .isolated, try f.isolate(a, s), 0);
            }
            for (denials) |t| {
                var arena = std.heap.ArenaAllocator.init(testing.allocator);
                defer arena.deinit();
                const s = t.shape();
                const f = try Fixture.init(arena.allocator(), mode, s, null);
                try self.invoke(mode, s, t, f.p, f.pack_ns);
            }
        }
        print("B2.INT calls={d} wire_sha256={s} missing_device_kernel_ids Q4={d} Q8={d} required=HMI1/0x{x} offset=76\n", .{ self.sequence, &hex(self.wire), self.missing[0], self.missing[1], hmi1 });
        if (self.missing[0] != 0 or self.missing[1] != 0) return error.MissingDeviceKernelId;
    }
};

test "B2.INT forced method-6 HMX projections, isolated partials, guarded denials, fresh and reused grants" {
    const path = testing.environ.getPosix("DSP_LIBRARY_PATH") orelse return error.SkipZigTest;
    if (!std.mem.startsWith(u8, path, "/") or std.mem.findAny(u8, path, ";:") != null) return error.UntrustedPath;
    const model = testing.environ.getPosix("HOME_LFM3_BACKBONE") orelse return error.MissingCapture;
    probe.installWatchdog(); // _exit(124) without freeing or retrying live mappings
    _ = std.c.alarm(watchdog_s);
    defer _ = std.c.alarm(0);
    var lib = std.DynLib.open("libcdsprpc.so.1") catch return error.MissingFastRpc;
    defer lib.close();
    var session = Session{
        .api = probe.Api.bind(&lib) orelse return error.MissingFastRpc,
        .alloc = lib.lookup(*const fn (c_int, u32, usize) callconv(.c) ?*anyopaque, "rpcmem_alloc2") orelse return error.MissingRpcmem,
        .free = lib.lookup(*const fn (*anyopaque) callconv(.c) void, "rpcmem_free") orelse return error.MissingRpcmem,
    };
    defer for (session.mapped) |page| if (page.bytes.len != 0) session.free(page.bytes.ptr);
    if (!session.api.enableUnsigned()) return error.UnsignedSession;
    if ((session.api.query(.UNSIGNED_PD_SUPPORT) orelse return error.QueryFailed) != 1) return error.UnsignedDenied;
    const rc = session.api.remote_handle64_open(probe.uri, &session.handle);
    print("B2.INT cDSP open_rc={d} DMA=none stage=HVX compute_and_rescale=combined\n", .{rc});
    if (rc != 0) return error.OpenFailed;
    const result = session.run(model);
    _ = std.c.alarm(watchdog_s);
    const close_rc = session.api.remote_handle64_close(session.handle);
    print("B2.INT close_rc={d}\n", .{close_rc});
    if (close_rc != 0) return error.CloseFailed;
    try result;
}
