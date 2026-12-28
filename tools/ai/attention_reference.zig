//! Independent FP64 oracles for the LFM3-Omni language backbone, after RoPE.
//! Dense and tiled must each implement their own masking, indexing and softmax.
const std = @import("std");
const testing = std.testing;

pub const Error = error{
    Unsupported,
    InvalidShape,
    InvalidParameter,
    PositionUnavailable,
    EmptyMask,
    NonFinite,
    Overflow,
};

/// Q and output are [row, query_head, lane]; K/V are [slot, kv_head, lane].
/// Positions are absolute. The first retained key is at first_slot, then slots
/// wrap at the end of K/V. The current key must already be present. Losing any
/// part of the requested causal prefix/window is PositionUnavailable.
pub const Input = struct {
    query: []const f64,
    keys: []const f64,
    values: []const f64,
    query_heads: usize = 1,
    kv_heads: usize = 1,
    head_dim: usize = 1,
    scale: f64 = 1,
    query_start: usize = 0,
    key_start: usize = 0,
    first_slot: usize = 0,
    /// Null means full causal. A width counts the query itself.
    window: ?usize = null,
    /// [row, chronological key], shared across heads. True permits a key
    /// subject to causality and window. A completely masked row is EmptyMask.
    mask: ?[]const bool = null,
};

// Only the storage contract is common. Neither oracle supplies the other
// with visible ranges, tensor offsets, or softmax state.
fn dimensions(input: Input, output: []f64) Error!struct { rows: usize, slots: usize } {
    if (input.head_dim == 0 or input.kv_heads == 0 or input.query_heads == 0 or
        input.query_heads % input.kv_heads != 0) return error.InvalidShape;
    const row_width = try std.math.mul(usize, input.query_heads, input.head_dim);
    const slot_width = try std.math.mul(usize, input.kv_heads, input.head_dim);
    if (input.query.len == 0 or input.query.len % row_width != 0 or output.len != input.query.len or
        input.keys.len == 0 or input.keys.len % slot_width != 0 or input.values.len != input.keys.len)
        return error.InvalidShape;

    const rows = input.query.len / row_width;
    const slots = input.keys.len / slot_width;
    if (input.mask) |mask| {
        const elements = try std.math.mul(usize, rows, slots);
        if (mask.len != elements) return error.InvalidShape;
    }
    if (input.first_slot >= slots or input.window == 0) return error.InvalidParameter;
    if (!std.math.isFinite(input.scale)) return error.NonFinite;
    _ = try std.math.add(usize, input.query_start, rows - 1);
    _ = try std.math.add(usize, input.key_start, slots - 1);
    return .{ .rows = rows, .slots = slots };
}

/// Materialize a dense score row in caller scratch (one f64 per retained key).
pub fn dense(input: Input, scores: []f64, output: []f64) Error!void {
    const shape = try dimensions(input, output);
    if (scores.len < shape.slots) return error.InvalidShape;
    const logits = scores[0..shape.slots];
    const last_key = input.key_start + (shape.slots - 1);
    const dim = input.head_dim;
    for (0..shape.rows) |row| {
        const position = input.query_start + row;
        const earliest = if (input.window) |width| position -| (width - 1) else 0;
        if (earliest < input.key_start or position > last_key) return error.PositionUnavailable;
        const mask_row = if (input.mask) |mask| mask[row * shape.slots ..][0..shape.slots] else null;

        for (0..input.query_heads) |head| {
            const kv = head / (input.query_heads / input.kv_heads);
            const base = (row * input.query_heads + head) * dim;
            const q = input.query[base..][0..dim];
            var maximum = -std.math.inf(f64);
            for (logits, 0..) |*score, key| {
                const absolute = input.key_start + key;
                if (absolute < earliest or absolute > position or (mask_row != null and !mask_row.?[key])) {
                    score.* = -std.math.inf(f64);
                    continue;
                }
                const slot = (input.first_slot + key) % shape.slots;
                const start = (slot * input.kv_heads + kv) * dim;
                var dot: f64 = 0;
                for (q, input.keys[start..][0..dim]) |a, b| dot += a * b;
                score.* = dot * input.scale;
                if (!std.math.isFinite(score.*)) return error.NonFinite;
                maximum = @max(maximum, score.*);
            }
            if (maximum == -std.math.inf(f64)) return error.EmptyMask;

            const result = output[base..][0..dim];
            @memset(result, 0);
            var denominator: f64 = 0;
            for (logits, 0..) |score, key| {
                if (score == -std.math.inf(f64)) continue;
                const weight = @exp(score - maximum);
                denominator += weight;
                const slot = (input.first_slot + key) % shape.slots;
                const start = (slot * input.kv_heads + kv) * dim;
                for (result, input.values[start..][0..dim]) |*sum, value| sum.* += weight * value;
            }
            for (result) |*lane| {
                lane.* /= denominator;
                if (!std.math.isFinite(lane.*)) return error.NonFinite;
            }
        }
    }
}

/// Independent scalar online reduction, in chronological tiles of tile_keys.
pub fn tiled(input: Input, tile_keys: usize, output: []f64) Error!void {
    if (tile_keys == 0) return error.InvalidParameter;
    const shape = try dimensions(input, output);
    if (input.query_start < input.key_start) return error.PositionUnavailable;
    const past = input.query_start - input.key_start;
    if (past >= shape.slots or shape.rows > shape.slots - past) return error.PositionUnavailable;
    // The first row has the least retained history. A nonzero origin is
    // valid only if that history already covers its entire finite window.
    if (input.key_start != 0 and (input.window == null or input.window.? > past + 1))
        return error.PositionUnavailable;

    const dim = input.head_dim;
    const group = input.query_heads / input.kv_heads;
    const slot_stride = input.kv_heads * dim;
    const wrap = shape.slots - input.first_slot;
    var block: [256]struct { logit: f64, value_offset: usize } = undefined;
    for (0..input.query.len / dim) |vector| {
        const row = vector / input.query_heads;
        const kv = (vector / group) % input.kv_heads;
        const q = input.query[vector * dim ..][0..dim];
        const numerator = output[vector * dim ..][0..dim];
        @memset(numerator, 0);
        var maximum = -std.math.inf(f64);
        var mass: f64 = 0;

        const end = past + row + 1;
        var begin = if (input.window) |width| end -| width else 0;
        while (begin < end) {
            // Keep chronological tile boundaries even when the window cuts
            // the first tile or a large tile spans several scratch blocks.
            const count = @min(tile_keys - begin % tile_keys, end - begin, block.len);
            var used: usize = 0;
            var block_max = -std.math.inf(f64);
            for (begin..begin + count) |key| {
                if (input.mask) |mask| {
                    if (!mask[row * shape.slots + key]) continue;
                }
                const slot = if (key < wrap) input.first_slot + key else key - wrap;
                const offset = slot * slot_stride + kv * dim;
                var dot: f64 = 0;
                for (q, 0..) |a, lane| dot += a * input.keys[offset + lane];
                const logit = input.scale * dot;
                if (!std.math.isFinite(logit)) return error.NonFinite;
                block[used] = .{ .logit = logit, .value_offset = offset };
                used += 1;
                block_max = @max(block_max, logit);
            }
            begin += count;
            if (used == 0) continue;

            // Both the accumulated values and their mass are expressed
            // relative to the running maximum, not the current tile's.
            if (block_max > maximum) {
                if (mass != 0) {
                    const correction = @exp(maximum - block_max);
                    mass *= correction;
                    for (numerator) |*sum| sum.* *= correction;
                }
                maximum = block_max;
            }
            for (block[0..used]) |entry| {
                const weight = @exp(entry.logit - maximum);
                mass += weight;
                for (numerator, 0..) |*sum, lane| sum.* += weight * input.values[entry.value_offset + lane];
            }
        }
        if (mass == 0) return error.EmptyMask;
        for (numerator) |*lane| {
            lane.* /= mass;
            if (!std.math.isFinite(lane.*)) return error.NonFinite;
        }
    }
}

fn expectRows(expected: []const f64, actual: []const f64) !void {
    try testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |want, got| try testing.expectApproxEqAbs(want, got, 2e-11);
}

fn expectBoth(input: Input, tile_keys: usize, scores: []f64, expected: anytype) !void {
    var result: [expected.len]f64 = @splat(std.math.nan(f64));
    try dense(input, scores, &result);
    try expectRows(expected, &result);
    @memset(&result, std.math.nan(f64));
    try tiled(input, tile_keys, &result);
    try expectRows(expected, &result);
}

test "explicit masks at tile boundaries and sampled FP64 rows through 4096 keys" {
    const lengths = [_]usize{ 1, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513, 4096 };
    var keys: [4096 * 3]f64 = undefined;
    var values: [4096 * 3]f64 = undefined;
    var mask: [4096]bool = undefined;
    var scores: [4096]f64 = undefined;
    for (&mask, 0..) |*keep, i| {
        keep.* = i % 7 != 3 and i % 13 != 9;
        keys[i * 3] = @as(f64, @floatFromInt(i % 23)) / 8 - 1;
        keys[i * 3 + 1] = @as(f64, @floatFromInt(i % 11)) / 4;
        keys[i * 3 + 2] = @as(f64, @floatFromInt(i % 31)) / 16;
        values[i * 3] = @as(f64, @floatFromInt(i % 17)) - 8;
        values[i * 3 + 1] = if (keep.*) 1 else -1000;
        values[i * 3 + 2] = @as(f64, @floatFromInt(i)) / 4096;
    }
    for (lengths) |n| {
        const samples = if (n <= 129) n else 5;
        for (0..samples) |row| {
            const position = if (n <= 129) row else row * (n - 1) / 4;
            for ([_]?usize{ null, 256 }) |width| {
                const input: Input = .{
                    .query = &.{ 0.75, -0.375, 1.25 },
                    .keys = keys[0 .. n * 3],
                    .values = values[0 .. n * 3],
                    .head_dim = 3,
                    .scale = 0.5,
                    .query_start = position,
                    .window = width,
                    .mask = mask[0..n],
                };
                var expected: [3]f64 = @splat(std.math.nan(f64));
                try dense(input, scores[0..n], &expected);
                try testing.expectApproxEqAbs(1.0, expected[1], 2e-11);
                for ([_]usize{ 32, 64, 128, 256 }) |tile| {
                    var actual: [3]f64 = @splat(std.math.nan(f64));
                    try tiled(input, tile, &actual);
                    try expectRows(&expected, &actual);
                }
            }
        }
    }
}

test "scaled odd-dimensional dot products preserve sub-f32 value differences" {
    // Scaled logits 0 and ln(2) give the second value twice the weight.
    const fine = 1.0 + 0x1p-30;
    var scores: [2]f64 = undefined;
    try expectBoth(.{
        .query = &.{ 2, -1, 0.5 },
        .keys = &.{ 1, 2, 0, -1, 2, 8 + 4 * std.math.ln2 },
        .values = &.{ 0, -3, fine, 6, 0, fine },
        .head_dim = 3,
        .scale = 0.5,
        .query_start = 1,
    }, 1, &scores, &[_]f64{ 4, -1, fine });
}

test "all-masked tiles are neutral but an all-masked row is EmptyMask" {
    var mask = [_]bool{ false, false, true, false, false, false, true, false, false };
    const input: Input = .{
        .query = &.{1},
        .keys = &.{ 9000, 9000, 0, 9000, 9000, 9000, 0, 9000, 9000 },
        .values = &.{ 99, 99, 2, 99, 99, 99, 4, 99, 99 },
        .query_start = 8,
        .mask = &mask,
    };
    var scores: [9]f64 = undefined;
    var out: [1]f64 = undefined;
    try expectBoth(input, 2, &scores, &[_]f64{3});
    @memset(&mask, false);
    try testing.expectError(error.EmptyMask, dense(input, &scores, &out));
    try testing.expectError(error.EmptyMask, tiled(input, 2, &out));
}

test "extreme finite logits ignore masked and future maxima" {
    var scores: [5]f64 = undefined;
    try expectBoth(.{
        .query = &.{ 1, -1 },
        .keys = &.{ 10000, 10000, -10000, 20000, 30000 },
        .values = &.{ 3, 7, -11, 99, 999 },
        .query_start = 2,
        .mask = &.{ true, true, true, false, true, true, true, true, false, true },
    }, 2, &scores, &[_]f64{ 5, -11 });
}

test "larger maxima in a later block and an odd tail rescale prior contributions" {
    // Block weights [1,1], [2,2], [4]; neither earlier block is negligible.
    const input: Input = .{
        .query = &.{1},
        .keys = &.{ 0, 0, std.math.ln2, std.math.ln2, 2 * std.math.ln2 },
        .values = &.{ 1, 3, 4, 6, 9 },
        .query_start = 4,
    };
    var out: [1]f64 = undefined;
    try tiled(input, 2, &out);
    try expectRows(&.{6}, &out);
    var scores: [5]f64 = undefined;
    try dense(input, &scores, &out);
    try expectRows(&.{6}, &out);
}

test "absolute offsets intersect per-row masks with causal windows" {
    var scores: [5]f64 = undefined;
    var input: Input = .{
        .query = &.{ 0, 0 },
        .keys = &.{ 0, 0, 0, 0, 0 },
        .values = &.{ 31, 32, 33, 34, 999 },
        .query_start = 33,
        .key_start = 31,
        .window = 3,
        .mask = &.{ true, false, true, true, true, true, true, false, true, true },
    };
    try expectBoth(input, 3, &scores, &[_]f64{ 32, 33 });
    // Only the expired key and a future key survive the second explicit mask.
    input.mask = &.{ true, false, true, true, true, true, false, false, false, true };
    var out: [2]f64 = undefined;
    try testing.expectError(error.EmptyMask, dense(input, &scores, &out));
    try testing.expectError(error.EmptyMask, tiled(input, 3, &out));
}

test "wrapped KV uses chronological masks and rejects an evicted full prefix" {
    // After appending absolute position 512, slot 0 is newest, slot 1 oldest.
    var keys: [256]f64 = @splat(0);
    var values: [256]f64 = undefined;
    var mask: [256]bool = @splat(false);
    keys[0] = std.math.ln2;
    values[0] = 512;
    for (values[1..], 257..) |*v, pos| v.* = @floatFromInt(pos);
    mask[0] = true;
    mask[255] = true;
    var input: Input = .{
        .query = &.{1},
        .keys = &keys,
        .values = &values,
        .query_start = 512,
        .key_start = 257,
        .first_slot = 1,
        .window = 256,
        .mask = &mask,
    };
    var scores: [256]f64 = undefined;
    try expectBoth(input, 31, &scores, &[_]f64{427});
    input.window = null;
    var out: [1]f64 = undefined;
    try testing.expectError(error.PositionUnavailable, dense(input, &scores, &out));
    try testing.expectError(error.PositionUnavailable, tiled(input, 31, &out));
}

test "chunked prefill and single-token decode match monolithic FP64 rows" {
    const n = 259;
    var q: [n]f64 = undefined;
    var k: [n]f64 = undefined;
    var v: [n]f64 = undefined;
    for (0..n) |i| {
        q[i] = @as(f64, @floatFromInt(i % 11)) / 8 - 0.5;
        k[i] = @as(f64, @floatFromInt(i % 17)) / 4 - 2;
        v[i] = @as(f64, @floatFromInt(i % 23)) - 11;
    }
    var scores: [n]f64 = undefined;
    var expected: [n]f64 = undefined;
    var actual: [n]f64 = undefined;
    for ([_]?usize{ null, 256 }) |width| {
        const whole: Input = .{ .query = &q, .keys = &k, .values = &v, .window = width };
        try dense(whole, &scores, &expected);
        try tiled(whole, 32, &actual);
        try expectRows(&expected, &actual);
        const cuts = [_]usize{ 0, 31, 64, 129, 255, 257, n };
        for (cuts[0 .. cuts.len - 1], cuts[1..]) |start, end| {
            const chunk: Input = .{
                .query = q[start..end],
                .query_start = start,
                .keys = k[0..end],
                .values = v[0..end],
                .window = width,
            };
            const out = actual[start..end];
            @memset(out, std.math.nan(f64));
            try dense(chunk, scores[0..end], out);
            try expectRows(expected[start..end], out);
            @memset(out, std.math.nan(f64));
            try tiled(chunk, 32, out);
            try expectRows(expected[start..end], out);
        }
        for (0..n) |pos| {
            const step: Input = .{
                .query = q[pos..][0..1],
                .query_start = pos,
                .keys = k[0 .. pos + 1],
                .values = v[0 .. pos + 1],
                .window = width,
            };
            var out: [1]f64 = undefined;
            try dense(step, scores[0 .. pos + 1], &out);
            try expectRows(expected[pos..][0..1], &out);
            out[0] = std.math.nan(f64);
            try tiled(step, 32, &out);
            try expectRows(expected[pos..][0..1], &out);
        }
    }
}

test "16 query heads select four distinct KV sentinels across 128 lanes" {
    const q: [16 * 128]f64 = @splat(0);
    const k: [4 * 128]f64 = @splat(0);
    var v: [4 * 128]f64 = undefined;
    for ([_]f64{ 11, -23, 37, 91 }, 0..) |tag, kv| {
        for (0..128) |lane| v[kv * 128 + lane] = tag + @as(f64, @floatFromInt(lane)) / 128;
    }
    const tags = [_]f64{ 11, 11, 11, 11, -23, -23, -23, -23, 37, 37, 37, 37, 91, 91, 91, 91 };
    var expected: [16 * 128]f64 = undefined;
    for (tags, 0..) |tag, head| {
        for (0..128) |lane| expected[head * 128 + lane] = tag + @as(f64, @floatFromInt(lane)) / 128;
    }
    var scores: [1]f64 = undefined;
    try expectBoth(.{
        .query = &q,
        .keys = &k,
        .values = &v,
        .query_heads = 16,
        .kv_heads = 4,
        .head_dim = 128,
        .scale = 1.0 / @sqrt(128.0),
    }, 64, &scores, &expected);
}

test "position 256 averages to 128 full or 128.5 with a self-inclusive 256-key window" {
    const zeros: [257]f64 = @splat(0);
    var positions: [257]f64 = undefined;
    for (&positions, 0..) |*v, pos| v.* = @floatFromInt(pos);
    var input: Input = .{ .query = &.{0}, .keys = &zeros, .values = &positions, .query_start = 256 };
    var scores: [257]f64 = undefined;
    try expectBoth(input, 32, &scores, &[_]f64{128});
    input.window = 256;
    try expectBoth(input, 32, &scores, &[_]f64{128.5});
}

test "pinned CPU KVCache agrees at position 256 with the generated text layer contract" {
    const keys: [257]f64 = @splat(0);
    var values: [257]f64 = undefined;
    for (&values, 0..) |*value, pos| value.* = @floatFromInt(pos);
    var reference: [2]f64 = undefined;
    for ([_]?usize{ null, 256 }, 0..) |width, i| {
        try tiled(.{
            .query = &.{0},
            .keys = &keys,
            .values = &values,
            .query_start = 256,
            .window = width,
        }, 64, reference[i..][0..1]);
    }

    // Standalone zig test roots the module at tools/ai. Give the same file's
    // CPU-only probe named engine imports instead of escaping the module root.
    var path: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const zig: []const u8 = testing.environ.getPosix("ZIG") orelse exe: {
        const home = testing.environ.getPosix("HOME") orelse break :exe "zig";
        const local = try std.fmt.bufPrint(&path, "{s}/.zig/latest/zig", .{home});
        std.Io.Dir.cwd().access(testing.io, local, .{ .execute = true }) catch |err| switch (err) {
            error.FileNotFound => break :exe "zig",
            else => return err,
        };
        break :exe local;
    };
    const probe = try std.process.run(testing.allocator, testing.io, .{ .argv = &.{
        zig,                                       "run",                         "--dep",                                     "ops", "--dep", "omni",
        "-Mroot=tools/ai/attention_reference.zig", "-Mops=inference/src/ops.zig", "-Momni=inference/src/lfm3_omni_config.zig",
    } });
    defer testing.allocator.free(probe.stdout);
    defer testing.allocator.free(probe.stderr);
    if (!probe.term.success()) {
        std.debug.print("{s}", .{probe.stderr});
        return error.CpuProbeFailed;
    }
    const bytes = @sizeOf([2]f32);
    try testing.expectEqual(bytes, probe.stdout.len);
    const pinned = std.mem.bytesToValue([2]f32, probe.stdout[0..bytes]);
    for (pinned, reference, [_]f64{ 128, 128.5 }) |cpu, fp64, expected| {
        try testing.expectApproxEqAbs(expected, @as(f64, cpu), 2e-4);
        try testing.expectApproxEqAbs(fp64, @as(f64, cpu), 2e-4);
    }
}

/// Test subprocess only: exercise the pinned cache and generated Text graph
/// without using either FP64 oracle or any of their fixture/indexing logic.
pub fn main(init: std.process.Init) !void {
    const ops = @import("ops");
    const omni = @import("omni");
    const text = omni.Text;
    try testing.expect(text.heads == 16 and text.kv_heads == 4 and text.head_dim == 128);
    try testing.expect(text.window == 256 and text.block_count == 24);
    try testing.expect(text.conv_count == 13 and text.attention_count == 11);
    try testing.expectEqualSlices(omni.LayerKind, &.{
        .conv,    .conv, .full, .conv, .sliding, .conv, .full, .conv,
        .sliding, .conv, .full, .conv, .sliding, .conv, .full, .conv,
        .sliding, .conv, .full, .conv, .sliding, .conv, .full, .conv,
    }, &text.layers);
    // lfm3_text.zig: six full layers rotate 32 of 64 half-split pairs;
    // five sliding layers rotate all 64 at their own frequency base.
    try testing.expect(omni.rope_layout == .rotate_half and text.pairs == 64);
    try testing.expect(text.rope_theta == 1_000_000 and text.partial_rotary_factor == 0.5);
    try testing.expect(text.active_pairs == 32 and text.sliding_theta == 10_000);

    var keys: [257]f32 = undefined;
    var values: [257]f32 = undefined;
    var cache = try ops.KVCache.init(1, 1, &keys, &values);
    for (0..257) |pos| {
        const v: f32 = @floatFromInt(pos);
        try testing.expectEqual(pos, try cache.append(&.{0}, &.{v}));
    }
    var scratch: [257]f32 = undefined;
    var result: [2]f32 = undefined;
    try cache.attention(&.{0}, 256, 1, null, &scratch, result[0..1]);
    try cache.attention(&.{0}, 256, 1, text.window, &scratch, result[1..]);
    try std.Io.File.stdout().writeStreamingAll(init.io, std.mem.asBytes(&result));
}
