//! B1: portable scalar contracts, independent of engine and device packing.
//! All dimensions are positive. Strides count elements unless marked bytes;
//! only the last live element of the last row need be backed by storage.
const std = @import("std");
const testing = std.testing;

pub const block_size = 32;
pub const group_size = 2048;
pub const activation_zero_point: u8 = 128;
pub const Format = enum { q4_0, q8_0 };
pub const Error = error{ InvalidShape, InvalidStride, Truncated, NonFinite, InvalidScale, ScaleUnderflow, Unsupported };

pub const GgufMatrix = struct {
    format: Format,
    bytes: []const u8,
    rows: usize,
    k: usize,
    stride_bytes: usize,
};

fn checkRows(rows: usize, width: usize, stride: usize, len: usize) Error!void {
    if (stride < width) return error.InvalidStride;
    // Test the last live extent without overflowing (rows - 1) * stride + width.
    if (len < width or rows - 1 > (len - width) / stride) return error.Truncated;
}

/// Each row stores ceil(K/32) complete 18- or 34-byte blocks. A finite
/// little-endian f16 multiplies Q4 low-half then high-half codes minus 8,
/// or Q8 signed bytes. Decode only logical K, without rotation or repacking.
pub fn dequantize(src: GgufMatrix, dst: []f32, stride: usize) Error!void {
    if (src.rows == 0 or src.k == 0) return error.InvalidShape;
    const blocks = 1 + (src.k - 1) / block_size;
    const block_bytes: usize = switch (src.format) {
        .q4_0 => 2 + block_size / 2,
        .q8_0 => 2 + block_size,
    };
    const row_bytes, const overflow = @mulWithOverflow(blocks, block_bytes);
    if (overflow != 0) return error.InvalidShape;
    try checkRows(src.rows, row_bytes, src.stride_bytes, src.bytes.len);
    try checkRows(src.rows, src.k, stride, dst.len);

    for (0..src.rows) |row| {
        const bytes = src.bytes[row * src.stride_bytes ..][0..row_bytes];
        const out = dst[row * stride ..][0..src.k];
        for (0..blocks) |b| {
            const block = bytes[b * block_bytes ..][0..block_bytes];
            const bits = std.mem.readInt(u16, block[0..2], .little);
            const scale: f32 = @as(f16, @bitCast(bits));
            if (!std.math.isFinite(scale)) return error.NonFinite;

            const codes = block[2..];
            const start = b * block_size;
            const live = @min(block_size, src.k - start);
            for (out[start..][0..live], 0..) |*value, i| {
                const code: i8 = switch (src.format) {
                    .q4_0 => blk: {
                        const half = block_size / 2;
                        const pair = codes[i % half];
                        const nibble = if (i < half) pair & 0x0f else pair >> 4;
                        break :blk @as(i8, @intCast(nibble)) - 8;
                    },
                    .q8_0 => @bitCast(codes[i]),
                };
                value.* = scale * @as(f32, @floatFromInt(code));
            }
        }
    }
}

fn roundedCode(value: f64) i16 {
    // Integral clip endpoints let us bound the conversion even for huge ratios.
    const clipped = @max(-127, @min(127, value));
    const lower = @floor(clipped);
    const code: i16 = @intFromFloat(lower);
    const fraction = clipped - lower;
    return if (fraction > 0.5 or (fraction == 0.5 and (code & 1) != 0)) code + 1 else code;
}

fn quantizeGroup(comptime Code: type, x: []const f32, scale: ?f32, codes: []Code) Error!f32 {
    if (x.len == 0 or x.len > group_size) return error.InvalidShape;
    if (codes.len < x.len) return error.Truncated;
    if (scale) |fixed| {
        if (!std.math.isFinite(fixed) or fixed <= 0) return error.InvalidScale;
    }

    var peak: f32 = 0;
    for (x) |value| {
        if (!std.math.isFinite(value)) return error.NonFinite;
        if (scale == null) peak = @max(peak, @abs(value));
    }
    const step = scale orelse peak / 127;
    const zero: Code = if (Code == u8) activation_zero_point else 0;
    if (step == 0) {
        if (peak != 0) return error.ScaleUnderflow;
        @memset(codes, zero);
        return 0;
    }
    for (x, codes[0..x.len]) |value, *code| {
        const rounded = roundedCode(@as(f64, value) / step);
        code.* = @intCast(rounded + zero);
    }
    @memset(codes[x.len..], zero);
    return step;
}

/// One live K group (1..2048). A supplied scale must be finite and positive;
/// null selects max(abs(x))/127, with scale 0 for an all-zero group. Return
/// the scale used. Round x/scale to nearest-even, clip to [-127,127], then
/// add 128. Fill the rest of the supplied group buffer with encoded zero.
pub fn quantizeActivations(x: []const f32, scale: ?f32, codes: []u8) Error!f32 {
    return quantizeGroup(u8, x, scale, codes);
}

/// Same scale, rounding and clipping rules, but symmetric weights have no
/// offset: both real zero and padding encode as signed 0.
pub fn quantizeWeights(x: []const f32, scale: ?f32, codes: []i8) Error!f32 {
    return quantizeGroup(i8, x, scale, codes);
}

/// Equal lengths in 1..2048. Accumulate sum(u*w) - z*sum(w) in i64.
/// Even for external full-byte codes, |sum(w)| <= 262144 and both the raw
/// dot and correction fit 2048*255*128. At z=128, |corrected| <= 33554432.
pub fn correctedDot(u: []const u8, z: u8, w: []const i8) Error!i64 {
    if (u.len == 0 or u.len > group_size or u.len != w.len) return error.InvalidShape;
    var raw: i64 = 0;
    var weight_sum: i64 = 0;
    for (u, w) |a, b| {
        raw += @as(i64, a) * b;
        weight_sum += b;
    }
    return raw - @as(i64, z) * weight_sum;
}

pub const Projection = struct {
    m: usize,
    n: usize,
    k: usize,
    a: []const u8,
    a_stride: usize,
    w: []const i8,
    w_stride: usize,
    // Dense [M,ceil(K/2048)] and [N,ceil(K/2048)], finite and nonnegative.
    a_scales: []const f32,
    w_scales: []const f32,
};

fn checkScales(scales: []const f32, rows: usize, groups: usize) Error!void {
    if (rows > scales.len / groups) return error.Truncated;
    for (scales[0 .. rows * groups]) |scale| {
        if (!std.math.isFinite(scale) or scale < 0) return error.InvalidScale;
    }
}

/// C[M,N] = A[M,K] * W[N,K]^T. For each K group, scale its corrected
/// integer partial (z=128) by that row and channel's scales before adding
/// it to C. Ignore storage past logical K and write only the N live columns.
pub fn project(p: Projection, dst: []f32, stride: usize) Error!void {
    if (p.m == 0 or p.n == 0 or p.k == 0) return error.InvalidShape;
    try checkRows(p.m, p.k, p.a_stride, p.a.len);
    try checkRows(p.n, p.k, p.w_stride, p.w.len);
    try checkRows(p.m, p.n, stride, dst.len);
    const groups = 1 + (p.k - 1) / group_size;
    try checkScales(p.a_scales, p.m, groups);
    try checkScales(p.w_scales, p.n, groups);

    for (0..p.m) |row| {
        const a = p.a[row * p.a_stride ..][0..p.k];
        const a_scales = p.a_scales[row * groups ..][0..groups];
        for (dst[row * stride ..][0..p.n], 0..) |*result, col| {
            const w = p.w[col * p.w_stride ..][0..p.k];
            const w_scales = p.w_scales[col * groups ..][0..groups];
            var sum: f64 = 0;
            for (a_scales, w_scales, 0..) |sa, sw, g| {
                if (sa == 0 or sw == 0) continue;
                const start = g * group_size;
                const live = @min(group_size, p.k - start);
                const partial = try correctedDot(a[start..][0..live], activation_zero_point, w[start..][0..live]);
                sum += @as(f64, @floatFromInt(partial)) * sa * sw;
            }
            result.* = @floatCast(sum);
        }
    }
}

const formats = [_]Format{ .q4_0, .q8_0 };

test "Q4_0 decodes a negative half scale and separate nibble halves" {
    const bytes = [_]u8{
        0x00, 0xb8, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96,
        0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
    };
    var out: [32]f32 = undefined;
    try dequantize(.{ .format = .q4_0, .bytes = &bytes, .rows = 1, .k = 32, .stride_bytes = 18 }, &out, 32);
    // -0.5 * (0 - 8) = 4 at index 0; -0.5 * (15 - 8) = -3.5 at 16.
    try testing.expectEqualSlices(f32, &.{
        4,    3.5, 3,    2.5, 2,    1.5, 1,    0.5, 0,   -0.5, -1,  -1.5, -2,  -2.5, -3,  -3.5,
        -3.5, -3,  -2.5, -2,  -1.5, -1,  -0.5, 0,   0.5, 1,    1.5, 2,    2.5, 3,    3.5, 4,
    }, &out);
}

test "Q8_0 decodes signed bytes in order with a negative half scale" {
    const bytes = [_]u8{
        0x00, 0xbe,
        0x80, 0x81,
        0xff, 0x00,
        0x01, 0x02,
        0x03, 0x04,
        0x05, 0x06,
        0x07, 0x08,
        0x09, 0x0a,
        0x0b, 0x0c,
        0xfe, 0xfd,
        0xfc, 0xfb,
        0xfa, 0xf9,
        0xf8, 0xf7,
        0xf6, 0xf5,
        0xf4, 0xf3,
        0xf2, 0xf1,
        0x7e, 0x7f,
    };
    var out: [32]f32 = undefined;
    try dequantize(.{ .format = .q8_0, .bytes = &bytes, .rows = 1, .k = 32, .stride_bytes = 34 }, &out, 32);
    try testing.expectEqualSlices(f32, &.{
        192, 190.5, 1.5, 0,   -1.5, -3,   -4.5, -6,   -7.5, -9,   -10.5, -12,  -13.5, -15,  -16.5, -18,
        3,   4.5,   6,   7.5, 9,    10.5, 12,   13.5, 15,   16.5, 18,    19.5, 21,    22.5, -189,  -190.5,
    }, &out);
}

test "GGUF dequantization matches the pinned GGML reference" {
    const Reference = struct {
        ggml_revision: []const u8,
        cases: [4]struct {
            format: Format,
            bytes: []const u8,
            dequantized_f32: [block_size]f32,
        },
    };
    var buf: [8 * 1024]u8 = undefined;
    const json = try std.Io.Dir.cwd().readFile(testing.io, "tests/fixtures/ggml-quant-reference.json", &buf);
    const reference = try std.json.parseFromSlice(Reference, testing.allocator, json, .{ .ignore_unknown_fields = true });
    defer reference.deinit();
    try testing.expectEqualStrings("8642541b255bfb5dc39cd351a178be09013a55d6", reference.value.ggml_revision);

    // Pin the original generator stdout, including its command and source digests.
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(json, &digest, .{});
    try testing.expectEqualStrings("8a7e1efedc0bc11b9463cd531a7132d8b4c50acca68cb7252e3a8fc881099b96", &std.fmt.bytesToHex(digest, .lower));
    for (&reference.value.cases) |*case| {
        var out: [block_size]f32 = undefined;
        try dequantize(.{
            .format = case.format,
            .bytes = case.bytes,
            .rows = 1,
            .k = block_size,
            .stride_bytes = case.bytes.len,
        }, &out, block_size);
        // Compare all f32 bits, including the sign of zero.
        try testing.expectEqualSlices(u8, std.mem.asBytes(&case.dequantized_f32), std.mem.asBytes(&out));
    }
}

test "GGUF accepts strided rows and zero scales without touching guards" {
    for (formats) |format| {
        const size: usize = if (format == .q4_0) 18 else 34;
        const stride = 2 * size + 5;
        var raw: [4 * 34 + 7]u8 = @splat(0xa5);
        const bytes = raw[1..][0 .. stride + 2 * size];
        for ([_]u8{ 0x00, 0x40, 0xb8, 0x3c }, 0..) |high, b| {
            const block = bytes[b / 2 * stride + b % 2 * size ..][0..size];
            @memset(block, if (format == .q4_0) 0x99 else 1);
            block[0] = 0;
            block[1] = high;
        }
        const before = raw;
        var out: [72]f32 = @splat(999);
        var expected = out;
        @memset(expected[1..33], 0);
        expected[33] = 2;
        @memset(expected[38..70], -0.5);
        expected[70] = 1;
        try dequantize(.{ .format = format, .bytes = bytes, .rows = 2, .k = 33, .stride_bytes = stride }, out[1..71], 37);
        try testing.expectEqualSlices(f32, &expected, &out);
        try testing.expectEqualSlices(u8, &before, &raw);
    }
}

test "GGUF rejects incomplete blocks and invalid row extents" {
    const bytes: [68]u8 = @splat(0);
    var out: [62]f32 = undefined;
    for (formats) |format| {
        const size: usize = if (format == .q4_0) 18 else 34;
        var src = GgufMatrix{ .format = format, .bytes = bytes[0 .. 2 * size - 1], .rows = 2, .k = 31, .stride_bytes = size };
        try testing.expectError(error.Truncated, dequantize(src, &out, 31));
        src.bytes = bytes[0 .. 2 * size];
        try testing.expectError(error.Truncated, dequantize(src, out[0..61], 31));
        try testing.expectError(error.InvalidStride, dequantize(src, &out, 30));
        src.stride_bytes = size - 1;
        try testing.expectError(error.InvalidStride, dequantize(src, &out, 31));
        src.stride_bytes = size;
        src.rows = 0;
        try testing.expectError(error.InvalidShape, dequantize(src, &out, 31));
        src.rows = 2;
        src.k = 0;
        try testing.expectError(error.InvalidShape, dequantize(src, &out, 31));
    }
}

test "GGUF rejects nonfinite half scales beyond the first block" {
    var bytes: [68]u8 = @splat(0);
    var out: [64]f32 = undefined;
    for (formats) |format| {
        const size: usize = if (format == .q4_0) 18 else 34;
        for ([_]u8{ 0x7e, 0x7c, 0xfc }) |high| {
            bytes[size + 1] = high;
            const src = GgufMatrix{ .format = format, .bytes = bytes[0 .. 2 * size], .rows = 1, .k = 64, .stride_bytes = 2 * size };
            try testing.expectError(error.NonFinite, dequantize(src, &out, 64));
        }
    }
}

const rounding_inputs = [_]f32{
    -1e20, -64, -63.5, -1.75, -1.25, -0.75, -0.375, -0.25, 0, 0.25, 0.375, 0.75, 1.25, 1.75, 63.5, 64, 1e20,
};

test "A8 rounds ties to even and saturates around zero point 128" {
    var codes: [rounding_inputs.len]u8 = undefined;
    try testing.expectEqual(@as(f32, 0.5), try quantizeActivations(&rounding_inputs, 0.5, &codes));
    try testing.expectEqualSlices(u8, &.{ 1, 1, 1, 124, 126, 126, 127, 128, 128, 128, 129, 130, 130, 132, 255, 255, 255 }, &codes);
}

test "W8 rounds ties to even and saturates symmetrically" {
    var codes: [rounding_inputs.len]i8 = undefined;
    try testing.expectEqual(@as(f32, 0.5), try quantizeWeights(&rounding_inputs, 0.5, &codes));
    try testing.expectEqualSlices(i8, &.{ -127, -127, -127, -4, -2, -2, -1, 0, 0, 0, 1, 2, 2, 4, 127, 127, 127 }, &codes);
}

test "W8A8 uses independent peaks and pads with encoded zeros" {
    var a: [34]u8 = @splat(77);
    var w: [34]i8 = @splat(-77);
    try testing.expectEqual(@as(f32, 2), try quantizeActivations(&.{ -254, 3, -3, 0, 7 }, null, a[1..33]));
    try testing.expectEqual(@as(f32, 1), try quantizeWeights(&.{ 1, -0.5, 127, 1.5, -2.5 }, null, w[1..33]));
    try testing.expectEqualSlices(u8, &.{ 77, 1, 130, 126, 128, 132 }, a[0..6]);
    try testing.expectEqualSlices(i8, &.{ -77, 1, 0, 127, 2, -2 }, w[0..6]);
    for (a[6..33], w[6..33]) |u, v| {
        try testing.expectEqual(@as(u8, 128), u);
        try testing.expectEqual(@as(i8, 0), v);
    }
    try testing.expectEqual(@as(u8, 77), a[33]);
    try testing.expectEqual(@as(i8, -77), w[33]);
}

test "W8A8 zero groups have zero scales and contribute zero" {
    const zeros: [2048]f32 = @splat(0);
    var a: [2048]u8 = @splat(1);
    var w: [2048]i8 = @splat(-1);
    const sa = try quantizeActivations(&zeros, null, &a);
    const sw = try quantizeWeights(&zeros, null, &w);
    try testing.expectEqual(@as(f32, 0), sa);
    try testing.expectEqual(@as(f32, 0), sw);
    for (a, w) |u, v| {
        try testing.expectEqual(@as(u8, 128), u);
        try testing.expectEqual(@as(i8, 0), v);
    }
    var out = [_]f32{1};
    try project(.{
        .m = 1,
        .n = 1,
        .k = 2048,
        .a = &a,
        .a_stride = 2048,
        .a_scales = &.{sa},
        .w = &w,
        .w_stride = 2048,
        .w_scales = &.{sw},
    }, &out, 1);
    try testing.expectEqual(@as(f32, 0), out[0]);
}

// In units of the smallest f32 subnormal, 63 is the last peak for which
// peak / 127 rounds to zero. Rejection must preserve live and padding codes.
test "A8 rejects automatic scale underflow without writing codes" {
    const sentinel = [_]u8{ 73, 74, 75, 76 };
    for ([_]u32{ 1, 63 }) |bits| {
        const tiny: f32 = @bitCast(bits);
        var codes = sentinel;
        try testing.expectError(error.ScaleUnderflow, quantizeActivations(&.{ tiny, 0, -tiny }, null, &codes));
        try testing.expectEqualSlices(u8, &sentinel, &codes);
    }
}

test "W8 rejects automatic scale underflow without writing codes" {
    const sentinel = [_]i8{ -73, -74, -75, -76 };
    for ([_]u32{ 1, 63 }) |bits| {
        const tiny: f32 = @bitCast(bits);
        var codes = sentinel;
        try testing.expectError(error.ScaleUnderflow, quantizeWeights(&.{ tiny, 0, -tiny }, null, &codes));
        try testing.expectEqualSlices(i8, &sentinel, &codes);
    }
}

test "W8A8 rejects nonfinite samples and invalid calibration scales" {
    var a: [2]u8 = undefined;
    var w: [2]i8 = undefined;
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad| {
        try testing.expectError(error.NonFinite, quantizeActivations(&.{ 1, bad }, null, &a));
        try testing.expectError(error.NonFinite, quantizeWeights(&.{ 1, bad }, null, &w));
    }
    for ([_]f32{ 0, -1, std.math.nan(f32), std.math.inf(f32) }) |bad| {
        try testing.expectError(error.InvalidScale, quantizeActivations(&.{1}, bad, &a));
        try testing.expectError(error.InvalidScale, quantizeWeights(&.{1}, bad, &w));
    }
}

test "W8A8 rejects empty oversized and truncated quantization groups" {
    const values: [2049]f32 = @splat(1);
    var a: [2049]u8 = undefined;
    var w: [2049]i8 = undefined;
    try testing.expectError(error.InvalidShape, quantizeActivations(&.{}, null, a[0..1]));
    try testing.expectError(error.InvalidShape, quantizeWeights(&.{}, null, w[0..1]));
    try testing.expectError(error.InvalidShape, quantizeActivations(&values, null, &a));
    try testing.expectError(error.InvalidShape, quantizeWeights(&values, null, &w));
    try testing.expectError(error.Truncated, quantizeActivations(values[0..2], null, a[0..1]));
    try testing.expectError(error.Truncated, quantizeWeights(values[0..2], null, w[0..1]));
}

test "unsigned dot subtracts the zero point times the signed weight sum" {
    try testing.expectEqual(@as(i64, 11), try correctedDot(&.{ 129, 126 }, activation_zero_point, &.{ 3, -4 }));
    try testing.expectEqual(@as(i64, 11), try correctedDot(&.{ 18, 15, 17, 17 }, 17, &.{ 3, -4, 120, -80 }));
}

test "wide dot preserves group extrema and unit precision" {
    var a: [2048]u8 = @splat(255);
    const neg: [2048]i8 = @splat(-128);
    const pos: [2048]i8 = @splat(127);
    try testing.expectEqual(@as(i64, -66_846_720), try correctedDot(&a, 0, &neg));
    try testing.expectEqual(@as(i64, -33_292_288), try correctedDot(&a, 128, &neg));
    a[2047] = 254;
    try testing.expectEqual(@as(i64, 33_032_065), try correctedDot(&a, 128, &pos));
    @memset(&a, 0);
    try testing.expectEqual(@as(i64, 33_554_432), try correctedDot(&a, 128, &neg));
}

test "dot rejects unequal empty and oversized groups" {
    const a: [2049]u8 = @splat(128);
    const w: [2049]i8 = @splat(0);
    try testing.expectError(error.InvalidShape, correctedDot(a[0..1], 128, w[0..2]));
    try testing.expectError(error.InvalidShape, correctedDot(&.{}, 128, &.{}));
    try testing.expectError(error.InvalidShape, correctedDot(&a, 128, &w));
}

test "projection rescales adjacent K groups before summation" {
    var a: [2049]u8 = @splat(128);
    var w: [2049]i8 = @splat(0);
    a[0] = 129;
    w[0] = 3;
    a[2047] = 126;
    w[2047] = -4;
    a[2048] = 131;
    w[2048] = -5;
    var out: [1]f32 = undefined;
    try project(.{
        .m = 1,
        .n = 1,
        .k = 2049,
        .a = &a,
        .a_stride = 2049,
        .a_scales = &.{ 2, 0.5 },
        .w = &w,
        .w_stride = 2049,
        .w_scales = &.{ 3, 4 },
    }, &out, 1);
    // 11 * 2 * 3 + (-15) * 0.5 * 4, not a rescaled full-K dot.
    try testing.expectEqual(@as(f32, 36), out[0]);
}

test "projection matches elementwise dequantization with row strides and an N tail" {
    const m = 2;
    const n = 35;
    const k = 2049;
    const lda = k + 5;
    const ldw = k + 7;
    const ldc = n + 3;
    var a: [(m - 1) * lda + k]u8 = @splat(255);
    var w: [(n - 1) * ldw + k]i8 = @splat(-128);
    const sa = [_]f32{ 0.5, 2, 4, 0.25 };
    var sw: [n * 2]f32 = undefined;
    for (0..m) |row| {
        for (0..k) |i| a[row * lda + i] = @intCast(122 + (3 * i + 5 * row) % 13);
    }
    for (0..n) |col| {
        sw[2 * col] = @floatFromInt(col + 1);
        sw[2 * col + 1] = @as(f32, @floatFromInt(n - col)) / 2;
        for (0..k) |i| w[col * ldw + i] = @as(i8, @intCast((5 * i + 3 * col) % 17)) - 8;
    }
    var out: [1 + (m - 1) * ldc + n + 1]f32 = @splat(-12345);
    var expected = out;
    try project(.{
        .m = m,
        .n = n,
        .k = k,
        .a = &a,
        .a_stride = lda,
        .a_scales = &sa,
        .w = &w,
        .w_stride = ldw,
        .w_scales = &sw,
    }, out[1 .. out.len - 1], ldc);

    // Independent dense reference: expand both operands per element in f64.
    // No unsigned dot, weight sum, grouped reduction or shared oracle helpers.
    for (0..m) |row| {
        for (0..n) |col| {
            var sum: f64 = 0;
            for (0..k) |i| {
                const u: f64 = @floatFromInt(a[row * lda + i]);
                const v: f64 = @floatFromInt(w[col * ldw + i]);
                const x = (u - 128) * sa[2 * row + i / 2048];
                const y = v * sw[2 * col + i / 2048];
                sum += x * y;
            }
            expected[1 + row * ldc + col] = @floatCast(sum);
        }
    }
    try testing.expectEqualSlices(f32, &expected, &out);
}

const small_projection = Projection{
    .m = 2,
    .n = 2,
    .k = 2,
    .a = &.{ 129, 126, 127, 130 },
    .a_stride = 2,
    .a_scales = &.{ 1, 2 },
    .w = &.{ 3, -4, 5, 6 },
    .w_stride = 2,
    .w_scales = &.{ 2, 1 },
};

test "projection rejects invalid shapes strides and short buffers" {
    var out: [4]f32 = undefined;
    inline for (.{ "m", "n", "k" }) |field| {
        var p = small_projection;
        @field(p, field) = 0;
        try testing.expectError(error.InvalidShape, project(p, &out, 2));
    }
    inline for (.{ "a_stride", "w_stride" }) |field| {
        var p = small_projection;
        @field(p, field) = 1;
        try testing.expectError(error.InvalidStride, project(p, &out, 2));
    }
    try testing.expectError(error.InvalidStride, project(small_projection, &out, 1));
    try testing.expectError(error.Truncated, project(small_projection, out[0..3], 2));
    inline for (.{ "a", "w", "a_scales", "w_scales" }) |field| {
        var p = small_projection;
        const buf = @field(p, field);
        @field(p, field) = buf[0 .. buf.len - 1];
        try testing.expectError(error.Truncated, project(p, &out, 2));
    }
}

test "projection rejects invalid row and channel scales" {
    var out: [4]f32 = undefined;
    for ([_]f32{ -1, std.math.nan(f32), std.math.inf(f32) }) |bad| {
        inline for (.{ "a_scales", "w_scales" }) |field| {
            var p = small_projection;
            @field(p, field) = &.{ 1, bad };
            try testing.expectError(error.InvalidScale, project(p, &out, 2));
        }
    }
}

test "Q4_0 and Q8_0 to W8A8 cover logical K tails through 7680" {
    // Each group starts with an outlier block, then uses a different GGUF
    // scale every other block. All live values are exactly representable.
    const a_peak_scales = [_]f32{ 1, 0.5, 2, 0.25 };
    const w_peak_scales = [_]f32{ 0.5, 2, 4, 1 };
    var raw: [7680 / 32 * 34]u8 = @splat(0);
    var x: [7680]f32 = undefined;
    var decoded: [7680]f32 = undefined;
    var a: [7680]u8 = undefined;
    var w: [7680]i8 = undefined;
    var sa: [4]f32 = undefined;
    var sw: [4]f32 = undefined;
    for (formats) |format| {
        const size: usize = if (format == .q4_0) 18 else 34;
        for ([_]usize{ 31, 32, 127, 128, 2047, 2048, 2049, 4096, 7680 }) |k| {
            const blocks = (k + 31) / 32;
            const padded = blocks * 32;
            const groups = (k + 2047) / 2048;
            const bytes = raw[0 .. blocks * size];
            var expected: f64 = 0;
            for (0..blocks) |b| {
                const start = b * 32;
                const end = @min(start + 32, k);
                const g = start / 2048;
                const peak = start % 2048 == 0;
                const value = a_peak_scales[g] * @as(f32, if (peak) 127 else 3);
                const d = w_peak_scales[g] * @as(f32, if (peak) -127 else if (b % 2 == 0) 1 else -2);
                @memset(x[start..end], value);
                const block = bytes[b * size ..][0..size];
                std.mem.writeInt(u16, block[0..2], @bitCast(@as(f16, @floatCast(d))), .little);
                @memset(block[2..], if (format == .q4_0) 0x99 else 1);
                expected += @as(f64, @floatFromInt(end - start)) * value * d;
            }
            // Poison lane 31 only when it lies outside the logical row.
            if (k < padded) bytes[bytes.len - 1] = if (format == .q4_0) 0xf9 else 0x80;
            const before = raw;
            try dequantize(.{ .format = format, .bytes = bytes, .rows = 1, .k = k, .stride_bytes = bytes.len }, decoded[0..k], k);
            for (0..groups) |g| {
                const start = g * 2048;
                const end = @min(start + 2048, k);
                const stop = @min(start + 2048, padded);
                sa[g] = try quantizeActivations(x[start..end], null, a[start..stop]);
                sw[g] = try quantizeWeights(decoded[start..end], null, w[start..stop]);
                try testing.expectEqual(a_peak_scales[g], sa[g]);
                try testing.expectEqual(w_peak_scales[g], sw[g]);
            }
            // At K=7680 the last of the four scale pairs covers 1536 values.
            var out: [1]f32 = undefined;
            try project(.{
                .m = 1,
                .n = 1,
                .k = k,
                .a = a[0..padded],
                .a_stride = padded,
                .a_scales = sa[0..groups],
                .w = w[0..padded],
                .w_stride = padded,
                .w_scales = sw[0..groups],
            }, &out, 1);
            try testing.expectEqual(@as(f32, @floatCast(expected)), out[0]);
            try testing.expectEqualSlices(u8, &before, &raw);
        }
    }
}
