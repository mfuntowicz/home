const std = @import("std");
const testing = std.testing;
const model = @import("hexagon/model.zig");
const pack = @import("hexagon/pack.zig").pack;
const quant = @import("quant.zig");
const DataType = @import("tensor.zig").DataType;

test "Hexagon projections cover exactly the four graphs in output-by-input order" {
    const shapes = [_][2]usize{
        // Text, including the tied vocabulary head.
        .{ 16, 2048 },    .{ 512, 2048 },  .{ 2048, 2048 },   .{ 2048, 7680 },
        .{ 7680, 2048 },  .{ 6144, 2048 }, .{ 128000, 2048 },
        // Audio also uses the square text projection.
        .{ 384, 768 },
        .{ 768, 768 },    .{ 2304, 768 },  .{ 768, 1792 },    .{ 1792, 768 },
        .{ 768, 4096 },   .{ 2048, 768 },
        // Depth projects one book at a time.
         .{ 32, 1024 },     .{ 256, 1024 },
        .{ 1024, 1024 },  .{ 1024, 2816 }, .{ 2816, 1024 },   .{ 2017, 1024 },
        .{ 12288, 2048 },
        // Codec, including both affine projections.
        .{ 8, 512 },     .{ 128, 512 },     .{ 512, 512 },
        .{ 1536, 512 },   .{ 512, 2304 },  .{ 2304, 512 },    .{ 512, 256 },
        .{ 1282, 512 },
    };
    try testing.expectEqual(shapes.len, model.projections.len);
    for (shapes) |shape| {
        const m, const k = shape;
        const p = model.find(m, k) orelse return error.MissingProjection;
        try testing.expect(p.id > 0 and p.id <= shapes.len);
        try testing.expectEqualDeep(p, model.byId(p.id) orelse return error.UnknownId);
        try testing.expectEqual(m, p.m);
        try testing.expectEqual(k, p.k);
        try testing.expectEqual((m + 31) / 32, p.mt);
        try testing.expectEqual(k / 32, p.kt);
        try testing.expectEqual(p.mt * p.kt * 576, p.bytes);
        try testing.expectEqual(m >= k, p.expanding);
        const single = m == 128000 or m == 12288 or m == 2017;
        try testing.expectEqual(@as(usize, if (single) 1 else 512), p.max_n);
    }
    try testing.expect(model.byId(0) == null);
    try testing.expect(model.byId(shapes.len + 1) == null);
    try testing.expect(model.find(12 * 2017, 1024) == null);
    try testing.expect(model.find(12 * 2017, 2048) == null);
    try testing.expect(model.find(32, 32) == null);
    try testing.expect(model.find(1282, 511) == null);
}

// Read by logical K pairs rather than replaying a packer's half-index permutation.
// A superblock covers eight columns. Byte parity selects the pair within a
// four-column half; low/high nibbles select the first/second half.
fn checkPacked(p: model.Projection, dtype: DataType, src: []const u8, reference: []const f32) !void {
    const frame = try testing.allocator.alloc(u8, p.bytes + 2);
    defer testing.allocator.free(frame);
    @memset(frame, 0xa5);
    const dst = frame[1..][0..p.bytes];
    try pack(p, dtype, src, dst);
    try testing.expectEqual(0xa5, frame[0]);
    try testing.expectEqual(0xa5, frame[frame.len - 1]);

    for (0..p.mt * p.kt) |tile| {
        const tiles = dst[tile / 2 * 1152 ..][0..1152];
        const scales = tiles[tile % 2 * 64 ..][0..64];
        const codes = tiles[128 + tile % 2 * 512 ..][0..512];
        for (0..16) |pair| {
            const col = tile % p.kt * 32 + pair * 2;
            const line = codes[pair / 4 * 128 ..][0..128];
            for (0..2) |bank| {
                const first = tile / p.kt * 32 + bank * 16;
                const rows = @min(16, p.m -| first);
                var lo: f32 = 0;
                var hi: f32 = 0;
                for (first..first + rows) |row| {
                    const i = row * p.k + col;
                    lo = @min(lo, reference[i], reference[i + 1]);
                    hi = @max(hi, reference[i], reference[i + 1]);
                }
                // Each word holds the same bank's steps for K pairs j and j+8.
                const word = pair % 8 * 2 + bank;
                const bits = std.mem.readInt(u16, scales[4 * word + 2 * (pair / 8) ..][0..2], .little);
                const d: f32 = @as(f16, @bitCast(bits));
                try testing.expect(std.math.isFinite(d));
                // Either sign is possible for equal and opposite maxima.
                if (-lo > hi) try testing.expect(d > 0);
                if (hi > -lo) try testing.expect(d < 0);
                const step = @max(-lo, hi) / 8;
                try testing.expectApproxEqAbs(step, @abs(d), step / 2048);

                for (0..32) |lane| {
                    const j = (bank * 32 + lane) * 2 + pair % 2;
                    const byte = line[j];
                    const code = if (pair % 4 < 2) byte & 15 else byte >> 4;
                    const row = first + lane / 2;
                    const want = if (row < p.m) reference[row * p.k + col + lane % 2] else 0;
                    if (want == 0) {
                        try testing.expectEqual(8, code);
                        continue;
                    }
                    const value = (@as(f32, @floatFromInt(code)) - 8) * d;
                    try testing.expect(std.math.isFinite(value));
                    // Nearest rounding loses half a step, except at the +7
                    // endpoint. Allow for rounding the scale to binary16.
                    const steps: f32 = if (want / d > 7.5) 1.005 else 0.505;
                    try testing.expectApproxEqAbs(want, value, steps * @abs(d));
                }
            }
        }
    }
}

fn checkF32(p: model.Projection) !void {
    const values = try testing.allocator.alloc(f32, p.m * p.k);
    defer testing.allocator.free(values);
    const bytes = try testing.allocator.alloc(u8, 1 + values.len * 4);
    defer testing.allocator.free(bytes);
    const src = bytes[1..];
    for (values, 0..) |*value, i| {
        const row = i / p.k;
        const k = i % p.k;
        // Distinct peaks across all 64 entries of a shared scale table.
        const group = k / 2 * 2 + row / 16;
        const peak = (if (group % 3 == 0) @as(f32, -1) else 1) * (1 + @as(f32, @floatFromInt(group % 127)) / 13);
        const sample = @as(f32, @floatFromInt((row * 23 + k * 17) % 97)) / 50 - 0.96;
        value.* = if (row % 16 == 15 and k % 2 == 1) peak else sample * peak;
        std.mem.writeInt(u32, src[i * 4 ..][0..4], @bitCast(value.*), .little);
    }
    try checkPacked(p, .F32, src, values);
}

test "Hexagon F32 preserves pair order and signed peaks in both banks of paired tiles" {
    try checkF32(model.find(16, 2048).?);
    try checkF32(model.find(32, 1024).?);
}

fn checkGguf(comptime dtype: DataType, m: usize) !void {
    const p = model.find(m, 512).?;
    const layout = quant.Layout(dtype);
    const stride = try layout.rowBytes(p.k);
    const src = try testing.allocator.alloc(u8, p.m * stride);
    defer testing.allocator.free(src);
    const values = try testing.allocator.alloc(f32, p.m * p.k);
    defer testing.allocator.free(values);
    const scale_at = if (dtype == .Q6_K) 208 else 0;
    for (0..p.m) |row| {
        const data = src[row * stride ..][0..stride];
        for (0..p.k / layout.block_len) |b| {
            const block = data[b * layout.block_bytes ..][0..layout.block_bytes];
            for (block, 0..) |*byte, i| byte.* = @truncate(i * 73 + row * 53 + b * 17);
            const mag: f16 = @floatFromInt(1 + (row * 11 + b * 3) % 29);
            const d = (if ((row + b) % 2 == 0) mag else -mag) / 256;
            std.mem.writeInt(u16, block[scale_at..][0..2], @bitCast(d), .little);
        }
        try layout.dequantize(data, values[row * p.k ..][0..p.k]);
    }
    try checkPacked(p, dtype, src, values);

    const last = src.len - layout.block_bytes + scale_at;
    std.mem.writeInt(u16, src[last..][0..2], 0x7c00, .little);
    const dst = try testing.allocator.alloc(u8, p.bytes);
    defer testing.allocator.free(dst);
    @memset(dst, 0xa5);
    try testing.expectError(error.NonFinite, pack(p, dtype, src, dst));
    try testing.expect(std.mem.allEqual(u8, dst, 0xa5));
}

test "Hexagon regroups GGUF row scales across M slabs and zero pads partial groups" {
    try checkGguf(.Q4_0, 128);
    try checkGguf(.Q8_0, 8);
    try checkGguf(.Q6_K, 8);
}

test "Hexagon rejects forged projections, inexact spans, overlap and invalid weights" {
    const p = model.find(8, 512).?;
    const n = 8 * 512 * 4;
    var storage: [n + 16 * 576 + 2]u8 = @splat(0);
    const src = storage[1..][0..n];
    const dst = storage[n + 1 ..][0..p.bytes];
    var forged = p;
    forged.id = model.find(16, 2048).?.id;
    try testing.expectError(error.InvalidShape, pack(forged, .F32, src, dst));
    forged = p;
    forged.mt += 1;
    try testing.expectError(error.InvalidShape, pack(forged, .F32, src, dst));
    try testing.expectError(error.InvalidShape, pack(p, .F32, src[1..], dst));
    try testing.expectError(error.InvalidShape, pack(p, .F32, storage[0 .. n + 1], dst));
    try testing.expectError(error.InvalidShape, pack(p, .F32, src, dst[1..]));
    try testing.expectError(error.InvalidShape, pack(p, .F32, src, storage[n + 1 ..]));
    try testing.expectError(error.AliasedOutput, pack(p, .F32, src, storage[n..][0..p.bytes]));
    try testing.expectError(error.AliasedOutput, pack(p, .F32, storage[p.bytes - 1 ..][0..n], storage[0..p.bytes]));
    try pack(p, .F32, src, dst);

    @memset(dst, 0xa5);
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad| {
        std.mem.writeInt(u32, src[n - 4 ..][0..4], @bitCast(bad), .little);
        try testing.expectError(error.NonFinite, pack(p, .F32, src, dst));
        try testing.expect(std.mem.allEqual(u8, dst, 0xa5));
    }
    std.mem.writeInt(u32, src[n - 4 ..][0..4], @bitCast(std.math.floatMax(f32)), .little);
    if (pack(p, .F32, src, dst)) |_| return error.ExpectedOverflow else |err| {
        try testing.expect(err == error.Overflow or err == error.NonFinite);
    }
    try testing.expect(std.mem.allEqual(u8, dst, 0xa5));
}
