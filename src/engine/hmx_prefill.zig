//! Immutable W8A8 weights for method 6 of libhome_hmx_probe.so. GGUF
//! stores whole blocks even when the last one has fewer than 32 live codes.
const std = @import("std");
const quant = @import("quant.zig");
const DataType = @import("tensor.zig").DataType;
const Error = quant.Error;
const tile = 32;
const tile_bytes = tile * tile;
const group_blocks = 2048 / tile;
const meta_bytes = 2 * tile * @sizeOf(u32);

fn ceil(value: usize, divisor: usize) usize {
    return value / divisor + @as(usize, @intFromBool(value % divisor != 0));
}

pub fn rowBytes(dtype: DataType, columns: usize) Error!usize {
    if (columns == 0) return error.InvalidShape;
    return switch (dtype) {
        inline .Q4_0, .Q8_0 => |kind| std.math.mul(usize, ceil(columns, quant.Layout(kind).block_len), quant.Layout(kind).block_bytes),
        else => error.InvalidShape,
    };
}

pub fn packedLen(rows: usize, columns: usize) Error!usize {
    if (rows == 0 or columns == 0) return error.InvalidShape;
    const blocks = ceil(columns, tile);
    const codes = try std.math.mul(usize, blocks, tile_bytes);
    const meta = try std.math.mul(usize, ceil(blocks, group_blocks), meta_bytes);
    return std.math.mul(usize, ceil(rows, tile), try std.math.add(usize, codes, meta));
}

pub fn byteLen(dtype: DataType, columns: usize, data_len: usize) Error!usize {
    const stride = try rowBytes(dtype, columns);
    if (data_len % stride != 0) return error.InvalidShape;
    return packedLen(data_len / stride, columns);
}

pub fn pack(dtype: DataType, columns: usize, data: []const u8, dst: []u8) Error!void {
    if (dst.len != try byteLen(dtype, columns, data.len)) return error.InvalidShape;
    const a = @intFromPtr(dst.ptr);
    const b = @intFromPtr(data.ptr);
    if (if (a <= b) b - a < dst.len else a - b < data.len) return error.AliasedOutput;
    switch (dtype) {
        inline .Q4_0, .Q8_0 => |kind| try packChecked(kind, columns, data, dst),
        else => unreachable,
    }
}

/// One caller-owned packed W slot. The caller must pass an exact-size,
/// 128-byte aligned buffer; fill checks the exact packed length for its key.
/// Keys are value identities: no borrowed strings or retained raw source.
pub const PackedCache = struct {
    pub const alignment = 128;

    pub const Key = struct {
        model_sha256: [32]u8,
        tensor_sha256: [32]u8,
        layout: u32,
        group: u32,
        transform: u32,
        device_sha256: [32]u8,
        backend_revision: [32]u8,
        rows: usize,
        columns: usize,
    };

    storage: []u8,
    key: Key = undefined,
    active: bool = false,

    pub fn init(storage: []u8) PackedCache {
        std.debug.assert(storage.len != 0 and storage.len % alignment == 0);
        std.debug.assert(@intFromPtr(storage.ptr) % alignment == 0);
        return .{ .storage = storage };
    }

    fn sameKey(a: Key, b: Key) bool {
        return std.mem.eql(u8, &a.model_sha256, &b.model_sha256) and
            std.mem.eql(u8, &a.tensor_sha256, &b.tensor_sha256) and
            a.layout == b.layout and
            a.group == b.group and
            a.transform == b.transform and
            std.mem.eql(u8, &a.device_sha256, &b.device_sha256) and
            std.mem.eql(u8, &a.backend_revision, &b.backend_revision) and
            a.rows == b.rows and
            a.columns == b.columns;
    }

    pub fn lookup(self: *const PackedCache, key: Key) ?[]const u8 {
        if (!self.active or !sameKey(self.key, key)) return null;
        return self.storage;
    }

    pub fn fill(self: *PackedCache, key: Key, raw_q8: []const u8) Error!void {
        if (key.group != group_blocks * tile or key.transform != 0) return error.InvalidShape;
        if (self.storage.len != try packedLen(key.rows, key.columns)) return error.InvalidShape;
        const stride = try rowBytes(.Q8_0, key.columns);
        if (raw_q8.len != try std.math.mul(usize, key.rows, stride)) return error.InvalidShape;
        // Invalidate before packing can touch the slot: a failed replacement
        // (for example a late nonfinite scale) must not publish partial bytes
        // under either the old or the new identity.
        self.active = false;
        try pack(.Q8_0, key.columns, raw_q8, self.storage);
        self.key = key;
        self.active = true;
    }
};

const Bytes = @Vector(16, u8);
const Signed = @Vector(16, i8);
const Wide = @Vector(16, i16);

fn packChecked(comptime dtype: DataType, k: usize, data: []const u8, dst: []u8) Error!void {
    @setFloatMode(.strict);
    const Q = quant.Layout(dtype);
    const kt = ceil(k, Q.block_len);
    const stride = kt * Q.block_bytes;
    const rows = data.len / stride;
    const ng = ceil(kt, group_blocks);
    const sw = kt * tile_bytes + ng * meta_bytes;
    for (0..ceil(rows, tile)) |t| {
        const slab = dst[t * sw ..][0..sw];
        const lanes = @min(tile, rows - t * tile);
        if (lanes != tile) @memset(slab, 0);
        for (0..ng) |g| {
            const first = g * group_blocks;
            const count = @min(group_blocks, kt - first);
            const meta = slab[kt * tile_bytes + g * meta_bytes ..][0..meta_bytes];
            for (0..lanes) |lane| {
                const src = data[(t * tile + lane) * stride + first * Q.block_bytes ..];
                var scales: [group_blocks]f32 = undefined;
                var peak: f32 = 0;
                for (scales[0..count], 0..) |*scale, i| {
                    const bits = std.mem.readInt(u16, src[i * Q.block_bytes ..][0..2], .little);
                    if (bits & 0x7c00 == 0x7c00) return error.NonFinite;
                    scale.* = @floatCast(@as(f16, @bitCast(bits)));
                    peak = @max(peak, @abs(scale.*));
                }
                // Even the least nonzero f16 (2^-24) produces a normal dw.
                const dw = peak * (if (dtype == .Q4_0) @as(f32, 8) else 128) / 127;
                std.mem.writeInt(u32, meta[lane * 4 ..][0..4], @bitCast(dw), .little);
                // Each lane accumulates at most 2 * 64 signed bytes per group.
                var sums: Wide = @splat(0);
                for (scales[0..count], 0..) |scale, i| {
                    const b = first + i;
                    const codes = src[i * Q.block_bytes + 2 ..][0 .. Q.block_bytes - 2];
                    const multiplier: i16 = if (peak == 0) 0 else @intFromFloat(@floor(127 * scale / peak + 0.5));
                    const bias: Wide = .{ 64, 64, 64, 64, 63, 63, 63, 63, 64, 64, 64, 64, 63, 63, 63, 63 };
                    inline for (0..2) |half| {
                        const u: Signed = if (dtype == .Q4_0) blk: {
                            const raw: Bytes = codes.*;
                            const shifted = if (half == 0) raw << @splat(4) else raw & @as(Bytes, @splat(0xf0));
                            break :blk @bitCast(shifted ^ @as(Bytes, @splat(0x80)));
                        } else @bitCast(codes[half * 16 ..][0..16].*);
                        // |u| <= 128 and |multiplier| <= 127: after arithmetic
                        // shift the result already fits i8, even at both ties.
                        var scaled = (@as(Wide, u) * @as(Wide, @splat(multiplier)) + bias) >> @splat(7);
                        const live = (k - b * tile) -| (16 * half);
                        if (live < 16) {
                            const positions: Wide = std.simd.iota(i16, 16);
                            scaled = @select(i16, positions < @as(Wide, @splat(@intCast(live))), scaled, @as(Wide, @splat(0)));
                        }
                        sums += scaled;
                        const words: [4][4]u8 = @bitCast(@as(Signed, @intCast(scaled)));
                        inline for (words, 0..) |word, j| {
                            const offset = b * tile_bytes + (half * 4 + j) * 128 + lane * 4;
                            slab[offset..][0..4].* = word;
                        }
                    }
                }
                std.mem.writeInt(i32, meta[128 + lane * 4 ..][0..4], @reduce(.Add, @as(@Vector(16, i32), sums)), .little);
            }
        }
    }
}

const testing = std.testing;

fn setScale(block: []u8, scale: f16) void {
    std.mem.writeInt(u16, block[0..2], @bitCast(scale), .little);
}

fn readScale(meta: []const u8) f32 {
    return @bitCast(std.mem.readInt(u32, meta[0..4], .little));
}

test "HMX Q4 signed nibble order, zero scale, partial K and padded second M slab" {
    const stride = 18;
    var data: [33 * stride]u8 = @splat(0);
    setScale(&data, -1);
    @memset(data[2..stride], 0xf0);
    setScale(data[32 * stride ..], 0x1p-24);
    const sw = 1024 + 256;
    var dst: [2 * sw]u8 = @splat(0xaa);
    try testing.expectEqual(dst.len, try byteLen(.Q4_0, 17, data.len));
    try pack(.Q4_0, 17, &data, &dst);
    var expected: [2 * sw]u8 = @splat(0);
    for (0..4) |j| @memset(expected[128 * j ..][0..4], 127);
    expected[512] = @bitCast(@as(i8, -111));
    for (0..17) |p| expected[sw + p / 4 * 128 + p % 4] = @bitCast(@as(i8, -127));
    std.mem.writeInt(u32, expected[1024..][0..4], @bitCast(@as(f32, 8.0 / 127.0)), .little);
    std.mem.writeInt(i32, expected[1152..][0..4], 16 * 127 - 111, .little);
    std.mem.writeInt(u32, expected[sw + 1024 ..][0..4], @bitCast(@as(f32, 0x1p-21 / 127.0)), .little);
    std.mem.writeInt(i32, expected[sw + 1152 ..][0..4], -17 * 127, .little);
    try testing.expectEqualSlices(u8, &expected, &dst);
}

test "HMX Q8 rounds signed multiplier ties up and alternates code ties per K4" {
    var data: [3 * 34]u8 = @splat(0);
    setScale(&data, 1);
    setScale(data[34..], 0.5);
    setScale(data[68..], -0.5);
    @memset(data[36..68], 1);
    @memset(data[70..], 128);
    var dst: [3 * 1024 + 256]u8 = undefined;
    try pack(.Q8_0, 67, &data, &dst);
    for (0..8) |j| try testing.expect(std.mem.allEqual(u8, dst[1024 + j * 128 ..][0..4], if (j % 2 == 0) 1 else 0));
    try testing.expectEqualSlices(u8, &.{ 63, 63, 63, 0 }, dst[2048..][0..4]);
    try testing.expect(std.mem.allEqual(u8, dst[2052..3072], 0));
    try testing.expectEqual(@as(f32, 128.0 / 127.0), readScale(dst[3072..]));
    try testing.expectEqual(16 + 3 * 63, std.mem.readInt(i32, dst[3200..][0..4], .little));
}

test "HMX 7680-column Q8 group tail has independent scale and correction" {
    var data: [240 * 34]u8 = @splat(0);
    setScale(data[191 * 34 ..], 4);
    setScale(data[192 * 34 ..], -2);
    @memset(data[192 * 34 + 2 ..][0..32], 0x80);
    setScale(data[239 * 34 ..], 1);
    @memset(data[239 * 34 + 2 ..], 4);
    const size = 240 * 1024 + 4 * 256;
    try testing.expectEqual(size, try byteLen(.Q8_0, 7680, data.len));
    const dst = try testing.allocator.alloc(u8, size);
    defer testing.allocator.free(dst);
    try pack(.Q8_0, 7680, &data, dst);
    const meta = dst[240 * 1024 ..];
    try testing.expectEqual(@as(f32, 512.0 / 127.0), readScale(meta[512..]));
    try testing.expectEqual(@as(f32, 256.0 / 127.0), readScale(meta[768..]));
    try testing.expectEqual(32 * (127 + 2), std.mem.readInt(i32, meta[896..][0..4], .little));
    try testing.expectEqual(127, dst[192 * 1024]);
    try testing.expectEqual(2, dst[239 * 1024 + 7 * 128 + 3]);
}

test "HMX pack rejects unsupported or malformed rows, invalid scales, alias and overflow" {
    var data: [34]u8 = @splat(0);
    var dst: [1280]u8 = undefined;
    try testing.expectError(error.InvalidShape, byteLen(.Q6_K, 256, 210));
    try testing.expectError(error.InvalidShape, byteLen(.Q8_0, 0, 34));
    try testing.expectError(error.InvalidShape, byteLen(.Q4_0, 32, 0));
    try testing.expectError(error.InvalidShape, byteLen(.Q4_0, 33, 18));
    try testing.expectError(error.Overflow, packedLen(1, std.math.maxInt(usize)));
    try testing.expectError(error.Overflow, byteLen(.Q4_0, 32, std.math.maxInt(usize) / 18 * 18));
    try testing.expectError(error.InvalidShape, pack(.Q8_0, 32, &data, dst[1..]));
    try testing.expectError(error.AliasedOutput, pack(.Q8_0, 32, dst[1..35], &dst));
    setScale(&data, std.math.inf(f16));
    try testing.expectError(error.NonFinite, pack(.Q8_0, 32, &data, &dst));
    setScale(&data, std.math.nan(f16));
    try testing.expectError(error.NonFinite, pack(.Q4_0, 32, data[0..18], &dst));
}
