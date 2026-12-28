//! Load-time or offline GGUF -> signed-scale INT4 in HMX weight order. A strip spans
//! eight K tiles so even a Q6_K block is decoded exactly once, not per tile.
const std = @import("std");
const model = @import("model.zig");
const quant = @import("../quant.zig");
const DataType = @import("../tensor.zig").DataType;

const strip_k = 256;
const Strip = [32][strip_k]f32;
// Two consecutive 32x32 tiles share a scale line followed by eight code lines.
const pair_bytes = 9 * 128;
const strip_bytes = strip_k / 64 * pair_bytes;

pub fn pack(p: model.Projection, dtype: DataType, src: []const u8, dst: []u8) quant.Error!void {
    const expected = model.byId(p.id) orelse return error.InvalidShape;
    if (!std.meta.eql(p, expected) or dst.len != expected.bytes) return error.InvalidShape;
    switch (dtype) {
        inline .F32, .Q4_0, .Q8_0, .Q6_K => |kind| try packSource(kind, p, src, dst),
        else => return error.InvalidShape,
    }
}

fn sourceBytes(comptime kind: DataType) usize {
    if (kind == .F32) return strip_k * 4;
    return quant.Layout(kind).rowBytes(strip_k) catch unreachable;
}

fn packSource(comptime kind: DataType, p: model.Projection, src: []const u8, dst: []u8) quant.Error!void {
    if (src.len != p.m * (p.k / strip_k) * sourceBytes(kind)) return error.InvalidShape;
    const a = @intFromPtr(src.ptr);
    const b = @intFromPtr(dst.ptr);
    if (if (a <= b) b - a < src.len else a - b < dst.len) return error.AliasedOutput;

    const check_groups = try preflight(kind, src);
    inline for (model.projections) |shape| {
        if (p.id == shape.id) {
            if (check_groups) try visit(shape, kind, src, null);
            return visit(shape, kind, src, dst);
        }
    }
    unreachable;
}

// Check the original bits before any float conversion. In the common case
// every nonzero sample is guaranteed to give a nonzero step and an unsaturated
// FP16 peak. For extreme scales the actual codes and group maxima matter:
// validate those groups before the first destination write, too.
fn preflight(comptime kind: DataType, src: []const u8) quant.Error!bool {
    var check_groups = false;
    if (kind == .F32) {
        for (0..src.len / 4) |i| {
            const mag = std.mem.readInt(u32, src[i * 4 ..][0..4], .little) & 0x7fff_ffff;
            if (mag >= 0x7f80_0000) return error.NonFinite;
            if (mag != 0 and (mag <= 0x3480_0000 or mag > 0x4700_0000)) check_groups = true;
        }
    } else {
        const bytes = quant.Layout(kind).block_bytes;
        const offset = if (kind == .Q6_K) bytes - 2 else 0;
        const max_factor = switch (kind) {
            .Q4_0 => 8,
            .Q8_0 => 128,
            .Q6_K => 128 * 32,
            else => unreachable,
        };
        const safe_scale: u16 = @bitCast(@as(f16, 32768 / max_factor));
        for (0..src.len / bytes) |i| {
            const mag = std.mem.readInt(u16, src[i * bytes + offset ..][0..2], .little) & 0x7fff;
            if (mag >= 0x7c00) return error.NonFinite;
            // Four half subnormal units / 8 is exactly halfway to zero.
            if (mag != 0 and (mag <= 4 or mag > safe_scale)) check_groups = true;
        }
    }
    return check_groups;
}

fn visit(comptime p: model.Projection, comptime kind: DataType, src: []const u8, dst: ?[]u8) quant.Error!void {
    if (p.k % strip_k != 0) @compileError("incomplete LFM3 weight strip");
    const columns = p.k / strip_k;
    const bytes = comptime sourceBytes(kind);
    const stride = columns * bytes;
    for (0..p.mt) |slab| {
        const first = slab * 32;
        const rows = @min(32, p.m - first);
        for (0..columns) |col| {
            const offset = (slab * columns + col) * strip_bytes;
            const out = if (dst) |d| d[offset..][0..strip_bytes] else null;
            try packStrip(kind, src[first * stride + col * bytes ..], stride, rows, out);
        }
    }
}

fn packStrip(comptime kind: DataType, src: []const u8, stride: usize, rows: usize, dst: ?*[strip_bytes]u8) quant.Error!void {
    var strip: Strip = undefined;
    const bytes = comptime sourceBytes(kind);
    for (strip[0..rows], 0..) |*row, m| {
        const block = src[m * stride ..][0..bytes];
        if (kind == .F32) {
            for (row, 0..) |*x, k| x.* = @bitCast(std.mem.readInt(u32, block[k * 4 ..][0..4], .little));
        } else {
            try quant.Layout(kind).dequantize(block, row);
        }
    }
    for (strip[rows..]) |*row| @memset(row, 0);
    for (0..strip_k / 8) |sb| {
        const out = if (dst) |d| d[sb / 8 * pair_bytes ..][0..pair_bytes] else null;
        try superblock(&strip, sb, out);
    }
}

const Values = @Vector(32, f32);
const Codes = @Vector(32, u8);

fn scale(values: Values) quant.Error!f16 {
    const lo = @reduce(.Min, values);
    const hi = @reduce(.Max, values);
    const peak = if (-lo > hi) lo else hi;
    if (peak == 0) return 0;
    const limit: f32 = std.math.floatMax(f16);
    if (@abs(peak) > limit) return error.Overflow;
    const d: f16 = @floatCast(peak * -0.125);
    // The DSP rejects saturated weights as well as infinities.
    if (d == 0 or @abs(@as(f32, d)) * 8 >= limit) return error.Overflow;
    return d;
}

fn quantize(values: Values, d: f16) Codes {
    if (d == 0) return @splat(8);
    const rounded = @round(values / @as(Values, @splat(d)));
    const biased = rounded + @as(Values, @splat(8));
    return @intFromFloat(@max(@as(Values, @splat(0)), @min(@as(Values, @splat(15)), biased)));
}

fn superblock(strip: *const Strip, sb: usize, dst: ?*[pair_bytes]u8) quant.Error!void {
    const s = sb % 8;
    var codes: [256]u8 = undefined;
    for (0..8) |g| {
        // h = (k / 2) * 64 + 2*m + k%2. A group is one K pair
        // across the lower or upper bank of sixteen output rows.
        const k = sb * 8 + (g / 2) * 2;
        const bank = (g % 2) * 16;
        var values: [32]f32 = undefined;
        for (0..16) |r| values[2 * r ..][0..2].* = strip[bank + r][k..][0..2].*;
        const d = try scale(values);
        if (dst) |out| {
            // VLUT16 selects sixteen words per tile and one half per word.
            // Superblocks 0/1 use the low halves, 2/3 the high halves.
            const word = (s / 4) * 16 + (s % 2) * 8 + g;
            const half = (s / 2) % 2;
            std.mem.writeInt(u16, out[4 * word + 2 * half ..][0..2], @bitCast(d), .little);
            codes[32 * g ..][0..32].* = quantize(values, d);
        }
    }
    // vlut16 splits even and odd bytes into distinct 64-half vectors.
    if (dst) |out| {
        const line = out[(1 + s) * 128 ..][0..128];
        for (0..64) |i| {
            line[2 * i] = codes[i] | (codes[i + 128] << 4);
            line[2 * i + 1] = codes[i + 64] | (codes[i + 192] << 4);
        }
    }
}
