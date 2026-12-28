const std = @import("std");
const testing = std.testing;
const dot = @import("cpu_dot.zig");

test "CPU dot kernels select the target's strongest supported AArch64 tier" {
    const builtin = @import("builtin");
    const cpu = builtin.cpu;
    if (cpu.arch != .aarch64 or builtin.zig_backend == .stage2_c or !cpu.has(.aarch64, .neon)) {
        try testing.expectEqual(.scalar, dot.tier);
    } else if (cpu.has(.aarch64, .i8mm)) {
        try testing.expectEqual(.i8mm, dot.tier);
    } else if (cpu.has(.aarch64, .dotprod)) {
        try testing.expectEqual(.dotprod, dot.tier);
    } else {
        try testing.expectEqual(.neon, dot.tier);
    }
}

test "CPU dot2x1 and dot2x2 return zero for an empty inner dimension" {
    const pair = try dot.dot2x1(&.{}, &.{}, &.{});
    const tile = try dot.dot2x2(&.{}, &.{}, &.{}, &.{});
    try testing.expectEqualSlices(i32, &.{ 0, 0 }, &pair);
    try testing.expectEqualSlices(i32, &.{ 0, 0, 0, 0 }, &tile);
}

test "CPU dot2x2 and dot2x1 preserve row-major order across unaligned tiles and every tail" {
    const width = 256;
    var rows: [4][width + 16]i8 align(16) = undefined;
    var prng = std.Random.DefaultPrng.init(0xd072_0202);
    prng.random().bytes(std.mem.sliceAsBytes(&rows));
    // Distinct odd offsets, with nonzero data beyond each logical row.
    const w0 = rows[0][1..];
    const w1 = rows[1][3..];
    const x0 = rows[2][5..];
    const x1 = rows[3][7..];

    var expected: [4]i32 = @splat(0);
    for (0..width) |i| {
        expected[0] += @as(i32, w0[i]) * x0[i];
        expected[1] += @as(i32, w0[i]) * x1[i];
        expected[2] += @as(i32, w1[i]) * x0[i];
        expected[3] += @as(i32, w1[i]) * x1[i];
        const n = i + 1;
        const actual = try dot.dot2x2(w0[0..n], w1[0..n], x0[0..n], x1[0..n]);
        const pair = try dot.dot2x1(w0[0..n], w1[0..n], x0[0..n]);
        try testing.expectEqualSlices(i32, &.{ expected[0], expected[2] }, &pair);
        try testing.expectEqualSlices(i32, &expected, &actual);
    }
}

test "CPU dot2x2 and dot2x1 reject mismatched weight and activation lengths" {
    const row: [17]i8 = @splat(3);
    const short = row[0..16];
    try testing.expectError(error.InvalidShape, dot.dot2x2(short, &row, &row, &row));
    try testing.expectError(error.InvalidShape, dot.dot2x2(&row, short, &row, &row));
    try testing.expectError(error.InvalidShape, dot.dot2x2(&row, &row, short, &row));
    try testing.expectError(error.InvalidShape, dot.dot2x2(&row, &row, &row, short));
    try testing.expectError(error.InvalidShape, dot.dot2x2(short, short, &row, &row));
    try testing.expectError(error.InvalidShape, dot.dot2x2(&row, &row, &.{}, &.{}));
    try testing.expectError(error.InvalidShape, dot.dot2x1(short, &row, &row));
    try testing.expectError(error.InvalidShape, dot.dot2x1(&row, short, &row));
    try testing.expectError(error.InvalidShape, dot.dot2x1(&row, &row, short));
}

test "CPU dot2x2 and dot2x1 widen signed extremes and enforce the worst-case i32 width limit" {
    const n = 131_071;
    const storage = try testing.allocator.alloc(i8, 2 * (n + 1));
    defer testing.allocator.free(storage);
    const lo = storage[0 .. n + 1];
    const hi = storage[n + 1 ..];
    @memset(lo, -128);
    @memset(hi, 127);
    const actual = try dot.dot2x2(lo[0..n], hi[0..n], lo[0..n], hi[0..n]);
    const pair = try dot.dot2x1(lo[0..n], hi[0..n], lo[0..n]);
    try testing.expectEqualSlices(i32, &.{ n * 128 * 128, -n * 127 * 128 }, &pair);
    try testing.expectEqualSlices(i32, &.{
        n * 128 * 128,  -n * 128 * 127,
        -n * 127 * 128, n * 127 * 127,
    }, &actual);

    // At n + 1 the worst case reaches 2^31. Even smaller products must be rejected.
    try testing.expectError(error.Overflow, dot.dot2x2(lo, lo, lo, lo));
    try testing.expectError(error.Overflow, dot.dot2x2(hi, hi, hi, hi));
    try testing.expectError(error.Overflow, dot.dot2x1(lo, lo, lo));
    try testing.expectError(error.Overflow, dot.dot2x1(hi, hi, hi));
}
