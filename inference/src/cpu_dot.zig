//! Signed byte products of two weight rows and one or two activation rows.
//! The target determines the instruction set; no runtime CPU probing is needed.
const std = @import("std");
const builtin = @import("builtin");
const cpu = builtin.cpu;
const neon = cpu.arch == .aarch64 and cpu.has(.aarch64, .neon) and builtin.zig_backend != .stage2_c;
const has_dotprod = neon and cpu.has(.aarch64, .dotprod);

pub const tier: enum { scalar, neon, dotprod, i8mm } = if (!neon)
    .scalar
else if (cpu.has(.aarch64, .i8mm))
    .i8mm
else if (has_dotprod)
    .dotprod
else
    .neon;

const Error = error{ InvalidShape, Overflow };
const Bytes16 = @Vector(16, i8);
const Half8 = @Vector(8, i16);
const Int4 = @Vector(4, i32);

/// Returns { w0·x, w1·x } without computing a second activation column.
pub inline fn dot2x1(w0: []const i8, w1: []const i8, x: []const i8) Error![2]i32 {
    return dot(1, w0, w1, .{x});
}

/// Returns { w0·x0, w0·x1, w1·x0, w1·x1 } in row-major order.
pub inline fn dot2x2(w0: []const i8, w1: []const i8, x0: []const i8, x1: []const i8) Error![4]i32 {
    return dot(2, w0, w1, .{ x0, x1 });
}

inline fn dot(comptime cols: usize, w0: []const i8, w1: []const i8, xs: [cols][]const i8) Error![2 * cols]i32 {
    const n = w0.len;
    if (w1.len != n) return error.InvalidShape;
    inline for (xs) |x| if (x.len != n) return error.InvalidShape;
    // (-128) * (-128) bounds every product in magnitude, including partial sums.
    if (n > @divFloor(std.math.maxInt(i32), 128 * 128)) return error.Overflow;

    var result: [2 * cols]i32 = @splat(0);
    var i: usize = 0;
    if (tier == .i8mm and cols == 2) {
        // SMMLA expects two contiguous eight-byte rows in each register.
        // Zip halves after full-width loads and keep independent dependency chains.
        var lo: Int4 = @splat(0);
        var hi: Int4 = @splat(0);
        while (i + 16 <= n) : (i += 16) {
            const a = load(w0, i);
            const b = load(w1, i);
            const c = load(xs[0], i);
            const d = load(xs[1], i);
            lo = mmla(lo, zip(0, a, b), zip(0, c, d));
            hi = mmla(hi, zip(1, a, b), zip(1, c, d));
        }
        if (i + 8 <= n) {
            const w: Bytes16 = @bitCast(w0[i..][0..8].* ++ w1[i..][0..8].*);
            const x: Bytes16 = @bitCast(xs[0][i..][0..8].* ++ xs[1][i..][0..8].*);
            lo = mmla(lo, w, x);
            i += 8;
        }
        result = lo + hi;
    } else if (neon) {
        // For a single column even an I8MM target uses SDOT if available:
        // duplicating x for SMMLA would spend half the multiplies on dead lanes.
        var sums: [2 * cols]NeonDot = @splat(.{});
        // Seed both widening chains without zeroing their registers first.
        if (!has_dotprod and n >= 16) {
            addBlock(cols, true, .separate, &sums, w0, w1, xs, 0);
            i = 16;
        }
        while (i + 16 <= n) : (i += 16) {
            addBlock(cols, false, .separate, &sums, w0, w1, xs, i);
        }
        inline for (sums, 0..) |sum, j| result[j] = @reduce(.Add, if (has_dotprod) sum.lo else sum.lo + sum.hi);
    }

    // Portable kernel, also handles a short tail without reading past a row.
    while (i < n) : (i += 1) {
        const a: i32 = w0[i];
        const b: i32 = w1[i];
        inline for (xs, 0..) |column, j| {
            const x: i32 = column[i];
            result[j] += a * x;
            result[cols + j] += b * x;
        }
    }
    return result;
}

inline fn load(row: []const i8, i: usize) Bytes16 {
    return @bitCast(row[i..][0..16].*);
}

inline fn zip(comptime half: i32, a: Bytes16, b: Bytes16) Bytes16 {
    const left: @Vector(2, i64) = @bitCast(a);
    const right: @Vector(2, i64) = @bitCast(b);
    return @bitCast(@shuffle(i64, left, right, @Vector(2, i32){ half, ~half }));
}

inline fn mmla(acc: Int4, w: Bytes16, x: Bytes16) Int4 {
    return asm ("smmla %[sum].4s, %[w].16b, %[x].16b"
        : [sum] "=w" (-> Int4),
        : [_] "0" (acc),
          [w] "w" (w),
          [x] "w" (x),
    );
}

/// Baseline NEON can add the low and high products in i16 unless both
/// are -128 * -128. Check the activation panel once, not per weight row.
/// The panel must remain immutable for the lifetime of this view.
pub const Folded64 = struct {
    groups: []const [64]i8,

    pub fn init(groups: []const [64]i8) ?Folded64 {
        const Bytes8 = @Vector(8, i8);
        var lowest: Bytes8 = @splat(0);
        for (groups) |*group| {
            inline for (0..4) |i| {
                const lo: Bytes8 = group[i * 16 ..][0..8].*;
                const hi: Bytes8 = group[i * 16 + 8 ..][0..8].*;
                // max(lo, hi) is -128 only when both lanes are -128.
                lowest = @min(lowest, @max(lo, hi));
            }
        }
        if (@reduce(.Min, lowest) == -128) return null;
        return .{ .groups = groups };
    }

    pub inline fn dot2x2(self: Folded64, w0: *const [64]i8, w1: *const [64]i8, x0: usize, x1: usize) [4]i32 {
        comptime std.debug.assert(tier == .neon);
        const xs = [2][]const i8{ &self.groups[x0], &self.groups[x1] };
        var sums: [4]NeonDot = @splat(.{});
        inline for (0..4) |i| addBlock(2, i == 0, .folded, &sums, w0, w1, xs, i * 16);
        var result: [4]i32 = undefined;
        inline for (sums, 0..) |sum, j| result[j] = @reduce(.Add, sum.lo);
        return result;
    }
};

const Pairing = enum { separate, folded };

inline fn addBlock(comptime cols: usize, comptime first: bool, comptime pairing: Pairing, sums: *[2 * cols]NeonDot, w0: []const i8, w1: []const i8, xs: [cols][]const i8, i: usize) void {
    const a = load(w0, i);
    const b = load(w1, i);
    inline for (xs, 0..) |column, j| {
        const x = load(column, i);
        sums[j].add(a, x, first, pairing);
        sums[cols + j].add(b, x, first, pairing);
    }
}

const NeonDot = struct {
    lo: Int4 = @splat(0),
    hi: Int4 = @splat(0),

    inline fn add(self: *NeonDot, w: Bytes16, x: Bytes16, comptime first: bool, comptime pairing: Pairing) void {
        if (has_dotprod) {
            self.lo = asm ("sdot %[sum].4s, %[w].16b, %[x].16b"
                : [sum] "=w" (-> Int4),
                : [_] "0" (self.lo),
                  [w] "w" (w),
                  [x] "w" (x),
            );
            return;
        }
        const low = asm ("smull %[p].8h, %[w].8b, %[x].8b"
            : [p] "=w" (-> Half8),
            : [w] "w" (w),
              [x] "w" (x),
        );
        if (pairing == .folded) {
            // The checked pair lies in [-32512, 32640] for any weights.
            const pair = asm ("smlal2 %[p].8h, %[w].16b, %[x].16b"
                : [p] "=w" (-> Half8),
                : [_] "0" (low),
                  [w] "w" (w),
                  [x] "w" (x),
            );
            self.lo = addPairs(self.lo, pair, first);
            return;
        }
        // An unrestricted pair can reach +32768; widen before adding.
        const high = asm ("smull2 %[p].8h, %[w].16b, %[x].16b"
            : [p] "=w" (-> Half8),
            : [w] "w" (w),
              [x] "w" (x),
        );
        self.lo = addPairs(self.lo, low, first);
        self.hi = addPairs(self.hi, high, first);
    }

    inline fn addPairs(acc: Int4, products: Half8, comptime first: bool) Int4 {
        if (first) return asm ("saddlp %[sum].4s, %[p].8h"
            : [sum] "=w" (-> Int4),
            : [p] "w" (products),
        );
        return asm ("sadalp %[sum].4s, %[p].8h"
            : [sum] "=w" (-> Int4),
            : [_] "0" (acc),
              [p] "w" (products),
        );
    }
};
