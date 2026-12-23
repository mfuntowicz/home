//! GGML row codecs. Read directly from borrowed, possibly unaligned
//! GGUF bytes. Both consumers see weights in logical column order, not the
//! order of the packed codes, so a dot needs no dequantized row buffer.
const std = @import("std");
const DataType = @import("tensor.zig").DataType;

// Bound simultaneous row streams to one vector of independent sums.
const cpu = @import("builtin").cpu;
const neon = cpu.arch == .aarch64 and cpu.has(.aarch64, .neon);
pub const has_dotprod = neon and cpu.has(.aarch64, .dotprod) and @import("builtin").zig_backend != .stage2_c;
const simd_width = switch (cpu.arch) {
    .x86_64 => @min(8, std.simd.suggestVectorLength(i32) orelse 1),
    .aarch64 => if (neon) 4 else 1,
    else => 1,
};

pub const Error = error{ InvalidShape, Overflow, AliasedOutput, NonFinite };

pub fn disjoint(output: []f32, input: []const u8) error{AliasedOutput}!void {
    const a = @intFromPtr(output.ptr);
    const b = @intFromPtr(input.ptr);
    const overlap = if (a <= b) b - a < std.mem.sliceAsBytes(output).len else a - b < input.len;
    if (overlap) return error.AliasedOutput;
}

const Writer = struct {
    output: []f32,
    i: usize = 0,

    inline fn put(self: *Writer, value: f32) void {
        self.output[self.i] = value;
        self.i += 1;
    }
};

const Dot = struct {
    column: []const f32,
    stride: usize,
    i: usize = 0,
    sum: f32 = 0,

    inline fn put(self: *Dot, value: f32) void {
        @setFloatMode(.strict);
        self.sum += value * self.column[self.i * self.stride];
        self.i += 1;
    }
};

fn signed(byte: u8) f32 {
    return @floatFromInt(@as(i8, @bitCast(byte)));
}

pub fn Layout(comptime dtype: DataType) type {
    return struct {
        pub const block_len: usize = @intCast(dtype.blockSize());
        pub const block_bytes: usize = @intCast(dtype.blockBytes());
        const Block = [block_bytes]u8;
        const scale_offset = switch (dtype) {
            .Q4_0, .Q8_0 => 0,
            .Q6_K => 208,
            else => @compileError("unsupported GGML row codec"),
        };
        pub const dot_rows: usize = if ((dtype == .Q6_K and !neon) or simd_width < 4) 1 else simd_width;
        const Floats = @Vector(dot_rows, f32);
        const Words = @Vector(dot_rows, u32);

        pub fn rowBytes(elements: usize) Error!usize {
            if (elements == 0 or elements % block_len != 0) return error.InvalidShape;
            return std.math.mul(usize, elements / block_len, block_bytes);
        }

        pub fn dequantize(row: []const u8, output: []f32) Error!void {
            if (row.len != try rowBytes(output.len)) return error.InvalidShape;
            try disjoint(output, row);
            var writer: Writer = .{ .output = output };
            for (0..row.len / block_bytes) |i| {
                const block = row[i * block_bytes ..][0..block_bytes];
                const d = scale(block);
                // No finite f16 times an i8 scale and a code can overflow f32.
                if (!std.math.isFinite(d)) return error.NonFinite;
                decode(block, d, &writer);
            }
        }

        pub fn dot(row: []const u8, input: []const f32) Error!f32 {
            if (row.len != try rowBytes(input.len)) return error.InvalidShape;
            const sum = dotColumnUnchecked(row, input, 1);
            if (!std.math.isFinite(sum)) return error.NonFinite;
            return sum;
        }

        /// The product kernel checks the complete shapes and output finiteness.
        /// `column` starts at the selected RHS column and `stride` is its width.
        pub fn dotColumnUnchecked(row: []const u8, column: []const f32, stride: usize) f32 {
            if (stride == 1 and (neon or dot_rows > 1)) {
                if (neon) return dotNeon(1, row, column, row.len)[0];
                return dotContiguous(row, column);
            }
            var acc: Dot = .{ .column = column, .stride = stride };
            for (0..row.len / block_bytes) |i| {
                const block = row[i * block_bytes ..][0..block_bytes];
                decode(block, scale(block), &acc);
            }
            return acc.sum;
        }

        const Bytes = @Vector(16, u8);
        const Codes = @Vector(16, i8);
        // Decode in logical groups of 16 for strict SIMD products and
        // batched columns. Q4_0 and Q8_0 also reuse this unpacker for SDOT.
        inline fn codes16(block: *const Block, part: usize) Codes {
            switch (dtype) {
                .Q8_0 => {
                    const bytes: Bytes = block[2 + part * 16 ..][0..16].*;
                    return @bitCast(bytes);
                },
                .Q4_0 => {
                    const bytes: Bytes = block[2..18].*;
                    const nibbles = (bytes >> @splat(@intCast(4 * part))) & @as(Bytes, @splat(15));
                    return @as(Codes, @intCast(nibbles)) - @as(Codes, @splat(8));
                },
                .Q6_K => {
                    const half = part / 8;
                    const group = part / 2 % 4;
                    const start = (part % 2) * 16;
                    const ql: Bytes = block[half * 64 + (group % 2) * 32 + start ..][0..16].*;
                    const qh: Bytes = block[128 + half * 32 + start ..][0..16].*;
                    const lo = (ql >> @splat(@intCast((group / 2) * 4))) & @as(Bytes, @splat(15));
                    const hi = (qh >> @splat(@intCast(group * 2))) & @as(Bytes, @splat(3));
                    return @as(Codes, @intCast(lo | (hi << @splat(4)))) - @as(Codes, @splat(32));
                },
                else => unreachable,
            }
        }

        inline fn factor16(block: *const Block, part: usize) f32 {
            return if (dtype == .Q6_K) scale(block) * signed(block[192 + part]) else scale(block);
        }

        /// Each lane is a different RHS column. No reassociation or conversion
        /// of activations: this is bit-compatible with dotColumnUnchecked.
        pub fn dotColumnsUnchecked(comptime lanes: usize, row: []const u8, rhs: []const f32, stride: usize) @Vector(lanes, f32) {
            @setFloatMode(.strict);
            const V = @Vector(lanes, f32);
            const Wide = @Vector(16, f32);
            var sum: V = @splat(0);
            for (0..row.len / block_bytes) |i| {
                const block = row[i * block_bytes ..][0..block_bytes];
                for (0..block_len / 16) |part| {
                    const values = @as(Wide, @splat(factor16(block, part))) * @as(Wide, @floatFromInt(codes16(block, part)));
                    const k = i * block_len + part * 16;
                    inline for (0..16) |j| {
                        const x: V = rhs[(k + j) * stride ..][0..lanes].*;
                        sum += @as(V, @splat(values[j])) * x;
                    }
                }
            }
            return sum;
        }

        // Two stages of NEON byte zips turn four contiguous loads into
        // four chunks of four columns each, in row order within a column.
        inline fn interleave(v: [4]Bytes) [4]Bytes {
            const lo = @Vector(16, i32){ 0, -1, 1, -2, 2, -3, 3, -4, 4, -5, 5, -6, 6, -7, 7, -8 };
            const hi = @Vector(16, i32){ 8, -9, 9, -10, 10, -11, 11, -12, 12, -13, 13, -14, 14, -15, 15, -16 };
            const ac0 = @shuffle(u8, v[0], v[2], lo);
            const ac1 = @shuffle(u8, v[0], v[2], hi);
            const bd0 = @shuffle(u8, v[1], v[3], lo);
            const bd1 = @shuffle(u8, v[1], v[3], hi);
            return .{
                @shuffle(u8, ac0, bd0, lo), @shuffle(u8, ac0, bd0, hi),
                @shuffle(u8, ac1, bd1, lo), @shuffle(u8, ac1, bd1, hi),
            };
        }

        // Four rows share each RHS value. For a single row, vectorize just
        // the products. Both paths add one column at a time, never horizontally.
        fn dotNeon(comptime n: usize, rows: []const u8, column: []const f32, row_stride: usize) [n]f32 {
            @setFloatMode(.strict);
            const Vec = @Vector(n, f32);
            var sums: Vec = @splat(0);
            for (0..row_stride / block_bytes) |i| {
                const base = i * block_bytes;
                // Q6_K alone has a different scale for every 16 codes.
                if (dtype == .Q6_K) {
                    var blocks: [n]*const Block = undefined;
                    inline for (0..n) |r| blocks[r] = rows[r * row_stride + base ..][0..block_bytes];
                    const x = column[i * block_len ..][0..block_len];
                    for (0..block_len / 16) |part| addQ6NeonPart(n, blocks, x, part, &sums);
                    continue;
                }
                var d: Vec = undefined;
                inline for (0..n) |r| d[r] = scale(rows[r * row_stride + base ..][0..block_bytes]);
                inline for (0..2) |half| {
                    // Q4 reuses the same 16 bytes for the high nibbles.
                    const offset = base + 2 + half * 16 % (block_bytes - 2);
                    var data: [n]Bytes = undefined;
                    inline for (0..n) |r| data[r] = rows[r * row_stride + offset ..][0..16].*;
                    const chunks = if (n == 4) interleave(data) else data;
                    inline for (chunks, 0..) |bytes, group| {
                        const col = i * block_len + half * 16 + group * (16 / n);
                        const codes: Codes = switch (dtype) {
                            .Q8_0 => @bitCast(bytes),
                            .Q4_0 => @as(Codes, @intCast((bytes >> @splat(half * 4)) & @as(Bytes, @splat(15)))) - @as(Codes, @splat(8)),
                            else => unreachable,
                        };
                        if (n == 1) {
                            const Wide = @Vector(16, f32);
                            const x: Wide = column[col..][0..16].*;
                            const products = @as(Wide, @splat(d[0])) * @as(Wide, @floatFromInt(codes)) * x;
                            inline for (0..16) |j| sums[0] += products[j];
                        } else {
                            inline for (0..4) |j| {
                                const vals: Vec = @floatFromInt(std.simd.extract(codes, j * 4, 4));
                                sums += d * vals * @as(Vec, @splat(column[col + j]));
                            }
                        }
                    }
                }
            }
            return sums;
        }

        inline fn addQ6NeonPart(comptime n: usize, blocks: [n]*const Block, column: *const [block_len]f32, part: usize, sums: *@Vector(n, f32)) void {
            @setFloatMode(.strict);
            const Vec = @Vector(n, f32);
            var d: Vec = undefined;
            var data: [n]Bytes = undefined;
            inline for (0..n) |r| {
                d[r] = factor16(blocks[r], part);
                data[r] = @bitCast(codes16(blocks[r], part));
            }
            const chunks = if (n == 4) interleave(data) else data;
            inline for (chunks, 0..) |bytes, group| {
                const col = part * 16 + group * (16 / n);
                const codes: Codes = @bitCast(bytes);
                if (n == 1) {
                    const Wide = @Vector(16, f32);
                    const x: Wide = column[col..][0..16].*;
                    const products = @as(Wide, @splat(d[0])) * @as(Wide, @floatFromInt(codes)) * x;
                    inline for (0..16) |j| sums.*[0] += products[j];
                } else {
                    inline for (0..4) |j| {
                        const vals: Vec = @floatFromInt(std.simd.extract(codes, j * 4, 4));
                        sums.* += d * vals * @as(Vec, @splat(column[col + j]));
                    }
                }
            }
        }

        // A byte in each lane holds either a signed Q8 code or a pair
        // of Q4 codes from columns 16 apart. Sign-extend before converting.
        inline fn unpack(words: Words, comptime byte: usize, comptime col: usize) Floats {
            const Ints = @Vector(dot_rows, i32);
            const codes: Ints = switch (dtype) {
                .Q8_0 => @as(Ints, @bitCast(words << @splat(24 - 8 * byte))) >> @splat(24),
                .Q4_0 => blk: {
                    const shift = 8 * byte + 4 * (col / 16);
                    const nibbles = (words >> @splat(shift)) & @as(Words, @splat(15));
                    break :blk @as(Ints, @intCast(nibbles)) - @as(Ints, @splat(8));
                },
                else => unreachable,
            };
            return @floatFromInt(codes);
        }

        // For a single row, vectorize the products but add in column order.
        fn dotContiguous(row: []const u8, column: []const f32) f32 {
            @setFloatMode(.strict);
            var sum: f32 = 0;
            for (0..row.len / block_bytes) |i| {
                const block = row[i * block_bytes ..][0..block_bytes];
                const d: Floats = @splat(scale(block));
                inline for (0..block_len / dot_rows) |group| {
                    const col = group * dot_rows;
                    const offset = 2 + col % (block_bytes - 2);
                    const bytes: @Vector(dot_rows, u8) = block[offset..][0..dot_rows].*;
                    const x: Floats = column[i * block_len + col ..][0..dot_rows].*;
                    const products = d * unpack(@intCast(bytes), 0, col) * x;
                    inline for (0..dot_rows) |lane| sum += products[lane];
                }
            }
            return sum;
        }

        /// Internal matvec kernel for dot_rows complete, consecutive rows.
        /// Each lane owns one row, so the addition chain is identical to Dot.
        pub fn dotRowsUnchecked(rows: []const u8, column: []const f32, row_stride: usize) [dot_rows]f32 {
            @setFloatMode(.strict);
            if (neon and dot_rows == 4) return dotNeon(4, rows, column, row_stride);
            var sums: Floats = @splat(0);
            for (0..row_stride / block_bytes) |i| {
                const base = i * block_bytes;
                var d: Floats = undefined;
                inline for (0..dot_rows) |lane| {
                    d[lane] = scale(rows[lane * row_stride + base ..][0..block_bytes]);
                }
                // Gather four adjacent bytes per row at a time, never an
                // aligned word or a read past the end of the packed codes.
                inline for (0..block_len / 4) |group| {
                    const col = group * 4;
                    const offset = 2 + col % (block_bytes - 2);
                    var words: Words = undefined;
                    inline for (0..dot_rows) |lane| {
                        const start = lane * row_stride + base + offset;
                        words[lane] = std.mem.readInt(u32, rows[start..][0..4], .little);
                    }
                    inline for (0..4) |byte| {
                        const x: Floats = @splat(column[i * block_len + col + byte]);
                        sums += d * unpack(words, byte, col) * x;
                    }
                }
            }
            return sums;
        }

        /// A decode token or the final 1–3 tokens of a prefill. Here each
        /// result lane owns a weight row rather than a token. The two SDOTs
        /// per row produce four partial integer sums; three ADDPs reduce
        /// all four rows into one vector before the float conversion.
        pub fn dotTail4(comptime tokens: usize, rows: []const u8, stride: usize, input: []const Activation) [tokens]Float4 {
            if (dtype != .Q4_0 and dtype != .Q8_0)
                @compileError("dotTail4 requires one weight scale per 32 codes");
            if (tokens == 0 or tokens > 3) @compileError("expected one to three tail tokens");
            @setFloatMode(.strict);
            const blocks = stride / block_bytes;
            std.debug.assert(input.len == tokens * blocks);
            var sums: [tokens]Float4 = @splat(@splat(0));
            for (0..blocks) |i| {
                var scales: @Vector(4, f16) = undefined;
                var block: [4]*const Block = undefined;
                inline for (0..4) |r| {
                    block[r] = rows[r * stride + i * block_bytes ..][0..block_bytes];
                    scales[r] = @bitCast(std.mem.readInt(u16, block[r][0..2], .little));
                }
                const d: Float4 = @floatCast(scales);
                var acc: [tokens][4]Int4 = @splat(@splat(@splat(0)));
                inline for (0..2) |half| {
                    inline for (0..4) |r| {
                        const weights = codes16(block[r], half);
                        inline for (0..tokens) |t| {
                            acc[t][r] = dot16(acc[t][r], input[t * blocks + i].codes[half], weights);
                        }
                    }
                }
                inline for (0..tokens) |t| {
                    const a = acc[t];
                    const dots = pairSum(pairSum(a[0], a[1]), pairSum(a[2], a[3]));
                    const factor = d * @as(Float4, @splat(input[t * blocks + i].d));
                    sums[t] += @as(Float4, @floatFromInt(dots)) * factor;
                }
            }
            return sums;
        }

        /// Q4_0/Q8_0 only: one 32-code weight block per activation block.
        /// Apply both scales after the integer reduction, identically for
        /// decode, prefill and partial row groups.
        pub fn dotPacked(comptime single: bool, comptime nr: usize, rows: []const u8, stride: usize, input: []const (if (single) Activation else Quartet)) [nr]Float4 {
            if (dtype != .Q4_0 and dtype != .Q8_0)
                @compileError("dotPacked requires Q4_0 or Q8_0 weights with one scale per 32 codes");
            @setFloatMode(.strict);
            var sums: [nr]Float4 = @splat(@splat(0));
            for (input, 0..) |*x, i| {
                var block: [nr]*const Block = undefined;
                var scales: [nr]f32 = undefined;
                inline for (0..nr) |r| {
                    block[r] = rows[r * stride + i * block_bytes ..][0..block_bytes];
                    scales[r] = scale(block[r]);
                }
                var acc: [nr]Int4 = @splat(@splat(0));
                inline for (0..2) |half| {
                    var weights: [nr]Codes = undefined;
                    inline for (0..nr) |r| weights[r] = codes16(block[r], half);
                    if (single) {
                        inline for (0..nr) |r| acc[r] = dot16(acc[r], x.codes[half], weights[r]);
                    } else {
                        inline for (0..4) |lane| {
                            const codes = x.codes[half * 4 + lane];
                            inline for (0..nr) |r| acc[r] = dotLane(lane, acc[r], codes, weights[r]);
                        }
                    }
                }
                inline for (0..nr) |r| {
                    const d = scales[r];
                    if (single) {
                        sums[r][0] += @as(f32, @floatFromInt(@reduce(.Add, acc[r]))) * (d * x.d);
                    } else {
                        sums[r] += @as(Float4, @floatFromInt(acc[r])) * (@as(Float4, @splat(d)) * x.d);
                    }
                }
            }
            return sums;
        }

        fn scale(block: *const Block) f32 {
            const bits = std.mem.readInt(u16, block[scale_offset..][0..2], .little);
            return @floatCast(@as(f16, @bitCast(bits)));
        }

        fn decode(block: *const Block, d: f32, sink: anytype) void {
            @setFloatMode(.strict);
            switch (dtype) {
                .Q8_0 => for (block[2..]) |code| sink.put(d * signed(code)),
                .Q4_0 => {
                    // The low nibbles are columns 0..15, the high ones 16..31.
                    inline for (.{ 0, 4 }) |shift| {
                        for (block[2..]) |pair| {
                            const code: i8 = @intCast((pair >> shift) & 15);
                            sink.put(d * @as(f32, @floatFromInt(code - 8)));
                        }
                    }
                },
                .Q6_K => {
                    // Each 128-value half has four 32-lane groups sharing qh.
                    // Groups 0/2 and 1/3 share the low/high nibbles of ql.
                    for (0..2) |half| {
                        const qh = block[128 + half * 32 ..][0..32];
                        inline for (0..4) |group| {
                            const ql = block[half * 64 + (group % 2) * 32 ..][0..32];
                            for (0..2) |part| {
                                const sc = signed(block[192 + half * 8 + group * 2 + part]);
                                const factor = d * sc;
                                for (part * 16..part * 16 + 16) |lane| {
                                    const lo = (ql[lane] >> ((group / 2) * 4)) & 15;
                                    const hi = (qh[lane] >> (group * 2)) & 3;
                                    const code: i8 = @intCast(lo | (hi << 4));
                                    sink.put(factor * @as(f32, @floatFromInt(code - 32)));
                                }
                            }
                        }
                    }
                },
                else => unreachable,
            }
        }
    };
}

const Float4 = @Vector(4, f32);
const Int4 = @Vector(4, i32);
const Bytes16 = @Vector(16, i8);

inline fn pairSum(a: Int4, b: Int4) Int4 {
    return asm ("addp %[pairs].4s, %[a].4s, %[b].4s"
        : [pairs] "=w" (-> Int4),
        : [a] "w" (a),
          [b] "w" (b),
    );
}

inline fn dot16(acc: Int4, x: Bytes16, w: Bytes16) Int4 {
    return asm ("sdot %[sum].4s, %[x].16b, %[w].16b"
        : [sum] "=w" (-> Int4),
        : [_] "0" (acc),
          [x] "w" (x),
          [w] "w" (w),
    );
}

inline fn dotLane(comptime lane: usize, acc: Int4, x: Bytes16, w: Bytes16) Int4 {
    const suffix = switch (lane) {
        0 => "[0]",
        1 => "[1]",
        2 => "[2]",
        3 => "[3]",
        else => unreachable,
    };
    return asm ("sdot %[sum].4s, %[x].16b, %[w].4b" ++ suffix
        : [sum] "=w" (-> Int4),
        : [_] "0" (acc),
          [x] "w" (x),
          [w] "w" (w),
    );
}

// Match GGML's AArch64 vcvtnq_s32_f32, including negative halfway cases.
// The inputs are finite and bounded by the activation block's peak.
inline fn nearestEven(x: Float4) Int4 {
    if (has_dotprod) {
        return asm ("fcvtns %[out].4s, %[x].4s"
            : [out] "=w" (-> Int4),
            : [x] "w" (x),
        );
    }
    const floor = @floor(x);
    const lower: Int4 = @intFromFloat(floor);
    const fraction = x - floor;
    const half: Float4 = @splat(0.5);
    const ones: Int4 = @splat(1);
    const increment = @select(i32, fraction == half, lower & ones, @select(i32, fraction > half, ones, @as(Int4, @splat(0))));
    return lower + increment;
}

/// GGML Q8_0 activation rounding, only used for opted-in model projections.
/// Derive codes from the unrounded scale; apply the stored f16 scale at dot
/// time. For finite values outside binary16 range retain the f32 scale.
pub const Activation = struct {
    codes: [2]Bytes16,
    d: f32,

    pub fn pack(input: *const [32]f32) Error!Activation {
        @setFloatMode(.strict);
        // Absolute IEEE-754 bit patterns are ordered as unsigned integers.
        // A NaN or infinity therefore wins the same reduction as the peak.
        const U = @Vector(4, u32);
        var maximum: U = @splat(0);
        inline for (0..8) |i| {
            const x: Float4 = input[i * 4 ..][0..4].*;
            maximum = @max(maximum, @as(U, @bitCast(x)) & @as(U, @splat(0x7fff_ffff)));
        }
        const peak: f32 = @bitCast(@reduce(.Max, maximum));
        if (!std.math.isFinite(peak)) return error.NonFinite;
        if (peak == 0) return .{ .codes = @splat(@splat(0)), .d = 0 };
        const d = peak / 127;
        const rounded: f32 = @floatCast(@as(f16, @floatCast(d)));
        const inverse = 1.0 / d;
        var result: Activation = .{ .codes = undefined, .d = if (rounded != 0 and std.math.isFinite(rounded)) rounded else d };
        inline for (0..2) |h| {
            var codes: [16]i8 = undefined;
            inline for (0..4) |j| {
                const x: Float4 = input[h * 16 + j * 4 ..][0..4].*;
                const scaled = if (std.math.isFinite(inverse)) x * @as(Float4, @splat(inverse)) else (x / @as(Float4, @splat(peak))) * @as(Float4, @splat(127));
                codes[j * 4 ..][0..4].* = @as(@Vector(4, i8), @intCast(nearestEven(scaled)));
            }
            result.codes[h] = codes;
        }
        return result;
    }
};

test "Q8 activations quantize from the unrounded scale and reject exceptional lanes" {
    var x: [32]f32 = @splat(0);
    const zero = try Activation.pack(&x);
    try std.testing.expectEqual(0.0, zero.d);
    x[3] = 0.25;
    x[7] = -1;
    x[21] = -0.5;
    x[31] = 1;
    const block = try Activation.pack(&x);
    try std.testing.expectEqual(@as(f32, @floatCast(@as(f16, 1.0 / 127.0))), block.d);
    try std.testing.expectEqual(32, block.codes[0][3]);
    try std.testing.expectEqual(-127, block.codes[0][7]);
    try std.testing.expectEqual(-64, block.codes[1][5]);
    try std.testing.expectEqual(127, block.codes[1][15]);
    for ([_]f32{ std.math.nan(f32), -std.math.inf(f32) }) |bad| {
        x[12] = bad;
        try std.testing.expectError(error.NonFinite, Activation.pack(&x));
    }
}

test "Q8 activation halfway codes round to even for both signs" {
    var input: [32]f32 = @splat(0);
    input[31] = 127; // unit scale, so the halfway values are exactly representable
    const values = [_]f32{ 0.5, 1.5, 2.5, 3.5, 126.5, 2.49, 2.51 };
    const expected = [_]i8{ 0, 2, 2, 4, 126, 2, 3 };
    for (values, 0..) |value, i| {
        input[i] = value;
        input[16 + i] = -value;
    }
    const block = try Activation.pack(&input);
    inline for (expected, 0..) |code, i| {
        try std.testing.expectEqual(code, block.codes[0][i]);
        try std.testing.expectEqual(-code, block.codes[1][i]);
    }
}

/// Interleave four tokens in 4-byte lanes for the by-element form of SDOT.
/// Missing tokens in the last quartet are zero; callers store only real lanes.
pub const Quartet = struct {
    codes: [8]Bytes16,
    d: Float4,

    pub fn pack(input: []const f32, stride: usize, count: usize) Error!Quartet {
        var result: Quartet = undefined;
        var blocks: [4]Activation = undefined;
        inline for (0..4) |t| {
            blocks[t] = if (t < count) try Activation.pack(input[t * stride ..][0..32]) else .{ .codes = @splat(@splat(0)), .d = 0 };
            result.d[t] = blocks[t].d;
        }
        inline for (0..2) |half| {
            const a: Int4 = @bitCast(blocks[0].codes[half]);
            const b: Int4 = @bitCast(blocks[1].codes[half]);
            const c: Int4 = @bitCast(blocks[2].codes[half]);
            const e: Int4 = @bitCast(blocks[3].codes[half]);
            const ac0 = @shuffle(i32, a, c, Int4{ 0, -1, 1, -2 });
            const ac1 = @shuffle(i32, a, c, Int4{ 2, -3, 3, -4 });
            const be0 = @shuffle(i32, b, e, Int4{ 0, -1, 1, -2 });
            const be1 = @shuffle(i32, b, e, Int4{ 2, -3, 3, -4 });
            result.codes[half * 4] = @bitCast(@shuffle(i32, ac0, be0, Int4{ 0, -1, 1, -2 }));
            result.codes[half * 4 + 1] = @bitCast(@shuffle(i32, ac0, be0, Int4{ 2, -3, 3, -4 }));
            result.codes[half * 4 + 2] = @bitCast(@shuffle(i32, ac1, be1, Int4{ 0, -1, 1, -2 }));
            result.codes[half * 4 + 3] = @bitCast(@shuffle(i32, ac1, be1, Int4{ 2, -3, 3, -4 }));
        }
        return result;
    }
};

test "Q4_0 decodes every nibble pair in low-half then high-half order" {
    const Q4 = Layout(.Q4_0);
    var storage: [1 + 16 * 18]u8 align(4) = undefined;
    const row = storage[1..];
    var expected: [512]f32 = undefined;
    for (0..16) |high| {
        const block = row[high * 18 ..][0..18];
        block[0] = 0;
        block[1] = 0x3c;
        for (0..16) |low| {
            block[2 + low] = @intCast(high * 16 + low);
            expected[high * 32 + low] = @as(f32, @floatFromInt(low)) - 8;
            expected[high * 32 + 16 + low] = @as(f32, @floatFromInt(high)) - 8;
        }
    }
    var decoded: [512]f32 = undefined;
    try Q4.dequantize(row, &decoded);
    try std.testing.expectEqualSlices(f32, &expected, &decoded);
    const ones: [512]f32 = @splat(1);
    try std.testing.expectEqual(-256.0, try Q4.dot(row, &ones));
}

test "Q6_K separates ql nibbles, qh bit pairs and all sixteen signed scales" {
    const Q6 = Layout(.Q6_K);
    var storage: [211]u8 align(4) = undefined;
    const row = storage[1..];
    @memset(row[0..32], 0xf0);
    @memset(row[32..64], 0x21);
    @memset(row[64..96], 0x0f);
    @memset(row[96..128], 0x43);
    @memset(row[128..160], 0xe4);
    @memset(row[160..192], 0x1b);
    const scales = [_]i8{ 1, -2, 3, -4, 5, -6, 7, -8, -128, 127, 0, 9, 10, 11, -12, -13 };
    @memcpy(row[192..208], std.mem.asBytes(&scales));
    row[208] = 0;
    row[209] = 0xb8; // -0.5
    // Signed codes per group: -32, -15, 15, 18, 31, 3, -16, -28.
    const values = [_]f32{ 16, -32, 22.5, -30, -37.5, 45, -63, 72, 1984, -1968.5, 0, -13.5, 80, 88, -168, -182 };
    var expected: [256]f32 = undefined;
    for (values, 0..) |value, i| @memset(expected[i * 16 ..][0..16], value);
    // Perturb individual lanes, one in each half, to expose permutations.
    row[7] = 0x0f;
    expected[7] = 8.5;
    expected[71] = 0;
    row[160 + 9] = 0xe4;
    expected[137] = -1088;
    expected[201] = 0;
    expected[233] = 120;
    var decoded: [256]f32 = undefined;
    try Q6.dequantize(row, &decoded);
    try std.testing.expectEqualSlices(f32, &expected, &decoded);
    var input: [256]f32 = @splat(0);
    input[7] = 2;
    input[137] = -1;
    input[233] = 3;
    try std.testing.expectEqual(1465.0, try Q6.dot(row, &input));
}

test "row codecs require exactly the complete blocks for a nonempty logical row" {
    inline for (.{ Layout(.Q4_0), Layout(.Q6_K), Layout(.Q8_0) }) |Q| {
        const row: [Q.block_bytes + 1]u8 = @splat(0);
        var values: [Q.block_len]f32 = @splat(7);
        try std.testing.expectError(error.InvalidShape, Q.dot(&.{}, &.{}));
        try std.testing.expectError(error.InvalidShape, Q.dot(row[0..Q.block_bytes], values[1..]));
        try std.testing.expectError(error.InvalidShape, Q.dot(row[2..], &values));
        try std.testing.expectError(error.InvalidShape, Q.dequantize(&row, &values));
        try std.testing.expectError(error.InvalidShape, Q.dequantize(row[2..], &values));
        try std.testing.expectEqual(7.0, values[0]);
    }
    const max = std.math.maxInt(usize);
    try std.testing.expectError(error.Overflow, Layout(.Q8_0).rowBytes(max - max % 32));
}
