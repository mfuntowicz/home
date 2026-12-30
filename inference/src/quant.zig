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
    return disjointBytes(std.mem.sliceAsBytes(output), input);
}

fn disjointBytes(output: []const u8, input: []const u8) error{AliasedOutput}!void {
    const a = @intFromPtr(output.ptr);
    const b = @intFromPtr(input.ptr);
    const overlap = if (a <= b) b - a < output.len else a - b < input.len;
    if (overlap) return error.AliasedOutput;
}

pub fn expandedQ4Bytes(len: usize) Error!usize {
    const bytes = Layout(.Q4_0).block_bytes;
    if (len == 0 or len % bytes != 0) return error.InvalidShape;
    return std.math.mul(usize, len / bytes, Layout(.Q8_0).block_bytes);
}

/// Store exactly the signed codes consumed by Q4 dotBatch in Q8_0 blocks.
/// Copy the scale bits, including signed zeros and exceptional values; the
/// product still checks finiteness. Neither span needs any alignment.
pub fn expandQ4_0(weights: []const u8, output: []u8) Error!void {
    const Q4 = Layout(.Q4_0);
    const Q8 = Layout(.Q8_0);
    if (output.len != try expandedQ4Bytes(weights.len)) return error.InvalidShape;
    try disjointBytes(output, weights);
    for (0..weights.len / Q4.block_bytes) |i| {
        const src = weights[i * Q4.block_bytes ..][0..Q4.block_bytes];
        const dst = output[i * Q8.block_bytes ..][0..Q8.block_bytes];
        const codes = Q4.weightCodes(src, false);
        dst[0..2].* = src[0..2].*;
        dst[2..18].* = @bitCast(codes[0]);
        dst[18..34].* = @bitCast(codes[1]);
    }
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
        // batched columns. SDOT consumes both halves of a block together.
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
                .Q6_K => return q6Unsigned(block, part) - @as(Codes, @splat(32)),
                else => unreachable,
            }
        }

        // Groups 0/2 and 1/3 share a ql vector; all four share qh.
        // Keep the zero point separate so decode can fold it into the RHS.
        inline fn q6Unsigned(block: *const Block, part: usize) Codes {
            const half = part / 8;
            const group = part / 2 % 4;
            const start = (part % 2) * 16;
            const ql: Bytes = block[half * 64 + (group % 2) * 32 + start ..][0..16].*;
            const qh: Bytes = block[128 + half * 32 + start ..][0..16].*;
            const lo = (ql >> @splat(@intCast((group / 2) * 4))) & @as(Bytes, @splat(15));
            const hi = (qh >> @splat(@intCast(group * 2))) & @as(Bytes, @splat(3));
            return @bitCast(lo | (hi << @splat(4)));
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

        // GGUF scales and payloads need only byte alignment. Q4's first
        // 16 columns are the low nibbles, the next 16 the high nibbles of
        // the SAME load. Decode folds their -8 offset into the activation.
        inline fn weightCodes(block: *const Block, comptime folded: bool) [2]Codes {
            switch (dtype) {
                .Q8_0 => return .{ codes16(block, 0), codes16(block, 1) },
                .Q4_0 => {
                    const bytes: Bytes = block[2..18].*;
                    const low: Codes = @bitCast(bytes & @as(Bytes, @splat(15)));
                    const high: Codes = @bitCast(bytes >> @splat(4));
                    const offset: Codes = @splat(if (folded) 0 else 8);
                    return .{ low - offset, high - offset };
                },
                else => unreachable,
            }
        }

        inline fn weightScale(block: *const Block) f16 {
            return @bitCast(std.mem.readInt(u16, block[0..2], .little));
        }

        // Continue a stream into the corresponding row of the next tile,
        // not an already active row of this tile. The borrowed slice can end
        // at any row, including in the middle of the next tile.
        inline fn prefetchRows(comptime nr: usize, rows: []const u8, stride: usize, base: usize, comptime distance: usize) void {
            const ahead = base + @min(distance, stride);
            const span = (nr - 1) * stride;
            const target = if (ahead < stride) ahead else ahead + span;
            const lines = if (dtype == .Q6_K) 4 else 1;
            if (target < rows.len - span - (lines - 1) * 64) {
                inline for (0..nr) |r| {
                    inline for (0..lines) |line| @prefetch(&rows[target + r * stride + 64 * line], .{ .locality = 0 });
                }
            }
        }

        // The same ql byte feeds two SDOTs, 64 columns apart. Align
        // the two qh fields to bits 0:1 and 4:5, then insert a nibble
        // in each direction. Both codes stay unsigned for x.offset.
        inline fn q6DecodeDots(block: *const Block, half: usize, x: *const [2]DecodePair) Int4 {
            const sc: @Vector(8, i8) = @bitCast(block[192 + 8 * half ..][0..8].*);
            var partial: [2][2]Int4 = undefined;
            inline for (0..2) |group| {
                var acc: [2][2]Int4 = undefined;
                inline for (0..2) |part| {
                    const ql: Bytes = block[half * 64 + group * 32 + part * 16 ..][0..16].*;
                    const qh: Bytes = block[128 + half * 32 + part * 16 ..][0..16].*;
                    const hi = qh >> @splat(2 * group);
                    const upper = asm ("sri %[w].16b, %[ql].16b, #4"
                        : [w] "=w" (-> Codes),
                        : [_] "0" (hi & @as(Bytes, @splat(0x3f))),
                          [ql] "w" (ql),
                    );
                    const lower = asm ("sli %[w].16b, %[qh].16b, #4"
                        : [w] "=w" (-> Codes),
                        : [_] "0" (ql),
                          [qh] "w" (hi & @as(Bytes, @splat(3))),
                    );
                    acc[0][part] = dot16(@splat(0), x[0].codes[group][part], lower);
                    acc[1][part] = dot16(@splat(0), x[1].codes[group][part], upper);
                }
                inline for (0..2) |p| partial[p][group] = pairSum(acc[p][0], acc[p][1]);
            }
            var weighted: [2]Int4 = undefined;
            inline for (0..2) |p| {
                const dots = pairSum(partial[p][0], partial[p][1]) + x[p].offset;
                weighted[p] = dots * @as(Int4, @intCast(std.simd.extract(sc, p * 4, 4)));
            }
            // Even 32 * 127 * 128 * 32 is below 2^24.
            return pairSum(weighted[0], weighted[1]);
        }

        // Eight independent 16-code SDOTs per half. ADDP first reduces
        // within each signed subscale; only after the integer multiplies
        // may adjacent subscales share their 32-code activation scale.
        fn dotDecodeQ6(comptime nr: usize, rows: []const u8, stride: usize, pairs: []const DecodePair) @Vector(nr, f32) {
            @setFloatMode(.strict);
            std.debug.assert(pairs.len == 4 * (stride / block_bytes));
            var sums: [nr]f32 = @splat(0);
            for (0..stride / block_bytes) |i| {
                const base = i * block_bytes;
                prefetchRows(nr, rows, stride, base, 2 * block_bytes);
                var blocks: [nr]*const Block = undefined;
                var scales: [nr]f32 = undefined;
                inline for (0..nr) |r| {
                    blocks[r] = rows[r * stride + base ..][0..block_bytes];
                    scales[r] = scale(blocks[r]);
                }
                for (0..2) |half| {
                    const x = pairs[4 * i + 2 * half ..][0..2];
                    const dx = @shuffle(f32, x[0].d, x[1].d, Int4{ 0, 2, -1, -3 });
                    // Reuse a half's activations across rows, but reduce its
                    // eight dots before unpacking the next row's codes.
                    inline for (blocks, 0..) |block, r| {
                        const dots = q6DecodeDots(block, half, x);
                        const products = @as(Float4, @floatFromInt(dots)) * (@as(Float4, @splat(scales[r])) * dx);
                        inline for (0..4) |j| sums[r] += products[j];
                    }
                }
            }
            return sums;
        }

        // Two sequential streams, two successive blocks per stream.
        // [row0 k, row1 k, row0 k+1, row1 k+1] lets FCVTL, ADDP and the
        // scale products run four-wide, but keeps the two FADDs in order.
        inline fn addDecodePair(comptime nr: usize, rows: []const u8, stride: usize, x: *const DecodePair, initial: @Vector(nr, f32)) @Vector(nr, f32) {
            @setFloatMode(.strict);
            var scales: @Vector(2 * nr, f16) = undefined;
            var weights: [2][nr][2]Codes = undefined;
            inline for (0..2) |k| {
                inline for (0..nr) |r| {
                    const block = rows[r * stride + k * block_bytes ..][0..block_bytes];
                    scales[k * nr + r] = weightScale(block);
                    weights[k][r] = weightCodes(block, true);
                }
            }
            // Issue all four independent low halves before extending
            // their chains. Both rows consume the same RHS register.
            var acc: [2 * nr]Int4 = @splat(@splat(0));
            inline for (0..2) |h| {
                inline for (0..2) |k| {
                    const codes = x.codes[k][h];
                    inline for (0..nr) |r| {
                        const j = k * nr + r;
                        acc[j] = dot16(acc[j], codes, weights[k][r][h]);
                    }
                }
            }
            const lanes = @Vector(2, i32){ 0, 2 };
            var dots = reduceDots(2 * nr, acc);
            if (dtype == .Q4_0) dots += if (nr == 2) x.offset else @shuffle(i32, x.offset, undefined, lanes);
            const d = if (nr == 2) x.d else @shuffle(f32, x.d, undefined, lanes);
            const F = @Vector(2 * nr, f32);
            const products = @as(F, @floatFromInt(dots)) * (@as(F, @floatCast(scales)) * d);
            var sums = initial;
            sums += std.simd.extract(products, 0, nr);
            sums += std.simd.extract(products, nr, nr);
            return sums;
        }

        // Four consecutive Q8 blocks advance each row stream by 136 bytes.
        // Keep both pairs' integer dots independent, but add in K order.
        inline fn streamQ8(comptime stride: usize, comptime ahead: ?usize, rows: []const u8, pairs: []const DecodePair, initial: @Vector(2, f32)) @Vector(2, f32) {
            var sums = initial;
            for (0..pairs.len / 2) |i| {
                const base = i * 4 * block_bytes;
                if (ahead) |offset| {
                    inline for (0..2) |r| {
                        const target = base + offset + r * stride;
                        @prefetch(&rows[target], .{ .locality = 0 });
                        @prefetch(&rows[target + 64], .{ .locality = 0 });
                    }
                }
                inline for (0..2) |p| {
                    sums = addDecodePair(2, rows[base + p * 2 * block_bytes ..], stride, &pairs[2 * i + p], sums);
                }
            }
            return sums;
        }

        /// Fixed-width two-row decode. Split at the point where both
        /// prefetches advance to the next row pair: no wrap in the K loop.
        pub fn dotDecodeQ8(comptime k: usize, rows: []const u8, pairs: *const [k / 64]DecodePair) @Vector(2, f32) {
            if (dtype != .Q8_0 or (k != 2048 and k != 7680)) @compileError("expected a fixed-width Q8 decode");
            const stride = k / block_len * block_bytes;
            const lead = 16; // 32 blocks, or 17 cache lines per stream.
            const split = pairs.len - lead;
            const distance = lead * 2 * block_bytes;
            const sums = streamQ8(stride, distance, rows, pairs[0..split], @splat(0));
            const tail = rows[split * 2 * block_bytes ..];
            // The very last pair may have only one or no rows after it.
            if (rows.len >= 3 * stride + distance)
                return streamQ8(stride, stride + distance, tail, pairs[split..], sums);
            return streamQ8(stride, null, tail, pairs[split..], sums);
        }

        pub fn dotDecode(comptime nr: usize, rows: []const u8, stride: usize, pairs: []const DecodePair, last: []const Activation) @Vector(nr, f32) {
            @setFloatMode(.strict);
            if (nr != 1 and nr != 2) @compileError("expected one or two decode rows");
            if (dtype == .Q6_K) {
                std.debug.assert(last.len == 0);
                return dotDecodeQ6(nr, rows, stride, pairs);
            }
            std.debug.assert(last.len <= 1 and stride == (2 * pairs.len + last.len) * block_bytes);
            const V = @Vector(nr, f32);
            var sums: V = @splat(0);
            for (pairs, 0..) |*x, i| {
                const base = i * (2 * block_bytes);
                // 11–15 lines per stream; Q4 consumes fewer bytes per pair.
                prefetchRows(nr, rows, stride, base, (if (dtype == .Q4_0) 40 else 28) * block_bytes);
                sums = addDecodePair(nr, rows[base..], stride, x, sums);
            }
            if (last.len != 0) {
                // An odd final block is not padded: even the very last
                // tensor row may end immediately after its codes.
                const end = rows[stride - block_bytes ..];
                const odd = dotPacked(true, nr, end, stride, last);
                inline for (0..nr) |r| sums[r] += odd[r][0];
            }
            return sums;
        }

        fn Sums(comptime nr: usize, comptime tokens: usize) type {
            return struct {
                groups: [tokens / 4][nr]Float4 = @splat(@splat(@splat(0))),
                tail: [tokens % 4]@Vector(nr, f32) = @splat(@splat(0)),
            };
        }

        fn dotBatchQ6(comptime nr: usize, comptime tokens: usize, rows: []const u8, stride: usize, input: []const Quartet, tail: []const Activation) Sums(nr, tokens) {
            @setFloatMode(.strict);
            const groups = tokens / 4;
            const blocks = 8 * (stride / block_bytes);
            std.debug.assert(input.len == groups * blocks and tail.len == (tokens % 4) * blocks);
            var sums: Sums(nr, tokens) = .{};
            for (0..stride / block_bytes) |i| {
                prefetchRows(nr, rows, stride, i * block_bytes, block_bytes);
                inline for (0..nr) |r| {
                    const block = rows[r * stride + i * block_bytes ..][0..block_bytes];
                    const d = scale(block);
                    for (0..8) |g| {
                        const k = 8 * i + g;
                        const w = [2]Codes{ codes16(block, 2 * g), codes16(block, 2 * g + 1) };
                        const a: i32 = @as(i8, @bitCast(block[192 + 2 * g]));
                        const b: i32 = @as(i8, @bitCast(block[193 + 2 * g]));
                        inline for (0..groups) |q| {
                            const x = &input[k * groups + q];
                            var lo: Int4 = @splat(0);
                            var hi: Int4 = @splat(0);
                            inline for (0..4) |j| {
                                lo = dotLane(j, lo, x.codes[j], w[0]);
                                hi = dotLane(j, hi, x.codes[4 + j], w[1]);
                            }
                            const dots = lo * @as(Int4, @splat(a)) + hi * @as(Int4, @splat(b));
                            sums.groups[q][r] += @as(Float4, @floatFromInt(dots)) * (@as(Float4, @splat(d)) * x.d);
                        }
                        inline for (0..tokens % 4) |t| {
                            const x = &tail[t * blocks + k];
                            const lo = @reduce(.Add, dot16(@splat(0), x.codes[0], w[0]));
                            const hi = @reduce(.Add, dot16(@splat(0), x.codes[1], w[1]));
                            sums.tail[t][r] += @as(f32, @floatFromInt(lo * a + hi * b)) * (d * x.d);
                        }
                    }
                }
            }
            return sums;
        }

        /// A single pass over each weight row. Quartets are contiguous
        /// within a K block (SDOT lanes are tokens); the remaining 1–3
        /// activation streams use full-vector SDOTs (result lanes are rows).
        /// Both forms convert only the final integer dot and round the scale
        /// product, scaled dot and running sum separately, just like decode.
        pub fn dotBatch(comptime nr: usize, comptime tokens: usize, rows: []const u8, stride: usize, input: []const Quartet, tail: []const Activation) Sums(nr, tokens) {
            @setFloatMode(.strict);
            if (dtype == .Q6_K) return dotBatchQ6(nr, tokens, rows, stride, input, tail);
            const groups = tokens / 4;
            const remaining = tokens % 4;
            const blocks = if (groups != 0) input.len / groups else tail.len / remaining;
            std.debug.assert(input.len == groups * blocks and tail.len == remaining * blocks);
            const V = @Vector(nr, f32);
            var sums: Sums(nr, tokens) = .{};
            for (0..blocks) |i| {
                // Cover roughly the same number of SDOTs at every tile width.
                const lookahead = @max(1, @min(16, 192 / (nr * tokens)));
                prefetchRows(nr, rows, stride, i * block_bytes, lookahead * block_bytes);
                var scales: @Vector(nr, f16) = undefined;
                var w: [nr][2]Codes = undefined;
                inline for (0..nr) |r| {
                    const block = rows[r * stride + i * block_bytes ..][0..block_bytes];
                    scales[r] = weightScale(block);
                    w[r] = weightCodes(block, false);
                }
                const d: V = @floatCast(scales);
                // Interleave quartets by lane, not by entire dot. In a 4x9
                // tile this exposes eight independent SDOT chains and reuses
                // each weight lane for both quartets before advancing.
                var dots: [groups][nr]Int4 = @splat(@splat(@splat(0)));
                inline for (0..8) |j| {
                    inline for (0..groups) |g| {
                        const codes = input[i * groups + g].codes[j];
                        inline for (0..nr) |r| dots[g][r] = dotLane(j % 4, dots[g][r], codes, w[r][j / 4]);
                    }
                }
                inline for (0..groups) |g| {
                    const x = &input[i * groups + g];
                    inline for (0..nr) |r| {
                        const factor = @as(Float4, @splat(d[r])) * x.d;
                        sums.groups[g][r] += @as(Float4, @floatFromInt(dots[g][r])) * factor;
                    }
                }
                inline for (0..remaining) |t| {
                    const x = &tail[t * blocks + i];
                    var acc: [nr]Int4 = undefined;
                    inline for (0..nr) |r| {
                        const lo = dot16(@splat(0), x.codes[0], w[r][0]);
                        acc[r] = dot16(lo, x.codes[1], w[r][1]);
                    }
                    const factor = d * @as(V, @splat(x.d));
                    sums.tail[t] += @as(V, @floatFromInt(reduceDots(nr, acc))) * factor;
                }
            }
            return sums;
        }

        pub fn dotTail4(comptime tokens: usize, rows: []const u8, stride: usize, input: []const Activation) [tokens]Float4 {
            if (tokens == 0 or tokens > 3) @compileError("expected one to three tail tokens");
            std.debug.assert(input.len == tokens * (stride / block_bytes));
            return dotBatch(4, tokens, rows, stride, &.{}, input).tail;
        }

        /// A single quartet, or a single token in lane zero of each row.
        pub fn dotPacked(comptime single: bool, comptime nr: usize, rows: []const u8, stride: usize, input: []const (if (single) Activation else Quartet)) [nr]Float4 {
            if (!single) return dotBatch(nr, 4, rows, stride, input, &.{}).groups[0];
            const dots = dotBatch(nr, 1, rows, stride, &.{}, input).tail[0];
            var sums: [nr]Float4 = @splat(@splat(0));
            inline for (0..nr) |r| sums[r][0] = dots[r];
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

inline fn reduceDots(comptime n: usize, acc: [n]Int4) @Vector(n, i32) {
    if (n == 4) return pairSum(pairSum(acc[0], acc[1]), pairSum(acc[2], acc[3]));
    var dots: @Vector(n, i32) = undefined;
    inline for (0..n) |i| dots[i] = @reduce(.Add, acc[i]);
    return dots;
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
    // FCVTNS is baseline Armv8-A NEON, independent of SDOT.
    if (neon and @import("builtin").zig_backend != .stage2_c) {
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

/// Two activation blocks, laid out for a 2-row × 2-block decode tile.
/// For Q4, sum((nibble - 8) * x) = sum(nibble * x) - 8 * sum(x).
/// Q6_K needs a distinct -32 * sum(x) per 16 codes, before subscaling.
/// Fold both corrections at bind time; all terms fit exactly in i32.
pub const DecodePair = struct {
    codes: [2][2]Bytes16,
    d: Float4,
    offset: Int4,

    fn correction(x: *const Activation) i32 {
        const Wide = @Vector(16, i16);
        const total: i32 = @reduce(.Add, @as(Wide, @intCast(x.codes[0])) + @as(Wide, @intCast(x.codes[1])));
        return -8 * total;
    }

    fn q6Correction(x: Bytes16) i32 {
        return -32 * @as(i32, @reduce(.Add, @as(@Vector(16, i16), @intCast(x))));
    }

    pub fn pack(input: *const [64]f32, dtype: DataType) Error!DecodePair {
        const a = try Activation.pack(input[0..32]);
        const b = try Activation.pack(input[32..64]);
        return .{
            .codes = .{ a.codes, b.codes },
            .d = .{ a.d, a.d, b.d, b.d },
            .offset = switch (dtype) {
                .Q4_0 => blk: {
                    const ca = correction(&a);
                    const cb = correction(&b);
                    break :blk .{ ca, ca, cb, cb };
                },
                .Q6_K => .{ q6Correction(a.codes[0]), q6Correction(a.codes[1]), q6Correction(b.codes[0]), q6Correction(b.codes[1]) },
                .Q8_0 => undefined,
                else => unreachable,
            },
        };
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
        var codes: [4][2]Bytes16 = undefined;
        inline for (0..4) |t| {
            const block: Activation = if (t < count) try Activation.pack(input[t * stride ..][0..32]) else .{ .codes = @splat(@splat(0)), .d = 0 };
            result.d[t] = block.d;
            codes[t] = block.codes;
        }
        result.codes = interleaveCodes(codes);
        return result;
    }

    // Transpose four independent streams in 4-byte lanes. For activations
    // the streams are tokens, for the immutable prefill layout they are rows.
    inline fn interleaveCodes(codes: [4][2]Bytes16) [8]Bytes16 {
        var result: [8]Bytes16 = undefined;
        inline for (0..2) |half| {
            const a: Int4 = @bitCast(codes[0][half]);
            const b: Int4 = @bitCast(codes[1][half]);
            const c: Int4 = @bitCast(codes[2][half]);
            const e: Int4 = @bitCast(codes[3][half]);
            const ac0 = @shuffle(i32, a, c, Int4{ 0, -1, 1, -2 });
            const ac1 = @shuffle(i32, a, c, Int4{ 2, -3, 3, -4 });
            const be0 = @shuffle(i32, b, e, Int4{ 0, -1, 1, -2 });
            const be1 = @shuffle(i32, b, e, Int4{ 2, -3, 3, -4 });
            result[half * 4] = @bitCast(@shuffle(i32, ac0, be0, Int4{ 0, -1, 1, -2 }));
            result[half * 4 + 1] = @bitCast(@shuffle(i32, ac0, be0, Int4{ 2, -3, 3, -4 }));
            result[half * 4 + 2] = @bitCast(@shuffle(i32, ac1, be1, Int4{ 0, -1, 1, -2 }));
            result[half * 4 + 3] = @bitCast(@shuffle(i32, ac1, be1, Int4{ 2, -3, 3, -4 }));
        }
        return result;
    }
};

/// One four-row panel per CPU prefill stream. First all [K/32][4] f16
/// scales, then [K/32][8][4 rows][4 codes]. Each code vector is aligned
/// on the text graph, with no gaps or scale loads in the code stream.
pub const Prefill = struct {
    pub const rows = 4;
    pub const tokens = 8;
    pub const full_tokens = 16;
    const scale_bytes = rows * 2;
    const code_bytes = rows * 32;

    pub fn byteLen(dtype: DataType, k: usize, len: usize) Error!usize {
        const stride = switch (dtype) {
            inline .Q4_0, .Q8_0 => |kind| try Layout(kind).rowBytes(k),
            else => return error.InvalidShape,
        };
        if (len == 0 or len % stride != 0) return error.InvalidShape;
        // The divisor is at least 18, so rounding up cannot wrap.
        const panels = (len / stride + rows - 1) / rows;
        return std.math.mul(usize, panels * rows, try Layout(.Q8_0).rowBytes(k));
    }

    pub fn pack(dtype: DataType, k: usize, weights: []const u8, output: []u8) Error!void {
        if (output.len != try byteLen(dtype, k, weights.len)) return error.InvalidShape;
        try disjointBytes(output, weights);
        switch (dtype) {
            inline .Q4_0, .Q8_0 => |kind| packChecked(kind, k, weights, output),
            else => unreachable,
        }
    }

    fn packChecked(comptime dtype: DataType, k: usize, weights: []const u8, output: []u8) void {
        const Q = Layout(dtype);
        const blocks = k / Q.block_len;
        const stride = blocks * Q.block_bytes;
        const m = weights.len / stride;
        const panel_bytes = blocks * (scale_bytes + code_bytes);
        for (0..output.len / panel_bytes) |p| {
            const panel = output[p * panel_bytes ..][0..panel_bytes];
            const codes = panel[blocks * scale_bytes ..];
            for (0..blocks) |i| {
                var vectors: [rows][2]Bytes16 = undefined;
                inline for (0..rows) |r| {
                    const row = p * rows + r;
                    const scale = panel[i * scale_bytes + r * 2 ..][0..2];
                    if (row < m) {
                        const src = weights[row * stride + i * Q.block_bytes ..][0..Q.block_bytes];
                        scale.* = src[0..2].*;
                        vectors[r] = Q.weightCodes(src, false);
                    } else {
                        scale.* = .{ 0, 0 };
                        vectors[r] = @splat(@splat(0));
                    }
                }
                codes[i * code_bytes ..][0..code_bytes].* = @bitCast(Quartet.interleaveCodes(vectors));
            }
        }
    }

    // Keep an entire four-row panel block in v16..v23 while four successive
    // quartets update disjoint sums v0..v15. Each SDOT consumes one transposed
    // weight vector and one activation lane; result lanes are output rows.
    fn fourDots(comptime w: []const u8, comptime x: []const u8) []const u8 {
        return "sdot v24.4s, " ++ w ++ ".16b, " ++ x ++ ".4b[0]\n" ++
            "sdot v25.4s, " ++ w ++ ".16b, " ++ x ++ ".4b[1]\n" ++
            "sdot v26.4s, " ++ w ++ ".16b, " ++ x ++ ".4b[2]\n" ++
            "sdot v27.4s, " ++ w ++ ".16b, " ++ x ++ ".4b[3]\n";
    }

    fn addQuartet(comptime out: [4][]const u8) []const u8 {
        // v24..v27: four independent dot chains, then converted products.
        // v28/v29: pairs of activation vectors, then two scale products.
        // v30: shared row scales. v31: this quartet's activation scales.
        const start =
            \\ldp q28, q29, [x9]
            \\movi v24.4s, #0
            \\movi v25.4s, #0
            \\movi v26.4s, #0
            \\movi v27.4s, #0
            \\ldr q31, [x9, #128]
        ;
        // As in dotBatch, round weight_scale * activation_scale, then
        // converted_dot * factor, then the running sum. Never contract.
        const products =
            \\add x9, x9, #144
            \\fmul v28.4s, v30.4s, v31.s[0]
            \\fmul v29.4s, v30.4s, v31.s[1]
            \\scvtf v24.4s, v24.4s
            \\scvtf v25.4s, v25.4s
            \\scvtf v26.4s, v26.4s
            \\scvtf v27.4s, v27.4s
            \\fmul v24.4s, v24.4s, v28.4s
            \\fmul v25.4s, v25.4s, v29.4s
            \\fmul v28.4s, v30.4s, v31.s[2]
            \\fmul v29.4s, v30.4s, v31.s[3]
        ;
        return start ++ "\n" ++
            fourDots("v16", "v28") ++ fourDots("v17", "v29") ++
            "ldp q28, q29, [x9, #32]\n" ++
            fourDots("v18", "v28") ++ fourDots("v19", "v29") ++
            "ldp q28, q29, [x9, #64]\n" ++
            fourDots("v20", "v28") ++ fourDots("v21", "v29") ++
            "ldp q28, q29, [x9, #96]\n" ++
            fourDots("v22", "v28") ++ fourDots("v23", "v29") ++
            products ++ "\n" ++
            "fadd " ++ out[0] ++ ".4s, " ++ out[0] ++ ".4s, v24.4s\n" ++
            "fadd " ++ out[1] ++ ".4s, " ++ out[1] ++ ".4s, v25.4s\n" ++
            "fmul v26.4s, v26.4s, v28.4s\n" ++
            "fmul v27.4s, v27.4s, v29.4s\n" ++
            "fadd " ++ out[2] ++ ".4s, " ++ out[2] ++ ".4s, v26.4s\n" ++
            "fadd " ++ out[3] ++ ".4s, " ++ out[3] ++ ".4s, v27.4s\n";
    }

    // All 32 NEON registers are live, so own the K loop to avoid spilling
    // weights or sums. x9 walks quartets, x10 walks code blocks, x11 walks
    // f16 row scales, x12 counts remaining K blocks including this one.
    const fullStart =
        \\mov x9, %[activations]
        \\mov x10, %[codes]
        \\mov x11, %[scales]
        \\mov x12, %[blocks]
        \\movi v0.4s, #0
        \\movi v1.4s, #0
        \\movi v2.4s, #0
        \\movi v3.4s, #0
        \\movi v4.4s, #0
        \\movi v5.4s, #0
        \\movi v6.4s, #0
        \\movi v7.4s, #0
        \\movi v8.4s, #0
        \\movi v9.4s, #0
        \\movi v10.4s, #0
        \\movi v11.4s, #0
        \\movi v12.4s, #0
        \\movi v13.4s, #0
        \\movi v14.4s, #0
        \\movi v15.4s, #0
        \\1:
        \\ldp q16, q17, [x10]
        \\ldp q18, q19, [x10, #32]
        \\ldr d30, [x11], #8
        \\ldp q20, q21, [x10, #64]
        \\ldp q22, q23, [x10, #96]
        \\fcvtl v30.4s, v30.4h
        \\cmp x12, #2
        \\b.ls 2f
        \\prfm pldl1strm, [x10, #256]
        \\prfm pldl1strm, [x10, #320]
        \\2:
        \\add x10, x10, #128
    ;
    const fullEnd =
        \\sub x12, x12, #1
        \\cbnz x12, 1b
        \\stp q0, q1, [%[out]]
        \\stp q2, q3, [%[out], #32]
        \\stp q4, q5, [%[out], #64]
        \\stp q6, q7, [%[out], #96]
        \\stp q8, q9, [%[out], #128]
        \\stp q10, q11, [%[out], #160]
        \\stp q12, q13, [%[out], #192]
        \\stp q14, q15, [%[out], #224]
    ;
    const fullLoop = fullStart ++ "\n" ++
        addQuartet(.{ "v0", "v1", "v2", "v3" }) ++
        addQuartet(.{ "v4", "v5", "v6", "v7" }) ++
        addQuartet(.{ "v8", "v9", "v10", "v11" }) ++
        addQuartet(.{ "v12", "v13", "v14", "v15" }) ++ fullEnd;

    /// One validated, nonempty panel and four contiguous quartets per block.
    /// Write only local sums; the caller checks finiteness and row tails.
    pub inline fn dotFullUnchecked(panel: []const u8, input: []const Quartet) [full_tokens]Float4 {
        comptime {
            std.debug.assert(@sizeOf(Quartet) == 144 and @offsetOf(Quartet, "codes") == 0 and @offsetOf(Quartet, "d") == 128);
        }
        const blocks = panel.len / (scale_bytes + code_bytes);
        std.debug.assert(blocks != 0 and input.len == blocks * 4);
        var result: [full_tokens]Float4 = undefined;
        asm volatile (fullLoop
            :
            : [activations] "r" (input.ptr),
              [codes] "r" (panel[blocks * scale_bytes ..].ptr),
              [scales] "r" (panel.ptr),
              [blocks] "r" (blocks),
              [out] "r" (&result),
            : .{
              .memory = true,
              .nzcv = true,
              .x9 = true,
              .x10 = true,
              .x11 = true,
              .x12 = true,
              .v0 = true,
              .v1 = true,
              .v2 = true,
              .v3 = true,
              .v4 = true,
              .v5 = true,
              .v6 = true,
              .v7 = true,
              .v8 = true,
              .v9 = true,
              .v10 = true,
              .v11 = true,
              .v12 = true,
              .v13 = true,
              .v14 = true,
              .v15 = true,
              .v16 = true,
              .v17 = true,
              .v18 = true,
              .v19 = true,
              .v20 = true,
              .v21 = true,
              .v22 = true,
              .v23 = true,
              .v24 = true,
              .v25 = true,
              .v26 = true,
              .v27 = true,
              .v28 = true,
              .v29 = true,
              .v30 = true,
              .v31 = true,
            });
        return result;
    }

    /// Partial tiles use up to eight independent SDOT chains, including
    /// token-major activation tails. Vector lanes are always output rows.
    pub inline fn dot(comptime n: usize, comptime first: usize, panel: []const u8, input: []const Quartet, tail: []const Activation) [@min(tokens, n - first)]Float4 {
        @setFloatMode(.strict);
        const count: usize = @min(tokens, n - first);
        const groups: usize = count / 4;
        const blocks = panel.len / (scale_bytes + code_bytes);
        const codes = panel[blocks * scale_bytes ..];
        var sums: [count]Float4 = @splat(@splat(0));
        for (0..blocks) |i| {
            const w: *align(1) const [8]Bytes16 = @ptrCast(codes[i * code_bytes ..][0..code_bytes]);
            const start = i * (n / 4) + first / 4;
            var dots: [count]Int4 = @splat(@splat(0));
            inline for (0..8) |j| {
                const chunk = w[j];
                inline for (0..groups) |g| {
                    const x = input[start + g].codes[j];
                    inline for (0..4) |lane| {
                        const t = 4 * g + lane;
                        dots[t] = dotLane(lane, dots[t], chunk, x);
                    }
                }
                inline for (0..count % 4) |t| {
                    const lane = groups * 4 + t;
                    dots[lane] = dotLane(j % 4, dots[lane], chunk, tail[t * blocks + i].codes[j / 4]);
                }
            }
            const scales: @Vector(rows, f16) = @bitCast(panel[i * scale_bytes ..][0..scale_bytes].*);
            const d: Float4 = @floatCast(scales);
            inline for (0..count) |t| {
                const dx = if (t < groups * 4) input[start + t / 4].d[t % 4] else tail[(t % 4) * blocks + i].d;
                const factor = d * @as(Float4, @splat(dx));
                sums[t] += @as(Float4, @floatFromInt(dots[t])) * factor;
            }
        }
        return sums;
    }
};

test "blocked prefill preserves GGUF row scales, signed chunk order and a partial panel" {
    const k = 64;
    const m = 5;
    const Q4 = Layout(.Q4_0);
    const Q8 = Layout(.Q8_0);
    var compact: [m * 2 * Q4.block_bytes]u8 = undefined;
    for (&compact, 0..) |*b, i| b.* = @truncate(13 * i + i / 7);
    var expanded: [m * 2 * Q8.block_bytes]u8 = undefined;
    try expandQ4_0(&compact, &expanded);
    var storage: [1 + 8 * 2 * Q8.block_bytes]u8 align(4) = undefined;
    const dst = storage[1..];
    try std.testing.expectError(error.InvalidShape, Prefill.pack(.Q4_0, k, compact[1..], dst));
    try std.testing.expectError(error.InvalidShape, Prefill.pack(.Q4_0, k, &compact, dst[1..]));
    try std.testing.expectError(error.AliasedOutput, Prefill.pack(.Q4_0, k, storage[0..compact.len], dst));
    inline for (.{ DataType.Q4_0, DataType.Q8_0 }) |dtype| {
        try Prefill.pack(dtype, k, if (dtype == .Q4_0) &compact else &expanded, dst);
        for (0..8) |r| {
            const panel = dst[r / 4 * 8 * Q8.block_bytes ..];
            for (0..2) |i| {
                const zero: [Q8.block_bytes]u8 = @splat(0);
                const block = if (r < m) expanded[(r * 2 + i) * Q8.block_bytes ..][0..Q8.block_bytes] else &zero;
                try std.testing.expectEqualSlices(u8, block[0..2], panel[i * 8 + r % 4 * 2 ..][0..2]);
                for (0..8) |j| {
                    const offset = 16 + i * 128 + j * 16 + r % 4 * 4;
                    try std.testing.expectEqualSlices(u8, block[2 + j * 4 ..][0..4], panel[offset..][0..4]);
                }
            }
        }
    }
}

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

    const Q8 = Layout(.Q8_0);
    var expanded: [1 + 16 * Q8.block_bytes]u8 align(4) = undefined;
    try expandQ4_0(row, expanded[1..]);
    try Q8.dequantize(expanded[1..], &decoded);
    try std.testing.expectEqualSlices(f32, &expected, &decoded);
}

test "Q4 expansion preserves scale bits and rejects partial or overlapping blocks before writing" {
    const Q4 = Layout(.Q4_0);
    const Q8 = Layout(.Q8_0);
    var src: [2 * Q4.block_bytes]u8 = @splat(0);
    std.mem.writeInt(u16, src[0..2], 0x8000, .little);
    std.mem.writeInt(u16, src[Q4.block_bytes..][0..2], 0x7d55, .little);
    var dst: [2 * Q8.block_bytes]u8 = @splat(7);
    try std.testing.expectError(error.InvalidShape, expandQ4_0(src[1..], &dst));
    try std.testing.expectError(error.InvalidShape, expandQ4_0(&src, dst[1..]));
    try std.testing.expectError(error.AliasedOutput, expandQ4_0(dst[0..Q4.block_bytes], dst[1..][0..Q8.block_bytes]));
    try std.testing.expect(std.mem.allEqual(u8, &dst, 7));
    try expandQ4_0(&src, &dst);
    try std.testing.expectEqualSlices(u8, src[0..2], dst[0..2]);
    try std.testing.expectEqualSlices(u8, src[Q4.block_bytes..][0..2], dst[Q8.block_bytes..][0..2]);
    const max = std.math.maxInt(usize);
    try std.testing.expectError(error.Overflow, expandedQ4Bytes(max - max % Q4.block_bytes));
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
