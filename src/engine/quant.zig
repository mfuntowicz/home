//! GGML row codecs. Read directly from borrowed, possibly unaligned
//! GGUF bytes. Both consumers see weights in logical column order, not the
//! order of the packed codes, so a dot needs no dequantized row buffer.
const std = @import("std");
const DataType = @import("tensor.zig").DataType;

// Bound simultaneous row streams to one vector of independent sums.
const cpu = @import("builtin").cpu;
const neon = cpu.arch == .aarch64 and cpu.has(.aarch64, .neon);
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
        pub const dot_rows: usize = if (dtype == .Q6_K or simd_width < 4) 1 else simd_width;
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
            if (dot_rows > 1 and stride == 1) {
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
