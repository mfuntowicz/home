//! Storage layout only. Recognizing a GGML wire type does not imply a kernel
//! or backend can execute it.
const std = @import("std");

pub const max_rank = 4;
pub const Error = error{ UnknownTensorType, InvalidShape, IncompleteBlock, InvalidAlignment, Overflow };

/// GGML on-disk IDs, not the GGUF `general.file_type` quantization presets.
/// Removed and backend-specific repacked formats are deliberately not aliases.
pub const DataType = enum(u32) {
    F32 = 0,
    F16 = 1,
    Q4_0 = 2,
    Q4_1 = 3,
    Q5_0 = 6,
    Q5_1 = 7,
    Q8_0 = 8,
    Q8_1 = 9,
    Q2_K = 10,
    Q3_K = 11,
    Q4_K = 12,
    Q5_K = 13,
    Q6_K = 14,
    Q8_K = 15,
    IQ2_XXS = 16,
    IQ2_XS = 17,
    IQ3_XXS = 18,
    IQ1_S = 19,
    IQ4_NL = 20,
    IQ3_S = 21,
    IQ2_S = 22,
    IQ4_XS = 23,
    I8 = 24,
    I16 = 25,
    I32 = 26,
    I64 = 27,
    F64 = 28,
    IQ1_M = 29,
    BF16 = 30,
    TQ1_0 = 34,
    TQ2_0 = 35,

    pub fn fromGgml(code: u32) Error!DataType {
        return std.enums.fromInt(DataType, code) orelse error.UnknownTensorType;
    }

    /// Logical elements per encoded block (one for unquantized types).
    pub fn blockSize(self: DataType) u64 {
        return switch (self) {
            .F32, .F16, .BF16, .F64, .I8, .I16, .I32, .I64 => 1,
            .Q4_0, .Q4_1, .Q5_0, .Q5_1, .Q8_0, .Q8_1, .IQ4_NL => 32,
            .Q2_K, .Q3_K, .Q4_K, .Q5_K, .Q6_K, .Q8_K, .IQ2_XXS, .IQ2_XS, .IQ3_XXS, .IQ1_S, .IQ3_S, .IQ2_S, .IQ4_XS, .IQ1_M, .TQ1_0, .TQ2_0 => 256,
        };
    }

    /// Bytes including the block's scales, minima and high bits.
    pub fn blockBytes(self: DataType) u64 {
        return switch (self) {
            .I8 => 1,
            .F16, .BF16, .I16 => 2,
            .F32, .I32 => 4,
            .F64, .I64 => 8,
            .Q4_0, .IQ4_NL => 18,
            .Q4_1 => 20,
            .Q5_0 => 22,
            .Q5_1 => 24,
            .Q8_0 => 34,
            .Q8_1 => 36,
            .Q2_K => 84,
            .Q3_K => 110,
            .Q4_K => 144,
            .Q5_K => 176,
            .Q6_K => 210,
            .Q8_K => 292,
            .IQ2_XXS, .TQ2_0 => 66,
            .IQ2_XS => 74,
            .IQ3_XXS => 98,
            .IQ1_S => 50,
            .IQ3_S => 110,
            .IQ2_S => 82,
            .IQ4_XS => 136,
            .IQ1_M => 56,
            .TQ1_0 => 54,
        };
    }

    pub fn byteSizeFor(self: DataType, elements: u64) Error!u64 {
        if (elements == 0) return error.InvalidShape;
        const block = self.blockSize();
        if (elements % block != 0) return error.IncompleteBlock;
        return std.math.mul(u64, elements / block, self.blockBytes());
    }

    /// GGML stores the fastest-varying dimension first. A block cannot
    /// straddle rows, even if the whole tensor contains an integral count.
    pub fn byteSizeForShape(self: DataType, dims: []const u64) Error!u64 {
        if (dims.len == 0 or dims.len > max_rank) return error.InvalidShape;
        if (dims[0] % self.blockSize() != 0) return error.IncompleteBlock;
        var elements: u64 = 1;
        for (dims) |dim| {
            if (dim == 0) return error.InvalidShape;
            elements = try std.math.mul(u64, elements, dim);
        }
        return self.byteSizeFor(elements);
    }
};

/// Non-owning, read-only view. Name, shape and storage all borrow from the
/// source model and expire together at its deinit. `offset` is absolute in
/// the source file; `data` excludes inter-tensor padding.
pub const TensorView = struct {
    name: []const u8,
    dims: []const u64,
    dtype: DataType,
    offset: u64,
    byte_len: u64,
    data: []const u8,
};

pub fn alignForward(offset: u64, alignment: u64) Error!u64 {
    if (alignment == 0 or !std.math.isPowerOfTwo(alignment)) return error.InvalidAlignment;
    const mask = alignment - 1;
    return (try std.math.add(u64, offset, mask)) & ~mask;
}

test "GGML wire IDs size complete blocks including quantization overhead" {
    const cases = [_][3]u32{
        .{ 0, 1, 4 },      .{ 1, 1, 2 },      .{ 2, 32, 18 },    .{ 3, 32, 20 },
        .{ 6, 32, 22 },    .{ 7, 32, 24 },    .{ 8, 32, 34 },    .{ 9, 32, 36 },
        .{ 10, 256, 84 },  .{ 11, 256, 110 }, .{ 12, 256, 144 }, .{ 13, 256, 176 },
        .{ 14, 256, 210 }, .{ 15, 256, 292 }, .{ 16, 256, 66 },  .{ 17, 256, 74 },
        .{ 18, 256, 98 },  .{ 19, 256, 50 },  .{ 20, 32, 18 },   .{ 21, 256, 110 },
        .{ 22, 256, 82 },  .{ 23, 256, 136 }, .{ 24, 1, 1 },     .{ 25, 1, 2 },
        .{ 26, 1, 4 },     .{ 27, 1, 8 },     .{ 28, 1, 8 },     .{ 29, 256, 56 },
        .{ 30, 1, 2 },     .{ 34, 256, 54 },  .{ 35, 256, 66 },
    };
    for (cases) |case| {
        const dtype = try DataType.fromGgml(case[0]);
        try std.testing.expectEqual(case[2] * 3, try dtype.byteSizeForShape(&.{ case[1], 3 }));
        if (case[1] > 1) try std.testing.expectError(error.IncompleteBlock, dtype.byteSizeFor(case[1] - 1));
    }
    try std.testing.expectError(error.UnknownTensorType, DataType.fromGgml(31));
}

test "tensor dimensions and alignment reject wraparound and split rows" {
    const testing = std.testing;
    const max = std.math.maxInt(u64);
    try testing.expectError(error.InvalidShape, DataType.F32.byteSizeFor(0));
    try testing.expectError(error.IncompleteBlock, DataType.Q4_K.byteSizeForShape(&.{ 128, 2 }));
    try testing.expectError(error.Overflow, DataType.Q4_K.byteSizeForShape(&.{ 256, max }));
    try testing.expectError(error.Overflow, DataType.F64.byteSizeFor(max / 8 + 1));
    try testing.expectEqual(64, try alignForward(33, 32));
    try testing.expectEqual(max - 31, try alignForward(max - 31, 32));
    try testing.expectError(error.Overflow, alignForward(max, 32));
    try testing.expectError(error.InvalidAlignment, alignForward(0, 0));
    try testing.expectError(error.InvalidAlignment, alignForward(8, 7));
}
