//! One LFM3-Omni MaskGIT depth pass or one complete frame's feedback.
//! The caller owns the reveal schedule, sampling and EOS handling. No KV or
//! sampled codes carry over between passes. Only Model and Session init allocate.
const std = @import("std");
const gguf = @import("gguf.zig");
const tensor = @import("tensor.zig");
const kernels = @import("kernels.zig");
const ops = @import("ops.zig");
const disjoint = @import("quant.zig").disjoint;
const Allocator = std.mem.Allocator;
const testing = std.testing;

test "depth masked slots ignore their IDs; revealed slots and logits share codebook-specific rows" {
    // One-column F32 tables make every row's contribution directly observable.
    const weights = try testing.allocator.alloc(f32, codebooks * vocab_size);
    defer testing.allocator.free(weights);
    @memset(weights, 0);
    weights[0] = 3;
    weights[eos_code] = 7;
    weights[vocab_size] = 11;
    weights[weights.len - 1] = -9;
    const table: Matrix = .{ .dtype = .F32, .data = std.mem.sliceAsBytes(weights) };
    var codes: Codes = @splat(-1);
    var mask: Mask = @splat(0);
    codes[0] = 0;
    codes[1] = 0; // A valid but unrevealed code must still use the mask embedding.
    codes[11] = eos_code;
    mask[0] = 1;
    mask[11] = 1;
    try validateCodes(&codes, &mask);
    var hidden: [codebooks]f32 = @splat(2);
    var scratch: [1]f32 = undefined;
    try table.addInputs(&codes, &mask, &.{-1}, &hidden, &scratch);
    try testing.expectEqual(5.0, hidden[0]);
    try testing.expect(std.mem.allEqual(f32, hidden[1..11], 1));
    try testing.expectEqual(-7.0, hidden[11]);
    var logits: [vocab_size]f32 = undefined;
    try table.book(11).project(.{}, &.{2}, &logits);
    try testing.expectEqual(-18.0, logits[eos_code]);
    try testing.expectEqual(0.0, logits[0]);
}

test "depth attention sees the final position from the first and gates each grouped query separately" {
    var a: Attention = undefined;
    @memset(&a.query, 0);
    @memset(&a.gate, 0);
    for (&a.keys, &a.values) |*key, *value| {
        @memset(key, 0);
        @memset(value, 0);
    }
    a.values[11][0] = 24;
    a.values[11][head_dim] = -12;
    a.gate[3] = @log(@as(f32, 3));
    try a.mix();
    try testing.expectApproxEqAbs(1.0, a.attended[0], 1e-6);
    try testing.expectApproxEqAbs(1.5, a.attended[3 * head_dim], 1e-6);
    try testing.expectApproxEqAbs(-0.5, a.attended[4 * head_dim], 1e-6);
    try testing.expectEqual(0.0, a.attended[5 * head_dim + 1]);
    a.query[0] = @sqrt(@as(f32, head_dim));
    a.keys[11][0] = @log(@as(f32, 11));
    try a.mix();
    // Final key now has half the probability mass, before the 0.5 gate.
    try testing.expectApproxEqAbs(6.0, a.attended[0], 2e-6);
}

test "depth rejects invalid or unrevealed feedback codes and malformed masks" {
    var codes: Codes = @splat(eos_code);
    var mask: Mask = @splat(1);
    try validateCodes(&codes, null);
    codes[11] = -1;
    try testing.expectError(error.InvalidCode, validateCodes(&codes, null));
    try testing.expectError(error.InvalidMask, validateCodes(&codes, &mask));
    mask[11] = 0;
    try validateCodes(&codes, &mask);
    for ([_]i32{ -2, vocab_size, std.math.maxInt(i32) }) |bad| {
        codes[11] = bad;
        try testing.expectError(error.InvalidCode, validateCodes(&codes, &mask));
        try testing.expectError(error.InvalidCode, validateCodes(&codes, null));
    }
    codes[11] = 0;
    mask[11] = 0.5;
    try testing.expectError(error.InvalidMask, validateCodes(&codes, &mask));
    mask[11] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, validateCodes(&codes, &mask));
}

test "depth metadata requires the pinned geometry, epsilon and quantization preset" {
    const allocator = testing.allocator;
    var file: gguf.Model = undefined;
    file.fields = .empty;
    defer file.fields.deinit(allocator);
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    for (required_metadata) |entry| try file.fields.put(allocator, entry.key, entry.value);
    try file.fields.put(allocator, "general.file_type", .{ .uint32 = 0 });
    try testing.expectEqual(tensor.DataType.F32, try validateMetadata(&file));
    try file.fields.put(allocator, "general.file_type", .{ .uint32 = 7 });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    try file.fields.put(allocator, "general.quantization_version", .{ .uint32 = 2 });
    try testing.expectEqual(tensor.DataType.Q8_0, try validateMetadata(&file));
    try file.fields.put(allocator, "general.file_type", .{ .uint32 = 2 });
    try testing.expectEqual(tensor.DataType.Q4_0, try validateMetadata(&file));
    try file.fields.put(allocator, "clip.gen.audio.attention.head_count_kv", .{ .uint32 = 4 });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    try file.fields.put(allocator, "clip.gen.audio.attention.head_count_kv", .{ .int32 = kv_heads });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    try file.fields.put(allocator, "clip.gen.audio.attention.head_count_kv", .{ .uint32 = kv_heads });
    try file.fields.put(allocator, "clip.gen.audio.attention.layer_norm_epsilon", .{ .float32 = std.math.nan(f32) });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
}

test "depth loader rejects flattened, mixed, nonfinite, missing and unbound tensors" {
    const allocator = testing.allocator;
    var bytes: [128]u8 align(std.heap.page_size_min) = @splat(0);
    var file: gguf.Model = undefined;
    file.mapping = &bytes;
    file.tensors = .empty;
    defer file.tensors.deinit(allocator);
    var loader: Loader = .{ .file = &file, .dtype = .Q8_0 };
    try testing.expectError(error.MissingTensor, loader.matrix("embd", &.{ 32, 1, 2 }));
    try file.tensors.put(allocator, "a.gen.code.embd.weight", .{ .dims = &.{ 32, 1, 2 }, .dtype = .Q8_0, .offset = 0, .byte_len = 68 });
    try testing.expectError(error.TensorMismatch, loader.matrix("embd", &.{ 32, 2 }));
    loader.dtype = .Q4_0;
    try testing.expectError(error.TensorMismatch, loader.matrix("embd", &.{ 32, 1, 2 }));
    loader.dtype = .Q8_0;
    bytes[35] = 0x7c;
    try testing.expectError(error.NonFinite, loader.matrix("embd", &.{ 32, 1, 2 }));
    bytes[35] = 0x3c;
    _ = try loader.matrix("embd", &.{ 32, 1, 2 });
    try file.tensors.put(allocator, "a.gen.wav.tfm.in_proj.bias", .{ .dims = &.{1}, .dtype = .F32, .offset = 80, .byte_len = 4 });
    try loader.checkComplete();
    try file.tensors.put(allocator, "a.gen.code.blk.0.attn_post_norm.weight", .{ .dims = &.{1}, .dtype = .F32, .offset = 96, .byte_len = 4 });
    try testing.expectError(error.TensorMismatch, loader.checkComplete());
    std.mem.writeInt(u32, bytes[96..100], 0x7fc00000, .little);
    loader.block = 0;
    try testing.expectError(error.NonFinite, loader.fixed("attn_post_norm.weight", &.{1}));
}

test "LFM3 depth pinned mmproj: finite logits, bidirectional reveal, feedback, reset and cancellation" {
    const path = testing.environ.getPosix("HOME_LFM3_MMPROJ") orelse return error.SkipZigTest;
    var model = try Model.init(testing.allocator, testing.io, path, .{});
    defer model.deinit();
    var counter = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    var session = try Session.init(counter.allocator(), &model);
    defer session.deinit();
    const allocations = counter.allocations;
    var input: [embedding_length]f32 = @splat(0);
    input[5] = 0.25;
    var codes: Codes = @splat(-1);
    var mask: Mask = @splat(0);
    var logits: Logits = undefined;
    var output: [embedding_length]f32 = undefined;
    try testing.expectError(error.InvalidShape, session.pass(input[1..], &codes, &mask, &logits));
    try testing.expectError(error.InvalidShape, session.pass(&input, &codes, &mask, logits[1..]));
    try testing.expectError(error.InvalidShape, session.feedback(&codes, output[1..]));
    try testing.expectError(error.InvalidCode, session.feedback(&codes, &output));
    const aliased: *[embedding_length]f32 = @ptrCast(&logits);
    try testing.expectError(error.AliasedOutput, session.pass(aliased, &codes, &mask, &logits));
    try testing.expectError(error.AliasedOutput, session.pass(session.storage.hidden[0..embedding_length], &codes, &mask, &logits));
    input[5] = std.math.inf(f32);
    try testing.expectError(error.NonFinite, session.pass(&input, &codes, &mask, &logits));
    input[5] = 0.25;
    try session.pass(&input, &codes, &mask, &logits);
    for (&logits) |*row| {
        try checkFinite(row);
        try testing.expect(!std.mem.allEqual(f32, row, 0));
    }
    const first = logits[0];
    codes[11] = eos_code;
    mask[11] = 1;
    try session.pass(&input, &codes, &mask, &logits);
    try testing.expect(!std.mem.eql(f32, &first, &logits[0]));

    const frame: Codes = .{ 0, 2015, 99, 1, 47, 1500, 81, 3, 2, 101, 982, 800 };
    const eos: Codes = @splat(eos_code);
    try testing.expectError(error.AliasedOutput, session.feedback(&frame, session.storage.hidden[0..embedding_length]));
    try session.feedback(&frame, &output);
    try checkFinite(&output);
    const original = output;
    session.reset();
    try session.feedback(&frame, &output);
    try testing.expectEqualSlices(f32, &original, &output);
    try session.feedback(&eos, &output);
    try checkFinite(&output);
    try testing.expect(!std.mem.eql(f32, &original, &output));
    // First-column sums from the twelve raw binary16 scales and signed
    // codes in out_embd, revision d508b88f. The EOS row has no codec index.
    switch (model.out_embd.dtype) {
        .Q8_0 => {
            try testing.expectApproxEqAbs(0.07037496567, original[0], 1e-7);
            try testing.expectApproxEqAbs(-0.1087243557, output[0], 1e-7);
        },
        .Q4_0 => {
            try testing.expectApproxEqAbs(0.06484985352, original[0], 1e-7);
            try testing.expectApproxEqAbs(-0.10595703125, output[0], 1e-7);
        },
        .F32 => {},
        else => unreachable,
    }
    var cancel: @import("threadpool.zig").CancelToken = .{};
    session.exec.cancel = &cancel;
    cancel.cancel();
    try testing.expectError(error.Cancelled, session.pass(&input, &codes, &mask, &logits));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&logits), 0));
    try testing.expectError(error.Cancelled, session.feedback(&frame, &output));
    try testing.expect(std.mem.allEqual(f32, &output, 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

pub const codebooks = 12;
pub const eos_code = 2016;
pub const vocab_size = eos_code + 1;
pub const embedding_length = 2048;
pub const Codes = [codebooks]i32;
pub const Mask = [codebooks]f32;
pub const Logits = [codebooks][vocab_size]f32;

const width = 1024;
const ffn_width = 2816;
const block_count = 3;
const heads = 32;
const kv_heads = 8;
const head_dim = width / heads;
const kv_width = kv_heads * head_dim;
// The pinned clip.cpp sets this directly rather than reading a GGUF key.
const rope: ops.Rope = .{ .n_rot = head_dim, .theta = 1e6, .layout = .rotate_half };

pub const Error = gguf.Error || kernels.Error || ops.Error || error{
    InvalidMetadata,
    InvalidCode,
    InvalidMask,
};

const required_metadata = [_]gguf.Entry{
    .{ .key = "general.type", .value = .{ .string = "mmproj" } },
    .{ .key = "clip.has_gen_audio_encoder", .value = .{ .boolean = true } },
    .{ .key = "clip.use_silu", .value = .{ .boolean = true } },
    .{ .key = "clip.gen.audio.projector_type", .value = .{ .string = "lfm3a_gen" } },
    .{ .key = "clip.gen.audio.projection_dim", .value = .{ .uint32 = embedding_length } },
    .{ .key = "clip.gen.audio.embedding_length", .value = .{ .uint32 = width } },
    .{ .key = "clip.gen.audio.feed_forward_length", .value = .{ .uint32 = ffn_width } },
    .{ .key = "clip.gen.audio.block_count", .value = .{ .uint32 = block_count } },
    .{ .key = "clip.gen.audio.attention.head_count", .value = .{ .uint32 = heads } },
    .{ .key = "clip.gen.audio.attention.head_count_kv", .value = .{ .uint32 = kv_heads } },
    .{ .key = "clip.gen.audio.attention.layer_norm_epsilon", .value = .{ .float32 = 1e-5 } },
};

fn validateMetadata(file: *const gguf.Model) Error!tensor.DataType {
    for (required_metadata) |entry| {
        const value = file.metadata(entry.key) orelse return error.InvalidMetadata;
        const matches = switch (entry.value) {
            .string => |s| value == .string and std.mem.eql(u8, value.string, s),
            .boolean => |b| value == .boolean and value.boolean == b,
            .uint32 => |n| value == .uint32 and value.uint32 == n,
            .float32 => |x| value == .float32 and value.float32 == x,
            else => unreachable,
        };
        if (!matches) return error.InvalidMetadata;
    }
    const preset = file.metadata("general.file_type") orelse return error.InvalidMetadata;
    if (preset != .uint32) return error.InvalidMetadata;
    if (preset.uint32 == 0) return .F32;
    const version = file.metadata("general.quantization_version") orelse return error.InvalidMetadata;
    if (version != .uint32 or version.uint32 != 2) return error.InvalidMetadata;
    return switch (preset.uint32) {
        2 => .Q4_0,
        7 => .Q8_0,
        else => error.InvalidMetadata,
    };
}

fn validateCodes(codes: *const Codes, mask: ?*const Mask) Error!void {
    for (codes, 0..) |code, cb| {
        if (code < -1 or code >= vocab_size) return error.InvalidCode;
        if (mask) |known| {
            const reveal = known[cb];
            if (!std.math.isFinite(reveal)) return error.NonFinite;
            if (reveal != 0 and (reveal != 1 or code < 0)) return error.InvalidMask;
        } else if (code < 0) return error.InvalidCode;
    }
}

fn floats(bytes: []const u8) []const f32 {
    return @alignCast(std.mem.bytesAsSlice(f32, bytes));
}

fn checkFinite(values: []const f32) Error!void {
    for (values) |value| if (!std.math.isFinite(value)) return error.NonFinite;
}

fn add(target: []f32, update: []const f32) Error!void {
    @setFloatMode(.strict);
    for (target, update) |*value, delta| {
        value.* += delta;
        if (!std.math.isFinite(value.*)) return error.NonFinite;
    }
}

const Matrix = struct {
    dtype: tensor.DataType,
    data: []const u8,

    fn project(self: Matrix, exec: kernels.Execution, input: []const f32, output: []f32) Error!void {
        return switch (self.dtype) {
            .F32 => kernels.matvecF32(exec, floats(self.data), input, output),
            .Q4_0 => kernels.matvecQ4_0(exec, self.data, input, output),
            .Q8_0 => kernels.matvecQ8_0(exec, self.data, input, output),
            else => unreachable,
        };
    }

    // Both tables pack codebook-major rows: cb * vocab_size + code.
    fn book(self: Matrix, cb: usize) Matrix {
        const stride = self.data.len / codebooks;
        return .{ .dtype = self.dtype, .data = self.data[cb * stride ..][0..stride] };
    }

    fn row(self: Matrix, code: i32, scratch: []f32) Error![]const f32 {
        const stride = self.data.len / vocab_size;
        const index: usize = @intCast(code);
        const bytes = self.data[index * stride ..][0..stride];
        switch (self.dtype) {
            .F32 => return floats(bytes),
            .Q4_0 => try kernels.dequantizeQ4_0(bytes, scratch),
            .Q8_0 => try kernels.dequantizeQ8_0(bytes, scratch),
            else => unreachable,
        }
        return scratch;
    }

    fn addInputs(self: Matrix, codes: *const Codes, mask: *const Mask, masked: []const f32, hidden: []f32, scratch: []f32) Error!void {
        for (codes, mask, 0..) |code, reveal, cb| {
            const embedding = if (reveal == 1) try self.book(cb).row(code, scratch) else masked;
            try add(hidden[cb * masked.len ..][0..masked.len], embedding);
        }
    }
};

const Layer = struct {
    ln1: []const f32,
    q: Matrix,
    k: Matrix,
    v: Matrix,
    q_norm: []const f32,
    k_norm: []const f32,
    attn_gate: Matrix,
    attn_out: Matrix,
    ln2: []const f32,
    up: Matrix,
    gate: Matrix,
    down: Matrix,
};

const Loader = struct {
    file: *const gguf.Model,
    dtype: tensor.DataType,
    block: ?usize = null,
    bound: usize = 0,

    fn bind(self: *Loader, comptime name: []const u8, dims: []const u64, dtype: tensor.DataType) Error![]const u8 {
        var buffer: [64]u8 = undefined;
        const key = if (self.block) |i|
            std.fmt.bufPrint(&buffer, "a.gen.code.blk.{d}." ++ name, .{i}) catch unreachable
        else
            "a.gen.code." ++ name;
        const view = self.file.findTensor(key) orelse return error.MissingTensor;
        if (view.dtype != dtype or !std.mem.eql(u64, view.dims, dims)) return error.TensorMismatch;
        if (dtype == .F32) {
            try checkFinite(floats(view.data));
        } else {
            // Every Q4_0/Q8_0 block starts with one binary16 scale.
            const stride: usize = @intCast(dtype.blockBytes());
            var offset: usize = 0;
            while (offset < view.data.len) : (offset += stride) {
                const scale = std.mem.readInt(u16, view.data[offset..][0..2], .little);
                if (scale & 0x7c00 == 0x7c00) return error.NonFinite;
            }
        }
        self.bound += 1;
        return view.data;
    }

    fn fixed(self: *Loader, comptime name: []const u8, dims: []const u64) Error![]const f32 {
        return floats(try self.bind(name, dims, .F32));
    }

    // Shapes are in GGUF order, contiguous input dimension first.
    fn matrix(self: *Loader, comptime name: []const u8, dims: []const u64) Error!Matrix {
        return .{ .dtype = self.dtype, .data = try self.bind(name ++ ".weight", dims, self.dtype) };
    }

    fn layer(self: *Loader, index: usize) Error!Layer {
        self.block = index;
        defer self.block = null;
        return .{
            .ln1 = try self.fixed("ln1.weight", &.{width}),
            .q = try self.matrix("attn_q", &.{ width, width }),
            .k = try self.matrix("attn_k", &.{ width, kv_width }),
            .v = try self.matrix("attn_v", &.{ width, kv_width }),
            .q_norm = try self.fixed("attn_q_norm.weight", &.{head_dim}),
            .k_norm = try self.fixed("attn_k_norm.weight", &.{head_dim}),
            .attn_gate = try self.matrix("attn_gate", &.{ width, heads }),
            .attn_out = try self.matrix("attn_out", &.{ width, width }),
            .ln2 = try self.fixed("ln2.weight", &.{width}),
            .up = try self.matrix("ffn_up", &.{ width, ffn_width }),
            .gate = try self.matrix("ffn_gate", &.{ width, ffn_width }),
            .down = try self.matrix("ffn_down", &.{ ffn_width, width }),
        };
    }

    fn checkComplete(self: *const Loader) Error!void {
        // Unlike the codec, the pinned depth layers have no sandwich norms.
        var count: usize = 0;
        for (self.file.tensors.keys()) |key| {
            if (std.mem.startsWith(u8, key, "a.gen.code.")) count += 1;
        }
        if (count != self.bound) return error.TensorMismatch;
    }
};

pub const Model = struct {
    file: gguf.Model,
    projection: Matrix,
    bias: []const f32,
    embd: Matrix,
    out_embd: Matrix,
    mask_embd: []const f32,
    layers: [block_count]Layer,
    output_norm: []const f32,
    head_norm: []const f32,
    phases: [codebooks * (head_dim / 2)]ops.Rope.Phase,

    /// Supply the immutable release's size and digest through options for activation.
    pub fn init(allocator: Allocator, io: std.Io, path: []const u8, options: gguf.LoadOptions) Error!Model {
        var checked = options;
        if (options.required_architecture) |arch| {
            if (!std.mem.eql(u8, arch, "clip")) return error.ArchitectureMismatch;
        }
        checked.required_architecture = "clip";
        var model: Model = undefined;
        model.file = try gguf.Model.load(allocator, io, path, checked);
        errdefer model.file.deinit();
        var loader: Loader = .{ .file = &model.file, .dtype = try validateMetadata(&model.file) };
        model.projection = try loader.matrix("proj_in", &.{ embedding_length, codebooks * width });
        model.bias = try loader.fixed("proj_in.bias", &.{codebooks * width});
        model.embd = try loader.matrix("embd", &.{ width, vocab_size, codebooks });
        model.out_embd = try loader.matrix("out_embd", &.{ embedding_length, codebooks * vocab_size });
        model.mask_embd = try loader.fixed("mask_embd", &.{width});
        model.output_norm = try loader.fixed("output_norm.weight", &.{width});
        model.head_norm = try loader.fixed("head_norm.weight", &.{ width, codebooks });
        for (&model.layers, 0..) |*layer, i| layer.* = try loader.layer(i);
        try loader.checkComplete();
        _ = try rope.precompute(0, &model.phases);
        return model;
    }

    pub fn deinit(self: *Model) void {
        self.file.deinit();
        self.* = undefined;
    }
};

const Attention = struct {
    keys: [codebooks][kv_width]f32,
    values: [codebooks][kv_width]f32,
    query: [width]f32,
    gate: [heads]f32,
    scores: [codebooks]f32,
    attended: [width]f32,

    // All keys participate, including later and unrevealed codebooks. The
    // reveal mask selects input embeddings; it is not an attention mask.
    fn mix(self: *Attention) Error!void {
        @setFloatMode(.strict);
        const scale: f32 = 1.0 / @sqrt(@as(f32, head_dim));
        for (self.gate, 0..) |gate, h| {
            const start = try ops.kvHead(h, heads, kv_heads) * head_dim;
            const q = self.query[h * head_dim ..][0..head_dim];
            for (&self.keys, &self.scores) |*key, *score| {
                score.* = try ops.scaledDot(q, key[start..][0..head_dim], scale);
            }
            try ops.softmax(&self.scores, &self.scores, null);
            const out = self.attended[h * head_dim ..][0..head_dim];
            @memset(out, 0);
            for (&self.values, self.scores) |*value, probability| {
                for (out, value[start..][0..head_dim]) |*y, v| y.* += probability * v;
            }
            const multiplier = try ops.sigmoid(gate);
            for (out) |*y| y.* *= multiplier;
            try checkFinite(out);
        }
    }
};

fn normalizeAndRotate(values: []f32, weight: []const f32, position: usize, table: ops.Rope.Table) Error!void {
    try ops.rmsNorm(values, values, head_dim, weight);
    for (0..values.len / head_dim) |h| try rope.apply(values[h * head_dim ..][0..head_dim], position, table);
}

const Storage = struct {
    hidden: [codebooks * width]f32,
    normalized: [codebooks * width]f32,
    work: union {
        row: [embedding_length]f32,
        attention: Attention,
        ffn: struct { up: [ffn_width]f32, gate: [ffn_width]f32 },
    },

    fn runLayer(self: *Storage, exec: kernels.Execution, layer: *const Layer, table: ops.Rope.Table) Error!void {
        @setFloatMode(.strict);
        try ops.rmsNorm(&self.hidden, &self.normalized, width, layer.ln1);
        self.work = .{ .attention = undefined };
        const a = &self.work.attention;
        // Finish projecting every K/V before updating any residual row.
        for (0..codebooks) |pos| {
            const x = self.normalized[pos * width ..][0..width];
            try layer.k.project(exec, x, &a.keys[pos]);
            try layer.v.project(exec, x, &a.values[pos]);
            try normalizeAndRotate(&a.keys[pos], layer.k_norm, pos, table);
        }
        for (0..codebooks) |pos| {
            const x = self.normalized[pos * width ..][0..width];
            try layer.q.project(exec, x, &a.query);
            try layer.attn_gate.project(exec, x, &a.gate);
            try normalizeAndRotate(&a.query, layer.q_norm, pos, table);
            try a.mix();
            try layer.attn_out.project(exec, &a.attended, x);
            try add(self.hidden[pos * width ..][0..width], x);
        }
        try ops.rmsNorm(&self.hidden, &self.normalized, width, layer.ln2);
        self.work = .{ .ffn = undefined };
        const f = &self.work.ffn;
        for (0..codebooks) |pos| {
            const x = self.normalized[pos * width ..][0..width];
            try layer.up.project(exec, x, &f.up);
            try layer.gate.project(exec, x, &f.gate);
            for (&f.up, f.gate) |*up, gate| {
                up.* *= try ops.silu(gate);
                if (!std.math.isFinite(up.*)) return error.NonFinite;
            }
            try layer.down.project(exec, &f.up, x);
            try add(self.hidden[pos * width ..][0..width], x);
        }
    }
};

pub const Session = struct {
    allocator: Allocator,
    model: *const Model,
    storage: *Storage,
    /// Optional borrowed worker pool and turn cancellation/deadline token.
    exec: kernels.Execution = .{},

    /// The model must stay at a stable address until deinit.
    pub fn init(allocator: Allocator, model: *const Model) Error!Session {
        return .{ .allocator = allocator, .model = model, .storage = try allocator.create(Storage) };
    }

    pub fn deinit(self: *Session) void {
        self.reset();
        self.allocator.destroy(self.storage);
        self.* = undefined;
    }

    pub fn reset(self: *Session) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self.storage));
    }

    fn checkInput(self: *const Session, output: []f32, input: []const u8) Error!void {
        const scratch: *[@sizeOf(Storage) / @sizeOf(f32)]f32 = @ptrCast(self.storage);
        try disjoint(scratch, input);
        try disjoint(output, input);
    }

    fn checkOutput(self: *const Session, output: []f32, codes: *const Codes) Error!void {
        try disjoint(output, std.mem.asBytes(self));
        try disjoint(output, std.mem.asBytes(self.storage));
        try disjoint(output, std.mem.asBytes(self.model));
        try disjoint(output, self.model.file.mapping);
        try self.checkInput(output, std.mem.asBytes(codes));
    }

    /// Return all 12 rows, including the EOS logit in column 2016. A zero
    /// mask hides a valid ID or the -1 sentinel; a one requires a valid ID.
    /// Invalid requests do not write. Execution errors wipe scratch and output.
    pub fn pass(self: *Session, h_state: []const f32, codes: *const Codes, mask: *const Mask, logits_out: [][vocab_size]f32) Error!void {
        if (h_state.len != embedding_length or logits_out.len != codebooks) return error.InvalidShape;
        const output: *[codebooks * vocab_size]f32 = @ptrCast(logits_out.ptr);
        try self.checkOutput(output, codes);
        try self.checkInput(output, std.mem.sliceAsBytes(h_state));
        try self.checkInput(output, std.mem.asBytes(mask));
        try validateCodes(codes, mask);
        try checkFinite(h_state);
        errdefer {
            self.reset();
            std.crypto.secureZero(u8, std.mem.asBytes(output));
        }
        const s = self.storage;
        const model = self.model;
        try model.projection.project(self.exec, h_state, &s.hidden);
        try add(&s.hidden, model.bias);
        s.work = .{ .row = undefined };
        try model.embd.addInputs(codes, mask, model.mask_embd, &s.hidden, s.work.row[0..width]);
        const table: ops.Rope.Table = .{ .first = 0, .n_rot = head_dim, .theta = rope.theta, .entries = &model.phases };
        for (&model.layers) |*layer| try s.runLayer(self.exec, layer, table);
        try ops.rmsNorm(&s.hidden, &s.hidden, width, model.output_norm);
        try ops.rmsNorm(&s.hidden, &s.hidden, width, model.head_norm);
        for (logits_out, 0..) |*row, cb| {
            try model.embd.book(cb).project(self.exec, s.hidden[cb * width ..][0..width], row);
        }
        if (self.exec.cancel) |cancel| try cancel.check();
    }

    /// Sum all twelve feedback rows in codebook order, without running the
    /// depth layers. A continuing end-of-audio frame uses twelve EOS codes.
    pub fn feedback(self: *Session, codes: *const Codes, out: []f32) Error!void {
        if (out.len != embedding_length) return error.InvalidShape;
        try self.checkOutput(out, codes);
        try validateCodes(codes, null);
        errdefer {
            self.reset();
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(out));
        }
        self.storage.work = .{ .row = undefined };
        @memset(out, 0);
        for (codes, 0..) |code, cb| {
            if (self.exec.cancel) |cancel| try cancel.check();
            const row = try self.model.out_embd.book(cb).row(code, &self.storage.work.row);
            try add(out, row);
        }
        if (self.exec.cancel) |cancel| try cancel.check();
    }
};
