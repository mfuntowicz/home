//! One LFM3-Omni MaskGIT depth pass or one complete frame's feedback.
//! The caller owns the reveal schedule, sampling and EOS handling. No KV or
//! sampled codes carry over between passes. Only Model and Session init allocate.
const std = @import("std");
const omni = @import("lfm3_omni_config.zig");
const spec = omni.graph.depth;
const gguf = @import("gguf.zig");
const tensor = @import("tensor.zig");
const kernels = @import("kernels.zig");
const ops = @import("ops.zig");
const workers = @import("threadpool.zig");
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
    const projected: [codebooks]f32 = @splat(2);
    var hidden: [codebooks]f32 = undefined;
    try table.addInputs(&codes, &mask, &.{-1}, &projected, &hidden);
    try testing.expectEqual(5.0, hidden[0]);
    try testing.expect(std.mem.allEqual(f32, hidden[1..11], 1));
    try testing.expectEqual(-7.0, hidden[11]);
    var logits: [vocab_size]f32 = undefined;
    var batch: kernels.Batch(1, 32) = undefined;
    try batch.project(.{}, 1, table.book(11), &.{2}, &logits);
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
    const bank = try a.bank();
    try a.mix(&bank, 0);
    try testing.expectApproxEqAbs(1.0, a.attended[0], 1e-6);
    try testing.expectApproxEqAbs(1.5, a.attended[3 * head_dim], 1e-6);
    try testing.expectApproxEqAbs(-0.5, a.attended[4 * head_dim], 1e-6);
    try testing.expectEqual(0.0, a.attended[5 * head_dim + 1]);
    a.query[0] = @sqrt(@as(f32, head_dim));
    a.keys[11][0] = @log(@as(f32, 11));
    try a.mix(&bank, 0);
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
    const matrix = comptime omni.tensor("embd.weight", &.{ 32, 1, 2 }, .preset);
    try testing.expectError(error.MissingTensor, loader.matrix(matrix));
    try file.tensors.put(allocator, "a.gen.code.embd.weight", .{ .dims = &.{ 32, 1, 2 }, .dtype = .Q8_0, .offset = 0, .byte_len = 68 });
    try testing.expectError(error.TensorMismatch, loader.matrix(omni.tensor("embd.weight", &.{ 32, 2 }, .preset)));
    loader.dtype = .Q4_0;
    try testing.expectError(error.TensorMismatch, loader.matrix(matrix));
    loader.dtype = .Q8_0;
    bytes[35] = 0x7c;
    try testing.expectError(error.NonFinite, loader.matrix(matrix));
    bytes[35] = 0x3c;
    _ = try loader.matrix(matrix);
    try file.tensors.put(allocator, "a.gen.wav.tfm.in_proj.bias", .{ .dims = &.{1}, .dtype = .F32, .offset = 80, .byte_len = 4 });
    try loader.checkComplete();
    try file.tensors.put(allocator, "a.gen.code.blk.0.attn_post_norm.weight", .{ .dims = &.{1}, .dtype = .F32, .offset = 96, .byte_len = 4 });
    try testing.expectError(error.TensorMismatch, loader.checkComplete());
    std.mem.writeInt(u32, bytes[96..100], 0x7fc00000, .little);
    loader.block = 0;
    try testing.expectError(error.NonFinite, loader.fixed(omni.tensor("attn_post_norm.weight", &.{1}, .fixed)));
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
    // The second pass reused the initial conditioning. It must match a cold
    // pass, and a caller mutating the same hidden buffer must not hit stale data.
    const revealed = logits;
    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    session.exec.pool = &pool;
    session.reset();
    try session.pass(&input, &codes, &mask, &logits);
    // Cover the clipped final vocabulary tile in every bank, including EOS.
    for (&revealed, &logits) |*expected, *actual| try testing.expectEqualSlices(f32, expected, actual);
    input[5] = -0.5;
    try session.pass(&input, &codes, &mask, &logits);
    try testing.expect(!std.mem.eql(f32, &revealed[0], &logits[0]));

    const frame: Codes = .{ 0, 2015, 99, 1, 47, 1500, 81, 3, 2, 101, 982, 800 };
    const eos: Codes = @splat(eos_code);
    try testing.expectError(error.AliasedOutput, session.feedback(&frame, session.storage.hidden[0..embedding_length]));
    session.exec.pool = null;
    try session.feedback(&frame, &output);
    try checkFinite(&output);
    const original = output;
    session.reset();
    session.exec.pool = &pool;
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

test "depth reset wipes cached conditioning and rejected requests leave outputs untouched" {
    var mapping: [16]u8 align(std.heap.page_size_min) = @splat(0);
    var model: Model = undefined;
    model.file.mapping = &mapping;
    var session = try Session.init(testing.allocator, &model);
    defer session.deinit();
    @memset(std.mem.asBytes(session.storage), 0x5a);
    session.storage.conditioning.model = &model;
    session.reset();
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
    try testing.expect(session.storage.conditioning.model == null);

    var input: [embedding_length]f32 = @splat(0.25);
    var codes: Codes = @splat(eos_code);
    var mask: Mask = @splat(1);
    var logits: Logits = undefined;
    for (&logits) |*row| row.* = @splat(-7);
    try testing.expectError(error.InvalidShape, session.pass(input[1..], &codes, &mask, &logits));
    try testing.expectError(error.InvalidShape, session.pass(&input, &codes, &mask, logits[1..]));
    var opaque_mask: Mask = @splat(0.5);
    try testing.expectError(error.InvalidMask, session.pass(&input, &codes, &opaque_mask, &logits));
    for (&logits) |*row| try testing.expect(std.mem.allEqual(f32, row, -7));

    var output: [embedding_length]f32 = @splat(-3);
    var invalid = codes;
    invalid[0] = -1;
    try testing.expectError(error.InvalidCode, session.feedback(&invalid, &output));
    for (output) |value| try testing.expectEqual(@as(f32, -3), value);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
}

pub const codebooks = spec.codebooks;
pub const eos_code = spec.eos_code;
pub const vocab_size = spec.vocab_size;
pub const embedding_length = spec.embedding_length;
pub const Codes = [codebooks]i32;
pub const Mask = [codebooks]f32;
pub const Logits = [codebooks][vocab_size]f32;

const width = spec.width;
const ffn_width = spec.ffn_width;
const block_count = spec.layers.len;
const heads = spec.heads;
const kv_heads = spec.kv_heads;
const head_dim = spec.head_dim;
const kv_width = spec.kv_width;
const rope: ops.Rope = .{ .n_rot = head_dim, .theta = spec.rope_theta, .layout = omni.rope_layout };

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
    .{ .key = "clip.gen.audio.attention.layer_norm_epsilon", .value = .{ .float32 = spec.norm_eps } },
};

fn validateMetadata(file: *const gguf.Model) Error!tensor.DataType {
    return omni.validateHeader(file, &required_metadata);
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

const checkFinite = ops.checkFinite;

const Matrix = struct {
    dtype: tensor.DataType,
    data: []const u8,

    // Both tables pack codebook-major rows: cb * vocab_size + code.
    fn book(self: Matrix, cb: usize) Matrix {
        const stride = self.data.len / codebooks;
        return .{ .dtype = self.dtype, .data = self.data[cb * stride ..][0..stride] };
    }

    fn rowStride(self: Matrix) usize {
        return self.data.len / (codebooks * vocab_size);
    }

    fn rowBytesAt(self: Matrix, stride: usize, cb: usize, code: i32) []const u8 {
        const index = cb * vocab_size + @as(usize, @intCast(code));
        return self.data[index * stride ..][0..stride];
    }

    fn decode(self: Matrix, bytes: []const u8, scratch: []f32) Error![]const f32 {
        switch (self.dtype) {
            .F32 => return floats(bytes),
            .Q4_0 => try kernels.dequantizeQ4_0(bytes, scratch),
            .Q8_0 => try kernels.dequantizeQ8_0(bytes, scratch),
            else => unreachable,
        }
        return scratch;
    }

    fn addInputs(self: Matrix, codes: *const Codes, mask: *const Mask, masked: []const f32, projected: []const f32, hidden: []f32) Error!void {
        @setFloatMode(.strict);
        const V = @Vector(4, f32);
        const Bits = @Vector(4, u32);
        var peak: Bits = @splat(0);
        const stride = self.rowStride();
        for (codes, mask, 0..) |code, reveal, cb| {
            const start = cb * masked.len;
            const dest = hidden[start..][0..masked.len];
            // Quantized rows can decode directly into their final slot. A
            // masked or F32 row instead reads straight from the model.
            const embedding = if (reveal == 1) try self.decode(self.rowBytesAt(stride, cb, code), dest) else masked;
            const source = projected[start..][0..masked.len];
            var i: usize = 0;
            while (dest.len - i >= 4) : (i += 4) {
                const y = @as(V, source[i..][0..4].*) + @as(V, embedding[i..][0..4].*);
                dest[i..][0..4].* = y;
                peak = @max(peak, @as(Bits, @bitCast(@abs(y))));
            }
            while (i < dest.len) : (i += 1) {
                dest[i] = source[i] + embedding[i];
                if (!std.math.isFinite(dest[i])) return error.NonFinite;
            }
        }
        if (@reduce(.Max, peak) >= 0x7f800000) return error.NonFinite;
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

    fn bind(self: *Loader, comptime recipe: omni.Tensor) Error![]const u8 {
        const dtype = recipe.dtype(self.dtype);
        var buffer: [64]u8 = undefined;
        const key = if (self.block) |i|
            std.fmt.bufPrint(&buffer, spec.prefix ++ spec.block_prefix ++ "{d}." ++ recipe.name, .{i}) catch unreachable
        else
            spec.prefix ++ recipe.name;
        const view = self.file.findTensor(key) orelse return error.MissingTensor;
        if (view.dtype != dtype or !std.mem.eql(u64, view.dims, recipe.dims)) return error.TensorMismatch;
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

    fn fixed(self: *Loader, comptime recipe: omni.Tensor) Error![]const f32 {
        if (recipe.storage != .fixed) @compileError("expected F32 tensor");
        return floats(try self.bind(recipe));
    }

    fn matrix(self: *Loader, comptime recipe: omni.Tensor) Error!Matrix {
        return .{ .dtype = recipe.dtype(self.dtype), .data = try self.bind(recipe) };
    }

    fn layer(self: *Loader, index: usize) Error!Layer {
        self.block = index;
        defer self.block = null;
        const weights = spec.block;
        return .{
            .ln1 = try self.fixed(weights.ln1),
            .q = try self.matrix(weights.attn_q),
            .k = try self.matrix(weights.attn_k),
            .v = try self.matrix(weights.attn_v),
            .q_norm = try self.fixed(weights.attn_q_norm),
            .k_norm = try self.fixed(weights.attn_k_norm),
            .attn_gate = try self.matrix(weights.attn_gate),
            .attn_out = try self.matrix(weights.attn_out),
            .ln2 = try self.fixed(weights.ln2),
            .up = try self.matrix(weights.ffn_up),
            .gate = try self.matrix(weights.ffn_gate),
            .down = try self.matrix(weights.ffn_down),
        };
    }

    fn checkComplete(self: *const Loader) Error!void {
        // Unlike the codec, the pinned depth layers have no sandwich norms.
        var count: usize = 0;
        for (self.file.tensors.keys()) |key| {
            if (std.mem.startsWith(u8, key, spec.prefix)) count += 1;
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
    phases: [spec.max_positions * (head_dim / 2)]ops.Rope.Phase,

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
        const weights = spec.weights;
        model.projection = try loader.matrix(weights.proj_in.weight);
        model.bias = try loader.fixed(weights.proj_in.bias);
        model.embd = try loader.matrix(weights.embd);
        model.out_embd = try loader.matrix(weights.out_embd);
        model.mask_embd = try loader.fixed(weights.mask_embd);
        model.output_norm = try loader.fixed(weights.output_norm);
        model.head_norm = try loader.fixed(weights.head_norm);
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

// One disjoint destination per codebook. Finish all workers before returning
// an error: the caller may immediately wipe the entire session on failure.
fn eachBook(pool: ?*workers.Pool, cancel: ?*const workers.CancelToken, job: anytype) Error!void {
    const Work = struct {
        task: @TypeOf(job),
        errors: [codebooks]?Error = @splat(null),

        fn tile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            for (begin..end) |cb| {
                self.task.run(cb) catch |err| {
                    self.errors[cb] = err;
                };
            }
        }
    };
    if (pool) |p| {
        var work: Work = .{ .task = job };
        try p.run(codebooks, 1, &work, Work.tile, cancel);
        for (work.errors) |err| if (err) |e| return e;
    } else {
        for (0..codebooks) |cb| {
            if (cancel) |token| try token.check();
            try job.run(cb);
        }
    }
}

const Attention = struct {
    keys: [codebooks][kv_width]f32,
    values: [codebooks][kv_width]f32,
    query: [codebooks * width]f32,
    gate: [codebooks * heads]f32,
    attended: [codebooks * width]f32,

    fn bank(self: *Attention) Error!ops.KVCache {
        var cache = try ops.KVCache.init(kv_heads, head_dim, @as(*[codebooks * kv_width]f32, @ptrCast(&self.keys)), @as(*[codebooks * kv_width]f32, @ptrCast(&self.values)));
        cache.next_position = codebooks;
        return cache;
    }

    // All keys participate, including later and unrevealed codebooks. The
    // reveal mask selects input embeddings; it is not an attention mask.
    fn mix(self: *Attention, cache: *const ops.KVCache, position: usize) Error!void {
        @setFloatMode(.strict);
        const scale: f32 = 1.0 / @sqrt(@as(f32, head_dim));
        var scores: [codebooks]f32 = undefined;
        const out = self.attended[position * width ..][0..width];
        try cache.attention(self.query[position * width ..][0..width], codebooks - 1, scale, null, &scores, out);
        try self.applyGate(position);
    }

    fn applyGate(self: *Attention, position: usize) Error!void {
        @setFloatMode(.strict);
        const out = self.attended[position * width ..][0..width];
        for (self.gate[position * heads ..][0..heads], 0..) |gate, h| {
            const V = @Vector(head_dim, f32);
            const row = out[h * head_dim ..][0..head_dim];
            // Attention checked all sums. The sigmoid only attenuates them.
            row.* = @as(V, row.*) * @as(V, @splat(try ops.sigmoid(gate)));
        }
    }
};

const QueryJob = struct {
    attention: *Attention,
    cache: *const ops.KVCache,
    norm: []const f32,
    table: ops.Rope.Table,

    fn run(self: QueryJob, position: usize) Error!void {
        const query = self.attention.query[position * width ..][0..width];
        try ops.rmsNorm(query, query, head_dim, self.norm);
        try rotate(query, position, self.table);
        try self.attention.mix(self.cache, position);
    }
};

const GateJob = struct {
    up: []f32,
    gate: []const f32,

    fn run(self: GateJob, cb: usize) Error!void {
        const start = cb * ffn_width;
        try ops.swiGlu(self.up[start..][0..ffn_width], self.gate[start..][0..ffn_width]);
    }
};

const HeadBatch = kernels.Batch(1, width);

fn cpuOnly(exec: kernels.Execution) bool {
    return exec.gpu_backend == null and exec.hexagonBackend() == null;
}

// CPU matvecs only read the bound activation. Split the odd-sized vocabulary
// bank across workers without packing the same hidden row for each slice.
fn projectHeads(exec: kernels.Execution, batches: *[codebooks]HeadBatch, embd: Matrix, hidden: *const [codebooks * width]f32, logits: [][vocab_size]f32) Error!void {
    const pool = if (cpuOnly(exec)) exec.pool else null;
    if (pool == null) {
        // Hexagon identifies each complete book by its original GGUF span.
        for (batches, 0..) |*batch, cb| {
            try batch.project(exec, 1, embd.book(cb), hidden[cb * width ..][0..width], &logits[cb]);
        }
        return;
    }

    var inner = exec;
    inner.pool = null;
    const first = try batches[0].bind(inner, 1, embd.dtype, hidden[0..width]);
    const Work = struct {
        const rows = 256;
        const tiles = (vocab_size + rows - 1) / rows;

        inputs: [codebooks]@TypeOf(first) = undefined,
        matrix: Matrix,
        stride: usize,
        output: [][vocab_size]f32,
        errors: [codebooks * tiles]?Error = @splat(null),

        fn tile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            const stride = self.stride;
            for (begin..end) |i| {
                const cb = i / tiles;
                const row = i % tiles * rows;
                const count = @min(rows, vocab_size - row);
                const start = (cb * vocab_size + row) * stride;
                const bank: Matrix = .{ .dtype = self.matrix.dtype, .data = self.matrix.data[start..][0 .. count * stride] };
                self.inputs[cb].project(bank, self.output[cb][row..][0..count]) catch |err| {
                    self.errors[i] = err;
                };
            }
        }
    };
    var work: Work = .{ .matrix = embd, .stride = embd.rowStride(), .output = logits };
    work.inputs[0] = first;
    for (1..codebooks) |cb| work.inputs[cb] = try batches[cb].bind(inner, 1, embd.dtype, hidden[cb * width ..][0..width]);
    try pool.?.run(work.errors.len, 1, &work, Work.tile, exec.cancel);
    for (work.errors) |err| if (err) |e| return e;
}

// Partition columns rather than books. Each worker sums in book order in
// its own small working set, without writing twelve full rows to scratch.
const FeedbackJob = struct {
    const columns = 256;
    const tiles = embedding_length / columns;
    comptime {
        std.debug.assert(embedding_length % columns == 0 and columns % 32 == 0);
    }

    embd: Matrix,
    rows: [codebooks][]const u8,
    scratch: *[embedding_length]f32,
    output: []f32,
    errors: [tiles]?Error = @splat(null),

    fn tile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        const self: *FeedbackJob = @ptrCast(@alignCast(raw));
        for (begin..end) |i| {
            self.sum(i) catch |err| {
                self.errors[i] = err;
            };
        }
    }

    fn sum(self: *FeedbackJob, index: usize) Error!void {
        @setFloatMode(.strict);
        const V = @Vector(16, f32);
        const decoded = self.scratch[index * columns ..][0..columns];
        const dest = self.output[index * columns ..][0..columns];
        @memset(dest, 0);
        const stride = self.rows[0].len / tiles;
        for (&self.rows) |row| {
            const x = try self.embd.decode(row[index * stride ..][0..stride], decoded);
            var i: usize = 0;
            while (i < columns) : (i += 16) {
                dest[i..][0..16].* = @as(V, dest[i..][0..16].*) + @as(V, x[i..][0..16].*);
            }
        }
        // Only unrestricted F32 values can overflow a twelve-row sum.
        if (self.embd.dtype == .F32) try checkFinite(dest);
    }
};

fn rotate(values: []f32, position: usize, table: ops.Rope.Table) Error!void {
    for (0..values.len / head_dim) |h| try rope.apply(values[h * head_dim ..][0..head_dim], position, table);
}

const Storage = struct {
    hidden: [codebooks * width]f32,
    normalized: [codebooks * width]f32,
    batch: kernels.Batch(codebooks, ffn_width),
    // A frame's MaskGIT passes share the same conditioning projection, not
    // the revealed IDs, KV, or layer outputs. The model pointer is the valid bit.
    conditioning: struct {
        model: ?*const Model,
        native: bool,
        input: [embedding_length]f32,
        projected: [codebooks * width]f32,
    },
    work: union {
        feedback: [embedding_length]f32,
        heads: [codebooks]HeadBatch,
        attention: Attention,
        ffn: struct { up: [codebooks * ffn_width]f32, gate: [codebooks * ffn_width]f32 },
    },

    fn canReuse(self: *const Storage, model: *const Model, exec: kernels.Execution, input: []const f32, mask: *const Mask) bool {
        const cached = &self.conditioning;
        const native = exec.model_precision == .native;
        // An entirely masked request starts a new frame. Never suppress an
        // accelerator call or its fallback reporting, even for equal inputs.
        return cpuOnly(exec) and cached.model == model and cached.native == native and
            !std.mem.allEqual(f32, mask, 0) and std.mem.eql(u8, std.mem.asBytes(&cached.input), std.mem.sliceAsBytes(input));
    }

    fn condition(self: *Storage, model: *const Model, exec: kernels.Execution, input: []const f32) Error!void {
        const cached = &self.conditioning;
        cached.model = null;
        try self.batch.project(exec, 1, model.projection, input, &cached.projected);
        try ops.add(&cached.projected, model.bias);
        if (cpuOnly(exec)) {
            @memcpy(&cached.input, input);
            cached.native = exec.model_precision == .native;
            cached.model = model;
        }
    }

    fn runLayer(self: *Storage, exec: kernels.Execution, layer: *const Layer, table: ops.Rope.Table) Error!void {
        @setFloatMode(.strict);
        try ops.rmsNorm(&self.hidden, &self.normalized, width, layer.ln1);
        self.work = .{ .attention = undefined };
        const a = &self.work.attention;
        // Finish projecting every K/V before updating any residual row.
        const norm = try self.batch.bind(exec, codebooks, layer.q.dtype, &self.normalized);
        const cache = try a.bank();
        try norm.project(layer.k, cache.keys);
        try norm.project(layer.v, cache.values);
        try norm.project(layer.q, &a.query);
        try norm.project(layer.attn_gate, &a.gate);
        try ops.rmsNorm(cache.keys, cache.keys, head_dim, layer.k_norm);
        for (&a.keys, 0..) |*key, pos| try rotate(key, pos, table);
        if (exec.hexagonBackend()) |backend| {
            // One bidirectional panel: every query sees all twelve books.
            try ops.rmsNorm(&a.query, &a.query, head_dim, layer.q_norm);
            for (0..codebooks) |pos| {
                if (exec.cancel) |cancel| try cancel.check();
                try rotate(a.query[pos * width ..][0..width], pos, table);
            }
            try backend.flash(.depth, null, &a.query, cache.keys, cache.values, &a.attended, null, exec.cancel);
            for (0..codebooks) |pos| try a.applyGate(pos);
        } else {
            try eachBook(exec.pool, exec.cancel, QueryJob{ .attention = a, .cache = &cache, .norm = layer.q_norm, .table = table });
        }
        try self.batch.project(exec, codebooks, layer.attn_out, &a.attended, &self.normalized);
        try ops.add(&self.hidden, &self.normalized);
        try ops.rmsNorm(&self.hidden, &self.normalized, width, layer.ln2);
        if (!try kernels.hexagonFfn(exec, layer, &self.normalized, codebooks, width, ffn_width)) {
            self.work = .{ .ffn = undefined };
            const f = &self.work.ffn;
            const x = try self.batch.bind(exec, codebooks, layer.up.dtype, &self.normalized);
            try x.project(layer.up, &f.up);
            try x.project(layer.gate, &f.gate);
            try eachBook(exec.pool, exec.cancel, GateJob{ .up = &f.up, .gate = &f.gate });
            try self.batch.project(exec, codebooks, layer.down, &f.up, &self.normalized);
        }
        try ops.add(&self.hidden, &self.normalized);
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
        const storage = try allocator.create(Storage);
        storage.conditioning.model = null;
        return .{ .allocator = allocator, .model = model, .storage = storage };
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
        const s = self.storage;
        const model = self.model;
        // A byte-identical hit also reuses the successful preflight scan.
        const reuse = s.canReuse(model, self.exec, h_state, mask);
        if (!reuse) try checkFinite(h_state);
        errdefer {
            self.reset();
            std.crypto.secureZero(u8, std.mem.asBytes(output));
        }
        if (reuse) {
            if (self.exec.cancel) |cancel| try cancel.check();
        } else try s.condition(model, self.exec, h_state);
        try model.embd.addInputs(codes, mask, model.mask_embd, &s.conditioning.projected, &s.hidden);
        const table: ops.Rope.Table = .{ .first = 0, .n_rot = head_dim, .theta = rope.theta, .entries = &model.phases };
        for (&model.layers) |*layer| try s.runLayer(self.exec, layer, table);
        // Normalize four independent rows per SIMD group. The second bank
        // supplies a different weight row for each codebook.
        try ops.rmsNorm(&s.hidden, &s.hidden, width, model.output_norm);
        try ops.rmsNorm(&s.hidden, &s.hidden, width, model.head_norm);
        s.work = .{ .heads = undefined };
        try projectHeads(self.exec, &s.work.heads, model.embd, &s.hidden, logits_out);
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
        self.storage.conditioning.model = null;
        const embd = self.model.out_embd;
        const stride = embd.rowStride();
        self.storage.work = .{ .feedback = undefined };
        var job: FeedbackJob = .{ .embd = embd, .rows = undefined, .scratch = &self.storage.work.feedback, .output = out };
        for (&job.rows, codes, 0..) |*row, code, cb| row.* = embd.rowBytesAt(stride, cb, code);
        const pool = if (embd.dtype == .F32) null else self.exec.pool;
        if (pool) |p| {
            try p.run(FeedbackJob.tiles, 1, &job, FeedbackJob.tile, self.exec.cancel);
        } else try workers.runSerial(FeedbackJob.tiles, 1, &job, FeedbackJob.tile, self.exec.cancel);
        for (job.errors) |err| if (err) |e| return e;
        if (self.exec.cancel) |cancel| try cancel.check();
    }
};
