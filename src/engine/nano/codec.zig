//! Decode one bounded, bidirectional NeuCodec window. The caller pins the
//! Transformers FP32 model.safetensors, not the training pytorch_model.bin.
const std = @import("std");
const safetensors = @import("../safetensors.zig");
const threadpool = @import("../threadpool.zig");
const core = @import("../ops.zig");
const Matrix = @import("matrix.zig").Matrix;
const istft = @import("istft.zig");
const ops = @import("codec_ops.zig");
const Allocator = std.mem.Allocator;
const testing = std.testing;

test "NeuCodec requires a separate complete decoder checkpoint" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const digest: [32]u8 = @splat(0);
    try testing.expectError(error.FileNotFound, Model.init(testing.allocator, testing.io, tmp.dir, digest));
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "model.safetensors", .data = "{}" });
    try testing.expectError(error.FileMismatch, Model.init(testing.allocator, testing.io, tmp.dir, digest));
}

test "NeuCodec only accepts complete windows with exactly 480 output samples per frame" {
    try checkWindow(1, 480);
    try checkWindow(96, 96 * 480);
    try testing.expectError(error.InvalidShape, checkWindow(0, 0));
    try testing.expectError(error.InvalidShape, checkWindow(97, 97 * 480));
    try testing.expectError(error.InvalidShape, checkWindow(2, 959));
    try testing.expectError(error.InvalidShape, checkWindow(2, 961));
}

test "NeuCodec convolution uses output-input-tap weights and zero padding on both edges" {
    var x: [3 * width]f32 = @splat(0);
    x[0] = 1;
    x[1] = -1;
    x[width] = 2;
    x[width + 1] = 1;
    x[2 * width] = 3;
    x[2 * width + 1] = 2;
    var weights: [2 * 3 * width]f32 = @splat(0);
    weights[0..6].* = .{ 1, 2, 3, 4, 5, 6 };
    weights[3 * width + 4] = -2;
    const conv: Linear = .{
        .weight = try Matrix.init(testing.allocator, &weights, 3 * width, 2, .f32),
        .bias = &.{ 0.25, 0.5 },
    };
    const cancel: threadpool.CancelToken = .{};
    var work: [x.len * 3]f32 = undefined;
    var out: [6]f32 = undefined;
    try conv.convolve(3, &x, &out, &work, .{ .pool = null, .cancel = &cancel });
    try testing.expectEqualSlices(f32, &.{ 9.25, 2.5, 27.25, -1.5, 22.25, -3.5 }, &out);
}

test "NeuCodec accepts only the named projection rank and checks optional bias if present" {
    const header =
        \\{"q.weight":{"shape":[2,1],"dtype":"F32","data_offsets":[0,8]},
        \\ "q.bias":{"shape":[1,2],"dtype":"F32","data_offsets":[8,16]},
        \\ "k.weight":{"shape":[2,1],"dtype":"F32","data_offsets":[16,24]}}
    ;
    var buffer: [8 + header.len + 24]u8 = @splat(0);
    std.mem.writeInt(u64, buffer[0..8], header.len, .little);
    @memcpy(buffer[8..][0..header.len], header);
    var file = try safetensors.File.parse(testing.allocator, &buffer);
    defer file.deinit();
    const loader: Loader = .{ .allocator = testing.allocator, .file = &file };
    try testing.expectError(error.TensorMismatch, loader.linear("q", 1, 2, .optional));
    try testing.expectError(error.TensorMismatch, loader.linear("k", 2, 1, .optional));
    try testing.expectError(error.MissingTensor, loader.linear("k", 1, 2, .required));
    const projection = try loader.linear("k", 1, 2, .optional);
    try testing.expect(projection.bias == null);
}

const width = ops.width;
const latent = 2048;
const intermediate = 4096;
const depth = 12;
const hop = 480;
const spectrum = 1922;
const max_frames = 96;
const embed_taps = 7;
const residual_taps = 3;
const file_size = 2_519_855_456;
const decoder_prefix = "acoustic_decoder.";

fn checkWindow(frames: usize, samples: usize) !void {
    if (frames == 0 or frames > max_frames or samples != frames * hop) return error.InvalidShape;
}

const Linear = struct {
    weight: Matrix,
    bias: ?ops.Coefficients,

    fn apply(self: *const Linear, x: []const f32, y: []f32, exec: ops.Execution) !void {
        try self.weight.mul(x, y, exec.pool, exec.cancel);
        if (self.bias) |bias| try ops.addBias(y, bias);
    }

    fn convolve(self: *const Linear, comptime taps: usize, x: []const f32, y: []f32, work: []f32, exec: ops.Execution) !void {
        try exec.cancel.check();
        const columns = work[0 .. x.len * taps];
        ops.windows(taps, x, columns);
        // The entire input is in columns now, so embedding can overwrite x.
        try self.apply(columns, y, exec);
    }
};

const Affine = struct {
    weight: ops.Coefficients,
    bias: ops.Coefficients,
};

const Residual = struct {
    norms: [2]Affine,
    convs: [2]Linear,

    fn apply(self: *const Residual, x: []f32, tmp: []f32, work: []f32, exec: ops.Execution) !void {
        const update = work[0..x.len];
        for (&self.norms, &self.convs, 0..) |norm, *conv, i| {
            try ops.normalize(.group, if (i == 0) x else update, tmp, norm.weight, norm.bias);
            try core.siluArray(tmp);
            try conv.convolve(residual_taps, tmp, update, work[x.len..], exec);
        }
        try core.add(x, update);
    }
};

const Layer = struct {
    input_norm: ops.Coefficients,
    q: Linear,
    k: Linear,
    v: Linear,
    out: Linear,
    post_norm: ops.Coefficients,
    fc1: Linear,
    fc2: Linear,

    fn apply(self: *const Layer, x: []f32, tmp: []f32, work: []f32, rotation: *const ops.Rotation, exec: ops.Execution) !void {
        const q = work[0..x.len];
        const k = work[x.len..][0..x.len];
        const v = work[2 * x.len ..][0..x.len];
        const scores = work[3 * x.len ..][0 .. x.len / width * ops.heads];
        try ops.normalize(.rms, x, tmp, self.input_norm, null);
        try self.q.apply(tmp, q, exec);
        try self.k.apply(tmp, k, exec);
        try self.v.apply(tmp, v, exec);
        try ops.attention(rotation, q, k, v, tmp, scores, exec);
        try self.out.apply(tmp, q, exec);
        try core.add(x, q);

        const expanded = work[0 .. x.len / width * intermediate];
        try ops.normalize(.rms, x, tmp, self.post_norm, null);
        try self.fc1.apply(tmp, expanded, exec);
        try core.siluArray(expanded);
        try self.fc2.apply(expanded, tmp, exec);
        try core.add(x, tmp);
    }
};

// File.floats verifies the original rank before flattening a kernel. The
// converted checkpoint stores effective Conv1d weights (no weight_g/weight_v).
const Loader = struct {
    allocator: Allocator,
    file: *const safetensors.File,

    fn vector(self: Loader, name: []const u8, size: usize) !ops.Coefficients {
        const values = try self.file.floats(name, &.{size});
        for (values) |value| if (!std.math.isFinite(value)) return error.NonFinite;
        return values;
    }

    fn affine(self: Loader, comptime name: []const u8) !Affine {
        return .{
            .weight = try self.vector(name ++ ".weight", width),
            .bias = try self.vector(name ++ ".bias", width),
        };
    }

    fn linear(self: Loader, comptime name: []const u8, input: usize, output: usize, comptime bias: enum { required, optional, none }) !Linear {
        const values = try self.file.floats(name ++ ".weight", &.{ output, input });
        return .{
            .weight = try Matrix.init(self.allocator, values, input, output, .f32),
            .bias = switch (bias) {
                .required => try self.vector(name ++ ".bias", output),
                .optional => self.vector(name ++ ".bias", output) catch |err| switch (err) {
                    error.MissingTensor => null,
                    else => return err,
                },
                .none => null,
            },
        };
    }

    fn convolution(self: Loader, comptime name: []const u8, taps: usize) !Linear {
        const values = try self.file.floats(name ++ ".weight", &.{ width, width, taps });
        return .{
            .weight = try Matrix.init(self.allocator, values, width * taps, width, .f32),
            .bias = try self.vector(name ++ ".bias", width),
        };
    }

    fn residual(self: Loader, comptime name: []const u8) !Residual {
        return .{
            .norms = .{ try self.affine(name ++ ".norm1"), try self.affine(name ++ ".norm2") },
            .convs = .{
                try self.convolution(name ++ ".conv1", residual_taps),
                try self.convolution(name ++ ".conv2", residual_taps),
            },
        };
    }

    fn layer(self: Loader, comptime name: []const u8) !Layer {
        return .{
            .input_norm = try self.vector(name ++ ".input_layernorm.weight", width),
            .q = try self.linear(name ++ ".self_attn.q_proj", width, width, .optional),
            .k = try self.linear(name ++ ".self_attn.k_proj", width, width, .optional),
            .v = try self.linear(name ++ ".self_attn.v_proj", width, width, .optional),
            .out = try self.linear(name ++ ".self_attn.o_proj", width, width, .optional),
            .post_norm = try self.vector(name ++ ".post_attention_layernorm.weight", width),
            .fc1 = try self.linear(name ++ ".mlp.fc1", width, intermediate, .none),
            .fc2 = try self.linear(name ++ ".mlp.fc2", intermediate, width, .none),
        };
    }
};

/// Immutable borrowed weights for any number of independent decoders.
pub const Model = struct {
    mapped: safetensors.Mapped,
    project_out: Linear,
    fc: Linear,
    embed: Linear,
    prior_net: [2]Residual,
    rotation: ops.Rotation,
    layers: [depth]Layer,
    post_net: [2]Residual,
    norm: Affine,
    head: Linear,

    pub fn init(a: Allocator, io: std.Io, dir: std.Io.Dir, digest: [32]u8) !Model {
        var model: Model = undefined;
        model.mapped = try safetensors.Mapped.init(a, io, dir, "model.safetensors", file_size, digest);
        errdefer model.mapped.deinit();
        const load: Loader = .{ .allocator = a, .file = &model.mapped.file };
        model.project_out = try load.linear("quantizer.project_out", ops.digits, latent, .required);
        model.fc = try load.linear(decoder_prefix ++ "fc", latent, width, .required);
        model.embed = try load.convolution(decoder_prefix ++ "embed", embed_taps);
        inline for (0..2) |i| {
            const index = std.fmt.comptimePrint("{d}", .{i});
            model.prior_net[i] = try load.residual(decoder_prefix ++ "prior_net." ++ index);
            model.post_net[i] = try load.residual(decoder_prefix ++ "post_net." ++ index);
        }
        model.rotation = try ops.Rotation.init();
        inline for (0..depth) |i| {
            model.layers[i] = try load.layer(std.fmt.comptimePrint(decoder_prefix ++ "layers.{d}", .{i}));
        }
        model.norm = try load.affine(decoder_prefix ++ "norm");
        model.head = try load.linear(decoder_prefix ++ "head.linear", width, spectrum, .required);
        return model;
    }

    pub fn deinit(self: *Model) void {
        self.mapped.deinit();
        self.* = undefined;
    }
};

/// One active call per decoder. The model and optional worker pool are
/// borrowed until deinit; the only allocation contains all window scratch.
pub const Decoder = struct {
    allocator: Allocator,
    model: *const Model,
    pool: ?*threadpool.Pool,
    hidden: [max_frames * width]f32 align(64),
    scratch: [max_frames * width * embed_taps]f32 align(64),

    pub fn init(a: Allocator, model: *const Model, pool: ?*threadpool.Pool) !*Decoder {
        const decoder = try a.create(Decoder);
        decoder.allocator = a;
        decoder.model = model;
        decoder.pool = pool;
        return decoder;
    }

    pub fn deinit(self: *Decoder) void {
        const a = self.allocator;
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        a.destroy(self);
    }

    /// One code yields 480 mono samples at 24 kHz. A failed operation
    /// commits no context; the next window always starts independently.
    pub fn decode(self: *Decoder, codes: []const u16, pcm: []f32, cancel: *const threadpool.CancelToken) !void {
        try checkWindow(codes.len, pcm.len);
        try cancel.check();
        const exec: ops.Execution = .{ .pool = self.pool, .cancel = cancel };
        const m = self.model;
        const x = self.hidden[0 .. codes.len * width];
        const digits = x[0 .. codes.len * ops.digits];
        const projected = self.scratch[0 .. codes.len * latent];
        ops.expandCodes(codes, digits);
        try m.project_out.apply(digits, projected, exec);
        try m.fc.apply(projected, x, exec);
        try m.embed.convolve(embed_taps, x, x, &self.scratch, exec);

        // Reuse the seven-tap window buffer: one normalized row per frame
        // plus four rows for either the MLP, Q/K/V + scores or Conv1d.
        const tmp = self.scratch[0..x.len];
        const work = self.scratch[x.len..][0 .. 4 * x.len];
        for (&m.prior_net) |*block| try block.apply(x, tmp, work, exec);
        for (&m.layers) |*layer| try layer.apply(x, tmp, work, &m.rotation, exec);
        for (&m.post_net) |*block| try block.apply(x, tmp, work, exec);
        try ops.normalize(.layer, x, tmp, m.norm.weight, m.norm.bias);
        const spectra = work[0 .. codes.len * spectrum];
        try m.head.apply(tmp, spectra, exec);
        try cancel.check();
        // [log magnitudes (961), phases (961)]; synthesize clamps the
        // exponentiated magnitudes and normalizes the Hann overlap.
        errdefer @memset(pcm, 0);
        try istft.synthesize(spectra, pcm);
        try cancel.check();
    }
};
