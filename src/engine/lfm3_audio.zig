//! LFM3-Omni speech input, from log-mel columns to language embeddings.
//! The model owns a read-only mmproj mapping; a session owns one stream and
//! all its working storage. Only the encoder and audio projector are bound.
const std = @import("std");
const gguf = @import("gguf.zig");
const tensor = @import("tensor.zig");
const kernels = @import("kernels.zig");
const ops = @import("ops.zig");
const mel = @import("mel.zig");
const disjoint = @import("quant.zig").disjoint;
const Allocator = std.mem.Allocator;
const testing = std.testing;

test "audio stride-2 cross-correlation uses time-fastest taps, left context and right padding" {
    var ring: Columns(4) = undefined;
    ring.at(0).* = .{ 1, 2, 3, 4 };
    ring.at(1).* = .{ 5, 6, 7, 8 };
    const stage: Stage = .{ .spatial = .{
        .weight = &.{ 0, 2, 0, 3, 1, -1, 0, 4, 0 },
        .bias = &.{-2},
    } };
    var result: [2]f32 = undefined;
    try stage.forward(.{}, ring.tail(2), &.{}, &result);
    try testing.expectEqualSlices(f32, &.{ try ops.silu(2), try ops.silu(14) }, &result);
    ring.at(2).* = .{ 9, 10, 11, 12 };
    try stage.forward(.{}, ring.tail(3), &.{}, &result);
    try testing.expectEqualSlices(f32, &.{ try ops.silu(62), try ops.silu(98) }, &result);
    ring.at(3).* = .{ 2, 4, 6, 8 };
    try stage.forward(.{}, ring.tail(4), &.{}, &result);
    try testing.expectEqualSlices(f32, &.{ try ops.silu(60), try ops.silu(92) }, &result);
    ring.at(1)[0] = std.math.floatMax(f32); // nonzero left tap, weight 3
    try testing.expectError(error.NonFinite, stage.forward(.{}, ring.tail(4), &.{}, &result));
}

test "audio depthwise bias precedes pointwise mixing; only the mixed channels get SiLU" {
    const stage: Stage = .{
        .spatial = .{
            .weight = &.{ 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0 },
            .bias = &.{ 1, 2 },
        },
        .pointwise = .{ .weight = &.{ 1, 2, -1, 1 }, .bias = &.{ 3, -1 } },
    };
    const center = [_]f32{ 2, 99, -3, 99, 5, 99, 7, 99 };
    var depth: [4]f32 = undefined;
    var flat: [4]f32 = undefined;
    try stage.forward(.{}, .{ null, &center, null }, &depth, &flat);
    // Flatten in [channel][frequency] order, not [frequency][channel].
    try testing.expectEqualSlices(f32, &.{ try ops.silu(2), try ops.silu(-12), try ops.silu(-9), try ops.silu(-1) }, &flat);
}

test "audio finalization supplies a missing column only at the incomplete strides" {
    // Bits 0, 1 and 2 denote the stride-2, -4 and -8 stages respectively.
    const tail_masks = [_]u8{ 0, 7, 6, 7, 4, 7, 6, 7 };
    for (1..100) |frames| {
        var mask: u8 = 0;
        if (emit(frames, 2, true)) mask |= 1;
        if (emit(frames, 4, true)) mask |= 2;
        if (emit(frames, 8, true)) mask |= 4;
        try testing.expectEqual(tail_masks[frames % 8], mask);
        try testing.expectEqual((frames + 7) / 8, positionCount(frames));
    }
    try testing.expectEqual(13, positionCount(99));
    try testing.expectEqual(std.math.maxInt(usize) / 8 + 1, positionCount(std.math.maxInt(usize)));
}

test "audio metadata rejects a wrong window, wrong scalar type, nonfinite epsilon and missing fields" {
    const allocator = testing.allocator;
    var file: gguf.Model = undefined;
    file.fields = .empty;
    defer file.fields.deinit(allocator);
    try file.fields.put(allocator, "general.file_type", .{ .uint32 = 7 });
    try file.fields.put(allocator, "general.quantization_version", .{ .uint32 = 2 });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    for (required_metadata) |entry| try file.fields.put(allocator, entry.key, entry.value);
    try testing.expectEqual(tensor.DataType.Q8_0, try validateMetadata(&file));
    try file.fields.put(allocator, "clip.audio.window_size", .{ .uint32 = 31 });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    try file.fields.put(allocator, "clip.audio.window_size", .{ .int32 = 32 });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    try file.fields.put(allocator, "clip.audio.window_size", .{ .uint32 = 32 });
    try file.fields.put(allocator, "clip.audio.attention.layer_norm_epsilon", .{ .float32 = std.math.nan(f32) });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
}

test "audio directory rejects missing, transposed, mixed, nonfinite and unbound encoder weights" {
    const allocator = testing.allocator;
    var file: gguf.Model = undefined;
    var bytes: [128]u8 align(std.heap.page_size_min) = @splat(0);
    file.mapping = &bytes;
    file.tensors = .empty;
    defer file.tensors.deinit(allocator);
    var loader: Loader = .{ .file = &file, .dtype = .Q8_0 };
    try testing.expectError(error.MissingTensor, loader.matrix("a.pre_encode.out", 1, 32));
    try file.tensors.put(allocator, "a.pre_encode.out.weight", .{ .dims = &.{ 32, 1 }, .dtype = .Q8_0, .offset = 0, .byte_len = 34 });
    try testing.expectError(error.TensorMismatch, loader.matrix("a.pre_encode.out", 32, 1));
    loader.dtype = .Q4_0;
    try testing.expectError(error.TensorMismatch, loader.matrix("a.pre_encode.out", 1, 32));
    loader.dtype = .Q8_0;
    bytes[1] = 0x7c;
    try testing.expectError(error.NonFinite, loader.matrix("a.pre_encode.out", 1, 32));
    bytes[1] = 0x3c;
    _ = try loader.matrix("a.pre_encode.out", 1, 32);
    try file.tensors.put(allocator, "a.gen.code.embd", .{ .dims = &.{1}, .dtype = .F32, .offset = 64, .byte_len = 4 });
    try loader.checkComplete();
    try file.tensors.put(allocator, "mm.a.mlp.2.bias", .{ .dims = &.{1}, .dtype = .F32, .offset = 96, .byte_len = 4 });
    try testing.expectError(error.TensorMismatch, loader.checkComplete());
    std.mem.writeInt(u32, bytes[96..100], 0x7fc00000, .little);
    try testing.expectError(error.NonFinite, loader.fixed("mm.a.mlp.2.bias", &.{1}));
}

const AudioReference = struct {
    const Pair = struct { backbone: []const u8, mmproj: []const u8 };

    source: struct {
        llama_cpp_revision: []const u8,
        gguf_revision: []const u8,
        q8_0: Pair,
        q4_0: Pair,
        capture: []const u8,
        decimals: u8,
    },
    input: struct {
        sample_rate_hz: u32,
        channels: u8,
        sample_count: usize,
        pcm16_period: [2]i16,
    },
    q8_0: [2][embedding_length]f32,
    q4_0: [2][embedding_length]f32,

    fn openFixture() !std.Io.File {
        const io = testing.io;
        const path = "tests/fixtures/lfm3-audio-ref.json";
        const options: std.Io.Dir.OpenFileOptions = .{ .follow_symlinks = false };
        const cwd = std.Io.Dir.cwd();
        if (testing.environ.getPosix("HOME_PROJECT_ROOT")) |root| {
            const dir = try cwd.openDir(io, root, .{});
            defer dir.close(io);
            return dir.openFile(io, path, options);
        }
        // The build sets cwd to the checkout. For a cached test binary run
        // elsewhere, use only its own <root>/.zig-cache/o/<hash> layout.
        return cwd.openFile(io, path, options) catch |err| switch (err) {
            error.FileNotFound => {
                var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
                const len = try std.process.executableDirPath(io, &buf);
                const objects = std.fs.path.dirname(buf[0..len]) orelse return err;
                const cache = std.fs.path.dirname(objects) orelse return err;
                if (!std.mem.eql(u8, std.fs.path.basename(objects), "o") or
                    !std.mem.eql(u8, std.fs.path.basename(cache), ".zig-cache")) return err;
                const root = std.fs.path.dirname(cache) orelse return err;
                const dir = try std.Io.Dir.openDirAbsolute(io, root, .{});
                defer dir.close(io);
                return dir.openFile(io, path, options);
            },
            else => return err,
        };
    }

    fn load() !std.json.Parsed(AudioReference) {
        const io = testing.io;
        const allocator = testing.allocator;
        const file = try openFixture();
        defer file.close(io);
        const stat = try file.stat(io);
        if (stat.kind != .file or stat.size > 256 * 1024) return error.InvalidAudioFixture;
        const bytes = try allocator.alloc(u8, @intCast(stat.size));
        defer allocator.free(bytes);
        if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.Truncated;
        return std.json.parseFromSlice(AudioReference, allocator, bytes, .{ .allocate = .alloc_always });
    }

    fn extract(self: *const AudioReference, output: []f32) !mel.Features {
        var pcm: [1600]f32 = undefined;
        try testing.expectEqual(pcm.len, self.input.sample_count);
        const period = self.input.pcm16_period;
        for (&pcm, 0..) |*sample, i| {
            sample.* = @as(f32, @floatFromInt(period[i % period.len])) / 32768.0;
        }
        const tables = mel.Tables.init();
        return mel.extract(&tables, .{ .sample_rate = self.input.sample_rate_hz, .channels = self.input.channels }, &pcm, output);
    }
};

const ProjectionMetrics = struct { cosine: f64, relative_l2: f64 };

fn projectionMetrics(reference: []const f32, actual: []const f32) !ProjectionMetrics {
    @setFloatMode(.strict);
    var ref_sq: f64 = 0;
    var actual_sq: f64 = 0;
    var error_sq: f64 = 0;
    var dot: f64 = 0;
    for (reference, actual) |r, a| {
        const x: f64 = r;
        const y: f64 = a;
        ref_sq += x * x;
        actual_sq += y * y;
        error_sq += (x - y) * (x - y);
        dot += x * y;
    }
    if (!(ref_sq > 0 and actual_sq > 0 and std.math.isFinite(ref_sq) and std.math.isFinite(actual_sq))) return error.InvalidProjection;
    return .{ .cosine = dot / @sqrt(ref_sq * actual_sq), .relative_l2 = @sqrt(error_sq / ref_sq) };
}

test "LFM3 audio oracle covers eight identical windows and a distinct padded tail" {
    const reference = try AudioReference.load();
    defer reference.deinit();
    var buffer: [9 * mel_bins]f32 = undefined;
    const features = try reference.value.extract(&buffer);
    try testing.expectEqual(9, features.frames);
    try testing.expectEqual(reference.value.q8_0.len, positionCount(features.frames));
    var tail_differs = false;
    for (0..mel_bins) |m| {
        const row = features.values[m * 9 ..][0..9];
        try testing.expect(std.mem.allEqual(f32, row[0..8], row[0]));
        if (row[8] != row[0]) tail_differs = true;
    }
    try testing.expect(tail_differs);
    // Independent measurements of the two rounded oracle rows catch a
    // duplicated or reordered position and exercise both metric definitions.
    const q8 = try projectionMetrics(&reference.value.q8_0[0], &reference.value.q8_0[1]);
    try testing.expectApproxEqAbs(0.661421564, q8.cosine, 1e-6);
    try testing.expectApproxEqAbs(0.788679697, q8.relative_l2, 1e-6);
    const q4 = try projectionMetrics(&reference.value.q4_0[0], &reference.value.q4_0[1]);
    try testing.expectApproxEqAbs(0.612809750, q4.cosine, 1e-6);
    try testing.expectApproxEqAbs(0.909168440, q4.relative_l2, 1e-6);
}

test "LFM3 pinned Q8 or Q4 audio projection matches llama.cpp at both positions" {
    const path = testing.environ.getPosix("HOME_LFM3_MMPROJ") orelse return error.SkipZigTest;
    var model = try Model.init(testing.allocator, testing.io, path, .{});
    defer model.deinit();
    const reference = try AudioReference.load();
    defer reference.deinit();
    const dtype = model.pre_encode.weight.dtype;
    const expected = switch (dtype) {
        .Q8_0 => &reference.value.q8_0,
        .Q4_0 => &reference.value.q4_0,
        else => return error.UnexpectedQuantization,
    };
    var buffer: [9 * mel_bins]f32 = undefined;
    const features = try reference.value.extract(&buffer);
    var session = try Session.init(testing.allocator, &model, features.frames);
    defer session.deinit();
    var output: [2 * embedding_length]f32 = undefined;
    const encoded = try session.encode(features, &output);
    try testing.expectEqual(expected.len, encoded.positions);
    // The oracle rounds to four decimals and llama.cpp quantizes activations;
    // the scalar path keeps them in f32. Require both bounds on EACH row.
    var accepted = true;
    for (expected, 0..) |*row, i| {
        const score = try projectionMetrics(row, encoded.values[i * embedding_length ..][0..embedding_length]);
        std.debug.print("LFM3 {s} audio position {d}: cosine={d:.7} relative_l2={d:.7}\n", .{ @tagName(dtype), i, score.cosine, score.relative_l2 });
        if (!(score.cosine >= 0.99 and score.relative_l2 <= 0.05)) accepted = false;
    }
    try testing.expect(accepted);
}

test "LFM3 pinned mmproj: irregular chunks, final padding, reset, invalid requests and cancellation" {
    const path = testing.environ.getPosix("HOME_LFM3_MMPROJ") orelse return error.SkipZigTest;
    var model = try Model.init(testing.allocator, testing.io, path, .{});
    defer model.deinit();
    const n = 13;
    var counter = testing.FailingAllocator.init(testing.allocator, .{});
    var session = try Session.init(counter.allocator(), &model, n);
    defer session.deinit();
    const allocations = counter.allocations;
    var input: [mel_bins * n]f32 = undefined;
    var rows: [n][mel_bins]f32 = undefined;
    for (&rows, 0..) |*row, t| {
        for (row, 0..) |*value, m| {
            value.* = @as(f32, @floatFromInt((t * 13 + m * 7) % 31)) / 16.0 - 1;
            input[m * n + t] = value.*;
        }
    }
    const features: mel.Features = .{ .frames = n, .values = &input };
    var full: [2 * embedding_length]f32 = undefined;
    var streamed: [2 * embedding_length]f32 = undefined;
    try testing.expectError(error.InvalidShape, session.finish(&full));
    try testing.expectError(error.InvalidShape, session.encode(.{ .frames = n - 1, .values = &input }, &full));
    try testing.expectError(error.Overflow, session.encode(.{ .frames = std.math.maxInt(usize), .values = &input }, &full));
    try testing.expectError(error.OutputTooSmall, session.encode(features, full[1..]));
    try testing.expectError(error.AliasedOutput, session.encode(.{ .frames = n, .values = full[0..input.len] }, &full));
    const encoded = try session.encode(features, &full);
    try testing.expectEqual(2, encoded.positions);
    for (encoded.values) |value| try testing.expect(std.math.isFinite(value));
    try testing.expect(!std.mem.eql(f32, full[0..embedding_length], full[embedding_length..]));
    try testing.expectError(error.Finalized, session.finish(&streamed));
    session.reset();
    try testing.expectEqual(0, (try session.processFrames(rows[0..3], &.{}, false)).positions);
    try testing.expectError(error.SequenceTooLong, session.push(features, &streamed));
    try testing.expectError(error.NonFinite, session.push(.{ .frames = 1, .values = &@as([mel_bins]f32, @splat(std.math.inf(f32))) }, &streamed));
    try testing.expectEqual(3, session.num_frames);
    try testing.expectEqual(0, (try session.processFrames(rows[3..7], &.{}, false)).positions);
    try testing.expectError(error.OutputTooSmall, session.processFrames(rows[7..8], &.{}, false));
    try testing.expectEqual(1, (try session.push(.{ .frames = 1, .values = &rows[7] }, &streamed)).positions);
    try testing.expectEqual(0, (try session.processFrames(rows[8..], &.{}, false)).positions);
    try testing.expectEqual(1, (try session.finish(streamed[embedding_length..])).positions);
    try testing.expectEqualSlices(f32, &full, &streamed);
    session.reset();
    _ = try session.processFrames(rows[0..1], &.{}, false);
    var cancel: @import("threadpool.zig").CancelToken = .{};
    cancel.cancel();
    session.exec.cancel = &cancel;
    try testing.expectError(error.Cancelled, session.finish(&streamed));
    try testing.expectEqual(0, session.num_frames);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

pub const mel_bins = mel.mel_bins;
pub const embedding_length = 2048;
/// At most one local 2048-position language context, before media markers.
pub const max_frames = 2048 * 8;
const channels = 256;
const flat_size = channels * (mel_bins / 8);
const width = 768;
const ffn_width = 1792;
const heads = 8;
const kv_heads = 4;
const head_dim = width / heads;
const kv_width = kv_heads * head_dim;
const window = 32;
const taps = 3;
const block_count = 17;
// The converter checks this constant; clip.cpp supplies it, not a GGUF key.
const rope: ops.Rope = .{ .n_rot = head_dim, .theta = 1e6, .layout = .rotate_half };

pub const Error = gguf.Error || kernels.Error || ops.Error || error{
    InvalidMetadata,
    InvalidSequenceLength,
    SequenceTooLong,
    StreamInProgress,
    Finalized,
    OutputTooSmall,
};

/// The written prefix of a caller-owned [position][2048] buffer.
pub const Embeddings = struct {
    positions: usize,
    values: []const f32,
};

fn ceilDiv(n: usize, comptime divisor: usize) usize {
    return n / divisor + @as(usize, @intFromBool(n % divisor != 0));
}

/// Number of embeddings after final padding, excluding media markers.
pub fn positionCount(frames: usize) usize {
    return ceilDiv(frames, 8);
}

const required_metadata = [_]gguf.Entry{
    .{ .key = "general.type", .value = .{ .string = "mmproj" } },
    .{ .key = "clip.has_audio_encoder", .value = .{ .boolean = true } },
    .{ .key = "clip.use_silu", .value = .{ .boolean = true } },
    .{ .key = "clip.audio.projector_type", .value = .{ .string = "lfm3a" } },
    .{ .key = "clip.audio.block_count", .value = .{ .uint32 = block_count } },
    .{ .key = "clip.audio.num_mel_bins", .value = .{ .uint32 = mel_bins } },
    .{ .key = "clip.audio.embedding_length", .value = .{ .uint32 = width } },
    .{ .key = "clip.audio.feed_forward_length", .value = .{ .uint32 = ffn_width } },
    .{ .key = "clip.audio.projection_dim", .value = .{ .uint32 = embedding_length } },
    .{ .key = "clip.audio.attention.head_count", .value = .{ .uint32 = heads } },
    .{ .key = "clip.audio.attention.head_count_kv", .value = .{ .uint32 = kv_heads } },
    .{ .key = "clip.audio.attention.layer_norm_epsilon", .value = .{ .float32 = 1e-5 } },
    .{ .key = "clip.audio.window_size", .value = .{ .uint32 = window } },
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
    // File presets and GGML tensor type IDs are different namespaces.
    return switch (preset.uint32) {
        2 => .Q4_0,
        7 => .Q8_0,
        else => error.InvalidMetadata,
    };
}

fn floats(bytes: []const u8) []const f32 {
    // The GGUF loader guarantees little-endian, aligned, whole tensor views.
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
};

const Linear = struct {
    weight: Matrix,
    bias: []const f32,

    fn forward(self: Linear, exec: kernels.Execution, input: []const f32, output: []f32) Error!void {
        try self.weight.project(exec, input, output);
        try add(output, self.bias);
    }
};

const Affine = struct { weight: []const f32, bias: []const f32 };
const Triplet = [3]?[]const f32;

const Stage = struct {
    spatial: Affine,
    pointwise: ?Affine = null,

    /// One output time column. The full first convolution has one input
    /// channel; later spatial kernels operate on their own channel only.
    fn forward(self: Stage, exec: kernels.Execution, input: Triplet, scratch: []f32, output: []f32) Error!void {
        @setFloatMode(.strict);
        const count = self.spatial.bias.len;
        const bins = output.len / count;
        const spatial = if (self.pointwise != null) scratch[0..output.len] else output;
        for (self.spatial.bias, 0..) |bias, channel| {
            const kernel = self.spatial.weight[channel * 9 ..][0..9];
            const base = if (self.pointwise != null) channel * 2 * bins else 0;
            for (0..bins) |bin| {
                var sum: f32 = 0;
                for (0..3) |kf| {
                    const shifted = 2 * bin + kf;
                    if (shifted == 0) continue; // left frequency pad; input has 2*bins rows
                    for (input, 0..) |column, kt| {
                        if (column) |x| sum += x[base + shifted - 1] * kernel[3 * kf + kt];
                    }
                }
                const value = sum + bias;
                if (!std.math.isFinite(value)) return error.NonFinite;
                spatial[channel * bins + bin] = value;
            }
        }
        if (self.pointwise) |point| {
            try kernels.matmulF32WithBias(exec, point.weight, spatial, output, .{ .m = count, .k = count, .n = bins }, point.bias);
        }
        for (output) |*value| value.* = try ops.silu(value.*);
    }
};

const Attention = struct {
    q: Matrix,
    k: Matrix,
    v: Matrix,
    output: Matrix,
    q_norm: []const f32,
    k_norm: []const f32,
};

const Layer = struct {
    ln1: []const f32,
    ln2: []const f32,
    up: Matrix,
    gate: Matrix,
    down: Matrix,
    op: union(enum) {
        conv: struct { input: Matrix, kernel: []const f32, output: Matrix },
        attention: Attention,
    },
};

const Loader = struct {
    file: *const gguf.Model,
    dtype: tensor.DataType,
    block: ?usize = null,
    bound: usize = 0,

    fn bind(self: *Loader, comptime name: []const u8, dims: []const u64, dtype: tensor.DataType) Error![]const u8 {
        var buffer: [64]u8 = undefined;
        const key = if (self.block) |i|
            std.fmt.bufPrint(&buffer, "a.blk.{d}." ++ name, .{i}) catch unreachable
        else
            name;
        const view = self.file.findTensor(key) orelse return error.MissingTensor;
        if (view.dtype != dtype or !std.mem.eql(u64, view.dims, dims)) return error.TensorMismatch;
        if (dtype == .F32) {
            try checkFinite(floats(view.data));
        } else {
            // Q4_0 and Q8_0 each have one binary16 scale followed by integer codes.
            const stride: usize = @intCast(dtype.blockBytes());
            var offset: usize = 0;
            while (offset < view.data.len) : (offset += stride) {
                const scale = std.mem.readInt(u16, view.data[offset..][0..2], .little);
                if ((scale & 0x7c00) == 0x7c00) return error.NonFinite;
            }
        }
        self.bound += 1;
        return view.data;
    }

    fn fixed(self: *Loader, comptime name: []const u8, dims: []const u64) Error![]const f32 {
        return floats(try self.bind(name, dims, .F32));
    }

    fn matrix(self: *Loader, comptime name: []const u8, rows: usize, columns: usize) Error!Matrix {
        return .{ .dtype = self.dtype, .data = try self.bind(name ++ ".weight", &.{ columns, rows }, self.dtype) };
    }

    fn linear(self: *Loader, comptime name: []const u8, rows: usize, columns: usize) Error!Linear {
        return .{ .weight = try self.matrix(name, rows, columns), .bias = try self.fixed(name ++ ".bias", &.{rows}) };
    }

    fn conv2d(self: *Loader, comptime name: []const u8, comptime pointwise: bool) Error!Affine {
        const dims: []const u64 = if (pointwise) &.{ 1, 1, channels, channels } else &.{ 3, 3, 1, channels };
        return .{
            .weight = try self.fixed("a.conv1d." ++ name ++ ".weight", dims),
            .bias = try self.fixed("a.conv1d." ++ name ++ ".bias", &.{ 1, 1, channels }),
        };
    }

    fn layer(self: *Loader, index: usize) Error!Layer {
        self.block = index;
        defer self.block = null;
        return .{
            .ln1 = try self.fixed("ln1.weight", &.{width}),
            .ln2 = try self.fixed("ln2.weight", &.{width}),
            .up = try self.matrix("ffn_up", ffn_width, width),
            .gate = try self.matrix("ffn_gate", ffn_width, width),
            .down = try self.matrix("ffn_down", width, ffn_width),
            .op = switch (index) {
                2, 5, 8, 11, 14, 15, 16 => .{ .attention = .{
                    .q = try self.matrix("attn_q", width, width),
                    .k = try self.matrix("attn_k", kv_width, width),
                    .v = try self.matrix("attn_v", kv_width, width),
                    .output = try self.matrix("attn_out", width, width),
                    .q_norm = try self.fixed("attn_q_norm.weight", &.{head_dim}),
                    .k_norm = try self.fixed("attn_k_norm.weight", &.{head_dim}),
                } },
                else => .{ .conv = .{
                    .input = try self.matrix("conv_pw1", 3 * width, width),
                    .kernel = try self.fixed("conv_dw.weight", &.{ taps, width }),
                    .output = try self.matrix("conv_pw2", width, width),
                } },
            },
        };
    }

    fn checkComplete(self: *const Loader) Error!void {
        // The GGUF loader rejects duplicate names. Every bound key is unique;
        // count only the speech input graph, not generation or vision weights.
        var count: usize = 0;
        for (0..self.file.tensorCount()) |i| {
            const name = self.file.tensorAt(i).?.name;
            if (std.mem.startsWith(u8, name, "a.gen.code.") or std.mem.startsWith(u8, name, "a.gen.wav.")) continue;
            if (std.mem.startsWith(u8, name, "a.") or std.mem.startsWith(u8, name, "mm.a.")) count += 1;
        }
        if (count != self.bound) return error.TensorMismatch;
    }
};

pub const Model = struct {
    file: gguf.Model,
    stages: [3]Stage,
    pre_encode: Linear,
    layers: [block_count]Layer,
    post_ln: []const f32,
    projector_norm: Affine,
    projector_in: Linear,
    projector_out: Linear,

    /// Supply the release's size and digest through options for activation.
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
        model.stages = .{
            .{ .spatial = try loader.conv2d("0", false) },
            .{ .spatial = try loader.conv2d("2", false), .pointwise = try loader.conv2d("3", true) },
            .{ .spatial = try loader.conv2d("5", false), .pointwise = try loader.conv2d("6", true) },
        };
        model.pre_encode = try loader.linear("a.pre_encode.out", width, flat_size);
        for (&model.layers, 0..) |*layer, i| layer.* = try loader.layer(i);
        model.post_ln = try loader.fixed("a.post_ln.weight", &.{width});
        model.projector_norm = .{
            .weight = try loader.fixed("mm.a.mlp.0.weight", &.{width}),
            .bias = try loader.fixed("mm.a.mlp.0.bias", &.{width}),
        };
        model.projector_in = try loader.linear("mm.a.mlp.1", embedding_length, width);
        model.projector_out = try loader.linear("mm.a.mlp.3", embedding_length, embedding_length);
        try loader.checkComplete();
        return model;
    }

    pub fn deinit(self: *Model) void {
        self.file.deinit();
        self.* = undefined;
    }
};

/// Three columns suffice for the previous odd column and the next pair.
/// Padding is local to each convolution, not extra zero mel frames: those
/// would acquire biases and produce spurious nonzero columns at deeper stages.
fn Columns(comptime size: usize) type {
    return struct {
        data: [3][size]f32,

        fn at(self: *@This(), index: usize) *[size]f32 {
            return &self.data[index % 3];
        }

        fn tail(self: *@This(), count: usize) Triplet {
            const center = (count - 1) & ~@as(usize, 1);
            return .{
                if (center == 0) null else self.at(center - 1),
                self.at(center),
                if (center + 1 < count) self.at(center + 1) else null,
            };
        }
    };
}

fn emit(frames: usize, comptime stride: usize, flush: bool) bool {
    const complete = frames % stride == 0;
    return if (flush) !complete else complete;
}

const Downsampler = struct {
    input: Columns(mel_bins),
    first: Columns(channels * (mel_bins / 2)),
    second: Columns(channels * (mel_bins / 4)),
    depth: [channels * (mel_bins / 4)]f32,
    flat: [flat_size]f32,

    fn advance(self: *Downsampler, exec: kernels.Execution, stages: *const [3]Stage, frames: usize, flush: bool) Error!bool {
        if (emit(frames, 2, flush)) {
            try stages[0].forward(exec, self.input.tail(frames), &.{}, self.first.at((frames - 1) / 2));
        }
        if (emit(frames, 4, flush)) {
            try stages[1].forward(exec, self.first.tail(ceilDiv(frames, 2)), &self.depth, self.second.at((frames - 1) / 4));
        }
        if (!emit(frames, 8, flush)) return false;
        // Processing a single time column already gives the transpose of
        // GGML's [time, frequency * channel], with frequency fastest here.
        try stages[2].forward(exec, self.second.tail(ceilDiv(frames, 4)), &self.depth, &self.flat);
        return true;
    }
};

const State = union(enum) { conv: ops.ShortConv, attention: ops.KVCache };
const Scratch = struct {
    hidden: [width]f32,
    branch: [width]f32,
    phases: [head_dim / 2]ops.Rope.Phase,
    work: union {
        conv: struct { bcx: [3 * width]f32, y: [width]f32 },
        attention: struct {
            q: [width]f32,
            k: [kv_width]f32,
            v: [kv_width]f32,
            scores: [window]f32,
            attended: [width]f32,
        },
        ffn: struct { up: [ffn_width]f32, gate: [ffn_width]f32 },
        projected: [embedding_length]f32,
    },
};

const Storage = struct {
    down: Downsampler,
    history: [10][(taps - 1) * width]f32,
    kv: [7][2][window * kv_width]f32,
    scratch: Scratch,
};

pub const Session = struct {
    allocator: Allocator,
    model: *const Model,
    capacity: usize,
    num_frames: usize = 0,
    num_positions: usize = 0,
    finished: bool = false,
    /// Optional borrowed worker pool and turn cancellation token.
    exec: kernels.Execution = .{},
    storage: *Storage,
    states: [block_count]State = undefined,

    /// Keep model at a stable address until deinit. Capacity is in mel frames.
    pub fn init(allocator: Allocator, model: *const Model, capacity: usize) Error!Session {
        if (capacity == 0 or capacity > max_frames) return error.InvalidSequenceLength;
        const storage = try allocator.create(Storage);
        errdefer allocator.destroy(storage);
        var session: Session = .{ .allocator = allocator, .model = model, .capacity = capacity, .storage = storage };
        var conv_index: usize = 0;
        var kv_index: usize = 0;
        for (&model.layers, &session.states) |*layer, *state| {
            switch (layer.op) {
                .conv => |*conv| {
                    state.* = .{ .conv = try ops.ShortConv.init(width, taps, conv.kernel, &storage.history[conv_index]) };
                    conv_index += 1;
                },
                .attention => {
                    const kv = &storage.kv[kv_index];
                    state.* = .{ .attention = try ops.KVCache.init(kv_heads, head_dim, &kv[0], &kv[1]) };
                    kv_index += 1;
                },
            }
        }
        return session;
    }

    pub fn deinit(self: *Session) void {
        if (!self.finished) self.wipe();
        self.allocator.destroy(self.storage);
        self.* = undefined;
    }

    fn wipe(self: *Session) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self.storage));
        for (&self.states) |*state| switch (state.*) {
            .conv => {}, // The complete history is in storage.
            .attention => |*cache| cache.next_position = 0,
        };
    }

    pub fn reset(self: *Session) void {
        if (!self.finished) self.wipe();
        self.num_frames = 0;
        self.num_positions = 0;
        self.finished = false;
    }

    /// Encode an independent, nonempty clip in mel.extract's [mel][frame]
    /// layout. An in-progress stream must first be finished or explicitly reset.
    pub fn encode(self: *Session, features: mel.Features, output: []f32) Error!Embeddings {
        if (!self.finished and self.num_frames != 0) return error.StreamInProgress;
        if (self.finished) self.reset();
        return self.process(features, output, true, .mel_major);
    }

    /// Each chunk is independently packed [mel][frame]. A position is ready
    /// only after its full eight-frame group, regardless of chunk boundaries.
    pub fn push(self: *Session, features: mel.Features, output: []f32) Error!Embeddings {
        return self.process(features, output, false, .mel_major);
    }

    /// Emit zero or one remaining position and wipe all audio state.
    pub fn finish(self: *Session, output: []f32) Error!Embeddings {
        return self.process(.{ .frames = 0, .values = &.{} }, output, true, .mel_major);
    }

    /// For callers with contiguous mel bins rather than mel.extract's layout.
    /// Setting final also drains the trailing partial group, as finish does.
    pub fn processFrames(self: *Session, frames: []const [mel_bins]f32, output: []f32, final: bool) Error!Embeddings {
        if (frames.len > std.math.maxInt(usize) / @sizeOf([mel_bins]f32)) return error.Overflow;
        const values = std.mem.bytesAsSlice(f32, std.mem.sliceAsBytes(frames));
        return self.process(.{ .frames = frames.len, .values = values }, output, final, .frame_major);
    }

    pub fn outputPositions(self: *const Session, additional_frames: usize, final: bool) Error!usize {
        if (self.finished) return error.Finalized;
        const total = try std.math.add(usize, self.num_frames, additional_frames);
        if (total > self.capacity) return error.SequenceTooLong;
        if (final and total == 0) return error.InvalidShape;
        const end = if (final) positionCount(total) else total / 8;
        return end - self.num_positions;
    }

    /// Malformed requests do not consume frames. Execution failures, including
    /// cancellation after a cache update, invalidate and wipe the entire turn.
    fn process(self: *Session, features: mel.Features, output: []f32, final: bool, comptime layout: enum { mel_major, frame_major }) Error!Embeddings {
        const elements = try std.math.mul(usize, features.frames, mel_bins);
        if (elements != features.values.len) return error.InvalidShape;
        const count = try self.outputPositions(features.frames, final);
        const size = count * embedding_length; // bounded by max_frames
        if (output.len < size) return error.OutputTooSmall;
        const values = output[0..size];
        if (size != 0) {
            try disjoint(values, std.mem.asBytes(self));
            try disjoint(values, std.mem.asBytes(self.storage));
            try disjoint(values, std.mem.asBytes(self.model));
            try disjoint(values, self.model.file.mapping);
            if (elements != 0) try disjoint(values, std.mem.sliceAsBytes(features.values));
        }
        if (elements != 0) {
            // disjoint only compares addresses; here it is the session that writes.
            try disjoint(@constCast(features.values), std.mem.asBytes(self));
            try disjoint(@constCast(features.values), std.mem.asBytes(self.storage));
            try checkFinite(features.values);
        }
        errdefer {
            self.reset();
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(values));
        }
        const start = self.num_positions;
        for (0..features.frames) |t| {
            const dest = self.storage.down.input.at(self.num_frames);
            switch (layout) {
                .mel_major => for (dest, 0..) |*x, m| {
                    x.* = features.values[m * features.frames + t];
                },
                .frame_major => @memcpy(dest, features.values[t * mel_bins ..][0..mel_bins]),
            }
            self.num_frames += 1;
            try self.advance(false, values[(self.num_positions - start) * embedding_length ..]);
        }
        if (final) try self.advance(true, values[(self.num_positions - start) * embedding_length ..]);
        if (self.exec.cancel) |cancel| try cancel.check();
        std.debug.assert(self.num_positions - start == count);
        if (final) {
            self.wipe();
            self.finished = true;
        }
        return .{ .positions = count, .values = values };
    }

    fn advance(self: *Session, flush: bool, output: []f32) Error!void {
        if (self.exec.cancel) |cancel| try cancel.check();
        if (!try self.storage.down.advance(self.exec, &self.model.stages, self.num_frames, flush)) return;
        try self.step(output[0..embedding_length]);
        self.num_positions += 1;
    }

    fn step(self: *Session, output: *[embedding_length]f32) Error!void {
        @setFloatMode(.strict);
        const s = &self.storage.scratch;
        try self.model.pre_encode.forward(self.exec, &self.storage.down.flat, &s.hidden);
        const table = try rope.precompute(self.num_positions, &s.phases);
        for (&self.model.layers, &self.states) |*layer, *state| {
            try ops.rmsNorm(&s.hidden, &s.branch, width, layer.ln1);
            switch (layer.op) {
                .conv => |*conv| {
                    s.work = .{ .conv = undefined };
                    const c = &s.work.conv;
                    try conv.input.project(self.exec, &s.branch, &c.bcx);
                    try state.conv.glu(&c.bcx, &c.y);
                    try conv.output.project(self.exec, &c.y, &s.branch);
                },
                .attention => |*a| try self.attend(a, &state.attention, table),
            }
            try add(&s.hidden, &s.branch);
            try ops.rmsNorm(&s.hidden, &s.branch, width, layer.ln2);
            s.work = .{ .ffn = undefined };
            const f = &s.work.ffn;
            try layer.up.project(self.exec, &s.branch, &f.up);
            try layer.gate.project(self.exec, &s.branch, &f.gate);
            for (&f.up, f.gate) |*up, gate| {
                up.* *= try ops.silu(gate);
                if (!std.math.isFinite(up.*)) return error.NonFinite;
            }
            try layer.down.project(self.exec, &f.up, &s.branch);
            try add(&s.hidden, &s.branch);
        }
        try ops.rmsNorm(&s.hidden, &s.hidden, width, self.model.post_ln);
        const norm = self.model.projector_norm;
        try ops.layerNorm(&s.hidden, &s.branch, width, norm.weight, norm.bias, 1e-5);
        s.work = .{ .projected = undefined };
        try self.model.projector_in.forward(self.exec, &s.branch, &s.work.projected);
        for (&s.work.projected) |*value| value.* = try ops.geluErf(value.*);
        try self.model.projector_out.forward(self.exec, &s.work.projected, output);
    }

    fn attend(self: *Session, a: *const Attention, cache: *ops.KVCache, table: ops.Rope.Table) Error!void {
        const s = &self.storage.scratch;
        s.work = .{ .attention = undefined };
        const w = &s.work.attention;
        try a.q.project(self.exec, &s.branch, &w.q);
        try a.k.project(self.exec, &s.branch, &w.k);
        try a.v.project(self.exec, &s.branch, &w.v);
        try ops.rmsNorm(&w.q, &w.q, head_dim, a.q_norm);
        try ops.rmsNorm(&w.k, &w.k, head_dim, a.k_norm);
        const position = self.num_positions;
        for (0..heads) |i| try rope.apply(w.q[i * head_dim ..][0..head_dim], position, table);
        for (0..kv_heads) |i| try rope.apply(w.k[i * head_dim ..][0..head_dim], position, table);
        if (try cache.append(&w.k, &w.v) != position) return error.PositionUnavailable;
        const scale: f32 = 1.0 / @sqrt(@as(f32, head_dim));
        try cache.attention(&w.q, position, scale, window, &w.scores, &w.attended);
        try a.output.project(self.exec, &w.attended, &s.branch);
    }
};
