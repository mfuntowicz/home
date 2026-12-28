//! LFM3-Omni speech input, from log-mel columns to language embeddings.
//! The model owns a read-only mmproj mapping; a session owns one stream and
//! all its working storage. Only the encoder and audio projector are bound.
const std = @import("std");
const omni = @import("lfm3_omni_config.zig");
const spec = omni.graph.audio;
const gguf = @import("gguf.zig");
const tensor = @import("tensor.zig");
const kernels = @import("kernels.zig");
const ops = @import("ops.zig");
const mel = @import("mel.zig");
const workers = @import("threadpool.zig");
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

test "audio vector taps and pointwise tiles preserve channel and tap order" {
    @setFloatMode(.strict);
    const count = 4;
    const bins = 32;
    var columns: [3][count * 2 * bins]f32 = undefined;
    for (&columns, 0..) |*column, t| {
        for (column, 0..) |*x, i| x.* = @as(f32, @floatFromInt((i * 13 + 7 * t) % 31)) / 9 - 1;
    }
    var weights: [count * 9]f32 = undefined;
    for (&weights, 0..) |*x, i| x.* = @as(f32, @floatFromInt((i * 17) % 23)) / 13 - 1;
    const stage: Stage = .{
        .spatial = .{ .weight = &weights, .bias = &.{ 0.1, -0.5, 0.3, 0.9 } },
        .pointwise = .{ .weight = weights[0 .. count * count], .bias = &.{ 0.4, 0.1, 0.3, -0.1 } },
    };
    var depth: [count * bins]f32 = undefined;
    var output: [count * bins]f32 = undefined;
    var reference: [count * bins]f32 = undefined;
    for ([_]usize{ 16, 32 }) |n| {
        try stage.forward(.{}, .{ &columns[0], &columns[1], &columns[2] }, &depth, output[0 .. count * n]);
        for (0..count) |c| {
            for (0..n) |f| {
                var sum: f32 = 0;
                for (0..3) |kf| {
                    if (2 * f + kf == 0) continue;
                    for (&columns, 0..) |*x, kt| sum += x[c * 2 * n + 2 * f + kf - 1] * weights[c * 9 + kf * 3 + kt];
                }
                try testing.expectEqual(sum + stage.spatial.bias[c], depth[c * n + f]);
                sum = 0;
                for (0..count) |k| sum += weights[c * count + k] * depth[k * n + f];
                reference[c * n + f] = sum + stage.pointwise.?.bias[c];
            }
        }
        try ops.siluArray(reference[0 .. count * n]);
        try testing.expectEqualSlices(f32, reference[0 .. count * n], output[0 .. count * n]);
    }
}

test "audio chained channel tiles match separate stages across padded time taps" {
    const count = 16;
    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    var input: [mel_bins]f32 = undefined;
    var weights: [count * count]f32 = undefined;
    for (&input, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 11)) / 9 - 0.5;
    for (&weights, 0..) |*w, i| w.* = @as(f32, @floatFromInt(i % 13)) / 10 - 0.5;
    const bias: [count]f32 = @splat(0.125);
    const first: Stage = .{ .spatial = .{ .weight = weights[0 .. count * 9], .bias = &bias } };
    const later: Stage = .{ .spatial = first.spatial, .pointwise = .{ .weight = &weights, .bias = &bias } };
    var a: [count * 64]f32 = undefined;
    var b: [count * 32]f32 = undefined;
    var depth_b: [b.len]f32 = undefined;
    var depth_c: [count * 16]f32 = undefined;
    var expected: [depth_c.len]f32 = undefined;
    var actual: [depth_c.len]f32 = undefined;
    try first.forward(.{}, .{ null, &input, null }, &.{}, &a);
    try later.forward(.{}, .{ null, &a, null }, &depth_b, &b);
    try later.forward(.{}, .{ null, &b, null }, &depth_c, &expected);
    @memset(&a, std.math.nan(f32));
    @memset(&b, std.math.nan(f32));
    @memset(&depth_b, std.math.nan(f32));
    @memset(&depth_c, std.math.nan(f32));
    var jobs = [_]Stage.Job{
        first.job(.{ null, &input, null }, &.{}, &a),
        later.job(.{ null, &a, null }, &depth_b, &b),
        later.job(.{ null, &b, null }, &depth_c, &actual),
    };
    try Stage.Job.execute(.{ .pool = &pool }, &jobs);
    try testing.expectEqualSlices(f32, &expected, &actual);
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
    const matrix = comptime omni.tensor("a.pre_encode.out.weight", &.{ 32, 1 }, .preset);
    try testing.expectError(error.MissingTensor, loader.matrix(matrix));
    try file.tensors.put(allocator, "a.pre_encode.out.weight", .{ .dims = &.{ 32, 1 }, .dtype = .Q8_0, .offset = 0, .byte_len = 34 });
    try testing.expectError(error.TensorMismatch, loader.matrix(.{ .name = matrix.name, .dims = &.{ 1, 32 }, .storage = .preset }));
    loader.dtype = .Q4_0;
    try testing.expectError(error.TensorMismatch, loader.matrix(matrix));
    loader.dtype = .Q8_0;
    bytes[1] = 0x7c;
    try testing.expectError(error.NonFinite, loader.matrix(matrix));
    bytes[1] = 0x3c;
    _ = try loader.matrix(matrix);
    try file.tensors.put(allocator, "a.gen.code.embd", .{ .dims = &.{1}, .dtype = .F32, .offset = 64, .byte_len = 4 });
    try loader.checkComplete();
    try file.tensors.put(allocator, "mm.a.mlp.2.bias", .{ .dims = &.{1}, .dtype = .F32, .offset = 96, .byte_len = 4 });
    try testing.expectError(error.TensorMismatch, loader.checkComplete());
    std.mem.writeInt(u32, bytes[96..100], 0x7fc00000, .little);
    try testing.expectError(error.NonFinite, loader.fixed(omni.tensor("mm.a.mlp.2.bias", &.{1}, .fixed)));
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
    // The oracle rounds to four decimals and llama.cpp quantizes activations.
    // Require both bounds on EACH row, with either native or strict projections.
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

pub const mel_bins = spec.mel_bins;
pub const embedding_length = spec.embedding_length;
/// At most one local language context, before media markers.
pub const max_frames = spec.max_frames;
const channels = spec.channels;
const flat_size = spec.flat_size;
const kernel_size = spec.kernel_size;
const strides = spec.strides;
const width = spec.width;
const heads = spec.heads;
const kv_heads = spec.kv_heads;
const head_dim = spec.head_dim;
const kv_width = spec.kv_width;
const window = spec.window;
const taps = spec.taps;
const block_count = spec.layers.len;
const rope: ops.Rope = .{ .n_rot = head_dim, .theta = spec.rope_theta, .layout = omni.rope_layout };
const RopeSchedule = ops.Rope.Schedule(rope, head_dim / 2);

comptime {
    if (mel.mel_bins != mel_bins) @compileError("mel frontend and speech encoder disagree");
    if (spec.downsample != 8 or max_frames != omni.Text.max_seq * spec.downsample)
        @compileError("audio capacity must equal Text.max_seq * 8 frames");
}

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
    return ceilDiv(frames, spec.downsample);
}

fn tileOutput(values: []f32, produced: usize, positions: usize) Error![]f32 {
    const offset = try std.math.mul(usize, produced, embedding_length);
    const length = try std.math.mul(usize, positions, embedding_length);
    return values[offset..][0..length];
}

const required_metadata = [_]gguf.Entry{
    .{ .key = "general.type", .value = .{ .string = "mmproj" } },
    .{ .key = "clip.has_audio_encoder", .value = .{ .boolean = true } },
    .{ .key = "clip.use_silu", .value = .{ .boolean = true } },
    .{ .key = "clip.audio.projector_type", .value = .{ .string = "lfm3a" } },
    .{ .key = "clip.audio.block_count", .value = .{ .uint32 = block_count } },
    .{ .key = "clip.audio.num_mel_bins", .value = .{ .uint32 = mel_bins } },
    .{ .key = "clip.audio.embedding_length", .value = .{ .uint32 = width } },
    .{ .key = "clip.audio.feed_forward_length", .value = .{ .uint32 = spec.ffn_width } },
    .{ .key = "clip.audio.projection_dim", .value = .{ .uint32 = embedding_length } },
    .{ .key = "clip.audio.attention.head_count", .value = .{ .uint32 = heads } },
    .{ .key = "clip.audio.attention.head_count_kv", .value = .{ .uint32 = kv_heads } },
    .{ .key = "clip.audio.attention.layer_norm_epsilon", .value = .{ .float32 = spec.norm_eps } },
    .{ .key = "clip.audio.window_size", .value = .{ .uint32 = window } },
};

fn validateMetadata(file: *const gguf.Model) Error!tensor.DataType {
    return omni.validateHeader(file, &required_metadata);
}

fn floats(bytes: []const u8) []const f32 {
    // The GGUF loader guarantees little-endian, aligned, whole tensor views.
    return @alignCast(std.mem.bytesAsSlice(f32, bytes));
}

const checkFinite = ops.checkFinite;

const Matrix = kernels.Matrix;
const Linear = kernels.Linear;

const Affine = struct { weight: []const f32, bias: []const f32 };
const Triplet = [kernel_size]?[]const f32;

const Stage = struct {
    spatial: Affine,
    pointwise: ?Affine = null,

    /// One output time column. The full first convolution has one input
    /// channel; later spatial kernels operate on their own channel only.
    fn forward(self: *const Stage, exec: kernels.Execution, input: Triplet, scratch: []f32, output: []f32) Error!void {
        var jobs = [_]Job{self.job(input, scratch, output)};
        try Job.execute(exec, &jobs);
    }

    fn job(self: *const Stage, input: Triplet, scratch: []f32, output: []f32) Job {
        return .{
            .stage = self,
            .input = input,
            .bins = output.len / self.spatial.bias.len,
            .spatial = if (self.pointwise != null) scratch[0..output.len] else output,
            .output = output,
        };
    }

    const Job = struct {
        stage: *const Stage,
        input: Triplet,
        bins: usize,
        spatial: []f32,
        output: []f32,
        next: ?*Job = null,
        invalid: std.atomic.Value(bool) = .init(false),

        // A depthwise kernel only reads its own channels. Once the preceding
        // stage has activated those channels, the same worker can produce
        // their next spatial rows before the pointwise mixing barrier.
        fn execute(exec: kernels.Execution, jobs: []Job) Error!void {
            for (jobs, 0..) |*current, i| {
                const count = current.stage.spatial.bias.len;
                const bins = current.bins;
                const tiled = exec.gpu_backend == null and count % 4 == 0 and (bins == 16 or bins == 32);
                if (i + 1 < jobs.len and (current.stage.pointwise == null or tiled)) current.next = &jobs[i + 1];
                if (i == 0 or jobs[i - 1].next == null) try current.run(exec, spatialTile);
                if (current.stage.pointwise) |point| {
                    if (tiled) {
                        try current.run(exec, pointwiseTile);
                    } else {
                        try kernels.matmulF32WithBias(exec, point.weight, current.spatial, current.output, .{ .m = count, .k = count, .n = bins }, point.bias);
                        try ops.siluArray(current.output);
                    }
                }
            }
        }

        fn run(self: *Job, exec: kernels.Execution, kernel: workers.Kernel) Error!void {
            const count = self.stage.spatial.bias.len;
            if (exec.pool) |pool| {
                try pool.run(count, 8, self, kernel, exec.cancel);
            } else try workers.runSerial(count, 8, self, kernel, exec.cancel);
            if (self.invalid.load(.monotonic)) return error.NonFinite;
        }

        fn spatialTile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
            const self: *Job = @ptrCast(@alignCast(raw));
            self.spatialRows(begin, end) catch self.invalid.store(true, .monotonic);
        }

        fn spatialRows(self: *Job, begin: usize, end: usize) Error!void {
            const depthwise = self.stage.pointwise != null;
            const bins = self.bins;
            const pad: [mel_bins]f32 = @splat(0);
            var channel = begin;
            if (!depthwise) {
                // Every filter sees the same three columns. Deinterleave
                // each set of taps once for four independent accumulators.
                var columns: [kernel_size][]const f32 = undefined;
                inline for (self.input, 0..) |column, t| columns[t] = column orelse &pad;
                while (end - channel >= 4) : (channel += 4) self.convolve(4, columns, channel, null);
                while (channel < end) : (channel += 1) self.convolve(1, columns, channel, null);
            } else {
                var peak: @Vector(4, u32) = @splat(0);
                while (channel < end) : (channel += 1) {
                    const base = channel * spec.stride * bins;
                    var columns: [kernel_size][]const f32 = undefined;
                    inline for (self.input, 0..) |column, t| columns[t] = if (column) |x| x[base..] else &pad;
                    self.convolve(1, columns, channel, &peak);
                }
                if (@reduce(.Max, peak) >= 0x7f800000) return error.NonFinite;
                return;
            }
            try self.activate(begin, end);
        }

        fn activate(self: *Job, begin: usize, end: usize) Error!void {
            try ops.siluArray(self.output[begin * self.bins .. end * self.bins]);
            if (self.next) |next| try next.spatialRows(begin, end);
        }

        inline fn convolve(self: *Job, comptime rows: usize, columns: [kernel_size][]const f32, first: usize, peak: ?*@Vector(4, u32)) void {
            @setFloatMode(.strict);
            const V = @Vector(4, f32);
            const area = kernel_size * kernel_size;
            const kernel = self.stage.spatial.weight[first * area ..][0 .. rows * area];
            const bias = self.stage.spatial.bias[first..][0..rows];
            const bins = self.bins;
            const out = self.spatial[first * bins ..][0 .. rows * bins];
            // Even/odd deinterleave gives the center and right taps. Carry
            // the previous odd lane for the left tap, initially zero padded.
            var previous: [kernel_size]V = @splat(@splat(0));
            var bin: usize = 0;
            while (bins - bin >= 4) : (bin += 4) {
                var taps4: [kernel_size * kernel_size]V = undefined;
                inline for (columns, 0..) |x, t| {
                    const a: V = x[2 * bin ..][0..4].*;
                    const b: V = x[2 * bin + 4 ..][0..4].*;
                    const odd = @shuffle(f32, a, b, @Vector(4, i32){ 1, 3, -2, -4 });
                    taps4[t] = @shuffle(f32, previous[t], odd, @Vector(4, i32){ 3, -1, -2, -3 });
                    taps4[3 + t] = @shuffle(f32, a, b, @Vector(4, i32){ 0, 2, -1, -3 });
                    taps4[6 + t] = odd;
                    previous[t] = odd;
                }
                var sums: [rows]V = @splat(@splat(0));
                inline for (taps4, 0..) |x, tap| {
                    inline for (0..rows) |r| sums[r] += x * @as(V, @splat(kernel[r * area + tap]));
                }
                inline for (0..rows) |r| {
                    const y = sums[r] + @as(V, @splat(bias[r]));
                    out[r * bins + bin ..][0..4].* = y;
                    // SiLU checks its own inputs; depthwise rows instead
                    // need to be checked before pointwise mixing.
                    if (peak) |p| p.* = @max(p.*, @as(@Vector(4, u32), @bitCast(@abs(y))));
                }
            }
            while (bin < bins) : (bin += 1) {
                inline for (0..rows) |r| {
                    var sum: f32 = 0;
                    for (0..kernel_size) |kf| {
                        const shifted = spec.stride * bin + kf;
                        if (shifted == 0) continue;
                        inline for (columns, 0..) |x, t| sum += x[shifted - 1] * kernel[r * area + kernel_size * kf + t];
                    }
                    const y = sum + bias[r];
                    out[r * bins + bin] = y;
                    if (peak) |p| p.*[0] = @max(p.*[0], @as(u32, @bitCast(@abs(y))));
                }
            }
        }

        fn pointwiseTile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
            const self: *Job = @ptrCast(@alignCast(raw));
            if (self.bins == 16) self.mix(16, begin, end) else self.mix(32, begin, end);
            self.activate(begin, end) catch self.invalid.store(true, .monotonic);
        }

        // Four output channels reuse each 16-bin load, including on the
        // wider stage. Keep the 64 accumulators in strict channel order.
        fn mix(self: *Job, comptime bins: usize, begin: usize, end: usize) void {
            @setFloatMode(.strict);
            const rows = 4;
            const V = @Vector(16, f32);
            const point = self.stage.pointwise.?;
            const count = point.bias.len;
            var first = begin;
            while (first < end) : (first += rows) {
                inline for (0..bins / 16) |stripe| {
                    const offset = stripe * 16;
                    var sum: [rows]V = @splat(@splat(0));
                    for (0..count) |k| {
                        const x: V = self.spatial[k * bins + offset ..][0..16].*;
                        inline for (0..rows) |r| sum[r] += @as(V, @splat(point.weight[(first + r) * count + k])) * x;
                    }
                    inline for (0..rows) |r| {
                        self.output[(first + r) * bins + offset ..][0..16].* = sum[r] + @as(V, @splat(point.bias[first + r]));
                    }
                }
            }
        }
    };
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

    fn bind(self: *Loader, comptime recipe: omni.Tensor) Error![]const u8 {
        const dtype = recipe.dtype(self.dtype);
        var buffer: [64]u8 = undefined;
        const key = if (self.block) |i|
            std.fmt.bufPrint(&buffer, spec.block_prefix ++ "{d}." ++ recipe.name, .{i}) catch unreachable
        else
            recipe.name;
        const view = self.file.findTensor(key) orelse return error.MissingTensor;
        if (view.dtype != dtype or !std.mem.eql(u64, view.dims, recipe.dims)) return error.TensorMismatch;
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

    fn fixed(self: *Loader, comptime recipe: omni.Tensor) Error![]const f32 {
        if (recipe.storage != .fixed) @compileError("expected F32 tensor");
        return floats(try self.bind(recipe));
    }

    fn matrix(self: *Loader, comptime recipe: omni.Tensor) Error!Matrix {
        return .{ .dtype = recipe.dtype(self.dtype), .data = try self.bind(recipe) };
    }

    fn linear(self: *Loader, comptime recipe: omni.Affine) Error!Linear {
        return .{ .weight = try self.matrix(recipe.weight), .bias = try self.fixed(recipe.bias) };
    }

    fn affine(self: *Loader, comptime recipe: omni.Affine) Error!Affine {
        return .{ .weight = try self.fixed(recipe.weight), .bias = try self.fixed(recipe.bias) };
    }

    fn layer(self: *Loader, index: usize) Error!Layer {
        self.block = index;
        defer self.block = null;
        const weights = spec.block;
        return .{
            .ln1 = try self.fixed(weights.ln1),
            .ln2 = try self.fixed(weights.ln2),
            .up = try self.matrix(weights.ffn_up),
            .gate = try self.matrix(weights.ffn_gate),
            .down = try self.matrix(weights.ffn_down),
            .op = switch (spec.layers[index]) {
                .sliding => .{ .attention = .{
                    .q = try self.matrix(weights.attn_q),
                    .k = try self.matrix(weights.attn_k),
                    .v = try self.matrix(weights.attn_v),
                    .output = try self.matrix(weights.attn_out),
                    .q_norm = try self.fixed(weights.attn_q_norm),
                    .k_norm = try self.fixed(weights.attn_k_norm),
                } },
                .conv => .{ .conv = .{
                    .input = try self.matrix(weights.conv_pw1),
                    .kernel = try self.fixed(weights.conv_dw),
                    .output = try self.matrix(weights.conv_pw2),
                } },
                else => unreachable,
            },
        };
    }

    fn checkComplete(self: *const Loader) Error!void {
        // The GGUF loader rejects duplicate names. Every bound key is unique;
        // count only the speech input graph, not generation or vision weights.
        var count: usize = 0;
        for (0..self.file.tensorCount()) |i| {
            const name = self.file.tensorAt(i).?.name;
            if (std.mem.startsWith(u8, name, omni.graph.depth.prefix) or std.mem.startsWith(u8, name, omni.graph.codec.prefix)) continue;
            if (std.mem.startsWith(u8, name, "a.") or std.mem.startsWith(u8, name, "mm.a.")) count += 1;
        }
        if (count != self.bound) return error.TensorMismatch;
    }
};

pub const Model = struct {
    file: gguf.Model,
    stages: [strides.len]Stage,
    pre_encode: Linear,
    layers: [block_count]Layer,
    post_ln: []const f32,
    projector_norm: Affine,
    projector_in: Linear,
    projector_out: Linear,
    schedule: RopeSchedule,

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
        const weights = spec.weights;
        model.stages = .{
            .{ .spatial = try loader.affine(weights.a_conv1d_0) },
            .{ .spatial = try loader.affine(weights.a_conv1d_2), .pointwise = try loader.affine(weights.a_conv1d_3) },
            .{ .spatial = try loader.affine(weights.a_conv1d_5), .pointwise = try loader.affine(weights.a_conv1d_6) },
        };
        model.pre_encode = try loader.linear(weights.a_pre_encode_out);
        for (&model.layers, 0..) |*layer, i| layer.* = try loader.layer(i);
        model.post_ln = try loader.fixed(weights.a_post_ln);
        model.projector_norm = try loader.affine(weights.mm_a_mlp_0);
        model.projector_in = try loader.linear(weights.mm_a_mlp_1);
        model.projector_out = try loader.linear(weights.mm_a_mlp_3);
        try loader.checkComplete();
        model.schedule = try RopeSchedule.init();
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
        data: [kernel_size][size]f32,

        fn at(self: *@This(), index: usize) *[size]f32 {
            return &self.data[index % kernel_size];
        }

        fn tail(self: *@This(), count: usize) Triplet {
            return timeTaps(.{ &self.data[0], &self.data[1], &self.data[2] }, count);
        }
    };
}

fn timeTaps(columns: [kernel_size][]const f32, count: usize) Triplet {
    const center = (count - 1) / spec.stride * spec.stride;
    return .{
        if (center == 0) null else columns[(center - 1) % kernel_size],
        columns[center % kernel_size],
        if (center + 1 < count) columns[(center + 1) % kernel_size] else null,
    };
}

fn emit(frames: usize, comptime stride: usize, flush: bool) bool {
    const complete = frames % stride == 0;
    return if (flush) !complete else complete;
}

const Downsampler = struct {
    input: Columns(mel_bins),
    first: Columns(channels * (mel_bins / strides[0])),
    second: Columns(channels * (mel_bins / strides[1])),

    fn advance(self: *Downsampler, exec: kernels.Execution, stages: *const [strides.len]Stage, columns: [kernel_size][]const f32, frames: usize, flush: bool, depth: []f32, dest: *[flat_size]f32) Error!bool {
        var jobs: [strides.len]Stage.Job = undefined;
        var n: usize = 0;
        if (emit(frames, strides[0], flush)) {
            jobs[n] = stages[0].job(timeTaps(columns, frames), &.{}, self.first.at((frames - 1) / strides[0]));
            n += 1;
        }
        const split = channels * (mel_bins / strides[1]);
        if (emit(frames, strides[1], flush)) {
            jobs[n] = stages[1].job(self.first.tail(ceilDiv(frames, strides[0])), depth[0..split], self.second.at((frames - 1) / strides[1]));
            n += 1;
        }
        const ready = emit(frames, strides[2], flush);
        if (ready) {
            // The final column is already flat in [channel][frequency] order.
            jobs[n] = stages[2].job(self.second.tail(ceilDiv(frames, strides[1])), depth[split..], dest);
            n += 1;
        }
        try Stage.Job.execute(exec, jobs[0..n]);
        return ready;
    }
};

const State = union(enum) { conv: ops.ShortConv, attention: ops.KVCache };
const tile_size = 16;
const Scratch = struct {
    flat: [tile_size * flat_size]f32,
    hidden: [tile_size * width]f32,
    phases: [tile_size * (head_dim / 2)]ops.Rope.Phase,
    graph: kernels.CausalBatch(spec, tile_size, flat_size, window),
};

comptime {
    const downsample_depth = channels * (mel_bins / strides[1]) + flat_size;
    if (downsample_depth > tile_size * width) @compileError("downsampler depth scratch exceeds graph branch");
}

const ProjectorActivation = struct {
    const grain = 512;

    values: []f32,
    bias: *const [embedding_length]f32,
    invalid: std.atomic.Value(bool) = .init(false),

    fn apply(exec: kernels.Execution, values: []f32, bias: *const [embedding_length]f32) Error!void {
        comptime std.debug.assert(embedding_length % grain == 0);
        var job: ProjectorActivation = .{ .values = values, .bias = bias };
        if (exec.pool) |pool| {
            try pool.run(values.len, grain, &job, tile, exec.cancel);
        } else try workers.runSerial(values.len, grain, &job, tile, exec.cancel);
        if (job.invalid.load(.monotonic)) return error.NonFinite;
    }

    fn tile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        const self: *ProjectorActivation = @ptrCast(@alignCast(raw));
        @setFloatMode(.strict);
        // The entire tile is inside one row. GELU rejects nonfinite sums,
        // so no separate serial bias pass or range reduction is needed.
        const values = self.values[begin..end];
        const bias = self.bias[begin % embedding_length ..][0..grain];
        for (values, bias) |*x, b| x.* += b;
        ops.geluArray(values) catch self.invalid.store(true, .monotonic);
    }
};

const Storage = struct {
    down: Downsampler,
    history: [spec.conv_count][(taps - 1) * width]f32,
    kv: [spec.attention_count][2][window * kv_width]f32,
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
        const end = if (final) positionCount(total) else total / spec.downsample;
        return end - self.num_positions;
    }

    /// Malformed requests do not consume frames. Execution failures, including
    /// cancellation after a cache update, invalidate and wipe the entire turn.
    fn process(self: *Session, features: mel.Features, output: []f32, final: bool, comptime layout: enum { mel_major, frame_major }) Error!Embeddings {
        const elements = try std.math.mul(usize, features.frames, mel_bins);
        if (elements != features.values.len) return error.InvalidShape;
        const count = try self.outputPositions(features.frames, final);
        const size = try std.math.mul(usize, count, embedding_length); // bounded by max_frames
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
        var pending: usize = 0;
        const ring = &self.storage.down.input;
        var columns: [kernel_size][]const f32 = .{ ring.at(0), ring.at(1), ring.at(2) };
        // A single mel-major frame is already contiguous, too.
        const contiguous = layout == .frame_major or features.frames == 1;
        var t: usize = 0;
        while (t < features.frames) {
            const take = @min(spec.stride - self.num_frames % spec.stride, features.frames - t);
            if (contiguous) {
                for (0..take) |i| {
                    columns[(self.num_frames + i) % kernel_size] = features.values[(t + i) * mel_bins ..][0..mel_bins];
                }
            } else {
                const a = ring.at(self.num_frames);
                if (take == 2) {
                    const b = ring.at(self.num_frames + 1);
                    for (a, b, 0..) |*x, *y, m| {
                        const pair = features.values[m * features.frames + t ..][0..2];
                        x.* = pair[0];
                        y.* = pair[1];
                    }
                } else for (a, 0..) |*x, m| {
                    x.* = features.values[m * features.frames + t];
                }
            }
            t += take;
            self.num_frames += take;
            if (self.num_frames % spec.stride != 0) break;
            if (try self.advance(columns, false, pending)) pending += 1;
            if (pending == tile_size) {
                try self.encodeTile(pending, try tileOutput(values, self.num_positions - start, pending));
                pending = 0;
            }
        }
        if (final) {
            if (self.num_frames % spec.downsample != 0 and try self.advance(columns, true, pending)) pending += 1;
        } else if (contiguous) {
            // Borrow contiguous frames during this call. Retain only the last
            // odd column and an unmatched center, never a caller's pointer.
            const keep = @min(features.frames, 1 + self.num_frames % spec.stride);
            for (self.num_frames - keep..self.num_frames) |i| @memcpy(ring.at(i), columns[i % kernel_size]);
        }
        if (pending != 0) try self.encodeTile(pending, try tileOutput(values, self.num_positions - start, pending));
        if (self.exec.cancel) |cancel| try cancel.check();
        std.debug.assert(self.num_positions - start == count);
        if (final) {
            self.wipe();
            self.finished = true;
        }
        return .{ .positions = count, .values = values };
    }

    fn advance(self: *Session, columns: [kernel_size][]const f32, flush: bool, pending: usize) Error!bool {
        if (self.exec.cancel) |cancel| try cancel.check();
        const scratch = &self.storage.scratch;
        const dest = scratch.flat[pending * flat_size ..][0..flat_size];
        // The graph branch is idle until all the tile's flat rows are ready.
        return self.storage.down.advance(self.exec, &self.model.stages, columns, self.num_frames, flush, &scratch.graph.branch, dest);
    }

    fn encodeTile(self: *Session, n: usize, output: []f32) Error!void {
        const s = &self.storage.scratch;
        const batch = &s.graph.batch;
        const hidden = s.hidden[0 .. n * width];
        const branch = s.graph.branch[0..hidden.len];
        try self.model.pre_encode.forward(batch, self.exec, n, s.flat[0 .. n * flat_size], hidden);
        const table = try self.model.schedule.precompute(self.num_positions, s.phases[0 .. n * (head_dim / 2)]);
        for (&self.model.layers, &self.states) |*layer, *state| {
            try s.graph.runLayer(self.exec, hidden, layer, state, rope, table, window);
        }
        try ops.rmsNorm(hidden, hidden, width, self.model.post_ln);
        const norm = self.model.projector_norm;
        try ops.layerNorm(hidden, branch, width, norm.weight, norm.bias, spec.projector_eps);
        // The pre-encoder consumed the entire flat tile before the first layer.
        const projected = s.flat[0 .. n * embedding_length];
        const input = self.model.projector_in;
        try batch.project(self.exec, n, input.weight, branch, projected);
        try ProjectorActivation.apply(self.exec, projected, input.bias[0..embedding_length]);
        try self.model.projector_out.forward(batch, self.exec, n, projected, output);
        self.num_positions += n;
    }
};

const empty_audio_mapping: [0]u8 align(std.heap.page_size_min) = .{};

fn testAudioModel(kernel: []const f32) !Model {
    const matrix: Matrix = .{ .dtype = .F32, .data = &.{} };
    const affine: Affine = .{ .weight = &.{}, .bias = &.{} };
    const linear: Linear = .{ .weight = matrix, .bias = &.{} };
    var layers: [block_count]Layer = undefined;
    for (&layers, 0..) |*layer, i| {
        if (spec.layers[i] == .conv) {
            layer.* = .{
                .ln1 = &.{},
                .ln2 = &.{},
                .up = matrix,
                .gate = matrix,
                .down = matrix,
                .op = .{ .conv = .{ .input = matrix, .kernel = kernel, .output = matrix } },
            };
        } else {
            layer.* = .{
                .ln1 = &.{},
                .ln2 = &.{},
                .up = matrix,
                .gate = matrix,
                .down = matrix,
                .op = .{ .attention = .{
                    .q = matrix,
                    .k = matrix,
                    .v = matrix,
                    .output = matrix,
                    .q_norm = &.{},
                    .k_norm = &.{},
                } },
            };
        }
    }
    const schedule = try RopeSchedule.init();
    return .{
        .file = .{
            .arena = std.heap.ArenaAllocator.init(testing.allocator),
            .mapping = &empty_audio_mapping,
            .version = 0,
            .alignment = 0,
            .data_offset = 0,
            .fields = .empty,
            .tensors = .empty,
        },
        .stages = .{
            .{ .spatial = affine },
            .{ .spatial = affine, .pointwise = affine },
            .{ .spatial = affine, .pointwise = affine },
        },
        .pre_encode = linear,
        .layers = layers,
        .post_ln = &.{},
        .projector_norm = affine,
        .projector_in = linear,
        .projector_out = linear,
        .schedule = schedule,
    };
}

test "audio command durations fit the derived 32K frame and position capacity" {
    const cases = [_]struct { seconds: usize, samples: usize, frames: usize, positions: usize }{
        .{ .seconds = 1, .samples = 16_000, .frames = 99, .positions = 13 },
        .{ .seconds = 2, .samples = 32_000, .frames = 199, .positions = 25 },
        .{ .seconds = 3, .samples = 48_000, .frames = 299, .positions = 38 },
        .{ .seconds = 4, .samples = 64_000, .frames = 399, .positions = 50 },
        .{ .seconds = 5, .samples = 80_000, .frames = 499, .positions = 63 },
        .{ .seconds = 6, .samples = 96_000, .frames = 599, .positions = 75 },
        .{ .seconds = 7, .samples = 112_000, .frames = 699, .positions = 88 },
    };
    const options: mel.Options = .{};
    for (cases) |case| {
        try testing.expectEqual(case.frames, try mel.frameCount(case.samples));
        try testing.expectEqual(case.positions, positionCount(case.frames));
        try testing.expect(case.samples <= options.max_samples);
        try testing.expect(case.frames <= max_frames);
        try testing.expect(case.positions <= omni.Text.max_seq);
    }
    try testing.expectEqual(@as(usize, 8), spec.downsample);
    try testing.expectEqual(omni.Text.max_seq * spec.downsample, max_frames);
    try testing.expectEqual(@as(usize, 32_768 * 8), max_frames);
    try testing.expectEqual(omni.Text.max_seq, positionCount(max_frames));
    try testing.expectEqual(@as(usize, 0), positionCount(0));
    try testing.expectEqual(@as(usize, 1), positionCount(1));
    try testing.expectEqual(@as(usize, 1), positionCount(8));
    try testing.expectEqual(@as(usize, 2), positionCount(9));
}

test "audio session capacities and malformed requests fail closed without model weights" {
    const allocator = testing.allocator;
    var kernel: [width * taps]f32 = @splat(0);
    const model = try testAudioModel(&kernel);

    try testing.expectError(error.InvalidSequenceLength, Session.init(allocator, &model, 0));
    try testing.expectError(error.InvalidSequenceLength, Session.init(allocator, &model, max_frames + 1));

    var small = try Session.init(allocator, &model, 8);
    defer small.deinit();
    try testing.expectEqual(@as(usize, 1), try small.outputPositions(8, false));
    try testing.expectEqual(@as(usize, 1), try small.outputPositions(8, true));
    try testing.expectError(error.SequenceTooLong, small.outputPositions(9, false));
    try testing.expectError(error.SequenceTooLong, small.outputPositions(9, true));
    small.num_frames = 1; // One pending frame makes the cumulative addition overflow.
    try testing.expectError(error.Overflow, small.outputPositions(std.math.maxInt(usize), false));
    small.num_frames = 0;
    try testing.expectError(error.InvalidShape, small.outputPositions(0, true));
    try testing.expectEqual(@as(usize, 0), try small.outputPositions(0, false));

    var rows: [9][mel_bins]f32 = undefined;
    var mel_major: [9 * mel_bins]f32 = undefined;
    for (&rows, 0..) |*row, t| {
        for (row, 0..) |*x, m| {
            x.* = @as(f32, @floatFromInt((t * 7 + m) % 19 + 1)) / 32.0;
            mel_major[m * 9 + t] = x.*;
        }
    }
    try testing.expectError(error.SequenceTooLong, small.processFrames(&rows, &.{}, false));
    try testing.expectError(error.SequenceTooLong, small.push(.{ .frames = 9, .values = &mel_major }, &.{}));
    try testing.expectError(error.SequenceTooLong, small.encode(.{ .frames = 9, .values = &mel_major }, &.{}));
    try testing.expectEqual(@as(usize, 0), small.num_frames);

    const one_mel: [mel_bins]f32 = rows[0];
    try testing.expectError(error.InvalidShape, small.push(.{ .frames = 1, .values = one_mel[0 .. mel_bins - 1] }, &.{}));
    try testing.expectError(error.Overflow, small.encode(.{ .frames = std.math.maxInt(usize), .values = &one_mel }, &.{}));
    try testing.expectEqual(@as(usize, 0), small.num_frames);

    try testing.expectEqual(@as(usize, 0), (try small.processFrames(rows[0..1], &.{}, false)).positions);
    try testing.expectEqual(@as(usize, 1), small.num_frames);
    const bad: [mel_bins]f32 = @splat(std.math.inf(f32));
    try testing.expectError(error.NonFinite, small.push(.{ .frames = 1, .values = &bad }, &.{}));
    try testing.expectEqual(@as(usize, 1), small.num_frames);
    var output: [embedding_length]f32 = undefined;
    try testing.expectError(error.OutputTooSmall, small.finish(output[0 .. embedding_length - 1]));
    try testing.expectEqual(@as(usize, 1), small.num_frames);
    small.reset();
    try testing.expectEqual(@as(usize, 0), small.num_frames);

    var full = try Session.init(allocator, &model, max_frames);
    defer full.deinit();
    try testing.expectEqual(omni.Text.max_seq, try full.outputPositions(max_frames, false));
    try testing.expectEqual(omni.Text.max_seq, try full.outputPositions(max_frames, true));
    try testing.expectError(error.SequenceTooLong, full.outputPositions(max_frames + 1, true));
}

test "audio chunked position counts match one-shot durations and finalize once" {
    var kernel: [width * taps]f32 = @splat(0);
    const model = try testAudioModel(&kernel);
    var session = try Session.init(testing.allocator, &model, 699);
    defer session.deinit();
    const pattern = [_]usize{ 1, 159, 160, 161, 399, 400, 401, 127 };
    for ([_]struct { frames: usize, positions: usize }{
        .{ .frames = 99, .positions = 13 },
        .{ .frames = 299, .positions = 38 },
        .{ .frames = 699, .positions = 88 },
    }) |case| {
        session.reset();
        var remaining = case.frames;
        var emitted: usize = 0;
        var index: usize = 0;
        while (remaining != 0) {
            const take = @min(remaining, pattern[index % pattern.len]);
            const added = try session.outputPositions(take, false);
            session.num_frames += take;
            session.num_positions += added;
            emitted += added;
            remaining -= take;
            index += 1;
        }
        try testing.expectEqual(case.frames / spec.downsample, emitted);
        const tail = try session.outputPositions(0, true);
        try testing.expectEqual(case.positions - case.frames / spec.downsample, tail);
        emitted += tail;
        try testing.expectEqual(case.positions, emitted);
        try testing.expectEqual(positionCount(case.frames), emitted);
    }
    try testing.expectError(error.SequenceTooLong, session.outputPositions(1, false));
}

test "audio session reset and cancellation wipe state and written output without weights" {
    var kernel: [width * taps]f32 = @splat(0);
    const model = try testAudioModel(&kernel);
    var session = try Session.init(testing.allocator, &model, 32);
    defer session.deinit();
    var rows: [1][mel_bins]f32 = undefined;
    for (0..mel_bins) |m| rows[0][m] = @as(f32, @floatFromInt(m + 1)) / 128.0;

    const partial = try session.processFrames(rows[0..1], &.{}, false);
    try testing.expectEqual(@as(usize, 0), partial.positions);
    try testing.expectEqual(@as(usize, 1), session.num_frames);
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
    session.reset();
    try testing.expectEqual(@as(usize, 0), session.num_frames);
    try testing.expectEqual(@as(usize, 0), session.num_positions);
    try testing.expect(!session.finished);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));

    _ = try session.processFrames(rows[0..1], &.{}, false);
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
    var output: [embedding_length]f32 = @splat(std.math.nan(f32));
    var cancel: workers.CancelToken = .{};
    cancel.cancel();
    session.exec.cancel = &cancel;
    try testing.expectError(error.Cancelled, session.finish(&output));
    session.exec.cancel = null;
    try testing.expectEqual(@as(usize, 0), session.num_frames);
    try testing.expectEqual(@as(usize, 0), session.num_positions);
    try testing.expect(!session.finished);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&output), 0));
    session.reset();
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
}
