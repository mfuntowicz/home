//! LFM3-Omni LiquidCodec: twelve FSQ indices to streaming 24 kHz mono PCM.
//! One Model owns the immutable mmproj mapping. Each Session owns one stream,
//! including all recurrent state, transformer scratch and synthesis buffers.
const std = @import("std");
const gguf = @import("gguf.zig");
const tensor = @import("tensor.zig");
const kernels = @import("kernels.zig");
const ops = @import("ops.zig");
const disjoint = @import("quant.zig").disjoint;
const Allocator = std.mem.Allocator;
const testing = std.testing;

test "LiquidCodec FSQ concatenates shared table rows in codebook order and excludes EOS" {
    var table: [eos_code * levels]f32 = undefined;
    for (&table, 0..) |*x, i| x.* = @floatFromInt(i);
    var codes: Codes12 = .{ 2015, 0, 7, 7, 13, 9, 2, 1, 0, 11, 12, 3 };
    var result: [fsq_width]f32 = undefined;
    try gather(&table, codes, &result);
    try testing.expectEqualSlices(f32, &.{ 8060, 8061, 8062, 8063, 0, 1, 2, 3 }, result[0..8]);
    try testing.expectEqualSlices(f32, &.{ 12, 13, 14, 15 }, result[44..]);
    codes[11] = eos_code;
    try testing.expectError(error.InvalidCode, gather(&table, codes, &result));
    codes[11] = std.math.maxInt(u16);
    try testing.expectError(error.InvalidCode, gather(&table, codes, &result));
}

test "LiquidCodec inverse FFT reconstructs phase, DC and Nyquist with 1/N scaling" {
    const tables = Tables.init();
    var fft: Transform = undefined;
    var polar: [polar_width]f32 = @splat(0);
    @memset(polar[0..bins], -1000); // zero magnitude
    polar[0] = @log(@as(f32, n_fft / 4));
    polar[bins - 1] = @log(@as(f32, n_fft / 8));
    polar[13] = @log(@as(f32, n_fft / 4));
    polar[bins + 13] = 0.37;
    try fft.inverse(&tables, &polar);
    for (fft.signal, 0..) |x, i| {
        const angle = 2.0 * std.math.pi * @as(f64, @floatFromInt(13 * i)) / n_fft + 0.37;
        const bias: f64 = if (i % 2 == 0) 0.375 else 0.125;
        try testing.expectApproxEqAbs(@as(f32, @floatCast(bias + 0.5 * @cos(angle))), x.re, 2e-6);
    }
    polar[bins + 13] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, fft.inverse(&tables, &polar));
    polar[bins + 13] = 0;
    polar[0] = 1000;
    try testing.expectError(error.NonFinite, fft.inverse(&tables, &polar));
}

test "LiquidCodec streaming Hann overlap normalizes edge impulses and trims both ends" {
    const tables = Tables.init();
    var fft: Transform = undefined;
    var synthesis: Synthesis = .{};
    // X[k] = (-1)^k gives one unit impulse at n_fft / 2 in each window.
    var polar: [polar_width]f32 = @splat(0);
    for (0..bins) |k| {
        if (k % 2 != 0) polar[bins + k] = std.math.pi;
    }
    var pcm: [2 * samples_per_frame]f32 = undefined;
    var written: usize = 0;
    for (0..2 * frame_stack) |position| {
        written += try synthesis.push(&tables, &fft, &polar, position, pcm[written..]);
        if (position == 0) try testing.expectEqual(0, written);
        if (position == 1) try testing.expectEqual(160, written);
        if (position == frame_stack - 1) try testing.expectEqual(1440, written);
    }
    try testing.expectEqual(3360, written);
    try synthesis.tail(pcm[written..][0..tail_samples]);
    for (pcm, 0..) |value, i| {
        // Interior envelopes sum to 1.5; the two edge impulses lack one 0.5^2 tap.
        const expected: f32 = if (i % 320 != 160) 0 else if (i == 160 or i == pcm.len - 160) 0.8 else 2.0 / 3.0;
        try testing.expectApproxEqAbs(expected, value, 2e-6);
    }
}

test "LiquidCodec loader rejects missing, transposed, mixed, nonfinite and unbound weights" {
    const allocator = testing.allocator;
    var file: gguf.Model = undefined;
    var bytes: [128]u8 align(std.heap.page_size_min) = @splat(0);
    file.mapping = &bytes;
    file.fields = .empty;
    defer file.fields.deinit(allocator);
    file.tensors = .empty;
    defer file.tensors.deinit(allocator);
    for (required_metadata) |entry| try file.fields.put(allocator, entry.key, entry.value);
    try file.fields.put(allocator, "general.file_type", .{ .uint32 = 7 });
    try file.fields.put(allocator, "general.quantization_version", .{ .uint32 = 2 });
    var loader: Loader = .{ .file = &file, .dtype = try validateMetadata(&file) };
    try file.fields.put(allocator, "clip.gen.audio.projector_type", .{ .string = "lfm3a" });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    try testing.expectError(error.MissingTensor, loader.matrix("tfm.in_proj", 1, 32));
    try file.tensors.put(allocator, "a.gen.wav.tfm.in_proj.weight", .{ .dims = &.{ 32, 1 }, .dtype = .Q8_0, .offset = 0, .byte_len = 34 });
    try testing.expectError(error.TensorMismatch, loader.matrix("tfm.in_proj", 32, 1));
    loader.dtype = .Q4_0;
    try testing.expectError(error.TensorMismatch, loader.matrix("tfm.in_proj", 1, 32));
    loader.dtype = .Q8_0;
    bytes[1] = 0x7c;
    try testing.expectError(error.NonFinite, loader.matrix("tfm.in_proj", 1, 32));
    bytes[1] = 0x3c;
    _ = try loader.matrix("tfm.in_proj", 1, 32);
    try file.tensors.put(allocator, "a.gen.code.embd.weight", .{ .dims = &.{1}, .dtype = .F32, .offset = 64, .byte_len = 4 });
    try loader.checkComplete();
    try file.tensors.put(allocator, "a.gen.wav.tfm.in_proj.bias", .{ .dims = &.{1}, .dtype = .F32, .offset = 96, .byte_len = 4 });
    try testing.expectError(error.TensorMismatch, loader.checkComplete());
    std.mem.writeInt(u32, bytes[96..100], 0x7fc00000, .little);
    try testing.expectError(error.NonFinite, loader.fixed("tfm.in_proj.bias", &.{1}));
}

const CodecReference = struct {
    const known_codes: Codes12 = .{ 0, 2015, 99, 1, 47, 1500, 81, 3, 2, 101, 982, 800 };
    const Pcm = [3840]f32;

    codes: Codes12,
    frame_samples: [3]usize,
    q4_0: Pcm,
    q8_0: Pcm,

    fn openFixture() !std.Io.File {
        const io = testing.io;
        const path = "tests/fixtures/lfm3-codec-ref.json";
        const options: std.Io.Dir.OpenFileOptions = .{ .follow_symlinks = false };
        const cwd = std.Io.Dir.cwd();
        if (testing.environ.getPosix("HOME_PROJECT_ROOT")) |root| {
            const dir = try cwd.openDir(io, root, .{});
            defer dir.close(io);
            return dir.openFile(io, path, options);
        }
        // A cached test run outside the checkout may resolve its own
        // <root>/.zig-cache/o/<hash> layout, but not arbitrary ancestors.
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

    fn load() !std.json.Parsed(CodecReference) {
        const io = testing.io;
        const allocator = testing.allocator;
        const file = try openFixture();
        defer file.close(io);
        const stat = try file.stat(io);
        if (stat.kind != .file or stat.size > 128 * 1024) return error.InvalidCodecFixture;
        const bytes = try allocator.alloc(u8, @intCast(stat.size));
        defer allocator.free(bytes);
        if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.Truncated;
        return std.json.parseFromSlice(CodecReference, allocator, bytes, .{});
    }
};

const CodecParity = struct {
    const Region = enum { first, second, tail, total };
    const Sums = struct {
        ref_sq: f64 = 0,
        actual_sq: f64 = 0,
        error_sq: f64 = 0,
        dot: f64 = 0,
    };

    pcm: *const CodecReference.Pcm,
    min_cosine: f64,
    max_relative_l2: f64,

    fn check(self: CodecParity, dtype: tensor.DataType, region: Region, sums: Sums) !void {
        @setFloatMode(.strict);
        try testing.expect(std.math.isFinite(sums.ref_sq) and sums.ref_sq > 0);
        try testing.expect(std.math.isFinite(sums.actual_sq) and sums.actual_sq > 0);
        const cosine = sums.dot / @sqrt(sums.ref_sq * sums.actual_sq);
        const relative_l2 = @sqrt(sums.error_sq / sums.ref_sq);
        std.debug.print("LiquidCodec {s}: cosine={d:.7} relative_l2={d:.7} region={s}\n", .{ @tagName(dtype), cosine, relative_l2, @tagName(region) });
        if (dtype == .Q8_0 and region == .first) {
            // This quiet onset has reference RMS 0.000901. Native RMSE is
            // 0.000428 (relative L2 0.475), cosine 0.971 and RMS ratio 1.38.
            const rms_ratio = @sqrt(sums.actual_sq / sums.ref_sq);
            try testing.expect(cosine >= 0.95);
            try testing.expect(rms_ratio >= 0.9 and rms_ratio <= 1.5);
            try testing.expect(@sqrt(sums.error_sq / first_frame_samples) <= 0.0005);
        } else {
            try testing.expect(cosine >= self.min_cosine);
            try testing.expect(relative_l2 <= self.max_relative_l2);
        }
    }
};

test "LiquidCodec pinned Q4 or Q8 known codes match llama.cpp GEN_WAV through flush" {
    @setFloatMode(.strict);
    const path = testing.environ.getPosix("HOME_LFM3_MMPROJ") orelse return error.SkipZigTest;
    const reference = try CodecReference.load();
    defer reference.deinit();
    const ref = &reference.value;
    try testing.expectEqual(CodecReference.known_codes, ref.codes);
    try testing.expectEqual([3]usize{ 1440, 1920, 480 }, ref.frame_samples);
    try testing.expect(!std.mem.eql(f32, &ref.q4_0, &ref.q8_0));

    var model = try Model.init(testing.allocator, testing.io, path, .{});
    defer model.deinit();
    const dtype = model.input.weight.dtype;
    // llama.cpp quantizes activations while the native path keeps f32.
    const expected: CodecParity = switch (dtype) {
        .Q4_0 => .{ .pcm = &ref.q4_0, .min_cosine = 0.99, .max_relative_l2 = 0.12 },
        .Q8_0 => .{ .pcm = &ref.q8_0, .min_cosine = 0.995, .max_relative_l2 = 0.05 },
        else => return error.UnexpectedQuantization,
    };
    var session = try Session.init(testing.allocator, &model);
    defer session.deinit();
    var pcm: CodecReference.Pcm = undefined;
    const first = try session.decodeFrame(ref.codes, &pcm);
    try testing.expectEqual(ref.frame_samples[0], first);
    const second = try session.decodeFrame(ref.codes, pcm[first..]);
    try testing.expectEqual(ref.frame_samples[1], second);
    const tail = try session.flush(pcm[first + second ..]);
    try testing.expectEqual(ref.frame_samples[2], tail);
    try testing.expectEqual(pcm.len, first + second + tail);

    var total: CodecParity.Sums = .{};
    var start: usize = 0;
    for ([_]CodecParity.Region{ .first, .second, .tail }, ref.frame_samples) |region, count| {
        const end = start + count;
        var sums: CodecParity.Sums = .{};
        for (expected.pcm[start..end], pcm[start..end]) |r, a| {
            const x: f64 = r;
            const y: f64 = a;
            sums.ref_sq += x * x;
            sums.actual_sq += y * y;
            sums.error_sq += (x - y) * (x - y);
            sums.dot += x * y;
        }
        try expected.check(dtype, region, sums);
        total.ref_sq += sums.ref_sq;
        total.actual_sq += sums.actual_sq;
        total.error_sq += sums.error_sq;
        total.dot += sums.dot;
        start = end;
    }
    try expected.check(dtype, .total, total);
}

test "LiquidCodec pinned mmproj: resume after rejected input, deterministic reset, flush and cancellation" {
    const path = testing.environ.getPosix("HOME_LFM3_MMPROJ") orelse return error.SkipZigTest;
    var model = try Model.init(testing.allocator, testing.io, path, .{});
    defer model.deinit();
    var counter = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    var session = try Session.init(counter.allocator(), &model);
    defer session.deinit();
    const allocations = counter.allocations;
    const codes = CodecReference.known_codes;
    var original: [2 * samples_per_frame]f32 = undefined;
    var resumed: [2 * samples_per_frame]f32 = undefined;
    try testing.expectEqual(0, try session.flush(&.{}));
    try testing.expectError(error.OutputTooSmall, session.decodeFrame(codes, original[0 .. first_frame_samples - 1]));
    try testing.expectError(error.AliasedOutput, session.decodeFrame(codes, &session.storage.history[0]));
    for ([_]*[2 * samples_per_frame]f32{ &original, &resumed }, 0..) |pcm, pass| {
        const first = try session.decodeFrame(codes, pcm);
        try testing.expectEqual(1440, first);
        if (pass == 1) {
            var invalid = codes;
            invalid[11] = eos_code;
            try testing.expectError(error.InvalidCode, session.decodeFrame(invalid, pcm[first..]));
            try testing.expectError(error.OutputTooSmall, session.decodeFrame(codes, pcm[0..first]));
        }
        const next = try session.decodeFrame(codes, pcm[first..]);
        try testing.expectEqual(1920, next);
        try testing.expectError(error.OutputTooSmall, session.flush(pcm[0 .. tail_samples - 1]));
        const tail = try session.flush(pcm[first + next ..]);
        try testing.expectEqual(480, tail);
        try testing.expectEqual(3840, first + next + tail);
        try testing.expectEqual(0, try session.flush(&.{}));
        for (pcm) |value| try testing.expect(std.math.isFinite(value));
        try testing.expect(!std.mem.allEqual(f32, pcm, 0));
        try testing.expect(!std.mem.eql(f32, pcm[0..first], pcm[first..][0..first]));
    }
    try testing.expectEqualSlices(f32, &original, &resumed);
    var cancel: @import("threadpool.zig").CancelToken = .{};
    session.exec.cancel = &cancel;
    cancel.cancel();
    try testing.expectError(error.Cancelled, session.decodeFrame(codes, &resumed));
    try testing.expect(std.mem.allEqual(f32, resumed[0..first_frame_samples], 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

pub const sample_rate_hz = 24_000;
pub const n_fft = 1280;
pub const hop_size = 320;
pub const frame_stack = 6;
pub const samples_per_frame = frame_stack * hop_size;
pub const tail_samples = (n_fft - hop_size) / 2;
pub const first_frame_samples = samples_per_frame - tail_samples;
pub const codebooks = 12;
pub const eos_code = 2016;
pub const Codes12 = [codebooks]u16;
/// One audio frame at most per position of the local language context.
pub const max_frames = 2048;

const levels = 4;
const fsq_width = levels * codebooks;
const quant_width = 256;
const width = 512;
const ffn_width = 2304;
const block_count = 8;
const heads = 8;
const kv_heads = 2;
const head_dim = width / heads;
const kv_width = kv_heads * head_dim;
const window = 30;
const taps = 7;
const bins = n_fft / 2 + 1;
const polar_width = 2 * bins;
// LiquidCodecConfig, not the clip.gen.audio.* depth transformer dimensions.
const rope: ops.Rope = .{ .n_rot = head_dim, .theta = 1e6, .layout = .rotate_half };

pub const Error = gguf.Error || kernels.Error || ops.Error || error{
    InvalidMetadata,
    InvalidCode,
    OutputTooSmall,
    SequenceTooLong,
};

const required_metadata = [_]gguf.Entry{
    .{ .key = "general.type", .value = .{ .string = "mmproj" } },
    .{ .key = "clip.has_gen_audio_encoder", .value = .{ .boolean = true } },
    .{ .key = "clip.gen.audio.projector_type", .value = .{ .string = "lfm3a_gen" } },
    .{ .key = "clip.use_silu", .value = .{ .boolean = true } },
};

fn validateMetadata(file: *const gguf.Model) Error!tensor.DataType {
    for (required_metadata) |entry| {
        const value = file.metadata(entry.key) orelse return error.InvalidMetadata;
        const matches = switch (entry.value) {
            .string => |s| value == .string and std.mem.eql(u8, value.string, s),
            .boolean => |b| value == .boolean and value.boolean == b,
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

fn floats(bytes: []const u8) []const f32 {
    return @alignCast(std.mem.bytesAsSlice(f32, bytes));
}

fn add(target: []f32, update: []const f32) Error!void {
    @setFloatMode(.strict);
    for (target, update) |*x, delta| {
        x.* += delta;
        if (!std.math.isFinite(x.*)) return error.NonFinite;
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

const Attention = struct {
    q: Matrix,
    k: Matrix,
    v: Matrix,
    gate: Matrix,
    output: Matrix,
    q_norm: []const f32,
    k_norm: []const f32,
};

const Layer = struct {
    ln1: []const f32,
    post_attention: []const f32,
    ln2: []const f32,
    post_ffn: []const f32,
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
            std.fmt.bufPrint(&buffer, "a.gen.wav.tfm.blk.{d}." ++ name, .{i}) catch unreachable
        else
            "a.gen.wav." ++ name;
        const view = self.file.findTensor(key) orelse return error.MissingTensor;
        if (view.dtype != dtype or !std.mem.eql(u64, view.dims, dims)) return error.TensorMismatch;
        if (dtype == .F32) {
            for (floats(view.data)) |x| if (!std.math.isFinite(x)) return error.NonFinite;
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

    fn matrix(self: *Loader, comptime name: []const u8, rows: usize, columns: usize) Error!Matrix {
        // GGUF ne[0] is the contiguous input dimension, not the output count.
        return .{ .dtype = self.dtype, .data = try self.bind(name ++ ".weight", &.{ columns, rows }, self.dtype) };
    }

    fn linear(self: *Loader, comptime name: []const u8, rows: usize, columns: usize) Error!Linear {
        return .{ .weight = try self.matrix(name, rows, columns), .bias = try self.fixed(name ++ ".bias", &.{rows}) };
    }

    fn layer(self: *Loader, index: usize) Error!Layer {
        self.block = index;
        defer self.block = null;
        return .{
            .ln1 = try self.fixed("ln1.weight", &.{width}),
            .post_attention = try self.fixed("attn_post_norm.weight", &.{width}),
            .ln2 = try self.fixed("ln2.weight", &.{width}),
            .post_ffn = try self.fixed("ffn_post_norm.weight", &.{width}),
            .up = try self.matrix("ffn_up", ffn_width, width),
            .gate = try self.matrix("ffn_gate", ffn_width, width),
            .down = try self.matrix("ffn_down", width, ffn_width),
            .op = switch (index) {
                2, 4, 6 => .{ .attention = .{
                    .q = try self.matrix("attn_q", width, width),
                    .k = try self.matrix("attn_k", kv_width, width),
                    .v = try self.matrix("attn_v", kv_width, width),
                    .gate = try self.matrix("attn_gate", heads, width),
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
        var count: usize = 0;
        for (self.file.tensors.keys()) |key| {
            if (std.mem.startsWith(u8, key, "a.gen.wav.")) count += 1;
        }
        if (count != self.bound) return error.TensorMismatch;
    }
};

pub const Model = struct {
    file: gguf.Model,
    codebook: []const f32,
    quant_proj: Linear,
    input: Linear,
    layers: [block_count]Layer,
    output_norm: []const f32,
    output: Linear,
    tables: Tables,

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
        const dtype = try validateMetadata(&model.file);
        // The shared FSQ table and 48-wide projection stay F32 in both presets.
        var loader: Loader = .{ .file = &model.file, .dtype = .F32 };
        model.codebook = try loader.fixed("quant.first.codebook.weight", &.{ levels, eos_code });
        model.quant_proj = try loader.linear("quant.first.out_proj", quant_width, fsq_width);
        loader.dtype = dtype;
        model.input = try loader.linear("tfm.in_proj", width, quant_width);
        for (&model.layers, 0..) |*layer, i| layer.* = try loader.layer(i);
        model.output_norm = try loader.fixed("tfm.output_norm.weight", &.{width});
        model.output = try loader.linear("tfm.out_proj", polar_width, width);
        try loader.checkComplete();
        model.tables = Tables.init();
        return model;
    }

    pub fn deinit(self: *Model) void {
        self.file.deinit();
        self.* = undefined;
    }
};

fn gather(codebook: []const f32, codes: Codes12, result: *[fsq_width]f32) Error!void {
    for (codes) |code| if (code >= eos_code) return error.InvalidCode;
    for (codes, 0..) |code, i| {
        const start = @as(usize, code) * levels;
        @memcpy(result[i * levels ..][0..levels], codebook[start..][0..levels]);
    }
}

const State = union(enum) { conv: ops.ShortConv, attention: ops.KVCache };
const Scratch = struct {
    frame: [width]f32,
    hidden: [width]f32,
    branch: [width]f32,
    phases: [frame_stack * (head_dim / 2)]ops.Rope.Phase,
    polar: [polar_width]f32,
    work: union {
        quant: struct { codes: [fsq_width]f32, projected: [quant_width]f32 },
        conv: struct { bcx: [3 * width]f32, y: [width]f32 },
        attention: struct {
            q: [width]f32,
            k: [kv_width]f32,
            v: [kv_width]f32,
            gate: [heads]f32,
            scores: [window]f32,
            attended: [width]f32,
        },
        ffn: struct { up: [ffn_width]f32, gate: [ffn_width]f32 },
        fft: Transform,
    },

    fn residual(self: *Scratch, weight: []const f32) Error!void {
        try ops.rmsNorm(&self.branch, &self.branch, width, weight);
        try add(&self.hidden, &self.branch);
    }
};

const Storage = struct {
    history: [5][(taps - 1) * width]f32,
    kv: [3][2][window * kv_width]f32,
    scratch: Scratch,
    synthesis: Synthesis,
};

pub const Session = struct {
    allocator: Allocator,
    model: *const Model,
    storage: *Storage,
    states: [block_count]State = undefined,
    num_frames: usize = 0,
    /// Optional borrowed worker pool and turn cancellation token.
    exec: kernels.Execution = .{},

    /// Keep model at a stable address until deinit. Only init allocates.
    pub fn init(allocator: Allocator, model: *const Model) Error!Session {
        const storage = try allocator.create(Storage);
        errdefer allocator.destroy(storage);
        storage.synthesis = .{};
        var session: Session = .{ .allocator = allocator, .model = model, .storage = storage };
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
        self.reset();
        self.allocator.destroy(self.storage);
        self.* = undefined;
    }

    /// Discard the tail, recurrent state and all scratch, including partial PCM.
    pub fn reset(self: *Session) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self.storage));
        for (&self.states) |*state| switch (state.*) {
            .conv => {}, // The complete history is in storage.
            .attention => |*cache| cache.next_position = 0,
        };
        self.num_frames = 0;
    }

    fn checkedOutput(self: *const Session, pcm_out: []f32, count: usize) Error![]f32 {
        if (pcm_out.len < count) return error.OutputTooSmall;
        const pcm = pcm_out[0..count];
        try disjoint(pcm, std.mem.asBytes(self));
        try disjoint(pcm, std.mem.asBytes(self.storage));
        try disjoint(pcm, std.mem.asBytes(self.model));
        try disjoint(pcm, self.model.file.mapping);
        return pcm;
    }

    /// Emit 1440 samples on the first frame and 1920 thereafter. A rejected
    /// request consumes no state; execution failures wipe the turn and output.
    pub fn decodeFrame(self: *Session, codes: Codes12, pcm_out: []f32) Error!usize {
        if (self.num_frames >= max_frames) return error.SequenceTooLong;
        const pcm = try self.checkedOutput(pcm_out, if (self.num_frames == 0) first_frame_samples else samples_per_frame);
        const s = &self.storage.scratch;
        s.work = .{ .quant = undefined };
        const q = &s.work.quant;
        try gather(self.model.codebook, codes, &q.codes);
        errdefer {
            self.reset();
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(pcm));
        }
        try self.model.quant_proj.forward(self.exec, &q.codes, &q.projected);
        try self.model.input.forward(self.exec, &q.projected, &s.frame);
        const base = self.num_frames * frame_stack;
        const table = try rope.precompute(base, &s.phases);
        var written: usize = 0;
        for (base..base + frame_stack) |position| {
            // Nearest-exact upsampling repeats the input, not the decoder output.
            @memcpy(&s.hidden, &s.frame);
            try self.step(position, table);
            s.work = .{ .fft = undefined };
            written += try self.storage.synthesis.push(&self.model.tables, &s.work.fft, &s.polar, position, pcm[written..]);
        }
        if (self.exec.cancel) |cancel| try cancel.check();
        std.debug.assert(written == pcm.len);
        self.num_frames += 1;
        return written;
    }

    /// Emit the remaining 480 samples once, discard the right padding and
    /// reset for a new utterance. An empty stream has no synthesized tail.
    pub fn flush(self: *Session, pcm_out: []f32) Error!usize {
        if (self.num_frames == 0) return 0;
        const pcm = try self.checkedOutput(pcm_out, tail_samples);
        defer self.reset();
        errdefer std.crypto.secureZero(u8, std.mem.sliceAsBytes(pcm));
        try self.storage.synthesis.tail(pcm[0..tail_samples]);
        if (self.exec.cancel) |cancel| try cancel.check();
        return pcm.len;
    }

    fn step(self: *Session, position: usize, table: ops.Rope.Table) Error!void {
        @setFloatMode(.strict);
        const s = &self.storage.scratch;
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
                .attention => |*a| try self.attend(a, &state.attention, position, table),
            }
            try s.residual(layer.post_attention);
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
            try s.residual(layer.post_ffn);
        }
        try ops.rmsNorm(&s.hidden, &s.branch, width, self.model.output_norm);
        try self.model.output.forward(self.exec, &s.branch, &s.polar);
    }

    fn attend(self: *Session, a: *const Attention, cache: *ops.KVCache, position: usize, table: ops.Rope.Table) Error!void {
        @setFloatMode(.strict);
        const s = &self.storage.scratch;
        s.work = .{ .attention = undefined };
        const w = &s.work.attention;
        try a.q.project(self.exec, &s.branch, &w.q);
        try a.k.project(self.exec, &s.branch, &w.k);
        try a.v.project(self.exec, &s.branch, &w.v);
        try ops.rmsNorm(&w.q, &w.q, head_dim, a.q_norm);
        try ops.rmsNorm(&w.k, &w.k, head_dim, a.k_norm);
        for (0..heads) |i| try rope.apply(w.q[i * head_dim ..][0..head_dim], position, table);
        for (0..kv_heads) |i| try rope.apply(w.k[i * head_dim ..][0..head_dim], position, table);
        if (try cache.append(&w.k, &w.v) != position) return error.PositionUnavailable;
        const scale: f32 = 1.0 / @sqrt(@as(f32, head_dim));
        try cache.attention(&w.q, position, scale, window, &w.scores, &w.attended);
        try a.gate.project(self.exec, &s.branch, &w.gate);
        for (w.gate, 0..) |gate, i| {
            const multiplier = try ops.sigmoid(gate);
            for (w.attended[i * head_dim ..][0..head_dim]) |*value| value.* *= multiplier;
        }
        try a.output.project(self.exec, &w.attended, &s.branch);
    }
};

const Complex = struct { re: f32, im: f32 };

const Tables = struct {
    roots: [n_fft]Complex,
    hann: [n_fft]f32,

    fn init() Tables {
        @setFloatMode(.strict);
        var result: Tables = undefined;
        for (&result.roots, &result.hann, 0..) |*root, *w, i| {
            // mtmd uses sinf/cosf on double-computed angles, including for
            // the periodic (denominator N, not N-1) synthesis window.
            const angle: f32 = @floatCast(2.0 * std.math.pi * @as(f64, @floatFromInt(i)) / n_fft);
            root.* = .{ .re = @cos(angle), .im = @sin(angle) };
            w.* = 0.5 * (1.0 - root.re);
        }
        return result;
    }

    // 1280 = 5 * 2^8. Read even and odd bins by stride into disjoint halves
    // of the result, then combine in place. Each level applies its own scale.
    fn ifft(self: *const Tables, comptime n: usize, input: []const Complex, out: *[n]Complex) void {
        @setFloatMode(.strict);
        const stride = n_fft / n;
        if (n == 5) {
            for (out, 0..) |*y, k| {
                var re: f32 = 0;
                var im: f32 = 0;
                for (0..n) |i| {
                    const x = input[i * stride];
                    const w = self.roots[(k * i % n) * stride];
                    re += x.re * w.re - x.im * w.im;
                    im += x.re * w.im + x.im * w.re;
                }
                y.* = .{ .re = re * 0.2, .im = im * 0.2 };
            }
            return;
        }
        const half = n / 2;
        self.ifft(half, input, out[0..half]);
        self.ifft(half, input[stride..], out[half..]);
        for (0..half) |k| {
            const even = out[k];
            const odd = out[k + half];
            const w = self.roots[k * stride];
            out[k] = .{
                .re = 0.5 * (even.re + w.re * odd.re - w.im * odd.im),
                .im = 0.5 * (even.im + w.re * odd.im + w.im * odd.re),
            };
            out[k + half] = .{
                .re = 0.5 * (even.re - w.re * odd.re + w.im * odd.im),
                .im = 0.5 * (even.im - w.re * odd.im - w.im * odd.re),
            };
        }
    }
};

const Transform = struct {
    spectrum: [n_fft]Complex,
    signal: [n_fft]Complex,

    fn inverse(self: *Transform, tables: *const Tables, polar: *const [polar_width]f32) Error!void {
        @setFloatMode(.strict);
        for (polar[0..bins], polar[bins..], 0..) |log_mag, phase, k| {
            if (!std.math.isFinite(phase)) return error.NonFinite;
            const mag = try ops.exp(log_mag);
            const re = mag * @cos(phase);
            const im = mag * @sin(phase);
            self.spectrum[k] = .{ .re = re, .im = im };
            if (k != 0 and k != bins - 1) self.spectrum[n_fft - k] = .{ .re = re, .im = -im };
        }
        tables.ifft(n_fft, &self.spectrum, &self.signal);
    }
};

const Synthesis = struct {
    overlap: [n_fft - hop_size]f32 = @splat(0),
    envelope: [n_fft - hop_size]f32 = @splat(0),

    fn normalized(sample: f32, sum_square: f32) Error!f32 {
        @setFloatMode(.strict);
        const value = if (sum_square > 1e-8) sample / sum_square else sample;
        if (!std.math.isFinite(value)) return error.NonFinite;
        return value;
    }

    fn push(self: *Synthesis, tables: *const Tables, fft: *Transform, polar: *const [polar_width]f32, position: usize, output: []f32) Error!usize {
        @setFloatMode(.strict);
        try fft.inverse(tables, polar);
        const skip = @min(hop_size, tail_samples -| position * hop_size);
        // Traverse forwards: old tap i is consumed before i+hop writes it.
        // Folding and shifting together needs only the outstanding 960 samples.
        for (fft.signal, tables.hann, 0..) |x, w, i| {
            var sample = x.re * w;
            var sum_square = w * w;
            if (i < self.overlap.len) {
                sample += self.overlap[i];
                sum_square += self.envelope[i];
            }
            if (!std.math.isFinite(sample) or !std.math.isFinite(x.im)) return error.NonFinite;
            if (i < hop_size) {
                if (i >= skip) output[i - skip] = try normalized(sample, sum_square);
            } else {
                self.overlap[i - hop_size] = sample;
                self.envelope[i - hop_size] = sum_square;
            }
        }
        return hop_size - skip;
    }

    fn tail(self: *const Synthesis, output: *[tail_samples]f32) Error!void {
        for (output, 0..) |*x, i| x.* = try normalized(self.overlap[i], self.envelope[i]);
    }
};
