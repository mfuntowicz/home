//! LFM3-Omni LiquidCodec: twelve FSQ indices to streaming 24 kHz mono PCM.
//! One Model owns the immutable mmproj mapping. Each Session owns one stream,
//! including all recurrent state, transformer scratch and synthesis buffers.
const std = @import("std");
const omni = @import("lfm3_omni_config.zig");
const spec = omni.graph.codec;
const gguf = @import("gguf.zig");
const tensor = @import("tensor.zig");
const kernels = @import("kernels.zig");
const ops = @import("ops.zig");
const workers = @import("threadpool.zig");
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
    try synthesis.tail(&tables, pcm[written..][0..tail_samples]);
    for (pcm, 0..) |value, i| {
        // Interior envelopes sum to 1.5; the two edge impulses lack one 0.5^2 tap.
        const expected: f32 = if (i % 320 != 160) 0 else if (i == 160 or i == pcm.len - 160) 0.8 else 2.0 / 3.0;
        try testing.expectApproxEqAbs(expected, value, 2e-6);
    }
}

test "LiquidCodec overlap reconstructs a constant through every onset and tail sample" {
    const tables = Tables.init();
    var fft: Transform = undefined;
    var synthesis: Synthesis = .{};
    // The DFT of a periodic Hann window is N/2 at DC and -N/4 at ±1.
    // The second synthesis window makes each contribution w².
    var polar: [polar_width]f32 = @splat(0);
    @memset(polar[0..bins], -1000);
    polar[0] = @log(@as(f32, n_fft / 2));
    polar[1] = @log(@as(f32, n_fft / 4));
    polar[bins + 1] = std.math.pi;
    var pcm: [samples_per_frame]f32 = undefined;
    var written: usize = 0;
    for (0..frame_stack) |position| {
        written += try synthesis.push(&tables, &fft, &polar, position, pcm[written..]);
    }
    try testing.expectEqual(first_frame_samples, written);
    try synthesis.tail(&tables, pcm[written..][0..tail_samples]);
    for (pcm) |value| try testing.expectApproxEqAbs(1.0, value, 2e-6);
}

test "LiquidCodec parallel inverse transforms retain causal overlap order and reject bad phases" {
    const tables = Tables.init();
    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    const transforms = try testing.allocator.create([frame_stack]Transform);
    defer testing.allocator.destroy(transforms);
    var polar: [frame_stack * polar_width]f32 = undefined;
    for (&polar, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 47)) / 13 - 2;
    var serial: Synthesis = .{};
    var parallel: Synthesis = .{};
    var reference: [samples_per_frame]f32 = undefined;
    var actual: [samples_per_frame]f32 = undefined;
    for (0..2) |frame| {
        const n = try serial.decode(.{}, &tables, transforms, &polar, frame * frame_stack, &reference);
        const written = try parallel.decode(.{ .pool = &pool }, &tables, transforms, &polar, frame * frame_stack, &actual);
        try testing.expectEqual(n, written);
        try testing.expectEqualSlices(f32, reference[0..n], actual[0..written]);
    }
    polar[polar.len - 1] = std.math.inf(f32);
    try testing.expectError(error.NonFinite, parallel.decode(.{ .pool = &pool }, &tables, transforms, &polar, 2 * frame_stack, &actual));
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
    const matrix = comptime omni.tensor("tfm.in_proj.weight", &.{ 32, 1 }, .preset);
    try testing.expectError(error.MissingTensor, loader.matrix(matrix));
    try file.tensors.put(allocator, "a.gen.wav.tfm.in_proj.weight", .{ .dims = &.{ 32, 1 }, .dtype = .Q8_0, .offset = 0, .byte_len = 34 });
    try testing.expectError(error.TensorMismatch, loader.matrix(.{ .name = matrix.name, .dims = &.{ 1, 32 }, .storage = .preset }));
    loader.dtype = .Q4_0;
    try testing.expectError(error.TensorMismatch, loader.matrix(matrix));
    loader.dtype = .Q8_0;
    bytes[1] = 0x7c;
    try testing.expectError(error.NonFinite, loader.matrix(matrix));
    bytes[1] = 0x3c;
    _ = try loader.matrix(matrix);
    try file.tensors.put(allocator, "a.gen.code.embd.weight", .{ .dims = &.{1}, .dtype = .F32, .offset = 64, .byte_len = 4 });
    try loader.checkComplete();
    try file.tensors.put(allocator, "a.gen.wav.tfm.in_proj.bias", .{ .dims = &.{1}, .dtype = .F32, .offset = 96, .byte_len = 4 });
    try testing.expectError(error.TensorMismatch, loader.checkComplete());
    std.mem.writeInt(u32, bytes[96..100], 0x7fc00000, .little);
    try testing.expectError(error.NonFinite, loader.fixed(omni.tensor("tfm.in_proj.bias", &.{1}, .fixed)));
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
    // Compare both native Q8-activation and strict f32 projections to the oracle.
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

test "LiquidCodec multi-frame streaming covers 1s, 3s and 7s output and tail bounds" {
    const tables = Tables.init();
    const transforms = try testing.allocator.create([frame_stack]Transform);
    defer testing.allocator.destroy(transforms);
    var polar: [frame_stack * polar_width]f32 = undefined;
    for (&polar, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 29)) / 16.0 - 0.5;
    var pcm: [samples_per_frame]f32 = undefined;
    var tail: [tail_samples]f32 = undefined;
    {
        var synthesis: Synthesis = .{};
        try testing.expectError(error.OutputTooSmall, synthesis.decode(.{}, &tables, transforms, &polar, 0, pcm[0 .. first_frame_samples - 1]));
        try testing.expectError(error.OutputTooSmall, synthesis.decode(.{}, &tables, transforms, &polar, frame_stack, pcm[0 .. samples_per_frame - 1]));
    }
    try testing.expectEqual(first_frame_samples, frameSamples(0));
    try testing.expectEqual(samples_per_frame, frameSamples(frame_stack));
    for ([_]usize{ 13, 38, 88 }) |frames| {
        try testing.expectEqual(samples_per_frame, frameSamples((frames - 1) * frame_stack));
        var synthesis: Synthesis = .{};
        var total: usize = 0;
        for (0..frames) |frame| {
            const expected = frameSamples(frame * frame_stack);
            try testing.expectEqual(@as(usize, if (frame == 0) first_frame_samples else samples_per_frame), expected);
            const n = try synthesis.decode(.{}, &tables, transforms, &polar, frame * frame_stack, pcm[0..expected]);
            try testing.expectEqual(expected, n);
            for (pcm[0..n]) |sample| try testing.expect(std.math.isFinite(sample));
            total += n;
        }
        try testing.expectEqual(frames * samples_per_frame - tail_samples, total);
        try synthesis.tail(&tables, &tail);
        for (tail) |sample| try testing.expect(std.math.isFinite(sample));
        total += tail.len;
        try testing.expectEqual(frames * samples_per_frame, total);
    }
    try testing.expectEqual(samples_per_frame, frameSamples(std.math.maxInt(usize)));
    try testing.expectEqual(samples_per_frame, frameSamples((max_frames - 1) * frame_stack));
}

test "LiquidCodec session capacity, tail flush and reset wipe are bounded and deterministic" {
    var kernel: [width * taps]f32 = @splat(0);
    var mapping: [16]u8 align(std.heap.page_size_min) = @splat(0);
    var model: Model = undefined;
    model.file.mapping = &mapping;
    model.tables = Tables.init();
    for (&model.layers, spec.layers) |*layer, kind| {
        layer.* = undefined;
        layer.op = switch (kind) {
            .conv => .{ .conv = .{ .input = undefined, .kernel = &kernel, .output = undefined } },
            .sliding => .{ .attention = undefined },
            else => unreachable,
        };
    }
    var counter = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    var session = try Session.init(counter.allocator(), &model);
    defer session.deinit();
    const allocations = counter.allocations;
    const codes: Codes12 = .{ 0, 2015, 99, 1, 47, 1500, 81, 3, 2, 101, 982, 800 };
    var pcm: [first_frame_samples]f32 = undefined;
    try testing.expectEqual(0, try session.flush(&.{}));
    try testing.expectError(error.OutputTooSmall, session.decodeFrame(codes, pcm[0 .. first_frame_samples - 1]));
    session.num_frames = max_frames;
    try testing.expectError(error.SequenceTooLong, session.decodeFrame(codes, &pcm));
    session.reset();
    session.num_frames = 2;
    session.storage.synthesis.overlap[0] = 1;
    session.storage.history[0][0] = 2;
    session.storage.kv[0][0][0] = 3;
    for (&session.states) |*state| switch (state.*) {
        .conv => {},
        .attention => |*cache| cache.next_position = 7,
    };
    var tail: [tail_samples]f32 = @splat(-1);
    try testing.expectEqual(tail_samples, try session.flush(&tail));
    try testing.expect(std.math.isFinite(tail[0]));
    try testing.expect(tail[0] != 0);
    try testing.expect(std.mem.allEqual(f32, tail[1..], 0));
    try testing.expectEqual(0, session.num_frames);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
    for (session.states) |state| switch (state) {
        .conv => {},
        .attention => |cache| try testing.expectEqual(0, cache.next_position),
    };
    try testing.expectEqual(0, try session.flush(&tail));

    session.num_frames = 1;
    session.storage.synthesis.overlap[0] = 1;
    var cancel: @import("threadpool.zig").CancelToken = .{};
    session.exec.cancel = &cancel;
    cancel.cancel();
    @memset(&tail, -1);
    try testing.expectError(error.Cancelled, session.flush(&tail));
    try testing.expect(std.mem.allEqual(f32, &tail, 0));
    try testing.expectEqual(0, session.num_frames);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(session.storage), 0));
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(0, counter.deallocations);
}

pub const sample_rate_hz = spec.sample_rate_hz;
pub const n_fft = spec.n_fft;
pub const hop_size = spec.hop_size;
pub const frame_stack = spec.frame_stack;
pub const samples_per_frame = spec.samples_per_frame;
pub const tail_samples = spec.tail_samples;
pub const first_frame_samples = spec.first_frame_samples;
pub const codebooks = spec.codebooks;
pub const eos_code = spec.eos_code;
pub const Codes12 = [codebooks]u16;
/// One audio frame at most per position of the local language context.
pub const max_frames = spec.max_frames;

const levels = spec.fsq_levels.len;
const fsq_width = spec.fsq_width;
const quant_width = spec.quant_width;
const width = spec.width;
const block_count = spec.layers.len;
const kv_heads = spec.kv_heads;
const head_dim = spec.head_dim;
const kv_width = spec.kv_width;
const window = spec.window;
const taps = spec.taps;
const bins = spec.bins;
const polar_width = spec.polar_width;
const rope: ops.Rope = .{ .n_rot = head_dim, .theta = spec.rope_theta, .layout = omni.rope_layout };
const RopeSchedule = ops.Rope.Schedule(rope, head_dim / 2);

comptime {
    if (max_frames == 0 or frame_stack == 0 or hop_size == 0 or
        max_frames > std.math.maxInt(usize) / frame_stack or
        max_frames * frame_stack > std.math.maxInt(usize) / hop_size)
        @compileError("codec capacity overflows frame position arithmetic");
}

// Number of samples trimmed from the beginning of one ISTFT window.
inline fn foldSkip(position: usize) usize {
    return @min(hop_size, tail_samples -| position *| hop_size);
}

// Samples emitted for a whole codec frame starting at `base` ISTFT positions.
// The first frame trims the initial tail_samples, later frames emit hop_size
// per window; saturating arithmetic keeps even out-of-range bases bounded.
inline fn frameSamples(base: usize) usize {
    var samples: usize = 0;
    for (0..frame_stack) |i| {
        samples = samples +| (hop_size - foldSkip(base +| i));
    }
    return samples;
}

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
    return omni.validateHeader(file, &required_metadata);
}

fn floats(bytes: []const u8) []const f32 {
    return @alignCast(std.mem.bytesAsSlice(f32, bytes));
}

const Matrix = kernels.Matrix;
const Linear = kernels.Linear;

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
            try ops.checkFinite(floats(view.data));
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

    fn linear(self: *Loader, comptime recipe: omni.Affine) Error!Linear {
        return .{ .weight = try self.matrix(recipe.weight), .bias = try self.fixed(recipe.bias) };
    }

    fn layer(self: *Loader, index: usize) Error!Layer {
        self.block = index;
        defer self.block = null;
        const weights = spec.block;
        return .{
            .ln1 = try self.fixed(weights.ln1),
            .post_attention = try self.fixed(weights.attn_post_norm),
            .ln2 = try self.fixed(weights.ln2),
            .post_ffn = try self.fixed(weights.ffn_post_norm),
            .up = try self.matrix(weights.ffn_up),
            .gate = try self.matrix(weights.ffn_gate),
            .down = try self.matrix(weights.ffn_down),
            .op = switch (spec.layers[index]) {
                .sliding => .{ .attention = .{
                    .q = try self.matrix(weights.attn_q),
                    .k = try self.matrix(weights.attn_k),
                    .v = try self.matrix(weights.attn_v),
                    .gate = try self.matrix(weights.attn_gate),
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
        var count: usize = 0;
        for (self.file.tensors.keys()) |key| {
            if (std.mem.startsWith(u8, key, spec.prefix)) count += 1;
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
    schedule: RopeSchedule,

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
        model.codebook = try loader.fixed(weights.quant_first_codebook);
        model.quant_proj = try loader.linear(weights.quant_first_out_proj);
        model.input = try loader.linear(weights.tfm_in_proj);
        for (&model.layers, 0..) |*layer, i| layer.* = try loader.layer(i);
        model.output_norm = try loader.fixed(weights.tfm_output_norm);
        model.output = try loader.linear(weights.tfm_out_proj);
        try loader.checkComplete();
        model.tables = Tables.init();
        model.schedule = try RopeSchedule.init();
        return model;
    }

    pub fn deinit(self: *Model) void {
        self.file.deinit();
        self.* = undefined;
    }
};

fn gather(codebook: []const f32, codes: Codes12, result: *[fsq_width]f32) Error!void {
    if (@reduce(.Max, @as(@Vector(codebooks, u16), codes)) >= eos_code) return error.InvalidCode;
    inline for (codes, 0..) |code, i| {
        const start = @as(usize, code) * levels;
        @memcpy(result[i * levels ..][0..levels], codebook[start..][0..levels]);
    }
}

const State = union(enum) { conv: ops.ShortConv, attention: ops.KVCache };
const Scratch = struct {
    // The projected polar frames outlive the graph, but none of the decoder
    // scratch does. Reuse its space for the six independent inverse FFTs.
    polar: [frame_stack * polar_width]f32,
    work: union {
        decoder: struct {
            hidden: [frame_stack * width]f32,
            phases: [frame_stack * (head_dim / 2)]ops.Rope.Phase,
            graph: kernels.CausalBatch(spec, frame_stack, spec.ffn_width, window),
        },
        transforms: [frame_stack]Transform,
    },
};

const Storage = struct {
    history: [spec.conv_count][(taps - 1) * width]f32,
    kv: [spec.attention_count][2][window * kv_width]f32,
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
        const base = self.num_frames * frame_stack;
        const pcm = try self.checkedOutput(pcm_out, frameSamples(base));
        const scratch = &self.storage.scratch;
        scratch.work = .{ .decoder = undefined };
        const s = &scratch.work.decoder;
        // The residual branch is idle until the stack enters its first layer.
        const fsq = s.graph.branch[0..fsq_width];
        const projected = s.graph.branch[fsq_width..][0..quant_width];
        try gather(self.model.codebook, codes, fsq);
        errdefer {
            self.reset();
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(pcm));
        }
        const batch = &s.graph.batch;
        // The fixed F32 FSQ affine is not a quantized transformer projection.
        // Keep it on CPU (or the explicitly selected Vulkan path), not Hexagon.
        var fsq_exec = self.exec;
        fsq_exec.hexagon_backend = null;
        try self.model.quant_proj.forward(batch, fsq_exec, 1, fsq, projected);
        try self.model.input.forward(batch, self.exec, 1, projected, s.hidden[0..width]);
        // Repeat the projected input, not the decoder output. The stack is
        // one causal tile; only the overlap-add synthesis must stream out.
        for (1..frame_stack) |i| @memcpy(s.hidden[i * width ..][0..width], s.hidden[0..width]);
        const table = try self.model.schedule.precompute(base, &s.phases);
        for (&self.model.layers, &self.states) |*layer, *state| {
            try s.graph.runLayer(self.exec, &s.hidden, layer, state, rope, table, window);
        }
        try ops.rmsNorm(&s.hidden, &s.hidden, width, self.model.output_norm);
        try self.model.output.forward(batch, self.exec, frame_stack, &s.hidden, &scratch.polar);
        scratch.work = .{ .transforms = undefined };
        const written = try self.storage.synthesis.decode(self.exec, &self.model.tables, &scratch.work.transforms, &scratch.polar, base, pcm);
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
        try self.storage.synthesis.tail(&self.model.tables, pcm[0..tail_samples]);
        if (self.exec.cancel) |cancel| try cancel.check();
        return pcm.len;
    }
};

const Complex = struct { re: f32, im: f32 };

const Tables = struct {
    const V = @Vector(4, f32);

    // Consecutive twiddles per radix-two level, from 5 through 640.
    // Separate components avoid strided gathers in each butterfly.
    root_re: [n_fft - 5]f32,
    root_im: [n_fft - 5]f32,
    hann: [n_fft]f32,
    // The non-DC outputs of a radix-five leaf occupy one NEON vector.
    leaf: [4]struct { re: V, im: V },
    // The overlap envelope depends only on how many hops have arrived,
    // never on the decoded audio. After a full frame it is stationary.
    envelope: [n_fft / hop_size][hop_size]f32,
    tail_envelope: [tail_samples]f32,

    fn init() Tables {
        @setFloatMode(.strict);
        var result: Tables = undefined;
        var roots: [n_fft]Complex = undefined;
        for (&roots, &result.hann, 0..) |*root, *w, i| {
            // mtmd uses sinf/cosf on double-computed angles, including for
            // the periodic (denominator N, not N-1) synthesis window.
            const angle: f32 = @floatCast(2.0 * std.math.pi * @as(f64, @floatFromInt(i)) / n_fft);
            root.* = .{ .re = @cos(angle), .im = @sin(angle) };
            w.* = 0.5 * (1.0 - root.re);
        }
        for (&result.leaf, 1..) |*row, i| {
            inline for (0..4) |lane| {
                const root = roots[((lane + 1) * i % 5) * (n_fft / 5)];
                row.re[lane] = root.re;
                row.im[lane] = root.im;
            }
        }
        var half: usize = 5;
        while (half < n_fft) : (half *= 2) {
            const stride = n_fft / (2 * half);
            for (0..half) |k| {
                const root = roots[k * stride];
                result.root_re[half - 5 + k] = root.re;
                result.root_im[half - 5 + k] = root.im;
            }
        }
        for (&result.envelope, 1..) |*row, count| {
            for (row, 0..) |*d, i| d.* = result.denominator(i, count);
        }
        for (&result.tail_envelope, 0..) |*d, i| d.* = result.denominator(i + hop_size, (n_fft - 1 - i) / hop_size);
        return result;
    }

    fn denominator(self: *const Tables, offset: usize, count: usize) f32 {
        @setFloatMode(.strict);
        // Match streaming accumulation: oldest contribution first.
        var sum: f32 = 0;
        var remaining = count;
        while (remaining > 0) {
            remaining -= 1;
            const w = self.hann[offset + remaining * hop_size];
            sum = w * w + sum;
        }
        return if (sum > 1e-8) sum else 1;
    }

    const Block = struct {
        re: V,
        im: V,

        inline fn load(x: *const [4]Complex) Block {
            return .{
                .re = .{ x[0].re, x[1].re, x[2].re, x[3].re },
                .im = .{ x[0].im, x[1].im, x[2].im, x[3].im },
            };
        }

        inline fn store(self: Block, dest: *[4]Complex) void {
            inline for (0..4) |i| dest[i] = .{ .re = self.re[i], .im = self.im[i] };
        }
    };

    // 1280 = 5 * 2^8. Read even and odd bins by stride into disjoint halves
    // of the result, then combine in place. Each level applies its own scale.
    fn ifft(self: *const Tables, comptime n: usize, input: []const Complex, out: *[n]Complex) void {
        @setFloatMode(.strict);
        const stride = n_fft / n;
        if (n == 5) {
            var dc = input[0];
            var re: V = @splat(dc.re);
            var im: V = @splat(dc.im);
            inline for (&self.leaf, 1..) |*w, i| {
                const x = input[i * stride];
                dc.re += x.re;
                dc.im += x.im;
                const xr: V = @splat(x.re);
                const xi: V = @splat(x.im);
                re += xr * w.re - xi * w.im;
                im += xr * w.im + xi * w.re;
            }
            out[0] = .{ .re = dc.re * 0.2, .im = dc.im * 0.2 };
            re *= @as(V, @splat(0.2));
            im *= @as(V, @splat(0.2));
            inline for (0..4) |lane| out[lane + 1] = .{ .re = re[lane], .im = im[lane] };
            return;
        }
        const half = n / 2;
        self.ifft(half, input, out[0..half]);
        self.ifft(half, input[stride..], out[half..]);
        const scale: V = @splat(0.5);
        var k: usize = 0;
        while (half - k >= 4) : (k += 4) {
            const a = out[k..][0..4];
            const b = out[k + half ..][0..4];
            const even = Block.load(a);
            const odd = Block.load(b);
            const wr: V = self.root_re[half - 5 + k ..][0..4].*;
            const wi: V = self.root_im[half - 5 + k ..][0..4].*;
            const plus: Block = .{
                .re = scale * (even.re + wr * odd.re - wi * odd.im),
                .im = scale * (even.im + wr * odd.im + wi * odd.re),
            };
            const minus: Block = .{
                .re = scale * (even.re - wr * odd.re + wi * odd.im),
                .im = scale * (even.im - wr * odd.im - wi * odd.re),
            };
            plus.store(a);
            minus.store(b);
        }
        while (k < half) : (k += 1) {
            const even = out[k];
            const odd = out[k + half];
            const w: Complex = .{ .re = self.root_re[half - 5 + k], .im = self.root_im[half - 5 + k] };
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
        try ops.checkFinite(polar[bins..]);
        for (polar[0..bins], polar[bins..], 0..) |log_mag, phase, k| {
            const mag = try ops.exp(log_mag);
            const re = mag * @cos(phase);
            const im = mag * @sin(phase);
            self.spectrum[k] = .{ .re = re, .im = im };
            if (k != 0 and k != bins - 1) self.spectrum[n_fft - k] = .{ .re = re, .im = -im };
        }
        tables.ifft(n_fft, &self.spectrum, &self.signal);
    }
};

const InverseJob = struct {
    tables: *const Tables,
    transforms: *[frame_stack]Transform,
    polar: *const [frame_stack * polar_width]f32,
    errors: [frame_stack]?Error = @splat(null),

    fn tile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        const self: *InverseJob = @ptrCast(@alignCast(raw));
        for (begin..end) |i| {
            self.transforms[i].inverse(self.tables, self.polar[i * polar_width ..][0..polar_width]) catch |err| {
                self.errors[i] = err;
            };
        }
    }
};

const Synthesis = struct {
    overlap: [n_fft - hop_size]f32 = @splat(0),

    fn decode(self: *Synthesis, exec: kernels.Execution, tables: *const Tables, transforms: *[frame_stack]Transform, polar: *const [frame_stack * polar_width]f32, base: usize, output: []f32) Error!usize {
        if (output.len < frameSamples(base)) return error.OutputTooSmall;
        var written: usize = 0;
        if (exec.pool) |pool| {
            var job: InverseJob = .{ .tables = tables, .transforms = transforms, .polar = polar };
            try pool.run(frame_stack, 1, &job, InverseJob.tile, exec.cancel);
            for (job.errors) |err| if (err) |e| return e;
            // Only the transforms are independent. Fold in absolute position
            // order so adjacent frames have the same overlap and trim points.
            for (transforms, 0..) |*fft, i| {
                if (exec.cancel) |cancel| try cancel.check();
                written += try self.fold(tables, fft, base +| i, output[written..]);
            }
        } else {
            for (0..frame_stack) |i| {
                if (exec.cancel) |cancel| try cancel.check();
                written += try self.push(tables, &transforms[0], polar[i * polar_width ..][0..polar_width], base +| i, output[written..]);
            }
        }
        return written;
    }

    const V = @Vector(4, f32);

    fn push(self: *Synthesis, tables: *const Tables, fft: *Transform, polar: *const [polar_width]f32, position: usize, output: []f32) Error!usize {
        try fft.inverse(tables, polar);
        return self.fold(tables, fft, position, output);
    }

    fn fold(self: *Synthesis, tables: *const Tables, fft: *const Transform, position: usize, output: []f32) Error!usize {
        @setFloatMode(.strict);
        const skip = foldSkip(position);
        const emitted = hop_size - skip;
        if (output.len < emitted) return error.OutputTooSmall;
        const envelope = &tables.envelope[@min(position, tables.envelope.len - 1)];
        // Check the largest unsigned magnitude once per window. Both NaNs
        // and infinities sort above finite values after stripping the sign.
        const Bits = @Vector(4, u32);
        var peak: Bits = @splat(0);
        // Each hop has a fixed source and destination. Advancing oldest
        // first consumes an overlap row before the next hop replaces it.
        inline for (0..n_fft / hop_size) |hop| {
            var j: usize = 0;
            while (j < hop_size) : (j += 4) {
                const i = hop * hop_size + j;
                const x = Tables.Block.load(fft.signal[i..][0..4]);
                var sample = x.re * @as(V, tables.hann[i..][0..4].*);
                if (hop + 1 < n_fft / hop_size) sample += @as(V, self.overlap[i..][0..4].*);
                if (hop != 0) {
                    self.overlap[i - hop_size ..][0..4].* = sample;
                } else if (j >= skip) {
                    sample /= @as(V, envelope[j..][0..4].*);
                    output[j - skip ..][0..4].* = sample;
                }
                peak = @max(peak, @as(Bits, @bitCast(@abs(sample))), @as(Bits, @bitCast(@abs(x.im))));
            }
        }
        if (@reduce(.Max, peak) >= 0x7f800000) return error.NonFinite;
        return emitted;
    }

    fn tail(self: *const Synthesis, tables: *const Tables, output: *[tail_samples]f32) Error!void {
        @setFloatMode(.strict);
        var i: usize = 0;
        while (i < tail_samples) : (i += 4) {
            output[i..][0..4].* = @as(V, self.overlap[i..][0..4].*) / @as(V, tables.tail_envelope[i..][0..4].*);
        }
        try ops.checkFinite(output);
    }
};
