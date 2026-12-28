//! Silero VAD v6.3, the fixed 16 kHz ONNX branch. A model owns the read-only
//! GGUF mapping. Each stream owns a session; only initialization allocates.
const std = @import("std");
const gguf = @import("gguf.zig");
const ops = @import("ops.zig");
const disjoint = @import("quant.zig").disjoint;
const Allocator = std.mem.Allocator;
const testing = std.testing;

test "Silero encoder uses channel-major taps, symmetric zero padding, stride and ReLU" {
    const layer: Conv = .{
        .weight = &.{ 1, 2, 3, 4, 5, 6, -1, 0, 0, 0, 0, 0 },
        .bias = &.{ -4, 1 },
    };
    var input = [_]f32{ 1, 2, 3, -2, 0, 1 };
    var output: [6]f32 = undefined;
    try testing.expectEqualSlices(f32, &.{ 0, 8, 9, 1, 0, 0 }, try layer.forward(3, 1, &input, &output));
    try testing.expectEqualSlices(f32, &.{ 0, 9, 1, 0 }, try layer.forward(3, 2, &input, &output));
    input[0] = -std.math.floatMax(f32);
    try testing.expectError(error.NonFinite, layer.forward(3, 1, &input, &output));
}

const ScalarReference = struct {
    fn fill(prng: *std.Random.DefaultPrng, values: []f32, amplitude: f32) void {
        const random = prng.random();
        for (values) |*v| v.* = @as(f32, @floatFromInt(random.int(i16))) * (amplitude / 32768);
    }

    fn dot(weights: []const f32, input: []const f32) f32 {
        @setFloatMode(.strict);
        var sum: f32 = 0;
        for (weights, input) |w, x| sum += w * x;
        return sum;
    }

    fn sigmoid(x: f32) f32 {
        @setFloatMode(.strict);
        if (x >= 0) return 1 / (1 + @exp(-x));
        const e = @exp(x);
        return e / (1 + e);
    }
};

test "Silero LSTM preserves scalar input and recurrent projections across all four gates" {
    @setFloatMode(.strict);
    const rows = 4 * state_size;
    const count = rows * state_size;
    const weights = try testing.allocator.alloc(f32, 2 * count);
    defer testing.allocator.free(weights);
    const ih = weights[0..count];
    const hh = weights[count..];
    var biases: [2 * rows]f32 = undefined;
    var encoded: [state_size]f32 = undefined;
    var previous: State = undefined;
    var linear: [state_size]f32 = undefined;
    var prng = std.Random.DefaultPrng.init(0x51_1e_20);
    ScalarReference.fill(&prng, weights, 0.125);
    ScalarReference.fill(&prng, &biases, 0.25);
    ScalarReference.fill(&prng, &encoded, 1);
    for (&previous) |*row| ScalarReference.fill(&prng, row, 1);
    ScalarReference.fill(&prng, &linear, 0.25);

    // The middle product rounds away only in left-to-right accumulation.
    @memset(encoded[0..3], 1);
    @memset(previous[0][0..3], 1);
    for (0..4) |gate| {
        ih[(gate * state_size + gate) * state_size ..][0..3].* = .{ 0x1p24, 1, -0x1p24 };
        hh[((gate + 1) * state_size - 1 - gate) * state_size ..][0..3].* = .{ 0x1p24, 1, -0x1p24 };
    }
    var model: Model = undefined;
    model.ih = .{ .weight = ih, .bias = biases[0..rows] };
    model.hh = .{ .weight = hh, .bias = biases[rows..] };
    model.linear_weight = &linear;
    model.linear_bias = -0.125;

    var gates: [rows]f32 = undefined;
    for (&gates, 0..) |*gate, row| {
        const start = row * state_size;
        const x = ScalarReference.dot(ih[start..][0..state_size], &encoded) + biases[row];
        const h = ScalarReference.dot(hh[start..][0..state_size], &previous[0]) + biases[rows + row];
        gate.* = h + x;
    }
    var expected: State = undefined;
    var logit: f32 = 0;
    for (0..state_size) |i| {
        const cell = ScalarReference.sigmoid(gates[state_size + i]) * previous[1][i] +
            ScalarReference.sigmoid(gates[i]) * std.math.tanh(gates[2 * state_size + i]);
        const hidden = ScalarReference.sigmoid(gates[3 * state_size + i]) * std.math.tanh(cell);
        expected[0][i] = hidden;
        expected[1][i] = cell;
        logit += linear[i] * @max(0, hidden);
    }
    var actual: State = undefined;
    const probability = try model.decode(&encoded, &previous, &actual);
    try testing.expectEqualDeep(expected, actual);
    try testing.expectEqual(ScalarReference.sigmoid(logit + model.linear_bias), probability);

    // Overflow just the last row of each gate, with finite operands.
    for ([_][]f32{ ih, hh }) |matrix| {
        for (1..5) |end| {
            const pair = matrix[(end * state_size - 1) * state_size ..][0..2];
            const saved = pair.*;
            defer pair.* = saved;
            pair.* = @splat(std.math.floatMax(f32));
            try testing.expectError(error.NonFinite, model.decode(&encoded, &previous, &actual));
        }
    }
}

test "Silero STFT preserves scalar complex magnitudes at all three window starts" {
    @setFloatMode(.strict);
    const basis = try testing.allocator.alloc(f32, 2 * bins * window);
    defer testing.allocator.free(basis);
    var prng = std.Random.DefaultPrng.init(0x57_f7_0512);
    ScalarReference.fill(&prng, basis, 1);
    basis[0..3].* = .{ 0x1p24, 1, -0x1p24 };
    basis[(2 * bins - 1) * window ..][0..3].* = .{ 0x1p24, 1, -0x1p24 };
    var model: Model = undefined;
    model.basis = basis;
    const starts = [_]usize{ 0, 128, 256 };
    var samples: [chunk_samples]f32 = undefined;
    var actual: [bins * frames]f32 = undefined;
    for ([_]f32{ 0x1p-14, 1, 32768 }) |amplitude| {
        ScalarReference.fill(&prng, &samples, amplitude);
        for (starts) |start| @memset(samples[start..][0..3], amplitude);
        var expected: [bins * starts.len]f32 = undefined;
        for (starts, 0..) |start, t| {
            const signal = samples[start..][0..window];
            for (0..bins) |k| {
                const re = ScalarReference.dot(basis[k * window ..][0..window], signal);
                const im = ScalarReference.dot(basis[(bins + k) * window ..][0..window], signal);
                expected[k * starts.len + t] = @sqrt(re * re + im * im);
            }
        }
        try model.spectrum(&samples, &actual);
        try testing.expectEqualSlices(f32, &expected, &actual);
    }

    // Only the final frame's last imaginary component overflows when squared.
    @memset(&samples, 0);
    samples[chunk_samples - 1] = 1;
    basis[basis.len - 1] = 0x1p64;
    try testing.expectError(error.NonFinite, model.spectrum(&samples, &actual));
    samples[chunk_samples - 1] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, model.spectrum(&samples, &actual));
}

test "Silero rejects missing and mistyped metadata and malformed or nonfinite F32 tensors" {
    const allocator = testing.allocator;
    var file: gguf.Model = undefined;
    file.version = 3;
    file.fields = .empty;
    defer file.fields.deinit(allocator);
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    for (required_metadata) |entry| try file.fields.put(allocator, entry.key, entry.value);
    try validateMetadata(&file);
    try file.fields.put(allocator, "silero_vad.sample_rate", .{ .int32 = sample_rate });
    try testing.expectError(error.InvalidMetadata, validateMetadata(&file));
    var bytes: [8]u8 align(std.heap.page_size_min) = @splat(0);
    file.mapping = &bytes;
    file.tensors = .empty;
    defer file.tensors.deinit(allocator);
    try testing.expectError(error.MissingTensor, bind(&file, "test", &.{ 2, 1 }));
    try file.tensors.put(allocator, "test", .{ .dims = &.{ 2, 1 }, .dtype = .F32, .offset = 0, .byte_len = 8 });
    try testing.expectError(error.TensorMismatch, bind(&file, "test", &.{ 1, 2 }));
    const tensor = file.tensors.getPtr("test").?;
    tensor.byte_len = 4;
    try testing.expectError(error.TensorMismatch, bind(&file, "test", &.{ 2, 1 }));
    tensor.dtype = .F16;
    try testing.expectError(error.TensorMismatch, bind(&file, "test", &.{ 2, 1 }));
    tensor.dtype = .F32;
    tensor.byte_len = 8;
    std.mem.writeInt(u32, bytes[4..8], 0x7fc00000, .little);
    try testing.expectError(error.NonFinite, bind(&file, "test", &.{ 2, 1 }));
}

const Reference = struct {
    source: []const u8,
    sample_rate: u32,
    chunk_samples: usize,
    cases: [4]struct {
        name: []const u8,
        inputs: [2][chunk_samples]f32,
        probabilities: [2]f32,
        states: [2][2 * state_size]f32,
    },

    fn openFixture() !std.Io.File {
        const io = testing.io;
        const path = "tests/fixtures/silero-vad-ref.json";
        const options: std.Io.Dir.OpenFileOptions = .{ .follow_symlinks = false };
        const cwd = std.Io.Dir.cwd();
        if (testing.environ.getPosix("HOME_PROJECT_ROOT")) |root| {
            const dir = try cwd.openDir(io, root, .{});
            defer dir.close(io);
            return dir.openFile(io, path, options);
        }
        return cwd.openFile(io, path, options) catch |err| switch (err) {
            error.FileNotFound => {
                // A cached test binary may be run from outside the checkout.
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

    fn load() !std.json.Parsed(Reference) {
        const file = try openFixture();
        defer file.close(testing.io);
        const stat = try file.stat(testing.io);
        if (stat.kind != .file or stat.size > 128 * 1024) return error.InvalidSileroFixture;
        const bytes = try testing.allocator.alloc(u8, @intCast(stat.size));
        defer testing.allocator.free(bytes);
        if (try file.readPositionalAll(testing.io, bytes, 0) != bytes.len) return error.Truncated;
        return std.json.parseFromSlice(Reference, testing.allocator, bytes, .{ .allocate = .alloc_always });
    }
};

test "Silero VAD v6.3 matches ONNX probability and both recurrent rows without hot-path allocations" {
    const path = testing.environ.getPosix("HOME_SILERO_VAD") orelse return error.SkipZigTest;
    var model = try Model.init(testing.allocator, testing.io, path, .{});
    defer model.deinit();
    const reference = try Reference.load();
    defer reference.deinit();
    try testing.expectEqual(sample_rate, reference.value.sample_rate);
    try testing.expectEqual(chunk_samples, reference.value.chunk_samples);
    var counter = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    var session = try Session.init(counter.allocator(), &model);
    defer session.deinit();
    const allocations = counter.allocations;
    const deallocations = counter.deallocations;
    const names = [_][]const u8{ "silence", "tone_440hz", "noise", "impulse_then_silence" };
    for (&reference.value.cases, names) |*case, name| {
        try testing.expectEqualStrings(name, case.name);
        session.reset();
        for (&case.inputs, case.probabilities, &case.states) |*samples, probability, *expected| {
            try testing.expectApproxEqAbs(probability, try session.step(samples), 1e-4);
            for (session.state(), 0..) |*row, i| {
                for (row, expected[i * state_size ..][0..state_size]) |value, want| {
                    try testing.expectApproxEqAbs(want, value, 1e-4);
                }
            }
        }
    }

    session.reset();
    const input = &reference.value.cases[1].inputs[0];
    const first = try session.step(input);
    const before = session.state().*;
    var invalid: [chunk_samples + 1]f32 = @splat(0);
    try testing.expectError(error.InvalidShape, session.step(&invalid));
    try testing.expectError(error.InvalidShape, session.step(input[1..]));
    try testing.expectEqualDeep(before, session.state().*);
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -std.math.inf(f32) }) |bad| {
        invalid[chunk_samples - 1] = bad;
        try testing.expectError(error.NonFinite, session.step(invalid[0..chunk_samples]));
        try testing.expectEqualDeep(before, session.state().*);
    }
    @memset(&invalid, std.math.floatMax(f32));
    try testing.expectError(error.NonFinite, session.step(invalid[0..chunk_samples]));
    try testing.expectEqualDeep(before, session.state().*);
    session.reset();
    for (session.state()) |*row| try testing.expect(std.mem.allEqual(f32, row, 0));
    try testing.expectEqual(first, try session.step(input));
    try testing.expectEqualDeep(before, session.state().*);
    try testing.expectEqual(allocations, counter.allocations);
    try testing.expectEqual(deallocations, counter.deallocations);
}

pub const sample_rate = 16_000;
pub const chunk_samples = 512;
pub const state_size = 128;
pub const Error = gguf.Error || ops.Error || error{InvalidMetadata};

const window = 256;
const hop = 128;
const bins = window / 2 + 1;
const frames = 3;
const channels = [_]usize{ bins, 128, 64, 64, state_size };
const State = [2][state_size]f32;
const required_metadata = [_]gguf.Entry{
    .{ .key = "general.name", .value = .{ .string = "silero_vad_v6.3_16k" } },
    .{ .key = "general.file_type", .value = .{ .uint32 = 0 } },
    .{ .key = "general.alignment", .value = .{ .uint32 = 32 } },
    .{ .key = "silero_vad.sample_rate", .value = .{ .uint32 = sample_rate } },
    .{ .key = "silero_vad.chunk_samples", .value = .{ .uint32 = chunk_samples } },
    .{ .key = "silero_vad.state_size", .value = .{ .uint32 = state_size } },
    .{ .key = "silero_vad.version", .value = .{ .string = "6.3" } },
};

fn validateMetadata(file: *const gguf.Model) Error!void {
    if (file.version != 3) return error.UnsupportedVersion;
    for (required_metadata) |entry| {
        const actual = file.metadata(entry.key) orelse return error.InvalidMetadata;
        const matches = switch (entry.value) {
            .string => |s| actual == .string and std.mem.eql(u8, actual.string, s),
            .uint32 => |n| actual == .uint32 and actual.uint32 == n,
            else => unreachable,
        };
        if (!matches) return error.InvalidMetadata;
    }
}

fn checkFinite(values: []const f32) Error!void {
    for (values) |value| if (!std.math.isFinite(value)) return error.NonFinite;
}

// GGUF dimensions list the contiguous axis first. The loader guarantees
// aligned mapped offsets and an exact byte slice for every directory entry.
fn bind(file: *const gguf.Model, name: []const u8, dims: []const u64) Error![]const f32 {
    const view = file.findTensor(name) orelse return error.MissingTensor;
    if (view.dtype != .F32 or !std.mem.eql(u64, view.dims, dims)) return error.TensorMismatch;
    if (view.byte_len != try view.dtype.byteSizeForShape(dims)) return error.TensorMismatch;
    const values: []const f32 = @alignCast(std.mem.bytesAsSlice(f32, view.data));
    try checkFinite(values);
    return values;
}

const Conv = struct {
    weight: []const f32,
    bias: []const f32,

    // [channel][time] input, [out][in][tap] weights. At most three
    // positions: resolve both padding boundaries outside the inner loop.
    fn forward(self: *const Conv, comptime width: usize, comptime stride: usize, input: []const f32, output: []f32) Error![]const f32 {
        @setFloatMode(.strict);
        const count = (width + stride - 1) / stride;
        const inputs = input.len / width;
        for (self.bias, 0..) |bias, out| {
            const weights = self.weight[out * inputs * 3 ..][0 .. inputs * 3];
            inline for (0..count) |t| {
                const center = t * stride;
                var sum: f32 = 0;
                for (0..inputs) |c| {
                    const x = input[c * width ..][0..width];
                    const w = weights[c * 3 ..][0..3];
                    if (center > 0) sum += w[0] * x[center - 1];
                    sum += w[1] * x[center];
                    if (center + 1 < width) sum += w[2] * x[center + 1];
                }
                sum += bias;
                if (!std.math.isFinite(sum)) return error.NonFinite;
                output[out * count + t] = @max(0, sum);
            }
        }
        return output[0 .. self.bias.len * count];
    }
};

const Projection = struct {
    weight: []const f32,
    bias: []const f32,

    fn load(file: *const gguf.Model, comptime suffix: []const u8) Error!Projection {
        return .{
            .weight = try bind(file, "decoder.rnn.weight_" ++ suffix, &.{ state_size, 4 * state_size }),
            .bias = try bind(file, "decoder.rnn.bias_" ++ suffix, &.{4 * state_size}),
        };
    }

    fn row(self: *const Projection, index: usize, input: []const f32) Error!f32 {
        @setFloatMode(.strict);
        const weights = self.weight[index * state_size ..][0..state_size];
        return (try ops.scaledDot(weights, input, 1)) + self.bias[index];
    }
};

pub const Model = struct {
    file: gguf.Model,
    basis: []const f32,
    encoder: [4]Conv,
    ih: Projection,
    hh: Projection,
    linear_weight: []const f32,
    linear_bias: f32,

    /// For activation supply the immutable GGUF size and digest through options.
    pub fn init(allocator: Allocator, io: std.Io, path: []const u8, options: gguf.LoadOptions) Error!Model {
        var checked = options;
        if (options.required_architecture) |arch| {
            if (!std.mem.eql(u8, arch, "silero_vad")) return error.ArchitectureMismatch;
        }
        checked.required_architecture = "silero_vad";
        var model: Model = undefined;
        model.file = try gguf.Model.load(allocator, io, path, checked);
        errdefer model.file.deinit();
        const file = &model.file;
        try validateMetadata(file);
        if (file.tensorCount() > 15) return error.TensorMismatch;
        model.basis = try bind(file, "stft.basis", &.{ window, 1, 2 * bins });
        inline for (&model.encoder, 0..) |*layer, i| {
            const prefix = std.fmt.comptimePrint("encoder.{d}.", .{i});
            layer.* = .{
                .weight = try bind(file, prefix ++ "weight", &.{ 3, channels[i], channels[i + 1] }),
                .bias = try bind(file, prefix ++ "bias", &.{channels[i + 1]}),
            };
        }
        model.ih = try Projection.load(file, "ih");
        model.hh = try Projection.load(file, "hh");
        model.linear_weight = try bind(file, "decoder.linear.weight", &.{ state_size, 1 });
        model.linear_bias = (try bind(file, "decoder.linear.bias", &.{1}))[0];
        return model;
    }

    pub fn deinit(self: *Model) void {
        self.file.deinit();
        self.* = undefined;
    }

    fn spectrum(self: *const Model, samples: []const f32, output: *[bins * frames]f32) Error!void {
        @setFloatMode(.strict);
        // The graph pads 64 reflected samples on the right, but the only
        // complete windows start at 0, 128 and 256. None reads the padding.
        for (0..bins) |k| {
            const real = self.basis[k * window ..][0..window];
            const imag = self.basis[(k + bins) * window ..][0..window];
            for (0..frames) |t| {
                const signal = samples[t * hop ..][0..window];
                const re = try ops.scaledDot(real, signal, 1);
                const im = try ops.scaledDot(imag, signal, 1);
                const magnitude = @sqrt(re * re + im * im);
                if (!std.math.isFinite(magnitude)) return error.NonFinite;
                output[k * frames + t] = magnitude;
            }
        }
    }

    fn decode(self: *const Model, encoded: []const f32, previous: *const State, next: *State) Error!f32 {
        @setFloatMode(.strict);
        var logit: f32 = 0;
        for (0..state_size) |i| {
            // Gate-major rows: input, forget, candidate, output. Preserve
            // both Gemm biases before the addition of the two projections.
            var gates: [4]f32 = undefined;
            for (&gates, 0..) |*gate, j| {
                const index = j * state_size + i;
                const h = try self.hh.row(index, &previous[0]);
                const x = try self.ih.row(index, encoded);
                gate.* = h + x;
            }
            const input = try ops.sigmoid(gates[0]);
            const forget = try ops.sigmoid(gates[1]);
            if (!std.math.isFinite(gates[2])) return error.NonFinite;
            const candidate = std.math.tanh(gates[2]);
            const output = try ops.sigmoid(gates[3]);
            const cell = forget * previous[1][i] + input * candidate;
            const hidden = output * std.math.tanh(cell);
            if (!std.math.isFinite(cell) or !std.math.isFinite(hidden)) return error.NonFinite;
            next[0][i] = hidden;
            next[1][i] = cell;
            logit += self.linear_weight[i] * @max(0, hidden);
        }
        return ops.sigmoid(logit + self.linear_bias);
    }
};

const Storage = struct {
    a: [bins * frames]f32,
    b: [channels[1] * frames]f32,
    states: [2]State,
};

pub const Session = struct {
    allocator: Allocator,
    model: *const Model,
    storage: *Storage,
    active: u1 = 0,

    /// The model must remain alive at a stable address until deinit.
    pub fn init(allocator: Allocator, model: *const Model) Error!Session {
        var session: Session = .{ .allocator = allocator, .model = model, .storage = try allocator.create(Storage) };
        session.reset();
        return session;
    }

    pub fn deinit(self: *Session) void {
        self.reset();
        self.allocator.destroy(self.storage);
        self.* = undefined;
    }

    pub fn reset(self: *Session) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self.storage));
        self.active = 0;
    }

    /// Borrowed [hidden, cell] rows, valid until the next step or reset.
    pub fn state(self: *const Session) *const [2][state_size]f32 {
        return &self.storage.states[self.active];
    }

    /// One 32 ms mono f32 PCM chunk. Failure preserves the previous state.
    pub fn step(self: *Session, samples: []const f32) Error!f32 {
        if (samples.len != chunk_samples) return error.InvalidShape;
        const s = self.storage;
        try disjoint(&s.a, std.mem.sliceAsBytes(samples));
        try checkFinite(samples);
        try self.model.spectrum(samples, &s.a);
        const layers = &self.model.encoder;
        const e0 = try layers[0].forward(frames, 1, &s.a, &s.b);
        const e1 = try layers[1].forward(3, 2, e0, &s.a);
        const e2 = try layers[2].forward(2, 2, e1, &s.b);
        const encoded = try layers[3].forward(1, 1, e2, &s.a);
        const target = self.active ^ 1;
        const probability = try self.model.decode(encoded, self.state(), &s.states[target]);
        self.active = target;
        return probability;
    }
};
