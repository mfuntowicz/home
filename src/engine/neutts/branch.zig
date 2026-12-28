//! One causal stream of the NeuTTS Mini Q8_0 backbone. Weights are shared;
//! each application of a block, including its repeat, has its own KV history.
const std = @import("std");
const gguf = @import("../gguf.zig");
const ops = @import("../ops.zig");
const cpu = @import("cpu.zig");
const testing = std.testing;

test "Mini rejects incompatible repeats and mistyped dimensions before binding weights" {
    var file: gguf.Model = undefined;
    file.fields = .empty;
    defer file.fields.deinit(testing.allocator);
    file.tensors = .empty;
    for (requirements) |entry| try file.fields.put(testing.allocator, entry.key, entry.value);
    try validateMetadata(&file);
    try file.fields.put(testing.allocator, "minitts.loop.use", .{ .uint32 = 2 });
    try testing.expectError(error.InvalidMetadata, Model.init(&file));
    try file.fields.put(testing.allocator, "minitts.loop.use", .{ .uint32 = 1 });
    try file.fields.put(testing.allocator, "minitts.loop.mode", .{ .string = "each" });
    try testing.expectError(error.InvalidMetadata, Model.init(&file));
    try file.fields.put(testing.allocator, "minitts.loop.mode", .{ .string = "range" });
    try file.fields.put(testing.allocator, "minitts.heads", .{ .int32 = 8 });
    try testing.expectError(error.InvalidMetadata, Model.init(&file));
}

test "Mini gates only the net change of the repeat, not its input embedding" {
    var base: Row = @splat(3);
    const start: Row = @splat(5);
    var finish: Row = @splat(9);
    finish[511] = -1;
    try gateRepeat(&base, &start, &finish, -0.5);
    try testing.expectEqual(@as(f32, 1), base[0]);
    try testing.expectEqual(@as(f32, 6), base[511]);
    finish[0] = std.math.floatMax(f32);
    try testing.expectError(error.NonFinite, gateRepeat(&base, &start, &finish, 2));
}

test "Mini repeats keep distinct causal histories when a guidance branch forks" {
    // Feed the projected rows directly so no weights or model files are needed.
    const model: Model = undefined;
    var source = try Branch.init(testing.allocator, &model, 4, .{});
    defer source.deinit();
    var fork = try Branch.init(testing.allocator, &model, 2, .{});
    defer fork.deinit();
    var phases: [64]ops.Rope.Phase = undefined;
    const table = try rotary.precompute(0, &phases);
    var out: Row = undefined;
    for (0..12) |slot| {
        var qkv: Qkv = @splat(0);
        qkv[512 + 7 * 64 + 32] = 1;
        qkv[1024] = @floatFromInt(slot + 1);
        qkv[1024 + 511] = 1;
        try source.attention(slot, source.position, table, &qkv, &out);
        try testing.expectEqual(@as(f32, @floatFromInt(slot + 1)), out[0]);
    }
    source.position = 1;
    fork.copyPrefix(&source);
    source.reset();
    for (0..12) |slot| {
        var qkv: Qkv = @splat(0);
        try source.attention(slot, source.position, table, &qkv, &out);
        try testing.expectEqual(@as(f32, 0), out[0]);
        qkv[7 * 64] = 8;
        try fork.attention(slot, fork.position, table, &qkv, &out);
        try testing.expectEqual(@as(f32, @floatFromInt(slot + 1)) * 0.5, out[0]);
        // Split-half rotation puts 8*sin(1) at channel 32. The prior key
        // selects it; the current key is zero. Allow binary16 rounding.
        try testing.expectApproxEqAbs(@as(f32, 1 / (1 + @exp(-@sin(@as(f32, 1))))), out[511], 0.0005);
    }
}

test "Mini rejects exhausted context, invalid tokens and binary16 overflow without advancing" {
    const model: Model = undefined;
    try testing.expectError(error.SequenceTooLong, Branch.init(testing.allocator, &model, std.math.maxInt(usize), .{}));
    var branch = try Branch.init(testing.allocator, &model, 1, .{});
    defer branch.deinit();
    var z: [128]f32 = @splat(-1);
    try testing.expectError(error.InvalidToken, branch.token(4183, &z));
    var x: [96]f32 = @splat(0);
    for ([_]f32{ std.math.nan(f32), std.math.inf(f32), -65520 }) |bad| {
        x[95] = bad;
        try testing.expectError(error.NonFinite, branch.frame(&x, &z));
    }
    var phases: [32]ops.Rope.Phase = undefined;
    const table = try rotary.precompute(0, &phases);
    var out: Row = undefined;
    for ([_]usize{ 511, 1023, 1535 }) |last| {
        var qkv: Qkv = @splat(0);
        qkv[last] = 65520;
        try testing.expectError(error.NonFinite, branch.attention(0, branch.position, table, &qkv, &out));
    }
    try testing.expectEqual(0, branch.position);
    branch.position = 1;
    try testing.expectError(error.SequenceTooLong, branch.bos(&z));
    try testing.expectError(error.SequenceTooLong, branch.token(1, &z));
    try testing.expectError(error.SequenceTooLong, branch.frame(&@as([96]f32, @splat(0)), &z));
    try testing.expect(std.mem.allEqual(f32, &z, -1));
}

fn testQ8(weights: []const [34]u8, input: usize, output: usize) cpu.Matrix {
    return .{ .input = input, .output = output, .weights = .{ .q8 = weights[0 .. input * output / 32] } };
}

test "Mini causal prefill keeps the fork's cancellation and matches serial steps after a pooled retry" {
    // Share one deterministic set of signed Q8 blocks across the applications.
    const a = testing.allocator;
    const weights = try a.alloc([34]u8, width * ffn_width / 32);
    defer a.free(weights);
    const dense = try a.alloc(f32, width * 128);
    defer a.free(dense);
    var prng = std.Random.DefaultPrng.init(0x812d);
    const random = prng.random();
    random.bytes(std.mem.sliceAsBytes(weights));
    for (weights) |*w| w[0..2].* = .{ 0, 0x0c };
    for (dense) |*v| v.* = @as(f32, @floatFromInt(random.int(i8))) / 4096;
    const ones: Row = @splat(1);
    const zeros: Row = @splat(0);
    const norm: Norm = .{ .weight = &ones, .bias = &zeros };
    var tokens: [2 * width]f32 = @splat(0);
    tokens[tokens.len - 32] = 1;
    const zproj: cpu.Matrix = .{ .input = width, .output = 128, .weights = .{ .dense = dense } };
    const model: Model = .{
        .emb = .{ .input = width, .output = 2, .weights = .{ .dense = &tokens } },
        .inp = .{ .input = 96, .output = width, .weights = .{ .dense = dense[0 .. width * 96] } },
        .bos = dense[0..width],
        .blocks = @splat(.{
            .ln1 = norm,
            .qkv = testQ8(weights, width, 3 * width),
            .o = testQ8(weights, width, width),
            .ln2 = norm,
            .w1 = testQ8(weights, width, ffn_width),
            .w2 = testQ8(weights, ffn_width, width),
        }),
        .loop_emb = .{ .input = width, .output = 2, .weights = .{ .dense = dense[0 .. 2 * width] } },
        .gate = -0.5,
        .ln = norm,
        .zproj = zproj,
        .z_limit = projectionLimit(zproj),
        .frequencies = @splat(0.35),
    };
    const threadpool = @import("../threadpool.zig");
    var pool: threadpool.Pool = undefined;
    try pool.init(testing.io, 2);
    defer pool.deinit();
    var cancel: threadpool.CancelToken = .{};
    var serial = try Branch.init(a, &model, 3, .{});
    defer serial.deinit();
    var tiled = try Branch.init(a, &model, 1 + cpu.batch_rows, .{ .pool = &pool, .token = &cancel });
    defer tiled.deinit();
    var batch = try Prefill.init(&tiled);
    defer batch.deinit();
    var expected: [128]f32 = undefined;
    var actual: [128]f32 = @splat(-1);
    try serial.bos(&expected);
    tiled.copyPrefix(&serial);

    for (0..cpu.batch_rows) |_| try batch.push(.{ .token = 0 });
    try testing.expectError(error.SequenceTooLong, batch.push(.bos));
    try testing.expectEqual(1, tiled.position);

    // Forking copies KV, not the source's serial execution policy. Neither
    // a full cancelled tile nor an expired feedback step may publish a row.
    for (0..cpu.batch_rows) |_| try batch.push(.{ .token = 1 });
    cancel.cancel();
    try testing.expectError(error.Cancelled, batch.flush(&actual));
    try testing.expectEqual(1, tiled.position);
    try testing.expect(std.mem.allEqual(f32, &actual, -1));
    cancel = .{ .deadline = .{ .io = testing.io, .at = std.Io.Clock.awake.now(testing.io) } };
    try testing.expectError(error.DeadlineExceeded, tiled.token(1, &actual));
    try testing.expectEqual(1, tiled.position);
    try testing.expect(std.mem.allEqual(f32, &actual, -1));
    cancel = .{};

    // Only the second row activates this weight. Overflow the last value
    // after the first row has written KV, then retry with different inputs.
    const last = &weights[3 * width * width / 32 - 1];
    const saved = last.*;
    last.* = @splat(0);
    last[0..3].* = .{ 0xff, 0x7b, 127 };
    try batch.push(.{ .token = 0 });
    try batch.push(.{ .token = 1 });
    try testing.expectError(error.NonFinite, batch.flush(&actual));
    try testing.expectEqual(1, tiled.position);
    try testing.expect(std.mem.allEqual(f32, &actual, -1));
    last.* = saved;

    const latent: [96]f32 = @splat(-0.1234);
    try serial.token(1, &expected);
    try serial.frame(&latent, &expected);
    try batch.push(.{ .token = 1 });
    try batch.push(.{ .frame = &latent });
    try batch.flush(&actual);
    try testing.expectEqual(serial.position, tiled.position);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&actual));
    for (0..applications * heads) |i| {
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(serial.history(i)), std.mem.sliceAsBytes(tiled.history(i)[0..tiled.position]));
    }
}

test "Mini rejects projection overflow even on a discarded conditioning row" {
    const weights = try testing.allocator.alloc(f32, width * 128);
    defer testing.allocator.free(weights);
    @memset(weights, 0);
    weights[weights.len - 1] = std.math.floatMax(f32);
    var model: Model = undefined;
    model.zproj = .{ .input = width, .output = 128, .weights = .{ .dense = weights } };
    model.z_limit = projectionLimit(model.zproj);
    var hidden: Row = @splat(0);
    hidden[width - 1] = 2;
    try testing.expectError(error.NonFinite, model.project(&hidden, null, .{}));
    hidden[width - 1] = 1;
    try model.project(&hidden, null, .{});
}

const width = 512;
const heads = 8;
const head_dim = width / heads;
const ffn_width = 2048;
const table_size = 4183;
const block_count = 9;
const repeat_first = 3;
const repeat_end = 6;
const repeat_len = repeat_end - repeat_first;
const applications = block_count + repeat_len;
const gate_count = 2;
const max_positions = 8192;

const Row = [width]f32;
const Qkv = [3 * width]f32;
const rotary: ops.Rope = .{ .n_rot = head_dim, .theta = 10000, .layout = .rotate_half };
const requirements = [_]gguf.Entry{
    .{ .key = "general.architecture", .value = .{ .string = "minitts" } },
    .{ .key = "minitts.tok_vocab", .value = .{ .uint32 = 4000 } },
    .{ .key = "minitts.xdim", .value = .{ .uint32 = 96 } },
    .{ .key = "minitts.d", .value = .{ .uint32 = width } },
    .{ .key = "minitts.layers", .value = .{ .uint32 = block_count } },
    .{ .key = "minitts.heads", .value = .{ .uint32 = heads } },
    .{ .key = "minitts.ffn", .value = .{ .uint32 = ffn_width } },
    .{ .key = "minitts.head_depth", .value = .{ .uint32 = 4 } },
    .{ .key = "minitts.head_width", .value = .{ .uint32 = 512 } },
    .{ .key = "minitts.z_dim", .value = .{ .uint32 = 128 } },
    .{ .key = "minitts.table_size", .value = .{ .uint32 = table_size } },
    .{ .key = "minitts.ids.lang0", .value = .{ .uint32 = 4001 } },
    .{ .key = "minitts.ids.text_unit", .value = .{ .uint32 = 4010 } },
    .{ .key = "minitts.ids.timestamps", .value = .{ .uint32 = 4011 } },
    .{ .key = "minitts.ids.ev0", .value = .{ .uint32 = 4012 } },
    .{ .key = "minitts.ids.n_ipa", .value = .{ .uint32 = 60 } },
    .{ .key = "minitts.frames.k", .value = .{ .uint32 = 96 } },
    .{ .key = "minitts.loop.a", .value = .{ .uint32 = repeat_first } },
    .{ .key = "minitts.loop.b", .value = .{ .uint32 = repeat_end } },
    .{ .key = "minitts.loop.n", .value = .{ .uint32 = gate_count } },
    .{ .key = "minitts.loop.use", .value = .{ .uint32 = 1 } },
    .{ .key = "minitts.loop.mode", .value = .{ .string = "range" } },
};

fn validateMetadata(g: *const gguf.Model) !void {
    for (requirements) |entry| {
        const actual = g.metadata(entry.key) orelse return error.InvalidMetadata;
        const matches = switch (entry.value) {
            .string => |s| actual == .string and std.mem.eql(u8, actual.string, s),
            .uint32 => |n| actual == .uint32 and actual.uint32 == n,
            else => unreachable,
        };
        if (!matches) return error.InvalidMetadata;
    }
}

fn matrix(g: *const gguf.Model, name: []const u8, dtype: @import("../tensor.zig").DataType, input: usize, output: usize) !cpu.Matrix {
    const view = g.findTensor(name) orelse return error.MissingTensor;
    if (view.dtype != dtype) return error.TensorMismatch;
    return cpu.Matrix.init(g, name, input, output);
}

const Norm = struct {
    weight: []const f32,
    bias: []const f32,

    fn init(g: *const gguf.Model, comptime prefix: []const u8) !Norm {
        return .{
            .weight = try cpu.vector(g, prefix ++ ".weight", width),
            .bias = try cpu.vector(g, prefix ++ ".bias", width),
        };
    }

    fn apply(self: Norm, x: []const f32, out: []f32) !void {
        try ops.layerNorm(x, out, width, self.weight, self.bias, 1e-5);
    }
};

const Block = struct {
    ln1: Norm,
    qkv: cpu.Matrix,
    o: cpu.Matrix,
    ln2: Norm,
    w1: cpu.Matrix,
    w2: cpu.Matrix,
};

const Input = union(enum) { token: u32, bos, frame: *const [96]f32 };

fn maxMagnitude(values: []const f32) f32 {
    std.debug.assert(values.len % 4 == 0);
    var peak: Vec = @splat(0);
    for (0..values.len / 4) |i| peak = @max(peak, @abs(@as(Vec, values[i * 4 ..][0..4].*)));
    return @reduce(.Max, peak);
}

// For ignored outputs, bound every partial sum of the dense projection,
// leaving a factor of two for rounding. Unusual weights or hidden values
// outside the bound still take the checked projection path.
fn projectionLimit(zproj: cpu.Matrix) f32 {
    return (std.math.floatMax(f32) / (2 * width)) / @max(1.0, maxMagnitude(zproj.weights.dense));
}

/// All weight views borrow the GGUF mapping. The model must stay at a stable
/// address while any of its guidance streams are live.
pub const Model = struct {
    emb: cpu.Matrix,
    inp: cpu.Matrix,
    bos: []const f32,
    blocks: [block_count]Block,
    loop_emb: ?cpu.Matrix,
    gate: f32,
    ln: Norm,
    zproj: cpu.Matrix,
    z_limit: f32,
    frequencies: [head_dim / 2]f32,

    pub fn init(g: *const gguf.Model) !Model {
        try validateMetadata(g);
        const gates = try cpu.vector(g, "loop_gate", gate_count);
        try ops.checkFinite(gates);
        const zproj = try matrix(g, "zproj.weight", .F32, width, 128);
        var m: Model = .{
            .emb = try matrix(g, "emb.weight", .F32, width, table_size),
            .inp = try matrix(g, "inp.weight", .F32, 96, width),
            .bos = try cpu.vector(g, "bos", width),
            .blocks = undefined,
            .loop_emb = if (g.findTensor("loop_emb") != null) try matrix(g, "loop_emb", .F32, width, gate_count) else null,
            .gate = gates[0],
            .ln = try Norm.init(g, "ln"),
            .zproj = zproj,
            .z_limit = projectionLimit(zproj),
            .frequencies = undefined,
        };
        inline for (&m.blocks, 0..) |*block, i| {
            const prefix = std.fmt.comptimePrint("blocks.{d}.", .{i});
            block.* = .{
                .ln1 = try Norm.init(g, prefix ++ "ln1"),
                .qkv = try matrix(g, prefix ++ "qkv.weight", .Q8_0, width, 3 * width),
                .o = try matrix(g, prefix ++ "o.weight", .Q8_0, width, width),
                .ln2 = try Norm.init(g, prefix ++ "ln2"),
                .w1 = try matrix(g, prefix ++ "w1.weight", .Q8_0, width, ffn_width),
                .w2 = try matrix(g, prefix ++ "w2.weight", .Q8_0, ffn_width, width),
            };
        }
        // Mini rounds the inverse frequencies and the angle products to f32.
        for (&m.frequencies, 0..) |*freq, i| {
            const exponent = @as(f32, @floatFromInt(2 * i)) / head_dim;
            freq.* = 1 / std.math.pow(f32, rotary.theta, exponent);
        }
        return m;
    }

    fn phasesAt(self: *const Model, first: usize, phases: [][head_dim / 2]ops.Rope.Phase) ops.Rope.Table {
        for (phases, first..) |*row, position| {
            const p: f32 = @floatFromInt(position);
            for (row, self.frequencies) |*phase, frequency| {
                const angle = p * frequency;
                phase.* = .{ .cos = @cos(angle), .sin = @sin(angle) };
            }
        }
        return .{ .first = first, .n_rot = head_dim, .theta = rotary.theta, .entries = @ptrCast(phases) };
    }

    fn embed(self: *const Model, input: Input, hidden: *Row, exec: cpu.Execution) !void {
        switch (input) {
            .token => |id| {
                if (id >= table_size) return error.InvalidToken;
                self.emb.row(id, hidden);
                try ops.checkFinite(hidden);
            },
            .bos => {
                self.emb.row(0, hidden);
                try ops.add(hidden, self.bos);
            },
            .frame => |x| {
                var rounded: [96]f32 = undefined;
                for (0..rounded.len / 4) |i| {
                    const v: Vec = @floatCast(try toHalf(x[i * 4 ..][0..4]));
                    rounded[i * 4 ..][0..4].* = v;
                }
                var projected: Row = undefined;
                self.emb.row(0, hidden);
                try exec.mul(self.inp, &rounded, &projected);
                try ops.add(hidden, &projected);
            },
        }
    }

    fn project(self: *const Model, hidden: *const Row, z: ?*[128]f32, exec: cpu.Execution) !void {
        if (z == null and maxMagnitude(hidden) <= self.z_limit) return;
        var result: [128]f32 = undefined;
        try exec.mul(self.zproj, hidden, &result);
        try ops.checkFinite(&result);
        if (z) |out| out.* = result;
    }
};

fn gateRepeat(base: *Row, start: *const Row, finish: *const Row, gate: f32) !void {
    for (base, start, finish) |*x, u, y| x.* += gate * (y - u);
    try ops.checkFinite(base);
}

const Vec = @Vector(4, f32);
const Half = @Vector(4, f16);
const groups = head_dim / 4;
const KV = struct {
    key: [groups]Half,
    value: [groups]Half,
};

fn toHalf(x: *const [4]f32) !Half {
    const v: Vec = x.*;
    // At 65520 round-to-nearest-even overflows binary16. The ordered
    // comparison also excludes NaN and infinity before they reach the cache.
    if (!@reduce(.And, @abs(v) < @as(Vec, @splat(65520)))) return error.NonFinite;
    return @floatCast(v);
}

pub const Branch = struct {
    allocator: std.mem.Allocator,
    model: *const Model,
    exec: cpu.Execution,
    cache: []KV,
    scores: []f32,
    position: usize = 0,

    pub fn init(a: std.mem.Allocator, m: *const Model, capacity: usize, exec: cpu.Execution) !Branch {
        // 24 KiB per position; check the cap before multiplying untrusted sizes.
        if (capacity == 0 or capacity > max_positions) return error.SequenceTooLong;
        const scores = try a.alloc(f32, capacity);
        errdefer a.free(scores);
        return .{
            .allocator = a,
            .model = m,
            .exec = exec,
            .scores = scores,
            .cache = try a.alloc(KV, applications * heads * capacity),
        };
    }

    pub fn deinit(self: *Branch) void {
        self.allocator.free(self.cache);
        self.allocator.free(self.scores);
        self.* = undefined;
    }

    pub fn reset(self: *Branch) void {
        self.position = 0;
    }

    fn history(self: *const Branch, index: usize) []KV {
        const capacity = self.scores.len;
        return self.cache[index * capacity ..][0..capacity];
    }

    /// Fork the committed prefix only. The destination may be smaller than
    /// the source but must have room for the entire prefix.
    pub fn copyPrefix(self: *Branch, source: *const Branch) void {
        std.debug.assert(self != source and self.model == source.model);
        std.debug.assert(source.position <= self.scores.len);
        for (0..applications * heads) |i| {
            @memcpy(self.history(i)[0..source.position], source.history(i)[0..source.position]);
        }
        self.position = source.position;
    }

    pub fn token(self: *Branch, id: u32, z: *[128]f32) !void {
        try self.append(.{ .token = id }, z);
    }

    pub fn bos(self: *Branch, z: *[128]f32) !void {
        try self.append(.bos, z);
    }

    pub fn frame(self: *Branch, x: *const [96]f32, z: *[128]f32) !void {
        try self.append(.{ .frame = x }, z);
    }

    fn append(self: *Branch, input: Input, z: *[128]f32) !void {
        if (self.position == self.scores.len) return error.SequenceTooLong;
        var tile: Tile(1) = undefined;
        try self.model.embed(input, &tile.x[0], self.exec);
        try tile.run(self, 1, z);
    }

    fn attention(self: *Branch, slot: usize, position: usize, table: ops.Rope.Table, qkv: *Qkv, out: *Row) !void {
        const scores = self.scores[0 .. position + 1];
        for (0..heads) |head| {
            const offset = head * head_dim;
            const q = qkv[offset..][0..head_dim];
            const k = qkv[width + offset ..][0..head_dim];
            const v = qkv[2 * width + offset ..][0..head_dim];
            try rotary.apply(q, position, table);
            try rotary.apply(k, position, table);

            // GGML's binary16 K and V products round their right operands
            // (query and probabilities) as well, accumulating in f32.
            const rows = self.history(slot * heads + head)[0..scores.len];
            const current = &rows[position];
            var query: [groups]Vec = undefined;
            for (0..groups) |i| {
                query[i] = @floatCast(try toHalf(q[i * 4 ..][0..4]));
                current.key[i] = try toHalf(k[i * 4 ..][0..4]);
                current.value[i] = try toHalf(v[i * 4 ..][0..4]);
            }
            for (rows, scores) |*row, *score| {
                var sum: Vec = @splat(0);
                inline for (0..groups) |i| {
                    sum = @mulAdd(Vec, query[i], @as(Vec, @floatCast(row.key[i])), sum);
                }
                score.* = @reduce(.Add, sum) * (1.0 / @sqrt(@as(f32, head_dim)));
            }
            try ops.softmax(scores, scores, null);
            var result: [groups]Vec = @splat(@splat(0));
            for (rows, scores) |*row, p| {
                const weight: Vec = @splat(@as(f16, @floatCast(p)));
                inline for (0..groups) |i| {
                    result[i] = @mulAdd(Vec, weight, @as(Vec, @floatCast(row.value[i])), result[i]);
                }
            }
            for (result, 0..) |value, i| out[offset + 4 * i ..][0..4].* = value;
        }
    }
};

/// One heap workspace for the known inputs, released before generation.
/// A full tile waits for the next input so a boundary can request its last z.
pub const Prefill = struct {
    stream: *Branch,
    tile: *Tile(cpu.batch_rows),
    count: usize = 0,

    pub fn init(stream: *Branch) !Prefill {
        return .{ .stream = stream, .tile = try stream.allocator.create(Tile(cpu.batch_rows)) };
    }

    pub fn deinit(self: *Prefill) void {
        self.stream.allocator.destroy(self.tile);
        self.* = undefined;
    }

    pub fn push(self: *Prefill, input: Input) !void {
        errdefer self.count = 0;
        if (self.stream.position + self.count >= self.stream.scores.len) return error.SequenceTooLong;
        if (self.count == cpu.batch_rows) try self.flush(null);
        try self.stream.model.embed(input, &self.tile.x[self.count], self.stream.exec);
        self.count += 1;
    }

    pub fn flush(self: *Prefill, z: ?*[128]f32) !void {
        std.debug.assert(self.count != 0);
        defer self.count = 0;
        try self.tile.run(self.stream, self.count, z);
    }
};

fn Tile(comptime capacity: usize) type {
    return struct {
        x: [capacity]Row,
        embedded: [capacity]Row,
        repeated: [capacity]Row,
        phases: [capacity][head_dim / 2]ops.Rope.Phase,
        h: [capacity * width]f32,
        wide: [capacity * ffn_width]f32,

        fn run(self: *@This(), stream: *Branch, count: usize, z: ?*[128]f32) !void {
            const m = stream.model;
            const table = m.phasesAt(stream.position, self.phases[0..count]);
            const x = self.x[0..count];
            try self.runBlocks(stream, x, table, 0, m.blocks[0..repeat_end]);

            // One gate covers [3,6). Keep both the original residual and
            // the input to the repeat; the repeated blocks own separate KV.
            const start = if (m.loop_emb) |emb| blk: {
                const embedded = self.embedded[0..count];
                for (embedded, x) |*dst, *src| {
                    emb.row(0, dst);
                    try ops.add(dst, src);
                }
                break :blk embedded;
            } else x;
            const repeated = self.repeated[0..count];
            @memcpy(repeated, start);
            try self.runBlocks(stream, repeated, table, repeat_end, m.blocks[repeat_first..repeat_end]);
            for (x, start, repeated) |*base, *before, *after| try gateRepeat(base, before, after, m.gate);

            try self.runBlocks(stream, x, table, repeat_end + repeat_len, m.blocks[repeat_end..]);
            const flat: []f32 = @ptrCast(x);
            try m.ln.apply(flat, flat);
            for (x, 0..) |*row, i| try m.project(row, if (i + 1 == count) z else null, stream.exec);
            // A failed tile leaves every partial KV write outside the
            // committed prefix; a retry overwrites each before reading it.
            stream.position += count;
        }

        fn mul(exec: cpu.Execution, weights: cpu.Matrix, x: []const f32, out: []f32, count: usize) !void {
            if (capacity == 1) return exec.mul(weights, x, out);
            return exec.mulBatch(weights, x, out, count);
        }

        fn runBlocks(self: *@This(), stream: *Branch, rows: []Row, table: ops.Rope.Table, first: usize, blocks: []const Block) !void {
            const count = rows.len;
            const x: []f32 = @ptrCast(rows);
            // Reuse the normalized inputs for attention results and the
            // same wide storage for QKV, output projection and the MLP.
            const h = self.h[0..x.len];
            const attended: []Row = @ptrCast(h);
            const qkv = self.wide[0 .. 3 * x.len];
            const projected: []Qkv = @ptrCast(qkv);
            const update = self.wide[0..x.len];
            const ff = self.wide[0 .. count * ffn_width];
            for (blocks, first..) |*block, slot| {
                try block.ln1.apply(x, h);
                try mul(stream.exec, block.qkv, h, qkv, count);
                // Publish KV to this layer in causal order, never exposing
                // a later row even though its QKV is already available.
                for (projected, attended, stream.position..) |*q, *out, position| {
                    try stream.attention(slot, position, table, q, out);
                }
                try mul(stream.exec, block.o, h, update, count);
                try ops.add(x, update);

                try block.ln2.apply(x, h);
                try mul(stream.exec, block.w1, h, ff, count);
                // Tanh-approximate GELU, evaluated in the Q8 graph's sigmoid form.
                for (ff) |*v| {
                    const t = v.*;
                    const inner = 0.7978845608028654 * (t + 0.044715 * (t * t * t));
                    v.* = t / (1 + @exp(-2 * inner));
                }
                try ops.checkFinite(ff);
                try mul(stream.exec, block.w2, ff, h, count);
                try ops.add(x, h);
            }
        }
    };
}
