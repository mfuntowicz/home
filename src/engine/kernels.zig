//! Allocation-free CPU products and opt-in Vulkan / cDSP dispatch.
//! All matrices are row-major.
//! Products use weights[m,k] (one row per output feature), input[k,n]
//! (one column per example) and output[m,n]. A matvec is the n=1 case.
//! GGUF rows are contiguous whole blocks, with no row padding or alignment
//! requirement. Output must be disjoint from all operands, including bias.
//! Public products reduce each cell left-to-right on one worker. Model-only
//! Batch projections can use Q8 activations on dotprod CPUs. On any failure
//! discard the entire output: even cancelled jobs have drained, but can be partial.
const std = @import("std");
const workers = @import("threadpool.zig");
const DataType = @import("tensor.zig").DataType;
const quant = @import("quant.zig");
const ops = @import("ops.zig");
const Q4 = quant.Layout(.Q4_0);
const Q6 = quant.Layout(.Q6_K);
const Q8 = quant.Layout(.Q8_0);

pub const hexagon = @import("hexagon/fastrpc.zig");
pub const hmx = @import("hexagon/hmx.zig");
pub const profile = @import("profile.zig");
const hmx_prefill = @import("hmx_prefill.zig");
pub const vulkan = @import("vulkan/backend.zig");
pub const Error = workers.RunError || hexagon.Error || hmx.Error || vulkan.Error;
pub const Shape = hexagon.Shape;

pub const Q8Fallback = union(enum) {
    fail,
    /// Record the reason for using the strict CPU kernel. The caller owns
    /// this slot; each configured Q8 product resets it before dispatch.
    cpu: *?hexagon.Error,
};

pub const GpuFallback = union(enum) {
    fail,
    /// Record the reason for continuing to the next configured backend.
    cpu: *?vulkan.Error,
};

pub const Execution = struct {
    pool: ?*workers.Pool = null,
    cancel: ?*const workers.CancelToken = null,
    /// Cached weights must stay immutable until clearWeights() or close().
    q8_backend: ?*hexagon.Backend = null,
    q8_fallback: Q8Fallback = .fail,
    /// Approximate W8A8 for explicitly prepacked long model projections only.
    hmx_backend: ?*hmx.Backend = null,
    gpu_backend: ?*vulkan.Backend = null,
    gpu_fallback: GpuFallback = .fail,
    /// Borrowed by the synchronous graph caller, never by pool workers.
    profile: ?*profile.Profiler = null,
    /// Only graph projections may quantize the activations. Public matvec,
    /// matmul and dot always use f32 activations on CPU.
    model_precision: enum { native, strict } = .native,
};

/// Amortize RPC and weight staging over at least two 64-token HMX tiles.
pub const hmx_min_tokens: usize = 128;

fn hmxEligible(exec: Execution, n: usize, dtype: DataType) bool {
    return exec.model_precision == .native and n >= hmx_min_tokens and exec.hmx_backend != null and
        (dtype == .Q4_0 or dtype == .Q8_0);
}

// Bound work between cancellation checks; keep SIMD row groups intact.
pub const parallel_min_macs = 32 * 1024;
pub const target_tile_macs = 2048;
pub const q4_block_len = Q4.block_len;
pub const q4_block_bytes = Q4.block_bytes;
pub const q6_block_len = Q6.block_len;
pub const q6_block_bytes = Q6.block_bytes;
pub const q8_block_len = Q8.block_len;
pub const q8_block_bytes = Q8.block_bytes;

/// weights[output.len, input.len] x input[input.len]
pub fn matvecF32(exec: Execution, weights: []const f32, input: []const f32, output: []f32) Error!void {
    return matmulF32(exec, weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
}

/// lhs[m,k] x rhs[k,n] -> output[m,n]. Output cannot alias either operand.
pub fn matmulF32(exec: Execution, lhs: []const f32, rhs: []const f32, output: []f32, shape: Shape) Error!void {
    return matmulF32WithBias(exec, lhs, rhs, output, shape, null);
}

/// Broadcast bias[m] across the n columns, after the strict f32 reduction.
pub fn matmulF32WithBias(exec: Execution, lhs: []const f32, rhs: []const f32, output: []f32, shape: Shape, bias: ?[]const f32) Error!void {
    _ = try Product(.F32).run(exec, lhs, rhs, output, shape, bias);
}

pub fn matvecQ4_0(exec: Execution, weights: []const u8, input: []const f32, output: []f32) Error!void {
    return matmulQ4_0(exec, weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
}

pub fn matvecQ6_K(exec: Execution, weights: []const u8, input: []const f32, output: []f32) Error!void {
    return matmulQ6_K(exec, weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
}

/// GGUF Q8_0 weights are borrowed bytes, including the little-endian f16
/// scale before each group of 32 signed codes. CPU execution needs no copy.
pub fn matvecQ8_0(exec: Execution, weights: []const u8, input: []const f32, output: []f32) Error!void {
    return matmulQ8_0(exec, weights, input, output, .{ .m = output.len, .k = input.len, .n = 1 });
}

pub fn matmulQ4_0(exec: Execution, weights: []const u8, rhs: []const f32, output: []f32, shape: Shape) Error!void {
    _ = try Product(.Q4_0).run(exec, weights, rhs, output, shape, null);
}

pub fn matmulQ6_K(exec: Execution, weights: []const u8, rhs: []const f32, output: []f32, shape: Shape) Error!void {
    _ = try Product(.Q6_K).run(exec, weights, rhs, output, shape, null);
}

pub fn matmulQ8_0(exec: Execution, weights: []const u8, rhs: []const f32, output: []f32, shape: Shape) Error!void {
    _ = try Product(.Q8_0).run(exec, weights, rhs, output, shape, null);
}

pub fn dotQ4_0(row: []const u8, input: []const f32) Error!f32 {
    return Q4.dot(row, input);
}

pub fn dotQ6_K(row: []const u8, input: []const f32) Error!f32 {
    return Q6.dot(row, input);
}

pub fn dotQ8_0(row: []const u8, input: []const f32) Error!f32 {
    return Q8.dot(row, input);
}

pub fn dequantizeQ4_0(row: []const u8, output: []f32) Error!void {
    return Q4.dequantize(row, output);
}

pub fn dequantizeQ6_K(row: []const u8, output: []f32) Error!void {
    return Q6.dequantize(row, output);
}

pub fn dequantizeQ8_0(row: []const u8, output: []f32) Error!void {
    return Q8.dequantize(row, output);
}

const F4 = @Vector(4, f32);

fn transpose4(a: F4, b: F4, c: F4, d: F4) [4]F4 {
    const lo = @Vector(4, i32){ 0, -1, 1, -2 };
    const hi = @Vector(4, i32){ 2, -3, 3, -4 };
    const ac0 = @shuffle(f32, a, c, lo);
    const ac1 = @shuffle(f32, a, c, hi);
    const bd0 = @shuffle(f32, b, d, lo);
    const bd1 = @shuffle(f32, b, d, hi);
    return .{
        @shuffle(f32, ac0, bd0, lo), @shuffle(f32, ac0, bd0, hi),
        @shuffle(f32, ac1, bd1, lo), @shuffle(f32, ac1, bd1, hi),
    };
}

fn transpose(src: []const f32, dest: []f32, rows: usize, cols: usize) void {
    var i: usize = 0;
    while (rows - i >= 4) : (i += 4) {
        var j: usize = 0;
        while (cols - j >= 4) : (j += 4) {
            const base = i * cols + j;
            const block = transpose4(src[base..][0..4].*, src[base + cols ..][0..4].*, src[base + 2 * cols ..][0..4].*, src[base + 3 * cols ..][0..4].*);
            inline for (0..4) |r| dest[(j + r) * rows + i ..][0..4].* = block[r];
        }
        while (j < cols) : (j += 1) {
            inline for (0..4) |r| dest[j * rows + i + r] = src[(i + r) * cols + j];
        }
    }
    while (i < rows) : (i += 1) {
        for (0..cols) |j| dest[j * rows + i] = src[i * cols + j];
    }
}

fn dotF32Rows(rows: []const f32, input: []const f32) [4]f32 {
    @setFloatMode(.strict);
    const stride = input.len;
    var sum: F4 = @splat(0);
    var i: usize = 0;
    while (stride - i >= 4) : (i += 4) {
        const block = transpose4(rows[i..][0..4].*, rows[stride + i ..][0..4].*, rows[2 * stride + i ..][0..4].*, rows[3 * stride + i ..][0..4].*);
        inline for (0..4) |j| sum += block[j] * @as(F4, @splat(input[i + j]));
    }
    while (i < stride) : (i += 1) {
        inline for (0..4) |r| sum[r] += rows[r * stride + i] * input[i];
    }
    return sum;
}

fn schedule(exec: Execution, total: usize, grain: usize, job: *anyopaque, tile: workers.Kernel) Error!void {
    if (exec.pool) |pool| return pool.run(total, grain, job, tile, exec.cancel);
    return workers.runSerial(total, grain, job, tile, exec.cancel);
}

fn Product(comptime dtype: DataType) type {
    return struct {
        const Self = @This();
        const Weight = if (dtype == .F32) f32 else u8;
        const dot_rows: usize = if (dtype == .F32) 4 else quant.Layout(dtype).dot_rows;

        lhs: []const Weight,
        rhs: []const f32,
        output: []f32,
        bias: ?[]const f32,
        stride: usize,
        n: usize,
        invalid: std.atomic.Value(bool) = .init(false),

        fn run(exec: Execution, lhs: []const Weight, rhs: []const f32, output: []f32, shape: Shape, bias: ?[]const f32) Error!profile.Path {
            if (exec.gpu_backend != null and exec.gpu_fallback == .cpu) exec.gpu_fallback.cpu.* = null;
            if (dtype == .Q8_0 and exec.q8_backend != null and exec.q8_fallback == .cpu) exec.q8_fallback.cpu.* = null;
            if (shape.m == 0 or shape.k == 0 or shape.n == 0) return error.InvalidShape;
            const stride = if (dtype == .F32) shape.k else try quant.Layout(dtype).rowBytes(shape.k);
            const left_count = try std.math.mul(usize, shape.m, stride);
            const right_count = try std.math.mul(usize, shape.k, shape.n);
            const count = try std.math.mul(usize, shape.m, shape.n);
            const macs = try std.math.mul(usize, count, shape.k);
            if (lhs.len != left_count or rhs.len != right_count or output.len != count) return error.InvalidShape;
            try quant.disjoint(output, std.mem.sliceAsBytes(lhs));
            try quant.disjoint(output, std.mem.sliceAsBytes(rhs));
            if (bias) |b| {
                if (b.len != shape.m) return error.InvalidShape;
                try quant.disjoint(output, std.mem.sliceAsBytes(b));
            }

            if (exec.gpu_backend) |backend| {
                if (bias) |b| for (b) |v| {
                    if (!std.math.isFinite(v)) return error.NonFinite;
                };
                if (backend.matmulCancelable(std.mem.sliceAsBytes(lhs), rhs, output, shape, exec.cancel)) |_| {
                    if (bias) |b| for (b, 0..) |v, row| {
                        for (output[row * shape.n ..][0..shape.n]) |*y| {
                            y.* += v;
                            if (!std.math.isFinite(y.*)) return error.NonFinite;
                        }
                    };
                    if (exec.cancel) |cancel| try cancel.check();
                    return .gpu;
                } else |err| switch (err) {
                    error.Unavailable, error.UnsupportedShape, error.DeviceLost, error.RpcFailure, error.RpcTimeout, error.InvalidReply, error.OutOfMemory => switch (exec.gpu_fallback) {
                        .fail => return err,
                        .cpu => |reason| reason.* = err,
                    },
                    else => return err,
                }
            }
            if (dtype == .Q8_0) {
                if (exec.q8_backend) |backend| {
                    if (backend.matmulCancelable(lhs, rhs, output, shape, exec.cancel)) |_| {
                        return .hvx;
                    } else |err| switch (err) {
                        error.Unavailable, error.UnsupportedShape, error.RpcFailure, error.RpcTimeout, error.InvalidReply => switch (exec.q8_fallback) {
                            .fail => return err,
                            .cpu => |reason| reason.* = err,
                        },
                        else => return err,
                    }
                }
            }
            var job = Self{ .lhs = lhs, .rhs = rhs, .output = output, .bias = bias, .stride = stride, .n = shape.n };
            var group: usize = if (shape.n == 1) dot_rows else @min(shape.n, 64);
            // Four-row NEON dots interleave the codes before widening. For
            // small banks of wide Q4/Q8 rows this leaves too few independent
            // tiles to steal. Use contiguous products and finer grains there.
            if (@import("builtin").cpu.arch == .aarch64 and (dtype == .Q4_0 or dtype == .Q8_0) and
                dot_rows > 1 and shape.n == 1 and shape.k > target_tile_macs / dot_rows)
            {
                if (exec.pool) |pool| {
                    if (pool.spawned != 0 and shape.m / dot_rows < 32 * (pool.spawned + 1)) group = 1;
                }
            }
            const grain = if (macs < parallel_min_macs) count else @max(1, target_tile_macs / shape.k / group) * group;
            try schedule(exec, count, grain, &job, if (shape.n == 1) &vectorTile else &matrixTile);
            if (job.invalid.load(.monotonic)) return error.NonFinite;
            return .cpu;
        }

        fn cellAt(self: *const Self, row: usize, col: usize) f32 {
            @setFloatMode(.strict);
            const lhs = self.lhs[row * self.stride ..][0..self.stride];
            const column = self.rhs[col..];
            var sum: f32 = 0;
            if (dtype == .F32) {
                for (lhs, 0..) |x, i| sum += x * column[i * self.n];
            } else {
                sum = quant.Layout(dtype).dotColumnUnchecked(lhs, column, self.n);
            }
            if (self.bias) |b| sum += b[row];
            return sum;
        }

        fn columnsAt(self: *Self, comptime lanes: usize, row: usize, col: usize, index: usize) bool {
            @setFloatMode(.strict);
            const V = @Vector(lanes, f32);
            const lhs = self.lhs[row * self.stride ..][0..self.stride];
            const rhs = self.rhs[col..];
            var sum: V = @splat(0);
            if (dtype == .F32) {
                for (lhs, 0..) |x, i| {
                    const values: V = rhs[i * self.n ..][0..lanes].*;
                    sum += @as(V, @splat(x)) * values;
                }
            } else {
                sum = quant.Layout(dtype).dotColumnsUnchecked(lanes, lhs, rhs, self.n);
            }
            if (self.bias) |b| sum += @as(V, @splat(b[row]));
            if (!@reduce(.And, @abs(sum) <= @as(V, @splat(std.math.floatMax(f32))))) {
                self.invalid.store(true, .monotonic);
                return false;
            }
            self.output[index..][0..lanes].* = sum;
            return true;
        }

        fn store(self: *Self, index: usize, value: f32) bool {
            // Strict arithmetic propagates an invalid operand through
            // the dot, so the final check covers inputs and overflow.
            if (!std.math.isFinite(value)) {
                self.invalid.store(true, .monotonic);
                return false;
            }
            self.output[index] = value;
            return true;
        }

        fn matrixTile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
            const self: *Self = @ptrCast(@alignCast(raw));
            if (self.invalid.load(.monotonic)) return;
            var i = begin;
            while (i < end) {
                const row = i / self.n;
                const row_end = @min(end, (row + 1) * self.n);
                var col = i - row * self.n;
                var remaining = row_end - i;
                inline for (.{ 8, 4, 2 }) |lanes| {
                    while (remaining >= lanes) : (i += lanes) {
                        if (!self.columnsAt(lanes, row, col, i)) return;
                        col += lanes;
                        remaining -= lanes;
                    }
                }
                if (remaining != 0) {
                    if (!self.store(i, self.cellAt(row, col))) return;
                    i += 1;
                }
            }
        }

        fn vectorTile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
            const self: *Self = @ptrCast(@alignCast(raw));
            if (self.invalid.load(.monotonic)) return;
            var i = begin;
            if (dot_rows > 1 and self.bias == null) {
                while (end - i >= dot_rows) : (i += dot_rows) {
                    const rows = self.lhs[i * self.stride ..];
                    const values = if (dtype == .F32) dotF32Rows(rows, self.rhs) else quant.Layout(dtype).dotRowsUnchecked(rows, self.rhs, self.stride);
                    for (values, 0..) |value, lane| {
                        if (!self.store(i + lane, value)) return;
                    }
                }
            }
            while (i < end) : (i += 1) {
                const value = self.cellAt(i, 0);
                if (!self.store(i, value)) return;
            }
        }
    };
}

pub const Matrix = struct { dtype: DataType, data: []const u8 };
const GraphError = Error || ops.Error;

pub const Linear = struct {
    weight: Matrix,
    bias: []const f32,

    pub fn forward(self: Linear, batch: anytype, exec: Execution, n: usize, input: []const f32, output: []f32) GraphError!void {
        if (n == 0 or self.bias.len == 0 or output.len != try std.math.mul(usize, n, self.bias.len)) return error.InvalidShape;
        try quant.disjoint(output, std.mem.sliceAsBytes(self.bias));
        try batch.project(exec, n, self.weight, input, output);
        for (0..n) |i| try ops.add(output[i * self.bias.len ..][0..self.bias.len], self.bias);
    }
};

/// Shared static layer schedule for the causal LFM graphs. Project a whole
/// token tile at once, but append and attend in position order: appending the
/// whole tile first could evict keys needed by its earliest sliding windows.
pub fn CausalBatch(comptime spec: type, comptime capacity: usize, comptime max_width: usize, comptime score_count: usize) type {
    return struct {
        const Self = @This();
        const width = spec.width;
        const dim = spec.head_dim;
        const kv = spec.kv_width;
        const query_group = if (spec.kv_heads != 0 and spec.heads % spec.kv_heads == 0)
            spec.heads / spec.kv_heads
        else
            1;
        const score_groups = @min(@max(query_group, 1), 4);
        batch: Batch(capacity, max_width),
        branch: [capacity * width]f32,
        work: union {
            conv: struct { bcx: [capacity * 3 * width]f32, y: [capacity * width]f32 },
            attention: struct {
                q: [capacity * width]f32,
                k: [capacity * kv]f32,
                v: [capacity * kv]f32,
                gates: [capacity * spec.heads]f32,
                // Keep one run per KV-grouped query head so long-context
                // attention can share KV reads without a second buffer.
                scores: [score_count * score_groups]f32,
                attended: [capacity * width]f32,
            },
            ffn: struct { up: [capacity * spec.ffn_width]f32, gate: [capacity * spec.ffn_width]f32 },
        },

        pub fn runLayer(self: *Self, exec: Execution, hidden: []f32, layer: anytype, state: anytype, rope: ops.Rope, table: ops.Rope.Table, window: ?usize) GraphError!void {
            var timer = profile.Scope.begin(exec.profile);
            const n = hidden.len / width;
            const branch = self.branch[0..hidden.len];
            try ops.rmsNorm(hidden, branch, width, layer.ln1);
            timer.stage(.layer_norm);
            switch (layer.op) {
                .conv => |*conv| {
                    self.work = .{ .conv = undefined };
                    const bcx = self.work.conv.bcx[0 .. 3 * hidden.len];
                    const y = self.work.conv.y[0..hidden.len];
                    try self.batch.project(exec, n, conv.input, branch, bcx);
                    timer.restart();
                    try state.conv.glu(bcx, y);
                    timer.stage(.short_conv);
                    try self.batch.project(exec, n, conv.output, y, branch);
                },
                .attention => |*a| {
                    self.work = .{ .attention = undefined };
                    const w = &self.work.attention;
                    const q = w.q[0..hidden.len];
                    const k = w.k[0 .. n * kv];
                    const v = w.v[0 .. n * kv];
                    const attended = w.attended[0..hidden.len];
                    const x = try self.batch.bind(exec, n, a.q.dtype, branch);
                    try x.project(a.q, q);
                    try x.project(a.k, k);
                    try x.project(a.v, v);
                    const gated = @hasField(@TypeOf(a.*), "gate");
                    if (gated) try x.project(a.gate, w.gates[0 .. n * spec.heads]);
                    timer.restart();
                    try ops.rmsNorm(q, q, dim, a.q_norm);
                    try ops.rmsNorm(k, k, dim, a.k_norm);
                    timer.stage(.layer_norm);
                    const cache = &state.attention;
                    const scale: f32 = 1.0 / @sqrt(@as(f32, dim));
                    for (0..n) |t| {
                        if (exec.cancel) |cancel| try cancel.check();
                        const position = table.first + t;
                        const query = q[t * width ..][0..width];
                        const key = k[t * kv ..][0..kv];
                        for (0..spec.heads) |i| try rope.apply(query[i * dim ..][0..dim], position, table);
                        for (0..spec.kv_heads) |i| try rope.apply(key[i * dim ..][0..dim], position, table);
                        if (try cache.append(key, v[t * kv ..][0..kv]) != position) return error.PositionUnavailable;
                        const y = attended[t * width ..][0..width];
                        try cache.attention(query, position, scale, window, &w.scores, y);
                        if (gated) {
                            for (w.gates[t * spec.heads ..][0..spec.heads], 0..) |gate, i| {
                                const multiplier = try ops.sigmoid(gate);
                                for (y[i * dim ..][0..dim]) |*value| value.* *= multiplier;
                            }
                        }
                    }
                    timer.stage(.attention_core);
                    try self.batch.project(exec, n, a.output, attended, branch);
                },
            }
            timer.restart();
            if (spec.sandwich_norm) {
                try ops.rmsNorm(branch, branch, width, layer.post_attention);
                timer.stage(.layer_norm);
            }
            try ops.add(hidden, branch);
            timer.stage(.add);
            try ops.rmsNorm(hidden, branch, width, layer.ln2);
            timer.stage(.layer_norm);
            self.work = .{ .ffn = undefined };
            const up = self.work.ffn.up[0 .. n * spec.ffn_width];
            const gate = self.work.ffn.gate[0..up.len];
            const x = try self.batch.bind(exec, n, layer.up.dtype, branch);
            try x.project(layer.up, up);
            try x.project(layer.gate, gate);
            timer.restart();
            try ops.swiGlu(up, gate);
            timer.stage(.swiglu);
            try self.batch.project(exec, n, layer.down, up, branch);
            timer.restart();
            if (spec.sandwich_norm) {
                try ops.rmsNorm(branch, branch, width, layer.post_ffn);
                timer.stage(.layer_norm);
            }
            try ops.add(hidden, branch);
            timer.stage(.add);
        }
    };
}

/// Bounded scratch for projections between token-major graph tensors. Bind
/// once for a fan-out (Q/K/V, up/gate); a new bind invalidates that binding.
/// The backend receives immutable original weights, never a transient copy.
pub fn Batch(comptime max_tokens: usize, comptime max_width: usize) type {
    return struct {
        const Self = @This();
        const max_blocks = max_width / 32;
        work: union {
            dense: struct { rhs: [max_tokens * max_width]f32, out: [max_tokens * max_width]f32 },
            sdot: struct {
                groups: [(max_tokens / 4) * max_blocks]quant.Quartet,
                tail: [@min(max_tokens, 3) * max_blocks]quant.Activation,
                pairs: [max_blocks / 2]quant.DecodePair,
                native: [@min(max_tokens, hexagon.native_max_tokens) * max_blocks * hexagon.native_block_bytes]u8,
                native_out: [@min(max_tokens, hexagon.native_max_tokens) * max_width]f32,
            },
        },

        pub fn project(self: *Self, exec: Execution, n: usize, matrix: anytype, input: []const f32, output: []f32) Error!void {
            const x = try self.bind(exec, n, matrix.dtype, input);
            return x.project(matrix, output);
        }

        pub fn bind(self: *Self, exec: Execution, n: usize, dtype: DataType, input: []const f32) Error!Bound {
            var timer = profile.Scope.begin(exec.profile);
            defer timer.stage(.batch_bind);
            if (n == 0 or n > max_tokens or input.len == 0 or input.len % n != 0) return error.InvalidShape;
            const k = input.len / n;
            if (k > max_width) return error.InvalidShape;
            try quant.disjoint(@constCast(input), std.mem.asBytes(self));
            if (exec.cancel) |cancel| try cancel.check();
            const packable = quant.has_dotprod and exec.model_precision == .native and exec.gpu_backend == null and
                n <= hexagon.native_max_tokens and input.len / 32 <= hexagon.max_native_input / hexagon.native_block_bytes;
            const native_requested = packable and dtype == .Q8_0 and k % 32 == 0 and
                exec.q8_backend != null and exec.q8_backend.?.supportsNative();
            const native_bytes: ?usize = if (native_requested) blk: {
                break :blk hexagon.nativeInputBytes(k, n) catch |err| switch (err) {
                    error.UnsupportedShape => null,
                    else => return err,
                };
            } else null;
            const packed_stride: ?usize = if (packable)
                switch (dtype) {
                    .Q4_0 => try Q4.rowBytes(k),
                    .Q6_K => try Q6.rowBytes(k),
                    .Q8_0 => if (exec.q8_backend == null or native_bytes != null) try Q8.rowBytes(k) else null,
                    else => null,
                }
            else
                null;
            var prepared: ?PackedJob.Input = null;
            if (quant.has_dotprod and packed_stride != null) {
                const blocks = k / 32;
                self.work = .{ .sdot = undefined };
                const groups = n / 4;
                // Adjacent quartets for the same K block form one sequential
                // input stream while the kernel holds the weights in registers.
                const packed_groups = self.work.sdot.groups[0 .. groups * blocks];
                for (0..groups) |group| {
                    const start = group * 4 * k;
                    for (0..blocks) |i| packed_groups[i * groups + group] = try quant.Quartet.pack(input[start + i * 32 ..], k, 4);
                }
                const pairs = if (n == 1) blocks / 2 else 0;
                const packed_pairs = self.work.sdot.pairs[0..pairs];
                for (packed_pairs, 0..) |*pair, i| {
                    pair.* = try quant.DecodePair.pack(input[i * 64 ..][0..64], dtype);
                }
                // No padded SDOTs: 1–3 token tails stay token-major. Decode
                // uses the same representation for a lone odd K block.
                const tail = input[groups * 4 * k + pairs * 64 ..];
                const packed_tail = self.work.sdot.tail[0 .. tail.len / 32];
                for (packed_tail, 0..) |*block, i| block.* = try quant.Activation.pack(tail[i * 32 ..][0..32]);
                // The row kernel and all activation spans are shared by the
                // whole fan-out, including any native-backend CPU fallback.
                prepared = .{
                    .stride = packed_stride.?,
                    .kernel = switch (dtype) {
                        inline .Q4_0, .Q6_K, .Q8_0 => |kind| PackedJob.tile(kind, max_tokens, n, k),
                        else => unreachable,
                    },
                    .groups = packed_groups,
                    .pairs = packed_pairs,
                    .tail = packed_tail,
                };
            } else if (n > 1 and !hmxEligible(exec, n, dtype)) {
                self.work = .{ .dense = undefined };
                transpose(input, self.work.dense.rhs[0..input.len], n, k);
            }
            var native_input: ?[]const u8 = null;
            if (native_bytes) |bytes| {
                try hexagon.packNativeInput(input, n, self.work.sdot.native[0..bytes]);
                native_input = self.work.sdot.native[0..bytes];
            }
            return .{ .batch = self, .exec = exec, .input = input, .n = n, .k = k, .dtype = dtype, .prepared = prepared, .native_input = native_input };
        }

        const Bound = struct {
            batch: *Self,
            exec: Execution,
            input: []const f32,
            n: usize,
            k: usize,
            dtype: DataType,
            prepared: ?PackedJob.Input,
            native_input: ?[]const u8,

            pub fn project(self: *const Bound, matrix: anytype, output: []f32) Error!void {
                const timer = profile.Scope.begin(self.exec.profile);
                if (matrix.dtype != self.dtype or output.len == 0 or output.len % self.n != 0) return error.InvalidShape;
                const m = output.len / self.n;
                const path = try self.dispatch(matrix, output, m);
                if (timer.profiler) |p| {
                    const wall_ns = p.since(timer.start);
                    try p.recordProjection(.{
                        .m = m,
                        .k = self.k,
                        .n = self.n,
                        .dtype = self.dtype,
                        .path = path,
                        .wall_ns = wall_ns,
                        .hmx = if (path == .hmx) self.exec.hmx_backend.?.takeLastDetail() else null,
                    });
                }
            }

            fn dispatch(self: *const Bound, matrix: anytype, output: []f32, m: usize) Error!profile.Path {
                if (self.n > 1 and m > max_width) return error.InvalidShape;
                const weights: []const u8 = matrix.data;
                try quant.disjoint(output, std.mem.sliceAsBytes(self.input));
                try quant.disjoint(output, weights);
                try quant.disjoint(output, std.mem.asBytes(self.batch));
                const MatrixType = switch (@typeInfo(@TypeOf(matrix))) {
                    .pointer => |ptr| ptr.child,
                    else => @TypeOf(matrix),
                };
                const panels: ?[]const u8 = if (@hasField(MatrixType, "prefill_blocks")) matrix.prefill_blocks else null;
                if (panels) |bytes| {
                    if (self.dtype != .Q4_0 and self.dtype != .Q8_0) return error.InvalidShape;
                    try quant.disjoint(output, bytes);
                }
                const shape: Shape = .{ .m = m, .k = self.k, .n = self.n };
                const hmx_w8: ?[]const u8 = if (@hasField(MatrixType, "hmx_w8")) matrix.hmx_w8 else null;
                if (hmx_w8) |bytes| try quant.disjoint(output, bytes);
                if (hmxEligible(self.exec, self.n, self.dtype)) {
                    if (hmx_w8) |bytes| {
                        const stride = try hmx_prefill.rowBytes(self.dtype, self.k);
                        if (weights.len != try std.math.mul(usize, m, stride) or
                            bytes.len != try hmx_prefill.byteLen(self.dtype, self.k, weights.len)) return error.InvalidShape;
                        if (self.exec.cancel) |cancel| try cancel.check();
                        try self.exec.hmx_backend.?.matmulW8(self.dtype, bytes, self.input, output, shape);
                        if (self.exec.cancel) |cancel| try cancel.check();
                        return .hmx;
                    }
                    // A binding can fan out to unpacked matrices too. Delay the
                    // dense transpose until such a projection actually needs it.
                    self.batch.work = .{ .dense = undefined };
                    transpose(self.input, self.batch.work.dense.rhs[0..self.input.len], self.n, self.k);
                }
                if (self.dtype == .Q8_0 and self.exec.q8_backend != null and self.exec.q8_fallback == .cpu)
                    self.exec.q8_fallback.cpu.* = null;
                if (self.native_input) |native| {
                    const backend = self.exec.q8_backend.?;
                    const native_out = if (self.n == 1) output else self.batch.work.sdot.native_out[0..output.len];
                    if (backend.matmulNativeCancelable(weights, native, native_out, shape, self.exec.cancel)) |_| {
                        if (self.n > 1) transpose(native_out, output, m, self.n);
                        return .hvx;
                    } else |err| switch (err) {
                        error.Unavailable, error.UnsupportedShape, error.RpcFailure, error.RpcTimeout, error.InvalidReply => switch (self.exec.q8_fallback) {
                            .fail => return err,
                            .cpu => |reason| reason.* = err,
                        },
                        else => return err,
                    }
                }
                if (quant.has_dotprod and self.prepared != null) {
                    const input = &self.prepared.?;
                    if (weights.len != try std.math.mul(usize, m, input.stride)) return error.InvalidShape;
                    var job: PackedJob = .{
                        .lhs = weights,
                        .output = output,
                        .stride = input.stride,
                        .shape = shape,
                        .groups = input.groups,
                        .tail = input.tail,
                        .pairs = input.pairs,
                    };
                    // The panel kernel consumes exactly the existing quartets
                    // and tail. Keep the original dtype for binding, device
                    // dispatch (including Q8 fallback), and folded Q4 decode.
                    var kernel = input.kernel;
                    if (self.n > 1 and panels != null) {
                        if (panels.?.len != try quant.Prefill.byteLen(self.dtype, self.k, weights.len)) return error.InvalidShape;
                        job.stride = try Q8.rowBytes(self.k);
                        job.lhs = panels.?;
                        kernel = PackedJob.panelTile(max_tokens, self.n);
                    }
                    try schedule(self.exec, m, job.grainSize(), &job, kernel);
                    if (job.invalid.load(.monotonic)) return error.NonFinite;
                    return .cpu;
                }
                const rhs = if (self.n == 1) self.input else self.batch.work.dense.rhs[0..self.input.len];
                const out = if (self.n == 1) output else self.batch.work.dense.out[0..output.len];
                const path = switch (self.dtype) {
                    .F32 => blk: {
                        if (weights.len % @sizeOf(f32) != 0 or @intFromPtr(weights.ptr) % @alignOf(f32) != 0) return error.InvalidShape;
                        break :blk try Product(.F32).run(self.exec, @alignCast(std.mem.bytesAsSlice(f32, weights)), rhs, out, shape, null);
                    },
                    inline .Q4_0, .Q6_K, .Q8_0 => |kind| try Product(kind).run(self.exec, weights, rhs, out, shape, null),
                    else => return error.UnsupportedShape,
                };
                if (self.n > 1) transpose(out, output, m, self.n);
                return path;
            }
        };
    };
}

test "profile keeps only completed fan-out projections from the last capture and reports actual fallback" {
    var profiler: profile.Profiler = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    defer profiler.deinit();
    var gpu: vulkan.Backend = .{};
    var reason: ?vulkan.Error = null;
    const exec: Execution = .{ .profile = &profiler, .gpu_backend = &gpu, .gpu_fallback = .{ .cpu = &reason } };
    var batch: Batch(2, 32) = undefined;
    const weights = [_]f32{ 1, 2, 3, 4, 5, 6 };
    const matrix: Matrix = .{ .dtype = .F32, .data = std.mem.sliceAsBytes(&weights) };
    const input = [_]f32{ 1, 2, 3, 3, 2, 1 };
    var output: [4]f32 = undefined;
    profiler.beginCapture();
    try batch.project(exec, 1, matrix, input[0..3], output[0..2]);
    profiler.endCapture();
    profiler.beginCapture();
    const x = try batch.bind(exec, 2, .F32, &input);
    try std.testing.expectError(error.InvalidShape, x.project(matrix, output[0..2]));
    try x.project(matrix, &output);
    try x.project(Matrix{ .dtype = .F32, .data = matrix.data[0 .. 3 * @sizeOf(f32)] }, output[0..2]);
    profiler.endCapture();
    try batch.project(exec, 1, matrix, input[0..3], output[0..2]);
    try std.testing.expectEqual(error.Unavailable, reason.?);
    try std.testing.expectEqual(2, profiler.events.items.len);
    for (profiler.events.items, 0..) |event, i| {
        try std.testing.expectEqual(i, event.seq);
        try std.testing.expectEqual(2 - i, event.m);
        try std.testing.expectEqual(3, event.k);
        try std.testing.expectEqual(2, event.n);
        try std.testing.expect(event.dtype == .F32 and event.path == .cpu and event.hmx == null);
    }
}

test "HMX long bindings validate packed and original shapes, preserve CPU-only fanout and fail closed" {
    const n = hmx_min_tokens;
    var batch: Batch(n, 32) = undefined;
    var backend: hmx.Backend = .{};
    var cancel: workers.CancelToken = .{};
    const input: [n * 32]f32 = @splat(1);
    var output: [n]f32 = undefined;
    var data: [34]u8 = @splat(1);
    std.mem.writeInt(u16, data[0..2], 0x3c00, .little);
    var bytes: [1280]u8 align(4) = undefined;
    try hmx_prefill.pack(.Q8_0, 32, &data, &bytes);
    var matrix: struct { dtype: DataType, data: []const u8, hmx_w8: ?[]const u8 = null } = .{ .dtype = .Q8_0, .data = &data };
    const exec: Execution = .{ .hmx_backend = &backend, .cancel = &cancel };
    const x = try batch.bind(exec, n, .Q8_0, &input);
    try x.project(matrix, &output);
    try std.testing.expect(std.mem.allEqual(f32, &output, 32));
    matrix.hmx_w8 = bytes[1..];
    try std.testing.expectError(error.InvalidShape, x.project(matrix, &output));
    matrix.hmx_w8 = &bytes;
    var wrong_rows: [2 * n]f32 = undefined;
    try std.testing.expectError(error.InvalidShape, x.project(matrix, &wrong_rows));
    try std.testing.expectError(error.AliasedOutput, x.project(matrix, @ptrCast(bytes[0 .. n * 4])));
    try std.testing.expectError(error.Unavailable, x.project(matrix, &output));
    try batch.project(exec, n - 1, matrix, input[0 .. (n - 1) * 32], output[0 .. n - 1]);
    try std.testing.expect(std.mem.allEqual(f32, output[0 .. n - 1], 32));
    const next = try batch.bind(exec, n, .Q8_0, &input);
    cancel.cancel();
    try std.testing.expectError(error.Cancelled, next.project(matrix, &output));
}

test "HMX packed long projections honor strict CPU precision with an unavailable backend" {
    const n = hmx_min_tokens;
    var batch: Batch(n, 32) = undefined;
    var backend: hmx.Backend = .{};
    var data: [18]u8 = @splat(0x99);
    std.mem.writeInt(u16, data[0..2], 0x3c00, .little);
    var bytes: [1280]u8 = undefined;
    try hmx_prefill.pack(.Q4_0, 32, &data, &bytes);
    const matrix = .{ .dtype = DataType.Q4_0, .data = &data, .hmx_w8 = &bytes };
    var input: [n * 32]f32 = undefined;
    for (&input, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 29)) / 32;
    var expected: [n]f32 = undefined;
    var output: [n]f32 = undefined;
    try batch.project(.{ .model_precision = .strict }, n, matrix, &input, &expected);
    try batch.project(.{ .model_precision = .strict, .hmx_backend = &backend }, n, matrix, &input, &output);
    try std.testing.expectEqualSlices(f32, &expected, &output);
}

test "model Q8 activation products recover signed integer rows across packed token quartets" {
    const m = 5;
    const n = 11;
    const k = 64;
    var batch: Batch(n, k) = undefined;
    var input: [n * k]f32 = undefined;
    for (0..n) |t| {
        const scale: f32 = @floatFromInt(t + 1);
        for (0..k) |i| {
            const code: f32 = if (i % 32 == 0) -127 else @as(f32, @floatFromInt((i * 13 + t) % 191)) - 95;
            input[t * k + i] = scale * code;
        }
    }
    var actual: [n * m]f32 = undefined;
    var reference: [n * m]f32 = undefined;
    inline for (.{ DataType.Q4_0, DataType.Q8_0 }) |dtype| {
        const bytes = quant.Layout(dtype).block_bytes;
        var data: [m * 2 * bytes]u8 = undefined;
        for (&data, 0..) |*b, i| b.* = switch (i % bytes) {
            0 => 0,
            1 => if (i / bytes % 2 == 0) 0x38 else 0xbc,
            else => @truncate(i * 3 + i / 11),
        };
        const matrix: Matrix = .{ .dtype = dtype, .data = &data };
        for (0..n) |t| {
            try batch.project(.{ .model_precision = .strict }, 1, matrix, input[t * k ..][0..k], reference[t * m ..][0..m]);
        }
        for (1..n + 1) |count| {
            try batch.project(.{}, count, matrix, input[0 .. count * k], actual[0 .. count * m]);
            try std.testing.expectEqualSlices(f32, reference[0 .. count * m], actual[0 .. count * m]);
        }
        data[1] = 0x7c;
        try std.testing.expectError(error.NonFinite, batch.project(.{}, n, matrix, &input, &actual));
    }
}

test "Batch Q8 native attempt falls back to CPU packed products when the NPU is unavailable" {
    if (!quant.has_dotprod) return error.SkipZigTest;
    const m = 5;
    const n = 5;
    const k = 64;
    var batch: Batch(n, k) = undefined;
    var input: [n * k]f32 = undefined;
    for (&input, 0..) |*x, i| x.* = (@as(f32, @floatFromInt((i * 13 + i / 47) % 97)) - 39) / 17;
    var storage: [1 + m * 2 * q8_block_bytes]u8 align(4) = undefined;
    const weights = storage[1..];
    for (weights, 0..) |*b, i| b.* = @truncate(i * 19 + i / 7);
    for (0..m * 2) |i| {
        const scales = [_]u16{ 0xbc01, 0, 1, 0x3555, 0x4bad };
        std.mem.writeInt(u16, weights[i * q8_block_bytes ..][0..2], scales[i % scales.len], .little);
    }
    const matrix: Matrix = .{ .dtype = .Q8_0, .data = weights };
    var reference: [n * m]f32 = undefined;
    try batch.project(.{ .model_precision = .native }, n, matrix, &input, &reference);
    var backend: hexagon.Backend = .{};
    var exec: Execution = .{ .q8_backend = &backend };
    var actual: [n * m]f32 = @splat(42);
    try std.testing.expectError(error.Unavailable, batch.project(exec, n, matrix, &input, &actual));
    try std.testing.expectEqualSlices(f32, &.{ 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42 }, &actual);
    var reason: ?hexagon.Error = null;
    exec.q8_fallback = .{ .cpu = &reason };
    try batch.project(exec, n, matrix, &input, &actual);
    try std.testing.expectEqual(error.Unavailable, reason.?);
    try std.testing.expectEqualSlices(f32, &reference, &actual);

    var wide_batch: Batch(17, k) = undefined;
    var wide_input: [17 * k]f32 = undefined;
    for (&wide_input, 0..) |*x, i| x.* = (@as(f32, @floatFromInt((i * 13 + i / 47) % 97)) - 39) / 17;
    var wide_output: [17 * m]f32 = @splat(7);
    const fail_exec: Execution = .{ .q8_backend = &backend };
    try std.testing.expectError(error.Unavailable, wide_batch.project(fail_exec, 17, matrix, &wide_input, &wide_output));
    const untouched: [17 * m]f32 = @splat(7);
    try std.testing.expectEqualSlices(f32, &untouched, &wide_output);
    var wide_reference: [17 * m]f32 = undefined;
    try wide_batch.project(.{ .model_precision = .strict }, 17, matrix, &wide_input, &wide_reference);
    try wide_batch.project(.{}, 17, matrix, &wide_input, &wide_output);
    try std.testing.expectEqualSlices(f32, &wide_reference, &wide_output);
}

test "optional cDSP Batch Q8 native and scalar backend paths match CPU" {
    if (!quant.has_dotprod) return error.SkipZigTest;
    if (std.testing.environ.getPosix("HOME_TEST_HVX") == null) return error.SkipZigTest;
    const m = 5;
    const n = 5;
    const k = 64;
    var input: [n * k]f32 = undefined;
    for (&input, 0..) |*x, i| x.* = (@as(f32, @floatFromInt((i * 13 + i / 47) % 97)) - 39) / 17;
    var storage: [1 + m * 2 * q8_block_bytes]u8 align(4) = undefined;
    const weights = storage[1..];
    for (weights, 0..) |*b, i| b.* = @truncate(i * 19 + i / 7);
    for (0..m * 2) |i| {
        const scales = [_]u16{ 0xbc01, 0, 1, 0x3555, 0x4bad };
        std.mem.writeInt(u16, weights[i * q8_block_bytes ..][0..2], scales[i % scales.len], .little);
    }
    const matrix: Matrix = .{ .dtype = .Q8_0, .data = weights };

    var native_batch: Batch(n, k) = undefined;
    var native_ref: [n * m]f32 = undefined;
    try native_batch.project(.{ .model_precision = .native }, n, matrix, &input, &native_ref);
    {
        var backend = try hexagon.Backend.open(.{});
        defer backend.close() catch {};
        var actual: [n * m]f32 = undefined;
        try native_batch.project(.{ .q8_backend = &backend }, n, matrix, &input, &actual);
        try std.testing.expectEqualSlices(f32, &native_ref, &actual);
    }

    var strict_batch: Batch(n, k) = undefined;
    var strict_ref: [n * m]f32 = undefined;
    try strict_batch.project(.{ .model_precision = .strict }, n, matrix, &input, &strict_ref);
    {
        var backend = try hexagon.Backend.open(.{ .mode = .scalar });
        defer backend.close() catch {};
        var actual: [n * m]f32 = undefined;
        try strict_batch.project(.{ .q8_backend = &backend }, n, matrix, &input, &actual);
        try std.testing.expectEqualSlices(f32, &strict_ref, &actual);
    }
}

const PackedJob = struct {
    const Input = struct {
        stride: usize,
        kernel: workers.Kernel,
        groups: []const quant.Quartet,
        tail: []const quant.Activation,
        pairs: []const quant.DecodePair,
    };

    lhs: []const u8,
    output: []f32,
    stride: usize,
    shape: Shape,
    groups: []const quant.Quartet,
    tail: []const quant.Activation,
    pairs: []const quant.DecodePair,
    invalid: std.atomic.Value(bool) = .init(false),

    fn grainSize(self: *const PackedJob) usize {
        const s = self.shape;
        if (s.m *| s.k *| s.n < parallel_min_macs) return s.m;
        // Stream larger contiguous spans for the vocabulary projection, but
        // leave at least 128 tiles when possible for heterogeneous workers.
        // Pool checks cancellation between tiles, including inside a ticket.
        const macs: usize = if (s.m >= 16 * 1024) 128 * 1024 else 32 * 1024;
        return 4 * @max(1, @min(s.m / (128 * 4), macs / s.k / s.n / 4));
    }

    fn tile(comptime dtype: DataType, comptime max_tokens: usize, n: usize, k: usize) workers.Kernel {
        // Dispatch once per binding, not inside the K loop. Static token
        // counts let the compiler keep the running sums in NEON registers.
        if (dtype == .Q8_0 and n == 1) {
            inline for (.{ 2048, 7680 }) |width| {
                if (k == width) return kernel(dtype, 1, width);
            }
        }
        const limit: usize = @min(max_tokens, hexagon.native_max_tokens);
        inline for (1..limit + 1) |tokens| {
            if (n == tokens) return kernel(dtype, tokens, 0);
        }
        unreachable;
    }

    fn panelTile(comptime max_tokens: usize, n: usize) workers.Kernel {
        const limit: usize = @min(max_tokens, hexagon.native_max_tokens);
        inline for (1..limit + 1) |tokens| {
            if (tokens > 1 and n == tokens) return struct {
                fn compute(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
                    // Both full-panel stores and four checked scalar lanes
                    // are unrolled for each of up to sixteen tokens.
                    @setEvalBranchQuota(4_000);
                    const self: *PackedJob = @ptrCast(@alignCast(raw));
                    if (self.invalid.load(.monotonic)) return;
                    // grainSize returns either the whole matrix or a multiple
                    // of four. Only the very last panel can have padded rows.
                    const nr = quant.Prefill.rows;
                    std.debug.assert(begin % nr == 0);
                    var row = begin;
                    while (row < end) : (row += nr) {
                        const panel = self.lhs[row * self.stride ..][0 .. nr * self.stride];
                        const full = tokens == quant.Prefill.full_tokens;
                        const step = if (full) quant.Prefill.full_tokens else quant.Prefill.tokens;
                        inline for (0..(tokens + step - 1) / step) |tile_index| {
                            const first = tile_index * step;
                            const sums = if (full)
                                quant.Prefill.dotFullUnchecked(panel, self.groups)
                            else
                                quant.Prefill.dot(tokens, first, panel, self.groups, self.tail);
                            inline for (sums, 0..) |values, t| {
                                const offset = (first + t) * self.shape.m + row;
                                if (end - row >= nr) {
                                    self.store(nr, offset, values);
                                } else {
                                    inline for (0..nr) |r| {
                                        if (r < end - row) self.store(1, offset + r, .{values[r]});
                                    }
                                }
                            }
                        }
                    }
                }
            }.compute;
        }
        unreachable;
    }

    fn kernel(comptime dtype: DataType, comptime tokens: usize, comptime decode_k: usize) workers.Kernel {
        // Q4 needs room for nibble unpacking alongside the ninth token.
        // Q8 still benefits from four rows across two quartets and a tail.
        const narrow = tokens > 9 or (tokens == 9 and dtype == .Q4_0);
        const nr = if (tokens == 1) 2 else if (dtype == .Q6_K) 1 else if (narrow) 2 else 4;
        return struct {
            fn compute(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
                const self: *PackedJob = @ptrCast(@alignCast(raw));
                if (self.invalid.load(.monotonic)) return;
                var row = begin;
                while (end - row >= nr) : (row += nr) {
                    if (decode_k != 0) {
                        const stride = decode_k / Q8.block_len * Q8.block_bytes;
                        const lhs = self.lhs[row * stride ..];
                        self.store(2, row, Q8.dotDecodeQ8(decode_k, lhs, self.pairs[0 .. decode_k / 64]));
                    } else self.rows(dtype, tokens, nr, row);
                }
                while (row < end) : (row += 1) self.rows(dtype, tokens, 1, row);
            }
        }.compute;
    }

    fn rows(self: *PackedJob, comptime dtype: DataType, comptime tokens: usize, comptime nr: usize, first: usize) void {
        const layout = quant.Layout(dtype);
        const lhs = self.lhs[first * self.stride ..];
        if (tokens == 1) {
            self.store(nr, first, layout.dotDecode(nr, lhs, self.stride, self.pairs, self.tail));
            return;
        }
        const sums = layout.dotBatch(nr, tokens, lhs, self.stride, self.groups, self.tail);
        inline for (sums.groups, 0..) |group, g| {
            if (nr == 4) {
                const columns = transpose4(group[0], group[1], group[2], group[3]);
                inline for (0..4) |lane| self.store(nr, (4 * g + lane) * self.shape.m + first, columns[lane]);
            } else {
                inline for (0..4) |lane| {
                    var values: @Vector(nr, f32) = undefined;
                    inline for (0..nr) |r| values[r] = group[r][lane];
                    self.store(nr, (4 * g + lane) * self.shape.m + first, values);
                }
            }
        }
        inline for (sums.tail, 0..) |values, t| self.store(nr, (tokens / 4 * 4 + t) * self.shape.m + first, values);
    }

    inline fn store(self: *PackedJob, comptime nr: usize, i: usize, values: @Vector(nr, f32)) void {
        if (!@reduce(.And, @abs(values) <= @as(@Vector(nr, f32), @splat(std.math.floatMax(f32))))) {
            self.invalid.store(true, .monotonic);
        } else self.output[i..][0..nr].* = values;
    }
};

test "native SDOT decode preserves Q8_0 and Q4_0 row order at K=2048 and K=7680" {
    if (!quant.has_dotprod) return error.SkipZigTest;
    inline for (.{ DataType.Q8_0, DataType.Q4_0 }) |dtype| {
        try checkDecodeRows(dtype, 2048);
        try checkDecodeRows(dtype, 7680);
    }
}

fn checkDecodeRows(comptime dtype: DataType, comptime k: usize) !void {
    const m = 7;
    const layout = quant.Layout(dtype);
    const bytes = layout.block_bytes;
    const stride = k / 32 * bytes;
    var storage: [1 + m * stride]u8 align(16) = undefined;
    const weights = storage[1..];
    var input: [k]f32 = undefined;
    var expected: [m]f64 = @splat(0);
    for (0..k / 32) |i| {
        // Anchor each activation scale with -127. The other lanes are
        // off-grid but round to known codes without using the native packer.
        const step = @as(f32, @floatFromInt(1 + i % 7)) / 256;
        var snapped: [32]f32 = undefined;
        for (&snapped, 0..) |*x, j| {
            const code: f32 = if (j == 31) -127 else @as(f32, @floatFromInt((i * 13 + j * 37) % 243)) - 121;
            x.* = code * step;
            input[i * 32 + j] = if (j == 31) x.* else x.* + 0.25 * step;
        }
        for (&expected, 0..) |*sum, r| {
            const block = weights[r * stride + i * bytes ..][0..bytes];
            const scales = [_]f16{ -0.0031, 0, 0.0007, -0.0014, 0.0025 };
            std.mem.writeInt(u16, block[0..2], @bitCast(scales[(r + i) % scales.len]), .little);
            for (block[2..], 0..) |*b, j| b.* = @truncate(r * 53 + i * 19 + j * 71 + i * j);
            var decoded: [32]f32 = undefined;
            try layout.dequantize(block, &decoded);
            for (decoded, snapped) |w, x| sum.* += @as(f64, w) * x;
        }
    }
    var batch: Batch(1, k) = undefined;
    const bound = try batch.bind(.{}, 1, dtype, &input);
    // End every quartet and 1–3 row tail at the end of the allocation.
    for (0..4) |first| {
        const matrix: Matrix = .{ .dtype = dtype, .data = weights[first * stride ..] };
        var actual: [m]f32 = @splat(std.math.nan(f32));
        try bound.project(matrix, actual[first..]);
        for (expected[first..], actual[first..]) |e, a| try std.testing.expectApproxEqAbs(@as(f32, @floatCast(e)), a, 1e-4);
    }
    std.mem.writeInt(u16, weights[weights.len - bytes ..][0..2], 0x7c00, .little);
    var output: [m]f32 = undefined;
    for ([_]usize{ 0, 3 }) |first| {
        const matrix: Matrix = .{ .dtype = dtype, .data = weights[first * stride ..] };
        try std.testing.expectError(error.NonFinite, bound.project(matrix, output[first..]));
    }
}

test "native projections preserve block rounding across odd K, row and token tails" {
    if (!quant.has_dotprod) return error.SkipZigTest;
    @setFloatMode(.strict);
    const n = 16;
    const m = 7;
    const blocks = 35; // Exercises both prefetch and the final unpaired block.
    const k = blocks * 32;
    var batch: Batch(n, k) = undefined;
    var input: [n * k]f32 = undefined;
    for (&input, 0..) |*x, i| x.* = (@as(f32, @floatFromInt((i * 13 + i / 47) % 97)) - 39) / 17;
    var output: [n * m]f32 = undefined;
    inline for (.{ DataType.Q4_0, DataType.Q8_0 }) |dtype| {
        const bytes = quant.Layout(dtype).block_bytes;
        var storage: [1 + m * blocks * bytes]u8 align(4) = undefined;
        const weights = storage[1..];
        for (weights, 0..) |*b, i| b.* = @truncate(i * 19 + i / 7);
        for (0..m * blocks) |i| {
            const scales = [_]u16{ 0xbc01, 0, 1, 0x3555, 0x4bad };
            std.mem.writeInt(u16, weights[i * bytes ..][0..2], scales[i % scales.len], .little);
        }
        const matrix: Matrix = .{ .dtype = dtype, .data = weights };
        var expected: [n * m]f32 = @splat(0);
        for (0..n) |t| {
            for (0..blocks) |i| {
                const a = try quant.Activation.pack(input[t * k + i * 32 ..][0..32]);
                for (0..m) |r| {
                    const block = weights[(r * blocks + i) * bytes ..][0..bytes];
                    const d: f32 = @floatCast(@as(f16, @bitCast(std.mem.readInt(u16, block[0..2], .little))));
                    var dot: i32 = 0;
                    inline for (0..2) |half| {
                        inline for (0..16) |lane| {
                            const j = half * 16 + lane;
                            const code: i32 = if (dtype == .Q4_0)
                                @as(i32, (block[2 + j % 16] >> @intCast(4 * (j / 16))) & 15) - 8
                            else
                                @as(i8, @bitCast(block[2 + j]));
                            dot += code * a.codes[half][lane];
                        }
                    }
                    expected[t * m + r] += @as(f32, @floatFromInt(dot)) * (d * a.d);
                }
            }
        }
        for (1..n + 1) |count| {
            try batch.project(.{}, count, matrix, input[0 .. count * k], output[0 .. count * m]);
            try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected[0 .. count * m]), std.mem.sliceAsBytes(output[0 .. count * m]));
        }
        {
            var panels: [8 * blocks * q8_block_bytes]u8 = undefined;
            try quant.Prefill.pack(dtype, k, weights, &panels);
            const cached = .{ .dtype = dtype, .data = weights, .prefill_blocks = &panels };
            // A Q8-only backend must not see the expanded Q4 representation.
            var backend: hexagon.Backend = .{};
            const exec: Execution = if (dtype == .Q4_0) .{ .q8_backend = &backend } else .{};
            for (1..n + 1) |count| {
                try batch.project(exec, count, cached, input[0 .. count * k], output[0 .. count * m]);
                try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected[0 .. count * m]), std.mem.sliceAsBytes(output[0 .. count * m]));
            }
        }
        std.mem.writeInt(u16, weights[weights.len - bytes ..][0..2], 0x7c00, .little);
        try std.testing.expectError(error.NonFinite, batch.project(.{}, 1, matrix, input[0..k], output[0..m]));
        try std.testing.expectError(error.NonFinite, batch.project(.{}, 9, matrix, input[0 .. 9 * k], output[0 .. 9 * m]));
    }
}

test "Q4 cache is disjoint from output and only selected for packed CPU prefill" {
    var batch: Batch(2, 32) = undefined;
    const input: [64]f32 = @splat(1);
    var output: [2]f32 = undefined;
    var weights: [q4_block_bytes]u8 = @splat(0);
    weights[1] = 0x3c;
    var panels: [4 * q8_block_bytes]u8 align(4) = undefined;
    try quant.Prefill.pack(.Q4_0, 32, &weights, &panels);
    const cached = .{ .dtype = DataType.Q4_0, .data = &weights, .prefill_blocks = &panels };
    const alias = std.mem.bytesAsSlice(f32, panels[0..8]);
    try std.testing.expectError(error.AliasedOutput, batch.project(.{}, 2, cached, &input, alias));

    // Poison only the expanded scale to distinguish the two layouts.
    panels[1] = 0x7c;
    try batch.project(.{}, 1, cached, input[0..32], output[0..1]);
    try batch.project(.{ .model_precision = .strict }, 2, cached, &input, &output);
    try std.testing.expectEqualSlices(f32, &.{ -256, -256 }, &output);
    var gpu: vulkan.Backend = .{};
    var reason: ?vulkan.Error = null;
    try batch.project(.{ .gpu_backend = &gpu, .gpu_fallback = .{ .cpu = &reason } }, 2, cached, &input, &output);
    try std.testing.expectEqual(error.Unavailable, reason.?);
    try std.testing.expectEqualSlices(f32, &.{ -256, -256 }, &output);
    if (quant.has_dotprod) {
        try std.testing.expectError(error.NonFinite, batch.project(.{}, 2, cached, &input, &output));
        const short = .{ .dtype = DataType.Q4_0, .data = &weights, .prefill_blocks = panels[1..] };
        try std.testing.expectError(error.InvalidShape, batch.project(.{}, 2, short, &input, &output));
    } else {
        try batch.project(.{}, 2, cached, &input, &output);
        try std.testing.expectEqualSlices(f32, &.{ -256, -256 }, &output);
    }
}

test "native Q6_K projections combine signed subscales before each Q8 activation scale" {
    if (!quant.has_dotprod) return error.SkipZigTest;
    @setFloatMode(.strict);
    const n = 16;
    const m = 3;
    const blocks = 5;
    const k = blocks * q6_block_len;
    var batch: Batch(n, k) = undefined;
    var input: [n * k]f32 = undefined;
    for (&input, 0..) |*x, i| x.* = (@as(f32, @floatFromInt((i * 13 + i / 47) % 97)) - 39) / 17;
    var storage: [1 + m * blocks * q6_block_bytes]u8 align(4) = undefined;
    const weights = storage[1..];
    for (weights, 0..) |*b, i| b.* = @truncate(i * 19 + i / 7);
    var expected: [n * m]f32 = @splat(0);
    for (0..m * blocks) |i| {
        const block = weights[i * q6_block_bytes ..][0..q6_block_bytes];
        // Use the strict row codec with a unit scale as an independent
        // integer reference for the ql/qh permutation and signed subscales.
        var codes: [q6_block_len]f32 = undefined;
        std.mem.writeInt(u16, block[208..210], 0x3c00, .little);
        try Q6.dequantize(block, &codes);
        const scales = [_]u16{ 0xbc01, 0, 1, 0x3555, 0x4bad };
        const bits = scales[i % scales.len];
        std.mem.writeInt(u16, block[208..210], bits, .little);
        const d: f32 = @floatCast(@as(f16, @bitCast(bits)));
        for (0..n) |t| {
            for (0..8) |g| {
                const start = t * k + (i % blocks) * q6_block_len + g * 32;
                const a = try quant.Activation.pack(input[start..][0..32]);
                var dot: i32 = 0;
                inline for (0..2) |half| {
                    inline for (0..16) |lane| {
                        const j = half * 16 + lane;
                        dot += @as(i32, @intFromFloat(codes[g * 32 + j])) * a.codes[half][lane];
                    }
                }
                expected[t * m + i / blocks] += @as(f32, @floatFromInt(dot)) * (d * a.d);
            }
        }
    }
    var output: [n * m]f32 = undefined;
    const matrix: Matrix = .{ .dtype = .Q6_K, .data = weights };
    for (1..n + 1) |count| {
        try batch.project(.{}, count, matrix, input[0 .. count * k], output[0 .. count * m]);
        try std.testing.expectEqualSlices(u8, std.mem.sliceAsBytes(expected[0 .. count * m]), std.mem.sliceAsBytes(output[0 .. count * m]));
    }
    try std.testing.expectError(error.InvalidShape, batch.bind(.{}, 1, .Q6_K, input[0 .. k - 32]));
    std.mem.writeInt(u16, weights[weights.len - 2 ..][0..2], 0x7c00, .little);
    try std.testing.expectError(error.NonFinite, batch.project(.{}, 1, matrix, input[0..k], output[0..m]));
    try std.testing.expectError(error.NonFinite, batch.project(.{}, 9, matrix, input[0 .. 9 * k], output[0 .. 9 * m]));
}

test "GPU fallback is explicit, preserves bias and precedes Q8 NPU fallback" {
    var gpu: vulkan.Backend = .{};
    var npu: hexagon.Backend = .{};
    var exec: Execution = .{ .gpu_backend = &gpu, .q8_backend = &npu };
    var out = [_]f32{19};
    try std.testing.expectError(error.Unavailable, matvecF32(exec, &.{2}, &.{3}, &out));
    try std.testing.expectEqual(19.0, out[0]);
    var reason: ?vulkan.Error = null;
    exec.gpu_fallback = .{ .cpu = &reason };
    try matmulF32WithBias(exec, &.{2}, &.{3}, &out, .{ .m = 1, .n = 1, .k = 1 }, &.{1});
    try std.testing.expectEqual(7.0, out[0]);
    try std.testing.expectEqual(error.Unavailable, reason.?);
    const weights: [q8_block_bytes]u8 = @splat(0);
    const x: [32]f32 = @splat(1);
    try std.testing.expectError(error.Unavailable, matvecQ8_0(exec, &weights, &x, &out));
    var npu_reason: ?hexagon.Error = null;
    exec.q8_fallback = .{ .cpu = &npu_reason };
    try matvecQ8_0(exec, &weights, &x, &out);
    try std.testing.expectEqual(error.Unavailable, reason.?);
    try std.testing.expectEqual(error.Unavailable, npu_reason.?);
    try std.testing.expectEqual(0.0, out[0]);
    try std.testing.expectError(error.InvalidShape, matvecQ8_0(exec, weights[1..], &x, &out));
    try std.testing.expect(reason == null and npu_reason == null);
}

test "batched graph projections match individual rows through token and output tails" {
    const n = 7;
    const m = 5;
    const k = 256;
    var batch: Batch(n, k) = undefined;
    var x: [n * k]f32 = undefined;
    for (&x, 0..) |*v, i| v.* = if (i < 32) 0 else (@as(f32, @floatFromInt(i % 23)) - 11.0) / 13.0;
    var out: [n * m]f32 = undefined;
    var single: [m]f32 = undefined;
    inline for (quantized_cases) |case| {
        const layout = quant.Layout(case.dtype);
        var weights: [m * (k / layout.block_len) * layout.block_bytes]u8 = undefined;
        for (&weights, 0..) |*v, i| v.* = @truncate(i * 19 + i / 3);
        for (0..weights.len / layout.block_bytes) |i| {
            const offset = (i + 1) * layout.block_bytes - (if (case.dtype == .Q6_K) 2 else layout.block_bytes);
            std.mem.writeInt(u16, weights[offset..][0..2], @intCast(0x2c00 + i), .little);
        }
        const matrix = .{ .dtype = case.dtype, .data = &weights };
        inline for (.{ Execution{ .model_precision = .strict }, Execution{} }) |exec| {
            try batch.project(exec, n, matrix, &x, &out);
            for (0..n) |t| {
                const row = x[t * k ..][0..k];
                try batch.project(exec, 1, matrix, row, &single);
                try std.testing.expectEqualSlices(f32, &single, out[t * m ..][0..m]);
                if (exec.model_precision == .strict) {
                    try case.matvec(.{}, &weights, row, &single);
                    try std.testing.expectEqualSlices(f32, &single, out[t * m ..][0..m]);
                }
            }
        }
    }
}

test "Q8 offload requires explicit CPU fallback and reports placement failures" {
    var backend: hexagon.Backend = .{};
    var exec: Execution = .{ .q8_backend = &backend };
    var weights: [q8_block_bytes]u8 = @splat(0);
    weights[1] = 0xbc;
    weights[2] = 0x80;
    const input: [32]f32 = @splat(2);
    var output = [_]f32{17};
    try std.testing.expectError(error.Unavailable, matvecQ8_0(exec, &weights, &input, &output));
    try std.testing.expectEqual(17.0, output[0]);
    var reason: ?hexagon.Error = null;
    exec.q8_fallback = .{ .cpu = &reason };
    try matvecQ8_0(exec, &weights, &input, &output);
    try std.testing.expectEqual(error.Unavailable, reason.?);
    try std.testing.expectEqual(256.0, output[0]);
    var cancel: workers.CancelToken = .{};
    cancel.cancel();
    exec.cancel = &cancel;
    try std.testing.expectError(error.Cancelled, matvecQ8_0(exec, &weights, &input, &output));
    try std.testing.expect(reason == null);
    exec.cancel = null;
    weights[1] = 0x7c;
    try std.testing.expectError(error.NonFinite, matvecQ8_0(exec, &weights, &input, &output));
    try std.testing.expect(reason == null);
    try std.testing.expectEqual(256.0, output[0]);
}

test "row-major F32 products preserve sign, zero and column order" {
    const weights = [_]f32{ 1, -2, 3, 4, 0, -1 };
    var vector: [2]f32 = undefined;
    try matvecF32(.{}, &weights, &.{ 2, 3, -4 }, &vector);
    try std.testing.expectEqualSlices(f32, &.{ -16, 12 }, &vector);
    try matvecF32(.{}, &weights, &.{ 0, 0, 0 }, &vector);
    try std.testing.expectEqualSlices(f32, &.{ 0, 0 }, &vector);
    var matrix: [4]f32 = undefined;
    try matmulF32(.{}, &weights, &.{ 2, 1, 3, -2, -4, 0.5 }, &matrix, .{ .m = 2, .k = 3, .n = 2 });
    try std.testing.expectEqualSlices(f32, &.{ -16, 6.5, 12, 3.5 }, &matrix);
}

test "GGUF Q8_0 reads unaligned little-endian blocks and all signed codes" {
    var data: [1 + 8 * q8_block_bytes]u8 align(4) = undefined;
    const blocks = data[1..];
    var expected: [256]f32 = undefined;
    for (0..8) |block_index| {
        const block = blocks[block_index * q8_block_bytes ..][0..q8_block_bytes];
        block[0] = 0;
        block[1] = 0x3c; // 1.0 in binary16
        for (block[2..], 0..) |*code, slot| {
            const i = block_index * q8_block_len + slot;
            const signed: i8 = @intCast(@as(i16, @intCast(i)) - 128);
            code.* = @bitCast(signed);
            expected[i] = @floatFromInt(signed);
        }
    }
    var decoded: [256]f32 = undefined;
    try dequantizeQ8_0(blocks, &decoded);
    try std.testing.expectEqualSlices(f32, &expected, &decoded);
    const ones: [256]f32 = @splat(1);
    try std.testing.expectEqual(-128.0, try dotQ8_0(blocks, &ones));
}

test "Q8_0 matvec changes scale at every block including negative and zero" {
    var weights: [4 * q8_block_bytes]u8 = @splat(0);
    weights[1] = 0x38; // 0.5
    weights[2] = 0x80;
    weights[3] = 127;
    weights[q8_block_bytes + 1] = 0xc0; // -2.0
    weights[q8_block_bytes + 2] = 0xfe;
    weights[q8_block_bytes + 3] = 1;
    weights[2 * q8_block_bytes + 2] = 127;
    var input: [64]f32 = @splat(0);
    input[0] = 2;
    input[1] = -4;
    input[32] = 3;
    input[33] = -1;
    var output: [2]f32 = undefined;
    try matvecQ8_0(.{}, &weights, &input, &output);
    try std.testing.expectEqualSlices(f32, &.{ -368, 0 }, &output);
}

test "bad geometry, overflow, truncated blocks and aliases fail before modifying output" {
    var output = [_]f32{ 8, 9 };
    const max = std.math.maxInt(usize);
    try std.testing.expectError(error.Overflow, matmulF32(.{}, &.{}, &.{}, &output, .{ .m = max, .k = 2, .n = 1 }));
    try std.testing.expectError(error.InvalidShape, matvecF32(.{}, &.{}, &.{}, &output));
    try std.testing.expectError(error.InvalidShape, matvecF32(.{}, &.{ 1, 2, 3 }, &.{1}, &output));
    try std.testing.expectError(error.AliasedOutput, matvecF32(.{}, &.{ 1, 2, 3, 4 }, &output, &output));
    const input: [32]f32 = @splat(1);
    const blocks: [2 * q8_block_bytes]u8 = @splat(0);
    try std.testing.expectError(error.InvalidShape, matvecQ8_0(.{}, blocks[1..], &input, &output));
    try std.testing.expectError(error.InvalidShape, dotQ8_0(blocks[0..q8_block_bytes], input[0..31]));
    try std.testing.expectError(error.InvalidShape, dequantizeQ8_0(&blocks, &output));
    try std.testing.expectEqualSlices(f32, &.{ 8, 9 }, &output);
}

test "nonfinite inputs, binary16 scales and overflowing products fail closed" {
    var result: [1]f32 = undefined;
    try std.testing.expectError(error.NonFinite, matvecF32(.{}, &.{std.math.nan(f32)}, &.{1}, &result));
    try std.testing.expectError(error.NonFinite, matvecF32(.{}, &.{0}, &.{std.math.inf(f32)}, &result));
    try std.testing.expectError(error.NonFinite, matvecF32(.{}, &.{std.math.floatMax(f32)}, &.{2}, &result));
    var block: [q8_block_bytes]u8 = @splat(0);
    block[1] = 0x7c;
    var decoded: [q8_block_len]f32 = @splat(1);
    try std.testing.expectError(error.NonFinite, dequantizeQ8_0(&block, &decoded));
    try std.testing.expectError(error.NonFinite, dotQ8_0(&block, &decoded));
    try std.testing.expectError(error.NonFinite, matvecQ8_0(.{}, &block, &decoded, &result));
}

test "tiny serial kernels observe pre-cancellation without writing" {
    var token: workers.CancelToken = .{};
    token.cancel();
    var result = [_]f32{17};
    try std.testing.expectError(error.Cancelled, matvecF32(.{ .cancel = &token }, &.{1}, &.{2}, &result));
    try std.testing.expectEqual(17.0, result[0]);
}

test "1/2/4-thread F32 and Q8_0 agree bit for bit over repeated scratch rewinds" {
    const Arena = @import("arena.zig").Arena;
    const rows = 129;
    const k = 256;
    const m = 9;
    const n = 17;
    var lhs: [rows * k]f32 = undefined;
    var rhs: [k * n]f32 = undefined;
    var weights: [rows * (k / q8_block_len) * q8_block_bytes]u8 = undefined;
    for (&lhs, 0..) |*v, i| v.* = (@as(f32, @floatFromInt(i % 23)) - 11.0) / 7.0;
    for (&rhs, 0..) |*v, i| v.* = (@as(f32, @floatFromInt(i % 37)) - 18.0) / 9.0;
    for (&weights, 0..) |*byte, i| byte.* = switch (i % q8_block_bytes) {
        0 => 0,
        1 => 0x34,
        else => @truncate(i),
    };
    const shape: Shape = .{ .m = m, .k = k, .n = n };
    var expected_vec: [rows]f32 = undefined;
    var expected_q8: [rows]f32 = undefined;
    var expected_mm: [m * n]f32 = undefined;
    try matvecF32(.{}, &lhs, rhs[0..k], &expected_vec);
    try matvecQ8_0(.{}, &weights, rhs[0..k], &expected_q8);
    try matmulF32(.{}, lhs[0 .. m * k], &rhs, &expected_mm, shape);

    var counter = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 1 });
    const allocator = counter.allocator();
    const slab = try allocator.alloc(u8, @sizeOf(@TypeOf(expected_mm)) + @alignOf(f32) - 1);
    defer allocator.free(slab);
    var arena = Arena.init(slab, .{ .wipe_on_reset = true });
    defer arena.deinit();
    for ([_]usize{ 1, 2, 4 }) |threads| {
        var pool: workers.Pool = undefined;
        try pool.init(std.testing.io, threads);
        defer pool.deinit();
        const exec: Execution = .{ .pool = &pool };
        for (0..4) |_| {
            const mark = arena.checkpoint();
            const bytes = try arena.allocBytes(@sizeOf(@TypeOf(expected_mm)), @alignOf(f32));
            const out: []f32 = @alignCast(std.mem.bytesAsSlice(f32, bytes));
            try matvecF32(exec, &lhs, rhs[0..k], out[0..rows]);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected_vec), std.mem.sliceAsBytes(out[0..rows]));
            try matvecQ8_0(exec, &weights, rhs[0..k], out[0..rows]);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected_q8), std.mem.sliceAsBytes(out[0..rows]));
            try matmulF32(exec, lhs[0 .. m * k], &rhs, out, shape);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected_mm), bytes);
            try arena.reset(mark);
        }
        var rejected: [rows]f32 = undefined;
        const saved = lhs[lhs.len - 1];
        lhs[lhs.len - 1] = std.math.nan(f32);
        try std.testing.expectError(error.NonFinite, matvecF32(exec, &lhs, rhs[0..k], &rejected));
        lhs[lhs.len - 1] = saved;
    }
    try std.testing.expectEqual(0, arena.usedBytes());
    try std.testing.expectEqual(1, counter.allocations);
    try std.testing.expectEqual(0, counter.deallocations);
    try std.testing.expect(!counter.has_induced_failure);
}

test "F32 bias is added per output row after the complete dot" {
    const shape: Shape = .{ .m = 2, .k = 2, .n = 3 };
    const lhs = [_]f32{ 16777216, -16777216, 1, 2 };
    const rhs = [_]f32{ 1, 1, 1, 1, 0, -1 };
    var output: [6]f32 = @splat(7);
    try std.testing.expectError(error.InvalidShape, matmulF32WithBias(.{}, &lhs, &rhs, &output, shape, &.{1}));
    try std.testing.expectError(error.AliasedOutput, matmulF32WithBias(.{}, &lhs, &rhs, &output, shape, output[3..5]));
    try std.testing.expectEqualSlices(f32, &.{ 7, 7, 7, 7, 7, 7 }, &output);
    try matmulF32WithBias(.{}, &lhs, &rhs, &output, shape, &.{ 1, -4 });
    try std.testing.expectEqualSlices(f32, &.{ 1, 16777216, 33554432, -1, -3, -5 }, &output);
    try std.testing.expectError(error.NonFinite, matmulF32WithBias(.{}, &lhs, &rhs, &output, shape, &.{ 1, std.math.nan(f32) }));
    const max = std.math.floatMax(f32);
    try std.testing.expectError(error.NonFinite, matmulF32WithBias(.{}, &.{max}, &.{1}, output[0..1], .{ .m = 1, .k = 1, .n = 1 }, &.{max}));
}

const quantized_cases = .{
    .{ .dtype = DataType.Q4_0, .dot = dotQ4_0, .dequantize = dequantizeQ4_0, .matvec = matvecQ4_0, .matmul = matmulQ4_0 },
    .{ .dtype = DataType.Q6_K, .dot = dotQ6_K, .dequantize = dequantizeQ6_K, .matvec = matvecQ6_K, .matmul = matmulQ6_K },
    .{ .dtype = DataType.Q8_0, .dot = dotQ8_0, .dequantize = dequantizeQ8_0, .matvec = matvecQ8_0, .matmul = matmulQ8_0 },
};

test "unaligned quantized rows preserve block scales and strided RHS columns" {
    inline for (quantized_cases) |case| {
        const layout = quant.Layout(case.dtype);
        const k = 2 * layout.block_len;
        var storage: [1 + 4 * layout.block_bytes]u8 align(4) = @splat(0);
        const weights = storage[1..];
        // Every block stores -4 in the first half, +2 in the second.
        // The two rows have block scales (0.5, -2) and (0, 1).
        for ([_]u8{ 0x38, 0xc0, 0, 0x3c }, 0..) |scale, i| {
            const block = weights[i * layout.block_bytes ..][0..layout.block_bytes];
            switch (case.dtype) {
                .Q4_0 => @memset(block[2..], 0xa4),
                .Q6_K => {
                    @memset(block[0..64], 0xcc);
                    @memset(block[64..128], 0x22);
                    @memset(block[128..160], 0x55);
                    @memset(block[160..192], 0xaa);
                    @memset(block[192..208], 1);
                },
                .Q8_0 => {
                    @memset(block[2..18], 0xfc);
                    @memset(block[18..34], 2);
                },
                else => unreachable,
            }
            block[if (case.dtype == .Q6_K) 209 else 1] = scale;
        }
        var input: [k]f32 = @splat(0);
        var rhs: [k * 2]f32 = @splat(0);
        for ([_]usize{ 0, k / 2 - 1, k / 2, k - 1 }, [_]f32{ 1, 2, 3, 4 }, [_]f32{ -3, 1, 1, -1 }) |i, a, b| {
            input[i] = a;
            rhs[i * 2] = a;
            rhs[i * 2 + 1] = b;
        }
        var output: [4]f32 = undefined;
        try std.testing.expectEqual(8.0, try case.dot(weights[0 .. 2 * layout.block_bytes], &input));
        try case.matvec(.{}, weights, &input, output[0..2]);
        try std.testing.expectEqualSlices(f32, &.{ 8, -4 }, output[0..2]);
        try case.matmul(.{}, weights, &rhs, &output, .{ .m = 2, .k = k, .n = 2 });
        try std.testing.expectEqualSlices(f32, &.{ 8, 19, -4, -6 }, &output);
    }
}

test "contiguous Q4_0 and Q8_0 rows match strict strided dots through the final partial tile" {
    try checkContiguousRows(9, 3);
    // Wide rows cross the parallel threshold with only a few groups.
    try checkContiguousRows(17, 65);
    // Two rows per strict 2048-MAC tile, then one unpaired final row.
    try checkContiguousRows(127, 32);
}

test "four-worker Q4_0 and Q8_0 row groups match serial and scalar dots bit for bit" {
    // Enough wide rows for 32 four-row groups per worker plus a tail.
    try checkContiguousRows(513, 64);
}

fn checkContiguousRows(comptime m: usize, comptime blocks: usize) !void {
    const k = blocks * 32;
    var prng = std.Random.DefaultPrng.init(0xad4f);
    const random = prng.random();
    var input: [1 + k]f32 align(32) = undefined;
    var strided: [2 * k]f32 = @splat(std.math.nan(f32));
    for (input[1..], 0..) |*x, i| {
        x.* = @as(f32, @floatFromInt(random.int(i16))) / 997;
        strided[2 * i] = x.*;
    }

    inline for (quantized_cases) |case| {
        if (case.dtype == .Q6_K) continue;
        const layout = quant.Layout(case.dtype);
        const stride = blocks * layout.block_bytes;
        const storage = try std.testing.allocator.alignedAlloc(u8, .@"4", 1 + m * stride);
        defer std.testing.allocator.free(storage);
        const weights = storage[1..];
        random.bytes(weights);
        for (0..m * blocks) |i| {
            const scales = [_]u16{ 0xbc01, 0, 1, 0x3555, 0x7bff };
            std.mem.writeInt(u16, weights[i * layout.block_bytes ..][0..2], scales[i % scales.len], .little);
        }
        var output: [m]f32 = undefined;
        try case.matvec(.{}, weights, input[1..], &output);
        for (output, 0..) |value, i| {
            const row = weights[i * stride ..][0..stride];
            const expected = layout.dotColumnUnchecked(row, &strided, 2);
            const bits: u32 = @bitCast(expected);
            try std.testing.expectEqual(bits, @as(u32, @bitCast(try case.dot(row, input[1..]))));
            try std.testing.expectEqual(bits, @as(u32, @bitCast(value)));
        }
        if (m * k >= parallel_min_macs) {
            var pool: workers.Pool = undefined;
            try pool.init(std.testing.io, 4);
            defer pool.deinit();
            var pooled: [m]f32 = undefined;
            try case.matvec(.{ .pool = &pool }, weights, input[1..], &pooled);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&output), std.mem.asBytes(&pooled));
        }
        weights[2 * stride + 1] = 0x7c;
        output[2] = 42;
        try std.testing.expectError(error.NonFinite, case.matvec(.{}, weights, input[1..], &output));
        try std.testing.expectEqual(42.0, output[2]);
    }
}

test "quantized products reject partial rows, overflow, overlap and cancellation before writing" {
    var token: workers.CancelToken = .{};
    token.cancel();
    inline for (quantized_cases) |case| {
        const layout = quant.Layout(case.dtype);
        const k = layout.block_len;
        const weights: [2 * layout.block_bytes]u8 = @splat(0);
        var input: [k]f32 = @splat(1);
        var output = [_]f32{ 11, 12 };
        try std.testing.expectError(error.InvalidShape, case.matvec(.{}, weights[1..], &input, &output));
        try std.testing.expectError(error.InvalidShape, case.matvec(.{}, &weights, input[0 .. k - 1], &output));
        try std.testing.expectError(error.InvalidShape, case.matmul(.{}, &weights, &input, &output, .{ .m = 2, .k = k / 2, .n = 2 }));
        try std.testing.expectError(error.InvalidShape, case.matmul(.{}, &weights, &input, &output, .{ .m = 2, .k = k, .n = 0 }));
        try std.testing.expectError(error.Overflow, case.matmul(.{}, &weights, &input, &output, .{ .m = std.math.maxInt(usize), .k = k, .n = 1 }));
        try std.testing.expectError(error.AliasedOutput, case.matvec(.{}, &weights, &input, input[k - 2 ..]));
        var shared: [k]f32 = @splat(5);
        const bytes = std.mem.asBytes(&shared);
        try std.testing.expectError(error.AliasedOutput, case.matvec(.{}, bytes[1..][0..weights.len], &input, shared[0..2]));
        try std.testing.expectError(error.AliasedOutput, case.dequantize(bytes[1..][0..layout.block_bytes], &shared));
        try std.testing.expectError(error.Cancelled, case.matvec(.{ .cancel = &token }, &weights, &input, &output));
        try std.testing.expectEqualSlices(f32, &.{ 11, 12 }, &output);
        try std.testing.expectEqual(5.0, shared[0]);
        try std.testing.expectEqual(1.0, input[k - 1]);
    }
}

test "quantized products reject nonfinite scales, inputs and sums without storing them" {
    inline for (quantized_cases) |case| {
        const layout = quant.Layout(case.dtype);
        const d = if (case.dtype == .Q6_K) 208 else 0;
        var block: [layout.block_bytes]u8 = @splat(0x11);
        var input: [layout.block_len]f32 = @splat(1);
        var output = [_]f32{42};
        for ([_]u16{ 0x7e00, 0xfc00 }) |bad| {
            std.mem.writeInt(u16, block[d..][0..2], bad, .little);
            try std.testing.expectError(error.NonFinite, case.dequantize(&block, &input));
            try std.testing.expectError(error.NonFinite, case.dot(&block, &input));
            try std.testing.expectError(error.NonFinite, case.matvec(.{}, &block, &input, &output));
        }
        std.mem.writeInt(u16, block[d..][0..2], 0, .little);
        input[0] = std.math.inf(f32);
        try std.testing.expectError(error.NonFinite, case.dot(&block, &input));
        try std.testing.expectError(error.NonFinite, case.matvec(.{}, &block, &input, &output));
        std.mem.writeInt(u16, block[d..][0..2], 0x3c00, .little);
        input[0] = std.math.floatMax(f32);
        try std.testing.expectError(error.NonFinite, case.dot(&block, &input));
        try std.testing.expectError(error.NonFinite, case.matvec(.{}, &block, &input, &output));
        try std.testing.expectEqual(42.0, output[0]);
    }
}

test "1/2/4-thread quantized products match strict dense reductions bit for bit" {
    const m = 129;
    const k = 256;
    const n = 3;
    const shape: Shape = .{ .m = m, .k = k, .n = n };
    var rhs: [k * n]f32 = undefined;
    for (&rhs, 0..) |*x, i| x.* = (@as(f32, @floatFromInt(i % 29)) - 14) / 11;
    var dense: [m * k]f32 = undefined;
    var vector: [m]f32 = undefined;
    var matrix: [m * n]f32 = undefined;
    var output: [m * n]f32 = undefined;
    inline for (quantized_cases) |case| {
        const layout = quant.Layout(case.dtype);
        const stride = (k / layout.block_len) * layout.block_bytes;
        const d = if (case.dtype == .Q6_K) 208 else 0;
        var weights: [m * stride]u8 = undefined;
        for (&weights, 0..) |*byte, i| byte.* = @truncate(i * 73 + i / 19);
        for (0..weights.len / layout.block_bytes) |i| {
            const start = i * layout.block_bytes + d;
            std.mem.writeInt(u16, weights[start..][0..2], @intCast(0x3001 + i), .little);
        }
        for (0..m) |i| try case.dequantize(weights[i * stride ..][0..stride], dense[i * k ..][0..k]);
        try matvecF32(.{}, &dense, rhs[0..k], &vector);
        try matmulF32(.{}, &dense, &rhs, &matrix, shape);
        for ([_]usize{ 1, 2, 4 }) |threads| {
            var pool: workers.Pool = undefined;
            try pool.init(std.testing.io, threads);
            defer pool.deinit();
            const exec: Execution = .{ .pool = &pool };
            try case.matvec(exec, &weights, rhs[0..k], output[0..m]);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&vector), std.mem.sliceAsBytes(output[0..m]));
            try case.matmul(exec, &weights, &rhs, &output, shape);
            try std.testing.expectEqualSlices(u8, std.mem.asBytes(&matrix), std.mem.asBytes(&output));
            var token: workers.CancelToken = .{};
            token.cancel();
            @memset(&output, 47);
            try std.testing.expectError(error.Cancelled, case.matmul(.{ .pool = &pool, .cancel = &token }, &weights, &rhs, &output, shape));
            for (output) |value| try std.testing.expectEqual(47.0, value);
        }
    }
}

const CausalTestSpec = struct {
    pub const width = 16;
    pub const head_dim = 8;
    pub const heads = 2;
    pub const kv_heads = 1;
    pub const kv_width = 8;
    pub const ffn_width = 8;
    pub const sandwich_norm = false;
};

const CausalTestConv = struct {
    input: Matrix,
    kernel: []const f32,
    output: Matrix,
};

const CausalTestAttention = struct {
    q: Matrix,
    k: Matrix,
    v: Matrix,
    gate: Matrix,
    output: Matrix,
    q_norm: []const f32,
    k_norm: []const f32,
};

const CausalTestLayer = struct {
    ln1: []const f32,
    post_attention: []const f32,
    ln2: []const f32,
    post_ffn: []const f32,
    gate: Matrix,
    up: Matrix,
    down: Matrix,
    op: union(enum) { conv: CausalTestConv, attention: CausalTestAttention },
};

const CausalTestConvState = struct {
    fn glu(_: *CausalTestConvState, _: []const f32, _: []f32) Error!void {
        return error.InvalidShape;
    }
};

const CausalTestState = struct {
    conv: CausalTestConvState,
    attention: ops.KVCache,
};

fn causalTestMatrix(values: []const f32) Matrix {
    return .{ .dtype = .F32, .data = std.mem.sliceAsBytes(values) };
}

test "CausalBatch 32K score scratch keeps full and sliding windows bounded" {
    const allocator = std.testing.allocator;
    const capacity = 32768;
    const preload = capacity - 1;
    const dim = CausalTestSpec.head_dim;
    const width = CausalTestSpec.width;
    const kv_width = CausalTestSpec.kv_width;
    const heads = CausalTestSpec.heads;
    const ffn_width = CausalTestSpec.ffn_width;
    const score_groups = @min(@max(heads / CausalTestSpec.kv_heads, 1), 4);

    var q_w: [width * width]f32 = undefined;
    var k_w: [kv_width * width]f32 = undefined;
    var v_w: [kv_width * width]f32 = undefined;
    var attn_gate_w: [heads * width]f32 = undefined;
    var out_w: [width * width]f32 = undefined;
    var up_w: [ffn_width * width]f32 = undefined;
    var gate_w: [ffn_width * width]f32 = undefined;
    var down_w: [width * ffn_width]f32 = undefined;
    for (&q_w, 0..) |*w, i| w.* = @as(f32, @floatFromInt(i % 5)) / 4 - 0.5;
    for (&k_w, 0..) |*w, i| w.* = @as(f32, @floatFromInt((i * 3) % 5)) / 4 - 0.5;
    for (&v_w, 0..) |*w, i| w.* = @as(f32, @floatFromInt((i * 7) % 5)) / 4 - 0.5;
    for (&attn_gate_w, 0..) |*w, i| w.* = @as(f32, @floatFromInt(i % 3)) / 4 - 0.25;
    for (&out_w, 0..) |*w, i| w.* = @as(f32, @floatFromInt((i * 11) % 5)) / 4 - 0.5;
    for (&up_w, 0..) |*w, i| w.* = @as(f32, @floatFromInt((i * 5) % 5)) / 4 - 0.5;
    for (&gate_w, 0..) |*w, i| w.* = @as(f32, @floatFromInt((i * 13) % 5)) / 4 - 0.5;
    for (&down_w, 0..) |*w, i| w.* = @as(f32, @floatFromInt((i * 17) % 5)) / 4 - 0.5;
    const ones: [width]f32 = @splat(1);
    const norm: [dim]f32 = @splat(1);
    const layer = CausalTestLayer{
        .ln1 = &ones,
        .post_attention = &ones,
        .ln2 = &ones,
        .post_ffn = &ones,
        .gate = causalTestMatrix(&gate_w),
        .up = causalTestMatrix(&up_w),
        .down = causalTestMatrix(&down_w),
        .op = .{ .attention = .{
            .q = causalTestMatrix(&q_w),
            .k = causalTestMatrix(&k_w),
            .v = causalTestMatrix(&v_w),
            .gate = causalTestMatrix(&attn_gate_w),
            .output = causalTestMatrix(&out_w),
            .q_norm = &norm,
            .k_norm = &norm,
        } },
    };
    const rope = ops.Rope{ .n_rot = dim, .theta = 1.0, .layout = .pairwise };
    var phase: [dim / 2]ops.Rope.Phase = undefined;
    const table = try rope.precompute(preload, &phase);
    const Graph = CausalBatch(CausalTestSpec, 1, width, capacity);
    for ([_]?usize{ null, 256 }) |window| {
        const keys = try allocator.alloc(f32, capacity * kv_width);
        defer allocator.free(keys);
        const values = try allocator.alloc(f32, capacity * kv_width);
        defer allocator.free(values);
        var cache = try ops.KVCache.init(1, dim, keys, values);
        var key: [kv_width]f32 = undefined;
        var value: [kv_width]f32 = undefined;
        for (0..preload) |t| {
            for (0..kv_width) |i| {
                key[i] = @as(f32, @floatFromInt((t * ((i % 6) + 1) + i) % 7)) / 4 - 0.75;
                value[i] = @as(f32, @floatFromInt(((t + 1) * ((i % 5) + 1) + i * 3) % 7)) / 4 - 0.75;
            }
            _ = try cache.append(&key, &value);
        }
        var state = CausalTestState{ .conv = .{}, .attention = cache };
        const graph = try allocator.create(Graph);
        defer allocator.destroy(graph);
        graph.* = undefined;
        graph.work = .{ .attention = undefined };
        try std.testing.expectEqual(@as(usize, capacity * score_groups), graph.work.attention.scores.len);
        @memset(&graph.work.attention.scores, std.math.nan(f32));
        var hidden: [width]f32 = undefined;
        for (&hidden, 0..) |*v, i| v.* = @as(f32, @floatFromInt(i + 1)) / 8;
        try graph.runLayer(.{}, &hidden, &layer, &state, rope, table, window);
        try std.testing.expectEqual(preload + 1, state.attention.next_position);
        for (hidden) |v| try std.testing.expect(std.math.isFinite(v));
        state.attention.reset();
        try std.testing.expectEqual(@as(usize, 0), state.attention.next_position);
        try std.testing.expectError(error.PositionUnavailable, state.attention.read(0, 0));
    }

    const cancel_keys = try allocator.alloc(f32, kv_width);
    defer allocator.free(cancel_keys);
    const cancel_values = try allocator.alloc(f32, kv_width);
    defer allocator.free(cancel_values);
    const cancel_cache = try ops.KVCache.init(1, dim, cancel_keys, cancel_values);
    var cancel_state = CausalTestState{ .conv = .{}, .attention = cancel_cache };
    const cancel_graph = try allocator.create(Graph);
    defer allocator.destroy(cancel_graph);
    cancel_graph.* = undefined;
    var cancel_hidden: [width]f32 = undefined;
    for (&cancel_hidden, 0..) |*v, i| v.* = @as(f32, @floatFromInt(i + 1)) / 8;
    var token: workers.CancelToken = .{};
    token.cancel();
    try std.testing.expectError(error.Cancelled, cancel_graph.runLayer(.{ .cancel = &token }, &cancel_hidden, &layer, &cancel_state, rope, table, null));
    try std.testing.expectEqual(@as(usize, 0), cancel_state.attention.next_position);
}
