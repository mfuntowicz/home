//! Isolated H5.2B model binding. The ordinary text model and its CPU decode
//! mapping are not replaced. Only the diagnostic tool imports this module.
const std = @import("std");
const gguf = @import("gguf.zig");
const config = @import("lfm3_omni_config.zig");
const text = config.Text;
const w8 = @import("hmx_prefill.zig");
const Tensor = @import("tensor.zig").TensorView;

pub const sha256 = "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4";
pub const model_bytes = 1_846_240_768;
pub const tokens = 256;
pub const body_ops = 5 * text.conv_count + 8 * text.attention_count;
pub const page = 4096;
pub const max_maps = 8;
pub const segment_limit = 256 << 20;
pub const budget_limit = 1536 << 20;
pub const x_offset = 128;
const digest = blk: {
    var result: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&result, sha256) catch unreachable;
    break :blk result;
};

pub fn load(io: std.Io, path: []const u8) !gguf.Model {
    return gguf.Model.load(std.heap.smp_allocator, io, path, .{
        .expected_size = model_bytes, .expected_sha256 = digest,
    });
}

// name_id is an ordinal in the fixed class/layer/tensor order below. It is
// never a GGUF data pointer, directory index, or handle in another session.
const Key = struct {
    model_sha256: [32]u8 = digest,
    name_id: u32,
    packing_revision: u32 = 1,
    shape: [2]u32,
    strides: [2]u32,
    scale_group: u32 = 2048,
    transform: u32 = 0,
    device_id: u32 = 75,
    generation: u64,

    fn init(t: Tensor, id: u32, generation: u64) Key {
        const k: u32 = @intCast(t.dims[0]);
        return .{
            .name_id = id, .generation = generation, .shape = .{ @intCast(t.dims[1]), k },
            .strides = .{ k * 32 + ((k + 2047) / 2048) * 256, 1024 },
        };
    }
};

pub const Weight = struct {
    source: Tensor,
    key: Key,
    mapping: u32,
    offset: u32,
    extent: u32,
    oracle_offset: u32,
    samples: u32 = 0,
    sealed: bool = false,

    pub fn pack(self: *Weight, arena: []u8, oracle: []f32) !void {
        if (self.sealed or self.offset > arena.len or self.extent > arena.len - self.offset or
            @intFromPtr(arena.ptr) % 128 != 0 or self.offset % 128 != 0) return error.InvalidWeight;
        const dst = arena[self.offset..][0..self.extent];
        const m = self.key.shape[0];
        const k = self.key.shape[1];
        try w8.pack(.Q8_0, k, self.source.data, dst);
        const scale = 32 * k;
        self.samples = @bitCast([4]u8{ dst[0], dst[scale - 1], dst[scale], dst[dst.len - 1] });

        // For constant +/-127 rows dx=1 and the corrected integer dot is
        // +/-127 * sum_w. Keep only two FP32 oracle rows, not another W.
        @setFloatMode(.strict);
        if (self.oracle_offset > oracle.len or 2 * m > oracle.len - self.oracle_offset)
            return error.InvalidOracle;
        const expected = oracle[self.oracle_offset..][0 .. 2 * m];
        for (0..m) |row| {
            var pos: f32 = 0;
            var neg: f32 = 0;
            for (0..(k + 2047) / 2048) |group| {
                const meta = row / 32 * self.key.strides[0] + scale + 256 * group + row % 32 * 4;
                const dw: f32 = @bitCast(std.mem.readInt(u32, dst[meta..][0..4], .little));
                const sum = std.mem.readInt(i32, dst[meta + 128 ..][0..4], .little);
                const dot: f32 = @floatFromInt(sum * 127);
                pos += dot * dw;
                neg += -dot * dw;
            }
            expected[row] = pos;
            expected[m + row] = neg;
        }
    }
};

pub const Inventory = struct {
    weights: [body_ops]Weight = undefined,
    count: u32 = 0,
    capacities: [max_maps]u32 = @splat(0),
    activation: u32 = 0,
    y_offset: u32 = 0,
    oracle_floats: u32 = 0,
    mapped_bytes: u32 = 0,
    generation: u64,
    model: *const gguf.Model,

    fn add(self: *Inventory, layer: usize, recipe: config.Tensor) !void {
        var name: [64]u8 = undefined;
        const key = try std.fmt.bufPrint(&name, text.block_prefix ++ "{d}.{s}", .{ layer, recipe.name });
        const src = self.model.findTensor(key) orelse return error.MissingTensor;
        if (src.dtype != .Q8_0 or !std.mem.eql(u64, recipe.dims, src.dims) or self.count == body_ops)
            return error.TensorMismatch;
        const id = self.count + 1;
        const identity = Key.init(src, id, self.generation);
        const len: u32 = @intCast(try w8.packedLen(identity.shape[0], identity.shape[1]));
        if (len > segment_limit or len % 128 != 0) return error.InvalidWeight;
        if (len > segment_limit - self.capacities[self.activation]) {
            if (self.activation + 2 >= max_maps) return error.MappingLimit;
            self.activation += 1;
        }
        const used = &self.capacities[self.activation];
        self.weights[self.count] = .{
            .source = src, .key = identity, .mapping = self.activation,
            .offset = used.*, .extent = len, .oracle_offset = self.oracle_floats,
        };
        used.* += len;
        self.oracle_floats += 2 * identity.shape[0];
        self.count += 1;
    }

    pub fn init(file: *const gguf.Model, generation: u64, pilot: bool) !Inventory {
        if (generation == 0) return error.StaleGeneration;
        var inv = Inventory{ .model = file, .generation = generation };
        const b = text.block;
        // H5.1 class order, then layer order, then gate/up, Q/O or K/V.
        if (pilot) {
            try inv.add(0, b.ffn_gate);
        } else {
            for (0..text.block_count) |i| {
                try inv.add(i, b.ffn_gate);
                try inv.add(i, b.ffn_up);
            }
            for (0..text.block_count) |i| try inv.add(i, b.ffn_down);
            for (text.layers, 0..) |op, i| {
                if (op == .conv) {
                    try inv.add(i, b.shortconv_out_proj);
                } else {
                    try inv.add(i, b.attn_q);
                    try inv.add(i, b.attn_output);
                }
            }
            for (text.layers, 0..) |op, i| if (op == .conv) try inv.add(i, b.shortconv_in_proj);
            for (text.layers, 0..) |op, i| {
                if (op == .conv) continue;
                try inv.add(i, b.attn_k);
                try inv.add(i, b.attn_v);
            }
            for (text.layers, 0..) |op, i| if (op != .conv) try inv.add(i, b.attn_gate);
            if (inv.count != 153) return error.InventoryMismatch;
        }
        inv.activation += 1;
        const k: u32 = if (pilot) text.width else text.ffn_width;
        inv.y_offset = x_offset + k * tokens * 4 + 256;
        inv.capacities[inv.activation] = inv.y_offset + text.ffn_width * tokens * 4 + 128;
        for (inv.capacities[0 .. inv.activation + 1]) |*bytes| {
            bytes.* = std.mem.alignForward(u32, bytes.*, page);
            inv.mapped_bytes = try std.math.add(u32, inv.mapped_bytes, bytes.*);
        }
        return inv;
    }

    pub fn lookup(self: *const Inventory, id: u32, generation: u64) !*const Weight {
        if (id == 0 or id > self.count) return error.InvalidWeight;
        const w = &self.weights[id - 1];
        if (!w.sealed or !std.meta.eql(w.key, Key.init(w.source, id, generation))) return error.StaleGeneration;
        return w;
    }

    /// Read from the original Q8 mapping before packing and again after both
    /// sweeps. This witnesses availability, not end-to-end decode continuity.
    pub fn sourceWitness(self: *const Inventory) !u64 {
        const head = self.model.findTensor(text.weights.token_embd.name) orelse return error.MissingTensor;
        if (head.dtype != .Q8_0 or !std.mem.eql(u64, head.dims, text.weights.token_embd.dims))
            return error.TensorMismatch;
        var hash = std.hash.Wyhash.init(0);
        hash.update(head.data[0..34]);
        hash.update(head.data[head.data.len - 34 ..]);
        for (self.weights[0..self.count]) |*w| {
            const bytes = w.source.data;
            hash.update(bytes[0..34]);
            hash.update(bytes[bytes.len - 34 ..]);
        }
        return hash.final();
    }
};
