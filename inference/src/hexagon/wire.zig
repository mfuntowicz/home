//! LFM3-Omni Hexagon mailbox ABI. Offsets and mapping lengths are bytes;
//! payload sizes and the completion count are binary16 elements.
const std = @import("std");
const config = @import("../lfm3_omni_config.zig");
const model = @import("model.zig");

pub const io_bytes: usize = 96 * 1024 * 1024;
pub const input_offset: usize = 4096;
pub const alt_input_offset: usize = 40 * 1024 * 1024;
pub const output_offset: usize = 80 * 1024 * 1024;
pub const alt_output_offset: usize = 88 * 1024 * 1024;
pub const bank_flag: u32 = 16;
const input_capacity = (output_offset - input_offset) / @sizeOf(f16);
const output_capacity = (io_bytes - output_offset) / @sizeOf(f16);
const alt_input_capacity = (output_offset - alt_input_offset) / @sizeOf(f16);
const alt_output_capacity = (io_bytes - alt_output_offset) / @sizeOf(f16);

// Integer text commands retain the corresponding FP16 operands and reply layout.
pub const int8_projection: u32 = 9;
pub const int8_ffn: u32 = 11;
pub const int8_qkvg: u32 = 12;

// Above one FP16 tile, even a partial W8 packet avoids a second row pass.
pub fn int8Rows(n: usize) bool {
    return n > 32 and n <= 512;
}

pub fn pairRows(n: usize) bool {
    return n == 256 or n == 512;
}

comptime {
    // Both hidden panels share the output arena. Only the down result crosses the wire.
    for (model.ffns) |f| {
        if (2 * 512 * f.up.m > output_capacity) @compileError("Omni FFN exceeds output arena");
    }
}

fn textProjection(comptime t: config.Tensor, comptime m: usize) model.Projection {
    const k = config.Text.width;
    if (t.storage != .preset or !std.mem.eql(u64, t.dims, &.{ k, m }))
        @compileError("invalid QKVG weight: " ++ t.name);
    const p = model.find(m, k) orelse @compileError("missing QKVG projection: " ++ t.name);
    if (p.max_n != 512) @compileError("invalid QKVG batch limit: " ++ t.name);
    return p;
}

// The DSP schedule fixes these widths. Generate its IDs and padded slab sizes
// from the same projections used for the host's reference checks.
pub const text_qkvg = blk: {
    const t = config.Text;
    if (t.width != 2048 or t.kv_width != 512 or t.heads != 16 or t.heads * t.head_dim != t.width)
        @compileError("invalid text QKVG geometry");
    const kv = textProjection(t.block.attn_k, t.kv_width);
    _ = textProjection(t.block.attn_v, t.kv_width);
    break :blk .{
        .q = textProjection(t.block.attn_q, t.width),
        .kv = kv,
        .gate = textProjection(t.block.attn_gate, t.heads),
    };
};

pub const text_conv = model.find(config.Text.conv_width, config.Text.width).?;
pub const text_ffn = model.ffn(model.find(config.Text.ffn_width, config.Text.width).?.id).?;

pub const Control = extern struct {
    version: u32 = 2,
    op: u32,
    epoch: u32,
    slot: u32 = 0,
    fd: u32 = 0,
    bytes: u32 = 0,
    status: u32 = 0,
    reserved: u32 = 0,
};

pub const Request = extern struct {
    sequence: u32,
    epoch: u32,
    op: u32,
    id: u32,
    n: u32,
    past: u32,
    slot: u32,
    offset: u32,
};

pub const Reply = extern struct {
    sequence: u32,
    epoch: u32,
    status: u32,
    op: u32,
    id: u32,
    n: u32,
    produced: u32,
    elapsed_us: u32,
};

pub const Error = error{ InvalidShape, UnsupportedShape, InvalidReply, Unavailable, NonFinite, RpcFailure };
pub const Sizes = struct { input: usize, output: usize };

/// FFN encodes up, gate and down in past, slot and offset respectively.
/// Text QKVG encodes Q, K, V and gate in id, past, slot and offset.
pub fn ref(slot: u32, offset: u32) u32 {
    std.debug.assert(slot >= 1 and slot <= 8 and offset % 128 == 0);
    return offset | slot;
}

fn fits(bytes: usize, offset: u32, required: usize) bool {
    return bytes <= 256 * 1024 * 1024 and offset <= bytes and required <= bytes - offset;
}

fn fitsRef(sizes: []const usize, r: u32, required: usize) bool {
    const slot = r & 127;
    return slot != 0 and slot <= sizes.len and fits(sizes[slot - 1], r & ~@as(u32, 127), required);
}

/// The IO mapping is not part of sizes: weight slot 1 is sizes[0].
pub fn validate(q: Request, epoch: u32, expected: u32, sizes: []const usize) Error!Sizes {
    if (epoch == 0 or q.epoch != epoch or expected == 0 or q.sequence != expected or
        q.n == 0 or q.n > 512 or sizes.len > 8) return error.InvalidShape;
    const alt = q.op & bank_flag != 0;
    const op = q.op & ~bank_flag;
    const i8_op = op == int8_projection or op == int8_ffn or op == int8_qkvg;
    if (alt and !pairRows(q.n)) return error.InvalidShape;
    if (alt and !i8_op and op != 2) return error.UnsupportedShape;
    if (i8_op and !int8Rows(q.n)) return error.InvalidShape;

    const n: usize = q.n;
    const result: Sizes = switch (op) {
        1, int8_projection => blk: {
            if (q.past != 0 or q.slot == 0 or q.slot > sizes.len or q.offset % 128 != 0)
                return error.InvalidShape;
            const p = model.byId(q.id) orelse return error.UnsupportedShape;
            if (op == int8_projection and p.id != text_qkvg.q.id and p.id != text_conv.id)
                return error.UnsupportedShape;
            if (n > p.max_n or !fits(sizes[q.slot - 1], q.offset, p.bytes))
                return error.InvalidShape;
            break :blk .{ .input = n * p.k, .output = n * p.m };
        },
        2 => blk: {
            if (q.slot != 0 or q.offset != 0) return error.InvalidShape;
            const kind = std.enums.fromInt(model.Attention, q.id) orelse return error.UnsupportedShape;
            if (alt and kind != .text and kind != .sliding) return error.UnsupportedShape;
            const a = model.attention(kind);
            if (a.bidirectional) {
                if (q.past != 0 or n != config.Depth.max_positions) return error.InvalidShape;
            } else if (a.window != 0) {
                if (q.past >= a.window) return error.InvalidShape;
            } else if (q.past > config.Text.max_seq - n) return error.InvalidShape;

            const queries = n * a.heads * a.dim;
            const kv = (q.past + n) * a.kv_heads * a.dim;
            break :blk .{ .input = queries + 2 * kv, .output = queries };
        },
        3, int8_ffn => blk: {
            const f = model.ffn(q.id) orelse return error.UnsupportedShape;
            if (op == int8_ffn and f.up.id != text_ffn.up.id) return error.UnsupportedShape;
            inline for (.{ q.past, q.slot, q.offset }) |r| {
                if (!fitsRef(sizes, r, f.up.bytes)) return error.InvalidShape;
            }
            const elements = n * f.up.k;
            break :blk .{ .input = elements, .output = elements };
        },
        4, int8_qkvg => blk: {
            const p = &text_qkvg;
            if (!fitsRef(sizes, q.id, p.q.bytes) or !fitsRef(sizes, q.past, p.kv.bytes) or
                !fitsRef(sizes, q.slot, p.kv.bytes) or !fitsRef(sizes, q.offset, p.gate.bytes))
                return error.InvalidShape;
            break :blk .{ .input = n * p.q.k, .output = n * (p.q.m + 2 * p.kv.m + p.gate.m) };
        },
        else => return error.UnsupportedShape,
    };
    if (result.input > (if (alt) alt_input_capacity else input_capacity) or
        result.output > (if (alt) alt_output_capacity else output_capacity)) return error.InvalidShape;
    return result;
}

/// Only an exact completion of the validated request makes the output readable.
pub fn check(q: Request, r: Reply, expected_elements: usize) Error!void {
    if (r.sequence != q.sequence or r.epoch != q.epoch or r.op != q.op or r.id != q.id or r.n != q.n)
        return error.InvalidReply;
    const capacity = if (q.op & bank_flag != 0) alt_output_capacity else output_capacity;
    switch (r.status) {
        0 => if (expected_elements == 0 or expected_elements > capacity or r.produced != expected_elements)
            return error.InvalidReply,
        1 => return error.InvalidShape,
        2 => return error.Unavailable,
        3 => return error.NonFinite,
        4 => return error.RpcFailure,
        else => return error.InvalidReply,
    }
}
