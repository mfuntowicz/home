//! Model binding, weight packing and generated DSP dispatch share these LFM3-Omni IDs.
const std = @import("std");
const config = @import("../lfm3_omni_config.zig");

pub const Shape = struct { m: usize, k: usize, n: usize };

pub const Projection = struct {
    id: u32,
    m: usize,
    k: usize,
    mt: usize,
    kt: usize,
    bytes: usize,
    max_n: usize,
    expanding: bool,
};

const graphs = .{ config.Text, config.Audio, config.Depth, config.Codec };

// Assign one-based IDs in first-use order, visiting each block schema once.
pub const projections = catalog: {
    @setEvalBranchQuota(50_000);
    var capacity: usize = 0;
    for (graphs) |g| {
        capacity += @typeInfo(@TypeOf(g.block)).@"struct".field_names.len;
        capacity += @typeInfo(@TypeOf(g.weights)).@"struct".field_names.len;
    }
    var entries: [capacity]Projection = undefined;
    var count: usize = 0;
    for (graphs) |g| {
        for (.{ g.block, g.weights }) |group| {
            weights: for (@typeInfo(@TypeOf(group)).@"struct".field_names) |key| {
                const field = @field(group, key);
                const t: config.Tensor = if (@TypeOf(field) == config.Affine) field.weight else field;
                if (t.storage == .fixed) continue;
                // out_embd is a gather only. embd doubles as a separate head per book.
                if (g == config.Depth and std.mem.eql(u8, t.name, config.Depth.weights.out_embd.name)) continue;
                const book = g == config.Depth and std.mem.eql(u8, t.name, config.Depth.weights.embd.name);
                if (book) {
                    if (t.dims.len != 3 or t.dims[2] != config.Depth.codebooks)
                        @compileError("invalid depth book axis");
                } else if (t.dims.len != 2) @compileError("unexpected projection rank: " ++ t.name);

                // GGUF's contiguous dimension is the input width, not the output.
                const k: usize = @intCast(t.dims[0]);
                const m: usize = @intCast(t.dims[1]);
                if (m == 0 or k == 0 or k % 32 != 0) @compileError("invalid HMX shape: " ++ t.name);
                const depth_input = g == config.Depth and std.mem.eql(u8, t.name, config.Depth.weights.proj_in.weight.name);
                const max_n: usize = if (t.storage == .tied or book or depth_input) 1 else 512;
                for (entries[0..count]) |p| {
                    if (p.m != m or p.k != k) continue;
                    if (p.max_n != max_n) @compileError("conflicting projection limits: " ++ t.name);
                    continue :weights;
                }

                const mt = (m + 31) / 32;
                const kt = k / 32;
                const bytes = mt * kt * 576;
                if (bytes > 256 * 1024 * 1024) @compileError("projection exceeds one weight segment: " ++ t.name);
                entries[count] = .{
                    .id = @intCast(count + 1),
                    .m = m,
                    .k = k,
                    .mt = mt,
                    .kt = kt,
                    .bytes = bytes,
                    .max_n = max_n,
                    .expanding = m >= k,
                };
                count += 1;
            }
        }
    }
    break :catalog entries[0..count].*;
};

pub fn find(m: usize, k: usize) ?Projection {
    for (&projections) |*p| {
        if (p.m == m and p.k == k) return p.*;
    }
    return null;
}

pub fn byId(id: u32) ?Projection {
    if (id == 0 or id > projections.len) return null;
    return projections[id - 1];
}

pub const Ffn = struct { up: Projection, down: Projection };

fn ffnProjection(comptime t: config.Tensor, comptime m: usize, comptime k: usize) Projection {
    if (t.storage != .preset or !std.mem.eql(u64, t.dims, &.{ k, m }))
        @compileError("invalid FFN weight: " ++ t.name);
    const p = find(m, k) orelse @compileError("missing FFN projection: " ++ t.name);
    if (p.max_n != 512) @compileError("invalid FFN batch limit: " ++ t.name);
    return p;
}

// Up and gate share one projection ID; down reverses the matrix axes.
pub const ffns = catalog: {
    var entries: [graphs.len]Ffn = undefined;
    for (graphs, 0..) |g, i| {
        const m = g.ffn_width;
        const k = g.width;
        if (k > m or m % 64 != 0) @compileError("invalid FFN geometry");
        const up = ffnProjection(g.block.ffn_up, m, k);
        _ = ffnProjection(g.block.ffn_gate, m, k);
        const down = ffnProjection(g.block.ffn_down, k, m);
        if (!up.expanding or down.expanding or up.bytes != down.bytes)
            @compileError("incompatible FFN projections");
        for (entries[0..i]) |entry| {
            if (entry.up.id == up.id) @compileError("duplicate FFN projection ID");
        }
        entries[i] = .{ .up = up, .down = down };
    }
    break :catalog entries;
};

pub fn ffn(id: u32) ?Ffn {
    for (&ffns) |*entry| {
        if (entry.up.id == id) return entry.*;
    }
    return null;
}

pub const Attention = enum(u32) { text = 1, sliding = 2, audio = 3, codec = 4, depth = 5 };

pub const Attn = struct {
    heads: usize,
    kv_heads: usize,
    dim: usize,
    window: usize,
    bidirectional: bool,
};

fn geometry(comptime graph: type, comptime window: usize) Attn {
    if (graph.head_dim % 32 != 0) @compileError("attention head must span whole HMX tiles");
    if (graph == config.Depth and graph.max_positions != 12) @compileError("expected twelve depth positions");
    return .{
        .heads = graph.heads,
        .kv_heads = graph.kv_heads,
        .dim = graph.head_dim,
        .window = window,
        .bidirectional = graph == config.Depth,
    };
}

pub fn attention(kind: Attention) Attn {
    return switch (kind) {
        .text => geometry(config.Text, 0),
        .sliding => geometry(config.Text, config.Text.window),
        .audio => geometry(config.Audio, config.Audio.window),
        .codec => geometry(config.Codec, config.Codec.window),
        .depth => geometry(config.Depth, 0),
    };
}
