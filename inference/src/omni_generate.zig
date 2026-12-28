//! Native build tool: stdout is omni_model.h, omni_exp.inc (--exp) or omni_silu.inc (--silu).
const std = @import("std");
const model = @import("hexagon/model.zig");
const text_qkvg = @import("hexagon/wire.zig").text_qkvg;

pub fn main(init: std.process.Init) !void {
    var args = init.minimal.args.iterate();
    _ = args.skip();
    var buffer: [16384]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buffer);
    const out = &stdout.interface;
    if (args.next()) |arg| {
        const table = if (std.mem.eql(u8, arg, "--exp"))
            &exp_table
        else if (std.mem.eql(u8, arg, "--silu"))
            &silu_table
        else
            return error.UnexpectedArgument;
        if (args.next() != null) return error.UnexpectedArgument;
        try writeTable(out, table);
    } else {
        try writeModel(out);
    }
    try out.flush();
}

fn writeModel(out: *std.Io.Writer) !void {
    try out.writeAll("#ifndef OMNI_MODEL_H\n#define OMNI_MODEL_H\n\n#define OMNI_GEMMS(X)");
    for (&model.projections) |*p| {
        try out.print(" \\\n    X({d},{d},{d},{d},{d},{d},{d},{d})", .{
            p.id, p.m, p.k, p.mt, p.kt, p.bytes, p.max_n, @intFromBool(p.expanding),
        });
    }
    try out.writeAll("\n\n#define OMNI_FFNS(X)");
    for (&model.ffns) |*entry| {
        try out.print(" \\\n    X({d},{d},{d},{d},{d})", .{
            entry.up.id, entry.down.id, entry.up.m, entry.up.k, entry.up.bytes,
        });
    }
    try out.writeByte('\n');
    inline for (.{ "Q", "KV", "GATE" }, .{ text_qkvg.q, text_qkvg.kv, text_qkvg.gate }) |name, p| {
        try out.print("\n#define OMNI_TEXT_{s}_ID {d}\n#define OMNI_TEXT_{s}_BYTES {d}", .{
            name, p.id, name, p.bytes,
        });
    }
    try out.writeAll("\n\n#define OMNI_ATTENTIONS(X)");
    inline for (@typeInfo(model.Attention).@"enum".field_names) |name| {
        const kind = @field(model.Attention, name);
        const a = comptime model.attention(kind);
        try out.print(" \\\n    X({d},{d},{d},{d},{d},{d})", .{
            @backingInt(kind), a.heads, a.kv_heads, a.dim, a.window, @intFromBool(a.bidirectional),
        });
    }
    try out.writeAll("\n\n#endif\n");
}

const exp_table = makeTable(.exp);
const silu_table = makeTable(.silu);

// Indexed by binary16 magnitude. At x=25, 2^-x rounds to even (zero)
// and the SiLU correction is smaller still. Infinity and NaNs also map to zero.
fn makeTable(comptime kind: enum { exp, silu }) [1 << 15]u16 {
    @setEvalBranchQuota(1_000_000);
    var entries: [1 << 15]u16 = @splat(0);
    const cutoff: u16 = @bitCast(@as(f16, 25));
    for (entries[0..cutoff], 0..) |*entry, bits| {
        const magnitude: f16 = @bitCast(@as(u16, @intCast(bits)));
        const x: f64 = magnitude;
        const value: f16 = @floatCast(switch (kind) {
            .exp => @exp2(-x),
            // SiLU(gate) = max(gate, 0) - correction(abs(gate)).
            .silu => x / (1 + @exp(x)),
        });
        entry.* = @bitCast(value);
    }
    return entries;
}

fn writeTable(out: *std.Io.Writer, table: *const [1 << 15]u16) !void {
    for (table, 0..) |bits, i| {
        try out.print("0x{x:0>4},", .{bits});
        if (i % 16 == 15) try out.writeByte('\n');
    }
}
