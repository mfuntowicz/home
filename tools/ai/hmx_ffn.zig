//! Off-clock H5.2F oracle. Build from the original named norms and the
//! packed bytes as Inventory fills each segment, before DSP registration.
const std = @import("std");
const model = @import("mapped_model");
const ops = @import("ops");
const pair = @import("hmx_session_plan.zig");
const ffn = pair.Ffn;
const width = pair.k;
const hidden = pair.m;
const group = 2048;

// Exercise a zero row, signed inputs and different peaks across rows. The
// panel interleaves eight challenges, rotating at each HMX tile boundary.
// Compare all 256 live rows without doing 32 identical CPU projections.
const rows = 8;
const Row = [width]f32;
const Panel = [rows * width]f32;

fn row(panel: *const Panel, token: usize) *const Row {
    const index = (token + 3 * (token / 64)) % rows;
    return panel[index * width ..][0..width];
}

fn Packed(comptime k: usize) type {
    const groups = (k + group - 1) / group;
    return struct {
        codes: [rows][k]i8,
        scales: [rows][groups]f32,

        fn quantize(p: *@This(), input: []const f32) !void {
            @setFloatMode(.strict);
            for (0..rows) |t| {
                for (0..groups) |g| {
                    const start = g * group;
                    const x = input[t * k ..][start..@min(start + group, k)];
                    var peak: f32 = 0;
                    for (x) |value| peak = @max(peak, @abs(value));
                    const dx = peak / 127;
                    if (peak != 0 and dx < std.math.floatMin(f32)) return error.InvalidScale;
                    p.scales[t][g] = dx;
                    const inv = if (dx == 0) 0 else 1 / dx;
                    for (x, start..) |value, i| {
                        // Independent nearest-even rounding, signed zero point.
                        const scaled = value * inv;
                        const floor = @floor(scaled);
                        const low: i32 = @intFromFloat(floor);
                        const up = scaled - floor > 0.5 or (scaled - floor == 0.5 and low & 1 != 0);
                        p.codes[t][i] = @intCast(low + @as(i32, @intFromBool(up)));
                    }
                }
            }
        }

        // The M32 slab holds four K bytes per lane. Signed ASIMDDP on the
        // A78C avoids both the HMX raw-plane readout and its 128*sum_w
        // correction; only the group scales are used from the metadata.
        fn project(p: *const @This(), packed_w: []const u8, dst: []f32) !void {
            @setFloatMode(.strict);
            const m = if (k == width) hidden else width;
            const stride = 32 * k + groups * 256;
            const I4 = @Vector(4, i32);
            const F4 = @Vector(4, f32);
            const Bytes = @Vector(16, i8);
            for (0..m / 32) |slab_index| {
                const slab = packed_w[slab_index * stride ..][0..stride];
                for (0..8) |chunk| {
                    const lane = 4 * chunk;
                    var sums: [rows]F4 = @splat(@splat(0));
                    for (0..groups) |g| {
                        var acc: [rows]I4 = @splat(@splat(0));
                        var col: usize = g * group;
                        while (col < @min((g + 1) * group, k)) : (col += 4) {
                            const w: Bytes = @bitCast(slab[col * 32 + lane * 4 ..][0..16].*);
                            inline for (0..rows) |t| {
                                const word: u32 = @bitCast(p.codes[t][col..][0..4].*);
                                const x: Bytes = @bitCast(@as(@Vector(4, u32), @splat(word)));
                                acc[t] = asm ("sdot %[sum].4s, %[x].16b, %[w].16b"
                                    : [sum] "=w" (-> I4),
                                    : [_] "0" (acc[t]),
                                      [x] "w" (x),
                                      [w] "w" (w),
                                );
                            }
                        }
                        const dw: F4 = @bitCast(slab[32 * k + g * 256 + lane * 4 ..][0..16].*);
                        inline for (0..rows) |t| {
                            const dx: F4 = @splat(p.scales[t][g]);
                            sums[t] += @as(F4, @floatFromInt(acc[t])) * (dx * dw);
                        }
                    }
                    for (sums, 0..) |sum, t| dst[t * m + slab_index * 32 + lane ..][0..4].* = sum;
                }
            }
            try ops.checkFinite(dst);
        }
    };
}

pub const Oracle = struct {
    norms: [ffn.layers][2][]const f32,
    residual: Panel,
    output: [ffn.layers]Panel,

    // Not retained for any execution RPC. Only the residual and expected
    // outputs are needed for the off-clock visibility and equality checks.
    pub const Workspace = struct {
        gate: [rows * hidden]f32,
        up: [rows * hidden]f32,
        shared: Packed(width),
        down: [ffn.layers]Packed(hidden),
    };

    pub fn init(ref: *Oracle, inv: *const model.Inventory) !void {
        for (&ref.norms, 0..) |*norms, layer| {
            inline for (.{ "ffn_norm", "post_ffw_norm" }, 0..) |name, i| {
                var buf: [64]u8 = undefined;
                const key = try std.fmt.bufPrint(&buf, "blk.{d}." ++ name ++ ".weight", .{layer});
                const tensor = inv.model.findTensor(key) orelse return error.MissingTensor;
                if (tensor.dtype != .F32 or !std.mem.eql(u64, tensor.dims, &.{width})) return error.WrongNorm;
                norms[i] = @alignCast(std.mem.bytesAsSlice(f32, tensor.data));
                try ops.checkFinite(norms[i]);
            }
        }
        var rng: u32 = 0x5f3d71;
        for (&ref.residual, 0..) |*value, i| {
            rng = rng *% 1664525 +% 1013904223;
            const sample: i16 = @bitCast(@as(u16, @truncate(rng >> 16)));
            value.* = if (i < width) 0 else @as(f32, @floatFromInt(sample)) * 0x1p-15;
        }
    }

    pub fn observe(ref: *Oracle, tmp: *Workspace, index: usize, packed_w: []const u8) !void {
        if (index < 2 * ffn.layers) {
            const layer = index / 2;
            if (index % 2 == 0) {
                const u = &ref.output[layer];
                try ops.rmsNorm(&ref.residual, u, width, ref.norms[layer][0]);
                try tmp.shared.quantize(u);
                try tmp.shared.project(packed_w, &tmp.gate);
            } else {
                try tmp.shared.project(packed_w, &tmp.up);
                try ops.swiGlu(&tmp.up, &tmp.gate);
                try tmp.down[layer].quantize(&tmp.up);
            }
        } else {
            const layer = index - 2 * ffn.layers;
            const branch = &ref.output[layer];
            try tmp.down[layer].project(packed_w, branch);
            try ops.rmsNorm(branch, branch, width, ref.norms[layer][1]);
            try ops.add(branch, &ref.residual);
        }
    }

    pub fn fill(ref: *const Oracle, bytes: []u8) void {
        const x: []Row = @alignCast(std.mem.bytesAsSlice(Row, bytes));
        for (x, 0..) |*dst, t| dst.* = row(&ref.residual, t).*;
    }

    pub fn compare(ref: *const Oracle, layer: usize, bytes: []const u8) ![64]u8 {
        const y: []const Row = @alignCast(std.mem.bytesAsSlice(Row, bytes));
        var sha = std.crypto.hash.sha2.Sha256.init(.{});
        for (y, 0..) |*actual, t| {
            const expected = row(&ref.output[layer], t);
            sha.update(std.mem.asBytes(expected));
            if (!std.mem.eql(u8, std.mem.asBytes(expected), std.mem.asBytes(actual))) {
                for (expected, actual, 0..) |a, b, i| {
                    const want: u32 = @bitCast(a);
                    const got: u32 = @bitCast(b);
                    if (want != got) {
                        std.debug.print("FFN layer={d} token={d} channel={d} CPU=0x{x} cDSP=0x{x}\n", .{ layer, t, i, want, got });
                        return error.OutputMismatch;
                    }
                }
            }
        }
        return std.fmt.bytesToHex(sha.finalResult(), .lower);
    }
};
