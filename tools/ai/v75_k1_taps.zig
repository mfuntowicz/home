//! Diagnostic-only K1 observer. The ordinary method-17 build never imports this file.
const std = @import("std");
const pair = @import("hmx_session_plan.zig");
const ffn = pair.Ffn;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Digest = [64]u8;

fn digest(bytes: []const u8) Digest {
    var result: [32]u8 = undefined;
    Sha256.hash(bytes, &result, .{});
    return std.fmt.bytesToHex(result, .lower);
}

const Observation = struct {
    gate: Digest,
    up: Digest,
    product: Digest,
    w2_pack: Digest,
    down: Digest,
    central_rows: usize,
};

// Read the actual W2 VTCM image, not a reconstruction. Each 64-token panel
// holds 240 blocks of 32 codes per row, then four arrays of 64 f32 scales.
// Compare every observed code and scale with the diagnostic product before
// hashing the little-endian dx and live unsigned codes in token/group order.
pub fn observe(taps: []const u8) !Observation {
    @setFloatMode(.strict);
    const wide = ffn.tokens * pair.m * 4;
    const gate = taps[ffn.io_bytes..][0..wide];
    const up = taps[ffn.io_bytes + wide ..][0..wide];
    const product = taps[ffn.io_bytes + 2 * wide ..][0..wide];
    const down = taps[ffn.io_bytes + 3 * wide ..][0..ffn.io_bytes];
    const panels = taps[ffn.capture_bytes..];
    const gates: []const f32 = @alignCast(std.mem.bytesAsSlice(f32, gate));
    const values: []const f32 = @alignCast(std.mem.bytesAsSlice(f32, product));
    var central: usize = 0;
    var stream = Sha256.init(.{});
    for (0..ffn.tokens) |t| {
        var peak: f32 = 0;
        for (gates[t * pair.m ..][0..pair.m]) |x| peak = @max(peak, @abs(x));
        central += @intFromBool(peak <= 4);
        const row = t % 64;
        const panel = panels[(t / 64) * (ffn.pack_bytes / (ffn.tokens / 64)) ..];
        for (0..4) |group| {
            const start = group * pair.k;
            const width = @min(pair.k, pair.m - start);
            const z = values[t * pair.m + start ..][0..width];
            var max_abs: f32 = 0;
            for (z) |x| max_abs = @max(max_abs, @abs(x));
            const dx = max_abs / 127;
            const scale = panel[64 * pair.m + (group * 64 + row) * 4 ..][0..4];
            if (std.mem.readInt(u32, scale, .little) != @as(u32, @bitCast(dx))) return error.ScaleMismatch;
            stream.update(scale);
            const inverse = if (dx == 0) 0 else 1 / dx;
            for (0..width / 32) |block| {
                const codes = panel[(start + block * 32) * 64 + row * 32 ..][0..32];
                for (codes, z[block * 32 ..][0..32]) |code, x| {
                    const scaled = x * inverse;
                    const floor = @floor(scaled);
                    const low: i32 = @intFromFloat(floor);
                    const round_up = scaled - floor > 0.5 or (scaled - floor == 0.5 and low & 1 != 0);
                    if (code != low + 128 + @as(i32, @intFromBool(round_up))) return error.CodeMismatch;
                }
                stream.update(codes);
            }
        }
    }
    return .{ .gate = digest(gate), .up = digest(up), .product = digest(product), .down = digest(down),
        .w2_pack = std.fmt.bytesToHex(stream.finalResult(), .lower), .central_rows = central };
}
