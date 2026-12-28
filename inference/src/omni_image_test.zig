const std = @import("std");
const gguf = @import("gguf.zig");
const image = @import("hexagon/image.zig");
const model = @import("hexagon/model.zig");
const testing = std.testing;
const io = testing.io;

const gate = "blk.2.attn_gate.weight";
const decoy = "unused.attn_gate.weight";
const q8_bytes = 16 * (2048 / 32) * 34;
const packed_bytes = (2048 / 32) * 576;
const segment_bytes = 64 * 1024; // One portable image page for the miniature gate.

fn putString(w: *std.Io.Writer, value: []const u8) !void {
    try w.writeInt(u64, value.len, .little);
    try w.writeAll(value);
}

pub fn fixture(dir: std.Io.Dir) !gguf.Model {
    var buffer: [256 + 2 * q8_bytes]u8 = undefined;
    var w = std.Io.Writer.fixed(&buffer);
    try w.writeAll("GGUF");
    try w.writeInt(u32, 3, .little);
    try w.writeInt(u64, 2, .little);
    try w.writeInt(u64, 1, .little);
    try putString(&w, "general.architecture");
    try w.writeInt(u32, 8, .little);
    try putString(&w, "lfm3");
    // Same dimensions and type, but only the second name belongs to the graph.
    for ([_][]const u8{ decoy, gate }, 0..) |name, i| {
        try putString(&w, name);
        try w.writeInt(u32, 2, .little);
        try w.writeInt(u64, 2048, .little);
        try w.writeInt(u64, 16, .little);
        try w.writeInt(u32, 8, .little); // GGML_TYPE_Q8_0
        try w.writeInt(u64, i * q8_bytes, .little);
    }
    try w.splatByteAll(0, (32 - w.end % 32) % 32);
    try w.splatByteAll(0, q8_bytes);
    for (0..16 * (2048 / 32)) |block| {
        try w.writeInt(u16, 0x3c00, .little); // f16 scale 1
        try w.splatByteAll(@intCast(1 + block % 8), 16);
        for (0..8) |_| try w.writeAll(&.{ 0xf8, 4 }); // Q8 pair (-8, +4)
    }
    try dir.writeFile(io, .{ .sub_path = "model.gguf", .data = w.buffered() });
    return gguf.Model.load(testing.allocator, io, "model.gguf", .{ .dir = dir });
}

fn path(dir: std.Io.Dir, name: []const u8, buffer: []u8) ![]const u8 {
    var root: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try dir.realPath(io, &root);
    return std.fmt.bufPrint(buffer, "{s}/{s}", .{ root[0..len], name });
}

test "Hexagon stages signed gate tiles straight from GGUF before any offline pack exists" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var file = try fixture(tmp.dir);
    defer file.deinit();
    var direct = try image.Image.fromModel(&file);
    defer direct.deinit();
    try testing.expect(direct.source().ptr == file.mapping.ptr);
    try testing.expectEqualSlices(u32, &.{segment_bytes}, direct.sizes());
    const source = file.findTensor(gate).?.data;
    const binding = direct.lookup(source) orelse return error.MissingGate;
    try testing.expectEqual(0, binding.segment);
    try testing.expectEqual(0, binding.offset);
    try testing.expect(direct.lookup(file.findTensor(decoy).?.data) == null);

    // Reused rpcmem need not be clean. The stage must own exactly its slice.
    var guarded: [128 + segment_bytes + 128]u8 align(128) = @splat(0xa5);
    const staged = guarded[128..][0..segment_bytes];
    try direct.stage(binding.segment, staged);
    try testing.expect(std.mem.allEqual(u8, guarded[0..128], 0xa5));
    try testing.expect(std.mem.allEqual(u8, guarded[128 + segment_bytes ..], 0xa5));
    try testing.expect(std.mem.allEqual(u8, staged[packed_bytes..], 0));

    // Both tiles share a scale line. A word's low half describes the positive
    // peak, its high half the (-8, +4) samples. Odd words hold padded rows.
    for (0..2048 / 32) |k| {
        const pair = staged[k / 2 * 1152 ..][0..1152];
        const scales = pair[k % 2 * 64 ..][0..64];
        const codes = pair[128 + k % 2 * 512 ..][0..512];
        const peak: f16 = @floatFromInt(1 + k % 8);
        for (0..8) |i| {
            const banks = scales[i * 8 ..][0..8];
            const scale: f16 = @bitCast(std.mem.readInt(u16, banks[0..2], .little));
            try testing.expectEqual(-peak / 8, scale);
            try testing.expectEqual(0x3c00, std.mem.readInt(u16, banks[2..4], .little));
            try testing.expectEqual(0, std.mem.readInt(u32, banks[4..8], .little));
        }
        try testing.expectEqual(0, codes[0]);
        try testing.expectEqual(0x00, codes[256]);
        try testing.expectEqual(0xcc, codes[258]);
    }

    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const output = try path(tmp.dir, "model.hmx", &buf);
    try image.write(io, &file, output);
    var offline = try image.Image.open(io, &file, output);
    defer offline.deinit();
    try testing.expectEqualSlices(u32, direct.sizes(), offline.sizes());
    try testing.expectEqual(binding, offline.lookup(source) orelse return error.MissingGate);
    var verified: [segment_bytes]u8 align(128) = @splat(0x5a);
    try offline.stage(binding.segment, &verified);
    try testing.expectEqualSlices(u8, &verified, staged);
}

test "Hexagon staging rejects invalid slots, lengths and GGUF overlap before writing" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var file = try fixture(tmp.dir);
    defer file.deinit();

    // Use writable backing for the alias checks so a regression reports a
    // failed assertion instead of writing to a read-only mmap.
    const prefix = segment_bytes + std.heap.page_size_min;
    var storage: [prefix + 256 + 2 * q8_bytes]u8 align(std.heap.page_size_min) = undefined;
    const copy = storage[prefix..][0..file.mapping.len];
    @memcpy(copy, file.mapping);
    var borrowed = file;
    borrowed.mapping = copy;
    var direct = try image.Image.fromModel(&borrowed);
    defer direct.deinit();
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const output = try path(tmp.dir, "model.hmx", &buf);
    try image.write(io, &borrowed, output);
    var offline = try image.Image.open(io, &borrowed, output);
    defer offline.deinit();

    for ([_]*const image.Image{ &direct, &offline }) |weights| {
        const dst = storage[0..segment_bytes];
        @memset(storage[0..prefix], 0xa5);
        try testing.expectError(error.InvalidShape, weights.stage(weights.sizes().len, dst));
        try testing.expectError(error.InvalidShape, weights.stage(0, dst[0 .. dst.len - 1]));
        try testing.expectError(error.InvalidShape, weights.stage(0, storage[0 .. segment_bytes + 1]));
        try testing.expectError(error.AliasedOutput, weights.stage(0, copy[0..segment_bytes]));
        // Only the padding would overwrite the beginning of the GGUF.
        try testing.expectError(error.AliasedOutput, weights.stage(0, storage[std.heap.page_size_min + 128 ..][0..segment_bytes]));
        try testing.expect(std.mem.allEqual(u8, storage[0..prefix], 0xa5));
        try testing.expectEqualSlices(u8, file.mapping, copy);
    }
}

test "Hexagon offline pack binds only the exact graph tensor in the current GGUF mapping" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var original = try fixture(tmp.dir);
    defer original.deinit();
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const output = try path(tmp.dir, "model.hmx", &buf);
    try image.write(io, &original, output);

    var current = try gguf.Model.load(testing.allocator, io, "model.gguf", .{ .dir = tmp.dir });
    defer current.deinit();
    var sidecar = try image.Image.open(io, &current, output);
    defer sidecar.deinit();
    const source = current.findTensor(gate).?.data;
    const binding = sidecar.lookup(source) orelse return error.MissingGate;
    try testing.expect(sidecar.lookup(original.findTensor(gate).?.data) == null);
    try testing.expect(sidecar.lookup(current.findTensor(decoy).?.data) == null);
    try testing.expect(sidecar.lookup(source[0 .. source.len - 1]) == null);
    try testing.expect(sidecar.lookup(current.mapping[current.mapping.len - q8_bytes - 1 ..][0..q8_bytes]) == null);

    const projection = model.find(16, 2048).?;
    try testing.expectEqual(projection.id, binding.id);
    try testing.expectEqual(packed_bytes, projection.bytes);
    try testing.expectEqualSlices(u32, &.{segment_bytes}, sidecar.sizes());
    try testing.expectEqual(0, binding.segment);
    var segment: [segment_bytes]u8 = undefined;
    try sidecar.stage(binding.segment, &segment);
    try testing.expectEqual(0, segment.len % std.heap.pageSize());
    try testing.expect(segment.len <= 256 * 1024 * 1024);
    try testing.expectEqual(0, binding.offset % 128);
    const start: usize = binding.offset;
    try testing.expect(start + packed_bytes <= segment.len);
    const packed_gate = segment[start..][0..packed_bytes];
    // Decode the first weight of each K tile, including the last one. A
    // binding to the zero decoy, padding or an incorrect stride must not pass.
    for (0..2048 / 32) |k| {
        const pair = packed_gate[k / 2 * 1152 ..];
        const scale: f16 = @bitCast(std.mem.readInt(u16, pair[k % 2 * 64 ..][0..2], .little));
        const code: f32 = @floatFromInt(pair[128 + k % 2 * 512] & 15);
        const expected: f32 = @floatFromInt(1 + k % 8);
        try testing.expectApproxEqAbs(expected, @as(f32, scale) * (code - 8), 0.01);
    }
}

test "Hexagon offline pack creation leaves an existing destination intact" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var file = try fixture(tmp.dir);
    defer file.deinit();
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const output = try path(tmp.dir, "existing.hmx", &buf);
    const sentinel = "previous contents";
    try tmp.dir.writeFile(io, .{ .sub_path = "existing.hmx", .data = sentinel });
    if (image.write(io, &file, output)) |_| {
        return error.OverwriteAccepted;
    } else |_| {}
    const contents = try tmp.dir.readFileAlloc(io, "existing.hmx", testing.allocator, .limited(1024));
    defer testing.allocator.free(contents);
    try testing.expectEqualStrings(sentinel, contents);
}

fn expectRejected(file: *const gguf.Model, sidecar_path: []const u8) !void {
    var sidecar = image.Image.open(io, file, sidecar_path) catch return;
    defer sidecar.deinit();
    return error.InvalidSidecarAccepted;
}

test "Hexagon offline pack rejects old layouts, payload damage, truncation and stale model contents" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var file = try fixture(tmp.dir);
    defer file.deinit();
    var good_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const good = try path(tmp.dir, "model.hmx", &good_buf);
    try image.write(io, &file, good);
    const bytes = try tmp.dir.readFileAlloc(io, "model.hmx", testing.allocator, .unlimited);
    defer testing.allocator.free(bytes);
    try testing.expect(std.mem.startsWith(u8, bytes, "LFM3HMX2"));
    // Locate the actual matrix without assuming a header size or file format.
    const start = blk: {
        var sidecar = try image.Image.open(io, &file, good);
        defer sidecar.deinit();
        const binding = sidecar.lookup(file.findTensor(gate).?.data) orelse return error.MissingGate;
        var segment: [segment_bytes]u8 = undefined;
        try sidecar.stage(binding.segment, &segment);
        const matrix = segment[binding.offset..][0..packed_bytes];
        break :blk std.mem.find(u8, bytes, matrix) orelse return error.MissingPayload;
    };
    var bad_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const bad = try path(tmp.dir, "damaged.hmx", &bad_buf);
    // The old layout has identical lengths. Reject its signature even when
    // both digests and every other directory byte are valid.
    @memcpy(bytes[0..8], "LFM3HMX1");
    try tmp.dir.writeFile(io, .{ .sub_path = "damaged.hmx", .data = bytes });
    try testing.expectError(error.FileMismatch, image.Image.open(io, &file, bad));
    @memcpy(bytes[0..8], "LFM3HMX2");
    try tmp.dir.writeFile(io, .{ .sub_path = "damaged.hmx", .data = bytes[0 .. start + packed_bytes - 1] });
    try expectRejected(&file, bad);
    bytes[start + packed_bytes / 2 + 128] ^= 1;
    try tmp.dir.writeFile(io, .{ .sub_path = "damaged.hmx", .data = bytes });
    try expectRejected(&file, bad);

    // Preserve every descriptor and the file size. Never edit a live mapping.
    const changed = try testing.allocator.dupe(u8, file.mapping);
    defer testing.allocator.free(changed);
    changed[changed.len - 1] ^= 1;
    try tmp.dir.writeFile(io, .{ .sub_path = "changed.gguf", .data = changed });
    var other = try gguf.Model.load(testing.allocator, io, "changed.gguf", .{ .dir = tmp.dir });
    defer other.deinit();
    try expectRejected(&other, good);
}
