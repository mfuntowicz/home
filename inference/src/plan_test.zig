//! H5.2C0 portable RED root. No engine backends, model files or SDK imports.
//! v1 API: encode(record, dst) / decode(T, src) operate on one exact record.
//! compile(session, mappings, Draft, dst) returns a borrowed canonical image.
//! Validated.init(allocator, session, mappings, image) independently checks the
//! received image, owns its immutable tables until deinit, and reports logical
//! metrics(valid_tokens). Plan is the fixed header, not a native slice graph.
const std = @import("std");
const testing = std.testing;
const p = @import("plan.zig");
const f = @import("fixtures/h5_plan/graphs.zig");
const golden = @import("fixtures/h5_plan/golden.zig");

test {
    _ = @import("plan_scheduler_test.zig");
}

fn record(value: anytype, comptime bytes: []const u8, comptime alignment: usize, comptime offsets: anytype) !void {
    const T = @TypeOf(value);
    const fields = @typeInfo(T).@"struct".field_names;
    try testing.expectEqual(bytes.len, @sizeOf(T));
    try testing.expectEqual(alignment, @alignOf(T));
    try testing.expectEqual(@typeInfo(@TypeOf(offsets)).@"struct".field_names.len, fields.len);
    inline for (fields) |name| {
        const F = @FieldType(T, name);
        try testing.expect(F == u32 or F == u64 or F == [2]u32 or F == [32]u8);
        try testing.expectEqual(@field(offsets, name), @offsetOf(T, name));
    }

    // Exercise both directions independently, including unaligned byte slices.
    var framed: [bytes.len + 2]u8 align(8) = @splat(0xa5);
    const encoded = framed[1 .. 1 + bytes.len];
    try p.encode(value, encoded);
    try testing.expectEqualSlices(u8, bytes, encoded);
    try testing.expectEqual(0xa5, framed[0]);
    try testing.expectEqual(0xa5, framed[bytes.len + 1]);
    try testing.expectEqualDeep(value, try p.decode(T, bytes));
    try testing.expectEqualDeep(value, try p.decode(T, encoded));
    try testing.expectError(error.InvalidLength, p.decode(T, bytes[0 .. bytes.len - 1]));
    try testing.expectError(error.InvalidLength, p.decode(T, framed[1..]));
    try testing.expectError(error.InvalidLength, p.encode(value, encoded[1..]));
}

test "H5 v1 Session, Mapping and TensorView have fixed offsets and little-endian bytes" {
    try record(f.session, &golden.session, 8, .{
        .version = 0,
        .byte_order = 4,
        .capabilities = 8,
        .arch = 12,
        .device_id = 16,
        .epoch = 24,
        .session_id = 32,
        .max_mappings = 40,
        .max_tensors = 44,
        .max_ops = 48,
        .max_tokens = 52,
        .max_position = 56,
        .max_scratch = 60,
    });
    try record(f.mappings[0], &golden.mapping, 8, .{
        .handle = 0,
        .generation = 8,
        .capacity = 16,
        .rights = 24,
        .alignment = 28,
        .owner = 32,
        .cache_policy = 36,
    });
    try record(f.views[0], &golden.wk, 8, .{
        .name_id = 0,
        .slot = 4,
        .mapping = 8,
        .role = 12,
        .generation = 16,
        .offset = 24,
        .extent = 32,
        .dtype = 40,
        .rank = 44,
        .shape = 48,
        .strides = 56,
        .scale_group = 64,
        .scale_offset = 68,
        .first_op = 72,
        .last_op = 76,
        .alias_slot = 80,
        .rights = 84,
    });
}

test "H5 v1 Plan and Op use offsets, IDs and explicit live tail lengths" {
    try record(f.header, &golden.header, 8, .{
        .version = 0,
        .byte_order = 4,
        .byte_len = 8,
        .packing_revision = 12,
        .plan_id = 16,
        .model_sha256 = 24,
        .digest = 56,
        .required_caps = 88,
        .max_tokens = 92,
        .op_count = 96,
        .ops_offset = 100,
        .tensor_count = 104,
        .tensors_offset = 108,
        .scratch_bytes = 112,
        .alias_count = 116,
    });
    try record(f.ops[0], &golden.op_k, 4, .{
        .id = 0,
        .code = 4,
        .weight = 8,
        .input = 12,
        .output = 16,
        .depends_on = 20,
        .m = 24,
        .k = 28,
        .n = 32,
        .last_m = 36,
        .last_k = 40,
        .last_n = 44,
    });
}

test "H5 v1 Request and Completion bind sequence, deadline, result range and counters" {
    try record(f.request, &golden.request, 8, .{
        .plan_id = 0,
        .session_id = 8,
        .epoch = 16,
        .sequence_id = 24,
        .sequence_no = 32,
        .generation = 40,
        .request_id = 48,
        .start_position = 56,
        .valid_tokens = 60,
        .cancel_token = 64,
        .deadline_ns = 72,
    });
    try record(f.completion, &golden.completion, 8, .{
        .plan_id = 0,
        .session_id = 8,
        .epoch = 16,
        .sequence_id = 24,
        .sequence_no = 32,
        .generation = 40,
        .request_id = 48,
        .status = 56,
        .failed_op = 60,
        .routes = 64,
        .end_position = 68,
        .mapping = 72,
        .finite = 76,
        .output_offset = 80,
        .output_bytes = 88,
        .elapsed_ticks = 96,
        .macs = 104,
    });
}

test "H5 record decoder rejects incompatible peers, invalid mappings and wrapping intervals" {
    var session = golden.session;
    session[0] = 2;
    try testing.expectError(error.UnsupportedVersion, p.decode(p.Session, &session));
    session = golden.session;
    session[4..8].* = .{ 1, 2, 3, 4 };
    try testing.expectError(error.BadByteOrder, p.decode(p.Session, &session));
    var mapping = golden.mapping;
    mapping[28] = 96;
    try testing.expectError(error.Misaligned, p.decode(p.Mapping, &mapping));
    mapping = golden.mapping;
    mapping[36] = 0xff;
    try testing.expectError(error.InvalidMapping, p.decode(p.Mapping, &mapping));
    var req = golden.request;
    std.mem.writeInt(u32, req[56..60], std.math.maxInt(u32) - 128, .little);
    try testing.expectError(error.Overflow, p.decode(p.Request, &req));
    var reply = golden.completion;
    std.mem.writeInt(u64, reply[80..88], std.math.maxInt(u64) - 127, .little);
    try testing.expectError(error.Overflow, p.decode(p.Completion, &reply));
}

test "H5 compiler emits the entire canonical K/V image and registration owns its validated copy" {
    const draft = f.draft(&f.ops, &f.views, 129);
    var dst: [golden.image.len + 2]u8 align(8) = @splat(0xcd);
    try testing.expectError(error.NoSpaceLeft, p.compile(f.session, &f.mappings, draft, dst[0 .. golden.image.len - 1]));
    const image = try p.compile(f.session, &f.mappings, draft, dst[1..]);
    try testing.expectEqualSlices(u8, &golden.image, image);
    try testing.expectEqual(0xcd, dst[0]);
    try testing.expectEqual(0xcd, dst[dst.len - 1]);
    var validated = try p.Validated.init(testing.allocator, f.session, &f.mappings, image);
    defer validated.deinit();
    @memset(&dst, 0);
    try testing.expectEqualDeep(f.header, validated.header);
    try testing.expectEqualSlices(p.Op, &f.ops, validated.ops);
    try testing.expectEqualSlices(p.TensorView, &f.views, validated.tensors);
    try testing.expectEqual(270_532_608, (try validated.metrics(129)).macs);
}

fn register(session: p.Session, mappings: []const p.Mapping, image: []const u8) !void {
    var validated = try p.Validated.init(testing.allocator, session, mappings, image);
    defer validated.deinit();
}

// A fresh valid digest ensures each negative control reaches the structural
// validator instead of passing merely because a checksum caught the edit.
fn seal(image: []u8) void {
    @memset(image[56..88], 0);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(image, &digest, .{});
    @memcpy(image[56..88], &digest);
}

fn rejectSealed(image: []u8, expected: anyerror) !void {
    seal(image);
    try testing.expectError(expected, register(f.session, &f.mappings, image));
}

test "H5 receiver verifies digest coverage, canonical section bounds and checked u32 table arithmetic" {
    // Change semantically legal IDs in the header, op and tensor table, or the digest itself.
    for ([_]usize{ 16, 56, 120, 216 }) |at| {
        var image = golden.image;
        image[at] ^= 0x40;
        try testing.expectError(error.DigestMismatch, register(f.session, &f.mappings, &image));
    }
    const padded = golden.image ++ [_]u8{0};
    try testing.expectError(error.InvalidLength, register(f.session, &f.mappings, &padded));
    try testing.expectError(error.InvalidLength, register(f.session, &f.mappings, golden.image[0..655]));
    try testing.expectError(error.InvalidLength, register(f.session, &f.mappings, golden.image[0..119]));
    for ([_]struct { at: usize, word: u32, err: anyerror }{
        .{ .at = 0, .word = 2, .err = error.UnsupportedVersion },
        .{ .at = 4, .word = 0x04030201, .err = error.BadByteOrder },
        .{ .at = 8, .word = 655, .err = error.InvalidLength },
        .{ .at = 12, .word = 2, .err = error.PackingMismatch },
        .{ .at = 24, .word = 0, .err = error.ModelMismatch },
        .{ .at = 88, .word = 1, .err = error.CapabilityMismatch },
        .{ .at = 96, .word = 0, .err = error.InvalidCount },
        .{ .at = 96, .word = 0x10000002, .err = error.Overflow }, // * 48 wraps to 96
        .{ .at = 100, .word = 112, .err = error.InvalidOffset },
        .{ .at = 100, .word = 0xfffffff8, .err = error.Overflow },
        .{ .at = 104, .word = 0, .err = error.InvalidCount },
        .{ .at = 104, .word = 0x20000005, .err = error.Overflow }, // * 88 wraps to 440
        .{ .at = 108, .word = 208, .err = error.InvalidOffset }, // overlaps last op
        .{ .at = 108, .word = 217, .err = error.Misaligned },
        .{ .at = 116, .word = 1, .err = error.IllegalAlias },
    }) |bad| {
        var image = golden.image;
        std.mem.writeInt(u32, image[bad.at..][0..4], bad.word, .little);
        try rejectSealed(&image, bad.err);
    }
}

fn rejectResources(session: p.Session, mappings: []const p.Mapping, expected: anyerror) !void {
    var dst: [golden.image.len]u8 = undefined;
    try testing.expectError(expected, p.compile(session, mappings, f.draft(&f.ops, &f.views, 129), &dst));
    try testing.expectError(expected, register(session, mappings, &golden.image));
}

test "H5 host and receiver use negotiated limits and actual mapping generations, rights and capacity" {
    var session = f.session;
    session.capabilities = 1;
    try rejectResources(session, &f.mappings, error.CapabilityMismatch);
    inline for (.{ "max_mappings", "max_tensors", "max_ops", "max_tokens" }, .{ 2, 4, 1, 128 }) |field, limit| {
        session = f.session;
        @field(session, field) = limit;
        try rejectResources(session, &f.mappings, error.ResourceLimit);
    }
    var maps = f.mappings;
    maps[0].rights = 3;
    try rejectResources(f.session, &maps, error.MutableWeight);
    maps = f.mappings;
    maps[1].rights = 2;
    try rejectResources(f.session, &maps, error.PermissionDenied);
    maps = f.mappings;
    maps[2].rights = 1;
    try rejectResources(f.session, &maps, error.PermissionDenied);
    maps = f.mappings;
    maps[2].generation += 1;
    try rejectResources(f.session, &maps, error.StaleGeneration);
    maps = f.mappings;
    maps[0].capacity -= 1;
    try rejectResources(f.session, &maps, error.OutOfBounds);
    maps = f.mappings;
    maps[1].alignment = 64;
    try rejectResources(f.session, &maps, error.Misaligned);
    maps = f.mappings;
    maps[2].handle = maps[1].handle;
    try rejectResources(f.session, &maps, error.DuplicateHandle);
}

// Attack the draft and the independently frozen wire image with the same edit.
// Do not use the product encoder to manufacture invalid inbound records.
fn rejectField(comptime T: type, index: usize, comptime field: []const u8, value: @FieldType(T, field), expected: anyerror) !void {
    var ops = f.ops;
    var tensors = f.views;
    if (T == p.Op) {
        @field(ops[index], field) = value;
    } else {
        @field(tensors[index], field) = value;
    }
    var dst: [golden.image.len]u8 = undefined;
    try testing.expectError(expected, p.compile(f.session, &f.mappings, f.draft(&ops, &tensors, 129), &dst));

    var image = golden.image;
    const base: usize = if (T == p.Op) 120 else 216;
    const at = base + index * @sizeOf(T) + @offsetOf(T, field);
    const F = @TypeOf(value);
    if (F == [2]u32) {
        for (value, 0..) |word, i| std.mem.writeInt(u32, image[at + i * 4 ..][0..4], word, .little);
    } else {
        std.mem.writeInt(F, image[at..][0..@sizeOf(F)], value, .little);
    }
    try rejectSealed(&image, expected);
}

test "H5 tensor contracts reject forged bounds, layouts, permissions, lifetimes and overlapping live results" {
    const V = p.TensorView;
    try rejectField(V, 4, "name_id", 0x204, error.DuplicateName);
    try rejectField(V, 4, "slot", 3, error.DuplicateSlot);
    try rejectField(V, 4, "mapping", 3, error.InvalidMapping);
    try rejectField(V, 0, "generation", 6, error.StaleGeneration);
    try rejectField(V, 4, "offset", 264_321, error.Misaligned);
    try rejectField(V, 4, "offset", 264_576, error.OutOfBounds);
    try rejectField(V, 4, "offset", std.math.maxInt(u64) - 127, error.Overflow);
    try rejectField(V, 2, "extent", 1_056_764, error.InvalidExtent);
    try rejectField(V, 3, "dtype", 3, error.UnsupportedDtype);
    try rejectField(V, 2, "rank", 3, error.InvalidShape);
    try rejectField(V, 2, "shape", .{ 2048, 129 }, error.InvalidShape);
    try rejectField(V, 0, "shape", .{ 512, 0 }, error.InvalidShape);
    try rejectField(V, 2, "strides", .{ 4, 516 }, error.InvalidStride);
    try rejectField(V, 0, "strides", .{ 65_536, 1024 }, error.InvalidStride);
    try rejectField(V, 0, "scale_group", 1024, error.InvalidScale);
    try rejectField(V, 0, "scale_offset", 65_664, error.InvalidScale);
    try rejectField(V, 3, "scale_group", 2048, error.InvalidScale);
    try rejectField(V, 2, "last_op", 0, error.InvalidLifetime);
    try rejectField(V, 4, "first_op", 2, error.InvalidLifetime);
    try rejectField(V, 4, "alias_slot", 3, error.IllegalAlias);
    try rejectField(V, 0, "rights", 3, error.MutableWeight);
    try rejectField(V, 3, "rights", 1, error.PermissionDenied);
    try rejectField(V, 4, "offset", 264_192, error.Overlap); // only the last 128 bytes of K
}

test "H5 op graph rejects undefined reads, duplicate writers, forward edges, cycles and bad tails" {
    try rejectField(p.Op, 1, "id", 0x301, error.DuplicateOp);
    try rejectField(p.Op, 0, "code", 2, error.UnsupportedOp);
    try rejectField(p.Op, 1, "input", 5, error.UndefinedRead);
    try rejectField(p.Op, 1, "output", 3, error.DuplicateWriter);
    try rejectField(p.Op, 0, "depends_on", 0x302, error.DependencyOrder);
    try rejectField(p.Op, 0, "m", 0, error.InvalidShape);
    try rejectField(p.Op, 0, "n", 130, error.InvalidShape);
    try rejectField(p.Op, 0, "last_m", 0, error.InvalidTail);
    try rejectField(p.Op, 0, "last_k", 2047, error.InvalidTail);
    try rejectField(p.Op, 0, "last_n", 0, error.InvalidTail);
    try rejectField(p.Op, 0, "last_n", 32, error.InvalidTail);
    var ops = f.ops;
    ops[0].depends_on = 0x302;
    ops[1].depends_on = 0x301;
    var image = golden.image;
    try testing.expectError(error.Cycle, p.compile(f.session, &f.mappings, f.draft(&ops, &f.views, 129), &image));
    image = golden.image;
    std.mem.writeInt(u32, image[140..144], 0x302, .little);
    std.mem.writeInt(u32, image[188..192], 0x301, .little);
    try rejectSealed(&image, error.Cycle);
}

test "H5 view ending exactly at 2^32 is not truncated to zero or accepted one byte out of range" {
    var tensors = f.views;
    var maps = f.mappings;
    maps[2].capacity = @as(u64, 1) << 32;
    tensors[3].offset = maps[2].capacity - 528_384;
    tensors[4].offset = maps[2].capacity - 264_192;
    var dst: [golden.image.len]u8 = undefined;
    const draft = f.draft(&f.ops, &tensors, 129);
    const image = try p.compile(f.session, &maps, draft, &dst);
    var validated = try p.Validated.init(testing.allocator, f.session, &maps, image);
    defer validated.deinit();
    try testing.expectEqual(4_294_703_104, validated.tensors[4].offset);
    maps[2].capacity -= 1;
    try testing.expectError(error.OutOfBounds, register(f.session, &maps, image));
    try testing.expectError(error.OutOfBounds, p.compile(f.session, &maps, draft, &dst));
}

test "H5 compiler accepts all 153 body projections and counts live MACs and logical traffic, not padded tiles" {
    // Independent logical projections, not a claim of full backbone execution.
    // Only metadata is resident: capacities do not allocate 2.5 GB of payload.
    var ops: [153]p.Op = undefined;
    var tensors: [459]p.TensorView = undefined;
    var offsets: [3]u64 = @splat(0);
    var i: u32 = 0;
    for (f.inventory) |row| {
        for (0..row.count) |_| {
            const slot = 3 * i;
            ops[i] = f.projection(i + 1, slot, slot + 1, slot + 2, row, 256, 32);
            tensors[slot] = f.weight(slot, row, offsets[0], i, i);
            tensors[slot + 1] = f.activation(slot + 1, 2, 256, row.k, offsets[1], i, i);
            tensors[slot + 2] = f.activation(slot + 2, 4, 256, row.m, offsets[2], i, 152);
            offsets[0] += row.w_bytes;
            offsets[1] += row.x_bytes;
            offsets[2] += row.y_bytes;
            i += 1;
        }
    }
    var maps = f.mappings;
    for (&maps, offsets) |*mapping, capacity| mapping.capacity = capacity;
    var dst: [120 + 153 * 48 + 459 * 88]u8 = undefined;
    const draft = f.draft(&ops, &tensors, 256);
    const image = try p.compile(f.session, &maps, draft, &dst);
    var validated = try p.Validated.init(testing.allocator, f.session, &maps, image);
    defer validated.deinit();
    const full = try validated.metrics(256);
    try testing.expectEqual(153, full.logical_ops);
    try testing.expectEqual(375_365_042_176, full.macs);
    try testing.expectEqual(1_472_457_472, full.weight_bytes);
    try testing.expectEqual(459_276_288, full.input_bytes);
    try testing.expectEqual(594_722_816, full.output_bytes);
    const tail = try validated.metrics(129);
    try testing.expectEqual(153, tail.logical_ops);
    try testing.expectEqual(189_148_790_784, tail.macs);
    try testing.expectEqual(1_472_457_472, tail.weight_bytes);
    try testing.expectEqual(231_432_192, tail.input_bytes);
    try testing.expectEqual(299_684_544, tail.output_bytes);
    try testing.expectError(error.InvalidTokenCount, validated.metrics(0));
    try testing.expectError(error.InvalidTokenCount, validated.metrics(257));
    ops[48].last_k = 2048; // down: 3 * 2048 + 1536
    try testing.expectError(error.InvalidTail, p.compile(f.session, &maps, draft, &dst));
    ops[48].last_k = 1536;
    ops[152].last_m = 32; // 16-output head gate
    try testing.expectError(error.InvalidTail, p.compile(f.session, &maps, draft, &dst));
}

test "H5 excludes internally consistent off-list shapes, the CPU vocabulary head and wrong model revisions" {
    var dst: [golden.image.len]u8 = undefined;
    for ([_]u32{ 1024, 128000 }) |m| {
        var row = f.inventory[4];
        row.m = m;
        row.w_bytes = m / 32 * 65_792;
        const ops = [_]p.Op{f.projection(1, 0, 1, 2, row, 128, 32)};
        const views = [_]p.TensorView{
            f.weight(0, row, 0, 0, 0),
            f.activation(1, 2, 128, 2048, 0, 0, 0),
            f.activation(2, 4, 128, m, 0, 0, 0),
        };
        var maps = f.mappings;
        for (&maps, views) |*mapping, view| mapping.capacity = view.extent;
        try testing.expectError(error.UnsupportedShape, p.compile(f.session, &maps, f.draft(&ops, &views, 128), &dst));
    }
    var draft = f.draft(&f.ops, &f.views, 129);
    draft.model_sha256[31] ^= 1;
    try testing.expectError(error.ModelMismatch, p.compile(f.session, &f.mappings, draft, &dst));
    draft.model_sha256 = f.model;
    draft.packing_revision = 2;
    try testing.expectError(error.PackingMismatch, p.compile(f.session, &f.mappings, draft, &dst));
}

// Four square projections. Scratch slots 2, 3, 4 live over [0,1], [1,2],
// [2,3] respectively. Only the explicit (4,2) alias is permitted.
const Chain = struct {
    ops: [4]p.Op,
    views: [6]p.TensorView,
    maps: [3]p.Mapping,

    fn init() Chain {
        const row = f.inventory[2];
        var chain: Chain = .{
            .ops = undefined,
            .views = .{
                f.weight(0, row, 0, 0, 3),
                f.activation(1, 2, 128, 2048, 0, 0, 0),
                f.activation(2, 3, 128, 2048, 0, 0, 1),
                f.activation(3, 3, 128, 2048, 0, 1, 2),
                f.activation(4, 3, 128, 2048, 0, 2, 3),
                f.activation(5, 4, 128, 2048, 0, 3, 3),
            },
            .maps = f.mappings,
        };
        chain.maps[0].capacity = row.w_bytes;
        chain.maps[2].capacity = 1 << 20;
        chain.views[4].alias_slot = 2;
        for (&chain.ops, 0..) |*op, index| {
            const i: u32 = @intCast(index);
            op.* = f.projection(i + 1, 0, i + 1, i + 2, row, 128, 32);
            if (i != 0) op.depends_on = i;
        }
        return chain;
    }

    fn compile(self: *const Chain, session: p.Session, dst: []u8) ![]const u8 {
        return p.compile(session, &self.maps, f.draft(&self.ops, &self.views, 128), dst);
    }
};

test "H5 deterministic scratch placement reuses only explicitly dead storage and respects exact-fit grants" {
    var a: [1024]u8 = @splat(0x55);
    var b: [1024]u8 = @splat(0xaa);
    var chain = Chain.init();
    var session = f.session;
    session.max_scratch = 2 << 20;
    const image = try chain.compile(session, &a);
    try testing.expectEqualSlices(u8, image, try chain.compile(session, &b));
    var validated = try p.Validated.init(testing.allocator, session, &chain.maps, image);
    defer validated.deinit();
    try testing.expectEqual(2 << 20, validated.header.scratch_bytes);
    try testing.expectEqual(1, validated.header.alias_count);
    try testing.expectEqual(0, validated.tensors[2].offset);
    try testing.expectEqual(1 << 20, validated.tensors[3].offset);
    try testing.expectEqual(0, validated.tensors[4].offset);
    try testing.expectEqual(2, validated.tensors[4].alias_slot);
    session.max_scratch -= 1;
    try testing.expectError(error.ScratchExhausted, chain.compile(session, &b));
    try testing.expectError(error.ScratchExhausted, register(session, &chain.maps, image));
    chain.views[4].alias_slot = f.none;
    const disjoint = try chain.compile(f.session, &b);
    var separate = try p.Validated.init(testing.allocator, f.session, &chain.maps, disjoint);
    defer separate.deinit();
    try testing.expectEqual(3 << 20, separate.header.scratch_bytes);
    try testing.expectEqual(2 << 20, separate.tensors[4].offset);
}

test "H5 neither a declared lifetime nor a permit can hide a live reader or an undefined intermediate" {
    var dst: [1024]u8 = undefined;
    var chain = Chain.init();
    chain.views[4].alias_slot = 3;
    try testing.expectError(error.IllegalAlias, chain.compile(f.session, &dst));
    chain = Chain.init();
    chain.views[2].last_op = 0;
    try testing.expectError(error.InvalidLifetime, chain.compile(f.session, &dst));
    chain = Chain.init();
    chain.ops[2].depends_on = 1;
    try testing.expectError(error.DependencyOrder, chain.compile(f.session, &dst));
    chain = Chain.init();
    chain.ops[0].input = 6;
    const views = chain.views ++ [_]p.TensorView{f.activation(6, 3, 128, 2048, 0, 0, 0)};
    try testing.expectError(error.UndefinedRead, p.compile(f.session, &chain.maps, f.draft(&chain.ops, &views, 128), &dst));
}

test "H5 receiver recomputes scratch liveness and high water instead of trusting a resealed layout" {
    const chain = Chain.init();
    var image: [840]u8 = undefined;
    const compiled = try chain.compile(f.session, &image);
    try register(f.session, &chain.maps, compiled);
    const slot4 = 120 + 4 * 48 + 4 * 88;
    var forged = image;
    // Redirect both the permit and offset to slot 3, still read at op 2.
    std.mem.writeInt(u32, forged[slot4 + 80 ..][0..4], 3, .little);
    std.mem.writeInt(u64, forged[slot4 + 24 ..][0..8], 1 << 20, .little);
    seal(&forged);
    try testing.expectError(error.IllegalAlias, register(f.session, &chain.maps, &forged));
    // Even non-overlapping lifetimes may not share without a permit.
    forged = image;
    std.mem.writeInt(u32, forged[116..120], 0, .little);
    std.mem.writeInt(u32, forged[slot4 + 80 ..][0..4], f.none, .little);
    seal(&forged);
    try testing.expectError(error.IllegalAlias, register(f.session, &chain.maps, &forged));
    forged = image;
    std.mem.writeInt(u32, forged[112..116], (2 << 20) - 128, .little);
    seal(&forged);
    try testing.expectError(error.InvalidScratch, register(f.session, &chain.maps, &forged));
}

test "H5 writable arena permissions cannot authorize an output to overwrite a still-live input" {
    var maps = f.mappings;
    maps[2].capacity = 1_056_768;
    var views = f.views;
    views[2].mapping = 2;
    views[2].generation = 13;
    var image: [golden.image.len]u8 = undefined;
    try testing.expectError(error.Overlap, p.compile(f.session, &maps, f.draft(&f.ops, &views, 129), &image));
    image = golden.image;
    const input = 216 + 2 * 88;
    std.mem.writeInt(u32, image[input + 8 ..][0..4], 2, .little);
    std.mem.writeInt(u64, image[input + 16 ..][0..8], 13, .little);
    seal(&image);
    try testing.expectError(error.Overlap, register(f.session, &maps, &image));
}
