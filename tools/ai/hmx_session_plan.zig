//! H5.2C's single allowlisted layer-8 graph. The AArch64 sender runs C0's
//! compiler and validator. The Hexagon receiver checks every byte against
//! the negotiated epoch and this specialization, including the C0 digest.
const std = @import("std");
const plan = @import("plan");

pub const m = 7680;
pub const k = 2048;
pub const panel = 512;
pub const w_bytes = (m / 32) * (k * 32 + 256);
pub const x_offset = 128;
pub const y_offsets = [2]u32{ x_offset + panel * k * 4 + 256, x_offset + panel * (k + m) * 4 + 512 };
pub const capacities = [_]u32{ 268431360, 268431360, 252649472, 252706816, 267403264, 162836480, 35655680 };
pub const activation = capacities.len - 1;
pub const Mappings = [capacities.len]plan.Mapping;
pub const Image = extern struct { header: plan.Plan, ops: [2]plan.Op, tensors: [5]plan.TensorView };
const none = std.math.maxInt(u32);
const model_sha = blk: {
    var bytes: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4") catch unreachable;
    break :blk bytes;
};

comptime {
    if (@sizeOf(Image) != 656 or @offsetOf(Image, "ops") != 120 or @offsetOf(Image, "tensors") != 216 or
        @offsetOf(plan.Plan, "digest") != 56 or @import("builtin").cpu.arch.endian() != .little)
        @compileError("H5.2C requires the C0 v1 little endian ABI");
}

pub fn mapping(index: u32, epoch: u64, capacity: u32, writable: bool) plan.Mapping {
    return .{ .handle = index + 1, .generation = epoch, .capacity = capacity, .alignment = 128,
        .rights = if (writable) 3 else 1, .owner = if (writable) 2 else 1, .cache_policy = 1 };
}

fn specification(epoch: u64) Image {
    var image: Image = undefined;
    image.header = .{
        .version = 1, .byte_order = 0x01020304, .byte_len = @sizeOf(Image), .packing_revision = 1,
        .plan_id = 42, .model_sha256 = model_sha, .digest = @splat(0), .required_caps = 3,
        .max_tokens = panel, .op_count = 2, .ops_offset = @offsetOf(Image, "ops"),
        .tensor_count = 5, .tensors_offset = @offsetOf(Image, "tensors"), .scratch_bytes = 0, .alias_count = 0,
    };
    inline for (0..2) |i| {
        image.ops[i] = .{
            .id = 17 + i, .code = 1, .weight = i, .input = 2, .output = 3 + i, .depends_on = none,
            .m = m, .k = k, .n = panel, .last_m = 32, .last_k = k, .last_n = 32,
        };
        image.tensors[i] = .{
            .name_id = 17 + i, .slot = i, .mapping = i, .role = 1, .generation = epoch,
            .offset = if (i == 0) 16 * w_bytes else 0, .extent = w_bytes, .dtype = 2, .rank = 2,
            .shape = .{ m, k }, .strides = .{ k * 32 + 256, 1024 }, .scale_group = k, .scale_offset = k * 32,
            .first_op = i, .last_op = i, .alias_slot = none, .rights = 1,
        };
    }
    inline for (0..3) |i| {
        const width = if (i == 0) k else m;
        image.tensors[2 + i] = .{
            .name_id = 201 + i, .slot = 2 + i, .mapping = activation, .role = if (i == 0) 2 else 4,
            .generation = epoch, .offset = if (i == 0) x_offset else y_offsets[i - 1], .extent = panel * width * 4,
            .dtype = 1, .rank = 2, .shape = .{ panel, width }, .strides = .{ width * 4, 4 },
            .scale_group = 0, .scale_offset = 0, .first_op = if (i == 2) 1 else 0, .last_op = 1,
            .alias_slot = none, .rights = if (i == 0) 1 else 2,
        };
    }
    return image;
}

pub fn compile(session: plan.Session, maps: *const Mappings, dst: *Image) !plan.Validated {
    const spec = specification(session.epoch);
    const bytes = try plan.compile(session, maps, .{
        .plan_id = spec.header.plan_id, .model_sha256 = model_sha, .packing_revision = 1,
        .max_tokens = panel, .ops = &spec.ops, .tensors = &spec.tensors,
    }, std.mem.asBytes(dst));
    return plan.Validated.init(std.heap.smp_allocator, session, maps, bytes);
}

pub fn seal(image: *Image) void {
    image.header.digest = @splat(0);
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(std.mem.asBytes(image), &hash, .{});
    image.header.digest = hash;
}

// Compare fixed-size private snapshots, not borrowed RPC pointers or a
// host-supplied digest in isolation. No variable table walk or allocation.
fn verify(image: *const Image, maps: *const Mappings, epoch: u64) callconv(.c) u32 {
    for (capacities, maps, 0..) |size, *actual, i| {
        const expected = mapping(@intCast(i), epoch, size, i == activation);
        if (!std.mem.eql(u8, std.mem.asBytes(actual), std.mem.asBytes(&expected))) return 1;
    }
    var expected = specification(epoch);
    seal(&expected);
    return @intFromBool(!std.mem.eql(u8, std.mem.asBytes(image), std.mem.asBytes(&expected)));
}

comptime {
    if (@import("builtin").cpu.arch == .hexagon)
        @export(&verify, .{ .name = "home_session_verify", .visibility = .hidden });
}
