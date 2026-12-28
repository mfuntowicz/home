//! Synthetic metadata only. The six projection classes and packed lengths
//! are H5.1 controls, not a reconstruction of a captured model or execution.
const std = @import("std");
const p = @import("../../plan.zig");
const golden = @import("golden.zig");

pub const none: u32 = std.math.maxInt(u32);
pub const model = golden.hex("59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4");
pub const session: p.Session = .{
    .version = 1,
    .byte_order = 0x01020304,
    .capabilities = 3, // packed W8 and synchronous FP32 projection output
    .arch = 75,
    .device_id = 0x3132333435363738,
    .epoch = 0x0102030405060708,
    .session_id = 0x2122232425262728,
    .max_mappings = 8,
    .max_tensors = 512,
    .max_ops = 192,
    .max_tokens = 512,
    .max_position = 32768,
    .max_scratch = 8 << 20,
};

// Mapping slots W, X, Y. Rights bits R=1/W=2; owner host=1/session=2;
// cache maintenance explicit=1/coherent=2. Y includes two 128-byte guards.
pub const mappings = [_]p.Mapping{
    .{ .handle = 0x1112131415161718, .generation = 7, .capacity = 2_105_344, .rights = 1, .alignment = 128, .owner = 1, .cache_policy = 1 },
    .{ .handle = 0x1112131415161719, .generation = 11, .capacity = 1_056_768, .rights = 1, .alignment = 128, .owner = 1, .cache_policy = 1 },
    .{ .handle = 0x111213141516171a, .generation = 13, .capacity = 528_640, .rights = 3, .alignment = 128, .owner = 2, .cache_policy = 2 },
};

pub const Row = struct {
    m: u32,
    k: u32,
    count: u32,
    w_bytes: u32,
    x_bytes: u32,
    y_bytes: u32,
    slab: u32 = 65_792,
    scales: u32 = 65_536,
    last_m: u32 = 32,
    last_k: u32 = 2048,
};

// W[M,K] * X[K,N] -> Y[M,N], logical N=256. K tails are scale-group
// lengths, not K32 tile lengths. A 16-row head gate still packs a full slab.
pub const inventory = [_]Row{
    .{ .m = 7680, .k = 2048, .count = 48, .w_bytes = 15_790_080, .x_bytes = 2_097_152, .y_bytes = 7_864_320 },
    .{ .m = 2048, .k = 7680, .count = 24, .w_bytes = 15_794_176, .x_bytes = 7_864_320, .y_bytes = 2_097_152, .slab = 246_784, .scales = 245_760, .last_k = 1536 },
    .{ .m = 2048, .k = 2048, .count = 35, .w_bytes = 4_210_688, .x_bytes = 2_097_152, .y_bytes = 2_097_152 },
    .{ .m = 6144, .k = 2048, .count = 13, .w_bytes = 12_632_064, .x_bytes = 2_097_152, .y_bytes = 6_291_456 },
    .{ .m = 512, .k = 2048, .count = 22, .w_bytes = 1_052_672, .x_bytes = 2_097_152, .y_bytes = 524_288 },
    .{ .m = 16, .k = 2048, .count = 11, .w_bytes = 65_792, .x_bytes = 2_097_152, .y_bytes = 16_384, .last_m = 16 },
};

pub fn projection(id: u32, w: u32, x: u32, y: u32, row: Row, n: u32, last_n: u32) p.Op {
    return .{
        .id = id,
        .code = 1,
        .weight = w,
        .input = x,
        .output = y,
        .depends_on = none,
        .m = row.m,
        .k = row.k,
        .n = n,
        .last_m = row.last_m,
        .last_k = row.last_k,
        .last_n = last_n,
    };
}

// Inclusive op ordinals describe liveness; references in ops and permitted
// aliases are slot IDs. Packed physical strides advance an M32 slab / K32 tile.
pub fn weight(slot: u32, row: Row, offset: u64, first: u32, last: u32) p.TensorView {
    return .{
        .name_id = 0x201 + slot,
        .slot = slot,
        .mapping = 0,
        .role = 1,
        .generation = 7,
        .offset = offset,
        .extent = row.w_bytes,
        .dtype = 2,
        .rank = 2,
        .shape = .{ row.m, row.k },
        .strides = .{ row.slab, 1024 },
        .scale_group = 2048,
        .scale_offset = row.scales,
        .first_op = first,
        .last_op = last,
        .alias_slot = none,
        .rights = 1,
    };
}

// X and Y are token-major FP32 in physical memory. Role 3 is local scratch:
// no mapping, and only the compiler may replace the unplaced offset sentinel.
pub fn activation(slot: u32, role: u32, n: u32, width: u32, offset: u64, first: u32, last: u32) p.TensorView {
    return .{
        .name_id = 0x201 + slot,
        .slot = slot,
        .role = role,
        .mapping = switch (role) {
            2 => 1,
            3 => none,
            4 => 2,
            else => unreachable,
        },
        .generation = switch (role) {
            2 => 11,
            3 => 0,
            4 => 13,
            else => unreachable,
        },
        .offset = if (role == 3) std.math.maxInt(u64) else offset,
        .extent = @as(u64, n) * width * 4,
        .dtype = 1,
        .rank = 2,
        .shape = .{ n, width },
        .strides = .{ width * 4, 4 },
        .scale_group = 0,
        .scale_offset = 0,
        .first_op = first,
        .last_op = last,
        .alias_slot = none,
        .rights = switch (role) {
            2 => 1,
            3 => 3,
            4 => 2,
            else => unreachable,
        },
    };
}

pub fn draft(operations: []const p.Op, tensors: []const p.TensorView, n: u32) p.Draft {
    return .{
        .plan_id = 0x4142434445464748,
        .model_sha256 = model,
        .packing_revision = 1,
        .max_tokens = n,
        .ops = operations,
        .tensors = tensors,
    };
}

// Two independent K/V projections share one X. The final 129-token panel
// follows a 384-token panel, as in the actual 513-token HMX split.
pub const ops = [_]p.Op{
    projection(0x301, 0, 2, 3, inventory[4], 129, 1),
    projection(0x302, 1, 2, 4, inventory[4], 129, 1),
};
pub const views = [_]p.TensorView{
    weight(0, inventory[4], 0, 0, 0),
    weight(1, inventory[4], 1_052_672, 1, 1),
    activation(2, 2, 129, 2048, 0, 0, 1),
    activation(3, 4, 129, 512, 128, 0, 1),
    activation(4, 4, 129, 512, 264_320, 1, 1),
};
pub const header: p.Plan = .{
    .version = 1,
    .byte_order = 0x01020304,
    .byte_len = 656,
    .packing_revision = 1,
    .plan_id = 0x4142434445464748,
    .model_sha256 = model,
    .digest = golden.hex("a43bbd96c9c4046ef1d370eb14fc2c79c8198b9df0ac49132e5d8de490bc14c2"),
    .required_caps = 3,
    .max_tokens = 129,
    .op_count = 2,
    .ops_offset = 120,
    .tensor_count = 5,
    .tensors_offset = 216,
    .scratch_bytes = 0,
    .alias_count = 0,
};
pub const request: p.Request = .{
    .plan_id = header.plan_id,
    .session_id = session.session_id,
    .epoch = session.epoch,
    .sequence_id = 0x5152535455565758,
    .sequence_no = 24,
    .generation = 17,
    .request_id = 0x6162636465666768,
    .start_position = 384,
    .valid_tokens = 129,
    .cancel_token = 0x7172737475767778,
    .deadline_ns = 0x102030405,
};
pub const completion: p.Completion = .{
    .plan_id = header.plan_id,
    .session_id = session.session_id,
    .epoch = session.epoch,
    .sequence_id = request.sequence_id,
    .sequence_no = 24,
    .generation = 17,
    .request_id = request.request_id,
    .status = 0,
    .failed_op = none,
    .routes = 1,
    .end_position = 513,
    .mapping = 2,
    .finite = 1,
    .output_offset = 128,
    .output_bytes = 528_384,
    .elapsed_ticks = 0x10203040506,
    .macs = 270_532_608,
};
