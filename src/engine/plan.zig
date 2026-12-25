//! Portable v1 synchronous W8 / FP32 projection plans. The scheduler models
//! ownership and publication, not a device: the caller supplies each result.
const std = @import("std");
const Allocator = std.mem.Allocator;

const version = 1;
const byte_order = 0x01020304;
const packing_revision = 1;
const required_caps = 1 | 2; // Packed W8, synchronous FP32 output.
const projection = 1;
const none: u32 = std.math.maxInt(u32);
const model_sha256 = blk: {
    var bytes: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, "59118f661eaacb93d204723d76355b53347f0940b508c11412f6290fd49158d4") catch @compileError("invalid Q8_0 model digest");
    break :blk bytes;
};

// Local ceilings are independent of (possibly smaller) negotiated grants.
const mapping_limit = 8;
const tensor_limit = 512;
const op_limit = 192;
const scratch_limit = 8 << 20;
const context_limit = 32768;
const panel_size = 512;
const min_tokens = 128;
const alignment = 128;
const tile = 32;
const group = 2048;
const fp32_bytes = @sizeOf(f32);

const role_weight = 1;
const role_input = 2;
const role_scratch = 3;
const role_result = 4;
const dtype_fp32 = 1;
const dtype_w8 = 2;
const read_right = 1;
const write_right = 2;

pub const Error = error{
    InvalidLength,
    NoSpaceLeft,
    UnsupportedVersion,
    BadByteOrder,
    PackingMismatch,
    ModelMismatch,
    DigestMismatch,
    CapabilityMismatch,
    InvalidCount,
    InvalidOffset,
    ResourceLimit,
    Overflow,
    Misaligned,
    InvalidMapping,
    DuplicateHandle,
    StaleGeneration,
    PermissionDenied,
    MutableWeight,
    OutOfBounds,
    Overlap,
    DuplicateName,
    DuplicateSlot,
    InvalidExtent,
    UnsupportedDtype,
    UnsupportedShape,
    InvalidShape,
    InvalidStride,
    InvalidScale,
    InvalidLifetime,
    IllegalAlias,
    InvalidScratch,
    ScratchExhausted,
    DuplicateOp,
    UnsupportedOp,
    UndefinedRead,
    DuplicateWriter,
    DependencyOrder,
    Cycle,
    InvalidTail,
    InvalidTokenCount,
    InvalidState,
    AlreadyDone,
    StaleCancellation,
    DeadlineExceeded,
    RequestMismatch,
    PositionConflict,
    DuplicateSequence,
    SequenceGap,
    DuplicateRequest,
    BindingMismatch,
    Busy,
    StaleCompletion,
    ExecutionFailed,
    NonFinite,
    CompletionMismatch,
};

// Only the following seven records cross the wire. The layout also defines
// byte offsets for the codec, but no host memory representation is transmitted.
pub const Session = extern struct {
    version: u32,
    byte_order: u32,
    capabilities: u32,
    arch: u32,
    device_id: u64 align(8),
    epoch: u64,
    session_id: u64,
    max_mappings: u32,
    max_tensors: u32,
    max_ops: u32,
    max_tokens: u32,
    max_position: u32,
    max_scratch: u32,
};

pub const Mapping = extern struct {
    handle: u64 align(8),
    generation: u64,
    capacity: u64,
    rights: u32,
    alignment: u32,
    owner: u32,
    cache_policy: u32,
};

pub const TensorView = extern struct {
    name_id: u32,
    slot: u32,
    mapping: u32,
    role: u32,
    generation: u64 align(8),
    offset: u64,
    extent: u64,
    dtype: u32,
    rank: u32,
    shape: [2]u32,
    strides: [2]u32,
    scale_group: u32,
    scale_offset: u32,
    first_op: u32,
    last_op: u32,
    alias_slot: u32,
    rights: u32,
};

pub const Op = extern struct {
    id: u32,
    code: u32,
    weight: u32,
    input: u32,
    output: u32,
    depends_on: u32,
    m: u32,
    k: u32,
    n: u32,
    last_m: u32,
    last_k: u32,
    last_n: u32,
};

pub const Plan = extern struct {
    version: u32,
    byte_order: u32,
    byte_len: u32,
    packing_revision: u32,
    plan_id: u64 align(8),
    model_sha256: [32]u8,
    digest: [32]u8,
    required_caps: u32,
    max_tokens: u32,
    op_count: u32,
    ops_offset: u32,
    tensor_count: u32,
    tensors_offset: u32,
    scratch_bytes: u32,
    alias_count: u32,
};

pub const Request = extern struct {
    plan_id: u64 align(8),
    session_id: u64,
    epoch: u64,
    sequence_id: u64,
    sequence_no: u64,
    generation: u64,
    request_id: u64,
    start_position: u32,
    valid_tokens: u32,
    cancel_token: u64,
    deadline_ns: u64,
};

pub const Completion = extern struct {
    plan_id: u64 align(8),
    session_id: u64,
    epoch: u64,
    sequence_id: u64,
    sequence_no: u64,
    generation: u64,
    request_id: u64,
    status: u32,
    failed_op: u32,
    routes: u32,
    end_position: u32,
    mapping: u32,
    finite: u32,
    output_offset: u64,
    output_bytes: u64,
    elapsed_ticks: u64,
    macs: u64,
};

fn assertLayout(comptime T: type, comptime size: usize, comptime alignment_bytes: usize) void {
    if (@sizeOf(T) != size or @alignOf(T) != alignment_bytes) @compileError("invalid ABI: " ++ @typeName(T));
    var offset: usize = 0;
    for (@typeInfo(T).@"struct".field_names) |name| {
        const F = @FieldType(T, name);
        if (F != u32 and F != u64 and F != [2]u32 and F != [32]u8) @compileError("non-wire field: " ++ name);
        if (@offsetOf(T, name) != offset) @compileError("unexpected field offset: " ++ name);
        offset += @sizeOf(F);
    }
    if (offset != size) @compileError("unexpected trailing padding: " ++ @typeName(T));
}

comptime {
    assertLayout(Session, 64, 8);
    assertLayout(Mapping, 40, 8);
    assertLayout(TensorView, 88, 8);
    assertLayout(Op, 48, 4);
    assertLayout(Plan, 120, 8);
    assertLayout(Request, 80, 8);
    assertLayout(Completion, 112, 8);
}

fn writeFields(value: anytype, bytes: []u8) void {
    const T = @TypeOf(value);
    inline for (@typeInfo(T).@"struct".field_names) |name| {
        const F = @FieldType(T, name);
        const dst = bytes[@offsetOf(T, name)..][0..@sizeOf(F)];
        const field = @field(value, name);
        if (F == [32]u8) {
            dst.* = field;
        } else if (F == [2]u32) {
            inline for (0..2) |i| std.mem.writeInt(u32, dst[4 * i ..][0..4], field[i], .little);
        } else {
            std.mem.writeInt(F, dst, field, .little);
        }
    }
}

fn readFields(comptime T: type, bytes: []const u8) T {
    var value: T = undefined;
    inline for (@typeInfo(T).@"struct".field_names) |name| {
        const F = @FieldType(T, name);
        const src = bytes[@offsetOf(T, name)..][0..@sizeOf(F)];
        if (F == [32]u8) {
            @field(value, name) = src.*;
        } else if (F == [2]u32) {
            inline for (0..2) |i| @field(value, name)[i] = std.mem.readInt(u32, src[4 * i ..][0..4], .little);
        } else {
            @field(value, name) = std.mem.readInt(F, src, .little);
        }
    }
    return value;
}

pub fn encode(value: anytype, dst: []u8) Error!void {
    if (dst.len != @sizeOf(@TypeOf(value))) return error.InvalidLength;
    try checkRecord(value);
    writeFields(value, dst);
}

pub fn decode(comptime T: type, src: []const u8) Error!T {
    if (src.len != @sizeOf(T)) return error.InvalidLength;
    const value = readFields(T, src);
    try checkRecord(value);
    return value;
}

fn checkRecord(value: anytype) Error!void {
    const T = @TypeOf(value);
    if (T == Session) {
        try checkSession(value);
    } else if (T == Mapping) {
        try checkMapping(value);
    } else if (T == TensorView) {
        try checkView(value, .wire);
    } else if (T == Op) {
        try checkOp(value, value.n);
    } else if (T == Plan) {
        try checkHeader(value);
    } else if (T == Request) {
        try checkRequest(value);
    } else if (T == Completion) {
        _ = try std.math.add(u64, value.output_offset, value.output_bytes);
        if (value.finite > 1 or value.end_position > context_limit) return error.CompletionMismatch;
        if (value.status == 0) {
            if (value.failed_op != none or value.routes != projection or value.mapping >= mapping_limit or
                value.output_bytes == 0 or value.output_bytes % fp32_bytes != 0) return error.CompletionMismatch;
            if (value.output_offset % alignment != 0) return error.Misaligned;
        }
    } else {
        @compileError("not a v1 record: " ++ @typeName(T));
    }
}

fn checkProtocol(record: anytype) Error!void {
    if (record.version != version) return error.UnsupportedVersion;
    if (record.byte_order != byte_order) return error.BadByteOrder;
}

fn checkSession(session: Session) Error!void {
    try checkProtocol(session);
    if (session.arch < 73 or session.capabilities & required_caps != required_caps or
        session.device_id == 0 or session.session_id == 0 or session.epoch == 0) return error.CapabilityMismatch;
    if (session.max_mappings == 0 or session.max_tensors == 0 or session.max_ops == 0 or
        session.max_tokens == 0 or session.max_position == 0) return error.ResourceLimit;
}

fn checkMapping(mapping: Mapping) Error!void {
    if (mapping.alignment < alignment or !std.math.isPowerOfTwo(mapping.alignment)) return error.Misaligned;
    if (mapping.handle == 0 or mapping.generation == 0 or mapping.capacity == 0 or
        mapping.rights == 0 or mapping.rights > (read_right | write_right) or
        (mapping.owner != 1 and mapping.owner != 2) or
        (mapping.cache_policy != 1 and mapping.cache_policy != 2)) return error.InvalidMapping;
}

fn tableEnd(comptime T: type, offset: u32, count: u32) Error!u32 {
    return std.math.add(u32, offset, try std.math.mul(u32, count, @sizeOf(T)));
}

fn checkHeader(header: Plan) Error!void {
    try checkProtocol(header);
    if (header.packing_revision != packing_revision) return error.PackingMismatch;
    if (!std.mem.eql(u8, &header.model_sha256, &model_sha256)) return error.ModelMismatch;
    if (header.required_caps != required_caps) return error.CapabilityMismatch;
    if (header.plan_id == 0) return error.BindingMismatch;
    if (header.op_count == 0 or header.tensor_count == 0) return error.InvalidCount;
    // Check in the wire's u32 domain before using counts as allocation sizes.
    const ops_end = try tableEnd(Op, header.ops_offset, header.op_count);
    const views_end = try tableEnd(TensorView, header.tensors_offset, header.tensor_count);
    if (header.ops_offset % @alignOf(Op) != 0 or header.tensors_offset % @alignOf(TensorView) != 0) return error.Misaligned;
    if (header.ops_offset != @sizeOf(Plan) or header.tensors_offset != ops_end) return error.InvalidOffset;
    if (header.byte_len != views_end) return error.InvalidLength;
    if (header.op_count > op_limit or header.tensor_count > tensor_limit or header.max_tokens > panel_size) return error.ResourceLimit;
    if (header.max_tokens == 0) return error.InvalidTokenCount;
    if (header.max_tokens < min_tokens) return error.UnsupportedShape;
}

fn checkResources(session: Session, mappings: []const Mapping, header: Plan) Error!void {
    try checkSession(session);
    if (mappings.len == 0) return error.InvalidMapping;
    if (mappings.len > @min(mapping_limit, session.max_mappings) or header.op_count > session.max_ops or
        header.tensor_count > session.max_tensors or header.max_tokens > session.max_tokens or
        header.max_tokens > session.max_position) return error.ResourceLimit;
    for (mappings, 0..) |mapping, i| {
        try checkMapping(mapping);
        for (mappings[0..i]) |earlier| {
            if (earlier.handle == mapping.handle) return error.DuplicateHandle;
        }
    }
}

fn checkWeightShape(m: u32, k: u32) Error!void {
    if (m == 0 or k == 0) return error.InvalidShape;
    const allowed = switch (k) {
        2048 => m == 7680 or m == 2048 or m == 6144 or m == 512 or m == 16,
        7680 => m == 2048,
        else => false,
    };
    if (!allowed) return error.UnsupportedShape;
}

fn tail(n: u32, block: u32) u32 {
    return (n - 1) % block + 1;
}

fn checkOp(op: Op, n: u32) Error!void {
    if (op.code != projection) return error.UnsupportedOp;
    if (op.id == none) return error.BindingMismatch;
    if (op.n != n or n == 0) return error.InvalidShape;
    try checkWeightShape(op.m, op.k);
    if (n < min_tokens or n > panel_size) return error.UnsupportedShape;
    if (op.last_m != tail(op.m, tile) or op.last_k != tail(op.k, group) or
        op.last_n != tail(n, tile)) return error.InvalidTail;
}

const Source = enum { draft, wire };

fn checkView(view: TensorView, source: Source) Error!void {
    if (view.slot == none) return error.BindingMismatch;
    if (view.rank != 2 or view.shape[0] == 0 or view.shape[1] == 0) return error.InvalidShape;
    if (view.first_op > view.last_op or view.last_op >= op_limit) return error.InvalidLifetime;
    const rights: u32 = switch (view.role) {
        role_weight, role_input => read_right,
        role_scratch => read_right | write_right,
        role_result => write_right,
        else => return error.PermissionDenied,
    };
    if (view.role == role_weight and view.rights & write_right != 0) return error.MutableWeight;
    if (view.rights != rights) return error.PermissionDenied;
    if (view.role == role_scratch) {
        if (view.mapping != none or view.generation != 0) return error.InvalidMapping;
        if (view.alias_slot == view.slot) return error.IllegalAlias;
    } else {
        if (view.alias_slot != none) return error.IllegalAlias;
        if (view.mapping >= mapping_limit or view.generation == 0) return error.InvalidMapping;
    }
    if (source == .draft and view.role == role_scratch) {
        if (view.offset != std.math.maxInt(u64)) return error.InvalidScratch;
    } else {
        _ = try std.math.add(u64, view.offset, view.extent);
        if (view.offset % alignment != 0) return error.Misaligned;
    }

    const rows = view.shape[0];
    const width = view.shape[1];
    if (view.role == role_weight) {
        if (view.dtype != dtype_w8) return error.UnsupportedDtype;
        try checkWeightShape(rows, width);
        // Each M32 slab holds all K32 code tiles, then one scale and
        // correction word per lane per K2048 group, including partials.
        const codes = width * tile;
        const groups = (width + group - 1) / group;
        const slab = codes + groups * 2 * tile * @sizeOf(u32);
        if (view.scale_group != group or view.scale_offset != codes) return error.InvalidScale;
        if (view.strides[0] != slab or view.strides[1] != tile * tile) return error.InvalidStride;
        if (view.extent != (rows + tile - 1) / tile * slab) return error.InvalidExtent;
    } else {
        if (view.dtype != dtype_fp32) return error.UnsupportedDtype;
        if (rows < min_tokens or rows > panel_size) return error.InvalidShape;
        switch (width) {
            2048, 7680 => {},
            16, 512, 6144 => if (view.role != role_result) return error.InvalidShape,
            else => return error.InvalidShape,
        }
        if (view.scale_group != 0 or view.scale_offset != 0) return error.InvalidScale;
        if (view.strides[0] != width * fp32_bytes or view.strides[1] != fp32_bytes) return error.InvalidStride;
        if (view.extent != rows * view.strides[0]) return error.InvalidExtent;
    }
}

fn checkBinding(view: TensorView, mappings: []const Mapping) Error!void {
    if (view.mapping >= mappings.len) return error.InvalidMapping;
    const mapping = mappings[view.mapping];
    if (view.generation != mapping.generation) return error.StaleGeneration;
    if (view.role == role_weight and mapping.rights & write_right != 0) return error.MutableWeight;
    if (view.rights & mapping.rights != view.rights) return error.PermissionDenied;
    // checkView has already excluded wrapping ranges.
    if (view.offset + view.extent > mapping.capacity) return error.OutOfBounds;
}

fn checkViews(tensors: []const TensorView, mappings: []const Mapping, source: Source) Error!void {
    for (tensors, 0..) |view, i| {
        try checkView(view, source);
        if (view.role != role_scratch) try checkBinding(view, mappings);
        for (tensors[0..i]) |*other| {
            if (other.name_id == view.name_id) return error.DuplicateName;
            if (other.slot == view.slot) return error.DuplicateSlot;
            // Only local scratch admits explicit storage reuse. Shared reads
            // of a mapped tensor use the same slot, not a second descriptor.
            if (view.role != role_scratch and view.mapping == other.mapping and
                view.offset < other.offset + other.extent and other.offset < view.offset + view.extent) return error.Overlap;
        }
    }
}

fn checkDependencies(ops: []const Op, n: u32) Error!void {
    var parent: [op_limit]u32 = undefined;
    var forward = false;
    for (ops, 0..) |op, i| {
        try checkOp(op, n);
        for (ops[0..i]) |*other| {
            if (op.id == other.id) return error.DuplicateOp;
        }
        parent[i] = none;
        if (op.depends_on == none) continue;
        for (ops, 0..) |*other, j| {
            if (op.depends_on != other.id) continue;
            parent[i] = @intCast(j);
            if (j >= i) forward = true;
            break;
        } else return error.DependencyOrder;
    }
    if (!forward) return;
    // Each op has at most one parent. A walk of op_count edges without a
    // root proves a cycle; distinguish it from a merely unsorted DAG.
    for (0..ops.len) |i| {
        var at: u32 = @intCast(i);
        for (0..ops.len) |_| {
            at = parent[at];
            if (at == none) break;
        } else return error.Cycle;
    }
    return error.DependencyOrder;
}

fn slotIndex(tensors: []const TensorView, slot: u32) ?u32 {
    for (tensors, 0..) |*view, i| {
        if (view.slot == slot) return @intCast(i);
    }
    return null;
}

pub const Metrics = struct {
    logical_ops: u32 = 0,
    macs: u64 = 0,
    weight_bytes: u64 = 0,
    input_bytes: u64 = 0,
    output_bytes: u64 = 0,
};

const Summary = struct {
    // Resolved table indices, in dispatch order. Slots need not be dense.
    outputs: [op_limit]u32 = undefined,
    per_token: Metrics = .{},
    result_mapping: u32 = none,
    result_start: u64 = std.math.maxInt(u64),
    result_end: u64 = 0,
    last_stride: u32 = 0,
    result_bytes: u64 = 0,

    fn addResult(self: *Summary, view: TensorView) Error!void {
        // v1 Completion describes one mapping, including any gaps between
        // outputs. Nonoverlapping full extents fix the order for every tail.
        if (self.result_mapping != none and view.mapping != self.result_mapping) return error.BindingMismatch;
        self.result_mapping = view.mapping;
        self.result_start = @min(self.result_start, view.offset);
        const end = view.offset + view.extent;
        if (end > self.result_end) {
            self.result_end = end;
            self.last_stride = view.strides[0];
        }
        self.result_bytes += view.extent;
    }
};

const Lifetime = struct {
    first: u32 = none,
    last: u32 = 0,
    offset: u32 = 0,

    fn touch(self: *Lifetime, ordinal: u32) void {
        self.first = @min(self.first, ordinal);
        self.last = ordinal;
    }
};

// Temporary planning state. The compiler never mutates the draft; registration
// derives the same facts from the received graph without trusting its permits,
// lifetime annotations, physical scratch offsets or aggregate counters.
const Graph = struct {
    lives: [tensor_limit]Lifetime = undefined,
    summary: Summary = .{},
    scratch_bytes: u32 = 0,
    alias_count: u32 = 0,

    fn analyze(self: *Graph, header: Plan, ops: []const Op, tensors: []const TensorView, mappings: []const Mapping, grant: u32, source: Source) Error!void {
        try checkDependencies(ops, header.max_tokens);
        try checkViews(tensors, mappings, source);
        @memset(self.lives[0..tensors.len], .{});
        for (ops, 0..) |op, index| {
            const i: u32 = @intCast(index);
            const w = slotIndex(tensors, op.weight) orelse return error.UndefinedRead;
            const x = slotIndex(tensors, op.input) orelse return error.UndefinedRead;
            const y = slotIndex(tensors, op.output) orelse return error.BindingMismatch;
            const weight = &tensors[w];
            const input = &tensors[x];
            const output = &tensors[y];
            if (weight.role != role_weight) return error.UndefinedRead;
            switch (input.role) {
                role_input => {},
                role_scratch => {
                    const producer = self.lives[x].first;
                    if (producer == none) return error.UndefinedRead;
                    if (op.depends_on != ops[producer].id) return error.DependencyOrder;
                },
                else => return error.UndefinedRead,
            }
            if (output.role != role_scratch and output.role != role_result) return error.PermissionDenied;
            if (self.lives[y].first != none) return error.DuplicateWriter;
            if (weight.shape[0] != op.m or weight.shape[1] != op.k or input.shape[0] != op.n or
                input.shape[1] != op.k or output.shape[0] != op.n or output.shape[1] != op.m) return error.InvalidShape;
            self.lives[w].touch(i);
            self.lives[x].touch(i);
            self.lives[y].touch(i);
            if (output.role == role_result) {
                self.lives[y].last = header.op_count - 1; // held until publication
                try self.summary.addResult(output.*);
            }
            self.summary.outputs[i] = y;
            // At most 192 projections, each at most 7680 x 7680 x 512.
            // Count real rows and columns, but the complete packed W slabs.
            const totals = &self.summary.per_token;
            totals.logical_ops += 1;
            totals.macs += @as(u64, op.m) * op.k;
            totals.weight_bytes += weight.extent;
            totals.input_bytes += input.strides[0];
            totals.output_bytes += output.strides[0];
        }
        for (tensors, 0..) |*view, i| {
            const life = self.lives[i];
            if (life.first != view.first_op or life.last != view.last_op) return error.InvalidLifetime;
        }
        if (self.summary.result_mapping == none) return error.BindingMismatch;
        try self.placeScratch(tensors, @min(grant, scratch_limit), source);
        if (source == .wire) {
            if (header.alias_count != self.alias_count) return error.IllegalAlias;
            if (header.scratch_bytes != self.scratch_bytes) return error.InvalidScratch;
        }
    }

    fn placeScratch(self: *Graph, tensors: []const TensorView, grant: u32, source: Source) Error!void {
        const outputs = self.summary.outputs[0..self.summary.per_token.logical_ops];
        for (outputs, 0..) |y, i| {
            const view = &tensors[y];
            if (view.role != role_scratch) continue;
            const life = &self.lives[y];
            if (view.alias_slot == none) {
                // The high water is bounded by the local grant, so rounding
                // it up by at most alignment - 1 cannot overflow u32.
                life.offset = std.mem.alignForward(u32, self.scratch_bytes, alignment);
                const end = try std.math.add(u64, life.offset, view.extent);
                if (end > grant) return error.ScratchExhausted;
                self.scratch_bytes = @intCast(end);
            } else {
                const old = slotIndex(tensors, view.alias_slot) orelse return error.IllegalAlias;
                if (tensors[old].role != role_scratch or self.lives[old].last >= life.first or
                    tensors[old].extent < view.extent) return error.IllegalAlias;
                life.offset = self.lives[old].offset;
                // A permit for an old occupant cannot evict a newer reader
                // of that storage. Reuse always starts at the same base.
                for (outputs[0..i]) |prior| {
                    if (tensors[prior].role == role_scratch and self.lives[prior].offset == life.offset and
                        self.lives[prior].last >= life.first) return error.IllegalAlias;
                }
                self.alias_count += 1;
            }
            if (source == .wire and view.offset != life.offset) return error.IllegalAlias;
        }
    }
};

pub const Draft = struct {
    plan_id: u64,
    model_sha256: [32]u8,
    packing_revision: u32,
    max_tokens: u32,
    ops: []const Op,
    tensors: []const TensorView,
};

const digest_offset = @offsetOf(Plan, "digest");

fn imageDigest(image: []const u8) [32]u8 {
    const zeros: [32]u8 = @splat(0);
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(image[0..digest_offset]);
    hash.update(&zeros);
    hash.update(image[digest_offset + zeros.len ..]);
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    return digest;
}

/// Returns a canonical image borrowing dst. No destination byte is changed
/// until the graph, physical bindings and scratch layout have all passed.
pub fn compile(session: Session, mappings: []const Mapping, draft: Draft, dst: []u8) Error![]const u8 {
    if (draft.ops.len > op_limit or draft.tensors.len > tensor_limit) return error.ResourceLimit;
    const op_count: u32 = @intCast(draft.ops.len);
    const tensor_count: u32 = @intCast(draft.tensors.len);
    const tensors_offset = try tableEnd(Op, @sizeOf(Plan), op_count);
    var header: Plan = .{
        .version = version,
        .byte_order = byte_order,
        .byte_len = try tableEnd(TensorView, tensors_offset, tensor_count),
        .packing_revision = draft.packing_revision,
        .plan_id = draft.plan_id,
        .model_sha256 = draft.model_sha256,
        .digest = @splat(0),
        .required_caps = required_caps,
        .max_tokens = draft.max_tokens,
        .op_count = op_count,
        .ops_offset = @sizeOf(Plan),
        .tensor_count = tensor_count,
        .tensors_offset = tensors_offset,
        .scratch_bytes = 0,
        .alias_count = 0,
    };
    try checkHeader(header);
    try checkResources(session, mappings, header);
    if (dst.len < header.byte_len) return error.NoSpaceLeft;
    var graph: Graph = .{};
    try graph.analyze(header, draft.ops, draft.tensors, mappings, session.max_scratch, .draft);
    header.scratch_bytes = graph.scratch_bytes;
    header.alias_count = graph.alias_count;
    const image = dst[0..header.byte_len];
    writeFields(header, image);
    for (draft.ops, 0..) |op, i| writeFields(op, image[header.ops_offset + i * @sizeOf(Op) ..]);
    for (draft.tensors, 0..) |view, i| {
        var placed = view;
        if (view.role == role_scratch) placed.offset = graph.lives[i].offset;
        writeFields(placed, image[header.tensors_offset + i * @sizeOf(TensorView) ..]);
    }
    image[digest_offset..][0..32].* = imageDigest(image);
    return image;
}

fn readTable(comptime T: type, allocator: Allocator, image: []const u8, offset: u32, count: u32) Allocator.Error![]const T {
    const table = try allocator.alloc(T, count);
    for (table, 0..) |*entry, i| entry.* = readFields(T, image[offset + i * @sizeOf(T) ..]);
    return table;
}

/// Owns the registration, including the mapping identities. Input bytes and
/// mapping descriptors are borrowed only during init. Do not copy an owner.
pub const Validated = struct {
    allocator: Allocator,
    session: Session,
    mappings: []const Mapping,
    header: Plan,
    ops: []const Op,
    tensors: []const TensorView,
    summary: Summary,

    pub fn init(allocator: Allocator, session: Session, mappings: []const Mapping, image: []const u8) (Allocator.Error || Error)!Validated {
        if (image.len < @sizeOf(Plan)) return error.InvalidLength;
        const header = try decode(Plan, image[0..@sizeOf(Plan)]);
        if (image.len != header.byte_len) return error.InvalidLength;
        try checkResources(session, mappings, header);
        const digest = imageDigest(image);
        if (!std.mem.eql(u8, &header.digest, &digest)) return error.DigestMismatch;

        const owned = try allocator.dupe(Mapping, mappings);
        errdefer allocator.free(owned);
        const ops = try readTable(Op, allocator, image, header.ops_offset, header.op_count);
        errdefer allocator.free(ops);
        const tensors = try readTable(TensorView, allocator, image, header.tensors_offset, header.tensor_count);
        errdefer allocator.free(tensors);
        var graph: Graph = .{};
        try graph.analyze(header, ops, tensors, owned, session.max_scratch, .wire);
        return .{
            .allocator = allocator,
            .session = session,
            .mappings = owned,
            .header = header,
            .ops = ops,
            .tensors = tensors,
            .summary = graph.summary,
        };
    }

    pub fn deinit(self: *Validated) void {
        self.allocator.free(self.tensors);
        self.allocator.free(self.ops);
        self.allocator.free(self.mappings);
        self.* = undefined;
    }

    pub fn metrics(self: *const Validated, valid_tokens: u32) Error!Metrics {
        if (valid_tokens == 0 or valid_tokens > self.header.max_tokens) return error.InvalidTokenCount;
        var totals = self.summary.per_token;
        totals.macs *= valid_tokens;
        totals.input_bytes *= valid_tokens;
        totals.output_bytes *= valid_tokens;
        return totals;
    }

    fn checkLiveMappings(self: *const Validated, mappings: []const Mapping) Error!void {
        if (mappings.len != self.mappings.len) return error.BindingMismatch;
        for (self.mappings, mappings, 0..) |expected, live, i| {
            if (live.handle != expected.handle) return error.BindingMismatch;
            if (live.generation != expected.generation) return error.StaleGeneration;
            if (live.capacity != expected.capacity or live.rights != expected.rights or live.alignment != expected.alignment or
                live.owner != expected.owner or live.cache_policy != expected.cache_policy)
            {
                try checkMapping(live);
                for (self.tensors) |*view| {
                    if (view.mapping == i) try checkBinding(view.*, mappings);
                }
                // Even a larger grant needs a new, explicit registration.
                return error.BindingMismatch;
            }
        }
    }
};

/// Mirror the long-prefill split: if a full panel would leave an ineligible
/// tail, transfer a whole minimum panel to that tail instead of padding it.
pub fn nextPanel(capacity: u32, remaining: u32) Error!u32 {
    if (remaining == 0) return error.InvalidTokenCount;
    if (capacity < min_tokens or capacity > panel_size or remaining < min_tokens) return error.UnsupportedShape;
    if (remaining <= capacity) return remaining;
    if (remaining - capacity >= min_tokens) return capacity;
    if (capacity < 2 * min_tokens) return error.UnsupportedShape;
    return capacity - min_tokens;
}

fn checkRequest(request: Request) Error!void {
    if (request.valid_tokens == 0 or request.valid_tokens > panel_size) return error.InvalidTokenCount;
    const end = try std.math.add(u32, request.start_position, request.valid_tokens);
    if (end > context_limit) return error.PositionConflict;
    if (request.plan_id == 0 or request.session_id == 0 or request.epoch == 0 or request.sequence_id == 0 or
        request.sequence_no == 0 or request.generation == 0 or request.request_id == 0 or request.cancel_token == 0) return error.RequestMismatch;
    if (request.valid_tokens < min_tokens) return error.UnsupportedShape;
}

pub const Cursor = struct {
    sequence_id: u64,
    sequence_no: u64,
    generation: u64,
    request_id: u64,
    position: u32,
};

pub const Phase = enum {
    idle,
    queued,
    validated,
    in_flight,
    writing,
    completion_received,
    committing,
    done,
    cancelled,
    failed,
};

pub const Snapshot = struct {
    phase: Phase = .idle,
    cursor: Cursor,
    writes: u32 = 0,
};

pub const Write = struct {
    request_id: u64,
    generation: u64,
    op_id: u32,
    slot: u32,
    slot_generation: u64,
    offset: u64,
    values: []const f32,
};

pub const Event = union(enum) {
    validate,
    dispatch,
    write: Write,
    receive: Completion,
    prepare,
    commit,
    cancel: u64,
};

/// Single owner; the registration and output mapping outlive the scheduler.
/// Scratch occupies the prefix of staging. Results follow in execution order,
/// without reserving any space for mapping guards, gaps or unrelated regions.
pub const Scheduler = struct {
    allocator: Allocator,
    plan: *const Validated,
    mapped_y: []f32,
    staging: []align(alignment) f32,
    next_result: usize = 0,
    state: Snapshot,
    request: Request = undefined,

    pub fn init(allocator: Allocator, plan: *const Validated, cursor: Cursor, mapped_y: []f32) (Allocator.Error || Error)!Scheduler {
        if (cursor.sequence_id == 0) return error.RequestMismatch;
        if (cursor.position > @min(context_limit, plan.session.max_position)) return error.PositionConflict;
        if (@intFromPtr(mapped_y.ptr) % alignment != 0) return error.Misaligned;
        if (plan.summary.result_end / fp32_bytes > mapped_y.len) return error.OutOfBounds;
        const bytes = try std.math.add(u64, plan.header.scratch_bytes, plan.summary.result_bytes);
        if (bytes > std.math.maxInt(usize)) return error.Overflow;
        const staging = try allocator.alignedAlloc(f32, .fromByteUnits(alignment), @intCast(bytes / fp32_bytes));
        return .{
            .allocator = allocator,
            .plan = plan,
            .mapped_y = mapped_y,
            .staging = staging,
            .state = .{ .cursor = cursor },
        };
    }

    pub fn deinit(self: *Scheduler) void {
        self.allocator.free(self.staging);
        self.* = undefined;
    }

    pub fn snapshot(self: *const Scheduler) Snapshot {
        return self.state;
    }

    fn active(self: *const Scheduler) bool {
        return switch (self.state.phase) {
            .idle, .done, .cancelled, .failed => false,
            else => true,
        };
    }

    pub fn submit(self: *Scheduler, request: Request, mappings: []const Mapping, now_ns: u64) Error!void {
        if (self.active()) return error.Busy;
        const cursor = self.state.cursor;
        if (request.plan_id != self.plan.header.plan_id or request.session_id != self.plan.session.session_id or
            request.epoch != self.plan.session.epoch or request.sequence_id != cursor.sequence_id) return error.RequestMismatch;
        if (request.sequence_no <= cursor.sequence_no) return error.DuplicateSequence;
        if (request.sequence_no - cursor.sequence_no != 1) return error.SequenceGap;
        // A cancelled or failed attempt consumes its identities, never the
        // committed prefix. Only the sequence number can be retried.
        const first = self.state.phase == .idle;
        if (request.generation <= (if (first) cursor.generation else self.request.generation)) return error.StaleGeneration;
        if (request.request_id <= (if (first) cursor.request_id else self.request.request_id)) return error.DuplicateRequest;
        if (!first and request.cancel_token <= self.request.cancel_token) return error.StaleCancellation;
        if (request.valid_tokens > self.plan.header.max_tokens) return error.InvalidTokenCount;
        if (request.start_position != cursor.position) return error.PositionConflict;
        try checkRequest(request);
        if (request.start_position + request.valid_tokens > self.plan.session.max_position) return error.PositionConflict;
        if (now_ns >= request.deadline_ns) return error.DeadlineExceeded;
        try self.plan.checkLiveMappings(mappings);

        self.request = request;
        self.next_result = self.plan.header.scratch_bytes / fp32_bytes;
        self.state = .{ .cursor = cursor, .phase = .queued };
    }

    fn fail(self: *Scheduler, reason: Error) Error {
        self.state.phase = .failed;
        return reason;
    }

    pub fn step(self: *Scheduler, event: Event, now_ns: u64) Error!void {
        if (!self.active()) {
            if (self.state.phase == .done and event == .cancel) return error.AlreadyDone;
            return error.InvalidState;
        }
        if (now_ns >= self.request.deadline_ns) return self.fail(error.DeadlineExceeded);
        switch (event) {
            .cancel => |token| {
                if (token != self.request.cancel_token) return error.StaleCancellation;
                self.state.phase = .cancelled;
            },
            .validate => {
                if (self.state.phase != .queued) return error.InvalidState;
                self.state.phase = .validated;
            },
            .dispatch => {
                if (self.state.phase != .validated) return error.InvalidState;
                self.state.phase = .in_flight;
            },
            .write => |payload| {
                if ((self.state.phase != .in_flight and self.state.phase != .writing) or
                    self.state.writes == self.plan.ops.len) return error.InvalidState;
                try self.stage(payload);
            },
            .receive => |reply| {
                if (self.state.phase != .writing or self.state.writes != self.plan.ops.len) return error.InvalidState;
                try self.receive(reply);
            },
            .prepare => {
                if (self.state.phase != .completion_received) return error.InvalidState;
                self.state.phase = .committing;
            },
            .commit => {
                if (self.state.phase != .committing) return error.InvalidState;
                self.publish();
            },
        }
    }

    fn stage(self: *Scheduler, payload: Write) Error!void {
        const i = self.state.writes;
        const op = &self.plan.ops[i];
        const view = &self.plan.tensors[self.plan.summary.outputs[i]];
        if (payload.generation != self.request.generation or payload.slot_generation != view.generation) return error.StaleGeneration;
        if (payload.request_id != self.request.request_id or payload.op_id != op.id or
            payload.slot != view.slot or payload.offset != view.offset) return error.BindingMismatch;
        const len = self.request.valid_tokens * op.m;
        if (payload.values.len != len) return error.InvalidExtent;
        const begin: usize = if (view.role == role_result) self.next_result else @intCast(view.offset / fp32_bytes);
        for (self.staging[begin..][0..len], payload.values) |*dst, value| {
            if (!std.math.isFinite(value)) return self.fail(error.NonFinite);
            dst.* = value;
        }
        if (view.role == role_result) self.next_result += len;
        self.state.writes += 1;
        self.state.phase = .writing;
    }

    fn receive(self: *Scheduler, reply: Completion) Error!void {
        const req = self.request;
        inline for (.{ "plan_id", "session_id", "epoch", "sequence_id", "sequence_no", "generation", "request_id" }) |field| {
            if (@field(reply, field) != @field(req, field)) return error.StaleCompletion;
        }
        if (reply.status != 0) return self.fail(error.ExecutionFailed);
        if (reply.finite != 1) return self.fail(error.NonFinite);
        const summary = &self.plan.summary;
        const unused_rows = self.plan.header.max_tokens - req.valid_tokens;
        const end = summary.result_end - @as(u64, unused_rows) * summary.last_stride;
        if (reply.failed_op != none or reply.routes != projection or reply.end_position != req.start_position + req.valid_tokens or
            reply.mapping != summary.result_mapping or reply.output_offset != summary.result_start or
            reply.output_bytes != end - summary.result_start or reply.macs != summary.per_token.macs * req.valid_tokens)
            return self.fail(error.CompletionMismatch);
        self.state.phase = .completion_received;
    }

    // All bounds, identities, finite checks, cancellation and deadline checks
    // precede this single non-fallible transition. Never copy a bounding range:
    // each result has a fixed physical start but only its live rows are owned.
    fn publish(self: *Scheduler) void {
        const req = self.request;
        var begin: usize = self.plan.header.scratch_bytes / fp32_bytes;
        for (self.plan.ops, 0..) |*op, i| {
            const view = &self.plan.tensors[self.plan.summary.outputs[i]];
            if (view.role != role_result) continue;
            const dst: usize = @intCast(view.offset / fp32_bytes);
            const len = req.valid_tokens * op.m;
            @memcpy(self.mapped_y[dst..][0..len], self.staging[begin..][0..len]);
            begin += len;
        }
        self.state.cursor = .{
            .sequence_id = req.sequence_id,
            .sequence_no = req.sequence_no,
            .generation = req.generation,
            .request_id = req.request_id,
            .position = req.start_position + req.valid_tokens,
        };
        self.state.phase = .done;
    }
};
