//! H5.2C method 17 v1. C0 owns all tensor and graph record layouts. The
//! additional method envelope contains only fixed-width little-endian fields.
const plan = @import("plan");
const pair = @import("hmx_session_plan.zig");
const std = @import("std");
const rpc = @import("hmx_probe.zig");

pub const scalar = 0x11010100;
pub const negotiate = 1;
pub const register = 2;
pub const execute = 3;
pub const ack = 4;
pub const check = 5;
pub const close = 6;
pub const echo = 7;
pub const graph_mode = 1;
pub const traffic_mode = 2;
pub const ffn_mode = 3;
pub const ffn_diagnostic_mode = 4;
pub const ffn_learned8_mode = 5;
pub const Header = extern struct {
    version: u32 = 1,
    op: u32,
    epoch: u64,
    session_id: u64,
    mode: u32,
    capabilities: u32 = 3,
};
pub const Call = extern struct { h: Header, request: plan.Request = std.mem.zeroes(plan.Request) };
pub const Registration = extern struct {
    h: Header,
    mappings: pair.Mappings = std.mem.zeroes(pair.Mappings),
    fds: [7]u32 = @splat(0),
    reserved: u32 = 0,
    image: pair.Image = std.mem.zeroes(pair.Image),
};
pub const FfnRegistration = extern struct {
    h: Header,
    mappings: pair.Mappings = std.mem.zeroes(pair.Mappings),
    fds: [7]u32 = @splat(0),
    reserved: u32 = 0,
    image: pair.Ffn.Inventory,
};
pub const Result = extern struct {
    h: Header,
    status: u32,
    arch: u32,
    input_bytes: u32,
    mapped: u32,
    request_id: u64,
    generation: u64,
};
pub const Reply = extern struct { base: Result };
pub const Caps = extern struct { base: Result, session: plan.Session };
pub const Seal = extern struct { base: Result, digest: [32]u8, samples: [2]u32 };
const Step = extern struct { at_us: u64, rc: i32, thread: u32 };
const Steps = extern struct {
    power_client: Step,
    dcvs: Step,
    hvx_power: Step,
    hmx_power: Step,
    attr_init: Step,
    set_serialize: Step,
    set_vtcm: Step,
    set_hmx: Step,
    hvx_lock: Step,
    crm_acquire: Step,
    vtcm_query: Step,
    bind_scratch: Step,
    hmx_lock: Step,
    execute: Step,
    safe_point: Step,
    drain: Step,
    hmx_unlock: Step,
    crm_release: Step,
    hvx_unlock: Step,
    hmx_down: Step,
    hvx_down: Step,
    destroy: Step,
};
const Counts = extern struct { reads: u32, writes: u32, dma: u32 };
const Resources = extern struct {
    steps: Steps,
    requested_bytes: u32,
    granted_bytes: u32,
    grant_id: u32,
    bias_skip: u32,
    reservation_bytes: u32,
    context: u32,
    issued: Counts,
    completed: Counts,
    callback_rc: i32,
    release_bound_us: u32,
    safe_points: u32,
    execution_thread: u32,
    release_requested_us: u64,
    idle_us: u64,

    fn validate(r: *const Resources, sequence: u64, reservation: u32, operations: u32, copies: u32) !void {
        var last: u64 = 0;
        inline for (@typeInfo(Steps).@"struct".field_names) |key| {
            const step = @field(r.steps, key);
            if (step.rc != 0 or step.thread != r.execution_thread or step.at_us < last) return error.ResourceFailure;
            last = step.at_us;
        }
        if (r.execution_thread == 0 or r.callback_rc != 0 or r.context == 0 or r.grant_id != sequence or
            r.idle_us < last or r.requested_bytes != 8 << 20 or r.granted_bytes > r.requested_bytes or r.bias_skip >= 2048 or
            r.reservation_bytes != r.bias_skip + reservation or r.reservation_bytes > r.granted_bytes or
            !std.meta.eql(r.issued, Counts{ .reads = operations * 2 + copies, .writes = operations + copies, .dma = 0 }) or
            !std.meta.eql(r.issued, r.completed) or
            r.safe_points != operations + 1 or r.release_bound_us != 100000 or (r.release_requested_us != 0 and
            (r.release_requested_us > r.steps.crm_release.at_us or r.steps.crm_release.at_us - r.release_requested_us > r.release_bound_us)))
            return error.ResourceFailure;
    }
};
const Product = extern struct {
    op_id: u32,
    mode: u32,
    tag: u32,
    status: u32,
    checked: u32,
    weight_handle: u32,
    weight_offset: u32,
    staged_w_bytes: u32,
    input_slot: u32,
    output_slot: u32,
    offset: u32,
    written_bytes: u32,
    m: u32,
    k: u32,
    n: u32,
    x_packs: u32,
    panels: u32,
    weight_samples: u32,
    input_word: u32,
    dma_calls: u32,
};
pub const Execution = extern struct {
    base: Result,
    completion: plan.Completion,
    digest: [32]u8,
    products: [2]Product,
    resources: Resources,

    pub fn validate(p: *const Execution, graph: *const plan.Validated, req: plan.Request, samples: [2]u32, x_word: u32) !void {
        const c = try plan.decode(plan.Completion, std.mem.asBytes(&p.completion));
        const metrics = try graph.metrics(req.valid_tokens);
        if (!std.mem.eql(u8, &p.digest, &graph.header.digest) or c.plan_id != req.plan_id or c.epoch != req.epoch or
            c.session_id != req.session_id or c.sequence_no != req.sequence_no or c.sequence_id != req.sequence_id or
            c.request_id != req.request_id or c.generation != req.generation) return error.StaleCompletion;
        if (c.status != 0 or c.finite != 1 or c.end_position != req.start_position + req.valid_tokens or
            c.mapping != pair.activation or c.macs != metrics.macs or c.elapsed_ticks == 0 or
            c.output_offset != pair.y_offsets[0] or c.output_bytes != pair.y_offsets[1] - pair.y_offsets[0] + metrics.output_bytes / 2)
            return error.CompletionMismatch;
        const packs = (req.valid_tokens + 63) / 64;
        for (p.products, graph.ops, 0..) |op, expected, i| {
            const w = graph.tensors[expected.weight];
            if (op.op_id != expected.id or op.mode != 7 or op.tag != 0x31494d48 or op.status != 0 or
                op.checked != req.valid_tokens * pair.m or op.weight_handle != w.mapping + 1 or
                op.weight_offset != w.offset or op.staged_w_bytes != w.extent or op.panels != 1 or
                op.input_slot != expected.input or op.output_slot != expected.output or op.offset != pair.y_offsets[i] or
                op.written_bytes != op.checked * 4 or op.m != pair.m or op.k != pair.k or op.n != req.valid_tokens or
                op.x_packs != packs or op.weight_samples != samples[i] or op.input_word != x_word or op.dma_calls != 0)
                return error.WrongKernel;
        }
        try p.resources.validate(req.sequence_no, 135168 + 133120 * packs, 2, 0);
    }
};

const S2Report = extern struct {
    requested: u32,
    selected: u32,
    strict: u32,
    fallback: u32,
    nonce: u32,
    hvx_bytes: u32,
    bytes: u32,
    observations: u32,
    acquired: u32,
    released: u32,
    table_mod: [3]u32,
    reserved: [7]u32,
};

pub const FfnExecution = extern struct {
    base: Result,
    completion: plan.Completion,
    digest: [32]u8,
    products: [2]Product,
    resources: Resources,
    down: Product,
    stages: [7]extern struct { code: u32, elapsed_us: u32 },

    pub fn validate(p: *const FfnExecution, image: *const pair.Ffn.Inventory, req: plan.Request, samples: [3]u32) !void {
        const f = pair.Ffn;
        const c = try plan.decode(plan.Completion, std.mem.asBytes(&p.completion));
        if (!std.meta.eql(p.digest, image.digest) or c.plan_id != req.plan_id or c.epoch != req.epoch or
            c.session_id != req.session_id or c.sequence_no != req.sequence_no or c.sequence_id != req.sequence_id or
            c.request_id != req.request_id or c.generation != req.generation) return error.StaleCompletion;
        if (c.status != 0 or c.finite != 1 or c.end_position != req.start_position + f.tokens or
            c.mapping != pair.activation or c.macs != 3 * f.tokens * pair.m * pair.k or c.elapsed_ticks == 0 or
            c.output_offset != f.out_offset or c.output_bytes != f.io_bytes) return error.CompletionMismatch;
        const layer = req.plan_id - f.base_id;
        const indices = [_]u64{ 2 * layer, 2 * layer + 1, 2 * f.layers + layer };
        const offsets = [_]u32{ f.io_bytes, f.io_bytes + f.tokens * pair.m * 4, 0 };
        const slots = [_]u32{ 2, 3, 5 };
        for (indices, offsets, slots, 0..) |index, offset, slot, i| {
            const op = if (i == 2) p.down else p.products[i];
            const w = image.weights[index];
            const m: u32 = if (i == 2) pair.k else pair.m;
            const k: u32 = if (i == 2) pair.m else pair.k;
            const extent: u32 = if (i == 2) f.down_bytes else pair.w_bytes;
            if (op.op_id != index + 1 or op.mode != 7 or op.tag != 0x31494d48 or op.status != 0 or
                op.checked != f.tokens * m or op.weight_handle != w.mapping + 1 or op.weight_offset != w.offset or
                op.staged_w_bytes != extent or op.panels != 1 or op.input_slot != (if (i == 2) @as(u32, 4) else 1) or
                op.output_slot != slot or op.offset != offset or op.written_bytes != op.checked * 4 or
                op.m != m or op.k != k or op.n != f.tokens or op.x_packs != (if (i == 1) @as(u32, 0) else f.tokens / 64) or
                op.weight_samples != samples[i] or op.input_word != 0 or op.dma_calls != 0) return error.WrongKernel;
        }
        for (p.stages, 1..) |stage, code| if (stage.code != code) return error.WrongFfnOrder;
        try p.resources.validate(req.sequence_no, 413696 + 493568 * (f.tokens / 64), 7,
            if (p.base.h.mode == ffn_diagnostic_mode) 6 else 0);
    }

    pub fn validateLearned8(p: *const FfnExecution, image: *const pair.Ffn.Inventory, req: plan.Request,
        bytes: usize, nonce: u32, requested: u32) !void {
        const c = try plan.decode(plan.Completion, std.mem.asBytes(&p.completion));
        if (p.base.h.mode != ffn_learned8_mode or !std.meta.eql(p.digest, image.digest) or
            c.plan_id != req.plan_id or c.epoch != req.epoch or c.session_id != req.session_id or
            c.sequence_no != req.sequence_no or c.sequence_id != req.sequence_id or
            c.request_id != req.request_id or c.generation != req.generation) return error.StaleCompletion;
        if (c.status != 0 or c.finite != 1 or c.end_position != req.start_position + pair.Ffn.tokens or
            c.mapping != pair.activation or c.macs != 0 or c.elapsed_ticks == 0 or
            c.output_offset != pair.Ffn.capture_offset or c.output_bytes != bytes) return error.CompletionMismatch;
        // hs_s2_report occupies the unused W2 product slot only in mode 5.
        const report: *const S2Report = @ptrCast(&p.down);
        if (report.requested != requested or report.selected != requested or report.strict != ffn_mode or
            report.fallback != 0 or report.nonce != nonce or report.hvx_bytes != 128 or report.bytes != bytes or
            report.observations == 0 or report.acquired != 1 or report.released != report.observations + 2 or
            !std.mem.allEqual(u32, &report.table_mod, 0)) return error.InvalidDiagnostic;
        try p.resources.validate(req.sequence_no, 413696 + 493568 * (pair.Ffn.tokens / 64), report.observations, 0);
    }
};

pub const m6 = 0x06030200;
pub const Control = extern struct { version: u32 = 1, sequence: u32, mode: u32 = 0x80000007, m: u32 = pair.m, k: u32 = pair.k, n: u32 };
pub const ControlReply = extern struct {
    hap: rpc.HapReply,
    hmx_down_rc: i32,
    hvx_down_rc: i32,
    destroy_rc: i32,
    checked: u32,
    staged_bytes: u32,
    staging_us: u32,
    locked_us: u32,
    setup_us: u32,
    reused: u32,
};

comptime {
    if (@sizeOf(Header) != 32 or @sizeOf(Call) != 112 or @offsetOf(Call, "request") != 32 or
        @sizeOf(Registration) != 1000 or @offsetOf(Registration, "image") != 344 or
        @sizeOf(Result) != 64 or @sizeOf(Caps) != 128 or @sizeOf(Seal) != 104 or
        @sizeOf(Product) != 80 or @sizeOf(Resources) != 432 or @offsetOf(Resources, "issued") != 376 or
        @sizeOf(Execution) != 800 or @offsetOf(Execution, "resources") != 368 or
        @sizeOf(FfnRegistration) != 1000 or @offsetOf(FfnRegistration, "image") != 344 or
        @offsetOf(pair.Ffn.Inventory, "weights") != 80 or @sizeOf(FfnExecution) != 936 or @offsetOf(FfnExecution, "stages") != 880 or
        @sizeOf(Control) != 24 or @sizeOf(ControlReply) != 116)
        @compileError("wrong method-17 / plain method-6 wire layout");
}
