//! Two consecutive panels of one prompt. Only one DSP command is outstanding;
//! its opposite bank is free for checked host work on the preceding reply.
const std = @import("std");
const kernels = @import("../kernels.zig");
const ops = @import("../ops.zig");
const text = @import("../lfm3_omni_config.zig").Text;
const epilogue = @import("epilogue.zig");
const Attention = @import("model.zig").Attention;
const profile = kernels.profile;
const Error = kernels.GraphError;
const width = text.width;
const last_attention = 22;
const terminal_rows = kernels.hexagon.TextPanel.terminal_rows;

comptime {
    std.debug.assert(text.block_count == last_attention + 2 and text.layers.len == text.block_count);
    // Both RoPE schedules are complete before the first attention.
    std.debug.assert(text.layers[0] == .conv and text.layers[1] == .conv);
    std.debug.assert(text.layers[last_attention] == .full and text.layers[last_attention + 1] == .conv);
    std.debug.assert(text.sandwich_norm and text.taps == 7 and text.taps <= terminal_rows);
    std.debug.assert(width == 2048 and text.conv_width == 3 * width);
    std.debug.assert(@import("wire.zig").int8Rows(terminal_rows));
}

pub fn Scratch(comptime n: usize) type {
    if (n != 512 and n != 256) @compileError("unsupported paired panel size");
    comptime std.debug.assert(n % terminal_rows == 0);
    const Work = struct {
        // Reserve the Q span for projection validation. The fused epilogue
        // uses local heads instead, so GLU can use this space for its suffix.
        branch: [n * width]f32,
        k: [n * text.kv_width]f32,
        v: [n * text.kv_width]f32,
        gates: [n * text.heads]f32,

        fn outputs(self: *@This()) [4][]f32 {
            return .{ &self.branch, &self.k, &self.v, &self.gates };
        }
    };

    return struct {
        hidden: [2][n * width]f32,
        full: [2][n * text.pairs]ops.Rope.Phase,
        sliding: [2][n * text.pairs]ops.Rope.Phase,
        work: [2]Work,
    };
}

const Reply = struct { raw: []const f16, wall_ns: u64 };

fn record(timer: *profile.Scope, matrix: anytype, comptime m: usize, comptime n: usize, ns: ?u64) Error!void {
    if (timer.profiler) |p| try p.recordProjection(.{
        .m = m,
        .k = width,
        .n = n,
        .dtype = matrix.dtype,
        .path = .hmx,
        .wall_ns = ns orelse timer.lap(),
    });
}

fn Graph(comptime n: usize) type {
    const Batch = kernels.Batch(n, text.ffn_width);
    return struct {
        const Self = @This();

        s: *Scratch(n),
        pair: *kernels.hexagon.TextPair,
        ctx: epilogue.Context,
        timer: profile.Scope,
        issue_ns: u64 = 0,
        full: [2]ops.Rope.Table = undefined,
        sliding: [2]ops.Rope.Table = undefined,

        // Charge just issue and the uncovered wait to the command. The intervening
        // host work takes its own laps, including packing the other Flash input.
        fn lap(g: *Self) u64 {
            return if (g.timer.profiler != null) g.timer.lap() else 0;
        }

        fn finish(g: *Self) Error!Reply {
            const raw = try g.pair.finish();
            return .{ .raw = raw, .wall_ns = g.issue_ns + g.lap() };
        }

        fn finishStage(g: *Self, comptime stage: profile.Stage) Error![]const f16 {
            const reply = try g.finish();
            if (g.timer.profiler) |p| p.recordStage(stage, reply.wall_ns);
            return reply.raw;
        }

        fn project(g: *Self, bank: u1, matrix: anytype, comptime m: usize) Error!void {
            if (m > text.ffn_width or width > text.ffn_width) return error.InvalidShape;
            _ = try kernels.prefillBlocks(matrix);
            try g.pair.project(bank, kernels.weightOf(matrix), m);
            g.issue_ns = g.lap();
        }

        fn finishProjection(g: *Self, matrix: anytype, comptime m: usize) Error![]const f16 {
            const reply = try g.finish();
            try record(&g.timer, matrix, m, n, reply.wall_ns);
            return reply.raw;
        }

        fn sandwich(g: *Self, bank: u1, reply: ?[]const f16, post: ?[]const f32, next: ?[]const f32) Error!void {
            const dest = if (next != null) try g.pair.input(bank) else null;
            try epilogue.sandwich(g.ctx, &g.s.hidden[bank], reply, dest, post, next);
            g.timer.stage(.layer_norm);
        }

        fn glu(g: *Self, bank: u1, conv: *ops.ShortConv, reply: []const f16) Error!void {
            try epilogue.glu(g.ctx, conv, reply, try g.pair.input(bank), &g.s.work[bank].branch);
            g.timer.stage(.short_conv);
        }

        fn qkvg(g: *Self, bank: u1, a: anytype) Error!void {
            const outputs = g.s.work[bank].outputs();
            const weights = try Batch.qkvgWeights(null, g.ctx.cancel, n, a, outputs);
            try g.pair.qkvg(bank, weights, outputs);
            g.issue_ns = g.lap();
        }

        fn qkvgData(g: *Self, bank: u1, a: anytype, reply: Reply, rope: ops.Rope, table: ops.Rope.Table) epilogue.Qkvg {
            return .{
                .reply = reply.raw,
                .scratch = g.s.work[bank].outputs(),
                .qw = a.q_norm,
                .kw = a.k_norm,
                .rope = rope,
                .table = table,
            };
        }

        fn stageFlash(g: *Self, bank: u1, a: anytype, reply: Reply, kind: Attention, cache: *ops.KVCache, rope: ops.Rope, table: ops.Rope.Table) Error!void {
            try g.pair.stageQkvg(bank, kind, cache, g.qkvgData(bank, a, reply, rope, table));
            try record(&g.timer, &a.q, width + 2 * text.kv_width + text.heads, n, reply.wall_ns);
            g.timer.stage(.attention_core);
        }

        fn flash(g: *Self, bank: u1) Error!void {
            try g.pair.flash(bank);
            g.issue_ns = g.lap();
        }

        fn gate(g: *Self, bank: u1, reply: []const f16) Error!void {
            try epilogue.gateHeads(g.ctx, reply, &g.s.work[bank].gates, try g.pair.input(bank));
            g.timer.stage(.attention_core);
        }

        fn appendKv(g: *Self, bank: u1, cache: *ops.KVCache) Error!void {
            const w = &g.s.work[bank];
            if (g.ctx.cancel) |cancel| try cancel.check();
            kernels.appendFlashKv(cache, &w.k, &w.v);
            g.timer.stage(.attention_core);
        }

        fn terminalFlash(g: *Self, a: anytype, cache: *ops.KVCache, first: Reply, rope: ops.Rope) Error!void {
            // Keep the native B split for 256-row banks. The wide DSP
            // schedule recovers its split from the terminal query suffix.
            const flash_rows = if (n == 256) n else terminal_rows;
            const second = try g.finish();
            const reply = try g.pair.flashTail(flash_rows, cache, &.{
                g.qkvgData(0, a, first, rope, g.full[0]),
                g.qkvgData(1, a, second, rope, g.full[1]),
            });
            for ([_]u64{ first.wall_ns, second.wall_ns }) |ns|
                try record(&g.timer, &a.q, width + 2 * text.kv_width + text.heads, n, ns);
            const b = &g.s.work[1];
            const gates = b.gates[(n - flash_rows) * text.heads ..];
            if (flash_rows == terminal_rows) {
                try epilogue.gateHeads(g.ctx, reply, gates, try g.pair.lease.input());
            } else {
                // Check the entire B reply in its retired Q span before
                // staging only the rows needed by the remaining layers.
                const gated: *[n * width]f16 = @ptrCast(&b.branch);
                try epilogue.gateHeads(g.ctx, reply, gates, gated);
                @memcpy(try g.pair.lease.terminalInput(), gated[(n - terminal_rows) * width ..]);
            }
            // Publish both checked panels together, in prompt order.
            if (g.ctx.cancel) |cancel| try cancel.check();
            for (&g.s.work) |*w| kernels.appendFlashKv(cache, &w.k, &w.v);
            g.timer.stage(.attention_core);
        }

        // Use the opposite bank's FFN wait for the local table. The phase
        // spans are separate from both the hidden rows and the RPC inputs.
        fn schedule(g: *Self, comptime bank: u1, index: usize, first: usize, model: anytype) Error!void {
            if (index > 1) return;
            if (g.ctx.cancel) |cancel| try cancel.check();
            const start = try std.math.add(usize, first, @as(usize, bank) * n);
            if (index == 0) {
                g.full[bank] = try model.full_schedule.precompute(start, &g.s.full[bank]);
            } else {
                g.sliding[bank] = try model.sliding_schedule.precompute(start, &g.s.sliding[bank]);
            }
            g.timer.stage(.schedule);
        }

        fn ffn(g: *Self, bank: u1, layer: anytype) Error!void {
            try g.pair.ffn(bank, kernels.weightOf(layer.up), kernels.weightOf(layer.gate), kernels.weightOf(layer.down));
            g.issue_ns = g.lap();
        }
    };
}

fn throughAttention(comptime n: usize, g: *Graph(n), model: anytype, states: anytype, first: usize, full_rope: ops.Rope, sliding_rope: ops.Rope) Error!void {
    const layers = &model.layers;

    try g.sandwich(0, null, null, layers[0].ln1);
    // B's down reply stays live through the next A issue, never a B issue.
    var down_b: ?[]const f16 = null;
    for (layers[0 .. last_attention + 1], states[0 .. last_attention + 1], 0..) |*layer, *state, index| {
        const prev = if (index == 0) null else layers[index - 1].post_ffn;
        const next = layers[index + 1].ln1;
        const output = switch (layer.op) {
            .conv => |*conv| blk: {
                try g.project(0, &conv.input, text.conv_width);
                try g.sandwich(1, down_b, prev, layer.ln1);
                const bcx_a = try g.finishProjection(&conv.input, text.conv_width);

                try g.project(1, &conv.input, text.conv_width);
                try g.glu(0, &state.conv, bcx_a);
                const bcx_b = try g.finishProjection(&conv.input, text.conv_width);

                try g.project(0, &conv.output, width);
                try g.glu(1, &state.conv, bcx_b);
                break :blk &conv.output;
            },
            .attention => |*a| blk: {
                const cache = &state.attention;
                const kind = try kernels.attentionKind(text, a.window);
                const rope = if (kind == .text) full_rope else sliding_rope;
                const tables = if (kind == .text) &g.full else &g.sliding;
                if (cache.next_position != tables[0].first or tables[1].first != try std.math.add(usize, cache.next_position, n))
                    return error.PositionUnavailable;

                try g.qkvg(0, a);
                try g.sandwich(1, down_b, prev, layer.ln1);
                const qkvg_a = try g.finish();

                try g.qkvg(1, a);
                if (index == last_attention) {
                    if (kind != .text) return error.InvalidShape;
                    return g.terminalFlash(a, cache, qkvg_a, rope);
                }
                try g.stageFlash(0, a, qkvg_a, kind, cache, rope, tables[0]);
                const qkvg_b = try g.finish();

                // B sees A's staged prefix, but neither ring advances until
                // its corresponding Flash reply has passed the host gate.
                try g.flash(0);
                try g.stageFlash(1, a, qkvg_b, kind, cache, rope, tables[1]);
                const flash_a = try g.finishStage(.attention_core);

                try g.flash(1);
                try g.gate(0, flash_a);
                try g.appendKv(0, cache);
                const flash_b = try g.finishStage(.attention_core);

                try g.project(0, &a.output, width);
                try g.gate(1, flash_b);
                break :blk &a.output;
            },
        };
        const out_a = try g.finishProjection(output, width);

        try g.project(1, output, width);
        try g.sandwich(0, out_a, layer.post_attention, layer.ln2);
        const out_b = try g.finishProjection(output, width);

        try g.ffn(0, layer);
        try g.sandwich(1, out_b, layer.post_attention, layer.ln2);
        // B's checked FP32 K/V live in private scratch, not either RPC bank.
        // Publish during A's FFN, before the next layer can reuse that scratch.
        if (layer.op == .attention) try g.appendKv(1, &state.attention);
        try g.schedule(1, index, first, model);
        const down_a = try g.finishStage(.hexagon_ffn);

        try g.ffn(1, layer);
        try g.sandwich(0, down_a, layer.post_ffn, next);
        try g.schedule(0, index, first, model);
        // A's input is ready; stage the next full history in its unused
        // tail while B's FFN is still outstanding.
        switch (layers[index + 1].op) {
            .conv => {},
            .attention => |*a| {
                const cache = &states[index + 1].attention;
                // The terminal Flash packs both panels after both replies.
                if (index + 1 != last_attention and a.window == null and cache.next_position >= 1024) {
                    try g.pair.prepareHistory(cache);
                    g.timer.stage(.attention_core);
                }
            },
        }
        down_b = try g.finishStage(.hexagon_ffn);
    }
    unreachable; // The fixed graph ends this loop with a full attention.
}

const Terminal = struct {
    panel: *kernels.hexagon.TextPanel,
    hidden: []f32,
    ctx: epilogue.Context,
    timer: profile.Scope,

    fn project(t: *Terminal, matrix: anytype, comptime m: usize) Error![]const f16 {
        if (m > text.ffn_width or width > text.ffn_width) return error.InvalidShape;
        _ = try kernels.prefillBlocks(matrix);
        const reply = try t.panel.project(kernels.weightOf(matrix), m);
        try record(&t.timer, matrix, m, terminal_rows, null);
        return reply;
    }

    fn outputAndFfn(t: *Terminal, layer: anytype, matrix: anytype, next: ?[]const f32) Error!void {
        const reply = try t.project(matrix, width);
        try epilogue.sandwich(t.ctx, t.hidden, reply, try t.panel.input(), layer.post_attention, layer.ln2);
        t.timer.stage(.layer_norm);
        const down = try t.panel.ffn(kernels.weightOf(layer.up), kernels.weightOf(layer.gate), kernels.weightOf(layer.down));
        t.timer.stage(.hexagon_ffn);
        try epilogue.sandwich(t.ctx, t.hidden, down, if (next != null) try t.panel.input() else null, layer.post_ffn, next);
        t.timer.stage(.layer_norm);
    }
};

/// Both complete KV panels are live. After their last publication only the
/// final hidden row and the last convolution's B*X history can escape.
pub fn run(comptime n: usize, s: *Scratch(n), exec: kernels.Execution, model: anytype, states: anytype, first: usize, full_rope: ops.Rope, sliding_rope: ops.Rope) kernels.GraphError!void {
    const layers = &model.layers;
    var timer = profile.Scope.begin(exec.profile);
    var pair = try exec.hexagonBackend().?.beginPair(n, exec.cancel, exec.pool);
    defer pair.end(); // Also drains the outstanding command on a host failure.
    timer.stage(.batch_bind);
    var g: Graph(n) = .{ .s = s, .pair = &pair, .ctx = .{ .pool = exec.pool, .cancel = exec.cancel }, .timer = timer };
    try throughAttention(n, &g, model, states, first, full_rope, sliding_rope);
    const start = (n - terminal_rows) * width;
    var t = Terminal{
        .panel = &pair.lease,
        .hidden = s.hidden[1][start..],
        .ctx = g.ctx,
        .timer = g.timer,
    };

    const attention = &layers[last_attention];
    const last = &layers[last_attention + 1];
    try t.outputAndFfn(attention, &attention.op.attention.output, last.ln1);
    const bcx = try t.project(&last.op.conv.input, text.conv_width);
    try epilogue.gluLast(t.ctx, &states[last_attention + 1].conv, bcx, try t.panel.input(), &s.work[1].branch);
    t.timer.stage(.short_conv);
    try t.outputAndFfn(last, &last.op.conv.output, null);
}
