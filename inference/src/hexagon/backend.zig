//! Single-owner LFM3-Omni backend. An open backend must not be copied. Keep
//! all GGUF mappings immutable and live until clearWeights or close returns.
const std = @import("std");
const config = @import("../lfm3_omni_config.zig");
const gguf = @import("../gguf.zig");
const epilogue = @import("epilogue.zig");
const ops = @import("../ops.zig");
const profile = @import("../profile.zig");
const quant = @import("../quant.zig");
const tensor = @import("../tensor.zig");
const workers = @import("../threadpool.zig");
const fastrpc = @import("fastrpc.zig");
const Image = @import("image.zig").Image;
const model = @import("model.zig");
const wire = @import("wire.zig");

pub const Error = fastrpc.Error;
pub const Weight = struct { dtype: tensor.DataType, data: []const u8 };
pub const Source = struct {
    file: *const gguf.Model,
    packed_path: ?[]const u8 = null,
    aliases: []const *const gguf.Model = &.{},
};
pub const DeviceTimes = struct {
    projection_us: u64 = 0,
    ffn_us: u64 = 0,
    attention_us: u64 = 0,
};

const max_images = 2;
const max_aliases = 2;
const Mapping = struct {
    bytes: []const u8,
    image: usize,
    first_slot: u32,
};

fn overlaps(a: []const u8, b: []const u8) bool {
    const x = @intFromPtr(a.ptr);
    const y = @intFromPtr(b.ptr);
    return if (x <= y) y - x < a.len else x - y < b.len;
}

const WeightAddress = struct {
    slot: u32,
    offset: u32,

    fn ref(self: WeightAddress) u32 {
        return wire.ref(self.slot, self.offset);
    }
};

pub const Backend = struct {
    transport: fastrpc.Transport = .{},
    busy: std.atomic.Value(bool) = .init(false),
    // Odd while a text tile owns the mailbox; even between leases.
    text_generation: std.atomic.Value(u64) = .init(0),
    pair_state: TextPair.State = .{},
    state: enum { closed, idle, active, needs_stop } = .closed,
    images: [max_images]Image = undefined,
    image_count: usize = 0,
    mappings: [max_images + max_aliases]Mapping = undefined,
    mapping_count: usize = 0,
    int8_prefill: bool = false,
    int8_commands: usize = 0,
    projections: usize = 0,
    attentions: usize = 0,
    device_times: DeviceTimes = .{},

    /// Cumulative DSP time for successfully published commands. A fused FFN
    /// contributes once to ffn_us and not to projection_us.
    pub fn deviceTimes(self: *const Backend) DeviceTimes {
        return self.device_times;
    }

    pub fn open(timeout_ms: u32) Error!Backend {
        return .{ .transport = try fastrpc.Transport.open(timeout_ms), .state = .idle };
    }

    fn enter(self: *Backend, cancel: ?*const workers.CancelToken) Error!void {
        if (cancel) |token| try token.check();
        if (self.busy.swap(true, .acq_rel)) return error.Busy;
    }

    /// Hold the backend across all commands and host epilogues for one tile.
    /// Only a prepared, active model can lend its RPC scratch.
    pub fn beginText(self: *Backend, n: usize, cancel: ?*const workers.CancelToken) Error!TextPanel {
        try self.enter(cancel);
        errdefer self.busy.store(false, .release);
        if (n == 0 or n > wire.text_qkvg.q.max_n) return error.InvalidShape;
        if (self.state != .active or self.image_count == 0 or self.transport.phase != .active)
            return error.Unavailable;
        const generation = self.text_generation.load(.monotonic) + 1;
        self.transport.staged = 0;
        self.text_generation.store(generation, .release);
        return .{ .backend = self, .generation = generation, .n = n, .cancel = cancel };
    }

    pub fn beginPair(self: *Backend, n: usize, cancel: ?*const workers.CancelToken, pool: ?*workers.Pool) Error!TextPair {
        if (!wire.pairRows(n)) return error.InvalidShape;
        var lease = try self.beginText(n, cancel);
        errdefer lease.end();
        if (!self.int8_prefill) return error.Unavailable;
        lease.pool = pool;
        self.pair_state.n = n;
        return .{ .lease = lease };
    }

    fn start(self: *Backend) Error!void {
        self.state = .needs_stop;
        if (self.image_count == 0)
            try self.transport.start(&.{})
        else
            try self.transport.startModels(self.images[0..self.image_count]);
        self.state = .active;
    }

    fn stop(self: *Backend) Error!void {
        self.state = .needs_stop;
        try self.transport.stop();
        self.state = .idle;
    }

    /// Register all weights in one epoch. Only the immutable GGUF byte spans
    /// are borrowed after return, not the models, paths or source descriptors.
    pub fn prepare(self: *Backend, io: std.Io, sources: []const Source) !void {
        try self.enter(null);
        defer self.busy.store(false, .release);
        if (self.state == .closed or self.state == .needs_stop) return error.Unavailable;
        if (self.image_count != 0) return error.Busy;
        try self.loadImages(io, sources);
        errdefer self.forgetImages();
        // A standalone attention call may have started an IO-only epoch.
        if (self.state == .active) try self.stop();
        try self.start();
    }

    fn loadImages(self: *Backend, io: std.Io, sources: []const Source) !void {
        if (sources.len == 0 or sources.len > max_images) return error.InvalidShape;
        errdefer self.forgetImages();
        var remaining_aliases: usize = max_aliases;
        var first_slot: u32 = 1;
        for (sources, 0..) |source, i| {
            if (source.aliases.len > remaining_aliases) return error.InvalidShape;
            remaining_aliases -= source.aliases.len;
            try self.addMapping(source.file.mapping, i, first_slot);
            // Depth and codec own independent views of the projector. Prove
            // identity once, then translate by address and extent at inference.
            for (source.aliases) |alias| {
                if (!std.mem.eql(u8, source.file.mapping, alias.mapping)) return error.FileMismatch;
                try self.addMapping(alias.mapping, i, first_slot);
            }
            self.images[i] = if (source.packed_path) |path|
                try Image.open(io, source.file, path)
            else
                try Image.fromModel(source.file);
            self.image_count += 1;
            first_slot += @intCast(self.images[i].sizes().len);
        }
    }

    fn addMapping(self: *Backend, bytes: []const u8, image: usize, first_slot: u32) !void {
        // A tensor address must identify exactly one image and byte offset.
        for (self.mappings[0..self.mapping_count]) |prior| {
            if (overlaps(bytes, prior.bytes)) return error.InvalidShape;
        }
        self.mappings[self.mapping_count] = .{ .bytes = bytes, .image = image, .first_slot = first_slot };
        self.mapping_count += 1;
    }

    // Only transport-owned copies can be pinned after an ambiguous STOP.
    fn forgetImages(self: *Backend) void {
        self.mappings = undefined;
        self.mapping_count = 0;
        for (self.images[0..self.image_count]) |*image| image.deinit();
        self.image_count = 0;
    }

    pub fn clearWeights(self: *Backend) Error!void {
        try self.enter(null);
        defer self.busy.store(false, .release);
        defer self.forgetImages();
        if (self.state == .closed) return error.Unavailable;
        if (self.state != .idle) try self.stop();
    }

    pub fn close(self: *Backend) Error!void {
        try self.enter(null);
        defer self.busy.store(false, .release);
        defer self.forgetImages();
        self.state = .closed;
        try self.transport.close();
    }

    fn checkDestination(self: *const Backend, out: []const f32) Error!void {
        for (self.mappings[0..self.mapping_count]) |mapping| {
            if (overlaps(std.mem.sliceAsBytes(out), mapping.bytes)) return error.AliasedOutput;
        }
    }

    fn resolve(self: *const Backend, p: model.Projection, weight: Weight) Error!WeightAddress {
        // These four GGUF encodings have distinct byte counts for a given
        // geometry. Image.lookup also requires the exact original extent.
        const stride = switch (weight.dtype) {
            .F32 => p.k * @sizeOf(f32),
            inline .Q4_0, .Q6_K, .Q8_0 => |dt| try quant.Layout(dt).rowBytes(p.k),
            else => return error.UnsupportedShape,
        };
        const weights = weight.data;
        if (weights.len != p.m * stride) return error.InvalidShape;
        if (self.image_count == 0) return error.Unavailable;
        for (self.mappings[0..self.mapping_count]) |mapping| {
            const offset = @intFromPtr(weights.ptr) -% @intFromPtr(mapping.bytes.ptr);
            if (offset >= mapping.bytes.len or weights.len > mapping.bytes.len - offset) continue;
            const image = &self.images[mapping.image];
            const source = image.source()[offset..][0..weights.len];
            const binding = image.lookup(source) orelse return error.UnsupportedShape;
            if (binding.id != p.id) return error.InvalidShape;
            return .{ .slot = mapping.first_slot + binding.segment, .offset = binding.offset };
        }
        return error.UnsupportedShape;
    }

    pub fn project(
        self: *Backend,
        dtype: tensor.DataType,
        weights: []const u8,
        x: []const f32,
        y: []f32,
        shape: model.Shape,
        cancel: ?*const workers.CancelToken,
    ) Error!void {
        try self.enter(cancel);
        defer self.busy.store(false, .release);
        const p = model.find(shape.m, shape.k) orelse return error.UnsupportedShape;
        if (shape.n == 0 or shape.n > p.max_n) return error.UnsupportedShape;
        if (x.len != shape.n * p.k or y.len != shape.n * p.m) return error.InvalidShape;
        try quant.disjoint(y, std.mem.sliceAsBytes(x));
        try quant.disjoint(y, weights);
        try self.checkDestination(y);
        const reply = try self.runProjection(1, p, .{ .dtype = dtype, .data = weights }, shape.n, x, cancel);
        try publish(reply, y, cancel);
        self.recordProjection(1);
    }

    fn recordProjection(self: *Backend, count: usize) void {
        self.device_times.projection_us +|= self.transport.last_elapsed_us;
        self.projections += count;
    }

    fn runProjection(self: *Backend, op: u32, p: model.Projection, weight: Weight, n: usize, x: ?[]const f32, cancel: ?*const workers.CancelToken) Error![]const f16 {
        const address = try self.resolve(p, weight);
        if (x) |src| try narrow(try self.transport.input(src.len), src);
        return self.transport.submit(op, p.id, n, 0, address.slot, address.offset, cancel);
    }

    /// Stage the normalized branch once; only a validated down projection
    /// replaces it. The two expanded activations stay on the DSP.
    pub fn ffn(
        self: *Backend,
        up: Weight,
        gate: Weight,
        down: Weight,
        branch: []f32,
        shape: model.Shape,
        cancel: ?*const workers.CancelToken,
    ) Error!void {
        try self.enter(cancel);
        defer self.busy.store(false, .release);
        const p = model.find(shape.m, shape.k) orelse return error.UnsupportedShape;
        const pair = model.ffn(p.id) orelse return error.UnsupportedShape;
        if (shape.n == 0 or shape.n > pair.up.max_n) return error.UnsupportedShape;
        if (branch.len != shape.n * pair.up.k) return error.InvalidShape;
        try self.checkDestination(branch);
        const reply = try self.runFfn(3, pair, up, gate, down, shape.n, branch, cancel);
        try publish(reply, branch, cancel);
        self.recordFfn();
    }

    fn resolveFfn(self: *const Backend, pair: model.Ffn, up: Weight, gate: Weight, down: Weight) Error![3]u32 {
        return .{
            (try self.resolve(pair.up, up)).ref(),
            (try self.resolve(pair.up, gate)).ref(),
            (try self.resolve(pair.down, down)).ref(),
        };
    }

    fn runFfn(self: *Backend, op: u32, pair: model.Ffn, up: Weight, gate: Weight, down: Weight, n: usize, x: ?[]const f32, cancel: ?*const workers.CancelToken) Error![]const f16 {
        const refs = try self.resolveFfn(pair, up, gate, down);
        if (x) |src| try narrow(try self.transport.input(src.len), src);
        return self.transport.submit(op, pair.up.id, n, refs[0], refs[1], refs[2], cancel);
    }

    fn recordFfn(self: *Backend) void {
        self.device_times.ffn_us +|= self.transport.last_elapsed_us;
        self.projections += 3;
    }

    /// Only staging borrows the pool. Drain it before submitting the input
    /// and keep reply publication a single checked commit.
    pub fn flash(
        self: *Backend,
        kind: model.Attention,
        cache: ?*const ops.KVCache,
        q: []const f32,
        k: []const f32,
        v: []const f32,
        out: []f32,
        pool: ?*workers.Pool,
        cancel: ?*const workers.CancelToken,
    ) Error!void {
        try self.enter(cancel);
        defer self.busy.store(false, .release);
        const panel = try Panel.validate(kind, cache, q, k, v, out);
        try self.checkDestination(out);
        switch (self.state) {
            .closed, .needs_stop => return error.Unavailable,
            .idle => try self.start(),
            .active => {},
        }
        const reply = try self.runFlash(panel, kind, cache, q, k, v, pool, cancel);
        try publish(reply, out, cancel);
        self.recordAttention();
    }

    fn runFlash(self: *Backend, panel: Panel, kind: model.Attention, cache: ?*const ops.KVCache, q: []const f32, k: []const f32, v: []const f32, pool: ?*workers.Pool, cancel: ?*const workers.CancelToken) Error![]const f16 {
        const input = try self.transport.input(q.len + 2 * panel.kv_len);
        errdefer self.transport.staged = 0;
        try panel.stage(input, cache, q, k, v, pool, cancel);
        return self.transport.submit(2, @backingInt(kind), panel.n, panel.past, 0, 0, cancel);
    }

    fn recordAttention(self: *Backend) void {
        self.device_times.attention_us +|= self.transport.last_elapsed_us;
        self.attentions += 1;
    }
};

/// Single-owner, noncopyable scratch for the native text graph. Fill each
/// input completely with a checked epilogue before its one submission. Raw
/// replies are for checked epilogues only: consume before the next submission
/// or end(), and discard the tile on error. input() borrows a separate arena.
pub const TextPanel = struct {
    backend: *Backend,
    generation: u64,
    n: usize,
    cancel: ?*const workers.CancelToken,
    pool: ?*workers.Pool = null,

    const text = config.Text;
    pub const terminal_rows = 64;

    comptime {
        std.debug.assert(text.layers[text.block_count - 2] == .full and text.layers[text.block_count - 1] == .conv);
        std.debug.assert(text.taps <= terminal_rows and wire.int8Rows(terminal_rows));
    }

    fn current(self: *const TextPanel) bool {
        return self.backend.text_generation.load(.acquire) == self.generation;
    }

    pub fn end(self: *TextPanel) void {
        const b = self.backend;
        if (!self.current()) return;
        b.transport.staged = 0;
        b.text_generation.store(self.generation +% 1, .release);
        b.busy.store(false, .release);
    }

    // The transport consumes its staged count on every submit. Invalidate
    // it here too on failures *before* submission, never on a stale lease.
    fn check(self: *const TextPanel, staged: bool) Error!void {
        const b = self.backend;
        if (!self.current()) return error.Unavailable;
        errdefer b.transport.staged = 0;
        if (self.cancel) |token| try token.check();
        const expected = if (staged) self.n * text.width else 0;
        if (b.transport.staged != expected) return error.InvalidShape;
    }

    // Graph validation and host epilogues can reject a staged input before
    // the next command reaches check(). Keep the lease until its owner ends it.
    pub fn discardInput(self: *TextPanel) void {
        if (self.current()) self.backend.transport.staged = 0;
    }

    pub fn input(self: *TextPanel) Error![]f16 {
        try self.check(false);
        return self.backend.transport.input(self.n * text.width);
    }

    pub fn useInt8(self: *const TextPanel) bool {
        return self.backend.int8_prefill and wire.int8Rows(self.n);
    }

    /// Only the last integer group feeds the final output, FFN and convolution.
    /// Narrow the lease only after acquiring its new input, never mid-pair.
    pub fn terminalInput(self: *TextPanel) Error![]f16 {
        try self.check(false);
        if (self.backend.pair_state.n != 0 or !self.useInt8() or self.n <= terminal_rows) return error.InvalidShape;
        const span = try self.backend.transport.input(terminal_rows * text.width);
        self.n = terminal_rows;
        return span;
    }

    /// flashTail has retired both banks. Reserve only the last integer
    /// group and commit its row count after every returned head passes.
    pub fn gateTerminal(self: *TextPanel, reply: []const f16, gates: []const f32) !void {
        try self.check(false);
        if (self.backend.pair_state.n != 0 or !self.useInt8() or
            (self.n != terminal_rows and self.n != 256) or reply.len != self.n * text.width)
            return error.InvalidShape;
        const span = try self.backend.transport.input(terminal_rows * text.width);
        errdefer self.discardInput();
        try epilogue.gateHeadSuffix(.{ .pool = self.pool, .cancel = self.cancel }, reply, gates, span);
        self.n = terminal_rows;
    }

    fn projectionFor(m: usize) Error!model.Projection {
        return switch (m) {
            text.width => wire.text_qkvg.q,
            text.conv_width => wire.text_conv,
            else => return error.UnsupportedShape,
        };
    }

    pub fn project(self: *TextPanel, weight: Weight, m: usize) Error![]const f16 {
        try self.check(true);
        const b = self.backend;
        errdefer b.transport.staged = 0;
        const p = try projectionFor(m);
        const int8 = self.useInt8();
        const reply = try b.runProjection(if (int8) wire.int8_projection else 1, p, weight, self.n, null, self.cancel);
        if (int8) b.int8_commands += 1;
        b.recordProjection(1);
        return reply;
    }

    pub fn ffn(self: *TextPanel, up: Weight, gate: Weight, down: Weight) Error![]const f16 {
        try self.check(true);
        const b = self.backend;
        errdefer b.transport.staged = 0;
        const int8 = self.useInt8();
        const reply = try b.runFfn(if (int8) wire.int8_ffn else 3, wire.text_ffn, up, gate, down, self.n, null, self.cancel);
        if (int8) b.int8_commands += 1;
        b.recordFfn();
        return reply;
    }

    fn resolveQkvg(self: *const TextPanel, weights: [4]Weight, outputs: [4][]f32) Error![4]u32 {
        const b = self.backend;
        const p = wire.text_qkvg;
        const projections = [_]model.Projection{ p.q, p.kv, p.kv, p.gate };
        const io = b.transport.worker.?.buffers[0].bytes;
        for (outputs, &projections, weights, 0..) |out, projection, weight, i| {
            if (out.len != self.n * projection.m or weight.data.len == 0) return error.InvalidShape;
            try b.checkDestination(out);
            try quant.disjoint(out, io);
            for (outputs[0..i]) |prior| try quant.disjoint(out, std.mem.sliceAsBytes(prior));
            for (weights) |w| try quant.disjoint(out, w.data);
            if (overlaps(io, weight.data)) return error.AliasedOutput;
            for (weights[0..i]) |prior| {
                if (overlaps(prior.data, weight.data)) return error.AliasedOutput;
            }
        }
        var refs: [4]u32 = undefined;
        for (&projections, weights, 0..) |projection, weight, i| {
            refs[i] = (try b.resolve(projection, weight)).ref();
            // Separate GGUF mappings can name the same packed tensor.
            for (refs[0..i]) |prior| if (refs[i] == prior) return error.AliasedOutput;
        }
        return refs;
    }

    /// Q, K, V and gate share one normalized input and one completion.
    /// Validate the entire reply before publishing any FP32 matrix.
    pub fn qkvg(self: *TextPanel, weights: [4]Weight, outputs: [4][]f32) Error!void {
        try self.check(true);
        const b = self.backend;
        errdefer b.transport.staged = 0;
        const refs = try self.resolveQkvg(weights, outputs);
        const int8 = self.useInt8();
        const reply = try b.transport.submit(if (int8) wire.int8_qkvg else 4, refs[0], self.n, refs[1], refs[2], refs[3], self.cancel);
        try publishAll(reply, &outputs, self.pool, self.cancel);
        if (int8) b.int8_commands += 1;
        b.recordProjection(4);
    }

    fn checkFlashSources(self: *const TextPanel, sources: []const []const f32) Error!void {
        const io = self.backend.transport.worker.?.buffers[0].bytes;
        for (sources) |src| {
            if (overlaps(io, std.mem.sliceAsBytes(src))) return error.AliasedOutput;
        }
    }

    fn validateFlash(self: *const TextPanel, kind: model.Attention, cache: *const ops.KVCache, q: []const f32, k: []const f32, v: []const f32) Error!Panel {
        if (kind != .text and kind != .sliding) return error.UnsupportedShape;
        if (q.len != self.n * text.width) return error.InvalidShape;
        const panel = try Panel.validate(kind, cache, q, k, v, null);
        try self.checkFlashSources(&.{ q, k, v, cache.keys, cache.values });
        return panel;
    }

    // Bank B can validate against a future position. Protect the live
    // cache object as well as the ring storage shared by both views.
    fn validateQkvg(self: *const TextPanel, kind: model.Attention, cache: *const ops.KVCache, position: *const ops.KVCache, scratch: [4][]f32) Error!Panel {
        const q, const k, const v, const gates = scratch;
        const panel = try self.validateFlash(kind, position, q, k, v);
        if (overlaps(self.backend.transport.worker.?.buffers[0].bytes, std.mem.asBytes(cache))) return error.AliasedOutput;
        for (scratch) |out| try quant.disjoint(out, std.mem.asBytes(cache));
        // validateFlash already checked K and V against the live ring.
        for ([_][]f32{ q, gates }) |out| {
            try quant.disjoint(out, std.mem.sliceAsBytes(cache.keys));
            try quant.disjoint(out, std.mem.sliceAsBytes(cache.values));
        }
        return panel;
    }

    pub const QkvgFlash = struct {
        weights: [4]Weight,
        scratch: [4][]f32,
        kind: model.Attention,
        cache: *ops.KVCache,
        qw: []const f32,
        kw: []const f32,
        rope: ops.Rope,
        table: ops.Rope.Table,
    };

    /// Consume the mapped QKVG reply into the checked scratch and Flash
    /// input before any other submission can reuse the output arena.
    pub fn qkvgFlash(self: *TextPanel, args: QkvgFlash, timer: *profile.Scope) ![]const f16 {
        try self.check(true);
        const b = self.backend;
        errdefer b.transport.staged = 0;
        if (b.pair_state.n != 0) return error.InvalidShape;
        const int8 = self.useInt8();
        const refs = try self.resolveQkvg(args.weights, args.scratch);
        const cache = args.cache;
        if (cache.next_position != args.table.first) return error.PositionUnavailable;
        const panel = try self.validateQkvg(args.kind, cache, cache, args.scratch);
        const raw = try b.transport.submit(if (int8) wire.int8_qkvg else 4, refs[0], self.n, refs[1], refs[2], refs[3], self.cancel);
        const m = text.width + 2 * text.kv_width + text.heads;
        if (raw.len != m * self.n) return error.InvalidReply;
        // Staging and Flash belong to attention_core, not the projection.
        const projection_ns = if (timer.profiler != null) timer.lap() else 0;
        const data = epilogue.Qkvg{
            .reply = raw,
            .scratch = args.scratch,
            .qw = args.qw,
            .kw = args.kw,
            .rope = args.rope,
            .table = args.table,
        };
        const queries = args.scratch[0].len;
        const span = try b.transport.input(queries + 2 * panel.kv_len);
        const staging_pool = panel.stagingPool(self.pool);
        try data.stage(.{ .pool = staging_pool, .cancel = self.cancel }, span, panel.kv_len);
        if (self.cancel) |token| try token.check();
        if (int8) b.int8_commands += 1;
        b.recordProjection(4);
        if (timer.profiler) |p| try p.recordProjection(.{
            .m = m,
            .k = text.width,
            .n = self.n,
            .dtype = args.weights[0].dtype,
            .path = .hmx,
            .wall_ns = projection_ns,
        });
        if (panel.past != 0) try panel.stageHistory(span[queries..], cache, staging_pool, self.cancel);
        if (self.cancel) |token| try token.check();
        const reply = try b.transport.submit(2, @backingInt(args.kind), panel.n, panel.past, 0, 0, self.cancel);
        b.recordAttention();
        return reply;
    }

    pub fn flash(self: *TextPanel, kind: model.Attention, cache: *ops.KVCache, q: []const f32, k: []const f32, v: []const f32) Error![]const f16 {
        try self.check(false);
        const b = self.backend;
        const panel = try self.validateFlash(kind, cache, q, k, v);
        const reply = try b.runFlash(panel, kind, cache, q, k, v, self.pool, self.cancel);
        b.recordAttention();
        return reply;
    }
};

/// One mailbox lease, two independent payload banks. Only the other bank
/// may be staged while a command is outstanding. As with TextPanel, discard
/// the whole tile on error and end the lease before reusing the backend.
pub const TextPair = struct {
    lease: TextPanel,

    const Op = enum(u32) {
        projection = wire.int8_projection,
        ffn = wire.int8_ffn,
        qkvg = wire.int8_qkvg,
        flash = 2,
    };
    const Flash = struct {
        kind: model.Attention,
        cache: *const ops.KVCache,
        position: usize,
        past: u32,
        kv: []const f16,
    };
    const History = struct {
        cache: *const ops.KVCache,
        snapshot: ops.KVCache,
        kv: []const f16,
        ffn_sequence: u32,
    };
    const Stage = struct { bank: u1, flash: ?Flash = null };
    // Keep permission to consume a QKVG reply on the owner, not in copies
    // of the handle. Only the exact scratch spans checked at issue are valid.
    const QkvgTicket = struct {
        scratch: [4][]f32 = undefined,
        reply: ?[]const f16 = null,

        fn take(self: *QkvgTicket, data: epilogue.Qkvg) Error!void {
            const ready = self.reply orelse return error.InvalidReply;
            self.reply = null;
            if (ready.ptr != data.reply.ptr or ready.len != data.reply.len) return error.InvalidReply;
            var count: usize = 0;
            for (data.scratch, self.scratch) |out, checked| {
                if (out.ptr != checked.ptr or out.len != checked.len) return error.InvalidShape;
                count += checked.len;
            }
            if (ready.len != count) return error.InvalidReply;
        }
    };
    const State = struct {
        n: usize = 0,
        staged: ?Stage = null,
        pending: ?struct { input: Stage, op: Op } = null,
        history: ?History = null,
        tickets: [2]QkvgTicket = @splat(.{}),
    };

    fn discard(self: *TextPair) void {
        const b = self.lease.backend;
        b.transport.discardPair();
        b.pair_state = .{};
    }

    pub fn end(self: *TextPair) void {
        if (!self.lease.current()) return;
        self.discard();
        self.lease.end();
    }

    fn check(self: *TextPair) Error!*State {
        if (!self.lease.current()) return error.Unavailable;
        const state = &self.lease.backend.pair_state;
        errdefer if (state.history != null) self.discard();
        if (self.lease.cancel) |token| try token.check();
        if (self.lease.n != state.n or !wire.pairRows(state.n)) return error.InvalidShape;
        return state;
    }

    pub fn input(self: *TextPair, bank: u1) Error![]f16 {
        const state = try self.check();
        errdefer if (state.history != null) self.discard();
        if (state.history != null) {
            const pending = state.pending orelse return error.InvalidShape;
            if (bank != 1 or pending.input.bank != 0 or pending.op != .qkvg) return error.InvalidShape;
        }
        const span = try self.lease.backend.transport.pairInput(bank, self.lease.n * config.Text.width);
        state.staged = .{ .bank = bank };
        return span;
    }

    /// With B's FFN outstanding, A owns a normalized hidden panel followed
    /// by unused space. Borrow the cache read-only through A's Flash staging.
    pub fn prepareHistory(self: *TextPair, cache: *const ops.KVCache) Error!void {
        if (!self.lease.current()) return error.Unavailable;
        errdefer self.discard();
        const state = try self.check();
        const pending = state.pending orelse return error.InvalidShape;
        const staged = state.staged orelse return error.InvalidShape;
        if (state.history != null or pending.op != .ffn or pending.input.bank != 1 or
            staged.bank != 0 or staged.flash != null or cache.next_position < 1024) return error.InvalidShape;
        const panel = try Panel.validateRing(model.attention(.text), cache, state.n);
        const transport = &self.lease.backend.transport;
        const tail = try transport.pairHistory(state.n, panel.past);
        if (overlaps(transport.worker.?.buffers[0].bytes, std.mem.asBytes(cache))) return error.AliasedOutput;
        try self.lease.checkFlashSources(&.{ cache.keys, cache.values });
        try panel.stageHistory(tail, cache, self.lease.pool, self.lease.cancel);
        if (self.lease.cancel) |token| try token.check();
        state.history = .{
            .cache = cache,
            .snapshot = cache.*,
            .kv = tail,
            .ffn_sequence = transport.pending.?.request.sequence,
        };
    }

    fn require(self: *TextPair, bank: u1, op: Op) Error!Stage {
        const state = try self.check();
        errdefer if (state.history != null) self.discard();
        if (state.history) |*history| {
            // Only A QKVG, then B QKVG, may intervene before A Flash.
            if (op != .qkvg or self.lease.backend.transport.sequence != history.ffn_sequence + bank)
                return error.InvalidShape;
        }
        if (state.pending != null) return error.Busy;
        const staged = state.staged orelse return error.InvalidShape;
        if (staged.bank != bank or (staged.flash != null) != (op == .flash)) {
            self.discard();
            return error.InvalidShape;
        }
        return staged;
    }

    fn issue(self: *TextPair, staged: Stage, op: Op, id: u32, past: u32, slot: u32, offset: u32) Error!void {
        const b = self.lease.backend;
        try b.transport.issuePair(staged.bank, @backingInt(op), id, self.lease.n, past, slot, offset, self.lease.cancel);
        b.pair_state.staged = null;
        b.pair_state.pending = .{ .input = staged, .op = op };
        b.pair_state.tickets[staged.bank].reply = null;
    }

    pub fn project(self: *TextPair, bank: u1, weight: Weight, m: usize) Error!void {
        const staged = try self.require(bank, .projection);
        errdefer self.discard();
        const p = try TextPanel.projectionFor(m);
        const address = try self.lease.backend.resolve(p, weight);
        try self.issue(staged, .projection, p.id, 0, address.slot, address.offset);
    }

    pub fn ffn(self: *TextPair, bank: u1, up: Weight, gate: Weight, down: Weight) Error!void {
        const staged = try self.require(bank, .ffn);
        errdefer self.discard();
        const refs = try self.lease.backend.resolveFfn(wire.text_ffn, up, gate, down);
        try self.issue(staged, .ffn, wire.text_ffn.up.id, refs[0], refs[1], refs[2]);
    }

    pub fn qkvg(self: *TextPair, bank: u1, weights: [4]Weight, outputs: [4][]f32) Error!void {
        const staged = try self.require(bank, .qkvg);
        errdefer self.discard();
        const refs = try self.lease.resolveQkvg(weights, outputs);
        if (self.lease.backend.pair_state.history) |*history| {
            for (outputs) |out| {
                try quant.disjoint(out, std.mem.asBytes(history.cache));
                try quant.disjoint(out, std.mem.sliceAsBytes(history.snapshot.keys));
                try quant.disjoint(out, std.mem.sliceAsBytes(history.snapshot.values));
            }
        }
        try self.issue(staged, .qkvg, refs[0], refs[1], refs[2], refs[3]);
        self.lease.backend.pair_state.tickets[bank].scratch = outputs;
    }

    /// Consume both checked replies in one ordinary full-attention request.
    /// Only the ordinary lease remains usable after the handoff.
    pub fn flashTail(self: *TextPair, comptime rows: usize, cache: *ops.KVCache, data: *const [2]epilogue.Qkvg) ![]const f16 {
        const state = try self.check();
        errdefer self.discard();
        if (state.pending != null or state.staged != null or state.history != null) return error.InvalidShape;
        // The 64-query DSP schedule reproduces 512-query reduction
        // boundaries only. In particular at 1024 keys it splits at 512,
        // while narrow B must keep its half-precision readout at 768.
        const expected: usize = if (state.n == 512) TextPanel.terminal_rows else 256;
        if (rows != expected) return error.InvalidShape;
        try self.lease.check(false);
        var future = cache.*;
        for (data, &state.tickets) |panel, *ticket| {
            try ticket.take(panel);
            if (panel.table.first != future.next_position) return error.PositionUnavailable;
            _ = try self.lease.validateQkvg(.text, cache, &future, panel.scratch);
            future.next_position += state.n; // validateRing checked the entire advance.
        }

        const b = self.lease.backend;
        const ctx = epilogue.Context{ .pool = self.lease.pool, .cancel = self.lease.cancel };
        const queries = rows * config.Text.width;
        // History staging skips both new KV panels, not just the live queries.
        const combined = Panel{
            .n = 2 * state.n,
            .past = cache.next_position,
            .kv_len = future.next_position * config.Text.kv_width,
        };
        const span = try b.transport.input(queries + 2 * combined.kv_len);
        errdefer b.transport.staged = 0;
        try epilogue.Qkvg.stageTail(data, ctx, span, combined.kv_len, queries);
        if (combined.past != 0) try combined.stageHistory(span[queries..], cache, ctx.pool, ctx.cancel);
        const reply = try b.transport.submit(2, @backingInt(model.Attention.text), rows, future.next_position - rows, 0, 0, ctx.cancel);
        b.recordAttention();
        state.* = .{};
        self.lease.n = rows;
        return reply;
    }

    /// Consume the bank's mapped reply directly into disposable scratch.
    /// No Flash command may use a partially prepared input on error.
    pub fn stageQkvg(self: *TextPair, bank: u1, kind: model.Attention, cache: *ops.KVCache, data: epilogue.Qkvg) !void {
        const state = try self.check();
        errdefer self.discard();
        try state.tickets[bank].take(data);
        const q = data.scratch[0];
        const transport = &self.lease.backend.transport;
        if (state.history) |*history| {
            const pending = state.pending orelse return error.InvalidShape;
            const ticket = if (transport.pending) |*t| t else return error.InvalidReply;
            if (bank != 0 or kind != .text or history.cache != cache or !std.meta.eql(history.snapshot, cache.*) or
                pending.op != .qkvg or pending.input.bank != 1 or ticket.bank != 1 or
                ticket.request.epoch != transport.worker.?.epoch or
                ticket.request.op != (wire.int8_qkvg | wire.bank_flag) or ticket.request.n != state.n or
                ticket.request.sequence != history.ffn_sequence + 2 or transport.sequence != history.ffn_sequence + 1)
                return error.InvalidShape;
        }
        // B sees the position after A, but the live ring cannot be updated
        // until A's completion and checked gate. Its staged KV is read-only.
        var future: ops.KVCache = undefined;
        const prefix = if (bank == 1) blk: {
            const pending = state.pending orelse return error.InvalidShape;
            if (pending.input.bank != 0 or pending.op != .flash) return error.InvalidShape;
            const first = pending.input.flash.?;
            if (first.kind != kind or first.cache != cache or first.position != cache.next_position)
                return error.InvalidShape;
            future = cache.*;
            future.next_position = try std.math.add(usize, first.position, self.lease.n);
            break :blk first.kv;
        } else null;
        const panel = try self.lease.validateQkvg(kind, cache, if (prefix != null) &future else cache, data.scratch);
        const span = try transport.pairInput(bank, q.len + 2 * panel.kv_len);
        if (state.history) |*history| {
            if (span[q.len..].ptr != history.kv.ptr or span.len - q.len != history.kv.len) return error.InvalidShape;
        }
        const pool = self.lease.pool;
        const cancel = self.lease.cancel;
        try data.stage(.{ .pool = pool, .cancel = cancel }, span, panel.kv_len);
        if (state.history != null) {
            state.history = null;
        } else if (prefix) |kv| {
            try panel.stageAfter(span[q.len..], kv, pool, cancel);
        } else if (panel.past != 0) {
            try panel.stageHistory(span[q.len..], cache, pool, cancel);
        }
        if (cancel) |token| try token.check();
        state.staged = .{ .bank = bank, .flash = .{
            .kind = kind,
            .cache = cache,
            .position = cache.next_position,
            .past = @intCast(panel.past),
            .kv = span[q.len..],
        } };
    }

    pub fn flash(self: *TextPair, bank: u1) Error!void {
        const staged = try self.require(bank, .flash);
        errdefer self.discard();
        const data = staged.flash.?;
        if (data.cache.next_position != data.position) return error.InvalidShape;
        try self.issue(staged, .flash, @backingInt(data.kind), data.past, 0, 0);
    }

    /// The matching bank's raw reply is borrowed until its next issue or
    /// end(). Account for the DSP command now, before another one can start.
    pub fn finish(self: *TextPair) Error![]const f16 {
        const state = try self.check();
        errdefer if (state.history != null) self.discard();
        const pending = state.pending orelse return error.InvalidReply;
        if (state.history != null and pending.op == .qkvg and pending.input.bank == 1) return error.InvalidShape;
        const b = self.lease.backend;
        errdefer self.discard();
        const reply = try b.transport.completePair();
        state.pending = null;
        switch (pending.op) {
            .projection => b.recordProjection(1),
            .ffn => b.recordFfn(),
            .qkvg => {
                state.tickets[pending.input.bank].reply = reply;
                b.recordProjection(4);
            },
            .flash => b.recordAttention(),
        }
        if (pending.op != .flash) b.int8_commands += 1;
        return reply;
    }
};

const Panel = struct {
    n: usize,
    past: usize,
    kv_len: usize,

    fn validate(kind: model.Attention, cache: ?*const ops.KVCache, q: []const f32, k: []const f32, v: []const f32, out: ?[]f32) Error!Panel {
        const a = model.attention(kind);
        const width = a.heads * a.dim;
        const kv = a.kv_heads * a.dim;
        const n = q.len / width;
        if (n == 0 or n > 512 or q.len != n * width or k.len != n * kv or v.len != k.len)
            return error.InvalidShape;
        if (out) |dst| {
            if (dst.len != q.len) return error.InvalidShape;
            for ([_][]const f32{ q, k, v }) |input| try quant.disjoint(dst, std.mem.sliceAsBytes(input));
        }
        if (a.bidirectional) {
            if (cache != null or n != config.Depth.max_positions) return error.InvalidShape;
            return .{ .n = n, .past = 0, .kv_len = k.len };
        }
        const ring = cache orelse return error.InvalidShape;
        const panel = try validateRing(a, ring, n);
        for ([_][]f32{ ring.keys, ring.values }) |bank| {
            if (out) |dst| try quant.disjoint(dst, std.mem.sliceAsBytes(bank));
            // The caller must be able to append the current panel afterwards.
            try quant.disjoint(bank, std.mem.sliceAsBytes(k));
            try quant.disjoint(bank, std.mem.sliceAsBytes(v));
        }
        return panel;
    }

    fn validateRing(a: model.Attn, ring: *const ops.KVCache, n: usize) Error!Panel {
        const kv = a.kv_heads * a.dim;
        if (ring.kv_heads != a.kv_heads or ring.head_dim != a.dim or ring.capacity == 0) return error.InvalidShape;
        const count = try std.math.mul(usize, ring.capacity, kv);
        if (count > std.math.maxInt(usize) / @sizeOf(f32)) return error.Overflow;
        if (ring.keys.len != count or ring.values.len != count) return error.InvalidShape;
        const end = try std.math.add(usize, ring.next_position, n);
        if (a.window == 0 and end > config.Text.max_seq) return error.UnsupportedShape;
        const past = if (a.window == 0) ring.next_position else @min(ring.next_position, a.window - 1);
        if (past > ring.capacity) return error.InvalidShape;
        try quant.disjoint(ring.keys, std.mem.sliceAsBytes(ring.values));
        return .{ .n = n, .past = past, .kv_len = (past + n) * kv };
    }

    fn stagingPool(self: Panel, pool: ?*workers.Pool) ?*workers.Pool {
        // DSP commands between decode steps can outlast the workers' spin.
        // Amortize a wakeup over both visible KV banks, not the ring capacity.
        return if (self.n == 1 and self.past + self.n < config.Text.window) null else pool;
    }

    fn stage(self: Panel, input: []f16, cache: ?*const ops.KVCache, q: []const f32, k: []const f32, v: []const f32, pool: ?*workers.Pool, cancel: ?*const workers.CancelToken) Error!void {
        const staging_pool = self.stagingPool(pool);
        if (self.past == 0) return convertPanel(.stage, input, &.{ .{ .wide = q }, .{ .wide = k }, .{ .wide = v } }, staging_pool, cancel);
        return self.stageRing(input, cache.?, .{ .{ .wide = q }, .{ .wide = k }, .{ .wide = v } }, staging_pool, cancel);
    }

    fn stageRing(self: Panel, input: []f16, ring: *const ops.KVCache, current: [3]StageRun, pool: ?*workers.Pool, cancel: ?*const workers.CancelToken) Error!void {
        // Stream each destination bank in order, reading at most two physical
        // runs. Skip expired slots and leave the ring untouched for the caller.
        const first = (ring.next_position - self.past) % ring.capacity;
        const start = first * ring.kv_heads * ring.head_dim;
        const prefix = self.past * ring.kv_heads * ring.head_dim;
        const split = @min(prefix, ring.keys.len - start);
        return convertPanel(.stage, input, &.{
            current[0],
            .{ .wide = ring.keys[start..][0..split] },
            .{ .wide = ring.keys[0 .. prefix - split] },
            current[1],
            .{ .wide = ring.values[start..][0..split] },
            .{ .wide = ring.values[0 .. prefix - split] },
            current[2],
        }, pool, cancel);
    }

    fn stageHistory(self: Panel, tail: []f16, cache: *const ops.KVCache, pool: ?*workers.Pool, cancel: ?*const workers.CancelToken) Error!void {
        const gap: StageRun = .{ .gap = self.n * config.Text.kv_width };
        return self.stageRing(tail, cache, .{ .{ .gap = 0 }, gap, gap }, pool, cancel);
    }

    fn stageAfter(self: Panel, tail: []f16, previous: []const f16, pool: ?*workers.Pool, cancel: ?*const workers.CancelToken) Error!void {
        // A already packed history followed by all its new rows in each
        // bank. B needs either the entire bank or just its sliding suffix.
        const prefix = self.past * config.Text.kv_width;
        const current = self.n * config.Text.kv_width;
        const split = previous.len / 2;
        if (previous.len % 2 != 0 or prefix > split) return error.InvalidShape;
        return convertPanel(.stage, tail, &.{
            .{ .checked = previous[split - prefix .. split] },
            .{ .gap = current },
            .{ .checked = previous[previous.len - prefix ..] },
            .{ .gap = current },
        }, pool, cancel);
    }
};

const StageRun = union(enum) { wide: []const f32, checked: []const f16, gap: usize };

// Partition only actual work. Gaps advance the wire address but consume no
// worker tiles, even when the prepared prefix dwarfs the current matrices.
fn convertPanel(
    comptime direction: enum { stage, publish },
    halves: if (direction == .stage) []f16 else []const f16,
    runs: if (direction == .stage) []const StageRun else []const []f32,
    pool: ?*workers.Pool,
    cancel: ?*const workers.CancelToken,
) Error!void {
    var count = halves.len;
    if (direction == .stage) {
        var remaining = halves.len;
        for (runs) |run| {
            const len = switch (run) {
                .gap => |gap| gap,
                inline else => |src| src.len,
            };
            if (len > remaining) return error.InvalidShape;
            remaining -= len;
            if (run == .gap) count -= len;
        }
        if (remaining != 0) return error.InvalidShape;
    }
    const Job = struct {
        buffer: @TypeOf(halves),
        matrices: @TypeOf(runs),
        invalid: std.atomic.Value(bool) = .init(false),

        fn tile(self: *const @This(), begin: usize, end: usize) Error!void {
            var offset: usize = 0;
            var skipped: usize = 0;
            for (self.matrices) |matrix| {
                const len = if (direction == .stage) switch (matrix) {
                    .gap => |gap| {
                        skipped += gap;
                        continue;
                    },
                    inline else => |run| run.len,
                } else matrix.len;
                const lo = @max(begin, offset);
                const hi = @min(end, offset + len);
                if (lo < hi) {
                    if (direction == .stage) {
                        const dst = self.buffer[skipped + lo .. skipped + hi];
                        switch (matrix) {
                            .wide => |src| try narrow(dst, src[lo - offset .. hi - offset]),
                            .checked => |src| @memcpy(dst, src[lo - offset .. hi - offset]),
                            .gap => unreachable,
                        }
                    } else widen(matrix[lo - offset .. hi - offset], self.buffer[lo..hi]);
                }
                offset += len;
                if (offset >= end) break;
            }
        }

        fn work(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
            const job: *@This() = @ptrCast(@alignCast(raw));
            if (direction == .stage and job.invalid.load(.monotonic)) return;
            job.tile(begin, end) catch job.invalid.store(true, .monotonic);
        }
    };
    var job: Job = .{ .buffer = halves, .matrices = runs };
    if (pool) |p| {
        const row = config.Text.width + 2 * config.Text.kv_width;
        const threshold: usize = if (p.supportsHotJobs()) 32 * row else 128 * row;
        if (p.spawned != 0 and count >= threshold) {
            const grain: usize = if (count < 128 * row) 4096 else 16 * 1024;
            // Staging precedes a DSP request; publication feeds a host job.
            const rows: u32 = @intCast(@min(512, count / row));
            const us: u32 = if (direction == .stage) @max(1600, 500 + 24 * rows) else 500;
            p.runHot(count, grain, &job, Job.work, cancel, us * std.time.ns_per_us) catch |err| return switch (err) {
                error.InvalidGrain => unreachable,
                error.Closed => error.Unavailable,
                else => |e| e,
            };
            if (direction == .stage and job.invalid.load(.monotonic)) return error.NonFinite;
            return;
        }
    }
    // Bound cancellation latency for long histories even without a pool.
    const token = cancel orelse return job.tile(0, count);
    var begin: usize = 0;
    while (begin < count) {
        try token.check();
        const end = @min(begin + 256 * 1024, count);
        try job.tile(begin, end);
        begin = end;
    }
}

const Wide = @Vector(8, f32);
const Half = @Vector(8, f16);

// All model inputs and KV runs span whole 32-element tiles. Independent
// maxima keep the NEON conversion pairs off a single reduction chain.
fn narrow(noalias dst: []f16, noalias src: []const f32) Error!void {
    @setFloatMode(.strict);
    std.debug.assert(src.len == dst.len and src.len % 32 == 0);
    const Bits = @Vector(8, u32);
    var peaks: [4]Bits = @splat(@splat(0));
    var i: usize = 0;
    while (i < src.len) : (i += 32) {
        inline for (0..4) |j| {
            const offset = i + 8 * j;
            const x: Wide = src[offset..][0..8].*;
            peaks[j] = @max(peaks[j], @as(Bits, @bitCast(@abs(x))));
            dst[offset..][0..8].* = @as(Half, @floatCast(x));
        }
    }
    const peak = @max(peaks[0], peaks[1], peaks[2], peaks[3]);
    const limit: f32 = std.math.floatMax(f16);
    if (@reduce(.Max, peak) > @as(u32, @bitCast(limit))) return error.NonFinite;
}

fn publish(reply: []const f16, out: []f32, cancel: ?*const workers.CancelToken) Error!void {
    return publishAll(reply, &.{out}, null, cancel);
}

// Transport has already validated the ticket, epoch and completion status.
// Validate the entire borrowed reply (including non-tile head tails) before
// committing any output. HMX can saturate to either signed maximum finite.
fn publishAll(reply: []const f16, outputs: []const []f32, pool: ?*workers.Pool, cancel: ?*const workers.CancelToken) Error!void {
    var count: usize = 0;
    for (outputs) |out| count += out.len;
    if (reply.len != count) return error.InvalidReply;
    const Bits = @Vector(8, u16);
    var peaks: [4]Bits = @splat(@splat(0));
    var i: usize = 0;
    while (reply.len - i >= 32) : (i += 32) {
        inline for (0..4) |j| {
            const bits: Bits = @bitCast(reply[i + j * 8 ..][0..8].*);
            peaks[j] = @max(peaks[j], bits & @as(Bits, @splat(0x7fff)));
        }
    }
    var peak = @max(peaks[0], peaks[1], peaks[2], peaks[3]);
    while (reply.len - i >= 8) : (i += 8) {
        const bits: Bits = @bitCast(reply[i..][0..8].*);
        peak = @max(peak, bits & @as(Bits, @splat(0x7fff)));
    }
    if (@reduce(.Max, peak) >= 0x7bff) return error.NonFinite;
    for (reply[i..]) |x| if (@as(u16, @bitCast(x)) & 0x7fff >= 0x7bff) return error.NonFinite;
    if (cancel) |token| try token.check();
    // Commit point: after the last cancellation check every matrix must be
    // written. The pool can reject dispatch, but cannot interrupt a commit.
    return convertPanel(.publish, reply, outputs, pool, null);
}

fn widen(noalias out: []f32, noalias reply: []const f16) void {
    var i: usize = 0;
    while (reply.len - i >= 32) : (i += 32) {
        inline for (0..4) |j| {
            const offset = i + j * 8;
            const x: Half = reply[offset..][0..8].*;
            out[offset..][0..8].* = @as(Wide, @floatCast(x));
        }
    }
    while (reply.len - i >= 8) : (i += 8) {
        const x: Half = reply[i..][0..8].*;
        out[i..][0..8].* = @as(Wide, @floatCast(x));
    }
    for (out[i..], reply[i..]) |*y, x| y.* = x;
}

test "Hexagon registers distinct model slots and translates only proven aliases" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var files: [5]gguf.Model = undefined;
    files[0] = try @import("../omni_image_test.zig").fixture(tmp.dir);
    var loaded: usize = 1;
    defer for (files[0..loaded]) |*file| file.deinit();
    for (files[1..]) |*file| {
        file.* = try gguf.Model.load(testing.allocator, testing.io, "model.gguf", .{ .dir = tmp.dir });
        loaded += 1;
    }
    var backend: Backend = .{ .state = .idle };
    defer backend.forgetImages();
    const sources = [_]Source{
        .{ .file = &files[0] },
        .{ .file = &files[1], .aliases = &.{ &files[2], &files[3] } },
    };
    try backend.loadImages(testing.io, &sources);
    const p = model.find(16, 2048).?;
    for (files[0..4], 0..) |*file, i| {
        const view = file.findTensor("blk.2.attn_gate.weight").?;
        const resolved = try backend.resolve(p, .{ .dtype = view.dtype, .data = view.data });
        try testing.expectEqual(@as(u32, if (i == 0) 1 else 2), resolved.slot);
        try testing.expectError(error.UnsupportedShape, backend.resolve(p, .{ .dtype = view.dtype, .data = file.findTensor("unused.attn_gate.weight").?.data }));
        try testing.expectError(error.InvalidShape, backend.resolve(p, .{ .dtype = .F32, .data = view.data }));
        const out: []f32 = @constCast(std.mem.bytesAsSlice(f32, file.mapping[0..4]));
        try testing.expectError(error.AliasedOutput, backend.checkDestination(out));
    }
    const outsider = files[4].findTensor("blk.2.attn_gate.weight").?;
    try testing.expectError(error.UnsupportedShape, backend.resolve(p, .{ .dtype = outsider.dtype, .data = outsider.data }));
    try testing.expectError(error.Busy, backend.prepare(testing.io, &sources));
    try backend.clearWeights();
    try testing.expectError(error.Unavailable, backend.resolve(p, .{ .dtype = outsider.dtype, .data = outsider.data }));
}

test "Hexagon rejects ambiguous or mismatched mappings without retaining the first model" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var file = try @import("../omni_image_test.zig").fixture(tmp.dir);
    defer file.deinit();
    var other = try gguf.Model.load(testing.allocator, testing.io, "model.gguf", .{ .dir = tmp.dir });
    defer other.deinit();
    var backend: Backend = .{ .state = .idle };
    defer backend.forgetImages();
    const first: Source = .{ .file = &file };
    try testing.expectError(error.InvalidShape, backend.prepare(testing.io, &.{ first, first }));
    try testing.expectError(error.InvalidShape, backend.prepare(testing.io, &.{ first, .{ .file = &other, .aliases = &.{&file} } }));
    var truncated = file;
    truncated.mapping = file.mapping[0 .. file.mapping.len - 1];
    try testing.expectError(error.FileMismatch, backend.prepare(testing.io, &.{ first, .{ .file = &other, .aliases = &.{&truncated} } }));
    // Both images are valid but no transport is attached.
    try testing.expectError(error.Unavailable, backend.prepare(testing.io, &.{ first, .{ .file = &other } }));
    try testing.expectEqual(0, backend.image_count);
    try testing.expectEqual(0, backend.mapping_count);
}

test "Hexagon window packs wrapped history before current keys and values without consuming the ring" {
    const kv = config.Codec.kv_width;
    const window = config.Codec.window;
    var keys: [window * kv]f32 = @splat(std.math.nan(f32));
    var values: [window * kv]f32 = @splat(std.math.nan(f32));
    var ring = try ops.KVCache.init(config.Codec.kv_heads, config.Codec.head_dim, &keys, &values);
    ring.next_position = window + 4;
    // Slot four is already outside the first query's window and must be skipped.
    for (5..ring.next_position) |pos| {
        const start = pos % window * kv;
        const x: f32 = @floatFromInt(pos);
        @memset(keys[start..][0..kv], x);
        @memset(values[start..][0..kv], -x);
    }
    const q: [2 * config.Codec.width]f32 = @splat(99);
    var k: [2 * kv]f32 = undefined;
    var v: [2 * kv]f32 = undefined;
    for (0..2) |i| {
        const x: f32 = @floatFromInt(ring.next_position + i);
        @memset(k[i * kv ..][0..kv], x);
        @memset(v[i * kv ..][0..kv], -x);
    }
    var out: [q.len]f32 = undefined;
    const panel = try Panel.validate(.codec, &ring, &q, &k, &v, &out);
    try std.testing.expectEqual(window - 1, panel.past);
    const bank = (window + 1) * kv;
    var input: [q.len + 2 * bank]f16 = undefined;
    try panel.stage(&input, &ring, &q, &k, &v, null, null);
    try std.testing.expect(std.mem.allEqual(f16, input[0..q.len], 99));
    for (0..window + 1) |i| {
        const x: f16 = @floatFromInt(5 + i);
        try std.testing.expect(std.mem.allEqual(f16, input[q.len + i * kv ..][0..kv], x));
        try std.testing.expect(std.mem.allEqual(f16, input[q.len + bank + i * kv ..][0..kv], -x));
    }
    try std.testing.expectEqual(window + 4, ring.next_position);
    try std.testing.expect(std.math.isNan(ring.keys[4 * kv]));
}

test "Hexagon parallel text staging matches serial across a wrapped history and rejects a bad live slot" {
    const testing = std.testing;
    const text = config.Text;
    const n = 65;
    const bank = text.window * text.kv_width;
    const data = try testing.allocator.alloc(f32, 2 * bank + n * (text.width + 2 * text.kv_width));
    defer testing.allocator.free(data);
    for (data, 0..) |*x, i| x.* = @floatFromInt(i % 2039);
    var ring = try ops.KVCache.init(text.kv_heads, text.head_dim, data[0..bank], data[bank .. 2 * bank]);
    ring.next_position = text.window + 4;
    ring.keys[4 * text.kv_width] = std.math.nan(f32); // Expired.
    const q = data[2 * bank ..][0 .. n * text.width];
    const k = data[2 * bank + q.len ..][0 .. n * text.kv_width];
    const v = data[2 * bank + q.len + k.len ..];
    const panel = try Panel.validate(.sliding, &ring, q, k, v, null);
    const expected = try testing.allocator.alloc(f16, q.len + 2 * panel.kv_len);
    defer testing.allocator.free(expected);
    const actual = try testing.allocator.alloc(f16, expected.len);
    defer testing.allocator.free(actual);
    try panel.stage(expected, &ring, q, k, v, null, null);
    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    var token: workers.CancelToken = .{};
    try panel.stage(actual, &ring, q, k, v, &pool, &token);
    try testing.expectEqualSlices(f16, expected, actual);
    token.cancel();
    try testing.expectError(error.Cancelled, panel.stage(actual, &ring, q, k, v, &pool, &token));
    ring.values[4 * text.kv_width - 1] = -65505;
    try testing.expectError(error.NonFinite, panel.stage(actual, &ring, q, k, v, &pool, null));
    try testing.expectEqual(text.window + 4, ring.next_position);
}

test "Hexagon paired history skips current rows and copies only the live suffix of the previous bank" {
    const testing = std.testing;
    const text = config.Text;
    const n = 2;
    const past = 3;
    const live = past * text.kv_width;
    const bank = (past + n) * text.kv_width;
    var keys: [bank]f32 = @splat(std.math.nan(f32));
    var values: [bank]f32 = @splat(std.math.nan(f32));
    @memset(keys[0..live], 7);
    @memset(values[0..live], -7);
    var cache = try ops.KVCache.init(text.kv_heads, text.head_dim, &keys, &values);
    cache.next_position = past;
    const q: [n * text.width]f32 = @splat(1);
    const k: [n * text.kv_width]f32 = @splat(2);
    const v: [n * text.kv_width]f32 = @splat(3);
    const panel = try Panel.validate(.text, &cache, &q, &k, &v, null);
    var input: [q.len + 2 * bank]f16 = @splat(-9);
    const tail = input[q.len..];
    var token: workers.CancelToken = .{};
    token.cancel();
    try testing.expectError(error.Cancelled, panel.stageHistory(tail, &cache, null, &token));
    try testing.expectError(error.InvalidShape, panel.stageHistory(tail[0 .. tail.len - 1], &cache, null, null));
    try testing.expect(std.mem.allEqual(f16, &input, -9));
    try panel.stageHistory(tail, &cache, null, null);
    try testing.expect(std.mem.allEqual(f16, input[0..q.len], -9));
    try testing.expect(std.mem.allEqual(f16, tail[0..live], 7));
    try testing.expect(std.mem.allEqual(f16, tail[live..bank], -9));
    try testing.expect(std.mem.allEqual(f16, tail[bank..][0..live], -7));
    try testing.expect(std.mem.allEqual(f16, tail[bank + live ..], -9));
    var previous: [tail.len]f16 = @splat(std.math.nan(f16));
    @memset(previous[bank - live .. bank], 5);
    @memset(previous[previous.len - live ..], -5);
    try testing.expectError(error.InvalidShape, panel.stageAfter(tail[1..], &previous, null, null));
    try panel.stageAfter(tail, &previous, null, null);
    try testing.expect(std.mem.allEqual(f16, tail[0..live], 5));
    try testing.expect(std.mem.allEqual(f16, tail[live..bank], -9));
    try testing.expect(std.mem.allEqual(f16, tail[bank..][0..live], -5));
    try testing.expect(std.mem.allEqual(f16, tail[bank + live ..], -9));
    values[live - 1] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, panel.stageHistory(tail, &cache, null, null));
    try testing.expectEqual(past, cache.next_position);
}

test "Hexagon rejects half overflow and never publishes a bad or cancelled reply tail" {
    var src: [64]f32 = @splat(1);
    var halves: [src.len]f16 = undefined;
    for ([_]f32{ 65505, -70000, std.math.inf(f32), std.math.nan(f32) }, 0..) |bad, lane| {
        src[lane * 8 + 7] = bad;
        try std.testing.expectError(error.NonFinite, narrow(&halves, &src));
        src[lane * 8 + 7] = 1;
    }
    var reply: [41]f16 = @splat(2);
    const sentinel: [reply.len]f32 = @splat(-1);
    var out = sentinel;
    try std.testing.expectError(error.InvalidReply, publish(reply[0..40], &out, null));
    for ([_]usize{ 7, 15, 23, 31, 39, 40 }) |i| {
        for ([_]f16{ 65504, -65504, std.math.inf(f16), std.math.nan(f16) }) |bad| {
            reply[i] = bad;
            try std.testing.expectError(error.NonFinite, publish(&reply, &out, null));
            try std.testing.expectEqualSlices(f32, &sentinel, &out);
        }
        reply[i] = 2;
    }
    reply[40] = 3;
    var token: workers.CancelToken = .{};
    token.cancel();
    try std.testing.expectError(error.Cancelled, publish(&reply, &out, &token));
    try std.testing.expectEqualSlices(f32, &sentinel, &out);
    try publish(&reply, &out, null);
    try std.testing.expect(std.mem.allEqual(f32, out[0..40], 2));
    try std.testing.expectEqual(@as(f32, 3), out[40]);
}

test "Hexagon text lease excludes teardown, consumes failed inputs and rejects stale owners" {
    const testing = std.testing;
    var backend: Backend = .{};
    try testing.expectError(error.Unavailable, backend.beginText(2, null));
    var arena: [wire.input_offset + 2 * 3072 * 2]u8 align(128) = @splat(0);
    var worker: @TypeOf(backend.transport.worker.?.*) = .{ .timeout_ms = 1, .epoch = 45 };
    worker.buffers[0].bytes = &arena;
    backend = .{ .state = .active, .image_count = 1, .transport = .{ .phase = .active, .worker = &worker } };
    for ([_]usize{ 0, 513 }) |n| try testing.expectError(error.InvalidShape, backend.beginText(n, null));
    backend.int8_prefill = true;
    var token: workers.CancelToken = .{};
    var first = try backend.beginText(1, &token);
    try testing.expect(!first.useInt8());
    try testing.expectError(error.InvalidShape, first.terminalInput());
    try testing.expectError(error.Busy, backend.close());
    try testing.expectError(error.Busy, backend.clearWeights());
    try testing.expectError(error.Busy, backend.beginText(2, null));
    const weight: Weight = .{ .dtype = .Q4_0, .data = &.{} };
    try testing.expectError(error.InvalidShape, first.project(weight, 16));
    try testing.expectEqual(2048, (try first.input()).len);
    try testing.expectError(error.UnsupportedShape, first.project(weight, 16));
    try testing.expectError(error.InvalidShape, first.project(weight, 16));
    _ = try first.input();
    token.cancel();
    try testing.expectError(error.Cancelled, first.ffn(weight, weight, weight));
    first.end();
    try testing.expectError(error.Cancelled, backend.beginText(1, &token));
    var next = try backend.beginText(2, null);
    defer next.end();
    try testing.expectError(error.InvalidShape, next.project(weight, 16));
    _ = try next.input();
    first.discardInput();
    first.end();
    try testing.expectError(error.Unavailable, first.input());
    try testing.expectError(error.Busy, backend.close());
    try testing.expectError(error.UnsupportedShape, next.project(weight, 16));

    var keys: [2 * 512]f32 = @splat(0);
    var values: [2 * 512]f32 = @splat(0);
    var ring = try ops.KVCache.init(config.Text.kv_heads, config.Text.head_dim, &keys, &values);
    const q: [2 * 2048]f32 = @splat(1);
    const k: [2 * 512]f32 = @splat(2);
    var v: [2 * 512]f32 = @splat(3);
    try testing.expectError(error.AliasedOutput, next.flash(.text, &ring, &q, &keys, &v));
    try testing.expectError(error.InvalidShape, next.flash(.text, &ring, q[0..2048], k[0..512], v[0..512]));
    v[v.len - 1] = std.math.nan(f32);
    try testing.expectError(error.NonFinite, next.flash(.text, &ring, &q, &k, &v));
    try testing.expectError(error.InvalidShape, next.project(weight, 16));
    try testing.expectEqual(0, ring.next_position);
    try testing.expectEqual(0, backend.attentions);
}

test "Hexagon paired text keeps both banks on the leased row count" {
    const testing = std.testing;
    var backend: Backend = .{ .state = .active, .image_count = 1 };
    var worker: @TypeOf(backend.transport.worker.?.*) = .{ .timeout_ms = 1, .epoch = 47 };
    const arena = try testing.allocator.alignedAlloc(u8, .fromByteUnits(128), wire.input_offset + 512 * config.Text.width * @sizeOf(f16));
    defer testing.allocator.free(arena);
    worker.buffers[0].bytes = arena;
    backend.transport = .{ .phase = .active, .worker = &worker };

    try testing.expectError(error.Unavailable, backend.beginPair(256, null, null));
    backend.int8_prefill = true;
    for ([_]usize{ 1, 128, 255, 257, 384, 511, 513 }) |n|
        try testing.expectError(error.InvalidShape, backend.beginPair(n, null, null));
    var keys: [config.Text.kv_width]f32 = @splat(1);
    var values: [config.Text.kv_width]f32 = @splat(-1);
    var cache = try ops.KVCache.init(config.Text.kv_heads, config.Text.head_dim, &keys, &values);
    const empty: [2]epilogue.Qkvg = @splat(.{
        .reply = &.{},
        .scratch = @splat(&.{}),
        .qw = &.{},
        .kw = &.{},
        .rope = .{ .n_rot = config.Text.head_dim, .theta = config.Text.rope_theta, .layout = .rotate_half },
        .table = .{ .first = 0, .n_rot = config.Text.head_dim, .theta = config.Text.rope_theta, .entries = &.{} },
    });
    inline for (.{ 256, 512 }) |n| {
        const rows = if (n == 256) 256 else TextPanel.terminal_rows;
        const wrong = if (n == 256) TextPanel.terminal_rows else 256;
        var invalid = try backend.beginPair(n, null, null);
        try testing.expectError(error.InvalidShape, invalid.flashTail(wrong, &cache, &empty));
        invalid.end();
        var missing = try backend.beginPair(n, null, null);
        try testing.expectError(error.InvalidReply, missing.flashTail(rows, &cache, &empty));
        missing.end();
        var token: workers.CancelToken = .{};
        var pair = try backend.beginPair(n, &token, null);
        try testing.expectError(error.InvalidShape, pair.lease.terminalInput());
        var inconsistent = pair;
        inconsistent.lease.n = if (n == 256) 512 else 256;
        try testing.expectError(error.InvalidShape, inconsistent.input(0));
        try testing.expectEqual(n * config.Text.width, (try pair.input(0)).len);
        token.cancel();
        try testing.expectError(error.Cancelled, pair.flashTail(rows, &cache, &empty));
        try testing.expectError(error.Cancelled, pair.input(1));
        pair.end();
        try testing.expectError(error.Unavailable, pair.input(0));

        var panel = try backend.beginText(n, null);
        defer panel.end();
        try testing.expectEqual(TextPanel.terminal_rows * config.Text.width, (try panel.terminalInput()).len);
        // A retired pair must not clear the new owner's staged suffix.
        try testing.expectError(error.Unavailable, pair.lease.terminalInput());
        try testing.expectError(error.Unavailable, pair.flashTail(rows, &cache, &empty));
        try testing.expectEqual(0, cache.next_position);
        try testing.expectEqual(0, backend.attentions);
        try testing.expectError(error.UnsupportedShape, panel.project(.{ .dtype = .Q4_0, .data = &.{} }, 16));
    }
}

test "Hexagon terminal Flash gates only the live suffix without staging a rejected input" {
    const testing = std.testing;
    const text = config.Text;
    const keep = TextPanel.terminal_rows;
    const count = keep * text.width;
    const arena = try testing.allocator.alignedAlloc(u8, .fromByteUnits(128), wire.input_offset + (count + 1) * @sizeOf(f16));
    defer testing.allocator.free(arena);
    const input = std.mem.bytesAsSlice(f16, arena[wire.input_offset..]);
    var backend: Backend = .{ .state = .active, .image_count = 1, .int8_prefill = true };
    var worker: @TypeOf(backend.transport.worker.?.*) = .{ .timeout_ms = 1, .epoch = 48 };
    worker.buffers[0].bytes = arena;
    backend.transport = .{ .phase = .active, .worker = &worker };

    const raw = try testing.allocator.alloc(f16, 256 * text.width);
    defer testing.allocator.free(raw);
    for (raw, 0..) |*x, i| x.* = @floatFromInt((i * 13 + i / text.width) % 521);
    var scales: [256 * text.heads]f32 = undefined;
    for (&scales, 0..) |*x, i| x.* = @as(f32, @floatFromInt(i % 37)) / 37;
    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();

    // The ordinary lease inherits 256 rows from narrow B, 64 from wide B.
    for ([_]usize{ 256, keep }) |rows| {
        const reply = raw[0 .. rows * text.width];
        const gates = scales[0 .. rows * text.heads];
        const skip = reply.len - count;
        var token: workers.CancelToken = .{};
        var panel = try backend.beginText(rows, &token);
        panel.pool = &pool;
        @memset(input, -1);
        try testing.expectError(error.InvalidShape, panel.gateTerminal(reply[1..], gates));
        try testing.expectError(error.InvalidShape, panel.gateTerminal(reply, gates[1..]));
        const bad = if (skip == 0) reply.len - 1 else skip - 1;
        const saved = reply[bad];
        reply[bad] = -65504;
        try testing.expectError(error.NonFinite, panel.gateTerminal(reply, gates));
        reply[bad] = saved;
        try testing.expectEqual(rows, panel.n);
        try testing.expectEqual(0, backend.transport.staged);
        token.cancel();
        try testing.expectError(error.Cancelled, panel.gateTerminal(reply, gates));
        panel.end();

        var next = try backend.beginText(rows, null);
        defer next.end();
        next.pool = &pool;
        try next.gateTerminal(reply, gates);
        try testing.expectEqual(keep, next.n);
        try testing.expectError(error.Unavailable, panel.gateTerminal(reply, gates));
        try testing.expectEqual(count, backend.transport.staged);
        for (reply[skip..], input[0..count], skip..) |x, y, i|
            try testing.expectEqual(@as(f16, @floatCast(@as(f32, x) * gates[i / text.head_dim])), y);
        try testing.expectEqual(-1, input[count]);
    }
}

test "Hexagon QKVG rejects malformed panels and overlapping spans before submission" {
    const testing = std.testing;
    var backend: Backend = .{ .state = .active, .image_count = 1 };
    var arena: [wire.input_offset + 2 * 2048 * 2]u8 align(128) = @splat(0);
    var worker: @TypeOf(backend.transport.worker.?.*) = .{ .timeout_ms = 1, .epoch = 46 };
    worker.buffers[0].bytes = &arena;
    backend.transport = .{ .phase = .active, .worker = &worker };
    var panel = try backend.beginText(2, null);
    defer panel.end();
    var q: [2 * 2048]f32 = @splat(-1);
    var k: [2 * 512]f32 = @splat(-2);
    var v: [2 * 512]f32 = @splat(-3);
    var gate: [2 * 16]f32 = @splat(-4);
    const outputs = [4][]f32{ &q, &k, &v, &gate };
    const bytes = [_]u8{ 1, 2, 3, 4 };
    var weights: [4]Weight = undefined;
    for (&weights, 0..) |*weight, i| weight.* = .{ .dtype = .Q4_0, .data = bytes[i..][0..1] };

    try testing.expectError(error.InvalidShape, panel.qkvg(weights, outputs));
    _ = try panel.input();
    try testing.expectError(error.InvalidShape, panel.qkvg(weights, .{ &q, &k, &v, gate[0..31] }));
    const x = try panel.input();
    const alias: []f32 = @alignCast(std.mem.bytesAsSlice(f32, std.mem.sliceAsBytes(x[x.len - 64 ..])));
    try testing.expectError(error.AliasedOutput, panel.qkvg(weights, .{ &q, &k, &v, alias }));
    _ = try panel.input();
    try testing.expectError(error.AliasedOutput, panel.qkvg(weights, .{ &q, &k, &v, k[992..] }));
    _ = try panel.input();
    weights[3].data = std.mem.sliceAsBytes(v[1023..]);
    try testing.expectError(error.AliasedOutput, panel.qkvg(weights, outputs));
    const staged = try panel.input();
    weights[3].data = std.mem.sliceAsBytes(staged[staged.len - 1 ..]);
    try testing.expectError(error.AliasedOutput, panel.qkvg(weights, outputs));
    _ = try panel.input();
    weights[3].data = weights[2].data;
    try testing.expectError(error.AliasedOutput, panel.qkvg(weights, outputs));
    try testing.expectError(error.InvalidShape, panel.qkvg(weights, outputs));
    for (outputs, [_]f32{ -1, -2, -3, -4 }) |out, sentinel| try testing.expect(std.mem.allEqual(f32, out, sentinel));
    try testing.expectEqual(0, backend.projections);
    try testing.expectEqual(0, backend.deviceTimes().projection_us);
}

test "Hexagon QKVG publishes all four matrices or none on an odd panel" {
    const testing = std.testing;
    var pool: workers.Pool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    try checkQkvgPublish(1, null);
    try checkQkvgPublish(3, null);
    try checkQkvgPublish(129, &pool);
}

fn checkQkvgPublish(n: usize, pool: ?*workers.Pool) !void {
    const testing = std.testing;
    const reply = try testing.allocator.alloc(f16, n * 3088);
    defer testing.allocator.free(reply);
    @memset(reply[0 .. n * 2048], 1);
    @memset(reply[n * 2048 .. n * 2560], -2);
    @memset(reply[n * 2560 .. n * 3072], 3);
    @memset(reply[n * 3072 ..], -4);
    // Reverse the destinations so an accidental contiguous write cannot pass.
    const out = try testing.allocator.alloc(f32, reply.len);
    defer testing.allocator.free(out);
    @memset(out, 9);
    const outputs = [4][]f32{ out[n * 1040 ..], out[n * 528 .. n * 1040], out[n * 16 .. n * 528], out[0 .. n * 16] };
    try testing.expectError(error.InvalidReply, publishAll(reply[0 .. reply.len - 1], &outputs, pool, null));
    for ([_]f16{ -65504, 65504, std.math.inf(f16), std.math.nan(f16) }) |bad| {
        reply[reply.len - 1] = bad;
        try testing.expectError(error.NonFinite, publishAll(reply, &outputs, pool, null));
        try testing.expect(std.mem.allEqual(f32, out, 9));
    }
    reply[reply.len - 1] = -4;
    var token: workers.CancelToken = .{};
    token.cancel();
    try testing.expectError(error.Cancelled, publishAll(reply, &outputs, pool, &token));
    try testing.expect(std.mem.allEqual(f32, out, 9));
    try publishAll(reply, &outputs, pool, null);
    for (outputs, [_]f32{ 1, -2, 3, -4 }) |dst, expected| try testing.expect(std.mem.allEqual(f32, dst, expected));
}
