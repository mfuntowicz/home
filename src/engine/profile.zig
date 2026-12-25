//! Opt-in, single-caller profile of one prefill. Projection and stage wall
//! times are disjoint; HMX timings break down a projection, not extra work.
const std = @import("std");
const DataType = @import("tensor.zig").DataType;
const Timestamp = std.Io.Timestamp;

pub const Path = enum { cpu, hvx, hmx, gpu };
pub const Stage = enum { embedding, layer_norm, short_conv, attention_core, swiglu, add, output_norm, schedule, batch_bind, other };

// Wire order and widths from dsp/hexagon/hmx/hmx_profile.h.
pub const HmxStats = extern struct {
    profile_version: u32,
    x_pack_us: u32,
    w_stage_us: u32,
    hmx_issue_us: u32,
    hmx_sync_us: u32,
    epilogue_us: u32,
    locked_total_us: u32,
    hmx_active_us: u32,
    hmx_idle_us: u32,
    sync_calls: u32,
    x_pack_calls: u32,
    w_stage_calls: u32,
    hmx_kernel_calls: u32,
    epilogue_calls: u32,
    panels: u32,
    slabs: u32,
    tiles: u32,
    x_ddr_bytes: u32,
    w_ddr_bytes: u32,
    y_ddr_bytes: u32,
    x_vtcm_bytes: u32,
    w_vtcm_bytes: u32,
    y_vtcm_bytes: u32,
    dma_calls: u32,
    dma_bytes: u32,
    power_get_rc: u32,
    clk_freq_hz: u32,
    dcvs_enabled: u32,
    max_mips: u32,
    max_bus_bw_lo: u32,
    max_bus_bw_hi: u32,
    hmx_v2_rc: u32,
    hmx_v1_rc: u32,
    dcvs_rc: u32,
    requested_hmx_corner: u32,
    requested_perf_mode: u32,
    requested_freq_mhz: u32,
    reserved: [2]u32,
};

comptime {
    if (@sizeOf(HmxStats) != 156) @compileError("invalid HMX profile stats ABI");
}

pub const HmxDetail = struct {
    weight_copy_ns: u64 = 0,
    input_copy_ns: u64 = 0,
    rpc_wait_ns: u64 = 0,
    output_copy_ns: u64 = 0,
    finite_check_ns: u64 = 0,
    prepare_ns: u64 = 0,
    rpc_calls: usize = 0,
    prepare_calls: usize = 0,
    host_copy_ops: usize = 0,
    host_copy_bytes: usize = 0,
    // Last validated method-14 RPC only. A text panel fits in one RPC; host
    // counters cover every chunk for larger products, even with method 6.
    dsp: ?HmxStats = null,
};

pub const ProjectionEvent = struct {
    seq: usize = 0,
    m: usize,
    k: usize,
    n: usize,
    dtype: DataType,
    path: Path,
    wall_ns: u64,
    hmx: ?HmxDetail = null,
};

const Conversion = struct { bytes: usize, ns: u64, repeated: bool };
// Even the 32K CPU prefill has at most 2048 tiles, 24 layers of at most
// eight projections and one final head. Never export a truncated capture.
const max_events = 1 << 19;
const max_conversions = 16;

fn elapsed(start: Timestamp, end: Timestamp) u64 {
    return @intCast(start.durationTo(end).nanoseconds);
}

pub const Profiler = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    active: bool = false,
    total_ns: u64 = 0,
    stages: std.enums.EnumFieldStruct(Stage, u64, 0) = .{},
    events: std.ArrayList(ProjectionEvent) = .empty,
    conversions: std.ArrayList(Conversion) = .empty,

    pub fn deinit(self: *Profiler) void {
        self.events.deinit(self.allocator);
        self.conversions.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn tick(self: *const Profiler) Timestamp {
        return std.Io.Clock.awake.now(self.io);
    }

    pub fn since(self: *const Profiler, start: Timestamp) u64 {
        return elapsed(start, self.tick());
    }

    /// Reserve before starting the benchmark clock; subsequent iterations
    /// reuse the same storage, including when there was no warmup.
    pub fn reserveProjections(self: *Profiler, count: usize) !void {
        if (count > max_events) return error.Overflow;
        try self.events.ensureTotalCapacityPrecise(self.allocator, count);
    }

    pub fn beginCapture(self: *Profiler) void {
        self.events.clearRetainingCapacity();
        self.stages = .{};
        self.total_ns = 0;
        self.active = true;
    }

    pub fn endCapture(self: *Profiler) void {
        self.active = false;
    }

    pub fn setTotal(self: *Profiler, ns: u64) void {
        if (self.active) self.total_ns = ns;
    }

    pub fn recordStage(self: *Profiler, comptime stage: Stage, ns: u64) void {
        if (self.active) @field(self.stages, @tagName(stage)) += ns;
    }

    pub fn recordProjection(self: *Profiler, event: ProjectionEvent) !void {
        if (!self.active) return;
        const seq = self.events.items.len;
        if (seq == max_events) return error.Overflow;
        try self.events.append(self.allocator, event);
        self.events.items[seq].seq = seq;
    }

    /// One backbone per benchmark. Count successful packs across all model
    /// loads, not cache reuse. This history outlives individual captures.
    pub fn recordConversion(self: *Profiler, bytes: usize, ns: u64) !void {
        const prior = self.conversions.items.len;
        if (prior == max_conversions) return error.Overflow;
        try self.conversions.append(self.allocator, .{ .bytes = bytes, .ns = ns, .repeated = prior != 0 });
    }

    pub fn writeJson(self: *const Profiler, path: []const u8) !void {
        const file = try std.Io.Dir.cwd().createFile(self.io, path, .{});
        defer file.close(self.io);
        var buffer: [8192]u8 = undefined;
        var out = file.writer(self.io, &buffer);
        try std.json.Stringify.value(.{
            .schema_version = 1,
            .total_ns = self.total_ns,
            .stages = self.stages,
            .conversions = self.conversions.items,
            .events = self.events.items,
        }, .{ .emit_null_optional_fields = false }, &out.interface);
        try out.interface.writeByte('\n');
        try out.interface.flush();
    }
};

test "backbone conversions survive prefill capture resets and flag a later repack" {
    var p: Profiler = .{ .allocator = std.testing.allocator, .io = std.testing.io };
    defer p.deinit();
    try p.recordConversion(4096, 100);
    p.beginCapture();
    p.endCapture();
    p.beginCapture();
    p.endCapture();
    try p.recordConversion(4096, 90);
    try std.testing.expectEqual(2, p.conversions.items.len);
    try std.testing.expect(!p.conversions.items[0].repeated);
    try std.testing.expect(p.conversions.items[1].repeated);
}

/// One conditional clock at a scope boundary. Consecutive stages share a
/// boundary; restart after a separately measured projection or binding.
pub const Scope = struct {
    profiler: ?*Profiler = null,
    start: Timestamp = undefined,

    pub inline fn begin(candidate: ?*Profiler) Scope {
        const p = candidate orelse return .{};
        if (!p.active) return .{};
        return .{ .profiler = p, .start = p.tick() };
    }

    pub inline fn restart(self: *Scope) void {
        if (self.profiler) |p| self.start = p.tick();
    }

    pub fn lap(self: *Scope) u64 {
        const now = self.profiler.?.tick();
        defer self.start = now;
        return elapsed(self.start, now);
    }

    pub inline fn stage(self: *Scope, comptime kind: Stage) void {
        if (self.profiler) |p| p.recordStage(kind, self.lap());
    }
};
