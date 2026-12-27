//! Opt-in, single-caller profile of one prefill. Projection and stage wall
//! times are disjoint, including when a projection runs on a device.
const std = @import("std");
const DataType = @import("tensor.zig").DataType;
const Timestamp = std.Io.Timestamp;

pub const Path = enum { cpu, hmx, gpu };
pub const Stage = enum { embedding, layer_norm, short_conv, attention_core, swiglu, hexagon_ffn, add, output_norm, schedule, batch_bind, other };

pub const ProjectionEvent = struct {
    seq: usize = 0,
    m: usize,
    k: usize,
    n: usize,
    dtype: DataType,
    path: Path,
    wall_ns: u64,
};

// Even the 32K CPU prefill has at most 2048 tiles, 24 layers of at most
// eight projections and one final head. Never export a truncated capture.
const max_events = 1 << 19;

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

    pub fn deinit(self: *Profiler) void {
        self.events.deinit(self.allocator);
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

    pub fn writeJson(self: *const Profiler, path: []const u8) !void {
        const file = try std.Io.Dir.cwd().createFile(self.io, path, .{});
        defer file.close(self.io);
        var buffer: [8192]u8 = undefined;
        var out = file.writer(self.io, &buffer);
        try std.json.Stringify.value(.{
            .schema_version = 2,
            .total_ns = self.total_ns,
            .stages = self.stages,
            .events = self.events.items,
        }, .{}, &out.interface);
        try out.interface.writeByte('\n');
        try out.interface.flush();
    }
};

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
