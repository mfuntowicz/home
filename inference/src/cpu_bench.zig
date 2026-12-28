//! Synthetic CPU microbenchmarks. GB/s is logical tensor traffic (one copy
//! of each operand and output) or payload written, not measured DRAM traffic.
const std = @import("std");
const Arena = @import("arena.zig").Arena;
const Pool = @import("threadpool.zig").Pool;
const kernels = @import("kernels.zig");

const warmup = 3;
const iterations = 15;
const arena_count = 256;
const arena_chunk = 256;
const arena_bytes = arena_count * arena_chunk;
const pool_grain = 64;
const pool_bytes = 256 * pool_grain;
const rows = 256;
const width = 2048;
const weight_bytes = rows * (width / kernels.q8_block_len) * kernels.q8_block_bytes;
const mm: kernels.Shape = .{ .m = 32, .k = 256, .n = 64 };

const Case = enum { arena_fill, pool_fill, q8_0_matvec, f32_matmul };
const Description = struct {
    bytes: usize,
    dimensions: []const u8,
};

fn describe(comptime case: Case) Description {
    return switch (case) {
        .arena_fill => .{
            .bytes = arena_bytes,
            .dimensions = std.fmt.comptimePrint("chunks={d} chunk_bytes={d}", .{ arena_count, arena_chunk }),
        },
        .pool_fill => .{
            .bytes = pool_bytes,
            .dimensions = std.fmt.comptimePrint("tiles={d} grain={d}", .{ pool_bytes / pool_grain, pool_grain }),
        },
        .q8_0_matvec => .{
            .bytes = weight_bytes + (width + rows) * @sizeOf(f32),
            .dimensions = std.fmt.comptimePrint("m={d} k={d} n=1", .{ rows, width }),
        },
        .f32_matmul => .{
            .bytes = (mm.m * mm.k + mm.k * mm.n + mm.m * mm.n) * @sizeOf(f32),
            .dimensions = std.fmt.comptimePrint("m={d} k={d} n={d}", .{ mm.m, mm.k, mm.n }),
        },
    };
}

const Fixture = struct {
    arena: Arena,
    slab: [arena_bytes]u8 align(64),
    pool_output: [pool_bytes]u8 align(64),
    weights: [weight_bytes]u8,
    input: [width]f32,
    vector: [rows]f32,
    left: [mm.m * mm.k]f32,
    right: [mm.k * mm.n]f32,
    matrix: [mm.m * mm.n]f32,

    fn init(self: *Fixture) void {
        self.arena = Arena.init(&self.slab, .{});
        for (&self.weights, 0..) |*byte, i| byte.* = switch (i % kernels.q8_block_bytes) {
            0 => 0,
            1 => 0x28, // little-endian binary16 scale 1/32
            else => @truncate(i),
        };
        fillFloats(&self.input);
        fillFloats(&self.left);
        fillFloats(&self.right);
    }

    fn fillFloats(values: []f32) void {
        for (values, 0..) |*value, i| value.* = (@as(f32, @floatFromInt(i % 31)) - 15.0) / 16.0;
    }

    fn fillTile(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        const output: *[pool_bytes]u8 = @ptrCast(raw);
        @memset(output[begin..end], @truncate(begin / pool_grain));
    }

    fn execute(self: *Fixture, pool: *Pool, comptime case: Case) !void {
        switch (case) {
            .arena_fill => {
                const mark = self.arena.checkpoint();
                for (0..arena_count) |i| {
                    const block = try self.arena.allocBytes(arena_chunk, 64);
                    @memset(block, @truncate(i));
                }
                std.mem.doNotOptimizeAway(&self.slab);
                try self.arena.reset(mark);
            },
            .pool_fill => {
                try pool.run(pool_bytes, pool_grain, &self.pool_output, fillTile, null);
                std.mem.doNotOptimizeAway(&self.pool_output);
            },
            .q8_0_matvec => {
                try kernels.matvecQ8_0(.{ .pool = pool }, &self.weights, &self.input, &self.vector);
                std.mem.doNotOptimizeAway(&self.vector);
            },
            .f32_matmul => {
                try kernels.matmulF32(.{ .pool = pool }, &self.left, &self.right, &self.matrix, mm);
                std.mem.doNotOptimizeAway(&self.matrix);
            },
        }
    }
};

fn measure(io: std.Io, fixture: *Fixture, pool: *Pool, threads: usize, comptime case: Case) !void {
    const description = comptime describe(case);
    for (0..warmup) |_| try fixture.execute(pool, case);
    var samples: [iterations]u64 = undefined;
    for (&samples) |*sample| {
        const start = std.Io.Clock.awake.now(io);
        try fixture.execute(pool, case);
        const elapsed = start.durationTo(std.Io.Clock.awake.now(io)).nanoseconds;
        sample.* = std.math.cast(u64, elapsed) orelse return error.InvalidClock;
    }
    std.mem.sort(u64, &samples, {}, std.sort.asc(u64));
    const ns = samples[iterations / 2];
    if (ns == 0) return error.InsufficientClockResolution;
    const gb_per_s = @as(f64, @floatFromInt(description.bytes)) / @as(f64, @floatFromInt(ns));
    var buffer: [256]u8 = undefined;
    const line = try std.fmt.bufPrint(&buffer, "bench={s} threads={d} bytes={d} ns={d} GB/s={d:.6} statistic=median warmup={d} iterations={d} {s}\n", .{
        @tagName(case), threads, description.bytes, ns, gb_per_s, warmup, iterations, description.dimensions,
    });
    try std.Io.File.stdout().writeStreamingAll(io, line);
}

pub fn main(init: std.process.Init) !void {
    const fixture = try std.heap.page_allocator.create(Fixture);
    defer std.heap.page_allocator.destroy(fixture);
    fixture.init();
    defer fixture.arena.deinit();
    for ([_]usize{ 1, 2, 3, 4, 6, 8 }) |threads| {
        var pool: Pool = undefined;
        try pool.initConfig(init.io, .{ .threads = threads, .placement = .highest_capacity });
        defer pool.deinit();
        if (threads == 1) try measure(init.io, fixture, &pool, threads, .arena_fill);
        try measure(init.io, fixture, &pool, threads, .pool_fill);
        try measure(init.io, fixture, &pool, threads, .q8_0_matvec);
        try measure(init.io, fixture, &pool, threads, .f32_matmul);
    }
}
