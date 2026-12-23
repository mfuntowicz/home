//! One synchronous fork/join job at a time. Worker 0 is the calling thread;
//! other IDs are stable for the pool lifetime. Kernels own disjoint output
//! ranges and may index caller-provided scratch by ID, never by tile order.
const std = @import("std");
const topology = @import("cpu_topology.zig");
const Atomic = std.atomic.Value;

pub const CancelError = error{ Cancelled, DeadlineExceeded };
pub const RunError = CancelError || error{ InvalidGrain, Busy, Closed };
pub const Kernel = *const fn (context: *anyopaque, worker_id: usize, begin: usize, end: usize) void;

/// One token per operation or turn. Only cancel() may race with run().
pub const CancelToken = struct {
    flag: Atomic(bool) = .init(false),
    deadline: ?Deadline = null,

    pub const Deadline = struct {
        io: std.Io,
        /// Absolute timestamp on the monotonic .awake clock.
        at: std.Io.Timestamp,
    };

    pub fn cancel(self: *CancelToken) void {
        self.flag.store(true, .release);
    }

    pub fn check(self: *const CancelToken) CancelError!void {
        if (self.flag.load(.acquire)) return error.Cancelled;
        if (self.deadline) |deadline| {
            if (std.Io.Clock.awake.now(deadline.io).nanoseconds >= deadline.at.nanoseconds)
                return error.DeadlineExceeded;
        }
    }
};

/// Use identical tile boundaries even without a pool. As in run(), a
/// cancellation during the final tile invalidates the result too.
pub fn runSerial(total: usize, grain: usize, ctx: *anyopaque, kernel: Kernel, cancel: ?*const CancelToken) RunError!void {
    if (grain == 0) return error.InvalidGrain;
    var begin: usize = 0;
    while (begin < total) {
        if (cancel) |token| try token.check();
        const end = begin + @min(grain, total - begin);
        kernel(ctx, 0, begin, end);
        begin = end;
    }
    if (cancel) |token| try token.check();
}

pub const Pool = struct {
    pub const max_threads = 8;
    pub const Placement = enum { default, highest_capacity };
    pub const Config = struct {
        threads: usize,
        placement: Placement = .default,
    };
    const InitError = std.Thread.SpawnError || error{InvalidThreadCount};

    // Both futex words reserve their high bit for a possible sleeper.
    // Registering on the word itself closes the check-to-sleep race.
    const waiting: u32 = 1 << 31;
    // Keep an ARM worker hot across a projection's activation packing or
    // normalization. Longer waits still park on the generation futex.
    const spin_count = if (@import("builtin").cpu.arch == .aarch64) 2048 else 512;

    const Job = struct {
        total: usize,
        grain: usize,
        batch: usize,
        ctx: *anyopaque,
        kernel: Kernel,
        cancel: ?*const CancelToken,

        fn active(self: *const Job) bool {
            if (self.cancel) |token| token.check() catch return false;
            return true;
        }
    };

    io: std.Io,
    gate: std.Io.Mutex = .init,
    threads: [max_threads - 1]std.Thread = undefined,
    spawned: u32 = 0,
    original_affinity: ?topology.Mask = null,
    stopping: bool = false,
    job: Job align(std.atomic.cache_line) = undefined,
    next: Atomic(usize) align(std.atomic.cache_line) = .init(0),
    generation: Atomic(u32) align(std.atomic.cache_line) = .init(0),
    pending: Atomic(u32) align(std.atomic.cache_line) = .init(0),

    /// Keep this object at a stable address and io alive through deinit.
    /// thread_count includes the caller. A one-thread pool spawns nothing.
    pub fn init(self: *Pool, io: std.Io, thread_count: usize) InitError!void {
        return self.initConfig(io, .{ .threads = thread_count });
    }

    /// With placement, init, run and deinit must use the same caller thread.
    /// Linux workers inherit that thread's affinity at creation.
    pub fn initConfig(self: *Pool, io: std.Io, config: Config) InitError!void {
        if (config.threads == 0 or config.threads > max_threads) return error.InvalidThreadCount;
        self.* = .{ .io = io };
        errdefer self.deinit();
        if (config.placement == .highest_capacity)
            self.original_affinity = topology.pinHighest(io, config.threads);
        for (1..config.threads) |id| {
            self.threads[id - 1] = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerMain, .{ self, id });
            self.spawned += 1;
        }
    }

    pub fn placementApplied(self: *const Pool) bool {
        return self.original_affinity != null;
    }

    /// Called by the owner, never from a kernel. Wait for any active job's
    /// barrier before publishing shutdown, then reclaim every thread stack.
    pub fn deinit(self: *Pool) void {
        self.gate.lockUncancelable(self.io);
        defer self.gate.unlock(self.io);
        if (self.stopping) return;
        self.stopping = true;
        self.publish();
        for (self.threads[0..self.spawned]) |thread| thread.join();
        if (self.original_affinity) |original| {
            _ = topology.setAffinity(original);
            self.original_affinity = null;
        }
    }

    /// The caller reserves the first tile. All other tiles have the same
    /// boundaries on every run, although their worker assignments can vary.
    /// Neither success nor cancellation returns while a worker can touch ctx.
    pub fn run(self: *Pool, total: usize, grain: usize, ctx: *anyopaque, kernel: Kernel, cancel: ?*const CancelToken) RunError!void {
        if (!self.gate.tryLock()) return error.Busy;
        defer self.gate.unlock(self.io);
        if (self.stopping) return error.Closed;
        if (grain == 0) return error.InvalidGrain;
        if (self.spawned == 0 or total <= grain) return runSerial(total, grain, ctx, kernel, cancel);
        if (cancel) |token| try token.check();

        // Leave several batches per worker for load balancing, particularly
        // for the short, wide KV projections on heterogeneous cores.
        const tiles_per_thread = total / grain / (self.spawned + 1);
        const batch = if (tiles_per_thread >= 16) 4 * grain else if (tiles_per_thread >= 8) 2 * grain else grain;
        self.job = .{ .total = total, .grain = grain, .batch = batch, .ctx = ctx, .kernel = kernel, .cancel = cancel };
        self.next.store(grain, .monotonic);
        self.pending.store(self.spawned, .monotonic);
        self.publish();
        if (self.job.active()) kernel(ctx, 0, 0, grain);
        self.steal(0);

        self.waitForWorkers();
        self.job = undefined;
        if (cancel) |token| try token.check();
    }

    fn publish(self: *Pool) void {
        // Only the gate owner advances the generation. Wrap is safe since
        // every worker acknowledges each job. Swap clears the sleeper bit.
        const generation = (self.generation.load(.monotonic) +% 1) & ~waiting;
        if (self.generation.swap(generation, .release) & waiting != 0)
            self.io.futexWake(u32, &self.generation.raw, self.spawned);
    }

    fn workerMain(self: *Pool, id: usize) void {
        var seen: u32 = 0;
        while (true) {
            seen = self.waitForJob(seen);
            if (self.stopping) return;
            self.steal(id);
            if (self.pending.fetchSub(1, .acq_rel) == (waiting | 1))
                self.io.futexWake(u32, &self.pending.raw, 1);
        }
    }

    fn waitForJob(self: *Pool, seen: u32) u32 {
        for (0..spin_count) |_| {
            const generation = self.generation.load(.acquire) & ~waiting;
            if (generation != seen) return generation;
            std.atomic.spinLoopHint();
        }

        // One worker marks this generation for all sleepers. If publish
        // already won, neither mark the new generation nor sleep on it.
        const parked = seen | waiting;
        var current = self.generation.cmpxchgStrong(seen, parked, .acq_rel, .acquire) orelse parked;
        while (current == parked) {
            self.io.futexWaitUncancelable(u32, &self.generation.raw, parked);
            current = self.generation.load(.acquire);
        }
        return current & ~waiting;
    }

    fn waitForWorkers(self: *Pool) void {
        // Acquire the decrement chain before reusing the job or its buffers.
        for (0..spin_count) |_| {
            if (self.pending.load(.acquire) == 0) return;
            std.atomic.spinLoopHint();
        }

        // Only the final decrement needs to wake us. If it already ran,
        // fetchOr observes zero and we skip the wait.
        var remaining = self.pending.fetchOr(waiting, .acq_rel) | waiting;
        while (remaining != waiting) {
            self.io.futexWaitUncancelable(u32, &self.pending.raw, remaining);
            remaining = self.pending.load(.acquire);
        }
    }

    fn steal(self: *Pool, id: usize) void {
        const job = &self.job;
        // One final speculative claim per participant plus the rounded-up
        // last batch. With this headroom an atomic add cannot wrap. For huge
        // ranges retain a saturating CAS so no tile can ever be reissued.
        const tickets = job.batch <= (std.math.maxInt(usize) - job.total) / (max_threads + 1);
        while (true) {
            var begin: usize = undefined;
            var end: usize = undefined;
            if (tickets) {
                begin = self.next.fetchAdd(job.batch, .monotonic);
                if (begin >= job.total) return;
                end = @min(begin + job.batch, job.total);
            } else {
                begin = self.next.load(.monotonic);
                if (begin >= job.total) return;
                end = begin + @min(job.batch, job.total - begin);
                if (self.next.cmpxchgWeak(begin, end, .monotonic, .monotonic) != null) continue;
            }
            while (begin < end) {
                if (!job.active()) return;
                const tile_end = begin + @min(job.grain, end - begin);
                job.kernel(job.ctx, id, begin, tile_end);
                begin = tile_end;
            }
        }
    }
};

test "Linux placement stays within the caller mask, is inherited by workers and restores on shutdown" {
    const Probe = struct {
        ready: std.Io.Event = .unset,
        masks: [2]?topology.Mask = .{ null, null },

        fn tile(raw: *anyopaque, id: usize, _: usize, _: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.masks[id] = topology.currentAffinity();
            // Hold worker 0 on its reserved tile until worker 1 takes the other.
            if (id == 0) self.ready.waitUncancelable(std.testing.io) else self.ready.set(std.testing.io);
        }
    };
    const original = topology.currentAffinity() orelse return error.SkipZigTest;
    const selected = topology.highestCapacity(std.testing.io, original, 2) orelse return error.SkipZigTest;
    try std.testing.expect(selected.subsetOf(original));
    try std.testing.expect(selected.count() > 0 and selected.count() <= 2);

    var pool: Pool = undefined;
    try pool.initConfig(std.testing.io, .{ .threads = 2, .placement = .highest_capacity });
    {
        defer pool.deinit();
        if (!pool.placementApplied()) {
            try std.testing.expectEqual(original, topology.currentAffinity().?);
            return error.SkipZigTest;
        }
        var probe: Probe = .{};
        try pool.run(2, 1, &probe, Probe.tile, null);
        for (probe.masks) |mask| try std.testing.expectEqual(selected, mask.?);
    }
    try std.testing.expectEqual(original, topology.currentAffinity().?);
}

test "fixed tile boundaries and exactly-once writes survive repeated generations" {
    const Coverage = struct {
        threads: usize,
        hits: [257]Atomic(u32) = @splat(Atomic(u32).init(0)),
        bad_tile: Atomic(bool) = .init(false),

        fn tile(raw: *anyopaque, id: usize, begin: usize, end: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (id >= self.threads or (begin == 0 and id != 0) or begin % 7 != 0 or
                begin >= self.hits.len or end != @min(begin + 7, self.hits.len))
            {
                self.bad_tile.store(true, .monotonic);
                return;
            }
            for (self.hits[begin..end]) |*hit| _ = hit.fetchAdd(1, .monotonic);
        }
    };
    for ([_]usize{ 1, 2, 4, Pool.max_threads }) |threads| {
        var pool: Pool = undefined;
        try pool.init(std.testing.io, threads);
        defer pool.deinit();
        var coverage = Coverage{ .threads = threads };
        try pool.run(0, 7, &coverage, Coverage.tile, null);
        for (1..65) |generation| {
            try pool.run(coverage.hits.len, 7, &coverage, Coverage.tile, null);
            try std.testing.expect(!coverage.bad_tile.load(.monotonic));
            for (&coverage.hits) |*hit| try std.testing.expectEqual(generation, hit.load(.monotonic));
        }
    }
}

test "cancellation drains the in-flight worker before the caller reuses storage" {
    const JobState = struct {
        token: CancelToken = .{},
        started: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        finished: bool = false,
        calls: Atomic(u32) = .init(0),

        fn tile(raw: *anyopaque, id: usize, _: usize, _: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            _ = self.calls.fetchAdd(1, .monotonic);
            if (id == 0) {
                self.started.waitUncancelable(std.testing.io);
                self.token.cancel();
                self.release.set(std.testing.io);
            } else {
                self.started.set(std.testing.io);
                self.release.waitUncancelable(std.testing.io);
                self.finished = true;
            }
        }
    };
    var pool: Pool = undefined;
    try pool.init(std.testing.io, 2);
    defer pool.deinit();
    var job: JobState = .{};
    try std.testing.expectError(error.Cancelled, pool.run(100, 1, &job, JobState.tile, &job.token));
    try std.testing.expect(job.finished);
    try std.testing.expectError(error.Cancelled, pool.run(100, 1, &job, JobState.tile, &job.token));
    try std.testing.expectEqual(2, job.calls.load(.monotonic));
    var counter = TestCounter{};
    try pool.run(17, 4, &counter, TestCounter.add, null);
    try std.testing.expectEqual(17, counter.covered.load(.monotonic));
}

test "monotonic deadline is checked between serial tiles" {
    const Clock = struct {
        time: i96 = 9,
        calls: usize = 0,

        fn now(raw: ?*anyopaque, _: std.Io.Clock) std.Io.Timestamp {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            return .fromNanoseconds(self.time);
        }

        fn advance(raw: *anyopaque, _: usize, _: usize, _: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.time += 1;
            self.calls += 1;
        }
    };
    var clock = Clock{};
    var vtable = std.testing.io.vtable.*;
    vtable.now = Clock.now;
    const token = CancelToken{ .deadline = .{
        .io = .{ .userdata = &clock, .vtable = &vtable },
        .at = .fromNanoseconds(10),
    } };
    var pool: Pool = undefined;
    try pool.init(std.testing.io, 1);
    defer pool.deinit();
    try std.testing.expectError(error.DeadlineExceeded, pool.run(8, 2, &clock, Clock.advance, &token));
    try std.testing.expectError(error.DeadlineExceeded, pool.run(8, 2, &clock, Clock.advance, &token));
    try std.testing.expectEqual(1, clock.calls);
}

const TestCounter = struct {
    covered: Atomic(usize) = .init(0),
    calls: Atomic(usize) = .init(0),

    fn add(raw: *anyopaque, _: usize, begin: usize, end: usize) void {
        const self: *@This() = @ptrCast(@alignCast(raw));
        _ = self.covered.fetchAdd(end - begin, .monotonic);
        _ = self.calls.fetchAdd(1, .monotonic);
    }
};

test "invalid jobs and nested dispatch are rejected; shutdown joins idle workers" {
    const Nested = struct {
        pool: *Pool,
        rejected: Atomic(usize) = .init(0),

        fn attempt(raw: *anyopaque, _: usize, _: usize, _: usize) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            var inner: TestCounter = .{};
            self.pool.run(4, 1, &inner, TestCounter.add, null) catch |err| {
                if (err == error.Busy) _ = self.rejected.fetchAdd(1, .monotonic);
            };
        }
    };
    var pool: Pool = undefined;
    try std.testing.expectError(error.InvalidThreadCount, pool.init(std.testing.io, 0));
    try std.testing.expectError(error.InvalidThreadCount, pool.init(std.testing.io, Pool.max_threads + 1));
    try pool.init(std.testing.io, 4);
    errdefer pool.deinit();
    var nested = Nested{ .pool = &pool };
    try std.testing.expectError(error.InvalidGrain, pool.run(1, 0, &nested, Nested.attempt, null));
    try pool.run(9, 1, &nested, Nested.attempt, null);
    try std.testing.expectEqual(9, nested.rejected.load(.monotonic));
    var counter = TestCounter{};
    const max = std.math.maxInt(usize);
    try pool.run(max, max - 1, &counter, TestCounter.add, null);
    try std.testing.expectEqual(max, counter.covered.load(.monotonic));
    try std.testing.expectEqual(2, counter.calls.load(.monotonic));
    pool.deinit();
    try std.testing.expectError(error.Closed, pool.run(1, 1, &counter, TestCounter.add, null));
}
