//! Deterministic measurement harness for TTFT, RSS, accelerator placement,
//! hardware gates and concurrent rule latency. Simulated samples are labeled
//! separately from hardware evidence; CPU execution cannot satisfy native NPU
//! acceptance.

const std = @import("std");
const types = @import("types.zig");
const clock_mod = @import("clock.zig");
const adapter = @import("adapter.zig");

const Error = types.Error;
const max_samples: usize = 1024;

pub const LatencySummary = struct {
    count: usize = 0,
    min_us: u64 = 0,
    p50_us: u64 = 0,
    p95_us: u64 = 0,
    p99_us: u64 = 0,
    max_us: u64 = 0,
};

pub const MeasurementReport = struct {
    backend: types.Backend = .unavailable,
    fallback: types.FallbackReason = .worker_unavailable,
    ttft_us: ?u64 = null,
    rss_bytes: ?u64 = null,
    accelerator: types.AcceleratorPlacement = .unknown,
    evidence: types.MeasurementEvidence = .simulated,
    hardware_gate: types.HardwareGate = .unavailable,
    native_npu_accepted: bool = false,
    queue: types.QueueStats = .{},
    rule_latency: LatencySummary = .{},
    concurrent_rule_latency_us: ?u64 = null,

    pub fn writeJson(self: MeasurementReport, writer: *std.Io.Writer) Error!void {
        writer.print(
            "{{\"schema_version\":1,\"backend\":\"{s}\",\"fallback\":\"{s}\",\"ttft_us\":",
            .{ @tagName(self.backend), @tagName(self.fallback) },
        ) catch return error.OutOfMemory;
        if (self.ttft_us) |value| {
            writer.print("{d}", .{value}) catch return error.OutOfMemory;
        } else {
            writer.writeAll("null") catch return error.OutOfMemory;
        }
        writer.writeAll(",\"rss_bytes\":") catch return error.OutOfMemory;
        if (self.rss_bytes) |value| {
            writer.print("{d}", .{value}) catch return error.OutOfMemory;
        } else {
            writer.writeAll("null") catch return error.OutOfMemory;
        }
        writer.print(
            ",\"accelerator\":\"{s}\",\"evidence\":\"{s}\",\"hardware_gate\":\"{s}\",\"native_npu_accepted\":{s},\"concurrent_rule_latency_us\":",
            .{
                @tagName(self.accelerator),
                @tagName(self.evidence),
                @tagName(self.hardware_gate),
                if (self.native_npu_accepted) "true" else "false",
            },
        ) catch return error.OutOfMemory;
        if (self.concurrent_rule_latency_us) |value| {
            writer.print("{d}", .{value}) catch return error.OutOfMemory;
        } else {
            writer.writeAll("null") catch return error.OutOfMemory;
        }
        writer.print(
            ",\"rule_latency\":{{\"count\":{d},\"min_us\":{d},\"p50_us\":{d},\"p95_us\":{d},\"p99_us\":{d},\"max_us\":{d}}},\"queue\":{{\"capacity\":{d},\"active\":{d},\"peak\":{d},\"admitted\":{d},\"completed\":{d},\"busy_rejected\":{d},\"cancelled\":{d},\"timeouts\":{d},\"failures\":{d},\"restarts\":{d}}}}}",
            .{
                self.rule_latency.count,
                self.rule_latency.min_us,
                self.rule_latency.p50_us,
                self.rule_latency.p95_us,
                self.rule_latency.p99_us,
                self.rule_latency.max_us,
                self.queue.capacity,
                self.queue.active,
                self.queue.peak,
                self.queue.admitted,
                self.queue.completed,
                self.queue.busy_rejected,
                self.queue.cancelled,
                self.queue.timeouts,
                self.queue.failures,
                self.queue.restarts,
            },
        ) catch return error.OutOfMemory;
    }
};

pub const MeasurementHarness = struct {
    allocator: std.mem.Allocator,
    clock: *clock_mod.FakeClock,
    samples: std.ArrayListUnmanaged(u64) = .empty,

    pub fn init(allocator: std.mem.Allocator, clock: *clock_mod.FakeClock) MeasurementHarness {
        return .{ .allocator = allocator, .clock = clock };
    }

    pub fn deinit(self: *MeasurementHarness) void {
        self.samples.deinit(self.allocator);
    }

    pub fn beginRule(self: *MeasurementHarness) u64 {
        return self.clock.now_ns;
    }

    pub fn endRule(self: *MeasurementHarness, start_ns: u64) Error!void {
        const elapsed = self.clock.now_ns - start_ns;
        if (self.samples.items.len >= max_samples) return error.OversizedOutput;
        try self.samples.append(self.allocator, elapsed);
    }

    pub fn recordRuleNs(self: *MeasurementHarness, duration_ns: u64) Error!void {
        if (self.samples.items.len >= max_samples) return error.OversizedOutput;
        try self.samples.append(self.allocator, duration_ns);
    }

    pub fn summary(self: *MeasurementHarness) Error!LatencySummary {
        if (self.samples.items.len == 0) return .{};
        const sorted = try self.allocator.dupe(u64, self.samples.items);
        defer self.allocator.free(sorted);
        std.mem.sort(u64, sorted, {}, struct {
            fn lessThan(_: void, a: u64, b: u64) bool {
                return a < b;
            }
        }.lessThan);
        return percentileSummary(sorted);
    }

    pub fn report(self: *MeasurementHarness, service: *adapter.Inference) Error!MeasurementReport {
        const measurement = service.measurement();
        const rule_latency = try self.summary();
        return .{
            .backend = measurement.backend,
            .fallback = measurement.fallback,
            .ttft_us = measurement.ttft_us,
            .rss_bytes = measurement.rss_bytes,
            .accelerator = measurement.accelerator,
            .evidence = measurement.evidence,
            .hardware_gate = measurement.hardwareGate(),
            .native_npu_accepted = measurement.meetsNativeNpuAcceptance(),
            .queue = measurement.queue,
            .rule_latency = rule_latency,
            .concurrent_rule_latency_us = if (rule_latency.count == 0) null else rule_latency.p95_us,
        };
    }
};

fn percentileSummary(sorted: []const u64) LatencySummary {
    if (sorted.len == 0) return .{};
    const count = sorted.len;
    return .{
        .count = count,
        .min_us = sorted[0] / std.time.ns_per_us,
        .p50_us = sorted[percentileIndex(count, 50)] / std.time.ns_per_us,
        .p95_us = sorted[percentileIndex(count, 95)] / std.time.ns_per_us,
        .p99_us = sorted[percentileIndex(count, 99)] / std.time.ns_per_us,
        .max_us = sorted[count - 1] / std.time.ns_per_us,
    };
}

fn percentileIndex(count: usize, percent: u32) usize {
    const numerator = @as(u64, count) * percent;
    const rank = (numerator + 99) / 100;
    return @max(1, rank) - 1;
}
