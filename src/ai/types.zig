//! Shared value types, configuration validation and measurement records for
//! the local inference adapter. No type in this file carries a model endpoint,
//! prompt, household name or measured value into Space-visible output.

const std = @import("std");

pub const schema_version: u16 = 1;

/// Inference errors are deliberately closed and free of free-form text so that
/// callers can map them to bounded UI/IPC outcomes without leaking prompts,
/// device names, values or endpoint addresses.
pub const Error = error{
    OutOfMemory,
    InvalidConfig,
    InvalidEndpoint,
    NonLoopbackEndpoint,
    InvalidScheme,
    InvalidHost,
    InvalidPort,
    InvalidModelId,
    InvalidTimeout,
    InvalidQueueCapacity,
    InvalidLimits,
    InvalidBackoff,
    AdapterUnavailable,
    Timeout,
    Cancelled,
    Busy,
    Stalled,
    BackoffActive,
    NotStalled,
    InvalidRequest,
    OversizedPrompt,
    OversizedResponse,
    InvalidResponse,
    TransportFailure,
    InvalidJson,
    DuplicateField,
    NestingTooDeep,
    TrailingData,
    OversizedOutput,
    DecisionNotFound,
    CauseNotFound,
    UnknownReference,
    InvalidClaim,
    InvalidExplanation,
    InvalidModelOutput,
    UnknownDevice,
    UnknownCapability,
    UnsupportedCapability,
    UnsupportedAction,
    InvalidValue,
    OutOfRange,
    InvalidScript,
    InvalidUrl,
    UnboundedList,
    MissingField,
    WrongType,
    InvalidProposal,
    InvalidRecord,
    RuleRejected,
    PortUnavailable,
};

/// The requested/actual execution backend. `cpu_fallback` is always recorded
/// and never satisfies native NPU acceptance. `deterministic_fake` is a test
/// and offline-simulation backend. The home backends run in the inference
/// worker itself; choosing the CPU explicitly is not a fallback.
pub const Backend = enum {
    geniex_npu,
    llama_cpp_hexagon,
    cpu_fallback,
    deterministic_fake,
    unavailable,
    home_cpu,
    home_hexagon,
};

pub const FallbackReason = enum {
    none,
    cpu_execution,
    unknown_backend,
    transport_unavailable,
    worker_unavailable,
    deterministic_fake,
};

/// Accelerator placement is only reported as `npu` when hardware evidence was
/// supplied by the operator/harness. Simulated or injected transports report
/// `unknown`, never `npu`.
pub const AcceleratorPlacement = enum {
    unknown,
    cpu,
    npu,
};

pub const MeasurementEvidence = enum {
    simulated,
    hardware,
};

pub const HardwareGate = enum {
    satisfied,
    simulated_only,
    cpu_execution,
    unavailable,
};

pub const WorkerState = enum {
    stopped,
    starting,
    healthy,
    stalled,
    backoff,
};

pub const AdapterConfig = struct {
    /// Loopback-only HTTP base URL, or empty for a direct home worker.
    /// It is never serialized through `publicJson` or a Space-visible view.
    endpoint: []const u8,
    model_id: []const u8,
    requested_backend: Backend = .geniex_npu,
    request_timeout_ms: u32 = 10_000,
    connect_timeout_ms: u32 = 500,
    health_timeout_ms: u32 = 1_000,
    stall_timeout_ms: u32 = 10_000,
    restart_initial_backoff_ms: u32 = 100,
    restart_max_backoff_ms: u32 = 10_000,
    max_backoff_shift: u5 = 6,
    max_queue: u16 = 4,
    max_prompt_bytes: usize = 24 * 1024,
    max_response_bytes: usize = 64 * 1024,
    max_output_tokens: u16 = 512,

    pub fn validate(self: AdapterConfig) Error!void {
        switch (self.requested_backend) {
            .home_cpu, .home_hexagon => {
                if (self.endpoint.len != 0) return error.InvalidEndpoint;
                if (self.max_queue != 1) return error.InvalidQueueCapacity;
            },
            .geniex_npu, .llama_cpp_hexagon => _ = try Endpoint.parseLoopback(self.endpoint),
            else => return error.InvalidConfig,
        }
        try validateModelId(self.model_id);
        try validateTimeout(self.request_timeout_ms);
        try validateTimeout(self.connect_timeout_ms);
        try validateTimeout(self.health_timeout_ms);
        try validateTimeout(self.stall_timeout_ms);
        if (self.restart_initial_backoff_ms == 0 or self.restart_initial_backoff_ms > 60_000) return error.InvalidBackoff;
        if (self.restart_max_backoff_ms < self.restart_initial_backoff_ms or self.restart_max_backoff_ms > 600_000) return error.InvalidBackoff;
        if (self.max_backoff_shift > 12) return error.InvalidBackoff;
        if (self.max_queue == 0 or self.max_queue > 64) return error.InvalidQueueCapacity;
        if (self.max_prompt_bytes < 128 or self.max_prompt_bytes > 262_144) return error.InvalidLimits;
        if (self.max_response_bytes < 256 or self.max_response_bytes > 1_048_576) return error.InvalidLimits;
        if (self.max_output_tokens == 0 or self.max_output_tokens > 4_096) return error.InvalidLimits;
    }
};

fn validateTimeout(value: u32) Error!void {
    if (value == 0 or value > 120_000) return error.InvalidTimeout;
}

pub fn validateModelId(text: []const u8) Error!void {
    if (text.len == 0 or text.len > 96) return error.InvalidModelId;
    for (text) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or ch == '.' or ch == '_' or ch == ':' or
            ch == '-' or ch == '/';
        if (!ok) return error.InvalidModelId;
    }
    if (std.mem.find(u8, text, "://") != null) return error.InvalidModelId;
}

/// Parsed loopback-only endpoint. Hostnames and DNS are never resolved here;
/// only literal loopback addresses are accepted.
pub const Endpoint = struct {
    family: Family,
    bytes: [16]u8,
    port: u16,

    pub const Family = enum { ipv4, ipv6 };

    pub fn parseLoopback(text: []const u8) Error!Endpoint {
        if (text.len == 0 or text.len > 64) return error.InvalidEndpoint;
        for (text) |ch| {
            if (ch <= 0x20 or ch >= 0x7f) return error.InvalidEndpoint;
        }
        if (!std.mem.startsWith(u8, text, "http://")) {
            if (std.mem.startsWith(u8, text, "https://") or
                std.mem.findScalar(u8, text, ':') != null)
            {
                return error.InvalidScheme;
            }
            return error.InvalidScheme;
        }
        const rest = text["http://".len..];
        if (rest.len == 0) return error.InvalidHost;
        if (std.mem.findAny(u8, rest, "/?#@\\ \t\r\n") != null) return error.InvalidHost;

        if (rest[0] == '[') {
            const close = std.mem.findScalar(u8, rest, ']') orelse return error.InvalidHost;
            const host = rest[1..close];
            if (!std.mem.eql(u8, host, "::1")) return error.NonLoopbackEndpoint;
            if (close + 1 >= rest.len or rest[close + 1] != ':') return error.InvalidPort;
            const port_text = rest[close + 2 ..];
            const port = parsePort(port_text) catch |err| return err;
            var bytes = std.mem.zeroes([16]u8);
            bytes[15] = 1;
            return .{ .family = .ipv6, .bytes = bytes, .port = port };
        }

        const colon = std.mem.findScalarLast(u8, rest, ':') orelse return error.InvalidPort;
        const host = rest[0..colon];
        const port_text = rest[colon + 1 ..];
        if (std.mem.findScalar(u8, host, ':') != null) return error.InvalidHost;
        const ip4 = std.Io.net.Ip4Address.parse(host, 0) catch return if (looksLikeHostname(host)) error.NonLoopbackEndpoint else error.InvalidHost;
        if (ip4.bytes[0] != 127) return error.NonLoopbackEndpoint;
        const port = try parsePort(port_text);
        var bytes = std.mem.zeroes([16]u8);
        @memcpy(bytes[0..4], &ip4.bytes);
        return .{ .family = .ipv4, .bytes = bytes, .port = port };
    }

    fn parsePort(text: []const u8) Error!u16 {
        if (text.len == 0 or text.len > 5) return error.InvalidPort;
        for (text) |ch| {
            if (ch < '0' or ch > '9') return error.InvalidPort;
        }
        const port = std.fmt.parseInt(u16, text, 10) catch return error.InvalidPort;
        if (port == 0) return error.InvalidPort;
        return port;
    }

    fn looksLikeHostname(host: []const u8) bool {
        if (std.mem.eql(u8, host, "localhost")) return true;
        for (host) |ch| {
            const ok = std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '-';
            if (!ok) return false;
        }
        return true;
    }
};

pub const QueueStats = struct {
    capacity: u32 = 0,
    active: u32 = 0,
    peak: u32 = 0,
    admitted: u64 = 0,
    completed: u64 = 0,
    busy_rejected: u64 = 0,
    cancelled: u64 = 0,
    timeouts: u64 = 0,
    failures: u64 = 0,
    restarts: u64 = 0,
};

pub const WorkerStatus = struct {
    state: WorkerState = .stopped,
    backend: Backend = .unavailable,
    fallback: FallbackReason = .worker_unavailable,
    restart_attempts: u8 = 0,
    next_restart_at_ns: u64 = 0,
};

pub const Measurement = struct {
    backend: Backend = .unavailable,
    fallback: FallbackReason = .worker_unavailable,
    ttft_us: ?u64 = null,
    rss_bytes: ?u64 = null,
    accelerator: AcceleratorPlacement = .unknown,
    evidence: MeasurementEvidence = .simulated,
    queue: QueueStats = .{},

    pub fn hardwareGate(self: Measurement) HardwareGate {
        if (self.backend == .cpu_fallback or self.backend == .home_cpu or self.accelerator == .cpu) return .cpu_execution;
        if (self.evidence != .hardware) return .simulated_only;
        if (self.backend == .unavailable or self.accelerator == .unknown) return .unavailable;
        if (self.accelerator == .npu and
            (self.backend == .geniex_npu or self.backend == .llama_cpp_hexagon))
        {
            return .satisfied;
        }
        return .unavailable;
    }

    /// CPU execution or a simulated/fake backend can never satisfy the native
    /// NPU acceptance gate. Real VENTUNO Q NPU verification remains a hardware
    /// gap until measured on the board with `evidence = .hardware`.
    pub fn meetsNativeNpuAcceptance(self: Measurement) bool {
        return self.hardwareGate() == .satisfied;
    }

    pub fn writeJson(self: Measurement, writer: *std.Io.Writer) Error!void {
        writer.print(
            "{{\"schema_version\":{d},\"backend\":\"{s}\",\"fallback\":\"{s}\",\"ttft_us\":",
            .{ schema_version, @tagName(self.backend), @tagName(self.fallback) },
        ) catch return error.OutOfMemory;
        if (self.ttft_us) |ttft| {
            writer.print("{d}", .{ttft}) catch return error.OutOfMemory;
        } else {
            writer.writeAll("null") catch return error.OutOfMemory;
        }
        writer.writeAll(",\"rss_bytes\":") catch return error.OutOfMemory;
        if (self.rss_bytes) |rss| {
            writer.print("{d}", .{rss}) catch return error.OutOfMemory;
        } else {
            writer.writeAll("null") catch return error.OutOfMemory;
        }
        writer.print(
            ",\"accelerator\":\"{s}\",\"evidence\":\"{s}\",\"native_npu_accepted\":{s},\"hardware_gate\":\"{s}\",\"queue\":{{\"capacity\":{d},\"active\":{d},\"peak\":{d},\"admitted\":{d},\"completed\":{d},\"busy_rejected\":{d},\"cancelled\":{d},\"timeouts\":{d},\"failures\":{d},\"restarts\":{d}}}}}",
            .{
                @tagName(self.accelerator),
                @tagName(self.evidence),
                if (self.meetsNativeNpuAcceptance()) "true" else "false",
                @tagName(self.hardwareGate()),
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

    pub fn toJson(self: Measurement, allocator: std.mem.Allocator) Error![]u8 {
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        try self.writeJson(&out.writer);
        return out.toOwnedSlice() catch return error.OutOfMemory;
    }
};

test "loopback endpoint validation accepts only literal loopback http endpoints" {
    const testing = std.testing;
    const ip4 = try Endpoint.parseLoopback("http://127.0.0.1:8080");
    try testing.expectEqual(Endpoint.Family.ipv4, ip4.family);
    try testing.expectEqual(@as(u16, 8080), ip4.port);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, ip4.bytes[0..4]);

    const ip6 = try Endpoint.parseLoopback("http://[::1]:9090");
    try testing.expectEqual(Endpoint.Family.ipv6, ip6.family);
    try testing.expectEqual(@as(u16, 9090), ip6.port);

    try testing.expectError(error.InvalidScheme, Endpoint.parseLoopback("https://127.0.0.1:8080"));
    try testing.expectError(error.NonLoopbackEndpoint, Endpoint.parseLoopback("http://192.168.1.10:8080"));
    try testing.expectError(error.NonLoopbackEndpoint, Endpoint.parseLoopback("http://localhost:8080"));
    try testing.expectError(error.NonLoopbackEndpoint, Endpoint.parseLoopback("http://0.0.0.0:8080"));
    try testing.expectError(error.InvalidHost, Endpoint.parseLoopback("http://127.0.0.1:8080/v1"));
    try testing.expectError(error.InvalidHost, Endpoint.parseLoopback("http://user@127.0.0.1:8080"));
    try testing.expectError(error.InvalidPort, Endpoint.parseLoopback("http://127.0.0.1:0"));
    try testing.expectError(error.InvalidEndpoint, Endpoint.parseLoopback(""));
}

test "CPU and simulated measurements never satisfy native NPU acceptance" {
    const testing = std.testing;
    const cpu = Measurement{
        .backend = .cpu_fallback,
        .fallback = .cpu_execution,
        .accelerator = .cpu,
        .evidence = .hardware,
    };
    try testing.expect(!cpu.meetsNativeNpuAcceptance());
    try testing.expectEqual(HardwareGate.cpu_execution, cpu.hardwareGate());

    const simulated_npu = Measurement{
        .backend = .geniex_npu,
        .fallback = .none,
        .accelerator = .npu,
        .evidence = .simulated,
    };
    try testing.expect(!simulated_npu.meetsNativeNpuAcceptance());
    try testing.expectEqual(HardwareGate.simulated_only, simulated_npu.hardwareGate());

    const fake = Measurement{
        .backend = .deterministic_fake,
        .fallback = .deterministic_fake,
        .accelerator = .unknown,
        .evidence = .simulated,
    };
    try testing.expect(!fake.meetsNativeNpuAcceptance());

    const hardware_npu = Measurement{
        .backend = .geniex_npu,
        .fallback = .none,
        .accelerator = .npu,
        .evidence = .hardware,
    };
    try testing.expect(hardware_npu.meetsNativeNpuAcceptance());
    try testing.expectEqual(HardwareGate.satisfied, hardware_npu.hardwareGate());
}
