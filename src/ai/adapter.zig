//! Bounded local inference adapter with a deterministic scriptable transport,
//! admission queue, timeout and cancellation handling, independent worker
//! restart backoff and allowlisted measurement records.

const std = @import("std");
const home = @import("home");
const types = @import("types.zig");
const clock_mod = @import("clock.zig");
const http = @import("http.zig");
const json = @import("json.zig");

const Error = types.Error;

pub const CompletionRequest = struct {
    system_prompt: []const u8 = "",
    user_prompt: []const u8 = "",
    max_output_tokens: ?u16 = null,
    cancellation: ?*home.Cancellation = null,
    parent_trace: ?home.TraceContext = null,

    pub fn promptBytes(self: CompletionRequest) usize {
        return self.system_prompt.len + self.user_prompt.len;
    }
};

pub const Completion = struct {
    content: []u8 = &.{},
    backend: types.Backend = .unavailable,
    fallback: types.FallbackReason = .worker_unavailable,
    ttft_us: ?u64 = null,
    measurement: types.Measurement = .{},

    pub fn deinit(self: *Completion, allocator: std.mem.Allocator) void {
        allocator.free(self.content);
        self.* = .{};
    }
};

/// Borrowed by the inference worker. Readiness must not run a generation.
/// Generation borrows the request until return and honors the supplied token,
/// byte and timeout limits. On success it transfers allocator-owned content.
pub const Native = struct {
    ctx: *anyopaque,
    backend: types.Backend,
    ready: *const fn (*anyopaque) bool,
    generate: *const fn (*anyopaque, std.mem.Allocator, CompletionRequest, u16, usize, u32) Error!Generated,

    pub const Generated = struct {
        content: []u8,
        ttft_us: u64,
    };
};

const StateMutex = struct {
    held: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    fn lock(self: *StateMutex) void {
        while (self.held.swap(true, .acquire)) {
            std.atomic.spinLoopHint();
        }
    }

    fn unlock(self: *StateMutex) void {
        self.held.store(false, .release);
    }
};

pub const InitOptions = struct {
    /// Direct worker port, mutually exclusive with both HTTP options.
    native: ?Native = null,
    /// Injected transport. Injected transports are always classified as
    /// simulated for measurement evidence.
    transport: ?http.HttpTransport = null,
    /// Std.Io used only by the real loopback transport.
    io: ?std.Io = null,
    clock: clock_mod.ClockPort = clock_mod.ClockPort.system(),
    trace: ?*home.Trace = null,
    /// Hardware evidence is accepted only for the real transport and only when
    /// explicitly supplied by the operator/harness. Simulated evidence never
    /// satisfies native NPU acceptance.
    evidence: types.MeasurementEvidence = .simulated,
    rss_probe: ?*const fn (*anyopaque) ?u64 = null,
    rss_probe_ctx: ?*anyopaque = null,
};

pub const Inference = struct {
    allocator: std.mem.Allocator,
    config: types.AdapterConfig,
    worker: Worker,
    model_id: []u8,
    clock: clock_mod.ClockPort,
    trace: ?*home.Trace,
    rss_probe: ?*const fn (*anyopaque) ?u64,
    rss_probe_ctx: ?*anyopaque,

    mutex: StateMutex = .{},
    worker_state: types.WorkerState = .stopped,
    backend: types.Backend = .unavailable,
    fallback: types.FallbackReason = .worker_unavailable,
    restart_attempts: u8 = 0,
    next_restart_at_ns: u64 = 0,
    last_ttft_us: ?u64 = null,
    last_rss_bytes: ?u64 = null,

    probe_cancel: home.Cancellation = .{},

    active: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    peak: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    admitted: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    completed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    busy_rejected: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    cancelled: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    timeouts: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    failures: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    restarts: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    const Worker = union(enum) {
        native: Native,
        injected: http.HttpTransport,
        loopback: struct {
            io: std.Io,
            endpoint: types.Endpoint,
            evidence: types.MeasurementEvidence,
        },
    };

    pub fn init(allocator: std.mem.Allocator, config: types.AdapterConfig, options: InitOptions) Error!Inference {
        try config.validate();
        const worker: Worker = switch (config.requested_backend) {
            .home_cpu, .home_hexagon => blk: {
                const native = options.native orelse return error.InvalidConfig;
                if (native.backend != config.requested_backend or options.transport != null or options.io != null)
                    return error.InvalidConfig;
                break :blk .{ .native = native };
            },
            else => blk: {
                if (options.native != null) return error.InvalidConfig;
                if (options.transport) |transport| break :blk .{ .injected = transport };
                break :blk .{ .loopback = .{
                    .io = options.io orelse return error.InvalidConfig,
                    .endpoint = try types.Endpoint.parseLoopback(config.endpoint),
                    .evidence = options.evidence,
                } };
            },
        };
        return .{
            .allocator = allocator,
            .config = config,
            .worker = worker,
            .model_id = try allocator.dupe(u8, config.model_id),
            .clock = options.clock,
            .trace = options.trace,
            .rss_probe = options.rss_probe,
            .rss_probe_ctx = options.rss_probe_ctx,
        };
    }

    pub fn deinit(self: *Inference) void {
        self.allocator.free(self.model_id);
        self.model_id = &.{};
        self.* = undefined;
    }

    pub fn modelId(self: *const Inference) []const u8 {
        return self.model_id;
    }

    pub fn maxOutputTokens(self: *const Inference) u16 {
        return self.config.max_output_tokens;
    }

    pub fn maxPromptBytes(self: *const Inference) usize {
        return self.config.max_prompt_bytes;
    }

    pub fn queueStats(self: *Inference) types.QueueStats {
        const active = self.active.load(.monotonic);
        _ = self.peak.fetchMax(active, .monotonic);
        return .{
            .capacity = @intCast(self.config.max_queue),
            .active = active,
            .peak = self.peak.load(.monotonic),
            .admitted = self.admitted.load(.monotonic),
            .completed = self.completed.load(.monotonic),
            .busy_rejected = self.busy_rejected.load(.monotonic),
            .cancelled = self.cancelled.load(.monotonic),
            .timeouts = self.timeouts.load(.monotonic),
            .failures = self.failures.load(.monotonic),
            .restarts = self.restarts.load(.monotonic),
        };
    }

    pub fn workerStatus(self: *Inference) types.WorkerStatus {
        self.mutex.lock();
        defer self.mutex.unlock();
        return .{
            .state = self.worker_state,
            .backend = self.backend,
            .fallback = self.fallback,
            .restart_attempts = self.restart_attempts,
            .next_restart_at_ns = self.next_restart_at_ns,
        };
    }

    /// Writes a Space-safe status view. The endpoint, prompts, names,
    /// measurements from sensors and secrets are deliberately absent.
    pub fn publicJson(self: *Inference, allocator: std.mem.Allocator) Error![]u8 {
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        const status = self.workerStatus();
        const status_measurement = self.measurement();
        const writer = &out.writer;
        writer.writeAll("{\"schema_version\":1,\"model_id\":") catch return error.OutOfMemory;
        try json.writeQuoted(writer, self.model_id, .json);
        writer.print(
            ",\"backend\":\"{s}\",\"fallback\":\"{s}\",\"worker_state\":\"{s}\",\"accelerator\":\"{s}\",\"evidence\":\"{s}\",\"native_npu_accepted\":{s},\"endpoint_exposed_through_space\":false}}",
            .{
                @tagName(status.backend),
                @tagName(status.fallback),
                @tagName(status.state),
                @tagName(status_measurement.accelerator),
                @tagName(status_measurement.evidence),
                if (status_measurement.meetsNativeNpuAcceptance()) "true" else "false",
            },
        ) catch return error.OutOfMemory;
        return out.toOwnedSlice() catch return error.OutOfMemory;
    }

    pub fn measurement(self: *Inference) types.Measurement {
        self.mutex.lock();
        const backend = self.backend;
        const fallback = self.fallback;
        const ttft = self.last_ttft_us;
        const rss = self.last_rss_bytes;
        self.mutex.unlock();
        const evidence: types.MeasurementEvidence = switch (self.worker) {
            .native, .injected => .simulated,
            .loopback => |loopback| loopback.evidence,
        };
        const accelerator: types.AcceleratorPlacement = if (evidence != .hardware)
            .unknown
        else switch (backend) {
            .geniex_npu, .llama_cpp_hexagon => .npu,
            .cpu_fallback => .cpu,
            else => .unknown,
        };
        return .{
            .backend = backend,
            .fallback = fallback,
            .ttft_us = ttft,
            .rss_bytes = rss,
            .accelerator = accelerator,
            .evidence = evidence,
            .queue = self.queueStats(),
        };
    }

    /// Performs one synchronous, bounded probe. The daemon calls this only
    /// from HealthWorker, never from the control loop.
    pub fn start(self: *Inference) Error!void {
        {
            self.mutex.lock();
            if (self.worker_state == .healthy) {
                self.mutex.unlock();
                return;
            }
            if (self.worker_state != .stopped and self.worker_state != .backoff) {
                self.mutex.unlock();
                return error.NotStalled;
            }
            self.worker_state = .starting;
            self.mutex.unlock();
        }
        _ = try self.checkFromState(.starting);
    }

    pub fn stop(self: *Inference) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.worker_state = .stopped;
        self.backend = .unavailable;
        self.fallback = .worker_unavailable;
        self.restart_attempts = 0;
        self.next_restart_at_ns = 0;
        self.last_ttft_us = null;
        self.last_rss_bytes = null;
    }

    /// Independent health check. It does not admit inference work and does not
    /// change queue accounting.
    pub fn healthCheck(self: *Inference) Error!types.WorkerStatus {
        return self.checkFromState(self.workerStatus().state);
    }

    fn checkFromState(self: *Inference, expected: types.WorkerState) Error!types.WorkerStatus {
        const health = self.probeHealth() catch |err| {
            self.noteUnavailable(expected);
            return err;
        };
        self.mutex.lock();
        defer self.mutex.unlock();
        // A completion can time out while a periodic check is in flight.
        // Never let its older response cancel a stall, stop or backoff.
        if (self.worker_state != expected) return error.AdapterUnavailable;
        self.worker_state = .healthy;
        self.backend = health.backend;
        self.fallback = health.fallback;
        self.restart_attempts = 0;
        self.next_restart_at_ns = 0;
        return .{
            .state = .healthy,
            .backend = health.backend,
            .fallback = health.fallback,
            .restart_attempts = 0,
            .next_restart_at_ns = 0,
        };
    }

    /// Restarts a stalled worker outside the inference queue. Backoff is
    /// scheduled, never slept on the caller's control path.
    pub fn restartStalledWorker(self: *Inference) Error!void {
        const now = self.clock.nowNs();
        {
            self.mutex.lock();
            if (self.worker_state != .stalled) {
                self.mutex.unlock();
                return error.NotStalled;
            }
            if (now < self.next_restart_at_ns) {
                self.mutex.unlock();
                return error.BackoffActive;
            }
            self.worker_state = .starting;
            self.mutex.unlock();
        }
        const health = self.probeHealth() catch {
            _ = self.failures.fetchAdd(1, .acq_rel);
            self.mutex.lock();
            if (self.worker_state != .starting) {
                self.mutex.unlock();
                return error.NotStalled;
            }
            self.worker_state = .stalled;
            self.backend = .unavailable;
            self.fallback = .worker_unavailable;
            self.restart_attempts = @min(@as(u16, self.restart_attempts) + 1, 255);
            self.next_restart_at_ns = self.backoffDeadline(@intCast(self.restart_attempts), self.clock.nowNs());
            self.mutex.unlock();
            return error.AdapterUnavailable;
        };
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.worker_state != .starting) return error.NotStalled;
        self.worker_state = .healthy;
        self.backend = health.backend;
        self.fallback = health.fallback;
        self.restart_attempts = 0;
        self.next_restart_at_ns = 0;
        _ = self.restarts.fetchAdd(1, .acq_rel);
    }

    /// Runs one bounded completion. The queue is admission-bounded: an
    /// additional concurrent request is rejected with `error.Busy` instead of
    /// growing an unbounded queue or delaying an automation.
    pub fn complete(self: *Inference, allocator: std.mem.Allocator, request: CompletionRequest) Error!Completion {
        var span = if (self.trace) |trace|
            trace.start(request.parent_trace, .model_call)
        else
            null;
        var outcome: home.trace.Outcome = .failed;
        var error_code: ?home.trace.ErrorCode = .internal;
        defer if (span) |*s| s.finishWithError(outcome, error_code);

        const result = self.completeInner(allocator, request) catch |err| {
            outcome = mapOutcome(err);
            error_code = mapErrorCode(err);
            return err;
        };
        outcome = .ok;
        error_code = null;
        return result;
    }

    fn completeInner(
        self: *Inference,
        allocator: std.mem.Allocator,
        request: CompletionRequest,
    ) Error!Completion {
        {
            self.mutex.lock();
            const state = self.worker_state;
            self.mutex.unlock();
            switch (state) {
                .healthy => {},
                .stalled => return error.Stalled,
                else => return error.AdapterUnavailable,
            }
        }
        if (request.cancellation) |cancellation| {
            if (cancellation.isCancelled()) return error.Cancelled;
        }
        if (request.promptBytes() > self.config.max_prompt_bytes) return error.OversizedPrompt;
        const max_tokens = @min(request.max_output_tokens orelse self.config.max_output_tokens, self.config.max_output_tokens);
        if (max_tokens == 0) return error.InvalidRequest;
        if (!std.unicode.utf8ValidateSlice(request.system_prompt) or
            !std.unicode.utf8ValidateSlice(request.user_prompt))
        {
            return error.InvalidRequest;
        }

        try self.acquireSlot();
        errdefer self.releaseSlot();

        const start_ns = self.clock.nowNs();
        const generated = if (self.worker == .native)
            self.generateNative(allocator, request, max_tokens, start_ns) catch |err| {
                self.noteCompletionFailure(err);
                return err;
            }
        else
            try self.generateHttp(allocator, request, max_tokens, start_ns);

        const rss = self.measureRss();
        self.mutex.lock();
        self.last_ttft_us = generated.ttft_us;
        self.last_rss_bytes = rss;
        self.mutex.unlock();
        _ = self.completed.fetchAdd(1, .acq_rel);
        self.releaseSlot();
        const sample = self.measurement();
        return .{
            .content = generated.content,
            .backend = sample.backend,
            .fallback = sample.fallback,
            .ttft_us = generated.ttft_us,
            .measurement = sample,
        };
    }

    fn generateNative(
        self: *Inference,
        allocator: std.mem.Allocator,
        request: CompletionRequest,
        max_tokens: u16,
        start_ns: u64,
    ) Error!Native.Generated {
        const native = self.worker.native;
        const generated = try native.generate(
            native.ctx,
            allocator,
            request,
            max_tokens,
            self.config.max_response_bytes,
            self.config.request_timeout_ms,
        );
        errdefer allocator.free(generated.content);
        _ = try self.checkCompletion(request, start_ns);
        if (generated.content.len > self.config.max_response_bytes) return error.OversizedResponse;
        if (generated.content.len == 0 or !std.unicode.utf8ValidateSlice(generated.content)) return error.InvalidResponse;
        return generated;
    }

    fn generateHttp(
        self: *Inference,
        allocator: std.mem.Allocator,
        request: CompletionRequest,
        max_tokens: u16,
        start_ns: u64,
    ) Error!Native.Generated {
        const body = try serializeCompletionRequest(self.allocator, self.model_id, request, max_tokens);
        defer self.allocator.free(body);
        const transport_request = http.HttpRequest{
            .method = .post,
            .path = "/v1/chat/completions",
            .body = body,
            .timeout_ms = self.config.request_timeout_ms,
            .connect_timeout_ms = self.config.connect_timeout_ms,
            .max_response_bytes = self.config.max_response_bytes,
            .cancellation = request.cancellation,
        };

        var response = self.send(transport_request) catch |err| {
            _ = self.failures.fetchAdd(1, .acq_rel);
            self.noteFailure(err);
            return mapHttpError(err);
        };
        defer response.deinit(self.allocator);

        if (response.status != 200) {
            _ = self.failures.fetchAdd(1, .acq_rel);
            return error.AdapterUnavailable;
        }
        if (response.body.len > self.config.max_response_bytes) {
            _ = self.failures.fetchAdd(1, .acq_rel);
            return error.OversizedResponse;
        }

        const elapsed_ns = self.checkCompletion(request, start_ns) catch |err| {
            self.noteCompletionFailure(err);
            return err;
        };
        return .{
            .content = try parseChatContent(allocator, response.body, self.config.max_response_bytes),
            .ttft_us = elapsed_ns / std.time.ns_per_us,
        };
    }

    fn checkCompletion(self: *Inference, request: CompletionRequest, start_ns: u64) Error!u64 {
        const elapsed_ns = self.clock.nowNs() - start_ns;
        if (elapsed_ns >= @as(u64, self.config.request_timeout_ms) * std.time.ns_per_ms) return error.Timeout;
        if (request.cancellation) |cancellation| {
            if (cancellation.isCancelled()) return error.Cancelled;
        }
        return elapsed_ns;
    }

    fn noteCompletionFailure(self: *Inference, err: Error) void {
        switch (err) {
            error.Timeout => {
                _ = self.timeouts.fetchAdd(1, .acq_rel);
                self.markStalled();
            },
            error.Cancelled => _ = self.cancelled.fetchAdd(1, .acq_rel),
            error.Busy => {
                _ = self.busy_rejected.fetchAdd(1, .acq_rel);
                if (self.trace) |trace| trace.count(.queue_drops, 1);
            },
            error.AdapterUnavailable, error.PortUnavailable, error.TransportFailure => self.noteUnavailable(.healthy),
            error.Stalled => {
                _ = self.failures.fetchAdd(1, .acq_rel);
                self.markStalled();
            },
            else => _ = self.failures.fetchAdd(1, .acq_rel),
        }
    }

    fn acquireSlot(self: *Inference) Error!void {
        const limit: u32 = @intCast(self.config.max_queue);
        while (true) {
            const current = self.active.load(.acquire);
            if (current >= limit) {
                _ = self.busy_rejected.fetchAdd(1, .acq_rel);
                if (self.trace) |trace| {
                    trace.count(.queue_depth, 1);
                    trace.count(.queue_drops, 1);
                }
                return error.Busy;
            }
            if (self.active.cmpxchgStrong(current, current + 1, .acq_rel, .monotonic) == null) break;
        }
        const now_active = self.active.load(.monotonic);
        _ = self.peak.fetchMax(now_active, .monotonic);
        _ = self.admitted.fetchAdd(1, .acq_rel);
        if (self.trace) |trace| trace.count(.queue_depth, 1);
    }

    fn releaseSlot(self: *Inference) void {
        const previous = self.active.fetchSub(1, .acq_rel);
        if (previous == 0) @panic("inference slot underflow");
        if (self.trace) |trace| trace.count(.queue_depth, -1);
    }

    fn send(self: *Inference, transport_request: http.HttpRequest) http.HttpError!http.HttpResponse {
        return switch (self.worker) {
            .native => unreachable,
            .injected => |transport| transport.send(self.allocator, transport_request),
            .loopback => |loopback| http.sendLoopback(loopback.io, self.allocator, loopback.endpoint, transport_request),
        };
    }

    fn measureRss(self: *Inference) ?u64 {
        if (self.rss_probe) |probe| {
            const ctx = self.rss_probe_ctx orelse return null;
            return probe(ctx);
        }
        return null;
    }

    const HealthInfo = struct {
        backend: types.Backend,
        fallback: types.FallbackReason,
    };

    fn probeHealth(self: *Inference) Error!HealthInfo {
        if (self.worker == .native) {
            const native = self.worker.native;
            if (!native.ready(native.ctx)) return error.AdapterUnavailable;
            return .{ .backend = native.backend, .fallback = .none };
        }
        const request = http.HttpRequest{
            .method = .get,
            .path = "/health",
            .timeout_ms = self.config.health_timeout_ms,
            .connect_timeout_ms = self.config.connect_timeout_ms,
            .max_response_bytes = 4096,
            .cancellation = &self.probe_cancel,
        };
        var response = self.send(request) catch |err| return mapHttpError(err);
        defer response.deinit(self.allocator);
        if (response.status != 200) return error.AdapterUnavailable;
        return self.parseHealth(response.body);
    }

    fn parseHealth(self: *Inference, body: []const u8) Error!HealthInfo {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const value = json.parseStrict(arena.allocator(), body, .{ .max_bytes = 4096 }) catch return error.InvalidResponse;
        const fields = json.expectObject(value) catch return error.InvalidResponse;
        const status_value = json.findField(fields, "status") orelse return error.AdapterUnavailable;
        const status = json.expectString(status_value, 32) catch return error.AdapterUnavailable;
        if (!std.mem.eql(u8, status, "ok")) return error.AdapterUnavailable;
        const reported = if (json.findField(fields, "backend")) |reported_value|
            json.expectString(reported_value, 32) catch "unknown"
        else
            "unknown";

        if (self.config.requested_backend == .geniex_npu) {
            if (std.mem.eql(u8, reported, "npu") or std.mem.eql(u8, reported, "geniex_npu")) {
                return .{ .backend = .geniex_npu, .fallback = .none };
            }
            if (std.mem.eql(u8, reported, "cpu") or std.mem.eql(u8, reported, "cpu_fallback")) {
                return .{ .backend = .cpu_fallback, .fallback = .cpu_execution };
            }
            return .{ .backend = .cpu_fallback, .fallback = .unknown_backend };
        }
        if (std.mem.eql(u8, reported, "npu") or
            std.mem.eql(u8, reported, "hexagon") or
            std.mem.eql(u8, reported, "llama_cpp_hexagon"))
        {
            return .{ .backend = .llama_cpp_hexagon, .fallback = .none };
        }
        if (std.mem.eql(u8, reported, "cpu") or std.mem.eql(u8, reported, "cpu_fallback")) {
            return .{ .backend = .cpu_fallback, .fallback = .cpu_execution };
        }
        return .{ .backend = .cpu_fallback, .fallback = .unknown_backend };
    }

    fn noteUnavailable(self: *Inference, expected: types.WorkerState) void {
        const now = self.clock.nowNs();
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.worker_state != expected) return;
        self.worker_state = .backoff;
        self.backend = .unavailable;
        self.fallback = if (self.worker == .native) .worker_unavailable else .transport_unavailable;
        self.restart_attempts = 0;
        self.next_restart_at_ns = self.backoffDeadline(1, now);
        _ = self.failures.fetchAdd(1, .acq_rel);
    }

    fn noteFailure(self: *Inference, err: http.HttpError) void {
        switch (err) {
            error.Timeout => self.markStalled(),
            error.Unavailable, error.TransportFailure => {
                self.mutex.lock();
                self.worker_state = .backoff;
                self.backend = .unavailable;
                self.fallback = .transport_unavailable;
                self.next_restart_at_ns = self.backoffDeadline(1, self.clock.nowNs());
                self.mutex.unlock();
            },
            else => {},
        }
    }

    fn markStalled(self: *Inference) void {
        const now = self.clock.nowNs();
        self.mutex.lock();
        if (self.worker_state == .healthy) {
            self.worker_state = .stalled;
            self.backend = .unavailable;
            self.fallback = .worker_unavailable;
            self.restart_attempts = 1;
            self.next_restart_at_ns = self.backoffDeadline(1, now);
        }
        self.mutex.unlock();
    }

    fn backoffDeadline(self: *Inference, attempts: u64, now_ns: u64) u64 {
        const shift = @min(attempts - 1, self.config.max_backoff_shift);
        const backoff_ms = @min(
            @as(u64, self.config.restart_initial_backoff_ms) << @intCast(shift),
            self.config.restart_max_backoff_ms,
        );
        return std.math.add(u64, now_ns, backoff_ms * std.time.ns_per_ms) catch std.math.maxInt(u64);
    }
};

/// One supervisor thread and a single request/completion slot per enabled
/// adapter. The owner calls start/tick/deinit; only the thread does HTTP.
/// The service and this struct must stay at stable addresses until deinit.
pub const HealthWorker = struct {
    io: std.Io,
    service: *Inference,
    thread: std.Thread = undefined,
    wake: std.Io.Event = .unset,
    finished: std.Io.Event = .unset,
    stopping: bool = false,
    result: Result = undefined,

    // Control-loop state, never accessed by the worker.
    interval_ms: u64,
    next_mono_ms: u64 = 0,
    started: bool = false,
    in_flight: bool = false,

    pub const Result = enum { checked, restart, deferred };

    pub fn init(self: *HealthWorker, io: std.Io, service: *Inference, interval_ms: u64) !void {
        self.* = .{ .io = io, .service = service, .interval_ms = interval_ms };
        self.thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, run, .{self});
    }

    pub fn deinit(self: *HealthWorker) void {
        // Only shutdown may wait. Finish the handoff before reusing the wake
        // event so even a stop racing initial startup cannot lose a wakeup.
        if (self.in_flight) {
            self.service.probe_cancel.cancel();
            self.finished.waitUncancelable(self.io);
        }
        self.stopping = true;
        self.wake.set(self.io);
        self.thread.join();
        self.service.probe_cancel.reset();
    }

    pub fn start(self: *HealthWorker) void {
        if (self.started) return;
        self.started = true;
        self.schedule();
    }

    fn schedule(self: *HealthWorker) void {
        std.debug.assert(!self.in_flight);
        self.in_flight = true;
        self.wake.set(self.io);
    }

    pub fn tick(self: *HealthWorker, now_mono_ms: u64) ?Result {
        if (self.in_flight) {
            if (!self.finished.isSet()) return null;
            self.finished.reset();
            self.in_flight = false;
            self.next_mono_ms = now_mono_ms +| self.interval_ms;
            return self.result;
        }
        if (!self.started) {
            self.start();
        } else if (now_mono_ms >= self.next_mono_ms) {
            self.schedule();
        }
        return null;
    }

    fn run(self: *HealthWorker) void {
        while (true) {
            self.wake.waitUncancelable(self.io);
            self.wake.reset();
            if (self.stopping) return;
            self.result = self.probe();
            self.finished.set(self.io);
        }
    }

    fn probe(self: *HealthWorker) Result {
        const service = self.service;
        if (service.probe_cancel.isCancelled()) return .deferred;
        const status = service.workerStatus();
        if (status.next_restart_at_ns != 0 and status.next_restart_at_ns > service.clock.nowNs()) return .deferred;
        switch (status.state) {
            .starting => return .deferred,
            .stalled => {
                service.restartStalledWorker() catch |err| switch (err) {
                    error.BackoffActive, error.NotStalled => return .deferred,
                    else => {},
                };
                return .restart;
            },
            .backoff, .stopped => {
                service.start() catch {};
                return if (status.state == .backoff) .restart else .checked;
            },
            .healthy => {
                _ = service.checkFromState(.healthy) catch return .checked;
                return .checked;
            },
        }
    }
};

fn serializeCompletionRequest(
    allocator: std.mem.Allocator,
    model_id: []const u8,
    request: CompletionRequest,
    max_tokens: u16,
) Error![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    writer.writeAll("{\"model\":") catch return error.OutOfMemory;
    try json.writeQuoted(writer, model_id, .json);
    writer.writeAll(",\"messages\":[{\"role\":\"system\",\"content\":") catch return error.OutOfMemory;
    try json.writeQuoted(writer, request.system_prompt, .json);
    writer.writeAll("},{\"role\":\"user\",\"content\":") catch return error.OutOfMemory;
    try json.writeQuoted(writer, request.user_prompt, .json);
    writer.print("}}],\"max_tokens\":{d},\"temperature\":0,\"stream\":false}}", .{
        max_tokens,
    }) catch return error.OutOfMemory;
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

pub fn parseChatContent(allocator: std.mem.Allocator, body: []const u8, max_bytes: usize) Error![]u8 {
    if (body.len > max_bytes) return error.OversizedResponse;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const value = json.parseStrict(arena.allocator(), body, .{ .max_bytes = max_bytes }) catch return error.InvalidResponse;
    const root_fields = json.expectObject(value) catch return error.InvalidResponse;
    try json.rejectUnknownFields(root_fields, &.{ "choices", "model", "usage", "backend" });
    const choices = json.expectArray(json.findField(root_fields, "choices") orelse return error.InvalidResponse) catch return error.InvalidResponse;
    if (choices.len == 0) return error.InvalidResponse;
    const first = json.expectObject(choices[0]) catch return error.InvalidResponse;
    const message = json.expectObject(json.findField(first, "message") orelse return error.InvalidResponse) catch return error.InvalidResponse;
    const content_value = json.findField(message, "content") orelse return error.InvalidResponse;
    const content = json.expectString(content_value, max_bytes) catch return error.InvalidResponse;
    if (content.len == 0) return error.InvalidResponse;
    return allocator.dupe(u8, content) catch return error.OutOfMemory;
}

fn mapHttpError(err: http.HttpError) Error {
    return switch (err) {
        error.Timeout => error.Timeout,
        error.Cancelled => error.Cancelled,
        error.Unavailable, error.TransportFailure => error.AdapterUnavailable,
        error.ResponseTooLarge => error.OversizedResponse,
        error.ProtocolError => error.InvalidResponse,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn mapOutcome(err: Error) home.trace.Outcome {
    return switch (err) {
        error.Timeout => .timeout,
        error.Cancelled => .cancelled,
        error.Busy => .busy,
        error.AdapterUnavailable, error.BackoffActive, error.Stalled => .unavailable,
        error.InvalidRequest,
        error.OversizedPrompt,
        error.InvalidJson,
        error.InvalidResponse,
        error.InvalidModelOutput,
        error.UnknownDevice,
        error.UnknownCapability,
        => .invalid,
        error.OutOfMemory, error.TransportFailure => .failed,
        else => .failed,
    };
}

fn mapErrorCode(err: Error) home.trace.ErrorCode {
    return switch (err) {
        error.Timeout => .timeout,
        error.Cancelled => .cancelled,
        error.Busy => .rate_limited,
        error.AdapterUnavailable, error.BackoffActive, error.Stalled => .unavailable,
        error.InvalidConfig,
        error.InvalidEndpoint,
        error.NonLoopbackEndpoint,
        error.InvalidScheme,
        error.InvalidHost,
        error.InvalidPort,
        error.InvalidModelId,
        error.InvalidTimeout,
        error.InvalidQueueCapacity,
        error.InvalidLimits,
        error.InvalidBackoff,
        error.InvalidRequest,
        error.OversizedPrompt,
        error.InvalidJson,
        error.InvalidResponse,
        error.OversizedResponse,
        error.InvalidModelOutput,
        error.InvalidExplanation,
        error.InvalidClaim,
        error.UnknownReference,
        error.UnknownDevice,
        error.UnknownCapability,
        error.UnsupportedCapability,
        error.UnsupportedAction,
        error.InvalidValue,
        error.OutOfRange,
        error.InvalidScript,
        error.InvalidUrl,
        error.UnboundedList,
        error.MissingField,
        error.WrongType,
        error.InvalidProposal,
        error.InvalidRecord,
        error.DuplicateField,
        error.NestingTooDeep,
        error.TrailingData,
        error.DecisionNotFound,
        error.CauseNotFound,
        error.NotStalled,
        error.OversizedOutput,
        error.RuleRejected,
        => .invalid_request,
        error.OutOfMemory => .out_of_memory,
        error.TransportFailure, error.PortUnavailable => .transport_error,
    };
}
