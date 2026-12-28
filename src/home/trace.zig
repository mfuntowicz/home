// Typed spans, events and counters with bounded sink.
const std = @import("std");
const builtin = @import("builtin");

pub const schema_version: u16 = 1;

pub const Service = enum {
    core,
    ipc,
    discovery,
    ble,
    storage,
    rules,
    replication,
    archive,
    inference,
    driver,
};

pub const Operation = enum {
    command_validate,
    command_accept,
    command_dispatch,
    command_readback,
    discovery_cycle,
    pairing_outcome,
    rule_evaluate,
    storage_transaction,
    replication_gap,
    replication_connect,
    transport_retry,
    model_call,
    archive_job,
    ipc_request,
    ble_read,
    ble_subscribe,
    driver_refresh,
    driver_execute,
};

pub const Outcome = enum {
    ok,
    cancelled,
    denied,
    invalid,
    rejected,
    timeout,
    busy,
    conflict,
    uncertain,
    failed,
    unavailable,
    dropped,
};

pub const ErrorCode = enum {
    invalid_request,
    unauthenticated,
    forbidden,
    conflict,
    invalid_value,
    rate_limited,
    unavailable,
    timeout,
    cancelled,
    protocol_error,
    io_error,
    storage_error,
    transport_error,
    invalid_response,
    out_of_memory,
    internal,
};

pub const Metric = enum {
    queue_depth,
    queue_drops,
    reconnects,
    rejected_commands,
    state_gaps,
    storage_lag_ms,
    ble_errors,
    io_fallback,
    cancellations,
    trace_discarded,
    spans_finished,
    errors_limited,
};

pub const metric_count = @typeInfo(Metric).@"enum".field_names.len;
pub const operation_count = @typeInfo(Operation).@"enum".field_names.len;

pub const TraceparentError = error{
    InvalidTraceparent,
    InvalidVersion,
    InvalidTraceId,
    InvalidSpanId,
    InvalidFlags,
};

const hex_digits = "0123456789abcdef";

fn hexNibble(byte: u8) ?u4 {
    return switch (byte) {
        '0'...'9' => @intCast(byte - '0'),
        'a'...'f' => @intCast(byte - 'a' + 10),
        else => null,
    };
}

fn decodeHexLower(comptime N: usize, input: []const u8) ?[N]u8 {
    if (input.len != N * 2) return null;
    var out: [N]u8 = undefined;
    for (0..N) |index| {
        const hi = hexNibble(input[index * 2]) orelse return null;
        const lo = hexNibble(input[index * 2 + 1]) orelse return null;
        out[index] = (@as(u8, hi) << 4) | @as(u8, lo);
    }
    return out;
}

fn allZero(bytes: []const u8) bool {
    for (bytes) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

fn writeHexLower(writer: *std.Io.Writer, bytes: []const u8) !void {
    for (bytes) |byte| {
        try writer.writeByte(hex_digits[byte >> 4]);
        try writer.writeByte(hex_digits[byte & 0x0f]);
    }
}

fn writeQuotedHexLower(writer: *std.Io.Writer, bytes: []const u8) !void {
    try writer.writeByte('"');
    try writeHexLower(writer, bytes);
    try writer.writeByte('"');
}

var fallback_counter: std.atomic.Value(u64) = std.atomic.Value(u64).init(0x9e3779b97f4a7c15);

fn fillRandom(buf: []u8) void {
    var filled: usize = 0;
    if (builtin.os.tag == .linux) {
        while (filled < buf.len) {
            const rc = std.os.linux.getrandom(buf[filled..].ptr, buf.len - filled, 0);
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) break;
                    filled += rc;
                },
                .INTR => continue,
                else => break,
            }
        }
    }
    if (filled == buf.len) return;
    var state = fallback_counter.fetchAdd(0x9e3779b97f4a7c15, .monotonic);
    state ^= @intFromPtr(&state);
    var index = filled;
    while (index < buf.len) : (index += 1) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        buf[index] = @truncate(state *% 0x2545f4914f6cdd1d);
    }
}

pub const TraceContext = struct {
    trace_id: [16]u8,
    span_id: [8]u8,

    pub fn eql(self: TraceContext, other: TraceContext) bool {
        return std.mem.eql(u8, &self.trace_id, &other.trace_id) and
            std.mem.eql(u8, &self.span_id, &other.span_id);
    }

    /// Strict W3C traceparent validation. Version 00 requires the canonical
    /// fixed width; future versions may append fields after the flags. Trace,
    /// parent/span ids must be nonzero lowercase hexadecimal. The sampling flag
    /// is validated for syntax only and deliberately ignored.
    pub fn parseTraceparent(header: []const u8) TraceparentError!TraceContext {
        if (header.len < 55) return error.InvalidTraceparent;
        if (header[2] != '-' or header[35] != '-' or header[52] != '-') return error.InvalidTraceparent;
        const version_hi = hexNibble(header[0]) orelse return error.InvalidVersion;
        const version_lo = hexNibble(header[1]) orelse return error.InvalidVersion;
        if (version_hi == 0xf and version_lo == 0xf) return error.InvalidVersion;
        const version: u8 = (@as(u8, version_hi) << 4) | @as(u8, version_lo);
        if (version == 0) {
            if (header.len != 55) return error.InvalidTraceparent;
        } else if (header.len > 55 and header[55] != '-') {
            return error.InvalidTraceparent;
        }

        const trace_id = decodeHexLower(16, header[3..35]) orelse return error.InvalidTraceparent;
        if (allZero(&trace_id)) return error.InvalidTraceId;
        const span_id = decodeHexLower(8, header[36..52]) orelse return error.InvalidTraceparent;
        if (allZero(&span_id)) return error.InvalidSpanId;
        _ = decodeHexLower(1, header[53..55]) orelse return error.InvalidFlags;

        return .{ .trace_id = trace_id, .span_id = span_id };
    }

    pub fn generate(rng: std.Random) TraceContext {
        var trace_id: [16]u8 = undefined;
        var span_id: [8]u8 = undefined;
        rng.bytes(&trace_id);
        rng.bytes(&span_id);
        if (allZero(&trace_id)) trace_id[15] = 1;
        if (allZero(&span_id)) span_id[7] = 1;
        return .{ .trace_id = trace_id, .span_id = span_id };
    }

    pub fn fresh() TraceContext {
        var trace_id: [16]u8 = undefined;
        var span_id: [8]u8 = undefined;
        fillRandom(&trace_id);
        fillRandom(&span_id);
        if (allZero(&trace_id)) trace_id[15] = 1;
        if (allZero(&span_id)) span_id[7] = 1;
        return .{ .trace_id = trace_id, .span_id = span_id };
    }

    pub fn formatTraceparent(self: TraceContext, buf: *[55]u8) []const u8 {
        buf[0] = '0';
        buf[1] = '0';
        buf[2] = '-';
        for (self.trace_id, 0..) |byte, index| {
            buf[3 + index * 2] = hex_digits[byte >> 4];
            buf[4 + index * 2] = hex_digits[byte & 0x0f];
        }
        buf[35] = '-';
        for (self.span_id, 0..) |byte, index| {
            buf[36 + index * 2] = hex_digits[byte >> 4];
            buf[37 + index * 2] = hex_digits[byte & 0x0f];
        }
        buf[52] = '-';
        buf[53] = '0';
        buf[54] = '1';
        return buf[0..55];
    }
};

pub const IngressTrust = enum {
    trusted,
    untrusted,
};

pub const ClockValue = struct {
    mono_ns: u64,
    utc_ms: u64,
};

pub const ClockFn = *const fn (*anyopaque) ClockValue;

fn clockReadTimespec(clock_id: std.os.linux.clockid_t) std.os.linux.timespec {
    var ts: std.os.linux.timespec = std.mem.zeroes(std.os.linux.timespec);
    if (builtin.os.tag == .linux) {
        _ = std.os.linux.clock_gettime(clock_id, &ts);
    }
    return ts;
}

pub const Clock = struct {
    context: ?*anyopaque = null,
    now_fn: ?ClockFn = null,

    pub fn read(self: Clock) ClockValue {
        if (self.now_fn) |now_fn| {
            if (self.context) |context| return now_fn(context);
        }
        if (builtin.os.tag == .linux) {
            const mono = clockReadTimespec(.MONOTONIC);
            const real = clockReadTimespec(.REALTIME);
            const mono_sec: u64 = if (mono.sec < 0) 0 else @intCast(mono.sec);
            const mono_nsec: u64 = if (mono.nsec < 0) 0 else @intCast(mono.nsec);
            const real_sec: u64 = if (real.sec < 0) 0 else @intCast(real.sec);
            const real_nsec: u64 = if (real.nsec < 0) 0 else @intCast(real.nsec);
            const mono_ns = std.math.mul(u64, mono_sec, 1_000_000_000) catch std.math.maxInt(u64);
            const mono_total = std.math.add(u64, mono_ns, @min(mono_nsec, 999_999_999)) catch std.math.maxInt(u64);
            const utc_ms = std.math.add(
                u64,
                std.math.mul(u64, real_sec, 1000) catch std.math.maxInt(u64),
                @min(real_nsec / 1_000_000, 999),
            ) catch std.math.maxInt(u64);
            return .{ .mono_ns = mono_total, .utc_ms = utc_ms };
        }
        return .{ .mono_ns = 0, .utc_ms = 0 };
    }
};

pub const Record = struct {
    schema_version: u16 = 1,
    ts_utc_ms: u64 = 0,
    trace_id: [16]u8 = std.mem.zeroes([16]u8),
    span_id: [8]u8 = std.mem.zeroes([8]u8),
    parent_span_id: ?[8]u8 = null,
    service: Service = .core,
    operation: Operation = .ipc_request,
    duration_us: u64 = 0,
    outcome: Outcome = .ok,
    error_code: ?ErrorCode = null,

    pub fn writeJson(self: Record, writer: *std.Io.Writer) !void {
        try writer.print(
            "{{\"schema_version\":{d},\"ts_utc_ms\":{d},\"trace_id\":",
            .{ self.schema_version, self.ts_utc_ms },
        );
        try writeQuotedHexLower(writer, &self.trace_id);
        try writer.writeAll(",\"span_id\":");
        try writeQuotedHexLower(writer, &self.span_id);
        try writer.writeAll(",\"parent_span_id\":");
        if (self.parent_span_id) |parent| {
            try writeQuotedHexLower(writer, &parent);
        } else {
            try writer.writeAll("null");
        }
        try writer.print(
            ",\"service\":\"{s}\",\"operation\":\"{s}\",\"duration_us\":{d},\"outcome\":\"{s}\",\"error_code\":",
            .{
                @tagName(self.service),
                @tagName(self.operation),
                self.duration_us,
                @tagName(self.outcome),
            },
        );
        if (self.error_code) |code| {
            try writer.print("\"{s}\"", .{@tagName(code)});
        } else {
            try writer.writeAll("null");
        }
        try writer.writeByte('}');
    }
};

pub const SinkError = error{ WouldBlock, Closed };

pub const Sink = struct {
    ptr: ?*anyopaque = null,
    emit_fn: ?*const fn (*anyopaque, *const Record) SinkError!void = null,

    pub fn emit(self: Sink, record: *const Record) SinkError!void {
        const emit_fn = self.emit_fn orelse return;
        const ptr = self.ptr orelse return;
        return emit_fn(ptr, record);
    }
};

pub const Mode = enum { enabled, noop };

pub const Config = struct {
    service: Service = .core,
    clock: Clock = .{},
    sink: ?Sink = null,
    mode: Mode = .enabled,
    queue_capacity: u16 = 256,
    success_sample_every: u32 = 16,
    error_burst_capacity: u32 = 16,
    error_burst_window_ms: u64 = 1000,
    seed: ?u64 = null,
};

pub const bucket_bounds_us = [_]u64{
    100,       250,       500,        1_000,      2_500,   5_000,
    10_000,    25_000,    50_000,     100_000,    250_000, 500_000,
    1_000_000, 5_000_000, 30_000_000, 60_000_000,
};
pub const bucket_count = bucket_bounds_us.len + 1;

pub const Histogram = struct {
    buckets: [bucket_count]u64 = @splat(0),
    count: u64 = 0,
    sum_us: u64 = 0,
    min_us: u64 = std.math.maxInt(u64),
    max_us: u64 = 0,

    fn record(self: *Histogram, duration_us: u64) void {
        self.count +|= 1;
        self.sum_us +|= duration_us;
        if (duration_us < self.min_us) self.min_us = duration_us;
        if (duration_us > self.max_us) self.max_us = duration_us;
        var bucket: usize = bucket_count - 1;
        for (bucket_bounds_us, 0..) |bound, index| {
            if (duration_us <= bound) {
                bucket = index;
                break;
            }
        }
        self.buckets[bucket] +|= 1;
    }
};

pub const Stats = struct {
    counters: [metric_count]i64 = @splat(0),
    histograms: [operation_count]Histogram = @splat(.{}),
    discarded: u64 = 0,
    spans_started: u64 = 0,
    spans_finished: u64 = 0,
    queued: u32 = 0,
};

fn defaultErrorFor(outcome: Outcome) ?ErrorCode {
    return switch (outcome) {
        .ok => null,
        .cancelled => .cancelled,
        .denied => .forbidden,
        .invalid => .invalid_request,
        .rejected => .invalid_value,
        .timeout => .timeout,
        .busy => .unavailable,
        .conflict => .conflict,
        .uncertain => .unavailable,
        .failed => .internal,
        .unavailable => .unavailable,
        .dropped => .rate_limited,
    };
}

const Inner = struct {
    allocator: std.mem.Allocator,
    service: Service,
    clock: Clock,
    sink: ?Sink,
    queue: []Record,
    head: usize = 0,
    len: usize = 0,
    rng: std.Random.DefaultPrng,
    success_sample_every: u32,
    error_burst_capacity: u32,
    error_burst_window_ns: u64,
    success_seq: u64 = 0,
    error_window_active: bool = false,
    error_window_start_ns: u64 = 0,
    error_burst_count: u32 = 0,
    counters: [metric_count]i64 = @splat(0),
    histograms: [operation_count]Histogram = @splat(.{}),
    discarded: u64 = 0,
    spans_started: u64 = 0,
    spans_finished: u64 = 0,

    fn addCounter(self: *Inner, metric: Metric, delta: i64) void {
        const index = @backingInt(metric);
        const next = @addWithOverflow(self.counters[index], delta);
        self.counters[index] = if (next[1] != 0)
            (if (delta > 0) std.math.maxInt(i64) else std.math.minInt(i64))
        else
            next[0];
    }

    fn dispose(self: *Inner) void {
        self.allocator.free(self.queue);
        self.allocator.destroy(self);
    }
};

pub const Span = struct {
    trace: ?*Trace = null,
    trace_id: [16]u8 = std.mem.zeroes([16]u8),
    span_id: [8]u8 = std.mem.zeroes([8]u8),
    parent_span_id: ?[8]u8 = null,
    operation: Operation = .ipc_request,
    start_mono_ns: u64 = 0,
    finished: bool = false,

    pub fn finish(self: *Span, outcome: Outcome) void {
        self.finishWithError(outcome, null);
    }

    pub fn finishWithError(self: *Span, outcome: Outcome, error_code: ?ErrorCode) void {
        if (self.finished) return;
        self.finished = true;
        const trace = self.trace orelse return;
        const inner = trace.inner orelse return;

        const now = inner.clock.read();
        const duration_us = if (now.mono_ns >= self.start_mono_ns)
            (now.mono_ns - self.start_mono_ns) / 1000
        else
            0;
        inner.spans_finished +|= 1;
        inner.addCounter(.spans_finished, 1);
        inner.histograms[@backingInt(self.operation)].record(duration_us);

        const resolved_error: ?ErrorCode = if (outcome == .ok) null else (error_code orelse defaultErrorFor(outcome));

        if (outcome == .ok) {
            inner.success_seq +|= 1;
            if (inner.success_sample_every == 0 or (inner.success_seq % inner.success_sample_every) != 0) {
                inner.discarded +|= 1;
                inner.addCounter(.trace_discarded, 1);
                return;
            }
        } else {
            const mono = now.mono_ns;
            const expired = !inner.error_window_active or
                mono < inner.error_window_start_ns or
                mono - inner.error_window_start_ns >= inner.error_burst_window_ns;
            if (expired) {
                inner.error_window_active = true;
                inner.error_window_start_ns = mono;
                inner.error_burst_count = 0;
            }
            if (inner.error_burst_count >= inner.error_burst_capacity) {
                inner.discarded +|= 1;
                inner.addCounter(.errors_limited, 1);
                inner.addCounter(.trace_discarded, 1);
                return;
            }
            inner.error_burst_count +|= 1;
        }

        if (inner.len >= inner.queue.len) {
            inner.discarded +|= 1;
            inner.addCounter(.trace_discarded, 1);
            return;
        }

        const record = Record{
            .schema_version = schema_version,
            .ts_utc_ms = now.utc_ms,
            .trace_id = self.trace_id,
            .span_id = self.span_id,
            .parent_span_id = self.parent_span_id,
            .service = inner.service,
            .operation = self.operation,
            .duration_us = duration_us,
            .outcome = outcome,
            .error_code = resolved_error,
        };
        const tail = (inner.head + inner.len) % inner.queue.len;
        inner.queue[tail] = record;
        inner.len += 1;
    }

    pub fn context(self: *const Span) ?TraceContext {
        if (self.trace == null) return null;
        return .{ .trace_id = self.trace_id, .span_id = self.span_id };
    }
};

pub const Trace = struct {
    service: Service = .core,
    inner: ?*Inner = null,

    pub fn init(allocator: std.mem.Allocator, config: Config) !Trace {
        if (config.mode == .noop) {
            return .{ .service = config.service, .inner = null };
        }
        const inner = try allocator.create(Inner);
        errdefer allocator.destroy(inner);
        const capacity: usize = @max(1, config.queue_capacity);
        const queue = try allocator.alloc(Record, capacity);
        errdefer allocator.free(queue);

        var seed_bytes: [8]u8 = undefined;
        if (config.seed) |seed| {
            std.mem.writeInt(u64, &seed_bytes, seed, .little);
        } else {
            fillRandom(&seed_bytes);
        }
        const seed = std.mem.readInt(u64, &seed_bytes, .little);
        const window_ns = std.math.mul(u64, config.error_burst_window_ms, 1_000_000) catch std.math.maxInt(u64);

        inner.* = .{
            .allocator = allocator,
            .service = config.service,
            .clock = config.clock,
            .sink = config.sink,
            .queue = queue,
            .rng = std.Random.DefaultPrng.init(seed),
            .success_sample_every = config.success_sample_every,
            .error_burst_capacity = config.error_burst_capacity,
            .error_burst_window_ns = window_ns,
        };
        return .{ .service = config.service, .inner = inner };
    }

    pub fn initNoop() Trace {
        return .{ .service = .core, .inner = null };
    }

    pub fn deinit(self: *Trace) void {
        if (self.inner) |inner| inner.dispose();
        self.inner = null;
    }

    fn newSpanId(inner: *Inner) [8]u8 {
        var span_id: [8]u8 = undefined;
        var attempts: usize = 0;
        while (attempts < 4) : (attempts += 1) {
            inner.rng.random().bytes(&span_id);
            if (!allZero(&span_id)) return span_id;
        }
        span_id[7] = 1;
        return span_id;
    }

    fn newTraceId(inner: *Inner) [16]u8 {
        var trace_id: [16]u8 = undefined;
        var attempts: usize = 0;
        while (attempts < 4) : (attempts += 1) {
            inner.rng.random().bytes(&trace_id);
            if (!allZero(&trace_id)) return trace_id;
        }
        trace_id[15] = 1;
        return trace_id;
    }

    pub fn start(self: *Trace, parent: ?TraceContext, operation: Operation) Span {
        const inner = self.inner orelse return .{
            .trace = null,
            .operation = operation,
            .finished = false,
        };
        const now = inner.clock.read();
        inner.spans_started +|= 1;

        const span_id = newSpanId(inner);
        if (parent) |parent_ctx| {
            var trace_id = parent_ctx.trace_id;
            if (allZero(&trace_id)) trace_id = newTraceId(inner);
            return .{
                .trace = self,
                .trace_id = trace_id,
                .span_id = span_id,
                .parent_span_id = parent_ctx.span_id,
                .operation = operation,
                .start_mono_ns = now.mono_ns,
            };
        }
        return .{
            .trace = self,
            .trace_id = newTraceId(inner),
            .span_id = span_id,
            .parent_span_id = null,
            .operation = operation,
            .start_mono_ns = now.mono_ns,
        };
    }

    /// Resolve a W3C traceparent header for an ingress boundary. Trusted hops
    /// propagate a valid context; untrusted ingress and malformed headers get a
    /// fresh trace. Baggage and sampling directives are never consulted.
    pub fn ingressContext(self: *Trace, traceparent_header: ?[]const u8, trust: IngressTrust) TraceContext {
        if (trust == .trusted) {
            if (traceparent_header) |header| {
                if (TraceContext.parseTraceparent(header)) |ctx| return ctx else |_| {}
            }
        }
        if (self.inner) |inner| {
            var trace_id = newTraceId(inner);
            var span_id = newSpanId(inner);
            if (allZero(&trace_id)) trace_id[15] = 1;
            if (allZero(&span_id)) span_id[7] = 1;
            return .{ .trace_id = trace_id, .span_id = span_id };
        }
        return TraceContext.fresh();
    }

    pub fn count(self: *Trace, metric: Metric, delta: i64) void {
        const inner = self.inner orelse return;
        inner.addCounter(metric, delta);
    }

    pub fn counter(self: *const Trace, metric: Metric) i64 {
        const inner = self.inner orelse return 0;
        return inner.counters[@backingInt(metric)];
    }

    pub fn histogram(self: *const Trace, operation: Operation) Histogram {
        const inner = self.inner orelse return .{};
        return inner.histograms[@backingInt(operation)];
    }

    pub fn discardedCount(self: *const Trace) u64 {
        const inner = self.inner orelse return 0;
        return inner.discarded;
    }

    pub fn queueDepth(self: *const Trace) u32 {
        const inner = self.inner orelse return 0;
        return @intCast(inner.len);
    }

    pub fn queueCapacity(self: *const Trace) u32 {
        const inner = self.inner orelse return 0;
        return @intCast(inner.queue.len);
    }

    pub fn flush(self: *Trace) usize {
        const inner = self.inner orelse return 0;
        const sink = inner.sink orelse {
            inner.head = 0;
            inner.len = 0;
            return 0;
        };
        var emitted: usize = 0;
        while (inner.len > 0) {
            const record = &inner.queue[inner.head];
            sink.emit(record) catch |err| switch (err) {
                error.WouldBlock => break,
                error.Closed => {
                    inner.discarded +|= inner.len;
                    inner.addCounter(.trace_discarded, @intCast(inner.len));
                    inner.head = 0;
                    inner.len = 0;
                    break;
                },
            };
            inner.head = (inner.head + 1) % inner.queue.len;
            inner.len -= 1;
            emitted += 1;
        }
        return emitted;
    }

    pub fn stats(self: *const Trace) Stats {
        const inner = self.inner orelse return .{};
        return .{
            .counters = inner.counters,
            .histograms = inner.histograms,
            .discarded = inner.discarded,
            .spans_started = inner.spans_started,
            .spans_finished = inner.spans_finished,
            .queued = @intCast(inner.len),
        };
    }
};

// ---------------------------------------------------------------------------
// Tests

const TestClock = struct {
    mono_ns: u64 = 1_000_000_000,
    utc_ms: u64 = 1_766_352_000_000,

    fn now(context: *anyopaque) ClockValue {
        const self: *TestClock = @ptrCast(@alignCast(context));
        return .{ .mono_ns = self.mono_ns, .utc_ms = self.utc_ms };
    }

    fn clock(self: *TestClock) Clock {
        return .{ .context = self, .now_fn = TestClock.now };
    }
};

const TestSink = struct {
    records: [16]Record = undefined,
    count: usize = 0,
    would_block: bool = false,

    fn emit(context: *anyopaque, record: *const Record) SinkError!void {
        const self: *TestSink = @ptrCast(@alignCast(context));
        if (self.would_block) return error.WouldBlock;
        if (self.count >= self.records.len) return error.WouldBlock;
        self.records[self.count] = record.*;
        self.count += 1;
    }

    fn sink(self: *TestSink) Sink {
        return .{ .ptr = self, .emit_fn = TestSink.emit };
    }
};

test "traceparent validation accepts canonical form and rejects invalid ids and syntax" {
    const valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const parsed = try TraceContext.parseTraceparent(valid);
    try std.testing.expectEqualSlices(u8, &.{ 0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36 }, &parsed.trace_id);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7 }, &parsed.span_id);

    var formatted_buf: [55]u8 = undefined;
    const formatted = parsed.formatTraceparent(&formatted_buf);
    try std.testing.expectEqualStrings(valid, formatted);

    try std.testing.expectError(error.InvalidTraceId, TraceContext.parseTraceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"));
    try std.testing.expectError(error.InvalidSpanId, TraceContext.parseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"));
    try std.testing.expectError(error.InvalidVersion, TraceContext.parseTraceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"));
    try std.testing.expectError(error.InvalidTraceparent, TraceContext.parseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"));
    try std.testing.expectError(error.InvalidTraceparent, TraceContext.parseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7"));
    try std.testing.expectError(error.InvalidTraceparent, TraceContext.parseTraceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"));
    try std.testing.expectError(error.InvalidTraceparent, TraceContext.parseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01"));
    try std.testing.expectError(error.InvalidFlags, TraceContext.parseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-zz"));
    // Future versions may append fields after the flags.
    const future = try TraceContext.parseTraceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-what");
    try std.testing.expectEqual(parsed.trace_id, future.trace_id);
}

test "span parentage, monotonic duration, nullable parent and error code" {
    const alloc = std.testing.allocator;
    var clock = TestClock{};
    var sink = TestSink{};
    var trace = try Trace.init(alloc, .{
        .service = .core,
        .clock = clock.clock(),
        .sink = sink.sink(),
        .queue_capacity = 8,
        .success_sample_every = 1,
        .seed = 42,
    });
    defer trace.deinit();

    const root_ctx = trace.ingressContext("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", .trusted);
    try std.testing.expectEqualSlices(u8, &.{ 0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36 }, &root_ctx.trace_id);

    var span = trace.start(null, .command_dispatch);
    try std.testing.expect(span.parent_span_id == null);
    try std.testing.expect(!std.mem.eql(u8, &span.trace_id, &@as([16]u8, @splat(0))));
    try std.testing.expect(!std.mem.eql(u8, &span.span_id, &@as([8]u8, @splat(0))));
    clock.mono_ns += 12_345_000;
    clock.utc_ms += 999;
    span.finish(.ok);
    span.finish(.failed); // duplicate finish must not emit twice
    try std.testing.expectEqual(@as(usize, 1), trace.flush());
    try std.testing.expectEqual(@as(usize, 1), sink.count);
    const root_record = sink.records[0];
    try std.testing.expectEqual(@as(u16, 1), root_record.schema_version);
    try std.testing.expectEqual(@as(u64, 12_345), root_record.duration_us);
    try std.testing.expectEqual(clock.utc_ms, root_record.ts_utc_ms);
    try std.testing.expect(root_record.parent_span_id == null);
    try std.testing.expect(root_record.error_code == null);

    const parent_ctx = TraceContext{ .trace_id = root_record.trace_id, .span_id = root_record.span_id };
    var child = trace.start(parent_ctx, .command_readback);
    try std.testing.expectEqualSlices(u8, &root_record.trace_id, &child.trace_id);
    try std.testing.expectEqualSlices(u8, &root_record.span_id, &child.parent_span_id.?);
    try std.testing.expect(!std.mem.eql(u8, &child.span_id, &root_record.span_id));
    clock.mono_ns += 2_500_000;
    child.finish(.timeout);
    try std.testing.expectEqual(@as(usize, 1), trace.flush());
    try std.testing.expectEqual(@as(usize, 2), sink.count);
    try std.testing.expect(sink.records[1].error_code != null);
}

test "exactly one completion per span on cancellation and error paths" {
    const alloc = std.testing.allocator;
    var sink = TestSink{};
    var trace = try Trace.init(alloc, .{ .sink = sink.sink(), .success_sample_every = 1, .seed = 7 });
    defer trace.deinit();

    const Body = struct {
        fn run(t: *Trace, sink_local: *TestSink, fail: bool) void {
            _ = sink_local;
            var span = t.start(null, .transport_retry);
            defer span.finish(.cancelled);
            if (fail) return;
            span.finish(.ok);
        }
    };
    Body.run(&trace, &sink, true);
    Body.run(&trace, &sink, false);
    try std.testing.expectEqual(@as(usize, 2), trace.flush());
    try std.testing.expectEqual(@as(usize, 2), sink.count);
    try std.testing.expectEqual(Outcome.cancelled, sink.records[0].outcome);
    try std.testing.expectEqual(Outcome.ok, sink.records[1].outcome);
}

test "untrusted ingress always generates fresh ids and ignores baggage and sampling flags" {
    const alloc = std.testing.allocator;
    var sink = TestSink{};
    var trace = try Trace.init(alloc, .{
        .sink = sink.sink(),
        .success_sample_every = 0, // no successful spans sampled
        .seed = 99,
    });
    defer trace.deinit();

    const trusted = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const untrusted_ctx = trace.ingressContext(trusted, .untrusted);
    var out_buf: [55]u8 = undefined;
    const untrusted_text = untrusted_ctx.formatTraceparent(&out_buf);
    try std.testing.expect(!std.mem.eql(u8, untrusted_text, trusted));
    var nonzero_trace = false;
    for (untrusted_ctx.trace_id) |byte| {
        if (byte != 0) nonzero_trace = true;
    }
    try std.testing.expect(nonzero_trace);

    // Sampling flags (01) and baggage never override local sampling.
    var span = trace.start(try TraceContext.parseTraceparent(trusted), .model_call);
    span.finish(.ok);
    try std.testing.expectEqual(@as(usize, 0), sink.count);
    try std.testing.expectEqual(@as(u64, 1), trace.discardedCount());

    // Baggage is not accepted as part of traceparent and does not leak into exports.
    const with_baggage = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01,baggage=token-secret";
    try std.testing.expectError(error.InvalidTraceparent, TraceContext.parseTraceparent(with_baggage));
}

test "sampling and error burst limiting count discarded records" {
    const alloc = std.testing.allocator;
    var clock = TestClock{};
    var sink = TestSink{};
    var trace = try Trace.init(alloc, .{
        .clock = clock.clock(),
        .sink = sink.sink(),
        .queue_capacity = 32,
        .success_sample_every = 2,
        .error_burst_capacity = 2,
        .error_burst_window_ms = 1000,
        .seed = 5,
    });
    defer trace.deinit();

    for (0..4) |_| {
        var span = trace.start(null, .command_dispatch);
        span.finish(.ok);
    }
    try std.testing.expectEqual(@as(usize, 2), trace.flush());
    try std.testing.expectEqual(@as(usize, 2), sink.count);
    try std.testing.expectEqual(@as(u64, 2), trace.discardedCount());

    for (0..4) |_| {
        var span = trace.start(null, .command_dispatch);
        span.finish(.failed);
    }
    try std.testing.expectEqual(@as(usize, 2), trace.flush());
    try std.testing.expectEqual(@as(usize, 4), sink.count);
    try std.testing.expectEqual(@as(u64, 4), trace.discardedCount());
    try std.testing.expectEqual(@as(i64, 2), trace.counter(.errors_limited));

    clock.mono_ns += 1_000_000_000;
    var after = trace.start(null, .command_dispatch);
    after.finish(.failed);
    try std.testing.expectEqual(@as(usize, 1), trace.flush());
    try std.testing.expectEqual(@as(usize, 5), sink.count);
}

test "bounded trace queue drops without blocking controls and flushes later" {
    const alloc = std.testing.allocator;
    var sink = TestSink{};
    sink.would_block = true;
    var trace = try Trace.init(alloc, .{
        .sink = sink.sink(),
        .queue_capacity = 2,
        .success_sample_every = 1,
        .seed = 11,
    });
    defer trace.deinit();

    var first = trace.start(null, .archive_job);
    first.finish(.ok);
    var second = trace.start(null, .archive_job);
    second.finish(.ok);
    try std.testing.expectEqual(@as(u32, 2), trace.queueDepth());
    var third = trace.start(null, .archive_job);
    third.finish(.ok); // must return immediately and be counted as discarded
    try std.testing.expectEqual(@as(u32, 2), trace.queueDepth());
    try std.testing.expectEqual(@as(u64, 1), trace.discardedCount());
    try std.testing.expectEqual(@as(u64, 1), trace.stats().discarded);

    try std.testing.expectEqual(@as(usize, 0), trace.flush());
    try std.testing.expectEqual(@as(u32, 2), trace.queueDepth());
    sink.would_block = false;
    try std.testing.expectEqual(@as(usize, 2), trace.flush());
    try std.testing.expectEqual(@as(u32, 0), trace.queueDepth());
    try std.testing.expectEqual(@as(usize, 2), sink.count);
}

test "counters and bounded histograms aggregate; ten-year fake clock stays monotonic" {
    const alloc = std.testing.allocator;
    var clock = TestClock{};
    var sink = TestSink{};
    var trace = try Trace.init(alloc, .{
        .service = .storage,
        .clock = clock.clock(),
        .sink = sink.sink(),
        .queue_capacity = 4,
        .success_sample_every = 1,
        .seed = 3,
    });
    defer trace.deinit();

    trace.count(.queue_depth, 3);
    trace.count(.queue_depth, -1);
    trace.count(.reconnects, 2);
    trace.count(.rejected_commands, 1);
    trace.count(.state_gaps, 1);
    trace.count(.storage_lag_ms, 42);
    trace.count(.ble_errors, 4);
    trace.count(.io_fallback, 1);
    trace.count(.cancellations, 1);
    try std.testing.expectEqual(@as(i64, 2), trace.counter(.queue_depth));
    try std.testing.expectEqual(@as(i64, 2), trace.counter(.reconnects));
    try std.testing.expectEqual(@as(i64, 42), trace.counter(.storage_lag_ms));

    var fast = trace.start(null, .storage_transaction);
    clock.mono_ns += 3_000_000; // 3 ms
    clock.utc_ms += 10 * 365 * 24 * 60 * 60 * 1000; // ten years
    fast.finish(.ok);

    const hist = trace.histogram(.storage_transaction);
    try std.testing.expectEqual(@as(u64, 1), hist.count);
    try std.testing.expectEqual(@as(u64, 3_000), hist.sum_us);
    var sum_buckets: u64 = 0;
    for (hist.buckets) |b| sum_buckets += b;
    try std.testing.expectEqual(@as(u64, 1), sum_buckets);
    try std.testing.expectEqual(@as(usize, 1), trace.flush());
    try std.testing.expectEqual(clock.utc_ms, sink.records[0].ts_utc_ms);
    try std.testing.expectEqual(@as(u64, 3_000), sink.records[0].duration_us);

    // A huge monotonic duration lands in the overflow bucket without wrapping.
    var huge = trace.start(null, .storage_transaction);
    clock.mono_ns += 10 * 365 * 24 * 60 * 60 * std.time.ns_per_s;
    huge.finish(.timeout);
    const huge_hist = trace.histogram(.storage_transaction);
    try std.testing.expectEqual(@as(u64, 2), huge_hist.count);
    try std.testing.expectEqual(@as(u64, 1), huge_hist.buckets[bucket_count - 1]);
}

test "allowlisted export keys only and no free-form strings" {
    const alloc = std.testing.allocator;
    var sink = TestSink{};
    var trace = try Trace.init(alloc, .{ .service = .ipc, .sink = sink.sink(), .success_sample_every = 1, .seed = 21 });
    defer trace.deinit();

    var span = trace.start(null, .ipc_request);
    span.finish(.denied);
    try std.testing.expectEqual(@as(usize, 1), trace.flush());
    var buf: [1024]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    try sink.records[0].writeJson(&writer);
    const json = writer.buffered();

    const allowed = [_][]const u8{
        "schema_version", "ts_utc_ms", "trace_id",    "span_id", "parent_span_id",
        "service",        "operation", "duration_us", "outcome", "error_code",
    };
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, json, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqual(allowed.len, obj.count());
    for (obj.keys()) |key| {
        var found = false;
        for (allowed) |candidate| {
            if (std.mem.eql(u8, key, candidate)) found = true;
        }
        try std.testing.expect(found);
    }
    try std.testing.expect(obj.get("parent_span_id").? == .null);
    try std.testing.expect(obj.get("error_code").?.string.len > 0);
    try std.testing.expectEqualStrings("ipc", obj.get("service").?.string);
    try std.testing.expectEqualStrings("ipc_request", obj.get("operation").?.string);
    try std.testing.expectEqual(@as(i64, 1), obj.get("schema_version").?.integer);

    // Every exported string is either an allowlisted enum name or a trace/span id.
    const enum_names = [_][]const u8{
        "core",        "ipc",    "discovery", "ble", "storage",   "rules",   "replication", "archive", "inference", "driver",
        "ipc_request", "denied", "forbidden", "ok",  "cancelled", "timeout", "failed",
    };
    for (obj.values()) |value| {
        switch (value) {
            .string => |text| {
                var allowed_match = false;
                for (enum_names) |name| {
                    if (std.mem.eql(u8, text, name)) {
                        allowed_match = true;
                        break;
                    }
                }
                if (!allowed_match) {
                    try std.testing.expect(text.len == 8 or text.len == 16 or text.len == 32);
                    for (text) |byte| {
                        try std.testing.expect((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f'));
                    }
                }
            },
            else => {},
        }
    }
    try std.testing.expect(std.mem.indexOf(u8, json, "token") == null);
    try std.testing.expect(std.mem.indexOf(u8, json, "prompt") == null);
}

test "no-op trace mode performs no calls or allocations" {
    const alloc = std.testing.allocator;
    var sink = TestSink{};
    var trace = try Trace.init(alloc, .{ .mode = .noop, .sink = sink.sink(), .seed = 1 });
    defer trace.deinit();

    var span = trace.start(null, .rule_evaluate);
    span.finish(.ok);
    trace.count(.reconnects, 5);
    try std.testing.expectEqual(@as(usize, 0), trace.flush());
    try std.testing.expectEqual(@as(usize, 0), sink.count);
    try std.testing.expectEqual(@as(i64, 0), trace.counter(.reconnects));
    try std.testing.expectEqual(@as(u64, 0), trace.discardedCount());
}
