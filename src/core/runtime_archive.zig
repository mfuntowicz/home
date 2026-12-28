//! Runtime integration for the cold archive and operations dataset (§10/§10.1).
//!
//! This file binds the standalone `archive` module to runtime state:
//! - a storage-backed outbox port over `archive_jobs`/`archive_records`/
//!   `archive_cursors`, with idempotent orphan and missing-file recovery;
//! - daily UTC sealing of SQLite samples/events into pseudonymous JSONL parts
//!   with late correction parts;
//! - an opt-in Hub/Xet publisher over a strict injected transport. The only
//!   production-shaped transport is the explicit `--archive-sim-endpoint`
//!   loopback plain-HTTP simulation; a production endpoint fails closed until
//!   a verified TLS transport is injected;
//! - opt-in local Dataset projection and operations dataset exports;
//! - bounded trace/operations observation that never delays controls.
const std = @import("std");
const h = @import("home");
const archive = @import("archive");
const st = @import("storage");

pub const Error = error{
    OutOfMemory,
    InvalidConfig,
    StorageFailed,
    OwnerConfirmationRequired,
    InvalidEndpoint,
    TokenUnavailable,
};

const day_ms: u64 = 86_400_000;
const max_ingest_rows_per_day: usize = 4096;
const max_upload_jobs_per_pass: usize = 32;
const max_header_bytes: usize = 16 * 1024;
const max_body_bytes: usize = 64 * 1024 * 1024 + 4096;
const connect_timeout_ms: u64 = 5_000;
const request_timeout_ms: u64 = 60_000;

pub const default_live_channels = [_]archive.Channel{
    .measurement,
    .semantic_event,
    .rule_decision,
    .command,
    .audit,
};
pub const default_historical_channels = [_]archive.Channel{
    .measurement,
    .semantic_event,
    .rule_decision,
    .command,
    .audit,
    .diagnostics,
};

pub const Options = struct {
    spool_dir: []const u8,
    projection_dir: []const u8,
    /// Remote export is OFF unless a private bucket name is configured.
    bucket: ?[]const u8 = null,
    /// Explicit simulation-only loopback plain-HTTP fake Hub endpoint.
    sim_endpoint: ?[]const u8 = null,
    /// There is no production TLS transport in homed. Reject a Hub endpoint
    /// at configuration time; only tests can inject a transport and trust root.
    hub_endpoint: ?[]const u8 = null,
    tls_ca_path: ?[]const u8 = null,
    /// Name of the environment variable holding the bearer token. The value is
    /// never logged or placed in a URL. `token_next_ref` supplies the renewed
    /// token on 401 renewal.
    token_ref: []const u8 = "HOME_ARCHIVE_TOKEN",
    token_next_ref: []const u8 = "HOME_ARCHIVE_TOKEN_NEXT",
    device_credential_ref: ?[]const u8 = null,
    quota: archive.QuotaConfig = .{},
    dataset_repo: ?[]const u8 = null,
    dataset_config_name: []const u8 = "",
    dataset_stream: archive.Stream = .semantic_events,
    sim_dataset_eligible: bool = false,
    ops_enabled: bool = false,
    ops_repo: []const u8 = "",
    ops_sampled: bool = false,
    ops_export_salt: ?[16]u8 = null,
    allow_sensitive: bool = false,
    live_channels: []const archive.Channel = &default_live_channels,
    historical_channels: []const archive.Channel = &default_historical_channels,
    /// Test-only injected transport. Never accepted from CLI configuration.
    injected_transport: ?archive.Transport = null,
    /// Samples the current monotonic clock after a synchronous upload attempt.
    now_mono_fn: ?*const fn (*anyopaque) u64 = null,
    now_mono_ctx: ?*anyopaque = null,
    logger: h.Logger = .{},
};

// ---------------------------------------------------------------------------
// Endpoint parsing (loopback literals only; no DNS, no hostnames).

pub const Endpoint = struct {
    family: enum { ipv4, ipv6 },
    bytes: [16]u8 = std.mem.zeroes([16]u8),
    port: u16,

    pub fn parse(text: []const u8) Error!Endpoint {
        if (text.len == 0 or text.len > 64) return error.InvalidEndpoint;
        for (text) |ch| {
            if (ch <= 0x20 or ch >= 0x7f) return error.InvalidEndpoint;
        }
        if (std.mem.find(u8, text, "://") != null) return error.InvalidEndpoint;
        if (std.mem.findAny(u8, text, "/?#@\\ \t\r\n") != null) return error.InvalidEndpoint;

        if (text[0] == '[') {
            const close = std.mem.findScalar(u8, text, ']') orelse return error.InvalidEndpoint;
            const host = text[1..close];
            if (!std.mem.eql(u8, host, "::1")) return error.InvalidEndpoint;
            if (close + 1 >= text.len or text[close + 1] != ':') return error.InvalidEndpoint;
            const port = try parsePort(text[close + 2 ..]);
            var bytes = std.mem.zeroes([16]u8);
            bytes[15] = 1;
            return .{ .family = .ipv6, .bytes = bytes, .port = port };
        }

        const colon = std.mem.findScalarLast(u8, text, ':') orelse return error.InvalidEndpoint;
        const host = text[0..colon];
        if (std.mem.findScalar(u8, host, ':') != null) return error.InvalidEndpoint;
        const ip4 = std.Io.net.Ip4Address.parse(host, 0) catch return error.InvalidEndpoint;
        if (ip4.bytes[0] != 127) return error.InvalidEndpoint;
        const port = try parsePort(text[colon + 1 ..]);
        var bytes = std.mem.zeroes([16]u8);
        @memcpy(bytes[0..4], &ip4.bytes);
        return .{ .family = .ipv4, .bytes = bytes, .port = port };
    }

    fn parsePort(text: []const u8) Error!u16 {
        if (text.len == 0 or text.len > 5) return error.InvalidEndpoint;
        for (text) |ch| {
            if (ch < '0' or ch > '9') return error.InvalidEndpoint;
        }
        const port = std.fmt.parseInt(u16, text, 10) catch return error.InvalidEndpoint;
        if (port == 0) return error.InvalidEndpoint;
        return port;
    }

    fn address(self: *const Endpoint) std.Io.net.IpAddress {
        if (self.family == .ipv4) {
            return .{ .ip4 = .{ .bytes = self.bytes[0..4].*, .port = self.port } };
        }
        return .{ .ip6 = .{ .bytes = self.bytes, .port = self.port } };
    }

    fn hostHeader(self: *const Endpoint, writer: *std.Io.Writer) !void {
        if (self.family == .ipv4) {
            const bytes = self.bytes[0..4];
            try writer.print("{d}.{d}.{d}.{d}:{d}", .{
                bytes[0], bytes[1], bytes[2], bytes[3], self.port,
            });
        } else {
            try writer.print("[::1]:{d}", .{self.port});
        }
    }
};

// ---------------------------------------------------------------------------
// Strict loopback plain-HTTP simulation transport.
//
// Only literal loopback endpoints are accepted. It streams request bodies from
// the archive `BodySource` and response bodies into the archive `ByteSink` with
// bounded headers/body, explicit timeouts and no redirects, shell, credentials
// in URLs or logging. This transport exists solely for the explicit
// `--archive-sim-endpoint` simulation flag; production requires verified TLS.

pub const LoopbackTransport = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    endpoint: Endpoint,
    // Header slices in the returned response remain valid until the next call.
    response_headers: ResponseHeaders = .{},

    pub fn init(io: std.Io, allocator: std.mem.Allocator, endpoint: Endpoint) LoopbackTransport {
        return .{ .io = io, .allocator = allocator, .endpoint = endpoint };
    }

    pub fn iface(self: *LoopbackTransport) archive.Transport {
        return .{
            .ptr = self,
            .send_fn = struct {
                fn send(ptr: *anyopaque, req: *const archive.Request, sink: *archive.ByteSink) anyerror!archive.Response {
                    const tr: *LoopbackTransport = @ptrCast(@alignCast(ptr));
                    return tr.sendInner(req, sink);
                }
            }.send,
        };
    }

    fn sendInner(self: *LoopbackTransport, req: *const archive.Request, sink: *archive.ByteSink) !archive.Response {
        const path = try requestPath(req.url);

        var head = std.Io.Writer.Allocating.init(self.allocator);
        defer head.deinit();
        const writer = &head.writer;
        try writer.print("{s} {s} HTTP/1.1\r\n", .{ @tagName(req.method), path });
        try writer.writeAll("Host: ");
        try self.endpoint.hostHeader(writer);
        try writer.writeAll("\r\nUser-Agent: homed-archive/1\r\nAccept: */*\r\nConnection: close\r\n");
        for (req.headers) |header| {
            try writer.writeAll(header.name);
            try writer.writeAll(": ");
            try writer.writeAll(header.value);
            try writer.writeAll("\r\n");
        }
        const body_len = if (req.body) |body| body.length else 0;
        if (body_len != 0 or req.method == .POST or req.method == .PUT) {
            try writer.print("Content-Length: {d}\r\n", .{body_len});
        }
        try writer.writeAll("\r\n");
        const head_bytes = try head.toOwnedSlice();
        defer self.allocator.free(head_bytes);

        const address = self.endpoint.address();
        const stream = std.Io.net.IpAddress.connect(&address, self.io, .{
            .mode = .stream,
        }) catch |err| {
            std.debug.print("archive-sim: connect failed: {s}\n", .{@errorName(err)});
            return error.TransportFailure;
        };
        defer stream.close(self.io);

        const deadline = std.Io.Timestamp.now(self.io, .awake).addDuration(.{
            .nanoseconds = @as(i96, request_timeout_ms) * std.time.ns_per_ms,
        });
        writeAll(self.io, stream, head_bytes, deadline) catch |err| {
            std.debug.print("archive-sim: write head failed: {s}\n", .{@errorName(err)});
            return error.TransportFailure;
        };
        if (body_len != 0) {
            if (req.body) |body| {
                writeBody(self.io, stream, body, deadline) catch |err| {
                    std.debug.print("archive-sim: write body failed: {s}\n", .{@errorName(err)});
                    return error.TransportFailure;
                };
            }
        }
        return readResponse(self.io, self.allocator, stream, sink, deadline, &self.response_headers) catch |err| {
            std.debug.print("archive-sim: read response failed: {s}\n", .{@errorName(err)});
            return err;
        };
    }
};

fn timeout(ms: u64) std.Io.Timeout {
    return .{ .duration = .{
        .raw = .{ .nanoseconds = @as(i96, ms) * std.time.ns_per_ms },
        .clock = .awake,
    } };
}

fn requestPath(url: []const u8) ![]const u8 {
    const scheme_end = std.mem.find(u8, url, "://") orelse return error.TransportFailure;
    const after = url[scheme_end + 3 ..];
    const slash = std.mem.findScalar(u8, after, '/') orelse return error.TransportFailure;
    if (slash == 0) return error.TransportFailure;
    return after[slash..];
}

fn remaining(deadline: std.Io.Timestamp, now: std.Io.Timestamp, max_ms: u64) ?std.Io.Timeout {
    const left = now.durationTo(deadline);
    if (left.nanoseconds <= 0) return null;
    const ns = @min(left.nanoseconds, @as(i96, max_ms) * std.time.ns_per_ms);
    return .{ .duration = .{ .raw = .{ .nanoseconds = ns }, .clock = .awake } };
}

fn writeAll(io: std.Io, stream: std.Io.net.Stream, bytes: []const u8, deadline: std.Io.Timestamp) !void {
    var sent: usize = 0;
    while (sent < bytes.len) {
        const now = std.Io.Timestamp.now(io, .awake);
        const to = remaining(deadline, now, 250) orelse return error.Timeout;
        const result = io.operateTimeout(.{
            .net_write = .{
                .socket_handle = stream.socket.handle,
                .header = &.{},
                .data = &[_][]const u8{bytes[sent..]},
                .splat = 1,
            },
        }, to) catch return error.TransportFailure;
        const written = result.net_write catch return error.TransportFailure;
        if (written == 0) return error.TransportFailure;
        sent += written;
    }
}

fn writeBody(
    io: std.Io,
    stream: std.Io.net.Stream,
    body: archive.BodySource,
    deadline: std.Io.Timestamp,
) !void {
    var chunk: [64 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (offset < body.length) {
        const want = @min(chunk.len, body.length - offset);
        const n = body.readAt(offset, chunk[0..want]) catch return error.TransportFailure;
        if (n == 0) return error.TransportFailure;
        try writeAll(io, stream, chunk[0..n], deadline);
        offset += n;
    }
}

const ResponseHeaders = struct {
    bytes: [max_header_bytes]u8 = undefined,
    headers: [32]archive.Header = undefined,
    count: usize = 0,

    fn set(self: *ResponseHeaders, name: []const u8, value: []const u8) !void {
        if (self.count == self.headers.len) return error.TransportFailure;
        self.headers[self.count] = .{ .name = name, .value = value };
        self.count += 1;
    }
};

fn readResponse(
    io: std.Io,
    allocator: std.mem.Allocator,
    stream: std.Io.net.Stream,
    sink: *archive.ByteSink,
    deadline: std.Io.Timestamp,
    response_headers: *ResponseHeaders,
) !archive.Response {
    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(allocator);
    var chunk: [8192]u8 = undefined;
    var read_buffers = [_][]u8{&chunk};

    while (true) {
        const now = std.Io.Timestamp.now(io, .awake);
        const to = remaining(deadline, now, 250) orelse return error.Timeout;
        const result = io.operateTimeout(.{
            .net_read = .{ .socket_handle = stream.socket.handle, .data = &read_buffers },
        }, to) catch return error.TransportFailure;
        const read_result = result.net_read catch return error.TransportFailure;
        const count = read_result.data_len;
        if (count == 0) break;
        if (raw.items.len + count > max_header_bytes + max_body_bytes) return error.TransportFailure;
        try raw.appendSlice(allocator, chunk[0..count]);
    }

    const sep = std.mem.indexOf(u8, raw.items, "\r\n\r\n") orelse return error.TransportFailure;
    if (sep > max_header_bytes) return error.TransportFailure;
    const header_block = response_headers.bytes[0..sep];
    @memcpy(header_block, raw.items[0..sep]);
    response_headers.count = 0;
    var status: u16 = 0;
    var content_length: ?usize = null;
    var lines = std.mem.splitScalar(u8, header_block, '\n');
    const status_line = lines.next() orelse return error.TransportFailure;
    status = parseStatus(std.mem.trim(u8, status_line, "\r")) orelse return error.TransportFailure;
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, "\r");
        if (line.len == 0) continue;
        const colon = std.mem.findScalar(u8, line, ':') orelse return error.TransportFailure;
        const name = std.mem.trim(u8, line[0..colon], " ");
        const value = std.mem.trim(u8, line[colon + 1 ..], " ");
        try response_headers.set(name, value);
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseInt(usize, value, 10) catch return error.TransportFailure;
            if (content_length.? > max_body_bytes) return error.TransportFailure;
        } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            if (!std.ascii.eqlIgnoreCase(value, "identity")) return error.TransportFailure;
        } else if (std.ascii.eqlIgnoreCase(name, "content-encoding")) {
            if (value.len != 0 and !std.ascii.eqlIgnoreCase(value, "identity")) return error.TransportFailure;
        }
    }

    const body = raw.items[sep + 4 ..];
    sink.beginResponse(status);
    if (content_length) |length| {
        if (body.len < length) return error.TransportFailure;
        try sink.write(body[0..length]);
    } else {
        try sink.write(body);
    }
    return .{ .status = status, .headers = response_headers.headers[0..response_headers.count] };
}

fn parseStatus(line: []const u8) ?u16 {
    const space = std.mem.findScalar(u8, line, ' ') orelse return null;
    const text = line[space + 1 ..];
    if (text.len < 3) return null;
    return std.fmt.parseInt(u16, text[0..3], 10) catch null;
}

// ---------------------------------------------------------------------------
// Storage-backed outbox port.

const StorageOutbox = struct {
    storage: *st.Storage,
    allocator: std.mem.Allocator,

    fn putJob(ptr: *anyopaque, job: *const archive.OutboxJob) anyerror!void {
        const self: *StorageOutbox = @ptrCast(@alignCast(ptr));
        const status = std.meta.stringToEnum(st.ArchiveStatus, job.status) orelse st.ArchiveStatus.sealed;
        self.storage.putArchiveJob(.{
            .id = job.id,
            .stream = job.stream,
            .day_utc = job.day_utc,
            .part = job.part,
            .range_start_seq = job.range_start_seq,
            .range_end_seq = job.range_end_seq,
            .byte_length = job.byte_length,
            .row_count = job.row_count,
            .sha256_hex = job.sha256_hex,
            .status = status,
            .spool_path = job.spool_path,
            .receipt_json = job.receipt_json,
            .created_utc_ms = job.created_utc_ms,
            .updated_utc_ms = job.updated_utc_ms,
        }) catch return error.StorageFailed;
    }

    fn hasPath(ptr: *anyopaque, path: []const u8) anyerror!bool {
        const self: *StorageOutbox = @ptrCast(@alignCast(ptr));
        var tx = self.storage.beginRead() catch return error.StorageFailed;
        defer tx.deinit();
        const db = tx.database() catch return error.StorageFailed;
        var stmt = db.prepare("SELECT 1 FROM archive_jobs WHERE id = ? OR spool_path = ? LIMIT 1;") catch
            return error.StorageFailed;
        defer stmt.finalize();
        try stmt.bindText(1, path);
        try stmt.bindText(2, path);
        return try stmt.step();
    }

    fn markMissing(ptr: *anyopaque, id: []const u8, now_ms: u64) anyerror!void {
        const self: *StorageOutbox = @ptrCast(@alignCast(ptr));
        var job = try loadJob(self.storage, self.allocator, id) orelse return;
        defer freeJob(self.allocator, &job);
        self.storage.putArchiveJob(.{
            .id = job.id,
            .stream = job.stream,
            .day_utc = job.day_utc,
            .part = job.part,
            .range_start_seq = job.range_start_seq,
            .range_end_seq = job.range_end_seq,
            .byte_length = job.byte_length,
            .row_count = job.row_count,
            .sha256_hex = job.sha256_hex,
            .status = .missing_file,
            .spool_path = job.spool_path,
            .receipt_json = job.receipt_json,
            .created_utc_ms = job.created_utc_ms,
            .updated_utc_ms = if (now_ms != 0) now_ms else st.sqlite.nowUtcMs(),
        }) catch return error.StorageFailed;
    }

    fn putReceipt(ptr: *anyopaque, destination: []const u8, job_id: []const u8, receipt_json: []const u8) anyerror!void {
        const self: *StorageOutbox = @ptrCast(@alignCast(ptr));
        const payload = try std.fmt.allocPrint(
            self.allocator,
            "{{\"job_id\":\"{s}\",\"destination\":\"{s}\",\"receipt\":{s}}}",
            .{ job_id, destination, receipt_json },
        );
        defer self.allocator.free(payload);
        _ = self.storage.appendArchiveRecord(.{
            .stream = "archive_receipts",
            .kind = destination,
            .utc_ms = st.sqlite.nowUtcMs(),
            .payload_json = payload,
        }) catch return error.StorageFailed;
    }

    fn eachJob(
        ptr: *anyopaque,
        callback: *const fn (*anyopaque, *const archive.OutboxJob) anyerror!void,
        ctx: ?*anyopaque,
    ) anyerror!void {
        const self: *StorageOutbox = @ptrCast(@alignCast(ptr));
        var tx = self.storage.beginRead() catch return error.StorageFailed;
        defer tx.deinit();
        const db = tx.database() catch return error.StorageFailed;
        var stmt = db.prepare(
            \\SELECT id, stream, day_utc, part, range_start_seq, range_end_seq, byte_length,
            \\       row_count, sha256_hex, status, spool_path, receipt_json, created_utc_ms, updated_utc_ms
            \\FROM archive_jobs ORDER BY id;
        ) catch return error.StorageFailed;
        defer stmt.finalize();
        while (try stmt.step()) {
            var job = try readJobRow(self.allocator, &stmt) orelse continue;
            try callback(ctx.?, &job);
            freeJob(self.allocator, &job);
        }
    }

    fn iface(self: *StorageOutbox) archive.OutboxPort {
        return .{
            .ptr = self,
            .put_job_fn = putJob,
            .has_path_fn = hasPath,
            .mark_missing_fn = markMissing,
            .put_receipt_fn = putReceipt,
            .each_job_fn = eachJob,
        };
    }
};

fn readU64Column(stmt: *st.sqlite.Stmt, idx: usize) Error!u64 {
    const value = stmt.columnInt(@intCast(idx));
    if (value < 0) return error.StorageFailed;
    return @intCast(value);
}

fn readU32Column(stmt: *st.sqlite.Stmt, idx: usize) Error!u32 {
    const value = stmt.columnInt(@intCast(idx));
    if (value < 0 or value > std.math.maxInt(u32)) return error.StorageFailed;
    return @intCast(value);
}

fn readJobRow(allocator: std.mem.Allocator, stmt: *st.sqlite.Stmt) anyerror!?archive.OutboxJob {
    const id = try allocator.dupe(u8, stmt.columnText(0) orelse return null);
    errdefer allocator.free(id);
    const stream = try allocator.dupe(u8, stmt.columnText(1) orelse {
        allocator.free(id);
        return null;
    });
    errdefer allocator.free(stream);
    const day = try allocator.dupe(u8, stmt.columnText(2) orelse {
        allocator.free(id);
        allocator.free(stream);
        return null;
    });
    errdefer allocator.free(day);
    const sha = try allocator.dupe(u8, stmt.columnText(8) orelse {
        allocator.free(id);
        allocator.free(stream);
        allocator.free(day);
        return null;
    });
    errdefer allocator.free(sha);
    const spool_path = try allocator.dupe(u8, stmt.columnText(10) orelse "");
    errdefer allocator.free(spool_path);
    const receipt = if (stmt.columnIsNull(11)) null else try allocator.dupe(u8, stmt.columnText(11).?);
    errdefer if (receipt) |r| allocator.free(r);
    return archive.OutboxJob{
        .id = id,
        .stream = stream,
        .day_utc = day,
        .part = try readU32Column(stmt, 3),
        .range_start_seq = try readU64Column(stmt, 4),
        .range_end_seq = try readU64Column(stmt, 5),
        .byte_length = try readU64Column(stmt, 6),
        .row_count = try readU64Column(stmt, 7),
        .sha256_hex = sha,
        .status = stmt.columnText(9) orelse "sealed",
        .spool_path = spool_path,
        .receipt_json = receipt,
        .created_utc_ms = try readU64Column(stmt, 12),
        .updated_utc_ms = try readU64Column(stmt, 13),
    };
}

fn freeJob(allocator: std.mem.Allocator, job: *archive.OutboxJob) void {
    allocator.free(job.id);
    allocator.free(job.stream);
    allocator.free(job.day_utc);
    allocator.free(job.sha256_hex);
    allocator.free(job.spool_path);
    if (job.receipt_json) |r| allocator.free(r);
    job.* = undefined;
}

fn loadJob(storage: *st.Storage, allocator: std.mem.Allocator, id: []const u8) anyerror!?archive.OutboxJob {
    var tx = storage.beginRead() catch return error.StorageFailed;
    defer tx.deinit();
    const db = tx.database() catch return error.StorageFailed;
    var stmt = db.prepare(
        \\SELECT id, stream, day_utc, part, range_start_seq, range_end_seq, byte_length,
        \\       row_count, sha256_hex, status, spool_path, receipt_json, created_utc_ms, updated_utc_ms
        \\FROM archive_jobs WHERE id = ? LIMIT 1;
    ) catch return error.StorageFailed;
    defer stmt.finalize();
    try stmt.bindText(1, id);
    if (!(try stmt.step())) return null;
    return readJobRow(allocator, &stmt);
}

// ---------------------------------------------------------------------------
// Clocks.

const SpoolClock = struct {
    clock: *const h.Clock,

    fn now(ptr: *anyopaque) u64 {
        const self: *SpoolClock = @ptrCast(@alignCast(ptr));
        return self.clock.utc_ms;
    }

    fn iface(self: *SpoolClock) archive.Clock {
        return .{ .ptr = self, .now_fn = now };
    }
};

// ---------------------------------------------------------------------------
// Trace sink -> operations dataset bridge.

const TraceSinkBridge = struct {
    ops: ?*archive.OpsExporter = null,

    fn emit(ptr: *anyopaque, record: *const h.trace.Record) h.trace.SinkError!void {
        const self: *TraceSinkBridge = @ptrCast(@alignCast(ptr));
        const ops = self.ops orelse return;
        if (!ops.config.enabled) return;
        ops.observeTrace(.{
            .ts_utc_ms = record.ts_utc_ms,
            .trace_id = record.trace_id,
            .service = switch (record.operation) {
                .rule_evaluate => "rules",
                .storage_transaction => "storage",
                .replication_gap, .replication_connect => "replication",
                .discovery_cycle, .pairing_outcome => "discovery",
                .driver_refresh, .driver_execute => "driver",
                .model_call => "inference",
                .archive_job => "archive",
                .ipc_request => "ipc",
                else => @tagName(record.service),
            },
            .operation = @tagName(record.operation),
            .outcome = @tagName(record.outcome),
            .error_code = if (record.error_code) |code| @tagName(code) else null,
            .duration_us = record.duration_us,
        });
    }

    fn iface(self: *TraceSinkBridge) h.trace.Sink {
        return .{ .ptr = self, .emit_fn = emit };
    }
};

// ---------------------------------------------------------------------------
// Token provider (values stay out of URLs and logs).

const TokenSource = struct {
    allocator: std.mem.Allocator,
    current: []const u8,
    next: ?[]const u8,
    renewals: u32 = 0,

    fn init(allocator: std.mem.Allocator, current: ?[]const u8, next: ?[]const u8) Error!TokenSource {
        const cur = try allocator.dupe(u8, current orelse "");
        errdefer allocator.free(cur);
        const nxt = if (next) |value| try allocator.dupe(u8, value) else null;
        return .{ .allocator = allocator, .current = cur, .next = nxt };
    }

    fn deinit(self: *TokenSource) void {
        const cur_ptr = @intFromPtr(self.current.ptr);
        self.allocator.free(self.current);
        if (self.next) |n| {
            if (@intFromPtr(n.ptr) != cur_ptr) self.allocator.free(n);
        }
        self.* = undefined;
    }

    fn currentFn(ptr: *anyopaque) anyerror![]const u8 {
        const self: *TokenSource = @ptrCast(@alignCast(ptr));
        if (self.current.len == 0) return error.TokenUnavailable;
        return self.current;
    }

    fn renewFn(ptr: *anyopaque) anyerror![]const u8 {
        const self: *TokenSource = @ptrCast(@alignCast(ptr));
        const nxt = self.next orelse return error.TokenUnavailable;
        const old = self.current;
        self.current = nxt;
        self.next = null;
        self.allocator.free(old);
        self.renewals += 1;
        return self.current;
    }

    fn iface(self: *TokenSource) archive.TokenProvider {
        return .{ .ptr = self, .current_fn = currentFn, .renew_fn = renewFn };
    }
};

// ---------------------------------------------------------------------------
// Archive runtime.

pub const Stats = struct {
    sealed_jobs: u64 = 0,
    sealed_rows: u64 = 0,
    sealed_bytes: u64 = 0,
    skipped_sensitive: u64 = 0,
    ingest_errors: u64 = 0,
    uploads_ok: u64 = 0,
    uploads_failed: u64 = 0,
    quota_pauses: u64 = 0,
    dataset_projections: u64 = 0,
    ops_flushes: u64 = 0,
    ops_denials: u64 = 0,
};

pub const ArchiveRuntime = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    storage: *st.Storage,
    options: Options,
    outbox: StorageOutbox,
    spool: archive.Spool,
    spool_clock: SpoolClock,
    retry_attempt: u32 = 0,
    trace_sink: TraceSinkBridge,
    tokens: ?TokenSource = null,
    loopback: ?LoopbackTransport = null,
    injected: ?archive.Transport = null,
    ops_exporter: ?archive.OpsExporter = null,
    last_ops_day: [10]u8 = @splat(0),
    next_seal_ms: u64 = 0,
    next_upload_ms: u64 = 0,
    stats: Stats = .{},

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        environ_map: *std.process.Environ.Map,
        storage: *st.Storage,
        clock: *const h.Clock,
        options: Options,
    ) anyerror!*ArchiveRuntime {
        if (options.spool_dir.len == 0) return error.InvalidConfig;
        if (options.sim_endpoint != null and options.hub_endpoint != null) return error.InvalidConfig;
        if (options.hub_endpoint != null and (options.injected_transport == null or options.tls_ca_path == null)) return error.InvalidConfig;

        const self = try allocator.create(ArchiveRuntime);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .storage = storage,
            .options = options,
            .outbox = .{ .storage = storage, .allocator = allocator },
            .spool = undefined,
            .spool_clock = .{ .clock = clock },
            .trace_sink = .{},
        };

        self.spool = try archive.Spool.init(allocator, io, .{
            .root_dir = options.spool_dir,
            .quota = options.quota,
            .clock = self.spool_clock.iface(),
            .outbox = self.outbox.iface(),
        });
        // From here deinit() is safe for every field.
        errdefer self.deinit();

        if (options.ops_enabled) {
            const salt = try newOpsSalt(options.ops_export_salt);
            self.ops_exporter = try archive.OpsExporter.init(allocator, io, .{
                .enabled = true,
                .include_sampled_traces = options.ops_sampled,
                .dataset_repo = options.ops_repo,
                .export_salt = salt,
            }, &self.spool);
            self.last_ops_day = archive.schema.utcDay(clock.utc_ms).format();
            self.trace_sink.ops = opsPtr(self);
        }

        if (options.bucket != null) {
            const current = environ_map.get(options.token_ref);
            const next = if (std.mem.eql(u8, options.token_next_ref, options.token_ref))
                null
            else
                environ_map.get(options.token_next_ref);
            self.tokens = try TokenSource.init(allocator, current, next);

            if (options.sim_endpoint) |endpoint_text| {
                const endpoint = try Endpoint.parse(endpoint_text);
                self.loopback = LoopbackTransport.init(io, allocator, endpoint);
            } else if (options.injected_transport) |transport| {
                self.injected = transport;
            }
        }

        // Idempotent orphan/missing recovery at boot.
        try self.spool.recoverOrphans();
        return self;
    }

    fn opsPtr(self: *ArchiveRuntime) ?*archive.OpsExporter {
        if (self.ops_exporter) |*ops| return ops;
        return null;
    }

    /// Releases resources. The caller destroys the returned pointer.
    pub fn deinit(self: *ArchiveRuntime) void {
        if (self.ops_exporter) |*ops| ops.deinit();
        if (self.tokens) |*tokens| tokens.deinit();
        self.spool.deinit();
    }

    pub fn traceSink(self: *ArchiveRuntime) ?h.trace.Sink {
        if (self.trace_sink.ops == null) return null;
        return self.trace_sink.iface();
    }

    pub fn opsPtrPublic(self: *ArchiveRuntime) ?*archive.OpsExporter {
        return self.opsPtr();
    }

    pub fn runMaintenance(
        self: *ArchiveRuntime,
        now_mono_ms: u64,
        now_utc_ms: u64,
        seal_interval_ms: u64,
        upload_interval_ms: u64,
    ) !void {
        if (seal_interval_ms != 0 and now_mono_ms >= self.next_seal_ms) {
            self.next_seal_ms = now_mono_ms +| seal_interval_ms;
            // A paused spool must still run uploads, and must notice when a
            // confirmed reclaim or a raised quota makes room for sealing.
            if (self.spool.quota.paused) try self.spool.refreshQuota();
            if (!self.spool.quota.paused) try self.sealCompletedDays(now_utc_ms);
            if (!self.spool.quota.paused) try self.flushOperationsDay(now_utc_ms);
            try self.runDatasetProjection();
        }

        if (upload_interval_ms != 0 and now_mono_ms >= self.next_upload_ms) {
            self.next_upload_ms = now_mono_ms +| upload_interval_ms;
            if (self.options.bucket != null) {
                // Both the HTTP client and the publisher are single-attempt.
                // Yield to IPC and wait for a real monotonic deadline rather
                // than sleeping in the daemon or advancing receipt UTC.
                self.uploadSealedJobs() catch |err| {
                    if (err != error.Retryable) return err;
                    self.retry_attempt +|= 1;
                    const delay = (archive.RetryPolicy{}).delayFor(self.retry_attempt);
                    const retry_now_ms = if (self.options.now_mono_fn) |now_fn|
                        if (self.options.now_mono_ctx) |ctx| now_fn(ctx) else now_mono_ms
                    else
                        now_mono_ms;
                    self.next_upload_ms = retry_now_ms +| delay;
                    return;
                };
                self.retry_attempt = 0;
            }
        }
    }

    fn newOpsSalt(configured: ?[16]u8) ![16]u8 {
        // The exporter derives separate UTC-day keys from this fresh seed.
        // Never derive correlation keys from a predictable path or a reusable
        // owner setting, including on a same-day process restart.
        const linux = std.os.linux;
        var salt: [16]u8 = undefined;
        var filled: usize = 0;
        while (filled < salt.len) {
            const n = linux.getrandom(salt[filled..].ptr, salt.len - filled, 0);
            switch (linux.errno(n)) {
                .SUCCESS => {
                    if (n == 0) return error.EntropyUnavailable;
                    filled += n;
                },
                .INTR => continue,
                else => return error.EntropyUnavailable,
            }
        }
        if (configured) |extra| {
            for (&salt, extra) |*byte, mask| byte.* ^= mask;
        }
        return salt;
    }

    // -----------------------------------------------------------------------
    // Channel gate and pseudonyms.

    fn exportGate(self: *ArchiveRuntime) archive.ExportConfig {
        return .{
            .remote_export_enabled = true,
            .live_channels = self.options.live_channels,
            .historical_channels = self.options.historical_channels,
            .allow_sensitive_explicitly = self.options.allow_sensitive,
            .private_bucket = self.options.bucket orelse "home-private",
        };
    }

    fn channelAllowed(self: *ArchiveRuntime, channel: archive.Channel) bool {
        return self.exportGate().channelAllowedForHistorical(channel);
    }

    fn pseudonym(
        domain: []const u8,
        bytes: []const u8,
        out: *[64]u8,
    ) []const u8 {
        var digest = std.crypto.hash.sha2.Sha256.init(.{});
        digest.update(domain);
        digest.update(bytes);
        var hash_out: [32]u8 = undefined;
        digest.final(&hash_out);
        const hex = std.fmt.bytesToHex(&hash_out, .lower);
        @memcpy(out, &hex);
        return out;
    }

    // -----------------------------------------------------------------------
    // Daily sealing.

    fn queryJobMaxSeq(storage: *st.Storage, stream: archive.Stream, day: [10]u8) anyerror!u64 {
        var tx = storage.beginRead() catch return error.StorageFailed;
        defer tx.deinit();
        const db = tx.database() catch return error.StorageFailed;
        var stmt = db.prepare(
            "SELECT COALESCE(MAX(range_end_seq), 0) FROM archive_jobs WHERE stream = ? AND day_utc = ?;",
        ) catch return error.StorageFailed;
        defer stmt.finalize();
        try stmt.bindText(1, stream.name());
        try stmt.bindText(2, &day);
        if (!(try stmt.step())) return 0;
        return readU64Column(&stmt, 0);
    }

    fn querySourceCursor(storage: *st.Storage, stream: archive.Stream, day: [10]u8) anyerror!u64 {
        var kind_buf: [32]u8 = undefined;
        const kind = std.fmt.bufPrint(&kind_buf, "source_cursor:{s}", .{&day}) catch return error.OutOfMemory;
        var tx = storage.beginRead() catch return error.StorageFailed;
        defer tx.deinit();
        const db = tx.database() catch return error.StorageFailed;
        var stmt = db.prepare(
            \\SELECT payload_json FROM archive_records
            \\WHERE stream = ? AND kind = ? ORDER BY commit_seq DESC LIMIT 1;
        ) catch return error.StorageFailed;
        defer stmt.finalize();
        try stmt.bindText(1, stream.name());
        try stmt.bindText(2, kind);
        if (!(try stmt.step())) return 0;
        const text = stmt.columnText(0) orelse return 0;
        var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena_state.deinit();
        var parsed = std.json.parseFromSlice(std.json.Value, arena_state.allocator(), text, .{}) catch return 0;
        defer parsed.deinit();
        const object = switch (parsed.value) {
            .object => |obj| obj,
            else => return 0,
        };
        const last = object.get("last_seq") orelse return 0;
        if (last != .integer or last.integer < 0) return 0;
        return @intCast(last.integer);
    }

    fn appendSourceCursor(
        storage: *st.Storage,
        stream: archive.Stream,
        day: [10]u8,
        last_seq: u64,
        skipped: u64,
    ) anyerror!void {
        var kind_buf: [32]u8 = undefined;
        const kind = std.fmt.bufPrint(&kind_buf, "source_cursor:{s}", .{&day}) catch return error.OutOfMemory;
        var payload_buf: [96]u8 = undefined;
        const payload = std.fmt.bufPrint(&payload_buf, "{{\"last_seq\":{d},\"skipped\":{d}}}", .{ last_seq, skipped }) catch
            return error.OutOfMemory;
        const commit_seq = storage.appendArchiveRecord(.{
            .stream = stream.name(),
            .kind = kind,
            .utc_ms = st.sqlite.nowUtcMs(),
            .payload_json = payload,
        }) catch return error.StorageFailed;
        if (commit_seq <= 0) return error.StorageFailed;
        _ = storage.advanceExportCursor(stream.name(), @intCast(commit_seq)) catch return error.StorageFailed;
    }

    fn sealCompletedDays(self: *ArchiveRuntime, now_utc_ms: u64) !void {
        try self.sealStreamForCompletedDays(.semantic_events, now_utc_ms);
        if (self.spool.quota.paused) return;
        try self.sealStreamForCompletedDays(.numeric_telemetry, now_utc_ms);
    }

    fn sealStreamForCompletedDays(self: *ArchiveRuntime, stream: archive.Stream, now_utc_ms: u64) !void {
        const oldest = switch (stream) {
            .semantic_events => try self.queryUtcBound("SELECT MIN(utc_ms) FROM events;"),
            .numeric_telemetry => try self.queryUtcBound("SELECT MIN(observed_utc_ms) FROM samples;"),
            .operations => return,
        };
        const newest = switch (stream) {
            .semantic_events => try self.queryUtcBound("SELECT MAX(utc_ms) FROM events;"),
            .numeric_telemetry => try self.queryUtcBound("SELECT MAX(observed_utc_ms) FROM samples;"),
            .operations => return,
        };
        const oldest_ms = oldest orelse return;
        const newest_ms = newest orelse oldest_ms;
        var day = archive.schema.utcDay(oldest_ms);
        while (true) {
            const bounds = archive.schema.dayBoundsMs(day);
            if (bounds.start_ms > newest_ms) break;
            if (bounds.end_ms > now_utc_ms) break; // only completed UTC days
            const day_str = day.format();
            try self.sealOneDay(stream, day_str, bounds.start_ms, bounds.end_ms);
            if (self.spool.quota.paused) return;
            day = archive.schema.utcDay(bounds.end_ms);
            if (bounds.end_ms >= std.math.maxInt(u64) - day_ms) break;
        }
    }

    fn queryUtcBound(self: *ArchiveRuntime, sql: [:0]const u8) anyerror!?u64 {
        var tx = self.storage.beginRead() catch return error.StorageFailed;
        defer tx.deinit();
        const db = tx.database() catch return error.StorageFailed;
        var stmt = db.prepare(sql) catch return error.StorageFailed;
        defer stmt.finalize();
        if (!(try stmt.step())) return null;
        if (stmt.columnIsNull(0)) return null;
        const value = stmt.columnInt(0);
        if (value < 0) return null;
        return @intCast(value);
    }

    fn handleBatchFailure(self: *ArchiveRuntime, stream: archive.Stream, day: [10]u8, err: anyerror) void {
        // A pre-rename builder is reproducible from the durable source cursor.
        // A renamed part cannot be discarded; spool.seal will retry its outbox
        // acknowledgement without appending or renaming any more bytes.
        self.spool.discardActive(stream, day);
        if (err == error.QuotaPressure) {
            self.stats.quota_pauses += 1;
            self.options.logger.warn("archive paused before reserved database capacity (alerts={d})", .{self.stats.quota_pauses});
        } else {
            self.stats.ingest_errors += 1;
            self.options.logger.warn("archive batch failed: {s}", .{@errorName(err)});
        }
    }

    fn sealActive(self: *ArchiveRuntime, stream: archive.Stream, day: [10]u8) bool {
        const job = self.spool.seal(stream, day) catch |err| {
            self.handleBatchFailure(stream, day, err);
            return false;
        };
        var sealed = job orelse return true;
        defer sealed.deinit();
        self.stats.sealed_jobs += 1;
        self.stats.sealed_rows += sealed.row_count;
        self.stats.sealed_bytes += sealed.byte_length;
        self.options.logger.info(
            "archive sealed stream={s} day={s} rows={d} bytes={d}",
            .{ stream.name(), &day, sealed.row_count, sealed.byte_length },
        );
        return true;
    }

    fn sealOneDay(
        self: *ArchiveRuntime,
        stream: archive.Stream,
        day_str: [10]u8,
        start_ms: u64,
        end_ms: u64,
    ) !void {
        if (self.spool.active.count() != 0 and !self.sealActive(stream, day_str)) return;
        errdefer self.spool.discardActive(stream, day_str);
        const job_max = try queryJobMaxSeq(self.storage, stream, day_str);
        const cursor_seq = try querySourceCursor(self.storage, stream, day_str);
        const resume_after = @max(job_max, cursor_seq);

        var last_seq: u64 = resume_after;
        var skipped: u64 = 0;
        var appended: usize = 0;
        var device_hex: [64]u8 = undefined;
        var capability_hex: [64]u8 = undefined;
        var event_id_buf: [32]u8 = undefined;
        var row_buf: [32]u8 = undefined;

        switch (stream) {
            .semantic_events => {
                var tx = self.storage.beginRead() catch return error.StorageFailed;
                defer tx.deinit();
                const db = tx.database() catch return error.StorageFailed;
                var stmt = db.prepare(
                    \\SELECT e.id, e.utc_ms, e.kind, e.correlation_id, c.id AS cap_id, d.id AS dev_id
                    \\FROM events e
                    \\LEFT JOIN capabilities c ON e.capability_id = c.id
                    \\LEFT JOIN devices d ON c.device_id = d.id
                    \\WHERE e.utc_ms >= ? AND e.utc_ms < ? AND e.id > ?
                    \\ORDER BY e.id ASC LIMIT ?;
                ) catch return error.StorageFailed;
                defer stmt.finalize();
                try stmt.bindU64(1, start_ms);
                try stmt.bindU64(2, end_ms);
                try stmt.bindU64(3, resume_after);
                try stmt.bindInt(4, @intCast(max_ingest_rows_per_day));
                while (try stmt.step()) {
                    const event_id: u64 = @intCast(stmt.columnInt(0));
                    const kind = stmt.columnText(2) orelse "event";
                    const channel = archive.schema.eventChannel(kind);
                    if (!self.channelAllowed(channel)) {
                        self.stats.skipped_sensitive += 1;
                        skipped += 1;
                        last_seq = event_id;
                        continue;
                    }
                    const record = try self.eventRecord(&stmt, event_id, kind, &device_hex, &capability_hex, &event_id_buf);
                    self.spool.append(stream, record, event_id) catch |err| {
                        if (err == error.ActiveLimitExceeded and appended != 0) break;
                        self.handleBatchFailure(stream, day_str, err);
                        return;
                    };
                    last_seq = event_id;
                    appended += 1;
                }
            },
            .numeric_telemetry => {
                var tx = self.storage.beginRead() catch return error.StorageFailed;
                defer tx.deinit();
                const db = tx.database() catch return error.StorageFailed;
                var stmt = db.prepare(
                    \\SELECT s.rowid, s.observed_utc_ms, s.value_kind, s.bool_value, s.int_value,
                    \\       s.symbol_value, s.rgb_value, s.quality, s.source, c.kind AS cap_kind,
                    \\       d.id AS dev_id, s.capability_id AS cap_id
                    \\FROM samples s
                    \\JOIN capabilities c ON s.capability_id = c.id
                    \\JOIN devices d ON c.device_id = d.id
                    \\WHERE s.observed_utc_ms >= ? AND s.observed_utc_ms < ? AND s.rowid > ?
                    \\ORDER BY s.rowid ASC LIMIT ?;
                ) catch return error.StorageFailed;
                defer stmt.finalize();
                try stmt.bindU64(1, start_ms);
                try stmt.bindU64(2, end_ms);
                try stmt.bindU64(3, resume_after);
                try stmt.bindInt(4, @intCast(max_ingest_rows_per_day));
                while (try stmt.step()) {
                    const row_id: u64 = @intCast(stmt.columnInt(0));
                    if (!self.channelAllowed(.measurement)) {
                        self.stats.skipped_sensitive += 1;
                        skipped += 1;
                        last_seq = row_id;
                        continue;
                    }
                    const record = try self.sampleRecord(&stmt, row_id, &device_hex, &capability_hex, &row_buf);
                    self.spool.append(stream, record, row_id) catch |err| {
                        if (err == error.ActiveLimitExceeded and appended != 0) break;
                        self.handleBatchFailure(stream, day_str, err);
                        return;
                    };
                    last_seq = row_id;
                    appended += 1;
                }
            },
            .operations => return,
        }

        if (appended == 0 and skipped == 0) return;

        if (appended > 0 and !self.sealActive(stream, day_str)) return;

        try appendSourceCursor(self.storage, stream, day_str, last_seq, skipped);
    }

    fn eventRecord(
        self: *ArchiveRuntime,
        stmt: *st.sqlite.Stmt,
        event_id: u64,
        kind: []const u8,
        device_hex: *[64]u8,
        capability_hex: *[64]u8,
        event_id_buf: *[32]u8,
    ) anyerror!archive.Record {
        _ = self;
        const observed = stmt.columnInt(1);
        const utc_ms: u64 = if (observed < 0) 0 else @intCast(observed);
        const correlation = if (stmt.columnIsNull(3)) null else stmt.columnText(3);
        const cap_id = if (stmt.columnIsNull(4)) null else try stmt.columnPublicId(4);
        const dev_id = if (stmt.columnIsNull(5)) null else try stmt.columnPublicId(5);

        const event_id_text = std.fmt.bufPrint(event_id_buf, "evt-{d}", .{event_id}) catch return error.OutOfMemory;
        if (cap_id) |cap| {
            if (dev_id) |dev| {
                _ = pseudonym("home.archive.device.v1", dev[0..], device_hex);
            } else {
                _ = pseudonym("home.archive.event-device.v1", event_id_text, device_hex);
            }
            _ = pseudonym("home.archive.capability.v1", cap[0..], capability_hex);
        } else {
            _ = pseudonym("home.archive.event-device.v1", event_id_text, device_hex);
            _ = pseudonym("home.archive.event-capability.v1", kind, capability_hex);
        }

        return .{
            .event_id = event_id_text,
            .ts_utc_ms = utc_ms,
            .device_pseudonym = device_hex,
            .capability_pseudonym = capability_hex,
            .value = .{ .text = kind },
            .unit = "",
            .quality = .unknown,
            .source = .unknown,
            .correlation = correlation,
        };
    }

    fn sampleRecord(
        self: *ArchiveRuntime,
        stmt: *st.sqlite.Stmt,
        row_id: u64,
        device_hex: *[64]u8,
        capability_hex: *[64]u8,
        row_buf: *[32]u8,
    ) anyerror!archive.Record {
        _ = self;
        const observed = stmt.columnInt(1);
        const utc_ms: u64 = if (observed < 0) 0 else @intCast(observed);
        const value_kind = stmt.columnText(2) orelse "trigger";
        const value: archive.Value = blk: {
            if (std.mem.eql(u8, value_kind, "boolean")) break :blk .{ .boolean = stmt.columnBool(3) };
            if (std.mem.eql(u8, value_kind, "integer")) break :blk .{ .integer = stmt.columnInt(4) };
            if (std.mem.eql(u8, value_kind, "symbol")) break :blk .{ .text = stmt.columnText(5) orelse "" };
            if (std.mem.eql(u8, value_kind, "rgb")) {
                const blob = stmt.columnBlob(6) orelse break :blk .null_value;
                if (blob.len != 3) break :blk .null_value;
                break :blk .{ .text = blob };
            }
            break :blk .null_value;
        };
        const quality = std.meta.stringToEnum(archive.Quality, stmt.columnText(7) orelse "unknown") orelse .unknown;
        const source = std.meta.stringToEnum(archive.Source, stmt.columnText(8) orelse "unknown") orelse .unknown;
        const cap_kind = std.meta.stringToEnum(h.Kind, stmt.columnText(9) orelse "power") orelse h.Kind.power;
        const dev_id = try stmt.columnPublicId(10);
        const cap_id = try stmt.columnPublicId(11);

        const row_text = std.fmt.bufPrint(row_buf, "smp-{d}", .{row_id}) catch return error.OutOfMemory;
        _ = pseudonym("home.archive.device.v1", dev_id[0..], device_hex);
        _ = pseudonym("home.archive.capability.v1", cap_id[0..], capability_hex);

        return .{
            .event_id = row_text,
            .ts_utc_ms = utc_ms,
            .device_pseudonym = device_hex,
            .capability_pseudonym = capability_hex,
            .value = value,
            .unit = @tagName(h.descriptor(cap_kind).unit),
            .quality = quality,
            .source = source,
            .correlation = null,
        };
    }

    // -----------------------------------------------------------------------
    // Operations dataset and private projection.

    fn flushOperationsDay(self: *ArchiveRuntime, now_utc_ms: u64) !void {
        if (self.ops_exporter == null) return;
        const current_day = archive.schema.utcDay(now_utc_ms).format();
        if (self.last_ops_day[0] == 0) {
            self.last_ops_day = current_day;
            return;
        }
        // Flush only after a completed UTC day has passed; later days never
        // re-emit older summaries and denied exports never block controls.
        if (std.mem.order(u8, &self.last_ops_day, &current_day) != .lt) return;
        const flush_day = self.last_ops_day;

        if (self.ops_exporter) |*ops| {
            if (ops.flushDay(flush_day)) |maybe_job| {
                if (maybe_job) |sealed| {
                    var job = sealed;
                    job.deinit();
                }
            } else |_| {
                self.stats.ops_denials += 1;
                self.options.logger.warn("operations dataset flush failed", .{});
                return;
            }
        } else return;
        self.stats.ops_flushes += 1;
        self.last_ops_day = current_day;
    }

    fn runDatasetProjection(self: *ArchiveRuntime) !void {
        const repo = self.options.dataset_repo orelse return;
        var registry = archive.DatasetRegistry.init();
        registry.export_config = self.exportGate();
        registry.configs[@backingInt(self.options.dataset_stream)] = .{
            .stream = self.options.dataset_stream,
            .enabled = true,
            .dataset_repo = repo,
            .config_name = self.options.dataset_config_name,
            .source = .local_spool,
        };
        registry.validate() catch |err| {
            self.options.logger.warn("archive dataset config rejected: {s}", .{@errorName(err)});
            return;
        };
        var elig = SimEligibility{ .allow = self.options.sim_dataset_eligible };
        var projector = archive.DatasetProjector.init(
            self.allocator,
            self.io,
            registry,
            self.options.spool_dir,
            self.options.projection_dir,
            elig.iface(),
        );
        projector.projectStream(self.options.dataset_stream) catch |err| {
            self.stats.ops_denials += 1;
            self.options.logger.warn("archive dataset projection denied: {s}", .{@errorName(err)});
            return;
        };
        self.stats.dataset_projections += 1;
        self.options.logger.info("archive dataset projection completed for {s}", .{self.options.dataset_stream.name()});
    }

    // -----------------------------------------------------------------------
    // Remote publication.

    fn fetchSealedJobs(self: *ArchiveRuntime) anyerror![]archive.OutboxJob {
        var jobs = std.ArrayList(archive.OutboxJob).empty;
        errdefer {
            for (jobs.items) |*job| freeJob(self.allocator, job);
            jobs.deinit(self.allocator);
        }
        var tx = self.storage.beginRead() catch return error.StorageFailed;
        defer tx.deinit();
        const db = tx.database() catch return error.StorageFailed;
        var stmt = db.prepare(
            \\SELECT id, stream, day_utc, part, range_start_seq, range_end_seq, byte_length,
            \\       row_count, sha256_hex, status, spool_path, receipt_json, created_utc_ms, updated_utc_ms
            \\FROM archive_jobs
            \\WHERE status = 'sealed'
            \\ORDER BY id ASC LIMIT ?;
        ) catch return error.StorageFailed;
        defer stmt.finalize();
        try stmt.bindInt(1, @intCast(max_upload_jobs_per_pass));
        while (try stmt.step()) {
            if (jobs.items.len >= max_upload_jobs_per_pass) break;
            const job = try readJobRow(self.allocator, &stmt) orelse continue;
            try jobs.append(self.allocator, job);
        }
        return jobs.toOwnedSlice(self.allocator);
    }

    fn uploadSealedJobs(self: *ArchiveRuntime) !void {
        const bucket = self.options.bucket orelse return;
        const jobs = try self.fetchSealedJobs();
        defer {
            for (jobs) |*job| freeJob(self.allocator, job);
            self.allocator.free(jobs);
        }
        if (jobs.len == 0) return;

        var groups = std.ArrayList(Group).empty;
        defer {
            for (groups.items) |*group| {
                self.allocator.free(group.day);
                for (group.seals.items) |*seal| seal.deinit();
                group.seals.deinit(self.allocator);
            }
            groups.deinit(self.allocator);
        }

        for (jobs) |*row| {
            const stream = archive.schema.streamFromName(row.stream) orelse continue;
            var found: ?*Group = null;
            for (groups.items) |*group| {
                if (group.stream == stream and std.mem.eql(u8, group.day, row.day_utc)) {
                    found = group;
                    break;
                }
            }
            if (found == null) {
                try groups.append(self.allocator, .{
                    .stream = stream,
                    .day = try self.allocator.dupe(u8, row.day_utc),
                    .seals = .empty,
                });
                found = &groups.items[groups.items.len - 1];
            }
            var digest: [64]u8 = undefined;
            if (row.sha256_hex.len != 64) return error.InvalidConfig;
            @memcpy(&digest, row.sha256_hex[0..64]);
            try found.?.seals.append(self.allocator, .{
                .allocator = self.allocator,
                .id = try self.allocator.dupe(u8, row.id),
                .stream = try self.allocator.dupe(u8, row.stream),
                .day_utc = try self.allocator.dupe(u8, row.day_utc),
                .part = row.part,
                .range_start_seq = row.range_start_seq,
                .range_end_seq = row.range_end_seq,
                .byte_length = row.byte_length,
                .row_count = row.row_count,
                .sha256_hex = digest,
                .spool_path = try self.allocator.dupe(u8, row.spool_path),
                .created_utc_ms = row.created_utc_ms,
                .updated_utc_ms = row.updated_utc_ms,
            });
        }

        const transport = self.activeTransport() orelse {
            self.options.logger.err("archive upload requires a verified TLS transport (hardware/infra gap)", .{});
            return;
        };
        const base_url = try self.baseUrl();
        defer self.allocator.free(base_url);
        var client = archive.HubClient{
            .allocator = self.allocator,
            .transport = transport,
            .base_url = base_url,
            .bucket = bucket,
            .tokens = self.tokens.?.iface(),
            .clock = self.spool_clock.iface(),
            .chunk_size = 64 * 1024,
            .retry = .{ .max_attempts = 1 },
        };

        var last_group: ?*Group = null;
        for (groups.items) |*group| {
            if (!std.mem.eql(u8, group.stream.name(), "semantic_events")) continue;
            last_group = group;
            break;
        }

        // Publish every non-events stream first, then semantic_events last so
        // its manifest is the final committed object across the whole upload.
        for (groups.items) |*group| {
            if (last_group != null and group == last_group.?) continue;
            try self.publishUploadGroup(bucket, &client, group);
        }
        if (last_group) |group| {
            try self.publishUploadGroup(bucket, &client, group);
        }
    }

    fn publishUploadGroup(
        self: *ArchiveRuntime,
        bucket: []const u8,
        client: *archive.HubClient,
        group: *Group,
    ) !void {
        var report = archive.publishSeals(self.allocator, .{
            .io = self.io,
            .destinations = &.{.{ .name = "cold", .bucket = bucket }},
            .adapter = client.adapter(),
            .outbox = self.outbox.iface(),
            .clock = self.spool_clock.iface(),
            .retry = .{ .max_attempts = 1 },
            .verify = .checksum_or_readback,
        }, group.seals.items) catch |err| {
            self.options.logger.warn("archive publication failed: {s}", .{@errorName(err)});
            return;
        };
        defer report.deinit();
        const outcome = report.items[0];
        if (outcome.ok) {
            self.stats.uploads_ok += 1;
            for (group.seals.items) |*seal| {
                var job = (try loadJob(self.storage, self.allocator, seal.id)) orelse continue;
                defer freeJob(self.allocator, &job);
                self.storage.putArchiveJob(.{
                    .id = job.id,
                    .stream = job.stream,
                    .day_utc = job.day_utc,
                    .part = job.part,
                    .range_start_seq = job.range_start_seq,
                    .range_end_seq = job.range_end_seq,
                    .byte_length = job.byte_length,
                    .row_count = job.row_count,
                    .sha256_hex = job.sha256_hex,
                    .status = .verified,
                    .spool_path = job.spool_path,
                    .receipt_json = outcome.manifest_path,
                    .created_utc_ms = job.created_utc_ms,
                    .updated_utc_ms = self.spool_clock.clock.utc_ms,
                }) catch |err| self.options.logger.warn("archive job update failed: {s}", .{@errorName(err)});
            }
        } else {
            self.stats.uploads_failed += 1;
            self.options.logger.warn("archive publication incomplete: {s}", .{outcome.error_name orelse "unknown"});
            if (std.mem.eql(u8, outcome.error_name orelse "", @errorName(error.Retryable))) return error.Retryable;
            const permanent = outcome.error_name != null and
                (std.mem.eql(u8, outcome.error_name.?, "DigestConflict") or
                    std.mem.eql(u8, outcome.error_name.?, "QuotaExceeded") or
                    std.mem.eql(u8, outcome.error_name.?, "SourceDigestMismatch"));
            if (permanent) {
                for (group.seals.items) |*seal| {
                    var job = (try loadJob(self.storage, self.allocator, seal.id)) orelse continue;
                    defer freeJob(self.allocator, &job);
                    self.storage.putArchiveJob(.{
                        .id = job.id,
                        .stream = job.stream,
                        .day_utc = job.day_utc,
                        .part = job.part,
                        .range_start_seq = job.range_start_seq,
                        .range_end_seq = job.range_end_seq,
                        .byte_length = job.byte_length,
                        .row_count = job.row_count,
                        .sha256_hex = job.sha256_hex,
                        .status = .failed,
                        .spool_path = job.spool_path,
                        .receipt_json = null,
                        .created_utc_ms = job.created_utc_ms,
                        .updated_utc_ms = self.spool_clock.clock.utc_ms,
                    }) catch |err| self.options.logger.warn("archive job update failed: {s}", .{@errorName(err)});
                }
            }
            // Transient failures leave jobs sealed for the next pass.
        }
    }

    const Group = struct {
        stream: archive.Stream,
        day: []u8,
        seals: std.ArrayList(archive.SealedJob) = .empty,
    };

    fn activeTransport(self: *ArchiveRuntime) ?archive.Transport {
        if (self.injected) |transport| return transport;
        if (self.loopback) |*loopback| return loopback.iface();
        return null;
    }

    fn baseUrl(self: *ArchiveRuntime) anyerror![]const u8 {
        if (self.options.sim_endpoint) |endpoint_text| {
            const endpoint = try Endpoint.parse(endpoint_text);
            var scheme: [4]u8 = .{ 'h', 't', 't', 'p' };
            var host_buf: [64]u8 = undefined;
            var host_len: usize = 0;
            if (endpoint.family == .ipv4) {
                const bytes = endpoint.bytes[0..4];
                host_len = (try std.fmt.bufPrint(&host_buf, "{d}.{d}.{d}.{d}:{d}", .{
                    bytes[0], bytes[1], bytes[2], bytes[3], endpoint.port,
                })).len;
            } else {
                host_len = (try std.fmt.bufPrint(&host_buf, "[::1]:{d}", .{endpoint.port})).len;
            }
            return std.fmt.allocPrint(self.allocator, "{s}://{s}", .{ &scheme, host_buf[0..host_len] });
        }
        if (self.options.hub_endpoint) |endpoint_text| {
            return std.fmt.allocPrint(self.allocator, "https://{s}", .{endpoint_text});
        }
        return error.InvalidConfig;
    }
};

const SimEligibility = struct {
    allow: bool,

    fn check(ptr: *anyopaque) anyerror!archive.AccountEligibility {
        const self: *SimEligibility = @ptrCast(@alignCast(ptr));
        return .{
            .dataset_writes_enabled = self.allow,
            .private_repo = self.allow,
        };
    }

    fn iface(self: *SimEligibility) archive.EligibilityPort {
        return .{ .ptr = self, .check_fn = check };
    }
};

pub const OwnerDeleteOptions = struct {
    path: []const u8,
    owner: []const u8,
    reason: []const u8,
    bucket: []const u8,
    sim_endpoint: ?[]const u8 = null,
    hub_endpoint: ?[]const u8 = null,
    tls_ca_path: ?[]const u8 = null,
    token_ref: []const u8 = "HOME_ARCHIVE_TOKEN",
};

fn loopbackBaseUrl(allocator: std.mem.Allocator, endpoint_text: []const u8) anyerror![]const u8 {
    const endpoint = try Endpoint.parse(endpoint_text);
    var scheme: [4]u8 = .{ 'h', 't', 't', 'p' };
    var host_buf: [64]u8 = undefined;
    var host_len: usize = 0;
    if (endpoint.family == .ipv4) {
        const bytes = endpoint.bytes[0..4];
        host_len = (try std.fmt.bufPrint(&host_buf, "{d}.{d}.{d}.{d}:{d}", .{
            bytes[0], bytes[1], bytes[2], bytes[3], endpoint.port,
        })).len;
    } else {
        host_len = (try std.fmt.bufPrint(&host_buf, "[::1]:{d}", .{endpoint.port})).len;
    }
    return std.fmt.allocPrint(allocator, "{s}://{s}", .{ &scheme, host_buf[0..host_len] });
}

/// Explicit owner-only remote delete. This is the sole remote-deletion path
/// and is never invoked by retention, purge, quota or disconnect handling.
pub fn ownerDelete(
    allocator: std.mem.Allocator,
    io: std.Io,
    environ_map: *std.process.Environ.Map,
    opts: OwnerDeleteOptions,
) anyerror![]u8 {
    if (opts.path.len == 0 or opts.owner.len == 0 or opts.reason.len == 0 or opts.bucket.len == 0)
        return error.OwnerConfirmationRequired;
    if (opts.hub_endpoint != null) return error.InvalidConfig;
    const endpoint_text = opts.sim_endpoint orelse return error.InvalidConfig;

    var tokens = try TokenSource.init(allocator, environ_map.get(opts.token_ref), null);
    defer tokens.deinit();

    const endpoint = try Endpoint.parse(endpoint_text);
    var loopback = LoopbackTransport.init(io, allocator, endpoint);
    const transport = loopback.iface();
    const base_url = try loopbackBaseUrl(allocator, endpoint_text);
    defer allocator.free(base_url);

    var client = archive.HubClient{
        .allocator = allocator,
        .transport = transport,
        .base_url = base_url,
        .bucket = opts.bucket,
        .tokens = tokens.iface(),
        .clock = .{},
        .chunk_size = 64 * 1024,
        .retry = .{ .max_attempts = 2 },
    };
    try client.ownerDeleteExplicit(opts.path, .{
        .confirmed = true,
        .owner = opts.owner,
        .reason = opts.reason,
    });

    const quoted_path = std.json.Stringify.valueAlloc(allocator, opts.path, .{}) catch return error.OutOfMemory;
    defer allocator.free(quoted_path);
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    try out.writer.print("{{\"schema_version\":1,\"kind\":\"archive_delete\",\"deleted\":true,\"path\":{s}}}", .{quoted_path});
    return out.toOwnedSlice() catch return error.OutOfMemory;
}
