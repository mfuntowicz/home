const std = @import("std");
const http = @import("http.zig");
const clock = @import("clock.zig");
const schema = @import("schema.zig");

/// Errors surfaced by the thin Hub API layer. Retryable covers transient
/// transport/status failures whose retry budget is exhausted; callers decide
/// whether to retry at a higher level.
pub const Error = error{
    Retryable,
    Unauthorized,
    Forbidden,
    NotFound,
    DigestConflict,
    DigestMismatch,
    QuotaExceeded,
    Rejected,
    InvalidResponse,
    TokenUnavailable,
    OwnerConfirmationRequired,
    PathInvalid,
};

pub const FileStat = struct {
    exists: bool = false,
    size: u64 = 0,
    sha256_hex: ?[64]u8 = null,
};

pub const PutReceipt = struct {
    staging_id: []u8,
    size: u64,
    sha256_hex: [64]u8,
    chunks: u32,
    token_renewals: u32,
    resumed_bytes: u64,

    pub fn deinit(self: *PutReceipt, allocator: std.mem.Allocator) void {
        allocator.free(self.staging_id);
        self.* = undefined;
    }
};

pub const GetReceipt = struct {
    size: u64,
    sha256_hex: [64]u8,
};

pub const CommitRequest = struct {
    bucket: []const u8,
    path: []const u8,
    staging_id: []const u8,
    size: u64,
    sha256_hex: [64]u8,
};

pub const CommitReceipt = struct {
    size: u64,
    sha256_hex: [64]u8,
};

pub const OwnerConfirmation = struct {
    confirmed: bool = false,
    owner: []const u8 = "",
    reason: []const u8 = "",
};

/// The publication contract: `putFile` stages bytes (CAS upload) but does not
/// publish; `commitPath` registers the path; `stat`/`getFile` observe
/// published objects only.
pub const HubAdapter = struct {
    ptr: *anyopaque,
    put_file_fn: *const fn (*anyopaque, allocator: std.mem.Allocator, bucket: []const u8, path: []const u8, body: http.BodySource) anyerror!PutReceipt,
    stat_fn: *const fn (*anyopaque, allocator: std.mem.Allocator, bucket: []const u8, path: []const u8) anyerror!FileStat,
    get_file_fn: *const fn (*anyopaque, allocator: std.mem.Allocator, bucket: []const u8, path: []const u8, sink: *http.ByteSink) anyerror!GetReceipt,
    commit_fn: *const fn (*anyopaque, allocator: std.mem.Allocator, req: CommitRequest) anyerror!CommitReceipt,

    pub fn putFile(self: HubAdapter, allocator: std.mem.Allocator, bucket: []const u8, path: []const u8, body: http.BodySource) !PutReceipt {
        return self.put_file_fn(self.ptr, allocator, bucket, path, body);
    }
    pub fn stat(self: HubAdapter, allocator: std.mem.Allocator, bucket: []const u8, path: []const u8) !FileStat {
        return self.stat_fn(self.ptr, allocator, bucket, path);
    }
    pub fn getFile(self: HubAdapter, allocator: std.mem.Allocator, bucket: []const u8, path: []const u8, sink: *http.ByteSink) !GetReceipt {
        return self.get_file_fn(self.ptr, allocator, bucket, path, sink);
    }
    pub fn commitPath(self: HubAdapter, allocator: std.mem.Allocator, req: CommitRequest) !CommitReceipt {
        return self.commit_fn(self.ptr, allocator, req);
    }
};

pub const TokenProvider = struct {
    ptr: ?*anyopaque = null,
    current_fn: ?*const fn (*anyopaque) anyerror![]const u8 = null,
    renew_fn: ?*const fn (*anyopaque) anyerror![]const u8 = null,

    pub fn current(self: TokenProvider) ![]const u8 {
        if (self.current_fn) |f| {
            if (self.ptr) |ptr| return f(ptr);
        }
        return error.TokenUnavailable;
    }
    pub fn renew(self: TokenProvider) ![]const u8 {
        if (self.renew_fn) |f| {
            if (self.ptr) |ptr| return f(ptr);
        }
        return error.TokenUnavailable;
    }
};

fn validSegment(segment: []const u8) bool {
    if (segment.len == 0 or segment.len > 255 or
        std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return false;
    for (segment) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '-' and c != '_') return false;
    }
    return true;
}

fn validatePath(bucket: []const u8, path: []const u8) !void {
    if (bucket.len > 96 or !validSegment(bucket) or !std.ascii.isAlphanumeric(bucket[0]) or
        !std.ascii.isAlphanumeric(bucket[bucket.len - 1])) return error.PathInvalid;
    if (path.len == 0 or path.len > 1024) return error.PathInvalid;
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| {
        if (!validSegment(segment)) return error.PathInvalid;
    }
}

/// Control responses have a hard size bound. File bodies flow directly to
/// the caller once the transport announces a 2xx status. An unannounced
/// response can only use the bounded control buffer, never the download sink.
const ResponseBody = struct {
    const max_control_bytes = 64 * 1024;
    allocator: std.mem.Allocator,
    list: std.ArrayList(u8) = .empty,
    download: ?http.ByteSink = null,
    status: ?u16 = null,
    forwarded: bool = false,
    overflow: bool = false,
    sink_error: ?anyerror = null,

    fn begin(ptr: *anyopaque, status: u16) void {
        const self: *ResponseBody = @ptrCast(@alignCast(ptr));
        if (self.status != null or self.list.items.len != 0) self.sink_error = error.InvalidResponse;
        self.status = status;
    }

    fn write(ptr: *anyopaque, bytes: []const u8) anyerror!void {
        const self: *ResponseBody = @ptrCast(@alignCast(ptr));
        if (self.sink_error) |err| return err;
        if (bytes.len == 0) return;
        if (self.status) |status| {
            if (status < 200 or status >= 300) return;
            if (self.download) |sink| {
                self.forwarded = true;
                return sink.write(bytes) catch |err| {
                    self.sink_error = err;
                    return err;
                };
            }
        }
        if (self.overflow or bytes.len > max_control_bytes - self.list.items.len) {
            self.overflow = true;
            return;
        }
        self.list.appendSlice(self.allocator, bytes) catch |err| {
            self.sink_error = err;
            return err;
        };
    }

    fn startAttempt(self: *ResponseBody) http.ByteSink {
        self.list.clearRetainingCapacity();
        self.status = null;
        self.overflow = false;
        return .{ .ptr = self, .write_fn = write, .status_fn = begin };
    }

    fn deinit(self: *ResponseBody) void {
        self.list.deinit(self.allocator);
    }
};

const HashingSink = struct {
    inner: http.ByteSink,
    digest: std.crypto.hash.sha2.Sha256 = .init(.{}),
    size: u64 = 0,

    pub fn sink(self: *HashingSink) http.ByteSink {
        return .{
            .ptr = self,
            .write_fn = struct {
                fn write(ptr: *anyopaque, bytes: []const u8) anyerror!void {
                    const target: *HashingSink = @ptrCast(@alignCast(ptr));
                    target.digest.update(bytes);
                    target.size += bytes.len;
                    try target.inner.write(bytes);
                }
            }.write,
        };
    }
};

pub const HubClient = struct {
    allocator: std.mem.Allocator,
    transport: http.Transport,
    base_url: []const u8,
    bucket: []const u8,
    tokens: TokenProvider,
    retry: http.RetryPolicy = .{},
    clock: clock.Clock = .{},
    chunk_size: usize = 64 * 1024,
    max_renewals: u32 = 4,

    pub fn adapter(self: *HubClient) HubAdapter {
        return .{
            .ptr = self,
            .put_file_fn = struct {
                fn put(ptr: *anyopaque, _: std.mem.Allocator, bucket: []const u8, path: []const u8, body: http.BodySource) anyerror!PutReceipt {
                    return @as(*HubClient, @ptrCast(@alignCast(ptr))).putFile(bucket, path, body);
                }
            }.put,
            .stat_fn = struct {
                fn stat(ptr: *anyopaque, _: std.mem.Allocator, bucket: []const u8, path: []const u8) anyerror!FileStat {
                    return @as(*HubClient, @ptrCast(@alignCast(ptr))).statFile(bucket, path);
                }
            }.stat,
            .get_file_fn = struct {
                fn get(ptr: *anyopaque, _: std.mem.Allocator, bucket: []const u8, path: []const u8, sink: *http.ByteSink) anyerror!GetReceipt {
                    return @as(*HubClient, @ptrCast(@alignCast(ptr))).getFile(bucket, path, sink);
                }
            }.get,
            .commit_fn = struct {
                fn commit(ptr: *anyopaque, _: std.mem.Allocator, req: CommitRequest) anyerror!CommitReceipt {
                    return @as(*HubClient, @ptrCast(@alignCast(ptr))).commitPath(req);
                }
            }.commit,
        };
    }

    fn mapStatus(status: u16) ?Error {
        if (status >= 200 and status < 300) return null;
        const mapped: Error = switch (status) {
            401 => error.Unauthorized,
            403 => error.Forbidden,
            404 => error.NotFound,
            409 => error.DigestConflict,
            413, 507 => error.QuotaExceeded,
            else => error.Rejected,
        };
        return mapped;
    }

    fn bearer(token: []const u8, value_buf: []u8, headers_buf: *[1]http.Header) ![]const http.Header {
        if (token.len == 0 or std.mem.findAny(u8, token, "\r\n") != null) return error.TokenUnavailable;
        const value = std.fmt.bufPrint(value_buf, "Bearer {s}", .{token}) catch return error.TokenUnavailable;
        headers_buf[0] = .{ .name = "Authorization", .value = value };
        return headers_buf[0..1];
    }

    /// Sends one request with token renewal on 401 and exponential backoff on
    /// retryable statuses/transport errors. Never retry a partial download
    /// into a sink that has already observed bytes.
    fn send(
        self: *HubClient,
        req: *http.Request,
        body: *ResponseBody,
        renewals: *u32,
    ) !http.Response {
        var attempt: u32 = 0;
        while (true) {
            attempt += 1;
            const token = try self.tokens.current();
            var token_buf: [256]u8 = undefined;
            var headers_buf: [1]http.Header = undefined;
            req.headers = try bearer(token, &token_buf, &headers_buf);

            var sink = body.startAttempt();
            const resp = self.transport.send(req, &sink) catch {
                if (body.sink_error) |err| return err;
                if (body.forwarded) return error.Retryable;
                if (attempt < self.retry.max_attempts) {
                    self.clock.sleepMs(self.retry.delayFor(attempt));
                    continue;
                }
                return error.Retryable;
            };
            if (body.sink_error) |err| return err;
            if (body.status) |announced| {
                if (announced != resp.status) return error.InvalidResponse;
            }

            if (resp.status == 401) {
                if (renewals.* < self.max_renewals) {
                    _ = try self.tokens.renew();
                    renewals.* += 1;
                    continue;
                }
                return error.Unauthorized;
            }
            if (http.isRetryableStatus(resp.status)) {
                if (attempt < self.retry.max_attempts) {
                    self.clock.sleepMs(self.retry.delayFor(attempt));
                    continue;
                }
                return error.Retryable;
            }
            if (mapStatus(resp.status)) |err| return err;
            if (body.overflow) return error.InvalidResponse;
            if (body.download) |download| {
                if (body.list.items.len != 0) try download.write(body.list.items);
            }
            return resp;
        }
    }

    fn jsonField(allocator: std.mem.Allocator, body: []const u8, field: []const u8) !?[]u8 {
        const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch
            return error.InvalidResponse;
        defer parsed.deinit();
        const obj = switch (parsed.value) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };
        const value = obj.get(field) orelse return null;
        if (value == .null) return null;
        if (value == .string) return try allocator.dupe(u8, value.string);
        return error.InvalidResponse;
    }

    fn jsonU64(allocator: std.mem.Allocator, body: []const u8, field: []const u8) !?u64 {
        if (body.len == 0) return null;
        const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch return error.InvalidResponse;
        defer parsed.deinit();
        const obj = switch (parsed.value) {
            .object => |o| o,
            else => return error.InvalidResponse,
        };
        const value = obj.get(field) orelse return null;
        if (value != .integer or value.integer < 0) return error.InvalidResponse;
        return @as(u64, @intCast(value.integer));
    }

    /// Staged upload: creates an upload session, streams the body in chunks,
    /// then finishes with the locally computed size and SHA-256. The result
    /// is NOT published; call commitPath to register the path.
    pub fn putFile(self: *HubClient, bucket: []const u8, path: []const u8, body: http.BodySource) !PutReceipt {
        try validatePath(bucket, path);
        var renewals: u32 = 0;

        // 1. Create the upload session.
        const create_url = try std.fmt.allocPrint(self.allocator, "{s}/api/buckets/{s}/uploads", .{
            self.base_url, bucket,
        });
        defer self.allocator.free(create_url);
        var empty_cap = ResponseBody{ .allocator = self.allocator };
        defer empty_cap.deinit();
        var create_req = http.Request{ .method = .POST, .url = create_url };
        _ = try self.send(&create_req, &empty_cap, &renewals);
        const upload_id = (try jsonField(self.allocator, empty_cap.list.items, "upload_id")) orelse
            return error.InvalidResponse;
        defer self.allocator.free(upload_id);
        if (!validSegment(upload_id)) return error.InvalidResponse;

        // 2. Stream chunks positionally; each PUT is idempotent at its offset.
        const chunk_buf = try self.allocator.alloc(u8, self.chunk_size);
        defer self.allocator.free(chunk_buf);
        var digest = std.crypto.hash.sha2.Sha256.init(.{});
        var offset: u64 = 0;
        var chunks: u32 = 0;
        var resumed_bytes: u64 = 0;
        // A continuation sends new bytes, not a retry of the same offset.
        // Bound extra PUTs across the upload even if a peer accepts one byte
        // at a time; stalled transfers still use the caller's retry policy.
        var continuations_left: u8 = 8;

        while (offset < body.length) {
            const n = try body.readAt(offset, chunk_buf[0..@min(body.length - offset, chunk_buf.len)]);
            if (n == 0 or n > chunk_buf.len or n > body.length - offset) return error.InvalidResponse;
            const chunk_start = offset;
            const chunk_end = offset + n;
            const chunk = chunk_buf[0..n];
            digest.update(chunk);

            var chunk_attempt: u32 = 0;
            while (true) {
                chunk_attempt += 1;
                const token = try self.tokens.current();
                var token_buf: [256]u8 = undefined;
                var headers_buf: [1]http.Header = undefined;
                var offset_buf: [32]u8 = undefined;
                const offset_str = try std.fmt.bufPrint(&offset_buf, "{d}", .{offset});
                const url = try std.fmt.allocPrint(self.allocator, "{s}/api/buckets/{s}/uploads/{s}?offset={s}", .{
                    self.base_url, bucket, upload_id, offset_str,
                });
                defer self.allocator.free(url);
                var bytes_body = http.BytesBody{ .data = chunk[@intCast(offset - chunk_start)..] };
                var chunk_req = http.Request{
                    .method = .PUT,
                    .url = url,
                    .headers = try bearer(token, &token_buf, &headers_buf),
                    .body = bytes_body.body(),
                };

                var resp_sink = http.ByteSink{};
                const resp = self.transport.send(&chunk_req, &resp_sink) catch {
                    // Transport dropped: retry the same offset; the positional
                    // endpoint makes the resend idempotent.
                    if (chunk_attempt < self.retry.max_attempts) {
                        self.clock.sleepMs(self.retry.delayFor(chunk_attempt));
                        continue;
                    }
                    return error.Retryable;
                };

                if (resp.status == 401) {
                    if (renewals < self.max_renewals) {
                        _ = try self.tokens.renew();
                        renewals += 1;
                        continue;
                    }
                    return error.Unauthorized;
                }
                if (http.isRetryableStatus(resp.status)) {
                    // Retry only the unacknowledged suffix of this already
                    // hashed chunk. Never skip beyond its end.
                    if (http.headerFrom(resp, "x-received-offset")) |hdr| {
                        const received = std.fmt.parseInt(u64, hdr, 10) catch return error.InvalidResponse;
                        if (received < offset or received > chunk_end) return error.InvalidResponse;
                        if (received > offset) {
                            resumed_bytes += received - offset;
                            offset = received;
                            if (offset == chunk_end) {
                                chunks += 1;
                                break;
                            }
                            if (continuations_left == 0) return error.Retryable;
                            continuations_left -= 1;
                            chunk_attempt = 0;
                            continue;
                        }
                    }
                    if (chunk_attempt < self.retry.max_attempts) {
                        self.clock.sleepMs(self.retry.delayFor(chunk_attempt));
                        continue;
                    }
                    return error.Retryable;
                }
                if (mapStatus(resp.status)) |err| return err;
                offset = chunk_end;
                chunks += 1;
                break;
            }
        }

        var digest_final: [32]u8 = undefined;
        digest.final(&digest_final);
        const digest_hex = std.fmt.bytesToHex(&digest_final, .lower);

        // 3. Finish: the server verifies size and digest of the staged bytes.
        const finish_url = try std.fmt.allocPrint(self.allocator, "{s}/api/buckets/{s}/uploads/{s}/finish", .{
            self.base_url, bucket, upload_id,
        });
        defer self.allocator.free(finish_url);
        const finish_body = try std.fmt.allocPrint(self.allocator,
            "{{\"size\":{d},\"sha256\":\"{s}\"}}", .{ body.length, &digest_hex });
        defer self.allocator.free(finish_body);
        var finish_bytes = http.BytesBody{ .data = finish_body };
        var finish_req = http.Request{
            .method = .POST,
            .url = finish_url,
            .body = finish_bytes.body(),
        };
        var finish_cap = ResponseBody{ .allocator = self.allocator };
        defer finish_cap.deinit();
        _ = try self.send(&finish_req, &finish_cap, &renewals);
        const staging_id = (try jsonField(self.allocator, finish_cap.list.items, "staging_id")) orelse
            return error.InvalidResponse;
        errdefer self.allocator.free(staging_id);
        if (!validSegment(staging_id)) return error.InvalidResponse;

        return PutReceipt{
            .staging_id = staging_id,
            .size = body.length,
            .sha256_hex = digest_hex,
            .chunks = chunks,
            .token_renewals = renewals,
            .resumed_bytes = resumed_bytes,
        };
    }

    /// Stats a published object. 404 maps to `exists = false`.
    pub fn statFile(self: *HubClient, bucket: []const u8, path: []const u8) !FileStat {
        try validatePath(bucket, path);
        var renewals: u32 = 0;
        const url = try std.fmt.allocPrint(self.allocator, "{s}/api/buckets/{s}/objects/{s}/stat", .{
            self.base_url, bucket, path,
        });
        defer self.allocator.free(url);
        var req = http.Request{ .method = .GET, .url = url };
        var cap = ResponseBody{ .allocator = self.allocator };
        defer cap.deinit();
        _ = self.send(&req, &cap, &renewals) catch |err| switch (err) {
            error.NotFound => return FileStat{ .exists = false },
            else => return err,
        };
        const size = (try jsonU64(self.allocator, cap.list.items, "size")) orelse return error.InvalidResponse;
        var sha: ?[64]u8 = null;
        if (try jsonField(self.allocator, cap.list.items, "sha256")) |hex| {
            defer self.allocator.free(hex);
            if (!schema.isLowerHex64(hex)) return error.InvalidResponse;
            sha = hex[0..64].*;
        }
        return .{ .exists = true, .size = size, .sha256_hex = sha };
    }

    /// Streams a published object into `sink` and returns the observed size
    /// and digest. Partial failures after the first byte are not retried into
    /// the same sink; the caller must discard output.
    pub fn getFile(self: *HubClient, bucket: []const u8, path: []const u8, sink: *http.ByteSink) !GetReceipt {
        try validatePath(bucket, path);
        var renewals: u32 = 0;
        const url = try std.fmt.allocPrint(self.allocator, "{s}/api/buckets/{s}/objects/{s}", .{
            self.base_url, bucket, path,
        });
        defer self.allocator.free(url);
        var req = http.Request{ .method = .GET, .url = url };
        var hasher = HashingSink{ .inner = sink.* };
        var response = ResponseBody{ .allocator = self.allocator, .download = hasher.sink() };
        defer response.deinit();
        _ = try self.send(&req, &response, &renewals);
        var get_final: [32]u8 = undefined;
        hasher.digest.final(&get_final);
        return .{
            .size = hasher.size,
            .sha256_hex = std.fmt.bytesToHex(&get_final, .lower),
        };
    }

    /// Registers a staged upload at its immutable path. Committing the same
    /// digest again is idempotent; a different digest is a conflict.
    pub fn commitPath(self: *HubClient, req: CommitRequest) !CommitReceipt {
        try validatePath(req.bucket, req.path);
        if (!validSegment(req.staging_id) or !schema.isLowerHex64(&req.sha256_hex)) return error.PathInvalid;
        var renewals: u32 = 0;
        const url = try std.fmt.allocPrint(self.allocator, "{s}/api/buckets/{s}/commit", .{
            self.base_url, req.bucket,
        });
        defer self.allocator.free(url);
        const body = try std.fmt.allocPrint(self.allocator,
            "{{\"path\":\"{s}\",\"staging_id\":\"{s}\",\"size\":{d},\"sha256\":\"{s}\"}}", .{
            req.path, req.staging_id, req.size, &req.sha256_hex,
        });
        defer self.allocator.free(body);
        var bytes_body = http.BytesBody{ .data = body };
        var transport_req = http.Request{
            .method = .POST,
            .url = url,
            .body = bytes_body.body(),
        };
        var cap = ResponseBody{ .allocator = self.allocator };
        defer cap.deinit();
        _ = try self.send(&transport_req, &cap, &renewals);
        return .{ .size = req.size, .sha256_hex = req.sha256_hex };
    }

    /// Explicit owner deletion, outside every automatic path. Requires a
    /// confirmed owner identity and reason; nothing in the archive pipeline
    /// calls this.
    pub fn ownerDeleteExplicit(self: *HubClient, path: []const u8, confirmation: OwnerConfirmation) !void {
        if (!confirmation.confirmed or confirmation.owner.len == 0 or confirmation.reason.len == 0) {
            return error.OwnerConfirmationRequired;
        }
        try validatePath(self.bucket, path);
        var renewals: u32 = 0;
        const url = try std.fmt.allocPrint(self.allocator, "{s}/api/buckets/{s}/objects/{s}", .{
            self.base_url, self.bucket, path,
        });
        defer self.allocator.free(url);
        var req = http.Request{ .method = .DELETE, .url = url };
        var cap = ResponseBody{ .allocator = self.allocator };
        defer cap.deinit();
        _ = try self.send(&req, &cap, &renewals);
    }
};
