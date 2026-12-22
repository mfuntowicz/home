const std = @import("std");
const schema = @import("schema.zig");
const http = @import("http.zig");
const hub = @import("hub.zig");
const spool = @import("spool.zig");
const clock = @import("clock.zig");

/// Indefinite-retention policy. Any expiry-like field is a configuration
/// error: the application never removes remote objects automatically.
pub const RetentionPolicy = struct {
    indefinite: bool = true,
    ttl_ms: ?u64 = null,
    max_age_ms: ?u64 = null,
    lifecycle_expire_days: ?u32 = null,
    prune_remote: bool = false,
    sync_delete: bool = false,

    pub fn indefinitePolicy() RetentionPolicy {
        return .{};
    }

    pub fn validate(self: RetentionPolicy) !void {
        if (!self.indefinite) return error.RetentionNotIndefinite;
        if (self.ttl_ms != null) return error.RetentionNotIndefinite;
        if (self.max_age_ms != null) return error.RetentionNotIndefinite;
        if (self.lifecycle_expire_days != null) return error.RetentionNotIndefinite;
        if (self.prune_remote) return error.RetentionNotIndefinite;
        if (self.sync_delete) return error.RetentionNotIndefinite;
    }

    /// There is no automatic remote delete path, ever.
    pub fn allowsAutomaticRemoteDelete(_: RetentionPolicy) bool {
        return false;
    }
};

pub const Destination = struct {
    name: []const u8,
    bucket: []const u8,
};

pub const VerificationMode = enum {
    checksum,
    readback,
    checksum_or_readback,
};

pub const VerifiedBy = enum {
    checksum,
    readback,
};

pub const PublishOptions = struct {
    io: std.Io,
    destinations: []const Destination,
    adapter: hub.HubAdapter,
    outbox: spool.OutboxPort = .{},
    retry: http.RetryPolicy = .{},
    clock: clock.Clock = .{},
    verify: VerificationMode = .checksum_or_readback,
};

pub const DestinationOutcome = struct {
    allocator: std.mem.Allocator,
    destination_name: []u8,
    ok: bool,
    error_name: ?[]u8,
    object_path: ?[]u8,
    manifest_path: ?[]u8,
    manifest_sha256: ?[64]u8,
    verified_by: ?VerifiedBy,
    published_count: u32,

    pub fn deinit(self: *DestinationOutcome) void {
        self.allocator.free(self.destination_name);
        if (self.error_name) |e| self.allocator.free(e);
        if (self.object_path) |o| self.allocator.free(o);
        if (self.manifest_path) |m| self.allocator.free(m);
        self.* = undefined;
    }
};

pub const PublishReport = struct {
    allocator: std.mem.Allocator,
    items: []DestinationOutcome,

    pub fn deinit(self: *PublishReport) void {
        for (self.items) |*item| item.deinit();
        self.allocator.free(self.items);
        self.* = undefined;
    }
};

fn validateDigest(digest_hex: []const u8) !void {
    if (!schema.isLowerHex64(digest_hex)) return error.InvalidDigest;
}

/// Application-immutable object name: `{prefix}/YYYY/MM/DD/part-NNNN-<digest>.jsonl`.
pub fn immutableObjectPath(
    allocator: std.mem.Allocator,
    stream: schema.Stream,
    day_utc: []const u8,
    part: u32,
    digest_hex: []const u8,
) ![]u8 {
    const day = schema.parseDayUtc(day_utc) orelse return error.InvalidDay;
    try validateDigest(digest_hex);
    if (part == 0) return error.InvalidPart;
    return std.fmt.allocPrint(allocator, "{s}/{d:0>4}/{d:0>2}/{d:0>2}/part-{d:0>4}-{s}.jsonl", .{
        stream.remotePrefix(),
        day.year,
        day.month,
        day.day,
        part,
        digest_hex,
    });
}

/// Content-addressed manifest name published last for a batch.
pub fn immutableManifestPath(
    allocator: std.mem.Allocator,
    stream: schema.Stream,
    day_utc: []const u8,
    digest_hex: []const u8,
) ![]u8 {
    const day = schema.parseDayUtc(day_utc) orelse return error.InvalidDay;
    try validateDigest(digest_hex);
    return std.fmt.allocPrint(allocator, "{s}/{d:0>4}/{d:0>2}/{d:0>2}/manifest-{s}.json", .{
        stream.remotePrefix(),
        day.year,
        day.month,
        day.day,
        digest_hex,
    });
}

/// Exponential-backoff retry around a single adapter call. Only the adapter's
/// `Retryable` error is retried; conflicts and verification failures are
/// reported to the caller immediately.
fn retryFn(comptime T: type, opts: PublishOptions, ptr: *anyopaque, comptime call: fn (*anyopaque) anyerror!T) !T {
    var attempt: u32 = 0;
    while (true) {
        attempt += 1;
        return call(ptr) catch |err| {
            if (err == error.Retryable and attempt < opts.retry.max_attempts) {
                opts.clock.sleepMs(opts.retry.delayFor(attempt));
                continue;
            }
            return err;
        };
    }
}

const Ops = struct {
    opts: PublishOptions,
    allocator: std.mem.Allocator,
    bucket: []const u8,
    path: []const u8,
    body: ?http.BodySource = null,
    commit: ?hub.CommitRequest = null,

    fn doStat(ptr: *anyopaque) anyerror!hub.FileStat {
        const self: *Ops = @ptrCast(@alignCast(ptr));
        return self.opts.adapter.stat(self.allocator, self.bucket, self.path);
    }
    fn doPut(ptr: *anyopaque) anyerror!hub.PutReceipt {
        const self: *Ops = @ptrCast(@alignCast(ptr));
        return self.opts.adapter.putFile(self.allocator, self.bucket, self.path, self.body.?);
    }
    fn doGet(ptr: *anyopaque) anyerror!hub.GetReceipt {
        const self: *Ops = @ptrCast(@alignCast(ptr));
        // The adapter hashes the downloaded bytes and returns their observed
        // length and digest. A retry gets a fresh sink, never a partial hash.
        var discard = http.ByteSink{};
        return self.opts.adapter.getFile(self.allocator, self.bucket, self.path, &discard);
    }
    fn doCommit(ptr: *anyopaque) anyerror!hub.CommitReceipt {
        const self: *Ops = @ptrCast(@alignCast(ptr));
        return self.opts.adapter.commitPath(self.allocator, self.commit.?);
    }

    const Source = union(enum) {
        file: []const u8,
        manifest: []const u8,
    };

    /// Data and manifest objects follow exactly the same publication and
    /// verification path, including when a previous attempt already committed.
    fn publish(self: *Ops, source: Source, expected_size: u64, expected_sha: *const [64]u8) !VerifiedBy {
        var stat = try retryFn(hub.FileStat, self.opts, self, doStat);
        if (!stat.exists) {
            const data = switch (source) {
                .file => |path| std.Io.Dir.cwd().readFileAlloc(self.opts.io, path, self.allocator, .limited(64 * 1024 * 1024)) catch
                    return error.SpoolFileMissing,
                .manifest => |bytes| bytes,
            };
            defer if (source == .file) self.allocator.free(data);
            if (data.len != expected_size or (source == .file and !std.mem.eql(u8, &schema.sha256(data), expected_sha)))
                return error.SourceDigestMismatch;
            var bytes_body = http.BytesBody{ .data = data };
            self.body = bytes_body.body();
            var staged = try retryFn(hub.PutReceipt, self.opts, self, doPut);
            defer staged.deinit(self.allocator);
            if (staged.size != expected_size or !std.mem.eql(u8, &staged.sha256_hex, expected_sha))
                return error.SourceDigestMismatch;
            self.commit = .{
                .bucket = self.bucket,
                .path = self.path,
                .staging_id = staged.staging_id,
                .size = staged.size,
                .sha256_hex = staged.sha256_hex,
            };
            _ = try retryFn(hub.CommitReceipt, self.opts, self, doCommit);
            stat = try retryFn(hub.FileStat, self.opts, self, doStat);
            if (!stat.exists) return error.VerificationUnavailable;
        }

        if (self.opts.verify != .readback) {
            if (stat.sha256_hex) |digest| {
                if (stat.size != expected_size or !std.mem.eql(u8, &digest, expected_sha)) return error.DigestConflict;
                return .checksum;
            }
            if (self.opts.verify == .checksum) return error.VerificationUnavailable;
        }
        const downloaded = try retryFn(hub.GetReceipt, self.opts, self, doGet);
        if (downloaded.size != expected_size or !std.mem.eql(u8, &downloaded.sha256_hex, expected_sha))
            return error.DigestConflict;
        return .readback;
    }
};

const ManifestEntry = struct {
    path: []const u8,
    sha256_hex: []const u8,
    bytes: u64,
    rows: u64,
    range_start_seq: u64,
    range_end_seq: u64,
};

fn buildManifestJson(
    allocator: std.mem.Allocator,
    stream: schema.Stream,
    day_utc: []const u8,
    entries: []const ManifestEntry,
) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    try out.writer.print(
        "{{\"schema_version\":{d},\"stream\":\"{s}\",\"day_utc\":\"{s}\",\"parts\":[",
        .{ schema.schema_version, stream.name(), day_utc },
    );
    for (entries, 0..) |entry, i| {
        if (i > 0) try out.writer.writeByte(',');
        try out.writer.print(
            "{{\"path\":\"{s}\",\"sha256\":\"{s}\",\"bytes\":{d},\"rows\":{d},\"range_start_seq\":{d},\"range_end_seq\":{d}}}",
            .{
                entry.path,
                entry.sha256_hex,
                entry.bytes,
                entry.rows,
                entry.range_start_seq,
                entry.range_end_seq,
            },
        );
    }
    try out.writer.writeAll("]}");
    return out.toOwnedSlice();
}

fn buildReceiptJson(
    allocator: std.mem.Allocator,
    destination: []const u8,
    manifest_path: []const u8,
    manifest_sha256: []const u8,
    entries: []const ManifestEntry,
) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    try out.writer.writeAll("{\"destination\":");
    try schema.writeJsonString(&out.writer, destination);
    try out.writer.print(
        ",\"manifest_path\":\"{s}\",\"manifest_sha256\":\"{s}\",\"objects\":[",
        .{ manifest_path, manifest_sha256 },
    );
    for (entries, 0..) |entry, i| {
        if (i > 0) try out.writer.writeByte(',');
        try out.writer.print("{{\"path\":\"{s}\",\"sha256\":\"{s}\"}}", .{ entry.path, entry.sha256_hex });
    }
    try out.writer.writeAll("]}");
    return out.toOwnedSlice();
}

/// Publishes sealed spool jobs to every destination independently. Data
/// objects are uploaded, committed and verified first; the manifest is
/// uploaded and committed last. Local spool files are never deleted and no
/// remote delete is ever issued.
pub fn publishSeals(
    allocator: std.mem.Allocator,
    opts: PublishOptions,
    seals: []const spool.SealedJob,
) !PublishReport {
    var outcomes = std.ArrayList(DestinationOutcome).empty;
    errdefer {
        for (outcomes.items) |*item| item.deinit();
        outcomes.deinit(allocator);
    }

    try outcomes.ensureTotalCapacity(allocator, opts.destinations.len);
    for (opts.destinations) |dest| {
        var outcome = DestinationOutcome{
            .allocator = allocator,
            .destination_name = try allocator.dupe(u8, dest.name),
            .ok = false,
            .error_name = null,
            .object_path = null,
            .manifest_path = null,
            .manifest_sha256 = null,
            .verified_by = null,
            .published_count = 0,
        };
        errdefer outcome.deinit();
        var entries = std.ArrayList(ManifestEntry).empty;
        defer {
            // The first path is returned in the outcome.
            for (entries.items, 0..) |entry, i| {
                if (i != 0) allocator.free(entry.path);
            }
            entries.deinit(allocator);
        }
        try entries.ensureTotalCapacity(allocator, seals.len);
        var ops = Ops{ .opts = opts, .allocator = allocator, .bucket = dest.bucket, .path = "" };

        publish: {
            for (seals) |*seal| {
                const stream = schema.streamFromName(seal.stream) orelse {
                    outcome.error_name = try allocator.dupe(u8, "InvalidStream");
                    break :publish;
                };
                const path = try immutableObjectPath(allocator, stream, seal.day_utc, seal.part, &seal.sha256_hex);
                if (outcome.object_path == null) outcome.object_path = path;
                entries.appendAssumeCapacity(.{
                    .path = path,
                    .sha256_hex = &seal.sha256_hex,
                    .bytes = seal.byte_length,
                    .rows = seal.row_count,
                    .range_start_seq = seal.range_start_seq,
                    .range_end_seq = seal.range_end_seq,
                });
                ops.path = path;
                outcome.verified_by = ops.publish(.{ .file = seal.spool_path }, seal.byte_length, &seal.sha256_hex) catch |err| {
                    outcome.error_name = try allocator.dupe(u8, @errorName(err));
                    break :publish;
                };
                outcome.published_count += 1;
            }

            if (entries.items.len == 0) {
                outcome.error_name = try allocator.dupe(u8, "NoSeals");
                break :publish;
            }
            const stream = schema.streamFromName(seals[0].stream).?;
            const manifest_json = buildManifestJson(allocator, stream, seals[0].day_utc, entries.items) catch {
                outcome.error_name = try allocator.dupe(u8, "ManifestBuildFailed");
                break :publish;
            };
            defer allocator.free(manifest_json);
            outcome.manifest_sha256 = schema.sha256(manifest_json);
            outcome.manifest_path = immutableManifestPath(allocator, stream, seals[0].day_utc, &outcome.manifest_sha256.?) catch {
                outcome.error_name = try allocator.dupe(u8, "ManifestPathFailed");
                break :publish;
            };
            ops.path = outcome.manifest_path.?;
            _ = ops.publish(.{ .manifest = manifest_json }, manifest_json.len, &outcome.manifest_sha256.?) catch |err| {
                outcome.error_name = try allocator.dupe(u8, @errorName(err));
                break :publish;
            };

            const receipt_json = buildReceiptJson(
                allocator,
                dest.name,
                ops.path,
                &outcome.manifest_sha256.?,
                entries.items,
            ) catch {
                outcome.error_name = allocator.dupe(u8, "Retryable") catch return error.Retryable;
                break :publish;
            };
            defer allocator.free(receipt_json);
            opts.outbox.putReceipt(dest.name, ops.path, receipt_json) catch {
                outcome.error_name = try allocator.dupe(u8, "Retryable");
                break :publish;
            };
            outcome.ok = true;
        }
        outcomes.appendAssumeCapacity(outcome);
    }

    return PublishReport{
        .allocator = allocator,
        .items = try outcomes.toOwnedSlice(allocator),
    };
}
