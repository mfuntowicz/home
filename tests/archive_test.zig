const std = @import("std");
const archive = @import("archive");
const home = @import("home");

const testing = std.testing;
const alloc = testing.allocator;
const io = std.testing.io;

const schema = archive.schema;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn tmpSub(tmp: *testing.TmpDir, sub: []const u8) ![]u8 {
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = tmp.dir.realPath(io, &path_buf) catch unreachable;
    return std.fs.path.join(alloc, &.{ path_buf[0..n], sub });
}

fn rec(ts: u64, id: []const u8, value: schema.Value) schema.Record {
    return .{
        .event_id = id,
        .ts_utc_ms = ts,
        .device_pseudonym = "dev-pseudo",
        .capability_pseudonym = "cap-pseudo",
        .value = value,
        .unit = "",
        .quality = .confirmed,
        .source = .driver,
        .correlation = null,
    };
}

const test_ts: u64 = 1_700_000_000_000; // 2023-11-14T22:13:20Z
const test_day = schema.utcDayString(test_ts);

// ---------------------------------------------------------------------------
// Fake outbox
// ---------------------------------------------------------------------------

const FakeJob = struct {
    job: archive.OutboxJob,
    id: []u8,
    stream: []u8,
    day: []u8,
    sha: []u8,
    path: []u8,
    receipt: ?[]u8,

    fn deinit(self: *FakeJob) void {
        alloc.free(self.id);
        alloc.free(self.stream);
        alloc.free(self.day);
        alloc.free(self.sha);
        alloc.free(self.path);
        if (self.receipt) |r| alloc.free(r);
    }
};

const FakeReceipt = struct {
    dest: []u8,
    job_id: []u8,
    json: []u8,

    fn deinit(self: *FakeReceipt) void {
        alloc.free(self.dest);
        alloc.free(self.job_id);
        alloc.free(self.json);
    }
};

const FakeOutbox = struct {
    jobs: std.ArrayList(FakeJob) = .empty,
    receipts: std.ArrayList(FakeReceipt) = .empty,
    missing: std.ArrayList([]u8) = .empty,
    fail_stream: ?[]const u8 = null,
    fail_receipt: bool = false,

    fn deinit(self: *FakeOutbox) void {
        for (self.jobs.items) |*j| j.deinit();
        self.jobs.deinit(alloc);
        for (self.receipts.items) |*r| r.deinit();
        self.receipts.deinit(alloc);
        for (self.missing.items) |m| alloc.free(m);
        self.missing.deinit(alloc);
    }

    fn putJob(ptr: *anyopaque, job: *const archive.OutboxJob) anyerror!void {
        const self: *FakeOutbox = @ptrCast(@alignCast(ptr));
        if (self.fail_stream) |fs| {
            if (std.mem.eql(u8, fs, job.stream)) return error.OutboxDown;
        }
        var owned = FakeJob{
            .job = job.*,
            .id = try alloc.dupe(u8, job.id),
            .stream = try alloc.dupe(u8, job.stream),
            .day = try alloc.dupe(u8, job.day_utc),
            .sha = try alloc.dupe(u8, job.sha256_hex),
            .path = try alloc.dupe(u8, job.spool_path),
            .receipt = null,
        };
        owned.job.sha256_hex = owned.sha;
        owned.job.spool_path = owned.path;
        owned.job.id = owned.id;
        owned.job.stream = owned.stream;
        owned.job.day_utc = owned.day;
        errdefer owned.deinit();
        try self.jobs.append(alloc, owned);
    }

    fn hasPath(ptr: *anyopaque, path: []const u8) anyerror!bool {
        const self: *FakeOutbox = @ptrCast(@alignCast(ptr));
        for (self.jobs.items) |j| {
            if (std.mem.eql(u8, j.path, path) or std.mem.eql(u8, j.id, path)) return true;
        }
        return false;
    }

    fn markMissing(ptr: *anyopaque, id: []const u8, now_ms: u64) anyerror!void {
        _ = now_ms;
        const self: *FakeOutbox = @ptrCast(@alignCast(ptr));
        try self.missing.append(alloc, try alloc.dupe(u8, id));
    }

    fn putReceipt(ptr: *anyopaque, dest: []const u8, job_id: []const u8, json: []const u8) anyerror!void {
        const self: *FakeOutbox = @ptrCast(@alignCast(ptr));
        if (self.fail_receipt) return error.OutboxDown;
        try self.receipts.append(alloc, .{
            .dest = try alloc.dupe(u8, dest),
            .job_id = try alloc.dupe(u8, job_id),
            .json = try alloc.dupe(u8, json),
        });
    }

    fn eachJob(ptr: *anyopaque, cb: *const fn (*anyopaque, *const archive.OutboxJob) anyerror!void, ctx: ?*anyopaque) anyerror!void {
        const self: *FakeOutbox = @ptrCast(@alignCast(ptr));
        for (self.jobs.items) |*j| {
            try cb(ctx.?, &j.job);
        }
    }

    fn port(self: *FakeOutbox) archive.OutboxPort {
        return .{
            .ptr = self,
            .put_job_fn = putJob,
            .has_path_fn = hasPath,
            .mark_missing_fn = markMissing,
            .put_receipt_fn = putReceipt,
            .each_job_fn = eachJob,
        };
    }

    fn findJob(self: *FakeOutbox, id: []const u8) ?*FakeJob {
        for (self.jobs.items) |*j| {
            if (std.mem.eql(u8, j.id, id)) return j;
        }
        return null;
    }
};

// ---------------------------------------------------------------------------
// Fake Hub/Xet server
// ---------------------------------------------------------------------------

const FakeUpload = struct {
    id: []u8 = "",
    data: std.ArrayList(u8) = .empty,
    staging_id: ?[]u8 = null,

    fn deinit(self: *FakeUpload) void {
        if (self.id.len > 0) alloc.free(self.id);
        self.data.deinit(alloc);
        if (self.staging_id) |s| alloc.free(s);
    }
};

const InterruptMode = enum { status_503, transport_drop };

const FakeHub = struct {
    base_url: []const u8 = "https://fake.local",
    bucket: []const u8 = "bkt",
    objects: std.StringHashMap([]u8) = undefined,
    uploads: std.StringHashMap(*FakeUpload) = undefined,
    staging: std.StringHashMap(*FakeUpload) = undefined,
    upload_list: std.ArrayList(*FakeUpload) = .empty,
    upload_seq: u32 = 0,
    put_count: u32 = 0,
    commit_order: std.ArrayList([]u8) = .empty,
    method_counts: [@typeInfo(archive.Method).@"enum".field_names.len]u32 = @splat(0),
    delete_count: u32 = 0,
    tokens_seen: std.ArrayList([]const u8) = .empty,

    // Failure injection.
    fail_stat_503: u32 = 0,
    fail_put_503: u32 = 0,
    fail_commit_503: u32 = 0,
    interrupt_put: u32 = 0,
    interrupt_count: u32 = 1,
    interrupt_bytes: u64 = 0,
    interrupt_mode: InterruptMode = .status_503,
    reject_token: ?[]const u8 = null,
    reject_after_puts: u32 = 0,
    omit_stat_sha: bool = false,
    corrupt_manifest: bool = false,
    corrupt_readback: bool = false,
    readbacks: usize = 0,
    first_retry_offset: ?u64 = null,
    invalid_staging_id: bool = false,

    hdr_buf: [4]archive.Header = undefined,
    persist: ?[]u8 = null,
    hdr_count: usize = 0,
    obj_keys: std.ArrayList([]u8) = .empty,

    fn init() FakeHub {
        return .{
            .objects = std.StringHashMap([]u8).init(alloc),
            .uploads = std.StringHashMap(*FakeUpload).init(alloc),
            .staging = std.StringHashMap(*FakeUpload).init(alloc),
        };
    }

    fn deinit(self: *FakeHub) void {
        var oit = self.objects.valueIterator();
        while (oit.next()) |v| alloc.free(v.*);
        self.objects.deinit();
        for (self.upload_list.items) |up| {
            up.deinit();
            alloc.destroy(up);
        }
        self.upload_list.deinit(alloc);
        self.uploads.deinit();
        self.staging.deinit();
        for (self.commit_order.items) |p| alloc.free(p);
        self.commit_order.deinit(alloc);
        for (self.tokens_seen.items) |t| alloc.free(t);
        self.tokens_seen.deinit(alloc);
        for (self.obj_keys.items) |k| alloc.free(k);
        self.obj_keys.deinit(alloc);
        if (self.persist) |p| alloc.free(p);
    }

    fn transport(self: *FakeHub) archive.Transport {
        return .{
            .ptr = self,
            .send_fn = struct {
                fn send(ptr: *anyopaque, req: *const archive.Request, response_body: *archive.ByteSink) anyerror!archive.Response {
                    const target: *FakeHub = @ptrCast(@alignCast(ptr));
                    return target.handle(req, response_body);
                }
            }.send,
        };
    }

    fn respond(self: *FakeHub, status: u16) archive.Response {
        return .{ .status = status, .headers = self.hdr_buf[0..self.hdr_count] };
    }

    fn setHeader(self: *FakeHub, name: []const u8, value: []const u8) void {
        self.hdr_count = 0;
        if (self.hdr_buf.len > 0) {
            self.hdr_buf[0] = .{ .name = name, .value = value };
            self.hdr_count = 1;
        }
    }

    fn clearHeaders(self: *FakeHub) void {
        self.hdr_count = 0;
    }

    fn setOffsetHeader(self: *FakeHub, value: u64) !void {
        if (self.persist) |old| alloc.free(old);
        self.persist = try std.fmt.allocPrint(alloc, "{d}", .{value});
        self.hdr_buf[0] = .{ .name = "x-received-offset", .value = self.persist.? };
        self.hdr_count = 1;
    }

    fn readBody(_: *FakeHub, body: archive.BodySource, offset: u64, limit: ?u64) ![]u8 {
        var out = std.ArrayList(u8).empty;
        errdefer out.deinit(alloc);
        var buf: [4096]u8 = undefined;
        var off = offset;
        var total: u64 = 0;
        while (true) {
            if (limit) |lim| {
                if (total >= lim) break;
            }
            var want = buf.len;
            if (limit) |lim| {
                const remaining = lim - total;
                if (remaining < want) want = @intCast(remaining);
            }
            const n = try body.readAt(off, buf[0..want]);
            if (n == 0) break;
            try out.appendSlice(alloc, buf[0..n]);
            off += n;
            total += n;
        }
        return out.toOwnedSlice(alloc);
    }

    fn stage(_: *FakeHub, up: *FakeUpload, offset: u64, data: []const u8) !void {
        const end = offset + data.len;
        if (up.data.items.len < end) try up.data.resize(alloc, @intCast(end));
        @memcpy(up.data.items[@intCast(offset)..@intCast(end)], data);
    }

    fn objectKey(_: *FakeHub, bucket: []const u8, path: []const u8) ![]u8 {
        return std.fmt.allocPrint(alloc, "{s}\x00{s}", .{ bucket, path });
    }

    fn handle(self: *FakeHub, req: *const archive.Request, response_body: *archive.ByteSink) !archive.Response {
        self.clearHeaders();
        self.method_counts[@intFromEnum(req.method)] += 1;

        var token: []const u8 = "";
        for (req.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "Authorization")) {
                if (std.mem.startsWith(u8, h.value, "Bearer ")) token = h.value["Bearer ".len..];
            }
        }
        try self.tokens_seen.append(alloc, try alloc.dupe(u8, token));

        if (!std.mem.startsWith(u8, req.url, self.base_url)) return error.Rejected;
        var rest = req.url[self.base_url.len..];
        var query: []const u8 = "";
        if (std.mem.indexOfScalar(u8, rest, '?')) |q| {
            query = rest[q + 1 ..];
            rest = rest[0..q];
        }
        var segs: [24][]const u8 = undefined;
        var seg_count: usize = 0;
        var it = std.mem.splitScalar(u8, rest[1..], '/');
        while (it.next()) |s| {
            if (seg_count < segs.len) segs[seg_count] = s;
            seg_count += 1;
        }
        if (seg_count < 4) return error.Rejected;
        if (!std.mem.eql(u8, segs[0], "api") or !std.mem.eql(u8, segs[1], "buckets")) return error.Rejected;
        const bucket = segs[2];
        const action = segs[3];

        if (std.mem.eql(u8, action, "uploads") and req.method == .POST and seg_count == 4) {
            self.upload_seq += 1;
            const id = try std.fmt.allocPrint(alloc, "up-{d}", .{self.upload_seq});
            const up = try alloc.create(FakeUpload);
            up.* = .{ .id = id };
            try self.upload_list.append(alloc, up);
            try self.uploads.put(up.id, up);
            try response_body.write("{\"upload_id\":\"");
            try response_body.write(id);
            try response_body.write("\"}");
            return self.respond(200);
        }

        if (std.mem.eql(u8, action, "uploads") and req.method == .PUT) {
            const id = segs[4];
            const up = self.uploads.get(id) orelse return self.respond(404);
            var offset: u64 = 0;
            if (std.mem.startsWith(u8, query, "offset=")) {
                offset = std.fmt.parseInt(u64, query["offset=".len..], 10) catch return self.respond(400);
            }
            self.put_count += 1;
            if (self.interrupt_put != 0 and self.put_count == self.interrupt_put + 1) self.first_retry_offset = offset;

            if (self.reject_token) |rt| {
                if (std.mem.eql(u8, token, rt) and self.put_count > self.reject_after_puts) {
                    try self.setOffsetHeader(offset);
                    return self.respond(401);
                }
            }

            if (self.interrupt_put != 0 and self.put_count >= self.interrupt_put and
                self.put_count - self.interrupt_put < self.interrupt_count)
            {
                const body = req.body orelse return self.respond(400);
                const partial = try self.readBody(body, 0, self.interrupt_bytes);
                defer alloc.free(partial);
                try self.stage(up, offset, partial);
                if (self.interrupt_mode == .transport_drop) return error.Interrupted;
                try self.setOffsetHeader(offset + partial.len);
                return self.respond(503);
            }

            if (self.fail_put_503 > 0) {
                self.fail_put_503 -= 1;
                return self.respond(503);
            }

            const body = req.body orelse return self.respond(400);
            const chunk = try self.readBody(body, 0, null);
            defer alloc.free(chunk);
            try self.stage(up, offset, chunk);
            try self.setOffsetHeader(offset + chunk.len);
            return self.respond(200);
        }

        if (std.mem.eql(u8, action, "uploads") and req.method == .POST and seg_count == 6 and
            std.mem.eql(u8, segs[5], "finish"))
        {
            const id = segs[4];
            const up = self.uploads.get(id) orelse return self.respond(404);
            const body = req.body orelse return self.respond(400);
            const raw = try self.readBody(body, 0, null);
            defer alloc.free(raw);
            const parsed = std.json.parseFromSlice(std.json.Value, alloc, raw, .{}) catch return self.respond(400);
            defer parsed.deinit();
            const obj = switch (parsed.value) {
                .object => |o| o,
                else => return self.respond(400),
            };
            const size = obj.get("size").?.integer;
            const sha = obj.get("sha256").?.string;
            if (up.data.items.len != size) return self.respond(409);
            const actual = schema.sha256(up.data.items);
            if (!std.mem.eql(u8, &actual, sha)) return self.respond(409);
            if (self.invalid_staging_id) {
                try response_body.write("{\"staging_id\":\"id\\\",\\\"size\\\":0\"}");
                return self.respond(200);
            }
            const staging_id = try std.fmt.allocPrint(alloc, "st-{s}", .{sha});
            up.staging_id = staging_id;
            try self.staging.put(staging_id, up);
            try response_body.write("{\"staging_id\":\"");
            try response_body.write(staging_id);
            try response_body.write("\"}");
            return self.respond(200);
        }

        if (std.mem.eql(u8, action, "commit") and req.method == .POST) {
            if (self.fail_commit_503 > 0) {
                self.fail_commit_503 -= 1;
                return self.respond(503);
            }
            const body = req.body orelse return self.respond(400);
            const raw = try self.readBody(body, 0, null);
            defer alloc.free(raw);
            const parsed = std.json.parseFromSlice(std.json.Value, alloc, raw, .{}) catch return self.respond(400);
            defer parsed.deinit();
            const obj = switch (parsed.value) {
                .object => |o| o,
                else => return self.respond(400),
            };
            const path = obj.get("path").?.string;
            const staging_id = obj.get("staging_id").?.string;
            const sha = obj.get("sha256").?.string;
            const up = self.staging.get(staging_id) orelse return self.respond(400);
            const key = try self.objectKey(bucket, path);
            try self.obj_keys.append(alloc, key);
            if (self.objects.get(key)) |existing| {
                const existing_sha = schema.sha256(existing);
                if (!std.mem.eql(u8, &existing_sha, sha)) return self.respond(409);
                return self.respond(200);
            }
            const data = try alloc.dupe(u8, up.data.items);
            if (self.corrupt_manifest and std.mem.endsWith(u8, path, ".json")) data[0] ^= 1;
            try self.objects.put(key, data);
            try self.commit_order.append(alloc, try alloc.dupe(u8, path));
            return self.respond(200);
        }

        if (std.mem.eql(u8, action, "objects")) {
            // Path = segs[4..n]; trailing "stat" selects stat mode.
            var stat_mode = false;
            var path_end = seg_count;
            if (std.mem.eql(u8, segs[seg_count - 1], "stat")) {
                stat_mode = true;
                path_end = seg_count - 1;
            }
            var path_buf = std.ArrayList(u8).empty;
            defer path_buf.deinit(alloc);
            for (segs[4..path_end], 0..) |seg, i| {
                if (i > 0) try path_buf.append(alloc, '/');
                try path_buf.appendSlice(alloc, seg);
            }
            const path = path_buf.items;
            const key = try self.objectKey(bucket, path);
            defer alloc.free(key);

            if (req.method == .GET and stat_mode) {
                if (self.fail_stat_503 > 0) {
                    self.fail_stat_503 -= 1;
                    return self.respond(503);
                }
                const data = self.objects.get(key) orelse return self.respond(404);
                try response_body.write("{\"size\":");
                var num_buf: [24]u8 = undefined;
                const num_str = std.fmt.bufPrint(&num_buf, "{d}", .{data.len}) catch unreachable;
                try response_body.write(num_str);
                if (!self.omit_stat_sha) {
                    const sha = schema.sha256(data);
                    try response_body.write(",\"sha256\":\"");
                    try response_body.write(&sha);
                    try response_body.write("\"");
                }
                try response_body.write("}");
                return self.respond(200);
            }
            if (req.method == .GET) {
                const data = self.objects.get(key) orelse return self.respond(404);
                self.readbacks += 1;
                response_body.beginResponse(200);
                try response_body.write(if (self.corrupt_readback) "not the stored object" else data);
                return self.respond(200);
            }
            if (req.method == .DELETE) {
                self.delete_count += 1;
                if (self.objects.fetchRemove(key)) |kv| {
                    alloc.free(kv.value);
                }
                return self.respond(200);
            }
        }

        return self.respond(400);
    }

    fn objectPath(self: *FakeHub, bucket: []const u8, path: []const u8) ?[]u8 {
        const key = std.fmt.allocPrint(alloc, "{s}\x00{s}", .{ bucket, path }) catch return null;
        defer alloc.free(key);
        return self.objects.get(key);
    }

    fn seedObject(self: *FakeHub, bucket: []const u8, path: []const u8, data: []const u8) !void {
        const key = try self.objectKey(bucket, path);
        try self.obj_keys.append(alloc, key);
        const owned = try alloc.dupe(u8, data);
        try self.objects.put(key, owned);
    }
};

// ---------------------------------------------------------------------------
// Fake tokens, clock helpers, hooks, eligibility, executor
// ---------------------------------------------------------------------------

const FakeTokens = struct {
    current: []const u8 = "token-1",
    next: []const u8 = "token-2",
    renewals: u32 = 0,

    fn currentFn(ptr: *anyopaque) anyerror![]const u8 {
        const self: *FakeTokens = @ptrCast(@alignCast(ptr));
        return self.current;
    }
    fn renewFn(ptr: *anyopaque) anyerror![]const u8 {
        const self: *FakeTokens = @ptrCast(@alignCast(ptr));
        self.current = self.next;
        self.renewals += 1;
        return self.current;
    }
    fn iface(self: *FakeTokens) archive.TokenProvider {
        return .{ .ptr = self, .current_fn = currentFn, .renew_fn = renewFn };
    }
};

const StepRecorder = struct {
    steps: [16]archive.Step = undefined,
    count: usize = 0,
    fail_at: ?archive.Step = null,

    fn record(ptr: *anyopaque, step: archive.Step) anyerror!void {
        const self: *StepRecorder = @ptrCast(@alignCast(ptr));
        if (self.fail_at == step) return error.InjectedFailure;
        if (self.count < self.steps.len) self.steps[self.count] = step;
        self.count += 1;
    }
    fn hook(self: *StepRecorder) archive.Hook {
        return .{ .ptr = self, .call = record };
    }
    fn indexOf(self: *const StepRecorder, step: archive.Step) ?usize {
        for (self.steps[0..self.count], 0..) |s, i| {
            if (s == step) return i;
        }
        return null;
    }
};

const FakeElig = struct {
    allow: bool = true,
    private: bool = true,

    fn check(ptr: *anyopaque) anyerror!archive.AccountEligibility {
        const self: *FakeElig = @ptrCast(@alignCast(ptr));
        return .{ .dataset_writes_enabled = self.allow, .private_repo = self.private };
    }
    fn port(self: *FakeElig) archive.EligibilityPort {
        return .{ .ptr = self, .check_fn = check };
    }
};

const FakeExec = struct {
    calls: u32 = 0,
    last_program: []const u8 = "",
    last_args: [8][]const u8 = undefined,
    last_arg_count: usize = 0,
    output_buf: [std.Io.Dir.max_path_bytes]u8 = undefined,
    fail_after_write: bool = false,
    empty_output: bool = false,

    fn run(ptr: *anyopaque, inv: archive.EncryptInvocation) anyerror!void {
        const self: *FakeExec = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        self.last_program = inv.program;
        self.last_arg_count = inv.args.len;
        for (inv.args[0..@min(8, inv.args.len)], 0..) |a, i| self.last_args[i] = a;
        // The temporary path is borrowed for this call only.
        self.last_args[inv.args.len - 2] = try std.fmt.bufPrint(&self.output_buf, "{s}", .{inv.temp_output_path});
        try std.Io.Dir.cwd().writeFile(io, .{
            .sub_path = inv.temp_output_path,
            .data = if (self.empty_output) "" else "encrypted-bytes",
        });
        if (self.fail_after_write) return error.ToolFailed;
    }
    fn iface(self: *FakeExec) archive.Executor {
        return .{ .ptr = self, .run_fn = run };
    }
};

fn makeClient(fake: *FakeHub, tokens: *FakeTokens, mc: *archive.ManualClock, chunk_size: usize, max_attempts: u32) archive.HubClient {
    return .{
        .allocator = alloc,
        .transport = fake.transport(),
        .base_url = fake.base_url,
        .bucket = fake.bucket,
        .tokens = tokens.iface(),
        .clock = mc.iface(),
        .chunk_size = chunk_size,
        .retry = .{ .max_attempts = max_attempts },
    };
}

fn makePayload(len: usize) ![]u8 {
    const data = try alloc.alloc(u8, len);
    var i: usize = 0;
    while (i < len) : (i += 1) data[i] = @truncate('a' + (i % 26));
    return data;
}

// ---------------------------------------------------------------------------
// Sealing tests
// ---------------------------------------------------------------------------

test "seal records digest, length, rows and range through the outbox in durability order" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const spool_dir = try tmpSub(&tmp, "spool");
    defer alloc.free(spool_dir);

    var mc = archive.ManualClock{ .now_ms = 1234 };
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var recorder = StepRecorder{};

    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = spool_dir,
        .clock = mc.iface(),
        .outbox = outbox.port(),
        .hook = recorder.hook(),
    });
    defer spool.deinit();

    try spool.append(.semantic_events, rec(test_ts, "e1", .{ .integer = 1 }), 5);
    try spool.append(.semantic_events, rec(test_ts + 1000, "e2", .{ .boolean = true }), 7);
    var job = (try spool.seal(.semantic_events, test_day)).?;
    defer job.deinit();

    // Durability order: file synced before rename, rename before dir sync.
    const fs_idx = recorder.indexOf(.file_synced) orelse return error.TestExpectedEqual;
    const rn_idx = recorder.indexOf(.renamed) orelse return error.TestExpectedEqual;
    const ds_idx = recorder.indexOf(.dir_synced) orelse return error.TestExpectedEqual;
    try testing.expect(fs_idx < rn_idx);
    try testing.expect(rn_idx < ds_idx);

    // Outbox received the sealed range, byte length, row count and digest.
    try testing.expectEqual(@as(usize, 1), outbox.jobs.items.len);
    const j = outbox.jobs.items[0].job;
    try testing.expectEqualStrings(job.id, j.id);
    try testing.expectEqualStrings("semantic_events", j.stream);
    try testing.expectEqualStrings(&test_day, j.day_utc);
    try testing.expectEqual(@as(u32, 1), j.part);
    try testing.expectEqual(@as(u64, 5), j.range_start_seq);
    try testing.expectEqual(@as(u64, 7), j.range_end_seq);
    try testing.expectEqualStrings("sealed", j.status);
    try testing.expectEqual(job.row_count, j.row_count);
    try testing.expectEqual(@as(u64, 2), j.row_count);
    try testing.expectEqual(job.byte_length, j.byte_length);

    // File on disk matches the recorded metadata.
    const file_data = try std.Io.Dir.cwd().readFileAlloc(io, job.spool_path, alloc, .limited(1 << 20));
    defer alloc.free(file_data);
    try testing.expectEqual(@as(u64, file_data.len), j.byte_length);
    try testing.expectEqualStrings(&job.sha256_hex, j.sha256_hex);
    const actual_sha = schema.sha256(file_data);
    try testing.expectEqualStrings(&actual_sha, &job.sha256_hex);

    // No temp file survived.
    var dir = try std.Io.Dir.cwd().openDir(io, spool_dir, .{ .iterate = true });
    defer dir.close(io);
    var iter = dir.iterate();
    while (try iter.next(io)) |entry| {
        try testing.expect(!std.mem.endsWith(u8, entry.name, ".tmp"));
    }
}

test "seal failure before rename leaves no final or temp file and no job" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const spool_dir = try tmpSub(&tmp, "spool");
    defer alloc.free(spool_dir);

    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var recorder = StepRecorder{ .fail_at = .before_rename };

    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = spool_dir,
        .outbox = outbox.port(),
        .hook = recorder.hook(),
    });
    defer spool.deinit();

    try spool.append(.semantic_events, rec(test_ts, "e1", .{ .integer = 1 }), 1);
    try testing.expectError(error.InjectedFailure, spool.seal(.semantic_events, test_day));
    try testing.expectEqual(@as(usize, 0), outbox.jobs.items.len);

    var dir = try std.Io.Dir.cwd().openDir(io, spool_dir, .{ .iterate = true });
    defer dir.close(io);
    var iter = dir.iterate();
    var files: usize = 0;
    while (try iter.next(io)) |_| files += 1;
    try testing.expectEqual(@as(usize, 0), files);
}

test "atomic writes support long final names and remove synced temporaries on failure" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpSub(&tmp, "archive");
    defer alloc.free(root);
    const name: [254]u8 = @splat('z');
    try archive.atomicWrite(io, root, &name, "sealed", .{});
    var recorder = StepRecorder{ .fail_at = .file_synced };
    try testing.expectError(error.InjectedFailure, archive.atomicWrite(io, root, &name, "partial", .{ .hook = recorder.hook() }));
    try testing.expectEqual(@as(usize, 1), countFiles(root));
    var dir = try std.Io.Dir.cwd().openDir(io, root, .{});
    defer dir.close(io);
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("sealed", try dir.readFile(io, &name, &buf));
}

test "outbox outage freezes the exact part, recovery and retry do not duplicate it" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpSub(&tmp, "spool");
    defer alloc.free(root);
    var outbox = FakeOutbox{ .fail_stream = "semantic_events" };
    defer outbox.deinit();
    var spool = try archive.Spool.init(alloc, io, .{ .root_dir = root, .outbox = outbox.port() });
    defer spool.deinit();
    const long_text: [4096]u8 = @splat('x');
    try spool.append(.semantic_events, rec(test_ts, "event", .{ .text = &long_text }), 87);
    try testing.expectError(error.OutboxDown, spool.seal(.semantic_events, test_day));
    try testing.expectError(error.SealPending, spool.append(.semantic_events, rec(test_ts, "late", .null_value), 88));
    try testing.expectError(error.OutboxDown, spool.seal(.semantic_events, test_day));
    try testing.expectEqual(@as(usize, 1), countFiles(root));
    outbox.fail_stream = null;
    try spool.recoverOrphans();
    var job = (try spool.seal(.semantic_events, test_day)).?;
    defer job.deinit();
    try testing.expectEqual(@as(usize, 1), outbox.jobs.items.len);
    try testing.expectEqual(@as(u64, 87), outbox.jobs.items[0].job.range_end_seq);
    try testing.expectEqual(@as(u64, 1), job.row_count);
    try testing.expectEqual(job.byte_length, spool.quota.used_bytes);
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, job.spool_path, alloc, .limited(8192));
    defer alloc.free(bytes);
    try testing.expect(std.mem.indexOf(u8, bytes, &long_text) != null);
    try spool.append(.semantic_events, rec(test_ts, "late", .null_value), 88);
    var next = (try spool.seal(.semantic_events, test_day)).?;
    defer next.deinit();
    try testing.expectEqual(@as(u32, 2), next.part);
}

test "late records open numbered correction parts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const spool_dir = try tmpSub(&tmp, "spool");
    defer alloc.free(spool_dir);

    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = spool_dir,
        .outbox = outbox.port(),
    });
    defer spool.deinit();

    try spool.append(.semantic_events, rec(test_ts, "e1", .{ .integer = 1 }), 1);
    var first = (try spool.seal(.semantic_events, test_day)).?;
    defer first.deinit();
    try testing.expectEqual(@as(u32, 1), first.part);
    try testing.expect(std.mem.indexOf(u8, first.id, "part-0001") != null);

    // A late record for the same day must not mutate the sealed part.
    try spool.append(.semantic_events, rec(test_ts + 2000, "late", .{ .integer = 2 }), 2);
    var correction = (try spool.seal(.semantic_events, test_day)).?;
    defer correction.deinit();
    try testing.expectEqual(@as(u32, 2), correction.part);
    try testing.expect(std.mem.indexOf(u8, correction.id, "part-0002") != null);
    try testing.expectEqual(@as(u64, 1), correction.row_count);
    try testing.expect(!std.mem.eql(u8, first.id, correction.id));

    // The first sealed file is unchanged.
    const first_data = try std.Io.Dir.cwd().readFileAlloc(io, first.spool_path, alloc, .limited(1 << 20));
    defer alloc.free(first_data);
    try testing.expectEqual(first.byte_length, first_data.len);
}

test "orphan recovery is idempotent for files and temp leftovers" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const spool_dir = try tmpSub(&tmp, "spool");
    defer alloc.free(spool_dir);
    try std.Io.Dir.cwd().createDirPath(io, spool_dir);

    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = spool_dir,
        .outbox = outbox.port(),
    });
    defer spool.deinit();

    // Orphan sealed file plus a stale temp file.
    const line = "{\"schema_version\":1}";
    const content = line ++ "\n" ++ line ++ "\n";
    const orphan_path = try std.fmt.allocPrint(alloc, "{s}/semantic_events__{s}__part-0001.jsonl", .{ spool_dir, &test_day });
    defer alloc.free(orphan_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = orphan_path,
        .data = content,
    });
    const stale_path2 = try std.fmt.allocPrint(alloc, "{s}/stale.tmp", .{spool_dir});
    defer alloc.free(stale_path2);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = stale_path2,
        .data = "x",
    });

    try spool.recoverOrphans();
    try testing.expectEqual(@as(usize, 1), outbox.jobs.items.len);
    const j = outbox.jobs.items[0].job;
    try testing.expectEqualStrings("semantic_events", j.stream);
    try testing.expectEqualStrings(&test_day, j.day_utc);
    try testing.expectEqual(@as(u32, 1), j.part);
    try testing.expectEqual(@as(u64, 2), j.row_count);
    try testing.expectEqual(@as(u64, content.len), j.byte_length);
    const actual = schema.sha256(content);
    try testing.expectEqualStrings(&actual, j.sha256_hex);

    // Temp file removed.
    const stale_path = try std.fmt.allocPrint(alloc, "{s}/stale.tmp", .{spool_dir});
    defer alloc.free(stale_path);
    const stat = std.Io.Dir.cwd().statFile(io, stale_path, .{}) catch null;
    try testing.expect(stat == null);

    // Second recovery pass adds nothing.
    try spool.recoverOrphans();
    try testing.expectEqual(@as(usize, 1), outbox.jobs.items.len);
    try testing.expectEqual(@as(u64, content.len), spool.quota.used_bytes);
    try spool.append(.semantic_events, rec(test_ts, "late", .null_value), 3);
    var next = (try spool.seal(.semantic_events, test_day)).?;
    defer next.deinit();
    try testing.expectEqual(@as(u32, 2), next.part);
}

test "missing spool file is flagged through the outbox, never deleted remotely" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const spool_dir = try tmpSub(&tmp, "spool");
    defer alloc.free(spool_dir);

    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = spool_dir,
        .outbox = outbox.port(),
    });
    defer spool.deinit();

    try spool.append(.numeric_telemetry, rec(test_ts, "t1", .{ .number = 1.5 }), 3);
    var job = (try spool.seal(.numeric_telemetry, test_day)).?;
    defer job.deinit();

    // Local purge removes the file; recovery flags the job.
    try std.Io.Dir.cwd().deleteFile(io, job.spool_path);
    try spool.recoverOrphans();
    try testing.expectEqual(@as(usize, 1), outbox.missing.items.len);
    try testing.expectEqualStrings(job.id, outbox.missing.items[0]);
}

test "quota pauses new archive creation before reserved capacity" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const spool_dir = try tmpSub(&tmp, "spool");
    defer alloc.free(spool_dir);

    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = spool_dir,
        .outbox = outbox.port(),
        .quota = .{ .capacity_bytes = 1000, .reserved_db_bytes = 400 },
    });
    defer spool.deinit();

    // Both streams reserve bytes against the same 600-byte allowance.
    try spool.append(.semantic_events, rec(test_ts, "first", .{ .integer = 1 }), 1);
    const large: [450]u8 = @splat('x');
    try testing.expectError(error.QuotaPressure, spool.appendRaw(.operations, test_day, &large, 2));
    try testing.expectError(error.QuotaPressure, spool.append(.semantic_events, rec(test_ts, "blocked", .null_value), 3));
    try testing.expectError(error.QuotaPressure, spool.appendRaw(.operations, test_day, "{}", 4));
    try testing.expectError(error.QuotaPressure, spool.seal(.semantic_events, test_day));
    try testing.expect(spool.quota.paused);
    try testing.expect(spool.quota.alerts >= 1);
    try testing.expectEqual(@as(u64, 0), outbox.jobs.items.len);
    try testing.expectEqual(@as(u64, 0), spool.quota.used_bytes);

    // No sealed file was created while paused.
    var dir = try std.Io.Dir.cwd().openDir(io, spool_dir, .{ .iterate = true });
    defer dir.close(io);
    var iter = dir.iterate();
    var jsonl: usize = 0;
    while (try iter.next(io)) |entry| {
        if (std.mem.endsWith(u8, entry.name, ".jsonl")) jsonl += 1;
    }
    try testing.expectEqual(@as(usize, 0), jsonl);
}

test "active byte cap rejects before mutation and a seal frees the allowance" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpSub(&tmp, "spool");
    defer alloc.free(root);
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = root,
        .outbox = outbox.port(),
        .max_active_bytes = 6,
    });
    defer spool.deinit();
    try spool.appendRaw(.operations, test_day, "{}", 1);
    try spool.appendRaw(.operations, test_day, "{}", 2);
    try testing.expectError(error.ActiveLimitExceeded, spool.appendRaw(.operations, test_day, "{}", 3));
    try testing.expectError(error.ActiveLimitExceeded, spool.append(.semantic_events, rec(test_ts, "full", .null_value), 4));
    var job = (try spool.seal(.operations, test_day)).?;
    defer job.deinit();
    try testing.expectEqual(@as(u64, 2), job.row_count);
    try testing.expectEqual(@as(u64, 6), job.byte_length);
    try spool.appendRaw(.operations, test_day, "{}", 5);
}

test "restart counts sealed bytes and quota resumes only after local capacity is reclaimed" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .numeric_telemetry);
    fixture.spool.deinit();
    defer fixture.job.deinit();
    const root = try tmpSub(&tmp, "spool");
    defer alloc.free(root);
    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = root,
        .outbox = outbox.port(),
        .quota = .{ .capacity_bytes = fixture.job.byte_length + 101, .reserved_db_bytes = 100 },
    });
    defer spool.deinit();
    try spool.recoverOrphans();
    try testing.expectEqual(fixture.job.byte_length, spool.quota.used_bytes);
    try testing.expectError(error.QuotaPressure, spool.append(.numeric_telemetry, rec(test_ts, "full", .null_value), 3));
    try spool.refreshQuota();
    try testing.expect(spool.quota.paused);
    spool.quota.capacity_bytes += 1024;
    try spool.refreshQuota();
    try testing.expect(!spool.quota.paused);
    spool.quota.capacity_bytes -= 1024;
    try testing.expectError(error.QuotaPressure, spool.append(.numeric_telemetry, rec(test_ts, "still full", .null_value), 3));
    try std.Io.Dir.cwd().deleteFile(io, fixture.job.spool_path);
    try spool.refreshQuota();
    try testing.expect(!spool.quota.paused);
    try spool.append(.numeric_telemetry, rec(test_ts, "fits", .null_value), 3);
    var job = (try spool.seal(.numeric_telemetry, test_day)).?;
    defer job.deinit();
    try testing.expectEqual(@as(u32, 2), job.part);
}

// ---------------------------------------------------------------------------
// Naming and publication tests
// ---------------------------------------------------------------------------

test "immutable object naming and digest validation" {
    const digest = schema.sha256("payload");
    const path = try archive.immutableObjectPath(alloc, .semantic_events, "2026-12-21", 1, &digest);
    defer alloc.free(path);
    try testing.expectEqualStrings("events/2026/12/21/part-0001-", path[0.."events/2026/12/21/part-0001-".len]);
    try testing.expect(std.mem.endsWith(u8, path, ".jsonl"));
    try testing.expect(std.mem.indexOf(u8, path, &digest) != null);

    try testing.expectError(error.InvalidDigest, archive.immutableObjectPath(alloc, .semantic_events, "2026-12-21", 1, "nothex"));
    try testing.expectError(error.InvalidDay, archive.immutableObjectPath(alloc, .semantic_events, "2026-13-21", 1, &digest));
    try testing.expectError(error.InvalidPart, archive.immutableObjectPath(alloc, .semantic_events, "2026-12-21", 0, &digest));

    const manifest = try archive.immutableManifestPath(alloc, .semantic_events, "2026-12-21", &digest);
    defer alloc.free(manifest);
    try testing.expect(std.mem.indexOf(u8, manifest, "events/2026/12/21/manifest-") != null);
}

fn sealedFixture(
    tmp: *testing.TmpDir,
    outbox: *FakeOutbox,
    stream: schema.Stream,
) !struct { spool: archive.Spool, job: archive.SealedJob } {
    const spool_dir = try tmpSub(tmp, "spool");
    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = spool_dir,
        .outbox = outbox.port(),
    });
    // Spool owns its own copy of the root directory path.
    alloc.free(spool_dir);
    errdefer spool.deinit();
    try spool.append(stream, rec(test_ts, "e1", .{ .integer = 41 }), 1);
    try spool.append(stream, rec(test_ts + 1000, "e2", .{ .integer = 42 }), 2);
    const job = (try spool.seal(stream, test_day)).?;
    return .{ .spool = spool, .job = job };
}

test "staged upload alone does not publish; commit registers the path" {
    var fake = FakeHub.init();
    defer fake.deinit();
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    var client = makeClient(&fake, &tokens, &mc, 64, 4);

    const data = try makePayload(200);
    defer alloc.free(data);
    var body = archive.BytesBody{ .data = data };
    var receipt = try client.putFile(fake.bucket, "events/test/part.jsonl", body.body());
    defer receipt.deinit(alloc);

    // CAS upload alone: path is not published.
    const before = try client.statFile(fake.bucket, "events/test/part.jsonl");
    try testing.expect(!before.exists);

    try testing.expectEqual(@as(u32, 4), receipt.chunks);
    const expected = schema.sha256(data);
    try testing.expectEqualStrings(&expected, &receipt.sha256_hex);

    _ = try client.commitPath(.{
        .bucket = fake.bucket,
        .path = "events/test/part.jsonl",
        .staging_id = receipt.staging_id,
        .size = receipt.size,
        .sha256_hex = receipt.sha256_hex,
    });

    const after = try client.statFile(fake.bucket, "events/test/part.jsonl");
    try testing.expect(after.exists);
    try testing.expectEqual(@as(u64, 200), after.size);
    try testing.expectEqualStrings(&expected, &after.sha256_hex.?);

    // Byte-identical download readback.
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(alloc);
    var sink = archive.ByteSink{
        .ptr = &buf,
        .write_fn = struct {
            fn write(ptr: *anyopaque, bytes: []const u8) anyerror!void {
                const target: *std.ArrayList(u8) = @ptrCast(@alignCast(ptr));
                try target.appendSlice(alloc, bytes);
            }
        }.write,
    };
    const got = try client.getFile(fake.bucket, "events/test/part.jsonl", &sink);
    try testing.expectEqualStrings(data, buf.items);
    try testing.expectEqual(@as(u64, 200), got.size);
    try testing.expectEqualStrings(&expected, &got.sha256_hex);
}

test "Hub rejects route traversal and injection before sending requests" {
    var fake = FakeHub.init();
    defer fake.deinit();
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    var client = makeClient(&fake, &tokens, &mc, 64, 1);
    const invalid = [_][]const u8{ "", ".", "..", "a/../b", "/a", "a/", "a//b", "a/./b", "%2e%2e", "x?y", "x\\y" };
    for (invalid) |path| try testing.expectError(error.PathInvalid, client.statFile("bkt", path));
    for (invalid) |bucket| try testing.expectError(error.PathInvalid, client.statFile(bucket, "file"));
    try testing.expectError(error.PathInvalid, client.commitPath(.{
        .bucket = "bkt",
        .path = "file",
        .staging_id = "id\",\"size\":0",
        .size = 1,
        .sha256_hex = schema.sha256("x"),
    }));
    try testing.expectEqual(@as(usize, 0), fake.tokens_seen.items.len);
    fake.invalid_staging_id = true;
    var bytes = archive.BytesBody{ .data = "x" };
    try testing.expectError(error.InvalidResponse, client.putFile("bkt", "file", bytes.body()));
}

const StreamResponse = struct {
    mode: enum { negative, oversized, retry, interrupted },
    attempts: usize = 0,
    received: usize = 0,
    const block: [4096]u8 = @splat('a');

    fn send(ptr: *anyopaque, _: *const archive.Request, sink: *archive.ByteSink) anyerror!archive.Response {
        const self: *StreamResponse = @ptrCast(@alignCast(ptr));
        self.attempts += 1;
        if (self.mode == .retry and self.attempts == 1) {
            sink.beginResponse(503);
            for (0..64) |_| try sink.write(&block);
            return .{ .status = 503 };
        }
        sink.beginResponse(200);
        switch (self.mode) {
            .negative => try sink.write("{\"size\":-1}"),
            .oversized => {
                try sink.write("{\"size\":1,\"padding\":\"");
                for (0..64) |_| try sink.write(&block);
                try sink.write("\"}");
            },
            .retry, .interrupted => {
                for (0..64) |i| {
                    try sink.write(&block);
                    if (self.received != (i + 1) * block.len) return error.NotStreaming;
                    if (self.mode == .interrupted) return error.Interrupted;
                }
            },
        }
        return .{ .status = 200 };
    }

    fn receive(ptr: *anyopaque, bytes: []const u8) anyerror!void {
        const self: *StreamResponse = @ptrCast(@alignCast(ptr));
        self.received += bytes.len;
    }
};

test "Hub bounds control JSON, rejects negative sizes and streams only successful bodies without replay" {
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    var response = StreamResponse{ .mode = .negative };
    var client = archive.HubClient{
        .allocator = alloc,
        .transport = .{ .ptr = &response, .send_fn = StreamResponse.send },
        .base_url = "https://fake.local",
        .bucket = "bkt",
        .tokens = tokens.iface(),
        .clock = mc.iface(),
    };
    try testing.expectError(error.InvalidResponse, client.statFile("bkt", "file"));
    response = .{ .mode = .oversized };
    try testing.expectError(error.InvalidResponse, client.statFile("bkt", "file"));
    response = .{ .mode = .retry };
    var sink = archive.ByteSink{ .ptr = &response, .write_fn = StreamResponse.receive };
    const result = try client.getFile("bkt", "file", &sink);
    try testing.expectEqual(@as(u64, 64 * 4096), result.size);
    try testing.expectEqual(result.size, response.received);
    response = .{ .mode = .interrupted };
    try testing.expectError(error.Retryable, client.getFile("bkt", "file", &sink));
    try testing.expectEqual(@as(usize, 1), response.attempts);
    try testing.expectEqual(@as(usize, 4096), response.received);
}

test "interrupted upload resumes idempotently and finishes byte-identical" {
    // Partial chunk: the confirmed suffix resumes at the exact positive offset.
    {
        var fake = FakeHub.init();
        defer fake.deinit();
        fake.interrupt_put = 2;
        fake.interrupt_bytes = 10;
        fake.interrupt_mode = .status_503;
        var tokens = FakeTokens{};
        var mc = archive.ManualClock{};
        var client = makeClient(&fake, &tokens, &mc, 64, 4);

        const data = try makePayload(200);
        defer alloc.free(data);
        var body = archive.BytesBody{ .data = data };
        var receipt = try client.putFile(fake.bucket, "p.jsonl", body.body());
        defer receipt.deinit(alloc);
        try testing.expectEqual(@as(u32, 4), receipt.chunks);
        try testing.expect(fake.put_count >= 5);
        try testing.expectEqual(@as(?u64, 74), fake.first_retry_offset);
        try testing.expectEqual(@as(u64, 10), receipt.resumed_bytes);
        try testing.expectEqual(@as(usize, 0), mc.sleep_count);
        _ = try client.commitPath(.{
            .bucket = fake.bucket,
            .path = "p.jsonl",
            .staging_id = receipt.staging_id,
            .size = receipt.size,
            .sha256_hex = receipt.sha256_hex,
        });
        try testing.expectEqualStrings(data, fake.objectPath(fake.bucket, "p.jsonl").?);
    }
    // Transport drop: client retries the same offset idempotently.
    {
        var fake = FakeHub.init();
        defer fake.deinit();
        fake.interrupt_put = 2;
        fake.interrupt_bytes = 10;
        fake.interrupt_mode = .transport_drop;
        var tokens = FakeTokens{};
        var mc = archive.ManualClock{};
        var client = makeClient(&fake, &tokens, &mc, 64, 4);

        const data = try makePayload(200);
        defer alloc.free(data);
        var body = archive.BytesBody{ .data = data };
        var receipt = try client.putFile(fake.bucket, "p.jsonl", body.body());
        defer receipt.deinit(alloc);
        _ = try client.commitPath(.{
            .bucket = fake.bucket,
            .path = "p.jsonl",
            .staging_id = receipt.staging_id,
            .size = receipt.size,
            .sha256_hex = receipt.sha256_hex,
        });
        try testing.expectEqualStrings(data, fake.objectPath(fake.bucket, "p.jsonl").?);
    }
    // Fully accepted chunk with lost response: client resumes without resend.
    {
        var fake = FakeHub.init();
        defer fake.deinit();
        fake.interrupt_put = 1;
        fake.interrupt_bytes = 64;
        fake.interrupt_mode = .status_503;
        var tokens = FakeTokens{};
        var mc = archive.ManualClock{};
        var client = makeClient(&fake, &tokens, &mc, 64, 4);

        const data = try makePayload(200);
        defer alloc.free(data);
        var body = archive.BytesBody{ .data = data };
        var receipt = try client.putFile(fake.bucket, "p.jsonl", body.body());
        defer receipt.deinit(alloc);
        try testing.expectEqual(@as(u64, 64), receipt.resumed_bytes);
        _ = try client.commitPath(.{
            .bucket = fake.bucket,
            .path = "p.jsonl",
            .staging_id = receipt.staging_id,
            .size = receipt.size,
            .sha256_hex = receipt.sha256_hex,
        });
        try testing.expectEqualStrings(data, fake.objectPath(fake.bucket, "p.jsonl").?);
    }
}

test "single-attempt upload resumes the acknowledged suffix on the same session after token renewal" {
    var fake = FakeHub.init();
    defer fake.deinit();
    fake.reject_token = "token-1";
    fake.interrupt_put = 2;
    fake.interrupt_bytes = 17;
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    var client = makeClient(&fake, &tokens, &mc, 64, 1);
    const data = try makePayload(64);
    defer alloc.free(data);
    var body = archive.BytesBody{ .data = data };
    var receipt = try client.putFile(fake.bucket, "suffix.jsonl", body.body());
    defer receipt.deinit(alloc);
    try testing.expectEqual(@as(u32, 1), fake.upload_seq);
    try testing.expectEqual(@as(u32, 3), fake.put_count);
    try testing.expectEqual(@as(?u64, 17), fake.first_retry_offset);
    try testing.expectEqual(@as(u64, 17), receipt.resumed_bytes);
    try testing.expectEqual(@as(u32, 1), receipt.token_renewals);
    try testing.expectEqual(@as(usize, 0), mc.sleep_count);
    _ = try client.commitPath(.{
        .bucket = fake.bucket,
        .path = "suffix.jsonl",
        .staging_id = receipt.staging_id,
        .size = receipt.size,
        .sha256_hex = receipt.sha256_hex,
    });
    try testing.expectEqualSlices(u8, data, fake.objectPath(fake.bucket, "suffix.jsonl").?);
}

test "single-attempt upload yields on stalled or excessive partial acknowledgements" {
    const data = try makePayload(64);
    defer alloc.free(data);
    for ([_]u64{ 0, 1 }) |progress| {
        var fake = FakeHub.init();
        defer fake.deinit();
        fake.interrupt_put = 1;
        fake.interrupt_count = 64;
        fake.interrupt_bytes = progress;
        var tokens = FakeTokens{};
        var mc = archive.ManualClock{};
        var client = makeClient(&fake, &tokens, &mc, 64, 1);
        var body = archive.BytesBody{ .data = data };
        try testing.expectError(error.Retryable, client.putFile(fake.bucket, "stall.jsonl", body.body()));
        try testing.expectEqual(@as(usize, 0), mc.sleep_count);
        try testing.expectEqual(@as(u32, 1), fake.upload_seq);
        if (progress == 0) {
            try testing.expectEqual(@as(u32, 1), fake.put_count);
        } else {
            try testing.expect(fake.put_count > 1 and fake.put_count < data.len);
            try testing.expectEqualSlices(u8, data[0..fake.put_count], fake.upload_list.items[0].data.items);
        }
    }
}

test "token renewal mid-upload keeps the stream intact" {
    var fake = FakeHub.init();
    defer fake.deinit();
    fake.reject_token = "token-1";
    fake.reject_after_puts = 1; // First chunk succeeds, later chunks expire it.
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    var client = makeClient(&fake, &tokens, &mc, 64, 4);

    const data = try makePayload(200);
    defer alloc.free(data);
    var body = archive.BytesBody{ .data = data };
    var receipt = try client.putFile(fake.bucket, "p.jsonl", body.body());
    defer receipt.deinit(alloc);

    try testing.expectEqual(@as(u32, 1), receipt.token_renewals);
    try testing.expectEqual(@as(u32, 1), tokens.renewals);
    var saw_token2 = false;
    for (fake.tokens_seen.items) |t| {
        if (std.mem.eql(u8, t, "token-2")) saw_token2 = true;
    }
    try testing.expect(saw_token2);
    _ = try client.commitPath(.{
        .bucket = fake.bucket,
        .path = "p.jsonl",
        .staging_id = receipt.staging_id,
        .size = receipt.size,
        .sha256_hex = receipt.sha256_hex,
    });
    try testing.expectEqualStrings(data, fake.objectPath(fake.bucket, "p.jsonl").?);
}

test "client retries retryable statuses with exponential backoff" {
    var fake = FakeHub.init();
    defer fake.deinit();
    fake.fail_stat_503 = 2;
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    var client = makeClient(&fake, &tokens, &mc, 64, 4);

    const st = try client.statFile(fake.bucket, "missing.jsonl");
    try testing.expect(!st.exists);
    try testing.expectEqual(@as(usize, 2), mc.sleep_count);
    try testing.expectEqual(@as(u64, 250), mc.sleeps[0]);
    try testing.expectEqual(@as(u64, 500), mc.sleeps[1]);
}

fn publishOne(
    fake: *FakeHub,
    tokens: *FakeTokens,
    mc: *archive.ManualClock,
    outbox: *FakeOutbox,
    job: *const archive.SealedJob,
    destinations: []const archive.Destination,
    client_max_attempts: u32,
    verify: archive.VerificationMode,
) !archive.PublishReport {
    var client = makeClient(fake, tokens, mc, 64, client_max_attempts);
    const opts = archive.PublishOptions{
        .io = io,
        .destinations = destinations,
        .adapter = client.adapter(),
        .outbox = outbox.port(),
        .clock = mc.iface(),
        .verify = verify,
    };
    return archive.publishSeals(alloc, opts, &.{job.*});
}

test "publisher commits data before manifest and stores per-destination receipts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();

    var fake = FakeHub.init();
    defer fake.deinit();
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    const dests = [_]archive.Destination{.{ .name = "cold", .bucket = "bkt" }};

    var report = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 4, .checksum_or_readback);
    defer report.deinit();

    try testing.expectEqual(@as(usize, 1), report.items.len);
    const outcome = report.items[0];
    try testing.expect(outcome.ok);
    try testing.expect(outcome.error_name == null);
    try testing.expectEqual(@as(u32, 1), outcome.published_count);
    try testing.expectEqual(@as(?archive.VerifiedBy, .checksum), outcome.verified_by);

    // Manifest published last.
    try testing.expectEqual(@as(usize, 2), fake.commit_order.items.len);
    try testing.expectEqualStrings(outcome.manifest_path.?, fake.commit_order.items[1]);
    try testing.expect(std.mem.indexOf(u8, outcome.manifest_path.?, "manifest-") != null);
    try testing.expect(fake.objectPath(fake.bucket, outcome.manifest_path.?) != null);

    // Data object published with the immutable name.
    try testing.expectEqualStrings(outcome.object_path.?, fake.commit_order.items[0]);
    try testing.expect(std.mem.indexOf(u8, outcome.object_path.?, &fixture.job.sha256_hex) != null);

    // Separate receipt stored through the outbox.
    try testing.expectEqual(@as(usize, 1), outbox.receipts.items.len);
    try testing.expectEqualStrings("cold", outbox.receipts.items[0].dest);
    try testing.expect(std.mem.indexOf(u8, outbox.receipts.items[0].json, outcome.manifest_path.?) != null);
}

test "publisher verifies by readback when the server omits checksums" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();

    var fake = FakeHub.init();
    defer fake.deinit();
    fake.omit_stat_sha = true;
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    const dests = [_]archive.Destination{.{ .name = "cold", .bucket = "bkt" }};

    var report = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 4, .checksum_or_readback);
    defer report.deinit();
    try testing.expect(report.items[0].ok);
    try testing.expectEqual(@as(?archive.VerifiedBy, .readback), report.items[0].verified_by);
}

test "required readback checks both newly published and existing data and manifests" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();
    var fake = FakeHub.init();
    defer fake.deinit();
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    const dests = [_]archive.Destination{.{ .name = "cold", .bucket = "bkt" }};
    for (0..2) |_| {
        var report = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 1, .readback);
        defer report.deinit();
        try testing.expect(report.items[0].ok);
        try testing.expectEqual(@as(?archive.VerifiedBy, .readback), report.items[0].verified_by);
    }
    try testing.expectEqual(@as(usize, 4), fake.readbacks);
    fake.corrupt_readback = true;
    var corrupt = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 1, .readback);
    defer corrupt.deinit();
    try testing.expectEqualStrings("DigestConflict", corrupt.items[0].error_name.?);
    fake.omit_stat_sha = true;
    var missing = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 1, .checksum);
    defer missing.deinit();
    try testing.expectEqualStrings("VerificationUnavailable", missing.items[0].error_name.?);
    try testing.expectEqual(@as(usize, 5), fake.readbacks);
    try testing.expectEqual(@as(usize, 2), outbox.receipts.items.len);
}

test "corrupt manifest and receipt failure cannot acknowledge a destination" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();
    var fake = FakeHub.init();
    defer fake.deinit();
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    fake.corrupt_manifest = true;
    var corrupt = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &.{.{ .name = "a", .bucket = "a" }}, 1, .checksum);
    defer corrupt.deinit();
    try testing.expect(!corrupt.items[0].ok);
    try testing.expectEqualStrings("DigestConflict", corrupt.items[0].error_name.?);
    fake.corrupt_manifest = false;
    outbox.fail_receipt = true;
    const dests = [_]archive.Destination{.{ .name = "cold", .bucket = "bkt" }};
    var failed = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 1, .checksum);
    defer failed.deinit();
    try testing.expect(!failed.items[0].ok);
    try testing.expectEqualStrings("Retryable", failed.items[0].error_name.?);
    try testing.expectEqual(@as(usize, 0), outbox.receipts.items.len);
    outbox.fail_receipt = false;
    var retried = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 1, .checksum);
    defer retried.deinit();
    try testing.expect(retried.items[0].ok);
    try testing.expectEqual(@as(usize, 1), outbox.receipts.items.len);
    try testing.expectEqual(@as(usize, 4), fake.commit_order.items.len);
    try testing.expectError(error.OutboxUnavailable, (archive.OutboxPort{}).putReceipt("cold", "id", "{}"));
}

test "existing different digest is a conflict and never overwritten; receipts stay separate" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();

    var fake = FakeHub.init();
    defer fake.deinit();
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};

    // Pre-seed destination "a" with different content at the immutable path.
    const object_path = try archive.immutableObjectPath(
        alloc,
        .semantic_events,
        fixture.job.day_utc,
        fixture.job.part,
        &fixture.job.sha256_hex,
    );
    defer alloc.free(object_path);
    try fake.seedObject("ba", object_path, "different-content");

    const dests = [_]archive.Destination{
        .{ .name = "a", .bucket = "ba" },
        .{ .name = "b", .bucket = "bb" },
    };
    var report = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 4, .checksum_or_readback);
    defer report.deinit();

    try testing.expectEqual(@as(usize, 2), report.items.len);
    try testing.expect(!report.items[0].ok);
    try testing.expectEqualStrings("DigestConflict", report.items[0].error_name.?);
    try testing.expect(report.items[1].ok);
    try testing.expect(report.items[1].error_name == null);

    // Conflicting object untouched.
    try testing.expectEqualStrings("different-content", fake.objectPath("ba", object_path).?);

    // Only the successful destination stored a receipt.
    try testing.expectEqual(@as(usize, 1), outbox.receipts.items.len);
    try testing.expectEqualStrings("b", outbox.receipts.items[0].dest);

    // Unsynced local file preserved.
    const preserved = try std.Io.Dir.cwd().readFileAlloc(io, fixture.job.spool_path, alloc, .limited(1 << 20));
    defer alloc.free(preserved);
    try testing.expectEqual(fixture.job.byte_length, preserved.len);
}

test "publisher retries adapter failures with exponential backoff" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();

    var fake = FakeHub.init();
    defer fake.deinit();
    fake.fail_put_503 = 2;
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    const dests = [_]archive.Destination{.{ .name = "cold", .bucket = "bkt" }};

    // Client budget of one attempt forces the publisher-level retry loop.
    var report = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 1, .checksum_or_readback);
    defer report.deinit();
    try testing.expect(report.items[0].ok);
    try testing.expect(mc.sleep_count >= 2);
    try testing.expectEqual(@as(u64, 250), mc.sleeps[0]);
    try testing.expectEqual(@as(u64, 500), mc.sleeps[1]);
}

test "ten-year local purge issues zero remote deletes; owner delete is explicit only" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();

    var fake = FakeHub.init();
    defer fake.deinit();
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    const dests = [_]archive.Destination{.{ .name = "cold", .bucket = "bkt" }};
    var report = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &dests, 4, .checksum_or_readback);
    defer report.deinit();
    try testing.expect(report.items[0].ok);

    // Indefinite retention policy validates; expiry-like configs do not.
    try archive.RetentionPolicy.indefinitePolicy().validate();
    try testing.expect(!archive.RetentionPolicy.indefinitePolicy().allowsAutomaticRemoteDelete());
    try testing.expectError(error.RetentionNotIndefinite, (archive.RetentionPolicy{ .ttl_ms = 1 }).validate());
    try testing.expectError(error.RetentionNotIndefinite, (archive.RetentionPolicy{ .max_age_ms = 1 }).validate());
    try testing.expectError(error.RetentionNotIndefinite, (archive.RetentionPolicy{ .prune_remote = true }).validate());
    try testing.expectError(error.RetentionNotIndefinite, (archive.RetentionPolicy{ .sync_delete = true }).validate());

    // Advance ten years and purge local rows/files.
    mc.advance(3650 * 86_400_000);
    try std.Io.Dir.cwd().deleteFile(io, fixture.job.spool_path);
    try fixture.spool.recoverOrphans();

    // Zero remote deletes were issued by anything automatic.
    try testing.expectEqual(@as(u32, 0), fake.delete_count);
    try testing.expectEqual(@as(u32, 0), fake.method_counts[@intFromEnum(archive.Method.DELETE)]);
    // Remote object still present.
    try testing.expect(fake.objectPath(fake.bucket, report.items[0].object_path.?) != null);

    // Explicit owner deletion requires confirmation.
    var owner_client = makeClient(&fake, &tokens, &mc, 64, 1);
    try testing.expectError(
        error.OwnerConfirmationRequired,
        owner_client.ownerDeleteExplicit(report.items[0].object_path.?, .{}),
    );
    try testing.expectEqual(@as(u32, 0), fake.delete_count);
    try owner_client.ownerDeleteExplicit(
        report.items[0].object_path.?,
        .{ .confirmed = true, .owner = "owner-1", .reason = "operator decision" },
    );
    try testing.expectEqual(@as(u32, 1), fake.delete_count);
}

// ---------------------------------------------------------------------------
// Privacy tests
// ---------------------------------------------------------------------------

test "remote export defaults off with separate live and historical allowlists" {
    const off = archive.ExportConfig{};
    try testing.expect(!off.channelAllowedForLive(.measurement));
    try testing.expect(!off.channelAllowedForHistorical(.measurement));

    const live_only = archive.ExportConfig{
        .remote_export_enabled = true,
        .live_channels = &.{.measurement},
    };
    try testing.expect(live_only.channelAllowedForLive(.measurement));
    try testing.expect(!live_only.channelAllowedForHistorical(.measurement));

    const historical_only = archive.ExportConfig{
        .remote_export_enabled = true,
        .historical_channels = &.{.semantic_event},
    };
    try testing.expect(historical_only.channelAllowedForHistorical(.semantic_event));
    try testing.expect(!historical_only.channelAllowedForLive(.semantic_event));
    try testing.expect(!historical_only.channelAllowedForHistorical(.measurement));
}

test "sensitive channels are excluded by default even when allowlisted" {
    const sensitive = [_]schema.Channel{
        .credentials,
        .occupancy,
        .presence_schedule,
        .network_identifier,
        .image,
        .audio,
        .ai_transcript,
    };
    for (sensitive) |ch| {
        const cfg = archive.ExportConfig{
            .remote_export_enabled = true,
            .historical_channels = &.{ch},
            .live_channels = &.{ch},
        };
        try testing.expect(!cfg.channelAllowedForHistorical(ch));
        try testing.expect(!cfg.channelAllowedForLive(ch));

        const overridden = archive.ExportConfig{
            .remote_export_enabled = true,
            .historical_channels = &.{ch},
            .allow_sensitive_explicitly = true,
        };
        try testing.expect(overridden.channelAllowedForHistorical(ch));
    }

    // Ingest gate denies sensitive channels before they reach the spool.
    var gate = archive.IngestGate{ .config = .{
        .remote_export_enabled = true,
        .historical_channels = &.{.credentials},
    } };
    try testing.expectError(error.ChannelDenied, gate.check(.credentials));
    try testing.expectError(error.ChannelDenied, gate.check(.ai_transcript));
    gate.config.allow_sensitive_explicitly = true;
    try gate.check(.credentials);

    // Cold rows carry pseudonyms only.
    var buf: [512]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    try schema.writeRecord(&writer, rec(test_ts, "e1", .{ .integer = 1 }));
    const json = writer.buffered();
    try testing.expect(std.mem.indexOf(u8, json, "\"device_pseudonym\"") != null);
    try testing.expect(std.mem.indexOf(u8, json, "\"capability_pseudonym\"") != null);
    try testing.expect(std.mem.indexOf(u8, json, "\"device_id\"") == null);
    try testing.expect(std.mem.indexOf(u8, json, "\"name\"") == null);
}

test "private dataset projection is local-only, eligibility-checked and count-validated" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const spool_dir = try tmpSub(&tmp, "spool");
    const output_dir = try tmpSub(&tmp, "projection");
    defer alloc.free(spool_dir);
    defer alloc.free(output_dir);

    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();

    var registry = archive.DatasetRegistry.init();
    registry.export_config = .{ .remote_export_enabled = true, .historical_channels = &.{.semantic_event} };
    registry.configs[@intFromEnum(schema.Stream.semantic_events)] = .{
        .stream = .semantic_events,
        .enabled = true,
        .dataset_repo = "owner/home-semantic",
        .config_name = "semantic-v1",
        .source = .local_spool,
    };
    try registry.validate();

    // No arbitrary Bucket SQL or server-side copy sources.
    var bad_registry = archive.DatasetRegistry.init();
    bad_registry.configs[@intFromEnum(schema.Stream.semantic_events)] = .{
        .stream = .semantic_events,
        .enabled = true,
        .dataset_repo = "owner/home-semantic",
        .config_name = "semantic-v1",
        .source = .bucket_sql,
    };
    try testing.expectError(error.InvalidProjectionSource, bad_registry.validate());
    bad_registry.configs[@intFromEnum(schema.Stream.semantic_events)].source = .bucket_to_dataset_copy;
    try testing.expectError(error.InvalidProjectionSource, bad_registry.validate());

    var elig = FakeElig{ .allow = false };
    var projector = archive.DatasetProjector.init(alloc, io, registry, spool_dir, output_dir, elig.port());
    try testing.expectError(error.AccountNotEligible, projector.projectStream(.semantic_events));
    // Denied projection wrote nothing.
    try testing.expect(countFiles(output_dir) == 0);

    elig.allow = true;
    projector = archive.DatasetProjector.init(alloc, io, registry, spool_dir, output_dir, elig.port());
    try projector.projectStream(.semantic_events);

    const out_path = try std.fmt.allocPrint(alloc, "{s}/dataset_semantic_events_schema_v1.jsonl", .{output_dir});
    defer alloc.free(out_path);
    const projected = try std.Io.Dir.cwd().readFileAlloc(io, out_path, alloc, .limited(1 << 20));
    defer alloc.free(projected);
    var lines: usize = 0;
    var lit = std.mem.splitScalar(u8, projected, '\n');
    while (lit.next()) |line| {
        if (line.len > 0) lines += 1;
    }
    try testing.expectEqual(@as(usize, 2), lines);

    // Data Studio-style fixture query over the projection.
    const count = try archive.queryProjection(alloc, io, output_dir, .{ .stream = .semantic_events });
    try testing.expectEqual(@as(u64, 2), count.count);
    const filtered = try archive.queryProjection(alloc, io, output_dir, .{
        .stream = .semantic_events,
        .filter_quality = .stale,
    });
    try testing.expectEqual(@as(u64, 0), filtered.count);
    const summed = try archive.queryProjection(alloc, io, output_dir, .{
        .stream = .semantic_events,
        .metric = .sum_value,
    });
    try testing.expectEqual(@as(u64, 2), summed.count);
    try testing.expectEqual(@as(f64, 83), summed.sum);

    // A schema-incomplete row fails the projection with CountMismatch.
    try std.Io.Dir.cwd().createDirPath(io, spool_dir);
    const bad_path = try std.fmt.allocPrint(alloc, "{s}/semantic_events__{s}__part-0009.jsonl", .{ spool_dir, &test_day });
    defer alloc.free(bad_path);
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = bad_path,
        .data = "{\"schema_version\":1}\n",
    });
    var bad_projector = archive.DatasetProjector.init(alloc, io, registry, spool_dir, output_dir, elig.port());
    try testing.expectError(error.CountMismatch, bad_projector.projectStream(.semantic_events));
    try testing.expectEqual(@as(usize, 1), countFiles(output_dir));
    const retained = try std.Io.Dir.cwd().readFileAlloc(io, out_path, alloc, .limited(1 << 20));
    defer alloc.free(retained);
    try testing.expectEqualStrings(projected, retained);
}

test "projection rechecks historical channels, rejects extra and nested fields, and averages only numbers" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();
    const root = fixture.spool.config.root_dir;
    const output = try tmpSub(&tmp, "projection");
    defer alloc.free(output);
    try fixture.spool.append(.semantic_events, rec(test_ts, "ordinary", .{ .text = "event" }), 3);
    try fixture.spool.append(.semantic_events, rec(test_ts, "removed", .{ .text = "command_requested" }), 4);
    try fixture.spool.append(.semantic_events, rec(test_ts, "sensitive", .{ .text = "motion" }), 5);
    var next = (try fixture.spool.seal(.semantic_events, test_day)).?;
    defer next.deinit();
    var registry = archive.DatasetRegistry.init();
    registry.configs[@intFromEnum(schema.Stream.semantic_events)] = .{
        .stream = .semantic_events,
        .enabled = true,
        .dataset_repo = "owner/events",
        .config_name = "events",
    };
    var elig = FakeElig{};
    var projector = archive.DatasetProjector.init(alloc, io, registry, root, output, elig.port());
    try testing.expectError(error.ChannelDenied, projector.projectStream(.semantic_events));
    projector.registry.export_config = .{
        .remote_export_enabled = true,
        .live_channels = &.{.command},
        .historical_channels = &.{ .semantic_event, .occupancy },
    };
    try projector.projectStream(.semantic_events);
    const result = try archive.queryProjection(alloc, io, output, .{ .stream = .semantic_events, .metric = .avg_value });
    try testing.expectEqual(@as(u64, 3), result.count);
    try testing.expectEqual(@as(f64, 41.5), result.sum);
    const filename = try tmpSub(&tmp, "projection/dataset_semantic_events_schema_v1.jsonl");
    defer alloc.free(filename);
    const rows = try std.Io.Dir.cwd().readFileAlloc(io, filename, alloc, .limited(8192));
    defer alloc.free(rows);
    try testing.expect(std.mem.indexOf(u8, rows, "ordinary") != null);
    try testing.expect(std.mem.indexOf(u8, rows, "removed") == null);
    try testing.expect(std.mem.indexOf(u8, rows, "sensitive") == null);

    const prefix = "{\"schema_version\":1,\"event_id\":\"id\",\"ts_utc_ms\":1,\"device_pseudonym\":\"d\",\"capability_pseudonym\":\"c\",\"quality\":\"confirmed\",\"source\":\"driver\",\"unit\":\"\",\"correlation\":null,";
    for ([_][]const u8{
        prefix ++ "\"value\":1,\"token\":\"secret\"}\n",
        prefix ++ "\"value\":{\"credentials\":\"secret\"}}\n",
        prefix ++ "\"value\":0,\"value\":\"secret\"}\n",
    }) |bad| {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = next.spool_path, .data = bad });
        try testing.expectError(error.CountMismatch, projector.projectStream(.semantic_events));
        try testing.expectEqual(@as(usize, 1), countFiles(output));
    }
}

test "projection can exceed its memory budget and rewrites rows in the canonical schema order" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpSub(&tmp, "spool");
    defer alloc.free(root);
    const output = try tmpSub(&tmp, "projection");
    defer alloc.free(output);
    try tmp.dir.createDirPath(io, "spool");
    {
        const file = try tmp.dir.createFile(io, "spool/semantic_events__2023-11-14__part-0001.jsonl", .{});
        defer file.close(io);
        var buf: [4096]u8 = undefined;
        var writer = file.writer(io, &buf);
        for (0..2048) |_| try writer.interface.writeAll(
            "{ \"event_id\":\"id\",\"schema_version\":1,\"ts_utc_ms\":1,\"device_pseudonym\":\"d\",\"capability_pseudonym\":\"c\",\"quality\":\"confirmed\",\"source\":\"driver\",\"unit\":\"\",\"correlation\":null,\"value\":1}\n",
        );
        try writer.interface.flush();
    }
    var registry = archive.DatasetRegistry.init();
    registry.export_config = .{ .remote_export_enabled = true, .historical_channels = &.{.semantic_event} };
    registry.configs[@intFromEnum(schema.Stream.semantic_events)] = .{
        .stream = .semantic_events,
        .enabled = true,
        .dataset_repo = "owner/events",
        .config_name = "events",
    };
    var elig = FakeElig{};
    var memory: [192 * 1024]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&memory);
    var projector = archive.DatasetProjector.init(fba.allocator(), io, registry, root, output, elig.port());
    try projector.projectStream(.semantic_events);
    const result = try archive.queryProjection(alloc, io, output, .{ .stream = .semantic_events });
    try testing.expectEqual(@as(u64, 2048), result.count);
    const file = try tmp.dir.openFile(io, "projection/dataset_semantic_events_schema_v1.jsonl", .{});
    defer file.close(io);
    var buf: [512]u8 = undefined;
    var reader = file.reader(io, &buf);
    const first = (try reader.interface.takeDelimiter('\n')).?;
    try testing.expect(std.mem.startsWith(u8, first, "{\"schema_version\":1,\"event_id\":"));
}

fn countFiles(dir_path: []const u8) usize {
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch return 0;
    defer dir.close(io);
    var iter = dir.iterate();
    var n: usize = 0;
    while (iter.next(io) catch null) |_| n += 1;
    return n;
}

// ---------------------------------------------------------------------------
// Operations dataset tests
// ---------------------------------------------------------------------------

test "operations dataset is opt-in, groups hourly and remaps correlation IDs" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const spool_dir = try tmpSub(&tmp, "spool");
    defer alloc.free(spool_dir);

    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var spool = try archive.Spool.init(alloc, io, .{
        .root_dir = spool_dir,
        .outbox = outbox.port(),
    });
    defer spool.deinit();

    // Default OFF: nothing is observed or sealed.
    var disabled = try archive.OpsExporter.init(alloc, io, .{}, &spool);
    defer disabled.deinit();
    disabled.observe("core", "ipc_request", "ok", test_ts, 100);
    try testing.expect((try disabled.flushDay(test_day)) == null);
    try testing.expectEqual(@as(usize, 0), outbox.jobs.items.len);

    // Enabled: hourly summaries grouped by service/operation/outcome.
    var config = archive.OpsExportConfig{ .enabled = true };
    var exporter = try archive.OpsExporter.init(alloc, io, config, &spool);
    defer exporter.deinit();
    exporter.observe("core", "ipc_request", "ok", test_ts, 100);
    exporter.observe("core", "ipc_request", "ok", test_ts + 60_000, 200);
    exporter.observe("core", "ipc_request", "denied", test_ts, 50);
    exporter.observe("storage", "sqlite_transaction", "ok", test_ts + 3_600_000, 10);

    var job = (try exporter.flushDay(test_day)).?;
    defer job.deinit();
    try testing.expectEqual(@as(u64, 3), job.row_count);

    const data = try std.Io.Dir.cwd().readFileAlloc(io, job.spool_path, alloc, .limited(1 << 20));
    defer alloc.free(data);
    var lines = std.mem.splitScalar(u8, data, '\n');
    var ok_count: ?i64 = null;
    var ok_total: ?i64 = null;
    var ok_max: ?i64 = null;
    var denied_seen = false;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, alloc, line, .{});
        defer parsed.deinit();
        const obj = switch (parsed.value) {
            .object => |o| o,
            else => continue,
        };
        if (std.mem.eql(u8, obj.get("operation").?.string, "ipc_request")) {
            if (std.mem.eql(u8, obj.get("outcome").?.string, "ok")) {
                ok_count = obj.get("count").?.integer;
                ok_total = obj.get("total_duration_us").?.integer;
                ok_max = obj.get("max_duration_us").?.integer;
            }
            if (std.mem.eql(u8, obj.get("outcome").?.string, "denied")) denied_seen = true;
        }
        // Coarse bucket: hour-aligned, never an exact timestamp.
        const bucket = obj.get("bucket_start_utc_ms").?.integer;
        try testing.expectEqual(@as(i64, 0), @rem(bucket, 3_600_000));
    }
    try testing.expectEqual(@as(i64, 2), ok_count.?);
    try testing.expectEqual(@as(i64, 300), ok_total.?);
    try testing.expectEqual(@as(i64, 200), ok_max.?);
    try testing.expect(denied_seen);

    // Sampled trace rows require the extra switch and never leak raw IDs.
    config.include_sampled_traces = true;
    config.export_salt = @splat(0xAA);
    var sampled_exporter = try archive.OpsExporter.init(alloc, io, config, &spool);
    defer sampled_exporter.deinit();
    const trace_id: [16]u8 = @splat(0xBB);
    const trace_rec: home.trace.Record = .{
        .ts_utc_ms = test_ts + 120_000,
        .trace_id = trace_id,
        .service = .core,
        .operation = .archive_job,
        .outcome = .ok,
        .duration_us = 42,
    };
    sampled_exporter.observeTrace(.{
        .ts_utc_ms = trace_rec.ts_utc_ms,
        .trace_id = trace_rec.trace_id,
        .service = @tagName(trace_rec.service),
        .operation = @tagName(trace_rec.operation),
        .outcome = @tagName(trace_rec.outcome),
        .error_code = if (trace_rec.error_code) |code| @tagName(code) else null,
        .duration_us = trace_rec.duration_us,
    });
    var sampled_job = (try sampled_exporter.flushDay(test_day)).?;
    defer sampled_job.deinit();
    const sampled_data = try std.Io.Dir.cwd().readFileAlloc(io, sampled_job.spool_path, alloc, .limited(1 << 20));
    defer alloc.free(sampled_data);
    // Raw trace ID bytes must never appear.
    const raw_hex = std.fmt.bytesToHex(trace_id, .lower);
    try testing.expect(std.mem.indexOf(u8, sampled_data, &raw_hex) == null);
    try testing.expect(std.mem.indexOf(u8, sampled_data, "\"kind\":\"trace\"") != null);

    // Correlation remap: stable within an export salt, different across salts.
    const salt_a: [16]u8 = @splat(0x11);
    const salt_b: [16]u8 = @splat(0x22);
    const id_a1 = try archive.remapTraceId(&trace_id, salt_a, alloc);
    defer alloc.free(id_a1);
    const id_a2 = try archive.remapTraceId(&trace_id, salt_a, alloc);
    defer alloc.free(id_a2);
    const id_b = try archive.remapTraceId(&trace_id, salt_b, alloc);
    defer alloc.free(id_b);
    try testing.expectEqualStrings(id_a1, id_a2);
    try testing.expect(!std.mem.eql(u8, id_a1, id_b));
}

test "operations denial does not delay the main archive" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    // Main spool with a healthy outbox.
    const main_dir = try tmpSub(&tmp, "main-spool");
    defer alloc.free(main_dir);
    var main_outbox = FakeOutbox{};
    defer main_outbox.deinit();
    var main_spool = try archive.Spool.init(alloc, io, .{
        .root_dir = main_dir,
        .outbox = main_outbox.port(),
    });
    defer main_spool.deinit();
    try main_spool.append(.semantic_events, rec(test_ts, "e1", .{ .integer = 1 }), 1);
    var main_job = (try main_spool.seal(.semantic_events, test_day)).?;
    defer main_job.deinit();

    // Ops spool whose outbox denies writes.
    const ops_dir = try tmpSub(&tmp, "ops-spool");
    defer alloc.free(ops_dir);
    var ops_outbox = FakeOutbox{ .fail_stream = "operations" };
    defer ops_outbox.deinit();
    var ops_spool = try archive.Spool.init(alloc, io, .{
        .root_dir = ops_dir,
        .outbox = ops_outbox.port(),
    });
    defer ops_spool.deinit();

    var mc = archive.ManualClock{};
    var ops_exporter = try archive.OpsExporter.init(alloc, io, .{ .enabled = true }, &ops_spool);
    defer ops_exporter.deinit();
    ops_exporter.observe("core", "ipc_request", "ok", test_ts, 100);

    // Ops flush fails loudly but stays contained.
    try testing.expectError(error.OutboxDown, ops_exporter.flushDay(test_day));
    try testing.expectError(error.OutboxDown, ops_exporter.flushDay(test_day));
    ops_outbox.fail_stream = null;
    var ops_job = (try ops_exporter.flushDay(test_day)).?;
    defer ops_job.deinit();
    try testing.expectEqual(@as(u64, 1), ops_job.row_count);
    try testing.expect((try ops_exporter.flushDay(test_day)) == null);
    try testing.expectEqual(@as(usize, 1), ops_outbox.jobs.items.len);

    // The main archive publishes normally afterwards.
    var fake = FakeHub.init();
    defer fake.deinit();
    var tokens = FakeTokens{};
    var report = try publishOne(&fake, &tokens, &mc, &main_outbox, &main_job,
        &.{.{ .name = "cold", .bucket = "bkt" }}, 4, .checksum_or_readback);
    defer report.deinit();
    try testing.expect(report.items[0].ok);
    try testing.expectEqual(@as(usize, 1), main_outbox.receipts.items.len);
}

test "publisher reports a retryable receipt construction failure after manifest verification" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var fixture = try sealedFixture(&tmp, &outbox, .semantic_events);
    defer fixture.spool.deinit();
    defer fixture.job.deinit();
    var fake = FakeHub.init();
    defer fake.deinit();
    var tokens = FakeTokens{};
    var mc = archive.ManualClock{};
    const destinations = [_]archive.Destination{.{ .name = "cold", .bucket = "bkt" }};
    var initial = try publishOne(&fake, &tokens, &mc, &outbox, &fixture.job, &destinations, 1, .checksum);
    defer initial.deinit();
    try testing.expect(initial.items[0].ok);

    // Fail the publisher allocator at the verified-manifest boundary, not
    // after a hardcoded allocation count. The transport has its own allocator.
    const Fault = struct {
        hub: *FakeHub,
        allocator: testing.FailingAllocator,

        fn send(ptr: *anyopaque, req: *const archive.Request, sink: *archive.ByteSink) anyerror!archive.Response {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            const response = try self.hub.handle(req, sink);
            if (response.status == 200 and std.mem.endsWith(u8, req.url, ".json/stat"))
                self.allocator.fail_index = self.allocator.alloc_index;
            return response;
        }
    };
    var fault = Fault{ .hub = &fake, .allocator = .init(alloc, .{}) };
    var client = makeClient(&fake, &tokens, &mc, 64, 1);
    client.transport = .{ .ptr = &fault, .send_fn = Fault.send };
    try testing.expectError(error.Retryable, archive.publishSeals(fault.allocator.allocator(), .{
        .io = io,
        .destinations = &destinations,
        .adapter = client.adapter(),
        .outbox = outbox.port(),
        .verify = .checksum,
    }, &.{fixture.job}));
    try testing.expectEqual(@as(usize, 1), outbox.receipts.items.len);
}

test "oversized records and a partial operations append do not leave a prefix on retry" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpSub(&tmp, "ops");
    defer alloc.free(root);
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var spool = try archive.Spool.init(alloc, io, .{ .root_dir = root, .outbox = outbox.port(), .max_active_bytes = 256 });
    defer spool.deinit();
    const oversized: [schema.max_record_bytes + 1]u8 = @splat('x');
    try testing.expectError(error.RecordTooLarge, spool.append(.semantic_events, rec(test_ts, "event", .{ .text = &oversized }), 1));
    try testing.expect((try spool.seal(.semantic_events, test_day)) == null);
    var exporter = try archive.OpsExporter.init(alloc, io, .{ .enabled = true }, &spool);
    defer exporter.deinit();
    exporter.observe("core", "validation", "ok", test_ts, 60);
    exporter.observe("core", "validation", "denied", test_ts, 5);
    try testing.expectError(error.ActiveLimitExceeded, exporter.flushDay(test_day));
    spool.config.max_active_bytes = 1024;
    var job = (try exporter.flushDay(test_day)).?;
    defer job.deinit();
    try testing.expectEqual(@as(u64, 2), job.row_count);
    try testing.expect((try exporter.flushDay(test_day)) == null);
}

test "operations retry seals a snapshot once and keeps later counts and daily trace salts independent" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpSub(&tmp, "ops");
    defer alloc.free(root);
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var hook = StepRecorder{ .fail_at = .before_rename };
    var spool = try archive.Spool.init(alloc, io, .{ .root_dir = root, .outbox = outbox.port(), .hook = hook.hook() });
    defer spool.deinit();
    var exporter = try archive.OpsExporter.init(alloc, io, .{
        .enabled = true,
        .include_sampled_traces = true,
        .export_salt = @splat(1),
    }, &spool);
    defer exporter.deinit();
    var sample = archive.TraceSample{
        .ts_utc_ms = test_ts,
        .trace_id = @splat(2),
        .service = "core",
        .operation = "archive_job",
        .outcome = "ok",
        .duration_us = 15,
    };
    exporter.observeTrace(sample);
    const first_id = try alloc.dupe(u8, exporter.aggregator.sampled.items[0].correlation_id);
    defer alloc.free(first_id);
    try testing.expectError(error.InjectedFailure, exporter.flushDay(test_day));
    exporter.observe("core", "archive_job", "ok", test_ts, 5);
    sample.ts_utc_ms += 86_400_000;
    exporter.observeTrace(sample);
    hook.fail_at = null;
    var retried = (try exporter.flushDay(test_day)).?;
    defer retried.deinit();
    try testing.expectEqual(@as(u64, 2), retried.row_count);
    var late = (try exporter.flushDay(test_day)).?;
    defer late.deinit();
    try testing.expectEqual(@as(u64, 1), late.row_count);
    const late_bytes = try std.Io.Dir.cwd().readFileAlloc(io, late.spool_path, alloc, .limited(2048));
    defer alloc.free(late_bytes);
    try testing.expect(std.mem.indexOf(u8, late_bytes, "\"count\":1,\"total_duration_us\":5") != null);
    var tomorrow = (try exporter.flushDay(schema.utcDayString(sample.ts_utc_ms))).?;
    defer tomorrow.deinit();
    const next = try std.Io.Dir.cwd().readFileAlloc(io, tomorrow.spool_path, alloc, .limited(2048));
    defer alloc.free(next);
    try testing.expect(std.mem.indexOf(u8, next, "\"correlation_id\"") != null);
    try testing.expect(std.mem.indexOf(u8, next, first_id) == null);
}

test "operations retain owned samples, flush only the chosen day and cap summary cardinality" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpSub(&tmp, "ops");
    defer alloc.free(root);
    var outbox = FakeOutbox{};
    defer outbox.deinit();
    var spool = try archive.Spool.init(alloc, io, .{ .root_dir = root, .outbox = outbox.port() });
    defer spool.deinit();
    var exporter = try archive.OpsExporter.init(alloc, io, .{ .enabled = true, .include_sampled_traces = true }, &spool);
    defer exporter.deinit();
    var service = "core".*;
    var operation = "archive_job".*;
    var outcome = "error".*;
    var code = "unavailable".*;
    exporter.observeTrace(.{
        .ts_utc_ms = test_ts,
        .trace_id = @splat(1),
        .service = &service,
        .operation = &operation,
        .outcome = &outcome,
        .error_code = &code,
        .duration_us = 42,
    });
    @memset(&service, 'x');
    @memset(&operation, 'x');
    @memset(&outcome, 'x');
    @memset(&code, 'x');
    const tomorrow = test_ts + 86_400_000;
    exporter.observe("storage", "sqlite_transaction", "ok", tomorrow, 10);
    var job = (try exporter.flushDay(test_day)).?;
    defer job.deinit();
    const data = try std.Io.Dir.cwd().readFileAlloc(io, job.spool_path, alloc, .limited(4096));
    defer alloc.free(data);
    try testing.expect(std.mem.indexOf(u8, data, "\"service\":\"core\",\"operation\":\"archive_job\",\"outcome\":\"error\",\"error_code\":\"unavailable\"") != null);
    try testing.expectEqual(@as(u64, 2), job.row_count);
    var next = (try exporter.flushDay(schema.utcDayString(tomorrow))).?;
    defer next.deinit();
    try testing.expectEqual(@as(u64, 1), next.row_count);
    try testing.expectEqual(@as(usize, 0), exporter.aggregator.summaries.count());

    for (0..archive.ops.max_summary_rows + 5) |i| {
        var label: [32]u8 = undefined;
        exporter.observe("core", try std.fmt.bufPrint(&label, "op_{d}", .{i}), "ok", test_ts, 1);
    }
    try testing.expectEqual(@as(usize, archive.ops.max_summary_rows), exporter.aggregator.summaries.count());
    try testing.expectEqual(@as(u64, 5), exporter.aggregator.summaries_dropped);
}

// ---------------------------------------------------------------------------
// Backup helper contract
// ---------------------------------------------------------------------------

test "backup encryption helper enforces its command and offline-key contract" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const source = try tmpSub(&tmp, "backup-source.bin");
    defer alloc.free(source);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = source, .data = "plain-backup" });
    const dest = try std.fmt.allocPrint(alloc, "{s}.age", .{source});
    defer alloc.free(dest);
    const identity = try tmpSub(&tmp, "offline-key.txt");
    defer alloc.free(identity);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = identity, .data = "offline" });
    const restore = try tmpSub(&tmp, "restored.bin");
    defer alloc.free(restore);

    var exec = FakeExec{};
    const recipient = "age1recipientexample";

    // Missing recipient fails closed.
    const no_recipient = archive.BackupConfig{};
    try testing.expectError(error.RecipientRequired, archive.encryptBackup(alloc, io, no_recipient, source, dest, exec.iface()));

    // Same source and destination fails.
    const same = archive.BackupConfig{ .recipient = recipient };
    try testing.expectError(error.SamePath, archive.encryptBackup(alloc, io, same, source, source, exec.iface()));

    // Successful encryption invokes the established tool contract.
    const analytics = try tmpSub(&tmp, "analytics");
    defer alloc.free(analytics);
    try tmp.dir.createDirPath(io, "analytics/exports");
    const config = archive.BackupConfig{ .recipient = recipient, .analytics_roots = &.{analytics} };
    try testing.expectError(error.AnalyticsRootsRequired, archive.encryptBackup(alloc, io, same, source, dest, exec.iface()));
    try tmp.dir.symLink(io, "analytics/exports", "alias", .{ .is_directory = true });
    const forbidden = try tmpSub(&tmp, "alias/backup.age");
    defer alloc.free(forbidden);
    try testing.expectError(error.AnalyticsDestination, archive.encryptBackup(alloc, io, config, source, forbidden, exec.iface()));
    try testing.expectEqual(@as(u32, 0), exec.calls);
    const receipt = try archive.encryptBackup(alloc, io, config, source, dest, exec.iface());
    try testing.expectEqualStrings(dest, receipt.output_path);
    try testing.expectEqualStrings("age", exec.last_program);
    try testing.expectEqual(@as(usize, 5), exec.last_arg_count);
    try testing.expectEqualStrings("-r", exec.last_args[0]);
    try testing.expectEqualStrings(recipient, exec.last_args[1]);
    try testing.expectEqualStrings("-o", exec.last_args[2]);
    try testing.expect(!std.mem.eql(u8, dest, exec.last_args[3]));
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(io, exec.last_args[3], .{}));
    try testing.expectEqualStrings(source, exec.last_args[4]);
    const encrypted = try std.Io.Dir.cwd().readFileAlloc(io, dest, alloc, .limited(1024));
    defer alloc.free(encrypted);
    try testing.expectEqualStrings("encrypted-bytes", encrypted);

    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = dest, .data = "previous-backup" });
    exec.fail_after_write = true;
    try testing.expectError(error.ToolFailed, archive.encryptBackup(alloc, io, config, source, dest, exec.iface()));
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(io, exec.last_args[3], .{}));
    exec.fail_after_write = false;
    exec.empty_output = true;
    try testing.expectError(error.EncryptFailed, archive.encryptBackup(alloc, io, config, source, dest, exec.iface()));
    exec.empty_output = false;
    const previous = try std.Io.Dir.cwd().readFileAlloc(io, dest, alloc, .limited(1024));
    defer alloc.free(previous);
    try testing.expectEqualStrings("previous-backup", previous);

    // Decryption requires an existing offline identity file.
    try testing.expectError(error.IdentityRequired, archive.decryptBackup(alloc, io, .{}, dest, restore, exec.iface()));
    const missing_id = archive.BackupConfig{ .identity_file = "/nonexistent/offline-key" };
    try testing.expectError(error.IdentityFileNotFound, archive.decryptBackup(alloc, io, missing_id, dest, restore, exec.iface()));
    const good_id = archive.BackupConfig{ .identity_file = identity };
    try archive.decryptBackup(alloc, io, good_id, dest, restore, exec.iface());
    try testing.expectEqual(@as(usize, 6), exec.last_arg_count);
    try testing.expectEqualStrings("-d", exec.last_args[0]);
    try testing.expectEqualStrings("-i", exec.last_args[1]);
    try testing.expectEqualStrings(identity, exec.last_args[2]);
    try testing.expectEqualStrings("-o", exec.last_args[3]);
    try testing.expectEqualStrings(restore, exec.last_args[4]);
    try testing.expectEqualStrings(dest, exec.last_args[5]);

    // The offline-key contract is documented and non-empty.
    try testing.expect(archive.OfflineKeyContract.description.len > 0);
}
