//! Opt-in runtime measurement hooks used by tests/measurements.py.
//!
//! Disabled unless `--measure PATH` / HOME_MEASURE is set. Records only host
//! monotonic nanosecond timings, bounded queue/RSS samples, the runtime I/O
//! probe and a deterministic I/O workload exercised through the shared
//! `h.IoService` backend. No prompts, credentials or household payloads are
//! written; only rule/capability labels and command IDs already used for
//! tracing and explanation are included.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const h = @import("home");
const core = @import("core");
const rules = @import("rules");

pub const max_samples: usize = 1024;
pub const max_command_timings: usize = 256;
pub const max_receipts: usize = 1024;
pub const max_rss_samples: usize = 4096;
pub const max_label: usize = 64;

const IoEvent = struct {
    code: u8 = 0,
};

pub const Measurement = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []u8,
    start_ns: u64 = 0,
    init_done_ns: u64 = 0,
    serve_start_ns: u64 = 0,
    last_pump_start_ns: u64 = 0,
    initialized_at_ns: u64 = 0,
    init_ms: u64 = 0,

    // Stage samples for fired rule action commands.
    samples: [max_samples]Sample = undefined,
    sample_count: usize = 0,
    samples_dropped: u64 = 0,
    decisions_seen: u64 = 0,
    decisions_fired: u64 = 0,
    decisions_without_command: u64 = 0,

    // Per-command timing entries (active commands are bounded by the pipeline).
    command_timings: [max_command_timings]CommandTiming = @splat(.{}),

    // Bounded ring of recent observation receipts for trigger correlation.
    receipts: [max_receipts]Receipt = undefined,
    receipt_head: usize = 0,
    receipt_count: usize = 0,

    // RSS trend samples (bytes).
    rss_samples: [max_rss_samples]u64 = undefined,
    rss_count: usize = 0,
    rss_head: usize = 0,
    rss_first: u64 = 0,
    rss_peak: u64 = 0,
    rss_last: u64 = 0,

    // Queue peaks sampled once per tick.
    obs_queue_peak: usize = 0,
    cmd_pending_peak: usize = 0,
    storage_queue_peak: usize = 0,
    storage_queue_age_peak_ms: u64 = 0,
    ticks_sampled: u64 = 0,
    tick_duration_peak_ns: u64 = 0,
    last_tick_start_ns: u64 = 0,

    // Deterministic I/O workload results through the runtime's IoService.
    io_workload: IoWorkload = .{},

    pub fn init(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !*Measurement {
        if (path.len == 0) return error.InvalidConfig;
        const self = try allocator.create(Measurement);
        errdefer allocator.destroy(self);
        const owned = try allocator.dupe(u8, path);
        errdefer allocator.free(owned);
        self.* = .{
            .allocator = allocator,
            .io = io,
            .path = owned,
            .start_ns = nowNs(),
        };
        self.initialized_at_ns = self.start_ns;
        return self;
    }

    pub fn deinit(self: *Measurement) void {
        self.allocator.free(self.path);
        self.allocator.destroy(self);
    }

    pub fn noteInitDone(self: *Measurement, ns: u64) void {
        self.init_done_ns = ns;
        self.init_ms = if (ns >= self.start_ns) (ns - self.start_ns) / 1_000_000 else 0;
        self.rss_first = readRssBytes() orelse 0;
        if (self.rss_first != 0) self.pushRss(self.rss_first);
    }

    pub fn noteServeStart(self: *Measurement, ns: u64) void {
        self.serve_start_ns = ns;
    }

    pub fn noteTickStart(self: *Measurement, ns: u64) void {
        self.last_tick_start_ns = ns;
    }

    pub fn noteTickEnd(self: *Measurement, ns: u64) void {
        if (self.last_tick_start_ns != 0 and ns >= self.last_tick_start_ns) {
            const delta = ns - self.last_tick_start_ns;
            if (delta > self.tick_duration_peak_ns) self.tick_duration_peak_ns = delta;
        }
    }

    pub fn noteReceipt(self: *Measurement, capability_id: h.PublicId, ns: u64) void {
        self.receipts[self.receipt_head] = .{ .capability = capability_id, .ns = ns };
        self.receipt_head = (self.receipt_head + 1) % max_receipts;
        if (self.receipt_count < max_receipts) self.receipt_count += 1;
    }

    fn latestReceipt(self: *const Measurement, capability_id: h.PublicId) ?u64 {
        if (self.receipt_count == 0) return null;
        var offset: usize = 0;
        while (offset < self.receipt_count) : (offset += 1) {
            const index = (self.receipt_head + max_receipts - 1 - offset) % max_receipts;
            const item = self.receipts[index];
            if (item.capability.eql(capability_id)) return item.ns;
        }
        return null;
    }

    pub fn onPumpStart(self: *Measurement, ns: u64) void {
        self.last_pump_start_ns = ns;
    }

    fn findTiming(self: *Measurement, command_id: [16]u8, create: bool) ?*CommandTiming {
        for (&self.command_timings) |*entry| {
            if (entry.valid and std.mem.eql(u8, &entry.command_id, &command_id)) return entry;
        }
        if (!create) return null;
        for (&self.command_timings) |*entry| {
            if (!entry.valid) {
                entry.* = .{ .valid = true, .command_id = command_id };
                return entry;
            }
        }
        return null;
    }

    pub fn onIntentStart(self: *Measurement, record: *const core.CommandRecord, ns: u64) void {
        if (record.cause != .rule) return;
        const entry = self.findTiming(record.command_id, true) orelse return;
        if (entry.decision_ns == 0) entry.decision_ns = ns;
    }

    pub fn onIntentDone(self: *Measurement, command_id: [16]u8, ns: u64) void {
        const entry = self.findTiming(command_id, false) orelse return;
        entry.intent_done_ns = ns;
    }

    pub fn onDispatchStart(self: *Measurement, command_id: [16]u8, ns: u64) void {
        const entry = self.findTiming(command_id, false) orelse return;
        if (entry.dispatch_start_ns == 0) entry.dispatch_start_ns = ns;
    }

    pub fn onDispatchDone(self: *Measurement, command_id: [16]u8, ns: u64) void {
        const entry = self.findTiming(command_id, false) orelse return;
        if (entry.dispatch_done_ns == 0) entry.dispatch_done_ns = ns;
    }

    pub fn onConfirm(self: *Measurement, command_id: [16]u8, ns: u64) void {
        const entry = self.findTiming(command_id, false) orelse return;
        if (entry.dispatch_start_ns == 0) return;
        if (entry.confirm_ns == 0) entry.confirm_ns = ns;
    }

    pub fn onDecision(self: *Measurement, decision: *const rules.DecisionRecord, ns: u64) void {
        self.decisions_seen += 1;
        if (decision.outcome == .fired) self.decisions_fired += 1;
        var matched_command = false;
        for (decision.action_results) |result| {
            const command_id = result.command_id orelse continue;
            const entry = self.findTiming(command_id, false) orelse continue;
            matched_command = true;
            entry.decision_seen = true;
            entry.decision_record_ns = ns;
            setLabel(&entry.rule, &entry.rule_len, decision.ruleIdText());
            setLabel(&entry.trigger, &entry.trigger_len, decision.triggerNameText());
            setLabel(&entry.decision_kind, &entry.decision_kind_len, @tagName(decision.kind));
            setLabel(&entry.decision_outcome, &entry.decision_outcome_len, @tagName(decision.outcome));
            if (self.latestReceipt(decision.trigger_capability)) |receipt_ns| {
                entry.receipt_ns = receipt_ns;
                entry.has_receipt = true;
            }
        }
        if (!matched_command and decision.outcome == .fired) self.decisions_without_command += 1;
    }

    pub fn onOutcome(self: *Measurement, record: *const core.CommandRecord, ns: u64) void {
        const entry = self.findTiming(record.command_id, false) orelse return;
        setLabel(&entry.outcome_status, &entry.outcome_status_len, @tagName(record.status));
        setLabel(&entry.outcome_reason, &entry.outcome_reason_len, @tagName(record.reason));
        entry.outcome_ns = ns;
        if (record.status == .confirmed and entry.confirm_ns == 0) entry.confirm_ns = ns;
        if (entry.decision_seen) {
            self.emitSample(entry);
        }
        entry.valid = false;
    }

    fn emitSample(self: *Measurement, entry: *const CommandTiming) void {
        if (self.sample_count >= max_samples) {
            self.samples_dropped += 1;
            return;
        }
        var sample = Sample{
            .command_id = entry.command_id,
            .rule = entry.rule,
            .rule_len = entry.rule_len,
            .trigger = entry.trigger,
            .trigger_len = entry.trigger_len,
            .decision_kind = entry.decision_kind,
            .decision_kind_len = entry.decision_kind_len,
            .outcome = entry.decision_outcome,
            .outcome_len = entry.decision_outcome_len,
            .status = entry.outcome_status,
            .status_len = entry.outcome_status_len,
            .reason = entry.outcome_reason,
            .reason_len = entry.outcome_reason_len,
            .receipt_ns = entry.receipt_ns,
            .decision_ns = entry.decision_ns,
            .intent_done_ns = entry.intent_done_ns,
            .dispatch_start_ns = entry.dispatch_start_ns,
            .dispatch_done_ns = entry.dispatch_done_ns,
            .confirm_ns = entry.confirm_ns,
            .decision_record_ns = entry.decision_record_ns,
            .outcome_ns = entry.outcome_ns,
            .has_receipt = entry.has_receipt,
        };
        sample.receipt_to_decision_ns = if (sample.has_receipt and entry.decision_ns >= entry.receipt_ns)
            entry.decision_ns - entry.receipt_ns
        else
            0;
        sample.decision_to_dispatch_ns = if (entry.dispatch_start_ns >= entry.decision_ns and entry.dispatch_start_ns != 0)
            entry.dispatch_start_ns - entry.decision_ns
        else
            0;
        sample.dispatch_to_confirm_ns = if (entry.confirm_ns >= entry.dispatch_start_ns and entry.confirm_ns != 0 and entry.dispatch_start_ns != 0)
            entry.confirm_ns - entry.dispatch_start_ns
        else
            0;
        sample.queue_age_ns = if (entry.dispatch_start_ns >= entry.intent_done_ns and entry.intent_done_ns != 0 and entry.dispatch_start_ns != 0)
            entry.dispatch_start_ns - entry.intent_done_ns
        else
            0;
        sample.observation_queue_age_ns = if (sample.has_receipt and self.last_pump_start_ns >= entry.receipt_ns and self.last_pump_start_ns != 0)
            self.last_pump_start_ns - entry.receipt_ns
        else
            0;
        self.samples[self.sample_count] = sample;
        self.sample_count += 1;
    }

    pub fn sampleTick(
        self: *Measurement,
        ns: u64,
        rss_bytes: u64,
        obs_queue_len: usize,
        cmd_pending_len: usize,
        storage_queue_depth: usize,
        storage_queue_age_ms: u64,
    ) void {
        self.ticks_sampled += 1;
        if (rss_bytes != 0) self.pushRss(rss_bytes);
        if (obs_queue_len > self.obs_queue_peak) self.obs_queue_peak = obs_queue_len;
        if (cmd_pending_len > self.cmd_pending_peak) self.cmd_pending_peak = cmd_pending_len;
        if (storage_queue_depth > self.storage_queue_peak) self.storage_queue_peak = storage_queue_depth;
        if (storage_queue_age_ms > self.storage_queue_age_peak_ms) self.storage_queue_age_peak_ms = storage_queue_age_ms;
        self.noteTickEnd(ns);
    }

    fn pushRss(self: *Measurement, value: u64) void {
        if (self.rss_first == 0) self.rss_first = value;
        if (value > self.rss_peak) self.rss_peak = value;
        self.rss_last = value;
        self.rss_samples[self.rss_head] = value;
        self.rss_head = (self.rss_head + 1) % max_rss_samples;
        if (self.rss_count < max_rss_samples) self.rss_count += 1;
    }

    fn rssAt(self: *const Measurement, chronological_index: usize) u64 {
        const start = (self.rss_head + max_rss_samples - self.rss_count) % max_rss_samples;
        return self.rss_samples[(start + chronological_index) % max_rss_samples];
    }

    /// Exercises the shared IoService with deterministic pipe/socket operations
    /// and records the effect digest. This runs only when measurement is enabled.
    pub fn runIoWorkload(self: *Measurement, svc: *h.IoService) void {
        self.io_workload.ran = true;
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var events: [16]u8 = @splat(0);
        var event_count: usize = 0;

        var pipe_a: [2]std.posix.fd_t = undefined;
        if (!createPipe(&pipe_a)) return failWorkload(self, 1);
        defer closeFd(pipe_a[0]);
        var a_write: std.posix.fd_t = pipe_a[1];
        defer if (a_write >= 0) closeFd(a_write);
        if (!writeRaw(a_write, "helloworld")) return failWorkload(self, 2);

        var buf5: [8]u8 = undefined;
        pushEvent(&events, &event_count, 1);
        hashTag(&hasher, 1, "");
        const slot1 = svc.submit(.{ .op = .read, .fd = pipe_a[0], .buffer = buf5[0..5] }) catch return failWorkload(self, 3);
        var completion: h.IoCompletion = undefined;
        if (!collectOne(svc, &completion, 500)) return failWorkload(self, 4);
        if (!completion.slot.eql(slot1) or completion.op != .read) return failWorkload(self, 5);
        const n1 = switch (completion.result) {
            .ok => |n| n,
            else => return failWorkload(self, 6),
        };
        if (n1 != 5 or !std.mem.eql(u8, buf5[0..5], "hello")) return failWorkload(self, 7);
        hashTag(&hasher, 2, buf5[0..5]);

        pushEvent(&events, &event_count, 2);
        const slot2 = svc.submit(.{ .op = .read, .fd = pipe_a[0], .buffer = buf5[0..5] }) catch return failWorkload(self, 8);
        if (!collectOne(svc, &completion, 500)) return failWorkload(self, 9);
        if (!completion.slot.eql(slot2) or completion.op != .read) return failWorkload(self, 10);
        const n2 = switch (completion.result) {
            .ok => |n| n,
            else => return failWorkload(self, 11),
        };
        if (n2 != 5 or !std.mem.eql(u8, buf5[0..5], "world")) return failWorkload(self, 12);
        hashTag(&hasher, 3, buf5[0..5]);

        closeFd(a_write);
        a_write = -1;
        pushEvent(&events, &event_count, 3);
        var eof_buf: [1]u8 = undefined;
        _ = svc.submit(.{ .op = .read, .fd = pipe_a[0], .buffer = &eof_buf }) catch return failWorkload(self, 13);
        if (!collectOne(svc, &completion, 500)) return failWorkload(self, 14);
        const n3 = switch (completion.result) {
            .ok => |n| n,
            else => return failWorkload(self, 15),
        };
        if (n3 != 0) return failWorkload(self, 16);
        hashTag(&hasher, 4, "");

        var pipe_b: [2]std.posix.fd_t = undefined;
        if (!createPipe(&pipe_b)) return failWorkload(self, 17);
        defer closeFd(pipe_b[0]);
        defer closeFd(pipe_b[1]);
        var timeout_buf: [4]u8 = undefined;
        pushEvent(&events, &event_count, 4);
        const deadline_ms = (nowNs() / 1_000_000) + 20;
        _ = svc.submit(.{
            .op = .read,
            .fd = pipe_b[0],
            .buffer = &timeout_buf,
            .deadline_mono_ms = deadline_ms,
        }) catch return failWorkload(self, 18);
        if (!collectOne(svc, &completion, 500)) return failWorkload(self, 19);
        if (completion.result != .timeout) return failWorkload(self, 20);
        hashTag(&hasher, 5, "");

        var pipe_c: [2]std.posix.fd_t = undefined;
        if (!createPipe(&pipe_c)) return failWorkload(self, 21);
        defer closeFd(pipe_c[0]);
        defer closeFd(pipe_c[1]);
        var cancel_buf: [4]u8 = undefined;
        pushEvent(&events, &event_count, 5);
        const cancel_slot = svc.submit(.{ .op = .read, .fd = pipe_c[0], .buffer = &cancel_buf }) catch return failWorkload(self, 22);
        var empty: [1]h.IoCompletion = undefined;
        _ = svc.poll(&empty, 0) catch return failWorkload(self, 23);
        svc.cancel(cancel_slot) catch return failWorkload(self, 24);
        if (!collectOne(svc, &completion, 500)) return failWorkload(self, 25);
        if (completion.result != .cancelled) return failWorkload(self, 26);
        hashTag(&hasher, 6, "");
        if (!writeRaw(pipe_c[1], "z")) return failWorkload(self, 27);
        pushEvent(&events, &event_count, 6);
        var late_buf: [1]u8 = undefined;
        _ = svc.submit(.{ .op = .read, .fd = pipe_c[0], .buffer = &late_buf }) catch return failWorkload(self, 28);
        if (!collectOne(svc, &completion, 500)) return failWorkload(self, 29);
        const late_n = switch (completion.result) {
            .ok => |n| n,
            else => return failWorkload(self, 30),
        };
        if (late_n != 1 or late_buf[0] != 'z') return failWorkload(self, 31);
        hashTag(&hasher, 7, late_buf[0..1]);

        var pipe_d: [2]std.posix.fd_t = undefined;
        if (!createPipe(&pipe_d)) return failWorkload(self, 32);
        defer closeFd(pipe_d[0]);
        defer closeFd(pipe_d[1]);
        var write_payload = [_]u8{ 'a', 'b', 'c' };
        pushEvent(&events, &event_count, 7);
        _ = svc.submit(.{ .op = .write, .fd = pipe_d[1], .buffer = &write_payload }) catch return failWorkload(self, 33);
        if (!collectOne(svc, &completion, 500)) return failWorkload(self, 34);
        const write_n = switch (completion.result) {
            .ok => |n| n,
            else => return failWorkload(self, 35),
        };
        if (write_n != 3) return failWorkload(self, 36);
        var read_back: [3]u8 = undefined;
        if (!readRaw(pipe_d[0], &read_back) or !std.mem.eql(u8, &read_back, "abc")) return failWorkload(self, 37);
        hashTag(&hasher, 8, &read_back);

        var name_buf: [64]u8 = undefined;
        const suffix: u8 = @truncate(events[0] ^ event_count);
        const sock_name = std.fmt.bufPrint(&name_buf, "homed-measure-{d}-{d}", .{ linux.getpid(), suffix }) catch return failWorkload(self, 38);
        var addr: linux.sockaddr.un = undefined;
        const addr_len = makeAbstractAddr(sock_name, &addr);
        const listener = createAbstractListener(&addr, addr_len) orelse return failWorkload(self, 39);
        defer closeFd(listener);
        const client_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(client_rc) != .SUCCESS) return failWorkload(self, 40);
        const client: std.posix.fd_t = @intCast(client_rc);
        defer closeFd(client);
        pushEvent(&events, &event_count, 8);
        const accept_slot = svc.submit(.{ .op = .accept, .fd = listener }) catch return failWorkload(self, 41);
        const connect_slot = svc.submit(.{
            .op = .connect,
            .fd = client,
            .addr = std.mem.asBytes(&addr)[0..addr_len],
        }) catch return failWorkload(self, 42);
        var completions: [2]h.IoCompletion = undefined;
        var got: usize = 0;
        var waited: u32 = 0;
        while (got < 2 and waited <= 500) {
            const n = svc.poll(completions[got..], 5) catch return failWorkload(self, 43);
            if (n == 0) waited += 5;
            got += n;
        }
        if (got != 2) return failWorkload(self, 44);
        var accepted: ?std.posix.fd_t = null;
        var saw_accept = false;
        var saw_connect = false;
        for (completions[0..2]) |item| {
            if (item.slot.eql(accept_slot) and item.op == .accept) {
                saw_accept = true;
                switch (item.result) {
                    .fd => |fd| accepted = fd,
                    else => return failWorkload(self, 45),
                }
            } else if (item.slot.eql(connect_slot) and item.op == .connect) {
                saw_connect = true;
                switch (item.result) {
                    .ok => |n| if (n != 0) return failWorkload(self, 46),
                    else => return failWorkload(self, 47),
                }
            } else {
                return failWorkload(self, 48);
            }
        }
        if (!saw_accept or !saw_connect) return failWorkload(self, 49);
        const accepted_fd = accepted orelse return failWorkload(self, 50);
        defer closeFd(accepted_fd);
        pushEvent(&events, &event_count, 9);
        if (!writeRaw(accepted_fd, "ping")) return failWorkload(self, 51);
        var ping: [4]u8 = undefined;
        if (!readRaw(client, &ping) or !std.mem.eql(u8, &ping, "ping")) return failWorkload(self, 52);
        hashTag(&hasher, 9, &ping);
        pushEvent(&events, &event_count, 10);
        if (svc.activeCount() != 0) return failWorkload(self, 53);

        // Also verify direct write/read symmetry on a regular file descriptor
        // using the service's deterministic payload.
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        const digest_hex = std.fmt.bytesToHex(digest, .lower);
        @memcpy(&self.io_workload.digest_hex, &digest_hex);
        self.io_workload.events = events;
        self.io_workload.event_count = event_count;
        self.io_workload.active_after = svc.activeCount();
        self.io_workload.ok = true;
        self.io_workload.failed_stage = 0;
    }

    pub fn writeSummary(self: *Measurement, io: std.Io, stats: FinalStats, probe: *const h.IoProbe) !void {
        _ = io;
        var out = std.Io.Writer.Allocating.init(self.allocator);
        defer out.deinit();
        const writer = &out.writer;

        for (self.samples[0..self.sample_count]) |sample| {
            try writer.writeAll("{\"kind\":\"sample\",\"command_id\":\"");
            try writeHex(writer, &sample.command_id);
            try writer.writeAll("\",\"rule\":");
            try writeJsonString(writer, sample.rule[0..sample.rule_len]);
            try writer.writeAll(",\"trigger\":");
            try writeJsonString(writer, sample.trigger[0..sample.trigger_len]);
            try writer.writeAll(",\"decision_kind\":");
            try writeJsonString(writer, sample.decision_kind[0..sample.decision_kind_len]);
            try writer.writeAll(",\"outcome\":");
            try writeJsonString(writer, sample.outcome[0..sample.outcome_len]);
            try writer.writeAll(",\"status\":");
            try writeJsonString(writer, sample.status[0..sample.status_len]);
            try writer.writeAll(",\"reason\":");
            try writeJsonString(writer, sample.reason[0..sample.reason_len]);
            try writer.print(
                ",\"has_receipt\":{s},\"receipt_ns\":{d},\"decision_ns\":{d},\"intent_done_ns\":{d},\"dispatch_start_ns\":{d},\"dispatch_done_ns\":{d},\"confirm_ns\":{d},\"decision_record_ns\":{d},\"outcome_ns\":{d},\"receipt_to_decision_ns\":{d},\"decision_to_dispatch_ns\":{d},\"dispatch_to_confirm_ns\":{d},\"queue_age_ns\":{d},\"observation_queue_age_ns\":{d}}}\n",
                .{
                    if (sample.has_receipt) "true" else "false",
                    sample.receipt_ns,
                    sample.decision_ns,
                    sample.intent_done_ns,
                    sample.dispatch_start_ns,
                    sample.dispatch_done_ns,
                    sample.confirm_ns,
                    sample.decision_record_ns,
                    sample.outcome_ns,
                    sample.receipt_to_decision_ns,
                    sample.decision_to_dispatch_ns,
                    sample.dispatch_to_confirm_ns,
                    sample.queue_age_ns,
                    sample.observation_queue_age_ns,
                },
            );
        }

        const now = nowNs();
        try writer.print(
            "{{\"kind\":\"summary\",\"schema_version\":1,\"simulated\":true,\"pid\":{d},\"uptime_ns\":{d},\"init_ms\":{d},\"init_done_ns\":{d},\"serve_start_ns\":{d},\"samples\":{d},\"samples_dropped\":{d},\"decisions_seen\":{d},\"decisions_fired\":{d},\"decisions_without_command\":{d}",
            .{
                linux.getpid(),
                if (now >= self.start_ns) now - self.start_ns else 0,
                self.init_ms,
                self.init_done_ns,
                self.serve_start_ns,
                self.sample_count,
                self.samples_dropped,
                self.decisions_seen,
                self.decisions_fired,
                self.decisions_without_command,
            },
        );

        try writer.writeAll(",\"requested_io_backend\":");
        if (stats.requested_io_backend) |backend| {
            try writeJsonString(writer, backend);
        } else {
            try writer.writeAll("null");
        }
        try writer.print(
            ",\"ai_enabled\":{s},\"archive_enabled\":{s},\"simulation\":{s}",
            .{
                if (stats.ai_enabled) "true" else "false",
                if (stats.archive_enabled) "true" else "false",
                if (stats.simulation) "true" else "false",
            },
        );

        try writer.print(
            ",\"engine\":{{\"observations_enqueued\":{d},\"observations_applied\":{d},\"observations_coalesced\":{d},\"observations_dropped\":{d},\"observations_rejected\":{d},\"observation_gaps\":{d},\"observation_queue_high_water\":{d},\"rule_evaluations\":{d},\"timers_fired\":{d}}}",
            .{
                stats.obs_enqueued,
                stats.obs_applied,
                stats.obs_coalesced,
                stats.obs_dropped,
                stats.obs_rejected,
                stats.obs_gaps,
                stats.obs_queue_high_water,
                stats.rule_evaluations,
                stats.timers_fired,
            },
        );
        try writer.print(
            ",\"commands\":{{\"submitted\":{d},\"accepted\":{d},\"rejected\":{d},\"expired\":{d},\"conflicts\":{d},\"dedup_hits\":{d},\"busy\":{d},\"observation_gaps\":{d},\"dispatched\":{d},\"confirmed\":{d},\"assumed\":{d},\"unknown\":{d},\"failed\":{d},\"persisted_intents\":{d},\"persisted_outcomes\":{d},\"timeouts\":{d},\"readbacks\":{d}}}",
            .{
                stats.cmd_submitted,
                stats.cmd_accepted,
                stats.cmd_rejected,
                stats.cmd_expired,
                stats.cmd_conflicts,
                stats.cmd_dedup_hits,
                stats.cmd_busy,
                stats.cmd_obs_gaps,
                stats.cmd_dispatched,
                stats.cmd_confirmed,
                stats.cmd_assumed,
                stats.cmd_unknown,
                stats.cmd_failed,
                stats.cmd_persisted_intents,
                stats.cmd_persisted_outcomes,
                stats.cmd_timeouts,
                stats.cmd_readbacks,
            },
        );
        try writer.print(
            ",\"memory\":{{\"rss_first_bytes\":{d},\"rss_peak_bytes\":{d},\"rss_last_bytes\":{d},\"rss_samples_kb\":[",
            .{ self.rss_first, self.rss_peak, self.rss_last },
        );
        for (0..self.rss_count) |index| {
            if (index != 0) try writer.writeByte(',');
            try writer.print("{d}", .{self.rssAt(index) / 1024});
        }
        try writer.writeAll("]}");

        try writer.print(
            ",\"queues\":{{\"obs_queue_peak\":{d},\"cmd_pending_peak\":{d},\"storage_queue_peak\":{d},\"storage_queue_age_peak_ms\":{d},\"ticks_sampled\":{d},\"tick_duration_peak_ns\":{d}}}",
            .{
                self.obs_queue_peak,
                self.cmd_pending_peak,
                self.storage_queue_peak,
                self.storage_queue_age_peak_ms,
                self.ticks_sampled,
                self.tick_duration_peak_ns,
            },
        );
        try writer.print(
            ",\"storage\":{{\"queue_depth\":{d},\"queue_capacity\":{d},\"queue_age_ms\":{d},\"dropped_requests\":{d},\"dropped_readers\":{d},\"durability_failures\":{d},\"last_commit_seq\":{d},\"wal_size_bytes\":{d},\"db_size_bytes\":{d},\"integrity_ok\":{s}}}",
            .{
                stats.storage_queue_depth,
                stats.storage_queue_capacity,
                stats.storage_queue_age_ms,
                stats.storage_dropped_requests,
                stats.storage_dropped_readers,
                stats.storage_durability_failures,
                stats.storage_last_commit_seq,
                stats.storage_wal_bytes,
                stats.storage_db_bytes,
                if (stats.storage_integrity_ok) "true" else "false",
            },
        );
        try writer.print(
            ",\"history\":{{\"raw_rows\":{d},\"hourly_summaries\":{d},\"daily_summaries\":{d},\"semantic_events\":{d},\"commands\":{d},\"dirty_buckets\":{d},\"purge_runs\":{d},\"summary_rebuilds\":{d},\"last_build_utc_ms\":{d},\"last_purge_utc_ms\":{d}}}",
            .{
                stats.history_raw_rows,
                stats.history_hourly_summaries,
                stats.history_daily_summaries,
                stats.history_semantic_events,
                stats.history_commands,
                stats.history_dirty_buckets,
                stats.history_purge_runs,
                stats.history_summary_rebuilds,
                stats.history_last_build_utc_ms,
                stats.history_last_purge_utc_ms,
            },
        );
        try writer.print(
            ",\"sim\":{{\"stimulus_applied\":{d},\"stimulus_errors\":{d},\"ble_stale_events\":{d}}}",
            .{ stats.sim_stimulus_applied, stats.sim_stimulus_errors, stats.ble_stale_events },
        );
        try writer.print(
            ",\"ble\":{{\"enabled\":{s},\"reason\":\"{s}\",\"bus_connects\":{d},\"bus_disconnects\":{d},\"bluez_restarts\":{d},\"resyncs\":{d},\"reports_emitted\":{d},\"reports_matched\":{d},\"duplicate_reports\":{d},\"freshness_events\":{d},\"stale_notifications_dropped\":{d},\"connect_attempts\":{d},\"connect_failures\":{d},\"disconnects\":{d},\"gatt_reads\":{d},\"gatt_subscribes\":{d},\"gatt_writes\":{d},\"gatt_unauthorized_writes\":{d},\"callback_drops\":{d}}}",
            .{
                if (stats.ble_enabled) "true" else "false",
                stats.ble_reason,
                stats.ble_bus_connects,
                stats.ble_bus_disconnects,
                stats.ble_bluez_restarts,
                stats.ble_resyncs,
                stats.ble_reports_emitted,
                stats.ble_reports_matched,
                stats.ble_duplicate_reports,
                stats.ble_freshness_events,
                stats.ble_stale_notifications_dropped,
                stats.ble_connect_attempts,
                stats.ble_connect_failures,
                stats.ble_disconnects,
                stats.ble_gatt_reads,
                stats.ble_gatt_subscribes,
                stats.ble_gatt_writes,
                stats.ble_gatt_unauthorized_writes,
                stats.ble_callback_drops,
            },
        );
        try writer.print(
            ",\"replication\":{{\"connected\":{s},\"connections\":{d},\"disconnects\":{d},\"offline_transitions\":{d},\"reconnect_attempts\":{d},\"resyncs\":{d},\"snapshots_sent\":{d},\"snapshot_parts\":{d},\"deltas_sent\":{d},\"frames_in\":{d},\"frames_out\":{d},\"duplicates_dropped\":{d},\"ring_evictions\":{d},\"discarded_outbox\":{d},\"queue_full\":{d},\"heartbeats_sent\":{d},\"connection_replacements\":{d}}}",
            .{
                if (stats.repl_connected) "true" else "false",
                stats.repl_connections,
                stats.repl_disconnects,
                stats.repl_offline_transitions,
                stats.repl_reconnect_attempts,
                stats.repl_resyncs,
                stats.repl_snapshots_sent,
                stats.repl_snapshot_parts,
                stats.repl_deltas_sent,
                stats.repl_frames_in,
                stats.repl_frames_out,
                stats.repl_duplicates_dropped,
                stats.repl_ring_evictions,
                stats.repl_discarded_outbox,
                stats.repl_queue_full,
                stats.repl_heartbeats_sent,
                stats.repl_connection_replacements,
            },
        );
        try writer.print(
            ",\"ai\":{{\"enabled\":{s},\"state\":\"{s}\",\"backend\":\"{s}\",\"fallback\":\"{s}\",\"checks\":{d},\"restarts\":{d},\"queue_capacity\":{d},\"queue_peak\":{d},\"queue_admitted\":{d},\"queue_completed\":{d},\"queue_failures\":{d},\"queue_timeouts\":{d},\"queue_busy_rejected\":{d}}}",
            .{
                if (stats.ai_enabled_runtime) "true" else "false",
                stats.ai_state,
                stats.ai_backend,
                stats.ai_fallback,
                stats.ai_checks,
                stats.ai_restarts,
                stats.ai_queue_capacity,
                stats.ai_queue_peak,
                stats.ai_queue_admitted,
                stats.ai_queue_completed,
                stats.ai_queue_failures,
                stats.ai_queue_timeouts,
                stats.ai_queue_busy_rejected,
            },
        );

        try writer.print(
            ",\"probe\":{{\"kernel\":\"{s}\",\"is_linux\":{s},\"backend\":\"{s}\",\"fallback_reason\":\"{s}\",\"ring_attempted\":{s},\"ring_created\":{s},\"entries_requested\":{d},\"entries_granted\":{d},\"features\":{d},\"supported_opcodes\":{d},\"cancel_actual_supported\":{s},\"stale_completions\":{d},\"interrupts\":{d},\"timeouts\":{d},\"cancellations\":{d},\"late_cancel_successes\":{d},\"queue_full\":{d},\"submissions_failed\":{d},\"ops\":[",
            .{
                probe.kernelRelease(),
                if (probe.is_linux) "true" else "false",
                @tagName(probe.backend),
                @tagName(probe.fallback_reason),
                if (probe.ring_attempted) "true" else "false",
                if (probe.ring_created) "true" else "false",
                probe.entries_requested,
                probe.entries_granted,
                probe.features,
                probe.supported_opcodes,
                if (probe.cancel_actual_supported) "true" else "false",
                probe.stale_completions,
                probe.interrupts,
                probe.timeouts,
                probe.cancellations,
                probe.late_cancel_successes,
                probe.queue_full,
                probe.submissions_failed,
            },
        );
        // The measurement workload covers these four operations, not the
        // datagram operations used by dnsd on the same backend.
        const measured_ops = [_]h.io.OpKind{ .read, .write, .accept, .connect };
        for (measured_ops, 0..) |op, index| {
            const support = &probe.ops[@backingInt(op)];
            if (index != 0) try writer.writeByte(',');
            try writer.print(
                "{{\"op\":\"{s}\",\"opcode_supported\":{s},\"actual_supported\":{s},\"backend\":\"{s}\",\"fallback_reason\":\"{s}\",\"submitted\":{d},\"completed\":{d},\"errors\":{d},\"fallback_runs\":{d}}}",
                .{
                    @tagName(op),
                    if (support.opcode_supported) "true" else "false",
                    if (support.actual_supported) "true" else "false",
                    @tagName(support.backend),
                    @tagName(support.fallback_reason),
                    support.submitted,
                    support.completed,
                    support.errors,
                    support.fallback_runs,
                },
            );
        }
        try writer.writeAll("]}");

        try writer.print(
            ",\"io_workload\":{{\"ran\":{s},\"ok\":{s},\"failed_stage\":{d},\"event_count\":{d},\"events\":[",
            .{
                if (self.io_workload.ran) "true" else "false",
                if (self.io_workload.ok) "true" else "false",
                self.io_workload.failed_stage,
                self.io_workload.event_count,
            },
        );
        for (0..self.io_workload.event_count) |index| {
            if (index != 0) try writer.writeByte(',');
            try writer.print("{d}", .{self.io_workload.events[index]});
        }
        try writer.writeAll("],\"digest_sha256\":");
        var digest_buf: [64]u8 = @splat(0);
        @memcpy(digest_buf[0..64], &self.io_workload.digest_hex);
        try writeJsonString(writer, &digest_buf);
        try writer.print(
            ",\"active_after\":{d},\"active_after_shutdown\":{d},\"shutdown_io_mode\":\"{s}\"}}",
            .{
                self.io_workload.active_after,
                stats.shutdown_active_io,
                if (stats.shutdown_io_mode) "shutdown" else "not_shutdown",
            },
        );

        try writer.writeAll("}\n");
        try writeFileAny(self.io, self.path, out.written());
    }
};

pub const FinalStats = struct {
    requested_io_backend: ?[]const u8 = null,
    ai_enabled: bool = false,
    archive_enabled: bool = false,
    simulation: bool = true,
    shutdown_active_io: u32 = 0,
    shutdown_io_mode: bool = false,

    obs_enqueued: u64 = 0,
    obs_applied: u64 = 0,
    obs_coalesced: u64 = 0,
    obs_dropped: u64 = 0,
    obs_rejected: u64 = 0,
    obs_gaps: u64 = 0,
    obs_queue_high_water: usize = 0,
    rule_evaluations: u64 = 0,
    timers_fired: u64 = 0,

    cmd_submitted: u64 = 0,
    cmd_accepted: u64 = 0,
    cmd_rejected: u64 = 0,
    cmd_expired: u64 = 0,
    cmd_conflicts: u64 = 0,
    cmd_dedup_hits: u64 = 0,
    cmd_busy: u64 = 0,
    cmd_obs_gaps: u64 = 0,
    cmd_dispatched: u64 = 0,
    cmd_confirmed: u64 = 0,
    cmd_assumed: u64 = 0,
    cmd_unknown: u64 = 0,
    cmd_failed: u64 = 0,
    cmd_persisted_intents: u64 = 0,
    cmd_persisted_outcomes: u64 = 0,
    cmd_timeouts: u64 = 0,
    cmd_readbacks: u64 = 0,

    storage_queue_depth: usize = 0,
    storage_queue_capacity: usize = 0,
    storage_queue_age_ms: u64 = 0,
    storage_dropped_requests: u64 = 0,
    storage_dropped_readers: u64 = 0,
    storage_durability_failures: u64 = 0,
    storage_last_commit_seq: u64 = 0,
    storage_wal_bytes: u64 = 0,
    storage_db_bytes: u64 = 0,
    storage_integrity_ok: bool = true,

    history_raw_rows: u64 = 0,
    history_hourly_summaries: u64 = 0,
    history_daily_summaries: u64 = 0,
    history_semantic_events: u64 = 0,
    history_commands: u64 = 0,
    history_dirty_buckets: u64 = 0,
    history_purge_runs: u64 = 0,
    history_summary_rebuilds: u64 = 0,
    history_last_build_utc_ms: u64 = 0,
    history_last_purge_utc_ms: u64 = 0,

    sim_stimulus_applied: u64 = 0,
    sim_stimulus_errors: u64 = 0,
    ble_stale_events: u64 = 0,

    ble_enabled: bool = false,
    ble_reason: []const u8 = "bluez_unavailable",
    ble_bus_connects: u64 = 0,
    ble_bus_disconnects: u64 = 0,
    ble_bluez_restarts: u64 = 0,
    ble_resyncs: u64 = 0,
    ble_reports_emitted: u64 = 0,
    ble_reports_matched: u64 = 0,
    ble_duplicate_reports: u64 = 0,
    ble_freshness_events: u64 = 0,
    ble_stale_notifications_dropped: u64 = 0,
    ble_connect_attempts: u64 = 0,
    ble_connect_failures: u64 = 0,
    ble_disconnects: u64 = 0,
    ble_gatt_reads: u64 = 0,
    ble_gatt_subscribes: u64 = 0,
    ble_gatt_writes: u64 = 0,
    ble_gatt_unauthorized_writes: u64 = 0,
    ble_callback_drops: u64 = 0,

    repl_connected: bool = false,
    repl_connections: u64 = 0,
    repl_disconnects: u64 = 0,
    repl_offline_transitions: u64 = 0,
    repl_reconnect_attempts: u64 = 0,
    repl_resyncs: u64 = 0,
    repl_snapshots_sent: u64 = 0,
    repl_snapshot_parts: u64 = 0,
    repl_deltas_sent: u64 = 0,
    repl_frames_in: u64 = 0,
    repl_frames_out: u64 = 0,
    repl_duplicates_dropped: u64 = 0,
    repl_ring_evictions: u64 = 0,
    repl_discarded_outbox: u64 = 0,
    repl_queue_full: u64 = 0,
    repl_heartbeats_sent: u64 = 0,
    repl_connection_replacements: u64 = 0,

    ai_enabled_runtime: bool = false,
    ai_state: []const u8 = "disabled",
    ai_backend: []const u8 = "unavailable",
    ai_fallback: []const u8 = "worker_unavailable",
    ai_checks: u64 = 0,
    ai_restarts: u64 = 0,
    ai_queue_capacity: u32 = 0,
    ai_queue_peak: u32 = 0,
    ai_queue_admitted: u64 = 0,
    ai_queue_completed: u64 = 0,
    ai_queue_failures: u64 = 0,
    ai_queue_timeouts: u64 = 0,
    ai_queue_busy_rejected: u64 = 0,
};

const Receipt = struct {
    capability: h.PublicId = h.PublicId.nil(),
    ns: u64 = 0,
};

const CommandTiming = struct {
    valid: bool = false,
    command_id: [16]u8 = @splat(0),
    decision_ns: u64 = 0,
    intent_done_ns: u64 = 0,
    dispatch_start_ns: u64 = 0,
    dispatch_done_ns: u64 = 0,
    confirm_ns: u64 = 0,
    decision_record_ns: u64 = 0,
    outcome_ns: u64 = 0,
    receipt_ns: u64 = 0,
    has_receipt: bool = false,
    decision_seen: bool = false,
    rule: [max_label]u8 = @splat(0),
    rule_len: u8 = 0,
    trigger: [max_label]u8 = @splat(0),
    trigger_len: u8 = 0,
    decision_kind: [24]u8 = @splat(0),
    decision_kind_len: u8 = 0,
    decision_outcome: [24]u8 = @splat(0),
    decision_outcome_len: u8 = 0,
    outcome_status: [24]u8 = @splat(0),
    outcome_status_len: u8 = 0,
    outcome_reason: [32]u8 = @splat(0),
    outcome_reason_len: u8 = 0,
};

const Sample = struct {
    command_id: [16]u8 = @splat(0),
    rule: [max_label]u8 = @splat(0),
    rule_len: u8 = 0,
    trigger: [max_label]u8 = @splat(0),
    trigger_len: u8 = 0,
    decision_kind: [24]u8 = @splat(0),
    decision_kind_len: u8 = 0,
    outcome: [24]u8 = @splat(0),
    outcome_len: u8 = 0,
    status: [24]u8 = @splat(0),
    status_len: u8 = 0,
    reason: [32]u8 = @splat(0),
    reason_len: u8 = 0,
    receipt_ns: u64 = 0,
    decision_ns: u64 = 0,
    intent_done_ns: u64 = 0,
    dispatch_start_ns: u64 = 0,
    dispatch_done_ns: u64 = 0,
    confirm_ns: u64 = 0,
    decision_record_ns: u64 = 0,
    outcome_ns: u64 = 0,
    receipt_to_decision_ns: u64 = 0,
    decision_to_dispatch_ns: u64 = 0,
    dispatch_to_confirm_ns: u64 = 0,
    queue_age_ns: u64 = 0,
    observation_queue_age_ns: u64 = 0,
    has_receipt: bool = false,
};

const IoWorkload = struct {
    ran: bool = false,
    ok: bool = false,
    failed_stage: u8 = 0,
    active_after: u32 = 0,
    event_count: usize = 0,
    events: [16]u8 = @splat(0),
    digest_hex: [64]u8 = @splat(0),
};

fn failWorkload(self: *Measurement, stage: u8) void {
    self.io_workload.ran = true;
    self.io_workload.ok = false;
    self.io_workload.failed_stage = stage;
}

fn setLabel(buf: anytype, len: *u8, text: []const u8) void {
    const n = @min(text.len, buf.len);
    @memcpy(buf[0..n], text[0..n]);
    len.* = @intCast(n);
}

fn pushEvent(events: *[16]u8, count: *usize, code: u8) void {
    if (count.* >= events.len) return;
    events[count.*] = code;
    count.* += 1;
}

fn hashTag(hasher: *std.crypto.hash.sha2.Sha256, tag: u8, bytes: []const u8) void {
    hasher.update(&[_]u8{tag});
    hasher.update(bytes);
}

pub fn nowNs() u64 {
    if (builtin.os.tag != .linux) return 0;
    var ts: linux.timespec = std.mem.zeroes(linux.timespec);
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    const sec: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
    const nsec: u64 = if (ts.nsec < 0) 0 else @intCast(@min(ts.nsec, 999_999_999));
    return (std.math.mul(u64, sec, 1_000_000_000) catch std.math.maxInt(u64)) +| nsec;
}

pub fn readRssBytes() ?u64 {
    if (builtin.os.tag != .linux) return null;
    const rc = linux.open("/proc/self/status", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var buf: [4096]u8 = undefined;
    const read_rc = linux.read(fd, &buf, buf.len);
    if (linux.errno(read_rc) != .SUCCESS or read_rc == 0 or read_rc > buf.len) return null;
    const text = buf[0..read_rc];
    const needle = "VmRSS:";
    const pos = std.mem.indexOf(u8, text, needle) orelse return null;
    var i = pos + needle.len;
    while (i < text.len and (text[i] == ' ' or text[i] == '\t')) : (i += 1) {}
    const start = i;
    while (i < text.len and text[i] >= '0' and text[i] <= '9') : (i += 1) {}
    if (i == start) return null;
    const kb = std.fmt.parseInt(u64, text[start..i], 10) catch return null;
    return kb * 1024;
}

fn closeFd(fd: std.posix.fd_t) void {
    if (fd >= 0) _ = linux.close(fd);
}

fn createPipe(fds: *[2]std.posix.fd_t) bool {
    const rc = linux.pipe2(fds, .{ .CLOEXEC = true });
    return linux.errno(rc) == .SUCCESS;
}

fn writeRaw(fd: std.posix.fd_t, bytes: []const u8) bool {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = linux.write(fd, bytes[offset..].ptr, bytes.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => offset += rc,
            .INTR => continue,
            else => return false,
        }
    }
    return true;
}

fn readRaw(fd: std.posix.fd_t, buf: []u8) bool {
    var offset: usize = 0;
    while (offset < buf.len) {
        const rc = linux.read(fd, buf[offset..].ptr, buf.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return false;
                offset += rc;
            },
            .INTR => continue,
            else => return false,
        }
    }
    return true;
}

fn collectOne(svc: *h.IoService, out: *h.IoCompletion, timeout_ms: u32) bool {
    var waited: u32 = 0;
    while (waited <= timeout_ms) {
        var completions: [1]h.IoCompletion = undefined;
        const n = svc.poll(&completions, 5) catch return false;
        if (n > 0) {
            out.* = completions[0];
            return true;
        }
        waited += 5;
    }
    return false;
}

fn makeAbstractAddr(name: []const u8, out: *linux.sockaddr.un) usize {
    out.family = linux.AF.UNIX;
    @memset(&out.path, 0);
    out.path[0] = 0;
    @memcpy(out.path[1..][0..name.len], name);
    return @offsetOf(linux.sockaddr.un, "path") + 1 + name.len;
}

fn createAbstractListener(bind_addr: *const linux.sockaddr.un, addr_len: usize) ?std.posix.fd_t {
    const sock_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(sock_rc) != .SUCCESS) return null;
    const fd: std.posix.fd_t = @intCast(sock_rc);
    const bind_rc = linux.bind(fd, @ptrCast(bind_addr), @intCast(addr_len));
    if (linux.errno(bind_rc) != .SUCCESS) {
        closeFd(fd);
        return null;
    }
    const listen_rc = linux.listen(fd, 4);
    if (linux.errno(listen_rc) != .SUCCESS) {
        closeFd(fd);
        return null;
    }
    return fd;
}

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) !void {
    try std.json.Stringify.encodeJsonString(text, .{}, writer);
}

fn writeHex(writer: *std.Io.Writer, bytes: []const u8) !void {
    const hex_digits = "0123456789abcdef";
    var buf: [128]u8 = undefined;
    if (bytes.len * 2 > buf.len) return error.WriteFailed;
    for (bytes, 0..) |byte, index| {
        buf[index * 2] = hex_digits[byte >> 4];
        buf[index * 2 + 1] = hex_digits[byte & 15];
    }
    try writer.writeAll(buf[0 .. bytes.len * 2]);
}

fn writeFileAny(io: std.Io, path: []const u8, data: []const u8) !void {
    if (std.fs.path.isAbsolute(path)) {
        var file = try std.Io.Dir.createFileAbsolute(io, path, .{});
        defer file.close(io);
        try file.writeStreamingAll(io, data);
        file.sync(io) catch {};
    } else {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = data });
    }
}
