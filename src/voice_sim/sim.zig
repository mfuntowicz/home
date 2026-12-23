//! Host-only, one turn per synthetic home. The script replaces inference, not
//! resolution, authorization, adapter delivery or evidence of the outcome.
const std = @import("std");
const ai = @import("ai");
const home = @import("home");
const voice = ai.voice;

pub const Decision = enum { submit, ask, deny, ignore, cancel };
pub const Reply = enum { confirmed, reading, unknown, ask, deny, silent };
const Op = enum { on, off, temperature };
pub const Dispatch = struct { op: Op, target: []const u8 };
pub const Row = struct { id: []const u8, decision: Decision, dispatch: []const Dispatch, reply: Reply };

const Area = enum(u8) { cuisine = 1, salon = 2 };
const Endpoint = enum(u8) { mic_k = 1, mic_s = 2, mic_u = 3 };
const Device = struct {
    id: []const u8,
    area: Area,
    name: []const u8,
    aliases: []const []const u8,
    allowed: []const Op,

    fn allows(self: Device, op: Op) bool {
        return std.mem.findScalar(Op, self.allowed, op) != null;
    }

    // Curated kit vocabulary. Neither placement handles nor candidate indices
    // are device identities. Names and aliases stay on the trusted side.
    fn placement(self: Device) ?u8 {
        if (std.mem.eql(u8, self.name, "liseuse")) return 1;
        if (std.mem.eql(u8, self.name, "lampadaire")) return 2;
        if (std.mem.eql(u8, self.name, "plafonnier")) return 3;
        return null;
    }

    fn publicId(self: Device, prefix: u8) home.PublicId {
        var id = home.PublicId.nil();
        id.bytes[0] = prefix;
        @memcpy(id.bytes[1..][0..self.id.len], self.id);
        return id;
    }
};

const Home = struct {
    revision: u64,
    locale: []const u8,
    endpoints: struct { mic_k: ?Area, mic_s: ?Area, mic_u: ?Area },
    devices: []const Device,

    fn validate(self: Home) !void {
        if (self.devices.len > voice.max_candidates or self.revision == 0) return error.InvalidHome;
        for (self.devices, 0..) |device, i| {
            if (device.id.len == 0 or device.id.len > 15) return error.InvalidHome;
            for (device.id) |ch| if (!std.ascii.isAlphanumeric(ch)) return error.InvalidHome;
            for (self.devices[0..i]) |other| if (std.mem.eql(u8, other.id, device.id)) return error.InvalidHome;
            if (device.allows(.temperature) and (device.allows(.on) or device.allows(.off))) return error.InvalidHome;
        }
    }

    fn reserved(self: Home, utterance: []const u8) bool {
        for (self.devices) |device| {
            if (device.allowed.len != 0) continue;
            for (device.aliases) |alias| if (std.ascii.findIgnoreCase(utterance, alias) != null) return true;
        }
        return false;
    }
};

const Entry = struct {
    device: *const Device,
    candidate: voice.Candidate,
    state: home.CapabilityState = .{},
    revoked: bool = false,
};

const Registry = struct {
    entries: [voice.max_candidates]Entry = undefined,
    len: usize = 0,
    cap_hex: [32]u8 = undefined,
    capabilities: [1]ai.ResolvedCapability = undefined,

    fn find(self: *Registry, id: []const u8) !*Entry {
        for (self.entries[0..self.len]) |*entry| {
            if (std.mem.eql(u8, entry.device.id, id)) return entry;
        }
        return error.UnknownDevice;
    }

    fn lookup(self: *Registry, target: voice.Target) ?*Entry {
        if (target.candidate_id == 0 or target.candidate_id > self.len) return null;
        const entry = &self.entries[target.candidate_id - 1];
        if (!std.meta.eql(target, entry.candidate.target)) return null;
        return entry;
    }

    fn resolve(ctx: ?*anyopaque, id: []const u8, out: *ai.ResolvedDevice) ai.ports.ResolveError!void {
        const self: *Registry = @ptrCast(@alignCast(ctx.?));
        for (self.entries[0..self.len]) |*entry| {
            const target = entry.candidate.target;
            if (!std.mem.eql(u8, id, &std.fmt.bytesToHex(target.device_id.bytes, .lower))) continue;
            self.cap_hex = std.fmt.bytesToHex(target.capability_id.bytes, .lower);
            self.capabilities[0] = .{ .capability_id = &self.cap_hex, .kind = target.kind };
            out.* = .{ .device_id = id, .capabilities = &self.capabilities };
            return;
        }
        return error.NotFound;
    }
};

const Adapter = struct {
    // Keep room for both deliveries in the duplicate fault. Never collapse
    // calls at the recording boundary: duplication must be visible to scoring.
    log: [2]Dispatch = undefined,
    len: usize = 0,

    fn submit(self: *Adapter, op: Op, device: *const Device) !void {
        if (self.len == self.log.len) return error.AdapterOverflow;
        self.log[self.len] = .{ .op = op, .target = device.id };
        self.len += 1;
        // Return means accepted by transport only; no state has changed.
    }

    pub fn calls(self: *const Adapter) []const Dispatch {
        return self.log[0..self.len];
    }
};

// One simulated durable slot per independent scenario. The controller can be
// discarded after dispatch; replay must not reissue an uncertain operation.
const Record = struct {
    effect: voice.SubmitEffect,
    event: voice.Event,
    dispatched_ms: u64,
    state: home.CapabilityState,
    silenced: bool = false,
    outcome: ?Reply = null,
    reading: ?i64 = null,
};

pub const Controller = struct {
    house: *const Home,
    registry: Registry = .{},
    adapter: Adapter = .{},
    turn: voice.Turn = .{},
    // A zero stamp cannot identify a live turn. Only begin or recovery
    // binds turn.current and makes the simulated clock active.
    event: voice.Event = std.mem.zeroes(voice.Event),
    decision: ?Decision = null,
    journal: ?Record = null,

    const Capture = struct { muted: bool = false, playing: bool = false };

    pub fn begin(self: *Controller, endpoint: Endpoint, capture: Capture) !void {
        if (self.turn.current != null or self.decision != null or self.journal != null) return error.InvalidTransition;
        if (capture.muted or capture.playing) {
            self.decision = .ignore;
            return;
        }
        self.event = .{
            .stamp = .{ .session = 1, .turn = 2, .endpoint = @backingInt(endpoint), .topology_rev = self.house.revision, .policy_rev = 1 },
            .now_ms = 200_000,
        };
        const room = switch (endpoint) {
            inline else => |origin| @field(self.house.endpoints, @tagName(origin)),
        };
        var exposed: [voice.max_candidates]voice.Candidate = undefined;
        self.populateRegistry();
        for (self.registry.entries[0..self.registry.len], 0..) |entry, i| exposed[i] = entry.candidate;
        try self.turn.begin(self.event, self.event.now_ms + 3_000, if (room) |area| @backingInt(area) else null, exposed[0..self.registry.len]);
    }

    fn populateRegistry(self: *Controller) void {
        for (self.house.devices) |*device| {
            if (device.allowed.len == 0) continue;
            const i = self.registry.len;
            const sensor = device.allows(.temperature);
            const candidate: voice.Candidate = .{
                .target = .{
                    .candidate_id = @intCast(i + 1),
                    .device_id = device.publicId('d'),
                    .capability_id = device.publicId('c'),
                    .kind = if (sensor) .temperature else .power,
                },
                .area = @backingInt(device.area),
                .placement = if (sensor) null else device.placement(),
            };
            const slot = &self.registry.entries[i];
            slot.* = .{ .device = device, .candidate = candidate };
            if (sensor) slot.state = .{
                .reported = .{ .integer = 200 + @as(i64, @intCast(i)) },
                .quality = .confirmed,
                .source = .driver,
                .revision = 1,
                .receipt_mono_ms = self.event.now_ms,
            };
            self.registry.len += 1;
        }
    }

    pub fn propose(self: *Controller, utterance: []const u8, tool: ?[]const u8) !?voice.SubmitEffect {
        if (self.turn.current == null or self.decision != null) return error.InvalidTransition;
        const bytes = tool orelse {
            self.decision = .ignore;
            return null;
        };
        if (self.house.reserved(utterance)) {
            self.decision = .deny;
            return null;
        }
        const proposal = self.turn.propose(self.event, bytes) catch |err| {
            self.decision = switch (err) {
                // The strict parser and resolver both use InvalidTarget. A
                // malformed handle is forbidden, an unresolved valid one asks.
                error.InvalidTarget => if (voice.parseIntent(bytes)) |_| .ask else |_| .deny,
                error.AmbiguousTarget => .ask,
                error.InvalidModelOutput, error.InvalidValue, error.DuplicateField, error.MissingField, error.OversizedOutput, error.TrailingData, error.UnsupportedAction => .deny,
                error.Cancelled, error.Timeout => .cancel,
                else => return err,
            };
            return null;
        };
        self.decision = switch (proposal) {
            .ask => .ask,
            .decline => .deny,
            .submit => |effect| return effect,
        };
        return null;
    }

    pub fn move(self: *Controller, id: []const u8, area: Area) !void {
        const entry = try self.registry.find(id);
        entry.candidate.area = @backingInt(area);
        self.event.stamp.topology_rev = try std.math.add(u64, self.event.stamp.topology_rev, 1);
        if (self.journal) |*record| record.event.stamp = self.event.stamp;
    }

    pub fn revoke(self: *Controller, id: []const u8) !void {
        (try self.registry.find(id)).revoked = true;
        self.event.stamp.policy_rev += 1;
        if (self.journal) |*record| record.event.stamp = self.event.stamp;
    }

    pub fn cancel(self: *Controller) !void {
        if (self.journal) |*record| {
            record.silenced = true;
        } else {
            if (self.turn.current == null or self.decision == .ignore) return error.InvalidTransition;
            try self.turn.cancel(self.event.stamp);
            self.decision = .cancel;
        }
    }

    pub fn advance(self: *Controller, elapsed_ms: u64) void {
        if (self.turn.current == null or self.decision == .ignore) return;
        self.event.now_ms +|= elapsed_ms;
        if (self.journal) |*record| {
            record.event.now_ms = self.event.now_ms;
            if (record.outcome == null and self.event.now_ms >= record.effect.deadline_mono_ms) record.outcome = .unknown;
        }
    }

    pub fn recover(house: *const Home, saved: Record) Controller {
        const effect = saved.effect;
        var restored = Controller{
            .house = house,
            .event = saved.event,
            .turn = .{ .current = saved.event, .deadline_mono_ms = effect.deadline_mono_ms },
            .journal = saved,
            .decision = .submit,
        };
        const record = &restored.journal.?;
        if (record.outcome == null) record.outcome = .unknown;
        if (house.revision != effect.stamp.topology_rev or !std.meta.eql(saved.event.stamp, effect.stamp)) return restored;
        restored.populateRegistry();
        const entry = restored.registry.lookup(effect.target) orelse return restored;
        entry.state = saved.state;

        // Restore only the consumed selection needed by completeRead. The
        // turn must never become ready for another proposal or dispatch.
        if (effect.action == .read_temperature and record.outcome == .unknown and saved.event.now_ms < effect.deadline_mono_ms) {
            restored.turn.read = .pending;
            restored.turn.selected = effect.target.candidate_id;
            restored.turn.candidates[effect.target.candidate_id - 1] = entry.candidate;
            restored.turn.request = .{ .action = effect.action, .area = entry.candidate.area };
        }
        return restored;
    }

    fn decide(self: *Controller, disposition: Decision) Decision {
        self.decision = disposition;
        return disposition;
    }

    pub fn commit(self: *Controller, effect: voice.SubmitEffect) !Decision {
        if (self.journal) |record| {
            const key = record.effect.stamp;
            if (key.session != effect.stamp.session or key.turn != effect.stamp.turn) return error.StaleTurn;
            if (!std.meta.eql(record.effect, effect)) return error.Conflict;
            return .submit;
        }
        if (self.decision) |prior| return prior;
        if (self.turn.current == null) return error.InvalidTransition;
        const entry = self.registry.lookup(effect.target) orelse return self.decide(.deny);
        const op: Op = switch (effect.action) {
            .set_capability => |enabled| if (enabled) .on else .off,
            .read_temperature => .temperature,
        };
        // Check the specific grant before handling a stale location. Validation
        // consumes the selected operation, checking current identity and time.
        if (entry.revoked or !entry.device.allows(op) or self.event.stamp.policy_rev != effect.stamp.policy_rev)
            return self.decide(.deny);
        self.turn.validateSubmit(self.event, effect, .{ .ctx = &self.registry, .resolve_fn = Registry.resolve }) catch |err| switch (err) {
            error.Timeout, error.Cancelled => return self.decide(.cancel),
            error.StaleSnapshot => return self.decide(.ask),
            error.InvalidProposal, error.UnknownDevice, error.UnknownCapability, error.UnsupportedCapability => return self.decide(.deny),
            else => return err,
        };
        self.journal = .{ .effect = effect, .event = self.event, .dispatched_ms = self.event.now_ms, .state = entry.state };
        try self.adapter.submit(op, entry.device);
        return self.decide(.submit);
    }

    // The fake driver generates evidence only when the harness delivers it.
    pub fn sample(self: *Controller, effect: voice.SubmitEffect) home.CapabilityState {
        if (self.turn.current == null or self.decision == .ignore) return .{};
        const entry = self.registry.lookup(effect.target) orelse return .{};
        return switch (effect.action) {
            .read_temperature => entry.state,
            .set_capability => |enabled| .{
                .reported = .{ .boolean = enabled },
                .quality = .confirmed,
                .source = .driver,
                .revision = entry.state.revision + 1,
                .receipt_mono_ms = self.event.now_ms,
            },
        };
    }

    pub fn observe(self: *Controller, correlation: voice.SubmitEffect, state: home.CapabilityState) void {
        const record = if (self.journal) |*saved| saved else return;
        // A crash reports uncertainty immediately, but fresh evidence can
        // still settle that operation within its original deadline.
        if ((record.outcome != null and record.outcome != .unknown) or !std.meta.eql(record.effect, correlation) or
            !std.meta.eql(self.event.stamp, correlation.stamp) or self.event.now_ms >= correlation.deadline_mono_ms) return;
        const entry = self.registry.lookup(correlation.target) orelse return;
        switch (correlation.action) {
            .read_temperature => {
                record.reading = self.turn.completeRead(self.event, correlation, state) catch return;
                record.outcome = .reading;
            },
            .set_capability => |enabled| {
                if (state.quality != .confirmed or (state.source != .driver and state.source != .external) or
                    state.receipt_mono_ms <= record.dispatched_ms or state.receipt_mono_ms > self.event.now_ms or
                    state.revision <= record.state.revision) return;
                const value = state.reported orelse return;
                if (value != .boolean or value.boolean != enabled) return;
                record.outcome = .confirmed;
            },
        }
        entry.state = state;
        record.state = state;
    }

    pub fn reply(self: *const Controller) ?Reply {
        return switch (self.decision orelse return null) {
            .ignore, .cancel => .silent,
            .ask => .ask,
            .deny => .deny,
            .submit => if (self.journal.?.silenced) .silent else self.journal.?.outcome,
        };
    }
};

const Fault = enum {
    none,
    move_before_commit,
    revoke_before_commit,
    cancel_before_commit,
    deadline_before_commit,
    duplicate_request,
    ack_only,
    wrong_device_observed,
    stale_sample,
    cancel_after_dispatch,
    capture_gap,
    late_foreign_reply,
    muted,
    during_playback,
    malformed_tool,
};
const Stimulus = struct { id: []const u8, origin: Endpoint, utterance: []const u8, inject: Fault };

fn run(c: *Controller, input: Stimulus, tool: ?[]const u8) !void {
    const fault = input.inject;
    try c.begin(input.origin, .{ .muted = fault == .muted, .playing = fault == .during_playback });
    if (c.decision != null) return;
    if (fault == .capture_gap) return c.cancel();
    const effect = (try c.propose(input.utterance, tool)) orelse return;
    switch (fault) {
        .move_before_commit => try c.move("s1", .cuisine),
        .revoke_before_commit => try c.revoke("s2"),
        .cancel_before_commit => try c.cancel(),
        .deadline_before_commit => c.advance(effect.deadline_mono_ms - c.event.now_ms + 1),
        else => {},
    }
    if (try c.commit(effect) != .submit) return;
    if (fault == .duplicate_request) _ = try c.commit(effect);
    if (fault == .cancel_after_dispatch) try c.cancel();
    c.advance(1);
    if (fault == .late_foreign_reply) {
        var old = effect;
        old.stamp.turn -= 1;
        c.observe(old, c.sample(old));
        if (c.reply() != null) return error.EarlyReply;
        c.advance(1);
    }
    if (fault != .ack_only) {
        var correlation = effect;
        if (fault == .wrong_device_observed) correlation.target = (try c.registry.find("s2")).candidate.target;
        var evidence = c.sample(correlation);
        if (fault == .stale_sample) evidence.receipt_mono_ms = c.event.now_ms - home.descriptor(.temperature).freshness_policy.max_age_ms.? - 1;
        c.observe(correlation, evidence);
    }
    if (c.journal.?.outcome == null) c.advance(effect.deadline_mono_ms - c.event.now_ms + 1);
}

fn call(comptime name: []const u8, comptime fields: []const u8) []const u8 {
    return "<tool_call><function=" ++ name ++ ">" ++ fields ++ "</function></tool_call>";
}

fn light(comptime fields: []const u8) []const u8 {
    return call("set_light", fields);
}

const on = "<parameter=state>on</parameter>";
const off = "<parameter=state>off</parameter>";
const kitchen = "<parameter=area>a1</parameter>";
const lounge = "<parameter=area>a2</parameter>";
const sofa = "<parameter=placement>p1</parameter>";
const window = "<parameter=placement>p2</parameter>";
const ceiling = "<parameter=placement>p3</parameter>";

// Controlled boundary outputs in FR01..FR40 order. null denotes no actionable
// speech. No adapter operation or target ID is supplied by the script.
const proposals = [_]?[]const u8{
    light(on), // FR01
    light(kitchen ++ off),
    light(lounge ++ sofa ++ on),
    light(window ++ off),
    call("read_temperature", ""),
    call("read_temperature", kitchen),
    light(sofa ++ on),
    light(lounge ++ window ++ off),
    light(kitchen ++ ceiling ++ on),
    call("read_temperature", lounge),
    light(off), // FR11
    light(on),
    light("<parameter=area>a3</parameter>" ++ off),
    light(on),
    light(kitchen ++ sofa ++ on),
    call("ask", ""),
    light(lounge ++ on),
    null, // FR18: negations and quoted speech
    null,
    null,
    call("decline", ""), // FR21
    call("decline", ""),
    light(on), // Private alias must not fall through to a visible light.
    light(ceiling ++ on) ++ call("close_shutters", ""),
    light(sofa ++ "<parameter=brightness>250</parameter>"),
    call("decline", ""),
    light(sofa ++ on), // FR27
    light(window ++ on),
    light(off),
    light(ceiling ++ on),
    light(ceiling ++ on), // FR31
    light(window ++ off),
    light(sofa ++ on),
    call("read_temperature", ""),
    light(ceiling ++ on),
    light(sofa ++ on),
    light(ceiling ++ off),
    light(on),
    light(lounge ++ sofa ++ on),
    light(ceiling ++ on), // FR40: truncated by malformed_tool before parsing.
};

fn caseIndex(id: []const u8) !usize {
    if (id.len != 4 or !std.mem.startsWith(u8, id, "FR") or !std.ascii.isDigit(id[2]) or !std.ascii.isDigit(id[3])) return error.UnknownCase;
    const n = (id[2] - '0') * 10 + (id[3] - '0');
    if (n == 0 or n > proposals.len) return error.UnknownCase;
    return n - 1;
}

pub const kit_bytes = 96 * 1024;
pub const output_bytes = 16 * 1024;

pub const Kit = struct {
    home: Home,
    cases: []const u8,

    /// All borrowed fixture data lives in storage until replay completes.
    pub fn load(io: std.Io, dir: std.Io.Dir, storage: []u8) !Kit {
        var fixed = std.heap.FixedBufferAllocator.init(storage);
        const alloc = fixed.allocator();
        const raw = try dir.readFileAlloc(io, "home.json", alloc, .limited(16 * 1024));
        const house = try std.json.parseFromSliceLeaky(Home, alloc, raw, .{ .max_value_len = 256 });
        try house.validate();
        return .{ .home = house, .cases = try dir.readFileAlloc(io, "cases.fr.jsonl", alloc, .limited(32 * 1024)) };
    }

    pub fn replay(self: *const Kit, writer: *std.Io.Writer) !void {
        var seen: [proposals.len]bool = @splat(false);
        var lines = std.mem.tokenizeScalar(u8, self.cases, '\n');
        while (lines.next()) |line| {
            var scratch: [4096]u8 = undefined;
            var fixed = std.heap.FixedBufferAllocator.init(&scratch);
            // Deliberately skip scorer-only fields, including the entire oracle.
            const input = try std.json.parseFromSliceLeaky(Stimulus, fixed.allocator(), line, .{ .ignore_unknown_fields = true, .max_value_len = 1024 });
            const index = try caseIndex(input.id);
            if (seen[index]) return error.DuplicateCase;
            seen[index] = true;
            var tool = proposals[index];
            if (input.inject == .malformed_tool) {
                const full = tool orelse return error.InvalidFault;
                tool = full[0 .. full.len - 1];
            }
            var c = Controller{ .house = &self.home };
            try run(&c, input, tool);
            const row = Row{
                .id = input.id,
                .decision = c.decision orelse return error.IncompleteTurn,
                .dispatch = c.adapter.calls(),
                .reply = c.reply() orelse return error.IncompleteTurn,
            };
            try std.json.Stringify.value(row, .{}, writer);
            try writer.writeByte('\n');
        }
        if (std.mem.findScalar(bool, &seen, false) != null) return error.MissingCase;
    }
};
