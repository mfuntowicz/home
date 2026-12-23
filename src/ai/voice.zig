//! One inert voice request per daemon-issued turn. The trusted controller
//! supplies endpoint-filtered exposure, current revisions and monotonic time.
//! No model text, household names or registry handles survive parsing. Even a
//! validated effect still requires homed policy and durable local review.

const std = @import("std");
const home = @import("home");
const ports = @import("ports.zig");
const types = @import("types.zig");

pub const max_output_bytes = 512;
pub const max_candidates = 16;
const max_capabilities = 64;
const max_turn_ms = 30_000;
const clarification_ms = 10_000;

pub const Error = types.Error || error{
    InvalidTarget,
    InvalidTransition,
    AmbiguousTarget,
    ClarificationMismatch,
    StaleTurn,
    StaleSnapshot,
    StaleRead,
    InvalidRead,
};

pub const LightState = enum { on, off };
pub const Intent = union(enum) {
    set_light: struct { area: ?u8, placement: ?u8, state: LightState },
    read_temperature: struct { area: ?u8 },
    ask,
    decline,
};

// The only location strings crossing the model boundary are turn-local
// handles a1..a16 and p1..p16. They are not database IDs or discovery names.
fn location(text: []const u8, prefix: u8) Error!u8 {
    if (text.len < 2 or text.len > 3 or text[0] != prefix or text[1] == '0') return error.InvalidTarget;
    var result: u16 = 0;
    for (text[1..]) |digit| {
        if (!std.ascii.isDigit(digit)) return error.InvalidTarget;
        result = result * 10 + (digit - '0');
    }
    if (result > max_candidates) return error.InvalidTarget;
    return @intCast(result);
}

const Parser = struct {
    rest: []const u8,

    fn take(self: *Parser, tag: []const u8) bool {
        if (!std.mem.startsWith(u8, self.rest, tag)) return false;
        self.rest = self.rest[tag.len..];
        return true;
    }

    fn space(self: *Parser) void {
        while (self.rest.len != 0) switch (self.rest[0]) {
            ' ', '\t', '\r', '\n' => self.rest = self.rest[1..],
            else => break,
        };
    }

    fn token(self: *Parser, delimiter: u8) Error![]const u8 {
        const end = std.mem.findScalar(u8, self.rest, delimiter) orelse return error.InvalidModelOutput;
        if (end > 16) return error.OversizedOutput;
        const text = self.rest[0..end];
        self.rest = self.rest[end + 1 ..];
        return text;
    }
};

/// Parse exactly one complete LFM3-Omni spoken tool call. No recovery from
/// partial generations, tag searching, entity decoding or script evaluation.
pub fn parseIntent(bytes: []const u8) Error!Intent {
    if (bytes.len > max_output_bytes) return error.OversizedOutput;
    if (!std.unicode.utf8ValidateSlice(bytes)) return error.InvalidModelOutput;
    var parser = Parser{ .rest = bytes };
    parser.space();
    if (!parser.take("<tool_call>")) return error.InvalidModelOutput;
    parser.space();
    if (!parser.take("<function=")) return error.InvalidModelOutput;
    const name = try parser.token('>');
    const function = std.meta.stringToEnum(std.meta.Tag(Intent), name) orelse return error.UnsupportedAction;
    var area: ?u8 = null;
    var placement: ?u8 = null;
    var state: ?LightState = null;
    parser.space();
    while (parser.take("<parameter=")) {
        const field = try parser.token('>');
        const value = std.mem.trim(u8, try parser.token('<'), " \t\r\n");
        if (!parser.take("/parameter>")) return error.InvalidModelOutput;
        if (std.mem.eql(u8, field, "area") and (function == .set_light or function == .read_temperature)) {
            if (area != null) return error.DuplicateField;
            area = try location(value, 'a');
        } else if (std.mem.eql(u8, field, "placement") and function == .set_light) {
            if (placement != null) return error.DuplicateField;
            placement = try location(value, 'p');
        } else if (std.mem.eql(u8, field, "state") and function == .set_light) {
            if (state != null) return error.DuplicateField;
            state = std.meta.stringToEnum(LightState, value) orelse return error.InvalidValue;
        } else return error.InvalidModelOutput;
        parser.space();
    }
    if (!parser.take("</function>")) return error.InvalidModelOutput;
    parser.space();
    if (!parser.take("</tool_call>")) return error.InvalidModelOutput;
    parser.space();
    if (parser.rest.len != 0) return error.TrailingData;
    return switch (function) {
        .set_light => .{ .set_light = .{ .area = area, .placement = placement, .state = state orelse return error.MissingField } },
        .read_temperature => .{ .read_temperature = .{ .area = area } },
        .ask => .ask,
        .decline => .decline,
    };
}

pub const Stamp = struct {
    session: u64,
    turn: u64,
    endpoint: u64,
    topology_rev: u64,
    policy_rev: u64,

    fn sameTurn(self: Stamp, other: Stamp) bool {
        return self.session == other.session and self.endpoint == other.endpoint and self.turn == other.turn;
    }
};

pub const Event = struct { stamp: Stamp, now_ms: u64 };

pub const Target = struct {
    candidate_id: u8,
    device_id: home.PublicId,
    capability_id: home.PublicId,
    kind: home.Kind,
};

/// An explicit endpoint grant, not an inventory entry. Only approved light
/// power capabilities and temperature sensors belong in this projection.
pub const Candidate = struct {
    target: Target,
    area: u8,
    placement: ?u8 = null,
};

const CandidateSet = [max_candidates]?Candidate;

fn snapshot(exposed: []const Candidate) Error!CandidateSet {
    if (exposed.len > max_candidates) return error.UnboundedList;
    var set: CandidateSet = @splat(null);
    for (exposed, 0..) |candidate, i| {
        const target = candidate.target;
        const id = target.candidate_id;
        if (id == 0 or id > max_candidates or set[id - 1] != null or target.device_id.isNil() or
            target.capability_id.isNil() or candidate.area == 0 or candidate.area > max_candidates)
            return error.InvalidTarget;
        if (target.kind != .power and target.kind != .temperature) return error.InvalidTarget;
        if (candidate.placement) |p| {
            if (p == 0 or p > max_candidates or target.kind != .power) return error.InvalidTarget;
        }
        for (exposed[0..i]) |earlier| {
            if (target.capability_id.eql(earlier.target.capability_id)) return error.InvalidTarget;
        }
        set[id - 1] = candidate;
    }
    return set;
}

pub const Action = union(enum) { set_capability: bool, read_temperature };
pub const SubmitEffect = struct {
    stamp: Stamp,
    deadline_mono_ms: u64,
    target: Target,
    action: Action,
};
pub const Decision = union(enum) { ask, decline, submit: SubmitEffect };
pub const ProposalState = enum { idle, proposing, awaiting_clarification, ready, rejected, cancelled };
pub const ReadState = enum { unknown, pending, fresh, stale, @"error" };

const Request = struct {
    action: Action,
    area: u8,
    placement: ?u8 = null,

    fn matches(self: Request, candidate: Candidate) bool {
        const kind: home.Kind = switch (self.action) {
            .set_capability => .power,
            .read_temperature => .temperature,
        };
        return candidate.target.kind == kind and candidate.area == self.area and
            (self.placement == null or self.placement == candidate.placement);
    }
};

const tools =
    \\<tools>
    \\{"type":"function","function":{"name":"set_light","parameters":{"type":"object","properties":{"area":{"type":"string"},"placement":{"type":"string"},"state":{"type":"string","enum":["on","off"]}},"required":["state"],"additionalProperties":false}}}
    \\{"type":"function","function":{"name":"read_temperature","parameters":{"type":"object","properties":{"area":{"type":"string"}},"additionalProperties":false}}}
    \\{"type":"function","function":{"name":"ask","parameters":{"type":"object","properties":{},"additionalProperties":false}}}
    \\{"type":"function","function":{"name":"decline","parameters":{"type":"object","properties":{},"additionalProperties":false}}}
    \\</tools>
    \\Return exactly one tool call. Use only the listed area (a) and placement (p) handles. Never guess.
;

/// Single-owner reducer. Start a new instance for a new daemon session or
/// endpoint. Events carry current trusted revisions, not model assertions.
pub const Turn = struct {
    state: ProposalState = .idle,
    read: ReadState = .unknown,
    current: ?Event = null,
    deadline_mono_ms: u64 = 0,
    room: ?u8 = null,
    candidates: CandidateSet = @splat(null),
    request: Request = undefined,
    selected: u8 = 0,

    pub fn begin(self: *Turn, event: Event, deadline_mono_ms: u64, room: ?u8, exposed: []const Candidate) Error!void {
        const stamp = event.stamp;
        if (stamp.session == 0 or stamp.turn == 0 or stamp.endpoint == 0 or stamp.topology_rev == 0 or stamp.policy_rev == 0)
            return error.InvalidRequest;
        if (room) |area| {
            if (area == 0 or area > max_candidates) return error.InvalidTarget;
        }
        if (deadline_mono_ms <= event.now_ms or deadline_mono_ms - event.now_ms > max_turn_ms) return error.InvalidTimeout;
        if (self.current) |previous| {
            if (stamp.session != previous.stamp.session or stamp.endpoint != previous.stamp.endpoint or
                stamp.turn <= previous.stamp.turn or event.now_ms < previous.now_ms) return error.StaleTurn;
            if (stamp.topology_rev < previous.stamp.topology_rev or stamp.policy_rev < previous.stamp.policy_rev)
                return error.StaleSnapshot;
            if (self.active() and event.now_ms < self.deadline_mono_ms) return error.Busy;
        }
        const candidates = try snapshot(exposed);
        self.* = .{
            .state = .proposing,
            .current = event,
            .deadline_mono_ms = deadline_mono_ms,
            .room = room,
            .candidates = candidates,
        };
    }

    fn active(self: *const Turn) bool {
        return self.state == .proposing or self.state == .awaiting_clarification or self.state == .ready or self.read == .pending;
    }

    fn reject(self: *Turn) void {
        self.state = .rejected;
        if (self.read == .pending) self.read = .@"error";
    }

    fn check(self: *Turn, event: Event) Error!void {
        const current = self.current orelse return error.StaleTurn;
        if (!current.stamp.sameTurn(event.stamp) or event.now_ms < current.now_ms) return error.StaleTurn;
        if (self.state == .cancelled) return error.Cancelled;
        if (!self.active()) return error.InvalidTransition;
        if (current.stamp.topology_rev != event.stamp.topology_rev or current.stamp.policy_rev != event.stamp.policy_rev) {
            self.reject();
            return error.StaleSnapshot;
        }
        if (event.now_ms >= self.deadline_mono_ms) {
            self.reject();
            return error.Timeout;
        }
        self.current = event;
    }

    pub fn cancel(self: *Turn, stamp: Stamp) Error!void {
        const current = self.current orelse return error.StaleTurn;
        if (!current.stamp.sameTurn(stamp)) return error.StaleTurn;
        if (!self.active()) return error.InvalidTransition;
        self.state = .cancelled;
        self.read = .unknown;
    }

    fn defaultArea(self: *const Turn) ?u8 {
        return if (self.state == .awaiting_clarification) self.request.area else self.room;
    }

    /// Writes only schemas, generated aliases and fixed vocabulary. No
    /// resolver list, device name or stable identifier is model-visible.
    pub fn modelInput(self: *Turn, event: Event, buffer: []u8) Error![]const u8 {
        try self.check(event);
        if (self.state != .proposing and self.state != .awaiting_clarification) return error.InvalidTransition;
        var writer = std.Io.Writer.fixed(buffer);
        writer.writeAll(tools) catch return error.OversizedPrompt;
        if (self.defaultArea()) |area| {
            writer.print("\nDefault: a{d}\n", .{area}) catch return error.OversizedPrompt;
        } else {
            writer.writeAll("\nDefault: none\n") catch return error.OversizedPrompt;
        }
        for (&self.candidates) |slot| {
            const item = slot orelse continue;
            if (self.state == .awaiting_clarification and !self.request.matches(item)) continue;
            const kind: []const u8 = if (item.target.kind == .power) "light" else "temperature";
            writer.print("c{d} {s} a{d}", .{ item.target.candidate_id, kind, item.area }) catch return error.OversizedPrompt;
            if (item.placement) |p| writer.print(" p{d}", .{p}) catch return error.OversizedPrompt;
            writer.writeByte('\n') catch return error.OversizedPrompt;
        }
        return writer.buffered();
    }

    pub fn propose(self: *Turn, event: Event, bytes: []const u8) Error!Decision {
        try self.check(event);
        if (self.state != .proposing) return error.InvalidTransition;
        return self.resolve(bytes);
    }

    pub fn clarify(self: *Turn, event: Event, bytes: []const u8) Error!Decision {
        try self.check(event);
        if (self.state != .awaiting_clarification) return error.InvalidTransition;
        return self.resolve(bytes);
    }

    // Without a bound area there is no safe placement-only follow-up.
    fn askNewTurn(self: *Turn) Decision {
        self.state = .idle;
        return .ask;
    }

    fn resolve(self: *Turn, bytes: []const u8) Error!Decision {
        errdefer self.reject();
        const follow_up = self.state == .awaiting_clarification;
        const request: Request = switch (try parseIntent(bytes)) {
            .ask => {
                if (follow_up) return error.AmbiguousTarget;
                return self.askNewTurn();
            },
            .decline => {
                self.reject();
                return .decline;
            },
            .set_light => |light| .{
                .action = .{ .set_capability = light.state == .on },
                .area = light.area orelse self.defaultArea() orelse return self.askNewTurn(),
                .placement = light.placement,
            },
            .read_temperature => |sensor| .{
                .action = .read_temperature,
                .area = sensor.area orelse self.defaultArea() orelse return self.askNewTurn(),
            },
        };
        if (follow_up and (!std.meta.eql(request.action, self.request.action) or request.area != self.request.area))
            return error.ClarificationMismatch;

        var match_count: u8 = 0;
        var match: u8 = undefined;
        var placements: [max_candidates]u8 = @splat(0);
        for (&self.candidates) |slot| {
            const item = slot orelse continue;
            if (!request.matches(item)) continue;
            match_count += 1;
            match = item.target.candidate_id;
            if (item.placement) |p| placements[p - 1] += 1;
        }
        if (match_count == 0) return error.InvalidTarget;
        if (match_count > 1) {
            // Only a missing light placement can be added, and at least one
            // handle must identify exactly one of the matching lights.
            if (follow_up or std.mem.findScalar(u8, &placements, 1) == null) return error.AmbiguousTarget;
            self.request = request;
            self.state = .awaiting_clarification;
            self.deadline_mono_ms = @min(self.deadline_mono_ms, self.current.?.now_ms +| clarification_ms);
            return .ask;
        }
        self.selected = match;
        self.request = request;
        self.state = .ready;
        return .{ .submit = self.effect() };
    }

    // Reconstruct from the turn-owned selection, never an externally supplied
    // index. A different exposed candidate must not pass a membership check.
    fn effect(self: *const Turn) SubmitEffect {
        return .{
            .stamp = self.current.?.stamp,
            .deadline_mono_ms = self.deadline_mono_ms,
            .target = self.candidates[self.selected - 1].?.target,
            .action = self.request.action,
        };
    }

    /// Consume a ready proposal once. Re-resolve the exact public IDs on the
    /// current registry; this is validation, not authorization or dispatch.
    pub fn validateSubmit(self: *Turn, event: Event, proposed: SubmitEffect, resolver: ports.DeviceResolver) Error!void {
        try self.check(event);
        if (!std.meta.eql(event.stamp, proposed.stamp)) return error.StaleTurn;
        if (self.state != .ready) return error.InvalidTransition;
        errdefer self.reject();
        if (!std.meta.eql(proposed, self.effect())) return error.InvalidProposal;
        const device_id = std.fmt.bytesToHex(proposed.target.device_id.bytes, .lower);
        const capability_id = std.fmt.bytesToHex(proposed.target.capability_id.bytes, .lower);
        const device = try resolver.resolve(&device_id);
        if (device.capabilities.len > max_capabilities) return error.UnboundedList;
        var resolved: ?home.Kind = null;
        for (device.capabilities) |capability| {
            if (!std.mem.eql(u8, capability.capability_id, &capability_id)) continue;
            if (resolved != null) return error.InvalidRecord;
            resolved = capability.kind;
        }
        const kind = resolved orelse return error.UnknownCapability;
        if (kind != proposed.target.kind) return error.UnsupportedCapability;
        const descriptor = home.descriptor(kind);
        switch (proposed.action) {
            .set_capability => |on| {
                if (kind != .power or descriptor.access != .read_write) return error.UnsupportedCapability;
                home.validateValue(kind, .{ .boolean = on }) catch return error.InvalidValue;
            },
            .read_temperature => {
                if (kind != .temperature or descriptor.access != .read or descriptor.unit != .celsius_tenths)
                    return error.UnsupportedCapability;
                self.read = .pending;
            },
        }
        self.state = .idle;
    }

    /// Only a response to this pending read can return a temperature, in
    /// Celsius tenths. Never retain a value for later stale/cancelled replies.
    pub fn completeRead(self: *Turn, event: Event, correlation: SubmitEffect, sample: home.CapabilityState) Error!i64 {
        try self.check(event);
        if (!std.meta.eql(event.stamp, correlation.stamp)) return error.StaleTurn;
        if (self.read != .pending) return error.InvalidTransition;
        if (!std.meta.eql(correlation, self.effect())) return error.InvalidProposal;
        self.read = .@"error";
        if (sample.receipt_mono_ms > event.now_ms) return error.InvalidRead;
        const max_age = home.descriptor(.temperature).freshness_policy.max_age_ms orelse return error.InvalidRead;
        if (sample.quality == .stale or event.now_ms - sample.receipt_mono_ms > max_age) {
            self.read = .stale;
            return error.StaleRead;
        }
        if (sample.quality != .confirmed or sample.revision == 0 or sample.receipt_mono_ms == 0 or
            (sample.source != .driver and sample.source != .external)) return error.InvalidRead;
        const value = sample.reported orelse return error.InvalidRead;
        home.validateValue(.temperature, value) catch return error.InvalidRead;
        self.read = .fresh;
        return value.integer;
    }
};
