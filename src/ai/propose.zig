//! Feature 2: strict typed proposals and rule drafts. Proposals are inert
//! data awaiting local review; this module never dispatches physical writes.

const std = @import("std");
const home = @import("home");
const types = @import("types.zig");
const adapter = @import("adapter.zig");
const ports = @import("ports.zig");

fn write(writer: *std.Io.Writer, bytes: []const u8) Error!void {
    writer.writeAll(bytes) catch return error.OutOfMemory;
}

fn writeByte(writer: *std.Io.Writer, byte: u8) Error!void {
    writer.writeByte(byte) catch return error.OutOfMemory;
}

fn print(writer: *std.Io.Writer, comptime format: []const u8, args: anytype) Error!void {
    writer.print(format, args) catch return error.OutOfMemory;
}
const json = @import("json.zig");

const Error = types.Error;
const max_proposals: usize = 8;
const max_id_len: usize = 64;
const max_intent_bytes: usize = 2048;
const max_draft_rule_bytes: usize = 8 * 1024;
const allowed_rule_root_fields = [_][]const u8{ "v", "id", "when", "if", "then", "release" };

pub const ProposalAction = enum { set };

pub const ProposalValue = union(enum) {
    boolean: bool,
    integer: i64,
    symbol: []const u8,
    rgb: [3]u8,
};

pub const ExecutionState = enum { inert_requires_local_review };

pub const ActionProposal = struct {
    device_id: []const u8,
    capability_id: []const u8,
    action: ProposalAction,
    value: ProposalValue,
    review_required: bool = true,
    execution: ExecutionState = .inert_requires_local_review,
};

pub const ProposalSet = struct {
    proposals: []ActionProposal,
    backend: types.Backend = .unavailable,
    fallback: types.FallbackReason = .worker_unavailable,
    ttft_us: ?u64 = null,
    review_required: bool = true,
    automatic_physical_write: bool = false,

    pub fn deinit(self: *ProposalSet, allocator: std.mem.Allocator) void {
        for (self.proposals) |proposal| {
            allocator.free(@constCast(proposal.device_id));
            allocator.free(@constCast(proposal.capability_id));
            if (proposal.value == .symbol) allocator.free(@constCast(proposal.value.symbol));
        }
        allocator.free(self.proposals);
        self.* = .{
            .proposals = &.{},
            .backend = .unavailable,
            .fallback = .worker_unavailable,
            .ttft_us = null,
            .review_required = true,
            .automatic_physical_write = false,
        };
    }
};

pub const RuleDraft = struct {
    rule_json: []const u8,
    rule_id: []const u8,
    review_required: bool = true,
    automatic_physical_write: bool = false,
    backend: types.Backend = .unavailable,
    fallback: types.FallbackReason = .worker_unavailable,
    ttft_us: ?u64 = null,

    pub fn deinit(self: *RuleDraft, allocator: std.mem.Allocator) void {
        allocator.free(@constCast(self.rule_json));
        allocator.free(@constCast(self.rule_id));
        self.* = .{
            .rule_json = "",
            .rule_id = "",
            .review_required = true,
            .automatic_physical_write = false,
            .backend = .unavailable,
            .fallback = .worker_unavailable,
            .ttft_us = null,
        };
    }
};

pub const ProposalRequest = struct {
    intent: []const u8,
    cancellation: ?*home.Cancellation = null,
    parent_trace: ?home.TraceContext = null,
};

pub const DraftRuleRequest = ProposalRequest;

fn validId(text: []const u8) bool {
    if (text.len == 0 or text.len > max_id_len) return false;
    const first = text[0];
    if (!((first >= 'a' and first <= 'z') or (first >= 'A' and first <= 'Z') or (first >= '0' and first <= '9'))) return false;
    for (text[1..]) |ch| {
        const ok = (ch >= 'a' and ch <= 'z') or (ch >= 'A' and ch <= 'Z') or
            (ch >= '0' and ch <= '9') or ch == '.' or ch == '_' or ch == ':' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

fn parseProposalValue(value: json.Value) Error!ProposalValue {
    return switch (value) {
        .boolean => |flag| .{ .boolean = flag },
        .number => |raw| .{ .integer = json.parseStrictInteger(raw) orelse return error.InvalidValue },
        .string => |text| blk: {
            if (!validId(text) or json.containsForbiddenDirective(text)) return error.InvalidValue;
            break :blk .{ .symbol = text };
        },
        .array => |items| blk: {
            if (items.len != 3) return error.UnboundedList;
            var rgb: [3]u8 = undefined;
            for (items, 0..) |item, index| {
                const number = json.expectInteger(item) catch return error.WrongType;
                if (number < 0 or number > 255) return error.OutOfRange;
                rgb[index] = @intCast(number);
            }
            break :blk .{ .rgb = rgb };
        },
        .null, .object => return error.WrongType,
    };
}

fn validateCapabilityValue(
    kind: home.Kind,
    proposal_value: ProposalValue,
) Error!home.Value {
    const home_value: home.Value = switch (proposal_value) {
        .boolean => |flag| .{ .boolean = flag },
        .integer => |number| .{ .integer = number },
        .symbol => |symbol| .{ .symbol = symbol },
        .rgb => |rgb| .{ .rgb = rgb },
    };
    home.validateValue(kind, home_value) catch |err| return switch (err) {
        error.OutOfRange => error.OutOfRange,
        else => error.InvalidValue,
    };
    return home_value;
}

fn findCapability(
    device: ports.ResolvedDevice,
    capability_id: []const u8,
) ?ports.ResolvedCapability {
    for (device.capabilities) |capability| {
        if (std.mem.eql(u8, capability.capability_id, capability_id)) return capability;
    }
    return null;
}

fn validateProposalAgainstResolver(
    resolver: ports.DeviceResolver,
    proposal_value_json: json.Value,
) Error!ActionProposal {
    const fields = json.expectObject(proposal_value_json) catch return error.InvalidModelOutput;
    try json.rejectUnknownFields(fields, &.{ "device_id", "capability_id", "action", "value" });
    const device_text = json.expectString(try json.requireField(fields, "device_id"), max_id_len) catch return error.InvalidProposal;
    const capability_text = json.expectString(try json.requireField(fields, "capability_id"), max_id_len) catch return error.InvalidProposal;
    const action_text = json.expectString(try json.requireField(fields, "action"), 16) catch return error.InvalidProposal;
    if (!std.mem.eql(u8, action_text, "set")) return error.UnsupportedAction;
    if (!validId(device_text) or !validId(capability_text)) return error.InvalidProposal;
    const parsed_value = try parseProposalValue(try json.requireField(fields, "value"));
    const device = try resolver.resolve(device_text);
    const capability = findCapability(device, capability_text) orelse return error.UnknownCapability;
    const descriptor = home.descriptor(capability.kind);
    if (descriptor.access == .read) return error.UnsupportedCapability;
    _ = try validateCapabilityValue(capability.kind, parsed_value);
    return .{
        .device_id = device_text,
        .capability_id = capability_text,
        .action = .set,
        .value = parsed_value,
        .review_required = true,
        .execution = .inert_requires_local_review,
    };
}

fn buildOwnedProposal(
    allocator: std.mem.Allocator,
    source: ActionProposal,
) Error!ActionProposal {
    const device_id = try allocator.dupe(u8, source.device_id);
    errdefer allocator.free(device_id);
    const capability_id = try allocator.dupe(u8, source.capability_id);
    errdefer allocator.free(capability_id);
    var owned = source;
    owned.device_id = device_id;
    owned.capability_id = capability_id;
    if (owned.value == .symbol) {
        owned.value.symbol = try allocator.dupe(u8, owned.value.symbol);
    }
    return owned;
}

pub fn parseProposalSet(
    allocator: std.mem.Allocator,
    resolver: ports.DeviceResolver,
    raw_json: []const u8,
) Error!ProposalSet {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const value = json.parseStrict(arena.allocator(), raw_json, .{ .max_bytes = max_draft_rule_bytes }) catch return error.InvalidModelOutput;
    const fields = json.expectObject(value) catch return error.InvalidModelOutput;
    try json.rejectUnknownFields(fields, &.{"proposals"});
    const items = json.expectArray(try json.requireField(fields, "proposals")) catch return error.InvalidModelOutput;
    if (items.len == 0 or items.len > max_proposals) return error.UnboundedList;

    var validated: std.ArrayListUnmanaged(ActionProposal) = .empty;
    defer validated.deinit(allocator);
    for (items) |item| {
        try validated.append(allocator, try validateProposalAgainstResolver(resolver, item));
    }

    var proposals: std.ArrayListUnmanaged(ActionProposal) = .empty;
    errdefer {
        for (proposals.items) |proposal| {
            allocator.free(@constCast(proposal.device_id));
            allocator.free(@constCast(proposal.capability_id));
            if (proposal.value == .symbol) allocator.free(@constCast(proposal.value.symbol));
        }
        proposals.deinit(allocator);
    }
    for (validated.items) |proposal| {
        try proposals.append(allocator, try buildOwnedProposal(allocator, proposal));
    }
    return .{ .proposals = try proposals.toOwnedSlice(allocator) };
}

/// Public validation entry point for an already generated strict proposal
/// document. It never executes a proposal and requires local review.
pub fn validateProposal(
    allocator: std.mem.Allocator,
    resolver: ports.DeviceResolver,
    raw_json: []const u8,
) Error!ProposalSet {
    return parseProposalSet(allocator, resolver, raw_json);
}

fn buildKnownTargetsSection(
    writer: *std.Io.Writer,
    resolver: ports.DeviceResolver,
) Error!void {
    const devices = resolver.knownDevices() orelse return;
    if (devices.len == 0) return;
    try write(writer, ",\"allowed_targets\":[");
    for (devices, 0..) |device, device_index| {
        if (device_index != 0) try writeByte(writer, ',');
        try write(writer, "{\"device_id\":");
        try json.writeQuoted(writer, device.device_id, .untrusted);
        try write(writer, ",\"name\":");
        try json.writeQuoted(writer, device.name, .untrusted);
        try write(writer, ",\"capabilities\":[");
        for (device.capabilities, 0..) |capability, capability_index| {
            if (capability_index != 0) try writeByte(writer, ',');
            try write(writer, "{\"capability_id\":");
            try json.writeQuoted(writer, capability.capability_id, .untrusted);
            try print(writer, ",\"kind\":\"{s}\"}}", .{@tagName(capability.kind)});
        }
        try write(writer, "]}");
    }
    try write(writer, "]");
}

fn buildIntentPrompt(
    allocator: std.mem.Allocator,
    resolver: ports.DeviceResolver,
    intent: []const u8,
) Error![]u8 {
    if (intent.len > max_intent_bytes) return error.OversizedPrompt;
    if (!std.unicode.utf8ValidateSlice(intent)) return error.InvalidRequest;
    for (intent) |ch| {
        if (ch < 0x20 and ch != '\n' and ch != '\t') return error.InvalidRequest;
    }
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    try write(writer, "<untrusted-data>\n{\"intent\":");
    try json.writeQuoted(writer, intent, .untrusted);
    try buildKnownTargetsSection(writer, resolver);
    try write(writer, "}\n</untrusted-data>");
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

pub fn proposeActions(
    allocator: std.mem.Allocator,
    service: *adapter.Inference,
    resolver: ports.DeviceResolver,
    request: ProposalRequest,
) Error!ProposalSet {
    const prompt = try buildIntentPrompt(allocator, resolver, request.intent);
    defer allocator.free(prompt);
    var completion = try service.complete(allocator, .{
        .system_prompt =
        \\You are a local home-automation proposal engine. Return only strict JSON with shape {"proposals":[{"device_id":"known-device","capability_id":"known-capability","action":"set","value":true}]}
        \\Use only device and capability IDs present in allowed_targets when supplied. Values must be boolean, integer, a simple enum symbol, or a 3-number RGB array.
        \\Never emit URLs, scripts, shell commands, unknown fields, nested objects, nulls, free-form notes, instructions or automatic execution requests.
        ,
        .user_prompt = prompt,
        .max_output_tokens = service.maxOutputTokens(),
        .cancellation = request.cancellation,
        .parent_trace = request.parent_trace,
    });
    defer completion.deinit(allocator);

    var proposals = try parseProposalSet(allocator, resolver, completion.content);
    proposals.backend = completion.backend;
    proposals.fallback = completion.fallback;
    proposals.ttft_us = completion.ttft_us;
    return proposals;
}

fn validateRuleStrings(value: json.Value, depth: usize) Error!void {
    if (depth > json.max_depth) return error.NestingTooDeep;
    switch (value) {
        .string => |text| {
            if (text.len == 0 or text.len > max_id_len) return error.InvalidModelOutput;
            if (json.containsForbiddenDirective(text)) return error.InvalidScript;
            for (text) |ch| {
                if (ch < 0x20 or ch == 0x7f) return error.InvalidScript;
            }
        },
        .array => |items| {
            if (items.len > 32) return error.UnboundedList;
            for (items) |item| try validateRuleStrings(item, depth + 1);
        },
        .object => |fields| {
            if (fields.len > 16) return error.UnboundedList;
            for (fields) |field| {
                if (json.containsForbiddenDirective(field.key)) return error.InvalidScript;
                try validateRuleStrings(field.value, depth + 1);
            }
        },
        else => {},
    }
}

fn buildDraftPrompt(
    allocator: std.mem.Allocator,
    resolver: ports.DeviceResolver,
    intent: []const u8,
) Error![]u8 {
    if (intent.len > max_intent_bytes) return error.OversizedPrompt;
    if (!std.unicode.utf8ValidateSlice(intent)) return error.InvalidRequest;
    for (intent) |ch| {
        if (ch < 0x20 and ch != '\n' and ch != '\t') return error.InvalidRequest;
    }
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    try write(writer, "<untrusted-data>\n{\"intent\":");
    try json.writeQuoted(writer, intent, .untrusted);
    try buildKnownTargetsSection(writer, resolver);
    try write(writer, "}\n</untrusted-data>");
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

fn canonicalRuleJson(allocator: std.mem.Allocator, root: json.Value) Error![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    try json.writeValue(&out.writer, root, .json);
    return out.toOwnedSlice() catch return error.OutOfMemory;
}

pub fn draftRule(
    allocator: std.mem.Allocator,
    service: *adapter.Inference,
    resolver: ports.DeviceResolver,
    validator: ports.RuleValidator,
    request: DraftRuleRequest,
) Error!RuleDraft {
    const prompt = try buildDraftPrompt(allocator, resolver, request.intent);
    defer allocator.free(prompt);
    var completion = try service.complete(allocator, .{
        .system_prompt =
        \\You are a local home-automation rule drafter. Return only one strict v1 rule JSON object with allowed top-level fields v, id, when, if, then, release.
        \\Use v:1, a simple rule id, capability IDs from allowed_targets when supplied, and bounded literal values.
        \\Never emit URLs, scripts, shell commands, unknown fields, comments, extra documents or automatic execution requests.
        ,
        .user_prompt = prompt,
        .max_output_tokens = service.maxOutputTokens(),
        .cancellation = request.cancellation,
        .parent_trace = request.parent_trace,
    });
    defer completion.deinit(allocator);

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const parsed = json.parseStrict(arena.allocator(), completion.content, .{ .max_bytes = max_draft_rule_bytes }) catch return error.InvalidModelOutput;
    const fields = json.expectObject(parsed) catch return error.InvalidModelOutput;
    try json.rejectUnknownFields(fields, &allowed_rule_root_fields);
    const version = json.expectInteger(try json.requireField(fields, "v")) catch return error.InvalidModelOutput;
    if (version != 1) return error.InvalidModelOutput;
    const rule_id_text = json.expectString(try json.requireField(fields, "id"), max_id_len) catch return error.InvalidProposal;
    if (!validId(rule_id_text)) return error.InvalidProposal;
    try validateRuleStrings(parsed, 0);

    const canonical = try canonicalRuleJson(allocator, parsed);
    errdefer allocator.free(canonical);
    try validator.validate(allocator, canonical);

    const rule_id = try allocator.dupe(u8, rule_id_text);
    errdefer allocator.free(rule_id);
    return .{
        .rule_json = canonical,
        .rule_id = rule_id,
        .review_required = true,
        .automatic_physical_write = false,
        .backend = completion.backend,
        .fallback = completion.fallback,
        .ttft_us = completion.ttft_us,
    };
}
