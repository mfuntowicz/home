// Board IPC server (local.sock / remote.sock) module root.
//
// Sockets are pathname Unix sockets (default /run/homed, mode 0660) with
// SO_PEERCRED UID authentication. Each permitted identity is bound to a fixed
// handler set per socket kind: local_service may register every v1 IPC kind,
// remote_connector is limited to filtered snapshot subscription, constrained
// command and result/error (origin is always derived as .remote), while
// archive_worker and inference_worker are restricted to non-command response
// kinds (result/error) and can never register a command handler. Unregistered
// handlers are denied by default.
const std = @import("std");
const linux = std.os.linux;
const home = @import("home");
const rule_grammar = @import("rules");

pub const protocol_version: u32 = 1;
pub const max_frame_bytes: usize = 262_144;
pub const max_command_frame_bytes: usize = 8_192;
pub const default_socket_dir = "/run/homed";
pub const default_socket_mode: u32 = 0o660;
pub const default_dir_mode: u32 = 0o750;
const max_json_depth: usize = 32;
const max_handlers: usize = 64;
const max_sockets: usize = 2;
const accepts_per_turn = 8;
const reads_per_turn = 4;

pub const SocketKind = enum { local, remote };
pub const Identity = enum { local_service, remote_connector, archive_worker, inference_worker };
pub const Origin = enum { local, remote };
pub const EnvelopeKind = enum { snapshot, command, result, @"error", discovery, setup, remote, rules, history, instances, commands };

pub const PeerRule = struct {
    uid: u32,
    identity: Identity,
};

pub const Config = struct {
    socket_dir: []const u8 = default_socket_dir,
    local_path: ?[]const u8 = null,
    remote_path: ?[]const u8 = null,
    enable_local: bool = true,
    enable_remote: bool = true,
    local_peers: []const PeerRule = &.{},
    remote_peers: []const PeerRule = &.{},
    socket_mode: u32 = default_socket_mode,
    dir_mode: u32 = default_dir_mode,
    socket_gid: ?u32 = null,
    max_connections: u32 = 64,
    max_frame_bytes_total: usize = 4 * 1024 * 1024,
    max_out_bytes: usize = 512 * 1024,
    remote_replication: bool = false,
    trace: ?*home.Trace = null,
};

pub const ErrorCode = enum {
    invalid_request,
    unauthenticated,
    forbidden,
    conflict,
    invalid_value,
    rate_limited,
    unavailable,
    internal,
};

pub fn errorMessage(code: ErrorCode) []const u8 {
    return switch (code) {
        .invalid_request => "Invalid request.",
        .unauthenticated => "Authentication required.",
        .forbidden => "Request denied.",
        .conflict => "Conflict.",
        .invalid_value => "Invalid value.",
        .rate_limited => "Too many requests.",
        .unavailable => "Unavailable.",
        .internal => "Internal error.",
    };
}

pub const CommandStatus = enum {
    accepted,
    submitted,
    confirmed,
    assumed,
    unknown,
    failed,
    rejected,
    expired,
    conflict,
};

pub const Transport = enum { mdns, ssdp, ble, vendor, manual };
pub const FieldKind = enum { text, secret, pin, boolean, @"enum", host };

pub const Area = struct {
    id: []const u8,
    name: []const u8,
    parent_id: ?[]const u8 = null,
};

pub const Device = struct {
    id: []const u8,
    instance_id: []const u8,
    name: []const u8,
    area_id: ?[]const u8 = null,
    available: bool,
};

pub const Descriptor = struct {
    target: []const u8,
    device_id: []const u8,
    kind: home.Kind,
    unit: []const u8,
    access: home.Access,
    min: ?i64 = null,
    max: ?i64 = null,
    step: ?i64 = null,
    precision: ?u8 = null,
    enum_values: ?[]const []const u8 = null,
};

pub const Observation = struct {
    target: []const u8,
    device_id: []const u8,
    value: home.Value,
    quality: home.Quality,
    observed_utc_ms: u64,
    revision: u64,
    desired: ?home.Value = null,
    pending_command_id: ?[]const u8 = null,
};

pub const SnapshotPart = struct {
    snapshot_id: []const u8,
    part: u64,
    final: bool,
    epoch: []const u8,
    revision: u64,
    areas: []const Area = &.{},
    devices: []const Device = &.{},
    descriptors: []const Descriptor = &.{},
    observations: []const Observation = &.{},
};

pub const SnapshotData = struct {
    snapshot_id: []const u8,
    epoch: []const u8,
    revision: u64,
    areas: []const Area = &.{},
    devices: []const Device = &.{},
    descriptors: []const Descriptor = &.{},
    observations: []const Observation = &.{},
};

pub const CommandBody = struct {
    command_id: []const u8,
    target: []const u8,
    value: home.Value,
    expected_epoch: []const u8,
    expected_revision: u64,
};

pub const ResultBody = struct {
    command_id: []const u8,
    status: CommandStatus,
};

pub const ErrorBody = struct {
    code: []const u8,
    message: []const u8,
    retryable: bool,
};

pub const Attribute = struct {
    key: []const u8,
    value: []const u8,
};

pub const Candidate = struct {
    id: []const u8,
    integration: []const u8,
    transport: Transport,
    interface: ?[]const u8 = null,
    service_type: []const u8,
    instance_name: []const u8,
    addresses: []const []const u8,
    port: ?u16 = null,
    attributes: []const Attribute = &.{},
    expires_mono_ms: u64,
    integrations: ?[]const []const u8 = null,
};

pub const DiscoveryIgnore = struct {
    candidate_id: []const u8,
    ignored: bool,
};

pub const PendingLocator = struct {
    key: []const u8,
    integration: []const u8,
    identity: []const u8,
    instance_id: []const u8,
    interface: []const u8,
    address: []const u8,
    port: u16,
    service_type: []const u8,
    expires_mono_ms: u64,
};

pub const DiscoveryBody = union(enum) {
    scan: struct {
        integrations: ?[]const []const u8 = null,
    },
    scan_started: struct {
        scan_id: []const u8,
    },
    candidates: struct {
        candidates: []const Candidate,
        has_diagnostics: bool = false,
    },
    set_ignore: DiscoveryIgnore,
    ignore_result: DiscoveryIgnore,
    ignored,
    ignored_result: struct { candidates: []const Candidate },
    pending_locators,
    pending_locators_result: struct { locators: []const PendingLocator },
    confirm_locator: struct { key: []const u8, interface: []const u8, address: []const u8, port: u16 },
    locator_confirmed,
};

pub const CommandsBody = union(enum) {
    status: struct { command_id: []const u8 },
    status_result: ResultBody,
};

pub const RuleView = struct {
    id: []const u8,
    definition_json: []const u8,
    revision: u64,
};

pub const RulesBody = union(enum) {
    list,
    list_result: []const RuleView,
    put: struct { rule: []const u8, expected_revision: u64 },
    put_result: struct { rule: []const u8, revision: u64 },
    delete: struct { rule_id: []const u8, expected_revision: u64 },
    delete_result: struct { rule_id: []const u8 },
};

pub const HistoryResolution = enum { raw, @"1m", @"5m", @"1h", hourly, daily };
pub const HistoryRow = struct {
    value: home.Value,
    quality: home.Quality,
    ts_utc_ms: u64,
};
pub const HistoryBody = union(enum) {
    query: struct {
        target: []const u8,
        start_utc_ms: u64,
        end_utc_ms: u64,
        resolution: HistoryResolution,
        cursor: ?[]const u8,
        limit: u32,
    },
    rows: struct { rows: []const HistoryRow, next_cursor: ?[]const u8 },
};

pub const InstanceView = struct {
    id: []const u8,
    integration: []const u8,
    name: []const u8,
    area_id: ?[]const u8,
    enabled: bool,
    status: enum { connected, disconnected, reauth_required },
};

pub const InstancePatch = struct {
    area_id: ?[]const u8 = null,
    area_present: bool = false,
    enabled: ?bool = null,
    request_reauthentication: ?bool = null,
};

pub const InstancesBody = union(enum) {
    list,
    list_result: []const InstanceView,
    patch: struct { instance_id: []const u8, patch: InstancePatch },
    patched: struct { instance: InstanceView },
    rename_device: struct {
        device_id: []const u8,
        expected_epoch: []const u8,
        expected_name: []const u8,
        name: []const u8,
    },
    renamed_device: struct { device_id: []const u8, name: []const u8 },
};

pub const InputValue = union(enum) {
    text: []const u8,
    boolean: bool,
};

pub const InputField = struct {
    name: []const u8,
    value: InputValue,
};

pub const SetupInput = union(enum) {
    confirmation: struct { confirmed: bool },
    fields: struct { values: []const InputField },
    retry: void,
    cancel: void,
};

pub const FormField = struct {
    name: []const u8,
    kind: FieldKind,
    required: ?bool = null,
    label: ?[]const u8 = null,
    options: ?[]const home.EnumOption = null,
};

pub const SelectionOption = struct {
    id: []const u8,
    label: []const u8,
};

pub const SetupStep = union(enum) {
    information: struct { step_token: []const u8, text: []const u8 },
    physical_button: struct { step_token: []const u8, text: []const u8 },
    typed_form: struct { step_token: []const u8, fields: []const FormField },
    selection: struct { step_token: []const u8, options: []const SelectionOption },
    completion: struct { step_token: []const u8, instance_id: []const u8 },
    recoverable_failure: struct { step_token: []const u8, message: []const u8, retryable: bool },
};

pub const SetupBody = union(enum) {
    start: struct { integration: []const u8, candidate_id: []const u8 },
    advance: struct { setup_id: []const u8, step_token: []const u8, input: SetupInput },
    cancel: struct { setup_id: []const u8 },
    step: struct { setup_id: []const u8, step: SetupStep },
};

pub const RemoteTargetRequest = struct {
    target: []const u8,
    allowed_values: []const home.Value,
};

pub const RemoteTargetStatus = struct {
    target: []const u8,
    kind: home.Kind,
    allowed_values: []const home.Value,
};

pub const RemoteGrantStatus = struct {
    grant_id: []const u8,
    target: []const u8,
    expires_mono_ms: u64,
};

pub const RemoteStatus = struct {
    enabled: bool,
    kill_switch: bool,
    policy_version: u64,
    connector_connected: bool,
    targets: []const RemoteTargetStatus,
    grants: []const RemoteGrantStatus,
};

pub const RemoteBody = union(enum) {
    status_request: void,
    set_targets: struct { enabled: bool, targets: []const RemoteTargetRequest },
    challenge: struct {
        principal: []const u8,
        credential_id: []const u8,
        origin: []const u8,
        rp_id: []const u8,
        scope: []const []const u8,
    },
    verify_result: struct {
        challenge_id: []const u8,
        verified: bool,
        credential_id: []const u8,
        origin: []const u8,
        rp_id: []const u8,
        user_verification: bool,
        fingerprint: []const u8,
    },
    revoke: struct { grant_id: []const u8 },
    kill_switch: struct { engage: bool },
    status: RemoteStatus,
    challenge_result: struct {
        challenge_id: []const u8,
        challenge_b64: []const u8,
        origin: []const u8,
        rp_id: []const u8,
        expires_utc_ms: u64,
    },
    verify_result_result: struct { grant_id: []const u8, expires_mono_ms: u64 },
    ok: void,
};

pub const Body = union(EnvelopeKind) {
    snapshot: SnapshotPart,
    command: CommandBody,
    result: ResultBody,
    @"error": ErrorBody,
    discovery: DiscoveryBody,
    setup: SetupBody,
    remote: RemoteBody,
    rules: RulesBody,
    history: HistoryBody,
    instances: InstancesBody,
    commands: CommandsBody,
};

pub const HandlerError = error{
    Denied,
    InvalidRequest,
    InvalidValue,
    Unavailable,
    Internal,
    OutOfMemory,
    Disconnected,
    TooLarge,
};

pub const HandlerFn = *const fn (context: ?*anyopaque, call: *Call) HandlerError!void;

pub const RawEvent = struct {
    conn_index: usize,
    peer_uid: u32,
    identity: Identity,
    origin: Origin,
};

pub const RawAcceptFn = *const fn (context: ?*anyopaque, event: RawEvent) HandlerError!void;
pub const RawFrameFn = *const fn (context: ?*anyopaque, event: RawEvent, frame: []const u8) HandlerError!void;
pub const RawCloseFn = *const fn (context: ?*anyopaque, event: RawEvent) void;
pub const RegisterError = error{ Denied, InvalidIdentity, HandlerTableFull };
pub const InitError = error{
    InvalidConfig,
    SocketPathTooLong,
    SocketDirFailed,
    SocketModeFailed,
    SocketBindFailed,
    SocketListenFailed,
    OutOfMemory,
    PathInUse,
    PermissionDenied,
};
pub const PollError = error{Unexpected};
pub const SerializeError = error{ OutOfMemory, TooLarge, InvalidSnapshot };

pub const ServerStats = struct {
    accepted_connections: u64 = 0,
    rejected_connections: u64 = 0,
    rejected_peers: u64 = 0,
    malformed_frames: u64 = 0,
    oversize_frames: u64 = 0,
    oversized_command_frames: u64 = 0,
    dispatched: u64 = 0,
    denied: u64 = 0,
    frames_in: u64 = 0,
    frames_out: u64 = 0,
    frame_allocations: u64 = 0,
    active_connections: u32 = 0,
};

// ---------------------------------------------------------------------------
// Strict JSON parser (validates UTF-8 before entry, rejects duplicate keys,
// unknown fields and trailing data, and bounds nesting depth).

const JsonField = struct {
    key: []const u8,
    value: JsonValue,
};

const JsonValue = union(enum) {
    null,
    boolean: bool,
    number: []const u8,
    string: []const u8,
    array: []JsonValue,
    object: struct { fields: []JsonField, raw: []const u8 },
};

const JsonError = error{
    InvalidJson,
    DuplicateField,
    NestingTooDeep,
    OutOfMemory,
};

fn nextJsonToken(scanner: *std.json.Scanner, allocator: std.mem.Allocator) JsonError!std.json.Token {
    return scanner.nextAlloc(allocator, .alloc_always) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
}

fn parseJsonValue(scanner: *std.json.Scanner, allocator: std.mem.Allocator, depth: usize) JsonError!JsonValue {
    if (depth > max_json_depth) return error.NestingTooDeep;
    const token = try nextJsonToken(scanner, allocator);
    return parseJsonToken(scanner, allocator, depth, token);
}

fn parseJsonToken(
    scanner: *std.json.Scanner,
    allocator: std.mem.Allocator,
    depth: usize,
    token: std.json.Token,
) JsonError!JsonValue {
    return switch (token) {
        .null => .null,
        .true => .{ .boolean = true },
        .false => .{ .boolean = false },
        .number => |raw| .{ .number = raw },
        .allocated_number => |raw| .{ .number = raw },
        .string => |text| .{ .string = text },
        .allocated_string => |text| .{ .string = text },
        .array_begin => blk: {
            if (depth + 1 > max_json_depth) return error.NestingTooDeep;
            var items = std.array_list.Managed(JsonValue).init(allocator);
            while (true) {
                const next = try nextJsonToken(scanner, allocator);
                if (next == .array_end) break;
                try items.append(try parseJsonToken(scanner, allocator, depth + 1, next));
            }
            break :blk .{ .array = try items.toOwnedSlice() };
        },
        .object_begin => blk: {
            // The complete frame stays alive during dispatch. Preserve the
            // validated rule object verbatim, including numeric spelling.
            const start = scanner.cursor - 1;
            if (depth + 1 > max_json_depth) return error.NestingTooDeep;
            var seen = std.StringHashMap(void).init(allocator);
            defer seen.deinit();
            var fields = std.array_list.Managed(JsonField).init(allocator);
            while (true) {
                const key_token = try nextJsonToken(scanner, allocator);
                if (key_token == .object_end) break;
                const key: []const u8 = switch (key_token) {
                    .string => |text| text,
                    .allocated_string => |text| text,
                    else => return error.InvalidJson,
                };
                const gop = seen.getOrPut(key) catch return error.OutOfMemory;
                if (gop.found_existing) return error.DuplicateField;
                const value = try parseJsonValue(scanner, allocator, depth + 1);
                try fields.append(.{ .key = key, .value = value });
            }
            break :blk .{ .object = .{ .fields = try fields.toOwnedSlice(), .raw = scanner.input[start..scanner.cursor] } };
        },
        else => error.InvalidJson,
    };
}

fn parseJson(allocator: std.mem.Allocator, input: []const u8) JsonError!JsonValue {
    var scanner = std.json.Scanner.initCompleteInput(allocator, input);
    defer scanner.deinit();
    const value = try parseJsonValue(&scanner, allocator, 0);
    const tail = try nextJsonToken(&scanner, allocator);
    switch (tail) {
        .end_of_document => {},
        else => return error.InvalidJson,
    }
    return value;
}

// ---------------------------------------------------------------------------
// Validation of typed protocol bodies.

const ValidateError = error{
    UnknownField,
    MissingField,
    InvalidType,
    InvalidValue,
    InvalidRule,
    InvalidRevision,
    OutOfMemory,
};

pub const ValidatedEnvelope = struct {
    kind: EnvelopeKind,
    request_id: []const u8,
    trace_context: ?home.TraceContext,
    body: Body,
};

fn expectObject(value: JsonValue) ValidateError![]const JsonField {
    return switch (value) {
        .object => |object| object.fields,
        else => error.InvalidType,
    };
}

fn expectArray(value: JsonValue) ValidateError![]JsonValue {
    return switch (value) {
        .array => |items| items,
        else => error.InvalidType,
    };
}

fn expectString(value: JsonValue) ValidateError![]const u8 {
    return switch (value) {
        .string => |text| text,
        else => error.InvalidType,
    };
}

fn expectNonEmptyString(value: JsonValue) ValidateError![]const u8 {
    const text = try expectString(value);
    if (text.len == 0) return error.InvalidValue;
    return text;
}

fn expectBool(value: JsonValue) ValidateError!bool {
    return switch (value) {
        .boolean => |flag| flag,
        else => error.InvalidType,
    };
}

fn expectIntegerRange(value: JsonValue, min: i64, max: i64) ValidateError!i64 {
    const raw = switch (value) {
        .number => |text| text,
        else => return error.InvalidType,
    };
    if (std.mem.indexOfAny(u8, raw, ".eE") != null) return error.InvalidValue;
    const parsed = std.fmt.parseInt(i64, raw, 10) catch return error.InvalidValue;
    if (parsed < min or parsed > max) return error.InvalidValue;
    return parsed;
}

fn expectUintRange(value: JsonValue, min: u64, max: u64) ValidateError!u64 {
    const raw = switch (value) {
        .number => |text| text,
        else => return error.InvalidType,
    };
    if (raw.len == 0 or raw[0] == '-') return error.InvalidValue;
    if (std.mem.indexOfAny(u8, raw, ".eE") != null) return error.InvalidValue;
    const parsed = std.fmt.parseInt(u64, raw, 10) catch return error.InvalidValue;
    if (parsed < min or parsed > max) return error.InvalidValue;
    return parsed;
}

fn parseRevision(value: JsonValue) ValidateError!u64 {
    const raw = try expectString(value);
    if (raw.len == 0 or raw.len > 19) return error.InvalidRevision;
    if (raw.len > 1 and raw[0] == '0') return error.InvalidRevision;
    for (raw) |byte| {
        if (byte < '0' or byte > '9') return error.InvalidRevision;
    }
    const parsed = std.fmt.parseInt(u64, raw, 10) catch return error.InvalidRevision;
    if (parsed > @as(u64, @intCast(std.math.maxInt(i64)))) return error.InvalidRevision;
    return parsed;
}

fn allowFields(fields: []const JsonField, allowed: []const []const u8) ValidateError!void {
    for (fields) |field| {
        var known = false;
        for (allowed) |name| {
            if (std.mem.eql(u8, field.key, name)) {
                known = true;
                break;
            }
        }
        if (!known) return error.UnknownField;
    }
}

fn findField(fields: []const JsonField, name: []const u8) ?JsonValue {
    for (fields) |field| {
        if (std.mem.eql(u8, field.key, name)) return field.value;
    }
    return null;
}

fn requireField(fields: []const JsonField, name: []const u8) ValidateError!JsonValue {
    return findField(fields, name) orelse error.MissingField;
}

fn optionalField(fields: []const JsonField, name: []const u8) ?JsonValue {
    return findField(fields, name);
}

fn isValidIntegrationName(name: []const u8) bool {
    if (name.len == 0) return false;
    if (name[0] < 'a' or name[0] > 'z') return false;
    for (name[1..]) |byte| {
        if (!((byte >= 'a' and byte <= 'z') or (byte >= '0' and byte <= '9') or byte == '_')) return false;
    }
    return true;
}

fn ensureUniqueStrings(allocator: std.mem.Allocator, items: []const []const u8) ValidateError!void {
    var seen = std.StringHashMap(void).init(allocator);
    defer seen.deinit();
    for (items) |item| {
        const gop = seen.getOrPut(item) catch return error.OutOfMemory;
        if (gop.found_existing) return error.InvalidValue;
    }
}

fn parseValue(value: JsonValue) ValidateError!home.Value {
    return switch (value) {
        .boolean => |flag| .{ .boolean = flag },
        .number => .{ .integer = try expectIntegerRange(value, std.math.minInt(i64), std.math.maxInt(i64)) },
        .string => |text| if (text.len == 0) error.InvalidValue else .{ .symbol = text },
        .null => .{ .trigger = {} },
        .array => |items| blk: {
            if (items.len != 3) return error.InvalidValue;
            var rgb: [3]u8 = undefined;
            for (items, 0..) |item, index| {
                const component = try expectIntegerRange(item, 0, 255);
                rgb[index] = @intCast(component);
            }
            break :blk .{ .rgb = rgb };
        },
        .object => error.InvalidType,
    };
}

fn parseOptionalValue(value: JsonValue) ValidateError!home.Value {
    if (value == .null) return .{ .trigger = {} };
    return parseValue(value);
}

fn parseArea(value: JsonValue) ValidateError!Area {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "id", "name", "parent_id" });
    const id = try expectNonEmptyString(try requireField(fields, "id"));
    const name = try expectNonEmptyString(try requireField(fields, "name"));
    var parent_id: ?[]const u8 = null;
    if (optionalField(fields, "parent_id")) |raw| parent_id = try expectNonEmptyString(raw);
    return .{ .id = id, .name = name, .parent_id = parent_id };
}

fn parseDevice(value: JsonValue) ValidateError!Device {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "id", "instance_id", "name", "area_id", "available" });
    const id = try expectNonEmptyString(try requireField(fields, "id"));
    const instance_id = try expectNonEmptyString(try requireField(fields, "instance_id"));
    const name = try expectNonEmptyString(try requireField(fields, "name"));
    var area_id: ?[]const u8 = null;
    if (optionalField(fields, "area_id")) |raw| area_id = try expectNonEmptyString(raw);
    const available = try expectBool(try requireField(fields, "available"));
    return .{ .id = id, .instance_id = instance_id, .name = name, .area_id = area_id, .available = available };
}

fn parseDescriptor(allocator: std.mem.Allocator, value: JsonValue) ValidateError!Descriptor {
    const fields = try expectObject(value);
    try allowFields(fields, &.{
        "target", "device_id", "kind", "unit", "access", "min", "max", "step", "precision", "enum_values",
    });
    const target = try expectNonEmptyString(try requireField(fields, "target"));
    const kind_name = try expectString(try requireField(fields, "kind"));
    const kind = std.meta.stringToEnum(home.Kind, kind_name) orelse return error.InvalidValue;
    const unit = try expectNonEmptyString(try requireField(fields, "unit"));
    const access_name = try expectString(try requireField(fields, "access"));
    const access = std.meta.stringToEnum(home.Access, access_name) orelse return error.InvalidValue;
    var min: ?i64 = null;
    if (optionalField(fields, "min")) |raw| min = try expectIntegerRange(raw, std.math.minInt(i64), std.math.maxInt(i64));
    var max: ?i64 = null;
    if (optionalField(fields, "max")) |raw| max = try expectIntegerRange(raw, std.math.minInt(i64), std.math.maxInt(i64));
    var step: ?i64 = null;
    if (optionalField(fields, "step")) |raw| step = try expectIntegerRange(raw, 1, std.math.maxInt(i64));
    var precision: ?u8 = null;
    if (optionalField(fields, "precision")) |raw| precision = @intCast(try expectIntegerRange(raw, 0, 9));
    var enum_values: ?[]const []const u8 = null;
    if (optionalField(fields, "enum_values")) |raw| {
        const items = try expectArray(raw);
        if (items.len == 0) return error.InvalidValue;
        const list = try allocator.alloc([]const u8, items.len);
        for (items, 0..) |item, index| list[index] = try expectNonEmptyString(item);
        try ensureUniqueStrings(allocator, list);
        enum_values = list;
    }
    return .{
        .target = target,
        .device_id = try expectNonEmptyString(try requireField(fields, "device_id")),
        .kind = kind,
        .unit = unit,
        .access = access,
        .min = min,
        .max = max,
        .step = step,
        .precision = precision,
        .enum_values = enum_values,
    };
}

fn parseObservation(value: JsonValue) ValidateError!Observation {
    const fields = try expectObject(value);
    try allowFields(fields, &.{
        "target", "device_id", "value", "quality", "observed_utc_ms", "revision", "desired", "pending_command_id",
    });
    const target = try expectNonEmptyString(try requireField(fields, "target"));
    const parsed_value = try parseValue(try requireField(fields, "value"));
    const quality_name = try expectString(try requireField(fields, "quality"));
    const quality = std.meta.stringToEnum(home.Quality, quality_name) orelse return error.InvalidValue;
    const observed = try expectUintRange(try requireField(fields, "observed_utc_ms"), 0, @intCast(std.math.maxInt(i64)));
    const revision = try parseRevision(try requireField(fields, "revision"));
    var desired: ?home.Value = null;
    if (optionalField(fields, "desired")) |raw| desired = try parseOptionalValue(raw);
    var pending_command_id: ?[]const u8 = null;
    if (optionalField(fields, "pending_command_id")) |raw| pending_command_id = try expectNonEmptyString(raw);
    return .{
        .target = target,
        .device_id = try expectNonEmptyString(try requireField(fields, "device_id")),
        .value = parsed_value,
        .quality = quality,
        .observed_utc_ms = observed,
        .revision = revision,
        .desired = desired,
        .pending_command_id = pending_command_id,
    };
}

fn parseSnapshotBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!SnapshotPart {
    const fields = try expectObject(value);
    try allowFields(fields, &.{
        "snapshot_id", "part", "final", "epoch", "revision", "areas", "devices", "descriptors", "observations",
    });
    const snapshot_id = try expectNonEmptyString(try requireField(fields, "snapshot_id"));
    const part_value = try expectIntegerRange(try requireField(fields, "part"), 1, std.math.maxInt(i64));
    const final = try expectBool(try requireField(fields, "final"));
    const epoch = try expectNonEmptyString(try requireField(fields, "epoch"));
    const revision = try parseRevision(try requireField(fields, "revision"));

    const area_items = try expectArray(try requireField(fields, "areas"));
    const areas = try allocator.alloc(Area, area_items.len);
    for (area_items, 0..) |item, index| areas[index] = try parseArea(item);

    const device_items = try expectArray(try requireField(fields, "devices"));
    const devices = try allocator.alloc(Device, device_items.len);
    for (device_items, 0..) |item, index| devices[index] = try parseDevice(item);

    const descriptor_items = try expectArray(try requireField(fields, "descriptors"));
    const descriptors = try allocator.alloc(Descriptor, descriptor_items.len);
    for (descriptor_items, 0..) |item, index| descriptors[index] = try parseDescriptor(allocator, item);

    const observation_items = try expectArray(try requireField(fields, "observations"));
    const observations = try allocator.alloc(Observation, observation_items.len);
    for (observation_items, 0..) |item, index| observations[index] = try parseObservation(item);

    return .{
        .snapshot_id = snapshot_id,
        .part = @intCast(part_value),
        .final = final,
        .epoch = epoch,
        .revision = revision,
        .areas = areas,
        .devices = devices,
        .descriptors = descriptors,
        .observations = observations,
    };
}

fn parseCommandBody(value: JsonValue) ValidateError!CommandBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "command_id", "target", "value", "expected_epoch", "expected_revision" });
    const command_id = try expectNonEmptyString(try requireField(fields, "command_id"));
    const target = try expectNonEmptyString(try requireField(fields, "target"));
    const parsed_value = try parseValue(try requireField(fields, "value"));
    const expected_epoch = try expectNonEmptyString(try requireField(fields, "expected_epoch"));
    const expected_revision = try parseRevision(try requireField(fields, "expected_revision"));
    return .{
        .command_id = command_id,
        .target = target,
        .value = parsed_value,
        .expected_epoch = expected_epoch,
        .expected_revision = expected_revision,
    };
}

fn parseResultBody(value: JsonValue) ValidateError!ResultBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "command_id", "status" });
    const command_id = try expectNonEmptyString(try requireField(fields, "command_id"));
    const status_name = try expectString(try requireField(fields, "status"));
    const status = std.meta.stringToEnum(CommandStatus, status_name) orelse return error.InvalidValue;
    return .{ .command_id = command_id, .status = status };
}

fn parseErrorBody(value: JsonValue) ValidateError!ErrorBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "code", "message", "retryable" });
    const code = try expectNonEmptyString(try requireField(fields, "code"));
    const message = try expectNonEmptyString(try requireField(fields, "message"));
    const retryable = try expectBool(try requireField(fields, "retryable"));
    return .{ .code = code, .message = message, .retryable = retryable };
}

fn textField(fields: []const JsonField, name: []const u8) ValidateError![]const u8 {
    return expectNonEmptyString(try requireField(fields, name));
}

fn uintField(fields: []const JsonField, name: []const u8) ValidateError!u64 {
    return expectUintRange(try requireField(fields, name), 0, std.math.maxInt(u64));
}

fn idText(raw: JsonValue) ValidateError![]const u8 {
    const text = try expectString(raw);
    if (!isHex32(text)) return error.InvalidValue;
    return text;
}

fn parseCommandsBody(value: JsonValue) ValidateError!CommandsBody {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "action", "command_id", "status" });
    if (!std.mem.eql(u8, try textField(fields, "action"), "status")) return error.InvalidValue;
    const id = try idText(try requireField(fields, "command_id"));
    if (findField(fields, "status")) |raw| {
        const status = std.meta.stringToEnum(CommandStatus, try expectString(raw)) orelse return error.InvalidValue;
        return .{ .status_result = .{ .command_id = id, .status = status } };
    }
    return .{ .status = .{ .command_id = id } };
}

fn validateRuleDocument(allocator: std.mem.Allocator, json: []const u8) ValidateError!void {
    rule_grammar.validateRuleSchema(allocator, json) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRule,
    };
}

fn parseRulesBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!RulesBody {
    const fields = try expectObject(value);
    const action = try textField(fields, "action");
    if (std.mem.eql(u8, action, "list")) {
        if (fields.len == 1) return .list;
        try allowFields(fields, &.{ "action", "rules", "revisions" });
        const items = try expectArray(try requireField(fields, "rules"));
        const versions = try expectObject(try requireField(fields, "revisions"));
        if (items.len != versions.len) return error.InvalidValue;
        var revisions: std.StringHashMapUnmanaged(u64) = .empty;
        defer revisions.deinit(allocator);
        for (versions) |field| try revisions.put(allocator, field.key, try parseRevision(field.value));
        const views = try allocator.alloc(RuleView, items.len);
        for (items, views) |item, *view| {
            const id = try textField(try expectObject(item), "id");
            try validateRuleDocument(allocator, item.object.raw);
            const revision = revisions.fetchRemove(id) orelse return error.InvalidValue;
            view.* = .{ .id = id, .definition_json = item.object.raw, .revision = revision.value };
        }
        return .{ .list_result = views };
    }
    if (std.mem.eql(u8, action, "put")) {
        const rule = try requireField(fields, "rule");
        _ = try expectObject(rule);
        if (findField(fields, "revision")) |rev| {
            try allowFields(fields, &.{ "action", "rule", "revision" });
            try validateRuleDocument(allocator, rule.object.raw);
            return .{ .put_result = .{ .rule = rule.object.raw, .revision = try parseRevision(rev) } };
        }
        try allowFields(fields, &.{ "action", "rule", "expected_revision" });
        const revision = try parseRevision(try requireField(fields, "expected_revision"));
        try validateRuleDocument(allocator, rule.object.raw);
        return .{ .put = .{
            .rule = rule.object.raw,
            .expected_revision = revision,
        } };
    }
    if (std.mem.eql(u8, action, "delete")) {
        const id = try textField(fields, "rule_id");
        if (!rule_grammar.validId(id)) return error.InvalidValue;
        if (findField(fields, "deleted")) |deleted| {
            try allowFields(fields, &.{ "action", "rule_id", "deleted" });
            if (!try expectBool(deleted)) return error.InvalidValue;
            return .{ .delete_result = .{ .rule_id = id } };
        }
        try allowFields(fields, &.{ "action", "rule_id", "expected_revision" });
        return .{ .delete = .{ .rule_id = id, .expected_revision = try parseRevision(try requireField(fields, "expected_revision")) } };
    }
    return error.InvalidValue;
}

fn parseHistoryBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!HistoryBody {
    const fields = try expectObject(value);
    const action = try textField(fields, "action");
    if (std.mem.eql(u8, action, "query")) {
        try allowFields(fields, &.{ "action", "target", "start_utc_ms", "end_utc_ms", "resolution", "cursor", "limit" });
        const resolution = std.meta.stringToEnum(HistoryResolution, try textField(fields, "resolution")) orelse return error.InvalidValue;
        const cursor = try requireField(fields, "cursor");
        return .{ .query = .{
            .target = try idText(try requireField(fields, "target")),
            .start_utc_ms = try uintField(fields, "start_utc_ms"),
            .end_utc_ms = try uintField(fields, "end_utc_ms"),
            .resolution = resolution,
            .cursor = if (cursor == .null) null else try expectNonEmptyString(cursor),
            .limit = @intCast(try expectUintRange(try requireField(fields, "limit"), 1, 2000)),
        } };
    }
    if (!std.mem.eql(u8, action, "rows")) return error.InvalidValue;
    try allowFields(fields, &.{ "action", "rows", "next_cursor" });
    const items = try expectArray(try requireField(fields, "rows"));
    if (items.len > 2000) return error.InvalidValue;
    const cursor = try requireField(fields, "next_cursor");
    const rows = try allocator.alloc(HistoryRow, items.len);
    for (items, rows) |item, *row| {
        const sample = try expectObject(item);
        try allowFields(sample, &.{ "value", "quality", "ts_utc_ms" });
        row.* = .{
            .value = try parseValue(try requireField(sample, "value")),
            .quality = std.meta.stringToEnum(home.Quality, try textField(sample, "quality")) orelse return error.InvalidValue,
            .ts_utc_ms = try uintField(sample, "ts_utc_ms"),
        };
    }
    return .{ .rows = .{ .rows = rows, .next_cursor = if (cursor == .null) null else try expectNonEmptyString(cursor) } };
}

fn parseInstance(value: JsonValue) ValidateError!InstanceView {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "id", "integration", "name", "area_id", "enabled", "status" });
    const area = try requireField(fields, "area_id");
    const integration = try textField(fields, "integration");
    if (!isValidIntegrationName(integration)) return error.InvalidValue;
    return .{
        .id = try idText(try requireField(fields, "id")),
        .integration = integration,
        .name = try textField(fields, "name"),
        .area_id = if (area == .null) null else try idText(area),
        .enabled = try expectBool(try requireField(fields, "enabled")),
        .status = std.meta.stringToEnum(@FieldType(InstanceView, "status"), try textField(fields, "status")) orelse return error.InvalidValue,
    };
}

pub fn validDeviceAlias(text: []const u8) bool {
    if (text.len == 0 or text.len > 64 * 4 or text[0] == ' ' or text[text.len - 1] == ' ') return false;
    const view = std.unicode.Utf8View.init(text) catch return false;
    var it = view.iterator();
    var count: usize = 0;
    while (it.nextCodepoint()) |cp| {
        switch (cp) {
            0...31, 0x7f...0x9f, 0x061c, 0x200e, 0x200f, 0x2028...0x202e, 0x2066...0x2069 => return false,
            else => {},
        }
        count += 1;
        if (count > 64) return false;
    }
    return true;
}

fn parseInstancesBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!InstancesBody {
    const fields = try expectObject(value);
    const action = try textField(fields, "action");
    if (std.mem.eql(u8, action, "list")) {
        if (fields.len == 1) return .list;
        try allowFields(fields, &.{ "action", "instances" });
        const items = try expectArray(try requireField(fields, "instances"));
        const views = try allocator.alloc(InstanceView, items.len);
        for (items, views) |item, *view| view.* = try parseInstance(item);
        return .{ .list_result = views };
    }
    if (std.mem.eql(u8, action, "patched")) {
        try allowFields(fields, &.{ "action", "instance" });
        return .{ .patched = .{ .instance = try parseInstance(try requireField(fields, "instance")) } };
    }
    const rename = std.mem.eql(u8, action, "rename_device");
    if (rename or std.mem.eql(u8, action, "renamed_device")) {
        const id = try idText(try requireField(fields, "device_id"));
        const name = try textField(fields, "name");
        if (!validDeviceAlias(name)) return error.InvalidValue;
        if (!rename) {
            try allowFields(fields, &.{ "action", "device_id", "name" });
            return .{ .renamed_device = .{ .device_id = id, .name = name } };
        }
        try allowFields(fields, &.{ "action", "device_id", "expected_epoch", "expected_name", "name" });
        return .{ .rename_device = .{
            .device_id = id,
            .expected_epoch = try textField(fields, "expected_epoch"),
            .expected_name = try textField(fields, "expected_name"),
            .name = name,
        } };
    }
    if (!std.mem.eql(u8, action, "patch")) return error.InvalidValue;
    try allowFields(fields, &.{ "action", "instance_id", "patch" });
    const updates = try expectObject(try requireField(fields, "patch"));
    try allowFields(updates, &.{ "area_id", "enabled", "request_reauthentication" });
    if (updates.len == 0) return error.InvalidValue;
    var patch = InstancePatch{};
    if (findField(updates, "area_id")) |area| {
        patch.area_present = true;
        if (area != .null) patch.area_id = try idText(area);
    }
    if (findField(updates, "enabled")) |flag| patch.enabled = try expectBool(flag);
    if (findField(updates, "request_reauthentication")) |flag| patch.request_reauthentication = try expectBool(flag);
    return .{ .patch = .{ .instance_id = try idText(try requireField(fields, "instance_id")), .patch = patch } };
}

pub const max_locator_key_bytes = 512;

fn locatorKey(fields: []const JsonField) ValidateError![]const u8 {
    const text = try textField(fields, "key");
    if (text.len > max_locator_key_bytes * 2 or text.len % 2 != 0 or !isLowerHex(text)) return error.InvalidValue;
    return text;
}

fn parseLocator(value: JsonValue) ValidateError!PendingLocator {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "key", "integration", "identity", "instance_id", "interface", "address", "port", "service_type", "expires_mono_ms" });
    const integration = try textField(fields, "integration");
    if (!isValidIntegrationName(integration)) return error.InvalidValue;
    return .{
        .key = try locatorKey(fields),
        .integration = integration,
        .identity = try textField(fields, "identity"),
        .instance_id = try idText(try requireField(fields, "instance_id")),
        .interface = try textField(fields, "interface"),
        .address = try textField(fields, "address"),
        .port = @intCast(try expectUintRange(try requireField(fields, "port"), 1, 65535)),
        .service_type = try textField(fields, "service_type"),
        .expires_mono_ms = try uintField(fields, "expires_mono_ms"),
    };
}

fn checkCounters(fields: []const JsonField, names: []const []const u8) ValidateError!void {
    if (fields.len != names.len) return error.InvalidValue;
    for (names) |name| _ = try uintField(fields, name);
}

const BleDisabledReason = enum {
    none,
    no_adapter_selected,
    adapter_absent,
    adapter_blocked,
    adapter_powered_off,
    unauthorized,
    bluez_unavailable,
    bus_disconnected,
    passive_scan_unsupported,
    discovery_failed,
};
const BleAdapterState = enum { absent, blocked, unauthorized, powered_off, disabled, ready, scanning };
const BleEnrollmentState = enum { disconnected, connecting, connected, backoff, stale, failed };
const BleEnrollmentReason = enum {
    none,
    owner_disconnect,
    connect_failed,
    service_lost,
    bluez_restart,
    bus_disconnected,
    adapter_disabled,
    security_rejected,
    revoked,
    rotation_required,
    device_removed,
    call_failed,
};

fn enumField(comptime E: type, fields: []const JsonField, name: []const u8) ValidateError!E {
    return std.meta.stringToEnum(E, try textField(fields, name)) orelse error.InvalidValue;
}

fn validateDiscoveryDiagnostics(fields: []const JsonField) ValidateError!void {
    if (findField(fields, "history")) |value| {
        const history = try expectObject(value);
        const enabled = try expectBool(try requireField(history, "enabled"));
        if (!enabled) {
            if (history.len != 1) return error.InvalidValue;
        } else if (findField(history, "error")) |message| {
            if (history.len != 2 or !std.mem.eql(u8, try expectString(message), "unavailable")) return error.InvalidValue;
        } else {
            if (history.len != 11) return error.InvalidValue;
            for ([_][]const u8{ "raw_rows", "hourly_summaries", "daily_summaries", "semantic_events", "commands", "dirty_buckets", "purge_runs", "summary_rebuilds", "last_build_utc_ms", "last_purge_utc_ms" }) |key| _ = try uintField(history, key);
        }
    }
    const ble = try expectObject(findField(fields, "ble") orelse return);
    try allowFields(ble, &.{ "enabled", "scanning", "active_scan_used", "selected_adapters", "reason", "adapters", "stats", "enrollments" });
    const enabled = try expectBool(try requireField(ble, "enabled"));
    const scanning = try expectBool(try requireField(ble, "scanning"));
    const active = try expectBool(try requireField(ble, "active_scan_used"));
    const reason = try enumField(BleDisabledReason, ble, "reason");
    const selected = try uintField(ble, "selected_adapters");
    const adapters = try expectArray(try requireField(ble, "adapters"));
    const stats = try expectObject(try requireField(ble, "stats"));
    if (stats.len != 0) try checkCounters(stats, &.{
        "bus_connects",      "bus_disconnects",   "bluez_restarts",           "adapter_start_denied", "adapter_start_failures",
        "enrollments",       "enroll_rejections", "pair_attempts",            "pair_failures",        "connect_attempts",
        "connect_failures",  "disconnects",       "gatt_reads",               "gatt_read_failures",   "gatt_subscribes",
        "gatt_unsubscribes", "gatt_writes",       "gatt_unauthorized_writes", "security_rejections",  "stale_notifications_dropped",
        "duplicate_reports", "freshness_events",  "malformed_reports",        "reports_emitted",      "reports_matched",
        "reports_unmatched", "callback_drops",    "callback_errors",          "tracked_devices",      "tracked_enrollments",
        "pump_count",        "stale_events",
    });
    if (stats.len == 0 and (enabled or scanning or active or selected != 0 or adapters.len != 0 or reason != .bluez_unavailable)) return error.InvalidValue;
    for (adapters) |item| {
        const adapter = try expectObject(item);
        _ = try textField(adapter, "adapter_id");
        const state = try enumField(BleAdapterState, adapter, "state");
        const why = try enumField(BleDisabledReason, adapter, "reason");
        if (adapter.len == 3) {
            if (state != .absent or why != .adapter_absent) return error.InvalidValue;
        } else {
            if (adapter.len != 8) return error.InvalidValue;
            for ([_][]const u8{ "powered", "blocked", "active_scan_used", "scan_started_by_us" }) |key| _ = try expectBool(try requireField(adapter, key));
            _ = try uintField(adapter, "last_retry_mono_ms");
        }
    }
    for (try expectArray(try requireField(ble, "enrollments"))) |item| {
        const entry = try expectObject(item);
        if (entry.len != 9) return error.InvalidValue;
        if (!isValidIntegrationName(try textField(entry, "integration"))) return error.InvalidValue;
        _ = try textField(entry, "external_device");
        _ = try textField(entry, "endpoint");
        _ = try enumField(BleEnrollmentState, entry, "state");
        _ = try enumField(BleEnrollmentReason, entry, "reason");
        for ([_][]const u8{ "verified", "rotation_pending", "writes_enabled" }) |key| _ = try expectBool(try requireField(entry, key));
        _ = try uintField(entry, "subscriptions");
    }
}

fn parseCandidate(allocator: std.mem.Allocator, value: JsonValue) ValidateError!Candidate {
    const fields = try expectObject(value);
    try allowFields(fields, &.{
        "id",        "integration", "transport",  "interface",       "service_type", "instance_name",
        "addresses", "port",        "attributes", "expires_mono_ms", "integrations", "driver_selection_required",
    });
    const id = try expectNonEmptyString(try requireField(fields, "id"));
    const integration = try expectString(try requireField(fields, "integration"));
    if (!isValidIntegrationName(integration)) return error.InvalidValue;
    const transport_name = try expectString(try requireField(fields, "transport"));
    const transport = std.meta.stringToEnum(Transport, transport_name) orelse return error.InvalidValue;
    var integrations: ?[]const []const u8 = null;
    if (findField(fields, "integrations")) |raw| {
        if (transport != .ble or !try expectBool(try requireField(fields, "driver_selection_required"))) return error.InvalidValue;
        const names = try expectArray(raw);
        if (names.len < 2 or names.len > 8) return error.InvalidValue;
        const list = try allocator.alloc([]const u8, names.len);
        for (names, list) |item, *name| {
            name.* = try expectNonEmptyString(item);
            if (!isValidIntegrationName(name.*)) return error.InvalidValue;
        }
        if (!std.mem.eql(u8, list[0], integration)) return error.InvalidValue;
        try ensureUniqueStrings(allocator, list);
        integrations = list;
    } else if (findField(fields, "driver_selection_required") != null) return error.InvalidValue;
    var interface: ?[]const u8 = null;
    if (optionalField(fields, "interface")) |raw| interface = try expectNonEmptyString(raw);
    const service_type = try expectNonEmptyString(try requireField(fields, "service_type"));
    const instance_name = try expectNonEmptyString(try requireField(fields, "instance_name"));
    const address_items = try expectArray(try requireField(fields, "addresses"));
    const addresses = try allocator.alloc([]const u8, address_items.len);
    for (address_items, 0..) |item, index| addresses[index] = try expectNonEmptyString(item);
    var port: ?u16 = null;
    if (optionalField(fields, "port")) |raw| port = @intCast(try expectIntegerRange(raw, 1, 65535));
    var attributes: []const Attribute = &.{};
    if (optionalField(fields, "attributes")) |raw| {
        const attr_fields = try expectObject(raw);
        const list = try allocator.alloc(Attribute, attr_fields.len);
        for (attr_fields, 0..) |attr, index| {
            const attr_value = try expectString(attr.value);
            list[index] = .{ .key = attr.key, .value = attr_value };
        }
        attributes = list;
    }
    const expires = try expectUintRange(try requireField(fields, "expires_mono_ms"), 0, @intCast(std.math.maxInt(i64)));
    return .{
        .id = id,
        .integration = integration,
        .integrations = integrations,
        .transport = transport,
        .interface = interface,
        .service_type = service_type,
        .instance_name = instance_name,
        .addresses = addresses,
        .port = port,
        .attributes = attributes,
        .expires_mono_ms = expires,
    };
}

fn parseDiscoveryBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!DiscoveryBody {
    const fields = try expectObject(value);
    const action = try expectString(try requireField(fields, "action"));
    if (std.mem.eql(u8, action, "scan")) {
        try allowFields(fields, &.{ "action", "integrations" });
        var integrations: ?[]const []const u8 = null;
        if (optionalField(fields, "integrations")) |raw| {
            const items = try expectArray(raw);
            if (items.len == 0) return error.InvalidValue;
            const list = try allocator.alloc([]const u8, items.len);
            for (items, 0..) |item, index| {
                const name = try expectString(item);
                if (!isValidIntegrationName(name)) return error.InvalidValue;
                list[index] = name;
            }
            try ensureUniqueStrings(allocator, list);
            integrations = list;
        }
        return .{ .scan = .{ .integrations = integrations } };
    } else if (std.mem.eql(u8, action, "scan_started")) {
        try allowFields(fields, &.{ "action", "scan_id", "ble", "history" });
        try validateDiscoveryDiagnostics(fields);
        const scan_id = try expectNonEmptyString(try requireField(fields, "scan_id"));
        return .{ .scan_started = .{ .scan_id = scan_id } };
    } else if (std.mem.eql(u8, action, "candidates") or std.mem.eql(u8, action, "ignored")) {
        const ignored = std.mem.eql(u8, action, "ignored");
        if (ignored) {
            if (fields.len == 1) return .ignored;
            try allowFields(fields, &.{ "action", "candidates" });
        } else {
            try allowFields(fields, &.{ "action", "candidates", "ble", "history" });
            try validateDiscoveryDiagnostics(fields);
        }
        const items = try expectArray(try requireField(fields, "candidates"));
        const list = try allocator.alloc(Candidate, items.len);
        for (items, 0..) |item, index| list[index] = try parseCandidate(allocator, item);
        if (ignored) return .{ .ignored_result = .{ .candidates = list } };
        return .{ .candidates = .{ .candidates = list, .has_diagnostics = fields.len > 2 } };
    } else if (std.mem.eql(u8, action, "set_ignore") or std.mem.eql(u8, action, "ignore_result")) {
        try allowFields(fields, &.{ "action", "candidate_id", "ignored" });
        const toggle = DiscoveryIgnore{
            .candidate_id = try textField(fields, "candidate_id"),
            .ignored = try expectBool(try requireField(fields, "ignored")),
        };
        return if (std.mem.eql(u8, action, "set_ignore")) .{ .set_ignore = toggle } else .{ .ignore_result = toggle };
    } else if (std.mem.eql(u8, action, "pending_locators")) {
        if (fields.len == 1) return .pending_locators;
        try allowFields(fields, &.{ "action", "locators" });
        const items = try expectArray(try requireField(fields, "locators"));
        const locators = try allocator.alloc(PendingLocator, items.len);
        for (items, locators) |item, *locator| locator.* = try parseLocator(item);
        return .{ .pending_locators_result = .{ .locators = locators } };
    } else if (std.mem.eql(u8, action, "confirm_locator")) {
        try allowFields(fields, &.{ "action", "key", "interface", "address", "port" });
        return .{ .confirm_locator = .{
            .key = try locatorKey(fields),
            .interface = try textField(fields, "interface"),
            .address = try textField(fields, "address"),
            .port = @intCast(try expectUintRange(try requireField(fields, "port"), 1, 65535)),
        } };
    } else if (std.mem.eql(u8, action, "locator_confirmed")) {
        if (fields.len != 1) return error.UnknownField;
        return .locator_confirmed;
    }
    return error.InvalidValue;
}

fn parseSetupInput(allocator: std.mem.Allocator, value: JsonValue) ValidateError!SetupInput {
    const fields = try expectObject(value);
    const type_name = try expectString(try requireField(fields, "type"));
    if (std.mem.eql(u8, type_name, "confirmation")) {
        try allowFields(fields, &.{ "type", "confirmed" });
        const confirmed = try expectBool(try requireField(fields, "confirmed"));
        return .{ .confirmation = .{ .confirmed = confirmed } };
    } else if (std.mem.eql(u8, type_name, "fields")) {
        try allowFields(fields, &.{ "type", "values" });
        const value_fields = try expectObject(try requireField(fields, "values"));
        const list = try allocator.alloc(InputField, value_fields.len);
        for (value_fields, 0..) |entry, index| {
            const parsed: InputValue = switch (entry.value) {
                .string => |text| .{ .text = text },
                .boolean => |flag| .{ .boolean = flag },
                else => return error.InvalidType,
            };
            list[index] = .{ .name = entry.key, .value = parsed };
        }
        return .{ .fields = .{ .values = list } };
    } else if (std.mem.eql(u8, type_name, "retry")) {
        try allowFields(fields, &.{"type"});
        return .retry;
    } else if (std.mem.eql(u8, type_name, "cancel")) {
        try allowFields(fields, &.{"type"});
        return .cancel;
    }
    return error.InvalidValue;
}

fn parseSetupStep(allocator: std.mem.Allocator, value: JsonValue) ValidateError!SetupStep {
    const fields = try expectObject(value);
    const type_name = try expectString(try requireField(fields, "type"));
    if (std.mem.eql(u8, type_name, "information")) {
        try allowFields(fields, &.{ "type", "step_token", "text" });
        const token = try expectNonEmptyString(try requireField(fields, "step_token"));
        const text = try expectNonEmptyString(try requireField(fields, "text"));
        return .{ .information = .{ .step_token = token, .text = text } };
    } else if (std.mem.eql(u8, type_name, "physical_button")) {
        try allowFields(fields, &.{ "type", "step_token", "text" });
        const token = try expectNonEmptyString(try requireField(fields, "step_token"));
        const text = try expectNonEmptyString(try requireField(fields, "text"));
        return .{ .physical_button = .{ .step_token = token, .text = text } };
    } else if (std.mem.eql(u8, type_name, "typed_form")) {
        try allowFields(fields, &.{ "type", "step_token", "fields" });
        const token = try expectNonEmptyString(try requireField(fields, "step_token"));
        const items = try expectArray(try requireField(fields, "fields"));
        if (items.len == 0 or items.len > 64) return error.InvalidValue;
        const list = try allocator.alloc(FormField, items.len);
        for (items, 0..) |item, index| {
            const item_fields = try expectObject(item);
            try allowFields(item_fields, &.{ "name", "kind", "required", "label", "options" });
            const name = try expectNonEmptyString(try requireField(item_fields, "name"));
            const kind_name = try expectString(try requireField(item_fields, "kind"));
            const kind = std.meta.stringToEnum(FieldKind, kind_name) orelse return error.InvalidValue;
            var required: ?bool = null;
            if (optionalField(item_fields, "required")) |raw| required = try expectBool(raw);
            var label: ?[]const u8 = null;
            if (optionalField(item_fields, "label")) |raw| label = try expectNonEmptyString(raw);
            var options: ?[]const home.EnumOption = null;
            if (optionalField(item_fields, "options")) |raw| {
                const option_items = try expectArray(raw);
                if (kind != .@"enum" or option_items.len == 0 or option_items.len > 64) return error.InvalidValue;
                const option_list = try allocator.alloc(home.EnumOption, option_items.len);
                for (option_items, 0..) |option, option_index| {
                    const pair = try expectObject(option);
                    try allowFields(pair, &.{ "value", "label" });
                    const symbol = try expectNonEmptyString(try requireField(pair, "value"));
                    for (option_list[0..option_index]) |previous| {
                        if (std.mem.eql(u8, previous.value, symbol)) return error.InvalidValue;
                    }
                    option_list[option_index] = .{
                        .value = symbol,
                        .label = try expectNonEmptyString(try requireField(pair, "label")),
                    };
                }
                options = option_list;
            }
            if (kind == .@"enum" and options == null) return error.InvalidValue;
            list[index] = .{ .name = name, .kind = kind, .required = required, .label = label, .options = options };
        }
        return .{ .typed_form = .{ .step_token = token, .fields = list } };
    } else if (std.mem.eql(u8, type_name, "selection")) {
        try allowFields(fields, &.{ "type", "step_token", "options" });
        const token = try expectNonEmptyString(try requireField(fields, "step_token"));
        const items = try expectArray(try requireField(fields, "options"));
        if (items.len == 0 or items.len > 64) return error.InvalidValue;
        const list = try allocator.alloc(SelectionOption, items.len);
        for (items, 0..) |item, index| {
            const item_fields = try expectObject(item);
            try allowFields(item_fields, &.{ "id", "label" });
            const id = try expectNonEmptyString(try requireField(item_fields, "id"));
            const label = try expectNonEmptyString(try requireField(item_fields, "label"));
            list[index] = .{ .id = id, .label = label };
        }
        return .{ .selection = .{ .step_token = token, .options = list } };
    } else if (std.mem.eql(u8, type_name, "completion")) {
        try allowFields(fields, &.{ "type", "step_token", "instance_id" });
        const token = try expectNonEmptyString(try requireField(fields, "step_token"));
        const instance_id = try expectNonEmptyString(try requireField(fields, "instance_id"));
        return .{ .completion = .{ .step_token = token, .instance_id = instance_id } };
    } else if (std.mem.eql(u8, type_name, "recoverable_failure")) {
        try allowFields(fields, &.{ "type", "step_token", "message", "retryable" });
        const token = try expectNonEmptyString(try requireField(fields, "step_token"));
        const message = try expectNonEmptyString(try requireField(fields, "message"));
        const retryable = try expectBool(try requireField(fields, "retryable"));
        return .{ .recoverable_failure = .{ .step_token = token, .message = message, .retryable = retryable } };
    }
    return error.InvalidValue;
}

fn parseSetupBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!SetupBody {
    const fields = try expectObject(value);
    const action = try expectString(try requireField(fields, "action"));
    if (std.mem.eql(u8, action, "start")) {
        try allowFields(fields, &.{ "action", "integration", "candidate_id" });
        const integration = try expectString(try requireField(fields, "integration"));
        if (!isValidIntegrationName(integration)) return error.InvalidValue;
        const candidate_id = try expectNonEmptyString(try requireField(fields, "candidate_id"));
        return .{ .start = .{ .integration = integration, .candidate_id = candidate_id } };
    } else if (std.mem.eql(u8, action, "advance")) {
        try allowFields(fields, &.{ "action", "setup_id", "step_token", "input" });
        const setup_id = try expectNonEmptyString(try requireField(fields, "setup_id"));
        const token = try expectNonEmptyString(try requireField(fields, "step_token"));
        const input = try parseSetupInput(allocator, try requireField(fields, "input"));
        return .{ .advance = .{ .setup_id = setup_id, .step_token = token, .input = input } };
    } else if (std.mem.eql(u8, action, "cancel")) {
        try allowFields(fields, &.{ "action", "setup_id" });
        const setup_id = try expectNonEmptyString(try requireField(fields, "setup_id"));
        return .{ .cancel = .{ .setup_id = setup_id } };
    } else if (std.mem.eql(u8, action, "step")) {
        try allowFields(fields, &.{ "action", "setup_id", "step" });
        const setup_id = try expectNonEmptyString(try requireField(fields, "setup_id"));
        const step = try parseSetupStep(allocator, try requireField(fields, "step"));
        return .{ .step = .{ .setup_id = setup_id, .step = step } };
    }
    return error.InvalidValue;
}

fn isLowerHex(value: []const u8) bool {
    for (value) |byte| {
        if (!((byte >= '0' and byte <= '9') or (byte >= 'a' and byte <= 'f'))) return false;
    }
    return true;
}

fn isHex32(value: []const u8) bool {
    return value.len == 32 and isLowerHex(value);
}

fn isFingerprint(value: []const u8) bool {
    return value.len == 64 and isLowerHex(value);
}

fn isStandardBase64Challenge(value: []const u8) bool {
    if (value.len != 44 or value[43] != '=') return false;
    for (value[0..43]) |byte| {
        if (!((byte >= 'A' and byte <= 'Z') or (byte >= 'a' and byte <= 'z') or (byte >= '0' and byte <= '9') or byte == '+' or byte == '/')) return false;
    }
    return true;
}

fn parseRemoteTargetRequest(allocator: std.mem.Allocator, value: JsonValue) ValidateError!RemoteTargetRequest {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "target", "allowed_values" });
    const target = try expectNonEmptyString(try requireField(fields, "target"));
    const raw_values = try expectArray(try requireField(fields, "allowed_values"));
    if (raw_values.len == 0 or raw_values.len > 64) return error.InvalidValue;
    const values = try allocator.alloc(home.Value, raw_values.len);
    for (raw_values, 0..) |item, index| values[index] = try parseValue(item);
    return .{ .target = target, .allowed_values = values };
}

fn parseRemoteTargetStatus(allocator: std.mem.Allocator, value: JsonValue) ValidateError!RemoteTargetStatus {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "target", "kind", "allowed_values" });
    const target = try expectNonEmptyString(try requireField(fields, "target"));
    const kind_name = try expectString(try requireField(fields, "kind"));
    const kind = std.meta.stringToEnum(home.Kind, kind_name) orelse return error.InvalidValue;
    const raw_values = try expectArray(try requireField(fields, "allowed_values"));
    if (raw_values.len == 0 or raw_values.len > 64) return error.InvalidValue;
    const values = try allocator.alloc(home.Value, raw_values.len);
    for (raw_values, 0..) |item, index| values[index] = try parseValue(item);
    return .{ .target = target, .kind = kind, .allowed_values = values };
}

fn parseRemoteGrantStatus(allocator: std.mem.Allocator, value: JsonValue) ValidateError!RemoteGrantStatus {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "grant_id", "target", "expires_mono_ms" });
    const grant_id = try expectNonEmptyString(try requireField(fields, "grant_id"));
    if (!isHex32(grant_id)) return error.InvalidValue;
    const target = try expectNonEmptyString(try requireField(fields, "target"));
    const expires = try expectUintRange(try requireField(fields, "expires_mono_ms"), 0, @intCast(std.math.maxInt(i64)));
    _ = allocator;
    return .{ .grant_id = grant_id, .target = target, .expires_mono_ms = expires };
}

fn parseRemoteStatus(allocator: std.mem.Allocator, value: JsonValue) ValidateError!RemoteStatus {
    const fields = try expectObject(value);
    try allowFields(fields, &.{ "enabled", "kill_switch", "policy_version", "connector_connected", "targets", "grants" });
    const enabled = try expectBool(try requireField(fields, "enabled"));
    const kill_switch = try expectBool(try requireField(fields, "kill_switch"));
    const policy_version = try expectUintRange(try requireField(fields, "policy_version"), 0, @intCast(std.math.maxInt(i64)));
    const connector_connected = try expectBool(try requireField(fields, "connector_connected"));
    const target_items = try expectArray(try requireField(fields, "targets"));
    if (target_items.len > 256) return error.InvalidValue;
    const targets = try allocator.alloc(RemoteTargetStatus, target_items.len);
    for (target_items, 0..) |item, index| targets[index] = try parseRemoteTargetStatus(allocator, item);
    const grant_items = try expectArray(try requireField(fields, "grants"));
    if (grant_items.len > 64) return error.InvalidValue;
    const grants = try allocator.alloc(RemoteGrantStatus, grant_items.len);
    for (grant_items, 0..) |item, index| grants[index] = try parseRemoteGrantStatus(allocator, item);
    return .{
        .enabled = enabled,
        .kill_switch = kill_switch,
        .policy_version = policy_version,
        .connector_connected = connector_connected,
        .targets = targets,
        .grants = grants,
    };
}

fn parseRemoteBody(allocator: std.mem.Allocator, value: JsonValue) ValidateError!RemoteBody {
    const fields = try expectObject(value);
    if (findField(fields, "action")) |raw_action| {
        const action = try expectString(raw_action);
        if (std.mem.eql(u8, action, "status")) {
            try allowFields(fields, &.{"action"});
            return .status_request;
        } else if (std.mem.eql(u8, action, "set_targets")) {
            try allowFields(fields, &.{ "action", "enabled", "targets" });
            const enabled = try expectBool(try requireField(fields, "enabled"));
            const target_items = try expectArray(try requireField(fields, "targets"));
            if (target_items.len > 256) return error.InvalidValue;
            const targets = try allocator.alloc(RemoteTargetRequest, target_items.len);
            for (target_items, 0..) |item, index| targets[index] = try parseRemoteTargetRequest(allocator, item);
            return .{ .set_targets = .{ .enabled = enabled, .targets = targets } };
        } else if (std.mem.eql(u8, action, "challenge")) {
            try allowFields(fields, &.{ "action", "principal", "credential_id", "origin", "rp_id", "scope" });
            const principal = try expectNonEmptyString(try requireField(fields, "principal"));
            const credential_id = try expectNonEmptyString(try requireField(fields, "credential_id"));
            const origin = try expectNonEmptyString(try requireField(fields, "origin"));
            const rp_id = try expectNonEmptyString(try requireField(fields, "rp_id"));
            const scope_items = try expectArray(try requireField(fields, "scope"));
            if (scope_items.len == 0 or scope_items.len > 256) return error.InvalidValue;
            const scope = try allocator.alloc([]const u8, scope_items.len);
            for (scope_items, 0..) |item, index| scope[index] = try expectNonEmptyString(item);
            try ensureUniqueStrings(allocator, scope);
            return .{ .challenge = .{
                .principal = principal,
                .credential_id = credential_id,
                .origin = origin,
                .rp_id = rp_id,
                .scope = scope,
            } };
        } else if (std.mem.eql(u8, action, "verify_result")) {
            try allowFields(fields, &.{ "action", "challenge_id", "verified", "credential_id", "origin", "rp_id", "user_verification", "fingerprint" });
            const challenge_id = try expectNonEmptyString(try requireField(fields, "challenge_id"));
            if (!isHex32(challenge_id)) return error.InvalidValue;
            const verified = try expectBool(try requireField(fields, "verified"));
            const credential_id = try expectNonEmptyString(try requireField(fields, "credential_id"));
            const origin = try expectNonEmptyString(try requireField(fields, "origin"));
            const rp_id = try expectNonEmptyString(try requireField(fields, "rp_id"));
            const user_verification = try expectBool(try requireField(fields, "user_verification"));
            const fingerprint = try expectNonEmptyString(try requireField(fields, "fingerprint"));
            if (!isFingerprint(fingerprint)) return error.InvalidValue;
            return .{ .verify_result = .{
                .challenge_id = challenge_id,
                .verified = verified,
                .credential_id = credential_id,
                .origin = origin,
                .rp_id = rp_id,
                .user_verification = user_verification,
                .fingerprint = fingerprint,
            } };
        } else if (std.mem.eql(u8, action, "revoke")) {
            try allowFields(fields, &.{ "action", "grant_id" });
            const grant_id = try expectNonEmptyString(try requireField(fields, "grant_id"));
            if (!isHex32(grant_id)) return error.InvalidValue;
            return .{ .revoke = .{ .grant_id = grant_id } };
        } else if (std.mem.eql(u8, action, "kill_switch")) {
            try allowFields(fields, &.{ "action", "engage" });
            const engage = try expectBool(try requireField(fields, "engage"));
            return .{ .kill_switch = .{ .engage = engage } };
        }
        return error.InvalidValue;
    }
    if (findField(fields, "enabled") != null or findField(fields, "policy_version") != null) {
        return .{ .status = try parseRemoteStatus(allocator, value) };
    }
    if (findField(fields, "challenge_b64") != null) {
        try allowFields(fields, &.{ "challenge_id", "challenge_b64", "origin", "rp_id", "expires_utc_ms" });
        const challenge_id = try expectNonEmptyString(try requireField(fields, "challenge_id"));
        if (!isHex32(challenge_id)) return error.InvalidValue;
        const challenge_b64 = try expectNonEmptyString(try requireField(fields, "challenge_b64"));
        if (!isStandardBase64Challenge(challenge_b64)) return error.InvalidValue;
        const origin = try expectNonEmptyString(try requireField(fields, "origin"));
        const rp_id = try expectNonEmptyString(try requireField(fields, "rp_id"));
        const expires_utc_ms = try expectUintRange(try requireField(fields, "expires_utc_ms"), 0, @intCast(std.math.maxInt(i64)));
        return .{ .challenge_result = .{
            .challenge_id = challenge_id,
            .challenge_b64 = challenge_b64,
            .origin = origin,
            .rp_id = rp_id,
            .expires_utc_ms = expires_utc_ms,
        } };
    }
    if (findField(fields, "grant_id") != null and findField(fields, "expires_mono_ms") != null) {
        try allowFields(fields, &.{ "grant_id", "expires_mono_ms" });
        const grant_id = try expectNonEmptyString(try requireField(fields, "grant_id"));
        if (!isHex32(grant_id)) return error.InvalidValue;
        const expires_mono_ms = try expectUintRange(try requireField(fields, "expires_mono_ms"), 0, @intCast(std.math.maxInt(i64)));
        return .{ .verify_result_result = .{ .grant_id = grant_id, .expires_mono_ms = expires_mono_ms } };
    }
    if (findField(fields, "ok") != null) {
        try allowFields(fields, &.{"ok"});
        const ok = try expectBool(try requireField(fields, "ok"));
        if (!ok) return error.InvalidValue;
        return .ok;
    }
    return error.InvalidValue;
}

fn validateBody(allocator: std.mem.Allocator, kind: EnvelopeKind, value: JsonValue) ValidateError!Body {
    _ = try expectObject(value);
    return switch (kind) {
        .snapshot => .{ .snapshot = try parseSnapshotBody(allocator, value) },
        .command => .{ .command = try parseCommandBody(value) },
        .result => .{ .result = try parseResultBody(value) },
        .@"error" => .{ .@"error" = try parseErrorBody(value) },
        .discovery => .{ .discovery = try parseDiscoveryBody(allocator, value) },
        .rules => .{ .rules = try parseRulesBody(allocator, value) },
        .history => .{ .history = try parseHistoryBody(allocator, value) },
        .instances => .{ .instances = try parseInstancesBody(allocator, value) },
        .commands => .{ .commands = try parseCommandsBody(value) },
        .setup => .{ .setup = try parseSetupBody(allocator, value) },
        .remote => .{ .remote = try parseRemoteBody(allocator, value) },
    };
}

/// Parsed strings and lists borrow the frame and the caller's arena.
pub fn parseEnvelope(allocator: std.mem.Allocator, frame: []const u8) (JsonError || ValidateError || error{InvalidUtf8})!ValidatedEnvelope {
    return parseEnvelopeInner(allocator, frame, null);
}

fn parseEnvelopeInner(allocator: std.mem.Allocator, frame: []const u8, invalid_request_id: ?*?[]const u8) (JsonError || ValidateError || error{InvalidUtf8})!ValidatedEnvelope {
    if (!std.unicode.utf8ValidateSlice(frame)) return error.InvalidUtf8;
    const root = try parseJson(allocator, frame);
    const fields = try expectObject(root);
    try allowFields(fields, &.{ "v", "kind", "request_id", "traceparent", "body" });
    const version = try expectIntegerRange(try requireField(fields, "v"), 1, 1);
    _ = version;
    const kind_name = try expectString(try requireField(fields, "kind"));
    const kind = std.meta.stringToEnum(EnvelopeKind, kind_name) orelse return error.InvalidValue;
    const request_id = try expectNonEmptyString(try requireField(fields, "request_id"));
    const trace_context = if (findField(fields, "traceparent")) |raw| blk: {
        const header = try expectString(raw);
        if (!std.mem.startsWith(u8, header, "00-")) return error.InvalidValue;
        break :blk home.TraceContext.parseTraceparent(header) catch return error.InvalidValue;
    } else null;
    const body_value = try requireField(fields, "body");
    const body = validateBody(allocator, kind, body_value) catch |err| {
        // A syntactically valid local owner envelope has a trustworthy request
        // ID even if the operation is malformed. Framing errors still close.
        if (invalid_request_id) |out| switch (kind) {
            .rules, .history, .instances, .commands, .discovery => out.* = request_id,
            else => {},
        };
        return err;
    };
    return .{ .kind = kind, .request_id = request_id, .trace_context = trace_context, .body = body };
}

// ---------------------------------------------------------------------------
// JSON emission helpers, snapshot chunking and atomic snapshot staging.

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) SerializeError!void {
    std.json.Stringify.encodeJsonString(text, .{}, writer) catch return error.OutOfMemory;
}

pub fn writeSetupFields(writer: *std.Io.Writer, fields: []const home.FormField) error{OutOfMemory}!void {
    writer.writeByte('[') catch return error.OutOfMemory;
    for (fields, 0..) |field, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        std.json.Stringify.value(.{
            .name = field.id,
            .kind = @tagName(field.kind),
            .label = field.label,
            .required = field.required,
            .options = if (field.options.len == 0) null else field.options,
        }, .{ .emit_null_optional_fields = false }, writer) catch return error.OutOfMemory;
    }
    writer.writeByte(']') catch return error.OutOfMemory;
}

fn writeValueJson(writer: *std.Io.Writer, value: home.Value) SerializeError!void {
    switch (value) {
        .boolean => |flag| writer.print("{s}", .{if (flag) "true" else "false"}) catch return error.OutOfMemory,
        .integer => |number| writer.print("{d}", .{number}) catch return error.OutOfMemory,
        .symbol => |symbol| try writeJsonString(writer, symbol),
        .rgb => |rgb| writer.print("[{d},{d},{d}]", .{ rgb[0], rgb[1], rgb[2] }) catch return error.OutOfMemory,
        .trigger => writer.writeAll("null") catch return error.OutOfMemory,
    }
}

fn writeAreaJson(writer: *std.Io.Writer, area: Area) SerializeError!void {
    writer.writeAll("{\"id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, area.id);
    writer.writeAll(",\"name\":") catch return error.OutOfMemory;
    try writeJsonString(writer, area.name);
    if (area.parent_id) |parent| {
        writer.writeAll(",\"parent_id\":") catch return error.OutOfMemory;
        try writeJsonString(writer, parent);
    }
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeDeviceJson(writer: *std.Io.Writer, device: Device) SerializeError!void {
    writer.writeAll("{\"id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, device.id);
    writer.writeAll(",\"instance_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, device.instance_id);
    writer.writeAll(",\"name\":") catch return error.OutOfMemory;
    try writeJsonString(writer, device.name);
    if (device.area_id) |area_id| {
        writer.writeAll(",\"area_id\":") catch return error.OutOfMemory;
        try writeJsonString(writer, area_id);
    }
    writer.print(",\"available\":{s}", .{if (device.available) "true" else "false"}) catch return error.OutOfMemory;
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeDescriptorJson(writer: *std.Io.Writer, descriptor: Descriptor) SerializeError!void {
    writer.writeAll("{\"target\":") catch return error.OutOfMemory;
    try writeJsonString(writer, descriptor.target);
    writer.writeAll(",\"device_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, descriptor.device_id);
    writer.print(",\"kind\":\"{s}\",\"unit\":", .{@tagName(descriptor.kind)}) catch return error.OutOfMemory;
    try writeJsonString(writer, descriptor.unit);
    writer.print(",\"access\":\"{s}\"", .{@tagName(descriptor.access)}) catch return error.OutOfMemory;
    if (descriptor.min) |min| writer.print(",\"min\":{d}", .{min}) catch return error.OutOfMemory;
    if (descriptor.max) |max| writer.print(",\"max\":{d}", .{max}) catch return error.OutOfMemory;
    if (descriptor.step) |step| writer.print(",\"step\":{d}", .{step}) catch return error.OutOfMemory;
    if (descriptor.precision) |precision| writer.print(",\"precision\":{d}", .{precision}) catch return error.OutOfMemory;
    if (descriptor.enum_values) |values| {
        writer.writeAll(",\"enum_values\":[") catch return error.OutOfMemory;
        for (values, 0..) |value, index| {
            if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
            try writeJsonString(writer, value);
        }
        writer.writeByte(']') catch return error.OutOfMemory;
    }
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeObservationJson(writer: *std.Io.Writer, observation: Observation) SerializeError!void {
    writer.writeAll("{\"target\":") catch return error.OutOfMemory;
    try writeJsonString(writer, observation.target);
    writer.writeAll(",\"device_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, observation.device_id);
    writer.writeAll(",\"value\":") catch return error.OutOfMemory;
    try writeValueJson(writer, observation.value);
    writer.print(",\"quality\":\"{s}\",\"observed_utc_ms\":{d},\"revision\":\"{d}\"", .{
        @tagName(observation.quality),
        observation.observed_utc_ms,
        observation.revision,
    }) catch return error.OutOfMemory;
    if (observation.desired) |desired| {
        writer.writeAll(",\"desired\":") catch return error.OutOfMemory;
        try writeValueJson(writer, desired);
    }
    if (observation.pending_command_id) |pending| {
        writer.writeAll(",\"pending_command_id\":") catch return error.OutOfMemory;
        try writeJsonString(writer, pending);
    }
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeSnapshotPartBody(writer: *std.Io.Writer, part: SnapshotPart) SerializeError!void {
    if (part.snapshot_id.len == 0 or part.epoch.len == 0 or part.part == 0) return error.InvalidSnapshot;
    if (part.part > @as(u64, @intCast(std.math.maxInt(i64)))) return error.InvalidSnapshot;
    if (part.revision > @as(u64, @intCast(std.math.maxInt(i64)))) return error.InvalidSnapshot;
    writer.writeAll("{\"snapshot_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, part.snapshot_id);
    writer.print(",\"part\":{d},\"final\":{s},\"epoch\":", .{ part.part, if (part.final) "true" else "false" }) catch return error.OutOfMemory;
    try writeJsonString(writer, part.epoch);
    writer.print(",\"revision\":\"{d}\",\"areas\":[", .{part.revision}) catch return error.OutOfMemory;
    for (part.areas, 0..) |area, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeAreaJson(writer, area);
    }
    writer.writeAll("],\"devices\":[") catch return error.OutOfMemory;
    for (part.devices, 0..) |device, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeDeviceJson(writer, device);
    }
    writer.writeAll("],\"descriptors\":[") catch return error.OutOfMemory;
    for (part.descriptors, 0..) |descriptor, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeDescriptorJson(writer, descriptor);
    }
    writer.writeAll("],\"observations\":[") catch return error.OutOfMemory;
    for (part.observations, 0..) |observation, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeObservationJson(writer, observation);
    }
    writer.writeAll("]}") catch return error.OutOfMemory;
}

fn writeRemoteAllowedValues(writer: *std.Io.Writer, values: []const home.Value) SerializeError!void {
    writer.writeAll("[") catch return error.OutOfMemory;
    for (values, 0..) |value, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeValueJson(writer, value);
    }
    writer.writeByte(']') catch return error.OutOfMemory;
}

fn writeRemoteTargetStatusJson(writer: *std.Io.Writer, target: RemoteTargetStatus) SerializeError!void {
    writer.writeAll("{\"target\":") catch return error.OutOfMemory;
    try writeJsonString(writer, target.target);
    writer.writeAll(",\"kind\":") catch return error.OutOfMemory;
    try writeJsonString(writer, @tagName(target.kind));
    writer.writeAll(",\"allowed_values\":") catch return error.OutOfMemory;
    try writeRemoteAllowedValues(writer, target.allowed_values);
    writer.writeByte('}') catch return error.OutOfMemory;
}

fn writeRemoteGrantStatusJson(writer: *std.Io.Writer, grant: RemoteGrantStatus) SerializeError!void {
    writer.writeAll("{\"grant_id\":") catch return error.OutOfMemory;
    try writeJsonString(writer, grant.grant_id);
    writer.writeAll(",\"target\":") catch return error.OutOfMemory;
    try writeJsonString(writer, grant.target);
    writer.print(",\"expires_mono_ms\":{d}}}", .{grant.expires_mono_ms}) catch return error.OutOfMemory;
}

fn writeRemoteStatusBody(writer: *std.Io.Writer, status: RemoteStatus) SerializeError!void {
    writer.print("{{\"enabled\":{s},\"kill_switch\":{s},\"policy_version\":{d},\"connector_connected\":{s},\"targets\":[", .{
        if (status.enabled) "true" else "false",
        if (status.kill_switch) "true" else "false",
        status.policy_version,
        if (status.connector_connected) "true" else "false",
    }) catch return error.OutOfMemory;
    for (status.targets, 0..) |target, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeRemoteTargetStatusJson(writer, target);
    }
    writer.writeAll("],\"grants\":[") catch return error.OutOfMemory;
    for (status.grants, 0..) |grant, index| {
        if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
        try writeRemoteGrantStatusJson(writer, grant);
    }
    writer.writeAll("]}") catch return error.OutOfMemory;
}

fn writeEnvelopeStart(writer: *std.Io.Writer, kind: EnvelopeKind, request_id: []const u8, context: ?home.TraceContext) SerializeError!void {
    writer.print("{{\"v\":{d},\"kind\":\"{s}\",\"request_id\":", .{ protocol_version, @tagName(kind) }) catch return error.OutOfMemory;
    try writeJsonString(writer, request_id);
    if (context) |trace| {
        var buf: [55]u8 = undefined;
        writer.print(",\"traceparent\":\"{s}\"", .{trace.formatTraceparent(&buf)}) catch return error.OutOfMemory;
    }
    writer.writeAll(",\"body\":") catch return error.OutOfMemory;
}

fn writeSnapshotEnvelope(writer: *std.Io.Writer, request_id: []const u8, part: SnapshotPart, context: ?home.TraceContext) SerializeError!void {
    try writeEnvelopeStart(writer, .snapshot, request_id, context);
    try writeSnapshotPartBody(writer, part);
    writer.writeByte('}') catch return error.OutOfMemory;
}

// The pending-byte limit excludes the consumed prefix of a partial write.
// Retain at most one extra window so a steady drain/refill need not move the
// entire suffix on every append.
const FrameQueue = struct {
    out: *std.array_list.Managed(u8),
    sent: *usize,
    limit: usize,

    fn available(self: FrameQueue) usize {
        return self.limit - (self.out.items.len - self.sent.*);
    }

    fn reserve(self: FrameQueue, extra: usize) error{OutOfMemory}!void {
        const out = self.out;
        if (extra <= out.capacity - out.items.len) return;
        const backing_limit = self.limit +| self.limit;
        if (self.sent.* != 0 and (self.sent.* >= out.capacity / 2 or extra > backing_limit - out.items.len)) {
            const pending = out.items[self.sent.*..];
            std.mem.copyForwards(u8, out.items[0..pending.len], pending);
            out.items.len = pending.len;
            self.sent.* = 0;
        }
        const needed = out.items.len + extra;
        if (needed <= out.capacity) return;
        const cap = if (self.sent.* == 0) self.limit else backing_limit;
        try out.ensureTotalCapacityPrecise(@min(cap, std.ArrayList(u8).growCapacity(needed)));
    }

    fn commit(self: FrameQueue, frame_len: usize) void {
        const frame = self.out.addManyAsSliceAssumeCapacity(frame_len);
        std.mem.writeInt(u32, frame[0..4], @intCast(frame_len - 4), .big);
    }
};

// Encode into uncommitted queue space. A failed trial must leave the preceding
// frames intact and never publish a prefix or any of the trial JSON.
const SnapshotWriter = struct {
    queue: FrameQueue,
    writer: std.Io.Writer,
    failure: SerializeError = error.OutOfMemory,

    fn tail(queue: FrameQueue) []u8 {
        const spare = queue.out.unusedCapacitySlice();
        return spare[0..@min(spare.len, max_frame_bytes + 4, queue.available())];
    }

    fn grow(w: *std.Io.Writer, _: usize, extra: usize) std.Io.Writer.Error!void {
        const self: *SnapshotWriter = @fieldParentPtr("writer", w);
        const queue = self.queue;
        const remaining = @min(max_frame_bytes + 4, queue.available()) - w.end;
        if (extra > remaining) {
            self.failure = error.TooLarge;
            return error.WriteFailed;
        }
        {
            // Include the in-progress bytes in any reallocation or compaction.
            queue.out.items.len += w.end;
            defer queue.out.items.len -= w.end;
            queue.reserve(@min(remaining, @max(extra, 512))) catch return error.WriteFailed;
        }
        w.buffer = tail(queue);
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        try grow(w, 0, std.Io.Writer.countSplat(data, splat));
        return w.writeSplat(data, splat);
    }

    fn encode(queue: FrameQueue, request_id: []const u8, part: SnapshotPart, context: ?home.TraceContext) SerializeError!void {
        var frame = SnapshotWriter{
            .queue = queue,
            .writer = .{
                .buffer = tail(queue),
                .vtable = &.{ .drain = drain, .rebase = grow, .flush = std.Io.Writer.noopFlush },
            },
        };
        _ = frame.writer.writableArray(4) catch return frame.failure;
        writeSnapshotEnvelope(&frame.writer, request_id, part, context) catch |err| switch (err) {
            error.OutOfMemory => return frame.failure,
            else => return err,
        };
        queue.commit(frame.writer.end);
    }
};

pub fn encodeSnapshotFrame(allocator: std.mem.Allocator, request_id: []const u8, part: SnapshotPart) SerializeError![]u8 {
    if (request_id.len == 0) return error.InvalidSnapshot;
    var out = std.array_list.Managed(u8).init(allocator);
    defer out.deinit();
    var sent: usize = 0;
    try SnapshotWriter.encode(.{ .out = &out, .sent = &sent, .limit = max_frame_bytes + 4 }, request_id, part, null);
    return out.toOwnedSlice();
}

pub const OwnedSnapshotParts = struct {
    parts: []SnapshotPart,

    pub fn deinit(self: *OwnedSnapshotParts, allocator: std.mem.Allocator) void {
        for (self.parts) |part| {
            if (part.areas.len > 0) allocator.free(part.areas);
            if (part.devices.len > 0) allocator.free(part.devices);
            if (part.descriptors.len > 0) allocator.free(part.descriptors);
            if (part.observations.len > 0) allocator.free(part.observations);
        }
        allocator.free(self.parts);
        self.* = .{ .parts = &.{} };
    }
};

fn itemJsonLen(comptime T: type, item: T, comptime writeFn: fn (*std.Io.Writer, T) SerializeError!void) SerializeError!usize {
    var out = std.Io.Writer.Discarding.init(&.{});
    try writeFn(&out.writer, item);
    if (out.fullCount() > max_frame_bytes) return error.TooLarge;
    return @intCast(out.fullCount());
}

fn snapshotEnvelopeLen(request_id: []const u8, part: SnapshotPart, context: ?home.TraceContext) SerializeError!usize {
    var out = std.Io.Writer.Discarding.init(&.{});
    try writeSnapshotEnvelope(&out.writer, request_id, part, context);
    if (out.fullCount() > max_frame_bytes) return error.TooLarge;
    return @intCast(out.fullCount());
}

fn baseSnapshotFrameLen(data: SnapshotData, request_id: []const u8) SerializeError!usize {
    const part = SnapshotPart{
        .snapshot_id = data.snapshot_id,
        .part = @intCast(std.math.maxInt(i64)),
        .final = false,
        .epoch = data.epoch,
        .revision = data.revision,
    };
    // Socket replies also carry a fixed-width W3C version 00 traceparent.
    return try snapshotEnvelopeLen(request_id, part, null) + ",\"traceparent\":\"\"".len + 55;
}

fn validateSnapshotData(data: SnapshotData, request_id: []const u8) error{InvalidSnapshot}!void {
    if (data.snapshot_id.len == 0 or data.epoch.len == 0 or request_id.len == 0) return error.InvalidSnapshot;
    if (data.revision > @as(u64, @intCast(std.math.maxInt(i64)))) return error.InvalidSnapshot;
}

/// Split a snapshot into numbered parts sized below the 256 KiB frame cap. The
/// final part carries final=true and is the only terminal marker.
pub fn splitSnapshot(allocator: std.mem.Allocator, data: SnapshotData, request_id: []const u8) SerializeError!OwnedSnapshotParts {
    try validateSnapshotData(data, request_id);
    const base_len = try baseSnapshotFrameLen(data, request_id);
    if (base_len > max_frame_bytes) return error.TooLarge;

    var parts_list = std.array_list.Managed(SnapshotPart).init(allocator);
    errdefer {
        for (parts_list.items) |part| {
            if (part.areas.len > 0) allocator.free(part.areas);
            if (part.devices.len > 0) allocator.free(part.devices);
            if (part.descriptors.len > 0) allocator.free(part.descriptors);
            if (part.observations.len > 0) allocator.free(part.observations);
        }
        parts_list.deinit();
    }

    var current_areas = std.array_list.Managed(Area).init(allocator);
    var current_devices = std.array_list.Managed(Device).init(allocator);
    var current_descriptors = std.array_list.Managed(Descriptor).init(allocator);
    var current_observations = std.array_list.Managed(Observation).init(allocator);
    defer current_areas.deinit();
    defer current_devices.deinit();
    defer current_descriptors.deinit();
    defer current_observations.deinit();

    var next_part: u64 = 1;
    var delta: usize = 0;

    const Builder = struct {
        fn flush(
            list: *std.array_list.Managed(SnapshotPart),
            number: u64,
            final: bool,
            data_local: SnapshotData,
            areas: *std.array_list.Managed(Area),
            devices: *std.array_list.Managed(Device),
            descriptors: *std.array_list.Managed(Descriptor),
            observations: *std.array_list.Managed(Observation),
        ) SerializeError!void {
            // Register ownership before transferring each slice, so the
            // caller's errdefer also releases a partially built part.
            const part = try list.addOne();
            part.* = .{
                .snapshot_id = data_local.snapshot_id,
                .part = number,
                .final = final,
                .epoch = data_local.epoch,
                .revision = data_local.revision,
            };
            part.areas = try areas.toOwnedSlice();
            part.devices = try devices.toOwnedSlice();
            part.descriptors = try descriptors.toOwnedSlice();
            part.observations = try observations.toOwnedSlice();
        }
    };

    const Item = struct {
        fn add(
            base: usize,
            delta_ptr: *usize,
            next_part_ptr: *u64,
            parts: *std.array_list.Managed(SnapshotPart),
            data_local: SnapshotData,
            comptime T: type,
            item: T,
            comptime writeFn: fn (*std.Io.Writer, T) SerializeError!void,
            current: *std.array_list.Managed(T),
            areas: *std.array_list.Managed(Area),
            devices: *std.array_list.Managed(Device),
            descriptors: *std.array_list.Managed(Descriptor),
            observations: *std.array_list.Managed(Observation),
        ) SerializeError!void {
            const item_len = try itemJsonLen(T, item, writeFn);
            const comma: usize = if (current.items.len == 0) 0 else 1;
            const extra = item_len + comma;
            if (base + delta_ptr.* + extra > max_frame_bytes) {
                const has_items = areas.items.len + devices.items.len + descriptors.items.len + observations.items.len > 0;
                if (!has_items) return error.TooLarge;
                try Builder.flush(parts, next_part_ptr.*, false, data_local, areas, devices, descriptors, observations);
                next_part_ptr.* += 1;
                delta_ptr.* = 0;
                const first_extra = item_len;
                if (base + first_extra > max_frame_bytes) return error.TooLarge;
                current.append(item) catch return error.OutOfMemory;
                delta_ptr.* += first_extra;
            } else {
                current.append(item) catch return error.OutOfMemory;
                delta_ptr.* += extra;
            }
        }
    };

    for (data.areas) |item| {
        try Item.add(base_len, &delta, &next_part, &parts_list, data, Area, item, writeAreaJson, &current_areas, &current_areas, &current_devices, &current_descriptors, &current_observations);
    }
    for (data.devices) |item| {
        try Item.add(base_len, &delta, &next_part, &parts_list, data, Device, item, writeDeviceJson, &current_devices, &current_areas, &current_devices, &current_descriptors, &current_observations);
    }
    for (data.descriptors) |item| {
        try Item.add(base_len, &delta, &next_part, &parts_list, data, Descriptor, item, writeDescriptorJson, &current_descriptors, &current_areas, &current_devices, &current_descriptors, &current_observations);
    }
    for (data.observations) |item| {
        try Item.add(base_len, &delta, &next_part, &parts_list, data, Observation, item, writeObservationJson, &current_observations, &current_areas, &current_devices, &current_descriptors, &current_observations);
    }

    const has_any = current_areas.items.len + current_devices.items.len + current_descriptors.items.len + current_observations.items.len > 0;
    if (has_any or parts_list.items.len == 0) {
        try Builder.flush(&parts_list, next_part, true, data, &current_areas, &current_devices, &current_descriptors, &current_observations);
    } else {
        // All items were flushed into earlier parts; mark the last part as terminal.
        const last = &parts_list.items[parts_list.items.len - 1];
        last.final = true;
    }

    return .{ .parts = parts_list.toOwnedSlice() catch return error.OutOfMemory };
}

pub const SnapshotState = struct {
    snapshot_id: []const u8,
    epoch: []const u8,
    revision: u64,
    areas: []const Area,
    devices: []const Device,
    descriptors: []const Descriptor,
    observations: []const Observation,
};

fn dupeString(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    return allocator.dupe(u8, text);
}

fn dupeValue(allocator: std.mem.Allocator, value: home.Value) !home.Value {
    return switch (value) {
        .symbol => |symbol| .{ .symbol = try dupeString(allocator, symbol) },
        else => value,
    };
}

fn dupeArea(allocator: std.mem.Allocator, area: Area) !Area {
    return .{
        .id = try dupeString(allocator, area.id),
        .name = try dupeString(allocator, area.name),
        .parent_id = if (area.parent_id) |parent| try dupeString(allocator, parent) else null,
    };
}

fn dupeDevice(allocator: std.mem.Allocator, device: Device) !Device {
    return .{
        .id = try dupeString(allocator, device.id),
        .instance_id = try dupeString(allocator, device.instance_id),
        .name = try dupeString(allocator, device.name),
        .area_id = if (device.area_id) |area_id| try dupeString(allocator, area_id) else null,
        .available = device.available,
    };
}

fn dupeDescriptor(allocator: std.mem.Allocator, descriptor: Descriptor) !Descriptor {
    var result = descriptor;
    result.target = try dupeString(allocator, descriptor.target);
    result.device_id = try dupeString(allocator, descriptor.device_id);
    result.unit = try dupeString(allocator, descriptor.unit);
    if (descriptor.enum_values) |values| {
        const list = try allocator.alloc([]const u8, values.len);
        for (values, 0..) |value, index| list[index] = try dupeString(allocator, value);
        result.enum_values = list;
    }
    return result;
}

fn dupeObservation(allocator: std.mem.Allocator, observation: Observation) !Observation {
    var result = observation;
    result.target = try dupeString(allocator, observation.target);
    result.device_id = try dupeString(allocator, observation.device_id);
    result.value = try dupeValue(allocator, observation.value);
    if (observation.desired) |desired| result.desired = try dupeValue(allocator, desired);
    if (observation.pending_command_id) |pending| result.pending_command_id = try dupeString(allocator, pending);
    return result;
}

const Staging = struct {
    snapshot_id: []const u8,
    epoch: []const u8,
    revision: u64,
    next_part: u64,
    areas: std.array_list.Managed(Area),
    devices: std.array_list.Managed(Device),
    descriptors: std.array_list.Managed(Descriptor),
    observations: std.array_list.Managed(Observation),
};

pub const StagerError = error{ OutOfMemory, InvalidPart, OutOfOrder, SnapshotMismatch };
pub const ApplyOutcome = enum { staged, committed };

pub const SnapshotStager = struct {
    allocator: std.mem.Allocator,
    committed_arena: ?*std.heap.ArenaAllocator = null,
    committed: ?SnapshotState = null,
    staging_arena: ?*std.heap.ArenaAllocator = null,
    staging: ?*Staging = null,

    pub fn init(allocator: std.mem.Allocator) SnapshotStager {
        return .{ .allocator = allocator };
    }

    fn resetStaging(self: *SnapshotStager) void {
        self.staging = null;
        if (self.staging_arena) |arena| {
            arena.deinit();
            self.allocator.destroy(arena);
            self.staging_arena = null;
        }
    }

    pub fn deinit(self: *SnapshotStager) void {
        self.resetStaging();
        if (self.committed_arena) |arena| {
            arena.deinit();
            self.allocator.destroy(arena);
            self.committed_arena = null;
        }
        self.committed = null;
    }

    pub fn current(self: *const SnapshotStager) ?*const SnapshotState {
        if (self.committed) |*state| return state;
        return null;
    }

    pub fn apply(self: *SnapshotStager, part: SnapshotPart) StagerError!ApplyOutcome {
        if (part.part == 0 or part.snapshot_id.len == 0 or part.epoch.len == 0) return error.InvalidPart;
        if (part.revision > @as(u64, @intCast(std.math.maxInt(i64)))) return error.InvalidPart;

        if (self.staging) |st| {
            const same_snapshot = std.mem.eql(u8, st.snapshot_id, part.snapshot_id);
            const same_meta = same_snapshot and std.mem.eql(u8, st.epoch, part.epoch) and st.revision == part.revision;
            if (part.part == 1 and !same_snapshot) {
                self.resetStaging();
            } else if (!same_meta) {
                self.resetStaging();
                return error.SnapshotMismatch;
            }
        }

        if (self.staging == null) {
            if (part.part != 1) return error.OutOfOrder;
            const arena = try self.allocator.create(std.heap.ArenaAllocator);
            errdefer self.allocator.destroy(arena);
            arena.* = std.heap.ArenaAllocator.init(self.allocator);
            errdefer arena.deinit();
            const arena_alloc = arena.allocator();
            const staging = try arena_alloc.create(Staging);
            staging.* = .{
                .snapshot_id = try arena_alloc.dupe(u8, part.snapshot_id),
                .epoch = try arena_alloc.dupe(u8, part.epoch),
                .revision = part.revision,
                .next_part = 1,
                .areas = std.array_list.Managed(Area).init(arena_alloc),
                .devices = std.array_list.Managed(Device).init(arena_alloc),
                .descriptors = std.array_list.Managed(Descriptor).init(arena_alloc),
                .observations = std.array_list.Managed(Observation).init(arena_alloc),
            };
            self.staging_arena = arena;
            self.staging = staging;
        }

        const staging = self.staging.?;
        const arena_alloc = self.staging_arena.?.allocator();
        if (part.part != staging.next_part) {
            self.resetStaging();
            return error.OutOfOrder;
        }

        // Deep-copy before mutating committed state. Any failure discards only staging.
        const copy_ok = blk: {
            for (part.areas) |area| {
                const copy = dupeArea(arena_alloc, area) catch break :blk false;
                staging.areas.append(copy) catch break :blk false;
            }
            for (part.devices) |device| {
                const copy = dupeDevice(arena_alloc, device) catch break :blk false;
                staging.devices.append(copy) catch break :blk false;
            }
            for (part.descriptors) |descriptor| {
                const copy = dupeDescriptor(arena_alloc, descriptor) catch break :blk false;
                staging.descriptors.append(copy) catch break :blk false;
            }
            for (part.observations) |observation| {
                const copy = dupeObservation(arena_alloc, observation) catch break :blk false;
                staging.observations.append(copy) catch break :blk false;
            }
            break :blk true;
        };
        if (!copy_ok) {
            self.resetStaging();
            return error.OutOfMemory;
        }
        staging.next_part += 1;

        if (!part.final) return .staged;

        const state = SnapshotState{
            .snapshot_id = staging.snapshot_id,
            .epoch = staging.epoch,
            .revision = staging.revision,
            .areas = staging.areas.items,
            .devices = staging.devices.items,
            .descriptors = staging.descriptors.items,
            .observations = staging.observations.items,
        };
        const new_arena = self.staging_arena.?;
        self.staging_arena = null;
        self.staging = null;
        if (self.committed_arena) |old| {
            old.deinit();
            self.allocator.destroy(old);
        }
        self.committed_arena = new_arena;
        self.committed = state;
        return .committed;
    }
};

// ---------------------------------------------------------------------------
// Server, socket lifecycle, framing and handlers.

const HandlerEntry = struct {
    socket: SocketKind,
    identity: Identity,
    kind: EnvelopeKind,
    context: ?*anyopaque,
    func: HandlerFn,
};

const Listener = struct {
    fd: linux.fd_t = -1,
    path: ?[]u8 = null,
    bound: bool = false,
};

const FlushBudget = struct {
    attempts: usize = 8,
    bytes: usize = max_frame_bytes + 4,
};

const Connection = struct {
    fd: linux.fd_t = -1,
    open: bool = false,
    generation: u64 = 0,
    kind: SocketKind = .local,
    identity: Identity = .local_service,
    origin: Origin = .local,
    peer_uid: u32 = 0,
    prefix: [4]u8 = undefined,
    prefix_len: u8 = 0,
    frame_len: usize = 0,
    frame_pos: usize = 0,
    frame_buf: ?[]u8 = null,
    out: std.array_list.Managed(u8) = undefined,
    out_sent: usize = 0,
    flush_budget: ?FlushBudget = null,
    close_after_flush: bool = false,
    stop_reading: bool = false,

    fn output(self: *Connection, limit: usize) FrameQueue {
        return .{ .out = &self.out, .sent = &self.out_sent, .limit = limit };
    }
};

/// An owned reply address, valid only while the original connection lives.
/// Release it before deinitializing the server. No decoded request data or
/// pointers into the dispatch arena are retained.
pub const DeferredReply = struct {
    server: *Server,
    conn_index: usize,
    generation: u64,
    kind: EnvelopeKind,
    request_id: []u8,
    trace_context: ?home.TraceContext,

    pub fn deinit(self: DeferredReply) void {
        self.server.allocator.free(self.request_id);
    }

    pub fn connected(self: DeferredReply) bool {
        return self.server.connectionOpen(self.conn_index) and
            self.server.conns[self.conn_index].generation == self.generation;
    }

    pub fn sendJsonBody(self: *const DeferredReply, kind: EnvelopeKind, body_json: []const u8) HandlerError!void {
        if (!self.connected()) return error.Disconnected;
        if (kind != self.kind) return error.Denied;
        try self.server.queueJsonBody(self.conn_index, kind, self.request_id, self.trace_context, body_json);
    }
};

pub const Call = struct {
    server: *Server,
    conn_index: usize,
    origin: Origin,
    identity: Identity,
    socket_kind: SocketKind,
    peer_uid: u32,
    kind: EnvelopeKind,
    request_id: []const u8,
    body: Body,

    pub fn deferReply(self: *const Call) HandlerError!DeferredReply {
        if (!self.server.connectionOpen(self.conn_index)) return error.Disconnected;
        if (!identityAllowsKind(self.socket_kind, self.identity, self.kind)) return error.Denied;
        return .{
            .server = self.server,
            .conn_index = self.conn_index,
            .generation = self.server.conns[self.conn_index].generation,
            .kind = self.kind,
            .request_id = try self.server.allocator.dupe(u8, self.request_id),
            .trace_context = self.server.request_context,
        };
    }

    pub fn sendError(self: *Call, code: ErrorCode, retryable: bool) HandlerError!void {
        return self.server.queueErrorFrame(self.conn_index, self.request_id, code, retryable);
    }

    pub fn sendResult(self: *Call, command_id: []const u8, status: CommandStatus) HandlerError!void {
        if (command_id.len == 0) return error.InvalidRequest;
        var out = std.Io.Writer.Allocating.init(self.server.allocator);
        defer out.deinit();
        writeEnvelopeStart(&out.writer, .result, self.request_id, self.server.request_context) catch return error.OutOfMemory;
        out.writer.writeAll("{\"command_id\":") catch return error.OutOfMemory;
        writeJsonString(&out.writer, command_id) catch return error.OutOfMemory;
        out.writer.print(",\"status\":\"{s}\"}}", .{@tagName(status)}) catch return error.OutOfMemory;
        out.writer.writeByte('}') catch return error.OutOfMemory;
        try self.server.queueJsonFrame(self.conn_index, out.written());
    }

    /// Encode a typed local reply directly into the outbound frame.
    pub fn sendOwnerReply(self: *Call, body: anytype) HandlerError!void {
        if (self.socket_kind != .local or self.identity != .local_service) return error.Denied;
        var out = std.Io.Writer.Allocating.init(self.server.allocator);
        defer out.deinit();
        writeEnvelopeStart(&out.writer, self.kind, self.request_id, self.server.request_context) catch return error.OutOfMemory;
        std.json.Stringify.value(body, .{}, &out.writer) catch return error.OutOfMemory;
        out.writer.writeByte('}') catch return error.OutOfMemory;
        try self.server.queueJsonFrame(self.conn_index, out.written());
    }

    pub fn sendHistoryRows(self: *Call, rows: anytype, next_cursor: ?[]const u8) HandlerError!void {
        if (self.socket_kind != .local or self.identity != .local_service) return error.Denied;
        var out = std.Io.Writer.Allocating.init(self.server.allocator);
        defer out.deinit();
        const writer = &out.writer;
        writeEnvelopeStart(writer, .history, self.request_id, self.server.request_context) catch return error.OutOfMemory;
        writer.writeAll("{\"action\":\"rows\",\"rows\":[") catch return error.OutOfMemory;
        for (rows, 0..) |row, i| {
            if (i != 0) writer.writeByte(',') catch return error.OutOfMemory;
            writer.writeAll("{\"value\":") catch return error.OutOfMemory;
            writeValueJson(writer, row.value) catch return error.OutOfMemory;
            writer.print(",\"quality\":\"{s}\",\"ts_utc_ms\":{d}}}", .{ @tagName(row.quality), row.observed_utc_ms }) catch return error.OutOfMemory;
        }
        writer.writeAll("],\"next_cursor\":") catch return error.OutOfMemory;
        std.json.Stringify.value(next_cursor, .{}, writer) catch return error.OutOfMemory;
        writer.writeAll("}}") catch return error.OutOfMemory;
        try self.server.queueJsonFrame(self.conn_index, out.written());
    }

    pub fn sendSnapshot(self: *Call, part: SnapshotPart) HandlerError!void {
        const server = self.server;
        if (!server.connectionOpen(self.conn_index)) return error.Disconnected;
        const queue = server.conns[self.conn_index].output(server.config.max_out_bytes);
        SnapshotWriter.encode(queue, self.request_id, part, server.request_context) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidSnapshot => return error.TooLarge,
            error.TooLarge => {
                if (queue.available() >= max_frame_bytes + 4) return error.TooLarge;
                // A short queue may have stopped the writer before the wire
                // limit. Only a valid frame overflowing the queue disconnects.
                _ = snapshotEnvelopeLen(self.request_id, part, server.request_context) catch return error.TooLarge;
                server.abortConnection(self.conn_index);
                return error.Disconnected;
            },
        };
        try server.frameQueued(self.conn_index);
    }

    pub fn sendSnapshotChunked(self: *Call, snapshot: SnapshotData) HandlerError!usize {
        validateSnapshotData(snapshot, self.request_id) catch return error.InvalidRequest;
        self.sendSnapshot(.{
            .snapshot_id = snapshot.snapshot_id,
            .part = 1,
            .final = true,
            .epoch = snapshot.epoch,
            .revision = snapshot.revision,
            .areas = snapshot.areas,
            .devices = snapshot.devices,
            .descriptors = snapshot.descriptors,
            .observations = snapshot.observations,
        }) catch |err| switch (err) {
            error.TooLarge => return self.sendSnapshotParts(snapshot),
            else => return err,
        };
        return 1;
    }

    fn sendSnapshotParts(self: *Call, snapshot: SnapshotData) HandlerError!usize {
        var parts = splitSnapshot(self.server.allocator, snapshot, self.request_id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.TooLarge => return error.TooLarge,
            error.InvalidSnapshot => return error.InvalidRequest,
        };
        defer parts.deinit(self.server.allocator);
        for (parts.parts) |part| {
            try self.sendSnapshot(part);
        }
        return parts.parts.len;
    }

    pub fn sendRemoteStatus(self: *Call, status: RemoteStatus) HandlerError!void {
        var out = std.Io.Writer.Allocating.init(self.server.allocator);
        defer out.deinit();
        writeEnvelopeStart(&out.writer, .remote, self.request_id, self.server.request_context) catch return error.OutOfMemory;
        writeRemoteStatusBody(&out.writer, status) catch return error.OutOfMemory;
        out.writer.writeByte('}') catch return error.OutOfMemory;
        try self.server.queueJsonFrame(self.conn_index, out.written());
    }

    pub fn sendRemoteChallenge(self: *Call, challenge_id: []const u8, challenge_b64: []const u8, origin: []const u8, rp_id: []const u8, expires_utc_ms: u64) HandlerError!void {
        if (!isHex32(challenge_id)) return error.InvalidRequest;
        if (!isStandardBase64Challenge(challenge_b64)) return error.InvalidRequest;
        var out = std.Io.Writer.Allocating.init(self.server.allocator);
        defer out.deinit();
        writeEnvelopeStart(&out.writer, .remote, self.request_id, self.server.request_context) catch return error.OutOfMemory;
        out.writer.print("{{\"challenge_id\":", .{}) catch return error.OutOfMemory;
        writeJsonString(&out.writer, challenge_id) catch return error.OutOfMemory;
        out.writer.writeAll(",\"challenge_b64\":") catch return error.OutOfMemory;
        writeJsonString(&out.writer, challenge_b64) catch return error.OutOfMemory;
        out.writer.writeAll(",\"origin\":") catch return error.OutOfMemory;
        writeJsonString(&out.writer, origin) catch return error.OutOfMemory;
        out.writer.writeAll(",\"rp_id\":") catch return error.OutOfMemory;
        writeJsonString(&out.writer, rp_id) catch return error.OutOfMemory;
        out.writer.print(",\"expires_utc_ms\":{d}}}", .{expires_utc_ms}) catch return error.OutOfMemory;
        out.writer.writeByte('}') catch return error.OutOfMemory;
        try self.server.queueJsonFrame(self.conn_index, out.written());
    }

    pub fn sendRemoteVerifyResult(self: *Call, grant_id: []const u8, expires_mono_ms: u64) HandlerError!void {
        if (!isHex32(grant_id)) return error.InvalidRequest;
        var out = std.Io.Writer.Allocating.init(self.server.allocator);
        defer out.deinit();
        writeEnvelopeStart(&out.writer, .remote, self.request_id, self.server.request_context) catch return error.OutOfMemory;
        out.writer.print("{{\"grant_id\":", .{}) catch return error.OutOfMemory;
        writeJsonString(&out.writer, grant_id) catch return error.OutOfMemory;
        out.writer.print(",\"expires_mono_ms\":{d}}}", .{expires_mono_ms}) catch return error.OutOfMemory;
        out.writer.writeByte('}') catch return error.OutOfMemory;
        try self.server.queueJsonFrame(self.conn_index, out.written());
    }

    pub fn sendRemoteOk(self: *Call) HandlerError!void {
        var out = std.Io.Writer.Allocating.init(self.server.allocator);
        defer out.deinit();
        writeEnvelopeStart(&out.writer, .remote, self.request_id, self.server.request_context) catch return error.OutOfMemory;
        out.writer.writeAll("{\"ok\":true}") catch return error.OutOfMemory;
        out.writer.writeByte('}') catch return error.OutOfMemory;
        try self.server.queueJsonFrame(self.conn_index, out.written());
    }

    pub fn sendJsonBody(self: *Call, kind: EnvelopeKind, body_json: []const u8) HandlerError!void {
        if (!identityAllowsKind(self.socket_kind, self.identity, kind)) return error.Denied;
        try self.server.queueJsonBody(self.conn_index, kind, self.request_id, self.server.request_context, body_json);
    }
};

fn identityAllowedOnSocket(socket: SocketKind, identity: Identity) bool {
    return switch (socket) {
        .local => switch (identity) {
            .local_service, .archive_worker, .inference_worker => true,
            .remote_connector => false,
        },
        .remote => identity == .remote_connector,
    };
}

fn identityAllowsKind(socket: SocketKind, identity: Identity, kind: EnvelopeKind) bool {
    if (!identityAllowedOnSocket(socket, identity)) return false;
    return switch (identity) {
        .local_service => true,
        .remote_connector => switch (kind) {
            .snapshot, .command, .result, .@"error" => true,
            .discovery, .setup, .remote, .rules, .history, .instances, .commands => false,
        },
        .archive_worker, .inference_worker => switch (kind) {
            .result, .@"error" => true,
            else => false, // no command socket for archive or inference workers
        },
    };
}

fn pathToZ(path: []const u8, buf: []u8) ![*:0]const u8 {
    if (path.len + 1 > buf.len) return error.PathTooLong;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return @ptrCast(buf.ptr);
}

fn ensureSocketDir(dir: []const u8, mode: u32) InitError!void {
    var buf: [4096]u8 = undefined;
    const z = pathToZ(dir, &buf) catch return error.SocketDirFailed;
    const rc = linux.mkdir(z, @intCast(mode));
    switch (linux.errno(rc)) {
        .SUCCESS => {
            if (linux.errno(linux.chmod(z, @intCast(mode))) != .SUCCESS) return error.SocketDirFailed;
        },
        .EXIST => {
            var st: linux.Statx = undefined;
            const mask = linux.STATX{ .TYPE = true };
            const stat_rc = linux.statx(linux.AT.FDCWD, z, linux.AT.SYMLINK_NOFOLLOW, mask, &st);
            if (linux.errno(stat_rc) != .SUCCESS) return error.SocketDirFailed;
            if (!linux.S.ISDIR(st.mode)) return error.SocketDirFailed;
        },
        else => return error.SocketDirFailed,
    }
}

fn pathKindIsSocket(path: []const u8) InitError!enum { missing, socket, other } {
    var buf: [4096]u8 = undefined;
    const z = pathToZ(path, &buf) catch return error.SocketPathTooLong;
    var st: linux.Statx = undefined;
    const mask = linux.STATX{ .TYPE = true };
    const rc = linux.statx(linux.AT.FDCWD, z, linux.AT.SYMLINK_NOFOLLOW, mask, &st);
    return switch (linux.errno(rc)) {
        .SUCCESS => if (linux.S.ISSOCK(st.mode)) .socket else .other,
        .NOENT => .missing,
        else => error.SocketDirFailed,
    };
}

fn unlinkPath(path: []const u8) void {
    var buf: [4096]u8 = undefined;
    const z = pathToZ(path, &buf) catch return;
    _ = linux.unlink(z);
}

const Ucred = extern struct {
    pid: i32,
    uid: u32,
    gid: u32,
};

const PollTarget = struct {
    listener: bool,
    index: u32,
};

pub const Server = struct {
    allocator: std.mem.Allocator = undefined,
    config: Config = .{},
    listeners: [max_sockets]Listener = .{ .{}, .{} },
    conns: []Connection = &.{},
    handlers: [max_handlers]?HandlerEntry = @splat(null),
    poll_fds: []linux.pollfd = &.{},
    poll_targets: []PollTarget = &.{},
    total_frame_bytes: usize = 0,
    dispatching_conn: ?usize = null,
    /// Valid only during synchronous dispatch; queued work must copy the IDs.
    request_context: ?home.TraceContext = null,
    stats_data: ServerStats = .{},
    raw_context: ?*anyopaque = null,
    raw_accept_fn: ?RawAcceptFn = null,
    raw_frame_fn: ?RawFrameFn = null,
    raw_close_fn: ?RawCloseFn = null,

    pub fn init(allocator: std.mem.Allocator, config: Config) InitError!Server {
        if (config.max_connections == 0 or config.max_connections > 4096) return error.InvalidConfig;
        if (config.max_out_bytes == 0) return error.InvalidConfig;
        if (!config.enable_local and !config.enable_remote) return error.InvalidConfig;
        if (config.socket_mode & 0o007 != 0) return error.InvalidConfig;
        if (config.dir_mode & 0o007 != 0) return error.InvalidConfig;

        for (config.local_peers) |rule| {
            if (!identityAllowedOnSocket(.local, rule.identity)) return error.InvalidConfig;
        }
        for (config.remote_peers) |rule| {
            if (!identityAllowedOnSocket(.remote, rule.identity)) return error.InvalidConfig;
        }

        var self = Server{ .allocator = allocator, .config = config };
        errdefer self.deinit();

        var need_dir = false;
        if (config.enable_local) {
            if (config.local_path) |path| {
                self.listeners[0].path = allocator.dupe(u8, path) catch return error.OutOfMemory;
            } else {
                self.listeners[0].path = std.fs.path.join(allocator, &.{ config.socket_dir, "local.sock" }) catch return error.OutOfMemory;
                need_dir = true;
            }
        }
        if (config.enable_remote) {
            if (config.remote_path) |path| {
                self.listeners[1].path = allocator.dupe(u8, path) catch return error.OutOfMemory;
            } else {
                self.listeners[1].path = std.fs.path.join(allocator, &.{ config.socket_dir, "remote.sock" }) catch return error.OutOfMemory;
                need_dir = true;
            }
        }
        if (need_dir) {
            if (config.socket_dir.len == 0) return error.InvalidConfig;
            try ensureSocketDir(config.socket_dir, config.dir_mode);
        }

        const conn_cap: usize = config.max_connections;
        self.conns = allocator.alloc(Connection, conn_cap) catch return error.OutOfMemory;
        for (self.conns) |*conn| {
            conn.* = .{ .out = std.array_list.Managed(u8).init(allocator) };
        }
        self.poll_fds = allocator.alloc(linux.pollfd, max_sockets + conn_cap) catch return error.OutOfMemory;
        self.poll_targets = allocator.alloc(PollTarget, max_sockets + conn_cap) catch return error.OutOfMemory;

        if (config.enable_local) try self.bindListener(0);
        if (config.enable_remote) try self.bindListener(1);
        return self;
    }

    fn bindListener(self: *Server, index: usize) InitError!void {
        const listener = &self.listeners[index];
        const path = listener.path orelse return error.InvalidConfig;
        if (path.len >= 108) return error.SocketPathTooLong;
        switch (try pathKindIsSocket(path)) {
            .socket => unlinkPath(path),
            .other => return error.PathInUse,
            .missing => {},
        }
        const socket_rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(socket_rc) != .SUCCESS) return error.SocketBindFailed;
        const fd: linux.fd_t = @intCast(socket_rc);
        errdefer _ = linux.close(fd);

        var addr: linux.sockaddr.un = undefined;
        addr.family = linux.AF.UNIX;
        @memset(&addr.path, 0);
        @memcpy(addr.path[0..path.len], path);
        const addr_len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
        if (linux.errno(linux.bind(fd, @ptrCast(&addr), addr_len)) != .SUCCESS) return error.SocketBindFailed;

        var zbuf: [4096]u8 = undefined;
        const z = pathToZ(path, &zbuf) catch return error.SocketPathTooLong;
        if (linux.errno(linux.chmod(z, @intCast(self.config.socket_mode))) != .SUCCESS) {
            unlinkPath(path);
            return error.SocketModeFailed;
        }
        if (self.config.socket_gid) |gid| {
            if (linux.errno(linux.fchown(fd, std.math.maxInt(linux.uid_t), gid)) != .SUCCESS) {
                unlinkPath(path);
                return error.PermissionDenied;
            }
        }
        if (linux.errno(linux.listen(fd, 64)) != .SUCCESS) {
            unlinkPath(path);
            return error.SocketListenFailed;
        }
        listener.fd = fd;
        listener.bound = true;
    }

    fn listenerKind(index: usize) SocketKind {
        return if (index == 0) .local else .remote;
    }

    fn listenerPeers(self: *const Server, index: usize) []const PeerRule {
        return if (index == 0) self.config.local_peers else self.config.remote_peers;
    }

    pub fn deinit(self: *Server) void {
        self.raw_context = null;
        self.raw_accept_fn = null;
        self.raw_frame_fn = null;
        self.raw_close_fn = null;
        for (self.conns) |*conn| {
            if (conn.open) {
                _ = linux.close(conn.fd);
                conn.open = false;
            }
            if (conn.frame_buf) |buf| {
                if (self.total_frame_bytes >= buf.len) self.total_frame_bytes -= buf.len;
                self.allocator.free(buf);
                conn.frame_buf = null;
            }
            conn.out.deinit();
        }
        if (self.conns.len > 0) {
            self.allocator.free(self.conns);
            self.conns = &.{};
        }
        for (&self.listeners) |*listener| {
            if (listener.fd >= 0) {
                _ = linux.close(listener.fd);
                listener.fd = -1;
            }
            if (listener.bound) {
                if (listener.path) |path| unlinkPath(path);
                listener.bound = false;
            }
            if (listener.path) |path| {
                self.allocator.free(path);
                listener.path = null;
            }
        }
        if (self.poll_fds.len > 0) {
            self.allocator.free(self.poll_fds);
            self.poll_fds = &.{};
        }
        if (self.poll_targets.len > 0) {
            self.allocator.free(self.poll_targets);
            self.poll_targets = &.{};
        }
    }

    pub fn registerHandler(
        self: *Server,
        socket: SocketKind,
        identity: Identity,
        kind: EnvelopeKind,
        context: ?*anyopaque,
        func: HandlerFn,
    ) RegisterError!void {
        if (!identityAllowedOnSocket(socket, identity)) return error.InvalidIdentity;
        if (!identityAllowsKind(socket, identity, kind)) return error.Denied;
        var free_slot: ?usize = null;
        for (&self.handlers, 0..) |*entry, index| {
            if (entry.*) |existing| {
                if (existing.socket == socket and existing.identity == identity and existing.kind == kind) {
                    entry.* = .{ .socket = socket, .identity = identity, .kind = kind, .context = context, .func = func };
                    return;
                }
            } else if (free_slot == null) {
                free_slot = index;
            }
        }
        const slot = free_slot orelse return error.HandlerTableFull;
        self.handlers[slot] = .{ .socket = socket, .identity = identity, .kind = kind, .context = context, .func = func };
    }

    pub fn setRawHandler(
        self: *Server,
        context: ?*anyopaque,
        accept_fn: ?RawAcceptFn,
        frame_fn: ?RawFrameFn,
        close_fn: ?RawCloseFn,
    ) InitError!void {
        if (!self.config.remote_replication) return error.InvalidConfig;
        if ((accept_fn == null and frame_fn == null and close_fn != null) or
            (accept_fn == null and frame_fn != null))
        {
            return error.InvalidConfig;
        }
        self.raw_context = context;
        self.raw_accept_fn = accept_fn;
        self.raw_frame_fn = frame_fn;
        self.raw_close_fn = close_fn;
    }

    pub fn sendRawFrame(self: *Server, conn_index: usize, json: []const u8) HandlerError!void {
        if (!self.config.remote_replication) return error.Denied;
        if (conn_index >= self.conns.len) return error.Disconnected;
        if (self.conns[conn_index].kind != .remote) return error.Denied;
        return self.queueFrameBytes(conn_index, json);
    }

    pub fn closeConnection(self: *Server, conn_index: usize) void {
        return self.abortConnection(conn_index);
    }

    pub fn connectionOpen(self: *const Server, conn_index: usize) bool {
        if (conn_index >= self.conns.len) return false;
        return self.conns[conn_index].open;
    }

    pub fn stats(self: *const Server) ServerStats {
        var result = self.stats_data;
        var active: u32 = 0;
        for (self.conns) |conn| {
            if (conn.open) active += 1;
        }
        result.active_connections = active;
        return result;
    }

    fn abortConnection(self: *Server, conn_index: usize) void {
        if (conn_index >= self.conns.len) return;
        const conn = &self.conns[conn_index];
        if (!conn.open) return;
        if (self.config.remote_replication and
            conn.kind == .remote and
            self.raw_close_fn != null and
            self.raw_context != null)
        {
            self.raw_close_fn.?(self.raw_context, .{
                .conn_index = conn_index,
                .peer_uid = conn.peer_uid,
                .identity = conn.identity,
                .origin = conn.origin,
            });
        }
        if (self.dispatching_conn == null or self.dispatching_conn.? != conn_index) {
            self.freeFrameBuffer(conn);
        }
        _ = linux.close(conn.fd);
        conn.fd = -1;
        conn.open = false;
        conn.prefix_len = 0;
        conn.frame_len = 0;
        conn.frame_pos = 0;
        conn.stop_reading = false;
        conn.close_after_flush = false;
        conn.out.deinit();
        conn.out = std.array_list.Managed(u8).init(self.allocator);
        conn.out_sent = 0;
    }

    fn freeFrameBuffer(self: *Server, conn: *Connection) void {
        if (conn.frame_buf) |buf| {
            if (self.total_frame_bytes >= buf.len) self.total_frame_bytes -= buf.len;
            self.allocator.free(buf);
            conn.frame_buf = null;
        }
        conn.frame_len = 0;
        conn.frame_pos = 0;
        conn.prefix_len = 0;
    }

    fn flushConnection(self: *Server, conn_index: usize) void {
        if (conn_index >= self.conns.len) return;
        const conn = &self.conns[conn_index];
        if (!conn.open) return;
        // Eager replies share the same allowance as POLLOUT. Pending bytes
        // remain level-triggered for the next turn, even after peer EOF.
        var standalone = FlushBudget{};
        const budget = if (conn.flush_budget) |*current| current else &standalone;
        while (conn.out_sent < conn.out.items.len and budget.attempts != 0 and budget.bytes != 0) {
            const remaining = @min(conn.out.items.len - conn.out_sent, budget.bytes);
            budget.attempts -= 1;
            const rc = linux.write(conn.fd, conn.out.items[conn.out_sent..].ptr, remaining);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) break;
                    conn.out_sent += rc;
                    budget.bytes -= rc;
                },
                .INTR => continue,
                .AGAIN => {
                    budget.attempts = 0;
                    break;
                },
                else => {
                    self.abortConnection(conn_index);
                    return;
                },
            }
        }
        if (conn.out_sent == conn.out.items.len) {
            conn.out.clearRetainingCapacity();
            conn.out_sent = 0;
            if (conn.close_after_flush) {
                self.abortConnection(conn_index);
            }
        }
    }

    fn queueFrameBytes(self: *Server, conn_index: usize, json: []const u8) HandlerError!void {
        if (conn_index >= self.conns.len) return error.Disconnected;
        const conn = &self.conns[conn_index];
        if (!conn.open) return error.Disconnected;
        if (json.len == 0 or json.len > max_frame_bytes) return error.TooLarge;
        const frame_len = 4 + json.len;
        const queue = conn.output(self.config.max_out_bytes);
        if (frame_len > queue.available()) {
            self.abortConnection(conn_index);
            return error.Disconnected;
        }
        try queue.reserve(frame_len);
        @memcpy(conn.out.unusedCapacitySlice()[4..frame_len], json);
        queue.commit(frame_len);
        try self.frameQueued(conn_index);
    }

    fn frameQueued(self: *Server, conn_index: usize) HandlerError!void {
        self.stats_data.frames_out += 1;
        self.flushConnection(conn_index);
        if (!self.conns[conn_index].open) return error.Disconnected;
        return;
    }

    fn queueJsonFrame(self: *Server, conn_index: usize, json: []const u8) HandlerError!void {
        return self.queueFrameBytes(conn_index, json);
    }

    fn queueJsonBody(self: *Server, conn_index: usize, kind: EnvelopeKind, request_id: []const u8, context: ?home.TraceContext, body_json: []const u8) HandlerError!void {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const parsed = parseJson(arena.allocator(), body_json) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRequest,
        };
        if (parsed != .object) return error.InvalidRequest;
        var out = std.Io.Writer.Allocating.init(self.allocator);
        defer out.deinit();
        writeEnvelopeStart(&out.writer, kind, request_id, context) catch return error.OutOfMemory;
        out.writer.writeAll(body_json) catch return error.OutOfMemory;
        out.writer.writeByte('}') catch return error.OutOfMemory;
        try self.queueJsonFrame(conn_index, out.written());
    }

    fn queueErrorFrame(
        self: *Server,
        conn_index: usize,
        request_id: []const u8,
        code: ErrorCode,
        retryable: bool,
    ) HandlerError!void {
        var out = std.Io.Writer.Allocating.init(self.allocator);
        defer out.deinit();
        writeEnvelopeStart(&out.writer, .@"error", request_id, self.request_context) catch return error.OutOfMemory;
        out.writer.writeAll("{\"code\":") catch return error.OutOfMemory;
        writeJsonString(&out.writer, @tagName(code)) catch return error.OutOfMemory;
        out.writer.writeAll(",\"message\":") catch return error.OutOfMemory;
        writeJsonString(&out.writer, errorMessage(code)) catch return error.OutOfMemory;
        out.writer.print(",\"retryable\":{s}", .{if (retryable) "true" else "false"}) catch return error.OutOfMemory;
        out.writer.writeAll("}}") catch return error.OutOfMemory;
        return self.queueJsonFrame(conn_index, out.written());
    }

    fn sendProtocolError(self: *Server, conn_index: usize, request_id: []const u8, code: ErrorCode, retryable: bool) void {
        self.queueErrorFrame(conn_index, request_id, code, retryable) catch {};
    }

    fn findHandler(self: *const Server, socket: SocketKind, identity: Identity, kind: EnvelopeKind) ?HandlerEntry {
        for (self.handlers) |entry| {
            if (entry) |handler| {
                if (handler.socket == socket and handler.identity == identity and handler.kind == kind) return handler;
            }
        }
        return null;
    }

    fn processFrame(self: *Server, conn_index: usize) bool {
        const conn = &self.conns[conn_index];
        const frame_len = conn.frame_len;
        const frame = conn.frame_buf orelse {
            self.abortConnection(conn_index);
            return false;
        };
        self.stats_data.frames_in += 1;

        if (self.config.remote_replication and conn.kind == .remote) {
            if (self.raw_frame_fn == null or self.raw_context == null) {
                self.stats_data.malformed_frames += 1;
                self.freeFrameBuffer(conn);
                self.abortConnection(conn_index);
                return false;
            }
            // Replication is a separate wire format, always untrusted ingress.
            var raw_span = if (self.config.trace) |trace| trace.start(null, .ipc_request) else home.TraceSpan{};
            self.request_context = raw_span.context();
            var raw_outcome: home.trace.Outcome = .invalid;
            defer {
                self.request_context = null;
                raw_span.finish(raw_outcome);
            }
            self.dispatching_conn = conn_index;
            self.raw_frame_fn.?(self.raw_context, .{
                .conn_index = conn_index,
                .peer_uid = conn.peer_uid,
                .identity = conn.identity,
                .origin = conn.origin,
            }, frame) catch {
                self.dispatching_conn = null;
                self.stats_data.malformed_frames += 1;
                self.freeFrameBuffer(conn);
                self.abortConnection(conn_index);
                return false;
            };
            raw_outcome = .ok;
            self.dispatching_conn = null;
            self.freeFrameBuffer(conn);
            return conn.open;
        }

        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();

        var invalid_request_id: ?[]const u8 = null;
        const validated = parseEnvelopeInner(arena.allocator(), frame, &invalid_request_id) catch |err| {
            if (conn.identity == .local_service and invalid_request_id != null and err != error.OutOfMemory) {
                self.sendProtocolError(conn_index, invalid_request_id.?, if (err == error.InvalidRule) .invalid_value else .invalid_request, false);
                self.freeFrameBuffer(conn);
                return conn.open;
            }
            self.stats_data.malformed_frames += 1;
            self.freeFrameBuffer(conn);
            self.abortConnection(conn_index);
            return false;
        };

        // Only the UID-bound local HTTP service is a trusted tracing hop.
        // Never continue a trace supplied by the connector or a worker.
        const parent = if (conn.identity == .local_service) validated.trace_context else null;
        var span = if (self.config.trace) |trace| trace.start(parent, .ipc_request) else home.TraceSpan{};
        self.request_context = span.context() orelse blk: {
            var fresh = home.TraceContext.fresh();
            if (parent) |ctx| fresh.trace_id = ctx.trace_id;
            break :blk fresh;
        };
        var outcome: home.trace.Outcome = .denied;
        defer {
            self.request_context = null;
            span.finish(outcome);
        }

        if (validated.kind == .command and frame_len > max_command_frame_bytes) {
            outcome = .invalid;
            self.stats_data.oversized_command_frames += 1;
            self.sendProtocolError(conn_index, validated.request_id, .invalid_request, false);
            self.freeFrameBuffer(conn);
            if (conn.open) {
                conn.close_after_flush = true;
                conn.stop_reading = true;
                self.flushConnection(conn_index);
            }
            return conn.open and !conn.close_after_flush;
        }

        if (!identityAllowsKind(conn.kind, conn.identity, validated.kind)) {
            self.stats_data.denied += 1;
            self.sendProtocolError(conn_index, validated.request_id, .forbidden, false);
            self.freeFrameBuffer(conn);
            return conn.open;
        }

        const handler = self.findHandler(conn.kind, conn.identity, validated.kind) orelse {
            self.stats_data.denied += 1;
            self.sendProtocolError(conn_index, validated.request_id, .forbidden, false);
            self.freeFrameBuffer(conn);
            return conn.open;
        };

        var call = Call{
            .server = self,
            .conn_index = conn_index,
            .origin = conn.origin,
            .identity = conn.identity,
            .socket_kind = conn.kind,
            .peer_uid = conn.peer_uid,
            .kind = validated.kind,
            .request_id = validated.request_id,
            .body = validated.body,
        };
        self.stats_data.dispatched += 1;
        self.dispatching_conn = conn_index;
        outcome = .ok;
        handler.func(handler.context, &call) catch |err| {
            outcome = switch (err) {
                error.Denied => .denied,
                error.InvalidRequest, error.InvalidValue => .invalid,
                error.Unavailable, error.TooLarge => .unavailable,
                error.Disconnected => .cancelled,
                error.Internal, error.OutOfMemory => .failed,
            };
            switch (err) {
                error.Denied => self.sendProtocolError(conn_index, validated.request_id, .forbidden, false),
                error.InvalidRequest => self.sendProtocolError(conn_index, validated.request_id, .invalid_request, false),
                error.InvalidValue => self.sendProtocolError(conn_index, validated.request_id, .invalid_value, false),
                error.Unavailable, error.TooLarge => self.sendProtocolError(conn_index, validated.request_id, .unavailable, true),
                error.Internal, error.OutOfMemory => self.sendProtocolError(conn_index, validated.request_id, .internal, false),
                error.Disconnected => {},
            }
        };
        self.dispatching_conn = null;

        self.freeFrameBuffer(conn);
        return conn.open;
    }

    fn consumeBytes(self: *Server, conn_index: usize, data: []const u8) bool {
        const conn = &self.conns[conn_index];
        var pos: usize = 0;
        while (pos < data.len and conn.open and !conn.stop_reading) {
            if (conn.prefix_len < 4) {
                const need: usize = 4 - conn.prefix_len;
                const take = @min(need, data.len - pos);
                @memcpy(conn.prefix[conn.prefix_len..][0..take], data[pos..][0..take]);
                conn.prefix_len += @intCast(take);
                pos += take;
                if (conn.prefix_len == 4) {
                    const len = std.mem.readInt(u32, &conn.prefix, .big);
                    if (len == 0 or len > max_frame_bytes or
                        self.total_frame_bytes + len > self.config.max_frame_bytes_total)
                    {
                        self.stats_data.oversize_frames += 1;
                        self.abortConnection(conn_index);
                        return false;
                    }
                    conn.frame_buf = self.allocator.alloc(u8, len) catch {
                        self.abortConnection(conn_index);
                        return false;
                    };
                    conn.frame_len = len;
                    conn.frame_pos = 0;
                    self.total_frame_bytes += len;
                    self.stats_data.frame_allocations += 1;
                }
                continue;
            }
            const need = conn.frame_len - conn.frame_pos;
            const take = @min(need, data.len - pos);
            @memcpy(conn.frame_buf.?[conn.frame_pos..][0..take], data[pos..][0..take]);
            conn.frame_pos += take;
            pos += take;
            if (conn.frame_pos == conn.frame_len) {
                if (!self.processFrame(conn_index)) return false;
            }
        }
        return conn.open;
    }

    fn onPeerEof(self: *Server, conn_index: usize) void {
        const conn = &self.conns[conn_index];
        if (conn.prefix_len != 0 or conn.frame_buf != null) {
            self.stats_data.malformed_frames += 1;
            self.abortConnection(conn_index);
            return;
        }
        conn.stop_reading = true;
        conn.close_after_flush = true;
        self.flushConnection(conn_index);
    }

    fn handleReadable(self: *Server, conn_index: usize) void {
        var buf: [8192]u8 = undefined;
        // Consume each read completely; leave further pipelined bytes in the
        // socket rather than losing part of a batch when the turn ends.
        const frames_before = self.stats_data.frames_in;
        for (0..reads_per_turn) |_| {
            if (conn_index >= self.conns.len) return;
            const conn = &self.conns[conn_index];
            if (!conn.open) return;
            const rc = linux.read(conn.fd, &buf, buf.len);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) {
                        self.onPeerEof(conn_index);
                        return;
                    }
                    if (!self.consumeBytes(conn_index, buf[0..rc])) return;
                    if (conn.stop_reading or self.stats_data.frames_in != frames_before) return;
                },
                .INTR => continue,
                .AGAIN => return,
                else => {
                    self.abortConnection(conn_index);
                    return;
                },
            }
        }
    }

    fn acceptConnections(self: *Server, listener_index: usize) void {
        const listener = &self.listeners[listener_index];
        const kind = listenerKind(listener_index);
        for (0..accepts_per_turn) |_| {
            const rc = linux.accept4(listener.fd, null, null, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                .AGAIN => return,
                else => return,
            }
            const fd: linux.fd_t = @intCast(rc);
            var conn_slot: ?usize = null;
            for (self.conns, 0..) |conn, index| {
                if (!conn.open) {
                    conn_slot = index;
                    break;
                }
            }
            const slot = conn_slot orelse {
                _ = linux.close(fd);
                self.stats_data.rejected_connections += 1;
                continue;
            };
            var cred = Ucred{ .pid = 0, .uid = 0, .gid = 0 };
            var cred_len: linux.socklen_t = @sizeOf(Ucred);
            const rc_cred = linux.getsockopt(
                fd,
                linux.SOL.SOCKET,
                linux.SO.PEERCRED,
                @ptrCast(&cred),
                &cred_len,
            );
            if (linux.errno(rc_cred) != .SUCCESS or cred_len != @sizeOf(Ucred)) {
                _ = linux.close(fd);
                self.stats_data.rejected_peers += 1;
                continue;
            }
            var identity: ?Identity = null;
            for (self.listenerPeers(listener_index)) |rule| {
                if (rule.uid == cred.uid and identityAllowedOnSocket(kind, rule.identity)) {
                    identity = rule.identity;
                    break;
                }
            }
            const matched = identity orelse {
                _ = linux.close(fd);
                self.stats_data.rejected_peers += 1;
                continue;
            };
            const conn = &self.conns[slot];
            conn.* = .{
                .fd = fd,
                .open = true,
                .generation = conn.generation +% 1,
                .kind = kind,
                .identity = matched,
                .origin = if (kind == .remote) .remote else .local,
                .peer_uid = cred.uid,
                .out = conn.out,
                .flush_budget = .{},
            };
            defer conn.flush_budget = null;
            conn.prefix_len = 0;
            conn.frame_len = 0;
            conn.frame_pos = 0;
            conn.out_sent = 0;
            conn.close_after_flush = false;
            conn.stop_reading = false;
            self.stats_data.accepted_connections += 1;
            if (self.config.remote_replication and
                kind == .remote and
                self.raw_accept_fn != null and
                self.raw_context != null)
            {
                self.raw_accept_fn.?(self.raw_context, .{
                    .conn_index = slot,
                    .peer_uid = cred.uid,
                    .identity = matched,
                    .origin = .remote,
                }) catch {
                    self.abortConnection(slot);
                    continue;
                };
                if (!self.conns[slot].open) continue;
            }
            self.handleReadable(slot);
        }
    }

    pub fn poll(self: *Server, timeout_ms: i32) PollError!usize {
        var count: usize = 0;
        for (self.listeners, 0..) |listener, index| {
            if (listener.fd < 0) continue;
            self.poll_fds[count] = .{ .fd = listener.fd, .events = linux.POLL.IN, .revents = 0 };
            self.poll_targets[count] = .{ .listener = true, .index = @intCast(index) };
            count += 1;
        }
        for (self.conns, 0..) |conn, index| {
            if (!conn.open) continue;
            var events: i16 = 0;
            if (!conn.stop_reading) events |= linux.POLL.IN;
            if (conn.out_sent < conn.out.items.len) events |= linux.POLL.OUT;
            if (events == 0) continue;
            self.poll_fds[count] = .{ .fd = conn.fd, .events = events, .revents = 0 };
            self.poll_targets[count] = .{ .listener = false, .index = @intCast(index) };
            count += 1;
        }
        if (count == 0) {
            if (timeout_ms > 0) {
                var dummy: [1]linux.pollfd = undefined;
                _ = linux.poll(dummy[0..0].ptr, 0, timeout_ms);
            }
            return 0;
        }
        var ready_count: usize = 0;
        while (true) {
            const rc = linux.poll(self.poll_fds.ptr, count, timeout_ms);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    ready_count = rc;
                    break;
                },
                .INTR => return 0,
                else => return error.Unexpected,
            }
        }
        if (ready_count == 0) return 0;

        // Accept new connections first.
        var events: usize = 0;
        for (self.poll_fds[0..count], self.poll_targets[0..count]) |pfd, target| {
            if (pfd.revents == 0 or !target.listener) continue;
            self.acceptConnections(target.index);
            events += 1;
        }
        // Then process existing connection events. Connections accepted above may have
        // been processed immediately; the original target indices remain stable.
        for (self.poll_fds[0..count], self.poll_targets[0..count]) |pfd, target| {
            if (pfd.revents == 0 or target.listener) continue;
            if (target.index >= self.conns.len) continue;
            const conn = &self.conns[target.index];
            if (!conn.open) continue;
            conn.flush_budget = .{};
            defer conn.flush_budget = null;
            const terminal = linux.POLL.HUP | linux.POLL.ERR | linux.POLL.NVAL;
            if (pfd.revents & (linux.POLL.OUT | terminal) != 0) {
                self.flushConnection(target.index);
                if (!conn.open) continue;
            }
            if (!conn.stop_reading and pfd.revents & (linux.POLL.IN | terminal) != 0) {
                self.handleReadable(target.index);
                if (!conn.open) continue;
            }
            events += 1;
        }
        return events;
    }
};

// ---------------------------------------------------------------------------
// Tests

const testing = std.testing;

fn tmpAbsolutePath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator) ![]u8 {
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    return allocator.dupe(u8, buf[0..n]);
}

fn loadFixture(allocator: std.mem.Allocator, rel_path: []const u8) ![]u8 {
    const cwd = std.Io.Dir.cwd();
    var prefix_buf: [64]u8 = undefined;
    const prefixes = [_][]const u8{ "", "../", "../../", "../../../", "../../../../", "../../../../../" };
    for (prefixes) |prefix| {
        const joined = try std.fmt.allocPrint(allocator, "{s}{s}", .{ prefix, rel_path });
        defer allocator.free(joined);
        _ = &prefix_buf;
        return cwd.readFileAlloc(std.testing.io, joined, allocator, .limited(1024 * 1024)) catch continue;
    }
    return error.FixtureNotFound;
}

fn makeUnixAddr(path: []const u8, out: *linux.sockaddr.un) !usize {
    if (path.len == 0 or path.len >= out.path.len) return error.PathTooLong;
    out.family = linux.AF.UNIX;
    @memset(&out.path, 0);
    @memcpy(out.path[0..path.len], path);
    return @offsetOf(linux.sockaddr.un, "path") + path.len + 1;
}

fn connectUnix(path: []const u8) !std.posix.fd_t {
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: std.posix.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    var addr: linux.sockaddr.un = undefined;
    const len = try makeUnixAddr(path, &addr);
    if (linux.errno(linux.connect(fd, @ptrCast(&addr), @intCast(len))) != .SUCCESS) return error.ConnectFailed;
    return fd;
}

fn writeAllFd(fd: std.posix.fd_t, bytes: []const u8) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = linux.write(fd, bytes[offset..].ptr, bytes.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => offset += rc,
            .INTR => continue,
            else => return error.WriteFailed,
        }
    }
}

fn sendFrame(fd: std.posix.fd_t, json: []const u8) !void {
    if (json.len == 0 or json.len > max_frame_bytes) return error.FrameSize;
    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, @intCast(json.len), .big);
    try writeAllFd(fd, &prefix);
    try writeAllFd(fd, json);
}

fn rawPollFd(fd: std.posix.fd_t, events: i16, timeout_ms: i32) !i16 {
    var pfd = [_]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
    while (true) {
        const rc = linux.poll(&pfd, 1, timeout_ms);
        switch (linux.errno(rc)) {
            .SUCCESS => return pfd[0].revents,
            .INTR => continue,
            else => return error.PollFailed,
        }
    }
}

fn readFrameTimeout(allocator: std.mem.Allocator, fd: std.posix.fd_t, timeout_ms: i32) ![]u8 {
    var prefix: [4]u8 = undefined;
    var got: usize = 0;
    while (got < 4) {
        const revents = try rawPollFd(fd, linux.POLL.IN, timeout_ms);
        if (revents == 0) return error.Timeout;
        const rc = linux.read(fd, prefix[got..].ptr, 4 - got);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.Closed;
                got += rc;
            },
            .INTR => continue,
            else => return error.ReadFailed,
        }
    }
    const len = std.mem.readInt(u32, &prefix, .big);
    if (len == 0 or len > max_frame_bytes) return error.InvalidFrame;
    const body = try allocator.alloc(u8, len);
    errdefer allocator.free(body);
    var body_got: usize = 0;
    while (body_got < len) {
        const revents = try rawPollFd(fd, linux.POLL.IN, timeout_ms);
        if (revents == 0) return error.Timeout;
        const rc = linux.read(fd, body[body_got..].ptr, len - body_got);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.Closed;
                body_got += rc;
            },
            .INTR => continue,
            else => return error.ReadFailed,
        }
    }
    return body;
}

fn pumpServerUntilFrame(server: *Server, client_fd: std.posix.fd_t, allocator: std.mem.Allocator) ![]u8 {
    var attempts: usize = 0;
    while (attempts < 400) : (attempts += 1) {
        _ = try server.poll(5);
        const revents = try rawPollFd(client_fd, linux.POLL.IN, 0);
        if (revents != 0) {
            return try readFrameTimeout(allocator, client_fd, 100);
        }
    }
    return error.ServerDidNotRespond;
}

/// Exercise a real socket and the strict response parser with one test arena.
pub fn exchangeForTest(arena: std.mem.Allocator, server: *Server, path: []const u8, request: []const u8) !ValidatedEnvelope {
    if (!@import("builtin").is_test) @compileError("test-only IPC client");
    const client = try connectUnix(path);
    defer _ = linux.close(client);
    try sendFrame(client, request);
    return parseEnvelope(arena, try pumpServerUntilFrame(server, client, arena));
}

fn testMonoMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(@max(ts.sec, 0))) * 1000 + @as(u64, @intCast(@max(ts.nsec, 0))) / 1_000_000;
}

fn readFramePumping(server: *Server, client_fd: std.posix.fd_t, allocator: std.mem.Allocator, timeout_ms: u32) ![]u8 {
    const started = testMonoMs();
    var prefix: [4]u8 = undefined;
    var prefix_got: usize = 0;
    var body: ?[]u8 = null;
    errdefer if (body) |b| allocator.free(b);
    var body_got: usize = 0;
    while (true) {
        _ = try server.poll(5);
        const now = testMonoMs();
        if (now - started > timeout_ms) return error.Timeout;
        const revents = try rawPollFd(client_fd, linux.POLL.IN, 0);
        if (revents == 0) continue;
        if (body == null) {
            const rc = linux.read(client_fd, prefix[prefix_got..].ptr, 4 - prefix_got);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return error.Closed;
                    prefix_got += rc;
                    if (prefix_got == 4) {
                        const len = std.mem.readInt(u32, &prefix, .big);
                        if (len == 0 or len > max_frame_bytes) return error.InvalidFrame;
                        body = try allocator.alloc(u8, len);
                        body_got = 0;
                    }
                },
                .INTR => continue,
                .AGAIN => continue,
                else => return error.ReadFailed,
            }
        } else {
            const buf = body.?;
            const rc = linux.read(client_fd, buf[body_got..].ptr, buf.len - body_got);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return error.Closed;
                    body_got += rc;
                    if (body_got == buf.len) return body.?;
                },
                .INTR => continue,
                .AGAIN => continue,
                else => return error.ReadFailed,
            }
        }
    }
}

const CommandRecorder = struct {
    invoked: usize = 0,
    origin: Origin = .local,
    identity: Identity = .local_service,
    socket_kind: SocketKind = .local,
    peer_uid: u32 = 0,
    request_id_copy: [64]u8 = @splat(0),
    request_id_len: usize = 0,
    command_id_copy: [64]u8 = @splat(0),
    command_id_len: usize = 0,
    target_copy: [64]u8 = @splat(0),
    target_len: usize = 0,

    fn handle(context: ?*anyopaque, call: *Call) HandlerError!void {
        const self: *CommandRecorder = @ptrCast(@alignCast(context.?));
        self.invoked += 1;
        self.origin = call.origin;
        self.identity = call.identity;
        self.socket_kind = call.socket_kind;
        self.peer_uid = call.peer_uid;
        self.request_id_len = @min(call.request_id.len, self.request_id_copy.len);
        @memcpy(self.request_id_copy[0..self.request_id_len], call.request_id[0..self.request_id_len]);
        switch (call.body) {
            .command => |body| {
                self.command_id_len = @min(body.command_id.len, self.command_id_copy.len);
                @memcpy(self.command_id_copy[0..self.command_id_len], body.command_id[0..self.command_id_len]);
                self.target_len = @min(body.target.len, self.target_copy.len);
                @memcpy(self.target_copy[0..self.target_len], body.target[0..self.target_len]);
            },
            else => return error.InvalidRequest,
        }
        try call.sendResult("018fd7e6-40b5-75a0-972d-44c2f78ccd78", .accepted);
    }
};

test "valid command fixture dispatches over local socket and responds" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);

    const uid: u32 = @intCast(linux.getuid());
    var server = try Server.init(alloc, .{
        .socket_dir = socket_dir,
        .local_peers = &.{.{ .uid = uid, .identity = .local_service }},
        .remote_peers = &.{.{ .uid = uid, .identity = .remote_connector }},
    });
    defer server.deinit();
    var recorder = CommandRecorder{};
    try server.registerHandler(.local, .local_service, .command, &recorder, CommandRecorder.handle);

    const fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/command.json");
    defer alloc.free(fixture);

    const client = try connectUnix(local_path);
    defer _ = linux.close(client);
    try sendFrame(client, fixture);

    const response = try pumpServerUntilFrame(&server, client, alloc);
    defer alloc.free(response);
    try testing.expectEqual(@as(usize, 1), recorder.invoked);
    try testing.expectEqual(Origin.local, recorder.origin);
    try testing.expectEqual(@as(u32, uid), recorder.peer_uid);
    try testing.expectEqualStrings("req-ipc-command-1", recorder.request_id_copy[0..recorder.request_id_len]);
    try testing.expectEqualStrings("018fd7e6-40b5-75a0-972d-44c2f78ccd78", recorder.command_id_copy[0..recorder.command_id_len]);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, response, .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(i64, 1), parsed.value.object.get("v").?.integer);
    try testing.expectEqualStrings("result", parsed.value.object.get("kind").?.string);
    try testing.expectEqualStrings("req-ipc-command-1", parsed.value.object.get("request_id").?.string);
}

const StatKind = enum { dispatched, malformed, oversize, oversized_command, rejected_peers, denied, accepted };

fn waitForStat(server: *Server, kind: StatKind, want: u64) !void {
    var attempts: usize = 0;
    while (attempts < 400) : (attempts += 1) {
        _ = try server.poll(5);
        const current = server.stats();
        const value: u64 = switch (kind) {
            .dispatched => current.dispatched,
            .malformed => current.malformed_frames,
            .oversize => current.oversize_frames,
            .oversized_command => current.oversized_command_frames,
            .rejected_peers => current.rejected_peers,
            .denied => current.denied,
            .accepted => current.accepted_connections,
        };
        if (value >= want) return;
    }
    return error.WaitTimedOut;
}

fn expectClientClosed(fd: std.posix.fd_t) !void {
    var attempts: usize = 0;
    while (attempts < 200) : (attempts += 1) {
        const revents = try rawPollFd(fd, linux.POLL.IN | linux.POLL.HUP, 5);
        if (revents == 0) continue;
        var byte: [1]u8 = undefined;
        const rc = linux.read(fd, &byte, 1);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return;
                return error.StreamNotClosed;
            },
            .INTR => continue,
            .CONNRESET, .PIPE => return,
            else => return error.ReadFailed,
        }
    }
    return error.NotClosedTimedOut;
}

const KindRecorder = struct {
    const count_kinds = @typeInfo(EnvelopeKind).@"enum".field_names.len;
    counts: [count_kinds]usize = @splat(0),
    inferred_kinds: [count_kinds]bool = @splat(false),
    origin: Origin = .local,
    identity: Identity = .local_service,
    peer_uid: u32 = 0,

    fn handle(context: ?*anyopaque, call: *Call) HandlerError!void {
        const self: *KindRecorder = @ptrCast(@alignCast(context.?));
        self.counts[@backingInt(call.kind)] += 1;
        self.origin = call.origin;
        self.identity = call.identity;
        self.peer_uid = call.peer_uid;
    }

    fn total(self: *const KindRecorder) usize {
        var sum: usize = 0;
        for (self.counts) |count| sum += count;
        return sum;
    }
};

const ErrorRecorder = struct {
    invoked: usize = 0,
    last_request_id: [64]u8 = @splat(0),
    last_request_id_len: usize = 0,

    fn handle(context: ?*anyopaque, call: *Call) HandlerError!void {
        const self: *ErrorRecorder = @ptrCast(@alignCast(context.?));
        self.invoked += 1;
        self.last_request_id_len = @min(call.request_id.len, self.last_request_id.len);
        @memcpy(self.last_request_id[0..self.last_request_id_len], call.request_id[0..self.last_request_id_len]);
        const target = switch (call.body) {
            .command => |body| body.target,
            else => "",
        };
        if (std.mem.eql(u8, target, "deny")) return error.Denied;
        if (std.mem.eql(u8, target, "invalid")) return error.InvalidRequest;
        if (std.mem.eql(u8, target, "busy")) return error.Unavailable;
        if (std.mem.eql(u8, target, "internal")) return error.Internal;
        try call.sendResult("cmd-1", .accepted);
    }
};

fn expectMalformedFixture(server: *Server, local_path: []const u8, fixture: []const u8) !void {
    const client = try connectUnix(local_path);
    defer _ = linux.close(client);
    const expected = server.stats().malformed_frames + 1;
    try sendFrame(client, fixture);
    try waitForStat(server, .malformed, expected);
    try expectClientClosed(client);
    try testing.expectEqual(expected, server.stats().malformed_frames);
}

fn runValidFixtures(alloc: std.mem.Allocator) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    const uid: u32 = @intCast(linux.getuid());
    var server = try Server.init(alloc, .{ .socket_dir = socket_dir, .local_peers = &.{.{ .uid = uid, .identity = .local_service }} });
    defer server.deinit();
    var recorder = KindRecorder{};
    inline for (@typeInfo(EnvelopeKind).@"enum".field_names) |name| {
        const kind = @field(EnvelopeKind, name);
        try server.registerHandler(.local, .local_service, kind, &recorder, KindRecorder.handle);
    }

    const valid_files = [_][]const u8{
        "protocol/v1/ipc/valid/command.json",
        "protocol/v1/ipc/valid/discovery.json",
        "protocol/v1/ipc/valid/error.json",
        "protocol/v1/ipc/valid/result.json",
        "protocol/v1/ipc/valid/setup.json",
        "protocol/v1/ipc/valid/setup-typed-form.json",
        "protocol/v1/ipc/valid/snapshot.json",
        "protocol/v1/ipc/valid/snapshot-unifi.json",
        "protocol/v1/ipc/valid/remote-status.json",
        "protocol/v1/ipc/valid/remote-set-targets.json",
        "protocol/v1/ipc/valid/remote-challenge.json",
        "protocol/v1/ipc/valid/remote-verify-result.json",
        "protocol/v1/ipc/valid/remote-revoke.json",
        "protocol/v1/ipc/valid/remote-kill-switch.json",
        "protocol/v1/ipc/valid/remote-status-response.json",
        "protocol/v1/ipc/valid/remote-challenge-response.json",
        "protocol/v1/ipc/valid/remote-verify-result-response.json",
        "protocol/v1/ipc/valid/remote-ok-response.json",
    };
    const client = try connectUnix(local_path);
    defer _ = linux.close(client);
    var expected_dispatched: u64 = 0;
    for (valid_files) |path| {
        const fixture = try loadFixture(alloc, path);
        defer alloc.free(fixture);
        try sendFrame(client, fixture);
        expected_dispatched += 1;
        try waitForStat(&server, .dispatched, expected_dispatched);
    }
    try testing.expectEqual(@as(u64, 0), server.stats().malformed_frames);
    try testing.expectEqual(valid_files.len, recorder.total());
    try testing.expectEqual(@as(usize, 2), recorder.counts[@backingInt(EnvelopeKind.snapshot)]);

    const invalid_files = [_][]const u8{
        "protocol/v1/ipc/invalid/bad-envelope-kind.json",
        "protocol/v1/ipc/invalid/duplicate-json-keys.json",
        "protocol/v1/ipc/invalid/empty-request-id.json",
        "protocol/v1/ipc/invalid/descriptor-missing-device-id.json",
        "protocol/v1/ipc/invalid/observation-missing-device-id.json",
        "protocol/v1/ipc/invalid/setup-string-option.json",
        "protocol/v1/ipc/invalid/traceparent-zero-trace-id.json",
        "protocol/v1/ipc/invalid/remote-non-string-action.json",
        "protocol/v1/ipc/invalid/i64-overflow.json",
        "protocol/v1/ipc/invalid/missing-required-field.json",
        "protocol/v1/ipc/invalid/remote-unknown-action.json",
        "protocol/v1/ipc/invalid/remote-unknown-field.json",
        "protocol/v1/ipc/invalid/remote-missing-field.json",
        "protocol/v1/ipc/invalid/remote-wrong-type.json",
        "protocol/v1/ipc/invalid/remote-bad-value.json",
        "protocol/v1/ipc/invalid/remote-empty-scope.json",
        "protocol/v1/ipc/invalid/remote-duplicate-scope.json",
        "protocol/v1/ipc/invalid/remote-bad-fingerprint.json",
        "protocol/v1/ipc/invalid/remote-bad-challenge-id.json",
        "protocol/v1/ipc/invalid/remote-missing-action.json",
        "protocol/v1/ipc/invalid/revision-as-number.json",
        "protocol/v1/ipc/invalid/temperature-not-in-tenths.json",
        "protocol/v1/ipc/invalid/unknown-command-field.json",
        "protocol/v1/ipc/invalid/unknown-envelope-field.json",
        "protocol/v1/ipc/invalid/v-not-1.json",
        "protocol/v1/ipc/invalid/wrong-type.json",
    };
    for (invalid_files) |path| {
        const fixture = try loadFixture(alloc, path);
        defer alloc.free(fixture);
        try expectMalformedFixture(&server, local_path, fixture);
    }
    const invalid_snapshots = [_]struct { path: []const u8, expected: ValidateError }{
        .{ .path = "protocol/v1/ipc/invalid/snapshot-unifi-duplicate-enum.json", .expected = error.InvalidValue },
        .{ .path = "protocol/v1/ipc/invalid/snapshot-unifi-empty-unit.json", .expected = error.InvalidValue },
        .{ .path = "protocol/v1/ipc/invalid/snapshot-unifi-unknown-kind.json", .expected = error.InvalidValue },
        .{ .path = "protocol/v1/ipc/invalid/snapshot-unifi-wrong-type.json", .expected = error.InvalidType },
    };
    for (invalid_snapshots) |case| {
        var arena = std.heap.ArenaAllocator.init(alloc);
        defer arena.deinit();
        const fixture = try loadFixture(arena.allocator(), case.path);
        try testing.expectError(case.expected, parseEnvelope(arena.allocator(), fixture));
        try expectMalformedFixture(&server, local_path, fixture);
    }
    try testing.expectEqual(valid_files.len, recorder.total());
}

test "all valid IPC fixtures dispatch and all invalid fixtures close the stream" {
    try runValidFixtures(testing.allocator);
}

test "device aliases bound characters, not UTF-8 bytes, and reject terminal controls" {
    const wide: [65][2]u8 = @splat("é".*);
    try testing.expect(validDeviceAlias(std.mem.asBytes(&wide)[0..128]));
    for ([_][]const u8{ "", " ", " x", "x ", std.mem.asBytes(&wide), "a\nb", "\x1b[2J", "a\u{202e}b", "\xff" }) |bad| {
        try testing.expect(!validDeviceAlias(bad));
    }
}

test "the IPC codec accepts owner requests and responses and rejects malformed bodies" {
    const valid = [_][]const u8{
        "commands-status",            "commands-status-response",      "history-query",              "history-query-next",                  "history-rows",            "history-rows-next",
        "instances-list",             "instances-list-response",       "instances-patch",            "instances-patch-enabled",             "instances-patched",       "instances-patched-disabled",
        "rules-delete",               "rules-delete-response",         "rules-list",                 "rules-list-response",                 "rules-put",               "rules-put-response",
        "discovery-candidates",       "discovery-candidates-response", "discovery-confirm-locator",  "discovery-history-unavailable",       "discovery-ignore-result", "discovery-ignored",
        "discovery-ignored-response", "discovery-locator-confirmed",   "discovery-pending-locators", "discovery-pending-locators-response", "discovery-scan",          "discovery-scan-started",
        "discovery-set-ignore",       "instances-rename-device",       "instances-renamed-device",
    };
    const invalid = [_][]const u8{
        "commands-status-bad-id",                      "commands-status-unknown-action",           "commands-status-unknown-field",      "commands-status-unknown-status",
        "discovery-candidates-unknown-counter",        "discovery-confirm-locator-bad-port",       "discovery-duplicate-integrations",   "discovery-history-wrong-type",
        "discovery-confirm-locator-odd-key",           "discovery-pending-locators-uppercase-key", "discovery-ignore-result-missing-id", "discovery-ignored-bad-candidate",
        "discovery-ignored-extra-status",              "discovery-locator-confirmed-extra-field",  "discovery-missing-driver-selection", "discovery-pending-locators-bad-instance",
        "discovery-pending-locators-missing-identity", "discovery-scan-unknown-ble-field",         "discovery-set-ignore-wrong-type",    "history-query-bad-target",
        "history-query-limit",                         "history-query-missing-cursor",             "history-query-unknown-resolution",   "history-rows-bad-quality",
        "history-rows-bad-rgb",                        "history-rows-negative-time",               "instances-list-bad-status",          "instances-patch-bad-area",
        "instances-patch-bad-id",                      "instances-patch-empty",                    "instances-patch-unknown-field",      "instances-patched-missing-area",
        "rules-delete-false",                          "rules-delete-missing-id",                  "rules-list-bad-revision",            "rules-list-missing-revisions",
        "rules-put-mixed-revisions",                   "rules-put-numeric-revision",               "rules-put-unknown-action-field",     "instances-rename-device-invalid-name",
    };
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    for (valid) |name| {
        _ = arena.reset(.retain_capacity);
        const path = try std.fmt.allocPrint(alloc, "protocol/v1/ipc/valid/{s}.json", .{name});
        const envelope = try parseEnvelope(alloc, try loadFixture(alloc, path));
        const kind = name[0..std.mem.indexOfScalar(u8, name, '-').?];
        try testing.expectEqualStrings(kind, @tagName(envelope.kind));
    }
    for (invalid) |name| {
        _ = arena.reset(.retain_capacity);
        const path = try std.fmt.allocPrint(alloc, "protocol/v1/ipc/invalid/{s}.json", .{name});
        const input = try loadFixture(alloc, path);
        if (parseEnvelope(alloc, input)) |_| {
            std.debug.print("accepted malformed owner fixture: {s}\n", .{path});
            return error.TestUnexpectedResult;
        } else |err| if (err == error.OutOfMemory) return err;
    }
}

test "fragmented frames wait for completion and pipelined frames dispatch once each" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    const uid: u32 = @intCast(linux.getuid());
    var server = try Server.init(alloc, .{ .socket_dir = socket_dir, .local_peers = &.{.{ .uid = uid, .identity = .local_service }} });
    defer server.deinit();
    var recorder = CommandRecorder{};
    try server.registerHandler(.local, .local_service, .command, &recorder, CommandRecorder.handle);

    const fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/command.json");
    defer alloc.free(fixture);
    const client = try connectUnix(local_path);
    defer _ = linux.close(client);

    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, @intCast(fixture.len), .big);
    try writeAllFd(client, prefix[0..2]);
    _ = try server.poll(0);
    try writeAllFd(client, prefix[2..4]);
    var offset: usize = 0;
    while (offset < fixture.len) {
        const chunk = @min(@as(usize, 7), fixture.len - offset);
        try writeAllFd(client, fixture[offset..][0..chunk]);
        offset += chunk;
        _ = try server.poll(0);
        if (offset < fixture.len) {
            try testing.expectEqual(@as(usize, 0), recorder.invoked);
        }
    }
    try waitForStat(&server, .dispatched, 1);
    try testing.expectEqual(@as(usize, 1), recorder.invoked);
    const response = try pumpServerUntilFrame(&server, client, alloc);
    defer alloc.free(response);

    // Two complete frames in one write must both dispatch, in order.
    const one_frame_len = 4 + fixture.len;
    const both = try alloc.alloc(u8, one_frame_len * 2);
    defer alloc.free(both);
    std.mem.writeInt(u32, both[0..4], @intCast(fixture.len), .big);
    @memcpy(both[4..one_frame_len], fixture);
    std.mem.writeInt(u32, both[one_frame_len..][0..4], @intCast(fixture.len), .big);
    @memcpy(both[one_frame_len + 4 ..], fixture);
    try writeAllFd(client, both);
    try waitForStat(&server, .dispatched, 3);
    try testing.expectEqual(@as(usize, 3), recorder.invoked);
    const response2 = try pumpServerUntilFrame(&server, client, alloc);
    defer alloc.free(response2);
    const response3 = try pumpServerUntilFrame(&server, client, alloc);
    defer alloc.free(response3);
}

test "a pipelined client yields to a second ready client without losing frames" {
    var conns: [2]Connection = @splat(.{});
    var fds: [2]linux.pollfd = undefined;
    var targets: [2]PollTarget = undefined;
    var server = Server{ .allocator = testing.allocator, .conns = &conns, .poll_fds = &fds, .poll_targets = &targets };
    var clients: [2]linux.fd_t = @splat(-1);
    defer {
        for (clients, 0..) |fd, i| {
            if (fd >= 0) _ = linux.close(fd);
            server.closeConnection(i);
        }
    }
    for (&conns, &clients) |*conn, *client| {
        var pair: [2]linux.fd_t = undefined;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &pair)));
        conn.* = .{ .fd = pair[0], .open = true, .out = std.array_list.Managed(u8).init(testing.allocator) };
        client.* = pair[1];
    }
    var recorder = KindRecorder{};
    try server.registerHandler(.local, .local_service, .rules, &recorder, KindRecorder.handle);
    try server.registerHandler(.local, .local_service, .instances, &recorder, KindRecorder.handle);
    const request =
        \\{"v":1,"kind":"rules","request_id":"busy","body":{"action":"list"}}
    ;
    var batch: [1024][4 + request.len]u8 = undefined;
    for (&batch) |*frame| {
        std.mem.writeInt(u32, frame[0..4], request.len, .big);
        @memcpy(frame[4..], request);
    }
    try writeAllFd(clients[0], std.mem.asBytes(&batch));
    try sendFrame(clients[1],
        \\{"v":1,"kind":"instances","request_id":"other","body":{"action":"list"}}
    );

    _ = try server.poll(0);
    const busy = &recorder.counts[@backingInt(EnvelopeKind.rules)];
    try testing.expectEqual(1, recorder.counts[@backingInt(EnvelopeKind.instances)]);
    try testing.expect(busy.* > 0 and busy.* < batch.len);
    for (0..batch.len) |_| {
        if (busy.* == batch.len) break;
        _ = try server.poll(0);
    }
    try testing.expectEqual(batch.len, busy.*);
    try testing.expectEqual(batch.len + 1, recorder.total());
}

test "oversize and zero length prefixes are rejected before frame allocation" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    const uid: u32 = @intCast(linux.getuid());
    var server = try Server.init(alloc, .{ .socket_dir = socket_dir, .local_peers = &.{.{ .uid = uid, .identity = .local_service }} });
    defer server.deinit();

    const client = try connectUnix(local_path);
    defer _ = linux.close(client);
    const allocations_before = server.stats().frame_allocations;
    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, @intCast(max_frame_bytes + 1), .big);
    try writeAllFd(client, &prefix);
    try waitForStat(&server, .oversize, 1);
    try testing.expectEqual(allocations_before, server.stats().frame_allocations);
    try expectClientClosed(client);

    const zero_client = try connectUnix(local_path);
    defer _ = linux.close(zero_client);
    std.mem.writeInt(u32, &prefix, 0, .big);
    try writeAllFd(zero_client, &prefix);
    try waitForStat(&server, .oversize, 2);
    try testing.expectEqual(allocations_before, server.stats().frame_allocations);
    try expectClientClosed(zero_client);
}

test "command frames over 8 KiB are rejected before dispatch and correlated" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    const uid: u32 = @intCast(linux.getuid());
    var server = try Server.init(alloc, .{ .socket_dir = socket_dir, .local_peers = &.{.{ .uid = uid, .identity = .local_service }} });
    defer server.deinit();
    var recorder = CommandRecorder{};
    try server.registerHandler(.local, .local_service, .command, &recorder, CommandRecorder.handle);

    const long_target = try alloc.alloc(u8, 9000);
    defer alloc.free(long_target);
    @memset(long_target, 'x');
    const json = try std.fmt.allocPrint(alloc, "{{\"v\":1,\"kind\":\"command\",\"request_id\":\"req-oversized\",\"body\":{{\"command_id\":\"cmd-big\",\"target\":\"{s}\",\"value\":\"heat\",\"expected_epoch\":\"boot\",\"expected_revision\":\"1\"}}}}", .{long_target});
    defer alloc.free(json);
    try testing.expect(json.len > max_command_frame_bytes and json.len < max_frame_bytes);

    const client = try connectUnix(local_path);
    defer _ = linux.close(client);
    try sendFrame(client, json);
    try waitForStat(&server, .oversized_command, 1);
    const response = try readFrameTimeout(alloc, client, 1000);
    defer alloc.free(response);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, response, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("error", parsed.value.object.get("kind").?.string);
    try testing.expectEqualStrings("req-oversized", parsed.value.object.get("request_id").?.string);
    const body = parsed.value.object.get("body").?.object;
    try testing.expectEqualStrings("invalid_request", body.get("code").?.string);
    try testing.expectEqualStrings("Invalid request.", body.get("message").?.string);
    try testing.expectEqual(false, body.get("retryable").?.bool);
    try testing.expectEqual(@as(usize, 0), recorder.invoked);
    try expectClientClosed(client);
}

test "malformed UTF-8 and malformed JSON close without resynchronizing" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    const uid: u32 = @intCast(linux.getuid());
    var server = try Server.init(alloc, .{ .socket_dir = socket_dir, .local_peers = &.{.{ .uid = uid, .identity = .local_service }} });
    defer server.deinit();
    var recorder = CommandRecorder{};
    try server.registerHandler(.local, .local_service, .command, &recorder, CommandRecorder.handle);

    const fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/command.json");
    defer alloc.free(fixture);

    // Invalid UTF-8 followed by a valid frame in the same stream: no resync.
    const bad_utf8 = [_]u8{ '{', 0xff, 0xfe, '}' };
    var prefix: [4]u8 = undefined;
    std.mem.writeInt(u32, &prefix, bad_utf8.len, .big);
    const client = try connectUnix(local_path);
    try writeAllFd(client, &prefix);
    try writeAllFd(client, &bad_utf8);
    std.mem.writeInt(u32, &prefix, @intCast(fixture.len), .big);
    try writeAllFd(client, &prefix);
    try writeAllFd(client, fixture);
    try waitForStat(&server, .malformed, 1);
    try expectClientClosed(client);
    _ = linux.close(client);
    try testing.expectEqual(@as(usize, 0), recorder.invoked);

    const json_client = try connectUnix(local_path);
    const bad_json = "{not-json}";
    std.mem.writeInt(u32, &prefix, bad_json.len, .big);
    try writeAllFd(json_client, &prefix);
    try writeAllFd(json_client, bad_json);
    try waitForStat(&server, .malformed, 2);
    try expectClientClosed(json_client);
    _ = linux.close(json_client);

    const trailing_client = try connectUnix(local_path);
    const trailing = try std.fmt.allocPrint(alloc, "{s} trailing", .{fixture});
    defer alloc.free(trailing);
    std.mem.writeInt(u32, &prefix, @intCast(trailing.len), .big);
    try writeAllFd(trailing_client, &prefix);
    try writeAllFd(trailing_client, trailing);
    try waitForStat(&server, .malformed, 3);
    try expectClientClosed(trailing_client);
    _ = linux.close(trailing_client);
    try testing.expectEqual(@as(usize, 0), recorder.invoked);
}

test "peer UID mapping, wrong socket UID denial and fixed handler sets" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const uid: u32 = @intCast(linux.getuid());
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    const remote_path = try std.fs.path.join(alloc, &.{ socket_dir, "remote.sock" });
    defer alloc.free(remote_path);

    var server = try Server.init(alloc, .{
        .socket_dir = socket_dir,
        .local_peers = &.{.{ .uid = uid, .identity = .local_service }},
        .remote_peers = &.{.{ .uid = uid, .identity = .remote_connector }},
    });
    defer server.deinit();
    var local_recorder = CommandRecorder{};
    var remote_recorder = CommandRecorder{};
    try server.registerHandler(.local, .local_service, .command, &local_recorder, CommandRecorder.handle);
    try server.registerHandler(.remote, .remote_connector, .command, &remote_recorder, CommandRecorder.handle);
    try testing.expectError(error.InvalidIdentity, server.registerHandler(.local, .remote_connector, .command, null, CommandRecorder.handle));
    try testing.expectError(error.Denied, server.registerHandler(.remote, .remote_connector, .discovery, null, CommandRecorder.handle));
    try testing.expectError(error.Denied, server.registerHandler(.local, .archive_worker, .command, null, CommandRecorder.handle));
    try server.registerHandler(.local, .archive_worker, .result, null, KindRecorder.handle);

    const fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/command.json");
    defer alloc.free(fixture);

    const local_client = try connectUnix(local_path);
    defer _ = linux.close(local_client);
    try sendFrame(local_client, fixture);
    const local_resp = try pumpServerUntilFrame(&server, local_client, alloc);
    defer alloc.free(local_resp);
    try testing.expectEqual(@as(usize, 1), local_recorder.invoked);
    try testing.expectEqual(Origin.local, local_recorder.origin);
    try testing.expectEqual(Identity.local_service, local_recorder.identity);
    try testing.expectEqual(SocketKind.local, local_recorder.socket_kind);
    try testing.expectEqual(uid, local_recorder.peer_uid);

    const remote_client = try connectUnix(remote_path);
    defer _ = linux.close(remote_client);
    try sendFrame(remote_client, fixture);
    const remote_resp = try pumpServerUntilFrame(&server, remote_client, alloc);
    defer alloc.free(remote_resp);
    try testing.expectEqual(@as(usize, 0), local_recorder.invoked - 1);
    try testing.expectEqual(@as(usize, 1), remote_recorder.invoked);
    try testing.expectEqual(Origin.remote, remote_recorder.origin);
    try testing.expectEqual(Identity.remote_connector, remote_recorder.identity);
    try testing.expectEqual(SocketKind.remote, remote_recorder.socket_kind);
    try testing.expectEqual(uid, remote_recorder.peer_uid);

    // Wrong UID configured on the remote socket: peer is closed before dispatch.
    const bad_socket_dir = try std.fs.path.join(alloc, &.{ root, "bad" });
    defer alloc.free(bad_socket_dir);
    const bad_remote_path = try std.fs.path.join(alloc, &.{ bad_socket_dir, "remote.sock" });
    defer alloc.free(bad_remote_path);
    var denied_server = try Server.init(alloc, .{
        .socket_dir = bad_socket_dir,
        .enable_local = false,
        .remote_peers = &.{.{ .uid = uid + 1, .identity = .remote_connector }},
    });
    defer denied_server.deinit();
    var denied_recorder = CommandRecorder{};
    try denied_server.registerHandler(.remote, .remote_connector, .command, &denied_recorder, CommandRecorder.handle);
    const denied_client = try connectUnix(bad_remote_path);
    try sendFrame(denied_client, fixture);
    try waitForStat(&denied_server, .rejected_peers, 1);
    try expectClientClosed(denied_client);
    _ = linux.close(denied_client);
    try testing.expectEqual(@as(usize, 0), denied_recorder.invoked);
}

test "remote socket derives origin, restricts kinds, ignores supplied role fields and rejects raw facilities" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const uid: u32 = @intCast(linux.getuid());
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const remote_path = try std.fs.path.join(alloc, &.{ socket_dir, "remote.sock" });
    defer alloc.free(remote_path);

    var server = try Server.init(alloc, .{
        .socket_dir = socket_dir,
        .remote_peers = &.{.{ .uid = uid, .identity = .remote_connector }},
        .local_peers = &.{.{ .uid = uid, .identity = .local_service }},
    });
    defer server.deinit();
    var remote_recorder = CommandRecorder{};
    var local_recorder = CommandRecorder{};
    var remote_snapshot_recorder = KindRecorder{};
    try server.registerHandler(.remote, .remote_connector, .command, &remote_recorder, CommandRecorder.handle);
    try server.registerHandler(.remote, .remote_connector, .snapshot, &remote_snapshot_recorder, KindRecorder.handle);
    try server.registerHandler(.local, .local_service, .command, &local_recorder, CommandRecorder.handle);
    for ([_]EnvelopeKind{ .discovery, .rules, .instances, .history, .commands }) |kind| {
        try testing.expectError(error.Denied, server.registerHandler(.remote, .remote_connector, kind, &local_recorder, KindRecorder.handle));
    }

    const fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/command.json");
    defer alloc.free(fixture);
    const setup_fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/setup.json");
    defer alloc.free(setup_fixture);

    // Supplied roles, local flags or device IP fields are rejected as unknown fields.
    const with_role = try std.fmt.allocPrint(alloc, "{{\"v\":1,\"kind\":\"command\",\"request_id\":\"req-role\",\"role\":\"owner\",\"body\":{{\"command_id\":\"c1\",\"target\":\"t\",\"value\":\"heat\",\"expected_epoch\":\"e\",\"expected_revision\":\"1\"}}}}", .{});
    defer alloc.free(with_role);
    const with_local = try std.fmt.allocPrint(alloc, "{{\"v\":1,\"kind\":\"command\",\"request_id\":\"req-local\",\"body\":{{\"command_id\":\"c1\",\"target\":\"t\",\"value\":\"heat\",\"expected_epoch\":\"e\",\"expected_revision\":\"1\",\"local\":true}}}}", .{});
    defer alloc.free(with_local);
    const with_ip = try std.fmt.allocPrint(alloc, "{{\"v\":1,\"kind\":\"command\",\"request_id\":\"req-ip\",\"body\":{{\"command_id\":\"c1\",\"target\":\"t\",\"value\":\"heat\",\"expected_epoch\":\"e\",\"expected_revision\":\"1\",\"device_ip\":\"192.0.2.4\"}}}}", .{});
    defer alloc.free(with_ip);
    for ([_][]const u8{ with_role, with_local, with_ip }) |payload| {
        const c = try connectUnix(remote_path);
        try sendFrame(c, payload);
        try waitForStat(&server, .malformed, server.stats().malformed_frames + 1);
        try expectClientClosed(c);
        _ = linux.close(c);
    }
    try testing.expectEqual(@as(usize, 0), remote_recorder.invoked);

    // Raw inventory/credentials/SQL/HTTP forwarding kinds are not part of the protocol.
    const raw_kinds = [_][]const u8{ "inventory", "credentials", "sql", "http", "fetch" };
    var malformed_count = server.stats().malformed_frames;
    for (raw_kinds) |raw_kind| {
        const payload = try std.fmt.allocPrint(alloc, "{{\"v\":1,\"kind\":\"{s}\",\"request_id\":\"req-raw\",\"body\":{{}}}}", .{raw_kind});
        defer alloc.free(payload);
        const c = try connectUnix(remote_path);
        try sendFrame(c, payload);
        malformed_count += 1;
        try waitForStat(&server, .malformed, malformed_count);
        try expectClientClosed(c);
        _ = linux.close(c);
    }
    try testing.expectEqual(@as(usize, 0), remote_recorder.invoked);

    // Known local-only kind on the remote socket is denied; the stream stays usable.
    const remote_client = try connectUnix(remote_path);
    defer _ = linux.close(remote_client);
    try sendFrame(remote_client, setup_fixture);
    const denied = try pumpServerUntilFrame(&server, remote_client, alloc);
    defer alloc.free(denied);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, denied, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("error", parsed.value.object.get("kind").?.string);
    try testing.expectEqualStrings("req-ipc-setup-1", parsed.value.object.get("request_id").?.string);
    try testing.expectEqualStrings("forbidden", parsed.value.object.get("body").?.object.get("code").?.string);

    try sendFrame(remote_client, fixture);
    const response = try pumpServerUntilFrame(&server, remote_client, alloc);
    defer alloc.free(response);
    try testing.expectEqual(@as(usize, 1), remote_recorder.invoked);
    try testing.expectEqual(Origin.remote, remote_recorder.origin);
    try testing.expectEqual(@as(usize, 0), local_recorder.invoked);

    // Filtered snapshot subscription handler is permitted on the remote identity.
    const snapshot_fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/snapshot.json");
    defer alloc.free(snapshot_fixture);
    try sendFrame(remote_client, snapshot_fixture);
    try waitForStat(&server, .dispatched, 2);
    try testing.expectEqual(@as(usize, 1), remote_snapshot_recorder.counts[@backingInt(EnvelopeKind.snapshot)]);
    try testing.expectEqual(Origin.remote, remote_snapshot_recorder.origin);
    try testing.expectEqual(Identity.remote_connector, remote_snapshot_recorder.identity);
}

test "handler denial errors are sanitized and correlated" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const uid: u32 = @intCast(linux.getuid());
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    var server = try Server.init(alloc, .{ .socket_dir = socket_dir, .local_peers = &.{.{ .uid = uid, .identity = .local_service }} });
    defer server.deinit();
    var recorder = ErrorRecorder{};
    try server.registerHandler(.local, .local_service, .command, &recorder, ErrorRecorder.handle);

    const client = try connectUnix(local_path);
    defer _ = linux.close(client);
    const cases = [_]struct { target: []const u8, request_id: []const u8, code: []const u8, retryable: bool }{
        .{ .target = "deny", .request_id = "req-deny", .code = "forbidden", .retryable = false },
        .{ .target = "invalid", .request_id = "req-invalid", .code = "invalid_request", .retryable = false },
        .{ .target = "busy", .request_id = "req-busy", .code = "unavailable", .retryable = true },
        .{ .target = "internal", .request_id = "req-internal", .code = "internal", .retryable = false },
    };
    for (cases) |case| {
        const json = try std.fmt.allocPrint(alloc, "{{\"v\":1,\"kind\":\"command\",\"request_id\":\"{s}\",\"body\":{{\"command_id\":\"cmd\",\"target\":\"{s}\",\"value\":\"heat\",\"expected_epoch\":\"boot\",\"expected_revision\":\"1\"}}}}", .{ case.request_id, case.target });
        defer alloc.free(json);
        try sendFrame(client, json);
        const response = try pumpServerUntilFrame(&server, client, alloc);
        defer alloc.free(response);
        var parsed = try std.json.parseFromSlice(std.json.Value, alloc, response, .{});
        defer parsed.deinit();
        try testing.expectEqualStrings("error", parsed.value.object.get("kind").?.string);
        try testing.expectEqualStrings(case.request_id, parsed.value.object.get("request_id").?.string);
        const body = parsed.value.object.get("body").?.object;
        try testing.expectEqualStrings(case.code, body.get("code").?.string);
        try testing.expectEqual(case.retryable, body.get("retryable").?.bool);
        const message = body.get("message").?.string;
        try testing.expect(message.len > 0);
        try testing.expect(std.mem.indexOf(u8, message, "deny") == null);
        try testing.expect(std.mem.indexOf(u8, message, "cmd") == null);
    }

    // Unregistered discovery kind is denied by default without touching the command handler.
    const discovery_fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/discovery.json");
    defer alloc.free(discovery_fixture);
    try sendFrame(client, discovery_fixture);
    const denied = try pumpServerUntilFrame(&server, client, alloc);
    defer alloc.free(denied);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, denied, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("error", parsed.value.object.get("kind").?.string);
    try testing.expectEqualStrings("req-ipc-discovery-1", parsed.value.object.get("request_id").?.string);
    try testing.expectEqualStrings("forbidden", parsed.value.object.get("body").?.object.get("code").?.string);
    try testing.expectEqual(@as(usize, 4), recorder.invoked);
}

test "archive and inference identities are restricted to non-command handlers" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const uid: u32 = @intCast(linux.getuid());
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    var server = try Server.init(alloc, .{ .socket_dir = socket_dir, .local_peers = &.{.{ .uid = uid, .identity = .archive_worker }} });
    defer server.deinit();
    try testing.expectError(error.Denied, server.registerHandler(.local, .archive_worker, .command, null, KindRecorder.handle));
    try testing.expectError(error.Denied, server.registerHandler(.local, .archive_worker, .discovery, null, KindRecorder.handle));
    try testing.expectError(error.Denied, server.registerHandler(.local, .inference_worker, .command, null, KindRecorder.handle));
    var recorder = KindRecorder{};
    try server.registerHandler(.local, .archive_worker, .result, &recorder, KindRecorder.handle);

    const result_fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/result.json");
    defer alloc.free(result_fixture);
    const command_fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/command.json");
    defer alloc.free(command_fixture);

    const client = try connectUnix(local_path);
    defer _ = linux.close(client);
    try sendFrame(client, result_fixture);
    try waitForStat(&server, .dispatched, 1);
    try testing.expectEqual(@as(usize, 1), recorder.counts[@backingInt(EnvelopeKind.result)]);
    try testing.expectEqual(Identity.archive_worker, recorder.identity);
    try sendFrame(client, command_fixture);
    const denied = try pumpServerUntilFrame(&server, client, alloc);
    defer alloc.free(denied);
    var parsed = try std.json.parseFromSlice(std.json.Value, alloc, denied, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("error", parsed.value.object.get("kind").?.string);
    try testing.expectEqualStrings("forbidden", parsed.value.object.get("body").?.object.get("code").?.string);
    try testing.expectEqual(@as(usize, 1), recorder.total());
}

test "socket directory and socket permissions are enforced and configurable paths work" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "net" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    const remote_path = try std.fs.path.join(alloc, &.{ socket_dir, "remote.sock" });
    defer alloc.free(remote_path);
    const uid: u32 = @intCast(linux.getuid());
    var server = try Server.init(alloc, .{
        .socket_dir = socket_dir,
        .local_peers = &.{.{ .uid = uid, .identity = .local_service }},
        .remote_peers = &.{.{ .uid = uid, .identity = .remote_connector }},
    });
    defer server.deinit();

    var dir_buf: [4096]u8 = undefined;
    const dir_z = try pathToZ(socket_dir, &dir_buf);
    var st: linux.Statx = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.statx(linux.AT.FDCWD, dir_z, 0, .{ .TYPE = true, .MODE = true }, &st)));
    try testing.expect(linux.S.ISDIR(st.mode));
    try testing.expectEqual(@as(u32, 0o750), @as(u32, st.mode) & 0o777);

    for ([_][]const u8{ local_path, remote_path }) |path| {
        var path_buf: [4096]u8 = undefined;
        const z = try pathToZ(path, &path_buf);
        var pst: linux.Statx = undefined;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.statx(linux.AT.FDCWD, z, 0, .{ .TYPE = true, .MODE = true }, &pst)));
        try testing.expect(linux.S.ISSOCK(pst.mode));
        try testing.expectEqual(@as(u32, 0o660), @as(u32, pst.mode) & 0o777);
    }
    server.deinit();
    for ([_][]const u8{ local_path, remote_path }) |path| {
        var path_buf: [4096]u8 = undefined;
        const z = try pathToZ(path, &path_buf);
        var pst: linux.Statx = undefined;
        try testing.expectEqual(linux.E.NOENT, linux.errno(linux.statx(linux.AT.FDCWD, z, 0, .{ .TYPE = true }, &pst)));
    }
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.statx(linux.AT.FDCWD, dir_z, 0, .{ .TYPE = true }, &st)));

    // Configurable explicit socket paths without the default directory.
    const custom_local = try std.fs.path.join(alloc, &.{ root, "custom-local.sock" });
    defer alloc.free(custom_local);
    const custom_remote = try std.fs.path.join(alloc, &.{ root, "custom-remote.sock" });
    defer alloc.free(custom_remote);
    var custom = try Server.init(alloc, .{
        .local_path = custom_local,
        .remote_path = custom_remote,
        .local_peers = &.{.{ .uid = uid, .identity = .local_service }},
        .remote_peers = &.{.{ .uid = uid, .identity = .remote_connector }},
    });
    defer custom.deinit();
    const client = try connectUnix(custom_local);
    _ = linux.close(client);
    const remote_client = try connectUnix(custom_remote);
    _ = linux.close(remote_client);
}

const ChunkRecorder = struct {
    snapshot: SnapshotData = undefined,
    parts_sent: usize = 0,

    fn handle(context: ?*anyopaque, call: *Call) HandlerError!void {
        const self: *ChunkRecorder = @ptrCast(@alignCast(context.?));
        self.parts_sent = try call.sendSnapshotChunked(self.snapshot);
    }
};

fn buildLargeSnapshot(alloc: std.mem.Allocator) !struct { data: SnapshotData, device_ids: [][]u8 } {
    const count = 1200;
    const ids = try alloc.alloc([]u8, count);
    errdefer {
        for (ids) |id| alloc.free(id);
        alloc.free(ids);
    }
    const devices = try alloc.alloc(Device, count);
    const long_name = try alloc.alloc(u8, 227);
    @memcpy(long_name[0..7], "sensor-");
    @memset(long_name[7..], 'x');
    for (0..count) |index| {
        ids[index] = try std.fmt.allocPrint(alloc, "device-{d}", .{index});
        devices[index] = .{
            .id = ids[index],
            .instance_id = "instance-1",
            .name = long_name,
            .area_id = "living-room",
            .available = true,
        };
    }
    const areas = try alloc.alloc(Area, 1);
    areas[0] = .{ .id = "living-room", .name = "Living room" };
    const data = SnapshotData{
        .snapshot_id = "snap-large",
        .epoch = "boot-1",
        .revision = 34,
        .areas = areas,
        .devices = devices,
    };
    return .{ .data = data, .device_ids = ids };
}

test "snapshot chunking uses numbered parts with one terminal marker and atomic staging" {
    const alloc = testing.allocator;
    const large = try buildLargeSnapshot(alloc);
    defer {
        // leak cleanup for test-owned arrays (names point to one allocation; simplest free ids/devices; arena not used)
        for (large.device_ids) |id| alloc.free(id);
        alloc.free(large.device_ids);
        alloc.free(large.data.devices[0].name);
        alloc.free(large.data.devices);
        alloc.free(large.data.areas);
    }

    var parts = try splitSnapshot(alloc, large.data, "req-snap");
    defer parts.deinit(alloc);
    try testing.expect(parts.parts.len >= 2);
    var total_devices: usize = 0;
    for (parts.parts, 0..) |part, index| {
        try testing.expectEqual(@as(u64, index + 1), part.part);
        try testing.expectEqual(index + 1 == parts.parts.len, part.final);
        try testing.expectEqualStrings(large.data.snapshot_id, part.snapshot_id);
        const frame = try encodeSnapshotFrame(alloc, "req-snap", part);
        defer alloc.free(frame);
        try testing.expect(frame.len <= max_frame_bytes);
        const json_len = std.mem.readInt(u32, frame[0..4], .big);
        try testing.expectEqual(frame.len - 4, json_len);
        var arena = std.heap.ArenaAllocator.init(alloc);
        defer arena.deinit();
        const parsed = try parseEnvelope(arena.allocator(), frame[4..]);
        try testing.expectEqual(EnvelopeKind.snapshot, parsed.kind);
        switch (parsed.body) {
            .snapshot => |snap| {
                try testing.expectEqual(@as(u64, index + 1), snap.part);
                try testing.expectEqual(index + 1 == parts.parts.len, snap.final);
                total_devices += snap.devices.len;
            },
            else => return error.InvalidKind,
        }
    }
    try testing.expectEqual(@as(usize, 1200), total_devices);

    // Atomic stager: staged parts never replace the committed state until the terminal part.
    var stager = SnapshotStager.init(alloc);
    defer stager.deinit();
    try testing.expect(stager.current() == null);
    for (parts.parts, 0..) |part, index| {
        const outcome = try stager.apply(part);
        if (index + 1 == parts.parts.len) {
            try testing.expectEqual(ApplyOutcome.committed, outcome);
        } else {
            try testing.expectEqual(ApplyOutcome.staged, outcome);
            try testing.expect(stager.current() == null);
        }
    }
    const committed = stager.current().?;
    try testing.expectEqualStrings("snap-large", committed.snapshot_id);
    try testing.expectEqual(@as(usize, 1200), committed.devices.len);
    try testing.expectEqual(@as(u64, 34), committed.revision);

    // A partial replacement must never disturb committed state, even on errors.
    const partial_b = SnapshotPart{
        .snapshot_id = "snap-b",
        .part = 1,
        .final = false,
        .epoch = "boot-2",
        .revision = 35,
        .areas = &.{.{ .id = "kitchen", .name = "Kitchen" }},
    };
    try testing.expectEqual(ApplyOutcome.staged, try stager.apply(partial_b));
    try testing.expectEqualStrings("snap-large", stager.current().?.snapshot_id);
    try testing.expectEqual(@as(usize, 1200), stager.current().?.devices.len);
    const wrong_meta = SnapshotPart{
        .snapshot_id = "snap-b",
        .part = 2,
        .final = true,
        .epoch = "boot-other",
        .revision = 35,
    };
    try testing.expectError(error.SnapshotMismatch, stager.apply(wrong_meta));
    try testing.expectEqualStrings("snap-large", stager.current().?.snapshot_id);
    try testing.expectError(error.OutOfOrder, stager.apply(.{
        .snapshot_id = "snap-c",
        .part = 2,
        .final = true,
        .epoch = "boot-3",
        .revision = 1,
    }));
    try testing.expectEqualStrings("snap-large", stager.current().?.snapshot_id);

    const snap_b = SnapshotPart{
        .snapshot_id = "snap-b",
        .part = 1,
        .final = true,
        .epoch = "boot-2",
        .revision = 35,
        .areas = &.{.{ .id = "kitchen", .name = "Kitchen" }},
    };
    try testing.expectEqual(ApplyOutcome.committed, try stager.apply(snap_b));
    try testing.expectEqualStrings("snap-b", stager.current().?.snapshot_id);
    try testing.expectEqual(@as(usize, 1), stager.current().?.areas.len);
    try testing.expectEqual(@as(usize, 0), stager.current().?.devices.len);
}

test "snapshot replies preserve trace and escaped fields and reject oversized items before sending" {
    const alloc = testing.allocator;
    var pair: [2]linux.fd_t = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &pair)));
    defer _ = linux.close(pair[1]);
    var conns = [_]Connection{.{ .fd = pair[0], .open = true, .out = std.array_list.Managed(u8).init(alloc) }};
    const context = try home.TraceContext.parseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    var server = Server{ .allocator = alloc, .conns = &conns, .request_context = context };
    defer server.closeConnection(0);
    var call = Call{
        .server = &server,
        .conn_index = 0,
        .origin = .local,
        .identity = .local_service,
        .socket_kind = .local,
        .peer_uid = 0,
        .kind = .discovery,
        .request_id = "req\"\\\n",
        .body = .{ .discovery = .ignored },
    };
    const huge = try alloc.alloc(u8, max_frame_bytes / 2);
    defer alloc.free(huge);
    @memset(huge, '\\');
    const areas = [_]Area{ .{ .id = "a", .name = "Desk \"A\"\\B\n" }, .{ .id = "b", .name = huge } };
    var part = SnapshotPart{ .snapshot_id = "snapshot", .part = 1, .final = true, .epoch = "boot", .revision = 1, .areas = &areas };
    try testing.expectError(error.TooLarge, call.sendSnapshot(part));
    try testing.expectError(error.TooLarge, call.sendSnapshotChunked(.{ .snapshot_id = part.snapshot_id, .epoch = part.epoch, .revision = part.revision, .areas = &areas }));
    try testing.expectEqual(0, server.stats().frames_out);

    part.areas = areas[0..1];
    try call.sendSnapshot(part);
    server.flushConnection(0);
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    const frame = try readFrameTimeout(arena.allocator(), pair[1], 0);
    const parsed = try parseEnvelope(arena.allocator(), frame);
    try testing.expectEqual(EnvelopeKind.snapshot, parsed.kind);
    try testing.expect(context.eql(parsed.trace_context orelse return error.MissingTraceparent));
    try testing.expectEqualStrings(call.request_id, parsed.request_id);
    try testing.expectEqualDeep(part, parsed.body.snapshot);
}

test "chunked snapshot responses assemble over IPC and only commit on the final part" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const uid: u32 = @intCast(linux.getuid());
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    const large = try buildLargeSnapshot(alloc);
    defer {
        for (large.device_ids) |id| alloc.free(id);
        alloc.free(large.device_ids);
        alloc.free(large.data.devices[0].name);
        alloc.free(large.data.devices);
        alloc.free(large.data.areas);
    }

    var server = try Server.init(alloc, .{ .socket_dir = socket_dir, .local_peers = &.{.{ .uid = uid, .identity = .local_service }} });
    defer server.deinit();
    var chunk_recorder = ChunkRecorder{ .snapshot = large.data };
    chunk_recorder.snapshot.snapshot_id = "snap\"\\\n";
    try server.registerHandler(.local, .local_service, .discovery, &chunk_recorder, ChunkRecorder.handle);

    const discovery_fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/discovery.json");
    defer alloc.free(discovery_fixture);
    const client = try connectUnix(local_path);
    defer _ = linux.close(client);
    try sendFrame(client, discovery_fixture);

    var stager = SnapshotStager.init(alloc);
    defer stager.deinit();
    var committed = false;
    var parts_seen: usize = 0;
    var expected_parts: usize = 0;
    var reply_context: ?home.TraceContext = null;
    var attempts: usize = 0;
    while (!committed and attempts < 400) : (attempts += 1) {
        const frame = readFramePumping(&server, client, alloc, 1000) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        defer alloc.free(frame);
        var arena = std.heap.ArenaAllocator.init(alloc);
        defer arena.deinit();
        const parsed = try parseEnvelope(arena.allocator(), frame);
        try testing.expectEqual(EnvelopeKind.snapshot, parsed.kind);
        try testing.expectEqualStrings("req-ipc-discovery-1", parsed.request_id);
        const context = parsed.trace_context orelse return error.MissingTraceparent;
        if (reply_context) |previous| try testing.expect(previous.eql(context));
        reply_context = context;
        const part = switch (parsed.body) {
            .snapshot => |snap| snap,
            else => return error.InvalidKind,
        };
        try testing.expectEqualStrings(chunk_recorder.snapshot.snapshot_id, part.snapshot_id);
        parts_seen += 1;
        try testing.expectEqual(@as(u64, parts_seen), part.part);
        const outcome = try stager.apply(part);
        if (part.final) {
            try testing.expectEqual(ApplyOutcome.committed, outcome);
            committed = true;
            expected_parts = parts_seen;
        } else {
            try testing.expectEqual(ApplyOutcome.staged, outcome);
            try testing.expect(stager.current() == null);
        }
    }
    try testing.expect(committed);
    try testing.expect(expected_parts >= 2);
    try testing.expectEqual(chunk_recorder.parts_sent, expected_parts);
    try testing.expectEqual(@as(usize, 1200), stager.current().?.devices.len);
}

const OversizeSendRecorder = struct {
    snapshot: SnapshotData = undefined,
    reached: usize = 0,

    fn handle(context: ?*anyopaque, call: *Call) HandlerError!void {
        const self: *OversizeSendRecorder = @ptrCast(@alignCast(context.?));
        self.reached += 1;
        _ = call.sendSnapshotChunked(self.snapshot) catch |err| return err;
    }
};

test "partial sends bound output storage and preserve the unsent suffix across refills" {
    var pair: [2]linux.fd_t = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &pair)));
    defer _ = linux.close(pair[1]);
    const limit = 32 * 1024;
    var conns = [_]Connection{.{ .fd = pair[0], .open = true, .out = std.array_list.Managed(u8).init(testing.allocator) }};
    var server = Server{ .allocator = testing.allocator, .conns = &conns, .config = .{ .max_out_bytes = limit } };
    defer server.closeConnection(0);
    const size: c_int = 4096;
    const option = std.mem.asBytes(&size);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setsockopt(pair[0], linux.SOL.SOCKET, linux.SO.SNDBUF, option, option.len)));

    var expected: [limit]u8 = @splat(' ');
    std.mem.writeInt(u32, expected[0..4], limit - 4, .big);
    expected[4] = '0';
    try server.queueFrameBytes(0, expected[4..]);
    var received: [limit]u8 = undefined;
    for (0..24) |i| {
        server.flushConnection(0);
        const n = linux.read(pair[1], &received, received.len);
        try testing.expect(n > 4 and n < limit);
        try testing.expectEqualSlices(u8, expected[0..n], received[0..n]);
        // Refill exactly what the peer drained, never emptying the queue.
        std.mem.copyForwards(u8, expected[0 .. limit - n], expected[n..]);
        const next = expected[limit - n ..];
        std.mem.writeInt(u32, next[0..4], @intCast(n - 4), .big);
        @memset(next[4..], ' ');
        next[4] = @intCast('0' + i % 10);
        try server.queueFrameBytes(0, next[4..]);
        try testing.expect(conns[0].out.capacity <= 2 * limit);
    }
}

test "slow client output is bounded and handler send failure closes safely" {
    const alloc = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmpAbsolutePath(&tmp, alloc);
    defer alloc.free(root);
    const uid: u32 = @intCast(linux.getuid());
    const socket_dir = try std.fs.path.join(alloc, &.{ root, "homed" });
    defer alloc.free(socket_dir);
    const local_path = try std.fs.path.join(alloc, &.{ socket_dir, "local.sock" });
    defer alloc.free(local_path);
    const large = try buildLargeSnapshot(alloc);
    defer {
        for (large.device_ids) |id| alloc.free(id);
        alloc.free(large.device_ids);
        alloc.free(large.data.devices[0].name);
        alloc.free(large.data.devices);
        alloc.free(large.data.areas);
    }
    var server = try Server.init(alloc, .{
        .socket_dir = socket_dir,
        .local_peers = &.{.{ .uid = uid, .identity = .local_service }},
        .max_out_bytes = 256,
    });
    defer server.deinit();
    var recorder = OversizeSendRecorder{ .snapshot = large.data };
    try server.registerHandler(.local, .local_service, .discovery, &recorder, OversizeSendRecorder.handle);

    const fixture = try loadFixture(alloc, "protocol/v1/ipc/valid/discovery.json");
    defer alloc.free(fixture);
    const client = try connectUnix(local_path);
    try sendFrame(client, fixture);
    try waitForStat(&server, .dispatched, 1);
    try testing.expectEqual(@as(usize, 1), recorder.reached);
    try expectClientClosed(client);
    _ = linux.close(client);
    try testing.expectEqual(@as(u64, 0), server.stats().frames_out);
}
