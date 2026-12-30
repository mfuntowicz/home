const std = @import("std");
const h = @import("home");
const core = @import("core");
const st = @import("storage");
const rules = @import("rules");
const rule_runtime = @import("runtime_rules.zig");
const ipc = @import("ipc");
const snapshot_poll = @import("snapshot_poll.zig");
const replication = @import("replication");
const registry = @import("registry");
const lan = @import("discovery");
const hue_sim = @import("runtime_hue_sim.zig");
const somfy_sim = @import("runtime_somfy_sim.zig");
const daikin_sim = @import("runtime_daikin_sim.zig");
const discovery_helpers = @import("runtime_discovery.zig");
const GatewayTable = @import("runtime_gateway.zig").Table;
const secrets_file = @import("runtime_secrets.zig");
const ble_host = @import("ble_host");
const ble_sim = @import("runtime_ble_sim.zig");
pub const archive_runtime = @import("runtime_archive.zig");
const archive = @import("archive");
pub const runtime_ai = @import("runtime_ai.zig");
const runtime_measure = @import("runtime_measure.zig");
pub const TransportClient = @import("transport_client.zig").TransportClient;
const linux = std.os.linux;

pub const ParseOutcome = enum { run, help, explain, ai, archive_delete };
pub const ExplainFilter = rule_runtime.ExplainFilter;

pub const AiAction = enum { explain, propose, draft_rule, status };
pub const AiSubcommand = struct {
    action: AiAction,
    db_path: []const u8 = "homed.db",
    rule_id: ?[]const u8 = null,
    correlation_id: ?[]const u8 = null,
    event_id: ?u64 = null,
    input_path: ?[]const u8 = null,
    endpoint: ?[]const u8 = null,
    model_id: []const u8 = runtime_ai.default_model_id,
    sim_fake: bool = false,
};
pub const ArchiveDelete = struct {
    path: []const u8,
    owner: []const u8,
    reason: []const u8,
    bucket: []const u8,
    sim_endpoint: ?[]const u8 = null,
    hub_endpoint: ?[]const u8 = null,
    tls_ca_path: ?[]const u8 = null,
    token_ref: []const u8 = "HOME_ARCHIVE_TOKEN",
};

pub const default_reconcile_interval_ms: u64 = 15 * 60 * 1000;
pub const default_history_summary_interval_ms: u64 = 60 * 60 * 1000;
pub const default_history_purge_interval_ms: u64 = 24 * 60 * 60 * 1000;
pub const default_archive_seal_interval_ms: u64 = 0;
pub const default_archive_upload_interval_ms: u64 = 0;
pub const setup_idle_timeout_ms: u64 = 5 * 60 * 1000;
pub const max_setup_failed_submissions: u32 = 5;
pub const max_setup_sessions: usize = 16;

pub fn setupSessionExpired(last_activity_mono_ms: u64, now_mono_ms: u64) bool {
    if (now_mono_ms <= last_activity_mono_ms) return false;
    return now_mono_ms - last_activity_mono_ms > setup_idle_timeout_ms;
}

pub const Options = struct {
    socket_dir: []const u8 = ipc.default_socket_dir,
    transport_socket: ?[]const u8 = null,
    db_path: []const u8 = "homed.db",
    config_path: ?[]const u8 = null,
    simulator_enabled: bool = false,
    simulator_state_path: ?[]const u8 = null,
    refresh_interval_ms: u64 = 5_000,
    reconcile_interval_ms: u64 = default_reconcile_interval_ms,
    poll_budget_ms: u32 = 50,
    tick_ms: u32 = 50,
    discovery_announcements_path: ?[]const u8 = null,
    secret_store_path: ?[]const u8 = null,
    interfaces: []const []const u8 = &.{},
    ble_adapters: []const []const u8 = &.{},
    ble_scan_transport: []const u8 = "le",
    ble_passive_scan: bool = false,
    simulate_bluez_path: ?[]const u8 = null,
    /// Test-only injected BlueZ bus (for example `ble_fixtures.FakeBlueZ.asBus()`).
    /// Runtime never closes or frees an injected bus.
    ble_bus: ?ble_host.Bus = null,
    local_peer_uids: []const u32 = &.{},
    remote_peer_uids: []const u32 = &.{},
    rules_path: ?[]const u8 = null,
    sim_clock_path: ?[]const u8 = null,
    sim_stimulus_path: ?[]const u8 = null,
    history_summary_interval_ms: u64 = default_history_summary_interval_ms,
    history_purge_interval_ms: u64 = default_history_purge_interval_ms,
    // Stage 6 cold archive: local sealing is on by default; remote export,
    // private Dataset projection and the operations dataset are opt-in.
    archive_spool_dir: ?[]const u8 = null,
    archive_projection_dir: ?[]const u8 = null,
    archive_bucket: ?[]const u8 = null,
    archive_sim_endpoint: ?[]const u8 = null,
    archive_hub_endpoint: ?[]const u8 = null,
    archive_tls_ca_path: ?[]const u8 = null,
    archive_token_ref: []const u8 = "HOME_ARCHIVE_TOKEN",
    archive_token_next_ref: []const u8 = "HOME_ARCHIVE_TOKEN_NEXT",
    archive_device_credential_ref: ?[]const u8 = null,
    archive_quota_capacity_bytes: u64 = 0,
    archive_quota_reserved_db_bytes: u64 = 0,
    archive_quota_warn_bytes: u64 = 0,
    archive_dataset_repo: ?[]const u8 = null,
    archive_dataset_config_name: []const u8 = "",
    archive_dataset_stream: []const u8 = "semantic_events",
    archive_sim_dataset_eligible: bool = false,
    archive_ops_enabled: bool = false,
    archive_ops_repo: []const u8 = "",
    archive_ops_sampled: bool = false,
    archive_ops_export_salt: ?[16]u8 = null,
    archive_allow_sensitive: bool = false,
    archive_live_channels: []const archive.Channel = &archive_runtime.default_live_channels,
    archive_historical_channels: []const archive.Channel = &archive_runtime.default_historical_channels,
    archive_seal_interval_ms: u64 = default_archive_seal_interval_ms,
    archive_upload_interval_ms: u64 = default_archive_upload_interval_ms,
    /// Test-only injected archive transport. CLI configuration never accepts it.
    archive_injected_transport: ?archive.Transport = null,
    // Stage 6 local inference: loopback-only, disabled by default.
    ai_endpoint: ?[]const u8 = null,
    ai_model: []const u8 = "qwen/qwen3.5-4b",
    ai_sim_fake: bool = false,
    ai_sim_fake_content: ?[]const u8 = null,
    ai_request_timeout_ms: u32 = 10_000,
    ai_max_queue: u16 = 4,
    measure_path: ?[]const u8 = null,
    io_backend: h.io.BackendPreference = .auto,
    explain: ?ExplainFilter = null,
    remote_origin: ?[]const u8 = null,
    remote_rp_id: ?[]const u8 = null,
    ai_subcommand: ?AiSubcommand = null,
    archive_delete: ?ArchiveDelete = null,
};

const PendingRuleDecision = struct {
    decision: rules.DecisionRecord,
    action_results: []rules.ActionResult = &.{},
};

const ReplicationChallengeBinding = struct {
    principal: []const u8,
    credential_id: []const u8,
    origin: []const u8,
    rp_id: []const u8,
    challenge: [32]u8,
    expires_mono_ms: u64,
};

const ReplicationSyncedCap = struct {
    value: h.Value,
    quality: h.Quality,
    observed_utc_ms: u64,
    revision: u64,
    desired: ?h.Value,
    pending_command_id: ?[16]u8,
};

const ReplicationPreparedTarget = struct {
    target_text: []const u8,
    target_id: h.PublicId,
    descriptor: h.Descriptor,
    constraint: core.policy.ValueConstraint,
    kind: h.Kind,
};

const ReplicationVerifyContext = struct {
    verified: bool,
    user_verified: bool,
};

fn replicationVerifyFn(ptr: *anyopaque, request: replication.VerifyRequest) replication.VerifierError!replication.VerificationResult {
    const ctx: *const ReplicationVerifyContext = @ptrCast(@alignCast(ptr));
    return .{
        .challenge = request.challenge,
        .origin = request.origin,
        .rp_id = request.rp_id,
        .credential_id = request.credential_id,
        .principal_id = request.principal_id,
        .signature_valid = ctx.verified,
        .user_verified = ctx.user_verified,
    };
}

fn replicationValueEqualValues(a: h.Value, b: h.Value) bool {
    if (std.meta.activeTag(a) != std.meta.activeTag(b)) return false;
    return switch (a) {
        .boolean => |x| x == b.boolean,
        .integer => |x| x == b.integer,
        .symbol => |x| std.mem.eql(u8, x, b.symbol),
        .rgb => |x| std.mem.eql(u8, &x, &b.rgb),
        .trigger => true,
    };
}

fn optionalReplicationValueEqual(a: ?h.Value, b: ?h.Value) bool {
    if (a == null and b == null) return true;
    if (a == null or b == null) return false;
    return replicationValueEqualValues(a.?, b.?);
}

fn optionalReplicationIdEqual(a: ?[16]u8, b: ?[16]u8) bool {
    if (a == null and b == null) return true;
    if (a == null or b == null) return false;
    return std.mem.eql(u8, &a.?, &b.?);
}

fn credentialFingerprintHex(credential_id: []const u8) [64]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(credential_id);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    var out: [64]u8 = undefined;
    const hex = std.fmt.bytesToHex(digest, .lower);
    @memcpy(&out, hex[0..64]);
    return out;
}

fn replicationPrincipalText(id: [16]u8, buf: *[37]u8) []const u8 {
    @memcpy(buf[0..5], "repl:");
    _ = encodeHex16(id, buf[5..37]);
    return buf[0..37];
}

pub const default_ble_adapters = [_][]const u8{"hci0"};
pub const ble_candidate_ttl_ms: u64 = 10 * 60 * 1000;
pub const max_ble_candidates: usize = 256;
pub const max_ble_enrollments: usize = 64;
const ble_retry_interval_ms: u64 = 1_000;

pub const InstanceSpec = struct {
    integration: []u8,
    external_id: []u8,
    endpoint: []u8,
    port: ?u16,
    secret_scope: ?[]u8,
    secret_key: ?[]u8,
    settings_json: []u8,
};

pub const ParsedConfig = struct {
    instances: []InstanceSpec,

    pub fn deinit(self: ParsedConfig, allocator: std.mem.Allocator) void {
        for (self.instances) |instance| {
            allocator.free(instance.integration);
            allocator.free(instance.external_id);
            allocator.free(instance.endpoint);
            if (instance.secret_scope) |value| allocator.free(value);
            if (instance.secret_key) |value| allocator.free(value);
            allocator.free(instance.settings_json);
        }
        allocator.free(self.instances);
    }
};

fn freeSpec(allocator: std.mem.Allocator, instance: InstanceSpec) void {
    allocator.free(instance.integration);
    allocator.free(instance.external_id);
    allocator.free(instance.endpoint);
    if (instance.secret_scope) |value| allocator.free(value);
    if (instance.secret_key) |value| allocator.free(value);
    allocator.free(instance.settings_json);
}

fn fieldString(object: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .string => |text| if (text.len == 0) null else text,
        else => null,
    };
}

fn parseInstanceSpec(allocator: std.mem.Allocator, value: std.json.Value) !InstanceSpec {
    const object = switch (value) {
        .object => |map| map,
        else => return error.InvalidConfig,
    };
    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        const key = entry.key_ptr.*;
        const allowed = std.mem.eql(u8, key, "integration") or
            std.mem.eql(u8, key, "external_id") or
            std.mem.eql(u8, key, "endpoint") or
            std.mem.eql(u8, key, "port") or
            std.mem.eql(u8, key, "secret_scope") or
            std.mem.eql(u8, key, "secret_key") or
            std.mem.eql(u8, key, "settings");
        if (!allowed) return error.InvalidConfig;
    }
    const integration_text = fieldString(object, "integration") orelse return error.InvalidConfig;
    if (!validIntegrationName(integration_text)) return error.InvalidConfig;
    const external_text = fieldString(object, "external_id") orelse return error.InvalidConfig;
    const endpoint_text = fieldString(object, "endpoint") orelse return error.InvalidConfig;

    var port: ?u16 = null;
    if (object.get("port")) |port_value| {
        const number = switch (port_value) {
            .integer => |int| int,
            else => return error.InvalidConfig,
        };
        if (number < 1 or number > 65535) return error.InvalidConfig;
        port = @intCast(number);
    }

    var secret_scope: ?[]const u8 = null;
    var secret_key: ?[]const u8 = null;
    if (object.get("secret_scope")) |scope_value| {
        secret_scope = switch (scope_value) {
            .string => |text| if (text.len == 0) return error.InvalidConfig else text,
            else => return error.InvalidConfig,
        };
    }
    if (object.get("secret_key")) |key_value| {
        secret_key = switch (key_value) {
            .string => |text| if (text.len == 0) return error.InvalidConfig else text,
            else => return error.InvalidConfig,
        };
    }
    if ((secret_scope == null) != (secret_key == null)) return error.InvalidConfig;

    var settings_json: []const u8 = "";
    if (object.get("settings")) |settings_value| {
        if (settings_value == .null) return error.InvalidConfig;
        settings_json = std.json.Stringify.valueAlloc(allocator, settings_value, .{}) catch return error.InvalidConfig;
    }

    const integration = allocator.dupe(u8, integration_text) catch return error.OutOfMemory;
    errdefer allocator.free(integration);
    const external_id = allocator.dupe(u8, external_text) catch return error.OutOfMemory;
    errdefer allocator.free(external_id);
    const endpoint = allocator.dupe(u8, endpoint_text) catch return error.OutOfMemory;
    errdefer allocator.free(endpoint);
    var scope_copy: ?[]u8 = null;
    if (secret_scope) |text| {
        scope_copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
    }
    errdefer if (scope_copy) |copy| allocator.free(copy);
    var key_copy: ?[]u8 = null;
    if (secret_key) |text| {
        key_copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
    }
    errdefer if (key_copy) |copy| allocator.free(copy);
    const settings_copy = allocator.dupe(u8, settings_json) catch return error.OutOfMemory;
    if (settings_json.len != 0) allocator.free(settings_json);
    return .{
        .integration = integration,
        .external_id = external_id,
        .endpoint = endpoint,
        .port = port,
        .secret_scope = scope_copy,
        .secret_key = key_copy,
        .settings_json = settings_copy,
    };
}

fn validIntegrationName(name: []const u8) bool {
    if (name.len == 0) return false;
    if (name[0] < 'a' or name[0] > 'z') return false;
    for (name[1..]) |byte| {
        if (!((byte >= 'a' and byte <= 'z') or (byte >= '0' and byte <= '9') or byte == '_')) return false;
    }
    return true;
}

pub fn parseConfig(allocator: std.mem.Allocator, source: []const u8) !ParsedConfig {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, source, .{}) catch return error.InvalidConfig;
    defer parsed.deinit();
    const items = switch (parsed.value) {
        .array => |list| list,
        else => return error.InvalidConfig,
    };
    var specs = std.ArrayList(InstanceSpec).empty;
    errdefer {
        for (specs.items) |spec| freeSpec(allocator, spec);
        specs.deinit(allocator);
    }
    for (items.items) |item| {
        const spec = parseInstanceSpec(allocator, item) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        for (specs.items) |existing| {
            if (std.mem.eql(u8, existing.integration, spec.integration) and
                std.mem.eql(u8, existing.external_id, spec.external_id))
            {
                freeSpec(allocator, spec);
                return error.InvalidConfig;
            }
        }
        specs.append(allocator, spec) catch {
            freeSpec(allocator, spec);
            return error.OutOfMemory;
        };
    }
    return .{ .instances = specs.toOwnedSlice(allocator) catch return error.OutOfMemory };
}

fn parseSingleInstance(allocator: std.mem.Allocator, source: []const u8) !InstanceSpec {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, source, .{}) catch return error.InvalidConfig;
    defer parsed.deinit();
    const spec = parseInstanceSpec(allocator, parsed.value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidConfig,
    };
    return spec;
}

fn writeJsonString(writer: *std.Io.Writer, text: []const u8) !void {
    std.json.Stringify.encodeJsonString(text, .{}, writer) catch return error.OutOfMemory;
}

fn serializeInstanceSpec(allocator: std.mem.Allocator, spec: InstanceSpec) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const writer = &out.writer;
    try writer.writeAll("{\"integration\":");
    try writeJsonString(writer, spec.integration);
    try writer.writeAll(",\"external_id\":");
    try writeJsonString(writer, spec.external_id);
    try writer.writeAll(",\"endpoint\":");
    try writeJsonString(writer, spec.endpoint);
    if (spec.port) |port| try writer.print(",\"port\":{d}", .{port});
    if (spec.secret_scope) |scope| {
        try writer.writeAll(",\"secret_scope\":");
        try writeJsonString(writer, scope);
    }
    if (spec.secret_key) |key| {
        try writer.writeAll(",\"secret_key\":");
        try writeJsonString(writer, key);
    }
    if (spec.settings_json.len != 0) {
        try writer.writeAll(",\"settings\":");
        try writer.writeAll(spec.settings_json);
    }
    try writer.writeByte('}');
    return out.toOwnedSlice();
}

// ---------------------------------------------------------------------------
// Durable identifier helpers and command request persistence encoding.

var fallback_random_counter = std.atomic.Value(u64).init(1);

fn fillRandom(buffer: []u8) void {
    var filled: usize = 0;
    while (filled < buffer.len) {
        const rc = linux.getrandom(buffer[filled..].ptr, buffer.len - filled, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) break;
                filled += @intCast(rc);
            },
            .INTR => continue,
            else => break,
        }
    }
    if (filled == buffer.len) return;
    var state = fallback_random_counter.fetchAdd(0x9e3779b97f4a7c15, .monotonic);
    state ^= @intFromPtr(buffer.ptr);
    while (filled < buffer.len) : (filled += 1) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        buffer[filled] = @truncate(state *% 0x2545f4914f6cdd1d);
    }
}

fn hexNibble(byte: u8) ?u8 {
    if (byte >= '0' and byte <= '9') return byte - '0';
    if (byte >= 'a' and byte <= 'f') return byte - 'a' + 10;
    if (byte >= 'A' and byte <= 'F') return byte - 'A' + 10;
    return null;
}

fn parseHexBytes(text: []const u8, out: []u8) bool {
    if (text.len != out.len * 2) return false;
    var index: usize = 0;
    while (index < out.len) : (index += 1) {
        const high = hexNibble(text[index * 2]) orelse return false;
        const low = hexNibble(text[index * 2 + 1]) orelse return false;
        out[index] = (high << 4) | low;
    }
    return true;
}

fn encodeHex16(id: [16]u8, out: *[32]u8) []const u8 {
    const hex = std.fmt.bytesToHex(id, .lower);
    @memcpy(out, &hex);
    return out[0..32];
}

pub fn encodePublicId(id: h.PublicId, out: *[32]u8) []const u8 {
    return encodeHex16(id.bytes, out);
}

pub fn decodePublicId(text: []const u8) ?h.PublicId {
    var id = h.PublicId.nil();
    if (!parseHexBytes(text, &id.bytes)) return null;
    return id;
}

fn hashesId(domain: []const u8, text: []const u8) [16]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(domain);
    hasher.update(&[_]u8{0});
    hasher.update(text);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    var out: [16]u8 = undefined;
    @memcpy(&out, digest[0..16]);
    return out;
}

pub fn decodeCommandId(text: []const u8, out: *[16]u8) bool {
    if (text.len == 0) return false;
    if (text.len == 36 and text[8] == '-' and text[13] == '-' and text[18] == '-' and text[23] == '-') {
        var compact: [32]u8 = undefined;
        var cursor: usize = 0;
        for (text) |byte| {
            if (byte == '-') continue;
            compact[cursor] = byte;
            cursor += 1;
        }
        if (cursor == 32 and parseHexBytes(&compact, out)) return !allZero(out);
    }
    if (text.len == 32 and parseHexBytes(text, out)) return !allZero(out);
    out.* = hashesId("home.command-id.v1", text);
    return !allZero(out);
}

fn allZero(bytes: []const u8) bool {
    for (bytes) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

fn encodeHexBytes(bytes: []const u8, out: []u8) []const u8 {
    const alphabet = "0123456789abcdef";
    for (bytes, 0..) |byte, index| {
        out[index * 2] = alphabet[byte >> 4];
        out[index * 2 + 1] = alphabet[byte & 0x0f];
    }
    return out[0 .. bytes.len * 2];
}

const StoredRequest = struct {
    target: []const u8,
    capability_kind: []const u8,
    value_kind: []const u8,
    value_bool: ?bool = null,
    value_int: ?i64 = null,
    value_symbol: ?[]const u8 = null,
    value_rgb: ?[3]u8 = null,
    expected_revision: ?u64 = null,
};

fn storedRequestFromValue(allocator: std.mem.Allocator, record: *const core.CommandRecord) ![]u8 {
    var target_buf: [32]u8 = undefined;
    const target = encodePublicId(record.target, &target_buf);
    const value = record.value.toValue();
    var stored = StoredRequest{
        .target = target,
        .capability_kind = @tagName(record.kind),
        .value_kind = @tagName(std.meta.activeTag(value)),
        .expected_revision = record.expected_revision,
    };
    switch (value) {
        .boolean => |flag| stored.value_bool = flag,
        .integer => |number| stored.value_int = number,
        .symbol => |symbol| stored.value_symbol = symbol,
        .rgb => |rgb| stored.value_rgb = rgb,
        .trigger => {},
    }
    return std.json.Stringify.valueAlloc(allocator, stored, .{});
}

fn storedValueToHome(stored: StoredRequest) !h.Value {
    if (std.mem.eql(u8, stored.value_kind, "boolean")) {
        return .{ .boolean = stored.value_bool orelse return error.InvalidValue };
    }
    if (std.mem.eql(u8, stored.value_kind, "integer")) {
        return .{ .integer = stored.value_int orelse return error.InvalidValue };
    }
    if (std.mem.eql(u8, stored.value_kind, "symbol")) {
        return .{ .symbol = stored.value_symbol orelse return error.InvalidValue };
    }
    if (std.mem.eql(u8, stored.value_kind, "rgb")) {
        return .{ .rgb = stored.value_rgb orelse return error.InvalidValue };
    }
    if (std.mem.eql(u8, stored.value_kind, "trigger")) {
        return .{ .trigger = {} };
    }
    return error.InvalidValue;
}

const DescriptorJson = struct {
    kind: []const u8,
    unit: []const u8,
    access: []const u8,
    min: ?i64 = null,
    max: ?i64 = null,
    step: ?i64 = null,
    precision: u8 = 0,
    enum_symbols: []const []const u8 = &.{},
    default_control: []const u8,
    history_policy: []const u8,
    freshness_max_age_ms: ?u64 = null,
    freshness_stale_on_missed_poll: bool = false,
};

fn serializeDescriptor(allocator: std.mem.Allocator, descriptor: h.Descriptor) ![]u8 {
    const stored = DescriptorJson{
        .kind = @tagName(descriptor.kind),
        .unit = @tagName(descriptor.unit),
        .access = @tagName(descriptor.access),
        .min = descriptor.min,
        .max = descriptor.max,
        .step = descriptor.step,
        .precision = descriptor.precision,
        .enum_symbols = descriptor.enum_symbols,
        .default_control = @tagName(descriptor.default_control),
        .history_policy = @tagName(descriptor.history_policy),
        .freshness_max_age_ms = descriptor.freshness_policy.max_age_ms,
        .freshness_stale_on_missed_poll = descriptor.freshness_policy.stale_on_missed_poll,
    };
    return std.json.Stringify.valueAlloc(allocator, stored, .{});
}

fn parseDescriptor(allocator: std.mem.Allocator, json: []const u8) !h.Descriptor {
    var parsed = std.json.parseFromSlice(DescriptorJson, allocator, json, .{}) catch return error.CorruptState;
    defer parsed.deinit();
    const stored = parsed.value;
    const kind = std.meta.stringToEnum(h.Kind, stored.kind) orelse return error.CorruptState;
    const canonical = h.descriptor(kind);
    if (!std.mem.eql(u8, stored.unit, @tagName(canonical.unit))) return error.CorruptState;
    if (!std.mem.eql(u8, stored.access, @tagName(canonical.access))) return error.CorruptState;
    if (!std.mem.eql(u8, stored.default_control, @tagName(canonical.default_control))) return error.CorruptState;
    if (!std.mem.eql(u8, stored.history_policy, @tagName(canonical.history_policy))) return error.CorruptState;
    if (stored.min != canonical.min or stored.max != canonical.max or stored.step != canonical.step or stored.precision != canonical.precision) {
        return error.CorruptState;
    }
    if (stored.enum_symbols.len != canonical.enum_symbols.len) return error.CorruptState;
    for (stored.enum_symbols, canonical.enum_symbols) |actual, expected| {
        if (!std.mem.eql(u8, actual, expected)) return error.CorruptState;
    }
    if (stored.freshness_max_age_ms != canonical.freshness_policy.max_age_ms or
        stored.freshness_stale_on_missed_poll != canonical.freshness_policy.stale_on_missed_poll)
    {
        return error.CorruptState;
    }
    h.ensureCanonical(canonical) catch return error.CorruptState;
    return canonical;
}

fn wireUnit(descriptor: h.Descriptor) []const u8 {
    if (descriptor.enum_symbols.len != 0) return "symbol";
    return switch (descriptor.unit) {
        .none => "boolean",
        .percent => "percent",
        .celsius_tenths => "tenths_c",
        .mired => "mired",
        .lux => "lux",
        .watt_hour => "Wh",
        .watt => "W",
        .rgb => "rgb",
        .seconds => "seconds",
        .count => "count",
        .mbps => "Mbps",
    };
}

// ---------------------------------------------------------------------------
// Deterministic in-process simulator transport.

pub const Simulator = struct {
    const State = struct {
        version: u32 = 1,
        power: bool = false,
        brightness: i64 = 50,
        temperature: i64 = 215,
        battery: i64 = 88,
        writes: u64 = 0,
        hue: ?hue_sim.HueState = null,
        somfy: ?somfy_sim.SomfyState = null,
        daikin: ?daikin_sim.DaikinState = null,
    };

    allocator: std.mem.Allocator,
    io: std.Io,
    path: []u8,
    state_arena: std.heap.ArenaAllocator,
    state: State,
    response_buf: [256]u8 = undefined,
    response_len: usize = 0,
    large_response: std.ArrayList(u8) = .empty,
    response_text: []u8 = &.{},
    known_ids: std.StringHashMapUnmanaged(void) = .empty,
    resource_signatures: std.AutoHashMapUnmanaged(u128, u64) = .empty,
    hue_event_seq: u64 = 0,
    active_secret: []const u8 = &.{},
    clock: ?*const h.Clock = null,

    fn parseState(arena_allocator: std.mem.Allocator, text: []const u8) !State {
        // The static parser may borrow unescaped string slices from its input;
        // keep an arena-owned copy so the state stays valid after the caller
        // frees the file buffer.
        const owned_text = arena_allocator.dupe(u8, text) catch return error.OutOfMemory;
        const parsed = std.json.parseFromSliceLeaky(State, arena_allocator, owned_text, .{
            .max_value_len = 256 * 1024,
        }) catch return error.InvalidConfig;
        if (parsed.brightness < 0 or parsed.brightness > 100 or
            parsed.temperature < -400 or parsed.temperature > 1250 or
            parsed.battery < 0 or parsed.battery > 100)
        {
            return error.InvalidConfig;
        }
        if (parsed.hue) |hue| {
            if (!hue_sim.validate(hue)) return error.InvalidConfig;
        }
        if (parsed.somfy) |somfy| {
            if (!somfy_sim.validate(&somfy)) return error.InvalidConfig;
        }
        if (parsed.daikin) |daikin| {
            if (!daikin_sim.validate(&daikin)) return error.InvalidConfig;
        }
        return parsed;
    }

    pub fn open(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !Simulator {
        if (path.len == 0) return error.InvalidConfig;
        const owned_path = allocator.dupe(u8, path) catch return error.OutOfMemory;
        errdefer allocator.free(owned_path);
        var self = Simulator{
            .allocator = allocator,
            .io = io,
            .path = owned_path,
            .state_arena = std.heap.ArenaAllocator.init(allocator),
            .state = .{},
        };
        errdefer {
            self.clearKnownIds();
            self.known_ids.deinit(allocator);
            self.resource_signatures.deinit(allocator);
            self.large_response.deinit(allocator);
            if (self.response_text.len != 0) allocator.free(self.response_text);
            self.state_arena.deinit();
        }
        const existing = readFileAllocAny(io, allocator, path, 256 * 1024) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (existing) |text| {
            defer allocator.free(text);
            self.state = parseState(self.state_arena.allocator(), text) catch return error.InvalidConfig;
        } else {
            self.state = .{};
            try self.persist();
        }
        try self.rebuildKnownIds();
        return self;
    }

    pub fn deinit(self: *Simulator, allocator: std.mem.Allocator) void {
        self.clearKnownIds();
        self.known_ids.deinit(allocator);
        self.resource_signatures.deinit(allocator);
        self.large_response.deinit(allocator);
        if (self.response_text.len != 0) allocator.free(self.response_text);
        self.state_arena.deinit();
        allocator.free(self.path);
        self.path = &.{};
    }

    pub fn transport(self: *Simulator) h.Transport {
        return .{ .ptr = self, .send_fn = send, .simulated = true };
    }

    pub fn writeCount(self: *const Simulator) u64 {
        return self.state.writes;
    }

    pub fn power(self: *const Simulator) bool {
        return self.state.power;
    }

    pub fn setClock(self: *Simulator, clock: *const h.Clock) void {
        self.clock = clock;
    }

    pub fn setActiveSecret(self: *Simulator, secret: []const u8) void {
        self.active_secret = secret;
    }

    fn currentMonoMs(self: *const Simulator) u64 {
        return if (self.clock) |clock| clock.mono_ms else 0;
    }

    fn releaseResponseText(self: *Simulator) void {
        if (self.response_text.len != 0) self.allocator.free(self.response_text);
        self.response_text = &.{};
    }

    fn clearKnownIds(self: *Simulator) void {
        var iterator = self.known_ids.keyIterator();
        while (iterator.next()) |key| self.allocator.free(key.*);
        self.known_ids.clearRetainingCapacity();
    }

    fn rebuildKnownIds(self: *Simulator) !void {
        self.clearKnownIds();
        var ids: std.ArrayList([]u8) = .empty;
        defer {
            for (ids.items) |id| self.allocator.free(id);
            ids.deinit(self.allocator);
        }
        try hue_sim.collectIds(self.allocator, self.state.hue orelse .{}, &ids);
        for (ids.items) |id| {
            const copy = self.allocator.dupe(u8, id) catch return error.OutOfMemory;
            const gop = self.known_ids.getOrPut(self.allocator, copy) catch {
                self.allocator.free(copy);
                return error.OutOfMemory;
            };
            if (gop.found_existing) self.allocator.free(copy);
        }
        try self.rebuildResourceSignatures();
    }

    fn rebuildResourceSignatures(self: *Simulator) !void {
        var next: std.AutoHashMapUnmanaged(u128, u64) = .empty;
        errdefer next.deinit(self.allocator);
        try hue_sim.collectSignatures(self.allocator, self.state.hue orelse .{}, &next);
        self.resource_signatures.deinit(self.allocator);
        self.resource_signatures = next;
    }

    fn reloadFromDisk(self: *Simulator) void {
        const text = readFileAllocAny(self.io, self.allocator, self.path, 256 * 1024) catch return;
        defer self.allocator.free(text);
        var new_arena = std.heap.ArenaAllocator.init(self.allocator);
        const parsed = parseState(new_arena.allocator(), text) catch {
            new_arena.deinit();
            return;
        };
        self.state_arena.deinit();
        self.state_arena = new_arena;
        self.state = parsed;
    }

    fn persist(self: *Simulator) !void {
        const json = std.json.Stringify.valueAlloc(self.allocator, self.state, .{}) catch return error.OutOfMemory;
        defer self.allocator.free(json);
        try writeFileAny(self.io, self.path, json);
    }

    fn formatState(self: *Simulator) void {
        const body = std.fmt.bufPrint(
            &self.response_buf,
            "power={d}\nbrightness={d}\ntemperature={d}\nbattery={d}\n",
            .{
                @intFromBool(self.state.power),
                self.state.brightness,
                self.state.temperature,
                self.state.battery,
            },
        ) catch "";
        self.response_len = body.len;
    }

    fn hasNewHueResources(self: *const Simulator) bool {
        var ids: std.ArrayList([]u8) = .empty;
        defer {
            for (ids.items) |id| self.allocator.free(id);
            ids.deinit(self.allocator);
        }
        hue_sim.collectIds(self.allocator, self.state.hue orelse .{}, &ids) catch return false;
        for (ids.items) |id| {
            if (!self.known_ids.contains(id)) return true;
        }
        return false;
    }

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *Simulator = @ptrCast(@alignCast(ptr));
        self.reloadFromDisk();
        self.releaseResponseText();
        if (self.state.somfy) |*somfy| {
            if (somfy_sim.isRequest(request.key)) {
                if (request.tls_peer) |peer| {
                    if (peer.port != 8443 or !std.mem.eql(u8, peer.external_id, somfy.gateway.gateway_id)) return error.Unauthorized;
                    if (request.headers.len == 0 and std.mem.eql(u8, request.key, "GET /api/gateway")) {
                        response.* = .{ .status = 401, .body = "", .verified_peer_id = somfy.gateway.gateway_id };
                        return;
                    }
                }
                // Setup may supply a temporary secret. After setup the driver
                // authenticates each request, including listener renewal.
                const presented: []const u8 = for (request.headers) |header| {
                    if (!std.ascii.eqlIgnoreCase(header.name, "Authorization")) continue;
                    const prefix = "Bearer ";
                    if (!std.ascii.startsWithIgnoreCase(header.value, prefix)) break "";
                    break header.value[prefix.len..];
                } else self.active_secret;
                const outcome = somfy_sim.handle(somfy, self.allocator, request, self.currentMonoMs(), presented) catch |err| {
                    return switch (err) {
                        error.OutOfMemory => error.OutOfMemory,
                        error.InvalidResponse => error.InvalidResponse,
                        else => error.Transport,
                    };
                };
                self.response_text = outcome.body;
                response.status = outcome.status;
                response.body = self.response_text;
                response.verified_peer_id = if (request.tls_peer != null) somfy.gateway.gateway_id else null;
                if (outcome.applied_write) self.state.writes += 1;
                if (outcome.changed) self.persist() catch return error.Transport;
                if (outcome.err) |err| return err;
                return;
            }
        }
        if (self.state.daikin) |*daikin| {
            if (daikin_sim.isRequest(request.key)) {
                const outcome = daikin_sim.handle(daikin, self.allocator, request) catch |err| {
                    return switch (err) {
                        error.OutOfMemory => error.OutOfMemory,
                        error.InvalidResponse => error.InvalidResponse,
                        else => error.Transport,
                    };
                };
                self.response_text = outcome.body;
                response.status = outcome.status;
                response.body = self.response_text;
                if (outcome.applied_write) self.state.writes += 1;
                if (outcome.changed) self.persist() catch return error.Transport;
                if (outcome.err) |err| return err;
                return;
            }
        }
        if (std.mem.eql(u8, request.key, "GET state")) {
            self.formatState();
            response.status = 200;
            response.body = self.response_buf[0..self.response_len];
            return;
        }
        if (std.mem.eql(u8, request.key, "poll")) {
            response.status = 204;
            response.body = "";
            return;
        }
        if (std.mem.eql(u8, request.key, "SET power")) {
            const body = std.mem.trim(u8, request.body, " \t\r\n");
            var next_power: bool = undefined;
            if (std.mem.eql(u8, body, "true") or std.mem.eql(u8, body, "1")) {
                next_power = true;
            } else if (std.mem.eql(u8, body, "false") or std.mem.eql(u8, body, "0")) {
                next_power = false;
            } else {
                response.status = 400;
                response.body = "";
                return;
            }
            self.state.power = next_power;
            self.state.writes += 1;
            self.persist() catch {
                self.state.writes -= 1;
                return error.Transport;
            };
            self.formatState();
            response.status = 200;
            response.body = self.response_buf[0..self.response_len];
            return;
        }
        if (std.mem.eql(u8, request.key, "SET brightness")) {
            const body = std.mem.trim(u8, request.body, " \t\r\n");
            const value = std.fmt.parseInt(i64, body, 10) catch {
                response.status = 400;
                response.body = "";
                return;
            };
            if (value < 0 or value > 100) {
                response.status = 400;
                response.body = "";
                return;
            }
            self.state.brightness = value;
            self.state.writes += 1;
            self.persist() catch {
                self.state.writes -= 1;
                return error.Transport;
            };
            self.formatState();
            response.status = 200;
            response.body = self.response_buf[0..self.response_len];
            return;
        }
        if (std.mem.eql(u8, request.key, "POST /api") or std.mem.eql(u8, request.key, "GET /api/config")) {
            // The simulator models one bridge; its identity is independent
            // of any untrusted TXT record announcing a candidate.
            const bridge_id = "001788fffe123456";
            if (self.state.hue == null) return error.Offline;
            const peer = request.tls_peer orelse return error.Unauthorized;
            if (peer.port != 443 or !std.ascii.eqlIgnoreCase(peer.external_id, bridge_id)) return error.Unauthorized;
            if (std.mem.eql(u8, request.key, "GET /api/config")) {
                if (request.headers.len != 0 or request.body.len != 0) return error.InvalidConfig;
                response.* = .{ .status = 200, .body = "{}", .verified_peer_id = bridge_id };
                return;
            }
            if (request.headers.len != 0 or !std.mem.eql(u8, request.body, "{\"devicetype\":\"home#homed\"}")) return error.InvalidConfig;
            response.* = .{
                .status = 200,
                .verified_peer_id = bridge_id,
                .body = "[{\"success\":{\"username\":\"simulated-hue-application-key-001788fffe123456\"}}]",
            };
            return;
        }
        if (std.mem.eql(u8, request.key, "GET /clip/v2/resource")) {
            const body = hue_sim.renderResources(self.allocator, self.state.hue orelse .{}) catch return error.OutOfMemory;
            self.large_response.clearRetainingCapacity();
            self.large_response.appendSlice(self.allocator, body) catch {
                self.allocator.free(body);
                return error.OutOfMemory;
            };
            self.allocator.free(body);
            self.rebuildKnownIds() catch {};
            response.status = 200;
            response.body = self.large_response.items;
            return;
        }
        if (std.mem.eql(u8, request.key, "GET /eventstream/clip/v2")) {
            var current: std.AutoHashMapUnmanaged(u128, u64) = .empty;
            defer current.deinit(self.allocator);
            hue_sim.collectSignatures(self.allocator, self.state.hue orelse .{}, &current) catch return error.OutOfMemory;
            if (self.hasNewHueResources()) {
                self.hue_event_seq += 1;
                const body = hue_sim.renderAddEvent(self.allocator, self.state.hue orelse .{}, self.hue_event_seq) catch return error.OutOfMemory;
                self.large_response.clearRetainingCapacity();
                self.large_response.appendSlice(self.allocator, body) catch {
                    self.allocator.free(body);
                    return error.OutOfMemory;
                };
                self.allocator.free(body);
                self.rebuildKnownIds() catch {};
                response.status = 200;
                response.body = self.large_response.items;
                return;
            }
            var changed: std.ArrayListUnmanaged(u128) = .empty;
            defer changed.deinit(self.allocator);
            var iterator = current.iterator();
            while (iterator.next()) |entry| {
                const previous = self.resource_signatures.get(entry.key_ptr.*) orelse continue;
                if (previous == entry.value_ptr.*) continue;
                changed.append(self.allocator, entry.key_ptr.*) catch return error.OutOfMemory;
            }
            if (changed.items.len == 0) {
                response.status = 204;
                response.body = "";
                return;
            }
            self.hue_event_seq += 1;
            const body = hue_sim.renderUpdateEvent(self.allocator, self.state.hue orelse .{}, self.hue_event_seq, changed.items) catch return error.OutOfMemory;
            self.large_response.clearRetainingCapacity();
            self.large_response.appendSlice(self.allocator, body) catch {
                self.allocator.free(body);
                return error.OutOfMemory;
            };
            self.allocator.free(body);
            self.resource_signatures.deinit(self.allocator);
            self.resource_signatures = current;
            current = .empty;
            response.status = 200;
            response.body = self.large_response.items;
            return;
        }
        const put_prefix = "PUT /clip/v2/resource/light/";
        if (std.mem.startsWith(u8, request.key, put_prefix)) {
            const light_id = request.key[put_prefix.len..];
            const hue_pointer = &self.state.hue;
            if (hue_pointer.* == null) {
                response.status = 404;
                response.body = "";
                return;
            }
            switch (hue_sim.applyLightWrite(self.allocator, &hue_pointer.*.?, light_id, request.body)) {
                .ok => {},
                .not_found => {
                    response.status = 404;
                    response.body = "";
                    return;
                },
                .invalid => {
                    response.status = 400;
                    response.body = "";
                    return;
                },
            }
            self.state.writes += 1;
            self.persist() catch {
                self.state.writes -= 1;
                return error.Transport;
            };
            if (hue_pointer.*) |hue_state| {
                if (hue_sim.signatureForId(hue_state, hue_sim.idKey(light_id))) |signature| {
                    self.resource_signatures.put(self.allocator, hue_sim.idKey(light_id), signature) catch {};
                }
            }
            var out = std.Io.Writer.Allocating.init(self.allocator);
            defer out.deinit();
            const writer = &out.writer;
            writer.writeAll("{\"data\":[{\"rid\":") catch return error.OutOfMemory;
            std.json.Stringify.encodeJsonString(light_id, .{}, writer) catch return error.OutOfMemory;
            writer.writeAll(",\"rtype\":\"light\"}],\"errors\":[]}") catch return error.OutOfMemory;
            self.large_response.clearRetainingCapacity();
            self.large_response.appendSlice(self.allocator, out.written()) catch return error.OutOfMemory;
            response.status = 200;
            response.body = self.large_response.items;
            return;
        }
        return error.Transport;
    }
};

fn readFileAllocAny(io: std.Io, allocator: std.mem.Allocator, path: []const u8, limit: usize) ![]u8 {
    var file = if (std.fs.path.isAbsolute(path))
        try std.Io.Dir.openFileAbsolute(io, path, .{})
    else
        try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var buffer: [4096]u8 = undefined;
    var reader = file.reader(io, &buffer);
    return reader.interface.allocRemaining(allocator, .limited(limit)) catch |err| switch (err) {
        error.OutOfMemory, error.StreamTooLong => err,
        error.ReadFailed => error.ReadFailed,
    };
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

fn readSimClock(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !h.Clock {
    if (path.len == 0) return error.InvalidConfig;
    const text = try readFileAllocAny(io, allocator, path, 64 * 1024);
    defer allocator.free(text);
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, text, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 64 * 1024,
    }) catch return error.InvalidConfig;
    defer parsed.deinit();
    const object = switch (parsed.value) {
        .object => |map| map,
        else => return error.InvalidConfig,
    };
    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        if (!std.mem.eql(u8, entry.key_ptr.*, "mono_ms") and !std.mem.eql(u8, entry.key_ptr.*, "utc_ms")) {
            return error.InvalidConfig;
        }
    }
    const mono_value = object.get("mono_ms") orelse return error.InvalidConfig;
    const utc_value = object.get("utc_ms") orelse return error.InvalidConfig;
    if (mono_value != .integer or utc_value != .integer) return error.InvalidConfig;
    if (mono_value.integer < 0 or utc_value.integer < 0) return error.InvalidConfig;
    return .{
        .mono_ms = @intCast(mono_value.integer),
        .utc_ms = @intCast(utc_value.integer),
    };
}

// ---------------------------------------------------------------------------
// Scoped secret store. Values come from environment only and are redacted.

const SecretEntry = struct {
    scope: []u8,
    key: []u8,
    value: []u8,

    fn deinit(self: SecretEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.scope);
        allocator.free(self.key);
        allocator.free(self.value);
    }
};

const SecretStore = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(SecretEntry) = .empty,

    fn init(allocator: std.mem.Allocator) SecretStore {
        return .{ .allocator = allocator };
    }

    fn deinit(self: *SecretStore) void {
        for (self.entries.items) |entry| entry.deinit(self.allocator);
        self.entries.deinit(self.allocator);
    }

    fn contains(self: *const SecretStore, scope: []const u8, key: []const u8) bool {
        for (self.entries.items) |entry| {
            if (std.mem.eql(u8, entry.scope, scope) and std.mem.eql(u8, entry.key, key)) return true;
        }
        return false;
    }

    fn lookup(self: *const SecretStore, scope: []const u8, key: []const u8) ?[]const u8 {
        for (self.entries.items) |entry| {
            if (std.mem.eql(u8, entry.scope, scope) and std.mem.eql(u8, entry.key, key)) return entry.value;
        }
        return null;
    }

    fn take(self: *SecretStore, scope: []const u8, key: []const u8) SecretEntry {
        for (self.entries.items, 0..) |entry, index| {
            if (std.mem.eql(u8, entry.scope, scope) and std.mem.eql(u8, entry.key, key))
                return self.entries.orderedRemove(index);
        }
        unreachable; // rollback owns a successfully inserted entry
    }

    fn put(self: *SecretStore, scope: []const u8, key: []const u8, value: []const u8) !void {
        if (self.contains(scope, key)) return;
        const scope_copy = self.allocator.dupe(u8, scope) catch return error.OutOfMemory;
        errdefer self.allocator.free(scope_copy);
        const key_copy = self.allocator.dupe(u8, key) catch return error.OutOfMemory;
        errdefer self.allocator.free(key_copy);
        const value_copy = self.allocator.dupe(u8, value) catch return error.OutOfMemory;
        errdefer self.allocator.free(value_copy);
        try self.entries.append(self.allocator, .{
            .scope = scope_copy,
            .key = key_copy,
            .value = value_copy,
        });
    }

    fn asSecrets(self: *SecretStore) h.Secrets {
        return .{ .ptr = self, .get_fn = get };
    }

    fn get(ptr: *anyopaque, reference: h.SecretRef) h.DriverError![]const u8 {
        const self: *SecretStore = @ptrCast(@alignCast(ptr));
        for (self.entries.items) |entry| {
            if (std.mem.eql(u8, entry.scope, reference.scope) and std.mem.eql(u8, entry.key, reference.key)) {
                return entry.value;
            }
        }
        return error.Unauthorized;
    }

    fn fillRedaction(self: *const SecretStore, out: [][]const u8) usize {
        var count: usize = 0;
        for (self.entries.items) |entry| {
            if (count == out.len) break;
            out[count] = entry.value;
            count += 1;
        }
        return count;
    }
};

fn secretEnvName(allocator: std.mem.Allocator, scope: []const u8, key: []const u8) ![]u8 {
    var name = std.ArrayList(u8).empty;
    errdefer name.deinit(allocator);
    try name.appendSlice(allocator, "HOME_SECRET_");
    var first = true;
    for ([_][]const u8{ scope, key }) |part| {
        if (!first) try name.append(allocator, '_');
        first = false;
        for (part) |byte| {
            const upper = std.ascii.toUpper(byte);
            if ((upper >= 'A' and upper <= 'Z') or (upper >= '0' and upper <= '9')) {
                try name.append(allocator, upper);
            } else {
                try name.append(allocator, '_');
            }
        }
    }
    return name.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// Runtime.

pub const DriverEntry = struct {
    instance_id: h.PublicId,
    driver_index: usize,
    any: registry.AnyDriver = .{ .none = {} },
    initialized: bool = false,
    settings_json: []u8 = &.{},
    next_refresh_ms: u64 = 0,
    next_reconcile_ms: u64 = 0,
    last_poll_error_ms: u64 = 0,
    policy_configured: bool = false,
    inventory_persist_pending: bool = false,
};

const ReadbackCapture = struct {
    key: h.Key,
    runtime: *Runtime,
    found: bool = false,
    value: h.Value = .{ .trigger = {} },
    quality: h.Quality = .unknown,
    observed_utc_ms: u64 = 0,

    fn sink(self: *ReadbackCapture) h.Sink {
        return .{ .ptr = self, .observe_fn = observeHook, .event_fn = eventHook };
    }

    fn observeHook(ptr: *anyopaque, key: h.Key, value: h.Value, quality: h.Quality, observed_utc_ms: u64) h.DriverError!void {
        const self: *ReadbackCapture = @ptrCast(@alignCast(ptr));
        if (key.kind != self.key.kind) return;
        if (!std.mem.eql(u8, key.external_device, self.key.external_device)) return;
        if (!std.mem.eql(u8, key.endpoint, self.key.endpoint)) return;
        self.found = true;
        if (value == .symbol) {
            const length = @min(value.symbol.len, self.runtime.readback_symbol.len);
            @memcpy(self.runtime.readback_symbol[0..length], value.symbol[0..length]);
            self.runtime.readback_symbol_len = @intCast(length);
            self.value = .{ .symbol = self.runtime.readback_symbol[0..length] };
        } else {
            self.value = value;
        }
        self.quality = quality;
        self.observed_utc_ms = observed_utc_ms;
    }

    fn eventHook(_: *anyopaque, _: h.Key, _: h.Value, _: []const u8) h.DriverError!void {}
};

const SetupField = struct {
    id: []u8,
    kind: h.FieldKind,
};

const BleSetupAttempt = struct {
    mode: enum { enroll, restore, rotate },
    endpoint: []const u8,
    generation: u64,

    fn rollback(self: BleSetupAttempt, host: *ble_host.Host, now: u64) void {
        if (self.mode == .rotate) {
            host.suspendForReconciliation(self.endpoint, now);
        } else {
            host.revokeEnrollment(self.endpoint, now);
        }
    }
};

const PendingBleSetup = struct {
    attempt: BleSetupAttempt,
    deadline_mono_ms: u64,
    reply: ipc.DeferredReply,

    fn deinit(self: PendingBleSetup, allocator: std.mem.Allocator) void {
        if (self.attempt.mode != .enroll) allocator.free(self.attempt.endpoint);
        self.reply.deinit();
    }
};

const SetupSession = struct {
    id: []u8,
    driver_index: usize,
    integration: []u8,
    candidate_id: []u8,
    advertisement: h.Advertisement = .{},
    ble_device_key: ?[]u8 = null,
    ble_wait: ?PendingBleSetup = null,
    reconcile_instance: ?h.PublicId = null,
    reconcile_choices: [max_ble_enrollments]h.PublicId = undefined,
    reconcile_count: usize = 0,
    reconcile_allow_new: bool = false,
    identity: []u8,
    token_raw: h.StepToken = @splat(0),
    token_text: [32]u8 = undefined,
    fields: std.ArrayList(SetupField) = .empty,
    completion: ?h.Step.Completion = null,
    failures: u32 = 0,
    created_mono_ms: u64 = 0,
    last_activity_mono_ms: u64 = 0,
    has_token: bool = false,

    const owned_fields = .{ "external_id", "endpoint", "settings_json", "secret_key", "secret_value" };

    fn captureCompletion(self: *SetupSession, allocator: std.mem.Allocator, result: h.Step.Completion, input: h.Input) !void {
        var metadata = result;
        if ((metadata.secret_key == null) != (metadata.secret_value == null)) return error.InvalidConfig;
        if (metadata.no_secret and metadata.secret_value != null) return error.InvalidConfig;
        // Drivers with a single typed credential (e.g. Somfy) can rely on
        // the successful form submission. Never retain failed submissions.
        if (!metadata.no_secret and metadata.secret_value == null and input == .fields) {
            for (input.fields.values) |field| {
                if (field.value != .secret) continue;
                if (metadata.secret_value != null) return error.InvalidConfig;
                metadata.secret_key = field.id;
                metadata.secret_value = field.value.secret;
            }
        }
        self.completion = .{
            .token = metadata.token,
            .port = metadata.port,
            .endpoint_is_account = metadata.endpoint_is_account,
            .no_secret = metadata.no_secret,
        };
        errdefer self.clearCompletion(allocator);
        inline for (owned_fields) |name| {
            if (@field(metadata, name)) |text| @field(self.completion.?, name) = try allocator.dupe(u8, text);
        }
    }

    fn clearCompletion(self: *SetupSession, allocator: std.mem.Allocator) void {
        const metadata = self.completion orelse return;
        if (metadata.secret_value) |value| @memset(@as([]volatile u8, @constCast(value)), 0);
        inline for (owned_fields) |name| {
            if (@field(metadata, name)) |text| allocator.free(text);
        }
        self.completion = null;
    }

    fn externalId(self: *const SetupSession) []const u8 {
        return self.completion.?.external_id orelse self.identity;
    }
};

fn advertises(ad: h.Advertisement, address: []const u8) bool {
    for (ad.addresses) |candidate| {
        if (std.mem.eql(u8, address, candidate)) return true;
    }
    return false;
}

pub fn integrationDefaultPort(integration: []const u8) u16 {
    if (std.mem.eql(u8, integration, "smartthings")) return 49154;
    if (std.mem.eql(u8, integration, "shelly") or std.mem.eql(u8, integration, "daikin")) return 80;
    if (std.mem.eql(u8, integration, "somfy")) return 8443;
    return 443;
}

fn setupPort(session: *const SetupSession) u16 {
    return session.advertisement.port orelse integrationDefaultPort(session.integration);
}

fn destinationProtocolForIntegration(integration: []const u8, port: u16, setup: bool) lan.Protocol {
    if (std.mem.eql(u8, integration, "smartthings")) return .vendor_udp;
    if (setup) return if (port == 80) .http else .https;
    return if (port == 80 or port == 8080) .http else .https;
}

const UniFi = enum {
    network,
    protect,

    fn fromIntegration(id: []const u8) ?UniFi {
        if (std.mem.eql(u8, id, "unifi_network")) return .network;
        if (std.mem.eql(u8, id, "unifi_protect")) return .protect;
        return null;
    }

    fn gatewayEndpoint(integration: []const u8, ad: h.Advertisement) ?[]const u8 {
        if (fromIntegration(integration) != .network or ad.transport != .vendor or
            !std.mem.eql(u8, ad.service_type, "unifi_default_gateway") or
            ad.addresses.len != 1 or ad.port != 443) return null;
        return ad.addresses[0];
    }

    fn probeKey(self: UniFi) []const u8 {
        return switch (self) {
            .network => "GET /proxy/network/api/s/default/stat/device",
            .protect => "GET /proxy/protect/api/bootstrap",
        };
    }

    fn channel(self: UniFi) replication.Channel {
        return switch (self) {
            .network => .network_identifiers,
            .protect => .occupancy,
        };
    }
};

// Scope the entire device, not just its first descriptor. This also covers
// reachability before enumeration finishes and kinds shared with Hue.
const ReplicationDeviceChannels = struct {
    unifi: ?UniFi = null,
    primary: ?replication.Channel = null,

    fn device(self: ReplicationDeviceChannels) replication.Channel {
        return if (self.unifi) |product| product.channel() else self.primary orelse .sensors;
    }

    fn capability(self: ReplicationDeviceChannels, kind: h.Kind) replication.Channel {
        if (self.primary == .raw_inventory) return .raw_inventory;
        return if (self.unifi) |product| product.channel() else replication.defaultChannelForKind(kind);
    }

    fn name(self: ReplicationDeviceChannels, local_name: []const u8) []const u8 {
        // Vendor labels may themselves be a MAC, hostname or camera ID.
        return switch (self.unifi orelse return local_name) {
            .network => "Network device",
            .protect => "Camera",
        };
    }
};

fn hostnameAllowedForIntegration(integration: []const u8) bool {
    return std.mem.eql(u8, integration, "smartthings") or UniFi.fromIntegration(integration) != null;
}

// The endpoint comes either from the manual form or from the owner's chosen
// gateway. Neither a driver nor a second form field may redirect the key.
const UniFiProbe = struct {
    endpoint: []const u8,
    port: u16,
    api_key: []const u8,
    pin: [64]u8,
    verified: bool = false,

    fn fromFields(fields: []const h.FieldValue, gateway: ?[]const u8) ?UniFiProbe {
        var endpoint = gateway;
        var port: ?u16 = if (gateway != null) 443 else null;
        var api_key: ?[]const u8 = null;
        var pin: [64]u8 = undefined;
        var digits: usize = 0;
        for (fields) |field| {
            if (std.mem.eql(u8, field.id, "host")) {
                if (endpoint != null or field.value != .host) return null;
                endpoint = field.value.host;
            } else if (std.mem.eql(u8, field.id, "port")) {
                if (port != null or field.value != .text) return null;
                const text = std.mem.trim(u8, field.value.text, " \t\r\n\x0b\x0c");
                port = if (text.len == 0) 443 else std.fmt.parseInt(u16, text, 10) catch return null;
            } else if (std.mem.eql(u8, field.id, "api_key")) {
                if (api_key != null or field.value != .secret) return null;
                const key = field.value.secret;
                if (key.len == 0 or key.len > 512) return null;
                for (key) |c| if (c < 0x21 or c > 0x7e) return null;
                api_key = key;
            } else if (std.mem.eql(u8, field.id, "certificate_sha256")) {
                if (digits != 0 or field.value != .text) return null;
                for (field.value.text) |c| {
                    if (c == ':' or c == ' ' or (c >= '\t' and c <= '\r')) continue;
                    if (digits == pin.len or !std.ascii.isHex(c)) return null;
                    pin[digits] = std.ascii.toLower(c);
                    digits += 1;
                }
                if (digits != pin.len) return null;
            } else return null;
        }
        if (digits != pin.len) return null;
        return .{
            .endpoint = endpoint orelse return null,
            .port = port orelse 443,
            .api_key = api_key orelse return null,
            .pin = pin,
        };
    }

    fn permits(self: *const UniFiProbe, product: UniFi, request: h.TransportRequest) bool {
        const peer = request.tls_peer orelse return false;
        const prefix = "sha256:";
        if (request.http_peer != null or request.body.len != 0 or !std.mem.eql(u8, request.key, product.probeKey()) or
            peer.port != self.port or !std.mem.eql(u8, peer.endpoint, self.endpoint) or
            !std.mem.eql(u8, peer.certificate_sha256 orelse return false, &self.pin) or
            !std.mem.startsWith(u8, peer.external_id, prefix) or !std.mem.eql(u8, peer.external_id[prefix.len..], &self.pin))
            return false;

        var key_seen = false;
        var accept_seen = false;
        for (request.headers) |header| {
            if (std.ascii.eqlIgnoreCase(header.name, "X-API-KEY")) {
                if (key_seen or !std.mem.eql(u8, header.value, self.api_key)) return false;
                key_seen = true;
            } else if (std.ascii.eqlIgnoreCase(header.name, "Accept")) {
                if (accept_seen or !std.mem.eql(u8, header.value, "application/json")) return false;
                accept_seen = true;
            } else return false;
        }
        return key_seen;
    }

    fn matchesCompletion(self: *const UniFiProbe, allocator: std.mem.Allocator, result: h.Step.Completion) bool {
        // The driver verifies the vendor ID in the authenticated response.
        // Never substitute the (rotatable) TLS identity as the instance ID.
        const identity = result.external_id orelse return false;
        if (!self.verified or identity.len == 0 or std.mem.startsWith(u8, identity, "sha256:") or
            result.endpoint_is_account or result.no_secret or (result.port orelse 443) != self.port or
            !std.mem.eql(u8, result.endpoint orelse return false, self.endpoint) or
            !std.mem.eql(u8, result.secret_value orelse self.api_key, self.api_key)) return false;
        const settings = std.json.parseFromSliceLeaky(struct { certificate_sha256: []const u8 }, allocator, result.settings_json orelse return false, .{
            .duplicate_field_behavior = .@"error",
        }) catch return false;
        return std.mem.eql(u8, settings.certificate_sha256, &self.pin);
    }
};

const SetupFlowHost = struct {
    runtime: *Runtime,
    session: *SetupSession,
    probe: ?UniFiProbe = null,

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const host: *SetupFlowHost = @ptrCast(@alignCast(ptr));
        const session = host.session;
        const ad = session.advertisement;
        if (UniFi.fromIntegration(session.integration)) |product| {
            if (ad.transport != .manual and UniFi.gatewayEndpoint(session.integration, ad) == null)
                return error.Unauthorized;
            const probe = if (host.probe) |*binding| binding else return error.Unauthorized;
            probe.verified = false;
            if (!probe.permits(product, request)) return error.Unauthorized;
            try host.ready();
            host.runtime.validateSetupDestination(session, probe.endpoint, probe.port) catch return error.InvalidConfig;
            if (ad.transport == .vendor and !host.runtime.currentGateway(ad))
                return error.Offline;
            var reply: h.TransportResponse = .{ .status = 0, .body = "" };
            try host.runtime.transport.send(request, &reply);
            if (!std.mem.eql(u8, reply.verified_peer_id orelse return error.Unauthorized, request.tls_peer.?.external_id))
                return error.Unauthorized;
            probe.verified = reply.status >= 200 and reply.status < 300;
            response.* = reply;
            return;
        }
        if (request.tls_peer) |peer| {
            // Discovered identities authenticate by CN, never by a supplied pin.
            if (peer.certificate_sha256 != null) return error.Unauthorized;
            if (ad.addresses.len == 0 or ad.expires_mono_ms <= host.runtime.clock_view.mono_ms) return error.Offline;
            const same_identity = if (std.mem.eql(u8, session.integration, "hue"))
                std.ascii.eqlIgnoreCase(peer.external_id, session.identity)
            else
                std.mem.eql(u8, peer.external_id, session.identity);
            if (request.http_peer != null or !advertises(ad, peer.endpoint) or peer.port != setupPort(session) or
                !same_identity) return error.Unauthorized;
            host.runtime.validateSetupDestination(session, peer.endpoint, peer.port) catch return error.InvalidConfig;
            return host.runtime.transport.send(request, response);
        }
        const peer = request.http_peer orelse return error.Unauthorized;
        if (request.headers.len != 0 or peer.port != 80) return error.Unauthorized;
        if (ad.transport != .manual) {
            if (ad.addresses.len == 0 or ad.expires_mono_ms <= host.runtime.clock_view.mono_ms) return error.Offline;
            if (!advertises(ad, peer.endpoint) or peer.port != setupPort(session)) return error.Unauthorized;
        }
        host.runtime.validateSetupDestination(session, peer.endpoint, peer.port) catch return error.InvalidConfig;
        return host.runtime.transport.send(request, response);
    }

    fn ready(host: *SetupFlowHost) h.DriverError!void {
        host.runtime.updateClock();
        const session = host.session;
        if (setupSessionExpired(session.last_activity_mono_ms, host.runtime.clock_view.mono_ms)) return error.Timeout;
        const ad = session.advertisement;
        if (ad.transport != .manual and ad.expires_mono_ms <= host.runtime.clock_view.mono_ms) return error.Offline;
    }

    fn dtlsOpen(ptr: *anyopaque, options: h.DtlsOpenOptions, session_id: *u64) h.DriverError!void {
        const host: *SetupFlowHost = @ptrCast(@alignCast(ptr));
        try ready(host);
        const session = host.session;
        const ad = session.advertisement;
        if (ad.transport != .manual) {
            if (ad.addresses.len == 0) return error.Offline;
            if (!advertises(ad, options.endpoint) or options.port != setupPort(session)) return error.Unauthorized;
        }
        host.runtime.validateSetupDestinationForProtocol(session, options.endpoint, options.port, .vendor_udp) catch return error.InvalidConfig;
        return host.runtime.dtls.open(options, session_id);
    }

    fn dtlsSend(ptr: *anyopaque, session_id: u64, payload: []const u8, timeout_ms: u32) h.DriverError!void {
        const host: *SetupFlowHost = @ptrCast(@alignCast(ptr));
        try ready(host);
        return host.runtime.dtls.send(session_id, payload, timeout_ms);
    }

    fn dtlsPoll(ptr: *anyopaque, session_id: u64, after_seq: u64, wait_ms: u32, max_events: u8, result: *h.DtlsPollResult) h.DriverError!void {
        const host: *SetupFlowHost = @ptrCast(@alignCast(ptr));
        try ready(host);
        return host.runtime.dtls.poll(session_id, after_seq, wait_ms, max_events, result);
    }

    fn dtlsClose(ptr: *anyopaque, session_id: u64, timeout_ms: u32) h.DriverError!void {
        const host: *SetupFlowHost = @ptrCast(@alignCast(ptr));
        try ready(host);
        return host.runtime.dtls.close(session_id, timeout_ms);
    }

    fn dtlsMintCertificate(ptr: *anyopaque, certificate: *h.DtlsCertificate) h.DriverError!void {
        const host: *SetupFlowHost = @ptrCast(@alignCast(ptr));
        try ready(host);
        return host.runtime.dtls.mintCertificate(certificate);
    }

    fn token(ptr: *anyopaque) h.StepToken {
        _ = ptr;
        var result: h.StepToken = undefined;
        fillRandom(&result);
        if (allZero(&result)) result[0] = 1;
        return result;
    }
};

const InstancePreferences = struct {
    area_id: ?h.PublicId = null,
    reauth_required: bool = false,
};

const BleCandidate = struct {
    candidate_id: []u8,
    device_key: []u8,
    identity: []u8,
    stable_identity: bool,
    generation: u64,
    advertisement: h.Advertisement,
    matches: std.ArrayList(usize) = .empty,
    last_seen_mono_ms: u64 = 0,
    expires_mono_ms: u64 = 0,

    fn deinit(self: *BleCandidate, allocator: std.mem.Allocator) void {
        allocator.free(self.candidate_id);
        allocator.free(self.device_key);
        allocator.free(self.identity);
        lan.normalize.freeAdvertisement(allocator, self.advertisement);
        self.matches.deinit(allocator);
        allocator.destroy(self);
    }
};

const BleEnrollmentRef = struct {
    endpoint: []u8,
    integration: []u8,
    external_device: []u8,
    instance_id: h.PublicId,
    driver_index: usize,
    last_reason: ble_host.EndpointReason = .none,
    last_subscriptions: usize = 0,

    fn deinit(self: *BleEnrollmentRef, allocator: std.mem.Allocator) void {
        allocator.free(self.endpoint);
        allocator.free(self.integration);
        allocator.free(self.external_device);
        allocator.destroy(self);
    }
};

const BleBinding = struct {
    fingerprint: ?[16]u8 = null,
    paired: bool = false,

    fn peer(device: ble_host.DeviceIdentity) [16]u8 {
        return hashesId(if (device.address_type == .public) "home.ble.public.v2" else "home.ble.bond.v2", &device.address);
    }

    fn fromSettings(allocator: std.mem.Allocator, settings: []const u8) !BleBinding {
        const Pin = struct { ble_peer: ?[]const u8 = null, ble_paired: bool = false };
        const parsed = std.json.parseFromSlice(Pin, allocator, settings, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        defer parsed.deinit();
        var binding = BleBinding{ .paired = parsed.value.ble_paired };
        if (parsed.value.ble_peer) |text| {
            if (text.len != 32) return error.InvalidConfig;
            var bytes: [16]u8 = undefined;
            _ = std.fmt.hexToBytes(&bytes, text) catch return error.InvalidConfig;
            binding.fingerprint = bytes;
        }
        return binding;
    }

    fn matches(self: BleBinding, device: ble_host.DeviceIdentity) bool {
        if (!device.stable() or (self.paired and !device.paired)) return false;
        if (self.fingerprint) |pin| return std.mem.eql(u8, &pin, &peer(device));
        // Legacy, explicitly configured public locators remain usable, but
        // a rotating path alone never constitutes evidence of a bond.
        return device.address_type == .public;
    }
};

const BleRotationTarget = struct {
    instance_id: h.PublicId,
    endpoint: []const u8,
    external_id: []const u8,
    pending: bool,
    require_paired: bool = false,
};

const PendingBleEnrollment = struct {
    instance_id: h.PublicId,
    driver_index: usize,
    integration: []u8,
    external_id: []u8,
    endpoint: []u8,
    binding: BleBinding,
    config_version: u16,
    settings: []u8,
    secret: ?h.SecretRef,
    next_retry_ms: u64 = 0,
    attempts: u32 = 0,

    fn deinit(self: *PendingBleEnrollment, allocator: std.mem.Allocator) void {
        allocator.free(self.integration);
        allocator.free(self.external_id);
        allocator.free(self.endpoint);
        allocator.free(self.settings);
        if (self.secret) |ref| {
            allocator.free(ref.scope);
            allocator.free(ref.key);
        }
        allocator.destroy(self);
    }
};

// Store handles are append-only, including across tombstone/reactivation.
// Retain indices, never pointers into resizable inventory arrays. Allocate
// the marks before publishing inventory so marking cannot fail mid-pump.
const DirtyIndices = struct {
    indices: std.ArrayList(u32) = .empty,
    marked: std.ArrayList(bool) = .empty,
    sorted: bool = true,

    fn reserve(self: *DirtyIndices, allocator: std.mem.Allocator, count: usize) !void {
        const old = self.marked.items.len;
        if (old >= count) return;
        try self.indices.ensureTotalCapacity(allocator, count);
        try self.marked.resize(allocator, count);
        @memset(self.marked.items[old..], false);
    }

    fn deinit(self: *DirtyIndices, allocator: std.mem.Allocator) void {
        self.marked.deinit(allocator);
        self.indices.deinit(allocator);
    }

    fn mark(self: *DirtyIndices, index: u32) void {
        if (self.marked.items[index]) return;
        self.marked.items[index] = true;
        const items = self.indices.items;
        if (items.len != 0 and items[items.len - 1] > index) self.sorted = false;
        self.indices.appendAssumeCapacity(index);
    }

    fn markAll(self: *DirtyIndices, count: usize) void {
        for (0..count) |index| self.mark(@intCast(index));
    }

    fn less(_: void, a: u32, b: u32) bool {
        return a < b;
    }

    fn ordered(self: *DirtyIndices) []const u32 {
        if (!self.sorted) std.mem.sort(u32, self.indices.items, {}, less);
        self.sorted = true;
        return self.indices.items;
    }

    fn consume(self: *DirtyIndices, count: usize) void {
        const items = self.indices.items;
        for (items[0..count]) |index| self.marked.items[index] = false;
        const remaining = items.len - count;
        if (count != 0 and remaining != 0) std.mem.copyForwards(u32, items[0..remaining], items[count..]);
        self.indices.items.len = remaining;
    }

    fn clear(self: *DirtyIndices) void {
        self.consume(self.indices.items.len);
        self.sorted = true;
    }
};

const ObservationWrite = struct {
    request: st.Request,
    symbol: [(core.OwnedValue{}).symbol.len]u8,

    fn set(self: *ObservationWrite, observation: st.Observation) void {
        self.request = .{ .op = .{ .observe = observation } };
        if (observation.value == .symbol) {
            const text = observation.value.symbol;
            @memcpy(self.symbol[0..text.len], text);
            self.request.op.observe.value.symbol = self.symbol[0..text.len];
        }
    }
};

// The writer owns the submitted prefix until completion. The rest holds
// exact snapshots during backoff, even if the same target changes again.
const ObservationWrites = struct {
    slots: []ObservationWrite = &.{},
    first: usize = 0,
    len: usize = 0,
    submitted: usize = 0,
    span: ?h.TraceSpan = null,

    fn at(self: *ObservationWrites, offset: usize) *ObservationWrite {
        return &self.slots[(self.first + offset) % self.slots.len];
    }
};

pub const Runtime = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    environ_map: *std.process.Environ.Map,
    options: Options,
    clock_view: h.Clock = .{},
    mono_start: std.Io.Timestamp,
    scratch_buf: [64 * 1024]u8 = undefined,
    scratch: h.Scratch = undefined,
    cancellation: h.Cancellation = .{},
    logger: h.Logger = .{},
    trace: h.Trace = h.Trace.initNoop(),
    command_traces: std.AutoHashMapUnmanaged(u128, CommandTrace) = .empty,
    secret_store: SecretStore,
    redact_values: [][]const u8 = &.{},
    simulator: ?Simulator = null,
    transport_client: ?TransportClient = null,
    transport: h.Transport = .{},
    dtls: h.DtlsTransport = .{},
    ble: h.BleService = .{},
    ble_host: ?*ble_host.Host = null,
    ble_system_bus: ?*ble_host.SystemBus = null,
    ble_sim: ?*ble_sim.Sim = null,
    ble_candidates: std.ArrayList(*BleCandidate) = .empty,
    ble_enrollments: std.ArrayList(*BleEnrollmentRef) = .empty,
    ble_pending: std.ArrayList(*PendingBleEnrollment) = .empty,
    ble_pump_count: u64 = 0,
    ble_stale_events: u64 = 0,
    io_service: h.IoService = undefined,
    io_initialized: bool = false,
    storage: ?*st.Storage = null,
    archive: ?*archive_runtime.ArchiveRuntime = null,
    archive_spool_dir_owned: []u8 = &.{},
    archive_projection_dir_owned: []u8 = &.{},
    ai_worker: ?*runtime_ai.AiWorker = null,
    measure: ?*runtime_measure.Measurement = null,
    engine: core.Engine = undefined,
    engine_initialized: bool = false,
    rule_engine: rules.RuleEngine = undefined,
    rule_engine_initialized: bool = false,
    rule_file: ?rule_runtime.RuleFile = null,
    pending_rule_decisions: std.ArrayListUnmanaged(PendingRuleDecision) = .empty,
    rule_event_causes: std.AutoHashMapUnmanaged(u64, i64) = .empty,
    next_history_summary_ms: u64 = 0,
    next_history_purge_ms: u64 = 0,
    history_purge_submitted_ms: ?u64 = null,
    history_purge_request: st.Request = undefined,
    sim_stimulus_last_hash: u64 = 0,
    sim_stimulus_has_hash: bool = false,
    sim_stimulus_applied: u64 = 0,
    sim_stimulus_errors: u64 = 0,
    discovery_engine: lan.Engine = undefined,
    discovery_engine_initialized: bool = false,
    discovery_index: lan.OwnedIndex = undefined,
    discovery_index_initialized: bool = false,
    discovery_interfaces: []h.Interface = &.{},
    gateway_routes_path: ?[]const u8 = null,
    scanned_gateways: GatewayTable = .{},
    discovery_integration_policies: []lan.IntegrationPolicy = &.{},
    discovery_mdns: lan.backend.SocketBackend = undefined,
    discovery_ssdp: lan.backend.SocketBackend = undefined,
    discovery_errors_reported: u64 = 0,
    discovery_announcements: ?discovery_helpers.SimulatedAnnouncementBackend = null,
    discovery_backends: []lan.Backend = &.{},
    ignored_identities: std.StringHashMapUnmanaged(void) = .empty,
    instance_preferences: std.AutoHashMapUnmanaged(u128, InstancePreferences) = .empty,
    secrets_path: []u8 = &.{},
    epoch: []u8 = &.{},
    drivers: std.ArrayList(*DriverEntry) = .empty,
    next_staleness_ms: u64 = 0,
    observation_dirty: DirtyIndices = .{},
    observation_staged_revision: std.ArrayList(u64) = .empty,
    observation_writes: ObservationWrites = .{},
    observation_checks: u64 = 0,
    last_persisted_revision: std.AutoHashMapUnmanaged(u128, u64) = .empty,
    observation_seq: std.AutoHashMapUnmanaged(u128, u64) = .empty,
    observation_flush_failures: u64 = 0,
    observation_drops: u64 = 0,
    observation_retry_at_ms: u64 = 0,
    observation_backoff_ms: u64 = 0,
    observation_warn_at_ms: u64 = 0,
    captured_conflict_command: ?[16]u8 = null,
    captured_conflict_room: [64]u8 = @splat(0),
    captured_conflict_room_len: u8 = 0,
    readback_symbol: [64]u8 = @splat(0),
    readback_symbol_len: u8 = 0,
    setup_sessions: std.ArrayList(*SetupSession) = .empty,
    snapshot_counter: u64 = 0,
    snapshot_tracker: snapshot_poll.Tracker = .{},
    scan_counter: u64 = 0,
    setup_counter: u64 = 0,
    local_peers: []ipc.PeerRule = &.{},
    remote_peers: []ipc.PeerRule = &.{},
    server: ?*ipc.Server = null,
    replication: ?*replication.BoardReplication = null,
    replication_connection_id: ?[16]u8 = null,
    replication_conn_index: ?usize = null,
    replication_challenges: std.StringHashMapUnmanaged(ReplicationChallengeBinding) = .empty,
    replication_synced_caps: std.AutoHashMapUnmanaged(u128, ReplicationSyncedCap) = .empty,
    replication_synced_devices: std.AutoHashMapUnmanaged(u128, bool) = .empty,
    replication_dirty_caps: DirtyIndices = .{},
    replication_dirty_devices: DirtyIndices = .{},
    replication_device_channels: std.ArrayList(ReplicationDeviceChannels) = .empty,
    replication_filter_generation: u32 = 0,
    replication_checks: u64 = 0,
    replication_inventory_dirty: bool = false,
    deinitialized: bool = false,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        environ_map: *std.process.Environ.Map,
        options: Options,
    ) !*Runtime {
        if (options.archive_hub_endpoint != null and
            (options.archive_injected_transport == null or options.archive_tls_ca_path == null or options.archive_sim_endpoint != null))
        {
            std.log.warn("InvalidConfig: --archive-hub-endpoint requires a verified TLS transport; this build has no production Hub transport", .{});
            return error.InvalidConfig;
        }
        const self = allocator.create(Runtime) catch return error.OutOfMemory;
        self.* = .{
            .allocator = allocator,
            .io = io,
            .environ_map = environ_map,
            .options = options,
            .mono_start = std.Io.Timestamp.now(io, .awake),
            .secret_store = SecretStore.init(allocator),
        };
        errdefer self.deinit();
        const default_secrets_path = if (options.secret_store_path) |path|
            try allocator.dupe(u8, path)
        else
            try std.fmt.allocPrint(allocator, "{s}.secrets", .{options.db_path});
        self.secrets_path = default_secrets_path;
        self.scratch = h.Scratch.init(&self.scratch_buf);
        self.logger = .{
            .context = self,
            .write_fn = logCallback,
            .min_level = .info,
            .redact_values = &.{},
        };
        // Only a missing file denotes a new store. Never seed the database
        // or allow pairing over credentials we could not read or parse.
        {
            const loaded = try secrets_file.loadFile(allocator, io, self.secrets_path);
            defer secrets_file.freeSecrets(allocator, loaded);
            for (loaded) |entry| try self.secret_store.put(entry.scope, entry.key, entry.value);
        }
        if (options.measure_path) |measure_path| {
            self.measure = runtime_measure.Measurement.init(allocator, io, measure_path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
        }
        if (options.simulator_enabled or options.simulator_state_path != null) {
            const path = options.simulator_state_path orelse return error.InvalidConfig;
            self.simulator = try Simulator.open(allocator, io, path);
            self.options.simulator_enabled = true;
            self.transport = self.simulator.?.transport();
        } else {
            const socket = options.transport_socket orelse environ_map.get("HOME_TRANSPORT_SOCKET") orelse TransportClient.default_socket;
            self.transport_client = try TransportClient.init(allocator, socket);
            self.transport = self.transport_client.?.transport();
            self.dtls = self.transport_client.?.dtlsTransport();
        }
        self.io_service = try h.IoService.init(allocator, .{
            .max_inflight = 64,
            .run_probe_selftest = self.measure != null,
            .backend = options.io_backend,
        });
        self.io_initialized = true;
        if (self.measure) |m| m.runIoWorkload(&self.io_service);

        var epoch_bytes: [8]u8 = undefined;
        fillRandom(&epoch_bytes);
        const epoch_hex = std.fmt.bytesToHex(epoch_bytes, .lower);
        self.epoch = try std.fmt.allocPrint(allocator, "boot-{s}", .{epoch_hex[0..16]});

        self.storage = try st.Storage.open(allocator, .{ .path = options.db_path });
        if (options.sim_clock_path) |clock_path| {
            self.clock_view = readSimClock(allocator, io, clock_path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
        } else {
            self.updateClock();
        }
        if (self.simulator) |*sim| sim.setClock(&self.clock_view);

        // Stage 6 cold archive: local sealing/recovery plus opt-in remote
        // export, private Dataset projection and operations dataset. Disabled
        // unless explicitly configured; a failing archive never blocks controls.
        if (options.archive_spool_dir != null or options.archive_bucket != null or
            options.archive_dataset_repo != null or options.archive_ops_enabled or
            options.archive_seal_interval_ms != 0 or options.archive_upload_interval_ms != 0)
        {
            const spool_dir = options.archive_spool_dir orelse blk: {
                const owned = std.fmt.allocPrint(allocator, "{s}.archive-spool", .{options.db_path}) catch
                    return error.OutOfMemory;
                self.archive_spool_dir_owned = owned;
                break :blk owned;
            };
            const projection_dir = options.archive_projection_dir orelse blk: {
                const owned = std.fmt.allocPrint(allocator, "{s}.dataset-projection", .{options.db_path}) catch
                    return error.OutOfMemory;
                self.archive_projection_dir_owned = owned;
                break :blk owned;
            };
            const dataset_stream = archive.schema.streamFromName(options.archive_dataset_stream) orelse
                return error.InvalidConfig;
            if (archive_runtime.ArchiveRuntime.init(
                allocator,
                io,
                self.environ_map,
                self.storage.?,
                &self.clock_view,
                .{
                    .spool_dir = spool_dir,
                    .projection_dir = projection_dir,
                    .bucket = options.archive_bucket,
                    .sim_endpoint = options.archive_sim_endpoint,
                    .hub_endpoint = options.archive_hub_endpoint,
                    .tls_ca_path = options.archive_tls_ca_path,
                    .token_ref = options.archive_token_ref,
                    .token_next_ref = options.archive_token_next_ref,
                    .device_credential_ref = options.archive_device_credential_ref,
                    .quota = .{
                        .capacity_bytes = options.archive_quota_capacity_bytes,
                        .reserved_db_bytes = options.archive_quota_reserved_db_bytes,
                        .warn_bytes = options.archive_quota_warn_bytes,
                    },
                    .dataset_repo = options.archive_dataset_repo,
                    .dataset_config_name = options.archive_dataset_config_name,
                    .dataset_stream = dataset_stream,
                    .sim_dataset_eligible = options.archive_sim_dataset_eligible,
                    .now_mono_fn = archiveMonoNow,
                    .now_mono_ctx = self,
                    .ops_enabled = options.archive_ops_enabled,
                    .ops_repo = options.archive_ops_repo,
                    .ops_sampled = options.archive_ops_sampled,
                    .ops_export_salt = options.archive_ops_export_salt,
                    .allow_sensitive = options.archive_allow_sensitive,
                    .live_channels = options.archive_live_channels,
                    .historical_channels = options.archive_historical_channels,
                    .injected_transport = options.archive_injected_transport,
                    .logger = self.logger,
                },
            )) |ar| {
                self.archive = ar;
            } else |err| {
                self.logger.warn("archive runtime disabled: {s}", .{@errorName(err)});
            }
        }

        self.trace = h.Trace.init(allocator, .{
            .clock = if (options.sim_clock_path != null) .{ .context = self, .now_fn = traceClock } else .{},
            .success_sample_every = if (options.archive_ops_enabled) 1 else 16,
            .sink = if (self.archive) |ar| ar.traceSink() else null,
        }) catch h.Trace.initNoop();

        // Stage 6 local inference worker: loopback-only, disabled by default.
        // A failing or unreachable worker never blocks local controls.
        if (options.ai_endpoint != null or options.ai_sim_fake) {
            if (runtime_ai.AiWorker.init(
                allocator,
                io,
                .{
                    .endpoint = options.ai_endpoint,
                    .model_id = options.ai_model,
                    .sim_fake = options.ai_sim_fake,
                    .request_timeout_ms = options.ai_request_timeout_ms,
                    .max_queue = options.ai_max_queue,
                    .trace = &self.trace,
                },
            )) |worker| {
                self.ai_worker = worker;
                worker.start();
            } else |err| {
                self.logger.warn("ai worker disabled: {s}", .{@errorName(err)});
            }
        }
        self.engine = core.Engine.init(allocator, .{}, self.ports());
        self.engine.clock = self.clock_view;
        self.engine.trace = &self.trace;
        self.engine_initialized = true;
        self.rule_engine = rules.RuleEngine.init(allocator, .{}, .{
            .persistence = self.rulePersistence(),
            .decisions = self.ruleDecisionSink(),
        });
        self.rule_engine_initialized = true;
        try self.rule_engine.attach(&self.engine);
        try self.initDiscovery();
        try self.initBle();

        var config_specs = ParsedConfig{ .instances = &.{} };
        if (options.config_path) |config_path| {
            const source = try readFileAllocAny(io, allocator, config_path, 1024 * 1024);
            defer allocator.free(source);
            config_specs = parseConfig(allocator, source) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
        }
        defer config_specs.deinit(allocator);

        var snapshot = self.storage.?.loadState(allocator) catch return error.StorageFailed;
        defer snapshot.deinit(allocator);

        try self.restoreState(&snapshot);

        var boot_arena = std.heap.ArenaAllocator.init(allocator);
        defer boot_arena.deinit();
        const boot_alloc = boot_arena.allocator();
        var active_specs = std.ArrayList(ActiveSpec).empty;

        // Seed and update configured instances first.
        for (config_specs.instances) |spec| {
            const driver_index = registry.driverIndex(spec.integration) orelse return error.InvalidConfig;
            const manifest = self.manifestAt(driver_index) orelse return error.InvalidConfig;
            try self.validateBootDestination(boot_alloc, driver_index, spec);
            const instance_id = core.state.instanceId(spec.integration, spec.external_id);
            _ = self.engine.state.ensureInstance(spec.integration, spec.external_id, spec.external_id) catch return error.CorruptState;
            const config_json = serializeInstanceSpec(boot_alloc, spec) catch return error.OutOfMemory;
            const secret_ref_text: ?[]const u8 = if (spec.secret_scope) |scope|
                std.fmt.allocPrint(boot_alloc, "{s}:{s}", .{ scope, spec.secret_key.? }) catch return error.OutOfMemory
            else
                null;
            var revision: u64 = 1;
            var enabled = true;
            var alias: ?[]const u8 = null;
            for (snapshot.instances) |loaded| {
                if (loaded.id.eql(instance_id)) {
                    enabled = loaded.enabled;
                    alias = loaded.alias;
                    if (!std.mem.eql(u8, loaded.config_json, config_json) or
                        !optionalTextEql(loaded.secret_ref, secret_ref_text))
                    {
                        revision = loaded.revision + 1;
                    } else {
                        revision = loaded.revision;
                    }
                    break;
                }
            }
            self.storage.?.putInstance(.{
                .id = instance_id,
                .integration = spec.integration,
                .external_id = spec.external_id,
                .config_version = manifest.config_version,
                .config_json = config_json,
                .secret_ref = secret_ref_text,
                .revision = revision,
                .enabled = enabled,
                .alias = alias,
                .tombstoned = false,
                .updated_utc_ms = self.clock_view.utc_ms,
            }) catch return error.StorageFailed;
            try active_specs.append(boot_alloc, .{
                .instance_id = instance_id,
                .driver_index = driver_index,
                .config = .{
                    .integration_id = spec.integration,
                    .config_version = manifest.config_version,
                    .external_id = spec.external_id,
                    .endpoint = spec.endpoint,
                    .port = spec.port,
                    .secret = if (spec.secret_scope) |scope| .{ .scope = scope, .key = spec.secret_key.? } else null,
                    .settings = spec.settings_json,
                },
            });
        }

        // Restore and activate instances persisted in the database but absent
        // from the current configuration file.
        for (snapshot.instances) |loaded| {
            if (loaded.tombstoned) continue;
            var configured = false;
            for (active_specs.items) |active| {
                if (active.instance_id.eql(loaded.id)) {
                    configured = true;
                    break;
                }
            }
            if (configured) continue;
            const driver_index = registry.driverIndex(loaded.integration) orelse {
                self.logger.warn("skipping instance with unavailable driver", .{});
                if (self.engine.state.instanceById(loaded.id)) |instance| instance.reachability = .@"unreachable";
                continue;
            };
            const spec = parseSingleInstance(boot_alloc, loaded.config_json) catch {
                self.logger.warn("skipping instance with invalid persisted configuration", .{});
                continue;
            };
            if (!std.mem.eql(u8, spec.integration, loaded.integration) or
                !std.mem.eql(u8, spec.external_id, loaded.external_id)) return error.InvalidConfig;
            try self.validateBootDestination(boot_alloc, driver_index, spec);
            try active_specs.append(boot_alloc, .{
                .instance_id = loaded.id,
                .driver_index = driver_index,
                .config = .{
                    .integration_id = spec.integration,
                    .config_version = loaded.config_version,
                    .external_id = spec.external_id,
                    .endpoint = spec.endpoint,
                    .port = spec.port,
                    .secret = if (spec.secret_scope) |scope| .{ .scope = scope, .key = spec.secret_key.? } else null,
                    .settings = spec.settings_json,
                },
            });
        }

        // Scoped secrets are resolved from the environment once at boot.
        for (active_specs.items) |active| {
            const secret_ref = active.config.secret orelse continue;
            const env_name = secretEnvName(allocator, secret_ref.scope, secret_ref.key) catch return error.OutOfMemory;
            defer allocator.free(env_name);
            if (self.environ_map.get(env_name)) |value| {
                self.secret_store.put(secret_ref.scope, secret_ref.key, value) catch return error.OutOfMemory;
            } else if (!self.secret_store.contains(secret_ref.scope, secret_ref.key)) {
                self.logger.warn("configured secret is unavailable", .{});
            }
        }
        try self.refreshRedaction();

        // Seed verified locators for configured/restored instances so later
        // announcements at a new address require identity verification rather
        // than being treated as a fresh unpaired candidate.
        for (active_specs.items) |active| {
            const manifest = self.manifestAt(active.driver_index) orelse continue;
            self.seedConfiguredLocator(manifest, active.config);
        }

        try self.restoreBleEnrollments(active_specs.items);

        // Instantiate and initialize each driver, then atomically enumerate and
        // refresh its inventory before serving IPC.
        for (active_specs.items) |*active| {
            const entry = allocator.create(DriverEntry) catch return error.OutOfMemory;
            entry.* = .{
                .instance_id = active.instance_id,
                .driver_index = active.driver_index,
                .settings_json = allocator.dupe(u8, active.config.settings) catch {
                    allocator.destroy(entry);
                    return error.OutOfMemory;
                },
            };
            var context = self.makeContext();
            self.scratch.reset();
            self.cancellation.reset();
            self.updateClock();
            self.setSimulatorSecretForConfig(active.config);
            defer self.clearSimulatorSecret();
            registry.initDriver(entry.driver_index, &context, active.config, &entry.any) catch |err| {
                allocator.free(entry.settings_json);
                allocator.destroy(entry);
                self.logger.warn("driver init failed for {s}: {s}", .{ self.driverIdAt(active.driver_index), @errorName(err) });
                if (self.engine.state.instanceById(active.instance_id)) |instance| instance.reachability = .@"unreachable";
                continue;
            };
            entry.initialized = true;
            try self.drivers.append(allocator, entry);
        }

        for (self.drivers.items) |entry| {
            try self.enumerateDriver(entry);
            self.configureDriverPolicy(entry);
        }
        self.configureLocalGrants();
        for (self.drivers.items) |entry| {
            _ = self.refreshDriver(entry);
            entry.next_refresh_ms = self.clock_view.mono_ms + options.refresh_interval_ms;
            entry.next_reconcile_ms = self.clock_view.mono_ms + options.reconcile_interval_ms;
        }
        // The first real exchanges also check socket availability. Do not
        // issue a dummy connection or mistake a single offline device for a
        // failed IPC service. BLE-only and unconfigured boots need no socket.
        if (self.transport_client) |*client| {
            if (client.socket_unavailable) {
                self.logger.warn("device transport unavailable; check home-http-transport and HOME_TRANSPORT_SOCKET", .{});
                return error.TransportUnavailable;
            }
        }
        self.pump() catch return error.Internal;
        self.syncClimateSetpoints();
        try self.reconcileInFlightCommands();
        self.flushObservations();
        try self.initRules(&snapshot);
        self.initReplication(.{ .ptr = self, .resolve_fn = replicationProjectionId }) catch |err| switch (err) {
            error.ProjectionUnavailable => self.logger.warn("remote replication disabled: projection identity unavailable", .{}),
            else => return err,
        };
        self.next_history_summary_ms = if (options.history_summary_interval_ms != 0)
            self.clock_view.mono_ms +| options.history_summary_interval_ms
        else
            0;
        if (options.history_purge_interval_ms != 0) {
            const delay = try self.storage.?.historyPurgeDelay(self.clock_view.utc_ms, options.history_purge_interval_ms);
            self.next_history_purge_ms = self.clock_view.mono_ms +| delay;
        }
        if (self.measure) |m| m.noteInitDone(runtime_measure.nowNs());
        return self;
    }

    const ActiveSpec = struct {
        instance_id: h.PublicId,
        driver_index: usize,
        config: h.InstanceConfig,
    };

    fn optionalTextEql(a: ?[]const u8, b: ?[]const u8) bool {
        if (a == null and b == null) return true;
        if (a == null or b == null) return false;
        return std.mem.eql(u8, a.?, b.?);
    }

    fn manifestAt(_: *Runtime, index: usize) ?h.Manifest {
        const list: []const h.Manifest = registry.manifests[0..];
        if (index >= list.len) return null;
        return list[index];
    }

    fn seedConfiguredLocator(self: *Runtime, manifest: h.Manifest, config: h.InstanceConfig) void {
        if (config.endpoint.len == 0) return;
        for (manifest.matches) |match| {
            const transport: h.TransportKind = switch (match) {
                .mdns => .mdns,
                .ssdp => .ssdp,
                .vendor => .vendor,
                .ble => continue,
            };
            const service = switch (match) {
                .mdns, .ssdp, .vendor => |name| name,
                .ble => unreachable,
            };
            self.discovery_engine.seedVerified(config.integration_id, config.external_id, .{
                .transport = transport,
                .interface = self.discovery_interfaces[0].name,
                .service_type = service,
                .instance_name = config.external_id,
                .addresses = &.{config.endpoint},
                .port = config.port,
                .attributes = config.settings,
                .expires_mono_ms = self.clock_view.mono_ms + std.time.ms_per_day,
            }) catch {};
            break;
        }
    }

    fn metaAt(_: *Runtime, index: usize) ?registry.DriverMeta {
        const list: []const registry.DriverMeta = registry.drivers[0..];
        if (index >= list.len) return null;
        return list[index];
    }

    fn effectiveBleAdapters(self: *const Runtime) []const []const u8 {
        if (self.options.ble_adapters.len != 0) return self.options.ble_adapters;
        return default_ble_adapters[0..];
    }

    fn manifestHasBleMatch(manifest: h.Manifest) bool {
        for (manifest.matches) |match| {
            if (match == .ble) return true;
        }
        return false;
    }

    fn isBleDriver(meta: registry.DriverMeta) bool {
        return meta.has(.on_advertisement) or meta.has(.on_gatt_value);
    }

    fn isBleIntegration(self: *Runtime, driver_index: usize) bool {
        const meta = self.metaAt(driver_index) orelse return false;
        return isBleDriver(meta) and manifestHasBleMatch(meta.manifest);
    }

    fn bleCandidateIdentity(allocator: std.mem.Allocator, device: ble_host.DeviceIdentity) ![]u8 {
        if (!device.stable()) return generatePrefixedId(allocator, "unbound");
        const id = BleBinding.peer(device);
        var buf: [32]u8 = undefined;
        const text = encodeHex16(id, &buf);
        return std.fmt.allocPrint(allocator, "ble-{s}", .{text});
    }

    fn bleVerificationToken(allocator: std.mem.Allocator, external_id: []const u8) ![]u8 {
        const id = hashesId("home.ble.verify.v1", external_id);
        var buf: [32]u8 = undefined;
        const text = encodeHex16(id, &buf);
        return std.fmt.allocPrint(allocator, "owner-{s}", .{text});
    }

    fn bleAdapterFromDeviceKey(device_key: []const u8) []const u8 {
        const prefix = "/org/bluez/";
        if (!std.mem.startsWith(u8, device_key, prefix)) return "ble";
        const rest = device_key[prefix.len..];
        if (std.mem.indexOfScalar(u8, rest, '/')) |index| {
            if (index != 0) return rest[0..index];
        }
        return if (rest.len != 0) rest else "ble";
    }

    fn validCandidateText(text: []const u8, max_len: usize) bool {
        if (text.len == 0 or text.len > max_len) return false;
        if (!std.unicode.utf8ValidateSlice(text)) return false;
        for (text) |character| {
            if (character < 0x20 or character == 0x7f) return false;
        }
        return true;
    }

    fn buildBleCandidateAdvertisement(
        self: *Runtime,
        device_key: []const u8,
        report: h.BleReport,
        matches: []const ble_host.MatchedDriver,
        now_mono_ms: u64,
    ) !h.Advertisement {
        const allocator = self.allocator;
        const adapter = bleAdapterFromDeviceKey(device_key);
        const interface = allocator.dupe(u8, adapter) catch return error.OutOfMemory;
        errdefer allocator.free(interface);

        var service_label: []u8 = undefined;
        if (report.service_uuids.len != 0) {
            var uuid_buf: [36]u8 = undefined;
            const text = ble_host.codec_public.formatUuid(report.service_uuids[0], &uuid_buf);
            service_label = allocator.dupe(u8, text) catch return error.OutOfMemory;
        } else if (report.manufacturer_records.len != 0) {
            service_label = std.fmt.allocPrint(allocator, "company:{d}", .{report.manufacturer_records[0].company_id}) catch return error.OutOfMemory;
        } else {
            service_label = allocator.dupe(u8, "ble") catch return error.OutOfMemory;
        }
        errdefer allocator.free(service_label);

        const fallback_name = if (matches.len != 0) blk: {
            if (self.metaAt(matches[0].driver_index)) |meta| {
                if (validCandidateText(meta.manifest.name, 128)) break :blk meta.manifest.name;
            }
            break :blk "BLE device";
        } else "BLE device";
        const instance_name = if (report.name) |name|
            if (validCandidateText(name, 128))
                allocator.dupe(u8, name) catch return error.OutOfMemory
            else
                allocator.dupe(u8, fallback_name) catch return error.OutOfMemory
        else
            allocator.dupe(u8, fallback_name) catch return error.OutOfMemory;
        errdefer allocator.free(instance_name);

        const attributes = allocator.dupe(u8, "") catch return error.OutOfMemory;
        errdefer allocator.free(attributes);
        const addresses = allocator.alloc([]const u8, 0) catch return error.OutOfMemory;
        errdefer allocator.free(addresses);

        return .{
            .transport = .ble,
            .interface = interface,
            .service_type = service_label,
            .instance_name = instance_name,
            .addresses = addresses,
            .port = null,
            .attributes = attributes,
            .expires_mono_ms = now_mono_ms +| ble_candidate_ttl_ms,
        };
    }

    fn findBleCandidateByKey(self: *Runtime, device_key: []const u8) ?*BleCandidate {
        for (self.ble_candidates.items) |candidate| {
            if (std.mem.eql(u8, candidate.device_key, device_key)) return candidate;
        }
        return null;
    }

    fn findBleCandidateById(self: *Runtime, candidate_id: []const u8) ?*BleCandidate {
        for (self.ble_candidates.items) |candidate| {
            if (std.mem.eql(u8, candidate.candidate_id, candidate_id)) return candidate;
        }
        return null;
    }

    fn updateBleCandidate(
        self: *Runtime,
        device_key: []const u8,
        report: h.BleReport,
        matches: []const ble_host.MatchedDriver,
        now_mono_ms: u64,
    ) !void {
        const host = self.ble_host orelse return;
        const device = host.deviceIdentity(device_key) orelse return;
        if (matches.len == 0 or device.address_type == .unknown or !std.mem.eql(u8, report.address, &device.address) or
            report.address_type != device.address_type) return;
        const allocator = self.allocator;
        const existing = self.findBleCandidateByKey(device_key);
        if (existing == null and self.ble_candidates.items.len >= max_ble_candidates) {
            for (self.ble_candidates.items, 0..) |candidate, index| {
                if (candidate.expires_mono_ms > now_mono_ms and host.deviceIdentity(candidate.device_key) != null) continue;
                _ = self.ble_candidates.swapRemove(index);
                candidate.deinit(allocator);
                break;
            } else return;
        }
        const advertisement = try self.buildBleCandidateAdvertisement(device_key, report, matches, now_mono_ms);
        errdefer lan.normalize.freeAdvertisement(allocator, advertisement);
        const candidate = if (existing) |record| blk: {
            try record.matches.ensureTotalCapacity(allocator, matches.len);
            if (record.generation != device.generation or record.stable_identity != device.stable()) {
                const id = try generatePrefixedId(allocator, "cand");
                errdefer allocator.free(id);
                const identity = try bleCandidateIdentity(allocator, device);
                allocator.free(record.candidate_id);
                allocator.free(record.identity);
                record.candidate_id = id;
                record.identity = identity;
            }
            lan.normalize.freeAdvertisement(allocator, record.advertisement);
            record.matches.clearRetainingCapacity();
            break :blk record;
        } else blk: {
            try self.ble_candidates.ensureUnusedCapacity(allocator, 1);
            const record = try allocator.create(BleCandidate);
            errdefer allocator.destroy(record);
            const key = try allocator.dupe(u8, device_key);
            errdefer allocator.free(key);
            const id = try generatePrefixedId(allocator, "cand");
            errdefer allocator.free(id);
            const identity = try bleCandidateIdentity(allocator, device);
            errdefer allocator.free(identity);
            record.* = .{
                .candidate_id = id,
                .device_key = key,
                .identity = identity,
                .generation = device.generation,
                .stable_identity = device.stable(),
                .advertisement = advertisement,
            };
            try record.matches.ensureTotalCapacity(allocator, matches.len);
            self.ble_candidates.appendAssumeCapacity(record);
            break :blk record;
        };
        candidate.generation = device.generation;
        candidate.stable_identity = device.stable();
        candidate.advertisement = advertisement;
        candidate.last_seen_mono_ms = report.last_seen_mono_ms;
        candidate.expires_mono_ms = advertisement.expires_mono_ms;
        for (matches) |matched| {
            if (matched.driver_index >= registry.drivers.len) continue;
            if (std.mem.findScalar(usize, candidate.matches.items, matched.driver_index) == null)
                candidate.matches.appendAssumeCapacity(matched.driver_index);
        }
    }

    fn findBleEnrollmentRef(self: *Runtime, endpoint: []const u8) ?*BleEnrollmentRef {
        for (self.ble_enrollments.items) |ref| {
            if (std.mem.eql(u8, ref.endpoint, endpoint)) return ref;
        }
        return null;
    }

    fn addBleEnrollmentRef(
        self: *Runtime,
        endpoint: []const u8,
        integration: []const u8,
        external_device: []const u8,
        instance_id: h.PublicId,
        driver_index: usize,
    ) !*BleEnrollmentRef {
        if (self.findBleEnrollmentRef(endpoint)) |existing| return existing;
        const ref = self.allocator.create(BleEnrollmentRef) catch return error.OutOfMemory;
        errdefer self.allocator.destroy(ref);
        const endpoint_copy = self.allocator.dupe(u8, endpoint) catch return error.OutOfMemory;
        errdefer self.allocator.free(endpoint_copy);
        const integration_copy = self.allocator.dupe(u8, integration) catch return error.OutOfMemory;
        errdefer self.allocator.free(integration_copy);
        const external_copy = self.allocator.dupe(u8, external_device) catch return error.OutOfMemory;
        errdefer self.allocator.free(external_copy);
        ref.* = .{
            .endpoint = endpoint_copy,
            .integration = integration_copy,
            .external_device = external_copy,
            .instance_id = instance_id,
            .driver_index = driver_index,
        };
        self.ble_enrollments.append(self.allocator, ref) catch return error.OutOfMemory;
        return ref;
    }

    fn removeBleEnrollmentRef(self: *Runtime, endpoint: []const u8) void {
        var index: usize = 0;
        while (index < self.ble_enrollments.items.len) {
            if (std.mem.eql(u8, self.ble_enrollments.items[index].endpoint, endpoint)) {
                const ref = self.ble_enrollments.orderedRemove(index);
                ref.deinit(self.allocator);
                return;
            }
            index += 1;
        }
    }

    fn tryEnrollConfigured(
        self: *Runtime,
        integration: []const u8,
        driver_index: usize,
        external_id: []const u8,
        endpoint: []const u8,
        instance_id: h.PublicId,
        binding: BleBinding,
        now_mono_ms: u64,
    ) !void {
        const host = self.ble_host orelse return error.Offline;
        if (host.enrollmentView(endpoint)) |view| {
            if (view.driver_index != driver_index or !std.mem.eql(u8, view.external_device, external_id)) return error.DuplicateInstance;
            _ = try self.addBleEnrollmentRef(endpoint, integration, external_id, instance_id, driver_index);
            return;
        }
        const device = host.deviceIdentity(endpoint) orelse return error.Offline;
        if (!binding.matches(device) or host.hasBinding(endpoint)) return error.IdentityMismatch;
        const token = try bleVerificationToken(self.allocator, external_id);
        defer self.allocator.free(token);
        host.enroll(.{
            .integration_id = integration,
            .driver_index = driver_index,
            .external_device = external_id,
            .endpoint = endpoint,
            .device_path = endpoint,
            .identity = if (device.address_type == .random) .bluez_bonded else .verified_device,
            .verification_token = token,
            .security = .{ .require_paired = binding.paired, .require_encryption = binding.paired },
            .writes_enabled = false,
            .auto_reconnect = true,
            .connect_on_enroll = true,
        }, now_mono_ms) catch |err| return err;
        errdefer host.revokeEnrollment(endpoint, now_mono_ms);
        _ = try self.addBleEnrollmentRef(endpoint, integration, external_id, instance_id, driver_index);
    }

    fn queuePendingBle(self: *Runtime, spec: ActiveSpec, binding: BleBinding) !void {
        for (self.ble_pending.items) |pending| {
            if (pending.instance_id.eql(spec.instance_id)) return;
        }
        if (self.ble_pending.items.len >= max_ble_enrollments) return;
        const pending = self.allocator.create(PendingBleEnrollment) catch return error.OutOfMemory;
        errdefer self.allocator.destroy(pending);
        const integration = self.allocator.dupe(u8, spec.config.integration_id) catch return error.OutOfMemory;
        errdefer self.allocator.free(integration);
        const external_id = self.allocator.dupe(u8, spec.config.external_id) catch return error.OutOfMemory;
        errdefer self.allocator.free(external_id);
        const endpoint = self.allocator.dupe(u8, spec.config.endpoint) catch return error.OutOfMemory;
        errdefer self.allocator.free(endpoint);
        const settings = try self.allocator.dupe(u8, spec.config.settings);
        errdefer self.allocator.free(settings);
        const secret: ?h.SecretRef = if (spec.config.secret) |ref| blk: {
            const scope = try self.allocator.dupe(u8, ref.scope);
            errdefer self.allocator.free(scope);
            break :blk .{ .scope = scope, .key = try self.allocator.dupe(u8, ref.key) };
        } else null;
        errdefer if (secret) |ref| {
            self.allocator.free(ref.scope);
            self.allocator.free(ref.key);
        };
        pending.* = .{
            .instance_id = spec.instance_id,
            .driver_index = spec.driver_index,
            .integration = integration,
            .external_id = external_id,
            .endpoint = endpoint,
            .binding = binding,
            .settings = settings,
            .secret = secret,
            .config_version = spec.config.config_version,
            .next_retry_ms = self.clock_view.mono_ms +| ble_retry_interval_ms,
        };
        self.ble_pending.append(self.allocator, pending) catch return error.OutOfMemory;
    }

    fn restoreBleEnrollments(self: *Runtime, specs: []const ActiveSpec) !void {
        if (self.ble_host == null) return;
        const now = self.clock_view.mono_ms;
        for (specs) |spec| {
            const manifest = self.manifestAt(spec.driver_index) orelse continue;
            if (!manifestHasBleMatch(manifest)) continue;
            const meta = self.metaAt(spec.driver_index) orelse continue;
            if (!isBleDriver(meta)) continue;
            if (spec.config.endpoint.len == 0) continue;
            const binding = BleBinding.fromSettings(self.allocator, spec.config.settings) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    self.logger.warn("BLE enrollment skipped for {s}: invalid identity settings", .{spec.config.integration_id});
                    continue;
                },
            };
            self.tryEnrollConfigured(
                spec.config.integration_id,
                spec.driver_index,
                spec.config.external_id,
                spec.config.endpoint,
                spec.instance_id,
                binding,
                now,
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    self.logger.warn("BLE enrollment deferred for {s}: {s}", .{ spec.config.integration_id, @errorName(err) });
                    try self.queuePendingBle(spec, binding);
                },
            };
        }
        for (0..3) |_| self.blePump();
    }

    // The battery driver refuses initialization without an authorized
    // subscription. If BlueZ was missing at boot, restore the driver as well
    // as the host enrollment as soon as its original identity is available.
    fn prepareBleDriver(self: *Runtime, id: h.PublicId, index: usize, settings: []u8, config: h.InstanceConfig) !*DriverEntry {
        try self.drivers.ensureUnusedCapacity(self.allocator, 1);
        const entry = try self.allocator.create(DriverEntry);
        errdefer self.allocator.destroy(entry);
        entry.* = .{ .instance_id = id, .driver_index = index, .settings_json = settings };
        var context = self.makeContext();
        self.scratch.reset();
        self.cancellation.reset();
        try registry.initDriver(index, &context, config, &entry.any);
        entry.initialized = true;
        return entry;
    }

    fn activateBleDriver(self: *Runtime, entry: *DriverEntry) void {
        self.drivers.appendAssumeCapacity(entry);
        self.enumerateDriver(entry) catch |err| self.logger.warn("BLE inventory persistence failed: {s}", .{@errorName(err)});
        self.configureDriverPolicy(entry);
        self.configureLocalGrants();
        entry.next_refresh_ms = self.clock_view.mono_ms +| self.options.refresh_interval_ms;
        entry.next_reconcile_ms = self.clock_view.mono_ms +| self.options.reconcile_interval_ms;
    }

    fn resumeBleEnrollment(self: *Runtime, pending: *PendingBleEnrollment, now: u64) !void {
        try self.tryEnrollConfigured(pending.integration, pending.driver_index, pending.external_id, pending.endpoint, pending.instance_id, pending.binding, now);
        if (self.findDriverByInstance(pending.instance_id) != null) return;
        errdefer {
            self.ble_host.?.revokeEnrollment(pending.endpoint, now);
            self.removeBleEnrollmentRef(pending.endpoint);
        }
        self.blePump();
        const entry = try self.prepareBleDriver(pending.instance_id, pending.driver_index, pending.settings, .{
            .integration_id = pending.integration,
            .external_id = pending.external_id,
            .endpoint = pending.endpoint,
            .config_version = pending.config_version,
            .settings = pending.settings,
            .secret = pending.secret,
        });
        pending.settings = &.{};
        self.activateBleDriver(entry);
        _ = self.refreshDriver(entry);
    }

    fn retryPendingBleEnrollments(self: *Runtime) !void {
        if (self.ble_host == null) return;
        const now = self.clock_view.mono_ms;
        var processed: usize = 0;
        var changed = false;
        var index: usize = 0;
        while (index < self.ble_pending.items.len and processed < 8) {
            const pending = self.ble_pending.items[index];
            if (now < pending.next_retry_ms or self.bleRestoreInProgress(pending.instance_id)) {
                index += 1;
                continue;
            }
            processed += 1;
            var retry = self.trace.start(null, .transport_retry);
            var retry_outcome: h.trace.Outcome = .failed;
            defer retry.finish(retry_outcome);
            self.resumeBleEnrollment(pending, now) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                pending.next_retry_ms = now +| ble_retry_interval_ms;
                pending.attempts +|= 1;
                index += 1;
                continue;
            };
            const removed = self.ble_pending.orderedRemove(index);
            removed.deinit(self.allocator);
            changed = true;
            retry_outcome = .ok;
        }
        if (changed) self.blePump();
    }

    fn bleScanRelevant(self: *Runtime, integrations: ?[]const []const u8) bool {
        if (registry.service_index.ble.len == 0) return false;
        const requested = integrations orelse return true;
        for (requested) |name| {
            const index = registry.driverIndex(name) orelse continue;
            if (self.isBleIntegration(index)) return true;
        }
        return false;
    }

    fn writeBleStatusJson(self: *Runtime, writer: *std.Io.Writer) !void {
        writer.writeByte('{') catch return error.OutOfMemory;
        if (self.ble_host) |host| {
            const status = host.bleStatus();
            writer.print("\"enabled\":{s},\"scanning\":{s},\"active_scan_used\":{s},\"selected_adapters\":{d},\"reason\":\"{s}\"", .{
                if (status.enabled) "true" else "false",
                if (status.scanning) "true" else "false",
                if (status.active_scan_used) "true" else "false",
                status.selected_adapters,
                @tagName(status.reason),
            }) catch return error.OutOfMemory;

            writer.writeAll(",\"adapters\":[") catch return error.OutOfMemory;
            const adapters = self.effectiveBleAdapters();
            for (adapters, 0..) |adapter_id, adapter_index| {
                if (adapter_index != 0) writer.writeByte(',') catch return error.OutOfMemory;
                writer.writeAll("{\"adapter_id\":") catch return error.OutOfMemory;
                try writeJsonString(writer, adapter_id);
                if (host.adapterStatus(adapter_id)) |adapter| {
                    writer.print(",\"state\":\"{s}\",\"reason\":\"{s}\",\"powered\":{s},\"blocked\":{s},\"active_scan_used\":{s},\"scan_started_by_us\":{s},\"last_retry_mono_ms\":{d}}}", .{
                        @tagName(adapter.state),
                        @tagName(adapter.reason),
                        if (adapter.powered) "true" else "false",
                        if (adapter.blocked) "true" else "false",
                        if (adapter.active_scan_used) "true" else "false",
                        if (adapter.scan_started_by_us) "true" else "false",
                        adapter.last_retry_mono_ms,
                    }) catch return error.OutOfMemory;
                } else {
                    writer.writeAll(",\"state\":\"absent\",\"reason\":\"adapter_absent\"}") catch return error.OutOfMemory;
                }
            }
            writer.writeByte(']') catch return error.OutOfMemory;

            const stats = host.statsSnapshot();
            writer.print(",\"stats\":{{\"bus_connects\":{d},\"bus_disconnects\":{d},\"bluez_restarts\":{d},\"adapter_start_denied\":{d},\"adapter_start_failures\":{d},\"enrollments\":{d},\"enroll_rejections\":{d},\"pair_attempts\":{d},\"pair_failures\":{d},\"connect_attempts\":{d},\"connect_failures\":{d},\"disconnects\":{d},\"gatt_reads\":{d},\"gatt_read_failures\":{d},\"gatt_subscribes\":{d},\"gatt_unsubscribes\":{d},\"gatt_writes\":{d},\"gatt_unauthorized_writes\":{d},\"security_rejections\":{d},\"stale_notifications_dropped\":{d},\"duplicate_reports\":{d},\"freshness_events\":{d},\"malformed_reports\":{d},\"reports_emitted\":{d},\"reports_matched\":{d},\"reports_unmatched\":{d},\"callback_drops\":{d},\"callback_errors\":{d},\"tracked_devices\":{d},\"tracked_enrollments\":{d},\"pump_count\":{d},\"stale_events\":{d}}}", .{
                stats.bus_connects,
                stats.bus_disconnects,
                stats.bluez_restarts,
                stats.adapter_start_denied,
                stats.adapter_start_failures,
                stats.enrollments,
                stats.enroll_rejections,
                stats.pair_attempts,
                stats.pair_failures,
                stats.connect_attempts,
                stats.connect_failures,
                stats.disconnects,
                stats.gatt_reads,
                stats.gatt_read_failures,
                stats.gatt_subscribes,
                stats.gatt_unsubscribes,
                stats.gatt_writes,
                stats.gatt_unauthorized_writes,
                stats.security_rejections,
                stats.stale_notifications_dropped,
                stats.duplicate_reports,
                stats.freshness_events,
                stats.malformed_reports,
                stats.reports_emitted,
                stats.reports_matched,
                stats.reports_unmatched,
                stats.callback_drops,
                stats.callback_errors,
                host.trackedDeviceCount(),
                host.trackedEnrollmentCount(),
                self.ble_pump_count,
                self.ble_stale_events,
            }) catch return error.OutOfMemory;
        } else {
            writer.writeAll("\"enabled\":false,\"scanning\":false,\"active_scan_used\":false,\"selected_adapters\":0,\"reason\":\"bluez_unavailable\",\"adapters\":[],\"stats\":{}") catch return error.OutOfMemory;
        }
        writer.writeAll(",\"enrollments\":[") catch return error.OutOfMemory;
        for (self.ble_enrollments.items, 0..) |ref, index| {
            if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
            const view = if (self.ble_host) |host| host.enrollmentView(ref.endpoint) else null;
            writer.writeAll("{\"integration\":") catch return error.OutOfMemory;
            try writeJsonString(writer, ref.integration);
            writer.writeAll(",\"external_device\":") catch return error.OutOfMemory;
            try writeJsonString(writer, ref.external_device);
            writer.writeAll(",\"endpoint\":") catch return error.OutOfMemory;
            try writeJsonString(writer, ref.endpoint);
            writer.writeAll(",\"state\":\"") catch return error.OutOfMemory;
            if (view) |value| {
                writer.writeAll(@tagName(value.state)) catch return error.OutOfMemory;
            } else {
                writer.writeAll("disconnected") catch return error.OutOfMemory;
            }
            writer.writeAll("\",\"reason\":\"") catch return error.OutOfMemory;
            writer.writeAll(@tagName(ref.last_reason)) catch return error.OutOfMemory;
            writer.print("\",\"subscriptions\":{d},\"verified\":{s},\"rotation_pending\":{s},\"writes_enabled\":{s}}}", .{
                ref.last_subscriptions,
                if (view) |value| (if (value.verified) "true" else "false") else "false",
                if (view) |value| (if (value.rotation_pending) "true" else "false") else "false",
                if (view) |value| (if (value.writes_enabled) "true" else "false") else "false",
            }) catch return error.OutOfMemory;
        }
        writer.writeAll("]}") catch return error.OutOfMemory;
    }

    fn initBle(self: *Runtime) !void {
        var bus: ble_host.Bus = .{};
        var have_bus = false;
        if (self.options.ble_bus) |injected| {
            bus = injected;
            have_bus = true;
        } else if (self.options.simulate_bluez_path) |path| {
            const sim = ble_sim.Sim.init(self.allocator, self.io, path) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
            self.ble_sim = sim;
            bus = sim.bus();
            have_bus = true;
        } else {
            const system_bus = ble_host.SystemBus.init(self.allocator, ble_host.dbus_public.default_socket_path) catch |err| {
                self.logger.warn("BLE disabled: BlueZ system bus unavailable: {s}", .{@errorName(err)});
                return;
            };
            self.ble_system_bus = system_bus;
            bus = system_bus.bus();
            have_bus = true;
        }
        if (!have_bus) return;

        const generated = registry.service_index.ble;
        const entries = self.allocator.alloc(ble_host.BleIndexEntry, generated.len) catch return error.OutOfMemory;
        defer self.allocator.free(entries);
        for (generated, 0..) |entry, index| {
            entries[index] = .{
                .service_uuid = entry.service_uuid,
                .company_id = entry.company_id,
                .manufacturer_prefix = entry.manufacturer_prefix,
                .driver_id = entry.driver_id,
                .driver_index = entry.driver_index,
            };
        }
        const host = self.allocator.create(ble_host.Host) catch return error.OutOfMemory;
        errdefer self.allocator.destroy(host);
        host.* = ble_host.Host.init(self.allocator, .{
            .selected_adapters = self.effectiveBleAdapters(),
            .scan = .{
                .transport = self.options.ble_scan_transport,
                .passive_only = self.options.ble_passive_scan,
            },
            .scan_on_start = true,
            .clock = &self.clock_view,
            .logger = self.logger,
        }, entries, bus, .{
            .context = self,
            .on_report = bleReportHook,
            .on_gatt_value = bleGattHook,
            .on_freshness = bleFreshnessHook,
            .on_adapter_status = bleAdapterStatusHook,
            .on_endpoint_status = bleEndpointStatusHook,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.logger.warn("BLE host disabled: {s}", .{@errorName(err)});
                return;
            },
        };
        self.ble_host = host;
        self.ble = host.bleService();
        host.start(self.clock_view.mono_ms);
        for (0..3) |_| self.blePump();
    }

    fn deinitBle(self: *Runtime) void {
        self.ble = .{};
        if (self.ble_host) |host| {
            host.deinit();
            self.allocator.destroy(host);
            self.ble_host = null;
        }
        if (self.ble_system_bus) |system_bus| {
            system_bus.deinit();
            self.ble_system_bus = null;
        }
        if (self.ble_sim) |sim| {
            sim.destroy();
            self.ble_sim = null;
        }
        for (self.ble_candidates.items) |candidate| candidate.deinit(self.allocator);
        self.ble_candidates.deinit(self.allocator);
        self.ble_candidates = .empty;
        for (self.ble_enrollments.items) |ref| ref.deinit(self.allocator);
        self.ble_enrollments.deinit(self.allocator);
        self.ble_enrollments = .empty;
        for (self.ble_pending.items) |pending| pending.deinit(self.allocator);
        self.ble_pending.deinit(self.allocator);
        self.ble_pending = .empty;
    }

    fn blePump(self: *Runtime) void {
        self.updateClock();
        // A cancelled or timed-out approval must not start pairing when a
        // delayed ServicesResolved signal arrives during this pump.
        self.expireSetupSessions();
        if (self.ble_sim) |sim| sim.sync();
        if (self.ble_host) |host| {
            host.tick(self.clock_view.mono_ms);
            _ = host.drainCallbacks();
        }
        self.ble_pump_count +|= 1;
    }

    fn markInstanceStale(self: *Runtime, instance_id: h.PublicId) void {
        for (self.engine.state.devices.items) |*device| {
            if (device.tombstoned or !device.instance_id.eql(instance_id)) continue;
            for (self.engine.state.capabilities.items) |*capability| {
                if (capability.tombstoned or !capability.device_id.eql(device.id)) continue;
                if (capability.state.reported == null or capability.state.quality == .stale) continue;
                capability.state.quality = .stale;
                self.replication_dirty_caps.mark(capability.handle.index);
            }
        }
    }

    fn bleEndpointConnected(self: *Runtime, endpoint: ?[]const u8) bool {
        const ep = endpoint orelse return false;
        const host = self.ble_host orelse return false;
        const view = host.enrollmentView(ep) orelse return false;
        return view.state == .connected;
    }

    fn handleBleReport(self: *Runtime, delivery: ble_host.ReportDelivery) !void {
        self.updateClock();
        if (delivery.endpoint != null and delivery.integration_id != null and delivery.external_device != null) {
            const instance_id = core.state.instanceId(delivery.integration_id.?, delivery.external_device.?);
            if (self.findDriverByInstance(instance_id)) |entry| {
                if (entry.initialized) {
                    self.scratch.reset();
                    var binding = self.engine.driverSink(entry.instance_id);
                    var sink = binding.sink();
                    var delivered = true;
                    registry.onAdvertisement(&entry.any, delivery.report, &sink) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.Unauthorized => {
                            delivered = false;
                            self.setReachable(entry.instance_id, false);
                            self.markInstanceStale(entry.instance_id);
                        },
                        else => {
                            delivered = false;
                        },
                    };
                    if (delivered and self.bleEndpointConnected(delivery.endpoint orelse delivery.meta.endpoint)) {
                        self.setReachable(entry.instance_id, true);
                    }
                }
            }
            return;
        }
        try self.updateBleCandidate(delivery.meta.device_key, delivery.report, delivery.matches, self.clock_view.mono_ms);
    }

    fn handleBleFreshness(self: *Runtime, event: ble_host.FreshnessEvent) !void {
        self.updateClock();
        if (event.meta.endpoint) |endpoint| {
            if (self.findBleEnrollmentRef(endpoint)) |ref| {
                if (self.findDriverByInstance(ref.instance_id)) |entry| {
                    if (entry.initialized and self.bleEndpointConnected(event.meta.endpoint)) {
                        self.setReachable(entry.instance_id, true);
                    }
                }
            }
            return;
        }
        try self.updateBleCandidate(event.meta.device_key, event.report, event.matches, self.clock_view.mono_ms);
    }

    fn handleBleGatt(self: *Runtime, delivery: ble_host.GattDelivery) !void {
        self.updateClock();
        const instance_id = core.state.instanceId(delivery.integration_id, delivery.external_device);
        const entry = self.findDriverByInstance(instance_id) orelse return;
        if (!entry.initialized) return;
        self.scratch.reset();
        var binding = self.engine.driverSink(entry.instance_id);
        var sink = binding.sink();
        var delivered = true;
        registry.onGattValue(&entry.any, delivery.value, &sink) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Unauthorized => {
                delivered = false;
                self.setReachable(entry.instance_id, false);
                self.markInstanceStale(entry.instance_id);
            },
            else => {
                delivered = false;
            },
        };
        if (delivered) self.setReachable(entry.instance_id, true);
    }

    fn handleBleAdapterStatus(self: *Runtime, status: ble_host.AdapterStatus) void {
        _ = self;
        _ = status;
    }

    fn handleBleEndpointStatus(self: *Runtime, status: ble_host.EndpointStatus) void {
        if (self.findBleEnrollmentRef(status.endpoint)) |ref| {
            ref.last_reason = status.reason;
            ref.last_subscriptions = status.subscriptions;
        }
        const instance_id = core.state.instanceId(status.integration_id, status.external_device);
        const entry = self.findDriverByInstance(instance_id) orelse return;
        if (!entry.initialized) return;
        if (status.state == .connected) {
            self.setReachable(instance_id, true);
            entry.next_refresh_ms = @min(entry.next_refresh_ms, self.clock_view.mono_ms);
        } else if (status.state == .stale or status.state == .backoff or status.state == .failed or status.state == .disconnected) {
            self.ble_stale_events +|= 1;
            self.setReachable(instance_id, false);
            self.markInstanceStale(instance_id);
        }
    }

    fn bleReportHook(ctx: ?*anyopaque, delivery: ble_host.ReportDelivery) h.DriverError!void {
        const self: *Runtime = @ptrCast(@alignCast(ctx.?));
        try self.handleBleReport(delivery);
    }

    fn bleFreshnessHook(ctx: ?*anyopaque, event: ble_host.FreshnessEvent) void {
        const self: *Runtime = @ptrCast(@alignCast(ctx.?));
        self.handleBleFreshness(event) catch {};
    }

    fn bleGattHook(ctx: ?*anyopaque, delivery: ble_host.GattDelivery) h.DriverError!void {
        const self: *Runtime = @ptrCast(@alignCast(ctx.?));
        try self.handleBleGatt(delivery);
    }

    fn bleAdapterStatusHook(ctx: ?*anyopaque, status: ble_host.AdapterStatus) void {
        const self: *Runtime = @ptrCast(@alignCast(ctx.?));
        self.handleBleAdapterStatus(status);
    }

    fn bleEndpointStatusHook(ctx: ?*anyopaque, status: ble_host.EndpointStatus) void {
        const self: *Runtime = @ptrCast(@alignCast(ctx.?));
        self.handleBleEndpointStatus(status);
    }

    fn driverIdAt(_: *Runtime, index: usize) []const u8 {
        const list: []const []const u8 = registry.ids[0..];
        if (index >= list.len) return "unknown";
        return list[index];
    }

    fn makeContext(self: *Runtime) h.Context {
        // Drivers may retain a copy of the logger for their whole lifetime.
        // Only the callback may consult the runtime's changing secret slices.
        var logger = self.logger;
        logger.redact_values = &.{};
        return .{
            .allocator = self.allocator,
            .scratch = &self.scratch,
            .clock = &self.clock_view,
            .cancellation = &self.cancellation,
            .logger = logger,
            .transport = self.transport,
            .dtls = self.dtls,
            .secrets = self.secret_store.asSecrets(),
            .ble = self.ble,
            .io = &self.io_service,
        };
    }

    fn setSimulatorSecretForConfig(self: *Runtime, config: h.InstanceConfig) void {
        const secret_ref = config.secret orelse {
            if (self.simulator) |*sim| sim.setActiveSecret("");
            return;
        };
        if (self.simulator) |*sim| {
            sim.setActiveSecret(self.secret_store.lookup(secret_ref.scope, secret_ref.key) orelse "");
        }
    }

    fn clearSimulatorSecret(self: *Runtime) void {
        if (self.simulator) |*sim| sim.setActiveSecret("");
    }

    fn clearCapturedConflict(self: *Runtime) void {
        self.captured_conflict_command = null;
        self.captured_conflict_room_len = 0;
    }

    fn driverGroupMappingVerified(_: *Runtime, any: *registry.AnyDriver) ?bool {
        const info = @typeInfo(registry.AnyDriver).@"union";
        inline for (info.field_names, info.field_types) |name, field_type| {
            if (field_type == void) continue;
            const tag: std.meta.Tag(registry.AnyDriver) = @field(std.meta.Tag(registry.AnyDriver), name);
            if (std.meta.activeTag(any.*) == tag) {
                if (@hasDecl(field_type, "groupMappingVerified")) return @field(any.*, name).groupMappingVerified();
                return null;
            }
        }
        return null;
    }

    fn driverUnverified(_: *Runtime, any: *registry.AnyDriver) ?bool {
        const info = @typeInfo(registry.AnyDriver).@"union";
        inline for (info.field_names, info.field_types) |name, field_type| {
            if (field_type == void) continue;
            const tag: std.meta.Tag(registry.AnyDriver) = @field(std.meta.Tag(registry.AnyDriver), name);
            if (std.meta.activeTag(any.*) == tag) {
                if (@hasDecl(field_type, "unverified")) return @field(any.*, name).unverified();
                return null;
            }
        }
        return null;
    }

    fn driverInternetDependent(_: *Runtime, any: *registry.AnyDriver) ?bool {
        const info = @typeInfo(registry.AnyDriver).@"union";
        inline for (info.field_names, info.field_types) |name, field_type| {
            if (field_type == void) continue;
            const tag: std.meta.Tag(registry.AnyDriver) = @field(std.meta.Tag(registry.AnyDriver), name);
            if (std.meta.activeTag(any.*) == tag) {
                if (@hasDecl(field_type, "internetDependent")) return @field(any.*, name).internetDependent();
                return null;
            }
        }
        return null;
    }

    fn driverLastConflictRoom(_: *Runtime, any: *registry.AnyDriver) ?[]const u8 {
        const info = @typeInfo(registry.AnyDriver).@"union";
        inline for (info.field_names, info.field_types) |name, field_type| {
            if (field_type == void) continue;
            const tag: std.meta.Tag(registry.AnyDriver) = @field(std.meta.Tag(registry.AnyDriver), name);
            if (std.meta.activeTag(any.*) == tag) {
                if (@hasDecl(field_type, "lastConflictRoom")) return @field(any.*, name).lastConflictRoom();
                return null;
            }
        }
        return null;
    }

    fn configureDriverPolicy(self: *Runtime, entry: *DriverEntry) void {
        if (entry.policy_configured) return;
        entry.policy_configured = true;
        const integration_id = self.driverIdAt(entry.driver_index);
        if (!std.mem.eql(u8, integration_id, "daikin")) return;
        if (entry.settings_json.len == 0) return;

        var parsed = std.json.parseFromSlice(std.json.Value, self.allocator, entry.settings_json, .{
            .duplicate_field_behavior = .@"error",
            .max_value_len = 8 * 1024,
        }) catch return;
        defer parsed.deinit();
        const root = switch (parsed.value) {
            .object => |object| object,
            else => return,
        };
        const protocol = root.get("protocol") orelse return;
        const protocol_text = switch (protocol) {
            .string => |text| text,
            else => return,
        };
        if (!std.mem.eql(u8, protocol_text, "local_lan") and !std.mem.eql(u8, protocol_text, "onecta_cloud")) return;
        const outdoor_group = switch (root.get("outdoor_group") orelse return) {
            .string => |text| text,
            else => return,
        };
        const room = switch (root.get("room") orelse return) {
            .string => |text| text,
            else => return,
        };
        const min_temperature = switch (root.get("min_temperature") orelse return) {
            .integer => |value| value,
            else => return,
        };
        const max_temperature = switch (root.get("max_temperature") orelse return) {
            .integer => |value| value,
            else => return,
        };
        if (min_temperature > max_temperature) return;

        var mode_capability: ?h.PublicId = null;
        var temperature_capability: ?h.PublicId = null;
        for (self.engine.state.capabilities.items) |*capability| {
            if (capability.tombstoned) continue;
            const device = self.engine.state.deviceById(capability.device_id) orelse continue;
            if (!device.instance_id.eql(entry.instance_id)) continue;
            if (!std.mem.eql(u8, capability.endpoint, "main")) continue;
            if (capability.kind == .climate_mode) mode_capability = capability.id;
            if (capability.kind == .target_temperature) temperature_capability = capability.id;
        }
        const mode = mode_capability orelse return;
        const temperature = temperature_capability orelse return;

        var mapping_verified = false;
        if (root.get("group_members")) |members| {
            if (members == .array) mapping_verified = members.array.items.len != 0;
        }
        if (self.driverGroupMappingVerified(&entry.any)) |verified| {
            mapping_verified = verified;
        }
        if (self.driverUnverified(&entry.any)) |unverified| {
            if (unverified) mapping_verified = false;
        }
        if (self.driverInternetDependent(&entry.any)) |internet_dependent| {
            if (internet_dependent) self.logger.warn("driver instance is Internet-dependent", .{});
        }
        if (self.driverUnverified(&entry.any)) |unverified| {
            if (unverified) self.logger.warn("driver instance group mapping unverified; remote HVAC disabled", .{});
        }

        var group_domain: [192]u8 = undefined;
        const group_key = std.fmt.bufPrint(&group_domain, "{s}\x1f{s}", .{ integration_id, outdoor_group }) catch return;
        const group_id = h.PublicId{ .bytes = hashesId("home.climate-group.v1", group_key) };
        self.engine.policy.configureClimateGroup(.{
            .id = group_id,
            .name = outdoor_group,
            .mapping_verified = mapping_verified,
            .allows_mixed_modes = false,
            .shared_outdoor = false,
            .max_status_age_ms = 10_000,
        }) catch |err| {
            self.logger.warn("climate group configuration failed: {s}", .{@errorName(err)});
            return;
        };
        self.engine.policy.configureClimateUnit(.{
            .id = entry.instance_id,
            .name = room,
            .room = room,
            .mode_capability = mode,
            .temperature_capability = temperature,
            .group = group_id,
            .manufacturer_min = 50,
            .manufacturer_max = 350,
            .enabled = true,
            .min_temperature = min_temperature,
            .max_temperature = max_temperature,
            .remote_verified = false,
            .requires_group_mapping = true,
            .protocol = if (std.mem.eql(u8, protocol_text, "onecta_cloud")) .separate_writes else .combined_write,
        }) catch |err| {
            self.logger.warn("climate unit configuration failed: {s}", .{@errorName(err)});
        };
    }

    fn syncClimateSetpoints(self: *Runtime) void {
        const units = self.engine.policy.climateUnits();
        for (units) |unit| {
            const capability = self.engine.state.capabilityById(unit.temperature_capability) orelse continue;
            const reported = capability.state.reported orelse continue;
            const value = switch (reported) {
                .integer => |integer| integer,
                else => continue,
            };
            if (capability.state.quality != .confirmed and capability.state.quality != .estimated) continue;
            if (value < unit.min_temperature or value > unit.max_temperature) continue;
            self.engine.policy.setClimateUnitLastValidSetpoint(unit.id, value) catch {};
        }
    }

    fn validateBootDestination(self: *Runtime, arena: std.mem.Allocator, driver_index: usize, spec: InstanceSpec) !void {
        const manifest = self.manifestAt(driver_index) orelse return error.InvalidConfig;
        if (self.isBleIntegration(driver_index) or manifest.link == .cloud) return;
        const daikin = std.mem.eql(u8, spec.integration, "daikin");
        if (daikin and spec.port == null and spec.settings_json.len != 0) {
            // ONECTA uses an opaque account identifier, not a network peer.
            const settings = std.json.parseFromSliceLeaky(struct { protocol: []const u8 }, arena, spec.settings_json, .{
                .ignore_unknown_fields = true,
            }) catch return error.InvalidConfig;
            if (std.mem.eql(u8, settings.protocol, "onecta_cloud")) return;
        }
        const port: u16 = spec.port orelse integrationDefaultPort(spec.integration);
        self.validateConfiguredDestination(spec.integration, spec.endpoint, port) catch return error.InvalidConfig;
    }

    /// Validate a configured LAN instance using the same integration-scoped
    /// protocol and port policy used by setup and rediscovery.
    pub fn validateConfiguredDestination(self: *Runtime, integration: []const u8, endpoint: []const u8, port: u16) !void {
        if (!h.lan_address.validEndpoint(endpoint)) return error.InvalidConfig;
        const protocol = destinationProtocolForIntegration(integration, port, false);
        lan.validateManualHost(
            endpoint,
            port,
            self.discovery_interfaces[0].name,
            protocol,
            self.discovery_engine.policyForIntegration(integration),
        ) catch return error.InvalidConfig;
    }

    const discovery_allowed_ports = [_]lan.PortRange{
        .{ .first = 443, .last = 443 },
        .{ .first = 8443, .last = 8443 },
        .{ .first = 80, .last = 80 },
        .{ .first = 8080, .last = 8080 },
    };
    const discovery_allowed_protocols = [_]lan.Protocol{
        .https,
        .http,
        .mdns,
        .ssdp,
    };
    const smartthings_allowed_ports = [_]lan.PortRange{
        .{ .first = 49152, .last = 49160 },
        .{ .first = 5684, .last = 5684 },
    };
    const smartthings_allowed_protocols = [_]lan.Protocol{.vendor_udp};
    const unifi_allowed_ports = [_]lan.PortRange{
        .{ .first = 443, .last = 443 },
        .{ .first = 8443, .last = 8443 },
    };
    const unifi_allowed_protocols = [_]lan.Protocol{.https};

    fn discoveryIdentifyHook(_: ?*anyopaque, driver_index: usize, ad: h.Advertisement) ?h.Hint {
        return registry.identify(driver_index, ad);
    }

    fn readGateways(self: *Runtime) GatewayTable {
        const path = self.gateway_routes_path orelse return .{};
        return GatewayTable.read(self.io, path, self.discovery_interfaces) catch |err| {
            self.logger.warn("Default route discovery unavailable: {s}", .{@errorName(err)});
            return .{};
        };
    }

    fn currentGateway(self: *Runtime, ad: h.Advertisement) bool {
        const address = ad.addresses[0];
        return self.scanned_gateways.contains(ad.interface, address) and
            self.readGateways().contains(ad.interface, address);
    }

    fn discoveryDiscoverHook(ptr: ?*anyopaque, driver_index: usize, discovery_context: *h.DiscoveryContext) h.DriverError!void {
        const self: *Runtime = @ptrCast(@alignCast(ptr.?));
        discovery_context.default_gateways = self.scanned_gateways.gateways();
        return registry.discover(driver_index, discovery_context);
    }

    fn initDiscovery(self: *Runtime) !void {
        const default_names = [_][]const u8{"eth0"};
        const names: []const []const u8 = if (self.options.interfaces.len != 0) self.options.interfaces else &default_names;
        self.discovery_interfaces = self.allocator.alloc(h.Interface, names.len) catch return error.OutOfMemory;
        errdefer {
            self.allocator.free(self.discovery_interfaces);
            self.discovery_interfaces = &.{};
        }
        for (names, 0..) |name, index| {
            self.discovery_interfaces[index] = .{ .name = name };
        }
        self.discovery_integration_policies = self.allocator.alloc(lan.IntegrationPolicy, 3) catch return error.OutOfMemory;
        errdefer {
            self.allocator.free(self.discovery_integration_policies);
            self.discovery_integration_policies = &.{};
        }
        self.discovery_integration_policies[0] = .{
            .integration_id = "smartthings",
            .policy = .{
                .allowed_interfaces = self.discovery_interfaces,
                .allowed_ports = &smartthings_allowed_ports,
                .allowed_protocols = &smartthings_allowed_protocols,
                .is_lan_protocol = true,
            },
        };
        const unifi_policy: lan.Policy = .{
            .allowed_interfaces = self.discovery_interfaces,
            .allowed_ports = &unifi_allowed_ports,
            .allowed_protocols = &unifi_allowed_protocols,
            .is_lan_protocol = true,
        };
        self.discovery_integration_policies[1] = .{
            .integration_id = "unifi_network",
            .policy = unifi_policy,
        };
        self.discovery_integration_policies[2] = .{
            .integration_id = "unifi_protect",
            .policy = unifi_policy,
        };

        self.discovery_index = lan.indexFromGenerated(self.allocator, registry.service_index) catch return error.OutOfMemory;
        self.discovery_index_initialized = true;
        errdefer {
            self.discovery_index.deinit();
            self.discovery_index_initialized = false;
        }

        self.discovery_mdns = lan.backend.SocketBackend.init(self.allocator, .builtin_mdns);
        errdefer self.discovery_mdns.deinit();
        self.discovery_ssdp = lan.backend.SocketBackend.init(self.allocator, .ssdp);
        errdefer self.discovery_ssdp.deinit();

        if (self.options.discovery_announcements_path) |path| {
            self.discovery_announcements = discovery_helpers.SimulatedAnnouncementBackend.init(
                self.allocator,
                self.io,
                path,
                &self.clock_view,
            );
            self.discovery_backends = self.allocator.alloc(lan.Backend, 1) catch return error.OutOfMemory;
            self.discovery_backends[0] = self.discovery_announcements.?.asBackend();
        } else if (!self.options.simulator_enabled and self.options.simulate_bluez_path == null and
            (self.options.ble_bus == null or self.options.interfaces.len != 0))
        {
            self.gateway_routes_path = "/proc/net/route";
            self.discovery_backends = self.allocator.alloc(lan.Backend, 2) catch return error.OutOfMemory;
            self.discovery_backends[0] = self.discovery_mdns.asBackend();
            self.discovery_backends[1] = self.discovery_ssdp.asBackend();
        }
        errdefer {
            self.allocator.free(self.discovery_backends);
            self.discovery_backends = &.{};
        }

        self.discovery_engine = lan.Engine.init(self.allocator, .{
            .clock = &self.clock_view,
            .interfaces = self.discovery_interfaces,
            .enabled_integrations = registry.ids[0..],
            .index = self.discovery_index.serviceIndex(),
            .hooks = .{
                .identify_ctx = self,
                .identify = discoveryIdentifyHook,
                .discover_ctx = self,
                .discover = discoveryDiscoverHook,
            },
            .policy = .{
                .allowed_interfaces = self.discovery_interfaces,
                .allowed_ports = &discovery_allowed_ports,
                .allowed_protocols = &discovery_allowed_protocols,
                .allow_scoped_multicast_discovery = true,
                .is_lan_protocol = true,
            },
            .integration_policies = self.discovery_integration_policies,
            .backends = self.discovery_backends,
        });
        self.discovery_engine_initialized = true;
    }

    fn archiveMonoNow(ctx: *anyopaque) u64 {
        const self: *Runtime = @ptrCast(@alignCast(ctx));
        self.updateClock();
        return self.clock_view.mono_ms;
    }

    fn updateClock(self: *Runtime) void {
        if (self.options.sim_clock_path) |clock_path| {
            if (readSimClock(self.allocator, self.io, clock_path)) |sim_clock| {
                self.clock_view = sim_clock;
            } else |_| {}
            if (self.engine_initialized) self.engine.clock = self.clock_view;
            return;
        }
        const mono_now = std.Io.Timestamp.now(self.io, .awake);
        const elapsed = self.mono_start.durationTo(mono_now).nanoseconds;
        const mono_ms: u64 = if (elapsed <= 0) 0 else @intCast(@divTrunc(elapsed, std.time.ns_per_ms));
        const real_ms = std.Io.Timestamp.now(self.io, .real).toMilliseconds();
        const utc_ms: u64 = if (real_ms <= 0) 0 else @intCast(real_ms);
        self.clock_view = .{ .mono_ms = mono_ms, .utc_ms = utc_ms };
        if (self.engine_initialized) self.engine.clock = self.clock_view;
    }

    // -------------------------------------------------------------------
    // Rule engine persistence, decisions, boot restore and simulation.

    fn mapRuleStorageError(err: anyerror) rules.PersistenceError {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.StorageClosed => error.Unavailable,
            else => error.StorageFailed,
        };
    }

    fn rulePersistence(self: *Runtime) rules.Persistence {
        return .{
            .ptr = self,
            .put_rule_fn = rulePersistRule,
            .put_timer_fn = rulePersistTimer,
            .remove_timer_fn = rulePersistRemoveTimer,
            .put_override_fn = rulePersistOverride,
            .remove_override_fn = rulePersistRemoveOverride,
        };
    }

    fn rulePersistRule(ptr: *anyopaque, record: *const rules.RuleRecord) rules.PersistenceError!void {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        const storage = self.storage orelse return error.Unavailable;
        storage.putRule(.{
            .id = record.id,
            .version = record.version,
            .definition_json = record.definition_json,
            .owner = if (record.tombstoned) "local-owner" else record.owner,
            .enabled = record.enabled,
            .tombstoned = record.tombstoned,
            .updated_utc_ms = record.updated_utc_ms,
        }) catch |err| return mapRuleStorageError(err);
    }

    fn rulePersistTimer(ptr: *anyopaque, record: *const rules.TimerRecord) rules.PersistenceError!void {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        const storage = self.storage orelse return error.Unavailable;
        const restart: st.RestartBehavior = switch (record.restart_behavior) {
            .skip_missed => .skip_missed,
            .fire_once => .fire_once,
            .reschedule => .reschedule,
        };
        storage.putTimer(.{
            .id = record.id,
            .owner = record.owner,
            .rule_id = record.rule_id,
            .due_utc_ms = record.due_utc_ms,
            .restart_behavior = restart,
            .target_revision = record.target_revision,
            .definition_json = record.definition_json,
            .updated_utc_ms = record.updated_utc_ms,
        }) catch |err| return mapRuleStorageError(err);
    }

    fn rulePersistRemoveTimer(ptr: *anyopaque, id: []const u8) rules.PersistenceError!void {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        const storage = self.storage orelse return error.Unavailable;
        _ = storage.removeTimer(id) catch |err| return mapRuleStorageError(err);
    }

    fn rulePersistOverride(ptr: *anyopaque, record: *const rules.OverrideRecord) rules.PersistenceError!void {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        const storage = self.storage orelse return error.Unavailable;
        storage.putOverride(.{
            .id = record.id,
            .capability_id = record.capability_id,
            .owner = record.owner,
            .version = record.version,
            .target_revision = record.target_revision,
            .definition_json = record.definition_json,
            .expires_utc_ms = record.expires_utc_ms,
            .updated_utc_ms = record.updated_utc_ms,
        }) catch |err| return mapRuleStorageError(err);
    }

    fn rulePersistRemoveOverride(ptr: *anyopaque, id: []const u8) rules.PersistenceError!void {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        const storage = self.storage orelse return error.Unavailable;
        _ = storage.removeOverride(id) catch |err| return mapRuleStorageError(err);
    }

    fn ruleDecisionSink(self: *Runtime) rules.DecisionSink {
        return .{ .ptr = self, .record_fn = ruleDecisionRecord };
    }

    fn ruleDecisionRecord(ptr: ?*anyopaque, decision: *const rules.DecisionRecord) void {
        const self: *Runtime = @ptrCast(@alignCast(ptr orelse return));
        if (self.measure) |m| m.onDecision(decision, runtime_measure.nowNs());
        var copy = decision.*;
        if (decision.action_results.len != 0) {
            copy.action_results = self.allocator.dupe(rules.ActionResult, decision.action_results) catch return;
        }
        self.pending_rule_decisions.append(self.allocator, .{
            .decision = copy,
            .action_results = copy.action_results,
        }) catch {
            if (copy.action_results.len != 0) self.allocator.free(copy.action_results);
        };
    }

    fn flushRuleDecisions(self: *Runtime) void {
        const storage = self.storage orelse return;
        const index: usize = 0;
        while (self.pending_rule_decisions.items.len != 0) {
            const item = self.pending_rule_decisions.items[index];
            var decision_ptr: *const rules.DecisionRecord = &item.decision;
            if (self.rule_engine_initialized) {
                if (self.rule_engine.findDecision(item.decision.decision_id)) |latest| {
                    decision_ptr = latest;
                }
            }
            var parent_event: ?i64 = null;
            const chain = decision_ptr.cause_chain.ids[0..decision_ptr.cause_chain.len];
            var chain_index = chain.len;
            while (chain_index > 0) {
                chain_index -= 1;
                const cause_key = chain[chain_index];
                if (cause_key == decision_ptr.cause_id) continue;
                if (self.rule_event_causes.get(cause_key)) |event_id| {
                    parent_event = event_id;
                    break;
                }
            }
            const payload = rule_runtime.serializeDecision(self.allocator, decision_ptr, parent_event) catch {
                if (item.action_results.len != 0) self.allocator.free(item.action_results);
                _ = self.pending_rule_decisions.orderedRemove(index);
                continue;
            };
            const correlation_hex = std.fmt.bytesToHex(decision_ptr.correlation_id, .lower);
            const capability_id: ?h.PublicId = if (decision_ptr.trigger_capability.isNil()) null else decision_ptr.trigger_capability;
            const append_result = storage.appendEvent(.{
                .utc_ms = decision_ptr.evaluated_utc_ms,
                .kind = "rule_decision",
                .capability_id = capability_id,
                .actor = decision_ptr.ruleIdText(),
                .cause_event_id = parent_event,
                .correlation_id = correlation_hex[0..],
                .payload_redacted_json = payload,
            });
            self.allocator.free(payload);
            const event_id = append_result catch |err| {
                self.logger.warn("rule decision event was not persisted: {s}", .{@errorName(err)});
                if (item.action_results.len != 0) self.allocator.free(item.action_results);
                _ = self.pending_rule_decisions.orderedRemove(index);
                continue;
            };
            if (self.rule_event_causes.count() >= 2048) self.rule_event_causes.clearRetainingCapacity();
            self.rule_event_causes.put(self.allocator, decision_ptr.cause_id, event_id) catch {};
            if (item.action_results.len != 0) self.allocator.free(item.action_results);
            _ = self.pending_rule_decisions.orderedRemove(index);
        }
    }

    pub fn setOverride(self: *Runtime, record: rules.OverrideRecord, now: h.Clock) rules.OverrideError!void {
        if (!self.rule_engine_initialized) return error.PersistenceFailed;
        return self.rule_engine.setOverride(record, now);
    }

    pub fn clearOverride(self: *Runtime, capability_id: h.PublicId) rules.PersistenceError!bool {
        if (!self.rule_engine_initialized) return false;
        return self.rule_engine.clearOverride(capability_id);
    }

    fn initRules(self: *Runtime, snapshot: *const st.StateSnapshot) !void {
        // Keep configured scenes alive for subsequent owner edits. Only the
        // board's live inventory is rebuilt when validating a new definition.
        if (self.options.rules_path) |rules_path| {
            const source: ?[]u8 = readFileAllocAny(self.io, self.allocator, rules_path, rule_runtime.max_rules_file_bytes) catch |err| switch (err) {
                error.FileNotFound => null,
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
            if (source) |bytes| {
                defer self.allocator.free(bytes);
                self.rule_file = rule_runtime.parseRuleFile(self.allocator, bytes) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        self.logger.warn("rules file rejected: {s}", .{@errorName(err)});
                        return error.InvalidConfig;
                    },
                };
            }
        }
        const parsed_file = self.rule_file;
        const scenes: []const rules.Scene = if (parsed_file) |file| file.scenes else &.{};
        var built = rule_runtime.buildReferences(self.allocator, &self.engine.state, scenes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.logger.warn("rule references rejected: {s}", .{@errorName(err)});
                return error.InvalidConfig;
            },
        };
        defer built.deinit();
        const references = built.references;

        var restored_versions: std.StringHashMapUnmanaged(u64) = .empty;
        defer restored_versions.deinit(self.allocator);
        var restored_defs: std.StringHashMapUnmanaged([]const u8) = .empty;
        defer restored_defs.deinit(self.allocator);
        var owner_rules: std.StringHashMapUnmanaged(void) = .empty;
        defer owner_rules.deinit(self.allocator);
        var diagnostic = rules.Diagnostic{};
        for (snapshot.rules) |loaded| {
            if (loaded.tombstoned or std.mem.eql(u8, loaded.owner, "local-owner")) {
                try owner_rules.put(self.allocator, loaded.id, {});
            }
            if (loaded.tombstoned or !loaded.enabled) continue;
            diagnostic.reset();
            self.rule_engine.restoreRule(
                loaded.definition_json,
                references,
                loaded.owner,
                loaded.version,
                self.clock_view,
                &diagnostic,
            ) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                self.logger.warn("persisted rule '{s}' skipped: {s}", .{ loaded.id, diagnostic.messageText() });
                continue;
            };
            restored_versions.put(self.allocator, loaded.id, loaded.version) catch return error.OutOfMemory;
            restored_defs.put(self.allocator, loaded.id, loaded.definition_json) catch return error.OutOfMemory;
        }

        if (parsed_file) |file| {
            if (file.rules_json.len != 0) {
                var doc_arena = std.heap.ArenaAllocator.init(self.allocator);
                defer doc_arena.deinit();
                const doc_alloc = doc_arena.allocator();
                diagnostic.reset();
                rules.validateRuleSet(doc_alloc, file.rules_json, references, &diagnostic) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        self.logger.warn("rules file validation failed: {s}: {s}", .{ @errorName(err), diagnostic.messageText() });
                        return error.InvalidConfig;
                    },
                };
                for (file.rules_json) |document| {
                    diagnostic.reset();
                    const definition = rules.parseRule(doc_alloc, document, references, &diagnostic) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            self.logger.warn("rule document rejected: {s}: {s}", .{ @errorName(err), diagnostic.messageText() });
                            return error.InvalidConfig;
                        },
                    };
                    if (owner_rules.contains(definition.id)) continue;
                    if (restored_defs.get(definition.id)) |previous| {
                        if (std.mem.eql(u8, previous, document)) continue;
                    }
                    const expected: u64 = restored_versions.get(definition.id) orelse 0;
                    diagnostic.reset();
                    _ = self.rule_engine.saveRule(document, references, "local-config", expected, self.clock_view, &diagnostic) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            self.logger.warn("rule '{s}' rejected on save: {s}: {s}", .{ definition.id, @errorName(err), diagnostic.messageText() });
                            return error.InvalidConfig;
                        },
                    };
                }
            }
        }

        const storage = self.storage orelse return error.StorageFailed;
        for (snapshot.overrides) |loaded| {
            if (self.engine.state.capabilityById(loaded.capability_id) == null) {
                _ = storage.removeOverride(loaded.id) catch return error.StorageFailed;
                continue;
            }
            if (loaded.expires_utc_ms) |expires| {
                if (self.clock_view.utc_ms >= expires) {
                    _ = storage.removeOverride(loaded.id) catch return error.StorageFailed;
                    continue;
                }
            }
            self.rule_engine.restoreOverride(.{
                .id = loaded.id,
                .capability_id = loaded.capability_id,
                .owner = loaded.owner,
                .version = loaded.version,
                .target_revision = loaded.target_revision,
                .definition_json = loaded.definition_json,
                .expires_utc_ms = loaded.expires_utc_ms,
                .updated_utc_ms = loaded.updated_utc_ms,
            }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {},
            };
        }
        if (parsed_file) |file| {
            for (file.overrides) |item| {
                const cap = references.capability(item.capability) orelse {
                    self.logger.warn("rule override capability '{s}' is unknown", .{item.capability});
                    return error.InvalidConfig;
                };
                self.rule_engine.setOverride(.{
                    .id = item.id,
                    .capability_id = cap.capability,
                    .owner = item.owner,
                    .version = 1,
                    .target_revision = 0,
                    .definition_json = "{\"source\":\"config\"}",
                    .expires_utc_ms = item.expires_utc_ms,
                    .updated_utc_ms = self.clock_view.utc_ms,
                }, self.clock_view) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidConfig,
                };
            }
        }

        self.rule_engine.start(&self.engine, self.clock_view);
        var timer_records: std.ArrayListUnmanaged(rules.TimerRecord) = .empty;
        defer timer_records.deinit(self.allocator);
        for (snapshot.timers) |loaded| {
            const rule_id = loaded.rule_id orelse {
                _ = storage.removeTimer(loaded.id) catch return error.StorageFailed;
                continue;
            };
            if (!self.rule_engine.hasRule(rule_id) or std.mem.eql(u8, loaded.definition_json, "{}")) {
                _ = storage.removeTimer(loaded.id) catch return error.StorageFailed;
                continue;
            }
            const restart: rules.RestartBehavior = switch (loaded.restart_behavior) {
                .skip_missed => .skip_missed,
                .fire_once => .fire_once,
                .reschedule => .reschedule,
            };
            timer_records.append(self.allocator, .{
                .id = loaded.id,
                .owner = loaded.owner,
                .rule_id = loaded.rule_id,
                .due_utc_ms = loaded.due_utc_ms,
                .restart_behavior = restart,
                .target_revision = loaded.target_revision,
                .definition_json = loaded.definition_json,
                .updated_utc_ms = loaded.updated_utc_ms,
            }) catch return error.OutOfMemory;
        }
        self.rule_engine.restoreTimers(&self.engine, self.clock_view, timer_records.items) catch return error.StorageFailed;
        self.rule_engine.refreshCommandOutcomes(&self.engine);
        self.flushRuleDecisions();
        if (self.rule_file) |*file| {
            if (file.scenes.len == 0) {
                file.deinit();
                self.rule_file = null;
            }
        }
    }

    fn findStimulusCapability(self: *Runtime, name: []const u8, kind_text: ?[]const u8) ?*core.state.Capability {
        const want_kind: ?h.Kind = if (kind_text) |text| std.meta.stringToEnum(h.Kind, text) else null;
        for (self.engine.state.capabilities.items) |*capability| {
            if (capability.tombstoned) continue;
            if (want_kind) |kind| {
                if (capability.kind != kind) continue;
            }
            if (std.mem.eql(u8, capability.endpoint, name) or std.mem.eql(u8, capability.external_device, name)) {
                return capability;
            }
        }
        return null;
    }

    fn stimulusValue(value: std.json.Value) !h.Value {
        return switch (value) {
            .bool => |flag| .{ .boolean = flag },
            .integer => |number| .{ .integer = number },
            .string => |text| if (text.len == 0) error.InvalidValue else .{ .symbol = text },
            .null => .{ .trigger = {} },
            .array => |items| blk: {
                if (items.items.len != 3) return error.InvalidValue;
                var rgb: [3]u8 = undefined;
                for (items.items, 0..) |item, index| {
                    switch (item) {
                        .integer => |number| {
                            if (number < 0 or number > 255) return error.InvalidValue;
                            rgb[index] = @intCast(number);
                        },
                        else => return error.InvalidValue,
                    }
                }
                break :blk .{ .rgb = rgb };
            },
            else => error.InvalidValue,
        };
    }

    fn prioritizeRuleInputs(self: *Runtime) void {
        if (!self.rule_engine_initialized) return;
        const items = self.engine.observations.items;
        if (items.len < 2) return;
        const temp = self.allocator.alloc(core.PendingObservation, items.len) catch return;
        defer self.allocator.free(temp);
        var count: usize = 0;
        for (items) |item| {
            if (!self.rule_engine.isTriggerCapability(item.capability)) {
                temp[count] = item;
                count += 1;
            }
        }
        for (items) |item| {
            if (self.rule_engine.isTriggerCapability(item.capability)) {
                temp[count] = item;
                count += 1;
            }
        }
        @memcpy(items, temp[0..count]);
    }

    fn applySimStimulus(self: *Runtime) void {
        const path = self.options.sim_stimulus_path orelse return;
        const text = readFileAllocAny(self.io, self.allocator, path, 256 * 1024) catch return;
        defer self.allocator.free(text);
        const hash = std.hash.Wyhash.hash(0x5a, text);
        if (self.sim_stimulus_has_hash and self.sim_stimulus_last_hash == hash) return;
        self.sim_stimulus_last_hash = hash;
        self.sim_stimulus_has_hash = true;
        const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, text, .{
            .duplicate_field_behavior = .@"error",
            .max_value_len = 256 * 1024,
        }) catch {
            self.sim_stimulus_errors +|= 1;
            return;
        };
        defer parsed.deinit();
        const root = switch (parsed.value) {
            .object => |map| map,
            else => {
                self.sim_stimulus_errors +|= 1;
                return;
            },
        };
        const ops_value = root.get("ops") orelse return;
        const ops = switch (ops_value) {
            .array => |list| list.items,
            else => {
                self.sim_stimulus_errors +|= 1;
                return;
            },
        };
        if (ops.len > 256) {
            self.sim_stimulus_errors +|= 1;
            return;
        }
        for (ops) |op_value| {
            if (op_value != .object) {
                self.sim_stimulus_errors +|= 1;
                continue;
            }
            const op = op_value.object;
            const capability_value = op.get("capability") orelse {
                self.sim_stimulus_errors +|= 1;
                continue;
            };
            if (capability_value != .string) {
                self.sim_stimulus_errors +|= 1;
                continue;
            }
            const capability_name = capability_value.string;
            var kind_text: ?[]const u8 = null;
            if (op.get("kind")) |kind_value| {
                if (kind_value != .string) {
                    self.sim_stimulus_errors +|= 1;
                    continue;
                }
                kind_text = kind_value.string;
            }
            const capability = self.findStimulusCapability(capability_name, kind_text) orelse {
                self.sim_stimulus_errors +|= 1;
                continue;
            };
            var quality: h.Quality = .confirmed;
            if (op.get("quality")) |quality_value| {
                if (quality_value == .string) {
                    quality = std.meta.stringToEnum(h.Quality, quality_value.string) orelse {
                        self.sim_stimulus_errors +|= 1;
                        continue;
                    };
                } else {
                    self.sim_stimulus_errors +|= 1;
                    continue;
                }
            }
            var source: h.Source = .driver;
            if (op.get("source")) |source_value| {
                if (source_value == .string) {
                    source = std.meta.stringToEnum(h.Source, source_value.string) orelse {
                        self.sim_stimulus_errors +|= 1;
                        continue;
                    };
                }
            }
            var value_opt: ?h.Value = null;
            if (op.get("value")) |raw_value| {
                if (raw_value == .string and std.mem.eql(u8, raw_value.string, "trigger") and (capability.kind == .button or capability.kind == .event)) {
                    value_opt = .{ .trigger = {} };
                } else {
                    value_opt = stimulusValue(raw_value) catch {
                        self.sim_stimulus_errors +|= 1;
                        continue;
                    };
                }
            } else if (capability.state.reported) |reported| {
                value_opt = reported;
            }
            const apply_value = value_opt orelse {
                self.sim_stimulus_errors +|= 1;
                continue;
            };
            const receipt_ns = runtime_measure.nowNs();
            _ = self.engine.observe(
                capability.id,
                apply_value,
                quality,
                self.clock_view.utc_ms,
                source,
            ) catch {
                self.sim_stimulus_errors +|= 1;
                continue;
            };
            if (self.measure) |m| m.noteReceipt(capability.id, receipt_ns);
            self.sim_stimulus_applied +|= 1;
        }
    }

    const CommandTrace = struct {
        command_id: [16]u8,
        context: h.TraceContext,
    };

    fn traceClock(ptr: *anyopaque) h.trace.ClockValue {
        const self: *const Runtime = @ptrCast(@alignCast(ptr));
        return .{ .mono_ns = self.clock_view.mono_ms *| std.time.ns_per_ms, .utc_ms = self.clock_view.utc_ms };
    }

    fn requestTrace(self: *Runtime) ?h.TraceContext {
        return if (self.server) |server| server.request_context else null;
    }

    fn commandTrace(self: *Runtime, target: h.PublicId, command_id: [16]u8) ?h.TraceContext {
        const entry = self.command_traces.get(core.state.idKey(target)) orelse return null;
        return if (std.mem.eql(u8, &entry.command_id, &command_id)) entry.context else null;
    }

    fn submitTraced(self: *Runtime, request: core.CommandRequest) !core.CommandOutcome {
        const parent = self.engine.trace_context;
        self.engine.trace_context = self.requestTrace();
        defer self.engine.trace_context = parent;
        return self.engine.submitCommand(request);
    }

    fn tickRules(self: *Runtime) void {
        var span = self.trace.start(self.requestTrace(), .rule_evaluate);
        defer span.finish(.ok);
        const parent = self.engine.trace_context;
        self.engine.trace_context = span.context();
        defer self.engine.trace_context = parent;
        self.rule_engine.tick(&self.engine, self.clock_view);
    }

    fn runArchiveMaintenance(self: *Runtime) void {
        const ar = self.archive orelse return;
        const now = self.clock_view.mono_ms;
        const sealing = self.options.archive_seal_interval_ms != 0 and now >= ar.next_seal_ms;
        const uploading = self.options.archive_upload_interval_ms != 0 and now >= ar.next_upload_ms;
        if (!sealing and !uploading) return;
        var span = self.trace.start(null, .archive_job);
        ar.runMaintenance(
            self.clock_view.mono_ms,
            self.clock_view.utc_ms,
            self.options.archive_seal_interval_ms,
            self.options.archive_upload_interval_ms,
        ) catch |err| {
            span.finishWithError(.failed, .internal);
            self.logger.warn("archive maintenance failed: {s}", .{@errorName(err)});
            return;
        };
        span.finish(.ok);
    }

    fn runAiMaintenance(self: *Runtime) void {
        const worker = self.ai_worker orelse return;
        worker.tick(self.clock_view.mono_ms);
    }

    fn runHistoryMaintenance(self: *Runtime) void {
        const storage = self.storage orelse return;
        const now_mono = self.clock_view.mono_ms;
        if (self.options.history_summary_interval_ms != 0 and now_mono >= self.next_history_summary_ms) {
            const interval = self.options.history_summary_interval_ms;
            const report = storage.buildHistorySummaries(.{
                .now_ms = self.clock_view.utc_ms,
                .max_buckets = st.history.default_build_buckets,
            }) catch |err| {
                self.logger.warn("history summary build failed: {s}", .{@errorName(err)});
                self.next_history_summary_ms = now_mono +| @min(interval, 1_000);
                return;
            };
            self.logger.info("history summaries built={d} written={d} dirty_cleared={d} has_more={}", .{
                report.buckets_processed,
                report.summaries_written,
                report.dirty_cleared,
                report.has_more,
            });
            const delay = if (report.has_more) @min(interval, 1_000) else interval;
            self.next_history_summary_ms = now_mono +| delay;
        }

        const interval = self.options.history_purge_interval_ms;
        if (interval == 0) return;
        const retry_ms: u64 = @min(interval, 1_000);
        const request = &self.history_purge_request;
        if (self.history_purge_submitted_ms) |submitted_ms| {
            if (!request.completed()) return;
            self.history_purge_submitted_ms = null;
            var delay = retry_ms;
            if (request.failure) |err| {
                self.logger.warn("history purge failed: {s}", .{@errorName(err)});
            } else {
                const report = request.result.history_purge;
                self.logger.info("history purge raw={d} hourly={d} daily={d} events={d} commands={d} has_more={}", .{
                    report.raw_deleted,
                    report.hourly_deleted,
                    report.daily_deleted,
                    report.events_deleted,
                    report.commands_deleted,
                    report.has_more,
                });
                if (!report.has_more) delay = interval;
            }
            // A late tick may already owe the next batch or interval.
            self.next_history_purge_ms = submitted_ms +| delay;
        }
        if (now_mono < self.next_history_purge_ms) return;
        request.* = .{ .op = .{ .history_purge = .{ .now_ms = self.clock_view.utc_ms } } };
        storage.submitHistoryPurge(request) catch |err| {
            self.logger.warn("history purge submission failed: {s}", .{@errorName(err)});
            self.next_history_purge_ms = now_mono +| retry_ms;
            return;
        };
        self.history_purge_submitted_ms = now_mono;
    }

    fn writeHistoryStatusJson(self: *Runtime, writer: *std.Io.Writer) !void {
        const storage = self.storage orelse {
            writer.writeAll("{\"enabled\":false}") catch return error.OutOfMemory;
            return;
        };
        const stats = storage.historyStats() catch {
            writer.writeAll("{\"enabled\":true,\"error\":\"unavailable\"}") catch return error.OutOfMemory;
            return;
        };
        writer.print(
            "{{\"enabled\":true,\"raw_rows\":{d},\"hourly_summaries\":{d},\"daily_summaries\":{d},\"semantic_events\":{d},\"commands\":{d},\"dirty_buckets\":{d},\"purge_runs\":{d},\"summary_rebuilds\":{d},\"last_build_utc_ms\":{d},\"last_purge_utc_ms\":{d}}}",
            .{
                stats.raw_rows,
                stats.hourly_summaries,
                stats.daily_summaries,
                stats.semantic_events,
                stats.commands,
                stats.dirty_buckets,
                stats.purge_runs,
                stats.summary_rebuilds,
                stats.last_build_utc_ms,
                stats.last_purge_utc_ms,
            },
        ) catch return error.OutOfMemory;
    }

    fn refreshRedaction(self: *Runtime) !void {
        const count = self.secret_store.entries.items.len;
        if (count > self.redact_values.len) {
            const replacement = try self.allocator.alloc([]const u8, count);
            const previous = self.redact_values;
            self.redact_values = replacement;
            self.publishRedaction();
            self.allocator.free(previous);
        } else {
            self.publishRedaction();
        }
    }

    fn publishRedaction(self: *Runtime) void {
        const filled = self.secret_store.fillRedaction(self.redact_values);
        std.debug.assert(filled == self.secret_store.entries.items.len);
        @memset(self.redact_values[filled..], &.{});
        self.logger.redact_values = self.redact_values[0..filled];
    }

    fn stageSecret(self: *Runtime, scope: []const u8, key: []const u8, value: []const u8) !void {
        if (self.secret_store.contains(scope, key)) return error.SecretStoreFailed;
        try self.secret_store.put(scope, key, value);
        errdefer self.rollbackSecret(scope, key, false);
        try self.refreshRedaction();
    }

    fn rollbackSecret(self: *Runtime, scope: []const u8, key: []const u8, persisted: bool) void {
        const removed = self.secret_store.take(scope, key);
        // Removal can always reuse the old buffer, even after allocation failure.
        self.publishRedaction();
        removed.deinit(self.allocator);
        if (persisted) self.persistSecrets(null) catch {
            self.logger.warn("failed to roll back staged credential", .{});
        };
    }

    fn logCallback(context: ?*anyopaque, level: h.LogLevel, message: []const u8) void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        var buffer: [2048]u8 = undefined;
        const redacted = self.logger.redactInto(message, &buffer);
        const prefix = switch (level) {
            .debug => "debug: ",
            .info => "info: ",
            .warn => "warn: ",
            .err => "error: ",
        };
        const stderr = std.Io.File.stderr();
        stderr.writeStreamingAll(self.io, "[homed] ") catch return;
        stderr.writeStreamingAll(self.io, prefix) catch return;
        stderr.writeStreamingAll(self.io, redacted) catch return;
        stderr.writeStreamingAll(self.io, "\n") catch return;
    }

    fn ports(self: *Runtime) core.Ports {
        return .{
            .persistence = .{
                .ptr = self,
                .load_fn = persistenceLoad,
                .persist_intent_fn = persistenceIntent,
                .persist_outcome_fn = persistenceOutcome,
            },
            .executor = .{ .ptr = self, .execute_fn = executeDriver },
            .readback = .{ .ptr = self, .read_fn = readbackDriver },
        };
    }

    fn mapCoreStatus(status: core.CommandStatus) st.CommandStatus {
        return switch (status) {
            .accepted => .accepted,
            .submitted => .submitted,
            .confirmed => .confirmed,
            .assumed => .assumed,
            .unknown => .unknown,
            .failed => .failed,
            .rejected => .rejected,
            .expired => .expired,
            .conflict => .conflict,
        };
    }

    fn coreStatusFromStorage(status: st.CommandStatus) core.CommandStatus {
        return switch (status) {
            .accepted => .accepted,
            .submitted => .submitted,
            .confirmed => .confirmed,
            .assumed => .assumed,
            .unknown => .unknown,
            .failed => .failed,
            .rejected => .rejected,
            .expired => .expired,
            .conflict => .conflict,
        };
    }

    fn mapIpcStatus(status: core.CommandStatus) ipc.CommandStatus {
        return switch (status) {
            .accepted => .accepted,
            .submitted => .submitted,
            .confirmed => .confirmed,
            .assumed => .assumed,
            .unknown => .unknown,
            .failed => .failed,
            .rejected => .rejected,
            .expired => .expired,
            .conflict => .conflict,
        };
    }

    fn persistenceLoad(ptr: *anyopaque, principal_id: [16]u8, command_id: [16]u8, out: *core.CommandRecord) core.commands.PersistenceError!bool {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        return self.loadPersistedCommand(principal_id, command_id, out) catch |err| mapPersistence(err);
    }

    fn mapPersistence(err: anyerror) core.commands.PersistenceError {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.CommandConflict => error.CommandConflict,
            error.StorageClosed => error.Unavailable,
            else => error.StorageFailed,
        };
    }

    fn loadPersistedCommand(self: *Runtime, principal_id: [16]u8, command_id: [16]u8, out: *core.CommandRecord) !bool {
        const storage = self.storage orelse return error.Unavailable;
        var principal_buf: [32]u8 = undefined;
        const principal_text = encodeHex16(principal_id, &principal_buf);
        var tx = storage.beginRead() catch return error.StorageFailed;
        defer tx.deinit();
        const db = tx.database() catch return error.StorageFailed;
        var stmt = db.prepare(
            "SELECT command_id, fingerprint, capability_id, status, request_redacted_json, created_utc_ms, updated_utc_ms FROM commands WHERE principal = ? AND command_id = ?;",
        ) catch return error.StorageFailed;
        defer stmt.finalize();
        stmt.bindText(1, principal_text) catch return error.StorageFailed;
        stmt.bindBlob(2, &command_id) catch return error.StorageFailed;
        if (!(stmt.step() catch return error.StorageFailed)) return false;

        const cmd_blob = stmt.columnBlob(0) orelse return error.StorageFailed;
        if (cmd_blob.len != 16) return error.StorageFailed;
        const fp_blob = stmt.columnBlob(1) orelse return error.StorageFailed;
        if (fp_blob.len != 32) return error.StorageFailed;
        const capability_id = stmt.columnPublicId(2) catch return error.StorageFailed;
        const status_text = stmt.columnText(3) orelse return error.StorageFailed;
        const request_text = stmt.columnText(4) orelse return error.StorageFailed;
        const created_int = stmt.columnInt(5);
        const updated_int = stmt.columnInt(6);
        if (created_int < 0 or updated_int < 0) return error.StorageFailed;

        var parsed = std.json.parseFromSlice(StoredRequest, self.allocator, request_text, .{}) catch return error.StorageFailed;
        defer parsed.deinit();
        const stored = parsed.value;
        const target = decodePublicId(stored.target) orelse return error.StorageFailed;
        const value = storedValueToHome(stored) catch return error.StorageFailed;
        const kind = std.meta.stringToEnum(h.Kind, stored.capability_kind) orelse return error.StorageFailed;
        const stored_status = std.meta.stringToEnum(st.CommandStatus, status_text) orelse return error.StorageFailed;

        var record = core.CommandRecord{};
        @memcpy(&record.command_id, cmd_blob[0..16]);
        @memcpy(&record.fingerprint, fp_blob[0..32]);
        record.principal = .{ .id = principal_id, .kind = .local_owner };
        record.actor = .{ .principal = record.principal, .channel = .local };
        record.target = target;
        record.kind = kind;
        record.value = core.OwnedValue.fromValue(value) catch return error.StorageFailed;
        record.expected_revision = stored.expected_revision;
        record.status = coreStatusFromStorage(stored_status);
        record.created_utc_ms = @intCast(created_int);
        record.updated_utc_ms = @intCast(updated_int);
        record.deadline_mono_ms = 0;
        out.* = record;
        _ = capability_id;
        return true;
    }

    fn persistenceIntent(ptr: *anyopaque, record: *const core.CommandRecord) core.commands.PersistenceError!core.commands.IntentResult {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        var span = self.trace.start(self.engine.trace_context, .command_accept);
        var outcome: h.trace.Outcome = .failed;
        defer span.finish(outcome);
        const storage = self.storage orelse return error.Unavailable;
        if (self.measure) |m| m.onIntentStart(record, runtime_measure.nowNs());
        const request_json = storedRequestFromValue(self.allocator, record) catch |err| return mapPersistence(err);
        defer self.allocator.free(request_json);
        var principal_buf: [32]u8 = undefined;
        const principal_text = encodeHex16(record.principal.id, &principal_buf);
        var audit_buf: [192]u8 = undefined;
        var audit_json: []const u8 = "{}";
        var correlation_buf: [32]u8 = undefined;
        var correlation_text: ?[]const u8 = null;
        var has_correlation = false;
        for (record.correlation_id) |byte| if (byte != 0) {
            has_correlation = true;
            break;
        };
        if (has_correlation) {
            const hex = std.fmt.bytesToHex(record.correlation_id, .lower);
            @memcpy(&correlation_buf, &hex);
            correlation_text = correlation_buf[0..];
        }
        if (record.cause == .rule) {
            var rule_hex_buf: [32]u8 = undefined;
            const rule_hex: []const u8 = if (record.rule_id) |rule_id| blk: {
                const hex = std.fmt.bytesToHex(rule_id, .lower);
                @memcpy(&rule_hex_buf, &hex);
                break :blk rule_hex_buf[0..];
            } else "";
            audit_json = std.fmt.bufPrint(&audit_buf, "{{\"cause\":\"rule\",\"rule_id\":\"{s}\",\"correlation_id\":\"{s}\"}}", .{
                rule_hex,
                correlation_text orelse "",
            }) catch "{}";
        }
        var transaction = self.trace.start(span.context(), .storage_transaction);
        defer transaction.finishWithError(outcome, .storage_error);
        const committed = storage.commitCommandIntent(.{
            .principal = principal_text,
            .command_id = record.command_id,
            .fingerprint = record.fingerprint,
            .capability_id = record.target,
            .status = mapCoreStatus(record.status),
            .request_redacted_json = request_json,
            .created_utc_ms = record.created_utc_ms,
            .desired = record.value.toValue(),
            .pending_command_id = record.command_id,
            .audit_event = .{
                .utc_ms = record.created_utc_ms,
                .kind = "command_intent",
                .capability_id = record.target,
                .actor = principal_text,
                .correlation_id = correlation_text,
                .payload_redacted_json = audit_json,
            },
        }) catch |err| return mapPersistence(err);
        outcome = .ok;
        if (self.measure) |m| m.onIntentDone(record.command_id, runtime_measure.nowNs());
        const result = core.commands.IntentResult{
            .inserted = committed.inserted,
            .status = coreStatusFromStorage(committed.status),
        };
        if (!committed.inserted) return result;
        if (self.engine.state.capabilityHandle(record.target)) |handle| self.replication_dirty_caps.mark(handle.index);
        // One outstanding mutation per target. Copy only IDs into the pending
        // work, so a later pump never inherits an unrelated IPC request.
        if (span.context()) |context| {
            self.command_traces.put(self.allocator, core.state.idKey(record.target), .{
                .command_id = record.command_id,
                .context = context,
            }) catch self.trace.count(.trace_discarded, 1);
        }
        return result;
    }

    fn observationSequence(self: *Runtime, capability_id: h.PublicId, revision: u64) u64 {
        const key = core.state.idKey(capability_id);
        const current = self.observation_seq.get(key) orelse 0;
        // A readback can overtake un-reaped telemetry for the same target.
        // Anchor sequences to the durable pair so every revision gets a
        // stable identity, including retries and the remote journal copy.
        const durable = self.last_persisted_revision.get(key) orelse 0;
        return current +| (revision -| durable);
    }

    fn persistenceOutcome(ptr: *anyopaque, record: *const core.CommandRecord) core.commands.PersistenceError!void {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        // Readbacks (including mismatches) bypass the driver input queue.
        // The core clears pending only after this hook commits successfully.
        if (self.engine.state.capabilityById(record.target)) |capability| {
            self.markObservation(capability, capability.state.receipt_mono_ms, capability.state.quality);
        }
        const parent = self.commandTrace(record.target, record.command_id);
        defer if (parent != null and mapCoreStatus(record.status).isTerminal()) {
            _ = self.command_traces.remove(core.state.idKey(record.target));
        };
        const storage = self.storage orelse return error.Unavailable;
        var principal_buf: [32]u8 = undefined;
        const principal_text = encodeHex16(record.principal.id, &principal_buf);
        var room_buf: [64]u8 = undefined;
        var room_len: usize = 0;
        if (record.conflict_room_len != 0) {
            const room = record.conflictRoom();
            room_len = @min(room.len, room_buf.len);
            @memcpy(room_buf[0..room_len], room[0..room_len]);
        } else if (self.captured_conflict_command) |command_id| {
            if (std.mem.eql(u8, &command_id, &record.command_id) and self.captured_conflict_room_len != 0) {
                room_len = self.captured_conflict_room_len;
                @memcpy(room_buf[0..room_len], self.captured_conflict_room[0..room_len]);
            }
        }
        self.captured_conflict_command = null;
        var outcome_buf: [320]u8 = undefined;
        const outcome_json = if (room_len != 0)
            std.fmt.bufPrint(&outcome_buf, "{{\"status\":\"{s}\",\"reason\":\"{s}\",\"conflict_room\":\"{s}\"}}", .{
                @tagName(record.status),
                @tagName(record.reason),
                room_buf[0..room_len],
            }) catch "{}"
        else
            std.fmt.bufPrint(&outcome_buf, "{{\"status\":\"{s}\",\"reason\":\"{s}\"}}", .{
                @tagName(record.status),
                @tagName(record.reason),
            }) catch "{}";

        var confirmed: ?st.Observation = null;
        var transaction = self.trace.start(parent, .storage_transaction);
        var transaction_outcome: h.trace.Outcome = .failed;
        defer transaction.finishWithError(transaction_outcome, .storage_error);
        const cap_id = record.target;
        if (record.status == .confirmed) {
            const capability = self.engine.state.capabilityById(cap_id) orelse return error.StorageFailed;
            const value = capability.state.reported orelse record.value.toValue();
            confirmed = self.currentObservation(capability, value);
        }
        storage.commitCommandOutcome(.{
            .principal = principal_text,
            .command_id = record.command_id,
            .status = mapCoreStatus(record.status),
            .completed_utc_ms = record.updated_utc_ms,
            .outcome_redacted_json = outcome_json,
            .confirmed = confirmed,
        }) catch |err| return mapPersistence(err);
        transaction_outcome = .ok;
        if (confirmed) |observation| self.notePersistedObservation(observation);
        if (self.measure) |m| m.onOutcome(record, runtime_measure.nowNs());
    }

    fn findDriverForCapability(self: *Runtime, capability_id: h.PublicId) ?*DriverEntry {
        const capability = self.engine.state.capabilityById(capability_id) orelse return null;
        const device = self.engine.state.deviceById(capability.device_id) orelse return null;
        for (self.drivers.items) |entry| {
            if (!entry.initialized) continue;
            if (entry.instance_id.eql(device.instance_id)) return entry;
        }
        return null;
    }

    fn executeDriver(ptr: *anyopaque, request: core.ExecutionRequest) h.DriverError!h.Delivery {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        var span = self.trace.start(self.commandTrace(request.target, request.command_id), .command_dispatch);
        var outcome: h.trace.Outcome = .unavailable;
        defer span.finish(outcome);
        if (self.engine.policy.isOverridden(request.capability, self.clock_view)) return error.Unauthorized;
        const entry = self.findDriverForCapability(request.target) orelse return error.Offline;
        const instance = self.engine.state.instanceById(entry.instance_id) orelse return error.Offline;
        if (!instance.enabled) return error.Unauthorized;
        self.clearCapturedConflict();
        self.scratch.reset();
        if (self.measure) |m| m.onDispatchStart(request.command_id, runtime_measure.nowNs());
        const delivery = registry.execute(&entry.any, request.write);
        if (self.measure) |m| m.onDispatchDone(request.command_id, runtime_measure.nowNs());
        if (self.driverLastConflictRoom(&entry.any)) |room| {
            if (room.len != 0) {
                const length = @min(room.len, self.captured_conflict_room.len);
                @memcpy(self.captured_conflict_room[0..length], room[0..length]);
                self.captured_conflict_room_len = @intCast(length);
                self.captured_conflict_command = request.command_id;
            }
        }
        const result = delivery catch |err| {
            outcome = driverErrorOutcome(err);
            return err;
        };
        outcome = switch (result) {
            .submitted => .ok,
            .rejected => .rejected,
            .uncertain => .uncertain,
        };
        return result;
    }

    fn driverErrorOutcome(err: h.DriverError) h.trace.Outcome {
        return switch (err) {
            error.Timeout => .timeout,
            error.Cancelled => .cancelled,
            error.Busy => .busy,
            error.Offline => .unavailable,
            error.Unauthorized => .denied,
            else => .failed,
        };
    }

    fn readbackDriver(ptr: *anyopaque, request: core.commands.ReadbackRequest) h.DriverError!core.ReadbackResult {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        var span = self.trace.start(self.commandTrace(request.target, request.command_id), .command_readback);
        var outcome: h.trace.Outcome = .unavailable;
        defer span.finish(outcome);
        if (self.engine.policy.isOverridden(request.capability, self.clock_view)) return error.Unauthorized;
        const entry = self.findDriverForCapability(request.capability) orelse return error.Offline;
        var capture = ReadbackCapture{ .key = request.key, .runtime = self };
        var sink = capture.sink();
        self.scratch.reset();
        registry.refresh(&entry.any, &sink) catch |err| {
            outcome = driverErrorOutcome(err);
            return err;
        };
        if (!capture.found) return .{ .status = .unavailable };
        outcome = if (capture.quality == .confirmed) .ok else .uncertain;
        if (self.measure) |m| m.onConfirm(request.command_id, runtime_measure.nowNs());
        return .{
            .status = .fresh,
            .value = capture.value,
            .quality = capture.quality,
            .observed_utc_ms = capture.observed_utc_ms,
            .receipt_mono_ms = self.engine.clock.mono_ms,
        };
    }

    fn restoreState(self: *Runtime, snapshot: *st.StateSnapshot) !void {
        for (snapshot.ignored) |entry| {
            if (entry.ignored_utc_ms == 0) continue;
            const key = std.fmt.allocPrint(self.allocator, "{s}\x1f{s}", .{ entry.integration, entry.external_identity }) catch return error.OutOfMemory;
            const gop = self.ignored_identities.getOrPut(self.allocator, key) catch {
                self.allocator.free(key);
                return error.OutOfMemory;
            };
            if (gop.found_existing) self.allocator.free(key);
        }
        // The opaque persisted ID need not be derivable from the display name.
        const state = &self.engine.state;
        try state.areas.ensureUnusedCapacity(self.allocator, snapshot.areas.len);
        try state.area_index.ensureUnusedCapacity(@intCast(snapshot.areas.len));
        for (snapshot.areas) |area| {
            const index: u32 = @intCast(state.areas.items.len);
            state.areas.appendAssumeCapacity(.{
                .id = area.id,
                .parent = area.parent_id,
                .name = try self.allocator.dupe(u8, area.alias orelse area.name),
                .handle = .{ .index = index, .generation = 0 },
                .tombstoned = area.tombstoned or !area.enabled,
            });
            state.area_index.putAssumeCapacity(core.state.idKey(area.id), index);
        }
        for (snapshot.instances) |loaded| {
            const expected = core.state.instanceId(loaded.integration, loaded.external_id);
            if (!expected.eql(loaded.id)) return error.CorruptState;
            _ = self.engine.state.ensureInstance(loaded.integration, loaded.external_id, loaded.alias orelse loaded.external_id) catch return error.CorruptState;
            if (self.engine.state.instanceById(loaded.id)) |instance| {
                instance.enabled = loaded.enabled;
                if (loaded.area_id != null or loaded.reauth_required) {
                    try self.instance_preferences.put(self.allocator, core.state.idKey(loaded.id), .{
                        .area_id = loaded.area_id,
                        .reauth_required = loaded.reauth_required,
                    });
                }
                if (loaded.tombstoned) {
                    instance.tombstoned = true;
                    instance.reachability = .@"unreachable";
                }
            }
        }
        for (snapshot.devices) |*loaded| {
            const expected = core.state.deviceId(loaded.instance_id, loaded.external_device_id);
            if (!expected.eql(loaded.id)) return error.CorruptState;
            _ = self.engine.state.ensureDevice(loaded.instance_id, loaded.external_device_id, loaded.external_device_id) catch return error.CorruptState;
            if (self.engine.state.deviceById(loaded.id)) |device| {
                device.alias = loaded.alias;
                loaded.alias = null; // Transfer ownership out of the boot snapshot.
                device.reachability = loaded.reachability;
                device.tombstoned = loaded.tombstoned;
                device.area_id = loaded.area_id;
            }
        }
        for (snapshot.capabilities) |loaded| {
            const device = self.engine.state.deviceById(loaded.device_id) orelse return error.CorruptState;
            const descriptor = parseDescriptor(self.allocator, loaded.descriptor_json) catch return error.CorruptState;
            if (descriptor.kind != loaded.kind) return error.CorruptState;
            const key = h.Key{
                .external_device = device.external_id,
                .endpoint = loaded.endpoint,
                .kind = loaded.kind,
            };
            const expected = core.state.capabilityId(loaded.device_id, loaded.endpoint, loaded.kind);
            if (!expected.eql(loaded.id)) return error.CorruptState;
            _ = self.engine.state.ensureCapability(loaded.device_id, key, descriptor) catch return error.CorruptState;
            if (self.engine.state.capabilityById(loaded.id)) |capability| {
                capability.tombstoned = loaded.tombstoned;
                capability.write_only = descriptor.access == .action;
            }
        }
        try self.reserveTracking(self.engine.state.capabilities.items.len, self.engine.state.devices.items.len);
        for (snapshot.states) |loaded| {
            const capability = self.engine.state.capabilityById(loaded.capability_id) orelse continue;
            if (capability.tombstoned) continue;
            if (loaded.reported) |reported| {
                _ = self.engine.state.restoreObservation(
                    capability.handle,
                    reported,
                    loaded.observed_utc_ms,
                    loaded.receipt_mono_ms,
                ) catch {};
                capability.state.quality = .restored;
                capability.state.source = .restored;
                capability.state.revision = loaded.revision;
            } else {
                capability.state.revision = loaded.revision;
            }
            if (loaded.desired) |desired| {
                self.engine.state.setDesired(loaded.capability_id, desired) catch {};
            }
            const key = core.state.idKey(loaded.capability_id);
            self.last_persisted_revision.putAssumeCapacity(key, capability.state.revision);
            self.observation_seq.putAssumeCapacity(key, loaded.observation_seq);
            self.observation_staged_revision.items[capability.handle.index] = loaded.revision;
        }
    }

    fn restartEvidence(self: *Runtime, id: h.PublicId, created_utc_ms: u64) ?st.Observation {
        const capability = self.engine.state.capabilityById(id) orelse return null;
        const device = self.engine.state.deviceById(capability.device_id) orelse return null;
        if (capability.tombstoned or capability.write_only or device.tombstoned or device.reachability != .reachable) return null;
        const state = capability.state;
        if (state.quality != .confirmed or (state.source != .driver and state.source != .external)) return null;
        const age = capability.descriptor.freshness_policy.max_age_ms orelse self.engine.commands.config.readback_max_age_ms;
        if (state.observed_utc_ms < created_utc_ms or state.observed_utc_ms > self.clock_view.utc_ms or
            self.clock_view.utc_ms - state.observed_utc_ms > age or state.receipt_mono_ms > self.clock_view.mono_ms or
            self.clock_view.mono_ms - state.receipt_mono_ms > age) return null;
        return self.currentObservation(capability, state.reported orelse return null);
    }

    fn reconcileInFlightCommands(self: *Runtime) !void {
        const storage = self.storage orelse return error.StorageFailed;
        const Pending = struct {
            principal: []u8,
            command_id: [16]u8,
            target: h.PublicId,
            created_utc_ms: u64,
            owns_desired: bool,
        };
        var pending = std.ArrayList(Pending).empty;
        defer {
            for (pending.items) |item| self.allocator.free(item.principal);
            pending.deinit(self.allocator);
        }
        {
            var tx = storage.beginRead() catch return error.StorageFailed;
            defer tx.deinit();
            const db = tx.database() catch return error.StorageFailed;
            // Only the intent still owning latest.desired may use it as its
            // requested value. A replication journal row alone has no value;
            // it must also have reached the corresponding core intent.
            var stmt = db.prepare(
                \\SELECT c.principal, c.command_id, c.capability_id, c.created_utc_ms,
                \\       l.pending_command_id = c.command_id AND
                \\       (substr(c.principal, 1, 5) != 'repl:' OR EXISTS (
                \\           SELECT 1 FROM commands p WHERE p.principal = substr(c.principal, 6)
                \\           AND p.command_id = c.command_id AND p.capability_id = c.capability_id))
                \\FROM commands c LEFT JOIN latest l ON c.capability_id = l.capability_id
                \\WHERE c.status IN ('accepted', 'submitted');
            ) catch return error.StorageFailed;
            defer stmt.finalize();
            while (stmt.step() catch return error.StorageFailed) {
                const principal_text = stmt.columnText(0) orelse continue;
                const command_blob = stmt.columnBlob(1) orelse continue;
                if (command_blob.len != 16) continue;
                const target = h.PublicId{ .bytes = stmt.columnPublicId(2) catch return error.StorageFailed };
                const created = stmt.columnInt(3);
                if (created < 0) return error.CorruptState;
                const principal_copy = self.allocator.dupe(u8, principal_text) catch return error.OutOfMemory;
                var command_id: [16]u8 = undefined;
                @memcpy(&command_id, command_blob[0..16]);
                pending.append(self.allocator, .{
                    .principal = principal_copy,
                    .command_id = command_id,
                    .target = target,
                    .created_utc_ms = @intCast(created),
                    .owns_desired = stmt.columnInt(4) == 1,
                }) catch {
                    self.allocator.free(principal_copy);
                    return error.OutOfMemory;
                };
            }
        }
        for (pending.items) |item| {
            var status: st.CommandStatus = .unknown;
            var confirmed: ?st.Observation = null;
            if (item.owns_desired) {
                if (self.restartEvidence(item.target, item.created_utc_ms)) |readback| {
                    if (self.engine.state.capabilityById(item.target).?.state.desired) |desired| {
                        if (replicationValueEqualValues(readback.value, desired)) {
                            status = .confirmed;
                            confirmed = readback;
                        } else {
                            status = .failed;
                        }
                    }
                }
            }
            storage.commitCommandOutcome(.{
                .principal = item.principal,
                .command_id = item.command_id,
                .status = status,
                .completed_utc_ms = self.clock_view.utc_ms,
                .outcome_redacted_json = "{\"reconciled_after_restart\":true}",
                .confirmed = confirmed,
            }) catch {
                self.logger.warn("failed to reconcile in-flight command", .{});
                continue;
            };
            if (confirmed) |observation| self.notePersistedObservation(observation);
        }
    }

    fn inventoryChanged(tx: *const core.state.InventoryTransaction) bool {
        // Check the staged inventory before commit replaces existing names
        // and descriptors. A routine refresh must not reset the remote stream.
        for (tx.staged_devices.items) |next| {
            const id = core.state.deviceId(tx.instance_id, next.external_id);
            const device = tx.store.deviceById(id) orelse return true;
            if (device.tombstoned or !std.mem.eql(u8, device.name, next.name)) return true;
        }
        for (tx.staged_capabilities.items) |next| {
            const device_id = core.state.deviceId(tx.instance_id, next.device_external_id);
            const id = core.state.capabilityId(device_id, next.endpoint, next.kind);
            const capability = tx.store.capabilityById(id) orelse return true;
            if (capability.tombstoned or !std.meta.eql(capability.descriptor, next.descriptor)) return true;
        }
        for (tx.store.devices.items) |device| {
            if (device.tombstoned or !device.instance_id.eql(tx.instance_id)) continue;
            if (!tx.seen_devices.contains(core.state.idKey(device.id))) return true;
        }
        for (tx.store.capabilities.items) |capability| {
            if (capability.tombstoned or !tx.seen_devices.contains(core.state.idKey(capability.device_id))) continue;
            if (!tx.seen_capabilities.contains(core.state.idKey(capability.id))) return true;
        }
        return false;
    }

    fn enumerateDriver(self: *Runtime, entry: *DriverEntry) !void {
        var tx = self.engine.state.beginInventory(entry.instance_id) catch return;
        defer tx.deinit();
        var inventory = tx.inventory();
        self.updateClock();
        self.scratch.reset();
        registry.enumerate(&entry.any, &inventory) catch |err| {
            tx.abort();
            self.logger.warn("driver enumerate failed for {s}: {s}", .{ self.driverIdAt(entry.driver_index), @errorName(err) });
            return;
        };
        if (inventoryChanged(&tx)) {
            const state = &self.engine.state;
            try self.reserveTracking(
                state.capabilities.items.len + tx.staged_capabilities.items.len,
                state.devices.items.len + tx.staged_devices.items.len,
            );
            tx.commit() catch |err| {
                self.logger.warn("inventory commit failed for {s}: {s}", .{ self.driverIdAt(entry.driver_index), @errorName(err) });
                return;
            };
            if (self.replication != null) {
                self.replication_inventory_dirty = true;
                self.observation_dirty.markAll(state.capabilities.items.len);
            }
            self.next_staleness_ms = 0;
            entry.inventory_persist_pending = true;
        }
        // An unchanged enumeration must not rebuild descriptors or write
        // every row. Do retry an earlier partial inventory commit.
        if (entry.inventory_persist_pending) {
            try self.persistInventory(entry.instance_id);
            entry.inventory_persist_pending = false;
        }
    }

    fn refreshDriver(self: *Runtime, entry: *DriverEntry) bool {
        var span = self.trace.start(self.requestTrace(), .driver_refresh);
        var outcome: h.trace.Outcome = .ok;
        defer span.finish(outcome);
        var binding = self.engine.driverSink(entry.instance_id);
        var sink = binding.sink();
        self.updateClock();
        self.scratch.reset();
        registry.refresh(&entry.any, &sink) catch |err| {
            outcome = driverErrorOutcome(err);
            self.logger.warn("driver refresh failed for {s}: {s}", .{ self.driverIdAt(entry.driver_index), @errorName(err) });
            self.setReachable(entry.instance_id, false);
            if (self.metaAt(entry.driver_index)) |meta| {
                if (meta.has(.on_gatt_value)) self.markInstanceStale(entry.instance_id);
            }
            return false;
        };
        self.setReachable(entry.instance_id, true);
        return true;
    }

    fn configureLocalGrants(self: *Runtime) void {
        for (self.engine.state.capabilities.items) |*capability| {
            if (capability.tombstoned) continue;
            if (capability.descriptor.access == .read) continue;
            // Inventory is not an authorization change. Seed local defaults
            // only where missing; never replace an owner's value constraints.
            self.engine.policy.ensureLocalTarget(capability.id, capability.descriptor) catch |err| {
                self.logger.warn("failed to configure local grant: {s}", .{@errorName(err)});
            };
        }
    }

    pub fn setReachable(self: *Runtime, instance_id: h.PublicId, reachable: bool) void {
        const target: h.Reachability = if (reachable) .reachable else .@"unreachable";
        if (self.engine.state.instanceById(instance_id)) |instance| {
            if (instance.reachability == target and !self.replication_inventory_dirty and self.replication != null) return;
            if (!instance.tombstoned) instance.reachability = target;
        }
        for (self.engine.state.devices.items) |*device| {
            if (!device.instance_id.eql(instance_id) or device.tombstoned) continue;
            if (device.reachability == target) continue;
            self.replication_dirty_devices.mark(device.handle.index);
            device.reachability = target;
        }
    }

    fn putDeviceRecord(self: *Runtime, device: *const core.state.Device) !void {
        self.storage.?.putDevice(.{
            .id = device.id,
            .instance_id = device.instance_id,
            .external_device_id = device.external_id,
            .alias = device.alias,
            .area_id = device.area_id,
            .reachability = device.reachability,
            .enabled = !device.tombstoned,
            .tombstoned = device.tombstoned,
            .revision = 0,
            .updated_utc_ms = self.clock_view.utc_ms,
        }) catch return error.StorageFailed;
    }

    fn persistInventory(self: *Runtime, instance_id: h.PublicId) !void {
        const storage = self.storage orelse return error.StorageFailed;
        const prefs = self.instance_preferences.get(core.state.idKey(instance_id)) orelse InstancePreferences{};
        for (self.engine.state.devices.items) |*device| {
            if (!device.instance_id.eql(instance_id)) continue;
            if (prefs.area_id) |area| device.area_id = area;
            try self.putDeviceRecord(device);
            for (self.engine.state.capabilities.items) |*capability| {
                if (!capability.device_id.eql(device.id)) continue;
                const descriptor_json = serializeDescriptor(self.allocator, capability.descriptor) catch return error.OutOfMemory;
                defer self.allocator.free(descriptor_json);
                storage.putCapability(.{
                    .id = capability.id,
                    .device_id = capability.device_id,
                    .endpoint = capability.endpoint,
                    .kind = capability.kind,
                    .descriptor_json = descriptor_json,
                    .alias = null,
                    .enabled = !capability.tombstoned,
                    .tombstoned = capability.tombstoned,
                    .revision = capability.state.revision,
                    .updated_utc_ms = self.clock_view.utc_ms,
                }) catch return error.StorageFailed;
            }
        }
    }

    fn reserveTracking(self: *Runtime, capabilities: usize, devices: usize) !void {
        const allocator = self.allocator;
        try self.observation_dirty.reserve(allocator, capabilities);
        try self.replication_dirty_caps.reserve(allocator, capabilities);
        try self.replication_dirty_devices.reserve(allocator, devices);
        try self.last_persisted_revision.ensureTotalCapacity(allocator, @intCast(capabilities));
        try self.observation_seq.ensureTotalCapacity(allocator, @intCast(capabilities));
        try self.replication_synced_caps.ensureTotalCapacity(allocator, @intCast(capabilities));
        try self.replication_synced_devices.ensureTotalCapacity(allocator, @intCast(devices));
        const old = self.observation_staged_revision.items.len;
        if (capabilities > old) {
            try self.observation_staged_revision.resize(allocator, capabilities);
            @memset(self.observation_staged_revision.items[old..], 0);
        }
        if (devices > self.replication_device_channels.items.len) {
            try self.replication_device_channels.resize(allocator, devices);
        }
        if (capabilities != 0 and self.observation_writes.slots.len == 0) {
            self.observation_writes.slots = try allocator.alloc(ObservationWrite, self.engine.config.max_observations);
        }
    }

    fn trackFreshness(self: *Runtime, capability: *const core.state.Capability, receipt_ms: u64, quality: h.Quality) void {
        const max_age = capability.descriptor.freshness_policy.max_age_ms orelse return;
        if (receipt_ms == 0 or quality == .unknown or quality == .unavailable or quality == .stale) return;
        // StateStore considers the value stale strictly *after* max_age.
        self.next_staleness_ms = @min(self.next_staleness_ms, receipt_ms +| max_age +| 1);
    }

    fn markObservation(self: *Runtime, capability: *const core.state.Capability, receipt_ms: u64, quality: h.Quality) void {
        self.observation_dirty.mark(capability.handle.index);
        self.replication_dirty_caps.mark(capability.handle.index);
        self.trackFreshness(capability, receipt_ms, quality);
    }

    fn pump(self: *Runtime) !void {
        // The core consumes the queue in pump. Track candidates beforehand;
        // the resulting revision, not enqueue success, decides persistence.
        for (self.engine.observations.items) |*input| {
            const capability = self.engine.state.capabilityById(input.capability) orelse continue;
            self.markObservation(capability, input.receipt_mono_ms, input.quality);
        }
        try self.engine.pump();
    }

    fn refreshStaleness(self: *Runtime) void {
        if (self.clock_view.mono_ms < self.next_staleness_ms) return;
        self.next_staleness_ms = std.math.maxInt(u64);
        const changed = self.engine.refreshStaleness() != 0;
        for (self.engine.state.capabilities.items) |*capability| {
            if (capability.tombstoned or capability.state.reported == null) continue;
            const state = &capability.state;
            if (changed and state.quality == .stale) {
                self.markObservation(capability, state.receipt_mono_ms, state.quality);
            } else {
                self.trackFreshness(capability, state.receipt_mono_ms, state.quality);
            }
        }
    }

    fn currentObservation(self: *Runtime, capability: *const core.state.Capability, value: h.Value) st.Observation {
        return .{
            .capability_id = capability.id,
            .value = value,
            .quality = capability.state.quality,
            .source = capability.state.source,
            .observed_utc_ms = capability.state.observed_utc_ms,
            .receipt_mono_ms = capability.state.receipt_mono_ms,
            .revision = capability.state.revision,
            .observation_seq = self.observationSequence(capability.id, capability.state.revision),
            .batch = .transition,
        };
    }

    fn notePersistedObservation(self: *Runtime, observation: st.Observation) void {
        const key = core.state.idKey(observation.capability_id);
        if (self.last_persisted_revision.get(key)) |previous| {
            if (observation.revision <= previous) return;
        }
        self.observation_seq.putAssumeCapacity(key, observation.observation_seq);
        self.last_persisted_revision.putAssumeCapacity(key, observation.revision);
    }

    fn observationFailed(self: *Runtime, err: st.Error) void {
        const now = self.clock_view.mono_ms;
        if (self.observation_writes.span) |*span| span.finishWithError(.failed, .storage_error);
        self.observation_writes.span = null;
        self.observation_flush_failures +|= 1;
        self.observation_backoff_ms = @min(5_000, @max(250, self.observation_backoff_ms * 2));
        self.observation_retry_at_ms = now +| self.observation_backoff_ms;
        if (now >= self.observation_warn_at_ms) {
            self.logger.warn("observation storage unavailable: {s} (failures={d}, dropped={d})", .{
                @errorName(err), self.observation_flush_failures, self.observation_drops,
            });
            self.observation_warn_at_ms = now +| 5_000;
        }
    }

    fn reapObservations(self: *Runtime) void {
        const writes = &self.observation_writes;
        var failure: ?st.Error = null;
        // The single writer publishes completions in FIFO order.
        while (writes.submitted != 0) {
            const slot = writes.at(0);
            if (!slot.request.completed()) break;
            writes.first = (writes.first + 1) % writes.slots.len;
            writes.submitted -= 1;
            writes.len -= 1;
            if (slot.request.failure) |err| {
                failure = err;
                const retry = writes.at(writes.len);
                if (retry != slot) retry.set(slot.request.op.observe);
                writes.len += 1;
            } else {
                self.notePersistedObservation(slot.request.op.observe);
            }
        }
        if (failure) |err| self.observationFailed(err);
        if (writes.submitted == 0) {
            if (writes.span) |*span| span.finish(.ok);
            writes.span = null;
            if (writes.len == 0) self.observation_backoff_ms = 0;
        }
    }

    fn stageObservations(self: *Runtime) void {
        const writes = &self.observation_writes;
        const dirty = &self.observation_dirty;
        const indices = dirty.indices.items;
        var checked: usize = 0;
        while (checked < indices.len and writes.len < writes.slots.len) : (checked += 1) {
            const index = indices[checked];
            const capability = &self.engine.state.capabilities.items[index];
            if (capability.tombstoned) continue;
            const reported = capability.state.reported orelse continue;
            const staged = &self.observation_staged_revision.items[index];
            const durable = self.last_persisted_revision.get(core.state.idKey(capability.id)) orelse 0;
            const previous = @max(staged.*, durable);
            if (capability.state.revision <= previous) continue;
            // Once the bounded queue saturates, retain dirty targets in
            // RAM and report any revisions superseded before admission.
            const skipped = capability.state.revision - previous - 1;
            if (skipped != 0) {
                self.observation_drops +|= skipped;
                self.trace.count(.queue_drops, @intCast(@min(skipped, std.math.maxInt(i64))));
                self.engine.state.markNeedsReconcileForCapability(capability.id);
            }
            var observation = self.currentObservation(capability, reported);
            observation.batch = switch (capability.kind) {
                .power, .motion, .contact, .button, .climate_mode, .fan_mode, .cover_action, .machine_state, .machine_action, .wrinkle_prevention, .sanitize, .machine_remote_control, .device_status, .wan_status, .port_state, .recording_state, .event => .transition,
                else => .telemetry,
            };
            writes.at(writes.len).set(observation);
            writes.len += 1;
            staged.* = observation.revision;
        }
        self.observation_checks +|= checked;
        dirty.consume(checked);
    }

    fn flushObservations(self: *Runtime) void {
        const storage = self.storage orelse return;
        const writes = &self.observation_writes;
        if (writes.submitted != 0) self.reapObservations();
        if (self.observation_dirty.indices.items.len != 0) self.stageObservations();
        if (writes.len == writes.submitted or self.clock_view.mono_ms < self.observation_retry_at_ms) return;

        self.observation_retry_at_ms = 0;
        const reserved = @min(self.engine.config.max_pending_commands, storage.config.max_queue - 1);
        if (writes.span == null) writes.span = self.trace.start(self.requestTrace(), .storage_transaction);
        while (writes.submitted < writes.len and writes.submitted < storage.batch_buf.len) {
            storage.submitLeaving(&writes.at(writes.submitted).request, reserved) catch |err| {
                self.observationFailed(err);
                return;
            };
            writes.submitted += 1;
        }
    }

    // Only finalization waits on the writer. Retry a previously failed
    // batch once without its timer, but never loop on a failed disk.
    fn finishObservations(self: *Runtime) void {
        const storage = self.storage orelse return;
        const writes = &self.observation_writes;
        storage.flush();
        self.reapObservations();
        while (writes.len != 0 or self.observation_dirty.indices.items.len != 0) {
            const failures = self.observation_flush_failures;
            self.observation_retry_at_ms = 0;
            self.flushObservations();
            if (writes.submitted != 0) {
                storage.flush();
                self.reapObservations();
            }
            if (self.observation_flush_failures != failures) break;
        }
    }

    // -------------------------------------------------------------------
    // IPC server handlers.

    pub fn startServer(self: *Runtime) !void {
        const allocator = self.allocator;
        const uid: u32 = @intCast(linux.getuid());
        var local = std.ArrayList(ipc.PeerRule).empty;
        errdefer local.deinit(allocator);
        var remote = std.ArrayList(ipc.PeerRule).empty;
        errdefer remote.deinit(allocator);
        try local.append(allocator, .{ .uid = uid, .identity = .local_service });
        for (self.options.local_peer_uids) |extra| {
            var present = false;
            for (local.items) |rule| if (rule.uid == extra) {
                present = true;
                break;
            };
            if (!present) try local.append(allocator, .{ .uid = extra, .identity = .local_service });
        }
        try remote.append(allocator, .{ .uid = uid, .identity = .remote_connector });
        for (self.options.remote_peer_uids) |extra| {
            var present = false;
            for (remote.items) |rule| if (rule.uid == extra) {
                present = true;
                break;
            };
            if (!present) try remote.append(allocator, .{ .uid = extra, .identity = .remote_connector });
        }
        self.local_peers = try local.toOwnedSlice(allocator);
        self.remote_peers = try remote.toOwnedSlice(allocator);

        const server = allocator.create(ipc.Server) catch return error.OutOfMemory;
        errdefer allocator.destroy(server);
        server.* = try ipc.Server.init(allocator, .{
            .socket_dir = self.options.socket_dir,
            .local_peers = self.local_peers,
            .remote_peers = self.remote_peers,
            .remote_replication = true,
            .trace = &self.trace,
        });
        errdefer server.deinit();
        try server.registerHandler(.local, .local_service, .snapshot, self, handleSnapshot);
        try server.registerHandler(.local, .local_service, .command, self, handleCommand);
        try server.registerHandler(.local, .local_service, .discovery, self, handleDiscovery);
        try server.registerHandler(.local, .local_service, .rules, self, handleRules);
        try server.registerHandler(.local, .local_service, .history, self, handleHistory);
        try server.registerHandler(.local, .local_service, .instances, self, handleInstances);
        try server.registerHandler(.local, .local_service, .commands, self, handleCommandStatus);
        try server.registerHandler(.local, .local_service, .setup, self, handleSetup);
        try server.registerHandler(.local, .local_service, .remote, self, handleRemote);
        try server.setRawHandler(
            self,
            remoteConnectorAccepted,
            remoteConnectorFrame,
            remoteConnectorClosed,
        );
        self.server = server;
    }

    pub fn nextPollTimeoutMs(self: *Runtime) i32 {
        const now = self.clock_view.mono_ms;
        var due = now +| @min(self.options.tick_ms, 100);
        if (self.next_staleness_ms != 0) due = @min(due, self.next_staleness_ms);
        if (self.engine.timers.nextDeadlineMonoMs()) |timer| due = @min(due, timer);
        for (self.engine.commands.pending.items) |command| {
            // Submission paths already pump. An accepted command can be
            // waiting on its climate group, not runnable work.
            if (command.status == .submitted) due = @min(due, command.deadline_mono_ms);
        }
        for (self.drivers.items) |entry| {
            if (!entry.initialized) continue;
            if (self.options.refresh_interval_ms != 0) due = @min(due, entry.next_refresh_ms);
            if (self.options.reconcile_interval_ms != 0) due = @min(due, entry.next_reconcile_ms);
        }
        if (self.observation_retry_at_ms != 0) due = @min(due, self.observation_retry_at_ms);
        if (self.options.history_summary_interval_ms != 0) due = @min(due, self.next_history_summary_ms);
        if (self.options.history_purge_interval_ms != 0 and self.history_purge_submitted_ms == null) due = @min(due, self.next_history_purge_ms);
        if (self.archive) |ar| {
            if (self.options.archive_seal_interval_ms != 0) due = @min(due, ar.next_seal_ms);
            if (self.options.archive_upload_interval_ms != 0) due = @min(due, ar.next_upload_ms);
        }
        for (self.setup_sessions.items) |session| {
            const deadline = if (session.ble_wait) |wait| wait.deadline_mono_ms else session.last_activity_mono_ms +| setup_idle_timeout_ms +| 1;
            due = @min(due, deadline);
        }
        if (self.ble_host != null) {
            for (self.ble_pending.items) |pending| {
                if (!self.bleRestoreInProgress(pending.instance_id)) due = @min(due, pending.next_retry_ms);
            }
        }
        return @intCast(due -| now);
    }

    pub fn serve(self: *Runtime) !void {
        try self.startServer();
        if (self.measure) |m| m.noteServeStart(runtime_measure.nowNs());
        while (!shutdown_requested.load(.acquire)) {
            // Simulator time advances externally, not by sleeping for the
            // virtual remaining duration. Keep its normal polling cadence.
            if (self.options.sim_clock_path == null) self.updateClock();
            const timeout: i32 = if (self.options.sim_clock_path != null)
                @intCast(@min(self.options.tick_ms, 100))
            else
                self.nextPollTimeoutMs();
            _ = self.server.?.poll(timeout) catch |err| {
                self.logger.warn("IPC poll failed: {s}", .{@errorName(err)});
                return error.IpcFailure;
            };
            if (shutdown_requested.load(.acquire)) break;
            try self.tickWork();
        }
        self.updateClock();
        self.pump() catch {};
        self.finishObservations();
        if (self.measure) |m| {
            self.io_service.shutdown();
            self.writeMeasureSummary(self.io_service.activeCount(), true);
            m.deinit();
            self.measure = null;
        }
    }

    pub fn stepOnce(self: *Runtime) !void {
        try self.tickWork();
    }

    fn takeInventoryChange(_: *Runtime, any: *registry.AnyDriver) bool {
        const info = @typeInfo(registry.AnyDriver).@"union";
        inline for (info.field_names, info.field_types) |name, field_type| {
            if (field_type != void) {
                const tag: std.meta.Tag(registry.AnyDriver) = @field(std.meta.Tag(registry.AnyDriver), name);
                if (std.meta.activeTag(any.*) == tag) {
                    if (@hasDecl(field_type, "takeInventoryChange")) {
                        return @field(any.*, name).takeInventoryChange();
                    }
                    return false;
                }
            }
        }
        return false;
    }

    fn takeResyncRequest(_: *Runtime, any: *registry.AnyDriver) bool {
        const info = @typeInfo(registry.AnyDriver).@"union";
        inline for (info.field_names, info.field_types) |name, field_type| {
            if (field_type != void) {
                const tag: std.meta.Tag(registry.AnyDriver) = @field(std.meta.Tag(registry.AnyDriver), name);
                if (std.meta.activeTag(any.*) == tag) {
                    if (@hasDecl(field_type, "takeResyncRequest")) {
                        return @field(any.*, name).takeResyncRequest();
                    }
                    return false;
                }
            }
        }
        return false;
    }

    fn expireSetupSessions(self: *Runtime) void {
        var index = self.setup_sessions.items.len;
        while (index != 0) {
            index -= 1;
            const session = self.setup_sessions.items[index];
            if (session.ble_wait) |pending| {
                if (!pending.reply.connected()) {
                    self.freeSetupSession(self.setup_sessions.orderedRemove(index));
                } else if (self.clock_view.mono_ms >= pending.deadline_mono_ms) {
                    self.finishBleWait(session, error.Offline);
                }
            } else if (setupSessionExpired(session.last_activity_mono_ms, self.clock_view.mono_ms)) {
                self.freeSetupSession(self.setup_sessions.orderedRemove(index));
            }
        }
    }

    fn findDriverByInstance(self: *Runtime, instance_id: h.PublicId) ?*DriverEntry {
        for (self.drivers.items) |entry| {
            if (entry.instance_id.eql(instance_id)) return entry;
        }
        return null;
    }

    /// Only a privileged local operation can approve a pending locator. Bind
    /// approval to the reviewed tuple, not just the (spoofable) advertised ID.
    pub fn confirmEndpointChange(
        self: *Runtime,
        actor: core.Actor,
        key: []const u8,
        interface: []const u8,
        address: []const u8,
        port: u16,
    ) !void {
        self.updateClock();
        var snapshot = try self.discovery_engine.snapshot(self.allocator);
        defer snapshot.deinit();
        const view = snapshot.findKey(key) orelse return error.InvalidCandidate;
        const pending = view.pending_advertisement orelse return error.InvalidCandidate;
        if (pending.expires_mono_ms <= self.clock_view.mono_ms or !view.endpoint_verification_required) return error.InvalidCandidate;
        const owner = actor.channel == .local and actor.principal.kind == .local_owner and
            actor.connection_id == null and actor.grant_id == null;
        const matches = advertises(pending, address) and
            std.mem.eql(u8, pending.interface, interface) and pending.port == port and
            pending.transport == view.advertisement.transport and
            std.mem.eql(u8, pending.service_type, view.advertisement.service_type);
        const approved = owner and matches;
        try lan.validateCredentialForward(view.identity_verified, view.endpoint_verification_required and !approved, matches);
        const identity = view.advertised_id orelse return error.InvalidCandidate;
        const id = core.state.instanceId(view.integration_id, identity);
        const entry = self.findDriverByInstance(id) orelse return error.InvalidCandidate;
        var selected = pending;
        selected.addresses = &.{address};
        try self.applyVerifiedEndpoint(entry, view.integration_id, identity, selected);
        try self.discovery_engine.seedVerified(view.integration_id, identity, selected);
    }

    fn applyVerifiedEndpoint(
        self: *Runtime,
        entry: *DriverEntry,
        integration: []const u8,
        identity: []const u8,
        pending: h.Advertisement,
    ) !void {
        const allocator = self.allocator;
        if (pending.addresses.len == 0) return error.InvalidCandidate;
        const endpoint = pending.addresses[0];
        const port: u16 = pending.port orelse integrationDefaultPort(integration);
        const protocol = destinationProtocolForIntegration(integration, port, true);
        self.discovery_engine.validateDestinationForIntegration(integration, .{
            .protocol = protocol,
            .interface = pending.interface,
            .address = endpoint,
            .port = port,
            .is_discovery = false,
        }) catch return error.DestinationRejected;

        // A locator change never authorizes untrusted TXT to rewrite settings.
        const settings_json = entry.settings_json;

        var loaded_snapshot = self.storage.?.loadState(allocator) catch return error.StorageFailed;
        defer loaded_snapshot.deinit(allocator);
        var loaded: ?st.LoadedInstance = null;
        for (loaded_snapshot.instances) |instance| {
            if (instance.id.eql(entry.instance_id)) {
                loaded = instance;
                break;
            }
        }
        const loaded_instance = loaded orelse return error.InvalidCandidate;
        const old_spec = parseSingleInstance(allocator, loaded_instance.config_json) catch return error.InvalidConfig;
        defer freeSpec(allocator, old_spec);

        const secret_ref: ?h.SecretRef = if (old_spec.secret_scope) |scope|
            .{ .scope = scope, .key = old_spec.secret_key.? }
        else
            null;
        const new_config = h.InstanceConfig{
            .integration_id = integration,
            .config_version = loaded_instance.config_version,
            .external_id = identity,
            .endpoint = endpoint,
            .port = port,
            .secret = secret_ref,
            .settings = settings_json,
        };
        var temp_any = registry.AnyDriver{ .none = {} };
        {
            var context = self.makeContext();
            self.scratch.reset();
            self.cancellation.reset();
            self.updateClock();
            self.setSimulatorSecretForConfig(new_config);
            defer self.clearSimulatorSecret();
            registry.initDriver(entry.driver_index, &context, new_config, &temp_any) catch return error.DriverInitFailed;
        }
        var temp_owned = true;
        errdefer if (temp_owned) registry.deinitDriver(&temp_any);

        const new_spec = InstanceSpec{
            .integration = @constCast(old_spec.integration),
            .external_id = @constCast(old_spec.external_id),
            .endpoint = @constCast(endpoint),
            .port = port,
            .secret_scope = if (old_spec.secret_scope) |scope| @constCast(scope) else null,
            .secret_key = if (old_spec.secret_key) |key| @constCast(key) else null,
            .settings_json = @constCast(settings_json),
        };
        const config_json = serializeInstanceSpec(allocator, new_spec) catch return error.OutOfMemory;
        defer allocator.free(config_json);
        self.storage.?.putInstance(.{
            .id = entry.instance_id,
            .integration = integration,
            .external_id = identity,
            .config_version = loaded_instance.config_version,
            .config_json = config_json,
            .secret_ref = loaded_instance.secret_ref,
            .alias = loaded_instance.alias,
            .revision = loaded_instance.revision + 1,
            .enabled = loaded_instance.enabled,
            .tombstoned = loaded_instance.tombstoned,
            .updated_utc_ms = self.clock_view.utc_ms,
        }) catch return error.StorageFailed;

        var old_any = entry.any;
        entry.any = temp_any;
        temp_owned = false;
        if (entry.initialized) registry.deinitDriver(&old_any);
        entry.next_refresh_ms = self.clock_view.mono_ms + self.options.refresh_interval_ms;
        entry.next_reconcile_ms = self.clock_view.mono_ms + self.options.reconcile_interval_ms;
        self.enumerateDriver(entry) catch {};
        self.configureLocalGrants();
        _ = self.refreshDriver(entry);
        self.syncReplication();
    }

    fn pollDiscovery(self: *Runtime) void {
        self.discovery_engine.tick();
        const errors = self.discovery_engine.stats.backend_errors;
        if (errors == self.discovery_errors_reported) return;
        self.discovery_errors_reported = errors;
        self.logger.warn("LAN discovery socket error; check selected interfaces and multicast access (mDNS: {d}, SSDP: {d} active sockets)", .{
            self.discovery_mdns.count, self.discovery_ssdp.count,
        });
    }

    fn tickWork(self: *Runtime) !void {
        self.blePump();
        self.pollBleSetups();
        try self.retryPendingBleEnrollments();
        if (self.discovery_engine_initialized) {
            var discovery_span = self.trace.start(null, .discovery_cycle);
            defer discovery_span.finish(.ok);
            self.pollDiscovery();
        }

        // Scheduled refresh, bounded to one driver per tick.
        if (self.options.refresh_interval_ms != 0) {
            for (self.drivers.items) |entry| {
                if (!entry.initialized) continue;
                if (self.clock_view.mono_ms < entry.next_refresh_ms) continue;
                _ = self.refreshDriver(entry);
                entry.next_refresh_ms = self.clock_view.mono_ms + self.options.refresh_interval_ms;
                break;
            }
        }

        // Periodic inventory reconciliation (default 15 minutes).
        if (self.options.reconcile_interval_ms != 0) {
            for (self.drivers.items) |entry| {
                if (!entry.initialized) continue;
                if (self.clock_view.mono_ms < entry.next_reconcile_ms) continue;
                self.enumerateDriver(entry) catch {};
                self.configureLocalGrants();
                _ = self.refreshDriver(entry);
                entry.next_reconcile_ms = self.clock_view.mono_ms + self.options.reconcile_interval_ms;
                break;
            }
        }

        // Poll driver-owned push streams.
        for (self.drivers.items) |entry| {
            if (!entry.initialized) continue;
            const meta = self.metaAt(entry.driver_index) orelse continue;
            if (meta.manifest.link != .local_push or !meta.has_poll) continue;
            var binding = self.engine.driverSink(entry.instance_id);
            var sink = binding.sink();
            self.scratch.reset();
            registry.poll(&entry.any, &sink, self.options.poll_budget_ms) catch |err| {
                if (err != error.Cancelled and self.clock_view.mono_ms >= entry.last_poll_error_ms + 1000) {
                    entry.last_poll_error_ms = self.clock_view.mono_ms;
                    self.logger.warn("driver poll failed for {s}: {s}", .{ self.driverIdAt(entry.driver_index), @errorName(err) });
                }
                continue;
            };
            self.setReachable(entry.instance_id, true);
            if (self.takeResyncRequest(&entry.any)) {
                _ = self.refreshDriver(entry);
            }
            if (self.takeInventoryChange(&entry.any)) {
                self.enumerateDriver(entry) catch {};
                self.configureLocalGrants();
                _ = self.refreshDriver(entry);
            }
        }

        self.applySimStimulus();
        self.prioritizeRuleInputs();
        if (self.measure) |m| m.onPumpStart(runtime_measure.nowNs());
        self.pump() catch |err| {
            self.logger.warn("core pump failed: {s}", .{@errorName(err)});
            return err;
        };
        self.syncClimateSetpoints();
        if (self.rule_engine_initialized) {
            self.tickRules();
            self.prioritizeRuleInputs();
            if (self.measure) |m| m.onPumpStart(runtime_measure.nowNs());
            self.pump() catch |err| {
                self.logger.warn("core rule pump failed: {s}", .{@errorName(err)});
                return err;
            };
            self.rule_engine.refreshCommandOutcomes(&self.engine);
            self.flushRuleDecisions();
        }
        self.refreshStaleness();
        self.flushObservations();
        self.syncReplication();
        self.tickReplication();
        _ = self.trace.flush();
        self.runArchiveMaintenance();
        self.runAiMaintenance();
        self.runHistoryMaintenance();
        if (self.measure) |m| {
            const now = runtime_measure.nowNs();
            var queue_depth: usize = 0;
            var queue_age_ms: u64 = 0;
            if (self.storage) |storage| {
                const storage_stats = storage.stats();
                queue_depth = storage_stats.queue_depth;
                queue_age_ms = storage_stats.queue_age_ms;
            }
            m.sampleTick(
                now,
                runtime_measure.readRssBytes() orelse 0,
                self.engine.observations.items.len,
                self.engine.commands.pending.items.len,
                queue_depth,
                queue_age_ms,
            );
        }
    }

    // -------------------------------------------------------------------
    // Stage 5 remote replication and local-owner remote control.

    fn replicationJournal(self: *Runtime) replication.CommandJournal {
        return .{
            .ptr = self,
            .lookup_fn = replicationJournalLookup,
            .record_intent_fn = replicationJournalRecordIntent,
            .record_outcome_fn = replicationJournalRecordOutcome,
        };
    }

    fn replicationJournalLookup(ptr: *anyopaque, principal_id: [16]u8, command_id: []const u8, out: *replication.StoredOutcome) replication.JournalError!bool {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        const storage = self.storage orelse return error.Unavailable;
        var cmd: [16]u8 = undefined;
        if (!decodeCommandId(command_id, &cmd)) return error.StorageFailed;
        var principal_buf: [37]u8 = undefined;
        const principal_text = replicationPrincipalText(principal_id, &principal_buf);
        var tx = storage.beginRead() catch return error.Unavailable;
        defer tx.deinit();
        const db = tx.database() catch return error.Unavailable;
        var stmt = db.prepare("SELECT fingerprint, status FROM commands WHERE principal = ? AND command_id = ?;") catch return error.StorageFailed;
        defer stmt.finalize();
        stmt.bindText(1, principal_text) catch return error.StorageFailed;
        stmt.bindBlob(2, &cmd) catch return error.StorageFailed;
        const has_row = stmt.step() catch return error.StorageFailed;
        if (!has_row) return false;
        const fp = stmt.columnBlob(0) orelse return error.StorageFailed;
        if (fp.len != 32) return error.StorageFailed;
        @memcpy(&out.fingerprint, fp[0..32]);
        const status_text = stmt.columnText(1) orelse return error.StorageFailed;
        out.status = std.meta.stringToEnum(replication.ResultStatus, status_text) orelse return error.StorageFailed;
        out.reason = .none;
        return true;
    }

    fn replicationJournalRecordIntent(ptr: *anyopaque, intent: replication.JournalIntent) replication.JournalError!void {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        const storage = self.storage orelse return error.Unavailable;
        var cmd: [16]u8 = undefined;
        if (!decodeCommandId(intent.command_id, &cmd)) return error.StorageFailed;
        const target = decodePublicId(intent.target) orelse return error.StorageFailed;
        var principal_buf: [37]u8 = undefined;
        const principal_text = replicationPrincipalText(intent.principal_id, &principal_buf);
        _ = storage.commitCommandIntent(.{
            .principal = principal_text,
            .command_id = cmd,
            .fingerprint = intent.fingerprint,
            .capability_id = target,
            .status = .accepted,
            .request_redacted_json = "{\"remote\":true}",
            .created_utc_ms = self.clock_view.utc_ms,
            .desired = null,
            .pending_command_id = cmd,
            .audit_event = null,
        }) catch return error.StorageFailed;
    }

    fn replicationJournalRecordOutcome(ptr: *anyopaque, principal_id: [16]u8, command_id: []const u8, status: replication.ResultStatus, reason: replication.DenialReason) replication.JournalError!void {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        const storage = self.storage orelse return error.Unavailable;
        var cmd: [16]u8 = undefined;
        if (!decodeCommandId(command_id, &cmd)) return error.StorageFailed;
        var principal_buf: [37]u8 = undefined;
        const principal_text = replicationPrincipalText(principal_id, &principal_buf);
        var outcome_buf: [160]u8 = undefined;
        const outcome_json = std.fmt.bufPrint(&outcome_buf, "{{\"remote\":true,\"status\":\"{s}\",\"reason\":\"{s}\"}}", .{ @tagName(status), @tagName(reason) }) catch "{}";
        var confirmed: ?st.Observation = null;
        if (status == .confirmed) {
            var tx = storage.beginRead() catch return error.Unavailable;
            defer tx.deinit();
            const db = tx.database() catch return error.Unavailable;
            var stmt = db.prepare("SELECT capability_id FROM commands WHERE principal = ? AND command_id = ?;") catch return error.StorageFailed;
            defer stmt.finalize();
            stmt.bindText(1, principal_text) catch return error.StorageFailed;
            stmt.bindBlob(2, &cmd) catch return error.StorageFailed;
            const has_row = stmt.step() catch return error.StorageFailed;
            if (!has_row) return error.StorageFailed;
            const target = h.PublicId{ .bytes = stmt.columnPublicId(0) catch return error.StorageFailed };
            if (self.engine.state.capabilityById(target)) |capability| {
                if (capability.state.reported) |reported| {
                    confirmed = self.currentObservation(capability, reported);
                }
            }
        }
        storage.commitCommandOutcome(.{
            .principal = principal_text,
            .command_id = cmd,
            .status = replicationStorageStatus(status),
            .completed_utc_ms = self.clock_view.utc_ms,
            .outcome_redacted_json = outcome_json,
            .confirmed = confirmed,
        }) catch return error.StorageFailed;
        if (confirmed) |observation| self.notePersistedObservation(observation);
    }

    fn replicationStorageStatus(status: replication.ResultStatus) st.CommandStatus {
        return switch (status) {
            .accepted => .accepted,
            .submitted => .submitted,
            .confirmed => .confirmed,
            .assumed => .assumed,
            .unknown => .unknown,
            .failed => .failed,
            .rejected => .rejected,
            .expired => .expired,
            .conflict => .conflict,
        };
    }

    fn replicationCoreStatus(outcome: core.CommandOutcome) replication.ResultStatus {
        // Keep the remote journal open until the core's terminal write sticks.
        // A local status query must still see the uncertain outcome.
        if (outcome.status == .unknown and outcome.reason == .persistence_failed) return .submitted;
        return switch (outcome.status) {
            .accepted => .accepted,
            .submitted => .submitted,
            .confirmed => .confirmed,
            .assumed => .assumed,
            .unknown => .unknown,
            .failed => .failed,
            .rejected => .rejected,
            .expired => .expired,
            .conflict => .conflict,
        };
    }

    fn replicationExecutor(self: *Runtime) replication.Executor {
        return .{ .ptr = self, .execute_fn = replicationExecute, .outcome_fn = replicationOutcome };
    }

    fn replicationOutcome(ptr: *anyopaque, principal_id: [16]u8, command_id: []const u8) ?replication.ResultStatus {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        var cmd: [16]u8 = undefined;
        if (!decodeCommandId(command_id, &cmd)) return null;
        const outcome = self.engine.getCommandOutcome(.{ .id = principal_id, .kind = .remote }, cmd) orelse return null;
        return replicationCoreStatus(outcome);
    }

    fn replicationExecute(ptr: *anyopaque, execution: replication.Execution) replication.ExecutorError!replication.ExecutionOutcome {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        self.updateClock();
        var cmd: [16]u8 = undefined;
        if (!decodeCommandId(execution.command_id, &cmd)) return error.Failed;
        const principal = core.Principal{ .id = execution.principal_id, .kind = .remote };
        var actor = core.Actor.remote(principal, execution.connection_id, execution.credential);
        actor.grant_id = execution.grant_id;
        var request = core.CommandRequest.absolute(actor, cmd, execution.target_id, execution.value, execution.expected_revision, self.clock_view.mono_ms + 30_000);
        request.request_id = hashesId("home.remote-request.v1", execution.command_id);
        request.freshness_token_id = execution.freshness_token_id;
        request.cause = .user;
        var outcome = self.submitTraced(request) catch return error.Failed;
        if (outcome.status == .accepted) {
            self.pump() catch return error.Failed;
            if (self.rule_engine_initialized) {
                self.tickRules();
                self.prioritizeRuleInputs();
                self.pump() catch return error.Failed;
                self.rule_engine.refreshCommandOutcomes(&self.engine);
                self.flushRuleDecisions();
            }
            self.syncClimateSetpoints();
            self.flushObservations();
            if (self.engine.getCommandOutcome(principal, cmd)) |latest| outcome = latest;
            self.syncReplication();
        }
        return .{ .status = replicationCoreStatus(outcome), .reason = .none };
    }

    fn replicationAudit(self: *Runtime) replication.AuditSink {
        return .{ .ptr = self, .record_fn = replicationAuditRecord };
    }

    fn replicationAuditRecord(ptr: ?*anyopaque, event: replication.AuditEvent) void {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        self.logger.info("remote audit kind={s} reason={s} outcome={s}", .{ @tagName(event.kind), @tagName(event.reason), event.outcome });
    }

    fn replicationProjectionId(ptr: *anyopaque, fingerprint: [32]u8, rotate: bool) error{ProjectionUnavailable}![16]u8 {
        const self: *Runtime = @ptrCast(@alignCast(ptr));
        const storage = self.storage orelse return error.ProjectionUnavailable;
        return storage.projectionId(fingerprint, rotate) catch return error.ProjectionUnavailable;
    }

    fn initReplication(self: *Runtime, projection_store: ?replication.ProjectionStore) !void {
        const board = self.allocator.create(replication.BoardReplication) catch return error.OutOfMemory;
        const config = replication.Config{
            .expected_origin = self.options.remote_origin orelse "",
            .expected_rp_id = self.options.remote_rp_id orelse "",
        };
        board.* = replication.BoardReplication.init(
            self.allocator,
            &self.engine.policy,
            config,
            .{
                .audit = self.replicationAudit(),
                .projection_store = projection_store,
                .journal = self.replicationJournal(),
                .executor = self.replicationExecutor(),
            },
        );
        errdefer self.allocator.destroy(board);
        errdefer board.deinit();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const alloc = arena_state.allocator();

        const raw = try self.rawReplicationSnapshot(alloc);
        board.clock = self.clock_view;
        try board.startStream(raw);
        self.replication = board;
        self.cacheReplicationState();
    }

    fn idString(alloc: std.mem.Allocator, id: h.PublicId) ![]const u8 {
        const hex = std.fmt.bytesToHex(id.bytes, .lower);
        return alloc.dupe(u8, &hex);
    }

    fn projectedAccess(self: *Runtime, device: *const core.state.Device, access: h.Access) h.Access {
        const instance = self.engine.state.instanceById(device.instance_id) orelse return .read;
        return if (instance.enabled) access else .read;
    }

    fn rawReplicationSnapshot(self: *Runtime, alloc: std.mem.Allocator) !replication.RawSnapshot {
        self.indexReplicationChannels();
        var areas = std.ArrayList(replication.Area).empty;
        for (self.engine.state.areas.items) |area| {
            if (area.tombstoned) continue;
            try areas.append(alloc, .{
                .id = try idString(alloc, area.id),
                .name = area.name,
                .parent_id = if (area.parent) |id| try idString(alloc, id) else null,
            });
        }
        var devices = std.ArrayList(replication.RawDevice).empty;
        var descriptors = std.ArrayList(replication.RawDescriptor).empty;
        var observations = std.ArrayList(replication.RawObservation).empty;
        for (self.engine.state.devices.items) |*device| {
            if (device.tombstoned) continue;
            const channels = self.replication_device_channels.items[device.handle.index];
            const instance_id = try idString(alloc, device.instance_id);
            try devices.append(alloc, .{
                .device = .{
                    .id = try idString(alloc, device.id),
                    .instance_id = instance_id,
                    .name = channels.name(device.displayName()),
                    .area_id = if (device.area_id) |id| try idString(alloc, id) else null,
                    .available = device.reachability != .@"unreachable",
                },
                .channel = channels.device(),
            });
        }
        for (self.engine.state.capabilities.items) |*capability| {
            if (capability.tombstoned) continue;
            const device = self.engine.state.deviceById(capability.device_id) orelse continue;
            if (device.tombstoned) continue;
            const channel = self.replication_device_channels.items[device.handle.index].capability(capability.kind);
            var target_buf: [32]u8 = undefined;
            const target = try alloc.dupe(u8, encodeHex16(capability.id.bytes, &target_buf));
            var device_buf: [32]u8 = undefined;
            const device_id = try alloc.dupe(u8, encodePublicId(capability.device_id, &device_buf));
            const enum_values: ?[]const []const u8 = if (capability.descriptor.enum_symbols.len != 0) capability.descriptor.enum_symbols else null;
            try descriptors.append(alloc, .{
                .descriptor = .{
                    .target = target,
                    .device_id = device_id,
                    .kind = capability.kind,
                    .unit = wireUnit(capability.descriptor),
                    .access = self.projectedAccess(device, capability.descriptor.access),
                    .min = capability.descriptor.min,
                    .max = capability.descriptor.max,
                    .step = capability.descriptor.step,
                    .precision = if (capability.descriptor.precision != 0) capability.descriptor.precision else null,
                    .enum_values = enum_values,
                },
                .channel = channel,
            });
            if (capability.state.reported) |reported| {
                var pending_text: ?[]const u8 = null;
                if (capability.state.pending_command_id) |pending| {
                    var pending_buf: [32]u8 = undefined;
                    pending_text = try alloc.dupe(u8, encodeHex16(pending, &pending_buf));
                }
                try observations.append(alloc, .{
                    .observation = .{
                        .target = target,
                        .device_id = device_id,
                        .value = reported,
                        .quality = capability.state.quality,
                        .observed_utc_ms = capability.state.observed_utc_ms,
                        .revision = capability.state.revision,
                        .desired = capability.state.desired,
                        .pending_command_id = pending_text,
                    },
                    .channel = channel,
                });
            }
        }
        return .{
            .areas = areas.items,
            .devices = devices.items,
            .descriptors = descriptors.items,
            .observations = observations.items,
            .records = &.{},
        };
    }

    fn indexReplicationChannels(self: *Runtime) void {
        const state = &self.engine.state;
        const channels = self.replication_device_channels.items[0..state.devices.items.len];
        for (state.devices.items, channels) |*device, *entry| {
            const instance = state.instanceById(device.instance_id) orelse {
                entry.* = .{ .primary = .raw_inventory };
                continue;
            };
            entry.* = .{ .unifi = UniFi.fromIntegration(instance.integration_id) };
        }
        for (state.capabilities.items) |*capability| {
            if (capability.tombstoned) continue;
            const device = state.device_index.get(core.state.idKey(capability.device_id)) orelse continue;
            const entry = &channels[device];
            if (entry.unifi != null or entry.primary == .raw_inventory) continue;
            if (entry.primary) |channel| {
                const board = self.replication orelse continue;
                if (board.projectionFilter().allowsChannel(channel)) continue;
            }
            entry.primary = replication.defaultChannelForKind(capability.kind);
        }
    }

    fn replicationCapabilityChannel(self: *Runtime, capability: *const core.state.Capability) replication.Channel {
        const index = self.engine.state.device_index.get(core.state.idKey(capability.device_id)) orelse return .raw_inventory;
        return self.replication_device_channels.items[index].capability(capability.kind);
    }

    fn cacheReplicationState(self: *Runtime) void {
        self.replication_synced_caps.clearRetainingCapacity();
        self.replication_synced_devices.clearRetainingCapacity();
        const board = self.replication orelse return;
        self.replication_dirty_caps.clear();
        self.replication_dirty_devices.clear();
        self.replication_filter_generation = board.projectionFilter().policy.generation;
        for (self.engine.state.capabilities.items) |*capability| {
            if (capability.tombstoned) continue;
            if (!board.projectionFilter().allowsChannel(self.replicationCapabilityChannel(capability))) continue;
            if (capability.state.reported) |reported| {
                self.replication_synced_caps.putAssumeCapacity(core.state.idKey(capability.id), .{
                    .value = reported,
                    .quality = capability.state.quality,
                    .observed_utc_ms = capability.state.observed_utc_ms,
                    .revision = capability.state.revision,
                    .desired = capability.state.desired,
                    .pending_command_id = capability.state.pending_command_id,
                });
            }
        }
        for (self.engine.state.devices.items) |*device| {
            if (device.tombstoned) continue;
            const channel = self.replication_device_channels.items[device.handle.index].device();
            if (!board.projectionFilter().allowsChannel(channel)) continue;
            self.replication_synced_devices.putAssumeCapacity(core.state.idKey(device.id), device.reachability != .@"unreachable");
        }
    }

    fn syncReplication(self: *Runtime) void {
        const board = self.replication orelse return;
        if (self.replication_inventory_dirty) {
            var arena = std.heap.ArenaAllocator.init(self.allocator);
            defer arena.deinit();
            const raw = self.rawReplicationSnapshot(arena.allocator()) catch |err| {
                self.logger.warn("replication snapshot failed: {s}", .{@errorName(err)});
                return;
            };
            board.clock = self.clock_view;
            board.replaceProjectedState(raw) catch |err| {
                self.logger.warn("replication inventory update failed: {s}", .{@errorName(err)});
                return;
            };
            self.replication_inventory_dirty = false;
            self.cacheReplicationState();
            return;
        }
        const caps = &self.replication_dirty_caps;
        const devices = &self.replication_dirty_devices;
        const generation = board.projectionFilter().policy.generation;
        if (generation != self.replication_filter_generation) {
            // Hidden changes did not advance the old visible cache. Revisit
            // them only when the filter changes, retaining its rotated epoch.
            self.indexReplicationChannels();
            caps.markAll(self.engine.state.capabilities.items.len);
            devices.markAll(self.engine.state.devices.items.len);
            self.replication_filter_generation = generation;
        }
        if (caps.indices.items.len == 0 and devices.indices.items.len == 0) return;
        self.replication_checks +|= caps.indices.items.len + devices.indices.items.len;
        var retry_caps = false;
        for (caps.ordered()) |index| {
            const capability = &self.engine.state.capabilities.items[index];
            if (capability.tombstoned) continue;
            const reported = capability.state.reported orelse continue;
            const channel = self.replicationCapabilityChannel(capability);
            if (!board.projectionFilter().allowsChannel(channel)) continue;
            const key = core.state.idKey(capability.id);
            const current = ReplicationSyncedCap{
                .value = reported,
                .quality = capability.state.quality,
                .observed_utc_ms = capability.state.observed_utc_ms,
                .revision = capability.state.revision,
                .desired = capability.state.desired,
                .pending_command_id = capability.state.pending_command_id,
            };
            if (self.replication_synced_caps.get(key)) |old| {
                if (replicationValueEqualValues(old.value, current.value) and
                    old.quality == current.quality and
                    old.observed_utc_ms == current.observed_utc_ms and
                    old.revision == current.revision and
                    optionalReplicationValueEqual(old.desired, current.desired) and
                    optionalReplicationIdEqual(old.pending_command_id, current.pending_command_id))
                {
                    continue;
                }
            }
            var target_buf: [32]u8 = undefined;
            const target = encodeHex16(capability.id.bytes, &target_buf);
            var device_buf: [32]u8 = undefined;
            var pending_buf: [32]u8 = undefined;
            const pending_text = if (capability.state.pending_command_id) |pending| encodeHex16(pending, &pending_buf) else null;
            const observation = replication.Observation{
                .target = target,
                .device_id = encodePublicId(capability.device_id, &device_buf),
                .value = reported,
                .quality = capability.state.quality,
                .observed_utc_ms = capability.state.observed_utc_ms,
                .revision = capability.state.revision,
                .desired = capability.state.desired,
                .pending_command_id = pending_text,
            };
            const applied = board.applyStateChange(.{ .observation = observation }, channel) catch |err| {
                self.logger.warn("replication apply failed: {s}", .{@errorName(err)});
                retry_caps = true;
                continue;
            };
            if (!applied.visible) continue;
            self.replication_synced_caps.putAssumeCapacity(key, current);
        }
        if (!retry_caps) caps.clear();
        var retry_devices = false;
        for (devices.ordered()) |index| {
            const device = &self.engine.state.devices.items[index];
            if (device.tombstoned) continue;
            const available = device.reachability != .@"unreachable";
            const key = core.state.idKey(device.id);
            if (self.replication_synced_devices.get(key)) |previous| {
                if (previous == available) continue;
            }
            const channel = self.replication_device_channels.items[index].device();
            if (!board.projectionFilter().allowsChannel(channel)) continue;
            var id_buf: [32]u8 = undefined;
            const id_text = encodeHex16(device.id.bytes, &id_buf);
            const applied = board.applyStateChange(.{ .availability = .{ .device_id = id_text, .available = available } }, channel) catch |err| {
                self.logger.warn("replication availability failed: {s}", .{@errorName(err)});
                retry_devices = true;
                continue;
            };
            if (applied.visible) self.replication_synced_devices.putAssumeCapacity(key, available);
        }
        if (!retry_devices) devices.clear();
    }

    fn tickReplication(self: *Runtime) void {
        const board = self.replication orelse return;
        board.clock = self.clock_view;
        self.pruneReplicationChallenges();
        const tick = board.tick(self.clock_view) catch |err| {
            self.logger.warn("replication tick failed: {s}", .{@errorName(err)});
            return;
        };
        if (tick.reconnect_due) {
            self.trace.count(.reconnects, 1);
            var span = self.trace.start(null, .transport_retry);
            span.finish(.unavailable);
        }
        self.drainReplicationOutbox();
        if (!board.isConnected()) {
            if (self.replication_conn_index) |idx| {
                if (self.server) |server| server.closeConnection(idx);
            }
        }
    }

    fn drainReplicationOutbox(self: *Runtime) void {
        const board = self.replication orelse return;
        const server = self.server orelse return;
        const idx = self.replication_conn_index orelse return;
        while (board.takeOutbound()) |frame| {
            server.sendRawFrame(idx, frame) catch {
                self.allocator.free(frame);
                self.clearReplicationConnection();
                return;
            };
            self.allocator.free(frame);
        }
    }

    fn clearReplicationConnection(self: *Runtime) void {
        self.replication_conn_index = null;
        self.replication_connection_id = null;
        self.clearReplicationChallenges();
        if (self.replication) |board| {
            board.disconnect() catch {};
        }
    }

    fn freeReplicationChallengeBinding(self: *Runtime, binding: ReplicationChallengeBinding) void {
        self.allocator.free(binding.principal);
        self.allocator.free(binding.credential_id);
        self.allocator.free(binding.origin);
        self.allocator.free(binding.rp_id);
    }

    fn pruneReplicationChallenges(self: *Runtime) void {
        if (self.replication_challenges.count() == 0) return;
        var it = self.replication_challenges.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.expires_mono_ms > self.clock_view.mono_ms) continue;
            const key = entry.key_ptr.*;
            self.freeReplicationChallengeBinding(entry.value_ptr.*);
            self.replication_challenges.removeByPtr(entry.key_ptr);
            self.allocator.free(key);
        }
    }

    fn clearReplicationChallenges(self: *Runtime) void {
        var it = self.replication_challenges.iterator();
        while (it.next()) |entry| {
            self.freeReplicationChallengeBinding(entry.value_ptr.*);
            self.allocator.free(entry.key_ptr.*);
        }
        self.replication_challenges.clearRetainingCapacity();
    }

    fn remoteConnectorAccepted(context: ?*anyopaque, event: ipc.RawEvent) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        var span = self.trace.start(null, .replication_connect);
        var outcome: h.trace.Outcome = .unavailable;
        defer span.finish(outcome);
        const board = self.replication orelse return error.Unavailable;
        if (board.connector_stopped) return error.Unavailable;
        var uid_buf: [24]u8 = undefined;
        const uid_text = std.fmt.bufPrint(&uid_buf, "remote-uid-{d}", .{event.peer_uid}) catch return error.Internal;
        const old = self.replication_conn_index;
        const info = board.connect(uid_text) catch |err| switch (err) {
            error.ConnectorStopped => return error.Unavailable,
            else => return error.Internal,
        };
        self.replication_connection_id = info.connection_id;
        self.replication_conn_index = event.conn_index;
        self.clearReplicationChallenges();
        if (old) |idx| {
            if (idx != event.conn_index) {
                if (self.server) |server| server.closeConnection(idx);
            }
        }
        outcome = .ok;
        self.drainReplicationOutbox();
    }

    fn remoteConnectorFrame(context: ?*anyopaque, event: ipc.RawEvent, frame: []const u8) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        const board = self.replication orelse return error.InvalidRequest;
        const idx = self.replication_conn_index orelse return error.InvalidRequest;
        if (event.conn_index != idx) return error.InvalidRequest;
        board.clock = self.clock_view;
        const inbound = board.handleInboundFrame(frame) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ConnectorStopped => return error.Unavailable,
            else => return error.InvalidRequest,
        };
        if (inbound == .resync) {
            var span = self.trace.start(self.requestTrace(), .replication_gap);
            self.trace.count(.state_gaps, 1);
            span.finish(.ok);
        }
        self.drainReplicationOutbox();
    }

    fn remoteConnectorClosed(context: ?*anyopaque, event: ipc.RawEvent) void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        if (self.replication_conn_index) |idx| {
            if (idx == event.conn_index) {
                self.clearReplicationConnection();
            }
        }
    }

    fn handleRemote(context: ?*anyopaque, call: *ipc.Call) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        const body = switch (call.body) {
            .remote => |remote_body| remote_body,
            else => return error.InvalidRequest,
        };
        self.updateClock();
        const board = self.replication orelse return error.Unavailable;
        board.clock = self.clock_view;
        switch (body) {
            .status_request => try self.remoteStatus(call, board),
            .set_targets => |req| try self.remoteSetTargets(call, board, req.enabled, req.targets),
            .challenge => |req| try self.remoteChallenge(call, board, req.principal, req.credential_id, req.origin, req.rp_id, req.scope),
            .verify_result => |req| try self.remoteVerifyResult(call, board, req.challenge_id, req.verified, req.credential_id, req.origin, req.rp_id, req.user_verification, req.fingerprint),
            .revoke => |req| try self.remoteRevoke(call, board, req.grant_id),
            .kill_switch => |req| try self.remoteKillSwitch(call, board, req.engage),
            .status, .challenge_result, .verify_result_result, .ok => return error.InvalidRequest,
        }
    }

    fn remoteAllowedValues(alloc: std.mem.Allocator, domain: *const core.policy.ValueDomain) ![]const h.Value {
        var values = std.ArrayList(h.Value).empty;
        if (domain.has_enum) {
            for (domain.symbols[0..domain.symbol_count]) |symbol| {
                try values.append(alloc, .{ .symbol = symbol });
            }
            if (values.items.len == 0) return error.InvalidValue;
            return values.items;
        }
        if (domain.is_rgb) {
            if (domain.color_count == 0) return error.InvalidValue;
            const colors = try alloc.alloc(h.Value, domain.color_count);
            for (colors, domain.colors[0..domain.color_count]) |*value, color| value.* = .{ .rgb = color };
            return colors;
        }
        if (domain.min != null or domain.max != null) {
            const low = domain.min orelse 0;
            const high = domain.max orelse low;
            try values.append(alloc, .{ .integer = low });
            try values.append(alloc, .{ .integer = high });
            return values.items;
        }
        if (domain.only_bool) |flag| {
            try values.append(alloc, .{ .boolean = flag });
        } else {
            try values.append(alloc, .{ .boolean = true });
            try values.append(alloc, .{ .boolean = false });
        }
        return values.items;
    }

    fn remoteStatus(self: *Runtime, call: *ipc.Call, board: *replication.BoardReplication) ipc.HandlerError!void {
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const alloc = arena_state.allocator();
        var targets = std.ArrayList(ipc.RemoteTargetStatus).empty;
        for (self.engine.state.capabilities.items) |*capability| {
            if (capability.tombstoned) continue;
            const grant = self.engine.policy.targetGrant(capability.id) orelse continue;
            if (!grant.remote) continue;
            var buf: [32]u8 = undefined;
            const target_text = encodeHex16(capability.id.bytes, &buf);
            const allowed = remoteAllowedValues(alloc, &grant.remote_domain) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRequest,
            };
            try targets.append(alloc, .{
                .target = try alloc.dupe(u8, target_text),
                .kind = capability.kind,
                .allowed_values = allowed,
            });
        }
        var grants = std.ArrayList(ipc.RemoteGrantStatus).empty;
        for (self.engine.policy.remoteGrants()) |grant| {
            var gid_buf: [32]u8 = undefined;
            const grant_text = encodeHex16(grant.id, &gid_buf);
            for (grant.targets) |target_id| {
                var tbuf: [32]u8 = undefined;
                const target_text = encodeHex16(target_id.bytes, &tbuf);
                try grants.append(alloc, .{
                    .grant_id = try alloc.dupe(u8, grant_text),
                    .target = try alloc.dupe(u8, target_text),
                    .expires_mono_ms = grant.expires_mono_ms,
                });
            }
        }
        try call.sendRemoteStatus(.{
            .enabled = self.engine.policy.remote_enabled,
            .kill_switch = self.engine.policy.remote_kill_switch,
            .policy_version = self.engine.policy.version,
            .connector_connected = board.isConnected(),
            .targets = targets.items,
            .grants = grants.items,
        });
    }

    fn remoteConstraint(alloc: std.mem.Allocator, descriptor: h.Descriptor, allowed: []const h.Value) !core.policy.ValueConstraint {
        if (descriptor.enum_symbols.len != 0) {
            var symbols = std.ArrayList([]const u8).empty;
            for (allowed) |value| {
                const symbol = switch (value) {
                    .symbol => |text| text,
                    else => return error.InvalidValue,
                };
                var known = false;
                for (descriptor.enum_symbols) |candidate| {
                    if (std.mem.eql(u8, candidate, symbol)) {
                        known = true;
                        break;
                    }
                }
                if (!known) return error.InvalidValue;
                if (descriptor.kind == .climate_mode) {
                    if (!std.mem.eql(u8, symbol, "heat") and !std.mem.eql(u8, symbol, "off")) return error.InvalidValue;
                }
                try symbols.append(alloc, symbol);
            }
            if (symbols.items.len == 0) return error.InvalidValue;
            return .{ .symbols = symbols.items };
        }
        if (descriptor.unit == .rgb) {
            if (allowed.len == 0 or allowed.len > core.policy.max_rgb_values) return error.InvalidValue;
            const colors = try alloc.alloc([3]u8, allowed.len);
            for (allowed, colors) |value, *color| {
                if (value != .rgb) return error.InvalidValue;
                color.* = value.rgb;
            }
            return .{ .rgb = colors };
        }
        if (descriptor.unit == .none) {
            var saw_true = false;
            var saw_false = false;
            var only: ?bool = null;
            for (allowed) |value| {
                const flag = switch (value) {
                    .boolean => |flag| flag,
                    else => return error.InvalidValue,
                };
                if (flag) saw_true = true else saw_false = true;
                only = flag;
            }
            if (saw_true and saw_false) return .any;
            if (only) |flag| return .{ .boolean = flag };
            return error.InvalidValue;
        }
        if (allowed.len != 2) return error.InvalidValue;
        const low_v = switch (allowed[0]) {
            .integer => |value| value,
            else => return error.InvalidValue,
        };
        const high_v = switch (allowed[1]) {
            .integer => |value| value,
            else => return error.InvalidValue,
        };
        if (low_v > high_v) return error.InvalidValue;
        const desc_min = descriptor.min orelse std.math.minInt(i64);
        const desc_max = descriptor.max orelse std.math.maxInt(i64);
        const low = @max(low_v, desc_min);
        const high = @min(high_v, desc_max);
        if (low > high) return error.InvalidValue;
        return .{ .integer_range = .{ .min = low, .max = high } };
    }

    fn remoteSetTargets(self: *Runtime, call: *ipc.Call, board: *replication.BoardReplication, enabled: bool, targets_in: []const ipc.RemoteTargetRequest) ipc.HandlerError!void {
        if (self.engine.policy.remote_kill_switch) return error.Denied;
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const alloc = arena_state.allocator();
        var prepared = std.ArrayList(ReplicationPreparedTarget).empty;
        for (targets_in) |item| {
            const target_id = decodePublicId(item.target) orelse return error.InvalidRequest;
            const capability = self.engine.state.capabilityById(target_id) orelse return error.InvalidRequest;
            if (capability.tombstoned) return error.InvalidRequest;
            if (capability.descriptor.access == .read) return error.InvalidRequest;
            if (replication.BoardReplication.classifyRemoteOperation(item.target, capability.kind) != null) return error.Denied;
            const constraint = try remoteConstraint(alloc, capability.descriptor, item.allowed_values);
            if (capability.kind == .climate_mode or capability.kind == .target_temperature) {
                const unit = self.engine.policy.climateUnitForCapability(target_id) orelse return error.Denied;
                if (!unit.enabled) return error.Denied;
                if (unit.requires_group_mapping) {
                    const group_id = unit.group orelse return error.Denied;
                    const group = self.engine.policy.climateGroupByIdConst(group_id) orelse return error.Denied;
                    if (!group.mapping_verified) return error.Denied;
                }
                if (capability.kind == .target_temperature) {
                    const range = switch (constraint) {
                        .integer_range => |value| value,
                        else => return error.InvalidValue,
                    };
                    if (range.min < unit.min_temperature or range.max > unit.max_temperature) return error.InvalidValue;
                }
            }
            var target_buf: [32]u8 = undefined;
            const target_text = encodeHex16(capability.id.bytes, &target_buf);
            try prepared.append(alloc, .{
                .target_text = try alloc.dupe(u8, target_text),
                .target_id = target_id,
                .descriptor = capability.descriptor,
                .constraint = constraint,
                .kind = capability.kind,
            });
        }
        for (self.engine.state.capabilities.items) |*capability| {
            if (capability.tombstoned) continue;
            const existing = self.engine.policy.targetGrant(capability.id) orelse continue;
            if (!existing.remote) continue;
            var listed = false;
            for (prepared.items) |entry| {
                if (entry.target_id.eql(capability.id)) {
                    listed = true;
                    break;
                }
            }
            if (listed) continue;
            self.engine.policy.disableRemoteTarget(capability.id);
        }
        for (prepared.items) |entry| {
            board.registerTarget(entry.target_text, entry.target_id, entry.descriptor) catch return error.Internal;
            board.enableRemoteTarget(entry.target_text, entry.descriptor, entry.constraint) catch |err| switch (err) {
                error.ForbiddenTarget => return error.Denied,
                else => return error.Internal,
            };
            if (entry.kind == .climate_mode or entry.kind == .target_temperature) {
                if (self.engine.policy.climateUnitForCapability(entry.target_id)) |unit| {
                    self.engine.policy.setClimateUnitRemoteVerified(unit.id, true) catch {};
                }
            }
        }
        board.setRemoteEnabled(enabled) catch return error.Internal;
        self.clearReplicationChallenges();
        self.drainReplicationOutbox();
        try call.sendRemoteOk();
    }

    fn remoteChallenge(self: *Runtime, call: *ipc.Call, board: *replication.BoardReplication, principal: []const u8, credential_id: []const u8, origin: []const u8, rp_id: []const u8, scope_in: []const []const u8) ipc.HandlerError!void {
        self.pruneReplicationChallenges();
        const origin_cfg = self.options.remote_origin orelse return error.Unavailable;
        const rp_cfg = self.options.remote_rp_id orelse return error.Unavailable;
        if (!std.mem.eql(u8, origin, origin_cfg)) return error.Denied;
        if (!std.mem.eql(u8, rp_id, rp_cfg)) return error.Denied;
        if (!board.isConnected()) return error.Unavailable;
        if (!self.engine.policy.remote_enabled or self.engine.policy.remote_kill_switch) return error.Unavailable;
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const alloc = arena_state.allocator();
        const scope = try alloc.alloc([]const u8, scope_in.len);
        for (scope_in, 0..) |name, index| scope[index] = try alloc.dupe(u8, name);
        const info = board.issueChallenge(principal, credential_id, scope) catch |err| switch (err) {
            error.RemoteDisabled => return error.Unavailable,
            error.InvalidConfig => return error.Unavailable,
            error.InvalidScope, error.InvalidPrincipal, error.ForbiddenTarget => return error.InvalidRequest,
            error.TooManyChallenges => return error.Unavailable,
            else => return error.Internal,
        };
        if (info.value.len != 32) return error.Internal;
        var challenge: [32]u8 = undefined;
        @memcpy(&challenge, info.value);
        {
            const owned_key = try self.allocator.dupe(u8, info.id);
            errdefer self.allocator.free(owned_key);
            const owned_principal = try self.allocator.dupe(u8, principal);
            errdefer self.allocator.free(owned_principal);
            const owned_credential = try self.allocator.dupe(u8, credential_id);
            errdefer self.allocator.free(owned_credential);
            const owned_origin = try self.allocator.dupe(u8, origin);
            errdefer self.allocator.free(owned_origin);
            const owned_rp = try self.allocator.dupe(u8, rp_id);
            errdefer self.allocator.free(owned_rp);
            if (try self.replication_challenges.fetchPut(self.allocator, owned_key, .{
                .principal = owned_principal,
                .credential_id = owned_credential,
                .origin = owned_origin,
                .rp_id = owned_rp,
                .challenge = challenge,
                .expires_mono_ms = info.expires_mono_ms,
            })) |old| {
                self.freeReplicationChallengeBinding(old.value);
                // fetchPut retains the original key on replacement.
                self.allocator.free(owned_key);
            }
        }
        var b64: [44]u8 = undefined;
        _ = std.base64.standard.Encoder.encode(&b64, &challenge);
        const expires_utc = if (info.expires_mono_ms >= self.clock_view.mono_ms)
            self.clock_view.utc_ms + (info.expires_mono_ms - self.clock_view.mono_ms)
        else
            self.clock_view.utc_ms;
        try call.sendRemoteChallenge(info.id, &b64, origin, rp_id, expires_utc);
    }

    fn remoteVerifyResult(self: *Runtime, call: *ipc.Call, board: *replication.BoardReplication, challenge_id: []const u8, verified: bool, credential_id: []const u8, origin: []const u8, rp_id: []const u8, user_verification: bool, fingerprint: []const u8) ipc.HandlerError!void {
        const removed = self.replication_challenges.fetchRemove(challenge_id) orelse return error.Denied;
        const owned = removed.value;
        self.allocator.free(removed.key);
        defer self.freeReplicationChallengeBinding(owned);
        if (self.clock_view.mono_ms >= owned.expires_mono_ms) return error.Denied;
        if (!verified or !user_verification) return error.Denied;
        if (!std.mem.eql(u8, owned.credential_id, credential_id)) return error.Denied;
        if (!std.mem.eql(u8, owned.origin, origin)) return error.Denied;
        if (!std.mem.eql(u8, owned.rp_id, rp_id)) return error.Denied;
        const expected_fp = credentialFingerprintHex(credential_id);
        if (!std.mem.eql(u8, &expected_fp, fingerprint)) return error.Denied;
        const connection_id = self.replication_connection_id orelse return error.Denied;
        var assertion_buf: [640]u8 = undefined;
        const assertion_json = std.fmt.bufPrint(
            &assertion_buf,
            "{{\"v\":1,\"kind\":\"authorize\",\"request_id\":\"remote-verify\",\"body\":{{\"phase\":\"assertion\",\"principal_id\":\"{s}\",\"credential_id\":\"{s}\",\"challenge_id\":\"{s}\",\"origin\":\"{s}\",\"rp_id\":\"{s}\",\"assertion\":\"{s}\"}}}}",
            .{ owned.principal, owned.credential_id, challenge_id, owned.origin, owned.rp_id, fingerprint },
        ) catch return error.Internal;
        const inbound = board.handleInboundFrame(assertion_json) catch return error.Denied;
        switch (inbound) {
            .assertion => |ok| if (!ok) return error.Denied,
            else => return error.Denied,
        }
        var ctx = ReplicationVerifyContext{ .verified = verified, .user_verified = user_verification };
        const verifier = replication.Verifier{ .ptr = @ptrCast(&ctx), .verify_fn = replicationVerifyFn };
        const issue = board.completeAuthorization(connection_id, challenge_id, verifier) catch return error.Internal;
        if (!issue.granted) return error.Denied;
        var expires_mono: ?u64 = null;
        for (self.engine.policy.remoteGrants()) |grant| {
            if (std.mem.eql(u8, &grant.id, &issue.grant_id)) {
                expires_mono = grant.expires_mono_ms;
                break;
            }
        }
        const mono = expires_mono orelse return error.Internal;
        try call.sendRemoteVerifyResult(issue.wire_grant_id[0..], mono);
        self.drainReplicationOutbox();
    }

    fn remoteRevoke(self: *Runtime, call: *ipc.Call, board: *replication.BoardReplication, grant_id: []const u8) ipc.HandlerError!void {
        _ = board.revokeGrant(grant_id) catch return error.Internal;
        self.clearReplicationChallenges();
        self.drainReplicationOutbox();
        try call.sendRemoteOk();
    }

    fn remoteKillSwitch(self: *Runtime, call: *ipc.Call, board: *replication.BoardReplication, engage: bool) ipc.HandlerError!void {
        if (engage) {
            const stopped = board.remoteKillSwitch();
            self.clearReplicationChallenges();
            if (self.replication_conn_index) |idx| {
                if (self.server) |server| server.closeConnection(idx);
            }
            stopped catch return error.Internal;
        } else {
            board.restartConnector() catch return error.Internal;
            self.engine.policy.releaseRemoteKillSwitch();
            board.setRemoteEnabled(false) catch return error.Internal;
            self.clearReplicationChallenges();
        }
        self.drainReplicationOutbox();
        try call.sendRemoteOk();
    }

    fn handleSnapshot(context: ?*anyopaque, call: *ipc.Call) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        if (call.body != .snapshot) return error.InvalidRequest;
        self.updateClock();
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const alloc = arena.allocator();
        const request = &call.body.snapshot;
        const poll = call.socket_kind == .local and call.identity == .local_service and
            request.part == 1 and request.final and request.revision == 0 and
            request.areas.len == 0 and request.devices.len == 0 and
            request.descriptors.len == 0 and request.observations.len == 0 and
            std.mem.startsWith(u8, request.snapshot_id, "poll:");
        // A null mask requests the full projection; an empty mask needs no rows.
        var changed: ?[]const bool = null;
        const snapshot_id = if (poll) blk: {
            const plan = try self.snapshot_tracker.prepare(self.allocator, alloc, &self.engine.state, request.*, self.epoch);
            if (!plan.full) changed = plan.changed;
            break :blk plan.snapshot_id;
        } else blk: {
            self.snapshot_counter += 1;
            break :blk try std.fmt.allocPrint(alloc, "snap-{d}", .{self.snapshot_counter});
        };
        const remote_filter = call.identity == .remote_connector;
        const revision = self.aggregateRevision();

        var areas = std.ArrayList(ipc.Area).empty;
        var devices = std.ArrayList(ipc.Device).empty;
        if (changed == null and !remote_filter) {
            for (self.engine.state.areas.items) |*area| {
                if (area.tombstoned) continue;
                try areas.append(alloc, .{
                    .id = try idString(alloc, area.id),
                    .name = area.name,
                    .parent_id = if (area.parent) |id| try idString(alloc, id) else null,
                });
            }
        }
        if (changed == null) {
            for (self.engine.state.devices.items) |*device| {
                if (device.tombstoned) continue;
                if (remote_filter) {
                    for (self.engine.state.capabilities.items) |*capability| {
                        if (!capability.device_id.eql(device.id) or capability.tombstoned) continue;
                        if (self.remoteCapabilityAllowed(capability.id)) break;
                    } else continue;
                }
                try devices.append(alloc, .{
                    .id = try idString(alloc, device.id),
                    .instance_id = try idString(alloc, device.instance_id),
                    .name = device.displayName(),
                    .area_id = if (device.area_id) |id| try idString(alloc, id) else null,
                    .available = device.reachability != .@"unreachable",
                });
            }
        }

        var descriptors = std.ArrayList(ipc.Descriptor).empty;
        var observations = std.ArrayList(ipc.Observation).empty;
        const capabilities = self.engine.state.capabilities.items;
        const count = if (changed) |mask| mask.len else capabilities.len;
        for (capabilities[0..count], 0..) |*capability, index| {
            var device: ?*const core.state.Device = null;
            if (changed) |mask| {
                if (!mask[index] or capability.state.reported == null) continue;
            } else {
                if (capability.tombstoned) continue;
                if (remote_filter and !self.remoteCapabilityAllowed(capability.id)) continue;
                const owner = self.engine.state.deviceById(capability.device_id) orelse continue;
                if (owner.tombstoned) continue;
                device = owner;
            }
            const target = try idString(alloc, capability.id);
            const device_id = try idString(alloc, capability.device_id);
            if (device) |owner| {
                try descriptors.append(alloc, .{
                    .target = target,
                    .device_id = device_id,
                    .kind = capability.kind,
                    .unit = wireUnit(capability.descriptor),
                    .access = self.projectedAccess(owner, capability.descriptor.access),
                    .min = capability.descriptor.min,
                    .max = capability.descriptor.max,
                    .step = capability.descriptor.step,
                    .precision = if (capability.descriptor.precision != 0) capability.descriptor.precision else null,
                    .enum_values = if (capability.descriptor.enum_symbols.len != 0) capability.descriptor.enum_symbols else null,
                });
            }
            if (capability.state.reported) |reported| {
                var pending_text: ?[]const u8 = null;
                if (capability.state.pending_command_id) |pending| {
                    var pending_buf: [32]u8 = undefined;
                    const text = encodeHex16(pending, &pending_buf);
                    pending_text = alloc.dupe(u8, text) catch return error.OutOfMemory;
                }
                observations.append(alloc, .{
                    .target = target,
                    .device_id = device_id,
                    .value = reported,
                    .quality = capability.state.quality,
                    .observed_utc_ms = capability.state.observed_utc_ms,
                    .revision = capability.state.revision,
                    .desired = capability.state.desired,
                    .pending_command_id = pending_text,
                }) catch return error.OutOfMemory;
            }
        }

        const data = ipc.SnapshotData{
            .snapshot_id = snapshot_id,
            .epoch = self.epoch,
            .revision = revision,
            .areas = areas.items,
            .devices = devices.items,
            .descriptors = descriptors.items,
            .observations = observations.items,
        };
        _ = try call.sendSnapshotChunked(data);
    }

    fn remoteCapabilityAllowed(self: *Runtime, capability_id: h.PublicId) bool {
        if (!self.engine.policy.remote_enabled or self.engine.policy.remote_kill_switch) return false;
        const grant = self.engine.policy.targetGrant(capability_id) orelse return false;
        return grant.remote;
    }

    fn aggregateRevision(self: *Runtime) u64 {
        var revision: u64 = 0;
        for (self.engine.state.capabilities.items) |capability| {
            if (capability.tombstoned) continue;
            if (capability.state.revision > revision) revision = capability.state.revision;
        }
        return revision;
    }

    fn handleCommand(context: ?*anyopaque, call: *ipc.Call) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        const body = switch (call.body) {
            .command => |command| command,
            else => return error.InvalidRequest,
        };
        var command_id: [16]u8 = undefined;
        if (!decodeCommandId(body.command_id, &command_id)) return error.InvalidRequest;
        const target = decodePublicId(body.target) orelse return error.InvalidRequest;
        self.updateClock();
        self.syncClimateSetpoints();

        var actor: core.Actor = undefined;
        var principal = core.Principal{};
        switch (call.identity) {
            .local_service, .archive_worker, .inference_worker => {
                principal = try localOwnerPrincipal(call.peer_uid);
                actor = .{
                    .principal = principal,
                    .channel = .local,
                };
            },
            .remote_connector => {
                var uid_buf: [32]u8 = undefined;
                const uid_text = std.fmt.bufPrint(&uid_buf, "{d}", .{call.peer_uid}) catch return error.Internal;
                principal = .{
                    .id = hashesId("home.remote.v1", uid_text),
                    .kind = .remote,
                };
                const connection_id = hashesId("home.remote-connection.v1", uid_text);
                actor = core.Actor.remote(principal, connection_id, @splat(0));
            },
        }

        if (!std.mem.eql(u8, body.expected_epoch, self.epoch)) {
            const existing = self.commandHistoryExists(principal, command_id) catch return error.Unavailable;
            if (!existing) {
                call.sendResult(body.command_id, .conflict) catch return error.Disconnected;
                return;
            }
        }

        const deadline = self.clock_view.mono_ms + 30_000;
        self.syncClimateSetpoints();
        var request = core.CommandRequest.absolute(actor, command_id, target, body.value, body.expected_revision, deadline);
        request.request_id = hashesId("home.request.v1", call.request_id);
        var outcome = self.submitTraced(request) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return error.Internal;
        };
        if (outcome.status == .accepted) {
            self.updateClock();
            self.pump() catch |err| {
                self.logger.warn("command pump failed: {s}", .{@errorName(err)});
                return error.Internal;
            };
            if (self.rule_engine_initialized) {
                self.tickRules();
                self.prioritizeRuleInputs();
                self.pump() catch |err| {
                    self.logger.warn("manual command rule pump failed: {s}", .{@errorName(err)});
                };
                self.rule_engine.refreshCommandOutcomes(&self.engine);
                self.flushRuleDecisions();
            }
            if (self.engine.getCommandOutcome(principal, command_id)) |latest| outcome = latest;
        }
        self.flushObservations();
        call.sendResult(body.command_id, mapIpcStatus(outcome.status)) catch return error.Disconnected;
    }

    fn commandHistoryExists(self: *Runtime, principal: core.Principal, command_id: [16]u8) !bool {
        if (self.engine.getCommandOutcome(principal, command_id) != null) return true;
        var record: core.CommandRecord = .{};
        return self.loadPersistedCommand(principal.id, command_id, &record);
    }

    fn localOwnerPrincipal(uid: u32) ipc.HandlerError!core.Principal {
        var uid_buf: [32]u8 = undefined;
        const uid_text = std.fmt.bufPrint(&uid_buf, "{d}", .{uid}) catch return error.Internal;
        return .{ .id = hashesId("home.local-owner.v1", uid_text), .kind = .local_owner };
    }

    fn handleCommandStatus(context: ?*anyopaque, call: *ipc.Call) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        const request = switch (call.body.commands) {
            .status => |query| query,
            else => return error.InvalidRequest,
        };
        const principal = try localOwnerPrincipal(call.peer_uid);
        var command_id: [16]u8 = undefined;
        if (!decodeCommandId(request.command_id, &command_id)) return error.InvalidRequest;
        const status = if (self.engine.getCommandOutcome(principal, command_id)) |outcome| outcome.status else blk: {
            var record: core.CommandRecord = undefined;
            const found = self.loadPersistedCommand(principal.id, command_id, &record) catch return error.Unavailable;
            if (!found) return error.InvalidRequest;
            break :blk record.status;
        };
        try call.sendOwnerReply(.{ .action = "status", .command_id = request.command_id, .status = mapIpcStatus(status) });
    }

    fn handleRules(context: ?*anyopaque, call: *ipc.Call) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        var diagnostic = rules.Diagnostic{};
        var out = std.Io.Writer.Allocating.init(self.allocator);
        defer out.deinit();
        const writer = &out.writer;
        switch (call.body.rules) {
            .list => {
                writer.writeAll("{\"action\":\"list\",\"rules\":[") catch return error.OutOfMemory;
                var index: usize = 0;
                while (self.rule_engine.ruleAt(index)) |rule| : (index += 1) {
                    if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
                    writer.writeAll(rule.definition_json) catch return error.OutOfMemory;
                }
                writer.writeAll("],\"revisions\":{") catch return error.OutOfMemory;
                index = 0;
                while (self.rule_engine.ruleAt(index)) |rule| : (index += 1) {
                    if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
                    try writeJsonString(writer, rule.id);
                    writer.print(":\"{d}\"", .{rule.version}) catch return error.OutOfMemory;
                }
                writer.writeAll("}}") catch return error.OutOfMemory;
            },
            .put => |request| {
                self.updateClock();
                const scenes = if (self.rule_file) |file| file.scenes else &.{};
                var built = rule_runtime.buildReferences(self.allocator, &self.engine.state, scenes) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidValue,
                };
                defer built.deinit();
                const revision = self.rule_engine.saveRule(request.rule, built.references, "local-owner", request.expected_revision, self.clock_view, &diagnostic) catch |err| switch (err) {
                    error.Conflict => return call.sendError(.conflict, false),
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotAttached, error.PersistenceFailed => return error.Unavailable,
                    error.TooManyRules => return call.sendError(.rate_limited, false),
                    else => return error.InvalidValue,
                };
                writer.print("{{\"action\":\"put\",\"rule\":{s},\"revision\":\"{d}\"}}", .{ request.rule, revision }) catch return error.OutOfMemory;
            },
            .delete => |request| {
                self.updateClock();
                self.rule_engine.removeRule(request.rule_id, request.expected_revision, self.clock_view, &diagnostic) catch |err| switch (err) {
                    error.Conflict, error.UnknownRule => return call.sendError(.conflict, false),
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NotAttached, error.PersistenceFailed => return error.Unavailable,
                };
                return call.sendOwnerReply(.{ .action = "delete", .rule_id = request.rule_id, .deleted = true });
            },
            else => return error.InvalidRequest,
        }
        try call.sendJsonBody(.rules, out.written());
    }

    fn handleHistory(context: ?*anyopaque, call: *ipc.Call) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        const query = switch (call.body.history) {
            .query => |request| request,
            else => return error.InvalidRequest,
        };
        const storage = self.storage orelse return error.Unavailable;
        var page = storage.queryHistory(self.allocator, .{
            .capability_id = decodePublicId(query.target) orelse return error.InvalidRequest,
            .start_utc_ms = query.start_utc_ms,
            .end_utc_ms = query.end_utc_ms,
            .last_sample_bucket_ms = switch (query.resolution) {
                .raw => null,
                .@"1m" => 60_000,
                .@"5m" => 300_000,
                .@"1h", .hourly => 3_600_000,
                .daily => 86_400_000,
            },
            .limit = query.limit,
            .cursor = query.cursor,
        }) catch |err| switch (err) {
            error.InvalidArgument, error.InvalidResolution, error.InvalidCursor => return error.InvalidValue,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Unavailable,
        };
        defer page.deinit(self.allocator);
        try call.sendHistoryRows(page.rows, page.next_cursor);
    }

    fn instanceView(self: *Runtime, alloc: std.mem.Allocator, instance: *const core.state.Instance) !ipc.InstanceView {
        const prefs = self.instance_preferences.get(core.state.idKey(instance.id)) orelse InstancePreferences{};
        return .{
            .id = try idString(alloc, instance.id),
            .integration = instance.integration_id,
            .name = instance.name,
            .area_id = if (prefs.area_id) |id| try idString(alloc, id) else null,
            .enabled = instance.enabled,
            .status = if (prefs.reauth_required) .reauth_required else if (instance.enabled and instance.reachability == .reachable) .connected else .disconnected,
        };
    }

    fn handleInstances(context: ?*anyopaque, call: *ipc.Call) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const alloc = arena.allocator();
        const state = &self.engine.state;
        switch (call.body.instances) {
            .list => {
                var views = std.ArrayList(ipc.InstanceView).empty;
                try views.ensureTotalCapacity(alloc, state.instances.items.len);
                for (state.instances.items) |*instance| {
                    if (instance.tombstoned) continue;
                    views.appendAssumeCapacity(try self.instanceView(alloc, instance));
                }
                try call.sendOwnerReply(.{ .action = "list", .instances = views.items });
            },
            .rename_device => |request| {
                const id = decodePublicId(request.device_id) orelse return error.InvalidRequest;
                const device = state.deviceById(id) orelse return error.InvalidValue;
                const instance = state.instanceById(device.instance_id) orelse return error.InvalidValue;
                if (device.tombstoned or instance.tombstoned) return error.InvalidValue;
                if (!std.mem.eql(u8, self.epoch, request.expected_epoch) or
                    !std.mem.eql(u8, device.displayName(), request.expected_name))
                    return call.sendError(.conflict, false);

                if (!optionalTextEql(device.alias, request.name)) {
                    // Own the new name before the durable write. A failed
                    // reply must not undo the committed name or free it.
                    const storage = self.storage orelse return error.Unavailable;
                    const name = try self.allocator.dupe(u8, request.name);
                    errdefer self.allocator.free(name);
                    self.updateClock();
                    storage.renameDevice(id, name, self.clock_view.utc_ms) catch |err| switch (err) {
                        error.NotFound => return error.InvalidValue,
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.Unavailable,
                    };
                    if (device.alias) |old| self.allocator.free(old);
                    device.alias = name;
                    self.replication_inventory_dirty = true;
                    self.syncReplication();
                }
                try call.sendOwnerReply(.{ .action = "renamed_device", .device_id = request.device_id, .name = request.name });
            },
            .patch => |request| {
                const id = decodePublicId(request.instance_id) orelse return error.InvalidRequest;
                const instance = state.instanceById(id) orelse return error.InvalidValue;
                if (instance.tombstoned) return error.InvalidValue;
                const key = core.state.idKey(id);
                const patch = request.patch;
                var prefs = self.instance_preferences.get(key) orelse InstancePreferences{};
                if (patch.area_present) {
                    prefs.area_id = if (patch.area_id) |text| blk: {
                        const area_id = decodePublicId(text) orelse return error.InvalidRequest;
                        const area = state.areaById(area_id) orelse return error.InvalidValue;
                        if (area.tombstoned) return error.InvalidValue;
                        break :blk area_id;
                    } else null;
                }
                const enabled = patch.enabled orelse instance.enabled;
                prefs.reauth_required = patch.request_reauthentication orelse prefs.reauth_required;
                try self.instance_preferences.ensureUnusedCapacity(self.allocator, 1);
                self.updateClock();
                const storage = self.storage orelse return error.Unavailable;
                storage.patchInstance(.{
                    .id = id,
                    .enabled = enabled,
                    .reauth_required = prefs.reauth_required,
                    .assign_area = patch.area_present,
                    .area_id = prefs.area_id,
                    .updated_utc_ms = self.clock_view.utc_ms,
                }) catch |err| switch (err) {
                    error.NotFound, error.ForeignKeyConstraint => return error.InvalidValue,
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.Unavailable,
                };
                self.instance_preferences.putAssumeCapacity(key, prefs);
                if (patch.area_present) {
                    for (state.devices.items) |*device| {
                        if (device.instance_id.eql(id)) device.area_id = prefs.area_id;
                    }
                }
                if (enabled != instance.enabled or patch.area_present) {
                    instance.enabled = enabled;
                    self.replication_inventory_dirty = true;
                    self.syncReplication();
                }
                try call.sendOwnerReply(.{ .action = "patched", .instance = try self.instanceView(alloc, instance) });
            },
            else => return error.InvalidRequest,
        }
    }

    fn handleDiscovery(context: ?*anyopaque, call: *ipc.Call) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        var span = self.trace.start(self.requestTrace(), .discovery_cycle);
        var outcome: h.trace.Outcome = .ok;
        defer span.finish(outcome);
        errdefer outcome = .failed;
        const body = switch (call.body) {
            .discovery => |discovery_body| discovery_body,
            else => return error.InvalidRequest,
        };
        switch (body) {
            .scan => |scan| {
                var include_gateways = scan.integrations == null;
                if (scan.integrations) |requested| {
                    for (requested) |name| {
                        if (registry.driverIndex(name) == null) return error.InvalidRequest;
                        if (UniFi.fromIntegration(name) == .network) include_gateways = true;
                    }
                }
                self.updateClock();
                if (self.bleScanRelevant(scan.integrations)) {
                    if (self.ble_host) |host| host.startScan(self.clock_view.mono_ms);
                }
                self.blePump();
                const result = self.discovery_engine.startScan() catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                };
                const scan_id = switch (result) {
                    .started => |id| blk: {
                        self.scanned_gateways = if (include_gateways) self.readGateways() else .{};
                        break :blk id;
                    },
                    .reused => |id| id,
                };
                self.pollDiscovery();
                var out = std.Io.Writer.Allocating.init(self.allocator);
                defer out.deinit();
                const writer = &out.writer;
                writer.print("{{\"action\":\"scan_started\",\"scan_id\":\"scan-{d}\",\"ble\":", .{scan_id}) catch return error.OutOfMemory;
                self.writeBleStatusJson(writer) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                };
                writer.writeAll(",\"history\":") catch return error.OutOfMemory;
                self.writeHistoryStatusJson(writer) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                };
                writer.writeByte('}') catch return error.OutOfMemory;
                try call.sendJsonBody(.discovery, out.written());
            },
            .candidates => |request| {
                if (request.has_diagnostics or request.candidates.len != 0) return error.InvalidRequest;
                try self.sendDiscoveryCandidates(call, false);
            },
            .ignored => try self.sendDiscoveryCandidates(call, true),
            .set_ignore => |request| {
                self.updateClock();
                self.setCandidateIgnored(request) catch |err| switch (err) {
                    error.RateLimited => return call.sendError(.rate_limited, false),
                    error.OutOfMemory => return error.OutOfMemory,
                    error.StorageFailed => return error.Unavailable,
                    else => return error.InvalidValue,
                };
                try call.sendOwnerReply(.{ .action = "ignore_result", .candidate_id = request.candidate_id, .ignored = request.ignored });
            },
            .pending_locators => try self.sendPendingLocators(call),
            .confirm_locator => |request| {
                // Discovery keys contain internal field separators. Never put
                // the raw key on the wire, or treat a wire key as plaintext.
                var buffer: [ipc.max_locator_key_bytes]u8 = undefined;
                const key = std.fmt.hexToBytes(&buffer, request.key) catch return error.InvalidRequest;
                self.confirmEndpointChange(core.Actor.localOwner(), key, request.interface, request.address, request.port) catch |err| switch (err) {
                    error.CredentialReuseUnverified, error.InvalidCandidate => return call.sendError(.conflict, false),
                    error.OutOfMemory => return error.OutOfMemory,
                    error.StorageFailed, error.DriverInitFailed => return error.Unavailable,
                    else => return error.InvalidValue,
                };
                try call.sendOwnerReply(.{ .action = "locator_confirmed" });
            },
            else => return error.InvalidRequest,
        }
    }

    fn sendPendingLocators(self: *Runtime, call: *ipc.Call) ipc.HandlerError!void {
        self.updateClock();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const snapshot = self.discovery_engine.snapshot(arena) catch return error.OutOfMemory;
        var locators = std.ArrayList(ipc.PendingLocator).empty;
        for (snapshot.items) |view| {
            if (!view.identity_verified or !view.endpoint_verification_required) continue;
            const pending = view.pending_advertisement orelse continue;
            if (pending.expires_mono_ms <= self.clock_view.mono_ms) continue;
            if (view.key.len > ipc.max_locator_key_bytes) return error.InvalidValue;
            const identity = view.advertised_id orelse continue;
            const id = core.state.instanceId(view.integration_id, identity);
            if (self.findDriverByInstance(id) == null) continue;
            const port = pending.port orelse continue;
            const key = try std.fmt.allocPrint(arena, "{x}", .{view.key});
            const instance_id = try idString(arena, id);
            for (pending.addresses) |address| {
                self.discovery_engine.validateDestinationForIntegration(view.integration_id, .{
                    .protocol = destinationProtocolForIntegration(view.integration_id, port, true),
                    .interface = pending.interface,
                    .address = address,
                    .port = port,
                }) catch continue;
                try locators.append(arena, .{
                    .key = key,
                    .integration = view.integration_id,
                    .identity = identity,
                    .instance_id = instance_id,
                    .interface = pending.interface,
                    .address = address,
                    .port = port,
                    .service_type = pending.service_type,
                    .expires_mono_ms = pending.expires_mono_ms,
                });
            }
        }
        try call.sendOwnerReply(.{ .action = "pending_locators", .locators = locators.items });
    }

    fn setCandidateIgnored(self: *Runtime, request: ipc.DiscoveryIgnore) !void {
        if (self.findBleCandidateById(request.candidate_id)) |candidate| {
            if (!candidate.stable_identity or candidate.expires_mono_ms <= self.clock_view.mono_ms) return error.InvalidCandidate;
            // A BLE suggestion may match several drivers. Its one candidate
            // ID describes the peripheral, not just the first matching driver.
            var count: usize = 0;
            var additions: usize = 0;
            for (candidate.matches.items) |index| {
                const integration = self.driverIdAt(index);
                if (self.instanceExistsFor(integration, candidate.identity)) continue;
                count += 1;
                if (!self.isIgnored(integration, candidate.identity)) additions += 1;
            }
            if (count == 0) return error.InvalidCandidate;
            if (request.ignored and self.ignored_identities.count() + additions > max_ignored) return error.RateLimited;
            for (candidate.matches.items) |index| {
                const integration = self.driverIdAt(index);
                if (!self.instanceExistsFor(integration, candidate.identity)) try self.setIgnored(integration, candidate.identity, request.ignored);
            }
            return;
        }
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const snapshot = try self.discovery_engine.snapshot(arena);
        for (snapshot.items) |view| {
            if (view.identity_verified or !view.active or view.withdrawn or view.expires_mono_ms <= self.clock_view.mono_ms) continue;
            const id = try discovery_helpers.candidateId(arena, &view);
            if (!std.mem.eql(u8, id, request.candidate_id)) continue;
            if (!view.stable_key) return error.InvalidCandidate;
            const identity = candidateStableIdentity(&view) orelse return error.InvalidCandidate;
            if (self.instanceExistsFor(view.integration_id, identity)) return error.InvalidCandidate;
            return self.setIgnored(view.integration_id, identity, request.ignored);
        }
        return error.InvalidCandidate;
    }

    fn offerGateway(self: *Runtime, view: *const lan.CandidateView, candidates: []const lan.CandidateView) bool {
        const ad = view.advertisement;
        const address = UniFi.gatewayEndpoint(view.integration_id, ad) orelse return false;
        if (view.stable_key or !self.scanned_gateways.contains(ad.interface, address)) return false;
        // Suppress a redundant suggestion, never bind or move an existing
        // instance by address. Only the authenticated gateway ID can do that.
        for (candidates) |other| {
            if (other.identity_verified and other.driver_index == view.driver_index and
                (other.advertisement.port orelse 443) == 443 and advertises(other.advertisement, address))
                return false;
        }
        return true;
    }

    fn sendDiscoveryCandidates(self: *Runtime, call: *ipc.Call, ignored: bool) ipc.HandlerError!void {
        self.updateClock();
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const snapshot = self.discovery_engine.snapshot(arena) catch return error.OutOfMemory;

        var out = std.Io.Writer.Allocating.init(self.allocator);
        defer out.deinit();
        const writer = &out.writer;
        writer.writeAll(if (ignored) "{\"action\":\"ignored\",\"candidates\":[" else "{\"action\":\"candidates\",\"candidates\":[") catch return error.OutOfMemory;
        var first = true;
        for (snapshot.items) |view| {
            if (view.identity_verified or !view.active or view.withdrawn or view.expires_mono_ms <= self.clock_view.mono_ms) continue;
            const stable_identity = candidateStableIdentity(&view);
            if (stable_identity) |identity| {
                if (self.isIgnored(view.integration_id, identity) != ignored) continue;
                if (self.instanceExistsFor(view.integration_id, identity)) continue;
            } else if (ignored) continue;
            if (UniFi.fromIntegration(view.integration_id) == .network and !self.offerGateway(&view, snapshot.items)) continue;
            const id_value = discovery_helpers.candidateId(arena, &view) catch return error.OutOfMemory;
            if (!first) writer.writeByte(',') catch return error.OutOfMemory;
            first = false;
            writer.writeAll("{\"id\":") catch return error.OutOfMemory;
            writeJsonString(writer, id_value) catch return error.OutOfMemory;
            writer.writeAll(",\"integration\":") catch return error.OutOfMemory;
            writeJsonString(writer, view.integration_id) catch return error.OutOfMemory;
            writer.writeAll(",\"transport\":") catch return error.OutOfMemory;
            writeJsonString(writer, discovery_helpers.transportName(view.advertisement.transport)) catch return error.OutOfMemory;
            if (view.advertisement.interface.len != 0) {
                writer.writeAll(",\"interface\":") catch return error.OutOfMemory;
                writeJsonString(writer, view.advertisement.interface) catch return error.OutOfMemory;
            }
            writer.writeAll(",\"service_type\":") catch return error.OutOfMemory;
            writeJsonString(writer, view.advertisement.service_type) catch return error.OutOfMemory;
            writer.writeAll(",\"instance_name\":") catch return error.OutOfMemory;
            writeJsonString(writer, view.advertisement.instance_name) catch return error.OutOfMemory;
            writer.writeAll(",\"addresses\":[") catch return error.OutOfMemory;
            for (view.advertisement.addresses, 0..) |address, address_index| {
                if (address_index != 0) writer.writeByte(',') catch return error.OutOfMemory;
                writeJsonString(writer, address) catch return error.OutOfMemory;
            }
            writer.writeByte(']') catch return error.OutOfMemory;
            if (view.advertisement.port) |port| {
                writer.print(",\"port\":{d}", .{port}) catch return error.OutOfMemory;
            }
            writer.writeAll(",\"attributes\":") catch return error.OutOfMemory;
            try discovery_helpers.writeAttributesJson(writer, arena, view.advertisement.attributes);
            writer.print(",\"expires_mono_ms\":{d}}}", .{view.expires_mono_ms}) catch return error.OutOfMemory;
        }
        for (self.ble_candidates.items) |candidate| {
            if (!self.currentBleCandidate(candidate)) continue;
            var available_indices: [8]usize = undefined;
            var available_count: usize = 0;
            for (candidate.matches.items) |driver_index| {
                if (driver_index >= registry.drivers.len) continue;
                if (available_count >= available_indices.len) break;
                const integration = self.driverIdAt(driver_index);
                if (self.isIgnored(integration, candidate.identity) != ignored) continue;
                if (self.instanceExistsFor(integration, candidate.identity) and !self.hasBleRotation(candidate, driver_index)) continue;
                available_indices[available_count] = driver_index;
                available_count += 1;
            }
            if (available_count == 0) continue;
            if (!first) writer.writeByte(',') catch return error.OutOfMemory;
            first = false;
            writer.writeAll("{\"id\":") catch return error.OutOfMemory;
            writeJsonString(writer, candidate.candidate_id) catch return error.OutOfMemory;
            writer.writeAll(",\"integration\":") catch return error.OutOfMemory;
            writeJsonString(writer, self.driverIdAt(available_indices[0])) catch return error.OutOfMemory;
            if (available_count > 1) {
                writer.writeAll(",\"integrations\":[") catch return error.OutOfMemory;
                for (available_indices[0..available_count], 0..) |driver_index, index| {
                    if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
                    writeJsonString(writer, self.driverIdAt(driver_index)) catch return error.OutOfMemory;
                }
                writer.writeByte(']') catch return error.OutOfMemory;
                writer.writeAll(",\"driver_selection_required\":true") catch return error.OutOfMemory;
            }
            writer.writeAll(",\"transport\":\"ble\"") catch return error.OutOfMemory;
            if (candidate.advertisement.interface.len != 0) {
                writer.writeAll(",\"interface\":") catch return error.OutOfMemory;
                writeJsonString(writer, candidate.advertisement.interface) catch return error.OutOfMemory;
            }
            writer.writeAll(",\"service_type\":") catch return error.OutOfMemory;
            writeJsonString(writer, candidate.advertisement.service_type) catch return error.OutOfMemory;
            writer.writeAll(",\"instance_name\":") catch return error.OutOfMemory;
            writeJsonString(writer, candidate.advertisement.instance_name) catch return error.OutOfMemory;
            writer.writeAll(",\"addresses\":[],\"attributes\":") catch return error.OutOfMemory;
            try discovery_helpers.writeAttributesJson(writer, arena, candidate.advertisement.attributes);
            writer.print(",\"expires_mono_ms\":{d}}}", .{candidate.expires_mono_ms}) catch return error.OutOfMemory;
        }
        if (ignored) {
            writer.writeAll("]}") catch return error.OutOfMemory;
            return call.sendJsonBody(.discovery, out.written());
        }
        writer.writeAll("],\"ble\":") catch return error.OutOfMemory;
        self.writeBleStatusJson(writer) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
        };
        writer.writeAll(",\"history\":") catch return error.OutOfMemory;
        self.writeHistoryStatusJson(writer) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
        };
        writer.writeByte('}') catch return error.OutOfMemory;
        try call.sendJsonBody(.discovery, out.written());
    }

    fn candidateStableIdentity(view: *const lan.CandidateView) ?[]const u8 {
        if (view.advertised_id) |id| return id;
        if (view.hint) |hint| {
            if (hint.external_id) |id| return id;
        }
        return null;
    }

    fn instanceExistsFor(self: *Runtime, integration: []const u8, identity: []const u8) bool {
        const id = core.state.instanceId(integration, identity);
        return self.engine.state.instanceById(id) != null;
    }

    fn isIgnored(self: *Runtime, integration: []const u8, identity: []const u8) bool {
        var buffer: [512]u8 = undefined;
        if (integration.len + 1 + identity.len > buffer.len) return false;
        const key = std.fmt.bufPrint(&buffer, "{s}\x1f{s}", .{ integration, identity }) catch return false;
        return self.ignored_identities.contains(key);
    }

    const max_ignored = 1024;

    pub fn setIgnored(self: *Runtime, integration: []const u8, identity: []const u8, ignored: bool) !void {
        if (integration.len == 0 or identity.len == 0) return error.InvalidConfig;
        var key_buf: [512]u8 = undefined;
        const key = std.fmt.bufPrint(&key_buf, "{s}\x1f{s}", .{ integration, identity }) catch return error.InvalidConfig;
        if (self.ignored_identities.contains(key) == ignored) return;
        if (ignored and self.ignored_identities.count() >= max_ignored) return error.RateLimited;
        if (ignored) try self.ignored_identities.ensureUnusedCapacity(self.allocator, 1);
        const owned_key = if (ignored) try self.allocator.dupe(u8, key) else null;
        errdefer if (owned_key) |owned| self.allocator.free(owned);
        const storage = self.storage orelse return error.StorageFailed;
        const timestamp: u64 = if (ignored) @max(1, self.clock_view.utc_ms) else 0;
        storage.putIgnored(.{
            .integration = integration,
            .external_identity = identity,
            .ignored_utc_ms = timestamp,
        }) catch return error.StorageFailed;
        if (owned_key) |owned| {
            self.ignored_identities.putAssumeCapacityNoClobber(owned, {});
        } else if (self.ignored_identities.fetchRemove(key)) |entry| {
            self.allocator.free(entry.key);
        }
    }

    fn currentBleCandidate(self: *Runtime, candidate: *const BleCandidate) bool {
        if (candidate.expires_mono_ms <= self.clock_view.mono_ms) return false;
        const host = self.ble_host orelse return false;
        const device = host.deviceIdentity(candidate.device_key) orelse return false;
        return device.generation == candidate.generation and device.address_type != .unknown and
            device.stable() == candidate.stable_identity and !host.hasBinding(candidate.device_key);
    }

    fn bleRestoreInProgress(self: *Runtime, id: h.PublicId) bool {
        for (self.setup_sessions.items) |session| {
            const wait = session.ble_wait orelse continue;
            if (wait.attempt.mode == .restore and session.reconcile_instance.?.eql(id)) return true;
        }
        return false;
    }

    fn bleRotationTargets(self: *Runtime, candidate: *const BleCandidate, driver_index: usize, out: []BleRotationTarget) []BleRotationTarget {
        const host = self.ble_host orelse return out[0..0];
        var n: usize = 0;
        for (self.ble_enrollments.items) |ref| {
            if (n == out.len) break;
            if (ref.driver_index != driver_index or !std.mem.eql(u8, bleAdapterFromDeviceKey(ref.endpoint), candidate.advertisement.interface)) continue;
            const view = host.enrollmentView(ref.endpoint) orelse continue;
            if (!view.rotation_pending) continue;
            out[n] = .{ .instance_id = ref.instance_id, .endpoint = ref.endpoint, .external_id = ref.external_device, .pending = false };
            n += 1;
        }
        // The old locator can already be missing at startup. It is not safe to
        // auto-merge by service, display name, RSSI or BlueZ path.
        for (self.ble_pending.items) |pending| {
            if (n == out.len) break;
            if (pending.driver_index != driver_index or !std.mem.eql(u8, bleAdapterFromDeviceKey(pending.endpoint), candidate.advertisement.interface)) continue;
            if (self.bleRestoreInProgress(pending.instance_id)) continue;
            out[n] = .{
                .instance_id = pending.instance_id,
                .endpoint = pending.endpoint,
                .external_id = pending.external_id,
                .pending = true,
                .require_paired = pending.binding.paired,
            };
            n += 1;
        }
        return out[0..n];
    }

    fn hasBleRotation(self: *Runtime, candidate: *const BleCandidate, driver_index: usize) bool {
        var targets: [1]BleRotationTarget = undefined;
        return self.bleRotationTargets(candidate, driver_index, &targets).len != 0;
    }

    const SetupCandidateInfo = struct {
        advertisement: h.Advertisement,
        identity: []u8,
        ble_device_key: ?[]u8 = null,
    };

    fn findSetupCandidate(self: *Runtime, integration: []const u8, candidate_id: []const u8) !?SetupCandidateInfo {
        // Registry validation requires every registered driver to supply
        // setup. Only the driver can accept a manual start and supply its ID.
        if (std.mem.eql(u8, candidate_id, "manual")) {
            return .{ .advertisement = .{ .transport = .manual }, .identity = &.{} };
        }
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const snapshot = self.discovery_engine.snapshot(arena) catch return error.OutOfMemory;
        for (snapshot.items) |view| {
            const id_value = discovery_helpers.candidateId(arena, &view) catch return error.OutOfMemory;
            if (!std.mem.eql(u8, id_value, candidate_id)) continue;
            if (!std.mem.eql(u8, view.integration_id, integration)) return error.InvalidRequest;
            if (view.identity_verified or !view.active or view.withdrawn or view.expires_mono_ms <= self.clock_view.mono_ms)
                return error.InvalidRequest;
            var identity = candidateStableIdentity(&view);
            if (UniFi.fromIntegration(integration) == .network) {
                if (!self.offerGateway(&view, snapshot.items) or !self.currentGateway(view.advertisement))
                    return error.InvalidRequest;
                // This candidate has no advertised identity. The pinned
                // Network response must establish it before persistence.
                identity = "";
            } else if (identity == null) {
                if (registry.identify(view.driver_index, view.advertisement)) |hint| identity = hint.external_id;
            }
            const identity_text = identity orelse return error.InvalidRequest;
            const ad = lan.normalize.cloneAdvertisement(self.allocator, view.advertisement) catch return error.OutOfMemory;
            errdefer lan.normalize.freeAdvertisement(self.allocator, ad);
            const identity_copy = self.allocator.dupe(u8, identity_text) catch return error.OutOfMemory;
            return .{ .advertisement = ad, .identity = identity_copy };
        }
        if (self.findBleCandidateById(candidate_id)) |candidate| {
            const driver_index = registry.driverIndex(integration) orelse return error.InvalidRequest;
            var matched = false;
            for (candidate.matches.items) |entry_index| {
                if (entry_index == driver_index) matched = true;
            }
            if (!matched or !self.currentBleCandidate(candidate)) return error.InvalidRequest;
            const ad = lan.normalize.cloneAdvertisement(self.allocator, candidate.advertisement) catch return error.OutOfMemory;
            errdefer lan.normalize.freeAdvertisement(self.allocator, ad);
            const identity_copy = self.allocator.dupe(u8, candidate.identity) catch return error.OutOfMemory;
            errdefer self.allocator.free(identity_copy);
            const key_copy = self.allocator.dupe(u8, candidate.device_key) catch return error.OutOfMemory;
            return .{ .advertisement = ad, .identity = identity_copy, .ble_device_key = key_copy };
        }
        return null;
    }

    fn handleSetup(context: ?*anyopaque, call: *ipc.Call) ipc.HandlerError!void {
        const self: *Runtime = @ptrCast(@alignCast(context.?));
        const body = switch (call.body) {
            .setup => |setup_body| setup_body,
            else => return error.InvalidRequest,
        };
        switch (body) {
            .start => |start| {
                const driver_index = registry.driverIndex(start.integration) orelse return error.InvalidRequest;
                if (start.candidate_id.len == 0) return error.InvalidRequest;
                if (self.setup_sessions.items.len >= max_setup_sessions) return error.Unavailable;
                self.updateClock();
                const found = self.findSetupCandidate(start.integration, start.candidate_id) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidRequest,
                } orelse return error.InvalidRequest;
                const candidate = found;
                var transferred = false;
                defer if (!transferred) {
                    lan.normalize.freeAdvertisement(self.allocator, candidate.advertisement);
                    self.allocator.free(candidate.identity);
                    if (candidate.ble_device_key) |key| self.allocator.free(key);
                };
                if (candidate.identity.len != 0) {
                    if (self.isIgnored(start.integration, candidate.identity)) return error.InvalidRequest;
                    if (candidate.ble_device_key == null and self.instanceExistsFor(start.integration, candidate.identity)) return error.InvalidRequest;
                }
                for (self.setup_sessions.items) |existing| {
                    if (std.mem.eql(u8, existing.integration, start.integration) and
                        std.mem.eql(u8, existing.identity, candidate.identity))
                    {
                        return error.InvalidRequest;
                    }
                }
                self.setup_counter += 1;
                const session = self.allocator.create(SetupSession) catch return error.OutOfMemory;
                const session_id = generatePrefixedId(self.allocator, "setup") catch {
                    self.allocator.destroy(session);
                    return error.OutOfMemory;
                };
                const integration_copy = self.allocator.dupe(u8, start.integration) catch {
                    self.allocator.free(session_id);
                    self.allocator.destroy(session);
                    return error.OutOfMemory;
                };
                const candidate_copy = self.allocator.dupe(u8, start.candidate_id) catch {
                    self.allocator.free(session_id);
                    self.allocator.free(integration_copy);
                    self.allocator.destroy(session);
                    return error.OutOfMemory;
                };
                session.* = .{
                    .id = session_id,
                    .driver_index = driver_index,
                    .integration = integration_copy,
                    .candidate_id = candidate_copy,
                    .advertisement = candidate.advertisement,
                    .ble_device_key = candidate.ble_device_key,
                    .identity = candidate.identity,
                    .created_mono_ms = self.clock_view.mono_ms,
                    .last_activity_mono_ms = self.clock_view.mono_ms,
                };
                transferred = true;
                self.setup_sessions.append(self.allocator, session) catch {
                    self.freeSetupSession(session);
                    return error.OutOfMemory;
                };
                const step = self.invokeSetup(call, session, .start) catch |err| {
                    self.removeSetupSession(session.id);
                    return err;
                };
                if (session.ble_wait != null) return;
                var remove_after = session.completion != null;
                switch (step) {
                    .failure => |failure| if (!failure.recoverable) {
                        remove_after = true;
                    },
                    else => {},
                }
                defer if (remove_after) self.removeSetupSession(session.id);
                try self.respondSetupStep(call, session, step);
            },
            .advance => |advance| {
                const session = self.findSetupSession(advance.setup_id) orelse return call.sendError(.conflict, false);
                if (session.ble_wait != null) return error.Unavailable;
                self.updateClock();
                if (setupSessionExpired(session.last_activity_mono_ms, self.clock_view.mono_ms) or
                    session.failures >= max_setup_failed_submissions)
                {
                    self.removeSetupSession(session.id);
                    return call.sendError(.conflict, false);
                }
                if (!session.has_token or !std.mem.eql(u8, advance.step_token, &session.token_text)) {
                    session.failures += 1;
                    if (session.failures >= max_setup_failed_submissions) self.removeSetupSession(session.id);
                    return call.sendError(.conflict, false);
                }
                var mapped_values = std.ArrayList(h.FieldValue).empty;
                defer mapped_values.deinit(self.allocator);
                const input = self.mapSetupInput(session, advance.input, &mapped_values) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {
                        session.failures += 1;
                        if (session.failures >= max_setup_failed_submissions) self.removeSetupSession(session.id);
                        return error.InvalidRequest;
                    },
                };
                const step = self.invokeSetup(call, session, input) catch |err| {
                    session.failures += 1;
                    if (session.failures >= max_setup_failed_submissions) self.removeSetupSession(session.id);
                    return err;
                };
                session.last_activity_mono_ms = self.clock_view.mono_ms;
                if (session.ble_wait != null) return;
                try self.finishSetupAdvance(call, session, step);
            },
            .cancel => |cancel| {
                const session = self.findSetupSession(cancel.setup_id) orelse {
                    // Closing a form must also work after expiry, a terminal
                    // failure or a controller restart. Never start a new flow.
                    const reply = std.json.Stringify.valueAlloc(self.allocator, .{
                        .action = "cancel",
                        .setup_id = cancel.setup_id,
                    }, .{}) catch return error.OutOfMemory;
                    defer self.allocator.free(reply);
                    return call.sendJsonBody(.setup, reply);
                };
                defer self.removeSetupSession(session.id);
                const step = self.invokeSetup(call, session, .cancel) catch return error.Internal;
                if (session.ble_wait) |*pending| {
                    self.respondSetupStep(&pending.reply, session, step) catch |err| {
                        if (err != error.Disconnected) return err;
                    };
                }
                try self.respondSetupStep(call, session, step);
            },
            .step => return error.InvalidRequest,
        }
    }

    fn finishSetupAdvance(self: *Runtime, call: anytype, session: *SetupSession, step: h.Step) ipc.HandlerError!void {
        var result = step;
        var remove_after = step == .completion;
        if (step == .failure) {
            session.failures += 1;
            if (session.failures >= max_setup_failed_submissions) result.failure.recoverable = false;
            remove_after = !result.failure.recoverable;
        }
        defer if (remove_after) self.removeSetupSession(session.id);
        try self.respondSetupStep(call, session, result);
    }

    fn generatePrefixedId(allocator: std.mem.Allocator, prefix: []const u8) ![]u8 {
        var raw: [16]u8 = undefined;
        fillRandom(&raw);
        const hex = std.fmt.bytesToHex(raw, .lower);
        return std.fmt.allocPrint(allocator, "{s}-{s}", .{ prefix, hex[0..] });
    }

    fn setupStepToken(step: *const h.Step) ?h.StepToken {
        return switch (step.*) {
            .information => |value| value.token,
            .physical_button => |value| value.token,
            .form => |value| value.token,
            .selection => |value| value.token,
            .completion => |value| value.token,
            .failure => |value| value.token,
        };
    }

    fn recordSetupStep(self: *Runtime, session: *SetupSession, step: *const h.Step) !void {
        if (setupStepToken(step)) |token| {
            session.token_raw = token;
            _ = encodeHex16(token, &session.token_text);
            session.has_token = true;
        }
        for (session.fields.items) |field| self.allocator.free(field.id);
        session.fields.clearRetainingCapacity();
        if (step.* == .form) {
            for (step.form.fields) |field| {
                const id = self.allocator.dupe(u8, field.id) catch return error.OutOfMemory;
                session.fields.append(self.allocator, .{ .id = id, .kind = field.kind }) catch {
                    self.allocator.free(id);
                    return error.OutOfMemory;
                };
            }
        }
    }

    fn pinBondedCandidate(self: *Runtime, session: *SetupSession, candidate: *BleCandidate, device: ble_host.DeviceIdentity) !void {
        if (candidate.stable_identity) return;
        if (!device.stable() or device.generation != candidate.generation) return error.IdentityMismatch;
        const identity = try bleCandidateIdentity(self.allocator, device);
        errdefer self.allocator.free(identity);
        const session_identity = try self.allocator.dupe(u8, identity);
        self.allocator.free(candidate.identity);
        candidate.identity = identity;
        candidate.stable_identity = true;
        self.allocator.free(session.identity);
        session.identity = session_identity;
    }

    fn invokeBleSetup(self: *Runtime, session: *SetupSession, flow: *h.Flow, input: h.Input) !h.Step {
        if (input == .cancel) return registry.setup(session.driver_index, flow, input);
        const candidate = self.findBleCandidateById(session.candidate_id) orelse return error.InvalidCandidate;
        if (!self.currentBleCandidate(candidate) or !std.mem.eql(u8, candidate.identity, session.identity) or
            std.mem.findScalar(usize, candidate.matches.items, session.driver_index) == null) return error.InvalidCandidate;
        var targets_buf: [max_ble_enrollments]BleRotationTarget = undefined;
        const targets = self.bleRotationTargets(candidate, session.driver_index, &targets_buf);
        if (input == .start or input == .retry) {
            session.reconcile_count = 0;
            session.reconcile_instance = null;
            session.reconcile_allow_new = false;
            var step = try registry.setup(session.driver_index, flow, input);
            if (step != .information) return step;
            if (targets.len == 0) {
                if (!candidate.stable_identity) {
                    const fields = try flow.allocator.alloc(h.FormField, 1);
                    fields[0] = .{
                        .id = "pair_for_identity",
                        .kind = .boolean,
                        .label = "I verified this sensor. Pair it to establish a stable identity.",
                    };
                    return .{ .form = .{ .token = flow.nextToken(), .title = "Pair BLE sensor", .fields = fields } };
                }
                if (self.instanceExistsFor(session.integration, session.identity)) return error.DuplicateInstance;
                step.information.title = try std.fmt.allocPrint(flow.allocator, "{s}. Allow pairing if required for protected readings.", .{step.information.title});
                return step;
            }
            session.reconcile_allow_new = targets.len < max_ble_enrollments and candidate.stable_identity and !self.instanceExistsFor(session.integration, session.identity);
            const options = try flow.allocator.alloc(h.EnumOption, targets.len + @as(usize, @intFromBool(session.reconcile_allow_new)));
            for (targets, options[0..targets.len]) |target, *option| {
                const id = try idString(flow.allocator, target.instance_id);
                const instance = self.engine.state.instanceById(target.instance_id) orelse return error.InvalidCandidate;
                option.* = .{ .value = id, .label = try std.fmt.allocPrint(flow.allocator, "{s} ({s})", .{ instance.name, id }) };
                session.reconcile_choices[session.reconcile_count] = target.instance_id;
                session.reconcile_count += 1;
            }
            if (session.reconcile_allow_new) options[targets.len] = .{ .value = "new", .label = "This is a different sensor. Add a new device." };
            const fields = try flow.allocator.alloc(h.FormField, 1);
            fields[0] = .{
                .id = "reconcile_instance",
                .label = "Select the device you verified. Allow pairing if needed.",
                .kind = .@"enum",
                .options = options,
            };
            return .{ .form = .{ .token = flow.nextToken(), .title = "Confirm BLE sensor identity", .fields = fields } };
        }
        if (session.reconcile_count == 0) {
            if (targets.len != 0) return error.InvalidCandidate;
            if (candidate.stable_identity) return registry.setup(session.driver_index, flow, input);
            if (input != .fields or input.fields.values.len != 1) return error.InvalidCandidate;
            const field = input.fields.values[0];
            if (!std.mem.eql(u8, field.id, "pair_for_identity") or field.value != .boolean or !field.value.boolean) return error.Unauthorized;
            const host = self.ble_host orelse return error.Offline;
            const device = try host.bondForIdentity(session.ble_device_key.?, candidate.generation, self.clock_view.mono_ms);
            try self.pinBondedCandidate(session, candidate, device);
            if (self.instanceExistsFor(session.integration, session.identity)) return error.DuplicateInstance;
            flow.candidate.hint = .{ .external_id = session.identity };
            return registry.setup(session.driver_index, flow, .{ .confirmation = .{ .token = input.fields.token } });
        }
        if (input != .fields or input.fields.values.len != 1) return error.InvalidCandidate;
        const field = input.fields.values[0];
        if (!std.mem.eql(u8, field.id, "reconcile_instance") or field.value != .@"enum") return error.InvalidCandidate;
        if (session.reconcile_allow_new and std.mem.eql(u8, field.value.@"enum", "new")) {
            if (!candidate.stable_identity or self.instanceExistsFor(session.integration, session.identity)) return error.DuplicateInstance;
            return registry.setup(session.driver_index, flow, .{ .confirmation = .{ .token = input.fields.token } });
        }
        const selected = decodePublicId(field.value.@"enum") orelse return error.InvalidCandidate;
        for (session.reconcile_choices[0..session.reconcile_count]) |choice| {
            if (choice.eql(selected)) break;
        } else return error.InvalidCandidate;
        for (targets) |target| {
            if (!target.instance_id.eql(selected)) continue;
            if (self.instanceExistsFor(session.integration, session.identity) and !std.mem.eql(u8, session.identity, target.external_id)) return error.DuplicateInstance;
            var step = try registry.setup(session.driver_index, flow, .{ .confirmation = .{ .token = input.fields.token } });
            if (step == .completion) {
                step.completion.external_id = target.external_id;
                session.reconcile_instance = selected;
            }
            return step;
        }
        return error.InvalidCandidate;
    }

    fn invokeSetup(self: *Runtime, call: *ipc.Call, session: *SetupSession, input: h.Input) !h.Step {
        var span = self.trace.start(self.requestTrace(), .pairing_outcome);
        var outcome: h.trace.Outcome = .failed;
        defer span.finish(outcome);
        var host = SetupFlowHost{ .runtime = self, .session = session };
        const unifi = UniFi.fromIntegration(session.integration) != null;
        if (unifi and input == .fields) {
            host.probe = UniFiProbe.fromFields(input.fields.values, UniFi.gatewayEndpoint(session.integration, session.advertisement));
        }
        var flow = h.Flow{
            .ptr = &host,
            .integration_id = session.integration,
            .candidate = .{
                .advertisement = session.advertisement,
                .hint = if (session.identity.len == 0) null else .{ .external_id = session.identity },
            },
            .token_fn = SetupFlowHost.token,
            .allocator = self.scratch.allocator(),
            .transport = .{ .ptr = &host, .send_fn = SetupFlowHost.send, .simulated = self.transport.simulated },
            .dtls = .{
                .ptr = &host,
                .open_fn = SetupFlowHost.dtlsOpen,
                .send_fn = SetupFlowHost.dtlsSend,
                .poll_fn = SetupFlowHost.dtlsPoll,
                .close_fn = SetupFlowHost.dtlsClose,
                .mint_certificate_fn = SetupFlowHost.dtlsMintCertificate,
            },
        };
        self.updateClock();
        self.scratch.reset();
        var step = if (session.ble_device_key != null)
            self.invokeBleSetup(session, &flow, input) catch |err| self.makeSetupFailure(session, setupFailureMessage(err))
        else
            registry.setup(session.driver_index, &flow, input) catch |err| {
                self.logger.warn("setup call failed for {s}: {s}", .{ session.integration, @errorName(err) });
                return error.Internal;
            };
        if (unifi and step == .completion and
            (host.probe == null or !host.probe.?.matchesCompletion(flow.allocator, step.completion)))
        {
            step = self.makeSetupFailure(session, setupFailureMessage(error.IdentityMismatch));
        }
        if (step == .completion) {
            // Driver init and enumeration may reset scratch and reuse the
            // transport response. Copy all borrowed data before either call.
            session.captureCompletion(self.allocator, step.completion, input) catch |err| {
                step = self.makeSetupFailure(session, setupFailureMessage(err));
            };
            if (session.completion != null) {
                step.completion = .{ .token = step.completion.token };
                self.finalizeSetup(call, session) catch |err| {
                    session.clearCompletion(self.allocator);
                    step = self.makeSetupFailure(session, setupFailureMessage(err));
                };
            }
        }
        self.recordSetupStep(session, &step) catch return error.OutOfMemory;
        outcome = if (input == .cancel) .cancelled else if (step == .failure) .rejected else .ok;
        return step;
    }

    fn makeSetupFailure(self: *Runtime, session: *SetupSession, message: []const u8) h.Step {
        var host = SetupFlowHost{ .runtime = self, .session = session };
        const token = SetupFlowHost.token(&host);
        return .{ .failure = .{
            .token = token,
            .message = message,
            .recoverable = true,
        } };
    }

    fn setupFailureMessage(err: anyerror) []const u8 {
        return switch (err) {
            error.DuplicateInstance => "Device is already configured.",
            error.IdentityMismatch => "Device identity could not be verified.",
            error.DestinationRejected => "Device endpoint is not allowed.",
            error.DriverInitFailed => "Device driver could not be initialized.",
            error.SecretStoreFailed => "Device credential could not be stored.",
            error.StorageFailed => "Device configuration could not be saved.",
            error.InvalidCandidate, error.InvalidConfig => "Device candidate is no longer valid.",
            error.Offline => "Device is temporarily unavailable.",
            error.Unauthorized => "Device enrollment was rejected.",
            error.Unsupported => "Device does not support this enrollment.",
            error.Busy => "Device is busy; try again.",
            error.OutOfMemory => "Not enough memory to complete setup.",
            else => "Setup failed.",
        };
    }

    fn buildSettingsJson(allocator: std.mem.Allocator, attributes: []const u8, identity: []const u8) ![]u8 {
        var out = std.Io.Writer.Allocating.init(allocator);
        errdefer out.deinit();
        const writer = &out.writer;
        writer.writeByte('{') catch return error.OutOfMemory;
        var first = true;
        var saw_bridgeid = false;
        var index: usize = 0;
        while (index < attributes.len) {
            while (index < attributes.len and isTxtDelimiter(attributes[index])) index += 1;
            if (index >= attributes.len) break;
            const start = index;
            while (index < attributes.len and !isTxtDelimiter(attributes[index])) index += 1;
            const token = attributes[start..index];
            const eq = std.mem.indexOfScalar(u8, token, '=') orelse continue;
            const key = token[0..eq];
            const value = token[eq + 1 ..];
            if (key.len == 0) continue;
            if (!first) writer.writeByte(',') catch return error.OutOfMemory;
            first = false;
            writeJsonString(writer, key) catch return error.OutOfMemory;
            writer.writeByte(':') catch return error.OutOfMemory;
            writeJsonString(writer, value) catch return error.OutOfMemory;
            if (std.mem.eql(u8, key, "bridgeid")) saw_bridgeid = true;
        }
        if (!saw_bridgeid and identity.len != 0) {
            if (!first) writer.writeByte(',') catch return error.OutOfMemory;
            writeJsonString(writer, "bridgeid") catch return error.OutOfMemory;
            writer.writeByte(':') catch return error.OutOfMemory;
            writeJsonString(writer, identity) catch return error.OutOfMemory;
        } else if (first and identity.len == 0) {
            // Empty settings remain a valid JSON object.
        }
        writer.writeByte('}') catch return error.OutOfMemory;
        return out.toOwnedSlice() catch return error.OutOfMemory;
    }

    fn isTxtDelimiter(char: u8) bool {
        return char == ';' or char == '\n' or char == '\r' or char == '&' or char == ' ' or char == '\t' or char == 0;
    }

    fn persistSecrets(self: *Runtime, published: ?*bool) !void {
        const entries = self.secret_store.entries.items;
        const pairs = self.allocator.alloc(secrets_file.StoredSecret, entries.len) catch return error.OutOfMemory;
        defer self.allocator.free(pairs);
        for (entries, 0..) |entry, index| {
            pairs[index] = .{ .scope = entry.scope, .key = entry.key, .value = entry.value };
        }
        try secrets_file.saveFile(self.allocator, self.io, self.secrets_path, pairs, published);
    }

    fn buildBleSettingsJson(allocator: std.mem.Allocator, ad: h.Advertisement, identity: []const u8, device: ble_host.DeviceIdentity) ![]u8 {
        const fingerprint = std.fmt.bytesToHex(BleBinding.peer(device), .lower);
        return std.json.Stringify.valueAlloc(allocator, .{
            .transport = "ble",
            .service_type = ad.service_type,
            .identity = identity,
            .ble_peer = @as([]const u8, &fingerprint),
            .ble_paired = device.paired,
        }, .{});
    }

    fn startBleSetup(self: *Runtime, call: *ipc.Call, session: *SetupSession) !void {
        var attempt = if (session.reconcile_instance) |selected|
            try self.beginBleRotation(session, selected)
        else
            try self.beginBleEnrollment(session);
        errdefer attempt.rollback(self.ble_host.?, self.clock_view.mono_ms);
        const deadline = try self.advanceBleConnection(session, attempt) orelse return;

        // The driver, secret store and durable settings stay untouched until
        // BlueZ confirms service resolution and all security checks pass.
        const reply = try call.deferReply();
        errdefer reply.deinit();
        // A new enrollment uses session.ble_device_key, which already
        // outlives the wait. Rotation borrows its logical endpoint elsewhere.
        if (attempt.mode != .enroll) attempt.endpoint = try self.allocator.dupe(u8, attempt.endpoint);
        session.ble_wait = .{ .attempt = attempt, .deadline_mono_ms = deadline, .reply = reply };
    }

    // Return the host's deadline only while the original Connect is pending.
    // Both synchronous and delayed resolution follow the same commit path.
    fn advanceBleConnection(self: *Runtime, session: *SetupSession, attempt: BleSetupAttempt) !?u64 {
        const host = self.ble_host orelse return error.Offline;
        const view = host.enrollmentView(attempt.endpoint) orelse return error.Offline;
        if (view.state == .failed or view.rotation_pending or !view.verified) return error.Unauthorized;
        const identity = session.externalId();
        if (view.driver_index != session.driver_index or !std.mem.eql(u8, view.external_device, identity) or
            self.isIgnored(session.integration, identity)) return error.IdentityMismatch;
        const device = host.deviceIdentity(session.ble_device_key.?) orelse return error.Offline;
        if (!device.stable() or device.generation != attempt.generation) return error.IdentityMismatch;
        if (view.state == .connecting) {
            if (view.connect_deadline_mono_ms <= self.clock_view.mono_ms) return error.Offline;
            return view.connect_deadline_mono_ms;
        }
        if (view.state != .connected) return error.Offline;
        if (session.reconcile_instance) |selected| {
            try self.commitBleRotation(session, .{
                .instance_id = selected,
                .external_id = identity,
                .endpoint = attempt.endpoint,
                .pending = attempt.mode == .restore,
            }, device);
        } else {
            if (self.instanceExistsFor(session.integration, identity)) return error.DuplicateInstance;
            try self.commitBleEnrollment(session, device);
        }
        return null;
    }

    fn pollBleSetups(self: *Runtime) void {
        var index = self.setup_sessions.items.len;
        while (index != 0) {
            index -= 1;
            const session = self.setup_sessions.items[index];
            const pending = session.ble_wait orelse continue;
            const deadline = self.advanceBleConnection(session, pending.attempt) catch |err| {
                self.finishBleWait(session, err);
                continue;
            };
            if (deadline == null) self.finishBleWait(session, null);
        }
    }

    fn finishBleWait(self: *Runtime, session: *SetupSession, failure: ?anyerror) void {
        const pending = session.ble_wait.?;
        session.ble_wait = null;
        defer pending.deinit(self.allocator);
        session.last_activity_mono_ms = self.clock_view.mono_ms;
        var step = h.Step{ .completion = .{ .token = session.completion.?.token } };
        if (failure) |err| {
            pending.attempt.rollback(self.ble_host.?, self.clock_view.mono_ms);
            session.clearCompletion(self.allocator);
            step = self.makeSetupFailure(session, setupFailureMessage(err));
            self.recordSetupStep(session, &step) catch {
                self.removeSetupSession(session.id);
                return;
            };
        }
        self.finishSetupAdvance(&pending.reply, session, step) catch |err| {
            if (err != error.Disconnected) self.logger.warn("BLE setup response failed: {s}", .{@errorName(err)});
        };
    }

    fn beginBleRotation(self: *Runtime, session: *SetupSession, selected: h.PublicId) !BleSetupAttempt {
        const host = self.ble_host orelse return error.Offline;
        const candidate = self.findBleCandidateById(session.candidate_id) orelse return error.InvalidCandidate;
        if (!self.currentBleCandidate(candidate)) return error.InvalidCandidate;
        const generation = candidate.generation;
        var targets_buf: [max_ble_enrollments]BleRotationTarget = undefined;
        const target = for (self.bleRotationTargets(candidate, session.driver_index, &targets_buf)) |item| {
            if (selected.eql(item.instance_id)) break item;
        } else return error.InvalidCandidate;
        if (!std.mem.eql(u8, target.external_id, session.externalId())) return error.IdentityMismatch;
        const path = session.ble_device_key.?;
        const now = self.clock_view.mono_ms;
        // The driver retains its logical locator until restart. Only the host
        // maps it to the new Device1 path; persist that path for the next boot.
        if (target.pending) {
            const device = host.deviceIdentity(path) orelse return error.Offline;
            const require_pair = target.require_paired or device.address_type == .random;
            const token = try bleVerificationToken(self.allocator, target.external_id);
            defer self.allocator.free(token);
            try host.enroll(.{
                .integration_id = session.integration,
                .driver_index = session.driver_index,
                .external_device = target.external_id,
                .endpoint = target.endpoint,
                .device_path = path,
                .identity = if (device.address_type == .random) .bluez_bonded else .verified_device,
                .verification_token = token,
                .pair = require_pair,
                .pair_if_required = true,
                .security = .{ .require_paired = require_pair, .require_encryption = require_pair },
            }, now);
        } else {
            try host.reconcileRotation(target.endpoint, path, .owner_confirmed, now);
        }
        errdefer if (target.pending) host.revokeEnrollment(target.endpoint, now) else host.suspendForReconciliation(target.endpoint, now);
        const bound = host.deviceIdentity(path) orelse return error.Offline;
        try self.pinBondedCandidate(session, candidate, bound);
        try host.connectEndpoint(target.endpoint, now);
        return .{ .endpoint = target.endpoint, .generation = generation, .mode = if (target.pending) .restore else .rotate };
    }

    fn commitBleRotation(self: *Runtime, session: *SetupSession, target: BleRotationTarget, device: ble_host.DeviceIdentity) !void {
        const selected = target.instance_id;
        const path = session.ble_device_key.?;
        const allocator = self.allocator;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const temp = arena.allocator();
        const snapshot = self.storage.?.loadState(temp) catch return error.StorageFailed;
        const loaded = for (snapshot.instances) |record| {
            if (record.id.eql(selected) and !record.tombstoned and record.enabled) break record;
        } else return error.InvalidCandidate;
        var spec = try parseSingleInstance(temp, loaded.config_json);
        var settings = try std.json.parseFromSliceLeaky(std.json.Value, temp, spec.settings_json, .{});
        if (settings != .object) return error.InvalidConfig;
        const fingerprint = std.fmt.bytesToHex(BleBinding.peer(device), .lower);
        try settings.object.put(temp, "ble_peer", .{ .string = &fingerprint });
        try settings.object.put(temp, "ble_paired", .{ .bool = device.paired });
        spec.settings_json = try std.json.Stringify.valueAlloc(temp, settings, .{});
        spec.endpoint = path;
        const config_json = try serializeInstanceSpec(temp, spec);
        const owned_settings = try allocator.dupe(u8, spec.settings_json);
        errdefer allocator.free(owned_settings);
        const active = self.findDriverByInstance(selected);
        const entry = active orelse try self.prepareBleDriver(selected, session.driver_index, owned_settings, .{
            .integration_id = session.integration,
            .external_id = target.external_id,
            .endpoint = target.endpoint,
            .config_version = loaded.config_version,
            .settings = owned_settings,
            .secret = if (spec.secret_scope) |scope| .{ .scope = scope, .key = spec.secret_key.? } else null,
        });
        errdefer if (active == null) {
            registry.deinitDriver(&entry.any);
            allocator.destroy(entry);
        };
        if (target.pending) _ = try self.addBleEnrollmentRef(target.endpoint, session.integration, target.external_id, selected, session.driver_index);
        errdefer if (target.pending) self.removeBleEnrollmentRef(target.endpoint);
        self.storage.?.putInstance(.{
            .id = selected,
            .integration = session.integration,
            .external_id = target.external_id,
            .config_version = loaded.config_version,
            .config_json = config_json,
            .secret_ref = loaded.secret_ref,
            .alias = loaded.alias,
            .revision = loaded.revision + 1,
            .enabled = true,
            .tombstoned = false,
            .updated_utc_ms = self.clock_view.utc_ms,
        }) catch return error.StorageFailed;
        if (target.pending) {
            for (self.ble_pending.items, 0..) |pending, index| {
                if (!pending.instance_id.eql(selected)) continue;
                _ = self.ble_pending.orderedRemove(index);
                pending.deinit(allocator);
                break;
            }
        }
        if (active != null) {
            allocator.free(entry.settings_json);
            entry.settings_json = owned_settings;
        } else {
            self.activateBleDriver(entry);
        }
        _ = self.refreshDriver(entry);
        self.pump() catch {};
        self.flushObservations();
        self.syncReplication();
    }

    fn beginBleEnrollment(self: *Runtime, session: *SetupSession) !BleSetupAttempt {
        const identity = session.externalId();
        const allocator = self.allocator;
        const host = self.ble_host orelse return error.Offline;
        const device_path = session.ble_device_key orelse return error.InvalidCandidate;
        if (device_path.len == 0) return error.InvalidCandidate;
        if (self.metaAt(session.driver_index)) |meta| {
            if (!isBleDriver(meta) or !manifestHasBleMatch(meta.manifest)) return error.InvalidConfig;
        } else return error.InvalidConfig;

        const candidate = self.findBleCandidateById(session.candidate_id) orelse return error.InvalidCandidate;
        if (!candidate.stable_identity or !self.currentBleCandidate(candidate)) return error.InvalidCandidate;
        const device = host.deviceIdentity(device_path) orelse return error.Offline;

        const token = bleVerificationToken(allocator, identity) catch return error.OutOfMemory;
        defer allocator.free(token);
        self.updateClock();
        host.enroll(.{
            .integration_id = session.integration,
            .driver_index = session.driver_index,
            .external_device = identity,
            .endpoint = device_path,
            .device_path = device_path,
            .identity = if (device.address_type == .random) .bluez_bonded else .verified_device,
            .verification_token = token,
            .pair_if_required = true,
            .security = .{ .require_paired = device.paired, .require_encryption = device.paired },
            .writes_enabled = false,
            .auto_reconnect = true,
            .connect_on_enroll = true,
        }, self.clock_view.mono_ms) catch |err| {
            self.logger.warn("BLE enrollment failed for {s}: {s}", .{ session.integration, @errorName(err) });
            return err;
        };
        return .{ .mode = .enroll, .endpoint = device_path, .generation = device.generation };
    }

    fn commitBleEnrollment(self: *Runtime, session: *SetupSession, connected: ble_host.DeviceIdentity) !void {
        const allocator = self.allocator;
        const identity = session.externalId();
        const ad = session.advertisement;
        const device_path = session.ble_device_key.?;
        const manifest = self.manifestAt(session.driver_index) orelse return error.InvalidConfig;
        const instance_id = core.state.instanceId(session.integration, identity);
        var id_buf: [32]u8 = undefined;
        const instance_text = encodePublicId(instance_id, &id_buf);
        const suffix = instance_text[0..8];

        var base_key: []const u8 = "credential";
        var credential_buf: [64]u8 = undefined;
        var credential: []const u8 = undefined;
        if (session.completion.?.secret_value) |value| {
            base_key = session.completion.?.secret_key.?;
            credential = value;
        } else {
            var random_bytes: [32]u8 = undefined;
            fillRandom(&random_bytes);
            const hex = std.fmt.bytesToHex(random_bytes, .lower);
            @memcpy(credential_buf[0..64], hex[0..]);
            credential = credential_buf[0..64];
        }
        const secret_key = std.fmt.allocPrint(allocator, "{s}-{s}", .{ base_key, suffix }) catch return error.OutOfMemory;
        defer allocator.free(secret_key);
        const secret_scope = session.integration;
        try self.stageSecret(secret_scope, secret_key, credential);
        var persisted = false;
        var committed = false;
        errdefer if (!committed) self.rollbackSecret(secret_scope, secret_key, persisted);

        const settings_json = try buildBleSettingsJson(allocator, ad, identity, connected);
        defer allocator.free(settings_json);

        const config = h.InstanceConfig{
            .integration_id = session.integration,
            .config_version = manifest.config_version,
            .external_id = identity,
            .endpoint = device_path,
            .port = null,
            .secret = .{ .scope = secret_scope, .key = secret_key },
            .settings = settings_json,
        };
        var temp_any = registry.AnyDriver{ .none = {} };
        {
            var context = self.makeContext();
            self.scratch.reset();
            self.cancellation.reset();
            self.updateClock();
            self.setSimulatorSecretForConfig(config);
            defer self.clearSimulatorSecret();
            registry.initDriver(session.driver_index, &context, config, &temp_any) catch |err| {
                self.logger.warn("setup driver init failed for {s}: {s}", .{ session.integration, @errorName(err) });
                return error.DriverInitFailed;
            };
        }
        var temp_owned = true;
        errdefer if (temp_owned) registry.deinitDriver(&temp_any);

        self.persistSecrets(&persisted) catch return error.SecretStoreFailed;

        const spec = InstanceSpec{
            .integration = @constCast(session.integration),
            .external_id = @constCast(identity),
            .endpoint = @constCast(device_path),
            .port = null,
            .secret_scope = @constCast(secret_scope),
            .secret_key = @constCast(secret_key),
            .settings_json = @constCast(settings_json),
        };
        const config_json = serializeInstanceSpec(allocator, spec) catch return error.OutOfMemory;
        defer allocator.free(config_json);
        const secret_ref = std.fmt.allocPrint(allocator, "{s}:{s}", .{ secret_scope, secret_key }) catch return error.OutOfMemory;
        defer allocator.free(secret_ref);

        const display_name = if (ad.instance_name.len != 0) ad.instance_name else identity;
        self.storage.?.putInstance(.{
            .id = instance_id,
            .integration = session.integration,
            .external_id = identity,
            .config_version = manifest.config_version,
            .config_json = config_json,
            .secret_ref = secret_ref,
            .alias = display_name,
            .revision = 1,
            .enabled = true,
            .tombstoned = false,
            .updated_utc_ms = self.clock_view.utc_ms,
        }) catch return error.StorageFailed;
        committed = true;

        _ = self.engine.state.ensureInstance(session.integration, identity, display_name) catch return error.StorageFailed;

        const entry = allocator.create(DriverEntry) catch return error.OutOfMemory;
        entry.* = .{
            .instance_id = instance_id,
            .driver_index = session.driver_index,
            .any = temp_any,
            .initialized = true,
            .settings_json = allocator.dupe(u8, settings_json) catch {
                allocator.destroy(entry);
                return error.OutOfMemory;
            },
            .next_refresh_ms = self.clock_view.mono_ms + self.options.refresh_interval_ms,
            .next_reconcile_ms = self.clock_view.mono_ms + self.options.reconcile_interval_ms,
        };
        temp_owned = false;
        self.drivers.append(allocator, entry) catch {
            registry.deinitDriver(&entry.any);
            allocator.free(entry.settings_json);
            allocator.destroy(entry);
            return error.OutOfMemory;
        };
        _ = try self.addBleEnrollmentRef(device_path, session.integration, identity, instance_id, session.driver_index);

        self.enumerateDriver(entry) catch {};
        self.configureDriverPolicy(entry);
        self.configureLocalGrants();
        _ = self.refreshDriver(entry);
        self.pump() catch {};
        self.syncClimateSetpoints();
        self.flushObservations();
        self.syncReplication();
    }

    fn validateSetupPolicy(
        self: *Runtime,
        integration: []const u8,
        interface: []const u8,
        endpoint: []const u8,
        port: u16,
        protocol: lan.Protocol,
        hostname_allowed: bool,
    ) !void {
        if (hostname_allowed) {
            if (!h.lan_address.validEndpoint(endpoint)) return error.DestinationRejected;
            lan.validateManualHost(
                endpoint,
                port,
                interface,
                protocol,
                self.discovery_engine.policyForIntegration(integration),
            ) catch return error.DestinationRejected;
            return;
        }
        self.discovery_engine.validateDestinationForIntegration(integration, .{
            .protocol = protocol,
            .interface = interface,
            .address = endpoint,
            .port = port,
            .is_discovery = false,
        }) catch return error.DestinationRejected;
    }

    /// Public setup-policy check used by host wrappers and deterministic
    /// destination tests. SmartThings and UniFi manual hostnames and literals
    /// share the integration-scoped port gate as literal discovered addresses.
    pub fn validateSetupDestinationForIntegration(
        self: *Runtime,
        integration: []const u8,
        interface: []const u8,
        endpoint: []const u8,
        port: u16,
    ) !void {
        const protocol = destinationProtocolForIntegration(integration, port, true);
        return self.validateSetupPolicy(
            integration,
            interface,
            endpoint,
            port,
            protocol,
            hostnameAllowedForIntegration(integration),
        );
    }

    fn validateSetupDestinationForProtocol(self: *Runtime, session: *const SetupSession, endpoint: []const u8, port: u16, protocol: lan.Protocol) !void {
        const ad = session.advertisement;
        if (ad.transport != .manual and (!advertises(ad, endpoint) or setupPort(session) != port)) return error.DestinationRejected;
        const interface = if (ad.transport == .manual) self.discovery_interfaces[0].name else ad.interface;
        const hostname_allowed = ad.transport == .manual and hostnameAllowedForIntegration(session.integration);
        return self.validateSetupPolicy(session.integration, interface, endpoint, port, protocol, hostname_allowed);
    }

    fn validateSetupDestination(self: *Runtime, session: *const SetupSession, endpoint: []const u8, port: u16) !void {
        return self.validateSetupDestinationForProtocol(
            session,
            endpoint,
            port,
            destinationProtocolForIntegration(session.integration, port, true),
        );
    }

    fn finalizeSetup(self: *Runtime, call: *ipc.Call, session: *SetupSession) !void {
        const allocator = self.allocator;
        const manifest = self.manifestAt(session.driver_index) orelse return error.InvalidConfig;
        const ad = session.advertisement;
        const completion = &session.completion.?;
        const identity = session.externalId();
        if (identity.len == 0 or self.isIgnored(session.integration, identity)) return error.IdentityMismatch;
        if (ad.transport == .ble) {
            // A rotation retains the original instance's external identity,
            // not the identity advertised by its replacement locator.
            if (session.reconcile_instance != null) return self.startBleSetup(call, session);
        } else if (ad.transport != .manual and ad.expires_mono_ms <= self.clock_view.mono_ms) {
            return error.InvalidCandidate;
        }
        if (UniFi.gatewayEndpoint(session.integration, ad) != null) {
            // invokeSetup has already matched the authenticated probe to the
            // completion. Recheck the route before initializing with the key.
            if (session.identity.len != 0 or !self.currentGateway(ad)) return error.InvalidCandidate;
        } else if (ad.transport != .manual) {
            if (!std.mem.eql(u8, session.identity, identity)) return error.IdentityMismatch;
            const meta = self.metaAt(session.driver_index) orelse return error.InvalidConfig;
            if (meta.has(.identify)) {
                const hint = registry.identify(session.driver_index, session.advertisement) orelse return error.IdentityMismatch;
                const hint_id = hint.external_id orelse return error.IdentityMismatch;
                if (!std.mem.eql(u8, hint_id, identity)) return error.IdentityMismatch;
            }
        }
        if (self.instanceExistsFor(session.integration, identity)) return error.DuplicateInstance;
        if (ad.transport == .ble) return self.startBleSetup(call, session);
        const endpoint = completion.endpoint orelse if (ad.addresses.len != 0) ad.addresses[0] else return error.InvalidCandidate;
        const port: ?u16 = if (completion.endpoint_is_account) null else completion.port orelse setupPort(session);
        if (port) |number| {
            try self.validateSetupDestination(session, endpoint, number);
        } else {
            // An account identifier selects a host-managed cloud transport.
            // It is never resolved or accepted as a LAN destination.
            if (ad.transport != .manual or completion.port != null or completion.secret_value == null) return error.InvalidConfig;
        }

        if (completion.settings_json == null) completion.settings_json = try buildSettingsJson(allocator, ad.attributes, identity);
        const settings_json = @constCast(completion.settings_json.?);

        const instance_id = core.state.instanceId(session.integration, identity);
        var id_buf: [32]u8 = undefined;
        const instance_text = encodePublicId(instance_id, &id_buf);
        const secret_ref = if (completion.secret_key) |key|
            try std.fmt.allocPrint(allocator, "{s}:{s}-{s}", .{ session.integration, key, instance_text[0..8] })
        else
            null;
        defer if (secret_ref) |reference| allocator.free(reference);
        const secret_key = if (secret_ref) |reference| reference[session.integration.len + 1 ..] else null;
        if (secret_key) |key| try self.stageSecret(session.integration, key, completion.secret_value.?);
        var persisted = false;
        var committed = false;
        errdefer if (!committed) {
            if (secret_key) |key| self.rollbackSecret(session.integration, key, persisted);
        };

        const config = h.InstanceConfig{
            .integration_id = session.integration,
            .config_version = manifest.config_version,
            .external_id = identity,
            .endpoint = endpoint,
            .port = port,
            .secret = if (secret_key) |key| .{ .scope = session.integration, .key = key } else null,
            .settings = settings_json,
        };
        var temp_any = registry.AnyDriver{ .none = {} };
        {
            var context = self.makeContext();
            self.scratch.reset();
            self.cancellation.reset();
            self.updateClock();
            self.setSimulatorSecretForConfig(config);
            defer self.clearSimulatorSecret();
            registry.initDriver(session.driver_index, &context, config, &temp_any) catch |err| {
                self.logger.warn("setup driver init failed for {s}: {s}", .{ session.integration, @errorName(err) });
                return error.DriverInitFailed;
            };
        }
        var temp_owned = true;
        errdefer if (temp_owned) registry.deinitDriver(&temp_any);

        if (secret_key != null) {
            self.persistSecrets(&persisted) catch return error.SecretStoreFailed;
        }

        const spec = InstanceSpec{
            .integration = @constCast(session.integration),
            .external_id = @constCast(identity),
            .endpoint = @constCast(endpoint),
            .port = port,
            .secret_scope = if (secret_key != null) session.integration else null,
            .secret_key = secret_key,
            .settings_json = settings_json,
        };
        const config_json = serializeInstanceSpec(allocator, spec) catch return error.OutOfMemory;
        defer allocator.free(config_json);

        const display_name = if (ad.instance_name.len != 0) ad.instance_name else identity;
        self.storage.?.putInstance(.{
            .id = instance_id,
            .integration = session.integration,
            .external_id = identity,
            .config_version = manifest.config_version,
            .config_json = config_json,
            .secret_ref = secret_ref,
            .alias = display_name,
            .revision = 1,
            .enabled = true,
            .tombstoned = false,
            .updated_utc_ms = self.clock_view.utc_ms,
        }) catch return error.StorageFailed;
        committed = true;

        _ = self.engine.state.ensureInstance(session.integration, identity, display_name) catch return error.StorageFailed;

        const entry = allocator.create(DriverEntry) catch return error.OutOfMemory;
        entry.* = .{
            .instance_id = instance_id,
            .driver_index = session.driver_index,
            .any = temp_any,
            .initialized = true,
            .settings_json = settings_json,
            .next_refresh_ms = self.clock_view.mono_ms + self.options.refresh_interval_ms,
            .next_reconcile_ms = self.clock_view.mono_ms + self.options.reconcile_interval_ms,
        };
        completion.settings_json = null; // transferred to the initialized driver entry
        temp_owned = false;
        self.drivers.append(allocator, entry) catch {
            registry.deinitDriver(&entry.any);
            allocator.free(entry.settings_json);
            allocator.destroy(entry);
            return error.OutOfMemory;
        };

        if (ad.transport != .manual) {
            var verified = ad;
            verified.addresses = &.{endpoint};
            verified.port = port;
            self.discovery_engine.seedVerified(session.integration, identity, verified) catch {};
        } else if (UniFi.fromIntegration(session.integration) == .network) {
            self.seedConfiguredLocator(manifest, config);
        }

        self.enumerateDriver(entry) catch {};
        self.configureDriverPolicy(entry);
        self.configureLocalGrants();
        _ = self.refreshDriver(entry);
        self.pump() catch {};
        self.syncClimateSetpoints();
        self.flushObservations();
        self.syncReplication();
    }

    fn mapSetupInput(self: *Runtime, session: *SetupSession, input: ipc.SetupInput, values: *std.ArrayList(h.FieldValue)) !h.Input {
        switch (input) {
            .confirmation => |confirmation| {
                if (!confirmation.confirmed) return error.InvalidRequest;
                return .{ .confirmation = .{ .token = session.token_raw } };
            },
            .fields => |fields| {
                for (fields.values) |entry| {
                    var matched: ?h.FieldKind = null;
                    for (session.fields.items) |field| {
                        if (std.mem.eql(u8, field.id, entry.name)) {
                            matched = field.kind;
                            break;
                        }
                    }
                    const kind = matched orelse return error.InvalidRequest;
                    const value: h.FieldInputValue = switch (kind) {
                        .text => .{ .text = switch (entry.value) {
                            .text => |text| text,
                            else => return error.InvalidRequest,
                        } },
                        .secret => .{ .secret = switch (entry.value) {
                            .text => |text| text,
                            else => return error.InvalidRequest,
                        } },
                        .pin => .{ .pin = switch (entry.value) {
                            .text => |text| text,
                            else => return error.InvalidRequest,
                        } },
                        .boolean => .{ .boolean = switch (entry.value) {
                            .boolean => |flag| flag,
                            .text => |text| if (std.mem.eql(u8, text, "true")) true else if (std.mem.eql(u8, text, "false")) false else return error.InvalidRequest,
                        } },
                        .@"enum" => .{ .@"enum" = switch (entry.value) {
                            .text => |text| text,
                            else => return error.InvalidRequest,
                        } },
                        .host => .{ .host = switch (entry.value) {
                            .text => |text| text,
                            else => return error.InvalidRequest,
                        } },
                    };
                    values.append(self.allocator, .{ .id = entry.name, .value = value }) catch return error.OutOfMemory;
                }
                return .{ .fields = .{ .token = session.token_raw, .values = values.items } };
            },
            .retry => return .{ .retry = .{ .token = session.token_raw } },
            .cancel => return .cancel,
        }
    }

    fn respondSetupStep(self: *Runtime, call: anytype, session: *SetupSession, step: h.Step) ipc.HandlerError!void {
        var out = std.Io.Writer.Allocating.init(self.allocator);
        defer out.deinit();
        const writer = &out.writer;
        writer.writeAll("{\"action\":\"step\",\"setup_id\":") catch return error.OutOfMemory;
        writeJsonString(writer, session.id) catch return error.OutOfMemory;
        writer.writeAll(",\"step\":") catch return error.OutOfMemory;
        switch (step) {
            .information => |info| {
                var token_buf: [32]u8 = undefined;
                const token_text = encodeHex16(info.token, &token_buf);
                writer.writeAll("{\"type\":\"information\",\"step_token\":") catch return error.OutOfMemory;
                writeJsonString(writer, token_text) catch return error.OutOfMemory;
                writer.writeAll(",\"text\":") catch return error.OutOfMemory;
                writeJsonString(writer, if (info.title.len != 0) info.title else "Information") catch return error.OutOfMemory;
                writer.writeByte('}') catch return error.OutOfMemory;
            },
            .physical_button => |button| {
                var token_buf: [32]u8 = undefined;
                const token_text = encodeHex16(button.token, &token_buf);
                writer.writeAll("{\"type\":\"physical_button\",\"step_token\":") catch return error.OutOfMemory;
                writeJsonString(writer, token_text) catch return error.OutOfMemory;
                writer.writeAll(",\"text\":") catch return error.OutOfMemory;
                writeJsonString(writer, button.instruction) catch return error.OutOfMemory;
                writer.writeByte('}') catch return error.OutOfMemory;
            },
            .form => |form| {
                var token_buf: [32]u8 = undefined;
                const token_text = encodeHex16(form.token, &token_buf);
                writer.writeAll("{\"type\":\"typed_form\",\"step_token\":") catch return error.OutOfMemory;
                writeJsonString(writer, token_text) catch return error.OutOfMemory;
                writer.writeAll(",\"fields\":") catch return error.OutOfMemory;
                try ipc.writeSetupFields(writer, form.fields);
                writer.writeByte('}') catch return error.OutOfMemory;
            },
            .selection => |selection| {
                var token_buf: [32]u8 = undefined;
                const token_text = encodeHex16(selection.token, &token_buf);
                writer.writeAll("{\"type\":\"selection\",\"step_token\":") catch return error.OutOfMemory;
                writeJsonString(writer, token_text) catch return error.OutOfMemory;
                writer.writeAll(",\"options\":[") catch return error.OutOfMemory;
                for (selection.options, 0..) |option, index| {
                    if (index != 0) writer.writeByte(',') catch return error.OutOfMemory;
                    writer.writeAll("{\"id\":") catch return error.OutOfMemory;
                    writeJsonString(writer, option.value) catch return error.OutOfMemory;
                    writer.writeAll(",\"label\":") catch return error.OutOfMemory;
                    writeJsonString(writer, option.label) catch return error.OutOfMemory;
                    writer.writeByte('}') catch return error.OutOfMemory;
                }
                writer.writeAll("]}") catch return error.OutOfMemory;
            },
            .completion => |completion| {
                var token_buf: [32]u8 = undefined;
                const token_text = encodeHex16(completion.token, &token_buf);
                const instance_id = core.state.instanceId(session.integration, session.externalId());
                var id_buf: [32]u8 = undefined;
                const id_text = encodePublicId(instance_id, &id_buf);
                writer.writeAll("{\"type\":\"completion\",\"step_token\":") catch return error.OutOfMemory;
                writeJsonString(writer, token_text) catch return error.OutOfMemory;
                writer.writeAll(",\"instance_id\":") catch return error.OutOfMemory;
                writeJsonString(writer, id_text) catch return error.OutOfMemory;
                writer.writeByte('}') catch return error.OutOfMemory;
            },
            .failure => |failure| {
                var token_buf: [32]u8 = undefined;
                const token_text = encodeHex16(failure.token, &token_buf);
                writer.writeAll("{\"type\":\"recoverable_failure\",\"step_token\":") catch return error.OutOfMemory;
                writeJsonString(writer, token_text) catch return error.OutOfMemory;
                writer.writeAll(",\"message\":") catch return error.OutOfMemory;
                writeJsonString(writer, failure.message) catch return error.OutOfMemory;
                writer.print(",\"retryable\":{s}", .{if (failure.recoverable) "true" else "false"}) catch return error.OutOfMemory;
                writer.writeByte('}') catch return error.OutOfMemory;
            },
        }
        writer.writeByte('}') catch return error.OutOfMemory;
        try call.sendJsonBody(.setup, out.written());
    }

    fn findSetupSession(self: *Runtime, id: []const u8) ?*SetupSession {
        for (self.setup_sessions.items) |session| {
            if (std.mem.eql(u8, session.id, id)) return session;
        }
        return null;
    }

    fn removeSetupSession(self: *Runtime, id: []const u8) void {
        var index: usize = 0;
        while (index < self.setup_sessions.items.len) {
            if (std.mem.eql(u8, self.setup_sessions.items[index].id, id)) {
                const session = self.setup_sessions.orderedRemove(index);
                self.freeSetupSession(session);
                return;
            }
            index += 1;
        }
    }

    fn freeSetupSession(self: *Runtime, session: *SetupSession) void {
        if (session.ble_wait) |pending| {
            pending.attempt.rollback(self.ble_host.?, self.clock_view.mono_ms);
            pending.deinit(self.allocator);
        }
        self.allocator.free(session.id);
        self.allocator.free(session.integration);
        self.allocator.free(session.candidate_id);
        self.allocator.free(session.identity);
        if (session.ble_device_key) |key| self.allocator.free(key);
        lan.normalize.freeAdvertisement(self.allocator, session.advertisement);
        for (session.fields.items) |field| self.allocator.free(field.id);
        session.fields.deinit(self.allocator);
        session.clearCompletion(self.allocator);
        self.allocator.destroy(session);
    }

    fn writeMeasureSummary(self: *Runtime, active_io: u32, shutdown_io: bool) void {
        const m = self.measure orelse return;
        var stats: runtime_measure.FinalStats = .{
            .requested_io_backend = @tagName(self.options.io_backend),
            .ai_enabled = self.ai_worker != null,
            .archive_enabled = self.archive != null,
            .simulation = self.simulator != null,
            .shutdown_active_io = active_io,
            .shutdown_io_mode = shutdown_io,
        };
        stats.obs_enqueued = self.engine.stats.observations_enqueued;
        stats.obs_applied = self.engine.stats.observations_applied;
        stats.obs_coalesced = self.engine.stats.observations_coalesced;
        stats.obs_dropped = self.engine.stats.observations_dropped +| self.observation_drops;
        stats.obs_rejected = self.engine.stats.observations_rejected;
        stats.obs_gaps = self.engine.stats.observation_gaps;
        stats.obs_queue_high_water = self.engine.stats.observation_queue_high_water;
        stats.rule_evaluations = self.engine.stats.rule_evaluations;
        stats.timers_fired = self.engine.stats.timers_fired;
        stats.cmd_submitted = self.engine.commands.stats.submitted;
        stats.cmd_accepted = self.engine.commands.stats.accepted;
        stats.cmd_rejected = self.engine.commands.stats.rejected;
        stats.cmd_expired = self.engine.commands.stats.expired;
        stats.cmd_conflicts = self.engine.commands.stats.conflicts;
        stats.cmd_dedup_hits = self.engine.commands.stats.dedup_hits;
        stats.cmd_busy = self.engine.commands.stats.busy;
        stats.cmd_obs_gaps = self.engine.commands.stats.observation_gaps;
        stats.cmd_dispatched = self.engine.commands.stats.dispatched;
        stats.cmd_confirmed = self.engine.commands.stats.confirmed;
        stats.cmd_assumed = self.engine.commands.stats.assumed;
        stats.cmd_unknown = self.engine.commands.stats.unknown;
        stats.cmd_failed = self.engine.commands.stats.failed;
        stats.cmd_persisted_intents = self.engine.commands.stats.persisted_intents;
        stats.cmd_persisted_outcomes = self.engine.commands.stats.persisted_outcomes;
        stats.cmd_timeouts = self.engine.commands.stats.timeouts;
        stats.cmd_readbacks = self.engine.commands.stats.readbacks;
        var storage_queue_depth: usize = 0;
        var storage_queue_capacity: usize = 0;
        var storage_queue_age_ms: u64 = 0;
        var storage_dropped_requests: u64 = 0;
        var storage_dropped_readers: u64 = 0;
        var storage_durability_failures: u64 = 0;
        var storage_last_commit_seq: u64 = 0;
        var storage_wal_bytes: u64 = 0;
        var storage_db_bytes: u64 = 0;
        var storage_integrity_ok = false;
        if (self.storage) |storage| {
            const storage_stats = storage.stats();
            storage_queue_depth = storage_stats.queue_depth;
            storage_queue_capacity = storage_stats.queue_capacity;
            storage_queue_age_ms = storage_stats.queue_age_ms;
            storage_dropped_requests = storage_stats.dropped_requests;
            storage_dropped_readers = storage_stats.dropped_readers;
            storage_durability_failures = storage_stats.durability_failures;
            storage_last_commit_seq = storage_stats.last_commit_seq;
            storage_wal_bytes = storage_stats.wal_size_bytes;
            storage_db_bytes = storage_stats.db_size_bytes;
            storage_integrity_ok = storage_stats.integrity_ok;
        }
        stats.storage_queue_depth = storage_queue_depth;
        stats.storage_queue_capacity = storage_queue_capacity;
        stats.storage_queue_age_ms = storage_queue_age_ms;
        stats.storage_dropped_requests = storage_dropped_requests;
        stats.storage_dropped_readers = storage_dropped_readers;
        stats.storage_durability_failures = storage_durability_failures;
        stats.storage_last_commit_seq = storage_last_commit_seq;
        stats.storage_wal_bytes = storage_wal_bytes;
        stats.storage_db_bytes = storage_db_bytes;
        stats.storage_integrity_ok = storage_integrity_ok;
        var history_stats = st.HistoryStats{};
        if (self.storage) |storage| history_stats = storage.historyStats() catch st.HistoryStats{};
        stats.history_raw_rows = history_stats.raw_rows;
        stats.history_hourly_summaries = history_stats.hourly_summaries;
        stats.history_daily_summaries = history_stats.daily_summaries;
        stats.history_semantic_events = history_stats.semantic_events;
        stats.history_commands = history_stats.commands;
        stats.history_dirty_buckets = history_stats.dirty_buckets;
        stats.history_purge_runs = history_stats.purge_runs;
        stats.history_summary_rebuilds = history_stats.summary_rebuilds;
        stats.history_last_build_utc_ms = history_stats.last_build_utc_ms;
        stats.history_last_purge_utc_ms = history_stats.last_purge_utc_ms;
        stats.sim_stimulus_applied = self.sim_stimulus_applied;
        stats.sim_stimulus_errors = self.sim_stimulus_errors;
        stats.ble_stale_events = self.ble_stale_events;
        if (self.ble_host) |host| {
            const ble_stats = host.statsSnapshot();
            const ble_status = host.bleStatus();
            stats.ble_enabled = ble_status.enabled;
            stats.ble_reason = @tagName(ble_status.reason);
            stats.ble_bus_connects = ble_stats.bus_connects;
            stats.ble_bus_disconnects = ble_stats.bus_disconnects;
            stats.ble_bluez_restarts = ble_stats.bluez_restarts;
            stats.ble_resyncs = ble_stats.resyncs;
            stats.ble_reports_emitted = ble_stats.reports_emitted;
            stats.ble_reports_matched = ble_stats.reports_matched;
            stats.ble_duplicate_reports = ble_stats.duplicate_reports;
            stats.ble_freshness_events = ble_stats.freshness_events;
            stats.ble_stale_notifications_dropped = ble_stats.stale_notifications_dropped;
            stats.ble_connect_attempts = ble_stats.connect_attempts;
            stats.ble_connect_failures = ble_stats.connect_failures;
            stats.ble_disconnects = ble_stats.disconnects;
            stats.ble_gatt_reads = ble_stats.gatt_reads;
            stats.ble_gatt_subscribes = ble_stats.gatt_subscribes;
            stats.ble_gatt_writes = ble_stats.gatt_writes;
            stats.ble_gatt_unauthorized_writes = ble_stats.gatt_unauthorized_writes;
            stats.ble_callback_drops = ble_stats.callback_drops;
        }
        if (self.replication) |board| {
            const repl_stats = board.statsSnapshot();
            stats.repl_connected = board.isConnected();
            stats.repl_connections = repl_stats.connections;
            stats.repl_disconnects = repl_stats.disconnects;
            stats.repl_offline_transitions = repl_stats.offline_transitions;
            stats.repl_reconnect_attempts = repl_stats.reconnect_attempts;
            stats.repl_resyncs = repl_stats.resyncs;
            stats.repl_snapshots_sent = repl_stats.snapshots_sent;
            stats.repl_snapshot_parts = repl_stats.snapshot_parts;
            stats.repl_deltas_sent = repl_stats.deltas_sent;
            stats.repl_frames_in = repl_stats.frames_in;
            stats.repl_frames_out = repl_stats.frames_out;
            stats.repl_duplicates_dropped = repl_stats.duplicates_dropped;
            stats.repl_ring_evictions = repl_stats.ring_evictions;
            stats.repl_discarded_outbox = repl_stats.discarded_outbox;
            stats.repl_queue_full = repl_stats.queue_full;
            stats.repl_heartbeats_sent = repl_stats.heartbeats_sent;
            stats.repl_connection_replacements = repl_stats.connection_replacements;
        }
        if (self.ai_worker) |worker| {
            const inference = worker.inferencePtr();
            const ai_measurement = inference.measurement();
            const ai_status = inference.workerStatus();
            stats.ai_enabled_runtime = true;
            stats.ai_state = @tagName(ai_status.state);
            stats.ai_backend = @tagName(ai_measurement.backend);
            stats.ai_fallback = @tagName(ai_measurement.fallback);
            stats.ai_checks = worker.checks;
            stats.ai_restarts = worker.restarts;
            stats.ai_queue_capacity = ai_measurement.queue.capacity;
            stats.ai_queue_peak = ai_measurement.queue.peak;
            stats.ai_queue_admitted = ai_measurement.queue.admitted;
            stats.ai_queue_completed = ai_measurement.queue.completed;
            stats.ai_queue_failures = ai_measurement.queue.failures;
            stats.ai_queue_timeouts = ai_measurement.queue.timeouts;
            stats.ai_queue_busy_rejected = ai_measurement.queue.busy_rejected;
        }
        m.writeSummary(self.io, stats, self.io_service.probe()) catch |err| {
            self.logger.warn("measurement summary write failed: {s}", .{@errorName(err)});
        };
    }

    pub fn deinit(self: *Runtime) void {
        if (self.deinitialized) return;
        self.deinitialized = true;
        for (self.setup_sessions.items) |session| self.freeSetupSession(session);
        self.setup_sessions.deinit(self.allocator);
        if (self.server) |server| {
            server.deinit();
            self.allocator.destroy(server);
            self.server = null;
        }
        self.snapshot_tracker.deinit(self.allocator);
        if (self.replication) |board| {
            board.deinit();
            self.allocator.destroy(board);
            self.replication = null;
        }
        self.clearReplicationChallenges();
        self.replication_challenges.deinit(self.allocator);
        self.replication_synced_caps.deinit(self.allocator);
        self.replication_synced_devices.deinit(self.allocator);
        self.instance_preferences.deinit(self.allocator);
        if (self.rule_file) |*file| file.deinit();
        if (self.engine_initialized and self.storage != null) {
            self.pump() catch {};
            if (self.rule_engine_initialized) {
                self.rule_engine.refreshCommandOutcomes(&self.engine);
                self.tickRules();
                self.flushRuleDecisions();
            }
            self.finishObservations();
            if (self.observation_writes.len != 0) {
                self.logger.warn("shutdown with {d} uncommitted observations", .{self.observation_writes.len});
            }
        }
        self.cancellation.cancel();
        if (self.discovery_engine_initialized) {
            const status = self.discovery_engine.scanStatus();
            if (status.state == .active) {
                if (status.id) |scan_id| _ = self.discovery_engine.cancelScan(scan_id);
            }
            self.discovery_engine.deinit();
            self.discovery_engine_initialized = false;
            self.discovery_mdns.deinit();
            self.discovery_ssdp.deinit();
            if (self.discovery_announcements) |*announcements| announcements.deinit();
            self.discovery_announcements = null;
            if (self.discovery_backends.len != 0) {
                self.allocator.free(self.discovery_backends);
                self.discovery_backends = &.{};
            }
            if (self.discovery_index_initialized) {
                self.discovery_index.deinit();
                self.discovery_index_initialized = false;
            }
            if (self.discovery_interfaces.len != 0) {
                self.allocator.free(self.discovery_interfaces);
                self.discovery_interfaces = &.{};
            }
            if (self.discovery_integration_policies.len != 0) {
                self.allocator.free(self.discovery_integration_policies);
                self.discovery_integration_policies = &.{};
            }
        }
        for (self.drivers.items) |entry| {
            if (entry.initialized) {
                registry.deinitDriver(&entry.any);
                entry.initialized = false;
            }
            if (entry.settings_json.len != 0) self.allocator.free(entry.settings_json);
            self.allocator.destroy(entry);
        }
        self.drivers.deinit(self.allocator);
        self.deinitBle();
        if (self.rule_engine_initialized) {
            self.rule_engine.deinit();
            self.rule_engine_initialized = false;
        }
        for (self.pending_rule_decisions.items) |item| {
            if (item.action_results.len != 0) self.allocator.free(item.action_results);
        }
        self.pending_rule_decisions.deinit(self.allocator);
        self.rule_event_causes.deinit(self.allocator);
        if (self.engine_initialized) {
            self.engine.deinit();
            self.engine_initialized = false;
        }
        self.observation_dirty.deinit(self.allocator);
        self.observation_staged_revision.deinit(self.allocator);
        self.allocator.free(self.observation_writes.slots);
        self.replication_dirty_caps.deinit(self.allocator);
        self.replication_dirty_devices.deinit(self.allocator);
        self.replication_device_channels.deinit(self.allocator);
        self.last_persisted_revision.deinit(self.allocator);
        self.observation_seq.deinit(self.allocator);
        self.command_traces.deinit(self.allocator);
        if (self.ai_worker) |worker| {
            worker.deinit();
            self.ai_worker = null;
        }
        _ = self.trace.flush();
        self.trace.deinit();
        if (self.io_initialized) {
            self.io_service.deinit();
            self.io_initialized = false;
        }
        if (self.archive) |ar| {
            ar.deinit();
            self.allocator.destroy(ar);
            self.archive = null;
        }
        if (self.archive_spool_dir_owned.len != 0) self.allocator.free(self.archive_spool_dir_owned);
        if (self.archive_projection_dir_owned.len != 0) self.allocator.free(self.archive_projection_dir_owned);
        if (self.storage) |storage| {
            storage.deinit();
            self.storage = null;
        }
        if (self.simulator) |*sim| sim.deinit(self.allocator);
        self.simulator = null;
        if (self.transport_client) |*client| client.deinit();
        self.logger.redact_values = &.{};
        self.secret_store.deinit();
        if (self.redact_values.len != 0) {
            self.allocator.free(self.redact_values);
            self.redact_values = &.{};
        }
        if (self.epoch.len != 0) self.allocator.free(self.epoch);
        if (self.secrets_path.len != 0) self.allocator.free(self.secrets_path);
        {
            var iterator = self.ignored_identities.keyIterator();
            while (iterator.next()) |key| self.allocator.free(key.*);
            self.ignored_identities.deinit(self.allocator);
        }
        if (self.local_peers.len != 0) self.allocator.free(self.local_peers);
        if (self.remote_peers.len != 0) self.allocator.free(self.remote_peers);
        if (self.measure) |m| {
            m.deinit();
            self.measure = null;
        }
        self.allocator.destroy(self);
    }
};

fn testRuntime(env: *std.process.Environ.Map) !*Runtime {
    const allocator = std.testing.allocator;
    const runtime = try allocator.create(Runtime);
    runtime.* = .{
        .allocator = allocator,
        .io = std.testing.io,
        .environ_map = env,
        .options = .{ .simulator_enabled = true },
        .mono_start = std.Io.Timestamp.now(std.testing.io, .awake),
        .secret_store = SecretStore.init(allocator),
    };
    return runtime;
}

test "UniFi snapshots, live changes and availability require separate opt-ins without exposing vendor identifiers" {
    const testing = std.testing;
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    const rt = try testRuntime(&env);
    defer rt.deinit();
    rt.engine = core.Engine.init(testing.allocator, .{ .max_observations = 16 }, .{});
    rt.engine_initialized = true;
    const state = &rt.engine.state;
    const network = try state.ensureInstance("unifi_network", "vendor-gateway", "Gateway");
    const protect = try state.ensureInstance("unifi_protect", "vendor-nvr", "NVR");
    const hue = try state.ensureInstance("hue", "bridge", "Hue");
    const gateway = try state.ensureDevice(network, "device:aabbccddeeff", "aa:bb:cc:dd:ee:ff");
    const camera = try state.ensureDevice(protect, "vendor-camera", "vendor-camera");
    const empty = try state.ensureDevice(protect, "vendor-empty", "vendor-empty");
    const lamp = try state.ensureDevice(hue, "lamp", "Hall lamp");
    const rows = [_]struct { device: h.PublicId, kind: h.Kind, value: h.Value }{
        .{ .device = gateway, .kind = .device_status, .value = .{ .symbol = "online" } },
        .{ .device = gateway, .kind = .wan_status, .value = .{ .symbol = "up" } },
        .{ .device = gateway, .kind = .client_count, .value = .{ .integer = 9 } },
        .{ .device = gateway, .kind = .port_state, .value = .{ .symbol = "up" } },
        .{ .device = gateway, .kind = .link_speed, .value = .{ .integer = 1000 } },
        .{ .device = gateway, .kind = .event, .value = .{ .trigger = {} } },
        .{ .device = camera, .kind = .device_status, .value = .{ .symbol = "online" } },
        .{ .device = camera, .kind = .recording_state, .value = .{ .symbol = "recording" } },
        .{ .device = camera, .kind = .motion, .value = .{ .boolean = true } },
        .{ .device = camera, .kind = .event, .value = .{ .trigger = {} } },
        .{ .device = lamp, .kind = .motion, .value = .{ .boolean = false } },
        .{ .device = lamp, .kind = .power, .value = .{ .boolean = true } },
    };
    for (rows) |row| {
        const id = try state.ensureCapability(row.device, .{
            .external_device = state.deviceById(row.device).?.external_id,
            .endpoint = "main",
            .kind = row.kind,
        }, h.descriptor(row.kind));
        _ = try rt.engine.observe(id, row.value, .confirmed, 100, .driver);
    }
    try rt.reserveTracking(rows.len, state.devices.items.len);
    try rt.pump();
    try rt.initReplication(null);
    const board = rt.replication.?;
    _ = try board.connect("owner");
    try testing.expectEqual(@as(usize, 1), board.state.devices.items.len);
    try testing.expectEqualStrings("Hall lamp", board.state.devices.items[0].name);
    try testing.expectEqual(@as(usize, 2), board.state.descriptors.items.len);
    try testing.expectEqual(@as(usize, 2), board.state.observations.items.len);
    for (board.state.descriptors.items) |descriptor| {
        try testing.expect(decodePublicId(descriptor.device_id).?.eql(lamp));
    }
    var saw_lamp = false;
    while (board.takeOutbound()) |wire| {
        defer testing.allocator.free(wire);
        saw_lamp = saw_lamp or std.mem.find(u8, wire, "Hall lamp") != null;
        for ([_]h.PublicId{ gateway, camera, empty }) |id| {
            var buf: [32]u8 = undefined;
            try testing.expect(std.mem.find(u8, wire, encodePublicId(id, &buf)) == null);
        }
    }
    try testing.expect(saw_lamp);
    for (state.capabilities.items, rows) |capability, row| {
        if (row.device.eql(lamp)) continue;
        _ = try rt.engine.observe(capability.id, row.value, .confirmed, 200, .driver);
    }
    for ([_]h.PublicId{ gateway, camera, empty }) |id| {
        const device = state.deviceById(id).?;
        device.reachability = .@"unreachable";
        rt.replication_dirty_devices.mark(device.handle.index);
    }
    try rt.pump();
    rt.syncReplication();
    try testing.expectEqual(@as(u64, 0), board.currentRevision());
    try testing.expect(board.ring.items.len == 0 and board.outbox.items.len == 0);

    try board.setChannel(.network_identifiers, true);
    rt.syncReplication();
    try testing.expectEqual(@as(usize, 2), board.state.devices.items.len);
    try testing.expectEqual(@as(usize, 8), board.state.observations.items.len);
    for (board.state.observations.items) |observation| {
        const device_id = decodePublicId(observation.device_id).?;
        if (device_id.eql(lamp)) continue;
        try testing.expect(device_id.eql(gateway));
        try testing.expectEqual(@as(u64, 200), observation.observed_utc_ms);
    }
    try board.setChannel(.occupancy, true);
    rt.syncReplication();
    try testing.expectEqual(rows.len, board.state.observations.items.len);
    try testing.expectEqual(@as(usize, 4), board.state.devices.items.len);
    var saw_camera = false;
    while (board.takeOutbound()) |wire| {
        defer testing.allocator.free(wire);
        saw_camera = saw_camera or std.mem.find(u8, wire, "recording_state") != null;
        for ([_][]const u8{ "aa:bb:cc:dd:ee:ff", "aabbccddeeff", "vendor-" }) |identifier| {
            try testing.expect(std.mem.find(u8, wire, identifier) == null);
        }
    }
    try testing.expect(saw_camera);
}

test "manual UniFi setup only sends the submitted pinned read-only identity probe" {
    const testing = std.testing;
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    const rt = try testRuntime(&env);
    defer rt.deinit();
    try rt.initDiscovery();
    const Recorder = struct {
        calls: usize = 0,
        wrong_peer: bool = false,
        status: u16 = 200,

        fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.calls += 1;
            response.* = .{
                .status = self.status,
                .body = "{}",
                .verified_peer_id = if (self.wrong_peer) "other" else request.tls_peer.?.external_id,
            };
        }
    };
    var recorder = Recorder{};
    rt.transport = .{ .ptr = &recorder, .send_fn = Recorder.send };
    const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const other_pin = "f" ++ pin[1..];
    const key_header = h.TransportRequest.Header{ .name = "X-API-KEY", .value = "test-key" };
    const accept = h.TransportRequest.Header{ .name = "Accept", .value = "application/json" };
    var response: h.TransportResponse = .{ .status = 0, .body = "" };
    var session = SetupSession{ .id = &.{}, .driver_index = 0, .integration = &.{}, .candidate_id = &.{}, .identity = &.{} };
    var host = SetupFlowHost{ .runtime = rt, .session = &session };
    const transport = h.Transport{ .ptr = &host, .send_fn = SetupFlowHost.send };
    for ([_][]const u8{ "unifi_network", "unifi_protect" }) |integration| {
        session.integration = @constCast(integration);
        const network = std.mem.eql(u8, integration, "unifi_network");
        const port: u16 = if (network) 443 else 8443;
        const endpoint: []const u8 = if (network) "gateway.local" else "192.168.1.23";
        var fields = [_]h.FieldValue{
            .{ .id = "host", .value = .{ .host = endpoint } },
            .{ .id = "port", .value = .{ .text = if (network) "" else "8443" } },
            .{ .id = "api_key", .value = .{ .secret = key_header.value } },
            .{ .id = "certificate_sha256", .value = .{ .text = "01:23456789ABCDEF 0123456789ABCDEF 0123456789ABCDEF 0123456789ABCDEF" } },
        };
        const valid = h.TransportRequest{
            .key = if (network) "GET /proxy/network/api/s/default/stat/device" else "GET /proxy/protect/api/bootstrap",
            .headers = &.{ key_header, accept },
            .tls_peer = .{ .endpoint = endpoint, .port = port, .external_id = "sha256:" ++ pin, .certificate_sha256 = pin },
        };
        host.probe = UniFiProbe.fromFields(&fields, null);
        recorder = .{};
        var bad = valid;
        bad.tls_peer.?.certificate_sha256 = null;
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad.tls_peer.?.certificate_sha256 = other_pin;
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad.tls_peer.?.external_id = "sha256:" ++ other_pin;
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad = valid;
        bad.tls_peer.?.external_id = "vendor-controller";
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad = valid;
        bad.tls_peer.?.endpoint = "other.local";
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad = valid;
        bad.tls_peer.?.port = if (network) 8443 else 443;
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad = valid;
        bad.http_peer = .{ .endpoint = endpoint, .port = 80 };
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad.tls_peer = null;
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad = valid;
        bad.body = "{}";
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad = valid;
        bad.key = "POST /proxy/protect/api/bootstrap";
        try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        bad = valid;
        for ([_][]const h.TransportRequest.Header{
            &.{accept},
            &.{ key_header, key_header },
            &.{ key_header, .{ .name = "Authorization", .value = "secret" } },
            &.{.{ .name = "X-API-KEY", .value = "other-key" }},
            &.{ key_header, .{ .name = "Accept", .value = "application/json\r\nX: injected" } },
        }) |headers| {
            bad.headers = headers;
            try testing.expectError(error.Unauthorized, transport.send(bad, &response));
        }
        bad = valid;
        for ([_][]const u8{ "8.8.8.8", "localhost", "example.com", "169.254.169.254", "fd00:ec2::254", "fe80::1%eth0" }) |blocked| {
            fields[0].value.host = blocked;
            host.probe = UniFiProbe.fromFields(&fields, null);
            bad.tls_peer.?.endpoint = blocked;
            try testing.expectError(error.InvalidConfig, transport.send(bad, &response));
        }
        fields[0].value.host = endpoint;
        fields[1].value.text = "8080";
        host.probe = UniFiProbe.fromFields(&fields, null);
        bad = valid;
        bad.tls_peer.?.port = 8080;
        try testing.expectError(error.InvalidConfig, transport.send(bad, &response));
        try testing.expectEqual(@as(usize, 0), recorder.calls);

        fields[1].value.text = if (network) "" else "8443";
        host.probe = UniFiProbe.fromFields(&fields, null);
        var completion = h.Step.Completion{
            .token = @splat(1),
            .external_id = "vendor-controller",
            .endpoint = endpoint,
            .port = port,
            .settings_json = "{\"certificate_sha256\":\"" ++ pin ++ "\"}",
            .secret_key = "api_key",
            .secret_value = key_header.value,
        };
        var scratch = std.heap.ArenaAllocator.init(testing.allocator);
        defer scratch.deinit();
        try testing.expect(!host.probe.?.matchesCompletion(scratch.allocator(), completion));
        try transport.send(valid, &response);
        try testing.expectEqual(@as(usize, 1), recorder.calls);
        try testing.expect(host.probe.?.matchesCompletion(scratch.allocator(), completion));
        completion.external_id = "sha256:" ++ pin;
        try testing.expect(!host.probe.?.matchesCompletion(scratch.allocator(), completion));
        completion.external_id = "vendor-controller";
        recorder.status = 401;
        try transport.send(valid, &response);
        try testing.expect(!host.probe.?.matchesCompletion(scratch.allocator(), completion));
        recorder.wrong_peer = true;
        try testing.expectError(error.Unauthorized, transport.send(valid, &response));
    }

    // A pin cannot replace the discovered bridge's CN or reviewed address.
    recorder = .{};
    session.integration = @constCast("hue");
    session.identity = @constCast("bridge-01");
    session.advertisement = .{
        .transport = .mdns,
        .interface = rt.discovery_interfaces[0].name,
        .addresses = &.{"192.168.1.24"},
        .port = 443,
        .expires_mono_ms = std.math.maxInt(u64),
    };
    var hue = h.TransportRequest{
        .key = "GET /api/config",
        .tls_peer = .{ .endpoint = "192.168.1.24", .port = 443, .external_id = "BRIDGE-01" },
    };
    try transport.send(hue, &response);
    hue.tls_peer.?.certificate_sha256 = pin;
    try testing.expectError(error.Unauthorized, transport.send(hue, &response));
    hue.tls_peer.?.certificate_sha256 = null;
    hue.tls_peer.?.external_id = "bridge-02";
    try testing.expectError(error.Unauthorized, transport.send(hue, &response));
    hue.tls_peer.?.external_id = "bridge-01";
    hue.tls_peer.?.endpoint = "192.168.1.25";
    try testing.expectError(error.Unauthorized, transport.send(hue, &response));
    try testing.expectEqual(@as(usize, 1), recorder.calls);
}

var shutdown_requested = std.atomic.Value(bool).init(false);

fn handleSignal(_: std.posix.SIG) callconv(.c) void {
    shutdown_requested.store(true, .release);
}

pub fn explainDatabase(allocator: std.mem.Allocator, db_path: []const u8, filter: ExplainFilter) ![]u8 {
    return rule_runtime.explainDatabase(allocator, db_path, filter);
}

fn printHelp(io: std.Io) !void {
    const text =
        \\Usage: homed [options]
        \\
        \\Home controller daemon. Options (CLI overrides environment):
        \\  --socket-dir PATH             Unix socket directory (default /run/homed, env HOME_SOCKET_DIR)
        \\  --transport-socket PATH       Device HTTP Unix socket (env HOME_TRANSPORT_SOCKET,
        \\                                default /run/home-http-transport/transport.sock; ignored by simulator)
        \\  --db PATH                     SQLite database path (default homed.db, env HOME_DB)
        \\  --config PATH                 JSON array of integration instances (env HOME_CONFIG)
        \\  --secrets PATH                Scoped secret file, mode 0600 (env HOME_SECRETS, default <db>.secrets)
        \\  --local-peer-uid N            Additional allowed local.sock UID (repeatable)
        \\  --remote-peer-uid N           Additional allowed remote.sock UID (repeatable)
        \\  --simulator                   Enable deterministic in-process simulator transport
        \\  --simulator-state PATH        Simulator state file (enables simulator; env HOME_SIMULATOR=1, HOME_SIMULATOR_STATE)
        \\  --discovery-announcements PATH
        \\                                Simulation only: JSON mDNS announcement file read on scans and when changed
        \\                                (env HOME_DISCOVERY_ANNOUNCEMENTS)
        \\  --interface NAME              Discovery interface (repeatable, default eth0; env HOME_INTERFACES comma-separated)
        \\  --ble-adapter NAME            BLE adapter ID to scan/enroll (repeatable, default hci0; env HOME_BLE_ADAPTERS)
        \\  --ble-scan-transport VALUE    BlueZ discovery transport (default le; env HOME_BLE_SCAN_TRANSPORT)
        \\  --ble-passive-scan            Request passive-only scanning (env HOME_BLE_PASSIVE_SCAN=1)
        \\  --simulate-bluez PATH         Simulation only: file-driven BlueZ fixture/control JSON (env HOME_SIMULATE_BLUEZ)
        \\  --refresh-ms N                Scheduled refresh interval in milliseconds (default 5000, env HOME_REFRESH_MS)
        \\  --reconcile-ms N              Inventory reconcile interval in milliseconds (default 900000 = 15 min, env HOME_RECONCILE_MS)
        \\  --rules PATH                  JSON rule document(s) or {rules,scenes,overrides} config (env HOME_RULES)
        \\  --sim-clock PATH              Simulation only: JSON {"mono_ms":N,"utc_ms":N} clock file (env HOME_SIM_CLOCK)
        \\  --sim-stimulus PATH           Simulation only: JSON {"seq":N,"ops":[{"capability":"motion-1"|...}]} (env HOME_SIM_STIMULUS)
        \\  --history-summary-ms N        History summary build interval, 0 disables (default 3600000, env HOME_HISTORY_SUMMARY_MS)
        \\  --history-purge-ms N          History purge interval, 0 disables (default 86400000, env HOME_HISTORY_PURGE_MS)
        \\  --archive-hub-endpoint HOST  Unsupported: no verified production TLS transport in this build
        \\  --remote-origin URL           Expected remote WebAuthn origin for local enrollment (env HOME_REMOTE_ORIGIN)
        \\  --remote-rp-id HOST           Expected remote WebAuthn RP ID for local enrollment (env HOME_REMOTE_RP_ID)
        \\  --measure PATH                Opt-in measurement JSONL output (env HOME_MEASURE)
        \\  --io-backend auto|fallback    Shared Zig I/O backend preference (default auto; env HOME_IO_BACKEND)
        \\  --help                        Show this help
        \\
        \\Chat locally with LFM3-Omni without starting the daemon:
        \\  homed agent [options]         See homed agent --help for options
        \\
        \\Explain stored rule decisions and resulting actions:
        \\  homed explain --db PATH [--rule ID] [--correlation ID] [--event ID]
        \\
        \\The rules file accepts one rule object, an array of rule objects, or a wrapper:
        \\  {"rules":[...],"scenes":[{"id":"evening","steps":[{"cap":"lamp-1","set":true}]}],
        \\   "overrides":[{"id":"manual-1","capability":"lamp-1","owner":"owner-1","expires_utc_ms":null}]}
        \\Rule capability references resolve live capabilities by endpoint name (unique endpoints, or the
        \\power capability of a light), endpoint:kind, or external_device:endpoint:kind. Rules, timers and
        \\overrides persist in SQLite; timers restore with UTC deadlines and skip missed physical actions.
        \\
        \\The simulated clock file used with --sim-clock is read each tick and controls mono_ms and utc_ms.
        \\The stimulus file used with --sim-stimulus is applied once per content change; each op may set
        \\a capability value and/or quality (unknown, restored, confirmed, estimated, assumed, stale,
        \\unavailable) using capability name and optional kind. For example:
        \\  {"seq":1,"ops":[{"capability":"motion-1","kind":"motion","quality":"stale"}]}
        \\
        \\Config JSON is an array of objects:
        \\  [{"integration":"sample","external_id":"sample-1","endpoint":"127.0.0.1","port":8080,
        \\    "secret_scope":"sample","secret_key":"token","settings":{"...":true}}]
        \\
        \\Configured secret references are resolved from HOME_SECRET_<SCOPE>_<KEY>
        \\(uppercase, non-alphanumeric characters become '_') or the scoped secret file and are never logged.
        \\The simulator transport supports GET state, SET power, SET brightness and poll for the sample
        \\protocol plus GET /clip/v2/resource, GET /eventstream/clip/v2 and PUT /clip/v2/resource/light/{id}
        \\for Hue CLIP v2 resources, persists values and the write counter in HOME_SIMULATOR_STATE, and
        \\performs no network I/O. The simulator state JSON may include:
        \\  {"hue":{"bridge_name":"...","lights":[{"id":"light-1","device_id":"dev-hue-color-1",
        \\    "name":"Lamp","on":true,"brightness":72,"mirek":350,"xy":[0.4573,0.41]}],
        \\    "sensors":[{"kind":"motion","id":"motion-1","device_id":"dev-hue-motion-1",
        \\    "name":"Sensor","motion":true,"motion_valid":true}]}}
        \\Sensor kinds: motion, light_level, temperature, device_power, button. Optional *_valid flags
        \\(motion_valid, light_level_valid, temperature_valid) mark a sensor reading invalid for staleness
        \\tests. Editing the state file adds or changes resources; the event stream reports new resources
        \\as add events and changed resource values as update events for motion, illuminance, buttons and
        \\lights; the reconcile timer also enumerates.
        \\
        \\The same --simulator-state file may contain deterministic "somfy" and "daikin" sections for the
        \\Stage 4 integrations. The Somfy section simulates a TaHoma developer-mode gateway: gateway
        \\identity/model/developer mode, an expected developer token, configurable feedback-capable and RTS
        \\no-feedback covers, event-listener registration/renewal/expiry, queued state-update events,
        \\write/command/fetch/rate-violation counters and injectable faults. RTS commands are accepted but
        \\never produce a confirmed position without gateway feedback. The Daikin section simulates a
        \\reversible unit with model/firmware/controller/outdoor-group metadata, target bounds, measured
        \\temperature, active heating, lockout/protective state, combined local set_control_info writes that
        \\preserve unrelated fields, separate ONECTA cloud endpoints, group members for multi-split conflict
        \\checks, write counters and injectable faults. Fault entries use
        \\{"operation":"set_control","kind":"timeout_after_write","skip":0,"remaining":1}; kinds include
        \\timeout, offline, transport, status, timeout_after_write and status_after_write. A timeout after a
        \\possible write is reported uncertain and is never replayed. Cloud-only Daikin models require an
        \\explicit local consent and are reported as Internet-dependent. Discovery permits Somfy TaHoma
        \\ports 443 and 8443.
        \\
        \\The discovery announcements file used with --discovery-announcements is JSON:
        \\  {"interface":"eth0","announcements":[{"transport":"mdns","service_type":"_hue._tcp.local.",
        \\    "instance_name":"Hue bridge","addresses":["192.0.2.10"],"port":443,
        \\    "attributes":"bridgeid=001788fffe123456;modelid=BSB002","ttl_ms":120000}]}
        \\Duplicate entries are injected repeatedly to exercise deduplication; changing the advertised address
        \\and triggering rediscovery exercises identity-checked locator updates.
        \\
        \\BLE uses the BlueZ system bus by default and disables only BLE with a reported reason when the adapter
        \\is absent, blocked or unauthorized. --simulate-bluez reads a JSON control file:
        \\  {"version":1,"adapter":{"id":"hci0","present":true,"powered":true,"blocked":false},
        \\   "restart_seq":0,"notify_seq":0,"revoke_permissions":false,
        \\   "devices":[{"address":"AA:BB:CC:DD:EE:01","name":"Battery Sensor",
        \\     "service_uuids":["0000180f-0000-1000-8000-00805f9b34fb"],
        \\     "manufacturer_data":[{"company_id":4660,"data":[66,84,1,78]}],
        \\     "battery_level":87,"flags":["read","notify"]}]}
        \\Editing advertisement fields emits Device1 updates; battery_level changes notify or update reads;
        \\restart_seq restarts BlueZ and rebuilds object paths; notify_seq emits battery notifications
        \\(notify_level overrides the byte); adapter present/blocked/powered changes disable and recover BLE.
        \\
    ;
    try std.Io.File.stdout().writeStreamingAll(io, text);
}

fn envBool(map: *std.process.Environ.Map, name: []const u8) bool {
    const value = map.get(name) orelse return false;
    return std.mem.eql(u8, value, "1") or std.mem.eql(u8, value, "true");
}

fn parseHex16(text: []const u8) ![16]u8 {
    if (text.len != 32) return error.InvalidConfig;
    var out: [16]u8 = undefined;
    for (&out, 0..) |*byte, index| {
        byte.* = std.fmt.parseInt(u8, text[index * 2 ..][0..2], 16) catch return error.InvalidConfig;
    }
    return out;
}

fn validateArchiveEndpoint(io: std.Io, endpoint: ?[]const u8) !void {
    if (endpoint == null) return;
    try std.Io.File.stderr().writeStreamingAll(io, "InvalidConfig: --archive-hub-endpoint requires a verified TLS transport, unavailable in this build\n");
    return error.InvalidConfig;
}

pub fn parseCli(allocator: std.mem.Allocator, init: std.process.Init, options: *Options) !ParseOutcome {
    var socket_dir: []const u8 = init.environ_map.get("HOME_SOCKET_DIR") orelse ipc.default_socket_dir;
    var transport_socket: ?[]const u8 = null;
    var db_path: []const u8 = init.environ_map.get("HOME_DB") orelse "homed.db";
    var config_path: ?[]const u8 = init.environ_map.get("HOME_CONFIG");
    var discovery_announcements_path: ?[]const u8 = init.environ_map.get("HOME_DISCOVERY_ANNOUNCEMENTS");
    var secret_store_path: ?[]const u8 = init.environ_map.get("HOME_SECRETS");
    var rules_path: ?[]const u8 = init.environ_map.get("HOME_RULES");
    var sim_clock_path: ?[]const u8 = init.environ_map.get("HOME_SIM_CLOCK");
    var sim_stimulus_path: ?[]const u8 = init.environ_map.get("HOME_SIM_STIMULUS");
    var measure_path: ?[]const u8 = init.environ_map.get("HOME_MEASURE");
    var io_backend: h.io.BackendPreference = .auto;
    if (init.environ_map.get("HOME_IO_BACKEND")) |value| {
        if (std.mem.eql(u8, value, "auto")) {
            io_backend = .auto;
        } else if (std.mem.eql(u8, value, "fallback")) {
            io_backend = .fallback;
        } else {
            return error.InvalidConfig;
        }
    }
    var remote_origin: ?[]const u8 = init.environ_map.get("HOME_REMOTE_ORIGIN");
    var remote_rp_id: ?[]const u8 = init.environ_map.get("HOME_REMOTE_RP_ID");
    var simulator_enabled: bool = if (init.environ_map.get("HOME_SIMULATOR")) |value|
        std.mem.eql(u8, value, "1")
    else
        false;
    var simulator_state_path: ?[]const u8 = init.environ_map.get("HOME_SIMULATOR_STATE");
    var simulate_bluez_path: ?[]const u8 = init.environ_map.get("HOME_SIMULATE_BLUEZ");
    var ble_scan_transport: []const u8 = init.environ_map.get("HOME_BLE_SCAN_TRANSPORT") orelse "le";
    var ble_passive_scan: bool = if (init.environ_map.get("HOME_BLE_PASSIVE_SCAN")) |value|
        std.mem.eql(u8, value, "1") or std.mem.eql(u8, value, "true")
    else
        false;
    var refresh_interval_ms: u64 = 5_000;
    if (init.environ_map.get("HOME_REFRESH_MS")) |value| {
        refresh_interval_ms = std.fmt.parseInt(u64, value, 10) catch return error.InvalidConfig;
    }
    var reconcile_interval_ms: u64 = default_reconcile_interval_ms;
    if (init.environ_map.get("HOME_RECONCILE_MS")) |value| {
        reconcile_interval_ms = std.fmt.parseInt(u64, value, 10) catch return error.InvalidConfig;
    }
    var history_summary_interval_ms: u64 = default_history_summary_interval_ms;
    if (init.environ_map.get("HOME_HISTORY_SUMMARY_MS")) |value| {
        history_summary_interval_ms = std.fmt.parseInt(u64, value, 10) catch return error.InvalidConfig;
    }
    var history_purge_interval_ms: u64 = default_history_purge_interval_ms;
    if (init.environ_map.get("HOME_HISTORY_PURGE_MS")) |value| {
        history_purge_interval_ms = std.fmt.parseInt(u64, value, 10) catch return error.InvalidConfig;
    }
    // Stage 6 cold archive (environment defaults; CLI flags override). Local
    // sealing is opt-in; remote export, Dataset projection and the operations
    // dataset are all OFF by default.
    var archive_spool_dir: ?[]const u8 = init.environ_map.get("HOME_ARCHIVE_SPOOL_DIR");
    var archive_projection_dir: ?[]const u8 = init.environ_map.get("HOME_ARCHIVE_PROJECTION_DIR");
    var archive_bucket: ?[]const u8 = init.environ_map.get("HOME_ARCHIVE_BUCKET");
    var archive_sim_endpoint: ?[]const u8 = init.environ_map.get("HOME_ARCHIVE_SIM_ENDPOINT");
    var archive_hub_endpoint: ?[]const u8 = init.environ_map.get("HOME_ARCHIVE_HUB_ENDPOINT");
    var archive_tls_ca_path: ?[]const u8 = init.environ_map.get("HOME_ARCHIVE_TLS_CA");
    var archive_token_ref: []const u8 = init.environ_map.get("HOME_ARCHIVE_TOKEN_REF") orelse "HOME_ARCHIVE_TOKEN";
    const archive_token_next_ref: []const u8 = init.environ_map.get("HOME_ARCHIVE_TOKEN_NEXT_REF") orelse "HOME_ARCHIVE_TOKEN_NEXT";
    var archive_device_credential_ref: ?[]const u8 = init.environ_map.get("HOME_ARCHIVE_DEVICE_CREDENTIAL_REF");
    var archive_quota_capacity_bytes: u64 = 0;
    if (init.environ_map.get("HOME_ARCHIVE_QUOTA_CAPACITY_BYTES")) |value| {
        archive_quota_capacity_bytes = std.fmt.parseInt(u64, value, 10) catch return error.InvalidConfig;
    }
    var archive_quota_reserved_db_bytes: u64 = 0;
    if (init.environ_map.get("HOME_ARCHIVE_RESERVED_DB_BYTES")) |value| {
        archive_quota_reserved_db_bytes = std.fmt.parseInt(u64, value, 10) catch return error.InvalidConfig;
    }
    var archive_quota_warn_bytes: u64 = 0;
    if (init.environ_map.get("HOME_ARCHIVE_QUOTA_WARN_BYTES")) |value| {
        archive_quota_warn_bytes = std.fmt.parseInt(u64, value, 10) catch return error.InvalidConfig;
    }
    var archive_dataset_repo: ?[]const u8 = init.environ_map.get("HOME_ARCHIVE_DATASET_REPO");
    var archive_dataset_config_name: []const u8 = init.environ_map.get("HOME_ARCHIVE_DATASET_CONFIG") orelse "";
    var archive_dataset_stream: []const u8 = init.environ_map.get("HOME_ARCHIVE_DATASET_STREAM") orelse "semantic_events";
    var archive_sim_dataset_eligible: bool = envBool(init.environ_map, "HOME_ARCHIVE_SIM_DATASET_ELIGIBLE");
    var archive_ops_enabled: bool = envBool(init.environ_map, "HOME_ARCHIVE_OPS_DATASET");
    var archive_ops_repo: []const u8 = init.environ_map.get("HOME_ARCHIVE_OPS_REPO") orelse "";
    var archive_ops_sampled: bool = envBool(init.environ_map, "HOME_ARCHIVE_OPS_SAMPLED");
    var archive_ops_export_salt: ?[16]u8 = null;
    if (init.environ_map.get("HOME_ARCHIVE_OPS_SALT")) |value| {
        archive_ops_export_salt = try parseHex16(value);
    }
    var archive_allow_sensitive: bool = envBool(init.environ_map, "HOME_ARCHIVE_ALLOW_SENSITIVE");
    var archive_seal_interval_ms: u64 = default_archive_seal_interval_ms;
    if (init.environ_map.get("HOME_ARCHIVE_SEAL_MS")) |value| {
        archive_seal_interval_ms = std.fmt.parseInt(u64, value, 10) catch return error.InvalidConfig;
    }
    var archive_upload_interval_ms: u64 = default_archive_upload_interval_ms;
    if (init.environ_map.get("HOME_ARCHIVE_UPLOAD_MS")) |value| {
        archive_upload_interval_ms = std.fmt.parseInt(u64, value, 10) catch return error.InvalidConfig;
    }
    // Stage 6 local inference: loopback-only and disabled by default.
    var ai_endpoint: ?[]const u8 = init.environ_map.get("HOME_AI_ENDPOINT");
    var ai_model: []const u8 = init.environ_map.get("HOME_AI_MODEL") orelse "qwen/qwen3.5-4b";
    var ai_sim_fake: bool = envBool(init.environ_map, "HOME_AI_SIM_FAKE");
    var ai_request_timeout_ms: u32 = 10_000;
    if (init.environ_map.get("HOME_AI_REQUEST_TIMEOUT_MS")) |value| {
        ai_request_timeout_ms = std.fmt.parseInt(u32, value, 10) catch return error.InvalidConfig;
    }
    var ai_max_queue: u16 = 4;
    if (init.environ_map.get("HOME_AI_MAX_QUEUE")) |value| {
        ai_max_queue = std.fmt.parseInt(u16, value, 10) catch return error.InvalidConfig;
    }
    var interfaces = std.ArrayList([]const u8).empty;
    errdefer {
        for (interfaces.items) |name| allocator.free(name);
        interfaces.deinit(allocator);
    }
    if (init.environ_map.get("HOME_INTERFACES")) |value| {
        var parts = std.mem.splitScalar(u8, value, ',');
        while (parts.next()) |raw| {
            const name = std.mem.trim(u8, raw, " \t");
            if (name.len == 0) continue;
            const copy = allocator.dupe(u8, name) catch return error.OutOfMemory;
            interfaces.append(allocator, copy) catch {
                allocator.free(copy);
                return error.OutOfMemory;
            };
        }
    }
    var ble_adapters = std.ArrayList([]const u8).empty;
    errdefer {
        for (ble_adapters.items) |name| allocator.free(name);
        ble_adapters.deinit(allocator);
    }
    if (init.environ_map.get("HOME_BLE_ADAPTERS")) |value| {
        var parts = std.mem.splitScalar(u8, value, ',');
        while (parts.next()) |raw| {
            const name = std.mem.trim(u8, raw, " \t");
            if (name.len == 0) continue;
            const copy = allocator.dupe(u8, name) catch return error.OutOfMemory;
            ble_adapters.append(allocator, copy) catch {
                allocator.free(copy);
                return error.OutOfMemory;
            };
        }
    }
    var local_uids = std.ArrayList(u32).empty;
    errdefer local_uids.deinit(allocator);
    var remote_uids = std.ArrayList(u32).empty;
    errdefer remote_uids.deinit(allocator);

    var arg_list = std.ArrayList([]const u8).empty;
    defer arg_list.deinit(allocator);
    var arg_iterator = init.minimal.args.iterate();
    _ = arg_iterator.next();
    while (arg_iterator.next()) |arg| {
        try arg_list.append(allocator, arg);
    }

    if (arg_list.items.len != 0 and std.mem.eql(u8, arg_list.items[0], "explain")) {
        var rule_filter: ?[]const u8 = null;
        var correlation_filter: ?[]const u8 = null;
        var event_filter: ?i64 = null;
        var index: usize = 1;
        while (index < arg_list.items.len) {
            const arg = arg_list.items[index];
            index += 1;
            if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) return .help;
            if (std.mem.eql(u8, arg, "--db")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                db_path = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--rule")) {
                if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
                rule_filter = try allocator.dupe(u8, arg_list.items[index]);
                index += 1;
            } else if (std.mem.eql(u8, arg, "--correlation")) {
                if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
                correlation_filter = try allocator.dupe(u8, arg_list.items[index]);
                index += 1;
            } else if (std.mem.eql(u8, arg, "--event")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                const value = std.fmt.parseInt(i64, arg_list.items[index], 10) catch return error.InvalidConfig;
                if (value <= 0) return error.InvalidConfig;
                event_filter = value;
                index += 1;
            } else {
                return error.InvalidConfig;
            }
        }
        if (db_path.len == 0) return error.InvalidConfig;
        options.* = .{
            .db_path = try allocator.dupe(u8, db_path),
            .explain = .{
                .rule_id = rule_filter,
                .correlation_id = correlation_filter,
                .event_id = event_filter,
            },
        };
        return .explain;
    }

    if (arg_list.items.len != 0 and std.mem.eql(u8, arg_list.items[0], "ai")) {
        if (arg_list.items.len < 2) return error.InvalidConfig;
        const action = std.meta.stringToEnum(AiAction, arg_list.items[1]) orelse return error.InvalidConfig;
        var sub = AiSubcommand{
            .action = action,
            .db_path = init.environ_map.get("HOME_DB") orelse "homed.db",
            .endpoint = init.environ_map.get("HOME_AI_ENDPOINT"),
            .model_id = init.environ_map.get("HOME_AI_MODEL") orelse runtime_ai.default_model_id,
            .sim_fake = envBool(init.environ_map, "HOME_AI_SIM_FAKE"),
        };
        var index: usize = 2;
        while (index < arg_list.items.len) {
            const arg = arg_list.items[index];
            index += 1;
            if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) return .help;
            if (std.mem.eql(u8, arg, "--db")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                sub.db_path = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--rule")) {
                if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
                sub.rule_id = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--correlation")) {
                if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
                sub.correlation_id = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--event")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                sub.event_id = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
                index += 1;
            } else if (std.mem.eql(u8, arg, "--input")) {
                if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
                sub.input_path = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--ai-endpoint")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                sub.endpoint = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--ai-model")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                sub.model_id = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--ai-sim-fake")) {
                sub.sim_fake = true;
            } else {
                return error.InvalidConfig;
            }
        }
        switch (action) {
            .explain => {
                if (sub.rule_id == null and sub.correlation_id == null and sub.event_id == null) {
                    return error.InvalidConfig;
                }
            },
            .propose, .draft_rule => {
                if (sub.input_path == null) return error.InvalidConfig;
            },
            .status => {},
        }
        options.* = .{ .ai_subcommand = sub };
        return .ai;
    }

    if (arg_list.items.len != 0 and std.mem.eql(u8, arg_list.items[0], "archive")) {
        if (arg_list.items.len < 2) return error.InvalidConfig;
        if (!std.mem.eql(u8, arg_list.items[1], "delete")) return error.InvalidConfig;
        var del = ArchiveDelete{
            .path = "",
            .owner = "",
            .reason = "",
            .bucket = "",
            .sim_endpoint = init.environ_map.get("HOME_ARCHIVE_SIM_ENDPOINT"),
            .hub_endpoint = init.environ_map.get("HOME_ARCHIVE_HUB_ENDPOINT"),
            .tls_ca_path = init.environ_map.get("HOME_ARCHIVE_TLS_CA"),
            .token_ref = init.environ_map.get("HOME_ARCHIVE_TOKEN_REF") orelse "HOME_ARCHIVE_TOKEN",
        };
        var index: usize = 2;
        while (index < arg_list.items.len) {
            const arg = arg_list.items[index];
            index += 1;
            if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) return .help;
            if (std.mem.eql(u8, arg, "--path")) {
                if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
                del.path = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--owner")) {
                if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
                del.owner = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--reason")) {
                if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
                del.reason = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--bucket")) {
                if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
                del.bucket = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--sim-endpoint")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                del.sim_endpoint = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--hub-endpoint")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                del.hub_endpoint = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--tls-ca")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                del.tls_ca_path = arg_list.items[index];
                index += 1;
            } else if (std.mem.eql(u8, arg, "--token-ref")) {
                if (index >= arg_list.items.len) return error.InvalidConfig;
                del.token_ref = arg_list.items[index];
                index += 1;
            } else {
                return error.InvalidConfig;
            }
        }
        if (del.path.len == 0 or del.owner.len == 0 or del.reason.len == 0 or del.bucket.len == 0) {
            return error.InvalidConfig;
        }
        try validateArchiveEndpoint(init.io, del.hub_endpoint);
        options.* = .{ .archive_delete = del };
        return .archive_delete;
    }

    var index: usize = 0;
    while (index < arg_list.items.len) {
        const arg = arg_list.items[index];
        index += 1;
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) return .help;
        if (std.mem.eql(u8, arg, "--simulator")) {
            simulator_enabled = true;
            continue;
        }
        if (std.mem.eql(u8, arg, "--socket-dir")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            socket_dir = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--transport-socket")) {
            if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
            transport_socket = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--db")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            db_path = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--config")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            config_path = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--secrets")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            secret_store_path = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--rules")) {
            if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
            rules_path = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--discovery-announcements")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            discovery_announcements_path = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--interface")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            const raw = arg_list.items[index];
            index += 1;
            if (raw.len == 0) return error.InvalidConfig;
            const copy = allocator.dupe(u8, raw) catch return error.OutOfMemory;
            interfaces.append(allocator, copy) catch {
                allocator.free(copy);
                return error.OutOfMemory;
            };
        } else if (std.mem.eql(u8, arg, "--simulator-state")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            simulator_state_path = arg_list.items[index];
            index += 1;
            simulator_enabled = true;
        } else if (std.mem.eql(u8, arg, "--sim-clock")) {
            if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
            sim_clock_path = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--sim-stimulus")) {
            if (index >= arg_list.items.len or arg_list.items[index].len == 0) return error.InvalidConfig;
            sim_stimulus_path = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--ble-adapter")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            const raw = arg_list.items[index];
            index += 1;
            if (raw.len == 0 or raw.len > 16) return error.InvalidConfig;
            const copy = allocator.dupe(u8, raw) catch return error.OutOfMemory;
            ble_adapters.append(allocator, copy) catch {
                allocator.free(copy);
                return error.OutOfMemory;
            };
        } else if (std.mem.eql(u8, arg, "--ble-scan-transport")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            const raw = arg_list.items[index];
            index += 1;
            if (raw.len == 0 or raw.len > 16) return error.InvalidConfig;
            ble_scan_transport = raw;
        } else if (std.mem.eql(u8, arg, "--ble-passive-scan")) {
            ble_passive_scan = true;
        } else if (std.mem.eql(u8, arg, "--simulate-bluez") or std.mem.eql(u8, arg, "--simulate-bluez-state")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            const raw = arg_list.items[index];
            index += 1;
            if (raw.len == 0) return error.InvalidConfig;
            simulate_bluez_path = raw;
        } else if (std.mem.eql(u8, arg, "--refresh-ms")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            refresh_interval_ms = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--reconcile-ms")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            reconcile_interval_ms = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--history-summary-ms")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            history_summary_interval_ms = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--history-purge-ms")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            history_purge_interval_ms = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--local-peer-uid")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            try local_uids.append(allocator, std.fmt.parseInt(u32, arg_list.items[index], 10) catch return error.InvalidConfig);
            index += 1;
        } else if (std.mem.eql(u8, arg, "--remote-peer-uid")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            try remote_uids.append(allocator, std.fmt.parseInt(u32, arg_list.items[index], 10) catch return error.InvalidConfig);
            index += 1;
        } else if (std.mem.eql(u8, arg, "--remote-origin")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            remote_origin = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--remote-rp-id")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            remote_rp_id = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--measure")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            measure_path = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--io-backend")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            if (std.mem.eql(u8, arg_list.items[index], "auto")) {
                io_backend = .auto;
            } else if (std.mem.eql(u8, arg_list.items[index], "fallback")) {
                io_backend = .fallback;
            } else {
                return error.InvalidConfig;
            }
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-spool-dir")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_spool_dir = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-projection-dir")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_projection_dir = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-bucket")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_bucket = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-sim-endpoint")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_sim_endpoint = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-hub-endpoint")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_hub_endpoint = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-tls-ca")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_tls_ca_path = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-token-ref")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_token_ref = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-device-credential-ref")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_device_credential_ref = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-quota-capacity-bytes")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_quota_capacity_bytes = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-reserved-db-bytes")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_quota_reserved_db_bytes = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-quota-warn-bytes")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_quota_warn_bytes = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-dataset-repo")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_dataset_repo = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-dataset-config")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_dataset_config_name = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-dataset-stream")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_dataset_stream = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-sim-dataset-eligible")) {
            archive_sim_dataset_eligible = true;
        } else if (std.mem.eql(u8, arg, "--archive-ops-dataset")) {
            archive_ops_enabled = true;
        } else if (std.mem.eql(u8, arg, "--archive-ops-repo")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_ops_repo = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-ops-sampled")) {
            archive_ops_sampled = true;
        } else if (std.mem.eql(u8, arg, "--archive-ops-salt")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_ops_export_salt = try parseHex16(arg_list.items[index]);
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-allow-sensitive")) {
            archive_allow_sensitive = true;
        } else if (std.mem.eql(u8, arg, "--archive-seal-ms")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_seal_interval_ms = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--archive-upload-ms")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            archive_upload_interval_ms = std.fmt.parseInt(u64, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--ai-endpoint")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            ai_endpoint = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--ai-model")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            ai_model = arg_list.items[index];
            index += 1;
        } else if (std.mem.eql(u8, arg, "--ai-sim-fake")) {
            ai_sim_fake = true;
        } else if (std.mem.eql(u8, arg, "--ai-request-timeout-ms")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            ai_request_timeout_ms = std.fmt.parseInt(u32, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else if (std.mem.eql(u8, arg, "--ai-max-queue")) {
            if (index >= arg_list.items.len) return error.InvalidConfig;
            ai_max_queue = std.fmt.parseInt(u16, arg_list.items[index], 10) catch return error.InvalidConfig;
            index += 1;
        } else {
            return error.InvalidConfig;
        }
    }
    if (simulator_enabled and simulator_state_path == null) return error.InvalidConfig;
    if (simulate_bluez_path) |path| {
        if (path.len == 0) return error.InvalidConfig;
    }
    if (rules_path) |path| if (path.len == 0) return error.InvalidConfig;
    if (sim_clock_path) |path| if (path.len == 0) return error.InvalidConfig;
    if (sim_stimulus_path) |path| if (path.len == 0) return error.InvalidConfig;
    if (measure_path) |path| if (path.len == 0) return error.InvalidConfig;
    if (ble_scan_transport.len == 0 or ble_scan_transport.len > 16) return error.InvalidConfig;
    try validateArchiveEndpoint(init.io, archive_hub_endpoint);
    options.* = .{
        .socket_dir = try allocator.dupe(u8, socket_dir),
        .transport_socket = if (transport_socket) |path| try allocator.dupe(u8, path) else null,
        .db_path = try allocator.dupe(u8, db_path),
        .config_path = if (config_path) |path| try allocator.dupe(u8, path) else null,
        .simulator_enabled = simulator_enabled,
        .simulator_state_path = if (simulator_state_path) |path| try allocator.dupe(u8, path) else null,
        .refresh_interval_ms = refresh_interval_ms,
        .reconcile_interval_ms = reconcile_interval_ms,
        .discovery_announcements_path = if (discovery_announcements_path) |path| try allocator.dupe(u8, path) else null,
        .secret_store_path = if (secret_store_path) |path| try allocator.dupe(u8, path) else null,
        .interfaces = try interfaces.toOwnedSlice(allocator),
        .ble_adapters = try ble_adapters.toOwnedSlice(allocator),
        .ble_scan_transport = try allocator.dupe(u8, ble_scan_transport),
        .ble_passive_scan = ble_passive_scan,
        .simulate_bluez_path = if (simulate_bluez_path) |path| try allocator.dupe(u8, path) else null,
        .local_peer_uids = try local_uids.toOwnedSlice(allocator),
        .remote_peer_uids = try remote_uids.toOwnedSlice(allocator),
        .rules_path = if (rules_path) |path| try allocator.dupe(u8, path) else null,
        .sim_clock_path = if (sim_clock_path) |path| try allocator.dupe(u8, path) else null,
        .sim_stimulus_path = if (sim_stimulus_path) |path| try allocator.dupe(u8, path) else null,
        .history_summary_interval_ms = history_summary_interval_ms,
        .history_purge_interval_ms = history_purge_interval_ms,
        .remote_origin = remote_origin,
        .remote_rp_id = remote_rp_id,
        .archive_spool_dir = if (archive_spool_dir) |path| try allocator.dupe(u8, path) else null,
        .archive_projection_dir = if (archive_projection_dir) |path| try allocator.dupe(u8, path) else null,
        .archive_bucket = if (archive_bucket) |path| try allocator.dupe(u8, path) else null,
        .archive_sim_endpoint = if (archive_sim_endpoint) |path| try allocator.dupe(u8, path) else null,
        .archive_hub_endpoint = if (archive_hub_endpoint) |path| try allocator.dupe(u8, path) else null,
        .archive_tls_ca_path = if (archive_tls_ca_path) |path| try allocator.dupe(u8, path) else null,
        .archive_token_ref = try allocator.dupe(u8, archive_token_ref),
        .archive_token_next_ref = try allocator.dupe(u8, archive_token_next_ref),
        .archive_device_credential_ref = if (archive_device_credential_ref) |path| try allocator.dupe(u8, path) else null,
        .archive_quota_capacity_bytes = archive_quota_capacity_bytes,
        .archive_quota_reserved_db_bytes = archive_quota_reserved_db_bytes,
        .archive_quota_warn_bytes = archive_quota_warn_bytes,
        .archive_dataset_repo = if (archive_dataset_repo) |path| try allocator.dupe(u8, path) else null,
        .archive_dataset_config_name = try allocator.dupe(u8, archive_dataset_config_name),
        .archive_dataset_stream = try allocator.dupe(u8, archive_dataset_stream),
        .archive_sim_dataset_eligible = archive_sim_dataset_eligible,
        .archive_ops_enabled = archive_ops_enabled,
        .archive_ops_repo = try allocator.dupe(u8, archive_ops_repo),
        .archive_ops_sampled = archive_ops_sampled,
        .archive_ops_export_salt = archive_ops_export_salt,
        .archive_allow_sensitive = archive_allow_sensitive,
        .archive_seal_interval_ms = archive_seal_interval_ms,
        .archive_upload_interval_ms = archive_upload_interval_ms,
        .ai_endpoint = if (ai_endpoint) |path| try allocator.dupe(u8, path) else null,
        .ai_model = try allocator.dupe(u8, ai_model),
        .ai_sim_fake = ai_sim_fake,
        .ai_request_timeout_ms = ai_request_timeout_ms,
        .ai_max_queue = ai_max_queue,
        .measure_path = if (measure_path) |path| try allocator.dupe(u8, path) else null,
        .io_backend = io_backend,
    };
    return .run;
}

fn readIntentFile(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]const u8 {
    if (path.len == 0) return error.InvalidConfig;
    const text = try readFileAllocAny(io, allocator, path, 64 * 1024);
    defer allocator.free(text);
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, text, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = 64 * 1024,
    }) catch return error.InvalidConfig;
    defer parsed.deinit();
    const object = switch (parsed.value) {
        .object => |obj| obj,
        else => return error.InvalidConfig,
    };
    var iterator = object.iterator();
    while (iterator.next()) |entry| {
        if (!std.mem.eql(u8, entry.key_ptr.*, "intent")) return error.InvalidConfig;
    }
    const intent_value = object.get("intent") orelse return error.InvalidConfig;
    return switch (intent_value) {
        .string => |intent| try allocator.dupe(u8, intent),
        else => error.InvalidConfig,
    };
}

pub fn main(init: std.process.Init) !void {
    var arena = std.heap.ArenaAllocator.init(init.gpa);
    defer arena.deinit();
    var options: Options = .{};
    const outcome = parseCli(arena.allocator(), init, &options) catch {
        try std.Io.File.stderr().writeStreamingAll(init.io, "error: invalid command line\n");
        try printHelp(init.io);
        return error.InvalidConfig;
    };
    if (outcome == .help) {
        try printHelp(init.io);
        return;
    }
    if (outcome == .explain) {
        const filter = options.explain orelse ExplainFilter{};
        const text = explainDatabase(arena.allocator(), options.db_path, filter) catch |err| {
            var message_buf: [256]u8 = undefined;
            const message = std.fmt.bufPrint(&message_buf, "error: explain failed: {s}\n", .{@errorName(err)}) catch "error: explain failed\n";
            try std.Io.File.stderr().writeStreamingAll(init.io, message);
            return error.ExplainFailed;
        };
        defer arena.allocator().free(text);
        try std.Io.File.stdout().writeStreamingAll(init.io, text);
        return;
    }

    if (outcome == .ai) {
        const sub = options.ai_subcommand orelse return error.InvalidConfig;
        const cli_opts = runtime_ai.CliOptions{
            .db_path = sub.db_path,
            .endpoint = sub.endpoint,
            .model_id = sub.model_id,
            .sim_fake = sub.sim_fake,
        };
        const result = switch (sub.action) {
            .explain => runtime_ai.explainCli(arena.allocator(), init.io, cli_opts, .{
                .rule_id = sub.rule_id,
                .correlation_id = sub.correlation_id,
                .event_id = sub.event_id,
            }),
            .propose, .draft_rule => blk: {
                const intent = try readIntentFile(arena.allocator(), init.io, sub.input_path.?);
                break :blk if (sub.action == .propose)
                    runtime_ai.proposeCli(arena.allocator(), init.io, cli_opts, intent)
                else
                    runtime_ai.draftRuleCli(arena.allocator(), init.io, cli_opts, intent);
            },
            .status => runtime_ai.statusCli(arena.allocator(), init.io, cli_opts),
        };
        const text = result catch |err| {
            var message_buf: [256]u8 = undefined;
            const message = std.fmt.bufPrint(
                &message_buf,
                "error: ai {s} failed: {s}\n",
                .{ @tagName(sub.action), @errorName(err) },
            ) catch "error: ai failed\n";
            try std.Io.File.stderr().writeStreamingAll(init.io, message);
            return error.AiCommandFailed;
        };
        defer arena.allocator().free(text);
        try std.Io.File.stdout().writeStreamingAll(init.io, text);
        return;
    }

    if (outcome == .archive_delete) {
        const del = options.archive_delete orelse return error.InvalidConfig;
        const text = archive_runtime.ownerDelete(arena.allocator(), init.io, init.environ_map, .{
            .path = del.path,
            .owner = del.owner,
            .reason = del.reason,
            .bucket = del.bucket,
            .sim_endpoint = del.sim_endpoint,
            .hub_endpoint = del.hub_endpoint,
            .tls_ca_path = del.tls_ca_path,
            .token_ref = del.token_ref,
        }) catch |err| {
            var message_buf: [256]u8 = undefined;
            const message = std.fmt.bufPrint(&message_buf, "error: archive delete failed: {s}\n", .{@errorName(err)}) catch
                "error: archive delete failed\n";
            try std.Io.File.stderr().writeStreamingAll(init.io, message);
            return error.ArchiveDeleteFailed;
        };
        defer arena.allocator().free(text);
        try std.Io.File.stdout().writeStreamingAll(init.io, text);
        return;
    }
    shutdown_requested.store(false, .release);
    const action = std.posix.Sigaction{
        .handler = .{ .handler = handleSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.TERM, &action, null);
    std.posix.sigaction(.INT, &action, null);

    const runtime = try Runtime.init(init.gpa, init.io, init.environ_map, options);
    defer runtime.deinit();
    return runtime.serve();
}
