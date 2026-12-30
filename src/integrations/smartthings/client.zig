//! SmartThings instance client. One DTLS session is owned per enrolled
//! appliance; reads are bounded CoAP/CBOR requests and every physical write is
//! preceded by fresh vendor guards. A write is sent at most once.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");
const setup = @import("setup.zig");

pub const capability_endpoint = codec.capability_endpoint;
pub const supported_kinds = [_]h.Kind{
    .power,
    .energy,
    .power_draw,
    .machine_state,
    .remaining_time,
    .machine_action,
    .wrinkle_prevention,
    .sanitize,
    .machine_remote_control,
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    dtls: h.DtlsTransport,
    coap: codec.CoapClient = .{},
    session_id: u64 = 0,
    session_open: bool = false,
    clock: *const h.Clock,
    cancellation: *h.Cancellation,
    logger: h.Logger,
    config: setup.Config,
    closed: bool = false,
    power_switch_present: ?bool = null,

    pub fn open(ctx: *h.Context, config: h.InstanceConfig) h.DriverError!Client {
        try ctx.checkCancelled();
        var parsed = try setup.parseConfig(ctx.allocator, config);
        errdefer parsed.deinit();

        const secret_ref = config.secret orelse return error.InvalidConfig;
        const bundle = try ctx.secret(secret_ref);
        const pem = setup.splitPem(bundle) catch |err| switch (err) {
            error.InvalidConfig => return error.Unauthorized,
            else => return err,
        };
        try ctx.checkCancelled();

        var session_id: u64 = 0;
        try ctx.dtls.open(.{
            .endpoint = parsed.endpoint,
            .port = parsed.port,
            .certificate_chain_pem = pem.certificate_chain_pem,
            .private_key_pem = pem.private_key_pem,
            .timeout_ms = codec.dtls_open_timeout_ms,
            .mtu = codec.mtu,
        }, &session_id);
        errdefer ctx.dtls.close(session_id, codec.close_timeout_ms) catch {};

        var coap: codec.CoapClient = .{};
        var response = coap.request(ctx.dtls, session_id, ctx.allocator, .{
            .method = .get,
            .path = codec.path_oic_d,
            .accept = codec.content_format_cbor,
        }, codec.default_operation_timeout_ms) catch |err| return err;
        defer response.deinit();
        if (!codec.isSuccessCode(response.code)) {
            if (response.code == 129 or response.code == 131) return error.Unauthorized;
            return error.InvalidResponse;
        }
        const di = codec.parseDi(ctx.allocator, response.payload) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidResponse,
        };
        if (!std.mem.eql(u8, di, parsed.external_id)) return error.InvalidResponse;
        try ctx.checkCancelled();

        return .{
            .allocator = ctx.allocator,
            .dtls = ctx.dtls,
            .coap = coap,
            .session_id = session_id,
            .session_open = true,
            .clock = ctx.clock,
            .cancellation = ctx.cancellation,
            .logger = ctx.logger,
            .config = parsed,
        };
    }

    pub fn close(self: *Client) void {
        if (self.closed) return;
        self.closed = true;
        if (self.session_open) {
            self.session_open = false;
            self.dtls.close(self.session_id, codec.close_timeout_ms) catch {};
        }
        self.session_id = 0;
        self.power_switch_present = null;
        self.config.deinit();
    }

    fn precheck(self: *const Client) h.DriverError!void {
        if (self.closed or !self.session_open) return error.Cancelled;
        try self.cancellation.check();
    }

    fn timeoutFor(self: *const Client, deadline_mono_ms: u64) ?u32 {
        const remaining = self.clock.remainingMs(deadline_mono_ms);
        if (remaining == 0) return null;
        return @min(remaining, codec.default_operation_timeout_ms);
    }

    fn requestRead(
        self: *Client,
        allocator: std.mem.Allocator,
        path: []const u8,
        timeout_ms: u32,
    ) h.DriverError!codec.CoapResponse {
        try self.precheck();
        return self.coap.request(self.dtls, self.session_id, allocator, .{
            .method = .get,
            .path = path,
            .accept = codec.content_format_cbor,
        }, timeout_ms);
    }

    /// Transport failures are eligible for the per-leaf collection fallback;
    /// malformed CoAP, cancellation and authentication failures are not hidden.
    fn requestReadBestEffort(
        self: *Client,
        allocator: std.mem.Allocator,
        path: []const u8,
        timeout_ms: u32,
        failure: *?h.DriverError,
    ) h.DriverError!?codec.CoapResponse {
        return self.requestRead(allocator, path, timeout_ms) catch |err| switch (err) {
            error.Timeout, error.Transport, error.Offline, error.Busy => {
                failure.* = err;
                return null;
            },
            else => return err,
        };
    }

    fn fetchSnapshot(self: *Client) h.DriverError!codec.Snapshot {
        try self.precheck();
        var snapshot: codec.Snapshot = .{};
        var collection_ok = false;
        var base_failure: ?h.DriverError = null;

        const base_optional = try self.requestReadBestEffort(
            self.allocator,
            codec.path_device,
            codec.default_operation_timeout_ms,
            &base_failure,
        );
        if (base_optional) |base_value| {
            var response = base_value;
            defer response.deinit();
            if (codec.isSuccessCode(response.code)) {
                snapshot = codec.parseCollectionPayload(self.allocator, response.payload) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidResponse,
                };
                collection_ok = true;
            } else if (response.code == 129 or response.code == 131) {
                return error.Unauthorized;
            }
        }

        var leaf_failure: ?h.DriverError = null;
        var leaf_responded = false;
        for (codec.leaf_paths) |path| {
            if (snapshot.seen.has(path)) continue;
            var failure: ?h.DriverError = null;
            const optional = try self.requestReadBestEffort(
                self.allocator,
                path,
                codec.default_operation_timeout_ms,
                &failure,
            );
            if (failure) |err| {
                if (leaf_failure == null) leaf_failure = err;
                continue;
            }
            const response_value = optional orelse continue;
            var response = response_value;
            defer response.deinit();
            if (codec.isSuccessCode(response.code)) {
                codec.applyLeafPayload(self.allocator, path, response.payload, &snapshot) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.InvalidResponse,
                };
                leaf_responded = true;
            } else if (response.code == 129 or response.code == 131) {
                return error.Unauthorized;
            } else if (codec.isClientErrorCode(response.code)) {
                // A leaf that is not implemented is simply not a capability.
                leaf_responded = true;
            } else if (leaf_failure == null) {
                leaf_failure = error.Transport;
            }
        }

        if (!collection_ok and !leaf_responded) {
            if (base_failure) |err| return err;
            if (leaf_failure) |err| return err;
        }
        if (collection_ok) {
            self.power_switch_present = snapshot.seen.power_switch orelse false;
        } else if (snapshot.seen.power_switch) |present| {
            self.power_switch_present = present;
        }
        return snapshot;
    }

    fn capabilityKey(self: *const Client, kind: h.Kind) h.Key {
        return .{
            .external_device = self.config.external_id,
            .endpoint = capability_endpoint,
            .kind = kind,
        };
    }

    pub fn enumerate(self: *Client, inventory: *h.Inventory) h.DriverError!void {
        try self.precheck();
        const snapshot = try self.fetchSnapshot();
        try self.precheck();

        var kinds: [supported_kinds.len]h.Kind = undefined;
        var count: usize = 0;
        for (supported_kinds) |kind| {
            if (!snapshot.capabilityPresent(kind)) continue;
            kinds[count] = kind;
            count += 1;
            h.ensureCanonical(h.descriptor(kind)) catch return error.InvalidResponse;
        }

        // All network parsing and descriptor checks complete before the first
        // staged inventory mutation; a failed fetch cannot erase old inventory.
        try inventory.device(self.config.external_id, codec.device_display_name);
        for (kinds[0..count]) |kind| {
            try inventory.capability(self.capabilityKey(kind), h.descriptor(kind));
        }
    }

    pub fn refresh(self: *Client, out: *h.Sink) h.DriverError!void {
        try self.precheck();
        const snapshot = try self.fetchSnapshot();
        try self.precheck();
        const observed_utc_ms = self.clock.utc_ms;

        if (snapshot.capabilityPresent(.power)) {
            if (snapshot.data.power_on) |on| {
                try out.observe(self.capabilityKey(.power), .{ .boolean = on }, .confirmed, observed_utc_ms);
            }
        }
        if (snapshot.data.cumulative_wh) |watt_hours| {
            try out.observe(self.capabilityKey(.energy), .{ .integer = watt_hours }, .confirmed, observed_utc_ms);
        }
        if (snapshot.data.instantaneous_w) |watts| {
            try out.observe(self.capabilityKey(.power_draw), .{ .integer = watts }, .confirmed, observed_utc_ms);
        }
        if (snapshot.data.state) |state| {
            try out.observe(self.capabilityKey(.machine_state), .{ .symbol = state.symbol() }, .confirmed, observed_utc_ms);
        }
        if (snapshot.data.remaining_seconds) |seconds| {
            try out.observe(self.capabilityKey(.remaining_time), .{ .integer = seconds }, .confirmed, observed_utc_ms);
        }
        // machine_action is an action-only capability and has no observation.
        if (snapshot.data.wrinkle_on) |on| {
            try out.observe(self.capabilityKey(.wrinkle_prevention), .{ .boolean = on }, .confirmed, observed_utc_ms);
        }
        if (snapshot.data.sanitize_value_present and snapshot.data.sanitize_supported) {
            if (snapshot.data.sanitize_on) |on| {
                try out.observe(self.capabilityKey(.sanitize), .{ .boolean = on }, .confirmed, observed_utc_ms);
            }
        }
        if (snapshot.data.remote_enabled) |enabled| {
            try out.observe(self.capabilityKey(.machine_remote_control), .{ .boolean = enabled }, .confirmed, observed_utc_ms);
        }
    }

    fn readGuard(
        self: *Client,
        allocator: std.mem.Allocator,
        path: []const u8,
        timeout_ms: u32,
    ) h.DriverError!?codec.Snapshot {
        var response = self.requestRead(allocator, path, timeout_ms) catch |err| switch (err) {
            error.Cancelled => return error.Cancelled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        defer response.deinit();
        if (!codec.isSuccessCode(response.code)) return null;
        var snapshot: codec.Snapshot = .{};
        codec.applyLeafPayload(allocator, path, response.payload, &snapshot) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        return snapshot;
    }

    fn postWrite(
        self: *Client,
        allocator: std.mem.Allocator,
        path: []const u8,
        payload: []const u8,
        timeout_ms: u32,
    ) h.DriverError!h.Delivery {
        try self.precheck();
        var response = self.coap.request(self.dtls, self.session_id, allocator, .{
            .method = .post,
            .path = path,
            .accept = codec.content_format_cbor,
            .content_format = codec.content_format_cbor,
            .payload = payload,
        }, timeout_ms) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Cancelled => return error.Cancelled,
            error.Timeout, error.Transport, error.Offline, error.InvalidResponse => return .uncertain,
            else => return err,
        };
        defer response.deinit();
        if (codec.isSuccessCode(response.code)) return .submitted;
        if (codec.isClientErrorCode(response.code)) return .rejected;
        return .uncertain;
    }

    fn executeMachineAction(self: *Client, cmd: h.Write, timeout_ms: u32) h.DriverError!h.Delivery {
        const action = cmd.value.symbol;
        const target = codec.actionTarget(action) orelse return .rejected;
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const operational = (try self.readGuard(arena, codec.path_operational, timeout_ms)) orelse return .rejected;
        const state = operational.data.state orelse return .rejected;
        const remote_snapshot = (try self.readGuard(arena, codec.path_remote, timeout_ms)) orelse return .rejected;
        const remote = remote_snapshot.data.remote_enabled orelse return .rejected;
        if (!codec.machineActionAllowed(action, state, remote)) return .rejected;

        const payload = codec.encodeStateWrite(arena, target) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        return self.postWrite(arena, codec.path_operational, payload, timeout_ms);
    }

    fn executePower(self: *Client, cmd: h.Write, timeout_ms: u32) h.DriverError!h.Delivery {
        const on = cmd.value.boolean;
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const setinfo = (try self.readGuard(arena, codec.path_setinfo, timeout_ms)) orelse return .rejected;
        if (setinfo.data.power_onoff_setting == null or !setinfo.data.power_onoff_setting.?) return .rejected;
        const remote_snapshot = (try self.readGuard(arena, codec.path_remote, timeout_ms)) orelse return .rejected;
        if (remote_snapshot.data.remote_enabled == null or !remote_snapshot.data.remote_enabled.?) return .rejected;

        // Enumeration established whether the generic /power/0 resource is
        // advertised. Only the model flag and remote-control guard are fresh
        // requirements for either power write path.
        if (self.power_switch_present orelse true) {
            const payload = codec.encodePowerSwitchWrite(arena, on) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfig,
            };
            return self.postWrite(arena, codec.path_power0, payload, timeout_ms);
        }
        const payload = codec.encodePowerVendorWrite(arena, on) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        return self.postWrite(arena, codec.path_power, payload, timeout_ms);
    }

    fn executeWrinkle(self: *Client, cmd: h.Write, timeout_ms: u32) h.DriverError!h.Delivery {
        const on = cmd.value.boolean;
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const washer = (try self.readGuard(arena, codec.path_washer, timeout_ms)) orelse return .rejected;
        if (!washer.data.wrinkle_present or washer.data.wrinkle_on == null) return .rejected;
        const remote_snapshot = (try self.readGuard(arena, codec.path_remote, timeout_ms)) orelse return .rejected;
        const remote = remote_snapshot.data.remote_enabled orelse return .rejected;
        if (!remote) {
            const setinfo = (try self.readGuard(arena, codec.path_setinfo, timeout_ms)) orelse return .rejected;
            const without_sc = setinfo.data.without_sc orelse return .rejected;
            if (!without_sc) return .rejected;
        }

        const payload = codec.encodeWrinkleWrite(arena, on) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        return self.postWrite(arena, codec.path_washer, payload, timeout_ms);
    }

    fn executeSanitize(self: *Client, cmd: h.Write, timeout_ms: u32) h.DriverError!h.Delivery {
        const on = cmd.value.boolean;
        var arena_state = std.heap.ArenaAllocator.init(self.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        const sanitize = (try self.readGuard(arena, codec.path_sanitize, timeout_ms)) orelse return .rejected;
        if (!sanitize.data.sanitize_value_present or sanitize.data.sanitize_on == null or !sanitize.data.sanitize_supported) {
            return .rejected;
        }
        const remote_snapshot = (try self.readGuard(arena, codec.path_remote, timeout_ms)) orelse return .rejected;
        const remote = remote_snapshot.data.remote_enabled orelse return .rejected;
        if (!remote) {
            const setinfo = (try self.readGuard(arena, codec.path_setinfo, timeout_ms)) orelse return .rejected;
            const without_sc = setinfo.data.without_sc orelse return .rejected;
            if (!without_sc) return .rejected;
        }

        const payload = codec.encodeSanitizeWrite(arena, on) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        return self.postWrite(arena, codec.path_sanitize, payload, timeout_ms);
    }

    pub fn execute(self: *Client, cmd: h.Write) h.DriverError!h.Delivery {
        try self.precheck();
        if (!std.mem.eql(u8, cmd.key.external_device, self.config.external_id) or
            !std.mem.eql(u8, cmd.key.endpoint, capability_endpoint)) return .rejected;

        switch (cmd.key.kind) {
            .machine_action => {
                if (cmd.value != .symbol) return .rejected;
                if (codec.actionTarget(cmd.value.symbol) == null) return .rejected;
                h.validateValue(.machine_action, cmd.value) catch return .rejected;
            },
            .power, .wrinkle_prevention, .sanitize => {
                if (cmd.value != .boolean) return .rejected;
                h.validateValue(cmd.key.kind, cmd.value) catch return .rejected;
            },
            else => return .rejected,
        }
        const timeout_ms = self.timeoutFor(cmd.deadline_mono_ms) orelse return .rejected;
        return switch (cmd.key.kind) {
            .machine_action => self.executeMachineAction(cmd, timeout_ms),
            .power => self.executePower(cmd, timeout_ms),
            .wrinkle_prevention => self.executeWrinkle(cmd, timeout_ms),
            .sanitize => self.executeSanitize(cmd, timeout_ms),
            else => unreachable,
        };
    }
};

fn openTestClient(harness: *@import("fixtures.zig").Harness, di: []const u8, capture_json: []const u8) !Client {
    const fx = @import("fixtures.zig");
    try harness.putDefaultSecret();
    try fx.scriptCapture(&harness.dtls, std.testing.allocator, di, capture_json);
    return Client.open(&harness.context, harness.instanceConfig(di));
}

test "init validates scoped PEM configuration and releases failed identity sessions" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    try harness.putDefaultSecret();
    try fx.scriptCapture(&harness.dtls, std.testing.allocator, fx.air_dresser_di, fx.air_dresser_capture_json);

    var bad = harness.instanceConfig(fx.air_dresser_di);
    bad.port = 49151;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = harness.instanceConfig(fx.air_dresser_di);
    bad.settings = "{\"unexpected\":true}";
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = harness.instanceConfig(fx.air_dresser_di);
    bad.secret = null;
    try std.testing.expectError(error.InvalidConfig, Client.open(&harness.context, bad));
    bad = harness.instanceConfig(fx.air_dresser_di);
    bad.secret = .{ .scope = "other", .key = codec.secret_key };
    try std.testing.expectError(error.Unauthorized, Client.open(&harness.context, bad));
    try std.testing.expectEqual(@as(usize, 0), harness.dtls.open_count);

    var client = try Client.open(&harness.context, harness.instanceConfig(fx.air_dresser_di));
    client.close();
    client.close();
    try std.testing.expectEqual(@as(usize, 1), harness.dtls.close_count);
    var closed_sink = fx.RecordingSink.init(std.testing.allocator);
    defer closed_sink.deinit();
    var closed_sink_handle = closed_sink.asSink();
    try std.testing.expectError(error.Cancelled, client.refresh(&closed_sink_handle));

    var mismatch: fx.Harness = .{};
    mismatch.init(std.testing.allocator);
    defer mismatch.deinit();
    try mismatch.putDefaultSecret();
    try fx.scriptCapture(&mismatch.dtls, std.testing.allocator, fx.other_di, fx.air_dresser_capture_json);
    try std.testing.expectError(error.InvalidResponse, Client.open(&mismatch.context, mismatch.instanceConfig(fx.air_dresser_di)));
    try std.testing.expectEqual(@as(usize, 1), mismatch.dtls.close_count);

    var duplicate: fx.Harness = .{};
    duplicate.init(std.testing.allocator);
    defer duplicate.deinit();
    try duplicate.putDefaultSecret();
    try fx.scriptCapture(&duplicate.dtls, std.testing.allocator, fx.air_dresser_di, fx.air_dresser_capture_json);
    try duplicate.dtls.putScript(codec.path_oic_d, .{ .payload = &fx.duplicate_di_cbor });
    try std.testing.expectError(error.InvalidResponse, Client.open(&duplicate.context, duplicate.instanceConfig(fx.air_dresser_di)));
    try std.testing.expectEqual(@as(usize, 1), duplicate.dtls.close_count);

    var bad_secret: fx.Harness = .{};
    bad_secret.init(std.testing.allocator);
    defer bad_secret.deinit();
    try bad_secret.putSecret(codec.integration_id, codec.secret_key, "not a pem");
    try std.testing.expectError(error.Unauthorized, Client.open(&bad_secret.context, bad_secret.instanceConfig(fx.air_dresser_di)));
    try std.testing.expectEqual(@as(usize, 0), bad_secret.dtls.open_count);
}

test "enumerate and refresh use collection fallback, Block2 and strict field mapping" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness, fx.air_dresser_di, fx.air_dresser_capture_json);
    defer client.close();

    var inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();
    try client.enumerate(&inventory_handle);
    for ([_]h.Kind{ .power, .energy, .machine_state, .remaining_time, .machine_action, .wrinkle_prevention, .sanitize, .machine_remote_control }) |kind| {
        try std.testing.expect(inventory.hasCapability(kind));
    }
    try std.testing.expect(!inventory.hasCapability(.power_draw));

    // A failed collection GET falls back to each present leaf resource.
    try harness.dtls.putScript(codec.path_device, .{ .poll_error = error.Timeout });
    var fallback_inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer fallback_inventory.deinit();
    var fallback_handle = fallback_inventory.asInventory();
    try client.enumerate(&fallback_handle);
    try std.testing.expect(fallback_inventory.hasCapability(.energy));
    try std.testing.expect(harness.dtls.countMethodPath(.get, codec.path_operational) > 0);
    try std.testing.expect(harness.dtls.countMethodPath(.get, codec.path_setinfo) > 0);

    // Force the collection through multiple Block2 exchanges.
    const collection = try fx.collectionPayload(std.testing.allocator, fx.air_dresser_capture_json);
    defer std.testing.allocator.free(collection);
    try harness.dtls.putScript(codec.path_device, .{ .payload = collection, .block_size = 128 });
    const leaf_reads = harness.dtls.countMethodPath(.get, codec.path_operational);
    var sink = fx.RecordingSink.init(std.testing.allocator);
    defer sink.deinit();
    var sink_handle = sink.asSink();
    try client.refresh(&sink_handle);
    try std.testing.expectEqual(leaf_reads, harness.dtls.countMethodPath(.get, codec.path_operational));
    try std.testing.expectEqual(@as(i64, 63600), sink.find(.energy).?.value.integer);
    try std.testing.expectEqual(@as(i64, 2340), sink.find(.remaining_time).?.value.integer);
    try std.testing.expect(sink.find(.power_draw) == null);

    // Unknown state/time and the 65278 sentinel are skipped, while kWh converts.
    try harness.dtls.putScript(codec.path_device, .{ .code = 132 });
    const unknown_operational = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.state\":\"Mystery\",\"x.com.samsung.da.remainingTime\":\"unknown\"}");
    defer std.testing.allocator.free(unknown_operational);
    try harness.dtls.putScript(codec.path_operational, .{ .payload = unknown_operational });
    const sentinel_energy = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.instantaneousPower\":\"65278\",\"x.com.samsung.da.instantaneousPowerUnit\":\"W\",\"x.com.samsung.da.cumulativePower\":\"1.5\",\"x.com.samsung.da.cumulativeUnit\":\"kWh\"}");
    defer std.testing.allocator.free(sentinel_energy);
    try harness.dtls.putScript(codec.path_energy, .{ .payload = sentinel_energy });
    var unknown_sink = fx.RecordingSink.init(std.testing.allocator);
    defer unknown_sink.deinit();
    var unknown_handle = unknown_sink.asSink();
    try client.refresh(&unknown_handle);
    try std.testing.expect(unknown_sink.find(.machine_state) == null);
    try std.testing.expect(unknown_sink.find(.remaining_time) == null);
    try std.testing.expect(unknown_sink.find(.power_draw) == null);
    try std.testing.expectEqual(@as(i64, 1500), unknown_sink.find(.energy).?.value.integer);

    // Malformed CBOR is an atomic refresh failure, not a partial observation.
    try harness.dtls.putScript(codec.path_device, .{ .payload = &fx.malformed_cbor });
    var malformed_sink = fx.RecordingSink.init(std.testing.allocator);
    defer malformed_sink.deinit();
    var malformed_handle = malformed_sink.asSink();
    try std.testing.expectError(error.InvalidResponse, client.refresh(&malformed_handle));
    try std.testing.expectEqual(@as(usize, 0), malformed_sink.observations.items.len);

    var washer_harness: fx.Harness = .{};
    washer_harness.init(std.testing.allocator);
    defer washer_harness.deinit();
    var washer = try openTestClient(&washer_harness, fx.washer_di, fx.washer_capture_json);
    defer washer.close();
    var washer_inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer washer_inventory.deinit();
    var washer_handle = washer_inventory.asInventory();
    try washer.enumerate(&washer_handle);
    try std.testing.expect(!washer_inventory.hasCapability(.power));
    try std.testing.expect(!washer_inventory.hasCapability(.wrinkle_prevention));
    try std.testing.expect(!washer_inventory.hasCapability(.sanitize));
    var washer_sink = fx.RecordingSink.init(std.testing.allocator);
    defer washer_sink.deinit();
    var washer_sink_handle = washer_sink.asSink();
    try washer.refresh(&washer_sink_handle);
    try std.testing.expectEqual(@as(i64, 9780), washer_sink.find(.remaining_time).?.value.integer);
    try std.testing.expectEqual(@as(i64, 18800), washer_sink.find(.energy).?.value.integer);
}

test "execute enforces fresh guards, writes CBOR once and classifies 4xx and timeouts" {
    const fx = @import("fixtures.zig");
    var harness: fx.Harness = .{};
    harness.init(std.testing.allocator);
    defer harness.deinit();
    var client = try openTestClient(&harness, fx.air_dresser_di, fx.air_dresser_capture_json);
    defer client.close();
    var inventory = fx.RecordingInventory.init(std.testing.allocator);
    defer inventory.deinit();
    var inventory_handle = inventory.asInventory();
    try client.enumerate(&inventory_handle);

    const deadline = harness.clock.mono_ms + 5_000;
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .boolean = true }, deadline)));
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .power, .{ .symbol = "start" }, deadline)));
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .energy, .{ .integer = 1 }, deadline)));
    try std.testing.expectEqual(@as(usize, 0), harness.dtls.postCount());

    // Ready + remote=false denies start without a write; remote=true permits it.
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "start" }, deadline)));
    try std.testing.expectEqual(@as(usize, 0), harness.dtls.postCount());
    const remote_true = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.remoteControlEnabled\":\"true\"}");
    defer std.testing.allocator.free(remote_true);
    try harness.dtls.putScript(codec.path_remote, .{ .payload = remote_true });
    try std.testing.expectEqual(h.Delivery.submitted, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "start" }, deadline)));
    var request = harness.dtls.lastRequest().?;
    try std.testing.expectEqual(codec.CoapMethod.post, request.method.?);
    try std.testing.expectEqualStrings(codec.path_operational, request.path);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var decoded = try codec.cborDecode(arena_state.allocator(), request.payload);
    try std.testing.expectEqualStrings("Run", codec.cborMapGet(decoded.map, codec.key_state).?.text);

    const running = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.state\":\"Running\",\"x.com.samsung.da.remainingTime\":\"01:00:00\"}");
    defer std.testing.allocator.free(running);
    try harness.dtls.putScript(codec.path_operational, .{ .payload = running });
    try std.testing.expectEqual(h.Delivery.submitted, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "pause" }, deadline)));
    request = harness.dtls.lastRequest().?;
    decoded = try codec.cborDecode(arena_state.allocator(), request.payload);
    try std.testing.expectEqualStrings("Pause", codec.cborMapGet(decoded.map, codec.key_state).?.text);
    try std.testing.expectEqual(h.Delivery.submitted, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "stop" }, deadline)));
    request = harness.dtls.lastRequest().?;
    decoded = try codec.cborDecode(arena_state.allocator(), request.payload);
    try std.testing.expectEqualStrings("Ready", codec.cborMapGet(decoded.map, codec.key_state).?.text);
    const before_start_reject = harness.dtls.postCount();
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "start" }, deadline)));
    try std.testing.expectEqual(before_start_reject, harness.dtls.postCount());

    const delayed = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.state\":\"Delayed\",\"x.com.samsung.da.remainingTime\":\"00:10:00\"}");
    defer std.testing.allocator.free(delayed);
    try harness.dtls.putScript(codec.path_operational, .{ .payload = delayed });
    try std.testing.expectEqual(h.Delivery.submitted, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "stop" }, deadline)));
    const before_pause_reject = harness.dtls.postCount();
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "pause" }, deadline)));
    try std.testing.expectEqual(before_pause_reject, harness.dtls.postCount());

    // A 4xx is a definite rejection; a timeout after send is uncertain and not replayed.
    const ready = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.state\":\"Ready\",\"x.com.samsung.da.remainingTime\":\"00:39:00\"}");
    defer std.testing.allocator.free(ready);
    try harness.dtls.putScript(codec.path_operational, .{ .payload = ready });
    try harness.dtls.putScript(codec.path_operational, .{ .method = .post, .code = 132 });
    const before_4xx = harness.dtls.postCount();
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "start" }, deadline)));
    try std.testing.expectEqual(before_4xx + 1, harness.dtls.postCount());
    try harness.dtls.putScript(codec.path_operational, .{ .method = .post, .poll_error = error.Timeout });
    const before_timeout = harness.dtls.postCount();
    try std.testing.expectEqual(h.Delivery.uncertain, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "start" }, deadline)));
    try std.testing.expectEqual(before_timeout + 1, harness.dtls.postCount());

    // Power requires the model flag and remote control, and uses the vendor path
    // only when the generic /power/0 resource was not advertised.
    try harness.dtls.putScript(codec.path_remote, .{ .payload = remote_true });
    try std.testing.expectEqual(h.Delivery.submitted, try client.execute(fx.writeCommand(fx.air_dresser_di, .power, .{ .boolean = true }, deadline)));
    request = harness.dtls.lastRequest().?;
    try std.testing.expectEqualStrings(codec.path_power0, request.path);
    decoded = try codec.cborDecode(arena_state.allocator(), request.payload);
    try std.testing.expect(codec.cborMapGet(decoded.map, "value").?.boolean);
    client.power_switch_present = false;
    try std.testing.expectEqual(h.Delivery.submitted, try client.execute(fx.writeCommand(fx.air_dresser_di, .power, .{ .boolean = false }, deadline)));
    request = harness.dtls.lastRequest().?;
    try std.testing.expectEqualStrings(codec.path_power, request.path);
    decoded = try codec.cborDecode(arena_state.allocator(), request.payload);
    try std.testing.expectEqualStrings("Off", codec.cborMapGet(decoded.map, codec.key_power).?.text);

    const no_power_flag = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.isModelSettingPowerOnOff\":\"false\",\"x.com.samsung.da.isModelSettingWithoutSC\":\"true\"}");
    defer std.testing.allocator.free(no_power_flag);
    try harness.dtls.putScript(codec.path_setinfo, .{ .payload = no_power_flag });
    const before_flag_reject = harness.dtls.postCount();
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .power, .{ .boolean = true }, deadline)));
    try std.testing.expectEqual(before_flag_reject, harness.dtls.postCount());

    // WithoutSC exempts option writes only; operational writes still need remote.
    const without_sc = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.isModelSettingPowerOnOff\":\"true\",\"x.com.samsung.da.isModelSettingWithoutSC\":\"true\"}");
    defer std.testing.allocator.free(without_sc);
    try harness.dtls.putScript(codec.path_setinfo, .{ .payload = without_sc });
    const remote_false = try fx.jsonPayload(std.testing.allocator, "{\"x.com.samsung.da.remoteControlEnabled\":\"false\"}");
    defer std.testing.allocator.free(remote_false);
    try harness.dtls.putScript(codec.path_remote, .{ .payload = remote_false });
    const before_option_writes = harness.dtls.postCount();
    try std.testing.expectEqual(h.Delivery.submitted, try client.execute(fx.writeCommand(fx.air_dresser_di, .wrinkle_prevention, .{ .boolean = true }, deadline)));
    try std.testing.expectEqual(h.Delivery.submitted, try client.execute(fx.writeCommand(fx.air_dresser_di, .sanitize, .{ .boolean = true }, deadline)));
    try std.testing.expectEqual(before_option_writes + 2, harness.dtls.postCount());
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .machine_action, .{ .symbol = "start" }, deadline)));
    try std.testing.expectEqual(before_option_writes + 2, harness.dtls.postCount());

    // A missing fresh guard rejects before any option write.
    try harness.dtls.putScript(codec.path_washer, .{ .code = 132 });
    const before_missing_guard = harness.dtls.postCount();
    try std.testing.expectEqual(h.Delivery.rejected, try client.execute(fx.writeCommand(fx.air_dresser_di, .wrinkle_prevention, .{ .boolean = true }, deadline)));
    try std.testing.expectEqual(before_missing_guard, harness.dtls.postCount());
}

test "CoAP handles empty ACK, separate CON responses and bounded Block2" {
    const fx = @import("fixtures.zig");
    var fake = fx.FakeDtlsTransport.init(std.testing.allocator);
    defer fake.deinit();
    const transport = fake.asTransport();
    var session: u64 = 0;
    try transport.open(.{
        .endpoint = fx.host,
        .port = fx.port,
        .certificate_chain_pem = fx.certificate_pem,
        .private_key_pem = fx.private_key_pem,
    }, &session);
    defer transport.close(session, codec.close_timeout_ms) catch {};

    const payload = "0123456789abcdefghijklmnopqrstuvwxyz";
    try fake.putScript(codec.path_oic_d, .{ .payload = payload, .separate = true, .block_size = 16 });
    var coap: codec.CoapClient = .{ .next_mid = std.math.maxInt(u16), .next_token = std.math.maxInt(u32) };
    var response = try coap.request(transport, session, std.testing.allocator, .{
        .method = .get,
        .path = codec.path_oic_d,
    }, 3_000);
    defer response.deinit();
    try std.testing.expectEqualStrings(payload, response.payload);
    try std.testing.expect(fake.countMethodPath(.get, codec.path_oic_d) > 1);
    var empty_acks: usize = 0;
    var last_mid: ?u16 = null;
    for (fake.requests.items) |request| {
        if (request.is_empty_ack) {
            empty_acks += 1;
            continue;
        }
        try std.testing.expect(request.mid != 0 and request.mid != last_mid);
        last_mid = request.mid;
    }
    try std.testing.expect(empty_acks > 0);

    // A new GET must be distinct, and a response without a block number
    // cannot complete a transfer that has already advertised more blocks.
    const next = fake.requests.items.len;
    try fake.putScript(codec.path_device, .{ .payload = payload, .block_size = 16, .omit_final_block2 = true });
    try std.testing.expectError(error.InvalidResponse, coap.request(transport, session, std.testing.allocator, .{
        .method = .get,
        .path = codec.path_device,
    }, 3_000));
    const first = fake.requests.items[0];
    const second = fake.requests.items[next];
    try std.testing.expect(!std.mem.eql(u8, first.token[0..first.token_len], second.token[0..second.token_len]));

    const bytes: [codec.max_block_blocks * 16 + 1]u8 = @splat('x');
    const bounded: codec.Request = .{ .path = codec.path_device };
    try fake.putScript(codec.path_device, .{ .payload = bytes[0 .. bytes.len - 1], .block_size = 16 });
    var full = try coap.request(transport, session, std.testing.allocator, bounded, 3_000);
    defer full.deinit();
    try std.testing.expectEqualSlices(u8, bytes[0 .. bytes.len - 1], full.payload);

    try fake.putScript(codec.path_device, .{ .payload = &bytes, .block_size = 16 });
    const before = fake.requestCount();
    try std.testing.expectError(error.InvalidResponse, coap.request(transport, session, std.testing.allocator, bounded, 3_000));
    try std.testing.expectEqual(codec.max_block_blocks, fake.requestCount() - before);
}
