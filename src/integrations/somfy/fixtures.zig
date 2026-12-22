const std = @import("std");
const h = @import("home");

// Sanitized TaHoma developer-mode fixtures. All identifiers, addresses and
// tokens are synthetic test values and must never be used against real gear.
pub const integration_id = "somfy";
pub const service_type = "_kizboxdev._tcp.local.";
pub const gateway_id = "tahoma-fixture-001";
pub const other_gateway_id = "tahoma-fixture-999";
pub const gateway_model = "TaHoma Switch";
pub const gateway_model_txt = "TaHomaSwitch";
pub const firmware = "2025.1.1";
pub const developer_token = "tahoma-dev-token-fixture-01";
pub const token_other = "tahoma-dev-token-fixture-99";
pub const gateway_endpoint = "192.0.2.20";
pub const endpoint_moved = "192.0.2.21";
pub const port: u16 = 8443;

pub const discovery_txt =
    "gatewayid=tahoma-fixture-001;model=TaHomaSwitch;dm=1;firmware=2025.1.1";
pub const discovery_txt_duplicate =
    "gatewayid=tahoma-fixture-001;model=TaHomaSwitch;dm=1;firmware=2025.1.1";
pub const discovery_txt_other_id =
    "gatewayid=tahoma-fixture-999;model=TaHomaSwitch;dm=1;firmware=2025.1.1";
pub const discovery_txt_missing_id =
    "model=TaHomaSwitch;dm=1";
pub const discovery_txt_missing_model =
    "gatewayid=tahoma-fixture-001;dm=1";
pub const discovery_txt_missing_dm =
    "gatewayid=tahoma-fixture-001;model=TaHomaSwitch";
pub const discovery_txt_unsupported_model =
    "gatewayid=tahoma-fixture-001;model=OtherGateway;dm=1";
pub const discovery_txt_developer_mode_off =
    "gatewayid=tahoma-fixture-001;model=TaHomaSwitch;dm=0";
pub const discovery_txt_malformed =
    "gatewayid=;model=TaHomaSwitch;dm=maybe";

// JSON settings in the shape produced by the host from discovery attributes.
pub const settings_json =
    \\{"gatewayid":"tahoma-fixture-001","model":"TaHomaSwitch","dm":"1","bridgeid":"tahoma-fixture-001"}
;
pub const settings_json_other_gateway =
    \\{"gatewayid":"tahoma-fixture-999","model":"TaHomaSwitch","dm":"1","bridgeid":"tahoma-fixture-999"}
;
pub const settings_json_missing_model =
    \\{"gatewayid":"tahoma-fixture-001","dm":"1"}
;
pub const settings_json_developer_mode_off =
    \\{"gatewayid":"tahoma-fixture-001","model":"TaHomaSwitch","dm":"0"}
;
pub const settings_json_insecure =
    \\{"gatewayid":"tahoma-fixture-001","model":"TaHomaSwitch","dm":"1","insecure":true}
;
pub const settings_json_malformed = "{\"gatewayid\":";

pub const gateway_info =
    \\{"gatewayId":"tahoma-fixture-001","model":"TaHoma Switch","firmware":"2025.1.1","developerMode":true}
;
pub const gateway_info_other_id =
    \\{"gatewayId":"tahoma-fixture-999","model":"TaHoma Switch","firmware":"2025.1.1","developerMode":true}
;
pub const gateway_info_other_model =
    \\{"gatewayId":"tahoma-fixture-001","model":"OtherGateway","firmware":"2025.1.1","developerMode":true}
;
pub const gateway_info_developer_mode_off =
    \\{"gatewayId":"tahoma-fixture-001","model":"TaHoma Switch","firmware":"2025.1.1","developerMode":false}
;
pub const gateway_info_missing_developer_mode =
    \\{"gatewayId":"tahoma-fixture-001","model":"TaHoma Switch","firmware":"2025.1.1"}
;
pub const gateway_info_duplicate_id =
    \\{"gatewayId":"tahoma-fixture-001","gateway_id":"tahoma-fixture-999","model":"TaHoma Switch","developerMode":true}
;
pub const gateway_info_malformed = "{\"gatewayId\":";

pub const io_cover_url = "io://1234-5678-9012/1000001";
pub const rts_cover_url = "rts://1234-5678-9012/2000002";
pub const light_url = "io://1234-5678-9012/3000003";
pub const second_io_cover_url = "io://1234-5678-9012/4000004";
pub const unknown_device_url = "io://1234-5678-9012/9999999";

pub const io_cover_encoded = "io%3A%2F%2F1234-5678-9012%2F1000001";
pub const rts_cover_encoded = "rts%3A%2F%2F1234-5678-9012%2F2000002";
pub const second_io_cover_encoded = "io%3A%2F%2F1234-5678-9012%2F4000004";

pub const states_io_initial =
    \\[{"name":"core:ClosureState","value":30},{"name":"core:TargetClosureState","value":30}]
;
pub const states_io_updated =
    \\[{"name":"core:ClosureState","value":80}]
;
pub const states_io_position_25 =
    \\[{"name":"core:PositionState","value":25}]
;
pub const states_io_target_only =
    \\[{"name":"core:TargetClosureState","value":50}]
;
pub const states_io_unknown_then_position =
    \\[{"name":"core:UnknownState","value":"ok"},{"name":"core:ClosureState","value":30}]
;
pub const states_malformed_not_json = "[{\"name\":";
pub const states_malformed_value = "[{\"name\":\"core:ClosureState\",\"value\":\"bad\"}]";
pub const states_out_of_range = "[{\"name\":\"core:ClosureState\",\"value\":150}]";
pub const states_duplicate = "[{\"name\":\"core:ClosureState\",\"value\":10},{\"name\":\"core:ClosureState\",\"value\":20}]";
pub const states_empty = "[]";

pub const listener_register = "{\"id\":\"listener-1\"}";
pub const listener_register_short_ttl = "{\"id\":\"listener-short\",\"expiresInMs\":5000}";
pub const listener_register_malformed = "{\"id\":\"\"}";
pub const listener_register_missing_id = "{}";

pub const events_state_update_io =
    \\[{"id":"evt-io-1","name":"DeviceStateUpdate","deviceURL":"io://1234-5678-9012/1000001","states":[{"name":"core:ClosureState","value":80}]}]
;
pub const events_state_update_io_second =
    \\[{"id":"evt-io-2","name":"DeviceStateUpdate","deviceURL":"io://1234-5678-9012/1000001","states":[{"name":"core:ClosureState","value":50}]}]
;
pub const events_state_update_data_shape =
    \\[{"id":"evt-data-1","name":"DeviceStateUpdate","deviceURL":"io://1234-5678-9012/1000001","data":{"name":"core:ClosureState","value":80}}]
;
pub const events_state_update_rts =
    \\[{"id":"evt-rts-1","name":"DeviceStateUpdate","deviceURL":"rts://1234-5678-9012/2000002","states":[{"name":"core:ClosureState","value":10}]}]
;
pub const events_state_update_unknown_device =
    \\[{"id":"evt-unk-1","name":"DeviceStateUpdate","deviceURL":"io://1234-5678-9012/9999999","states":[{"name":"core:ClosureState","value":10}]}]
;
pub const events_device_added =
    \\[{"id":"evt-add-1","name":"DeviceAdded","deviceURL":"io://1234-5678-9012/4000004"}]
;
pub const events_device_removed =
    \\[{"id":"evt-rm-1","name":"DeviceRemoved","deviceURL":"io://1234-5678-9012/1000001"}]
;
pub const events_malformed_not_json = "[{\"id\":";
pub const events_malformed_outer = "{\"unexpected\":true}";
pub const events_mixed_malformed =
    \\[{"bad":true},{"id":"evt-io-mixed","name":"DeviceStateUpdate","deviceURL":"io://1234-5678-9012/1000001","states":[{"name":"core:ClosureState","value":50}]}]
;
pub const events_invalid_position =
    \\[{"id":"evt-badpos","name":"DeviceStateUpdate","deviceURL":"io://1234-5678-9012/1000001","states":[{"name":"core:ClosureState","value":150}]}]
;
pub const events_duplicate_id_batch =
    \\[{"id":"evt-dup-1","name":"DeviceStateUpdate","deviceURL":"io://1234-5678-9012/1000001","states":[{"name":"core:ClosureState","value":80}]},{"id":"evt-dup-1","name":"DeviceStateUpdate","deviceURL":"io://1234-5678-9012/1000001","states":[{"name":"core:ClosureState","value":50}]}]
;

pub const command_success = "{\"execId\":\"exec-1\",\"state\":\"COMPLETED\"}";
pub const command_in_progress = "{\"execId\":\"exec-2\",\"state\":\"IN_PROGRESS\"}";
pub const command_failed = "{\"execId\":\"exec-3\",\"state\":\"FAILED\"}";
pub const command_error = "{\"error\":\"Access denied\"}";
pub const command_malformed = "{";

// Device inventory payloads from GET /setup/devices.
pub const devices_initial =
    \\[
    \\  {
    \\    "creationTime": 1700000000000,
    \\    "lastUpdateTime": 1700000001000,
    \\    "label": "Living room shutter",
    \\    "deviceURL": "io://1234-5678-9012/1000001",
    \\    "controllableName": "io:RollerShutterGenericIOComponent",
    \\    "uiClass": "RollerShutter",
    \\    "oid": "1234-5678-9012",
    \\    "available": true,
    \\    "enabled": true,
    \\    "states": [
    \\      {"name": "core:ClosureState", "value": 30},
    \\      {"name": "core:TargetClosureState", "value": 30}
    \\    ]
    \\  },
    \\  {
    \\    "label": "Kitchen blind",
    \\    "deviceURL": "rts://1234-5678-9012/2000002",
    \\    "controllableName": "rts:RollerShutterRTSComponent",
    \\    "uiClass": "RollerShutter",
    \\    "oid": "1234-5678-9012",
    \\    "available": true,
    \\    "enabled": true,
    \\    "states": []
    \\  },
    \\  {
    \\    "label": "Porch light",
    \\    "deviceURL": "io://1234-5678-9012/3000003",
    \\    "controllableName": "io:LightDimmerIOComponent",
    \\    "uiClass": "Light",
    \\    "oid": "1234-5678-9012",
    \\    "available": true,
    \\    "enabled": true
    \\  }
    \\]
;

pub const devices_with_second_cover =
    \\[
    \\  {
    \\    "label": "Living room shutter",
    \\    "deviceURL": "io://1234-5678-9012/1000001",
    \\    "controllableName": "io:RollerShutterGenericIOComponent",
    \\    "uiClass": "RollerShutter",
    \\    "oid": "1234-5678-9012",
    \\    "available": true,
    \\    "enabled": true,
    \\    "states": [
    \\      {"name": "core:ClosureState", "value": 30}
    \\    ]
    \\  },
    \\  {
    \\    "label": "Kitchen blind",
    \\    "deviceURL": "rts://1234-5678-9012/2000002",
    \\    "controllableName": "rts:RollerShutterRTSComponent",
    \\    "uiClass": "RollerShutter",
    \\    "oid": "1234-5678-9012",
    \\    "available": true,
    \\    "enabled": true,
    \\    "states": []
    \\  },
    \\  {
    \\    "label": "Porch light",
    \\    "deviceURL": "io://1234-5678-9012/3000003",
    \\    "controllableName": "io:LightDimmerIOComponent",
    \\    "uiClass": "Light",
    \\    "oid": "1234-5678-9012",
    \\    "available": true,
    \\    "enabled": true
    \\  },
    \\  {
    \\    "label": "Bedroom shutter",
    \\    "deviceURL": "io://1234-5678-9012/4000004",
    \\    "controllableName": "io:RollerShutterGenericIOComponent",
    \\    "uiClass": "Shutter",
    \\    "oid": "1234-5678-9012",
    \\    "available": true,
    \\    "enabled": true,
    \\    "states": [
    \\      {"name": "core:PositionState", "value": 25}
    \\    ]
    \\  }
    \\]
;

pub const devices_only_light =
    \\[{"label":"Porch light","deviceURL":"io://1234-5678-9012/3000003","controllableName":"io:LightDimmerIOComponent","uiClass":"Light","states":[]}]
;

pub const devices_malformed_not_json = "[{\"deviceURL\":";
pub const devices_malformed_root_object = "{\"devices\":[]}";
pub const devices_malformed_duplicate =
    \\[{"label":"A","deviceURL":"io://1234-5678-9012/1000001","uiClass":"RollerShutter","controllableName":"io:RollerShutterGenericIOComponent"},{"label":"B","deviceURL":"io://1234-5678-9012/1000001","uiClass":"RollerShutter","controllableName":"io:RollerShutterGenericIOComponent"}]
;
pub const devices_malformed_bad_url =
    \\[{"label":"A","deviceURL":"not-a-device-url","uiClass":"RollerShutter","controllableName":"io:RollerShutterGenericIOComponent"}]
;
pub const devices_malformed_state_range =
    \\[{"label":"A","deviceURL":"io://1234-5678-9012/1000001","uiClass":"RollerShutter","controllableName":"io:RollerShutterGenericIOComponent","states":[{"name":"core:ClosureState","value":150}]}]
;
pub const devices_malformed_state_type =
    \\[{"label":"A","deviceURL":"io://1234-5678-9012/1000001","uiClass":"RollerShutter","controllableName":"io:RollerShutterGenericIOComponent","states":[{"name":"core:ClosureState","value":"half"}]}]
;
pub const devices_missing_url =
    \\[{"label":"A","uiClass":"RollerShutter","controllableName":"io:RollerShutterGenericIOComponent"}]
;

pub const FakeTransport = struct {
    allocator: std.mem.Allocator,
    expected_authorization: []const u8 = "Bearer " ++ developer_token,
    replies: std.ArrayList(Reply) = .empty,
    requests: std.ArrayList(RequestRecord) = .empty,

    pub const Reply = struct {
        key: []const u8,
        body: []const u8,
        status: u16 = 200,
        err: ?h.DriverError = null,
        used: bool = false,
    };

    pub const RequestRecord = struct {
        key: []const u8,
        body: []const u8,
        timeout_ms: u32,
    };

    pub fn init(allocator: std.mem.Allocator) FakeTransport {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *FakeTransport) void {
        for (self.replies.items) |reply| {
            self.allocator.free(reply.key);
            self.allocator.free(reply.body);
        }
        self.replies.deinit(self.allocator);
        for (self.requests.items) |record| {
            self.allocator.free(record.key);
            self.allocator.free(record.body);
        }
        self.requests.deinit(self.allocator);
    }

    pub fn script(self: *FakeTransport, key: []const u8, status: u16, body: []const u8) !void {
        try self.replies.append(self.allocator, .{
            .key = try self.allocator.dupe(u8, key),
            .body = try self.allocator.dupe(u8, body),
            .status = status,
        });
    }

    pub fn scriptError(self: *FakeTransport, key: []const u8, err: h.DriverError) !void {
        try self.replies.append(self.allocator, .{
            .key = try self.allocator.dupe(u8, key),
            .body = try self.allocator.dupe(u8, ""),
            .err = err,
        });
    }

    pub fn asTransport(self: *FakeTransport) h.Transport {
        return .{ .ptr = self, .send_fn = send };
    }

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *FakeTransport = @ptrCast(@alignCast(ptr));
        const peer = request.tls_peer orelse return error.Unauthorized;
        if (peer.port != port or !std.mem.eql(u8, peer.external_id, gateway_id)) return error.Unauthorized;
        if (request.headers.len != 1 or
            !std.mem.eql(u8, request.headers[0].name, "Authorization") or
            !std.mem.eql(u8, request.headers[0].value, self.expected_authorization)) return error.Unauthorized;
        try self.requests.append(self.allocator, .{
            .key = try self.allocator.dupe(u8, request.key),
            .body = try self.allocator.dupe(u8, request.body),
            .timeout_ms = request.timeout_ms,
        });
        for (self.replies.items) |*reply| {
            if (reply.used or !std.mem.eql(u8, reply.key, request.key)) continue;
            reply.used = true;
            if (reply.err) |err| return err;
            response.status = reply.status;
            response.body = reply.body;
            response.verified_peer_id = gateway_id;
            return;
        }
        return error.Transport;
    }

    pub fn requestCount(self: *const FakeTransport) usize {
        return self.requests.items.len;
    }

    pub fn lastRequest(self: *const FakeTransport) ?RequestRecord {
        if (self.requests.items.len == 0) return null;
        return self.requests.items[self.requests.items.len - 1];
    }
};

pub const FakeSecrets = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(Entry) = .empty,
    get_calls: usize = 0,

    pub const Entry = struct {
        scope: []const u8,
        key: []const u8,
        value: []const u8,
    };

    pub fn init(allocator: std.mem.Allocator) FakeSecrets {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *FakeSecrets) void {
        for (self.entries.items) |entry| {
            self.allocator.free(entry.scope);
            self.allocator.free(entry.key);
            self.allocator.free(entry.value);
        }
        self.entries.deinit(self.allocator);
    }

    pub fn put(self: *FakeSecrets, scope: []const u8, key: []const u8, value: []const u8) !void {
        try self.entries.append(self.allocator, .{
            .scope = try self.allocator.dupe(u8, scope),
            .key = try self.allocator.dupe(u8, key),
            .value = try self.allocator.dupe(u8, value),
        });
    }

    pub fn asSecrets(self: *FakeSecrets) h.Secrets {
        return .{ .ptr = self, .get_fn = get };
    }

    fn get(ptr: *anyopaque, reference: h.SecretRef) h.DriverError![]const u8 {
        const self: *FakeSecrets = @ptrCast(@alignCast(ptr));
        self.get_calls += 1;
        for (self.entries.items) |entry| {
            if (std.mem.eql(u8, entry.scope, reference.scope) and std.mem.eql(u8, entry.key, reference.key)) {
                return entry.value;
            }
        }
        return error.Unauthorized;
    }
};

pub const LogRecord = struct {
    level: h.LogLevel,
    message: []const u8,
};

pub const FakeLogger = struct {
    allocator: std.mem.Allocator,
    records: std.ArrayList(LogRecord) = .empty,

    pub fn init(allocator: std.mem.Allocator) FakeLogger {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *FakeLogger) void {
        for (self.records.items) |record| self.allocator.free(record.message);
        self.records.deinit(self.allocator);
    }

    pub fn asLogger(self: *FakeLogger) h.Logger {
        return .{
            .context = self,
            .write_fn = write,
            .min_level = .debug,
        };
    }

    fn write(ptr: *anyopaque, level: h.LogLevel, message: []const u8) void {
        const self: *FakeLogger = @ptrCast(@alignCast(ptr));
        const copy = self.allocator.dupe(u8, message) catch return;
        self.records.append(self.allocator, .{ .level = level, .message = copy }) catch self.allocator.free(copy);
    }

    pub fn contains(self: *const FakeLogger, needle: []const u8) bool {
        for (self.records.items) |record| {
            if (std.mem.find(u8, record.message, needle) != null) return true;
        }
        return false;
    }
};

pub const Observation = struct {
    external_device: []const u8,
    endpoint: []const u8,
    kind: h.Kind,
    value: h.Value,
    quality: h.Quality,
    observed_utc_ms: u64,
};

pub const TimedEvent = struct {
    external_device: []const u8,
    endpoint: []const u8,
    kind: h.Kind,
    value: h.Value,
    vendor_event_id: []const u8,
};

pub const RecordingSink = struct {
    allocator: std.mem.Allocator,
    allowed_kinds: ?[]const h.Kind = null,
    observations: std.ArrayList(Observation) = .empty,
    events: std.ArrayList(TimedEvent) = .empty,

    pub fn init(allocator: std.mem.Allocator, allowed_kinds: ?[]const h.Kind) RecordingSink {
        return .{ .allocator = allocator, .allowed_kinds = allowed_kinds };
    }

    pub fn deinit(self: *RecordingSink) void {
        for (self.observations.items) |obs| freeKey(self.allocator, obs.external_device, obs.endpoint);
        self.observations.deinit(self.allocator);
        for (self.events.items) |evt| {
            freeKey(self.allocator, evt.external_device, evt.endpoint);
            self.allocator.free(evt.vendor_event_id);
        }
        self.events.deinit(self.allocator);
    }

    fn freeKey(allocator: std.mem.Allocator, external_device: []const u8, endpoint: []const u8) void {
        allocator.free(external_device);
        allocator.free(endpoint);
    }

    fn kindAllowed(self: *const RecordingSink, kind: h.Kind) bool {
        const allowed = self.allowed_kinds orelse return true;
        for (allowed) |candidate| {
            if (candidate == kind) return true;
        }
        return false;
    }

    pub fn asSink(self: *RecordingSink) h.Sink {
        return .{ .ptr = self, .observe_fn = observe, .event_fn = event };
    }

    fn observe(ptr: *anyopaque, key: h.Key, value: h.Value, quality: h.Quality, observed_utc_ms: u64) h.DriverError!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ptr));
        h.validateValue(key.kind, value) catch return error.InvalidResponse;
        if (!self.kindAllowed(key.kind)) return error.InvalidResponse;
        if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
        const external_device = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(external_device);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        try self.observations.append(self.allocator, .{
            .external_device = external_device,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .value = value,
            .quality = quality,
            .observed_utc_ms = observed_utc_ms,
        });
    }

    fn event(ptr: *anyopaque, key: h.Key, value: h.Value, vendor_event_id: []const u8) h.DriverError!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ptr));
        if (vendor_event_id.len == 0) return error.InvalidResponse;
        h.validateValue(key.kind, value) catch return error.InvalidResponse;
        if (!self.kindAllowed(key.kind)) return error.InvalidResponse;
        if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
        const external_device = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(external_device);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        const id = try self.allocator.dupe(u8, vendor_event_id);
        errdefer self.allocator.free(id);
        try self.events.append(self.allocator, .{
            .external_device = external_device,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .value = value,
            .vendor_event_id = id,
        });
    }
};

pub const InventoryDevice = struct {
    external_id: []u8,
    name: []u8,
};

pub const InventoryCapability = struct {
    external_device: []u8,
    endpoint: []u8,
    kind: h.Kind,
    descriptor: h.Descriptor,
};

pub const TransactionalInventory = struct {
    allocator: std.mem.Allocator,
    allowed_kinds: ?[]const h.Kind = null,
    committed_devices: std.ArrayList(InventoryDevice) = .empty,
    committed_caps: std.ArrayList(InventoryCapability) = .empty,
    staged_devices: std.ArrayList(InventoryDevice) = .empty,
    staged_caps: std.ArrayList(InventoryCapability) = .empty,
    staging: bool = false,
    stage_calls: usize = 0,
    fail_after: ?usize = null,

    pub fn init(allocator: std.mem.Allocator, allowed_kinds: ?[]const h.Kind) TransactionalInventory {
        return .{ .allocator = allocator, .allowed_kinds = allowed_kinds };
    }

    pub fn deinit(self: *TransactionalInventory) void {
        self.freeDevices(&self.committed_devices);
        self.freeCaps(&self.committed_caps);
        self.freeDevices(&self.staged_devices);
        self.freeCaps(&self.staged_caps);
        self.committed_devices.deinit(self.allocator);
        self.committed_caps.deinit(self.allocator);
        self.staged_devices.deinit(self.allocator);
        self.staged_caps.deinit(self.allocator);
    }

    fn freeDevices(self: *TransactionalInventory, list: *std.ArrayList(InventoryDevice)) void {
        for (list.items) |device| {
            self.allocator.free(device.external_id);
            self.allocator.free(device.name);
        }
        list.clearRetainingCapacity();
    }

    fn freeCaps(self: *TransactionalInventory, list: *std.ArrayList(InventoryCapability)) void {
        for (list.items) |capability| {
            self.allocator.free(capability.external_device);
            self.allocator.free(capability.endpoint);
        }
        list.clearRetainingCapacity();
    }

    pub fn begin(self: *TransactionalInventory) void {
        self.freeDevices(&self.staged_devices);
        self.freeCaps(&self.staged_caps);
        self.staging = true;
        self.stage_calls = 0;
    }

    pub fn commit(self: *TransactionalInventory) !void {
        if (!self.staging) return error.InvalidResponse;
        self.freeDevices(&self.committed_devices);
        self.freeCaps(&self.committed_caps);
        self.committed_devices.deinit(self.allocator);
        self.committed_caps.deinit(self.allocator);
        self.committed_devices = self.staged_devices;
        self.committed_caps = self.staged_caps;
        self.staged_devices = .empty;
        self.staged_caps = .empty;
        self.staging = false;
    }

    pub fn rollback(self: *TransactionalInventory) void {
        self.freeDevices(&self.staged_devices);
        self.freeCaps(&self.staged_caps);
        self.staging = false;
    }

    pub fn asInventory(self: *TransactionalInventory) h.Inventory {
        return .{ .ptr = self, .device_fn = stageDevice, .capability_fn = stageCapability };
    }

    fn checkFail(self: *TransactionalInventory) h.DriverError!void {
        self.stage_calls += 1;
        if (self.fail_after) |limit| {
            if (self.stage_calls > limit) return error.Busy;
        }
    }

    fn stageDevice(ptr: *anyopaque, external_id: []const u8, name: []const u8) h.DriverError!void {
        const self: *TransactionalInventory = @ptrCast(@alignCast(ptr));
        if (!self.staging) return error.InvalidResponse;
        try self.checkFail();
        if (external_id.len == 0 or name.len == 0) return error.InvalidResponse;
        for (self.staged_devices.items) |device| {
            if (std.mem.eql(u8, device.external_id, external_id)) return error.InvalidResponse;
        }
        const id_copy = try self.allocator.dupe(u8, external_id);
        errdefer self.allocator.free(id_copy);
        const name_copy = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(name_copy);
        try self.staged_devices.append(self.allocator, .{ .external_id = id_copy, .name = name_copy });
    }

    fn stageCapability(ptr: *anyopaque, key: h.Key, descriptor: h.Descriptor) h.DriverError!void {
        const self: *TransactionalInventory = @ptrCast(@alignCast(ptr));
        if (!self.staging) return error.InvalidResponse;
        try self.checkFail();
        if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
        if (self.allowed_kinds) |allowed| {
            var ok = false;
            for (allowed) |kind| {
                if (kind == key.kind) ok = true;
            }
            if (!ok) return error.InvalidResponse;
        }
        h.ensureCanonical(descriptor) catch return error.InvalidResponse;
        if (descriptor.kind != key.kind) return error.InvalidResponse;
        var parent_found = false;
        for (self.staged_devices.items) |device| {
            if (std.mem.eql(u8, device.external_id, key.external_device)) parent_found = true;
        }
        if (!parent_found) return error.InvalidResponse;
        for (self.staged_caps.items) |capability| {
            if (std.mem.eql(u8, capability.external_device, key.external_device) and
                std.mem.eql(u8, capability.endpoint, key.endpoint) and
                capability.kind == key.kind)
            {
                return error.InvalidResponse;
            }
        }
        const device_copy = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(device_copy);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        try self.staged_caps.append(self.allocator, .{
            .external_device = device_copy,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .descriptor = descriptor,
        });
    }

    pub fn committedCounts(self: *const TransactionalInventory) struct { devices: usize, capabilities: usize } {
        return .{ .devices = self.committed_devices.items.len, .capabilities = self.committed_caps.items.len };
    }
};

pub const FakeFlow = struct {
    flow: h.Flow = undefined,
    next_counter: u64 = 1,
    current_token: ?h.StepToken = null,
    stale_rejections: usize = 0,

    pub fn init(self: *FakeFlow, integration_id_value: []const u8, candidate: h.Candidate) void {
        self.* = .{ .flow = undefined, .next_counter = 1, .current_token = null, .stale_rejections = 0 };
        self.flow = .{
            .ptr = self,
            .integration_id = integration_id_value,
            .candidate = candidate,
            .token_fn = nextToken,
        };
    }

    fn nextToken(ptr: *anyopaque) h.StepToken {
        const self: *FakeFlow = @ptrCast(@alignCast(ptr));
        self.next_counter += 1;
        var token: h.StepToken = std.mem.zeroes(h.StepToken);
        var counter = self.next_counter;
        var index: usize = 16;
        while (index > 0 and counter > 0) {
            index -= 1;
            token[index] = @truncate(counter);
            counter >>= 8;
        }
        self.current_token = token;
        return token;
    }

    fn checkToken(self: *FakeFlow, token: h.StepToken) h.DriverError!void {
        const current = self.current_token orelse {
            self.stale_rejections += 1;
            return error.InvalidConfig;
        };
        if (!std.mem.eql(u8, &token, &current)) {
            self.stale_rejections += 1;
            return error.InvalidConfig;
        }
    }

    pub fn validateInput(self: *FakeFlow, input: h.Input) h.DriverError!void {
        switch (input) {
            .start, .cancel => {},
            .confirmation => |confirmation| try self.checkToken(confirmation.token),
            .fields => |fields| try self.checkToken(fields.token),
            .retry => |retry| try self.checkToken(retry.token),
        }
    }

    pub fn dispatchSetup(self: *FakeFlow, comptime driver_module: type, input: h.Input) h.DriverError!h.Step {
        try self.validateInput(input);
        self.current_token = null;
        errdefer self.current_token = null;
        const step = try driver_module.Driver.setup(&self.flow, input);
        const token = stepTokenOf(step);
        const current = self.current_token orelse return error.InvalidConfig;
        if (!std.mem.eql(u8, &token, &current)) return error.InvalidConfig;
        return step;
    }
};

pub fn stepTokenOf(step: h.Step) h.StepToken {
    return switch (step) {
        .information => |value| value.token,
        .physical_button => |value| value.token,
        .form => |value| value.token,
        .selection => |value| value.token,
        .completion => |value| value.token,
        .failure => |value| value.token,
    };
}

pub const Harness = struct {
    allocator: std.mem.Allocator = undefined,
    scratch_buf: [8192]u8 = undefined,
    scratch: h.Scratch = undefined,
    clock: h.Clock = .{ .mono_ms = 1_700_000_000_000, .utc_ms = 1_700_000_000_000 },
    cancellation: h.Cancellation = .{},
    transport: FakeTransport = undefined,
    secrets: FakeSecrets = undefined,
    logger: FakeLogger = undefined,
    context: h.Context = undefined,

    pub fn init(self: *Harness, allocator: std.mem.Allocator) void {
        self.allocator = allocator;
        self.scratch = h.Scratch.init(&self.scratch_buf);
        self.transport = FakeTransport.init(allocator);
        self.secrets = FakeSecrets.init(allocator);
        self.logger = FakeLogger.init(allocator);
        self.context = .{
            .allocator = allocator,
            .scratch = &self.scratch,
            .clock = &self.clock,
            .cancellation = &self.cancellation,
            .logger = self.logger.asLogger(),
            .transport = self.transport.asTransport(),
            .secrets = self.secrets.asSecrets(),
            .ble = .{},
        };
    }

    pub fn deinit(self: *Harness) void {
        self.transport.deinit();
        self.secrets.deinit();
        self.logger.deinit();
    }

    pub fn advance(self: *Harness, delta_ms: u64) void {
        self.clock.mono_ms += delta_ms;
        self.clock.utc_ms += delta_ms;
    }
};
