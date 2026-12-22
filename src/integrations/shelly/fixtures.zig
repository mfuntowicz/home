//! Synthetic Shelly Gen2 energy-meter fixtures and deterministic host fakes.
//! All identifiers, addresses and measurements are synthetic and use
//! documentation ranges. No network I/O occurs here.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

pub const integration_id = codec.integration_id;
pub const service_type = codec.service_type;
pub const device_id = "shellyproem50-001122334455";
pub const other_device_id = "shellyproem50-001122334466";
pub const device_name = "Utility panel";
pub const app = "ProEM";
pub const model = "SPEM-002CEBEU50";
pub const other_app = "ShellyEM";
pub const other_model = "SHEM-3";
pub const endpoint = "192.0.2.40";
pub const port: u16 = codec.http_port;

pub const settings =
    "{\"local_opt_in\":true,\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\"}";
pub const settings_other_app =
    "{\"local_opt_in\":true,\"app\":\"ShellyEM\",\"model\":\"SHEM-3\"}";
pub const settings_no_opt_in =
    "{\"local_opt_in\":false,\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\"}";
pub const settings_missing_opt_in =
    "{\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\"}";
pub const settings_duplicate_key =
    "{\"local_opt_in\":true,\"app\":\"ProEM\",\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\"}";
pub const settings_unknown_field =
    "{\"local_opt_in\":true,\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\",\"script\":\"x\"}";

pub const discovery_txt = "gen=2\napp=ProEM\nver=1.2.0\nmac=001122334455";
pub const discovery_txt_semicolon = "gen=2;app=ProEM;ver=1.2.0";
pub const discovery_txt_gen1 = "gen=1\napp=ProEM\nver=1.2.0";
pub const discovery_txt_missing_gen = "app=ProEM\nver=1.2.0";
pub const discovery_txt_missing_app = "gen=2\nver=1.2.0";
pub const discovery_txt_app_unsupported = "gen=2\napp=Plus1PM";
pub const discovery_txt_duplicate_gen = "gen=2\napp=ProEM\ngen=2";

pub const device_info =
    \\{"name":"Utility panel","id":"shellyproem50-001122334455","mac":"001122334455","model":"SPEM-002CEBEU50","gen":2,"fw_id":"20240101","ver":"1.2.0","app":"ProEM","auth_en":false,"auth_domain":null}
;
pub const device_info_unnamed =
    \\{"id":"shellyproem50-001122334455","mac":"001122334455","model":"SPEM-002CEBEU50","gen":2,"fw_id":"20240101","ver":"1.2.0","app":"ProEM","auth_en":false}
;
pub const device_info_non_proem =
    \\{"id":"shellyproem50-001122334466","mac":"001122334466","model":"SHEM-3","gen":2,"fw_id":"20240101","ver":"1.2.0","app":"ShellyEM","auth_en":false}
;
pub const device_info_other_id =
    \\{"name":"Utility panel","id":"shellyproem50-001122334466","model":"SPEM-002CEBEU50","gen":2,"app":"ProEM","auth_en":false}
;
pub const device_info_auth_enabled =
    \\{"name":"Utility panel","id":"shellyproem50-001122334455","model":"SPEM-002CEBEU50","gen":2,"app":"ProEM","auth_en":true}
;
pub const device_info_gen1 =
    \\{"id":"shellyproem50-001122334455","model":"SPEM-002CEBEU50","gen":1,"app":"ProEM","auth_en":false}
;
pub const device_info_gen10 =
    \\{"id":"shellyproem50-001122334455","model":"SPEM-002CEBEU50","gen":10,"app":"ProEM","auth_en":false}
;
pub const device_info_unsupported_app =
    \\{"id":"shellyproem50-001122334455","model":"SPSW-001PE16EU","gen":2,"app":"Plus1PM","auth_en":false}
;
pub const device_info_malformed = "{\"id\":\"shellyproem50-001122334455\",";
pub const device_info_duplicate_field =
    \\{"id":"shellyproem50-001122334455","app":"ProEM","app":"ProEM","model":"SPEM-002CEBEU50","gen":2,"auth_en":false}
;

// Channels deliberately appear out of numeric order. Channel 0 models a
// solar-production/exporting meter (negative net power, returned energy above
// forward energy); channel 1 models home consumption.
pub const status_two_channels =
    \\{
    \\  "sys": {"device": {"name": "Utility panel"}},
    \\  "em1:1": {"id": 1, "act_power": 789.6, "voltage": 230.2},
    \\  "em1data:1": {"id": 1, "total_act_energy": 1500.4, "total_act_ret_energy": 0.0},
    \\  "em1:0": {"id": 0, "act_power": -456.6, "voltage": 230.1},
    \\  "em1data:0": {"id": 0, "total_act_energy": 100.4, "total_act_ret_energy": 250.5}
    \\}
;
pub const status_integer =
    \\{"em1:0":{"id":0,"act_power":42},"em1data:0":{"id":0,"total_act_energy":7,"total_act_ret_energy":3}}
;
pub const status_empty = "{}";
pub const status_no_channels =
    \\{"sys":{"device":{"name":"Utility panel"}},"wifi":{}}
;
pub const status_malformed = "{\"em1:0\":{\"act_power\":1},";
pub const status_missing_em1data =
    \\{"em1:0":{"act_power":10},"em1:1":{"act_power":20},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1}}
;
pub const status_missing_act_power =
    \\{"em1:0":{"id":0},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1}}
;
pub const status_missing_total_act_energy =
    \\{"em1:0":{"act_power":10},"em1data:0":{"total_act_ret_energy":1}}
;
pub const status_missing_total_act_ret_energy =
    \\{"em1:0":{"act_power":10},"em1data:0":{"total_act_energy":1}}
;
pub const status_negative_energy =
    \\{"em1:0":{"act_power":10},"em1data:0":{"total_act_energy":-1.0,"total_act_ret_energy":1}}
;
pub const status_negative_returned =
    \\{"em1:0":{"act_power":10},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":-0.1}}
;
pub const status_power_overflow =
    \\{"em1:0":{"act_power":1e30},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1}}
;
pub const status_power_too_high =
    \\{"em1:0":{"act_power":100001},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1}}
;
pub const status_power_too_low =
    \\{"em1:0":{"act_power":-100001},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1}}
;
pub const status_energy_overflow =
    \\{"em1:0":{"act_power":1},"em1data:0":{"total_act_energy":1000000000001,"total_act_ret_energy":1}}
;
pub const status_returned_overflow =
    \\{"em1:0":{"act_power":1},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1000000000001}}
;
pub const status_wrong_type =
    \\{"em1:0":{"act_power":"10"},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1}}
;
pub const status_duplicate_field =
    \\{"em1:0":{"act_power":10,"act_power":20},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1}}
;
pub const status_bad_index =
    \\{"em1:00":{"act_power":10},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1}}
;
pub const status_orphan_data =
    \\{"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1}}
;
pub const status_second_channel_negative =
    \\{"em1:0":{"act_power":10},"em1data:0":{"total_act_energy":5,"total_act_ret_energy":2},"em1:1":{"act_power":20},"em1data:1":{"total_act_energy":6,"total_act_ret_energy":-1}}
;
pub const status_too_many_channels =
    \\{
    \\  "em1:0":{"act_power":1},"em1data:0":{"total_act_energy":1,"total_act_ret_energy":1},
    \\  "em1:1":{"act_power":1},"em1data:1":{"total_act_energy":1,"total_act_ret_energy":1},
    \\  "em1:2":{"act_power":1},"em1data:2":{"total_act_energy":1,"total_act_ret_energy":1},
    \\  "em1:3":{"act_power":1},"em1data:3":{"total_act_energy":1,"total_act_ret_energy":1},
    \\  "em1:4":{"act_power":1},"em1data:4":{"total_act_energy":1,"total_act_ret_energy":1},
    \\  "em1:5":{"act_power":1},"em1data:5":{"total_act_energy":1,"total_act_ret_energy":1},
    \\  "em1:6":{"act_power":1},"em1data:6":{"total_act_energy":1,"total_act_ret_energy":1},
    \\  "em1:7":{"act_power":1},"em1data:7":{"total_act_energy":1,"total_act_ret_energy":1},
    \\  "em1:8":{"act_power":1},"em1data:8":{"total_act_energy":1,"total_act_ret_energy":1}
    \\}
;

pub fn localConfig(settings_text: []const u8) h.InstanceConfig {
    return .{
        .integration_id = integration_id,
        .config_version = 1,
        .external_id = device_id,
        .endpoint = endpoint,
        .port = port,
        .secret = null,
        .settings = settings_text,
    };
}

pub fn discoveredCandidate() h.Candidate {
    return .{
        .advertisement = .{
            .transport = .mdns,
            .interface = "eth0",
            .service_type = service_type,
            // Normalized DNS instance names carry a trailing dot; the stable
            // device-id hint derived from identify does not.
            .instance_name = device_id ++ ".",
            .addresses = &.{endpoint},
            .port = port,
            .attributes = discovery_txt,
        },
        .hint = .{ .external_id = device_id, .model = app },
    };
}

// ---------------------------------------------------------------------------
// Deterministic host fakes used by the module tests.

pub const FakeTransport = struct {
    allocator: std.mem.Allocator,
    replies: std.ArrayList(Reply) = .empty,
    requests: std.ArrayList(RequestRecord) = .empty,
    on_send: ?*const fn (*FakeTransport) void = null,
    cancel_on_send: ?*h.Cancellation = null,
    expected_endpoint: ?[]const u8 = endpoint,
    reject_endpoint: ?[]const u8 = null,
    rejected_requests: usize = 0,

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
        endpoint: []const u8,
        port: u16,
        headers: usize,
        has_tls: bool,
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
        self.replies = .empty;
        for (self.requests.items) |entry| {
            self.allocator.free(entry.key);
            self.allocator.free(entry.body);
            self.allocator.free(entry.endpoint);
        }
        self.requests.deinit(self.allocator);
        self.requests = .empty;
    }

    pub fn script(self: *FakeTransport, key: []const u8, status: u16, body: []const u8) !void {
        const key_copy = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_copy);
        const body_copy = try self.allocator.dupe(u8, body);
        errdefer self.allocator.free(body_copy);
        try self.replies.append(self.allocator, .{
            .key = key_copy,
            .body = body_copy,
            .status = status,
        });
    }

    pub fn scriptError(self: *FakeTransport, key: []const u8, err: h.DriverError) !void {
        const key_copy = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_copy);
        const body_copy = try self.allocator.dupe(u8, "");
        errdefer self.allocator.free(body_copy);
        try self.replies.append(self.allocator, .{
            .key = key_copy,
            .body = body_copy,
            .err = err,
        });
    }

    pub fn clearReplies(self: *FakeTransport) void {
        for (self.replies.items) |reply| {
            self.allocator.free(reply.key);
            self.allocator.free(reply.body);
        }
        self.replies.clearRetainingCapacity();
    }

    pub fn asTransport(self: *FakeTransport) h.Transport {
        return .{ .ptr = self, .send_fn = send, .simulated = true };
    }

    fn reject(self: *FakeTransport) h.DriverError {
        self.rejected_requests += 1;
        return error.InvalidConfig;
    }

    fn record(self: *FakeTransport, request: h.TransportRequest, peer: h.TransportRequest.HttpPeer) !void {
        const key_copy = try self.allocator.dupe(u8, request.key);
        errdefer self.allocator.free(key_copy);
        const body_copy = try self.allocator.dupe(u8, request.body);
        errdefer self.allocator.free(body_copy);
        const endpoint_copy = try self.allocator.dupe(u8, peer.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        try self.requests.append(self.allocator, .{
            .key = key_copy,
            .body = body_copy,
            .timeout_ms = request.timeout_ms,
            .endpoint = endpoint_copy,
            .port = peer.port,
            .headers = request.headers.len,
            .has_tls = request.tls_peer != null,
        });
    }

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *FakeTransport = @ptrCast(@alignCast(ptr));
        if (request.headers.len != 0 or request.tls_peer != null) return self.reject();
        if (!std.mem.startsWith(u8, request.key, "GET ") or request.body.len != 0) return self.reject();
        if (!std.mem.eql(u8, request.key, codec.rpc_get_device_info) and
            !std.mem.eql(u8, request.key, codec.rpc_get_status)) return self.reject();
        const peer = request.http_peer orelse return self.reject();
        if (peer.port != codec.http_port) return self.reject();
        if (!codec.validEndpoint(peer.endpoint)) return self.reject();
        if (self.expected_endpoint) |expected| {
            if (!std.mem.eql(u8, peer.endpoint, expected)) return self.reject();
        }

        try self.record(request, peer);
        if (self.on_send) |hook| hook(self);
        if (self.cancel_on_send) |cancellation| cancellation.cancel();
        if (self.reject_endpoint) |rejected| {
            if (std.mem.eql(u8, rejected, peer.endpoint)) return error.Offline;
        }
        for (self.replies.items) |*reply| {
            if (reply.used or !std.mem.eql(u8, reply.key, request.key)) continue;
            reply.used = true;
            if (reply.err) |err| return err;
            response.* = .{ .status = reply.status, .body = reply.body };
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

    pub fn lastRequestFor(self: *const FakeTransport, key: []const u8) ?RequestRecord {
        var index = self.requests.items.len;
        while (index > 0) {
            index -= 1;
            if (std.mem.eql(u8, self.requests.items[index].key, key)) return self.requests.items[index];
        }
        return null;
    }

    pub fn requestCountFor(self: *const FakeTransport, key: []const u8) usize {
        var count: usize = 0;
        for (self.requests.items) |entry| {
            if (std.mem.eql(u8, entry.key, key)) count += 1;
        }
        return count;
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
        self.records = .empty;
    }

    pub fn asLogger(self: *FakeLogger) h.Logger {
        return .{ .context = self, .write_fn = write, .min_level = .debug };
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

    pub fn clear(self: *FakeLogger) void {
        for (self.records.items) |record| self.allocator.free(record.message);
        self.records.clearRetainingCapacity();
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

pub const RecordingSink = struct {
    allocator: std.mem.Allocator,
    allowed_kinds: ?[]const h.Kind = null,
    observations: std.ArrayList(Observation) = .empty,
    fail_after: ?usize = null,

    pub fn init(allocator: std.mem.Allocator, allowed_kinds: ?[]const h.Kind) RecordingSink {
        return .{ .allocator = allocator, .allowed_kinds = allowed_kinds };
    }

    pub fn deinit(self: *RecordingSink) void {
        for (self.observations.items) |obs| {
            self.allocator.free(obs.external_device);
            self.allocator.free(obs.endpoint);
            if (obs.value == .symbol) self.allocator.free(obs.value.symbol);
        }
        self.observations.deinit(self.allocator);
        self.observations = .empty;
    }

    fn kindAllowed(self: *const RecordingSink, kind: h.Kind) bool {
        const allowed = self.allowed_kinds orelse return true;
        for (allowed) |candidate| {
            if (candidate == kind) return true;
        }
        return false;
    }

    pub fn asSink(self: *RecordingSink) h.Sink {
        return .{ .ptr = self, .observe_fn = observe };
    }

    fn observe(ptr: *anyopaque, key: h.Key, value: h.Value, quality: h.Quality, observed_utc_ms: u64) h.DriverError!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ptr));
        if (self.fail_after) |limit| {
            if (self.observations.items.len >= limit) return error.Busy;
        }
        h.validateValue(key.kind, value) catch return error.InvalidResponse;
        if (!self.kindAllowed(key.kind)) return error.InvalidResponse;
        if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
        const external_device = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(external_device);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        var owned_value = value;
        if (value == .symbol) {
            const symbol = try self.allocator.dupe(u8, value.symbol);
            errdefer self.allocator.free(symbol);
            owned_value = .{ .symbol = symbol };
        }
        try self.observations.append(self.allocator, .{
            .external_device = external_device,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .value = owned_value,
            .quality = quality,
            .observed_utc_ms = observed_utc_ms,
        });
    }

    pub fn find(self: *const RecordingSink, external_device: []const u8, kind: h.Kind) ?Observation {
        for (self.observations.items) |obs| {
            if (std.mem.eql(u8, obs.external_device, external_device) and obs.kind == kind) return obs;
        }
        return null;
    }

    pub fn countKind(self: *const RecordingSink, kind: h.Kind) usize {
        var total: usize = 0;
        for (self.observations.items) |obs| {
            if (obs.kind == kind) total += 1;
        }
        return total;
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
    }

    fn freeDevices(self: *TransactionalInventory, list: *std.ArrayList(InventoryDevice)) void {
        for (list.items) |device| {
            self.allocator.free(device.external_id);
            self.allocator.free(device.name);
        }
        list.deinit(self.allocator);
        list.* = .empty;
    }

    fn freeCaps(self: *TransactionalInventory, list: *std.ArrayList(InventoryCapability)) void {
        for (list.items) |capability| {
            self.allocator.free(capability.external_device);
            self.allocator.free(capability.endpoint);
        }
        list.deinit(self.allocator);
        list.* = .empty;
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

    fn stageDevice(ptr: *anyopaque, external_id_arg: []const u8, name: []const u8) h.DriverError!void {
        const self: *TransactionalInventory = @ptrCast(@alignCast(ptr));
        if (!self.staging) return error.InvalidResponse;
        try self.checkFail();
        if (external_id_arg.len == 0 or name.len == 0) return error.InvalidResponse;
        for (self.staged_devices.items) |device| {
            if (std.mem.eql(u8, device.external_id, external_id_arg)) return error.InvalidResponse;
        }
        const id_copy = try self.allocator.dupe(u8, external_id_arg);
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

    pub fn hasCapability(self: *const TransactionalInventory, device_id_value: []const u8, endpoint_value: []const u8, kind: h.Kind) bool {
        for (self.committed_caps.items) |capability| {
            if (std.mem.eql(u8, capability.external_device, device_id_value) and
                std.mem.eql(u8, capability.endpoint, endpoint_value) and
                capability.kind == kind)
            {
                return true;
            }
        }
        return false;
    }
};

pub const FakeFlow = struct {
    flow: h.Flow = undefined,
    scratch_buf: [64 * 1024]u8 = undefined,
    scratch: h.Scratch = undefined,
    next_counter: u64 = 1,
    current_token: ?h.StepToken = null,
    stale_rejections: usize = 0,

    pub fn init(self: *FakeFlow, integration_id_arg: []const u8, candidate: h.Candidate) void {
        self.* = .{ .flow = undefined, .next_counter = 1, .current_token = null, .stale_rejections = 0 };
        self.scratch = h.Scratch.init(&self.scratch_buf);
        self.flow = .{
            .ptr = self,
            .integration_id = integration_id_arg,
            .candidate = candidate,
            .token_fn = nextToken,
            .allocator = self.scratch.allocator(),
            .transport = .{ .simulated = true },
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
        self.scratch.reset();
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
    scratch_buf: [64 * 1024]u8 = undefined,
    scratch: h.Scratch = undefined,
    clock: h.Clock = .{ .mono_ms = 1_700_000_000_000, .utc_ms = 1_700_000_000_000 },
    cancellation: h.Cancellation = .{},
    transport: FakeTransport = undefined,
    logger: FakeLogger = undefined,
    context: h.Context = undefined,

    pub fn init(self: *Harness, allocator: std.mem.Allocator) void {
        self.allocator = allocator;
        self.scratch = h.Scratch.init(&self.scratch_buf);
        self.transport = FakeTransport.init(allocator);
        self.logger = FakeLogger.init(allocator);
        self.context = .{
            .allocator = allocator,
            .scratch = &self.scratch,
            .clock = &self.clock,
            .cancellation = &self.cancellation,
            .logger = self.logger.asLogger(),
            .transport = self.transport.asTransport(),
            .secrets = .{},
            .ble = .{},
        };
    }

    pub fn deinit(self: *Harness) void {
        self.transport.deinit();
        self.logger.deinit();
    }

    pub fn advance(self: *Harness, delta_ms: u64) void {
        self.clock.mono_ms += delta_ms;
        self.clock.utc_ms += delta_ms;
    }
};

test "fixtures use canonical descriptors and local-only endpoints" {
    try std.testing.expectEqualStrings("shelly", integration_id);
    try std.testing.expectEqualStrings("192.0.2.40", endpoint);
    try std.testing.expectEqual(@as(u16, 80), port);
    try std.testing.expectEqualStrings(
        "{\"local_opt_in\":true,\"app\":\"ProEM\",\"model\":\"SPEM-002CEBEU50\"}",
        settings,
    );
    for ([_]h.Kind{ .power_flow, .energy, .energy_returned }) |kind| {
        try h.ensureCanonical(h.descriptor(kind));
    }
}
