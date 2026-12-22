//! Sanitized synthetic UniFi Protect captures and deterministic test fakes.
//! No real device identifiers, credentials, addresses, or network I/O.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

pub const integration_id = codec.integration_id;
pub const credential_key = codec.credential_key;
pub const endpoint = "192.0.2.30";
pub const port: u16 = codec.default_port;
pub const alternate_port: u16 = codec.alternate_port;
pub const api_key = "synthetic-unifi-protect-api-key";

pub const camera_1_id = "cam-synthetic-0001";
pub const camera_2_id = "cam-synthetic-0002";

pub const certificate_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub const other_pin = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
pub const certificate_sha256_upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
pub const certificate_sha256_colons = "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef";
pub const certificate_sha256_spaced = "0123456789abcdef \t0123456789abcdef\n0123456789abcdef\r0123456789abcdef";

pub const external_id = "nvr-synthetic-0001";
pub const tls_id = "sha256:" ++ certificate_sha256;
pub const settings = "{\"certificate_sha256\":\"" ++ certificate_sha256 ++ "\"}";
pub const settings_extra = "{\"certificate_sha256\":\"" ++ certificate_sha256 ++ "\",\"extra\":true}";
pub const settings_duplicate = "{\"certificate_sha256\":\"" ++ certificate_sha256 ++ "\",\"certificate_sha256\":\"" ++ certificate_sha256 ++ "\"}";
pub const settings_upper = "{\"certificate_sha256\":\"" ++ certificate_sha256_upper ++ "\"}";
pub const rotated_settings = "{\"certificate_sha256\":\"" ++ other_pin ++ "\"}";
pub const settings_nonstring = "{\"certificate_sha256\":7}";

const repeated_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const oversized_event_id = repeated_a ++ repeated_a ++ repeated_a ++ "aaaaaaaaaaaaaaaa";
pub const events_oversized_id = "[{\"id\":\"" ++ oversized_event_id ++ "\",\"type\":\"ring\",\"camera\":\"cam-synthetic-0001\"}]";

pub const bootstrap_valid =
    \\{
    \\  "nvr": {"id": "nvr-synthetic-0001", "name": "Synthetic Protect NVR", "version": "5.0.0-synthetic", "vendorExtra": {"ignored": true}},
    \\  "cameras": [
    \\    {
    \\      "id": "cam-synthetic-0001",
    \\      "name": "Front Door Synthetic",
    \\      "model": "UVC-G4-Doorbell-Synthetic",
    \\      "state": "CONNECTED",
    \\      "isConnected": true,
    \\      "isUpdating": false,
    \\      "isAdopted": true,
    \\      "isRecording": true,
    \\      "recordingSettings": {"enable": true, "mode": "always", "futureField": 1},
    \\      "vendorOnly": {"ignored": ["one", 2]}
    \\    },
    \\    {
    \\      "id": "cam-synthetic-0002",
    \\      "name": "Garage Synthetic",
    \\      "model": "UVC-G4-Bullet-Synthetic",
    \\      "state": "CONNECTED",
    \\      "isConnected": true,
    \\      "isUpdating": false,
    \\      "isAdopted": true,
    \\      "isRecording": false,
    \\      "recordingSettings": {"enable": true},
    \\      "futureFlag": null
    \\    }
    \\  ],
    \\  "unknownTopLevel": {"ignored": true}
    \\}
;

pub const bootstrap_statuses =
    \\{
    \\  "nvr": {"id": "nvr-synthetic-0001"},
    \\  "cameras": [
    \\    {"id":"cam-online-recording","name":"Online Recording Synthetic","model":"Cam-Model-S","state":"CONNECTED","isConnected":true,"isUpdating":false,"isAdopted":true,"isRecording":true,"recordingSettings":{"enable":true}},
    \\    {"id":"cam-online-idle","name":"Online Idle Synthetic","model":"Cam-Model-I","state":"CONNECTED","isConnected":true,"isUpdating":false,"isAdopted":true,"isRecording":false,"recordingSettings":{"enable":true}},
    \\    {"id":"cam-offline","name":"Offline Synthetic","model":"Cam-Model-O","state":"DISCONNECTED","isConnected":false,"isUpdating":false,"isAdopted":true,"isRecording":true},
    \\    {"id":"cam-upgrading","name":"Upgrading Synthetic","model":"Cam-Model-U","state":"CONNECTED","isConnected":true,"isUpdating":true,"isAdopted":true,"isRecording":true},
    \\    {"id":"cam-pending","name":"Pending Synthetic","model":"Cam-Model-P","state":"PENDING","isConnected":true,"isUpdating":false,"isAdopted":false,"isRecording":false},
    \\    {"id":"cam-disabled","name":"Disabled Synthetic","model":"Cam-Model-D","state":"CONNECTED","isConnected":true,"isUpdating":false,"isAdopted":true,"isRecording":false,"recordingSettings":{"enable":false}},
    \\    {"id":"cam-unknown","name":"Unknown Synthetic","model":"Cam-Model-X"}
    \\  ]
    \\}
;

pub const bootstrap_empty_cameras = "{\"nvr\":{\"id\":\"" ++ external_id ++ "\"},\"cameras\":[]}";
pub const bootstrap_missing_identity = "{\"nvr\":{},\"cameras\":[]}";
pub const bootstrap_wrong_identity = "{\"nvr\":{\"id\":\"another-nvr\"},\"cameras\":[]}";
pub const bootstrap_offline =
    \\{"nvr":{"id":"nvr-synthetic-0001"},"cameras":[{"id":"cam-synthetic-0001","state":"DISCONNECTED","isConnected":false}]}
;
pub const bootstrap_missing_nvr = "{\"cameras\":[]}";
pub const bootstrap_missing_cameras = "{\"nvr\":{\"id\":\"" ++ external_id ++ "\"}}";
pub const bootstrap_duplicate_key = "{\"nvr\":{\"id\":\"a\"},\"nvr\":{\"id\":\"b\"},\"cameras\":[]}";
pub const bootstrap_duplicate_camera_key = "{\"nvr\":{\"id\":\"" ++ external_id ++ "\"},\"cameras\":[{\"id\":\"cam-1\",\"id\":\"cam-2\"}]}";
pub const bootstrap_duplicate_camera_ids = "{\"nvr\":{\"id\":\"" ++ external_id ++ "\"},\"cameras\":[{\"id\":\"cam-1\"},{\"id\":\"cam-1\"}]}";
pub const bootstrap_bad_recording_settings = "{\"nvr\":{\"id\":\"" ++ external_id ++ "\"},\"cameras\":[{\"id\":\"cam-1\",\"recordingSettings\":[]}]}";

pub const events_empty = "[]";
pub const events_baseline =
    \\[
    \\  {"id":"evt-baseline-motion-0001","type":"motion","camera":"cam-synthetic-0001","start":1700000000000,"end":null},
    \\  {"id":"evt-baseline-ring-0001","type":"ring","cameraId":"cam-synthetic-0001","start":1700000000001}
    \\]
;
pub const events_new_motion_start =
    \\[{"id":"evt-motion-start-0001","type":"motion","camera":"cam-synthetic-0001","start":1700000000100,"end":null,"futureField":{"ignored":true}}]
;
pub const events_new_motion_end =
    \\[{"id":"evt-motion-end-0001","type":"motion","cameraId":"cam-synthetic-0001","start":1700000000100,"end":1700000000200}]
;
pub const events_same_id_end =
    \\[{"id":"evt-motion-start-0001","type":"motion","cameraId":"cam-synthetic-0001","start":1700000000100,"end":1700000000200}]
;
pub const events_out_of_order =
    \\[
    \\  {"id":"last","type":"motion","camera":"cam-synthetic-0001","start":400,"end":500},
    \\  {"id":"second","type":"motion","camera":"cam-synthetic-0001","start":200},
    \\  {"id":"ring-b","type":"ring","camera":"cam-synthetic-0001","start":300},
    \\  {"id":"first","type":"motion","camera":"cam-synthetic-0001","start":100,"end":200},
    \\  {"id":"ring-a","type":"doorbellRing","camera":{"id":"cam-synthetic-0001"},"start":300}
    \\]
;
pub const events_new_doorbell =
    \\[{"id":"evt-ring-0001","type":"ring","cameraId":"cam-synthetic-0001","start":1700000000300,"futureField":true}]
;
pub const events_duplicate_id =
    \\[
    \\  {"id":"evt-duplicate-0001","type":"ring","cameraId":"cam-synthetic-0001"},
    \\  {"id":"evt-duplicate-0001","type":"ring","cameraId":"cam-synthetic-0001"}
    \\]
;
pub const events_malformed_entries =
    \\[
    \\  null,
    \\  7,
    \\  "not-an-object",
    \\  {"id":"evt-missing-camera","type":"ring"},
    \\  {"id":"evt-unknown-type","type":"smartDetectZone","camera":"cam-synthetic-0001","start":1},
    \\  {"id":"evt-unknown-camera","type":"motion","camera":"cam-not-present","start":1700000000400},
    \\  {"id":"evt-bad-start","type":"motion","camera":"cam-synthetic-0001","start":[]},
    \\  {"id":"evt-valid-doorbell","type":"doorbellRing","camera":{"id":"cam-synthetic-0001","name":"ignored"}}
    \\]
;
pub const events_malformed_envelope = "{\"data\":[]}";
pub const events_duplicate_key = "[{\"id\":\"evt-1\",\"id\":\"evt-2\",\"type\":\"ring\",\"camera\":\"cam-synthetic-0001\"}]";

pub fn eventPage(allocator: std.mem.Allocator, newest: usize, count: usize) ![]u8 {
    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(allocator);
    try body.append(allocator, '[');
    for (0..count) |index| {
        if (index != 0) try body.append(allocator, ',');
        const number = newest - index;
        var buffer: [128]u8 = undefined;
        const item = try std.fmt.bufPrint(&buffer, "{{\"id\":\"ring-{d}\",\"type\":\"ring\",\"camera\":\"cam-synthetic-0001\",\"start\":{d}}}", .{ number, number });
        try body.appendSlice(allocator, item);
    }
    try body.append(allocator, ']');
    return body.toOwnedSlice(allocator);
}

pub fn manualCandidate() h.Candidate {
    return .{ .advertisement = .{ .transport = .manual } };
}

pub fn localConfig(settings_text: []const u8) h.InstanceConfig {
    return .{
        .integration_id = integration_id,
        .config_version = 1,
        .external_id = external_id,
        .endpoint = endpoint,
        .port = port,
        .secret = .{ .scope = integration_id, .key = credential_key },
        .settings = settings_text,
    };
}

// ---------------------------------------------------------------------------
// Deterministic host fakes used by the embedded tests.

pub const HeaderRecord = struct {
    name: []u8,
    value: []u8,
};

pub const PeerRecord = struct {
    endpoint: []u8,
    port: u16,
    external_id: []u8,
    certificate_sha256: ?[]u8,
};

pub const RequestRecord = struct {
    key: []u8,
    body: []u8,
    timeout_ms: u32,
    headers: []HeaderRecord,
    has_http_peer: bool,
    tls_peer: ?PeerRecord,
};

pub const FakeTransport = struct {
    allocator: std.mem.Allocator,
    expected_api_key: []const u8 = api_key,
    expected_endpoint: []const u8 = endpoint,
    expected_port: u16 = port,
    expected_external_id: []const u8 = tls_id,
    expected_certificate_sha256: []const u8 = certificate_sha256,
    verified_peer_id: ?[]const u8 = tls_id,
    replies: std.ArrayList(Reply) = .empty,
    requests: std.ArrayList(RequestRecord) = .empty,
    rejected_requests: usize = 0,
    cancel_on_send: ?*h.Cancellation = null,
    cancel_on_send_after: ?usize = null,
    clock: ?*h.Clock = null,
    elapsed_per_request_ms: u64 = 0,

    pub const Reply = struct {
        key: []u8,
        body: []u8,
        status: u16 = 200,
        err: ?h.DriverError = null,
        used: bool = false,
    };

    pub fn init(allocator: std.mem.Allocator) FakeTransport {
        return .{ .allocator = allocator };
    }

    fn freeRequest(self: *FakeTransport, request: RequestRecord) void {
        self.allocator.free(request.key);
        self.allocator.free(request.body);
        for (request.headers) |header| {
            self.allocator.free(header.name);
            self.allocator.free(header.value);
        }
        self.allocator.free(request.headers);
        if (request.tls_peer) |peer| {
            self.allocator.free(peer.endpoint);
            self.allocator.free(peer.external_id);
            if (peer.certificate_sha256) |pin| self.allocator.free(pin);
        }
    }

    pub fn deinit(self: *FakeTransport) void {
        for (self.replies.items) |reply| {
            self.allocator.free(reply.key);
            self.allocator.free(reply.body);
        }
        self.replies.deinit(self.allocator);
        for (self.requests.items) |request| self.freeRequest(request);
        self.requests.deinit(self.allocator);
        self.replies = .empty;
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

    fn copyHeaders(self: *FakeTransport, headers: []const h.TransportRequest.Header) ![]HeaderRecord {
        const result = try self.allocator.alloc(HeaderRecord, headers.len);
        var count: usize = 0;
        errdefer {
            for (result[0..count]) |header| {
                self.allocator.free(header.name);
                self.allocator.free(header.value);
            }
            self.allocator.free(result);
        }
        for (headers, 0..) |header, index| {
            const name = try self.allocator.dupe(u8, header.name);
            errdefer self.allocator.free(name);
            const value = try self.allocator.dupe(u8, header.value);
            errdefer self.allocator.free(value);
            result[index] = .{ .name = name, .value = value };
            count = index + 1;
        }
        return result;
    }

    fn copyPeer(self: *FakeTransport, peer: h.TransportRequest.TlsPeer) !PeerRecord {
        const endpoint_copy = try self.allocator.dupe(u8, peer.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        const external_copy = try self.allocator.dupe(u8, peer.external_id);
        errdefer self.allocator.free(external_copy);
        var pin_copy: ?[]u8 = null;
        if (peer.certificate_sha256) |pin| {
            pin_copy = try self.allocator.dupe(u8, pin);
        }
        return .{
            .endpoint = endpoint_copy,
            .port = peer.port,
            .external_id = external_copy,
            .certificate_sha256 = pin_copy,
        };
    }

    fn record(self: *FakeTransport, request: h.TransportRequest) !void {
        const key_copy = try self.allocator.dupe(u8, request.key);
        errdefer self.allocator.free(key_copy);
        const body_copy = try self.allocator.dupe(u8, request.body);
        errdefer self.allocator.free(body_copy);
        const headers = try self.copyHeaders(request.headers);
        errdefer {
            for (headers) |header| {
                self.allocator.free(header.name);
                self.allocator.free(header.value);
            }
            self.allocator.free(headers);
        }
        var peer_record: ?PeerRecord = null;
        errdefer {
            if (peer_record) |peer_value| {
                self.allocator.free(peer_value.endpoint);
                self.allocator.free(peer_value.external_id);
                if (peer_value.certificate_sha256) |pin| self.allocator.free(pin);
            }
        }
        if (request.tls_peer) |peer| {
            peer_record = try self.copyPeer(peer);
        }
        try self.requests.append(self.allocator, .{
            .key = key_copy,
            .body = body_copy,
            .timeout_ms = request.timeout_ms,
            .headers = headers,
            .has_http_peer = request.http_peer != null,
            .tls_peer = peer_record,
        });
    }

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *FakeTransport = @ptrCast(@alignCast(ptr));
        if (!std.mem.startsWith(u8, request.key, "GET ")) return self.reject();
        if (request.body.len != 0 or request.http_peer != null) return self.reject();
        if (!codec.isAllowedGetKey(request.key)) return self.reject();
        const peer = request.tls_peer orelse return self.reject();
        if (peer.port != self.expected_port) return self.reject();
        if (!std.mem.eql(u8, peer.endpoint, self.expected_endpoint)) return self.reject();
        if (!std.mem.eql(u8, peer.external_id, self.expected_external_id)) return error.Unauthorized;
        const pin = peer.certificate_sha256 orelse return error.Unauthorized;
        if (!std.mem.eql(u8, pin, self.expected_certificate_sha256)) return error.Unauthorized;

        if (request.headers.len != 2) return self.reject();
        var api_ok = false;
        var accept_ok = false;
        for (request.headers) |header| {
            if (std.mem.eql(u8, header.name, codec.header_api_key) and
                std.mem.eql(u8, header.value, self.expected_api_key))
            {
                if (api_ok) return self.reject();
                api_ok = true;
            } else if (std.mem.eql(u8, header.name, codec.header_accept) and
                std.mem.eql(u8, header.value, codec.accept_json))
            {
                if (accept_ok) return self.reject();
                accept_ok = true;
            } else {
                return self.reject();
            }
        }
        if (!api_ok or !accept_ok) return self.reject();

        try self.record(request);
        if (self.clock) |clock| clock.mono_ms += self.elapsed_per_request_ms;
        if (self.cancel_on_send) |cancellation| {
            if (self.cancel_on_send_after) |after| {
                if (self.requests.items.len >= after) cancellation.cancel();
            } else {
                cancellation.cancel();
            }
        }
        for (self.replies.items) |*reply| {
            if (reply.used or !std.mem.eql(u8, reply.key, request.key)) continue;
            reply.used = true;
            if (reply.err) |err| return err;
            response.* = .{
                .status = reply.status,
                .body = reply.body,
                .verified_peer_id = self.verified_peer_id,
            };
            return;
        }
        return error.Transport;
    }

    pub fn requestCount(self: *const FakeTransport) usize {
        return self.requests.items.len;
    }

    pub fn requestCountFor(self: *const FakeTransport, key: []const u8) usize {
        var count: usize = 0;
        for (self.requests.items) |request| {
            if (std.mem.eql(u8, request.key, key)) count += 1;
        }
        return count;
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
    forced_error: ?h.DriverError = null,

    pub const Entry = struct {
        scope: []u8,
        key: []u8,
        value: []u8,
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
        self.entries = .empty;
    }

    pub fn put(self: *FakeSecrets, scope: []const u8, key: []const u8, value: []const u8) !void {
        const scope_copy = try self.allocator.dupe(u8, scope);
        errdefer self.allocator.free(scope_copy);
        const key_copy = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_copy);
        const value_copy = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(value_copy);
        try self.entries.append(self.allocator, .{
            .scope = scope_copy,
            .key = key_copy,
            .value = value_copy,
        });
    }

    pub fn asSecrets(self: *FakeSecrets) h.Secrets {
        return .{ .ptr = self, .get_fn = get };
    }

    fn get(ptr: *anyopaque, reference: h.SecretRef) h.DriverError![]const u8 {
        const self: *FakeSecrets = @ptrCast(@alignCast(ptr));
        self.get_calls += 1;
        if (self.forced_error) |err| return err;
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
    message: []u8,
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
    external_device: []u8,
    endpoint: []u8,
    kind: h.Kind,
    value: h.Value,
    quality: h.Quality,
    observed_utc_ms: u64,
};

pub const TimedEvent = struct {
    external_device: []u8,
    endpoint: []u8,
    kind: h.Kind,
    value: h.Value,
    vendor_event_id: []u8,
};

pub const RecordingSink = struct {
    allocator: std.mem.Allocator,
    allowed_kinds: ?[]const h.Kind = null,
    observations: std.ArrayList(Observation) = .empty,
    events: std.ArrayList(TimedEvent) = .empty,
    cancel_on_observe: ?*h.Cancellation = null,
    cancel_on_event: ?*h.Cancellation = null,
    reject_event_at: ?usize = null,

    pub fn init(allocator: std.mem.Allocator, allowed_kinds: ?[]const h.Kind) RecordingSink {
        return .{ .allocator = allocator, .allowed_kinds = allowed_kinds };
    }

    pub fn deinit(self: *RecordingSink) void {
        for (self.observations.items) |observation| {
            self.allocator.free(observation.external_device);
            self.allocator.free(observation.endpoint);
            if (observation.value == .symbol) self.allocator.free(observation.value.symbol);
        }
        self.observations.deinit(self.allocator);
        for (self.events.items) |recorded_event| {
            self.allocator.free(recorded_event.external_device);
            self.allocator.free(recorded_event.endpoint);
            self.allocator.free(recorded_event.vendor_event_id);
        }
        self.events.deinit(self.allocator);
        self.observations = .empty;
        self.events = .empty;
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
        if (self.cancel_on_observe) |flag| flag.cancel();
    }

    fn event(ptr: *anyopaque, key: h.Key, value: h.Value, vendor_event_id: []const u8) h.DriverError!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ptr));
        if (self.reject_event_at == self.events.items.len) return error.Busy;
        if (vendor_event_id.len == 0 or vendor_event_id.len > codec.max_vendor_event_id_len) return error.InvalidResponse;
        h.validateValue(key.kind, value) catch return error.InvalidResponse;
        if (!self.kindAllowed(key.kind)) return error.InvalidResponse;
        if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
        const external_device = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(external_device);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        const id_copy = try self.allocator.dupe(u8, vendor_event_id);
        errdefer self.allocator.free(id_copy);
        try self.events.append(self.allocator, .{
            .external_device = external_device,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .value = value,
            .vendor_event_id = id_copy,
        });
        if (self.cancel_on_event) |flag| flag.cancel();
    }

    pub fn find(self: *const RecordingSink, external_device: []const u8, kind: h.Kind) ?Observation {
        for (self.observations.items) |observation| {
            if (std.mem.eql(u8, observation.external_device, external_device) and observation.kind == kind) {
                return observation;
            }
        }
        return null;
    }

    pub fn findWithEndpoint(self: *const RecordingSink, external_device: []const u8, target_endpoint: []const u8, kind: h.Kind) ?Observation {
        for (self.observations.items) |observation| {
            if (std.mem.eql(u8, observation.external_device, external_device) and
                std.mem.eql(u8, observation.endpoint, target_endpoint) and observation.kind == kind)
            {
                return observation;
            }
        }
        return null;
    }

    pub fn countKind(self: *const RecordingSink, kind: h.Kind) usize {
        var count: usize = 0;
        for (self.observations.items) |observation| {
            if (observation.kind == kind) count += 1;
        }
        return count;
    }

    /// Returns the newest event matching the device, endpoint, and kind.
    pub fn findEvent(self: *const RecordingSink, external_device: []const u8, target_endpoint: []const u8, kind: h.Kind) ?TimedEvent {
        var index = self.events.items.len;
        while (index > 0) {
            index -= 1;
            const recorded_event = self.events.items[index];
            if (std.mem.eql(u8, recorded_event.external_device, external_device) and
                std.mem.eql(u8, recorded_event.endpoint, target_endpoint) and recorded_event.kind == kind)
            {
                return recorded_event;
            }
        }
        return null;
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

    fn stageDevice(ptr: *anyopaque, device_external_id: []const u8, name: []const u8) h.DriverError!void {
        const self: *TransactionalInventory = @ptrCast(@alignCast(ptr));
        if (!self.staging) return error.InvalidResponse;
        self.stage_calls += 1;
        if (device_external_id.len == 0 or name.len == 0) return error.InvalidResponse;
        for (self.staged_devices.items) |device| {
            if (std.mem.eql(u8, device.external_id, device_external_id)) return error.InvalidResponse;
        }
        const id_copy = try self.allocator.dupe(u8, device_external_id);
        errdefer self.allocator.free(id_copy);
        const name_copy = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(name_copy);
        try self.staged_devices.append(self.allocator, .{ .external_id = id_copy, .name = name_copy });
    }

    fn stageCapability(ptr: *anyopaque, key: h.Key, descriptor: h.Descriptor) h.DriverError!void {
        const self: *TransactionalInventory = @ptrCast(@alignCast(ptr));
        if (!self.staging) return error.InvalidResponse;
        self.stage_calls += 1;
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
                std.mem.eql(u8, capability.endpoint, key.endpoint) and capability.kind == key.kind)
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

    pub fn hasCapability(self: *const TransactionalInventory, device_external_id: []const u8, target_endpoint: []const u8, kind: h.Kind) bool {
        for (self.committed_caps.items) |capability| {
            if (std.mem.eql(u8, capability.external_device, device_external_id) and
                std.mem.eql(u8, capability.endpoint, target_endpoint) and capability.kind == kind)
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

    pub fn dispatchSetup(self: *FakeFlow, comptime driver_module: type, input: h.Input) h.DriverError!h.Step {
        switch (input) {
            .start, .cancel => {},
            .confirmation => |value| try self.checkToken(value.token),
            .fields => |value| try self.checkToken(value.token),
            .retry => |value| try self.checkToken(value.token),
        }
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
    secrets: FakeSecrets = undefined,
    logger: FakeLogger = undefined,
    context: h.Context = undefined,

    pub fn init(self: *Harness, allocator: std.mem.Allocator) void {
        self.allocator = allocator;
        self.scratch = h.Scratch.init(&self.scratch_buf);
        self.transport = FakeTransport.init(allocator);
        self.transport.clock = &self.clock;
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

    pub fn putSecret(self: *Harness) !void {
        try self.secrets.put(integration_id, credential_key, api_key);
    }

    pub fn advance(self: *Harness, delta_ms: u64) void {
        self.clock.mono_ms += delta_ms;
        self.clock.utc_ms += delta_ms;
    }
};
