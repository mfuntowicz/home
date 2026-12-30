//! Sanitized synthetic UniFi Network captures and deterministic host fakes.
//! Every identifier, address, credential and message is synthetic and uses
//! documentation ranges. No network I/O occurs in this module.

const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

pub const integration_id = codec.integration_id;
pub const host = "192.0.2.55";
pub const port: u16 = 8443;
pub const api_key = "synthetic-unifi-api-key-0123456789abcdef";
pub const certificate_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub const external_id = "synthetic-gw-0001";
pub const tls_id = "sha256:" ++ certificate_sha256;
pub const other_pin = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
pub const rotated_settings = "{\"certificate_sha256\":\"" ++ other_pin ++ "\"}";
pub const settings = "{\"certificate_sha256\":\"" ++ certificate_sha256 ++ "\"}";

pub const gateway_mac_hex = "021122334401";
pub const ap_mac_hex = "021122334402";
pub const switch_mac_hex = "021122334403";
pub const other_mac_hex = "021122334404";

pub const gateway_mac = "02:11:22:33:44:01";
pub const ap_mac = "02:11:22:33:44:02";
pub const switch_mac = "02:11:22:33:44:03";
pub const other_mac = "02:11:22:33:44:04";

pub const gateway_id = "device:" ++ gateway_mac_hex;
pub const ap_id = "device:" ++ ap_mac_hex;
pub const switch_id = "device:" ++ switch_mac_hex;
pub const other_id = "device:" ++ other_mac_hex;
pub const port1_id = "device:" ++ switch_mac_hex ++ ":port:1";
pub const port2_id = "device:" ++ switch_mac_hex ++ ":port:2";
pub const port3_id = "device:" ++ switch_mac_hex ++ ":port:3";

pub const event_ap_id = "synthetic-event-0001";
pub const event_switch_id = "synthetic-event-0002";
pub const event_wan_id = "synthetic-wan-0001";
pub const event_new_ap_id = "synthetic-event-0003";
pub const event_new_switch_id = "synthetic-event-0004";
pub const event_new_other_id = "synthetic-event-0005";
pub const event_new_gateway_id = "synthetic-event-0006";

/// One synthetic gateway, AP, switch (with three ports) and camera-like device.
/// Unknown vendor fields are intentional.
pub const devices_json =
    \\{"meta":{"rc":"ok","vendor":"synthetic"},"data":[
    \\{"_id":"synthetic-gw-0001","mac":"02:11:22:33:44:01","name":"Synthetic Gateway","model":"UDM-Pro","type":"udm","state":1,"adopted":true,"upgrading":false,"ip":"192.0.2.55","version":"4.0.0-synthetic","extra_vendor":{"channel":"synthetic"}},
    \\{"_id":"synthetic-ap-0002","mac":"02:11:22:33:44:02","name":"Synthetic AP","model":"UAP-Synthetic","type":"uap","state":1,"adopted":true,"upgrading":false,"ip":"192.0.2.56","vap_table":[]},
    \\{"_id":"synthetic-sw-0003","mac":"02:11:22:33:44:03","name":"Synthetic Switch","model":"USW-Synthetic","type":"usw","state":1,"adopted":true,"upgrading":false,"ip":"192.0.2.57","port_table":[
    \\{"port_idx":1,"name":"Port 1","enable":true,"up":true,"speed":1000,"poe_mode":"off"},
    \\{"port_idx":2,"name":"Port 2","enable":false,"up":false,"speed":0},
    \\{"port_idx":3,"name":"Port 3","enable":true,"up":false,"speed":100}
    \\]},
    \\{"_id":"synthetic-cam-0004","mac":"02:11:22:33:44:04","name":"Synthetic Camera","model":"UVC-Synthetic","type":"uvc","state":0,"adopted":true,"upgrading":false,"ip":"192.0.2.58"}
    \\]}
;

/// Covers pending, upgrading, offline and online derivation.
pub const devices_status_variants_json =
    \\{"meta":{"rc":"ok"},"data":[
    \\{"_id":"synthetic-gw-0001","mac":"02:11:22:33:44:01","name":"Synthetic Gateway","model":"UDM-Pro","type":"udm","state":1,"adopted":false,"upgrading":false},
    \\{"mac":"02:11:22:33:44:02","name":"Synthetic AP","model":"UAP-Synthetic","type":"uap","state":1,"adopted":true,"upgrading":true},
    \\{"mac":"02:11:22:33:44:03","name":"Synthetic Switch","model":"USW-Synthetic","type":"usw","state":0,"adopted":true,"upgrading":false},
    \\{"mac":"02:11:22:33:44:04","name":"Synthetic Camera","model":"UVC-Synthetic","type":"uvc","state":1,"adopted":true,"upgrading":false}
    \\]}
;

pub const devices_lifecycle_json =
    \\{"data":[
    \\{"mac":"021122334400","model":"UAP","state":0,"adopted":true},
    \\{"mac":"021122334401","model":"UAP","state":1,"adopted":true},
    \\{"mac":"021122334402","model":"UAP","state":2,"adopted":true},
    \\{"mac":"021122334403","model":"UAP","state":3,"adopted":true},
    \\{"mac":"021122334404","model":"UAP","state":4,"adopted":true},
    \\{"mac":"021122334405","model":"UAP","state":5,"adopted":true},
    \\{"mac":"021122334406","model":"UAP","state":6,"adopted":true},
    \\{"mac":"021122334407","model":"UAP","state":7,"adopted":true},
    \\{"mac":"021122334408","model":"UAP","state":8,"adopted":true},
    \\{"mac":"021122334409","model":"UAP","state":9,"adopted":true},
    \\{"mac":"021122334410","model":"UAP","state":10,"adopted":true},
    \\{"mac":"021122334411","model":"UAP","state":11,"adopted":true}]}
;

pub const devices_all_ports_json =
    \\{"data":[
    \\{"_id":"synthetic-gw-0001","mac":"021122334401","model":"UDM","state":1,"adopted":true,"port_table":[{"port_idx":1,"enable":true,"up":true,"speed":2500}]},
    \\{"mac":"021122334402","model":"UAP","state":1,"adopted":false,"port_table":[{"port_idx":1,"enable":true,"up":true,"speed":1000}]},
    \\{"mac":"021122334403","model":"USW","state":0,"adopted":true,"port_table":[{"port_idx":1,"enable":true,"up":true,"speed":1000}]}]}
;

pub const devices_duplicate_key_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:11:22:33:44:01","mac":"02:11:22:33:44:01","name":"Synthetic Duplicate","model":"UDM-Pro","type":"udm","state":1,"adopted":true,"upgrading":false}]}
;
pub const devices_bad_mac_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:11:22:33:44","name":"Synthetic Bad MAC","model":"UDM-Pro","type":"udm","state":1,"adopted":true,"upgrading":false}]}
;
pub const devices_bad_state_json =
    \\{"meta":{"rc":"ok"},"data":[{"_id":"synthetic-gw-0001","mac":"02:11:22:33:44:01","name":"Synthetic Bad State","model":"UDM-Pro","type":"udm","state":99,"adopted":true,"upgrading":false}]}
;
pub const devices_missing_adopted_json =
    \\{"meta":{"rc":"ok"},"data":[{"_id":"synthetic-gw-0001","mac":"02:11:22:33:44:01","name":"Synthetic Missing","model":"UDM-Pro","type":"udm","state":1,"upgrading":false}]}
;
pub const devices_missing_model_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:11:22:33:44:01","name":"Synthetic Missing","type":"udm","state":1,"adopted":true,"upgrading":false}]}
;
pub const devices_duplicate_mac_json =
    \\{"meta":{"rc":"ok"},"data":[
    \\{"_id":"synthetic-gw-0001","mac":"02:11:22:33:44:01","name":"Synthetic One","model":"UDM-Pro","type":"udm","state":1,"adopted":true,"upgrading":false},
    \\{"mac":"02:11:22:33:44:01","name":"Synthetic Two","model":"UAP-Synthetic","type":"uap","state":1,"adopted":true,"upgrading":false}
    \\]}
;
pub const devices_malformed_json = "{\"meta\":{\"rc\":\"ok\"},\"data\":[{";
pub const devices_missing_data_json = "{\"meta\":{\"rc\":\"ok\"}}";

pub const devices_ports_out_of_order_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:11:22:33:44:03","name":"Synthetic Switch","model":"USW-Synthetic","type":"usw","state":1,"adopted":true,"upgrading":false,"port_table":[
    \\{"port_idx":3,"name":"Port 3","enable":true,"up":false,"speed":100},
    \\{"port_idx":1,"name":"Port 1","enable":true,"up":true,"speed":1000},
    \\{"port_idx":2,"enable":false,"up":false,"speed":0}
    \\]}]}
;
pub const devices_duplicate_port_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:11:22:33:44:03","name":"Synthetic Switch","model":"USW-Synthetic","type":"usw","state":1,"adopted":true,"upgrading":false,"port_table":[
    \\{"port_idx":1,"name":"Port 1","enable":true,"up":true,"speed":1000},
    \\{"port_idx":1,"name":"Port 1 Again","enable":true,"up":true,"speed":1000}
    \\]}]}
;
pub const devices_bad_port_speed_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:11:22:33:44:03","name":"Synthetic Switch","model":"USW-Synthetic","type":"usw","state":1,"adopted":true,"upgrading":false,"port_table":[
    \\{"port_idx":1,"name":"Port 1","enable":true,"up":true,"speed":-1}
    \\]}]}
;
pub const devices_bad_port_index_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:11:22:33:44:03","name":"Synthetic Switch","model":"USW-Synthetic","type":"usw","state":1,"adopted":true,"upgrading":false,"port_table":[
    \\{"port_idx":0,"name":"Port 0","enable":true,"up":true,"speed":1000}
    \\]}]}
;
pub const devices_control_name_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:11:22:33:44:04","name":"Synthetic\u0001Camera","model":"UVC-Synthetic","type":"uvc","state":1,"adopted":true,"upgrading":false}]}
;

pub const health_json =
    \\{"meta":{"rc":"ok"},"data":[
    \\{"subsystem":"wan","status":"ok","num_sta":4,"num_ap":1,"num_sw":1,"gw_version":"synthetic-1.0"},
    \\{"subsystem":"wlan","status":"ok"},
    \\{"subsystem":"vpn","status":"ok"}
    \\]}
;
pub const health_wan_error_json =
    \\{"meta":{"rc":"ok"},"data":[{"subsystem":"wan","status":"error"},{"subsystem":"wlan","status":"ok"}]}
;
pub const health_wan_unknown_json =
    \\{"meta":{"rc":"ok"},"data":[{"subsystem":"wan","status":"unknown"}]}
;
pub const health_wan_degraded_json =
    \\{"meta":{"rc":"ok"},"data":[{"subsystem":"wan","status":"warning"}]}
;
pub const health_missing_wan_json =
    \\{"meta":{"rc":"ok"},"data":[{"subsystem":"wlan","status":"ok"}]}
;
pub const health_duplicate_wan_json =
    \\{"meta":{"rc":"ok"},"data":[{"subsystem":"wan","status":"ok"},{"subsystem":"wan","status":"error"}]}
;
pub const health_duplicate_key_json =
    \\{"meta":{"rc":"ok"},"data":[{"subsystem":"wan","status":"ok","status":"error"}]}
;
pub const health_malformed_json = "{\"meta\":{\"rc\":\"ok\"},\"data\":[{";

pub const clients_json =
    \\{"meta":{"rc":"ok"},"data":[
    \\{"_id":"synthetic-client-0001","mac":"02:aa:bb:cc:dd:01","hostname":"Synthetic laptop","ap_mac":"02:11:22:33:44:02","essid":"Synthetic WLAN"},
    \\{"_id":"synthetic-client-0002","mac":"02:aa:bb:cc:dd:02","hostname":"Synthetic phone","ap_mac":"02:11:22:33:44:02"},
    \\{"_id":"synthetic-client-0003","mac":"02:aa:bb:cc:dd:03","hostname":"Synthetic desktop","sw_mac":"02:11:22:33:44:03","sw_port":1},
    \\{"_id":"synthetic-client-0004","mac":"02:aa:bb:cc:dd:04","hostname":"Synthetic camera"}
    \\]}
;
pub const clients_no_switch_json =
    \\{"meta":{"rc":"ok"},"data":[
    \\{"_id":"synthetic-client-0001","mac":"02:aa:bb:cc:dd:01","hostname":"Synthetic laptop","ap_mac":"02:11:22:33:44:02"},
    \\{"_id":"synthetic-client-0002","mac":"02:aa:bb:cc:dd:02","hostname":"Synthetic phone","ap_mac":"02:11:22:33:44:02"}
    \\]}
;
pub const clients_empty_json = "{\"meta\":{\"rc\":\"ok\"},\"data\":[]}";
pub const clients_duplicate_key_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:aa:bb:cc:dd:01","mac":"02:aa:bb:cc:dd:02"}]}
;
pub const clients_missing_mac_json =
    \\{"meta":{"rc":"ok"},"data":[{"hostname":"Synthetic laptop"}]}
;
pub const clients_bad_ap_mac_json =
    \\{"meta":{"rc":"ok"},"data":[{"mac":"02:aa:bb:cc:dd:01","ap_mac":"not-a-mac"}]}
;
pub const clients_malformed_json = "{\"meta\":{\"rc\":\"ok\"},\"data\":[{";

pub const events_initial_json =
    \\{"meta":{"rc":"ok"},"data":[
    \\{"_id":"synthetic-event-0001","key":"EVT_AP_Connected","time":1700000000000,"msg":"Synthetic AP event","ap_mac":"02:11:22:33:44:02","mac":"02:aa:bb:cc:dd:01"},
    \\{"_id":"synthetic-event-0002","key":"EVT_SW_PortLink","time":1700000001000,"sw_mac":"02:11:22:33:44:03","mac":"02:aa:bb:cc:dd:03"},
    \\{"_id":"synthetic-wan-0001","key":"EVT_GW_WAN","time":1700000002000,"msg":"Synthetic WAN event"}
    \\]}
;
pub const events_with_new_json =
    \\{"meta":{"rc":"ok"},"data":[
    \\{"_id":"synthetic-event-0001","key":"EVT_AP_Connected","time":1700000000000,"ap_mac":"02:11:22:33:44:02","mac":"02:aa:bb:cc:dd:01"},
    \\{"_id":"synthetic-event-0002","key":"EVT_SW_PortLink","time":1700000001000,"sw_mac":"02:11:22:33:44:03","mac":"02:aa:bb:cc:dd:03"},
    \\{"_id":"synthetic-wan-0001","key":"EVT_GW_WAN","time":1700000002000},
    \\{"_id":"synthetic-event-0003","key":"EVT_AP_Roam","time":1700000003000,"ap_mac":"02:11:22:33:44:02","mac":"02:aa:bb:cc:dd:01"},
    \\{"_id":"synthetic-event-0003","key":"EVT_AP_Roam","time":1700000003000,"ap_mac":"02:11:22:33:44:02","mac":"02:aa:bb:cc:dd:01"},
    \\{"_id":"synthetic-event-0004","key":"EVT_SW_PortLink","time":1700000004000,"sw_mac":"02:11:22:33:44:03","mac":"02:aa:bb:cc:dd:03"},
    \\{"_id":"synthetic-event-0005","key":"EVT_DEV_Event","time":1700000005000,"mac":"02:11:22:33:44:04"},
    \\{"_id":"synthetic-event-0006","key":"EVT_GW_Event","time":1700000006000,"msg":"Synthetic gateway event"}
    \\]}
;
pub const events_missing_id_json =
    \\{"meta":{"rc":"ok"},"data":[{"time":1700000000000,"msg":"Synthetic missing id"}]}
;
pub const events_bad_mac_json =
    \\{"meta":{"rc":"ok"},"data":[{"_id":"synthetic-event-bad","key":"EVT_Bad","ap_mac":"bad"}]}
;
pub const events_duplicate_key_json =
    \\{"meta":{"rc":"ok"},"data":[{"_id":"synthetic-event-0001","_id":"synthetic-event-0002"}]}
;
pub const events_malformed_json = "{\"meta\":{\"rc\":\"ok\"},\"data\":[{";

pub fn eventPage(allocator: std.mem.Allocator, newest: usize, count: usize) ![]u8 {
    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(allocator);
    try body.appendSlice(allocator, "{\"data\":[");
    for (0..count) |index| {
        if (index != 0) try body.append(allocator, ',');
        const number = newest - index;
        var buffer: [96]u8 = undefined;
        const item = try std.fmt.bufPrint(&buffer, "{{\"_id\":\"gw-{d}\",\"key\":\"EVT_GW_WAN\",\"time\":{d}}}", .{ number, number });
        try body.appendSlice(allocator, item);
    }
    try body.appendSlice(allocator, "]}");
    return body.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// Synthetic helper constructors for failure fixtures.

pub fn manualCandidate() h.Candidate {
    return .{ .advertisement = .{ .transport = .manual } };
}

pub fn nonManualCandidate() h.Candidate {
    return .{
        .advertisement = .{
            .transport = .mdns,
            .service_type = "_unifi._tcp.local.",
            .instance_name = "Synthetic UniFi",
            .addresses = &.{host},
            .port = port,
        },
    };
}

pub fn localConfig(settings_text: []const u8) h.InstanceConfig {
    return .{
        .integration_id = integration_id,
        .config_version = 1,
        .external_id = external_id,
        .endpoint = host,
        .port = port,
        .secret = .{ .scope = integration_id, .key = codec.secret_key },
        .settings = settings_text,
    };
}

pub fn fieldValues(
    host_value: []const u8,
    port_value: []const u8,
    api_key_value: []const u8,
    pin_value: []const u8,
) [4]h.FieldValue {
    return .{
        .{ .id = "host", .value = .{ .host = host_value } },
        .{ .id = "port", .value = .{ .text = port_value } },
        .{ .id = "api_key", .value = .{ .secret = api_key_value } },
        .{ .id = "certificate_sha256", .value = .{ .text = pin_value } },
    };
}

// ---------------------------------------------------------------------------
// Deterministic host fakes used by the module tests.

pub const FakeTransport = struct {
    allocator: std.mem.Allocator,
    replies: std.ArrayList(Reply) = .empty,
    requests: std.ArrayList(RequestRecord) = .empty,
    send_attempts: usize = 0,
    expected_endpoint: []const u8 = host,
    expected_port: u16 = port,
    expected_external_id: []const u8 = tls_id,
    expected_pin: []const u8 = certificate_sha256,
    expected_api_key: []const u8 = api_key,
    verified_peer_id: ?[]const u8 = null,
    cancel_on_send: ?*h.Cancellation = null,
    /// Zero cancels on every send when cancel_on_send is set; otherwise only
    /// after the given 1-based request count is recorded.
    cancel_after_request: usize = 0,
    clock: ?*h.Clock = null,
    elapsed_per_request_ms: u64 = 0,

    pub const Reply = struct {
        key: []u8,
        body: []u8,
        status: u16 = 200,
        err: ?h.DriverError = null,
        used: bool = false,
    };

    pub const RequestRecord = struct {
        key: []u8,
        body: []u8,
        timeout_ms: u32,
        peer_endpoint: []u8,
        peer_port: u16,
        peer_external_id: []u8,
        peer_certificate_sha256: []u8,
        has_certificate_pin: bool,
        header_count: usize,
        api_key_ok: bool,
        accept_ok: bool,
    };

    pub fn init(allocator: std.mem.Allocator) FakeTransport {
        return .{
            .allocator = allocator,
            .verified_peer_id = tls_id,
        };
    }

    pub fn deinit(self: *FakeTransport) void {
        self.clearReplies();
        self.replies.deinit(self.allocator);
        self.replies = .empty;
        for (self.requests.items) |request| {
            self.allocator.free(request.key);
            self.allocator.free(request.body);
            self.allocator.free(request.peer_endpoint);
            self.allocator.free(request.peer_external_id);
            self.allocator.free(request.peer_certificate_sha256);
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
        return .{ .ptr = self, .send_fn = send };
    }

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *FakeTransport = @ptrCast(@alignCast(ptr));
        self.send_attempts += 1;
        if (request.body.len != 0 or !std.mem.startsWith(u8, request.key, "GET ")) return error.InvalidConfig;
        if (request.http_peer != null) return error.InvalidConfig;
        const peer = request.tls_peer orelse return error.Unauthorized;
        if (!std.mem.eql(u8, peer.endpoint, self.expected_endpoint) or
            peer.port != self.expected_port or
            !std.mem.eql(u8, peer.external_id, self.expected_external_id))
        {
            return error.Unauthorized;
        }
        const supplied_pin = peer.certificate_sha256 orelse return error.Unauthorized;
        if (!std.mem.eql(u8, supplied_pin, self.expected_pin)) return error.Unauthorized;

        if (request.headers.len != 2) return error.Unauthorized;
        var api_key_ok = false;
        var accept_ok = false;
        for (request.headers) |header| {
            if (std.mem.eql(u8, header.name, codec.header_api_key) and
                std.mem.eql(u8, header.value, self.expected_api_key))
            {
                api_key_ok = true;
            } else if (std.mem.eql(u8, header.name, codec.header_accept) and
                std.mem.eql(u8, header.value, codec.header_accept_value))
            {
                accept_ok = true;
            } else {
                return error.Unauthorized;
            }
        }
        if (!api_key_ok or !accept_ok) return error.Unauthorized;

        {
            // Cleanup applies only until append transfers ownership to requests.
            const key_copy = try self.allocator.dupe(u8, request.key);
            errdefer self.allocator.free(key_copy);
            const body_copy = try self.allocator.dupe(u8, request.body);
            errdefer self.allocator.free(body_copy);
            const endpoint_copy = try self.allocator.dupe(u8, peer.endpoint);
            errdefer self.allocator.free(endpoint_copy);
            const external_copy = try self.allocator.dupe(u8, peer.external_id);
            errdefer self.allocator.free(external_copy);
            const pin_copy = try self.allocator.dupe(u8, supplied_pin);
            errdefer self.allocator.free(pin_copy);
            try self.requests.append(self.allocator, .{
                .key = key_copy,
                .body = body_copy,
                .timeout_ms = request.timeout_ms,
                .peer_endpoint = endpoint_copy,
                .peer_port = peer.port,
                .peer_external_id = external_copy,
                .peer_certificate_sha256 = pin_copy,
                .has_certificate_pin = peer.certificate_sha256 != null,
                .header_count = request.headers.len,
                .api_key_ok = api_key_ok,
                .accept_ok = accept_ok,
            });
        }

        if (self.clock) |clock| clock.mono_ms += self.elapsed_per_request_ms;
        if (self.cancel_on_send) |cancellation| {
            const count = self.requests.items.len;
            if (self.cancel_after_request == 0 or count == self.cancel_after_request) {
                cancellation.cancel();
            }
        }

        for (self.replies.items) |*reply| {
            if (reply.used or !std.mem.eql(u8, reply.key, request.key)) continue;
            reply.used = true;
            if (reply.err) |err| return err;
            response.status = reply.status;
            response.body = reply.body;
            response.verified_peer_id = self.verified_peer_id;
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

pub fn scriptEnumeration(transport: *FakeTransport) !void {
    try transport.script(codec.request_devices, 200, devices_json);
}

pub fn scriptDefaultRefresh(transport: *FakeTransport) !void {
    try transport.script(codec.request_health, 200, health_json);
    try transport.script(codec.request_devices, 200, devices_json);
    try transport.script(codec.request_clients, 200, clients_json);
    try transport.script(codec.request_events, 200, events_initial_json);
}

pub const FakeSecrets = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(Entry) = .empty,
    get_calls: usize = 0,
    get_error: ?h.DriverError = null,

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
        if (self.get_error) |err| return err;
        for (self.entries.items) |entry| {
            if (std.mem.eql(u8, entry.scope, reference.scope) and
                std.mem.eql(u8, entry.key, reference.key))
            {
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
        self.clear();
        self.records.deinit(self.allocator);
        self.records = .empty;
    }

    pub fn clear(self: *FakeLogger) void {
        for (self.records.items) |record| self.allocator.free(record.message);
        self.records.clearRetainingCapacity();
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
        self.records.append(self.allocator, .{ .level = level, .message = copy }) catch {
            self.allocator.free(copy);
        };
    }

    pub fn contains(self: *const FakeLogger, needle: []const u8) bool {
        for (self.records.items) |record| {
            if (std.mem.find(u8, record.message, needle) != null) return true;
        }
        return false;
    }
};

pub const Harness = struct {
    allocator: std.mem.Allocator = undefined,
    scratch_buffer: [64 * 1024]u8 = undefined,
    scratch: h.Scratch = undefined,
    clock: h.Clock = .{ .mono_ms = 1_700_000_000_000, .utc_ms = 1_700_000_000_000 },
    cancellation: h.Cancellation = .{},
    logger: FakeLogger = undefined,
    secrets: FakeSecrets = undefined,
    transport: FakeTransport = undefined,
    context: h.Context = undefined,

    pub fn init(self: *Harness, allocator: std.mem.Allocator) void {
        self.allocator = allocator;
        self.scratch = h.Scratch.init(&self.scratch_buffer);
        self.logger = FakeLogger.init(allocator);
        self.secrets = FakeSecrets.init(allocator);
        self.transport = FakeTransport.init(allocator);
        self.transport.clock = &self.clock;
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

    pub fn putSecret(self: *Harness, scope: []const u8, key: []const u8, value: []const u8) !void {
        try self.secrets.put(scope, key, value);
    }

    pub fn putDefaultSecret(self: *Harness) !void {
        try self.putSecret(codec.integration_id, codec.secret_key, api_key);
    }

    pub fn instanceConfig(self: *Harness) h.InstanceConfig {
        _ = self;
        return localConfig(settings);
    }

    pub fn advance(self: *Harness, delta_ms: u64) void {
        self.clock.mono_ms += delta_ms;
        self.clock.utc_ms += delta_ms;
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
        self.next_counter = 1;
        self.current_token = null;
        self.stale_rejections = 0;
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
        var token: h.StepToken = @splat(0);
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

    fn validateInput(self: *FakeFlow, input: h.Input) h.DriverError!void {
        switch (input) {
            .start, .cancel => {},
            .confirmation => |confirmation| try self.checkToken(confirmation.token),
            .fields => |fields| try self.checkToken(fields.token),
            .retry => |retry| try self.checkToken(retry.token),
        }
    }

    fn stepToken(step: h.Step) h.StepToken {
        return switch (step) {
            .information => |value| value.token,
            .physical_button => |value| value.token,
            .form => |value| value.token,
            .selection => |value| value.token,
            .completion => |value| value.token,
            .failure => |value| value.token,
        };
    }

    pub fn dispatchSetup(self: *FakeFlow, comptime driver_module: type, input: h.Input) h.DriverError!h.Step {
        try self.validateInput(input);
        self.scratch.reset();
        self.current_token = null;
        errdefer self.current_token = null;
        const step = try driver_module.Driver.setup(&self.flow, input);
        const token = stepToken(step);
        const current = self.current_token orelse return error.InvalidConfig;
        if (!std.mem.eql(u8, &token, &current)) return error.InvalidConfig;
        return step;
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

pub const EventRecord = struct {
    external_device: []u8,
    endpoint: []u8,
    kind: h.Kind,
    value: h.Value,
    vendor_event_id: []u8,
};

pub const RecordingSink = struct {
    allocator: std.mem.Allocator,
    observations: std.ArrayList(Observation) = .empty,
    events: std.ArrayList(EventRecord) = .empty,
    cancel_on_observe: ?*h.Cancellation = null,
    cancel_on_event: ?*h.Cancellation = null,
    reject_event_at: ?usize = null,

    pub fn init(allocator: std.mem.Allocator) RecordingSink {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RecordingSink) void {
        for (self.observations.items) |observation| {
            self.allocator.free(observation.external_device);
            self.allocator.free(observation.endpoint);
            if (observation.value == .symbol) self.allocator.free(observation.value.symbol);
        }
        self.observations.deinit(self.allocator);
        self.observations = .empty;
        for (self.events.items) |event_record| {
            self.allocator.free(event_record.external_device);
            self.allocator.free(event_record.endpoint);
            self.allocator.free(event_record.vendor_event_id);
            if (event_record.value == .symbol) self.allocator.free(event_record.value.symbol);
        }
        self.events.deinit(self.allocator);
        self.events = .empty;
    }

    pub fn asSink(self: *RecordingSink) h.Sink {
        return .{ .ptr = self, .observe_fn = observe, .event_fn = event };
    }

    fn observe(ptr: *anyopaque, key: h.Key, value: h.Value, quality: h.Quality, observed_utc_ms: u64) h.DriverError!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ptr));
        const device_copy = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(device_copy);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        var symbol_copy: ?[]u8 = null;
        if (value == .symbol) symbol_copy = try self.allocator.dupe(u8, value.symbol);
        errdefer if (symbol_copy) |copy| self.allocator.free(copy);
        const owned_value: h.Value = if (symbol_copy) |copy| .{ .symbol = copy } else value;
        try self.observations.append(self.allocator, .{
            .external_device = device_copy,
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
        const device_copy = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(device_copy);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        const vendor_copy = try self.allocator.dupe(u8, vendor_event_id);
        errdefer self.allocator.free(vendor_copy);
        var symbol_copy: ?[]u8 = null;
        if (value == .symbol) symbol_copy = try self.allocator.dupe(u8, value.symbol);
        errdefer if (symbol_copy) |copy| self.allocator.free(copy);
        const owned_value: h.Value = if (symbol_copy) |copy| .{ .symbol = copy } else value;
        try self.events.append(self.allocator, .{
            .external_device = device_copy,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .value = owned_value,
            .vendor_event_id = vendor_copy,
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

    pub fn findEvent(self: *const RecordingSink, vendor_event_id: []const u8) ?EventRecord {
        for (self.events.items) |event_record| {
            if (std.mem.eql(u8, event_record.vendor_event_id, vendor_event_id)) return event_record;
        }
        return null;
    }

    pub fn countObservations(self: *const RecordingSink, external_device: []const u8) usize {
        var count: usize = 0;
        for (self.observations.items) |observation| {
            if (std.mem.eql(u8, observation.external_device, external_device)) count += 1;
        }
        return count;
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

pub const RecordingInventory = struct {
    allocator: std.mem.Allocator,
    devices: std.ArrayList(InventoryDevice) = .empty,
    capabilities: std.ArrayList(InventoryCapability) = .empty,

    pub fn init(allocator: std.mem.Allocator) RecordingInventory {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RecordingInventory) void {
        for (self.devices.items) |device_record| {
            self.allocator.free(device_record.external_id);
            self.allocator.free(device_record.name);
        }
        self.devices.deinit(self.allocator);
        self.devices = .empty;
        for (self.capabilities.items) |capability_record| {
            self.allocator.free(capability_record.external_device);
            self.allocator.free(capability_record.endpoint);
        }
        self.capabilities.deinit(self.allocator);
        self.capabilities = .empty;
    }

    pub fn asInventory(self: *RecordingInventory) h.Inventory {
        return .{ .ptr = self, .device_fn = device, .capability_fn = capability };
    }

    fn device(ptr: *anyopaque, external_device_id: []const u8, name: []const u8) h.DriverError!void {
        const self: *RecordingInventory = @ptrCast(@alignCast(ptr));
        const id_copy = try self.allocator.dupe(u8, external_device_id);
        errdefer self.allocator.free(id_copy);
        const name_copy = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(name_copy);
        try self.devices.append(self.allocator, .{ .external_id = id_copy, .name = name_copy });
    }

    fn capability(ptr: *anyopaque, key: h.Key, descriptor: h.Descriptor) h.DriverError!void {
        const self: *RecordingInventory = @ptrCast(@alignCast(ptr));
        h.ensureCanonical(descriptor) catch return error.InvalidResponse;
        const device_copy = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(device_copy);
        const endpoint_copy = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint_copy);
        try self.capabilities.append(self.allocator, .{
            .external_device = device_copy,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .descriptor = descriptor,
        });
    }

    pub fn hasCapability(self: *const RecordingInventory, external_device: []const u8, kind: h.Kind) bool {
        for (self.capabilities.items) |capability_record| {
            if (std.mem.eql(u8, capability_record.external_device, external_device) and capability_record.kind == kind) {
                return true;
            }
        }
        return false;
    }

    pub fn findDevice(self: *const RecordingInventory, external_device_id: []const u8) ?InventoryDevice {
        for (self.devices.items) |device_record| {
            if (std.mem.eql(u8, device_record.external_id, external_device_id)) return device_record;
        }
        return null;
    }

    pub fn countCapabilities(self: *const RecordingInventory, external_device: []const u8) usize {
        var count: usize = 0;
        for (self.capabilities.items) |capability_record| {
            if (std.mem.eql(u8, capability_record.external_device, external_device)) count += 1;
        }
        return count;
    }
};

test "fixtures remain synthetic and use documentation ranges" {
    try std.testing.expectEqualStrings("unifi_network", integration_id);
    try std.testing.expectEqualStrings("192.0.2.55", host);
    try std.testing.expectEqual(@as(u16, 8443), port);
    try std.testing.expectEqual(@as(usize, 64), certificate_sha256.len);
    try std.testing.expectEqualStrings("sha256:" ++ certificate_sha256, tls_id);
    try std.testing.expectEqualStrings("synthetic-gw-0001", external_id);
    try std.testing.expectEqualStrings("{\"certificate_sha256\":\"" ++ certificate_sha256 ++ "\"}", settings);
    try std.testing.expect(std.mem.startsWith(u8, api_key, "synthetic-"));
    try std.testing.expectEqualStrings(gateway_id, "device:021122334401");
}
