const std = @import("std");
const h = @import("home");
const codec = @import("codec.zig");

// ---------------------------------------------------------------------------
// Sanitized Daikin reversible-unit fixtures. All addresses use documentation
// ranges, all identifiers are synthetic and all payloads are deterministic.
// No network I/O happens here.

pub const integration_id = "daikin";
pub const external_id = "unit-living";
pub const other_unit_id = "unit-bed";
pub const external_id_cloud = "unit-cloud";
pub const room = "Living room";
pub const other_room = "Bedroom";
pub const outdoor_group = "OUT-1";
pub const local_endpoint = "192.0.2.20";
pub const cloud_endpoint = "onecta-account-1";
pub const local_port: u16 = 80;

pub const model_local = "FTXM25R";
pub const firmware_local = "1.2.3";
pub const controller_local = "BRP069B41";
pub const model_cloud_only = "ONECTA-FTXM25R";
pub const firmware_cloud = "2.0.0";
pub const controller_cloud = "ONECTA";

pub const secret_scope = "daikin";
pub const cloud_secret_key = "onecta_token";
pub const cloud_token = "fixture-onecta-token";

pub const local_get_model = codec.local_get_model;
pub const local_get_control = codec.local_get_control;
pub const local_get_sensor = codec.local_get_sensor;
pub const local_get_group = codec.local_get_group;
pub const local_set_control = codec.local_set_control;
pub const cloud_get_model = codec.cloud_get_model;
pub const cloud_get_control = codec.cloud_get_control;
pub const cloud_get_sensor = codec.cloud_get_sensor;
pub const cloud_get_group = codec.cloud_get_group;
pub const cloud_put_mode = codec.cloud_put_mode;
pub const cloud_put_temperature = codec.cloud_put_temperature;
pub const cloud_put_fan = codec.cloud_put_fan;

pub const settings_local =
    \\{
    \\  "protocol": "local_lan",
    \\  "model": "FTXM25R",
    \\  "firmware": "1.2.3",
    \\  "controller": "BRP069B41",
    \\  "outdoor_group": "OUT-1",
    \\  "room": "Living room",
    \\  "enabled": true,
    \\  "min_temperature": 160,
    \\  "max_temperature": 240,
    \\  "local_opt_in": true,
    \\  "group_members": [
    \\    { "unit_id": "unit-living", "room": "Living room", "outdoor_group": "OUT-1" },
    \\    { "unit_id": "unit-bed", "room": "Bedroom", "outdoor_group": "OUT-1" }
    \\  ]
    \\}
;

pub const settings_local_no_mapping =
    \\{
    \\  "protocol": "local_lan",
    \\  "model": "FTXM25R",
    \\  "firmware": "1.2.3",
    \\  "controller": "BRP069B41",
    \\  "outdoor_group": "OUT-1",
    \\  "room": "Living room",
    \\  "enabled": true,
    \\  "min_temperature": 160,
    \\  "max_temperature": 240,
    \\  "local_opt_in": true
    \\}
;

pub const settings_local_single_member =
    \\{
    \\  "protocol": "local_lan",
    \\  "model": "FTXM25R",
    \\  "firmware": "1.2.3",
    \\  "controller": "BRP069B41",
    \\  "outdoor_group": "OUT-1",
    \\  "room": "Living room",
    \\  "enabled": true,
    \\  "min_temperature": 160,
    \\  "max_temperature": 240,
    \\  "local_opt_in": true,
    \\  "group_members": [
    \\    { "unit_id": "unit-living", "room": "Living room", "outdoor_group": "OUT-1" }
    \\  ]
    \\}
;

pub const settings_cloud =
    \\{
    \\  "protocol": "onecta_cloud",
    \\  "model": "ONECTA-FTXM25R",
    \\  "firmware": "2.0.0",
    \\  "controller": "ONECTA",
    \\  "outdoor_group": "OUT-1",
    \\  "room": "Living room",
    \\  "enabled": true,
    \\  "min_temperature": 160,
    \\  "max_temperature": 240,
    \\  "cloud_consent": true,
    \\  "group_members": [
    \\    { "unit_id": "unit-cloud", "room": "Living room", "outdoor_group": "OUT-1" },
    \\    { "unit_id": "unit-bed", "room": "Bedroom", "outdoor_group": "OUT-1" }
    \\  ]
    \\}
;

pub const settings_cloud_no_consent =
    \\{
    \\  "protocol": "onecta_cloud",
    \\  "model": "ONECTA-FTXM25R",
    \\  "firmware": "2.0.0",
    \\  "controller": "ONECTA",
    \\  "outdoor_group": "OUT-1",
    \\  "room": "Living room",
    \\  "enabled": true,
    \\  "min_temperature": 160,
    \\  "max_temperature": 240,
    \\  "group_members": [
    \\    { "unit_id": "unit-cloud", "room": "Living room", "outdoor_group": "OUT-1" },
    \\    { "unit_id": "unit-bed", "room": "Bedroom", "outdoor_group": "OUT-1" }
    \\  ]
    \\}
;

pub const settings_cloud_model_local_protocol =
    \\{
    \\  "protocol": "local_lan",
    \\  "model": "ONECTA-FTXM25R",
    \\  "firmware": "2.0.0",
    \\  "controller": "ONECTA",
    \\  "outdoor_group": "OUT-1",
    \\  "room": "Living room",
    \\  "enabled": true,
    \\  "min_temperature": 160,
    \\  "max_temperature": 240,
    \\  "local_opt_in": true,
    \\  "cloud_consent": true
    \\}
;

pub const malformed_json = "{\"protocol\": \"local_lan\",";
pub const malformed_duplicate_key =
    \\{"protocol":"local_lan","protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true}
;
pub const malformed_unknown_field =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true,"script":"print(1)"}
;
pub const malformed_unknown_model =
    \\{"protocol":"local_lan","model":"UNKNOWN999","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true}
;
pub const malformed_bounds_below_manufacturer =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":90,"max_temperature":240,"local_opt_in":true}
;
pub const malformed_bounds_above_manufacturer =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":310,"local_opt_in":true}
;
pub const malformed_bounds_inverted =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":240,"max_temperature":160,"local_opt_in":true}
;
pub const malformed_bounds_not_step =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":163,"max_temperature":240,"local_opt_in":true}
;
pub const malformed_disabled =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":false,"min_temperature":160,"max_temperature":240,"local_opt_in":true}
;
pub const malformed_missing_metadata =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true}
;
pub const malformed_missing_local_opt_in =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240}
;
pub const malformed_group_wrong_outdoor =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true,"group_members":[{"unit_id":"unit-living","room":"Living room","outdoor_group":"OUT-2"}]}
;
pub const malformed_group_missing_self =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true,"group_members":[{"unit_id":"unit-bed","room":"Bedroom","outdoor_group":"OUT-1"}]}
;
pub const malformed_group_duplicate_unit =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true,"group_members":[{"unit_id":"unit-living","room":"Living room","outdoor_group":"OUT-1"},{"unit_id":"unit-living","room":"Living room","outdoor_group":"OUT-1"}]}
;
pub const malformed_group_unknown_field =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true,"group_members":[{"unit_id":"unit-living","room":"Living room","outdoor_group":"OUT-1","url":"http://bad"}]}
;
pub const malformed_closed_bounds_single_digit =
    \\{"protocol":"local_lan","model":"FTXM25R","firmware":"1.2.3","controller":"BRP069B41","outdoor_group":"OUT-1","room":"Living room","enabled":true,"min_temperature":160,"max_temperature":240,"local_opt_in":true,"group_members":[]}
;

pub const model_info_local = "ret=OK,model=FTXM25R,sw=1.2.3,controller=BRP069B41,outdoor_group=OUT-1";
pub const model_info_wrong_firmware = "ret=OK,model=FTXM25R,sw=9.9.9,controller=BRP069B41,outdoor_group=OUT-1";
pub const model_info_wrong_model = "ret=OK,model=FTXM35R,sw=1.2.3,controller=BRP069B41,outdoor_group=OUT-1";
pub const model_info_wrong_controller = "ret=OK,model=FTXM25R,sw=1.2.3,controller=BRP069B99,outdoor_group=OUT-1";
pub const model_info_wrong_group = "ret=OK,model=FTXM25R,sw=1.2.3,controller=BRP069B41,outdoor_group=OUT-2";
pub const model_info_cloud = "ret=OK,model=ONECTA-FTXM25R,sw=2.0.0,controller=ONECTA,outdoor_group=OUT-1";
pub const model_info_malformed = "ret=OK,model=FTXM25R,sw=1.2.3";
pub const model_info_error = "ret=PARAM,model=FTXM25R";

const control_tail = "fan=auto,shum=0,dt1=22.0,dt2=M,dt3=22.0,dt4=22.0,dh1=0,dh2=0,dh3=0,dh4=0,swing=off,f_rate=0,active=0,lockout=0,protect=none";

pub const control_heat = "ret=OK,pow=1,mode=heat,stemp=22.0," ++ control_tail;
pub const control_heat_active = "ret=OK,pow=1,mode=heat,stemp=22.0,fan=auto,shum=0,dt1=22.0,dt2=M,dt3=22.0,dt4=22.0,dh1=0,dh2=0,dh3=0,dh4=0,swing=off,f_rate=0,active=1,lockout=0,protect=none";
pub const control_heat_active_unknown = "ret=OK,pow=1,mode=heat,stemp=22.0,fan=auto,shum=0,dt1=22.0,dt2=M,dt3=22.0,dt4=22.0,dh1=0,dh2=0,dh3=0,dh4=0,swing=off,f_rate=0,lockout=0,protect=none";
pub const control_off = "ret=OK,pow=0,mode=heat,stemp=22.0,fan=low,shum=0,dt1=22.0,dt2=M,dt3=22.0,dt4=22.0,dh1=0,dh2=0,dh3=0,dh4=0,swing=off,f_rate=0,active=0,lockout=0,protect=none";
pub const control_off_default_fan = "ret=OK,pow=0,mode=heat,stemp=22.0," ++ control_tail;
pub const control_protection_defrost = "ret=OK,pow=1,mode=heat,stemp=22.0,fan=auto,shum=0,dt1=22.0,dt2=M,dt3=22.0,dt4=22.0,dh1=0,dh2=0,dh3=0,dh4=0,swing=off,f_rate=0,active=0,lockout=0,protect=defrost";
pub const control_lockout = "ret=OK,pow=1,mode=heat,stemp=22.0,fan=auto,shum=0,dt1=22.0,dt2=M,dt3=22.0,dt4=22.0,dh1=0,dh2=0,dh3=0,dh4=0,swing=off,f_rate=0,active=0,lockout=1,protect=none";
pub const control_unsupported_cool = "ret=OK,pow=1,mode=cool,stemp=22.0," ++ control_tail;
pub const control_malformed_missing_pow = "ret=OK,mode=heat,stemp=22.0," ++ control_tail;
pub const control_malformed_duplicate_key = "ret=OK,pow=1,pow=1,mode=heat,stemp=22.0," ++ control_tail;
pub const control_malformed_stemp = "ret=OK,pow=1,mode=heat,stemp=hot," ++ control_tail;
pub const control_malformed_bad_ret = "ret=PARAM,pow=1,mode=heat,stemp=22.0," ++ control_tail;
pub const control_malformed_active = "ret=OK,pow=0,mode=heat,stemp=22.0,fan=auto,shum=0,dt1=22.0,dt2=M,dt3=22.0,dt4=22.0,dh1=0,dh2=0,dh3=0,dh4=0,swing=off,f_rate=0,active=1,lockout=0,protect=none";

pub const control_after_heat_23 = "ret=OK,pow=1,mode=heat,stemp=23.0," ++ control_tail;
pub const control_after_heat_22 = control_heat;
pub const control_after_target_23 = "ret=OK,pow=1,mode=heat,stemp=23.0," ++ control_tail;
pub const control_after_off = "ret=OK,pow=0,mode=heat,stemp=22.0," ++ control_tail;
pub const control_after_fan_low = "ret=OK,pow=1,mode=heat,stemp=22.0,fan=low,shum=0,dt1=22.0,dt2=M,dt3=22.0,dt4=22.0,dh1=0,dh2=0,dh3=0,dh4=0,swing=off,f_rate=0,active=0,lockout=0,protect=none";

pub const sensor_21_5 = "ret=OK,htemp=21.5,otemp=12.0";
pub const sensor_negative = "ret=OK,htemp=-2.5,otemp=-5.0";
pub const sensor_missing = "ret=OK,otemp=12.0";
pub const sensor_unavailable = "ret=OK,htemp=--,otemp=--";
pub const sensor_malformed_duplicate = "ret=OK,htemp=21.5,htemp=22.0,otemp=12.0";
pub const sensor_malformed_value = "ret=OK,htemp=hot,otemp=12.0";
pub const sensor_out_of_range = "ret=OK,htemp=130.0,otemp=12.0";
pub const sensor_bad_ret = "ret=PARAM,htemp=21.5";

pub const group_heat_heat = "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-living:Living room:heat;unit-bed:Bedroom:heat";
pub const group_heat_cool = "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-living:Living room:heat;unit-bed:Bedroom:cool";
pub const group_heat_off = "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-living:Living room:heat;unit-bed:Bedroom:off";
pub const group_living_off_heat = "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-living:Living room:off;unit-bed:Bedroom:heat";
pub const cloud_group_heat_off = "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-cloud:Living room:heat;unit-bed:Bedroom:off";
pub const group_cloud_heat_heat = "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-cloud:Living room:heat;unit-bed:Bedroom:heat";
pub const group_wrong_outdoor = "ret=OK,outdoor_group=OUT-2,mode=heat,members=unit-living:Living room:heat;unit-bed:Bedroom:heat";
pub const group_missing_member = "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-living:Living room:heat";
pub const group_malformed_member = "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-living:Living room";
pub const group_malformed_mode = "ret=OK,outdoor_group=OUT-1,mode=heat,members=unit-living:Living room:heat;unit-bed:Bedroom:boil";
pub const group_bad_ret = "ret=NG,outdoor_group=OUT-1";

pub const write_ok = "ret=OK";
pub const write_ng = "ret=NG";
pub const write_param = "ret=PARAM";
pub const write_malformed = "not-a-query";

pub const expected_combined_heat_22_body = "pow=1&mode=heat&stemp=22.0&fan=auto&shum=0&dt1=22.0&dt2=M&dt3=22.0&dt4=22.0&dh1=0&dh2=0&dh3=0&dh4=0&swing=off&f_rate=0&active=0&lockout=0&protect=none";
pub const expected_combined_heat_23_body = "pow=1&mode=heat&stemp=23.0&fan=auto&shum=0&dt1=22.0&dt2=M&dt3=22.0&dt4=22.0&dh1=0&dh2=0&dh3=0&dh4=0&swing=off&f_rate=0&active=0&lockout=0&protect=none";
pub const expected_combined_off_body = "pow=0&mode=heat&stemp=22.0&fan=auto&shum=0&dt1=22.0&dt2=M&dt3=22.0&dt4=22.0&dh1=0&dh2=0&dh3=0&dh4=0&swing=off&f_rate=0&active=0&lockout=0&protect=none";
pub const expected_combined_fan_low_body = "pow=1&mode=heat&stemp=22.0&fan=low&shum=0&dt1=22.0&dt2=M&dt3=22.0&dt4=22.0&dh1=0&dh2=0&dh3=0&dh4=0&swing=off&f_rate=0&active=0&lockout=0&protect=none";

pub fn localConfig(settings: []const u8) h.InstanceConfig {
    return .{
        .integration_id = integration_id,
        .config_version = 1,
        .external_id = external_id,
        .endpoint = local_endpoint,
        .port = local_port,
        .secret = null,
        .settings = settings,
    };
}

pub fn cloudConfig(settings: []const u8) h.InstanceConfig {
    return .{
        .integration_id = integration_id,
        .config_version = 1,
        .external_id = external_id_cloud,
        .endpoint = cloud_endpoint,
        .port = null,
        .secret = .{ .scope = secret_scope, .key = cloud_secret_key },
        .settings = settings,
    };
}

// ---------------------------------------------------------------------------
// Deterministic host fakes used by the module tests.

pub const FakeTransport = struct {
    allocator: std.mem.Allocator,
    replies: std.ArrayList(Reply) = .empty,
    requests: std.ArrayList(RequestRecord) = .empty,
    on_send: ?*const fn (*FakeTransport) void = null,
    expected_authorization: []const u8 = "Bearer " ++ cloud_token,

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

    fn send(ptr: *anyopaque, request: h.TransportRequest, response: *h.TransportResponse) h.DriverError!void {
        const self: *FakeTransport = @ptrCast(@alignCast(ptr));
        if (std.mem.startsWith(u8, request.key, "GET /onecta/") or std.mem.startsWith(u8, request.key, "PUT /onecta/")) {
            if (request.headers.len != 1 or
                !std.mem.eql(u8, request.headers[0].name, "Authorization") or
                !std.mem.eql(u8, request.headers[0].value, self.expected_authorization)) return error.Unauthorized;
        } else {
            const peer = request.http_peer orelse return error.InvalidConfig;
            if (request.tls_peer != null or peer.port != local_port or !std.mem.eql(u8, peer.endpoint, local_endpoint)) return error.InvalidConfig;
            if (request.headers.len != 0) return error.Unauthorized;
        }
        try self.requests.append(self.allocator, .{
            .key = try self.allocator.dupe(u8, request.key),
            .body = try self.allocator.dupe(u8, request.body),
            .timeout_ms = request.timeout_ms,
        });
        if (self.on_send) |hook| hook(self);
        for (self.replies.items) |*reply| {
            if (reply.used or !std.mem.eql(u8, reply.key, request.key)) continue;
            reply.used = true;
            if (reply.err) |err| return err;
            response.status = reply.status;
            response.body = reply.body;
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
        for (self.requests.items) |record| {
            if (std.mem.eql(u8, record.key, key)) count += 1;
        }
        return count;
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
        h.validateValue(key.kind, value) catch return error.InvalidResponse;
        if (!self.kindAllowed(key.kind)) return error.InvalidResponse;
        if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
        const external_device = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(external_device);
        const endpoint = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint);
        var owned_value = value;
        if (value == .symbol) {
            const symbol = try self.allocator.dupe(u8, value.symbol);
            errdefer self.allocator.free(symbol);
            owned_value = .{ .symbol = symbol };
        }
        try self.observations.append(self.allocator, .{
            .external_device = external_device,
            .endpoint = endpoint,
            .kind = key.kind,
            .value = owned_value,
            .quality = quality,
            .observed_utc_ms = observed_utc_ms,
        });
    }

    pub fn find(self: *const RecordingSink, kind: h.Kind) ?Observation {
        for (self.observations.items) |obs| {
            if (obs.kind == kind) return obs;
        }
        return null;
    }

    pub fn count(self: *const RecordingSink, kind: h.Kind) usize {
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

    pub fn hasCapability(self: *const TransactionalInventory, device_id: []const u8, endpoint: []const u8, kind: h.Kind) bool {
        for (self.committed_caps.items) |capability| {
            if (std.mem.eql(u8, capability.external_device, device_id) and
                std.mem.eql(u8, capability.endpoint, endpoint) and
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
    scratch_buf: [32 * 1024]u8 = undefined,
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
    scratch_buf: [16384]u8 = undefined,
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

test "fixtures use documentation endpoints and canonical descriptors" {
    try std.testing.expectEqualStrings("daikin", integration_id);
    try std.testing.expectEqualStrings("192.0.2.20", local_endpoint);
    try std.testing.expectEqual(@as(u16, 80), local_port);
    for ([_]h.Kind{ .climate_mode, .target_temperature, .temperature, .fan_mode }) |kind| {
        try h.ensureCanonical(h.descriptor(kind));
    }
    try std.testing.expect(std.mem.find(u8, settings_local, "group_members") != null);
    try std.testing.expect(std.mem.find(u8, settings_cloud, "cloud_consent") != null);
}
