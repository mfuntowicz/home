const std = @import("std");
const h = @import("home");

// Sanitized discovery metadata. The bridge IDs are synthetic test values.
pub const primary_bridge_id = "001788fffe123456";
pub const other_bridge_id = "001788fffe654321";

pub const discovery_txt = "bridgeid=001788fffe123456;modelid=BSB002;swversion=1950000000";
pub const discovery_txt_uppercase = "bridgeid=001788FFFE123456;modelid=BSB002;swversion=1950000000";
pub const discovery_txt_other_bridge = "bridgeid=001788fffe654321;modelid=BSB002;swversion=1950000000";
pub const discovery_txt_missing_id = "modelid=BSB002;swversion=1950000000";

pub const pairing_success =
    \\[{"success":{"username":"fixture-application-key"}}]
;
pub const button_not_pressed =
    \\[{"error":{"type":101,"address":"","description":"link button not pressed"}}]
;

pub const discovery_attributes_json =
    \\{"bridgeid":"001788fffe123456","modelid":"BSB002"}
;

pub const discovery_attributes_nested_json =
    \\{"attributes":{"bridgeid":"001788fffe123456","modelid":"BSB002"}}
;

pub const bridge_device_1 =
    \\{
    \\  "id": "dev-hue-color-1",
    \\  "type": "device",
    \\  "metadata": { "name": "Living room lamp" },
    \\  "product_data": { "model_id": "LCA001" },
    \\  "services": [
    \\    { "rid": "light-1", "rtype": "light" },
    \\    { "rid": "zigbee-1", "rtype": "zigbee_connectivity" }
    \\  ]
    \\}
;

pub const bridge_device_2 =
    \\{
    \\  "id": "dev-hue-color-2",
    \\  "type": "device",
    \\  "metadata": { "name": "Desk lamp" },
    \\  "product_data": { "model_id": "LCA001" },
    \\  "services": [
    \\    { "rid": "light-2", "rtype": "light" }
    \\  ]
    \\}
;

pub const sensor_device =
    \\{
    \\  "id": "dev-hue-motion-1",
    \\  "type": "device",
    \\  "metadata": { "name": "Hall sensor" },
    \\  "product_data": { "model_id": "SML001" },
    \\  "services": [
    \\    { "rid": "motion-1", "rtype": "motion" },
    \\    { "rid": "light-level-1", "rtype": "light_level" },
    \\    { "rid": "temperature-1", "rtype": "temperature" },
    \\    { "rid": "power-1", "rtype": "device_power" }
    \\  ]
    \\}
;

pub const button_device =
    \\{
    \\  "id": "dev-hue-button-1",
    \\  "type": "device",
    \\  "metadata": { "name": "Hall button" },
    \\  "product_data": { "model_id": "RWL021" },
    \\  "services": [
    \\    { "rid": "button-1", "rtype": "button" }
    \\  ]
    \\}
;

pub const light_1_resource =
    \\{
    \\  "id": "light-1",
    \\  "type": "light",
    \\  "owner": { "rid": "dev-hue-color-1", "rtype": "device" },
    \\  "metadata": { "name": "Living room lamp" },
    \\  "on": { "on": true },
    \\  "dimming": { "brightness": 72.4 },
    \\  "color_temperature": { "mirek": 350, "mirek_valid": true },
    \\  "color": { "xy": { "x": 0.4573, "y": 0.41 }, "gamut_type": "C" },
    \\  "capabilities": {
    \\    "control": {
    \\      "colortemperature": { "min_mirek": 153, "max_mirek": 500 },
    \\      "color": { "gamut_type": "C" },
    \\      "dimming": { "min_dim_level": 0.5 }
    \\    }
    \\  }
    \\}
;

pub const light_2_resource =
    \\{
    \\  "id": "light-2",
    \\  "type": "light",
    \\  "owner": { "rid": "dev-hue-color-2", "rtype": "device" },
    \\  "metadata": { "name": "Desk lamp" },
    \\  "on": { "on": false },
    \\  "dimming": { "brightness": 10.0 },
    \\  "color_temperature": { "mirek": 200, "mirek_valid": true },
    \\  "color": { "xy": { "x": 0.3127, "y": 0.329 } }
    \\}
;

pub const motion_resource =
    \\{
    \\  "id": "motion-1",
    \\  "type": "motion",
    \\  "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\  "metadata": { "name": "Hall sensor" },
    \\  "enabled": true,
    \\  "motion": {
    \\    "motion": true,
    \\    "motion_valid": true,
    \\    "motion_report": { "changed": "2026-01-01T00:00:00Z", "motion": true }
    \\  }
    \\}
;

pub const light_level_resource =
    \\{
    \\  "id": "light-level-1",
    \\  "type": "light_level",
    \\  "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\  "metadata": { "name": "Hall sensor" },
    \\  "enabled": true,
    \\  "light": {
    \\    "light_level": 420,
    \\    "light_level_valid": true,
    \\    "light_level_report": { "changed": "2026-01-01T00:00:00Z", "light_level": 420 }
    \\  }
    \\}
;

pub const temperature_resource =
    \\{
    \\  "id": "temperature-1",
    \\  "type": "temperature",
    \\  "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\  "metadata": { "name": "Hall sensor" },
    \\  "enabled": true,
    \\  "temperature": {
    \\    "temperature": 2150,
    \\    "temperature_valid": true,
    \\    "temperature_report": { "changed": "2026-01-01T00:00:00Z", "temperature": 2150 }
    \\  }
    \\}
;

pub const battery_resource =
    \\{
    \\  "id": "power-1",
    \\  "type": "device_power",
    \\  "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\  "metadata": { "name": "Hall sensor" },
    \\  "power_state": { "battery_level": 87.0, "battery_state": "normal" }
    \\}
;

pub const button_resource =
    \\{
    \\  "id": "button-1",
    \\  "type": "button",
    \\  "owner": { "rid": "dev-hue-button-1", "rtype": "device" },
    \\  "metadata": { "name": "Hall button" },
    \\  "button": {
    \\    "button_report": { "event": "initial_press", "updated": "2026-01-01T00:00:00Z" }
    \\  }
    \\}
;

pub const resources_initial =
    \\{
    \\  "errors": [],
    \\  "data": [
    \\    {
    \\      "id": "dev-hue-color-1",
    \\      "type": "device",
    \\      "metadata": { "name": "Living room lamp" },
    \\      "services": [
    \\        { "rid": "light-1", "rtype": "light" }
    \\      ]
    \\    },
    \\    {
    \\      "id": "light-1",
    \\      "type": "light",
    \\      "owner": { "rid": "dev-hue-color-1", "rtype": "device" },
    \\      "metadata": { "name": "Living room lamp" },
    \\      "on": { "on": true },
    \\      "dimming": { "brightness": 72.4 },
    \\      "color_temperature": { "mirek": 350, "mirek_valid": true },
    \\      "color": { "xy": { "x": 0.4573, "y": 0.41 } }
    \\    },
    \\    {
    \\      "id": "dev-hue-motion-1",
    \\      "type": "device",
    \\      "metadata": { "name": "Hall sensor" },
    \\      "services": [
    \\        { "rid": "motion-1", "rtype": "motion" },
    \\        { "rid": "light-level-1", "rtype": "light_level" },
    \\        { "rid": "temperature-1", "rtype": "temperature" },
    \\        { "rid": "power-1", "rtype": "device_power" }
    \\      ]
    \\    },
    \\    {
    \\      "id": "motion-1",
    \\      "type": "motion",
    \\      "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall sensor" },
    \\      "motion": {
    \\        "motion": true,
    \\        "motion_valid": true,
    \\        "motion_report": { "changed": "2026-01-01T00:00:00Z", "motion": true }
    \\      }
    \\    },
    \\    {
    \\      "id": "light-level-1",
    \\      "type": "light_level",
    \\      "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall sensor" },
    \\      "light": { "light_level": 420, "light_level_valid": true }
    \\    },
    \\    {
    \\      "id": "temperature-1",
    \\      "type": "temperature",
    \\      "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall sensor" },
    \\      "temperature": { "temperature": 2150, "temperature_valid": true }
    \\    },
    \\    {
    \\      "id": "power-1",
    \\      "type": "device_power",
    \\      "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall sensor" },
    \\      "power_state": { "battery_level": 87.0, "battery_state": "normal" }
    \\    },
    \\    {
    \\      "id": "dev-hue-button-1",
    \\      "type": "device",
    \\      "metadata": { "name": "Hall button" },
    \\      "services": [
    \\        { "rid": "button-1", "rtype": "button" }
    \\      ]
    \\    },
    \\    {
    \\      "id": "button-1",
    \\      "type": "button",
    \\      "owner": { "rid": "dev-hue-button-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall button" },
    \\      "button": {
    \\        "button_report": { "event": "initial_press", "updated": "2026-01-01T00:00:00Z" }
    \\      }
    \\    }
    \\  ]
    \\}
;

pub const resources_with_second_bulb =
    \\{
    \\  "errors": [],
    \\  "data": [
    \\    {
    \\      "id": "dev-hue-color-1",
    \\      "type": "device",
    \\      "metadata": { "name": "Living room lamp" },
    \\      "services": [
    \\        { "rid": "light-1", "rtype": "light" }
    \\      ]
    \\    },
    \\    {
    \\      "id": "light-1",
    \\      "type": "light",
    \\      "owner": { "rid": "dev-hue-color-1", "rtype": "device" },
    \\      "metadata": { "name": "Living room lamp" },
    \\      "on": { "on": true },
    \\      "dimming": { "brightness": 72.4 },
    \\      "color_temperature": { "mirek": 350, "mirek_valid": true },
    \\      "color": { "xy": { "x": 0.4573, "y": 0.41 } }
    \\    },
    \\    {
    \\      "id": "dev-hue-color-2",
    \\      "type": "device",
    \\      "metadata": { "name": "Desk lamp" },
    \\      "services": [
    \\        { "rid": "light-2", "rtype": "light" }
    \\      ]
    \\    },
    \\    {
    \\      "id": "light-2",
    \\      "type": "light",
    \\      "owner": { "rid": "dev-hue-color-2", "rtype": "device" },
    \\      "metadata": { "name": "Desk lamp" },
    \\      "on": { "on": false },
    \\      "dimming": { "brightness": 10.0 },
    \\      "color_temperature": { "mirek": 200, "mirek_valid": true },
    \\      "color": { "xy": { "x": 0.3127, "y": 0.329 } }
    \\    },
    \\    {
    \\      "id": "dev-hue-motion-1",
    \\      "type": "device",
    \\      "metadata": { "name": "Hall sensor" },
    \\      "services": [
    \\        { "rid": "motion-1", "rtype": "motion" },
    \\        { "rid": "light-level-1", "rtype": "light_level" },
    \\        { "rid": "temperature-1", "rtype": "temperature" },
    \\        { "rid": "power-1", "rtype": "device_power" }
    \\      ]
    \\    },
    \\    {
    \\      "id": "motion-1",
    \\      "type": "motion",
    \\      "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall sensor" },
    \\      "motion": { "motion": true, "motion_valid": true }
    \\    },
    \\    {
    \\      "id": "light-level-1",
    \\      "type": "light_level",
    \\      "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall sensor" },
    \\      "light": { "light_level": 420, "light_level_valid": true }
    \\    },
    \\    {
    \\      "id": "temperature-1",
    \\      "type": "temperature",
    \\      "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall sensor" },
    \\      "temperature": { "temperature": 2150, "temperature_valid": true }
    \\    },
    \\    {
    \\      "id": "power-1",
    \\      "type": "device_power",
    \\      "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall sensor" },
    \\      "power_state": { "battery_level": 87.0, "battery_state": "normal" }
    \\    },
    \\    {
    \\      "id": "dev-hue-button-1",
    \\      "type": "device",
    \\      "metadata": { "name": "Hall button" },
    \\      "services": [
    \\        { "rid": "button-1", "rtype": "button" }
    \\      ]
    \\    },
    \\    {
    \\      "id": "button-1",
    \\      "type": "button",
    \\      "owner": { "rid": "dev-hue-button-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall button" },
    \\      "button": {
    \\        "button_report": { "event": "initial_press", "updated": "2026-01-01T00:00:00Z" }
    \\      }
    \\    }
    \\  ]
    \\}
;

pub const malformed_not_json = "{\"data\": [";
pub const malformed_duplicate_key =
    \\{"data": [], "data": []}
;
pub const malformed_missing_data =
    \\{"errors": []}
;
pub const malformed_brightness_out_of_range =
    \\{
    \\  "data": [
    \\    {
    \\      "id": "light-1",
    \\      "type": "light",
    \\      "owner": { "rid": "dev-hue-color-1", "rtype": "device" },
    \\      "metadata": { "name": "Living room lamp" },
    \\      "on": { "on": true },
    \\      "dimming": { "brightness": 150.0 }
    \\    }
    \\  ]
    \\}
;
pub const malformed_bad_resource_id =
    \\{
    \\  "data": [
    \\    {
    \\      "id": "../light-1",
    \\      "type": "light",
    \\      "owner": { "rid": "dev-hue-color-1", "rtype": "device" },
    \\      "metadata": { "name": "Living room lamp" },
    \\      "on": { "on": true }
    \\    }
    \\  ]
    \\}
;
pub const malformed_xy_out_of_range =
    \\{
    \\  "data": [
    \\    {
    \\      "id": "light-1",
    \\      "type": "light",
    \\      "owner": { "rid": "dev-hue-color-1", "rtype": "device" },
    \\      "metadata": { "name": "Living room lamp" },
    \\      "on": { "on": true },
    \\      "color": { "xy": { "x": 1.2, "y": 0.0 } }
    \\    }
    \\  ]
    \\}
;
pub const malformed_temperature_type =
    \\{
    \\  "data": [
    \\    {
    \\      "id": "temperature-1",
    \\      "type": "temperature",
    \\      "owner": { "rid": "dev-hue-motion-1", "rtype": "device" },
    \\      "metadata": { "name": "Hall sensor" },
    \\      "temperature": { "temperature": "2150" }
    \\    }
    \\  ]
    \\}
;
pub const malformed_missing_on_value =
    \\{
    \\  "data": [
    \\    {
    \\      "id": "light-1",
    \\      "type": "light",
    \\      "owner": { "rid": "dev-hue-color-1", "rtype": "device" },
    \\      "metadata": { "name": "Living room lamp" },
    \\      "on": {}
    \\    }
    \\  ]
    \\}
;
pub const malformed_second_resource_after_good =
    \\{
    \\  "data": [
    \\    {
    \\      "id": "light-1",
    \\      "type": "light",
    \\      "owner": { "rid": "dev-hue-color-1", "rtype": "device" },
    \\      "metadata": { "name": "Living room lamp" },
    \\      "on": { "on": true }
    \\    },
    \\    {
    \\      "id": "light-2",
    \\      "type": "light",
    \\      "owner": { "rid": "dev-hue-color-2", "rtype": "device" },
    \\      "metadata": { "name": "Desk lamp" },
    \\      "dimming": { "brightness": 300.0 }
    \\    }
    \\  ]
    \\}
;

pub const write_success_response =
    \\{"data":[{"rid":"light-1","rtype":"light"}],"errors":[]}
;
pub const write_error_response =
    \\{"data":[],"errors":[{"description":"resource not modifiable","type":8}]}
;

pub const sse_light_update =
    \\id: 1700000000:1
    \\data: [{"id":"evt-light-1","creationtime":"2026-01-01T00:00:01Z","type":"update","data":[{"id":"light-1","type":"light","on":{"on":false},"dimming":{"brightness":35.0}}]}]
    \\
    \\
;

pub const sse_sensor_update =
    \\id: 1700000000:2
    \\data: [{"id":"evt-sensor-1","creationtime":"2026-01-01T00:00:02Z","type":"update","data":[{"id":"motion-1","type":"motion","motion":{"motion":false}},{"id":"temperature-1","type":"temperature","temperature":{"temperature":2200}},{"id":"power-1","type":"device_power","power_state":{"battery_level":86.4}}]}]
    \\
    \\
;

pub const sse_button_press =
    \\id: 1700000000:3
    \\data: [{"id":"evt-button-1","creationtime":"2026-01-01T00:00:03Z","type":"update","data":[{"id":"button-1","type":"button","button":{"button_report":{"event":"short_press","updated":"2026-01-01T00:00:03Z"}}}]}]
    \\
    \\
;

pub const sse_button_press_repeat =
    \\id: 1700000000:4
    \\data: [{"id":"evt-button-2","creationtime":"2026-01-01T00:00:04Z","type":"update","data":[{"id":"button-1","type":"button","button":{"button_report":{"event":"short_press","updated":"2026-01-01T00:00:04Z"}}}]}]
    \\
    \\
;

pub const sse_add_second_bulb =
    \\id: 1700000000:5
    \\data: [{"id":"evt-add-1","creationtime":"2026-01-01T00:00:05Z","type":"add","data":[{"id":"dev-hue-color-2","type":"device","metadata":{"name":"Desk lamp"}},{"id":"light-2","type":"light","owner":{"rid":"dev-hue-color-2","rtype":"device"},"metadata":{"name":"Desk lamp"},"on":{"on":false},"dimming":{"brightness":10.0}}]}]
    \\
    \\
;

pub const sse_delete_button =
    \\id: 1700000000:6
    \\data: [{"id":"evt-delete-1","creationtime":"2026-01-01T00:00:06Z","type":"delete","data":[{"id":"button-1","type":"button"}]}]
    \\
    \\
;

pub const sse_duplicate_light_frame =
    \\id: 1700000000:1
    \\data: [{"id":"evt-light-1","creationtime":"2026-01-01T00:00:01Z","type":"update","data":[{"id":"light-1","type":"light","on":{"on":false},"dimming":{"brightness":35.0}}]}]
    \\
    \\
;

pub const sse_malformed_json =
    \\data: {"not":"an array"}
    \\
    \\
;

pub const sse_mixed_malformed =
    \\: keepalive comment
    \\
    \\id: bad
    \\data: {broken
    \\
    \\id: 1700000000:7
    \\data: [{"id":"evt-light-good","creationtime":"2026-01-01T00:00:07Z","type":"update","data":[{"id":"light-1","type":"light","on":{"on":true}}]}]
    \\
    \\
;

pub const sse_bad_fields =
    \\id: 1700000000:8
    \\data: [{"id":"evt-bad-fields","creationtime":"2026-01-01T00:00:08Z","type":"update","data":[{"id":"light-1","type":"light","dimming":{"brightness":250.0},"color":{"xy":{"x":0.2,"y":0.2}}}]}]
    \\
    \\
;

pub const sse_two_frames =
    \\id: 1700000000:9
    \\data: [{"id":"evt-light-a","creationtime":"2026-01-01T00:00:09Z","type":"update","data":[{"id":"light-1","type":"light","on":{"on":true}}]}]
    \\
    \\id: 1700000000:10
    \\data: [{"id":"evt-light-b","creationtime":"2026-01-01T00:00:10Z","type":"update","data":[{"id":"light-1","type":"light","dimming":{"brightness":55.0}}]}]
    \\
    \\
;

// ---------------------------------------------------------------------------
// Deterministic host fakes for module tests. These types are only referenced
// by test blocks and therefore are not part of the produced driver.

pub const FakeTransport = struct {
    allocator: std.mem.Allocator,
    expected_application_key: []const u8 = "fixture-application-key",
    verified_bridge_id: ?[]const u8 = primary_bridge_id,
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
        if (peer.port != 443 or !std.ascii.eqlIgnoreCase(peer.external_id, primary_bridge_id)) return error.Unauthorized;
        if (std.mem.eql(u8, request.key, "POST /api")) {
            if (request.headers.len != 0 or !std.mem.eql(u8, peer.endpoint, "192.0.2.10")) return error.Unauthorized;
        } else if (request.headers.len != 1 or
            !std.mem.eql(u8, request.headers[0].name, "hue-application-key") or
            !std.mem.eql(u8, request.headers[0].value, self.expected_application_key)) return error.Unauthorized;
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
            response.verified_peer_id = self.verified_bridge_id;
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
        const endpoint = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint);
        try self.observations.append(self.allocator, .{
            .external_device = external_device,
            .endpoint = endpoint,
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
        const endpoint = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint);
        const id = try self.allocator.dupe(u8, vendor_event_id);
        errdefer self.allocator.free(id);
        try self.events.append(self.allocator, .{
            .external_device = external_device,
            .endpoint = endpoint,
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
    scratch_buf: [4096]u8 = undefined,
    scratch: h.Scratch = undefined,
    next_counter: u64 = 1,
    current_token: ?h.StepToken = null,
    stale_rejections: usize = 0,

    pub fn init(self: *FakeFlow, integration_id: []const u8, candidate: h.Candidate) void {
        self.* = .{ .flow = undefined, .next_counter = 1, .current_token = null, .stale_rejections = 0 };
        self.scratch = h.Scratch.init(&self.scratch_buf);
        self.flow = .{
            .ptr = self,
            .integration_id = integration_id,
            .candidate = candidate,
            .token_fn = nextToken,
            .allocator = self.scratch.allocator(),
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
