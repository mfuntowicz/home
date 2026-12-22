//! Bounded UniFi Protect protocol codec.
//!
//! Only the read-only bootstrap and event-list endpoints are modeled. All
//! parsers reject duplicate object keys, malformed envelopes and oversized
//! bodies, tolerate unknown vendor fields, and retain no transport buffers.

const std = @import("std");
const h = @import("home");

pub const integration_id = "unifi_protect";
pub const credential_key = "api_key";
pub const default_port: u16 = 443;
pub const alternate_port: u16 = 8443;
pub const default_http_timeout_ms: u32 = 3_000;

pub const path_bootstrap = "GET /proxy/protect/api/bootstrap";
pub const path_events = "GET /proxy/protect/api/events?limit=100&orderDirection=DESC";
pub const path_older_events = path_events ++ "&offset=100";

pub fn isAllowedGetKey(key: []const u8) bool {
    return std.mem.eql(u8, key, path_bootstrap) or
        std.mem.eql(u8, key, path_events) or
        std.mem.eql(u8, key, path_older_events);
}

pub const header_api_key = "X-API-KEY";
pub const header_accept = "Accept";
pub const accept_json = "application/json";

pub const capability_endpoint = "main";
pub const motion_event_endpoint = "motion";
pub const doorbell_event_endpoint = "doorbell";

pub const supported_kinds = [_]h.Kind{
    .device_status,
    .recording_state,
    .motion,
    .event,
};

pub const max_body_bytes: usize = 1024 * 1024;
pub const max_settings_bytes: usize = 1024;
pub const max_json_depth: usize = 32;
pub const max_cameras: usize = 128;
pub const max_events: usize = 100;
pub const max_camera_id_len: usize = 128;
pub const max_vendor_event_id_len: usize = 128;
pub const max_event_type_len: usize = 64;
pub const max_name_len: usize = 128;
pub const max_model_len: usize = 64;
pub const max_state_len: usize = 64;
pub const max_recording_mode_len: usize = 32;
pub const default_camera_name = "UniFi Protect Camera";

pub const ParseError = error{ InvalidResponse, OutOfMemory };

pub fn validPort(port: u16) bool {
    return port == default_port or port == alternate_port;
}

pub fn portAllowed(port: ?u16) bool {
    return port == null or validPort(port.?);
}

pub fn validSafeId(value: []const u8, max_len: usize) bool {
    if (value.len == 0 or value.len > max_len) return false;
    for (value) |character| {
        const valid = (character >= 'a' and character <= 'z') or
            (character >= 'A' and character <= 'Z') or
            (character >= '0' and character <= '9') or
            character == '-' or character == '_' or character == '.' or character == ':';
        if (!valid) return false;
    }
    return true;
}

pub fn validNvrId(id: []const u8) bool {
    return validSafeId(id, 128) and !std.mem.startsWith(u8, id, "sha256:");
}

pub fn validText(value: []const u8, max_len: usize, allow_empty: bool) bool {
    if (!allow_empty and value.len == 0) return false;
    if (value.len > max_len) return false;
    if (!std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |character| {
        if (character < 0x20 or character == 0x7f) return false;
    }
    return true;
}

pub const RecordingSettings = struct {
    enable: ?bool = null,
    mode: ?[]const u8 = null,
};

pub const Camera = struct {
    vendor_id: []const u8,
    name: []const u8 = "",
    model: []const u8 = "",
    state: ?[]const u8 = null,
    is_connected: ?bool = null,
    is_updating: ?bool = null,
    is_adopted: ?bool = null,
    is_recording: ?bool = null,
    recording_settings: ?RecordingSettings = null,

    pub fn displayName(self: Camera) []const u8 {
        if (self.name.len != 0) return self.name;
        if (self.model.len != 0) return self.model;
        return default_camera_name;
    }
};

pub const Bootstrap = struct {
    nvr_id: []const u8,
    cameras: []const Camera,

    pub fn cameraIndex(self: *const Bootstrap, vendor_id: []const u8) ?usize {
        for (self.cameras, 0..) |*camera, index| {
            if (std.mem.eql(u8, camera.vendor_id, vendor_id)) return index;
        }
        return null;
    }

    pub fn findCamera(self: *const Bootstrap, vendor_id: []const u8) ?*const Camera {
        return &self.cameras[self.cameraIndex(vendor_id) orelse return null];
    }
};

pub const EventKind = enum {
    motion,
    doorbell,
    // Keep an ID for page overlap even if this type has no host capability.
    unsupported,
};

pub const Event = struct {
    id: []const u8,
    kind: EventKind,
    camera_id: []const u8,
    start: ?i64,
    end: ?i64,

    pub fn effectiveTime(self: Event) ?i64 {
        if (self.kind == .motion and self.end != null) return self.end;
        return self.start;
    }

    fn earlier(_: void, a: Event, b: Event) bool {
        const left = a.effectiveTime();
        const right = b.effectiveTime();
        if (left != right) {
            if (left == null) return false;
            if (right == null) return true;
            return left.? < right.?;
        }
        // An older interval ending as a new one starts must be applied first.
        if (a.start != b.start) return a.start.? < b.start.?;
        if ((a.end == null) != (b.end == null)) return a.end == null;
        return std.mem.lessThan(u8, a.id, b.id);
    }

    /// Protect updates an in-progress motion record in place. A replay of
    /// the older open version cannot reopen a completed interval.
    pub fn advances(self: Event, previous: Event) ParseError!bool {
        if (self.kind != previous.kind or self.start != previous.start or
            !std.mem.eql(u8, self.camera_id, previous.camera_id)) return error.InvalidResponse;
        if (self.end != null and previous.end != null and self.end != previous.end) return error.InvalidResponse;
        return self.kind == .motion and previous.end == null and self.end != null;
    }
};

pub const EventBatch = struct {
    events: []Event,
    full: bool,
};

pub const DeviceStatus = enum {
    online,
    offline,
    degraded,
    pending,
    upgrading,
    unknown,

    pub fn symbol(self: DeviceStatus) []const u8 {
        return switch (self) {
            .online => "online",
            .offline => "offline",
            .degraded => "degraded",
            .pending => "pending",
            .upgrading => "upgrading",
            .unknown => "unknown",
        };
    }
};

pub const RecordingState = enum {
    recording,
    idle,
    disabled,
    unavailable,
    unknown,

    pub fn symbol(self: RecordingState) []const u8 {
        return switch (self) {
            .recording => "recording",
            .idle => "idle",
            .disabled => "disabled",
            .unavailable => "unavailable",
            .unknown => "unknown",
        };
    }
};

fn stateMatches(state: []const u8, comptime expected: []const u8) bool {
    return std.ascii.eqlIgnoreCase(state, expected);
}

fn stateIsUpgrading(state: []const u8) bool {
    return stateMatches(state, "UPGRADING") or
        stateMatches(state, "UPDATING") or
        stateMatches(state, "FIRMWARE_UPDATING") or
        stateMatches(state, "FIRMWARE-UPDATING") or
        stateMatches(state, "FW_UPDATING");
}

fn stateIsPending(state: []const u8) bool {
    return stateMatches(state, "PENDING") or
        stateMatches(state, "ADOPTING") or
        stateMatches(state, "PROVISIONING") or
        stateMatches(state, "CONNECTING") or
        stateMatches(state, "RECONNECTING");
}

pub fn deviceStatus(camera: Camera) DeviceStatus {
    if (camera.is_updating) |updating| {
        if (updating) return .upgrading;
    }
    if (camera.is_connected) |connected| {
        if (!connected) return .offline;
    }
    if (camera.is_adopted) |adopted| {
        if (!adopted) return .pending;
    }
    if (camera.state) |state| {
        if (stateMatches(state, "ONLINE") or stateMatches(state, "CONNECTED") or stateMatches(state, "ADOPTED")) return .online;
        if (stateMatches(state, "OFFLINE") or stateMatches(state, "DISCONNECTED") or stateMatches(state, "UNREACHABLE")) return .offline;
        if (stateIsUpgrading(state)) return .upgrading;
        if (stateIsPending(state)) return .pending;
        if (stateMatches(state, "DEGRADED")) return .degraded;
    }
    if (camera.is_connected) |connected| {
        if (connected) return .online;
    }
    return .unknown;
}

fn cameraUnavailable(camera: Camera) bool {
    if (camera.is_connected) |connected| {
        if (!connected) return true;
    }
    if (camera.is_adopted) |adopted| {
        if (!adopted) return true;
    }
    if (camera.state) |state| {
        if (stateMatches(state, "OFFLINE") or stateMatches(state, "DISCONNECTED") or stateMatches(state, "UNREACHABLE")) {
            return true;
        }
    }
    return false;
}

fn recordingModeDisabled(mode: []const u8) bool {
    return std.ascii.eqlIgnoreCase(mode, "disabled") or
        std.ascii.eqlIgnoreCase(mode, "disable") or
        std.ascii.eqlIgnoreCase(mode, "off") or
        std.ascii.eqlIgnoreCase(mode, "never") or
        std.ascii.eqlIgnoreCase(mode, "none");
}

pub fn recordingState(camera: Camera) RecordingState {
    if (cameraUnavailable(camera)) return .unavailable;
    if (camera.recording_settings) |settings| {
        if (settings.enable) |enabled| {
            if (!enabled) return .disabled;
        }
        if (settings.mode) |mode| {
            if (recordingModeDisabled(mode)) return .disabled;
        }
    }
    if (camera.is_recording) |recording| {
        return if (recording) .recording else .idle;
    }
    return .unknown;
}

fn jsonDepthWithin(body: []const u8) bool {
    var depth: usize = 0;
    var in_string = false;
    var escaped = false;
    for (body) |character| {
        if (in_string) {
            if (escaped) {
                escaped = false;
                continue;
            }
            if (character == '\\') {
                escaped = true;
            } else if (character == '"') {
                in_string = false;
            }
            continue;
        }
        switch (character) {
            '"' => in_string = true,
            '{', '[' => {
                depth += 1;
                if (depth > max_json_depth) return false;
            },
            '}', ']' => {
                if (depth > 0) depth -= 1;
            },
            else => {},
        }
    }
    return true;
}

fn parseJson(arena: std.mem.Allocator, body: []const u8) ParseError!std.json.Value {
    if (body.len == 0 or body.len > max_body_bytes) return error.InvalidResponse;
    if (!std.unicode.utf8ValidateSlice(body)) return error.InvalidResponse;
    if (!jsonDepthWithin(body)) return error.InvalidResponse;
    return std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_body_bytes,
        .parse_numbers = true,
        .allocate = .alloc_if_needed,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidResponse,
    };
}

fn asObject(value: std.json.Value) ParseError!std.json.ObjectMap {
    return switch (value) {
        .object => |object| object,
        else => error.InvalidResponse,
    };
}

fn parseOptionalString(object: std.json.ObjectMap, name: []const u8, max_len: usize, allow_empty: bool) ParseError!?[]const u8 {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .null => null,
        .string => |text| blk: {
            if (!validText(text, max_len, allow_empty)) return error.InvalidResponse;
            break :blk text;
        },
        else => error.InvalidResponse,
    };
}

fn parseOptionalBoolValue(value: std.json.Value) ParseError!?bool {
    return switch (value) {
        .null => null,
        .bool => |flag| flag,
        else => error.InvalidResponse,
    };
}

fn parseOptionalBool(object: std.json.ObjectMap, name: []const u8) ParseError!?bool {
    const value = object.get(name) orelse return null;
    return parseOptionalBoolValue(value);
}

fn applyRecordingEnable(result: *RecordingSettings, value: ?bool) ParseError!void {
    const flag = value orelse return;
    if (result.enable) |existing| {
        if (existing != flag) return error.InvalidResponse;
    } else {
        result.enable = flag;
    }
}

fn parseRecordingSettings(object: std.json.ObjectMap) ParseError!?RecordingSettings {
    const value = object.get("recordingSettings") orelse return null;
    return switch (value) {
        .null => null,
        .object => |settings| blk: {
            var result = RecordingSettings{};
            try applyRecordingEnable(&result, try parseOptionalBool(settings, "enable"));
            try applyRecordingEnable(&result, try parseOptionalBool(settings, "enabled"));
            try applyRecordingEnable(&result, try parseOptionalBool(settings, "isEnabled"));
            try applyRecordingEnable(&result, try parseOptionalBool(settings, "recordingEnabled"));
            if (settings.get("mode")) |mode_value| {
                switch (mode_value) {
                    .null => {},
                    .string => |mode| {
                        if (!validText(mode, max_recording_mode_len, true)) return error.InvalidResponse;
                        result.mode = mode;
                    },
                    else => return error.InvalidResponse,
                }
            }
            break :blk result;
        },
        else => return error.InvalidResponse,
    };
}

fn parseCamera(value: std.json.Value) ParseError!Camera {
    const object = try asObject(value);
    const id_value = object.get("id") orelse return error.InvalidResponse;
    const vendor_id = switch (id_value) {
        .string => |text| text,
        else => return error.InvalidResponse,
    };
    if (!validSafeId(vendor_id, max_camera_id_len)) return error.InvalidResponse;

    var camera = Camera{ .vendor_id = vendor_id };
    if (try parseOptionalString(object, "name", max_name_len, true)) |name| camera.name = name;
    if (try parseOptionalString(object, "model", max_model_len, true)) |model| camera.model = model;
    camera.state = try parseOptionalString(object, "state", max_state_len, true);
    camera.is_connected = try parseOptionalBool(object, "isConnected");
    camera.is_updating = try parseOptionalBool(object, "isUpdating");
    camera.is_adopted = try parseOptionalBool(object, "isAdopted");
    camera.is_recording = try parseOptionalBool(object, "isRecording");
    camera.recording_settings = try parseRecordingSettings(object);
    return camera;
}

fn nvrIdentity(value: std.json.Value) ParseError![]const u8 {
    if (value != .string or !validNvrId(value.string)) return error.InvalidResponse;
    return value.string;
}

/// Read only nvr.id during setup/open. The setup scratch arena is much
/// smaller than a bootstrap with cameras, users and recording metadata.
pub fn parseIdentity(arena: std.mem.Allocator, body: []const u8) ParseError![]const u8 {
    if (body.len == 0 or body.len > max_body_bytes or !jsonDepthWithin(body)) return error.InvalidResponse;
    const Identity = struct { nvr: struct { id: std.json.Value } };
    const identity = std.json.parseFromSliceLeaky(Identity, arena, body, .{
        .ignore_unknown_fields = true,
        .duplicate_field_behavior = .@"error",
        .max_value_len = max_body_bytes,
        .allocate = .alloc_if_needed,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidResponse,
    };
    return nvrIdentity(identity.nvr.id);
}

pub fn parseBootstrap(arena: std.mem.Allocator, body: []const u8) ParseError!Bootstrap {
    const root = try parseJson(arena, body);
    const object = try asObject(root);
    const nvr = try asObject(object.get("nvr") orelse return error.InvalidResponse);
    const nvr_id = try nvrIdentity(nvr.get("id") orelse return error.InvalidResponse);
    const cameras_value = object.get("cameras") orelse return error.InvalidResponse;
    const cameras_array = switch (cameras_value) {
        .array => |array| array,
        else => return error.InvalidResponse,
    };
    if (cameras_array.items.len > max_cameras) return error.InvalidResponse;

    const cameras = try arena.alloc(Camera, cameras_array.items.len);
    for (cameras_array.items, 0..) |item, index| {
        const camera = try parseCamera(item);
        for (cameras[0..index]) |existing| {
            if (std.mem.eql(u8, existing.vendor_id, camera.vendor_id)) return error.InvalidResponse;
        }
        cameras[index] = camera;
    }
    return .{ .nvr_id = nvr_id, .cameras = cameras };
}

fn extractEventIdValue(value: std.json.Value) ?[]const u8 {
    return switch (value) {
        .string => |text| if (validSafeId(text, max_camera_id_len)) text else null,
        .object => |inner| blk: {
            const id_value = inner.get("id") orelse break :blk null;
            break :blk switch (id_value) {
                .string => |text| if (validSafeId(text, max_camera_id_len)) text else null,
                else => null,
            };
        },
        else => null,
    };
}

fn extractEventCameraId(object: std.json.ObjectMap) ?[]const u8 {
    var from_camera: ?[]const u8 = null;
    if (object.get("camera")) |value| {
        switch (value) {
            .null => {},
            else => from_camera = extractEventIdValue(value) orelse return null,
        }
    }
    var from_camera_id: ?[]const u8 = null;
    if (object.get("cameraId")) |value| {
        switch (value) {
            .null => {},
            else => from_camera_id = extractEventIdValue(value) orelse return null,
        }
    }
    if (from_camera) |camera_id| {
        if (from_camera_id) |other_id| {
            if (!std.mem.eql(u8, camera_id, other_id)) return null;
        }
        return camera_id;
    }
    return from_camera_id;
}

fn classifyEventType(raw: []const u8) ?EventKind {
    if (std.ascii.eqlIgnoreCase(raw, "motion")) return .motion;
    if (std.ascii.eqlIgnoreCase(raw, "doorbell") or std.ascii.eqlIgnoreCase(raw, "doorbellRing")) return .doorbell;
    if (std.ascii.eqlIgnoreCase(raw, "ring") or
        std.ascii.eqlIgnoreCase(raw, "ring_doorbell") or
        std.ascii.eqlIgnoreCase(raw, "ring-doorbell") or
        std.ascii.eqlIgnoreCase(raw, "ringdoorbell"))
    {
        return .doorbell;
    }
    return null;
}

fn timestamp(object: std.json.ObjectMap, name: []const u8) ParseError!?i64 {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .null => if (std.mem.eql(u8, name, "end")) null else error.InvalidResponse,
        .integer => |ms| if (ms >= 0) ms else error.InvalidResponse,
        .string => |text| blk: {
            if (text.len == 0 or text.len > 19) return error.InvalidResponse;
            for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidResponse;
            break :blk std.fmt.parseInt(i64, text, 10) catch return error.InvalidResponse;
        },
        else => error.InvalidResponse,
    };
}

fn parseEvent(value: std.json.Value) ParseError!Event {
    const object = try asObject(value);
    const id = (try parseOptionalString(object, "id", max_vendor_event_id_len, false)) orelse return error.InvalidResponse;
    const raw_type = (try parseOptionalString(object, "type", max_event_type_len, false)) orelse return error.InvalidResponse;
    if (!validSafeId(id, max_vendor_event_id_len) or !validSafeId(raw_type, max_event_type_len)) return error.InvalidResponse;
    const kind = classifyEventType(raw_type) orelse .unsupported;
    const start = try timestamp(object, "start");
    const end = try timestamp(object, "end");
    if (kind == .motion and start == null) return error.InvalidResponse;
    if (end) |ms| {
        if (start == null or ms < start.?) return error.InvalidResponse;
    }
    const camera_id = extractEventCameraId(object) orelse blk: {
        if (kind != .unsupported) return error.InvalidResponse;
        // System-wide events may have no camera. Invalid or contradictory
        // camera references are not a well-formed unsupported event.
        for ([_][]const u8{ "camera", "cameraId" }) |field| {
            if (object.get(field)) |reference| {
                if (reference != .null) return error.InvalidResponse;
            }
        }
        break :blk "";
    };
    return .{ .id = id, .kind = kind, .camera_id = camera_id, .start = start, .end = end };
}

fn appendUnique(events: []Event, count: *usize, event: Event) ParseError!void {
    for (events[0..count.*]) |*prior| {
        if (!std.mem.eql(u8, prior.id, event.id)) continue;
        if (try event.advances(prior.*)) prior.* = event;
        return;
    }
    events[count.*] = event;
    count.* += 1;
}

pub fn mergePages(arena: std.mem.Allocator, recent: EventBatch, older: EventBatch) ParseError![]const Event {
    const events = try arena.alloc(Event, recent.events.len + older.events.len);
    @memcpy(events[0..recent.events.len], recent.events);
    var count = recent.events.len;
    for (older.events) |event| try appendUnique(events, &count, event);
    std.mem.sort(Event, events[0..count], {}, Event.earlier);
    return events[0..count];
}

pub fn parseEvents(arena: std.mem.Allocator, body: []const u8) ParseError!EventBatch {
    const root = try parseJson(arena, body);
    const array = switch (root) {
        .array => |items| items,
        else => return error.InvalidResponse,
    };
    if (array.items.len > max_events) return error.InvalidResponse;

    const events = try arena.alloc(Event, array.items.len);
    var count: usize = 0;
    for (array.items) |item| try appendUnique(events, &count, try parseEvent(item));
    std.mem.sort(Event, events[0..count], {}, Event.earlier);
    return .{ .events = events[0..count], .full = array.items.len == max_events };
}

test "bootstrap parses sanitized cameras and tolerates unknown vendor fields" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const body =
        \\{
        \\  "nvr": {"id": "nvr-synthetic", "name": "Synthetic NVR", "extra": {"ignored": true}},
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
        \\      "vendorOnly": ["a", {"nested": 2}]
        \\    },
        \\    {"id": "cam-synthetic-0002", "name": "Garage Synthetic", "model": "UVC-G4-Bullet-Synthetic"}
        \\  ],
        \\  "unknownTopLevel": {"list": [1, 2, 3]}
        \\}
    ;
    const parsed = try parseBootstrap(arena_state.allocator(), body);
    try std.testing.expectEqualStrings("nvr-synthetic", parsed.nvr_id);
    try std.testing.expectEqualStrings(parsed.nvr_id, try parseIdentity(arena_state.allocator(), body));
    try std.testing.expectEqual(@as(usize, 2), parsed.cameras.len);
    const first = parsed.cameras[0];
    try std.testing.expectEqualStrings("cam-synthetic-0001", first.vendor_id);
    try std.testing.expectEqualStrings("Front Door Synthetic", first.name);
    try std.testing.expectEqualStrings("UVC-G4-Doorbell-Synthetic", first.model);
    try std.testing.expectEqualStrings("CONNECTED", first.state.?);
    try std.testing.expectEqual(true, first.is_connected.?);
    try std.testing.expectEqual(false, first.is_updating.?);
    try std.testing.expectEqual(true, first.is_adopted.?);
    try std.testing.expectEqual(true, first.is_recording.?);
    try std.testing.expectEqual(true, first.recording_settings.?.enable.?);
    try std.testing.expectEqualStrings("always", first.recording_settings.?.mode.?);
    try std.testing.expect(parsed.findCamera("cam-synthetic-0002") != null);
    try std.testing.expect(parsed.findCamera("missing") == null);
    try std.testing.expectEqualStrings("Garage Synthetic", parsed.cameras[1].displayName());
    try std.testing.expectEqualStrings(default_camera_name, (Camera{ .vendor_id = "cam-empty" }).displayName());
}

test "bootstrap rejects malformed envelopes duplicate keys and out-of-bounds values" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const invalid = [_][]const u8{
        "",
        "{",
        "[]",
        "{\"cameras\":[]}",
        "{\"nvr\":{\"id\":\"nvr-1\"}}",
        "{\"nvr\":{},\"cameras\":[]}",
        "{\"nvr\":{\"id\":null},\"cameras\":[]}",
        "{\"nvr\":{\"id\":\"bad id\"},\"cameras\":[]}",
        "{\"nvr\":[],\"cameras\":[]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":{}}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[1]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"\"}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"bad id\"}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"bad/id\"}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"cam-1\"},{\"id\":\"cam-1\"}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"cam-1\",\"isConnected\":\"yes\"}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"cam-1\",\"isRecording\":1}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"cam-1\",\"recordingSettings\":[]}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"cam-1\",\"recordingSettings\":{\"enable\":\"yes\"}}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"cam-1\",\"name\":1}]}",
        "{\"nvr\":{\"id\":\"a\"},\"nvr\":{\"id\":\"b\"},\"cameras\":[]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"cam-1\",\"id\":\"cam-2\"}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"cam-1\",\"isConnected\":true,\"isConnected\":false}]}",
        "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[{\"id\":\"cam-1\",\"recordingSettings\":{\"enable\":true,\"enable\":false}}]}",
    };
    for (invalid) |body| {
        try std.testing.expectError(error.InvalidResponse, parseBootstrap(arena, body));
    }

    const oversized = try std.testing.allocator.alloc(u8, max_body_bytes + 1);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, ' ');
    try std.testing.expectError(error.InvalidResponse, parseBootstrap(arena, oversized));

    var many: std.ArrayList(u8) = .empty;
    defer many.deinit(std.testing.allocator);
    try many.appendSlice(std.testing.allocator, "{\"nvr\":{\"id\":\"nvr-1\"},\"cameras\":[");
    for (0..max_cameras + 1) |index| {
        var buffer: [96]u8 = undefined;
        const separator: []const u8 = if (index == 0) "" else ",";
        const item = try std.fmt.bufPrint(&buffer, "{s}{{\"id\":\"cam-{d}\"}}", .{
            separator,
            index,
        });
        try many.appendSlice(std.testing.allocator, item);
    }
    try many.appendSlice(std.testing.allocator, "]}");
    try std.testing.expectError(error.InvalidResponse, parseBootstrap(arena, many.items));

    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(std.testing.allocator);
    for (0..max_json_depth + 1) |_| try deep.append(std.testing.allocator, '[');
    for (0..max_json_depth + 1) |_| try deep.append(std.testing.allocator, ']');
    try std.testing.expectError(error.InvalidResponse, parseBootstrap(arena, deep.items));
}

test "events retain timestamps and order supported and unsupported page markers deterministically" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const body =
        \\[
        \\  {"id":"evt-motion-start","type":"motion","camera":"cam-synthetic-0001","start":1700000000100,"end":null,"extra":1},
        \\  {"id":"evt-motion-end","type":"motion","cameraId":"cam-synthetic-0002","start":1700000000100,"end":1700000000200},
        \\  {"id":"evt-ring","type":"ring","camera":{"id":"cam-synthetic-0001","name":"ignored"}},
        \\  {"id":"evt-doorbell","type":"doorbellRing","cameraId":"cam-synthetic-0001"},
        \\  {"id":"evt-unknown","type":"smartDetectZone","camera":"cam-synthetic-0001","start":1}
        \\]
    ;
    const batch = try parseEvents(arena_state.allocator(), body);
    try std.testing.expectEqual(@as(usize, 5), batch.events.len);
    try std.testing.expectEqual(EventKind.unsupported, batch.events[0].kind);
    try std.testing.expectEqualStrings("evt-motion-start", batch.events[1].id);
    try std.testing.expectEqual(EventKind.motion, batch.events[1].kind);
    try std.testing.expectEqualStrings("cam-synthetic-0001", batch.events[1].camera_id);
    try std.testing.expectEqual(@as(?i64, 1700000000100), batch.events[1].start);
    try std.testing.expect(batch.events[1].end == null);
    try std.testing.expectEqualStrings("evt-motion-end", batch.events[2].id);
    try std.testing.expectEqual(@as(?i64, 1700000000200), batch.events[2].end);
    try std.testing.expectEqual(EventKind.doorbell, batch.events[3].kind);
    try std.testing.expectEqualStrings("evt-doorbell", batch.events[3].id);
    try std.testing.expectEqual(EventKind.doorbell, batch.events[4].kind);
    try std.testing.expectEqualStrings("cam-synthetic-0001", batch.events[4].camera_id);
}

test "identical IDs collapse to the complete motion version but conflicting records are rejected" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const batch = try parseEvents(arena,
        \\[{"id":"a","type":"motion","camera":"c","start":"1","end":2},
        \\ {"id":"a","type":"motion","camera":"c","start":1},
        \\ {"id":"a","type":"motion","camera":"c","start":1,"end":2}]
    );
    try std.testing.expectEqual(@as(usize, 1), batch.events.len);
    try std.testing.expectEqual(@as(?i64, 2), batch.events[0].end);
    const prefix = "[{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\",\"start\":1,\"end\":2},";
    for ([_][]const u8{
        prefix ++ "{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"d\",\"start\":1}]",
        prefix ++ "{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\",\"start\":3}]",
        prefix ++ "{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\",\"start\":1,\"end\":4}]",
        prefix ++ "{\"id\":\"a\",\"type\":\"ring\",\"camera\":\"c\",\"start\":1}]",
    }) |body| try std.testing.expectError(error.InvalidResponse, parseEvents(arena, body));
}

test "events reject malformed envelopes duplicate keys bounds and malformed JSON" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const invalid = [_][]const u8{
        "",
        "{",
        "{}",
        "{\"data\":[]}",
        "[1,",
        "[null]",
        "[7]",
        "[\"not-an-object\"]",
        "[{\"id\":\"a\",\"type\":\"motion\",\"start\":1}]",
        "[{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\",\"start\":[]}]",
        "[{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\",\"start\":\"not-a-time\"}]",
        "[{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\"}]",
        "[{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\",\"start\":-1}]",
        "[{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\",\"start\":1.25}]",
        "[{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\",\"start\":2,\"end\":1}]",
        "[{\"id\":\"a\",\"type\":\"motion\",\"camera\":\"c\",\"end\":2}]",
        "[{\"id\":\"\",\"type\":\"ring\",\"camera\":\"c\"}]",
        "[{\"id\":\"a\",\"type\":\"ring\",\"camera\":\"c\",\"cameraId\":\"d\"}]",
        "[{\"id\":\"a\",\"type\":\"doorbellRing\",\"camera\":\"c\",\"start\":false}]",
        "[{\"id\":\"a\",\"type\":\"smartDetectZone\",\"start\":\"invalid\"}]",
        "[{\"type\":\"smartDetectZone\"}]",
        "[{\"id\":\"evt-1\",\"id\":\"evt-2\",\"type\":\"ring\",\"camera\":\"cam-1\"}]",
    };
    for (invalid) |body| {
        try std.testing.expectError(error.InvalidResponse, parseEvents(arena, body));
    }

    const oversized = try std.testing.allocator.alloc(u8, max_body_bytes + 1);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, ' ');
    try std.testing.expectError(error.InvalidResponse, parseEvents(arena, oversized));

    var many: std.ArrayList(u8) = .empty;
    defer many.deinit(std.testing.allocator);
    try many.appendSlice(std.testing.allocator, "[");
    for (0..max_events + 1) |index| {
        var buffer: [160]u8 = undefined;
        const separator: []const u8 = if (index == 0) "" else ",";
        const item = try std.fmt.bufPrint(
            &buffer,
            "{s}{{\"id\":\"evt-{d}\",\"type\":\"ring\",\"camera\":\"cam-1\"}}",
            .{ separator, index },
        );
        try many.appendSlice(std.testing.allocator, item);
    }
    try many.appendSlice(std.testing.allocator, "]");
    try std.testing.expectError(error.InvalidResponse, parseEvents(arena, many.items));

    const invalid_utf8 = [_]u8{ '[', 0xff, ']' };
    try std.testing.expectError(error.InvalidResponse, parseEvents(arena, &invalid_utf8));
}

test "device status and recording state mappings cover every canonical symbol" {
    try std.testing.expectEqualStrings("online", deviceStatus(.{
        .vendor_id = "c",
        .state = "CONNECTED",
        .is_connected = true,
        .is_adopted = true,
    }).symbol());
    try std.testing.expectEqualStrings("offline", deviceStatus(.{
        .vendor_id = "c",
        .is_connected = false,
    }).symbol());
    try std.testing.expectEqualStrings("upgrading", deviceStatus(.{
        .vendor_id = "c",
        .is_updating = true,
        .is_connected = true,
    }).symbol());
    try std.testing.expectEqualStrings("pending", deviceStatus(.{
        .vendor_id = "c",
        .is_adopted = false,
    }).symbol());
    try std.testing.expectEqualStrings("degraded", deviceStatus(.{
        .vendor_id = "c",
        .state = "DEGRADED",
    }).symbol());
    try std.testing.expectEqualStrings("unknown", deviceStatus(.{ .vendor_id = "c" }).symbol());

    try std.testing.expectEqualStrings("recording", recordingState(.{
        .vendor_id = "c",
        .is_connected = true,
        .is_adopted = true,
        .is_recording = true,
    }).symbol());
    try std.testing.expectEqualStrings("idle", recordingState(.{
        .vendor_id = "c",
        .is_connected = true,
        .is_adopted = true,
        .is_recording = false,
        .recording_settings = .{ .enable = true },
    }).symbol());
    try std.testing.expectEqualStrings("disabled", recordingState(.{
        .vendor_id = "c",
        .is_connected = true,
        .is_adopted = true,
        .is_recording = false,
        .recording_settings = .{ .enable = false },
    }).symbol());
    try std.testing.expectEqualStrings("disabled", recordingState(.{
        .vendor_id = "c",
        .is_connected = true,
        .is_adopted = true,
        .recording_settings = .{ .mode = "disabled" },
    }).symbol());
    try std.testing.expectEqualStrings("unavailable", recordingState(.{
        .vendor_id = "c",
        .is_connected = false,
        .is_recording = true,
    }).symbol());
    try std.testing.expectEqualStrings("unavailable", recordingState(.{
        .vendor_id = "c",
        .is_adopted = false,
    }).symbol());
    try std.testing.expectEqualStrings("unknown", recordingState(.{
        .vendor_id = "c",
        .is_connected = true,
        .is_adopted = true,
    }).symbol());
}
