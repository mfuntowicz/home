const std = @import("std");
const h = @import("home");
const gatt = @import("gatt.zig");
const codec = @import("codec.zig");

// ---------------------------------------------------------------------------
// Sanitized fixtures. Addresses, company identifiers and secrets are
// synthetic test values; no real hardware identifiers are present.

pub const integration_id = "battery";
pub const secret_scope = "battery";
pub const secret_key = "enrollment";
pub const secret_value = "fixture-battery-enrollment-secret";
pub const device_external_id = "bonded-battery-001";
pub const device_endpoint = "/org/bluez/hci0/dev_11_22_33_44_55_66";
pub const device_endpoint_restarted = "/org/bluez/hci1/dev_11_22_33_44_55_66";
pub const settings_json = "{\"profile\":\"bas\"}";

pub const raw_ble_address_colon = "AA:BB:CC:DD:EE:FF";
pub const raw_ble_address_hyphen = "aa-bb-cc-dd-ee-ff";
pub const raw_ble_address_plain = "AABBCCDDEEFF";
pub const raw_ble_address_bluez = "dev_AA_BB_CC_DD_EE_FF";

pub const other_service_uuid = [16]u8{
    0x00, 0x00, 0x18, 0x0E, 0x00, 0x00, 0x10, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
};

pub const other_characteristic_uuid = [16]u8{
    0x00, 0x00, 0x2A, 0x1A, 0x00, 0x00, 0x10, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB,
};

pub const service_uuids_with_battery = [_][16]u8{
    other_service_uuid,
    gatt.battery_service_uuid,
};

pub const service_uuids_only_battery = [_][16]u8{
    gatt.battery_service_uuid,
};

// Manufacturer advertisement fixture payloads for the decoder.
pub const manufacturer_valid_data = codec.manufacturer_prefix ++ [_]u8{77};
pub const manufacturer_valid_zero_data = codec.manufacturer_prefix ++ [_]u8{0};
pub const manufacturer_valid_full_data = codec.manufacturer_prefix ++ [_]u8{100};
pub const manufacturer_short_data = [_]u8{ 0x42, 0x54 };
pub const manufacturer_prefix_only_data = [_]u8{ 0x42, 0x54, 0x01 };
pub const manufacturer_long_data = codec.manufacturer_prefix ++ [_]u8{ 77, 0x00 };
pub const manufacturer_wrong_prefix_data = [_]u8{ 0x42, 0x54, 0x02, 77 };
pub const manufacturer_invalid_101_data = codec.manufacturer_prefix ++ [_]u8{101};
pub const manufacturer_invalid_255_data = codec.manufacturer_prefix ++ [_]u8{255};
pub const manufacturer_empty_data = [_]u8{};

const unknown_company_records = [_]h.BleManufacturerRecord{
    .{ .company_id = 0x9999, .data = &manufacturer_valid_data },
};

const malformed_records = [_]h.BleManufacturerRecord{
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_empty_data },
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_short_data },
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_prefix_only_data },
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_long_data },
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_wrong_prefix_data },
};

const invalid_level_records = [_]h.BleManufacturerRecord{
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_invalid_101_data },
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_invalid_255_data },
};

const valid_manufacturer_records = [_]h.BleManufacturerRecord{
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_valid_data },
};

const mixed_manufacturer_records = [_]h.BleManufacturerRecord{
    .{ .company_id = 0x9999, .data = &manufacturer_valid_data },
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_short_data },
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_long_data },
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_valid_data },
};

const conflicting_manufacturer_records = [_]h.BleManufacturerRecord{
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_valid_data },
    .{ .company_id = codec.manufacturer_company_id, .data = &manufacturer_valid_full_data },
};

/// Partial advertisement: Battery Service UUID only, no name, no manufacturer
/// records. Discovery must be able to match it without trusting a name.
pub const ble_report_service_only: h.BleReport = .{
    .address = raw_ble_address_colon,
    .address_type = .random,
    .name = null,
    .service_uuids = &service_uuids_only_battery,
    .manufacturer_records = &.{},
    .service_data = &.{},
    .rssi = -64,
    .last_seen_mono_ms = 1_000,
};

/// Mixed advertisement: battery UUID plus service data and several
/// manufacturer records (unknown company, malformed lengths, valid record).
pub const ble_report_mixed: h.BleReport = .{
    .address = "untrusted-rotating-address",
    .address_type = .random,
    .name = "Battery sensor",
    .service_uuids = &service_uuids_with_battery,
    .manufacturer_records = &mixed_manufacturer_records,
    .service_data = &.{},
    .rssi = -70,
    .last_seen_mono_ms = 2_000,
};

/// Manufacturer-only fixture for the separate advertisement decoder: no
/// Battery Service UUID is present.
pub const ble_report_manufacturer_only: h.BleReport = .{
    .address = raw_ble_address_colon,
    .address_type = .public,
    .name = null,
    .service_uuids = &.{},
    .manufacturer_records = &valid_manufacturer_records,
    .service_data = &.{},
    .last_seen_mono_ms = 3_000,
};

pub const ble_report_unknown_company: h.BleReport = .{
    .address = raw_ble_address_colon,
    .address_type = .random,
    .name = "Other sensor",
    .service_uuids = &service_uuids_only_battery,
    .manufacturer_records = &unknown_company_records,
    .service_data = &.{},
    .last_seen_mono_ms = 4_000,
};

pub const ble_report_malformed: h.BleReport = .{
    .address = raw_ble_address_colon,
    .address_type = .random,
    .name = "Malformed sensor",
    .service_uuids = &service_uuids_only_battery,
    .manufacturer_records = &malformed_records,
    .service_data = &.{},
    .last_seen_mono_ms = 5_000,
};

pub const ble_report_invalid_level: h.BleReport = .{
    .address = raw_ble_address_colon,
    .address_type = .random,
    .name = "Invalid level sensor",
    .service_uuids = &service_uuids_only_battery,
    .manufacturer_records = &invalid_level_records,
    .service_data = &.{},
    .last_seen_mono_ms = 6_000,
};

pub const ble_report_conflicting: h.BleReport = .{
    .address = raw_ble_address_colon,
    .address_type = .random,
    .name = "Conflicting sensor",
    .service_uuids = &service_uuids_only_battery,
    .manufacturer_records = &conflicting_manufacturer_records,
    .service_data = &.{},
    .last_seen_mono_ms = 7_000,
};

/// GATT payload fixtures for Battery Level (characteristic 0x2A19).
pub const gatt_level_0 = [_]u8{0};
pub const gatt_level_69 = [_]u8{69};
pub const gatt_level_70 = [_]u8{70};
pub const gatt_level_73 = [_]u8{73};
pub const gatt_level_74 = [_]u8{74};
pub const gatt_level_75 = [_]u8{75};
pub const gatt_level_76 = [_]u8{76};
pub const gatt_level_77 = [_]u8{77};
pub const gatt_level_78 = [_]u8{78};
pub const gatt_level_100 = [_]u8{100};
pub const gatt_invalid_empty = [_]u8{};
pub const gatt_invalid_two = [_]u8{ 50, 50 };
pub const gatt_invalid_101 = [_]u8{101};
pub const gatt_invalid_255 = [_]u8{255};

pub fn gattValue(value: []const u8, locator: []const u8, receipt_mono_ms: u64) h.GattValue {
    return .{
        .service_uuid = gatt.battery_service_uuid,
        .characteristic_uuid = gatt.battery_level_characteristic_uuid,
        .locator = locator,
        .value = value,
        .receipt_mono_ms = receipt_mono_ms,
    };
}

pub fn candidate() h.Candidate {
    return .{ .advertisement = .{
        .transport = .ble,
        .interface = "hci0",
        .service_type = "180f",
        .instance_name = "Battery sensor",
        .addresses = &.{},
        .port = null,
        .attributes = "{\"profile\":\"bas\"}",
    } };
}

pub fn validConfig() h.InstanceConfig {
    return .{
        .integration_id = integration_id,
        .config_version = 1,
        .external_id = device_external_id,
        .endpoint = device_endpoint,
        .secret = .{ .scope = secret_scope, .key = secret_key },
        .settings = settings_json,
    };
}

// ---------------------------------------------------------------------------
// Deterministic host fakes. Only referenced by tests.

pub const FakeBle = struct {
    allocator: std.mem.Allocator,
    read_service: [16]u8 = std.mem.zeroes([16]u8),
    read_characteristic: [16]u8 = std.mem.zeroes([16]u8),
    read_locator: []const u8 = "",
    read_value: []const u8 = "",
    read_receipt_mono_ms: u64 = 0,
    read_configured: bool = false,
    read_error: ?h.DriverError = null,
    subscribe_error: ?h.DriverError = null,
    unsubscribe_error: ?h.DriverError = null,
    read_count: usize = 0,
    subscribe_count: usize = 0,
    unsubscribe_count: usize = 0,
    write_count: usize = 0,
    last_subscribe_locator: []const u8 = "",
    last_subscribe_locator_buf: [256]u8 = undefined,
    last_subscribe_service: [16]u8 = std.mem.zeroes([16]u8),
    last_subscribe_characteristic: [16]u8 = std.mem.zeroes([16]u8),
    last_unsubscribe_locator: []const u8 = "",
    last_unsubscribe_locator_buf: [256]u8 = undefined,
    last_write_value: []const u8 = "",

    fn rememberLocator(buffer: *[256]u8, locator: []const u8) []const u8 {
        const length = @min(locator.len, buffer.len);
        @memcpy(buffer[0..length], locator[0..length]);
        return buffer[0..length];
    }

    pub fn init(allocator: std.mem.Allocator) FakeBle {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *FakeBle) void {
        if (self.read_configured) {
            self.allocator.free(self.read_locator);
            self.allocator.free(self.read_value);
        }
    }

    pub fn setRead(
        self: *FakeBle,
        service: [16]u8,
        characteristic: [16]u8,
        locator: []const u8,
        value: []const u8,
        receipt_mono_ms: u64,
    ) !void {
        if (self.read_configured) {
            self.allocator.free(self.read_locator);
            self.allocator.free(self.read_value);
        }
        self.read_service = service;
        self.read_characteristic = characteristic;
        self.read_locator = try self.allocator.dupe(u8, locator);
        self.read_value = try self.allocator.dupe(u8, value);
        self.read_receipt_mono_ms = receipt_mono_ms;
        self.read_configured = true;
        self.read_error = null;
    }

    pub fn asService(self: *FakeBle) h.BleService {
        return .{
            .ptr = self,
            .read_fn = read,
            .subscribe_fn = subscribe,
            .unsubscribe_fn = unsubscribe,
            .write_fn = write,
        };
    }

    fn read(
        ptr: *anyopaque,
        endpoint: h.BleEndpoint,
        service_uuid: [16]u8,
        characteristic_uuid: [16]u8,
        out: *h.GattValue,
    ) h.DriverError!void {
        const self: *FakeBle = @ptrCast(@alignCast(ptr));
        self.read_count += 1;
        if (self.read_error) |err| return err;
        if (!self.read_configured) return error.Unsupported;
        if (!std.mem.eql(u8, &self.read_service, &service_uuid) or
            !std.mem.eql(u8, &self.read_characteristic, &characteristic_uuid)) return error.InvalidResponse;
        if (self.read_locator.len != endpoint.locator.len or
            !std.mem.eql(u8, self.read_locator, endpoint.locator))
        {
            return error.Offline;
        }
        out.* = .{
            .service_uuid = self.read_service,
            .characteristic_uuid = self.read_characteristic,
            .locator = self.read_locator,
            .value = self.read_value,
            .receipt_mono_ms = self.read_receipt_mono_ms,
        };
    }

    fn subscribe(
        ptr: *anyopaque,
        endpoint: h.BleEndpoint,
        service_uuid: [16]u8,
        characteristic_uuid: [16]u8,
    ) h.DriverError!void {
        const self: *FakeBle = @ptrCast(@alignCast(ptr));
        self.subscribe_count += 1;
        self.last_subscribe_locator = rememberLocator(&self.last_subscribe_locator_buf, endpoint.locator);
        self.last_subscribe_service = service_uuid;
        self.last_subscribe_characteristic = characteristic_uuid;
        if (self.subscribe_error) |err| return err;
    }

    fn unsubscribe(
        ptr: *anyopaque,
        endpoint: h.BleEndpoint,
        service_uuid: [16]u8,
        characteristic_uuid: [16]u8,
    ) h.DriverError!void {
        _ = service_uuid;
        _ = characteristic_uuid;
        const self: *FakeBle = @ptrCast(@alignCast(ptr));
        self.unsubscribe_count += 1;
        self.last_unsubscribe_locator = rememberLocator(&self.last_unsubscribe_locator_buf, endpoint.locator);
        if (self.unsubscribe_error) |err| return err;
    }

    fn write(ptr: *anyopaque, request: h.BleWrite) h.DriverError!h.Delivery {
        const self: *FakeBle = @ptrCast(@alignCast(ptr));
        self.write_count += 1;
        self.last_write_value = request.value;
        return error.Unsupported;
    }
};

pub const FakeSecrets = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(Entry) = .empty,
    get_calls: usize = 0,
    get_error: ?h.DriverError = null,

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
        if (self.get_error) |err| return err;
        for (self.entries.items) |entry| {
            if (std.mem.eql(u8, entry.scope, reference.scope) and std.mem.eql(u8, entry.key, reference.key)) {
                return entry.value;
            }
        }
        return error.Unauthorized;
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

pub const RecordingSink = struct {
    allocator: std.mem.Allocator,
    allowed_kinds: ?[]const h.Kind = null,
    observations: std.ArrayList(Observation) = .empty,
    fail_next: bool = false,

    pub fn init(allocator: std.mem.Allocator, allowed_kinds: ?[]const h.Kind) RecordingSink {
        return .{ .allocator = allocator, .allowed_kinds = allowed_kinds };
    }

    pub fn deinit(self: *RecordingSink) void {
        for (self.observations.items) |obs| {
            self.allocator.free(obs.external_device);
            self.allocator.free(obs.endpoint);
            freeValue(self.allocator, obs.value);
        }
        self.observations.deinit(self.allocator);
    }

    fn freeValue(allocator: std.mem.Allocator, value: h.Value) void {
        if (value == .symbol) allocator.free(value.symbol);
    }

    fn copyValue(allocator: std.mem.Allocator, value: h.Value) !h.Value {
        return switch (value) {
            .symbol => |symbol| .{ .symbol = try allocator.dupe(u8, symbol) },
            else => value,
        };
    }

    fn kindAllowed(self: *const RecordingSink, kind: h.Kind) bool {
        const allowed = self.allowed_kinds orelse return true;
        for (allowed) |candidate_kind| {
            if (candidate_kind == kind) return true;
        }
        return false;
    }

    pub fn asSink(self: *RecordingSink) h.Sink {
        return .{ .ptr = self, .observe_fn = observe };
    }

    fn observe(ptr: *anyopaque, key: h.Key, value: h.Value, quality: h.Quality, observed_utc_ms: u64) h.DriverError!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ptr));
        if (self.fail_next) {
            self.fail_next = false;
            return error.Busy;
        }
        h.validateValue(key.kind, value) catch return error.InvalidResponse;
        if (!self.kindAllowed(key.kind)) return error.InvalidResponse;
        if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
        const external_device = try self.allocator.dupe(u8, key.external_device);
        errdefer self.allocator.free(external_device);
        const endpoint = try self.allocator.dupe(u8, key.endpoint);
        errdefer self.allocator.free(endpoint);
        const copied_value = try copyValue(self.allocator, value);
        errdefer freeValue(self.allocator, copied_value);
        try self.observations.append(self.allocator, .{
            .external_device = external_device,
            .endpoint = endpoint,
            .kind = key.kind,
            .value = copied_value,
            .quality = quality,
            .observed_utc_ms = observed_utc_ms,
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

pub const RecordingInventory = struct {
    allocator: std.mem.Allocator,
    allowed_kinds: ?[]const h.Kind = null,
    committed_devices: std.ArrayList(InventoryDevice) = .empty,
    committed_capabilities: std.ArrayList(InventoryCapability) = .empty,
    staged_devices: std.ArrayList(InventoryDevice) = .empty,
    staged_capabilities: std.ArrayList(InventoryCapability) = .empty,
    staging: bool = false,

    pub fn init(allocator: std.mem.Allocator, allowed_kinds: ?[]const h.Kind) RecordingInventory {
        return .{ .allocator = allocator, .allowed_kinds = allowed_kinds };
    }

    pub fn deinit(self: *RecordingInventory) void {
        self.freeDevices(&self.committed_devices);
        self.freeCapabilities(&self.committed_capabilities);
        self.freeDevices(&self.staged_devices);
        self.freeCapabilities(&self.staged_capabilities);
        self.committed_devices.deinit(self.allocator);
        self.committed_capabilities.deinit(self.allocator);
        self.staged_devices.deinit(self.allocator);
        self.staged_capabilities.deinit(self.allocator);
    }

    fn freeDevices(self: *RecordingInventory, list: *std.ArrayList(InventoryDevice)) void {
        for (list.items) |device| {
            self.allocator.free(device.external_id);
            self.allocator.free(device.name);
        }
        list.clearRetainingCapacity();
    }

    fn freeCapabilities(self: *RecordingInventory, list: *std.ArrayList(InventoryCapability)) void {
        for (list.items) |capability| {
            self.allocator.free(capability.external_device);
            self.allocator.free(capability.endpoint);
        }
        list.clearRetainingCapacity();
    }

    pub fn begin(self: *RecordingInventory) void {
        self.freeDevices(&self.staged_devices);
        self.freeCapabilities(&self.staged_capabilities);
        self.staging = true;
    }

    pub fn commit(self: *RecordingInventory) !void {
        if (!self.staging) return error.InvalidResponse;
        self.freeDevices(&self.committed_devices);
        self.freeCapabilities(&self.committed_capabilities);
        self.committed_devices.deinit(self.allocator);
        self.committed_capabilities.deinit(self.allocator);
        self.committed_devices = self.staged_devices;
        self.committed_capabilities = self.staged_capabilities;
        self.staged_devices = .empty;
        self.staged_capabilities = .empty;
        self.staging = false;
    }

    pub fn rollback(self: *RecordingInventory) void {
        self.freeDevices(&self.staged_devices);
        self.freeCapabilities(&self.staged_capabilities);
        self.staging = false;
    }

    pub fn asInventory(self: *RecordingInventory) h.Inventory {
        return .{ .ptr = self, .device_fn = stageDevice, .capability_fn = stageCapability };
    }

    fn stageDevice(ptr: *anyopaque, external_id: []const u8, name: []const u8) h.DriverError!void {
        const self: *RecordingInventory = @ptrCast(@alignCast(ptr));
        if (!self.staging) return error.InvalidResponse;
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

    fn kindAllowed(self: *const RecordingInventory, kind: h.Kind) bool {
        const allowed = self.allowed_kinds orelse return true;
        for (allowed) |candidate_kind| {
            if (candidate_kind == kind) return true;
        }
        return false;
    }

    fn stageCapability(ptr: *anyopaque, key: h.Key, descriptor: h.Descriptor) h.DriverError!void {
        const self: *RecordingInventory = @ptrCast(@alignCast(ptr));
        if (!self.staging) return error.InvalidResponse;
        if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
        if (!self.kindAllowed(key.kind)) return error.InvalidResponse;
        h.ensureCanonical(descriptor) catch return error.InvalidResponse;
        if (descriptor.kind != key.kind) return error.InvalidResponse;
        var parent_found = false;
        for (self.staged_devices.items) |device| {
            if (std.mem.eql(u8, device.external_id, key.external_device)) parent_found = true;
        }
        if (!parent_found) return error.InvalidResponse;
        for (self.staged_capabilities.items) |capability| {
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
        try self.staged_capabilities.append(self.allocator, .{
            .external_device = device_copy,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .descriptor = descriptor,
        });
    }
};

pub const FakeFlow = struct {
    flow: h.Flow = undefined,
    next_counter: u64 = 1,
    current_token: ?h.StepToken = null,
    stale_rejections: usize = 0,

    pub fn init(self: *FakeFlow, integration_id_value: []const u8, candidate_value: h.Candidate) void {
        self.* = .{ .flow = undefined, .next_counter = 1, .current_token = null, .stale_rejections = 0 };
        self.flow = .{
            .ptr = self,
            .integration_id = integration_id_value,
            .candidate = candidate_value,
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
    secrets: FakeSecrets = undefined,
    ble: FakeBle = undefined,
    context: h.Context = undefined,

    pub fn init(self: *Harness, allocator: std.mem.Allocator) void {
        self.allocator = allocator;
        self.scratch = h.Scratch.init(&self.scratch_buf);
        self.secrets = FakeSecrets.init(allocator);
        self.ble = FakeBle.init(allocator);
        self.context = .{
            .allocator = allocator,
            .scratch = &self.scratch,
            .clock = &self.clock,
            .cancellation = &self.cancellation,
            .logger = .{},
            .transport = .{},
            .secrets = self.secrets.asSecrets(),
            .ble = self.ble.asService(),
        };
    }

    pub fn deinit(self: *Harness) void {
        self.secrets.deinit();
        self.ble.deinit();
    }

    pub fn putSecret(self: *Harness, scope: []const u8, key: []const u8, value: []const u8) !void {
        try self.secrets.put(scope, key, value);
    }

    pub fn advance(self: *Harness, delta_ms: u64) void {
        self.clock.mono_ms += delta_ms;
        self.clock.utc_ms += delta_ms;
    }
};

test "fixtures use canonical battery service and characteristic UUIDs" {
    try std.testing.expectEqualSlices(u8, &gatt.battery_service_uuid, &service_uuids_only_battery[0]);
    try std.testing.expectEqualSlices(u8, &gatt.battery_service_uuid, &service_uuids_with_battery[1]);
    try std.testing.expectEqual(@as(usize, 1), ble_report_service_only.service_uuids.len);
    try std.testing.expectEqual(@as(usize, 0), ble_report_service_only.manufacturer_records.len);
    try std.testing.expectEqual(@as(usize, 0), ble_report_manufacturer_only.service_uuids.len);
    try std.testing.expectEqual(@as(usize, 1), ble_report_manufacturer_only.manufacturer_records.len);
    try std.testing.expectEqual(@as(usize, 4), ble_report_mixed.manufacturer_records.len);
    try std.testing.expectEqual(codec.manufacturer_company_id, ble_report_manufacturer_only.manufacturer_records[0].company_id);
}
