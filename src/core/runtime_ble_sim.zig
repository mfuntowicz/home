//! Deterministic file-driven BlueZ fixture used strictly when the explicit
//! simulation flag (--simulate-bluez / HOME_SIMULATE_BLUEZ) is set. The state
//! file describes the selected adapter and BlueZ Device1/GATT objects; edits
//! emit the same D-Bus signals as the in-memory `ble_fixtures.FakeBlueZ` model.
//! No real bus, adapter or Bluetooth hardware is touched.
const std = @import("std");
const h = @import("home");
const ble_host = @import("ble_host");
const fx = @import("ble_fixtures");
const codec = ble_host.codec_public;

pub const max_state_bytes = 256 * 1024;
pub const max_devices = 16;
pub const max_manufacturer_records = 8;
pub const max_manufacturer_bytes = 64;
pub const max_service_data_entries = 8;
pub const max_uuid_entries = 16;

const default_flags = [_][]const u8{ "read", "notify" };

const DeviceModel = struct {
    adapter_id: []const u8,
    address: []const u8,
    address_type: []const u8,
    name: ?[]const u8 = null,
    paired: bool = false,
    rssi: ?i16 = null,
    uuids: []const []const u8 = &.{},
    manufacturer: []const fx.ManufacturerFixture = &.{},
    service_data: []const fx.ServiceDataFixture = &.{},
    battery_bytes: ?[]const u8 = null,
    flags: []const []const u8 = default_flags[0..],
    device_path: []const u8 = "",
    service_path: ?[]const u8 = null,
    char_path: ?[]const u8 = null,

    fn hasBatteryGatt(self: *const DeviceModel) bool {
        return self.battery_bytes != null and self.service_path != null and self.char_path != null;
    }
};

const Model = struct {
    adapter_id: []const u8 = "hci0",
    adapter_present: bool = true,
    adapter_powered: bool = true,
    adapter_blocked: bool = false,
    restart_seq: u64 = 0,
    notify_seq: u64 = 0,
    notify_level: ?u8 = null,
    notify_bytes: ?[]const u8 = null,
    notify_address: ?[]const u8 = null,
    revoke_permissions: bool = false,
    pair_error: ?[]const u8 = null,
    connect_error: ?[]const u8 = null,
    devices: []const DeviceModel = &.{},

    fn adapterPath(self: *const Model, allocator: std.mem.Allocator) ![]const u8 {
        return std.fmt.allocPrint(allocator, "/org/bluez/{s}", .{self.adapter_id});
    }

    fn findDevice(self: *const Model, address: []const u8) ?*const DeviceModel {
        for (self.devices) |*device| {
            if (std.mem.eql(u8, device.address, address)) return device;
        }
        return null;
    }

    fn findNotifyTarget(self: *const Model) ?*const DeviceModel {
        if (self.notify_address) |address| {
            if (self.findDevice(address)) |device| return device;
        }
        for (self.devices) |*device| {
            if (device.hasBatteryGatt()) return device;
        }
        return null;
    }
};

pub const Sim = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []u8,
    fake: fx.FakeBlueZ,
    arenas: std.ArrayList(std.heap.ArenaAllocator) = .empty,
    current: ?Model = null,
    last_raw: ?[]u8 = null,
    pending_restart_end: bool = false,
    parse_errors: u64 = 0,
    applied_changes: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !*Sim {
        if (path.len == 0) return error.InvalidConfig;
        const self = allocator.create(Sim) catch return error.OutOfMemory;
        errdefer allocator.destroy(self);
        const owned_path = allocator.dupe(u8, path) catch return error.OutOfMemory;
        errdefer allocator.free(owned_path);
        self.* = .{
            .allocator = allocator,
            .io = io,
            .path = owned_path,
            .fake = fx.FakeBlueZ.init(allocator),
        };
        errdefer self.deinit();
        const raw = try readStateFile(io, allocator, path);
        defer allocator.free(raw);
        const model = self.parseModel(raw) catch return error.InvalidConfig;
        self.installAll(model, false) catch |err| return err;
        self.current = model;
        self.last_raw = allocator.dupe(u8, raw) catch return error.OutOfMemory;
        return self;
    }

    pub fn deinit(self: *Sim) void {
        if (self.last_raw) |raw| self.allocator.free(raw);
        self.last_raw = null;
        for (self.arenas.items) |*arena| arena.deinit();
        self.arenas.deinit(self.allocator);
        self.fake.deinit();
        self.allocator.free(self.path);
        self.path = &.{};
    }

    pub fn destroy(self: *Sim) void {
        const allocator = self.allocator;
        self.deinit();
        allocator.destroy(self);
    }

    pub fn bus(self: *Sim) ble_host.Bus {
        return self.fake.asBus();
    }

    /// Reads the control file and applies changed adapter/device state. The
    /// returned errors are counted in `parse_errors`; the loop never fails.
    pub fn sync(self: *Sim) void {
        if (self.pending_restart_end) {
            self.fake.endRestart() catch {};
            self.pending_restart_end = false;
            return;
        }
        const raw = readStateFile(self.io, self.allocator, self.path) catch return;
        defer self.allocator.free(raw);
        if (self.last_raw) |previous| {
            if (std.mem.eql(u8, previous, raw)) return;
        }
        const model = self.parseModel(raw) catch {
            self.parse_errors +|= 1;
            if (self.last_raw) |old| self.allocator.free(old);
            self.last_raw = self.allocator.dupe(u8, raw) catch null;
            return;
        };
        const old = self.current orelse {
            // Treat a missing baseline like an initial install.
            self.installAll(model, false) catch {
                self.parse_errors +|= 1;
                return;
            };
            self.current = model;
            self.replaceRaw(raw);
            self.applied_changes +|= 1;
            return;
        };
        self.applyChange(old, model) catch {
            self.parse_errors +|= 1;
            self.replaceRaw(raw);
            return;
        };
        self.current = model;
        self.replaceRaw(raw);
        self.applied_changes +|= 1;
    }

    fn replaceRaw(self: *Sim, raw: []const u8) void {
        if (self.last_raw) |old| self.allocator.free(old);
        self.last_raw = self.allocator.dupe(u8, raw) catch null;
    }

    fn readStateFile(io: std.Io, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
        var file = if (std.fs.path.isAbsolute(path))
            try std.Io.Dir.openFileAbsolute(io, path, .{})
        else
            try std.Io.Dir.cwd().openFile(io, path, .{});
        defer file.close(io);
        var buffer: [4096]u8 = undefined;
        var reader = file.reader(io, &buffer);
        return reader.interface.allocRemaining(allocator, .limited(max_state_bytes)) catch |err| switch (err) {
            error.OutOfMemory, error.StreamTooLong => err,
            else => error.InvalidConfig,
        };
    }

    fn parseModel(self: *Sim, raw: []const u8) !Model {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        errdefer arena.deinit();
        const arena_alloc = arena.allocator();
        const owned = arena_alloc.dupe(u8, raw) catch return error.OutOfMemory;
        const parsed = std.json.parseFromSliceLeaky(std.json.Value, arena_alloc, owned, .{
            .max_value_len = max_state_bytes,
        }) catch return error.InvalidConfig;
        const root = switch (parsed) {
            .object => |map| map,
            else => return error.InvalidConfig,
        };

        var model = Model{};
        if (root.get("version")) |version_value| {
            const version = switch (version_value) {
                .integer => |value| value,
                else => return error.InvalidConfig,
            };
            if (version != 1) return error.InvalidConfig;
        }
        if (root.get("adapter")) |adapter_value| {
            const adapter_obj = switch (adapter_value) {
                .object => |map| map,
                else => return error.InvalidConfig,
            };
            if (adapter_obj.get("id")) |id_value| {
                const id = try jsonString(id_value, 16);
                if (!validAdapterId(id)) return error.InvalidConfig;
                model.adapter_id = try arena_alloc.dupe(u8, id);
            }
            if (adapter_obj.get("present")) |value| model.adapter_present = try jsonBool(value);
            if (adapter_obj.get("powered")) |value| model.adapter_powered = try jsonBool(value);
            if (adapter_obj.get("blocked")) |value| model.adapter_blocked = try jsonBool(value);
        }
        if (root.get("restart_seq")) |value| model.restart_seq = try jsonUint(value, 64);
        if (root.get("notify_seq")) |value| model.notify_seq = try jsonUint(value, 64);
        if (root.get("notify_level")) |value| {
            const level = try jsonUint(value, 255);
            model.notify_level = @intCast(level);
            const byte = try arena_alloc.alloc(u8, 1);
            byte[0] = @intCast(level);
            model.notify_bytes = byte;
        }
        if (root.get("notify_address")) |value| {
            const address = try canonicalAddress(arena_alloc, try jsonString(value, 32));
            model.notify_address = address;
        }
        if (root.get("revoke_permissions")) |value| model.revoke_permissions = try jsonBool(value);
        if (root.get("pair_error")) |value| model.pair_error = try arena_alloc.dupe(u8, try jsonString(value, 96));
        if (root.get("connect_error")) |value| model.connect_error = try arena_alloc.dupe(u8, try jsonString(value, 96));

        const devices_value = root.get("devices") orelse return model;
        const items = switch (devices_value) {
            .array => |list| list.items,
            else => return error.InvalidConfig,
        };
        if (items.len > max_devices) return error.InvalidConfig;
        const devices = try arena_alloc.alloc(DeviceModel, items.len);
        for (items, 0..) |item, index| {
            devices[index] = try self.parseDevice(arena_alloc, model, item);
        }
        model.devices = devices;

        try self.arenas.append(self.allocator, arena);
        return model;
    }

    fn parseDevice(self: *Sim, allocator: std.mem.Allocator, model: Model, value: std.json.Value) !DeviceModel {
        _ = self;
        const object = switch (value) {
            .object => |map| map,
            else => return error.InvalidConfig,
        };
        const address = try canonicalAddress(allocator, try jsonString(object.get("address") orelse return error.InvalidConfig, 32));
        var device = DeviceModel{
            .adapter_id = model.adapter_id,
            .address = address,
            .address_type = "public",
        };
        if (object.get("name")) |name_value| {
            const name = try jsonString(name_value, 128);
            if (name.len == 0) return error.InvalidConfig;
            device.name = try allocator.dupe(u8, name);
        }
        if (object.get("address_type")) |type_value| {
            const text = try jsonString(type_value, 16);
            if (!std.mem.eql(u8, text, "public") and !std.mem.eql(u8, text, "random")) return error.InvalidConfig;
            device.address_type = try allocator.dupe(u8, text);
        }
        if (object.get("paired")) |flag| device.paired = try jsonBool(flag);
        if (object.get("rssi")) |rssi_value| {
            const rssi = try jsonInt(rssi_value, -128, 127);
            device.rssi = @intCast(rssi);
        }
        if (object.get("service_uuids")) |uuids_value| {
            const items = switch (uuids_value) {
                .array => |list| list.items,
                else => return error.InvalidConfig,
            };
            if (items.len > max_uuid_entries) return error.InvalidConfig;
            const list = try allocator.alloc([]const u8, items.len);
            for (items, 0..) |item, index| {
                const text = try jsonString(item, 64);
                if (codec.parseUuid(text) == null) return error.InvalidConfig;
                list[index] = try allocator.dupe(u8, text);
            }
            device.uuids = list;
        }
        if (object.get("manufacturer_data")) |mfr_value| {
            const items = switch (mfr_value) {
                .array => |list| list.items,
                else => return error.InvalidConfig,
            };
            if (items.len > max_manufacturer_records) return error.InvalidConfig;
            const records = try allocator.alloc(fx.ManufacturerFixture, items.len);
            for (items, 0..) |item, index| {
                const record_obj = switch (item) {
                    .object => |map| map,
                    else => return error.InvalidConfig,
                };
                const company_id = try jsonUint(record_obj.get("company_id") orelse return error.InvalidConfig, 65535);
                const data = try parseByteArray(allocator, record_obj.get("data") orelse return error.InvalidConfig, max_manufacturer_bytes);
                records[index] = .{ .company_id = @intCast(company_id), .data = data };
            }
            device.manufacturer = records;
        }
        if (object.get("service_data")) |sd_value| {
            const items = switch (sd_value) {
                .array => |list| list.items,
                else => return error.InvalidConfig,
            };
            if (items.len > max_service_data_entries) return error.InvalidConfig;
            const records = try allocator.alloc(fx.ServiceDataFixture, items.len);
            for (items, 0..) |item, index| {
                const record_obj = switch (item) {
                    .object => |map| map,
                    else => return error.InvalidConfig,
                };
                const uuid = try jsonString(record_obj.get("uuid") orelse return error.InvalidConfig, 64);
                if (codec.parseUuid(uuid) == null) return error.InvalidConfig;
                const data = try parseByteArray(allocator, record_obj.get("data") orelse return error.InvalidConfig, 128);
                records[index] = .{
                    .uuid = try allocator.dupe(u8, uuid),
                    .data = data,
                };
            }
            device.service_data = records;
        }
        if (object.get("flags")) |flags_value| {
            const items = switch (flags_value) {
                .array => |list| list.items,
                else => return error.InvalidConfig,
            };
            if (items.len == 0 or items.len > 8) return error.InvalidConfig;
            const flags = try allocator.alloc([]const u8, items.len);
            for (items, 0..) |item, index| {
                const text = try jsonString(item, 32);
                flags[index] = try allocator.dupe(u8, text);
            }
            device.flags = flags;
        }
        if (object.get("battery_bytes")) |bytes_value| {
            device.battery_bytes = try parseByteArray(allocator, bytes_value, 32);
        } else if (object.get("battery_level")) |level_value| {
            const level = try jsonUint(level_value, 255);
            const bytes = try allocator.alloc(u8, 1);
            bytes[0] = @intCast(level);
            device.battery_bytes = bytes;
        }

        device.device_path = try fx.Fixtures.devicePath(allocator, model.adapter_id, device.address);
        if (device.battery_bytes != null) {
            const service_path = try std.fmt.allocPrint(allocator, "{s}/service{d}", .{
                device.device_path,
                0x10 + model.restart_seq * 0x10,
            });
            const char_path = try std.fmt.allocPrint(allocator, "{s}/char{d}", .{
                service_path,
                1 + model.restart_seq,
            });
            device.service_path = service_path;
            device.char_path = char_path;
        }
        return device;
    }

    fn installAll(self: *Sim, model: Model, emit_added: bool) !void {
        self.fake.clearObjects();
        self.fake.scanning = false;
        self.fake.revoke_permissions = model.revoke_permissions;
        self.fake.pair_error = model.pair_error;
        self.fake.connect_error = model.connect_error;
        const adapter_path = try model.adapterPath(self.allocator);
        defer self.allocator.free(adapter_path);
        if (model.adapter_present) {
            try self.putAdapterObject(model, adapter_path, emit_added);
            for (model.devices) |*device| {
                try self.putDeviceObjects(model, device, emit_added);
            }
        }
    }

    fn putAdapterObject(self: *Sim, model: Model, path: []const u8, emit_added: bool) !void {
        const props = [_]fx.PropertyEntry{
            .{ .key = "Powered", .value = .{ .boolean = model.adapter_powered } },
            .{ .key = "Blocked", .value = .{ .boolean = model.adapter_blocked } },
            .{ .key = "Discovering", .value = .{ .boolean = false } },
        };
        try self.fake.putObject(path, "org.bluez.Adapter1", &props);
        if (emit_added) try self.fake.emitInterfacesAdded(path, "org.bluez.Adapter1", &props);
    }

    fn deviceProps(device: *const DeviceModel) fx.DeviceFixture {
        return fx.makeDeviceFixture(
            device.address,
            device.address_type,
            device.paired,
            false,
            false,
            device.uuids,
            device.manufacturer,
            device.service_data,
            device.rssi,
            device.name,
        );
    }

    fn putDeviceObjects(self: *Sim, model: Model, device: *const DeviceModel, emit_added: bool) !void {
        const fixture = deviceProps(device);
        try self.fake.putObject(device.device_path, "org.bluez.Device1", fixture.slice());
        if (emit_added) try self.fake.emitInterfacesAdded(device.device_path, "org.bluez.Device1", fixture.slice());
        try self.putGattObjects(model, device, emit_added);
    }

    fn putGattObjects(self: *Sim, model: Model, device: *const DeviceModel, emit_added: bool) !void {
        _ = model;
        const service_path = device.service_path orelse return;
        const char_path = device.char_path orelse return;
        const service_props = [_]fx.PropertyEntry{
            .{ .key = "UUID", .value = .{ .string = fx.Fixtures.service_uuid_text } },
            .{ .key = "Device", .value = .{ .object_path = device.device_path } },
            .{ .key = "Primary", .value = .{ .boolean = true } },
        };
        try self.fake.putObject(service_path, "org.bluez.GattService1", &service_props);
        if (emit_added) try self.fake.emitInterfacesAdded(service_path, "org.bluez.GattService1", &service_props);
        const char_props = [_]fx.PropertyEntry{
            .{ .key = "UUID", .value = .{ .string = fx.Fixtures.characteristic_uuid_text } },
            .{ .key = "Service", .value = .{ .object_path = service_path } },
            .{ .key = "Flags", .value = .{ .string_array = device.flags } },
            .{ .key = "Value", .value = .{ .byte_array = device.battery_bytes.? } },
            .{ .key = "Notifying", .value = .{ .boolean = false } },
        };
        try self.fake.putObject(char_path, "org.bluez.GattCharacteristic1", &char_props);
        if (emit_added) try self.fake.emitInterfacesAdded(char_path, "org.bluez.GattCharacteristic1", &char_props);
    }

    fn applyChange(self: *Sim, old: Model, new: Model) !void {
        self.fake.revoke_permissions = new.revoke_permissions;
        self.fake.pair_error = new.pair_error;
        self.fake.connect_error = new.connect_error;
        if (new.adapter_blocked or !new.adapter_powered or !new.adapter_present) self.fake.scanning = false;
        if (new.restart_seq != old.restart_seq) {
            if (self.fake.bluez_present) self.fake.beginRestart() catch {};
            self.fake.clearObjects();
            self.fake.scanning = false;
            const adapter_path = try new.adapterPath(self.allocator);
            defer self.allocator.free(adapter_path);
            if (new.adapter_present) {
                try self.putAdapterObject(new, adapter_path, false);
                for (new.devices) |*device| try self.putDeviceObjects(new, device, false);
            }
            self.pending_restart_end = true;
            return;
        }

        // Adapter presence, power and blocked state.
        if (old.adapter_present != new.adapter_present) {
            if (!new.adapter_present) {
                const old_path = try old.adapterPath(self.allocator);
                defer self.allocator.free(old_path);
                self.fake.emitInterfacesRemoved(old_path, &.{"org.bluez.Adapter1"}) catch {};
                self.removeSubtree(old_path);
            } else {
                const new_path = try new.adapterPath(self.allocator);
                defer self.allocator.free(new_path);
                try self.putAdapterObject(new, new_path, true);
                for (new.devices) |*device| try self.putDeviceObjects(new, device, true);
            }
        } else if (new.adapter_present) {
            const adapter_path = try new.adapterPath(self.allocator);
            defer self.allocator.free(adapter_path);
            var changed: [2]fx.PropertyEntry = undefined;
            var count: usize = 0;
            if (old.adapter_blocked != new.adapter_blocked) {
                changed[count] = .{ .key = "Blocked", .value = .{ .boolean = new.adapter_blocked } };
                count += 1;
            }
            if (old.adapter_powered != new.adapter_powered) {
                changed[count] = .{ .key = "Powered", .value = .{ .boolean = new.adapter_powered } };
                count += 1;
            }
            if (count != 0) {
                self.fake.emitAdapterProperties(adapter_path, changed[0..count]) catch {};
            }
            for (old.devices) |*old_device| {
                if (new.findDevice(old_device.address) == null) {
                    self.fake.emitInterfacesRemoved(old_device.device_path, &.{"org.bluez.Device1"}) catch {};
                    self.removeSubtree(old_device.device_path);
                }
            }
            for (new.devices) |*device| {
                if (old.findDevice(device.address)) |previous| {
                    try self.applyDeviceChange(new, previous, device);
                } else {
                    try self.putDeviceObjects(new, device, true);
                }
            }
        }

        if (new.notify_seq > old.notify_seq) {
            const delta = @min(new.notify_seq - old.notify_seq, 8);
            if (new.findNotifyTarget()) |target| {
                if (target.char_path) |char_path| {
                    const bytes = new.notify_bytes orelse target.battery_bytes orelse &.{};
                    var index: u64 = 0;
                    while (index < delta) : (index += 1) {
                        self.fake.emitGattNotification(char_path, bytes) catch break;
                    }
                }
            }
        }
    }

    fn applyDeviceChange(self: *Sim, model: Model, old: *const DeviceModel, new: *const DeviceModel) !void {
        var changed: [8]fx.PropertyEntry = undefined;
        var invalidated: [4][]const u8 = undefined;
        var changed_count: usize = 0;
        var invalidated_count: usize = 0;
        if (old.address_type.len != new.address_type.len or !std.mem.eql(u8, old.address_type, new.address_type)) {
            changed[changed_count] = .{ .key = "AddressType", .value = .{ .string = new.address_type } };
            changed_count += 1;
        }
        if (!optionalStringEql(old.name, new.name)) {
            if (new.name) |name| {
                changed[changed_count] = .{ .key = "Name", .value = .{ .string = name } };
                changed_count += 1;
            } else {
                invalidated[invalidated_count] = "Name";
                invalidated_count += 1;
            }
        }
        if (old.paired != new.paired) {
            changed[changed_count] = .{ .key = "Paired", .value = .{ .boolean = new.paired } };
            changed_count += 1;
        }
        if (old.rssi != new.rssi) {
            if (new.rssi) |rssi| {
                changed[changed_count] = .{ .key = "RSSI", .value = .{ .int16 = rssi } };
                changed_count += 1;
            } else {
                invalidated[invalidated_count] = "RSSI";
                invalidated_count += 1;
            }
        }
        if (!uuidListsEql(old.uuids, new.uuids)) {
            changed[changed_count] = .{ .key = "UUIDs", .value = .{ .string_array = new.uuids } };
            changed_count += 1;
        }
        if (!manufacturerEql(old.manufacturer, new.manufacturer)) {
            changed[changed_count] = .{ .key = "ManufacturerData", .value = .{ .manufacturer_data = new.manufacturer } };
            changed_count += 1;
        }
        if (!serviceDataEql(old.service_data, new.service_data)) {
            changed[changed_count] = .{ .key = "ServiceData", .value = .{ .service_data = new.service_data } };
            changed_count += 1;
        }
        if (changed_count != 0 or invalidated_count != 0) {
            try self.fake.emitDeviceProperties(new.device_path, changed[0..changed_count], invalidated[0..invalidated_count]);
        }

        if (!old.hasBatteryGatt() and new.hasBatteryGatt()) {
            try self.putGattObjects(model, new, true);
        } else if (old.hasBatteryGatt() and !new.hasBatteryGatt()) {
            if (old.char_path) |char_path| {
                self.fake.emitInterfacesRemoved(char_path, &.{"org.bluez.GattCharacteristic1"}) catch {};
                self.fake.removePath(char_path);
            }
            if (old.service_path) |service_path| {
                self.fake.emitInterfacesRemoved(service_path, &.{"org.bluez.GattService1"}) catch {};
                self.fake.removePath(service_path);
            }
        } else if (old.hasBatteryGatt() and new.hasBatteryGatt()) {
            const char_path = new.char_path.?;
            if (!stringListsEql(old.flags, new.flags)) {
                _ = try self.fake.putProperty(char_path, "org.bluez.GattCharacteristic1", "Flags", .{ .string_array = new.flags });
                const flags_changed = [_]fx.PropertyEntry{.{ .key = "Flags", .value = .{ .string_array = new.flags } }};
                try self.fake.emitPropertiesChanged(char_path, "org.bluez.GattCharacteristic1", &flags_changed, &.{});
            }
            if (!optionalBytesEql(old.battery_bytes, new.battery_bytes)) {
                const bytes = new.battery_bytes.?;
                if (self.characteristicNotifying(char_path) and self.deviceConnected(new.device_path)) {
                    try self.fake.emitGattNotification(char_path, bytes);
                } else {
                    _ = try self.fake.putProperty(char_path, "org.bluez.GattCharacteristic1", "Value", .{ .byte_array = bytes });
                }
            }
        }
    }

    fn characteristicNotifying(self: *Sim, char_path: []const u8) bool {
        const value = self.fake.getProperty(char_path, "org.bluez.GattCharacteristic1", "Notifying") orelse return false;
        return switch (value) {
            .boolean => |flag| flag,
            else => false,
        };
    }

    fn deviceConnected(self: *Sim, device_path: []const u8) bool {
        const connected = self.fake.getProperty(device_path, "org.bluez.Device1", "Connected") orelse return false;
        const resolved = self.fake.getProperty(device_path, "org.bluez.Device1", "ServicesResolved") orelse return false;
        return switch (connected) {
            .boolean => |flag| flag,
            else => false,
        } and switch (resolved) {
            .boolean => |flag| flag,
            else => false,
        };
    }

    fn removeSubtree(self: *Sim, root: []const u8) void {
        var scratch: [256]u8 = undefined;
        var index: usize = 0;
        while (index < self.fake.objects.items.len) {
            const path = self.fake.objects.items[index].path;
            const match = std.mem.eql(u8, path, root) or
                (path.len > root.len and std.mem.startsWith(u8, path, root) and path[root.len] == '/');
            if (!match) {
                index += 1;
                continue;
            }
            if (path.len > scratch.len) {
                index += 1;
                continue;
            }
            @memcpy(scratch[0..path.len], path);
            self.fake.removePath(scratch[0..path.len]);
        }
    }
};

fn optionalStringEql(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null and b == null) return true;
    if (a == null or b == null) return false;
    return std.mem.eql(u8, a.?, b.?);
}

fn optionalBytesEql(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null and b == null) return true;
    if (a == null or b == null) return false;
    return std.mem.eql(u8, a.?, b.?);
}

fn stringListsEql(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| {
        if (!std.mem.eql(u8, left, right)) return false;
    }
    return true;
}

fn uuidListsEql(a: []const []const u8, b: []const []const u8) bool {
    return stringListsEql(a, b);
}

fn manufacturerEql(a: []const fx.ManufacturerFixture, b: []const fx.ManufacturerFixture) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| {
        if (left.company_id != right.company_id) return false;
        if (!std.mem.eql(u8, left.data, right.data)) return false;
    }
    return true;
}

fn serviceDataEql(a: []const fx.ServiceDataFixture, b: []const fx.ServiceDataFixture) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| {
        if (!std.mem.eql(u8, left.uuid, right.uuid)) return false;
        if (!std.mem.eql(u8, left.data, right.data)) return false;
    }
    return true;
}

fn jsonString(value: std.json.Value, max_len: usize) ![]const u8 {
    return switch (value) {
        .string => |text| if (text.len <= max_len and std.unicode.utf8ValidateSlice(text)) text else error.InvalidConfig,
        else => error.InvalidConfig,
    };
}

fn jsonBool(value: std.json.Value) !bool {
    return switch (value) {
        .bool => |flag| flag,
        else => error.InvalidConfig,
    };
}

fn jsonInt(value: std.json.Value, min: i64, max: i64) !i64 {
    const number = switch (value) {
        .integer => |int| int,
        else => return error.InvalidConfig,
    };
    if (number < min or number > max) return error.InvalidConfig;
    return number;
}

fn jsonUint(value: std.json.Value, max: u64) !u64 {
    const number = try jsonInt(value, 0, @min(max, std.math.maxInt(i64)));
    return @intCast(number);
}

fn parseByteArray(allocator: std.mem.Allocator, value: std.json.Value, max_len: usize) ![]const u8 {
    const items = switch (value) {
        .array => |list| list.items,
        else => return error.InvalidConfig,
    };
    if (items.len > max_len) return error.InvalidConfig;
    const bytes = try allocator.alloc(u8, items.len);
    for (items, 0..) |item, index| {
        const byte = try jsonUint(item, 255);
        bytes[index] = @intCast(byte);
    }
    return bytes;
}

fn canonicalAddress(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    const parsed = codec.parseAddress(text) orelse return error.InvalidConfig;
    return allocator.dupe(u8, parsed[0..]);
}

fn validAdapterId(id: []const u8) bool {
    if (id.len == 0 or id.len > 16) return false;
    for (id) |character| {
        const valid = (character >= 'a' and character <= 'z') or
            (character >= 'A' and character <= 'Z') or
            (character >= '0' and character <= '9') or
            character == '_' or character == '-';
        if (!valid) return false;
    }
    return true;
}
