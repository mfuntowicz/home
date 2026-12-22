//! Deterministic in-memory BlueZ D-Bus fixture. It speaks the same strict
//! D-Bus wire subset as the real transport (encoded/decoded with ble_codec), so
//! host tests exercise framing, property parsing, signals and role checks
//! without touching a real bus or Bluetooth hardware.
const std = @import("std");
const h = @import("home");
const ble_host = @import("ble_host");
const codec = ble_host.codec_public;
const dbus = ble_host.dbus_public;

pub const ManufacturerFixture = struct {
    company_id: u16,
    data: []const u8,
};

pub const ServiceDataFixture = struct {
    uuid: []const u8,
    data: []const u8,
};

pub const PropValue = union(enum) {
    boolean: bool,
    string: []const u8,
    object_path: []const u8,
    int16: i16,
    uint16: u16,
    uint32: u32,
    byte_array: []const u8,
    string_array: []const []const u8,
    manufacturer_data: []const ManufacturerFixture,
    service_data: []const ServiceDataFixture,
};

pub const PropertyEntry = struct {
    key: []const u8,
    value: PropValue,
};

pub const CallRecord = struct {
    path: []u8,
    interface: []u8,
    member: []u8,
    body: []u8,
    serial: u32,

    fn deinit(self: *CallRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.path);
        allocator.free(self.interface);
        allocator.free(self.member);
        allocator.free(self.body);
    }
};

const InterfaceObject = struct {
    path: []u8,
    interface: []u8,
    props: std.ArrayListUnmanaged(PropertyEntry) = .empty,

    fn deinit(self: *InterfaceObject, allocator: std.mem.Allocator) void {
        allocator.free(self.path);
        allocator.free(self.interface);
        for (self.props.items) |prop| allocator.free(prop.key);
        self.props.deinit(allocator);
    }
};

pub const Fixtures = struct {
    pub const adapter_path = "/org/bluez/hci0";
    pub const adapter_id = "hci0";
    pub const service_uuid_text = "0000180f-0000-1000-8000-00805f9b34fb";
    pub const characteristic_uuid_text = "00002a19-0000-1000-8000-00805f9b34fb";
    pub const manufacturer_service_uuid_text = "0000feaa-0000-1000-8000-00805f9b34fb";
    pub const address_a = "AA:BB:CC:DD:EE:01";
    pub const address_b = "C0:00:00:00:00:02";
    pub const address_c = "C0:00:00:00:00:03";
    pub const device_path_a = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01";
    pub const device_path_b = "/org/bluez/hci0/dev_C0_00_00_00_00_02";
    pub const device_path_c = "/org/bluez/hci0/dev_C0_00_00_00_00_03";
    pub const service_path_a = device_path_a ++ "/service0010";
    pub const characteristic_path_a = service_path_a ++ "/char0001";
    pub const service_path_b = device_path_b ++ "/service0010";
    pub const characteristic_path_b = service_path_b ++ "/char0001";
    pub const device_path_a_new = "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01";
    pub const service_path_a_new = device_path_a_new ++ "/service0020";
    pub const characteristic_path_a_new = service_path_a_new ++ "/char0002";

    pub const battery_uuid_list = [_][]const u8{service_uuid_text};
    pub const manufacturer_uuid_list = [_][]const u8{manufacturer_service_uuid_text};
    pub const battery_flags = [_][]const u8{ "read", "notify" };
    pub const write_flags = [_][]const u8{ "read", "write" };
    pub const encrypted_read_flags = [_][]const u8{"encrypt-authenticated-read"};
    pub const battery_record = [_]ManufacturerFixture{.{ .company_id = 0x1234, .data = &[_]u8{ 0x42, 0x01 } }};
    pub const button_a = [_]ManufacturerFixture{.{ .company_id = 0x1234, .data = &[_]u8{0x01} }};
    pub const button_b = [_]ManufacturerFixture{.{ .company_id = 0x1234, .data = &[_]u8{0x02} }};
    pub const invalid_zero_data = [_]ManufacturerFixture{.{ .company_id = 0x1234, .data = &[_]u8{} }};
    pub const oversized_data = [_]ManufacturerFixture{.{ .company_id = 0x1234, .data = "0123456789012345678901234567" }};
    pub const service_data_fixture = [_]ServiceDataFixture{.{ .uuid = service_uuid_text, .data = &[_]u8{ 0x64, 0x01 } }};
    pub const zero_byte = [_]u8{0x00};
    pub const adapter_ready_props = [_]PropertyEntry{
        .{ .key = "Powered", .value = .{ .boolean = true } },
        .{ .key = "Blocked", .value = .{ .boolean = false } },
        .{ .key = "Discovering", .value = .{ .boolean = false } },
    };
    pub const adapter_blocked_props = [_]PropertyEntry{
        .{ .key = "Powered", .value = .{ .boolean = true } },
        .{ .key = "Blocked", .value = .{ .boolean = true } },
        .{ .key = "Discovering", .value = .{ .boolean = false } },
    };
    pub const adapter_blocked_cleared = [_]PropertyEntry{
        .{ .key = "Blocked", .value = .{ .boolean = false } },
    };
    pub const adapter_powered_off_props = [_]PropertyEntry{
        .{ .key = "Powered", .value = .{ .boolean = false } },
        .{ .key = "Blocked", .value = .{ .boolean = false } },
        .{ .key = "Discovering", .value = .{ .boolean = false } },
    };

    pub fn devicePath(allocator: std.mem.Allocator, adapter: []const u8, address: []const u8) ![]u8 {
        var buffer: [128]u8 = undefined;
        const path_part = try std.fmt.bufPrint(&buffer, "/org/bluez/{s}/dev_{s}", .{ adapter, address });
        var out = try allocator.alloc(u8, path_part.len);
        for (path_part, 0..) |character, index| {
            out[index] = if (character == ':') '_' else character;
        }
        return out;
    }
};

pub const DeviceFixture = struct {
    props: [10]PropertyEntry = undefined,
    count: usize = 0,

    pub fn slice(self: *const DeviceFixture) []const PropertyEntry {
        return self.props[0..self.count];
    }

    fn add(self: *DeviceFixture, key: []const u8, value: PropValue) void {
        self.props[self.count] = .{ .key = key, .value = value };
        self.count += 1;
    }
};

pub fn makeDeviceFixture(
    address: []const u8,
    address_type: []const u8,
    paired: bool,
    connected: bool,
    services_resolved: bool,
    uuids: []const []const u8,
    manufacturer_records: []const ManufacturerFixture,
    service_data: []const ServiceDataFixture,
    rssi: ?i16,
    name: ?[]const u8,
) DeviceFixture {
    var fixture = DeviceFixture{};
    fixture.add("Address", .{ .string = address });
    fixture.add("AddressType", .{ .string = address_type });
    fixture.add("Paired", .{ .boolean = paired });
    fixture.add("Connected", .{ .boolean = connected });
    fixture.add("ServicesResolved", .{ .boolean = services_resolved });
    fixture.add("UUIDs", .{ .string_array = uuids });
    fixture.add("ManufacturerData", .{ .manufacturer_data = manufacturer_records });
    fixture.add("ServiceData", .{ .service_data = service_data });
    if (rssi) |value| fixture.add("RSSI", .{ .int16 = value });
    if (name) |value| fixture.add("Name", .{ .string = value });
    return fixture;
}

pub const DecodedFilter = struct {
    allocator: std.mem.Allocator,
    transport: ?[]u8 = null,
    duplicate_data: ?bool = null,
    discoverable: ?bool = null,
    rssi: ?i16 = null,
    pathloss: ?u16 = null,
    pattern: ?[]u8 = null,
    uuids: std.ArrayListUnmanaged([]u8) = .empty,

    pub fn deinit(self: *DecodedFilter) void {
        if (self.transport) |value| self.allocator.free(value);
        if (self.pattern) |value| self.allocator.free(value);
        for (self.uuids.items) |uuid| self.allocator.free(uuid);
        self.uuids.deinit(self.allocator);
    }
};

pub fn decodeFilterBody(allocator: std.mem.Allocator, body: []const u8) !DecodedFilter {
    var result = DecodedFilter{ .allocator = allocator };
    errdefer result.deinit();
    var reader = codec.Reader.init(body);
    var dict = try reader.readArray(8);
    while (dict.reader.pos < dict.reader.end) {
        try dict.reader.alignTo(8);
        const key = try dict.reader.readString(64);
        const sig = try dict.reader.readVariantHeader();
        if (std.mem.eql(u8, key, "Transport")) {
            if (!std.mem.eql(u8, sig, "s")) return error.InvalidResponse;
            result.transport = try allocator.dupe(u8, try dict.reader.readString(64));
        } else if (std.mem.eql(u8, key, "DuplicateData")) {
            if (!std.mem.eql(u8, sig, "b")) return error.InvalidResponse;
            result.duplicate_data = try dict.reader.readBool();
        } else if (std.mem.eql(u8, key, "Discoverable")) {
            if (!std.mem.eql(u8, sig, "b")) return error.InvalidResponse;
            result.discoverable = try dict.reader.readBool();
        } else if (std.mem.eql(u8, key, "RSSI")) {
            if (!std.mem.eql(u8, sig, "n")) return error.InvalidResponse;
            result.rssi = try dict.reader.readI16();
        } else if (std.mem.eql(u8, key, "Pathloss")) {
            if (!std.mem.eql(u8, sig, "q")) return error.InvalidResponse;
            result.pathloss = try dict.reader.readU16();
        } else if (std.mem.eql(u8, key, "Pattern")) {
            if (!std.mem.eql(u8, sig, "s")) return error.InvalidResponse;
            result.pattern = try allocator.dupe(u8, try dict.reader.readString(128));
        } else if (std.mem.eql(u8, key, "UUIDs")) {
            if (!std.mem.eql(u8, sig, "as")) return error.InvalidResponse;
            var array = try dict.reader.readArray(4);
            while (array.reader.pos < array.reader.end) {
                try result.uuids.append(allocator, try allocator.dupe(u8, try array.reader.readString(64)));
            }
            try array.finish();
        } else {
            try codec.skipCompleteValue(&dict.reader, sig);
        }
    }
    try dict.finish();
    if (reader.pos != reader.end) return error.InvalidResponse;
    return result;
}

pub const FakeBlueZ = struct {
    allocator: std.mem.Allocator,
    objects: std.ArrayListUnmanaged(InterfaceObject) = .empty,
    events: std.ArrayListUnmanaged([]u8) = .empty,
    event_head: usize = 0,
    calls: std.ArrayListUnmanaged(CallRecord) = .empty,
    filter_body: ?[]u8 = null,
    bus_connected: bool = false,
    hello_seen: bool = false,
    hello_error: ?[]const u8 = null,
    add_match_error: ?[]const u8 = null,
    bus_unavailable: bool = false,
    disconnect_pending: bool = false,
    overflow_pending: bool = false,
    bluez_present: bool = true,
    owner_suffix: u32 = 1,
    scanning: bool = false,
    serial: u32 = 1,
    pair_error: ?[]const u8 = null,
    connect_error: ?[]const u8 = null,
    start_notify_error: ?[]const u8 = null,
    gatt_read_error: ?[]const u8 = null,
    gatt_write_error: ?[]const u8 = null,
    discovery_error: ?[]const u8 = null,
    filter_error: ?[]const u8 = null,
    revoke_permissions: bool = false,
    connect_services_resolved: bool = true,
    write_transport_timeout: bool = false,

    pub fn init(allocator: std.mem.Allocator) FakeBlueZ {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *FakeBlueZ) void {
        self.clearObjects();
        self.objects.deinit(self.allocator);
        for (self.events.items[self.event_head..]) |frame| self.allocator.free(frame);
        self.events.deinit(self.allocator);
        for (self.calls.items) |*record| record.deinit(self.allocator);
        self.calls.deinit(self.allocator);
        if (self.filter_body) |body| self.allocator.free(body);
    }

    pub fn asBus(self: *FakeBlueZ) dbus.Bus {
        return .{
            .ptr = self,
            .connect_fn = busConnectHook,
            .call_fn = busCallHook,
            .poll_fn = busPollHook,
            .close_fn = busCloseHook,
        };
    }

    fn connectHook(ptr: *anyopaque, timeout_ms: u32) h.DriverError!void {
        _ = timeout_ms;
        const self: *FakeBlueZ = @ptrCast(@alignCast(ptr));
        if (self.bus_unavailable) return error.Offline;
        if (!self.bus_connected) self.hello_seen = false;
        self.bus_connected = true;
        self.disconnect_pending = false;
    }

    fn closeHook(ptr: *anyopaque) void {
        const self: *FakeBlueZ = @ptrCast(@alignCast(ptr));
        self.bus_connected = false;
    }

    fn pollHook(ptr: *anyopaque, out: []u8, out_len: *usize) h.DriverError!dbus.BusEventKind {
        const self: *FakeBlueZ = @ptrCast(@alignCast(ptr));
        out_len.* = 0;
        if (self.disconnect_pending) {
            self.disconnect_pending = false;
            self.bus_connected = false;
            return .disconnected;
        }
        if (self.overflow_pending) {
            self.overflow_pending = false;
            return .overflow;
        }
        if (self.event_head >= self.events.items.len) {
            if (self.event_head != 0) {
                self.events.clearRetainingCapacity();
                self.event_head = 0;
            }
            return .none;
        }
        const frame = self.events.items[self.event_head];
        if (frame.len > out.len) {
            self.allocator.free(frame);
            self.event_head += 1;
            if (self.event_head >= self.events.items.len) {
                self.events.clearRetainingCapacity();
                self.event_head = 0;
            }
            self.overflow_pending = true;
            return .overflow;
        }
        @memcpy(out[0..frame.len], frame);
        out_len.* = frame.len;
        self.allocator.free(frame);
        self.event_head += 1;
        if (self.event_head >= self.events.items.len) {
            self.events.clearRetainingCapacity();
            self.event_head = 0;
        }
        return .frame;
    }

    fn callHook(ptr: *anyopaque, call_bytes: []const u8, reply_buf: []u8, reply_len: *usize, timeout_ms: u32) h.DriverError!void {
        _ = timeout_ms;
        const self: *FakeBlueZ = @ptrCast(@alignCast(ptr));
        if (!self.bus_connected or self.bus_unavailable) return error.Offline;
        const message = codec.parseMessage(call_bytes, codec.max_message_bytes_default) catch return error.InvalidResponse;
        if (message.msg_type != .method_call) return error.InvalidResponse;
        const path = message.header.path orelse return error.InvalidResponse;
        const interface = message.header.interface orelse return error.InvalidResponse;
        const member = message.header.member orelse return error.InvalidResponse;
        self.recordCall(path, interface, member, message.body, message.serial) catch return error.OutOfMemory;
        if (self.write_transport_timeout and std.mem.eql(u8, member, "WriteValue")) return error.Timeout;

        var reply = ReplyOut.init(self.allocator);
        defer reply.deinit();
        dispatchMethod(self, message, &reply) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            reply.error_name = "org.freedesktop.DBus.Error.Failed";
            reply.error_message = "fixture dispatch failed";
        };
        const serial = self.nextSerial();
        var frame: []u8 = undefined;
        if (reply.error_name) |error_name| {
            frame = codec.buildErrorReply(self.allocator, serial, message.serial, null, error_name, reply.error_message) catch return error.OutOfMemory;
        } else {
            frame = codec.buildMethodReturn(self.allocator, serial, message.serial, null, reply.signature, reply.body()) catch return error.OutOfMemory;
        }
        defer self.allocator.free(frame);
        if (frame.len > reply_buf.len) return error.InvalidResponse;
        @memcpy(reply_buf[0..frame.len], frame);
        reply_len.* = frame.len;
    }

    fn recordCall(self: *FakeBlueZ, path: []const u8, interface: []const u8, member: []const u8, body: []const u8, serial: u32) !void {
        const record = CallRecord{
            .path = try self.allocator.dupe(u8, path),
            .interface = try self.allocator.dupe(u8, interface),
            .member = try self.allocator.dupe(u8, member),
            .body = try self.allocator.dupe(u8, body),
            .serial = serial,
        };
        self.calls.append(self.allocator, record) catch |err| {
            var owned = record;
            owned.deinit(self.allocator);
            return err;
        };
    }

    fn nextSerial(self: *FakeBlueZ) u32 {
        self.serial +%= 1;
        if (self.serial == 0) self.serial = 1;
        return self.serial;
    }

    pub fn countCalls(self: *const FakeBlueZ, member: []const u8) usize {
        var count: usize = 0;
        for (self.calls.items) |record| {
            if (std.mem.eql(u8, record.member, member)) count += 1;
        }
        return count;
    }

    pub fn lastCall(self: *FakeBlueZ, member: []const u8) ?*const CallRecord {
        var index = self.calls.items.len;
        while (index > 0) {
            index -= 1;
            if (std.mem.eql(u8, self.calls.items[index].member, member)) return &self.calls.items[index];
        }
        return null;
    }

    pub fn callsWithMember(self: *const FakeBlueZ, member: []const u8, out: [][]const CallRecord) usize {
        var count: usize = 0;
        for (self.calls.items) |*record| {
            if (!std.mem.eql(u8, record.member, member)) continue;
            if (count < out.len) out[count] = record.*;
            count += 1;
        }
        return @min(count, out.len);
    }

    pub fn putObject(self: *FakeBlueZ, path: []const u8, interface: []const u8, props: []const PropertyEntry) !void {
        if (self.findObject(path, interface)) |existing| {
            for (existing.props.items) |prop| self.allocator.free(prop.key);
            existing.props.clearRetainingCapacity();
            for (props) |prop| {
                try existing.props.append(self.allocator, .{ .key = try self.allocator.dupe(u8, prop.key), .value = prop.value });
            }
            return;
        }
        var object = InterfaceObject{
            .path = try self.allocator.dupe(u8, path),
            .interface = try self.allocator.dupe(u8, interface),
        };
        errdefer object.deinit(self.allocator);
        for (props) |prop| {
            try object.props.append(self.allocator, .{ .key = try self.allocator.dupe(u8, prop.key), .value = prop.value });
        }
        try self.objects.append(self.allocator, object);
    }

    pub fn putProperty(self: *FakeBlueZ, path: []const u8, interface: []const u8, key: []const u8, value: PropValue) !bool {
        const object = self.findObject(path, interface) orelse return false;
        for (object.props.items) |*prop| {
            if (std.mem.eql(u8, prop.key, key)) {
                prop.value = value;
                return true;
            }
        }
        try object.props.append(self.allocator, .{ .key = try self.allocator.dupe(u8, key), .value = value });
        return true;
    }

    pub fn getProperty(self: *const FakeBlueZ, path: []const u8, interface: []const u8, key: []const u8) ?PropValue {
        const object = self.findObjectConst(path, interface) orelse return null;
        for (object.props.items) |prop| {
            if (std.mem.eql(u8, prop.key, key)) return prop.value;
        }
        return null;
    }

    pub fn findObject(self: *FakeBlueZ, path: []const u8, interface: []const u8) ?*InterfaceObject {
        for (self.objects.items) |*object| {
            if (std.mem.eql(u8, object.path, path) and std.mem.eql(u8, object.interface, interface)) return object;
        }
        return null;
    }

    pub fn findObjectConst(self: *const FakeBlueZ, path: []const u8, interface: []const u8) ?*const InterfaceObject {
        for (self.objects.items) |*object| {
            if (std.mem.eql(u8, object.path, path) and std.mem.eql(u8, object.interface, interface)) return object;
        }
        return null;
    }

    pub fn removePath(self: *FakeBlueZ, path: []const u8) void {
        var index: usize = 0;
        while (index < self.objects.items.len) {
            if (std.mem.eql(u8, self.objects.items[index].path, path)) {
                var removed = self.objects.orderedRemove(index);
                removed.deinit(self.allocator);
                continue;
            }
            index += 1;
        }
    }

    pub fn clearObjects(self: *FakeBlueZ) void {
        for (self.objects.items) |*object| object.deinit(self.allocator);
        self.objects.clearRetainingCapacity();
    }

    pub fn pushFrame(self: *FakeBlueZ, frame: []const u8) !void {
        try self.events.append(self.allocator, try self.allocator.dupe(u8, frame));
    }

    fn emitSignal(self: *FakeBlueZ, path: []const u8, interface: []const u8, member: []const u8, signature: []const u8, body: []const u8) !void {
        const frame = try codec.buildSignal(self.allocator, self.nextSerial(), path, interface, member, signature, body);
        try self.events.append(self.allocator, frame);
    }

    pub fn emitPropertiesChanged(self: *FakeBlueZ, path: []const u8, interface: []const u8, changed: []const PropertyEntry, invalidated: []const []const u8) !void {
        var writer = codec.BufWriter.init(self.allocator, 64 * 1024);
        defer writer.deinit();
        try writer.writeString(interface);
        try encodePropsDict(&writer, changed);
        try writer.writeStringArray(invalidated);
        try self.emitSignal(path, "org.freedesktop.DBus.Properties", "PropertiesChanged", "sa{sv}as", writer.items());
    }

    pub fn emitInterfacesAdded(self: *FakeBlueZ, path: []const u8, interface: []const u8, props: []const PropertyEntry) !void {
        var writer = codec.BufWriter.init(self.allocator, 64 * 1024);
        defer writer.deinit();
        try writer.writeObjectPath(path);
        const ifaces = try writer.beginArray(8);
        try writer.alignTo(8);
        try writer.writeString(interface);
        try encodePropsDict(&writer, props);
        try writer.endArray(ifaces);
        try self.emitSignal("/", "org.freedesktop.DBus.ObjectManager", "InterfacesAdded", "oa{sa{sv}}", writer.items());
    }

    pub fn emitInterfacesRemoved(self: *FakeBlueZ, path: []const u8, interfaces: []const []const u8) !void {
        var writer = codec.BufWriter.init(self.allocator, 8 * 1024);
        defer writer.deinit();
        try writer.writeObjectPath(path);
        try writer.writeStringArray(interfaces);
        try self.emitSignal("/", "org.freedesktop.DBus.ObjectManager", "InterfacesRemoved", "oas", writer.items());
    }

    pub fn emitNameOwnerChanged(self: *FakeBlueZ, name: []const u8, old_owner: []const u8, new_owner: []const u8) !void {
        var writer = codec.BufWriter.init(self.allocator, 1024);
        defer writer.deinit();
        try writer.writeString(name);
        try writer.writeString(old_owner);
        try writer.writeString(new_owner);
        try self.emitSignal("/org/freedesktop/DBus", "org.freedesktop.DBus", "NameOwnerChanged", "sss", writer.items());
    }

    pub fn beginRestart(self: *FakeBlueZ) !void {
        if (!self.bluez_present) return;
        const old_owner = try self.currentOwner();
        defer self.allocator.free(old_owner);
        self.bluez_present = false;
        self.scanning = false;
        try self.emitNameOwnerChanged("org.bluez", old_owner, "");
    }

    pub fn endRestart(self: *FakeBlueZ) !void {
        if (self.bluez_present) return;
        self.bluez_present = true;
        self.owner_suffix +%= 1;
        const new_owner = try self.currentOwner();
        defer self.allocator.free(new_owner);
        try self.emitNameOwnerChanged("org.bluez", "", new_owner);
    }

    pub fn setBluezPresent(self: *FakeBlueZ, present: bool) !void {
        if (present == self.bluez_present) return;
        if (present) {
            self.bluez_present = true;
            self.owner_suffix +%= 1;
            const new_owner = try self.currentOwner();
            defer self.allocator.free(new_owner);
            try self.emitNameOwnerChanged("org.bluez", "", new_owner);
        } else {
            const old_owner = try self.currentOwner();
            defer self.allocator.free(old_owner);
            self.bluez_present = false;
            self.scanning = false;
            try self.emitNameOwnerChanged("org.bluez", old_owner, "");
        }
    }

    fn currentOwner(self: *FakeBlueZ) ![]u8 {
        return std.fmt.allocPrint(self.allocator, ":1.{d}", .{self.owner_suffix});
    }

    pub fn simulateBusDisconnect(self: *FakeBlueZ) void {
        self.disconnect_pending = true;
        self.bus_connected = false;
        self.scanning = false;
    }

    pub fn addAdapter(self: *FakeBlueZ, path: []const u8, powered: bool, blocked: bool) !void {
        const props = [_]PropertyEntry{
            .{ .key = "Powered", .value = .{ .boolean = powered } },
            .{ .key = "Blocked", .value = .{ .boolean = blocked } },
            .{ .key = "Discovering", .value = .{ .boolean = false } },
        };
        try self.putObject(path, "org.bluez.Adapter1", &props);
    }

    pub fn addBatteryPeripheral(self: *FakeBlueZ, device_path: []const u8, address: []const u8, service_path: []const u8, char_path: []const u8, paired: bool, connected: bool, services_resolved: bool) !void {
        const fixture = makeDeviceFixture(
            address,
            "public",
            paired,
            connected,
            services_resolved,
            &Fixtures.battery_uuid_list,
            &[_]ManufacturerFixture{},
            &[_]ServiceDataFixture{},
            -60,
            "Battery Sensor",
        );
        try self.putObject(device_path, "org.bluez.Device1", fixture.slice());
        const service_actual = [_]PropertyEntry{
            .{ .key = "UUID", .value = .{ .string = Fixtures.service_uuid_text } },
            .{ .key = "Device", .value = .{ .object_path = device_path } },
            .{ .key = "Primary", .value = .{ .boolean = true } },
        };
        try self.putObject(service_path, "org.bluez.GattService1", &service_actual);
        const char_props = [_]PropertyEntry{
            .{ .key = "UUID", .value = .{ .string = Fixtures.characteristic_uuid_text } },
            .{ .key = "Service", .value = .{ .object_path = service_path } },
            .{ .key = "Flags", .value = .{ .string_array = &Fixtures.battery_flags } },
            .{ .key = "Value", .value = .{ .byte_array = &Fixtures.zero_byte } },
            .{ .key = "Notifying", .value = .{ .boolean = false } },
        };
        try self.putObject(char_path, "org.bluez.GattCharacteristic1", &char_props);
    }

    pub fn addCustomCharacteristic(self: *FakeBlueZ, service_path: []const u8, char_path: []const u8, service_uuid: []const u8, characteristic_uuid: []const u8, device_path: []const u8, flags: []const []const u8, value: []const u8) !void {
        const service_props = [_]PropertyEntry{
            .{ .key = "UUID", .value = .{ .string = service_uuid } },
            .{ .key = "Device", .value = .{ .object_path = device_path } },
            .{ .key = "Primary", .value = .{ .boolean = true } },
        };
        try self.putObject(service_path, "org.bluez.GattService1", &service_props);
        const char_props = [_]PropertyEntry{
            .{ .key = "UUID", .value = .{ .string = characteristic_uuid } },
            .{ .key = "Service", .value = .{ .object_path = service_path } },
            .{ .key = "Flags", .value = .{ .string_array = flags } },
            .{ .key = "Value", .value = .{ .byte_array = value } },
            .{ .key = "Notifying", .value = .{ .boolean = false } },
        };
        try self.putObject(char_path, "org.bluez.GattCharacteristic1", &char_props);
    }

    pub fn emitDeviceProperties(self: *FakeBlueZ, device_path: []const u8, changed: []const PropertyEntry, invalidated: []const []const u8) !void {
        for (changed) |prop| {
            const updated = try self.putProperty(device_path, "org.bluez.Device1", prop.key, prop.value);
            if (!updated) return error.UnknownObject;
        }
        try self.emitPropertiesChanged(device_path, "org.bluez.Device1", changed, invalidated);
    }

    pub fn emitAdapterProperties(self: *FakeBlueZ, adapter_path: []const u8, changed: []const PropertyEntry) !void {
        for (changed) |prop| {
            if (!try self.putProperty(adapter_path, "org.bluez.Adapter1", prop.key, prop.value)) return error.UnknownObject;
        }
        try self.emitPropertiesChanged(adapter_path, "org.bluez.Adapter1", changed, &.{});
    }

    pub fn emitGattNotification(self: *FakeBlueZ, char_path: []const u8, value: []const u8) !void {
        if (!try self.putProperty(char_path, "org.bluez.GattCharacteristic1", "Value", .{ .byte_array = value })) return error.UnknownObject;
        const changed = [_]PropertyEntry{.{ .key = "Value", .value = .{ .byte_array = value } }};
        try self.emitPropertiesChanged(char_path, "org.bluez.GattCharacteristic1", &changed, &.{});
    }

    pub fn emitServicesResolved(self: *FakeBlueZ, device_path: []const u8, resolved: bool) !void {
        const changed = [_]PropertyEntry{.{ .key = "ServicesResolved", .value = .{ .boolean = resolved } }};
        try self.emitDeviceProperties(device_path, &changed, &.{});
    }
};

const ReplyOut = struct {
    allocator: std.mem.Allocator,
    body_writer: codec.BufWriter,
    signature: []const u8 = "",
    error_name: ?[]const u8 = null,
    error_message: []const u8 = "failed",

    fn init(allocator: std.mem.Allocator) ReplyOut {
        return .{ .allocator = allocator, .body_writer = codec.BufWriter.init(allocator, codec.max_message_bytes_default) };
    }

    fn deinit(self: *ReplyOut) void {
        self.body_writer.deinit();
    }

    fn body(self: *ReplyOut) []const u8 {
        return self.body_writer.items();
    }

    fn setError(self: *ReplyOut, name: []const u8) void {
        self.error_name = name;
    }
};

fn encodeVariant(writer: *codec.BufWriter, value: PropValue) !void {
    switch (value) {
        .boolean => |flag| {
            try writer.writeVariantHeader("b");
            try writer.writeBool(flag);
        },
        .string => |text| {
            try writer.writeVariantHeader("s");
            try writer.writeString(text);
        },
        .object_path => |path| {
            try writer.writeVariantHeader("o");
            try writer.writeObjectPath(path);
        },
        .int16 => |number| {
            try writer.writeVariantHeader("n");
            try writer.writeI16(number);
        },
        .uint16 => |number| {
            try writer.writeVariantHeader("q");
            try writer.writeU16(number);
        },
        .uint32 => |number| {
            try writer.writeVariantHeader("u");
            try writer.writeU32(number);
        },
        .byte_array => |bytes| {
            try writer.writeVariantHeader("ay");
            try writer.writeArrayBytes(bytes);
        },
        .string_array => |items| {
            try writer.writeVariantHeader("as");
            const start = try writer.beginArray(4);
            for (items) |item| try writer.writeString(item);
            try writer.endArray(start);
        },
        .manufacturer_data => |records| {
            try writer.writeVariantHeader("a{qv}");
            const start = try writer.beginArray(8);
            for (records) |record| {
                try writer.alignTo(8);
                try writer.writeU16(record.company_id);
                try writer.writeVariantHeader("ay");
                try writer.writeArrayBytes(record.data);
            }
            try writer.endArray(start);
        },
        .service_data => |records| {
            try writer.writeVariantHeader("a{sv}");
            const start = try writer.beginArray(8);
            for (records) |record| {
                try writer.alignTo(8);
                try writer.writeString(record.uuid);
                try writer.writeVariantHeader("ay");
                try writer.writeArrayBytes(record.data);
            }
            try writer.endArray(start);
        },
    }
}

fn encodePropsDict(writer: *codec.BufWriter, props: []const PropertyEntry) !void {
    const start = try writer.beginArray(8);
    for (props) |prop| {
        try writer.alignTo(8);
        try writer.writeString(prop.key);
        try encodeVariant(writer, prop.value);
    }
    try writer.endArray(start);
}

fn encodeSingleVariantReply(writer: *codec.BufWriter, value: PropValue) !void {
    switch (value) {
        .boolean => |flag| {
            try writer.writeSignature("b");
            try writer.writeBool(flag);
        },
        .string => |text| {
            try writer.writeSignature("s");
            try writer.writeString(text);
        },
        .object_path => |path| {
            try writer.writeSignature("o");
            try writer.writeObjectPath(path);
        },
        .int16 => |number| {
            try writer.writeSignature("n");
            try writer.writeI16(number);
        },
        .uint16 => |number| {
            try writer.writeSignature("q");
            try writer.writeU16(number);
        },
        .uint32 => |number| {
            try writer.writeSignature("u");
            try writer.writeU32(number);
        },
        .byte_array => |bytes| {
            try writer.writeSignature("ay");
            try writer.writeArrayBytes(bytes);
        },
        .string_array => |items| {
            try writer.writeSignature("as");
            const start = try writer.beginArray(4);
            for (items) |item| try writer.writeString(item);
            try writer.endArray(start);
        },
        else => return error.InvalidValue,
    }
}

fn countPathObjects(self: *const FakeBlueZ, path: []const u8) usize {
    var count: usize = 0;
    for (self.objects.items) |object| {
        if (std.mem.eql(u8, object.path, path)) count += 1;
    }
    return count;
}

fn pathAlreadyEmitted(self: *const FakeBlueZ, path: []const u8, before_index: usize) bool {
    var index: usize = 0;
    while (index < before_index) : (index += 1) {
        if (std.mem.eql(u8, self.objects.items[index].path, path)) return true;
    }
    return false;
}

fn encodeManagedObjects(self: *FakeBlueZ, writer: *codec.BufWriter) !void {
    const outer = try writer.beginArray(8);
    for (self.objects.items, 0..) |object, index| {
        if (pathAlreadyEmitted(self, object.path, index)) continue;
        try writer.alignTo(8);
        try writer.writeObjectPath(object.path);
        const ifaces = try writer.beginArray(8);
        for (self.objects.items[index..]) |candidate| {
            if (!std.mem.eql(u8, candidate.path, object.path)) continue;
            try writer.alignTo(8);
            try writer.writeString(candidate.interface);
            try encodePropsDict(writer, candidate.props.items);
        }
        try writer.endArray(ifaces);
    }
    try writer.endArray(outer);
}

fn requirePropertyString(self: *const FakeBlueZ, path: []const u8, interface: []const u8, key: []const u8) ?[]const u8 {
    const value = self.getProperty(path, interface, key) orelse return null;
    return switch (value) {
        .string => |text| text,
        else => null,
    };
}

fn deviceConnectedForPath(self: *const FakeBlueZ, char_path: []const u8) bool {
    var device_path: []const u8 = char_path;
    if (std.mem.indexOf(u8, char_path, "/service")) |index| {
        device_path = char_path[0..index];
    }
    const value = self.getProperty(device_path, "org.bluez.Device1", "Connected") orelse return false;
    const connected = switch (value) {
        .boolean => |flag| flag,
        else => false,
    };
    if (!connected) return false;
    const resolved_value = self.getProperty(device_path, "org.bluez.Device1", "ServicesResolved") orelse return false;
    return switch (resolved_value) {
        .boolean => |flag| flag,
        else => false,
    };
}

fn devicePathForChar(char_path: []const u8) []const u8 {
    if (std.mem.indexOf(u8, char_path, "/service")) |index| return char_path[0..index];
    return char_path;
}

fn parseCallStrings(body: []const u8) ?struct { first: []const u8, second: []const u8 } {
    var reader = codec.Reader.init(body);
    const first = reader.readString(256) catch return null;
    const second = reader.readString(256) catch return null;
    return .{ .first = first, .second = second };
}

const DispatchError = codec.Error || error{InvalidValue};

fn dispatchMethod(self: *FakeBlueZ, message: codec.Message, reply: *ReplyOut) DispatchError!void {
    const interface = message.header.interface.?;
    const member = message.header.member.?;
    const path = message.header.path.?;
    if (std.mem.eql(u8, interface, "org.freedesktop.DBus")) {
        if (std.mem.eql(u8, member, "Hello")) {
            if (self.hello_seen) return reply.setError("org.freedesktop.DBus.Error.Failed");
            self.hello_seen = true;
            if (self.hello_error) |name| return reply.setError(name);
            reply.signature = "s";
            try reply.body_writer.writeString(":1.1");
            return;
        }
        if (std.mem.eql(u8, member, "AddMatch") or std.mem.eql(u8, member, "RemoveMatch")) {
            if (std.mem.eql(u8, member, "AddMatch")) {
                if (self.add_match_error) |name| return reply.setError(name);
            }
            return;
        }
        if (std.mem.eql(u8, member, "GetNameOwner")) {
            reply.signature = "s";
            try reply.body_writer.writeString(":1.1");
            return;
        }
        reply.setError("org.freedesktop.DBus.Error.UnknownMethod");
        return;
    }
    if (std.mem.eql(u8, interface, "org.freedesktop.DBus.ObjectManager") and std.mem.eql(u8, member, "GetManagedObjects")) {
        if (!self.bluez_present) {
            reply.setError("org.freedesktop.DBus.Error.ServiceUnknown");
            return;
        }
        try encodeManagedObjects(self, &reply.body_writer);
        reply.signature = "a{oa{sa{sv}}}";
        return;
    }
    if (std.mem.eql(u8, interface, "org.freedesktop.DBus.Properties")) {
        if (std.mem.eql(u8, member, "Get")) {
            const strings = parseCallStrings(message.body) orelse {
                reply.setError("org.freedesktop.DBus.Error.InvalidArgs");
                return;
            };
            const value = self.getProperty(path, strings.first, strings.second) orelse {
                reply.setError("org.freedesktop.DBus.Error.UnknownProperty");
                return;
            };
            encodeSingleVariantReply(&reply.body_writer, value) catch {
                reply.setError("org.freedesktop.DBus.Error.Failed");
                return;
            };
            reply.signature = "v";
            return;
        }
        if (std.mem.eql(u8, member, "Set")) {
            reply.setError("org.freedesktop.DBus.Error.PropertyReadOnly");
            return;
        }
        reply.setError("org.freedesktop.DBus.Error.UnknownMethod");
        return;
    }
    if (std.mem.eql(u8, interface, "org.bluez.Adapter1")) {
        if (self.findObject(path, "org.bluez.Adapter1") == null) {
            reply.setError("org.bluez.Error.DoesNotExist");
            return;
        }
        if (std.mem.eql(u8, member, "SetDiscoveryFilter")) {
            if (self.filter_error) |name| {
                reply.setError(name);
                return;
            }
            if (self.revoke_permissions) {
                reply.setError("org.bluez.Error.NotPermitted");
                return;
            }
            if (self.filter_body) |old| self.allocator.free(old);
            self.filter_body = self.allocator.dupe(u8, message.body) catch return error.OutOfMemory;
            return;
        }
        if (std.mem.eql(u8, member, "StartDiscovery")) {
            if (self.discovery_error) |name| {
                reply.setError(name);
                return;
            }
            if (self.revoke_permissions) {
                reply.setError("org.bluez.Error.NotPermitted");
                return;
            }
            if (self.getProperty(path, "org.bluez.Adapter1", "Blocked")) |blocked| {
                if (blocked == .boolean and blocked.boolean) {
                    reply.setError("org.bluez.Error.Blocked");
                    return;
                }
            }
            if (self.getProperty(path, "org.bluez.Adapter1", "Powered")) |powered| {
                if (powered == .boolean and !powered.boolean) {
                    reply.setError("org.bluez.Error.NotReady");
                    return;
                }
            }
            if (self.scanning) {
                reply.setError("org.bluez.Error.InProgress");
                return;
            }
            self.scanning = true;
            return;
        }
        if (std.mem.eql(u8, member, "StopDiscovery")) {
            self.scanning = false;
            return;
        }
        reply.setError("org.freedesktop.DBus.Error.UnknownMethod");
        return;
    }
    if (std.mem.eql(u8, interface, "org.bluez.Device1")) {
        const object = self.findObject(path, "org.bluez.Device1") orelse {
            reply.setError("org.bluez.Error.DoesNotExist");
            return;
        };
        if (std.mem.eql(u8, member, "Connect")) {
            if (self.connect_error) |name| {
                reply.setError(name);
                return;
            }
            const was_connected = blk: {
                const prop = self.getProperty(path, "org.bluez.Device1", "Connected") orelse break :blk false;
                break :blk switch (prop) {
                    .boolean => |flag| flag,
                    else => false,
                };
            };
            if (was_connected) {
                reply.setError("org.bluez.Error.AlreadyConnected");
                return;
            }
            var changed: [2]PropertyEntry = undefined;
            var count: usize = 1;
            changed[0] = .{ .key = "Connected", .value = .{ .boolean = true } };
            if (self.connect_services_resolved) {
                changed[1] = .{ .key = "ServicesResolved", .value = .{ .boolean = true } };
                count = 2;
            }
            for (changed[0..count]) |prop| {
                _ = try self.putProperty(path, "org.bluez.Device1", prop.key, prop.value);
            }
            try self.emitPropertiesChanged(path, "org.bluez.Device1", changed[0..count], &.{});
            _ = object;
            return;
        }
        if (std.mem.eql(u8, member, "Disconnect")) {
            const changed = [_]PropertyEntry{
                .{ .key = "Connected", .value = .{ .boolean = false } },
                .{ .key = "ServicesResolved", .value = .{ .boolean = false } },
            };
            for (changed) |prop| _ = try self.putProperty(path, "org.bluez.Device1", prop.key, prop.value);
            try self.emitPropertiesChanged(path, "org.bluez.Device1", &changed, &.{});
            return;
        }
        if (std.mem.eql(u8, member, "Pair")) {
            if (self.pair_error) |name| {
                reply.setError(name);
                return;
            }
            const changed = [_]PropertyEntry{
                .{ .key = "Paired", .value = .{ .boolean = true } },
                .{ .key = "Bonded", .value = .{ .boolean = true } },
            };
            for (changed) |prop| _ = try self.putProperty(path, "org.bluez.Device1", prop.key, prop.value);
            try self.emitPropertiesChanged(path, "org.bluez.Device1", &changed, &.{});
            return;
        }
        reply.setError("org.freedesktop.DBus.Error.UnknownMethod");
        return;
    }
    if (std.mem.eql(u8, interface, "org.bluez.GattCharacteristic1")) {
        if (self.findObject(path, "org.bluez.GattCharacteristic1") == null) {
            reply.setError("org.bluez.Error.DoesNotExist");
            return;
        }
        if (std.mem.eql(u8, member, "ReadValue")) {
            if (self.revoke_permissions) {
                reply.setError("org.bluez.Error.NotPermitted");
                return;
            }
            if (self.gatt_read_error) |name| {
                reply.setError(name);
                return;
            }
            if (!deviceConnectedForPath(self, path)) {
                reply.setError("org.bluez.Error.Failed");
                return;
            }
            const value = self.getProperty(path, "org.bluez.GattCharacteristic1", "Value") orelse {
                reply.setError("org.bluez.Error.Failed");
                return;
            };
            const bytes = switch (value) {
                .byte_array => |data| data,
                else => {
                    reply.setError("org.bluez.Error.Failed");
                    return;
                },
            };
            reply.signature = "ay";
            try reply.body_writer.writeArrayBytes(bytes);
            return;
        }
        if (std.mem.eql(u8, member, "StartNotify")) {
            if (self.revoke_permissions) {
                reply.setError("org.bluez.Error.NotPermitted");
                return;
            }
            if (self.start_notify_error) |name| {
                reply.setError(name);
                return;
            }
            if (!deviceConnectedForPath(self, path)) {
                reply.setError("org.bluez.Error.Failed");
                return;
            }
            _ = try self.putProperty(path, "org.bluez.GattCharacteristic1", "Notifying", .{ .boolean = true });
            const changed = [_]PropertyEntry{.{ .key = "Notifying", .value = .{ .boolean = true } }};
            try self.emitPropertiesChanged(path, "org.bluez.GattCharacteristic1", &changed, &.{});
            return;
        }
        if (std.mem.eql(u8, member, "StopNotify")) {
            _ = try self.putProperty(path, "org.bluez.GattCharacteristic1", "Notifying", .{ .boolean = false });
            const changed = [_]PropertyEntry{.{ .key = "Notifying", .value = .{ .boolean = false } }};
            try self.emitPropertiesChanged(path, "org.bluez.GattCharacteristic1", &changed, &.{});
            return;
        }
        if (std.mem.eql(u8, member, "WriteValue")) {
            if (self.revoke_permissions) {
                reply.setError("org.bluez.Error.NotPermitted");
                return;
            }
            if (self.gatt_write_error) |name| {
                reply.setError(name);
                return;
            }
            if (!deviceConnectedForPath(self, path)) {
                reply.setError("org.bluez.Error.Failed");
                return;
            }
            var reader = codec.Reader.init(message.body);
            var array = reader.readArray(1) catch {
                reply.setError("org.bluez.Error.InvalidArguments");
                return;
            };
            _ = array.reader.data[array.reader.pos..array.reader.end];
            array.reader.pos = array.reader.end;
            array.finish() catch {
                reply.setError("org.bluez.Error.InvalidArguments");
                return;
            };
            return;
        }
        reply.setError("org.freedesktop.DBus.Error.UnknownMethod");
        return;
    }
    reply.setError("org.freedesktop.DBus.Error.UnknownMethod");
}

fn busConnectHook(ptr: *anyopaque, timeout_ms: u32) h.DriverError!void {
    return FakeBlueZ.connectHook(ptr, timeout_ms);
}

fn busCallHook(ptr: *anyopaque, call_bytes: []const u8, reply_buf: []u8, reply_len: *usize, timeout_ms: u32) h.DriverError!void {
    return FakeBlueZ.callHook(ptr, call_bytes, reply_buf, reply_len, timeout_ms);
}

fn busPollHook(ptr: *anyopaque, out: []u8, out_len: *usize) h.DriverError!dbus.BusEventKind {
    return FakeBlueZ.pollHook(ptr, out, out_len);
}

fn busCloseHook(ptr: *anyopaque) void {
    FakeBlueZ.closeHook(ptr);
}

test "fixture encodes and decodes discovery filter" {
    const allocator = std.testing.allocator;
    var fake = FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(Fixtures.adapter_path, true, false);
    var filter = codec.BufWriter.init(allocator, 4096);
    defer filter.deinit();
    const start = try filter.beginArray(8);
    try filter.alignTo(8);
    try filter.writeString("Transport");
    try filter.writeVariantHeader("s");
    try filter.writeString("le");
    try filter.endArray(start);
    var decoded = try decodeFilterBody(allocator, filter.items());
    defer decoded.deinit();
    try std.testing.expectEqualStrings("le", decoded.transport.?);
}

test "managed objects wire roundtrip uses strict ObjectManager signature" {
    const allocator = std.testing.allocator;
    var fake = FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(Fixtures.adapter_path, true, false);
    const call = try codec.buildMethodCall(allocator, 7, "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", "", &.{});
    defer allocator.free(call);
    var reply_buf: [65536]u8 = undefined;
    var reply_len: usize = 0;
    try fake.asBus().connect(1000);
    try fake.asBus().call(call, &reply_buf, &reply_len, 1000);
    const message = try codec.parseMessage(reply_buf[0..reply_len], codec.max_message_bytes_default);
    try std.testing.expectEqualStrings("a{oa{sa{sv}}}", message.bodySignature());
}

test "fixture device helper builds sanitized battery peripheral" {
    const allocator = std.testing.allocator;
    var fake = FakeBlueZ.init(allocator);
    defer fake.deinit();
    try fake.addAdapter(Fixtures.adapter_path, true, false);
    try fake.addBatteryPeripheral(Fixtures.device_path_a, Fixtures.address_a, Fixtures.service_path_a, Fixtures.characteristic_path_a, false, false, false);
    try std.testing.expect(fake.findObject(Fixtures.device_path_a, "org.bluez.Device1") != null);
    try std.testing.expect(fake.findObject(Fixtures.characteristic_path_a, "org.bluez.GattCharacteristic1") != null);
}
