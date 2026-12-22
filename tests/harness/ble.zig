const std = @import("std");
const h = @import("home");
const faults_mod = @import("faults.zig");

/// Fake host-managed BLE service. Scripts GATT reads, records subscription and
/// write calls, and injects faults at the transport boundary. Read values are
/// borrowed by the service (drivers must copy), matching the host contract.
pub const FakeBle = struct {
    allocator: std.mem.Allocator,
    faults: ?*faults_mod.FaultInjector = null,

    read_service: [16]u8 = std.mem.zeroes([16]u8),
    read_characteristic: [16]u8 = std.mem.zeroes([16]u8),
    read_locator: []const u8 = "",
    read_value: []const u8 = "",
    read_receipt_mono_ms: u64 = 0,
    read_configured: bool = false,

    subscribe_count: usize = 0,
    unsubscribe_count: usize = 0,
    write_count: usize = 0,
    next_delivery: h.Delivery = .submitted,
    last_write_command_id: [16]u8 = std.mem.zeroes([16]u8),
    last_write_value: []const u8 = "",

    pub fn init(allocator: std.mem.Allocator, faults: ?*faults_mod.FaultInjector) FakeBle {
        return .{ .allocator = allocator, .faults = faults };
    }

    pub fn deinit(self: *FakeBle) void {
        if (self.read_configured) {
            self.allocator.free(self.read_locator);
            self.allocator.free(self.read_value);
        }
        if (self.last_write_value.len != 0) self.allocator.free(self.last_write_value);
    }

    pub fn setRead(self: *FakeBle, service: [16]u8, characteristic: [16]u8, locator: []const u8, value: []const u8, receipt_mono_ms: u64) !void {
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

    fn read(ptr: *anyopaque, endpoint: h.BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8, out: *h.GattValue) h.DriverError!void {
        const self: *FakeBle = @ptrCast(@alignCast(ptr));
        if (self.faults) |faults| try faults.check(.ble_read, endpoint.locator);
        if (!self.read_configured or
            !std.mem.eql(u8, &self.read_service, &service_uuid) or
            !std.mem.eql(u8, &self.read_characteristic, &characteristic_uuid) or
            !std.mem.eql(u8, self.read_locator, endpoint.locator)) return error.Unsupported;
        out.* = .{
            .service_uuid = self.read_service,
            .characteristic_uuid = self.read_characteristic,
            .locator = self.read_locator,
            .value = self.read_value,
            .receipt_mono_ms = self.read_receipt_mono_ms,
        };
    }

    fn subscribe(ptr: *anyopaque, endpoint: h.BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8) h.DriverError!void {
        _ = service_uuid;
        _ = characteristic_uuid;
        const self: *FakeBle = @ptrCast(@alignCast(ptr));
        if (self.faults) |faults| try faults.check(.ble_subscribe, endpoint.locator);
        self.subscribe_count += 1;
    }

    fn unsubscribe(ptr: *anyopaque, endpoint: h.BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8) h.DriverError!void {
        _ = service_uuid;
        _ = characteristic_uuid;
        const self: *FakeBle = @ptrCast(@alignCast(ptr));
        if (self.faults) |faults| try faults.check(.ble_unsubscribe, endpoint.locator);
        self.unsubscribe_count += 1;
    }

    fn write(ptr: *anyopaque, request: h.BleWrite) h.DriverError!h.Delivery {
        const self: *FakeBle = @ptrCast(@alignCast(ptr));
        if (self.faults) |faults| try faults.check(.ble_write, request.endpoint.locator);
        self.write_count += 1;
        self.last_write_command_id = request.command_id;
        if (self.last_write_value.len != 0) self.allocator.free(self.last_write_value);
        self.last_write_value = try self.allocator.dupe(u8, request.value);
        return self.next_delivery;
    }
};

test "fake ble service exposes read subscribe unsubscribe and guarded write" {
    const alloc = std.testing.allocator;
    var faults = faults_mod.FaultInjector{};
    var ble = FakeBle.init(alloc, &faults);
    defer ble.deinit();

    var service_uuid = std.mem.zeroes([16]u8);
    service_uuid[2] = 0x18;
    service_uuid[3] = 0x0f;
    var characteristic_uuid = std.mem.zeroes([16]u8);
    characteristic_uuid[2] = 0x2a;
    characteristic_uuid[3] = 0x19;

    var handle = ble.asService();
    const endpoint = h.BleEndpoint{ .locator = "endpoint-1" };
    var value: h.GattValue = undefined;
    try std.testing.expectError(error.Unsupported, handle.read(endpoint, service_uuid, characteristic_uuid, &value));

    try ble.setRead(service_uuid, characteristic_uuid, "endpoint-1", &.{ 77 }, 1234);
    try std.testing.expectError(error.Unsupported, handle.read(endpoint, characteristic_uuid, characteristic_uuid, &value));
    try std.testing.expectError(error.Unsupported, handle.read(endpoint, service_uuid, service_uuid, &value));
    try std.testing.expectError(error.Unsupported, handle.read(.{ .locator = "endpoint-2" }, service_uuid, characteristic_uuid, &value));
    try handle.read(endpoint, service_uuid, characteristic_uuid, &value);
    try std.testing.expectEqualSlices(u8, &service_uuid, &value.service_uuid);
    try std.testing.expectEqualSlices(u8, &characteristic_uuid, &value.characteristic_uuid);
    try std.testing.expectEqualStrings("endpoint-1", value.locator);
    try std.testing.expectEqual(@as(usize, 1), value.value.len);
    try std.testing.expectEqual(@as(u8, 77), value.value[0]);
    try std.testing.expectEqual(@as(u64, 1234), value.receipt_mono_ms);

    try handle.subscribe(endpoint, service_uuid, characteristic_uuid);
    try handle.unsubscribe(endpoint, service_uuid, characteristic_uuid);
    try std.testing.expectEqual(@as(usize, 1), ble.subscribe_count);
    try std.testing.expectEqual(@as(usize, 1), ble.unsubscribe_count);

    var command_id = std.mem.zeroes([16]u8);
    command_id[0] = 9;
    const write = h.BleWrite{
        .endpoint = endpoint,
        .service_uuid = service_uuid,
        .characteristic_uuid = characteristic_uuid,
        .value = &.{ 0x01 },
        .command_id = command_id,
        .deadline_mono_ms = 5000,
    };
    ble.next_delivery = .submitted;
    try std.testing.expectEqual(h.Delivery.submitted, try handle.write(write));
    try std.testing.expectEqual(@as(usize, 1), ble.write_count);
    try std.testing.expectEqualSlices(u8, &command_id, &ble.last_write_command_id);
    try std.testing.expectEqualStrings("\x01", ble.last_write_value);

    faults.add(.ble_read, "endpoint-1", error.Timeout);
    try std.testing.expectError(error.Timeout, handle.read(endpoint, service_uuid, characteristic_uuid, &value));
}
