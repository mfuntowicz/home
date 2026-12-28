const std = @import("std");
const h = @import("home");

/// Recording discovery sink. Ownership is copied before returning so drivers
/// may reuse borrowed advertisement buffers immediately.
pub const RecordingDiscovery = struct {
    allocator: std.mem.Allocator,
    candidates: std.ArrayList(h.Advertisement) = .empty,

    pub fn init(allocator: std.mem.Allocator) RecordingDiscovery {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *RecordingDiscovery) void {
        for (self.candidates.items) |ad| freeAdvertisement(self.allocator, ad);
        self.candidates.deinit(self.allocator);
    }

    pub fn asSink(self: *RecordingDiscovery) h.DiscoverySink {
        return .{ .ptr = self, .candidate_fn = stage };
    }

    fn stage(ptr: *anyopaque, ad: h.Advertisement) h.DriverError!void {
        const self: *RecordingDiscovery = @ptrCast(@alignCast(ptr));
        if (ad.service_type.len == 0 or ad.instance_name.len == 0) return error.InvalidResponse;
        const copy = try cloneAdvertisement(self.allocator, ad);
        errdefer freeAdvertisement(self.allocator, copy);
        try self.candidates.append(self.allocator, copy);
    }
};

fn cloneAdvertisement(allocator: std.mem.Allocator, ad: h.Advertisement) !h.Advertisement {
    const interface = try allocator.dupe(u8, ad.interface);
    errdefer allocator.free(interface);
    const service_type = try allocator.dupe(u8, ad.service_type);
    errdefer allocator.free(service_type);
    const instance_name = try allocator.dupe(u8, ad.instance_name);
    errdefer allocator.free(instance_name);
    const attributes = try allocator.dupe(u8, ad.attributes);
    errdefer allocator.free(attributes);

    const addresses = try allocator.alloc([]const u8, ad.addresses.len);
    var copied_addresses: usize = 0;
    errdefer {
        for (addresses[0..copied_addresses]) |address| allocator.free(address);
        allocator.free(addresses);
    }
    for (ad.addresses) |address| {
        addresses[copied_addresses] = try allocator.dupe(u8, address);
        copied_addresses += 1;
    }

    return .{
        .transport = ad.transport,
        .interface = interface,
        .service_type = service_type,
        .instance_name = instance_name,
        .addresses = addresses,
        .port = ad.port,
        .attributes = attributes,
        .expires_mono_ms = ad.expires_mono_ms,
    };
}

fn freeAdvertisement(allocator: std.mem.Allocator, ad: h.Advertisement) void {
    allocator.free(ad.interface);
    allocator.free(ad.service_type);
    allocator.free(ad.instance_name);
    allocator.free(ad.attributes);
    for (ad.addresses) |address| allocator.free(address);
    allocator.free(ad.addresses);
}

test "recording discovery copies borrowed advertisement data" {
    const alloc = std.testing.allocator;
    var recorder = RecordingDiscovery.init(alloc);
    defer recorder.deinit();
    var sink = recorder.asSink();
    const addresses = [_][]const u8{ "192.0.2.10", "2001:db8::1" };
    try sink.candidate(.{
        .transport = .vendor,
        .interface = "wlan0",
        .service_type = "_sample._tcp.local.",
        .instance_name = "sample-1",
        .addresses = &addresses,
        .port = 8080,
        .attributes = "fixture",
        .expires_mono_ms = 5000,
    });
    try std.testing.expectEqual(@as(usize, 1), recorder.candidates.items.len);
    const ad = recorder.candidates.items[0];
    try std.testing.expectEqualStrings("sample-1", ad.instance_name);
    try std.testing.expectEqual(@as(usize, 2), ad.addresses.len);
    try std.testing.expectEqualStrings("2001:db8::1", ad.addresses[1]);
    try std.testing.expectEqual(@as(?u16, 8080), ad.port);

    try std.testing.expectError(error.InvalidResponse, sink.candidate(.{}));
    try std.testing.expectEqual(@as(usize, 1), recorder.candidates.items.len);
}
