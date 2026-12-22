const std = @import("std");
const h = @import("home");

pub const Observation = struct {
    external_device: []const u8,
    endpoint: []const u8,
    kind: h.Kind,
    value: h.Value,
    quality: h.Quality,
    observed_utc_ms: u64,
};

pub const Event = struct {
    external_device: []const u8,
    endpoint: []const u8,
    kind: h.Kind,
    value: h.Value,
    vendor_event_id: []const u8,
};

fn kindAllowed(allowed: ?[]const h.Kind, kind: h.Kind) bool {
    const list = allowed orelse return true;
    for (list) |allowed_kind| {
        if (allowed_kind == kind) return true;
    }
    return false;
}

fn copyKey(allocator: std.mem.Allocator, allowed: ?[]const h.Kind, key: h.Key) !h.Key {
    if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
    if (!kindAllowed(allowed, key.kind)) return error.InvalidResponse;
    const external_device = try allocator.dupe(u8, key.external_device);
    errdefer allocator.free(external_device);
    const endpoint = try allocator.dupe(u8, key.endpoint);
    return .{
        .external_device = external_device,
        .endpoint = endpoint,
        .kind = key.kind,
    };
}

fn freeKey(allocator: std.mem.Allocator, key: h.Key) void {
    allocator.free(key.external_device);
    allocator.free(key.endpoint);
}

fn copyValue(allocator: std.mem.Allocator, value: h.Value) !h.Value {
    return switch (value) {
        .boolean, .integer, .trigger, .rgb => value,
        .symbol => |symbol| .{ .symbol = try allocator.dupe(u8, symbol) },
    };
}

fn freeValue(allocator: std.mem.Allocator, value: h.Value) void {
    if (value == .symbol) allocator.free(value.symbol);
}

/// Recording sink: validates against the catalog, deep-copies retained data,
/// and records observations/events for assertions. Malformed values are
/// rejected and never recorded (no fabrication).
pub const RecordingSink = struct {
    allocator: std.mem.Allocator,
    allowed_kinds: ?[]const h.Kind = null,
    observations: std.ArrayList(Observation) = .empty,
    events: std.ArrayList(Event) = .empty,

    pub fn init(allocator: std.mem.Allocator, allowed_kinds: ?[]const h.Kind) RecordingSink {
        return .{ .allocator = allocator, .allowed_kinds = allowed_kinds };
    }

    pub fn deinit(self: *RecordingSink) void {
        for (self.observations.items) |obs| {
            freeKey(self.allocator, .{ .external_device = obs.external_device, .endpoint = obs.endpoint, .kind = obs.kind });
            freeValue(self.allocator, obs.value);
        }
        self.observations.deinit(self.allocator);
        for (self.events.items) |evt| {
            freeKey(self.allocator, .{ .external_device = evt.external_device, .endpoint = evt.endpoint, .kind = evt.kind });
            freeValue(self.allocator, evt.value);
            self.allocator.free(evt.vendor_event_id);
        }
        self.events.deinit(self.allocator);
    }

    pub fn asSink(self: *RecordingSink) h.Sink {
        return .{ .ptr = self, .observe_fn = observe, .event_fn = eventFn };
    }

    fn observe(ptr: *anyopaque, key: h.Key, value: h.Value, quality: h.Quality, observed_utc_ms: u64) h.DriverError!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ptr));
        h.validateValue(key.kind, value) catch return error.InvalidResponse;
        const copied_key = try copyKey(self.allocator, self.allowed_kinds, key);
        errdefer freeKey(self.allocator, copied_key);
        const copied_value = try copyValue(self.allocator, value);
        errdefer freeValue(self.allocator, copied_value);
        try self.observations.append(self.allocator, .{
            .external_device = copied_key.external_device,
            .endpoint = copied_key.endpoint,
            .kind = copied_key.kind,
            .value = copied_value,
            .quality = quality,
            .observed_utc_ms = observed_utc_ms,
        });
    }

    fn eventFn(ptr: *anyopaque, key: h.Key, value: h.Value, vendor_event_id: []const u8) h.DriverError!void {
        const self: *RecordingSink = @ptrCast(@alignCast(ptr));
        if (vendor_event_id.len == 0) return error.InvalidResponse;
        h.validateValue(key.kind, value) catch return error.InvalidResponse;
        const copied_key = try copyKey(self.allocator, self.allowed_kinds, key);
        errdefer freeKey(self.allocator, copied_key);
        const copied_value = try copyValue(self.allocator, value);
        errdefer freeValue(self.allocator, copied_value);
        const copied_id = try self.allocator.dupe(u8, vendor_event_id);
        errdefer self.allocator.free(copied_id);
        try self.events.append(self.allocator, .{
            .external_device = copied_key.external_device,
            .endpoint = copied_key.endpoint,
            .kind = copied_key.kind,
            .value = copied_value,
            .vendor_event_id = copied_id,
        });
    }
};

pub const DeviceRecord = struct {
    external_id: []const u8,
    name: []const u8,
};

pub const CapabilityRecord = struct {
    external_device: []const u8,
    endpoint: []const u8,
    kind: h.Kind,
    descriptor: h.Descriptor,
};

pub const Snapshot = struct {
    devices: []const DeviceRecord,
    capabilities: []const CapabilityRecord,

    pub fn deinit(self: Snapshot, allocator: std.mem.Allocator) void {
        for (self.devices) |device| {
            allocator.free(device.external_id);
            allocator.free(device.name);
        }
        allocator.free(self.devices);
        for (self.capabilities) |capability| {
            allocator.free(capability.external_device);
            allocator.free(capability.endpoint);
        }
        allocator.free(self.capabilities);
    }
};

/// Recording inventory with atomic staging. `begin` starts a transaction,
/// `commit` atomically replaces the committed snapshot, and `rollback`
/// discards staged data while preserving the previous committed snapshot.
pub const RecordingInventory = struct {
    allocator: std.mem.Allocator,
    allowed_kinds: ?[]const h.Kind = null,
    committed: ?Snapshot = null,
    staged_devices: std.ArrayList(DeviceRecord) = .empty,
    staged_capabilities: std.ArrayList(CapabilityRecord) = .empty,
    staging: bool = false,

    pub fn init(allocator: std.mem.Allocator, allowed_kinds: ?[]const h.Kind) RecordingInventory {
        return .{ .allocator = allocator, .allowed_kinds = allowed_kinds };
    }

    pub fn deinit(self: *RecordingInventory) void {
        if (self.committed) |snapshot| snapshot.deinit(self.allocator);
        self.drainStaged();
        self.staged_devices.deinit(self.allocator);
        self.staged_capabilities.deinit(self.allocator);
    }

    fn drainStaged(self: *RecordingInventory) void {
        for (self.staged_devices.items) |device| {
            self.allocator.free(device.external_id);
            self.allocator.free(device.name);
        }
        self.staged_devices.clearRetainingCapacity();
        for (self.staged_capabilities.items) |capability| {
            self.allocator.free(capability.external_device);
            self.allocator.free(capability.endpoint);
        }
        self.staged_capabilities.clearRetainingCapacity();
    }

    pub fn begin(self: *RecordingInventory) void {
        self.drainStaged();
        self.staging = true;
    }

    pub fn commit(self: *RecordingInventory) !void {
        const devices = try self.allocator.alloc(DeviceRecord, self.staged_devices.items.len);
        errdefer self.allocator.free(devices);
        @memcpy(devices, self.staged_devices.items);

        const capabilities = try self.allocator.alloc(CapabilityRecord, self.staged_capabilities.items.len);
        errdefer self.allocator.free(capabilities);
        @memcpy(capabilities, self.staged_capabilities.items);

        if (self.committed) |snapshot| snapshot.deinit(self.allocator);
        self.committed = .{
            .devices = devices,
            .capabilities = capabilities,
        };
        // Ownership of the staged strings moved into the committed snapshot.
        self.staged_devices.clearRetainingCapacity();
        self.staged_capabilities.clearRetainingCapacity();
        self.staging = false;
    }

    pub fn rollback(self: *RecordingInventory) void {
        self.drainStaged();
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
        try self.staged_devices.append(self.allocator, .{
            .external_id = try self.allocator.dupe(u8, external_id),
            .name = try self.allocator.dupe(u8, name),
        });
    }

    fn stageCapability(ptr: *anyopaque, key: h.Key, descriptor: h.Descriptor) h.DriverError!void {
        const self: *RecordingInventory = @ptrCast(@alignCast(ptr));
        if (!self.staging) return error.InvalidResponse;
        if (key.external_device.len == 0 or key.endpoint.len == 0) return error.InvalidResponse;
        if (!kindAllowed(self.allowed_kinds, key.kind)) return error.InvalidResponse;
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
                capability.kind == key.kind) return error.InvalidResponse;
        }

        try self.staged_capabilities.append(self.allocator, .{
            .external_device = try self.allocator.dupe(u8, key.external_device),
            .endpoint = try self.allocator.dupe(u8, key.endpoint),
            .kind = key.kind,
            .descriptor = descriptor,
        });
    }
};
