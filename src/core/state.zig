const std = @import("std");
const home = @import("home");

pub const PublicId = home.PublicId;
pub const Handle = home.Handle;

pub const StateError = error{
    UnknownInstance,
    UnknownDevice,
    UnknownCapability,
    UnknownArea,
    InvalidHandle,
    InvalidKey,
    InvalidValue,
    InvalidDescriptor,
    InvalidInventory,
    Tombstoned,
    Unavailable,
    OutOfMemory,
};

pub fn idKey(id: PublicId) u128 {
    return @bitCast(id.bytes);
}

fn hashParts(domain: []const u8, parts: []const []const u8) PublicId {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(domain);
    hasher.update(&[_]u8{0});
    var length_buf: [4]u8 = undefined;
    for (parts) |part| {
        std.mem.writeInt(u32, &length_buf, @intCast(part.len), .little);
        hasher.update(&length_buf);
        hasher.update(part);
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    var bytes: [16]u8 = undefined;
    @memcpy(&bytes, digest[0..16]);
    // Mark the identifier as a deterministic opaque UUIDv5-like value. This is
    // only a naming convention; identity semantics come from the hash above.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    return .{ .bytes = bytes };
}

pub fn areaId(key: []const u8) PublicId {
    return hashParts("home.area.v1", &.{key});
}

pub fn instanceId(integration_id: []const u8, external_id: []const u8) PublicId {
    return hashParts("home.instance.v1", &.{ integration_id, external_id });
}

pub fn deviceId(instance: PublicId, external_id: []const u8) PublicId {
    return hashParts("home.device.v1", &.{ &instance.bytes, external_id });
}

pub fn capabilityId(device: PublicId, endpoint: []const u8, kind: home.Kind) PublicId {
    const kind_name = @tagName(kind);
    return hashParts("home.capability.v1", &.{ &device.bytes, endpoint, kind_name });
}

pub const Area = struct {
    id: PublicId,
    parent: ?PublicId = null,
    name: []u8,
    handle: Handle,
    tombstoned: bool = false,
};

pub const Instance = struct {
    id: PublicId,
    integration_id: []u8,
    external_id: []u8,
    name: []u8,
    handle: Handle,
    reachability: home.Reachability = .unknown,
    enabled: bool = true,
    tombstoned: bool = false,
    needs_reconcile: bool = false,
};

pub const Device = struct {
    id: PublicId,
    instance_id: PublicId,
    external_id: []u8,
    name: []u8,
    // Enumeration owns name. Only the local owner changes the alias.
    alias: ?[]const u8 = null,
    handle: Handle,
    area_id: ?PublicId = null,
    reachability: home.Reachability = .unknown,
    tombstoned: bool = false,
    needs_reconcile: bool = false,

    pub fn displayName(self: *const Device) []const u8 {
        return self.alias orelse self.name;
    }
};

pub const Capability = struct {
    id: PublicId,
    device_id: PublicId,
    external_device: []u8,
    endpoint: []u8,
    kind: home.Kind,
    descriptor: home.Descriptor,
    handle: Handle,
    state: home.CapabilityState = .{},
    write_only: bool = false,
    tombstoned: bool = false,
    needs_reconcile: bool = false,
    // Engine-only hint into the observation queue, never persisted.
    pending_measurement_slot: ?usize = null,

    pub fn key(self: *const Capability) home.Key {
        return .{
            .external_device = self.external_device,
            .endpoint = self.endpoint,
            .kind = self.kind,
        };
    }
};

pub const ObservationStatus = enum {
    applied,
    stale_order,
};

pub const ObservationResult = struct {
    applied: bool,
    status: ObservationStatus,
    revision: u64,
};

pub const InventoryError = error{
    Closed,
    InvalidInventory,
    OutOfMemory,
};

const StagedDevice = struct {
    external_id: []u8,
    name: []u8,
};

const StagedCapability = struct {
    device_external_id: []u8,
    endpoint: []u8,
    kind: home.Kind,
    descriptor: home.Descriptor,
};

pub const InventoryTransaction = struct {
    store: *StateStore,
    instance_id: PublicId,
    staged_devices: std.ArrayList(StagedDevice) = .empty,
    staged_capabilities: std.ArrayList(StagedCapability) = .empty,
    seen_devices: std.AutoHashMap(u128, void),
    seen_capabilities: std.AutoHashMap(u128, void),
    failed: bool = false,
    closed: bool = false,

    pub fn deinit(self: *InventoryTransaction) void {
        const allocator = self.store.allocator;
        for (self.staged_devices.items) |staged_device| {
            allocator.free(staged_device.external_id);
            allocator.free(staged_device.name);
        }
        self.staged_devices.deinit(allocator);
        for (self.staged_capabilities.items) |staged_capability| {
            allocator.free(staged_capability.device_external_id);
            allocator.free(staged_capability.endpoint);
        }
        self.staged_capabilities.deinit(allocator);
        self.seen_devices.deinit();
        self.seen_capabilities.deinit();
    }

    pub fn abort(self: *InventoryTransaction) void {
        self.failed = true;
        self.closed = true;
    }

    fn failInventory(self: *InventoryTransaction) InventoryError {
        self.failed = true;
        return error.InvalidInventory;
    }

    pub fn device(self: *InventoryTransaction, external_id: []const u8, name: []const u8) InventoryError!void {
        if (self.closed) return error.Closed;
        if (self.failed) return error.InvalidInventory;
        if (external_id.len == 0) return self.failInventory();

        const id = deviceId(self.instance_id, external_id);
        if (self.seen_devices.contains(idKey(id))) return self.failInventory();

        const allocator = self.store.allocator;
        const external_copy = allocator.dupe(u8, external_id) catch return error.OutOfMemory;
        errdefer allocator.free(external_copy);
        const name_copy = allocator.dupe(u8, name) catch return error.OutOfMemory;
        errdefer allocator.free(name_copy);

        self.staged_devices.append(allocator, .{
            .external_id = external_copy,
            .name = name_copy,
        }) catch return error.OutOfMemory;
        self.seen_devices.put(idKey(id), {}) catch {
            _ = self.staged_devices.pop();
            allocator.free(external_copy);
            allocator.free(name_copy);
            return error.OutOfMemory;
        };
    }

    pub fn capability(
        self: *InventoryTransaction,
        key: home.Key,
        descriptor: home.Descriptor,
    ) InventoryError!void {
        if (self.closed) return error.Closed;
        if (self.failed) return error.InvalidInventory;
        if (key.external_device.len == 0) return self.failInventory();
        if (key.kind != descriptor.kind) return self.failInventory();

        const device_id = deviceId(self.instance_id, key.external_device);
        if (!self.seen_devices.contains(idKey(device_id))) return self.failInventory();

        home.ensureCanonical(descriptor) catch return self.failInventory();
        const cap_id = capabilityId(device_id, key.endpoint, key.kind);
        if (self.seen_capabilities.contains(idKey(cap_id))) return self.failInventory();

        const allocator = self.store.allocator;
        const device_copy = allocator.dupe(u8, key.external_device) catch return error.OutOfMemory;
        errdefer allocator.free(device_copy);
        const endpoint_copy = allocator.dupe(u8, key.endpoint) catch return error.OutOfMemory;
        errdefer allocator.free(endpoint_copy);

        self.staged_capabilities.append(allocator, .{
            .device_external_id = device_copy,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .descriptor = descriptor,
        }) catch return error.OutOfMemory;
        self.seen_capabilities.put(idKey(cap_id), {}) catch {
            _ = self.staged_capabilities.pop();
            allocator.free(device_copy);
            allocator.free(endpoint_copy);
            return error.OutOfMemory;
        };
    }

    pub fn inventory(self: *InventoryTransaction) home.Inventory {
        return .{
            .ptr = self,
            .device_fn = deviceHook,
            .capability_fn = capabilityHook,
        };
    }

    fn deviceHook(ptr: *anyopaque, external_id: []const u8, name: []const u8) home.DriverError!void {
        const self: *InventoryTransaction = @ptrCast(@alignCast(ptr));
        self.device(external_id, name) catch |err| return mapInventoryDriverError(err);
    }

    fn capabilityHook(ptr: *anyopaque, key: home.Key, descriptor: home.Descriptor) home.DriverError!void {
        const self: *InventoryTransaction = @ptrCast(@alignCast(ptr));
        self.capability(key, descriptor) catch |err| return mapInventoryDriverError(err);
    }

    fn mapInventoryDriverError(err: InventoryError) home.DriverError {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Closed, error.InvalidInventory => error.InvalidResponse,
        };
    }

    pub fn commit(self: *InventoryTransaction) InventoryError!void {
        if (self.closed) return error.Closed;
        if (self.failed) {
            self.closed = true;
            return error.InvalidInventory;
        }
        return self.commitChecked();
    }

    const PreparedDevice = struct {
        id: PublicId,
        new_name: []u8,
        new_external_id: ?[]u8,
        existing_index: ?u32,
    };

    const PreparedCapability = struct {
        id: PublicId,
        device_id: PublicId,
        new_external_device: []u8,
        new_endpoint: []u8,
        kind: home.Kind,
        descriptor: home.Descriptor,
        existing_index: ?u32,
    };

    fn commitChecked(self: *InventoryTransaction) InventoryError!void {
        const store = self.store;
        const allocator = store.allocator;

        var prepared_devices = allocator.alloc(PreparedDevice, self.staged_devices.items.len) catch return error.OutOfMemory;
        defer allocator.free(prepared_devices);
        var prepared_device_count: usize = 0;
        errdefer {
            for (prepared_devices[0..prepared_device_count]) |item| {
                if (item.new_name.len != 0) allocator.free(item.new_name);
                if (item.new_external_id) |external| allocator.free(external);
            }
        }

        var new_device_count: usize = 0;
        for (self.staged_devices.items, 0..) |staged, index| {
            const id = deviceId(self.instance_id, staged.external_id);
            const existing = store.device_index.get(idKey(id));
            const name_copy = allocator.dupe(u8, staged.name) catch return error.OutOfMemory;
            var external_copy: ?[]u8 = null;
            if (existing == null) {
                external_copy = allocator.dupe(u8, staged.external_id) catch {
                    allocator.free(name_copy);
                    return error.OutOfMemory;
                };
            }
            prepared_devices[index] = .{
                .id = id,
                .new_name = name_copy,
                .new_external_id = external_copy,
                .existing_index = existing,
            };
            prepared_device_count += 1;
            if (existing == null) new_device_count += 1;
        }

        var prepared_caps = allocator.alloc(PreparedCapability, self.staged_capabilities.items.len) catch return error.OutOfMemory;
        defer allocator.free(prepared_caps);
        var prepared_cap_count: usize = 0;
        errdefer {
            for (prepared_caps[0..prepared_cap_count]) |item| {
                allocator.free(item.new_external_device);
                allocator.free(item.new_endpoint);
            }
        }

        var new_cap_count: usize = 0;
        for (self.staged_capabilities.items, 0..) |staged, index| {
            const dev_id = deviceId(self.instance_id, staged.device_external_id);
            const cap_id = capabilityId(dev_id, staged.endpoint, staged.kind);
            const existing = store.capability_index.get(idKey(cap_id));
            const device_copy = allocator.dupe(u8, staged.device_external_id) catch return error.OutOfMemory;
            errdefer allocator.free(device_copy);
            const endpoint_copy = allocator.dupe(u8, staged.endpoint) catch {
                allocator.free(device_copy);
                return error.OutOfMemory;
            };
            prepared_caps[index] = .{
                .id = cap_id,
                .device_id = dev_id,
                .new_external_device = device_copy,
                .new_endpoint = endpoint_copy,
                .kind = staged.kind,
                .descriptor = staged.descriptor,
                .existing_index = existing,
            };
            prepared_cap_count += 1;
            if (existing == null) new_cap_count += 1;
        }

        // Reserve every container before mutating existing state so a failed
        // enumeration or allocation cannot partially apply inventory.
        store.devices.ensureUnusedCapacity(allocator, new_device_count) catch return error.OutOfMemory;
        store.device_index.ensureUnusedCapacity(@intCast(new_device_count)) catch return error.OutOfMemory;
        store.capabilities.ensureUnusedCapacity(allocator, new_cap_count) catch return error.OutOfMemory;
        store.capability_index.ensureUnusedCapacity(@intCast(new_cap_count)) catch return error.OutOfMemory;

        for (prepared_devices) |*prepared| {
            if (prepared.existing_index) |slot| {
                const device_record = &store.devices.items[slot];
                allocator.free(device_record.name);
                device_record.name = prepared.new_name;
                if (device_record.tombstoned) {
                    device_record.tombstoned = false;
                    device_record.handle.generation +%= 1;
                    device_record.reachability = .unknown;
                }
            } else {
                const handle = Handle{ .index = @intCast(store.devices.items.len), .generation = 0 };
                const id = prepared.id;
                const external_copy = prepared.new_external_id orelse unreachable;
                const name_copy = prepared.new_name;
                store.devices.appendAssumeCapacity(.{
                    .id = id,
                    .instance_id = self.instance_id,
                    .external_id = external_copy,
                    .name = name_copy,
                    .handle = handle,
                });
                store.device_index.putAssumeCapacity(idKey(id), handle.index);
            }
        }

        for (prepared_caps) |*prepared| {
            if (prepared.existing_index) |slot| {
                const capability_record = &store.capabilities.items[slot];
                allocator.free(capability_record.external_device);
                allocator.free(capability_record.endpoint);
                capability_record.external_device = prepared.new_external_device;
                capability_record.endpoint = prepared.new_endpoint;
                capability_record.descriptor = prepared.descriptor;
                capability_record.kind = prepared.kind;
                if (capability_record.tombstoned) {
                    capability_record.tombstoned = false;
                    capability_record.handle.generation +%= 1;
                    capability_record.state.quality = .unknown;
                    capability_record.state.revision +%= 1;
                }
            } else {
                const handle = Handle{ .index = @intCast(store.capabilities.items.len), .generation = 0 };
                const id = prepared.id;
                const external_copy = prepared.new_external_device;
                const endpoint_copy = prepared.new_endpoint;
                store.capabilities.appendAssumeCapacity(.{
                    .id = id,
                    .device_id = prepared.device_id,
                    .external_device = external_copy,
                    .endpoint = endpoint_copy,
                    .kind = prepared.kind,
                    .descriptor = prepared.descriptor,
                    .handle = handle,
                });
                store.capability_index.putAssumeCapacity(idKey(id), handle.index);
            }
        }

        // Missing inventory is retained as tombstones and becomes unavailable;
        // it is never deleted, so history and rule references stay valid.
        for (store.devices.items) |*device_record| {
            if (!std.mem.eql(u8, &device_record.instance_id.bytes, &self.instance_id.bytes)) continue;
            if (self.seen_devices.contains(idKey(device_record.id))) continue;
            device_record.tombstoned = true;
            device_record.reachability = .@"unreachable";
        }
        for (store.capabilities.items) |*capability_record| {
            const owner = store.devices.items[capability_device_slot(store, capability_record.device_id) orelse continue];
            if (!std.mem.eql(u8, &owner.instance_id.bytes, &self.instance_id.bytes)) continue;
            if (self.seen_capabilities.contains(idKey(capability_record.id))) continue;
            capability_record.tombstoned = true;
            if (capability_record.state.quality != .unavailable) {
                capability_record.state.quality = .unavailable;
                capability_record.state.revision +%= 1;
            }
        }
        self.closed = true;
    }

    fn capability_device_slot(store: *const StateStore, device_id: PublicId) ?u32 {
        return store.device_index.get(idKey(device_id));
    }
};

pub const StateStore = struct {
    allocator: std.mem.Allocator,
    areas: std.ArrayList(Area) = .empty,
    instances: std.ArrayList(Instance) = .empty,
    devices: std.ArrayList(Device) = .empty,
    capabilities: std.ArrayList(Capability) = .empty,
    area_index: std.AutoHashMap(u128, u32),
    instance_index: std.AutoHashMap(u128, u32),
    device_index: std.AutoHashMap(u128, u32),
    capability_index: std.AutoHashMap(u128, u32),

    pub fn init(allocator: std.mem.Allocator) StateStore {
        return .{
            .allocator = allocator,
            .area_index = std.AutoHashMap(u128, u32).init(allocator),
            .instance_index = std.AutoHashMap(u128, u32).init(allocator),
            .device_index = std.AutoHashMap(u128, u32).init(allocator),
            .capability_index = std.AutoHashMap(u128, u32).init(allocator),
        };
    }

    pub fn deinit(self: *StateStore) void {
        const allocator = self.allocator;
        for (self.areas.items) |area| allocator.free(area.name);
        for (self.instances.items) |instance| {
            allocator.free(instance.integration_id);
            allocator.free(instance.external_id);
            allocator.free(instance.name);
        }
        for (self.devices.items) |device| {
            allocator.free(device.external_id);
            allocator.free(device.name);
            if (device.alias) |alias| allocator.free(alias);
        }
        for (self.capabilities.items) |capability| {
            allocator.free(capability.external_device);
            allocator.free(capability.endpoint);
        }
        self.areas.deinit(allocator);
        self.instances.deinit(allocator);
        self.devices.deinit(allocator);
        self.capabilities.deinit(allocator);
        self.area_index.deinit();
        self.instance_index.deinit();
        self.device_index.deinit();
        self.capability_index.deinit();
    }

    pub fn ensureArea(self: *StateStore, key: []const u8, parent: ?PublicId, name: []const u8) StateError!PublicId {
        const id = areaId(key);
        if (self.area_index.get(idKey(id))) |index| {
            if (parent) |parent_id| {
                if (self.area_index.get(idKey(parent_id)) == null) return error.UnknownArea;
            }
            const area = &self.areas.items[index];
            const copy = self.allocator.dupe(u8, name) catch return error.OutOfMemory;
            self.allocator.free(area.name);
            area.name = copy;
            area.parent = parent;
            return id;
        }
        if (parent) |parent_id| {
            if (self.area_index.get(idKey(parent_id)) == null) return error.UnknownArea;
        }
        const name_copy = self.allocator.dupe(u8, name) catch return error.OutOfMemory;
        errdefer self.allocator.free(name_copy);
        const index: u32 = @intCast(self.areas.items.len);
        self.areas.append(self.allocator, .{
            .id = id,
            .parent = parent,
            .name = name_copy,
            .handle = .{ .index = index, .generation = 0 },
        }) catch return error.OutOfMemory;
        self.area_index.put(idKey(id), index) catch {
            _ = self.areas.pop();
            self.allocator.free(name_copy);
            return error.OutOfMemory;
        };
        return id;
    }

    pub fn tombstoneArea(self: *StateStore, id: PublicId) bool {
        const index = self.area_index.get(idKey(id)) orelse return false;
        self.areas.items[index].tombstoned = true;
        return true;
    }

    pub fn areaById(self: *StateStore, id: PublicId) ?*Area {
        const index = self.area_index.get(idKey(id)) orelse return null;
        return &self.areas.items[index];
    }

    pub fn ensureInstance(
        self: *StateStore,
        integration: []const u8,
        external: []const u8,
        name: []const u8,
    ) StateError!PublicId {
        const id = instanceId(integration, external);
        if (self.instance_index.get(idKey(id))) |index| {
            const instance = &self.instances.items[index];
            if (instance.tombstoned) {
                instance.tombstoned = false;
                instance.handle.generation +%= 1;
            }
            return id;
        }
        const integration_copy = self.allocator.dupe(u8, integration) catch return error.OutOfMemory;
        errdefer self.allocator.free(integration_copy);
        const external_copy = self.allocator.dupe(u8, external) catch return error.OutOfMemory;
        errdefer self.allocator.free(external_copy);
        const name_copy = self.allocator.dupe(u8, name) catch return error.OutOfMemory;
        errdefer self.allocator.free(name_copy);
        const index: u32 = @intCast(self.instances.items.len);
        self.instances.append(self.allocator, .{
            .id = id,
            .integration_id = integration_copy,
            .external_id = external_copy,
            .name = name_copy,
            .handle = .{ .index = index, .generation = 0 },
        }) catch return error.OutOfMemory;
        self.instance_index.put(idKey(id), index) catch {
            _ = self.instances.pop();
            self.allocator.free(integration_copy);
            self.allocator.free(external_copy);
            self.allocator.free(name_copy);
            return error.OutOfMemory;
        };
        return id;
    }

    pub fn ensureDevice(
        self: *StateStore,
        instance: PublicId,
        external: []const u8,
        name: []const u8,
    ) StateError!PublicId {
        if (self.instance_index.get(idKey(instance)) == null) return error.UnknownInstance;
        const id = deviceId(instance, external);
        if (self.device_index.get(idKey(id))) |index| {
            const device = &self.devices.items[index];
            if (device.tombstoned) {
                device.tombstoned = false;
                device.handle.generation +%= 1;
            }
            return id;
        }
        const external_copy = self.allocator.dupe(u8, external) catch return error.OutOfMemory;
        errdefer self.allocator.free(external_copy);
        const name_copy = self.allocator.dupe(u8, name) catch return error.OutOfMemory;
        errdefer self.allocator.free(name_copy);
        const index: u32 = @intCast(self.devices.items.len);
        self.devices.append(self.allocator, .{
            .id = id,
            .instance_id = instance,
            .external_id = external_copy,
            .name = name_copy,
            .handle = .{ .index = index, .generation = 0 },
        }) catch return error.OutOfMemory;
        self.device_index.put(idKey(id), index) catch {
            _ = self.devices.pop();
            self.allocator.free(external_copy);
            self.allocator.free(name_copy);
            return error.OutOfMemory;
        };
        return id;
    }

    pub fn ensureCapability(
        self: *StateStore,
        device_id: PublicId,
        key: home.Key,
        descriptor: home.Descriptor,
    ) StateError!PublicId {
        const device_index = self.device_index.get(idKey(device_id)) orelse return error.UnknownDevice;
        const device = &self.devices.items[device_index];
        if (!std.mem.eql(u8, device.external_id, key.external_device)) return error.InvalidKey;
        if (key.kind != descriptor.kind) return error.InvalidDescriptor;
        home.ensureCanonical(descriptor) catch return error.InvalidDescriptor;

        const id = capabilityId(device_id, key.endpoint, key.kind);
        if (self.capability_index.get(idKey(id))) |index| {
            const capability = &self.capabilities.items[index];
            if (capability.tombstoned) {
                capability.tombstoned = false;
                capability.handle.generation +%= 1;
                capability.state.quality = .unknown;
                capability.state.revision +%= 1;
            }
            return id;
        }
        const external_copy = self.allocator.dupe(u8, key.external_device) catch return error.OutOfMemory;
        errdefer self.allocator.free(external_copy);
        const endpoint_copy = self.allocator.dupe(u8, key.endpoint) catch return error.OutOfMemory;
        errdefer self.allocator.free(endpoint_copy);
        const index: u32 = @intCast(self.capabilities.items.len);
        self.capabilities.append(self.allocator, .{
            .id = id,
            .device_id = device_id,
            .external_device = external_copy,
            .endpoint = endpoint_copy,
            .kind = key.kind,
            .descriptor = descriptor,
            .handle = .{ .index = index, .generation = 0 },
        }) catch return error.OutOfMemory;
        self.capability_index.put(idKey(id), index) catch {
            _ = self.capabilities.pop();
            self.allocator.free(external_copy);
            self.allocator.free(endpoint_copy);
            return error.OutOfMemory;
        };
        return id;
    }

    pub fn beginInventory(self: *StateStore, instance: PublicId) StateError!InventoryTransaction {
        if (self.instance_index.get(idKey(instance)) == null) return error.UnknownInstance;
        return .{
            .store = self,
            .instance_id = instance,
            .seen_devices = std.AutoHashMap(u128, void).init(self.allocator),
            .seen_capabilities = std.AutoHashMap(u128, void).init(self.allocator),
        };
    }

    pub fn instanceById(self: *StateStore, id: PublicId) ?*Instance {
        const index = self.instance_index.get(idKey(id)) orelse return null;
        return &self.instances.items[index];
    }

    pub fn instanceByHandle(self: *StateStore, handle: Handle) ?*Instance {
        if (handle.index >= self.instances.items.len) return null;
        const instance = &self.instances.items[handle.index];
        if (!instance.handle.eql(handle)) return null;
        return instance;
    }

    pub fn deviceById(self: *StateStore, id: PublicId) ?*Device {
        const index = self.device_index.get(idKey(id)) orelse return null;
        return &self.devices.items[index];
    }

    pub fn deviceByHandle(self: *StateStore, handle: Handle) ?*Device {
        if (handle.index >= self.devices.items.len) return null;
        const device = &self.devices.items[handle.index];
        if (!device.handle.eql(handle)) return null;
        return device;
    }

    pub fn capabilityById(self: *StateStore, id: PublicId) ?*Capability {
        const index = self.capability_index.get(idKey(id)) orelse return null;
        return &self.capabilities.items[index];
    }

    pub fn capabilityByHandle(self: *StateStore, handle: Handle) ?*Capability {
        if (handle.index >= self.capabilities.items.len) return null;
        const capability = &self.capabilities.items[handle.index];
        if (!capability.handle.eql(handle)) return null;
        return capability;
    }

    pub fn capabilityIdFor(self: *StateStore, device: PublicId, endpoint: []const u8, kind: home.Kind) ?PublicId {
        const id = capabilityId(device, endpoint, kind);
        if (self.capability_index.get(idKey(id)) == null) return null;
        return id;
    }

    pub fn resolveKey(self: *StateStore, instance: PublicId, key: home.Key) ?PublicId {
        const dev_id = deviceId(instance, key.external_device);
        return self.capabilityIdFor(dev_id, key.endpoint, key.kind);
    }

    pub fn deviceHandle(self: *StateStore, id: PublicId) ?Handle {
        const device = self.deviceById(id) orelse return null;
        return device.handle;
    }

    pub fn capabilityHandle(self: *StateStore, id: PublicId) ?Handle {
        const capability = self.capabilityById(id) orelse return null;
        return capability.handle;
    }

    pub fn setAreaForDevice(self: *StateStore, device_id: PublicId, area: ?PublicId) StateError!void {
        const device = self.deviceById(device_id) orelse return error.UnknownDevice;
        if (area) |area_id| {
            const area_record = self.areaById(area_id) orelse return error.UnknownArea;
            if (area_record.tombstoned) return error.Tombstoned;
        }
        device.area_id = area;
    }

    pub fn setWriteOnly(self: *StateStore, id: PublicId, write_only: bool) StateError!void {
        const capability = self.capabilityById(id) orelse return error.UnknownCapability;
        capability.write_only = write_only;
    }

    fn normalizeValue(descriptor: home.Descriptor, value: home.Value) home.Value {
        if (descriptor.enum_symbols.len == 0) return value;
        return switch (value) {
            .symbol => |symbol| blk: {
                for (descriptor.enum_symbols) |candidate| {
                    if (std.mem.eql(u8, candidate, symbol)) break :blk .{ .symbol = candidate };
                }
                // validateValue rejects symbols outside the descriptor; keep the
                // original slice only if canonicalization somehow did not match.
                break :blk .{ .symbol = symbol };
            },
            else => value,
        };
    }

    pub fn applyObservation(
        self: *StateStore,
        handle: Handle,
        value: home.Value,
        quality: home.Quality,
        observed_utc_ms: u64,
        receipt_mono_ms: u64,
        source: home.Source,
    ) StateError!ObservationResult {
        const capability = self.capabilityByHandle(handle) orelse return error.InvalidHandle;
        if (capability.tombstoned) return error.Tombstoned;
        const device = self.deviceById(capability.device_id) orelse return error.UnknownDevice;
        if (device.tombstoned) return error.Unavailable;
        home.validateValue(capability.kind, value) catch return error.InvalidValue;

        if (capability.state.reported != null) {
            const current = capability.state;
            if (observed_utc_ms < current.observed_utc_ms) {
                return .{ .applied = false, .status = .stale_order, .revision = current.revision };
            }
            if (observed_utc_ms == current.observed_utc_ms and receipt_mono_ms < current.receipt_mono_ms) {
                return .{ .applied = false, .status = .stale_order, .revision = current.revision };
            }
        }

        const normalized = normalizeValue(capability.descriptor, value);
        capability.state.reported = normalized;
        capability.state.quality = quality;
        capability.state.source = source;
        capability.state.observed_utc_ms = observed_utc_ms;
        capability.state.receipt_mono_ms = receipt_mono_ms;
        capability.state.revision +%= 1;
        capability.needs_reconcile = false;
        return .{
            .applied = true,
            .status = .applied,
            .revision = capability.state.revision,
        };
    }

    pub fn restoreObservation(
        self: *StateStore,
        handle: Handle,
        value: home.Value,
        observed_utc_ms: u64,
        receipt_mono_ms: u64,
    ) StateError!ObservationResult {
        return self.applyObservation(handle, value, .restored, observed_utc_ms, receipt_mono_ms, .restored);
    }

    pub fn setDesired(self: *StateStore, id: PublicId, desired: home.Value) StateError!void {
        const capability = self.capabilityById(id) orelse return error.UnknownCapability;
        if (capability.tombstoned) return error.Tombstoned;
        home.validateValue(capability.kind, desired) catch return error.InvalidValue;
        capability.state.desired = normalizeValue(capability.descriptor, desired);
    }

    pub fn clearDesired(self: *StateStore, id: PublicId) void {
        const capability = self.capabilityById(id) orelse return;
        capability.state.desired = null;
    }

    pub fn setPendingCommand(self: *StateStore, id: PublicId, command_id: [16]u8) StateError!void {
        const capability = self.capabilityById(id) orelse return error.UnknownCapability;
        if (capability.tombstoned) return error.Tombstoned;
        capability.state.pending_command_id = command_id;
    }

    pub fn clearPendingCommand(self: *StateStore, id: PublicId, command_id: ?[16]u8) void {
        const capability = self.capabilityById(id) orelse return;
        if (command_id) |expected| {
            if (capability.state.pending_command_id) |current| {
                if (std.mem.eql(u8, &current, &expected)) capability.state.pending_command_id = null;
            }
        } else {
            capability.state.pending_command_id = null;
        }
    }

    pub fn setQuality(self: *StateStore, handle: Handle, quality: home.Quality) StateError!void {
        const capability = self.capabilityByHandle(handle) orelse return error.InvalidHandle;
        if (capability.tombstoned) return error.Tombstoned;
        if (capability.state.quality != quality) {
            capability.state.quality = quality;
            capability.state.revision +%= 1;
        }
    }

    pub fn setInstanceReachability(self: *StateStore, id: PublicId, reachability: home.Reachability) StateError!void {
        const instance = self.instanceById(id) orelse return error.UnknownInstance;
        if (instance.tombstoned) return error.Tombstoned;
        instance.reachability = reachability;
    }

    pub fn setDeviceReachability(self: *StateStore, id: PublicId, reachability: home.Reachability) StateError!void {
        const device = self.deviceById(id) orelse return error.UnknownDevice;
        if (device.tombstoned) return error.Tombstoned;
        device.reachability = reachability;
    }

    pub fn refreshStaleness(self: *StateStore, now_mono_ms: u64) usize {
        var stale_count: usize = 0;
        for (self.capabilities.items) |*capability| {
            if (capability.tombstoned) continue;
            const max_age = capability.descriptor.freshness_policy.max_age_ms orelse continue;
            if (capability.state.reported == null) continue;
            if (capability.state.receipt_mono_ms == 0) continue;
            if (capability.state.quality == .unknown or
                capability.state.quality == .unavailable or
                capability.state.quality == .stale) continue;
            if (now_mono_ms > capability.state.receipt_mono_ms) {
                const age = now_mono_ms - capability.state.receipt_mono_ms;
                if (age > max_age) {
                    capability.state.quality = .stale;
                    capability.state.revision +%= 1;
                    stale_count += 1;
                }
            }
        }
        return stale_count;
    }

    pub fn markCapabilityUnavailable(self: *StateStore, id: PublicId) void {
        const capability = self.capabilityById(id) orelse return;
        capability.tombstoned = true;
        if (capability.state.quality != .unavailable) {
            capability.state.quality = .unavailable;
            capability.state.revision +%= 1;
        }
    }

    pub fn markDeviceUnavailable(self: *StateStore, id: PublicId) void {
        const device = self.deviceById(id) orelse return;
        device.reachability = .@"unreachable";
        for (self.capabilities.items) |*capability| {
            if (!std.mem.eql(u8, &capability.device_id.bytes, &id.bytes)) continue;
            capability.tombstoned = true;
            if (capability.state.quality != .unavailable) {
                capability.state.quality = .unavailable;
                capability.state.revision +%= 1;
            }
        }
    }

    pub fn markNeedsReconcileForCapability(self: *StateStore, cap_id: PublicId) void {
        const capability = self.capabilityById(cap_id) orelse return;
        capability.needs_reconcile = true;
        if (self.deviceById(capability.device_id)) |device| {
            device.needs_reconcile = true;
            if (self.instanceById(device.instance_id)) |instance| instance.needs_reconcile = true;
        }
    }

    pub fn markAllNeedsReconcile(self: *StateStore) void {
        for (self.instances.items) |*instance| instance.needs_reconcile = true;
        for (self.devices.items) |*device| device.needs_reconcile = true;
        for (self.capabilities.items) |*capability| capability.needs_reconcile = true;
    }

    pub fn clearNeedsReconcileForDevice(self: *StateStore, id: PublicId) void {
        const device = self.deviceById(id) orelse return;
        device.needs_reconcile = false;
        for (self.capabilities.items) |*capability| {
            if (std.mem.eql(u8, &capability.device_id.bytes, &id.bytes)) capability.needs_reconcile = false;
        }
    }
};

test "identity is stable, tombstones retain resources, and handles gain generations" {
    const allocator = std.testing.allocator;
    var store = StateStore.init(allocator);
    defer store.deinit();

    const area_a = try store.ensureArea("living", null, "Living");
    const area_b = try store.ensureArea("living-child", area_a, "Sofa");
    try std.testing.expect(area_a.eql(store.areaById(area_a).?.id));
    try std.testing.expect(std.meta.eql(store.areaById(area_b).?.parent, area_a));
    try std.testing.expectError(error.UnknownArea, store.ensureArea("bad", areaId("missing"), "Bad"));

    const inst = try store.ensureInstance("hue", "bridge-001", "Hall bridge");
    const inst_again = try store.ensureInstance("hue", "bridge-001", "Hall bridge renamed");
    try std.testing.expect(inst.eql(inst_again));
    try std.testing.expect(inst.eql(instanceId("hue", "bridge-001")));
    try std.testing.expect(!inst.eql(instanceId("hue", "bridge-002")));

    const dev = try store.ensureDevice(inst, "lamp-1", "Lamp");
    try std.testing.expect(dev.eql(deviceId(inst, "lamp-1")));
    const desc = home.descriptor(.brightness);
    const cap = try store.ensureCapability(dev, .{
        .external_device = "lamp-1",
        .endpoint = "main",
        .kind = .brightness,
    }, desc);
    try std.testing.expect(cap.eql(capabilityId(dev, "main", .brightness)));
    const handle = store.capabilityById(cap).?.handle;
    try std.testing.expect(store.capabilityByHandle(handle) != null);

    var tx = try store.beginInventory(inst);
    defer tx.deinit();
    var sink = tx.inventory();
    try sink.device("lamp-1", "Lamp");
    try sink.capability(.{ .external_device = "lamp-1", .endpoint = "main", .kind = .brightness }, desc);
    try tx.commit();

    // A successful enumeration without lamp-1 tombstones it and marks its
    // capabilities unavailable instead of deleting historical identity.
    var tx2 = try store.beginInventory(inst);
    defer tx2.deinit();
    var sink2 = tx2.inventory();
    try sink2.device("lamp-2", "Other lamp");
    try tx2.commit();
    try std.testing.expect(store.deviceById(dev).?.tombstoned);
    try std.testing.expectEqual(home.Reachability.@"unreachable", store.deviceById(dev).?.reachability);
    try std.testing.expect(store.capabilityById(cap).?.tombstoned);
    try std.testing.expectEqual(home.Quality.unavailable, store.capabilityById(cap).?.state.quality);
    try std.testing.expectError(error.Tombstoned, store.applyObservation(handle, .{ .integer = 50 }, .confirmed, 1, 1, .driver));

    // Re-enumerating the same persistent device reuses identity but a new
    // process-local handle generation invalidates stale handles.
    var tx3 = try store.beginInventory(inst);
    defer tx3.deinit();
    var sink3 = tx3.inventory();
    try sink3.device("lamp-1", "Lamp");
    try sink3.capability(.{ .external_device = "lamp-1", .endpoint = "main", .kind = .brightness }, desc);
    try tx3.commit();
    const reactivated = store.capabilityById(cap).?;
    try std.testing.expect(!reactivated.tombstoned);
    try std.testing.expect(reactivated.handle.index == handle.index);
    try std.testing.expect(reactivated.handle.generation == handle.generation + 1);
    try std.testing.expect(store.capabilityByHandle(handle) == null);
    try std.testing.expect(store.capabilityByHandle(reactivated.handle) != null);
}

test "atomic inventory staging failure leaves existing resources untouched" {
    const allocator = std.testing.allocator;
    var store = StateStore.init(allocator);
    defer store.deinit();

    const inst = try store.ensureInstance("hue", "bridge-atomic", "Bridge");
    var tx = try store.beginInventory(inst);
    defer tx.deinit();
    var inv = tx.inventory();
    try inv.device("lamp-1", "Lamp");
    try inv.capability(.{
        .external_device = "lamp-1",
        .endpoint = "main",
        .kind = .brightness,
    }, home.descriptor(.brightness));
    try tx.commit();

    const dev_id = deviceId(inst, "lamp-1");
    const cap_id = capabilityId(dev_id, "main", .brightness);
    const before = store.capabilityById(cap_id).?.state.revision;

    var failed_tx = try store.beginInventory(inst);
    defer failed_tx.deinit();
    var sink = failed_tx.inventory();
    try sink.device("lamp-1", "Lamp");
    // Malformed descriptor (wrong unit for brightness) must fail the whole
    // staging transaction and never tombstone the existing lamp.
    var bad_desc = home.descriptor(.brightness);
    bad_desc.unit = .none;
    try std.testing.expectError(error.InvalidResponse, sink.capability(.{
        .external_device = "lamp-1",
        .endpoint = "main",
        .kind = .brightness,
    }, bad_desc));
    try std.testing.expectError(error.InvalidInventory, failed_tx.commit());

    try std.testing.expect(!store.deviceById(dev_id).?.tombstoned);
    try std.testing.expect(!store.capabilityById(cap_id).?.tombstoned);
    try std.testing.expectEqual(before, store.capabilityById(cap_id).?.state.revision);
    try std.testing.expectEqual(home.Quality.unknown, store.capabilityById(cap_id).?.state.quality);
    // Also reject a capability referencing a device that was not staged.
    var failed_tx2 = try store.beginInventory(inst);
    defer failed_tx2.deinit();
    var sink2 = failed_tx2.inventory();
    try std.testing.expectError(error.InvalidResponse, sink2.capability(.{
        .external_device = "ghost",
        .endpoint = "main",
        .kind = .brightness,
    }, home.descriptor(.brightness)));
    try std.testing.expectError(error.InvalidInventory, failed_tx2.commit());
}

test "reported, desired and pending stay separate and quality is independent of reachability" {
    const allocator = std.testing.allocator;
    var store = StateStore.init(allocator);
    defer store.deinit();

    const inst = try store.ensureInstance("hue", "bridge-state", "Bridge");
    const dev = try store.ensureDevice(inst, "lamp", "Lamp");
    const cap = try store.ensureCapability(dev, .{
        .external_device = "lamp",
        .endpoint = "main",
        .kind = .brightness,
    }, home.descriptor(.brightness));
    const handle = store.capabilityHandle(cap).?;

    // Range/unit validation happens at the state boundary.
    try std.testing.expectError(error.InvalidValue, store.applyObservation(handle, .{ .integer = 101 }, .confirmed, 100, 10, .driver));
    try std.testing.expectError(error.InvalidValue, store.applyObservation(handle, .{ .boolean = true }, .confirmed, 100, 10, .driver));

    const first = try store.applyObservation(handle, .{ .integer = 10 }, .confirmed, 1_000, 100, .driver);
    try std.testing.expect(first.applied);
    try std.testing.expectEqual(@as(u64, 1), first.revision);

    // Out-of-order observations are ignored, including equal UTC with an older
    // monotonic receipt time.
    const older = try store.applyObservation(handle, .{ .integer = 20 }, .confirmed, 999, 101, .driver);
    try std.testing.expect(!older.applied);
    try std.testing.expectEqual(ObservationStatus.stale_order, older.status);
    const tied = try store.applyObservation(handle, .{ .integer = 20 }, .confirmed, 1_000, 99, .driver);
    try std.testing.expect(!tied.applied);
    try std.testing.expectEqual(@as(u64, 1), store.capabilityById(cap).?.state.revision);

    // Applying a command only changes desired/pending, not reported state.
    const cmd_id: [16]u8 = @splat(7);
    try store.setDesired(cap, .{ .integer = 77 });
    try store.setPendingCommand(cap, cmd_id);
    const state = store.capabilityById(cap).?.state;
    try std.testing.expectEqual(@as(i64, 10), state.reported.?.integer);
    try std.testing.expectEqual(@as(i64, 77), state.desired.?.integer);
    try std.testing.expect(std.mem.eql(u8, &state.pending_command_id.?, &cmd_id));
    try std.testing.expectEqual(@as(u64, 1), state.revision);

    // Reachability and quality are deliberately independent: a silent
    // change-only stream can be marked unreachable without rewriting values.
    try store.setDeviceReachability(dev, .@"unreachable");
    try std.testing.expectEqual(home.Reachability.@"unreachable", store.deviceById(dev).?.reachability);
    try std.testing.expectEqual(home.Quality.confirmed, store.capabilityById(cap).?.state.quality);
    try store.setDeviceReachability(dev, .reachable);
    const second = try store.applyObservation(handle, .{ .integer = 30 }, .estimated, 2_000, 200, .driver);
    try std.testing.expect(second.applied);
    try std.testing.expectEqual(home.Quality.estimated, store.capabilityById(cap).?.state.quality);
    try std.testing.expectEqual(@as(u64, 2), store.capabilityById(cap).?.state.revision);

    store.clearPendingCommand(cap, cmd_id);
    try std.testing.expect(store.capabilityById(cap).?.state.pending_command_id == null);
    try std.testing.expectEqual(@as(i64, 77), store.capabilityById(cap).?.state.desired.?.integer);

    // Staleness affects quality only, not reachability or identity.
    const stale = store.refreshStaleness(200 + 60_001);
    try std.testing.expectEqual(@as(usize, 1), stale);
    try std.testing.expectEqual(home.Quality.stale, store.capabilityById(cap).?.state.quality);
    try std.testing.expectEqual(home.Reachability.reachable, store.deviceById(dev).?.reachability);
}

test "enum symbol observations are canonicalized and restored state stays distinct" {
    const allocator = std.testing.allocator;
    var store = StateStore.init(allocator);
    defer store.deinit();
    const inst = try store.ensureInstance("daikin", "unit-1", "Unit");
    const dev = try store.ensureDevice(inst, "unit-1", "Unit");
    const cap = try store.ensureCapability(dev, .{
        .external_device = "unit-1",
        .endpoint = "main",
        .kind = .climate_mode,
    }, home.descriptor(.climate_mode));
    const handle = store.capabilityHandle(cap).?;
    var symbol_buf = [_]u8{ 'h', 'e', 'a', 't' };
    const outcome = try store.applyObservation(handle, .{ .symbol = symbol_buf[0..] }, .confirmed, 10, 5, .driver);
    try std.testing.expect(outcome.applied);
    const canonical = store.capabilityById(cap).?.descriptor.enum_symbols[1];
    try std.testing.expectEqualStrings("heat", store.capabilityById(cap).?.state.reported.?.symbol);
    try std.testing.expect(store.capabilityById(cap).?.state.reported.?.symbol.ptr == canonical.ptr);

    var store2 = StateStore.init(allocator);
    defer store2.deinit();
    const inst2 = try store2.ensureInstance("daikin", "unit-1", "Unit");
    const d2 = try store2.ensureDevice(inst2, "unit-1", "Unit");
    const c2 = try store2.ensureCapability(d2, .{
        .external_device = "unit-1",
        .endpoint = "main",
        .kind = .climate_mode,
    }, home.descriptor(.climate_mode));
    const h2 = store2.capabilityHandle(c2).?;
    const restored = try store2.restoreObservation(h2, .{ .symbol = "heat" }, 10, 5);
    try std.testing.expect(restored.applied);
    try std.testing.expectEqual(home.Quality.restored, store2.capabilityById(c2).?.state.quality);
    try std.testing.expectEqual(home.Source.restored, store2.capabilityById(c2).?.state.source);
}
