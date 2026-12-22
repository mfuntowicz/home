//! Shared BlueZ host service: adapter/session management, advertisement
//! normalization and matching, enrollment identity rules, bounded callbacks and
//! connected GATT operations backing `home.BleService`.
//!
//! All state transitions run on the caller's serialized context. Blocking D-Bus
//! I/O is isolated behind `ble_dbus.Bus` (the system implementation owns a
//! worker thread and its socket descriptor). Driver-facing callbacks are queued
//! and dispatched only from `drainCallbacks`.
const std = @import("std");
const h = @import("home");
const codec = @import("ble_codec.zig");
const dbus = @import("ble_dbus.zig");
const engine = @import("discovery").engine;

pub const codec_public = codec;
pub const dbus_public = dbus;
pub const Bus = dbus.Bus;
pub const SystemBus = dbus.SystemBus;
pub const BleIndexEntry = engine.BleIndexEntry;

pub const max_service_uuids_compile: usize = 32;
pub const max_manufacturer_records_compile: usize = 16;
pub const max_manufacturer_data_compile: usize = 64;
pub const max_service_data_entries_compile: usize = 16;
pub const max_service_data_bytes_compile: usize = 128;
pub const max_name_bytes_compile: usize = 128;
pub const max_gatt_value_bytes_compile: usize = 512;
pub const max_write_bytes_compile: usize = 512;
pub const max_subscriptions_compile: usize = 16;
pub const max_known_reads_compile: usize = 16;
pub const max_write_cache_compile: usize = 16;
pub const max_adapter_id = 32;
pub const max_path_len = 160;
pub const max_matches_stack = 32;

pub const AdapterState = enum {
    absent,
    blocked,
    unauthorized,
    powered_off,
    disabled,
    ready,
    scanning,
};

pub const DisabledReason = enum {
    none,
    no_adapter_selected,
    adapter_absent,
    adapter_blocked,
    adapter_powered_off,
    unauthorized,
    bluez_unavailable,
    bus_disconnected,
    passive_scan_unsupported,
    discovery_failed,
};

pub const AdapterStatus = struct {
    adapter_id: []const u8,
    state: AdapterState,
    reason: DisabledReason = .none,
    active_scan_used: bool = false,
    scan_started_by_us: bool = false,
    powered: bool = false,
    blocked: bool = false,
    last_retry_mono_ms: u64 = 0,
};

pub const ScanSettings = struct {
    transport: []const u8 = "le",
    duplicate_data: bool = true,
    discoverable: bool = false,
    rssi: ?i16 = null,
    pathloss: ?u16 = null,
    pattern: ?[]const u8 = null,
    uuids: []const []const u8 = &.{},
    passive_only: bool = false,
};

pub const Config = struct {
    selected_adapters: []const []const u8 = &.{},
    scan: ScanSettings = .{},
    scan_on_start: bool = true,
    clock: ?*const h.Clock = null,
    logger: ?h.Logger = null,
    max_message_bytes: usize = codec.max_message_bytes_default,
    max_objects: usize = 1024,
    max_devices: usize = 256,
    max_service_uuids: usize = max_service_uuids_compile,
    max_manufacturer_records: usize = max_manufacturer_records_compile,
    max_manufacturer_data: usize = 27,
    max_service_data_entries: usize = max_service_data_entries_compile,
    max_service_data_bytes: usize = 64,
    max_name_bytes: usize = 64,
    max_gatt_value_bytes: usize = 256,
    max_write_bytes: usize = 256,
    max_callback_queue: usize = 64,
    max_callback_bytes: usize = 64 * 1024,
    max_connections: usize = 2,
    call_timeout_ms: u32 = 3000,
    connect_timeout_ms: u32 = 3000,
    reconnect_base_ms: u64 = 500,
    max_backoff_ms: u64 = 60_000,
    retry_base_ms: u64 = 1000,
    max_retry_backoff_ms: u64 = 60_000,
    max_retained_writes: usize = max_write_cache_compile,
    max_events_per_tick: usize = 64,
};

pub const Stats = struct {
    bus_connects: u64 = 0,
    bus_disconnects: u64 = 0,
    bluez_restarts: u64 = 0,
    resyncs: u64 = 0,
    malformed_messages: u64 = 0,
    malformed_reports: u64 = 0,
    oversized_fields: u64 = 0,
    duplicate_reports: u64 = 0,
    reports_emitted: u64 = 0,
    reports_matched: u64 = 0,
    reports_unmatched: u64 = 0,
    freshness_events: u64 = 0,
    gatt_notifications: u64 = 0,
    stale_notifications_dropped: u64 = 0,
    callback_drops: u64 = 0,
    callback_errors: u64 = 0,
    adapter_start_attempts: u64 = 0,
    adapter_start_denied: u64 = 0,
    adapter_start_failures: u64 = 0,
    discovery_stops: u64 = 0,
    enrollments: u64 = 0,
    enroll_rejections: u64 = 0,
    pair_attempts: u64 = 0,
    pair_failures: u64 = 0,
    connect_attempts: u64 = 0,
    connect_failures: u64 = 0,
    connection_limit_rejections: u64 = 0,
    disconnects: u64 = 0,
    gatt_reads: u64 = 0,
    gatt_read_failures: u64 = 0,
    gatt_subscribes: u64 = 0,
    gatt_unsubscribes: u64 = 0,
    gatt_writes: u64 = 0,
    gatt_write_replays: u64 = 0,
    gatt_write_conflicts: u64 = 0,
    gatt_unauthorized_writes: u64 = 0,
    security_rejections: u64 = 0,
    rotation_reconciliations: u64 = 0,
};

pub const ReportMeta = struct {
    device_key: []const u8,
    endpoint: ?[]const u8 = null,
    external_device: ?[]const u8 = null,
    verified: bool = false,
    unverified_sensor: bool = true,
    raw_address_sensitive: bool = true,
    last_seen_mono_ms: u64 = 0,
};

pub const MatchedDriver = struct {
    driver_id: []const u8,
    driver_index: usize,
    selected: bool = false,
};

pub const ReportDelivery = struct {
    report: h.BleReport,
    meta: ReportMeta,
    matches: []const MatchedDriver,
    selected: ?MatchedDriver = null,
    selection_required: bool = false,
    endpoint: ?[]const u8 = null,
    integration_id: ?[]const u8 = null,
    external_device: ?[]const u8 = null,
    changed: bool = true,
};

pub const FreshnessEvent = struct {
    report: h.BleReport,
    meta: ReportMeta,
    matches: []const MatchedDriver,
};

pub const GattDelivery = struct {
    endpoint: []const u8,
    integration_id: []const u8,
    driver_index: usize,
    external_device: []const u8,
    value: h.GattValue,
    verified: bool,
    unverified_sensor: bool,
    fresh: bool = false,
};

pub const IdentityBinding = union(enum) {
    vendor_id: []const u8,
    bluez_bonded: void,
    verified_device: void,
    local_reconciliation: void,
};

pub const SecurityRequirements = struct {
    require_paired: bool = false,
    require_encryption: bool = false,
};

pub const EnrollmentRequest = struct {
    integration_id: []const u8,
    driver_index: usize,
    external_device: []const u8,
    endpoint: []const u8,
    device_path: ?[]const u8 = null,
    address: ?[]const u8 = null,
    identity: IdentityBinding,
    verification_token: ?[]const u8 = null,
    security: SecurityRequirements = .{},
    pair: bool = false,
    /// One owner approval for protected characteristics of the selected
    /// driver, consumed when its services first resolve. Never grants trust.
    pair_if_required: bool = false,
    trust: bool = false,
    writes_enabled: bool = false,
    auto_reconnect: bool = true,
    connect_on_enroll: bool = false,
};

pub const RotationProof = union(enum) {
    owner_confirmed,
    vendor_id: []const u8,
    bluez_bonded: void,
};

pub const EndpointState = enum {
    disconnected,
    connecting,
    connected,
    backoff,
    stale,
    failed,
};

pub const EndpointReason = enum {
    none,
    owner_disconnect,
    connect_failed,
    service_lost,
    bluez_restart,
    bus_disconnected,
    adapter_disabled,
    security_rejected,
    revoked,
    rotation_required,
    device_removed,
    call_failed,
};

pub const EndpointStatus = struct {
    endpoint: []const u8,
    integration_id: []const u8,
    external_device: []const u8,
    driver_index: usize,
    state: EndpointState,
    reason: EndpointReason = .none,
    verified: bool,
    connected: bool,
    next_retry_mono_ms: u64 = 0,
    subscriptions: usize = 0,
};

pub const EnrollmentView = struct {
    endpoint: []const u8,
    integration_id: []const u8,
    external_device: []const u8,
    driver_index: usize,
    verified: bool,
    identity_kind: IdentityKind,
    bound_address_redacted: bool = true,
    state: EndpointState,
    stale: bool,
    writes_enabled: bool,
    rotation_pending: bool,
    connect_deadline_mono_ms: u64,
};

pub const IdentityKind = enum { vendor_id, bluez_bonded, verified_device, local_reconciliation };

pub const ProjectionPolicy = struct {
    /// Raw BLE addresses are never safe in cloud projections. Callers that copy
    /// a report into a remote replica must set the address field to this marker.
    pub const contains_raw_address = true;
    pub const redacted_address = "[redacted]";

    pub fn sanitizeReport(report: h.BleReport) h.BleReport {
        var copy = report;
        copy.address = redacted_address;
        copy.name = null;
        return copy;
    }

    pub fn sanitizeMeta(meta: ReportMeta) ReportMeta {
        var copy = meta;
        copy.device_key = redacted_address;
        copy.endpoint = null;
        copy.external_device = null;
        copy.raw_address_sensitive = true;
        return copy;
    }
};

pub const Hooks = struct {
    context: ?*anyopaque = null,
    on_report: ?*const fn (?*anyopaque, ReportDelivery) h.DriverError!void = null,
    on_gatt_value: ?*const fn (?*anyopaque, GattDelivery) h.DriverError!void = null,
    on_freshness: ?*const fn (?*anyopaque, FreshnessEvent) void = null,
    on_adapter_status: ?*const fn (?*anyopaque, AdapterStatus) void = null,
    on_endpoint_status: ?*const fn (?*anyopaque, EndpointStatus) void = null,
};

// ---------------------------------------------------------------------------
// Matcher index
// ---------------------------------------------------------------------------

pub const Index = struct {
    allocator: std.mem.Allocator,
    entries: []BleIndexEntry = &.{},
    service_map: std.AutoHashMapUnmanaged(u128, std.ArrayListUnmanaged(usize)) = .empty,
    company_map: std.AutoHashMapUnmanaged(u16, std.ArrayListUnmanaged(usize)) = .empty,

    pub fn init(allocator: std.mem.Allocator, input: []const BleIndexEntry) !Index {
        var self = Index{ .allocator = allocator };
        errdefer self.deinit();
        for (input) |entry| {
            try validateEntry(entry);
        }
        self.entries = try allocator.alloc(BleIndexEntry, input.len);
        var filled: usize = 0;
        errdefer {
            for (self.entries[0..filled]) |entry| {
                if (entry.manufacturer_prefix.len != 0) allocator.free(entry.manufacturer_prefix);
            }
            allocator.free(self.entries);
            self.entries = &.{};
        }
        for (input, 0..) |entry, index| {
            var copy = entry;
            if (entry.manufacturer_prefix.len != 0) {
                copy.manufacturer_prefix = try allocator.dupe(u8, entry.manufacturer_prefix);
            }
            self.entries[index] = copy;
            filled += 1;
            if (entry.service_uuid) |uuid| {
                const key: u128 = @bitCast(uuid);
                const gop = try self.service_map.getOrPut(allocator, key);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                try appendUnique(allocator, gop.value_ptr, index);
            }
            if (entry.company_id) |company| {
                const gop = try self.company_map.getOrPut(allocator, company);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                try appendUnique(allocator, gop.value_ptr, index);
            }
        }
        return self;
    }

    pub fn deinit(self: *Index) void {
        for (self.entries) |entry| {
            if (entry.manufacturer_prefix.len != 0) self.allocator.free(entry.manufacturer_prefix);
        }
        if (self.entries.len != 0) self.allocator.free(self.entries);
        self.entries = &.{};
        var service_it = self.service_map.iterator();
        while (service_it.next()) |entry| entry.value_ptr.deinit(self.allocator);
        self.service_map.deinit(self.allocator);
        var company_it = self.company_map.iterator();
        while (company_it.next()) |entry| entry.value_ptr.deinit(self.allocator);
        self.company_map.deinit(self.allocator);
        self.service_map = .empty;
        self.company_map = .empty;
    }

    fn validateEntry(entry: BleIndexEntry) !void {
        if (entry.driver_id.len == 0) return error.InvalidConfig;
        if (entry.service_uuid == null and entry.company_id == null and entry.manufacturer_prefix.len == 0) return error.InvalidConfig;
        if (entry.manufacturer_prefix.len != 0) {
            if (entry.company_id == null) return error.InvalidConfig;
            if (entry.manufacturer_prefix.len > 27) return error.InvalidConfig;
        }
        if (entry.service_uuid) |uuid| {
            var all_zero = true;
            for (uuid) |byte| {
                if (byte != 0) all_zero = false;
            }
            if (all_zero) return error.InvalidConfig;
        }
    }

    fn appendUnique(allocator: std.mem.Allocator, list: *std.ArrayListUnmanaged(usize), value: usize) !void {
        for (list.items) |existing| {
            if (existing == value) return;
        }
        try list.append(allocator, value);
    }

    pub fn entryMatches(entry: BleIndexEntry, report: h.BleReport) bool {
        if (entry.service_uuid == null and entry.company_id == null) return false;
        if (entry.service_uuid) |wanted| {
            var found = false;
            for (report.service_uuids) |uuid| {
                if (std.mem.eql(u8, &uuid, &wanted)) {
                    found = true;
                    break;
                }
            }
            if (!found) return false;
        }
        if (entry.company_id) |wanted_company| {
            var found = false;
            for (report.manufacturer_records) |record| {
                if (record.company_id != wanted_company) continue;
                if (entry.manufacturer_prefix.len != 0) {
                    if (record.data.len < entry.manufacturer_prefix.len) continue;
                    if (!std.mem.eql(u8, record.data[0..entry.manufacturer_prefix.len], entry.manufacturer_prefix)) continue;
                }
                found = true;
                break;
            }
            if (!found) return false;
        }
        return true;
    }

    /// Index lookup by service UUID and company ID, then full field check.
    /// Matches are returned in original index order (OR across entries).
    pub fn matchReport(self: *const Index, report: h.BleReport, out: []BleIndexEntry) []BleIndexEntry {
        var candidates: [64]usize = undefined;
        var candidate_count: usize = 0;

        const Collector = struct {
            candidates: *[64]usize,
            count: *usize,
            fn add(found: *[64]usize, count: *usize, index: usize) void {
                if (index >= 64) {
                    // Caller entries are bounded by array size; out-of-range is
                    // ignored defensively.
                }
                for (found[0..count.*]) |existing| {
                    if (existing == index) return;
                }
                if (count.* >= found.len) return;
                found[count.*] = index;
                count.* += 1;
            }
        };
        _ = Collector;

        for (report.service_uuids) |uuid| {
            const key: u128 = @bitCast(uuid);
            if (self.service_map.get(key)) |list| {
                for (list.items) |index| {
                    if (index >= self.entries.len) continue;
                    var duplicate = false;
                    for (candidates[0..candidate_count]) |existing| {
                        if (existing == index) {
                            duplicate = true;
                            break;
                        }
                    }
                    if (!duplicate and candidate_count < candidates.len) {
                        candidates[candidate_count] = index;
                        candidate_count += 1;
                    }
                }
            }
        }
        for (report.manufacturer_records) |record| {
            if (self.company_map.get(record.company_id)) |list| {
                for (list.items) |index| {
                    if (index >= self.entries.len) continue;
                    var duplicate = false;
                    for (candidates[0..candidate_count]) |existing| {
                        if (existing == index) {
                            duplicate = true;
                            break;
                        }
                    }
                    if (!duplicate and candidate_count < candidates.len) {
                        candidates[candidate_count] = index;
                        candidate_count += 1;
                    }
                }
            }
        }

        // Insertion sort by source index to preserve deterministic OR order.
        var insert: usize = 1;
        while (insert < candidate_count) : (insert += 1) {
            const value = candidates[insert];
            var cursor = insert;
            while (cursor > 0 and candidates[cursor - 1] > value) : (cursor -= 1) {
                candidates[cursor] = candidates[cursor - 1];
            }
            candidates[cursor] = value;
        }

        var count: usize = 0;
        for (candidates[0..candidate_count]) |index| {
            const entry = self.entries[index];
            if (!entryMatches(entry, report)) continue;
            if (count >= out.len) break;
            out[count] = entry;
            count += 1;
        }
        return out[0..count];
    }
};

// ---------------------------------------------------------------------------
// Owned BlueZ object state
// ---------------------------------------------------------------------------

const OwnedManufacturer = struct {
    company_id: u16,
    data: [max_manufacturer_data_compile]u8 = undefined,
    len: u8 = 0,

    fn slice(self: *const OwnedManufacturer) []const u8 {
        return self.data[0..self.len];
    }
};

const OwnedServiceData = struct {
    uuid: [16]u8,
    data: [max_service_data_bytes_compile]u8 = undefined,
    len: u8 = 0,

    fn slice(self: *const OwnedServiceData) []const u8 {
        return self.data[0..self.len];
    }
};

const CharFlags = struct {
    read: bool = false,
    write: bool = false,
    write_no_response: bool = false,
    notify: bool = false,
    indicate: bool = false,
    encrypt_read: bool = false,
    encrypt_write: bool = false,
    encrypt_notify: bool = false,
    broadcast: bool = false,
};

/// Host-local evidence for one live Device1 object. Do not expose raw
/// addresses or derive lasting identities from object paths or generations.
pub const DeviceIdentity = struct {
    address: [17]u8,
    address_type: h.BleAddressType,
    paired: bool,
    bonded: bool,
    generation: u64,

    pub fn stable(self: DeviceIdentity) bool {
        return self.address_type == .public or (self.address_type == .random and self.bonded and self.paired);
    }
};

const DeviceRecord = struct {
    path: []u8,
    adapter_id: []u8,
    address: [17]u8,
    address_type: h.BleAddressType = .unknown,
    generation: u64 = 0,
    name: ?[]u8 = null,
    uuids: std.ArrayListUnmanaged([16]u8) = .empty,
    manufacturer: std.ArrayListUnmanaged(OwnedManufacturer) = .empty,
    service_data: std.ArrayListUnmanaged(OwnedServiceData) = .empty,
    rssi: ?i8 = null,
    last_seen_mono_ms: u64 = 0,
    connected: bool = false,
    paired: bool = false,
    bonded: bool = false,
    trusted: bool = false,
    services_resolved: bool = false,
    has_emitted: bool = false,

    // Vendor-ID bindings require an exact payload, not a substring of a
    // measurement. Pin the company as well; ambiguous advertisements fail closed.
    fn vendorCompany(self: *const DeviceRecord, id: []const u8) ?u16 {
        var company: ?u16 = null;
        for (self.manufacturer.items) |*record| {
            if (!std.mem.eql(u8, record.slice(), id)) continue;
            if (company != null) return null;
            company = record.company_id;
        }
        return company;
    }
};

const ServiceRecord = struct {
    path: []u8,
    device_path: []u8,
    uuid: [16]u8,
    primary: bool = false,
};

const CharacteristicRecord = struct {
    path: []u8,
    service_path: []u8,
    device_path: []u8,
    uuid: [16]u8,
    flags: CharFlags = .{},
    value: ?[]u8 = null,
};

const AdapterRecord = struct {
    path: []u8,
    id: []u8,
    selected: bool = false,
    powered: bool = true,
    blocked: bool = false,
    discovering: bool = false,
    scan_started_by_us: bool = false,
    discovery_filter_set: bool = false,
    state: AdapterState = .ready,
    reason: DisabledReason = .none,
    active_scan_used: bool = false,
    next_retry_mono_ms: u64 = 0,
    retry_backoff_ms: u64 = 0,
};

const SelectedAdapter = struct {
    id: []u8,
    last_status_valid: bool = false,
    last_state: AdapterState = .absent,
    last_reason: DisabledReason = .none,
    last_active_scan_used: bool = false,
    last_started_by_us: bool = false,
};

const Subscription = struct {
    service_uuid: [16]u8,
    characteristic_uuid: [16]u8,
    char_path: ?[]u8 = null,
    active: bool = false,
    generation: u32 = 0,
};

const CharRef = struct {
    service_uuid: [16]u8,
    characteristic_uuid: [16]u8,
};

const WriteCacheEntry = struct {
    command_id: [16]u8,
    service_uuid: [16]u8,
    characteristic_uuid: [16]u8,
    delivery: h.Delivery,
    value: []u8,

    fn deinit(self: *WriteCacheEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.value);
    }
};

const OwnedIdentity = union(enum) {
    vendor_id: struct { id: []u8, company: u16 },
    bluez_bonded: void,
    verified_device: void,
    local_reconciliation: void,

    fn deinit(self: *OwnedIdentity, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .vendor_id => |vendor| allocator.free(vendor.id),
            else => {},
        }
    }

    fn kind(self: OwnedIdentity) IdentityKind {
        return switch (self) {
            .vendor_id => .vendor_id,
            .bluez_bonded => .bluez_bonded,
            .verified_device => .verified_device,
            .local_reconciliation => .local_reconciliation,
        };
    }
};

const Enrollment = struct {
    id: []u8,
    integration_id: []u8,
    external_device: []u8,
    driver_index: usize,
    identity: OwnedIdentity,
    verified: bool,
    security: SecurityRequirements,
    pair_if_required: bool = false,
    writes_enabled: bool,
    auto_reconnect: bool,
    bound_address: [17]u8,
    bound_address_type: h.BleAddressType,
    device_path: []u8,
    adapter_id: []u8,
    rotation_pending: bool = false,
    state: EndpointState = .disconnected,
    reason: EndpointReason = .none,
    generation: u32 = 0,
    connect_deadline_mono_ms: u64 = 0,
    next_retry_mono_ms: u64 = 0,
    backoff_ms: u64 = 0,
    was_connected: bool = false,
    subscriptions: std.ArrayListUnmanaged(Subscription) = .empty,
    known_reads: std.ArrayListUnmanaged(CharRef) = .empty,
    write_cache: std.ArrayListUnmanaged(WriteCacheEntry) = .empty,

    fn matchesBinding(self: *const Enrollment, device: *const DeviceRecord) bool {
        if (self.bound_address_type != device.address_type or !std.mem.eql(u8, &self.bound_address, &device.address)) return false;
        return switch (self.identity) {
            .vendor_id => |vendor| device.vendorCompany(vendor.id) == vendor.company,
            .bluez_bonded => device.paired and (device.address_type == .public or device.bonded),
            // Owner verification is scoped to the original object. It cannot
            // transfer to another adapter or undo an explicit device removal.
            .verified_device, .local_reconciliation => !self.rotation_pending and
                std.mem.eql(u8, self.adapter_id, device.adapter_id) and std.mem.eql(u8, self.device_path, device.path),
        };
    }

    fn isBoundTo(self: *const Enrollment, device: *const DeviceRecord) bool {
        return !self.rotation_pending and std.mem.eql(u8, self.device_path, device.path) and self.matchesBinding(device);
    }

    fn deinit(self: *Enrollment, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.integration_id);
        allocator.free(self.external_device);
        self.identity.deinit(allocator);
        allocator.free(self.device_path);
        allocator.free(self.adapter_id);
        for (self.subscriptions.items) |*subscription| {
            if (subscription.char_path) |path| allocator.free(path);
        }
        self.subscriptions.deinit(allocator);
        self.known_reads.deinit(allocator);
        for (self.write_cache.items) |*entry| entry.deinit(allocator);
        self.write_cache.deinit(allocator);
    }
};

const OwnedScanSettings = struct {
    transport: []u8,
    duplicate_data: bool,
    discoverable: bool,
    rssi: ?i16,
    pathloss: ?u16,
    pattern: ?[]u8,
    uuids: std.ArrayListUnmanaged([]u8) = .empty,
    passive_only: bool,

    fn deinit(self: *OwnedScanSettings, allocator: std.mem.Allocator) void {
        allocator.free(self.transport);
        if (self.pattern) |pattern| allocator.free(pattern);
        for (self.uuids.items) |uuid| allocator.free(uuid);
        self.uuids.deinit(allocator);
    }
};

// ---------------------------------------------------------------------------
// Callback queue
// ---------------------------------------------------------------------------

const QueuedReport = struct {
    owned: OwnedReportPayload,
    matched_indices: []usize,
    selected_index: ?usize,
    selection_required: bool,
    device_key: []u8,
    endpoint: ?[]u8,
    integration_id: ?[]u8,
    external_device: ?[]u8,
    verified: bool,
    weight: usize,

    fn deinit(self: *QueuedReport, allocator: std.mem.Allocator) void {
        self.owned.deinit(allocator);
        if (self.matched_indices.len != 0) allocator.free(self.matched_indices);
        if (self.device_key.len != 0) allocator.free(self.device_key);
        if (self.endpoint) |endpoint| allocator.free(endpoint);
        if (self.integration_id) |id| allocator.free(id);
        if (self.external_device) |external| allocator.free(external);
    }
};

const OwnedReportPayload = struct {
    address: [17]u8,
    address_type: h.BleAddressType,
    name: ?[]u8 = null,
    uuids: [] [16]u8 = &.{},
    manufacturer: []OwnedManufacturer = &.{},
    service_data: []OwnedServiceData = &.{},
    rssi: ?i8 = null,
    last_seen_mono_ms: u64 = 0,

    fn deinit(self: *OwnedReportPayload, allocator: std.mem.Allocator) void {
        if (self.name) |name| allocator.free(name);
        if (self.uuids.len != 0) allocator.free(self.uuids);
        if (self.manufacturer.len != 0) allocator.free(self.manufacturer);
        if (self.service_data.len != 0) allocator.free(self.service_data);
    }
};

const QueuedGatt = struct {
    endpoint: []u8,
    integration_id: []u8,
    external_device: []u8,
    driver_index: usize,
    generation: u32,
    service_uuid: [16]u8,
    characteristic_uuid: [16]u8,
    value: []u8,
    receipt_mono_ms: u64,
    verified: bool,
    fresh: bool,
    weight: usize,

    fn deinit(self: *QueuedGatt, allocator: std.mem.Allocator) void {
        allocator.free(self.endpoint);
        allocator.free(self.integration_id);
        allocator.free(self.external_device);
        allocator.free(self.value);
    }
};

const QueuedCallback = union(enum) {
    report: QueuedReport,
    gatt: QueuedGatt,

    fn weight(self: QueuedCallback) usize {
        return switch (self) {
            .report => |report| report.weight,
            .gatt => |gatt| gatt.weight,
        };
    }

    fn deinit(self: *QueuedCallback, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .report => |*report| report.deinit(allocator),
            .gatt => |*gatt| gatt.deinit(allocator),
        }
    }
};

// ---------------------------------------------------------------------------
// Host
// ---------------------------------------------------------------------------

pub const Host = struct {
    allocator: std.mem.Allocator,
    config: Config,
    scan: OwnedScanSettings,
    index: Index,
    bus: dbus.Bus,
    hooks: Hooks,
    selected: std.ArrayListUnmanaged(SelectedAdapter) = .empty,
    adapters: std.ArrayListUnmanaged(AdapterRecord) = .empty,
    devices: std.ArrayListUnmanaged(DeviceRecord) = .empty,
    services: std.ArrayListUnmanaged(ServiceRecord) = .empty,
    characteristics: std.ArrayListUnmanaged(CharacteristicRecord) = .empty,
    enrollments: std.ArrayListUnmanaged(Enrollment) = .empty,
    callbacks: std.ArrayListUnmanaged(QueuedCallback) = .empty,
    callback_bytes: usize = 0,
    stats: Stats = .{},

    running: bool = false,
    scan_enabled: bool = false,
    session_connected: bool = false,
    bus_failure_reason: DisabledReason = .bus_disconnected,
    bluez_available: bool = false,
    bluez_owner: ?[]u8 = null,
    next_bus_retry_mono_ms: u64 = 0,
    bus_retry_backoff_ms: u64 = 0,
    next_bluez_retry_mono_ms: u64 = 0,
    bluez_retry_backoff_ms: u64 = 0,
    resync_needed: bool = false,
    reconnect_due: bool = false,
    adapters_dirty: bool = false,
    pending_finalize: bool = false,
    pending_owner_lost: bool = false,
    pending_owner_appeared: bool = false,
    in_resync: bool = false,
    last_tick_mono_ms: u64 = 0,

    serial: u32 = 1,
    device_generation: u64 = 0,
    frame_buf: []u8 = &.{},
    reply_buf: []u8 = &.{},
    gatt_buf: []u8 = &.{},
    scratch_writer: codec.BufWriter,

    pub fn init(allocator: std.mem.Allocator, config: Config, entries: []const BleIndexEntry, bus: dbus.Bus, hooks: Hooks) !Host {
        if (config.max_message_bytes == 0 or config.max_message_bytes > codec.max_message_bytes_default) return error.InvalidConfig;
        if (config.max_objects == 0 or config.max_objects > 4096) return error.InvalidConfig;
        if (config.max_devices == 0 or config.max_devices > 1024) return error.InvalidConfig;
        if (config.max_service_uuids == 0 or config.max_service_uuids > max_service_uuids_compile) return error.InvalidConfig;
        if (config.max_manufacturer_records == 0 or config.max_manufacturer_records > max_manufacturer_records_compile) return error.InvalidConfig;
        if (config.max_manufacturer_data == 0 or config.max_manufacturer_data > max_manufacturer_data_compile) return error.InvalidConfig;
        if (config.max_service_data_entries == 0 or config.max_service_data_entries > max_service_data_entries_compile) return error.InvalidConfig;
        if (config.max_service_data_bytes == 0 or config.max_service_data_bytes > max_service_data_bytes_compile) return error.InvalidConfig;
        if (config.max_name_bytes == 0 or config.max_name_bytes > max_name_bytes_compile) return error.InvalidConfig;
        if (config.max_gatt_value_bytes == 0 or config.max_gatt_value_bytes > max_gatt_value_bytes_compile) return error.InvalidConfig;
        if (config.max_write_bytes == 0 or config.max_write_bytes > max_write_bytes_compile) return error.InvalidConfig;
        if (config.max_callback_queue == 0 or config.max_callback_bytes == 0) return error.InvalidConfig;
        if (config.max_connections == 0 or config.max_retained_writes == 0 or config.max_retained_writes > max_write_cache_compile) return error.InvalidConfig;
        if (config.call_timeout_ms == 0 or config.connect_timeout_ms == 0) return error.InvalidConfig;
        if (config.reconnect_base_ms == 0 or config.retry_base_ms == 0) return error.InvalidConfig;
        if (config.scan.transport.len == 0 or config.scan.transport.len > 16) return error.InvalidConfig;
        if (config.scan.pattern) |pattern| {
            if (pattern.len > 64) return error.InvalidConfig;
        }
        if (config.scan.uuids.len > 16) return error.InvalidConfig;

        var scan = OwnedScanSettings{
            .transport = try allocator.dupe(u8, config.scan.transport),
            .duplicate_data = config.scan.duplicate_data,
            .discoverable = config.scan.discoverable,
            .rssi = config.scan.rssi,
            .pathloss = config.scan.pathloss,
            .pattern = null,
            .passive_only = config.scan.passive_only,
        };
        errdefer scan.deinit(allocator);
        if (config.scan.pattern) |pattern| scan.pattern = try allocator.dupe(u8, pattern);
        for (config.scan.uuids) |uuid| {
            if (codec.parseUuid(uuid) == null) return error.InvalidConfig;
            try scan.uuids.append(allocator, try allocator.dupe(u8, uuid));
        }

        var index = try Index.init(allocator, entries);
        errdefer index.deinit();

        var selected: std.ArrayListUnmanaged(SelectedAdapter) = .empty;
        errdefer {
            for (selected.items) |item| allocator.free(item.id);
            selected.deinit(allocator);
        }
        for (config.selected_adapters) |id_text| {
            const normalized = try normalizeAdapterId(allocator, id_text);
            var duplicate = false;
            for (selected.items) |item| {
                if (std.mem.eql(u8, item.id, normalized)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) {
                allocator.free(normalized);
                continue;
            }
            try selected.append(allocator, .{ .id = normalized });
        }

        const frame_buf = try allocator.alloc(u8, config.max_message_bytes);
        errdefer allocator.free(frame_buf);
        const reply_buf = try allocator.alloc(u8, config.max_message_bytes);
        errdefer allocator.free(reply_buf);
        const gatt_buf = try allocator.alloc(u8, config.max_gatt_value_bytes);
        errdefer allocator.free(gatt_buf);

        return .{
            .allocator = allocator,
            .config = config,
            .scan = scan,
            .index = index,
            .bus = bus,
            .hooks = hooks,
            .selected = selected,
            .frame_buf = frame_buf,
            .reply_buf = reply_buf,
            .gatt_buf = gatt_buf,
            .scratch_writer = codec.BufWriter.init(allocator, config.max_message_bytes),
        };
    }

    pub fn deinit(self: *Host) void {
        if (self.session_connected) {
            self.releaseAllSessions();
        }
        self.clearObjectMaps();
        self.deinitArrayLists();
        self.allocator.free(self.frame_buf);
        if (self.reply_buf.len != 0) self.allocator.free(self.reply_buf);
        if (self.gatt_buf.len != 0) self.allocator.free(self.gatt_buf);
        self.scratch_writer.deinit();
        self.index.deinit();
        self.scan.deinit(self.allocator);
        if (self.bluez_owner) |owner| self.allocator.free(owner);
        self.bluez_owner = null;
    }

    fn deinitArrayLists(self: *Host) void {
        for (self.callbacks.items) |*callback| callback.deinit(self.allocator);
        self.callbacks.deinit(self.allocator);
        self.callbacks = .empty;
        self.callback_bytes = 0;

        for (self.enrollments.items) |*enrollment| enrollment.deinit(self.allocator);
        self.enrollments.deinit(self.allocator);
        self.enrollments = .empty;

        for (self.adapters.items) |*adapter| {
            self.allocator.free(adapter.path);
            self.allocator.free(adapter.id);
        }
        self.adapters.deinit(self.allocator);
        self.adapters = .empty;

        for (self.selected.items) |item| self.allocator.free(item.id);
        self.selected.deinit(self.allocator);
        self.selected = .empty;
    }

    fn clearObjectMaps(self: *Host) void {
        for (self.devices.items) |*device| {
            self.allocator.free(device.path);
            self.allocator.free(device.adapter_id);
            if (device.name) |name| self.allocator.free(name);
            device.uuids.deinit(self.allocator);
            device.manufacturer.deinit(self.allocator);
            device.service_data.deinit(self.allocator);
        }
        self.devices.deinit(self.allocator);
        self.devices = .empty;
        for (self.services.items) |*service| {
            self.allocator.free(service.path);
            self.allocator.free(service.device_path);
        }
        self.services.deinit(self.allocator);
        self.services = .empty;
        for (self.characteristics.items) |*characteristic| {
            self.allocator.free(characteristic.path);
            self.allocator.free(characteristic.service_path);
            self.allocator.free(characteristic.device_path);
            if (characteristic.value) |value| self.allocator.free(value);
        }
        self.characteristics.deinit(self.allocator);
        self.characteristics = .empty;
        for (self.adapters.items) |*adapter| {
            self.allocator.free(adapter.path);
            self.allocator.free(adapter.id);
        }
        self.adapters.deinit(self.allocator);
        self.adapters = .empty;
    }

    pub fn start(self: *Host, now_mono_ms: u64) void {
        if (self.running) return;
        self.running = true;
        self.scan_enabled = self.config.scan_on_start;
        self.last_tick_mono_ms = now_mono_ms;
        self.reconnect_due = true;
        self.next_bus_retry_mono_ms = now_mono_ms;
    }

    pub fn startScan(self: *Host, now_mono_ms: u64) void {
        self.scan_enabled = true;
        self.adapters_dirty = true;
        self.last_tick_mono_ms = now_mono_ms;
    }

    pub fn stopScan(self: *Host, now_mono_ms: u64) void {
        self.scan_enabled = false;
        self.last_tick_mono_ms = now_mono_ms;
        if (self.session_connected and self.bluez_available) {
            self.stopOurSessionsBestEffort();
        }
        for (self.adapters.items) |*adapter| {
            if (!adapter.selected) continue;
            adapter.scan_started_by_us = false;
            adapter.discovery_filter_set = false;
            adapter.active_scan_used = false;
            if (adapter.state == .scanning) {
                adapter.state = .ready;
                adapter.reason = .none;
            }
            self.emitAdapterStatusDedup(adapter);
        }
    }

    /// Update owner scan settings at runtime. The next tick reapplies the
    /// discovery filter on selected adapters.
    pub fn setScanSettings(self: *Host, settings: ScanSettings, now_mono_ms: u64) !void {
        if (settings.transport.len == 0 or settings.transport.len > 16) return error.InvalidConfig;
        if (settings.pattern) |pattern| {
            if (pattern.len > 64) return error.InvalidConfig;
        }
        if (settings.uuids.len > 16) return error.InvalidConfig;
        var replacement = OwnedScanSettings{
            .transport = try self.allocator.dupe(u8, settings.transport),
            .duplicate_data = settings.duplicate_data,
            .discoverable = settings.discoverable,
            .rssi = settings.rssi,
            .pathloss = settings.pathloss,
            .pattern = null,
            .passive_only = settings.passive_only,
        };
        errdefer replacement.deinit(self.allocator);
        if (settings.pattern) |pattern| {
            replacement.pattern = try self.allocator.dupe(u8, pattern);
        }
        for (settings.uuids) |uuid| {
            if (codec.parseUuid(uuid) == null) return error.InvalidConfig;
            try replacement.uuids.append(self.allocator, try self.allocator.dupe(u8, uuid));
        }
        self.scan.deinit(self.allocator);
        self.scan = replacement;
        for (self.adapters.items) |*adapter| {
            if (!adapter.selected) continue;
            adapter.discovery_filter_set = false;
        }
        self.adapters_dirty = true;
        self.last_tick_mono_ms = now_mono_ms;
    }

    pub fn nowMs(self: *const Host, fallback_now: u64) u64 {
        if (self.config.clock) |clock| return clock.mono_ms;
        return if (fallback_now != 0) fallback_now else self.last_tick_mono_ms;
    }

    pub fn statsSnapshot(self: *const Host) Stats {
        return self.stats;
    }

    pub fn bleService(self: *Host) h.BleService {
        return .{
            .ptr = self,
            .read_fn = serviceReadHook,
            .subscribe_fn = serviceSubscribeHook,
            .unsubscribe_fn = serviceUnsubscribeHook,
            .write_fn = serviceWriteHook,
        };
    }

    fn serviceReadHook(ptr: *anyopaque, endpoint: h.BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8, out: *h.GattValue) h.DriverError!void {
        const self: *Host = @ptrCast(@alignCast(ptr));
        return self.readGatt(endpoint, service_uuid, characteristic_uuid, out);
    }

    fn serviceSubscribeHook(ptr: *anyopaque, endpoint: h.BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8) h.DriverError!void {
        const self: *Host = @ptrCast(@alignCast(ptr));
        return self.subscribeGatt(endpoint, service_uuid, characteristic_uuid);
    }

    fn serviceUnsubscribeHook(ptr: *anyopaque, endpoint: h.BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8) h.DriverError!void {
        const self: *Host = @ptrCast(@alignCast(ptr));
        return self.unsubscribeGatt(endpoint, service_uuid, characteristic_uuid);
    }

    fn serviceWriteHook(ptr: *anyopaque, request: h.BleWrite) h.DriverError!h.Delivery {
        const self: *Host = @ptrCast(@alignCast(ptr));
        return self.writeGatt(request);
    }

    // -----------------------------------------------------------------------
    // Public status queries
    // -----------------------------------------------------------------------

    pub fn adapterStatus(self: *const Host, adapter_id: []const u8) ?AdapterStatus {
        const selected_id = normalizeSelectedLookup(adapter_id) orelse return null;
        var is_selected = false;
        for (self.selected.items) |item| {
            if (std.mem.eql(u8, item.id, selected_id)) {
                is_selected = true;
                break;
            }
        }
        if (!is_selected) return null;
        for (self.adapters.items) |adapter| {
            if (std.mem.eql(u8, adapter.id, selected_id)) {
                return .{
                    .adapter_id = adapter.id,
                    .state = adapter.state,
                    .reason = adapter.reason,
                    .active_scan_used = adapter.active_scan_used,
                    .scan_started_by_us = adapter.scan_started_by_us,
                    .powered = adapter.powered,
                    .blocked = adapter.blocked,
                    .last_retry_mono_ms = adapter.next_retry_mono_ms,
                };
            }
        }
        return .{
            .adapter_id = selected_id,
            .state = .absent,
            .reason = if (!self.session_connected) self.bus_failure_reason else if (!self.bluez_available) .bluez_unavailable else .adapter_absent,
        };
    }

    pub fn isBluezAvailable(self: *const Host) bool {
        return self.session_connected and self.bluez_available;
    }

    pub const BleStatus = struct {
        enabled: bool,
        scanning: bool,
        active_scan_used: bool,
        selected_adapters: usize,
        reason: DisabledReason,
    };

    pub fn bleStatus(self: *const Host) BleStatus {
        if (self.selected.items.len == 0) {
            return .{
                .enabled = false,
                .scanning = false,
                .active_scan_used = false,
                .selected_adapters = 0,
                .reason = .no_adapter_selected,
            };
        }
        if (!self.session_connected) {
            return .{
                .enabled = false,
                .scanning = false,
                .active_scan_used = false,
                .selected_adapters = self.selected.items.len,
                .reason = self.bus_failure_reason,
            };
        }
        if (!self.bluez_available) {
            return .{
                .enabled = false,
                .scanning = false,
                .active_scan_used = false,
                .selected_adapters = self.selected.items.len,
                .reason = .bluez_unavailable,
            };
        }
        var scanning = false;
        var active_scan_used = false;
        var enabled_any = false;
        var last_reason: DisabledReason = .adapter_absent;
        for (self.selected.items) |item| {
            for (self.adapters.items) |adapter| {
                if (!std.mem.eql(u8, adapter.id, item.id)) continue;
                if (adapter.state == .scanning) {
                    scanning = true;
                    enabled_any = true;
                } else if (adapter.state == .ready) {
                    enabled_any = true;
                } else {
                    last_reason = adapter.reason;
                }
                if (adapter.active_scan_used) active_scan_used = true;
                break;
            } else {
                last_reason = .adapter_absent;
            }
        }
        return .{
            .enabled = enabled_any,
            .scanning = scanning,
            .active_scan_used = active_scan_used,
            .selected_adapters = self.selected.items.len,
            .reason = if (enabled_any) .none else last_reason,
        };
    }

    pub fn trackedDeviceCount(self: *const Host) usize {
        return self.devices.items.len;
    }

    pub fn trackedEnrollmentCount(self: *const Host) usize {
        return self.enrollments.items.len;
    }

    pub fn isScanActive(self: *const Host) bool {
        for (self.adapters.items) |adapter| {
            if (adapter.selected and adapter.scan_started_by_us) return true;
        }
        return false;
    }

    pub fn deviceIdentity(self: *const Host, path: []const u8) ?DeviceIdentity {
        const device = self.findDeviceConst(path) orelse return null;
        return .{
            .address = device.address,
            .address_type = device.address_type,
            .paired = device.paired,
            .bonded = device.bonded,
            .generation = device.generation,
        };
    }

    pub fn hasBinding(self: *Host, path: []const u8) bool {
        const device = self.findDeviceConst(path) orelse return false;
        for (self.enrollments.items) |*enrollment| {
            if (enrollment.rotation_pending) continue;
            if (enrollment.isBoundTo(device)) return true;
            if (device.address_type != .public and !(device.paired and device.bonded)) continue;
            if (enrollment.bound_address_type == device.address_type and
                std.mem.eql(u8, &enrollment.bound_address, &device.address)) return true;
        }
        return false;
    }

    /// Only after an explicit request to bond the selected, still-live
    /// peripheral. Do not treat a successful method reply alone as a bond.
    pub fn bondForIdentity(self: *Host, path: []const u8, generation: u64, now: u64) h.DriverError!DeviceIdentity {
        const device = self.findDevice(path) orelse return error.Offline;
        if (!self.isSelectedAdapterId(device.adapter_id) or self.hasBinding(path) or
            device.address_type != .random or device.generation != generation) return error.Unauthorized;
        _ = try self.pairDevice(device, now);
        const identity = self.deviceIdentity(path) orelse return error.Offline;
        if (!identity.stable() or identity.generation != generation or self.hasBinding(path)) return error.Unauthorized;
        return identity;
    }

    pub fn enrollmentView(self: *const Host, endpoint: []const u8) ?EnrollmentView {
        const record = self.findEnrollmentConst(endpoint) orelse return null;
        return .{
            .endpoint = record.id,
            .integration_id = record.integration_id,
            .external_device = record.external_device,
            .driver_index = record.driver_index,
            .verified = record.verified and !record.rotation_pending,
            .identity_kind = record.identity.kind(),
            .state = record.state,
            .stale = record.state == .stale or record.state == .backoff,
            .writes_enabled = record.writes_enabled,
            .rotation_pending = record.rotation_pending,
            .connect_deadline_mono_ms = record.connect_deadline_mono_ms,
        };
    }

    pub fn canTriggerSecurityAction(self: *const Host, endpoint: []const u8) bool {
        const record = self.findEnrollmentConst(endpoint) orelse return false;
        if (!record.verified or record.state != .connected or !self.adapterReadyFor(record)) return false;
        const device = self.findDeviceConst(record.device_path) orelse return false;
        return device.connected and device.services_resolved and self.securityAllows(record, device, null, false);
    }

    pub fn deviceLastSeen(self: *const Host, endpoint_or_device: []const u8) ?u64 {
        if (self.findEnrollmentConst(endpoint_or_device)) |enrollment| {
            const device = self.findDeviceConst(enrollment.device_path) orelse return null;
            return if (enrollment.isBoundTo(device)) device.last_seen_mono_ms else null;
        }
        if (self.findDeviceConst(endpoint_or_device)) |device| return device.last_seen_mono_ms;
        return null;
    }

    // -----------------------------------------------------------------------
    // tick / bus lifecycle
    // -----------------------------------------------------------------------

    pub fn tick(self: *Host, now_mono_ms: u64) void {
        self.last_tick_mono_ms = now_mono_ms;
        if (!self.running) return;
        if (!self.session_connected) {
            if (now_mono_ms >= self.next_bus_retry_mono_ms) self.attemptBusConnect(now_mono_ms);
        }
        if (self.session_connected) {
            self.drainBusEvents(now_mono_ms, self.config.max_events_per_tick);
            if (self.session_connected) {
                self.processControlWork(now_mono_ms);
            }
            if (self.session_connected) {
                self.runAdapterTimers(now_mono_ms);
                self.runEndpointTimers(now_mono_ms);
                self.checkConnectingTimeouts(now_mono_ms);
                if (self.pending_finalize) {
                    self.pending_finalize = false;
                    self.processPendingEndpoints(now_mono_ms);
                }
            }
        }
    }

    fn attemptBusConnect(self: *Host, now_mono_ms: u64) void {
        self.bus.connect(self.config.connect_timeout_ms) catch |err| {
            self.session_connected = false;
            self.bluez_available = false;
            self.stats.bus_disconnects += 1;
            self.scheduleBusRetry(now_mono_ms);
            self.bus_failure_reason = if (err == error.Unauthorized) .unauthorized else .bus_disconnected;
            self.emitAllAdapterStatuses(if (err == error.Unauthorized) .unauthorized else .absent, self.bus_failure_reason);
            return;
        };
        self.session_connected = true;
        self.stats.bus_connects += 1;
        self.bus_failure_reason = .bus_disconnected;
        self.bluez_available = false;
        self.resync_needed = false;
        self.clearObjectMaps();
        self.hello() catch |err| {
            self.handshakeFailed(err, now_mono_ms);
            return;
        };
        self.addMatchRules() catch |err| {
            self.handshakeFailed(err, now_mono_ms);
            return;
        };
        self.bus_retry_backoff_ms = 0;
        self.resyncObjects(now_mono_ms);
    }

    fn handshakeFailed(self: *Host, err: h.DriverError, now_mono_ms: u64) void {
        // Hello can only be sent once per connection. Never reuse a session
        // with an unknown Hello outcome or a partial set of match rules.
        self.logWarn("D-Bus handshake failed: {s}", .{@errorName(err)});
        self.bus.reset();
        self.handleBusDisconnected(now_mono_ms);
        if (err == error.Unauthorized) {
            self.bus_failure_reason = .unauthorized;
            self.emitAllAdapterStatuses(.unauthorized, .unauthorized);
        }
    }

    fn scheduleBusRetry(self: *Host, now_mono_ms: u64) void {
        if (self.bus_retry_backoff_ms == 0) {
            self.bus_retry_backoff_ms = self.config.retry_base_ms;
        } else {
            self.bus_retry_backoff_ms = @min(self.bus_retry_backoff_ms *| 2, self.config.max_retry_backoff_ms);
        }
        self.next_bus_retry_mono_ms = now_mono_ms +| self.bus_retry_backoff_ms;
    }

    fn scheduleBluezRetry(self: *Host, now_mono_ms: u64) void {
        if (self.bluez_retry_backoff_ms == 0) {
            self.bluez_retry_backoff_ms = self.config.retry_base_ms;
        } else {
            self.bluez_retry_backoff_ms = @min(self.bluez_retry_backoff_ms *| 2, self.config.max_retry_backoff_ms);
        }
        self.next_bluez_retry_mono_ms = now_mono_ms +| self.bluez_retry_backoff_ms;
    }

    fn handleBusDisconnected(self: *Host, now_mono_ms: u64) void {
        if (!self.session_connected) return;
        self.session_connected = false;
        self.bluez_available = false;
        self.stats.bus_disconnects += 1;
        self.markBlueZLost(now_mono_ms, .bus_disconnected);
        self.scheduleBusRetry(now_mono_ms);
    }

    pub fn drainCallbacks(self: *Host) usize {
        var dispatched: usize = 0;
        const max_dispatch = @max(self.config.max_callback_queue * 2, 1);
        while (self.callbacks.items.len != 0 and dispatched < max_dispatch) {
            var callback = self.callbacks.orderedRemove(0);
            self.callback_bytes -|= callback.weight();
            defer callback.deinit(self.allocator);
            switch (callback) {
                .report => |*queued| {
                    if (queued.endpoint) |endpoint| {
                        const bound = self.findEnrollmentConst(endpoint) orelse continue;
                        const device = self.findDeviceConst(queued.device_key) orelse continue;
                        if (!bound.isBoundTo(device)) continue;
                    }
                    var matches_buf: [max_matches_stack]MatchedDriver = undefined;
                    const match_count = @min(queued.matched_indices.len, matches_buf.len);
                    for (queued.matched_indices[0..match_count], 0..) |entry_index, index| {
                        const entry = self.index.entries[entry_index];
                        matches_buf[index] = .{
                            .driver_id = entry.driver_id,
                            .driver_index = entry.driver_index,
                            .selected = if (queued.selected_index) |selected| selected == entry_index else match_count == 1,
                        };
                    }
                    var selected: ?MatchedDriver = null;
                    if (match_count == 1) selected = matches_buf[0];
                    if (queued.selected_index) |selected_index| {
                        if (selected_index < self.index.entries.len) {
                            const entry = self.index.entries[selected_index];
                            selected = .{ .driver_id = entry.driver_id, .driver_index = entry.driver_index, .selected = true };
                        }
                    }
                    var mfr_views: [max_manufacturer_records_compile]h.BleManufacturerRecord = undefined;
                    for (queued.owned.manufacturer, 0..) |*record, index| {
                        mfr_views[index] = .{ .company_id = record.company_id, .data = record.slice() };
                    }
                    var sd_views: [max_service_data_entries_compile]h.BleServiceData = undefined;
                    for (queued.owned.service_data, 0..) |*record, index| {
                        sd_views[index] = .{ .uuid = record.uuid, .data = record.slice() };
                    }
                    const report_view = h.BleReport{
                        .address = queued.owned.address[0..],
                        .address_type = queued.owned.address_type,
                        .name = queued.owned.name,
                        .service_uuids = queued.owned.uuids,
                        .manufacturer_records = mfr_views[0..queued.owned.manufacturer.len],
                        .service_data = sd_views[0..queued.owned.service_data.len],
                        .rssi = queued.owned.rssi,
                        .last_seen_mono_ms = queued.owned.last_seen_mono_ms,
                    };
                    const delivery = ReportDelivery{
                        .report = report_view,
                        .meta = .{
                            .device_key = queued.device_key,
                            .endpoint = queued.endpoint,
                            .external_device = queued.external_device,
                            .verified = queued.verified,
                            .unverified_sensor = !queued.verified,
                            .raw_address_sensitive = true,
                            .last_seen_mono_ms = queued.owned.last_seen_mono_ms,
                        },
                        .matches = matches_buf[0..match_count],
                        .selected = selected,
                        .selection_required = queued.selection_required,
                        .endpoint = queued.endpoint,
                        .integration_id = queued.integration_id,
                        .external_device = queued.external_device,
                        .changed = true,
                    };
                    if (self.hooks.on_report) |hook| {
                        _ = hook(self.hooks.context, delivery) catch |err| {
                            self.stats.callback_errors += 1;
                            self.logWarn("BLE report callback failed: {s}", .{@errorName(err)});
                        };
                    }
                    dispatched += 1;
                },
                .gatt => |*queued| {
                    if (!self.deliveryAllowed(queued)) {
                        self.stats.stale_notifications_dropped += 1;
                        continue;
                    }
                    const delivery = GattDelivery{
                        .endpoint = queued.endpoint,
                        .integration_id = queued.integration_id,
                        .driver_index = queued.driver_index,
                        .external_device = queued.external_device,
                        .value = .{
                            .service_uuid = queued.service_uuid,
                            .characteristic_uuid = queued.characteristic_uuid,
                            .locator = queued.endpoint,
                            .value = queued.value,
                            .receipt_mono_ms = queued.receipt_mono_ms,
                        },
                        .verified = queued.verified,
                        .unverified_sensor = !queued.verified,
                        .fresh = queued.fresh,
                    };
                    if (self.hooks.on_gatt_value) |hook| {
                        _ = hook(self.hooks.context, delivery) catch |err| {
                            self.stats.callback_errors += 1;
                            self.logWarn("BLE GATT callback failed: {s}", .{@errorName(err)});
                        };
                    }
                    dispatched += 1;
                },
            }
        }
        return dispatched;
    }

    fn deliveryAllowed(self: *Host, queued: *const QueuedGatt) bool {
        const binding = self.findEnrollmentConst(queued.endpoint) orelse return false;
        if (binding.state != .connected or binding.generation != queued.generation or !self.adapterReadyFor(binding)) return false;
        const device = self.findDeviceConst(binding.device_path) orelse return false;
        if (!device.connected or !device.services_resolved) return false;
        const characteristic = self.resolveCharacteristic(binding.device_path, queued.service_uuid, queued.characteristic_uuid) orelse return false;
        if (!self.securityAllows(binding, device, characteristic, false)) return false;
        if (queued.fresh) return characteristic.flags.read;
        if (!characteristic.flags.notify and !characteristic.flags.indicate) return false;
        for (binding.subscriptions.items) |subscription| {
            if (subscription.active and subscription.generation == binding.generation and
                std.mem.eql(u8, subscription.char_path orelse continue, characteristic.path)) return true;
        }
        return false;
    }

    fn logWarn(self: *Host, comptime format: []const u8, args: anytype) void {
        if (self.config.logger) |logger| logger.warn(format, args);
    }

    fn nextSerial(self: *Host) u32 {
        self.serial +%= 1;
        if (self.serial == 0) self.serial = 1;
        return self.serial;
    }

    // -----------------------------------------------------------------------
    // D-Bus calls
    // -----------------------------------------------------------------------

    const Reply = struct {
        message: ?codec.Message = null,
        error_name: []const u8 = "",
        error_message: []const u8 = "",
        transport_error: ?h.DriverError = null,
    };

    fn callMethod(self: *Host, destination: []const u8, path: []const u8, interface: []const u8, member: []const u8, signature: []const u8, body: []const u8, timeout_ms: u32) Reply {
        const serial = self.nextSerial();
        const call_bytes = codec.buildMethodCall(self.allocator, serial, destination, path, interface, member, signature, body) catch |err| {
            return .{ .transport_error = if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidResponse };
        };
        defer self.allocator.free(call_bytes);
        var reply_len: usize = 0;
        self.bus.call(call_bytes, self.reply_buf, &reply_len, timeout_ms) catch |err| {
            if (err == error.Offline or err == error.Transport) {
                self.handleBusDisconnected(self.last_tick_mono_ms);
            }
            return .{ .transport_error = err };
        };
        const message = codec.parseMessage(self.reply_buf[0..reply_len], self.config.max_message_bytes) catch {
            self.stats.malformed_messages += 1;
            return .{ .transport_error = error.InvalidResponse };
        };
        if (message.msg_type == .@"error") {
            const error_name = message.header.error_name orelse "org.freedesktop.DBus.Error.Failed";
            const error_message = codec.parseErrorString(message.body, 512) orelse "";
            return .{ .error_name = error_name, .error_message = error_message };
        }
        if (message.msg_type != .method_return) {
            return .{ .transport_error = error.InvalidResponse };
        }
        return .{ .message = message };
    }

    fn mapDbusError(reply: Reply) h.DriverError {
        if (reply.transport_error) |err| return err;
        const name = reply.error_name;
        if (name.len == 0) return error.InvalidResponse;
        if (containsIgnoreCase(name, "Blocked")) return error.Offline;
        if (nameIsUnauthorized(name)) return error.Unauthorized;
        if (std.mem.endsWith(u8, name, ".InProgress") or std.mem.endsWith(u8, name, ".AlreadyExists") or std.mem.endsWith(u8, name, ".Busy") or std.mem.endsWith(u8, name, ".AlreadyConnected")) return error.Busy;
        if (std.mem.endsWith(u8, name, ".Timeout") or std.mem.endsWith(u8, name, ".NoReply")) return error.Timeout;
        if (std.mem.endsWith(u8, name, ".NotSupported") or std.mem.endsWith(u8, name, ".InvalidArguments") or std.mem.endsWith(u8, name, ".InvalidValueLength")) return error.Unsupported;
        if (std.mem.endsWith(u8, name, ".DoesNotExist") or std.mem.endsWith(u8, name, ".UnknownObject") or std.mem.endsWith(u8, name, ".UnknownMethod") or std.mem.endsWith(u8, name, ".UnknownProperty")) return error.Offline;
        if (std.mem.endsWith(u8, name, ".ServiceUnknown") or std.mem.endsWith(u8, name, ".NameHasNoOwner")) return error.Offline;
        if (std.mem.endsWith(u8, name, ".NotReady") or std.mem.endsWith(u8, name, ".NotPowered") or std.mem.endsWith(u8, name, ".NotAvailable")) return error.Offline;
        if (std.mem.endsWith(u8, name, ".Failed") or std.mem.endsWith(u8, name, ".ConnectionAttemptFailed")) return error.Offline;
        return error.InvalidResponse;
    }

    fn nameIsUnauthorized(name: []const u8) bool {
        if (std.mem.endsWith(u8, name, ".NotPermitted") or std.mem.endsWith(u8, name, ".Unauthorized") or std.mem.endsWith(u8, name, ".AccessDenied")) return true;
        if (std.mem.endsWith(u8, name, ".AuthenticationFailed") or std.mem.endsWith(u8, name, ".AuthenticationRejected") or std.mem.endsWith(u8, name, ".AuthenticationTimeout") or std.mem.endsWith(u8, name, ".AuthenticationCanceled")) return true;
        return false;
    }

    fn nameIsBlocked(name: []const u8) bool {
        return std.mem.endsWith(u8, name, ".Blocked");
    }

    fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
        if (needle.len == 0) return true;
        if (haystack.len < needle.len) return false;
        var index: usize = 0;
        while (index + needle.len <= haystack.len) : (index += 1) {
            if (std.ascii.eqlIgnoreCase(haystack[index .. index + needle.len], needle)) return true;
        }
        return false;
    }

    fn hello(self: *Host) h.DriverError!void {
        const reply = self.callMethod("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", &.{}, self.config.call_timeout_ms);
        if (reply.transport_error) |err| return err;
        if (reply.error_name.len != 0) return mapDbusError(reply);
        const message = reply.message orelse return error.InvalidResponse;
        const unique = codec.parseMethodReturnString(message.body, 255) catch return error.InvalidResponse;
        if (unique.len < 2 or unique[0] != ':') return error.InvalidResponse;
    }

    fn addMatchRules(self: *Host) h.DriverError!void {
        const rules = [_][]const u8{
            "type='signal',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.bluez'",
            "type='signal',interface='org.freedesktop.DBus.ObjectManager',member='InterfacesAdded'",
            "type='signal',interface='org.freedesktop.DBus.ObjectManager',member='InterfacesRemoved'",
            "type='signal',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'",
        };
        for (rules) |rule| {
            self.scratch_writer.buf.clearRetainingCapacity();
            self.scratch_writer.writeString(rule) catch return error.OutOfMemory;
            const reply = self.callMethod("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", self.scratch_writer.items(), self.config.call_timeout_ms);
            if (reply.transport_error) |err| return err;
            if (reply.error_name.len != 0) return mapDbusError(reply);
        }
    }

    fn emitAllAdapterStatuses(self: *Host, state: AdapterState, reason: DisabledReason) void {
        for (self.selected.items) |item| {
            for (self.adapters.items) |*adapter| {
                if (std.mem.eql(u8, adapter.id, item.id)) {
                    adapter.state = state;
                    adapter.reason = reason;
                    self.emitAdapterStatus(adapter);
                    break;
                }
            } else {
                const status = AdapterStatus{
                    .adapter_id = item.id,
                    .state = state,
                    .reason = reason,
                };
                self.emitAdapterStatusValue(status);
            }
        }
    }

    fn emitAdapterStatus(self: *Host, adapter: *const AdapterRecord) void {
        self.emitAdapterStatusValue(.{
            .adapter_id = adapter.id,
            .state = adapter.state,
            .reason = adapter.reason,
            .active_scan_used = adapter.active_scan_used,
            .scan_started_by_us = adapter.scan_started_by_us,
            .powered = adapter.powered,
            .blocked = adapter.blocked,
            .last_retry_mono_ms = adapter.next_retry_mono_ms,
        });
    }

    fn emitAdapterStatusValue(self: *Host, status: AdapterStatus) void {
        if (self.hooks.on_adapter_status) |hook| hook(self.hooks.context, status);
    }

    fn emitEndpointStatus(self: *Host, enrollment: *const Enrollment) void {
        if (self.hooks.on_endpoint_status) |hook| {
            var active_subs: usize = 0;
            for (enrollment.subscriptions.items) |sub| {
                if (sub.active) active_subs += 1;
            }
            hook(self.hooks.context, .{
                .endpoint = enrollment.id,
                .integration_id = enrollment.integration_id,
                .external_device = enrollment.external_device,
                .driver_index = enrollment.driver_index,
                .state = enrollment.state,
                .reason = enrollment.reason,
                .verified = enrollment.verified and !enrollment.rotation_pending,
                .connected = enrollment.state == .connected,
                .next_retry_mono_ms = enrollment.next_retry_mono_ms,
                .subscriptions = active_subs,
            });
        }
    }

    // -----------------------------------------------------------------------
    // Lookup helpers
    // -----------------------------------------------------------------------

    fn findEnrollment(self: *Host, endpoint: []const u8) ?*Enrollment {
        for (self.enrollments.items) |*record| {
            if (std.mem.eql(u8, record.id, endpoint)) return record;
        }
        return null;
    }

    fn findEnrollmentConst(self: *const Host, endpoint: []const u8) ?*const Enrollment {
        for (self.enrollments.items) |*record| {
            if (std.mem.eql(u8, record.id, endpoint)) return record;
        }
        return null;
    }

    fn findDevice(self: *Host, device_path: []const u8) ?*DeviceRecord {
        for (self.devices.items) |*device| {
            if (std.mem.eql(u8, device.path, device_path)) return device;
        }
        return null;
    }

    fn findDeviceConst(self: *const Host, device_path: []const u8) ?*const DeviceRecord {
        for (self.devices.items) |*device| {
            if (std.mem.eql(u8, device.path, device_path)) return device;
        }
        return null;
    }

    fn findDeviceByAddress(self: *Host, adapter_id: []const u8, address: [17]u8) ?*DeviceRecord {
        for (self.devices.items) |*device| {
            if (!std.mem.eql(u8, device.adapter_id, adapter_id)) continue;
            if (std.mem.eql(u8, &device.address, &address)) return device;
        }
        return null;
    }

    fn findAdapter(self: *Host, path: []const u8) ?*AdapterRecord {
        for (self.adapters.items) |*adapter| {
            if (std.mem.eql(u8, adapter.path, path)) return adapter;
        }
        return null;
    }

    fn findAdapterById(self: *Host, id: []const u8) ?*AdapterRecord {
        for (self.adapters.items) |*adapter| {
            if (std.mem.eql(u8, adapter.id, id)) return adapter;
        }
        return null;
    }

    fn isSelectedAdapterId(self: *const Host, id: []const u8) bool {
        for (self.selected.items) |item| {
            if (std.mem.eql(u8, item.id, id)) return true;
        }
        return false;
    }

    fn findService(self: *Host, path: []const u8) ?*ServiceRecord {
        for (self.services.items) |*service| {
            if (std.mem.eql(u8, service.path, path)) return service;
        }
        return null;
    }

    fn findCharacteristic(self: *Host, path: []const u8) ?*CharacteristicRecord {
        for (self.characteristics.items) |*characteristic| {
            if (std.mem.eql(u8, characteristic.path, path)) return characteristic;
        }
        return null;
    }

    fn resolveCharacteristic(self: *Host, device_path: []const u8, service_uuid: [16]u8, characteristic_uuid: [16]u8) ?*CharacteristicRecord {
        var best: ?*CharacteristicRecord = null;
        for (self.characteristics.items) |*characteristic| {
            if (!std.mem.eql(u8, characteristic.device_path, device_path)) continue;
            if (!std.mem.eql(u8, &characteristic.uuid, &characteristic_uuid)) continue;
            const service = self.findService(characteristic.service_path) orelse continue;
            if (!std.mem.eql(u8, service.device_path, device_path)) continue;
            if (!std.mem.eql(u8, &service.uuid, &service_uuid)) continue;
            if (best == null or std.mem.order(u8, characteristic.path, best.?.path) == .lt) best = characteristic;
        }
        return best;
    }

    fn findBoundEnrollment(self: *Host, device: *const DeviceRecord) ?*Enrollment {
        for (self.enrollments.items) |*enrollment| {
            if (enrollment.isBoundTo(device)) return enrollment;
        }
        return null;
    }

    fn countConnections(self: *const Host, exclude: ?*const Enrollment) usize {
        var count: usize = 0;
        for (self.enrollments.items) |*enrollment| {
            if (exclude) |excluded| {
                if (@intFromPtr(enrollment) == @intFromPtr(excluded)) continue;
            }
            if (enrollment.state == .connected or enrollment.state == .connecting) count += 1;
        }
        return count;
    }

    // -----------------------------------------------------------------------
    // Control flags and resync
    // -----------------------------------------------------------------------

    fn processControlWork(self: *Host, now_mono_ms: u64) void {
        if (self.pending_owner_lost) {
            self.pending_owner_lost = false;
            if (self.pending_owner_appeared) {
                self.pending_owner_appeared = false;
            }
            self.markBlueZLost(now_mono_ms, .bluez_restart);
        }
        if (self.pending_owner_appeared) {
            self.pending_owner_appeared = false;
            self.bluez_available = false;
            self.resync_needed = true;
            self.next_bluez_retry_mono_ms = now_mono_ms;
        }
        if ((self.resync_needed or !self.bluez_available) and now_mono_ms >= self.next_bluez_retry_mono_ms) {
            self.resyncObjects(now_mono_ms);
        }
        if (self.session_connected and self.adapters_dirty) {
            self.adapters_dirty = false;
            self.configureAdapters(now_mono_ms);
        }
        if (self.session_connected and self.pending_finalize) {
            self.pending_finalize = false;
            self.processPendingEndpoints(now_mono_ms);
        }
    }

    fn drainBusEvents(self: *Host, now_mono_ms: u64, max_events: usize) void {
        var processed: usize = 0;
        while (processed < max_events) {
            var frame_len: usize = 0;
            const kind = self.bus.pollEvent(self.frame_buf, &frame_len) catch |err| {
                if (err == error.Offline or err == error.Transport) {
                    self.handleBusDisconnected(now_mono_ms);
                } else {
                    self.stats.malformed_messages += 1;
                }
                break;
            };
            switch (kind) {
                .none => break,
                .disconnected => {
                    self.handleBusDisconnected(now_mono_ms);
                    break;
                },
                .overflow => {
                    self.resync_needed = true;
                    self.next_bluez_retry_mono_ms = now_mono_ms;
                    self.stats.malformed_messages += 1;
                    break;
                },
                .frame => {
                    processed += 1;
                    const message = codec.parseMessage(self.frame_buf[0..frame_len], self.config.max_message_bytes) catch {
                        self.stats.malformed_messages += 1;
                        continue;
                    };
                    if (message.msg_type == .signal) {
                        self.dispatchSignal(message, now_mono_ms);
                    }
                },
            }
        }
    }

    fn dispatchSignal(self: *Host, message: codec.Message, now_mono_ms: u64) void {
        const interface = message.header.interface orelse return;
        const member = message.header.member orelse return;
        const path = message.header.path orelse return;
        if (std.mem.eql(u8, interface, "org.freedesktop.DBus") and std.mem.eql(u8, member, "NameOwnerChanged")) {
            self.handleNameOwnerChanged(message.body, now_mono_ms);
            return;
        }
        if (std.mem.eql(u8, interface, "org.freedesktop.DBus.ObjectManager")) {
            if (std.mem.eql(u8, member, "InterfacesAdded")) {
                self.handleInterfacesAdded(message.body, now_mono_ms);
            } else if (std.mem.eql(u8, member, "InterfacesRemoved")) {
                self.handleInterfacesRemoved(message.body, now_mono_ms);
            }
            return;
        }
        if (!std.mem.startsWith(u8, path, "/org/bluez")) return;
        if (std.mem.eql(u8, interface, "org.freedesktop.DBus.Properties") and std.mem.eql(u8, member, "PropertiesChanged")) {
            self.handlePropertiesChanged(path, message.body, now_mono_ms);
        }
    }

    fn handleNameOwnerChanged(self: *Host, body: []const u8, now_mono_ms: u64) void {
        _ = now_mono_ms;
        var reader = codec.Reader.init(body);
        const name = reader.readString(255) catch return;
        const old_owner = reader.readString(255) catch return;
        const new_owner = reader.readString(255) catch return;
        if (!std.mem.eql(u8, name, "org.bluez")) return;
        if (self.bluez_owner) |owner| {
            // Only react when the owner actually changed.
            if (std.mem.eql(u8, owner, new_owner)) return;
            self.allocator.free(owner);
            self.bluez_owner = null;
        }
        if (new_owner.len != 0) {
            self.bluez_owner = self.allocator.dupe(u8, new_owner) catch null;
        }
        if (old_owner.len != 0 and new_owner.len == 0) {
            self.pending_owner_lost = true;
        } else if (old_owner.len != 0 and new_owner.len != 0) {
            self.pending_owner_lost = true;
            self.pending_owner_appeared = true;
        } else if (old_owner.len == 0 and new_owner.len != 0) {
            self.pending_owner_appeared = true;
        }
    }

    fn markBlueZLost(self: *Host, now_mono_ms: u64, reason: EndpointReason) void {
        if (self.bluez_available) self.stats.bluez_restarts += 1;
        self.bluez_available = false;
        self.resync_needed = false;
        const disabled_reason: DisabledReason = if (reason == .bus_disconnected) .bus_disconnected else .bluez_unavailable;
        for (self.adapters.items) |*adapter| {
            if (!adapter.selected) continue;
            adapter.scan_started_by_us = false;
            adapter.discovery_filter_set = false;
            adapter.active_scan_used = false;
            adapter.state = .absent;
            adapter.reason = disabled_reason;
            adapter.next_retry_mono_ms = now_mono_ms + self.config.retry_base_ms;
            self.emitAdapterStatusDedup(adapter);
        }
        for (self.selected.items) |*item| {
            if (self.findAdapterById(item.id) == null) self.emitSelectedAbsent(item, disabled_reason, now_mono_ms);
        }
        for (self.enrollments.items) |*enrollment| {
            if (enrollment.state == .connected or enrollment.state == .connecting or enrollment.was_connected) {
                self.tearDownConnected(enrollment, reason, now_mono_ms, true);
            }
        }
        self.clearObjectMaps();
        self.adapters_dirty = true;
        self.scheduleBluezRetry(now_mono_ms);
        self.bluez_retry_backoff_ms = 0;
        self.next_bluez_retry_mono_ms = now_mono_ms + self.config.retry_base_ms;
    }

    fn resyncObjects(self: *Host, now_mono_ms: u64) void {
        if (!self.session_connected or self.in_resync) return;
        self.in_resync = true;
        defer self.in_resync = false;

        // Invalidate paths and subscriptions before any fallible part of the
        // snapshot. Intent survives a failed read, but live authority does not.
        self.bluez_available = false;
        for (self.enrollments.items) |*enrollment| {
            if (enrollment.state == .connected or enrollment.state == .connecting) {
                self.tearDownConnected(enrollment, .bluez_restart, now_mono_ms, true);
            }
        }
        self.clearObjectMaps();

        const reply = self.callMethod("org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", "", &.{}, self.config.call_timeout_ms);
        if (reply.transport_error) |err| {
            if (err == error.Offline or err == error.Transport) {
                self.bluez_available = false;
                self.resync_needed = true;
                self.scheduleBluezRetry(now_mono_ms);
                self.emitAllSelectedUnavailable(.bluez_unavailable, now_mono_ms);
            } else if (err != error.OutOfMemory) {
                self.bluez_available = false;
                self.scheduleBluezRetry(now_mono_ms);
                self.emitAllSelectedUnavailable(.bluez_unavailable, now_mono_ms);
            }
            return;
        }
        if (reply.error_name.len != 0) {
            const mapped = mapDbusError(reply);
            if (mapped == error.Unauthorized) {
                self.stats.adapter_start_denied += 1;
                self.emitAllSelectedUnavailable(.unauthorized, now_mono_ms);
            } else {
                self.emitAllSelectedUnavailable(.bluez_unavailable, now_mono_ms);
            }
            self.bluez_available = false;
            self.scheduleBluezRetry(now_mono_ms);
            return;
        }
        const message = reply.message orelse {
            self.bluez_available = false;
            self.scheduleBluezRetry(now_mono_ms);
            return;
        };

        self.bluez_available = true;
        self.bluez_retry_backoff_ms = 0;
        self.stats.resyncs += 1;

        self.parseSnapshot(message.body, now_mono_ms) catch |err| {
            if (err == error.Oversized) {
                self.stats.oversized_fields += 1;
            } else if (err == error.OutOfMemory) {
                self.logWarn("BLE resync out of memory", .{});
            } else {
                self.stats.malformed_messages += 1;
            }
            self.clearObjectMaps();
            self.bluez_available = false;
            self.scheduleBluezRetry(now_mono_ms);
            return;
        };
        // Reconcile events that arrived while GetManagedObjects was in flight.
        self.drainBusEvents(now_mono_ms, self.config.max_events_per_tick);
        if (!self.session_connected) return;
        if (self.bluez_available) {
            self.resolveEnrollmentBindings(now_mono_ms);
            for (self.enrollments.items) |*enrollment| {
                if (enrollment.state == .backoff and enrollment.auto_reconnect and
                    (enrollment.reason == .bluez_restart or enrollment.reason == .bus_disconnected))
                {
                    enrollment.next_retry_mono_ms = now_mono_ms;
                }
            }
            self.emitInitialReports(now_mono_ms);
            self.adapters_dirty = false;
            self.pending_finalize = true;
            self.resync_needed = false;
            self.configureAdapters(now_mono_ms);
            self.processPendingEndpoints(now_mono_ms);
        }
    }

    fn resolveEnrollmentBindings(self: *Host, now_mono_ms: u64) void {
        for (self.enrollments.items) |*enrollment| {
            var same_adapter: ?*DeviceRecord = null;
            var cross_adapter: ?*DeviceRecord = null;
            var cross_count: usize = 0;
            for (self.devices.items) |*device| {
                if (!enrollment.matchesBinding(device)) continue;
                if (std.mem.eql(u8, device.adapter_id, enrollment.adapter_id)) {
                    same_adapter = device;
                    break;
                }
                cross_adapter = device;
                cross_count += 1;
            }
            const found_device = same_adapter orelse (if (cross_count == 1) cross_adapter else null);
            if (found_device) |device| {
                self.bindDevice(enrollment, device, now_mono_ms) catch {
                    self.requireReconciliation(enrollment, now_mono_ms);
                };
            } else if (self.findDevice(enrollment.device_path) != null or self.findAdapterById(enrollment.adapter_id) != null) {
                self.requireReconciliation(enrollment, now_mono_ms);
            }
        }
    }

    fn parseSnapshot(self: *Host, body: []const u8, now_mono_ms: u64) ParseError!void {
        var reader = codec.Reader.init(body);
        var objects = reader.readArray(8) catch |err| return mapCodecError(err);
        var object_count: usize = 0;
        while (objects.reader.pos < objects.reader.end) {
            objects.reader.alignTo(8) catch |err| return mapCodecError(err);
            const path = objects.reader.readObjectPath(max_path_len) catch |err| return mapCodecError(err);
            var ifaces = objects.reader.readArray(8) catch |err| return mapCodecError(err);
            while (ifaces.reader.pos < ifaces.reader.end) {
                ifaces.reader.alignTo(8) catch |err| return mapCodecError(err);
                const interface = ifaces.reader.readString(96) catch |err| return mapCodecError(err);
                const target = targetForInterface(interface);
                if (target == .skip) {
                    codec.skipCompleteValue(&ifaces.reader, "a{sv}") catch |err| return mapCodecError(err);
                    continue;
                }
                var bag = PropertyBag{};
                self.parsePropsArray(&ifaces.reader, target, &bag) catch |err| {
                    if (err == error.Oversized) {
                        self.stats.oversized_fields += 1;
                    } else if (err == error.OutOfMemory) {
                        return error.OutOfMemory;
                    } else {
                        self.stats.malformed_reports += 1;
                    }
                    continue;
                };
                self.applyObjectProperties(path, interface, &bag, true, now_mono_ms, false) catch |err| {
                    if (err == error.Oversized) {
                        self.stats.oversized_fields += 1;
                    } else if (err == error.OutOfMemory) {
                        return error.OutOfMemory;
                    } else {
                        self.stats.malformed_reports += 1;
                    }
                };
            }
            ifaces.finish() catch |err| return mapCodecError(err);
            object_count += 1;
            if (object_count > self.config.max_objects) return error.Oversized;
            if (self.devices.items.len > self.config.max_devices) return error.Oversized;
        }
        objects.finish() catch |err| return mapCodecError(err);
        if (reader.pos != reader.end) return error.InvalidValue;
    }

    fn parsePropsArray(self: *Host, reader: *codec.Reader, target: PropTarget, bag: *PropertyBag) ParseError!void {
        var props = reader.readArray(8) catch |err| return mapCodecError(err);
        var property_count: usize = 0;
        var first_error: ?ParseError = null;
        while (props.reader.pos < props.reader.end) {
            props.reader.alignTo(8) catch |err| return mapCodecError(err);
            const key = props.reader.readString(64) catch |err| return mapCodecError(err);
            const signature = props.reader.readVariantHeader() catch |err| return mapCodecError(err);
            const value_start = props.reader.pos;
            if (first_error == null) {
                self.parsePropertyValue(&props.reader, key, signature, target, bag) catch |err| {
                    first_error = err;
                    props.reader.pos = value_start;
                    codec.skipCompleteValue(&props.reader, signature) catch |e| return mapCodecError(e);
                };
            } else {
                codec.skipCompleteValue(&props.reader, signature) catch |e| return mapCodecError(e);
            }
            property_count += 1;
            if (property_count > 256) return error.Oversized;
        }
        props.finish() catch |err| return mapCodecError(err);
        if (first_error) |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return err;
        }
    }

    fn parsePropertyValue(self: *Host, reader: *codec.Reader, key: []const u8, signature: []const u8, target: PropTarget, bag: *PropertyBag) ParseError!void {
        switch (target) {
            .skip => {
                codec.skipCompleteValue(reader, signature) catch |err| return mapCodecError(err);
            },
            .adapter => {
                if (std.mem.eql(u8, key, "Powered")) {
                    try expectSignature(signature, "b");
                    bag.powered = reader.readBool() catch |err| return mapCodecError(err);
                    bag.powered_set = true;
                } else if (std.mem.eql(u8, key, "Blocked")) {
                    try expectSignature(signature, "b");
                    bag.blocked = reader.readBool() catch |err| return mapCodecError(err);
                    bag.blocked_set = true;
                } else if (std.mem.eql(u8, key, "Discovering")) {
                    try expectSignature(signature, "b");
                    bag.discovering = reader.readBool() catch |err| return mapCodecError(err);
                    bag.discovering_set = true;
                } else {
                    codec.skipCompleteValue(reader, signature) catch |err| return mapCodecError(err);
                }
            },
            .device => {
                if (std.mem.eql(u8, key, "Address")) {
                    try expectSignature(signature, "s");
                    const text = reader.readString(64) catch |err| return mapCodecError(err);
                    bag.address = codec.parseAddress(text) orelse return error.InvalidValue;
                    bag.address_set = true;
                } else if (std.mem.eql(u8, key, "AddressType")) {
                    try expectSignature(signature, "s");
                    const text = reader.readString(32) catch |err| return mapCodecError(err);
                    bag.address_type = codec.parseAddressType(text);
                    bag.address_type_set = true;
                } else if (std.mem.eql(u8, key, "Name")) {
                    try expectSignature(signature, "s");
                    const text = reader.readString(16 * 1024 * 1024) catch |err| return mapCodecError(err);
                    if (text.len > self.config.max_name_bytes) return error.Oversized;
                    @memcpy(bag.name_buf[0..text.len], text);
                    bag.name_len = text.len;
                    bag.name_set = true;
                } else if (std.mem.eql(u8, key, "UUIDs")) {
                    try expectSignature(signature, "as");
                    var array = reader.readArray(4) catch |err| return mapCodecError(err);
                    var count: usize = 0;
                    while (array.reader.pos < array.reader.end) {
                        const text = array.reader.readString(64) catch |err| return mapCodecError(err);
                        const uuid = codec.parseUuid(text) orelse return error.InvalidValue;
                        if (count >= self.config.max_service_uuids) return error.Oversized;
                        for (bag.uuids[0..count]) |existing| {
                            if (std.mem.eql(u8, &existing, &uuid)) return error.InvalidValue;
                        }
                        bag.uuids[count] = uuid;
                        count += 1;
                    }
                    array.finish() catch |err| return mapCodecError(err);
                    sortUuids(bag.uuids[0..count]);
                    bag.uuid_count = count;
                    bag.uuids_set = true;
                } else if (std.mem.eql(u8, key, "ManufacturerData")) {
                    try expectSignature(signature, "a{qv}");
                    var array = reader.readArray(8) catch |err| return mapCodecError(err);
                    var count: usize = 0;
                    while (array.reader.pos < array.reader.end) {
                        array.reader.alignTo(8) catch |err| return mapCodecError(err);
                        const company_id = array.reader.readU16() catch |err| return mapCodecError(err);
                        const variant_sig = array.reader.readVariantHeader() catch |err| return mapCodecError(err);
                        try expectSignature(variant_sig, "ay");
                        const bytes = try readByteArrayVariant(&array.reader, max_manufacturer_data_compile);
                        if (bytes.len == 0) return error.InvalidValue;
                        if (bytes.len > self.config.max_manufacturer_data) return error.Oversized;
                        if (count >= self.config.max_manufacturer_records) return error.Oversized;
                        for (bag.manufacturer[0..count]) |existing| {
                            if (existing.company_id == company_id) return error.InvalidValue;
                        }
                        var record = OwnedManufacturer{ .company_id = company_id };
                        record.len = @intCast(bytes.len);
                        @memcpy(record.data[0..bytes.len], bytes);
                        bag.manufacturer[count] = record;
                        count += 1;
                    }
                    array.finish() catch |err| return mapCodecError(err);
                    sortManufacturer(bag.manufacturer[0..count]);
                    bag.manufacturer_count = count;
                    bag.manufacturer_set = true;
                } else if (std.mem.eql(u8, key, "ServiceData")) {
                    try expectSignature(signature, "a{sv}");
                    var array = reader.readArray(8) catch |err| return mapCodecError(err);
                    var count: usize = 0;
                    while (array.reader.pos < array.reader.end) {
                        array.reader.alignTo(8) catch |err| return mapCodecError(err);
                        const uuid_text = array.reader.readString(64) catch |err| return mapCodecError(err);
                        const uuid = codec.parseUuid(uuid_text) orelse return error.InvalidValue;
                        const variant_sig = array.reader.readVariantHeader() catch |err| return mapCodecError(err);
                        try expectSignature(variant_sig, "ay");
                        const bytes = try readByteArrayVariant(&array.reader, max_service_data_bytes_compile);
                        if (bytes.len == 0) return error.InvalidValue;
                        if (bytes.len > self.config.max_service_data_bytes) return error.Oversized;
                        if (count >= self.config.max_service_data_entries) return error.Oversized;
                        for (bag.service_data[0..count]) |existing| {
                            if (std.mem.eql(u8, &existing.uuid, &uuid)) return error.InvalidValue;
                        }
                        var record = OwnedServiceData{ .uuid = uuid };
                        record.len = @intCast(bytes.len);
                        @memcpy(record.data[0..bytes.len], bytes);
                        bag.service_data[count] = record;
                        count += 1;
                    }
                    array.finish() catch |err| return mapCodecError(err);
                    sortServiceData(bag.service_data[0..count]);
                    bag.service_data_count = count;
                    bag.service_data_set = true;
                } else if (std.mem.eql(u8, key, "RSSI")) {
                    try expectSignature(signature, "n");
                    const value = reader.readI16() catch |err| return mapCodecError(err);
                    if (value < -128 or value > 127) return error.InvalidValue;
                    bag.rssi = @intCast(value);
                    bag.rssi_set = true;
                } else if (std.mem.eql(u8, key, "Connected")) {
                    try expectSignature(signature, "b");
                    bag.connected = reader.readBool() catch |err| return mapCodecError(err);
                    bag.connected_set = true;
                } else if (std.mem.eql(u8, key, "Paired")) {
                    try expectSignature(signature, "b");
                    bag.paired = reader.readBool() catch |err| return mapCodecError(err);
                    bag.paired_set = true;
                } else if (std.mem.eql(u8, key, "Bonded")) {
                    try expectSignature(signature, "b");
                    bag.bonded = reader.readBool() catch |err| return mapCodecError(err);
                    bag.bonded_set = true;
                } else if (std.mem.eql(u8, key, "Trusted")) {
                    try expectSignature(signature, "b");
                    bag.trusted = reader.readBool() catch |err| return mapCodecError(err);
                    bag.trusted_set = true;
                } else if (std.mem.eql(u8, key, "ServicesResolved")) {
                    try expectSignature(signature, "b");
                    bag.services_resolved = reader.readBool() catch |err| return mapCodecError(err);
                    bag.services_resolved_set = true;
                } else {
                    codec.skipCompleteValue(reader, signature) catch |err| return mapCodecError(err);
                }
            },
            .service => {
                if (std.mem.eql(u8, key, "UUID")) {
                    try expectSignature(signature, "s");
                    const text = reader.readString(64) catch |err| return mapCodecError(err);
                    bag.uuid = codec.parseUuid(text) orelse return error.InvalidValue;
                    bag.uuid_set = true;
                } else if (std.mem.eql(u8, key, "Device")) {
                    try expectSignature(signature, "o");
                    const path = reader.readObjectPath(max_path_len) catch |err| return mapCodecError(err);
                    @memcpy(bag.object_path_buf[0..path.len], path);
                    bag.object_path_len = path.len;
                    bag.object_path_set = true;
                } else if (std.mem.eql(u8, key, "Primary")) {
                    try expectSignature(signature, "b");
                    bag.primary = reader.readBool() catch |err| return mapCodecError(err);
                    bag.primary_set = true;
                } else {
                    codec.skipCompleteValue(reader, signature) catch |err| return mapCodecError(err);
                }
            },
            .characteristic => {
                if (std.mem.eql(u8, key, "UUID")) {
                    try expectSignature(signature, "s");
                    const text = reader.readString(64) catch |err| return mapCodecError(err);
                    bag.uuid = codec.parseUuid(text) orelse return error.InvalidValue;
                    bag.uuid_set = true;
                } else if (std.mem.eql(u8, key, "Service")) {
                    try expectSignature(signature, "o");
                    const path = reader.readObjectPath(max_path_len) catch |err| return mapCodecError(err);
                    @memcpy(bag.object_path_buf[0..path.len], path);
                    bag.object_path_len = path.len;
                    bag.object_path_set = true;
                } else if (std.mem.eql(u8, key, "Flags")) {
                    try expectSignature(signature, "as");
                    var array = reader.readArray(4) catch |err| return mapCodecError(err);
                    var count: usize = 0;
                    var flags = CharFlags{};
                    while (array.reader.pos < array.reader.end) {
                        const text = array.reader.readString(64) catch |err| return mapCodecError(err);
                        if (text.len == 0) return error.InvalidValue;
                        if (count >= 32) return error.Oversized;
                        parseCharacteristicFlag(&flags, text);
                        count += 1;
                    }
                    array.finish() catch |err| return mapCodecError(err);
                    bag.flags = flags;
                    bag.flags_set = true;
                } else if (std.mem.eql(u8, key, "Value")) {
                    try expectSignature(signature, "ay");
                    const bytes = try readByteArrayVariant(reader, max_gatt_value_bytes_compile);
                    if (bytes.len > self.config.max_gatt_value_bytes) return error.Oversized;
                    @memcpy(bag.value_buf[0..bytes.len], bytes);
                    bag.value_len = bytes.len;
                    bag.value_set = true;
                } else {
                    codec.skipCompleteValue(reader, signature) catch |err| return mapCodecError(err);
                }
            },
        }
    }

    fn resetDevicePayload(self: *Host, record: *DeviceRecord) void {
        if (record.name) |name| self.allocator.free(name);
        record.name = null;
        record.uuids.deinit(self.allocator);
        record.uuids = .empty;
        record.manufacturer.deinit(self.allocator);
        record.manufacturer = .empty;
        record.service_data.deinit(self.allocator);
        record.service_data = .empty;
        record.rssi = null;
    }

    fn bagUuidsEqualRecord(bag: *const PropertyBag, record: *const DeviceRecord) bool {
        const count: usize = if (bag.uuids_set) bag.uuid_count else 0;
        if (count != record.uuids.items.len) return false;
        for (bag.uuids[0..count], record.uuids.items) |left, right| {
            if (!std.mem.eql(u8, &left, &right)) return false;
        }
        return true;
    }

    fn bagManufacturerEqualRecord(bag: *const PropertyBag, record: *const DeviceRecord) bool {
        const count: usize = if (bag.manufacturer_set) bag.manufacturer_count else 0;
        if (count != record.manufacturer.items.len) return false;
        for (bag.manufacturer[0..count], record.manufacturer.items) |*left, *right| {
            if (left.company_id != right.company_id) return false;
            if (!std.mem.eql(u8, left.slice(), right.slice())) return false;
        }
        return true;
    }

    fn bagServiceDataEqualRecord(bag: *const PropertyBag, record: *const DeviceRecord) bool {
        const count: usize = if (bag.service_data_set) bag.service_data_count else 0;
        if (count != record.service_data.items.len) return false;
        for (bag.service_data[0..count], record.service_data.items) |*left, *right| {
            if (!std.mem.eql(u8, &left.uuid, &right.uuid)) return false;
            if (!std.mem.eql(u8, left.slice(), right.slice())) return false;
        }
        return true;
    }

    fn applyDeviceBag(self: *Host, record: *DeviceRecord, bag: *const PropertyBag, full: bool, had_record: bool) ParseError!DeviceApplyOutcome {
        var outcome = DeviceApplyOutcome{};
        if (full) {
            if (!bag.address_set) return error.InvalidValue;
            const new_type: h.BleAddressType = if (bag.address_type_set) bag.address_type else .unknown;
            if (had_record) {
                if (!std.mem.eql(u8, &record.address, &bag.address) or record.address_type != new_type) {
                    outcome.identity_changed = true;
                }
                const old_name = if (record.name) |name| name else "";
                const new_name = if (bag.name_set and bag.name_len != 0) bag.name_buf[0..bag.name_len] else "";
                var payload_diff = outcome.identity_changed or !std.mem.eql(u8, old_name, new_name);
                if (!payload_diff and !bagUuidsEqualRecord(bag, record)) payload_diff = true;
                if (!payload_diff and !bagManufacturerEqualRecord(bag, record)) payload_diff = true;
                if (!payload_diff and !bagServiceDataEqualRecord(bag, record)) payload_diff = true;
                const new_rssi: ?i8 = if (bag.rssi_set) bag.rssi else null;
                if (!payload_diff and new_rssi != record.rssi) payload_diff = true;
                outcome.payload_changed = payload_diff;
                const new_connected = if (bag.connected_set) bag.connected else false;
                const new_paired = if (bag.paired_set) bag.paired else false;
                const new_bonded = if (bag.bonded_set) bag.bonded else false;
                const new_trusted = if (bag.trusted_set) bag.trusted else false;
                const new_resolved = if (bag.services_resolved_set) bag.services_resolved else false;
                outcome.connected_changed = new_connected != record.connected;
                outcome.paired_changed = new_paired != record.paired;
                outcome.bonded_changed = new_bonded != record.bonded;
                outcome.services_resolved_changed = new_resolved != record.services_resolved;
                outcome.flags_changed = outcome.connected_changed or outcome.paired_changed or outcome.services_resolved_changed or
                    outcome.bonded_changed or new_trusted != record.trusted;
                outcome.activity = outcome.payload_changed or outcome.identity_changed or bag.rssi_set or bag.name_set or bag.uuids_set or bag.manufacturer_set or bag.service_data_set;
            } else {
                outcome.payload_changed = true;
                outcome.identity_changed = true;
                outcome.activity = true;
                outcome.flags_changed = true;
            }
            self.resetDevicePayload(record);
            record.address = bag.address;
            record.address_type = new_type;
            if (bag.name_set and bag.name_len != 0) {
                record.name = self.allocator.dupe(u8, bag.name_buf[0..bag.name_len]) catch return error.OutOfMemory;
            }
            if (bag.uuids_set and bag.uuid_count != 0) {
                record.uuids.appendSlice(self.allocator, bag.uuids[0..bag.uuid_count]) catch return error.OutOfMemory;
            }
            if (bag.manufacturer_set and bag.manufacturer_count != 0) {
                record.manufacturer.appendSlice(self.allocator, bag.manufacturer[0..bag.manufacturer_count]) catch return error.OutOfMemory;
            }
            if (bag.service_data_set and bag.service_data_count != 0) {
                record.service_data.appendSlice(self.allocator, bag.service_data[0..bag.service_data_count]) catch return error.OutOfMemory;
            }
            record.rssi = if (bag.rssi_set) bag.rssi else null;
            record.connected = if (bag.connected_set) bag.connected else false;
            record.paired = if (bag.paired_set) bag.paired else false;
            record.bonded = if (bag.bonded_set) bag.bonded else false;
            record.trusted = if (bag.trusted_set) bag.trusted else false;
            record.services_resolved = if (bag.services_resolved_set) bag.services_resolved else false;
            return outcome;
        }

        if (bag.address_set and !std.mem.eql(u8, &record.address, &bag.address)) {
            self.resetDevicePayload(record);
            record.address = bag.address;
            record.address_type = .unknown;
            outcome.identity_changed = true;
            outcome.payload_changed = true;
            outcome.activity = true;
        }
        if (bag.address_type_set and record.address_type != bag.address_type) {
            if (!outcome.identity_changed) {
                self.resetDevicePayload(record);
                outcome.identity_changed = true;
                outcome.payload_changed = true;
                outcome.activity = true;
            }
            record.address_type = bag.address_type;
        }
        if (bag.name_set) {
            const new_slice = if (bag.name_len != 0) bag.name_buf[0..bag.name_len] else "";
            const old_slice = if (record.name) |name| name else "";
            if (!std.mem.eql(u8, old_slice, new_slice)) {
                const replacement: ?[]u8 = if (bag.name_len != 0)
                    self.allocator.dupe(u8, new_slice) catch return error.OutOfMemory
                else
                    null;
                if (record.name) |name| self.allocator.free(name);
                record.name = replacement;
                outcome.payload_changed = true;
            }
            outcome.activity = true;
        }
        if (bag.uuids_set) {
            if (!bagUuidsEqualRecord(bag, record)) {
                var replacement: std.ArrayListUnmanaged([16]u8) = .empty;
                if (bag.uuid_count != 0) replacement.appendSlice(self.allocator, bag.uuids[0..bag.uuid_count]) catch return error.OutOfMemory;
                record.uuids.deinit(self.allocator);
                record.uuids = replacement;
                outcome.payload_changed = true;
            }
            outcome.activity = true;
        }
        if (bag.manufacturer_set) {
            if (!bagManufacturerEqualRecord(bag, record)) {
                var replacement: std.ArrayListUnmanaged(OwnedManufacturer) = .empty;
                if (bag.manufacturer_count != 0) replacement.appendSlice(self.allocator, bag.manufacturer[0..bag.manufacturer_count]) catch return error.OutOfMemory;
                record.manufacturer.deinit(self.allocator);
                record.manufacturer = replacement;
                outcome.payload_changed = true;
            }
            outcome.activity = true;
        }
        if (bag.service_data_set) {
            if (!bagServiceDataEqualRecord(bag, record)) {
                var replacement: std.ArrayListUnmanaged(OwnedServiceData) = .empty;
                if (bag.service_data_count != 0) replacement.appendSlice(self.allocator, bag.service_data[0..bag.service_data_count]) catch return error.OutOfMemory;
                record.service_data.deinit(self.allocator);
                record.service_data = replacement;
                outcome.payload_changed = true;
            }
            outcome.activity = true;
        }
        if (bag.rssi_set) {
            record.rssi = bag.rssi;
            outcome.activity = true;
        }
        if (bag.connected_set and record.connected != bag.connected) {
            record.connected = bag.connected;
            outcome.connected_changed = true;
            outcome.flags_changed = true;
        }
        if (bag.paired_set and record.paired != bag.paired) {
            record.paired = bag.paired;
            outcome.paired_changed = true;
            outcome.flags_changed = true;
        }
        if (bag.bonded_set and record.bonded != bag.bonded) {
            record.bonded = bag.bonded;
            outcome.bonded_changed = true;
            outcome.flags_changed = true;
        }
        if (bag.trusted_set and record.trusted != bag.trusted) {
            record.trusted = bag.trusted;
            outcome.flags_changed = true;
        }
        if (bag.services_resolved_set and record.services_resolved != bag.services_resolved) {
            record.services_resolved = bag.services_resolved;
            outcome.services_resolved_changed = true;
            outcome.flags_changed = true;
        }
        return outcome;
    }

    fn afterDeviceFlagChanges(self: *Host, device: *DeviceRecord, outcome: DeviceApplyOutcome, now_mono_ms: u64) void {
        if (outcome.identity_changed or device.generation == 0) {
            self.device_generation +%= 1;
            device.generation = self.device_generation;
        }
        if (outcome.services_resolved_changed and device.services_resolved) {
            self.pending_finalize = true;
        }
        if (outcome.connected_changed and !device.connected) {
            for (self.enrollments.items) |*enrollment| {
                if (enrollment.state != .connected and enrollment.state != .connecting) continue;
                if (!std.mem.eql(u8, enrollment.device_path, device.path)) continue;
                self.tearDownConnected(enrollment, .service_lost, now_mono_ms, true);
            }
        }
        if ((outcome.paired_changed and !device.paired) or
            (outcome.bonded_changed and !device.bonded and device.address_type == .random))
        {
            for (self.enrollments.items) |*enrollment| {
                if (!std.mem.eql(u8, enrollment.device_path, device.path)) continue;
                if (enrollment.identity == .bluez_bonded or enrollment.security.require_paired or enrollment.security.require_encryption) {
                    if (enrollment.identity == .bluez_bonded or enrollment.identity == .verified_device) {
                        // Losing a bond revokes the old authorization, even if
                        // an object at the very same path is paired later.
                        enrollment.identity = .verified_device;
                        enrollment.security.require_paired = true;
                        enrollment.pair_if_required = false;
                        self.requireReconciliation(enrollment, now_mono_ms);
                    } else {
                        self.tearDownConnected(enrollment, .security_rejected, now_mono_ms, true);
                    }
                }
            }
        }
    }

    fn emitDeviceAfterApply(self: *Host, device: *DeviceRecord, outcome: DeviceApplyOutcome, now_mono_ms: u64) void {
        if (!device.has_emitted or outcome.payload_changed or outcome.identity_changed or
            ((outcome.paired_changed or outcome.bonded_changed) and !self.hasBinding(device.path)))
        {
            self.emitDeviceReport(device, now_mono_ms, true);
        } else if (outcome.activity) {
            self.emitDeviceReport(device, now_mono_ms, false);
        }
    }

    fn applyObjectProperties(self: *Host, path: []const u8, interface: []const u8, bag: *PropertyBag, full: bool, now_mono_ms: u64, emit_now: bool) ParseError!void {
        if (std.mem.eql(u8, interface, "org.bluez.Adapter1")) {
            const id = adapterIdFromPath(path) orelse return error.InvalidValue;
            if (!adapterIdMatchesPath(path, id)) return error.InvalidValue;
            if (!self.isSelectedAdapterId(id)) return;
            if (self.findAdapter(path)) |adapter| {
                if (full) {
                    adapter.powered = if (bag.powered_set) bag.powered else true;
                    adapter.blocked = if (bag.blocked_set) bag.blocked else false;
                    adapter.discovering = if (bag.discovering_set) bag.discovering else false;
                } else {
                    if (bag.powered_set) adapter.powered = bag.powered;
                    if (bag.blocked_set) adapter.blocked = bag.blocked;
                    if (bag.discovering_set) adapter.discovering = bag.discovering;
                }
                if (adapter.blocked or !adapter.powered) {
                    adapter.scan_started_by_us = false;
                    adapter.discovery_filter_set = false;
                    adapter.active_scan_used = false;
                }
            } else {
                if (self.adapters.items.len >= self.config.max_objects) return error.Oversized;
                const path_copy = self.allocator.dupe(u8, path) catch return error.OutOfMemory;
                errdefer self.allocator.free(path_copy);
                const id_copy = self.allocator.dupe(u8, id) catch return error.OutOfMemory;
                errdefer self.allocator.free(id_copy);
                self.adapters.append(self.allocator, .{
                    .path = path_copy,
                    .id = id_copy,
                    .selected = true,
                    .powered = if (bag.powered_set) bag.powered else true,
                    .blocked = if (bag.blocked_set) bag.blocked else false,
                    .discovering = if (bag.discovering_set) bag.discovering else false,
                }) catch return error.OutOfMemory;
            }
            self.adapters_dirty = true;
            return;
        }
        if (std.mem.eql(u8, interface, "org.bluez.Device1")) {
            const adapter_id = adapterIdFromPath(path) orelse return error.InvalidValue;
            if (!self.isDeviceObjectPath(path, adapter_id)) return error.InvalidValue;
            if (!self.isSelectedAdapterId(adapter_id)) return;
            if (self.findDevice(path)) |device| {
                const outcome = try self.applyDeviceBag(device, bag, full, true);
                if (full or outcome.activity) device.last_seen_mono_ms = @max(device.last_seen_mono_ms, now_mono_ms);
                self.afterDeviceFlagChanges(device, outcome, now_mono_ms);
                self.bindEnrollmentsToDevice(device, now_mono_ms, emit_now);
                if (emit_now) self.emitDeviceAfterApply(device, outcome, now_mono_ms);
            } else {
                if (!bag.address_set) return error.InvalidValue;
                if (self.devices.items.len >= self.config.max_devices) return error.Oversized;
                const path_copy = self.allocator.dupe(u8, path) catch return error.OutOfMemory;
                errdefer self.allocator.free(path_copy);
                const adapter_copy = self.allocator.dupe(u8, adapter_id) catch return error.OutOfMemory;
                errdefer self.allocator.free(adapter_copy);
                var device = DeviceRecord{
                    .path = path_copy,
                    .adapter_id = adapter_copy,
                    .address = bag.address,
                };
                errdefer self.resetDevicePayload(&device);
                const outcome = try self.applyDeviceBag(&device, bag, full, false);
                device.last_seen_mono_ms = @max(device.last_seen_mono_ms, now_mono_ms);
                self.devices.append(self.allocator, device) catch return error.OutOfMemory;
                const stored = &self.devices.items[self.devices.items.len - 1];
                self.afterDeviceFlagChanges(stored, outcome, now_mono_ms);
                self.bindEnrollmentsToDevice(stored, now_mono_ms, emit_now);
                if (emit_now) self.emitDeviceAfterApply(stored, outcome, now_mono_ms);
            }
            return;
        }
        if (std.mem.eql(u8, interface, "org.bluez.GattService1")) {
            const adapter_id = adapterIdFromPath(path) orelse return error.InvalidValue;
            if (!pathHasAdapterPrefix(path, adapter_id) or !self.isSelectedAdapterId(adapter_id)) return;
            const device_path = devicePathFromObjectPath(path) orelse return error.InvalidValue;
            if (!bag.uuid_set or !bag.object_path_set) {
                if (full) return error.InvalidValue;
            }
            if (bag.object_path_set) {
                const provided = bag.object_path_buf[0..bag.object_path_len];
                if (!std.mem.eql(u8, provided, device_path)) return error.InvalidValue;
                if (!std.mem.startsWith(u8, path, device_path) or path.len <= device_path.len or path[device_path.len] != '/') return error.InvalidValue;
            }
            if (self.findService(path)) |service| {
                if (bag.uuid_set) service.uuid = bag.uuid;
                if (bag.primary_set) service.primary = bag.primary;
                if (bag.object_path_set) {
                    const copy = self.allocator.dupe(u8, device_path) catch return error.OutOfMemory;
                    self.allocator.free(service.device_path);
                    service.device_path = copy;
                }
            } else {
                if (self.services.items.len + self.characteristics.items.len + self.devices.items.len >= self.config.max_objects * 4) return error.Oversized;
                const path_copy = self.allocator.dupe(u8, path) catch return error.OutOfMemory;
                errdefer self.allocator.free(path_copy);
                const dev_copy = self.allocator.dupe(u8, device_path) catch return error.OutOfMemory;
                errdefer self.allocator.free(dev_copy);
                self.services.append(self.allocator, .{
                    .path = path_copy,
                    .device_path = dev_copy,
                    .uuid = bag.uuid,
                    .primary = bag.primary,
                }) catch return error.OutOfMemory;
            }
            return;
        }
        if (std.mem.eql(u8, interface, "org.bluez.GattCharacteristic1")) {
            const adapter_id = adapterIdFromPath(path) orelse return error.InvalidValue;
            if (!pathHasAdapterPrefix(path, adapter_id) or !self.isSelectedAdapterId(adapter_id)) return;
            const device_path = devicePathFromObjectPath(path) orelse return error.InvalidValue;
            if (full and (!bag.uuid_set or !bag.object_path_set)) return error.InvalidValue;
            if (bag.object_path_set) {
                const service_path = bag.object_path_buf[0..bag.object_path_len];
                if (!pathIsChildOf(path, service_path)) return error.InvalidValue;
            }
            if (self.findCharacteristic(path)) |characteristic| {
                if (bag.uuid_set) characteristic.uuid = bag.uuid;
                if (bag.flags_set) characteristic.flags = bag.flags;
                if (bag.value_set) {
                    const copy = if (bag.value_len != 0) self.allocator.dupe(u8, bag.value_buf[0..bag.value_len]) catch return error.OutOfMemory else null;
                    if (characteristic.value) |old| self.allocator.free(old);
                    characteristic.value = copy;
                }
                if (bag.object_path_set) {
                    const copy = self.allocator.dupe(u8, bag.object_path_buf[0..bag.object_path_len]) catch return error.OutOfMemory;
                    self.allocator.free(characteristic.service_path);
                    characteristic.service_path = copy;
                }
                const dev_copy = self.allocator.dupe(u8, device_path) catch return error.OutOfMemory;
                self.allocator.free(characteristic.device_path);
                characteristic.device_path = dev_copy;
            } else {
                if (self.services.items.len + self.characteristics.items.len + self.devices.items.len >= self.config.max_objects * 4) return error.Oversized;
                const path_copy = self.allocator.dupe(u8, path) catch return error.OutOfMemory;
                errdefer self.allocator.free(path_copy);
                const svc_copy = self.allocator.dupe(u8, bag.object_path_buf[0..bag.object_path_len]) catch return error.OutOfMemory;
                errdefer self.allocator.free(svc_copy);
                const dev_copy = self.allocator.dupe(u8, device_path) catch return error.OutOfMemory;
                errdefer self.allocator.free(dev_copy);
                var value_copy: ?[]u8 = null;
                if (bag.value_set and bag.value_len != 0) {
                    value_copy = self.allocator.dupe(u8, bag.value_buf[0..bag.value_len]) catch return error.OutOfMemory;
                }
                errdefer if (value_copy) |value| self.allocator.free(value);
                self.characteristics.append(self.allocator, .{
                    .path = path_copy,
                    .service_path = svc_copy,
                    .device_path = dev_copy,
                    .uuid = bag.uuid,
                    .flags = bag.flags,
                    .value = value_copy,
                }) catch return error.OutOfMemory;
            }
            self.pending_finalize = true;
            return;
        }
        return error.InvalidValue;
    }

    fn isDeviceObjectPath(self: *const Host, path: []const u8, adapter_id: []const u8) bool {
        _ = self;
        const prefix = "/org/bluez/";
        if (!std.mem.startsWith(u8, path, prefix)) return false;
        const rest = path[prefix.len..];
        if (!std.mem.startsWith(u8, rest, adapter_id)) return false;
        const after_adapter = rest[adapter_id.len..];
        if (!std.mem.startsWith(u8, after_adapter, "/dev_")) return false;
        if (after_adapter.len <= 5) return false;
        if (std.mem.indexOfScalar(u8, after_adapter[5..], '/') != null) return false;
        return true;
    }

    fn handleInterfacesAdded(self: *Host, body: []const u8, now_mono_ms: u64) void {
        var reader = codec.Reader.init(body);
        const object_path = reader.readObjectPath(max_path_len) catch {
            self.stats.malformed_reports += 1;
            return;
        };
        var ifaces = reader.readArray(8) catch {
            self.stats.malformed_reports += 1;
            return;
        };
        while (ifaces.reader.pos < ifaces.reader.end) {
            ifaces.reader.alignTo(8) catch {
                self.stats.malformed_reports += 1;
                return;
            };
            const interface = ifaces.reader.readString(96) catch {
                self.stats.malformed_reports += 1;
                return;
            };
            const target = targetForInterface(interface);
            if (target == .skip) {
                codec.skipCompleteValue(&ifaces.reader, "a{sv}") catch {
                    self.stats.malformed_reports += 1;
                    return;
                };
                continue;
            }
            var bag = PropertyBag{};
            self.parsePropsArray(&ifaces.reader, target, &bag) catch |err| {
                if (err == error.Oversized) {
                    self.stats.oversized_fields += 1;
                } else {
                    self.stats.malformed_reports += 1;
                }
                continue;
            };
            self.applyObjectProperties(object_path, interface, &bag, true, now_mono_ms, true) catch |err| {
                if (err == error.Oversized) {
                    self.stats.oversized_fields += 1;
                } else if (err == error.OutOfMemory) {
                    self.logWarn("BLE object add out of memory", .{});
                } else {
                    self.stats.malformed_reports += 1;
                }
            };
        }
        ifaces.finish() catch {
            self.stats.malformed_reports += 1;
        };
    }

    fn removePathRecords(self: *Host, path: []const u8) void {
        var device_index: usize = 0;
        while (device_index < self.devices.items.len) : (device_index += 1) {
            if (!std.mem.eql(u8, self.devices.items[device_index].path, path)) continue;
            var device = self.devices.orderedRemove(device_index);
            self.allocator.free(device.path);
            self.allocator.free(device.adapter_id);
            if (device.name) |name| self.allocator.free(name);
            device.uuids.deinit(self.allocator);
            device.manufacturer.deinit(self.allocator);
            device.service_data.deinit(self.allocator);
            break;
        }
        var service_index: usize = 0;
        while (service_index < self.services.items.len) : (service_index += 1) {
            if (!std.mem.eql(u8, self.services.items[service_index].path, path)) continue;
            const service = self.services.orderedRemove(service_index);
            self.allocator.free(service.path);
            self.allocator.free(service.device_path);
            break;
        }
        var char_index: usize = 0;
        while (char_index < self.characteristics.items.len) {
            const characteristic = &self.characteristics.items[char_index];
            if (std.mem.eql(u8, characteristic.path, path)) {
                const removed = self.characteristics.orderedRemove(char_index);
                self.allocator.free(removed.path);
                self.allocator.free(removed.service_path);
                self.allocator.free(removed.device_path);
                if (removed.value) |value| self.allocator.free(value);
                continue;
            }
            char_index += 1;
        }
    }

    fn deactivateSubscriptionsForCharacteristic(self: *Host, path: []const u8) void {
        for (self.enrollments.items) |*enrollment| {
            for (enrollment.subscriptions.items) |*subscription| {
                if (subscription.char_path) |char_path| {
                    if (std.mem.eql(u8, char_path, path)) {
                        self.allocator.free(char_path);
                        subscription.char_path = null;
                        subscription.active = false;
                        subscription.generation +%= 1;
                        self.pending_finalize = true;
                    }
                }
            }
        }
    }

    fn handleInterfacesRemoved(self: *Host, body: []const u8, now_mono_ms: u64) void {
        var reader = codec.Reader.init(body);
        const path = reader.readObjectPath(max_path_len) catch {
            self.stats.malformed_reports += 1;
            return;
        };
        var interfaces = reader.readArray(4) catch {
            self.stats.malformed_reports += 1;
            return;
        };
        while (interfaces.reader.pos < interfaces.reader.end) {
            _ = interfaces.reader.readString(96) catch {
                self.stats.malformed_reports += 1;
                return;
            };
        }
        interfaces.finish() catch {
            self.stats.malformed_reports += 1;
            return;
        };

        const prefix = "/org/bluez/";
        if (!std.mem.startsWith(u8, path, prefix)) return;
        const adapter_id = adapterIdFromPath(path) orelse return;
        if (!self.isSelectedAdapterId(adapter_id)) return;

        // Adapter object removed.
        if (adapterIdMatchesPath(path, adapter_id)) {
            if (self.findAdapter(path) != null) {
                var index: usize = 0;
                while (index < self.adapters.items.len) : (index += 1) {
                    if (!std.mem.eql(u8, self.adapters.items[index].path, path)) continue;
                    const adapter = self.adapters.orderedRemove(index);
                    self.allocator.free(adapter.path);
                    self.allocator.free(adapter.id);
                    break;
                }
            }
            // Remove children of this adapter.
            var device_index: usize = 0;
            while (device_index < self.devices.items.len) {
                if (!std.mem.eql(u8, self.devices.items[device_index].adapter_id, adapter_id)) {
                    device_index += 1;
                    continue;
                }
                const dev_path_copy = self.allocator.dupe(u8, self.devices.items[device_index].path) catch {
                    device_index += 1;
                    continue;
                };
                defer self.allocator.free(dev_path_copy);
                self.tearDownForDeviceRemoval(dev_path_copy, now_mono_ms, true);
                device_index = 0;
            }
            self.selectedAbsentAfterAdapterRemoval(adapter_id, now_mono_ms);
            self.adapters_dirty = true;
            return;
        }

        if (self.isDeviceObjectPath(path, adapter_id)) {
            self.tearDownForDeviceRemoval(path, now_mono_ms, false);
            self.adapters_dirty = true;
            return;
        }

        // Service or characteristic path: removal and dependent objects.
        self.deactivateSubscriptionsForCharacteristic(path);
        self.removePathRecords(path);
        // Remove characteristics whose service was removed and services whose device was removed.
        var index: usize = 0;
        while (index < self.characteristics.items.len) {
            if (std.mem.eql(u8, self.characteristics.items[index].service_path, path)) {
                const removed_path = self.characteristics.items[index].path;
                const copy = self.allocator.dupe(u8, removed_path) catch {
                    index += 1;
                    continue;
                };
                self.deactivateSubscriptionsForCharacteristic(copy);
                self.allocator.free(copy);
                const removed = self.characteristics.orderedRemove(index);
                self.allocator.free(removed.path);
                self.allocator.free(removed.service_path);
                self.allocator.free(removed.device_path);
                if (removed.value) |value| self.allocator.free(value);
                continue;
            }
            index += 1;
        }
        var service_index: usize = 0;
        while (service_index < self.services.items.len) {
            if (std.mem.eql(u8, self.services.items[service_index].device_path, path)) {
                const removed = self.services.orderedRemove(service_index);
                self.allocator.free(removed.path);
                self.allocator.free(removed.device_path);
                continue;
            }
            service_index += 1;
        }
        self.pending_finalize = true;
    }

    fn selectedAbsentAfterAdapterRemoval(self: *Host, adapter_id: []const u8, now_mono_ms: u64) void {
        for (self.selected.items) |*item| {
            if (!std.mem.eql(u8, item.id, adapter_id)) continue;
            self.emitSelectedAbsent(item, .adapter_absent, now_mono_ms);
        }
        for (self.enrollments.items) |*enrollment| {
            if (!std.mem.eql(u8, enrollment.adapter_id, adapter_id)) continue;
            if (enrollment.state == .connected or enrollment.state == .connecting or enrollment.was_connected) {
                self.tearDownConnected(enrollment, .adapter_disabled, now_mono_ms, true);
            }
        }
    }

    fn tearDownForDeviceRemoval(self: *Host, device_path: []const u8, now_mono_ms: u64, adapter_removed: bool) void {
        for (self.enrollments.items) |*enrollment| {
            if (!std.mem.eql(u8, enrollment.device_path, device_path)) continue;
            if (enrollment.state == .connected or enrollment.state == .connecting or enrollment.was_connected) {
                self.tearDownConnected(enrollment, .device_removed, now_mono_ms, true);
            }
            // A whole adapter outage does not revoke the owner's path binding.
            if (!adapter_removed) enrollment.rotation_pending = true;
            enrollment.state = if (enrollment.state == .backoff) .backoff else .stale;
            enrollment.reason = .device_removed;
            self.emitEndpointStatus(enrollment);
        }
        // Remove services and characteristics belonging to the device.
        var service_index: usize = 0;
        while (service_index < self.services.items.len) {
            if (std.mem.eql(u8, self.services.items[service_index].device_path, device_path)) {
                const removed = self.services.orderedRemove(service_index);
                self.allocator.free(removed.path);
                self.allocator.free(removed.device_path);
                continue;
            }
            service_index += 1;
        }
        var char_index: usize = 0;
        while (char_index < self.characteristics.items.len) {
            if (std.mem.eql(u8, self.characteristics.items[char_index].device_path, device_path)) {
                const removed_path = self.characteristics.items[char_index].path;
                const copy = self.allocator.dupe(u8, removed_path) catch {
                    char_index += 1;
                    continue;
                };
                self.allocator.free(copy);
                const removed = self.characteristics.orderedRemove(char_index);
                self.allocator.free(removed.path);
                self.allocator.free(removed.service_path);
                self.allocator.free(removed.device_path);
                if (removed.value) |value| self.allocator.free(value);
                continue;
            }
            char_index += 1;
        }
        for (self.enrollments.items) |*enrollment| {
            if (!std.mem.eql(u8, enrollment.device_path, device_path)) continue;
            for (enrollment.subscriptions.items) |*subscription| {
                if (subscription.char_path) |char_path| self.allocator.free(char_path);
                subscription.char_path = null;
                subscription.active = false;
                subscription.generation +%= 1;
            }
        }
        self.removePathRecords(device_path);
        self.pending_finalize = true;
    }

    fn applyDeviceInvalidated(self: *Host, record: *DeviceRecord, key: []const u8, outcome: *DeviceApplyOutcome) void {
        if (std.mem.eql(u8, key, "ManufacturerData")) {
            if (record.manufacturer.items.len != 0) {
                record.manufacturer.deinit(self.allocator);
                record.manufacturer = .empty;
                outcome.payload_changed = true;
            }
            outcome.activity = true;
        } else if (std.mem.eql(u8, key, "ServiceData")) {
            if (record.service_data.items.len != 0) {
                record.service_data.deinit(self.allocator);
                record.service_data = .empty;
                outcome.payload_changed = true;
            }
            outcome.activity = true;
        } else if (std.mem.eql(u8, key, "UUIDs")) {
            if (record.uuids.items.len != 0) {
                record.uuids.deinit(self.allocator);
                record.uuids = .empty;
                outcome.payload_changed = true;
            }
            outcome.activity = true;
        } else if (std.mem.eql(u8, key, "Name")) {
            if (record.name) |name| {
                self.allocator.free(name);
                record.name = null;
                outcome.payload_changed = true;
            }
            outcome.activity = true;
        } else if (std.mem.eql(u8, key, "RSSI")) {
            if (record.rssi != null) {
                record.rssi = null;
            }
            outcome.activity = true;
        } else if (std.mem.eql(u8, key, "Address") or std.mem.eql(u8, key, "AddressType")) {
            record.address_type = .unknown;
            outcome.identity_changed = true;
        } else if (std.mem.eql(u8, key, "Connected")) {
            if (record.connected) {
                record.connected = false;
                outcome.connected_changed = true;
                outcome.flags_changed = true;
            }
        } else if (std.mem.eql(u8, key, "Paired")) {
            if (record.paired) {
                record.paired = false;
                outcome.paired_changed = true;
                outcome.flags_changed = true;
            }
        } else if (std.mem.eql(u8, key, "Bonded")) {
            if (record.bonded) {
                record.bonded = false;
                outcome.bonded_changed = true;
                outcome.flags_changed = true;
            }
        } else if (std.mem.eql(u8, key, "Trusted")) {
            if (record.trusted) {
                record.trusted = false;
                outcome.flags_changed = true;
            }
        } else if (std.mem.eql(u8, key, "ServicesResolved")) {
            if (record.services_resolved) {
                record.services_resolved = false;
                outcome.services_resolved_changed = true;
                outcome.flags_changed = true;
            }
        }
    }

    fn handlePropertiesChanged(self: *Host, path: []const u8, body: []const u8, now_mono_ms: u64) void {
        var reader = codec.Reader.init(body);
        const interface = reader.readString(96) catch {
            self.stats.malformed_reports += 1;
            return;
        };
        const target = targetForInterface(interface);
        var bag = PropertyBag{};
        if (target != .skip) {
            self.parsePropsArray(&reader, target, &bag) catch |err| {
                if (err == error.Oversized) {
                    self.stats.oversized_fields += 1;
                } else {
                    self.stats.malformed_reports += 1;
                }
                return;
            };
        } else {
            codec.skipCompleteValue(&reader, "a{sv}") catch {
                self.stats.malformed_reports += 1;
                return;
            };
        }
        var invalidated = reader.readArray(4) catch {
            self.stats.malformed_reports += 1;
            return;
        };
        var invalidated_keys: [16][]const u8 = undefined;
        var invalidated_count: usize = 0;
        while (invalidated.reader.pos < invalidated.reader.end) {
            const key = invalidated.reader.readString(64) catch {
                self.stats.malformed_reports += 1;
                return;
            };
            if (invalidated_count < invalidated_keys.len) {
                invalidated_keys[invalidated_count] = key;
                invalidated_count += 1;
            }
        }
        invalidated.finish() catch {
            self.stats.malformed_reports += 1;
            return;
        };

        if (std.mem.eql(u8, interface, "org.bluez.Adapter1")) {
            const adapter = self.findAdapter(path) orelse return;
            if (!adapter.selected) return;
            if (bag.powered_set) adapter.powered = bag.powered;
            if (bag.blocked_set) adapter.blocked = bag.blocked;
            if (bag.discovering_set) adapter.discovering = bag.discovering;
            if (adapter.blocked or !adapter.powered) {
                adapter.scan_started_by_us = false;
                adapter.discovery_filter_set = false;
                adapter.active_scan_used = false;
            } else if (adapter.state == .blocked or adapter.state == .powered_off or adapter.state == .unauthorized or adapter.state == .disabled) {
                adapter.next_retry_mono_ms = 0;
                adapter.retry_backoff_ms = 0;
            }
            self.adapters_dirty = true;
            return;
        }
        if (std.mem.eql(u8, interface, "org.bluez.Device1")) {
            const device = self.findDevice(path) orelse return;
            var outcome = self.applyDeviceBag(device, &bag, false, true) catch |err| {
                if (err == error.Oversized) {
                    self.stats.oversized_fields += 1;
                } else {
                    self.stats.malformed_reports += 1;
                }
                return;
            };
            for (invalidated_keys[0..invalidated_count]) |key| {
                self.applyDeviceInvalidated(device, key, &outcome);
            }
            if (outcome.activity) device.last_seen_mono_ms = @max(device.last_seen_mono_ms, now_mono_ms);
            self.afterDeviceFlagChanges(device, outcome, now_mono_ms);
            if (outcome.payload_changed or outcome.identity_changed or outcome.flags_changed) {
                self.bindEnrollmentsToDevice(device, now_mono_ms, true);
            }
            if (outcome.activity or outcome.payload_changed or outcome.identity_changed or outcome.paired_changed or outcome.bonded_changed) {
                self.emitDeviceAfterApply(device, outcome, now_mono_ms);
            } else if (outcome.flags_changed) {
                self.pending_finalize = true;
            }
            return;
        }
        if (std.mem.eql(u8, interface, "org.bluez.GattCharacteristic1")) {
            const characteristic = self.findCharacteristic(path) orelse {
                self.stats.stale_notifications_dropped += 1;
                return;
            };
            if (bag.uuid_set) characteristic.uuid = bag.uuid;
            if (bag.flags_set) characteristic.flags = bag.flags;
            if (bag.object_path_set) {
                const copy = self.allocator.dupe(u8, bag.object_path_buf[0..bag.object_path_len]) catch return;
                self.allocator.free(characteristic.service_path);
                characteristic.service_path = copy;
            }
            for (invalidated_keys[0..invalidated_count]) |key| {
                if (std.mem.eql(u8, key, "Flags")) characteristic.flags = .{};
                if (std.mem.eql(u8, key, "Value")) {
                    if (characteristic.value) |value| {
                        self.allocator.free(value);
                        characteristic.value = null;
                    }
                }
            }
            if (bag.value_set) {
                if (bag.value_len > self.config.max_gatt_value_bytes) {
                    self.stats.oversized_fields += 1;
                    return;
                }
                const value_slice = bag.value_buf[0..bag.value_len];
                const copy = if (bag.value_len != 0) self.allocator.dupe(u8, value_slice) catch return else null;
                if (characteristic.value) |old| self.allocator.free(old);
                characteristic.value = copy;
                self.deliverGattNotification(characteristic, value_slice, now_mono_ms);
            }
            return;
        }
        if (std.mem.eql(u8, interface, "org.bluez.GattService1")) {
            const service = self.findService(path) orelse return;
            if (bag.uuid_set) service.uuid = bag.uuid;
            if (bag.primary_set) service.primary = bag.primary;
            if (bag.object_path_set) {
                const copy = self.allocator.dupe(u8, bag.object_path_buf[0..bag.object_path_len]) catch return;
                self.allocator.free(service.device_path);
                service.device_path = copy;
            }
            return;
        }
    }

    fn deliverGattNotification(self: *Host, characteristic: *CharacteristicRecord, value: []const u8, now_mono_ms: u64) void {
        if (value.len > self.config.max_gatt_value_bytes) {
            self.stats.oversized_fields += 1;
            return;
        }
        if (!characteristic.flags.notify and !characteristic.flags.indicate) {
            self.stats.stale_notifications_dropped += 1;
            return;
        }
        for (self.enrollments.items) |*enrollment| {
            if (enrollment.state != .connected) continue;
            if (!std.mem.eql(u8, enrollment.device_path, characteristic.device_path)) continue;
            const device = self.findDeviceConst(enrollment.device_path) orelse continue;
            if (!device.connected or !device.services_resolved) continue;
            if (!self.adapterReadyFor(enrollment) or !self.securityAllows(enrollment, device, characteristic, false)) continue;
            for (enrollment.subscriptions.items) |*subscription| {
                if (!subscription.active) continue;
                const char_path = subscription.char_path orelse continue;
                if (!std.mem.eql(u8, char_path, characteristic.path)) continue;
                if (!std.mem.eql(u8, &subscription.characteristic_uuid, &characteristic.uuid)) continue;
                if (subscription.generation != enrollment.generation) continue;
                const service = self.findService(characteristic.service_path) orelse continue;
                if (!std.mem.eql(u8, &service.uuid, &subscription.service_uuid)) continue;
                if (!std.mem.eql(u8, service.device_path, enrollment.device_path)) continue;
                self.queueGattDelivery(enrollment, characteristic, value, now_mono_ms, false) catch {
                    self.stats.callback_drops += 1;
                    return;
                };
                self.stats.gatt_notifications += 1;
                return;
            }
        }
        self.stats.stale_notifications_dropped += 1;
    }

    fn queueGattDelivery(self: *Host, enrollment: *const Enrollment, characteristic: *const CharacteristicRecord, value: []const u8, now_mono_ms: u64, fresh: bool) !void {
        const weight = @sizeOf(QueuedGatt) + value.len + enrollment.id.len + enrollment.integration_id.len + enrollment.external_device.len;
        if (self.callbacks.items.len >= self.config.max_callback_queue or self.callback_bytes + weight > self.config.max_callback_bytes) {
            self.stats.callback_drops += 1;
            return error.Busy;
        }
        const endpoint_copy = try self.allocator.dupe(u8, enrollment.id);
        errdefer self.allocator.free(endpoint_copy);
        const integration_copy = try self.allocator.dupe(u8, enrollment.integration_id);
        errdefer self.allocator.free(integration_copy);
        const external_copy = try self.allocator.dupe(u8, enrollment.external_device);
        errdefer self.allocator.free(external_copy);
        const value_copy = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(value_copy);
        const queued = QueuedGatt{
            .endpoint = endpoint_copy,
            .integration_id = integration_copy,
            .external_device = external_copy,
            .driver_index = enrollment.driver_index,
            .generation = enrollment.generation,
            .service_uuid = self.serviceUuidForCharacteristic(characteristic) orelse std.mem.zeroes([16]u8),
            .characteristic_uuid = characteristic.uuid,
            .value = value_copy,
            .receipt_mono_ms = now_mono_ms,
            .verified = enrollment.verified,
            .fresh = fresh,
            .weight = weight,
        };
        self.callbacks.append(self.allocator, .{ .gatt = queued }) catch {
            return error.OutOfMemory;
        };
        self.callback_bytes += weight;
    }

    fn serviceUuidForCharacteristic(self: *Host, characteristic: *const CharacteristicRecord) ?[16]u8 {
        const service = self.findService(characteristic.service_path) orelse return null;
        return service.uuid;
    }

    fn emitInitialReports(self: *Host, now_mono_ms: u64) void {
        for (self.devices.items) |*device| {
            if (!device.has_emitted) {
                self.emitDeviceReport(device, now_mono_ms, true);
            }
        }
    }

    fn findIndexEntry(self: *const Host, entry: BleIndexEntry) usize {
        for (self.index.entries, 0..) |candidate, index| {
            if (candidate.driver_index == entry.driver_index and std.mem.eql(u8, candidate.driver_id, entry.driver_id)) return index;
        }
        return 0;
    }

    fn emitDeviceReport(self: *Host, device: *DeviceRecord, now_mono_ms: u64, changed: bool) void {
        _ = now_mono_ms;
        var mfr_buf: [max_manufacturer_records_compile]h.BleManufacturerRecord = undefined;
        for (device.manufacturer.items, 0..) |*record, index| {
            mfr_buf[index] = .{ .company_id = record.company_id, .data = record.slice() };
        }
        var sd_buf: [max_service_data_entries_compile]h.BleServiceData = undefined;
        for (device.service_data.items, 0..) |*record, index| {
            sd_buf[index] = .{ .uuid = record.uuid, .data = record.slice() };
        }
        const report = h.BleReport{
            .address = device.address[0..],
            .address_type = device.address_type,
            .name = device.name,
            .service_uuids = device.uuids.items,
            .manufacturer_records = mfr_buf[0..device.manufacturer.items.len],
            .service_data = sd_buf[0..device.service_data.items.len],
            .rssi = device.rssi,
            .last_seen_mono_ms = device.last_seen_mono_ms,
        };

        var match_entries: [max_matches_stack]BleIndexEntry = undefined;
        const raw_matches = self.index.matchReport(report, &match_entries);
        var matches: [max_matches_stack]MatchedDriver = undefined;
        var source_indices: [max_matches_stack]usize = undefined;
        var match_count: usize = 0;
        for (raw_matches) |entry| {
            var duplicate = false;
            for (matches[0..match_count]) |existing| {
                if (existing.driver_index == entry.driver_index and std.mem.eql(u8, existing.driver_id, entry.driver_id)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;
            if (match_count >= matches.len) break;
            const source_index = self.findIndexEntry(entry);
            matches[match_count] = .{
                .driver_id = self.index.entries[source_index].driver_id,
                .driver_index = entry.driver_index,
                .selected = false,
            };
            source_indices[match_count] = source_index;
            match_count += 1;
        }

        const enrollment = self.findBoundEnrollment(device);
        var selected_index: ?usize = null;
        if (enrollment) |bound| {
            for (matches[0..match_count], source_indices[0..match_count]) |matched, source| {
                if (matched.driver_index == bound.driver_index and std.mem.eql(u8, matched.driver_id, bound.integration_id)) {
                    selected_index = source;
                    break;
                }
            }
        }
        if (selected_index == null and match_count == 1) selected_index = source_indices[0];
        const selection_required = match_count > 1 and selected_index == null;
        for (matches[0..match_count], source_indices[0..match_count]) |*matched, source| {
            matched.selected = if (selected_index) |selected| selected == source else false;
        }
        const endpoint_slice: ?[]const u8 = if (enrollment) |bound| bound.id else null;
        const integration_slice: ?[]const u8 = if (enrollment) |bound| bound.integration_id else null;
        const external_slice: ?[]const u8 = if (enrollment) |bound| bound.external_device else null;
        const verified = if (enrollment) |bound| bound.verified else false;
        const meta = ReportMeta{
            .device_key = device.path,
            .endpoint = endpoint_slice,
            .external_device = external_slice,
            .verified = verified,
            .unverified_sensor = !verified,
            .raw_address_sensitive = true,
            .last_seen_mono_ms = device.last_seen_mono_ms,
        };

        if (match_count == 0) {
            self.stats.reports_unmatched += 1;
            device.has_emitted = true;
            return;
        }
        self.stats.reports_matched += 1;
        if (!changed) {
            self.stats.duplicate_reports += 1;
            self.stats.freshness_events += 1;
            if (self.hooks.on_freshness) |hook| {
                hook(self.hooks.context, .{
                    .report = report,
                    .meta = meta,
                    .matches = matches[0..match_count],
                });
            }
            return;
        }
        device.has_emitted = true;
        self.stats.reports_emitted += 1;
        self.queueDeviceReport(device, source_indices[0..match_count], selected_index, selection_required, endpoint_slice, integration_slice, external_slice, verified) catch {
            self.stats.callback_drops += 1;
        };
    }

    fn queueDeviceReport(
        self: *Host,
        device: *const DeviceRecord,
        source_indices: []const usize,
        selected_index: ?usize,
        selection_required: bool,
        endpoint: ?[]const u8,
        integration_id: ?[]const u8,
        external_device: ?[]const u8,
        verified: bool,
    ) !void {
        const estimate = @sizeOf(QueuedReport) +
            device.uuids.items.len * @sizeOf([16]u8) +
            device.manufacturer.items.len * @sizeOf(OwnedManufacturer) +
            device.service_data.items.len * @sizeOf(OwnedServiceData) +
            (if (device.name) |name| name.len else 0) +
            source_indices.len * @sizeOf(usize) +
            device.path.len +
            (if (endpoint) |value| value.len else 0) +
            (if (integration_id) |id| id.len else 0) +
            (if (external_device) |external| external.len else 0);
        if (self.callbacks.items.len >= self.config.max_callback_queue or self.callback_bytes + estimate > self.config.max_callback_bytes) {
            return error.Busy;
        }
        var queued = QueuedReport{
            .owned = .{
                .address = device.address,
                .address_type = device.address_type,
                .rssi = device.rssi,
                .last_seen_mono_ms = device.last_seen_mono_ms,
            },
            .matched_indices = &.{},
            .selected_index = selected_index,
            .selection_required = selection_required,
            .device_key = &.{},
            .endpoint = null,
            .integration_id = null,
            .external_device = null,
            .verified = verified,
            .weight = estimate,
        };
        errdefer queued.deinit(self.allocator);
        if (device.name) |name| queued.owned.name = self.allocator.dupe(u8, name) catch return error.OutOfMemory;
        if (device.uuids.items.len != 0) {
            const copy = self.allocator.alloc([16]u8, device.uuids.items.len) catch return error.OutOfMemory;
            @memcpy(copy, device.uuids.items);
            queued.owned.uuids = copy;
        }
        if (device.manufacturer.items.len != 0) {
            const copy = self.allocator.alloc(OwnedManufacturer, device.manufacturer.items.len) catch return error.OutOfMemory;
            @memcpy(copy, device.manufacturer.items);
            queued.owned.manufacturer = copy;
        }
        if (device.service_data.items.len != 0) {
            const copy = self.allocator.alloc(OwnedServiceData, device.service_data.items.len) catch return error.OutOfMemory;
            @memcpy(copy, device.service_data.items);
            queued.owned.service_data = copy;
        }
        const indices = self.allocator.dupe(usize, source_indices) catch return error.OutOfMemory;
        queued.matched_indices = indices;
        queued.device_key = self.allocator.dupe(u8, device.path) catch return error.OutOfMemory;
        if (endpoint) |value| queued.endpoint = self.allocator.dupe(u8, value) catch return error.OutOfMemory;
        if (integration_id) |id| queued.integration_id = self.allocator.dupe(u8, id) catch return error.OutOfMemory;
        if (external_device) |external| queued.external_device = self.allocator.dupe(u8, external) catch return error.OutOfMemory;
        self.callbacks.append(self.allocator, .{ .report = queued }) catch return error.OutOfMemory;
        self.callback_bytes += estimate;
    }

    fn encodeDiscoveryFilter(self: *Host) h.DriverError![]const u8 {
        const writer = &self.scratch_writer;
        writer.buf.clearRetainingCapacity();
        const array_start = writer.beginArray(8) catch return error.OutOfMemory;
        // Transport
        writer.alignTo(8) catch return error.OutOfMemory;
        writer.writeString("Transport") catch return error.OutOfMemory;
        writer.writeVariantHeader("s") catch return error.OutOfMemory;
        writer.writeString(self.scan.transport) catch return error.OutOfMemory;
        // DuplicateData
        writer.alignTo(8) catch return error.OutOfMemory;
        writer.writeString("DuplicateData") catch return error.OutOfMemory;
        writer.writeVariantHeader("b") catch return error.OutOfMemory;
        writer.writeBool(self.scan.duplicate_data) catch return error.OutOfMemory;
        // Discoverable
        writer.alignTo(8) catch return error.OutOfMemory;
        writer.writeString("Discoverable") catch return error.OutOfMemory;
        writer.writeVariantHeader("b") catch return error.OutOfMemory;
        writer.writeBool(self.scan.discoverable) catch return error.OutOfMemory;
        if (self.scan.rssi) |rssi| {
            writer.alignTo(8) catch return error.OutOfMemory;
            writer.writeString("RSSI") catch return error.OutOfMemory;
            writer.writeVariantHeader("n") catch return error.OutOfMemory;
            writer.writeI16(rssi) catch return error.OutOfMemory;
        }
        if (self.scan.pathloss) |pathloss| {
            writer.alignTo(8) catch return error.OutOfMemory;
            writer.writeString("Pathloss") catch return error.OutOfMemory;
            writer.writeVariantHeader("q") catch return error.OutOfMemory;
            writer.writeU16(pathloss) catch return error.OutOfMemory;
        }
        if (self.scan.pattern) |pattern| {
            writer.alignTo(8) catch return error.OutOfMemory;
            writer.writeString("Pattern") catch return error.OutOfMemory;
            writer.writeVariantHeader("s") catch return error.OutOfMemory;
            writer.writeString(pattern) catch return error.OutOfMemory;
        }
        if (self.scan.uuids.items.len != 0) {
            writer.alignTo(8) catch return error.OutOfMemory;
            writer.writeString("UUIDs") catch return error.OutOfMemory;
            writer.writeVariantHeader("as") catch return error.OutOfMemory;
            const uuids_start = writer.beginArray(4) catch return error.OutOfMemory;
            for (self.scan.uuids.items) |uuid| {
                writer.writeString(uuid) catch return error.OutOfMemory;
            }
            writer.endArray(uuids_start) catch return error.OutOfMemory;
        }
        writer.endArray(array_start) catch return error.OutOfMemory;
        return writer.items();
    }

    fn classifyAdapterFailure(self: *Host, adapter: *AdapterRecord, reply: Reply, now_mono_ms: u64) void {
        _ = self;
        if (reply.transport_error) |err| {
            if (err == error.Unauthorized) {
                adapter.state = .unauthorized;
                adapter.reason = .unauthorized;
            } else {
                adapter.state = .absent;
                adapter.reason = .bluez_unavailable;
            }
        } else if (nameIsBlocked(reply.error_name)) {
            adapter.state = .blocked;
            adapter.reason = .adapter_blocked;
        } else if (nameIsUnauthorized(reply.error_name)) {
            adapter.state = .unauthorized;
            adapter.reason = .unauthorized;
        } else if (std.mem.endsWith(u8, reply.error_name, ".DoesNotExist")) {
            adapter.state = .absent;
            adapter.reason = .adapter_absent;
        } else if (std.mem.endsWith(u8, reply.error_name, ".NotReady") or std.mem.endsWith(u8, reply.error_name, ".NotPowered")) {
            adapter.state = .powered_off;
            adapter.reason = .adapter_powered_off;
        } else {
            adapter.state = .disabled;
            adapter.reason = .discovery_failed;
        }
        adapter.scan_started_by_us = false;
        adapter.active_scan_used = false;
        adapter.discovery_filter_set = false;
        if (adapter.retry_backoff_ms == 0) {
            adapter.retry_backoff_ms = adapterRetryBase(reply);
        } else {
            adapter.retry_backoff_ms = @min(adapter.retry_backoff_ms *| 2, 60_000);
        }
        adapter.next_retry_mono_ms = now_mono_ms +| adapter.retry_backoff_ms;
    }

    fn adapterRetryBase(reply: Reply) u64 {
        _ = reply;
        return 1000;
    }

    fn configureAdapterRecord(self: *Host, adapter: *AdapterRecord, now_mono_ms: u64) void {
        if (!adapter.selected) return;
        if (!self.scan_enabled) {
            adapter.state = .ready;
            adapter.reason = .none;
            adapter.active_scan_used = false;
            return;
        }
        if (self.scan.passive_only) {
            adapter.state = .disabled;
            adapter.reason = .passive_scan_unsupported;
            adapter.active_scan_used = false;
            adapter.scan_started_by_us = false;
            adapter.discovery_filter_set = false;
            return;
        }
        if (adapter.blocked) {
            adapter.state = .blocked;
            adapter.reason = .adapter_blocked;
            adapter.active_scan_used = false;
            adapter.scan_started_by_us = false;
            adapter.discovery_filter_set = false;
            return;
        }
        if (!adapter.powered) {
            adapter.state = .powered_off;
            adapter.reason = .adapter_powered_off;
            adapter.active_scan_used = false;
            adapter.scan_started_by_us = false;
            adapter.discovery_filter_set = false;
            return;
        }
        if (!adapter.discovery_filter_set) {
            const body = self.encodeDiscoveryFilter() catch {
                adapter.state = .disabled;
                adapter.reason = .discovery_failed;
                return;
            };
            const reply = self.callMethod("org.bluez", adapter.path, "org.bluez.Adapter1", "SetDiscoveryFilter", "a{sv}", body, self.config.call_timeout_ms);
            if (reply.transport_error != null or reply.error_name.len != 0) {
                self.stats.adapter_start_failures += 1;
                if (replyTransportUnauthorized(reply) or nameIsUnauthorized(reply.error_name) or nameIsBlocked(reply.error_name)) {
                    self.stats.adapter_start_denied += 1;
                }
                self.classifyAdapterFailure(adapter, reply, now_mono_ms);
                return;
            }
            adapter.discovery_filter_set = true;
        }
        if (!adapter.scan_started_by_us) {
            self.stats.adapter_start_attempts += 1;
            const reply = self.callMethod("org.bluez", adapter.path, "org.bluez.Adapter1", "StartDiscovery", "", &.{}, self.config.call_timeout_ms);
            if (reply.transport_error != null or reply.error_name.len != 0) {
                if (std.mem.endsWith(u8, reply.error_name, ".InProgress") or std.mem.endsWith(u8, reply.error_name, ".AlreadyExists")) {
                    // Another client owns discovery; BlueZ merges client filters.
                    // We listen and locally re-check every report, and must not
                    // release a session we did not start.
                    adapter.state = .ready;
                    adapter.reason = .none;
                    adapter.scan_started_by_us = false;
                    adapter.active_scan_used = false;
                    adapter.next_retry_mono_ms = 0;
                    return;
                }
                self.stats.adapter_start_failures += 1;
                if (replyTransportUnauthorized(reply) or nameIsUnauthorized(reply.error_name) or nameIsBlocked(reply.error_name)) {
                    self.stats.adapter_start_denied += 1;
                }
                self.classifyAdapterFailure(adapter, reply, now_mono_ms);
                return;
            }
            adapter.scan_started_by_us = true;
            adapter.active_scan_used = true;
            adapter.discovering = true;
            adapter.state = .scanning;
            adapter.reason = .none;
            adapter.next_retry_mono_ms = 0;
            adapter.retry_backoff_ms = 0;
            return;
        }
        adapter.state = .scanning;
        adapter.reason = .none;
        adapter.active_scan_used = true;
    }

    fn configureAdapters(self: *Host, now_mono_ms: u64) void {
        var any_absent = false;
        for (self.selected.items) |*item| {
            const adapter = self.findAdapterById(item.id) orelse {
                const reason: DisabledReason = if (!self.session_connected) .bus_disconnected else if (!self.bluez_available) .bluez_unavailable else .adapter_absent;
                self.emitSelectedAbsent(item, reason, now_mono_ms);
                if (reason == .adapter_absent) any_absent = true;
                continue;
            };
            if (adapter.state != .scanning and adapter.state != .ready and adapter.next_retry_mono_ms > now_mono_ms) {
                self.emitAdapterStatusDedup(adapter);
                continue;
            }
            self.configureAdapterRecord(adapter, now_mono_ms);
            self.emitAdapterStatusDedup(adapter);
        }
        if (any_absent and self.bluez_available) {
            self.resync_needed = true;
            if (self.next_bluez_retry_mono_ms <= now_mono_ms) {
                self.next_bluez_retry_mono_ms = now_mono_ms + self.config.retry_base_ms;
            }
        }
    }

    fn emitAdapterStatusDedup(self: *Host, adapter: *const AdapterRecord) void {
        for (self.selected.items) |*item| {
            if (!std.mem.eql(u8, item.id, adapter.id)) continue;
            if (item.last_status_valid and
                item.last_state == adapter.state and
                item.last_reason == adapter.reason and
                item.last_active_scan_used == adapter.active_scan_used and
                item.last_started_by_us == adapter.scan_started_by_us and
                item.last_status_valid)
            {
                return;
            }
            item.last_status_valid = true;
            item.last_state = adapter.state;
            item.last_reason = adapter.reason;
            item.last_active_scan_used = adapter.active_scan_used;
            item.last_started_by_us = adapter.scan_started_by_us;
            break;
        }
        self.emitAdapterStatus(adapter);
    }

    fn runAdapterTimers(self: *Host, now_mono_ms: u64) void {
        for (self.adapters.items) |*adapter| {
            if (!adapter.selected) continue;
            if (adapter.next_retry_mono_ms == 0 or now_mono_ms < adapter.next_retry_mono_ms) continue;
            if (adapter.state == .scanning or adapter.state == .ready) continue;
            self.configureAdapterRecord(adapter, now_mono_ms);
            self.emitAdapterStatusDedup(adapter);
        }
    }

    fn runEndpointTimers(self: *Host, now_mono_ms: u64) void {
        self.processPendingEndpoints(now_mono_ms);
    }

    fn checkConnectingTimeouts(self: *Host, now_mono_ms: u64) void {
        for (self.enrollments.items) |*enrollment| {
            if (enrollment.state != .connecting) continue;
            if (now_mono_ms < enrollment.connect_deadline_mono_ms) continue;
            const device = self.findDevice(enrollment.device_path);
            if (device) |record| {
                if (record.connected and record.services_resolved) {
                    self.finalizeConnected(now_mono_ms, enrollment) catch {};
                    continue;
                }
            }
            self.stats.connect_failures += 1;
            self.tearDownConnected(enrollment, .call_failed, now_mono_ms, true);
        }
    }

    fn processPendingEndpoints(self: *Host, now_mono_ms: u64) void {
        for (self.enrollments.items) |*enrollment| {
            const device = self.findDevice(enrollment.device_path) orelse continue;
            if (enrollment.state == .connecting) {
                if (device.connected and device.services_resolved) {
                    self.finalizeConnected(now_mono_ms, enrollment) catch {};
                } else if (now_mono_ms >= enrollment.connect_deadline_mono_ms) {
                    self.stats.connect_failures += 1;
                    self.tearDownConnected(enrollment, .call_failed, now_mono_ms, true);
                }
                continue;
            }
            if (enrollment.state == .backoff and enrollment.auto_reconnect and now_mono_ms >= enrollment.next_retry_mono_ms) {
                _ = self.attemptConnectInternal(now_mono_ms, enrollment) catch {};
            }
        }
    }

    fn requireReconciliation(self: *Host, enrollment: *Enrollment, now_mono_ms: u64) void {
        if (enrollment.rotation_pending and enrollment.reason == .rotation_required) return;
        enrollment.rotation_pending = true;
        self.tearDownConnected(enrollment, .rotation_required, now_mono_ms, true);
    }

    // Called only after evidence or an explicit rotation proof was checked.
    fn bindDevice(self: *Host, enrollment: *Enrollment, device: *const DeviceRecord, now_mono_ms: u64) error{OutOfMemory}!void {
        const path_changed = !std.mem.eql(u8, enrollment.device_path, device.path);
        const path = if (path_changed) try self.allocator.dupe(u8, device.path) else null;
        errdefer if (path) |copy| self.allocator.free(copy);
        const adapter = if (!std.mem.eql(u8, enrollment.adapter_id, device.adapter_id))
            try self.allocator.dupe(u8, device.adapter_id)
        else
            null;
        const identity_changed = enrollment.bound_address_type != device.address_type or !std.mem.eql(u8, &device.address, &enrollment.bound_address);
        if ((path_changed or identity_changed) and (enrollment.state == .connected or enrollment.state == .connecting)) {
            self.tearDownConnected(enrollment, .device_removed, now_mono_ms, true);
        }
        if (path) |copy| {
            self.allocator.free(enrollment.device_path);
            enrollment.device_path = copy;
        }
        if (adapter) |copy| {
            self.allocator.free(enrollment.adapter_id);
            enrollment.adapter_id = copy;
        }
        enrollment.bound_address = device.address;
        enrollment.bound_address_type = device.address_type;
        enrollment.rotation_pending = false;
    }

    fn bindEnrollmentsToDevice(self: *Host, device: *DeviceRecord, now_mono_ms: u64, emit_now: bool) void {
        if (!emit_now) return; // The full snapshot is reconciled as a whole.
        for (self.enrollments.items) |*enrollment| {
            if (!enrollment.matchesBinding(device)) {
                if (std.mem.eql(u8, enrollment.device_path, device.path)) self.requireReconciliation(enrollment, now_mono_ms);
                continue;
            }
            if (!std.mem.eql(u8, enrollment.adapter_id, device.adapter_id)) {
                // Only migrate to another selected adapter when the old adapter no
                // longer exposes a device with this bound address (avoids merging
                // the same address reported by two adapters).
                var old_adapter_present = false;
                for (self.devices.items) |*existing| {
                    if (existing == device) continue;
                    if (!std.mem.eql(u8, existing.adapter_id, enrollment.adapter_id)) continue;
                    if (enrollment.matchesBinding(existing)) {
                        old_adapter_present = true;
                        break;
                    }
                }
                if (old_adapter_present) continue;
            }
            self.bindDevice(enrollment, device, now_mono_ms) catch continue;
            if ((enrollment.state == .stale or enrollment.state == .backoff) and enrollment.reason == .device_removed) {
                if (enrollment.auto_reconnect) {
                    enrollment.state = .backoff;
                    enrollment.reason = .device_removed;
                    enrollment.next_retry_mono_ms = @min(enrollment.next_retry_mono_ms, now_mono_ms);
                    self.pending_finalize = true;
                }
            }
        }
    }

    fn attemptConnectInternal(self: *Host, now_mono_ms: u64, enrollment: *Enrollment) h.DriverError!void {
        if (!self.session_connected or !self.bluez_available) {
            enrollment.state = .backoff;
            enrollment.reason = .bluez_restart;
            enrollment.next_retry_mono_ms = now_mono_ms + self.config.reconnect_base_ms;
            self.emitEndpointStatus(enrollment);
            return error.Offline;
        }
        if (enrollment.rotation_pending) {
            enrollment.state = .failed;
            enrollment.reason = .rotation_required;
            enrollment.next_retry_mono_ms = 0;
            self.emitEndpointStatus(enrollment);
            return error.Unauthorized;
        }
        const adapter = self.findAdapterById(enrollment.adapter_id) orelse {
            self.stats.connect_failures += 1;
            self.scheduleEndpointBackoff(enrollment, .adapter_disabled, now_mono_ms);
            return error.Offline;
        };
        if (!adapter.selected or adapter.blocked or !adapter.powered) {
            self.stats.connect_failures += 1;
            self.scheduleEndpointBackoff(enrollment, .adapter_disabled, now_mono_ms);
            return error.Offline;
        }
        const device = self.findDevice(enrollment.device_path) orelse {
            self.stats.connect_failures += 1;
            self.scheduleEndpointBackoff(enrollment, .device_removed, now_mono_ms);
            return error.Offline;
        };
        // Check the binding even on the already-connected fast path.
        if (!self.securityAllows(enrollment, device, null, false)) {
            self.stats.security_rejections += 1;
            if (!enrollment.isBoundTo(device)) {
                self.requireReconciliation(enrollment, now_mono_ms);
                return error.Unauthorized;
            }
            enrollment.state = .failed;
            enrollment.reason = .security_rejected;
            enrollment.next_retry_mono_ms = 0;
            self.emitEndpointStatus(enrollment);
            return error.Unauthorized;
        }
        if (enrollment.state == .connected and device.connected and device.services_resolved) return;
        if (self.countConnections(enrollment) >= self.config.max_connections) {
            self.stats.connection_limit_rejections += 1;
            return error.Busy;
        }
        self.stats.connect_attempts += 1;
        enrollment.state = .connecting;
        enrollment.reason = .none;
        enrollment.generation +%= 1;
        enrollment.connect_deadline_mono_ms = now_mono_ms + self.config.connect_timeout_ms;
        for (enrollment.subscriptions.items) |*subscription| {
            if (subscription.char_path) |char_path| self.allocator.free(char_path);
            subscription.char_path = null;
            subscription.active = false;
        }
        self.emitEndpointStatus(enrollment);

        if (device.connected and device.services_resolved) {
            try self.finalizeConnected(now_mono_ms, enrollment);
            return;
        }
        if (device.connected) return;

        const timeout = self.config.connect_timeout_ms;
        const reply = self.callMethod("org.bluez", device.path, "org.bluez.Device1", "Connect", "", &.{}, timeout);
        if (reply.transport_error != null or reply.error_name.len != 0) {
            const mapped = mapDbusError(reply);
            if (std.mem.endsWith(u8, reply.error_name, ".AlreadyConnected")) {
                device.connected = true;
            } else {
                self.stats.connect_failures += 1;
                if (mapped == error.Unauthorized) {
                    enrollment.state = .failed;
                    enrollment.reason = .security_rejected;
                    enrollment.next_retry_mono_ms = 0;
                    enrollment.connect_deadline_mono_ms = 0;
                    for (enrollment.subscriptions.items) |*subscription| {
                        if (subscription.char_path) |char_path| self.allocator.free(char_path);
                        subscription.char_path = null;
                        subscription.active = false;
                    }
                    self.emitEndpointStatus(enrollment);
                    return error.Unauthorized;
                }
                self.tearDownConnected(enrollment, .connect_failed, now_mono_ms, true);
                return mapped;
            }
        } else {
            device.connected = true;
        }
        self.drainBusEvents(now_mono_ms, self.config.max_events_per_tick);
        if (!self.session_connected) return error.Offline;
        const refreshed = self.findDevice(enrollment.device_path) orelse return error.Offline;
        if (!enrollment.isBoundTo(refreshed)) return error.Unauthorized;
        if (refreshed.services_resolved) {
            try self.finalizeConnected(now_mono_ms, enrollment);
        }
    }

    fn scheduleEndpointBackoff(self: *Host, enrollment: *Enrollment, reason: EndpointReason, now_mono_ms: u64) void {
        if (enrollment.backoff_ms == 0) {
            enrollment.backoff_ms = self.config.reconnect_base_ms;
        } else {
            enrollment.backoff_ms = @min(enrollment.backoff_ms *| 2, self.config.max_backoff_ms);
        }
        enrollment.state = .backoff;
        enrollment.reason = reason;
        enrollment.next_retry_mono_ms = now_mono_ms +| enrollment.backoff_ms;
        enrollment.connect_deadline_mono_ms = 0;
        self.emitEndpointStatus(enrollment);
    }

    fn securityAllows(self: *const Host, enrollment: *const Enrollment, device: *const DeviceRecord, characteristic: ?*const CharacteristicRecord, for_write: bool) bool {
        _ = self;
        if (enrollment.security.require_paired or enrollment.security.require_encryption) {
            if (!device.paired) return false;
        }
        if (!enrollment.isBoundTo(device)) return false;
        if (characteristic) |record| {
            // BlueZ enforces the negotiated ATT encryption/authentication
            // level on the actual method. Never substitute Trusted for pairing.
            if (!device.paired and (if (for_write) record.flags.encrypt_write else
                record.flags.encrypt_read or record.flags.encrypt_notify)) return false;
        }
        return true;
    }

    fn needsPairing(self: *Host, enrollment: *const Enrollment) bool {
        for (self.characteristics.items) |*characteristic| {
            if (!characteristic.flags.encrypt_read and !characteristic.flags.encrypt_notify and
                !(enrollment.writes_enabled and characteristic.flags.encrypt_write)) continue;
            if (!std.mem.eql(u8, characteristic.device_path, enrollment.device_path)) continue;
            const service = self.findService(characteristic.service_path) orelse continue;
            if (!std.mem.eql(u8, service.device_path, enrollment.device_path)) continue;
            const matches = self.index.service_map.get(@bitCast(service.uuid)) orelse continue;
            for (matches.items) |index| {
                if (self.index.entries[index].driver_index == enrollment.driver_index) return true;
            }
        }
        return false;
    }

    fn pairDevice(self: *Host, device: *DeviceRecord, now: u64) h.DriverError!*DeviceRecord {
        if (device.paired and (device.address_type != .random or device.bonded)) return device;
        if (!self.session_connected or !self.bluez_available) return error.Offline;
        // Pair can queue removal, replacement and security signals. No pointer
        // into the device table may survive processing those signals.
        var path_buf: [max_path_len]u8 = undefined;
        const path = path_buf[0..device.path.len];
        @memcpy(path, device.path);
        const generation = device.generation;
        self.stats.pair_attempts += 1;
        errdefer self.stats.pair_failures += 1;
        const reply = self.callMethod("org.bluez", path, "org.bluez.Device1", "Pair", "", &.{}, self.config.connect_timeout_ms);
        if (reply.transport_error != null or reply.error_name.len != 0) return mapDbusError(reply);
        self.drainBusEvents(now, self.config.max_events_per_tick);
        if (!self.session_connected or !self.bluez_available or self.pending_owner_lost) return error.Offline;
        const refreshed = self.findDevice(path) orelse return error.Offline;
        if (refreshed.generation != generation or !refreshed.paired) return error.Unauthorized;
        return refreshed;
    }

    fn finalizeConnected(self: *Host, now_mono_ms: u64, enrollment: *Enrollment) h.DriverError!void {
        var device = self.findDevice(enrollment.device_path) orelse return error.Offline;
        if (!device.connected or !device.services_resolved) return error.Offline;
        if (enrollment.pair_if_required) {
            enrollment.pair_if_required = false;
            if (!enrollment.isBoundTo(device)) return error.Unauthorized;
            if (self.needsPairing(enrollment)) {
                enrollment.security = .{ .require_paired = true, .require_encryption = true };
                device = self.pairDevice(device, now_mono_ms) catch |err| {
                    self.handleSecurityFailurePublic(enrollment, now_mono_ms);
                    return err;
                };
                if (!device.connected or !device.services_resolved or !self.adapterReadyFor(enrollment)) return error.Offline;
            }
        }
        if (!self.securityAllows(enrollment, device, null, false)) {
            self.stats.security_rejections += 1;
            self.handleSecurityFailure(enrollment, now_mono_ms);
            return error.Unauthorized;
        }
        enrollment.state = .connected;
        enrollment.reason = .none;
        enrollment.was_connected = true;
        enrollment.backoff_ms = 0;
        enrollment.next_retry_mono_ms = 0;
        enrollment.connect_deadline_mono_ms = 0;

        // Re-resolve every characteristic object path before resubscribing.
        for (enrollment.subscriptions.items) |*subscription| {
            if (subscription.char_path) |char_path| {
                self.allocator.free(char_path);
                subscription.char_path = null;
            }
            subscription.active = false;
            const characteristic = self.resolveCharacteristic(enrollment.device_path, subscription.service_uuid, subscription.characteristic_uuid) orelse continue;
            if (!characteristic.flags.notify and !characteristic.flags.indicate) continue;
            if (!self.securityAllows(enrollment, device, characteristic, false)) continue;
            const reply = self.callMethod("org.bluez", characteristic.path, "org.bluez.GattCharacteristic1", "StartNotify", "", &.{}, self.config.call_timeout_ms);
            if (reply.transport_error != null or reply.error_name.len != 0) {
                if (replyTransportUnauthorized(reply) or nameIsUnauthorized(reply.error_name)) {
                    self.stats.security_rejections += 1;
                    self.handleSecurityFailure(enrollment, now_mono_ms);
                    return error.Unauthorized;
                }
                continue;
            }
            subscription.char_path = self.allocator.dupe(u8, characteristic.path) catch return error.OutOfMemory;
            subscription.active = true;
            subscription.generation = enrollment.generation;
            self.stats.gatt_subscribes += 1;
        }

        // Fresh reads after connect or BlueZ recovery for known read characteristics.
        var read_refs: [max_known_reads_compile * 2]CharRef = undefined;
        var read_count: usize = 0;
        for (enrollment.known_reads.items) |ref| {
            if (read_count < read_refs.len) {
                read_refs[read_count] = ref;
                read_count += 1;
            }
        }
        for (enrollment.subscriptions.items) |subscription| {
            const characteristic = self.resolveCharacteristic(enrollment.device_path, subscription.service_uuid, subscription.characteristic_uuid) orelse continue;
            if (!characteristic.flags.read) continue;
            var exists = false;
            for (read_refs[0..read_count]) |ref| {
                if (std.mem.eql(u8, &ref.service_uuid, &subscription.service_uuid) and
                    std.mem.eql(u8, &ref.characteristic_uuid, &subscription.characteristic_uuid)) {
                    exists = true;
                    break;
                }
            }
            if (!exists and read_count < read_refs.len) {
                read_refs[read_count] = .{
                    .service_uuid = subscription.service_uuid,
                    .characteristic_uuid = subscription.characteristic_uuid,
                };
                read_count += 1;
            }
        }
        for (read_refs[0..read_count]) |ref| {
            const characteristic = self.resolveCharacteristic(enrollment.device_path, ref.service_uuid, ref.characteristic_uuid) orelse continue;
            if (!characteristic.flags.read) continue;
            if (!self.securityAllows(enrollment, device, characteristic, false)) continue;
            const length = self.readCharacteristicInternal(enrollment, characteristic, now_mono_ms) catch |err| {
                if (err == error.Unauthorized) {
                    self.stats.security_rejections += 1;
                    self.handleSecurityFailure(enrollment, now_mono_ms);
                    return error.Unauthorized;
                }
                continue;
            };
            self.queueGattDelivery(enrollment, characteristic, self.gatt_buf[0..length], now_mono_ms, true) catch {};
        }
        self.emitEndpointStatus(enrollment);
    }

    fn handleSecurityFailure(self: *Host, enrollment: *Enrollment, now_mono_ms: u64) void {
        _ = now_mono_ms;
        enrollment.generation +%= 1;
        for (enrollment.subscriptions.items) |*subscription| {
            if (subscription.char_path) |char_path| self.allocator.free(char_path);
            subscription.char_path = null;
            subscription.active = false;
            subscription.generation +%= 1;
        }
        enrollment.state = .failed;
        enrollment.reason = .security_rejected;
        enrollment.backoff_ms = 0;
        enrollment.next_retry_mono_ms = 0;
        enrollment.connect_deadline_mono_ms = 0;
        enrollment.was_connected = false;
        self.emitEndpointStatus(enrollment);
    }

    fn releaseAllSessions(self: *Host) void {
        self.stopOurSessionsBestEffort();
    }

    fn stopOurSessionsBestEffort(self: *Host) void {
        if (!self.session_connected) return;
        for (self.adapters.items) |*adapter| {
            if (!adapter.selected) continue;
            if (!adapter.scan_started_by_us) continue;
            const reply = self.callMethod("org.bluez", adapter.path, "org.bluez.Adapter1", "StopDiscovery", "", &.{}, self.config.call_timeout_ms);
            if (!self.session_connected) return;
            if (reply.error_name.len == 0 and reply.transport_error == null) self.stats.discovery_stops += 1;
            adapter.scan_started_by_us = false;
            adapter.discovery_filter_set = false;
            adapter.active_scan_used = false;
        }
    }

    fn emitAllSelectedUnavailable(self: *Host, reason: DisabledReason, now_mono_ms: u64) void {
        for (self.selected.items) |*item| {
            if (self.findAdapterById(item.id)) |adapter| {
                adapter.state = .absent;
                adapter.reason = reason;
                adapter.scan_started_by_us = false;
                adapter.discovery_filter_set = false;
                adapter.active_scan_used = false;
                adapter.next_retry_mono_ms = now_mono_ms;
                self.emitAdapterStatus(adapter);
            } else {
                self.emitSelectedAbsent(item, reason, now_mono_ms);
            }
        }
    }

    fn emitSelectedAbsent(self: *Host, item: *SelectedAdapter, reason: DisabledReason, now_mono_ms: u64) void {
        _ = now_mono_ms;
        const status = AdapterStatus{
            .adapter_id = item.id,
            .state = .absent,
            .reason = reason,
        };
        if (item.last_status_valid and item.last_state == status.state and item.last_reason == status.reason and
            item.last_active_scan_used == status.active_scan_used and item.last_started_by_us == status.scan_started_by_us) return;
        item.last_status_valid = true;
        item.last_state = status.state;
        item.last_reason = status.reason;
        item.last_active_scan_used = status.active_scan_used;
        item.last_started_by_us = status.scan_started_by_us;
        self.emitAdapterStatusValue(status);
    }

    fn tearDownConnected(self: *Host, enrollment: *Enrollment, reason: EndpointReason, now_mono_ms: u64, preserve_intent: bool) void {
        const was_active = enrollment.state == .connected or enrollment.state == .connecting;
        enrollment.generation +%= 1;
        for (enrollment.subscriptions.items) |*subscription| {
            if (subscription.char_path) |char_path| self.allocator.free(char_path);
            subscription.char_path = null;
            subscription.active = false;
            subscription.generation +%= 1;
        }
        if (!preserve_intent) {
            enrollment.subscriptions.deinit(self.allocator);
            enrollment.subscriptions = .empty;
            enrollment.known_reads.deinit(self.allocator);
            enrollment.known_reads = .empty;
        }
        enrollment.connect_deadline_mono_ms = 0;
        if (reason == .owner_disconnect) {
            enrollment.state = .stale;
            enrollment.reason = .owner_disconnect;
            if (enrollment.backoff_ms == 0) {
                enrollment.backoff_ms = self.config.reconnect_base_ms;
            } else {
                enrollment.backoff_ms = @min(enrollment.backoff_ms *| 2, self.config.max_backoff_ms);
            }
            enrollment.next_retry_mono_ms = now_mono_ms +| enrollment.backoff_ms;
            enrollment.was_connected = false;
        } else if (reason == .security_rejected or reason == .rotation_required) {
            enrollment.state = .failed;
            enrollment.reason = reason;
            enrollment.backoff_ms = 0;
            enrollment.next_retry_mono_ms = 0;
            enrollment.was_connected = false;
        } else if (reason == .revoked) {
            enrollment.state = .disconnected;
            enrollment.reason = .revoked;
            enrollment.backoff_ms = 0;
            enrollment.next_retry_mono_ms = 0;
            enrollment.was_connected = false;
        } else {
            if (enrollment.backoff_ms == 0) {
                enrollment.backoff_ms = self.config.reconnect_base_ms;
            } else {
                enrollment.backoff_ms = @min(enrollment.backoff_ms *| 2, self.config.max_backoff_ms);
            }
            enrollment.state = if (enrollment.auto_reconnect) .backoff else .stale;
            enrollment.reason = reason;
            enrollment.next_retry_mono_ms = now_mono_ms +| enrollment.backoff_ms;
            enrollment.was_connected = true;
        }
        if (was_active or reason != .none) self.emitEndpointStatus(enrollment);
    }

    fn handleSecurityFailurePublic(self: *Host, enrollment: *Enrollment, now_mono_ms: u64) void {
        self.stats.security_rejections += 1;
        self.handleSecurityFailure(enrollment, now_mono_ms);
    }

    fn addKnownRead(self: *Host, enrollment: *Enrollment, service_uuid: [16]u8, characteristic_uuid: [16]u8) void {
        for (enrollment.known_reads.items) |ref| {
            if (std.mem.eql(u8, &ref.service_uuid, &service_uuid) and
                std.mem.eql(u8, &ref.characteristic_uuid, &characteristic_uuid)) return;
        }
        if (enrollment.known_reads.items.len >= max_known_reads_compile) return;
        enrollment.known_reads.append(self.allocator, .{
            .service_uuid = service_uuid,
            .characteristic_uuid = characteristic_uuid,
        }) catch {};
    }

    fn readCharacteristicInternal(self: *Host, enrollment: *const Enrollment, characteristic: *const CharacteristicRecord, now_mono_ms: u64) h.DriverError!usize {
        _ = enrollment;
        _ = now_mono_ms;
        self.scratch_writer.buf.clearRetainingCapacity();
        self.scratch_writer.writeEmptyDict(8) catch return error.OutOfMemory;
        const reply = self.callMethod("org.bluez", characteristic.path, "org.bluez.GattCharacteristic1", "ReadValue", "a{sv}", self.scratch_writer.items(), self.config.call_timeout_ms);
        if (reply.transport_error) |err| return err;
        if (reply.error_name.len != 0) return mapDbusError(reply);
        const message = reply.message orelse return error.InvalidResponse;
        if (!std.mem.eql(u8, message.bodySignature(), "ay")) return error.InvalidResponse;
        const bytes = codec.parseMethodReturnBytes(message.body, self.config.max_gatt_value_bytes) catch |err| {
            if (err == error.MessageTooLarge) self.stats.oversized_fields += 1;
            return error.InvalidResponse;
        };
        @memcpy(self.gatt_buf[0..bytes.len], bytes);
        return bytes.len;
    }

    fn adapterReadyFor(self: *const Host, enrollment: *const Enrollment) bool {
        if (!self.session_connected or !self.bluez_available) return false;
        for (self.adapters.items) |adapter| {
            if (!std.mem.eql(u8, adapter.id, enrollment.adapter_id)) continue;
            return adapter.selected and adapter.powered and !adapter.blocked;
        }
        return false;
    }

    fn readGatt(self: *Host, endpoint: h.BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8, out: *h.GattValue) h.DriverError!void {
        const enrollment = self.findEnrollment(endpoint.locator) orelse return error.Unauthorized;
        const device = self.findDevice(enrollment.device_path) orelse return error.Offline;
        if (!self.adapterReadyFor(enrollment)) return error.Offline;
        if (enrollment.state != .connected or !device.connected or !device.services_resolved) return error.Offline;
        const characteristic = self.resolveCharacteristic(enrollment.device_path, service_uuid, characteristic_uuid) orelse return error.Unsupported;
        if (!characteristic.flags.read) return error.Unsupported;
        if (!self.securityAllows(enrollment, device, characteristic, false)) {
            self.stats.security_rejections += 1;
            return error.Unauthorized;
        }
        const now = self.nowMs(0);
        self.stats.gatt_reads += 1;
        const length = self.readCharacteristicInternal(enrollment, characteristic, now) catch |err| {
            self.stats.gatt_read_failures += 1;
            if (err == error.Unauthorized) self.handleSecurityFailurePublic(enrollment, now);
            return err;
        };
        out.* = .{
            .service_uuid = service_uuid,
            .characteristic_uuid = characteristic_uuid,
            .locator = enrollment.id,
            .value = self.gatt_buf[0..length],
            .receipt_mono_ms = now,
        };
        self.addKnownRead(enrollment, service_uuid, characteristic_uuid);
    }

    fn subscribeGatt(self: *Host, endpoint: h.BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8) h.DriverError!void {
        const enrollment = self.findEnrollment(endpoint.locator) orelse return error.Unauthorized;
        const device = self.findDevice(enrollment.device_path) orelse return error.Offline;
        if (!self.adapterReadyFor(enrollment)) return error.Offline;
        if (enrollment.state != .connected or !device.connected or !device.services_resolved) return error.Offline;
        const characteristic = self.resolveCharacteristic(enrollment.device_path, service_uuid, characteristic_uuid) orelse return error.Unsupported;
        if (!characteristic.flags.notify and !characteristic.flags.indicate) return error.Unsupported;
        if (!self.securityAllows(enrollment, device, characteristic, false)) {
            self.stats.security_rejections += 1;
            return error.Unauthorized;
        }
        var existing: ?*Subscription = null;
        for (enrollment.subscriptions.items) |*subscription| {
            if (std.mem.eql(u8, &subscription.service_uuid, &service_uuid) and
                std.mem.eql(u8, &subscription.characteristic_uuid, &characteristic_uuid))
            {
                existing = subscription;
                break;
            }
        }
        if (existing) |subscription| {
            if (subscription.active and subscription.char_path != null and subscription.generation == enrollment.generation) {
                const char_path = subscription.char_path.?;
                if (std.mem.eql(u8, char_path, characteristic.path)) return;
            }
        } else if (enrollment.subscriptions.items.len >= max_subscriptions_compile) {
            return error.Busy;
        }
        const reply = self.callMethod("org.bluez", characteristic.path, "org.bluez.GattCharacteristic1", "StartNotify", "", &.{}, self.config.call_timeout_ms);
        if (reply.transport_error) |err| return err;
        if (reply.error_name.len != 0) {
            const mapped = mapDbusError(reply);
            if (mapped == error.Unauthorized) self.handleSecurityFailurePublic(enrollment, self.nowMs(0));
            return mapped;
        }
        const char_copy = self.allocator.dupe(u8, characteristic.path) catch return error.OutOfMemory;
        if (existing) |subscription| {
            if (subscription.char_path) |old| self.allocator.free(old);
            subscription.char_path = char_copy;
            subscription.active = true;
            subscription.generation = enrollment.generation;
        } else {
            enrollment.subscriptions.append(self.allocator, .{
                .service_uuid = service_uuid,
                .characteristic_uuid = characteristic_uuid,
                .char_path = char_copy,
                .active = true,
                .generation = enrollment.generation,
            }) catch {
                self.allocator.free(char_copy);
                return error.OutOfMemory;
            };
        }
        self.stats.gatt_subscribes += 1;
    }

    fn unsubscribeGatt(self: *Host, endpoint: h.BleEndpoint, service_uuid: [16]u8, characteristic_uuid: [16]u8) h.DriverError!void {
        const enrollment = self.findEnrollment(endpoint.locator) orelse return error.Unauthorized;
        var found_index: ?usize = null;
        for (enrollment.subscriptions.items, 0..) |subscription, index| {
            if (std.mem.eql(u8, &subscription.service_uuid, &service_uuid) and
                std.mem.eql(u8, &subscription.characteristic_uuid, &characteristic_uuid))
            {
                found_index = index;
                break;
            }
        }
        const index = found_index orelse return;
        const subscription = enrollment.subscriptions.items[index];
        const device = self.findDevice(enrollment.device_path);
        if (subscription.active and subscription.char_path != null and enrollment.state == .connected and
            device != null and device.?.connected)
        {
            const reply = self.callMethod("org.bluez", subscription.char_path.?, "org.bluez.GattCharacteristic1", "StopNotify", "", &.{}, self.config.call_timeout_ms);
            if (reply.error_name.len == 0 and reply.transport_error == null) self.stats.gatt_unsubscribes += 1;
        }
        var removed = enrollment.subscriptions.orderedRemove(index);
        if (removed.char_path) |char_path| self.allocator.free(char_path);
        removed.char_path = null;
    }

    fn findWriteCache(enrollment: *Enrollment, command_id: [16]u8) ?*WriteCacheEntry {
        for (enrollment.write_cache.items) |*entry| {
            if (std.mem.eql(u8, &entry.command_id, &command_id)) return entry;
        }
        return null;
    }

    fn cacheWrite(self: *Host, enrollment: *Enrollment, command_id: [16]u8, service_uuid: [16]u8, characteristic_uuid: [16]u8, value: []const u8, delivery: h.Delivery) void {
        if (findWriteCache(enrollment, command_id)) |existing| {
            self.allocator.free(existing.value);
            existing.service_uuid = service_uuid;
            existing.characteristic_uuid = characteristic_uuid;
            existing.delivery = delivery;
            existing.value = self.allocator.dupe(u8, value) catch &.{};
            return;
        }
        if (enrollment.write_cache.items.len >= self.config.max_retained_writes) {
            var removed = enrollment.write_cache.orderedRemove(0);
            removed.deinit(self.allocator);
        }
        const value_copy = self.allocator.dupe(u8, value) catch return;
        enrollment.write_cache.append(self.allocator, .{
            .command_id = command_id,
            .service_uuid = service_uuid,
            .characteristic_uuid = characteristic_uuid,
            .delivery = delivery,
            .value = value_copy,
        }) catch {
            self.allocator.free(value_copy);
        };
    }

    fn writeGatt(self: *Host, request: h.BleWrite) h.DriverError!h.Delivery {
        const enrollment = self.findEnrollment(request.endpoint.locator) orelse {
            self.stats.gatt_unauthorized_writes += 1;
            return error.Unauthorized;
        };
        if (!enrollment.verified or enrollment.rotation_pending or !enrollment.writes_enabled) {
            self.stats.gatt_unauthorized_writes += 1;
            self.stats.security_rejections += 1;
            return error.Unauthorized;
        }
        const now = self.nowMs(0);
        if (request.deadline_mono_ms <= now) return error.Timeout;
        if (request.value.len > self.config.max_write_bytes) return error.InvalidConfig;
        if (findWriteCache(enrollment, request.command_id)) |entry| {
            const same = std.mem.eql(u8, &entry.service_uuid, &request.service_uuid) and
                std.mem.eql(u8, &entry.characteristic_uuid, &request.characteristic_uuid) and
                std.mem.eql(u8, entry.value, request.value);
            if (!same) {
                self.stats.gatt_write_conflicts += 1;
                return error.InvalidConfig;
            }
            self.stats.gatt_write_replays += 1;
            return entry.delivery;
        }
        const device = self.findDevice(enrollment.device_path) orelse return error.Offline;
        if (!self.adapterReadyFor(enrollment)) return error.Offline;
        if (enrollment.state != .connected or !device.connected or !device.services_resolved) return error.Offline;
        const characteristic = self.resolveCharacteristic(enrollment.device_path, request.service_uuid, request.characteristic_uuid) orelse return error.Unsupported;
        if (!self.securityAllows(enrollment, device, characteristic, true)) {
            self.stats.security_rejections += 1;
            self.stats.gatt_unauthorized_writes += 1;
            return error.Unauthorized;
        }
        var write_type: []const u8 = "";
        if (characteristic.flags.write) {
            write_type = "request";
        } else if (characteristic.flags.write_no_response) {
            write_type = "command";
        } else {
            return error.Unsupported;
        }

        const writer = &self.scratch_writer;
        writer.buf.clearRetainingCapacity();
        writer.writeArrayBytes(request.value) catch return error.OutOfMemory;
        const dict_start = writer.beginArray(8) catch return error.OutOfMemory;
        writer.alignTo(8) catch return error.OutOfMemory;
        writer.writeString("type") catch return error.OutOfMemory;
        writer.writeVariantHeader("s") catch return error.OutOfMemory;
        writer.writeString(write_type) catch return error.OutOfMemory;
        writer.endArray(dict_start) catch return error.OutOfMemory;

        const remaining = request.deadline_mono_ms - now;
        const timeout_ms: u32 = if (remaining > self.config.call_timeout_ms) self.config.call_timeout_ms else @intCast(@min(remaining, std.math.maxInt(u32)));
        self.stats.gatt_writes += 1;
        const reply = self.callMethod("org.bluez", characteristic.path, "org.bluez.GattCharacteristic1", "WriteValue", "aya{sv}", writer.items(), timeout_ms);
        if (reply.transport_error) |err| {
            if (err == error.Timeout or err == error.Offline or err == error.Transport) {
                self.cacheWrite(enrollment, request.command_id, request.service_uuid, request.characteristic_uuid, request.value, .uncertain);
                return .uncertain;
            }
            return err;
        }
        if (reply.error_name.len != 0) {
            const mapped = mapDbusError(reply);
            self.cacheWrite(enrollment, request.command_id, request.service_uuid, request.characteristic_uuid, request.value, .rejected);
            if (mapped == error.Unauthorized) {
                self.stats.gatt_unauthorized_writes += 1;
                self.handleSecurityFailurePublic(enrollment, now);
            }
            return mapped;
        }
        self.cacheWrite(enrollment, request.command_id, request.service_uuid, request.characteristic_uuid, request.value, .submitted);
        return .submitted;
    }

    pub fn connectEndpoint(self: *Host, endpoint: []const u8, now_mono_ms: u64) h.DriverError!void {
        const enrollment = self.findEnrollment(endpoint) orelse return error.InvalidConfig;
        try self.attemptConnectInternal(now_mono_ms, enrollment);
        if (self.session_connected and self.pending_finalize) {
            self.pending_finalize = false;
            self.processPendingEndpoints(now_mono_ms);
        }
    }

    fn releaseConnection(self: *Host, enrollment: *const Enrollment, disconnect: bool) void {
        if (enrollment.state != .connected and enrollment.state != .connecting) return;
        for (enrollment.subscriptions.items) |subscription| {
            if (!self.session_connected) return;
            if (!subscription.active) continue;
            const char_path = subscription.char_path orelse continue;
            _ = self.callMethod("org.bluez", char_path, "org.bluez.GattCharacteristic1", "StopNotify", "", &.{}, self.config.call_timeout_ms);
        }
        if (disconnect and self.session_connected) {
            _ = self.callMethod("org.bluez", enrollment.device_path, "org.bluez.Device1", "Disconnect", "", &.{}, self.config.call_timeout_ms);
            self.stats.disconnects += 1;
        }
    }

    pub fn disconnectEndpoint(self: *Host, endpoint: []const u8, now_mono_ms: u64) void {
        const enrollment = self.findEnrollment(endpoint) orelse return;
        self.releaseConnection(enrollment, true);
        self.tearDownConnected(enrollment, .owner_disconnect, now_mono_ms, false);
    }

    pub fn enroll(self: *Host, request: EnrollmentRequest, now_mono_ms: u64) h.DriverError!void {
        if (request.trust) {
            self.stats.enroll_rejections += 1;
            return error.Unsupported;
        }
        if (!validIdentifier(request.integration_id, 64) or
            !validIdentifier(request.endpoint, 256) or
            !validStableExternalId(request.external_device))
        {
            self.stats.enroll_rejections += 1;
            return error.InvalidConfig;
        }
        if (self.findEnrollment(request.endpoint) != null) {
            self.stats.enroll_rejections += 1;
            return error.InvalidConfig;
        }
        for (self.enrollments.items) |existing| {
            if (std.mem.eql(u8, existing.integration_id, request.integration_id) and
                std.mem.eql(u8, existing.external_device, request.external_device))
            {
                self.stats.enroll_rejections += 1;
                return error.InvalidConfig;
            }
        }
        var driver_known = false;
        for (self.index.entries) |entry| {
            if (entry.driver_index == request.driver_index and std.mem.eql(u8, entry.driver_id, request.integration_id)) {
                driver_known = true;
                break;
            }
        }
        if (!driver_known) {
            self.stats.enroll_rejections += 1;
            return error.InvalidConfig;
        }

        var device_opt: ?*DeviceRecord = null;
        if (request.device_path) |device_path| {
            device_opt = self.findDevice(device_path);
        } else if (request.address) |address_text| {
            const address = codec.parseAddress(address_text) orelse {
                self.stats.enroll_rejections += 1;
                return error.InvalidConfig;
            };
            for (self.devices.items) |*device| {
                if (!std.mem.eql(u8, &device.address, &address)) continue;
                if (device_opt != null) {
                    self.stats.enroll_rejections += 1;
                    return error.InvalidConfig;
                }
                device_opt = device;
            }
        }
        var device = device_opt orelse {
            self.stats.enroll_rejections += 1;
            return error.Offline;
        };
        const adapter = self.findAdapterById(device.adapter_id) orelse {
            self.stats.enroll_rejections += 1;
            return error.Offline;
        };
        if (!adapter.selected) {
            self.stats.enroll_rejections += 1;
            return error.InvalidConfig;
        }
        const vendor_company: ?u16 = if (request.identity == .vendor_id) blk: {
            const vendor = request.identity.vendor_id;
            if (!validIdentifier(vendor, 64) or looksLikeRawBleAddress(vendor)) {
                self.stats.enroll_rejections += 1;
                return error.InvalidConfig;
            }
            break :blk device.vendorCompany(vendor) orelse {
                self.stats.enroll_rejections += 1;
                return error.Unauthorized;
            };
        } else null;
        if (request.identity == .verified_device and !validIdentifier(request.verification_token orelse "", 128)) {
            self.stats.enroll_rejections += 1;
            return error.Unauthorized;
        }
        if (request.pair_if_required and request.identity != .verified_device and request.identity != .bluez_bonded) {
            self.stats.enroll_rejections += 1;
            return error.Unauthorized;
        }
        if (request.pair) {
            device = self.pairDevice(device, now_mono_ms) catch |err| {
                self.stats.enroll_rejections += 1;
                return err;
            };
            if (request.identity == .vendor_id and device.vendorCompany(request.identity.vendor_id) != vendor_company) return error.Unauthorized;
        }
        var verified = false;
        var identity: OwnedIdentity = undefined;
        switch (request.identity) {
            .vendor_id => |vendor| {
                identity = .{ .vendor_id = .{
                    .id = self.allocator.dupe(u8, vendor) catch return error.OutOfMemory,
                    .company = vendor_company.?,
                } };
                verified = true;
            },
            .bluez_bonded => {
                if (!device.paired or (device.address_type != .public and !device.bonded)) {
                    self.stats.enroll_rejections += 1;
                    return error.Unauthorized;
                }
                identity = .{ .bluez_bonded = {} };
                verified = true;
            },
            .verified_device => {
                identity = .{ .verified_device = {} };
                verified = true;
            },
            .local_reconciliation => {
                identity = .{ .local_reconciliation = {} };
                verified = false;
            },
        }
        errdefer identity.deinit(self.allocator);

        const id_copy = self.allocator.dupe(u8, request.endpoint) catch return error.OutOfMemory;
        errdefer self.allocator.free(id_copy);
        const integration_copy = self.allocator.dupe(u8, request.integration_id) catch return error.OutOfMemory;
        errdefer self.allocator.free(integration_copy);
        const external_copy = self.allocator.dupe(u8, request.external_device) catch return error.OutOfMemory;
        errdefer self.allocator.free(external_copy);
        const device_path_copy = self.allocator.dupe(u8, device.path) catch return error.OutOfMemory;
        errdefer self.allocator.free(device_path_copy);
        const adapter_copy = self.allocator.dupe(u8, device.adapter_id) catch return error.OutOfMemory;
        errdefer self.allocator.free(adapter_copy);
        self.enrollments.append(self.allocator, .{
            .id = id_copy,
            .integration_id = integration_copy,
            .external_device = external_copy,
            .driver_index = request.driver_index,
            .identity = identity,
            .verified = verified,
            .security = request.security,
            .pair_if_required = request.pair_if_required,
            .writes_enabled = request.writes_enabled,
            .auto_reconnect = request.auto_reconnect,
            .bound_address = device.address,
            .bound_address_type = device.address_type,
            .device_path = device_path_copy,
            .adapter_id = adapter_copy,
        }) catch return error.OutOfMemory;
        self.stats.enrollments += 1;
        const stored = &self.enrollments.items[self.enrollments.items.len - 1];
        if (!device.has_emitted) self.pending_finalize = true;
        if (request.connect_on_enroll) {
            self.connectEndpoint(stored.id, now_mono_ms) catch {};
        }
        self.emitEndpointStatus(stored);
    }

    pub fn revokeEnrollment(self: *Host, endpoint: []const u8, now_mono_ms: u64) void {
        var index: ?usize = null;
        for (self.enrollments.items, 0..) |*enrollment, i| {
            if (std.mem.eql(u8, enrollment.id, endpoint)) {
                index = i;
                break;
            }
        }
        const found = index orelse return;
        const enrollment = &self.enrollments.items[found];
        self.releaseConnection(enrollment, true);
        self.tearDownConnected(enrollment, .revoked, now_mono_ms, false);
        var removed = self.enrollments.orderedRemove(found);
        removed.deinit(self.allocator);
    }

    /// Used when an owner-approved locator could not be committed. Invalidate
    /// all work for the new binding before another host tick can reconnect.
    pub fn suspendForReconciliation(self: *Host, endpoint: []const u8, now: u64) void {
        const enrollment = self.findEnrollment(endpoint) orelse return;
        self.releaseConnection(enrollment, true);
        // A newly bonded address is not a committed pin. Prevent a queued
        // PropertiesChanged or adapter resync from silently accepting it.
        if (enrollment.identity == .bluez_bonded) {
            enrollment.identity = .verified_device;
            enrollment.security.require_paired = true;
        }
        enrollment.pair_if_required = false;
        self.requireReconciliation(enrollment, now);
    }

    pub fn reconcileRotation(self: *Host, endpoint: []const u8, new_device_path: []const u8, proof: RotationProof, now_mono_ms: u64) h.DriverError!void {
        const enrollment = self.findEnrollment(endpoint) orelse return error.InvalidConfig;
        var device = self.findDevice(new_device_path) orelse return error.Offline;
        if (!std.mem.eql(u8, device.adapter_id, enrollment.adapter_id)) return error.InvalidConfig;
        if (!self.isSelectedAdapterId(device.adapter_id) or self.findBoundEnrollment(device) != null) return error.Unauthorized;
        switch (proof) {
            .vendor_id => |provided| {
                const stored = switch (enrollment.identity) {
                    .vendor_id => |value| value,
                    else => return error.Unauthorized,
                };
                if (!std.mem.eql(u8, provided, stored.id) or device.vendorCompany(stored.id) != stored.company) return error.Unauthorized;
            },
            .bluez_bonded => {
                if (enrollment.identity != .bluez_bonded) return error.Unauthorized;
                if (!enrollment.matchesBinding(device)) return error.Unauthorized;
            },
            .owner_confirmed => {
                if (!enrollment.rotation_pending or enrollment.identity == .vendor_id) return error.Unauthorized;
                if (enrollment.identity != .local_reconciliation) {
                    if (device.address_type == .unknown) return error.Unauthorized;
                    if (device.address_type == .random or enrollment.identity == .bluez_bonded or
                        enrollment.security.require_paired or enrollment.security.require_encryption)
                    {
                        device = try self.pairDevice(device, now_mono_ms);
                        if (device.address_type == .random and !device.bonded) return error.Unauthorized;
                        if (!enrollment.rotation_pending or self.findBoundEnrollment(device) != null) return error.Unauthorized;
                    }
                    enrollment.pair_if_required = true;
                }
            },
        }
        try self.bindDevice(enrollment, device, now_mono_ms);
        if (proof == .owner_confirmed and device.address_type == .random and enrollment.identity == .verified_device) {
            enrollment.security = .{ .require_paired = true, .require_encryption = true };
            enrollment.identity = .bluez_bonded;
        }
        self.stats.rotation_reconciliations += 1;
        if (enrollment.state == .failed or enrollment.state == .stale or enrollment.state == .backoff) {
            enrollment.state = .backoff;
            enrollment.reason = .none;
            enrollment.next_retry_mono_ms = now_mono_ms;
            enrollment.backoff_ms = 0;
            self.pending_finalize = true;
        }
        self.emitEndpointStatus(enrollment);
    }

    pub fn setSelectedAdapters(self: *Host, adapter_names: []const []const u8, now_mono_ms: u64) !void {
        var replacement: std.ArrayListUnmanaged(SelectedAdapter) = .empty;
        errdefer {
            for (replacement.items) |item| self.allocator.free(item.id);
            replacement.deinit(self.allocator);
        }
        for (adapter_names) |name| {
            const normalized = normalizeAdapterId(self.allocator, name) catch return error.InvalidConfig;
            var duplicate = false;
            for (replacement.items) |item| {
                if (std.mem.eql(u8, item.id, normalized)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) {
                self.allocator.free(normalized);
                continue;
            }
            errdefer self.allocator.free(normalized);
            try replacement.append(self.allocator, .{ .id = normalized });
        }
        // Validate and allocate first. The entire object snapshot will be
        // replaced, so release owned sessions while their paths are still live.
        self.stopOurSessionsBestEffort();
        for (self.selected.items) |item| self.allocator.free(item.id);
        self.selected.deinit(self.allocator);
        self.selected = replacement;
        for (self.enrollments.items) |*enrollment| {
            self.releaseConnection(enrollment, !self.isSelectedAdapterId(enrollment.adapter_id));
        }
        self.bluez_available = false;
        self.resync_needed = self.session_connected;
        self.next_bluez_retry_mono_ms = now_mono_ms;
        if (self.session_connected) self.resyncObjects(now_mono_ms);
    }

    pub fn injectReport(self: *Host, report: h.BleReport, now_mono_ms: u64) h.DriverError!void {
        const address = codec.parseAddress(report.address) orelse {
            self.stats.malformed_reports += 1;
            return error.InvalidResponse;
        };
        if (report.service_uuids.len > self.config.max_service_uuids) {
            self.stats.oversized_fields += 1;
            return error.InvalidResponse;
        }
        if (report.manufacturer_records.len > self.config.max_manufacturer_records) {
            self.stats.oversized_fields += 1;
            return error.InvalidResponse;
        }
        if (report.service_data.len > self.config.max_service_data_entries) {
            self.stats.oversized_fields += 1;
            return error.InvalidResponse;
        }
        if (report.name) |name| {
            if (name.len > self.config.max_name_bytes) {
                self.stats.oversized_fields += 1;
                return error.InvalidResponse;
            }
        }
        var bag = PropertyBag{};
        bag.address = address;
        bag.address_set = true;
        bag.address_type = report.address_type;
        bag.address_type_set = true;
        if (report.name) |name| {
            codec.validateUtf8String(name) catch return error.InvalidResponse;
            @memcpy(bag.name_buf[0..name.len], name);
            bag.name_len = name.len;
            bag.name_set = true;
        }
        for (report.service_uuids, 0..) |uuid, index| {
            var all_zero = true;
            for (uuid) |byte| if (byte != 0) {
                all_zero = false;
                break;
            };
            if (all_zero) return error.InvalidResponse;
            for (bag.uuids[0..index]) |existing| {
                if (std.mem.eql(u8, &existing, &uuid)) return error.InvalidResponse;
            }
            bag.uuids[index] = uuid;
        }
        sortUuids(bag.uuids[0..report.service_uuids.len]);
        bag.uuid_count = report.service_uuids.len;
        bag.uuids_set = true;
        for (report.manufacturer_records, 0..) |record, index| {
            if (record.data.len == 0) {
                self.stats.malformed_reports += 1;
                return error.InvalidResponse;
            }
            if (record.data.len > self.config.max_manufacturer_data) {
                self.stats.oversized_fields += 1;
                return error.InvalidResponse;
            }
            for (bag.manufacturer[0..index]) |existing| {
                if (existing.company_id == record.company_id) {
                    self.stats.malformed_reports += 1;
                    return error.InvalidResponse;
                }
            }
            var owned = OwnedManufacturer{ .company_id = record.company_id };
            owned.len = @intCast(record.data.len);
            @memcpy(owned.data[0..record.data.len], record.data);
            bag.manufacturer[index] = owned;
        }
        sortManufacturer(bag.manufacturer[0..report.manufacturer_records.len]);
        bag.manufacturer_count = report.manufacturer_records.len;
        bag.manufacturer_set = true;
        for (report.service_data, 0..) |record, index| {
            if (record.data.len == 0) {
                self.stats.malformed_reports += 1;
                return error.InvalidResponse;
            }
            if (record.data.len > self.config.max_service_data_bytes) {
                self.stats.oversized_fields += 1;
                return error.InvalidResponse;
            }
            for (bag.service_data[0..index]) |existing| {
                if (std.mem.eql(u8, &existing.uuid, &record.uuid)) {
                    self.stats.malformed_reports += 1;
                    return error.InvalidResponse;
                }
            }
            var owned = OwnedServiceData{ .uuid = record.uuid };
            owned.len = @intCast(record.data.len);
            @memcpy(owned.data[0..record.data.len], record.data);
            bag.service_data[index] = owned;
        }
        sortServiceData(bag.service_data[0..report.service_data.len]);
        bag.service_data_count = report.service_data.len;
        bag.service_data_set = true;
        if (report.rssi) |rssi| {
            bag.rssi = rssi;
            bag.rssi_set = true;
        }
        const synthetic_path = std.fmt.allocPrint(self.allocator, "/inject/{s}", .{address[0..]}) catch return error.OutOfMemory;
        defer self.allocator.free(synthetic_path);
        if (self.findDevice(synthetic_path)) |device| {
            const outcome = self.applyDeviceBag(device, &bag, true, true) catch |err| return mapParseToDriver(err);
            device.last_seen_mono_ms = @max(device.last_seen_mono_ms, now_mono_ms);
            self.emitDeviceAfterApply(device, outcome, now_mono_ms);
        } else {
            const path_copy = self.allocator.dupe(u8, synthetic_path) catch return error.OutOfMemory;
            errdefer self.allocator.free(path_copy);
            const adapter_copy = self.allocator.dupe(u8, "inject") catch return error.OutOfMemory;
            errdefer self.allocator.free(adapter_copy);
            var device = DeviceRecord{ .path = path_copy, .adapter_id = adapter_copy, .address = address };
            errdefer self.resetDevicePayload(&device);
            const outcome = self.applyDeviceBag(&device, &bag, true, false) catch |err| return mapParseToDriver(err);
            device.last_seen_mono_ms = @max(device.last_seen_mono_ms, now_mono_ms);
            self.devices.append(self.allocator, device) catch return error.OutOfMemory;
            const stored = &self.devices.items[self.devices.items.len - 1];
            self.emitDeviceAfterApply(stored, outcome, now_mono_ms);
        }
    }
};

// ---------------------------------------------------------------------------
// Free helpers and small utilities
// ---------------------------------------------------------------------------

fn normalizeSelectedLookup(text: []const u8) ?[]const u8 {
    if (text.len == 0) return null;
    const prefix = "/org/bluez/";
    const slice = if (std.mem.startsWith(u8, text, prefix)) text[prefix.len..] else text;
    if (slice.len == 0 or slice.len > max_adapter_id) return null;
    if (std.mem.indexOfScalar(u8, slice, '/') != null) return null;
    for (slice) |character| {
        const valid = (character >= 'a' and character <= 'z') or
            (character >= 'A' and character <= 'Z') or
            (character >= '0' and character <= '9') or
            character == '_' or character == '-';
        if (!valid) return null;
    }
    return slice;
}

fn normalizeAdapterId(allocator: std.mem.Allocator, text: []const u8) ![]u8 {
    const slice = normalizeSelectedLookup(text) orelse return error.InvalidConfig;
    if (!std.mem.startsWith(u8, slice, "hci")) return error.InvalidConfig;
    return allocator.dupe(u8, slice) catch error.OutOfMemory;
}

fn adapterIdFromPath(path: []const u8) ?[]const u8 {
    const prefix = "/org/bluez/";
    if (!std.mem.startsWith(u8, path, prefix)) return null;
    const rest = path[prefix.len..];
    const end = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    if (end == 0 or end > max_adapter_id) return null;
    return rest[0..end];
}

fn pathHasAdapterPrefix(path: []const u8, adapter_id: []const u8) bool {
    const prefix = "/org/bluez/";
    if (!std.mem.startsWith(u8, path, prefix)) return false;
    const rest = path[prefix.len..];
    if (rest.len <= adapter_id.len) return false;
    if (!std.mem.eql(u8, rest[0..adapter_id.len], adapter_id)) return false;
    return rest[adapter_id.len] == '/';
}

fn sortUuids(uuids: [][16]u8) void {
    var index: usize = 1;
    while (index < uuids.len) : (index += 1) {
        const value = uuids[index];
        var cursor = index;
        while (cursor > 0 and std.mem.order(u8, &uuids[cursor - 1], &value) == .gt) : (cursor -= 1) {
            uuids[cursor] = uuids[cursor - 1];
        }
        uuids[cursor] = value;
    }
}

fn sortManufacturer(records: []OwnedManufacturer) void {
    var index: usize = 1;
    while (index < records.len) : (index += 1) {
        const value = records[index];
        var cursor = index;
        while (cursor > 0 and records[cursor - 1].company_id > value.company_id) : (cursor -= 1) {
            records[cursor] = records[cursor - 1];
        }
        records[cursor] = value;
    }
}

fn sortServiceData(records: []OwnedServiceData) void {
    var index: usize = 1;
    while (index < records.len) : (index += 1) {
        const value = records[index];
        var cursor = index;
        while (cursor > 0 and std.mem.order(u8, &records[cursor - 1].uuid, &value.uuid) == .gt) : (cursor -= 1) {
            records[cursor] = records[cursor - 1];
        }
        records[cursor] = value;
    }
}

const ParseError = error{
    InvalidValue,
    InvalidResponse,
    Oversized,
    OutOfMemory,
};

fn mapCodecError(err: codec.Error) ParseError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
}

fn mapParseToDriver(err: ParseError) h.DriverError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidResponse,
    };
}

const PropTarget = enum { skip, adapter, device, service, characteristic };

fn targetForInterface(interface: []const u8) PropTarget {
    if (std.mem.eql(u8, interface, "org.bluez.Adapter1")) return .adapter;
    if (std.mem.eql(u8, interface, "org.bluez.Device1")) return .device;
    if (std.mem.eql(u8, interface, "org.bluez.GattService1")) return .service;
    if (std.mem.eql(u8, interface, "org.bluez.GattCharacteristic1")) return .characteristic;
    return .skip;
}

const PropertyBag = struct {
    address_set: bool = false,
    address: [17]u8 = undefined,
    address_type_set: bool = false,
    address_type: h.BleAddressType = .unknown,
    name_set: bool = false,
    name_len: usize = 0,
    name_buf: [max_name_bytes_compile]u8 = undefined,
    uuids_set: bool = false,
    uuid_count: usize = 0,
    uuids: [max_service_uuids_compile][16]u8 = undefined,
    manufacturer_set: bool = false,
    manufacturer_count: usize = 0,
    manufacturer: [max_manufacturer_records_compile]OwnedManufacturer = undefined,
    service_data_set: bool = false,
    service_data_count: usize = 0,
    service_data: [max_service_data_entries_compile]OwnedServiceData = undefined,
    rssi_set: bool = false,
    rssi: ?i8 = null,
    powered_set: bool = false,
    powered: bool = false,
    blocked_set: bool = false,
    blocked: bool = false,
    discovering_set: bool = false,
    discovering: bool = false,
    connected_set: bool = false,
    connected: bool = false,
    paired_set: bool = false,
    paired: bool = false,
    bonded_set: bool = false,
    bonded: bool = false,
    trusted_set: bool = false,
    trusted: bool = false,
    services_resolved_set: bool = false,
    services_resolved: bool = false,
    uuid_set: bool = false,
    uuid: [16]u8 = undefined,
    object_path_set: bool = false,
    object_path_len: usize = 0,
    object_path_buf: [max_path_len]u8 = undefined,
    primary_set: bool = false,
    primary: bool = false,
    flags_set: bool = false,
    flags: CharFlags = .{},
    value_set: bool = false,
    value_len: usize = 0,
    value_buf: [max_gatt_value_bytes_compile]u8 = undefined,
};

const DeviceApplyOutcome = struct {
    payload_changed: bool = false,
    identity_changed: bool = false,
    activity: bool = false,
    connected_changed: bool = false,
    paired_changed: bool = false,
    bonded_changed: bool = false,
    services_resolved_changed: bool = false,
    flags_changed: bool = false,
};

fn expectSignature(actual: []const u8, expected: []const u8) ParseError!void {
    if (!std.mem.eql(u8, actual, expected)) return error.InvalidValue;
}

fn readByteArrayVariant(reader: *codec.Reader, max_len: usize) ParseError![]const u8 {
    var array = reader.readArray(1) catch |err| return mapCodecError(err);
    const length = array.reader.end - array.reader.pos;
    if (length > max_len) return error.Oversized;
    const bytes = array.reader.data[array.reader.pos..array.reader.end];
    array.reader.pos = array.reader.end;
    array.finish() catch |err| return mapCodecError(err);
    return bytes;
}

fn parseCharacteristicFlag(flags: *CharFlags, text: []const u8) void {
    if (std.mem.eql(u8, text, "read")) {
        flags.read = true;
    } else if (std.mem.eql(u8, text, "write")) {
        flags.write = true;
    } else if (std.mem.eql(u8, text, "write-without-response")) {
        flags.write_no_response = true;
    } else if (std.mem.eql(u8, text, "notify")) {
        flags.notify = true;
    } else if (std.mem.eql(u8, text, "indicate")) {
        flags.indicate = true;
    } else if (std.mem.eql(u8, text, "encrypt-read") or std.mem.eql(u8, text, "encrypt-authenticated-read") or std.mem.eql(u8, text, "secure-read")) {
        flags.read = true;
        flags.encrypt_read = true;
    } else if (std.mem.eql(u8, text, "encrypt-notify") or std.mem.eql(u8, text, "encrypt-authenticated-notify") or std.mem.eql(u8, text, "secure-notify")) {
        flags.notify = true;
        flags.encrypt_notify = true;
    } else if (std.mem.eql(u8, text, "encrypt-indicate") or std.mem.eql(u8, text, "encrypt-authenticated-indicate") or std.mem.eql(u8, text, "secure-indicate")) {
        flags.indicate = true;
        flags.encrypt_notify = true;
    } else if (std.mem.eql(u8, text, "encrypt-write") or std.mem.eql(u8, text, "encrypt-authenticated-write") or std.mem.eql(u8, text, "secure-write")) {
        flags.write = true;
        flags.encrypt_write = true;
    } else if (std.mem.eql(u8, text, "encrypt-write-without-response") or std.mem.eql(u8, text, "encrypt-authenticated-write-without-response")) {
        flags.write_no_response = true;
        flags.encrypt_write = true;
    } else if (std.mem.eql(u8, text, "broadcast")) {
        flags.broadcast = true;
    }
}

fn devicePathFromObjectPath(path: []const u8) ?[]const u8 {
    const marker = "/dev_";
    const start = std.mem.indexOf(u8, path, marker) orelse return null;
    const after = start + marker.len;
    const slash = std.mem.indexOfScalarPos(u8, path, after, '/') orelse return null;
    if (slash == 0 or slash >= max_path_len) return null;
    return path[0..slash];
}

fn adapterIdMatchesPath(path: []const u8, adapter_id: []const u8) bool {
    const prefix = "/org/bluez/";
    if (!std.mem.startsWith(u8, path, prefix)) return false;
    return std.mem.eql(u8, path[prefix.len..], adapter_id);
}

fn pathIsChildOf(path: []const u8, parent: []const u8) bool {
    if (parent.len == 0 or path.len <= parent.len) return false;
    if (!std.mem.startsWith(u8, path, parent)) return false;
    return path[parent.len] == '/';
}

fn validIdentifier(text: []const u8, max_len: usize) bool {
    if (text.len == 0 or text.len > max_len) return false;
    if (!std.unicode.utf8ValidateSlice(text)) return false;
    for (text) |character| {
        if (character < 0x21 or character == 0x7f) return false;
    }
    return true;
}

fn looksLikeRawBleAddress(text: []const u8) bool {
    const hex = struct {
        fn check(character: u8) bool {
            return (character >= '0' and character <= '9') or
                (character >= 'a' and character <= 'f') or
                (character >= 'A' and character <= 'F');
        }
    }.check;
    if (text.len == 17) {
        for (text, 0..) |character, index| {
            if (index % 3 == 2) {
                if (character != ':' and character != '-') return false;
            } else if (!hex(character)) return false;
        }
        return true;
    }
    if (text.len == 12) {
        for (text) |character| if (!hex(character)) return false;
        return true;
    }
    if (text.len == 21 and std.mem.startsWith(u8, text, "dev_")) {
        for (text[4..], 0..) |character, index| {
            if (index % 3 == 2) {
                if (character != '_') return false;
            } else if (!hex(character)) return false;
        }
        return true;
    }
    return false;
}

fn validStableExternalId(text: []const u8) bool {
    return validIdentifier(text, 128) and !looksLikeRawBleAddress(text);
}

fn replyTransportUnauthorized(reply: Host.Reply) bool {
    if (reply.transport_error) |err| return err == error.Unauthorized;
    return false;
}
