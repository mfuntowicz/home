//! Shared LAN discovery engine (§5.1): one candidate/locator store fed by
//! shared backends, mDNS/SSDP codecs, identify hooks and reviewed vendor
//! discovery hooks. Callbacks expose locator updates only; the runtime owns
//! aliases, areas, history, rules and grants and must preserve them on
//! rediscovery.
const std = @import("std");
const h = @import("home");
const normalize = @import("normalize.zig");
const mdns = @import("mdns.zig");
const ssdp = @import("ssdp.zig");
const validate = @import("validate.zig");
const backend = @import("backend.zig");

pub const Backend = backend.Backend;
pub const BackendKind = backend.BackendKind;
pub const FakeBackend = backend.FakeBackend;
pub const Withdrawal = backend.Withdrawal;
pub const SystemDnssdProbe = backend.SystemDnssdProbe;

pub const default_scan_duration_ms: u64 = 10_000;
pub const default_scan_cooldown_ms: u64 = 30_000;

pub const MatchIndexEntry = struct {
    service: []const u8,
    driver_id: []const u8,
    driver_index: usize,
};

pub const BleIndexEntry = struct {
    service_uuid: ?[16]u8 = null,
    company_id: ?u16 = null,
    manufacturer_prefix: []const u8 = &.{},
    driver_id: []const u8,
    driver_index: usize,
};

/// Caller-supplied matcher index; field shape matches the generated registry
/// `service_index`.
pub const ServiceIndex = struct {
    mdns: []const MatchIndexEntry = &.{},
    ssdp: []const MatchIndexEntry = &.{},
    vendor: []const MatchIndexEntry = &.{},
    ble: []const BleIndexEntry = &.{},
};

pub const OwnedIndex = struct {
    allocator: std.mem.Allocator,
    mdns: []MatchIndexEntry = &.{},
    ssdp: []MatchIndexEntry = &.{},
    vendor: []MatchIndexEntry = &.{},
    ble: []BleIndexEntry = &.{},

    pub fn serviceIndex(self: *const OwnedIndex) ServiceIndex {
        return .{ .mdns = self.mdns, .ssdp = self.ssdp, .vendor = self.vendor, .ble = self.ble };
    }

    pub fn deinit(self: *OwnedIndex) void {
        if (self.mdns.len != 0) self.allocator.free(self.mdns);
        if (self.ssdp.len != 0) self.allocator.free(self.ssdp);
        if (self.vendor.len != 0) self.allocator.free(self.vendor);
        if (self.ble.len != 0) self.allocator.free(self.ble);
        self.mdns = &.{};
        self.ssdp = &.{};
        self.vendor = &.{};
        self.ble = &.{};
    }
};

/// Copy a generated `registry.service_index` shaped value into owned arrays.
/// String slices are borrowed from the static generated registry.
pub fn indexFromGenerated(allocator: std.mem.Allocator, generated: anytype) !OwnedIndex {
    var result = OwnedIndex{ .allocator = allocator };
    errdefer result.deinit();

    result.mdns = try allocator.alloc(MatchIndexEntry, generated.mdns.len);
    for (generated.mdns, 0..) |entry, index| {
        result.mdns[index] = .{
            .service = entry.service,
            .driver_id = entry.driver_id,
            .driver_index = entry.driver_index,
        };
    }
    result.ssdp = try allocator.alloc(MatchIndexEntry, generated.ssdp.len);
    for (generated.ssdp, 0..) |entry, index| {
        result.ssdp[index] = .{
            .service = entry.service,
            .driver_id = entry.driver_id,
            .driver_index = entry.driver_index,
        };
    }
    result.vendor = try allocator.alloc(MatchIndexEntry, generated.vendor.len);
    for (generated.vendor, 0..) |entry, index| {
        result.vendor[index] = .{
            .service = entry.service,
            .driver_id = entry.driver_id,
            .driver_index = entry.driver_index,
        };
    }
    result.ble = try allocator.alloc(BleIndexEntry, generated.ble.len);
    for (generated.ble, 0..) |entry, index| {
        result.ble[index] = .{
            .service_uuid = entry.service_uuid,
            .company_id = entry.company_id,
            .manufacturer_prefix = entry.manufacturer_prefix,
            .driver_id = entry.driver_id,
            .driver_index = entry.driver_index,
        };
    }
    return result;
}

/// BLE matcher semantics: all specified fields within one entry match and
/// entries OR together.
pub fn bleEntryMatches(entry: BleIndexEntry, report: h.BleReport) bool {
    if (entry.service_uuid == null and entry.company_id == null and entry.manufacturer_prefix.len == 0) {
        return false;
    }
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

pub const IdentifyFn = *const fn (ctx: ?*anyopaque, driver_index: usize, ad: h.Advertisement) ?h.Hint;
pub const DiscoverFn = *const fn (ctx: ?*anyopaque, driver_index: usize, discovery: *h.DiscoveryContext) h.DriverError!void;

pub const Hooks = struct {
    identify_ctx: ?*anyopaque = null,
    identify: ?IdentifyFn = null,
    discover_ctx: ?*anyopaque = null,
    discover: ?DiscoverFn = null,
};

pub const Limits = struct {
    max_candidates: usize = 256,
    max_metadata_bytes: usize = 8 * 1024,
    max_mdns_packet_bytes: usize = 9000,
    max_ssdp_packet_bytes: usize = 8192,
    max_dns_depth: usize = 16,
    max_dns_records: usize = 128,
    rate_limit_window_ms: u64 = 1000,
    default_ttl_ms: u64 = 120_000,
    max_ttl_ms: u64 = 24 * 60 * 60 * 1000,
    scan_duration_ms: u64 = default_scan_duration_ms,
    scan_cooldown_ms: u64 = default_scan_cooldown_ms,
};

pub const IntegrationPolicy = struct {
    integration_id: []const u8,
    policy: validate.Policy,
};

pub const EventKind = enum {
    candidate_added,
    candidate_updated,
    verification_required,
    duplicate_suspected,
    pending_withdrawn,
    pending_expired,
    locator_verified,
    locator_updated,
    locator_stale,
};

/// Locator-only callback. `advertisement` is borrowed for the call.
pub const Event = struct {
    kind: EventKind,
    integration_id: []const u8,
    key: []const u8,
    advertisement: ?h.Advertisement = null,
    pending_advertisement: ?h.Advertisement = null,
    identity_verified: bool = false,
};

pub const EventFn = *const fn (ctx: ?*anyopaque, event: Event) void;
pub const EventCallback = struct {
    ctx: ?*anyopaque = null,
    call: ?EventFn = null,
};

pub const Config = struct {
    clock: ?*const h.Clock = null,
    interfaces: []const h.Interface = &.{},
    enabled_integrations: []const []const u8 = &.{},
    index: ServiceIndex = .{},
    hooks: Hooks = .{},
    transport: h.Transport = .{},
    policy: validate.Policy = .{},
    integration_policies: []const IntegrationPolicy = &.{},
    backends: []const Backend = &.{},
    system_dnssd_probe: SystemDnssdProbe = .{},
    limits: Limits = .{},
    events: EventCallback = .{},
    now_mono_ms: u64 = 0,
};

pub const IngestStatus = enum {
    added,
    updated,
    unchanged,
    duplicate_rate_limited,
    verification_required,
    rejected_interface,
    rejected_invalid,
    rejected_unmatched,
    rejected_disabled,
    rejected_capacity,
    rejected_metadata,
    rejected_expired,
};

pub const IngestResult = struct {
    status: IngestStatus,
    key: ?[]const u8 = null,
    matches: usize = 0,
    added: usize = 0,
    updated: usize = 0,
    rejected: usize = 0,
};

pub const ScanId = u64;
pub const ScanState = enum { idle, active, completed, cancelled };

pub const ScanStatus = struct {
    id: ?ScanId = null,
    state: ScanState = .idle,
    started_mono_ms: u64 = 0,
    deadline_mono_ms: u64 = 0,
    cooldown_remaining_ms: u64 = 0,
    results_added: usize = 0,
    hook_errors: usize = 0,
    vendor_hooks_run: usize = 0,
};

pub const ScanStartResult = union(enum) {
    started: ScanId,
    reused: ScanId,
};

pub const Stats = struct {
    announcements_received: u64 = 0,
    candidates_added: u64 = 0,
    candidates_updated: u64 = 0,
    candidates_rejected_capacity: u64 = 0,
    candidates_rejected_metadata: u64 = 0,
    candidates_rejected_invalid: u64 = 0,
    candidates_rejected_interface: u64 = 0,
    candidates_rejected_unmatched: u64 = 0,
    announcements_rate_limited: u64 = 0,
    pending_withdrawn: u64 = 0,
    pending_expired: u64 = 0,
    verified_locator_stale: u64 = 0,
    verification_required: u64 = 0,
    possible_duplicates: u64 = 0,
    packets_malformed: u64 = 0,
    backend_errors: u64 = 0,
    hook_errors: u64 = 0,
    scans_started: u64 = 0,
    scans_reused: u64 = 0,
};

pub const CandidateView = struct {
    key: []u8,
    integration_id: []u8,
    driver_index: usize,
    advertisement: h.Advertisement,
    pending_advertisement: ?h.Advertisement,
    hint: ?h.Hint,
    advertised_id: ?[]u8,
    stable_key: bool,
    identity_verified: bool,
    endpoint_verification_required: bool,
    possible_duplicate: bool,
    remote_control_allowed: bool,
    active: bool,
    withdrawn: bool,
    first_seen_mono_ms: u64,
    last_seen_mono_ms: u64,
    expires_mono_ms: u64,
    announcement_count: u64,
    update_count: u64,
};

pub const Snapshot = struct {
    allocator: std.mem.Allocator,
    items: []CandidateView,

    pub fn deinit(self: *Snapshot) void {
        for (self.items) |*view| {
            self.allocator.free(view.key);
            self.allocator.free(view.integration_id);
            normalize.freeAdvertisement(self.allocator, view.advertisement);
            if (view.pending_advertisement) |pending| normalize.freeAdvertisement(self.allocator, pending);
            if (view.hint) |hint| {
                if (hint.external_id) |id| self.allocator.free(id);
                if (hint.model) |model| self.allocator.free(model);
            }
            if (view.advertised_id) |id| self.allocator.free(id);
        }
        self.allocator.free(self.items);
        self.items = &.{};
    }

    pub fn findKey(self: *const Snapshot, key: []const u8) ?*const CandidateView {
        for (self.items) |*view| {
            if (std.mem.eql(u8, view.key, key)) return view;
        }
        return null;
    }
};

const Record = struct {
    integration_id: []u8,
    driver_index: usize,
    advertisement: h.Advertisement,
    pending_advertisement: ?h.Advertisement = null,
    pending_expires_mono_ms: u64 = 0,
    hint_external_id: ?[]u8 = null,
    hint_model: ?[]u8 = null,
    advertised_id: ?[]u8 = null,
    stable_key: bool = false,
    identity_verified: bool = false,
    endpoint_verification_required: bool = false,
    possible_duplicate: bool = false,
    remote_control_allowed: bool = false,
    active: bool = true,
    withdrawn: bool = false,
    first_seen_mono_ms: u64,
    last_seen_mono_ms: u64,
    expires_mono_ms: u64,
    last_announcement_mono_ms: u64,
    last_event_mono_ms: u64,
    announcement_count: u64 = 1,
    update_count: u64 = 0,
    pending_claims: u32 = 0,

    fn deinit(self: *Record, allocator: std.mem.Allocator) void {
        allocator.free(self.integration_id);
        normalize.freeAdvertisement(allocator, self.advertisement);
        if (self.pending_advertisement) |pending| normalize.freeAdvertisement(allocator, pending);
        if (self.hint_external_id) |value| allocator.free(value);
        if (self.hint_model) |value| allocator.free(value);
        if (self.advertised_id) |value| allocator.free(value);
    }

    fn hint(self: *const Record) ?h.Hint {
        if (self.hint_external_id == null and self.hint_model == null) return null;
        return .{ .external_id = self.hint_external_id, .model = self.hint_model };
    }
};

const ActiveScan = struct {
    id: ScanId,
    started_mono_ms: u64,
    deadline_mono_ms: u64,
    vendor_pending: bool = true,
    cancellation: h.Cancellation = .{},
    results_added: usize = 0,
    hook_errors: usize = 0,
    vendor_hooks_run: usize = 0,
};

const VendorEntry = struct {
    integration_id: []u8,
    driver_index: usize,
};

const VendorSink = struct {
    engine: *Engine,
    integration_id: []const u8,
    driver_index: usize,
    scan_id: ScanId,
};

const BackendSink = struct {
    engine: *Engine,
};

const NormalizeError = error{
    InterfaceNotAllowed,
    InvalidTransport,
    InvalidAdvertisement,
    Expired,
    MetadataTooLarge,
    OutOfMemory,
};

pub const Engine = struct {
    allocator: std.mem.Allocator,
    config: Config,
    records: std.StringArrayHashMapUnmanaged(Record) = .empty,
    mdns_caches: std.StringArrayHashMapUnmanaged(mdns.Cache) = .empty,
    stats: Stats = .{},
    manual_now_ms: u64 = 0,

    plan_built: bool = false,
    plan_mdns: std.ArrayList([]const u8) = .empty,
    plan_ssdp: std.ArrayList([]const u8) = .empty,
    plan_vendor: std.ArrayList(VendorEntry) = .empty,
    backend_active: []bool = &.{},
    backend_started: []bool = &.{},
    selected_mdns: ?BackendKind = null,

    active_scan: ?ActiveScan = null,
    last_scan_id: ?ScanId = null,
    last_scan_state: ScanState = .idle,
    last_scan_started_mono_ms: u64 = 0,
    last_scan_deadline_mono_ms: u64 = 0,
    last_scan_results_added: usize = 0,
    last_scan_hook_errors: usize = 0,
    last_scan_vendor_hooks_run: usize = 0,
    next_scan_id: ScanId = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config) Engine {
        return .{
            .allocator = allocator,
            .config = config,
            .manual_now_ms = config.now_mono_ms,
        };
    }

    pub fn deinit(self: *Engine) void {
        if (self.backend_started.len == self.config.backends.len) {
            for (self.config.backends, 0..) |handle, index| {
                if (self.backend_active.len == self.config.backends.len and
                    self.backend_active[index] and self.backend_started[index])
                {
                    handle.stop();
                }
            }
        }
        for (self.records.keys()) |key| self.allocator.free(key);
        for (self.records.values()) |*record| record.deinit(self.allocator);
        self.records.deinit(self.allocator);
        for (self.mdns_caches.keys(), self.mdns_caches.values()) |name, *cache| {
            self.allocator.free(name);
            cache.deinit(self.allocator);
        }
        self.mdns_caches.deinit(self.allocator);
        self.clearPlan();
        self.active_scan = null;
    }

    fn clearPlan(self: *Engine) void {
        for (self.plan_mdns.items) |item| self.allocator.free(item);
        self.plan_mdns.deinit(self.allocator);
        for (self.plan_ssdp.items) |item| self.allocator.free(item);
        self.plan_ssdp.deinit(self.allocator);
        for (self.plan_vendor.items) |item| self.allocator.free(item.integration_id);
        self.plan_vendor.deinit(self.allocator);
        if (self.backend_active.len != 0) self.allocator.free(self.backend_active);
        if (self.backend_started.len != 0) self.allocator.free(self.backend_started);
        self.backend_active = &.{};
        self.backend_started = &.{};
        self.selected_mdns = null;
        self.plan_built = false;
    }

    pub fn nowMonotonic(self: *const Engine) u64 {
        if (self.config.clock) |clock| return clock.mono_ms;
        return self.manual_now_ms;
    }

    fn currentClock(self: *const Engine) h.Clock {
        if (self.config.clock) |clock| return clock.*;
        return .{ .mono_ms = self.manual_now_ms, .utc_ms = 0 };
    }

    pub fn setClock(self: *Engine, clock: ?*const h.Clock) void {
        self.config.clock = clock;
    }

    pub fn tickAt(self: *Engine, mono_ms: u64) void {
        self.manual_now_ms = mono_ms;
        self.tick();
    }

    fn isEnabled(self: *const Engine, integration_id: []const u8) bool {
        for (self.config.enabled_integrations) |id| {
            if (std.mem.eql(u8, id, integration_id)) return true;
        }
        return false;
    }

    fn interfaceAllowed(self: *const Engine, name: []const u8) bool {
        if (name.len == 0) return false;
        for (self.config.interfaces) |iface| {
            if (std.mem.eql(u8, iface.name, name)) return true;
            if (iface.name.len == 0 and iface.index != 0) {
                var buffer: [16]u8 = undefined;
                const index_text = std.fmt.bufPrint(&buffer, "{d}", .{iface.index}) catch continue;
                if (std.mem.eql(u8, index_text, name)) return true;
            }
        }
        return false;
    }

    fn policyFor(self: *const Engine, integration_id: []const u8) validate.Policy {
        for (self.config.integration_policies) |entry| {
            if (std.mem.eql(u8, entry.integration_id, integration_id)) return entry.policy;
        }
        return self.config.policy;
    }

    pub fn policyForIntegration(self: *const Engine, integration_id: []const u8) validate.Policy {
        return self.policyFor(integration_id);
    }

    pub fn validateDestinationForIntegration(
        self: *const Engine,
        integration_id: []const u8,
        destination: validate.Destination,
    ) validate.Error!void {
        return validate.validateDestination(destination, self.policyFor(integration_id));
    }

    /// BLE entries whose matchers match the given normalized report, filtered
    /// to locally enabled integrations. A single candidate with explicit
    /// local driver selection can be presented for multiple matches.
    pub fn matchingBleEntries(self: *const Engine, report: h.BleReport, out: []BleIndexEntry) []BleIndexEntry {
        var count: usize = 0;
        for (self.config.index.ble) |entry| {
            if (!self.isEnabled(entry.driver_id)) continue;
            if (!bleEntryMatches(entry, report)) continue;
            if (count < out.len) {
                out[count] = entry;
                count += 1;
            }
        }
        return out[0..count];
    }

    pub fn selectedMdnsBackend(self: *Engine) ?BackendKind {
        self.ensurePlan() catch return null;
        return self.selected_mdns;
    }

    fn ensurePlan(self: *Engine) !void {
        if (self.plan_built) return;
        errdefer self.clearPlan();

        for (self.config.index.mdns) |entry| {
            if (!self.isEnabled(entry.driver_id)) continue;
            const canonical = normalize.normalizeServiceType(self.allocator, entry.service) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            var duplicate = false;
            for (self.plan_mdns.items) |existing| {
                if (std.mem.eql(u8, existing, canonical)) duplicate = true;
            }
            if (duplicate) {
                self.allocator.free(canonical);
                continue;
            }
            self.plan_mdns.append(self.allocator, canonical) catch {
                self.allocator.free(canonical);
                return error.OutOfMemory;
            };
        }

        for (self.config.index.ssdp) |entry| {
            if (!self.isEnabled(entry.driver_id)) continue;
            const trimmed = std.mem.trim(u8, entry.service, " \t");
            if (!validTokenText(trimmed)) continue;
            var duplicate = false;
            for (self.plan_ssdp.items) |existing| {
                if (std.mem.eql(u8, existing, trimmed)) duplicate = true;
            }
            if (duplicate) continue;
            const copy = self.allocator.dupe(u8, trimmed) catch return error.OutOfMemory;
            self.plan_ssdp.append(self.allocator, copy) catch {
                self.allocator.free(copy);
                return error.OutOfMemory;
            };
        }

        for (self.config.index.vendor) |entry| {
            if (!self.isEnabled(entry.driver_id)) continue;
            var duplicate = false;
            for (self.plan_vendor.items) |existing| {
                if (existing.driver_index == entry.driver_index and std.mem.eql(u8, existing.integration_id, entry.driver_id)) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;
            const id_copy = self.allocator.dupe(u8, entry.driver_id) catch return error.OutOfMemory;
            self.plan_vendor.append(self.allocator, .{ .integration_id = id_copy, .driver_index = entry.driver_index }) catch {
                self.allocator.free(id_copy);
                return error.OutOfMemory;
            };
        }

        self.backend_active = self.allocator.alloc(bool, self.config.backends.len) catch return error.OutOfMemory;
        @memset(self.backend_active, false);
        self.backend_started = self.allocator.alloc(bool, self.config.backends.len) catch return error.OutOfMemory;
        @memset(self.backend_started, false);

        var system_index: ?usize = null;
        var builtin_index: ?usize = null;
        for (self.config.backends, 0..) |handle, index| {
            switch (handle.kind) {
                .system_dnssd => if (system_index == null) {
                    system_index = index;
                },
                .builtin_mdns => if (builtin_index == null) {
                    builtin_index = index;
                },
                .ssdp, .fake => {},
            }
        }
        if (system_index) |index| {
            if (self.config.system_dnssd_probe.isAvailable()) {
                self.backend_active[index] = true;
                self.selected_mdns = .system_dnssd;
            } else if (builtin_index) |builtin| {
                self.backend_active[builtin] = true;
                self.selected_mdns = .builtin_mdns;
            }
        } else if (builtin_index) |builtin| {
            self.backend_active[builtin] = true;
            self.selected_mdns = .builtin_mdns;
        }
        for (self.config.backends, 0..) |handle, index| {
            switch (handle.kind) {
                .ssdp, .fake => self.backend_active[index] = true,
                else => {},
            }
        }
        self.plan_built = true;
    }

    fn ensureBackendsStarted(self: *Engine) !void {
        try self.ensurePlan();
        const request = backend.StartRequest{
            .interfaces = self.config.interfaces,
            .mdns_services = self.plan_mdns.items,
            .ssdp_types = self.plan_ssdp.items,
        };
        for (self.config.backends, 0..) |handle, index| {
            if (!self.backend_active[index] or self.backend_started[index]) continue;
            handle.start(&request) catch {
                self.stats.backend_errors += 1;
                continue;
            };
            self.backend_started[index] = true;
        }
    }

    fn finishActiveScan(self: *Engine, state: ScanState) void {
        if (self.active_scan) |scan| {
            self.last_scan_id = scan.id;
            self.last_scan_state = state;
            self.last_scan_started_mono_ms = scan.started_mono_ms;
            self.last_scan_deadline_mono_ms = scan.deadline_mono_ms;
            self.last_scan_results_added = scan.results_added;
            self.last_scan_hook_errors = scan.hook_errors;
            self.last_scan_vendor_hooks_run = scan.vendor_hooks_run;
            self.active_scan = null;
        }
    }

    pub fn startScan(self: *Engine) !ScanStartResult {
        const now = self.nowMonotonic();
        if (self.active_scan) |scan| {
            self.stats.scans_reused += 1;
            return .{ .reused = scan.id };
        }
        if (self.last_scan_id) |last_id| {
            if (self.last_scan_state != .cancelled and now >= self.last_scan_started_mono_ms and
                now - self.last_scan_started_mono_ms < self.config.limits.scan_cooldown_ms)
            {
                self.stats.scans_reused += 1;
                return .{ .reused = last_id };
            }
        }

        try self.ensurePlan();
        try self.ensureBackendsStarted();

        self.next_scan_id += 1;
        const id = self.next_scan_id;
        const duration = self.config.limits.scan_duration_ms;
        const deadline = now +| duration;
        self.active_scan = .{
            .id = id,
            .started_mono_ms = now,
            .deadline_mono_ms = deadline,
        };
        self.last_scan_id = id;
        self.last_scan_state = .active;
        self.last_scan_started_mono_ms = now;
        self.last_scan_deadline_mono_ms = deadline;
        self.last_scan_results_added = 0;
        self.last_scan_hook_errors = 0;
        self.last_scan_vendor_hooks_run = 0;
        self.stats.scans_started += 1;

        const refresh = backend.RefreshRequest{
            .interfaces = self.config.interfaces,
            .mdns_services = self.plan_mdns.items,
            .ssdp_types = self.plan_ssdp.items,
            .deadline_mono_ms = deadline,
        };
        for (self.config.backends, 0..) |handle, index| {
            if (!self.backend_active[index] or !self.backend_started[index]) continue;
            handle.refresh(&refresh) catch {
                self.stats.backend_errors += 1;
            };
        }
        return .{ .started = id };
    }

    pub fn cancelScan(self: *Engine, scan_id: ScanId) bool {
        if (self.active_scan) |*scan| {
            if (scan.id == scan_id) {
                scan.cancellation.cancel();
                self.finishActiveScan(.cancelled);
                return true;
            }
        }
        return false;
    }

    pub fn scanStatus(self: *const Engine) ScanStatus {
        const now = self.nowMonotonic();
        if (self.active_scan) |scan| {
            var status = ScanStatus{
                .id = scan.id,
                .state = .active,
                .started_mono_ms = scan.started_mono_ms,
                .deadline_mono_ms = scan.deadline_mono_ms,
                .results_added = scan.results_added,
                .hook_errors = scan.hook_errors,
                .vendor_hooks_run = scan.vendor_hooks_run,
            };
            status.cooldown_remaining_ms = self.cooldownRemaining(now);
            return status;
        }
        return .{
            .id = self.last_scan_id,
            .state = self.last_scan_state,
            .started_mono_ms = self.last_scan_started_mono_ms,
            .deadline_mono_ms = self.last_scan_deadline_mono_ms,
            .cooldown_remaining_ms = self.cooldownRemaining(now),
            .results_added = self.last_scan_results_added,
            .hook_errors = self.last_scan_hook_errors,
            .vendor_hooks_run = self.last_scan_vendor_hooks_run,
        };
    }

    fn cooldownRemaining(self: *const Engine, now: u64) u64 {
        if (self.last_scan_id == null or self.last_scan_state == .cancelled) return 0;
        if (now < self.last_scan_started_mono_ms) return 0;
        const elapsed = now - self.last_scan_started_mono_ms;
        if (elapsed >= self.config.limits.scan_cooldown_ms) return 0;
        return self.config.limits.scan_cooldown_ms - elapsed;
    }

    pub fn isScanActive(self: *const Engine) bool {
        return self.active_scan != null;
    }

    fn emit(self: *Engine, event: Event) void {
        if (self.config.events.call) |call| call(self.config.events.ctx, event);
    }

    fn markScanResult(self: *Engine) void {
        if (self.active_scan) |*scan| {
            scan.results_added += 1;
        }
    }

    // ------------------------------------------------------------------
    // Normalization
    // ------------------------------------------------------------------

    fn mapNormalize(err: normalize.Error) NormalizeError {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.MetadataTooLarge => error.MetadataTooLarge,
            else => error.InvalidAdvertisement,
        };
    }

    fn normalizeAdvertisement(self: *Engine, raw: h.Advertisement) NormalizeError!h.Advertisement {
        if (!self.interfaceAllowed(raw.interface)) return error.InterfaceNotAllowed;
        switch (raw.transport) {
            .mdns, .ssdp, .ble, .vendor => {},
            .manual => return error.InvalidTransport,
        }

        const interface_copy = self.allocator.dupe(u8, raw.interface) catch return error.OutOfMemory;
        errdefer self.allocator.free(interface_copy);

        const service_type: []u8 = switch (raw.transport) {
            .mdns => normalize.normalizeServiceType(self.allocator, raw.service_type) catch |err| return mapNormalize(err),
            .ssdp, .vendor, .ble => blk: {
                const trimmed = std.mem.trim(u8, raw.service_type, " \t\r\n");
                if (raw.transport == .ssdp) {
                    if (!validTokenText(trimmed)) return error.InvalidAdvertisement;
                    break :blk self.allocator.dupe(u8, trimmed) catch return error.OutOfMemory;
                }
                break :blk normalize.normalizePlainName(self.allocator, raw.service_type) catch |err| return mapNormalize(err);
            },
            .manual => unreachable,
        };
        errdefer self.allocator.free(service_type);

        const instance_name: []u8 = switch (raw.transport) {
            .mdns => normalize.normalizeDnsName(self.allocator, raw.instance_name) catch |err| return mapNormalize(err),
            .ssdp, .vendor, .ble => normalize.normalizePlainName(self.allocator, raw.instance_name) catch |err| return mapNormalize(err),
            .manual => unreachable,
        };
        errdefer self.allocator.free(instance_name);

        if (raw.addresses.len > normalize.max_addresses) return error.InvalidAdvertisement;
        var address_list: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (address_list.items) |address| self.allocator.free(address);
            address_list.deinit(self.allocator);
        }
        for (raw.addresses) |raw_address| {
            if (raw_address.len > normalize.max_address_bytes) return error.InvalidAdvertisement;
            const normalized = normalize.normalizeAddress(self.allocator, raw_address, raw.interface) catch |err| return mapNormalize(err);
            var duplicate = false;
            for (address_list.items) |existing| {
                if (std.mem.eql(u8, existing, normalized)) duplicate = true;
            }
            if (duplicate) {
                self.allocator.free(normalized);
                continue;
            }
            if (address_list.items.len >= normalize.max_addresses) {
                self.allocator.free(normalized);
                return error.InvalidAdvertisement;
            }
            address_list.append(self.allocator, normalized) catch {
                self.allocator.free(normalized);
                return error.OutOfMemory;
            };
        }
        rankAddresses(address_list.items);
        const addresses = address_list.toOwnedSlice(self.allocator) catch return error.OutOfMemory;
        errdefer {
            for (addresses) |address| self.allocator.free(address);
            self.allocator.free(addresses);
        }

        if (raw.port) |port| {
            if (port == 0) return error.InvalidAdvertisement;
        }

        const attributes = normalize.normalizeAttributes(self.allocator, raw.attributes, self.config.limits.max_metadata_bytes) catch |err| return mapNormalize(err);
        errdefer self.allocator.free(attributes);

        const now = self.nowMonotonic();
        var expires = if (raw.expires_mono_ms == 0) now +| self.config.limits.default_ttl_ms else raw.expires_mono_ms;
        if (expires <= now) return error.Expired;
        const max_expires = now +| self.config.limits.max_ttl_ms;
        if (expires > max_expires) expires = max_expires;

        return .{
            .transport = raw.transport,
            .interface = interface_copy,
            .service_type = service_type,
            .instance_name = instance_name,
            .addresses = addresses,
            .port = raw.port,
            .attributes = attributes,
            .expires_mono_ms = expires,
        };
    }

    // ------------------------------------------------------------------
    // Candidate store
    // ------------------------------------------------------------------

    fn appendKeyField(self: *Engine, buffer: *std.ArrayList(u8), text: []const u8, lower: bool) !void {
        buffer.append(self.allocator, 0x1f) catch return error.OutOfMemory;
        if (lower) {
            for (text) |c| {
                const lowered = if (c >= 'A' and c <= 'Z') c + 32 else c;
                buffer.append(self.allocator, lowered) catch return error.OutOfMemory;
            }
        } else {
            buffer.appendSlice(self.allocator, text) catch return error.OutOfMemory;
        }
    }

    fn buildDedupKey(
        self: *Engine,
        integration_id: []const u8,
        ad: h.Advertisement,
        advertised_id: ?[]const u8,
    ) ![]u8 {
        var buffer: std.ArrayList(u8) = .empty;
        errdefer buffer.deinit(self.allocator);
        if (advertised_id) |id| {
            buffer.append(self.allocator, 's') catch return error.OutOfMemory;
            try self.appendKeyField(&buffer, integration_id, false);
            try self.appendKeyField(&buffer, id, false);
        } else {
            buffer.append(self.allocator, 'p') catch return error.OutOfMemory;
            try self.appendKeyField(&buffer, integration_id, false);
            try self.appendKeyField(&buffer, @tagName(ad.transport), false);
            try self.appendKeyField(&buffer, ad.interface, false);
            try self.appendKeyField(&buffer, ad.service_type, true);
            try self.appendKeyField(&buffer, ad.instance_name, true);
        }
        return buffer.toOwnedSlice(self.allocator) catch return error.OutOfMemory;
    }

    fn recordKey(self: *const Engine, record: *const Record) []const u8 {
        const values_ptr = self.records.values().ptr;
        const index = (@intFromPtr(record) - @intFromPtr(values_ptr)) / @sizeOf(Record);
        return self.records.keys()[index];
    }

    fn removeRecordAt(self: *Engine, index: usize) void {
        const key_ptr = self.records.keys()[index];
        self.records.values()[index].deinit(self.allocator);
        self.records.swapRemoveAt(index);
        self.allocator.free(key_ptr);
    }

    fn rekeyRecordAt(self: *Engine, old_index: usize, new_key: []u8) !*Record {
        const old_key = self.records.keys()[old_index];
        const record = self.records.values()[old_index];
        self.records.swapRemoveAt(old_index);
        self.records.put(self.allocator, new_key, record) catch {
            var rec = record;
            rec.deinit(self.allocator);
            self.allocator.free(old_key);
            self.allocator.free(new_key);
            return error.OutOfMemory;
        };
        self.allocator.free(old_key);
        return self.records.getPtr(new_key).?;
    }

    fn pendingCount(self: *const Engine) usize {
        var count: usize = 0;
        for (self.records.values()) |record| {
            if (!record.identity_verified) count += 1;
        }
        return count;
    }

    pub fn pendingCandidateCount(self: *const Engine) usize {
        return self.pendingCount();
    }

    pub fn candidateCount(self: *const Engine) usize {
        return self.records.count();
    }

    fn endpointEql(a: h.Advertisement, b: h.Advertisement) bool {
        if (a.transport != b.transport) return false;
        if (!std.mem.eql(u8, a.interface, b.interface)) return false;
        if (!std.mem.eql(u8, a.service_type, b.service_type)) return false;
        if (a.addresses.len != b.addresses.len) return false;
        for (a.addresses, b.addresses) |left, right| {
            if (!std.mem.eql(u8, left, right)) return false;
        }
        if (a.port == null and b.port == null) return true;
        if (a.port == null or b.port == null) return false;
        return a.port.? == b.port.?;
    }

    fn hintEql(record: *const Record, hint_external: ?[]const u8, hint_model: ?[]const u8) bool {
        if (record.hint_external_id == null and hint_external == null) {
            // equal
        } else if (record.hint_external_id == null or hint_external == null) {
            return false;
        } else if (!std.mem.eql(u8, record.hint_external_id.?, hint_external.?)) {
            return false;
        }
        if (record.hint_model == null and hint_model == null) return true;
        if (record.hint_model == null or hint_model == null) return false;
        return std.mem.eql(u8, record.hint_model.?, hint_model.?);
    }

    fn possibleDuplicate(other: *const Record, ad: h.Advertisement, integration_id: []const u8) bool {
        if (!std.mem.eql(u8, other.integration_id, integration_id) and
            other.advertisement.transport == ad.transport and
            std.mem.eql(u8, other.advertisement.interface, ad.interface) and
            std.mem.eql(u8, other.advertisement.service_type, ad.service_type) and
            std.mem.eql(u8, other.advertisement.instance_name, ad.instance_name))
        {
            return true;
        }
        if (ad.addresses.len != 0 and ad.port != null and
            other.advertisement.addresses.len != 0 and
            other.advertisement.port != null and
            std.mem.eql(u8, other.advertisement.interface, ad.interface))
        {
            if (other.advertisement.port.? != ad.port.?) return false;
            for (ad.addresses) |left| {
                for (other.advertisement.addresses) |right| {
                    if (std.mem.eql(u8, left, right)) return true;
                }
            }
        }
        return false;
    }

    fn upsertRecord(
        self: *Engine,
        integration_id: []const u8,
        driver_index: usize,
        ad: h.Advertisement,
        hint_external: ?[]const u8,
        hint_model: ?[]const u8,
        explicit_id: ?[]const u8,
        now: u64,
    ) !IngestResult {
        if (explicit_id) |id| {
            normalize.validateOpaqueId(id) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .status = .rejected_invalid },
            };
        }
        const effective_id: ?[]const u8 = explicit_id orelse hint_external;
        if (effective_id) |id| {
            normalize.validateOpaqueId(id) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .status = .rejected_invalid },
            };
        }
        const hint_view: ?h.Hint = if (hint_external != null or hint_model != null)
            .{ .external_id = hint_external, .model = hint_model }
        else
            null;
        const metadata = normalize.metadataBytes(ad, integration_id, effective_id, hint_view);
        if (metadata > self.config.limits.max_metadata_bytes) {
            self.stats.candidates_rejected_metadata += 1;
            return .{ .status = .rejected_metadata };
        }

        const key = try self.buildDedupKey(integration_id, ad, effective_id);
        var key_owned = true;
        defer if (key_owned) self.allocator.free(key);

        var record_ptr: ?*Record = self.records.getPtr(key);
        if (record_ptr == null and effective_id != null) {
            const provisional = try self.buildDedupKey(integration_id, ad, null);
            defer self.allocator.free(provisional);
            if (self.records.getIndex(provisional)) |index| {
                if (!self.records.values()[index].stable_key and self.records.values()[index].advertised_id == null) {
                    record_ptr = try self.rekeyRecordAt(index, key);
                    key_owned = false;
                }
            }
        }

        if (record_ptr) |record| {
            if (effective_id != null and record.advertised_id == null) {
                record.advertised_id = self.allocator.dupe(u8, effective_id.?) catch return error.OutOfMemory;
                record.stable_key = true;
            }
            return try self.updateRecord(record, ad, hint_external, hint_model, effective_id, now);
        }

        if (self.pendingCount() >= self.config.limits.max_candidates) {
            self.stats.candidates_rejected_capacity += 1;
            return .{ .status = .rejected_capacity };
        }

        const integration_copy = self.allocator.dupe(u8, integration_id) catch return error.OutOfMemory;
        errdefer self.allocator.free(integration_copy);
        const advertisement_copy = normalize.cloneAdvertisement(self.allocator, ad) catch return error.OutOfMemory;
        errdefer normalize.freeAdvertisement(self.allocator, advertisement_copy);
        const hint_external_copy = if (hint_external) |value| self.allocator.dupe(u8, value) catch return error.OutOfMemory else null;
        errdefer if (hint_external_copy) |value| self.allocator.free(value);
        const hint_model_copy = if (hint_model) |value| self.allocator.dupe(u8, value) catch return error.OutOfMemory else null;
        errdefer if (hint_model_copy) |value| self.allocator.free(value);
        const advertised_id_copy = if (effective_id) |value| self.allocator.dupe(u8, value) catch return error.OutOfMemory else null;
        errdefer if (advertised_id_copy) |value| self.allocator.free(value);

        var record = Record{
            .integration_id = integration_copy,
            .driver_index = driver_index,
            .advertisement = advertisement_copy,
            .hint_external_id = hint_external_copy,
            .hint_model = hint_model_copy,
            .advertised_id = advertised_id_copy,
            .stable_key = effective_id != null,
            .remote_control_allowed = false,
            .active = true,
            .withdrawn = false,
            .first_seen_mono_ms = now,
            .last_seen_mono_ms = now,
            .expires_mono_ms = ad.expires_mono_ms,
            .last_announcement_mono_ms = now,
            .last_event_mono_ms = now,
        };
        // Mark possible duplicates across integrations/protocols for local review.
        var duplicate_found = false;
        for (self.records.values()) |*other| {
            if (possibleDuplicate(other, ad, integration_id)) {
                other.possible_duplicate = true;
                duplicate_found = true;
            }
        }
        if (duplicate_found) {
            record.possible_duplicate = true;
            self.stats.possible_duplicates += 1;
        }

        self.records.put(self.allocator, key, record) catch return error.OutOfMemory;
        key_owned = false;
        const stored = self.records.getPtr(key).?;
        const stored_key = self.recordKey(stored);
        self.stats.candidates_added += 1;
        self.markScanResult();
        self.emit(.{
            .kind = .candidate_added,
            .integration_id = stored.integration_id,
            .key = stored_key,
            .advertisement = stored.advertisement,
            .identity_verified = stored.identity_verified,
        });
        if (duplicate_found) {
            self.emit(.{
                .kind = .duplicate_suspected,
                .integration_id = stored.integration_id,
                .key = stored_key,
                .advertisement = stored.advertisement,
            });
        }
        return .{
            .status = .added,
            .key = stored_key,
            .matches = 1,
            .added = 1,
        };
    }

    fn updateHint(
        self: *Engine,
        record: *Record,
        hint_external: ?[]const u8,
        hint_model: ?[]const u8,
    ) !void {
        if (hint_external) |value| {
            if (record.hint_external_id == null or !std.mem.eql(u8, record.hint_external_id.?, value)) {
                const copy = self.allocator.dupe(u8, value) catch return error.OutOfMemory;
                if (record.hint_external_id) |old| self.allocator.free(old);
                record.hint_external_id = copy;
            }
        }
        if (hint_model) |value| {
            if (record.hint_model == null or !std.mem.eql(u8, record.hint_model.?, value)) {
                const copy = self.allocator.dupe(u8, value) catch return error.OutOfMemory;
                if (record.hint_model) |old| self.allocator.free(old);
                record.hint_model = copy;
            }
        }
    }

    fn updateRecord(
        self: *Engine,
        record: *Record,
        incoming: h.Advertisement,
        hint_external: ?[]const u8,
        hint_model: ?[]const u8,
        effective_id: ?[]const u8,
        now: u64,
    ) !IngestResult {
        var ad = incoming;
        // A peer can publish additional A/AAAA records. Keep only the address
        // actually authenticated; do not extend its authority to its neighbours.
        if (record.identity_verified and record.advertisement.addresses.len == 1) {
            const verified = record.advertisement.addresses[0];
            for (incoming.addresses, 0..) |address, index| {
                if (!std.mem.eql(u8, verified, address)) continue;
                ad.addresses = incoming.addresses[index..][0..1];
                break;
            }
        }
        const stored_id = effective_id orelse if (record.advertised_id) |id| id else null;
        const hint_view: ?h.Hint = if (hint_external != null or hint_model != null)
            .{ .external_id = hint_external, .model = hint_model }
        else
            null;
        const metadata = normalize.metadataBytes(ad, record.integration_id, stored_id, hint_view);
        if (metadata > self.config.limits.max_metadata_bytes) {
            self.stats.candidates_rejected_metadata += 1;
            return .{ .status = .rejected_metadata, .key = self.recordKey(record) };
        }

        // Different service names claiming one ID need duplicate review
        // until verified. A pinned DNS-SD peer may have been restored with
        // its external ID as the label; only the authenticated IP may match.
        const same_name = std.mem.eql(u8, record.advertisement.instance_name, ad.instance_name);
        const pinned_mdns = record.identity_verified and ad.transport == .mdns and record.advertisement.addresses.len == 1;
        const same_endpoint = (same_name or pinned_mdns) and endpointEql(record.advertisement, ad);
        const same_content = same_endpoint and same_name and std.mem.eql(u8, record.advertisement.attributes, ad.attributes) and
            hintEql(record, hint_external, hint_model) and
            (stored_id == null or record.advertised_id == null or std.mem.eql(u8, record.advertised_id.?, stored_id.?));

        if (same_endpoint) {
            if (same_content) {
                const within = now >= record.last_announcement_mono_ms and
                    now - record.last_announcement_mono_ms < self.config.limits.rate_limit_window_ms;
                record.last_announcement_mono_ms = now;
                record.last_seen_mono_ms = now;
                record.announcement_count += 1;
                if (ad.transport == .mdns or ad.expires_mono_ms > record.expires_mono_ms) {
                    record.expires_mono_ms = ad.expires_mono_ms;
                    record.advertisement.expires_mono_ms = ad.expires_mono_ms;
                }
                if (record.identity_verified) {
                    record.active = true;
                    record.withdrawn = false;
                }
                if (within) {
                    self.stats.announcements_rate_limited += 1;
                    return .{ .status = .duplicate_rate_limited, .key = self.recordKey(record) };
                }
                return .{ .status = .unchanged, .key = self.recordKey(record) };
            }
            const replacement = normalize.cloneAdvertisement(self.allocator, ad) catch return error.OutOfMemory;
            normalize.freeAdvertisement(self.allocator, record.advertisement);
            record.advertisement = replacement;
            self.updateHint(record, hint_external, hint_model) catch |err| return err;
            record.last_announcement_mono_ms = now;
            record.last_event_mono_ms = now;
            record.last_seen_mono_ms = now;
            record.announcement_count += 1;
            record.update_count += 1;
            record.expires_mono_ms = ad.expires_mono_ms;
            record.active = true;
            record.withdrawn = false;
            self.stats.candidates_updated += 1;
            self.emit(.{
                .kind = if (record.identity_verified) .locator_updated else .candidate_updated,
                .integration_id = record.integration_id,
                .key = self.recordKey(record),
                .advertisement = record.advertisement,
                .identity_verified = record.identity_verified,
            });
            return .{ .status = .updated, .key = self.recordKey(record), .updated = 1 };
        }

        // Different endpoint for the same candidate identity. Pending
        // candidates have no verified identity or credentials yet, so their
        // locator follows fresh announcements (for example multi-packet mDNS
        // disclosures) and is marked for local duplicate review. A verified
        // locator keeps the previous verified endpoint and gates any
        // replacement on local verification before credential reuse.
        if (!record.identity_verified) {
            const replacement = normalize.cloneAdvertisement(self.allocator, ad) catch return error.OutOfMemory;
            errdefer normalize.freeAdvertisement(self.allocator, replacement);
            normalize.freeAdvertisement(self.allocator, record.advertisement);
            record.advertisement = replacement;
            if (record.pending_advertisement) |old| normalize.freeAdvertisement(self.allocator, old);
            record.pending_advertisement = null;
            record.pending_expires_mono_ms = 0;
            record.endpoint_verification_required = false;
            self.updateHint(record, hint_external, hint_model) catch |err| return err;
            record.last_announcement_mono_ms = now;
            record.last_event_mono_ms = now;
            record.last_seen_mono_ms = now;
            record.announcement_count += 1;
            record.update_count += 1;
            record.expires_mono_ms = ad.expires_mono_ms;
            record.active = true;
            record.withdrawn = false;
            if (!record.possible_duplicate) {
                record.possible_duplicate = true;
                self.stats.possible_duplicates += 1;
            }
            self.emit(.{
                .kind = .candidate_updated,
                .integration_id = record.integration_id,
                .key = self.recordKey(record),
                .advertisement = record.advertisement,
            });
            return .{ .status = .updated, .key = self.recordKey(record), .updated = 1 };
        }

        if (record.pending_advertisement) |*pending| {
            if (std.mem.eql(u8, pending.instance_name, ad.instance_name) and endpointEql(pending.*, ad)) {
                const replacement = normalize.cloneAdvertisement(self.allocator, ad) catch return error.OutOfMemory;
                normalize.freeAdvertisement(self.allocator, pending.*);
                pending.* = replacement;
                record.pending_expires_mono_ms = ad.expires_mono_ms;
                record.last_seen_mono_ms = now;
                record.announcement_count += 1;
                record.pending_claims += 1;
                return .{ .status = .verification_required, .key = self.recordKey(record) };
            }
        }
        const claim = normalize.cloneAdvertisement(self.allocator, ad) catch return error.OutOfMemory;
        errdefer normalize.freeAdvertisement(self.allocator, claim);
        const was_flagged = record.endpoint_verification_required;
        if (record.pending_advertisement) |old| normalize.freeAdvertisement(self.allocator, old);
        record.pending_advertisement = claim;
        record.pending_expires_mono_ms = ad.expires_mono_ms;
        record.last_seen_mono_ms = now;
        record.announcement_count += 1;
        record.pending_claims += 1;
        if (!was_flagged) {
            record.endpoint_verification_required = true;
            record.possible_duplicate = true;
            self.stats.verification_required += 1;
            self.emit(.{
                .kind = .verification_required,
                .integration_id = record.integration_id,
                .key = self.recordKey(record),
                .advertisement = record.advertisement,
                .pending_advertisement = record.pending_advertisement,
                .identity_verified = record.identity_verified,
            });
        }
        return .{ .status = .verification_required, .key = self.recordKey(record) };
    }

    // ------------------------------------------------------------------
    // Event ingestion
    // ------------------------------------------------------------------

    fn ingestNormalizedEntry(
        self: *Engine,
        integration_id: []const u8,
        driver_index: usize,
        ad: h.Advertisement,
        explicit_id: ?[]const u8,
        now: u64,
    ) !IngestResult {
        var hint_external: ?[]const u8 = null;
        var hint_model: ?[]const u8 = null;
        var hint_owned = normalize.HintOwned{};
        defer hint_owned.deinit(self.allocator);
        if (self.config.hooks.identify) |identify_fn| {
            if (identify_fn(self.config.hooks.identify_ctx, driver_index, ad)) |raw_hint| {
                hint_owned = normalize.copyHint(self.allocator, raw_hint) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return .{ .status = .rejected_invalid },
                };
                hint_external = hint_owned.external_id;
                hint_model = hint_owned.model;
            }
        }
        return try self.upsertRecord(integration_id, driver_index, ad, hint_external, hint_model, explicit_id, now);
    }

    fn ingestRawForIntegration(
        self: *Engine,
        integration_id: []const u8,
        driver_index: usize,
        raw_ad: h.Advertisement,
        explicit_id: ?[]const u8,
    ) !IngestResult {
        const normalized = self.normalizeAdvertisement(raw_ad) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InterfaceNotAllowed => return .{ .status = .rejected_interface },
            error.MetadataTooLarge => return .{ .status = .rejected_metadata },
            error.Expired => return .{ .status = .rejected_expired },
            else => return .{ .status = .rejected_invalid },
        };
        defer normalize.freeAdvertisement(self.allocator, normalized);
        return try self.ingestNormalizedEntry(integration_id, driver_index, normalized, explicit_id, self.nowMonotonic());
    }

    fn mergeResult(aggregate: *IngestResult, result: IngestResult) void {
        aggregate.matches += 1;
        aggregate.added += result.added;
        aggregate.updated += result.updated;
        if (result.key != null) aggregate.key = result.key;
        switch (result.status) {
            .added, .updated, .unchanged, .duplicate_rate_limited, .verification_required => {
                aggregate.status = result.status;
            },
            .rejected_capacity, .rejected_metadata, .rejected_interface, .rejected_invalid, .rejected_unmatched, .rejected_disabled, .rejected_expired => {
                aggregate.rejected += 1;
                if (aggregate.status == .added or aggregate.status == .updated or
                    aggregate.status == .unchanged or aggregate.status == .duplicate_rate_limited or
                    aggregate.status == .verification_required)
                {
                    return;
                }
                if (result.status == .rejected_capacity or result.status == .rejected_metadata or
                    result.status == .rejected_interface or result.status == .rejected_disabled or
                    result.status == .rejected_invalid)
                {
                    aggregate.status = result.status;
                }
            },
        }
    }

    pub fn onAdvertisement(self: *Engine, ad: h.Advertisement) !IngestResult {
        self.stats.announcements_received += 1;
        const normalized = self.normalizeAdvertisement(ad) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InterfaceNotAllowed => {
                self.stats.candidates_rejected_interface += 1;
                return .{ .status = .rejected_interface };
            },
            error.MetadataTooLarge => {
                self.stats.candidates_rejected_metadata += 1;
                return .{ .status = .rejected_metadata };
            },
            error.Expired => return .{ .status = .rejected_expired },
            else => {
                self.stats.candidates_rejected_invalid += 1;
                return .{ .status = .rejected_invalid };
            },
        };
        defer normalize.freeAdvertisement(self.allocator, normalized);
        const now = self.nowMonotonic();

        var any_matched = false;
        var any_enabled = false;
        var aggregate = IngestResult{ .status = .rejected_unmatched };

        const entries: []const MatchIndexEntry = switch (normalized.transport) {
            .mdns => self.config.index.mdns,
            .ssdp => self.config.index.ssdp,
            .vendor => self.config.index.vendor,
            else => &.{},
        };
        for (entries) |entry| {
            const matches_entry = switch (normalized.transport) {
                .mdns => blk: {
                    var name_buffer: [normalize.max_name_bytes]u8 = undefined;
                    const canonical = normalize.normalizeDnsNameInto(&name_buffer, entry.service) catch break :blk false;
                    break :blk std.mem.eql(u8, canonical, normalized.service_type);
                },
                .ssdp, .vendor => std.mem.eql(u8, std.mem.trim(u8, entry.service, " \t"), normalized.service_type),
                else => false,
            };
            if (!matches_entry) continue;
            any_matched = true;
            if (!self.isEnabled(entry.driver_id)) continue;
            any_enabled = true;
            const result = try self.ingestNormalizedEntry(entry.driver_id, entry.driver_index, normalized, null, now);
            if (aggregate.matches == 0) {
                aggregate = result;
            } else {
                mergeResult(&aggregate, result);
            }
        }
        if (!any_matched) {
            self.stats.candidates_rejected_unmatched += 1;
            return .{ .status = .rejected_unmatched };
        }
        if (!any_enabled) return .{ .status = .rejected_disabled };
        return aggregate;
    }

    pub fn onMdnsPacket(self: *Engine, interface: []const u8, packet: []const u8) !usize {
        if (!self.interfaceAllowed(interface)) return error.InterfaceNotAllowed;
        const parse_limits = mdns.ParseLimits{
            .max_depth = self.config.limits.max_dns_depth,
            .max_records = self.config.limits.max_dns_records,
            .max_packet_bytes = self.config.limits.max_mdns_packet_bytes,
        };
        const cache = self.mdns_caches.getPtr(interface) orelse blk: {
            const name = try self.allocator.dupe(u8, interface);
            errdefer self.allocator.free(name);
            try self.mdns_caches.put(self.allocator, name, .{});
            break :blk self.mdns_caches.getPtr(name).?;
        };
        const now = self.nowMonotonic();
        try cache.ingest(self.allocator, packet, parse_limits, now, self.config.limits.max_ttl_ms, self.config.limits.max_candidates);
        var cursor = cache.instances.count();
        var addresses: [normalize.max_addresses][]const u8 = undefined;
        var processed: usize = 0;
        while (cache.next(&cursor, &addresses)) |service| {
            processed += 1;
            if (service.expires_mono_ms <= now) {
                _ = self.onWithdraw(.{
                    .transport = .mdns,
                    .interface = interface,
                    .service_type = service.service_type,
                    .instance_name = service.instance_name,
                });
                continue;
            }
            const raw_ad = h.Advertisement{
                .transport = .mdns,
                .interface = interface,
                .service_type = service.service_type,
                .instance_name = service.instance_name,
                .addresses = service.addresses,
                .port = service.port,
                .attributes = service.attributes,
                .expires_mono_ms = service.expires_mono_ms,
            };
            _ = try self.onAdvertisement(raw_ad);
        }
        return processed;
    }

    pub fn onSsdp(self: *Engine, interface: []const u8, packet: []const u8) !IngestResult {
        if (!self.interfaceAllowed(interface)) return error.InterfaceNotAllowed;
        const parse_limits = ssdp.ParseLimits{
            .max_packet_bytes = self.config.limits.max_ssdp_packet_bytes,
        };
        const message = try ssdp.parseMessage(packet, parse_limits);
        if (message != .response) return .{ .status = .rejected_invalid };
        const response = message.response;
        if (response.status != 200) return .{ .status = .rejected_invalid };
        const service_type = response.st orelse response.nt orelse return .{ .status = .rejected_invalid };

        var any_matched = false;
        var any_enabled = false;
        var aggregate = IngestResult{ .status = .rejected_invalid };
        const now = self.nowMonotonic();
        for (self.config.index.ssdp) |entry| {
            if (!std.mem.eql(u8, std.mem.trim(u8, entry.service, " \t"), service_type)) continue;
            any_matched = true;
            if (!self.isEnabled(entry.driver_id)) continue;
            any_enabled = true;

            const policy = self.policyFor(entry.driver_id);
            var location = validate.validateSsdpLocation(self.allocator, response.location_raw, interface, policy) catch {
                self.stats.candidates_rejected_invalid += 1;
                aggregate.rejected += 1;
                continue;
            };
            defer location.deinit(self.allocator);

            const ttl_ms: u64 = if (response.max_age_s) |seconds|
                @min(seconds *| 1000, self.config.limits.max_ttl_ms)
            else
                self.config.limits.default_ttl_ms;
            if (ttl_ms == 0) {
                aggregate.rejected += 1;
                continue;
            }
            const expires = now +| ttl_ms;
            const attrs = std.fmt.allocPrint(
                self.allocator,
                "usn={s}\nst={s}\nlocation={s}",
                .{ response.usn, service_type, response.location_raw },
            ) catch return error.OutOfMemory;
            defer self.allocator.free(attrs);
            const addresses = [_][]const u8{location.address};
            const raw_ad = h.Advertisement{
                .transport = .ssdp,
                .interface = interface,
                .service_type = service_type,
                .instance_name = response.usn,
                .addresses = &addresses,
                .port = location.port,
                .attributes = attrs,
                .expires_mono_ms = expires,
            };
            const result = try self.ingestRawForIntegration(entry.driver_id, entry.driver_index, raw_ad, response.usn);
            if (aggregate.matches == 0 and aggregate.rejected == 0) {
                aggregate = result;
            } else {
                mergeResult(&aggregate, result);
            }
        }
        if (!any_matched) return .{ .status = .rejected_unmatched };
        if (!any_enabled) return .{ .status = .rejected_disabled };
        return aggregate;
    }

    pub fn onWithdraw(self: *Engine, withdrawal: Withdrawal) usize {
        if (!self.interfaceAllowed(withdrawal.interface) and withdrawal.interface.len != 0) return 0;
        var service_norm: []u8 = undefined;
        var instance_norm: []u8 = undefined;
        switch (withdrawal.transport) {
            .mdns => {
                service_norm = normalize.normalizeServiceType(self.allocator, withdrawal.service_type) catch return 0;
                instance_norm = normalize.normalizeDnsName(self.allocator, withdrawal.instance_name) catch {
                    self.allocator.free(service_norm);
                    return 0;
                };
            },
            .ssdp, .vendor, .ble => {
                service_norm = normalize.normalizePlainName(self.allocator, withdrawal.service_type) catch return 0;
                instance_norm = normalize.normalizePlainName(self.allocator, withdrawal.instance_name) catch {
                    self.allocator.free(service_norm);
                    return 0;
                };
            },
            .manual => return 0,
        }
        defer self.allocator.free(service_norm);
        defer self.allocator.free(instance_norm);
        if (withdrawal.transport == .mdns and withdrawal.integration_id == null and withdrawal.advertised_id == null) {
            for (self.mdns_caches.keys(), self.mdns_caches.values()) |name, *cache| {
                if (withdrawal.interface.len == 0 or std.mem.eql(u8, withdrawal.interface, name)) {
                    cache.forget(self.allocator, service_norm, instance_norm);
                }
            }
        }

        var affected: usize = 0;
        var index: usize = self.records.count();
        while (index > 0) {
            index -= 1;
            const record = &self.records.values()[index];
            if (record.advertisement.transport != withdrawal.transport) continue;
            if (withdrawal.interface.len != 0 and !std.mem.eql(u8, withdrawal.interface, record.advertisement.interface)) continue;
            if (withdrawal.integration_id) |integration_id| {
                if (!std.mem.eql(u8, integration_id, record.integration_id)) continue;
            }
            if (withdrawal.advertised_id) |advertised_id| {
                if (record.advertised_id == null or !std.mem.eql(u8, record.advertised_id.?, advertised_id)) continue;
            } else {
                if (!std.mem.eql(u8, service_norm, record.advertisement.service_type)) continue;
                if (!asciiEqlIgnoreCase(instance_norm, record.advertisement.instance_name)) continue;
            }

            if (!record.identity_verified) {
                self.stats.pending_withdrawn += 1;
                const key = self.recordKey(record);
                const ad = record.advertisement;
                self.emit(.{
                    .kind = .pending_withdrawn,
                    .integration_id = record.integration_id,
                    .key = key,
                    .advertisement = ad,
                });
                self.removeRecordAt(index);
                affected += 1;
            } else {
                // A withdrawn candidate never removes a configured device:
                // the verified locator stays stored and only becomes stale.
                if (record.active or !record.withdrawn) {
                    record.active = false;
                    record.withdrawn = true;
                    self.stats.verified_locator_stale += 1;
                    self.emit(.{
                        .kind = .locator_stale,
                        .integration_id = record.integration_id,
                        .key = self.recordKey(record),
                        .advertisement = record.advertisement,
                        .identity_verified = true,
                    });
                    affected += 1;
                }
            }
        }
        return affected;
    }

    pub fn onWithdrawPublication(self: *Engine, transport: h.TransportKind, interface: []const u8, service_type: []const u8, instance_name: []const u8) usize {
        return self.onWithdraw(.{
            .transport = transport,
            .interface = interface,
            .service_type = service_type,
            .instance_name = instance_name,
        });
    }

    // ------------------------------------------------------------------
    // Verification and locator updates
    // ------------------------------------------------------------------

    fn driverIndex(self: *const Engine, integration_id: []const u8) ?usize {
        const index = self.config.index;
        inline for (.{ index.mdns, index.ssdp, index.vendor, index.ble }) |entries| {
            for (entries) |entry| {
                if (std.mem.eql(u8, integration_id, entry.driver_id)) return entry.driver_index;
            }
        }
        return null;
    }

    pub fn seedVerified(
        self: *Engine,
        integration_id: []const u8,
        advertised_id: []const u8,
        ad: h.Advertisement,
    ) !void {
        normalize.validateOpaqueId(advertised_id) catch return error.InvalidConfig;
        const driver_index = self.driverIndex(integration_id) orelse return error.InvalidConfig;
        const normalized = self.normalizeAdvertisement(ad) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidConfig,
        };
        defer normalize.freeAdvertisement(self.allocator, normalized);
        const key = try self.buildDedupKey(integration_id, normalized, advertised_id);
        var key_owned = true;
        defer if (key_owned) self.allocator.free(key);
        const now = self.nowMonotonic();

        if (self.records.getPtr(key)) |record| {
            const replacement = normalize.cloneAdvertisement(self.allocator, normalized) catch return error.OutOfMemory;
            normalize.freeAdvertisement(self.allocator, record.advertisement);
            record.advertisement = replacement;
            if (record.pending_advertisement) |pending| normalize.freeAdvertisement(self.allocator, pending);
            record.pending_advertisement = null;
            record.endpoint_verification_required = false;
            record.identity_verified = true;
            record.possible_duplicate = false;
            record.active = true;
            record.withdrawn = false;
            record.last_seen_mono_ms = now;
            record.expires_mono_ms = normalized.expires_mono_ms;
            return;
        }

        const integration_copy = self.allocator.dupe(u8, integration_id) catch return error.OutOfMemory;
        errdefer self.allocator.free(integration_copy);
        const advertisement_copy = normalize.cloneAdvertisement(self.allocator, normalized) catch return error.OutOfMemory;
        errdefer normalize.freeAdvertisement(self.allocator, advertisement_copy);
        const id_copy = self.allocator.dupe(u8, advertised_id) catch return error.OutOfMemory;
        errdefer self.allocator.free(id_copy);
        const record = Record{
            .integration_id = integration_copy,
            .driver_index = driver_index,
            .advertisement = advertisement_copy,
            .advertised_id = id_copy,
            .stable_key = true,
            .identity_verified = true,
            .remote_control_allowed = false,
            .active = true,
            .withdrawn = false,
            .first_seen_mono_ms = now,
            .last_seen_mono_ms = now,
            .expires_mono_ms = normalized.expires_mono_ms,
            .last_announcement_mono_ms = now,
            .last_event_mono_ms = now,
        };
        self.records.put(self.allocator, key, record) catch return error.OutOfMemory;
        key_owned = false;
    }

    pub fn verifyCandidate(self: *Engine, key: []const u8) bool {
        const record = self.records.getPtr(key) orelse return false;
        if (record.pending_advertisement) |pending| normalize.freeAdvertisement(self.allocator, pending);
        record.pending_advertisement = null;
        record.endpoint_verification_required = false;
        record.identity_verified = true;
        record.active = true;
        record.withdrawn = false;
        const now = self.nowMonotonic();
        record.last_event_mono_ms = now;
        record.update_count += 1;
        self.emit(.{
            .kind = .locator_verified,
            .integration_id = record.integration_id,
            .key = self.recordKey(record),
            .advertisement = record.advertisement,
            .identity_verified = true,
        });
        return true;
    }

    pub fn confirmEndpointChange(self: *Engine, key: []const u8) bool {
        const record = self.records.getPtr(key) orelse return false;
        const pending = record.pending_advertisement orelse return false;
        normalize.freeAdvertisement(self.allocator, record.advertisement);
        record.advertisement = pending;
        record.pending_advertisement = null;
        record.endpoint_verification_required = false;
        record.pending_expires_mono_ms = 0;
        record.expires_mono_ms = pending.expires_mono_ms;
        record.active = true;
        record.withdrawn = false;
        const now = self.nowMonotonic();
        record.last_event_mono_ms = now;
        record.update_count += 1;
        self.emit(.{
            .kind = if (record.identity_verified) .locator_updated else .candidate_updated,
            .integration_id = record.integration_id,
            .key = self.recordKey(record),
            .advertisement = record.advertisement,
            .identity_verified = record.identity_verified,
        });
        return true;
    }

    pub fn rejectEndpointChange(self: *Engine, key: []const u8) bool {
        const record = self.records.getPtr(key) orelse return false;
        const pending = record.pending_advertisement orelse return false;
        normalize.freeAdvertisement(self.allocator, pending);
        record.pending_advertisement = null;
        record.endpoint_verification_required = false;
        record.pending_expires_mono_ms = 0;
        return true;
    }

    pub fn credentialReuseAllowed(self: *const Engine, key: []const u8) bool {
        const record = self.records.getPtr(key) orelse return false;
        if (!record.identity_verified) return false;
        if (record.endpoint_verification_required) return false;
        if (record.pending_advertisement != null) return false;
        return true;
    }

    // ------------------------------------------------------------------
    // Tick, backends, vendor hooks, expiry
    // ------------------------------------------------------------------

    pub fn tick(self: *Engine) void {
        const now = self.nowMonotonic();
        self.ensurePlan() catch return;
        self.ensureBackendsStarted() catch {};

        self.runVendorHooks(now);

        for (self.config.backends, 0..) |handle, index| {
            if (index >= self.backend_active.len or !self.backend_active[index] or !self.backend_started[index]) continue;
            var sink_state = BackendSink{ .engine = self };
            handle.poll(now, .{ .ptr = &sink_state, .emit_fn = backendSinkEmit }) catch {
                self.stats.backend_errors += 1;
            };
        }

        if (self.active_scan) |scan| {
            if (now >= scan.deadline_mono_ms) {
                self.finishActiveScan(.completed);
            }
        }

        self.expireRecords(now);
        for (self.mdns_caches.values()) |*cache| cache.expire(self.allocator, now);
    }

    fn runVendorHooks(self: *Engine, now: u64) void {
        if (self.active_scan == null) return;
        if (!self.active_scan.?.vendor_pending) return;
        self.active_scan.?.vendor_pending = false;
        if (self.active_scan.?.cancellation.isCancelled()) return;
        if (now >= self.active_scan.?.deadline_mono_ms) return;
        if (self.plan_vendor.items.len == 0) return;

        const scan_id = self.active_scan.?.id;
        const deadline = self.active_scan.?.deadline_mono_ms;
        const discover_fn = self.config.hooks.discover orelse {
            const count = self.plan_vendor.items.len;
            self.stats.hook_errors += count;
            if (self.active_scan) |*scan| {
                if (scan.id == scan_id) scan.hook_errors += count;
            }
            return;
        };

        for (self.plan_vendor.items) |vendor| {
            if (self.active_scan == null or self.active_scan.?.id != scan_id) break;
            if (self.active_scan.?.cancellation.isCancelled()) break;
            if (self.nowMonotonic() >= deadline) break;
            var sink_state = VendorSink{
                .engine = self,
                .integration_id = vendor.integration_id,
                .driver_index = vendor.driver_index,
                .scan_id = scan_id,
            };
            var context = h.DiscoveryContext{
                .allocator = self.allocator,
                .clock = self.currentClock(),
                .cancellation = &self.active_scan.?.cancellation,
                .deadline_mono_ms = deadline,
                .interfaces = self.config.interfaces,
                .limits = .{
                    .max_candidates = self.config.limits.max_candidates,
                    .max_metadata_bytes = self.config.limits.max_metadata_bytes,
                },
                .transport = self.config.transport,
                .sink = .{
                    .ptr = &sink_state,
                    .candidate_fn = vendorSinkCandidate,
                },
            };
            discover_fn(self.config.hooks.discover_ctx, vendor.driver_index, &context) catch |err| {
                if (err != error.Cancelled) {
                    self.stats.hook_errors += 1;
                    if (self.active_scan) |*scan| {
                        if (scan.id == scan_id) scan.hook_errors += 1;
                    }
                }
            };
            if (self.active_scan) |*scan| {
                if (scan.id == scan_id) scan.vendor_hooks_run += 1;
            }
        }
    }

    fn backendSinkEmit(ptr: *anyopaque, event: backend.BackendEvent) h.DriverError!void {
        const state: *BackendSink = @ptrCast(@alignCast(ptr));
        const engine = state.engine;
        switch (event) {
            .mdns_packet => |packet| {
                _ = engine.onMdnsPacket(packet.interface, packet.data) catch |err| {
                    if (err == error.OutOfMemory) return error.OutOfMemory;
                    engine.stats.packets_malformed += 1;
                };
            },
            .ssdp_message => |message| {
                _ = engine.onSsdp(message.interface, message.data) catch |err| {
                    if (err == error.OutOfMemory) return error.OutOfMemory;
                    engine.stats.packets_malformed += 1;
                };
            },
            .advertisement => |ad| {
                _ = engine.onAdvertisement(ad) catch |err| {
                    if (err == error.OutOfMemory) return error.OutOfMemory;
                    engine.stats.candidates_rejected_invalid += 1;
                };
            },
            .withdraw => |withdrawal| {
                _ = engine.onWithdraw(withdrawal);
            },
        }
    }

    fn vendorSinkCandidate(ptr: *anyopaque, raw_ad: h.Advertisement) h.DriverError!void {
        const state: *VendorSink = @ptrCast(@alignCast(ptr));
        const engine = state.engine;
        if (engine.active_scan == null) return error.Cancelled;
        if (engine.active_scan.?.id != state.scan_id) return error.Cancelled;
        if (engine.active_scan.?.cancellation.isCancelled()) return error.Cancelled;
        if (engine.nowMonotonic() >= engine.active_scan.?.deadline_mono_ms) return error.Timeout;
        if (!engine.isEnabled(state.integration_id)) return error.Unsupported;
        const result = engine.ingestRawForIntegration(state.integration_id, state.driver_index, raw_ad, null) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
        };
        switch (result.status) {
            .added, .updated, .unchanged, .duplicate_rate_limited, .verification_required => return,
            .rejected_capacity, .rejected_metadata => return error.Busy,
            .rejected_interface => return error.InvalidConfig,
            .rejected_disabled => return error.Unsupported,
            else => return error.InvalidResponse,
        }
    }

    fn expireRecords(self: *Engine, now: u64) void {
        var index: usize = self.records.count();
        while (index > 0) {
            index -= 1;
            const record = &self.records.values()[index];
            if (record.pending_advertisement != null and record.pending_expires_mono_ms != 0 and
                now >= record.pending_expires_mono_ms)
            {
                normalize.freeAdvertisement(self.allocator, record.pending_advertisement.?);
                record.pending_advertisement = null;
                record.pending_expires_mono_ms = 0;
                record.endpoint_verification_required = false;
            }
            if (now >= record.expires_mono_ms) {
                if (!record.identity_verified) {
                    self.stats.pending_expired += 1;
                    const key = self.recordKey(record);
                    const ad = record.advertisement;
                    self.emit(.{
                        .kind = .pending_expired,
                        .integration_id = record.integration_id,
                        .key = key,
                        .advertisement = ad,
                    });
                    self.removeRecordAt(index);
                } else if (record.active or !record.withdrawn) {
                    record.active = false;
                    record.withdrawn = true;
                    self.stats.verified_locator_stale += 1;
                    self.emit(.{
                        .kind = .locator_stale,
                        .integration_id = record.integration_id,
                        .key = self.recordKey(record),
                        .advertisement = record.advertisement,
                        .identity_verified = true,
                    });
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Snapshots
    // ------------------------------------------------------------------

    pub fn snapshot(self: *Engine, allocator: std.mem.Allocator) !Snapshot {
        const count = self.records.count();
        const items = try allocator.alloc(CandidateView, count);
        var filled: usize = 0;
        errdefer {
            for (items[0..filled]) |*view| {
                allocator.free(view.key);
                allocator.free(view.integration_id);
                normalize.freeAdvertisement(allocator, view.advertisement);
                if (view.pending_advertisement) |pending| normalize.freeAdvertisement(allocator, pending);
                if (view.hint) |hint| {
                    if (hint.external_id) |id| allocator.free(id);
                    if (hint.model) |model| allocator.free(model);
                }
                if (view.advertised_id) |id| allocator.free(id);
            }
            allocator.free(items);
        }
        var iterator = self.records.iterator();
        while (iterator.next()) |entry| {
            const record = entry.value_ptr;
            const key_copy = try allocator.dupe(u8, entry.key_ptr.*);
            errdefer allocator.free(key_copy);
            const integration_copy = try allocator.dupe(u8, record.integration_id);
            errdefer allocator.free(integration_copy);
            const advertisement_copy = try normalize.cloneAdvertisement(allocator, record.advertisement);
            errdefer normalize.freeAdvertisement(allocator, advertisement_copy);
            var pending_copy: ?h.Advertisement = null;
            if (record.pending_advertisement) |pending| {
                pending_copy = try normalize.cloneAdvertisement(allocator, pending);
            }
            errdefer if (pending_copy) |pending| normalize.freeAdvertisement(allocator, pending);
            var hint_copy: ?h.Hint = null;
            var external_copy: ?[]const u8 = null;
            var model_copy: ?[]const u8 = null;
            errdefer if (external_copy) |value| allocator.free(value);
            errdefer if (model_copy) |value| allocator.free(value);
            if (record.hint()) |hint| {
                if (hint.external_id) |value| {
                    external_copy = try allocator.dupe(u8, value);
                }
                if (hint.model) |value| {
                    model_copy = try allocator.dupe(u8, value);
                }
                hint_copy = .{ .external_id = external_copy, .model = model_copy };
            }
            var advertised_copy: ?[]u8 = null;
            if (record.advertised_id) |value| advertised_copy = try allocator.dupe(u8, value);

            items[filled] = .{
                .key = key_copy,
                .integration_id = integration_copy,
                .driver_index = record.driver_index,
                .advertisement = advertisement_copy,
                .pending_advertisement = pending_copy,
                .hint = hint_copy,
                .advertised_id = advertised_copy,
                .stable_key = record.stable_key,
                .identity_verified = record.identity_verified,
                .endpoint_verification_required = record.endpoint_verification_required,
                .possible_duplicate = record.possible_duplicate,
                .remote_control_allowed = record.remote_control_allowed,
                .active = record.active,
                .withdrawn = record.withdrawn,
                .first_seen_mono_ms = record.first_seen_mono_ms,
                .last_seen_mono_ms = record.last_seen_mono_ms,
                .expires_mono_ms = record.expires_mono_ms,
                .announcement_count = record.announcement_count,
                .update_count = record.update_count,
            };
            filled += 1;
        }
        std.mem.sort(CandidateView, items, {}, viewLess);
        return .{ .allocator = allocator, .items = items };
    }
};

fn addressRank(address: []const u8) u2 {
    if (!h.lan_address.validEndpoint(address)) return 2;
    return if (std.mem.findScalar(u8, address, '%') != null) 1 else 0;
}

fn rankAddresses(addresses: [][]const u8) void {
    if (addresses.len < 2) return;
    // Parse each literal once. These lists are bounded by max_addresses.
    // Retain a deterministic ordering within a rank for deduplication.
    var ranks: [normalize.max_addresses]u2 = undefined;
    for (addresses, 0..) |address, index| {
        const rank = addressRank(address);
        var at = index;
        while (at != 0 and (ranks[at - 1] > rank or
            (ranks[at - 1] == rank and std.mem.order(u8, addresses[at - 1], address) == .gt))) : (at -= 1)
        {
            ranks[at] = ranks[at - 1];
            addresses[at] = addresses[at - 1];
        }
        ranks[at] = rank;
        addresses[at] = address;
    }
}

fn viewLess(_: void, a: CandidateView, b: CandidateView) bool {
    return std.mem.order(u8, a.key, b.key) == .lt;
}

fn asciiEqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| {
        const lowered_left = if (left >= 'A' and left <= 'Z') left + 32 else left;
        const lowered_right = if (right >= 'A' and right <= 'Z') right + 32 else right;
        if (lowered_left != lowered_right) return false;
    }
    return true;
}

fn validTokenText(text: []const u8) bool {
    if (text.len == 0 or text.len > 256) return false;
    for (text) |c| {
        if (c < 0x21 or c > 0x7e) return false;
    }
    return true;
}

test "BLE matcher requires all specified fields" {
    const uuid = [_]u8{ 0x00, 0x00, 0x18, 0x0F, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB };
    const data = [_]u8{ 0x01, 0x02 };
    const report = h.BleReport{
        .address = "aa",
        .service_uuids = &.{uuid},
        .manufacturer_records = &.{.{ .company_id = 0x1234, .data = &data }},
        .last_seen_mono_ms = 1,
    };
    const entry = BleIndexEntry{
        .service_uuid = uuid,
        .company_id = 0x1234,
        .manufacturer_prefix = &.{0x01},
        .driver_id = "sample",
        .driver_index = 0,
    };
    try std.testing.expect(bleEntryMatches(entry, report));
    var wrong = entry;
    wrong.company_id = 0x9999;
    try std.testing.expect(!bleEntryMatches(wrong, report));
}
