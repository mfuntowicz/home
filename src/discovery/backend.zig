//! Shared discovery backend boundary plus deterministic fake backend.
//!
//! Backends are long-lived shared browsers/sessions owned by the engine. A
//! backend receives only owner-selected interfaces and declared services and
//! emits raw packets, normalized advertisements or withdrawals.
const std = @import("std");
const h = @import("home");
const normalize = @import("normalize.zig");
const mdns = @import("mdns.zig");
const ssdp = @import("ssdp.zig");
pub const SocketBackend = @import("socket_backend.zig").SocketBackend;

pub const BackendKind = enum {
    /// System DNS-SD browser (preferred when the availability probe passes).
    system_dnssd,
    /// Built-in DNS/mDNS codec path used as the deterministic fallback.
    builtin_mdns,
    /// SSDP discovery session.
    ssdp,
    /// Deterministic test/injected backend.
    fake,
};

pub const StartRequest = struct {
    interfaces: []const h.Interface = &.{},
    mdns_services: []const []const u8 = &.{},
    ssdp_types: []const []const u8 = &.{},
};

pub const RefreshRequest = struct {
    interfaces: []const h.Interface = &.{},
    mdns_services: []const []const u8 = &.{},
    ssdp_types: []const []const u8 = &.{},
    deadline_mono_ms: u64 = 0,
};

pub const Withdrawal = struct {
    transport: h.TransportKind = .mdns,
    interface: []const u8 = "",
    service_type: []const u8 = "",
    instance_name: []const u8 = "",
    advertised_id: ?[]const u8 = null,
    integration_id: ?[]const u8 = null,
};

pub const BackendEvent = union(enum) {
    mdns_packet: struct { interface: []const u8, data: []const u8 },
    ssdp_message: struct { interface: []const u8, data: []const u8 },
    advertisement: h.Advertisement,
    withdraw: Withdrawal,
};

pub const BackendEventSink = struct {
    ptr: *anyopaque,
    emit_fn: *const fn (*anyopaque, BackendEvent) h.DriverError!void,

    pub fn emit(self: BackendEventSink, event: BackendEvent) h.DriverError!void {
        return self.emit_fn(self.ptr, event);
    }
};

pub const Backend = struct {
    ptr: ?*anyopaque = null,
    kind: BackendKind = .fake,
    name: []const u8 = "backend",
    start_fn: ?*const fn (*anyopaque, *const StartRequest) h.DriverError!void = null,
    refresh_fn: ?*const fn (*anyopaque, *const RefreshRequest) h.DriverError!void = null,
    poll_fn: ?*const fn (*anyopaque, u64, BackendEventSink) h.DriverError!void = null,
    stop_fn: ?*const fn (*anyopaque) void = null,

    pub fn start(self: Backend, request: *const StartRequest) h.DriverError!void {
        const start_fn = self.start_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return start_fn(ptr, request);
    }

    pub fn refresh(self: Backend, request: *const RefreshRequest) h.DriverError!void {
        const refresh_fn = self.refresh_fn orelse return error.Unsupported;
        const ptr = self.ptr orelse return error.Unsupported;
        return refresh_fn(ptr, request);
    }

    pub fn poll(self: Backend, now_mono_ms: u64, sink: BackendEventSink) h.DriverError!void {
        const poll_fn = self.poll_fn orelse return;
        const ptr = self.ptr orelse return;
        return poll_fn(ptr, now_mono_ms, sink);
    }

    pub fn stop(self: Backend) void {
        if (self.stop_fn) |stop_fn| {
            if (self.ptr) |ptr| stop_fn(ptr);
        }
    }
};

pub const SystemDnssdProbe = struct {
    context: ?*anyopaque = null,
    available_fn: ?*const fn (?*anyopaque) bool = null,

    pub fn isAvailable(self: SystemDnssdProbe) bool {
        if (self.available_fn) |available_fn| return available_fn(self.context);
        return defaultSystemProbe();
    }
};

fn defaultSystemProbe() bool {
    // Probe the Avahi daemon socket without opening a network connection.
    const io = std.Io.Threaded.global_single_threaded.io();
    const paths = [_][]const u8{
        "/run/avahi-daemon/socket",
        "/var/run/avahi-daemon/socket",
    };
    for (paths) |path| {
        std.Io.Dir.accessAbsolute(io, path, .{}) catch continue;
        return true;
    }
    return false;
}

const OwnedRequest = struct {
    interfaces: [][]u8 = &.{},
    mdns_services: [][]u8 = &.{},
    ssdp_types: [][]u8 = &.{},
    deadline_mono_ms: u64 = 0,

    fn deinit(self: *OwnedRequest, allocator: std.mem.Allocator) void {
        freeStringList(allocator, self.interfaces);
        freeStringList(allocator, self.mdns_services);
        freeStringList(allocator, self.ssdp_types);
        self.* = .{};
    }
};

fn freeStringList(allocator: std.mem.Allocator, items: [][]u8) void {
    for (items) |item| allocator.free(item);
    allocator.free(items);
}

fn copyStringList(allocator: std.mem.Allocator, source: []const []const u8) ![][]u8 {
    const result = try allocator.alloc([]u8, source.len);
    var copied: usize = 0;
    errdefer {
        for (result[0..copied]) |item| allocator.free(item);
        allocator.free(result);
    }
    for (source) |item| {
        result[copied] = try allocator.dupe(u8, item);
        copied += 1;
    }
    return result;
}

fn copyInterfaces(allocator: std.mem.Allocator, source: []const h.Interface) ![][]u8 {
    const result = try allocator.alloc([]u8, source.len);
    var copied: usize = 0;
    errdefer {
        for (result[0..copied]) |item| allocator.free(item);
        allocator.free(result);
    }
    for (source) |iface| {
        result[copied] = try allocator.dupe(u8, iface.name);
        copied += 1;
    }
    return result;
}

fn copyRequest(
    allocator: std.mem.Allocator,
    interfaces: []const h.Interface,
    mdns_services: []const []const u8,
    ssdp_types: []const []const u8,
    deadline_mono_ms: u64,
) !OwnedRequest {
    var request = OwnedRequest{ .deadline_mono_ms = deadline_mono_ms };
    errdefer request.deinit(allocator);
    request.interfaces = try copyInterfaces(allocator, interfaces);
    request.mdns_services = try copyStringList(allocator, mdns_services);
    request.ssdp_types = try copyStringList(allocator, ssdp_types);
    return request;
}

const OwnedWithdrawal = struct {
    transport: h.TransportKind = .mdns,
    interface: []u8,
    service_type: []u8,
    instance_name: []u8,
    advertised_id: ?[]u8 = null,
    integration_id: ?[]u8 = null,

    fn create(allocator: std.mem.Allocator, withdrawal: Withdrawal) !OwnedWithdrawal {
        const interface = try allocator.dupe(u8, withdrawal.interface);
        errdefer allocator.free(interface);
        const service_type = try allocator.dupe(u8, withdrawal.service_type);
        errdefer allocator.free(service_type);
        const instance_name = try allocator.dupe(u8, withdrawal.instance_name);
        errdefer allocator.free(instance_name);
        const advertised_id = if (withdrawal.advertised_id) |id| try allocator.dupe(u8, id) else null;
        errdefer if (advertised_id) |id| allocator.free(id);
        const integration_id = if (withdrawal.integration_id) |id| try allocator.dupe(u8, id) else null;
        return .{
            .transport = withdrawal.transport,
            .interface = interface,
            .service_type = service_type,
            .instance_name = instance_name,
            .advertised_id = advertised_id,
            .integration_id = integration_id,
        };
    }

    fn deinit(self: *OwnedWithdrawal, allocator: std.mem.Allocator) void {
        allocator.free(self.interface);
        allocator.free(self.service_type);
        allocator.free(self.instance_name);
        if (self.advertised_id) |id| allocator.free(id);
        if (self.integration_id) |id| allocator.free(id);
    }

    fn borrowed(self: *const OwnedWithdrawal) Withdrawal {
        return .{
            .transport = self.transport,
            .interface = self.interface,
            .service_type = self.service_type,
            .instance_name = self.instance_name,
            .advertised_id = self.advertised_id,
            .integration_id = self.integration_id,
        };
    }
};

const QueuedEvent = union(enum) {
    advertisement: h.Advertisement,
    mdns_packet: struct { interface: []u8, data: []u8 },
    ssdp_message: struct { interface: []u8, data: []u8 },
    withdraw: OwnedWithdrawal,

    fn deinit(self: *QueuedEvent, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .advertisement => |ad| normalize.freeAdvertisement(allocator, ad),
            .mdns_packet => |packet| {
                allocator.free(packet.interface);
                allocator.free(packet.data);
            },
            .ssdp_message => |message| {
                allocator.free(message.interface);
                allocator.free(message.data);
            },
            .withdraw => |*withdrawal| withdrawal.deinit(allocator),
        }
    }

    fn borrowed(self: *const QueuedEvent) BackendEvent {
        return switch (self.*) {
            .advertisement => |ad| .{ .advertisement = ad },
            .mdns_packet => |packet| .{ .mdns_packet = .{ .interface = packet.interface, .data = packet.data } },
            .ssdp_message => |message| .{ .ssdp_message = .{ .interface = message.interface, .data = message.data } },
            .withdraw => |*withdrawal| .{ .withdraw = withdrawal.borrowed() },
        };
    }
};

pub const FakeBackend = struct {
    allocator: std.mem.Allocator,
    kind: BackendKind = .fake,
    name: []const u8 = "fake",
    fail_start: bool = false,
    fail_refresh: bool = false,
    start_count: usize = 0,
    refresh_count: usize = 0,
    stop_count: usize = 0,
    poll_count: usize = 0,
    running: bool = false,
    dropped_events: u64 = 0,
    max_queued: usize = 256,
    start_requests: std.ArrayList(OwnedRequest) = .empty,
    refresh_requests: std.ArrayList(OwnedRequest) = .empty,
    queued: std.ArrayList(QueuedEvent) = .empty,

    pub fn init(allocator: std.mem.Allocator, kind: BackendKind) FakeBackend {
        return .{ .allocator = allocator, .kind = kind, .name = @tagName(kind) };
    }

    pub fn deinit(self: *FakeBackend) void {
        for (self.start_requests.items) |*request| request.deinit(self.allocator);
        self.start_requests.deinit(self.allocator);
        for (self.refresh_requests.items) |*request| request.deinit(self.allocator);
        self.refresh_requests.deinit(self.allocator);
        for (self.queued.items) |*event| event.deinit(self.allocator);
        self.queued.deinit(self.allocator);
    }

    pub fn asBackend(self: *FakeBackend) Backend {
        return .{
            .ptr = self,
            .kind = self.kind,
            .name = self.name,
            .start_fn = startHook,
            .refresh_fn = refreshHook,
            .poll_fn = pollHook,
            .stop_fn = stopHook,
        };
    }

    fn startHook(ptr: *anyopaque, request: *const StartRequest) h.DriverError!void {
        const self: *FakeBackend = @ptrCast(@alignCast(ptr));
        if (self.fail_start) return error.Transport;
        const copied = copyRequest(
            self.allocator,
            request.interfaces,
            request.mdns_services,
            request.ssdp_types,
            0,
        ) catch return error.OutOfMemory;
        self.start_requests.append(self.allocator, copied) catch {
            var mutable = copied;
            mutable.deinit(self.allocator);
            return error.OutOfMemory;
        };
        self.start_count += 1;
        self.running = true;
    }

    fn refreshHook(ptr: *anyopaque, request: *const RefreshRequest) h.DriverError!void {
        const self: *FakeBackend = @ptrCast(@alignCast(ptr));
        if (self.fail_refresh) return error.Timeout;
        const copied = copyRequest(
            self.allocator,
            request.interfaces,
            request.mdns_services,
            request.ssdp_types,
            request.deadline_mono_ms,
        ) catch return error.OutOfMemory;
        self.refresh_requests.append(self.allocator, copied) catch {
            var mutable = copied;
            mutable.deinit(self.allocator);
            return error.OutOfMemory;
        };
        self.refresh_count += 1;
    }

    fn stopHook(ptr: *anyopaque) void {
        const self: *FakeBackend = @ptrCast(@alignCast(ptr));
        self.stop_count += 1;
        self.running = false;
    }

    fn pollHook(ptr: *anyopaque, now_mono_ms: u64, sink: BackendEventSink) h.DriverError!void {
        _ = now_mono_ms;
        const self: *FakeBackend = @ptrCast(@alignCast(ptr));
        self.poll_count += 1;
        while (self.queued.items.len > 0) {
            var event = self.queued.orderedRemove(0);
            const borrowed = event.borrowed();
            sink.emit(borrowed) catch |err| {
                self.queued.insert(self.allocator, 0, event) catch {
                    event.deinit(self.allocator);
                };
                return err;
            };
            event.deinit(self.allocator);
        }
    }

    fn enqueue(self: *FakeBackend, event: QueuedEvent) h.DriverError!void {
        if (self.queued.items.len >= self.max_queued) {
            self.dropped_events += 1;
            var mutable = event;
            mutable.deinit(self.allocator);
            return error.Busy;
        }
        self.queued.append(self.allocator, event) catch {
            var mutable = event;
            mutable.deinit(self.allocator);
            return error.OutOfMemory;
        };
    }

    pub fn injectAdvertisement(self: *FakeBackend, ad: h.Advertisement) h.DriverError!void {
        const copy = normalize.cloneAdvertisement(self.allocator, ad) catch return error.OutOfMemory;
        try self.enqueue(.{ .advertisement = copy });
    }

    pub fn injectMdnsPacket(self: *FakeBackend, interface: []const u8, data: []const u8) h.DriverError!void {
        const interface_copy = self.allocator.dupe(u8, interface) catch return error.OutOfMemory;
        const data_copy = self.allocator.dupe(u8, data) catch {
            self.allocator.free(interface_copy);
            return error.OutOfMemory;
        };
        try self.enqueue(.{ .mdns_packet = .{ .interface = interface_copy, .data = data_copy } });
    }

    pub fn injectSsdpMessage(self: *FakeBackend, interface: []const u8, data: []const u8) h.DriverError!void {
        const interface_copy = self.allocator.dupe(u8, interface) catch return error.OutOfMemory;
        const data_copy = self.allocator.dupe(u8, data) catch {
            self.allocator.free(interface_copy);
            return error.OutOfMemory;
        };
        try self.enqueue(.{ .ssdp_message = .{ .interface = interface_copy, .data = data_copy } });
    }

    pub fn injectWithdraw(self: *FakeBackend, withdrawal: Withdrawal) h.DriverError!void {
        const owned = OwnedWithdrawal.create(self.allocator, withdrawal) catch return error.OutOfMemory;
        try self.enqueue(.{ .withdraw = owned });
    }
};

pub const QuerySendFn = *const fn (ctx: ?*anyopaque, interface: []const u8, packet: []const u8) h.DriverError!void;

/// Built-in DNS/mDNS or SSDP fallback backend. It owns a shared session,
/// builds targeted query packets with the relay-free codecs, hands them to an
/// injected datagram sender and delivers received packets through `poll`.
/// Tests inject a recording sender; production wiring supplies the socket
/// sender without changing the engine.
pub const CodecBackend = struct {
    allocator: std.mem.Allocator,
    kind: BackendKind,
    name: []const u8,
    send_ctx: ?*anyopaque = null,
    send_fn: ?QuerySendFn = null,
    queries_built: usize = 0,
    fake: FakeBackend,

    pub fn init(allocator: std.mem.Allocator, kind: BackendKind) CodecBackend {
        return .{
            .allocator = allocator,
            .kind = kind,
            .name = @tagName(kind),
            .fake = FakeBackend.init(allocator, kind),
        };
    }

    pub fn deinit(self: *CodecBackend) void {
        self.fake.deinit();
    }

    pub fn setSender(self: *CodecBackend, ctx: ?*anyopaque, send_fn: QuerySendFn) void {
        self.send_ctx = ctx;
        self.send_fn = send_fn;
    }

    pub fn asBackend(self: *CodecBackend) Backend {
        return .{
            .ptr = self,
            .kind = self.kind,
            .name = self.name,
            .start_fn = startHook,
            .refresh_fn = refreshHook,
            .poll_fn = pollHook,
            .stop_fn = stopHook,
        };
    }

    pub fn injectMdnsPacket(self: *CodecBackend, interface: []const u8, data: []const u8) h.DriverError!void {
        return self.fake.injectMdnsPacket(interface, data);
    }

    pub fn injectSsdpMessage(self: *CodecBackend, interface: []const u8, data: []const u8) h.DriverError!void {
        return self.fake.injectSsdpMessage(interface, data);
    }

    pub fn injectAdvertisement(self: *CodecBackend, ad: h.Advertisement) h.DriverError!void {
        return self.fake.injectAdvertisement(ad);
    }

    pub fn injectWithdraw(self: *CodecBackend, withdrawal: Withdrawal) h.DriverError!void {
        return self.fake.injectWithdraw(withdrawal);
    }

    fn startHook(ptr: *anyopaque, request: *const StartRequest) h.DriverError!void {
        const self: *CodecBackend = @ptrCast(@alignCast(ptr));
        return FakeBackend.startHook(&self.fake, request);
    }

    fn stopHook(ptr: *anyopaque) void {
        const self: *CodecBackend = @ptrCast(@alignCast(ptr));
        FakeBackend.stopHook(&self.fake);
    }

    fn pollHook(ptr: *anyopaque, now_mono_ms: u64, sink: BackendEventSink) h.DriverError!void {
        const self: *CodecBackend = @ptrCast(@alignCast(ptr));
        return FakeBackend.pollHook(&self.fake, now_mono_ms, sink);
    }

    fn refreshHook(ptr: *anyopaque, request: *const RefreshRequest) h.DriverError!void {
        const self: *CodecBackend = @ptrCast(@alignCast(ptr));
        try FakeBackend.refreshHook(&self.fake, request);
        if (request.interfaces.len == 0) return;
        switch (self.kind) {
            .builtin_mdns => {
                if (request.mdns_services.len == 0) return;
                for (request.interfaces) |iface| {
                    const packet = mdns.buildQuery(self.allocator, request.mdns_services) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.InvalidResponse,
                    };
                    defer self.allocator.free(packet);
                    self.queries_built += 1;
                    if (self.send_fn) |send_fn| try send_fn(self.send_ctx, iface.name, packet);
                }
            },
            .ssdp => {
                if (request.ssdp_types.len == 0) return;
                for (request.interfaces) |iface| {
                    for (request.ssdp_types) |target| {
                        const packet = ssdp.buildSearch(self.allocator, target, 1) catch |err| switch (err) {
                            error.OutOfMemory => return error.OutOfMemory,
                            else => return error.InvalidResponse,
                        };
                        defer self.allocator.free(packet);
                        self.queries_built += 1;
                        if (self.send_fn) |send_fn| try send_fn(self.send_ctx, iface.name, packet);
                    }
                }
            },
            else => return error.Unsupported,
        }
    }
};

test "fake backend records requests and queues events" {
    const allocator = std.testing.allocator;
    var fake = FakeBackend.init(allocator, .builtin_mdns);
    defer fake.deinit();
    const handle = fake.asBackend();
    const interfaces = [_]h.Interface{.{ .name = "eth0" }};
    try handle.start(&.{ .interfaces = &interfaces, .mdns_services = &.{"_hue._tcp.local."}, .ssdp_types = &.{} });
    try std.testing.expectEqual(@as(usize, 1), fake.start_count);
    try std.testing.expectEqualStrings("_hue._tcp.local.", fake.start_requests.items[0].mdns_services[0]);
    try handle.refresh(&.{ .interfaces = &interfaces, .mdns_services = &.{"_hue._tcp.local."}, .ssdp_types = &.{}, .deadline_mono_ms = 1234 });
    try std.testing.expectEqual(@as(usize, 1), fake.refresh_count);
    try std.testing.expectEqual(@as(u64, 1234), fake.refresh_requests.items[0].deadline_mono_ms);
}
